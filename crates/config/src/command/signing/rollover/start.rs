//! The start of a rollover of the key that the parent names, which a person asks for. The zone then has
//! two keys that sign, and the store has the goal to finish. The person changes the DS at the parent
//! later, once the server says that it is time.
//!
//! A start takes no key away. So a server that stops in the middle goes on with it at its next start, as
//! with each change that a person asked for. The start of a ZSK rollover is the one of the server, and
//! that one fails there and comes again.

use std::cell::RefCell;
use std::fmt;
use std::time::Duration;

use dns_proto::{Algorithm, Ds};
use signer::{KeyFile, KeyRole, Lengths, RolloverError, RolloverState, SigningAlgorithm};
use state::{KeysKind, KeysRow, Recorded};
use tadoru_core::rights::{Authority, Touched};
use tadoru_core::{Again, CommandId, CommandState};
use zone::ZoneId;

use super::{NotRolled, Rests, new_key, started};
use crate::command::applying::Purpose;
use crate::command::handles::SigningHandle;
use crate::command::signing::keys::NewKeys;
use crate::command::signing::keys::brought::is_answer_of;
use crate::command::signing::owed::failed_with;
use crate::command::touched::in_time;
use crate::command::{By, CommandError, ConfigManager, KeyFileFault};

/// Which key of which zone gets a new one beside it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StartRollover {
    pub zone: ZoneId,
    /// The role that the parent names: [`KeyRole::Ksk`] in a zone with two keys, else [`KeyRole::Csk`].
    pub role: KeyRole,
}

/// What a start did. A repeat of its command gets the same, but for the DS once the zone has another key
/// file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RolloverStarted {
    /// The tag of the new key.
    pub tag: u16,
    pub algorithm: Algorithm,
    /// The first version with the new key. `None` where that version was lost: the keys are in place
    /// then, and the next renewal makes a version with both.
    pub serial: Option<u32>,
    /// `None` where the zone has another key file now. The error says why the key file does not read, and
    /// then a later repeat can have the DS.
    pub ds: Result<Option<LaterDs>, KeyFileFault>,
    /// Why there is no version yet.
    pub problem: Option<String>,
}

/// The DS record of the new key, which the parent must not have yet. Its text says so, with what the
/// server waits for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LaterDs {
    pub ds: Ds<'static>,
    pub waits_for: DsWaitsFor,
}

/// What comes before the DS of the new key can go to the parent, as it was at the start.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DsWaitsFor {
    /// The first version with the new key, and then the servers.
    Version,
    /// Each server of the zone shows the new key for this time.
    Servers(Duration),
}

impl fmt::Display for LaterDs {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("do not give this DS record to the parent yet. The server waits ")?;
        let hours = |wait: Duration| wait.as_secs().div_ceil(60 * 60);
        match self.waits_for {
            DsWaitsFor::Version => f.write_str(
                "for the first version of the zone with the new key, and then until each server of \
                 the zone showed that key for the whole wait",
            )?,
            DsWaitsFor::Servers(wait) => write!(
                f,
                "until each server of the zone showed the new key for {} hours",
                hours(wait)
            )?,
        }
        f.write_str(". It says when it is time")
    }
}

/// Why no rollover was started. The zone goes on with the keys that it has.
#[derive(Debug, thiserror::Error)]
pub enum StartRefused {
    #[error("signing a zone is not open in this build")]
    NotOpen,
    #[error("the server starts the rollover of a ZSK on its own, after zsk_days")]
    Zsk,
    /// An import, a new key or another step has a file or a decision that waits for its end.
    #[error("another change of the keys of the zone {zone} is not at its end{}", by_command(.command))]
    KeysChange {
        zone: ZoneId,
        command: Option<CommandId>,
    },
    #[error(
        "the zone {0} is not free for a change of its keys: it is held, stopped, frozen, turned off or \
         not served signed, or its last change did not end"
    )]
    NotFree(ZoneId),
    #[error("a rollover of the {} of the zone {zone} runs already", role_word(*.role))]
    Runs { zone: ZoneId, role: KeyRole },
    #[error("the key file of the zone {zone} has no {}", role_word(*.role))]
    OtherRole { zone: ZoneId, role: KeyRole },
    #[error("this server makes no RSA key, and the zone {0} has RSA keys")]
    Rsa(ZoneId),
    #[error(
        "the first DS wait of the zone {0} is not over for the key that it has, so no other key can \
         take its place yet"
    )]
    DsNotReady(ZoneId),
    /// The row says that the start failed, and the key file in place does not say it.
    #[error(
        "the start {command} did not end as it was asked: {problem}. It is not known whether its new key \
         is in place, because the key file does not read: {fault}"
    )]
    NotKnown {
        command: CommandId,
        problem: String,
        fault: KeyFileFault,
    },
    #[error(transparent)]
    Command(#[from] CommandError),
}

fn by_command(command: &Option<CommandId>) -> String {
    let named = command.as_ref();
    named.map_or_else(String::new, |command| format!(": {}", command.as_str()))
}

const fn role_word(role: KeyRole) -> &'static str {
    match role {
        KeyRole::Zsk => "ZSK",
        KeyRole::Ksk => "KSK",
        KeyRole::Csk => "CSK",
    }
}

/// The request in words, for the row of the command.
fn words(role: KeyRole) -> String {
    format!("start a rollover of the {}", role_word(role))
}

impl SigningHandle<'_> {
    /// Put a new key beside the one of `ask` that the parent names. Both sign from the first version on,
    /// and no key goes. It needs an admin with the right to change the zone. A repeat with the same `id`
    /// and the same question gets the answer of the first run.
    ///
    /// # Errors
    ///
    /// [`StartRefused`]. Nothing of the change is left then, but for two. With
    /// [`CommandError::NotSettled`] the change or its clean-up goes on, and a repeat of the command gets
    /// its answer. With [`StartRefused::NotKnown`] the new key can be in place.
    pub fn start_rollover(
        self,
        id: &CommandId,
        by: &By,
        ask: &StartRollover,
    ) -> Result<RolloverStarted, StartRefused> {
        if !settings::zones::signing_is_open() {
            return Err(StartRefused::NotOpen);
        }
        if ask.role == KeyRole::Zsk {
            return Err(StartRefused::Zsk);
        }
        self.manager.start_rollover(id, by, ask)
    }
}

impl ConfigManager {
    fn start_rollover(
        &self,
        id: &CommandId,
        by: &By,
        ask: &StartRollover,
    ) -> Result<RolloverStarted, StartRefused> {
        if let Some(answer) = self.first_look(id, by, ask)? {
            return answer;
        }
        // A change of keys has room for the words of a refusal alone, so this keeps why.
        let why = RefCell::new(None);
        let what = words(ask.role);
        let done = self.change_keys(NewKeys {
            old_ds: None,
            command: id.clone(),
            origin: by.0.clone(),
            acting: by.2.clone(),
            zone: ask.zone.clone(),
            kind: KeysKind::KeyRollover,
            what: &what,
            retires: None,
            rests_on: Some(Rests::Ready),
            first_write: None,
            asks: &|| {
                in_time(&by.1)?;
                self.ask_person(by, &ask.zone, true)
            },
            is_alone: false,
            judge: &mut |base| {
                self.can_double(ask, base.current).map_err(|refused| {
                    let error = self.keys_refused(&ask.zone, &refused.to_string());
                    why.replace(Some(refused));
                    error
                })
            },
            make: &mut |base| {
                let file = (base.current)
                    .ok_or_else(|| self.keys_refused(&ask.zone, "the zone has no key file"))?;
                let make = |algorithm| new_key(ask.role, algorithm);
                started(|| self.own_file(&ask.zone, file), make, base.revision)
                    .map_err(|why| self.keys_refused(&ask.zone, &why.0))
            },
        });
        if let Err(error) = done
            && !is_answer_of(&error, id)
        {
            return Err(why.into_inner().unwrap_or(StartRefused::Command(error)));
        }
        self.started_by(id, by, ask)?.unwrap_or_else(|| {
            Err(CommandError::NotSettled {
                command: id.clone(),
            }
            .into())
        })
    }

    /// The right of the caller, the answer to a repeat, what the zone owes, and whether it can start. It
    /// comes before the change, which has one word for all that its zone is not free for.
    fn first_look(
        &self,
        id: &CommandId,
        by: &By,
        ask: &StartRollover,
    ) -> Result<Option<Result<RolloverStarted, StartRefused>>, StartRefused> {
        let zone = &ask.zone;
        let applying = (self.hold_for(Purpose::Command)).map_err(CommandError::from)?;
        self.ask_person(by, zone, true)?;
        if let Some(answer) = self.started_by(id, by, ask)? {
            return Ok(Some(answer));
        }
        let locked = applying.locked();
        if let Some(command) = locked.owner().bar() {
            return Err(CommandError::NotSettled { command }.into());
        }
        match locked.settle_zone(zone) {
            Err(CommandError::NotSettled { command }) => {
                return Err(StartRefused::KeysChange {
                    zone: zone.clone(),
                    command: Some(command),
                });
            }
            settled => settled?,
        }
        if locked.unsettled().of(zone).is_some() {
            return Err(StartRefused::NotFree(zone.clone()));
        }
        self.can_double(ask, None).map(|()| None)
    }

    /// Whether the caller is a person who can change the zone `id` now, and an admin where `is_admin` asks
    /// for one. Root and the user of the server come on the word of the socket. The caller holds the lock.
    pub(super) fn ask_person(
        &self,
        by: &By,
        id: &ZoneId,
        is_admin: bool,
    ) -> Result<(), CommandError> {
        self.ask_zone_held(by, id)?;
        let missing = Touched::AdminOnly { proof: false };
        match by.1 != Authority::Server && (!is_admin || by.1.allows(&missing)) {
            true => Ok(()),
            false => Err(CommandError::NotAllowed { missing }),
        }
    }

    /// Whether the zone of `ask` can get a second key of its role now. `current` is its key file, where
    /// the caller has it. The caller holds the lock.
    fn can_double(
        &self,
        ask: &StartRollover,
        current: Option<&KeyFile>,
    ) -> Result<(), StartRefused> {
        let id = &ask.zone;
        let unread = || self.keys_refused(id, "its key file does not read");
        let files = self.key_files.as_ref().and_then(|open| open().ok());
        let files = files.ok_or_else(unread)?;
        // A prepared file can be the one of a change that no decision names any more. Only a start of
        // the server says that.
        if files.next(id).map_err(|_| unread())?.is_some() {
            return Err(StartRefused::KeysChange {
                zone: id.clone(),
                command: None,
            });
        }
        let zone = self.free_zone(id).map_err(|error| refusal(error, id))?;
        let read = match current {
            Some(_) => None,
            None => files.read(id, zone.apex()).map_err(|_| unread())?,
        };
        let file = current.or(read.as_ref()).ok_or_else(unread)?;
        if signer::can_choose_goal(file) != Err(RolloverError::NoRollover) {
            let rolls = |key: &&signer::StoredKey| key.state() != RolloverState::Active;
            let role = file.keys().iter().find(rolls).map(|key| key.key().role());
            return Err(StartRefused::Runs {
                zone: id.clone(),
                role: role.unwrap_or(ask.role),
            });
        }
        if !(file.keys().iter()).any(|key| key.key().role() == ask.role) {
            return Err(StartRefused::OtherRole {
                zone: id.clone(),
                role: ask.role,
            });
        }
        if file.algorithm() == SigningAlgorithm::RsaSha256 {
            return Err(StartRefused::Rsa(id.clone()));
        }
        let rows = self
            .signed_rows(&zone)
            .map_err(|error| refusal(error, id))?;
        let ready = rows.served.ds_ready.map(|ready| ready.key);
        match ready.is_some() && ready == signer::first_ds_key(file).ok() {
            true => Ok(()),
            false => Err(StartRefused::DsNotReady(id.clone())),
        }
    }

    /// The answer of the ledger to the start `id`, or `None` for a new command.
    fn started_by(
        &self,
        id: &CommandId,
        by: &By,
        ask: &StartRollover,
    ) -> Result<Option<Result<RolloverStarted, StartRefused>>, CommandError> {
        let Some(row) = self.control.answer_of(id, Again::Never)? else {
            return Ok(None);
        };
        self.ask_stored(&by.1, &row, false)?;
        let what = words(ask.role);
        let keys = KeysRow::of(&row).filter(|keys| {
            let asked = (keys.zone.as_str(), keys.kind, keys.what.as_str());
            asked == (ask.zone.as_str(), KeysKind::KeyRollover, what.as_str())
        });
        let Some(keys) = keys else {
            return Ok(Some(Err(self
                .keys_refused(
                    &ask.zone,
                    "this command id names another command. Send the change with an id of its own",
                )
                .into())));
        };
        Ok(Some(self.answer_of_start(row, &keys, &ask.zone)))
    }

    fn answer_of_start(
        &self,
        row: Recorded,
        keys: &KeysRow,
        id: &ZoneId,
    ) -> Result<RolloverStarted, StartRefused> {
        let new_ds = self.new_ds(id, keys);
        // The new key file can be in place with no version, also after a restore ended the change. Both
        // keys are there then.
        let is_doubled = |problem: &str| {
            problem.contains(&failed_with("", true)) || matches!(&new_ds, Ok(Some(_)))
        };
        let problem =
            || (row.problem.clone()).unwrap_or_else(|| String::from("no reason was recorded"));
        let serial = match row.state {
            CommandState::Activated => keys.serial,
            CommandState::Failed if is_doubled(&problem()) => None,
            CommandState::Failed => {
                return Err(match new_ds {
                    Err(fault) => StartRefused::NotKnown {
                        command: row.id.clone(),
                        problem: problem(),
                        fault,
                    },
                    Ok(_) => StartRefused::Command(CommandError::AlreadyFailed {
                        id: row.id.clone(),
                        problem: problem(),
                    }),
                });
            }
            _ => return Err(CommandError::NotSettled { command: row.id }.into()),
        };
        let waits_for = match serial {
            Some(_) => DsWaitsFor::Servers(Lengths::default().dnskey),
            None => DsWaitsFor::Version,
        };
        Ok(RolloverStarted {
            tag: keys.tag,
            algorithm: Algorithm::new(keys.algorithm),
            serial,
            ds: new_ds.map(|ds| ds.map(|ds| LaterDs { ds, waits_for })),
            problem: row.problem,
        })
    }

    /// The DS of the new key of `keys`, where the zone `id` still has the key file of that change.
    fn new_ds(&self, id: &ZoneId, keys: &KeysRow) -> Result<Option<Ds<'static>>, KeyFileFault> {
        let Some(open) = &self.key_files else {
            return Ok(None);
        };
        let files = open()?;
        let Some(apex) = files.apex(id)? else {
            return Ok(None);
        };
        let file = files.read(id, &apex)?;
        let file = file.filter(|file| *file.identity().octets() == keys.key);
        let new = file.iter().flat_map(KeyFile::keys);
        let mut new = new.filter(|key| key.state() == RolloverState::Incoming);
        Ok(new.next().and_then(|key| key.key().ds(&apex).ok()))
    }
}

fn refusal(error: NotRolled, id: &ZoneId) -> StartRefused {
    match error {
        NotRolled::Keys(error) => StartRefused::Command(error),
        _ => StartRefused::NotFree(id.clone()),
    }
}
