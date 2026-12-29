//! The start of a rollover, which a person asks for. For the key that the parent names, the zone then has
//! two keys that sign, and the store has the goal to finish. The person changes the DS at the parent
//! later, once the server says that it is time. For a ZSK, the new key signs nothing yet and the server
//! does the rest. The person does not wait for the age of the key, which the start of the server asks.
//!
//! A start takes no key away. So a server that stops in the middle goes on with it at its next start, as
//! with each change that a person asked for. The start of a ZSK rollover that the server makes for itself
//! fails there and comes again.

use std::cell::RefCell;
use std::fmt;
use std::time::Duration;

use dns_proto::{Algorithm, Dnskey, Ds};
use signer::{
    ImportError, KeyFile, KeyRole, Lengths, NewKeyOrigin, RolloverError, RolloverState,
    SigningAlgorithm, StoredKey,
};
use state::{KeysKind, KeysRow, Recorded};
use tadoru_core::rights::{Authority, Touched, Word};
use tadoru_core::{Again, ChangeOrigin, CommandId, CommandState};
use zone::ZoneId;

use super::bring::{RolloverKey, says_no_key, says_with};
use super::shown::key_file_mark;
use super::{NotRolled, Rests, new_key, started};
use crate::command::applying::Purpose;
use crate::command::handles::SigningHandle;
use crate::command::signing::import::{FirstWrite, algorithm_of_value};
use crate::command::signing::keys::NewKeys;
use crate::command::signing::keys::brought::is_answer_of;
use crate::command::signing::owed::failed_with;
use crate::command::touched::in_time;
use crate::command::witness::apex_key;
use crate::command::{By, CommandError, ConfigManager, KeyFileFault, Locked};

/// Which key of which zone gets a new one beside it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StartRollover {
    pub zone: ZoneId,
    /// [`KeyRole::Ksk`] or [`KeyRole::Zsk`] in a zone with two keys, else [`KeyRole::Csk`].
    pub role: KeyRole,
    /// The mark of the key file that the person saw, from [`SigningShown::key_file_mark`]. It stops a
    /// request that comes again after its rollover ended.
    ///
    /// [`SigningShown::key_file_mark`]: crate::SigningShown::key_file_mark
    pub key_file: String,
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
    /// The error says why the key file does not read, and then a later repeat can have the DS.
    pub ds: Result<StartedDs, KeyFileFault>,
    /// Why there is no version yet.
    pub problem: Option<String>,
}

/// What a start says of the DS record of its new key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StartedDs {
    Later(LaterDs),
    /// The zone has another key file now, so this start says nothing of a DS any more.
    OtherKeyFile,
    /// The new key is a ZSK. No DS record names one, so nothing changes at the parent.
    NoneOfAZsk,
}

impl fmt::Display for StartedDs {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Later(ds) => ds.fmt(f),
            Self::OtherKeyFile => {
                f.write_str("the zone has another key file now, so look at the zone for its DS record")
            }
            Self::NoneOfAZsk => f.write_str(
                "the server signs with the new key once each server shows it and the caches forgot the \
                 old set",
            ),
        }
    }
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
    #[error(
        "the key file of the zone {0} is another one than the request names. Look at the zone again"
    )]
    OtherKeyFile(ZoneId),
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
    /// Each account is refused, whatever its rights are.
    #[error(
        "a private key comes in on the server itself alone, for root and the user of the server"
    )]
    NotOnTheHost,
    /// The key that a person brings does not load as one of the algorithm of the zone.
    #[error("{}", says_no_key(.zone, *.algorithm, .fault))]
    NoKey {
        zone: ZoneId,
        algorithm: SigningAlgorithm,
        fault: ImportError,
    },
    #[error("the zone {0} has this key already, so it is no new key")]
    SameKey(ZoneId),
    /// The key that a person brings is there once, and it went into a file for the zone of before.
    #[error("the key files of the zone {0} changed during the start. Send the request again")]
    Moved(ZoneId),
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

pub(in crate::command::signing) const fn role_word(role: KeyRole) -> &'static str {
    match role {
        KeyRole::Zsk => "ZSK",
        KeyRole::Ksk => "KSK",
        KeyRole::Csk => "CSK",
    }
}

const fn kind_of(role: KeyRole) -> KeysKind {
    match role {
        KeyRole::Zsk => KeysKind::ZskRollover,
        KeyRole::Ksk | KeyRole::Csk => KeysKind::KeyRollover,
    }
}

/// The request in words, for the row of the command.
pub(super) fn words(role: KeyRole) -> String {
    format!("start a rollover of the {}", role_word(role))
}

/// Which key comes beside the one of the zone.
#[derive(Clone, Copy)]
pub(super) enum Comes<'a> {
    /// The server makes it.
    Made,
    /// A person brings it, and it did not load yet.
    Unread,
    /// A person brings it, with this public part.
    Brought(&'a Dnskey<'static>),
}

/// What [`ConfigManager::first_look`] says.
enum FirstLook {
    Answered(Result<RolloverStarted, StartRefused>),
    CanStart,
}

/// What one start asks for.
struct Asked<'a> {
    of: &'a StartRollover,
    comes: Comes<'a>,
    /// The words of its row.
    what: String,
}

impl SigningHandle<'_> {
    /// Put a new key beside the one of `ask`, and no key goes. Two keys that the parent can name both sign
    /// from the first version on. A new ZSK signs nothing yet, and its start waits for no age of the key.
    /// It needs the right to change the zone, and an admin where the parent names the key. A repeat with
    /// the same `id` and the same question gets the answer of the first run.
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
        let asked = Asked {
            of: ask,
            comes: Comes::Made,
            what: words(ask.role),
        };
        self.manager.start_rollover(id, by, &asked, None)
    }

    /// [`Self::start_rollover`] with a new key that a person brings. It can have the key tag of a key of the
    /// zone, and it can be an RSA key in a zone with RSA keys. A cancel of the rollover of a ZSK waits for the
    /// caches then, because nothing says that this key signed nothing before. A repeat needs the same key.
    /// Only root and the user of the server can bring one, on the word of the socket.
    ///
    /// # Errors
    ///
    /// Those of [`Self::start_rollover`], and a refusal of the key. No text has an octet of the key.
    pub fn start_rollover_with(
        self,
        id: &CommandId,
        by: &By,
        ask: &StartRollover,
        key: RolloverKey,
    ) -> Result<RolloverStarted, StartRefused> {
        if !settings::zones::signing_is_open() {
            return Err(StartRefused::NotOpen);
        }
        let algorithm = self.manager.algorithm_for(id, by, ask)?;
        // With no lock, because the load of an RSA key makes a signature.
        let loaded = key.key.key(algorithm, ask.role, RolloverState::Incoming);
        let new = loaded.map_err(|fault| StartRefused::NoKey {
            zone: ask.zone.clone(),
            algorithm,
            fault,
        })?;
        let public = new.key().dnskey().clone();
        let asked = Asked {
            of: ask,
            comes: Comes::Brought(&public),
            what: says_with(ask.role, algorithm, &public),
        };
        let brings = (new, key.first_write);
        self.manager.start_rollover(id, by, &asked, Some(brings))
    }
}

impl ConfigManager {
    fn start_rollover(
        &self,
        id: &CommandId,
        by: &By,
        asked: &Asked<'_>,
        brings: Option<(StoredKey, Option<FirstWrite>)>,
    ) -> Result<RolloverStarted, StartRefused> {
        if let FirstLook::Answered(answer) = self.first_look(id, by, asked)? {
            return answer;
        }
        let ask = asked.of;
        // A change of keys has room for the words of a refusal alone, so this keeps why.
        let why = RefCell::new(None);
        let stop = |refused: StartRefused| {
            let error = self.keys_refused(&ask.zone, &refused.to_string());
            why.replace(Some(refused));
            error
        };
        let origin = match &brings {
            Some(_) => NewKeyOrigin::Imported,
            None => NewKeyOrigin::Made,
        };
        let (mut key, first_write) = brings.unzip();
        let first_write = first_write.flatten();
        let done = self.change_keys(NewKeys {
            old_ds: None,
            command: id.clone(),
            origin: by.0.clone(),
            acting: by.2.clone(),
            zone: ask.zone.clone(),
            kind: kind_of(ask.role),
            what: &asked.what,
            retires: None,
            rests_on: Some(Rests::Ready(origin)),
            first_write: first_write.as_ref(),
            asks: &|| {
                in_time(&by.1)?;
                self.ask_person(by, &ask.zone, ask.role != KeyRole::Zsk)
            },
            is_alone: false,
            judge: &mut |base| {
                let can = self.can_double(ask, asked.comes, base.current);
                can.map(drop).map_err(stop)
            },
            make: &mut |base| {
                let file = (base.current)
                    .ok_or_else(|| self.keys_refused(&ask.zone, "the zone has no key file"))?;
                let read = || self.own_file(&ask.zone, file);
                let made = match origin {
                    NewKeyOrigin::Made => {
                        let make = |algorithm| new_key(ask.role, algorithm);
                        started(read, make, base.revision)
                    }
                    NewKeyOrigin::Imported => {
                        // The first base took the key into its file, and no copy of it is there.
                        let key = key
                            .take()
                            .ok_or_else(|| stop(StartRefused::Moved(ask.zone.clone())))?;
                        read().and_then(|file| {
                            let made = signer::start_rollover(file, key, origin, base.revision);
                            Ok(made?)
                        })
                    }
                };
                made.map_err(|why| self.keys_refused(&ask.zone, &why.0))
            },
        });
        if let Err(error) = done
            && !is_answer_of(&error, id)
        {
            return Err(why.into_inner().unwrap_or(StartRefused::Command(error)));
        }
        self.started_by(id, by, asked)?.unwrap_or_else(|| {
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
        asked: &Asked<'_>,
    ) -> Result<FirstLook, StartRefused> {
        let ask = asked.of;
        let applying = (self.hold_for(Purpose::Command)).map_err(CommandError::from)?;
        self.ask_person(by, &ask.zone, ask.role != KeyRole::Zsk)?;
        if let Some(answer) = self.started_by(id, by, asked)? {
            return Ok(FirstLook::Answered(answer));
        }
        let can = Self::can_begin(&applying.locked(), ask, asked.comes);
        can.map(|_| FirstLook::CanStart)
    }

    /// The right of the caller, and the algorithm that a key for `ask` needs: the one of the zone, or the one
    /// in the row of a repeat. What stops the start comes here too, before a key loads.
    fn algorithm_for(
        &self,
        id: &CommandId,
        by: &By,
        ask: &StartRollover,
    ) -> Result<SigningAlgorithm, StartRefused> {
        let applying = (self.hold_for(Purpose::Command)).map_err(CommandError::from)?;
        self.ask_person(by, &ask.zone, ask.role != KeyRole::Zsk)?;
        if by.1 != Authority::Socket {
            return Err(StartRefused::NotOnTheHost);
        }
        let row = self.control.answer_of(id, Again::Never);
        let row = row.map_err(CommandError::from)?;
        let Some(row) = row else {
            return Self::can_begin(&applying.locked(), ask, Comes::Unread);
        };
        self.ask_stored(&by.1, &row, false)?;
        let known = KeysRow::of(&row)
            .filter(|keys| keys.zone == ask.zone.as_str())
            .and_then(|keys| algorithm_of_value(keys.algorithm));
        known.ok_or_else(|| self.other_command(ask).into())
    }

    /// What the zone of `ask` owes is done, and the zone can start. It gives the algorithm of its keys.
    fn can_begin(
        locked: &Locked<'_>,
        ask: &StartRollover,
        comes: Comes<'_>,
    ) -> Result<SigningAlgorithm, StartRefused> {
        let zone = &ask.zone;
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
        locked.can_double(ask, comes, None)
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
        self.ask_role(by, is_admin)
    }

    /// The part of [`Self::ask_person`] that is of no zone.
    pub(super) fn ask_role(&self, by: &By, is_admin: bool) -> Result<(), CommandError> {
        let missing = Touched::AdminOnly { needs: Word::Role };
        match by.1 != Authority::Server && (!is_admin || by.1.allows(&missing)) {
            true => Ok(()),
            false => Err(CommandError::NotAllowed { missing }),
        }
    }

    /// Whether the zone of `ask` can get a second key of its role now, the one that `comes`. It gives the
    /// algorithm of the zone. `current` is its key file, where the caller has it. The caller holds the lock.
    fn can_double(
        &self,
        ask: &StartRollover,
        comes: Comes<'_>,
        current: Option<&KeyFile>,
    ) -> Result<SigningAlgorithm, StartRefused> {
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
        if key_file_mark(&apex_key(zone.apex()), file.identity().octets()) != ask.key_file {
            return Err(StartRefused::OtherKeyFile(id.clone()));
        }
        if !(file.keys().iter()).any(|key| key.key().role() == ask.role) {
            return Err(StartRefused::OtherRole {
                zone: id.clone(),
                role: ask.role,
            });
        }
        let has = |public: &Dnskey<'_>| {
            let mut keys = file.keys().iter();
            keys.any(|key| key.key().dnskey().public_key() == public.public_key())
        };
        match comes {
            Comes::Made if file.algorithm() == SigningAlgorithm::RsaSha256 => {
                return Err(StartRefused::Rsa(id.clone()));
            }
            Comes::Brought(public) if has(public) => {
                return Err(StartRefused::SameKey(id.clone()));
            }
            _ => {}
        }
        let rows = self
            .signed_rows(&zone)
            .map_err(|error| refusal(error, id))?;
        let ready = rows.served.ds_ready.map(|ready| ready.key);
        match ready.is_some() && ready == signer::first_ds_key(file).ok() {
            true => Ok(file.algorithm()),
            false => Err(StartRefused::DsNotReady(id.clone())),
        }
    }

    /// The answer of the ledger to the start `id`, or `None` for a new command. The server starts the
    /// rollover of a ZSK with the same words, and that row answers no person.
    fn started_by(
        &self,
        id: &CommandId,
        by: &By,
        asked: &Asked<'_>,
    ) -> Result<Option<Result<RolloverStarted, StartRefused>>, CommandError> {
        let ask = asked.of;
        let Some(row) = self.control.answer_of(id, Again::Never)? else {
            return Ok(None);
        };
        self.ask_stored(&by.1, &row, false)?;
        let is_of_server = matches!(row.origin, ChangeOrigin::Signing { .. });
        let keys = KeysRow::of(&row).filter(|keys| {
            let of_row = (keys.zone.as_str(), keys.kind, keys.what.as_str());
            of_row == (ask.zone.as_str(), kind_of(ask.role), asked.what.as_str()) && !is_of_server
        });
        let Some(keys) = keys else {
            return Ok(Some(Err(self.other_command(ask).into())));
        };
        Ok(Some(self.answer_of_start(row, &keys, &ask.zone)))
    }

    fn other_command(&self, ask: &StartRollover) -> CommandError {
        self.keys_refused(
            &ask.zone,
            "this command id names another command. Send the change with an id of its own",
        )
    }

    fn answer_of_start(
        &self,
        row: Recorded,
        keys: &KeysRow,
        id: &ZoneId,
    ) -> Result<RolloverStarted, StartRefused> {
        let file = self.key_file_of(id, keys);
        // The new key file can be in place with no version, also after a restore ended the change. Both
        // keys are there then.
        let is_doubled = |problem: &str| {
            problem.contains(&failed_with("", true)) || matches!(&file, Ok(Some(_)))
        };
        let problem =
            || (row.problem.clone()).unwrap_or_else(|| String::from("no reason was recorded"));
        let serial = match row.state {
            CommandState::Activated => keys.serial,
            CommandState::Failed if is_doubled(&problem()) => None,
            CommandState::Failed => {
                return Err(match file {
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
            ds: match keys.kind {
                KeysKind::ZskRollover => Ok(StartedDs::NoneOfAZsk),
                _ => file.map(|file| {
                    let ds = file.as_ref().and_then(new_ds);
                    ds.map_or(StartedDs::OtherKeyFile, |ds| {
                        StartedDs::Later(LaterDs { ds, waits_for })
                    })
                }),
            },
            problem: row.problem,
        })
    }

    /// The key file that the change of `keys` made, where the zone `id` still has it.
    fn key_file_of(&self, id: &ZoneId, keys: &KeysRow) -> Result<Option<KeyFile>, KeyFileFault> {
        let Some(open) = &self.key_files else {
            return Ok(None);
        };
        let files = open()?;
        let Some(apex) = files.apex(id)? else {
            return Ok(None);
        };
        let file = files.read(id, &apex)?;
        Ok(file.filter(|file| *file.identity().octets() == keys.key))
    }
}

/// The DS of the new key in `file`.
fn new_ds(file: &KeyFile) -> Option<Ds<'static>> {
    let mut keys = file.keys().iter();
    let new = keys.find(|key| key.state() == RolloverState::Incoming)?;
    new.key().ds(file.apex()).ok()
}

fn refusal(error: NotRolled, id: &ZoneId) -> StartRefused {
    match error {
        NotRolled::Keys(error) => StartRefused::Command(error),
        _ => StartRefused::NotFree(id.clone()),
    }
}
