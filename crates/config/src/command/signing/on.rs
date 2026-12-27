//! Turning the signing of a zone on: the settings of its `zone.toml`, its key, and the version that
//! the key signs, as one change.
//!
//! What stands at the zone and at its key file decides which change that is ([`Way`]). Each turn of
//! the change looks again under the lock that it writes with, so a key file or a table that another
//! writer changed meanwhile ends it, and no key goes over one that nobody looked at.

use std::cell::RefCell;
use std::path::PathBuf;

use dns_proto::{Algorithm, Name};
use settings::error::ConfigError;
use settings::zones::SigningKind;
use signer::{
    KeyFile, KeyFileId, KeyFileVerdict, KeyMode, KeyRole, NewKeyAlgorithm, RolloverState,
    SigningAlgorithm, StoredKey,
};
use state::{KeysKind, KeysRow, OpenEnds, Recorded};
use tadoru_core::{Again, CommandId, CommandState, Revision, UnixSeconds};
use zone::signed_file::Denial;
use zone::{PolicyAlgorithm, SigningPolicy, ZoneId};

use super::first::says_old_ds;
use super::guard::meta_of;
use super::key_read::Reads;
use super::keys::brought::{BroughtKeys, is_answer_of, says_of};
use super::keys::{KeyBase, NewKeys};
use super::renew::shared;
use super::show::word_of;
use crate::command::applying::Purpose;
use crate::command::handles::SigningHandle;
use crate::command::touched::in_time;
use crate::command::witness::apex_key;
use crate::command::{By, Command, CommandError, ConfigManager, KeyFileFault, KeyFiles, Payload};

/// What to do with one setting.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignChoice<T> {
    /// What `zone.toml` says, else the default.
    Keep,
    /// Take the setting out of `zone.toml`.
    Default,
    Is(T),
}

/// How a zone is to be signed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignOn {
    pub zone: ZoneId,
    pub algorithm: SignChoice<PolicyAlgorithm>,
    pub denial: SignChoice<Denial>,
    pub signature_days: SignChoice<u16>,
    /// Make a new key also where a key file is in place, and keep that file under a retired name.
    pub new_key: bool,
    /// Whether the caller can retire a key file and change the keys of a held name. That needs an admin.
    pub may_replace: bool,
}

/// What a change that turned signing on did. A repeat of its command gets the same.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TurnedOn {
    /// The revision with the new settings. `None` where they were there already.
    pub revision: Option<Revision>,
    pub key: KeyOutcome,
    /// Why the change runs and something of it does not serve. With [`KeyOutcome::NotInPlace`] it says
    /// why the key is not there.
    pub problem: Option<String>,
}

/// What a change that turned signing on did with the key of its zone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyOutcome {
    /// The change made no key. The zone uses the key file that was in place.
    InPlaceBefore,
    Made {
        tag: u16,
        algorithm: Algorithm,
        /// The name that the key file of before has now.
        retired: Option<String>,
    },
    /// The change made a key, and it did not come into place.
    NotInPlace,
    /// The change made a key, and a restore ended the change. Nothing says whether the key came.
    NotKnown,
}

/// Why signing was not turned on.
#[derive(Debug, thiserror::Error)]
pub enum SignOnError {
    #[error("signing a zone is not open in this build")]
    NotOpen,
    #[error("no zone {zone} can be signed: {problem}")]
    NoZone { zone: ZoneId, problem: String },
    #[error("the zone {0} is no primary zone, and this server signs primary zones alone")]
    NeverSigned(ZoneId),
    #[error("the zone {0} is turned off. Turn it on first, with tadoru zone enable {0}")]
    Off(ZoneId),
    #[error("the zone {zone} is stopped: {reason}")]
    Stopped { zone: ZoneId, reason: String },
    #[error("signing on needs the running server, because it makes signatures")]
    NeedsServer,
    #[error("the last change of the zone {0} is not settled. Run this again")]
    NotSettled(ZoneId),
    #[error(
        "the facts of the signing are lost, so nothing says which key the parent of the zone {0} \
         names. Restart the server first"
    )]
    FactsLost(ZoneId),
    #[error("the key file or the settings of the zone {0} changed meanwhile. Run this again")]
    Moved(ZoneId),
    #[error(
        "the zone {0} has split_keys = true, and this server makes one key for a zone. Delete the \
         setting first"
    )]
    SplitKeys(ZoneId),
    #[error("this server makes no RSA key, and the zone {0} has none. Import one")]
    NoRsaKey(ZoneId),
    #[error(
        "the key file of the zone {zone} has {}, and the zone asks for one key of {}. {}--new-key \
         makes another key and keeps this file under a retired name",
        keys_of(*.has, *.is_split),
        policy_word(*.wants),
        way_of_other_keys(*.has, *.is_split)
    )]
    OtherKeys {
        zone: ZoneId,
        has: SigningAlgorithm,
        /// Whether the file has one key for the zone and one for the keys.
        is_split: bool,
        wants: PolicyAlgorithm,
    },
    #[error(
        "the key file of the zone {zone} is damaged: {fault}. --new-key makes another key and keeps \
         this file as {retired}"
    )]
    KeyDamaged {
        zone: ZoneId,
        fault: KeyFileFault,
        retired: String,
    },
    /// The file can be a good one, so nothing here takes it away.
    #[error(
        "the key file secrets/dnssec/{zone}/keys.toml of the state directory cannot be used: \
         {fault}. It can hold the key of the zone, so it stays. Stop the server, and repair the file \
         or move it away"
    )]
    KeyRefused { zone: ZoneId, fault: KeyFileFault },
    #[error("the key files are not open: {0}")]
    NoKeyFiles(KeyFileFault),
    #[error(
        "the key file of the zone {0} is not the one that signed the zone last. Put that one back, or \
         end the signing first"
    )]
    OtherKeyFile(ZoneId),
    #[error(
        "the zone {0} is signed, and a new key now would make it wrong for each resolver that checks \
         signatures. A new key for a signed zone is a rollover"
    )]
    IsSigned(ZoneId),
    #[error(
        "the name of the zone {zone} is held, because nothing says which key its parent names. \
         tadoru zone signing override {apex} ends the hold. To give the zone a new key \
         in the hold, use --new-key"
    )]
    IsHeld { zone: ZoneId, apex: Name<'static> },
    #[error(
        "the name of the zone {0} is held, and its zone.toml does not ask for this signing. Bring the \
         table back first: tadoru config edit zones/{0}/zone.toml, with [signing], enabled = true and \
         the values that you ask for. Then run tadoru zone signing on {0} --new-key"
    )]
    HeldTable(ZoneId),
    #[error(
        "this server signed the zone {zone} with the key file that is in place. Serve it: tadoru zone \
         signing override {apex} --serve"
    )]
    HeldOwnKey { zone: ZoneId, apex: Name<'static> },
    #[error(
        "this change retires the key file of the zone {0} or changes the keys of a held name, and \
         that needs an admin"
    )]
    NeedsAdmin(ZoneId),
    /// The signing of the name ended before, and the parent can still name the old key.
    #[error("{}", says_old_ds(.apex, .ends))]
    OldDs { apex: Name<'static>, ends: OpenEnds },
    #[error(transparent)]
    Command(#[from] CommandError),
}

impl From<state::StoreError> for SignOnError {
    fn from(error: state::StoreError) -> Self {
        Self::Command(error.into())
    }
}

fn keys_of(has: SigningAlgorithm, is_split: bool) -> String {
    match is_split {
        true => format!("two keys of {}", word_of(has)),
        false => format!("one key of {}", word_of(has)),
    }
}

fn way_of_other_keys(has: SigningAlgorithm, is_split: bool) -> String {
    match is_split {
        true => String::new(),
        false => format!("--algorithm {} uses this file. ", word_of(has)),
    }
}

const fn policy_word(algorithm: PolicyAlgorithm) -> &'static str {
    match algorithm {
        PolicyAlgorithm::EcdsaP256Sha256 => word_of(SigningAlgorithm::EcdsaP256Sha256),
        PolicyAlgorithm::Ed25519 => word_of(SigningAlgorithm::Ed25519),
        PolicyAlgorithm::RsaSha256 => word_of(SigningAlgorithm::RsaSha256),
    }
}

/// The change that turns signing on, by what stands at the zone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Way {
    /// The zone has the settings and the key.
    Nothing,
    /// The settings alone. The zone uses the key file of this identity.
    Settings(KeyFileId),
    /// The settings and a new key.
    Both(NewKey),
    /// A new key alone.
    KeyAlone(NewKey),
}

/// A key that the change makes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct NewKey {
    algorithm: NewKeyAlgorithm,
    /// The key file in place, which leaves.
    retires: Option<KeyFileId>,
}

/// What stands at the key file of a zone.
enum InPlace {
    Missing,
    Reads(Reads),
    /// Its octets are damaged for good, and they have this identity.
    Damaged(KeyFileFault, KeyFileId),
    Refused(KeyFileFault),
}

impl InPlace {
    fn of(files: &dyn KeyFiles, id: &ZoneId, apex: &Name<'_>) -> Self {
        match files.read(id, apex) {
            Ok(None) => Self::Missing,
            Ok(Some(file)) => Self::Reads(Reads::of(&file)),
            Err(fault) if fault.verdict() == KeyFileVerdict::Damaged => match files.current(id) {
                Ok(Some(identity)) => Self::Damaged(fault, identity),
                // Such as a file that is too large to have an identity.
                Ok(None) | Err(_) => Self::Refused(fault),
            },
            Err(fault) => Self::Refused(fault),
        }
    }

    fn identity(&self) -> Option<KeyFileId> {
        match self {
            Self::Reads(reads) => Some(reads.identity),
            Self::Damaged(_, identity) => Some(*identity),
            Self::Missing | Self::Refused(_) => None,
        }
    }
}

impl SignOn {
    fn meta(&self) -> PathBuf {
        meta_of(&self.zone)
    }

    /// The edits of `zone.toml`. Each comment and each other setting of the file stays.
    fn edits(&self) -> Vec<Payload> {
        let set = |setting: &str, value: String| Payload::Set {
            path: self.meta(),
            setting: format!("signing.{setting}"),
            value,
        };
        let edit = |setting: &str, value: SignChoice<String>| match value {
            SignChoice::Keep => None,
            SignChoice::Default => Some(Payload::Unset {
                path: self.meta(),
                setting: format!("signing.{setting}"),
            }),
            SignChoice::Is(value) => Some(set(setting, value)),
        };
        let word = |word: &str| format!("\"{word}\"");
        // The first one makes the table where the file has none.
        [
            Some(set("enabled", String::from("true"))),
            edit(
                "algorithm",
                self.algorithm.map(|algorithm| word(policy_word(algorithm))),
            ),
            edit(
                "denial",
                self.denial.map(|denial| word(denial_word(denial))),
            ),
            edit(
                "signature_days",
                self.signature_days.map(|days| days.to_string()),
            ),
        ]
        .into_iter()
        .flatten()
        .collect()
    }

    /// The question in words, for the row of a change with a key.
    fn words(&self) -> String {
        format!(
            "signing on: algorithm {}, denial {}, signature days {}, new key {}",
            self.algorithm.map(policy_word).words(),
            self.denial.map(denial_word).words(),
            self.signature_days.words(),
            self.new_key,
        )
    }
}

const fn denial_word(denial: Denial) -> &'static str {
    match denial {
        Denial::Nsec => "nsec",
        Denial::Nsec3 => "nsec3",
    }
}

impl<T> SignChoice<T> {
    fn map<U>(self, map: impl FnOnce(T) -> U) -> SignChoice<U> {
        match self {
            Self::Keep => SignChoice::Keep,
            Self::Default => SignChoice::Default,
            Self::Is(value) => SignChoice::Is(map(value)),
        }
    }

    fn words(self) -> String
    where
        T: std::fmt::Display,
    {
        match self {
            Self::Keep => String::from("as it is"),
            Self::Default => String::from("by default"),
            Self::Is(value) => value.to_string(),
        }
    }
}

impl SigningHandle<'_> {
    /// Turn the signing of the zone of `on` on: write its settings, and make its key where it has none.
    /// The change ends once the zone serves its signed version, or with nothing of it left. A repeat
    /// with the same `id` and the same question gets the answer of the first run.
    ///
    /// # Errors
    ///
    /// [`SignOnError`]. Nothing of the change is left then, but for [`CommandError::NotSettled`]: that
    /// change goes on, and a repeat of the command gets its answer.
    pub fn turn_on(
        &self,
        id: &CommandId,
        by: &By,
        on: &SignOn,
        now: UnixSeconds,
    ) -> Result<TurnedOn, SignOnError> {
        if !settings::zones::signing_is_open() {
            return Err(SignOnError::NotOpen);
        }
        self.manager.turn_on(id, by, on, now)
    }
}

impl ConfigManager {
    fn turn_on(
        &self,
        id: &CommandId,
        by: &By,
        on: &SignOn,
        now: UnixSeconds,
    ) -> Result<TurnedOn, SignOnError> {
        let command = Command {
            id: id.clone(),
            origin: by.0.clone(),
            authority: by.1.clone(),
            acting: by.2.clone(),
            revision: None,
            payload: Payload::Batch(on.edits()),
        };
        let words = on.words();
        let zone = &on.zone;
        let way = {
            let applying = self
                .hold_for(Purpose::Command)
                .map_err(CommandError::from)?;
            // A key alone changes no file, and it takes the same right as the settings.
            self.ask_names(&command)?;
            self.ask_zone_held(by, zone)?;
            if let Some(answer) = self.turned_on(&command, zone, &words)? {
                return answer;
            }
            let locked = applying.locked();
            if let Some(command) = locked.owner().bar() {
                return Err(CommandError::NotSettled { command }.into());
            }
            locked.settle_zone(zone)?;
            if locked.unsettled().of(zone).is_some() {
                return Err(SignOnError::NotSettled(zone.clone()));
            }
            self.way_on(on, &command.payload)?
        };
        // A turn that finds another state says why here, because the change itself has room for the words
        // of a refusal alone.
        let moved = RefCell::new(None);
        let same = || match self.way_on(on, &command.payload) {
            Ok(again) if again == way => Ok(()),
            other => {
                let why = other
                    .err()
                    .unwrap_or_else(|| SignOnError::Moved(zone.clone()));
                let words = why.to_string();
                *moved.borrow_mut() = Some(why);
                Err(self.not_on(zone, words))
            }
        };
        // A change of a key alone has no other look at the age of the rights.
        let mut judge_of_key = |_: &KeyBase<'_>| {
            in_time(&by.1)?;
            same()
        };
        let done = match way {
            Way::Nothing => {
                return Ok(TurnedOn {
                    revision: None,
                    key: KeyOutcome::InPlaceBefore,
                    problem: None,
                });
            }
            Way::Settings(_) => self.in_turns(|guard, turn| {
                turn.says(says_of(zone, &words));
                let mut tried = self.hold_asked_with(guard, &command, Again::Never)?;
                same()?;
                self.apply_turn(
                    tried.generation()?,
                    command.clone(),
                    Again::Never,
                    now.value(),
                    turn,
                )
                .map(drop)
            }),
            Way::Both(key) => {
                let keys = BroughtKeys {
                    zone: zone.clone(),
                    kind: KeysKind::NewKey,
                    what: &words,
                    retires: key.retires,
                    judge: &mut |_| same(),
                    make: &mut |base| self.new_key(zone, key.algorithm, base),
                };
                self.save_with_keys(&command, keys, now).map(drop)
            }
            Way::KeyAlone(key) => self
                .change_keys(NewKeys {
                    command: command.id.clone(),
                    origin: command.origin.clone(),
                    acting: command.acting.clone(),
                    zone: zone.clone(),
                    kind: KeysKind::NewKey,
                    what: &words,
                    retires: key.retires,
                    rests_on: None,
                    judge: &mut judge_of_key,
                    make: &mut |base| self.new_key(zone, key.algorithm, base),
                })
                .map(drop),
        };
        if let Err(error) = done
            && !is_answer_of(&error, &command.id)
        {
            return Err(moved.into_inner().unwrap_or(SignOnError::Command(error)));
        }
        self.turned_on(&command, zone, &words)?.unwrap_or_else(|| {
            Err(SignOnError::Command(CommandError::NotSettled {
                command: command.id.clone(),
            }))
        })
    }

    fn not_on(&self, id: &ZoneId, why: String) -> CommandError {
        CommandError::Invalid(ConfigError::invalid(
            &self.roots.config.path.join(meta_of(id)),
            "signing",
            why,
        ))
    }

    /// One key for the zone and its keys, for a file that starts from `base`.
    fn new_key(
        &self,
        id: &ZoneId,
        algorithm: NewKeyAlgorithm,
        base: &KeyBase<'_>,
    ) -> Result<KeyFile, CommandError> {
        let failed = |why: &dyn std::fmt::Display| {
            self.not_on(id, format!("has no new key, because none was made: {why}"))
        };
        let key = StoredKey::generate(algorithm, KeyRole::Csk, RolloverState::Active)
            .map_err(|error| failed(&error))?;
        let mode = KeyMode::Csk;
        KeyFile::new(base.revision, base.apex, algorithm.into(), mode, vec![key])
            .map_err(|error| failed(&error))
    }

    /// The answer of the ledger to `command`, which asks for `words` at `zone`, or `None` for a new
    /// one.
    fn turned_on(
        &self,
        command: &Command,
        zone: &ZoneId,
        words: &str,
    ) -> Result<Option<Result<TurnedOn, SignOnError>>, SignOnError> {
        let Some(row) = self.control.answer_of(&command.id, Again::Never)? else {
            return Ok(None);
        };
        self.ask_stored(&command.authority, &row, false)?;
        let keys = KeysRow::of(&row);
        let is_own = match &keys {
            Some(keys) => {
                keys.zone == zone.as_str() && (keys.kind, &*keys.what) == (KeysKind::NewKey, words)
            }
            // The settings alone, or a change that failed before it had its key.
            None => row.revision.is_some() && row.summary == says_of(zone, words),
        };
        if !is_own {
            let why = "is not changed: this command id names another command. Send the change with an \
                       id of its own";
            return Ok(Some(Err(self.not_on(zone, String::from(why)).into())));
        }
        Ok(Some(answer(row, keys, zone)))
    }

    /// Which change turns the signing of the zone of `on` on now, where `payload` holds its settings.
    /// The caller holds the lock of the applier.
    fn way_on(&self, on: &SignOn, payload: &Payload) -> Result<Way, SignOnError> {
        let id = &on.zone;
        let no_zone = |problem: &str| SignOnError::NoZone {
            zone: id.clone(),
            problem: String::from(problem),
        };
        let current = self.generations.current().map_err(CommandError::Invalid)?;
        let current = current.ok_or_else(|| no_zone("no configuration was adopted yet"))?;
        let live = self.live.as_ref().ok_or(SignOnError::NeedsServer)?;
        let served = live.snapshot();
        if served.revision != current {
            return Err(SignOnError::NotSettled(id.clone()));
        }
        let meta = on.meta();
        let text = self
            .running_text(current, &meta)
            .ok_or_else(|| no_zone("the running configuration has no such zone"))?;
        let read = |text: &str| {
            settings::zones::signing_in(text, &self.roots.config.path.join(&meta))
                .map_err(CommandError::Invalid)
        };
        let now = read(&text)?;
        if now.kind != SigningKind::Primary {
            return Err(SignOnError::NeverSigned(id.clone()));
        }
        if !now.enabled {
            return Err(SignOnError::Off(id.clone()));
        }
        let mut edited = text.clone();
        for edit in on.edits() {
            edited = crate::command::edit_text(&meta, &edited, &edit)?;
        }
        let policy = read(&edited)?.policy.ok_or(SignOnError::NotOpen)?;
        if policy.split_keys() {
            return Err(SignOnError::SplitKeys(id.clone()));
        }
        self.check_frozen_touched(payload, Some(current))?;

        let apex = &now.apex;
        let protected = self.protected();
        if !protected.knows_each_name() {
            return Err(SignOnError::FactsLost(id.clone()));
        }
        let is_held = protected.is_held(apex);
        if protected.is_changing(apex) || !(is_held || protected.is_settled(apex)) {
            return Err(SignOnError::NotSettled(id.clone()));
        }
        let stop = shared(&served, id).and_then(|zone| zone.explicit_stop());
        if let Some(reason) = stop.filter(|_| !is_held) {
            return Err(SignOnError::Stopped {
                zone: id.clone(),
                reason: String::from(reason),
            });
        }
        let not_open = KeyFileFault::Step {
            step: "no key files are there for this process",
            code: None,
        };
        let open = self.key_files.as_ref();
        let open = open.ok_or(SignOnError::NoKeyFiles(not_open))?;
        let files = open().map_err(SignOnError::NoKeyFiles)?;
        let place = InPlace::of(&*files, id, apex);
        // A setting that says the default is not one that is not there, though the policy is the same.
        let has_settings = edited == text;
        let served_key = protected.served_key(apex);

        if is_held {
            if !on.new_key {
                return Err(SignOnError::IsHeld {
                    zone: id.clone(),
                    apex: apex.clone(),
                });
            }
            if served_key.is_some() && place.identity() == served_key {
                return Err(SignOnError::HeldOwnKey {
                    zone: id.clone(),
                    apex: apex.clone(),
                });
            }
            if !has_settings {
                return Err(SignOnError::HeldTable(id.clone()));
            }
            return on.makes(&policy, &place, true).map(Way::KeyAlone);
        }
        if protected.was_served_signed(apex) {
            let InPlace::Reads(reads) = place else {
                return Err(SignOnError::OtherKeyFile(id.clone()));
            };
            if served_key != Some(reads.identity) {
                return Err(SignOnError::OtherKeyFile(id.clone()));
            }
            if on.new_key {
                return Err(SignOnError::IsSigned(id.clone()));
            }
            return Ok(match has_settings {
                true => Way::Nothing,
                false => Way::Settings(reads.identity),
            });
        }
        if let Some(ends) = self.control.open_ends(&apex_key(apex))? {
            return Err(SignOnError::OldDs {
                apex: apex.clone(),
                ends,
            });
        }
        match &place {
            InPlace::Reads(reads) if !on.new_key && reads.agrees(&policy) => {
                return Ok(match has_settings {
                    true => Way::Nothing,
                    false => Way::Settings(reads.identity),
                });
            }
            InPlace::Reads(reads) if !on.new_key => {
                return Err(SignOnError::OtherKeys {
                    zone: id.clone(),
                    has: reads.algorithm,
                    is_split: reads.mode != KeyMode::Csk,
                    wants: policy.algorithm(),
                });
            }
            InPlace::Damaged(fault, identity) if !on.new_key => {
                let named = files.retired_name(id, apex, *identity);
                let named = named.map_err(|fault| SignOnError::KeyRefused {
                    zone: id.clone(),
                    fault,
                })?;
                return Err(SignOnError::KeyDamaged {
                    zone: id.clone(),
                    fault: *fault,
                    retired: String::from(named.as_str()),
                });
            }
            _ => {}
        }
        let key = on.makes(&policy, &place, false)?;
        Ok(match has_settings {
            true => Way::KeyAlone(key),
            false => Way::Both(key),
        })
    }
}

impl SignOn {
    /// The key to make for `policy`, where `place` leaves.
    fn makes(
        &self,
        policy: &SigningPolicy,
        place: &InPlace,
        is_held: bool,
    ) -> Result<NewKey, SignOnError> {
        let zone = || self.zone.clone();
        if let InPlace::Refused(fault) = place {
            return Err(SignOnError::KeyRefused {
                zone: zone(),
                fault: *fault,
            });
        }
        let algorithm = match policy.algorithm() {
            PolicyAlgorithm::EcdsaP256Sha256 => NewKeyAlgorithm::EcdsaP256Sha256,
            PolicyAlgorithm::Ed25519 => NewKeyAlgorithm::Ed25519,
            PolicyAlgorithm::RsaSha256 => return Err(SignOnError::NoRsaKey(zone())),
        };
        let retires = place.identity();
        if (is_held || retires.is_some()) && !self.may_replace {
            return Err(SignOnError::NeedsAdmin(zone()));
        }
        Ok(NewKey { algorithm, retires })
    }
}

/// What `row` says of its change, where `keys` is the key that it made for `zone`.
fn answer(row: Recorded, keys: Option<KeysRow>, zone: &ZoneId) -> Result<TurnedOn, SignOnError> {
    match row.state {
        CommandState::Activated => {}
        CommandState::Failed => {
            let problem = row.problem;
            return Err(SignOnError::Command(CommandError::AlreadyFailed {
                id: row.id,
                problem: problem.unwrap_or_else(|| String::from("no reason was recorded")),
            }));
        }
        _ => {
            let command = row.id;
            return Err(SignOnError::Command(CommandError::NotSettled { command }));
        }
    }
    let is_there = super::owed::has_key_of(row.problem.as_deref(), zone);
    let made = |keys: KeysRow| match is_there {
        None => KeyOutcome::NotKnown,
        Some(true) => KeyOutcome::Made {
            tag: keys.tag,
            algorithm: Algorithm::new(keys.algorithm),
            retired: keys.retired,
        },
        Some(false) => KeyOutcome::NotInPlace,
    };
    Ok(TurnedOn {
        revision: row.revision,
        key: keys.map_or(KeyOutcome::InPlaceBefore, made),
        problem: row.problem,
    })
}
