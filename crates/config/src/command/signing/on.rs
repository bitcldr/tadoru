//! Turning the signing of a zone on: the settings of its `zone.toml`, its key, and the version that
//! the key signs, as one change.
//!
//! What stands at the zone and at its key file decides which change that is ([`Way`]). Each turn of
//! the change looks again under the lock that it writes with, so a key file or a table that another
//! writer changed meanwhile ends it, and no key goes over one that nobody looked at.

use std::cell::RefCell;
use std::path::PathBuf;
use std::sync::Arc;

use dns_proto::{Algorithm, Name};
use settings::error::ConfigError;
use signer::{
    ImportError, KeyFile, KeyFileId, KeyMode, KeyRole, NewKeyAlgorithm, RolloverError,
    RolloverState, SigningAlgorithm, StoredKey,
};
use state::{AuditState, EndsMark, KeysKind, KeysRow, OpenEnds, OverrideWay, Recorded};
use tadoru_core::rights::{Touched, Word};
use tadoru_core::{Again, CommandId, CommandState, Revision, UnixSeconds};
use zone::signed_file::Denial;
use zone::{PolicyAlgorithm, SigningPolicy, ZoneId};

use super::first::{OldDsWay, says_ends, says_old_ds};
use super::guard::meta_of;
use super::import::FirstWrite;
use super::import::{says_in_place, says_no_import};
use super::keys::brought::{BroughtKeys, SIGNING_OF, is_answer_of, says_of};
use super::keys::{KeyBase, NewKeys};
use super::release::bounded;
use super::rollover::MOST_KEYS_MADE;
use super::serial_room::{SerialsShort, Signs};
use super::show::word_of;
use super::stands::{InPlace, Stands};
use super::turn::OldDsGone;
use super::version::algorithm_of;
use super::word_bound::says_too_many_ends;
use crate::command::StoppedHandle;
use crate::command::applying::Purpose;
use crate::command::handles::SigningHandle;
use crate::command::hooks;
use crate::command::touched::in_time;
use crate::command::witness::apex_key;
use crate::command::{By, Command, CommandError, ConfigManager, KeyFileFault, Locked, Payload};

/// The way from two keys to one. A zone with one key refuses `zsk_days`.
const ONE_KEY: &str =
    "Take split_keys out of its zone.toml, and zsk_days too where the table has it";

/// How the words of a change name the mark of the ends whose old DS records a person said are gone.
const GONE: &str = ", old DS records gone ";

/// The mark that `words` has, the words of a change that turns signing on.
fn mark_in(words: &str) -> Option<EndsMark> {
    let (_, mark) = words.rsplit_once(GONE)?;
    EndsMark::from_text(mark.get(..32)?)
}

/// The mark that the command of `row` came with, where it is one that turned signing on. The mark is a digest
/// of the name and of the ids of its ends, so a row of another zone cannot have the same one.
pub(super) fn mark_of_row(row: &Recorded) -> Option<EndsMark> {
    match KeysRow::of(row) {
        Some(keys) => mark_in(&keys.what),
        None => mark_in(row.summary.strip_prefix(SIGNING_OF)?),
    }
}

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
    /// The word of the person that the DS record of each old key is gone, for the ends of the signing with
    /// this mark. Only an admin can give it.
    pub old_ds_is_gone: Option<EndsMark>,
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
    #[error(
        "signing on needs the running server, because it makes signatures. Start it, and turn the \
         signing on there"
    )]
    NeedsServer,
    /// The way of a stopped server, asked of a manager that serves.
    #[error("this change is for a stopped server, and one runs here")]
    HasServer,
    /// An import with the server stopped, into a zone that waits for its first version.
    #[error(
        "the zone {0} asks for signing, and only the running server makes its first signature. Start the \
         server, and run the import again. To import the key with the server stopped, first run tadoru zone \
         signing off {0} on the running server. Then stop the server and import the key, with --algorithm \
         for a key of ed25519 or rsasha256. Start the server, and run tadoru zone signing on {0} \
         --algorithm with the algorithm of the key"
    )]
    NeedsSignature(ZoneId),
    #[error("the last change of the zone {0} is not settled. Run this again")]
    NotSettled(ZoneId),
    /// The same with the server stopped, where only a start ends it.
    #[error("the last change of the zone {0} is not settled. Start the server first")]
    StartFirst(ZoneId),
    #[error(
        "the facts of the signing are lost, so nothing says which key the parent of the zone {0} \
         names. Restart the server first"
    )]
    FactsLost(ZoneId),
    #[error("the key file or the settings of the zone {0} changed meanwhile. Run this again")]
    Moved(ZoneId),
    /// An import into a zone that asks for two keys.
    #[error(
        "the zone {zone} has split_keys = true, and an import brings one key. {ONE_KEY}. Then import the \
         key. To keep two keys, run tadoru zone signing on {zone}{} with no import: the server makes both",
        if *.is_held { " --new-key" } else { "" }
    )]
    SplitKeys { zone: ZoneId, is_held: bool },
    #[error("this server makes no RSA key, and the zone {0} has none. Import one")]
    NoRsaKey(ZoneId),
    #[error(
        "this server makes no RSA key, and an import brings one key, so the zone {0} cannot have two RSA \
         keys. {ONE_KEY}. Then import a key. Another way is another algorithm"
    )]
    NoRsaPair(ZoneId),
    #[error(
        "the key file of the zone {zone} has {}, and the zone asks for {}. {}{}",
        keys_of(word_of(*.has), *.is_split),
        keys_of(policy_word(*.wants), *.wants_split),
        way_of_other_keys(*.has, algorithm_of(*.wants) == *.has, (*.is_split, *.wants_split)),
        way_of_new_keys(*.wants, *.wants_split)
    )]
    OtherKeys {
        zone: ZoneId,
        has: SigningAlgorithm,
        /// Whether the file has one key for the zone and one for the keys.
        is_split: bool,
        wants: PolicyAlgorithm,
        wants_split: bool,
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
         table back first: on the running server, send PATCH /api/zones/{0} with signing.enabled = true \
         and the signing values that you ask for. A key file of another form in its place has to move to a \
         safe place first: keep it. Then run tadoru zone signing on {0} --new-key"
    )]
    HeldTable(ZoneId),
    /// An import, where a held name has no table.
    #[error(
        "the name of the zone {0} is held, and its zone.toml asks for no signing. Bring the table back \
         first: on the running server, send PATCH /api/zones/{0} with signing.enabled = true and \
         signing.algorithm = the algorithm of the key. A key file of another form in its place has to move \
         to a safe place first: keep it. Then import the key again"
    )]
    HeldImport(ZoneId),
    #[error(
        "the zone {zone} asks for a key of {}, and this is a key of {}. Bring a key of the first one, or \
         change algorithm in its zone.toml",
        word_of(*.wants),
        word_of(*.has)
    )]
    OtherImport {
        zone: ZoneId,
        has: SigningAlgorithm,
        wants: SigningAlgorithm,
    },
    #[error("{}", says_no_import(*.algorithm, .fault))]
    NoImport {
        algorithm: SigningAlgorithm,
        fault: ImportError,
    },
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
    #[error("{}", says_old_ds(.zone, .apex, .ends, *.way))]
    OldDs {
        zone: ZoneId,
        apex: Name<'static>,
        ends: OpenEnds,
        way: OldDsWay,
    },
    /// The account is at its bound of such words, and nothing changed.
    #[error("{}", says_too_many_ends(apex, *next, "on"))]
    TooMany {
        apex: Name<'static>,
        next: UnixSeconds,
    },
    /// The zone has no signature, and its serial leaves too few for one.
    #[error("the zone {zone} is not signed: {}", .short.says(.apex, Signs::Change))]
    NoSerialRoom {
        zone: ZoneId,
        apex: Name<'static>,
        short: SerialsShort,
    },
    /// The answer came, and no end asks for it.
    #[error(
        "no earlier end of the signing of the zone {0} waits for --old-ds-is-gone. Run this again without \
         it"
    )]
    NoOldDs(ZoneId),
    /// The ledger has the word of the person, and not what became of its command.
    #[error(
        "nothing says any more what the command {0} did. Look at the zone with tadoru zone signing show, \
         and then send the change with an id of its own"
    )]
    NotKnown(CommandId),
    #[error(transparent)]
    Command(#[from] CommandError),
}

impl From<state::StoreError> for SignOnError {
    fn from(error: state::StoreError) -> Self {
        Self::Command(error.into())
    }
}

fn keys_of(algorithm: &str, is_split: bool) -> String {
    match is_split {
        true => format!("two keys of {algorithm}"),
        false => format!("one key of {algorithm}"),
    }
}

/// The way to use the file as it is, where one change is enough for that.
fn way_of_other_keys(
    has: SigningAlgorithm,
    is_algorithm: bool,
    (is_split, wants_split): (bool, bool),
) -> String {
    match (is_algorithm, is_split == wants_split) {
        (false, true) => format!("--algorithm {} uses this file. ", word_of(has)),
        (true, false) if wants_split => format!("{ONE_KEY}, and the zone uses this file. "),
        (true, false) => {
            String::from("With split_keys = true in its zone.toml the zone uses this file. ")
        }
        _ => String::new(),
    }
}

/// The way to the keys that the zone asks for. The server makes no RSA key.
const fn way_of_new_keys(wants: PolicyAlgorithm, wants_split: bool) -> &'static str {
    match (wants, wants_split) {
        (PolicyAlgorithm::RsaSha256, false) => "This server makes no RSA key, so import one",
        (PolicyAlgorithm::RsaSha256, true) => {
            "This server makes no RSA key, and an import brings one key"
        }
        _ => "--new-key makes what the zone asks for, and keeps this file under a retired name",
    }
}

/// The keys of a new file in `mode`, each one from `make`. The second one is made again while it has the key
/// tag of the first, because a DS record and a signature name a key by its tag.
pub(super) fn made_keys(
    mode: KeyMode,
    mut make: impl FnMut(KeyRole) -> Result<StoredKey, String>,
) -> Result<Vec<StoredKey>, String> {
    let tag_of = |key: &StoredKey| key.key().dnskey().key_tag();
    let first = match mode {
        KeyMode::Csk => return Ok(vec![make(KeyRole::Csk)?]),
        KeyMode::KskZsk => make(KeyRole::Ksk)?,
    };
    for _ in 0..MOST_KEYS_MADE {
        let second = make(KeyRole::Zsk)?;
        if tag_of(&second) != tag_of(&first) {
            return Ok(vec![first, second]);
        }
    }
    Err(RolloverError::TagTaken.to_string())
}

const fn policy_word(algorithm: PolicyAlgorithm) -> &'static str {
    match algorithm {
        PolicyAlgorithm::EcdsaP256Sha256 => word_of(SigningAlgorithm::EcdsaP256Sha256),
        PolicyAlgorithm::Ed25519 => word_of(SigningAlgorithm::Ed25519),
        PolicyAlgorithm::RsaSha256 => word_of(SigningAlgorithm::RsaSha256),
    }
}

/// A change that brings a zone its key, as its caller asks for it.
pub(super) struct Asked<'a> {
    pub(super) command: &'a Command,
    pub(super) by: &'a By,
    pub(super) zone: &'a ZoneId,
    /// What a repeat has to ask for too, for a change with a key.
    pub(super) question: (KeysKind, &'a str),
}

/// What the first look of a change says.
pub(super) enum Start<W> {
    /// The command is known, and this is its answer.
    Answered(Result<TurnedOn, SignOnError>),
    Goes(W),
}

/// The change that turns signing on, by what stands at the zone.
#[derive(Debug, Clone, PartialEq, Eq)]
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

/// What a look at the zone found.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Found {
    way: Way,
    /// The name whose signing ended before, with those ends, where the person answered for them.
    ends: Option<(Name<'static>, OpenEnds)>,
}

/// The key file that the change makes: one key, or a KSK and a ZSK.
#[derive(Debug, Clone, PartialEq, Eq)]
struct NewKey {
    /// The name that the key is for.
    apex: Name<'static>,
    algorithm: NewKeyAlgorithm,
    mode: KeyMode,
    /// The key file in place, which leaves.
    retires: Option<KeyFileId>,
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
        let mut words = format!(
            "signing on: algorithm {}, denial {}, signature days {}, new key {}",
            self.algorithm.map(policy_word).words(),
            self.denial.map(denial_word).words(),
            self.signature_days.words(),
            self.new_key,
        );
        if let Some(mark) = self.old_ds_is_gone {
            words.push_str(&format!("{GONE}{mark}"));
        }
        words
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
        if self.manager.live.is_none() {
            return Err(SignOnError::NeedsServer);
        }
        self.manager.turn_on(id, by, on, now)
    }
}

impl StoppedHandle<'_> {
    /// [`SigningHandle::turn_on`] with the server stopped, for a held name and a new key alone. The hold and
    /// the settings stay, and no signature is made. The caller holds the lock of the state root.
    ///
    /// # Errors
    ///
    /// [`SignOnError::NeedsServer`] for each name that is not held, and else as with the running server. A
    /// change that is left open goes on at the next start.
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
        if self.manager.live.is_some() {
            return Err(SignOnError::HasServer);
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
        let asked = Asked {
            command: &command,
            by,
            zone,
            question: (KeysKind::NewKey, &words),
        };
        let look = || self.way_on(on, by, &command.payload);
        let old_ds = |found: &Found| {
            let (apex, ends) = found.ends.clone()?;
            Some(OldDsGone {
                command: id.clone(),
                apex,
                mark: ends.mark,
                acting: by.2.clone(),
                audit: rand::random(),
                shown: bounded(&says_ends(&ends.rows)),
            })
        };
        let found = match self.starts(&asked, |locked| {
            let found = look()?;
            if found.way == Way::Nothing {
                // A repeat after the signing went off again would turn it on again.
                locked.keep_nothing_to_do(&asked, old_ds(&found).as_ref())?;
            }
            Ok(found)
        })? {
            Start::Answered(answer) => return answer,
            Start::Goes(found) => found,
        };
        let old_ds = old_ds(&found);
        let moved = RefCell::new(None);
        let same = || self.still(zone, &found, look(), &moved);
        let done = match &found.way {
            Way::Nothing => {
                return Ok(TurnedOn {
                    revision: None,
                    key: KeyOutcome::InPlaceBefore,
                    problem: None,
                });
            }
            Way::Settings(_) => self.in_turns(|guard, turn| {
                turn.says(says_of(zone, &words));
                old_ds.iter().cloned().for_each(|gone| turn.answers(gone));
                let tried = self.hold_asked_with(guard, &command, Again::Never);
                let mut tried =
                    tried.map_err(|error| self.right_or(&|| self.ask_again(&asked), error))?;
                self.ask_again(&asked)?;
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
                    old_ds,
                    asks: &|| self.ask_again(&asked),
                    judge: &mut |_| same(),
                    make: &mut |base| self.new_key(zone, key, base),
                };
                self.save_with_keys(&command, keys, now).map(drop)
            }
            Way::KeyAlone(key) => {
                let mut make = |base: &KeyBase<'_>| self.new_key(zone, key, base);
                let from = (key.retires, false, old_ds);
                self.key_alone(&asked, from, None, &mut || same(), &mut make)
            }
        };
        self.ends(&asked, done, moved)
    }

    /// The first look of the change that `asked` names: the right of the caller, the answer to a repeat, what
    /// the zone owes, and then `way`, which says what the change is by what stands at the zone.
    pub(super) fn starts<W>(
        &self,
        asked: &Asked<'_>,
        way: impl FnOnce(&Locked<'_>) -> Result<W, SignOnError>,
    ) -> Result<Start<W>, SignOnError> {
        let zone = asked.zone;
        let applying = self
            .hold_for(Purpose::Command)
            .map_err(CommandError::from)?;
        // A key alone changes no file, and it takes the same right as the settings.
        self.ask_right(asked)?;
        if let Some(answer) = self.turned_on(asked)? {
            return Ok(Start::Answered(answer));
        }
        self.has_no_answer_alone(asked)?;
        let locked = applying.locked();
        if let Some(command) = locked.owner().bar() {
            return Err(CommandError::NotSettled { command }.into());
        }
        if self.live.is_none() {
            let apex = self.declares(zone)?.declared.apex;
            locked.nothing_for_a_start(zone, &apex)?;
        }
        locked.settle_zone(zone)?;
        if locked.unsettled().of(zone).is_some() {
            return Err(SignOnError::NotSettled(zone.clone()));
        }
        way(&locked).map(Start::Goes)
    }

    /// Whether the caller can change the zone that `asked` names now. The caller holds the lock.
    fn ask_right(&self, asked: &Asked<'_>) -> Result<(), CommandError> {
        self.ask_names(asked.command)?;
        self.ask_zone_held(asked.by, asked.zone)
    }

    /// [`ConfigManager::ask_right`] at each later lock of the change, where the rights can also be too
    /// old. A change of another writer can give the zone a need for one more right.
    fn ask_again(&self, asked: &Asked<'_>) -> Result<(), CommandError> {
        in_time(&asked.command.authority)?;
        self.ask_right(asked)
    }

    /// The refusal of the right that `asks` asks for, or else `error`, with which the lock of a turn was
    /// not taken. That error can name another command or be an answer of before, so the right comes first.
    /// The age of the rights is left to `error`: a repeat has its answer with old ones too.
    pub(super) fn right_or(
        &self,
        asks: &dyn Fn() -> Result<(), CommandError>,
        error: CommandError,
    ) -> CommandError {
        let Ok(_applying) = self.hold_for(Purpose::Command) else {
            return error;
        };
        match asks() {
            Ok(()) | Err(CommandError::TooLate) => error,
            Err(refused) => refused,
        }
    }

    /// Refuses where `again` is not `way` any more. The change itself has room for the words of a refusal
    /// alone, so `moved` keeps why.
    pub(super) fn still<W: PartialEq>(
        &self,
        zone: &ZoneId,
        way: &W,
        again: Result<W, SignOnError>,
        moved: &RefCell<Option<SignOnError>>,
    ) -> Result<(), CommandError> {
        let why = match again {
            Ok(again) if again == *way => return Ok(()),
            Ok(_) => SignOnError::Moved(zone.clone()),
            Err(why) => why,
        };
        let words = why.to_string();
        *moved.borrow_mut() = Some(why);
        Err(self.not_on(zone, words))
    }

    /// The change of a key with no file of the configuration. `same` is asked in each turn.
    pub(super) fn key_alone(
        &self,
        asked: &Asked<'_>,
        (retires, is_alone, old_ds): (Option<KeyFileId>, bool, Option<OldDsGone>),
        first_write: Option<&FirstWrite>,
        same: &mut dyn FnMut() -> Result<(), CommandError>,
        make: &mut dyn FnMut(&KeyBase<'_>) -> Result<KeyFile, CommandError>,
    ) -> Result<(), CommandError> {
        let (kind, what) = asked.question;
        self.change_keys(NewKeys {
            command: asked.command.id.clone(),
            origin: asked.command.origin.clone(),
            acting: asked.command.acting.clone(),
            zone: asked.zone.clone(),
            kind,
            what,
            retires,
            rests_on: None,
            old_ds,
            is_alone,
            asks: &|| self.ask_again(asked),
            judge: &mut |_| same(),
            make,
            first_write,
        })
        .map(drop)
    }

    /// The answer to the change that `asked` names, after it ended with `done`.
    pub(super) fn ends(
        &self,
        asked: &Asked<'_>,
        done: Result<(), CommandError>,
        moved: RefCell<Option<SignOnError>>,
    ) -> Result<TurnedOn, SignOnError> {
        let command = &asked.command.id;
        if let Err(error) = done
            && !is_answer_of(&error, command)
        {
            return Err(moved.into_inner().unwrap_or(SignOnError::Command(error)));
        }
        self.turned_on(asked)?.unwrap_or_else(|| {
            Err(SignOnError::Command(CommandError::NotSettled {
                command: command.clone(),
            }))
        })
    }

    pub(super) fn not_on(&self, id: &ZoneId, why: String) -> CommandError {
        CommandError::Invalid(ConfigError::invalid(
            &self.roots.config.path.join(meta_of(id)),
            "signing",
            why,
        ))
    }

    /// The keys of `new`, each one active, in a file that starts from `base`.
    fn new_key(
        &self,
        id: &ZoneId,
        new: &NewKey,
        base: &KeyBase<'_>,
    ) -> Result<KeyFile, CommandError> {
        let make = |role| {
            StoredKey::generate(new.algorithm, role, RolloverState::Active)
                .map_err(|error| error.to_string())
        };
        let made = made_keys(new.mode, make).and_then(|keys| {
            KeyFile::new(
                base.revision,
                base.apex,
                new.algorithm.into(),
                new.mode,
                keys,
            )
            .map_err(|error| error.to_string())
        });
        made.map_err(|why| self.not_on(id, format!("has no new key, because none was made: {why}")))
    }

    /// The answer of the ledger to `asked`, or `None` for a new command.
    fn turned_on(
        &self,
        asked: &Asked<'_>,
    ) -> Result<Option<Result<TurnedOn, SignOnError>>, SignOnError> {
        let (command, zone) = (asked.command, asked.zone);
        let Some(row) = self.control.answer_of(&command.id, Again::Never)? else {
            return Ok(None);
        };
        self.ask_stored(&command.authority, &row, false)?;
        let keys = KeysRow::of(&row);
        let is_own = match &keys {
            Some(keys) => keys.zone == zone.as_str() && (keys.kind, &*keys.what) == asked.question,
            None => match row.revision {
                // The settings alone, or a change that failed before it had its key.
                Some(_) => {
                    asked.question.0 == KeysKind::NewKey
                        && row.summary == says_of(zone, asked.question.1)
                }
                None => row.summary == says_in_place(zone, asked.question.1),
            },
        };
        if !is_own {
            let why = "is not changed: this command id names another command. Send the change with an \
                       id of its own";
            return Ok(Some(Err(self.not_on(zone, String::from(why)).into())));
        }
        Ok(Some(answer(row, keys, zone)))
    }

    /// Refuses where the audit has a row of the command of `asked` and the ledger has none. A cut leaves
    /// that between the word of a person that an old DS record is gone and a change with nothing to do.
    fn has_no_answer_alone(&self, asked: &Asked<'_>) -> Result<(), SignOnError> {
        let command = &asked.command.id;
        let Some(row) = self.control.signing_override(command)? else {
            return Ok(());
        };
        if row.asked != OverrideWay::Resume {
            let why = "is not changed: this command id names an override. Send the change with an id of \
                       its own";
            return Err(self.not_on(asked.zone, String::from(why)).into());
        }
        // Its own words have the mark, which is of the ends of one name.
        if mark_in(asked.question.1) != Some(self.control.mark_of_resume(&row)?) {
            let why = "is not changed: this command id names another command. Send the change with an \
                       id of its own";
            return Err(self.not_on(asked.zone, String::from(why)).into());
        }
        Err(match row.state {
            AuditState::Received => CommandError::NotSettled {
                command: command.clone(),
            }
            .into(),
            AuditState::Failed => CommandError::AlreadyFailed {
                id: command.clone(),
                problem: row.result.unwrap_or_default(),
            }
            .into(),
            AuditState::Applied | AuditState::Unknown => SignOnError::NotKnown(command.clone()),
        })
    }

    /// The ends of the signing of the name `apex` for which `on` has the word of the person, or `None`
    /// where the name has none. `by` is asked in each turn, so an account that lost the role since its last
    /// read gives no such word, and one at its bound gives no more.
    ///
    /// # Errors
    ///
    /// The refusal that asks for this word, and the one of a word that nothing asks for.
    fn ends_of(
        &self,
        on: &SignOn,
        apex: &Name<'static>,
        by: &By,
    ) -> Result<Option<(Name<'static>, OpenEnds)>, SignOnError> {
        let Some(ends) = self.control.open_ends(&apex_key(apex))? else {
            return on.has_no_word().map(|()| None);
        };
        let way = match on.old_ds_is_gone {
            _ if !by.1.allows(&Touched::AdminOnly { needs: Word::Role }) => OldDsWay::AskAnAdmin,
            Some(mark) if mark == ends.mark => {
                let apex = apex.clone();
                return match self.next_resume(by, &apex)? {
                    Some(next) => Err(SignOnError::TooMany { apex, next }),
                    None => Ok(Some((apex, ends))),
                };
            }
            Some(_) => OldDsWay::AnswerAgain,
            None => OldDsWay::Answer,
        };
        Err(SignOnError::OldDs {
            zone: on.zone.clone(),
            apex: apex.clone(),
            ends,
            way,
        })
    }

    /// Which change turns the signing of the zone of `on` on now for `by`, where `payload` holds its
    /// settings. The caller holds the lock of the applier.
    fn way_on(&self, on: &SignOn, by: &By, payload: &Payload) -> Result<Found, SignOnError> {
        let no_ends = |way| Found { way, ends: None };
        let id = &on.zone;
        let now = self.declares(id)?;
        let has = &now.declared;
        let meta = on.meta();
        let mut edited = now.text.clone();
        for edit in on.edits() {
            edited = crate::command::edit_text(&meta, &edited, &edit)?;
        }
        // A setting that says the default is not one that is not there, though the policy is the same.
        let has_settings = edited == now.text;
        let policy = self.declared_in(id, &edited)?.policy;
        let policy = policy.ok_or(SignOnError::NotOpen)?;
        let Stands {
            is_held,
            served_key,
            place,
            files,
        } = self.stands(id, &now, payload)?;
        let apex = &has.apex;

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
            on.has_no_word()?;
            let key = on.makes((apex, &policy), &place, true)?;
            return Ok(no_ends(Way::KeyAlone(key)));
        }
        if self.live.is_none() {
            return Err(SignOnError::NeedsServer);
        }
        if self.protected().was_served_signed(apex) {
            let InPlace::Reads(reads, _) = place else {
                return Err(SignOnError::OtherKeyFile(id.clone()));
            };
            if served_key != Some(reads.identity) {
                return Err(SignOnError::OtherKeyFile(id.clone()));
            }
            if on.new_key {
                return Err(SignOnError::IsSigned(id.clone()));
            }
            on.has_no_word()?;
            return Ok(no_ends(match has_settings {
                true => Way::Nothing,
                false => Way::Settings(reads.identity),
            }));
        }
        // The zone serves, so its records are not ahead of its last serial.
        if let Some(short) = self.serials_short(apex, None) {
            let (zone, apex) = (id.clone(), apex.clone());
            return Err(SignOnError::NoSerialRoom { zone, apex, short });
        }
        let ends = self.ends_of(on, apex, by)?;
        let found = |way| Found { way, ends };
        match &place {
            InPlace::Reads(reads, _) if !on.new_key && reads.agrees(&policy) => {
                return Ok(found(match has_settings {
                    true => Way::Nothing,
                    false => Way::Settings(reads.identity),
                }));
            }
            InPlace::Reads(reads, _) if !on.new_key => {
                return Err(SignOnError::OtherKeys {
                    zone: id.clone(),
                    has: reads.algorithm,
                    is_split: reads.mode != KeyMode::Csk,
                    wants: policy.algorithm(),
                    wants_split: policy.split_keys(),
                });
            }
            // For an RSA key the way out is an import, which `makes` says.
            InPlace::Damaged(fault, identity)
                if !on.new_key && policy.algorithm() != PolicyAlgorithm::RsaSha256 =>
            {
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
        let key = on.makes((apex, &policy), &place, false)?;
        Ok(found(match has_settings {
            true => Way::KeyAlone(key),
            false => Way::Both(key),
        }))
    }
}

impl Locked<'_> {
    /// Record that the change which `asked` names has nothing to do, with the word `gone` of the person
    /// where the zone waits for that alone. The word goes in first, so no cut leaves the command as done
    /// and the word nowhere. It counts once the command has its row.
    fn keep_nothing_to_do(
        &self,
        asked: &Asked<'_>,
        gone: Option<&OldDsGone>,
    ) -> Result<(), SignOnError> {
        let Some(gone) = gone else {
            return Ok(self.keep_unchanged(asked)?);
        };
        self.ask_again(asked)?;
        let now = UnixSeconds::new(self.wall_now());
        let kept = self.keep_answer(gone, now).map_err(SignOnError::from);
        hooks::crash_before_in_tests(hooks::CrashBefore::Rows);
        let kept = kept.and_then(|()| Ok(self.keep_unchanged(asked)?));
        hooks::crash_before_in_tests(hooks::CrashBefore::Mark);
        self.end_answer(&gone.command, now);
        kept?;
        if let Some(live) = &self.live {
            // The renewal of the zone waits for a change, and a publication wakes it.
            live.publish_zones(Arc::clone(&live.snapshot().zones), |_| ());
        }
        Ok(())
    }
}

impl SignOn {
    /// Refuses the word that an old DS record is gone, where nothing asks for it.
    fn has_no_word(&self) -> Result<(), SignOnError> {
        match self.old_ds_is_gone {
            None => Ok(()),
            Some(_) => Err(SignOnError::NoOldDs(self.zone.clone())),
        }
    }

    /// The key to make for `policy`, where `place` leaves.
    fn makes(
        &self,
        (apex, policy): (&Name<'static>, &SigningPolicy),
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
            PolicyAlgorithm::RsaSha256 if policy.split_keys() => {
                return Err(SignOnError::NoRsaPair(zone()));
            }
            PolicyAlgorithm::RsaSha256 => return Err(SignOnError::NoRsaKey(zone())),
        };
        let retires = place.identity();
        if (is_held || retires.is_some()) && !self.may_replace {
            return Err(SignOnError::NeedsAdmin(zone()));
        }
        Ok(NewKey {
            apex: apex.clone(),
            algorithm,
            mode: match policy.split_keys() {
                true => KeyMode::KskZsk,
                false => KeyMode::Csk,
            },
            retires,
        })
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
