//! What a person has to know of the signing of one zone: its keys, the DS records for the parent,
//! what serves, and what needs a look. It writes nothing, signs nothing and asks no clock.

use std::time::Instant;

use dns_proto::{Dnskey, Ds, Name, Serial};
use signer::{DsError, KeyFile, KeyFileError, KeyRole, RolloverState, SigningAlgorithm};
use state::SigningHold;
use tadoru_core::Clock;
use zone::sign::Covered;
use zone::{Origin, ZoneId};

use super::ds_gone::{LookRoute, NotYet};
use super::guard::{
    Cause, Kind, Named, STOP_HELD, STOP_LOST, STOP_OWED, STOP_UNSIGNED, kind_of, meta_of,
};
use super::key_read::Reads;
use super::rollover::RolloverShown;
use super::rollover::shown::rollover_shown;
use super::start::STOP_FILES;
use crate::command::applying::{Locked, Purpose};
use crate::command::handles::SigningHandle;
use crate::command::stopped::export::opened_to_read;
use crate::command::zone_files::freeze;
use crate::command::{ConfigManager, KeyFileFault, KeyFiles, RetiredFiles};

mod first_ds;

pub use first_ds::{DsState, DsTimes, DsWait};

/// The signing of one zone. It has the public part of each key and nothing else of a key file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SigningShown {
    pub apex: Name<'static>,
    pub state: ShownState,
    /// The keys of `keys.toml`, in the order of the file. It is empty where no file is there, and
    /// where `key_fault` says why the file gives none.
    pub keys: Vec<PublicKey>,
    pub key_fault: Option<KeyFileFault>,
    /// The DS record of each key that the parent can name. More than one is there only while such a
    /// key changes, and then each one waits.
    pub ds: Vec<(Ds<'static>, DsState)>,
    /// The hold of the name. With [`SignWarning::FactsUnknown`], `None` does not say that none is there.
    pub hold: Option<SigningHold>,
    /// The served serial and the one of the source, where a signed version serves.
    pub serials: Option<(Serial, Serial)>,
    /// The retired key files, or why nothing lists them.
    pub retired: Result<RetiredFiles, KeyFileFault>,
    pub warnings: Vec<SignWarning>,
    /// The identity of the key file, to compare it with what a look was about. No answer has it.
    pub key_file: Option<[u8; 32]>,
    /// Which parent the looks ask. `None` for a zone that is no primary, and with the server stopped.
    pub parent_kind: Option<ParentKind>,
    /// What `[signing]` of the `zone.toml` says, with each default filled in, also where it does not
    /// ask for a signature. `None` for a zone that is no primary, and where the text does not read.
    pub declared: Option<zone::SigningPolicy>,
    /// Where the end of the signing stands, for a signed zone with the server running.
    pub stop_wait: Option<StopWait>,
    /// The rollover that the key file is in, `None` where none runs.
    pub rollover: Option<RolloverShown>,
}

/// Which parent a name has for the looks of the server.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParentKind {
    /// They ask the parent in the public tree.
    Public,
    /// A name of local use, which has no parent to ask.
    LocalUse,
    /// A `[[forward]]` or a stub covers the name or its parent, so they ask nobody.
    Routed,
}

/// Where a change that ends the signing of a zone stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StopWait {
    pub reason: StopReason,
    /// How far the wait is, in whole seconds, where a row of this signing says it.
    pub times: Option<DsTimes>,
}

/// What a change that ends the signing meets now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StopReason {
    /// The wait is over, and the looks permit it at this moment.
    Over,
    /// No wait of this signing stands.
    NotSeen,
    Running,
    /// The wait is not whole, and no time counts now.
    Standing,
    ParentRouted,
    /// The last look did not show that the parent has no DS record.
    NotLast,
    /// The last look is too old.
    OldLook,
    /// A look saw a DS record again.
    SeenAgain,
    /// The clock lets no wait end.
    Clock,
    FactsUnknown,
    /// A name of local use, which the looks do not judge.
    LocalUse,
    /// The zone is frozen, which is refused before the looks are asked.
    Frozen,
}

/// The public part of a key and its place in a rollover.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicKey {
    pub dnskey: Dnskey<'static>,
    pub algorithm: SigningAlgorithm,
    pub role: KeyRole,
    pub state: RolloverState,
}

impl PublicKey {
    /// The name of the algorithm, in lower case.
    pub const fn algorithm_word(&self) -> &'static str {
        word_of(self.algorithm)
    }

    pub const fn role_word(&self) -> &'static str {
        role_word(self.role)
    }

    /// Whether it signs the DNSKEY set.
    pub const fn signs_keys(&self) -> bool {
        signer::signs(self.role, self.state, Covered::Keys)
    }

    /// Whether it signs each other set of the zone.
    pub const fn signs_rest(&self) -> bool {
        signer::signs(self.role, self.state, Covered::Rest)
    }

    pub const fn state_word(&self) -> &'static str {
        match self.state {
            RolloverState::Incoming => "incoming",
            RolloverState::Active => "active",
            RolloverState::Outgoing => "outgoing",
        }
    }
}

/// The word of `role` in an answer.
pub(super) const fn role_word(role: KeyRole) -> &'static str {
    match role {
        KeyRole::Csk => "csk",
        KeyRole::Ksk => "ksk",
        KeyRole::Zsk => "zsk",
    }
}

/// The word of `algorithm` in a `zone.toml` and in an answer.
pub(super) const fn word_of(algorithm: SigningAlgorithm) -> &'static str {
    match algorithm {
        SigningAlgorithm::RsaSha256 => "rsasha256",
        SigningAlgorithm::EcdsaP256Sha256 => "ecdsap256sha256",
        SigningAlgorithm::Ed25519 => "ed25519",
    }
}

/// What a fault says of the key file, with no name of a file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyFaultKind {
    /// A step of the read failed, so nothing is known of the file.
    Unreadable,
    /// The file or its directory has the wrong kind, owner, mode or name. It is not read.
    Refused,
    /// The octets are not those of a key file.
    Damaged,
    /// A build that is later than this one wrote it.
    LaterForm,
    /// It is the key file of another zone.
    OtherZone,
}

impl KeyFaultKind {
    pub const fn of(fault: KeyFileFault) -> Self {
        match fault {
            KeyFileFault::Refused(_) | KeyFileFault::Linked | KeyFileFault::Spelling => {
                Self::Refused
            }
            KeyFileFault::Content(error) => match error {
                KeyFileError::Version => Self::LaterForm,
                KeyFileError::OtherApex => Self::OtherZone,
                // A good key can fail to load too.
                KeyFileError::Unread(_) | KeyFileError::Key(_) => Self::Unreadable,
                KeyFileError::TooLarge
                | KeyFileError::NotTheForm
                | KeyFileError::Set(_)
                | KeyFileError::Tag => Self::Damaged,
            },
            KeyFileFault::Step { .. }
            | KeyFileFault::Other
            | KeyFileFault::NameTaken
            | KeyFileFault::NextThere
            | KeyFileFault::TooManyNames
            | KeyFileFault::LastRevision => Self::Unreadable,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ShownState {
    /// The zone asks for no signature and has no key that reads.
    NotSigned,
    /// The key is in its place, and the zone asks for no signature.
    KeyReady,
    /// The zone asks for a signature and serves none, with the reason.
    Waits(String),
    /// The zone asks for no signature and answers nothing, with the reason.
    Stopped(String),
    Signed,
    /// The name is held, whatever else is true of the zone.
    Held,
}

impl ShownState {
    /// Which stop the zone has, where it waits or is stopped. The words of the state can name a key
    /// file, and this names none.
    pub fn stop(&self) -> Option<SigningStop> {
        match self {
            Self::Waits(reason) | Self::Stopped(reason) => Some(SigningStop::of(reason)),
            Self::NotSigned | Self::KeyReady | Self::Signed | Self::Held => None,
        }
    }
}

/// Why a zone gives no signed answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SigningStop {
    /// The name is held.
    Held,
    /// The name was served signed, and no signed zone is there now.
    SignedBefore,
    /// The facts of the signing are lost.
    Lost,
    /// A step of the signing did not end.
    Owed,
    /// A file of a signed version stops the zone.
    Files,
    /// The zone asks for a signature, and none was made yet.
    WaitsForSignature,
    /// No set of this process has the zone, as with the server stopped.
    NotServed,
    /// A stop that is not one of the signing.
    Other,
}

impl SigningStop {
    /// The words of a stop for the lost facts, for who cannot view every zone.
    const LOST_IN_GENERAL: &str = "signing-lost: the facts of the signing are lost, so no primary \
         zone gives an answer. An account that can view every zone reads why, and the log of the \
         server has the reason";

    /// The words of a stop for a file of a signed version, for who cannot view every zone.
    const FILES_IN_GENERAL: &str = "signing-files: a file of a signed version stops the zone. An \
         account that can view every zone reads why, and the log of the server has the reason";

    /// The words in place of `reason`, why a zone is stopped, for who cannot view every zone, or `None`
    /// where the reason is about that zone alone. The stop for the lost facts is one of each primary,
    /// and its words name the key file of any zone. The words of a stop for a file can have a path of
    /// the server, or a count over every zone. The cause of each stop in `reason` decides it, also where
    /// another stop comes first.
    #[must_use]
    pub fn in_place_of(reason: &str) -> Option<&'static str> {
        let has =
            |cause| crate::command::witness::stops_in(reason).any(|stop| Self::of(stop) == cause);
        match (has(Self::Lost), has(Self::Files)) {
            (true, _) => Some(Self::LOST_IN_GENERAL),
            (false, true) => Some(Self::FILES_IN_GENERAL),
            (false, false) => None,
        }
    }

    /// The stop that `reason` of a zone or of a withheld name says.
    #[must_use]
    pub fn of(reason: &str) -> Self {
        match reason {
            zone::Zone::WAITS_FOR_SIGNATURE => return Self::WaitsForSignature,
            NOT_SERVED => return Self::NotServed,
            _ => {}
        }
        match reason.split(':').next() {
            Some(STOP_HELD) => Self::Held,
            Some(STOP_UNSIGNED) => Self::SignedBefore,
            Some(STOP_LOST) => Self::Lost,
            Some(STOP_OWED) => Self::Owed,
            Some(STOP_FILES) => Self::Files,
            _ => Self::Other,
        }
    }
}

/// What does not stop the signing and needs a look.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignWarning {
    /// Nothing says which names were served signed or are held, so this one can be.
    FactsUnknown,
    /// The host has no proof of its time and no person resumed the clock since the start, so no wait
    /// ends before one does.
    NoProofOfTime,
    /// With no contact, a secondary can serve signatures that ended. Both are in seconds.
    ExpireTooLong { expire: u32, at_most: u32 },
    /// A retired key file stays on the disk with no end, and no backup has it.
    RetiredKeys,
    /// The key file is not there or is not the one that signed last, so no new version is made.
    OtherKeyFile,
    /// The table of the zone asks for other keys than its key file has, so no new version is made.
    OtherPolicy,
}

/// Why the signing of a zone is not shown.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ShowError {
    #[error("nothing says which name the zone {zone} has: {problem}")]
    NoZone { zone: ZoneId, problem: String },
    #[error("the key files are not open")]
    NotOpen,
    #[error("the server is stopping")]
    Stopping,
    /// The time of the read was over before it had the lock, so it looked at nothing.
    #[error("a change held the zones for longer than the time of the read")]
    Late,
    /// With the server stopped, the state root does not open to read alone, or the next start has
    /// something to decide first.
    #[error("{0}")]
    NotReadable(String),
    #[error(transparent)]
    Ds(#[from] DsError),
}

/// The reason of a zone that asks for a signature and that no set of this process holds.
const NOT_SERVED: &str = "the server does not serve the zone now";

/// What the zone is, apart from its keys.
struct Facts {
    apex: Name<'static>,
    policy: Option<zone::SigningPolicy>,
    kind: Kind,
    /// `None` where no set of this process holds the zone.
    served: Option<Served>,
}

struct Served {
    stopped: Option<String>,
    is_signed: bool,
    serials: (Serial, Serial),
    expire: u32,
}

impl SigningHandle<'_> {
    /// The signing of the zone `id`, where `gate` is what the server knows of its time. With the
    /// server stopped, the generations say the name of the zone, and the caller holds the lock of
    /// the state root.
    ///
    /// It waits for the lock of the applier, and holds it while it reads. So no change of keys is
    /// between its two renames, and the keys, the hold and the state are of one moment. Where it gets
    /// the lock after `until`, nobody waits for the answer any more, so it reads no file.
    ///
    /// A secondary and a catalog zone are not signed, and no key file of one is read. The hold of the
    /// name, a stop with a cause of the signing and the count of its retired key files are still shown.
    ///
    /// # Errors
    ///
    /// [`ShowError`]. Key files that do not open, read or list are none, because the rest of the answer
    /// says what a person needs then.
    pub fn shown(
        &self,
        id: &ZoneId,
        gate: Clock,
        until: Option<Instant>,
    ) -> Result<SigningShown, ShowError> {
        let applying = self
            .manager
            .hold_for(Purpose::Read)
            .map_err(|_| ShowError::Stopping)?;
        if until.is_some_and(|until| Instant::now() >= until) {
            return Err(ShowError::Late);
        }
        let facts = self.manager.facts_of(id)?;
        let open = self.manager.key_files.as_ref().ok_or(ShowError::NotOpen)?;
        let has_keys = facts.kind == Kind::Primary;
        let (read, retired) = match open() {
            Ok(files) => (
                has_keys.then(|| files.read(id, &facts.apex)),
                files.retired(id),
            ),
            Err(fault) => (has_keys.then_some(Err(fault)), Err(fault)),
        };
        let (file, key_fault) = match read.unwrap_or(Ok(None)) {
            Ok(file) => (file, None),
            Err(fault) => (None, Some(fault)),
        };
        let protected = self.manager.protected_if_known();
        let is_known = protected
            .as_ref()
            .is_some_and(|names| names.knows_each_name());
        let protected_key = protected
            .as_ref()
            .and_then(|names| names.served_key(&facts.apex));
        // A hold that the store did not take has no row, and the name is held all the same.
        let is_held = protected
            .as_ref()
            .is_some_and(|names| names.is_held(&facts.apex));
        let protected_cause = protected
            .as_ref()
            .and_then(|names| names.cause(&facts.apex));
        let hold = protected.and_then(|names| names.hold(&facts.apex));
        let keys = file.as_ref().map(KeyFile::keys).unwrap_or_default();
        // Nothing of a file that does not read says that it is another one, and the fault has a field
        // of its own.
        let signed = protected_key.filter(|_| key_fault.is_none() && facts.policy.is_some());
        let is_own = signed.map(|key| file.as_ref().map(KeyFile::identity) == Some(key));
        let is_other = is_own == Some(false);
        // The table is wrong only where the keys are those that signed last.
        let differs = file.as_ref().zip(facts.policy.as_ref());
        let differs = is_own == Some(true)
            && differs.is_some_and(|(file, policy)| !Reads::of(file).agrees(policy));
        let state = state_of(&facts, is_held, !keys.is_empty());
        let rows = file.as_ref().and_then(|_| self.manager.signing_rows());
        let rows = rows.filter(|rows| is_known && rows.lost.is_none());
        let is_signed = state == ShownState::Signed;
        let is_frozen = matches!(applying.locked().files_held(id), freeze::Held::Frozen(_));
        let rollover = rollover_shown(
            file.as_ref(),
            &facts.apex,
            rows.as_deref(),
            (is_signed, is_frozen),
        );
        let ds_state = match (&file, &state) {
            _ if !is_known => DsState::Wait(DsWait::FactsUnknown),
            (Some(file), ShownState::Signed) => match &rows {
                Some(rows) => {
                    let is_routed = self.manager.routes_the_parent_of(&facts.apex);
                    first_ds::stored(file, &facts.apex, rows, is_routed)
                }
                None => DsState::Wait(DsWait::FactsUnknown),
            },
            _ => DsState::Wait(DsWait::NotServed),
        };
        let parent_kind = self
            .manager
            .live
            .as_ref()
            .filter(|_| has_keys)
            .map(|live| ParentKind::of(LookRoute::of(&live.snapshot(), &facts.apex)));
        // The names for which a change asks the looks: a signed zone whose name was served or is
        // held, with a server that runs.
        let cause = protected_cause.filter(|cause| matches!(cause, Cause::Served | Cause::Held));
        let stop_wait = (cause.is_some() && facts.policy.is_some() && parent_kind.is_some())
            .then(|| applying.locked().stop_stands(id, &facts.apex));
        let ds = keys
            .iter()
            .filter(|key| key.can_have_a_ds())
            .map(|key| Ok((key.key().ds(&facts.apex)?, ds_state)))
            .collect::<Result<_, DsError>>()?;
        let served = facts.served.as_ref();
        Ok(SigningShown {
            serials: served
                .filter(|served| served.is_signed && served.stopped.is_none())
                .map(|served| served.serials),
            keys: keys
                .iter()
                .map(|key| PublicKey {
                    dnskey: key.key().dnskey().clone(),
                    algorithm: key.key().algorithm(),
                    role: key.key().role(),
                    state: key.state(),
                })
                .collect(),
            warnings: warnings(&facts, is_known, &retired, self.manager.lacks_time(gate))
                .into_iter()
                .chain(is_other.then_some(SignWarning::OtherKeyFile))
                .chain(differs.then_some(SignWarning::OtherPolicy))
                .collect(),
            apex: facts.apex,
            key_file: file.as_ref().map(|file| *file.identity().octets()),
            state,
            key_fault,
            ds,
            hold,
            retired,
            parent_kind,
            declared: has_keys.then(|| self.manager.declared_values(id)).flatten(),
            stop_wait,
            rollover,
        })
    }
}

/// The signing of the zone `id` with no server, from the files of `roots` alone. `lock` is the lock of
/// the state root, which the caller holds, and `open` opens the key files. It changes nothing: the
/// ledger opens to read alone, and no directory of an interrupted stage is swept. The files say nothing
/// of a time client, so the answer has no warning about the time.
///
/// # Errors
///
/// As [`SigningHandle::shown`], and [`ShowError::NotReadable`].
pub fn shown_with_no_server(
    roots: &crate::Roots,
    id: &ZoneId,
    lock: &state::Owner,
    open: impl Fn() -> Result<Box<dyn KeyFiles>, KeyFileFault> + Send + Sync + 'static,
) -> Result<SigningShown, ShowError> {
    let words = ("the signing of the zone is", "run this again");
    let manager = opened_to_read(roots, lock, words, open)
        .map_err(|error| ShowError::NotReadable(error.to_string()))?
        .map(|(manager, _)| manager)
        .ok_or_else(|| ShowError::NoZone {
            zone: id.clone(),
            problem: String::from("nothing has been adopted yet"),
        })?;
    let signing = manager.zones().signing();
    signing.shown(id, Clock::Unconfirmed, None)
}

impl ParentKind {
    pub(super) const fn of(route: LookRoute) -> Self {
        match route {
            LookRoute::Ask => Self::Public,
            LookRoute::LocalUse => Self::LocalUse,
            LookRoute::Routed => Self::Routed,
        }
    }
}

impl Locked<'_> {
    /// [`StopWait`] of the zone `id` at `apex`: a freeze first, and then what the looks judge.
    fn stop_stands(&self, id: &ZoneId, apex: &Name<'_>) -> StopWait {
        let (judged, times) = self.stop_wait(id, apex);
        let frozen = matches!(self.files_held(id), freeze::Held::Frozen(_));
        let reason = match judged {
            _ if frozen => StopReason::Frozen,
            Ok(()) => StopReason::Over,
            Err(NotYet::NotSeen) => StopReason::NotSeen,
            Err(NotYet::Runs(_)) => StopReason::Running,
            Err(NotYet::Stands(_)) => StopReason::Standing,
            Err(NotYet::Routed) => StopReason::ParentRouted,
            Err(NotYet::NotLast) => StopReason::NotLast,
            Err(NotYet::Old) => StopReason::OldLook,
            Err(NotYet::SeenAgain) => StopReason::SeenAgain,
            Err(NotYet::Clock) => StopReason::Clock,
            Err(NotYet::NotRead) => StopReason::FactsUnknown,
            Err(NotYet::Unconfirmed) => StopReason::LocalUse,
        };
        StopWait {
            reason,
            times: times.map(|times| DsTimes {
                proved: times.proved.as_secs(),
                needed: times.needed.as_secs(),
            }),
        }
    }
}

impl ConfigManager {
    /// Whether no time client set the clock, by `gate`, and no person resumed it in this run. It reads
    /// what the clock said last and takes no lock.
    fn lacks_time(&self, gate: Clock) -> bool {
        let is_resumed = || {
            let clock = self.signing_clock.get();
            clock.is_some_and(|clock| clock.snapshot().resumed)
        };
        gate == Clock::Assumed && !is_resumed()
    }

    /// What the running `zone.toml` of `id` would sign with, or `None` where it does not read.
    fn declared_values(&self, id: &ZoneId) -> Option<zone::SigningPolicy> {
        let revision = self.generations.current().ok().flatten()?;
        let path = meta_of(id);
        let text = self.running_text(revision, &path)?;
        let path = self.roots.config.path.join(path);
        settings::zones::signing_values_in(&text, &path).ok()
    }
}

fn state_of(facts: &Facts, is_held: bool, has_key: bool) -> ShownState {
    if is_held {
        return ShownState::Held;
    }
    let stopped = facts
        .served
        .as_ref()
        .and_then(|served| served.stopped.clone());
    if facts.kind != Kind::Primary {
        // Its own stop, such as that of a missing copy, can come first in the reason.
        let of_signing = stopped.as_deref().and_then(|reason| {
            crate::command::witness::stops_in(reason)
                .find(|stop| SigningStop::of(stop) != SigningStop::Other)
        });
        return of_signing.map_or(ShownState::NotSigned, |stop| {
            ShownState::Stopped(stop.to_owned())
        });
    }
    if facts.policy.is_none() {
        return match (stopped, has_key) {
            (Some(reason), _) => ShownState::Stopped(reason),
            (None, true) => ShownState::KeyReady,
            (None, false) => ShownState::NotSigned,
        };
    }
    match (&facts.served, stopped) {
        (None, _) => ShownState::Waits(NOT_SERVED.to_owned()),
        (Some(_), Some(reason)) => ShownState::Waits(reason),
        (Some(_), None) => ShownState::Signed,
    }
}

fn warnings(
    facts: &Facts,
    is_known: bool,
    retired: &Result<RetiredFiles, KeyFileFault>,
    lacks_time: bool,
) -> Vec<SignWarning> {
    let mut warnings = Vec::new();
    if !is_known {
        warnings.push(SignWarning::FactsUnknown);
    }
    if lacks_time {
        warnings.push(SignWarning::NoProofOfTime);
    }
    if let (Some(policy), Some(served)) = (&facts.policy, &facts.served)
        && let Some(LongExpire { expire, at_most }) =
            LongExpire::of(served.expire, policy.signature_days())
    {
        warnings.push(SignWarning::ExpireTooLong { expire, at_most });
    }
    if retired.as_ref().is_ok_and(|retired| retired.total > 0) {
        warnings.push(SignWarning::RetiredKeys);
    }
    warnings
}

/// An EXPIRE with which a secondary can keep its copy after a signature of it ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LongExpire {
    pub expire: u32,
    /// The longest EXPIRE, in seconds, with which a secondary drops its copy before a signature of it
    /// ends. A renewal comes at half the life of a signature, and one day is for its retries and the
    /// lag of the secondary.
    pub at_most: u32,
}

impl LongExpire {
    /// `None` where `expire` is short enough for a policy of `signature_days`.
    pub(super) fn of(expire: u32, signature_days: u16) -> Option<Self> {
        const DAY: u32 = 86_400;
        let at_most = (u32::from(signature_days) * DAY / 2).saturating_sub(DAY);
        (expire > at_most).then_some(Self { expire, at_most })
    }
}

impl ConfigManager {
    /// The zone `id` as this process serves it, else as the generations name it: the running one
    /// alone where a server runs, because a zone that only an older one holds was deleted.
    fn facts_of(&self, id: &ZoneId) -> Result<Facts, ShowError> {
        let snapshot = self.live.as_ref().map(|live| live.snapshot());
        let served = snapshot.as_ref().and_then(|snapshot| {
            let mut zones = snapshot.zones.iter();
            zones.find(|zone| zone.origin() == Origin::Operator && zone.id() == id)
        });
        if let Some(zone) = served {
            return Ok(Facts {
                apex: zone.apex().clone(),
                policy: zone.overrides().signing().cloned(),
                kind: kind_of(zone),
                served: Some(Served {
                    stopped: zone.stopped().map(str::to_owned),
                    is_signed: zone.signed().is_some(),
                    serials: (zone.served_soa().serial, zone.soa().serial),
                    expire: zone.soa().expire,
                }),
            });
        }
        let no_zone = |problem| ShowError::NoZone {
            zone: id.clone(),
            problem,
        };
        let said = match snapshot.is_some() {
            true => self.said_now(id),
            false => self.said_name(id),
        };
        let Named {
            apex, policy, kind, ..
        } = said.map_err(no_zone)?;
        if kind == Kind::NoRecords {
            return Err(no_zone(String::from(
                "it is a stub zone or a local root, which has no records to sign",
            )));
        }
        Ok(Facts {
            apex,
            policy,
            kind,
            served: None,
        })
    }
}

// The tests make their keys with `key_file_for_tests`, which a release build has not.
#[cfg(all(test, debug_assertions))]
#[allow(clippy::unwrap_used)]
mod tests;
