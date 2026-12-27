//! The change of the key that signs a zone, which the server makes on its own: when it is due, its
//! start and its two later steps, and what stops a step of it.
//!
//! Each step is one change of the key file with the version that it signs. The step stands in the key
//! file alone, so a crash leaves it done or not done. A start takes nothing away, so it needs no look at
//! the servers. Each later step needs one, and a wait that is over.

use std::cell::Cell;
use std::sync::Arc;
use std::time::Duration;

use dns_proto::Serial;
use signer::{
    ClockSays, KeyFile, KeyFileId, KeyRole, Lengths, NewKeyAlgorithm, NewKeyOrigin, NextStep,
    ParentSeen, RolloverError, RolloverFacts, RolloverStage, RolloverState, RolloverStep,
    SeenServers, SigningAlgorithm, StepIdentity, StoredKey, Waited, ZoneSeen,
};
use state::{KeysKind, RestsOn, ServedSigned, SigningWait, WaitKind};
use tadoru_core::{Acting, ChangeOrigin, CommandId, UnixSeconds};
use zone::{Zone, ZoneId};
use zone_store::zone_clock::{Ask, SharedClock, WaitLook};

use self::seen::{HeldMarks, OldSeen};
use super::guard::meta_of;
use super::keys::NewKeys;
use super::renew::{End, NotRenewed, refused, shared};
use super::renewals::is_free;
use crate::command::handles::SigningHandle;
use crate::command::witness::apex_key;
use crate::command::{CommandError, ConfigManager};

pub(in crate::command) mod seen;

const DAY: i64 = 24 * 60 * 60;
/// How old the look at the servers can be at the decision of a step. A server that went back to an
/// older version since is not seen, so the time is short beside each wait.
const LOOK_LASTS: Duration = Duration::from_secs(60 * 60);
/// How many keys a start makes until one has a key tag that no key of the zone has.
const MOST_KEYS_MADE: usize = 8;

/// Why a step of a rollover was not taken. The zone goes on with the keys that it has.
#[derive(Debug, thiserror::Error)]
pub enum NotRolled {
    /// It is held, stopped, frozen, turned off or not served signed, or a change of its signing did
    /// not end.
    #[error("the zone is not free for a change of its keys")]
    NotFree,
    /// The days of its key did not go by, or nothing says when it came.
    #[error("the key that signs the zone is not due")]
    NotDue,
    #[error("a rollover of the zone runs already")]
    Runs,
    #[error("the first DS of the zone is not ready")]
    DsNotReady,
    #[error("the key that signs the zone is due, and an RSA key has to be imported")]
    Rsa,
    /// What the caller judged does not stand any more. It looks at the servers again.
    #[error("the step needs another look at the servers: {0}")]
    LookAgain(String),
    /// [`CommandError::NotSettled`] says that the step can be decided, and it goes on by itself.
    #[error(transparent)]
    Keys(#[from] CommandError),
}

/// One step after the start of a rollover, with the look and the wait that it was judged on.
#[derive(Debug, Clone, Copy)]
pub struct StepAsk<'a> {
    pub zone: &'a ZoneId,
    pub step: &'a RolloverStep,
    pub seen: &'a ZoneSeen,
    pub lengths: Lengths,
    /// The row of the wait, as the store has it after this look.
    pub wait: &'a SigningWait,
    /// The look at the clock right after the last answer.
    pub look: WaitLook,
}

/// How the name of each command starts that takes a step of a rollover. A start of the server knows such
/// a step by it.
const STEP_NAMES: &str = "zsk-rollover:";

/// Whether what a decided change was judged on still stands. While the new key file is not in its place,
/// the change can still fail, and then the zone goes on with the keys that it has.
#[derive(Debug, Clone, Copy)]
pub(super) enum Grounds {
    /// Nothing that a server shows can take them away.
    Stand,
    /// This look, for as long as it is young and no later look sees the old keys again. `marks` is the
    /// number of the last mark before the decision.
    Look { look: WaitLook, marks: u64 },
    /// A step of an earlier run. Nobody looked at the servers since, and nothing says how long that is.
    Gone,
}

impl Grounds {
    /// Those of a change that rests on `rests_on`. The caller asks it before the decision, which refuses
    /// each mark that comes in between.
    pub(super) fn of(rests_on: Option<&Rests>, seen: &OldSeen) -> Self {
        match rests_on {
            None | Some(Rests::Ready) => Self::Stand,
            Some(Rests::Waited { look, .. }) => Self::Look {
                look: *look,
                marks: seen.last(),
            },
        }
    }

    /// Those of the change `command`, which an earlier run decided.
    pub(super) fn left(command: &CommandId) -> Self {
        match command.as_str().starts_with(STEP_NAMES) {
            true => Self::Gone,
            false => Self::Stand,
        }
    }

    /// Whether they stand for the zone at `apex` now.
    pub(super) fn still_stand(
        self,
        clock: Option<&SharedClock>,
        seen: &OldSeen,
        apex: &[u8],
    ) -> bool {
        match self {
            Self::Stand => true,
            Self::Look { look, marks } => {
                is_fresh(clock.and_then(|clock| clock.age_of(&look)))
                    && !seen.saw_since(apex, marks)
            }
            Self::Gone => false,
        }
    }
}

/// What a step of a rollover rests on. It has to stand until the decision of the step is written.
#[derive(Debug, Clone)]
pub(in crate::command) enum Rests {
    /// A start: the first DS wait ended with the key that the DS names.
    Ready,
    /// A later step: this wait is over, by a look that ended at `look`.
    Waited { wait: SigningWait, look: WaitLook },
}

impl Rests {
    /// The fact for the transaction of the decision that gives the zone at `apex` the key file `file`.
    pub(super) fn fact<'r>(&'r self, apex: &'r [u8], file: &KeyFile) -> Result<RestsOn<'r>, End> {
        match self {
            Self::Ready => match signer::first_ds_key(file) {
                Ok(key) => Ok(RestsOn::Ready { apex, key }),
                Err(error) => refused(NotRenewed::File(error.to_string())),
            },
            Self::Waited { wait, .. } => Ok(RestsOn::Wait(wait)),
        }
    }

    /// Hold back each look that can say that the wait is not over, where the step can still go on at
    /// `now`. The caller keeps the guard until its decision is written or refused. A start has none.
    ///
    /// # Errors
    ///
    /// Why the step needs another look.
    pub(super) fn hold<'m>(
        &self,
        seen: &'m OldSeen,
        now: &WaitLook,
    ) -> Result<Option<HeldMarks<'m>>, String> {
        let Self::Waited { wait, look } = self else {
            return Ok(None);
        };
        now.end().map_err(|blocked| blocked.to_string())?;
        if !is_fresh(now.since(look)) {
            return Err(String::from("the last look is too old, or of another boot"));
        }
        let marks = seen.hold();
        match marks.stop(wait) {
            true => Err(String::from("a look saw the old keys again")),
            false => Ok(Some(marks)),
        }
    }

    /// Whether the look is still young enough by `clock`. The transaction of the decision asks it, after
    /// the wait for the turn of its write. A start has no look.
    pub(super) fn is_good(&self, clock: &SharedClock) -> bool {
        hooks::in_write();
        match self {
            Self::Ready => true,
            Self::Waited { look, .. } => is_fresh(clock.age_of(look)),
        }
    }
}

/// Whether a step can rest on a look of the age `age`, the raw time since it in the same boot. `None`
/// is a look of another boot.
fn is_fresh(age: Option<Duration>) -> bool {
    age.is_some_and(|age| age <= hooks::look_lasts(LOOK_LASTS))
}

impl SigningHandle<'_> {
    /// Put a new ZSK beside the one that signs the zone `id`, where that one is due. It signs nothing
    /// yet. The new version and the identity of the new key file come in one change.
    ///
    /// # Errors
    ///
    /// [`NotRolled`]. Only [`NotRolled::Keys`] can leave a row in the ledger.
    pub fn start_zsk_rollover(self, id: &ZoneId) -> Result<KeyFileId, NotRolled> {
        let manager = self.manager;
        manager.roll(
            id,
            ("start a rollover of the ZSK", None),
            Rests::Ready,
            &|base| manager.can_start(id, base),
            &|file, revision| started(|| manager.own_file(id, file), new_zsk, revision),
        )
    }

    /// Take the step of `ask`: the new ZSK signs, or the old one goes. It is judged again on the key
    /// file, the version and the wait of now, with the look of `ask`.
    ///
    /// # Errors
    ///
    /// [`NotRolled`]. Only [`NotRolled::Keys`] can leave a row in the ledger.
    pub fn take_zsk_step(self, ask: &StepAsk<'_>) -> Result<KeyFileId, NotRolled> {
        let (manager, retires) = (self.manager, ask.step.retires());
        let what = match retires {
            None => "sign with the new ZSK",
            Some(_) => "take the old ZSK away",
        };
        let rests_on = Rests::Waited {
            wait: ask.wait.clone(),
            look: ask.look,
        };
        manager.roll(
            ask.zone,
            (what, retires),
            rests_on.clone(),
            &|base| manager.can_step(ask, &rests_on, base),
            &|file, revision| {
                let file = manager.own_file(ask.zone, file)?;
                Ok(ask.step.clone().apply(file, revision)?)
            },
        )
    }
}

impl ConfigManager {
    /// Change the keys of the zone `id` by one step, with a command of its own. `judge` says under the
    /// lock whether the step stands, and `make` gives the new file from the one in place.
    fn roll(
        &self,
        id: &ZoneId,
        (what, retires): (&str, Option<KeyFileId>),
        rests_on: Rests,
        judge: &dyn Fn(&KeyFile) -> Result<(), NotRolled>,
        make: &dyn Fn(&KeyFile, u64) -> Result<KeyFile, NotMade>,
    ) -> Result<KeyFileId, NotRolled> {
        // Each step makes a signature, so none begins with the server stopped.
        if self.live.is_none() {
            return Err(NotRolled::NotFree);
        }
        let why = Cell::new(None);
        let stop = |reason: NotRolled| {
            let error = self.keys_refused(id, &reason.to_string());
            why.set(Some(reason));
            error
        };
        let no_file = || self.keys_refused(id, "the zone has no key file");
        let number: u128 = rand::random();
        let command = CommandId::new(format!("{STEP_NAMES}{number:032x}"))
            .unwrap_or_else(|| unreachable!("letters, digits and two marks"));
        let done = self.change_keys(NewKeys {
            command,
            origin: ChangeOrigin::Signing {
                zone: String::from(id.as_str()),
            },
            acting: Acting::server(),
            zone: id.clone(),
            kind: KeysKind::ZskRollover,
            what,
            retires,
            rests_on: Some(rests_on),
            asks: &|| Ok(()),
            is_alone: false,
            judge: &mut |base| {
                if retires.is_some() && base.from != retires {
                    let why = String::from("the key file is another one");
                    return Err(stop(NotRolled::LookAgain(why)));
                }
                judge(base.current.ok_or_else(no_file)?).map_err(stop)
            },
            make: &mut |base| {
                make(base.current.ok_or_else(no_file)?, base.revision)
                    .map_err(|NotMade(why)| self.keys_refused(id, &why))
            },
        });
        match (done, why.take()) {
            (Ok(done), _) => Ok(done.key),
            (Err(_), Some(reason)) => Err(reason),
            (Err(error), None) => Err(NotRolled::Keys(error)),
        }
    }

    /// The zone `id` where a step of a rollover can begin.
    fn free_zone(&self, id: &ZoneId) -> Result<Arc<Zone>, NotRolled> {
        let published = self.live.as_ref().map(|live| live.snapshot());
        let zone = published
            .as_ref()
            .and_then(|published| shared(published, id));
        let facts = self.witness_lock().as_ref().map(|held| held.protected());
        zone.filter(|zone| {
            let serves = zone.enabled() && zone.signed().is_some();
            serves && zone.frozen().is_none() && is_free(zone, facts.as_deref())
        })
        .cloned()
        .ok_or(NotRolled::NotFree)
    }

    /// What the store says of `zone`: how it was last served signed, and its waits.
    fn signed_rows(&self, zone: &Zone) -> Result<(ServedSigned, Vec<SigningWait>), NotRolled> {
        let apex = apex_key(zone.apex());
        let held = self.witness_lock();
        let Some(held) = held.as_ref() else {
            return Err(NotRolled::NotFree);
        };
        let read = held.on_signing(None, |store, _| store.read_all());
        let signing = read.map_err(CommandError::from)?.signing;
        let mut served = signing.served_signed.into_iter();
        let served = served.find(|row| row.apex == apex);
        let mut waits = signing.waits;
        waits.retain(|wait| wait.apex == apex);
        Ok((served.ok_or(NotRolled::NotFree)?, waits))
    }

    /// Whether a rollover of the ZSK of the zone `id` with the key file `file` can start now.
    fn can_start(&self, id: &ZoneId, file: &KeyFile) -> Result<(), NotRolled> {
        let zone = self.free_zone(id)?;
        if signer::can_choose_goal(file) != Err(RolloverError::NoRollover) {
            return Err(NotRolled::Runs);
        }
        let (served, _) = self.signed_rows(&zone)?;
        let days = self.zsk_days(id)?;
        if !is_due(file, &served, days, UnixSeconds::new(self.wall_now())) {
            return Err(NotRolled::NotDue);
        }
        if file.algorithm() == SigningAlgorithm::RsaSha256 {
            return Err(NotRolled::Rsa);
        }
        let ready = served.ds_ready.map(|ready| ready.key);
        match ready.is_some() && ready == signer::first_ds_key(file).ok() {
            true => Ok(()),
            false => Err(NotRolled::DsNotReady),
        }
    }

    /// The days after which the ZSK of the zone `id` is due, by the generation that runs.
    fn zsk_days(&self, id: &ZoneId) -> Result<Option<u16>, NotRolled> {
        let Some(revision) = self.generations.current().map_err(CommandError::from)? else {
            return Err(NotRolled::NotFree);
        };
        let (directory, meta) = (self.generations.directory(revision), meta_of(id));
        let limit = settings::max_bytes_of(&meta);
        let octets = crate::walk::read_below(&directory, &meta, limit)
            .map_err(|refused| CommandError::Invalid(refused.into_config("generation")))?;
        let text = String::from_utf8_lossy(&octets);
        let days = settings::zones::zsk_days_in(&text, &directory.join(&meta));
        Ok(days.map_err(CommandError::Invalid)?)
    }

    /// Whether the step of `ask`, which rests on `rests_on`, is still the next one of the key file
    /// `file`.
    fn can_step(
        &self,
        ask: &StepAsk<'_>,
        rests_on: &Rests,
        file: &KeyFile,
    ) -> Result<(), NotRolled> {
        let again = |why: &str| Err(NotRolled::LookAgain(String::from(why)));
        let zone = self.free_zone(ask.zone)?;
        let (served, waits) = self.signed_rows(&zone)?;
        if !waits.contains(ask.wait) {
            return again("the wait is another one");
        }
        let is_of_file = served.key == Some(*file.identity().octets());
        let brought = served.brought.filter(|_| is_of_file);
        if judged(ask, file, brought.map(|brought| brought.serial)).as_ref() != Some(ask.step) {
            return again("the step is not the next one");
        }
        let Some(clock) = self.signing_clock.get() else {
            return again("the clock of the zones does not run");
        };
        let held = clock.with_signing_time(Ask::default(), |moment| {
            rests_on
                .hold(&self.renewal_marks.old_seen, &moment.wait)
                .map(drop)
        });
        match held {
            Ok(held) => held.map_err(NotRolled::LookAgain),
            Err(_) => again("the clock of the zones does not run"),
        }
    }

    /// The key file `file` of the zone `id`, read again, because a step takes the keys over.
    fn own_file(&self, id: &ZoneId, file: &KeyFile) -> Result<KeyFile, NotMade> {
        let not_read = || NotMade(String::from("its key file does not read"));
        let open = self.key_files.as_ref().ok_or_else(not_read)?;
        let files = open().map_err(|_| not_read())?;
        let read = files.read(id, file.apex()).ok().flatten();
        read.filter(|read| read.identity() == file.identity())
            .ok_or_else(|| NotMade(String::from("its key file changed")))
    }
}

/// Why a step gave no key file.
struct NotMade(String);

impl From<RolloverError> for NotMade {
    fn from(error: RolloverError) -> Self {
        Self(error.to_string())
    }
}

/// A new ZSK for a key file of `algorithm`.
fn new_zsk(algorithm: SigningAlgorithm) -> Result<StoredKey, NotMade> {
    let algorithm = match algorithm {
        SigningAlgorithm::EcdsaP256Sha256 => NewKeyAlgorithm::EcdsaP256Sha256,
        SigningAlgorithm::Ed25519 => NewKeyAlgorithm::Ed25519,
        SigningAlgorithm::RsaSha256 => {
            return Err(NotMade(String::from("this server makes no RSA key")));
        }
    };
    StoredKey::generate(algorithm, KeyRole::Zsk, RolloverState::Incoming)
        .map_err(|error| NotMade(error.to_string()))
}

/// The file of `read` with a new ZSK of `make` that signs nothing yet.
fn started(
    read: impl Fn() -> Result<KeyFile, NotMade>,
    mut make: impl FnMut(SigningAlgorithm) -> Result<StoredKey, NotMade>,
    revision: u64,
) -> Result<KeyFile, NotMade> {
    let mut tries = 1;
    loop {
        let file = read()?;
        let key = make(file.algorithm())?;
        match signer::start_rollover(file, key, NewKeyOrigin::Made, revision) {
            Err(RolloverError::TagTaken) if tries < MOST_KEYS_MADE => tries += 1,
            made => return Ok(made?),
        }
    }
}

/// The step of a ZSK rollover that comes next for `file`, by the look and the wait of `ask`. The clock
/// is asked apart from it.
fn judged(ask: &StepAsk<'_>, file: &KeyFile, brought: Option<Serial>) -> Option<RolloverStep> {
    let no_parent = ParentSeen {
        now: SeenServers {
            is_listed: false,
            is_ended: true,
            servers: Vec::new(),
        },
        largest_ttl: None,
        is_ttl_unknown: false,
    };
    let facts = RolloverFacts {
        file,
        brought,
        goal: None,
        zone: ask.seen,
        parent: &no_parent,
        stated: &[],
        // Both say something of a goal alone, and this step has none.
        ready: None,
        is_new_zsk_unused: false,
        lengths: ask.lengths,
    };
    let judged = signer::judge_rollover(&facts).ok()?;
    if !matches!(
        judged.stage(),
        RolloverStage::ZskPublished | RolloverStage::ZskReplaced
    ) {
        return None;
    }
    let waited = waited(ask.wait)?;
    match judged.next(&[waited]) {
        NextStep::Step { step, .. } => Some(step),
        _ => None,
    }
}

/// What the row `wait` says for the step that it is about. `None` for one of no ZSK rollover.
fn waited(wait: &SigningWait) -> Option<Waited> {
    let kind = match wait.kind {
        WaitKind::Dnskey => signer::WaitKind::Dnskey,
        WaitKind::Signature => signer::WaitKind::Signature,
        WaitKind::Ds | WaitKind::Unsigned => return None,
    };
    let about = StepIdentity {
        file: KeyFileId::from_octets(wait.key_identity?),
        brought: Serial::new(wait.serial?),
        goal: None,
    };
    (wait.goal == 0).then_some(Waited {
        kind,
        about,
        length: Duration::from_millis(wait.needed_ms),
        proved: Duration::from_millis(wait.proved_ms),
        clock: ClockSays::MayEnd,
    })
}

/// Whether the key that signs the zone of `file` is as old as `days` allows at `now`. `served` is what
/// the witness says of the zone, and 0 days say that the key stays for good.
///
/// The age is known only where the witness keeps it for this key of this key file. Else the key is not
/// due, because the time in the row can be that of the key before, and a new key would go at once.
pub(super) fn is_due(
    file: &KeyFile,
    served: &ServedSigned,
    days: Option<u16>,
    now: UnixSeconds,
) -> bool {
    let Some(days) = days.filter(|days| *days > 0) else {
        return false;
    };
    let active = signer::active_zsk(file);
    let seen = served.zsk.filter(|seen| active == Some(seen.key));
    let is_of_file = served.key == Some(*file.identity().octets());
    seen.filter(|_| is_of_file).is_some_and(|seen| {
        let age = now.value().checked_sub(seen.since.value());
        age.is_some_and(|age| age >= i64::from(days) * DAY)
    })
}

/// The bound of a test on the age of a look, so it needs no look of an hour ago, and what a test runs in
/// the middle of a step.
#[cfg(test)]
pub(super) mod hooks {
    use std::cell::{Cell, RefCell};
    use std::time::Duration;

    thread_local! {
        /// At which of the next questions a look is too old. 0 is none.
        pub(in crate::command::signing) static OLD_AT: Cell<usize> = const { Cell::new(0) };
        /// What runs once in the transaction that writes the decision of a step.
        pub(in crate::command::signing) static IN_WRITE: RefCell<Option<Box<dyn FnOnce()>>> =
            const { RefCell::new(None) };
    }

    pub(super) fn in_write() {
        if let Some(f) = IN_WRITE.take() {
            f();
        }
    }

    pub(super) fn look_lasts(real: Duration) -> Duration {
        let left = OLD_AT.get();
        OLD_AT.set(left.saturating_sub(1));
        match left {
            1 => Duration::ZERO,
            _ => real,
        }
    }
}

/// The bodies of the hooks in a build that is no test.
#[cfg(not(test))]
pub(super) mod hooks {
    use std::time::Duration;

    #[inline(always)]
    pub(super) fn in_write() {}

    #[inline(always)]
    pub(super) fn look_lasts(real: Duration) -> Duration {
        real
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests;
