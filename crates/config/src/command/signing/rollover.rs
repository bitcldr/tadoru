//! The change of the key that signs a zone, which the server makes on its own: when it is due, its
//! start and its later steps, and what stops a step of it. The last step of a change of the key that the
//! parent names is here too.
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
    ParentSeen, RolloverChoice, RolloverError, RolloverFacts, RolloverGoal, RolloverState,
    RolloverStatement, RolloverStep, SigningAlgorithm, StatedFact, StepIdentity, StoredKey, Waited,
    ZoneSeen, pace,
};
use state::{
    DsTtlSeen, GoalChoice, KeysKind, Recorded, RestsOn, SaidFact, ServedSigned, SigningDecision,
    SigningFact, SigningRollover, SigningWait, StepRests, StoreError, TargetRollover, WaitKind,
};
use tadoru_core::{Acting, ChangeOrigin, CommandId, UnixSeconds};
use zone::{Zone, ZoneId};
use zone_store::zone_clock::{Ask, SharedClock, WaitLook};

pub use self::said::{RolloverWord, SayRefused, SayRollover};
pub use self::seen::OldMark;
use self::seen::{HeldMarks, OldSeen};
pub use self::shown::{RolloverShown, StageShown};
use super::guard::meta_of;
use super::keys::NewKeys;
use super::looks::SignedZone;
use super::renew::{End, NotRenewed, refused, shared};
use super::renewals::is_free;
use crate::command::handles::SigningHandle;
use crate::command::witness::apex_key;
use crate::command::{CommandError, ConfigManager, Locked};

pub(in crate::command) mod bring;
pub(in crate::command) mod said;
pub(in crate::command) mod seen;
pub(in crate::command) mod shown;
pub(in crate::command) mod start;

const DAY: i64 = 24 * 60 * 60;
/// How old the look at the servers can be at the decision of a step. A server that went back to an
/// older version since is not seen, so the time is short beside each wait.
const LOOK_LASTS: Duration = Duration::from_secs(60 * 60);
/// How many keys a change makes until one has a key tag that no key of the zone has.
pub(super) const MOST_KEYS_MADE: usize = 8;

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

/// One step after the start of a rollover, with the look and the waits that it was judged on.
#[derive(Debug, Clone, Copy)]
pub struct StepAsk<'a> {
    /// The zone as the look read it before it asked a server, with the names that the look then set in
    /// it. A goal or a statement of later needs another look, and so does a zone that is read again.
    pub zone_seen: &'a SignedZone,
    pub step: &'a RolloverStep,
    pub seen: &'a ZoneSeen,
    /// What the parent showed, with the TTL of the DS sets as the store has it after this look.
    pub parent: &'a ParentSeen,
    pub lengths: Lengths,
    /// The row of each wait of the step, as the store has it after this look. The cancel of a rollover of
    /// the ZSK that this server started has none.
    pub waits: &'a [SigningWait],
    /// The look at the clock right after the last answer.
    pub look: WaitLook,
}

/// How the name of each command starts that takes a step of a rollover of the ZSK.
const ZSK_STEP_NAMES: &str = "zsk-rollover:";
/// The same for the last step of a rollover of the key that the parent names.
const KEY_STEP_NAMES: &str = "key-rollover:";
/// A start of the server knows a step of an earlier run by its name.
const STEP_NAMES: [&str; 2] = [ZSK_STEP_NAMES, KEY_STEP_NAMES];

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
    /// A change of an earlier run whose id looks like the one of a step. They stand for the change of a person
    /// and are gone for the one of the server, and [`Locked::grounds_by_origin`] reads the ledger for that.
    ByOrigin,
}

impl Grounds {
    /// Those of a change that rests on `rests_on`. The caller asks it before the decision, which refuses
    /// each mark that comes in between.
    pub(super) fn of(rests_on: Option<&Rests>, seen: &OldSeen) -> Self {
        match rests_on {
            None | Some(Rests::Ready(_)) => Self::Stand,
            Some(Rests::Looked(looked)) => Self::Look {
                look: looked.look,
                marks: seen.last(),
            },
        }
    }

    /// Those of the change `decision`, which an earlier run decided. No change of a person rests on a look:
    /// an import, a new key and a start. The person chose its id, which can look like one of a step. So the
    /// origin of the row says whose change it is. The server never starts a rollover of the key that the
    /// parent names, so that one needs no row.
    pub(super) fn left(decision: &SigningDecision) -> Self {
        let command = decision.head.command.as_str();
        let does = |step| (decision.targets.iter()).any(|on| on.target.rollover == Some(step));
        let has_step_name = (STEP_NAMES.iter()).any(|name| command.starts_with(name));
        if !has_step_name || does(TargetRollover::Start) {
            Self::Stand
        } else {
            Self::ByOrigin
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
            Self::Gone | Self::ByOrigin => false,
        }
    }
}

impl Locked<'_> {
    /// `grounds` of the open change `command`, where the ledger says whose change it is. With no row it
    /// counts as one of the server. A row that does not read is no answer, so the change stays open and a
    /// later try reads it again.
    pub(super) fn grounds_by_origin(
        &self,
        command: &CommandId,
        grounds: Grounds,
    ) -> Result<Grounds, StoreError> {
        if !matches!(grounds, Grounds::ByOrigin) {
            return Ok(grounds);
        }
        let row = self.control.get(command)?;
        let of_server = |row: &Recorded| matches!(row.origin, ChangeOrigin::Signing { .. });
        Ok(match row.as_ref().is_none_or(of_server) {
            true => Grounds::Gone,
            false => Grounds::Stand,
        })
    }
}

/// What a step of a rollover rests on. It has to stand until the decision of the step is written.
#[derive(Debug, Clone)]
pub(in crate::command) enum Rests {
    /// A start: the first DS wait ended with the key that the DS names. The new key is of this origin.
    Ready(NewKeyOrigin),
    /// A later step, which one look allows.
    Looked(Box<Looked>),
}

/// What the look of a later step read and showed.
#[derive(Debug, Clone)]
pub(in crate::command) struct Looked {
    /// They are over, all at this look.
    waits: Vec<SigningWait>,
    /// The number of the goal, or 0 for none.
    goal: u64,
    /// Each stated fact of the apex.
    facts: Vec<SigningFact>,
    ds_ttl: DsTtlSeen,
    /// The look at the clock right after the last answer.
    look: WaitLook,
    ends: Ends,
}

/// What a later step does to the rollover of its zone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Ends {
    /// A rollover of the ZSK goes on, or it finishes. The store keeps nothing of either one.
    Nothing,
    /// A rollover of the key that the parent names finishes.
    NewKeyStays,
    /// That one is cancelled.
    OldKeyStays,
    /// A rollover of the ZSK is cancelled.
    OldZskStays,
}

impl Looked {
    fn of(ask: &StepAsk<'_>) -> Self {
        let (goal, file) = (ask.zone_seen.goal.as_ref(), &ask.zone_seen.file);
        // Once the new ZSK signs in the place of the old one, no cancel is left.
        let is_cancel = goal.is_some_and(|goal| goal.choice == GoalChoice::Cancel)
            && (file.keys().iter()).any(|key| key.state() == RolloverState::Incoming);
        let ends = match (rolls_named_key(file), is_cancel) {
            (true, true) => Ends::OldKeyStays,
            (true, false) => Ends::NewKeyStays,
            (false, true) => Ends::OldZskStays,
            (false, false) => Ends::Nothing,
        };
        Self {
            waits: ask.waits.to_vec(),
            goal: ask.zone_seen.goal_number(),
            facts: ask.zone_seen.facts.clone(),
            ds_ttl: DsTtlSeen {
                largest: ask.parent.largest_ttl,
                is_unknown: ask.parent.is_ttl_unknown,
            },
            look: ask.look,
            ends,
        }
    }
}

/// Whether `file` is in a rollover of the key that the parent names.
fn rolls_named_key(file: &KeyFile) -> bool {
    let mut keys = file.keys().iter();
    keys.any(|key| key.key().role() != KeyRole::Zsk && key.state() != RolloverState::Active)
}

impl Rests {
    /// The fact for the transaction of the decision that gives the zone at `apex` the key file `file`.
    pub(super) fn fact<'r>(&'r self, apex: &'r [u8], file: &KeyFile) -> Result<RestsOn<'r>, End> {
        match self {
            Self::Ready(_) => match signer::first_ds_key(file) {
                Ok(key) => Ok(RestsOn::Ready { apex, key }),
                Err(error) => refused(NotRenewed::File(error.to_string())),
            },
            Self::Looked(looked) => Ok(RestsOn::Step(StepRests {
                apex,
                waits: &looked.waits,
                goal: looked.goal,
                facts: &looked.facts,
                ds_ttl: looked.ds_ttl,
            })),
        }
    }

    /// What the change that gives the zone the key file `file` does to its rollover, for the store.
    pub(super) fn step(&self, file: &KeyFile) -> Result<Option<TargetRollover>, End> {
        let ends = match self {
            Self::Ready(origin) => {
                return Ok(match (rolls_named_key(file), origin) {
                    (true, _) => Some(TargetRollover::Start),
                    (false, NewKeyOrigin::Made) => Some(TargetRollover::StartZsk),
                    // Nothing says that a key from elsewhere signed nothing yet. So the store has no mark
                    // for it, and a cancel waits until the caches forgot its signatures.
                    (false, NewKeyOrigin::Imported) => None,
                });
            }
            Self::Looked(looked) => looked.ends,
        };
        Ok(match ends {
            Ends::Nothing => None,
            Ends::OldZskStays => Some(TargetRollover::CancelZsk),
            Ends::OldKeyStays => Some(TargetRollover::End { ready: None }),
            Ends::NewKeyStays => match signer::first_ds_key(file) {
                Ok(key) => Some(TargetRollover::End { ready: Some(key) }),
                Err(error) => return refused(NotRenewed::File(error.to_string())),
            },
        })
    }

    /// Hold back each look that can say that a wait is not over, where the step can still go on at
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
        let Self::Looked(looked) = self else {
            return Ok(None);
        };
        now.end().map_err(|blocked| blocked.to_string())?;
        if !is_fresh(now.since(&looked.look)) {
            return Err(String::from("the last look is too old, or of another boot"));
        }
        let marks = seen.hold();
        match looked.waits.iter().any(|wait| marks.stop(wait)) {
            true => Err(String::from("a look saw the old keys again")),
            false => Ok(Some(marks)),
        }
    }

    /// Whether the look is still young enough by `clock` and no look said since [`Self::hold`] that
    /// it saw the old keys, which `marks` do not hold back. The transaction of the decision asks it,
    /// after the wait for the turn of its write. A start has no look.
    pub(super) fn is_good(&self, clock: &SharedClock, marks: Option<&HeldMarks<'_>>) -> bool {
        hooks::in_write();
        match self {
            Self::Ready(_) => true,
            Self::Looked(looked) => {
                let is_stopped =
                    |marks: &HeldMarks<'_>| looked.waits.iter().any(|wait| marks.stop(wait));
                is_fresh(clock.age_of(&looked.look)) && !marks.is_some_and(is_stopped)
            }
        }
    }
}

/// Whether a step can rest on a look of the age `age`, the raw time since it in the same boot. `None`
/// is a look of another boot.
pub(super) fn is_fresh(age: Option<Duration>) -> bool {
    age.is_some_and(|age| age < hooks::look_lasts(LOOK_LASTS))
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
        // Each look asks for a start, so most of them end here, with no key file read and no turn taken.
        if manager.has_young_zsk(id) {
            return Err(NotRolled::NotDue);
        }
        manager.roll(
            id,
            (KeysKind::ZskRollover, "start a rollover of the ZSK", None),
            Rests::Ready(NewKeyOrigin::Made),
            &|base| manager.can_start(id, base),
            &|file, revision| {
                let make = |algorithm| new_key(KeyRole::Zsk, algorithm);
                started(|| manager.own_file(id, file), make, revision)
            },
        )
    }

    /// Take the step of `ask`: the new ZSK signs, or the key that leaves goes. It is judged again on the
    /// key file, the version, the waits, the goal and the statements of now, with the look of `ask`.
    ///
    /// # Errors
    ///
    /// [`NotRolled`]. Only [`NotRolled::Keys`] can leave a row in the ledger.
    pub fn take_rollover_step(self, ask: &StepAsk<'_>) -> Result<KeyFileId, NotRolled> {
        let (manager, retires) = (self.manager, ask.step.retires());
        let (id, looked) = (&ask.zone_seen.zone, Looked::of(ask));
        let kind = match rolls_named_key(&ask.zone_seen.file) {
            true => KeysKind::KeyRollover,
            false => KeysKind::ZskRollover,
        };
        let what = match (kind, looked.ends) {
            (KeysKind::KeyRollover, Ends::OldKeyStays) => "take the new key away",
            (KeysKind::KeyRollover, _) => "take the old key away",
            (_, Ends::OldZskStays) => "take the new ZSK away",
            _ if retires.is_some() => "take the old ZSK away",
            _ => "sign with the new ZSK",
        };
        let rests_on = Rests::Looked(Box::new(looked));
        manager.roll(
            id,
            (kind, what, retires),
            rests_on.clone(),
            &|base| manager.can_step(ask, &rests_on, base),
            &|file, revision| {
                let file = manager.own_file(id, file)?;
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
        (kind, what, retires): (KeysKind, &str, Option<KeyFileId>),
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
        let names = match kind {
            KeysKind::KeyRollover => KEY_STEP_NAMES,
            _ => ZSK_STEP_NAMES,
        };
        let command = CommandId::new(format!("{names}{number:032x}"))
            .unwrap_or_else(|| unreachable!("letters, digits and two marks"));
        let done = self.change_keys(NewKeys {
            old_ds: None,
            command,
            origin: ChangeOrigin::Signing {
                zone: String::from(id.as_str()),
            },
            acting: Acting::server(),
            zone: id.clone(),
            kind,
            what,
            retires,
            rests_on: Some(rests_on),
            first_write: None,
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

    /// What the store says of the signing of `zone`.
    fn signed_rows(&self, zone: &Zone) -> Result<StepRows, NotRolled> {
        let apex = apex_key(zone.apex());
        let held = self.witness_lock();
        let Some(held) = held.as_ref() else {
            return Err(NotRolled::NotFree);
        };
        let read = held.on_signing(None, |store, _| store.read_all());
        let signing = read.map_err(CommandError::from)?.signing;
        let mut served = signing.served_signed.into_iter();
        let served = served.find(|row| row.apex == apex);
        let (mut waits, mut facts) = (signing.waits, signing.facts);
        waits.retain(|wait| wait.apex == apex);
        facts.retain(|fact| fact.apex == apex);
        let parent = signing.parents.iter().find(|row| row.apex == apex);
        Ok(StepRows {
            served: served.ok_or(NotRolled::NotFree)?,
            waits,
            goal: (signing.rollovers.into_iter()).find(|row| row.apex == apex),
            facts,
            ds_ttl: parent.map(|row| row.ds_ttl).unwrap_or_default(),
        })
    }

    /// Whether the store says that the ZSK of the zone `id` is not due. Where nothing says it, the turn
    /// of the start asks, and gives the reason.
    fn has_young_zsk(&self, id: &ZoneId) -> bool {
        let read = || {
            let served = self.signed_rows(&*self.free_zone(id)?)?.served;
            Ok::<_, NotRolled>((served.zsk, self.zsk_days(id)?))
        };
        let now = UnixSeconds::new(self.wall_now());
        read().is_ok_and(|(zsk, days)| zsk.is_some_and(|zsk| !is_of_age(zsk.since, days, now)))
    }

    /// Whether a rollover of the ZSK of the zone `id` with the key file `file` can start now.
    fn can_start(&self, id: &ZoneId, file: &KeyFile) -> Result<(), NotRolled> {
        let zone = self.free_zone(id)?;
        if signer::can_choose_goal(file) != Err(RolloverError::NoRollover) {
            return Err(NotRolled::Runs);
        }
        let served = self.signed_rows(&zone)?.served;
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
        if ask.zone_seen.file.identity() != file.identity() {
            return again("the key file is another one");
        }
        // With no names, nothing says which addresses in the zone the look asked.
        if ask.zone_seen.named.get().is_none() {
            return again("the look has no names of the servers");
        }
        let zone = self.free_zone(&ask.zone_seen.zone)?;
        let published = self.live.as_ref().map(|live| live.snapshot());
        let has_sources = published.is_some_and(|published| {
            let defaults = published.server.zone_defaults();
            ask.zone_seen.has_sources_of(&zone, defaults)
        });
        if !has_sources {
            return again("the servers of the zone come from another list");
        }
        let rows = self.signed_rows(&zone)?;
        if !ask.waits.iter().all(|wait| rows.waits.contains(wait)) {
            return again("a wait is another one");
        }
        if rows.goal != ask.zone_seen.goal || rows.facts != ask.zone_seen.facts {
            return again("a person said something about the rollover since the look began");
        }
        let seen_ttl = (ask.parent.largest_ttl, ask.parent.is_ttl_unknown);
        if seen_ttl != (rows.ds_ttl.largest, rows.ds_ttl.is_unknown) {
            return again("the TTL of the DS records is another one");
        }
        if judged(ask, file, &rows).as_ref() != Some(ask.step) {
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

/// A new key of the role `role` for a key file of `algorithm`.
fn new_key(role: KeyRole, algorithm: SigningAlgorithm) -> Result<StoredKey, NotMade> {
    let algorithm = match algorithm {
        SigningAlgorithm::EcdsaP256Sha256 => NewKeyAlgorithm::EcdsaP256Sha256,
        SigningAlgorithm::Ed25519 => NewKeyAlgorithm::Ed25519,
        SigningAlgorithm::RsaSha256 => {
            return Err(NotMade(String::from("this server makes no RSA key")));
        }
    };
    StoredKey::generate(algorithm, role, RolloverState::Incoming)
        .map_err(|error| NotMade(error.to_string()))
}

/// The file of `read` with a new key of `make` beside those that it has.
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

/// What the store says of the signing of one zone.
struct StepRows {
    served: ServedSigned,
    waits: Vec<SigningWait>,
    goal: Option<SigningRollover>,
    facts: Vec<SigningFact>,
    ds_ttl: DsTtlSeen,
}

/// The step that comes next for `file`, by the look and the waits of `ask`, and by `rows`. The clock is
/// asked apart from it.
fn judged(ask: &StepAsk<'_>, file: &KeyFile, rows: &StepRows) -> Option<RolloverStep> {
    let served = &rows.served;
    let brought = (served.brought).filter(|_| served.key == Some(*file.identity().octets()));
    let goal = rows.goal.as_ref().map(goal_of);
    let stated = rows.facts.iter().filter_map(|fact| stated(fact, goal));
    let facts = RolloverFacts {
        file,
        brought: brought.map(|brought| brought.serial),
        goal,
        zone: ask.seen,
        parent: ask.parent,
        stated: &stated.collect::<Vec<_>>(),
        ready: served.ds_ready.map(|ready| ready.key),
        // A restore and each other key file take this mark away.
        is_new_zsk_unused: served.started == Some(*file.identity().octets()),
        lengths: ask.lengths,
    };
    let judged = signer::judge_rollover(&facts).ok()?;
    let waited: Option<Vec<Waited>> = ask.waits.iter().map(|wait| waited(wait, goal)).collect();
    match judged.next(&waited?) {
        NextStep::Step { step, .. } => Some(step),
        _ => None,
    }
}

pub(super) fn goal_of(row: &SigningRollover) -> RolloverGoal {
    let choice = match row.choice {
        GoalChoice::Finish => RolloverChoice::Finish,
        GoalChoice::Cancel => RolloverChoice::Cancel,
    };
    RolloverGoal {
        choice,
        number: row.goal,
    }
}

/// The step that a row names by these three, where `goal` is the goal of now. `None` for a row of
/// another goal.
fn about(
    key: [u8; 32],
    serial: u32,
    number: u64,
    goal: Option<RolloverGoal>,
) -> Option<StepIdentity> {
    let is_of_goal = number == goal.map_or(0, |goal| goal.number);
    is_of_goal.then(|| StepIdentity {
        file: KeyFileId::from_octets(key),
        brought: Serial::new(serial),
        goal,
    })
}

/// What the row `fact` states, `None` for one of another goal.
pub(super) fn stated(row: &SigningFact, goal: Option<RolloverGoal>) -> Option<RolloverStatement> {
    let fact = match row.fact {
        SaidFact::Server(server) => StatedFact::ServerIsCurrent(server),
        SaidFact::Parent { names_servers } => {
            StatedFact::ParentNamesStayingKeyAlone { names_servers }
        }
    };
    let about = about(row.key_identity, row.serial, row.goal, goal)?;
    Some(RolloverStatement { about, fact })
}

/// What the row `wait` says for the step that it is about. `None` for one of no rollover, or of another
/// goal.
fn waited(wait: &SigningWait, goal: Option<RolloverGoal>) -> Option<Waited> {
    let kind = match wait.kind {
        WaitKind::Dnskey => signer::WaitKind::Dnskey,
        WaitKind::Signature => signer::WaitKind::Signature,
        WaitKind::Ds => signer::WaitKind::Ds,
        WaitKind::Unsigned => return None,
    };
    Some(Waited {
        kind,
        about: about(wait.key_identity?, wait.serial?, wait.goal, goal)?,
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
    let active = signer::active_zsk(file);
    let seen = served.zsk.filter(|seen| active == Some(seen.key));
    let is_of_file = served.key == Some(*file.identity().octets());
    seen.filter(|_| is_of_file)
        .is_some_and(|seen| is_of_age(seen.since, days, now))
}

/// Whether a key that signs since `since` is as old as `days` allows at `now`.
fn is_of_age(since: UnixSeconds, days: Option<u16>, now: UnixSeconds) -> bool {
    let age = now.value().checked_sub(since.value());
    let days = days.filter(|days| *days > 0);
    days.zip(age).is_some_and(|(days, age)| {
        let length = Duration::from_secs(u64::from(days) * DAY.unsigned_abs());
        u64::try_from(age).is_ok_and(|age| age >= pace::of(length).as_secs())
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
        /// What runs once right before the write that ends a hold by a look, after its audit row.
        pub(in crate::command::signing) static BEFORE_END: RefCell<Option<Box<dyn FnOnce()>>> =
            const { RefCell::new(None) };
    }

    pub(in crate::command::signing) fn before_end() {
        if let Some(f) = BEFORE_END.take() {
            f();
        }
    }

    pub(in crate::command::signing) fn in_write() {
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
    pub(in crate::command::signing) fn in_write() {}

    #[inline(always)]
    pub(in crate::command::signing) fn before_end() {}

    #[inline(always)]
    pub(super) fn look_lasts(real: Duration) -> Duration {
        real
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests;
