//! Which zones need new signatures, and when, for the task that renews them. A look takes no lock of
//! the applier and reads no file, because one comes after each publication.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Instant, SystemTime};

use signer::KeyFileId;
use tadoru_core::UnixSeconds;
use zone::sign::{SignatureDays, SignatureTimes};
use zone::{Zone, ZoneId};

use super::admission::Until;
use super::guard::{Candidate, Protected};
use super::next_keys::is_temporary;
use super::renew::NotRenewed;
use super::run::{Same, TurnBudget};
use super::show::LongExpire;
use super::version::NotMade;
use crate::command::ConfigManager;
use crate::command::applying::{Applying, Purpose};
use crate::command::handles::SigningHandle;
use crate::command::view::Counted;

/// What the books behind the gate say to a look that takes no gate.
#[derive(Debug, Default)]
pub(in crate::command) struct Marks {
    is_open: AtomicBool,
    lost: Mutex<BTreeSet<ZoneId>>,
    /// Counted, so a change builds a new view of the zones.
    uncertain: Counted<BTreeSet<ZoneId>>,
}

impl Marks {
    /// Say whether some write of a signed version did not end. Each hold of the applier says it at its
    /// end.
    pub(in crate::command) fn set_open(&self, is_open: bool) {
        self.is_open.store(is_open, Ordering::Release);
    }

    /// Say which zones have an update whose result is not known. Each hold of the applier says it at
    /// its end, before it publishes the view of the zones.
    pub(in crate::command) fn set_uncertain(&self, zones: BTreeSet<ZoneId>) {
        let mut held = (self.uncertain.lock()).unwrap_or_else(PoisonError::into_inner);
        if *held != zones {
            *held = zones;
        }
    }

    /// What [`Self::set_uncertain`] said last.
    pub(in crate::command) fn uncertain(&self) -> BTreeSet<ZoneId> {
        let held = self.uncertain.lock();
        held.unwrap_or_else(PoisonError::into_inner).clone()
    }

    /// How many times [`Self::uncertain`] changed.
    pub(in crate::command) fn uncertain_changes(&self) -> u64 {
        self.uncertain.changes()
    }

    /// Say that no file has the version that the row of the zone `id` names. The zone serves what it
    /// served, and a restart finds no version for it.
    pub(super) fn lose(&self, id: &ZoneId) {
        self.lost().insert(id.clone());
    }

    /// Say that the version of the row of the zone `id` has its file.
    pub(super) fn found(&self, id: &ZoneId) {
        self.lost().remove(id);
    }

    /// Forget each mark of a zone that `is_there` does not know. The caller holds the applier, so no
    /// newer set is on its way.
    pub(in crate::command) fn keep(&self, is_there: impl Fn(&ZoneId) -> bool) {
        self.lost().retain(|id| is_there(id));
    }

    pub(super) fn lost(&self) -> MutexGuard<'_, BTreeSet<ZoneId>> {
        self.lost.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// The times of the versions that the last look saw, so no look walks a version twice. It holds no
/// version.
#[derive(Debug, Default)]
pub struct SeenVersions(BTreeMap<ZoneId, (Same<Zone>, SignatureTimes)>);

/// A zone with a signing policy, as one look found it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Renewal<S = RenewalState> {
    pub zone: ZoneId,
    pub state: S,
    pub due: RenewalDue,
    /// When the first signature of the version that serves ends. `None` where no version serves.
    pub ends: Option<SystemTime>,
    /// The EXPIRE of the zone, where it is too long for the days of its signatures.
    pub long_expire: Option<LongExpire>,
}

/// What a renewal of a zone rests on. Where two looks find the same, a try that gave nothing gives
/// nothing again.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenewalState {
    /// The version that serves, with its policy and its stop.
    zone: Same<Zone>,
    is_free: bool,
    key: Option<KeyFileId>,
    is_lost: bool,
}

/// When a zone needs new signatures.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RenewalDue {
    /// Not in this state: the zone is stopped or held, or the facts of its signing are lost.
    Never,
    Now,
    At(SystemTime),
}

/// When a renewal that gave no version is tried again.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TryAgain {
    /// Once the clock allows a signature.
    AtTheClock,
    /// Once the state of the zone is another one.
    AtAChange,
    /// After a time, because the fault can end with no sign.
    Later,
}

impl NotRenewed {
    /// What the next try waits for.
    pub fn try_again(&self) -> TryAgain {
        match self {
            Self::Clock(_) | Self::ClockStopped | Self::NoTime(_) => TryAgain::AtTheClock,
            // The clock moved past the end of a signature while the version was made.
            Self::NotMade(NotMade::Times) => TryAgain::Later,
            // The room can come back with no publication, where a write of another zone ends.
            Self::File(_) | Self::Store(_) | Self::NoRoom(_) => TryAgain::Later,
            Self::Keys(fault) if is_temporary(*fault) => TryAgain::Later,
            Self::NotSigned
            | Self::Stopped(_)
            | Self::NotSettled
            | Self::NoKeys
            | Self::Keys(_)
            | Self::KeyChanged
            | Self::NotTaken(_)
            | Self::NotMade(_) => TryAgain::AtAChange,
        }
    }
}

impl SigningHandle<'_> {
    /// Each zone with a signing policy, with what its next renewal rests on, at the wall time `now`.
    /// `seen` is what the look before left.
    pub fn renewals(self, seen: &mut SeenVersions, now: SystemTime) -> Vec<Renewal> {
        let manager = self.manager;
        let Some(live) = &manager.live else {
            return Vec::new();
        };
        let published = live.snapshot();
        let zones: Vec<&Arc<Zone>> = (published.zones.iter())
            .filter(|zone| Candidate::Zone(zone).is_signed())
            .filter_map(|zone| published.zones.at_apex(zone.apex()))
            .collect();
        let facts = match zones.is_empty() {
            true => None,
            false => (manager.witness_lock().as_ref())
                .filter(|held| !held.is_behind())
                .map(|held| held.protected()),
        };
        // The set of a look can be older than a mark, so a look takes none away.
        let lost = manager.renewal_marks.lost().clone();
        let mut looked = BTreeMap::new();
        let renewals = zones
            .into_iter()
            .map(|zone| {
                let id = zone.id();
                let same = Same::of(zone);
                let times = match seen.0.remove(id) {
                    Some((version, times)) if version == same => Some(times),
                    _ => zone.signature_times(now),
                };
                if let Some(times) = times {
                    looked.insert(id.clone(), (same.clone(), times));
                }
                let state = RenewalState {
                    zone: same,
                    is_free: is_free(zone, facts.as_deref()),
                    key: facts
                        .as_ref()
                        .and_then(|facts| facts.served_key(zone.apex())),
                    is_lost: lost.contains(id),
                };
                Renewal {
                    zone: id.clone(),
                    due: due(zone, &state, times, now),
                    ends: times.map(|times| times.earliest_end),
                    long_expire: (zone.overrides().signing()).and_then(|policy| {
                        LongExpire::of(zone.soa().expire, policy.signature_days())
                    }),
                    state,
                }
            })
            .collect();
        seen.0 = looked;
        renewals
    }

    /// End each run that signs outside the lock, and each wait for one. No later one begins. A stop of
    /// the server calls it before it waits for its tasks, so none of them waits for a large zone. A
    /// change that needs no such run goes on. A second call changes nothing.
    pub fn stop_runs(self) {
        self.manager.stop_runs();
    }

    /// Whether some write of a signed version, or of a change of signed zones, did not end, or the
    /// rows of the serial witness were not read after such a write. Then [`Self::settle_open`] has work.
    pub fn is_open(self) -> bool {
        // A change of keys that a start could not read is in the store alone. It is asked for here and
        // not at the end of a hold of the applier, because that end must not wait for the witness.
        let is_open = self.manager.renewal_marks.is_open.load(Ordering::Acquire)
            || (self.manager.witness_lock().as_ref()).is_some_and(|held| held.is_behind());
        is_open || !self.manager.keys_open().is_empty()
    }

    /// Read the rows of the serial witness where the last read failed, and then try again each last
    /// write of a signed version and of a change of signed zones. A zone that lost its file has a mark,
    /// so the next look says that it is due. A stop of the server ends each wait for the applier.
    pub fn settle_open(self, now: UnixSeconds) {
        let manager = self.manager;
        if let Some(applying) = manager.hold_unless_stopped(Purpose::Ledger) {
            let locked = applying.locked();
            // No zone is judged while the rows are not known, so nothing else would try the read.
            if let Some(held) = locked.witness_lock().as_mut()
                && held.is_behind()
                && let Err(error) = held.reload()
            {
                tracing::warn!(
                    error = error.to_string(),
                    "the serial witness did not read, so no zone gets new signatures. A later try \
                     follows"
                );
                return;
            }
            locked.retry_signing(now);
        }
        if let Some(applying) = manager.hold_unless_stopped(Purpose::Write) {
            let _marked = applying.locked().settle_versions();
        }
    }

    /// Free each large version that a new one replaced and whose time ended by `now`, and say when the
    /// time of the next one ends. The caller has a thread that answers no query, because the last
    /// reference of such a version takes long to free.
    pub fn free_versions(self, now: Instant) -> Option<Instant> {
        self.manager.free_versions_by(now)
    }
}

impl ConfigManager {
    /// The applier for `purpose`, or `None` where the server stops or the applier is shut.
    fn hold_unless_stopped(&self, purpose: Purpose) -> Option<Applying<'_>> {
        let runner = self.runner(TurnBudget::full());
        let guard = runner.hold_until(Until::default(), &self.applier).ok()?;
        self.hold_by(guard, purpose).ok()
    }
}

/// Whether nothing stops or holds the zone, and the facts of its signing are known.
fn is_free(zone: &Zone, facts: Option<&Protected>) -> bool {
    zone.explicit_stop().is_none()
        && facts.is_some_and(|facts| facts.knows_each_name() && facts.is_settled(zone.apex()))
}

fn due(
    zone: &Zone,
    state: &RenewalState,
    times: Option<SignatureTimes>,
    now: SystemTime,
) -> RenewalDue {
    if !state.is_free {
        return RenewalDue::Never;
    }
    let days =
        (zone.overrides().signing()).and_then(|policy| SignatureDays::new(policy.signature_days()));
    match (times, days) {
        (Some(times), Some(days)) if !state.is_lost && times.newest_inception <= now => {
            RenewalDue::At(days.due_at(times.earliest_end))
        }
        _ => RenewalDue::Now,
    }
}
