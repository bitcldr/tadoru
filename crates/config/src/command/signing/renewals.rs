//! Which zones need new signatures, and when, for the task that renews them. A look takes no lock of
//! the applier and reads no file, because one comes after each publication.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Instant, SystemTime};

use dns_proto::Name;
use signer::KeyFileId;
use tadoru_core::{CommandId, RenewalFault, UnixSeconds};
use zone::sign::{SignatureDays, SignatureTimes};
use zone::{MAX_SET_RECORDS, Zone, ZoneId};

use super::admission::Until;
use super::asked::Asked;
use super::guard::{Candidate, Protected};
use super::next_keys::is_temporary;
use super::renew::NotRenewed;
use super::rollover::seen::OldSeen;
use super::run::{Same, TurnBudget};
use super::serial_room::Refusals;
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
    uncertain: Counted<BTreeMap<ZoneId, bool>>,
    /// Which looks saw the old keys of a zone again. A step of a rollover reads it with the gate held.
    pub(super) old_seen: OldSeen,
    /// The zones that ask for a look at their parent now.
    pub(super) asked: Asked,
    /// Each ended change whose result is told, and whose record stays for a key file alone. A start
    /// looks at each record again, so a restart loses nothing with the list.
    told: Mutex<BTreeSet<CommandId>>,
    /// The updates that asked for a serial with too few after it.
    serials: Mutex<Refusals>,
    /// How often a person said that an old DS record is gone, for a zone that waits for that alone.
    pub(super) old_ds_gone: AtomicUsize,
}

impl Marks {
    /// Say that the record of `command` waits for no try. A change of a key file asks for one again.
    pub(super) fn set_told(&self, command: &CommandId) {
        self.told_book().insert(command.clone());
    }

    /// Whether [`Self::set_told`] named `command`, and this server changed no key file since.
    pub(super) fn is_told(&self, command: &CommandId) -> bool {
        self.told_book().contains(command)
    }

    /// Say that this server changed a key file, so a record that stayed for one can go.
    pub(super) fn key_file_changed(&self) {
        self.told_book().clear();
    }

    fn told_book(&self) -> MutexGuard<'_, BTreeSet<CommandId>> {
        self.told.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Say whether some write of a signed version did not end. Each hold of the applier says it at its
    /// end.
    pub(in crate::command) fn set_open(&self, is_open: bool) {
        self.is_open.store(is_open, Ordering::Release);
    }

    /// Say which zones have an update or a freeze whose result is not known, each with whether it is a
    /// freeze. Each hold of the applier says it at its end, before it publishes the view of the zones.
    pub(in crate::command) fn set_uncertain(&self, zones: BTreeMap<ZoneId, bool>) {
        let mut held = (self.uncertain.lock()).unwrap_or_else(PoisonError::into_inner);
        if *held != zones {
            *held = zones;
        }
    }

    /// What [`Self::set_uncertain`] said last.
    pub(in crate::command) fn uncertain(&self) -> BTreeMap<ZoneId, bool> {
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
        self.serials().keep(is_there);
    }

    /// Count an update of the zone `id` that is refused for its serial, and say for how many the line of
    /// now stands ([`Refusals::count`]).
    pub(super) fn refused_serial(&self, id: &ZoneId, now: Instant) -> Option<u64> {
        self.serials().count(id, now)
    }

    fn serials(&self) -> MutexGuard<'_, Refusals> {
        self.serials.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(super) fn lost(&self) -> MutexGuard<'_, BTreeSet<ZoneId>> {
        self.lost.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// What the last look read from the versions that it saw, so no look walks a version twice. It holds
/// no version.
#[derive(Debug, Default)]
pub struct SeenVersions(pub(super) BTreeMap<ZoneId, Seen>);

#[derive(Debug)]
pub(super) struct Seen {
    version: Same<Zone>,
    times: SignatureTimes,
    /// The records that the zone spends of the set at the peak of a rollover.
    pub(super) peak: Option<usize>,
}

/// A zone with a signing policy, as one look found it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Renewal<S = RenewalState> {
    pub zone: ZoneId,
    /// The apex of the zone, because its id can come back at another one.
    pub apex: Name<'static>,
    pub state: S,
    pub due: RenewalDue,
    /// When the first signature of the version that serves ends. `None` where no version serves.
    pub ends: Option<SystemTime>,
    /// The serial of that version.
    pub serial: Option<u32>,
    pub newest_inception: Option<SystemTime>,
    /// When half of the days of that version are over, also where no renewal can run.
    pub half: Option<SystemTime>,
    /// The records of the whole set at the peak of a rollover of the zone and the most that a set
    /// can have, where the rollover does not fit.
    pub rollover: Option<(usize, usize)>,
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
    /// How often a person said in this process that old DS records are gone. The renewal of a name whose
    /// signing ended waits for that.
    old_ds_gone: usize,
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
    /// The word of the reason for a report, which has none of its text: that can name a path.
    pub fn fault(&self) -> RenewalFault {
        match self {
            Self::Clock(_)
            | Self::ClockStopped
            | Self::NoTime(_)
            | Self::NotMade(NotMade::Times) => RenewalFault::Clock,
            Self::NoKeys => RenewalFault::NoKey,
            Self::Keys(_) => RenewalFault::KeyUnreadable,
            Self::KeyChanged => RenewalFault::KeyChanged,
            Self::NoRoom(_)
            | Self::NotTaken(_)
            | Self::NotMade(NotMade::AboveFile { .. } | NotMade::TooLarge { .. }) => {
                RenewalFault::NoRoom
            }
            Self::File(_) => RenewalFault::Disk,
            Self::NotSettled => RenewalFault::NotSettled,
            Self::NotSigned
            | Self::Stopped(_)
            | Self::Store(_)
            | Self::OldDs(_)
            | Self::NoSerials(_)
            | Self::NotMade(
                NotMade::OtherAlgorithm
                | NotMade::OtherMode
                | NotMade::Days
                | NotMade::Row
                | NotMade::Bound
                | NotMade::Draft(_)
                | NotMade::Encoded(_),
            ) => RenewalFault::Other,
        }
    }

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
            | Self::OldDs(_)
            | Self::NoSerials(_)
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
        let old_ds_gone = manager.renewal_marks.old_ds_gone.load(Ordering::Acquire);
        let mut looked: BTreeMap<ZoneId, Seen> = BTreeMap::new();
        let mut renewals: Vec<Renewal> = zones
            .into_iter()
            .map(|zone| {
                let id = zone.id();
                let same = Same::of(zone);
                let policy = zone.overrides().signing();
                let found = match seen.0.remove(id) {
                    Some(seen) if seen.version == same => Some(seen),
                    _ => zone.signature_times(now).map(|times| Seen {
                        version: same.clone(),
                        times,
                        peak: policy.and_then(|policy| zone.peak_in_a_rollover(policy.denial())),
                    }),
                };
                let times = found.as_ref().map(|seen| seen.times);
                looked.extend(found.map(|seen| (id.clone(), seen)));
                let state = RenewalState {
                    zone: same,
                    is_free: is_free(zone, facts.as_deref()),
                    key: facts
                        .as_ref()
                        .and_then(|facts| facts.served_key(zone.apex())),
                    is_lost: lost.contains(id),
                    old_ds_gone,
                };
                let days = policy.and_then(|policy| SignatureDays::new(policy.signature_days()));
                let half = (times.zip(days)).map(|(times, days)| days.due_at(times.earliest_end));
                Renewal {
                    zone: id.clone(),
                    apex: zone.apex().clone(),
                    due: due(&state, times, half, now),
                    ends: times.map(|times| times.earliest_end),
                    serial: times.map(|_| zone.served_soa().serial.value()),
                    newest_inception: times.map(|times| times.newest_inception),
                    half,
                    rollover: None,
                    long_expire: policy.and_then(|policy| {
                        LongExpire::of(zone.soa().expire, policy.signature_days())
                    }),
                    state,
                }
            })
            .collect();
        let peak = |zone: &Zone| looked.get(zone.id()).and_then(|seen| seen.peak);
        let past: BTreeMap<ZoneId, usize> =
            published.zones.rollover_peaks(peak).into_iter().collect();
        for renewal in &mut renewals {
            let records = past.get(&renewal.zone);
            renewal.rollover = records.map(|records| (*records, MAX_SET_RECORDS));
        }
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
        let marks = &self.manager.renewal_marks;
        let is_told = |command: &CommandId| marks.is_told(command);
        let is_open = marks.is_open.load(Ordering::Acquire)
            || (self.manager.witness_lock().as_ref())
                .is_some_and(|held| held.is_behind() || held.protected().owed().is_open(is_told));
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
pub(super) fn is_free(zone: &Zone, facts: Option<&Protected>) -> bool {
    zone.explicit_stop().is_none()
        && facts.is_some_and(|facts| facts.knows_each_name() && facts.is_settled(zone.apex()))
}

fn due(
    state: &RenewalState,
    times: Option<SignatureTimes>,
    half: Option<SystemTime>,
    now: SystemTime,
) -> RenewalDue {
    if !state.is_free {
        return RenewalDue::Never;
    }
    match (times, half) {
        (Some(times), Some(half)) if !state.is_lost && times.newest_inception <= now => {
            RenewalDue::At(half)
        }
        _ => RenewalDue::Now,
    }
}
