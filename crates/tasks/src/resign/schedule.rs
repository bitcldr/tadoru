//! When each signed zone is renewed next, with no task and no IO.

use std::collections::{BTreeMap, HashMap};
use std::time::{Duration, SystemTime};

use config::{LongExpire, Renewal, RenewalDue};
use tadoru_core::{RenewalFault, UnixSeconds, ZoneSigningReport};
use tokio::time::Instant;
use zone::ZoneId;

pub(super) const MINUTE: Duration = Duration::from_secs(60);
/// How long the task sleeps at most, and how long a zone waits for a change that no wake shows.
pub(super) const HOUR: Duration = Duration::from_secs(60 * 60);
const DAY: Duration = Duration::from_secs(24 * 60 * 60);

/// The waits after the first, the second and the third fault in a row, and after each later one.
const LATER: [Duration; 4] = [
    MINUTE,
    Duration::from_secs(5 * 60),
    Duration::from_secs(15 * 60),
    HOUR,
];

/// The longest wait after a fault while a signature ends in less than a day, and the wait after a
/// renewal that found no room.
const SOON: Duration = Duration::from_secs(5 * 60);

/// How a renewal ended, as the schedule sees it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Outcome {
    /// The zone serves signatures that stay.
    Done,
    /// The next try is where the clock allows a signature.
    AtTheClock,
    /// The next try is where the state of the zone is another one.
    AtAChange,
    Later,
    Busy,
}

/// The one time of a zone. Another state of the zone gives it a new slot.
struct Slot<S> {
    state: S,
    ends: Option<SystemTime>,
    /// The end of the wait after a try that gave nothing.
    wait: Option<Instant>,
    waits_for_clock: bool,
    /// How many tries in a row ended with a fault.
    tries: usize,
    /// The last try said that the signatures stay, and no look compared that with the due time yet.
    is_done: bool,
    /// When the zone is tried next. `None` where only another state makes it due.
    eligible: Option<Instant>,
    /// What the last look and the last try say of the zone.
    report: ZoneSigningReport,
}

impl<S> Slot<S> {
    fn new(state: S) -> Self {
        Self {
            state,
            ends: None,
            wait: None,
            waits_for_clock: false,
            tries: 0,
            is_done: false,
            eligible: None,
            report: ZoneSigningReport::default(),
        }
    }

    /// Wait for the next try of a fault, at `now` and `at`.
    fn later(&mut self, (now, at): (SystemTime, Instant)) {
        let is_soon = self.ends.is_none_or(|ends| {
            let left = ends.duration_since(now);
            left.is_ok_and(|left| left < DAY) || ends <= now
        });
        let wait = LATER[self.tries.min(LATER.len() - 1)];
        self.wait = Some(at + if is_soon { wait.min(SOON) } else { wait });
        self.tries += 1;
    }
}

/// The slots of the signed zones.
pub(super) struct Schedule<S> {
    slots: BTreeMap<ZoneId, Slot<S>>,
    /// What the log said last of each zone that has no new signatures, and when.
    said: HashMap<ZoneId, (String, Instant)>,
    /// The time of the host at the last look.
    now: SystemTime,
}

impl<S> Default for Schedule<S> {
    fn default() -> Self {
        Self {
            slots: BTreeMap::new(),
            said: HashMap::new(),
            now: SystemTime::UNIX_EPOCH,
        }
    }
}

impl<S: PartialEq> Schedule<S> {
    /// Take what a look found, at `now` of the host and `at` of the runtime. `allows` says that the
    /// clock moved and allows a signature.
    pub(super) fn refresh(
        &mut self,
        renewals: Vec<Renewal<S>>,
        allows: bool,
        (now, at): (SystemTime, Instant),
    ) {
        self.now = now;
        let mut before = std::mem::take(&mut self.slots);
        for renewal in renewals {
            let found = report_of(&renewal);
            let Renewal {
                zone,
                state,
                due,
                ends,
                half,
                ..
            } = renewal;
            let old = before.remove(&zone);
            // A zone stays late through another state, such as another key file that does not read.
            let late_before = old.as_ref().and_then(|slot| slot.report.overdue_since);
            let mut slot = match old {
                Some(slot) if slot.state == state => slot,
                Some(slot) => Slot {
                    is_done: slot.is_done,
                    // A new version that is due again is a fault, so its count goes on.
                    tries: if slot.is_done { slot.tries } else { 0 },
                    ..Slot::new(state)
                },
                None => Slot::new(state),
            };
            slot.ends = ends;
            let is_late = due == RenewalDue::Now || half.is_some_and(|half| half <= now);
            // A clock that was ahead for a while leaves no time to come.
            let wall = UnixSeconds::of(now);
            let overdue_since = is_late.then(|| late_before.map_or(wall, |late| late.min(wall)));
            slot.report = ZoneSigningReport {
                due_at: match due {
                    RenewalDue::Never => None,
                    RenewalDue::Now => overdue_since,
                    RenewalDue::At(due) => Some(UnixSeconds::of(due)),
                },
                overdue_since,
                last_try: slot.report.last_try,
                ..found
            };
            let due_at = match due {
                RenewalDue::Never => None,
                RenewalDue::Now => Some(at),
                RenewalDue::At(due) => Some(at + due.duration_since(now).unwrap_or_default()),
            };
            if std::mem::take(&mut slot.is_done) {
                match due_at {
                    // It said that they stay, and they do not. A try at once can go on for ever.
                    Some(due_at) if due_at <= at => slot.later((now, at)),
                    _ => slot.tries = 0,
                }
            }
            if slot.waits_for_clock && allows {
                slot.waits_for_clock = false;
                slot.wait = None;
            }
            slot.eligible = due_at.map(|due_at| slot.wait.map_or(due_at, |wait| wait.max(due_at)));
            self.slots.insert(zone, slot);
        }
        self.said.retain(|zone, _| self.slots.contains_key(zone));
    }

    /// The zone to renew at `at`: one with no signature before all others, then the one whose
    /// signature ends first.
    pub(super) fn first_due(&self, at: Instant) -> Option<ZoneId> {
        let due = |slot: &Slot<S>| slot.eligible.is_some_and(|eligible| eligible <= at);
        let first = (self.slots.iter())
            .filter(|(_, slot)| due(slot))
            .min_by_key(|(_, slot)| slot.ends);
        first.map(|(zone, _)| zone.clone())
    }

    /// When the next zone is due.
    pub(super) fn next_wake(&self) -> Option<Instant> {
        self.slots.values().filter_map(|slot| slot.eligible).min()
    }

    /// What the task knows of each zone.
    pub(super) fn report(&self) -> BTreeMap<String, ZoneSigningReport> {
        let slots = self.slots.iter();
        slots
            .map(|(zone, slot)| (zone.as_str().to_owned(), slot.report.clone()))
            .collect()
    }

    /// Take why the last try of `zone` gave nothing, and `None` where it gave signatures.
    pub(super) fn fault(&mut self, zone: &ZoneId, fault: Option<RenewalFault>) {
        if let Some(slot) = self.slots.get_mut(zone) {
            slot.report.last_try = fault;
        }
    }

    /// Take how the renewal of `zone` ended at `at`. Whether the log says `why`: for a new reason, and
    /// for the same one once a day.
    pub(super) fn record(
        &mut self,
        zone: &ZoneId,
        outcome: Outcome,
        why: Option<&str>,
        at: Instant,
    ) -> bool {
        if let Some(slot) = self.slots.get_mut(zone) {
            slot.is_done = outcome == Outcome::Done;
            slot.waits_for_clock = outcome == Outcome::AtTheClock;
            match outcome {
                Outcome::Done => slot.wait = None,
                Outcome::Later => slot.later((self.now, at)),
                Outcome::Busy => slot.wait = Some(at + SOON),
                Outcome::AtTheClock | Outcome::AtAChange => slot.wait = Some(at + HOUR),
            }
        }
        let Some(why) = why else {
            self.said.remove(zone);
            return false;
        };
        let is_said =
            (self.said.get(zone)).is_some_and(|(said, when)| said == why && at < *when + DAY);
        if !is_said {
            self.said.insert(zone.clone(), (why.to_owned(), at));
        }
        !is_said
    }
}

/// What a look says of a zone, with nothing of a try and of its lateness.
fn report_of<S>(renewal: &Renewal<S>) -> ZoneSigningReport {
    ZoneSigningReport {
        apex: renewal.apex.to_string(),
        serial: renewal.serial,
        first_end: renewal.ends.map(UnixSeconds::of),
        newest_inception: renewal.newest_inception.map(UnixSeconds::of),
        long_expire: (renewal.long_expire).map(|long| (long.expire, long.at_most)),
        rollover: renewal.rollover,
        ..ZoneSigningReport::default()
    }
}

/// Each EXPIRE that is too long for the signatures of its zone, as the log said it last.
#[derive(Default)]
pub(super) struct LongExpires(BTreeMap<ZoneId, LongExpire>);

impl LongExpires {
    /// Take what a look found, and give each zone whose EXPIRE is newly too long, or too long in
    /// another way.
    pub(super) fn found_new<S>(&mut self, renewals: &[Renewal<S>]) -> Vec<(ZoneId, LongExpire)> {
        let now: BTreeMap<ZoneId, LongExpire> = (renewals.iter())
            .filter_map(|renewal| Some((renewal.zone.clone(), renewal.long_expire?)))
            .collect();
        let before = std::mem::replace(&mut self.0, now);
        (self.0.iter())
            .filter(|&(zone, long)| before.get(zone) != Some(long))
            .map(|(zone, long)| (zone.clone(), *long))
            .collect()
    }
}
