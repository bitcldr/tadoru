//! The schedule of the expiry sweep, with no IO and no task: what each zone waits for, when it is
//! due, in which order the due zones go, and when the task wakes next (task 21 of
//! `11-console-parity/01-zone-editing.md`, "The wakes", and its plan pass SC21-P-001 to
//! SC21-P-011).
//!
//! The task reads the zone clock and the zones on the blocking pool and gives the schedule a
//! [`Read`] that it owns. Times of the zone clock become instants of the runtime once per read,
//! from the instant that the limit was sampled at.

use std::collections::{BTreeMap, HashMap};
use std::time::{Duration, SystemTime};

use config::ExpiryOutcome;
use config::zone_clock::{ClockGone, Limit};
use tokio::time::Instant;

/// The longest that a timer of a zone reaches ahead. A record due later wakes the task at this
/// bound, which reads the clock again (Q3 of the plan pass): it bounds the arithmetic, and says
/// nothing of the record.
pub(crate) const FARTHEST: Duration = Duration::from_secs(24 * 60 * 60);

/// How long a due zone gives way to waiting updates at most, as a checkpoint does (ADR-081).
pub(crate) const GIVE_WAY: Duration = Duration::from_secs(10 * 60);

/// How often a zone that gives way looks at the queue again.
pub(crate) const POLL: Duration = Duration::from_secs(1);

/// The wait after a refusal, of a rule, of the room, of a check across files or of the bound.
pub(crate) const REFUSED: Duration = Duration::from_secs(60 * 60);

/// The waits after the first, second and later failures in a row: 1, 2, 4, 8, 16, 32, then 60
/// minutes (SC21-P-003). The count of failures stops at the last.
const FAILED: [Duration; 7] = [
    Duration::from_secs(60),
    Duration::from_secs(2 * 60),
    Duration::from_secs(4 * 60),
    Duration::from_secs(8 * 60),
    Duration::from_secs(16 * 60),
    Duration::from_secs(32 * 60),
    Duration::from_secs(60 * 60),
];

/// How often one warning of a zone and a reason goes to the log at most (decision 535).
pub(crate) const WARN_EVERY: Duration = Duration::from_secs(60 * 60);

/// A state of a zone that takes no sweep now, as the live set and the manager say at a read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Parked {
    Frozen,
    Off,
    Stopped,
    AtFiles,
    Unsettled,
}

/// What the zone clock said at a read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ClockRead {
    /// The clock runs: the limit, and the instant of the runtime beside its sample.
    Runs { limit: Limit, at: Instant },
    /// The gate, a hold or an incoherent sample lets no sweep run.
    Blocks,
    /// The clock is stopped, or a panic broke it.
    Gone(ClockGone),
}

/// One zone of the live set with `record_expiry`, at a read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ZoneRead {
    pub(crate) id: zone::ZoneId,
    pub(crate) parked: Option<Parked>,
    /// The earliest due time of a group of the zone (`Zone::next_expiry`).
    pub(crate) next: Option<zone::Expiry>,
    /// The serial that the zone serves, which a change of its records moves.
    pub(crate) serial: u32,
    /// A digest of the expiry times of the zone: each record with one, served or off, and its
    /// time. A change of an expiry time moves it where the serial stays, and a change of a comment
    /// does not (reviews SC21-F-002, SC21-G-001).
    pub(crate) expiries: u64,
}

/// What one read gives the schedule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Read {
    pub(crate) clock: ClockRead,
    pub(crate) zones: Vec<ZoneRead>,
    /// Whether the read took the states of the zones from the manager. Where it did not, a zone
    /// keeps the state of the read before, but a freeze, which the zone itself says (review
    /// SC21-A-007).
    pub(crate) states: bool,
}

/// Why the task reads again.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Trigger {
    /// The first read of the task.
    Start,
    /// A publish of the zones.
    Publish,
    /// A tick, a resume or the stop of the zone clock.
    Clock,
    /// A timer of the schedule, or the round of sweeps before.
    Timer,
}

/// What the schedule keeps of one zone.
#[derive(Debug, Default)]
struct Entry {
    parked: Option<Parked>,
    next: Option<zone::Expiry>,
    /// When the zone is due by its records, in the time of the runtime, from the last read.
    due: Option<Instant>,
    /// Not before this, after a failure or a refusal.
    retry: Option<Instant>,
    /// The failures in a row, at most `FAILED.len() - 1`.
    failures: usize,
    /// An outcome that no read can undo, until a publish or an event of the clock: a state passed
    /// over, nothing found, or a block of the clock that the read did not see.
    waits: bool,
    /// When the zone began to give way to waiting updates, kept while it stays due.
    since: Option<Instant>,
    /// The next look at the queue of a zone that gives way.
    poll: Option<Instant>,
    /// What the zone was when a check refused it. A change of it ends the wait of the refusal,
    /// so the fix of an operator goes at once (reviews SC21-A-006, SC21-F-002).
    refused: Option<Shape>,
    /// What the zone was at the last read.
    shape: Shape,
}

/// What a read says of the records of a zone: its serial, the digest of its expiry times, which
/// an expiry time moves where the serial stays, and its next due time. A comment is not in it, so
/// an edit of a comment alone keeps the wait of a refusal (review SC21-G-001).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Shape {
    serial: u32,
    expiries: u64,
    next: Option<zone::Expiry>,
}

/// The schedule of every zone with `record_expiry`.
#[derive(Debug, Default)]
pub(crate) struct Schedule {
    entries: BTreeMap<zone::ZoneId, Entry>,
    /// Whether the clock let a sweep run at the last read.
    runs: bool,
    /// The last warning of each zone and reason.
    warned: HashMap<(zone::ZoneId, &'static str), Instant>,
}

/// The instant at which a record due at `next` is due, where the clock read `limit` at `at`:
/// `None` where the outage holds it.
fn due_at(next: zone::Expiry, limit: &Limit, at: Instant) -> Option<Instant> {
    let next = SystemTime::UNIX_EPOCH + Duration::from_secs(next.get());
    match limit.outage {
        // In an outage, a group after its limit waits for the end, an event of the clock.
        Some(_) => (next <= limit.through).then_some(at),
        None => {
            let ahead = next.duration_since(limit.now).unwrap_or(Duration::ZERO);
            Some(at + ahead.min(FARTHEST))
        }
    }
}

impl Schedule {
    /// Take `read`, made for `trigger`, at `now`.
    pub(crate) fn refresh(&mut self, read: &Read, trigger: Trigger, now: Instant) {
        let (limit, at) = match read.clock {
            ClockRead::Runs { limit, at } => (Some(limit), at),
            ClockRead::Blocks | ClockRead::Gone(_) => (None, now),
        };
        self.runs = limit.is_some();
        let undo = matches!(trigger, Trigger::Start | Trigger::Publish | Trigger::Clock);
        let mut kept = BTreeMap::new();
        for zone in &read.zones {
            let mut entry = self.entries.remove(&zone.id).unwrap_or_default();
            entry.parked = match read.states {
                true => zone.parked,
                false => zone
                    .parked
                    .or(entry.parked.filter(|parked| *parked != Parked::Frozen)),
            };
            entry.next = zone.next;
            entry.shape = Shape {
                serial: zone.serial,
                expiries: zone.expiries,
                next: zone.next,
            };
            if entry
                .refused
                .as_ref()
                .is_some_and(|refused| *refused != entry.shape)
            {
                entry.refused = None;
                entry.retry = None;
            }
            entry.due = match (&limit, zone.next) {
                (Some(limit), Some(next)) => due_at(next, limit, at),
                _ => None,
            };
            if undo {
                entry.waits = false;
            }
            kept.insert(zone.id.clone(), entry);
        }
        self.entries = kept;
        // A zone that is no longer due ends its wait for the updates (SC21-P-002).
        for entry in self.entries.values_mut() {
            if !self.runs || entry.timer(true).is_none_or(|timer| timer > now) {
                entry.since = None;
                entry.poll = None;
            }
        }
    }

    /// The zones due at `now`, by the time of their records, then by id.
    pub(crate) fn due(&self, now: Instant) -> Vec<zone::ZoneId> {
        if !self.runs {
            return Vec::new();
        }
        let mut due: Vec<(Option<zone::Expiry>, &zone::ZoneId)> = self
            .entries
            .iter()
            .filter(|(_, entry)| entry.timer(false).is_some_and(|timer| timer <= now))
            .map(|(id, entry)| (entry.next, id))
            .collect();
        due.sort();
        due.into_iter().map(|(_, id)| id.clone()).collect()
    }

    /// Whether due zone `id` gives way to waiting updates at `now`, where `busy` says that one
    /// waits. It gives way for [`GIVE_WAY`] at most from when it first did, and looks again after
    /// [`POLL`].
    pub(crate) fn gives_way(&mut self, id: &zone::ZoneId, now: Instant, busy: bool) -> bool {
        let Some(entry) = self.entries.get_mut(id) else {
            return false;
        };
        if !busy {
            return false;
        }
        let since = *entry.since.get_or_insert(now);
        let end = since + GIVE_WAY;
        if now >= end {
            return false;
        }
        entry.poll = Some((now + POLL).min(end));
        true
    }

    /// Take the outcome of the sweep of `id` at `now`.
    pub(crate) fn record(&mut self, id: &zone::ZoneId, outcome: &ExpiryOutcome, now: Instant) {
        let Some(entry) = self.entries.get_mut(id) else {
            return;
        };
        // A backlog that the bound cuts into several sweeps gives way to the updates once, for 10
        // minutes from when it first did, and then drains (review SC21-A-005).
        if !matches!(outcome, ExpiryOutcome::Removed { left, .. } if *left > 0) {
            entry.since = None;
        }
        entry.poll = None;
        entry.refused = None;
        match outcome {
            // The records that the bound left are due at the next read, which comes at once.
            ExpiryOutcome::Removed { .. } => {
                entry.failures = 0;
                entry.retry = None;
            }
            ExpiryOutcome::Refused { .. } => {
                entry.failures = 0;
                entry.retry = Some(now + REFUSED);
                entry.refused = Some(entry.shape.clone());
            }
            ExpiryOutcome::Failed { .. } => {
                entry.retry = Some(now + FAILED[entry.failures]);
                entry.failures = (entry.failures + 1).min(FAILED.len() - 1);
            }
            ExpiryOutcome::Nothing | ExpiryOutcome::Passed(_) | ExpiryOutcome::Blocked(_) => {
                entry.waits = true;
            }
        }
    }

    /// A sweep of `id` that panicked at `now`: a failure.
    pub(crate) fn panicked(&mut self, id: &zone::ZoneId, now: Instant) {
        self.record(
            id,
            &ExpiryOutcome::Failed {
                reason: String::from("the sweep panicked"),
                recorded: config::SweepRecorded::Nothing,
            },
            now,
        );
    }

    /// The next instant at which a zone is due, or gives way and looks at the queue again.
    pub(crate) fn next_wake(&self) -> Option<Instant> {
        if !self.runs {
            return None;
        }
        self.entries
            .values()
            .filter_map(|entry| entry.timer(false))
            .min()
    }

    /// Whether a warning of zone `id` for `reason` goes to the log at `now`: once each
    /// [`WARN_EVERY`] at most (decision 535).
    pub(crate) fn warns(&mut self, id: &zone::ZoneId, reason: &'static str, now: Instant) -> bool {
        match self.warned.get(&(id.clone(), reason)) {
            Some(last) if now < *last + WARN_EVERY => false,
            _ => {
                self.warned.insert((id.clone(), reason), now);
                true
            }
        }
    }
}

impl Entry {
    /// The instant at which the zone is due, after its retry, or at which it looks at the queue
    /// again where it gives way; `None` where it is parked or waits for an event (SC21-P-002).
    /// `by_records` leaves the poll out, for the test of whether the zone is still due.
    fn timer(&self, by_records: bool) -> Option<Instant> {
        if self.parked.is_some() || self.waits {
            return None;
        }
        // A sweep that left records is due again at once: the records it left are due at the
        // read, which gives them the instant of the read.
        let due = self.due?;
        let due = self.retry.map_or(due, |retry| due.max(retry));
        match (by_records, self.poll) {
            (false, Some(poll)) => Some(poll.max(due)),
            _ => Some(due),
        }
    }
}

/// The word of the reason of an outcome that is worth a warning, as "What blocks a sweep" names it.
pub(crate) fn warning_reason(outcome: &ExpiryOutcome) -> Option<&'static str> {
    match outcome {
        ExpiryOutcome::Refused {
            check: config::SweepCheck::CrossFile,
            ..
        } => Some("cross-file"),
        ExpiryOutcome::Refused { .. } => Some("rule"),
        ExpiryOutcome::Failed { .. } => Some("failed"),
        ExpiryOutcome::Nothing
        | ExpiryOutcome::Removed { .. }
        | ExpiryOutcome::Blocked(_)
        | ExpiryOutcome::Passed(_) => None,
    }
}
