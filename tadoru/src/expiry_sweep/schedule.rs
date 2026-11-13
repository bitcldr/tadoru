//! The schedule of the expiry sweep, with no IO and no task: what each zone waits for, when it is
//! due, in which order the due zones go, and when the task wakes next (task 21 of
//! `11-console-parity/01-zone-editing.md`, "The wakes", and its plan pass SC21-P-001 to
//! SC21-P-011).
//!
//! The task reads the zone clock and the zones on the blocking pool and gives the schedule a
//! [`Read`] that it owns. Times of the zone clock become instants of the runtime once per read,
//! from the instant that the limit was sampled at.
//!
//! The same facts give the timer of each zone and the reason that task 22 shows for it
//! ([`Schedule::report`], review ES22-P-004), so the two never disagree.

use std::collections::{BTreeMap, HashMap};
use std::time::{Duration, SystemTime};

use config::zone_clock::{Blocked, ClockGone, Limit};
use config::{ClockBlock, ExpiryOutcome, PassedOver, SweepCheck};
use tadoru_core::{ExpiryBlocked, ExpiryGate, ExpiryReport, ExpiryState, ExpiryTask, ZoneExpiry};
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

/// How often one warning of a zone and a reason, or of the node, goes to the log at most
/// (decision 545, in place of the hour of decision 535).
pub(crate) const WARN_EVERY: Duration = Duration::from_secs(24 * 60 * 60);

/// A state of a zone that takes no sweep now, as the live set and the manager say at a read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Parked {
    Frozen,
    Off,
    Stopped,
    AtFiles,
    Unsettled,
    Listed,
}

/// What the zone clock said at a read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ClockRead {
    /// The clock runs: the limit, and the instant of the runtime beside its sample.
    Runs { limit: Limit, at: Instant },
    /// The gate, a hold or an incoherent sample lets no sweep run, and which (review ES22-P-004).
    Blocks(Blocked),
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
    /// The version of the records of the zone (ADR-095 Decision 7), for a reader of the report
    /// (review ES22-P-003).
    pub(crate) version: Option<String>,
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
    /// The wall time of the host in the sample of the read, for the times of the report, which
    /// say wall time even where the zone clock runs apart from it (reviews ES22-P-009, ES22-004).
    pub(crate) wall: SystemTime,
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
    waits: Option<Waiting>,
    /// The refusal or the failure of the last sweep, while its retry waits, for the report.
    held: Option<Held>,
    /// A group of the zone is past its time at the last read.
    past: bool,
    /// The version of the records at the last read.
    version: Option<String>,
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

/// Why a zone waits for a publish or an event of the clock.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Waiting {
    Passed(PassedOver),
    Nothing,
    Blocked(ClockBlock),
}

/// What holds a zone until its retry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Held {
    Refused(SweepCheck),
    Failed,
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
    /// What the clock said at the last read.
    clock: Option<ClockRead>,
    /// The wall time and the instant of the last read, for the times of the report.
    read_at: Option<(SystemTime, Instant)>,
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
            ClockRead::Blocks(_) | ClockRead::Gone(_) => (None, now),
        };
        self.runs = limit.is_some();
        self.clock = Some(read.clock);
        // The wall time of the sample, with the instant beside it where the clock runs (review
        // ES22-004).
        self.read_at = Some((read.wall, at));
        // The time against which a group is past: the clock where it runs, the wall otherwise.
        let clock_now = limit.map_or(read.wall, |limit| limit.now);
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
                entry.held = None;
            }
            entry.version = zone.version.clone();
            entry.past = zone.next.is_some_and(|next| {
                SystemTime::UNIX_EPOCH + Duration::from_secs(next.get()) <= clock_now
            });
            entry.due = match (&limit, zone.next) {
                (Some(limit), Some(next)) => due_at(next, limit, at),
                _ => None,
            };
            if undo {
                entry.waits = None;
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
        entry.held = None;
        match outcome {
            // The records that the bound left are due at the next read, which comes at once.
            ExpiryOutcome::Removed { .. } => {
                entry.failures = 0;
                entry.retry = None;
            }
            ExpiryOutcome::Refused { check, .. } => {
                entry.failures = 0;
                entry.retry = Some(now + REFUSED);
                entry.refused = Some(entry.shape.clone());
                entry.held = Some(Held::Refused(*check));
            }
            ExpiryOutcome::Failed { .. } => {
                entry.retry = Some(now + FAILED[entry.failures]);
                entry.failures = (entry.failures + 1).min(FAILED.len() - 1);
                entry.held = Some(Held::Failed);
            }
            ExpiryOutcome::Nothing => entry.waits = Some(Waiting::Nothing),
            ExpiryOutcome::Passed(state) => entry.waits = Some(Waiting::Passed(*state)),
            ExpiryOutcome::Blocked(block) => entry.waits = Some(Waiting::Blocked(*block)),
        }
    }

    /// Forget the version of the records of `id`, where its last outcome cannot be bound to the
    /// records that the read gave (review ES22-F-001): no reader then matches its reason.
    pub(crate) fn unversion(&mut self, id: &zone::ZoneId) {
        if let Some(entry) = self.entries.get_mut(id) {
            entry.version = None;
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
}

impl Entry {
    /// The instant at which the zone is due, after its retry, or at which it looks at the queue
    /// again where it gives way; `None` where it is parked or waits for an event (SC21-P-002).
    /// `by_records` leaves the poll out, for the test of whether the zone is still due.
    fn timer(&self, by_records: bool) -> Option<Instant> {
        if self.parked.is_some() || self.waits.is_some() {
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

impl Schedule {
    /// The report of the last read and the outcomes since, at `now` (task 22, "What blocks a
    /// sweep"). The reason of a zone with a group past its time comes from the same facts as its
    /// timer, first match:
    /// 1. `gate` or `clock`: the clock read blocked, or the clock is gone;
    /// 2. `outage`: the outage holds the group;
    /// 3. `state`: the zone is parked, or its last sweep passed over it;
    /// 4. `clock`: its last sweep met a block of the clock that the read did not see;
    /// 5. `rule` or `cross-file`, or `failed`: a refusal or a failure, while its retry waits.
    ///
    /// A zone whose groups are all to come has no reason.
    pub(crate) fn report(&self, task: ExpiryTask, now: Instant) -> ExpiryReport {
        let Some((wall, read)) = self.read_at else {
            return ExpiryReport {
                task,
                ..ExpiryReport::default()
            };
        };
        let seconds = |at: SystemTime| {
            at.duration_since(SystemTime::UNIX_EPOCH)
                .ok()
                .and_then(|since| i64::try_from(since.as_secs()).ok())
        };
        // The wall time now, from the read and the monotonic time since it.
        let wall_now = wall + now.saturating_duration_since(read);
        let zones: BTreeMap<String, ZoneExpiry> = self
            .entries
            .iter()
            .map(|(id, entry)| {
                let retry = entry.retry.filter(|retry| *retry > now);
                let blocked = entry
                    .past
                    .then(|| self.reason(entry, retry.is_some()))
                    .flatten();
                // A retry is said only where a refusal or a failure is the reason: under the gate or
                // a state nothing is tried at it (review ES22-A-011).
                let retried = matches!(
                    blocked,
                    Some(ExpiryBlocked::Rule | ExpiryBlocked::CrossFile | ExpiryBlocked::Failed)
                );
                let zone = ZoneExpiry {
                    blocked,
                    retry_at: retry
                        .filter(|_| retried)
                        .and_then(|retry| seconds(wall_now + (retry - now))),
                    version: entry.version.clone(),
                };
                (id.as_str().to_owned(), zone)
            })
            .collect();
        let holds = |reason: ExpiryBlocked| zones.values().any(|zone| zone.blocked == Some(reason));
        // The verdict of the gate and an incoherent sample, from the read or from what a sweep met
        // since, and only where they hold a zone (reviews ES22-002, ES22-A-001).
        let waits = || {
            self.entries
                .values()
                .filter(|entry| entry.past)
                .filter_map(|entry| entry.waits)
        };
        let verdict = match self.clock {
            Some(ClockRead::Blocks(Blocked::Gate(verdict))) => Some(verdict),
            _ => waits().find_map(|waits| match waits {
                Waiting::Blocked(ClockBlock::Gate(verdict)) => Some(verdict),
                _ => None,
            }),
        };
        let gate = verdict
            .filter(|_| holds(ExpiryBlocked::Gate))
            .map(|verdict| match verdict {
                tadoru_core::Clock::Wrong => ExpiryGate::Wrong,
                _ => ExpiryGate::Unconfirmed,
            });
        let unsampled = holds(ExpiryBlocked::Clock)
            && (matches!(self.clock, Some(ClockRead::Blocks(Blocked::Unsampled)))
                || waits().any(|waits| waits == Waiting::Blocked(ClockBlock::Unsampled)));
        ExpiryReport {
            task,
            checked_at: seconds(wall),
            gate,
            unsampled,
            zones,
        }
    }

    /// The zones with a group past their time at the last read, for the end of the task.
    pub(crate) fn past(&self) -> Vec<String> {
        self.entries
            .iter()
            .filter(|(_, entry)| entry.past)
            .map(|(id, _)| id.as_str().to_owned())
            .collect()
    }

    /// The reason of `entry`, which has a group past its time; `waiting` says that its retry
    /// waits.
    fn reason(&self, entry: &Entry, waiting: bool) -> Option<ExpiryBlocked> {
        match self.clock {
            Some(ClockRead::Blocks(Blocked::Gate(_))) => return Some(ExpiryBlocked::Gate),
            Some(ClockRead::Blocks(_) | ClockRead::Gone(_)) | None => {
                return Some(ExpiryBlocked::Clock);
            }
            Some(ClockRead::Runs { .. }) => {}
        }
        if entry.past && entry.due.is_none() {
            return Some(ExpiryBlocked::Outage);
        }
        if let Some(parked) = entry.parked {
            return Some(ExpiryBlocked::State(state_of(parked)));
        }
        match entry.waits {
            Some(Waiting::Passed(passed)) => {
                return passed_state(passed).map(ExpiryBlocked::State);
            }
            Some(Waiting::Blocked(ClockBlock::Gate(_))) => return Some(ExpiryBlocked::Gate),
            Some(Waiting::Blocked(_)) => return Some(ExpiryBlocked::Clock),
            Some(Waiting::Nothing) | None => {}
        }
        match (entry.held, waiting) {
            (Some(Held::Refused(SweepCheck::CrossFile)), true) => Some(ExpiryBlocked::CrossFile),
            (Some(Held::Refused(_)), true) => Some(ExpiryBlocked::Rule),
            (Some(Held::Failed), true) => Some(ExpiryBlocked::Failed),
            _ => None,
        }
    }
}

/// The state word of a parked zone.
fn state_of(parked: Parked) -> ExpiryState {
    match parked {
        Parked::Frozen => ExpiryState::Frozen,
        Parked::Off => ExpiryState::Off,
        Parked::Stopped => ExpiryState::Stopped,
        Parked::AtFiles => ExpiryState::AtFiles,
        Parked::Unsettled => ExpiryState::Unsettled,
        Parked::Listed => ExpiryState::Listed,
    }
}

/// The state word of a state that the writer passed over, or `None` for a zone with no `expiry`.
fn passed_state(passed: PassedOver) -> Option<ExpiryState> {
    match passed {
        PassedOver::Off => Some(ExpiryState::Off),
        PassedOver::Stopped => Some(ExpiryState::Stopped),
        PassedOver::Frozen => Some(ExpiryState::Frozen),
        PassedOver::Unsettled => Some(ExpiryState::Unsettled),
        PassedOver::AtFiles => Some(ExpiryState::AtFiles),
        PassedOver::Listed => Some(ExpiryState::Listed),
        PassedOver::Received => Some(ExpiryState::Received),
        PassedOver::NotHeld | PassedOver::ExpiryOff => None,
    }
}

/// The limit of the warnings: one for each key a day at most (decision 545). The time of the last
/// warning of each key is kept whatever the reason of the zone is now, so reasons that alternate
/// do not repeat a warning within the day (review ES22-P-010).
#[derive(Debug, Default)]
pub(crate) struct Warnings {
    last: HashMap<(String, &'static str), Instant>,
}

impl Warnings {
    /// Whether the warning of `key` goes to the log at `now`.
    pub(crate) fn due(&mut self, key: (String, &'static str), now: Instant) -> bool {
        match self.last.get(&key) {
            Some(last) if now < *last + WARN_EVERY => false,
            _ => {
                self.last.insert(key, now);
                true
            }
        }
    }

    /// Forget the zones that `keep` does not hold, so the map holds the zones of the report alone.
    pub(crate) fn keep(&mut self, keep: &dyn Fn(&str) -> bool) {
        self.last
            .retain(|(zone, _), _| zone.is_empty() || keep(zone));
    }
}
