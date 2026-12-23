//! The secondary catalog zones of the refresh task: the bounds of the transfer of a catalog zone
//! and of its copy.
//!
//! A catalog zone lists members, not answers, so its copy is far smaller than a zone can be. A try
//! of a catalog zone reads each transfer under [`catalog_limits`], in place of the bounds of a
//! secondary, whose bound of records stops a whole copy past [`CATALOG_RECORDS`] records, and it
//! refuses an applied copy past that bound before its load. A transfer past a bound of an IXFR
//! asks AXFR once, and the copy that it builds holds to the bound too. So a hostile primary that
//! sends a huge catalog, or that grows one by small IXFR, costs one failed try, and the copy that
//! serves stays. A copy that came another way, from the disk or with a zone that turned into a
//! catalog zone, meets the bound in the plan, which reads it as broken.
//!
//! [`Syncs`] keeps the sync of the members of each secondary catalog zone: the triggers, one round
//! at a time over every catalog zone ([`round`]), the pace of the bounds of a day ([`pace`]), and
//! the report `zone::CatalogReports`, with its metrics ([`meters`]).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use config::{SyncEnded, Unplanned};
use dns_proto::Serial;
use dns_proto::transfer::Limits;
use tadoru_core::ClockGate;
use tokio::time::Instant;
use zone::ZoneId;
use zone::catalog::{
    Bound, CatalogReport, CatalogReports, CatalogState, LastSync, Planned, Reason, SyncOutcome,
};
use zone::copy::CopyDeadline;

use pace::{Accounting, Pace};
use round::{Done, Seen, wall_of};

use super::{REMOVAL_RETRY, Wall};

mod logged;
mod meters;
mod pace;
mod release;
mod round;

pub use logged::REFUSED_SEEN;
pub use pace::{SYNC_DAY, SYNC_GAP};
pub(super) use round::{RoundEnd, RoundIn, round};

pub use zone::catalog::CATALOG_RECORDS;

/// The octets of one transfer of a catalog zone.
pub const CATALOG_OCTETS: usize = 8 * 1024 * 1024;

/// The messages of one transfer of a catalog zone.
pub const CATALOG_MESSAGES: usize = 2_048;

/// The bounds of the reader of a transfer of a catalog zone: both SOA records count among its
/// records, as for a secondary.
pub(super) fn catalog_limits() -> Limits {
    Limits {
        records: CATALOG_RECORDS + 1,
        messages: CATALOG_MESSAGES,
        octets: CATALOG_OCTETS,
    }
}

/// The words of a copy of a catalog zone of `records` records, past [`CATALOG_RECORDS`], or `None`
/// where it holds to the bound.
pub(super) fn oversized(records: usize) -> Option<String> {
    (records > CATALOG_RECORDS).then(|| {
        format!(
            "the catalog zone holds {records} records, and a catalog zone holds at most \
             {CATALOG_RECORDS}"
        )
    })
}

/// The target of the log events of the sync: the path of this module in the binary, below the
/// target of the refresh task, so a filter of `tadoru::secondary` takes it too.
const TARGET: &str = "tadoru::secondary::catalog";

/// The words of the last try of a catalog zone with no copy, by its id.
type Detail<'a> = &'a dyn Fn(&ZoneId) -> Option<String>;

/// The least time between the starts of two rounds, so the triggers of that time give one round.
const ROUND_FLOOR: Duration = Duration::from_secs(1);

/// How often the task asks the clock gate again while the gate does not trust the wall clock, and
/// the pace of a start waits for it.
const CLOCK_POLL: Duration = Duration::from_secs(10);

/// What the task saw of a secondary catalog zone in the published set: whether it is on, the
/// serial of its copy, its stop, and the cell of the deadline of its copy, which each load makes
/// anew. A look that differs from the last one is a trigger: a load, a check that brings an
/// expired copy back, a stop, and a catalog zone turned on or off.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Look {
    on: bool,
    serial: Option<Serial>,
    stop: Option<String>,
    copy: Option<CopyDeadline>,
}

impl Look {
    /// The look of zone `id` in `published`.
    fn of(published: &settings::Snapshot, id: &ZoneId) -> Self {
        let zone = super::zone_of(published, id);
        Self {
            on: zone.is_some_and(zone::Zone::enabled),
            serial: zone.and_then(zone::Zone::held_soa).map(|soa| soa.serial),
            stop: zone.and_then(zone::Zone::stopped).map(str::to_owned),
            copy: zone.and_then(zone::Zone::copy_deadline).cloned(),
        }
    }
}

/// The sync of the secondary catalog zones that the task runs: the triggers, the round that runs,
/// the pace, and the report.
///
/// A trigger asks for a round: the start, each new revision in force, a look of a catalog zone
/// that changed, a moment of the pace that came (the end of a gap, of a backoff, of the bound of
/// a day, a move of the window where a name waits for it), a fence, and a read that failed. A
/// round plans every catalog zone, so a lost trigger costs nothing.
pub(super) struct Syncs {
    reports: Arc<arc_swap::ArcSwap<CatalogReports>>,
    clock: Arc<ClockGate>,
    /// The clock of the accounts, from the first reading of the wall clock that `clock` trusted.
    accounting: Option<Accounting>,
    pace: Arc<Mutex<Pace>>,
    /// The secondary catalog zones of the revision that the task follows, on or off.
    ids: BTreeSet<ZoneId>,
    looks: BTreeMap<ZoneId, Look>,
    /// A trigger came since the start of the last round.
    wanted: bool,
    /// A round runs.
    running: bool,
    /// The start of the last round, which the floor counts from.
    started: Option<Instant>,
    /// The moment a round is due by the pace, a retry, or the clock gate.
    due: Option<Instant>,
    states: BTreeMap<ZoneId, CatalogReport>,
    /// The releases that wait for a round.
    releases: release::Queue,
    /// What the log remembers of each catalog zone.
    logs: BTreeMap<ZoneId, logged::Logged>,
    /// Every refusal of the last plan of each catalog zone, by reason, past the first that its
    /// report keeps.
    refused: BTreeMap<ZoneId, meters::Refusals>,
    /// The member zones of the secondary catalog zones of the revision that the task follows.
    members: usize,
}

impl Syncs {
    /// The sync, which stores its report in `reports`, and whose start waits until `clock` trusts
    /// the wall clock.
    pub(super) fn new(
        reports: Arc<arc_swap::ArcSwap<CatalogReports>>,
        clock: Arc<ClockGate>,
    ) -> Self {
        Self {
            reports,
            clock,
            accounting: None,
            pace: Arc::default(),
            ids: BTreeSet::new(),
            looks: BTreeMap::new(),
            wanted: false,
            running: false,
            started: None,
            due: None,
            states: BTreeMap::new(),
            releases: release::Queue::default(),
            logs: BTreeMap::new(),
            refused: BTreeMap::new(),
            members: 0,
        }
    }

    /// Queue `release` for the next round, which comes at once after the floor.
    pub(super) fn queue(&mut self, release: zone::catalog::CatalogRelease) {
        self.releases.push(release);
    }

    /// Follow `ids`, the secondary catalog zones of a new revision in force, or of the first
    /// revision of the task, with the zones of `published` as they serve now. Each id that the
    /// task did not know takes its look at once, before any try of it can start, so its first
    /// load is a trigger. The revision is a trigger.
    pub(super) fn follow(&mut self, ids: BTreeSet<ZoneId>, published: &settings::Snapshot) {
        for id in &ids {
            if !self.looks.contains_key(id) {
                self.looks.insert(id.clone(), Look::of(published, id));
            }
        }
        self.looks.retain(|id, _| ids.contains(id));
        self.states.retain(|id, _| ids.contains(id));
        self.logs.retain(|id, _| ids.contains(id));
        self.refused.retain(|id, _| ids.contains(id));
        round::locked(&self.pace).keep(&|id| ids.contains(id));
        self.members = members_of(published);
        self.ids = ids;
        self.wanted = true;
        self.publish();
    }

    /// Take the look of each catalog zone in `published`, at the top of a turn. A look that changed
    /// is a trigger.
    pub(super) fn track(&mut self, published: &settings::Snapshot, shared: &super::Shared) {
        #[cfg(not(test))]
        let _ = shared;
        for (id, look) in &mut self.looks {
            let now = Look::of(published, id);
            if *look != now {
                *look = now;
                self.wanted = true;
                #[cfg(test)]
                shared
                    .hooks
                    .catalog
                    .looks_changed
                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            }
        }
    }

    /// Ask for a round: a catalog zone gained the proof of its `primary_key`, which changes no look.
    /// It holds also while a round runs, which clears `wanted` only at its start, so the next round
    /// comes after the floor.
    pub(super) fn want(&mut self) {
        self.wanted = true;
    }

    /// Whether a trigger came since the last call, which this call takes. The tests of the catalog
    /// zones alone call it, in a build with debug assertions.
    #[cfg(all(test, debug_assertions))]
    pub(super) fn take_wanted(&mut self) -> bool {
        std::mem::take(&mut self.wanted)
    }

    /// Whether a round is due at `now`: none runs, the floor passed since the last, and a trigger
    /// came or a moment of the pace passed. A release that waits is due with no catalog zone too,
    /// so it gets its answer.
    pub(super) fn due(&self, now: Instant) -> bool {
        !self.running
            && (!self.ids.is_empty() || !self.releases.is_empty())
            && self
                .started
                .is_none_or(|started| now >= started + ROUND_FLOOR)
            && (self.wanted || !self.releases.is_empty() || self.due.is_some_and(|due| due <= now))
    }

    /// When the task wakes for the next round, where one waits.
    pub(super) fn wake(&self) -> Option<Instant> {
        if self.running || (self.ids.is_empty() && self.releases.is_empty()) {
            return None;
        }
        let floor = self.started.map(|started| started + ROUND_FLOOR);
        let wanted =
            (self.wanted || !self.releases.is_empty()).then(|| floor.unwrap_or_else(Instant::now));
        let due = self
            .due
            .map(|due| floor.map_or(due, |floor| due.max(floor)));
        wanted.into_iter().chain(due).min()
    }

    /// What the round that starts now takes, with the wall clock of `shared`. Until the clock gate
    /// trusts the wall clock, each round asks it, and the first reading that it trusts starts the
    /// clock of the accounts, with the two moments of the monotonic clock around the reading.
    pub(super) fn input(&mut self, shared: &super::Shared) -> RoundIn {
        let wall = shared.wall;
        self.running = true;
        self.started = Some(Instant::now());
        self.wanted = false;
        self.due = None;
        if self.accounting.is_none() {
            let before = Instant::now();
            let now = wall.now();
            let after = Instant::now();
            #[cfg(test)]
            let (before, now, after) = shared.hooks.catalog.sampled((before, now, after));
            if !self.clock.clock(now, std::time::Instant::now()).grace() {
                self.accounting = Some(Accounting::new(before, now, after));
            }
        }
        RoundIn {
            ids: self.ids.iter().cloned().collect(),
            pace: Arc::clone(&self.pace),
            wall,
            accounting: self.accounting,
            release: self.releases.take(),
        }
    }

    /// Take the end of the round, or `None` where it ended abnormally: it panicked, the applier
    /// work stopped with no answer, or the task stops. `detail` gives the words of the last try
    /// of a catalog zone with no copy. An abnormal end fences the pace, and a round is due after
    /// [`REMOVAL_RETRY`].
    pub(super) fn ended(
        &mut self,
        end: Option<RoundEnd>,
        detail: &dyn Fn(&ZoneId) -> Option<String>,
        wall: Wall,
    ) {
        self.running = false;
        let now = (wall.now(), Instant::now());
        let Some(mut end) = end else {
            round::locked(&self.pace).fence(now.1);
            self.due = Some(now.1 + REMOVAL_RETRY);
            return;
        };
        let released = end.released.take();
        let mut due: Vec<Instant> = Vec::new();
        if let Some(why) = &end.unread {
            tracing::warn!(target: TARGET, %why, "the syncs of the catalog zones did not read from the ledger, so no catalog zone syncs, and the task tries again");
            due.push(now.1 + REMOVAL_RETRY);
        }
        if let Some(why) = &end.unsettled {
            tracing::warn!(target: TARGET, %why, "the syncs that the recovery of the start finished took no time in the ledger, so the next start counts them a full day again");
        }
        // The gate is asked again while it does not trust the wall clock. Once it does, a read
        // that failed waits for its retry.
        if self.accounting.is_none() && locked_unread(&self.pace) {
            due.push(now.1 + CLOCK_POLL);
        }
        let mut logs = std::mem::take(&mut self.logs);
        for (id, seen) in end.seen {
            // A catalog zone that a revision removed during the round has no report.
            if !self.ids.contains(&id) {
                continue;
            }
            let report = self.states.remove(&id);
            let logged = logs.entry(id.clone()).or_default();
            let mut budget = false;
            let mut refusals = None;
            let Some(report) = self.report(
                &id,
                seen,
                report,
                (detail, logged, &mut refusals),
                now,
                &mut due,
                &mut budget,
            ) else {
                // A catalog zone with no report, as one that is gone, keeps no refusal in the
                // gauge.
                self.refused.remove(&id);
                continue;
            };
            if let Some(refusals) = refusals {
                self.refused.insert(id.clone(), refusals);
            }
            if budget && let Some(frees) = round::locked(&self.pace).window_frees(now.1) {
                due.push(frees);
                let frees = super::seconds(wall_of(frees, now)).to_string();
                logged.paced(&id, logged::Daily::Names, &frees);
            }
            self.states.insert(id, report);
        }
        self.logs = logs;
        if end.unread.is_none() && !round::locked(&self.pace).known() && !locked_unread(&self.pace)
        {
            // A fence reads the ledger in the next round, after the floor alone. A read that
            // failed waits for its retry.
            self.wanted = true;
        }
        self.due = due.into_iter().min();
        self.publish();
        // The answer comes after the report, so a read of the report after it shows the sync.
        if let Some((pending, answer)) = released {
            if let zone::catalog::CatalogReleased::Synced(synced) = &answer {
                tracing::info!(target: TARGET, revision = ?synced.revision, added = synced.added, removed = synced.removed, changed = synced.changed, "a catalog zone changed its members by a release of the operator");
            }
            pending.answer(answer);
        }
    }

    /// The report of `id` after the round saw `seen`, from the report before, or `None` where the
    /// catalog zone is gone. It adds the moments that a round is due at to `due`, notes in
    /// `budget` a name that waits for the window, and gives in `refusals` every refusal of a plan
    /// whose refusals the report takes. It counts each plan that ended in an outcome.
    #[allow(clippy::too_many_arguments)]
    fn report(
        &self,
        id: &ZoneId,
        seen: Seen,
        before: Option<CatalogReport>,
        (detail, logged, refusals): (
            Detail<'_>,
            &mut logged::Logged,
            &mut Option<meters::Refusals>,
        ),
        now: (SystemTime, Instant),
        due: &mut Vec<Instant>,
        budget: &mut bool,
    ) -> Option<CatalogReport> {
        // A catalog zone inside its gap keeps the report of its last plan, and has none before it.
        if let Seen::Deferred(gap) = seen {
            due.push(gap);
            return before;
        }
        let mut report = before.unwrap_or_else(|| CatalogReport::new(CatalogState::Valid));
        let sync = |outcome: SyncOutcome, planned: &Planned, revision: Option<u64>| LastSync {
            at: now.0,
            outcome,
            revision,
            added: planned.add().len(),
            removed: planned.remove().len(),
            changed: planned.change().len(),
        };
        let (serial, done) = match seen {
            Seen::Deferred(_) => return Some(report),
            Seen::PlanFailed { words, zone_state } => {
                if !zone_state {
                    due.push(now.1 + REMOVAL_RETRY);
                }
                set(&mut report, CatalogState::Failed, Some(words));
                return Some(report);
            }
            Seen::Unplanned(unplanned) => {
                if let Unplanned::Broken(broken) = &unplanned {
                    let serial = self.looks.get(id).and_then(|look| look.serial);
                    logged.broken(id, serial, &broken.to_string());
                }
                return unplanned_report(id, unplanned, report, detail);
            }
            Seen::Planned { serial, done } => (serial, *done),
        };
        report.serial = Some(serial);
        report.frees_at = None;
        let planned = match done {
            // Neither the plan nor its refusals say anything while every bound counts as spent.
            Done::Unread => {
                let words = "waits until the clock gate trusts the wall clock of the server";
                set(&mut report, CatalogState::Paced, Some(String::from(words)));
                return Some(report);
            }
            Done::Over(over) => {
                logged.over(id, serial, &over);
                let bound = match over.bound() {
                    Bound::MaxMembers => "max_members",
                    Bound::MaxZones => "the zones of the server",
                };
                let words = format!(
                    "the plan gives {} against {bound} of {}, so the catalog zone is not processed",
                    over.count(),
                    over.limit()
                );
                set(&mut report, CatalogState::OverLimit, Some(words));
                report.held = None;
                return Some(report);
            }
            Done::Ended(SyncEnded::Over(over)) => {
                return self.report(
                    id,
                    Seen::Planned {
                        serial,
                        done: Box::new(Done::Over(over)),
                    },
                    Some(report),
                    (detail, logged, refusals),
                    now,
                    due,
                    budget,
                );
            }
            Done::Ended(SyncEnded::Unplanned(unplanned)) => {
                return unplanned_report(id, unplanned, report, detail);
            }
            Done::Held(planned, held) | Done::Ended(SyncEnded::Held(planned, held)) => {
                logged.held(id, &held);
                set(
                    &mut report,
                    CatalogState::Held,
                    Some(String::from(held.reason().word())),
                );
                meters::synced(SyncOutcome::Held);
                report.last_sync = Some(sync(SyncOutcome::Held, &planned, None));
                report.held = Some(held);
                planned
            }
            Done::Unchanged(planned) | Done::Ended(SyncEnded::Empty(planned)) => {
                if report.state != CatalogState::Failed {
                    set(&mut report, CatalogState::Valid, None);
                }
                // A plan that changes nothing counts each time, but it keeps the last sync that
                // applied in the report, and takes the place of any other outcome.
                meters::synced(SyncOutcome::Unchanged);
                let applied = report
                    .last_sync
                    .as_ref()
                    .is_some_and(|last| last.outcome == SyncOutcome::Applied);
                if !applied {
                    report.last_sync = Some(sync(SyncOutcome::Unchanged, &planned, None));
                }
                report.held = None;
                planned
            }
            Done::Ended(SyncEnded::CatalogMoved { .. }) => return Some(report),
            Done::Paced(planned, frees) => {
                let words = match frees {
                    Some(_) => "waits for its daily bound of syncs",
                    None => "waits until the clock gate trusts the wall clock of the server",
                };
                set(&mut report, CatalogState::Paced, Some(String::from(words)));
                report.frees_at = frees.map(|frees| wall_of(frees, now));
                if let Some(frees) = frees {
                    due.push(frees);
                    let at = super::seconds(wall_of(frees, now)).to_string();
                    logged.paced(id, logged::Daily::Syncs, &at);
                }
                meters::synced(SyncOutcome::Paced);
                report.last_sync = Some(sync(SyncOutcome::Paced, &planned, None));
                planned
            }
            Done::Waiting(planned, until) => {
                due.push(until);
                planned
            }
            Done::Withheld(planned) => planned,
            Done::Applied { planned, revision } => {
                logged.applied(id, serial, revision, &planned);
                set(&mut report, CatalogState::Valid, None);
                meters::synced(SyncOutcome::Applied);
                report.last_sync = Some(sync(SyncOutcome::Applied, &planned, Some(revision)));
                report.held = None;
                planned
            }
            Done::Failed { planned, words } => {
                tracing::warn!(target: TARGET, catalog = %id, serial = serial.value(), refusal = %words, "the sync of a catalog zone failed");
                set(&mut report, CatalogState::Failed, Some(words));
                meters::synced(SyncOutcome::Failed);
                report.last_sync = Some(sync(SyncOutcome::Failed, &planned, None));
                if let Some(until) = round::locked(&self.pace).backoff_end(id) {
                    due.push(until);
                }
                planned
            }
            Done::Unknown { planned, words } => {
                tracing::warn!(target: TARGET, catalog = %id, serial = serial.value(), refusal = %words, "the sync of a catalog zone failed, and the task reads the ledger again");
                let words = format!(
                    "the outcome of the sync is not known yet, and the task reads the ledger \
                     again: {words}"
                );
                set(&mut report, CatalogState::Failed, Some(words));
                meters::synced(SyncOutcome::Unknown);
                report.last_sync = Some(sync(SyncOutcome::Unknown, &planned, None));
                planned
            }
        };
        // A refusal of the budget waits for the window only where the window limits the plan, and
        // not the free rows of the witness.
        *budget |= planned.by_window()
            && planned
                .refused()
                .iter()
                .any(|refused| *refused.reason() == Reason::WitnessBudget);
        logged.refused(id, serial, &planned);
        report.set_refused(planned.refused());
        *refusals = Some(meters::refusals(planned.refused()));
        report.leaving = planned.moving().to_vec();
        Some(report)
    }

    /// Store the report of every catalog zone where it changed, and set every label of the gauges,
    /// also where no report changed, as after a follow.
    fn publish(&self) {
        let reports = CatalogReports {
            catalogs: self.states.clone(),
        };
        if **self.reports.load() != reports {
            self.reports.store(Arc::new(reports));
        }
        meters::set(
            &meters::states(&self.ids, &self.states),
            self.refused.values(),
            self.members,
        );
    }
}

/// The gauges read 0 once the task that owns the sync ends, however it ends.
impl Drop for Syncs {
    fn drop(&mut self) {
        meters::zeroed();
    }
}

/// The member zones of the secondary catalog zones of `published`: each zone of the operator whose
/// `member_of` names one, on or off.
fn members_of(published: &settings::Snapshot) -> usize {
    published
        .zones
        .iter()
        .filter(|zone| zone.origin() == zone::Origin::Operator)
        .filter(|zone| {
            zone.overrides().consumer().is_some_and(|consumer| {
                published
                    .secondary_catalogs
                    .contains_key(consumer.catalog())
            })
        })
        .count()
}

/// Whether the pace waits for its first read since the start.
fn locked_unread(pace: &Mutex<Pace>) -> bool {
    round::locked(pace).unread()
}

/// Set the state and the reason of `report`.
fn set(report: &mut CatalogReport, state: CatalogState, reason: Option<String>) {
    report.state = state;
    report.reason = reason;
}

/// The report of `id`, which gives no plan for `unplanned`, from `report`, or `None` where it is
/// gone. `detail` gives the words of the last try of a catalog zone with no copy.
fn unplanned_report(
    id: &ZoneId,
    unplanned: Unplanned,
    mut report: CatalogReport,
    detail: &dyn Fn(&ZoneId) -> Option<String>,
) -> Option<CatalogReport> {
    let (state, reason) = match unplanned {
        Unplanned::Gone => return None,
        Unplanned::Off => (CatalogState::Off, None),
        Unplanned::Stopped(reason) => (CatalogState::Stopped, Some(reason.to_string())),
        // The reason alone: the words of the last try can be of an old success, or older than the
        // round. The zone shows its last try.
        Unplanned::Unproven => (
            CatalogState::Unloaded,
            Some(String::from(
                "the copy of the catalog zone waits for a whole transfer signed by its \
                 primary_key, so no member changes",
            )),
        ),
        Unplanned::Unencrypted => (
            CatalogState::Unloaded,
            Some(String::from(
                "the copy of the catalog zone waits for a whole transfer over its TLS or QUIC in \
                 force, so no member changes",
            )),
        ),
        Unplanned::Unloaded => (
            CatalogState::Unloaded,
            Some(detail(id).unwrap_or_else(|| String::from("the catalog zone holds no copy yet"))),
        ),
        Unplanned::Expired => (
            CatalogState::Expired,
            Some(String::from(
                "the copy passed its deadline, and no check of the primaries worked since",
            )),
        ),
        Unplanned::Broken(broken) => (CatalogState::Broken, Some(broken.to_string())),
    };
    set(&mut report, state, reason);
    report.held = None;
    report.frees_at = None;
    Some(report)
}

/// A step of a test that runs once with the manager.
#[cfg(test)]
pub(super) type Step = Box<dyn FnOnce(&config::ConfigManager) + Send>;

/// The three readings of the clocks that ask the clock gate: the monotonic clock before, the wall
/// clock, and the monotonic clock after.
#[cfg(test)]
pub(super) type Readings = (
    tokio::time::Instant,
    std::time::SystemTime,
    tokio::time::Instant,
);

/// A change of the readings that ask the clock gate, which a test sets.
#[cfg(test)]
pub(super) type Sample = Box<dyn FnOnce(Readings) -> Readings + Send>;

/// A step of a test that runs each time with the manager.
#[cfg(test)]
pub(super) type EachStep = Arc<dyn Fn(&config::ConfigManager) + Send + Sync>;

/// The hooks of the tests of the sync of the catalog zones.
#[cfg(test)]
#[derive(Default)]
pub(super) struct CatalogHooks {
    pub(super) rounds_started: std::sync::atomic::AtomicUsize,
    pub(super) rounds_ended: std::sync::atomic::AtomicUsize,
    /// The ends of the rounds that the loop took, an abnormal end included.
    pub(super) rounds_joined: std::sync::atomic::AtomicUsize,
    pub(super) plans: std::sync::atomic::AtomicUsize,
    pub(super) submits: std::sync::atomic::AtomicUsize,
    /// The answers `AlreadyFailed` that a round took.
    pub(super) repeats: std::sync::atomic::AtomicUsize,
    /// The looks of a catalog zone that changed, each a trigger.
    pub(super) looks_changed: std::sync::atomic::AtomicUsize,
    /// A step that the next submit runs right before it, after its plan.
    pub(super) between: Mutex<Option<Step>>,
    /// A step that each plan and each submit of a round runs right before it.
    pub(super) each_plan: Mutex<Option<EachStep>>,
    /// A step that the next read of the ledger runs right after its query, before the pace maps
    /// its rows.
    pub(super) read: Mutex<Option<Step>>,
    /// A step that the next read of a start runs right before its query.
    pub(super) query: Mutex<Option<Step>>,
    /// A change of the next three readings of the clocks that ask the clock gate: the monotonic
    /// clock before, the wall clock, and the monotonic clock after.
    pub(super) sample: Mutex<Option<Sample>>,
    /// The round panics right after the submit of this count returned, before the pace counts it,
    /// where it is not 0.
    pub(super) panic_after: std::sync::atomic::AtomicUsize,
}

#[cfg(test)]
impl std::fmt::Debug for CatalogHooks {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.debug_struct("CatalogHooks").finish_non_exhaustive()
    }
}

#[cfg(test)]
impl CatalogHooks {
    /// Run the step that a test set before the next submit.
    pub(super) fn between_plan_and_submit(&self, manager: &config::ConfigManager) {
        let step = self
            .between
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        if let Some(step) = step {
            step(manager);
        }
    }

    /// Run the step that a test set before the next query of a start.
    pub(super) fn before_read(&self, manager: &config::ConfigManager) {
        let step = self
            .query
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        if let Some(step) = step {
            step(manager);
        }
    }

    /// The readings of the clocks that ask the clock gate, as the change that a test set gives
    /// them.
    pub(super) fn sampled(&self, readings: Readings) -> Readings {
        let sample = self
            .sample
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        sample.map_or(readings, |sample| sample(readings))
    }

    /// Run the step that a test set after the next query of the ledger.
    pub(super) fn after_read(&self, manager: &config::ConfigManager) {
        let step = self
            .read
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        if let Some(step) = step {
            step(manager);
        }
    }

    /// Run the step that a test set before each plan and each submit.
    pub(super) fn before_plan(&self, manager: &config::ConfigManager) {
        let step = self
            .each_plan
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        if let Some(step) = step {
            step(manager);
        }
    }

    /// Panic where the submit that returned is the one that the test named.
    pub(super) fn after_submit(&self) {
        let at = self.panic_after.load(std::sync::atomic::Ordering::SeqCst);
        if at != 0 && self.submits.load(std::sync::atomic::Ordering::SeqCst) == at {
            self.panic_after
                .store(0, std::sync::atomic::Ordering::SeqCst);
            panic!("the round panics after a submit, as a test asks");
        }
    }
}
