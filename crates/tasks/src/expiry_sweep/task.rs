//! The task of the expiry sweep: its four wakes, its reads on the blocking pool, its rounds of
//! sweeps, and its stop.

use std::sync::Arc;
use std::time::Duration;
use tadoru_core::UnixSeconds;

use config::{ConfigManager, ExpiryOutcome};
use tokio::time::Instant;
use zone_store::zone_clock::{ClockGone, SharedClock};

use super::schedule::{ClockRead, POLL, Parked, Read, Schedule, Trigger, Warnings, ZoneRead};
use tadoru_core::{ExpiryBlocked, ExpiryReport, ExpiryTask};

/// The target of the log events of this module: its path in the crate `tadoru`.
const TARGET: &str = "tadoru::expiry_sweep::task";

/// How long a publish waits for the read that it causes, at most, from the first publish that
/// waits: so many publishes in a row cost one read a second. The stop, the clock and the timers do
/// not wait for it.
const COALESCE: Duration = Duration::from_secs(1);

/// What the task sweeps with.
pub struct Sweeper {
    pub(crate) manager: Arc<ConfigManager>,
    pub(crate) live: Arc<settings::Live>,
    pub(crate) clock: Arc<SharedClock>,
    /// Whether an update holds a place in the queue of the query path, which a due zone gives way
    /// to for 10 minutes at most.
    pub(crate) busy: Arc<dyn Fn() -> bool + Send + Sync>,
    /// Where the task publishes what it knows, for the API.
    pub(crate) report: Arc<arc_swap::ArcSwap<ExpiryReport>>,
    /// A test runs it inside the blocking closure of each sweep, before the writer, so a hook of a
    /// thread arms on the thread of the writer.
    #[cfg(test)]
    pub(crate) before_sweep: Option<BeforeSweep>,
    /// A test runs it at the top of each loop, right after the task took the counts of the clock
    /// and of the publishes, with the number of the loop.
    #[cfg(test)]
    pub(crate) after_seen: Option<Arc<dyn Fn(usize) + Send + Sync>>,
    /// A test runs it at the start of the blocking read, before the sample of the clock.
    #[cfg(test)]
    pub(crate) before_read: Option<Arc<dyn Fn() + Send + Sync>>,
    /// A test runs it inside the blocking read, between the read of the zones and the read of their
    /// versions.
    #[cfg(test)]
    pub(crate) between_reads: Option<Arc<dyn Fn() + Send + Sync>>,
    /// The reads and the sweeps of the task, for a test.
    #[cfg(test)]
    pub(crate) counts: Arc<Counts>,
}

impl Sweeper {
    /// The sweeper of the server: `busy` says whether an update waits in the queue.
    pub fn new(
        manager: Arc<ConfigManager>,
        live: Arc<settings::Live>,
        clock: Arc<SharedClock>,
        busy: Arc<dyn Fn() -> bool + Send + Sync>,
        report: Arc<arc_swap::ArcSwap<ExpiryReport>>,
    ) -> Self {
        Self {
            manager,
            live,
            clock,
            busy,
            report,
            #[cfg(test)]
            before_sweep: None,
            #[cfg(test)]
            after_seen: None,
            #[cfg(test)]
            before_read: None,
            #[cfg(test)]
            between_reads: None,
            #[cfg(test)]
            counts: Arc::default(),
        }
    }
}

/// What a test runs inside the blocking closure of a sweep of a zone.
#[cfg(test)]
pub(crate) type BeforeSweep = Arc<dyn Fn(&zone::ZoneId) + Send + Sync>;

/// The reads and the sweeps of the task, for a test.
#[cfg(test)]
#[derive(Debug, Default)]
pub(crate) struct Counts {
    pub(crate) reads: std::sync::atomic::AtomicUsize,
    pub(crate) sweeps: std::sync::atomic::AtomicUsize,
    /// The outcome of each sweep that returned, in order.
    pub(crate) outcomes: std::sync::Mutex<Vec<ExpiryOutcome>>,
}

/// The task and its stop.
pub struct Running {
    stop: tokio::sync::watch::Sender<bool>,
    task: tokio::task::JoinHandle<()>,
}

/// Start the task of `sweeper` on the runtime of the caller.
pub fn start(sweeper: Sweeper) -> Running {
    let (stop, stopped) = tokio::sync::watch::channel(false);
    // Made before the spawn and moved into the task, so an abort before its first poll still
    // publishes its end.
    let watch = Watch::new(Arc::clone(&sweeper.report));
    let task = tokio::spawn(run(sweeper, stopped, watch));
    Running { stop, task }
}

/// What the task publishes, and the one path of its end: the report, the gauge of each zone and the
/// warnings once a day. Its drop publishes the end, an unwind and an abort included.
struct Watch {
    report: Arc<arc_swap::ArcSwap<ExpiryReport>>,
    /// The reason of each zone that the gauge says now.
    gauges: std::collections::BTreeMap<String, &'static str>,
    warnings: Warnings,
    /// The words of the last refusal or failure of each zone, for the log alone.
    details: std::collections::HashMap<String, String>,
    /// How the task ended, where it ended by its own way; `None` is a failure.
    ended: Option<ExpiryTask>,
    /// The zones with a group past their time at the last report, which a failure holds.
    past: Vec<String>,
}

impl Watch {
    fn new(report: Arc<arc_swap::ArcSwap<ExpiryReport>>) -> Self {
        report.store(Arc::new(ExpiryReport::default()));
        Self {
            report,
            gauges: std::collections::BTreeMap::new(),
            warnings: Warnings::default(),
            details: std::collections::HashMap::new(),
            ended: None,
            past: Vec::new(),
        }
    }

    /// Publish the report of `schedule`, set the gauges from it and write the warnings that it is
    /// due.
    fn publish(&mut self, schedule: &Schedule, now: Instant) {
        let report = schedule.report(ExpiryTask::Running, now);
        self.past = schedule.past();
        self.gauge(&report);
        self.warn(&report, now);
        self.report.store(Arc::new(report));
    }

    /// Set the gauge of each zone of `report` to its reason, and to 0 the reason that a zone had
    /// before, or a zone that left. Each report sets every current gauge again, so a recorder that
    /// comes later reads it.
    fn gauge(&mut self, report: &ExpiryReport) {
        let set = |zone: &str, reason: &'static str, value: f64| {
            metrics::gauge!(config::telemetry::EXPIRY_BLOCKED, "zone" => zone.to_owned(), "reason" => reason)
                .set(value);
        };
        let mut now = std::collections::BTreeMap::new();
        for (zone, expiry) in &report.zones {
            if let Some(blocked) = expiry.blocked {
                now.insert(zone.clone(), blocked.as_str());
            }
        }
        for (zone, reason) in &self.gauges {
            if now.get(zone) != Some(reason) {
                set(zone, reason, 0.0);
            }
        }
        for (zone, reason) in &now {
            set(zone, reason, 1.0);
        }
        self.gauges = now;
    }

    /// The warnings that `report` is due, once a day for each zone and reason of `rule`,
    /// `cross-file` and `failed`, and once a day for the node for the gate and the clock. A state
    /// and the outage give none.
    fn warn(&mut self, report: &ExpiryReport, now: Instant) {
        let mut node: Option<&'static str> = None;
        for (zone, expiry) in &report.zones {
            match expiry.blocked {
                Some(blocked @ (ExpiryBlocked::Rule | ExpiryBlocked::CrossFile)) => {
                    if self.warnings.due((zone.clone(), blocked.as_str()), now) {
                        tracing::warn!(
                            target: TARGET,
                            zone = %zone,
                            reason = blocked.as_str(),
                            detail = self.details.get(zone).map_or("", String::as_str),
                            "an expiry sweep was refused, so its records stay, and the zone is tried \
                             again in an hour or after a change of its records"
                        );
                    }
                }
                Some(ExpiryBlocked::Failed) => {
                    if self.warnings.due((zone.clone(), "failed"), now) {
                        tracing::warn!(
                            target: TARGET,
                            zone = %zone,
                            detail = self.details.get(zone).map_or("", String::as_str),
                            "an expiry sweep failed, and the zone is tried again after its wait"
                        );
                    }
                }
                Some(ExpiryBlocked::Gate) => node = Some("gate"),
                Some(ExpiryBlocked::Clock) => node = node.or(Some("clock")),
                Some(ExpiryBlocked::Outage | ExpiryBlocked::State(_)) | None => {}
            }
        }
        match node {
            Some("gate") if self.warnings.due((String::new(), "gate"), now) => tracing::warn!(
                target: TARGET,
                "the clock gate does not trust the clock of this machine, so no record leaves at \
                 its expiry time until a time client sets it"
            ),
            Some("clock") if self.warnings.due((String::new(), "clock"), now) => tracing::warn!(
                target: TARGET,
                "the zone clock holds, so no record leaves at its expiry time; \
                 `tadoru health` says why, and `tadoru zone clock resume` ends a hold"
            ),
            _ => {}
        }
        self.warnings.keep(&|zone| report.zones.contains_key(zone));
        self.details
            .retain(|zone, _| report.zones.contains_key(zone));
    }
}

impl Drop for Watch {
    /// The end of the task: `Stopped` where a stop ended it, else `Failed`. At a stop each gauge
    /// goes to 0. At a failure each zone with a group past its time is held by the clock, since
    /// no sweep runs in this run.
    fn drop(&mut self) {
        let task = self.ended.unwrap_or(ExpiryTask::Failed);
        let mut last = ExpiryReport::clone(&self.report.load());
        last.task = task;
        match task {
            ExpiryTask::Failed => {
                for (zone, expiry) in &mut last.zones {
                    if self.past.contains(zone) {
                        expiry.blocked = Some(ExpiryBlocked::Clock);
                        expiry.retry_at = None;
                    }
                }
                self.gauge(&last);
            }
            _ => {
                for (zone, reason) in &self.gauges {
                    metrics::gauge!(
                        config::telemetry::EXPIRY_BLOCKED,
                        "zone" => zone.clone(),
                        "reason" => *reason
                    )
                    .set(0.0);
                }
                self.gauges.clear();
            }
        }
        self.report.store(Arc::new(last));
    }
}

impl Running {
    /// The task and its stop, for a test that waits for the task to end by itself while the stop
    /// stays alive.
    #[cfg(test)]
    pub(crate) fn parts_for_tests(
        self,
    ) -> (
        tokio::sync::watch::Sender<bool>,
        tokio::task::JoinHandle<()>,
    ) {
        (self.stop, self.task)
    }

    /// The stop: no sweep starts after it, and it returns once the sweep in flight has returned, so
    /// the zone clock can stop after it.
    pub async fn stop(self) {
        let _ = self.stop.send(true);
        if let Err(error) = self.task.await {
            tracing::error!(
                target: TARGET,
                error = %crate::ended(&error),
                "the task of the expiry sweep ended"
            );
        }
    }
}

/// The loop of the task, until `stop` says so, its sender goes, or the clock goes.
async fn run(sweeper: Sweeper, stop: tokio::sync::watch::Receiver<bool>, mut watch: Watch) {
    watch.ended = looped(&sweeper, stop, &mut watch).await;
}

/// The loop of [`run`]: how it ended, `None` for a failure.
async fn looped(
    sweeper: &Sweeper,
    mut stop: tokio::sync::watch::Receiver<bool>,
    watch: &mut Watch,
) -> Option<ExpiryTask> {
    let mut clock_changes = sweeper.clock.changes();
    let mut zones_changed = sweeper.live.zones_changed();
    let mut schedule = Schedule::default();
    let mut trigger = Trigger::Start;
    let mut swept = false;
    let mut versioned_before = true;
    // The counts that the task took last.
    let (mut clock_seen, mut zones_seen) = (*clock_changes.borrow(), *zones_changed.borrow());
    #[cfg(test)]
    let mut loops = 0_usize;
    loop {
        if *stop.borrow() {
            return Some(ExpiryTask::Stopped);
        }
        // Each count is taken and marked seen in one step, before the read, so a change after it
        // wakes the select below, and one before it is taken here: a publish or an event of the
        // clock that came during a round, or while a timer woke the task, is taken as what it is,
        // so a zone that waits for one is looked at again.
        let clock_count = *clock_changes.borrow_and_update();
        let zones_count = *zones_changed.borrow_and_update();
        let clock_moved = clock_count != clock_seen;
        let zones_moved = zones_count != zones_seen;
        (clock_seen, zones_seen) = (clock_count, zones_count);
        trigger = match trigger {
            Trigger::Timer if clock_moved => Trigger::Clock,
            Trigger::Timer if zones_moved => Trigger::Publish,
            trigger => trigger,
        };
        #[cfg(test)]
        if let Some(after_seen) = &sweeper.after_seen {
            after_seen(loops);
        }
        #[cfg(test)]
        {
            loops += 1;
        }
        // The states of the zones are read at the start, at a publish, at an event of the clock and
        // after a round that swept, and not at a timer alone, such as the poll of a zone that gives
        // way.
        let states = trigger != Trigger::Timer || swept;
        let (read, versioned, seen) = read(sweeper, states).await?;
        // A read with no versions looks again after a second, once, so the reasons show once the
        // view of the snapshot is out; a view that stays apart waits for the next wake.
        let again = (!versioned && versioned_before).then(|| Instant::now() + POLL);
        versioned_before = versioned;
        if let ClockRead::Gone(gone) = read.clock {
            return match gone {
                ClockGone::Poisoned => {
                    tracing::error!(
                        target: TARGET,
                        "the zone clock broke, so no record leaves at its expiry time in this run"
                    );
                    None
                }
                ClockGone::Stopped => Some(ExpiryTask::Stopped),
            };
        }
        schedule.refresh(&read, trigger, Instant::now());
        watch.publish(&schedule, Instant::now());
        swept = round(sweeper, &mut schedule, &stop, watch, &seen).await;
        if swept {
            // A round that swept reads again at once: its publish changed the zone, and a sweep
            // that the bound cut short is due again.
            trigger = Trigger::Timer;
            continue;
        }
        let Some(woken) = sleep(
            &schedule,
            again,
            (&mut stop, &mut clock_changes, &mut zones_changed),
        )
        .await
        else {
            return Some(ExpiryTask::Stopped);
        };
        trigger = woken;
    }
}

/// Sweep each zone that is due, one after the other, with the stop read before each. Whether any
/// sweep ran.
///
/// `seen` is the snapshot whose zones the read took. The writer judges the zone as it is when it
/// runs, so its outcome keeps the version of the read only where the live set is still `seen` after
/// it: no publish came between, so it judged those records. Else the zone has no version until the
/// next read, which the publish wakes.
async fn round(
    sweeper: &Sweeper,
    schedule: &mut Schedule,
    stop: &tokio::sync::watch::Receiver<bool>,
    watch: &mut Watch,
    seen: &Arc<settings::live::Snapshot>,
) -> bool {
    let mut swept = false;
    for id in schedule.due(Instant::now()) {
        if *stop.borrow() {
            return swept;
        }
        if schedule.gives_way(&id, Instant::now(), (sweeper.busy)()) {
            continue;
        }
        swept = true;
        match sweep(sweeper, id.clone()).await {
            Ok(outcome) => {
                #[cfg(test)]
                sweeper
                    .counts
                    .outcomes
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .push(outcome.clone());
                match &outcome {
                    ExpiryOutcome::Removed { removed, .. } => {
                        metrics::counter!(config::telemetry::RECORDS_EXPIRED, "zone" => id.as_str().to_owned())
                            .increment(u64::try_from(*removed).unwrap_or(u64::MAX));
                        watch.details.remove(id.as_str());
                    }
                    ExpiryOutcome::Refused { reason, .. }
                    | ExpiryOutcome::Failed { reason, .. } => {
                        watch.details.insert(id.as_str().to_owned(), reason.clone());
                    }
                    ExpiryOutcome::Deferred { reason } => {
                        tracing::debug!(target: TARGET, zone = %id, %reason, "an expiry sweep waits, and the zone is tried again in a minute");
                        watch.details.remove(id.as_str());
                    }
                    _ => {}
                }
                schedule.record(&id, &outcome, Instant::now());
                if !Arc::ptr_eq(&sweeper.live.snapshot(), seen) {
                    schedule.unversion(&id);
                }
                // Each outcome shows before the later zones of the round run.
                watch.publish(schedule, Instant::now());
            }
            Err(error) => {
                // A panic is a bug, so it is an error each time. The daily warning of the failure
                // follows too.
                tracing::error!(
                    target: TARGET,
                    zone = %id,
                    error = %crate::ended(&error),
                    "an expiry sweep panicked, and the zone is tried again after its wait"
                );
                watch
                    .details
                    .insert(id.as_str().to_owned(), String::from("the sweep panicked"));
                schedule.panicked(&id, Instant::now());
                if !Arc::ptr_eq(&sweeper.live.snapshot(), seen) {
                    schedule.unversion(&id);
                }
                watch.publish(schedule, Instant::now());
            }
        }
    }
    swept
}

/// Wait for the next wake: the stop, an event of the clock, the next timer of the schedule or
/// `again`, or a publish, which waits [`COALESCE`] at most from the first. `None` where the task
/// ends.
async fn sleep(
    schedule: &Schedule,
    again: Option<Instant>,
    (stop, clock_changes, zones_changed): (
        &mut tokio::sync::watch::Receiver<bool>,
        &mut tokio::sync::watch::Receiver<u64>,
        &mut tokio::sync::watch::Receiver<u64>,
    ),
) -> Option<Trigger> {
    let timer = match (schedule.next_wake(), again) {
        (Some(timer), Some(again)) => Some(timer.min(again)),
        (timer, again) => timer.or(again),
    };
    let mut published: Option<Instant> = None;
    loop {
        let read_at = published.map(|first| first + COALESCE);
        let until = match (timer, read_at) {
            (Some(timer), Some(read_at)) => Some(timer.min(read_at)),
            (timer, read_at) => timer.or(read_at),
        };
        tokio::select! {
            biased;
            changed = stop.changed() => {
                if changed.is_err() || *stop.borrow() {
                    return None;
                }
            }
            changed = clock_changes.changed() => {
                changed.ok()?;
                return Some(Trigger::Clock);
            }
            // A publish that waits is taken with the timer that comes first.
            () = sleep_until(until), if until.is_some() => {
                return Some(match published.is_some() {
                    true => Trigger::Publish,
                    false => Trigger::Timer,
                });
            }
            // The count is marked seen here only to wait for the next publish: the loop compares
            // the count that it takes with the one that it took last.
            changed = zones_changed.changed() => {
                changed.ok()?;
                published.get_or_insert_with(Instant::now);
            }
        }
    }
}

/// Sleep until `until`, which the select only polls where it is some.
async fn sleep_until(until: Option<Instant>) {
    if let Some(until) = until {
        tokio::time::sleep_until(until).await;
    }
}

/// Read the clock, then the zones, on the blocking pool. The lock of the clock goes before the
/// manager is read, and the instant of the runtime is taken beside the sample. With the read,
/// whether the versions of the zones came from the view of the same snapshot, and that snapshot.
/// `None` where the read panicked, which ends the task with an error line.
async fn read(
    sweeper: &Sweeper,
    states: bool,
) -> Option<(Read, bool, Arc<settings::live::Snapshot>)> {
    #[cfg(test)]
    sweeper
        .counts
        .reads
        .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    let (clock, manager, live) = (
        Arc::clone(&sweeper.clock),
        Arc::clone(&sweeper.manager),
        Arc::clone(&sweeper.live),
    );
    #[cfg(test)]
    let (before_read, between_reads) = (sweeper.before_read.clone(), sweeper.between_reads.clone());
    let read = tokio::task::spawn_blocking(move || {
        #[cfg(test)]
        if let Some(before_read) = &before_read {
            before_read();
        }
        let read = clock.with_limit_and_wall(|limit, wall| (limit, wall, Instant::now()));
        // The wall time of the report is the wall clock of the sample, also where the zone clock
        // runs apart from it: the API says wall time. The schedule judges the records by the limit
        // alone.
        let (clock, wall) = match read {
            Ok((Ok(limit), wall, at)) => (ClockRead::Runs { limit, at }, wall),
            Ok((Err(blocked), wall, _)) => (ClockRead::Blocks(blocked), wall),
            Err(gone) => (ClockRead::Gone(gone), std::time::SystemTime::now()),
        };
        // The versions come from the view of the very snapshot whose zones the read takes, or there
        // are none: where a publish lands between the two reads, or the view of the new snapshot is
        // not out yet, no reader matches a version, so no reason shows on records that the
        // scheduler did not read.
        let snapshot = live.snapshot();
        #[cfg(test)]
        if let Some(between_reads) = &between_reads {
            between_reads();
        }
        let view = manager
            .zones()
            .zone_view()
            .filter(|view| Arc::ptr_eq(&view.snapshot, &snapshot));
        let versioned = view.is_some();
        let states = match states {
            true => Some(manager.zones().expiry_states(&snapshot)),
            false => None,
        };
        let zones = snapshot
            .zones
            .iter()
            .filter(|zone| zone.origin() == zone::Origin::Operator && zone.record_expiry())
            .map(|zone| {
                let state = states
                    .iter()
                    .flatten()
                    .find(|(id, _)| id == zone.id())
                    .and_then(|(_, state)| match state {
                        config::PassedOver::Off => Some(Parked::Off),
                        config::PassedOver::Stopped => Some(Parked::Stopped),
                        config::PassedOver::AtFiles => Some(Parked::AtFiles),
                        config::PassedOver::Unsettled => Some(Parked::Unsettled),
                        config::PassedOver::Listed => Some(Parked::Listed),
                        config::PassedOver::Frozen => Some(Parked::Frozen),
                        config::PassedOver::NotHeld
                        | config::PassedOver::Received
                        | config::PassedOver::ExpiryOff => None,
                    });
                let parked = match zone.frozen() {
                    Some(_) => Some(Parked::Frozen),
                    None => state,
                };
                ZoneRead {
                    id: zone.id().clone(),
                    parked,
                    next: zone.next_expiry(),
                    serial: zone.soa().serial.value(),
                    expiries: expiries_of(zone),
                    version: view
                        .as_ref()
                        .and_then(|view| view.records_version(zone.id())),
                }
            })
            .collect();
        let read = Read {
            clock,
            zones,
            states: states.is_some(),
            wall,
        };
        (read, versioned, snapshot)
    })
    .await;
    match read {
        Ok(read) => Some(read),
        Err(error) => {
            tracing::error!(
                target: TARGET,
                error = %crate::ended(&error),
                "the read of the expiry sweep panicked, so no record leaves at its expiry time in \
                 this run"
            );
            None
        }
    }
}

/// A digest of the expiry times of `zone`: each record with one, in canonical DNS order, and its
/// time. The hasher is the one of the standard library with its fixed keys, so one zone gives one
/// digest within a process, which is all that the schedule compares.
fn expiries_of(zone: &zone::Zone) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    for (record, notes) in zone.notes() {
        if let Some(expiry) = notes.expiry() {
            format!("{record:?}").hash(&mut hasher);
            expiry.get().hash(&mut hasher);
        }
    }
    hasher.finish()
}

/// One sweep of zone `id` on the blocking pool, through the writer.
async fn sweep(
    sweeper: &Sweeper,
    id: zone::ZoneId,
) -> Result<ExpiryOutcome, tokio::task::JoinError> {
    #[cfg(test)]
    sweeper
        .counts
        .sweeps
        .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    let (manager, clock) = (Arc::clone(&sweeper.manager), Arc::clone(&sweeper.clock));
    #[cfg(test)]
    let before = sweeper.before_sweep.clone();
    tokio::task::spawn_blocking(move || {
        #[cfg(test)]
        if let Some(before) = before {
            before(&id);
        }
        manager
            .zones()
            .submit_record_expiry(&id, &clock, UnixSeconds::new(crate::unix_time()))
    })
    .await
}
