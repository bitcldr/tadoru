//! The task of the expiry sweep: its four wakes, its reads on the blocking pool, its rounds of
//! sweeps, and its stop (task 21 of `11-console-parity/01-zone-editing.md`).

use std::sync::Arc;
use std::time::Duration;

use config::zone_clock::{ClockGone, SharedClock};
use config::{ConfigManager, ExpiryOutcome};
use tokio::time::Instant;

use super::schedule::{ClockRead, Parked, Read, Schedule, Trigger, ZoneRead, warning_reason};

/// How long a publish waits for the read that it causes, at most, from the first publish that
/// waits: so many publishes in a row cost one read a second (Q6 of the plan pass). The stop, the
/// clock and the timers do not wait for it.
const COALESCE: Duration = Duration::from_secs(1);

/// What the task sweeps with.
pub(crate) struct Sweeper {
    pub(crate) manager: Arc<ConfigManager>,
    pub(crate) live: Arc<config::Live>,
    pub(crate) clock: Arc<SharedClock>,
    /// Whether an update holds a place in the queue of the query path, which a due zone gives way
    /// to for 10 minutes at most (ADR-081).
    pub(crate) busy: Arc<dyn Fn() -> bool + Send + Sync>,
    /// A test runs it inside the blocking closure of each sweep, before the writer, so a hook of
    /// a thread arms on the thread of the writer (review SC21-P-006).
    #[cfg(test)]
    pub(crate) before_sweep: Option<BeforeSweep>,
    /// A test runs it at the top of each loop, right after the task took the counts of the
    /// clock and of the publishes, with the number of the loop (review SC21-F-001).
    #[cfg(test)]
    pub(crate) after_seen: Option<Arc<dyn Fn(usize) + Send + Sync>>,
    /// The reads and the sweeps of the task, for a test.
    #[cfg(test)]
    pub(crate) counts: Arc<Counts>,
}

impl Sweeper {
    /// The sweeper of the server: `busy` says whether an update waits in the queue.
    pub(crate) fn new(
        manager: Arc<ConfigManager>,
        live: Arc<config::Live>,
        clock: Arc<SharedClock>,
        busy: Arc<dyn Fn() -> bool + Send + Sync>,
    ) -> Self {
        Self {
            manager,
            live,
            clock,
            busy,
            #[cfg(test)]
            before_sweep: None,
            #[cfg(test)]
            after_seen: None,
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
    /// The outcome of each sweep that returned, in order (review SC21-F-003).
    pub(crate) outcomes: std::sync::Mutex<Vec<ExpiryOutcome>>,
}

/// The task and its stop.
pub(crate) struct Running {
    stop: tokio::sync::watch::Sender<bool>,
    task: tokio::task::JoinHandle<()>,
}

/// Start the task of `sweeper` on the runtime of the caller.
pub(crate) fn start(sweeper: Sweeper) -> Running {
    let (stop, stopped) = tokio::sync::watch::channel(false);
    let task = tokio::spawn(run(sweeper, stopped));
    Running { stop, task }
}

impl Running {
    /// The task and its stop, for a test that waits for the task to end by itself while the stop
    /// stays alive (review SC21-004).
    #[cfg(test)]
    pub(crate) fn parts_for_tests(
        self,
    ) -> (
        tokio::sync::watch::Sender<bool>,
        tokio::task::JoinHandle<()>,
    ) {
        (self.stop, self.task)
    }

    /// The stop: no sweep starts after it, and it returns once the sweep in flight has returned,
    /// so the zone clock can stop after it (review SC21-P-005).
    pub(crate) async fn stop(self) {
        let _ = self.stop.send(true);
        if let Err(error) = self.task.await {
            tracing::error!(
                error = %crate::ended(&error),
                "the task of the expiry sweep ended"
            );
        }
    }
}

/// The loop of the task, until `stop` says so, its sender goes, or the clock goes.
async fn run(sweeper: Sweeper, mut stop: tokio::sync::watch::Receiver<bool>) {
    let mut clock_changes = sweeper.clock.changes();
    let mut zones_changed = sweeper.live.zones_changed();
    let mut schedule = Schedule::default();
    let mut trigger = Trigger::Start;
    let mut swept = false;
    // The counts that the task took last.
    let (mut clock_seen, mut zones_seen) = (*clock_changes.borrow(), *zones_changed.borrow());
    #[cfg(test)]
    let mut loops = 0_usize;
    loop {
        if *stop.borrow() {
            return;
        }
        // Each count is taken and marked seen in one step, before the read, so a change after it
        // wakes the select below, and one before it is taken here: a publish or an event of the
        // clock that came during a round, or while a timer woke the task, is taken as what it is,
        // so a zone that waits for one is looked at again (reviews SC21-001, SC21-A-001 and
        // SC21-F-001).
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
        // way (review SC21-A-007).
        let states = trigger != Trigger::Timer || swept;
        let Some(read) = read(&sweeper, states).await else {
            return;
        };
        if let ClockRead::Gone(gone) = read.clock {
            if gone == ClockGone::Poisoned {
                tracing::error!(
                    "the zone clock broke, so no record leaves at its expiry time in this run"
                );
            }
            return;
        }
        schedule.refresh(&read, trigger, Instant::now());
        swept = round(&sweeper, &mut schedule, &stop).await;
        if swept {
            // A round that swept reads again at once: its publish changed the zone, and a sweep
            // that the bound cut short is due again.
            trigger = Trigger::Timer;
            continue;
        }
        let Some(woken) = sleep(
            &schedule,
            (&mut stop, &mut clock_changes, &mut zones_changed),
        )
        .await
        else {
            return;
        };
        trigger = woken;
    }
}

/// Sweep each zone that is due, one after the other, with the stop read before each. Whether any
/// sweep ran.
async fn round(
    sweeper: &Sweeper,
    schedule: &mut Schedule,
    stop: &tokio::sync::watch::Receiver<bool>,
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
                warn(schedule, &id, &outcome);
                schedule.record(&id, &outcome, Instant::now());
            }
            Err(error) => {
                tracing::error!(
                    zone = %id,
                    error = %crate::ended(&error),
                    "an expiry sweep panicked, and the zone is tried again after its wait"
                );
                schedule.panicked(&id, Instant::now());
            }
        }
    }
    swept
}

/// Wait for the next wake: the stop, an event of the clock, the next timer of the schedule, or a
/// publish, which waits [`COALESCE`] at most from the first. `None` where the task ends.
async fn sleep(
    schedule: &Schedule,
    (stop, clock_changes, zones_changed): (
        &mut tokio::sync::watch::Receiver<bool>,
        &mut tokio::sync::watch::Receiver<u64>,
        &mut tokio::sync::watch::Receiver<u64>,
    ),
) -> Option<Trigger> {
    let timer = schedule.next_wake();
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
            // A publish that waits is taken with the timer that comes first (SC21-A-001).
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

/// Read the clock, then the zones, on the blocking pool (review SC21-P-004). The lock of the clock
/// goes before the manager is read, and the instant of the runtime is taken beside the sample.
/// `None` where the read panicked, which ends the task with an error line.
async fn read(sweeper: &Sweeper, states: bool) -> Option<Read> {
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
    let read = tokio::task::spawn_blocking(move || {
        let clock = match clock.with_limit(|limit| (limit, Instant::now())) {
            Ok((Ok(limit), at)) => ClockRead::Runs { limit, at },
            Ok((Err(_), _)) => ClockRead::Blocks,
            Err(gone) => ClockRead::Gone(gone),
        };
        let snapshot = live.snapshot();
        let states = match states {
            true => Some(manager.zone_states(&snapshot)),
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
                    .find(|(id, ..)| id == zone.id())
                    .map(|(_, state, _)| match state {
                        config::ZoneState::Off => Parked::Off,
                        config::ZoneState::Stopped => Parked::Stopped,
                        config::ZoneState::AtFiles => Parked::AtFiles,
                        config::ZoneState::Unsettled => Parked::Unsettled,
                    });
                let parked = match zone.frozen() {
                    Some(_) => Some(Parked::Frozen),
                    None => state,
                };
                ZoneRead {
                    id: zone.id().clone(),
                    parked,
                    next: zone.next_expiry(),
                    serial: zone.soa().serial,
                    expiries: expiries_of(zone),
                }
            })
            .collect();
        Read {
            clock,
            zones,
            states: states.is_some(),
        }
    })
    .await;
    match read {
        Ok(read) => Some(read),
        Err(error) => {
            tracing::error!(
                error = %crate::ended(&error),
                "the read of the expiry sweep panicked, so no record leaves at its expiry time in \
                 this run"
            );
            None
        }
    }
}

/// A digest of the expiry times of `zone`: each record with one, in canonical DNS order, and its
/// time (review SC21-G-001). The hasher is the one of the standard library with its fixed keys, so
/// one zone gives one digest within a process, which is all that the schedule compares.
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

/// One sweep of zone `id` on the blocking pool, through the writer of task 20.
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
        manager.submit_record_expiry(&id, &clock, crate::unix_time())
    })
    .await
}

/// The warning of an outcome of zone `id` that failed or was refused, at most once an hour for a
/// zone and a reason (decision 535). The writer logs a sweep that removed records itself.
fn warn(schedule: &mut Schedule, id: &zone::ZoneId, outcome: &ExpiryOutcome) {
    let Some(reason) = warning_reason(outcome) else {
        return;
    };
    if !schedule.warns(id, reason, Instant::now()) {
        return;
    }
    match outcome {
        ExpiryOutcome::Refused {
            reason: detail,
            kept,
            ..
        } => tracing::warn!(
            zone = %id,
            reason,
            kept,
            detail = %detail,
            "an expiry sweep was refused, so its records stay, and the zone is tried again in an hour"
        ),
        ExpiryOutcome::Failed { reason: detail, .. } => tracing::warn!(
            zone = %id,
            reason,
            detail = %detail,
            "an expiry sweep failed, and the zone is tried again after its wait"
        ),
        _ => {}
    }
}
