//! The runtime of the zone clock: its start, its tick once a minute, and its clean stop.
//!
//! The server starts the clock once, after it publishes the active generation, so the reliance of
//! the clock is read from that generation. A zone that gains `record_expiry` later runs on the
//! clock as it is, because the file is then the clock's own. The tick runs on the blocking pool,
//! because a write syncs the disk. The scheduler of the expiry sweep reads the clock that
//! this module runs.

mod witness;

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use tadoru_core::{ClockGate, Revision};
use zone_store::zone_clock::{
    ClockGone, ClockUnread, Found, HoldEnd, Reading, Reliance, Sample, SharedClock, SigningGate,
    Started, Step, Tick, Unwritten, ZoneClock,
};

use witness::Witness;

/// The target of the log events of this module: its path in the crate `tadoru`.
const TARGET: &str = "tadoru::zone_clock";

/// How often the task ticks the clock: the step test, the bound of the clock against the wall, the
/// end of a quiet hour and the hourly write.
pub const EVERY: Duration = Duration::from_secs(60);

/// The clock of this run and the task that ticks it.
pub struct Running {
    pub shared: Arc<SharedClock>,
    ticking: tokio::task::JoinHandle<()>,
    watching: tokio::task::JoinHandle<()>,
}

/// What the zones of the active generation say: a zone with `record_expiry`, frozen or stopped
/// too, relies on the clock.
pub fn reliance(zones: &zone::Zones) -> Reliance {
    match zones.iter().any(zone::Zone::record_expiry) {
        true => Reliance::RecordExpiry,
        false => Reliance::Nothing,
    }
}

/// Start the clock on `state_root`, with the gate of the process, and its tick every `every`:
/// [`EVERY`] in the server. `active_witness` gives the active revision and the path that it names
/// as the witness of a set clock, from memory. The signatures and the waits ask that file, and not
/// the witness of the gate.
pub fn start(
    state_root: &Path,
    zones: &zone::Zones,
    gate: Arc<ClockGate>,
    active_witness: impl Fn() -> (Revision, Option<PathBuf>) + Send + Sync + 'static,
    every: Duration,
) -> Running {
    let witness = Witness::at_start(active_witness, Path::try_exists);
    start_on(state_root, zones, gate, witness, every, Reading::now)
}

/// [`start`] on a host whose clocks `sample` reads, after the first look for the witness.
fn start_on(
    state_root: &Path,
    zones: &zone::Zones,
    gate: Arc<ClockGate>,
    witness: Witness,
    every: Duration,
    sample: impl Fn() -> Sample + Send + Sync + 'static,
) -> Running {
    let (clock, started) = ZoneClock::start(state_root, sample(), reliance(zones));
    log_started(&started, clock.hold().map(|hold| hold.ends()));
    let witness = Arc::new(witness);
    let signing = signing_judge(Arc::clone(&gate), Arc::clone(&witness));
    let shared = SharedClock::new(clock, sample, move |wall| gate.clock(wall, Instant::now()))
        .with_signing_judge(signing);
    let shared = Arc::new(shared);
    let ticking = tokio::spawn(ticks(Arc::clone(&shared), every));
    let watching = tokio::spawn(witness::watch(witness, Arc::clone(&shared)));
    Running {
        shared,
        ticking,
        watching,
    }
}

/// The judge of a signature: the floor and the grace window of `gate`, with the word of `witness`
/// in the place of the witness of the gate.
fn signing_judge(
    gate: Arc<ClockGate>,
    witness: Arc<Witness>,
) -> impl Fn(SystemTime) -> SigningGate + Send + Sync {
    move |wall| {
        let word = witness.word();
        SigningGate {
            clock: gate.clock_with(wall, Instant::now(), word.seen),
            came: word.came,
        }
    }
}

/// Tick `shared` every `every`, the first time `every` after the start, until the stop.
pub(crate) async fn ticks(shared: Arc<SharedClock>, every: Duration) {
    let mut interval = tokio::time::interval_at(tokio::time::Instant::now() + every, every);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut unwritten = Daily::default();
    loop {
        interval.tick().await;
        let clock = Arc::clone(&shared);
        match tokio::task::spawn_blocking(move || clock.tick()).await {
            Ok(Ok(tick)) => {
                log_tick(&tick, &mut unwritten, Instant::now());
                // A write that takes ends the failure, so a new failure warns at once.
                if shared.snapshot().failed.is_none() {
                    unwritten.clear();
                }
            }
            Ok(Err(ClockGone::Stopped)) => return,
            Ok(Err(ClockGone::Poisoned)) | Err(_) => {
                log_broken("a tick");
                return;
            }
        }
    }
}

impl Running {
    /// The clean stop: the tick ends first, then the clock clears its running mark. No write of
    /// the clock follows.
    pub async fn stop(self) {
        // Its look can hang on a bad mount, so the stop does not wait for it.
        self.watching.abort();
        self.ticking.abort();
        let _ = self.ticking.await;
        let shared = self.shared;
        match tokio::task::spawn_blocking(move || shared.stop()).await {
            Ok(Ok(Ok(()))) => tracing::info!(target: TARGET, "stopped the zone clock"),
            Ok(Ok(Err(error))) => tracing::warn!(
                target: TARGET,
                detail = error.detail(),
                file = %error.error().logged(),
                "the stop of the zone clock failed at its clear of the running mark: {}",
                error.clear_detail()
            ),
            Ok(Err(ClockGone::Stopped)) => {}
            Ok(Err(ClockGone::Poisoned)) | Err(_) => log_broken("the stop"),
        }
    }
}

/// A panic broke the clock: nothing writes its file in this run, and the next start finds the
/// running mark and holds for a quiet hour.
fn log_broken(during: &'static str) {
    tracing::error!(
        target: TARGET,
        during,
        "the zone clock broke after a panic, so it is ticked no more and holds until a restart; \
         the next start holds it for one quiet hour"
    );
}

/// One line for what the start found.
fn log_started(started: &Started, ends: Option<HoldEnd>) {
    let way_out = "`tadoru zone clock resume` ends the hold";
    match &started.found {
        Found::New | Found::Clean => tracing::info!(target: TARGET, "started the zone clock"),
        Found::Kept => match ends {
            Some(HoldEnd::Resume) => tracing::warn!(
                target: TARGET,
                %way_out,
                "the zone clock is held until the resume, as the file of the last run says"
            ),
            _ => tracing::warn!(
                target: TARGET,
                %way_out,
                "the zone clock is held, as the file of the last run says, until one quiet hour \
                 with the gate Synchronized, or the resume"
            ),
        },
        Found::Lost => tracing::warn!(
            target: TARGET,
            %way_out,
            "aging.clock is missing and a zone has record_expiry, so the zone clock holds until the \
             resume"
        ),
        Found::Unread(why) => {
            let reason = match why {
                ClockUnread::Damaged(reason) => *reason,
                ClockUnread::Version(_) => "it is of another version",
                ClockUnread::Io(_) => "the system refused the read",
            };
            tracing::warn!(
                target: TARGET,
                reason,
                %way_out,
                "aging.clock does not read, so the zone clock holds until the resume, which keeps \
                 the file as aging.clock.damaged"
            );
        }
        Found::Unclean => tracing::warn!(
            target: TARGET,
            "the last run did not stop cleanly, so the zone clock holds for one quiet hour"
        ),
        Found::Unsampled => tracing::warn!(
            target: TARGET,
            "the clocks of the host gave no coherent reading at the start, so the zone clock holds \
             for one quiet hour"
        ),
        Found::BackwardGap => tracing::warn!(
            target: TARGET,
            "the wall clock is more than 5 minutes before the time of aging.clock, so the zone \
             clock holds for one quiet hour"
        ),
    }
    if let Some(error) = &started.unwritten {
        log_unwritten(error);
    }
}

/// A warning that goes to the log once a day at most.
#[derive(Debug, Default)]
struct Daily {
    last: Option<Instant>,
}

impl Daily {
    /// The time between two warnings.
    const EVERY: Duration = Duration::from_secs(24 * 60 * 60);

    /// Forget the last warning, so the next goes at once.
    fn clear(&mut self) {
        self.last = None;
    }

    /// Whether the warning goes at `now`.
    fn due(&mut self, now: Instant) -> bool {
        match self.last {
            Some(last) if now.saturating_duration_since(last) < Self::EVERY => false,
            _ => {
                self.last = Some(now);
                true
            }
        }
    }
}

/// One line for each thing that a tick did. A failed write is tried again at each tick, so its
/// warning goes once a day, at `now` through `unwritten`; the health report says it at once. The
/// other lines are events, one for each.
fn log_tick(tick: &Tick, unwritten: &mut Daily, now: Instant) {
    let seconds = |step: &Step| match step {
        Step::Forward(size) => ("forward", size.as_secs()),
        Step::Backward(size) => ("backward", size.as_secs()),
    };
    if let Some(step) = &tick.step {
        let (direction, seconds) = seconds(step);
        tracing::warn!(
            target: TARGET,
            direction,
            seconds,
            "the wall clock stepped, so the zone clock holds for one quiet hour"
        );
    }
    if let Some(drift) = &tick.drift {
        let (direction, seconds) = seconds(drift);
        tracing::warn!(
            target: TARGET,
            direction,
            seconds,
            "the wall clock ran more than 5 minutes away from the zone clock, so the zone clock \
             holds for one quiet hour"
        );
    }
    if tick.unsampled {
        tracing::warn!(
            target: TARGET,
            "the clocks of the host gave no coherent reading, so the zone clock holds for one \
             quiet hour"
        );
    }
    if tick.ended {
        tracing::info!(target: TARGET, "the quiet hour ended the hold of the zone clock");
    }
    if tick.outage_ended {
        tracing::info!(target: TARGET, "the quiet hour ended the outage of the stopped server");
    }
    if let Some(error) = &tick.unwritten
        && unwritten.due(now)
    {
        log_unwritten(error);
    }
}

/// A failed write: the clock holds until the resume, which needs the fix of the step first: a
/// resume on a mount that refuses the sync of a directory fails again.
fn log_unwritten(error: &Unwritten) {
    tracing::warn!(
        target: TARGET,
        detail = error.detail(),
        file = %error.error().logged(),
        way_out = format!("{}, then run `tadoru zone clock resume`", error.failed().fix()),
        "a write of aging.clock failed, so the zone clock holds until the resume"
    );
}

#[cfg(test)]
mod tests;
