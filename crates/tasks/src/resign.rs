//! The task that gives the signed zones new signatures before the old ones end.
//!
//! It wakes where a signature is due, and at each publication, tick of the zone clock and change of
//! the clock gate. Each round it looks at the zones and renews the first one that is due, through
//! [`config::ZonesHandle::renew_signatures`]. So a stop, a command and the order of the zones count
//! again after each zone. It also ends what a renewal left open, and frees the large versions that a
//! new one replaced. All of that is on the blocking pool, and its state is in memory alone.

mod report;
mod schedule;

use std::sync::Arc;
use std::time::{Duration, SystemTime};

use arc_swap::ArcSwap;
use config::{ConfigManager, Renewal, RenewalState, Renewed, SeenVersions, TryAgain};
use tadoru_core::{RenewalFault, SigningReport, UnixSeconds};
use tokio::sync::watch;
use tokio::time::Instant;
use zone::ZoneId;
use zone_store::zone_clock::{Ask, SharedClock};

use report::Watch;
use schedule::{HOUR, LongExpires, MINUTE, Outcome, Schedule};

/// The target of the log events of this module: its path in the crate `tadoru`.
const TARGET: &str = "tadoru::resign";

/// How long a publication waits for its round, from the first one that waits. So a steady flow of
/// updates costs one look at the zones each second.
const COALESCE: Duration = Duration::from_secs(1);

/// What the task asks of the server. Each call can wait, so it runs on the blocking pool.
trait Signer: Send + Sync + 'static {
    type State: PartialEq + Send + 'static;

    /// The time of the host, by which a signature is judged.
    fn wall(&self) -> SystemTime;
    /// Whether the clock allows a signature for a zone that has none.
    fn allows(&self) -> bool;
    fn renewals(&self, seen: &mut SeenVersions, now: SystemTime) -> Vec<Renewal<Self::State>>;
    fn renew(&self, zone: &ZoneId) -> Renewed;
    fn is_open(&self) -> bool;
    fn settle_open(&self);
    fn free_versions(&self, now: std::time::Instant) -> Option<std::time::Instant>;
}

/// The manager with the clock of its signatures.
struct Server {
    manager: Arc<ConfigManager>,
    clock: Arc<SharedClock>,
}

impl Signer for Server {
    type State = RenewalState;

    fn wall(&self) -> SystemTime {
        let wall = self.clock.with_limit_and_wall(|_, wall| wall);
        wall.unwrap_or_else(|_| SystemTime::now())
    }

    fn allows(&self) -> bool {
        let ask = Ask {
            newest_inception: None,
            since: &[],
        };
        let allows = self.clock.with_signing_time(ask, |at| at.signing.is_ok());
        allows.unwrap_or(false)
    }

    fn renewals(&self, seen: &mut SeenVersions, now: SystemTime) -> Vec<Renewal> {
        self.manager.zones().signing().renewals(seen, now)
    }

    fn renew(&self, zone: &ZoneId) -> Renewed {
        self.manager.zones().renew_signatures(zone, &self.clock)
    }

    fn is_open(&self) -> bool {
        self.manager.zones().signing().is_open()
    }

    fn settle_open(&self) {
        let now = UnixSeconds::new(crate::unix_time());
        self.manager.zones().signing().settle_open(now);
    }

    fn free_versions(&self, now: std::time::Instant) -> Option<std::time::Instant> {
        self.manager.zones().signing().free_versions(now)
    }
}

/// The task and its stop.
pub struct Resigning {
    stop: watch::Sender<bool>,
    task: tokio::task::JoinHandle<()>,
}

/// Start the task on the runtime of the caller. It publishes what it knows in `report`.
pub fn start(
    manager: Arc<ConfigManager>,
    live: &settings::Live,
    clock: Arc<SharedClock>,
    report: Arc<ArcSwap<SigningReport>>,
) -> Resigning {
    let wakes = Wakes::new(clock.changes(), clock.gate_changes(), live.zones_changed());
    started(Server { manager, clock }, wakes, report)
}

fn started(signer: impl Signer, wakes: Wakes, report: Arc<ArcSwap<SigningReport>>) -> Resigning {
    let (stop, stopped) = watch::channel(false);
    // Made before the spawn, so an abort before the first poll of the task still publishes its end.
    let mut watch = Watch::new(report);
    let task = tokio::spawn(async move {
        run(Arc::new(signer), wakes, stopped, &mut watch).await;
        watch.stop();
    });
    Resigning { stop, task }
}

impl Resigning {
    /// Start no other renewal, and wait for the one that runs. The caller first calls
    /// [`config::SigningHandle::stop_runs`], so that one ends soon, and it stops the zone clock later.
    pub async fn stop(self) {
        let _ = self.stop.send(true);
        if let Err(error) = self.task.await {
            tracing::error!(
                target: TARGET,
                error = crate::ended(&error).to_string(),
                "the task that renews the signatures of the zones ended"
            );
        }
    }
}

/// The counts whose moves wake the task, with those that it took last.
struct Wakes {
    clock: watch::Receiver<u64>,
    gate: watch::Receiver<u64>,
    zones: watch::Receiver<u64>,
    seen: Option<(u64, u64)>,
}

impl Wakes {
    fn new(
        clock: watch::Receiver<u64>,
        gate: watch::Receiver<u64>,
        zones: watch::Receiver<u64>,
    ) -> Self {
        Self {
            clock,
            gate,
            zones,
            seen: None,
        }
    }

    /// Take each count, and say whether the clock or its gate moved since the last call. A move after
    /// this wakes [`Self::sleep`].
    fn take(&mut self) -> bool {
        self.zones.mark_unchanged();
        let counts = (
            *self.clock.borrow_and_update(),
            *self.gate.borrow_and_update(),
        );
        self.seen.replace(counts) != Some(counts)
    }

    /// Wait until `until` or for the first wake before it. `false` where the task ends.
    async fn sleep(&mut self, until: Instant, stop: &mut watch::Receiver<bool>) -> bool {
        let mut until = until;
        let mut is_published = false;
        loop {
            // The task holds the senders of the clock, and the server that of the zones.
            tokio::select! {
                biased;
                changed = stop.changed() => {
                    if changed.is_err() || *stop.borrow() {
                        return false;
                    }
                }
                Ok(()) = self.clock.changed() => return true,
                Ok(()) = self.gate.changed() => return true,
                () = tokio::time::sleep_until(until) => return true,
                Ok(()) = self.zones.changed(), if !is_published => {
                    is_published = true;
                    until = until.min(Instant::now() + COALESCE);
                }
            }
        }
    }
}

/// The large versions that wait for their end, which goes on beside each other work of the task.
struct Frees<S> {
    signer: Arc<S>,
    /// When the time of the next one ends.
    at: Option<Instant>,
}

impl<S: Signer> Frees<S> {
    /// Wait for `work`, and free each version whose time ends before it does. A version can come while
    /// this waits, for example of a save beside a long renewal, so it looks each minute at least.
    async fn beside<T>(&mut self, work: impl Future<Output = T>) -> T {
        let mut work = std::pin::pin!(work);
        loop {
            let at = self.at.unwrap_or_else(|| Instant::now() + MINUTE);
            tokio::select! {
                biased;
                done = &mut work => return done,
                () = tokio::time::sleep_until(at) => {
                    let signer = Arc::clone(&self.signer);
                    let now = Instant::now().into_std();
                    let freed = tokio::task::spawn_blocking(move || signer.free_versions(now));
                    self.at = freed.await.ok().flatten().map(Instant::from_std);
                }
            }
        }
    }
}

/// What one look found.
struct Looked<S> {
    seen: SeenVersions,
    renewals: Vec<Renewal<S>>,
    /// The time of the host at `at`.
    now: SystemTime,
    at: Instant,
    allows: bool,
    /// When open work is tried again.
    settle_at: Option<Instant>,
    free_at: Option<Instant>,
}

/// End what is open where `settle_at` came, free what has its time behind it, and look at the zones.
/// `asks_clock` says that the clock or the gate moved.
fn look<S: Signer>(
    signer: &S,
    mut seen: SeenVersions,
    asks_clock: bool,
    settle_at: Option<Instant>,
) -> Looked<S::State> {
    let settle_at = match (signer.is_open(), settle_at) {
        (false, _) => None,
        (true, Some(at)) if at > Instant::now() => Some(at),
        (true, _) => {
            signer.settle_open();
            signer.is_open().then(|| Instant::now() + MINUTE)
        }
    };
    let free_at = signer.free_versions(Instant::now().into_std());
    let (now, at) = (signer.wall(), Instant::now());
    Looked {
        renewals: signer.renewals(&mut seen, now),
        seen,
        now,
        at,
        allows: asks_clock && signer.allows(),
        settle_at,
        free_at: free_at.map(Instant::from_std),
    }
}

/// The loop of the task, until `stop` says so or its sender goes.
async fn run<S: Signer>(
    signer: Arc<S>,
    mut wakes: Wakes,
    mut stop: watch::Receiver<bool>,
    watch: &mut Watch,
) {
    let mut schedule = Schedule::default();
    let mut long_expires = LongExpires::default();
    let mut seen = SeenVersions::default();
    let mut settle_at = None;
    let mut frees = Frees {
        signer: Arc::clone(&signer),
        at: None,
    };
    loop {
        if *stop.borrow() {
            return;
        }
        let asks_clock = wakes.take();
        let (own, had) = (Arc::clone(&signer), std::mem::take(&mut seen));
        let looked = tokio::task::spawn_blocking(move || look(&*own, had, asks_clock, settle_at));
        let looked = match looked.await {
            Ok(looked) => looked,
            Err(error) => {
                tracing::error!(
                    target: TARGET,
                    error = crate::ended(&error).to_string(),
                    "a look at the signatures of the zones panicked, and the next one comes in a \
                     minute"
                );
                // The clock of the signer can be what panicked.
                watch.publish_blind(SystemTime::now());
                // The clock can have moved for a zone that waits for it.
                wakes.seen = None;
                let again = tokio::time::sleep(MINUTE);
                tokio::select! {
                    changed = stop.changed() => {
                        if changed.is_err() {
                            return;
                        }
                    }
                    () = frees.beside(again) => {}
                }
                continue;
            }
        };
        (seen, settle_at, frees.at) = (looked.seen, looked.settle_at, looked.free_at);
        for (zone, long) in long_expires.found_new(&looked.renewals) {
            tracing::warn!(
                target: TARGET,
                zone = zone.as_str(),
                expire = long.expire,
                at_most = long.at_most,
                "the EXPIRE of a signed zone is too long for its signature_days, so a secondary can \
                 serve signatures that ended"
            );
        }
        let at = looked.at;
        schedule.refresh(looked.renewals, looked.allows, (looked.now, at));
        watch.publish(schedule.report(), looked.now);
        let Some(zone) = schedule.first_due(at) else {
            let mut until = at + HOUR;
            for sooner in [schedule.next_wake(), settle_at].into_iter().flatten() {
                until = until.min(sooner);
            }
            if !frees.beside(wakes.sleep(until, &mut stop)).await {
                return;
            }
            continue;
        };
        let (own, id) = (Arc::clone(&signer), zone.clone());
        let renewed = tokio::task::spawn_blocking(move || own.renew(&id));
        let renewed = frees.beside(renewed).await;
        // A run that the stop ended has no reason for the log.
        if *stop.borrow() {
            return;
        }
        let Ended {
            outcome,
            result,
            why,
        } = match renewed {
            Ok(renewed) => outcome_of(renewed),
            Err(error) => {
                let why = format!("it panicked: {}", crate::ended(&error));
                Ended::fault(Outcome::Later, RenewalFault::Other, why)
            }
        };
        report::count(result.unwrap_or_else(RenewalFault::as_str));
        let is_said = schedule.record(&zone, outcome, why.as_deref(), Instant::now());
        // The next round looks at once, and its report has this.
        schedule.fault(&zone, result.err());
        if is_said && let Some(why) = why {
            tracing::warn!(
                target: TARGET,
                zone = zone.as_str(),
                why,
                "a zone has no new signatures yet, and a later try follows"
            );
        }
    }
}

/// How a try ended.
struct Ended {
    /// When the next try comes.
    outcome: Outcome,
    /// The word of its signatures, or why it gave none.
    result: Result<&'static str, RenewalFault>,
    /// The reason for the log.
    why: Option<String>,
}

impl Ended {
    fn done(word: &'static str) -> Self {
        Self {
            outcome: Outcome::Done,
            result: Ok(word),
            why: None,
        }
    }

    fn fault(outcome: Outcome, fault: RenewalFault, why: impl Into<String>) -> Self {
        Self {
            outcome,
            result: Err(fault),
            why: Some(why.into()),
        }
    }
}

fn outcome_of(renewed: Renewed) -> Ended {
    match renewed {
        Renewed::Same => Ended::done("same"),
        Renewed::Moved { .. } => Ended::done("new"),
        Renewed::Refused(why) => {
            let outcome = match why.try_again() {
                TryAgain::AtTheClock => Outcome::AtTheClock,
                TryAgain::AtAChange => Outcome::AtAChange,
                TryAgain::Later => Outcome::Later,
            };
            Ended::fault(outcome, why.fault(), why.to_string())
        }
        Renewed::Waits(why) => Ended::fault(Outcome::Later, RenewalFault::Disk, why),
        Renewed::Busy => Ended::fault(
            Outcome::Busy,
            RenewalFault::Busy,
            "too many changes wait for a signature, or the zone changed in each run",
        ),
        // The mark of the lost file is a new state, so the first such try is followed by one now.
        Renewed::Lost => Ended::fault(
            Outcome::Later,
            RenewalFault::FileLost,
            "the file of the new version was lost before the version was served",
        ),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests;
