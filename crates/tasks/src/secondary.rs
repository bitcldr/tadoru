//! The refresh task of the secondary zones: their timers, the tries over their primaries, the
//! places of the transfers, the retry, the expiry of a copy, and the report of the tries.
//!
//! The task follows the revision in force, as the refresh task of the learned stubs does. For each
//! secondary that is on, it keeps the timers of its copy, the next try, the wait of the retry, the
//! try that runs and the start of the last one. A try asks the primaries in the order of
//! `zone.toml` ([`attempt`]): the SOA check, then IXFR from the copy, or AXFR where the zone holds
//! none, then the build of the copy and its load under the lock of the applier. A try ends within
//! [`TRY_LIMIT`], but for a load that started, which runs to its end.
//!
//! - **The timers.** After a load or a check that worked, the next try comes after the refresh of
//!   the copy, held to the bounds of the zone (`zone::copy::CopyTimers`). After a try that failed
//!   with every primary, it comes after the retry. A zone with no copy retries at `min_retry`,
//!   and each later failure doubles the wait, up to `max_retry`.
//! - **The places.** At most [`AT_ONCE`] tries run at once over the server, and at most
//!   [`PER_PRIMARY`] transfers at once from one primary address. A zone whose primary is full
//!   waits for a free place, within its try.
//! - **The expiry.** The task wakes at the earliest deadline of a copy, and asks the applier to
//!   stop the zone with the reason `expired` there. A check that landed first wins.
//! - **The files.** A revision that takes a secondary away, or gives its id another apex, hands
//!   its files to the task, which deletes them, and tries again after [`REMOVAL_RETRY`] where that
//!   fails. A zone that the task begins to follow where the applier holds no copy has any copy
//!   left at its id deleted before its first try. So does a zone whose copy the applier no longer
//!   holds in the cell that the task saw: it left and came back in a revision that the task did
//!   not see. Each deletion holds the lock of the applier, and spares a copy that the applier
//!   holds, which a load put in place. So a zone made again at an id never takes a stale copy,
//!   and the disk holds the copy of each zone that serves one.
//! - **The incarnation.** Each time the task begins to follow a zone, the zone takes a new count.
//!   The end of a try of the zone before counts for nothing.
//! - **The report.** The task publishes `zone::copy::CopyTries` at the start and the end of each
//!   try, and at each turn where a state changed.
//!
//! A zone that is off is not followed: it runs no try and gets no expiry, and its deadline runs
//! on. Turned on again, it is followed as a new zone: a copy past its deadline expires, and a try
//! starts at once.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Weak};
use std::time::{Duration, SystemTime};

use config::{ConfigManager, CopyExpired, HeldCopy};
use dns_proto::{Name, Soa};
use zone::ZoneId;
use zone::copy::{
    CopyBounds, CopyDeadline, CopyLastTry, CopyOutcome, CopyState, CopyTimers, CopyTries, CopyTry,
};

mod attempt;
// The tests make a manager that takes a secondary, through a hook of `config` that a build with
// debug assertions alone holds.
#[cfg(all(test, debug_assertions))]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;

use attempt::{Places, Tried, Why};

/// The target of the log events of this module: the path that it would have in the crate
/// `tadoru`, as the other tasks name theirs.
const TARGET: &str = "tadoru::secondary";

/// How long one try of a secondary runs at most, over every primary. A load that started runs to
/// its end.
pub const TRY_LIMIT: Duration = Duration::from_secs(15 * 60);

/// How many tries run at once over the server, as the refresh of the learned stubs.
const AT_ONCE: usize = 4;

/// How many transfers run at once from one primary address: the places that a transfer out of
/// this server gives one client.
const PER_PRIMARY: usize = 2;

/// The longest the task sleeps before it reads the wall clock again, so a clock that jumps
/// forward wakes it within this.
const LONGEST_SLEEP: Duration = Duration::from_secs(300);

/// How long the task waits before it tries again to delete the files of a zone, or to read the
/// secondaries of a revision.
const REMOVAL_RETRY: Duration = Duration::from_secs(60);

/// What the task follows of one secondary of the revision: its name, its primaries in the order of
/// `zone.toml`, and the bounds of its timers.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Definition {
    apex: Name<'static>,
    primaries: Vec<SocketAddr>,
    bounds: CopyBounds,
}

impl Definition {
    fn of(secondary: &config::zones::SecondaryZone) -> Self {
        Self {
            apex: secondary.apex().clone(),
            primaries: secondary.primaries().iter().copied().collect(),
            bounds: secondary.bounds(),
        }
    }
}

/// What the task saw of the copy that the applier holds: the SOA of its zone, and the cell of its
/// deadline, which the applier and the task share.
#[derive(Debug, Clone)]
struct Seen {
    soa: Soa<'static>,
    deadline: CopyDeadline,
}

impl Seen {
    fn of(held: &HeldCopy) -> Self {
        Self {
            soa: held.copy().zone().soa().clone(),
            deadline: held.deadline().clone(),
        }
    }

    fn timers(&self, bounds: CopyBounds) -> CopyTimers {
        CopyTimers::of(&self.soa, bounds)
    }
}

/// The wall clock of the task: the system clock, or in a test a clock that runs with the paused
/// clock of tokio from a start.
#[derive(Debug, Clone, Copy, Default)]
struct Wall {
    #[cfg(test)]
    paused: Option<(SystemTime, tokio::time::Instant)>,
}

impl Wall {
    fn now(self) -> SystemTime {
        #[cfg(test)]
        if let Some((wall, at)) = self.paused {
            return wall + at.elapsed();
        }
        SystemTime::now()
    }
}

/// The seconds since 1970 of `at`, as the applier stamps its rows, and 0 before 1970.
fn seconds(at: SystemTime) -> i64 {
    at.duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |since| {
            i64::try_from(since.as_secs()).unwrap_or(i64::MAX)
        })
}

/// The hooks of the tests of the task.
#[cfg(test)]
#[derive(Debug)]
struct Hooks {
    /// The next try panics at its start.
    panic_next: std::sync::atomic::AtomicBool,
    /// Each deletion of files waits for a place of this, so a test can hold the deletions.
    removals: tokio::sync::Semaphore,
}

/// The places of [`Hooks::removals`], which a test takes all of to hold the deletions.
#[cfg(test)]
const REMOVAL_PLACES: u32 = 1024;

#[cfg(test)]
impl Default for Hooks {
    fn default() -> Self {
        Self {
            panic_next: std::sync::atomic::AtomicBool::new(false),
            removals: tokio::sync::Semaphore::new(REMOVAL_PLACES as usize),
        }
    }
}

/// What every try and every call of the applier shares: the manager, held weakly so the task never
/// keeps it, the state root, the places of the transfers and the wall clock.
#[derive(Debug)]
struct Shared {
    manager: Weak<ConfigManager>,
    state_root: PathBuf,
    places: Places,
    wall: Wall,
    #[cfg(test)]
    hooks: Hooks,
}

/// Run `work` with the manager on a blocking thread, where the applier takes its lock, and give
/// what it gave. Why it did not run, where the manager is gone or the thread panicked.
async fn on_manager<T: Send + 'static>(
    shared: &Arc<Shared>,
    work: impl FnOnce(&ConfigManager, &Shared) -> T + Send + 'static,
) -> Result<T, Why> {
    let shared = Arc::clone(shared);
    match tokio::task::spawn_blocking(move || {
        let manager = shared.manager.upgrade()?;
        Some(work(&manager, &shared))
    })
    .await
    {
        Ok(Some(done)) => Ok(done),
        Ok(None) => Err(Why::Other(String::from("the server is stopping"))),
        Err(_) => Err(Why::Other(String::from(
            "the work of the applier stopped without an answer",
        ))),
    }
}

/// The last failure of a zone since its last load or check that worked, and the wait after it
/// where the zone holds no copy.
#[derive(Debug, Clone, Copy)]
struct Failed {
    at: SystemTime,
    wait: Duration,
}

/// The warnings of a zone that are logged once in a row: until a try works again.
#[derive(Debug, Clone, Copy, Default)]
struct Warned {
    failed: bool,
    behind: bool,
    kept: bool,
}

/// One secondary of the revision in force that is on.
#[derive(Debug)]
struct Followed {
    /// The count of the task at the moment it began to follow the zone. A zone that leaves and
    /// comes back at its id is followed anew with another one, so the end of a try of the zone
    /// before counts for nothing.
    incarnation: u64,
    definition: Definition,
    /// The copy that the applier held at the last look, or `None` where it held none.
    seen: Option<Seen>,
    /// The last load or check that worked. For a copy that the task found held when it began to
    /// follow the zone, the earliest moment that its deadline allows.
    worked: Option<SystemTime>,
    failed: Option<Failed>,
    /// The wait after the next failure, where the zone holds no copy.
    backoff: Duration,
    /// A revision changed the primaries, or found the copy no longer served, so a try starts at
    /// once, after the one that runs.
    again: bool,
    /// The wall time of the start of the last try.
    started: Option<SystemTime>,
    last_try: Option<CopyLastTry>,
    /// The deadline at which the task last stopped the copy, so it asks once for each.
    expired: Option<SystemTime>,
    warned: Warned,
}

impl Followed {
    /// A zone that the task begins to follow at `now`, with the copy `seen` that the applier
    /// holds, and the zone of the revision in force. A copy that serves within its deadline waits
    /// for its refresh, counted from the earliest moment that its deadline allows, so the check is
    /// never late. Any other zone is due at once.
    fn first(
        incarnation: u64,
        definition: Definition,
        seen: Option<Seen>,
        zone: Option<&zone::Zone>,
        now: SystemTime,
    ) -> Self {
        let serves = zone.is_some_and(|zone| zone.stopped().is_none() && zone.held_soa().is_some());
        let worked = match &seen {
            Some(seen) if serves && !seen.deadline.expired(now) => {
                let expire = seen.timers(definition.bounds).expire();
                let from = seen.deadline.at().checked_sub(expire);
                Some(from.unwrap_or(SystemTime::UNIX_EPOCH).min(now))
            }
            _ => None,
        };
        let backoff = definition.bounds.min_retry();
        Self {
            incarnation,
            definition,
            again: worked.is_none(),
            seen,
            worked,
            failed: None,
            backoff,
            started: None,
            last_try: None,
            expired: None,
            warned: Warned::default(),
        }
    }

    /// When the next try is due: at once where a revision asked for one; after the refresh of the
    /// copy from the last load or check that worked; after the retry from the last failure. A time
    /// of the past later than `now`, after the clock moved back, counts as `now`.
    fn due(&self, now: SystemTime) -> SystemTime {
        if self.again {
            return now;
        }
        let bounds = self.definition.bounds;
        match (&self.seen, self.failed) {
            (_, Some(failed)) => {
                let wait = match &self.seen {
                    Some(seen) => seen.timers(bounds).retry(),
                    None => failed.wait.clamp(bounds.min_retry(), bounds.max_retry()),
                };
                failed.at.min(now) + wait
            }
            (Some(seen), None) => match self.worked {
                Some(worked) if worked <= now => worked + seen.timers(bounds).refresh(),
                Some(_) | None => now,
            },
            (None, None) => now,
        }
    }

    /// The state of the zone at `now`, where `zone` is the zone of the revision in force at its id.
    fn state(&self, zone: Option<&zone::Zone>, running: bool, now: SystemTime) -> CopyState {
        if zone.is_none_or(|zone| zone.held_soa().is_none()) {
            return CopyState::Unloaded;
        }
        if self
            .seen
            .as_ref()
            .is_some_and(|seen| seen.deadline.expired(now))
        {
            return CopyState::Expired;
        }
        if running || self.due(now) <= now {
            return CopyState::Due;
        }
        match self.failed {
            Some(_) => CopyState::Retrying,
            None => CopyState::Fresh,
        }
    }
}

/// The zone of `snapshot` at `id`, of the operator.
fn zone_of<'s>(snapshot: &'s config::Snapshot, id: &ZoneId) -> Option<&'s zone::Zone> {
    snapshot
        .zones
        .iter()
        .find(|zone| zone.origin() == zone::Origin::Operator && zone.id() == id)
}

/// What the task read for a revision: its secondaries, and the copy that the applier holds for
/// each one that is on.
struct Read {
    secondaries: Vec<config::zones::SecondaryZone>,
    book: BTreeMap<ZoneId, Option<Seen>>,
}

/// Read the secondaries of `snapshot`, and the copy that the applier holds for each that is on.
async fn read(shared: &Arc<Shared>, snapshot: Arc<config::Snapshot>) -> Result<Read, Why> {
    on_manager(shared, move |manager, _| {
        let secondaries = manager
            .zones()
            .secondaries(&snapshot)
            .map_err(|refused| Why::Other(refused.to_string()))?;
        let mut book = BTreeMap::new();
        for secondary in &secondaries {
            let id = secondary.id();
            if zone_of(&snapshot, id).is_some_and(zone::Zone::enabled) {
                let held = manager.zones().held_copy(id);
                book.insert(id.clone(), held.as_ref().map(Seen::of));
            }
        }
        Ok(Read { secondaries, book })
    })
    .await?
}

/// What a job of the task gave.
enum Job {
    /// A try of the zone, for the incarnation that it started for.
    Tried(ZoneId, u64, Box<Tried>),
    /// The expiry of the zone at a deadline.
    Expired(ZoneId, SystemTime, CopyExpired),
}

/// What runs for each task of the set of jobs, so a job that panicked is known.
enum Flight {
    Try(ZoneId, u64),
    Expiry(ZoneId),
}

/// The state of the refresh task between two of its turns.
#[derive(Default)]
struct Task {
    /// Each secondary of the revision in force, on or off, with its apex.
    known: BTreeMap<ZoneId, Name<'static>>,
    /// Each of those that is on.
    followed: BTreeMap<ZoneId, Followed>,
    /// The zones whose files are to be deleted. No try of such a zone starts until they are.
    removals: BTreeSet<ZoneId>,
    jobs: tokio::task::JoinSet<Job>,
    flights: HashMap<tokio::task::Id, Flight>,
    /// The client of the revision it was built for.
    client: Option<(u64, resolver::UpstreamClient)>,
    /// The revision that the task followed last.
    revision: Option<u64>,
    /// The secondaries of the revision in force did not read, so the task tries again.
    unread: bool,
    /// The count of the zones that the task began to follow, which gives each its incarnation.
    incarnations: u64,
}

impl Task {
    /// Follow the revision of `snapshot`, whose secondaries and book `read` holds. A secondary
    /// that left it, or holds another apex, is to have its files deleted. So is each zone that the
    /// task begins to follow where the applier holds no copy, one that a revision adds among
    /// them: any file at its id is left from before, as after a revision between the start and
    /// the first read. A followed zone whose copy the applier no longer holds, or holds in another cell,
    /// left and came back in a revision that the task did not see: its files are to be deleted,
    /// and it is followed anew. Each deletion holds the lock of the applier and spares a copy that
    /// it holds.
    fn follow(&mut self, snapshot: &config::Snapshot, read: Read, now: SystemTime) {
        let configured: BTreeMap<ZoneId, (Definition, bool)> = read
            .secondaries
            .iter()
            .map(|secondary| {
                let id = secondary.id().clone();
                let on = zone_of(snapshot, &id).is_some_and(zone::Zone::enabled);
                (id, (Definition::of(secondary), on))
            })
            .collect();
        for (id, apex) in &self.known {
            if configured
                .get(id)
                .is_none_or(|(definition, _)| definition.apex != *apex)
            {
                self.removals.insert(id.clone());
            }
        }
        self.followed.retain(|id, followed| {
            configured
                .get(id)
                .is_some_and(|(definition, on)| *on && definition.apex == followed.definition.apex)
        });
        let mut book = read.book;
        // A zone whose cell of the deadline the applier no longer holds left in between.
        self.followed.retain(|id, followed| {
            let held = book.get(id).and_then(Option::as_ref);
            let left = followed.seen.as_ref().is_some_and(|seen| {
                held.is_none_or(|held| !held.deadline.shares_cell(&seen.deadline))
            });
            !left
        });
        for (id, (definition, on)) in &configured {
            if !on {
                continue;
            }
            let zone = zone_of(snapshot, id);
            match self.followed.get_mut(id) {
                Some(followed) => {
                    // A revision that changes the primaries starts a try at once. So does one that
                    // publishes the zone with no copy where the applier held one.
                    let unserved = zone.is_none_or(|zone| zone.held_soa().is_none());
                    if followed.definition.primaries != definition.primaries
                        || (unserved && followed.seen.is_some())
                    {
                        followed.again = true;
                    }
                    followed.definition = definition.clone();
                }
                None => {
                    let seen = book.remove(id).flatten();
                    if seen.is_none() {
                        self.removals.insert(id.clone());
                    }
                    self.incarnations += 1;
                    let followed =
                        Followed::first(self.incarnations, definition.clone(), seen, zone, now);
                    self.followed.insert(id.clone(), followed);
                }
            }
        }
        self.known = configured
            .into_iter()
            .map(|(id, (definition, _))| (id, definition.apex))
            .collect();
        self.revision = Some(snapshot.revision);
    }

    /// Delete the files of each zone to be removed, under the lock of the applier, and keep those
    /// whose delete failed. The files of a copy that the applier holds stay.
    async fn remove(&mut self, shared: &Arc<Shared>) {
        #[cfg(test)]
        let _paused = shared.hooks.removals.acquire().await;
        let removals = std::mem::take(&mut self.removals);
        let kept = on_manager(shared, move |manager, _| {
            removals
                .into_iter()
                .filter(|id| {
                    match manager.zones().remove_copy_files(id) {
                        Ok(_) => false,
                        Err(error) => {
                            tracing::warn!(
                                target: TARGET,
                                zone = %id,
                                %error,
                                "the copy of a zone that is no longer a secondary stays, and the task tries again"
                            );
                            true
                        }
                    }
                })
                .collect::<BTreeSet<_>>()
        })
        .await;
        // Where the server stops, nothing is deleted, and the next start deletes the files of
        // each zone that is not a secondary.
        if let Ok(kept) = kept {
            self.removals.extend(kept);
        }
    }

    /// Whether a try of `id` runs.
    fn runs(&self, id: &ZoneId) -> bool {
        self.flights
            .values()
            .any(|flight| matches!(flight, Flight::Try(running, _) if running == id))
    }

    fn running_tries(&self) -> usize {
        self.flights
            .values()
            .filter(|flight| matches!(flight, Flight::Try(..)))
            .count()
    }

    fn expiring(&self, id: &ZoneId) -> bool {
        self.flights
            .values()
            .any(|flight| matches!(flight, Flight::Expiry(expiring) if expiring == id))
    }

    /// Ask the applier to stop each zone whose copy passed its deadline at `now`, once for each
    /// deadline.
    fn start_expiries(&mut self, shared: &Arc<Shared>, now: SystemTime) {
        let passed: Vec<(ZoneId, SystemTime)> = self
            .followed
            .iter()
            .filter_map(|(id, followed)| {
                let seen = followed.seen.as_ref()?;
                let at = seen.deadline.at();
                (seen.deadline.expired(now) && followed.expired != Some(at))
                    .then(|| (id.clone(), at))
            })
            .filter(|(id, _)| !self.expiring(id))
            .collect();
        for (id, at) in passed {
            let (shared, expiring) = (Arc::clone(shared), id.clone());
            let handle = self.jobs.spawn(async move {
                let stopping = id.clone();
                let done = on_manager(&shared, move |manager, _| {
                    manager.zones().expire_copy(&stopping, at)
                })
                .await
                .unwrap_or(CopyExpired::NotHeld);
                Job::Expired(id, at, done)
            });
            self.flights.insert(handle.id(), Flight::Expiry(expiring));
        }
    }

    /// Start the try of each zone that is due and not under way, up to [`AT_ONCE`] at once, the
    /// earliest due first.
    fn start_due(&mut self, shared: &Arc<Shared>, now: SystemTime) {
        let Some((_, client)) = self.client.clone() else {
            return;
        };
        let mut due: Vec<(SystemTime, ZoneId)> = self
            .followed
            .iter()
            .filter(|(id, _)| !self.runs(id) && !self.removals.contains(*id))
            .map(|(id, followed)| (followed.due(now), id.clone()))
            .filter(|(at, _)| *at <= now)
            .collect();
        due.sort();
        for (_, id) in due {
            if self.running_tries() >= AT_ONCE {
                return;
            }
            let Some(followed) = self.followed.get_mut(&id) else {
                continue;
            };
            followed.started = Some(now);
            followed.again = false;
            let (definition, incarnation) = (followed.definition.clone(), followed.incarnation);
            let (shared, client) = (Arc::clone(shared), client.clone());
            let zone = id.clone();
            let handle = self.jobs.spawn(async move {
                let tried =
                    attempt::attempt(shared, client, zone.clone(), definition.clone()).await;
                Job::Tried(zone, incarnation, Box::new(tried))
            });
            self.flights
                .insert(handle.id(), Flight::Try(id, incarnation));
        }
    }

    /// The report of each zone that the task follows, with its state at `now` against `snapshot`.
    fn report(&self, snapshot: &config::Snapshot, now: SystemTime) -> CopyTries {
        let zones = self
            .followed
            .iter()
            .map(|(id, followed)| {
                let running = self.runs(id);
                let tried = CopyTry {
                    state: followed.state(zone_of(snapshot, id), running, now),
                    last_try: followed.last_try.clone(),
                    running,
                    next_check_at: (!running).then(|| followed.due(now)),
                    started: followed.started,
                };
                (id.clone(), tried)
            })
            .collect();
        CopyTries { zones }
    }

    /// How long to sleep: until the next zone is due that [`Task::start_due`] can start, or the
    /// next deadline of a copy, at most [`LONGEST_SLEEP`], and at most [`REMOVAL_RETRY`] while a
    /// delete or a read waits. With [`AT_ONCE`] tries under way no zone can start, so the end of
    /// one of them wakes the task for the zones that are due already. A zone that comes due later
    /// still wakes it then, so the report shows it `due` while it waits for a place.
    fn sleep(&self, now: SystemTime) -> Duration {
        let full = self.running_tries() >= AT_ONCE;
        let due = self
            .followed
            .iter()
            .filter(|(id, _)| !self.removals.contains(*id) && !self.runs(id))
            .map(|(_, followed)| followed.due(now))
            .filter(|at| !full || *at > now);
        let deadlines = self
            .followed
            .values()
            .filter_map(|followed| followed.seen.as_ref())
            .map(|seen| seen.deadline.at())
            .filter(|at| *at > now);
        let wait = due.chain(deadlines).min().map_or(LONGEST_SLEEP, |at| {
            at.duration_since(now).unwrap_or_default()
        });
        match self.removals.is_empty() && !self.unread {
            true => wait.min(LONGEST_SLEEP),
            false => wait.min(REMOVAL_RETRY),
        }
    }

    /// Take the end of a job as the join of the set gives it, at `now`. Whether a try ended. A try
    /// that panicked fails as any failure does, for the zone that it started for, so its retry
    /// holds it back.
    fn joined(
        &mut self,
        joined: Result<(tokio::task::Id, Job), tokio::task::JoinError>,
        now: SystemTime,
    ) -> bool {
        match joined {
            Ok((task, job)) => {
                self.flights.remove(&task);
                match job {
                    Job::Tried(id, incarnation, tried) => {
                        self.ended(&id, incarnation, *tried, now);
                        true
                    }
                    Job::Expired(id, at, done) => {
                        if done != CopyExpired::Moved
                            && let Some(followed) = self.followed.get_mut(&id)
                        {
                            followed.expired = Some(at);
                        }
                        false
                    }
                }
            }
            Err(error) => match self.flights.remove(&error.id()) {
                Some(Flight::Try(id, incarnation)) => {
                    // The log of the runtime says where it panicked.
                    let tried = Tried::stopped("the try stopped without an answer");
                    self.ended(&id, incarnation, tried, now);
                    true
                }
                Some(Flight::Expiry(_)) | None => false,
            },
        }
    }

    /// Note the end of a try of `id` that started for its zone at `incarnation`: the copy that it
    /// left, the next timer, the log, and the last try of the report. A try of a zone that left
    /// since, and came back or not, leaves the zone of the revision in force as it is.
    fn ended(&mut self, id: &ZoneId, incarnation: u64, tried: Tried, now: SystemTime) {
        let Some(followed) = self
            .followed
            .get_mut(id)
            .filter(|followed| followed.incarnation == incarnation)
        else {
            return;
        };
        if let Some(seen) = tried.book.clone() {
            followed.seen = seen;
        }
        let detail = tried.detail();
        match tried.outcome {
            CopyOutcome::Loaded | CopyOutcome::Current => {
                followed.worked = Some(now);
                followed.failed = None;
                followed.backoff = followed.definition.bounds.min_retry();
                followed.warned = Warned::default();
            }
            CopyOutcome::Failed => {
                let wait = followed.backoff;
                if followed.seen.is_none() {
                    followed.backoff = (wait * 2).min(followed.definition.bounds.max_retry());
                }
                followed.failed = Some(Failed { at: now, wait });
            }
        }
        logged(
            id,
            &followed.definition,
            &tried,
            &detail,
            &mut followed.warned,
        );
        followed.last_try = Some(CopyLastTry::new(
            now,
            tried.outcome,
            tried.transfer,
            &detail,
        ));
    }
}

/// The log of the end of a try of `id`, each warning of a kind once in a row.
fn logged(id: &ZoneId, definition: &Definition, tried: &Tried, detail: &str, warned: &mut Warned) {
    let apex = &definition.apex;
    for failure in &tried.failures {
        match failure.why {
            Why::Behind { serial, copy } if !warned.behind => {
                warned.behind = true;
                tracing::warn!(target: TARGET, zone = %id, %apex, primary = ?failure.primary, serial = serial.value(), copy = copy.value(), "a primary serves a serial behind the copy");
            }
            Why::KeptSerial { serial } if !warned.kept => {
                warned.kept = true;
                tracing::warn!(target: TARGET, zone = %id, %apex, primary = ?failure.primary, serial = serial.value(), "a primary changed a zone and kept its serial");
            }
            _ => {}
        }
    }
    match tried.outcome {
        CopyOutcome::Loaded => {
            tracing::info!(target: TARGET, zone = %id, %apex, serial = ?tried.serial.map(dns_proto::Serial::value), primary = ?tried.primary, transfer = ?tried.transfer, "loaded a copy of a zone");
            if tried.warnings > 0 {
                tracing::warn!(target: TARGET, zone = %id, %apex, warnings = tried.warnings, "a copy of a zone loads with warnings");
            }
        }
        CopyOutcome::Current => {
            tracing::debug!(target: TARGET, zone = %id, %apex, serial = ?tried.serial.map(dns_proto::Serial::value), primary = ?tried.primary, "the copy of a zone is current");
        }
        CopyOutcome::Failed if !warned.failed => {
            warned.failed = true;
            tracing::warn!(target: TARGET, zone = %id, %apex, %detail, "a refresh of a secondary zone failed");
        }
        CopyOutcome::Failed => {
            tracing::debug!(target: TARGET, zone = %id, %apex, %detail, "a refresh of a secondary zone failed");
        }
    }
}

/// The refresh task of the secondary zones of `live`: each secondary that is on is tried when its
/// timers say, through the applier of `manager`, with the client that `client_of` builds for each
/// revision. The copies live under `state_root`. It stores the report of the tries in `tries`
/// after each turn that changes it. Gives the count of the tries that ended, which a test waits on.
///
/// The task holds `live` and `manager` weakly, so it ends when the last owner of the revisions
/// drops them, and the tries in flight go with it.
pub fn watch(
    live: &Arc<config::Live>,
    manager: &Arc<ConfigManager>,
    state_root: PathBuf,
    tries: Arc<arc_swap::ArcSwap<CopyTries>>,
    client_of: impl Fn(&config::Snapshot) -> resolver::UpstreamClient + Send + 'static,
) -> Arc<AtomicUsize> {
    let shared = Shared {
        manager: Arc::downgrade(manager),
        state_root,
        places: Places::default(),
        wall: Wall::default(),
        #[cfg(test)]
        hooks: Hooks::default(),
    };
    run(live, Arc::new(shared), tries, client_of)
}

/// [`watch`] with what the tries share.
fn run(
    live: &Arc<config::Live>,
    shared: Arc<Shared>,
    tries: Arc<arc_swap::ArcSwap<CopyTries>>,
    client_of: impl Fn(&config::Snapshot) -> resolver::UpstreamClient + Send + 'static,
) -> Arc<AtomicUsize> {
    let ended = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&ended);
    let mut revisions = live.changed();
    let live = Arc::downgrade(live);
    tokio::spawn(async move {
        let mut task = Task::default();
        loop {
            // Held for this read alone, so the task never keeps `Live`.
            let Some(owner) = live.upgrade() else {
                tracing::info!(target: TARGET, "the refresh task of the secondary zones stopped: the revisions are gone");
                return;
            };
            let snapshot = owner.snapshot();
            drop(owner);
            if task.revision != Some(snapshot.revision) {
                let client = client_of(&snapshot);
                task.client = Some((snapshot.revision, client));
                match read(&shared, Arc::clone(&snapshot)).await {
                    Ok(read) => {
                        task.unread = false;
                        task.follow(&snapshot, read, shared.wall.now());
                    }
                    Err(why) => {
                        task.unread = true;
                        tracing::warn!(target: TARGET, revision = snapshot.revision, %why, "the secondary zones of a revision did not read, and the task tries again");
                    }
                }
            }
            if !task.removals.is_empty() {
                task.remove(&shared).await;
            }
            let now = shared.wall.now();
            task.start_expiries(&shared, now);
            task.start_due(&shared, now);
            let report = task.report(&snapshot, now);
            if **tries.load() != report {
                tries.store(Arc::new(report));
            }
            let sleep = task.sleep(now);
            drop(snapshot);
            tokio::select! {
                () = tokio::time::sleep(sleep) => {}
                Some(joined) = task.jobs.join_next_with_id(), if !task.jobs.is_empty() => {
                    if task.joined(joined, shared.wall.now()) {
                        counted.fetch_add(1, Ordering::SeqCst);
                    }
                }
                changed = revisions.changed() => {
                    if changed.is_err() {
                        tracing::info!(target: TARGET, "the refresh task of the secondary zones stopped: no revision can follow");
                        return;
                    }
                }
            }
        }
    });
    ended
}
