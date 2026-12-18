//! The store of the query log that the server runs: the log of segments in the tree
//! `telemetry/`, and its start.
//!
//! The start is in two phases. [`LogStore::start_unplaced`] makes the queue of the flow at once, so
//! a query that comes before the place is known waits in that queue, counts in the epoch of a
//! redaction from its send, and drops into the gap accounting as any item does. Then
//! [`Placer::place`] sets the switches of privacy of the running revision and hands the place to
//! the thread `query-log-start`, which runs these steps:
//!
//! 0. A look at the files of the store of before, `telemetry.sqlite` and the files beside it, in
//!    the state root and in the directory of a store in memory that `telemetry.place` names. One
//!    warning names each file found. The look lists folders, and opens no file of that store.
//! 1. [`placing::prepare`]: `telemetry.place`, the id of a store in memory, and the old copy.
//! 2. [`mount::settle_tree`]: the checks of the place, and the budget of the tree.
//! 3. [`mount::PlacedTree::make`]: the tree, made and opened.
//! 4. [`placing::record`]: the place, recorded before the log takes a row.
//! 5. The second phase of the flow: the barrier of the root, the intake and the writer.
//! 6. The flow, published to the reads, unless a stop came.
//! 7. While a change of place left an old copy, a look at it once a minute.
//!
//! A refusal at a step turns the log off with its reason, and counts each item of the queue, and
//! each later send, as lost. No step runs again: a start is once a process.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::time::{Duration, Instant};

use crate::flow::{Flow, Health, PartAt, Prepared, PrivacyOf, Settings};
use crate::keep_out::KeepBackupsOut;
use crate::mount::{self, Asked, Off, TreeOff};
use crate::{Lifecycle, OldCopy, Privacy, QueryLog, Reports, Stage, placing};

/// The target of the events here. It is fixed, so that a move of the module keeps it.
const TARGET: &str = "state::telemetry::store";

/// How long a stop of the store waits in all: for the thread of the start, for the threads of the
/// flow, and for the leases of its reads. One deadline holds every wait.
pub const STOP_WAIT: Duration = Duration::from_secs(5);

/// How often the thread of the start wakes while it watches an old copy, so a stop ends it soon
/// and a test can ask for a look.
const WATCH_TICK: Duration = Duration::from_secs(1);

/// The store of the log that runs: the place of its tree, its flow once the start published it,
/// and the lifecycle and the reports of its place. Cheap to clone.
#[derive(Clone)]
pub struct LogStore {
    inner: Arc<Inner>,
}

impl std::fmt::Debug for LogStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LogStore")
            .field("lifecycle", &self.inner.stage.glimpse())
            .finish_non_exhaustive()
    }
}

struct Inner {
    stage: Arc<Stage>,
    /// The switches of privacy of the flow, from the first phase on: a set holds in every phase.
    privacy: PrivacyOf,
    /// The first phase of the flow, until the start takes it or a refusal counts its items.
    prepared: Mutex<Option<Prepared>>,
    /// The flow, once the start published it.
    flow: Mutex<Option<Arc<Flow>>>,
    /// The stop: its flag, and the deadline of all its waits.
    stop: Stop,
}

/// The stop of a store: whether it came, when every wait ends, and the wake of the thread of the
/// start.
#[derive(Default)]
struct Stop {
    asked: AtomicBool,
    deadline: Mutex<Option<Instant>>,
    wake: Condvar,
}

impl Stop {
    fn asked(&self) -> bool {
        self.asked.load(Ordering::SeqCst)
    }

    /// The deadline of the stop, or one `STOP_WAIT` from now where none is set.
    fn deadline(&self) -> Instant {
        self.deadline
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .unwrap_or_else(|| Instant::now() + STOP_WAIT)
    }

    /// Wait up to `limit`, or until the stop comes. Whether it came.
    fn wait(&self, limit: Duration) -> bool {
        let guard = self.deadline.lock().unwrap_or_else(PoisonError::into_inner);
        if self.asked() {
            return true;
        }
        let _ = self
            .wake
            .wait_timeout(guard, limit)
            .unwrap_or_else(PoisonError::into_inner);
        self.asked()
    }
}

/// Why the routes cannot read the log now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Unready {
    /// The place settles, the start runs, or the run has no ids yet.
    Starting,
    /// The log is off, for this reason, where one is known.
    Off(Option<Off>),
}

/// What [`LogStore::start_unplaced`] gives: the handle of the query path, the store for the reads,
/// and the placer, whose drop stops the store.
pub struct Running {
    pub log: QueryLog,
    pub store: LogStore,
    pub placer: Placer,
}

/// The one hand-off of the place to the thread of the start. Its drop stops the store.
pub struct Placer {
    store: LogStore,
    places: Option<std::sync::mpsc::SyncSender<Place>>,
    ended: std::sync::mpsc::Receiver<()>,
}

impl std::fmt::Debug for Placer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Placer")
            .field("placed", &self.places.is_none())
            .finish_non_exhaustive()
    }
}

/// The place that the thread of the start takes.
struct Place {
    asked: Asked,
    remade: bool,
    keep_out: Arc<dyn KeepBackupsOut>,
}

/// Says that the thread of the start ended, as it drops.
struct Ended(std::sync::mpsc::Sender<()>);

impl Drop for Ended {
    fn drop(&mut self) {
        let _ = self.0.send(());
    }
}

impl LogStore {
    /// Make the queue of the flow, and start the thread that waits for the place. The log is
    /// [`Lifecycle::Opening`] until the start publishes the flow. Items wait in the queue
    /// meanwhile. A thread that does not start turns the log off.
    #[must_use]
    pub fn start_unplaced() -> Running {
        Self::start_unplaced_with(crate::flow::Clock::system())
    }

    /// [`Self::start_unplaced`] on a manual clock, which only the test steps: the flushes, the
    /// close of the hours and the prune of the log wait for its steps.
    #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
    #[must_use]
    pub fn start_unplaced_on(clock: Arc<crate::flow::Manual>) -> Running {
        Self::start_unplaced_with(crate::flow::Clock::Manual(clock))
    }

    fn start_unplaced_with(clock: crate::flow::Clock) -> Running {
        let prepared = Flow::prepare(clock);
        let feed = prepared.feed();
        let store = Self {
            inner: Arc::new(Inner {
                stage: Arc::new(Stage::new(Lifecycle::Opening)),
                privacy: prepared.privacy(),
                prepared: Mutex::new(Some(prepared)),
                flow: Mutex::new(None),
                stop: Stop::default(),
            }),
        };
        let (places, waiting) = std::sync::mpsc::sync_channel::<Place>(1);
        let (ends, ended) = std::sync::mpsc::channel();
        let thread = {
            let store = store.clone();
            let end = Ended(ends);
            std::thread::Builder::new()
                .name("query-log-start".to_owned())
                .spawn(move || {
                    let _end = end;
                    match waiting.recv() {
                        Ok(place) => store.start(place),
                        Err(_) => store.refuse(None),
                    }
                })
        };
        let places = match thread {
            Ok(_) => Some(places),
            Err(error) => {
                tracing::error!(target: TARGET, %error, "the query log could not start, so nothing is recorded");
                store.refuse(Some(Off::NoThread {
                    problem: error.to_string(),
                }));
                None
            }
        };
        Running {
            log: QueryLog::of_feed(feed),
            store: store.clone(),
            placer: Placer {
                store,
                places,
                ended,
            },
        }
    }

    /// The flow, for a read: where the start published it and the run has its ids.
    ///
    /// # Errors
    ///
    /// [`Unready::Starting`] before that, and [`Unready::Off`] where the log is off, where the
    /// flow ended before its ids, and from the start of the stop of the store.
    pub fn flow(&self) -> Result<Arc<Flow>, Unready> {
        if self.inner.stop.asked() {
            return Err(Unready::Off(None));
        }
        let flow = self
            .inner
            .flow
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        match flow {
            Some(flow) if flow.has_ids() => Ok(flow),
            Some(flow) => Err(flow
                .off_before_ids()
                .map_or(Unready::Starting, |off| Unready::Off(Some(off)))),
            None => match self.inner.stage.glimpse() {
                Lifecycle::Failed => Err(Unready::Off(self.inner.stage.off.get().cloned())),
                _ => Err(Unready::Starting),
            },
        }
    }

    /// The lifecycle and every report of the place, as one value, with the health of the flow
    /// where one runs. `Opening` until the run has its ids, `Failed` with the reason in `off`
    /// where the run ended before them, as [`Self::flow`] says, and `Failed` from the start of the
    /// stop of the store.
    #[must_use]
    pub fn reports(&self) -> (Reports, Option<Health>) {
        let mut reports = Reports::clone(
            &self
                .inner
                .stage
                .published
                .lock()
                .unwrap_or_else(PoisonError::into_inner),
        );
        let flow = self
            .inner
            .flow
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        let health = flow.as_ref().map(|flow| flow.health());
        if self.inner.stop.asked() {
            reports.lifecycle = Lifecycle::Failed;
        } else if reports.lifecycle == Lifecycle::Ready
            && let Some(flow) = flow.as_ref().filter(|flow| !flow.has_ids())
        {
            // The same answer as [`Self::flow`]: a run that ended before its ids is off, with
            // its reason, and one whose start runs opens.
            match flow.off_before_ids() {
                Some(off) => {
                    reports.lifecycle = Lifecycle::Failed;
                    reports.off = Some(off);
                }
                None => reports.lifecycle = Lifecycle::Opening,
            }
        }
        (reports, health)
    }

    /// The lifecycle alone.
    #[must_use]
    pub fn lifecycle(&self) -> Lifecycle {
        self.reports().0.lifecycle
    }

    /// Why a copy of the store may be at another place than the one that runs.
    #[must_use]
    pub fn old_copy(&self) -> Option<OldCopy> {
        self.reports().0.old_copy
    }

    /// Whether the start still owes a look at an old copy, for the tests of the look.
    #[cfg(test)]
    pub(crate) fn watches_old_copy(&self) -> bool {
        self.inner.stage.watches()
    }

    /// Write what `privacy` lets a row hold, from the next item that the intake takes: in every
    /// phase of the start too, as the switches are the flow's own from its first phase.
    pub fn set_privacy(&self, privacy: Privacy) {
        self.inner.privacy.set(privacy);
    }

    /// Take the first phase of the flow out of the store, where the start has not taken it, and
    /// count each item of its queue, and each later send, as lost.
    fn refuse_queue(&self) {
        let prepared = self
            .inner
            .prepared
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if let Some(prepared) = prepared {
            prepared.refuse();
        }
    }

    /// Turn the log off with `off`, where one is known, and count each item of the queue, and
    /// each later send, as lost.
    fn refuse(&self, off: Option<Off>) {
        match off {
            Some(off) => {
                tracing::error!(target: TARGET,
                    reason = %off,
                    "telemetry is off at this start, so no query and no statistic is recorded. DNS answers"
                );
                self.inner.stage.turn_off(off);
            }
            None => {
                self.inner.stage.reach(Lifecycle::Failed);
            }
        }
        self.refuse_queue();
    }

    /// The start on its thread: its steps, then the look at an old copy while one is watched,
    /// also after a refusal, as the record of a change can be there for an old copy.
    fn start(&self, place: Place) {
        #[cfg(test)]
        let state_root = place.asked.state_root.clone();
        self.steps(place);
        #[cfg(test)]
        hooks::run(hooks::Step::Watch, &state_root);
        // Step 7: the look at an old copy once a minute, while one is watched.
        let stage = &self.inner.stage;
        while !self.inner.stop.wait(WATCH_TICK) {
            if !stage.watches() {
                break;
            }
            stage.look_again_at_old_copy();
        }
    }

    /// The steps 0 to 6 of the start.
    fn steps(&self, place: Place) {
        let Place {
            asked,
            remade,
            keep_out,
        } = place;
        warn_of_the_old_store(&asked);
        if self.inner.stop.asked() {
            return self.refuse(None);
        }
        let stage = &self.inner.stage;
        // Step 1: the id and the effective place from `telemetry.place`, where the server keeps
        // one.
        let prepared = match placing::prepare(&asked) {
            Ok(prepared) => prepared,
            Err(off) => {
                if let Off::PlaceUnread { problem } = &off {
                    stage.keep_old_copy(Some(OldCopy::Unknown {
                        problem: problem.clone(),
                    }));
                }
                return self.refuse(Some(off));
            }
        };
        stage.keep_old_copy(prepared.old_copy.clone());
        if let Some(watch) = prepared.watch.clone() {
            stage.look_at_old_copy(watch);
        }
        if self.inner.stop.asked() {
            return self.refuse(None);
        }
        // Step 2: the checks of the place, and the budget of the tree. A gate of the tests can
        // hold the start here, found by the state root.
        #[cfg(test)]
        hooks::run(hooks::Step::Settle, &asked.state_root);
        crate::gate::reach(
            crate::gate::Point::Settle,
            &asked.state_root.join(crate::FILE),
        );
        let placed = match mount::settle_tree(&prepared.asked) {
            Ok(placed) => placed,
            Err(TreeOff::BelowLeast { room }) => {
                return self.refuse(Some(Off::BelowLeast { room }));
            }
            Err(TreeOff::Off(off)) => return self.refuse(Some(off)),
        };
        if self.inner.stop.asked() {
            return self.refuse(None);
        }
        // Step 3: the tree.
        let tree = match placed.make(keep_out) {
            Ok(tree) => tree,
            Err(TreeOff::BelowLeast { room }) => {
                return self.refuse(Some(Off::BelowLeast { room }));
            }
            Err(TreeOff::Off(off)) => return self.refuse(Some(off)),
        };
        // The cancellation point of the record: a stop that came before here, during the make of
        // the tree too, records no place for a flow that never runs. A record that began goes on
        // to its end, its rename and its sync included, and the next start reads it.
        #[cfg(test)]
        hooks::run(hooks::Step::Record, &asked.state_root);
        if self.inner.stop.asked() {
            return self.refuse(None);
        }
        // Step 4: the place is recorded after the last check of the directory, and before the log
        // takes a row, so `telemetry.place` always names the store that takes rows.
        if let Some(keeping) = &prepared.keeping {
            let recorded = placing::record(keeping, placed.at());
            match (recorded.watch, recorded.off) {
                (Some(watch), off) => {
                    crate::gate::reach(
                        crate::gate::Point::AfterRecord,
                        &asked.state_root.join(crate::FILE),
                    );
                    stage.look_at_old_copy(watch);
                    if let Some(off) = off {
                        return self.refuse(Some(off));
                    }
                }
                (None, None) => stage.no_old_copy(),
                (None, Some(off)) => return self.refuse(Some(off)),
            }
        }
        if self.inner.stop.asked() {
            return self.refuse(None);
        }
        // Step 5: the second phase of the flow. A gate of the tests can hold the start here,
        // with the tree made and the place recorded.
        crate::gate::reach(
            crate::gate::Point::BeforeReady,
            &asked.state_root.join(crate::FILE),
        );
        if self.inner.stop.asked() {
            return self.refuse(None);
        }
        let budget = placed.budget;
        let settings = Settings {
            // The switches of the flow hold the privacy that the place set, and each reload since.
            privacy: Privacy::STORE_ALL,
            size_bound: budget.size_bound,
            stats_days: days_of(asked.retention.stats_max_age),
            log_bytes: budget.log_bytes,
            retention_days: days_of(asked.retention.max_age),
            rollups_bytes: budget.rollups_bytes,
        };
        let part = PartAt::new(&asked.state_root).remade(remade);
        let Some(prepared_flow) = self
            .inner
            .prepared
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
        else {
            // The stop took the queue and counted it.
            return self.refuse(None);
        };
        #[cfg(test)]
        hooks::started(&asked.state_root);
        let flow = match prepared_flow.start(tree, part, settings) {
            Ok(flow) => Arc::new(flow),
            Err((prepared_flow, error)) => {
                let off = match error.kind() {
                    std::io::ErrorKind::ResourceBusy => Off::Busy {
                        problem: error.to_string(),
                    },
                    _ => Off::NoThread {
                        problem: error.to_string(),
                    },
                };
                *self
                    .inner
                    .prepared
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner) = Some(prepared_flow);
                return self.refuse(Some(off));
            }
        };
        #[cfg(test)]
        hooks::run(hooks::Step::Publish, &asked.state_root);
        // Step 6: the flow goes to the reads, unless a stop came. The look and the publish take
        // the lock of the slot, and the stop of a flow that is not published runs after it.
        let unpublished = {
            let mut slot = self
                .inner
                .flow
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            match self.inner.stop.asked() {
                true => Some(flow),
                false => {
                    *slot = Some(Arc::clone(&flow));
                    None
                }
            }
        };
        if let Some(flow) = unpublished {
            stage.reach(Lifecycle::Failed);
            flow.stop_by(self.inner.stop.deadline());
            return;
        }
        stage.reach_ready(placed.effective());
        // The policy that runs until the next start, which a change of the settings waits for.
        tracing::info!(target: TARGET,
            tree = %placed.path().display(),
            retention_days = days_of(asked.retention.max_age),
            stats_days = days_of(asked.retention.stats_max_age),
            log_mib = placed.budget.log_bytes >> 20,
            "the query log is ready"
        );
    }
}

impl Placer {
    /// Hand the place to the start, once, with the privacy of the same revision and whether the
    /// step of the start of the server made the part of the log again from a loss. The switches
    /// are set before the start runs. A second call does nothing.
    pub fn place(
        &mut self,
        asked: Asked,
        privacy: Privacy,
        remade: bool,
        keep_out: Arc<dyn KeepBackupsOut>,
    ) {
        if let Some(places) = self.places.take() {
            self.store.set_privacy(privacy);
            let _ = places.send(Place {
                asked,
                remade,
                keep_out,
            });
        }
    }
}

#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
impl Placer {
    /// [`Self::place`] with no privacy set, so the switches stay unread, as a fault would leave
    /// them. For the tests of the answers of a redaction that the log refuses for that.
    pub fn place_with_privacy_unread(
        &mut self,
        asked: Asked,
        remade: bool,
        keep_out: Arc<dyn KeepBackupsOut>,
    ) {
        if let Some(places) = self.places.take() {
            let _ = places.send(Place {
                asked,
                remade,
                keep_out,
            });
        }
    }
}

impl Drop for Placer {
    /// Stop the store within [`STOP_WAIT`] in all. The queue closes to each later send at once,
    /// whatever step of the start runs, and the items that wait in a queue that the start did not
    /// take count as lost. A published flow stops first, by the deadline, then the drop waits for
    /// the thread of the start for what is left of it. A thread that is still in a step past the
    /// deadline owns the rest: it looks at the stop before its next step, and stops any flow that
    /// it makes.
    fn drop(&mut self) {
        let inner = &self.store.inner;
        let deadline = Instant::now() + STOP_WAIT;
        {
            let mut set = inner
                .stop
                .deadline
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            *set = Some(deadline);
            inner.stop.asked.store(true, Ordering::SeqCst);
            inner.stop.wake.notify_all();
        }
        // A start that waits for its place ends at once. The queue closes now to each later send,
        // in every phase of the start, and the items of a queue that the start has not taken
        // count as lost: a start that has not taken it never will.
        self.places = None;
        inner.privacy.close_admission();
        self.store.refuse_queue();
        // The slot is read after the flag: a start that publishes after it never does.
        let flow = inner
            .flow
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        if let Some(flow) = flow
            && !flow.stop_by(deadline)
        {
            tracing::warn!(target: TARGET, "the query log did not stop within its limit");
        }
        let left = deadline.saturating_duration_since(Instant::now());
        if self.ended.recv_timeout(left).is_err() {
            tracing::warn!(target: TARGET, "the start of the query log did not end within the stop, and stops it when its step ends");
        }
    }
}

/// Whole days of `age`.
fn days_of(age: Duration) -> u32 {
    u32::try_from(age.as_secs() / 86_400).unwrap_or(u32::MAX)
}

/// The names of the store of before, `telemetry.sqlite`, in a folder: the file, its side files,
/// the copy of a rewrite and its side files, and the copies that a start moved aside.
pub(crate) fn is_old_store_name(name: &str) -> bool {
    crate::old_copy::is_store_name(name)
        || name.starts_with(&format!("{}{}", crate::FILE, crate::old_copy::DAMAGED))
}

/// Step 0 of the start: warn of each file of the store of before in the state root, and in the
/// directory of a store in memory that `telemetry.place` names. It reads the place file to read
/// alone, with no link followed, lists folders, and opens no file of that store.
fn warn_of_the_old_store(asked: &Asked) {
    let mut folders = vec![asked.state_root.clone()];
    if let crate::place_file::PlaceFile::Read(recorded) = crate::place_file::read(&asked.state_root)
    {
        let places =
            std::iter::once(recorded.place).chain(recorded.cleanup.map(|cleanup| cleanup.place));
        for place in places {
            if place.root() == crate::Root::Runtime {
                folders.push(place.directory(&asked.state_root, &asked.runtime_root));
            }
        }
    }
    let files: Vec<PathBuf> = folders
        .iter()
        .flat_map(|folder| old_store_files(folder))
        .collect();
    #[cfg(test)]
    hooks::warned(&asked.state_root, &files);
    let found: Vec<String> = files
        .iter()
        .map(|path| path.display().to_string())
        .collect();
    if !found.is_empty() {
        tracing::warn!(target: TARGET,
            files = %found.join(", "),
            "these files hold the query log of an older build, which this build never reads, writes or deletes. Move them out of the way to keep the old rows, or delete them"
        );
    }
}

/// The files of the store of before in `folder`, by their names alone.
pub(crate) fn old_store_files(folder: &Path) -> Vec<PathBuf> {
    let Ok(listing) = std::fs::read_dir(folder) else {
        return Vec::new();
    };
    let mut found: Vec<PathBuf> = listing
        .flatten()
        .filter(|entry| entry.file_name().to_str().is_some_and(is_old_store_name))
        .map(|entry| entry.path())
        .collect();
    found.sort();
    found
}

#[cfg(test)]
#[path = "store_tests.rs"]
mod tests;

/// The points where a test holds the start.
#[cfg(test)]
pub(crate) mod hooks {
    use std::path::{Path, PathBuf};
    use std::sync::{Arc, Mutex, PoisonError};

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(crate) enum Step {
        /// Before the checks of the place.
        Settle,
        /// Before the look of the stop that comes before the record of the place.
        Record,
        /// After the second phase, before the look of the stop and the publish.
        Publish,
        /// After the steps, before the look at an old copy once a minute.
        Watch,
    }

    /// The starts of the second phase, by the state root of their store.
    static STARTS: Mutex<Vec<PathBuf>> = Mutex::new(Vec::new());

    /// Count a start of the second phase of the store of `state_root`.
    pub(super) fn started(state_root: &Path) {
        STARTS
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(state_root.to_path_buf());
    }

    /// The starts of the second phase of the store of `state_root` so far.
    pub(crate) fn starts(state_root: &Path) -> usize {
        STARTS
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .filter(|root| *root == state_root)
            .count()
    }

    /// The files that the look at the store of before named, by the state root of the store.
    static WARNED: Mutex<Vec<(PathBuf, Vec<PathBuf>)>> = Mutex::new(Vec::new());

    /// Keep the files that the look of the store of `state_root` named.
    pub(super) fn warned(state_root: &Path, files: &[PathBuf]) {
        WARNED
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push((state_root.to_path_buf(), files.to_vec()));
    }

    /// The files that each look of the store of `state_root` named, in the order of the looks.
    pub(crate) fn warnings(state_root: &Path) -> Vec<Vec<PathBuf>> {
        WARNED
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .filter(|(root, _)| root == state_root)
            .map(|(_, files)| files.clone())
            .collect()
    }

    type Hook = Arc<dyn Fn() + Send + Sync>;

    static HOOKS: Mutex<Vec<(Step, PathBuf, Hook)>> = Mutex::new(Vec::new());

    /// Run `hook` at `step` of the start whose state root is `state_root`, once.
    pub(crate) fn set(step: Step, state_root: &Path, hook: impl Fn() + Send + Sync + 'static) {
        HOOKS.lock().unwrap_or_else(PoisonError::into_inner).push((
            step,
            state_root.to_path_buf(),
            Arc::new(hook),
        ));
    }

    pub(super) fn run(step: Step, state_root: &Path) {
        let hook = {
            let mut hooks = HOOKS.lock().unwrap_or_else(PoisonError::into_inner);
            let at = hooks
                .iter()
                .position(|(at, root, _)| *at == step && root == state_root);
            at.map(|at| hooks.remove(at).2)
        };
        if let Some(hook) = hook {
            hook();
        }
    }
}
