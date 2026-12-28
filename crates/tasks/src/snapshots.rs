//! The cache snapshot on disk: the task that writes it, loads it, and deletes it.
//!
//! The format lives in `cache::snapshot` and the configuration identity in `pipeline`. This module
//! owns the file and the clock, which is the split the blocklist artifact makes. One task does every
//! job in turn, a write, a deletion or the load, so a write that started before a deletion cannot
//! rename its file over it. The owner lock of the state root means one process runs it.
//!
//! A writer that outlives the task, as a write that a stop leaves running does, renames its file only
//! through the [`Fence`]. The last delete of a stop closes it first, so no such writer puts a file
//! back after that delete.
//!
//! The task reads the clock gate too. The load
//! waits for a clock the gate trusts, because a clock behind the true time gives every entry the
//! time it is behind. Nothing is written before the load or while the clock is wrong.

use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant, SystemTime};

use cache::telemetry as cache_telemetry;
use metrics::{counter, gauge};
use tadoru_core::{Clock, ClockGate};
use tokio::sync::{mpsc, oneshot};

/// The target of the log events of this module: its path in the crate `tadoru`.
const TARGET: &str = "tadoru::snapshots";

/// How long the final write at a stop may take to reach its rename. With the five seconds of the
/// runtime's own stop, a stop stays inside the ten seconds `docker stop` waits before it kills the
/// process.
pub(crate) const SNAPSHOT_STOPPING: Duration = Duration::from_secs(3);

/// Where the file lives under the state root.
const DIRECTORY: &str = "cache";
const FILE: &str = "snapshot.bin";
const TEMPORARY: &str = "snapshot.bin.tmp";

/// The minute of `cache_snapshot_minutes`, which the server passes to [`Snapshots::start`].
pub const MINUTE: Duration = Duration::from_secs(60);

/// How often a load that waits reads the clock gate again.
const LOOK: Duration = Duration::from_secs(1);

/// A job for the task, beside its timer and the revisions it watches.
enum Job {
    /// Write once more, before `deadline`, then end.
    Stop {
        deadline: Instant,
        done: oneshot::Sender<()>,
    },
    /// Delete the file after a flush, and say whether it is gone.
    /// A job like the others, so a write that started before the flush cannot rename its file over
    /// the deletion: the deletion runs after it.
    Delete { done: oneshot::Sender<bool> },
}

/// What a flush uses to have the file deleted, and to learn that it is.
#[derive(Debug, Clone)]
pub struct Deleter {
    jobs: mpsc::UnboundedSender<Job>,
}

impl Deleter {
    /// Delete the file, after any write in progress, and answer whether it is gone. `false` where
    /// the task ended or the deletion failed, so nothing confirms the file is gone.
    pub async fn delete(&self) -> bool {
        let (done, deleted) = oneshot::channel();
        if self.jobs.send(Job::Delete { done }).is_err() {
            return false;
        }
        deleted.await.unwrap_or(false)
    }
}

/// What each writer and the last delete of a stop share. A writer renames its file under the lock
/// of the fence, and only while the fence is open. [`Fence::close_and_delete`] closes it under the
/// same lock, then deletes. So a writer that outlives the task, past the deadline of a stop, either
/// renamed before the delete, which then takes its file, or finds the fence closed and renames
/// nothing.
#[derive(Debug, Clone, Default)]
pub struct Fence(Arc<Mutex<bool>>);

impl Fence {
    /// Close the fence, then delete the file under `state_root`, and answer whether it is gone.
    /// From here on no writer renames a file there. For the stop of the binary, after the runtime
    /// stopped: the caller holds the lock of the state root.
    pub fn close_and_delete(&self, state_root: &Path) -> bool {
        let mut closed = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        *closed = true;
        delete(&state_root.join(DIRECTORY))
    }
}

/// The handle the binary keeps, to stop the task with a final write.
pub struct Snapshots {
    jobs: mpsc::UnboundedSender<Job>,
    fence: Fence,
}

impl Snapshots {
    /// Start the task: the load once the clock gate trusts the clock, a write on each tick of
    /// `cache_snapshot_minutes` after it, and a look at each new revision. Each of those minutes
    /// lasts `minute`. The server passes [`MINUTE`].
    pub fn start(
        runtime: &tokio::runtime::Handle,
        service: pipeline::DnsService,
        cache: Arc<cache::Cache>,
        live: Arc<settings::Live>,
        clock: Arc<ClockGate>,
        state_root: &Path,
        minute: Duration,
    ) -> Self {
        let (jobs, receiver) = mpsc::unbounded_channel();
        let directory = state_root.join(DIRECTORY);
        // Before the task starts, so a process killed at once still leaves no file behind.
        if !is_on(&live) {
            let _ = delete(&directory);
        }
        // Read here rather than in the task, so a flush before the task first runs still counts.
        let unflushed = service.flushes().seen();
        let fence = Fence::default();
        runtime.spawn(run(
            service,
            cache,
            (live, minute),
            clock,
            unflushed,
            (directory, fence.clone()),
            receiver,
        ));
        Self { jobs, fence }
    }

    /// The fence of the writers of this task, for the last delete of a stop.
    pub fn fence(&self) -> Fence {
        self.fence.clone()
    }

    /// The handle a flush deletes the file through.
    pub fn deleter(&self) -> Deleter {
        Deleter {
            jobs: self.jobs.clone(),
        }
    }

    /// Write once more, and wait at most `SNAPSHOT_STOPPING` for it. A write that is not ready to
    /// rename by its deadline is abandoned, so the previous file stays.
    pub fn stop(self, runtime: &tokio::runtime::Runtime) {
        let (done, finished) = oneshot::channel();
        let deadline = Instant::now() + SNAPSHOT_STOPPING;
        if self.jobs.send(Job::Stop { deadline, done }).is_err() {
            return;
        }
        // The timer is made inside the block: one made before `block_on` enters the runtime has no
        // time driver to register with, and it panics.
        let _ = runtime.block_on(async { tokio::time::timeout(SNAPSHOT_STOPPING, finished).await });
        #[cfg(all(debug_assertions, feature = "test-support"))]
        held_after_stop();
    }
}

/// A hold of the stop of the snapshot for a test of the built binary, after its last write, while
/// the listeners still answer. So a withdraw of the local root comes after the task ended. Where
/// `TADORU_TEST_HOLD_AFTER_SNAPSHOT` names a path, this writes a file there and waits until the
/// test removes it, a minute at most. Only a debug build with `test-support` holds it. Only
/// dev-dependencies turn that feature on, those of the binary and of `front`, so a build of tests
/// can hold it, and no build that ships does: a release build has no debug assertions.
#[cfg(all(debug_assertions, feature = "test-support"))]
fn held_after_stop() {
    let Some(path) = std::env::var_os("TADORU_TEST_HOLD_AFTER_SNAPSHOT") else {
        return;
    };
    let path = PathBuf::from(path);
    if std::fs::write(&path, b"held").is_err() {
        return;
    }
    let until = Instant::now() + Duration::from_secs(60);
    while path.exists() && Instant::now() < until {
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// A build without debug assertions holds no hook above. A twin of its name makes such a build
/// fail to compile where the gate is lost.
#[cfg(all(not(test), not(debug_assertions), feature = "test-support"))]
#[allow(dead_code)]
fn held_after_stop() {}

/// The time between two writes, in minutes of the length `minute`, or `None` where the snapshot is
/// off. It is on with an interval and with `store_names`. A snapshot holds the names the house
/// asked, so it follows the setting that says whether names may be kept.
fn interval(live: &settings::Live, minute: Duration) -> Option<Duration> {
    let snapshot = live.snapshot();
    snapshot
        .node
        .cache_snapshot()
        .filter(|_| snapshot.server.store_names())
        .map(|every| {
            let minutes = every.as_secs() / MINUTE.as_secs();
            minute.saturating_mul(u32::try_from(minutes).unwrap_or(u32::MAX))
        })
}

/// Whether the snapshot is on, as [`interval`] says.
fn is_on(live: &settings::Live) -> bool {
    interval(live, MINUTE).is_some()
}

/// Whether the gate trusts the clock enough to load: a witness, or a grace window that ended with
/// the clock past the floor.
fn trusted(clock: &ClockGate) -> bool {
    matches!(
        clock.clock(SystemTime::now(), Instant::now()),
        Clock::Synchronized | Clock::Assumed
    )
}

/// Whether a write runs now: only after the load, and with the clock past the floor. A write
/// before the load replaces a warm file with a cold cache. Under `Wrong`, the encoder turns each
/// expiry into wall-clock seconds by a wrong clock. The tick and the stop both ask this.
fn writes(waiting: bool, clock: &ClockGate) -> bool {
    !waiting && clock.clock(SystemTime::now(), Instant::now()) != Clock::Wrong
}

async fn run(
    service: pipeline::DnsService,
    cache: Arc<cache::Cache>,
    (live, minute): (Arc<settings::Live>, Duration),
    clock: Arc<ClockGate>,
    unflushed: tadoru_core::Seen,
    (directory, fence): (PathBuf, Fence),
    mut jobs: mpsc::UnboundedReceiver<Job>,
) {
    let mut revisions = live.changed();
    // A revision signal gives the latest revision alone, so it can merge an off and an on of
    // `store_names`. The count in the pipeline does not merge them. Read before the load, so an off
    // during the load still counts.
    let mut turned_off = service.names_turned_off();
    // A flush while the load waits deletes the file, but a load that reads it between the flush
    // and the deletion brings the flushed names back. So the load stops at any flush since
    // `unflushed`, which `Snapshots::start` read.
    //
    // The load waits for a clock the gate trusts. Under `Unconfirmed` the wait ends at the first
    // look after the grace deadline. Under `Wrong` it has no end, so the file stays for a start with
    // a trusted clock. Until the load runs, nothing is written: a write replaces a warm file with a
    // cold cache.
    let mut waiting = is_on(&live);
    if waiting && trusted(&clock) {
        waiting = false;
        load_now(&service, &cache, &directory, unflushed).await;
    } else if waiting {
        tracing::info!(target: TARGET, "the cache snapshot waits for a trusted clock before it loads");
    }

    // A moment on the clock, rather than a sleep made again on each pass. A revision then does not
    // put the next write off, however often revisions arrive.
    let mut every = interval(&live, minute);
    let mut next = every.map(|every| tokio::time::Instant::now() + every);
    let mut look = tokio::time::Instant::now() + LOOK;
    loop {
        let tick = async {
            match next {
                Some(next) => tokio::time::sleep_until(next).await,
                None => std::future::pending::<()>().await,
            }
        };
        let wait = async {
            if waiting {
                tokio::time::sleep_until(look).await;
            } else {
                std::future::pending::<()>().await;
            }
        };
        tokio::select! {
            () = wait => {
                look = tokio::time::Instant::now() + LOOK;
                if trusted(&clock) {
                    waiting = false;
                    // A revision that turned the snapshot off in the wait deleted the file, so
                    // there is nothing to load.
                    if is_on(&live) {
                        load_now(&service, &cache, &directory, unflushed).await;
                    }
                }
            }
            () = tick => {
                // A skipped write still moves `next`, so the one after it comes on time.
                if writes(waiting, &clock) {
                    write_now(&service, &directory, None, &fence).await;
                }
                // From the moment that was due, so the time a write takes does not add up. A write
                // or a sleep of the machine that ran past the next moment writes once, not twice.
                let due = next;
                next = every.zip(due).map(|(every, due)| (due + every).max(tokio::time::Instant::now()));
            }
            changed = revisions.changed() => {
                if changed.is_err() {
                    return;
                }
                let now = interval(&live, minute);
                if now != every {
                    // A shorter interval brings the write forward, and a longer one leaves it.
                    let sooner = now.map(|now| tokio::time::Instant::now() + now);
                    next = match (next, sooner) {
                        (Some(next), Some(sooner)) => Some(next.min(sooner)),
                        (_, sooner) => sooner,
                    };
                    every = now;
                }
                // A revision that turns the snapshot off deletes the file at once, rather than at
                // the next tick. So does one where `store_names` went off and came on again, which
                // the pipeline counted before the revision was signalled.
                let off = service.names_turned_off();
                if every.is_none() || off != turned_off {
                    turned_off = off;
                    let directory = directory.clone();
                    let _ = tokio::task::spawn_blocking(move || delete(&directory)).await;
                }
            }
            job = jobs.recv() => match job {
                Some(Job::Stop { deadline, done }) => {
                    // A stop during the wait leaves the file that was not loaded yet.
                    if is_on(&live) && writes(waiting, &clock) {
                        write_now(&service, &directory, Some(deadline), &fence).await;
                    }
                    // A revision that turned the snapshot off while the write ran leaves no file.
                    if !is_on(&live) || service.names_turned_off() != turned_off {
                        let _ = delete(&directory);
                    }
                    let _ = done.send(());
                    return;
                }
                Some(Job::Delete { done }) => {
                    let directory = directory.clone();
                    let gone = tokio::task::spawn_blocking(move || delete(&directory))
                        .await
                        .unwrap_or(false);
                    let _ = done.send(gone);
                }
                None => return,
            },
        }
    }
}

/// Load the file now, on a blocking thread.
async fn load_now(
    service: &pipeline::DnsService,
    cache: &Arc<cache::Cache>,
    directory: &Path,
    unflushed: tadoru_core::Seen,
) {
    let (service, cache, directory) = (service.clone(), Arc::clone(cache), directory.to_path_buf());
    let _ =
        tokio::task::spawn_blocking(move || load(&service, &cache, &directory, unflushed)).await;
}

/// Write a snapshot now, on a blocking thread, and count what happened.
async fn write_now(
    service: &pipeline::DnsService,
    directory: &Path,
    deadline: Option<Instant>,
    fence: &Fence,
) {
    let (service, fence) = (service.clone(), fence.clone());
    let directory = directory.to_path_buf();
    let written =
        tokio::task::spawn_blocking(move || write(&service, &directory, deadline, &fence)).await;
    match written {
        // `store_names` is off in the policy that runs, and the revision that says so deletes. Or a
        // flush or a change of the trust anchors ran through the copy, and the next tick writes.
        Ok(Ok(None)) => {}
        Ok(Ok(Some(bytes))) => {
            counter!(cache_telemetry::SNAPSHOT_WRITES, "outcome" => "written").increment(1);
            #[allow(clippy::cast_precision_loss)]
            gauge!(cache_telemetry::SNAPSHOT_BYTES).set(bytes as f64);
            #[allow(clippy::cast_precision_loss)]
            gauge!(cache_telemetry::SNAPSHOT_LAST_WRITE).set(crate::unix_time() as f64);
        }
        Ok(Err(error)) => {
            counter!(cache_telemetry::SNAPSHOT_WRITES, "outcome" => "failed").increment(1);
            tracing::warn!(target: TARGET, %error, "the cache snapshot could not be written");
        }
        Err(error) => {
            counter!(cache_telemetry::SNAPSHOT_WRITES, "outcome" => "failed").increment(1);
            tracing::warn!(target: TARGET, error = %crate::ended(&error), "the cache snapshot task failed");
        }
    }
}

/// The write of the file: the bytes to a temporary file at mode 0600, `fsync`, a rename over the
/// file, and an `fsync` of the directory. A crash at any step leaves the old file or the new one,
/// never half of one. Past `deadline`, the write stops before the rename, so the previous file
/// stays. `None` where `store_names` is off, or went off during the write, and then nothing is
/// written. `None` too where `fence` is closed at the rename, which runs under its lock.
fn write(
    service: &pipeline::DnsService,
    directory: &Path,
    deadline: Option<Instant>,
    fence: &Fence,
) -> std::io::Result<Option<usize>> {
    #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
    let _ended = held::Ended(directory.to_path_buf());
    let turned_off = service.names_turned_off();
    let Some(bytes) = service.cache_snapshot() else {
        return Ok(None);
    };
    #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
    held::at_encoded(directory);
    if !directory.is_dir() {
        let mut builder = std::fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            // The mode of the state root, so the umask cannot leave it writable by the group.
            builder.mode(0o750);
        }
        builder.create(directory)?;
        // The new directory is an entry of its parent, and a crash can lose an entry nobody synced.
        if let Some(parent) = directory.parent() {
            sync_directory(parent)?;
        }
    }
    let temporary = directory.join(TEMPORARY);
    // A temporary file a crash left goes first, so the create below makes a new one and follows
    // no link somebody put there.
    match std::fs::remove_file(&temporary) {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => return Err(error),
        _ => {}
    }
    {
        let mut file = open_private(&temporary)?;
        file.write_all(&bytes)?;
        file.sync_all()?;
    }
    if service.names_turned_off() != turned_off {
        let _ = std::fs::remove_file(&temporary);
        return Ok(None);
    }
    if deadline.is_some_and(|deadline| Instant::now() >= deadline) {
        let _ = std::fs::remove_file(&temporary);
        return Err(std::io::Error::other(
            "the stop's deadline passed before the rename",
        ));
    }
    let closed = fence.0.lock().unwrap_or_else(PoisonError::into_inner);
    if *closed {
        let _ = std::fs::remove_file(&temporary);
        return Ok(None);
    }
    std::fs::rename(&temporary, directory.join(FILE))?;
    sync_directory(directory)?;
    drop(closed);
    Ok(Some(bytes.len()))
}

/// Hold the next write under `state_root` after it read the cache and before it makes its
/// temporary file, until [`WriteHold::release`]. For a test of the binary whose writer outlives a
/// stop. Built only for tests and under the `test-support` feature in a build with debug
/// assertions.
#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
pub fn hold_writes_for_tests(state_root: &Path) -> WriteHold {
    WriteHold(held::add(state_root.join(DIRECTORY)))
}

/// A build without debug assertions holds no hook above. A twin of its name makes such a build
/// fail to compile where the gate is lost.
#[cfg(all(not(test), not(debug_assertions), feature = "test-support"))]
#[allow(dead_code)]
fn hold_writes_for_tests() {}

/// A hold of the writes of one directory, from [`hold_writes_for_tests`]. Its drop releases the
/// write, so a test that fails before [`WriteHold::release`] leaves no writer held, and the stop of
/// its runtime does not wait for one.
#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
pub struct WriteHold(held::Cell);

#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
impl Drop for WriteHold {
    fn drop(&mut self) {
        self.release();
    }
}

#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
impl WriteHold {
    /// Whether a write reached the hold within `most`.
    pub fn reached(&self, most: Duration) -> bool {
        self.wait(most, |state| state.reached)
    }

    /// Let the held write go on.
    pub fn release(&self) {
        let (state, woken) = &*self.0;
        state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .released = true;
        woken.notify_all();
    }

    /// Whether the held write ended within `most`, whatever it did.
    pub fn ended(&self, most: Duration) -> bool {
        self.wait(most, |state| state.ended)
    }

    fn wait(&self, most: Duration, done: impl Fn(&held::State) -> bool) -> bool {
        let (state, woken) = &*self.0;
        let state = state.lock().unwrap_or_else(PoisonError::into_inner);
        let (state, _) = woken
            .wait_timeout_while(state, most, |state| !done(state))
            .unwrap_or_else(PoisonError::into_inner);
        done(&state)
    }
}

/// The holds of [`hold_writes_for_tests`], each for one directory.
#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
mod held {
    use std::path::{Path, PathBuf};
    use std::sync::{Arc, Condvar, Mutex, PoisonError};

    /// Where the held write is: at the hold, let go, and ended.
    #[derive(Debug, Default)]
    pub(super) struct State {
        pub(super) reached: bool,
        pub(super) released: bool,
        pub(super) ended: bool,
    }

    pub(super) type Cell = Arc<(Mutex<State>, Condvar)>;

    static HOLDS: Mutex<Vec<(PathBuf, Cell)>> = Mutex::new(Vec::new());

    pub(super) fn add(directory: PathBuf) -> Cell {
        let cell = Cell::default();
        HOLDS
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push((directory, Arc::clone(&cell)));
        cell
    }

    /// The hold of `directory` that no write reached yet.
    fn open(directory: &Path) -> Option<Cell> {
        let holds = HOLDS.lock().unwrap_or_else(PoisonError::into_inner);
        holds
            .iter()
            .filter(|(at, _)| at == directory)
            .map(|(_, cell)| Arc::clone(cell))
            .find(|cell| {
                !cell
                    .0
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .reached
            })
    }

    /// The hold of `directory` that a write reached and that has not seen it end.
    fn reached(directory: &Path) -> Option<Cell> {
        let holds = HOLDS.lock().unwrap_or_else(PoisonError::into_inner);
        holds
            .iter()
            .filter(|(at, _)| at == directory)
            .map(|(_, cell)| Arc::clone(cell))
            .find(|cell| {
                let state = cell.0.lock().unwrap_or_else(PoisonError::into_inner);
                state.reached && !state.ended
            })
    }

    /// Wait at the hold of `directory`, where one is open, until its release.
    pub(super) fn at_encoded(directory: &Path) {
        let Some(cell) = open(directory) else {
            return;
        };
        let (state, woken) = &*cell;
        let mut state = state.lock().unwrap_or_else(PoisonError::into_inner);
        state.reached = true;
        woken.notify_all();
        let _released = woken
            .wait_while(state, |state| !state.released)
            .unwrap_or_else(PoisonError::into_inner);
    }

    /// The end of a write, however it ends, which marks the hold that it reached.
    pub(super) struct Ended(pub(super) PathBuf);

    impl Drop for Ended {
        fn drop(&mut self) {
            if let Some(cell) = reached(&self.0) {
                let (state, woken) = &*cell;
                state.lock().unwrap_or_else(PoisonError::into_inner).ended = true;
                woken.notify_all();
            }
        }
    }
}

/// A file only its owner reads, because it holds the names the house asked. The query log holds
/// the same names, and it has the same mode.
fn open_private(path: &Path) -> std::io::Result<std::fs::File> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)
}

fn sync_directory(directory: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        std::fs::File::open(directory)?.sync_all()?;
    }
    Ok(())
}

/// Delete the file under `state_root` and answer whether it is gone, for `tadoru cache flush
/// --all` with the server stopped. The caller holds the state root's lock, so no task writes it.
pub fn delete_under(state_root: &Path) -> bool {
    delete(&state_root.join(DIRECTORY))
}

/// After the runtime stopped, and with it every writer of the configuration: delete the file where
/// the revision in force turned the snapshot off after the task ended.
pub fn settle(live: &settings::Live, state_root: &Path) {
    if !is_on(live) {
        let _ = delete(&state_root.join(DIRECTORY));
    }
}

/// Delete the file and any temporary one, and answer whether both are gone: removed now, or never
/// there. The directory is synced each time it exists, whether or not this call removed anything.
/// A retry after a sync that failed then finds no file, and its answer is still one a crash cannot
/// undo. Found by review.
fn delete(directory: &Path) -> bool {
    let mut gone = true;
    for name in [FILE, TEMPORARY] {
        match std::fs::remove_file(directory.join(name)) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                gone = false;
                tracing::warn!(target: TARGET, %error, file = name, "the cache snapshot could not be deleted");
            }
        }
    }
    if directory.is_dir()
        && let Err(error) = sync_directory(directory)
    {
        gone = false;
        tracing::warn!(target: TARGET, %error, "the cache snapshot's directory could not be synced");
    }
    gone
}

/// Load the file into the cache, after the first commit and beside live queries. A refusal is a
/// cold start and a log line, and never stops the start. The file stays, and the next write
/// replaces it. The restore stops at the first flush since `unflushed`.
fn load(
    service: &pipeline::DnsService,
    cache: &cache::Cache,
    directory: &Path,
    unflushed: tadoru_core::Seen,
) {
    let bytes = match read_within(&directory.join(FILE), cache.snapshot_limit()) {
        Ok(Some(bytes)) => bytes,
        Ok(None) => return,
        Err(Unread::TooLarge) => {
            counter!(cache_telemetry::SNAPSHOT_REFUSED, "reason" => "too_large").increment(1);
            tracing::warn!(
                target: TARGET,
                limit = cache.snapshot_limit(),
                "the cache snapshot is larger than this cache can hold, so the cache starts cold"
            );
            return;
        }
        Err(Unread::Io(error)) => {
            tracing::warn!(target: TARGET, %error, "the cache snapshot could not be read, so the cache starts cold");
            return;
        }
    };
    match service.restore_cache(bytes, || !service.flushes().since(unflushed)) {
        Ok(restored) => {
            let counted = [
                ("restored", restored.restored.filed),
                ("expired", restored.restored.expired),
                ("denial_dropped", restored.denials_dropped),
                ("negative_dropped", restored.negative_dropped),
                ("not_admitted", restored.restored.not_admitted),
                ("flushed", restored.restored.flushed),
            ];
            for (result, n) in counted {
                counter!(cache_telemetry::RESTORED, "result" => result).increment(n as u64);
            }
            tracing::info!(
                target: TARGET,
                names = restored.restored.filed,
                expired = restored.restored.expired,
                "the cache started from its snapshot"
            );
        }
        // An edit made while the server was stopped, which is ordinary. Info, not a warning.
        Err(pipeline::RestoreProblem::OtherConfiguration) => {
            counter!(cache_telemetry::SNAPSHOT_REFUSED, "reason" => "identity").increment(1);
            tracing::info!(
                target: TARGET,
                "the cache snapshot was written under another configuration, so the cache starts cold"
            );
        }
        // A change of the root's keys while the server was stopped, or one the snapshot of the
        // old keys did not follow yet.
        Err(pipeline::RestoreProblem::OtherAnchors) => {
            counter!(cache_telemetry::SNAPSHOT_REFUSED, "reason" => "anchors").increment(1);
            tracing::info!(
                target: TARGET,
                "the cache snapshot was written under other trust anchors, so the cache starts cold"
            );
        }
        Err(pipeline::RestoreProblem::ClockBehind) => {
            counter!(cache_telemetry::SNAPSHOT_REFUSED, "reason" => "clock_behind").increment(1);
            tracing::warn!(
                target: TARGET,
                "the clock reads earlier than the cache snapshot was written, so the cache starts cold"
            );
        }
        Err(pipeline::RestoreProblem::Unreadable(problem)) => {
            counter!(cache_telemetry::SNAPSHOT_REFUSED, "reason" => problem.label()).increment(1);
            tracing::warn!(target: TARGET, %problem, "the cache snapshot was refused, so the cache starts cold");
        }
    }
}

/// Why `read_within` read nothing.
pub(crate) enum Unread {
    TooLarge,
    Io(std::io::Error),
}

/// The file's bytes, or `None` where there is no file. One open serves the size and the read, and
/// the read stops one byte past `limit`. A file that grows, or a pipe put where the file was, then
/// costs no more than a file of the limit.
pub(crate) fn read_within(path: &Path, limit: u64) -> Result<Option<Vec<u8>>, Unread> {
    // A look at the entry itself first, so a link is refused, and a pipe is never opened, which
    // would wait for a writer for ever.
    match std::fs::symlink_metadata(path) {
        Ok(entry) if entry.is_file() => {}
        Ok(_) => return Err(Unread::Io(std::io::Error::other("it is not a plain file"))),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(Unread::Io(error)),
    }
    let file = std::fs::File::open(path).map_err(Unread::Io)?;
    let metadata = file.metadata().map_err(Unread::Io)?;
    if !metadata.is_file() {
        return Err(Unread::Io(std::io::Error::other("it is not a plain file")));
    }
    if metadata.len() > limit {
        return Err(Unread::TooLarge);
    }
    let mut bytes = Vec::new();
    file.take(limit.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(Unread::Io)?;
    if bytes.len() as u64 > limit {
        return Err(Unread::TooLarge);
    }
    Ok(Some(bytes))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn scratch(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "tadoru-snapshot-{label}-{}-{}",
            std::process::id(),
            crate::unix_time()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    /// A write lands at mode 0600, through a temporary file that does not stay, and reads back.
    #[test]
    fn a_write_is_private_and_whole() {
        let directory = scratch("write");
        let service = pipeline::DnsService::new();
        let bytes = write(&service, &directory, None, &Fence::default())
            .expect("a write")
            .expect("store_names is on");
        let path = directory.join(FILE);
        assert_eq!(std::fs::metadata(&path).unwrap().len() as usize, bytes);
        assert!(
            !directory.join(TEMPORARY).exists(),
            "the temporary file stayed"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "{mode:o}");
        }
        assert!(cache::snapshot::decode(&std::fs::read(&path).unwrap()).is_ok());
        let _ = std::fs::remove_dir_all(&directory);
    }

    /// A write past its deadline stops before the rename, so the previous file stays.
    #[test]
    fn a_write_past_its_deadline_keeps_the_previous_file() {
        let directory = scratch("deadline");
        let service = pipeline::DnsService::new();
        write(&service, &directory, None, &Fence::default()).expect("a first write");
        let before = std::fs::read(directory.join(FILE)).unwrap();
        let passed = Instant::now().checked_sub(Duration::from_secs(1)).unwrap();
        assert!(write(&service, &directory, Some(passed), &Fence::default()).is_err());
        assert_eq!(std::fs::read(directory.join(FILE)).unwrap(), before);
        assert!(!directory.join(TEMPORARY).exists());
        let _ = std::fs::remove_dir_all(&directory);
    }

    /// A write whose fence is closed renames nothing and leaves no temporary file, and the close
    /// deletes the file that a write before it put there. A write that a hold keeps after it read
    /// the cache, while the fence closes, renames nothing either. Breaks: the writer ignores the
    /// fence; the close deletes without closing the fence.
    #[test]
    fn a_closed_fence_lets_no_write_put_a_file_back() {
        let root = scratch("fence");
        let directory = root.join(DIRECTORY);
        let service = pipeline::DnsService::new();
        let fence = Fence::default();
        write(&service, &directory, None, &fence).expect("a first write");
        assert!(directory.join(FILE).exists());

        let hold = hold_writes_for_tests(&root);
        let writer = {
            let (service, directory, fence) = (service.clone(), directory.clone(), fence.clone());
            std::thread::spawn(move || write(&service, &directory, None, &fence))
        };
        assert!(
            hold.reached(Duration::from_secs(10)),
            "the write reached its hold"
        );
        assert!(fence.close_and_delete(&root));
        assert!(!directory.join(FILE).exists());
        hold.release();
        assert!(hold.ended(Duration::from_secs(10)), "the held write ended");
        assert_eq!(writer.join().unwrap().unwrap(), None);
        assert!(
            !directory.join(FILE).exists(),
            "the held write put its file back"
        );
        assert!(!directory.join(TEMPORARY).exists());

        assert_eq!(write(&service, &directory, None, &fence).unwrap(), None);
        assert!(!directory.join(FILE).exists());
        assert!(!directory.join(TEMPORARY).exists());
        let _ = std::fs::remove_dir_all(&root);
    }

    /// A hold that drops before its release lets its write go on, so the write ends within a bound.
    /// Break: no drop of the hold.
    #[test]
    fn a_dropped_hold_lets_its_write_finish() {
        let root = scratch("dropped-hold");
        let directory = root.join(DIRECTORY);
        let service = pipeline::DnsService::new();
        let hold = hold_writes_for_tests(&root);
        let (done, finished) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let written = write(&service, &directory, None, &Fence::default());
            let _ = done.send(written.map(|bytes| bytes.is_some()).unwrap_or(false));
        });
        assert!(
            hold.reached(Duration::from_secs(10)),
            "the write reached its hold"
        );
        drop(hold);
        assert_eq!(
            finished.recv_timeout(Duration::from_secs(10)),
            Ok(true),
            "the write held by a dropped hold did not finish"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    /// A link left where the temporary file goes is removed, not followed, so the file it points at
    /// keeps its bytes.
    #[cfg(unix)]
    #[test]
    fn a_link_at_the_temporary_file_is_not_followed() {
        let directory = scratch("link");
        std::fs::create_dir_all(&directory).unwrap();
        let elsewhere = directory.join("elsewhere");
        std::fs::write(&elsewhere, b"keep").unwrap();
        std::os::unix::fs::symlink(&elsewhere, directory.join(TEMPORARY)).unwrap();
        write(
            &pipeline::DnsService::new(),
            &directory,
            None,
            &Fence::default(),
        )
        .expect("a write");
        assert_eq!(std::fs::read(&elsewhere).unwrap(), b"keep");
        assert!(!directory.join(TEMPORARY).exists());
        let _ = std::fs::remove_dir_all(&directory);
    }

    /// A deletion removes the file and a temporary one a crash left, and a missing file is fine.
    #[test]
    fn a_deletion_removes_both_files() {
        let directory = scratch("delete");
        std::fs::create_dir_all(&directory).unwrap();
        std::fs::write(directory.join(FILE), b"old").unwrap();
        std::fs::write(directory.join(TEMPORARY), b"half").unwrap();
        assert!(delete(&directory));
        assert!(!directory.join(FILE).exists() && !directory.join(TEMPORARY).exists());
        assert!(delete(&directory), "a missing file is gone");
        let _ = std::fs::remove_dir_all(&directory);
    }

    /// The read takes a plain file within the limit, refuses one past it and anything that is not
    /// a plain file, and reads no file as none.
    #[test]
    fn the_read_takes_a_plain_file_within_the_limit_alone() {
        let directory = scratch("read");
        std::fs::create_dir_all(&directory).unwrap();
        let path = directory.join(FILE);
        assert!(matches!(read_within(&path, 4), Ok(None)));
        std::fs::write(&path, b"four").unwrap();
        assert_eq!(read_within(&path, 4).ok().flatten().unwrap(), b"four");
        assert!(matches!(read_within(&path, 3), Err(Unread::TooLarge)));
        std::fs::remove_file(&path).unwrap();
        std::fs::create_dir(&path).unwrap();
        assert!(matches!(read_within(&path, 4), Err(Unread::Io(_))));
        let _ = std::fs::remove_dir_all(&directory);
    }

    /// A snapshot file of one name, written by a service with a filled cache.
    fn a_snapshot_of_one_name(directory: &Path) -> Vec<u8> {
        use dns_proto::{Class, Name, RData, Record, Ttl};
        let filled = pipeline::DnsService::new();
        let set = tadoru_core::RecordSet::new(vec![Record {
            name: Name::from_text("example.com").unwrap(),
            class: Class::IN,
            ttl: Ttl::new(300).unwrap(),
            rdata: RData::A([192, 0, 2, 7].into()),
        }])
        .unwrap();
        filled.cache().insert(
            filled.cache_generation(),
            set,
            tadoru_core::Kept::UNCHECKED,
            Instant::now(),
        );
        write(&filled, directory, None, &Fence::default())
            .unwrap()
            .unwrap();
        std::fs::read(directory.join(FILE)).unwrap()
    }

    /// The minute that the server passes lasts 60 seconds, and the time between two writes is the
    /// minutes of the node times the minute that the task got. Breaks: another number of seconds,
    /// and an interval that keeps the minute of the server.
    #[test]
    fn the_minute_of_the_server_is_sixty_seconds() {
        assert_eq!(MINUTE, Duration::from_secs(60));
        let live = settings::Live::starting();
        let minutes = 15;
        assert_eq!(interval(&live, MINUTE), Some(MINUTE * minutes));
        let short = Duration::from_millis(20);
        assert_eq!(interval(&live, short), Some(short * minutes));
    }

    /// The task over a new service, with the jobs it reads. The service's cache is the one the load
    /// fills.
    fn started(
        clock: &Arc<ClockGate>,
        directory: &Path,
    ) -> (pipeline::DnsService, mpsc::UnboundedSender<Job>) {
        let service = pipeline::DnsService::new();
        let (jobs, receiver) = mpsc::unbounded_channel();
        tokio::spawn(run(
            service.clone(),
            Arc::clone(service.cache()),
            (Arc::new(settings::Live::starting()), MINUTE),
            Arc::clone(clock),
            service.flushes().seen(),
            (directory.to_path_buf(), Fence::default()),
            receiver,
        ));
        (service, jobs)
    }

    async fn stop(jobs: &mpsc::UnboundedSender<Job>) {
        let (done, finished) = oneshot::channel();
        let deadline = Instant::now() + SNAPSHOT_STOPPING;
        jobs.send(Job::Stop { deadline, done }).unwrap();
        finished.await.unwrap();
    }

    /// A gate whose grace window has an hour left, with no witness: `Unconfirmed`.
    fn unconfirmed() -> Arc<ClockGate> {
        Arc::new(ClockGate::new(
            SystemTime::UNIX_EPOCH,
            Instant::now(),
            Duration::from_secs(3600),
        ))
    }

    /// Under `Unconfirmed` the load waits, and the witness ends the wait. A stop in the wait writes
    /// nothing, so the file keeps its bytes.
    #[tokio::test]
    async fn the_load_waits_for_a_trusted_clock() {
        let directory = scratch("wait");
        let bytes = a_snapshot_of_one_name(&directory);

        let clock = unconfirmed();
        let (service, jobs) = started(&clock, &directory);
        tokio::time::sleep(LOOK + LOOK / 2).await;
        assert!(service.cache().is_empty(), "the load did not wait");
        clock.witness();
        let mut waited = Duration::ZERO;
        while service.cache().is_empty() && waited < LOOK * 5 {
            tokio::time::sleep(LOOK / 10).await;
            waited += LOOK / 10;
        }
        assert!(
            !service.cache().is_empty(),
            "the witness did not end the wait"
        );
        stop(&jobs).await;
        assert_ne!(
            std::fs::read(directory.join(FILE)).unwrap(),
            bytes,
            "no write after the load"
        );

        std::fs::write(directory.join(FILE), &bytes).unwrap();
        let (service, jobs) = started(&unconfirmed(), &directory);
        stop(&jobs).await;
        assert!(service.cache().is_empty());
        assert_eq!(std::fs::read(directory.join(FILE)).unwrap(), bytes);

        // A flush in the wait deletes the file, and the wait goes on, so the stop writes nothing.
        let (service, jobs) = started(&unconfirmed(), &directory);
        assert!(Deleter { jobs: jobs.clone() }.delete().await);
        stop(&jobs).await;
        assert!(service.cache().is_empty());
        assert!(
            !directory.join(FILE).exists(),
            "the deletion ended the wait"
        );
        let _ = std::fs::remove_dir_all(&directory);
    }

    /// A flush while the load waits stops the load, even where the file is still there: the
    /// deletion that follows the flush failed, or has not run yet.
    #[tokio::test]
    async fn a_flush_in_the_wait_stops_the_load() {
        let directory = scratch("flushed");
        a_snapshot_of_one_name(&directory);
        let clock = unconfirmed();
        let (service, jobs) = started(&clock, &directory);
        service.flush(&tadoru_core::cached::Flush::All);
        clock.witness();
        tokio::time::sleep(LOOK * 2).await;
        assert!(
            service.cache().is_empty(),
            "the load brought a flushed name back"
        );
        assert!(directory.join(FILE).exists());
        stop(&jobs).await;
        let _ = std::fs::remove_dir_all(&directory);
    }

    /// Under `Wrong` the task neither loads nor writes, and a flush still deletes the file.
    #[tokio::test]
    async fn a_wrong_clock_loads_and_writes_nothing() {
        let directory = scratch("wrong");
        let bytes = a_snapshot_of_one_name(&directory);
        let wrong = Arc::new(ClockGate::new(
            SystemTime::now() + Duration::from_secs(86_400),
            Instant::now(),
            Duration::ZERO,
        ));

        let (service, jobs) = started(&wrong, &directory);
        tokio::time::sleep(LOOK + LOOK / 2).await;
        assert!(service.cache().is_empty(), "a wrong clock loaded the file");
        stop(&jobs).await;
        assert_eq!(std::fs::read(directory.join(FILE)).unwrap(), bytes);

        let (service, jobs) = started(&wrong, &directory);
        let deleter = Deleter { jobs: jobs.clone() };
        assert!(deleter.delete().await, "the flush did not delete");
        assert!(!directory.join(FILE).exists());
        stop(&jobs).await;
        assert!(service.cache().is_empty());
        assert!(
            !directory.join(FILE).exists(),
            "a stop wrote under a wrong clock"
        );
        let _ = std::fs::remove_dir_all(&directory);
    }

    /// A file past the size limit is refused before it is read, and the cache starts cold.
    #[test]
    fn a_file_past_the_limit_is_not_read() {
        let directory = scratch("large");
        std::fs::create_dir_all(&directory).unwrap();
        let cache = cache::Cache::new(
            cache::TtlLimits::default(),
            cache::StaleLimits::OFF,
            cache::Cache::DEFAULT_BYTES,
        );
        let limit = usize::try_from(cache.snapshot_limit()).unwrap();
        let file = std::fs::File::create(directory.join(FILE)).unwrap();
        file.set_len(limit as u64 + 1).unwrap();
        let service = pipeline::DnsService::new();
        load(&service, &cache, &directory, service.flushes().seen());
        assert!(cache.is_empty());
        let _ = std::fs::remove_dir_all(&directory);
    }
}
