//! The gates that hold the open of the query log, for tests.
//!
//! A test of "the server answers while the query log opens" needs an open that waits as long as the
//! test says, and a slow migration is not something a test can make on demand. A lock of another
//! connection does not hold the open either. The open of a new log writes at its first pragmas,
//! before `open::open` sets its wait, so it fails after the wait of 5 s that `rusqlite` gives a
//! connection. The open of a made log with no migration due writes nothing and goes past the lock.
//!
//! So a gate holds the writer at a point of the open, until the test releases it. In process, a
//! test takes a [`Gate`]. Across processes, for a test of the binary, the variable [`VARIABLE`]
//! names the point and a file, and [`ROOT`] names the state root it holds. The writer of that
//! state root writes the file with `.reached` after its name at the point, and waits while the
//! file is there.
//!
//! Only the tests of this crate, and the feature `test-support` in a build with debug assertions,
//! build this. An ordinary build of the binary has the twin in `lib.rs`, which does nothing.
//! A build with `--all-targets` turns `test-support` on for the binary too, because the tests of
//! `tadoru` need it, so without the second condition a release binary built that way would read
//! the variable. With it, no release binary reads it, whatever its features.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::time::Duration;

use crate::error::StoreError;

/// The variable of a gate across processes: the label of a [`Point`], a colon and a file, such as
/// `in-step:<file>`.
pub const VARIABLE: &str = "TADORU_TEST_QUERY_LOG_GATE";

/// The variable that names the state root whose query log the gate of [`VARIABLE`] holds. A gate
/// without it holds nothing.
pub const ROOT: &str = "TADORU_TEST_QUERY_LOG_GATE_ROOT";

/// The longest a gate holds the writer. A test that forgets its gate ends rather than hangs.
pub const LONGEST: Duration = Duration::from_secs(300);

/// How often a gate across processes looks whether its file is still there.
#[cfg(debug_assertions)]
const LOOK_EVERY: Duration = Duration::from_millis(10);

/// Where a gate holds the writer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Point {
    /// On the writer thread, with the place of the store asked, before it settles: before any
    /// check of a mount. The gate is found by the state root, whatever the place. The start of the
    /// log of segments waits here too, before the checks of its place.
    Settle,
    /// Before the database is opened. On the disk no file is made until the gate is released. In
    /// memory, the empty file is made through the held directory before it, and its directory
    /// checked.
    BeforeOpen,
    /// After the open and its migrations, before the last check of a held directory and the move
    /// to `Ready`. The start of the log of segments waits here with its tree made and its place
    /// recorded, before the second phase of its flow.
    BeforeReady,
    /// Inside the transaction of a migration step, after its statements and its row in
    /// `schema_version`, and before its `COMMIT`.
    InStep,
    /// Inside the commit of a step of the query log: under the lock of its stage, after the check
    /// of a stop that gave up and before the `COMMIT`. A stop and a reader wait here.
    Commit,
    /// In the give-back of the free pages after the copy, after each chunk and before its
    /// checkpoint. The chunk has committed.
    GiveBack,
    /// After the transaction of a redaction ended, committed or not, and before its answer. The
    /// scrub is owed and has not begun (`scrub.rs`).
    Redacted,
    /// In a scrub, after a chunk of free pages went back and before its checkpoint. The chunk has
    /// committed.
    ScrubChunk,
    /// After a scrub ended.
    Scrubbed,
    /// In the open of a reader, after the check that the log is usable and before its
    /// connection. A read of a route waits here on its blocking thread.
    Reader,
    /// In a reset of a store in memory, after its marker is written and before the first removal.
    BeforeReset,
    /// In a reset of a store in memory, after the main file went and before its side files go.
    BetweenRemovals,
    /// In a reset of a store in memory, before its marker is written.
    BeforeMarker,
    /// In memory, before the empty file of the store is made: after the removals of a reset, or at
    /// an open with no file.
    AfterRemovals,
    /// Right after the record of the place, at a start whose record holds the cleanup of an old
    /// place, before the start looks at the old copy. The gate is found by the state
    /// root, whatever the place. The start of the log of segments waits here too.
    AfterRecord,
    /// In memory, at the end of a pass of the writer, right after it read the bounds of the pass
    /// and before it judges them: a reload here comes after the read.
    AfterBounds,
    /// In the move off of a store at a pass, with `Failed` and its reason set under the lock of
    /// the stage, before the stall is cleared and the reports are published.
    MoveOff,
    /// In the copy of version 20, after its rows went into the new table.
    CopyCopied,
    /// In the copy of version 20, after the old table and its indexes went.
    CopyDropped,
    /// In the copy of version 20, after the new table took the name `queries`.
    CopyRenamed,
    /// In the copy of version 20, after its indexes were made.
    CopyIndexed,
    /// In the copy of version 20, after the sequence of the identifiers was written, the last
    /// statement of the step.
    CopySequenced,
    /// In the read of the file before its check, before the first piece.
    ReadFirst,
    /// In the move aside of a damaged file, with the hold taken and no holder found, before the
    /// rename.
    SetAside,
    /// In the move aside of a damaged file, after the rename and before the new log opens.
    AfterSetAside,
    /// On the writer of the log of segments, with a request of a redaction set written and before
    /// its job file is written: its caller can no longer give up for it.
    RedactionWrite,
}

impl Point {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Settle => "settle",
            Self::BeforeOpen => "before-open",
            Self::BeforeReady => "before-ready",
            Self::InStep => "in-step",
            Self::Commit => "commit",
            Self::GiveBack => "give-back",
            Self::Redacted => "redacted",
            Self::ScrubChunk => "scrub-chunk",
            Self::Scrubbed => "scrubbed",
            Self::Reader => "reader",
            Self::BeforeReset => "before-reset",
            Self::BetweenRemovals => "between-removals",
            Self::BeforeMarker => "before-marker",
            Self::AfterRemovals => "after-removals",
            Self::AfterRecord => "after-record",
            Self::AfterBounds => "after-bounds",
            Self::MoveOff => "move-off",
            Self::CopyCopied => "copy-copied",
            Self::CopyDropped => "copy-dropped",
            Self::CopyRenamed => "copy-renamed",
            Self::CopyIndexed => "copy-indexed",
            Self::CopySequenced => "copy-sequenced",
            Self::ReadFirst => "read-first",
            Self::SetAside => "set-aside",
            Self::AfterSetAside => "after-set-aside",
            Self::RedactionWrite => "redaction-write",
        }
    }

    /// The point a label names, or `None` for one this build does not know.
    pub fn from_label(label: &str) -> Option<Self> {
        match label {
            "settle" => Some(Self::Settle),
            "before-open" => Some(Self::BeforeOpen),
            "before-ready" => Some(Self::BeforeReady),
            "in-step" => Some(Self::InStep),
            "commit" => Some(Self::Commit),
            "give-back" => Some(Self::GiveBack),
            "redacted" => Some(Self::Redacted),
            "scrub-chunk" => Some(Self::ScrubChunk),
            "scrubbed" => Some(Self::Scrubbed),
            "reader" => Some(Self::Reader),
            "before-reset" => Some(Self::BeforeReset),
            "between-removals" => Some(Self::BetweenRemovals),
            "before-marker" => Some(Self::BeforeMarker),
            "after-removals" => Some(Self::AfterRemovals),
            "after-record" => Some(Self::AfterRecord),
            "after-bounds" => Some(Self::AfterBounds),
            "move-off" => Some(Self::MoveOff),
            "copy-copied" => Some(Self::CopyCopied),
            "copy-dropped" => Some(Self::CopyDropped),
            "copy-renamed" => Some(Self::CopyRenamed),
            "copy-indexed" => Some(Self::CopyIndexed),
            "copy-sequenced" => Some(Self::CopySequenced),
            "read-first" => Some(Self::ReadFirst),
            "set-aside" => Some(Self::SetAside),
            "after-set-aside" => Some(Self::AfterSetAside),
            "redaction-write" => Some(Self::RedactionWrite),
            _ => None,
        }
    }
}

/// What a held gate knows.
#[derive(Debug, Default)]
struct Status {
    reached: bool,
    released: bool,
}

/// One gate in process, found by the path of its database and its point.
#[derive(Debug)]
struct Held {
    file: PathBuf,
    point: Point,
    status: Mutex<Status>,
    moved: Condvar,
}

impl Held {
    fn status(&self) -> std::sync::MutexGuard<'_, Status> {
        self.status.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// The gates in process. A `static`, because the writer runs on a thread the test does not own.
static HELD: Mutex<Vec<Arc<Held>>> = Mutex::new(Vec::new());

fn held() -> std::sync::MutexGuard<'static, Vec<Arc<Held>>> {
    HELD.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A gate held in process. Released by [`Gate::release`] or by its drop.
#[derive(Debug)]
pub struct Gate {
    held: Arc<Held>,
}

impl Gate {
    /// Hold the writer of the query log under `state_root` at `point`.
    ///
    /// The state root has to exist, because the gate is found by the canonical path of the
    /// database, the way the open names it.
    pub fn hold(state_root: &Path, point: Point) -> Result<Self, StoreError> {
        let file = crate::open::resolved(&state_root.join(super::FILE))?;
        let held = Arc::new(Held {
            file,
            point,
            status: Mutex::default(),
            moved: Condvar::new(),
        });
        self::held().push(Arc::clone(&held));
        Ok(Self { held })
    }

    /// Wait until the writer is at the point, up to `limit`. False if it never came.
    pub fn reached(&self, limit: Duration) -> bool {
        let status = self.held.status();
        let (status, _) = self
            .held
            .moved
            .wait_timeout_while(status, limit, |status| !status.reached)
            .unwrap_or_else(PoisonError::into_inner);
        status.reached
    }

    /// Let the writer go on.
    pub fn release(self) {}
}

impl Drop for Gate {
    fn drop(&mut self) {
        held().retain(|other| !Arc::ptr_eq(other, &self.held));
        self.held.status().released = true;
        self.held.moved.notify_all();
    }
}

/// Wait at `point` if a gate holds the query log at `path`, and go on at once otherwise.
///
/// It looks at the name first: a gate holds the query log and nothing else, whatever path a caller
/// gives.
pub(crate) fn reach(point: Point, path: &Path) {
    if path.file_name() != Some(std::ffi::OsStr::new(super::FILE)) {
        return;
    }
    let Ok(file) = crate::open::resolved(path) else {
        return;
    };
    let found = held()
        .iter()
        .find(|held| held.file == file && held.point == point)
        .cloned();
    if let Some(held) = found {
        let mut status = held.status();
        status.reached = true;
        held.moved.notify_all();
        let _ = held
            .moved
            .wait_timeout_while(status, LONGEST, |status| !status.released);
    }
    across_processes(point, &file);
}

/// The gate of [`VARIABLE`], for a test that starts the binary. `file` is the canonical path of
/// the database that the writer opens.
#[cfg(debug_assertions)]
fn across_processes(point: Point, file: &Path) {
    let Some(root) = std::env::var_os(ROOT) else {
        return;
    };
    match std::fs::canonicalize(root) {
        Ok(root) if root.join(super::FILE) == file => {}
        _ => return,
    }
    let Some(asked) = std::env::var_os(VARIABLE) else {
        return;
    };
    let Some((label, file)) = asked.to_str().and_then(|asked| asked.split_once(':')) else {
        return;
    };
    let file = PathBuf::from(file);
    if Point::from_label(label) != Some(point) || !file.exists() {
        return;
    }
    let _ = std::fs::write(reached_marker(&file), point.label());
    let started = std::time::Instant::now();
    while file.exists() && started.elapsed() < LONGEST {
        std::thread::sleep(LOOK_EVERY);
    }
}

/// A release build reads no variable (see the module).
#[cfg(not(debug_assertions))]
fn across_processes(_: Point, _: &Path) {}

/// The file a gate across processes writes when the writer is at its point.
pub fn reached_marker(file: &Path) -> PathBuf {
    let mut name = file.as_os_str().to_owned();
    name.push(".reached");
    PathBuf::from(name)
}

/// What a test says the file system of the query log has free, in place of `statvfs`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reported {
    /// This many bytes are free.
    Free(u64),
    /// The call fails.
    Failed,
}

/// The free space that a test gives one query log, found by the canonical path of its database.
#[derive(Debug)]
struct Reporting {
    file: PathBuf,
    reported: Reported,
}

/// The free space that tests give, one entry per held [`Room`].
static ROOMS: Mutex<Vec<Arc<Reporting>>> = Mutex::new(Vec::new());

fn rooms() -> std::sync::MutexGuard<'static, Vec<Arc<Reporting>>> {
    ROOMS.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Free space given by a test to the query log under a state root, until this is dropped. The free
/// space is a dependency of its own, like the clock, so a test gives it rather than filling a disk.
#[derive(Debug)]
pub struct Room {
    reporting: Arc<Reporting>,
}

impl Room {
    /// Report `reported` for the query log under `state_root`. The state root has to exist.
    pub fn report(state_root: &Path, reported: Reported) -> Result<Self, StoreError> {
        let file = crate::open::resolved(&state_root.join(super::FILE))?;
        let reporting = Arc::new(Reporting { file, reported });
        rooms().push(Arc::clone(&reporting));
        Ok(Self { reporting })
    }
}

impl Drop for Room {
    fn drop(&mut self) {
        rooms().retain(|other| !Arc::ptr_eq(other, &self.reporting));
    }
}

/// The free space that a test gives the database at `path`, or `None` where no test gives one.
/// The newest [`Room`] wins.
pub(crate) fn reported(path: &Path) -> Option<std::io::Result<u64>> {
    let file = crate::open::resolved(path).ok()?;
    let reported = rooms()
        .iter()
        .rev()
        .find(|reporting| reporting.file == file)
        .map(|reporting| reporting.reported)?;
    Some(match reported {
        Reported::Free(bytes) => Ok(bytes),
        Reported::Failed => Err(std::io::Error::other("a test says the call fails")),
    })
}

/// Where SQLite's temporary directory of the query log under a state root is, as a test gives it,
/// until this is dropped. Without one, a test's temporary directory is on the disk of
/// the log, whatever the disks of the host are.
#[cfg(test)]
#[derive(Debug)]
pub(crate) struct TempApart {
    file: PathBuf,
}

/// The temporary directories that tests give, one entry per held [`TempApart`].
#[cfg(test)]
static APART: Mutex<Vec<(PathBuf, super::room::redaction::TempDisk)>> = Mutex::new(Vec::new());

#[cfg(test)]
impl TempApart {
    /// Say that SQLite's temporary directory of the query log under `state_root` is `directory`,
    /// on a file system of its own with `free` bytes free, or one whose free space cannot be read.
    pub(crate) fn report(state_root: &Path, directory: &Path, free: Option<u64>) -> Self {
        let file = crate::open::resolved(&state_root.join(super::FILE)).unwrap_or_default();
        let disk = match free {
            Some(free) => super::room::redaction::TempDisk::Apart {
                directory: directory.to_path_buf(),
                free,
            },
            None => super::room::redaction::TempDisk::Unknown,
        };
        APART
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push((file.clone(), disk));
        Self { file }
    }
}

#[cfg(test)]
impl Drop for TempApart {
    fn drop(&mut self) {
        APART
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .retain(|(file, _)| *file != self.file);
    }
}

/// The temporary directory that a test gives the database at `path`.
#[cfg(test)]
pub(crate) fn reported_temp(path: &Path) -> Option<super::room::redaction::TempDisk> {
    let file = crate::open::resolved(path).ok()?;
    APART
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .iter()
        .rev()
        .find(|(held, _)| *held == file)
        .map(|(_, disk)| disk.clone())
}

/// The version of the query log under `state_root`, as its committed rows say.
///
/// For a test that shows a step held by a gate did not commit. It reads through a read-only
/// connection, so it sees what another connection committed and nothing else.
pub fn version(state_root: &Path) -> Result<u32, StoreError> {
    let path = state_root.join(super::FILE);
    let connection = rusqlite::Connection::open_with_flags(
        crate::open::resolved(&path)?,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )
    .map_err(|error| StoreError::unopenable(&path, &error))?;
    connection
        .query_row("SELECT MAX(version) FROM schema_version", [], |row| {
            row.get::<_, Option<u32>>(0)
        })
        .map(Option::unwrap_or_default)
        .map_err(|error| StoreError::failed("reading the version of the query log", &error))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::{Retention, Telemetry, TelemetryStore};

    /// How long a test waits for a signal. Only a hung test meets it.
    const OUTER: Duration = Duration::from_secs(60);

    /// The open of the query log on a thread of its own, and where its answer comes.
    fn open_aside(state_root: &Path) -> std::sync::mpsc::Receiver<Result<Telemetry, StoreError>> {
        let (done, answer) = std::sync::mpsc::channel();
        let state_root = state_root.to_path_buf();
        std::thread::spawn(move || {
            let _ = done.send(TelemetryStore::open(&state_root, Retention::default()));
        });
        answer
    }

    /// A gate before the open holds the writer before it makes the file, and the open goes on
    /// once it is released. Break: `reach` after the open in `TelemetryStore::open`, and the file
    /// is there while the gate holds.
    #[test]
    fn a_gate_holds_the_writer_before_the_open_until_it_is_released() {
        let dir = tempfile::tempdir().unwrap();
        let gate = Gate::hold(dir.path(), Point::BeforeOpen).unwrap();
        let answer = open_aside(dir.path());

        assert!(gate.reached(OUTER), "the open never reached the gate");
        assert!(
            !dir.path().join(super::super::FILE).exists(),
            "the open made its file while the gate held it"
        );
        assert!(
            answer.try_recv().is_err(),
            "the open answered while the gate held it"
        );

        gate.release();
        let telemetry = answer.recv_timeout(OUTER).unwrap().unwrap();
        drop(telemetry.writer);
        assert!(dir.path().join(super::super::FILE).exists());
    }

    /// A gate inside a step holds the step's transaction open: another connection sees no
    /// version committed while it holds, and the versions once it is released. Break: `reach`
    /// after the `COMMIT` of the step, and version 1 is seen while the gate holds.
    #[test]
    fn a_gate_inside_a_step_holds_its_transaction() {
        let dir = tempfile::tempdir().unwrap();
        let gate = Gate::hold(dir.path(), Point::InStep).unwrap();
        let answer = open_aside(dir.path());

        assert!(gate.reached(OUTER), "the open never reached the gate");
        assert_eq!(version(dir.path()).unwrap(), 0, "a held step committed");

        gate.release();
        let telemetry = answer.recv_timeout(OUTER).unwrap().unwrap();
        drop(telemetry.writer);
        assert!(
            version(dir.path()).unwrap() > 0,
            "the released steps did not commit"
        );
    }

    /// A gate of one state root does not hold the query log of another. Break: `reach` that
    /// matches on the point alone, and the second open waits.
    #[test]
    fn a_gate_holds_its_own_state_root_alone() {
        let held = tempfile::tempdir().unwrap();
        let free = tempfile::tempdir().unwrap();
        let gate = Gate::hold(held.path(), Point::BeforeOpen).unwrap();

        let telemetry = open_aside(free.path())
            .recv_timeout(OUTER)
            .unwrap()
            .unwrap();
        drop(telemetry.writer);
        drop(gate);
    }

    /// Why a gate is needed rather than a lock: a lock of another connection holds no open. The
    /// open of a new log writes at its first pragmas, `auto_vacuum` and the switch to write-ahead
    /// logging, before it sets the long wait of a migration, so beside a held lock it fails after
    /// the wait of a connection rather than waiting. The open of a log that holds both already and
    /// has no migration due writes nothing, so it goes past the lock. Breaks: the wait of a
    /// migration set before those pragmas, and the open of the new log still waits after
    /// [`OUTER`]; `auto_vacuum` set at each open again, and the open of the made log fails.
    #[test]
    fn a_held_lock_holds_no_open_of_the_query_log() {
        let open_beside_a_lock = |state_root: &Path| {
            let holder = rusqlite::Connection::open(state_root.join(super::super::FILE)).unwrap();
            holder.execute_batch("BEGIN IMMEDIATE").unwrap();
            let answer = open_aside(state_root).recv_timeout(OUTER);
            holder.execute_batch("ROLLBACK").unwrap();
            answer.unwrap_or_else(|_| {
                panic!(
                    "the open still waits for the lock after {OUTER:?}: the wait of a migration \
                     (`MIGRATION_WAIT`) now comes before the pragmas that write, and a gate is \
                     no longer the only way to hold the open"
                )
            })
        };

        let new = tempfile::tempdir().unwrap();
        match open_beside_a_lock(new.path()) {
            Err(StoreError::Unopenable { problem, .. }) => {
                assert!(problem.contains("locked"), "{problem}");
            }
            Err(other) => panic!("another refusal: {other}"),
            Ok(_) => panic!("the open of a new log went past a held lock"),
        }

        let made = tempfile::tempdir().unwrap();
        drop(
            TelemetryStore::open(made.path(), Retention::default())
                .unwrap()
                .writer,
        );
        let telemetry = open_beside_a_lock(made.path())
            .unwrap_or_else(|error| panic!("the open of a made log wrote: {error}"));
        drop(telemetry.writer);
    }

    /// Where the parent test of [`a_gate_across_processes_holds_its_own_state_root_alone`] says,
    /// in a child process: the open of another state root, then the open of the one the gate
    /// holds. Run as a test of its own, it does nothing.
    #[test]
    #[cfg(debug_assertions)]
    fn a_child_opens_the_query_logs_its_parent_names() {
        let (Some(other), Some(held)) = (
            std::env::var_os("TADORU_TEST_GATE_CHILD_OTHER"),
            std::env::var_os("TADORU_TEST_GATE_CHILD_HELD"),
        ) else {
            return;
        };
        for root in [other, held] {
            drop(
                TelemetryStore::open(Path::new(&root), Retention::default())
                    .unwrap()
                    .writer,
            );
        }
    }

    /// The gate across processes holds the open of the state root it names until its file goes,
    /// and not the open of another state root. The test binary runs itself as the child, with
    /// the variables set for the child alone, so the other tests of this process meet no gate.
    /// Breaks: no check of [`ROOT`], and the child waits at the other state root, whose file is
    /// not there when the marker is; `across_processes` that returns at once, and no marker.
    #[test]
    #[cfg(debug_assertions)]
    fn a_gate_across_processes_holds_its_own_state_root_alone() {
        use std::time::Instant;

        let held = tempfile::tempdir().unwrap();
        let other = tempfile::tempdir().unwrap();
        let place = tempfile::tempdir().unwrap();
        let file = place.path().join("gate");
        std::fs::write(&file, "").unwrap();

        let mut child = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "gate::tests::a_child_opens_the_query_logs_its_parent_names",
                "--test-threads=1",
            ])
            .env(VARIABLE, format!("before-open:{}", file.display()))
            .env(ROOT, held.path())
            .env("TADORU_TEST_GATE_CHILD_OTHER", other.path())
            .env("TADORU_TEST_GATE_CHILD_HELD", held.path())
            .stdout(std::process::Stdio::null())
            .spawn()
            .unwrap();

        let marker = reached_marker(&file);
        let started = Instant::now();
        while !marker.exists() && started.elapsed() < OUTER {
            std::thread::sleep(LOOK_EVERY);
        }
        assert!(marker.exists(), "the child never reached the gate");
        assert!(
            other.path().join(super::super::FILE).exists(),
            "the gate held the open of a state root it does not name"
        );
        assert!(
            !held.path().join(super::super::FILE).exists(),
            "the open made its file while the gate held it"
        );
        assert!(
            child.try_wait().unwrap().is_none(),
            "the child ended at the gate"
        );

        std::fs::remove_file(&file).unwrap();
        let started = Instant::now();
        let status = loop {
            if let Some(status) = child.try_wait().unwrap() {
                break status;
            }
            assert!(
                started.elapsed() < OUTER,
                "the child did not end after the release"
            );
            std::thread::sleep(LOOK_EVERY);
        };
        assert!(status.success(), "the child failed: {status}");
        assert!(held.path().join(super::super::FILE).exists());
    }
}
