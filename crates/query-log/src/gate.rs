//! The gates that hold the start of the query log at a point, for tests.
//!
//! A test of "the server answers while the query log starts" needs a start that waits as long as
//! the test says, and the start of the log of segments is quick. So a gate holds the start at one
//! of its [`Point`]s, such as `settle`, before the tree of the log is settled, until the test
//! releases it. A gate names its state root by the path `state_root/telemetry.sqlite`
//! (`crate::FILE`), which no build opens. In process, a test takes a [`Gate`]. Across processes,
//! for a test of the binary, the variable [`VARIABLE`] names the point and a file, and [`ROOT`]
//! names the state root it holds. The start under that state root writes the file with
//! `.reached` after its name at the point, and waits while the file is there.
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
/// `settle:<file>`.
pub const VARIABLE: &str = "TADORU_TEST_QUERY_LOG_GATE";

/// The variable that names the state root whose query log the gate of [`VARIABLE`] holds. A gate
/// without it holds nothing.
pub const ROOT: &str = "TADORU_TEST_QUERY_LOG_GATE_ROOT";

/// The longest a gate holds the start. A test that forgets its gate ends rather than hangs.
pub const LONGEST: Duration = Duration::from_secs(300);

/// How often a gate across processes looks whether its file is still there.
#[cfg(debug_assertions)]
const LOOK_EVERY: Duration = Duration::from_millis(10);

/// Where a gate holds the start of the log, or its writer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Point {
    /// On the thread of the start, with the place of the store asked, before the tree settles:
    /// before any check of a mount. The gate is found by the state root, whatever the place.
    Settle,
    /// With the tree made and the place recorded, before the second phase of the flow and the
    /// move to `Ready`.
    BeforeReady,
    /// Right after the record of the place, at a start whose record holds the cleanup of an old
    /// place, before the start looks at the old copy. The gate is found by the state
    /// root, whatever the place.
    AfterRecord,
    /// On the writer of the log of segments, with a request of a redaction set written and before
    /// its job file is written: its caller can no longer give up for it.
    RedactionWrite,
}

impl Point {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Settle => "settle",
            Self::BeforeReady => "before-ready",
            Self::AfterRecord => "after-record",
            Self::RedactionWrite => "redaction-write",
        }
    }

    /// The point a label names, or `None` for one this build does not know.
    pub fn from_label(label: &str) -> Option<Self> {
        match label {
            "settle" => Some(Self::Settle),
            "before-ready" => Some(Self::BeforeReady),
            "after-record" => Some(Self::AfterRecord),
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

/// One gate in process, found by its path, `state_root/telemetry.sqlite`, and its point.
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

/// The gates in process. A `static`, because the start runs on a thread the test does not own.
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
    /// Hold the start of the query log under `state_root` at `point`.
    ///
    /// The state root has to exist, because the gate is found by the canonical path of
    /// `state_root/telemetry.sqlite`, the way the start names it.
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

    /// Wait until the start is at the point, up to `limit`. False if it never came.
    pub fn reached(&self, limit: Duration) -> bool {
        let status = self.held.status();
        let (status, _) = self
            .held
            .moved
            .wait_timeout_while(status, limit, |status| !status.reached)
            .unwrap_or_else(PoisonError::into_inner);
        status.reached
    }

    /// Let the start go on.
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
/// `state_root/telemetry.sqlite`, by which the start names its state root.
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

/// The file a gate across processes writes when the start is at its point.
pub fn reached_marker(file: &Path) -> PathBuf {
    let mut name = file.as_os_str().to_owned();
    name.push(".reached");
    PathBuf::from(name)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;
    use crate::testing as t;
    use crate::{Lifecycle, LogStore, Privacy};

    /// How long a test waits for a signal. Only a hung test meets it.
    const OUTER: Duration = Duration::from_secs(60);

    /// A gate of one state root holds the start of the log of segments there at `Settle`, and not
    /// the start under another state root, which gets to `Ready` meanwhile. Once the gate goes,
    /// the held start goes on. Break: `reach` that matches on the point alone, and the start of
    /// the other state root waits too.
    #[test]
    fn a_gate_holds_its_own_state_root_alone() {
        let held = tempfile::tempdir().unwrap();
        let free = tempfile::tempdir().unwrap();
        let gate = Gate::hold(held.path(), Point::Settle).unwrap();
        let mut waits = LogStore::start_unplaced();
        t::place_on_disk(&mut waits.placer, held.path(), Privacy::STORE_ALL);
        assert!(gate.reached(OUTER), "the start never came to the gate");
        // `store_on_disk` waits until its run has its ids, which can come before the start
        // publishes `Ready`, so the test waits for that too, within its limit.
        let other = t::store_on_disk(free.path(), Privacy::STORE_ALL);
        let deadline = std::time::Instant::now() + OUTER;
        while other.store.lifecycle() != Lifecycle::Ready {
            assert!(
                std::time::Instant::now() < deadline,
                "the free start never got to Ready: {:?}",
                other.store.reports().0
            );
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(waits.store.lifecycle(), Lifecycle::Opening);
        drop(gate);
        t::until_ready(&waits.store);
    }

    /// Where the parent test of [`a_gate_across_processes_holds_its_own_state_root_alone`] says,
    /// in a child process: the start of the log of segments under another state root, then under
    /// the one that the gate holds. Run as a test of its own, it does nothing.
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
            drop(t::store_on_disk(Path::new(&root), Privacy::STORE_ALL));
        }
    }

    /// The gate across processes holds the start of the state root that it names at `Settle`,
    /// before the tree of the log is made, until its file goes, and not the start under another
    /// state root. The test binary runs itself as the child, with the variables set for the child
    /// alone, so the other tests of this process meet no gate. Breaks: no check of [`ROOT`], and
    /// the child waits at the other state root, whose tree is not there when the marker is;
    /// `across_processes` that returns at once, and no marker.
    #[test]
    #[cfg(debug_assertions)]
    fn a_gate_across_processes_holds_its_own_state_root_alone() {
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
            .env(
                VARIABLE,
                format!("{}:{}", Point::Settle.label(), file.display()),
            )
            .env(ROOT, held.path())
            .env("TADORU_TEST_GATE_CHILD_OTHER", other.path())
            .env("TADORU_TEST_GATE_CHILD_HELD", held.path())
            .stdout(std::process::Stdio::null())
            .spawn()
            .unwrap();

        let marker = reached_marker(&file);
        let started = std::time::Instant::now();
        while !marker.exists() && started.elapsed() < OUTER {
            std::thread::sleep(LOOK_EVERY);
        }
        assert!(marker.exists(), "the child never reached the gate");
        assert!(
            other.path().join(crate::mount::TREE).is_dir(),
            "the gate held the start of a state root that it does not name"
        );
        assert!(
            !held.path().join(crate::mount::TREE).exists(),
            "the start made its tree while the gate held it"
        );
        assert!(
            child.try_wait().unwrap().is_none(),
            "the child ended at the gate"
        );

        std::fs::remove_file(&file).unwrap();
        let started = std::time::Instant::now();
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
        assert!(held.path().join(crate::mount::TREE).is_dir());
    }
}
