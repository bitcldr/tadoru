//! The store that the server runs: a start makes the tree and turns ready, a read of the reports
//! never waits for a change of the stage, a stop does not wait
//! for a start that hangs and counts its queue at once, a stop that comes after the second phase
//! stops the flow it made and publishes nothing, one deadline holds every wait of a stop, the
//! privacy of the place holds from the first row, a second place does nothing, a busy root turns
//! the log off once, a reload in any phase of the start is never lost, and the files of the store
//! of before are named and never opened.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::atomic::Ordering;
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use super::hooks::{self, Step};
use super::{LogStore, STOP_WAIT, Unready};
use crate::flow::Manual;
use crate::flow::testing::{NOW, PATIENCE, row, until};
use crate::{Lifecycle, Off, Privacy, Running};

/// No name is kept, the address is.
const NO_NAMES: Privacy = Privacy {
    store_names: false,
    store_clients: true,
};

/// A store on a manual clock at [`NOW`], with a ticker that steps it.
fn unplaced() -> (Running, Arc<Manual>, crate::testing::Ticking) {
    let clock = Manual::at(NOW);
    let running = LogStore::start_unplaced_on(Arc::clone(&clock));
    let ticking = crate::testing::tick(&clock);
    (running, clock, ticking)
}

/// The names of a page of every row of `store`, newest first: `None` for a row with no name.
fn names(store: &LogStore) -> Vec<Option<String>> {
    let flow = store.flow().unwrap();
    let filter = crate::Filter::default();
    let mut body = flow
        .page(&crate::reads::Ask {
            from: i64::MIN,
            to: i64::MAX,
            order: crate::cursor::Order {
                sort: crate::cursor::Sort::Time,
                direction: crate::cursor::Direction::Descending,
            },
            cursor: crate::cursor::Cursor::Newest,
            limit: 1000,
            filter: &filter,
        })
        .unwrap();
    let bytes: Vec<u8> = std::iter::from_fn(|| body.next_chunk())
        .flat_map(|chunk| chunk.bytes().to_vec())
        .collect();
    let page: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    page["rows"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| row["name"].as_str().map(str::to_owned))
        .collect()
}

/// The id and the name of each row that the segments under `telemetry` hold, decoded from
/// their frames.
fn stored_names(telemetry: &std::path::Path) -> Vec<(u64, Option<String>)> {
    let mut files = Vec::new();
    let mut walk = vec![telemetry.join("log")];
    while let Some(folder) = walk.pop() {
        for entry in std::fs::read_dir(&folder).into_iter().flatten().flatten() {
            let path = entry.path();
            match path.is_dir() {
                true => walk.push(path),
                false if path.extension().is_some_and(|extension| extension == "seg") => {
                    files.push(path);
                }
                false => {}
            }
        }
    }
    files.sort();
    let mut names = Vec::new();
    for file in files {
        let bytes = std::fs::read(&file).unwrap();
        let (mut at, mut unpacked) = (0, Vec::new());
        while let Ok(crate::frame::Read::Valid { header, body }) =
            crate::frame::read(&bytes, at, crate::frame::Before::default(), &mut unpacked)
        {
            if let crate::frame::Body::Rows(rows) = &body {
                names.extend(rows.iter().map(|row| (row.id, row.name.map(str::to_owned))));
            }
            at += header.frame_len();
        }
    }
    names
}

/// The names of the rows that the segments under `telemetry` hold, in the order of their ids.
fn names_on_disk(telemetry: &std::path::Path) -> Vec<Option<String>> {
    let mut rows = stored_names(telemetry);
    rows.sort();
    rows.into_iter().map(|(_, name)| name).collect()
}

/// Every byte of each file under `folder`, joined.
fn every_byte(folder: &std::path::Path) -> Vec<u8> {
    let mut out = Vec::new();
    for entry in std::fs::read_dir(folder).unwrap().flatten() {
        let path = entry.path();
        if path.is_dir() {
            out.extend(every_byte(&path));
        } else if let Ok(bytes) = std::fs::read(&path) {
            out.extend(bytes);
        }
    }
    out
}

/// Whether `needle` is in `haystack`.
fn holds(haystack: &[u8], needle: &str) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle.as_bytes())
}

/// A gate that a hook of the start waits at, until the test opens it.
#[derive(Default)]
struct Gate {
    state: Mutex<(bool, bool)>,
    moved: Condvar,
}

impl Gate {
    /// Say that the hook came, and wait until the test opens the gate, for [`PATIENCE`] at most.
    fn wait(&self) {
        let mut state = self.state.lock().unwrap();
        state.0 = true;
        self.moved.notify_all();
        let began = Instant::now();
        while !state.1 && began.elapsed() < PATIENCE {
            state = self.moved.wait_timeout(state, PATIENCE).unwrap().0;
        }
    }

    fn reached(&self) -> bool {
        self.state.lock().unwrap().0
    }

    fn open(&self) {
        self.state.lock().unwrap().1 = true;
        self.moved.notify_all();
    }
}

/// A store placed on a state root makes `telemetry/`, turns `Ready`, and a row that came
/// before the place reads back. A change of the stage holds the lock of the stage while it
/// changes and publishes the reports: a read of the reports then gives the value of before, with
/// no wait for that lock, and the new value once it is published. Breaks: skip the second phase,
/// and the store never turns ready; read the reports under the lock of the stage, and the read
/// with the lock held waits.
#[test]
fn a_placed_store_makes_its_tree_and_reads_back_a_row() {
    let root = tempfile::tempdir().unwrap();
    let (mut running, _clock, _ticking) = unplaced();
    // A row made before the first generation keeps no name, so the privacy comes first.
    running.store.set_privacy(Privacy::STORE_ALL);
    running.log.record_stamped(row(NOW, 1));
    assert_eq!(running.store.flow().unwrap_err(), Unready::Starting);
    crate::testing::place_on_disk(&mut running.placer, root.path(), Privacy::STORE_ALL);
    crate::testing::until_ready(&running.store);
    assert!(root.path().join("telemetry").is_dir());
    // The ids of the run can come before the start publishes `Ready`.
    until("the store is ready", || {
        running.store.lifecycle() == Lifecycle::Ready
    });
    crate::testing::until_rows(&running.store, 1);
    assert_eq!(
        names(&running.store),
        [Some(String::from("host-1.example."))]
    );
    // A change of the stage, held between its change and its publication.
    assert_eq!(running.store.old_copy(), None);
    let copy = crate::OldCopy::Unknown {
        problem: String::from("a change that a test holds"),
    };
    let stage = &running.store.inner.stage;
    let now = stage.locked();
    *stage.old_copy.lock().unwrap() = Some(copy.clone());
    let (done, read) = std::sync::mpsc::channel();
    let store = running.store.clone();
    let reader = std::thread::spawn(move || {
        let _ = done.send(store.reports().0);
    });
    let held = read.recv_timeout(Duration::from_secs(10));
    stage.publish_at(*now);
    drop(now);
    let held = held.expect("a read of the reports waited for the lock of the stage");
    assert_eq!(held.lifecycle, Lifecycle::Ready, "{held:?}");
    assert_eq!(held.old_copy, None, "{held:?}");
    reader.join().unwrap();
    assert_eq!(running.store.old_copy(), Some(copy));
    // From the stop, the store gives no flow and reports no ready log, also to a clone.
    let Running { store, placer, .. } = running;
    drop(placer);
    assert!(matches!(store.flow(), Err(Unready::Off(None))));
    assert_eq!(store.lifecycle(), Lifecycle::Failed);
}

/// A start that hangs in the checks of its place does not hold the stop: the drop of the
/// placer returns within [`STOP_WAIT`] and a second. While the start still hangs, the queue is
/// closed, each item that waited counts as lost, and so does a later send. When the start goes
/// on, it publishes no flow, and the store gives none. Breaks: join the thread of the start with
/// no bound; leave the queue to the start.
#[test]
fn a_stop_does_not_wait_for_a_start_that_hangs() {
    let root = tempfile::tempdir().unwrap();
    let (mut running, _clock, _ticking) = unplaced();
    let shared = Arc::clone(
        running
            .store
            .inner
            .prepared
            .lock()
            .unwrap()
            .as_ref()
            .unwrap()
            .shared(),
    );
    running.log.record_stamped(row(NOW, 1));
    running.log.record_stamped(row(NOW, 2));
    let gate = Arc::new(Gate::default());
    {
        let gate = Arc::clone(&gate);
        hooks::set(Step::Settle, root.path(), move || gate.wait());
    }
    crate::testing::place_on_disk(&mut running.placer, root.path(), Privacy::STORE_ALL);
    until("the start reaches its hook", || gate.reached());
    let Running { store, placer, log } = running;
    let began = Instant::now();
    drop(placer);
    assert!(
        began.elapsed() < STOP_WAIT + Duration::from_secs(1),
        "the stop took {:?}",
        began.elapsed()
    );
    assert!(shared.closed.load(Ordering::SeqCst), "the queue is open");
    assert_eq!(shared.dropped.ever(), 2, "the items that waited");
    log.record_stamped(row(NOW, 3));
    assert_eq!(shared.dropped.ever(), 3, "a send after the stop");
    assert_eq!(shared.queued.load(Ordering::SeqCst), 0);
    assert!(matches!(store.flow(), Err(Unready::Off(None))));
    gate.open();
    until("the start ends", || {
        store.inner.stage.glimpse() == Lifecycle::Failed
    });
    assert!(store.inner.flow.lock().unwrap().is_none());
    assert!(matches!(store.flow(), Err(Unready::Off(None))));
    assert_eq!(shared.dropped.ever(), 3);
}

/// A drop of the placer that comes right after the second phase, before the look of the
/// start: the flow that the start made stops by the deadline of the drop, and the reads never get
/// it. The drop returns within [`STOP_WAIT`] and a second, and the root is free after, so a flow
/// can claim it again. Break: skip the look of the stop before the publish.
#[test]
fn a_stop_after_the_second_phase_stops_the_flow_and_publishes_nothing() {
    let root = tempfile::tempdir().unwrap();
    let (mut running, _clock, _ticking) = unplaced();
    let gate = Arc::new(Gate::default());
    {
        let gate = Arc::clone(&gate);
        hooks::set(Step::Publish, root.path(), move || gate.wait());
    }
    crate::testing::place_on_disk(&mut running.placer, root.path(), Privacy::STORE_ALL);
    until("the start reaches the publish", || gate.reached());
    let Running { store, placer, .. } = running;
    let began = Instant::now();
    let stopping = std::thread::spawn(move || drop(placer));
    until("the stop is asked", || store.inner.stop.asked());
    gate.open();
    stopping.join().unwrap();
    assert!(
        began.elapsed() < STOP_WAIT + Duration::from_secs(1),
        "the stop took {:?}",
        began.elapsed()
    );
    assert!(store.inner.flow.lock().unwrap().is_none());
    assert_eq!(store.inner.stage.glimpse(), Lifecycle::Failed);
    let tree =
        crate::durable::Tree::make(root.path(), "telemetry", crate::flow::testing::free()).unwrap();
    until("the root is free", || {
        crate::reads::Barrier::claim(&tree).is_ok()
    });
}

/// One deadline holds every wait of the drop of the placer: a published flow whose intake a hook
/// holds at its drain, with a body of a page that holds a lease, stops within [`STOP_WAIT`] and a
/// second. Breaks: give the count of the stop its second past the deadline; drain the leases for
/// the whole limit after the threads.
#[test]
fn the_drop_of_the_placer_ends_by_its_deadline() {
    let root = tempfile::tempdir().unwrap();
    let (mut running, _clock, _ticking) = unplaced();
    crate::testing::place_on_disk(&mut running.placer, root.path(), Privacy::STORE_ALL);
    crate::testing::until_ready(&running.store);
    let flow = running.store.flow().unwrap();
    let filter = crate::Filter::default();
    let body = flow
        .page(&crate::reads::Ask {
            from: i64::MIN,
            to: i64::MAX,
            order: crate::cursor::Order {
                sort: crate::cursor::Sort::Time,
                direction: crate::cursor::Direction::Descending,
            },
            cursor: crate::cursor::Cursor::Newest,
            limit: 10,
            filter: &filter,
        })
        .unwrap();
    let gate = Arc::new(Gate::default());
    {
        let gate = Arc::clone(&gate);
        flow.shared_of_tests().each_read.set(move || gate.wait());
    }
    let Running { placer, .. } = running;
    let began = Instant::now();
    drop(placer);
    let took = began.elapsed();
    assert!(gate.reached(), "the hook never held the intake");
    // The breaks take a second past the deadline at least.
    assert!(
        took < STOP_WAIT + Duration::from_millis(600),
        "the stop took {took:?}"
    );
    gate.open();
    drop(body);
}

/// A place with `store_names = false` and no reload: neither the row before the start nor
/// the row after it holds a name, in a page and in each byte of the tree. Break: give
/// `Privacy::STORE_ALL` to the place.
#[test]
fn the_privacy_of_the_place_holds_from_the_first_row() {
    let root = tempfile::tempdir().unwrap();
    let (mut running, clock, _ticking) = unplaced();
    running.log.record_stamped(row(NOW, 1));
    crate::testing::place_on_disk(&mut running.placer, root.path(), NO_NAMES);
    crate::testing::until_ready(&running.store);
    running.log.record_stamped(row(NOW, 2));
    crate::testing::until_rows(&running.store, 2);
    crate::testing::step_store(&clock, crate::flow::FLUSH_EVERY);
    let telemetry = root.path().join("telemetry");
    until("both rows on the disk", || {
        stored_names(&telemetry).len() == 2
    });
    assert_eq!(names_on_disk(&telemetry), [None, None]);
    running.store.set_privacy(Privacy::STORE_ALL);
    assert_eq!(names(&running.store), [None, None]);
    let bytes = every_byte(&telemetry);
    assert!(!holds(&bytes, "host-1"), "the early row keeps its name");
    assert!(!holds(&bytes, "host-2"), "the later row keeps its name");
}

/// A reload that turns the names off while the start waits before its second phase holds
/// for the row that waits in the queue and for the row after the start. Break: let the second
/// phase set the privacy of its settings, which hold every column.
#[test]
fn a_reload_during_the_start_is_never_lost() {
    let root = tempfile::tempdir().unwrap();
    let (mut running, clock, _ticking) = unplaced();
    let gate = Arc::new(Gate::default());
    {
        let gate = Arc::clone(&gate);
        hooks::set(Step::Settle, root.path(), move || gate.wait());
    }
    running.log.record_stamped(row(NOW, 1));
    crate::testing::place_on_disk(&mut running.placer, root.path(), Privacy::STORE_ALL);
    until("the start reaches its hook", || gate.reached());
    running.store.set_privacy(NO_NAMES);
    gate.open();
    crate::testing::until_ready(&running.store);
    running.log.record_stamped(row(NOW, 2));
    crate::testing::until_rows(&running.store, 2);
    crate::testing::step_store(&clock, crate::flow::FLUSH_EVERY);
    let telemetry = root.path().join("telemetry");
    until("both rows on the disk", || {
        stored_names(&telemetry).len() == 2
    });
    assert_eq!(names_on_disk(&telemetry), [None, None]);
    running.store.set_privacy(Privacy::STORE_ALL);
    assert_eq!(names(&running.store), [None, None]);
    let bytes = every_byte(&telemetry);
    assert!(!holds(&bytes, "host-1"), "the queued row keeps its name");
    assert!(!holds(&bytes, "host-2"), "the later row keeps its name");
}

/// A reload that turns the names off after the start took the first phase of the flow, and
/// before it published the flow, holds for each row after it, in the decoded frames and in the
/// bytes of the tree. Break: set the privacy through the slots of the first phase and of the flow
/// alone, which are both empty then.
#[test]
fn a_reload_between_the_second_phase_and_the_publish_is_never_lost() {
    let root = tempfile::tempdir().unwrap();
    let (mut running, clock, _ticking) = unplaced();
    {
        let store = running.store.clone();
        hooks::set(Step::Publish, root.path(), move || {
            assert!(store.inner.prepared.lock().unwrap().is_none());
            assert!(store.inner.flow.lock().unwrap().is_none());
            store.set_privacy(NO_NAMES);
        });
    }
    crate::testing::place_on_disk(&mut running.placer, root.path(), Privacy::STORE_ALL);
    crate::testing::until_ready(&running.store);
    running.log.record_stamped(row(NOW, 2));
    crate::testing::until_rows(&running.store, 1);
    crate::testing::step_store(&clock, crate::flow::FLUSH_EVERY);
    let telemetry = root.path().join("telemetry");
    until("the row on the disk", || {
        stored_names(&telemetry).len() == 1
    });
    assert_eq!(names_on_disk(&telemetry), [None]);
    assert!(!holds(&every_byte(&telemetry), "host-2"));
}

/// A second place does nothing, and keeps the privacy of the first: the switches stay as the
/// first place set them. Break: set the privacy before the look whether the place went.
#[test]
fn a_second_place_keeps_the_privacy_of_the_first() {
    let root = tempfile::tempdir().unwrap();
    let (mut running, clock, _ticking) = unplaced();
    crate::testing::place_on_disk(&mut running.placer, root.path(), NO_NAMES);
    let other = tempfile::tempdir().unwrap();
    crate::testing::place_on_disk(&mut running.placer, other.path(), Privacy::STORE_ALL);
    crate::testing::until_ready(&running.store);
    running.log.record_stamped(row(NOW, 1));
    crate::testing::until_rows(&running.store, 1);
    crate::testing::step_store(&clock, crate::flow::FLUSH_EVERY);
    let telemetry = root.path().join("telemetry");
    until("the row on the disk", || {
        stored_names(&telemetry).len() == 1
    });
    assert_eq!(names_on_disk(&telemetry), [None]);
    assert!(!other.path().join("telemetry").exists());
}

/// A second place does nothing. A start on a root that a running flow holds turns the
/// log off as busy, once, and counts each item of its queue once as lost. The flow that held the
/// root then stops, and the root is free: no second try takes it within 2 seconds, so the store
/// stays off, and each store ran its second phase once. Breaks: answer a refused claim with the
/// reason of a thread that did not start; try the start again once.
#[test]
fn a_busy_root_turns_the_log_off_once() {
    let root = tempfile::tempdir().unwrap();
    let (mut first, _clock, _ticking) = unplaced();
    crate::testing::place_on_disk(&mut first.placer, root.path(), Privacy::STORE_ALL);
    crate::testing::until_ready(&first.store);
    // A second place of the same placer does nothing.
    let other = tempfile::tempdir().unwrap();
    crate::testing::place_on_disk(&mut first.placer, other.path(), Privacy::STORE_ALL);
    assert!(!other.path().join("telemetry").exists());

    let (mut second, _second_clock, _second_ticking) = unplaced();
    let shared = Arc::clone(
        second
            .store
            .inner
            .prepared
            .lock()
            .unwrap()
            .as_ref()
            .unwrap()
            .shared(),
    );
    second.log.record_stamped(row(NOW, 1));
    second.log.record_stamped(row(NOW, 2));
    crate::testing::place_on_disk(&mut second.placer, root.path(), Privacy::STORE_ALL);
    until("the second start ends", || {
        second.store.lifecycle() == Lifecycle::Failed
    });
    assert!(
        matches!(
            second.store.flow(),
            Err(Unready::Off(Some(Off::Busy { .. })))
        ),
        "{:?}",
        second.store.flow()
    );
    // The log turns off before the start counts its queue as lost.
    until("the queue counted as lost", || shared.dropped.ever() == 2);
    assert!(first.store.flow().is_ok());
    let Running { placer, .. } = first;
    drop(placer);
    let tree =
        crate::durable::Tree::make(root.path(), "telemetry", crate::flow::testing::free()).unwrap();
    until("the root is free", || {
        match crate::reads::Barrier::claim(&tree) {
            Ok(barrier) => {
                barrier.release();
                true
            }
            Err(_) => false,
        }
    });
    std::thread::sleep(Duration::from_secs(2));
    assert_eq!(second.store.lifecycle(), Lifecycle::Failed);
    assert!(second.store.inner.flow.lock().unwrap().is_none());
    assert_eq!(shared.dropped.ever(), 2);
    assert_eq!(
        hooks::starts(root.path()),
        2,
        "one second phase of each store, and no second try"
    );
}

/// A drop of the placer before any place ends the start at once, with nothing made.
#[test]
fn a_stop_before_the_place_ends_at_once() {
    let (running, _clock, _ticking) = unplaced();
    let Running { store, placer, .. } = running;
    let began = Instant::now();
    drop(placer);
    assert!(began.elapsed() < Duration::from_secs(1));
    until("the start ends", || store.lifecycle() == Lifecycle::Failed);
    assert!(matches!(store.flow(), Err(Unready::Off(None))));
}

/// The log of this thread at the info level and above, kept in memory, until the guard drops.
fn captured() -> (tracing::subscriber::DefaultGuard, Arc<Mutex<Vec<u8>>>) {
    #[derive(Clone, Default)]
    struct Kept(Arc<Mutex<Vec<u8>>>);
    impl std::io::Write for Kept {
        fn write(&mut self, buffer: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buffer);
            Ok(buffer.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Kept {
        type Writer = Self;
        fn make_writer(&'a self) -> Self::Writer {
            self.clone()
        }
    }
    // A second dispatcher for the whole binary, so a callsite that another thread met first still
    // reads as wanted here.
    static SECOND: std::sync::LazyLock<tracing::Dispatch> = std::sync::LazyLock::new(|| {
        tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default())
    });
    std::sync::LazyLock::force(&SECOND);
    let kept = Kept::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(kept.clone())
        .with_ansi(false)
        .with_max_level(tracing::Level::INFO)
        .finish();
    (tracing::subscriber::set_default(subscriber), kept.0)
}

/// The names of the store of before that an older build could leave in a folder, each written
/// out here apart from the code that knows them: the main file and its side files, the copy of a
/// rewrite with its side files and a file that a rewrite held aside, and two damaged files of one
/// second.
fn names_of_the_store_of_before() -> Vec<&'static str> {
    vec![
        "telemetry.sqlite",
        "telemetry.sqlite-wal",
        "telemetry.sqlite-shm",
        "telemetry.sqlite-journal",
        "telemetry.sqlite.rewrite",
        "telemetry.sqlite.rewrite-wal",
        "telemetry.sqlite.rewrite-shm",
        "telemetry.sqlite.rewrite-journal",
        "telemetry.sqlite.rewrite-aside-1-2-3-x",
        "telemetry.sqlite.damaged-20261201T000000Z",
        "telemetry.sqlite.damaged-20261201T000000Z.1",
    ]
}

/// Every name of the store of before, in the state root, in the directory in memory that
/// `telemetry.place` names as its place, and in the one that it names as the place of a cleanup
/// that waits, gets one warning. The warning names exactly those files, each once, and no other:
/// not the two markers of a reset of an older build, and no neighbour with a longer name. Each
/// file stays as it was, with the same bytes, also a file that nobody can read, as the look lists
/// folders and opens no file. Breaks: look at the state root alone; lose the arm of the copy of a
/// rewrite; lose the suffix of a damaged file.
#[test]
fn the_files_of_the_store_of_before_are_named_and_left_as_they_are() {
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("state");
    let runtime = dir.path().join("run");
    std::fs::create_dir(&state).unwrap();
    std::fs::create_dir(&runtime).unwrap();
    let id = crate::StoreId::from_bytes([5; 16]);
    let memory = runtime.join(id.directory_name());
    std::fs::create_dir(&memory).unwrap();
    let cleanup_id = crate::StoreId::from_bytes([6; 16]);
    let cleanup = runtime.join(cleanup_id.directory_name());
    std::fs::create_dir(&cleanup).unwrap();
    let held = memory.metadata().unwrap();
    let cleaned = cleanup.metadata().unwrap();
    crate::place_file::write(
        &state,
        &crate::place_file::Recorded {
            place: crate::Place::new(crate::Root::Runtime, id),
            identity: (held.dev(), held.ino()),
            boot: crate::place_file::BootId::current(),
            runtime_root: None,
            state_root: None,
            cleanup: Some(crate::place_file::Cleanup {
                place: crate::Place::new(crate::Root::Runtime, cleanup_id),
                identity: (cleaned.dev(), cleaned.ino()),
                boot: crate::place_file::BootId::current(),
                runtime_root: None,
            }),
        },
    )
    .unwrap();
    let mut old = Vec::new();
    for folder in [&state, &memory, &cleanup] {
        for name in names_of_the_store_of_before() {
            old.push(folder.join(name));
        }
    }
    // Beside them, the markers of a reset and neighbours that no warning names.
    let left_out = [
        memory.join("telemetry.reset"),
        memory.join("telemetry.reset.new"),
        state.join("telemetry.sqlite.bak"),
        state.join("telemetry.sqlite-other"),
        state.join("telemetry.sqlite.rewrites"),
    ];
    for (n, path) in old.iter().chain(&left_out).enumerate() {
        std::fs::write(path, format!("old bytes {n}")).unwrap();
    }
    std::fs::set_permissions(&old[0], std::fs::Permissions::from_mode(0o000)).unwrap();
    let asked = crate::Asked {
        runtime_root: runtime.clone(),
        ..crate::Asked::disk(&state, crate::Retention::default())
    };
    let (guard, kept) = captured();
    super::warn_of_the_old_store(&asked);
    drop(guard);
    let lines = String::from_utf8(kept.lock().unwrap().clone()).unwrap();
    let warnings: Vec<&str> = lines
        .lines()
        .filter(|line| line.contains("an older build"))
        .collect();
    assert_eq!(warnings.len(), 1, "{lines}");
    // The exact list of the look, and the exact entries of the line, against the names above.
    let mut want = old.clone();
    want.sort();
    let named = hooks::warnings(&state);
    let mut looked = named.last().cloned().unwrap();
    looked.sort();
    assert_eq!(looked, want, "the files of the look");
    let files = warnings[0]
        .split("files=")
        .nth(1)
        .and_then(|rest| rest.split(" these files").next())
        .unwrap();
    let mut entries: Vec<String> = files.split(", ").map(str::to_owned).collect();
    entries.sort();
    let mut expected: Vec<String> = want.iter().map(|path| path.display().to_string()).collect();
    expected.sort();
    assert_eq!(entries, expected, "the entries of the line: {lines}");
    std::fs::set_permissions(&old[0], std::fs::Permissions::from_mode(0o600)).unwrap();
    for (n, path) in old.iter().chain(&left_out).enumerate() {
        assert_eq!(
            std::fs::read(path).unwrap(),
            format!("old bytes {n}").as_bytes()
        );
    }
}

/// A store in memory whose id comes from `telemetry.place` starts: the file names the
/// runtime root with an id, and the directory of that id is the tree. Break: skip the read of
/// the place file, and a store in memory has no id.
#[test]
fn a_store_in_memory_takes_its_id_from_the_place_file() {
    let roots = crate::mount_tests::roots();
    let _tmpfs = crate::mount_tests::tmpfs(&roots.runtime, 4096 * crate::mount_tests::MIB);
    let asked = crate::mount::Asked {
        id: crate::mount::IdFrom::PlaceFile,
        ..crate::mount_tests::memory(&roots, 128, crate::mount_tests::ID)
    };
    let (mut running, _clock, _ticking) = unplaced();
    crate::testing::make_part(&roots.state);
    running.placer.place(
        asked,
        Privacy::STORE_ALL,
        false,
        crate::flow::testing::free(),
    );
    crate::testing::until_ready(&running.store);
    let crate::place_file::PlaceFile::Read(recorded) = crate::place_file::read(&roots.state) else {
        panic!("telemetry.place does not read");
    };
    assert_eq!(recorded.place.root(), crate::Root::Runtime);
    let directory = recorded.place.directory(&roots.state, &roots.runtime);
    assert!(directory.join("log").is_dir(), "{}", directory.display());
    assert!(!roots.state.join("telemetry").exists());
}

/// The wait of the tests for the publish of the intake returns once each row that the intake
/// took is in the snapshot of the flow, on a clock that no ticker steps, so nothing else
/// publishes the rows. Break: return once the intake took them.
#[test]
fn the_wait_for_the_publish_holds_each_row_that_the_intake_took() {
    let root = tempfile::tempdir().unwrap();
    let clock = Manual::at(NOW);
    let running = crate::testing::store_on_disk_at(root.path(), Privacy::STORE_ALL, &clock);
    running.log.record_stamped(row(NOW, 1));
    running.log.record_stamped(row(NOW, 2));
    crate::testing::until_published(&running.store, &clock);
    let flow = running.store.flow().unwrap();
    assert_eq!(flow.published_snapshot().waiting().count(), 2);
}

/// A hold of the intake of the tests keeps each item in the queue, which the count of the queue
/// shows, and its drop lets the intake take them. Break: look at no hold in the intake, and the
/// queue empties while the hold lives.
#[test]
fn a_hold_of_the_intake_keeps_the_items_in_the_queue() {
    let root = tempfile::tempdir().unwrap();
    let clock = Manual::at(NOW);
    let running = crate::testing::store_on_disk_at(root.path(), Privacy::STORE_ALL, &clock);
    let held = crate::testing::hold_intake(&running.store);
    assert!(
        held.until_held(PATIENCE),
        "the intake never reached the hold"
    );
    for n in 0..5 {
        running.log.record_stamped(row(NOW, n));
    }
    assert_eq!(crate::testing::queued(&running.store), Some(5));
    drop(held);
    until("the intake takes the queue", || {
        crate::testing::queued(&running.store) == Some(0)
    });
}

/// Place `asked` with every column stored, and the part of the log made first.
fn place(running: &mut Running, asked: crate::mount::Asked) {
    crate::testing::make_part(&asked.state_root);
    running.placer.place(
        asked,
        Privacy::STORE_ALL,
        false,
        crate::flow::testing::free(),
    );
}

/// The store on the disk of `roots`, whose id and place come from `telemetry.place`.
fn on_the_disk(roots: &crate::mount_tests::Roots) -> crate::mount::Asked {
    crate::mount::Asked {
        storage: crate::Storage::Disk,
        id: crate::mount::IdFrom::PlaceFile,
        ..crate::mount_tests::memory(roots, 128, crate::mount_tests::ID)
    }
}

/// The store in memory of `roots`, whose id and place come from `telemetry.place`.
fn in_memory(roots: &crate::mount_tests::Roots) -> crate::mount::Asked {
    crate::mount::Asked {
        id: crate::mount::IdFrom::PlaceFile,
        ..crate::mount_tests::memory(roots, 128, crate::mount_tests::ID)
    }
}

/// What `telemetry.place` of `roots` records.
fn recorded(roots: &crate::mount_tests::Roots) -> crate::place_file::Recorded {
    match crate::place_file::read(&roots.state) {
        crate::place_file::PlaceFile::Read(recorded) => recorded,
        other => panic!("{other:?}"),
    }
}

/// A run on the disk of `roots` that ends, with a file of the store of before planted in the
/// state root after it: the old copy that a move to memory leaves. Gives the bytes of that file.
fn ran_on_the_disk(roots: &crate::mount_tests::Roots) -> Vec<u8> {
    let (mut running, _clock, _ticking) = unplaced();
    place(&mut running, on_the_disk(roots));
    crate::testing::until_ready(&running.store);
    drop(running);
    assert_eq!(recorded(roots).place.root(), crate::Root::State);
    let bytes = b"rows of the store of before".to_vec();
    std::fs::write(roots.state.join("telemetry.sqlite"), &bytes).unwrap();
    bytes
}

/// A drop of the placer while a send is on its way to the queue, and while the start hangs in
/// the checks of its place: the drop never waits for the send, and returns by its deadline. The
/// two items of the queue count as lost while the send is still held, and its item counts too,
/// once, when it goes on. Break: let the refusal of the queue wait for each send on its way.
#[test]
fn a_stop_does_not_wait_for_a_send_on_its_way() {
    let root = tempfile::tempdir().unwrap();
    let (mut running, _clock, _ticking) = unplaced();
    let shared = Arc::clone(
        running
            .store
            .inner
            .prepared
            .lock()
            .unwrap()
            .as_ref()
            .unwrap()
            .shared(),
    );
    running.log.record_stamped(row(NOW, 1));
    running.log.record_stamped(row(NOW, 2));
    let settle = Arc::new(Gate::default());
    {
        let settle = Arc::clone(&settle);
        hooks::set(Step::Settle, root.path(), move || settle.wait());
    }
    crate::testing::place_on_disk(&mut running.placer, root.path(), Privacy::STORE_ALL);
    until("the start reaches its hook", || settle.reached());
    let send = Arc::new(Gate::default());
    {
        let send = Arc::clone(&send);
        shared.let_in.set(move || send.wait());
    }
    let Running { store, placer, log } = running;
    let sender = std::thread::spawn(move || log.record_stamped(row(NOW, 3)));
    until("the send is on its way", || send.reached());
    // A drop that waits for the send meets it only once this lets it go.
    let opener = {
        let send = Arc::clone(&send);
        std::thread::spawn(move || {
            std::thread::sleep(STOP_WAIT + Duration::from_secs(3));
            send.open();
        })
    };
    let began = Instant::now();
    drop(placer);
    let took = began.elapsed();
    assert!(
        took < STOP_WAIT + Duration::from_secs(1),
        "the stop took {took:?}"
    );
    assert_eq!(shared.dropped.ever(), 2, "the items of the queue");
    send.open();
    opener.join().unwrap();
    sender.join().unwrap();
    until("the item of the send counts", || shared.dropped.ever() == 3);
    settle.open();
    until("the start ends", || {
        store.inner.stage.glimpse() == Lifecycle::Failed
    });
    assert_eq!(shared.dropped.ever(), 3);
}

/// A drop of the placer while the start holds a flow that it has not published, past the
/// deadline of the drop: from the stop, each send counts as lost at once, though the intake of
/// that flow runs, and the drop returns by its deadline. Break: leave the queue open to the sends
/// until the start stops its flow.
#[test]
fn a_stop_closes_the_queue_of_a_flow_that_is_not_published() {
    let root = tempfile::tempdir().unwrap();
    let (mut running, _clock, _ticking) = unplaced();
    let shared = Arc::clone(
        running
            .store
            .inner
            .prepared
            .lock()
            .unwrap()
            .as_ref()
            .unwrap()
            .shared(),
    );
    let gate = Arc::new(Gate::default());
    {
        let gate = Arc::clone(&gate);
        hooks::set(Step::Publish, root.path(), move || gate.wait());
    }
    crate::testing::place_on_disk(&mut running.placer, root.path(), Privacy::STORE_ALL);
    until("the start reaches the publish", || gate.reached());
    let Running { store, placer, log } = running;
    let began = Instant::now();
    let stopping = std::thread::spawn(move || drop(placer));
    until("the stop is asked", || store.inner.stop.asked());
    let before = shared.dropped.ever();
    log.record_stamped(row(NOW, 1));
    assert_eq!(shared.dropped.ever(), before + 1, "a send after the stop");
    assert_eq!(shared.queued.load(Ordering::SeqCst), 0);
    stopping.join().unwrap();
    assert!(
        began.elapsed() < STOP_WAIT + Duration::from_secs(1),
        "the stop took {:?}",
        began.elapsed()
    );
    gate.open();
    until("the start ends", || {
        store.inner.stage.glimpse() == Lifecycle::Failed
    });
    assert!(store.inner.flow.lock().unwrap().is_none());
}

/// A drop of the placer while the thread of the start still runs after the publish: the drop
/// stops the published flow first, by its deadline, and the rows that wait reach the disk, then
/// waits for that thread for what is left of the deadline. Break: wait for the thread of the
/// start before the stop of the flow, and the stop of the flow gets no time.
#[test]
fn a_stop_stops_a_published_flow_before_it_waits_for_the_start() {
    let root = tempfile::tempdir().unwrap();
    let clock = Manual::at(NOW);
    let mut running = LogStore::start_unplaced_on(Arc::clone(&clock));
    let gate = Arc::new(Gate::default());
    {
        let gate = Arc::clone(&gate);
        hooks::set(Step::Watch, root.path(), move || gate.wait());
    }
    crate::testing::place_on_disk(&mut running.placer, root.path(), Privacy::STORE_ALL);
    crate::testing::until_ready(&running.store);
    until("the start reaches its last step", || gate.reached());
    for n in 0..3 {
        running.log.record_stamped(row(NOW, n));
    }
    crate::testing::until_taken(&running.store);
    let telemetry = root.path().join("telemetry");
    assert!(
        names_on_disk(&telemetry).is_empty(),
        "control: no row synced yet"
    );
    let Running { placer, .. } = running;
    let opener = {
        let gate = Arc::clone(&gate);
        std::thread::spawn(move || {
            std::thread::sleep(STOP_WAIT + Duration::from_secs(2));
            gate.open();
        })
    };
    let began = Instant::now();
    drop(placer);
    let took = began.elapsed();
    assert_eq!(names_on_disk(&telemetry).len(), 3, "the rows that waited");
    assert!(
        took < STOP_WAIT + Duration::from_secs(1),
        "the stop took {took:?}"
    );
    opener.join().unwrap();
}

/// A move from the disk to memory: the start records the old place as owed in `telemetry.place`,
/// reports the old copy, and leaves it byte for byte. Once a person deletes it, a look of the
/// last step ends the record, with no restart. Breaks: skip the record of the place; skip the look
/// once a minute.
#[test]
fn a_move_to_memory_records_the_old_copy_and_a_look_ends_it() {
    let roots = crate::mount_tests::roots();
    let _tmpfs = crate::mount_tests::tmpfs(&roots.runtime, 4096 * crate::mount_tests::MIB);
    let bytes = ran_on_the_disk(&roots);
    let (mut running, _clock, _ticking) = unplaced();
    place(&mut running, in_memory(&roots));
    crate::testing::until_ready(&running.store);
    let record = recorded(&roots);
    assert_eq!(record.place.root(), crate::Root::Runtime);
    assert_eq!(
        record.cleanup.map(|cleanup| cleanup.place.root()),
        Some(crate::Root::State)
    );
    assert!(
        matches!(running.store.old_copy(), Some(crate::OldCopy::Left(_))),
        "{:?}",
        running.store.old_copy()
    );
    assert_eq!(
        std::fs::read(roots.state.join("telemetry.sqlite")).unwrap(),
        bytes
    );
    std::fs::remove_file(roots.state.join("telemetry.sqlite")).unwrap();
    std::fs::remove_dir_all(roots.state.join("telemetry")).unwrap();
    assert!(crate::old_copy::look_now::ask_and_wait(
        &roots.state,
        PATIENCE
    ));
    assert_eq!(recorded(&roots).cleanup, None);
    assert_eq!(running.store.old_copy(), None);
}

/// Plant in the folder `tree` of an old copy the names of a test of the walk: a file two folders
/// deep, a link to a folder with a file of its own, a file that goes during the walk, and a chain
/// of 20 folders with a file at its end. Gives the folder that the link names, which the walk
/// never reads.
fn plant_in_old_tree(tree: &std::path::Path) -> tempfile::TempDir {
    std::fs::create_dir_all(tree.join("deep/er")).unwrap();
    let chain = vec!["d"; 20].join("/");
    std::fs::create_dir_all(tree.join(&chain)).unwrap();
    std::fs::write(tree.join(chain).join("bottom"), b"past the depth").unwrap();
    std::fs::write(tree.join("deep/er/file"), vec![7_u8; 9000]).unwrap();
    let elsewhere = tempfile::tempdir().unwrap();
    std::fs::write(elsewhere.path().join("not-of-the-copy"), b"x").unwrap();
    std::os::unix::fs::symlink(elsewhere.path(), tree.join("link")).unwrap();
    std::fs::write(tree.join("going"), b"a file that goes").unwrap();
    crate::old_copy::hook::going(&tree.join("going"));
    elsewhere
}

/// Whether the walk of the tree under `prefix` counts the folder 16 levels below its top as one
/// name with no room, and names nothing in it.
fn stops_at_the_depth(names: &std::collections::BTreeMap<String, bool>, prefix: &str) -> bool {
    let at = format!("{prefix}{}", vec!["d"; 16].join("/"));
    names.get(&at) == Some(&false) && !names.keys().any(|name| name.starts_with(&format!("{at}/")))
}

/// What a report of an old copy names, by name: whether each name has its room.
fn named(left: &crate::Left) -> std::collections::BTreeMap<String, bool> {
    left.files
        .iter()
        .map(|file| (file.name.clone(), file.bytes.is_some()))
        .collect()
}

/// A move from the disk to memory leaves the tree `telemetry/` in the state root: the report
/// names each file of it, the segments of the log and a file two folders deep, with its room; a
/// link counts as one name with no room and is not followed; a name that goes during the walk is
/// passed over; and a folder 16 levels deep counts as one name. Breaks: count only the top names
/// of the tree; follow a link; read a name that goes as a read that fails; walk past the depth.
#[test]
fn a_move_to_memory_names_each_file_of_the_tree_that_stays() {
    let roots = crate::mount_tests::roots();
    let _tmpfs = crate::mount_tests::tmpfs(&roots.runtime, 4096 * crate::mount_tests::MIB);
    ran_on_the_disk(&roots);
    let _elsewhere = plant_in_old_tree(&roots.state.join("telemetry"));
    let (mut running, _clock, _ticking) = unplaced();
    place(&mut running, in_memory(&roots));
    crate::testing::until_ready(&running.store);
    let Some(crate::OldCopy::Left(left)) = running.store.old_copy() else {
        panic!("{:?}", running.store.old_copy());
    };
    let names = named(&left);
    assert_eq!(
        names.get("telemetry/deep/er/file"),
        Some(&true),
        "{names:?}"
    );
    assert_eq!(names.get("telemetry/link"), Some(&false), "{names:?}");
    assert_eq!(names.get("telemetry.sqlite"), Some(&true), "{names:?}");
    assert!(
        names
            .keys()
            .any(|name| name.starts_with("telemetry/log/") && name.ends_with(".seg")),
        "{names:?}"
    );
    assert!(
        !names.keys().any(|name| name.contains("going")),
        "{names:?}"
    );
    assert!(
        !names.keys().any(|name| name.contains("not-of-the-copy")),
        "{names:?}"
    );
    assert!(!roots.state.join("telemetry/going").exists());
    assert!(stops_at_the_depth(&names, "telemetry/"), "{names:?}");
    assert!(left.bytes >= 9000, "{left:?}");
}

/// A move from memory to the disk leaves the tree `telemetry-<id>` in the runtime root: the
/// report names each file of it, as the move the other way does. Breaks: as for the move to
/// memory.
#[test]
fn a_move_to_the_disk_names_each_file_of_the_tree_that_stays() {
    let roots = crate::mount_tests::roots();
    let _tmpfs = crate::mount_tests::tmpfs(&roots.runtime, 4096 * crate::mount_tests::MIB);
    {
        let (mut running, _clock, _ticking) = unplaced();
        place(&mut running, in_memory(&roots));
        crate::testing::until_ready(&running.store);
    }
    let old = roots
        .runtime
        .join(recorded(&roots).place.id().directory_name());
    let _elsewhere = plant_in_old_tree(&old);
    let (mut running, _clock, _ticking) = unplaced();
    place(&mut running, on_the_disk(&roots));
    crate::testing::until_ready(&running.store);
    let Some(crate::OldCopy::Left(left)) = running.store.old_copy() else {
        panic!("{:?}", running.store.old_copy());
    };
    let names = named(&left);
    assert_eq!(names.get("deep/er/file"), Some(&true), "{names:?}");
    assert_eq!(names.get("link"), Some(&false), "{names:?}");
    assert!(
        names
            .keys()
            .any(|name| name.starts_with("log/") && name.ends_with(".seg")),
        "{names:?}"
    );
    assert!(
        !names.keys().any(|name| name.contains("going")),
        "{names:?}"
    );
    assert!(
        !names.keys().any(|name| name.contains("not-of-the-copy")),
        "{names:?}"
    );
    assert!(!old.join("going").exists());
    assert!(stops_at_the_depth(&names, ""), "{names:?}");
}

/// The report of an old tree of 100 files keeps the first 64 names in the order of their bytes,
/// and counts every name and its room. Break: keep every name.
#[test]
fn the_report_of_a_wide_old_tree_keeps_its_first_64_names() {
    let roots = crate::mount_tests::roots();
    let _tmpfs = crate::mount_tests::tmpfs(&roots.runtime, 4096 * crate::mount_tests::MIB);
    ran_on_the_disk(&roots);
    let wide = roots.state.join("telemetry/wide");
    std::fs::create_dir_all(&wide).unwrap();
    for n in 0..100 {
        std::fs::write(wide.join(format!("{n:03}")), vec![1_u8; 4096]).unwrap();
    }
    let (mut running, _clock, _ticking) = unplaced();
    place(&mut running, in_memory(&roots));
    crate::testing::until_ready(&running.store);
    let Some(crate::OldCopy::Left(left)) = running.store.old_copy() else {
        panic!("{:?}", running.store.old_copy());
    };
    assert_eq!(left.files.len(), 64, "{left:?}");
    assert!(left.count > 100, "{left:?}");
    assert!(left.bytes >= 100 * 4096, "{left:?}");
    let names: Vec<&str> = left.files.iter().map(|file| file.name.as_str()).collect();
    let mut sorted = names.clone();
    sorted.sort_unstable();
    assert_eq!(names, sorted);
    assert_eq!(names[0], "telemetry.sqlite", "{names:?}");
}

/// A walk of an old place that passes its bound of names stops there: the copy reads as not read,
/// with its directory and the bound, and the record stays. Break: no bound.
#[test]
fn a_walk_past_its_bound_of_names_keeps_the_record() {
    let roots = crate::mount_tests::roots();
    let _tmpfs = crate::mount_tests::tmpfs(&roots.runtime, 4096 * crate::mount_tests::MIB);
    ran_on_the_disk(&roots);
    crate::old_copy::hook::bound_names(&roots.state, 3);
    let (mut running, _clock, _ticking) = unplaced();
    place(&mut running, in_memory(&roots));
    crate::testing::until_ready(&running.store);
    let Some(crate::OldCopy::Unread {
        directory, problem, ..
    }) = running.store.old_copy()
    else {
        panic!("{:?}", running.store.old_copy());
    };
    assert_eq!(directory.as_deref(), Some(roots.state.as_path()));
    assert!(problem.contains("holds more than 3 names"), "{problem}");
    assert!(recorded(&roots).cleanup.is_some());
}

/// A link that takes the place of a folder between its read and its open counts as one name and
/// is not followed, and a folder on another device counts as one name and is not walked. Breaks:
/// open a folder with the link followed; walk a folder on another device.
#[test]
fn a_link_in_the_place_of_a_folder_and_another_device_are_one_name_each() {
    let roots = crate::mount_tests::roots();
    let _tmpfs = crate::mount_tests::tmpfs(&roots.runtime, 4096 * crate::mount_tests::MIB);
    ran_on_the_disk(&roots);
    let tree = roots.state.join("telemetry");
    let elsewhere = tempfile::tempdir().unwrap();
    std::fs::write(elsewhere.path().join("not-of-the-copy"), b"x").unwrap();
    std::fs::create_dir_all(tree.join("swapped")).unwrap();
    std::fs::write(tree.join("swapped/inside"), b"x").unwrap();
    crate::old_copy::hook::link_before_open(&tree.join("swapped"), elsewhere.path());
    std::fs::create_dir_all(tree.join("mounted")).unwrap();
    std::fs::write(tree.join("mounted/inside"), b"x").unwrap();
    crate::old_copy::hook::other_device_at(&tree.join("mounted"));
    let (mut running, _clock, _ticking) = unplaced();
    place(&mut running, in_memory(&roots));
    crate::testing::until_ready(&running.store);
    let Some(crate::OldCopy::Left(left)) = running.store.old_copy() else {
        panic!("{:?}", running.store.old_copy());
    };
    let names = named(&left);
    assert_eq!(names.get("telemetry/swapped"), Some(&false), "{names:?}");
    assert!(
        !names.keys().any(|name| name.contains("not-of-the-copy")),
        "{names:?}"
    );
    assert_eq!(names.get("telemetry/mounted"), Some(&false), "{names:?}");
    assert!(!names.contains_key("telemetry/mounted/inside"), "{names:?}");
}

/// A folder that another takes the place of while the look reads it, in the state root and in
/// the runtime root: the copy reads as not read, with its directory, and the record stays, so no
/// report pairs the names of one directory with the path of another. Breaks: no second read of a
/// folder after its walk; no second read of the directory in the runtime root after its walk.
#[test]
fn a_folder_swapped_during_the_look_keeps_the_record() {
    let roots = crate::mount_tests::roots();
    let _tmpfs = crate::mount_tests::tmpfs(&roots.runtime, 4096 * crate::mount_tests::MIB);
    ran_on_the_disk(&roots);
    crate::old_copy::hook::swap_after_walk(&roots.state.join("telemetry"));
    let (mut running, _clock, _ticking) = unplaced();
    place(&mut running, in_memory(&roots));
    crate::testing::until_ready(&running.store);
    let Some(crate::OldCopy::Unread {
        directory, problem, ..
    }) = running.store.old_copy()
    else {
        panic!("{:?}", running.store.old_copy());
    };
    assert_eq!(directory.as_deref(), Some(roots.state.as_path()));
    assert!(
        problem.contains("changed while the server read it"),
        "{problem}"
    );
    assert!(recorded(&roots).cleanup.is_some());
    drop(running);

    // The other way: the directory of the store in memory, which the start before left.
    let old = roots
        .runtime
        .join(recorded(&roots).place.id().directory_name());
    let (mut running, _clock, _ticking) = unplaced();
    crate::old_copy::hook::swap_after_walk(&old);
    place(&mut running, on_the_disk(&roots));
    crate::testing::until_ready(&running.store);
    let Some(crate::OldCopy::Unread {
        directory, problem, ..
    }) = running.store.old_copy()
    else {
        panic!("{:?}", running.store.old_copy());
    };
    assert_eq!(directory.as_deref(), Some(old.as_path()));
    assert!(
        problem.contains("changed while the server read it"),
        "{problem}"
    );
    assert!(recorded(&roots).cleanup.is_some());
}

/// The tree of an old copy that sits on its own mount is walked, as what is under its top is
/// compared with the top itself. Two names whose bytes read the same once made text stay two
/// names, each shown with its bytes. A file of another user is named with no room, and adds
/// none. Breaks: compare the top of the tree with the state root; key the names by their text;
/// show a name as lossy text; count the room of a file of another user.
#[test]
fn the_names_of_an_old_tree_keep_their_bytes_their_mount_and_their_user() {
    use std::os::unix::ffi::OsStrExt as _;

    let roots = crate::mount_tests::roots();
    let _tmpfs = crate::mount_tests::tmpfs(&roots.runtime, 4096 * crate::mount_tests::MIB);
    ran_on_the_disk(&roots);
    let tree = roots.state.join("telemetry");
    for raw in [&b"x\xff"[..], &b"x\xfe"[..]] {
        std::fs::write(tree.join(std::ffi::OsStr::from_bytes(raw)), b"x").unwrap();
    }
    std::fs::write(tree.join("theirs"), vec![3_u8; 65_536]).unwrap();
    crate::old_copy::hook::other_user_at(&tree.join("theirs"));
    crate::old_copy::hook::other_device_at(&tree);
    let (mut running, _clock, _ticking) = unplaced();
    place(&mut running, in_memory(&roots));
    crate::testing::until_ready(&running.store);
    let Some(crate::OldCopy::Left(left)) = running.store.old_copy() else {
        panic!("{:?}", running.store.old_copy());
    };
    let names = named(&left);
    assert!(
        names
            .keys()
            .any(|name| name.starts_with("telemetry/log/") && name.ends_with(".seg")),
        "{names:?}"
    );
    assert_eq!(names.get("telemetry/x\\xff"), Some(&true), "{names:?}");
    assert_eq!(names.get("telemetry/x\\xfe"), Some(&true), "{names:?}");
    assert_eq!(names.get("telemetry/theirs"), Some(&false), "{names:?}");
    // Every name is in the report, so its room is the room of the names that have one.
    assert_eq!(
        u64::try_from(left.files.len()).unwrap(),
        left.count,
        "{left:?}"
    );
    let room: u64 = left.files.iter().filter_map(|file| file.bytes).sum();
    assert_eq!(left.bytes, room, "{left:?}");
}

/// Each entry of the state root counts against the bound of the walk, also one that is no name
/// of the store: a state root of many other names stops the look, and the record stays. Break:
/// count only the names of the store.
#[test]
fn the_other_names_of_the_state_root_count_against_the_bound() {
    let roots = crate::mount_tests::roots();
    let _tmpfs = crate::mount_tests::tmpfs(&roots.runtime, 4096 * crate::mount_tests::MIB);
    ran_on_the_disk(&roots);
    for n in 0..100 {
        std::fs::write(roots.state.join(format!("other-{n:03}")), b"x").unwrap();
    }
    crate::old_copy::hook::bound_names(&roots.state, 40);
    let (mut running, _clock, _ticking) = unplaced();
    place(&mut running, in_memory(&roots));
    crate::testing::until_ready(&running.store);
    let Some(crate::OldCopy::Unread { problem, .. }) = running.store.old_copy() else {
        panic!("{:?}", running.store.old_copy());
    };
    assert!(problem.contains("holds more than 40 names"), "{problem}");
    assert!(recorded(&roots).cleanup.is_some());
}

/// A state root that another directory takes the place of while the look reads it: the copy
/// reads as not read, and the record stays. Break: no second read of the state root at its path.
#[test]
fn a_state_root_swapped_during_the_look_keeps_the_record() {
    let roots = crate::mount_tests::roots();
    let _tmpfs = crate::mount_tests::tmpfs(&roots.runtime, 4096 * crate::mount_tests::MIB);
    ran_on_the_disk(&roots);
    crate::old_copy::hook::swap_after_walk(&roots.state);
    let (mut running, _clock, _ticking) = unplaced();
    place(&mut running, in_memory(&roots));
    // The start can fail once its state root went: the look before it says what it read.
    let deadline = Instant::now() + Duration::from_secs(30);
    while running.store.lifecycle() == Lifecycle::Opening {
        assert!(Instant::now() < deadline, "{:?}", running.store.reports().0);
        std::thread::sleep(Duration::from_millis(10));
    }
    let read = running.store.old_copy();
    drop(running);
    // The state root of the test goes back to its place before the record is read.
    let mut moved = roots.state.as_os_str().to_owned();
    moved.push(".moved");
    std::fs::remove_dir_all(&roots.state).unwrap();
    std::fs::rename(&moved, &roots.state).unwrap();
    let Some(crate::OldCopy::Unread {
        directory, problem, ..
    }) = read
    else {
        panic!("{read:?}");
    };
    assert_eq!(directory.as_deref(), Some(roots.state.as_path()));
    assert!(
        problem.contains("changed while the server read it"),
        "{problem}"
    );
    assert!(recorded(&roots).cleanup.is_some());
}

/// A runtime root that another directory takes the place of while the look reads the old copy in
/// it: the copy reads as not read, with no directory, as the path now names another, and the
/// record stays. Break: no read of the runtime root at its path after the walk.
#[test]
fn a_runtime_root_swapped_during_the_look_keeps_the_record() {
    let roots = crate::mount_tests::roots();
    let _tmpfs = crate::mount_tests::tmpfs(&roots.runtime, 4096 * crate::mount_tests::MIB);
    {
        let (mut running, _clock, _ticking) = unplaced();
        place(&mut running, in_memory(&roots));
        crate::testing::until_ready(&running.store);
    }
    crate::old_copy::hook::swap_after_walk(&roots.runtime);
    let (mut running, _clock, _ticking) = unplaced();
    place(&mut running, on_the_disk(&roots));
    crate::testing::until_ready(&running.store);
    let Some(crate::OldCopy::Unread {
        directory, problem, ..
    }) = running.store.old_copy()
    else {
        panic!("{:?}", running.store.old_copy());
    };
    assert_eq!(directory, None);
    assert!(
        problem.contains("changed while the server read it"),
        "{problem}"
    );
    assert!(recorded(&roots).cleanup.is_some());
}

/// The warning of an old copy with 70 names, of which the report keeps the first 64, names those
/// 64, each with its room, and counts the 6 that it leaves out. Break: count the rest from the
/// names that the report keeps.
#[test]
fn the_warning_of_an_old_copy_names_its_first_64_names_and_counts_the_rest() {
    let left = crate::Left {
        place: crate::Place::new(crate::Root::State, crate::StoreId::from_bytes([5; 16])),
        directory: std::path::PathBuf::from("/var/lib/tadoru"),
        files: (0..64)
            .map(|n| crate::LeftFile {
                name: format!("telemetry/log/{n:03}.seg"),
                bytes: Some(4096),
            })
            .collect(),
        count: 70,
        bytes: 70 * 4096,
        boot_unknown: false,
    };
    let (guard, kept) = captured();
    crate::old_copy::tell(None, &crate::old_copy::Looked::Left(left));
    drop(guard);
    let text = String::from_utf8(kept.lock().unwrap().clone()).unwrap();
    assert!(
        text.contains("telemetry/log/000.seg (4096 octets)"),
        "{text}"
    );
    assert!(
        text.contains("telemetry/log/063.seg (4096 octets)"),
        "{text}"
    );
    assert!(!text.contains("telemetry/log/064.seg"), "{text}");
    assert!(
        text.contains("telemetry/log/063.seg (4096 octets), and 6 more"),
        "{text}"
    );
}

/// A start whose writes stop after the publish of its flow and before its ids, as a hold of the
/// backups that fails: the reads and the health both say that the log is off, with the same
/// reason. Break: let the health say `opening` for a flow with no ids.
#[test]
fn a_start_that_stops_before_its_ids_is_off_in_the_reads_and_the_health() {
    let roots = crate::mount_tests::roots();
    let (mut running, _clock, _ticking) = unplaced();
    let asked = on_the_disk(&roots);
    crate::testing::make_part(&asked.state_root);
    let keep_out: Arc<dyn crate::KeepBackupsOut> = Arc::new(|| {
        Err(crate::StoreError::Unopenable {
            path: std::path::PathBuf::from("prune.lock"),
            problem: String::from("the hold of the test fails"),
        })
    });
    running
        .placer
        .place(asked, Privacy::STORE_ALL, false, keep_out);
    until("the publish of a flow whose writes stopped", || {
        let (reports, health) = running.store.reports();
        reports.effective.is_some() && health.is_some_and(|health| health.writes_stopped.is_some())
    });
    let (reports, _) = running.store.reports();
    assert_eq!(reports.lifecycle, Lifecycle::Failed, "{reports:?}");
    let Some(Off::Unopenable { problem }) = &reports.off else {
        panic!("{reports:?}");
    };
    assert!(problem.contains("the hold of the backups"), "{problem}");
    assert_eq!(
        running.store.flow().err(),
        Some(Unready::Off(reports.off.clone()))
    );
}

/// A stop that comes right before the record of a move to memory records nothing: the place
/// file still names the disk, with no owed cleanup, and the store is off. Break: record the place
/// with no look at the stop before it.
#[test]
fn a_stop_before_the_record_records_no_place() {
    let roots = crate::mount_tests::roots();
    let _tmpfs = crate::mount_tests::tmpfs(&roots.runtime, 4096 * crate::mount_tests::MIB);
    ran_on_the_disk(&roots);
    let before = std::fs::read(roots.state.join("telemetry.place")).unwrap();
    let (mut running, _clock, _ticking) = unplaced();
    {
        let store = running.store.clone();
        hooks::set(Step::Record, &roots.state, move || {
            store.inner.stop.asked.store(true, Ordering::SeqCst);
        });
    }
    place(&mut running, in_memory(&roots));
    until("the start ends", || {
        running.store.inner.stage.glimpse() == Lifecycle::Failed
    });
    assert_eq!(
        std::fs::read(roots.state.join("telemetry.place")).unwrap(),
        before
    );
    assert!(running.store.inner.flow.lock().unwrap().is_none());
}

/// The look at the store of before runs on the thread of a real start, before the checks of the
/// place, also where they refuse: a store in memory on a runtime root that is no tmpfs. It names
/// each old file once, and leaves each byte. Break: look after the checks of the place.
#[test]
fn a_start_that_refuses_still_names_the_files_of_the_store_of_before() {
    const EXT4: u64 = 0xef53;
    let roots = crate::mount_tests::roots();
    let _ext4 = crate::mount::fake::give(
        &roots.runtime,
        Some(EXT4),
        None,
        crate::mount::AfterMake::Nothing,
    );
    let old = [
        roots.state.join("telemetry.sqlite"),
        roots.state.join("telemetry.sqlite-wal"),
        roots.state.join("telemetry.sqlite.damaged-x"),
    ];
    for path in &old {
        std::fs::write(path, b"old bytes").unwrap();
    }
    let (mut running, _clock, _ticking) = unplaced();
    place(
        &mut running,
        crate::mount_tests::memory(&roots, 128, crate::mount_tests::ID),
    );
    until("the start refuses", || {
        running.store.lifecycle() == Lifecycle::Failed
    });
    assert!(
        matches!(
            running.store.flow(),
            Err(Unready::Off(Some(Off::NotMemory { .. })))
        ),
        "{:?}",
        running.store.flow()
    );
    assert_eq!(hooks::warnings(&roots.state), [old.to_vec()]);
    for path in &old {
        assert_eq!(std::fs::read(path).unwrap(), b"old bytes");
    }
}

/// A real start in memory, beside a file of the store of before in the directory of the store:
/// the tree settles there, turns ready, and the warning names that file, which keeps each byte.
/// Break: refuse the name of the store of before at the top of the tree.
#[test]
fn a_start_in_memory_beside_a_file_of_the_store_of_before_runs() {
    use std::os::unix::fs::PermissionsExt as _;
    let roots = crate::mount_tests::roots();
    let _tmpfs = crate::mount_tests::tmpfs(&roots.runtime, 4096 * crate::mount_tests::MIB);
    let directory = crate::mount_tests::directory(&roots, crate::mount_tests::ID);
    std::fs::create_dir(&directory).unwrap();
    std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();
    let old = directory.join("telemetry.sqlite");
    std::fs::write(&old, b"old rows").unwrap();
    crate::place_file::write(
        &roots.state,
        &crate::place_file::Recorded {
            place: crate::Place::new(crate::Root::Runtime, crate::mount_tests::ID),
            identity: {
                use std::os::unix::fs::MetadataExt as _;
                let held = directory.metadata().unwrap();
                (held.dev(), held.ino())
            },
            boot: crate::place_file::BootId::current(),
            runtime_root: None,
            state_root: None,
            cleanup: None,
        },
    )
    .unwrap();
    let (mut running, _clock, _ticking) = unplaced();
    place(&mut running, in_memory(&roots));
    crate::testing::until_ready(&running.store);
    assert_eq!(hooks::warnings(&roots.state), [vec![old.clone()]]);
    assert_eq!(std::fs::read(&old).unwrap(), b"old rows");
}

/// A start in memory at 128 MiB with 3,650 days of counts runs: the counts rule of the store of
/// before does not bind the tree. Break: keep the counts rule for the tree.
#[test]
fn a_start_in_memory_with_ten_years_of_counts_runs() {
    let roots = crate::mount_tests::roots();
    let _tmpfs = crate::mount_tests::tmpfs(&roots.runtime, 4096 * crate::mount_tests::MIB);
    let mut asked = crate::mount_tests::memory(&roots, 128, crate::mount_tests::ID);
    asked.retention.stats_max_age = Duration::from_secs(3_650 * 86_400);
    let (mut running, _clock, _ticking) = unplaced();
    place(&mut running, asked);
    crate::testing::until_ready(&running.store);
    assert_eq!(running.store.lifecycle(), Lifecycle::Ready);
}
