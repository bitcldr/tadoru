//! The file sink over a directory of the test. Each wait has a bound, and each change of the day
//! sits between two barriers, so the worker took every line of the day before (task 9).

use std::collections::VecDeque;
use std::num::NonZeroU32;
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicI64};
use std::sync::{Mutex, Weak, mpsc};
use std::time::{Duration, Instant};

use super::*;

mod cap;
mod claims;

/// The longest that a test waits on the worker.
const BOUND: Duration = Duration::from_secs(10);

/// One step of the script of the writes of a test.
pub(super) enum Step {
    /// Write this many octets at most, for real.
    Short(usize),
    /// Fail with no octet written.
    Fail,
    /// Write no octet, and say so.
    Zero,
    /// Fail with `Interrupted`.
    Interrupted,
    /// Say that the write is entered, wait until the test lets it go, then write for real.
    Stall {
        entered: mpsc::Sender<()>,
        release: mpsc::Receiver<()>,
    },
    /// Say that the write is entered, wait until the test lets it go, then panic.
    Panic {
        entered: mpsc::Sender<()>,
        release: mpsc::Receiver<()>,
    },
}

/// What a test makes the worker meet.
#[derive(Default)]
pub(super) struct Hooks {
    steps: Mutex<VecDeque<Step>>,
    preads: Mutex<VecDeque<rustix::io::Result<usize>>>,
    #[allow(clippy::type_complexity)]
    swap: Mutex<Option<Box<dyn FnOnce(&str) + Send>>>,
    spawn_fails: AtomicBool,
    fchmod_fails: AtomicBool,
    /// The uid that the checks of the directory and of a file take for the server's.
    owners: Mutex<(Option<u32>, Option<u32>)>,
    /// Each refusal, in order.
    refusals: Mutex<Vec<Refused>>,
    /// Sent when the worker ends, also in a panic.
    ended: Mutex<Option<mpsc::Sender<()>>>,
    /// The free room that each query reads, plenty where none is set (task 10).
    space: Mutex<Option<rustix::io::Result<room::Space>>>,
    space_queries: AtomicU64,
    unlink_fails: Mutex<Option<Errno>>,
    unlink_tries: AtomicU64,
    #[allow(clippy::type_complexity)]
    before_delete: Mutex<Option<Box<dyn FnOnce(&str) + Send>>>,
    /// For each scan of the directory in turn: fail after this many entries, or read it all.
    scans: Mutex<VecDeque<Option<usize>>>,
    /// The total of the sizes at each barrier, `None` where it is not known.
    totals: Mutex<Vec<Option<u64>>>,
    fstat_fails: AtomicBool,
    /// Each warning of the room, in order.
    noticed: Mutex<Vec<room::Notice>>,
    /// Each entry that an inventory left out, in order.
    excluded: Mutex<Vec<String>>,
    /// The events of the log that the worker wrote, as text.
    trace: Arc<Mutex<Vec<u8>>>,
    /// The items that the worker took and finished, with the flush after each.
    took: AtomicU64,
    /// For each close, whether it let go of a descriptor.
    closes: Mutex<Vec<bool>>,
    /// Told the count of `took` each time the worker is about to wait for an item.
    idle: Mutex<Option<mpsc::Sender<u64>>>,
}

/// Free room of a file system with octets as its blocks: 1 TiB, and as free.
const PLENTY: room::Space = room::Space {
    avail: 1 << 40,
    frsize: 1,
    blocks: 1 << 40,
};

/// A writer of the events of a test.
struct Trace(Arc<Mutex<Vec<u8>>>);

impl io::Write for Trace {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Sends its signal when it drops, at the end of the worker.
pub(super) struct Ended(Option<mpsc::Sender<()>>);

impl Drop for Ended {
    fn drop(&mut self) {
        if let Some(ended) = self.0.take() {
            let _ = ended.send(());
        }
    }
}

impl Hooks {
    /// The answer of the next step of the script to a write of `bytes`, or `None` for a real write.
    pub(super) fn write(&self, fd: &OwnedFd, bytes: &[u8]) -> Option<io::Result<usize>> {
        let step = self.steps.lock().unwrap().pop_front()?;
        match step {
            Step::Short(most) => {
                let part = bytes.get(..most.min(bytes.len())).unwrap_or_default();
                Some(rustix::io::write(fd, part).map_err(io::Error::from))
            }
            Step::Fail => Some(Err(io::Error::other("a write of a test that fails"))),
            Step::Zero => Some(Ok(0)),
            Step::Interrupted => Some(Err(io::ErrorKind::Interrupted.into())),
            Step::Stall { entered, release } => {
                let _ = entered.send(());
                let _ = release.recv_timeout(BOUND);
                None
            }
            Step::Panic { entered, release } => {
                let _ = entered.send(());
                let _ = release.recv_timeout(BOUND);
                #[allow(clippy::panic)]
                {
                    panic!("a write of a test that panics");
                }
            }
        }
    }

    pub(super) fn pread(&self) -> Option<rustix::io::Result<usize>> {
        self.preads.lock().unwrap().pop_front()
    }

    pub(super) fn between_opens(&self, _dir: &LogDir, name: &str) {
        let swap = self.swap.lock().unwrap().take();
        if let Some(swap) = swap {
            swap(name);
        }
    }

    pub(super) fn spawn_fails(&self) -> bool {
        self.spawn_fails.load(Ordering::SeqCst)
    }

    pub(super) fn fchmod_fails(&self) -> bool {
        self.fchmod_fails.load(Ordering::SeqCst)
    }

    pub(super) fn directory_owner(&self) -> Option<u32> {
        self.owners.lock().unwrap().0
    }

    pub(super) fn file_owner(&self) -> Option<u32> {
        self.owners.lock().unwrap().1
    }

    pub(super) fn refused(&self, refused: Refused) {
        self.refusals.lock().unwrap().push(refused);
    }

    /// Write the events of the worker's thread to `trace`, while the guard lives.
    pub(super) fn capture(&self) -> tracing::subscriber::DefaultGuard {
        crate::logging::registered_beside();
        let trace = Arc::clone(&self.trace);
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_max_level(tracing::Level::WARN)
            .with_writer(move || Trace(Arc::clone(&trace)))
            .finish();
        tracing::subscriber::set_default(subscriber)
    }

    pub(super) fn closed(&self, held: bool) {
        self.closes.lock().unwrap().push(held);
    }

    pub(super) fn took(&self) {
        self.took.fetch_add(1, Ordering::SeqCst);
    }

    pub(super) fn idle(&self) {
        if let Some(idle) = self.idle.lock().unwrap().as_ref() {
            let _ = idle.send(self.took.load(Ordering::SeqCst));
        }
    }

    pub(super) fn ended(&self) -> Ended {
        Ended(self.ended.lock().unwrap().take())
    }

    pub(super) fn space(&self) -> Option<rustix::io::Result<room::Space>> {
        self.space_queries.fetch_add(1, Ordering::SeqCst);
        Some(self.space.lock().unwrap().unwrap_or(Ok(PLENTY)))
    }

    pub(super) fn unlink_fails(&self) -> Option<Errno> {
        self.unlink_tries.fetch_add(1, Ordering::SeqCst);
        *self.unlink_fails.lock().unwrap()
    }

    pub(super) fn before_delete(&self, name: &str) {
        let before = self.before_delete.lock().unwrap().take();
        if let Some(before) = before {
            before(name);
        }
    }

    pub(super) fn scan_fails_after(&self) -> Option<usize> {
        self.scans.lock().unwrap().pop_front().flatten()
    }

    pub(super) fn total(&self, total: Option<u64>) {
        self.totals.lock().unwrap().push(total);
    }

    pub(super) fn fstat_fails(&self) -> bool {
        self.fstat_fails.load(Ordering::SeqCst)
    }

    pub(super) fn noticed(&self, notice: room::Notice) {
        self.noticed.lock().unwrap().push(notice);
    }

    pub(super) fn excluded(&self, name: &str) {
        self.excluded.lock().unwrap().push(name.to_owned());
    }

    fn set_space(&self, space: rustix::io::Result<room::Space>) {
        *self.space.lock().unwrap() = Some(space);
    }

    fn script(&self, steps: impl IntoIterator<Item = Step>) {
        self.steps.lock().unwrap().extend(steps);
    }
}

/// A worker over a state root of the test, the sender of its queue, and its clock.
struct Sink {
    root: tempfile::TempDir,
    sender: Sender<FileItem>,
    worker: FileWorker,
    clock: Arc<TestClock>,
    hooks: Arc<Hooks>,
    /// The cell of the commands, and the revision of the last one.
    commands: Arc<Commands>,
    revision: AtomicU64,
}

/// Limits that no test of task 9 meets.
const WIDE: Limits = Limits {
    bytes: 1 << 40,
    days: NonZeroU32::MAX,
};

/// A state root of the test, prepared by `prepare` before the worker starts.
fn sink_with(prepare: impl FnOnce(&Path), hooks: Hooks) -> Sink {
    sink_at(prepare, hooks, 19_000, WIDE)
}

/// A worker whose clock starts at `days`, with `limits`.
fn sink_at(prepare: impl FnOnce(&Path), hooks: Hooks, days: i64, limits: Limits) -> Sink {
    let root = tempfile::tempdir().unwrap();
    prepare(root.path());
    let clock = Arc::new(TestClock {
        days: AtomicI64::new(days),
        utc: AtomicI64::new(i64::MIN),
        ms: AtomicU64::new(0),
    });
    let hooks = Arc::new(hooks);
    let (sender, receiver) = mpsc::channel();
    let worker = spawn(
        root.path().to_path_buf(),
        receiver,
        Today::Test(Arc::clone(&clock)),
        limits,
        Arc::clone(&hooks),
    )
    .unwrap();
    Sink {
        root,
        sender,
        worker,
        clock,
        hooks,
        commands: Arc::default(),
        revision: AtomicU64::new(0),
    }
}

fn sink() -> Sink {
    sink_with(|_| {}, Hooks::default())
}

/// The name of the file of the day `days`.
fn named(days: i64) -> String {
    Day(days).name().unwrap()
}

impl Sink {
    fn logs(&self) -> PathBuf {
        self.root.path().join("logs")
    }

    fn line(&self, text: &str) {
        self.sender
            .send(FileItem::Line(Lined::Bare(Arc::new(
                format!("{text}\n").into_bytes(),
            ))))
            .unwrap();
    }

    /// Whether every line since the last barrier was written, once the worker took them all.
    fn barrier(&self) -> bool {
        let (answer, answered) = mpsc::channel();
        self.sender
            .send(FileItem::Barrier(Answer::Bare(answer)))
            .unwrap();
        answered.recv_timeout(BOUND).expect("the worker answers")
    }

    /// New limits, as a command of a newer revision, through the cell of the commands.
    fn limits(&self, limits: Limits) {
        self.command(Wish::Open(limits));
    }

    fn command(&self, wish: Wish) {
        let revision = self.revision.fetch_add(1, Ordering::SeqCst) + 1;
        if self.commands.want(Command { revision, wish }) {
            self.sender
                .send(FileItem::Command(Arc::clone(&self.commands)))
                .unwrap();
        }
    }

    fn day(&self, days: i64) {
        self.clock.days.store(days, Ordering::SeqCst);
    }

    /// The day in UTC, apart from the day of the files, as `log_local_time` makes it.
    fn utc_day(&self, days: i64) {
        self.clock.utc.store(days, Ordering::SeqCst);
    }

    fn read(&self, days: i64) -> String {
        std::fs::read_to_string(self.logs().join(named(days))).unwrap_or_default()
    }

    fn count(&self, of: impl Fn(&Counts) -> &AtomicU64) -> u64 {
        of(&self.worker.counts).load(Ordering::SeqCst)
    }
}

fn mode_of(path: &Path) -> u32 {
    std::fs::symlink_metadata(path)
        .unwrap()
        .permissions()
        .mode()
        & 0o7777
}

/// A file of `text` with `mode` at `path`.
fn file_at(path: &Path, text: &str, mode: u32) {
    std::fs::write(path, text).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

/// The directory is made 0700, a directory open to others is narrowed to 0700 through the held
/// descriptor, and each file is opened in the held directory, also after `logs` is renamed away.
/// Break: the directory opened by its path at each file.
#[test]
fn the_directory_is_made_owner_only_and_held() {
    let made = sink();
    made.line("first");
    assert!(made.barrier());
    assert_eq!(mode_of(&made.logs()), 0o700);

    let open = sink_with(
        |root| {
            std::fs::create_dir(root.join("logs")).unwrap();
            std::fs::set_permissions(root.join("logs"), std::fs::Permissions::from_mode(0o755))
                .unwrap();
        },
        Hooks::default(),
    );
    open.line("first");
    assert!(open.barrier());
    assert_eq!(
        mode_of(&open.logs()),
        0o700,
        "narrowed through the descriptor"
    );

    let moved = made.root.path().join("logs-moved");
    std::fs::rename(made.logs(), &moved).unwrap();
    made.day(19_001);
    made.line("second");
    assert!(made.barrier());
    assert_eq!(
        std::fs::read_to_string(moved.join(named(19_001))).unwrap(),
        "second\n"
    );
    assert!(!made.logs().exists(), "no new directory at the old path");
}

/// A link at `logs` is refused, with `ELOOP` or `ENOTDIR`, and nothing is made where it points.
/// Break: no `O_NOFOLLOW` on the directory.
#[test]
fn a_link_at_the_directory_is_refused() {
    let elsewhere = tempfile::tempdir().unwrap();
    let target = elsewhere.path().to_path_buf();
    let linked = sink_with(
        move |root| std::os::unix::fs::symlink(&target, root.join("logs")).unwrap(),
        Hooks::default(),
    );
    linked.line("refused");
    assert!(!linked.barrier());
    assert_eq!(linked.count(|counts| &counts.refused), 1);
    assert_eq!(std::fs::read_dir(elsewhere.path()).unwrap().count(), 0);
}

fn facts(kind: FileType, owner: u32, links: u64, mode: u32) -> Facts {
    Facts {
        kind,
        owner,
        links,
        mode,
    }
}

/// The rules of the directory and of a file, over the facts of a `stat`, with the owner rules that
/// a disk test cannot reach without root. Break: a rule that does not refuse.
#[test]
fn the_checks_of_a_directory_and_a_file() {
    let me = 1000;
    assert_eq!(
        Checked::directory(facts(FileType::Directory, me, 2, 0o700), me),
        Ok(false)
    );
    assert_eq!(
        Checked::directory(facts(FileType::Directory, me, 2, 0o755), me),
        Ok(true)
    );
    assert_eq!(
        Checked::directory(facts(FileType::Directory, 0, 2, 0o700), me),
        Err(Refused::Owner)
    );
    assert_eq!(
        Checked::directory(facts(FileType::RegularFile, me, 1, 0o700), me),
        Err(Refused::NotDirectory)
    );
    assert_eq!(
        Checked::file(facts(FileType::RegularFile, me, 1, 0o600), me),
        Ok(false)
    );
    assert_eq!(
        Checked::file(facts(FileType::RegularFile, me, 1, 0o640), me),
        Ok(true)
    );
    assert_eq!(
        Checked::file(facts(FileType::RegularFile, 0, 1, 0o600), me),
        Err(Refused::Owner)
    );
    assert_eq!(
        Checked::file(facts(FileType::RegularFile, me, 2, 0o600), me),
        Err(Refused::Links(2))
    );
    for kind in [FileType::Directory, FileType::Fifo, FileType::Symlink] {
        assert_eq!(
            Checked::file(facts(kind, me, 1, 0o600), me),
            Err(Refused::NotRegular),
            "{kind:?}"
        );
    }
}

/// A link at the name of the day is refused, its target stays as it is, and the next day opens.
/// An empty target too, which has no tail to read, so the open alone refuses it. Break: no
/// `O_NOFOLLOW` on the file.
#[test]
fn a_link_at_the_name_of_a_file_is_refused() {
    for kept in ["kept\n", ""] {
        let linked = sink_with(
            move |root| {
                std::fs::create_dir(root.join("logs")).unwrap();
                std::fs::set_permissions(root.join("logs"), std::fs::Permissions::from_mode(0o700))
                    .unwrap();
                file_at(&root.join("target"), kept, 0o600);
                std::os::unix::fs::symlink(
                    root.join("target"),
                    root.join("logs").join(named(19_000)),
                )
                .unwrap();
            },
            Hooks::default(),
        );
        linked.line("refused");
        assert!(!linked.barrier(), "{kept:?}");
        assert_eq!(
            std::fs::read_to_string(linked.root.path().join("target")).unwrap(),
            kept
        );
        linked.day(19_001);
        linked.line("written");
        assert!(linked.barrier());
        assert_eq!(linked.read(19_001), "written\n");
    }
}

/// A FIFO at the name, with no reader and with a reader that the test holds, is refused at once.
/// The barrier has its bound, and where it would pass, the test opens the FIFO both ways to free a
/// worker that waits, and fails. Break: no `O_NONBLOCK` on the file.
#[test]
fn a_fifo_at_the_name_is_refused_without_a_wait() {
    for held in [false, true] {
        let fifo = sink_with(
            |root| {
                std::fs::create_dir(root.join("logs")).unwrap();
                std::fs::set_permissions(root.join("logs"), std::fs::Permissions::from_mode(0o700))
                    .unwrap();
                let made = std::process::Command::new("mkfifo")
                    .arg(root.join("logs").join(named(19_000)))
                    .status()
                    .unwrap();
                assert!(made.success());
            },
            Hooks::default(),
        );
        let path = fifo.logs().join(named(19_000));
        let _reader = held.then(|| {
            rustix::fs::open(&path, OFlags::RDONLY | OFlags::NONBLOCK, Mode::empty()).unwrap()
        });
        fifo.line("refused");
        let (answer, answered) = mpsc::channel();
        fifo.sender
            .send(FileItem::Barrier(Answer::Bare(answer)))
            .unwrap();
        match answered.recv_timeout(Duration::from_secs(5)) {
            Ok(written) => assert!(!written, "{held}"),
            Err(_) => {
                let _free = rustix::fs::open(&path, OFlags::RDWR | OFlags::NONBLOCK, Mode::empty());
                panic!("the open of a FIFO waited ({held})");
            }
        }
        assert_eq!(fifo.count(|counts| &counts.refused), 1);
    }
}

/// A file of two links is refused, and both names keep their bytes. Break: no check of the links.
#[test]
fn a_file_of_two_links_is_refused() {
    let linked = sink_with(
        |root| {
            std::fs::create_dir(root.join("logs")).unwrap();
            std::fs::set_permissions(root.join("logs"), std::fs::Permissions::from_mode(0o700))
                .unwrap();
            file_at(&root.join("elsewhere"), "kept\n", 0o600);
            std::fs::hard_link(
                root.join("elsewhere"),
                root.join("logs").join(named(19_000)),
            )
            .unwrap();
        },
        Hooks::default(),
    );
    linked.line("refused");
    assert!(!linked.barrier());
    assert_eq!(
        std::fs::read_to_string(linked.root.path().join("elsewhere")).unwrap(),
        "kept\n"
    );
}

/// A day file of 0644 is narrowed to 0600, and the lines go on after its content. Break: the mode
/// left as it is.
#[test]
fn a_file_of_mode_0644_is_set_owner_only() {
    let open = sink_with(
        |root| {
            std::fs::create_dir(root.join("logs")).unwrap();
            std::fs::set_permissions(root.join("logs"), std::fs::Permissions::from_mode(0o700))
                .unwrap();
            file_at(&root.join("logs").join(named(19_000)), "before\n", 0o644);
        },
        Hooks::default(),
    );
    open.line("after");
    assert!(open.barrier());
    assert_eq!(mode_of(&open.logs().join(named(19_000))), 0o600);
    assert_eq!(open.read(19_000), "before\nafter\n");
}

/// A short write and an interrupted one are written on until the line is whole. Break: a single
/// call of `write`.
#[test]
fn a_short_write_and_an_interrupt_are_finished() {
    let hooks = Hooks::default();
    hooks.script([Step::Short(3), Step::Short(3), Step::Interrupted]);
    let short = sink_with(|_| {}, hooks);
    short.line("a whole line");
    assert!(short.barrier());
    assert_eq!(short.read(19_000), "a whole line\n");
    assert_eq!(short.count(|counts| &counts.written), 1);
}

/// A write that fails after a part, and one that writes no octet after a part, each leave one broken
/// line, and the next line is whole after a line end. Each failed line counts once. Break: no line
/// end after a cut.
#[test]
fn a_cut_write_leaves_one_broken_line() {
    let cut = sink();
    cut.line("warm");
    assert!(cut.barrier());
    cut.hooks.script([Step::Short(5), Step::Fail]);
    cut.line("the first cut line");
    cut.line("the next line");
    assert!(!cut.barrier());
    cut.hooks.script([Step::Short(4), Step::Zero]);
    cut.line("the second cut line");
    cut.line("the last line");
    assert!(!cut.barrier());
    assert_eq!(
        cut.read(19_000),
        "warm\nthe f\nthe next line\nthe \nthe last line\n"
    );
    assert_eq!(cut.count(|counts| &counts.failed), 2);
    assert_eq!(cut.count(|counts| &counts.written), 3);
    assert!(cut.barrier(), "a clean barrier after");
}

/// A day file whose last octet is no line end gets one before its first line, read through a
/// second descriptor. A file that ends with a line end gets none. Break: no repair of the tail.
#[test]
fn a_tail_with_no_line_end_gets_one_at_the_open() {
    for (before, after) in [("abc", "abc\nline\n"), ("abc\n", "abc\nline\n")] {
        let tail = sink_with(
            |root| {
                std::fs::create_dir(root.join("logs")).unwrap();
                std::fs::set_permissions(root.join("logs"), std::fs::Permissions::from_mode(0o700))
                    .unwrap();
                file_at(&root.join("logs").join(named(19_000)), before, 0o600);
            },
            Hooks::default(),
        );
        tail.line("line");
        assert!(tail.barrier());
        assert_eq!(tail.read(19_000), after, "{before:?}");
    }
}

/// A repair of the tail whose write fails is the line end that the next line writes, so it is
/// written once. The line that met the failure counts once as failed. Break: the repair dropped
/// after a failure, or written twice.
#[test]
fn a_repair_that_fails_is_written_once() {
    let hooks = Hooks::default();
    hooks.script([Step::Fail]);
    let repair = sink_with(
        |root| {
            std::fs::create_dir(root.join("logs")).unwrap();
            std::fs::set_permissions(root.join("logs"), std::fs::Permissions::from_mode(0o700))
                .unwrap();
            file_at(&root.join("logs").join(named(19_000)), "abc", 0o600);
        },
        hooks,
    );
    repair.line("line 1");
    repair.line("line 2");
    assert!(!repair.barrier());
    assert_eq!(repair.read(19_000), "abc\nline 2\n");
    assert_eq!(repair.count(|counts| &counts.failed), 1);
    assert_eq!(repair.count(|counts| &counts.written), 1);
}

/// An interrupted read of the tail is read again, and the real read then repairs the tail (reviews
/// LF9-003 and LF9-A-004). Break: an interrupt that refuses the day.
#[test]
fn an_interrupted_tail_read_is_read_again() {
    let hooks = Hooks::default();
    hooks.preads.lock().unwrap().push_back(Err(Errno::INTR));
    let tail = sink_with(
        |root| {
            std::fs::create_dir(root.join("logs")).unwrap();
            std::fs::set_permissions(root.join("logs"), std::fs::Permissions::from_mode(0o700))
                .unwrap();
            file_at(&root.join("logs").join(named(19_000)), "abc", 0o600);
        },
        hooks,
    );
    tail.line("line");
    assert!(tail.barrier());
    assert_eq!(tail.read(19_000), "abc\nline\n");
    assert!(tail.hooks.preads.lock().unwrap().is_empty());
}

/// A tail whose read gives an end of file, or an error, refuses the day with nothing appended.
/// Break: an end of file taken as an octet.
#[test]
fn a_tail_that_cannot_be_read_refuses_the_day() {
    let hooks = Hooks::default();
    hooks
        .preads
        .lock()
        .unwrap()
        .extend([Ok(0), Err(Errno::INTR), Err(Errno::IO)]);
    let tail = sink_with(
        |root| {
            std::fs::create_dir(root.join("logs")).unwrap();
            std::fs::set_permissions(root.join("logs"), std::fs::Permissions::from_mode(0o700))
                .unwrap();
            for days in [19_000, 19_001] {
                file_at(&root.join("logs").join(named(days)), "abc", 0o600);
            }
        },
        hooks,
    );
    tail.line("refused");
    assert!(!tail.barrier());
    assert_eq!(tail.read(19_000), "abc");
    // An interrupt is read again, and the error after it refuses the next day too.
    tail.day(19_001);
    tail.line("refused too");
    assert!(!tail.barrier());
    assert_eq!(tail.read(19_001), "abc");
    assert_eq!(tail.count(|counts| &counts.refused), 2);
}

/// A name that moves to another file between the two opens refuses the day, and neither file gets
/// a line. Break: no check of the device and the inode.
#[test]
fn a_name_that_moves_between_the_opens_is_refused() {
    let hooks = Hooks::default();
    let moved = sink_with(
        |root| {
            std::fs::create_dir(root.join("logs")).unwrap();
            std::fs::set_permissions(root.join("logs"), std::fs::Permissions::from_mode(0o700))
                .unwrap();
            file_at(&root.join("logs").join(named(19_000)), "first\n", 0o600);
            file_at(&root.join("other"), "other\n", 0o600);
        },
        hooks,
    );
    let other = moved.root.path().join("other");
    let logs = moved.logs();
    *moved.hooks.swap.lock().unwrap() = Some(Box::new(move |name: &str| {
        std::fs::rename(&other, logs.join(name)).unwrap();
    }));
    moved.line("refused");
    assert!(!moved.barrier());
    assert_eq!(moved.read(19_000), "other\n");
}

/// A failure is kept across a new day: a failed line, a new day, a written line, and the barrier
/// still says that a line was lost. The next barrier is clean (review LF9-P-002). Break: the
/// failures of a day's writer lost when the day changes.
#[test]
fn failures_are_kept_across_a_new_day() {
    let kept = sink();
    kept.line("warm");
    assert!(kept.barrier());
    kept.hooks.script([Step::Fail]);
    kept.line("failed");
    // The line failed on the first day before the day moves, and no barrier between clears it.
    let began = Instant::now();
    while kept.count(|counts| &counts.failed) == 0 {
        assert!(began.elapsed() < BOUND, "the line did not fail");
        std::thread::sleep(Duration::from_millis(5));
    }
    kept.day(19_001);
    kept.line("written");
    assert!(!kept.barrier(), "the failure of the day before");
    assert!(kept.barrier());
    assert_eq!(kept.read(19_001), "written\n");
}

/// A refused day fails its barrier and warns once, however many lines it refuses. The next day
/// writes, and its barrier is clean. Break: a refused line that the barrier does not count.
#[test]
fn a_refused_day_fails_its_barrier() {
    let refused = sink_with(
        |root| {
            std::fs::create_dir(root.join("logs")).unwrap();
            std::fs::set_permissions(root.join("logs"), std::fs::Permissions::from_mode(0o700))
                .unwrap();
            std::fs::create_dir(root.join("logs").join(named(19_000))).unwrap();
        },
        Hooks::default(),
    );
    refused.line("one");
    refused.line("two");
    refused.line("three");
    assert!(!refused.barrier());
    assert_eq!(refused.count(|counts| &counts.warnings), 1);
    assert_eq!(refused.count(|counts| &counts.refused), 3);
    refused.day(19_001);
    refused.line("written");
    assert!(refused.barrier());
}

/// The clock jumps forward, steps back, meets a refused day and goes back to the first day: each
/// file holds its own lines, in their order (review LF9-P-008). Break: the file of the day before
/// kept after a change of day.
#[test]
fn the_clock_steps_forward_and_back() {
    let steps = sink_with(
        |root| {
            std::fs::create_dir(root.join("logs")).unwrap();
            std::fs::set_permissions(root.join("logs"), std::fs::Permissions::from_mode(0o700))
                .unwrap();
            std::fs::create_dir(root.join("logs").join(named(19_004))).unwrap();
        },
        Hooks::default(),
    );
    for (days, text) in [
        (19_001, "a"),
        (19_003, "b"),
        (19_002, "c"),
        (19_004, "d"),
        (19_001, "e"),
    ] {
        steps.day(days);
        steps.line(text);
        let written = steps.barrier();
        assert_eq!(written, days != 19_004, "{days}");
    }
    assert_eq!(steps.read(19_001), "a\ne\n");
    assert_eq!(steps.read(19_003), "b\n");
    assert_eq!(steps.read(19_002), "c\n");
}

/// The day after 9999-12-31 has no name of four digits of year, so it is refused, with no file.
/// Break: a name of the year 10000.
#[test]
fn a_day_past_9999_is_refused() {
    assert_eq!(
        tadoru_core::retry::days_from_civil(9999, 12, 31),
        Some(LAST_DAY)
    );
    assert_eq!(Day(LAST_DAY).name().unwrap(), "tadoru-9999-12-31.log");
    assert_eq!(Day(LAST_DAY + 1).name(), None);
    assert_eq!(Day(0).name().unwrap(), "tadoru-1970-01-01.log");
    assert_eq!(Day(-1).name(), None);
    let late = sink();
    late.day(LAST_DAY + 1);
    late.line("refused");
    assert!(!late.barrier());
    assert_eq!(std::fs::read_dir(late.logs()).unwrap().count(), 0);
    assert_eq!(Day::of(UNIX_EPOCH - Duration::from_secs(1)), Day(0));
}

/// A write that stalls holds the worker and nobody else (reviews LF9-001 and LF9-A-005). The
/// worker says that it entered the write. While the write is held, the test drops the sender and
/// the whole worker on a thread of its own, and the drop ends within a second. Once the write goes,
/// the worker ends, which a signal of its own says. Breaks: no stall (the worker never enters it);
/// a drop of the worker that joins its thread.
#[test]
fn a_stalled_write_does_not_hold_the_sender() {
    let (ended, worker_ended) = mpsc::channel();
    let hooks = Hooks::default();
    *hooks.ended.lock().unwrap() = Some(ended);
    let stalled = sink_with(|_| {}, hooks);
    stalled.line("warm");
    assert!(stalled.barrier());
    let (entered, in_write) = mpsc::channel();
    let (release, released) = mpsc::channel();
    stalled.hooks.script([Step::Stall {
        entered,
        release: released,
    }]);
    stalled.line("stalled");
    in_write
        .recv_timeout(BOUND)
        .expect("the worker entered the stalled write");
    let counts = Arc::clone(&stalled.worker.counts);
    let Sink {
        root,
        sender,
        worker,
        ..
    } = stalled;
    let (dropped, gone) = mpsc::channel();
    std::thread::spawn(move || {
        drop(sender);
        drop(worker);
        let _ = dropped.send(());
    });
    gone.recv_timeout(Duration::from_secs(1))
        .expect("the drop of the worker waited on its stalled write");
    assert!(
        worker_ended.try_recv().is_err(),
        "the worker ended while its write was held"
    );
    release.send(()).unwrap();
    worker_ended
        .recv_timeout(BOUND)
        .expect("the worker did not end after its write");
    assert_eq!(counts.written.load(Ordering::SeqCst), 2);
    drop(root);
}

/// A panic in a write ends the worker, and its file, its queue and the line that waited in it
/// drop (reviews LF9-P-001 and LF9-002). The worker says that it entered the write, the test
/// queues the waiting line, then lets the panic go. Break: lines kept past the panic.
#[test]
fn a_panic_drops_the_file_and_the_queued_lines() {
    let (ended, worker_ended) = mpsc::channel();
    let hooks = Hooks::default();
    *hooks.ended.lock().unwrap() = Some(ended);
    let panics = sink_with(|_| {}, hooks);
    panics.line("warm");
    assert!(panics.barrier());
    let (entered, in_write) = mpsc::channel();
    let (release, released) = mpsc::channel();
    panics.hooks.script([Step::Panic {
        entered,
        release: released,
    }]);
    panics.line("panics");
    in_write
        .recv_timeout(BOUND)
        .expect("the worker entered the write");
    let waiting = Arc::new(b"waits\n".to_vec());
    let weak: Weak<Vec<u8>> = Arc::downgrade(&waiting);
    panics
        .sender
        .send(FileItem::Line(Lined::Bare(waiting)))
        .unwrap();
    release.send(()).unwrap();
    worker_ended
        .recv_timeout(BOUND)
        .expect("the worker did not end");
    let began = Instant::now();
    while !panics.worker.handle.is_finished() {
        assert!(began.elapsed() < BOUND, "the thread did not end");
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(
        weak.upgrade().is_none(),
        "the queued line outlived the worker"
    );
    assert!(
        panics
            .sender
            .send(FileItem::Line(Lined::Bare(Arc::default())))
            .is_err()
    );
    assert_eq!(panics.read(19_000), "warm\n");
}

/// A spawn that fails gives its error, and the receiver goes with it (review LF9-P-004). Break: a
/// panic on a failed spawn.
#[test]
fn a_failed_spawn_returns_its_error() {
    let hooks = Arc::new(Hooks::default());
    hooks.spawn_fails.store(true, Ordering::SeqCst);
    let (sender, receiver) = mpsc::channel();
    let root = tempfile::tempdir().unwrap();
    let spawned = spawn(
        root.path().to_path_buf(),
        receiver,
        Today::system(),
        WIDE,
        hooks,
    );
    assert!(spawned.is_err());
    assert!(
        sender
            .send(FileItem::Line(Lined::Bare(Arc::default())))
            .is_err(),
        "the receiver dropped"
    );
    assert!(!root.path().join("logs").exists());
}

/// The spawn of production, on the clock of the system, writes a line to the file of today. Break:
/// a spawn that reads another day.
#[test]
fn the_spawn_of_production_writes_to_the_file_of_today() {
    let root = tempfile::tempdir().unwrap();
    let (sender, receiver) = mpsc::channel();
    let worker = spawn_file(root.path().to_path_buf(), receiver, Today::system(), WIDE).unwrap();
    sender
        .send(FileItem::Line(Lined::Bare(Arc::new(b"today\n".to_vec()))))
        .unwrap();
    let (answer, answered) = mpsc::channel();
    sender
        .send(FileItem::Barrier(Answer::Bare(answer)))
        .unwrap();
    assert!(answered.recv_timeout(BOUND).unwrap());
    // The day of the line, which a run across midnight can move by one.
    let written = [
        Day::of(SystemTime::now()).0,
        Day::of(SystemTime::now()).0 - 1,
    ]
    .into_iter()
    .filter_map(|days| std::fs::read_to_string(root.path().join("logs").join(named(days))).ok())
    .collect::<Vec<_>>();
    assert_eq!(written, ["today\n"]);
    assert_eq!(worker.counts.written.load(Ordering::SeqCst), 1);
}

/// A directory that cannot be used is opened again at each new day, so a short failure does not
/// turn the file off for the process, and its warning names `logs` (review LF9-A-001). Break: the
/// directory opened once, at the start.
#[test]
fn the_directory_is_opened_again_at_a_new_day() {
    let elsewhere = tempfile::tempdir().unwrap();
    let target = elsewhere.path().to_path_buf();
    let later = sink_with(
        move |root| std::os::unix::fs::symlink(&target, root.join("logs")).unwrap(),
        Hooks::default(),
    );
    later.line("refused");
    assert!(!later.barrier());
    assert!(matches!(
        later.hooks.refusals.lock().unwrap().as_slice(),
        [Refused::Link | Refused::NotDirectory]
    ));
    std::fs::remove_file(later.logs()).unwrap();
    later.day(19_001);
    later.line("written");
    assert!(later.barrier());
    assert_eq!(later.read(19_001), "written\n");
    assert_eq!(mode_of(&later.logs()), 0o700);
}

/// A file whose second open fails for a reason of its own, such as a file that its owner may write
/// and not read, is refused with that reason, and not as a name that moved (review LF9-A-002).
/// Break: every error of the second open read as a moved name.
#[test]
fn the_second_open_names_its_own_error() {
    if rustix::process::geteuid().is_root() {
        // Root reads a file of mode 0200, so the second open cannot fail here.
        return;
    }
    let unread = sink_with(
        |root| {
            std::fs::create_dir(root.join("logs")).unwrap();
            std::fs::set_permissions(root.join("logs"), std::fs::Permissions::from_mode(0o700))
                .unwrap();
            file_at(&root.join("logs").join(named(19_000)), "abc", 0o200);
        },
        Hooks::default(),
    );
    unread.line("refused");
    assert!(!unread.barrier());
    assert_eq!(
        unread.hooks.refusals.lock().unwrap().as_slice(),
        [Refused::Io(io::ErrorKind::PermissionDenied)]
    );
}

/// A narrowing of the mode that fails refuses the directory or the file, and leaves its mode as it
/// was (decision 531, review LF9-A-006). Break: a failed narrowing that goes on.
#[test]
fn a_failed_narrowing_is_refused() {
    let hooks = Hooks::default();
    hooks.fchmod_fails.store(true, Ordering::SeqCst);
    let directory = sink_with(
        |root| {
            std::fs::create_dir(root.join("logs")).unwrap();
            std::fs::set_permissions(root.join("logs"), std::fs::Permissions::from_mode(0o755))
                .unwrap();
        },
        hooks,
    );
    directory.line("refused");
    assert!(!directory.barrier());
    assert_eq!(mode_of(&directory.logs()), 0o755);
    assert!(matches!(
        directory.hooks.refusals.lock().unwrap().as_slice(),
        [Refused::Mode(_)]
    ));

    let hooks = Hooks::default();
    hooks.fchmod_fails.store(true, Ordering::SeqCst);
    let file = sink_with(
        |root| {
            std::fs::create_dir(root.join("logs")).unwrap();
            std::fs::set_permissions(root.join("logs"), std::fs::Permissions::from_mode(0o700))
                .unwrap();
            file_at(&root.join("logs").join(named(19_000)), "before\n", 0o644);
        },
        hooks,
    );
    file.line("refused");
    assert!(!file.barrier());
    assert_eq!(mode_of(&file.logs().join(named(19_000))), 0o644);
    assert_eq!(file.read(19_000), "before\n");
}

/// A directory or a file of another owner is refused on the disk, with the uid of the server that
/// the checks take set by the test (review LF9-A-006). Break: no check of the owner.
#[test]
fn another_owner_is_refused_on_disk() {
    let me = rustix::process::geteuid().as_raw();
    let hooks = Hooks::default();
    hooks.owners.lock().unwrap().0 = Some(me.wrapping_add(1));
    let directory = sink_with(|_| {}, hooks);
    directory.line("refused");
    assert!(!directory.barrier());
    assert_eq!(
        directory.hooks.refusals.lock().unwrap().as_slice(),
        [Refused::Owner]
    );

    let hooks = Hooks::default();
    hooks.owners.lock().unwrap().1 = Some(me.wrapping_add(1));
    let file = sink_with(
        |root| {
            std::fs::create_dir(root.join("logs")).unwrap();
            std::fs::set_permissions(root.join("logs"), std::fs::Permissions::from_mode(0o700))
                .unwrap();
            file_at(&root.join("logs").join(named(19_000)), "before\n", 0o600);
        },
        hooks,
    );
    file.line("refused");
    assert!(!file.barrier());
    assert_eq!(
        file.hooks.refusals.lock().unwrap().as_slice(),
        [Refused::Owner]
    );
    assert_eq!(file.read(19_000), "before\n");
}
