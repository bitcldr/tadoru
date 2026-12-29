//! The helpers of the tests of the flow: a run on a store with a recorder of the disk and a manual
//! clock, rows and counts to send, the waits for a condition with a deadline, and a read of every
//! frame that the files of the log hold.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use super::clock::{Clock, Manual};
use super::{Flow, Settings};
use crate::QueryCount;
use crate::durable::Tree;
use crate::durable::hooks::Recorder;
use crate::frame::{self, Body, Kind};
use crate::keep_out::{Hold, KeepBackupsOut};
use crate::retention::{self, Account, Policy};
use crate::rollup;
use crate::segment::segment_bytes;
use crate::testing::facts;
use crate::{Privacy, QueryRow, Source};

/// 2026-12-03 10:00 UTC, in milliseconds.
pub(crate) const NOW: i64 = 1_796_256_000_000 + 10 * 3_600_000;

/// An hour, in milliseconds.
pub(crate) const HOUR: i64 = 3_600_000;

/// The longest that a test waits for a condition: far past any turn of the threads.
pub(crate) const PATIENCE: Duration = Duration::from_secs(120);

/// The longest real time that the threads get to act on a step of the clock before the next step. Where
/// they are idle sooner, the next step comes sooner.
const SETTLE: Duration = Duration::from_millis(500);

/// The days of the stats of the runs of the tests: more than any log of a test spans.
pub(crate) const STATS_DAYS: u32 = 400;

/// Append the seal of the empty hour `hour`, covering `covers`, to the month file of that hour.
pub(crate) fn put_seal(tree: &Tree, hour: i64, covers: Option<frame::Position>) {
    let (year, month) = rollup::month_of(hour);
    let found = rollup::read_month(tree, year, month).unwrap();
    let mut file = rollup::MonthFile::open(tree, year, month, found.as_ref()).unwrap();
    let seal = frame::Seal {
        hour,
        hours: 1,
        counters: frame::Counters::default(),
        devices: 0,
        percentiles: None,
        devices_estimated: false,
        times_estimated: false,
        early: false,
        purged: false,
        sampling: frame::Sampling::default(),
        origin: None,
        early_parts: 0,
        lists: None,
        covers,
        corrections: Vec::new(),
    };
    file.append(&Body::Seal(Box::new(seal))).unwrap();
    file.sync().unwrap();
}

/// A hold of `prune.lock` that no backup holds.
pub(crate) fn free() -> Arc<dyn KeepBackupsOut> {
    Arc::new(|| Ok(Some(Box::new(()) as Hold)))
}

/// A new write queue. A test that gives it to its part waits for no write of another test, and holds
/// up none.
pub(crate) fn own_queue() -> &'static sqlite_base::write::WriteQueue {
    Box::leak(Box::new(sqlite_base::write::WriteQueue::new()))
}

/// A hold of `prune.lock` that a backup holds while `held` is true.
pub(crate) fn switch(held: Arc<std::sync::atomic::AtomicBool>) -> Arc<dyn KeepBackupsOut> {
    Arc::new(move || {
        Ok((!held.load(std::sync::atomic::Ordering::Acquire)).then(|| Box::new(()) as Hold))
    })
}

/// A state root with a recorder on it, and a manual clock.
pub(crate) struct Run {
    pub(crate) root: tempfile::TempDir,
    pub(crate) recorder: Arc<Recorder>,
    pub(crate) clock: Arc<Manual>,
    pub(crate) flow: Option<Flow>,
    /// The size of a segment, which a test can make small so that the segments roll.
    pub(crate) size_bound: u64,
    /// The bound of the files of the log, which a test of retention makes small.
    pub(crate) log_bytes: u64,
    /// The days of retention.
    pub(crate) retention_days: u32,
    /// The half of the room of the month files in memory mode, where a test runs it.
    pub(crate) rollups_bytes: Option<u64>,
    /// The policy of the account, where a test sets one apart from `log_bytes`.
    pub(crate) policy: Option<Policy>,
    /// The account of the log of the last start: the test binds it before the writer does, and
    /// the writer takes it up.
    pub(crate) account: Option<Arc<Account>>,
    /// The write queue of the part, where a test holds it. Else each start makes a new one.
    pub(crate) queue: Option<&'static sqlite_base::write::WriteQueue>,
    /// The switches of privacy of each start.
    pub(crate) privacy: Privacy,
}

/// Whether `/dev/shm` is a tmpfs, which gives each new file a new inode number.
pub(crate) fn fresh_inodes() -> bool {
    rustix::fs::statfs(std::path::Path::new("/dev/shm"))
        .is_ok_and(|stat| stat.f_type as u64 & 0xffff_ffff == 0x0102_1994)
}

/// A scratch directory on `/dev/shm` where that is a tmpfs, as the account of the month files
/// runs on a tmpfs, else in the temporary directory. The account counts a retired file while the
/// process holds open a file of its device and inode. A file system that gives a freed inode to
/// a new file, as ext4 does, lets a test beside one that checks the room exactly take that
/// inode, so the check counts more. A tmpfs does not.
pub(crate) fn scratch() -> tempfile::TempDir {
    match fresh_inodes() {
        true => tempfile::tempdir_in("/dev/shm").unwrap(),
        false => tempfile::tempdir().unwrap(),
    }
}

impl Run {
    /// A run whose prune lock is `keep_out`, not started yet.
    pub(crate) fn new() -> Self {
        Self::in_dir(tempfile::tempdir().unwrap())
    }

    /// [`Self::new`] in [`scratch`], for a test that checks the room of the month files exactly.
    pub(crate) fn on_scratch() -> Self {
        Self::in_dir(scratch())
    }

    /// [`Self::new`] with the root `root`.
    fn in_dir(root: tempfile::TempDir) -> Self {
        let recorder = Recorder::attach(root.path());
        Self {
            root,
            recorder,
            clock: Manual::at(NOW),
            flow: None,
            size_bound: segment_bytes(1024),
            log_bytes: 1 << 40,
            retention_days: 3650,
            rollups_bytes: None,
            policy: None,
            account: None,
            queue: None,
            privacy: Privacy::STORE_ALL,
        }
    }

    /// Start the flow on the store with `keep_out`.
    pub(crate) fn start(&mut self, keep_out: Arc<dyn KeepBackupsOut>) -> &Flow {
        self.start_with(keep_out, None)
    }

    /// Start the flow on the store with `keep_out`, as after a seal that covers `covered`: the
    /// seal of the hour before [`NOW`], which the month file of that hour then holds.
    pub(crate) fn start_with(
        &mut self,
        keep_out: Arc<dyn KeepBackupsOut>,
        covered: Option<frame::Position>,
    ) -> &Flow {
        if covered.is_some() {
            let tree = Tree::make(self.root.path(), "telemetry", free()).unwrap();
            put_seal(&tree, NOW.div_euclid(HOUR) * HOUR - HOUR, covered);
        }
        let tree = Tree::make(self.root.path(), "telemetry", keep_out).unwrap();
        let policy = self
            .policy
            .unwrap_or_else(|| Policy::of(self.log_bytes, self.size_bound));
        self.account = Some(retention::bind(&tree, policy).unwrap());
        let settings = Settings {
            privacy: self.privacy,
            size_bound: self.size_bound,
            stats_days: STATS_DAYS,
            log_bytes: self.log_bytes,
            retention_days: self.retention_days,
            rollups_bytes: self.rollups_bytes,
        };
        let flow = Flow::start_on(
            tree,
            self.part_at(),
            settings,
            Clock::Manual(Arc::clone(&self.clock)),
        )
        .unwrap();
        self.flow.insert(flow)
    }

    /// The part of the log in the state file of the root of the run, made where none stands, with
    /// its writes in the queue that the test gave, or in a new one. No write of another test then takes
    /// the time that a write of this run has in the queue.
    pub(crate) fn part_at(&self) -> super::PartAt {
        crate::testing::state_file(self.root.path());
        let queue = self.queue.unwrap_or_else(own_queue);
        super::PartAt::new(self.root.path()).on_queue(queue)
    }

    /// The state file of the run, which holds the part of the log.
    pub(crate) fn state_file(&self) -> std::path::PathBuf {
        self.root.path().join(sqlite_base::part::FILE)
    }

    /// A run started with no backup.
    pub(crate) fn started() -> Self {
        let mut run = Self::new();
        run.start(free());
        run.until_started();
        run
    }

    pub(crate) fn flow(&self) -> &Flow {
        self.flow.as_ref().unwrap()
    }

    /// Wait until the writer gives ids.
    pub(crate) fn until_started(&self) {
        self.until("the start of the run", |flow| !flow.health().starting);
    }

    /// Wait, for real, until `holds` of the flow, or fail the test after [`PATIENCE`].
    pub(crate) fn until(&self, what: &str, holds: impl Fn(&Flow) -> bool) {
        until(what, || holds(self.flow()));
    }

    /// Step the clock by `by`, a second at a time, and let the threads see each second.
    pub(crate) fn step(&self, by: Duration) {
        let mut left = by;
        while !left.is_zero() {
            let one = left.min(Duration::from_secs(1));
            self.clock.step(one);
            left -= one;
            std::thread::yield_now();
        }
    }

    /// Step the clock until `holds`, a second at a time, for `most` of the clock at most. At each
    /// second the threads get [`SETTLE`] of real time to act on it.
    pub(crate) fn step_until(&self, what: &str, most: Duration, holds: impl Fn(&Flow) -> bool) {
        self.steps_until(what, Duration::from_secs(1), most, holds);
    }

    /// Step the clock by `FLUSH_EVERY` until `holds`, for twenty flushes at most.
    pub(crate) fn flush_until(&self, what: &str, holds: impl Fn(&Flow) -> bool) {
        self.steps_until(what, super::FLUSH_EVERY, 20 * super::FLUSH_EVERY, holds);
    }

    /// Whether the threads did all that the clock asks for up to now, so that only a step of it gives
    /// them more: the writer waits with no turn due, and the intake took and showed each item.
    fn is_idle(&self) -> bool {
        let shared = self.flow().shared();
        shared.queued.load(Ordering::Acquire) == 0
            && shared.open_rows.load(Ordering::Acquire) == 0
            && self.clock.writer_waits() >= self.clock.mono()
    }

    /// Step the clock by `by` until `holds`, for `most` of the clock at most. At the last step the
    /// clock stands still, and the threads get the rest of [`PATIENCE`] of real time: a slow machine
    /// then fails no test whose threads act within `most` of the clock.
    pub(crate) fn steps_until(
        &self,
        what: &str,
        by: Duration,
        most: Duration,
        holds: impl Fn(&Flow) -> bool,
    ) {
        let began = Instant::now();
        let mut stepped = Duration::ZERO;
        loop {
            let settle = Instant::now();
            loop {
                // Read before the condition: what the threads did up to here is in its answer.
                let is_idle = self.is_idle();
                if holds(self.flow()) {
                    return;
                }
                if (is_idle && stepped < most) || settle.elapsed() >= SETTLE {
                    break;
                }
                std::thread::sleep(Duration::from_millis(2));
            }
            assert!(
                began.elapsed() < PATIENCE,
                "{what}: not within {PATIENCE:?}, with {stepped:?} of {most:?} of the clock: {:?}",
                self.flow().health()
            );
            if stepped >= most {
                continue;
            }
            self.step(by);
            stepped += by;
        }
    }

    /// Stop the flow as at SIGTERM, and say whether it ended.
    pub(crate) fn stop(&mut self) -> bool {
        self.flow.take().is_some_and(|flow| flow.stop(PATIENCE))
    }

    /// Stop the flow with `limit`, and step the clock a second at a time while the stop runs,
    /// with `each` told of each second before its step. Whether the flow ended within the limit.
    pub(crate) fn stop_stepping(&mut self, limit: Duration, mut each: impl FnMut(u64)) -> bool {
        let flow = self.flow.take().unwrap();
        let stopping = std::thread::spawn(move || flow.stop(limit));
        let began = Instant::now();
        let mut second = 0;
        while !stopping.is_finished() {
            assert!(
                began.elapsed() < PATIENCE,
                "the stop: not within {PATIENCE:?}"
            );
            each(second);
            std::thread::sleep(Duration::from_millis(50));
            self.step(Duration::from_secs(1));
            second += 1;
        }
        stopping.join().unwrap()
    }

    /// The folder of the store.
    pub(crate) fn telemetry(&self) -> PathBuf {
        self.root.path().join("telemetry")
    }

    /// The next start of the run takes no bound from the data: its read of the bound fails, so
    /// each head that it opens holds `Unknown`, and the rollups give no bound until their replay is
    /// done, as before a start took a bound from the data.
    pub(crate) fn no_start_bound(&self) {
        crate::rollup::bound_hooks::FAIL_ONCE
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(self.telemetry());
    }

    /// The ids of every row of every frame that the files hold, in the order of the files and their
    /// frames.
    pub(crate) fn ids_on_disk(&self) -> Vec<u64> {
        frames(&self.telemetry())
            .into_iter()
            .flat_map(|(_, frames)| frames)
            .flat_map(|frame| frame.ids)
            .collect()
    }
}

impl Drop for Run {
    fn drop(&mut self) {
        if let Some(flow) = self.flow.take() {
            flow.stop(Duration::from_secs(5));
        }
    }
}

/// Send `count` rows from the name number `from`, all at `at`.
pub(crate) fn send(run: &Run, from: u64, count: u64, at: i64) {
    let feed = run.flow().feed();
    for n in from..from + count {
        feed.record_stamped(row(at, n));
    }
}

/// Wait until the intake took every item that the queue took, and ended its work on each.
pub(crate) fn taken(run: &Run) {
    let shared = Arc::clone(run.flow().shared());
    until("the intake took the queue", move || {
        shared.queued.load(Ordering::Acquire) == 0
            && shared.handled.load(Ordering::Acquire) == shared.sent.load(Ordering::Acquire)
    });
}

/// Step the clock by `by`, past a tick of the intake first: so the writer sees each row that the
/// intake took before the clock passes the end of an hour, as it does at the speed of a real
/// clock. Without it, a flush can close the hour before the rows of that hour show.
pub(crate) fn step_shown(run: &Run, by: Duration) {
    let tick = super::PUBLISH_EVERY.min(by);
    run.step(tick);
    let shared = Arc::clone(run.flow().shared());
    until("the intake showed the rows that it took", move || {
        shared.open_rows.load(Ordering::Acquire) == 0
    });
    run.step(by - tick);
}

/// Step the clock a second, so that the intake shows the rows that it took, and wait until `n`
/// rows wait in the snapshot. A flush takes only the rows that the snapshot shows.
pub(crate) fn shown(run: &Run, n: usize) {
    run.step(Duration::from_secs(1));
    run.until("the rows show", |flow| {
        flow.snapshot().waiting().count() == n
    });
}

/// Every frame of the files of `run`, in their order.
pub(crate) fn all_frames(run: &Run) -> Vec<Seen> {
    frames(&run.telemetry())
        .into_iter()
        .flat_map(|(_, frames)| frames)
        .collect()
}

/// The questions of every counts frame of `frames`.
pub(crate) fn counted(frames: &[Seen]) -> u64 {
    frames
        .iter()
        .flat_map(|frame| frame.groups.iter().map(|(_, queries)| *queries))
        .sum()
}

/// Each id once, and the count of them.
pub(crate) fn once(ids: &[u64]) -> BTreeSet<u64> {
    let set: BTreeSet<u64> = ids.iter().copied().collect();
    assert_eq!(set.len(), ids.len(), "a row twice");
    set
}

/// Wait, for real, until `holds`, or fail the test after [`PATIENCE`].
pub(crate) fn until(what: &str, holds: impl Fn() -> bool) {
    let began = Instant::now();
    // Most turns of the threads end within a part of a millisecond, so the first looks come soon.
    let mut pause = Duration::from_micros(50);
    while !holds() {
        assert!(
            began.elapsed() < PATIENCE,
            "{what}: not within {PATIENCE:?}"
        );
        std::thread::sleep(pause);
        pause = (2 * pause).min(Duration::from_millis(2));
    }
}

/// A row of `at`, for the name `host-<n>.example.`.
pub(crate) fn row(at: i64, n: u64) -> QueryRow {
    let mut facts = facts(at, 1, 0, Source::Cache);
    facts.name = Some(crate::testing::name(&format!("host-{n}.example.")));
    QueryRow::new(facts, Privacy::STORE_ALL)
}

/// A row of a question of `at` for the name `name`.
pub(crate) fn row_named(at: i64, name: &str) -> QueryRow {
    let mut facts = facts(at, 1, 0, Source::Cache);
    facts.name = Some(crate::testing::name(name));
    QueryRow::new(facts, Privacy::STORE_ALL)
}

/// 30 random letters.
pub(crate) fn letters() -> String {
    (0..30)
        .map(|_| char::from(b'a' + rand::random::<u8>() % 26))
        .collect()
}

/// The bytes of a month file of `month` with `frames` frames of daily lists of 1000 names of
/// random letters each, about 19 KB a frame, so that the file takes many octets that no seal
/// protects.
pub(crate) fn lists_month(month: (i32, u8), frames: u32) -> Vec<u8> {
    use crate::rollup::{DayHours, OwnedList, OwnedLists, daily_body, fit_daily, month_days};
    let (first, _) = month_days(month.0, month.1);
    let mut bytes = Vec::new();
    for number in 0..frames {
        let mut entries: Vec<(Box<str>, u64, u64)> = (0..1_000)
            .map(|_| (format!("{}.example", letters()).into_boxed_str(), 1, 0))
            .collect();
        entries.sort();
        let names = OwnedList {
            entries,
            other: 0,
            whole: true,
        };
        let lists = OwnedLists {
            names,
            ..OwnedLists::default()
        };
        let day = first + i64::from(number % 28) * crate::rollup::DAY_MS;
        let hours = DayHours {
            missing: 0,
            named: [0; 3],
            origin: None,
        };
        let lists = fit_daily(day, hours, lists);
        let body = daily_body(day, hours, &lists);
        bytes.extend(crate::frame::write(number, &body).unwrap());
    }
    bytes
}

/// The count of a question of `at` of the type `qtype`.
pub(crate) fn count(at: i64, qtype: u16) -> QueryCount {
    QueryCount::new(&facts(at, qtype, 0, Source::Forwarded), Privacy::STORE_ALL)
}

/// What a test reads of one frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Seen {
    pub(crate) kind: Kind,
    pub(crate) number: u32,
    pub(crate) ids: Vec<u64>,
    /// The questions of each group of a counts frame, by its hour.
    pub(crate) groups: Vec<(i64, u64)>,
    /// The rows of a gap frame of drops.
    pub(crate) dropped: Option<u64>,
    /// The first id of a start frame.
    pub(crate) start: Option<u64>,
    /// The store and the number of a head.
    pub(crate) head: Option<([u8; 16], u64)>,
    /// The cause of a gap.
    pub(crate) gap: Option<frame::GapCause>,
    /// The range of time of a gap.
    pub(crate) span: Option<(i64, i64)>,
}

/// Every frame of every segment under `telemetry`, read in order to the first that does not read,
/// by the path of its file, the paths in their order.
pub(crate) fn frames(telemetry: &Path) -> Vec<(String, Vec<Seen>)> {
    let mut files = Vec::new();
    let mut walk = vec![telemetry.join("log")];
    while let Some(folder) = walk.pop() {
        let Ok(entries) = std::fs::read_dir(&folder) else {
            continue;
        };
        for entry in entries {
            let path = entry.unwrap().path();
            if path.is_dir() {
                walk.push(path);
            } else if path.extension().is_some_and(|extension| extension == "seg") {
                files.push(path);
            }
        }
    }
    files.sort();
    files
        .into_iter()
        .filter_map(|path| {
            // A prune can remove the file after the walk.
            let bytes = match std::fs::read(&path) {
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => return None,
                read => read.unwrap(),
            };
            let name = path.strip_prefix(telemetry).unwrap().display().to_string();
            Some((name, read_frames(&bytes)))
        })
        .collect()
}

/// The end of the last frame of `bytes` that reads, as [`frames`] reads them.
pub(crate) fn valid_end(bytes: &[u8]) -> usize {
    let mut at = 0;
    let mut unpacked = Vec::new();
    while let Ok(frame::Read::Valid { header, .. }) =
        frame::read(bytes, at, frame::Before::default(), &mut unpacked)
    {
        at += header.frame_len();
    }
    at
}

fn read_frames(bytes: &[u8]) -> Vec<Seen> {
    let mut seen = Vec::new();
    let mut at = 0;
    let mut unpacked = Vec::new();
    while let Ok(frame::Read::Valid { header, body }) =
        frame::read(bytes, at, frame::Before::default(), &mut unpacked)
    {
        let mut one = Seen {
            kind: header.kind,
            number: header.number,
            ids: Vec::new(),
            groups: Vec::new(),
            dropped: None,
            start: None,
            head: None,
            gap: None,
            span: None,
        };
        match &body {
            Body::Rows(rows) => one.ids = rows.iter().map(|row| row.id).collect(),
            Body::Counts(groups) => {
                one.groups = groups
                    .iter()
                    .map(|group| (group.hour, group.counters.queries))
                    .collect();
            }
            Body::Gap(gap) => {
                (one.dropped, one.gap) = (gap.rows, Some(gap.cause));
                one.span = Some((gap.from_at, gap.to_at));
            }
            Body::Head(head) => one.head = Some((head.store, head.segment)),
            Body::Start(begin) => one.start = Some(begin.first_id),
            _ => {}
        }
        at += header.frame_len();
        seen.push(one);
    }
    seen
}
