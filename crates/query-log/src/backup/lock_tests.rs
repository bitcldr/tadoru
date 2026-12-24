//! The lock of the month files against a backup: the shared hold of each try of a close with no
//! wait, the try facts of a stall and the two waits of the writer, the file of the lock with its
//! make, its mode and a name that changes, and a job of a redaction that a backup sends back.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rustix::io::Errno;

use super::testing::{
    PRUNE_LOCK, await_free, hold_months, keep_out, lock_path, months, prune_lock, row, seals,
};
use super::{
    BUSY_AGAIN, BUSY_MOST, CopyError, HOOK, MonthsHold, Point, ROLLUPS_LOCK, TREE, Took, hold_cut,
};
use crate::Column;
use crate::OneIn;
use crate::durable::Step;
use crate::durable::hooks::Recorder;
use crate::flow::testing::{NOW, PATIENCE, Run, free, send, shown, step_shown, taken};
use crate::frame;
use crate::rollup::bench::{Bench, in_the_log, in_the_seals, same};
use crate::rollup::{Closed, DAY_MS, HOUR_MS, OPEN_HOUR};

/// 2026-12-03 00:00 UTC, in milliseconds.
const DAY: i64 = 1_796_256_000_000;

/// The open hour of the bench tests: 2026-12-03 10:00 UTC.
const OPEN: i64 = DAY + 10 * HOUR_MS;

/// The reason of a close that a backup stopped, as the health says it.
const READS: &str = "a backup reads the month files";

/// The path of the month file of [`OPEN`], below the base of the recorder.
const MONTH: &str = "telemetry/rollups/2026-12.rollup";

/// The seals hold every question of the log of `root` once.
fn counted_once(root: &Path) {
    let logged = in_the_log(root);
    let sealed = in_the_seals(root);
    assert!(same(&logged, &sealed), "{logged:?} {sealed:?}");
}

/// Whether the ops of the recorder since `mark` hold no write of a file.
fn no_write(recorder: &Recorder, mark: usize) -> bool {
    recorder
        .lines(mark)
        .iter()
        .all(|line| !line.starts_with("write") && !line.starts_with("rename"))
}

/// A month file of `root` whose tail a cut tore: half of a frame after its last frame.
fn tear(root: &Path, month: &str) {
    let path = root.join(TREE).join("rollups").join(month);
    let mut bytes = std::fs::read(&path).unwrap();
    let gap = frame::Gap {
        from_at: OPEN,
        to_at: OPEN + 1_000,
        rows: Some(1),
        cause: frame::GapCause::Dropped,
    };
    let next = frame::write(900, &frame::Body::Gap(gap)).unwrap();
    bytes.extend_from_slice(&next[..next.len() / 2]);
    std::fs::write(&path, &bytes).unwrap();
}

/// A busy `rollups.lock` stops the seal before its first step: nothing goes to the disk, the close
/// waits with the reason of a backup, and the try is `busy()`: no barrier. Its next try comes after
/// `BUSY_AGAIN` each time. After the release the close seals the hour, and the seals hold each
/// question once. Break: the seal takes no hold, so it seals under the backup.
#[test]
fn a_busy_lock_stalls_the_seal_before_any_write_and_seals_after_the_release() {
    let root = tempfile::tempdir().unwrap();
    let recorder = Recorder::attach(root.path());
    let mut bench = Bench::fresh(root.path(), OPEN);
    bench.rows(vec![row(OPEN + 1, "a.example", 1)], OneIn::EVERY);
    let held = hold_months(root.path());
    let before = seals(root.path());
    let mark = recorder.mark();
    let closed = bench.flush(OPEN + HOUR_MS + 1);
    assert_eq!(closed, Closed::Waits(READS.to_owned()));
    assert!(no_write(&recorder, mark), "{:#?}", recorder.lines(mark));
    assert_eq!(seals(root.path()), before);
    assert!(bench.rollups.busy() && !bench.rollups.stalled_barrier());
    assert!(bench.rollups.waits_for_backup());
    assert_eq!(bench.rollups.stall_again(), Some(BUSY_AGAIN));
    assert_eq!(
        bench.close(OPEN + HOUR_MS + 2),
        Closed::Waits(READS.to_owned())
    );
    assert_eq!(bench.rollups.stall_again(), Some(BUSY_AGAIN));
    drop(held);
    await_free(&lock_path(root.path()));
    assert_eq!(bench.close(OPEN + HOUR_MS + 3), Closed::Done);
    assert!(!bench.rollups.busy() && !bench.rollups.waits_for_backup());
    assert!(seals(root.path()).iter().any(|seal| seal.hour == OPEN));
    counted_once(root.path());
}

/// A run of the bench at `now` on `root`, whose month file of [`OPEN`] holds the seal of the
/// hour before, then a start again with the file torn: the start opens no month file, so the
/// next seal opens it, and needs its repair. `keep_out` is the lock of the repair.
fn torn_at_start(root: &Path, keep_out: Arc<dyn crate::KeepBackupsOut>) -> Bench {
    let mut bench = Bench::fresh(root, OPEN - HOUR_MS);
    bench.rows(vec![row(OPEN - HOUR_MS + 1, "a.example", 1)], OneIn::EVERY);
    assert_eq!(bench.flush(OPEN + 1), Closed::Done);
    drop(bench);
    let (bench, closed) = Bench::try_start_with(root, OPEN + 2, OPEN_HOUR, 400, keep_out).unwrap();
    assert_eq!(closed, Closed::Done);
    tear(root, "2026-12.rollup");
    bench
}

/// The month file of the seal needs a repair, and a backup holds `prune.lock`: the seal opens that
/// file first, so the `Kept` comes before any append, and the try is `busy()`. Its next tries back
/// off from 10 ms, doubling up to 1 s. After the backup the file is repaired, and the hour seals.
/// Breaks: `busy()` does not cover the `Kept` of a backup. Or `prepare` opens the month file after
/// `lists_of`, so the lists are on the disk and the try needs the barrier.
#[test]
fn a_month_file_kept_by_a_backup_stalls_the_seal_before_its_lists() {
    let root = tempfile::tempdir().unwrap();
    let recorder = Recorder::attach(root.path());
    let mut bench = torn_at_start(root.path(), keep_out(root.path()));
    bench.rows(vec![row(OPEN + 5, "b.example", 2)], OneIn::EVERY);
    let backup = prune_lock(root.path()).shared();
    let mark = recorder.mark();
    let closed = bench.flush(OPEN + HOUR_MS + 1);
    assert!(matches!(closed, Closed::Waits(_)), "{closed:?}");
    assert!(
        recorder
            .lines(mark)
            .iter()
            .all(|line| !line.starts_with("write")),
        "{:#?}",
        recorder.lines(mark)
    );
    assert!(
        bench.rollups.busy(),
        "the stall of a backup needs no barrier"
    );
    assert!(bench.rollups.waits_for_backup());
    let mut waits = Vec::new();
    for _ in 0..9 {
        waits.push(bench.rollups.stall_again().unwrap());
    }
    let ms = |n| Duration::from_millis(n);
    assert_eq!(
        waits,
        [10, 20, 40, 80, 160, 320, 640, 1000, 1000].map(ms),
        "the backoff"
    );
    assert_eq!(BUSY_MOST, ms(1000));
    drop(backup);
    await_free(&root.path().join(PRUNE_LOCK));
    assert_eq!(bench.close(OPEN + HOUR_MS + 2), Closed::Done);
    assert_eq!(bench.rollups.stall_again(), None);
    assert_eq!(bench.rollups.stall_again(), None);
    assert!(seals(root.path()).iter().any(|seal| seal.hour == OPEN));
    counted_once(root.path());
}

/// A month file of a later version, made in the run for the month of the next seal, is no stall of
/// a backup: the close waits on it as a failure. Break: take any `Kept` by its variant, so the
/// writer retries it each 10 ms for ever.
#[test]
fn a_month_file_of_a_later_version_is_no_stall_of_a_backup() {
    let root = tempfile::tempdir().unwrap();
    let _recorder = Recorder::attach(root.path());
    // 2026-12-31 23:00: the next seal goes into the file of January.
    let late = DAY + 28 * DAY_MS + 23 * HOUR_MS;
    let mut bench = Bench::fresh(root.path(), late);
    bench.rows(vec![row(late + 1, "a.example", 1)], OneIn::EVERY);
    let seal = frame::Seal {
        hour: late,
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
        covers: None,
        corrections: Vec::new(),
    };
    let mut later = frame::write(0, &frame::Body::Seal(Box::new(seal))).unwrap();
    later[6..8].copy_from_slice(&2u16.to_le_bytes());
    let crc = frame::crc_for(&later).unwrap();
    later[frame::CRC_AT..frame::CRC_AT + 4].copy_from_slice(&crc.to_le_bytes());
    std::fs::write(
        root.path().join(TREE).join("rollups/2027-01.rollup"),
        &later,
    )
    .unwrap();
    let closed = bench.flush(late + HOUR_MS + 1);
    assert!(matches!(closed, Closed::Waits(_)), "{closed:?}");
    assert!(!bench.rollups.waits_for_backup());
    assert!(!bench.rollups.busy() && !bench.rollups.stalled_barrier());
    assert_eq!(bench.rollups.stall_again(), None);
}

/// The month file of a mark of an earlier day needs a repair, and a backup holds `prune.lock`: its
/// `Kept` comes after `lists_of` wrote the hourly lists of the open hour. The try then needs the
/// barrier, so no row changes the open hour under those lists. After the backup the close seals
/// with them, and the seals hold each question once. Break: `wrote` ignores the append of
/// `lists_of`, so the try reads as `busy()`.
#[test]
fn a_mark_kept_by_a_backup_after_the_lists_keeps_the_barrier() {
    let root = tempfile::tempdir().unwrap();
    let _recorder = Recorder::attach(root.path());
    // 2026-11-30 22:00: the month file of November holds a seal.
    let december = DAY - 2 * DAY_MS;
    let november = december - 2 * HOUR_MS;
    let mut bench = Bench::fresh(root.path(), november);
    bench.rows(vec![row(november + 1, "a.example", 1)], OneIn::EVERY);
    assert_eq!(bench.flush(november + HOUR_MS + 1), Closed::Done);
    // The daily lists of the day go into its file now, so no start after this opens it.
    assert_eq!(bench.flush(december + 1), Closed::Done);
    drop(bench);
    let (mut bench, closed) = Bench::try_start_with(
        root.path(),
        december + 5,
        OPEN_HOUR,
        400,
        keep_out(root.path()),
    )
    .unwrap();
    assert_eq!(closed, Closed::Done);
    tear(root.path(), "2026-11.rollup");
    // A late question of 2026-11-30 23:30, whose hour the start sealed: its day takes a mark.
    bench.rows(
        vec![
            row(december + 6, "b.example", 2),
            row(december - 30 * 60_000, "c.example", 3),
        ],
        OneIn::EVERY,
    );
    let backup = prune_lock(root.path()).shared();
    let closed = bench.flush(december + HOUR_MS + 1);
    assert!(matches!(closed, Closed::Waits(_)), "{closed:?}");
    assert!(bench.rollups.waits_for_backup());
    assert!(bench.rollups.stalled_barrier() && !bench.rollups.busy());
    drop(backup);
    await_free(&root.path().join(PRUNE_LOCK));
    assert_eq!(bench.close(december + HOUR_MS + 2), Closed::Done);
    assert!(months(root.path()).day_not_exact(december - DAY_MS));
    counted_once(root.path());
}

/// A seal whose commit failed waits with its plan. A busy lock at its next try is a stall that
/// keeps the barrier, as the seal is prepared. The seal wrote its frames before its commit failed,
/// so `wrote` holds the barrier too. Break: `busy()` ignores the seal that waits and what it wrote.
#[test]
fn a_busy_lock_at_a_seal_that_waits_keeps_the_barrier() {
    let root = tempfile::tempdir().unwrap();
    let recorder = Recorder::attach(root.path());
    let mut bench = Bench::fresh(root.path(), OPEN);
    bench.rows(vec![row(OPEN + 1, "a.example", 1)], OneIn::EVERY);
    recorder.fail(Step::Write, MONTH, Errno::NOSPC);
    let closed = bench.flush(OPEN + HOUR_MS + 1);
    assert!(matches!(closed, Closed::Waits(_)), "{closed:?}");
    assert!(!bench.rollups.busy() && !bench.rollups.stalled_barrier());
    let held = hold_months(root.path());
    assert_eq!(
        bench.close(OPEN + HOUR_MS + 2),
        Closed::Waits(READS.to_owned())
    );
    assert!(bench.rollups.stalled_barrier() && !bench.rollups.busy());
    drop(held);
    await_free(&lock_path(root.path()));
    assert_eq!(bench.close(OPEN + HOUR_MS + 3), Closed::Done);
    counted_once(root.path());
}

/// A start whose frames span hours that no seal closed, with the lock busy: the close of the replay
/// between its frames stalls, and frames of the start still wait. The try needs the barrier. After
/// the release the replay ends, and the seals hold each question once. Break: `busy()` ignores the
/// replay.
#[test]
fn a_busy_lock_in_the_replay_of_a_start_keeps_the_barrier() {
    let root = tempfile::tempdir().unwrap();
    let _recorder = Recorder::attach(root.path());
    let mut bench = Bench::fresh(root.path(), OPEN);
    for hour in 0..3 {
        let at = OPEN + hour * HOUR_MS + 1;
        bench.log.now = at;
        bench.rows_unseen(vec![row(at, "a.example", 1)], OneIn::EVERY);
    }
    drop(bench);
    let held = hold_months(root.path());
    let (mut bench, closed) =
        Bench::try_start_with(root.path(), OPEN + 3 * HOUR_MS + 1, OPEN_HOUR, 400, free()).unwrap();
    assert!(matches!(closed, Closed::Waits(_)), "{closed:?}");
    assert!(bench.rollups.stalled_barrier() && !bench.rollups.busy());
    drop(held);
    await_free(&lock_path(root.path()));
    assert_eq!(bench.close(OPEN + 3 * HOUR_MS + 2), Closed::Done);
    counted_once(root.path());
}

/// The days of the daily lists of the month files of `root`.
fn daily_days(root: &Path) -> Vec<i64> {
    months(root)
        .files
        .iter()
        .flat_map(|file| file.daily.iter().map(|lists| lists.day))
        .collect()
}

/// 2026-11-30 22:00 UTC.
const NOVEMBER: i64 = DAY - 2 * DAY_MS - 2 * HOUR_MS;

/// The pass over the owed days stalls for a backup after the seals of the try: the daily lists of
/// 2026-11-30 go into the file of November, which needs a repair that a backup keeps out, while the
/// seal of the last hour of that day went into the file of December. The close waits as `busy()`,
/// with the seal on the disk and the day owed. At the next try, a backup holds `rollups.lock`: the
/// pass, with no seal before it, meets the busy lock, and the close waits the same way. After the
/// release the next try writes the day. Breaks: `close_plain` ends `Done` after a stalled
/// `write_owed`. Or the commit of a seal leaves `wrote` set, so the stall needs the barrier. Or
/// `write_owed` takes no hold of `rollups.lock`. Or its busy hold gives no stall.
#[test]
fn a_stall_at_the_owed_days_waits_with_no_barrier() {
    let root = tempfile::tempdir().unwrap();
    let _recorder = Recorder::attach(root.path());
    let mut bench = Bench::fresh(root.path(), NOVEMBER);
    bench.rows(vec![row(NOVEMBER + 1, "a.example", 1)], OneIn::EVERY);
    assert_eq!(bench.flush(NOVEMBER + HOUR_MS + 1), Closed::Done);
    drop(bench);
    let late = NOVEMBER + HOUR_MS + 30 * 60_000;
    let (mut bench, closed) =
        Bench::try_start_with(root.path(), late, OPEN_HOUR, 400, keep_out(root.path())).unwrap();
    assert_eq!(closed, Closed::Done);
    tear(root.path(), "2026-11.rollup");
    bench.rows(vec![row(late + 1, "b.example", 2)], OneIn::EVERY);
    let backup = prune_lock(root.path()).shared();
    let december = NOVEMBER + 2 * HOUR_MS;
    assert_eq!(bench.flush(december + 1), Closed::Waits(READS.to_owned()));
    assert!(bench.rollups.busy() && !bench.rollups.stalled_barrier());
    assert!(bench.rollups.waits_for_backup());
    assert!(
        seals(root.path())
            .iter()
            .any(|seal| seal.hour == NOVEMBER + HOUR_MS)
    );
    assert!(!daily_days(root.path()).contains(&(december - DAY_MS)));
    drop(backup);
    let held = hold_months(root.path());
    assert_eq!(bench.close(december + 2), Closed::Waits(READS.to_owned()));
    assert!(bench.rollups.busy() && !bench.rollups.stalled_barrier());
    assert!(bench.rollups.waits_for_backup());
    assert!(!daily_days(root.path()).contains(&(december - DAY_MS)));
    drop(held);
    await_free(&root.path().join(PRUNE_LOCK));
    await_free(&lock_path(root.path()));
    assert_eq!(bench.close(december + 3), Closed::Done);
    assert!(daily_days(root.path()).contains(&(december - DAY_MS)));
    counted_once(root.path());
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

/// The lines of the log `log` that hold `words`.
fn lines_with(log: &Mutex<Vec<u8>>, words: &str) -> usize {
    String::from_utf8(log.lock().unwrap().clone())
        .unwrap()
        .lines()
        .filter(|line| line.contains(words))
        .count()
}

/// A backup that holds `prune.lock` over 20 tries of a close, first at a seal that waits after a
/// write with no room, whose month file then needs a repair, then at the daily lists of a day
/// whose month file needs one: each run of stalls warns once, and each ends with its write once
/// the backup goes. Break: warn at each failed write of a month file.
#[test]
fn a_run_of_stalls_for_a_backup_warns_once() {
    const SEAL: &str = "the seal of an hour was not written";
    const DAILY: &str = "the daily lists of a day were not written";
    let (_guard, log) = captured();
    let root = tempfile::tempdir().unwrap();
    let recorder = Recorder::attach(root.path());
    let mut bench = Bench::fresh(root.path(), OPEN - HOUR_MS);
    bench.rows(vec![row(OPEN - HOUR_MS + 1, "a.example", 1)], OneIn::EVERY);
    assert_eq!(bench.flush(OPEN + 1), Closed::Done);
    drop(bench);
    let (mut bench, closed) =
        Bench::try_start_with(root.path(), OPEN + 2, OPEN_HOUR, 400, keep_out(root.path()))
            .unwrap();
    assert_eq!(closed, Closed::Done);
    bench.rows(vec![row(OPEN + 5, "b.example", 2)], OneIn::EVERY);
    recorder.fail(Step::Write, MONTH, Errno::NOSPC);
    assert!(matches!(bench.flush(OPEN + HOUR_MS + 1), Closed::Waits(_)));
    assert_eq!(lines_with(&log, SEAL), 1, "the warning of no room");
    tear(root.path(), "2026-12.rollup");
    let backup = prune_lock(root.path()).shared();
    for at in 0..20 {
        let closed = bench.close(OPEN + HOUR_MS + 2 + at);
        assert!(matches!(closed, Closed::Waits(_)), "{closed:?}");
        assert!(bench.rollups.waits_for_backup());
    }
    assert_eq!(lines_with(&log, SEAL), 2, "the warnings of the seal");
    drop(backup);
    await_free(&root.path().join(PRUNE_LOCK));
    assert_eq!(bench.close(OPEN + HOUR_MS + 30), Closed::Done);
    drop(bench);
    counted_once(root.path());

    let root = tempfile::tempdir().unwrap();
    let _recorder = Recorder::attach(root.path());
    let mut bench = Bench::fresh(root.path(), NOVEMBER);
    bench.rows(vec![row(NOVEMBER + 1, "a.example", 1)], OneIn::EVERY);
    assert_eq!(bench.flush(NOVEMBER + HOUR_MS + 1), Closed::Done);
    drop(bench);
    let late = NOVEMBER + HOUR_MS + 30 * 60_000;
    let (mut bench, closed) =
        Bench::try_start_with(root.path(), late, OPEN_HOUR, 400, keep_out(root.path())).unwrap();
    assert_eq!(closed, Closed::Done);
    tear(root.path(), "2026-11.rollup");
    bench.rows(vec![row(late + 1, "b.example", 2)], OneIn::EVERY);
    let backup = prune_lock(root.path()).shared();
    let december = NOVEMBER + 2 * HOUR_MS;
    assert_eq!(bench.flush(december + 1), Closed::Waits(READS.to_owned()));
    for at in 0..20 {
        assert_eq!(
            bench.close(december + 2 + at),
            Closed::Waits(READS.to_owned())
        );
    }
    assert_eq!(
        lines_with(&log, DAILY),
        1,
        "the warnings of the daily lists"
    );
    drop(backup);
    await_free(&root.path().join(PRUNE_LOCK));
    assert_eq!(bench.close(december + 30), Closed::Done);
    assert!(daily_days(root.path()).contains(&(december - DAY_MS)));
    counted_once(root.path());
    assert_eq!(lines_with(&log, SEAL) + lines_with(&log, DAILY), 3);
}

/// The lock file goes, by hand or by a copy of the tree that left it out: the next seal makes it
/// again, with mode 0600, and seals. Break: the writer opens it with no `O_CREAT`, so no close gets
/// the lock and the seals stop.
#[test]
fn a_lost_lock_file_comes_back_at_the_next_seal() {
    let root = tempfile::tempdir().unwrap();
    let _recorder = Recorder::attach(root.path());
    let mut bench = Bench::fresh(root.path(), OPEN);
    let lock = lock_path(root.path());
    assert!(lock.exists(), "the first seal makes the lock");
    std::fs::remove_file(&lock).unwrap();
    bench.rows(vec![row(OPEN + 1, "a.example", 1)], OneIn::EVERY);
    assert_eq!(bench.flush(OPEN + HOUR_MS + 1), Closed::Done);
    let mode = std::fs::metadata(&lock).unwrap().permissions().mode() & 0o7777;
    assert_eq!(mode, 0o600);
    counted_once(root.path());
}

/// Whether this process runs as root, which opens a file of mode 0000.
fn as_root() -> bool {
    rustix::process::geteuid().is_root()
}

/// A lock file that the writer cannot open, of mode 0000, makes the close wait with the name of the
/// file and the error, with the backoff, and no stall of a backup. Once the mode is right, the
/// close seals. A link at the name never opens, for the writer or the backup, and a missing file
/// opens for no backup and is not made. Break: the backup opens it with `O_CREAT`.
#[test]
fn a_lock_file_that_does_not_open_makes_the_close_wait_and_names_it() {
    let root = tempfile::tempdir().unwrap();
    let _recorder = Recorder::attach(root.path());
    let mut bench = Bench::fresh(root.path(), OPEN);
    let tree = root.path().join(TREE);
    let lock = lock_path(root.path());
    bench.rows(vec![row(OPEN + 1, "a.example", 1)], OneIn::EVERY);
    if !as_root() {
        std::fs::set_permissions(&lock, std::fs::Permissions::from_mode(0o000)).unwrap();
        let closed = bench.flush(OPEN + HOUR_MS + 1);
        let Closed::Waits(why) = closed else {
            panic!("{closed:?}");
        };
        assert!(
            why.contains(ROLLUPS_LOCK) && why.contains("ermission"),
            "{why}"
        );
        assert!(!bench.rollups.waits_for_backup() && bench.rollups.busy());
        assert_eq!(bench.rollups.stall_again(), Some(BUSY_AGAIN));
        assert_eq!(bench.rollups.stall_again(), Some(2 * BUSY_AGAIN));
        std::fs::set_permissions(&lock, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    assert_eq!(bench.flush(OPEN + HOUR_MS + 2), Closed::Done);
    // A link at the name.
    let outside = root.path().join("outside");
    std::fs::write(&outside, b"").unwrap();
    std::fs::remove_file(&lock).unwrap();
    std::os::unix::fs::symlink(&outside, &lock).unwrap();
    assert!(super::make_lock(&tree).is_err());
    assert!(matches!(MonthsHold::take(&tree), Took::Failed(_)));
    assert!(matches!(hold_cut(&tree), Err(CopyError::Io { .. })));
    // No file at the name.
    std::fs::remove_file(&lock).unwrap();
    assert!(hold_cut(&tree).unwrap().is_none());
    assert!(!lock.exists(), "a backup made the lock");
    drop(bench);
}

/// A name of `rollups.lock` swapped while the backup waits for its hold: the backup holds the old
/// inode, so it refuses the cut. Break: no look at the name after the hold.
#[test]
fn a_lock_swapped_while_the_backup_waits_refuses_the_cut() {
    let root = tempfile::tempdir().unwrap();
    let tree = root.path().join(TREE);
    std::fs::create_dir_all(&tree).unwrap();
    super::make_lock(&tree).unwrap();
    let Took::Held(writer) = MonthsHold::take(&tree) else {
        panic!("the hold of the writer");
    };
    let (opened, open) = std::sync::mpsc::channel();
    let waiting = std::thread::spawn({
        let tree = tree.clone();
        move || {
            HOOK.with(|slot| {
                *slot.borrow_mut() = Some(Box::new(move |point| {
                    if matches!(point, Point::LockOpened) {
                        let _ = opened.send(());
                    }
                }));
            });
            hold_cut(&tree).map(|lock| lock.is_some())
        }
    });
    // The backup holds the old inode open before the swap.
    open.recv_timeout(PATIENCE).expect("the open of the lock");
    let next = tree.join("next");
    std::fs::write(&next, b"").unwrap();
    std::fs::rename(&next, tree.join(ROLLUPS_LOCK)).unwrap();
    drop(writer);
    let began = Instant::now();
    while !waiting.is_finished() {
        assert!(began.elapsed() < PATIENCE, "the hold of the backup");
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(matches!(waiting.join().unwrap(), Err(CopyError::LockMoved)));
}

/// A start whose month file is of a later version keeps the rollups off, and still makes the lock
/// file before that: a backup after the start finds it. Break: make the lock inside the start of
/// the rollups, after its early return.
#[test]
fn a_start_with_a_month_file_of_a_later_version_makes_the_lock() {
    let mut run = Run::new();
    let rollups = run.root.path().join(TREE).join("rollups");
    std::fs::create_dir_all(&rollups).unwrap();
    std::fs::set_permissions(
        run.root.path().join(TREE),
        std::fs::Permissions::from_mode(0o700),
    )
    .unwrap();
    std::fs::set_permissions(&rollups, std::fs::Permissions::from_mode(0o700)).unwrap();
    let seal = frame::Seal {
        hour: NOW - HOUR_MS,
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
        covers: None,
        corrections: Vec::new(),
    };
    let mut later = frame::write(0, &frame::Body::Seal(Box::new(seal))).unwrap();
    later[6..8].copy_from_slice(&2u16.to_le_bytes());
    let crc = frame::crc_for(&later).unwrap();
    later[frame::CRC_AT..frame::CRC_AT + 4].copy_from_slice(&crc.to_le_bytes());
    std::fs::write(rollups.join("2026-12.rollup"), &later).unwrap();
    run.start(free());
    run.until_started();
    assert!(run.flow().health().rollups_stopped.is_some());
    assert!(lock_path(run.root.path()).exists());
    assert!(hold_cut(&run.telemetry()).unwrap().is_some());
}

/// A folder at the name of the lock before a start in the same hour as the run before: the make
/// fails, and the close of the start has nothing to seal, so it takes no hold. The health still
/// names the lock by its full path, after flushes too. Once the folder goes, the next close makes
/// the lock, the hour seals, and the health clears. Break: no keep of the failed make in the
/// writer, so the close of the start, with nothing to do, clears the health.
#[test]
fn a_lock_that_the_start_cannot_make_stays_in_the_health_until_it_is_made() {
    let mut run = Run::started();
    assert!(run.stop());
    let lock = lock_path(run.root.path());
    std::fs::remove_file(&lock).unwrap();
    std::fs::create_dir(&lock).unwrap();
    let path = lock.display().to_string();
    run.start(free());
    run.until_started();
    let named = |run: &Run| {
        run.flow()
            .health()
            .rollups_waits
            .is_some_and(|why| why.starts_with(&format!("{path}: ")))
    };
    assert!(named(&run), "{:?}", run.flow().health().rollups_waits);
    send(&run, 0, 5, NOW + 1);
    taken(&run);
    shown(&run, 5);
    for _ in 0..5 {
        run.step(Duration::from_secs(2));
        assert!(named(&run), "{:?}", run.flow().health().rollups_waits);
    }
    std::fs::remove_dir(&lock).unwrap();
    run.step(Duration::from_secs(3_600));
    run.step_until("the seal of the hour", Duration::from_secs(600), |flow| {
        flow.health().rollups_waits.is_none() && sealed(&run, NOW)
    });
    assert!(lock.is_file());
}

/// Each flush of the writer from now on, counted.
fn flushes(run: &Run) -> Arc<AtomicUsize> {
    let count = Arc::new(AtomicUsize::new(0));
    run.flow().shared().before_sync.every({
        let count = Arc::clone(&count);
        move || {
            count.fetch_add(1, Ordering::AcqRel);
        }
    });
    count
}

/// The seal of `hour` with questions, where the month files of `run` hold one.
fn sealed(run: &Run, hour: i64) -> bool {
    seals(run.root.path())
        .iter()
        .any(|seal| seal.hour == hour && seal.counters.queries > 0)
}

/// Step the clock by `BUSY_AGAIN` until `holds`, for `most` steps at most, with a little real
/// time for the writer at each.
fn busy_steps_until(run: &Run, what: &str, most: usize, holds: impl Fn() -> bool) {
    for _ in 0..most {
        let began = Instant::now();
        while began.elapsed() < Duration::from_millis(300) {
            if holds() {
                return;
            }
            std::thread::sleep(Duration::from_millis(2));
        }
        run.step(BUSY_AGAIN);
    }
    assert!(holds(), "{what}: not within {most} steps of {BUSY_AGAIN:?}");
}

/// A run with rows of the hour of [`NOW`] that the clock passed while a backup holds the lock,
/// with the close of the hour stalled: the health names the backup.
fn stalled_at_the_hour() -> (Run, super::CutLock) {
    let run = Run::started();
    send(&run, 0, 5, NOW + 1);
    taken(&run);
    shown(&run, 5);
    let held = hold_months(run.root.path());
    run.step(Duration::from_secs(3_600));
    run.step_until("the stall of the close", Duration::from_secs(600), |flow| {
        flow.health().rollups_waits.as_deref() == Some(READS)
    });
    (run, held)
}

/// A busy lock at an ordinary close: the close waits with the reason of a backup, and sets no
/// barrier. Rows of the next hour still go to the disk, and the intake drops no item. Once the
/// backup goes, the close seals within a few tries of `BUSY_AGAIN`, and the health clears. The
/// writer then wakes for no try. Breaks: set `seal_waits` for a `busy()` close, so the intake drops
/// items. Or never clear `busy_again`, so the writer flushes at each turn.
#[test]
fn a_busy_lock_at_a_close_drops_no_item_and_seals_soon_after_the_release() {
    let (run, held) = stalled_at_the_hour();
    let shared = Arc::clone(run.flow().shared());
    assert!(!shared.seal_waits.load(Ordering::Acquire), "a barrier");
    send(&run, 100, 4, NOW + 3_600_000 + 5);
    taken(&run);
    run.flush_until("the rows of the next hour on the disk", |_| {
        run.ids_on_disk().len() == 9
    });
    assert!(!shared.seal_waits.load(Ordering::Acquire), "a barrier");
    assert_eq!(shared.dropped.total(), 0, "items dropped for the backup");
    assert!(!sealed(&run, NOW));
    drop(held);
    busy_steps_until(&run, "the seal after the release", 10, || sealed(&run, NOW));
    run.until("the health clears", |flow| {
        flow.health().rollups_waits.is_none()
    });
    let count = flushes(&run);
    std::thread::sleep(Duration::from_millis(300));
    assert!(count.load(Ordering::Acquire) <= 1, "{count:?} flushes");
    assert_eq!(shared.dropped.total(), 0);
    run.step(Duration::from_secs(3_600));
    run.step_until(
        "the seal of the next hour",
        Duration::from_secs(600),
        |_| sealed(&run, NOW + HOUR_MS),
    );
    counted_once(run.root.path());
}

/// A stop while a backup holds the lock: no close runs at the stop, and the stop ends once the rows
/// are on the disk, within its limit. Break: `drained()` reads `busy_again`, so the stop runs to
/// its limit.
#[test]
fn a_stop_while_a_backup_holds_the_lock_ends_once_the_rows_are_on_the_disk() {
    let (mut run, held) = stalled_at_the_hour();
    send(&run, 100, 4, NOW + 3_600_000 + 5);
    taken(&run);
    // Each step is one second of the clock: a stop that runs to its limit takes 3,600 of them.
    let mut steps = 0;
    assert!(run.stop_stepping(Duration::from_secs(3_600), |second| steps = second));
    assert!(steps < 600, "the stop ran {steps} seconds, to its limit");
    assert_eq!(run.ids_on_disk().len(), 9);
    drop(held);
}

/// A seal that waits for room keeps its barrier through a busy lock at its next try: the intake
/// drops what comes, and nothing counts below the prepared seal. After the release and the room,
/// the seal commits, and the seals hold each question once. Break: a stall clears `seal_waits`, so
/// rows append below the prepared seal and count while it waits.
#[test]
fn a_busy_lock_at_a_seal_that_waits_for_room_keeps_its_barrier() {
    let run = Run::started();
    send(&run, 0, 5, NOW + 1);
    taken(&run);
    shown(&run, 5);
    run.recorder.fail(Step::Write, MONTH, Errno::NOSPC);
    let shared = Arc::clone(run.flow().shared());
    run.step(Duration::from_secs(3_600));
    run.step_until("the seal waits", Duration::from_secs(600), |_| {
        shared.seal_waits.load(Ordering::Acquire)
    });
    let held = hold_months(run.root.path());
    run.step(crate::flow::CLOSE_AGAIN);
    run.step_until("the stall of the seal", Duration::from_secs(120), |flow| {
        flow.health().rollups_waits.as_deref() == Some(READS)
    });
    send(&run, 100, 4, NOW + 3_600_000 + 5);
    for _ in 0..20 {
        run.step(BUSY_AGAIN);
        std::thread::sleep(Duration::from_millis(10));
        assert!(
            shared.seal_waits.load(Ordering::Acquire),
            "the barrier went"
        );
    }
    drop(held);
    busy_steps_until(&run, "the seal after the release", 10, || sealed(&run, NOW));
    run.step(Duration::from_secs(3_600));
    run.step_until(
        "the seal of the next hour",
        Duration::from_secs(600),
        |_| {
            let next = NOW + HOUR_MS;
            seals(run.root.path())
                .iter()
                .any(|seal| seal.hour <= next && next < seal.hour + i64::from(seal.hours) * HOUR_MS)
        },
    );
    counted_once(run.root.path());
}

/// The stall of the pass over the owed days in the writer, as in the bench test above: the close
/// waits with no barrier. Then a backup holds `rollups.lock` for a second: the tries of the pass
/// meet the busy lock, the close waits the same way, and the day stays owed. Once the backup goes,
/// the next try comes at `busy_again`, though no close is due, and the daily lists of the day are
/// on the disk within two seconds of the clock. Breaks: a passed `busy_again` calls the close only
/// where `due()` is true, so the owed day waits for the next hour. Or `write_owed` takes no hold of
/// `rollups.lock`. Or its busy hold gives no stall.
#[test]
fn a_stall_at_the_owed_days_of_the_writer_writes_them_soon_after_the_backup() {
    let mut run = Run::new();
    run.clock.step_wall(NOVEMBER - NOW);
    run.start(keep_out(run.root.path()));
    run.until_started();
    send(&run, 0, 5, NOVEMBER + 1);
    taken(&run);
    shown(&run, 5);
    step_shown(&run, Duration::from_secs(3_600));
    run.step_until("the seal of 22:00", Duration::from_secs(600), |_| {
        seals(run.root.path())
            .iter()
            .any(|seal| seal.hour == NOVEMBER && seal.counters.queries > 0)
    });
    assert!(run.stop());
    tear(run.root.path(), "2026-11.rollup");
    run.start(keep_out(run.root.path()));
    run.until_started();
    send(&run, 10, 3, NOVEMBER + HOUR_MS + 40 * 60_000);
    taken(&run);
    shown(&run, 3);
    let backup = prune_lock(run.root.path()).shared();
    run.step(Duration::from_secs(3_600));
    run.step_until(
        "the stall of the owed days",
        Duration::from_secs(600),
        |flow| flow.health().rollups_waits.as_deref() == Some(READS),
    );
    let shared = Arc::clone(run.flow().shared());
    assert!(!shared.seal_waits.load(Ordering::Acquire), "a barrier");
    let day = NOVEMBER - 22 * HOUR_MS;
    assert!(
        seals(run.root.path())
            .iter()
            .any(|seal| seal.hour == NOVEMBER + HOUR_MS)
    );
    assert!(!daily_days(run.root.path()).contains(&day));
    drop(backup);
    let held = hold_months(run.root.path());
    for _ in 0..10 {
        run.step(Duration::from_millis(100));
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(run.flow().health().rollups_waits.as_deref(), Some(READS));
    assert!(!shared.seal_waits.load(Ordering::Acquire), "a barrier");
    assert!(
        !daily_days(run.root.path()).contains(&day),
        "the owed day under the backup"
    );
    drop(held);
    for _ in 0..20 {
        if daily_days(run.root.path()).contains(&day) {
            break;
        }
        run.step(Duration::from_millis(100));
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(
        daily_days(run.root.path()).contains(&day),
        "no daily lists after the backup"
    );
}

/// A request of a redaction, while a backup holds the lock and the close of the hour stalls: step
/// 3.3 finds the close due and goes back, again and again, with no failed try and no stall, and
/// writes no boundary. Once the backup goes, the job passes step 4. Break: step 3.3 does not go
/// back for a close that is due, so it writes its boundary under the backup.
#[test]
fn a_backup_sends_step_3_3_back_until_it_goes() {
    let (run, held) = stalled_at_the_hour();
    let entered = Arc::new(AtomicUsize::new(0));
    run.flow().shared().redaction_hooks.in_step_three.every({
        let entered = Arc::clone(&entered);
        move || {
            entered.fetch_add(1, Ordering::AcqRel);
        }
    });
    run.flow()
        .redact(Column::Name, false, "admin", NOW + 3_600_000, PATIENCE)
        .unwrap();
    let began = Instant::now();
    while entered.load(Ordering::Acquire) < 3 {
        assert!(began.elapsed() < PATIENCE, "step 3 again");
        assert!(
            job(&run).is_none_or(|job| job.boundary.is_none()),
            "a boundary under the backup"
        );
        run.step(Duration::from_millis(100));
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(
        job(&run).is_none_or(|job| job.boundary.is_none()),
        "a boundary under the backup"
    );
    assert!(!sealed(&run, NOW), "a seal under the backup");
    assert!(run.flow().health().redaction_stopped.is_none());
    drop(held);
    let began = Instant::now();
    while !cleared(&run) {
        assert!(
            began.elapsed() < PATIENCE,
            "the end of step 4: {:?} {:?}",
            run.flow().health(),
            job(&run)
        );
        run.step(Duration::from_millis(100));
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(sealed(&run, NOW));
    assert!(run.flow().health().redaction_stopped.is_none());
}

/// The job of the job file of `run`, where it holds one that reads.
fn job(run: &Run) -> Option<frame::Job> {
    let bytes = std::fs::read(run.telemetry().join("redaction.pending")).ok()?;
    super::job_of(&bytes).map(|job| *job)
}

/// Whether the job of `run` passed the last segment up to its boundary: the end of step 4.
fn cleared(run: &Run) -> bool {
    job(run).is_some_and(|job| {
        job.in_work.is_none()
            && job
                .boundary
                .zip(job.cursor)
                .is_some_and(|(boundary, cursor)| cursor.number == boundary.segment)
    })
}

/// The failed tries of the close of step 3.8 that the job of `run` counted.
fn close_tries(run: &Run) -> usize {
    run.flow()
        .shared()
        .redaction_hooks
        .tries
        .lock()
        .unwrap()
        .iter()
        .filter(|of| of.as_str() == "the close of the hour of the boundary")
        .count()
}

/// After the boundary, a backup holds `rollups.lock` for 70 minutes, so the early seal of step 3.8
/// stalls at each try, past 60 tries. No try counts and no stall comes. Once the backup goes, the
/// hour of the boundary seals and the job passes step 4. Break: `waits_for_backup()` covers only
/// the `Kept` of a repair, so each busy try counts, and the job stalls.
#[test]
fn a_backup_holds_step_3_8_back_with_no_failed_try() {
    let run = Run::started();
    send(&run, 0, 5, NOW + 1);
    taken(&run);
    shown(&run, 5);
    let held: Arc<Mutex<Option<super::CutLock>>> = Arc::new(Mutex::new(None));
    run.flow().shared().redaction_hooks.after_boundary.set({
        let held = Arc::clone(&held);
        let root = run.root.path().to_path_buf();
        move || *held.lock().unwrap() = Some(hold_months(&root))
    });
    run.flow()
        .redact(Column::Name, false, "admin", NOW + 2, PATIENCE)
        .unwrap();
    let began = Instant::now();
    while held.lock().unwrap().is_none() {
        assert!(began.elapsed() < PATIENCE, "the boundary");
        run.step(Duration::from_millis(100));
        std::thread::sleep(Duration::from_millis(5));
    }
    for minute in 0..70 {
        for _ in 0..6 {
            run.step(Duration::from_secs(10));
            std::thread::sleep(Duration::from_millis(3));
        }
        assert!(
            run.flow().health().redaction_stopped.is_none(),
            "a stall at {minute} minutes"
        );
    }
    assert_eq!(close_tries(&run), 0);
    assert!(!cleared(&run), "a job that ended under the backup");
    held.lock().unwrap().take();
    let began = Instant::now();
    while !cleared(&run) {
        assert!(
            began.elapsed() < PATIENCE,
            "the end of step 4: {:?} {:?}",
            run.flow().health(),
            job(&run)
        );
        run.step(Duration::from_millis(100));
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(close_tries(&run), 0);
    assert!(run.flow().health().redaction_stopped.is_none());
}
