//! Damage to the marks of a month file and its repairs: a damaged sole mark of a day through a
//! start and a purge, the sole mark torn into a cut through two starts and the crash images of
//! the repair, and many torn appends of one month file with a repair each, on the disk and in a
//! memory store near its bound.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::Path;

use super::bench::Bench;
use super::close::{Closed, Log};
use super::damage_tests::{LATE_DAY, MINUTE, bytes_of, overwrite, put, read, start, tree};
use super::hour_tests::DAY;
use super::month::{MonthFile, MonthRead, Months, read_month};
use super::redact::Rewritten;
use super::room::MonthRoom;
use super::seal_damage_tests::{asked, still_writes};
use super::{DAY_MS, DAY_ROLLUP_BYTES, HOUR_MS};
use crate::durable::hooks::Recorder;
use crate::frame::{self, Before, Body, Kind, Mark};
use crate::segment::Damaged;
use crate::{Column, OneIn};

/// The month file of December 2026, the month of [`DAY`].
const DECEMBER: &str = "rollups/2026-12.rollup";

/// The month file of November 2026.
const NOVEMBER: &str = "rollups/2026-11.rollup";

/// The marks of the whole month and the marks of a day among the valid frames of `read`.
fn marks_of(read: &MonthRead) -> (usize, usize) {
    let (mut months, mut days) = (0, 0);
    for (bytes, kind) in read.valid_frames() {
        if kind != Kind::Mark {
            continue;
        }
        match frame::read(bytes, 0, Before::default(), &mut Vec::new()) {
            Ok(frame::Read::Valid {
                body: Body::Mark(Mark::Month { .. }),
                ..
            }) => months += 1,
            Ok(frame::Read::Valid {
                body: Body::Mark(Mark::Day(_)),
                ..
            }) => days += 1,
            other => panic!("{other:?}"),
        }
    }
    (months, days)
}

/// The place and the length of each valid frame of `kind` of `read`, in the order of the file.
fn places_of(read: &MonthRead, kind: Kind) -> Vec<(usize, usize)> {
    let mut places = Vec::new();
    let mut at = 0;
    for (bytes, one) in read.valid_frames() {
        if one == kind {
            places.push((at, bytes.len()));
        }
        at += bytes.len();
    }
    places
}

/// Whether the day that starts at `day` is not exact by the month files under `root`.
fn day_not_exact(root: &Path, day: i64) -> bool {
    Months::read(&tree(root)).unwrap().day_not_exact(day)
}

/// The bytes of the file at `path` below the store under `root`, with its last `count` bytes made
/// zeros.
fn zero_tail(root: &Path, path: &str, count: usize) {
    let mut bytes = bytes_of(root, path).unwrap();
    let len = bytes.len();
    bytes[len - count..].fill(0);
    put(root, path, &bytes);
}

/// Append `bodies` to the month file of `month` under `root`, as the writer does, and sync them.
fn append(root: &Path, month: (i32, u8), bodies: &[Body<'_>]) {
    let tree = tree(root);
    let found = read_month(&tree, month.0, month.1).unwrap();
    let mut file = MonthFile::open(&tree, month.0, month.1, found.as_ref()).unwrap();
    for body in bodies {
        file.append(body).unwrap();
    }
    file.sync().unwrap();
}

/// A month file with the seals of a day and its one mark, which a seal follows. The middle of the
/// mark is overwritten. After a start the day is not exact. A purge of `client` writes the file
/// again with no frame that does not read and one mark of the month, so the day is still not
/// exact, and so it is after a second start. Break: write a month file again with no mark of the
/// month where only a frame that does not read says so.
#[test]
fn a_damaged_sole_mark_of_a_day_keeps_the_day_not_exact_through_a_purge() {
    let root = tempfile::tempdir().unwrap();
    let hour = |n: i64| DAY + (2 + n) * HOUR_MS;
    let mut bench = Bench::fresh(root.path(), hour(0) + MINUTE);
    bench.rows(asked(hour(0) + 5 * MINUTE, 2), OneIn::EVERY);
    bench.flush(hour(1) + MINUTE);
    bench.rows(asked(hour(1) + 5 * MINUTE, 2), OneIn::EVERY);
    // A late question of the first hour, after its seal: a mark of its day and a correction.
    bench.rows(asked(hour(0) + 30 * MINUTE, 1), OneIn::EVERY);
    bench.flush(hour(2) + MINUTE);
    drop(bench);
    let before = read(root.path(), (2026, 12));
    assert!(before.marked_days.contains(&DAY) && !before.month_not_exact());
    assert_eq!(marks_of(&before), (0, 1));
    let marks = places_of(&before, Kind::Mark);
    let seals = places_of(&before, Kind::Seal);
    assert!(seals.last().unwrap().0 > marks[0].0, "{marks:?} {seals:?}");
    let mut bytes = bytes_of(root.path(), DECEMBER).unwrap();
    overwrite(&mut bytes, marks[0].0 + marks[0].1 / 2, 8);
    put(root.path(), DECEMBER, &bytes);
    let now = hour(2) + 20 * MINUTE;
    let mut bench = start(root.path(), now, &Damaged::new()).unwrap();
    assert!(read(root.path(), (2026, 12)).damaged);
    assert!(day_not_exact(root.path(), DAY));
    let tree = &bench.log.tree;
    let out = tree.backups_out().unwrap().unwrap();
    let rewritten = bench
        .rollups
        .rewrite_month(tree, &out, (2026, 12), &[Column::Client])
        .unwrap();
    drop(out);
    assert!(matches!(rewritten, Rewritten::Done), "{rewritten:?}");
    let check = |root: &Path| {
        let after = read(root, (2026, 12));
        assert!(!after.damaged && !after.torn);
        assert_eq!(marks_of(&after), (1, 0));
        assert!(day_not_exact(root, DAY));
    };
    check(root.path());
    drop(bench);
    let mut bench = start(root.path(), now + 1_000, &Damaged::new()).unwrap();
    check(root.path());
    still_writes(&mut bench, root.path(), now);
}

/// The month file of the clock ends with the one mark of a day, whose last bytes are zeros: a
/// torn tail, which reads as a cut. A start keeps the day not exact, and its close opens the file
/// and repairs it. In each crash image of that repair, the day is not exact, and a second start
/// and its close leave the file with one mark of the month and no torn tail, and the day not
/// exact. An older month file that ends the same way, and that the writer never opens, keeps its
/// bytes through two starts, and its day stays not exact. The sink lists nothing. Break: write
/// no mark of the month in a repair.
#[test]
fn a_sole_mark_torn_into_a_cut_keeps_the_day_not_exact_through_its_repair() {
    let root = tempfile::tempdir().unwrap();
    let hour = |n: i64| DAY + (2 + n) * HOUR_MS;
    let mut bench = Bench::fresh(root.path(), hour(0) + MINUTE);
    bench.rows(asked(hour(0) + 5 * MINUTE, 2), OneIn::EVERY);
    bench.flush(hour(1) + MINUTE);
    drop(bench);
    append(root.path(), (2026, 12), &[Body::Mark(Mark::Day(DAY))]);
    let marked = read(root.path(), (2026, 12));
    assert_eq!(marked.valid_frames().last().unwrap().1, Kind::Mark);
    zero_tail(root.path(), DECEMBER, 8);
    let torn = read(root.path(), (2026, 12));
    assert!(torn.torn && torn.cut && !torn.damaged, "{torn:?}");
    assert!(day_not_exact(root.path(), DAY));
    let recorder = Recorder::attach(root.path());
    let sink = Damaged::new();
    let now = hour(1) + 10 * MINUTE;
    let mut bench = start(root.path(), now, &sink).unwrap();
    assert!(day_not_exact(root.path(), DAY));
    bench.rows(asked(hour(1) + 20 * MINUTE, 2), OneIn::EVERY);
    Log::sync(&mut bench.log).unwrap();
    // The images are those of the close alone: the log is on the disk before it.
    let mark = recorder.mark();
    assert_eq!(bench.close(hour(2) + MINUTE), Closed::Done);
    drop(bench);
    let repaired = |root: &Path, what: &str| {
        let read = read(root, (2026, 12));
        assert!(!read.torn, "{what}");
        assert_eq!(marks_of(&read), (1, 0), "{what}");
        assert!(day_not_exact(root, DAY), "{what}");
    };
    repaired(root.path(), "the repair");
    let images = recorder.images(mark);
    drop(recorder);
    // Images with the same month file of the clock, and the same file of its write again, end
    // the same way: each runs its start once.
    let (path, new) = (
        format!("telemetry/{DECEMBER}"),
        format!("telemetry/{DECEMBER}{}", crate::durable::NEW),
    );
    let mut seen = std::collections::BTreeSet::new();
    for image in &images {
        let key = (
            image.file(&path).map(<[u8]>::to_vec),
            image.file(&new).map(<[u8]>::to_vec),
        );
        if !seen.insert(key) {
            continue;
        }
        let copy = tempfile::tempdir().unwrap();
        image.write_to(copy.path()).unwrap();
        assert!(day_not_exact(copy.path(), DAY), "{}", image.describe());
        let later = hour(3) + 10 * MINUTE;
        let mut bench = start(copy.path(), later, &sink).unwrap();
        assert_eq!(bench.flush(later + MINUTE), Closed::Done);
        drop(bench);
        repaired(copy.path(), image.describe());
    }
    assert!(seen.len() > 2, "{}", seen.len());
    assert!(sink.listed().is_empty(), "{:?}", sink.listed());
    // An older month, whose file ends with the one mark of a day.
    let root = tempfile::tempdir().unwrap();
    let other = LATE_DAY - DAY_MS + 9 * HOUR_MS;
    let mut bench = Bench::fresh(root.path(), other + MINUTE);
    bench.rows(asked(other + 5 * MINUTE, 2), OneIn::EVERY);
    bench.flush(other + HOUR_MS + MINUTE);
    bench.rows(asked(DAY + 5 * MINUTE, 2), OneIn::EVERY);
    bench.flush(DAY + HOUR_MS + MINUTE);
    drop(bench);
    append(root.path(), (2026, 11), &[Body::Mark(Mark::Day(LATE_DAY))]);
    let november = read(root.path(), (2026, 11));
    assert_eq!(november.valid_frames().last().unwrap().1, Kind::Mark);
    assert_eq!(marks_of(&november), (0, 1));
    zero_tail(root.path(), NOVEMBER, 8);
    let old = bytes_of(root.path(), NOVEMBER).unwrap();
    let sink = Damaged::new();
    for (n, now) in [DAY + 2 * HOUR_MS, DAY + 3 * HOUR_MS]
        .into_iter()
        .enumerate()
    {
        let mut bench = start(root.path(), now, &sink).unwrap();
        bench.rows(asked(now + MINUTE, 1), OneIn::EVERY);
        bench.flush(now + HOUR_MS);
        drop(bench);
        assert_eq!(
            bytes_of(root.path(), NOVEMBER),
            Some(old.clone()),
            "start {n}"
        );
        assert!(read(root.path(), (2026, 11)).torn);
        assert!(day_not_exact(root.path(), LATE_DAY), "start {n}");
    }
    assert!(sink.listed().is_empty(), "{:?}", sink.listed());
}

/// The size of the month file at `path` below the store under `root`.
fn size_of(root: &Path, path: &str) -> usize {
    bytes_of(root, path).unwrap().len()
}

/// Two hundred rounds on the month file of the clock: a start, which counts again the hour whose
/// seal was torn, a close that opens the file and repairs it, a seal of the next hour, and then
/// the tear of the last frame in half. After each repair the file holds one mark of the month and
/// no mark of a day, one seal that is not early for each hour, one daily lists frame for each
/// day, and only its valid frames. A file with two marks of the month, as a bug of an earlier
/// build can leave it, keeps one through its repair. Breaks: write the mark of the month at the
/// end of a repair also where the file kept one; copy a seal twice in a repair.
#[test]
fn many_torn_appends_of_one_month_file_keep_one_mark_of_the_month() {
    let root = tempfile::tempdir().unwrap();
    let hour = |n: i64| DAY + n * HOUR_MS;
    drop(Bench::fresh(root.path(), hour(1) + MINUTE));
    for round in 1..=200 {
        let now = hour(round) + 10 * MINUTE;
        let mut bench = start(root.path(), now, &Damaged::new()).unwrap();
        bench.rows(asked(now + MINUTE, 1), OneIn::EVERY);
        assert_eq!(bench.flush(hour(round + 1) + MINUTE), Closed::Done);
        drop(bench);
        let read = read(root.path(), (2026, 12));
        assert!(!read.torn && !read.damaged, "round {round}");
        let total: usize = read.valid_frames().map(|(bytes, _)| bytes.len()).sum();
        assert_eq!(size_of(root.path(), DECEMBER), total, "round {round}");
        // One seal that is not early for each hour with a question, and one daily lists frame
        // for each day: a repair copies no frame twice.
        let hours: Vec<i64> = read
            .seals
            .iter()
            .filter(|(_, seal)| !seal.early && seal.counters.queries > 0)
            .map(|(_, seal)| seal.hour)
            .collect();
        let want: Vec<i64> = (1..=round).map(hour).collect();
        assert_eq!(hours, want, "round {round}");
        let days: Vec<i64> = read.daily.iter().map(|daily| daily.day).collect();
        assert!(
            days.windows(2).all(|two| two[0] < two[1]),
            "round {round}: {days:?}"
        );
        if round > 1 {
            assert_eq!(marks_of(&read), (1, 0), "round {round}");
        }
        // The tear of the last frame in half: the seal, or the daily lists after it at the end
        // of a day.
        let len = read.valid_frames().last().unwrap().0.len();
        let bytes = bytes_of(root.path(), DECEMBER).unwrap();
        put(root.path(), DECEMBER, &bytes[..total - len / 2]);
    }
    // Two marks of the month, and a torn tail after them.
    let root = tempfile::tempdir().unwrap();
    let mut bench = Bench::fresh(root.path(), hour(2) + MINUTE);
    bench.rows(asked(hour(2) + 5 * MINUTE, 2), OneIn::EVERY);
    bench.flush(hour(3) + MINUTE);
    drop(bench);
    let month = Mark::Month {
        year: 2026,
        month: 12,
    };
    append(
        root.path(),
        (2026, 12),
        &[
            Body::Mark(month),
            Body::Mark(month),
            Body::Mark(Mark::Day(DAY)),
        ],
    );
    assert_eq!(marks_of(&read(root.path(), (2026, 12))), (2, 1));
    zero_tail(root.path(), DECEMBER, 8);
    let now = hour(3) + 10 * MINUTE;
    let mut bench = start(root.path(), now, &Damaged::new()).unwrap();
    bench.rows(asked(now + MINUTE, 1), OneIn::EVERY);
    assert_eq!(bench.flush(hour(4) + MINUTE), Closed::Done);
    let read = read(root.path(), (2026, 12));
    assert!(!read.torn);
    assert_eq!(marks_of(&read), (1, 0));
}

/// The half H of memory mode that is near the bound of the month files under `root`: the room
/// that they take now, the reserve R' over the file of December grown by one page, and 2 pages.
/// A close that repairs the torn file and seals one hour fits in it, while the repair keeps the
/// file within its torn size.
fn near_bound(root: &Path) -> u64 {
    let tree = tree(root);
    let page = tree.block_size().unwrap();
    let room = MonthRoom::new(u64::MAX, page);
    let measure = room.measure(&tree).unwrap();
    let len = measure.files.get(&(2026, 12)).map_or(0, |sizes| sizes.len);
    measure.used + room.reserve(&[len + page], true) + 2 * page
}

/// The checks of the month file of December after a close in memory mode with the half `half`:
/// the account holds U and the reserve within the half, and the file holds no mark of a day. It
/// holds one mark of the month, within the share of a mark, or none where it was never
/// `repaired`. Its size is its valid frames, within the bound of the days from [`DAY`] to `end`.
fn within_bound(
    bench: &Bench,
    root: &Path,
    (half, end): (u64, i64),
    repaired: bool,
    what: &str,
) -> MonthRead {
    let read = read(root, (2026, 12));
    assert!(!read.torn && !read.damaged, "{what}");
    let total: usize = read.valid_frames().map(|(bytes, _)| bytes.len()).sum();
    let size = size_of(root, DECEMBER);
    assert_eq!(size, total, "{what}");
    let days = usize::try_from((end - DAY) / DAY_MS + 1).unwrap();
    assert!(
        size <= days * DAY_ROLLUP_BYTES,
        "{what}: {size} in {days} days"
    );
    let room = bench.rollups.room.clone().unwrap();
    let used = room.measure(&bench.log.tree).unwrap().used;
    let reserve = room.reserve(&[u64::try_from(size).unwrap()], true);
    assert!(
        used + reserve <= half,
        "{what}: {used} + {reserve} past {half}"
    );
    let month = Body::Mark(Mark::Month {
        year: 2026,
        month: 12,
    });
    let mark = frame::write(0, &month).unwrap().len();
    assert!(
        u64::try_from(mark).unwrap() <= super::room::MARK_BYTES,
        "{mark}"
    );
    let marks: Vec<usize> = places_of(&read, Kind::Mark)
        .into_iter()
        .map(|(_, len)| len)
        .collect();
    let want = if repaired { vec![mark] } else { Vec::new() };
    assert_eq!(marks, want, "{what}");
    assert_eq!(marks_of(&read), (marks.len(), 0), "{what}");
    read
}

/// D18 in memory mode: two hundred rounds on the month file of the clock, as in the test of the
/// disk, in a store whose half is near its bound before each close that repairs the file. Each
/// close ends, as no repair grows the file past what the room holds. After each round the file
/// holds one mark of the month and no mark of a day, its size is its valid frames within the bound
/// of its days, and the account stays within the half. A file with two marks of the month keeps
/// one through its repair, near the bound too. Break: in memory mode, an open of a month file
/// takes the mark of its month first also where the file holds frames.
#[test]
fn many_torn_appends_of_one_month_file_in_memory_near_its_bound_keep_one_mark() {
    let root = crate::flow::testing::scratch();
    let hour = |n: i64| DAY + n * HOUR_MS;
    drop(Bench::in_memory(
        root.path(),
        hour(1) + MINUTE,
        400,
        u64::MAX,
    ));
    for round in 1..=200 {
        let now = hour(round) + 10 * MINUTE;
        let half = near_bound(root.path());
        let (mut bench, _) = Bench::in_memory(root.path(), now, 400, half);
        bench.rows(asked(now + MINUTE, 1), OneIn::EVERY);
        assert_eq!(
            bench.flush(hour(round + 1) + MINUTE),
            Closed::Done,
            "round {round}"
        );
        assert_eq!(bench.rollups.lists_dropped(), 0, "round {round}");
        let what = format!("round {round}");
        let read = within_bound(
            &bench,
            root.path(),
            (half, hour(round + 1)),
            round > 1,
            &what,
        );
        drop(bench);
        let hours: Vec<i64> = read
            .seals
            .iter()
            .filter(|(_, seal)| !seal.early && seal.counters.queries > 0)
            .map(|(_, seal)| seal.hour)
            .collect();
        let want: Vec<i64> = (1..=round).map(hour).collect();
        assert_eq!(hours, want, "{what}");
        // The tear of the last frame in half.
        let total = size_of(root.path(), DECEMBER);
        let len = read.valid_frames().last().unwrap().0.len();
        let bytes = bytes_of(root.path(), DECEMBER).unwrap();
        put(root.path(), DECEMBER, &bytes[..total - len / 2]);
    }
    // Two marks of the month, and a torn tail after them.
    let root = crate::flow::testing::scratch();
    let (mut bench, _) = Bench::in_memory(root.path(), hour(2) + MINUTE, 400, u64::MAX);
    bench.rows(asked(hour(2) + 5 * MINUTE, 2), OneIn::EVERY);
    assert_eq!(bench.flush(hour(3) + MINUTE), Closed::Done);
    drop(bench);
    let month = Mark::Month {
        year: 2026,
        month: 12,
    };
    append(
        root.path(),
        (2026, 12),
        &[
            Body::Mark(month),
            Body::Mark(month),
            Body::Mark(Mark::Day(DAY)),
        ],
    );
    assert_eq!(marks_of(&read(root.path(), (2026, 12))), (2, 1));
    zero_tail(root.path(), DECEMBER, 8);
    let now = hour(3) + 10 * MINUTE;
    let half = near_bound(root.path());
    let (mut bench, _) = Bench::in_memory(root.path(), now, 400, half);
    bench.rows(asked(now + MINUTE, 1), OneIn::EVERY);
    assert_eq!(bench.flush(hour(4) + MINUTE), Closed::Done);
    within_bound(&bench, root.path(), (half, hour(4)), true, "two marks");
}
