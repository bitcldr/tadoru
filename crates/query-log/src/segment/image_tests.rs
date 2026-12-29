//! The crash images of the segment: each tree that a cut of the power can leave after the appends,
//! the seal, the first segment of a year, the removal of a day, a month and a year folder, and the
//! repair of a start itself. The start runs on each image, twice. It gives each synced row once,
//! and no row that was never appended. It reads no frame that is not valid, and the next prune
//! removes each folder left empty.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeSet;
use std::sync::Arc;

use super::newest_tests::gaps;
use super::start_tests::{append_raw, begin, ids};
use super::tests::{DAY, HOUR, free, opened, out, rows};
use super::*;
use crate::durable::Tree;
use crate::durable::hooks::Recorder;
use crate::durable::images::Image;
use crate::frame::{self, GapCause, Kind};

/// What a run promises: from each mark of the recorder on, the rows that a sync covered.
struct Promises {
    synced: Vec<(usize, BTreeSet<u64>)>,
    appended: BTreeSet<u64>,
}

impl Promises {
    fn new() -> Self {
        Self {
            synced: Vec::new(),
            appended: BTreeSet::new(),
        }
    }

    fn appended(&mut self, first: u64, count: u64) {
        self.appended.extend(first..first + count);
    }

    /// Every row appended so far is synced from the current mark of `recorder` on.
    fn synced(&mut self, recorder: &Recorder) {
        self.synced.push((recorder.mark(), self.appended.clone()));
    }

    fn at(&self, cut: usize) -> BTreeSet<u64> {
        self.synced
            .iter()
            .filter(|(mark, _)| *mark <= cut)
            .flat_map(|(_, ids)| ids.iter().copied())
            .collect()
    }
}

/// The folders of `log/` of `tree` that hold no entry and are not on the path of `open`.
fn empty_folders(tree: &Tree, open: Place) -> Vec<String> {
    let mut empty = Vec::new();
    let mut stack = vec!["log".to_owned()];
    while let Some(folder) = stack.pop() {
        let listed = files::list(tree, &folder).unwrap();
        if listed.is_empty() && folder != "log" && !open.on_path(&folder) {
            empty.push(folder.clone());
        }
        for (name, kind) in listed {
            if kind == files::FolderEntry::Folder {
                stack.push(format!("{folder}/{name}"));
            }
        }
    }
    empty
}

/// Start the log on each image of `recorder` from `from`, twice, and check what `promises` holds.
/// The count of images.
fn start_on_each(recorder: &Recorder, from: usize, now: i64, promises: &Promises) -> usize {
    start_on_each_then(recorder, from, now, promises, &mut |_, _| {})
}

/// [`start_on_each`], with `first` to check the log of the first start on each image too.
fn start_on_each_then(
    recorder: &Recorder,
    from: usize,
    now: i64,
    promises: &Promises,
    first: &mut dyn FnMut(&Image, &Log),
) -> usize {
    let mut count = 0;
    recorder.each_image(from, &mut |image: &Image| {
        let copy = tempfile::tempdir().unwrap();
        image.write_to(copy.path()).unwrap();
        let tree = Tree::make(copy.path(), "telemetry", free()).unwrap();
        let log = begin(&tree, now, None);
        first(image, &log);
        let found = ids(&tree);
        let synced = promises.at(image.cut);
        assert!(
            synced.is_subset(&found),
            "a synced row went: {:?} of {:?}, in {}",
            synced.difference(&found).collect::<Vec<_>>(),
            synced,
            image.describe()
        );
        assert!(
            found.is_subset(&promises.appended),
            "rows that were never appended: {:?}, in {}",
            found.difference(&promises.appended).collect::<Vec<_>>(),
            image.describe()
        );
        drop(log);
        let again = begin(&tree, now, None);
        assert_eq!(
            ids(&tree),
            found,
            "the second start, in {}",
            image.describe()
        );
        assert_eq!(again.report.cut, [], "{}", image.describe());
        assert_eq!(again.report.gaps, [], "{}", image.describe());
        remove_empty_folders(&tree, &out(&tree), Some(again.open.place())).unwrap();
        assert_eq!(
            empty_folders(&tree, again.open.place()),
            [] as [String; 0],
            "{}",
            image.describe()
        );
        count += 1;
    });
    count
}

fn recorded() -> (tempfile::TempDir, Arc<Recorder>, Tree) {
    super::tests::store()
}

#[test]
fn each_image_of_the_appends_keeps_each_synced_row_once() {
    let (_root, recorder, tree) = recorded();
    let from = recorder.mark();
    let mut promises = Promises::new();
    let mut segment = opened(&tree, DAY, 1);
    for (first, count, sync) in [(1, 3, true), (4, 2, false), (6, 2, true), (8, 1, false)] {
        segment.append(&rows(first, count, DAY)).unwrap();
        promises.appended(first, count);
        if sync {
            segment.sync().unwrap();
            promises.synced(&recorder);
        }
    }
    let count = start_on_each(&recorder, from, DAY + HOUR, &promises);
    assert!(count > 100, "{count} images");
}

#[test]
fn each_image_of_the_seal_keeps_each_synced_row_once_and_its_trailer_names_valid_frames() {
    let (_root, recorder, tree) = recorded();
    let mut promises = Promises::new();
    let mut segment = opened(&tree, DAY, 1);
    segment.append(&rows(1, 3, DAY)).unwrap();
    promises.appended(1, 3);
    segment.sync().unwrap();
    promises.synced(&recorder);
    let from = recorder.mark();
    segment.append(&rows(4, 2, DAY)).unwrap();
    promises.appended(4, 2);
    let frames_end = segment.written_end as usize;
    segment.seal(Rule::Size).unwrap();
    // The seal syncs the frames before its trailer.
    let steps: Vec<String> = recorder.lines(from)[..2]
        .iter()
        .map(|line| line.split(' ').next().unwrap().to_owned())
        .collect();
    assert_eq!(steps, ["write", "fdatasync"]);
    let synced = from + 2;
    promises.synced.push((synced, promises.appended.clone()));
    // Once the frames are synced, the bytes after them are the trailer. Where those bytes name
    // a trailer part, or are gone, the first start writes no gap and counts no damage. Where a
    // cut lost the first bytes of the trailer, nothing tells them from a torn frame of rows.
    let mut quiet = 0;
    let first = &mut |image: &Image, log: &Log| {
        let file = image
            .file("telemetry/log/2026/12/03/001.seg")
            .unwrap_or_default();
        let tail = file.get(frames_end..).unwrap_or_default();
        let part = tail.len() >= 6
            && tail[..4] == *b"TQL1"
            && tail[4..6] == Kind::TrailerPart.code().to_le_bytes();
        if image.cut >= synced && (tail.is_empty() || part) {
            assert_eq!(log.report.gaps, [], "{}", image.describe());
            assert_eq!(log.report.damaged, [], "{}", image.describe());
            quiet += 1;
        }
    };
    let count = start_on_each_then(&recorder, from, DAY + HOUR, &promises, first);
    assert!(count > 50, "{count} images");
    assert!(quiet > 20, "{quiet} images of the trailer");
}

#[test]
fn each_image_of_the_first_segment_of_a_year_keeps_its_synced_rows_and_leaves_no_empty_folder() {
    let (_root, recorder, tree) = recorded();
    let new_year = DAY + 29 * 24 * HOUR;
    let mut old = opened(&tree, DAY, 1);
    old.append(&rows(1, 2, DAY)).unwrap();
    old.seal(Rule::Day).unwrap();
    let mut promises = Promises::new();
    promises.appended(1, 2);
    promises.synced(&recorder);
    let from = recorder.mark();
    let mut segment = opened(&tree, new_year, 2);
    assert_eq!(segment.place().path(), "log/2027/01/01/001.seg");
    segment.append(&rows(3, 2, new_year)).unwrap();
    promises.appended(3, 2);
    segment.sync().unwrap();
    promises.synced(&recorder);
    let count = start_on_each(&recorder, from, new_year + HOUR, &promises);
    assert!(count > 20, "{count} images");
}

#[test]
fn each_image_of_the_removal_of_a_year_keeps_the_rows_of_the_other_segments() {
    let (_root, recorder, tree) = recorded();
    let last_year = DAY - 365 * 24 * HOUR;
    let mut old = opened(&tree, last_year, 1);
    old.append(&rows(1, 2, last_year)).unwrap();
    let old = old.seal(Rule::Day).unwrap();
    let mut open = opened(&tree, DAY, 2);
    open.append(&rows(3, 2, DAY)).unwrap();
    open.sync().unwrap();
    let from = recorder.mark();
    remove_segment(&tree, &out(&tree), old.place, Some(open.place())).unwrap();
    let mut whole = 0;
    recorder.each_image(from, &mut |image: &Image| {
        let copy = tempfile::tempdir().unwrap();
        image.write_to(copy.path()).unwrap();
        let tree = Tree::make(copy.path(), "telemetry", free()).unwrap();
        let log = begin(&tree, DAY + HOUR, None);
        let found = ids(&tree);
        // The rows of the old segment are all there, or none: a delete never takes a part.
        assert!(
            found == (1..5).collect() || found == (3..5).collect(),
            "{found:?} in {}",
            image.describe()
        );
        whole += usize::from(found.len() == 4);
        remove_empty_folders(&tree, &out(&tree), Some(log.open.place())).unwrap();
        let empty = empty_folders(&tree, log.open.place());
        assert_eq!(empty, [] as [String; 0], "{}", image.describe());
    });
    assert!(whole > 0);
}

#[test]
fn each_image_of_the_repair_of_a_torn_tail_keeps_the_tail_or_the_gap_and_each_synced_row() {
    let root = tempfile::tempdir().unwrap();
    {
        let tree = Tree::make(root.path(), "telemetry", free()).unwrap();
        let mut segment = opened(&tree, DAY, 1);
        segment.append(&rows(1, 3, DAY)).unwrap();
        segment.sync().unwrap();
    }
    let torn = frame::write(2, &rows(4, 2, DAY)).unwrap();
    append_raw(
        root.path(),
        "log/2026/12/03/001.seg",
        &torn[..torn.len() / 2],
    );
    let recorder = Recorder::attach(root.path());
    let tree = Tree::make(root.path(), "telemetry", free()).unwrap();
    let from = recorder.mark();
    let log = begin(&tree, DAY + HOUR, None);
    assert_eq!(
        log.report.gaps.first().map(|gap| gap.cause),
        Some(GapCause::Torn)
    );
    drop(log);
    let mut count = 0;
    recorder.each_image(from, &mut |image: &Image| {
        let copy = tempfile::tempdir().unwrap();
        image.write_to(copy.path()).unwrap();
        let tree = Tree::make(copy.path(), "telemetry", free()).unwrap();
        let log = begin(&tree, DAY + 2 * HOUR, None);
        assert_eq!(ids(&tree), (1..=3).collect(), "{}", image.describe());
        // A gap of the torn tail is in the file, whichever start wrote it, and the file ends at a
        // whole frame.
        let reading = read::Reading::open(&tree, "log/2026/12/03/001.seg")
            .unwrap()
            .unwrap();
        let scan = read::scan(&reading.all().unwrap());
        assert_eq!(scan.end, read::End::File, "{}", image.describe());
        let gaps = scan
            .entries
            .iter()
            .filter(|entry| entry.kind == Kind::Gap)
            .count();
        assert_eq!(gaps, 1, "{}", image.describe());
        drop(log);
        count += 1;
    });
    assert!(count > 10, "{count} images");
}

/// A start of the log in a test of its crash images: its clock, and whether a backup holds the
/// lock of the rewrites.
#[derive(Clone, Copy)]
struct Run {
    now: i64,
    held: bool,
}

/// A start at `now`, with the lock free.
const fn at(now: i64) -> Run {
    Run { now, held: false }
}

/// A start at `now`, while a backup holds the lock.
const fn held_at(now: i64) -> Run {
    Run { now, held: true }
}

/// The tree of `root` for `run`.
fn tree_for(root: &std::path::Path, run: Run) -> Tree {
    let lock = match run.held {
        true => super::tests::held(),
        false => free(),
    };
    Tree::make(root, "telemetry", lock).unwrap()
}

/// The crash images of the start itself, from the files that `setup` writes: a second start on
/// each, with the same seal, keeps the rows and passes `check`.
fn images_of_a_start(
    setup: impl FnOnce(&std::path::Path, &Tree),
    covered: Option<crate::frame::Position>,
    check: &mut dyn FnMut(&Image, &Tree, &Log),
) -> usize {
    images_of_starts(
        setup,
        covered,
        at(DAY + HOUR),
        &[at(DAY + 2 * HOUR)],
        &mut |image, tree, log, _| check(image, tree, log),
    )
}

/// The crash images of the start `first` on the files that `setup` writes, each followed by the
/// starts `then` in their order, with the same seal. `check` runs after each of them, with its
/// place in `then`. An image that a start cannot tell from one before it counts, and runs no start.
/// The count of images.
fn images_of_starts(
    setup: impl FnOnce(&std::path::Path, &Tree),
    covered: Option<crate::frame::Position>,
    first: Run,
    then: &[Run],
    check: &mut dyn FnMut(&Image, &Tree, &Log, usize),
) -> usize {
    record_of_a_start(setup, covered, first, &mut |image| {
        start_again(image, covered, then, check);
    })
}

/// Record the start `first` on the files that `setup` writes, and give `visit` each crash image that
/// a start can tell from the ones before it. The count of all the images.
fn record_of_a_start(
    setup: impl FnOnce(&std::path::Path, &Tree),
    covered: Option<crate::frame::Position>,
    first: Run,
    visit: &mut dyn FnMut(&Image),
) -> usize {
    let root = tempfile::tempdir().unwrap();
    {
        let tree = Tree::make(root.path(), "telemetry", free()).unwrap();
        setup(root.path(), &tree);
    }
    let recorder = Recorder::attach(root.path());
    let tree = tree_for(root.path(), first);
    let from = recorder.mark();
    drop(begin(&tree, first.now, covered));
    let mut count = 0;
    let mut seen = BTreeSet::new();
    recorder.each_image(from, &mut |image: &Image| {
        count += 1;
        if seen.insert(image.as_a_start_reads()) {
            visit(image);
        }
    });
    count
}

/// The starts `then` on `image` in their order, with `check` after each of them.
fn start_again(
    image: &Image,
    covered: Option<crate::frame::Position>,
    then: &[Run],
    check: &mut dyn FnMut(&Image, &Tree, &Log, usize),
) {
    let copy = tempfile::tempdir().unwrap();
    image.write_to(copy.path()).unwrap();
    for (n, run) in then.iter().enumerate() {
        let tree = tree_for(copy.path(), *run);
        let log = begin(&tree, run.now, covered);
        check(image, &tree, &log, n);
    }
}

/// The count of the gaps of `cause` in `tree`.
fn count(tree: &Tree, cause: GapCause) -> usize {
    gaps(tree).iter().filter(|gap| gap.cause == cause).count()
}

/// The count of the gaps of a torn tail in `tree` whose last row is at `last`: the gaps of one
/// tear. A cut that tears a gap frame itself leaves a torn tail of its own, whose gap starts at
/// another time.
fn torn_from(tree: &Tree, last: i64) -> usize {
    gaps(tree)
        .iter()
        .filter(|gap| gap.cause == GapCause::Torn && gap.from_at == last)
        .count()
}

/// No gap of a lost seal is in `tree` twice: no two start at one time.
fn no_gap_twice(tree: &Tree, image: &Image) {
    let mut seen = BTreeSet::new();
    for gap in gaps(tree) {
        if gap.cause == GapCause::Lost {
            assert!(
                seen.insert(gap.from_at),
                "{gap:?} twice in {}",
                image.describe()
            );
        }
    }
}

/// The gaps of the one tear whose last row is at `last`, after the start `n` of an image. A gap
/// names no segment, so a start that a cut stopped after the gap and before the reseal that drops
/// the tail leaves a gap that the next start writes again: one or two. Once a start with the lock
/// free has run, the tail is gone, and no later start writes more, so the count of the first start
/// of the image, in `first`, holds.
fn torn_once_or_twice(tree: &Tree, last: i64, first: &mut usize, n: usize, image: &Image) {
    let count = torn_from(tree, last);
    assert!(
        (1..=2).contains(&count),
        "{count} gaps of the tear after start {n} in {}",
        image.describe()
    );
    match n {
        0 => *first = count,
        _ => assert_eq!(count, *first, "start {n} in {}", image.describe()),
    }
}

#[test]
fn each_image_of_the_seal_that_a_start_makes_keeps_the_rows() {
    let covered = Some(crate::frame::Position {
        segment: 1,
        frame: 1,
    });
    let count = images_of_a_start(
        |_, tree| {
            let mut segment = opened(tree, DAY - 24 * HOUR, 1);
            segment.append(&rows(1, 2, DAY - 24 * HOUR)).unwrap();
            segment.sync().unwrap();
        },
        covered,
        &mut |image, tree, log| {
            assert_eq!(ids(tree), (1..=2).collect(), "{}", image.describe());
            assert_eq!(log.report.gaps, [], "{}", image.describe());
        },
    );
    assert!(count > 10, "{count} images");
}

#[test]
fn each_image_of_a_gap_owed_to_the_next_segment_keeps_the_gap_where_the_tail_is_gone() {
    let covered = Some(crate::frame::Position {
        segment: 1,
        frame: 1,
    });
    let count = images_of_a_start(
        |root, tree| {
            let mut segment = opened(tree, DAY, 1);
            segment.append(&rows(1, 2, DAY)).unwrap();
            while segment.append(&super::tests::gap(DAY)).is_ok() {}
            segment.sync().unwrap();
            drop(segment);
            let torn = frame::write(5_000, &rows(3, 2, DAY)).unwrap();
            append_raw(root, "log/2026/12/03/001.seg", &torn[..40]);
        },
        covered,
        &mut |image, tree, _| {
            assert_eq!(ids(tree), (1..=2).collect(), "{}", image.describe());
            torn_once_or_twice(tree, DAY + 1_000, &mut 0, 0, image);
            no_gap_twice(tree, image);
        },
    );
    assert!(count > 10, "{count} images");
}

#[test]
fn each_image_of_a_reseal_by_form_two_keeps_the_rows() {
    let covered = Some(crate::frame::Position {
        segment: 2,
        frame: 0,
    });
    let count = images_of_a_start(
        |root, tree| {
            let mut old = opened(tree, DAY - 24 * HOUR, 1);
            old.append(&rows(1, 3, DAY - 24 * HOUR)).unwrap();
            old.sync().unwrap();
            drop(old);
            let torn = frame::write(2, &rows(4, 2, DAY)).unwrap();
            append_raw(root, "log/2026/12/02/001.seg", &torn[..30]);
            opened(tree, DAY, 2);
        },
        covered,
        &mut |image, tree, log| {
            assert_eq!(ids(tree), (1..=3).collect(), "{}", image.describe());
            assert_eq!(log.open.number(), 2, "{}", image.describe());
        },
    );
    assert!(count > 10, "{count} images");
}

#[test]
fn each_image_of_a_lost_gap_keeps_a_lost_gap() {
    let covered = Some(crate::frame::Position {
        segment: 1,
        frame: 5,
    });
    let count = images_of_a_start(
        |_, tree| {
            let mut old = opened(tree, DAY - 24 * HOUR, 1);
            old.append(&rows(1, 2, DAY - 24 * HOUR)).unwrap();
            old.seal(Rule::Day).unwrap();
        },
        covered,
        &mut |image, tree, _| {
            assert_eq!(ids(tree), (1..=2).collect(), "{}", image.describe());
            assert_eq!(count(tree, GapCause::Lost), 1, "{}", image.describe());
        },
    );
    assert!(count > 10, "{count} images");
}

/// The files of the round of tests below: segment 1 of `day`, with the rows 1 to 3 synced and a
/// torn frame of rows after them.
fn torn_segment(root: &std::path::Path, tree: &Tree, day: i64) {
    let mut segment = opened(tree, day, 1);
    segment.append(&rows(1, 3, day)).unwrap();
    segment.sync().unwrap();
    let path = segment.place().path();
    drop(segment);
    let torn = frame::write(2, &rows(4, 2, day)).unwrap();
    append_raw(root, &path, &torn[..torn.len() / 2]);
}

#[test]
fn each_image_of_a_torn_seal_keeps_its_torn_gap_though_its_segment_seals_on_the_next_day() {
    let mut first = 0;
    // The first start is on the next day: segment 2 opens with the gap of the tail of 1, and 1 is
    // sealed again. Each later start is on a day after: the segment that holds the gap seals, and
    // no later start writes the gap again once 1 holds no tail.
    let count = images_of_starts(
        |root, tree| torn_segment(root, tree, DAY),
        None,
        at(DAY + 25 * HOUR),
        &[at(DAY + 49 * HOUR), at(DAY + 73 * HOUR)],
        &mut |image, tree, _, n| {
            assert_eq!(ids(tree), (1..=3).collect(), "{n} {}", image.describe());
            torn_once_or_twice(tree, DAY + 2_000, &mut first, n, image);
            assert_eq!(count(tree, GapCause::Lost), 0, "{n} {}", image.describe());
            no_gap_twice(tree, image);
        },
    );
    assert!(count > 10, "{count} images");
}

#[test]
fn each_image_of_a_torn_seal_keeps_its_torn_gap_while_a_backup_holds_the_lock_across_two_starts() {
    let mut first = 0;
    // No start can seal a segment again while a backup holds the lock, so each torn tail stays.
    // The third start, with the lock free, seals each of them, and the fourth writes no gap.
    let count = images_of_starts(
        |root, tree| torn_segment(root, tree, DAY),
        None,
        held_at(DAY + 25 * HOUR),
        &[
            held_at(DAY + 49 * HOUR),
            at(DAY + 50 * HOUR),
            at(DAY + 51 * HOUR),
        ],
        &mut |image, tree, log, n| {
            assert_eq!(ids(tree), (1..=3).collect(), "{n} {}", image.describe());
            // Each start while the tail stands writes its gap: at most one for each of the
            // three starts that found it. Then the tail is gone, and no gap is added.
            let torn = torn_from(tree, DAY + 2_000);
            assert!(
                (1..=n.min(1) + 2).contains(&torn),
                "{torn} {n} {}",
                image.describe()
            );
            match n {
                1 => first = torn,
                2 => assert_eq!(torn, first, "{}", image.describe()),
                _ => {}
            }
            no_gap_twice(tree, image);
            if n == 1 {
                let shapes: Vec<Shape> = log
                    .segments
                    .iter()
                    .filter(|known| known.number.is_some())
                    .map(|known| known.shape)
                    .collect();
                assert!(
                    shapes.iter().all(|shape| *shape == Shape::Sealed),
                    "{shapes:?} in {}",
                    image.describe()
                );
            }
        },
    );
    assert!(count > 10, "{count} images");
}

#[test]
fn each_image_of_a_lost_gap_keeps_one_lost_gap_across_a_roll_of_its_segment() {
    // A seal covers frame 5 of segment 1, which ends at frame 1. The first start writes the gap
    // into segment 2. A start on the next day seals 2 and opens 3, and the start after it finds
    // the gap in 2.
    let covered = Some(crate::frame::Position {
        segment: 1,
        frame: 5,
    });
    let count = images_of_starts(
        |_, tree| {
            let mut old = opened(tree, DAY - 24 * HOUR, 1);
            old.append(&rows(1, 2, DAY - 24 * HOUR)).unwrap();
            old.seal(Rule::Day).unwrap();
        },
        covered,
        at(DAY + HOUR),
        &[at(DAY + 25 * HOUR), at(DAY + 26 * HOUR)],
        &mut |image, tree, _, n| {
            assert_eq!(ids(tree), (1..=2).collect(), "{n} {}", image.describe());
            assert_eq!(count(tree, GapCause::Lost), 1, "{n} {}", image.describe());
            no_gap_twice(tree, image);
        },
    );
    assert!(count > 10, "{count} images");
}

#[test]
fn each_image_of_a_seal_past_every_segment_keeps_one_lost_gap() {
    // After a restore, the seal covers segment 6, and the files hold segment 1 alone. A cut after
    // the head of segment 7 and before its gap leaves 1 and 7: segment 6 did not go by retention,
    // as 1 before it stands.
    let covered = Some(crate::frame::Position {
        segment: 6,
        frame: 0,
    });
    let count = images_of_starts(
        |_, tree| {
            let mut old = opened(tree, DAY - 24 * HOUR, 1);
            old.append(&rows(1, 2, DAY - 24 * HOUR)).unwrap();
            old.seal(Rule::Day).unwrap();
        },
        covered,
        at(DAY + HOUR),
        &[at(DAY + 2 * HOUR), at(DAY + 25 * HOUR), at(DAY + 26 * HOUR)],
        &mut |image, tree, log, n| {
            assert_eq!(ids(tree), (1..=2).collect(), "{n} {}", image.describe());
            assert_eq!(count(tree, GapCause::Lost), 1, "{n} {}", image.describe());
            no_gap_twice(tree, image);
            assert!(log.open.number() >= 7, "{n} {}", image.describe());
        },
    );
    assert!(count > 5, "{count} images");
}

#[test]
fn each_image_of_a_torn_tail_and_a_lost_seal_keeps_one_gap_of_each() {
    let mut first = 0;
    // Segment 1 holds frames 0 and 1 and a torn tail, and a seal covers its frame 5. The first
    // start runs while a backup holds the lock: segment 2 opens head first and takes both gaps,
    // and 1 waits for its reseal. A cut before both gaps, or between them, leaves 1 torn beside 2:
    // the next start counts 1 when it finds the frames that the seal covered and the log no
    // longer holds.
    let covered = Some(crate::frame::Position {
        segment: 1,
        frame: 5,
    });
    let count = images_of_starts(
        |root, tree| torn_segment(root, tree, DAY - 24 * HOUR),
        covered,
        held_at(DAY + HOUR),
        &[at(DAY + 2 * HOUR), at(DAY + 25 * HOUR)],
        &mut |image, tree, _, n| {
            assert_eq!(ids(tree), (1..=3).collect(), "{n} {}", image.describe());
            let last = DAY - 24 * HOUR + 2_000;
            torn_once_or_twice(tree, last, &mut first, n, image);
            assert_eq!(count(tree, GapCause::Lost), 1, "{n} {}", image.describe());
            no_gap_twice(tree, image);
        },
    );
    assert!(count > 10, "{count} images");
}

/// The images of a start.
struct Starts {
    images: Vec<Image>,
}

/// The images of a start that takes the appends of the newest segment again, but its index is full:
/// it is sealed, the next one takes the gap of the torn tail of segment 1, and only then is 1 sealed
/// again.
fn a_refused_gap() -> Starts {
    let mut images = Vec::new();
    let count = record_of_a_start(
        |root, tree| {
            torn_segment(root, tree, DAY - 24 * HOUR);
            let mut newest = opened(tree, DAY, 2);
            newest.append(&rows(10, 1, DAY)).unwrap();
            while newest.append(&super::tests::gap(DAY)).is_ok() {}
            newest.sync().unwrap();
        },
        None,
        at(DAY + HOUR),
        &mut |image| images.push(image.clone()),
    );
    assert!(count > 10, "{count} images");
    Starts { images }
}

/// Two starts on `image` of [`a_refused_gap`].
fn keeps_the_tail_or_the_gap(_: &Starts, image: &Image) {
    let mut first = 0;
    let then = [at(DAY + 2 * HOUR), at(DAY + 3 * HOUR)];
    start_again(image, None, &then, &mut |image, tree, _, n| {
        assert_eq!(ids(tree), [1, 2, 3, 10].into(), "{n} {}", image.describe());
        let last = DAY - 24 * HOUR + 2_000;
        torn_once_or_twice(tree, last, &mut first, n, image);
        no_gap_twice(tree, image);
    });
}

crate::shares::shares! {
    each_image_of_a_torn_tail_whose_gap_the_open_segment_refuses_keeps_the_tail_or_the_gap: Starts = a_refused_gap(), keeps_the_tail_or_the_gap;
    share_1 share_2 share_3 share_4 share_5 share_6
}

#[test]
fn each_image_of_a_seal_past_an_empty_log_keeps_one_lost_gap() {
    // After a restore, the seal covers segment 6, and `log/` holds nothing. The segment that owes
    // the gap is written whole before it has its name, so no image holds its head without its gap.
    let covered = Some(crate::frame::Position {
        segment: 6,
        frame: 0,
    });
    let count = images_of_starts(
        |_, _| {},
        covered,
        at(DAY + HOUR),
        &[at(DAY + 2 * HOUR), at(DAY + 25 * HOUR)],
        &mut |image, tree, log, n| {
            assert_eq!(ids(tree), BTreeSet::new(), "{n} {}", image.describe());
            assert_eq!(count(tree, GapCause::Lost), 1, "{n} {}", image.describe());
            assert!(log.open.number() >= 7, "{n} {}", image.describe());
        },
    );
    assert!(count > 5, "{count} images");
}

#[test]
fn each_image_of_a_seal_past_a_log_of_a_file_with_no_head_keeps_one_lost_gap() {
    let covered = Some(crate::frame::Position {
        segment: 6,
        frame: 0,
    });
    let count = images_of_starts(
        |root, _| {
            let day = root.join("telemetry/log/2026/12/03");
            std::fs::create_dir_all(&day).unwrap();
            std::fs::write(day.join("001.seg"), [9; 4096]).unwrap();
        },
        covered,
        at(DAY + HOUR),
        &[at(DAY + 2 * HOUR), at(DAY + 25 * HOUR)],
        &mut |image, tree, _, n| {
            assert_eq!(count(tree, GapCause::Lost), 1, "{n} {}", image.describe());
            // The file with no frame moved into `set-aside/` with its bytes, under one name.
            let aside: Vec<Vec<u8>> = std::fs::read_dir(tree.path().join("set-aside"))
                .unwrap()
                .map(|entry| std::fs::read(entry.unwrap().path()).unwrap())
                .collect();
            assert_eq!(aside, [vec![9; 4096]], "{n} {}", image.describe());
        },
    );
    assert!(count > 5, "{count} images");
}

#[test]
fn each_image_of_the_set_aside_of_the_only_file_keeps_the_evidence_of_the_log_before_it() {
    // No seal covers a position, and the one file of the log holds no valid frame. The start moves
    // it into `set-aside/` before its new head. A cut between the two leaves no file in `log/`, and
    // the next start still knows that the log held a segment: its head names no empty log, and its
    // number passes the one that the file took.
    let count = images_of_starts(
        |root, _| {
            let day = root.join("telemetry/log/2026/12/03");
            std::fs::create_dir_all(&day).unwrap();
            std::fs::write(day.join("001.seg"), [9; 4096]).unwrap();
        },
        None,
        at(DAY + HOUR),
        &[at(DAY + 2 * HOUR), at(DAY + 3 * HOUR)],
        &mut |image, _, log, n| {
            let at = format!("{n} {}", image.describe());
            assert_ne!(log.open.bound(), frame::HeadBound::Empty, "{at}");
            assert!(log.open.number() >= 2, "{at}");
        },
    );
    assert!(count > 5, "{count} images");
}
