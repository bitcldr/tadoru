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
            if kind == files::Entry::Folder {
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
        assert!(gaps >= 1, "no gap in {}", image.describe());
        drop(log);
        count += 1;
    });
    assert!(count > 10, "{count} images");
}

/// The crash images of the start itself, from the files that `setup` writes: a second start on
/// each, with the same seal, keeps the rows and passes `check`.
fn images_of_a_start(
    setup: impl FnOnce(&std::path::Path, &Tree),
    covered: Option<crate::frame::Position>,
    check: &mut dyn FnMut(&Image, &Tree, &Log),
) -> usize {
    let root = tempfile::tempdir().unwrap();
    {
        let tree = Tree::make(root.path(), "telemetry", free()).unwrap();
        setup(root.path(), &tree);
    }
    let recorder = Recorder::attach(root.path());
    let tree = Tree::make(root.path(), "telemetry", free()).unwrap();
    let from = recorder.mark();
    drop(begin(&tree, DAY + HOUR, covered));
    let mut count = 0;
    recorder.each_image(from, &mut |image: &Image| {
        let copy = tempfile::tempdir().unwrap();
        image.write_to(copy.path()).unwrap();
        let tree = Tree::make(copy.path(), "telemetry", free()).unwrap();
        let log = begin(&tree, DAY + 2 * HOUR, covered);
        check(image, &tree, &log);
        count += 1;
    });
    count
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
            let torn = gaps(tree)
                .iter()
                .filter(|gap| gap.cause == GapCause::Torn)
                .count();
            assert!(torn >= 1, "no gap of the torn tail in {}", image.describe());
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
            let lost = gaps(tree)
                .iter()
                .filter(|gap| gap.cause == GapCause::Lost)
                .count();
            assert_eq!(lost, 1, "{}", image.describe());
        },
    );
    assert!(count > 10, "{count} images");
}
