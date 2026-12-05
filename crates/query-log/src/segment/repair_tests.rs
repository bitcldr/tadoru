//! The repair of the open segment after a write or a sync that failed: a short write is cut back
//! and written again, a sync that failed is cut back to the last sync and its frames are written
//! again from memory, and a cut or a second sync that fails leaves the segment taking no write. The
//! crash images of each repair keep each synced row, once, in one file.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeSet;

use rustix::io::Errno;

use super::start_tests::begin;
use super::tests::{DAY, HOUR, free, opened, rows, store};
use super::*;
use crate::durable::{Step, Tree};
use crate::flow::testing::frames;

const PATH: &str = "telemetry/log/2026/12/03/001.seg";

/// Each crash image from `from` on: the ids that each start finds, each once, hold every id that a
/// sync covered by the cut, and no id that was never appended. The count of images.
fn each_image_keeps(
    recorder: &crate::durable::hooks::Recorder,
    from: usize,
    synced: &[(usize, BTreeSet<u64>)],
    appended: &BTreeSet<u64>,
) -> usize {
    let mut count = 0;
    recorder.each_image(from, &mut |image| {
        let copy = tempfile::tempdir().unwrap();
        image.write_to(copy.path()).unwrap();
        let tree = Tree::make(copy.path(), "telemetry", free()).unwrap();
        drop(begin(&tree, DAY + HOUR, None));
        let found: Vec<u64> = frames(&copy.path().join("telemetry"))
            .into_iter()
            .flat_map(|(_, frames)| frames)
            .flat_map(|frame| frame.ids)
            .collect();
        let set: BTreeSet<u64> = found.iter().copied().collect();
        assert_eq!(
            set.len(),
            found.len(),
            "a row twice: {found:?}, in {}",
            image.describe()
        );
        let promised: BTreeSet<u64> = synced
            .iter()
            .filter(|(mark, _)| *mark <= image.cut)
            .flat_map(|(_, ids)| ids.iter().copied())
            .collect();
        assert!(
            promised.is_subset(&set),
            "a synced row went: {promised:?} of {set:?}, in {}",
            image.describe()
        );
        assert!(set.is_subset(appended), "{set:?}, in {}", image.describe());
        count += 1;
    });
    count
}

#[test]
fn a_short_write_is_cut_back_and_the_frame_goes_again() {
    let (_root, recorder, tree) = store();
    let mut segment = opened(&tree, DAY, 1);
    segment.append(&rows(1, 3, DAY)).unwrap();
    segment.sync().unwrap();
    let end = segment.written_end;
    let from = recorder.mark();
    let synced = vec![(from, (1..=3).collect::<BTreeSet<u64>>())];
    recorder.short(PATH, 40);
    let refused = segment.append(&rows(4, 3, DAY));
    assert!(
        matches!(refused, Err(AppendError::Segment(_))),
        "{refused:?}"
    );
    segment.repair().unwrap();
    assert_eq!(segment.written_end, end);
    assert_eq!(std::fs::metadata(segment.file.path()).unwrap().len(), end);
    let lines = recorder.lines(from);
    assert!(
        lines.contains(&format!("ftruncate {PATH} {end}")),
        "{lines:#?}"
    );
    segment.append(&rows(4, 3, DAY)).unwrap();
    segment.sync().unwrap();
    let mut synced = synced;
    synced.push((recorder.mark(), (1..=6).collect()));
    let appended = (1..=6).collect();
    assert!(each_image_keeps(&recorder, from, &synced, &appended) > 4);
}

#[test]
fn a_failed_sync_writes_the_frames_since_the_last_sync_again() {
    let (_root, recorder, tree) = store();
    let mut segment = opened(&tree, DAY, 1);
    segment.append(&rows(1, 3, DAY)).unwrap();
    segment.sync().unwrap();
    let durable = segment.durable_end();
    let from = recorder.mark();
    segment.append(&rows(4, 2, DAY)).unwrap();
    segment.append(&rows(6, 2, DAY)).unwrap();
    assert_eq!(
        segment.unsynced_bytes() as u64,
        segment.written_end - durable
    );
    recorder.fail(Step::SyncData, PATH, Errno::IO);
    assert!(segment.sync().is_err());
    segment.repair().unwrap();
    assert_eq!(segment.durable_end(), segment.written_end);
    assert_eq!(segment.unsynced_bytes(), 0);
    let lines = recorder.lines(from);
    let cut = format!("ftruncate {PATH} {durable}");
    let at = lines.iter().position(|line| *line == cut).expect("the cut");
    assert!(
        lines[at + 1].starts_with(&format!("write {PATH} {durable}+")),
        "{lines:#?}"
    );
    assert_eq!(lines[at + 2], format!("fdatasync {PATH}"), "{lines:#?}");
    let synced = vec![
        (from, (1..=3).collect::<BTreeSet<u64>>()),
        (recorder.mark(), (1..=7).collect()),
    ];
    // The segment goes on after its repair.
    segment.append(&rows(8, 1, DAY)).unwrap();
    segment.sync().unwrap();
    let mut synced = synced;
    synced.push((recorder.mark(), (1..=8).collect()));
    let appended = (1..=8).collect();
    assert!(each_image_keeps(&recorder, from, &synced, &appended) > 4);
}

#[test]
fn a_second_failed_sync_leaves_the_segment_taking_no_write() {
    let (_root, recorder, tree) = store();
    let mut segment = opened(&tree, DAY, 1);
    segment.append(&rows(1, 3, DAY)).unwrap();
    recorder.fail(Step::SyncData, PATH, Errno::IO);
    recorder.fail(Step::SyncData, PATH, Errno::IO);
    assert!(segment.sync().is_err());
    assert!(segment.repair().is_err());
    let mark = recorder.mark();
    assert!(matches!(segment.repair(), Err(SegmentError::Broken(_))));
    let again = segment.append(&rows(4, 1, DAY));
    assert!(
        matches!(again, Err(AppendError::Segment(SegmentError::Broken(_)))),
        "{again:?}"
    );
    assert!(matches!(segment.sync(), Err(SegmentError::Broken(_))));
    assert_eq!(recorder.lines(mark), [] as [&str; 0]);
}

#[test]
fn a_cut_that_fails_leaves_the_segment_taking_no_write() {
    let (_root, recorder, tree) = store();
    let mut segment = opened(&tree, DAY, 1);
    recorder.short(PATH, 10);
    assert!(segment.append(&rows(1, 3, DAY)).is_err());
    recorder.fail(Step::Cut, PATH, Errno::IO);
    assert!(segment.repair().is_err());
    let mark = recorder.mark();
    assert!(matches!(segment.repair(), Err(SegmentError::Broken(_))));
    assert!(segment.append(&rows(1, 3, DAY)).is_err());
    assert_eq!(recorder.lines(mark), [] as [&str; 0]);
}

#[test]
fn a_segment_that_a_start_took_up_again_repairs_no_sync_of_bytes_it_does_not_hold() {
    let (_root, _recorder, tree) = store();
    let mut segment = opened(&tree, DAY, 1);
    segment.append(&rows(1, 3, DAY)).unwrap();
    // As after a start: the bytes since the last sync are not in memory.
    segment.tail.clear();
    segment.durable_end = 0;
    segment.break_at(open::Failed::Sync);
    assert!(matches!(segment.repair(), Err(SegmentError::Broken(_))));
}

#[test]
fn a_segment_that_is_not_broken_repairs_nothing() {
    let (_root, recorder, tree) = store();
    let mut segment = opened(&tree, DAY, 1);
    let mark = recorder.mark();
    segment.repair().unwrap();
    assert_eq!(recorder.lines(mark), [] as [&str; 0]);
}
