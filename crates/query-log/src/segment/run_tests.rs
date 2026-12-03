//! The start of a run of the process: a frame that the writer puts on the disk before it gives
//! the first id of a run. It survives a start, open or sealed, and raises the newest id that the
//! log names. A torn one at the tail is cut as any torn frame. And the crash images of its append.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::start_tests::{FIRST, append_raw, begin, ids};
use super::tests::{DAY, HOUR, opened, rows, store};
use super::*;
use crate::durable::Tree;
use crate::durable::hooks::Recorder;
use crate::frame::{self, Begin, Body, GapCause};

/// The first id of the run of the tests, as a start at the wall clock gives it.
const RUN: u64 = 1_796_256_000_000 << 10;

#[test]
fn a_start_of_a_run_survives_a_start_and_raises_the_newest_id() {
    let (_root, recorder, tree) = store();
    let mut segment = opened(&tree, DAY, 1);
    segment.append(&rows(1, 3, DAY)).unwrap();
    segment.sync().unwrap();
    let mark = recorder.mark();
    segment.append_start(RUN, DAY + 10).unwrap();
    let steps: Vec<String> = recorder
        .lines(mark)
        .iter()
        .map(|line| line.split(' ').next().unwrap().to_owned())
        .collect();
    assert_eq!(steps, ["write", "fdatasync"]);
    drop(segment);
    let log = begin(&tree, DAY + HOUR, None);
    assert_eq!(log.report.last_id, Some(3));
    assert_eq!(log.report.start_id, Some(RUN));
    assert_eq!(log.report.newest(), Some(RUN));
    assert_eq!(log.report.gaps, []);
    assert_eq!(log.open.place().path(), FIRST);
    // The same once the segment is sealed: its trailer names the frame, which the start reads.
    log.open.seal(Rule::Size).unwrap();
    let log = begin(&tree, DAY + HOUR, None);
    assert_eq!(log.report.newest(), Some(RUN));
    // And with a later run of rows past it.
    let mut open = log.open;
    let later = Body::Rows(vec![super::tests::row(RUN + 5, DAY + HOUR, None, 1)]);
    open.append(&later).unwrap();
    open.sync().unwrap();
    drop(open);
    assert_eq!(
        begin(&tree, DAY + 2 * HOUR, None).report.newest(),
        Some(RUN + 5)
    );
    assert_eq!(ids(&tree), [1, 2, 3, RUN + 5].into());
}

#[test]
fn a_torn_start_of_a_run_at_the_tail_is_cut_and_leaves_the_newest_id_as_it_was() {
    let (root, _recorder, tree) = store();
    let mut segment = opened(&tree, DAY, 1);
    segment.append(&rows(1, 3, DAY)).unwrap();
    segment.append_start(RUN, DAY + 10).unwrap();
    let end = segment.written_end;
    let next = segment.next_frame;
    drop(segment);
    let torn = frame::write(
        next,
        &Body::Start(Begin {
            first_id: RUN + 100,
            at: DAY + 20,
        }),
    )
    .unwrap();
    append_raw(root.path(), FIRST, &torn[..torn.len() - 3]);
    let log = begin(&tree, DAY + HOUR, None);
    assert_eq!(
        log.report.cut,
        [(FIRST.to_owned(), end, torn.len() as u64 - 3)]
    );
    assert_eq!(
        log.report.gaps.first().map(|gap| gap.cause),
        Some(GapCause::Torn)
    );
    assert_eq!(log.report.newest(), Some(RUN));
}

#[test]
fn each_image_of_the_append_of_a_start_of_a_run_keeps_the_newest_id_once_it_is_synced() {
    let root = tempfile::tempdir().unwrap();
    let recorder = Recorder::attach(root.path());
    let tree = Tree::make(root.path(), "telemetry", super::tests::free()).unwrap();
    let mut segment = opened(&tree, DAY, 1);
    segment.append(&rows(1, 3, DAY)).unwrap();
    segment.sync().unwrap();
    let from = recorder.mark();
    segment.append_start(RUN, DAY + 10).unwrap();
    let synced = recorder.mark();
    drop(segment);
    let mut count = 0;
    recorder.each_image(from, &mut |image| {
        let copy = tempfile::tempdir().unwrap();
        image.write_to(copy.path()).unwrap();
        let tree = Tree::make(copy.path(), "telemetry", super::tests::free()).unwrap();
        let log = begin(&tree, DAY + HOUR, None);
        let newest = log.report.newest();
        match image.cut >= synced {
            true => assert_eq!(newest, Some(RUN), "{}", image.describe()),
            false => assert!(
                newest == Some(3) || newest == Some(RUN),
                "{}",
                image.describe()
            ),
        }
        assert_eq!(ids(&tree), (1..=3).collect(), "{}", image.describe());
        drop(log);
        let again = begin(&tree, DAY + 2 * HOUR, None);
        assert_eq!(again.report.newest(), newest, "{}", image.describe());
        count += 1;
    });
    assert!(count > 10, "{count} images");
}
