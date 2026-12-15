//! Step 4 of a redaction on a segment that one trailer cannot hold, in a build that cannot write
//! its parts yet: the clear refuses, and the job stalls with that reason, with the segment as it
//! was, so no row is lost.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::time::Duration;

use super::split_clear_tests::{Frame, segment};
use crate::Column;
use crate::durable::Tree;
use crate::flow::testing::{HOUR, NOW, PATIENCE, Run, free};
use crate::segment::Place;

/// A segment past the bound of an index by 2,100 frames of one row each, as the only segment of a
/// log before its first start: a clear of the names refuses it, the job stalls with the reason in
/// the health, and the file keeps its bytes. Break: the clear writes the first part alone.
#[test]
fn a_segment_that_needs_parts_stalls_the_job_and_keeps_its_rows() {
    let mut run = Run::new();
    let frames = vec![
        Frame::Rows {
            rows: 1,
            name_bytes: 12,
        };
        2_100
    ];
    let bytes = segment(2, &frames);
    let place = Place::of_day(NOW - 2 * HOUR, 2).unwrap();
    let tree = Tree::make(run.root.path(), "telemetry", free()).unwrap();
    tree.make_folders(&place.folder()).unwrap();
    let file = tree.create(&place.path()).unwrap();
    file.write_at(0, &bytes).unwrap();
    file.sync_data().unwrap();
    drop(tree);
    run.start(free());
    run.until_started();
    run.flow()
        .redact(Column::Name, false, "admin", NOW, PATIENCE)
        .unwrap();
    run.flow()
        .shared()
        .redaction_hooks
        .let_finish
        .store(true, std::sync::atomic::Ordering::Release);
    let began = std::time::Instant::now();
    while run.flow().health().redaction_stopped.is_none() {
        assert!(began.elapsed() < PATIENCE, "the job did not stall");
        run.step(Duration::from_millis(100));
        std::thread::sleep(Duration::from_millis(2));
    }
    let why = run.flow().health().redaction_stopped.unwrap();
    assert!(why.contains("parts"), "{why}");
    assert_eq!(
        std::fs::read(run.telemetry().join(place.path())).unwrap(),
        bytes
    );
}
