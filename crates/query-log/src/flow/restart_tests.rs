//! A start after an earlier run: the frames of the segment that it takes up again in the snapshot,
//! and a segment at the bound of its index or of its size that takes no start frame.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::testing::{NOW, Run, frames, free, once, send, taken, valid_end};
use crate::durable::Tree;
use crate::frame::{Body, Gap, GapCause, Kind};
use crate::segment::{self, AppendError, Rule, Start};

/// The start frames of the runs, each with the file that holds it.
fn starts(run: &Run) -> Vec<(String, u64)> {
    frames(&run.telemetry())
        .into_iter()
        .flat_map(|(name, frames)| {
            frames
                .into_iter()
                .filter_map(move |frame| frame.start.map(|first| (name.clone(), first)))
        })
        .collect()
}

#[test]
fn a_restart_publishes_the_frames_of_the_segment_that_it_takes_up_again() {
    let mut run = Run::started();
    send(&run, 0, 10, NOW);
    taken(&run);
    assert!(run.stop());
    let ids = run.ids_on_disk();
    assert_eq!(ids.len(), 10);
    run.start(free());
    run.until_started();
    let snapshot = run.flow().snapshot();
    assert_eq!(snapshot.segment(), Some(1));
    let covered = |id: &u64| {
        snapshot
            .frames()
            .any(|entry| entry.kind == Kind::Rows && entry.first_id <= *id && *id <= entry.last_id)
    };
    assert!(ids.iter().all(covered), "{ids:?}");
}

/// Stop the first run of `run`, and start the next one, and check that its start frame is the
/// first frame of segment 2 past its head, while the segment that the start took up again is
/// sealed. Then a row of the second run reaches the disk after its start frame.
fn starts_in_the_next_segment(mut run: Run) {
    run.start(free());
    run.until_started();
    assert_eq!(run.flow().health().writes_stopped, None);
    let starts = starts(&run);
    assert_eq!(starts.len(), 2, "{starts:?}");
    assert_eq!(starts[1].0, "log/2026/12/03/002.seg");
    let files = frames(&run.telemetry());
    assert!(
        files[0]
            .1
            .iter()
            .any(|frame| frame.kind == Kind::TrailerPart),
        "the first segment is sealed"
    );
    assert_eq!(run.flow().snapshot().segment(), Some(2));
    send(&run, 1_000, 3, NOW);
    taken(&run);
    assert!(run.stop());
    let ids = run.ids_on_disk();
    once(&ids);
    let second: Vec<u64> = ids.into_iter().filter(|id| *id >= starts[1].1).collect();
    assert_eq!(second.first(), Some(&starts[1].1));
    assert_eq!(second.len(), 3);
}

#[test]
fn a_start_on_a_segment_at_the_bound_of_its_index_writes_its_start_frame_in_the_next() {
    let mut run = Run::started();
    assert!(run.stop());
    // Fill the segment with gaps up to the bound of its index, as a long run would.
    {
        let tree = Tree::make(run.root.path(), "telemetry", free()).unwrap();
        let begin = Start {
            store: [7; 16],
            now: NOW,
            covered: None,
            size_bound: run.size_bound,
        };
        let mut log = segment::start(&tree, &begin).unwrap();
        let gap = Body::Gap(Gap {
            from_at: NOW,
            to_at: NOW + 1,
            rows: Some(1),
            cause: GapCause::Dropped,
        });
        let refused = loop {
            match log.open.append(&gap) {
                Ok(_) => {}
                Err(error) => break error,
            }
        };
        assert!(
            matches!(refused, AppendError::SealFirst(Rule::Index)),
            "{refused:?}"
        );
        log.open.sync().unwrap();
    }
    starts_in_the_next_segment(run);
}

#[test]
fn a_start_on_a_segment_within_a_start_frame_of_its_size_bound_writes_it_in_the_next() {
    let mut run = Run::started();
    send(&run, 0, 50, NOW);
    taken(&run);
    assert!(run.stop());
    // The segment ends a few bytes short of its bound: a start frame does not fit.
    let bytes = std::fs::read(run.telemetry().join("log/2026/12/03/001.seg")).unwrap();
    run.size_bound = valid_end(&bytes) as u64 + 8;
    starts_in_the_next_segment(run);
}
