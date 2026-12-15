//! A start after an earlier run: the frames of the segment that it takes up again in the snapshot,
//! a segment at the bound of its index or of its size that takes no start frame, and a head whose
//! sync failed at a roll, so that no two heads name one segment.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeSet;

use rustix::io::Errno;

use super::FLUSH_EVERY;
use super::testing::{
    HOUR, NOW, Run, all_frames, frames, free, once, send, shown, taken, valid_end,
};
use crate::durable::{Step, Tree};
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
            bound: crate::frame::HeadBound::Unknown,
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

#[test]
fn a_failed_sync_of_a_head_at_a_roll_is_repaired_and_a_restart_names_each_segment_once() {
    let mut run = Run::started();
    send(&run, 0, 5, NOW);
    taken(&run);
    shown(&run, 5);
    run.step(FLUSH_EVERY);
    run.until("the first rows", |_| run.ids_on_disk().len() == 5);
    // The next day rolls the segment, and the sync of the head of the next one fails once.
    let next = "telemetry/log/2026/12/04/001.seg";
    run.recorder.fail(Step::SyncData, next, Errno::IO);
    let from = run.recorder.mark();
    run.clock.step_wall(14 * HOUR);
    send(&run, 5, 5, NOW + 14 * HOUR);
    taken(&run);
    shown(&run, 5);
    // The roll can close hours in turns, each after a tick of the clock, so the clock steps until
    // the rows are on the disk.
    run.flush_until("the rows of the next day", |_| {
        run.ids_on_disk().len() == 10
    });
    let lines = run.recorder.lines(from);
    assert!(
        lines.contains(&format!("fdatasync {next} failed")),
        "{lines:#?}"
    );
    assert_eq!(run.flow().health().writes_stopped, None);
    assert!(run.stop());
    run.start(free());
    run.until_started();
    send(&run, 10, 3, NOW + 14 * HOUR);
    taken(&run);
    assert!(run.stop());
    let files = frames(&run.telemetry());
    let mut numbers = BTreeSet::new();
    for (name, frames) in &files {
        let heads: Vec<u64> = frames
            .iter()
            .filter_map(|frame| frame.head.map(|(_, number)| number))
            .collect();
        assert_eq!(heads.len(), 1, "{name}: {heads:?}");
        assert!(
            numbers.insert(heads[0]),
            "{name}: the head {} twice",
            heads[0]
        );
    }
    assert_eq!(numbers.into_iter().collect::<Vec<_>>(), [1, 2]);
    assert_eq!(once(&run.ids_on_disk()).len(), 13);
    assert_eq!(
        all_frames(&run)
            .iter()
            .filter(|frame| frame.start.is_some())
            .count(),
        2
    );
}
