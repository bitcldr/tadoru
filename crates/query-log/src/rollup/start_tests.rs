//! The start of the rollups on the bench: the frames before the first seal, the close before a
//! frame of a later hour after a run that wrote no seal, the hours that a start counts again of
//! each frame up to the last seal, and a segment that does not read to its end.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use rustix::io::Errno;

use super::bench::{Bench, in_the_log, in_the_seals, questions, same, segment_paths};
use super::close::{Closed, Log, LogFault, Rollups};
use super::frames::Segment;
use super::hour::OPEN_HOUR;
use super::hour_tests::{DAY, row};
use super::month::Months;
use super::start::{Found, StartError};
use super::{DAY_MS, HOUR_MS, hour_of};
use crate::OneIn;
use crate::durable::hooks::Recorder;
use crate::durable::{Step, Tree};
use crate::frame::{self, Before, Body, Budget, CountGroup, Counters, Kind, Position, Seal, State};
use crate::keep_out::{Hold, KeepBackupsOut};

const MINUTE: i64 = 60_000;

fn seals(root: &tempfile::TempDir) -> Vec<Seal> {
    let keep_out: std::sync::Arc<dyn KeepBackupsOut> =
        std::sync::Arc::new(|| Ok(Some(Box::new(()) as Hold)));
    let tree = Tree::make(root.path(), "telemetry", keep_out).unwrap();
    Months::read(&tree)
        .unwrap()
        .seals()
        .into_iter()
        .cloned()
        .collect()
}

fn group(hour: i64, queries: u64) -> CountGroup {
    CountGroup {
        hour,
        counters: Counters {
            queries,
            ..Counters::default()
        },
    }
}

/// The seals hold every question of the log once.
fn counted_once(root: &tempfile::TempDir) {
    let logged = in_the_log(root.path());
    let sealed = in_the_seals(root.path());
    assert!(same(&logged, &sealed), "{logged:?} {sealed:?}");
}

/// Each hour of `hours` has a seal of its own, with its questions, its devices and its lists,
/// and no seal of a run holds one of them.
fn each_hour_sealed_alone(root: &tempfile::TempDir, hours: &[i64]) {
    let seals = seals(root);
    for hour in hours {
        let own: Vec<&Seal> = seals
            .iter()
            .filter(|seal| seal.hours == 1 && seal.hour == *hour)
            .collect();
        assert_eq!(own.len(), 1, "the seal of {hour}: {seals:#?}");
        let seal = own[0];
        assert!(seal.counters.queries > 0 && seal.devices > 0, "{seal:?}");
        assert!(seal.lists.is_some(), "{seal:?}");
        assert!(
            !seals.iter().any(|run| run.hours > 1
                && run.hour <= *hour
                && *hour < run.hour + i64::from(run.hours) * HOUR_MS),
            "a run holds {hour}: {seals:#?}"
        );
        assert!(
            seals
                .iter()
                .all(|seal| seal.corrections.iter().all(|one| one.hour != *hour)),
            "a correction holds {hour}: {seals:#?}"
        );
    }
}

/// A store whose first start came in the first hour of a day writes no seal at that start. A
/// frame of rows, or of counts, with questions of that hour and of the next, then the seal of the
/// first hour and a start: the start counts the questions of the next hour of that frame again,
/// as no seal holds them. Break: skip the frames up to the first seal.
#[test]
fn a_start_counts_the_next_hour_of_the_frames_before_the_first_seal() {
    for counts in [false, true] {
        let root = tempfile::tempdir().unwrap();
        let _recorder = Recorder::attach(root.path());
        let mut bench = Bench::fresh(root.path(), DAY + 10 * MINUTE);
        assert!(seals(&root).is_empty(), "no hour before the first one");
        match counts {
            false => {
                let rows = vec![
                    row(0, DAY + HOUR_MS - MINUTE, Some("a.example"), 1),
                    row(0, DAY + HOUR_MS + 1, Some("b.example"), 2),
                    row(0, DAY + HOUR_MS + 2, Some("b.example"), 2),
                ];
                bench.rows(rows, OneIn::EVERY);
            }
            true => {
                bench.counts(vec![group(DAY, 1), group(DAY + HOUR_MS, 2)]);
            }
        }
        bench.flush(DAY + HOUR_MS + MINUTE);
        let first = seals(&root);
        assert_eq!(first.len(), 1, "{first:?}");
        assert_eq!((first[0].hour, first[0].counters.queries), (DAY, 1));
        drop(bench);
        let (mut bench, _) = Bench::start(root.path(), DAY + HOUR_MS + 2 * MINUTE, OPEN_HOUR, 400);
        assert_eq!(bench.rollups.counting().open().counters().queries, 2);
        bench.flush(DAY + 2 * HOUR_MS + MINUTE);
        let next = seals(&root)
            .into_iter()
            .find(|seal| seal.hour == DAY + HOUR_MS)
            .expect("the seal of the next hour");
        assert_eq!(next.counters.queries, 2, "counts {counts}");
        assert_eq!(bench.rollups.late_dropped(), 0);
        counted_once(&root);
    }
}

/// The rows of each hour of `hours`, written by a run whose rollups are off: one frame for each
/// hour, of two clients.
fn unseen_hours(bench: &mut Bench, hours: &[i64]) {
    for hour in hours {
        let rows = vec![
            row(0, hour + 10 * MINUTE, Some("a.example"), 1),
            row(0, hour + 20 * MINUTE, Some("b.example"), 2),
        ];
        bench.rows_unseen(rows, OneIn::EVERY);
        bench.counts_unseen(vec![group(*hour, 3)]);
    }
}

/// Three hours of a run whose rollups were off, after seals, then a start: the start closes the
/// hours before each frame of a later hour, so each hour has a seal of its own with its devices
/// and its lists, and no question drops. Break: close only at the end of the start.
#[test]
fn a_start_after_three_hours_with_the_rollups_off_seals_each_hour_alone() {
    let root = tempfile::tempdir().unwrap();
    let _recorder = Recorder::attach(root.path());
    let open = DAY + 10 * HOUR_MS;
    let mut bench = Bench::fresh(root.path(), open + 5 * MINUTE);
    bench.rows(
        vec![row(0, open + MINUTE, Some("a.example"), 1)],
        OneIn::EVERY,
    );
    bench.flush(open + HOUR_MS + MINUTE);
    drop(bench);
    // The run with the rollups off starts in the open hour, so its start seals nothing.
    let (mut off, _) = Bench::start(root.path(), open + HOUR_MS + 2 * MINUTE, OPEN_HOUR, 400);
    let hours: Vec<i64> = (1..4).map(|n| open + n * HOUR_MS).collect();
    unseen_hours(&mut off, &hours);
    drop(off);
    let (mut bench, _) = Bench::start(root.path(), open + 4 * HOUR_MS + MINUTE, OPEN_HOUR, 400);
    bench.flush(open + 5 * HOUR_MS + MINUTE);
    assert_eq!(bench.rollups.late_dropped(), 0);
    each_hour_sealed_alone(&root, &hours);
    counted_once(&root);
}

/// Two days of a store whose rollups were off from its start, then a start: the store opens at the
/// day of its first question, and each hour of the two days has a seal of its own. Break: open a
/// store with no seal at the day of the clock.
#[test]
fn a_start_after_two_days_with_the_rollups_off_seals_each_hour_alone() {
    let root = tempfile::tempdir().unwrap();
    let _recorder = Recorder::attach(root.path());
    let first = DAY + 9 * HOUR_MS;
    let hours: Vec<i64> = (0..48).map(|n| first + n * HOUR_MS).collect();
    {
        // A run whose rollups are off: the bench starts at the start of its day with no seal,
        // and its frames are never counted.
        let (mut off, _) = Bench::start(root.path(), DAY + MINUTE, OPEN_HOUR, 400);
        unseen_hours(&mut off, &hours);
    }
    assert!(seals(&root).is_empty());
    let now = first + 48 * HOUR_MS + MINUTE;
    let (mut bench, _) = Bench::start(root.path(), now, OPEN_HOUR, 400);
    bench.flush(now + HOUR_MS);
    assert_eq!(bench.rollups.late_dropped(), 0);
    each_hour_sealed_alone(&root, &hours);
    assert_eq!(
        seals(&root)[0].hour,
        DAY,
        "the run before the first question"
    );
    counted_once(&root);
}

/// The open hour of a frame up to the last seal was the hour before the open hour of the start:
/// the start counts again of it the questions of the open hour alone. Its question of the hour
/// after, which the frame held as a correction, is in the seal before. Break: count again the
/// questions of the open hour and of the next hour of each such frame.
#[test]
fn a_start_counts_again_only_the_open_hour_of_a_frame_of_the_hour_before() {
    let root = tempfile::tempdir().unwrap();
    let _recorder = Recorder::attach(root.path());
    let open = DAY + 10 * HOUR_MS;
    let mut bench = Bench::fresh(root.path(), open + 20 * MINUTE);
    // A frame with a question of the open hour, one of the next and one two hours on, appended
    // as it is: the last counts into a correction.
    let rows = vec![
        row(0, open + 25 * MINUTE, Some("a.example"), 1),
        row(0, open + HOUR_MS + 1, Some("b.example"), 2),
        row(0, open + 2 * HOUR_MS + 1, Some("c.example"), 3),
    ];
    bench.rows_raw(rows, OneIn::EVERY);
    // The clock steps back: no close.
    assert_eq!(bench.flush(open + 5 * MINUTE), super::close::Closed::Done);
    bench.rows_raw(vec![row(0, open + 40 * MINUTE, None, 4)], OneIn::EVERY);
    bench.flush(open + HOUR_MS + 5 * MINUTE);
    let sealed = seals(&root).pop().unwrap();
    assert_eq!((sealed.hour, sealed.counters.queries), (open, 2));
    assert_eq!(sealed.corrections.len(), 1);
    drop(bench);
    let (mut bench, _) = Bench::start(root.path(), open + HOUR_MS + 6 * MINUTE, OPEN_HOUR, 400);
    assert_eq!(bench.rollups.counting().open().counters().queries, 1);
    assert_eq!(bench.rollups.counting().next().counters().queries, 0);
    bench.flush(open + 3 * HOUR_MS + MINUTE);
    assert_eq!(questions(&in_the_seals(root.path())), 4);
    counted_once(&root);
}

/// The place and the length of the last frame of rows of the segment file `bytes`.
fn last_rows(bytes: &[u8]) -> (usize, usize) {
    let mut budget = Budget::of_file(bytes);
    let mut before = Before::default();
    let (mut at, mut last) = (0, None);
    while at < bytes.len() {
        let mut unpacked = Vec::new();
        match frame::state(bytes, at, before, &mut unpacked, &mut budget) {
            State::Valid { header, .. } => {
                before.number = Some(header.number);
                if header.kind == Kind::Rows {
                    before.last_id = Some(header.last_id);
                    last = Some((at, header.frame_len()));
                }
                at += header.frame_len();
            }
            _ => break,
        }
    }
    last.expect("a frame of rows")
}

/// Write `version` into the frame at `at` of `len` bytes of the file at `path`, with its CRC.
fn put_version(path: &std::path::Path, (at, len): (usize, usize), version: u16) {
    let mut bytes = std::fs::read(path).unwrap();
    bytes[at + 6..at + 8].copy_from_slice(&version.to_le_bytes());
    let crc = frame::crc_for(&bytes[at..at + len]).unwrap();
    bytes[at + frame::CRC_AT..at + frame::CRC_AT + 4].copy_from_slice(&crc.to_le_bytes());
    std::fs::write(path, &bytes).unwrap();
}

/// A frame of rows of a later version past the last seal, then a downgrade: the start of the
/// rollups refuses, as the frame can hold questions that no seal holds, and writes no seal that
/// covers it. No close of the start came before the frame here, so the month files stay as they
/// were. After the upgrade, which reads the frame, every question counts once. Break: end the
/// read of a segment at a frame of a later version as at its end.
#[test]
fn a_segment_frame_of_a_later_version_keeps_the_rollups_off() {
    let root = tempfile::tempdir().unwrap();
    let _recorder = Recorder::attach(root.path());
    let open = DAY + 10 * HOUR_MS;
    let mut bench = Bench::fresh(root.path(), open + 5 * MINUTE);
    bench.rows(
        vec![row(0, open + MINUTE, Some("a.example"), 1)],
        OneIn::EVERY,
    );
    bench.flush(open + HOUR_MS + MINUTE);
    bench.rows(
        vec![row(0, open + HOUR_MS + 2 * MINUTE, None, 2)],
        OneIn::EVERY,
    );
    bench.flush(open + HOUR_MS + 3 * MINUTE);
    drop(bench);
    let telemetry = root.path().join("telemetry");
    let path = telemetry.join(segment_paths(&telemetry).pop().unwrap());
    let place = last_rows(&std::fs::read(&path).unwrap());
    put_version(&path, place, 2);
    let months = std::fs::read_dir(telemetry.join("rollups"))
        .unwrap()
        .count();
    let before = seals(&root);
    let refused = Bench::try_start(root.path(), open + 3 * HOUR_MS, OPEN_HOUR, 400);
    assert!(
        matches!(refused, Err(StartError::Incomplete(_))),
        "{:?}",
        refused.map(|_| ())
    );
    assert_eq!(seals(&root), before);
    assert_eq!(
        std::fs::read_dir(telemetry.join("rollups"))
            .unwrap()
            .count(),
        months
    );
    // The upgrade reads the frame.
    put_version(&path, place, 1);
    let (mut bench, _) = Bench::start(root.path(), open + 3 * HOUR_MS, OPEN_HOUR, 400);
    bench.flush(open + 4 * HOUR_MS);
    counted_once(&root);
    assert_eq!(questions(&in_the_seals(root.path())), 2);
}

/// The start of a store with no seal never opens before the days of the stats: the questions
/// before them drop as late.
#[test]
fn a_store_with_no_seal_opens_within_the_days_of_the_stats() {
    let root = tempfile::tempdir().unwrap();
    let _recorder = Recorder::attach(root.path());
    {
        let (mut off, _) = Bench::start(root.path(), DAY + MINUTE, OPEN_HOUR, 400);
        unseen_hours(&mut off, &[DAY + HOUR_MS, DAY + 5 * DAY_MS + HOUR_MS]);
    }
    let now = DAY + 5 * DAY_MS + 2 * HOUR_MS;
    let (bench, _) = Bench::start(root.path(), now, OPEN_HOUR, 2);
    assert_eq!(bench.rollups.late_dropped(), 5);
    assert_eq!(seals(&root)[0].hour, DAY + 3 * DAY_MS);
}

/// A frame of a row three days ahead of the clock and a frame of the open hour, written with the
/// rollups off, then a start: the close before the first frame goes no further than the hour of
/// the clock, and the row counts into a correction. No seal holds an hour past the clock, and no
/// question drops. Break: close before the hour before the row, whatever the clock.
#[test]
fn a_start_counts_a_row_days_ahead_of_the_clock_into_a_correction() {
    let root = tempfile::tempdir().unwrap();
    let _recorder = Recorder::attach(root.path());
    let open = DAY + 10 * HOUR_MS;
    let mut bench = Bench::fresh(root.path(), open + 5 * MINUTE);
    let ahead = open + 3 * DAY_MS;
    bench.rows_unseen(vec![row(0, ahead, Some("a.example"), 1)], OneIn::EVERY);
    bench.rows_unseen(
        vec![row(0, open + 10 * MINUTE, Some("b.example"), 2)],
        OneIn::EVERY,
    );
    drop(bench);
    let now = open + HOUR_MS + 2 * MINUTE;
    let (mut bench, _) = Bench::start(root.path(), now, OPEN_HOUR, 400);
    assert_eq!(bench.rollups.late_dropped(), 0);
    for seal in seals(&root) {
        let end = seal.hour + i64::from(seal.hours) * HOUR_MS;
        assert!(end <= hour_of(now), "a seal past the clock: {seal:#?}");
    }
    bench.flush(now + HOUR_MS);
    assert_eq!(bench.rollups.late_dropped(), 0);
    assert!(
        seals(&root)
            .iter()
            .any(|seal| seal.corrections.iter().any(|one| one.hour == ahead)),
        "{:#?}",
        seals(&root)
    );
    counted_once(&root);
}

/// Three hours with the rollups off, then a start whose close before a frame of a later hour
/// finds no room twice: the start keeps what it counted and says that it waits, the close that
/// goes again counts the rest of the frames, and each hour has a seal of its own. Break: end the
/// start at a close that waits.
#[test]
fn a_start_whose_close_waits_counts_the_rest_at_the_next_close() {
    let root = tempfile::tempdir().unwrap();
    let recorder = Recorder::attach(root.path());
    let open = DAY + 10 * HOUR_MS;
    let mut bench = Bench::fresh(root.path(), open + 5 * MINUTE);
    bench.rows(
        vec![row(0, open + MINUTE, Some("a.example"), 1)],
        OneIn::EVERY,
    );
    bench.flush(open + HOUR_MS + MINUTE);
    drop(bench);
    let (mut off, _) = Bench::start(root.path(), open + HOUR_MS + 2 * MINUTE, OPEN_HOUR, 400);
    let hours: Vec<i64> = (1..4).map(|n| open + n * HOUR_MS).collect();
    unseen_hours(&mut off, &hours);
    drop(off);
    let month = {
        let (year, month) = super::month_of(open);
        format!("telemetry/{}", super::month::month_path(year, month))
    };
    recorder.fail(Step::Write, &month, Errno::NOSPC);
    recorder.fail(Step::Write, &month, Errno::NOSPC);
    let now = open + 4 * HOUR_MS + MINUTE;
    let (mut bench, closed) = Bench::start(root.path(), now, OPEN_HOUR, 400);
    assert!(matches!(closed, Closed::Waits(_)), "{closed:?}");
    assert!(bench.rollups.replaying() && bench.rollups.waits());
    assert_eq!(bench.close(now), Closed::Done);
    assert!(!bench.rollups.replaying());
    bench.flush(now + HOUR_MS);
    assert_eq!(bench.rollups.late_dropped(), 0);
    each_hour_sealed_alone(&root, &hours);
    counted_once(&root);
}

/// The log of a close that stops the writes at each append.
struct Refusing {
    tree: Tree,
}

impl Log for Refusing {
    fn append(&mut self, _: &Body<'_>) -> Result<Position, LogFault> {
        Err(LogFault::Stop("the log refuses".to_owned()))
    }

    fn sync(&mut self) -> Result<(), LogFault> {
        Ok(())
    }

    fn tree(&self) -> &Tree {
        &self.tree
    }

    fn segment(&self) -> Option<Segment> {
        None
    }
}

/// A start whose close before a frame of a later hour stops the writes: the start says so, and
/// writes no seal. Break: count the frame after a close of the start that stopped.
#[test]
fn a_start_whose_close_stops_says_so() {
    let root = tempfile::tempdir().unwrap();
    let _recorder = Recorder::attach(root.path());
    let open = DAY + 10 * HOUR_MS;
    let mut bench = Bench::fresh(root.path(), open + 5 * MINUTE);
    bench.rows(
        vec![row(0, open + MINUTE, Some("a.example"), 1)],
        OneIn::EVERY,
    );
    bench.flush(open + HOUR_MS + MINUTE);
    drop(bench);
    let (mut off, _) = Bench::start(root.path(), open + HOUR_MS + 2 * MINUTE, OPEN_HOUR, 400);
    let hours: Vec<i64> = (1..4).map(|n| open + n * HOUR_MS).collect();
    unseen_hours(&mut off, &hours);
    drop(off);
    let before = seals(&root);
    let keep_out: std::sync::Arc<dyn KeepBackupsOut> =
        std::sync::Arc::new(|| Ok(Some(Box::new(()) as Hold)));
    let tree = Tree::make(root.path(), "telemetry", keep_out).unwrap();
    let found = Found::read(&tree).unwrap();
    let segments = segment_paths(&root.path().join("telemetry"))
        .into_iter()
        .zip(1..)
        .map(|(path, number)| Segment { number, path })
        .collect();
    let mut log = Refusing { tree };
    let now = open + 4 * HOUR_MS + MINUTE;
    let stopped = Rollups::start(found, segments, now, OPEN_HOUR, 400, &mut log);
    assert!(
        matches!(stopped, Err(StartError::Stop(_))),
        "{:?}",
        stopped.map(|_| ())
    );
    assert_eq!(seals(&root), before);
}
