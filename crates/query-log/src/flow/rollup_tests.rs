//! The rollups in the writer: each frame counted after its append, the close of an hour after a
//! sync, the close before a row past the next hour, a run frame where the N of the rows changes,
//! a seal that waits and holds the appends, with its reason in the health, the hourly lists that
//! drop, and a month file or a segment of a later version that keeps the rollups off.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use rustix::io::Errno;

use super::testing::{
    NOW, PATIENCE, Run, all_frames, count, free, row, send, shown, step_shown, taken, until,
    valid_end,
};
use super::{FLUSH_EVERY, TAKE_BOUND};
use crate::OneIn;
use crate::durable::{Step, Tree};
use crate::frame::{self, Body, Kind, Seal};
use crate::rollup::bench::{in_the_log, in_the_seals, questions, same, segment_paths};
use crate::rollup::{DAY_MS, HOUR_MS, Months, OwnedLists, each_frame};

/// The path of the month file of [`NOW`], below the base of the recorder.
const MONTH: &str = "telemetry/rollups/2026-12.rollup";

/// An hour of the clock.
const ONE_HOUR: Duration = Duration::from_secs(3600);

fn seals(run: &Run) -> Vec<Seal> {
    let tree = Tree::make(run.root.path(), "telemetry", free()).unwrap();
    let months = Months::read(&tree).unwrap();
    months.seals().into_iter().cloned().collect()
}

fn sealed(run: &Run, hour: i64) -> Option<Seal> {
    seals(run)
        .into_iter()
        .find(|seal| seal.hour == hour && seal.counters.queries > 0)
}

/// Step the clock a flush at a time until the seal of `hour` with questions is on the disk.
pub(super) fn until_sealed(run: &Run, hour: i64) -> Seal {
    let began = Instant::now();
    loop {
        if let Some(seal) = sealed(run, hour) {
            return seal;
        }
        assert!(
            began.elapsed() < PATIENCE,
            "the seal of {hour}: {:#?}",
            seals(run)
        );
        run.step(FLUSH_EVERY);
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// The seals hold every question of the log once.
fn counted_once(run: &Run) {
    let logged = in_the_log(run.root.path());
    let sealed = in_the_seals(run.root.path());
    assert!(same(&logged, &sealed), "{logged:?} {sealed:?}");
}

/// The writer counts the rows and the counts of the hour after their appends, and closes the
/// hour at the first flush after its end. The first start sealed the hours of its day before it
/// as one run. Break: no close after the sync of a flush.
#[test]
fn the_writer_counts_each_frame_and_closes_the_hour() {
    let run = Run::started();
    let first = seals(&run);
    assert_eq!(
        first.len(),
        1,
        "the hours of the day before the first start"
    );
    assert_eq!((first[0].hour, first[0].hours), (NOW - 10 * HOUR_MS, 10));
    send(&run, 0, 5, NOW + 1);
    let feed = run.flow().feed();
    for _ in 0..3 {
        feed.count(count(NOW + 2, 1));
    }
    taken(&run);
    // The rows show before the clock moves, so the close of the hour counts them.
    shown(&run, 5);
    step_shown(&run, ONE_HOUR);
    let seal = until_sealed(&run, NOW);
    assert_eq!(seal.counters.queries, 8);
    assert!(seal.lists.is_some() && seal.covers.is_some());
    counted_once(&run);
}

/// Rows of the open hour and of two hours on, in one flush with the clock past them, as a writer
/// that was behind takes them: the writer writes the rows of the open hour, syncs them, and
/// closes the open hour before it writes the others, so they count into the next hour and their
/// hour has a seal of its own. Break: no close before a row past the next hour.
#[test]
fn a_row_past_the_next_hour_closes_the_hours_before_it() {
    let run = Run::started();
    send(&run, 0, 2, NOW + 1);
    send(&run, 10, 3, NOW + 2 * HOUR_MS + 5);
    taken(&run);
    // The rows show before the clock jumps, so the flush after it takes them all.
    shown(&run, 5);
    run.clock.step_wall(2 * HOUR_MS + 10 * 60_000);
    run.flush_until("the seal of the open hour", |_| sealed(&run, NOW).is_some());
    assert_eq!(sealed(&run, NOW).unwrap().counters.queries, 2);
    run.step(3 * ONE_HOUR);
    let seal = until_sealed(&run, NOW + 2 * HOUR_MS);
    assert_eq!((seal.hours, seal.counters.queries), (1, 3));
    assert!(seal.lists.is_some());
    assert!(
        seals(&run).iter().all(|seal| seal.corrections.is_empty()),
        "{:#?}",
        seals(&run)
    );
    counted_once(&run);
}

/// Rows of another N go in their own frame, after a run frame, and the lists of the hour weigh
/// each row by its N. Break: no run frame where the N changes.
#[test]
fn a_run_frame_comes_where_the_n_of_the_rows_changes() {
    let run = Run::started();
    let feed = run.flow().feed();
    for n in 0..3 {
        feed.record_stamped(row(NOW + 1, n).kept_one_in(OneIn::of(4)));
    }
    for n in 3..5 {
        feed.record_stamped(row(NOW + 2, n).kept_one_in(OneIn::EVERY));
    }
    taken(&run);
    step_shown(&run, ONE_HOUR);
    let seal = until_sealed(&run, NOW);
    let kinds: Vec<Kind> = all_frames(&run)
        .iter()
        .map(|frame| frame.kind)
        .filter(|kind| matches!(kind, Kind::Run | Kind::Rows))
        .collect();
    assert_eq!(kinds, [Kind::Run, Kind::Rows, Kind::Run, Kind::Rows]);
    let tree = Tree::make(run.root.path(), "telemetry", free()).unwrap();
    let mut lists = None;
    for path in segment_paths(&run.telemetry()) {
        each_frame(&tree, &path, &mut |_, body| {
            if let Body::HourlyLists(found) = body
                && found.hour == seal.hour
            {
                lists = Some(OwnedLists::of(&found.lists));
            }
        })
        .unwrap();
    }
    let names = lists.unwrap().names.entries;
    let weights: Vec<u64> = names.iter().map(|(_, count, _)| *count).collect();
    assert_eq!(weights, [4, 4, 4, 1, 1], "{names:?}");
}

/// A seal that finds no room holds every append, and the intake drops each item as `full`: the
/// hourly lists are the last frame, and the log takes no write until the seal is on the disk.
/// The close goes again after a minute, and the seal of the next hour comes after it. Break: go
/// on with the appends while the seal waits, or take the items into the log.
#[test]
fn a_seal_that_finds_no_room_holds_the_appends() {
    let run = Run::started();
    send(&run, 0, 4, NOW + 1);
    taken(&run);
    let from = run.recorder.mark();
    run.recorder.fail(Step::Write, MONTH, Errno::NOSPC);
    step_shown(&run, ONE_HOUR);
    run.flush_until("full", |flow| flow.health().full);
    let on_disk = run.ids_on_disk().len();
    assert_eq!(on_disk, 4);
    assert_eq!(all_frames(&run).last().unwrap().kind, Kind::HourlyLists);
    send(&run, 10, 3, NOW + HOUR_MS + 5);
    taken(&run);
    assert!(run.flow().shared().dropped.total() >= 3);
    assert_eq!(run.ids_on_disk().len(), on_disk);
    run.flush_until("the seal", |flow| !flow.health().full);
    assert_eq!(sealed(&run, NOW).unwrap().counters.queries, 4);
    let lines = run.recorder.lines(from);
    let refused = lines
        .iter()
        .position(|line| *line == format!("write {MONTH} failed"))
        .expect("the seal that found no room");
    let written = refused
        + lines[refused..]
            .iter()
            .position(|line| {
                line.starts_with(&format!("write {MONTH} ")) && !line.ends_with("failed")
            })
            .expect("the seal that went again");
    assert!(
        !lines[refused..written]
            .iter()
            .any(|line| line.starts_with("write telemetry/log/")),
        "{lines:#?}"
    );
    send(&run, 20, 2, NOW + HOUR_MS + 10 * 60_000);
    taken(&run);
    step_shown(&run, ONE_HOUR);
    until_sealed(&run, NOW + HOUR_MS);
    let order: Vec<i64> = seals(&run).iter().map(|seal| seal.hour).collect();
    assert_eq!(order, [NOW - 10 * HOUR_MS, NOW, NOW + HOUR_MS], "{order:?}");
    counted_once(&run);
}

/// Rows that the intake takes after the writer took what it writes, and a seal that then finds no
/// room: the writer appends no frame of them until the seal is written. They then count once.
/// Break: let a flush go on while a seal waits.
#[test]
fn a_seal_that_waits_holds_the_rows_taken_before_it() {
    let run = Run::started();
    send(&run, 0, 4, NOW + 1);
    taken(&run);
    let from = run.recorder.mark();
    run.recorder.fail(Step::Write, MONTH, Errno::NOSPC);
    let feed = run.flow().feed();
    let shared = Arc::clone(run.flow().shared());
    // In the flush that closes the hour, before its sync: so the close comes after the take.
    let mut fed = false;
    run.flow().shared().before_sync.every(move || {
        if fed || shared.clock.wall_ms() < NOW + HOUR_MS {
            return;
        }
        fed = true;
        for n in 10..12 {
            feed.record_stamped(row(NOW + 5, n));
        }
        until("the intake took the rows", || {
            shared.handled.load(Ordering::Acquire) == shared.sent.load(Ordering::Acquire)
        });
    });
    step_shown(&run, ONE_HOUR);
    run.flush_until("full", |flow| flow.health().full);
    run.flush_until("the seal", |flow| !flow.health().full);
    assert_eq!(sealed(&run, NOW).unwrap().counters.queries, 4);
    let lines = run.recorder.lines(from);
    let refused = lines
        .iter()
        .position(|line| *line == format!("write {MONTH} failed"))
        .expect("the seal that found no room");
    let written = refused
        + lines[refused..]
            .iter()
            .position(|line| {
                line.starts_with(&format!("write {MONTH} ")) && !line.ends_with("failed")
            })
            .expect("the seal that went again");
    assert!(
        !lines[refused..written]
            .iter()
            .any(|line| line.starts_with("write telemetry/log/")),
        "{lines:#?}"
    );
    // Where a step of the clock came between the hook and the close, the hook feeds the rows in
    // the flush after the seal instead: so it stays until the rows are on the disk.
    run.flush_until("the rows taken before the seal", |_| {
        run.ids_on_disk().len() == 6
    });
    run.flow().shared().before_sync.clear();
    // They count into a correction of the hour, in the seal of an hour after it.
    let began = Instant::now();
    while !same(&in_the_log(run.root.path()), &in_the_seals(run.root.path())) {
        assert!(began.elapsed() < PATIENCE, "{:#?}", seals(&run));
        run.step(FLUSH_EVERY);
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(questions(&in_the_seals(run.root.path())), 6);
}

/// A stop while a seal waits, then a start: the start counts the frames of the hour again from
/// the seal before it, and seals it. Break: start the counting past the hourly lists.
#[test]
fn a_start_after_a_seal_that_waited_counts_its_hour_again() {
    let mut run = Run::started();
    send(&run, 0, 4, NOW + 1);
    taken(&run);
    run.recorder.fail(Step::Write, MONTH, Errno::NOSPC);
    step_shown(&run, ONE_HOUR);
    run.flush_until("full", |flow| flow.health().full);
    assert!(run.stop());
    assert!(sealed(&run, NOW).is_none());
    run.start(free());
    run.until_started();
    assert_eq!(sealed(&run, NOW).unwrap().counters.queries, 4);
    counted_once(&run);
}

/// The place and the length of the frame of the seal of `hour` in the month file of [`MONTH`].
pub(super) fn seal_frame(run: &Run, hour: i64) -> (usize, usize) {
    let bytes = std::fs::read(run.root.path().join(MONTH)).unwrap();
    let mut at = 0;
    loop {
        let mut unpacked = Vec::new();
        let Ok(frame::Read::Valid { header, body }) =
            frame::read(&bytes, at, frame::Before::default(), &mut unpacked)
        else {
            panic!("no seal of {hour}");
        };
        if matches!(body, Body::Seal(seal) if seal.hour == hour) {
            return (at, header.frame_len());
        }
        at += header.frame_len();
    }
}

/// Write `version` into the frame at `at` of `len` bytes of the month file of [`MONTH`], with
/// its CRC.
pub(super) fn put_version(run: &Run, place: (usize, usize), version: u16) {
    put_version_of(&run.root.path().join(MONTH), place, version);
}

/// Write `version` into the frame at `at` of `len` bytes of the file at `path`, with its CRC.
fn put_version_of(path: &std::path::Path, (at, len): (usize, usize), version: u16) {
    let mut bytes = std::fs::read(path).unwrap();
    bytes[at + 6..at + 8].copy_from_slice(&version.to_le_bytes());
    let crc = frame::crc_for(&bytes[at..at + len]).unwrap();
    bytes[at + frame::CRC_AT..at + frame::CRC_AT + 4].copy_from_slice(&crc.to_le_bytes());
    std::fs::write(path, &bytes).unwrap();
}

/// A seal of a later version over rows of this version, then a downgrade, questions of three more
/// hours and an upgrade: the downgrade writes no seal. After the upgrade each of those hours has
/// a seal of its own with its lists, and every question counts once. Break: let the downgrade
/// write its seals, or close only at the end of the start.
#[test]
fn a_downgrade_writes_no_seal_and_every_question_counts_once_after_the_upgrade() {
    let mut run = Run::started();
    send(&run, 0, 2, NOW + 1);
    taken(&run);
    step_shown(&run, ONE_HOUR);
    until_sealed(&run, NOW);
    assert!(run.stop());
    let place = seal_frame(&run, NOW);
    put_version(&run, place, 2);
    let later = std::fs::read(run.root.path().join(MONTH)).unwrap();
    run.start(free());
    run.until_started();
    assert!(run.flow().health().rollups_stopped.is_some());
    // The rows of an hour are on the disk before the next hour starts, as at a real clock, where a
    // flush comes each minute. With the rollups off nothing splits a flush at an hour, so the rows
    // of three hours could go in one frame. The upgrade then counts the first hour as a correction.
    let mut rows = 2;
    for (n, count) in [(1, 3), (2, 2), (3, 2)] {
        send(&run, 10 * n as u64, count, NOW + n * HOUR_MS + 5 * 60_000);
        taken(&run);
        step_shown(&run, FLUSH_EVERY);
        rows += count;
        run.flush_until("the rows on the disk", |_| {
            run.ids_on_disk().len() as u64 == rows
        });
        run.step(ONE_HOUR);
    }
    assert_eq!(rows, 9);
    run.step(FLUSH_EVERY * 3);
    assert_eq!(std::fs::read(run.root.path().join(MONTH)).unwrap(), later);
    assert!(run.stop());
    // The upgrade reads the seal again.
    put_version(&run, place, 1);
    run.start(free());
    run.until_started();
    assert_eq!(run.flow().health().rollups_stopped, None);
    for (n, count) in [(1, 3), (2, 2), (3, 2)] {
        let seal = until_sealed(&run, NOW + n * HOUR_MS);
        assert_eq!((seal.hours, seal.counters.queries), (1, count));
        assert!(seal.lists.is_some(), "{seal:?}");
    }
    assert_eq!(questions(&in_the_seals(run.root.path())), 9);
    counted_once(&run);
}

/// The place and the length of the last frame of rows of the segment file `bytes`.
fn last_rows(bytes: &[u8]) -> (usize, usize) {
    let mut budget = frame::Budget::of_file(bytes);
    let mut before = frame::Before::default();
    let (mut at, mut last) = (0, None);
    while at < bytes.len() {
        let mut unpacked = Vec::new();
        match frame::state(bytes, at, before, &mut unpacked, &mut budget) {
            frame::State::Valid { header, .. } => {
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

/// A frame of rows of a later version past the last seal, then a downgrade: the rollups write
/// nothing more in the run, here nothing at all as no close of the start came before the frame,
/// and the log goes on. After the upgrade, which reads the frame, every
/// question counts once. Break: end the read of a segment at a frame of a later version as at
/// its end.
#[test]
fn a_segment_frame_of_a_later_version_keeps_the_rollups_off() {
    let mut run = Run::started();
    send(&run, 0, 2, NOW + 1);
    taken(&run);
    step_shown(&run, ONE_HOUR);
    until_sealed(&run, NOW);
    send(&run, 10, 3, NOW + HOUR_MS + 60_000);
    taken(&run);
    run.flush_until("the rows on the disk", |_| run.ids_on_disk().len() == 5);
    assert!(run.stop());
    let path = run
        .telemetry()
        .join(segment_paths(&run.telemetry()).pop().unwrap());
    let place = last_rows(&std::fs::read(&path).unwrap());
    put_version_of(&path, place, 2);
    let before = std::fs::read(run.root.path().join(MONTH)).unwrap();
    run.start(free());
    run.until_started();
    assert!(run.flow().health().rollups_stopped.is_some());
    send(&run, 20, 2, NOW + HOUR_MS + 10 * 60_000);
    taken(&run);
    step_shown(&run, ONE_HOUR);
    run.flush_until("the rows on the disk", |_| run.ids_on_disk().len() == 4);
    run.step(FLUSH_EVERY * 3);
    assert_eq!(std::fs::read(run.root.path().join(MONTH)).unwrap(), before);
    assert!(run.stop());
    // The upgrade reads the frame.
    put_version_of(&path, place, 1);
    run.start(free());
    run.until_started();
    assert_eq!(run.flow().health().rollups_stopped, None);
    assert_eq!(until_sealed(&run, NOW + HOUR_MS).counters.queries, 5);
    counted_once(&run);
}

/// A seal whose write failed for another cause than room waits: the health says why, and that
/// the store is not full. Break: say that the store is full at each wait.
#[test]
fn the_health_says_why_a_seal_waits() {
    let run = Run::started();
    send(&run, 0, 2, NOW + 1);
    taken(&run);
    run.recorder.fail(Step::Write, MONTH, Errno::IO);
    step_shown(&run, ONE_HOUR);
    run.flush_until("the wait", |flow| flow.health().rollups_waits.is_some());
    assert!(!run.flow().health().full);
    run.flush_until("the seal", |flow| flow.health().rollups_waits.is_none());
    assert_eq!(sealed(&run, NOW).unwrap().counters.queries, 2);
    counted_once(&run);
}

/// While a seal waits, the intake drops each item even where what waits for a sync is at its
/// bound: nothing then frees room. Break: wait for room before the drop of a seal that waits.
#[test]
fn a_seal_that_waits_drops_the_items_at_the_bound_of_the_intake() {
    let run = Run::started();
    send(&run, 0, 2, NOW + 1);
    taken(&run);
    run.recorder.fail(Step::Write, MONTH, Errno::NOSPC);
    step_shown(&run, ONE_HOUR);
    run.flush_until("full", |flow| flow.health().full);
    let shared = Arc::clone(run.flow().shared());
    shared.add_pending(TAKE_BOUND);
    let dropped = shared.dropped.total();
    send(&run, 10, 3, NOW + HOUR_MS + 5);
    taken(&run);
    assert!(shared.dropped.total() >= dropped + 3);
    shared.free_pending(TAKE_BOUND);
    run.flush_until("the seal", |flow| !flow.health().full);
    assert_eq!(sealed(&run, NOW).unwrap().counters.queries, 2);
}

/// The hourly lists of an hour whose write fails drop: the health counts them, and the seal says
/// that the hour has no list. Break: leave the count of the dropped lists out of the health.
#[test]
fn the_health_counts_the_hourly_lists_that_drop() {
    let run = Run::started();
    send(&run, 0, 2, NOW + 1);
    taken(&run);
    run.flush_until("the rows on the disk", |_| run.ids_on_disk().len() == 2);
    let segment = format!(
        "telemetry/{}",
        segment_paths(&run.telemetry()).pop().unwrap()
    );
    run.recorder.fail(Step::Write, &segment, Errno::NOSPC);
    step_shown(&run, ONE_HOUR);
    run.flush_until("the dropped lists", |flow| flow.health().lists_dropped == 1);
    let seal = until_sealed(&run, NOW);
    assert_eq!((seal.counters.queries, seal.lists), (2, None));
    counted_once(&run);
}

/// The length of the last start frame of the segment file `bytes`.
fn start_len(bytes: &[u8]) -> usize {
    let mut at = 0;
    let mut unpacked = Vec::new();
    let mut len = None;
    while let Ok(frame::Read::Valid { header, .. }) =
        frame::read(bytes, at, frame::Before::default(), &mut unpacked)
    {
        if header.kind == Kind::Start {
            len = Some(header.frame_len());
        }
        at += header.frame_len();
    }
    len.expect("a start frame")
}

/// Rows kept as one in 4: a frame of the open hour, and one of two hours on with the clock in the
/// open hour, so that no close comes before it. Then a stop.
fn two_sampled_frames(run: &mut Run) {
    let feed = run.flow().feed();
    for n in 0..3 {
        feed.record_stamped(row(NOW + 1, n).kept_one_in(OneIn::of(4)));
    }
    taken(run);
    run.flush_until("the rows of the open hour", |_| {
        run.ids_on_disk().len() == 3
    });
    for n in 3..6 {
        feed.record_stamped(row(NOW + 2 * HOUR_MS + 5, n).kept_one_in(OneIn::of(4)));
    }
    taken(run);
    run.flush_until("the rows two hours on", |_| run.ids_on_disk().len() == 6);
    drop(feed);
    assert!(run.stop());
}

/// A start whose close before a frame of a later hour seals the open segment by its size, with
/// the hourly lists of the hour that it closes: the next segment starts at one in 1, so its rows
/// kept as one in 4 take a run frame first, and weigh 4 in the lists after a restart. The start of
/// the rollups held them at that roll, so its head holds the bound from the data: the hour before
/// the latest row, two hours past the seals. Breaks: give the writer the run of the segment that
/// the start read, give that head the bound of the rollups that the start reads, and give it
/// `Unknown` at the start of the rollups.
#[test]
fn a_close_of_the_start_that_seals_the_segment_starts_the_next_at_one_in_one() {
    let mut run = Run::started();
    two_sampled_frames(&mut run);
    let telemetry = run.telemetry();
    let bytes = std::fs::read(telemetry.join("log/2026/12/03/001.seg")).unwrap();
    // The start frame of the next start fits, the hourly lists after it do not.
    run.size_bound = (valid_end(&bytes) + start_len(&bytes) + 8) as u64;
    run.clock.step_wall(3 * HOUR_MS);
    run.start(free());
    run.until_started();
    let files = super::testing::frames(&telemetry);
    assert_eq!(
        files.len(),
        2,
        "{:?}",
        files.iter().map(|file| &file.0).collect::<Vec<_>>()
    );
    let starts = files[0].1.iter().filter(|frame| frame.kind == Kind::Start);
    assert_eq!(starts.count(), 2, "the start frame in the first segment");
    assert!(
        files[1]
            .1
            .iter()
            .any(|frame| frame.kind == Kind::HourlyLists),
        "the close of the start seals the first segment"
    );
    // The start of the rollups held them at that roll, with frames left to count: the head of
    // the next segment holds the bound from the data.
    let tree = Tree::make(run.root.path(), "telemetry", free()).unwrap();
    let second = crate::segment::survey(&tree)
        .unwrap()
        .into_iter()
        .find(|known| known.number == Some(2))
        .unwrap();
    let bound = crate::frame::HeadBound::Open {
        hour: NOW + HOUR_MS,
        policy: false,
    };
    assert_eq!(second.bound, Some(bound));
    let now = NOW + 3 * HOUR_MS;
    let feed = run.flow().feed();
    for n in 6..9 {
        feed.record_stamped(row(now + 5, n).kept_one_in(OneIn::of(4)));
    }
    drop(feed);
    taken(&run);
    run.flush_until("the rows of the next segment", |_| {
        run.ids_on_disk().len() == 9
    });
    // The bound roll can seal segment 2 before the rows come. They then go into segment 3, which
    // starts at one in 1 as well.
    let kinds: Vec<Kind> = super::testing::frames(&telemetry)
        .iter()
        .skip(1)
        .map(|file| {
            file.1
                .iter()
                .map(|frame| frame.kind)
                .filter(|kind| matches!(kind, Kind::Run | Kind::Rows))
                .collect::<Vec<Kind>>()
        })
        .find(|kinds| !kinds.is_empty())
        .unwrap_or_default();
    assert_eq!(kinds, [Kind::Run, Kind::Rows]);
    assert!(run.stop());
    run.start(free());
    run.until_started();
    step_shown(&run, ONE_HOUR);
    let seal = until_sealed(&run, now);
    assert_eq!(seal.counters.queries, 3);
    let tree = Tree::make(run.root.path(), "telemetry", free()).unwrap();
    let mut lists = None;
    for path in segment_paths(&telemetry) {
        each_frame(&tree, &path, &mut |_, body| {
            if let Body::HourlyLists(found) = body
                && found.hour == now
            {
                lists = Some(OwnedLists::of(&found.lists));
            }
        })
        .unwrap();
    }
    let names = lists.unwrap().names.entries;
    let weights: Vec<u64> = names.iter().map(|(_, count, _)| *count).collect();
    assert_eq!(weights, [4, 4, 4], "{names:?}");
    counted_once(&run);
}

/// A row three days ahead of the clock, then rows of the open hour: the clock is in the open
/// hour, so no close comes before the row, which counts into a correction. No seal holds an hour
/// past the clock, and no question drops. Break: close the hours before the hour before a row
/// past the next hour, whatever the clock.
#[test]
fn a_row_days_ahead_of_the_clock_counts_into_a_correction() {
    let run = Run::started();
    let ahead = NOW + 3 * DAY_MS;
    send(&run, 0, 1, ahead);
    send(&run, 1, 3, NOW + 5);
    taken(&run);
    run.flush_until("the rows", |_| run.ids_on_disk().len() == 4);
    step_shown(&run, ONE_HOUR);
    let seal = until_sealed(&run, NOW);
    assert_eq!(seal.counters.queries, 3);
    assert!(
        seal.corrections.iter().any(|one| one.hour == ahead),
        "{seal:#?}"
    );
    let clock = run.flow().shared().clock.wall_ms();
    for seal in seals(&run) {
        let end = seal.hour + i64::from(seal.hours) * HOUR_MS;
        assert!(end <= clock, "a seal past the clock: {seal:#?}");
    }
    assert_eq!(run.flow().health().late_dropped, 0);
    counted_once(&run);
}

/// A start whose close before a frame of a later hour waits for room: the rollups stay on, the
/// writer holds its appends, and the close goes again after a minute; then the start counts the
/// rest of its frames, and each hour counts once. Break: keep the rollups off for the run where a
/// close of the start waits.
#[test]
fn a_close_of_the_start_that_waits_goes_again_from_the_writer() {
    let mut run = Run::started();
    two_sampled_frames(&mut run);
    run.clock.step_wall(3 * HOUR_MS);
    // The close of the start, and the close of the writer at once after it.
    run.recorder.fail(Step::Write, MONTH, Errno::NOSPC);
    run.recorder.fail(Step::Write, MONTH, Errno::NOSPC);
    run.start(free());
    run.until_started();
    run.flush_until("full", |flow| flow.health().full);
    let health = run.flow().health();
    assert_eq!(health.rollups_stopped, None);
    assert!(health.rollups_waits.is_some(), "{health:?}");
    // The writer says that there is room before it says that no seal waits.
    run.flush_until("the seal", |flow| {
        let health = flow.health();
        !health.full && health.rollups_waits.is_none()
    });
    let seal = sealed(&run, NOW).expect("the seal of the open hour");
    assert_eq!(seal.counters.queries, 3);
    let later = sealed(&run, NOW + 2 * HOUR_MS).expect("the seal of two hours on");
    assert_eq!(later.counters.queries, 3);
    counted_once(&run);
}
