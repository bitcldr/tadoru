//! The bound from the data in the heads that the writer opens: while the replay of the start waits,
//! where the rollups are off, and the bound roll in the branch where a seal waits. The roll of a
//! close of the replay for its lists is in `rollup_tests`, at the head of segment 2 of
//! `a_close_of_the_start_that_seals_the_segment_starts_the_next_at_one_in_one`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::time::Duration;

use super::FLUSH_EVERY;
use super::testing::{HOUR, NOW, PATIENCE, Run, send, step_shown, taken};
use crate::durable::Tree;
use crate::frame::{self, Body, HeadBound};
use crate::segment::{self, Rule, Start};

/// The month file of December 2026, the month of [`NOW`].
const DECEMBER: &str = "telemetry/rollups/2026-12.rollup";

/// The bound of the head of each segment of `run` on the disk, by its number. A survey that meets
/// a folder that the prune removes at that time goes again.
fn heads(run: &Run) -> Vec<(u64, HeadBound)> {
    let surveyed = (0..100)
        .find_map(|_| {
            let tree = Tree::make(run.root.path(), "telemetry", super::testing::free()).ok()?;
            segment::survey(&tree).ok()
        })
        .expect("a survey of the log");
    let mut heads: Vec<(u64, HeadBound)> = surveyed
        .iter()
        .filter_map(|known| known.number.zip(known.bound))
        .collect();
    heads.sort_unstable_by_key(|(number, _)| *number);
    heads
}

/// The start of the segment layer alone on the stopped `run`, with no bound: as a start of an
/// older build, it seals a newest that is sealed already by nothing, and opens what it opens with
/// `Unknown`. Where `seal`, the open segment is sealed after it.
fn layer_start(run: &Run, seal: bool) {
    let tree = Tree::make(run.root.path(), "telemetry", super::testing::free()).unwrap();
    let begin = Start {
        store: [7; 16],
        now: NOW,
        covered: None,
        size_bound: run.size_bound,
        bound: HeadBound::Unknown,
    };
    let log = segment::start(&tree, &begin).unwrap();
    match seal {
        true => drop(log.open.seal(Rule::Size).unwrap()),
        false => drop(log),
    }
}

/// A stopped run whose log has no seal and starts at segment 2, with `Unknown` in its head, as an
/// older build left it: the next start meets a hole with no head that holds a bound, so its
/// rollups take their bound from the clock, and the month of the clock lost its file. The mark of
/// that month fails with `errno` as many times as `fails`.
fn hole_of_the_clock(errno: rustix::io::Errno, fails: usize) -> Run {
    hole_of_the_clock_with(&vec![errno; fails])
}

/// [`hole_of_the_clock`], where the tries of the mark fail with each error of `errnos` in turn.
fn hole_of_the_clock_with(errnos: &[rustix::io::Errno]) -> Run {
    let mut run = Run::started();
    send(&run, 0, 3, NOW + 5 * 60_000);
    taken(&run);
    run.flush_until("the rows on the disk", |_| run.ids_on_disk().len() == 3);
    assert!(run.stop());
    layer_start(&run, true);
    layer_start(&run, false);
    let first = run.telemetry().join("log/2026/12/03/001.seg");
    std::fs::remove_file(first).unwrap();
    std::fs::remove_file(run.root.path().join(DECEMBER)).unwrap();
    assert_eq!(heads(&run), [(2, HeadBound::Unknown)]);
    let new = format!("{DECEMBER}{}", crate::durable::NEW);
    for errno in errnos {
        run.recorder
            .fail(crate::durable::Step::Create, &new, *errno);
    }
    run
}

/// Wait until the writer waits with nothing due at the time of the clock, or fail the test after
/// [`PATIENCE`].
fn idle(run: &Run) {
    let (told, heard) = std::sync::mpsc::channel();
    run.flow().shared().idle.set(move || {
        let _ = told.send(());
    });
    heard
        .recv_timeout(PATIENCE)
        .expect("the writer waits with nothing due");
}

/// Step the clock a flush at a time, `flushes` times, and wait for the writer to end each turn
/// that the step made due: the clock stands still until the writer waited twice with nothing due.
fn flushes(run: &Run, flushes: u32) {
    for _ in 0..flushes {
        run.step(FLUSH_EVERY);
        idle(run);
        idle(run);
    }
}

/// Whether a seal of the rollups holds the appends of the writer of `run`.
fn seal_waits(run: &Run) -> bool {
    run.flow()
        .shared()
        .seal_waits
        .load(std::sync::atomic::Ordering::Acquire)
}

/// A start whose replay waits for the mark of a month that lost its file, as an error of I/O
/// refuses it: the seal waits, and no row is appended. The bound roll still comes in that wait,
/// with the open hour of the rollups and the mark of the policy of the clock, and the mark of the
/// month is still not written when its head is durable. The intake drops the rows of the wait.
/// Once the mark is written, rows append again. Breaks: no bound roll in the branch where a seal waits, and that roll at a stop.
#[test]
fn the_bound_roll_comes_while_a_seal_waits_but_not_for_room() {
    let mut run = hole_of_the_clock(rustix::io::Errno::IO, 8);
    run.start(super::testing::free());
    run.until_started();
    // The intake drops each row while the seal waits.
    send(&run, 100, 2, NOW + 5 * 60_000);
    taken(&run);
    run.flush_until("the bound roll", |_| heads(&run).len() == 2);
    let rolled = heads(&run);
    // The hole of the clock leaves the hour of NOW dark, so the rollups reopen at the hour after
    // it, and that open hour is the bound while the replay waits.
    let bound = HeadBound::Open {
        hour: NOW + HOUR,
        policy: true,
    };
    assert_eq!(rolled[1].1, bound, "{rolled:?}");
    assert!(
        !run.root.path().join(DECEMBER).exists(),
        "the replay waits for the mark"
    );
    assert!(run.ids_on_disk().is_empty(), "no row while the seal waits");
    run.flush_until("the mark of the month", |_| {
        run.root.path().join(DECEMBER).exists()
    });
    run.flush_until("the end of the wait", |flow| {
        !flow
            .shared()
            .seal_waits
            .load(std::sync::atomic::Ordering::Acquire)
    });
    send(&run, 200, 2, NOW + 6 * 60_000);
    taken(&run);
    run.flush_until("the rows after the mark", |_| run.ids_on_disk().len() == 2);
    assert_eq!(heads(&run), rolled, "one roll");
}

/// The same wait, but for room: the rollups wait for room for the mark, so the bound roll waits
/// too, as a roll takes room that the seal needs. Break: the bound roll in a wait for room.
#[test]
fn no_bound_roll_comes_while_a_seal_waits_for_room() {
    let mut run = hole_of_the_clock(rustix::io::Errno::NOSPC, 8);
    run.start(super::testing::free());
    run.until_started();
    run.flush_until("full", |flow| flow.health().full);
    flushes(&run, 2);
    assert!(seal_waits(&run), "the seal still waits");
    assert_eq!(heads(&run), [(2, HeadBound::Unknown)]);
}

/// The same wait, where the read of the bound of the start failed: the latest question is not
/// known, so no head takes a bound from the data until the replay is done, and no bound roll comes
/// in the wait. Break: a latest question that is not known read as no question.
#[test]
fn with_no_latest_question_no_bound_roll_comes_while_the_replay_waits() {
    let mut run = hole_of_the_clock(rustix::io::Errno::IO, 8);
    run.no_start_bound();
    run.start(super::testing::free());
    run.until_started();
    flushes(&run, 4);
    assert!(seal_waits(&run), "the seal still waits");
    assert!(
        !run.root.path().join(DECEMBER).exists(),
        "the replay still waits"
    );
    assert_eq!(heads(&run), [(2, HeadBound::Unknown)]);
}

/// A frame of a gap of a later version, numbered `number`, at `at`: no build of today reads it.
fn later_frame(number: u32, at: i64) -> Vec<u8> {
    let gap = Body::Gap(frame::Gap {
        from_at: at,
        to_at: at + 1_000,
        rows: Some(3),
        cause: frame::GapCause::Dropped,
    });
    let mut bytes = frame::write(number, &gap).unwrap();
    bytes[6] = 2;
    let crc = frame::crc_for(&bytes).unwrap();
    bytes[frame::CRC_AT..frame::CRC_AT + 4].copy_from_slice(&crc.to_le_bytes());
    bytes
}

/// A run whose rollups are off, as a frame of a later version in segment 1 leaves them: the head
/// of the start holds the bound from the data, the open hour after the seals. A frame of rows of
/// ten hours later that the writer cannot encode drops, and raises nothing. Live rows of three
/// hours later, ahead of the clock, raise the bound once their frame is on the disk, so the heads
/// of the rolls by size after them hold the hour before that hour. A group of counts of five hours
/// later raises it in the same way. Breaks: the rollups off give `Unknown`, a frame of rows or of
/// counts that does not raise the latest question, and a frame that raises it before its append.
#[test]
fn with_the_rollups_off_each_roll_takes_the_bound_from_the_data() {
    let mut run = Run::started();
    send(&run, 0, 3, NOW + 5 * 60_000);
    taken(&run);
    run.flush_until("the rows on the disk", |_| run.ids_on_disk().len() == 3);
    assert!(run.stop());
    let path = run.telemetry().join("log/2026/12/03/001.seg");
    let mut bytes = std::fs::read(&path).unwrap();
    bytes.extend_from_slice(&later_frame(90, NOW));
    std::fs::write(&path, &bytes).unwrap();
    run.size_bound = 4 << 10;
    run.start(super::testing::free());
    run.until_started();
    assert!(run.flow().health().rollups_stopped.is_some());
    let open = |hour| HeadBound::Open {
        hour,
        policy: false,
    };
    assert_eq!(heads(&run).last().unwrap().1, open(NOW));
    // A frame of a far hour that drops.
    run.flow()
        .shared()
        .unencodable
        .lock()
        .unwrap()
        .push(frame::Kind::Rows);
    send(&run, 1_000, 1, NOW + 10 * HOUR);
    taken(&run);
    flushes(&run, 2);
    // Rows of three hours later, then more rows that roll after them.
    let mut next = 2_000;
    let mut rolls = |at: i64| {
        let before = heads(&run).len();
        send(&run, next, 2_000, at);
        next += 2_000;
        taken(&run);
        run.flush_until("a roll by size", |_| heads(&run).len() > before);
        flushes(&run, 2);
        heads(&run).last().unwrap().1
    };
    rolls(NOW + 3 * HOUR + 1);
    assert_eq!(rolls(NOW + 3 * HOUR + 2), open(NOW + 2 * HOUR));
    // A group of counts of five hours later, then rows that roll.
    run.flow()
        .feed()
        .count(super::testing::count(NOW + 5 * HOUR, 1));
    taken(&run);
    flushes(&run, 2);
    assert_eq!(rolls(NOW + 3 * HOUR + 3), open(NOW + 4 * HOUR));
}

/// A stop while a seal waits and the bound roll is owed: the last flush of the stop rolls by no
/// bound. Break: the bound roll at a stop.
#[test]
fn no_bound_roll_comes_at_a_stop() {
    let mut run = hole_of_the_clock(rustix::io::Errno::IO, 50);
    run.start(super::testing::free());
    run.until_started();
    send(&run, 100, 2, NOW + 5 * 60_000);
    taken(&run);
    assert!(run.stop());
    assert_eq!(heads(&run), [(2, HeadBound::Unknown)]);
}

/// A run whose start reads no bound, so the bound roll is owed, and whose first close after the
/// sync of a flush finds no room for its seal: the roll waits in that turn too, as the seal takes
/// the room first. Once the seal goes, the roll comes. Break: a bound roll in the turn of a close
/// that waits for room.
#[test]
fn no_bound_roll_comes_in_the_turn_of_a_close_that_finds_no_room() {
    let mut run = Run::started();
    send(&run, 0, 3, NOW + 1);
    taken(&run);
    run.flush_until("the rows on the disk", |_| run.ids_on_disk().len() == 3);
    assert!(run.stop());
    layer_start(&run, true);
    // The start comes 30 seconds before the end of the hour of the rows, so no close is due at
    // the start, and the first flush, a minute later, is the first that closes that hour.
    run.clock.step_wall(HOUR - 30_000);
    for _ in 0..3 {
        run.recorder.fail(
            crate::durable::Step::Write,
            DECEMBER,
            rustix::io::Errno::NOSPC,
        );
    }
    run.no_start_bound();
    run.start(super::testing::free());
    run.until_started();
    assert_eq!(heads(&run)[1], (2, HeadBound::Unknown));
    run.step(FLUSH_EVERY);
    idle(&run);
    idle(&run);
    assert!(run.flow().health().full, "the seal waits for room");
    assert_eq!(heads(&run).len(), 2, "{:?}", heads(&run));
    run.flush_until("the seal", |flow| !flow.health().full);
    run.flush_until("the bound roll", |_| heads(&run).len() == 3);
}

/// A log of segments 1 and 3, with no seal and no question, whose segment 2 went, and whose
/// segment 3 holds a frame of a later version, so the rollups stay off. The start has no base, as
/// nothing bounds what segment 2 held. So a live row, a roll by size and a restart leave each head
/// past it `Unknown`. Break: a base with no hour where such evidence stands.
#[test]
fn a_missing_segment_with_no_seal_gives_no_bound_through_a_run() {
    let mut run = Run::new();
    run.size_bound = 4 << 10;
    layer_start(&run, true);
    layer_start(&run, true);
    layer_start(&run, false);
    let third = run.telemetry().join("log/2026/12/03/003.seg");
    let mut bytes = std::fs::read(&third).unwrap();
    bytes.extend_from_slice(&later_frame(9, NOW));
    std::fs::write(&third, &bytes).unwrap();
    std::fs::remove_file(run.telemetry().join("log/2026/12/03/002.seg")).unwrap();
    for round in 0..2 {
        run.start(super::testing::free());
        run.until_started();
        assert!(run.flow().health().rollups_stopped.is_some());
        let before = heads(&run).len();
        send(&run, 10_000 * (round + 1), 2_000, NOW + HOUR);
        taken(&run);
        run.flush_until("a roll by size", |_| heads(&run).len() > before);
        flushes(&run, 2);
        let past: Vec<_> = heads(&run)
            .into_iter()
            .filter(|(number, _)| *number > 3)
            .collect();
        assert!(
            past.iter().all(|(_, bound)| *bound == HeadBound::Unknown),
            "round {round}: {past:?}"
        );
        assert!(run.stop());
    }
}

/// A log with seals whose segment 2 holds a frame of a later version, so the rollups stay off, and
/// whose newest segment 3 holds `Unknown` in its head, as a start of an older build left it: the
/// start takes segment 3 up again. The start had a bound from the data, so `run` owes the bound
/// roll with the rollups off. Segment 1 opened a new store, so its head holds `Empty`.
fn off_with_an_unknown_newest() -> Run {
    let mut run = Run::started();
    send(&run, 0, 3, NOW + 5 * 60_000);
    taken(&run);
    for _ in 0..3 {
        step_shown(&run, Duration::from_secs(3600));
    }
    run.flush_until("the seals of three hours", |_| {
        run.root.path().join(DECEMBER).exists()
            && crate::rollup::Months::read(
                &Tree::make(run.root.path(), "telemetry", super::testing::free()).unwrap(),
            )
            .unwrap()
            .seals()
            .iter()
            .any(|seal| seal.hour + i64::from(seal.hours) * HOUR >= NOW + 3 * HOUR)
    });
    assert!(run.stop());
    layer_start(&run, true);
    layer_start(&run, false);
    let second = run.telemetry().join("log/2026/12/03/002.seg");
    let mut bytes = std::fs::read(&second).unwrap();
    bytes.extend_from_slice(&later_frame(9, NOW));
    std::fs::write(&second, &bytes).unwrap();
    layer_start(&run, false);
    assert_eq!(
        heads(&run),
        [
            (1, HeadBound::Empty),
            (2, HeadBound::Unknown),
            (3, HeadBound::Unknown)
        ]
    );
    run
}

/// The bound roll with the rollups off: the start had a bound from the data, so the writer owes
/// the roll at its start, and the next head takes that bound. Break: the writer owes no roll at
/// its start.
#[test]
fn with_the_rollups_off_the_bound_roll_comes_from_the_start() {
    let mut run = off_with_an_unknown_newest();
    run.start(super::testing::free());
    run.until_started();
    assert!(run.flow().health().rollups_stopped.is_some());
    run.flush_until("the bound roll", |_| heads(&run).len() == 4);
    assert!(
        matches!(heads(&run)[3].1, HeadBound::Open { policy: false, .. }),
        "{:?}",
        heads(&run)
    );
}

/// The carrier with the rollups off: the start had a bound from the data, so the prune keeps the
/// newest head with a bound, segment 1, against the target of the size while the roll that would
/// give a newer one waits for a slot of the count. Break: a run with the rollups off that keeps
/// no carrier where its start had a bound.
#[test]
fn with_the_rollups_off_and_a_bound_the_prune_keeps_the_carrier() {
    use crate::retention::Policy;
    let mut run = off_with_an_unknown_newest();
    let room = Policy {
        limit: 1 << 30,
        target: 1 << 30,
        max_segments: 8,
    };
    run.policy = Some(room);
    run.start(super::testing::free());
    run.until_started();
    let account = std::sync::Arc::clone(run.account.as_ref().unwrap());
    account.set_policy(Policy {
        target: 0,
        max_segments: 3,
        ..room
    });
    flushes(&run, 3);
    assert_eq!(heads(&run).len(), 3, "the roll waits for a slot");
    assert_eq!(heads(&run)[0], (1, HeadBound::Empty), "the carrier stays");
}

/// A mark of a lost month that first finds no room, then fails with an error of I/O, and stays
/// unwritten: the seal now waits for the error, not for room, so the bound roll comes while the
/// mark is still not on the disk. Break: a wait for room of an earlier try that stays.
#[test]
fn the_bound_roll_comes_once_the_wait_is_no_longer_for_room() {
    let mut errnos = vec![rustix::io::Errno::NOSPC];
    errnos.extend(std::iter::repeat_n(rustix::io::Errno::IO, 40));
    let mut run = hole_of_the_clock_with(&errnos);
    run.start(super::testing::free());
    run.until_started();
    run.flush_until("the bound roll", |_| heads(&run).len() == 2);
    assert!(
        !run.root.path().join(DECEMBER).exists(),
        "the mark is still not written"
    );
    assert!(!run.flow().health().full, "the wait is not for room");
}
