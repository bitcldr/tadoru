//! The bound in the heads that the writer writes. Each live open takes the open hour of the
//! rollups. The bound roll comes once for each start whose segment holds none. It does not come
//! where the rollups are off and the start had no bound from the data, where a job of a redaction
//! is in work, where no room stands, while a seal waits for room, or at a stop.
//! Each start here takes no bound from the data, by the hook of a read of the bound that fails, so
//! its heads hold none until the bound roll.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;
use std::time::Duration;

use super::FLUSH_EVERY;
use super::testing::{HOUR, NOW, PATIENCE, Run, free, send, taken, until};
use crate::Column;
use crate::durable::Tree;
use crate::frame::HeadBound;
use crate::retention::Policy;
use crate::segment::{self, Rule, Start};

/// An hour of the clock.
const ONE_HOUR: Duration = Duration::from_secs(3600);

/// The store of the runs of the tests.
const STORE: [u8; 16] = [7; 16];

/// `Open` of the hour `hour`, of no policy.
const fn open(hour: i64) -> HeadBound {
    HeadBound::Open {
        hour,
        policy: false,
    }
}

/// The bound of the head of each segment of `run` on the disk, by its number. A survey that meets
/// a folder that the prune removes at that time goes again.
fn heads(run: &Run) -> Vec<(u64, HeadBound)> {
    let surveyed = (0..100)
        .find_map(|_| {
            let tree = Tree::make(run.root.path(), "telemetry", free()).ok()?;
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

/// Seal the newest segment of the stopped `run`, as a run that ended at the bound of its size
/// leaves it: the next start opens a new segment.
fn seal_newest(run: &Run) {
    let tree = Tree::make(run.root.path(), "telemetry", free()).unwrap();
    let begin = Start {
        store: STORE,
        now: NOW,
        covered: None,
        size_bound: run.size_bound,
        bound: crate::frame::HeadBound::Unknown,
    };
    let log = segment::start(&tree, &begin).unwrap();
    log.open.seal(Rule::Size).unwrap();
}

/// A run of three rows in segment 1, stopped, with segment 1 sealed.
fn sealed_run() -> Run {
    let mut run = Run::started();
    send(&run, 0, 3, NOW + 1);
    taken(&run);
    assert!(run.stop());
    seal_newest(&run);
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
/// that the step made due. The clock stands still until the writer waited twice with nothing due.
/// The first wait can come of a look at the clock before the step. The second comes after a look
/// past it, so each turn of that time ended.
fn flushes(run: &Run, flushes: u32) {
    for _ in 0..flushes {
        run.step(FLUSH_EVERY);
        idle(run);
        idle(run);
    }
}

/// A start past a sealed segment opens segment 2 with `Unknown`. Once the rollups counted every
/// frame, the bound roll seals it, and segment 3 opens with the open hour of the rollups. It
/// rolls once: more flushes and rows give no fourth segment, and the rows go into segment 3.
/// Break: no bound roll, or a bound roll at each turn.
#[test]
fn a_start_past_a_sealed_segment_rolls_once_to_a_head_with_the_open_hour() {
    let mut run = sealed_run();
    run.no_start_bound();
    run.start(free());
    run.until_started();
    run.flush_until("the bound roll", |_| heads(&run).len() == 3);
    assert_eq!(
        heads(&run),
        [
            (1, HeadBound::Empty),
            (2, HeadBound::Unknown),
            (3, open(NOW))
        ]
    );
    send(&run, 10, 3, NOW + 2);
    taken(&run);
    run.flush_until("the rows on the disk", |_| run.ids_on_disk().len() == 6);
    flushes(&run, 5);
    assert_eq!(heads(&run).len(), 3, "{:?}", heads(&run));
    assert!(run.stop());
    // A start that takes segment 3 up again keeps its bound, and does not roll.
    run.start(free());
    run.until_started();
    flushes(&run, 5);
    assert_eq!(heads(&run).len(), 3, "{:?}", heads(&run));
}

/// A run whose rollups are off, as a month file of a later version leaves them: the start opens
/// segment 2 with `Unknown`, and no bound roll comes, as no head with a bound can come. The rollups
/// never start, so the run owes no bound, and this holds no check of the bound roll itself.
#[test]
fn a_run_with_the_rollups_off_rolls_by_no_bound() {
    let mut run = sealed_run();
    // The seal of the hours before the first start, as a later version writes it: the rollups
    // stay off.
    let place = super::rollup_tests::seal_frame(&run, NOW - 10 * HOUR);
    super::rollup_tests::put_version(&run, place, 2);
    run.start(free());
    run.until_started();
    assert!(run.flow().health().rollups_stopped.is_some());
    send(&run, 10, 3, NOW + 2);
    taken(&run);
    run.flush_until("the rows on the disk", |_| run.ids_on_disk().len() == 6);
    flushes(&run, 5);
    assert_eq!(
        heads(&run),
        [(1, HeadBound::Empty), (2, HeadBound::Unknown)]
    );
}

/// A job of a redaction in work after a start past a sealed segment: no bound roll comes while it
/// is in work. Once the epoch of a read ends, the boundary of the job rolls. Its head takes the
/// open hour of the rollups, so no bound roll follows. Break: the bound roll runs in a job.
#[test]
fn a_job_of_a_redaction_holds_the_bound_roll_and_its_boundary_gives_the_bound() {
    let mut run = sealed_run();
    run.no_start_bound();
    run.start(free());
    run.until_started();
    // No flush came yet, as the clock did not move.
    assert_eq!(
        heads(&run),
        [(1, HeadBound::Empty), (2, HeadBound::Unknown)]
    );
    let shared = Arc::clone(run.flow().shared());
    // The epoch keeps the job before its boundary.
    let epoch = shared.enter_epoch();
    run.flow()
        .redact(Column::Client, false, "admin", NOW, PATIENCE)
        .unwrap();
    until("step 2", || shared.lock().redaction.after_step_2);
    flushes(&run, 5);
    assert_eq!(
        heads(&run),
        [(1, HeadBound::Empty), (2, HeadBound::Unknown)],
        "no roll in the job"
    );
    shared.leave_epoch(epoch);
    run.flush_until("the boundary", |_| heads(&run).len() == 3);
    flushes(&run, 10);
    assert_eq!(
        heads(&run),
        [
            (1, HeadBound::Empty),
            (2, HeadBound::Unknown),
            (3, open(NOW))
        ]
    );
}

/// The open hour of the rollups moves with a close, and each roll after it takes the new hour:
/// rows of three hours, with segments small enough that the rows and the hourly lists of each hour
/// roll. Each head that a roll of rows opens holds the open hour at its open, exactly. A close
/// that rolls for its lists gives the open hour at the time that it took the rollups. Breaks: the
/// open takes the bound of the last close, and an open while a close holds the rollups writes
/// `Unknown`.
#[test]
fn each_roll_takes_the_open_hour_of_the_rollups_at_its_open() {
    let mut run = Run::new();
    run.size_bound = 4 << 10;
    run.start(free());
    run.until_started();
    let mut in_a_close = 0;
    for hour in 0..3i64 {
        if hour > 0 {
            let closing = heads(&run).len();
            run.step(ONE_HOUR);
            super::rollup_tests::until_sealed(&run, NOW + (hour - 1) * HOUR);
            flushes(&run, 2);
            // The hourly lists of the close roll while it holds the rollups: those heads take
            // the open hour at the take.
            for (number, bound) in heads(&run).into_iter().skip(closing) {
                assert_eq!(bound, open(NOW + (hour - 1) * HOUR), "segment {number}");
                in_a_close += 1;
            }
        }
        let before = heads(&run).len();
        send(&run, 10_000 * hour as u64, 2_000, NOW + hour * HOUR + 1);
        taken(&run);
        run.flush_until(&format!("a roll in hour {hour}"), |_| {
            heads(&run).len() > before
        });
        for (number, bound) in heads(&run).into_iter().skip(before) {
            assert_eq!(bound, open(NOW + hour * HOUR), "segment {number}");
        }
    }
    assert!(in_a_close > 0, "no roll in a close");
}

/// A start at the most segment files, with no covered segment: the bound roll waits, as the
/// next segment has no slot, and the rows go into the open segment, none dropped. Once the days
/// of retention take segment 1, a head with the open hour of the rollups comes, once. Break: the
/// bound roll runs with no check of the slot.
#[test]
fn at_the_most_segment_files_the_bound_roll_waits_and_drops_no_row() {
    let mut run = sealed_run();
    run.retention_days = 1;
    run.policy = Some(Policy {
        limit: 1 << 40,
        target: 1 << 40,
        max_segments: 2,
    });
    run.no_start_bound();
    run.start(free());
    run.until_started();
    send(&run, 10, 3, NOW + 2);
    taken(&run);
    run.flush_until("the rows on the disk", |_| run.ids_on_disk().len() == 6);
    flushes(&run, 5);
    assert_eq!(
        heads(&run),
        [(1, HeadBound::Empty), (2, HeadBound::Unknown)]
    );
    assert_eq!(run.flow().shared().dropped.total(), 0);
    // A day and more on: the seals cover segment 1, and its days are past.
    run.clock.step_wall(26 * HOUR);
    run.flush_until("a head with the bound", |_| {
        heads(&run)
            .last()
            .is_some_and(|(_, bound)| matches!(bound, HeadBound::Open { .. }))
    });
    let later = heads(&run);
    let hour = (NOW + 26 * HOUR).div_euclid(HOUR) * HOUR;
    assert_eq!(later.last().unwrap().1, open(hour), "{later:?}");
    flushes(&run, 5);
    assert_eq!(heads(&run), later, "one roll");
    // The rows that went, went by their days.
    assert_eq!(run.flow().shared().dropped.total(), 0);
}

/// A start whose account holds less than a step of room: the bound roll waits, and the rows go
/// into the open segment, none dropped. Once the seals cover segment 1, the prune takes it, the
/// carrier too as the roll does not fit, and the bound roll comes once. Segment 2 then goes too,
/// as the open head holds the bound. Break: the bound roll runs with no check of the room.
#[test]
fn with_no_room_for_a_roll_the_bound_roll_waits_and_drops_no_row() {
    let mut run = Run::started();
    send(&run, 0, 2_000, NOW + 1);
    taken(&run);
    assert!(run.stop());
    seal_newest(&run);
    let tree = Tree::make(run.root.path(), "telemetry", free()).unwrap();
    let used = crate::retention::bind(&tree, Policy::of(1 << 40, run.size_bound))
        .unwrap()
        .usage()
        .bytes;
    run.policy = Some(Policy {
        limit: used + segment::ROOM_STEP - 1,
        target: 0,
        max_segments: 8,
    });
    run.no_start_bound();
    run.start(free());
    run.until_started();
    send(&run, 5_000, 3, NOW + 2);
    taken(&run);
    run.flush_until("the rows on the disk", |_| run.ids_on_disk().len() == 2_003);
    flushes(&run, 5);
    assert_eq!(
        heads(&run),
        [(1, HeadBound::Empty), (2, HeadBound::Unknown)]
    );
    assert_eq!(run.flow().shared().dropped.total(), 0);
    // The seals of three hours cover segment 1 and the rows of segment 2.
    for _ in 0..3 {
        run.step(ONE_HOUR);
    }
    run.flush_until("a head with the bound", |_| {
        heads(&run)
            .last()
            .is_some_and(|(_, bound)| matches!(bound, HeadBound::Open { .. }))
    });
    flushes(&run, 5);
    // Segment 2 went once the head of segment 3 held the bound.
    assert_eq!(heads(&run), [(3, open(NOW + 3 * HOUR))]);
    assert_eq!(run.flow().shared().dropped.total(), 0);
}

/// A start whose start frame does not fit the newest segment seals it first, and opens the next
/// with the bound of the start: the open hour after the seals of the empty hours before the
/// rows, which the rows of that hour do not pass. So no bound roll follows. Break: the seal before
/// the start frame writes `Unknown`.
#[test]
fn the_seal_before_the_start_frame_opens_with_the_bound_of_the_start() {
    let mut run = Run::started();
    send(&run, 0, 50, NOW);
    taken(&run);
    assert!(run.stop());
    let bytes = std::fs::read(run.telemetry().join("log/2026/12/03/001.seg")).unwrap();
    run.size_bound = super::testing::valid_end(&bytes) as u64 + 8;
    run.start(free());
    run.until_started();
    assert_eq!(heads(&run), [(1, HeadBound::Empty), (2, open(NOW))]);
    flushes(&run, 5);
    assert_eq!(heads(&run).len(), 2, "no bound roll: {:?}", heads(&run));
}

/// The offset and the length of the first frame of `kind` of the segment file `bytes`.
fn frame_of(bytes: &[u8], kind: crate::frame::Kind) -> (usize, usize) {
    let mut at = 0;
    loop {
        let mut unpacked = Vec::new();
        let Ok(crate::frame::Read::Valid { header, .. }) =
            crate::frame::read(bytes, at, crate::frame::Before::default(), &mut unpacked)
        else {
            panic!("no frame of {kind:?}");
        };
        if header.kind == kind {
            return (at, header.frame_len());
        }
        at += header.frame_len();
    }
}

/// A sealed newest segment whose frame of counts no longer reads: the start opens the next
/// segment with `Unknown`, as no head reads a value from the frames. Once the rollups counted
/// every frame that reads, the bound roll gives the next head the open hour. Break: the start
/// gives a new segment past a newest whose frame does not read `Empty`.
#[test]
fn a_sealed_newest_whose_frame_of_counts_does_not_read_rolls_to_the_open_hour() {
    let mut run = Run::started();
    send(&run, 0, 3, NOW + 1);
    run.flow().feed().count(super::testing::count(NOW + 2, 1));
    taken(&run);
    run.flush_until("the counts on the disk", |_| {
        super::testing::counted(&super::testing::all_frames(&run)) == 1
    });
    assert!(run.stop());
    seal_newest(&run);
    let path = run.telemetry().join("log/2026/12/03/001.seg");
    let mut bytes = std::fs::read(&path).unwrap();
    let (at, len) = frame_of(&bytes, crate::frame::Kind::Counts);
    bytes[at + len - 1] ^= 0xff;
    std::fs::write(&path, &bytes).unwrap();
    run.no_start_bound();
    run.start(free());
    run.until_started();
    assert_eq!(heads(&run)[1], (2, HeadBound::Unknown));
    run.flush_until("the bound roll", |_| heads(&run).len() == 3);
    assert_eq!(heads(&run)[2], (3, open(NOW)));
}

/// A start whose close before a frame of a later hour waits for room: frames of the start wait for
/// their count, so the rollups give no bound, and no bound roll comes while the close waits. Once
/// the seal goes, the start counts the rest of its frames, and the bound roll gives the next head
/// the open hour. No flush goes on while the seal waits, so this holds no check of the bound roll
/// itself.
#[test]
fn no_bound_roll_comes_while_frames_of_the_start_wait_for_their_count() {
    let mut run = Run::started();
    send(&run, 0, 3, NOW + 1);
    taken(&run);
    send(&run, 10, 3, NOW + HOUR + 1);
    taken(&run);
    run.flush_until("the rows on the disk", |_| run.ids_on_disk().len() == 6);
    assert!(run.stop());
    seal_newest(&run);
    run.clock.step_wall(3 * HOUR);
    // The close of the start, and the close of the writer at once after it.
    let month = "telemetry/rollups/2026-12.rollup";
    run.recorder
        .fail(crate::durable::Step::Write, month, rustix::io::Errno::NOSPC);
    run.recorder
        .fail(crate::durable::Step::Write, month, rustix::io::Errno::NOSPC);
    run.no_start_bound();
    run.start(free());
    run.until_started();
    run.flush_until("full", |flow| flow.health().full);
    flushes(&run, 1);
    assert_eq!(
        heads(&run),
        [(1, HeadBound::Empty), (2, HeadBound::Unknown)]
    );
    run.flush_until("the seal", |flow| !flow.health().full);
    run.flush_until("the bound roll", |_| heads(&run).len() == 3);
    assert_eq!(heads(&run)[2], (3, open(NOW + 3 * HOUR)));
}

/// The first hour of the last seal of the month files of `run`, and the end of its hours.
fn last_seal(run: &Run) -> (i64, i64) {
    let tree = Tree::make(run.root.path(), "telemetry", free()).unwrap();
    let months = crate::rollup::Months::read(&tree).unwrap();
    months
        .seals()
        .into_iter()
        .map(|seal| (seal.hour, seal.hour + i64::from(seal.hours) * HOUR))
        .max_by_key(|(_, end)| *end)
        .unwrap()
}

/// A run whose rollups are off keeps no carrier: it writes no head with a bound, so a segment that
/// waited for one would stand against the target for the whole run. Segment 1, covered by the
/// seals, with the only head that holds a bound, goes by the target at once. Break: the prune of a
/// run with the rollups off keeps the carrier.
#[test]
fn a_run_with_the_rollups_off_keeps_no_carrier() {
    let mut run = Run::started();
    send(&run, 0, 3, NOW + 1);
    taken(&run);
    super::rollup_tests::until_sealed(&run, NOW);
    // The seals of four hours on, past the hour of the rows, each on its own: one seal of all four
    // would be the last one, which a later version writes below, and no seal before it would cover
    // segment 1.
    for hour in 2..=5 {
        run.step(ONE_HOUR);
        run.flush_until("the seal of one more hour", |_| {
            last_seal(&run).1 >= NOW + hour * HOUR
        });
    }
    assert!(run.stop());
    seal_newest(&run);
    // The last seal, as a later version writes it: the rollups stay off, and the seals before it
    // still cover segment 1.
    let place = super::rollup_tests::seal_frame(&run, last_seal(&run).0);
    super::rollup_tests::put_version(&run, place, 2);
    run.policy = Some(Policy {
        limit: 1 << 40,
        target: 0,
        max_segments: 8,
    });
    run.start(free());
    run.until_started();
    assert!(run.flow().health().rollups_stopped.is_some());
    run.flush_until("the prune of segment 1", |_| {
        heads(&run).first().is_some_and(|(number, _)| *number != 1)
    });
    assert_eq!(heads(&run), [(2, HeadBound::Unknown)]);
}

/// A roll by the day whose new segment finds no room for its head: ten refusals of the room of its
/// `fallocate`, which its open and several of its next tries meet, so a try after the open waits
/// again. The writes do not stop, the log says that it is full and drops its rows, and the file of
/// the new segment stands alone in the folder of its day. Once the refusals are spent, its head
/// goes into that same file under the same number, the log is no longer full, and its rows reach
/// the disk. Breaks: a head that finds no room twice is `Broken` again, and the writes stop; the
/// writer opens a new file at each try, and a second file takes the number; a try after the open
/// that waits again stops the writes.
#[test]
fn a_new_segment_whose_head_finds_no_room_waits_for_room_under_its_number() {
    let run = Run::started();
    send(&run, 0, 2, NOW + 1);
    taken(&run);
    run.flush_until("the rows on the disk", |_| run.ids_on_disk().len() == 2);
    let next = "telemetry/log/2026/12/04/001.seg";
    for _ in 0..10 {
        run.recorder.fail(
            crate::durable::Step::Allocate,
            next,
            rustix::io::Errno::NOSPC,
        );
    }
    run.clock.step_wall(24 * HOUR);
    // One row at each look, so each turn of the writer has input to write.
    let next_row = std::cell::Cell::new(10_u64);
    let ask = || {
        let n = next_row.get();
        next_row.set(n + 1);
        send(&run, n, 1, NOW + 24 * HOUR + 1 + i64::try_from(n).unwrap());
    };
    run.flush_until("a log full for the head of its next segment", |flow| {
        ask();
        flow.health().full
    });
    let health = run.flow().health();
    assert_eq!(health.writes_stopped, None, "{health:?}");
    let folder = run.root.path().join("telemetry/log/2026/12/04");
    let names = || -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(&folder)
            .map(|entries| {
                entries
                    .filter_map(Result::ok)
                    .map(|entry| entry.file_name().to_string_lossy().into_owned())
                    .collect()
            })
            .unwrap_or_default();
        names.sort();
        names
    };
    assert_eq!(names(), ["001.seg"]);
    run.flush_until("the log writes again", |flow| {
        ask();
        !flow.health().full
    });
    let n = next_row.get();
    send(&run, n, 3, NOW + 24 * HOUR + 1 + i64::try_from(n).unwrap());
    taken(&run);
    run.flush_until("the rows of after the wait on the disk", |_| {
        let ids = run.ids_on_disk();
        ids.len() >= 5
    });
    assert_eq!(run.flow().health().writes_stopped, None);
    assert_eq!(names(), ["001.seg"], "a second file took the number");
    // Each refusal fired, so the tries after the open waited too.
    let failed = format!("fallocate {next} failed");
    let refusals = run
        .recorder
        .lines(0)
        .iter()
        .filter(|line| **line == failed)
        .count();
    assert_eq!(refusals, 10);
    assert_eq!(
        heads(&run)
            .iter()
            .map(|(number, _)| *number)
            .collect::<Vec<_>>(),
        [1, 2]
    );
}

/// A head that waits for room under a bounded account, for 12 refusals, past the 4 turns at which
/// the charges of its refused `fallocate` calls would reach the limit: each refusal gives its charge back, so each
/// turn tries the call again and the account never refuses first, the same file takes its head
/// once the refusals are spent, and the prune takes no real segment for bytes that no file holds.
/// Break: keep the charge of a refused `fallocate`, and the account refuses each later try before
/// its call, so the log stays full.
#[test]
fn a_head_that_waits_for_room_keeps_no_charge_of_its_refusals() {
    const REFUSALS: usize = 12;
    let mut run = Run::started();
    send(&run, 0, 2, NOW + 1);
    taken(&run);
    run.flush_until("the rows on the disk", |_| run.ids_on_disk().len() == 2);
    assert!(run.stop());
    let tree = Tree::make(run.root.path(), "telemetry", free()).unwrap();
    let used = crate::retention::bind(&tree, Policy::of(1 << 40, run.size_bound))
        .unwrap()
        .usage()
        .bytes;
    drop(tree);
    run.policy = Some(Policy {
        limit: used + 4 * segment::ROOM_STEP,
        target: used + 2 * segment::ROOM_STEP,
        max_segments: 8,
    });
    run.start(free());
    run.until_started();
    let next = "telemetry/log/2026/12/04/001.seg";
    for _ in 0..REFUSALS {
        run.recorder.fail(
            crate::durable::Step::Allocate,
            next,
            rustix::io::Errno::NOSPC,
        );
    }
    run.clock.step_wall(24 * HOUR);
    let next_row = std::cell::Cell::new(10_u64);
    let ask = || {
        let n = next_row.get();
        next_row.set(n + 1);
        send(&run, n, 1, NOW + 24 * HOUR + 1 + i64::try_from(n).unwrap());
    };
    run.flush_until("a log full for the head of its next segment", |flow| {
        ask();
        flow.health().full
    });
    run.flush_until("the log writes again", |flow| {
        ask();
        !flow.health().full
    });
    let failed = format!("fallocate {next} failed");
    let refusals = run
        .recorder
        .lines(0)
        .iter()
        .filter(|line| **line == failed)
        .count();
    assert_eq!(refusals, REFUSALS, "a try met the account before its call");
    assert_eq!(run.flow().health().writes_stopped, None);
    let numbers: Vec<u64> = heads(&run).iter().map(|(number, _)| *number).collect();
    assert!(
        numbers.contains(&1),
        "the prune took a real segment: {numbers:?}"
    );
    assert!(numbers.contains(&2), "{numbers:?}");
}

/// A store at its most segment files once the file of a head that waits stands: each try of that
/// head uses the slot that its file holds already, so no try prunes a segment for a slot, and
/// segments 1 and 2 stay once segment 3 takes its head. Break: prune for a slot before a try of
/// the head that waits, and segment 1 goes.
#[test]
fn a_try_of_a_head_that_waits_prunes_no_segment() {
    let mut run = Run::started();
    send(&run, 0, 2, NOW + 1);
    taken(&run);
    run.flush_until("the rows on the disk", |_| run.ids_on_disk().len() == 2);
    assert!(run.stop());
    run.policy = Some(Policy {
        limit: 1 << 40,
        target: 1 << 40,
        max_segments: 3,
    });
    run.start(free());
    run.until_started();
    let next_row = std::cell::Cell::new(10_u64);
    let ask = |day: i64| {
        let n = next_row.get();
        next_row.set(n + 1);
        send(
            &run,
            n,
            1,
            NOW + day * 24 * HOUR + 1 + i64::try_from(n).unwrap(),
        );
    };
    run.clock.step_wall(24 * HOUR);
    run.flush_until("segment 2 open", |_| {
        ask(1);
        heads(&run).len() == 2
    });
    let next = "telemetry/log/2026/12/05/001.seg";
    for _ in 0..8 {
        run.recorder.fail(
            crate::durable::Step::Allocate,
            next,
            rustix::io::Errno::NOSPC,
        );
    }
    run.clock.step_wall(24 * HOUR);
    run.flush_until("a log full for the head of segment 3", |flow| {
        ask(2);
        flow.health().full
    });
    run.flush_until("the log writes again", |flow| {
        ask(2);
        !flow.health().full
    });
    let numbers: Vec<u64> = heads(&run).iter().map(|(number, _)| *number).collect();
    assert_eq!(numbers, [1, 2, 3], "a try of the head pruned a segment");
}
