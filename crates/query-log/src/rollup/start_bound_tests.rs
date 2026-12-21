//! The bound of a start from the data: the bound that each head of a start takes from the seals
//! and the frames on the disk, with no reading of the clock. The runs of the bench write the
//! frames and the seals, and the bound is read from the disk as the start reads it.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::Path;

use super::Found;
use super::bench::{Bench, STORE};
use super::bound::{Base, EARLIEST_HOUR, Latest, StartBound, hooks, start_bound};
use super::close::{Closed, Log};
use super::damage_tests::{MINUTE, put, tree};
use super::hole_tests::{asked, covers_of, damage, group, heads, hour, hours_run, prune_to};
use crate::OneIn;
use crate::frame::{self, Body, Head, HeadBound};
use crate::segment::{self, DarkBound, Rule, segment_bytes};

/// `Open` of the hour `hour`, of no policy.
const fn open(hour: i64) -> HeadBound {
    HeadBound::Open {
        hour,
        policy: false,
    }
}

/// The bound of a start of the store under `root`.
fn bound_of(root: &Path) -> StartBound {
    let tree = tree(root);
    let found = Found::read(&tree).unwrap();
    start_bound(&tree, &found, &segment::heads(&tree).unwrap())
}

/// The path of the file of segment `number` under `root`.
fn path_of(root: &Path, number: u64) -> String {
    segment::heads(&tree(root))
        .unwrap()
        .heads
        .into_iter()
        .find(|head| head.number == number)
        .map(|head| head.path)
        .expect("the segment")
}

/// Write the head of segment `number` under `root` again with the bound `bound`. The head keeps
/// its length, so the frames after it keep their places.
fn put_bound(root: &Path, number: u64, bound: HeadBound) {
    let path = path_of(root, number);
    let full = root.join("telemetry").join(&path);
    let mut bytes = std::fs::read(&full).unwrap();
    let mut unpacked = Vec::new();
    let Ok(frame::Read::Valid {
        header,
        body: Body::Head(head),
    }) = frame::read(&bytes, 0, frame::Before::default(), &mut unpacked)
    else {
        panic!("no head in {path}");
    };
    let len = header.frame_len();
    let new = frame::write(0, &Body::Head(Head { bound, ..head })).unwrap();
    let old = bytes[..len].to_vec();
    bytes.splice(..len, new.iter().copied());
    // A bound of another kind has another length, so its bytes shift the frames after it.
    assert_eq!(new.len(), old.len(), "the head of {path} keeps its length");
    std::fs::write(&full, &bytes).unwrap();
}

/// No hole: the bound is the open hour after the seals, or the hour before the latest question of
/// the frames past the seals, whichever is later. A group of counts an hour later than every row
/// gives it. Breaks: the bound takes the rows alone, and the bound is the hour of the seals alone.
#[test]
fn with_no_hole_the_bound_is_the_later_of_the_seals_and_the_hour_before_the_latest_question() {
    let root = tempfile::tempdir().unwrap();
    let mut bench = hours_run(root.path(), &[1]);
    bench.rows_unseen(asked(hour(3) + 5 * MINUTE, 2), OneIn::EVERY);
    bench.counts_unseen(vec![group(hour(4), 1)]);
    drop(bench);
    assert_eq!(
        bound_of(root.path()),
        StartBound {
            head: open(hour(3)),
            base: Some(Base {
                hour: Some(hour(1)),
                policy: false,
            }),
            latest: Latest::At(hour(4)),
        }
    );
}

/// A frame at or before the position that the last seal covers does not raise the bound, though
/// it holds a question of a later hour: that question went into a correction, which a mark covers.
/// The bound is then the open hour after the seals. Break: no filter of the frames by their
/// position.
#[test]
fn a_question_of_a_covered_frame_does_not_raise_the_bound() {
    let root = tempfile::tempdir().unwrap();
    let mut bench = hours_run(root.path(), &[1]);
    bench.rows(asked(hour(1) + 5 * MINUTE, 1), OneIn::EVERY);
    let late = bench.rows(asked(hour(4) + 5 * MINUTE, 1), OneIn::EVERY);
    assert_eq!(bench.flush(hour(2) + MINUTE), Closed::Done);
    drop(bench);
    assert!(
        covers_of(root.path(), hour(1)) >= Some(late),
        "the seal covers the late frame"
    );
    let bound = bound_of(root.path());
    assert_eq!(bound.head, open(hour(2)));
    assert_eq!(bound.latest, Latest::None);
}

/// An early seal keeps its hour open, so the open hour after it is its own hour E. A frame that it
/// covers counted a question of the next hour, E + 1 h, and the bound E covers it, as a head of E
/// bounds the hours through E + 1 h. Break: a bound of the hour before E.
#[test]
fn after_an_early_seal_the_bound_covers_the_next_hour() {
    let root = tempfile::tempdir().unwrap();
    let mut bench = hours_run(root.path(), &[1]);
    let now = hour(1) + 10 * MINUTE;
    bench.log.now = now;
    bench.rows(asked(hour(1) + 5 * MINUTE, 1), OneIn::EVERY);
    let next = bench.rows(asked(hour(2) + 5 * MINUTE, 1), OneIn::EVERY);
    Log::sync(&mut bench.log).unwrap();
    assert_eq!(
        bench.rollups.close_early(&mut bench.log, now).ok(),
        Some(Closed::Done)
    );
    drop(bench);
    let tree = tree(root.path());
    let found = Found::read(&tree).unwrap();
    let seals = found.months.summaries();
    let last = seals.last().unwrap();
    assert!(last.early && last.hour == hour(1), "{last:?}");
    assert!(
        found.covered >= Some(next),
        "the early seal covers the frame of the next hour"
    );
    drop(seals);
    let bound = start_bound(&tree, &found, &segment::heads(&tree).unwrap());
    assert_eq!(bound.head, open(hour(1)));
}

/// The run of five hours of 1 to 5 questions, pruned up to the floor of the seal of hour 3, with
/// the seals of hours 3 and 4 lost: the start meets a hole, and segment 5, the first past the gap,
/// holds `Open` of hour 4. Its rows are of hour 4, and the seals left end at hour 3.
fn hole_run(root: &Path) {
    let bench = hours_run(root, &[1, 2, 3, 4, 5]);
    drop(bench);
    let floor = covers_of(root, hour(3));
    assert_eq!(prune_to(root, floor, hour(5) + 30 * MINUTE), [1, 2, 3, 4]);
    damage(root, &[hour(3), hour(4)]);
    assert_eq!(heads(root)[0], (5, open(hour(4))));
}

/// A hole whose first head past the gap holds `Open` of O with the mark of the policy: the bound
/// joins O to the seals and to the questions, and keeps the mark. With no valid seal, O alone is the
/// base. Breaks: O left out, the mark dropped, and an absent seal that drops O too.
#[test]
fn a_hole_keeps_the_bound_of_its_first_head_past_the_gap() {
    let root = tempfile::tempdir().unwrap();
    hole_run(root.path());
    let marked = HeadBound::Open {
        hour: hour(4),
        policy: true,
    };
    put_bound(root.path(), 5, marked);
    let bound = bound_of(root.path());
    assert_eq!(bound.head, marked);
    assert_eq!(
        bound.base,
        Some(Base {
            hour: Some(hour(4)),
            policy: true,
        })
    );
    // Every month file gone: no seal, and the inherited O is later than the hour before the
    // latest question.
    std::fs::remove_file(root.path().join("telemetry/rollups/2026-12.rollup")).unwrap();
    put_bound(root.path(), 5, open(hour(4)));
    let bound = bound_of(root.path());
    assert_eq!(bound.latest, Latest::At(hour(4)));
    assert_eq!(bound.head, open(hour(4)));
}

/// A hole where no head past the gap holds a bound: the start has none, and the start of the
/// rollups takes its bound from the clock. The frames past the gap still give L. The run is that of
/// `hole_run`, but the rolls into segments 5 and 6 write `Unknown`, as a run of an older build did.
/// Break: a bound of the seals at a hole with no head that holds one.
#[test]
fn a_hole_with_no_head_that_holds_a_bound_gives_none() {
    let root = tempfile::tempdir().unwrap();
    let mut bench = Bench::fresh(root.path(), hour(0) + MINUTE);
    for (n, count) in (0..).zip([1u8, 2, 3, 4, 5]) {
        bench.rows(asked(hour(n) + 5 * MINUTE, count), OneIn::EVERY);
        assert_eq!(bench.flush(hour(n + 1) + MINUTE), Closed::Done);
        let bound = match n >= 3 {
            true => HeadBound::Unknown,
            false => bench.rollups.open_bound(),
        };
        roll_with(&mut bench, bound);
    }
    drop(bench);
    let floor = covers_of(root.path(), hour(3));
    assert_eq!(
        prune_to(root.path(), floor, hour(5) + 30 * MINUTE),
        [1, 2, 3, 4]
    );
    damage(root.path(), &[hour(3), hour(4)]);
    assert_eq!(heads(root.path())[0], (5, HeadBound::Unknown));
    let bound = bound_of(root.path());
    assert_eq!(bound.head, HeadBound::Unknown);
    assert_eq!(bound.base, None);
    assert_eq!(bound.latest, Latest::At(hour(4)));
}

/// Seal the open segment of `bench`, and open the next one with `bound`.
fn roll_with(bench: &mut Bench, bound: HeadBound) {
    Log::sync(&mut bench.log).unwrap();
    let open = bench.log.open.take().unwrap();
    let number = open.number();
    open.seal(Rule::Size).unwrap();
    let next = segment::open_next_with(
        &bench.log.tree,
        STORE,
        number + 1,
        (bench.log.now, segment_bytes(1024)),
        bound,
    )
    .unwrap();
    bench.log.open = Some(next);
    bench.log.runs = super::runs::Runs::new();
}

/// A log of the segment layer alone, with no seal and no row: segment 1 of a new store, then one
/// segment for each bound of `bounds`, each with that bound in its head.
fn log_of(root: &Path, bounds: &[HeadBound]) {
    let tree = tree(root);
    let begin = segment::Start {
        store: STORE,
        now: hour(0),
        covered: None,
        size_bound: segment_bytes(1024),
        bound: HeadBound::Unknown,
    };
    let mut open = segment::start(&tree, &begin).unwrap().open;
    assert_eq!(open.bound(), HeadBound::Empty, "a new store");
    for (number, bound) in (2u64..).zip(bounds) {
        open.sync().unwrap();
        open.seal(Rule::Size).unwrap();
        open =
            segment::open_next_with(&tree, STORE, number, (hour(0), segment_bytes(1024)), *bound)
                .unwrap();
    }
    open.sync().unwrap();
}

/// A store with no seal and no question, whose segments are 1 to 3: no history, so `Empty`. Two
/// controls: with segment 1 gone, the start meets a hole, and the first head past it holds `Open`,
/// which the bound keeps; where the heads past the gap are `Unknown`, the bound is `Unknown`. A
/// log of segments 1 and 3, whose segment 2 went, is no proof that no question went, so it gives
/// `Unknown` too, and no base. Breaks: `Empty` at a hole, `Empty` over a number that is missing,
/// and a base with no hour where such evidence stands.
#[test]
fn a_store_with_no_history_gives_empty_and_a_hole_keeps_its_bound() {
    let root = tempfile::tempdir().unwrap();
    log_of(root.path(), &[open(hour(0)), open(hour(0))]);
    assert_eq!(bound_of(root.path()).head, HeadBound::Empty);
    let first = root.path().join("telemetry").join(path_of(root.path(), 1));
    std::fs::remove_file(first).unwrap();
    assert_eq!(bound_of(root.path()).head, open(hour(0)));
    let other = tempfile::tempdir().unwrap();
    log_of(other.path(), &[HeadBound::Unknown, HeadBound::Unknown]);
    let first = other
        .path()
        .join("telemetry")
        .join(path_of(other.path(), 1));
    std::fs::remove_file(first).unwrap();
    assert_eq!(bound_of(other.path()).head, HeadBound::Unknown);
    let third = tempfile::tempdir().unwrap();
    log_of(third.path(), &[open(hour(0)), open(hour(0))]);
    let second = third
        .path()
        .join("telemetry")
        .join(path_of(third.path(), 2));
    std::fs::remove_file(second).unwrap();
    let missing = bound_of(third.path());
    assert_eq!(missing.head, HeadBound::Unknown);
    // No seal and no head before the missing number bounds what it held, so no base reaches the
    // writer either.
    assert_eq!(missing.base, None);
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

/// Seal the newest segment of the stopped `run`, so the next start opens a new segment.
fn seal_newest(run: &crate::flow::testing::Run) {
    let begin = segment::Start {
        store: [7; 16],
        now: crate::flow::testing::NOW,
        covered: None,
        size_bound: run.size_bound,
        bound: HeadBound::Unknown,
    };
    let log = segment::start(&tree(run.root.path()), &begin).unwrap();
    log.open.seal(Rule::Size).unwrap();
}

/// A frame of a later version passes over the rest of its segment, and the read goes on to the next
/// one: segment 2 holds a row of hour 2 and then that frame, and segment 3 a row of hour 4. The
/// bound is the hour before hour 4. Break: the read stops at the first segment that does not read
/// to its end.
#[test]
fn a_frame_of_a_later_version_passes_over_its_segment_alone() {
    let root = tempfile::tempdir().unwrap();
    let mut bench = hours_run(root.path(), &[1]);
    bench.rows_unseen(asked(hour(2) + 5 * MINUTE, 1), OneIn::EVERY);
    let at = bench.log.open.as_ref().unwrap().written_end;
    drop(bench);
    let path = root.path().join("telemetry").join(path_of(root.path(), 2));
    let mut bytes = std::fs::read(&path).unwrap();
    bytes.truncate(usize::try_from(at).unwrap());
    bytes.extend_from_slice(&later_frame(9, hour(2)));
    std::fs::write(&path, &bytes).unwrap();
    let tree = tree(root.path());
    let mut third = segment::open_next_with(
        &tree,
        STORE,
        3,
        (hour(4), segment_bytes(1024)),
        HeadBound::Unknown,
    )
    .unwrap();
    let mut rows = asked(hour(4) + 5 * MINUTE, 1);
    rows[0].id = 1_000;
    third.append(&Body::Rows(rows)).unwrap();
    third.sync().unwrap();
    drop(third);
    let bound = bound_of(root.path());
    assert_eq!(bound.latest, Latest::At(hour(4)));
    assert_eq!(bound.head, open(hour(3)));
}

/// Some history with no seal and no question gives `Unknown`, not `Empty`: segments in
/// `set-aside/` alone, and a log with a file whose head does not read. Break: `Empty` there.
#[test]
fn a_store_with_evidence_of_history_gives_no_empty() {
    let root = tempfile::tempdir().unwrap();
    drop(tree(root.path()));
    put(
        root.path(),
        "set-aside/log-2026-12-03-001.seg.damaged-1",
        &[0x5a; 4096],
    );
    assert_eq!(bound_of(root.path()).head, HeadBound::Unknown);
    let other = tempfile::tempdir().unwrap();
    log_of(other.path(), &[]);
    put(other.path(), "log/2026/12/03/009.seg", &[0x5a; 4096]);
    assert_eq!(bound_of(other.path()).head, HeadBound::Unknown);
    // The control: the same log with no such file holds no history.
    std::fs::remove_file(other.path().join("telemetry/log/2026/12/03/009.seg")).unwrap();
    assert_eq!(bound_of(other.path()).head, HeadBound::Empty);
}

/// A read of the frames that fails leaves every head of the start `Unknown`, with no stop. The
/// read of a start on 256 segments is timed for the record. Break: the error stops the start.
#[test]
fn a_read_that_fails_gives_no_bound() {
    let root = tempfile::tempdir().unwrap();
    let mut bench = hours_run(root.path(), &[1]);
    for n in 0..255u32 {
        bench.rows_unseen(asked(hour(1) + i64::from(n) * 1_000, 1), OneIn::EVERY);
        super::hole_tests::roll_bound(&mut bench, Rule::Size);
    }
    drop(bench);
    hooks::FAIL_ONCE
        .lock()
        .unwrap()
        .push(root.path().join("telemetry"));
    assert_eq!(bound_of(root.path()), StartBound::UNKNOWN);
    let started = std::time::Instant::now();
    let bound = bound_of(root.path());
    eprintln!(
        "the bound of a start on {} segments took {:?}",
        heads(root.path()).len(),
        started.elapsed()
    );
    assert_eq!(bound.latest, Latest::At(hour(1)));
}

/// The case of a start that crashed before any roll: a run of rows of hour NOW, sealed, then a start
/// that writes its head and stops at once. Retention takes segment 1, and the seal of hour NOW is
/// lost. The next start meets the hole and takes its bound from the head of that start, with no
/// clock: the hours from NOW through the hour after the bound are dark. Break: the head of a start
/// holds `Unknown`, so the bound comes from the clock.
#[test]
fn a_start_that_stops_before_any_roll_leaves_a_head_that_bounds_a_later_hole() {
    use crate::flow::testing::{HOUR, NOW, Run, free, send, step_shown, taken};
    let mut run = Run::started();
    send(&run, 0, 3, NOW + 5 * MINUTE);
    taken(&run);
    step_shown(&run, std::time::Duration::from_secs(3600));
    run.flush_until("the seal of the hour", |_| {
        super::hole_tests::holds(run.root.path(), NOW)
    });
    assert!(run.stop());
    seal_newest(&run);
    run.start(free());
    run.until_started();
    let root = run.root.path().to_path_buf();
    assert_eq!(
        heads(&root)[1],
        (2, open(NOW + HOUR)),
        "the head of the start"
    );
    assert!(run.stop());
    let floor = covers_of(&root, NOW);
    assert_eq!(prune_to(&root, floor, NOW + 2 * HOUR), [1]);
    damage(&root, &[NOW]);
    run.start(free());
    run.until_started();
    let dark = run.flow().health().uncounted.expect("a dark range");
    assert_eq!((dark.from, dark.through), (NOW, NOW + 2 * HOUR), "{dark:?}");
    assert_eq!(dark.bound, DarkBound::Head);
}

/// A log with seals and no head that reads: its files are damaged past their heads, or they went
/// into `set-aside/`. The start opens its head past them, where the start of the rollups meets a
/// hole with no head past it that holds a bound. So the head of the start is `Unknown` and the
/// start has no base, not the bound of the seals. Break: a log with no head that reads taken as a
/// log with no hole.
#[test]
fn a_log_with_no_head_that_reads_gives_no_bound() {
    let root = tempfile::tempdir().unwrap();
    drop(hours_run(root.path(), &[1]));
    for (number, _) in heads(root.path()) {
        put(root.path(), &path_of(root.path(), number), &[0x5a; 4096]);
    }
    let bound = bound_of(root.path());
    assert_eq!((bound.head, bound.base), (HeadBound::Unknown, None));
    let other = tempfile::tempdir().unwrap();
    drop(hours_run(other.path(), &[1]));
    for (number, _) in heads(other.path()) {
        let path = other
            .path()
            .join("telemetry")
            .join(path_of(other.path(), number));
        std::fs::remove_file(path).unwrap();
    }
    put(
        other.path(),
        "set-aside/log-2026-12-03-001.seg.damaged-1",
        &[0x5a; 4096],
    );
    let bound = bound_of(other.path());
    assert_eq!((bound.head, bound.base), (HeadBound::Unknown, None));
}

/// The same through a run: the only segment of a run with a seal is damaged past its head. The
/// start sets it aside, and opens its segment with no bound, so the start of the rollups takes its
/// bound from the clock. Break: a log with no head that reads taken as a log with no hole, whose
/// head then holds the bound of the seals.
#[test]
fn a_start_with_no_head_that_reads_takes_its_bound_from_the_clock() {
    use crate::flow::testing::{NOW, Run, free, send, step_shown, taken};
    let mut run = Run::started();
    send(&run, 0, 3, NOW + 5 * MINUTE);
    taken(&run);
    step_shown(&run, std::time::Duration::from_secs(3600));
    run.flush_until("the seal of the hour", |_| {
        super::hole_tests::holds(run.root.path(), NOW)
    });
    assert!(run.stop());
    let root = run.root.path().to_path_buf();
    put(&root, &path_of(&root, 1), &[0x5a; 4096]);
    run.start(free());
    run.until_started();
    let dark = run.flow().health().uncounted.expect("a dark range");
    assert_eq!(dark.bound, DarkBound::Clock, "{dark:?}");
}

/// The prune of a start can delete the oldest segment, as the count needs a slot: segment 1 with no
/// input goes, and segment 2 of `Unknown` stays. The bound of the start reads the log that the prune
/// left, so it meets the hole that the start of the rollups meets, with no head past it that holds
/// a bound: the head of the start is `Unknown`. Break: the bound read before the prune of the start,
/// which writes `Empty` there.
#[test]
fn the_bound_of_a_start_reads_the_log_that_its_prune_left() {
    use crate::flow::testing::{Run, free};
    use crate::retention::Policy;
    let mut run = Run::new();
    let begin = segment::Start {
        store: [7; 16],
        now: crate::flow::testing::NOW,
        covered: None,
        size_bound: run.size_bound,
        bound: HeadBound::Unknown,
    };
    let tree = tree(run.root.path());
    for _ in 0..2 {
        segment::start(&tree, &begin)
            .unwrap()
            .open
            .seal(Rule::Size)
            .unwrap();
    }
    drop(tree);
    assert_eq!(
        heads(run.root.path()),
        [(1, HeadBound::Empty), (2, HeadBound::Unknown)]
    );
    run.policy = Some(Policy {
        limit: 1 << 30,
        target: 1 << 30,
        max_segments: 2,
    });
    run.start(free());
    run.until_started();
    assert_eq!(
        heads(run.root.path()),
        [(2, HeadBound::Unknown), (3, HeadBound::Unknown)]
    );
}

/// A row in the earliest hour that an `i64` holds gives a bound of that hour, not of the hour
/// before it, which a head cannot hold: the head reads back as written. Break: a bound that
/// saturates to the least `i64`.
#[test]
fn the_bound_of_the_earliest_hour_reads_back() {
    let bound = Latest::At(EARLIEST_HOUR).bound(None, false).unwrap();
    assert_eq!(bound, open(EARLIEST_HOUR));
    let head = Head {
        store: STORE,
        segment: 1,
        opened_at: 0,
        bound,
    };
    let bytes = frame::write(0, &Body::Head(head)).unwrap();
    let mut unpacked = Vec::new();
    let read = frame::read(&bytes, 0, frame::Before::default(), &mut unpacked);
    assert!(
        matches!(read, Ok(frame::Read::Valid { body: Body::Head(back), .. }) if back == head),
        "{read:?}"
    );
}

/// A log of the segment layer alone, with no seal, under `root`: segment 1 of a new store, sealed,
/// then segment 2 with `second` in its head and the rows `rows` in it, then each frame of `tail`,
/// as bytes past the rows. Segment 1 goes where `drop_first`.
fn no_seal_log(
    root: &Path,
    second: HeadBound,
    rows: Vec<frame::Row<'static>>,
    tail: &[u8],
    drop_first: bool,
) {
    let tree = tree(root);
    let begin = segment::Start {
        store: STORE,
        now: crate::flow::testing::NOW,
        covered: None,
        size_bound: segment_bytes(1024),
        bound: HeadBound::Unknown,
    };
    let first = segment::start(&tree, &begin).unwrap().open;
    first.seal(Rule::Size).unwrap();
    let mut open = segment::open_next_with(
        &tree,
        STORE,
        2,
        (crate::flow::testing::NOW, segment_bytes(1024)),
        second,
    )
    .unwrap();
    if !rows.is_empty() {
        open.append(&Body::Rows(rows)).unwrap();
    }
    open.sync().unwrap();
    drop(open);
    drop(tree);
    let path = root.join("telemetry").join(path_of(root, 2));
    let mut bytes = std::fs::read(&path).unwrap();
    bytes.extend_from_slice(tail);
    std::fs::write(&path, &bytes).unwrap();
    if drop_first {
        let first = root.join("telemetry").join(path_of(root, 1));
        std::fs::remove_file(first).unwrap();
    }
}

/// No seal, segment 1 gone, and segment 2 opens with `Empty`, then holds a row of the hour of NOW
/// and a frame of a later version. The head of `Empty` accounts for the number that is missing
/// before it, so the start keeps its base: its head holds the hour before the row. Step 1 of a
/// redaction then deletes segment 2, and the start of the rollups that it owes meets the hole and
/// takes its bound from that head, not from the clock. Break: a missing number before a head of
/// `Empty` taken as evidence.
#[test]
fn a_head_of_empty_explains_the_numbers_before_it() {
    use crate::flow::testing::{HOUR, NOW, PATIENCE, Run, free};
    let mut run = Run::new();
    let mut rows = asked(NOW + 5 * MINUTE, 1);
    rows[0].id = 1;
    no_seal_log(
        run.root.path(),
        HeadBound::Empty,
        rows,
        &later_frame(9, NOW),
        true,
    );
    assert_eq!(bound_of(run.root.path()).head, open(NOW - HOUR));
    run.start(free());
    run.until_started();
    assert!(run.flow().health().rollups_stopped.is_some());
    assert_eq!(heads(run.root.path()).last().unwrap().1, open(NOW - HOUR));
    run.flow()
        .redact(crate::Column::Name, false, "admin", NOW, PATIENCE)
        .unwrap();
    run.flush_until("the rollups run again", |flow| {
        flow.health().rollups_stopped.is_none()
    });
    let dark = run.flow().health().uncounted.expect("a dark range");
    assert_eq!(dark.bound, DarkBound::Head, "{dark:?}");
    assert_eq!(dark.through, NOW, "{dark:?}");
}

/// A start that a backup holds tries again each second, and changes nothing that the bound reads,
/// so the bound is read once. Here the seals cover more than the log holds, so the first head
/// takes the gap of that loss, written whole, which waits for the lock. Break: a read of the bound
/// at each try.
#[test]
fn a_start_that_a_backup_holds_reads_its_bound_once() {
    use crate::flow::testing::{NOW, Run, send, step_shown, switch, taken};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    let mut run = Run::started();
    send(&run, 0, 3, NOW + 5 * MINUTE);
    taken(&run);
    // The rows show before the hour ends, so its seal covers them, and the log that goes below held
    // more than nothing.
    step_shown(&run, std::time::Duration::from_secs(3600));
    run.flush_until("the seal of the hour", |_| {
        super::hole_tests::holds(run.root.path(), NOW)
    });
    assert!(run.stop());
    std::fs::remove_dir_all(run.telemetry().join("log")).unwrap();
    let held = Arc::new(AtomicBool::new(true));
    let before = hooks::reads_of(&run.telemetry());
    let tried = hooks::tries_of(&run.telemetry());
    run.start(switch(Arc::clone(&held)));
    // The first try needs no step of the clock. Then the clock moves a second at a time until the
    // start tried three times.
    run.until("the first try of the start", |_| {
        hooks::tries_of(&run.telemetry()) > tried
    });
    run.step_until(
        "three tries of the start",
        std::time::Duration::from_secs(600),
        |_| hooks::tries_of(&run.telemetry()) >= tried + 3,
    );
    assert!(run.flow().health().starting, "the backup holds the start");
    held.store(false, Ordering::Release);
    run.step_until("the start", std::time::Duration::from_secs(10), |flow| {
        !flow.health().starting
    });
    assert_eq!(hooks::reads_of(&run.telemetry()), before + 1);
}

/// Segments 1 and 3 with no seal, whose segment 2 went, and whose segment 3 holds rows of three
/// hours before NOW: the start has no base. Its replay closes the hours of those rows, and that
/// seal waits on an error of I/O. While the replay waits, the bound roll that the start owes finds
/// no bound, as nothing bounds what segment 2 held, and no head past segment 3 holds one. Break:
/// the bound of the replay with no base and no rule of a hole.
#[test]
fn a_replay_that_waits_with_no_base_gives_no_bound() {
    use crate::flow::testing::{HOUR, NOW, Run, free};
    let mut run = Run::new();
    let mut rows = asked(NOW - 3 * HOUR + 5 * MINUTE, 2);
    for (row, id) in rows.iter_mut().zip(1..) {
        row.id = id;
    }
    no_seal_log(run.root.path(), HeadBound::Unknown, Vec::new(), &[], false);
    let tree = tree(run.root.path());
    let mut third = segment::open_next_with(
        &tree,
        STORE,
        3,
        (NOW, segment_bytes(1024)),
        HeadBound::Unknown,
    )
    .unwrap();
    third.append(&Body::Rows(rows)).unwrap();
    third.sync().unwrap();
    drop(third);
    drop(tree);
    let second = run
        .root
        .path()
        .join("telemetry")
        .join(path_of(run.root.path(), 2));
    std::fs::remove_file(second).unwrap();
    assert_eq!(bound_of(run.root.path()).base, None);
    for step in [crate::durable::Step::Create, crate::durable::Step::Write] {
        for _ in 0..40 {
            run.recorder.fail(
                step,
                "telemetry/rollups/2026-12.rollup",
                rustix::io::Errno::IO,
            );
        }
    }
    run.start(free());
    run.until_started();
    for _ in 0..4 {
        run.step(crate::flow::FLUSH_EVERY);
        idle(&run);
        idle(&run);
    }
    assert!(
        run.flow()
            .shared()
            .seal_waits
            .load(std::sync::atomic::Ordering::Acquire),
        "the seal of the replay waits"
    );
    let past: Vec<_> = heads(run.root.path())
        .into_iter()
        .filter(|(number, _)| *number > 3)
        .collect();
    assert!(
        past.iter().all(|(_, bound)| *bound == HeadBound::Unknown),
        "{past:?}"
    );
}

/// Wait until the writer of `run` waits with nothing due at the time of the clock.
fn idle(run: &crate::flow::testing::Run) {
    let (told, heard) = std::sync::mpsc::channel();
    run.flow().shared().idle.set(move || {
        let _ = told.send(());
    });
    heard
        .recv_timeout(crate::flow::testing::PATIENCE)
        .expect("the writer waits with nothing due");
}
