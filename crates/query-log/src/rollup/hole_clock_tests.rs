//! The rule of a hole where the clock gives the bound: no head past the gap holds one, as each
//! run crashed before its bound roll, or a head holds the mark of a bound that the clock gave. Also
//! the dark range as the writer gives it in the health.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::Path;

use super::bench::Bench;
use super::close::{Closed, Log};
use super::damage_tests::{MINUTE, start, tree};
use super::hole_tests::{
    asked, covers_of, damage, group, heads, holds, hour, hours_run, open, prune_to, roll_bound,
    sealed,
};
use crate::frame::{HeadBound, Position};
use crate::segment::{self, Damaged, DarkBound, Rule, Uncounted};
use crate::{Kind, OneIn};

/// A run of the bench whose own rolls write `Unknown`, as a run that crashed before each bound
/// roll: per hour of `per`, its questions, the close of the hour, and a roll by the rule of a
/// redaction.
fn unknown_run(root: &Path, per: &[u8]) -> Bench {
    let mut bench = Bench::fresh(root, hour(0) + MINUTE);
    for (n, count) in (0..).zip(per) {
        bench.rows(asked(hour(n) + 5 * MINUTE, *count), OneIn::EVERY);
        assert_eq!(bench.flush(hour(n + 1) + MINUTE), Closed::Done);
        bench.log.seal_for_redaction();
    }
    bench
}

/// Every head past the gap is `Unknown`, as each run crashed before its bound roll. The
/// policy of the clock gives the bound: the latest of the hour of the clock at the start, the
/// hour of the latest open of a head, and the latest hour of a question. The dark range says that
/// the clock gave it. Break: a scan that takes `Unknown` as `Empty`.
#[test]
fn with_no_head_that_holds_a_bound_the_clock_gives_it() {
    let root = tempfile::tempdir().unwrap();
    let mut bench = unknown_run(root.path(), &[1, 2, 3, 4, 5]);
    bench.rows(asked(hour(5) + 5 * MINUTE, 6), OneIn::EVERY);
    Log::sync(&mut bench.log).unwrap();
    drop(bench);
    assert!(
        heads(root.path())
            .iter()
            .skip(1)
            .all(|(_, bound)| *bound == HeadBound::Unknown)
    );
    let floor = covers_of(root.path(), hour(3));
    let now = hour(7) + 30 * MINUTE;
    assert_eq!(prune_to(root.path(), floor, now), [1, 2, 3, 4]);
    damage(root.path(), &[hour(3), hour(4)]);
    let sink = Damaged::new();
    let mut bench = start(root.path(), now, &sink).unwrap();
    let dark = sink.uncounted().unwrap();
    assert_eq!(
        dark,
        Uncounted {
            from: hour(3),
            through: hour(7),
            questions: 5 + 6,
            bound: DarkBound::Clock,
        }
    );
    assert!(!dark.bound.known());
    bench.rows(asked(hour(8) + 5 * MINUTE, 2), OneIn::EVERY);
    assert_eq!(bench.flush(hour(9) + MINUTE), Closed::Done);
    for n in 3..8 {
        assert!(!holds(root.path(), hour(n)), "a seal of the dark hour {n}");
    }
    assert_eq!(sealed(root.path(), hour(8)), [2]);
}

/// A restore: the month files hold seals that cover segment 12, and
/// the log ends at segment 6. The start opens a segment with `Unknown`, past every number that the
/// seals name, so the clock gives the bound, and the hours from the open hour through it are
/// dark. Break: a scan that takes `Unknown` as `Empty`.
#[test]
fn a_restore_whose_seals_cover_more_than_the_log_leaves_its_hours_dark() {
    let root = tempfile::tempdir().unwrap();
    let mut bench = hours_run(root.path(), &[1, 2, 3, 4, 5]);
    Log::sync(&mut bench.log).unwrap();
    drop(bench);
    let beyond = Some(Position {
        segment: 12,
        frame: 3,
    });
    for n in 5..8 {
        crate::flow::testing::put_seal(&tree(root.path()), hour(n), beyond);
    }
    let now = hour(8) + 30 * MINUTE;
    let sink = Damaged::new();
    drop(start(root.path(), now, &sink).unwrap());
    let dark = sink.uncounted().unwrap();
    assert_eq!(
        (dark.from, dark.through, dark.bound),
        (hour(8), hour(8), DarkBound::Clock),
        "{dark:?}"
    );
    assert!(
        heads(root.path())
            .iter()
            .any(|(number, bound)| *number > 12 && *bound == HeadBound::Unknown)
    );
}

/// A start by the policy of the clock writes the mark of the policy
/// into each head of its run that holds a bound. A second fault later leaves a hole whose first
/// head left is such a head: the dark range says that its bound came from the clock before.
/// Break: a head that drops the mark.
#[test]
fn a_bound_of_the_clock_stays_marked_in_the_heads_of_its_run() {
    let root = tempfile::tempdir().unwrap();
    let mut bench = unknown_run(root.path(), &[1, 2, 3, 4, 5]);
    Log::sync(&mut bench.log).unwrap();
    drop(bench);
    let floor = covers_of(root.path(), hour(3));
    let now = hour(5) + 30 * MINUTE;
    assert_eq!(prune_to(root.path(), floor, now), [1, 2, 3, 4]);
    damage(root.path(), &[hour(3), hour(4)]);
    let sink = Damaged::new();
    let mut bench = start(root.path(), now, &sink).unwrap();
    assert_eq!(sink.uncounted().unwrap().bound, DarkBound::Clock);
    roll_bound(&mut bench, Rule::Size);
    let marked = HeadBound::Open {
        hour: hour(6),
        policy: true,
    };
    assert_eq!(heads(root.path()).last().unwrap().1, marked);
    for n in 6..9 {
        bench.rows(asked(hour(n) + 5 * MINUTE, 2), OneIn::EVERY);
        assert_eq!(bench.flush(hour(n + 1) + MINUTE), Closed::Done);
        roll_bound(&mut bench, Rule::Size);
    }
    Log::sync(&mut bench.log).unwrap();
    drop(bench);
    // The second fault: the seals of hours 7 and 8 are lost, and their frames went.
    let floor = covers_of(root.path(), hour(7));
    let numbers = prune_to(root.path(), floor, hour(9) + 10 * MINUTE);
    assert!(!numbers.is_empty());
    damage(root.path(), &[hour(7), hour(8)]);
    let sink = Damaged::new();
    drop(start(root.path(), hour(9) + 30 * MINUTE, &sink).unwrap());
    let dark = sink.uncounted().unwrap();
    assert_eq!(dark.bound, DarkBound::ClockBefore, "{dark:?}");
    assert!(!dark.bound.known());
}

/// After a step of the clock back, the latest hour of a question is
/// only in a counts frame past the gap, and every head there is `Unknown`. The bound of the clock
/// reaches that hour. An update row of a later hour still, as the rollups do not count it, does
/// not move the bound. Breaks: a policy that reads no counts frame, and one that takes the
/// hour of a row of any kind.
#[test]
fn the_bound_of_the_clock_reaches_the_latest_question_and_no_update() {
    let root = tempfile::tempdir().unwrap();
    let mut bench = unknown_run(root.path(), &[1, 2, 3, 4, 5]);
    bench.counts_raw(vec![group(hour(9), 3)]);
    let mut update = asked(hour(12) + 5 * MINUTE, 1);
    update[0].kind = Kind::Update;
    bench.rows_raw(update, OneIn::EVERY);
    Log::sync(&mut bench.log).unwrap();
    drop(bench);
    let floor = covers_of(root.path(), hour(3));
    let now = hour(5) + 30 * MINUTE;
    assert_eq!(prune_to(root.path(), floor, now), [1, 2, 3, 4]);
    damage(root.path(), &[hour(3), hour(4)]);
    let sink = Damaged::new();
    drop(start(root.path(), now, &sink).unwrap());
    let dark = sink.uncounted().unwrap();
    assert_eq!((dark.from, dark.through), (hour(3), hour(9)), "{dark:?}");
    assert_eq!(dark.questions, 5 + 3);
}

/// Seal the newest segment of the stopped `run`, as a run that ended at the bound of its size
/// leaves it: the next start opens a new segment, and its writer rolls once to a head with the
/// open hour of its rollups.
fn seal_newest(run: &crate::flow::testing::Run) {
    let tree = tree(run.root.path());
    let begin = segment::Start {
        store: [7; 16],
        now: crate::flow::testing::NOW,
        covered: None,
        size_bound: run.size_bound,
        bound: crate::frame::HeadBound::Unknown,
    };
    let log = segment::start(&tree, &begin).unwrap();
    log.open.seal(Rule::Size).unwrap();
}

/// One run of the flow from the hour `at` of the clock on, with no bound of the start from the
/// data: its start and bound roll, `count`
/// rows of five past the hour, and the close of that hour an hour later. The run stops, with its
/// newest segment sealed. The clock moves only by the steps of the test, so the time that the
/// threads take does not move it. `step_shown` holds the step past the hour until the intake
/// published the rows: the intake holds them until its tick, and a writer that closed the hour
/// first would count them after the seal, past the position that the seal covers. The waits of
/// `turns_until` hold the clock still until the turn of the writer ends.
fn flow_hour(run: &mut crate::flow::testing::Run, from: u64, count: u64, at: i64) {
    use crate::flow::testing::{free, send, step_shown, taken};
    let segments = heads(run.root.path()).len();
    // The start takes no bound from the data, so it rolls to the head of the open hour.
    run.no_start_bound();
    run.start(free());
    run.until_started();
    if segments > 0 {
        turns_until(run, "the bound roll", |_| {
            heads(run.root.path()).len() == segments + 2
        });
    }
    in_hour(run, at, "the send");
    send(run, from, count, at + 5 * MINUTE);
    taken(run);
    step_shown(run, std::time::Duration::from_secs(3600));
    turns_until(run, "the seal of the hour", |_| holds(run.root.path(), at));
    assert!(run.stop());
    seal_newest(run);
}

/// Step the clock by `FLUSH_EVERY` until `holds`, for twenty steps at most. After each step the
/// test waits for real, with the clock still, until the writer ended each turn that the step
/// asked for. So the clock moves by the turns that `holds` needs, and not by the time that the
/// threads take under load.
fn turns_until(
    run: &crate::flow::testing::Run,
    what: &str,
    holds: impl Fn(&crate::flow::Flow) -> bool,
) {
    for _ in 0..20 {
        if holds(run.flow()) {
            return;
        }
        run.step(crate::flow::FLUSH_EVERY);
        let step = run.clock.mono();
        crate::flow::testing::until(what, || run.clock.writer_waits() >= step);
    }
    assert!(
        holds(run.flow()),
        "{what}: not within 20 turns of the writer"
    );
}

/// The clock is still in the hour `at` at `what`.
fn in_hour(run: &crate::flow::testing::Run, at: i64, what: &str) {
    use crate::flow::testing::HOUR;
    let now = run.clock.wall_ms();
    assert_eq!(
        now.div_euclid(HOUR) * HOUR,
        at,
        "{what}: the clock at {now} left the hour {at}"
    );
}

/// The rule of a hole through the writer and the health. Three runs of the flow, each with its
/// bound roll and the close of its hour: the heads that the writer writes hold the open hour of its
/// rollups. The seals of the second and the third hour are lost, and a prune deletes the frames of
/// the second. The next run finds the hole: the health gives the dark hours from the second hour
/// through the bound of the first head left, and their questions that are left. A row of the
/// current hour, which is dark, counts there too once the writer counted its frame. Break: a
/// writer that does not copy the dark range to the health after a turn.
#[test]
fn the_health_gives_the_dark_hours_of_a_hole_start() {
    use crate::flow::testing::{HOUR, NOW, Run, send, shown, taken};
    let mut run = Run::new();
    flow_hour(&mut run, 0, 3, NOW);
    flow_hour(&mut run, 10, 4, NOW + HOUR);
    flow_hour(&mut run, 20, 5, NOW + 2 * HOUR);
    let root = run.root.path().to_path_buf();
    let bounds: Vec<HeadBound> = heads(&root).into_iter().map(|(_, bound)| bound).collect();
    assert!(bounds.contains(&open(NOW + 2 * HOUR)), "{bounds:?}");
    let floor = covers_of(&root, NOW + HOUR);
    assert!(!prune_to(&root, floor, NOW + 3 * HOUR).is_empty());
    damage(&root, &[NOW + HOUR, NOW + 2 * HOUR]);
    run.start(crate::flow::testing::free());
    run.until_started();
    let dark = run.flow().health().uncounted.expect("a dark range");
    assert_eq!(
        dark,
        Uncounted {
            from: NOW + HOUR,
            through: NOW + 3 * HOUR,
            questions: 5,
            bound: DarkBound::Head,
        }
    );
    send(&run, 30, 2, NOW + 3 * HOUR + 10 * MINUTE);
    taken(&run);
    shown(&run, 2);
    turns_until(&run, "the dark rows in the health", |flow| {
        flow.health()
            .uncounted
            .is_some_and(|dark| dark.questions == 7)
    });
    assert!(!holds(&root, NOW + HOUR));
}

/// A start by the policy of the clock whose bound is before its open hour. The clock went ahead
/// to hour 10, the seals of the closes there hold the open hour at 11, and the clock came back to
/// hour 3. A fault deleted the segments up to the floor, and every head left is `Unknown`. The
/// bound of the clock, the latest question at hour 10, is before the open hour, so no hour is
/// dark. The health still names the bound of the clock, and the next head of the run carries the
/// mark of the policy. Break: a start with no dark hour that keeps nothing of the clock.
#[test]
fn a_bound_of_the_clock_before_the_open_hour_still_marks_the_run() {
    let root = tempfile::tempdir().unwrap();
    let mut bench = unknown_run(root.path(), &[1, 2]);
    bench.log.now = hour(10) + 5 * MINUTE;
    bench.rows(asked(hour(10) + 5 * MINUTE, 3), OneIn::EVERY);
    assert_eq!(bench.flush(hour(11) + MINUTE), Closed::Done);
    Log::sync(&mut bench.log).unwrap();
    drop(bench);
    for (number, _) in heads(root.path()).into_iter().take(2) {
        let path = segment::survey(&tree(root.path()))
            .unwrap()
            .iter()
            .find(|known| known.number == Some(number))
            .map(|known| known.place.path())
            .unwrap();
        std::fs::remove_file(root.path().join("telemetry").join(path)).unwrap();
    }
    let now = hour(3) + 30 * MINUTE;
    let sink = Damaged::new();
    let mut bench = start(root.path(), now, &sink).unwrap();
    let dark = sink.uncounted().expect("the bound of the clock");
    assert_eq!(
        (dark.from, dark.through, dark.questions, dark.bound),
        (hour(11), hour(10), 0, DarkBound::Clock)
    );
    assert_eq!(bench.rollups.counting().open().start(), hour(11));
    roll_bound(&mut bench, Rule::Size);
    let marked = HeadBound::Open {
        hour: hour(11),
        policy: true,
    };
    assert_eq!(heads(root.path()).last().unwrap().1, marked);
}
