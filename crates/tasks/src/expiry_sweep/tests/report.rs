//! The report of the schedule: the first reason that holds a zone past its time, from the same
//! facts as its timer, and its retry time.

use std::time::{Duration, SystemTime};

use config::{ClockBlock, ExpiryOutcome, PassedOver, SweepCheck};
use tadoru_core::{Clock, ExpiryBlocked, ExpiryGate, ExpiryState, ExpiryTask, UnixSeconds};
use tokio::time::Instant;
use zone_store::zone_clock::{Blocked, ClockGone, HoldEnd, Limit};

use super::{T, at, failed, id, read_of, running, zone_at};
use crate::expiry_sweep::schedule::{ClockRead, Parked, Read, Schedule, Trigger, ZoneRead};

/// The reason of `example-test` in the report of `schedule` at `now`, and its retry time.
fn reason_at(schedule: &Schedule, now: Instant) -> (Option<ExpiryBlocked>, Option<UnixSeconds>) {
    let report = schedule.report(ExpiryTask::Running, now);
    let zone = &report.zones["example-test"];
    (zone.blocked, zone.retry_at)
}

/// A schedule that read `zone` with the clock at `clock`, at `base`.
fn read_with(clock: ClockRead, zone: ZoneRead, base: Instant) -> Schedule {
    let mut schedule = Schedule::default();
    schedule.refresh(
        &Read {
            clock,
            zones: vec![zone],
            states: true,
            wall: at(T),
        },
        Trigger::Start,
        base,
    );
    schedule
}

fn refused(check: SweepCheck) -> ExpiryOutcome {
    ExpiryOutcome::Refused {
        check,
        reason: String::from("a test"),
        kept: 1,
    }
}

/// The time `seconds` after `T`, as the report writes it.
fn after(seconds: u64) -> Option<UnixSeconds> {
    Some(UnixSeconds::new(i64::try_from(T + seconds).unwrap()))
}

/// Each reason of the clock: the gate with its verdict, a hold, an incoherent sample and a clock
/// that is gone each hold a zone past its time, and the gate is named once at the top of the
/// report. A zone whose groups are all to come has no reason under the same clock, and a zone due
/// under a clock that runs has none either: it goes at once.
#[test]
fn the_clock_holds_each_zone_past_its_time() {
    let base = Instant::now();
    let past = || zone_at("example-test", Some(T - 5), None);
    let future = || zone_at("example-test", Some(T + 60), None);
    let cases = [
        (
            ClockRead::Blocks(Blocked::Gate(Clock::Wrong)),
            ExpiryBlocked::Gate,
            Some(ExpiryGate::Wrong),
        ),
        (
            ClockRead::Blocks(Blocked::Gate(Clock::Unconfirmed)),
            ExpiryBlocked::Gate,
            Some(ExpiryGate::Unconfirmed),
        ),
        (
            ClockRead::Blocks(Blocked::Held(HoldEnd::Resume)),
            ExpiryBlocked::Clock,
            None,
        ),
        (
            ClockRead::Blocks(Blocked::Unsampled),
            ExpiryBlocked::Clock,
            None,
        ),
        (
            ClockRead::Gone(ClockGone::Poisoned),
            ExpiryBlocked::Clock,
            None,
        ),
    ];
    for (clock, reason, gate) in cases {
        let schedule = read_with(clock, past(), base);
        assert_eq!(
            reason_at(&schedule, base),
            (Some(reason), None),
            "{clock:?}"
        );
        let report = schedule.report(ExpiryTask::Running, base);
        assert_eq!(report.gate, gate, "{clock:?}");
        assert_eq!(report.checked_at, after(0));
        let schedule = read_with(clock, future(), base);
        assert_eq!(reason_at(&schedule, base), (None, None), "{clock:?}");
        // No zone held: the report names no gate and no incoherent sample.
        let report = schedule.report(ExpiryTask::Running, base);
        assert_eq!((report.gate, report.unsampled), (None, false), "{clock:?}");
    }
    let unsampled = read_with(ClockRead::Blocks(Blocked::Unsampled), past(), base);
    assert!(unsampled.report(ExpiryTask::Running, base).unsampled);
    let runs = ClockRead::Runs {
        limit: running(T),
        at: base,
    };
    assert_eq!(
        reason_at(&read_with(runs, past(), base), base),
        (None, None)
    );
    assert_eq!(schedule_gate(&read_with(runs, past(), base), base), None);
}

fn schedule_gate(schedule: &Schedule, now: Instant) -> Option<ExpiryGate> {
    schedule.report(ExpiryTask::Running, now).gate
}

/// In an outage, a group after the limit waits for the end of the outage: `outage`. A group at or
/// before the limit is due and has no reason. A state of the zone gives way to the outage, which
/// comes first.
#[test]
fn the_outage_holds_a_group_after_its_limit() {
    let base = Instant::now();
    let outage = ClockRead::Runs {
        limit: Limit {
            through: at(T - 600),
            now: at(T),
            outage: Some(at(T - 600)),
        },
        at: base,
    };
    let after_limit = read_with(outage, zone_at("example-test", Some(T - 5), None), base);
    assert_eq!(
        reason_at(&after_limit, base),
        (Some(ExpiryBlocked::Outage), None)
    );
    let before_limit = read_with(outage, zone_at("example-test", Some(T - 601), None), base);
    assert_eq!(reason_at(&before_limit, base), (None, None));
    let parked = read_with(
        outage,
        zone_at("example-test", Some(T - 5), Some(Parked::Frozen)),
        base,
    );
    assert_eq!(
        reason_at(&parked, base),
        (Some(ExpiryBlocked::Outage), None)
    );
}

/// A parked zone gives its state, a listed zone among them, and the state that the writer passed
/// over gives its state too, until the next publish. A block of the clock that the writer met, and
/// the read did not, gives `gate` or `clock`. Nothing found gives no reason.
#[test]
fn a_state_and_what_the_writer_met_give_their_reasons() {
    let base = Instant::now();
    let runs = ClockRead::Runs {
        limit: running(T),
        at: base,
    };
    for (parked, state) in [
        (Parked::Frozen, ExpiryState::Frozen),
        (Parked::Off, ExpiryState::Off),
        (Parked::Stopped, ExpiryState::Stopped),
        (Parked::AtFiles, ExpiryState::AtFiles),
        (Parked::Unsettled, ExpiryState::Unsettled),
        (Parked::Listed, ExpiryState::Listed),
    ] {
        let schedule = read_with(
            runs,
            zone_at("example-test", Some(T - 5), Some(parked)),
            base,
        );
        assert_eq!(
            reason_at(&schedule, base),
            (Some(ExpiryBlocked::State(state)), None)
        );
    }
    let cases = [
        (
            ExpiryOutcome::Passed(PassedOver::Received),
            Some(ExpiryBlocked::State(ExpiryState::Received)),
        ),
        (
            ExpiryOutcome::Passed(PassedOver::Listed),
            Some(ExpiryBlocked::State(ExpiryState::Listed)),
        ),
        (
            ExpiryOutcome::Blocked(ClockBlock::Gate(Clock::Wrong)),
            Some(ExpiryBlocked::Gate),
        ),
        (
            ExpiryOutcome::Blocked(ClockBlock::Held(HoldEnd::Quiet)),
            Some(ExpiryBlocked::Clock),
        ),
        (
            ExpiryOutcome::Blocked(ClockBlock::Gone(ClockGone::Stopped)),
            Some(ExpiryBlocked::Clock),
        ),
        (
            ExpiryOutcome::Blocked(ClockBlock::Unsampled),
            Some(ExpiryBlocked::Clock),
        ),
        (ExpiryOutcome::Nothing, None),
    ];
    for (outcome, reason) in cases {
        let mut schedule = read_with(runs, zone_at("example-test", Some(T - 5), None), base);
        schedule.record(&id("example-test"), &outcome, base);
        assert_eq!(reason_at(&schedule, base), (reason, None), "{outcome:?}");
        // What the writer met reaches the report of the node too.
        let report = schedule.report(ExpiryTask::Running, base);
        let gate = matches!(outcome, ExpiryOutcome::Blocked(ClockBlock::Gate(_)))
            .then_some(ExpiryGate::Wrong);
        assert_eq!(report.gate, gate, "{outcome:?}");
        assert_eq!(
            report.unsampled,
            outcome == ExpiryOutcome::Blocked(ClockBlock::Unsampled),
            "{outcome:?}"
        );
        // A publish ends the wait, and with it the reason.
        schedule.refresh(
            &read_of(
                running(T),
                base,
                vec![zone_at("example-test", Some(T - 5), None)],
            ),
            Trigger::Publish,
            base,
        );
        assert_eq!(reason_at(&schedule, base), (None, None), "{outcome:?}");
    }
}

/// A refusal gives `rule`, or `cross-file`, and a failure `failed`, with the time of the retry,
/// while the retry waits. Once the retry is past, the zone is due and has no reason. A change of
/// the records ends the refusal at the next read, though the next due time stays. Breaks: the retry
/// left out; the refusal kept across a change.
#[test]
fn a_refusal_and_a_failure_hold_the_zone_until_the_retry() {
    let base = Instant::now();
    let runs = ClockRead::Runs {
        limit: running(T),
        at: base,
    };
    let zone = || zone_at("example-test", Some(T - 5), None);
    for (check, reason) in [
        (SweepCheck::Rule, ExpiryBlocked::Rule),
        (SweepCheck::Room, ExpiryBlocked::Rule),
        (SweepCheck::Bound, ExpiryBlocked::Rule),
        (SweepCheck::CrossFile, ExpiryBlocked::CrossFile),
    ] {
        let mut schedule = read_with(runs, zone(), base);
        schedule.record(&id("example-test"), &refused(check), base);
        assert_eq!(reason_at(&schedule, base), (Some(reason), after(3_600)));
        let later = base + Duration::from_secs(600);
        assert_eq!(reason_at(&schedule, later), (Some(reason), after(3_600)));
        let past_retry = base + Duration::from_secs(3_600);
        assert_eq!(reason_at(&schedule, past_retry), (None, None));
        // The fix of an operator: a new serial, the same due time.
        let mut fixed = zone();
        fixed.serial = 2;
        schedule.refresh(
            &read_of(running(T), later, vec![fixed]),
            Trigger::Publish,
            later,
        );
        assert_eq!(reason_at(&schedule, later), (None, None));
    }
    let mut schedule = read_with(runs, zone(), base);
    schedule.record(&id("example-test"), &failed(), base);
    assert_eq!(
        reason_at(&schedule, base),
        (Some(ExpiryBlocked::Failed), after(60))
    );
    // A success after the failure clears it.
    schedule.record(&id("example-test"), &super::removed(0), base);
    assert_eq!(reason_at(&schedule, base), (None, None));
}

/// Where two reasons hold, one wins: the gate over a state and a refusal, a state over a refusal.
/// And the report reads the version that the read gave.
#[test]
fn the_first_reason_wins() {
    let base = Instant::now();
    let runs = ClockRead::Runs {
        limit: running(T),
        at: base,
    };
    let mut zone = zone_at("example-test", Some(T - 5), None);
    zone.version = Some(String::from("v7"));
    let mut schedule = read_with(runs, zone.clone(), base);
    schedule.record(&id("example-test"), &refused(SweepCheck::Rule), base);
    // A freeze while the refusal waits: the state.
    let mut frozen = zone.clone();
    frozen.parked = Some(Parked::Frozen);
    schedule.refresh(
        &read_of(running(T), base, vec![frozen.clone()]),
        Trigger::Timer,
        base,
    );
    // No retry is said under a state or the gate: nothing is tried at it.
    assert_eq!(
        reason_at(&schedule, base),
        (Some(ExpiryBlocked::State(ExpiryState::Frozen)), None)
    );
    // The gate on top: the gate.
    schedule.refresh(
        &Read {
            clock: ClockRead::Blocks(Blocked::Gate(Clock::Wrong)),
            zones: vec![frozen],
            states: true,
            wall: at(T),
        },
        Trigger::Clock,
        base,
    );
    assert_eq!(
        reason_at(&schedule, base),
        (Some(ExpiryBlocked::Gate), None)
    );
    let report = schedule.report(ExpiryTask::Running, base);
    assert_eq!(report.zones["example-test"].version.as_deref(), Some("v7"));
}

/// The times of the report: `checked_at` is the wall time of the read, and `retry_at` the wall
/// time of the read and the wait that the retry had left, so a report made later gives the same
/// `retry_at`. Before the first read the report holds nothing.
#[test]
fn the_times_of_the_report_follow_the_wall_time_of_the_read() {
    let base = Instant::now();
    let empty = Schedule::default().report(ExpiryTask::Starting, base);
    assert_eq!(
        (empty.task, empty.checked_at, empty.zones.len()),
        (ExpiryTask::Starting, None, 0)
    );
    let runs = ClockRead::Runs {
        limit: running(T),
        at: base,
    };
    let mut schedule = read_with(runs, zone_at("example-test", Some(T - 5), None), base);
    let later = base + Duration::from_secs(30);
    schedule.record(&id("example-test"), &failed(), later);
    for now in [later, later + Duration::from_secs(20)] {
        let report = schedule.report(ExpiryTask::Running, now);
        assert_eq!(report.checked_at, after(0));
        assert_eq!(report.zones["example-test"].retry_at, after(90));
    }
}

/// The times of the report are wall time, from the sample, where the zone clock runs four minutes
/// apart from the wall clock: `checked_at` and `retry_at` follow the wall, and whether a group is
/// past follows the zone clock.
#[test]
fn the_times_of_the_report_are_wall_time_where_the_zone_clock_runs_apart() {
    let base = Instant::now();
    let mut schedule = Schedule::default();
    schedule.refresh(
        &Read {
            clock: ClockRead::Runs {
                limit: running(T),
                at: base,
            },
            zones: vec![
                zone_at("example-test", Some(T - 5), None),
                zone_at("later-test", Some(T + 100), None),
            ],
            states: true,
            wall: at(T + 240),
        },
        Trigger::Start,
        base,
    );
    schedule.record(&id("example-test"), &failed(), base);
    let report = schedule.report(ExpiryTask::Running, base);
    assert_eq!(report.checked_at, after(240));
    assert_eq!(report.zones["example-test"].retry_at, after(300));
    assert_eq!(
        report.zones["example-test"].blocked,
        Some(ExpiryBlocked::Failed)
    );
    assert_eq!(
        report.zones["later-test"].blocked, None,
        "not past by the zone clock"
    );
    assert_eq!(schedule.past(), vec![String::from("example-test")]);
}

/// A wall clock that reads before 1970 gives the report no times: `checked_at` and `retry_at` stay
/// absent, not 1970, while the reason of the zone still shows.
#[test]
fn a_wall_clock_before_1970_gives_the_report_no_times() {
    let base = Instant::now();
    let mut schedule = Schedule::default();
    schedule.refresh(
        &Read {
            clock: ClockRead::Runs {
                limit: running(T),
                at: base,
            },
            zones: vec![zone_at("example-test", Some(T - 5), None)],
            states: true,
            wall: SystemTime::UNIX_EPOCH - Duration::from_secs(1_000),
        },
        Trigger::Start,
        base,
    );
    schedule.record(&id("example-test"), &failed(), base);
    let report = schedule.report(ExpiryTask::Running, base);
    assert_eq!(report.checked_at, None);
    assert_eq!(report.zones["example-test"].retry_at, None);
    assert_eq!(
        report.zones["example-test"].blocked,
        Some(ExpiryBlocked::Failed)
    );
}
