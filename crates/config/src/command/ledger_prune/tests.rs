#![allow(clippy::unwrap_used)]

use std::cell::RefCell;
use std::sync::Arc;
use std::time::{Duration, Instant, UNIX_EPOCH};

use tadoru_core::{Clock, ClockGate};

use super::super::prune_rounds::{BatchFn, FAKE_ARMS, PruneEvent, PruneKind, RoundsEnd};
use super::*;

const DAY: i64 = 24 * 60 * 60;
const KEEP: i64 = state::LEDGER_KEEP_SECONDS;
const NOW: i64 = 1_800_000_000;

/// A manager whose gate says `clock` at `NOW` and `start`, or that has no gate.
fn gated(clock: Option<Clock>, start: Instant) -> (tempfile::TempDir, ConfigManager) {
    let (dir, manager) = super::super::tests::manager();
    let Some(clock) = clock else {
        return (dir, manager);
    };
    let floor = match clock {
        Clock::Wrong => UNIX_EPOCH + Duration::from_secs(NOW.unsigned_abs() + DAY.unsigned_abs()),
        _ => UNIX_EPOCH,
    };
    let window = match clock {
        Clock::Unconfirmed => Duration::from_secs(3_600),
        _ => Duration::ZERO,
    };
    let gate = ClockGate::new(floor, start, window);
    if clock == Clock::Synchronized {
        gate.witness();
    }
    (dir, manager.with_clock(Arc::new(gate)))
}

/// `count` finished updates with no revision that finished at `finished`.
fn updates(manager: &ConfigManager, count: usize, finished: i64) {
    let connection = manager.control.lock_for_tests();
    for index in 0..count {
        connection
            .execute_batch(&format!(
                "INSERT INTO commands (id, origin, summary, state, received_at, finished_at)
                 VALUES ('update:{finished}:{index}', 'dynamic-update', 'an update',
                         'activated', {finished}, {finished})"
            ))
            .unwrap();
    }
}

fn left(manager: &ConfigManager) -> i64 {
    manager
        .control
        .lock_for_tests()
        .query_row(
            "SELECT count(*) FROM commands WHERE origin = 'dynamic-update'",
            [],
            |row| row.get(0),
        )
        .unwrap()
}

fn batch(manager: &ConfigManager, wall: i64, at: Instant) -> Result<usize, PruneFailure> {
    manager
        .one_batch_at(ConfigManager::ledger_batch, &|| wall, &|| at)
        .unwrap()
        .outcome
}

/// The ledger prunes only where the clock gate says `Synchronized`. At `Wrong`, `Unconfirmed`
/// and `Assumed`, and with no gate, its batch deletes nothing and its event names the state
/// (D8 of plan 2). Break: a gate read that lets `Assumed` through.
#[test]
fn the_ledger_prunes_only_where_the_gate_says_synchronized() {
    let start = Instant::now();
    for (clock, hold) in [
        (Some(Clock::Wrong), Some(ClockHold::Gate(Clock::Wrong))),
        (
            Some(Clock::Unconfirmed),
            Some(ClockHold::Gate(Clock::Unconfirmed)),
        ),
        (Some(Clock::Assumed), Some(ClockHold::Gate(Clock::Assumed))),
        (None, Some(ClockHold::NoGate)),
        (Some(Clock::Synchronized), None),
    ] {
        let (_dir, manager) = gated(clock, start);
        updates(&manager, 3, NOW - KEEP - 1);
        let outcome = batch(&manager, NOW, start);
        match hold {
            Some(hold) => {
                assert_eq!(outcome, Err(PruneFailure::Clock(hold)), "{clock:?}");
                assert_eq!(left(&manager), 3, "{clock:?}");
            }
            None => {
                assert_eq!(outcome, Ok(3));
                assert_eq!(left(&manager), 0);
            }
        }
    }
}

/// A wall clock that steps 8 days ahead while a minute passes holds the arm: nothing goes, and
/// the hold stays at the next batch, though the wall clock moves on with the time. A restart
/// anchors again and prunes (3.6 of plan 2). Break: an arm that trusts the wall clock alone.
#[test]
fn a_step_forward_holds_the_arm_until_a_restart() {
    let start = Instant::now();
    let (dir, manager) = gated(Some(Clock::Synchronized), start);
    updates(&manager, 2, NOW - DAY);
    assert_eq!(batch(&manager, NOW, start), Ok(0));
    let stepped = NOW + 8 * DAY;
    let ahead = 8 * DAY - 60;
    let held = Err(PruneFailure::Clock(ClockHold::Stepped { ahead }));
    assert_eq!(
        batch(&manager, stepped, start + Duration::from_secs(60)),
        held
    );
    let later = batch(&manager, stepped + 60, start + Duration::from_secs(120));
    assert_eq!(later, held, "the hold stays");
    assert_eq!(left(&manager), 2);
    drop(manager);
    let manager = ConfigManager::open(&super::super::tests::roots_of(&dir)).unwrap();
    let gate = ClockGate::new(UNIX_EPOCH, start, Duration::ZERO);
    gate.witness();
    let manager = manager.with_clock(Arc::new(gate));
    assert_eq!(batch(&manager, stepped, start), Ok(2));
}

/// A step forward under the bound moves no cutoff past the real time since the anchor: a row
/// that the wall clock would take 2 minutes after a step of 4 minutes stays, and goes once
/// enough real time passes. A step back keeps a row longer (3.6 of plan 2). Breaks: the cutoff of
/// the wall clock, and the cutoff of the anchor where the wall clock is behind it.
#[test]
fn a_small_step_moves_the_cutoff_by_real_time_alone() {
    let start = Instant::now();
    let (_dir, manager) = gated(Some(Clock::Synchronized), start);
    assert_eq!(batch(&manager, NOW, start), Ok(0));
    updates(&manager, 1, NOW - KEEP + 120);
    assert_eq!(
        batch(&manager, NOW + 240, start),
        Ok(0),
        "a step of 4 minutes"
    );
    assert_eq!(left(&manager), 1);
    let real = start + Duration::from_secs(180);
    assert_eq!(batch(&manager, NOW + 420, real), Ok(1), "3 minutes later");

    updates(&manager, 1, NOW - KEEP - 10);
    let back = batch(&manager, NOW - DAY, start + Duration::from_secs(200));
    assert_eq!(back, Ok(0), "a step back of a day");
    assert_eq!(left(&manager), 1);
}

/// A batch at `Unconfirmed` sets no anchor: after the witness, a batch 8 days later by the wall
/// clock and 60 s later by the instant anchors there, and is no step (review L2N-007a). Break: the
/// anchor read before the gate, which anchors at the first batch and holds the second.
#[test]
fn a_batch_that_the_gate_holds_sets_no_anchor() {
    let start = Instant::now();
    let (_dir, manager) = gated(Some(Clock::Unconfirmed), start);
    let held = Err(PruneFailure::Clock(ClockHold::Gate(Clock::Unconfirmed)));
    assert_eq!(batch(&manager, NOW, start), held);
    manager.clock.as_ref().unwrap().witness();
    let later = start + Duration::from_secs(60);
    assert_eq!(batch(&manager, NOW + 8 * DAY, later), Ok(0));
}

thread_local! {
    static POINTS: RefCell<Vec<(LedgerPoint, bool)>> = const { RefCell::new(Vec::new()) };
}

/// The lock of the applier is held where the clock is read, right before the store, and right
/// after the batch is in its slot; a batch held by the clock never reaches the store (review
/// LPP-007). Break: the lock dropped before the store.
#[test]
fn the_lock_is_held_at_each_point_of_a_batch() {
    let start = Instant::now();
    LEDGER_HOOK.with(|hook| {
        hook.set(Some(|manager: &ConfigManager, point| {
            let held = manager.applying.try_lock().is_err();
            POINTS.with(|points| points.borrow_mut().push((point, held)));
        }));
    });
    for (clock, points) in [
        (
            Some(Clock::Synchronized),
            vec![
                (LedgerPoint::Clock, true),
                (LedgerPoint::BeforeStore, true),
                (LedgerPoint::AfterStore, true),
            ],
        ),
        (
            Some(Clock::Assumed),
            vec![(LedgerPoint::Clock, true), (LedgerPoint::AfterStore, true)],
        ),
    ] {
        POINTS.with(|seen| seen.borrow_mut().clear());
        let (_dir, manager) = gated(clock, start);
        updates(&manager, 1, NOW - KEEP - 1);
        batch(&manager, NOW, start).ok();
        assert_eq!(POINTS.with(|seen| seen.borrow().clone()), points);
    }
    LEDGER_HOOK.with(|hook| hook.set(None));
}

/// A batch that panics after its commit, with the lock still held, keeps the count of its rows in
/// the event of the rounds, which end with the panic, and the lock is free after the unwind
/// (review LPP-007). Break: the slot filled after the hook.
#[test]
fn a_panic_after_the_commit_keeps_the_count_of_the_ledger() {
    let start = Instant::now();
    let (_dir, manager) = gated(Some(Clock::Synchronized), start);
    updates(&manager, 4, NOW - KEEP - 1);
    fn ledger_alone(kind: PruneKind) -> Option<BatchFn> {
        (kind == PruneKind::Ledger).then_some(ConfigManager::ledger_batch as BatchFn)
    }
    FAKE_ARMS.with(|fake| fake.set(Some(ledger_alone)));
    LEDGER_HOOK.with(|hook| {
        hook.set(Some(|_: &ConfigManager, point| {
            if point == LedgerPoint::AfterStore {
                panic!("after the commit of the ledger");
            }
        }));
    });
    let rounds = manager.prune_rounds(&|| NOW, &|| false, &|| start, 0);
    LEDGER_HOOK.with(|hook| hook.set(None));
    FAKE_ARMS.with(|fake| fake.set(None));
    assert_eq!(
        rounds.events,
        [PruneEvent {
            kind: PruneKind::Ledger,
            outcome: Ok(4),
            marked: Marked::default(),
        }]
    );
    assert_eq!(
        rounds.end,
        RoundsEnd::Panicked(String::from("after the commit of the ledger"))
    );
    assert_eq!(left(&manager), 0);
    assert!(manager.hold_applying().is_ok(), "the lock is free");
}
