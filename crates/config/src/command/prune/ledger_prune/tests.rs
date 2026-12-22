#![allow(clippy::unwrap_used)]

use std::cell::RefCell;
#[cfg(debug_assertions)]
use std::sync::Arc;
#[cfg(debug_assertions)]
use std::time::UNIX_EPOCH;
use std::time::{Duration, Instant};

#[cfg(debug_assertions)]
use tadoru_core::ClockGate;

#[cfg(debug_assertions)]
use super::super::prune_rounds::{BatchFn, FAKE_ARMS, RoundsEnd};
#[cfg(debug_assertions)]
use super::super::prune_rounds::{PruneEvent, PruneKind};
use super::*;

#[cfg(debug_assertions)]
const DAY: i64 = 24 * 60 * 60;
#[cfg(debug_assertions)]
const NOW: i64 = 1_800_000_000;

/// The instant one second past the start hold of a frame set at `start`.
pub(super) fn past_hold(start: Instant) -> Instant {
    start + state::LEDGER_HOLD + Duration::from_secs(1)
}

/// `count` finished updates with no revision and no stamp, that finished at `finished`.
#[cfg(debug_assertions)]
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

#[cfg(debug_assertions)]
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

/// The stamps of the updates, sorted.
#[cfg(debug_assertions)]
fn stamps(manager: &ConfigManager) -> Vec<Option<i64>> {
    let connection = manager.control.lock_for_tests();
    let mut statement = connection
        .prepare("SELECT kept_from FROM commands WHERE origin = 'dynamic-update' ORDER BY 1")
        .unwrap();
    let rows = statement.query_map([], |row| row.get(0)).unwrap();
    rows.collect::<Result<_, _>>().unwrap()
}

/// One ledger batch at the wall time `wall` and the instant `at`: the event and `more`.
#[cfg(debug_assertions)]
fn batch(manager: &ConfigManager, wall: i64, at: Instant) -> (PruneEvent, bool) {
    let done = manager
        .one_batch_at(ConfigManager::ledger_batch, &|| wall, &|| at)
        .unwrap();
    let event = PruneEvent {
        kind: PruneKind::Ledger,
        outcome: done.outcome,
        marked: done.marked,
    };
    (event, done.more)
}

/// A batch of the ledger past the start hold that deleted `deleted` rows and stamped `stamped`.
#[cfg(debug_assertions)]
fn ledger(deleted: usize, stamped: usize) -> PruneEvent {
    PruneEvent {
        kind: PruneKind::Ledger,
        outcome: Ok(deleted),
        marked: Marked {
            stamped,
            capped: 0,
            hold: Some(HoldPhase::Open),
        },
    }
}

/// A batch of the ledger inside the start hold that stamped `stamped` rows.
#[cfg(debug_assertions)]
fn held(stamped: usize) -> PruneEvent {
    let mut event = ledger(0, stamped);
    event.marked.hold = Some(HoldPhase::Held);
    event
}

/// The first batch of a process sets its frame from the wall clock and the instant of that batch,
/// and stamps the rows that finished, whatever their time of finish. Within the start hold no row
/// goes; past it, a row stamped at the first batch goes. Later wall times play no part: a row that
/// finishes 60 s later is stamped 60 s after the frame by the instant, though the wall clock reads
/// 8 days ahead. Breaks: a frame set again at each batch, and the stamp taken from the wall clock.
#[cfg(debug_assertions)]
#[test]
fn the_first_batch_sets_the_frame_and_the_hold_keeps_every_row() {
    let start = Instant::now();
    let (_dir, manager) = crate::command::tests::manager();
    updates(&manager, 3, 100);
    assert_eq!(batch(&manager, NOW, start), (held(3), false));
    assert_eq!(stamps(&manager), [Some(NOW); 3]);
    updates(&manager, 1, NOW + 8 * DAY);
    let minute = start + Duration::from_secs(60);
    assert_eq!(batch(&manager, NOW + 8 * DAY, minute), (held(1), false));
    assert_eq!(stamps(&manager)[3], Some(NOW + 60));
    let inside = start + state::LEDGER_HOLD - Duration::from_secs(1);
    assert_eq!(batch(&manager, NOW - DAY, inside), (held(0), false));
    assert_eq!(left(&manager), 4);
    assert_eq!(
        batch(&manager, NOW, past_hold(start)),
        (ledger(3, 0), false)
    );
    assert_eq!(stamps(&manager), [Some(NOW + 60)]);
}

/// The clock gate plays no part in the ledger: with no gate, and with a gate that says `Wrong` or
/// `Synchronized`, a batch stamps, and past the hold it deletes. Break: a batch that still asks the
/// gate.
#[cfg(debug_assertions)]
#[test]
fn the_ledger_prunes_whatever_the_gate_says() {
    let start = Instant::now();
    for gate in [None, Some(false), Some(true)] {
        let (_dir, manager) = crate::command::tests::manager();
        let manager = match gate {
            None => manager,
            Some(witnessed) => {
                let floor = UNIX_EPOCH + Duration::from_secs((NOW + DAY).unsigned_abs());
                let gate = ClockGate::new(
                    if witnessed { UNIX_EPOCH } else { floor },
                    start,
                    Duration::ZERO,
                );
                if witnessed {
                    gate.witness();
                }
                manager.with_clock(Arc::new(gate))
            }
        };
        updates(&manager, 2, 100);
        assert_eq!(batch(&manager, NOW, start), (held(2), false), "{gate:?}");
        assert_eq!(
            batch(&manager, NOW, past_hold(start)),
            (ledger(2, 0), false),
            "{gate:?}"
        );
        assert_eq!(left(&manager), 0, "{gate:?}");
    }
}

/// A failure of the store is an event of the ledger with no marks and no more to do, and it writes
/// nothing: here the index of the stamps is gone, so the query of the cap fails. It has the phase
/// of the start hold that the frame gives, inside the hold and past it, for the gauge of the
/// binary. Breaks: a failed batch with marks, and a failed batch with no phase.
#[cfg(debug_assertions)]
#[test]
fn a_failure_of_the_store_is_an_event_with_no_marks_and_its_phase() {
    let start = Instant::now();
    let (_dir, manager) = crate::command::tests::manager();
    updates(&manager, 2, 100);
    manager
        .control
        .lock_for_tests()
        .execute_batch("DROP INDEX commands_ledger_kept")
        .unwrap();
    let (event, more) = batch(&manager, NOW, start);
    assert!(
        matches!(&event.outcome, Err(PruneFailure::Store(problem)) if problem.contains("commands_ledger_kept")),
        "{event:?}"
    );
    let phase = |hold| Marked {
        hold: Some(hold),
        ..Marked::default()
    };
    assert_eq!((event.marked, more), (phase(HoldPhase::Held), false));
    assert_eq!(stamps(&manager), [None, None]);
    let (event, more) = batch(&manager, NOW, past_hold(start));
    assert!(event.outcome.is_err(), "{event:?}");
    assert_eq!((event.marked, more), (phase(HoldPhase::Open), false));
}

thread_local! {
    static POINTS: RefCell<Vec<(LedgerPoint, bool)>> = const { RefCell::new(Vec::new()) };
}

/// The lock of the applier is held right before the store and right after the batch is in its slot.
/// Break: the lock dropped before the store.
#[cfg(debug_assertions)]
#[test]
fn the_lock_is_held_at_each_point_of_a_batch() {
    let start = Instant::now();
    LEDGER_HOOK.with(|hook| {
        hook.set(Some(|manager: &ConfigManager, point| {
            let held = manager.applier.held_for_tests();
            POINTS.with(|points| points.borrow_mut().push((point, held)));
        }));
    });
    let (_dir, manager) = crate::command::tests::manager();
    updates(&manager, 1, 100);
    batch(&manager, NOW, start);
    LEDGER_HOOK.with(|hook| hook.set(None));
    assert_eq!(
        POINTS.with(|seen| seen.borrow().clone()),
        [
            (LedgerPoint::BeforeStore, true),
            (LedgerPoint::AfterStore, true)
        ]
    );
}

/// A batch that panics after its commit, with the lock still held, keeps the count of its rows in
/// the event of the rounds, which end with the panic, and the lock is free after the unwind. Break:
/// the slot filled after the hook.
#[cfg(debug_assertions)]
#[test]
fn a_panic_after_the_commit_keeps_the_count_of_the_ledger() {
    let start = Instant::now();
    let (_dir, manager) = crate::command::tests::manager();
    updates(&manager, 4, 100);
    assert_eq!(batch(&manager, NOW, start).0, held(4));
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
    let rounds = manager.prune_rounds(
        &|| UnixSeconds::new(NOW),
        &|| false,
        &|| past_hold(start),
        0,
    );
    LEDGER_HOOK.with(|hook| hook.set(None));
    FAKE_ARMS.with(|fake| fake.set(None));
    assert_eq!(rounds.events, [ledger(4, 0)]);
    assert_eq!(rounds.end, RoundsEnd::Panicked);
    assert_eq!(left(&manager), 0);
    assert!(manager.hold_applying().is_ok(), "the lock is free");
}

/// A batch of the ledger that panics before its store answers has the phase of the hold at its end,
/// by the same rule as a batch that answered: past the hold it is `Open`, so the gauge of the
/// binary reads 0 and not the 1 of the last commit. A panic before any frame, in the wall clock of
/// the first batch, has `Held`, because the hold starts with the first frame. Breaks: a panic event
/// with no phase, and no frame read as past the hold.
#[cfg(debug_assertions)]
#[test]
fn a_batch_that_panics_before_its_store_has_the_phase_at_its_end() {
    fn ledger_alone(kind: PruneKind) -> Option<BatchFn> {
        (kind == PruneKind::Ledger).then_some(ConfigManager::ledger_batch as BatchFn)
    }
    let panicked = |phase| PruneEvent {
        kind: PruneKind::Ledger,
        outcome: Err(PruneFailure::Panicked),
        marked: Marked {
            hold: Some(phase),
            ..Marked::default()
        },
    };
    let start = Instant::now();
    let (_dir, manager) = crate::command::tests::manager();
    updates(&manager, 2, 100);
    assert_eq!(batch(&manager, NOW, start).0, held(2));
    FAKE_ARMS.with(|fake| fake.set(Some(ledger_alone)));
    LEDGER_HOOK.with(|hook| {
        hook.set(Some(|_: &ConfigManager, point| {
            if point == LedgerPoint::BeforeStore {
                panic!("before the store");
            }
        }));
    });
    let rounds = manager.prune_rounds(
        &|| UnixSeconds::new(NOW),
        &|| false,
        &|| past_hold(start),
        0,
    );
    LEDGER_HOOK.with(|hook| hook.set(None));
    assert_eq!(rounds.events, [panicked(HoldPhase::Open)]);

    let (_dir, manager) = crate::command::tests::manager();
    let rounds = manager.prune_rounds(
        &|| panic!("before the store"),
        &|| false,
        &|| past_hold(start),
        0,
    );
    FAKE_ARMS.with(|fake| fake.set(None));
    assert_eq!(rounds.events, [panicked(HoldPhase::Held)]);
    assert_eq!(manager.ledger_phase(&|| past_hold(start)), HoldPhase::Held);
}
