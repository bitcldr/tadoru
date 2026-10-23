#![allow(clippy::unwrap_used)]

use std::cell::RefCell;
use std::sync::Arc;
use std::time::{Duration, Instant, UNIX_EPOCH};

use tadoru_core::ClockGate;

use super::super::prune_rounds::{BatchFn, FAKE_ARMS, PruneEvent, PruneKind, RoundsEnd};
use super::*;

const DAY: i64 = 24 * 60 * 60;
const NOW: i64 = 1_800_000_000;

/// The instant one second past the start hold of a frame set at `start`.
pub(super) fn past_hold(start: Instant) -> Instant {
    start + state::LEDGER_HOLD + Duration::from_secs(1)
}

/// `count` finished updates with no revision and no stamp, that finished at `finished`.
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

/// The stamps of the updates, sorted.
fn stamps(manager: &ConfigManager) -> Vec<Option<i64>> {
    let connection = manager.control.lock_for_tests();
    let mut statement = connection
        .prepare("SELECT kept_from FROM commands WHERE origin = 'dynamic-update' ORDER BY 1")
        .unwrap();
    let rows = statement.query_map([], |row| row.get(0)).unwrap();
    rows.collect::<Result<_, _>>().unwrap()
}

/// One ledger batch at the wall time `wall` and the instant `at`: the event and `more`.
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

fn ledger(deleted: usize, stamped: usize) -> PruneEvent {
    PruneEvent {
        kind: PruneKind::Ledger,
        outcome: Ok(deleted),
        marked: Marked { stamped, capped: 0 },
    }
}

/// The first batch of a process sets its frame from the wall clock and the instant of that batch,
/// and stamps the rows that finished, whatever their time of finish. Within the start hold no row
/// goes; past it, a row stamped at the first batch goes. Later wall times play no part: a row that
/// finishes 60 s later is stamped 60 s after the frame by the instant, though the wall clock reads
/// 8 days ahead (ADR-166 points 2 and 4). Breaks: a frame set again at each batch, and the stamp
/// taken from the wall clock.
#[test]
fn the_first_batch_sets_the_frame_and_the_hold_keeps_every_row() {
    let start = Instant::now();
    let (_dir, manager) = super::super::tests::manager();
    updates(&manager, 3, 100);
    assert_eq!(batch(&manager, NOW, start), (ledger(0, 3), false));
    assert_eq!(stamps(&manager), [Some(NOW); 3]);
    updates(&manager, 1, NOW + 8 * DAY);
    let minute = start + Duration::from_secs(60);
    assert_eq!(
        batch(&manager, NOW + 8 * DAY, minute),
        (ledger(0, 1), false)
    );
    assert_eq!(stamps(&manager)[3], Some(NOW + 60));
    let held = start + state::LEDGER_HOLD - Duration::from_secs(1);
    assert_eq!(batch(&manager, NOW - DAY, held), (ledger(0, 0), false));
    assert_eq!(left(&manager), 4);
    assert_eq!(
        batch(&manager, NOW, past_hold(start)),
        (ledger(3, 0), false)
    );
    assert_eq!(stamps(&manager), [Some(NOW + 60)]);
}

/// The clock gate plays no part in the ledger (ADR-166, which drops the gate of plan 2): with no
/// gate, and with a gate that says `Wrong` or `Synchronized`, a batch stamps, and past the hold
/// it deletes. Break: a batch that still asks the gate.
#[test]
fn the_ledger_prunes_whatever_the_gate_says() {
    let start = Instant::now();
    for gate in [None, Some(false), Some(true)] {
        let (_dir, manager) = super::super::tests::manager();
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
        assert_eq!(
            batch(&manager, NOW, start),
            (ledger(0, 2), false),
            "{gate:?}"
        );
        assert_eq!(
            batch(&manager, NOW, past_hold(start)),
            (ledger(2, 0), false),
            "{gate:?}"
        );
        assert_eq!(left(&manager), 0, "{gate:?}");
    }
}

/// A failure of the store is an event of the ledger with no marks and no more to do, and it
/// writes nothing: here the index of the stamps is gone, so the query of the cap fails. Break: a
/// failed batch with marks.
#[test]
fn a_failure_of_the_store_is_an_event_with_no_marks() {
    let start = Instant::now();
    let (_dir, manager) = super::super::tests::manager();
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
    assert_eq!((event.marked, more), (Marked::default(), false));
    assert_eq!(stamps(&manager), [None, None]);
}

thread_local! {
    static POINTS: RefCell<Vec<(LedgerPoint, bool)>> = const { RefCell::new(Vec::new()) };
}

/// The lock of the applier is held right before the store and right after the batch is in its
/// slot (review LPP-007). Break: the lock dropped before the store.
#[test]
fn the_lock_is_held_at_each_point_of_a_batch() {
    let start = Instant::now();
    LEDGER_HOOK.with(|hook| {
        hook.set(Some(|manager: &ConfigManager, point| {
            let held = manager.applying.try_lock().is_err();
            POINTS.with(|points| points.borrow_mut().push((point, held)));
        }));
    });
    let (_dir, manager) = super::super::tests::manager();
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
/// the event of the rounds, which end with the panic, and the lock is free after the unwind
/// (review LPP-007). Break: the slot filled after the hook.
#[test]
fn a_panic_after_the_commit_keeps_the_count_of_the_ledger() {
    let start = Instant::now();
    let (_dir, manager) = super::super::tests::manager();
    updates(&manager, 4, 100);
    assert_eq!(batch(&manager, NOW, start).0, ledger(0, 4));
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
    let rounds = manager.prune_rounds(&|| NOW, &|| false, &|| past_hold(start), 0);
    LEDGER_HOOK.with(|hook| hook.set(None));
    FAKE_ARMS.with(|fake| fake.set(None));
    assert_eq!(rounds.events, [ledger(4, 0)]);
    assert_eq!(
        rounds.end,
        RoundsEnd::Panicked(String::from("after the commit of the ledger"))
    );
    assert_eq!(left(&manager), 0);
    assert!(manager.hold_applying().is_ok(), "the lock is free");
}
