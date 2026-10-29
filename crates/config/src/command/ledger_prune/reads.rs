//! What the ledger arm reads of its clocks, and when (ADR-166 point 2; task L2d4b of
//! `10-dynamic-updates-later.md`, reviews L2SN-002 and L2S-003): the instant reaches the store,
//! which reads it after the writer lock, and a panic in a clock leaves one frame for the process.

#![allow(clippy::unwrap_used)]
#![cfg_attr(not(debug_assertions), allow(dead_code, unused_imports))]

use std::cell::Cell;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::time::{Duration, Instant};

use super::*;

const NOW: i64 = 1_800_000_000;

thread_local! {
    /// The reads of the timer of a test, and the count of them at each point of a batch.
    static READS: Cell<u64> = const { Cell::new(0) };
    static SEEN: std::cell::RefCell<Vec<(LedgerPoint, u64)>> =
        const { std::cell::RefCell::new(Vec::new()) };
    /// The read of the timer, or of the wall clock, that panics, counted from 1.
    static PANIC_AT: Cell<u64> = const { Cell::new(0) };
}

/// A timer that counts its reads: the read `n` gives `start` plus `n` times 10 s, and panics where
/// `PANIC_AT` names it.
fn counted(start: Instant) -> impl Fn() -> Instant {
    move || {
        let read = READS.with(|reads| reads.get() + 1);
        READS.with(|reads| reads.set(read));
        if PANIC_AT.with(Cell::get) == read {
            panic!("the timer of a test");
        }
        start + Duration::from_secs(read * 10)
    }
}

#[cfg(debug_assertions)]
fn update(manager: &ConfigManager, id: &str) {
    manager
        .control
        .lock_for_tests()
        .execute_batch(&format!(
            "INSERT INTO commands (id, origin, summary, state, received_at, finished_at)
             VALUES ('{id}', 'dynamic-update', 'an update', 'activated', 1, 1)"
        ))
        .unwrap();
}

#[cfg(debug_assertions)]
fn kept_from(manager: &ConfigManager, id: &str) -> Option<i64> {
    manager
        .control
        .lock_for_tests()
        .query_row(
            "SELECT kept_from FROM commands WHERE id = ?1",
            [id],
            |row| row.get(0),
        )
        .unwrap()
}

/// The arm hands its timer to the store, which reads it once, under the writer lock that another
/// connection finds held: before the store the first batch read it once, for the frame, and a
/// later batch not at all, and the store read it once more, at the frame time of its stamp. After
/// the store the arm reads it once, for the phase of the hold (reviews L2SN-002, L2BF-002). Break:
/// the instant read before the store and handed to it as a constant.
#[cfg(debug_assertions)]
#[test]
fn the_store_reads_the_timer_once_after_the_arm() {
    let start = Instant::now();
    let (dir, manager) = super::super::tests::manager();
    LEDGER_HOOK.with(|hook| {
        hook.set(Some(|_: &ConfigManager, point| {
            let reads = READS.with(Cell::get);
            SEEN.with(|seen| seen.borrow_mut().push((point, reads)));
        }));
    });
    READS.with(|reads| reads.set(0));
    // Another connection of the file, which says at each read whether the writer lock is held.
    let other = state::ControlStore::open(&dir.path().join("state")).unwrap();
    other
        .lock_for_tests()
        .execute_batch("PRAGMA busy_timeout = 0")
        .unwrap();
    let locked = std::cell::RefCell::new(Vec::new());
    let counted = counted(start);
    let timer = || {
        let connection = other.lock_for_tests();
        let free = connection.execute_batch("BEGIN IMMEDIATE").is_ok();
        if free {
            connection.execute_batch("ROLLBACK").unwrap();
        }
        locked.borrow_mut().push(!free);
        counted()
    };
    update(&manager, "update:a");
    manager.one_batch_at(ConfigManager::ledger_batch, &|| NOW, &timer);
    update(&manager, "update:b");
    manager.one_batch_at(ConfigManager::ledger_batch, &|| NOW, &timer);
    LEDGER_HOOK.with(|hook| hook.set(None));
    assert_eq!(
        *locked.borrow(),
        [false, true, false, true, false],
        "the store reads under the lock"
    );
    assert_eq!(
        SEEN.with(|seen| seen.borrow().clone()),
        [
            (LedgerPoint::BeforeStore, 1),
            (LedgerPoint::AfterStore, 2),
            (LedgerPoint::BeforeStore, 3),
            (LedgerPoint::AfterStore, 4),
        ]
    );
    // The frame is the read 1, at 10 s; the stamps are the frame times of the reads 2 and 4.
    assert_eq!(kept_from(&manager, "update:a"), Some(NOW + 10));
    assert_eq!(kept_from(&manager, "update:b"), Some(NOW + 30));
}

/// A panic in the wall clock or in the instant of the frame, at the first batch, leaves no frame,
/// and the next batch sets one and stamps by it. A panic in the timer of the store, after the
/// writer lock, rolls the batch back and keeps the frame that stands (review L2S-003). Break: the
/// lock of the frame taken with `unwrap`, which panics at every batch after the first panic.
#[cfg(debug_assertions)]
#[test]
fn a_panic_in_a_clock_leaves_one_frame() {
    let start = Instant::now();
    let wall_panics = Cell::new(true);
    for (read, wall) in [(0, true), (1, false)] {
        let (_dir, manager) = super::super::tests::manager();
        update(&manager, "update:a");
        READS.with(|reads| reads.set(0));
        PANIC_AT.with(|at| at.set(read));
        wall_panics.set(wall);
        let clock = || {
            if wall_panics.replace(false) {
                panic!("the wall clock of a test");
            }
            NOW
        };
        let timer = counted(start);
        let first = catch_unwind(AssertUnwindSafe(|| {
            manager.one_batch_at(ConfigManager::ledger_batch, &clock, &timer)
        }));
        assert!(first.is_err(), "read {read}");
        PANIC_AT.with(|at| at.set(0));
        assert_eq!(kept_from(&manager, "update:a"), None);
        let done = manager.one_batch_at(ConfigManager::ledger_batch, &clock, &timer);
        assert_eq!(done.unwrap().marked.stamped, 1, "read {read}");
        // The frame is the first read of this batch, and the store reads the next, 10 s later.
        // The phase of the hold is the read after it.
        assert_eq!(
            kept_from(&manager, "update:a"),
            Some(NOW + 10),
            "read {read}"
        );
    }

    let (_dir, manager) = super::super::tests::manager();
    READS.with(|reads| reads.set(0));
    let timer = counted(start);
    manager.one_batch_at(ConfigManager::ledger_batch, &|| NOW, &timer);
    update(&manager, "update:a");
    // Reads 1 to 3 were the frame, the store and the phase of the first batch.
    PANIC_AT.with(|at| at.set(4));
    let store = catch_unwind(AssertUnwindSafe(|| {
        manager.one_batch_at(ConfigManager::ledger_batch, &|| NOW + 99, &timer)
    }));
    PANIC_AT.with(|at| at.set(0));
    assert!(store.is_err());
    assert_eq!(kept_from(&manager, "update:a"), None, "rolled back");
    assert!(manager.control.lock_for_tests().is_autocommit());
    manager.one_batch_at(ConfigManager::ledger_batch, &|| NOW + 99, &timer);
    // The frame of the first batch stands, read 1 at 10 s, and the store reads read 5 at 50 s.
    assert_eq!(kept_from(&manager, "update:a"), Some(NOW + 40));
}
