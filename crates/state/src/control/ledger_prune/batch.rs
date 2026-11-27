//! The ledger batch at the store: the cap and the start hold. `bounds.rs` holds the rest of its
//! tests.

#![allow(clippy::unwrap_used)]

use std::time::{Duration, Instant};
use tadoru_core::UnixSeconds;

use super::super::ControlStore;
use super::LedgerFrame;
use super::tests::{command, fresh};

/// The wall time of the frame of the tests.
pub(super) const WALL: i64 = 1_800_000_000;
/// 7 days and 1 hour, written out.
pub(super) const KEEP: i64 = 608_400;

/// A frame that began at `start`, and an instant `seconds` later.
pub(super) fn frame(start: Instant) -> LedgerFrame {
    LedgerFrame {
        wall: UnixSeconds::new(WALL),
        at: start,
    }
}

pub(super) fn later(start: Instant, seconds: u64) -> Instant {
    start + Duration::from_secs(seconds)
}

/// The instant at which the start hold of a frame of `start` is one day over, and the frame time
/// there.
pub(super) fn past_hold(start: Instant) -> (Instant, i64) {
    let seconds = 608_400 + 86_400;
    (later(start, seconds), WALL + 608_400 + 86_400)
}

pub(super) fn kept_from(store: &ControlStore, id: &str) -> Option<i64> {
    store
        .lock_for_tests()
        .query_row(
            "SELECT kept_from FROM commands WHERE id = ?1",
            [id],
            |row| row.get(0),
        )
        .unwrap()
}

pub(super) fn present(store: &ControlStore, id: &str) -> bool {
    store
        .lock_for_tests()
        .query_row("SELECT count(*) FROM commands WHERE id = ?1", [id], |row| {
            row.get::<_, i64>(0)
        })
        .unwrap()
        == 1
}

pub(super) fn stamp(store: &ControlStore, id: &str, kept: Option<i64>) {
    store
        .lock_for_tests()
        .execute(
            "UPDATE commands SET kept_from = ?2 WHERE id = ?1",
            rusqlite::params![id, kept],
        )
        .unwrap();
}

/// The cap sets a stamp past F to F exactly, and leaves a stamp at F as it is and uncounted. Break:
/// a cap that assigns F - 1.
#[test]
fn the_cap_sets_exactly_the_frame_time() {
    let (_dir, store) = fresh();
    let start = Instant::now();
    let at = later(start, 60);
    let time = WALL + 60;
    for (journal, (id, kept)) in (1u8..).zip([
        ("update:far", time + 10 * 365 * 86_400),
        ("update:near", time + 1),
        ("update:at", time),
    ]) {
        command(
            &store,
            id,
            ("dynamic-update", None, "activated", Some(1)),
            journal,
        );
        stamp(&store, id, Some(kept));
    }
    let counts = store.ledger_batch(frame(start), &|| at).unwrap();
    assert_eq!((counts.capped, counts.stamped, counts.deleted), (2, 0, 0));
    for id in ["update:far", "update:near", "update:at"] {
        assert_eq!(kept_from(&store, id), Some(time), "{id}");
    }
}

/// Inside the start hold the batch caps and stamps, and deletes nothing, however old a stamp is. A
/// second before the end of the hold it still deletes nothing; at the end it deletes. The counts
/// say whether the hold was in force. Breaks: a batch that deletes inside the hold, a hold that
/// returns before the whole batch, and counts that say no hold.
#[test]
fn the_hold_caps_and_stamps_and_deletes_nothing() {
    let (_dir, store) = fresh();
    let start = Instant::now();
    command(
        &store,
        "update:old",
        ("dynamic-update", None, "activated", Some(1)),
        1,
    );
    stamp(&store, "update:old", Some(1));
    command(
        &store,
        "update:none",
        ("dynamic-update", None, "activated", Some(1)),
        2,
    );
    command(
        &store,
        "update:far",
        ("dynamic-update", None, "activated", Some(1)),
        3,
    );
    stamp(&store, "update:far", Some(i64::MAX));
    let held = store
        .ledger_batch(frame(start), &|| later(start, 608_399))
        .unwrap();
    assert_eq!((held.capped, held.stamped, held.deleted), (1, 1, 0));
    assert!(held.held, "the counts say the hold");
    assert!(present(&store, "update:old"));
    let time = WALL + 608_399;
    assert_eq!(kept_from(&store, "update:none"), Some(time));
    assert_eq!(kept_from(&store, "update:far"), Some(time));
    let over = store
        .ledger_batch(frame(start), &|| later(start, 608_400))
        .unwrap();
    assert_eq!((over.deleted, over.held), (1, false));
    assert!(!present(&store, "update:old"));
}
