//! The clock of a sync: the deadline of the copy is judged at the reading under the lock of the
//! applier, and the row is stamped by a reading after the publish. Each test names its planted
//! break.

use std::sync::Arc;
use std::sync::atomic::{AtomicI64, AtomicUsize, Ordering};
use tadoru_core::UnixSeconds;

use super::fixture::{Server, catalog_copy, catalog_id};
use super::{BEFORE_SYNC_LOCK, SyncEnded, SyncTry, Synced, Unplanned};

const ONE: (&str, &str, &[&str]) = ("m1", "one.partner.example", &[]);

fn sync() -> SyncTry {
    SyncTry {
        catalog: catalog_id(),
        release: None,
        attempt: 1,
    }
}

/// A sync that waits for the lock past the deadline of the copy plans with the clock that it reads
/// under the lock, so the copy is expired and nothing is written. The control: the same sync with
/// no wait applies. Break: the clock read before the lock.
#[test]
fn a_sync_that_waits_for_the_lock_judges_the_deadline_after_it() {
    let server = Server::new("");
    let loaded = server.load_until(&catalog_id(), catalog_copy(1, &[ONE]), 100);
    let time = Arc::new(AtomicI64::new(loaded + 10));
    let moved = Arc::clone(&time);
    BEFORE_SYNC_LOCK.with(|step| {
        *step.borrow_mut() = Some(Box::new(move |_| {
            moved.store(loaded + 200, Ordering::SeqCst)
        }));
    });
    let reading = Arc::clone(&time);
    let synced = server
        .manager()
        .zones()
        .submit_catalog_sync_with_clock(
            sync(),
            0,
            Arc::new(move || UnixSeconds::new(reading.load(Ordering::SeqCst))),
        )
        .unwrap();
    assert_eq!(
        synced,
        Synced::Ended(SyncEnded::Unplanned(Unplanned::Expired))
    );

    time.store(loaded + 10, Ordering::SeqCst);
    let reading = Arc::clone(&time);
    let synced = server
        .manager()
        .zones()
        .submit_catalog_sync_with_clock(
            sync(),
            0,
            Arc::new(move || UnixSeconds::new(reading.load(Ordering::SeqCst))),
        )
        .unwrap();
    assert!(matches!(synced, Synced::Applied { .. }), "{synced:?}");
}

/// The row of a sync says `finished_at` from a reading of the clock after the publish, and
/// `received_at` from the reading under the lock: a publish that took ten seconds shows in the
/// row. Break: `finished_at` from the reading under the lock.
#[test]
fn the_row_of_a_sync_is_stamped_after_the_publish() {
    let server = Server::new("");
    let loaded = server.load_until(&catalog_id(), catalog_copy(1, &[ONE]), 10_000);
    let readings = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&readings);
    let clock = Arc::new(move || {
        let reading = counted.fetch_add(1, Ordering::SeqCst);
        UnixSeconds::new(loaded + 10 + 10 * i64::try_from(reading.min(1)).unwrap())
    });
    let synced = server
        .manager()
        .zones()
        .submit_catalog_sync_with_clock(sync(), 0, clock)
        .unwrap();
    let Synced::Applied { applied, .. } = synced else {
        panic!("the sync did not apply: {synced:?}");
    };
    let row = server
        .manager()
        .control
        .by_revision(applied.revision)
        .unwrap()
        .unwrap();
    assert_eq!(row.received_at.value(), loaded + 10);
    assert_eq!(row.finished_at.map(|at| at.value()), Some(loaded + 20));
}
