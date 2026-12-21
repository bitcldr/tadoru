//! The pace in memory, on the paused clock: the window, the ring, the gap, the backoff, the pace
//! of a start from the ledger, and the merge after a fence. Each test names its planted break.

use std::time::{Duration, SystemTime};
use tadoru_core::Revision;
use tadoru_core::UnixSeconds;

use config::{Ran, SyncRows, SyncSeen};
use tokio::time::Instant;
use zone::ZoneId;
use zone::catalog::NEW_APEXES;

use super::{DAY, Gate, Pace, SYNC_DAY, SYNC_GAP};

fn x() -> ZoneId {
    ZoneId::new("catalog-x").unwrap()
}

fn y() -> ZoneId {
    ZoneId::new("catalog-y").unwrap()
}

/// The wall clock of the tests.
fn wall() -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_secs(1_791_374_400)
}

/// Seconds since 1970 of `wall` moved by `seconds`.
fn at(seconds: i64) -> i64 {
    1_791_374_400 + seconds
}

fn row(catalog: ZoneId, revision: u64, ran: Ran, at: Option<i64>, names: u32) -> SyncSeen {
    SyncSeen {
        catalog,
        revision: Revision::new(revision),
        ran,
        at: at.map(UnixSeconds::new),
        new_names: names,
    }
}

/// A pace that a start read with nothing in the ledger.
fn known(now: Instant) -> Pace {
    let mut pace = Pace::default();
    pace.start_from(&SyncRows::default(), wall(), now);
    pace
}

/// A pace that no read filled holds every bound spent. Break: an unread pace counts nothing.
#[tokio::test(start_paused = true)]
async fn an_unread_pace_holds_every_bound() {
    let now = Instant::now();
    let mut pace = Pace::default();
    assert_eq!(pace.count(now), NEW_APEXES);
    assert_eq!(pace.gate(&x(), now), Gate::Unknown);
    assert_eq!(pace.release_gate(&x(), now), Gate::Unknown);
    let mut pace = known(now);
    assert_eq!(pace.count(now), 0);
    assert_eq!(pace.gate(&x(), now), Gate::Open);
}

/// The new names of an applied sync stay in the window for a day of the monotonic clock. Break:
/// the entry lasts half a day.
#[tokio::test(start_paused = true)]
async fn the_window_counts_a_day_on_the_monotonic_clock() {
    let start = Instant::now();
    let mut pace = known(start);
    pace.applied(&x(), 7, 150, start);
    assert_eq!(pace.count(start), 150);
    assert_eq!(pace.window_frees(start), Some(start + DAY));
    tokio::time::advance(DAY - Duration::from_secs(1)).await;
    assert_eq!(pace.count(Instant::now()), 150);
    tokio::time::advance(Duration::from_secs(1)).await;
    assert_eq!(pace.count(Instant::now()), 0);
}

/// The ring of a catalog zone holds [`SYNC_DAY`] syncs a day: the next one waits until the oldest
/// leaves, for a sync and a release alike. The ring of another catalog zone is its own. Break:
/// the ring full at `SYNC_DAY + 1`.
#[tokio::test(start_paused = true)]
async fn the_ring_holds_144_syncs_a_day() {
    let start = Instant::now();
    let mut pace = known(start);
    for revision in 0..u64::try_from(SYNC_DAY - 1).unwrap() {
        pace.applied(&x(), revision + 1, 0, Instant::now());
        tokio::time::advance(SYNC_GAP).await;
    }
    assert_eq!(pace.release_gate(&x(), Instant::now()), Gate::Open);
    pace.applied(&x(), 1_000, 0, Instant::now());
    let now = Instant::now() + SYNC_GAP;
    assert_eq!(pace.gate(&x(), now), Gate::Day(start + DAY));
    assert_eq!(pace.release_gate(&x(), now), Gate::Day(start + DAY));
    assert_eq!(pace.gate(&y(), now), Gate::Open);
    assert_eq!(pace.gate(&x(), start + DAY), Gate::Open);
}

/// The gap of a catalog zone holds its next sync for [`SYNC_GAP`], and a release skips it. Break:
/// no gap after an applied sync.
#[tokio::test(start_paused = true)]
async fn the_gap_holds_a_sync_and_not_a_release() {
    let start = Instant::now();
    let mut pace = known(start);
    pace.applied(&x(), 1, 0, start);
    let inside = start + SYNC_GAP - Duration::from_secs(1);
    assert_eq!(pace.gate(&x(), inside), Gate::Gap(start + SYNC_GAP));
    assert_eq!(pace.release_gate(&x(), inside), Gate::Open);
    assert_eq!(pace.gate(&x(), start + SYNC_GAP), Gate::Open);
}

/// A failed sync waits 60 seconds, then twice as long after each failure, up to an hour, and
/// spends its try. A result that is not certain waits the same. Only an applied sync clears the
/// wait and its doubling. Breaks: no doubling; the doubling cleared by a failure.
#[tokio::test(start_paused = true)]
async fn a_failed_sync_waits_twice_as_long_each_time() {
    let start = Instant::now();
    let mut pace = known(start);
    assert_eq!(pace.attempt(&x()), 1);
    pace.failed(&x(), start);
    assert_eq!(pace.attempt(&x()), 2);
    assert_eq!(
        pace.gate(&x(), start),
        Gate::Backoff(start + Duration::from_secs(60))
    );
    pace.failed(&x(), start);
    assert_eq!(
        pace.gate(&x(), start),
        Gate::Backoff(start + Duration::from_secs(120))
    );
    for _ in 0..10 {
        pace.failed(&x(), start);
    }
    assert_eq!(
        pace.gate(&x(), start),
        Gate::Backoff(start + Duration::from_secs(3600))
    );
    pace.applied(&x(), 1, 0, start);
    let after = start + SYNC_GAP;
    assert_eq!(pace.gate(&x(), after), Gate::Open);
    pace.failed(&x(), after);
    assert_eq!(
        pace.gate(&x(), after),
        Gate::Backoff(after + Duration::from_secs(60))
    );
    assert_eq!(pace.attempt(&x()), 14);
}

/// A start counts each sync of the ledger a day and a second from its time: an activated sync
/// of 10 seconds ago, a staged sync from now, a sync whose time is ahead of the wall clock from
/// now, and its gap ends 61 seconds after its time. Breaks: no second for the whole seconds; a
/// time ahead of the wall clock taken as it is; no gap at a start.
#[tokio::test(start_paused = true)]
async fn a_start_counts_the_ledger_from_the_time_of_each_sync() {
    let now = Instant::now();
    let read = SyncRows {
        newest: Some(Revision::new(9)),
        rows: vec![
            row(x(), 3, Ran::Certainly, Some(at(-10)), 100),
            row(y(), 4, Ran::Possibly, None, 50),
            row(y(), 5, Ran::Possibly, Some(at(3600)), 20),
            row(y(), 6, Ran::Not, None, 30),
        ],
    };
    let mut pace = Pace::default();
    pace.start_from(&read, wall(), now);
    assert_eq!(pace.counted(), 9);
    assert_eq!(pace.count(now), 170);
    let gone = now + DAY + Duration::from_secs(1) - Duration::from_secs(10);
    assert_eq!(pace.count(gone - Duration::from_millis(1)), 170);
    assert_eq!(pace.count(gone), 70);
    assert_eq!(pace.count(now + DAY), 70);
    assert_eq!(pace.count(now + DAY + Duration::from_secs(1)), 0);
    assert_eq!(
        pace.gate(&x(), now),
        Gate::Gap(now + Duration::from_secs(51))
    );
}

/// After a fence, a row above the highest revision counted counts a day and a second from the
/// fence at the earliest, whatever its time says: here its time is 25 hours old, as after a wall
/// clock that jumped forward. The entry that memory holds keeps its own moment. A failed row
/// counts nothing, and the charge goes. Breaks: the moment of the fence not taken; the entries of
/// memory dropped at the merge; the charge kept.
#[tokio::test(start_paused = true)]
async fn a_fence_merges_the_ledger_above_what_memory_counted() {
    let start = Instant::now();
    let mut pace = known(start);
    pace.applied(&x(), 5, 120, start);
    tokio::time::advance(Duration::from_secs(3600)).await;
    let fence = Instant::now();
    pace.uncertain(&y(), 120, fence);
    assert_eq!(pace.count(fence), NEW_APEXES, "the pace is not known");
    assert_eq!(pace.gate(&x(), fence), Gate::Unknown);
    let read = SyncRows {
        newest: Some(Revision::new(8)),
        rows: vec![
            row(y(), 6, Ran::Possibly, Some(at(-25 * 3600)), 60),
            row(y(), 7, Ran::Not, None, 0),
        ],
    };
    tokio::time::advance(Duration::from_secs(5)).await;
    let now = Instant::now();
    pace.fenced_from(&read, wall(), now);
    assert_eq!(pace.counted(), 8);
    assert_eq!(pace.count(now), 180, "the memory and the row, no charge");
    assert_eq!(
        pace.count(start + DAY),
        60,
        "the memory leaves at its moment"
    );
    let held = fence + DAY + Duration::from_secs(1);
    assert_eq!(pace.count(held - Duration::from_millis(1)), 60);
    assert_eq!(pace.count(held), 0);
}
