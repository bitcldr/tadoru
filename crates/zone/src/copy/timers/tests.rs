//! The tests of the timers of a copy: each clamp at each of its bounds, the order of the clamps of
//! the retry, the expire with no upper bound, each row of the table of the deadline with a value of
//! EDNS EXPIRE below and above E, and the cell that the zone and the task share.

use super::*;

use dns_proto::{Name, Serial};

/// An SOA with the three timers.
fn soa(refresh: u32, retry: u32, expire: u32) -> Soa<'static> {
    Soa {
        mname: Name::from_text("ns.home.arpa").unwrap(),
        rname: Name::from_text("admin.home.arpa").unwrap(),
        serial: Serial::new(1),
        refresh,
        retry,
        expire,
        minimum: 300,
    }
}

fn secs(value: u64) -> Duration {
    Duration::from_secs(value)
}

/// The refresh, the retry and the expire after the clamps of `bounds`, in seconds.
fn clamped(bounds: CopyBounds, refresh: u32, retry: u32, expire: u32) -> (u64, u64, u64) {
    let timers = CopyTimers::of(&soa(refresh, retry, expire), bounds);
    (
        timers.refresh().as_secs(),
        timers.retry().as_secs(),
        timers.expire().as_secs(),
    )
}

/// The refresh at, under and over each of its default bounds, 300 and 86,400 seconds.
#[test]
fn the_refresh_holds_to_its_bounds() {
    let refresh = |value| clamped(CopyBounds::DEFAULT, value, 60, 4_000_000).0;
    assert_eq!(refresh(0), 300);
    assert_eq!(refresh(299), 300);
    assert_eq!(refresh(300), 300);
    assert_eq!(refresh(301), 301);
    assert_eq!(refresh(86_399), 86_399);
    assert_eq!(refresh(86_400), 86_400);
    assert_eq!(refresh(86_401), 86_400);
    assert_eq!(refresh(u32::MAX), 86_400);
}

/// The retry at, under and over each of its default bounds, 60 and 3,600 seconds, under a refresh
/// that does not bound it.
#[test]
fn the_retry_holds_to_its_bounds() {
    let retry = |value| clamped(CopyBounds::DEFAULT, 86_400, value, 4_000_000).1;
    assert_eq!(retry(0), 60);
    assert_eq!(retry(59), 60);
    assert_eq!(retry(60), 60);
    assert_eq!(retry(61), 61);
    assert_eq!(retry(3_599), 3_599);
    assert_eq!(retry(3_600), 3_600);
    assert_eq!(retry(3_601), 3_600);
    assert_eq!(retry(u32::MAX), 3_600);
}

/// The retry is at most the refresh, at the refresh and on each side of it.
#[test]
fn the_retry_is_at_most_the_refresh() {
    let timers = |refresh, retry| {
        let (refresh, retry, _) = clamped(CopyBounds::DEFAULT, refresh, retry, 4_000_000);
        (refresh, retry)
    };
    assert_eq!(timers(600, 599), (600, 599));
    assert_eq!(timers(600, 600), (600, 600));
    assert_eq!(timers(600, 601), (600, 600));
    // A refresh that its lower bound raised bounds the retry at that bound.
    assert_eq!(timers(100, 3_000), (300, 300));
}

/// The retry takes its bounds first, then the refresh: where `min_retry` is above the refresh, the
/// retry is the refresh, not `min_retry`. The other order gives `min_retry`, 600.
#[test]
fn the_retry_takes_its_bounds_before_the_refresh() {
    let bounds = CopyBounds::new(secs(60), secs(86_400), secs(600), secs(3_600)).unwrap();
    assert_eq!(clamped(bounds, 120, 30, 4_000_000), (120, 120, 4_000_000));
    // The control, a refresh above `min_retry`: the retry is `min_retry`.
    assert_eq!(
        clamped(bounds, 1_200, 30, 4_000_000),
        (1_200, 600, 4_000_000)
    );
}

/// The expire is at least the refresh plus the retry, at that sum and on each side of it, and has
/// no upper bound: the largest SOA EXPIRE stays as it is.
#[test]
fn the_expire_is_at_least_the_refresh_and_the_retry_with_no_upper_bound() {
    let expire = |value| clamped(CopyBounds::DEFAULT, 3_600, 600, value).2;
    assert_eq!(expire(0), 4_200);
    assert_eq!(expire(4_199), 4_200);
    assert_eq!(expire(4_200), 4_200);
    assert_eq!(expire(4_201), 4_201);
    // Past the four weeks of a learned stub, and the largest value of the field.
    assert_eq!(expire(2_419_201), 2_419_201);
    assert_eq!(expire(u32::MAX), 4_294_967_295);
    // The sum of the clamped timers, not of the fields of the SOA: 300 and 60 here.
    assert_eq!(clamped(CopyBounds::DEFAULT, 10, 10, 0).2, 360);
}

/// Bounds that other keys give clamp too: a refresh between 900 and 1,800 and a retry between 120
/// and 240, at each bound.
#[test]
fn other_bounds_clamp_the_same_way() {
    let bounds = CopyBounds::new(secs(900), secs(1_800), secs(120), secs(240)).unwrap();
    assert_eq!(clamped(bounds, 899, 119, 0), (900, 120, 1_020));
    assert_eq!(clamped(bounds, 1_801, 241, 0), (1_800, 240, 2_040));
    assert_eq!(clamped(bounds, 1_000, 200, 9_999), (1_000, 200, 9_999));
}

/// Each refusal of four bounds at its edge, beside the bounds at the edge that pass.
#[test]
fn bounds_out_of_order_or_past_a_floor_are_refused() {
    let new = |a, b, c, d| CopyBounds::new(secs(a), secs(b), secs(c), secs(d));
    let top = (1u64 << 31) - 1;
    assert!(
        matches!(new(60, 60, 10, 10), Ok(bounds) if bounds.min_refresh() == secs(60)
        && bounds.max_refresh() == secs(60) && bounds.min_retry() == secs(10)
        && bounds.max_retry() == secs(10))
    );
    assert_eq!(new(59, 60, 10, 10), Err(CopyBoundsError::RefreshFloor));
    assert_eq!(new(60, 60, 9, 10), Err(CopyBoundsError::RetryFloor));
    assert_eq!(new(61, 60, 10, 10), Err(CopyBoundsError::RefreshOrder));
    assert_eq!(new(60, 60, 11, 10), Err(CopyBoundsError::RetryOrder));
    assert!(new(top, top, top, top).is_ok());
    for (a, b, c, d) in [
        (top + 1, top + 1, 10, 10),
        (60, top + 1, 10, 10),
        (60, 60, top + 1, top + 1),
        (60, 60, 10, top + 1),
    ] {
        assert_eq!(
            new(a, b, c, d),
            Err(CopyBoundsError::Ceiling),
            "{a} {b} {c} {d}"
        );
    }
    assert_eq!(
        CopyBoundsError::RetryOrder.to_string(),
        "max_retry must be at least min_retry"
    );
    assert_eq!(
        CopyBounds::DEFAULT,
        new(300, 86_400, 60, 3_600).unwrap(),
        "the defaults are those of a learned stub"
    );
}

/// The noon of a test, 2026-10-16T12:00:00Z, with 0.7 seconds past it, which every deadline drops.
fn now() -> SystemTime {
    UNIX_EPOCH + Duration::from_millis(1_792_152_000_700)
}

/// A time `seconds` after 1970.
fn at(seconds: u64) -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(seconds)
}

/// The timers of a copy whose E is seven days, 604,800 seconds.
fn week() -> CopyTimers {
    CopyTimers::of(&soa(3_600, 600, 604_800), CopyBounds::DEFAULT)
}

/// A load with no EDNS EXPIRE: now plus E.
#[test]
fn a_load_with_no_expire_lasts_e() {
    assert_eq!(week().after_load(now(), None), at(1_792_756_800));
}

/// A load with the value V: now plus the smaller of V and E, with V under E, at E and over it.
/// V takes no floor, so 0 expires the copy at once.
#[test]
fn a_load_with_a_value_lasts_the_smaller_of_the_value_and_e() {
    let load = |value| week().after_load(now(), Some(value));
    assert_eq!(load(3_600), at(1_792_155_600));
    assert_eq!(load(604_800), at(1_792_756_800));
    assert_eq!(load(604_801), at(1_792_756_800));
    assert_eq!(load(u32::MAX), at(1_792_756_800));
    assert_eq!(load(0), at(1_792_152_000));
}

/// A check that worked with no EDNS EXPIRE: now plus E, whatever is left, little or more than E.
#[test]
fn a_check_with_no_expire_lasts_e() {
    let check = |deadline| week().after_check(now(), None, at(deadline));
    assert_eq!(check(1_792_152_100), at(1_792_756_800));
    assert_eq!(check(1_792_900_000), at(1_792_756_800));
    assert_eq!(check(0), at(1_792_756_800));
}

/// A check that worked with the value V: now plus the smaller of E and the larger of V and what is
/// left. V under E with less left, V under E with more left, V over E, more left than E, and a
/// deadline that passed.
#[test]
fn a_check_with_a_value_lasts_the_larger_of_the_value_and_what_is_left_up_to_e() {
    let check = |value, deadline| week().after_check(now(), Some(value), at(deadline));
    // 100 seconds left, V of an hour: V.
    assert_eq!(check(3_600, 1_792_152_100), at(1_792_155_600));
    // Two hours left, V of an hour: what is left.
    assert_eq!(check(3_600, 1_792_159_200), at(1_792_159_200));
    // V over E: E.
    assert_eq!(check(604_801, 1_792_152_100), at(1_792_756_800));
    assert_eq!(check(u32::MAX, 1_792_152_100), at(1_792_756_800));
    // More left than E, after bounds that lowered E: E.
    assert_eq!(check(3_600, 1_792_900_000), at(1_792_756_800));
    // A deadline that passed: V.
    assert_eq!(check(3_600, 1_792_000_000), at(1_792_155_600));
    // V of 0 with time left keeps what is left.
    assert_eq!(check(0, 1_792_159_200), at(1_792_159_200));
}

/// The cell holds whole seconds, a clone shares it, and what is left runs down to nothing at the
/// deadline itself.
#[test]
fn the_deadline_cell_is_shared_in_whole_seconds() {
    let deadline = CopyDeadline::new(UNIX_EPOCH + Duration::from_millis(1_792_152_100_900));
    let shared = deadline.clone();
    assert_eq!(shared.at(), at(1_792_152_100));
    assert_eq!(deadline.left(now()), secs(100));
    assert!(!deadline.expired(now()));
    deadline.set(at(1_792_152_000));
    assert_eq!(shared.at(), at(1_792_152_000));
    assert_eq!(shared.left(now()), Duration::ZERO);
    assert!(shared.expired(now()), "at the deadline");
    assert!(!shared.expired(at(1_792_151_999)), "a second before it");
    assert!(shared.expired(at(1_792_152_001)), "a second after it");
    assert_eq!(format!("{shared:?}"), "CopyDeadline(1792152000)");
    let before = CopyDeadline::new(UNIX_EPOCH - secs(5));
    assert_eq!(before.at(), UNIX_EPOCH);
}

/// A clone shares the cell, and a new cell with the same deadline does not. Break: `shares_cell`
/// compares the deadlines.
#[test]
fn a_clone_shares_the_cell_and_a_new_one_does_not() {
    let deadline = CopyDeadline::new(at(1_792_152_100));
    assert!(deadline.shares_cell(&deadline.clone()));
    assert!(!deadline.shares_cell(&CopyDeadline::new(at(1_792_152_100))));
}
