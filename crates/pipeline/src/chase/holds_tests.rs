//! The bound of the table of chase holds: a full table drops the holds that no longer stand, and
//! where every hold stands, its older half, in one scan.

#![allow(clippy::unwrap_used)]

use super::*;
use std::sync::atomic::Ordering;

fn name(text: &str) -> Name<'static> {
    Name::from_text(text).unwrap()
}

/// The key of the question `q<at>.example` in the part of generation 1.
fn key(at: usize) -> HoldKey {
    (
        tadoru_core::Partition::from(Generation::new(1)),
        name(&format!("q{at}.example")),
        RecordType::A,
        Class::IN,
        None,
    )
}

/// A hold of a minute from `now`, of `epochs` and `generation`.
fn hold(now: Instant, epochs: Vec<u64>, generation: Generation) -> ChaseHold {
    ChaseHold {
        until: now + Duration::from_secs(60),
        seen: tadoru_core::Flushes::default().seen(),
        epochs,
        generation,
        bogus: None,
    }
}

/// Whether the hold of `at` stands for a reader whose epochs are `epochs`.
fn read(holds: &ChaseHolds, at: usize, epochs: Vec<u64>, now: Instant) -> bool {
    let flushes = tadoru_core::Flushes::default();
    holds.read(&key(at), || epochs, &flushes, now).is_some()
}

fn len(holds: &ChaseHolds) -> usize {
    holds.count.load(Ordering::Relaxed)
}

/// A full table of holds first drops the holds that no longer stand, a moved epoch or a moved
/// generation, so a new hold finds a place and every hold that stands is kept. Review found stale
/// holds keeping their places until their end. With every hold standing, the older half goes and
/// the new one is kept, where the first version refused it. Break: keep the holds that do not
/// stand, and the older half goes in their place.
#[test]
fn a_full_table_of_holds_drops_those_that_no_longer_stand() {
    let now = Instant::now();
    let first = Generation::new(1);
    // The first quarter holds an epoch of 2, and the rest an epoch of 1.
    let full = || {
        let holds = ChaseHolds::default();
        for at in 0..ChaseHolds::MOST {
            let epoch = if at < ChaseHolds::MOST / 4 { 2 } else { 1 };
            assert!(holds.hold(key(at), hold(now, vec![epoch], first), now, |_| true));
        }
        holds
    };
    let extra = ChaseHolds::MOST;
    let standing = full();
    assert!(
        standing.hold(key(extra), hold(now, vec![1], first), now, |_| true),
        "a full table of standing holds keeps the new one"
    );
    assert_eq!(
        len(&standing),
        ChaseHolds::MOST / 2 + 1,
        "the older half went"
    );

    let moved = full();
    assert!(
        moved.hold(key(extra), hold(now, vec![2], first), now, |old| old.epochs
            == vec![2]),
        "a moved epoch"
    );
    assert_eq!(
        len(&moved),
        ChaseHolds::MOST / 4 + 1,
        "the holds of the old epoch went, and no more"
    );
    assert!(
        read(&moved, 0, vec![2], now),
        "a hold that still stands is kept"
    );

    let second = Generation::new(2);
    let renewed = full();
    assert!(
        renewed.hold(key(extra), hold(now, vec![1], second), now, |old| old
            .generation
            == second),
        "a moved generation"
    );
    assert_eq!(len(&renewed), 1, "every hold of the old generation went");
}

/// 4,096 holds and one more cost one scan of the table, which drops the older half, and the next
/// 2,047 find room with no scan. A hold written later still stands, and one of the older half is
/// gone. Break: drop one hold where the table is full, and each insert after the first scans
/// again.
#[test]
fn a_full_table_of_holds_drops_its_older_half_in_one_scan() {
    let now = Instant::now();
    let first = Generation::new(1);
    let holds = ChaseHolds::default();
    let written = |at: usize| now + Duration::from_millis(u64::try_from(at).unwrap());
    let scans = || holds.scans.load(Ordering::Relaxed);
    for at in 0..ChaseHolds::MOST {
        assert!(holds.hold(key(at), hold(now, vec![1], first), written(at), |_| true));
    }
    assert_eq!(scans(), 0, "a table that is not full scans nothing");
    let extra = ChaseHolds::MOST;
    assert!(holds.hold(
        key(extra),
        hold(now, vec![1], first),
        written(extra),
        |_| true
    ));
    assert_eq!(scans(), 1, "one more costs one scan");
    for at in extra + 1..extra + ChaseHolds::MOST / 2 {
        assert!(holds.hold(key(at), hold(now, vec![1], first), written(at), |_| true));
    }
    assert_eq!(scans(), 1, "the next 2,047 find room with no scan");
    assert_eq!(len(&holds), ChaseHolds::MOST);
    let stands = |at: usize| read(&holds, at, vec![1], now);
    assert!(
        stands(ChaseHolds::MOST - 1),
        "a hold written later still stands"
    );
    assert!(stands(extra), "the new hold stands");
    assert!(!stands(0), "the first hold went with the older half");
    assert!(
        !stands(ChaseHolds::MOST / 2 - 1),
        "the last of the older half went"
    );
    assert!(
        stands(ChaseHolds::MOST / 2),
        "the first of the newer half stands"
    );
}

/// A joined chain keeps `touched` from either half: a half that read the cell of a copy makes the
/// whole chain an answer of one clock. Three cases: the prefix alone touched, the chased half
/// alone, and neither. Break: take `touched` from one half alone, and one case fails.
#[test]
fn a_joined_chain_keeps_the_touch_of_either_half() {
    let half = |touched: bool| Answer {
        touched,
        ..Answer::code(Rcode::NOERROR)
    };
    for (prefix, chased, touched) in [
        (true, false, true),
        (false, true, true),
        (false, false, false),
    ] {
        assert_eq!(
            joined_chain(half(prefix), half(chased)).touched,
            touched,
            "prefix {prefix}, chased {chased}"
        );
    }
}
