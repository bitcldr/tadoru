//! A change of keys that rests on a fact of the store.

use super::restore::sign;
use super::*;

const READY: [u8; 32] = [1; 32];

/// A step of a rollover of `name`, which [`sign`] signed.
fn step(name: &str) -> NewDecision {
    let on = BaseRow {
        digest: Some([2; 32]),
        ..base(6)
    };
    let target = SigningTarget {
        key_before: Some([5; 32]),
        key_after: Some([6; 32]),
        retired_name: Some(String::from("keys.retired-3.toml")),
        ..signed(name, Some(on), 7)
    };
    decision("step", DecisionKind::Keys, vec![target])
}

/// Write a wait of `kind` for the zone of [`sign`], and give it as a caller reads it.
fn waits_for(store: &SerialWitness, kind: WaitKind, restore: Option<RestoreId>) -> SigningWait {
    let wait = SigningWait {
        apex: apex("a.test"),
        kind,
        restore,
        key_identity: Some([5; 32]),
        serial: Some(6),
        needed_ms: 1_000,
        proved_ms: 1_000,
        boot_id: [7; 16],
        boot_ms: 100,
        goal: 0,
        revision: 0,
    };
    let revision = store.put_wait(&basis(store, AFTER), &wait, None, DsTtlSeen::default());
    SigningWait {
        revision: revision.unwrap(),
        ..wait
    }
}

fn is_stale(store: &SerialWitness, fact: RestsOn<'_>) -> bool {
    let before = dump(&store.lock());
    let done = store.decide_resting(&step("a.test"), fact, &|| true, &basis(store, AFTER), AT);
    let written = dump(&store.lock()) != before;
    assert!(!written || done.is_ok(), "a refusal writes nothing");
    matches!(done, Err(StoreError::SigningStale { .. }))
}

/// A step goes in while its wait is the row that the caller read, and never after another write of
/// that row, also where the write changed no time, after its end, or for a wait of another kind.
/// Breaks: read no wait in the transaction. Compare the times in place of the revision.
#[test]
fn a_step_rests_on_the_wait_that_was_read() {
    for kind in [WaitKind::Dnskey, WaitKind::Signature] {
        let (_dir, store) = store();
        sign(&store, "a.test");
        let read = waits_for(&store, kind, None);
        let now = basis(&store, AFTER);
        let other = match kind {
            WaitKind::Dnskey => WaitKind::Signature,
            _ => WaitKind::Dnskey,
        };
        let elsewhere = SigningWait {
            kind: other,
            ..read.clone()
        };
        assert!(is_stale(&store, RestsOn::Wait(&elsewhere)));

        // A look wrote the same numbers again.
        let revision = store
            .put_wait(&now, &read, Some(&read), DsTtlSeen::default())
            .unwrap();
        assert!(is_stale(&store, RestsOn::Wait(&read)));
        let again = SigningWait { revision, ..read };
        store
            .decide_resting(&step("a.test"), RestsOn::Wait(&again), &|| true, &now, AT)
            .unwrap();
        assert_eq!(states(&store, "step").0.len(), 1);

        let (_dir, store) = self::store();
        sign(&store, "a.test");
        let read = waits_for(&store, kind, None);
        store.end_wait(&now, &read, None, AT).unwrap();
        assert!(is_stale(&store, RestsOn::Wait(&read)));
    }
}

/// The time of a wait that began before the last restore proves nothing.
/// Break: compare the wait with its row alone.
#[test]
fn a_wait_from_before_a_restore_carries_no_step() {
    let (_dir, store) = store();
    sign(&store, "a.test");
    let read = waits_for(&store, WaitKind::Dnskey, Some(ID));
    assert_eq!(rows(&store).waits, std::slice::from_ref(&read));
    assert!(is_stale(&store, RestsOn::Wait(&read)));
}

/// A start rests on the end of the first DS wait with the key of its caller.
/// Breaks: take the end with another key. Take a zone whose end was taken back.
#[test]
fn a_start_rests_on_the_end_of_the_first_ds_wait() {
    let (_dir, store) = store();
    sign(&store, "a.test");
    let name = apex("a.test");
    let ready = |key| RestsOn::Ready { apex: &name, key };
    assert!(is_stale(&store, ready(READY)), "no wait ended");
    let now = basis(&store, AFTER);
    let ends = || {
        let read = waits_for(&store, WaitKind::Dnskey, None);
        store.end_wait(&now, &read, Some(READY), AT).unwrap();
    };
    ends();
    assert!(is_stale(&store, ready([9; 32])));
    assert!(store.drop_ready(&now, &name, READY).unwrap());
    assert!(is_stale(&store, ready(READY)));
    ends();
    store
        .decide_resting(&step("a.test"), ready(READY), &|| true, &now, AT)
        .unwrap();
}

/// A fact carries a change of the keys of its own apex alone.
/// Break: leave out the look at the kind, or the one at the apex.
#[test]
fn a_fact_carries_no_other_change() {
    let (_dir, store) = store();
    sign(&store, "a.test");
    sign(&store, "b.test");
    let read = waits_for(&store, WaitKind::Dnskey, None);
    let as_generation = NewDecision {
        kind: GENERATION,
        ..step("a.test")
    };
    let before = dump(&store.lock());
    for (new, active) in [(step("b.test"), AFTER), (as_generation, BEFORE)] {
        let now = basis(&store, active);
        let done = store.decide_resting(&new, RestsOn::Wait(&read), &|| true, &now, AT);
        assert!(matches!(done, Err(StoreError::SigningRefused { .. })));
    }
    assert_eq!(dump(&store.lock()), before);
}

/// What the caller judged apart from the store is asked inside the transaction, where no other write
/// comes before the decision. Where it does not stand, nothing is written.
/// Breaks: ask it before the turn of the write. Leave it out.
#[test]
fn a_step_asks_for_the_look_of_its_caller_in_its_own_transaction() {
    let (dir, store) = store();
    sign(&store, "a.test");
    let read = waits_for(&store, WaitKind::Dnskey, None);
    let now = basis(&store, AFTER);
    let other = rusqlite::Connection::open(dir.path().join(crate::STATE_FILE)).unwrap();
    other.busy_timeout(std::time::Duration::ZERO).unwrap();
    let before = dump(&store.lock());
    for is_good in [false, true] {
        let asked = std::cell::Cell::new(0);
        let ask = || {
            asked.set(asked.get() + 1);
            let begun = other.execute_batch("BEGIN IMMEDIATE");
            assert!(begun.is_err(), "another write can come before the decision");
            is_good
        };
        let done = store.decide_resting(&step("a.test"), RestsOn::Wait(&read), &ask, &now, AT);
        assert_eq!(asked.get(), 1);
        match is_good {
            true => done.unwrap(),
            false => {
                assert!(matches!(done, Err(StoreError::SigningStale { .. })));
                assert_eq!(dump(&store.lock()), before);
            }
        }
    }
    assert_eq!(states(&store, "step").0.len(), 1);
}
