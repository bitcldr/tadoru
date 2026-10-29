use super::*;
use std::sync::Arc;

use rustls::server::StoresServerSessions;

use crate::testing::Tally;

/// A key of the length the store takes, made of `mark`.
fn key(mark: u8) -> Vec<u8> {
    vec![mark; KEY_LENGTH]
}

/// A full store evicts its oldest entry, keeps the rest, and counts each eviction.
#[test]
fn a_full_store_evicts_its_oldest_entry_and_counts_it() {
    let tally = Arc::new(Tally::default());
    let sessions = Sessions::with_capacity("https", 3);
    metrics::with_local_recorder(&*tally, || {
        for mark in 1..=3 {
            assert!(sessions.put(key(mark), vec![mark]));
        }
        assert_eq!(tally.total(telemetry::TLS_SESSIONS_EVICTED), 0);
        assert!(sessions.put(key(4), vec![4]));
    });
    assert_eq!(sessions.get(&key(1)), None, "the oldest stayed");
    assert_eq!(sessions.get(&key(2)), Some(vec![2]));
    assert_eq!(sessions.get(&key(4)), Some(vec![4]));
    assert_eq!(
        tally.of(telemetry::TLS_SESSIONS_EVICTED, "transport", "https"),
        1
    );
}

/// A time to count from.
fn start() -> Instant {
    Instant::now()
}

/// A put of a key that the store holds replaces its value and makes it the newest.
#[test]
fn a_second_put_of_a_key_replaces_it_and_makes_it_the_newest() {
    let at = start();
    let mut store = Store::new(2);
    store.put(at, key(1), vec![1]);
    store.put(at, key(2), vec![2]);
    store.put(at, key(1), vec![11]);
    store.put(at, key(3), vec![3]);
    assert_eq!(store.get(at, &key(1)), Some(vec![11]));
    assert_eq!(store.get(at, &key(2)), None, "the older key stayed");
    assert_eq!(store.len(), 2);
}

/// A read keeps the entry, as a TLS 1.2 session ID is resumed again, and a take removes it.
#[test]
fn a_get_keeps_the_entry_and_a_take_removes_it() {
    let at = start();
    let mut store = Store::new(4);
    store.put(at, key(1), vec![1]);
    assert_eq!(store.get(at, &key(1)), Some(vec![1]));
    assert_eq!(store.get(at, &key(1)), Some(vec![1]));
    assert_eq!(store.take(at, &key(1)), Some(vec![1]));
    assert_eq!(store.take(at, &key(1)), None);
    assert_eq!(store.get(at, &key(1)), None);
}

/// An entry is fresh until the instant its 12 hours end, and stale from it, for a read and a
/// take. Any call drops a stale entry, a put of another key too.
#[test]
fn an_entry_ends_at_12_hours_to_the_instant() {
    let at = start();
    let mut store = Store::new(4);
    store.put(at, key(1), vec![1]);
    store.put(at, key(2), vec![2]);
    let last = at + LIFETIME - Duration::from_nanos(1);
    assert_eq!(store.get(last, &key(1)), Some(vec![1]));
    assert_eq!(store.take(last, &key(2)), Some(vec![2]));
    store.put(at, key(2), vec![2]);
    assert_eq!(store.get(at + LIFETIME, &key(1)), None);
    assert_eq!(store.take(at + LIFETIME, &key(2)), None);
    store.put(at, key(3), vec![3]);
    store.put(at + LIFETIME, key(4), vec![4]);
    assert_eq!(store.len(), 1, "the put left a stale entry");
}

/// A key that this server did not draw, and a value larger than any session of these
/// listeners, are refused, and nothing stored changes.
#[test]
fn a_key_of_another_length_and_a_large_value_are_refused() {
    let sessions = Sessions::with_capacity("tls", 1);
    assert!(sessions.put(key(1), vec![1]));
    for length in [0, 1, KEY_LENGTH - 1, KEY_LENGTH + 1, 65535] {
        let other = vec![1; length];
        assert!(!sessions.put(other.clone(), vec![2]), "{length}");
        assert_eq!(sessions.get(&other), None, "{length}");
        assert_eq!(sessions.take(&other), None, "{length}");
    }
    assert!(!sessions.put(key(2), vec![2; VALUE_MAX + 1]));
    assert_eq!(
        sessions.get(&key(1)),
        Some(vec![1]),
        "a refusal evicted the entry"
    );
    assert!(sessions.put(key(2), vec![2; VALUE_MAX]));
    assert_eq!(sessions.get(&key(2)), Some(vec![2; VALUE_MAX]));
}
