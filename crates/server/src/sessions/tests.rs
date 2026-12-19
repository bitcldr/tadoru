use super::*;
use std::cmp::Reverse;
use std::net::Ipv4Addr;
use std::sync::Arc;

use rustls::client::{ClientSessionMemoryCache, ClientSessionStore, Resumption};
use rustls::pki_types::ServerName;
use rustls::server::StoresServerSessions;
use rustls::{ClientConfig, ClientConnection, HandshakeKind, NamedGroup, ServerConnection};

use crate::tls::Config;

use crate::testing::{Tally, another_certified, client_of_versions, server_name};

/// A key of the length the store takes, made of `mark`.
fn key(mark: u8) -> Vec<u8> {
    vec![mark; KEY_LENGTH]
}

/// The same key, as the store holds it.
fn id(mark: u8) -> Key {
    [mark; KEY_LENGTH]
}

/// An address of its own, in a `/24` of its own, for each call, so the limit of an address stays
/// out of a test that does not name it.
fn stranger() -> IpAddr {
    static NEXT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(1);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    IpAddr::V4(Ipv4Addr::from(0x0a00_0000 | ((n & 0xffff) << 8)))
}

/// A view of `sessions`, as one handshake of a stranger has it.
fn view(sessions: &Arc<Sessions>) -> Handshake {
    Handshake::new(Arc::clone(sessions), stranger())
}

/// A view of `sessions` for a handshake of `address`.
fn view_of(sessions: &Arc<Sessions>, address: &str) -> Handshake {
    Handshake::new(Arc::clone(sessions), address.parse().unwrap())
}

/// Put `value` under `mark` at `at`, as the first session of a chain.
fn put(store: &mut Store, at: Moment, mark: u8, value: Vec<u8>) {
    put_in(store, at, mark, value, at);
}

/// Put `value` under `mark` at `at`, in the chain that began at `chain`, from one address.
fn put_in(store: &mut Store, at: Moment, mark: u8, value: Vec<u8>, chain: Moment) -> u64 {
    let put = Put {
        key: id(mark),
        value: value.into(),
        chain,
        marker: 0,
        address: "192.0.2.1".parse().unwrap(),
    };
    store.put(at, put).expect("a fresh chain").0
}

/// The value under `mark`, where the store holds a fresh one, without a take.
fn value_of(sessions: &Arc<Sessions>, mark: u8) -> Option<Vec<u8>> {
    view(sessions).get(&key(mark))
}

/// The value under `mark` at `at`, without a take.
fn read(store: &mut Store, at: Moment, mark: u8) -> Option<Vec<u8>> {
    store.get(at, &id(mark)).map(|(value, _)| value)
}

/// A full store evicts the entry that ends first, keeps the rest, and counts each eviction.
#[test]
fn a_full_store_evicts_its_oldest_entry_and_counts_it() {
    let tally = Arc::new(Tally::default());
    let sessions = Arc::new(Sessions::with_capacity("https", 3));
    metrics::with_local_recorder(&*tally, || {
        for mark in 1..=3 {
            assert!(view(&sessions).put(key(mark), vec![mark]));
        }
        assert_eq!(tally.total(telemetry::TLS_SESSIONS_EVICTED), 0);
        assert!(view(&sessions).put(key(4), vec![4]));
    });
    assert_eq!(view(&sessions).get(&key(1)), None, "the oldest stayed");
    assert_eq!(view(&sessions).get(&key(2)), Some(vec![2]));
    assert_eq!(view(&sessions).get(&key(4)), Some(vec![4]));
    assert_eq!(
        tally.of(telemetry::TLS_SESSIONS_EVICTED, "transport", "https"),
        1
    );
}

/// A time to count from.
fn start() -> Moment {
    Moment::now()
}

/// A put of a key that the store holds replaces its value and makes it the newest.
#[test]
fn a_second_put_of_a_key_replaces_it_and_makes_it_the_newest() {
    let at = start();
    let mut store = Store::new(2);
    put(&mut store, at, 1, vec![1]);
    put(&mut store, at, 2, vec![2]);
    put(&mut store, at, 1, vec![11]);
    put(&mut store, at, 3, vec![3]);
    assert_eq!(read(&mut store, at, 1), Some(vec![11]));
    assert_eq!(read(&mut store, at, 2), None, "the older key stayed");
    assert_eq!(store.len(), 2);
}

/// A read keeps the entry, as a TLS 1.2 session ID is resumed again, and a take removes it.
#[test]
fn a_get_keeps_the_entry_and_a_take_removes_it() {
    let at = start();
    let mut store = Store::new(4);
    put(&mut store, at, 1, vec![1]);
    assert_eq!(read(&mut store, at, 1), Some(vec![1]));
    assert_eq!(read(&mut store, at, 1), Some(vec![1]));
    assert_eq!(
        store.take(at, &id(1)).map(|found| found.value),
        Some(vec![1])
    );
    assert_eq!(store.take(at, &id(1)), None);
    assert_eq!(read(&mut store, at, 1), None);
}

/// An entry is fresh until the instant its 12 hours end, and stale from it, for a read and a
/// take. Any call drops a stale entry, a put of another key too.
#[test]
fn an_entry_ends_at_12_hours_to_the_instant() {
    let at = start();
    let mut store = Store::new(4);
    put(&mut store, at, 1, vec![1]);
    put(&mut store, at, 2, vec![2]);
    let last = at + LIFETIME - Duration::from_nanos(1);
    assert_eq!(read(&mut store, last, 1), Some(vec![1]));
    assert!(store.take(last, &id(2)).is_some());
    put(&mut store, at, 2, vec![2]);
    assert_eq!(read(&mut store, at + LIFETIME, 1), None);
    assert_eq!(store.take(at + LIFETIME, &id(2)), None);
    put(&mut store, at, 3, vec![3]);
    put(&mut store, at + LIFETIME, 4, vec![4]);
    assert_eq!(store.len(), 1, "the put left a stale entry");
}

/// An entry of an old chain ends 12 hours after its chain began, however late it was stored,
/// and a full store drops it before an older put of a younger chain.
#[test]
fn an_entry_ends_with_its_chain_and_not_with_its_put() {
    let at = start();
    let mut store = Store::new(2);
    let later = at + Duration::from_secs(3600);
    put_in(&mut store, later, 1, vec![1], later);
    put_in(&mut store, later, 2, vec![2], at);
    let last = at + LIFETIME - Duration::from_nanos(1);
    assert_eq!(read(&mut store, last, 2), Some(vec![2]));
    assert_eq!(read(&mut store, at + LIFETIME, 2), None);
    assert_eq!(read(&mut store, at + LIFETIME, 1), Some(vec![1]));

    let mut store = Store::new(2);
    put_in(&mut store, at, 1, vec![1], at);
    put_in(&mut store, later, 2, vec![2], at - Duration::from_secs(1));
    put(&mut store, later, 3, vec![3]);
    assert_eq!(read(&mut store, later, 2), None, "the old chain stayed");
    assert_eq!(read(&mut store, later, 1), Some(vec![1]));
}

/// A chain ends 12 hours after it began by either clock: the wall clock alone, as across a sleep
/// that the monotonic clock does not count, the monotonic clock alone, or both. A wall clock set
/// back a day does not keep a chain alive past 12 hours of the monotonic clock. Each case has its
/// control a second before.
#[test]
fn a_chain_ends_at_12_hours_by_either_clock() {
    fn wall_by(at: Moment, seconds: u64, back: bool) -> Moment {
        let by = Duration::from_secs(seconds);
        Moment {
            monotonic: at.monotonic,
            wall: if back { at.wall - by } else { at.wall + by },
        }
    }
    fn monotonic_by(at: Moment, seconds: u64) -> Moment {
        Moment {
            monotonic: at.monotonic + Duration::from_secs(seconds),
            wall: at.wall,
        }
    }
    type Moves = fn(Moment, u64) -> Moment;
    let end = LIFETIME.as_secs();
    let cases: [(&str, Moves); 4] = [
        ("wall", |at, s| wall_by(at, s, false)),
        ("monotonic", monotonic_by),
        ("both", |at, s| at + Duration::from_secs(s)),
        ("wall back", |at, s| {
            wall_by(monotonic_by(at, s), 86_400, true)
        }),
    ];
    for (case, moved) in cases {
        for (seconds, fresh) in [(end - 1, true), (end, false)] {
            let at = start();
            let mut store = Store::new(4);
            put(&mut store, at, 1, vec![1]);
            let read = store.get(moved(at, seconds), &id(1));
            assert_eq!(read.is_some(), fresh, "{case} at {seconds}");
        }
    }
}

/// `at` with each clock moved on its own, in minutes: the monotonic one forward by `monotonic`,
/// the wall one by `wall`, back where it is negative.
fn shifted(at: Moment, monotonic: u64, wall: i64) -> Moment {
    let by = Duration::from_secs(wall.unsigned_abs() * 60);
    Moment {
        monotonic: at.monotonic + Duration::from_secs(monotonic * 60),
        wall: if wall < 0 { at.wall - by } else { at.wall + by },
    }
}

/// Minutes in `hours`.
const fn hours(hours: u64) -> u64 {
    hours * 60
}

/// Two chains whose clocks cross, and two times to ask at. A began at `t0`. B began an hour later
/// by the monotonic clock, after the wall clock was set back five hours, so 4 hours before A by
/// the wall clock. Forward: then the machine slept, and the wall clock ran ahead, so B is the
/// oldest by the wall clock and ends first, while A is the oldest by the monotonic clock. Reverse:
/// the monotonic clock ran on, so A ends first, while B is the oldest by the wall clock. Agreeing:
/// no step and no sleep, so A ends first by both. Each case gives the chains and the time.
fn crossing(t0: Moment, hour_of_asking: (u64, i64), case: &str) -> (Moment, Moment, Moment) {
    let a = t0;
    let b = match case {
        "agreeing" => shifted(t0, hours(1), 60),
        _ => shifted(t0, hours(1), -4 * 60),
    };
    let (monotonic, wall) = hour_of_asking;
    (a, b, shifted(t0, monotonic, wall))
}

/// An entry that ended by one clock goes at the next call, even where the oldest entry by the other
/// clock has not ended. Forward: B ended by the wall clock (13 hours) behind A, which lives (9
/// hours). Reverse: A ended by the monotonic clock (12 hours) behind B, which lives (11 hours). The
/// control has clocks that agree: A ended at 12 hours, and B lives. Breaks: drop the monotonic
/// first, then the wall first, from `Ends::firsts`.
#[test]
fn an_entry_that_ended_by_either_clock_goes_behind_one_that_lives() {
    for (case, asked, ended) in [
        ("forward", (hours(1), hours(9) as i64), 2),
        ("reverse", (hours(12), hours(7) as i64), 1),
        ("agreeing", (hours(12), hours(12) as i64), 1),
    ] {
        let (a, b, now) = crossing(start(), asked, case);
        let mut store = Store::new(4);
        put(&mut store, a, 1, vec![1]);
        put(&mut store, b, 2, vec![2]);
        assert_eq!(store.get(now, &id(9)), None);
        assert_eq!(store.len(), 1, "{case}");
        assert!(!store.keys.contains_key(&id(ended)), "{case}");
    }
}

/// A full store pushes out the entry of the part that ends first by both clocks. Forward: B, of 11
/// hours, against A, of 7. Reverse: A, of 11.5 hours, against B, of 11, though B is the oldest by
/// the wall clock. The control, with clocks that agree, pushes out A, the oldest. Each runs in the
/// new part and in the resumed part. Breaks: drop the monotonic first, then the wall first, from
/// `Ends::firsts`.
#[test]
fn a_full_store_pushes_out_the_entry_that_ends_first_by_both_clocks() {
    for part in [Part::New, Part::Resumed] {
        for (case, asked, gone) in [
            ("forward", (hours(1), hours(7) as i64), 2),
            ("reverse", (hours(11) + 30, hours(7) as i64), 1),
            ("agreeing", (hours(2), hours(2) as i64), 1),
        ] {
            let (a, b, now) = crossing(start(), asked, case);
            let mut store = Store::new(2);
            for (mark, at) in [(1, a), (2, b)] {
                let serial = put_in(&mut store, at, mark, vec![mark], at);
                store.settle(serial, at, part);
            }
            let (_, evicted) = put_from(&mut store, now, id(3), "192.0.2.1".parse().unwrap());
            let reason = match part {
                Part::New => Reason::CapacityNew,
                Part::Resumed => Reason::CapacityResumed,
            };
            assert_eq!(evicted.of(reason), 1, "{part:?} {case}");
            assert!(!store.keys.contains_key(&id(gone)), "{part:?} {case}");
            assert_eq!(store.len(), 2, "{part:?} {case}");
        }
    }
}

/// Of two entries that end at the same time, one the oldest by the monotonic clock and one by the
/// wall clock, the older put goes, A. A began at `t0`, and B an hour later by the monotonic clock
/// and an hour earlier by the wall clock, so at 10 hours of the monotonic clock and 9 of the wall
/// clock both are 10 hours old. The control moves B a nanosecond earlier by the wall clock, and B
/// goes. Break: on a tie, the higher serial in `end_order`.
#[test]
fn of_two_entries_that_end_together_the_older_put_goes() {
    for (case, nudge, gone) in [("tie", 0, 1), ("a nanosecond", 1, 2)] {
        let t0 = start();
        let a = t0;
        let mut b = shifted(t0, hours(1), -60);
        b.wall -= Duration::from_nanos(nudge);
        let now = shifted(t0, hours(10), hours(9) as i64);
        assert_eq!(a.age_at(now) + Duration::from_nanos(nudge), b.age_at(now));
        let mut store = Store::new(2);
        put(&mut store, a, 1, vec![1]);
        put(&mut store, b, 2, vec![2]);
        put(&mut store, now, 3, vec![3]);
        assert!(!store.keys.contains_key(&id(gone)), "{case}");
        assert_eq!(store.len(), 2, "{case}");
    }
}

/// An address that holds its 32 pushes out its new session that ends first by both clocks: B in the
/// forward case, A in the reverse case, A with clocks that agree. The 30 others began after both
/// and end later. Breaks: in `first_over`, the age by the monotonic clock alone, then by the wall
/// clock alone.
#[test]
fn an_address_at_its_quota_pushes_out_the_one_that_ends_first_by_both_clocks() {
    for (case, asked, gone) in [
        ("forward", (hours(1), hours(7) as i64), 2),
        ("reverse", (hours(11) + 30, hours(7) as i64), 1),
        ("agreeing", (hours(3), hours(3) as i64), 1),
    ] {
        let t0 = start();
        let (a, b, now) = crossing(t0, asked, case);
        let home: IpAddr = "192.0.2.7".parse().unwrap();
        let later = match case {
            "agreeing" => shifted(t0, hours(2), hours(2) as i64),
            _ => shifted(t0, hours(1), hours(6) as i64),
        };
        let mut store = Store::new(CAPACITY);
        for n in 0..PER_ADDRESS as u32 {
            let chain = match n {
                0 => a,
                1 => b,
                _ => later,
            };
            let put = Put {
                key: numbered(n),
                value: vec![1].into(),
                chain,
                marker: 0,
                address: home,
            };
            store.put(later, put).expect("a fresh chain");
        }
        let (_, evicted) = put_from(&mut store, now, numbered(99), home);
        assert_eq!(evicted.of(Reason::Address), 1, "{case}");
        assert!(!store.keys.contains_key(&numbered(gone - 1)), "{case}");
        assert_eq!(store.addresses[&home].len(), PER_ADDRESS, "{case}");
        store.check();
    }
}

/// A finish moves its entries into their chains before it drops what ended. The ticket of a full
/// handshake was stored in a chain that ended after the put, and the finish moves it into a chain
/// of its put, so it stays. The control is a finish of another entry, after which the ended one
/// goes. Break: expire before the moves in `Store::finish`.
#[test]
fn a_finish_drops_what_ended_after_its_moves() {
    for moved in [true, false] {
        let at = start() + LIFETIME;
        let mut store = Store::new(4);
        let other = put_in(&mut store, at, 2, vec![2], at);
        let old = put_in(
            &mut store,
            at,
            1,
            vec![1],
            at - LIFETIME + Duration::from_secs(1),
        );
        let serial = if moved { old } else { other };
        let finished = at + Duration::from_secs(1);
        assert_eq!(
            store.finish(finished, vec![(serial, at, Part::New)], None),
            None
        );
        assert_eq!(store.keys.contains_key(&id(1)), moved, "{moved}");
        store.check();
    }
}

/// A put whose chain ended at the put stores nothing and pushes out nothing from a full store: it
/// takes no serial, and the store holds the four keys it held. The control is a chain a second
/// younger, which a full store makes room for, counted as `capacity_new`. Break: take the check
/// out of `Store::put`.
#[test]
fn a_put_whose_chain_ended_pushes_out_nothing_from_a_full_store() {
    for (younger, stores) in [(Duration::ZERO, false), (Duration::from_secs(1), true)] {
        let now = start() + LIFETIME;
        let mut store = Store::new(4);
        for mark in 1..=4 {
            put(&mut store, now, mark, vec![mark]);
        }
        let next = store.next;
        let put = Put {
            key: id(9),
            value: vec![9].into(),
            chain: now - LIFETIME + younger,
            marker: 0,
            address: stranger(),
        };
        let stored = store.put(now, put);
        let held: Vec<bool> = (1..=4)
            .map(|mark| store.keys.contains_key(&id(mark)))
            .collect();
        if stores {
            let (_, evicted) = stored.expect("a fresh chain is stored");
            assert_eq!(evicted.of(Reason::CapacityNew), 1, "the control");
            assert_eq!(held.iter().filter(|&&kept| kept).count(), 3, "the control");
        } else {
            assert_eq!(held, [true; 4], "an ended put pushed out a fresh session");
            assert_eq!(stored, None);
            assert_eq!(store.next, next, "an ended put took a serial");
        }
        store.check();
    }
}

/// A put whose chain ended pushes out nothing of an address that holds its 32 fresh sessions, nor
/// of a prefix that holds its 256: the entries and the counts of the address and the prefix stay.
/// The control is a chain a second younger, which pushes out one of the address, then one of the
/// prefix. Break: move the check after `make_room`.
#[test]
fn a_put_whose_chain_ended_pushes_out_nothing_of_its_address_or_prefix() {
    let home: IpAddr = "192.0.2.7".parse().unwrap();
    for (case, owners) in [("address", 1_u32), ("prefix", 8)] {
        for (younger, stores) in [(Duration::ZERO, false), (Duration::from_secs(1), true)] {
            let now = start() + LIFETIME;
            let mut store = Store::new(CAPACITY);
            let limit = if owners == 1 { PER_ADDRESS } else { PER_PREFIX };
            for n in 0..limit as u32 {
                let owner = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10 + (n % owners) as u8));
                let owner = if owners == 1 { home } else { owner };
                put_from(&mut store, now, numbered(n), owner);
            }
            let before: Vec<Key> = {
                let mut keys: Vec<Key> = store.keys.keys().copied().collect();
                keys.sort();
                keys
            };
            let counts = |store: &Store| {
                (
                    store.addresses.get(&home).map_or(0, Vec::len),
                    store.prefixes.get(&prefix_of(home)).map_or(0, Vec::len),
                )
            };
            let counted = counts(&store);
            let put = Put {
                key: numbered(9999),
                value: vec![1].into(),
                chain: now - LIFETIME + younger,
                marker: 0,
                address: home,
            };
            let stored = store.put(now, put);
            let mut after: Vec<Key> = store.keys.keys().copied().collect();
            after.sort();
            if stores {
                let (_, evicted) = stored.expect("a fresh chain is stored");
                let reason = if owners == 1 {
                    Reason::Address
                } else {
                    Reason::Prefix
                };
                assert_eq!(evicted.of(reason), 1, "{case}: the control");
                assert_eq!(after.len(), before.len(), "{case}: the control");
            } else {
                assert_eq!(
                    after, before,
                    "{case}: an ended put pushed out a fresh session"
                );
                assert_eq!(counts(&store), counted, "{case}: the counts moved");
                assert_eq!(stored, None, "{case}");
            }
            store.check();
        }
    }
}

/// A view that took a ticket whose chain ends before its own put stores nothing: the put says no,
/// so rustls sends no ticket, the store holds what it held, a finish moves nothing, and no
/// eviction is counted. The control puts a second earlier, inside the 12 hours. Break:
/// `Handshake::put` ignores what the store said and says yes.
#[tokio::test(start_paused = true)]
async fn a_view_whose_chain_ends_before_its_put_stores_nothing() {
    for (late, stores) in [(Duration::from_secs(2), false), (Duration::ZERO, true)] {
        let tally = Tally::default();
        let _recorder = metrics::set_default_local_recorder(&tally);
        let sessions = Arc::new(Sessions::with_capacity("tls", 2));
        assert!(view(&sessions).put(key(1), vec![1]));
        tokio::time::advance(LIFETIME - Duration::from_secs(1)).await;
        assert!(view(&sessions).put(key(2), vec![2]));
        let resuming = view(&sessions);
        assert!(
            resuming.take(&key(1)).is_some(),
            "the ticket was fresh at its take"
        );
        assert!(view(&sessions).put(key(3), vec![3]));
        tokio::time::advance(late).await;
        let put = resuming.put(key(4), vec![4]);
        resuming.settle(Outcome::Full);
        let held = [2, 3, 4].map(|mark| value_of(&sessions, mark).is_some());
        let evicted = tally.of(telemetry::TLS_SESSIONS_EVICTED, "transport", "tls");
        if stores {
            assert!(put, "the control");
            // The full store pushed out the older put of the two that end together.
            assert_eq!(held, [false, true, true], "the control");
            assert_eq!(evicted, 1, "the control");
        } else {
            assert!(!put, "a chain that ended got a ticket");
            assert_eq!(held, [true, true, false], "an ended put changed the store");
            assert_eq!(evicted, 0, "an ended put counted an eviction");
        }
        sessions.locked().check();
    }
}

/// The sessions of a client, with a count of the TLS 1.3 tickets it received.
#[derive(Debug)]
struct Received {
    inner: ClientSessionMemoryCache,
    tickets: std::sync::atomic::AtomicUsize,
}

impl ClientSessionStore for Received {
    fn set_kx_hint(&self, name: ServerName<'static>, group: NamedGroup) {
        self.inner.set_kx_hint(name, group);
    }
    fn kx_hint(&self, name: &ServerName<'_>) -> Option<NamedGroup> {
        self.inner.kx_hint(name)
    }
    fn set_tls12_session(
        &self,
        name: ServerName<'static>,
        value: rustls::client::Tls12ClientSessionValue,
    ) {
        self.inner.set_tls12_session(name, value);
    }
    fn tls12_session(
        &self,
        name: &ServerName<'_>,
    ) -> Option<rustls::client::Tls12ClientSessionValue> {
        self.inner.tls12_session(name)
    }
    fn remove_tls12_session(&self, name: &ServerName<'static>) {
        self.inner.remove_tls12_session(name);
    }
    fn insert_tls13_ticket(
        &self,
        name: ServerName<'static>,
        value: rustls::client::Tls13ClientSessionValue,
    ) {
        self.tickets
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.inner.insert_tls13_ticket(name, value);
    }
    fn take_tls13_ticket(
        &self,
        name: &ServerName<'static>,
    ) -> Option<rustls::client::Tls13ClientSessionValue> {
        self.inner.take_tls13_ticket(name)
    }
}

/// A resumption whose chain ends between the ClientHello, where the server takes the ticket, and
/// the client's Finished, where it stores a new one, gets no new ticket, on DoT and on DoH: the
/// store says no, and rustls sends none, but the handshake still resumes. The client's store
/// decides, because the finish drops an ended entry of the server either way. The control moves
/// no clock, and the client receives a ticket. Break: take the check out of `Store::put`.
#[tokio::test(start_paused = true)]
async fn a_ticket_whose_chain_ends_before_the_finished_is_not_sent() {
    for (listener, build, alpn) in listeners() {
        for (late, sent) in [(Duration::from_secs(2), false), (Duration::ZERO, true)] {
            let (served, client) = pair(build, alpn, &rustls::version::TLS13);
            let received = Arc::new(Received {
                inner: ClientSessionMemoryCache::new(16),
                tickets: std::sync::atomic::AtomicUsize::new(0),
            });
            let mut client = (*client).clone();
            client.resumption = Resumption::store(Arc::clone(&received) as _);
            let client = Arc::new(client);
            assert_eq!(connect(&served, &client), HandshakeKind::Full, "{listener}");
            let tickets = || received.tickets.load(std::sync::atomic::Ordering::SeqCst);
            let first = tickets();
            assert!(first > 0, "{listener}: the full handshake gave no ticket");
            tokio::time::advance(LIFETIME - Duration::from_secs(1)).await;

            let (config, view) = served.handshake(stranger());
            let mut server = ServerConnection::new(config).unwrap();
            view.mark(&mut server);
            let mut connection = ClientConnection::new(Arc::clone(&client), server_name()).unwrap();
            assert!(
                carry(&mut connection, &mut server),
                "{listener}: no ClientHello"
            );
            assert!(
                carry(&mut server, &mut connection),
                "{listener}: no server flight"
            );
            tokio::time::advance(late).await;
            assert!(
                carry(&mut connection, &mut server),
                "{listener}: no Finished"
            );
            carry(&mut server, &mut connection);
            assert!(!server.is_handshaking() && !connection.is_handshaking());
            view.finish(&server);
            assert_eq!(
                server.handshake_kind(),
                Some(HandshakeKind::Resumed),
                "{listener}: {late:?}"
            );
            assert_eq!(
                tickets() > first,
                sent,
                "{listener}: {late:?}: a chain that ended sent a ticket"
            );
        }
    }
}

/// Over seeded runs of puts, reads, takes and finishes on a store of 16, with clocks that drift
/// apart, as a wall clock set back or forward and a sleep of the machine make them: after a read, a
/// take or a finish no entry has ended; after a put none has but the one it put, whose chain can
/// come from a ticket that ended during its handshake; and the entries that a full store pushes out
/// are, one at a time, the one of their part that ends first at that time by both clocks, the older
/// put on a tie, by a scan of every entry. Breaks: drop the monotonic first, then the wall first,
/// from `Ends::firsts`.
#[test]
fn a_drawn_run_with_clocks_that_drift_apart_drops_by_both_clocks() {
    for seed in [0x9e37_79b9_7f4a_7c15_u64, 0x2545_f491_4f6c_dd1d, 7, 1 << 40] {
        let mut draw = seed;
        let mut below = |bound: u64| {
            draw ^= draw << 13;
            draw ^= draw >> 7;
            draw ^= draw << 17;
            (draw >> 11) % bound
        };
        let mut now = start() + 2 * LIFETIME;
        let mut store = Store::new(16);
        let mut pushed = 0;
        for step in 0..5_000 {
            let key = numbered(below(100) as u32);
            let mut put = None;
            match below(9) {
                0..=2 => {
                    // Most chains are young, as a full handshake makes them, and a quarter come
                    // from older tickets, each clock on its own.
                    let span = if below(4) == 0 { 11 * 3600 } else { 1800 };
                    let back = |by: u64| Duration::from_secs(by);
                    let chain = Moment {
                        monotonic: now.monotonic - back(below(span)),
                        wall: now.wall - back(below(span)),
                    };
                    // What a scan of every entry says the put pushes out, one at a time.
                    let mut live: Vec<(u64, Moment, Part)> = (store.entries.iter())
                        .filter(|(_, entry)| entry.is_fresh(now) && entry.key != key)
                        .map(|(serial, entry)| (*serial, entry.chain, entry.part))
                        .collect();
                    let mut expected = Vec::new();
                    while live.len() >= store.capacity {
                        let resumed = live.iter().filter(|e| e.2 == Part::Resumed).count();
                        let part = match resumed > store.protected || resumed == live.len() {
                            true => Part::Resumed,
                            false => Part::New,
                        };
                        let at = (0..live.len())
                            .filter(|&at| live[at].2 == part)
                            .min_by_key(|&at| (Reverse(live[at].1.age_at(now)), live[at].0))
                            .unwrap();
                        expected.push(live.remove(at).0);
                    }
                    let address = spread(below(1000) as u32);
                    let (value, marker) = (vec![1], 0);
                    let put_of = Put {
                        key,
                        value: value.into(),
                        chain,
                        marker,
                        address,
                    };
                    let (serial, evicted) = store.put(now, put_of).expect("a fresh chain");
                    let gone = |serial: &u64| !store.entries.contains_key(serial);
                    assert!(expected.iter().all(gone), "{seed:#x} {step}: one stayed");
                    assert!(
                        !live.iter().any(|e| gone(&e.0)),
                        "{seed:#x} {step}: one went"
                    );
                    let counted =
                        evicted.of(Reason::CapacityNew) + evicted.of(Reason::CapacityResumed);
                    assert_eq!(counted, expected.len() as u64, "{seed:#x} {step}");
                    pushed += counted;
                    put = Some(serial);
                }
                3 => drop(store.get(now, &key)),
                4 => drop(store.take(now, &key)),
                5 => {
                    let serials: Vec<u64> = store.entries.keys().copied().collect();
                    let pick = |n: u64| serials.get(n as usize).copied();
                    let count = serials.len() as u64 + 1;
                    let part = [Part::New, Part::Resumed][below(2) as usize];
                    let chain = now - Duration::from_secs(below(14 * 3600));
                    let settled = pick(below(count)).map(|serial| (serial, chain, part));
                    let promoted =
                        pick(below(count)).map(|serial| (serial, spread(below(1000) as u32)));
                    store.finish(now, settled.into_iter().collect(), promoted);
                }
                _ => {
                    // Mostly a few minutes on both clocks, and one move in eight a jump: hours on
                    // both, a sleep, a wall clock set back, or one set forward.
                    let big = below(8) == 0;
                    let ran = Duration::from_secs(below(if big { 3 * 3600 } else { 300 }));
                    let jump = Duration::from_secs(below(6 * 3600));
                    now.monotonic += ran;
                    now.wall = match if big { below(4) } else { 0 } {
                        0 => now.wall + ran,
                        1 => now.wall + ran + jump,
                        2 => now.wall - jump,
                        _ => now.wall + jump,
                    };
                    continue;
                }
            }
            for (serial, entry) in &store.entries {
                let ok = Some(*serial) == put || entry.is_fresh(now);
                assert!(ok, "{seed:#x} {step}: entry {serial} ended");
            }
            store.check();
        }
        assert!(pushed > 0, "{seed:#x}: a full store never pushed out");
    }
}

/// A key that this server did not draw, and a value larger than any session of these
/// listeners, are refused, and nothing stored changes.
#[test]
fn a_key_of_another_length_and_a_large_value_are_refused() {
    let sessions = Arc::new(Sessions::with_capacity("tls", 1));
    assert!(view(&sessions).put(key(1), vec![1]));
    for length in [0, 1, KEY_LENGTH - 1, KEY_LENGTH + 1, 65535] {
        let other = vec![1; length];
        assert!(!view(&sessions).put(other.clone(), vec![2]), "{length}");
        assert_eq!(view(&sessions).get(&other), None, "{length}");
        assert_eq!(view(&sessions).take(&other), None, "{length}");
    }
    assert!(!view(&sessions).put(key(2), vec![2; VALUE_MAX + 1]));
    assert_eq!(
        view(&sessions).get(&key(1)),
        Some(vec![1]),
        "a refusal evicted the entry"
    );
    assert!(view(&sessions).put(key(2), vec![2; VALUE_MAX]));
    assert_eq!(view(&sessions).get(&key(2)), Some(vec![2; VALUE_MAX]));
}

/// The largest session that a store keeps follows the offer of the listener that built it: the
/// store of a DoT listener that asks for client certificates keeps 2,560 octets and refuses 2,561,
/// that of a DoT listener that asks for none keeps 512 and refuses 513, and so does that of DoH,
/// which never asks. Each store is the one of the real builder, read through a view.
///
/// Breaks: the bound of `On` stays 512; no bound for `On`; `>=` in place of `>`; DoH takes `On`.
#[test]
fn the_bound_of_a_value_follows_the_offer() {
    let (certified, _) = another_certified();
    let dot_on = crate::tls::server_config(certified.clone(), crate::tls::ClientOffer::On).unwrap();
    let dot_off =
        crate::tls::server_config(certified.clone(), crate::tls::ClientOffer::Off).unwrap();
    let doh = crate::https::server_config(certified).unwrap();
    for (name, served, kept) in [
        ("DoT On", &dot_on, 2560),
        ("DoT Off", &dot_off, 512),
        ("DoH", &doh, 512),
    ] {
        let sessions = served.sessions();
        assert!(view(sessions).put(key(1), vec![1; kept]), "{name}: {kept}");
        assert!(
            !view(sessions).put(key(2), vec![2; kept + 1]),
            "{name}: {}",
            kept + 1
        );
        assert_eq!(value_of(sessions, 1), Some(vec![1; kept]), "{name}");
        assert_eq!(value_of(sessions, 2), None, "{name}");
    }
}

/// A session that came in a `Vec` larger than itself, as rustls hands one near the bound of a
/// store that asks for client certificates, is kept in a `Vec` of its own length, with the same
/// octets. One that came at its own length is kept as it came.
///
/// Break: the store keeps the `Vec` as it came.
#[test]
fn a_session_is_kept_at_its_own_length() {
    let mut store = Store::new(4);
    let mut value = Vec::with_capacity(5080);
    value.extend((0..2559_u32).map(|n| u8::try_from(n % 251).unwrap()));
    let expected = value.clone();
    put(&mut store, start(), 1, value);
    put(&mut store, start(), 2, vec![9; 10]);
    let kept = |mark| {
        let serial = store.keys[&id(mark)];
        let value = &store.entries[&serial].value;
        (value.to_vec(), value.capacity())
    };
    assert_eq!(kept(1), (expected, 2559));
    assert_eq!(kept(2), (vec![9; 10], 10));
}

/// The chain of the entry under `mark`.
fn chain_of(sessions: &Sessions, mark: u8) -> Option<Instant> {
    let store = sessions.locked();
    let serial = store.keys.get(&id(mark))?;
    Some(store.entries.get(serial)?.chain.monotonic)
}

/// A view that took two tickets stores its own in the earlier of their chains, whichever it took
/// first, and a view that took none begins a chain at its put.
#[tokio::test(start_paused = true)]
async fn a_session_stored_after_two_takes_keeps_the_earliest_chain() {
    for order in [[1, 2], [2, 1]] {
        let sessions = Arc::new(Sessions::new("tls", crate::tls::ClientOffer::Off));
        let begun = start().monotonic;
        assert!(view(&sessions).put(key(1), vec![1]));
        tokio::time::advance(Duration::from_secs(3600)).await;
        assert!(view(&sessions).put(key(2), vec![2]));
        tokio::time::advance(Duration::from_secs(60)).await;
        let resuming = view(&sessions);
        for mark in order {
            assert!(resuming.take(&key(mark)).is_some());
        }
        assert!(resuming.put(key(3), vec![3]));
        assert!(view(&sessions).put(key(4), vec![4]));
        assert_eq!(chain_of(&sessions, 3), Some(begun), "{order:?}");
        assert_eq!(
            chain_of(&sessions, 4),
            Some(begun + Duration::from_secs(3660)),
            "{order:?}"
        );
    }
}

/// A view that took two tickets continues the chain of the one whose marker rustls hands back,
/// whichever came first. The control is the other marker, which gives the other chain.
#[tokio::test(start_paused = true)]
async fn the_chosen_ticket_gives_the_chain() {
    for (chosen, expected) in [(0, 0), (1, 1)] {
        let sessions = Arc::new(Sessions::new("tls", crate::tls::ClientOffer::Off));
        let first = view(&sessions);
        assert!(first.put(key(1), vec![1]));
        let begun = start().monotonic;
        tokio::time::advance(Duration::from_secs(3600)).await;
        let second = view(&sessions);
        assert!(second.put(key(2), vec![2]));
        let chains = [begun, begun + Duration::from_secs(3600)];
        let markers = [first.marker, second.marker];

        tokio::time::advance(Duration::from_secs(60)).await;
        let resuming = view(&sessions);
        assert!(resuming.take(&key(1)).is_some());
        assert!(resuming.take(&key(2)).is_some());
        assert!(resuming.put(key(3), vec![3]));
        assert_eq!(
            chain_of(&sessions, 3),
            Some(chains[0]),
            "the earliest first"
        );
        resuming.settle(Outcome::Resumed(Some(markers[chosen])));
        assert_eq!(chain_of(&sessions, 3), Some(chains[expected]), "{chosen}");
    }
}

/// A handshake that never finishes leaves its session in the earliest chain it took. A full
/// handshake that took a ticket and did not resume it begins its own chain at its put.
#[tokio::test(start_paused = true)]
async fn an_unfinished_handshake_keeps_the_earliest_chain_and_a_full_one_its_own() {
    for finished in [false, true] {
        let sessions = Arc::new(Sessions::new("tls", crate::tls::ClientOffer::Off));
        let begun = start().monotonic;
        assert!(view(&sessions).put(key(1), vec![1]));
        tokio::time::advance(Duration::from_secs(3600)).await;
        let full = view(&sessions);
        assert!(full.take(&key(1)).is_some());
        assert!(full.put(key(2), vec![2]));
        if finished {
            full.settle(Outcome::Full);
        }
        let expected = if finished {
            begun + Duration::from_secs(3600)
        } else {
            begun
        };
        assert_eq!(chain_of(&sessions, 2), Some(expected), "{finished}");
    }
}

/// Store a session under `key` of `address` at `at`, as a full handshake does.
fn put_from(store: &mut Store, at: Moment, key: Key, address: IpAddr) -> (u64, Evicted) {
    let put = Put {
        key,
        value: vec![1].into(),
        chain: at,
        marker: 0,
        address,
    };
    store.put(at, put).expect("a fresh chain")
}

/// The key numbered `n`.
fn numbered(n: u32) -> Key {
    let mut key = [0xee; KEY_LENGTH];
    key[..4].copy_from_slice(&n.to_be_bytes());
    key
}

/// An address of `n` in a `/24` of its own.
fn spread(n: u32) -> IpAddr {
    IpAddr::V4(Ipv4Addr::from(0x0b00_0000 | (n << 8)))
}

/// An address that holds 32 sessions pushes out its own new session that ends first for a 33rd,
/// and counts it under `address`. A resumed session of that address and the session of another
/// address stay. The control holds 31, and the 32nd pushes out nothing.
#[test]
fn an_address_at_its_quota_pushes_out_its_own_new_session() {
    for held in [31, 32] {
        let at = start();
        let mut store = Store::new(CAPACITY);
        let home: IpAddr = "192.0.2.7".parse().unwrap();
        let other: IpAddr = "192.0.2.8".parse().unwrap();
        let (kept, _) = put_from(&mut store, at, numbered(0), home);
        store.promote(at, kept, home);
        for n in 1..held {
            put_from(
                &mut store,
                at + Duration::from_secs(u64::from(n)),
                numbered(n),
                home,
            );
        }
        put_from(&mut store, at, numbered(1000), other);
        let (_, evicted) = put_from(
            &mut store,
            at + Duration::from_secs(99),
            numbered(999),
            home,
        );
        let expected = u64::from(held == 32);
        assert_eq!(evicted.of(Reason::Address), expected, "{held}");
        assert_eq!(evicted, {
            let mut only = Evicted::default();
            (0..expected).for_each(|_| only.add(Reason::Address));
            only
        });
        let now = at + Duration::from_secs(100);
        assert!(
            store.get(now, &numbered(0)).is_some(),
            "{held}: the resumed one went"
        );
        assert!(store.get(now, &numbered(1000)).is_some(), "{held}");
        assert_eq!(store.get(now, &numbered(1)).is_none(), held == 32, "{held}");
        assert!(store.get(now, &numbered(2)).is_some(), "{held}");
        assert_eq!(store.addresses[&home].len(), 32, "{held}");
        store.check();
    }
}

/// A newcomer of an address whose 32 sessions are all resumed, as behind a NAT of many phones,
/// still gets its session: the resumed session of that address that ends first goes, counted as
/// `address_resumed`, and the session of another address stays. The control holds 31
/// resumed sessions, and nothing goes.
#[test]
fn a_newcomer_of_an_address_of_resumed_sessions_gets_its_session() {
    for held in [31, 32] {
        let at = start();
        let mut store = Store::new(CAPACITY);
        let home: IpAddr = "192.0.2.7".parse().unwrap();
        let other: IpAddr = "192.0.2.8".parse().unwrap();
        let (stays, _) = put_from(&mut store, at, numbered(5000), other);
        store.promote(at, stays, other);
        for n in 0..held {
            let (serial, _) = put_from(
                &mut store,
                at + Duration::from_secs(u64::from(n)),
                numbered(n),
                home,
            );
            store.promote(at + Duration::from_secs(u64::from(n)), serial, home);
        }
        let (newcomer, evicted) = put_from(
            &mut store,
            at + Duration::from_secs(99),
            numbered(999),
            home,
        );
        let now = at + Duration::from_secs(100);
        assert!(store.get(now, &numbered(999)).is_some(), "{held}");
        assert_eq!(store.entries[&newcomer].part, Part::New);
        assert_eq!(
            evicted.of(Reason::AddressResumed),
            u64::from(held == 32),
            "{held}"
        );
        assert_eq!(store.get(now, &numbered(0)).is_none(), held == 32, "{held}");
        assert!(store.get(now, &numbered(1)).is_some(), "{held}");
        assert!(store.get(now, &numbered(5000)).is_some(), "{held}");
        store.check();
    }
}

/// A TLS 1.2 session that a client resumes from another address moves to that address, in the
/// resumed part. Where the new address holds 32 sessions, its new one that ends first goes, and
/// the old address holds nothing. The control resumes from the address of the full handshake.
#[test]
fn a_tls12_resumption_from_another_address_moves_its_session() {
    for (from, crowded) in [
        ("192.0.2.1", false),
        ("192.0.2.2", false),
        ("192.0.2.2", true),
    ] {
        let tally = Arc::new(Tally::default());
        let sessions = Arc::new(Sessions::new("tls", crate::tls::ClientOffer::Off));
        assert!(view_of(&sessions, "192.0.2.1").put(key(1), vec![1]));
        if crowded {
            for mark in 10..42 {
                assert!(view_of(&sessions, "192.0.2.2").put(key(mark), vec![mark]));
            }
        }
        let resuming = view_of(&sessions, from);
        metrics::with_local_recorder(&*tally, || {
            assert_eq!(resuming.get(&key(1)), Some(vec![1]));
            resuming.settle(Outcome::ResumedTls12);
        });
        let case = format!("{from} {crowded}");
        let moved = from != "192.0.2.1";
        assert_eq!(
            sessions.held_by("192.0.2.1".parse().unwrap()),
            usize::from(!moved),
            "{case}"
        );
        let expected = if crowded { 32 } else { usize::from(moved) };
        assert_eq!(
            sessions.held_by("192.0.2.2".parse().unwrap()),
            expected,
            "{case}"
        );
        assert_eq!(value_of(&sessions, 1), Some(vec![1]), "{case}");
        if crowded {
            assert_eq!(
                value_of(&sessions, 10),
                None,
                "{case}: the new session that ends first"
            );
            assert_eq!(value_of(&sessions, 11), Some(vec![11]), "{case}");
        }
        assert_eq!(
            tally.of(telemetry::TLS_SESSIONS_EVICTED, "reason", "address"),
            u64::from(crowded),
            "{case}"
        );
        sessions.locked().check();
    }
}

/// A list of an address gives its room back as it empties, so an address that once held 32 and
/// now holds one costs one place, not 32.
#[test]
fn an_address_list_gives_its_room_back() {
    let at = start();
    let mut store = Store::new(CAPACITY);
    let home: IpAddr = "192.0.2.7".parse().unwrap();
    for n in 0..32 {
        put_from(&mut store, at, numbered(n), home);
    }
    assert!(store.addresses[&home].capacity() >= 32);
    for n in 1..32 {
        assert!(store.take(at, &numbered(n)).is_some());
    }
    assert_eq!(store.addresses[&home].len(), 1);
    assert!(
        store.addresses[&home].capacity() <= 4,
        "{}",
        store.addresses[&home].capacity()
    );
    store.check();
}

/// The prefix of an address keeps its first 24 bits for IPv4 and its first 56 for IPv6.
#[test]
fn a_prefix_is_a_slash_24_or_a_slash_56() {
    for (address, prefix) in [
        ("192.0.2.77", "192.0.2.0"),
        ("192.0.3.0", "192.0.3.0"),
        ("2001:db8:1:2ff:1:2:3:4", "2001:db8:1:200::"),
        ("2001:db8:1:100::", "2001:db8:1:100::"),
    ] {
        assert_eq!(
            prefix_of(address.parse().unwrap()),
            prefix.parse::<IpAddr>().unwrap(),
            "{address}"
        );
    }
}

/// A prefix that holds 256 sessions pushes out its own new session that ends first for a 257th,
/// and counts it under `prefix`, for a `/24` and a `/56`. A session of the next prefix stays. The
/// control holds 255, and the 256th pushes out nothing.
#[test]
fn a_prefix_at_its_quota_pushes_out_its_own_new_session() {
    // For each family: the address of the session numbered `n` inside the prefix, and an
    // address of the next prefix.
    type Inside = fn(u32) -> IpAddr;
    let families: [(Inside, IpAddr); 2] = [
        (
            |n| IpAddr::V4(Ipv4Addr::new(192, 0, 2, u8::try_from(n / 32).unwrap())),
            "192.0.3.1".parse().unwrap(),
        ),
        (
            |n| {
                IpAddr::V6(Ipv6Addr::from(
                    0x2001_0db8_0000_0000_0000_0000_0000_0000_u128 | u128::from(n / 32) << 8,
                ))
            },
            "2001:db8:0:100::1".parse().unwrap(),
        ),
    ];
    for (inside, next) in families {
        for held in [255, 256] {
            let at = start();
            let mut store = Store::new(CAPACITY);
            for n in 0..held {
                put_from(
                    &mut store,
                    at + Duration::from_secs(u64::from(n)),
                    numbered(n),
                    inside(n),
                );
            }
            put_from(&mut store, at, numbered(1000), next);
            // The next address of the prefix holds fewer than 32, so the prefix pushes out.
            let (_, evicted) = put_from(
                &mut store,
                at + Duration::from_secs(999),
                numbered(999),
                inside(held),
            );
            assert_eq!(
                evicted.of(Reason::Prefix),
                u64::from(held == 256),
                "{next} {held}"
            );
            let now = at + Duration::from_secs(1000);
            assert_eq!(
                store.get(now, &numbered(0)).is_none(),
                held == 256,
                "{next} {held}"
            );
            assert!(store.get(now, &numbered(1000)).is_some(), "{next} {held}");
            store.check();
        }
    }
}

/// A session of an address at its quota, in a prefix at its quota, pushes out one session, of its
/// own address, because that also makes room in the prefix.
#[test]
fn one_eviction_makes_room_for_the_address_and_the_prefix() {
    let at = start();
    let mut store = Store::new(CAPACITY);
    for n in 0..256 {
        let address = IpAddr::V4(Ipv4Addr::new(192, 0, 2, u8::try_from(n / 32).unwrap()));
        put_from(
            &mut store,
            at + Duration::from_secs(u64::from(n)),
            numbered(n),
            address,
        );
    }
    let (_, evicted) = put_from(&mut store, at, numbered(999), "192.0.2.7".parse().unwrap());
    let mut expected = Evicted::default();
    expected.add(Reason::Address);
    assert_eq!(evicted, expected);
    assert_eq!(store.entries.len(), 256);
    store.check();
}

/// A newcomer of a network whose 256 sessions are all resumed still gets its session: the resumed
/// session of that prefix that ends first goes, counted as `prefix_resumed`, and a session of the
/// next prefix stays. The control holds 255 resumed sessions, and nothing goes.
#[test]
fn a_newcomer_of_a_prefix_of_resumed_sessions_gets_its_session() {
    for held in [255, 256] {
        let at = start();
        let mut store = Store::new(CAPACITY);
        let (stays, _) = put_from(&mut store, at, numbered(5000), "192.0.3.1".parse().unwrap());
        store.promote(at, stays, "192.0.3.1".parse().unwrap());
        for n in 0..held {
            let address = IpAddr::V4(Ipv4Addr::new(192, 0, 2, u8::try_from(n / 32).unwrap()));
            let (serial, _) = put_from(
                &mut store,
                at + Duration::from_secs(u64::from(n)),
                numbered(n),
                address,
            );
            store.promote(at + Duration::from_secs(u64::from(n)), serial, address);
        }
        let (_, evicted) = put_from(
            &mut store,
            at + Duration::from_secs(999),
            numbered(999),
            "192.0.2.8".parse().unwrap(),
        );
        let now = at + Duration::from_secs(1000);
        assert!(store.get(now, &numbered(999)).is_some(), "{held}");
        assert_eq!(
            evicted.of(Reason::PrefixResumed),
            u64::from(held == 256),
            "{held}"
        );
        assert_eq!(
            store.get(now, &numbered(0)).is_none(),
            held == 256,
            "{held}"
        );
        assert!(store.get(now, &numbered(5000)).is_some(), "{held}");
        store.check();
    }
}

/// A TLS 1.2 session that moves to another address of its own prefix stays in the count of the
/// prefix, so a full prefix loses nothing for it. The control moves it to another prefix, which
/// takes it, and the prefix it left has room again.
#[test]
fn a_move_inside_a_prefix_pushes_out_nothing_of_it() {
    for (to, inside) in [("192.0.2.9", true), ("192.0.3.9", false)] {
        let at = start();
        let mut store = Store::new(CAPACITY);
        for n in 0..256 {
            let address = IpAddr::V4(Ipv4Addr::new(192, 0, 2, u8::try_from(n / 32).unwrap()));
            put_from(&mut store, at, numbered(n), address);
        }
        let serial = store.keys[&numbered(0)];
        let evicted = store.promote(at, serial, to.parse().unwrap());
        assert_eq!(evicted, Evicted::default(), "{to}");
        let prefix: IpAddr = "192.0.2.0".parse().unwrap();
        assert_eq!(
            store.prefixes[&prefix].len(),
            256 - usize::from(!inside),
            "{to}"
        );
        assert_eq!(store.entries.len(), 256, "{to}");
        store.check();
    }
}

/// A list of a prefix gives its room back as it empties, so a prefix that once held 256 and now
/// holds one costs one place, not 256.
#[test]
fn a_prefix_list_gives_its_room_back() {
    let at = start();
    let mut store = Store::new(CAPACITY);
    for n in 0..256 {
        let address = IpAddr::V4(Ipv4Addr::new(192, 0, 2, u8::try_from(n / 32).unwrap()));
        put_from(&mut store, at, numbered(n), address);
    }
    let prefix: IpAddr = "192.0.2.0".parse().unwrap();
    assert!(store.prefixes[&prefix].capacity() >= 256);
    for n in 1..256 {
        assert!(store.take(at, &numbered(n)).is_some());
    }
    assert_eq!(store.prefixes[&prefix].len(), 1);
    assert!(
        store.prefixes[&prefix].capacity() <= 4,
        "{}",
        store.prefixes[&prefix].capacity()
    );
    store.check();
}

/// The gauge shows the store that serves its transport alone: a store that does not serve sets
/// nothing, the store that serves shows its parts and follows a resumption into the resumed part,
/// a store that a newer one replaced sets nothing more, and a clear sets 0. A test label of its
/// own keeps the other tests out of it.
#[test]
fn the_gauge_follows_the_store_that_serves() {
    let tally = Arc::new(Tally::default());
    // The recorder of the test keys a series by its labels in order, so the second label rides in
    // the value of the first.
    let stored = |part: &str| {
        tally.gauge(
            crate::telemetry::TLS_SESSIONS_STORED,
            "transport",
            &format!("gauge-test,part={part}"),
        )
    };
    metrics::with_local_recorder(&*tally, || {
        let quiet = Arc::new(Sessions::new("gauge-test", crate::tls::ClientOffer::Off));
        assert!(view(&quiet).put(key(9), vec![9]));
        assert_eq!(
            (stored("new"), stored("resumed")),
            (0.0, 0.0),
            "a store that does not serve"
        );
        let sessions = Arc::new(Sessions::new("gauge-test", crate::tls::ClientOffer::Off));
        sessions.serve();
        assert_eq!((stored("new"), stored("resumed")), (0.0, 0.0));
        let first = view(&sessions);
        assert!(first.put(key(1), vec![1]));
        assert!(view(&sessions).put(key(2), vec![2]));
        let resuming = view(&sessions);
        assert!(resuming.take(&key(1)).is_some());
        assert!(resuming.put(key(3), vec![3]));
        assert_eq!((stored("new"), stored("resumed")), (2.0, 0.0));
        resuming.settle(Outcome::Resumed(Some(first.marker)));
        assert_eq!((stored("new"), stored("resumed")), (1.0, 1.0));
        let newer = Arc::new(Sessions::new("gauge-test", crate::tls::ClientOffer::Off));
        newer.serve();
        assert_eq!(
            (stored("new"), stored("resumed")),
            (0.0, 0.0),
            "the newer store"
        );
        assert!(view(&sessions).put(key(4), vec![4]));
        assert_eq!(
            (stored("new"), stored("resumed")),
            (0.0, 0.0),
            "a replaced store set it"
        );
        assert!(view(&newer).put(key(5), vec![5]));
        assert_eq!((stored("new"), stored("resumed")), (1.0, 0.0));
        clear("gauge-test");
        assert_eq!((stored("new"), stored("resumed")), (0.0, 0.0), "the clear");
        assert!(view(&newer).put(key(6), vec![6]));
        assert_eq!(
            (stored("new"), stored("resumed")),
            (0.0, 0.0),
            "a cleared store set it"
        );
    });
}

/// A store that loses its place while it publishes never sets the gauge after the store that took
/// its place, or after a clear: the check of the store that serves and the set run under one lock.
/// The test holds the publish of the old store between the two, runs the takeover on a thread of
/// its own, and then lets the publish go. A takeover that waits for the lock ends last, so the
/// gauge shows 0.
#[test]
fn a_store_that_loses_its_place_never_sets_the_gauge_after() {
    for takeover in ["serve", "clear"] {
        let tally = Arc::new(Tally::default());
        let stored = |part: &str| {
            tally.gauge(
                crate::telemetry::TLS_SESSIONS_STORED,
                "transport",
                &format!("gauge-race,part={part}"),
            )
        };
        let old = Arc::new(Sessions::new("gauge-race", crate::tls::ClientOffer::Off));
        let newer = Arc::new(Sessions::new("gauge-race", crate::tls::ClientOffer::Off));
        metrics::with_local_recorder(&*tally, || old.serve());
        let (reached, held) = std::sync::mpsc::channel();
        let (go, waiting) = std::sync::mpsc::channel();
        *PAUSE.lock().unwrap() = Some(Pause {
            number: old.number,
            reached,
            go: waiting,
        });
        let putting = {
            let old = Arc::clone(&old);
            std::thread::spawn(move || assert!(view(&old).put(key(1), vec![1])))
        };
        held.recv_timeout(Duration::from_secs(5))
            .expect("the publish never reached its set");
        let taking = {
            let tally = Arc::clone(&tally);
            std::thread::spawn(move || {
                metrics::with_local_recorder(&*tally, || {
                    if takeover == "serve" {
                        newer.serve();
                    } else {
                        clear("gauge-race");
                    }
                });
            })
        };
        // Time for a takeover that does not wait for the lock to run before the publish goes on.
        std::thread::sleep(Duration::from_millis(200));
        let _ = go.send(());
        putting.join().unwrap();
        taking.join().unwrap();
        assert_eq!(
            (stored("new"), stored("resumed")),
            (0.0, 0.0),
            "the old store set the gauge after the {takeover}"
        );
    }
}

/// A store that starts empty holds 4096 new sessions, and the 4097th pushes out the new one that
/// ends first under `capacity_new`.
#[test]
fn a_cold_store_holds_4096_new_sessions() {
    let at = start();
    let mut store = Store::new(CAPACITY);
    for n in 0..4096 {
        let (_, evicted) = put_from(
            &mut store,
            at + Duration::from_secs(u64::from(n)),
            numbered(n),
            spread(n),
        );
        assert_eq!(evicted, Evicted::default(), "{n}");
    }
    assert_eq!(store.entries.len(), 4096);
    let (_, evicted) = put_from(
        &mut store,
        at + Duration::from_secs(5000),
        numbered(5000),
        spread(5000),
    );
    assert_eq!(evicted.of(Reason::CapacityNew), 1);
    assert!(
        store
            .get(at + Duration::from_secs(5000), &numbered(0))
            .is_none()
    );
    store.check();
}

/// A flood of 5000 new sessions leaves every one of 3072 resumed sessions and pushes out new ones
/// alone. The control holds 3073 resumed: the first new session that finds the store full pushes
/// out the resumed one that ends first, under `capacity_resumed`, and after it new ones.
#[test]
fn a_flood_leaves_the_protected_resumed_sessions() {
    for resumed in [3072, 3073] {
        let at = start();
        let mut store = Store::new(CAPACITY);
        for n in 0..resumed {
            let (serial, _) = put_from(
                &mut store,
                at + Duration::from_secs(u64::from(n)),
                numbered(n),
                spread(n),
            );
            store.promote(at + Duration::from_secs(u64::from(n)), serial, spread(n));
        }
        let mut counted = [0; Reason::ALL.len()];
        for n in 10_000..15_000 {
            let (_, evicted) = put_from(
                &mut store,
                at + Duration::from_secs(9000),
                numbered(n),
                spread(n),
            );
            for reason in Reason::ALL {
                counted[reason.index()] += evicted.of(reason);
            }
        }
        let now = at + Duration::from_secs(9000);
        let first_kept = store.get(now, &numbered(0)).is_some();
        assert_eq!(first_kept, resumed == 3072, "{resumed}");
        assert!(
            (1..resumed).all(|n| store.get(now, &numbered(n)).is_some()),
            "{resumed}"
        );
        assert_eq!(
            counted[Reason::CapacityResumed.index()],
            u64::from(resumed == 3073)
        );
        assert_eq!(store.ends[Part::Resumed.index()].len(), 3072, "{resumed}");
        store.check();
    }
}

/// The counter of evictions carries the reason. A full store of new sessions counts
/// `capacity_new`, and an address at its quota counts `address`.
#[test]
fn an_eviction_counts_its_reason() {
    let tally = Arc::new(Tally::default());
    let small = Arc::new(Sessions::with_capacity("tls", 4));
    let sessions = Arc::new(Sessions::new("https", crate::tls::ClientOffer::Off));
    metrics::with_local_recorder(&*tally, || {
        for mark in 0..5 {
            assert!(view(&small).put(key(mark), vec![1]));
        }
        for n in 0..33 {
            let mut key = key(1);
            key[0] = u8::try_from(n).unwrap();
            assert!(view_of(&sessions, "192.0.2.7").put(key, vec![1]));
        }
    });
    for (reason, transport) in [("capacity_new", "tls"), ("address", "https")] {
        assert_eq!(
            tally.of(telemetry::TLS_SESSIONS_EVICTED, "reason", reason),
            1,
            "{reason}"
        );
        assert_eq!(
            tally.of(telemetry::TLS_SESSIONS_EVICTED, "transport", transport),
            1,
            "{transport}"
        );
    }
}

/// Eight threads put, take, read and finish through views of their own on one store, and every
/// index still agrees with the entries and every bound holds.
#[test]
fn views_on_many_threads_keep_the_store_whole() {
    let sessions = Arc::new(Sessions::with_capacity("tls", 512));
    let threads: Vec<_> = (0..8_u8)
        .map(|thread| {
            let sessions = Arc::clone(&sessions);
            std::thread::spawn(move || {
                for turn in 0..2000_u32 {
                    let address = format!("192.0.{}.{}", thread, turn % 40);
                    let view = view_of(&sessions, &address);
                    let mut key = vec![thread; KEY_LENGTH];
                    key[..4].copy_from_slice(&(turn % 700).to_be_bytes());
                    let mut other = key.clone();
                    other[..4].copy_from_slice(&((turn + 1) % 700).to_be_bytes());
                    let _ = view.take(&other);
                    let _ = view.get(&key);
                    let _ = view.put(key, vec![thread; 100]);
                    let outcome = match turn % 3 {
                        0 => Outcome::Full,
                        1 => Outcome::Resumed(Some(view.marker - 1)),
                        _ => Outcome::ResumedTls12,
                    };
                    view.settle(outcome);
                }
            })
        })
        .collect();
    for thread in threads {
        thread.join().unwrap();
    }
    sessions.locked().check();
}

/// A builder of the configuration of a listener.
type Build = fn(rustls::sign::CertifiedKey) -> Config;

/// The two builders of a store of sessions, with the ALPN a client of each offers.
fn listeners() -> [(&'static str, Build, &'static [u8]); 2] {
    [
        (
            "dot",
            |key| crate::tls::server_config(key, crate::tls::ClientOffer::Off).unwrap(),
            b"dot",
        ),
        (
            "doh",
            |key| crate::https::server_config(key).unwrap(),
            b"h2",
        ),
    ]
}

/// A server of `build` and a client that trusts it and speaks `version` alone.
fn pair(
    build: Build,
    alpn: &[u8],
    version: &'static rustls::SupportedProtocolVersion,
) -> (Config, Arc<ClientConfig>) {
    let (certified, root) = another_certified();
    (
        build(certified),
        client_of_versions(root, &[alpn], &[version]),
    )
}

/// Move what `from` has to send into `to`. Whether anything moved.
fn carry<A, B>(
    from: &mut rustls::ConnectionCommon<A>,
    to: &mut rustls::ConnectionCommon<B>,
) -> bool {
    let mut wire = Vec::new();
    while from.wants_write() {
        from.write_tls(&mut wire).unwrap();
    }
    let mut rest = &wire[..];
    while !rest.is_empty() {
        to.read_tls(&mut rest).unwrap();
        to.process_new_packets().unwrap();
    }
    !wire.is_empty()
}

/// One connection to `name`, in memory and on this thread, so the store reads the clock of the
/// test. It runs as the listener runs one: a view of its own, the mark, and the finish. It runs
/// until neither side has more to send, so a TLS 1.3 ticket reaches the client. What kind of
/// handshake the server made, and whether it sent a HelloRetryRequest on the way.
fn connect_to(
    served: &Config,
    client: &Arc<ClientConfig>,
    name: ServerName<'static>,
) -> (HandshakeKind, bool) {
    let (config, view) = served.handshake(stranger());
    let mut server = ServerConnection::new(config).unwrap();
    view.mark(&mut server);
    let mut client = ClientConnection::new(Arc::clone(client), name).unwrap();
    let mut retried = false;
    while carry(&mut client, &mut server) | carry(&mut server, &mut client) {
        retried |= server.handshake_kind() == Some(HandshakeKind::FullWithHelloRetryRequest);
    }
    assert!(!server.is_handshaking() && !client.is_handshaking());
    view.finish(&server);
    (server.handshake_kind().unwrap(), retried)
}

/// [`connect_to`] the name of the certificate.
fn connect(served: &Config, client: &Arc<ClientConfig>) -> HandshakeKind {
    connect_to(served, client, server_name()).0
}

/// The first flight a client sends: its ClientHello, with the session it would resume.
fn hello(client: &Arc<ClientConfig>) -> Vec<u8> {
    let mut client = ClientConnection::new(Arc::clone(client), server_name()).unwrap();
    let mut wire = Vec::new();
    while client.wants_write() {
        client.write_tls(&mut wire).unwrap();
    }
    wire
}

/// The handshake a new server connection starts for the flight `hello`.
fn answer(served: &Config, hello: &[u8]) -> HandshakeKind {
    let (config, view) = served.handshake(stranger());
    let mut server = ServerConnection::new(config).unwrap();
    view.mark(&mut server);
    let mut rest = hello;
    while !rest.is_empty() {
        server.read_tls(&mut rest).unwrap();
        server.process_new_packets().unwrap();
    }
    server.handshake_kind().unwrap()
}

/// A TLS 1.2 session resumes for 12 hours from its full handshake and not after, on DoT and on DoH.
/// A resumption inside the 12 hours does not move the end. Without this bound, a resumption renewed
/// the ticket with the same master secret, and the third connection resumed.
///
/// The client checks the age of its session on the clock of the system, which the paused clock
/// of the test does not move, so it still offers the session, and the server alone refuses it.
#[tokio::test(start_paused = true)]
async fn a_tls12_session_resumes_for_12_hours_from_its_full_handshake() {
    for (listener, build, alpn) in listeners() {
        let (served, client) = pair(build, alpn, &rustls::version::TLS12);
        assert_eq!(connect(&served, &client), HandshakeKind::Full, "{listener}");
        tokio::time::advance(LIFETIME - Duration::from_secs(60)).await;
        assert_eq!(
            connect(&served, &client),
            HandshakeKind::Resumed,
            "{listener}: the control, a minute inside the bound"
        );
        tokio::time::advance(Duration::from_secs(120)).await;
        assert_eq!(
            connect(&served, &client),
            HandshakeKind::Full,
            "{listener}: a session a minute past its 12 hours resumed"
        );
    }
}

/// A chain of TLS 1.3 resumptions ends 12 hours after the full handshake that began it, on DoT and
/// on DoH, however often the client resumed in between: each hour, then a second before the end. At
/// the end the client makes a full handshake, and its next connection resumes the new chain.
/// Without this bound, each resumption began the 12 hours again.
#[tokio::test(start_paused = true)]
async fn a_tls13_chain_ends_12_hours_after_its_full_handshake() {
    for (listener, build, alpn) in listeners() {
        let (served, client) = pair(build, alpn, &rustls::version::TLS13);
        assert_eq!(connect(&served, &client), HandshakeKind::Full, "{listener}");
        for hour in 1..12 {
            tokio::time::advance(Duration::from_secs(3600)).await;
            assert_eq!(
                connect(&served, &client),
                HandshakeKind::Resumed,
                "{listener}: hour {hour}"
            );
        }
        tokio::time::advance(Duration::from_secs(3600 - 1)).await;
        assert_eq!(
            connect(&served, &client),
            HandshakeKind::Resumed,
            "{listener}: the control, a second inside the bound"
        );
        tokio::time::advance(Duration::from_secs(1)).await;
        assert_eq!(
            connect(&served, &client),
            HandshakeKind::Full,
            "{listener}: a chain resumed past its 12 hours"
        );
        tokio::time::advance(Duration::from_secs(3600)).await;
        assert_eq!(
            connect(&served, &client),
            HandshakeKind::Resumed,
            "{listener}: the new chain"
        );
    }
}

/// A resumption hands back the marker of the handshake that stored its ticket, on DoT and on
/// DoH, which is how the view knows which ticket rustls chose. A full handshake hands back none.
#[tokio::test]
async fn a_resumption_hands_back_the_marker_of_the_handshake_that_stored_it() {
    for (listener, build, alpn) in listeners() {
        let (served, client) = pair(build, alpn, &rustls::version::TLS13);
        let mut markers = Vec::new();
        let mut received = Vec::new();
        for _ in 0..2 {
            let (config, view) = served.handshake(stranger());
            let mut server = ServerConnection::new(config).unwrap();
            view.mark(&mut server);
            let mut client = ClientConnection::new(Arc::clone(&client), server_name()).unwrap();
            while carry(&mut client, &mut server) | carry(&mut server, &mut client) {}
            markers.push(view.marker.to_be_bytes().to_vec());
            received.push(server.received_resumption_data().map(<[u8]>::to_vec));
        }
        assert_eq!(received, [None, Some(markers[0].clone())], "{listener}");
    }
}

/// A client store that keeps every session under one name, so a client offers a session of one
/// server name under another, which rustls refuses.
#[derive(Debug)]
struct OneName(ClientSessionMemoryCache);

impl OneName {
    fn new() -> Self {
        Self(ClientSessionMemoryCache::new(256))
    }
}

impl ClientSessionStore for OneName {
    fn set_kx_hint(&self, _: ServerName<'static>, group: NamedGroup) {
        self.0.set_kx_hint(server_name(), group);
    }
    fn kx_hint(&self, _: &ServerName<'_>) -> Option<NamedGroup> {
        self.0.kx_hint(&server_name())
    }
    fn set_tls12_session(
        &self,
        _: ServerName<'static>,
        value: rustls::client::Tls12ClientSessionValue,
    ) {
        self.0.set_tls12_session(server_name(), value);
    }
    fn tls12_session(&self, _: &ServerName<'_>) -> Option<rustls::client::Tls12ClientSessionValue> {
        self.0.tls12_session(&server_name())
    }
    fn remove_tls12_session(&self, _: &ServerName<'static>) {
        self.0.remove_tls12_session(&server_name());
    }
    fn insert_tls13_ticket(
        &self,
        _: ServerName<'static>,
        value: rustls::client::Tls13ClientSessionValue,
    ) {
        self.0.insert_tls13_ticket(server_name(), value);
    }
    fn take_tls13_ticket(
        &self,
        _: &ServerName<'static>,
    ) -> Option<rustls::client::Tls13ClientSessionValue> {
        self.0.take_tls13_ticket(&server_name())
    }
}

/// A full handshake that took a ticket and refused it begins a chain of its own. The client
/// offers, 11 hours after its full handshake, its ticket under another server name, and then
/// with a cipher suite other than the one of its ticket. rustls takes the ticket and refuses it,
/// so the handshake is full. Two hours later the client resumes the ticket of that handshake,
/// whose chain is 2 hours old. Without the finish of the view, the new ticket kept the chain of
/// the refused one, 13 hours old, and the last handshake was full.
#[tokio::test(start_paused = true)]
async fn a_full_handshake_that_refused_a_ticket_begins_its_own_chain() {
    for refusal in ["name", "suite"] {
        let (certified, root) = another_certified();
        let served = crate::tls::server_config(certified, crate::tls::ClientOffer::Off).unwrap();
        let mut roots = rustls::RootCertStore::empty();
        roots.add(root).unwrap();
        let roots = Arc::new(roots);
        let store: Arc<dyn ClientSessionStore> = Arc::new(OneName::new());
        // rustls offers a ticket only to a client of the verifier and the client certificates
        // that stored it, so the two clients share both.
        let verifier = rustls::client::WebPkiServerVerifier::builder_with_provider(
            Arc::clone(&roots),
            Arc::new(rustls::crypto::ring::default_provider()),
        )
        .build()
        .unwrap();
        let creds = Arc::clone(
            &client_of_suite(
                &roots,
                rustls::crypto::ring::cipher_suite::TLS13_AES_128_GCM_SHA256,
                Arc::clone(&store),
            )
            .client_auth_cert_resolver,
        );
        let only = |suite| {
            let mut config = (*client_of_suite(&roots, suite, Arc::clone(&store))).clone();
            config
                .dangerous()
                .set_certificate_verifier(Arc::clone(&verifier) as _);
            config.client_auth_cert_resolver = Arc::clone(&creds);
            Arc::new(config)
        };
        let aes = only(rustls::crypto::ring::cipher_suite::TLS13_AES_128_GCM_SHA256);
        let other = match refusal {
            "name" => Arc::clone(&aes),
            _ => only(rustls::crypto::ring::cipher_suite::TLS13_CHACHA20_POLY1305_SHA256),
        };
        let name = |refused: bool| match (refusal, refused) {
            ("name", true) => ServerName::try_from("other.test").unwrap(),
            _ => server_name(),
        };
        assert_eq!(
            connect_to(&served, &aes, name(false)).0,
            HandshakeKind::Full
        );
        tokio::time::advance(Duration::from_secs(11 * 3600)).await;
        assert_eq!(
            connect_to(&served, &other, name(true)).0,
            HandshakeKind::Full,
            "{refusal}: the ticket was not refused"
        );
        assert_eq!(
            served.sessions().locked().len(),
            1,
            "{refusal}: rustls never took the ticket, so the test proves nothing"
        );
        tokio::time::advance(Duration::from_secs(2 * 3600)).await;
        assert_eq!(
            connect_to(&served, &other, name(true)).0,
            HandshakeKind::Resumed,
            "{refusal}: the new ticket kept the chain it refused"
        );
    }
}

/// A TLS 1.3 ticket of a full handshake is new, and the ticket a resumption stores is resumed, on
/// DoT and on DoH.
#[tokio::test]
async fn a_tls13_resumption_stores_its_ticket_in_the_resumed_part() {
    for (listener, build, alpn) in listeners() {
        let (served, client) = pair(build, alpn, &rustls::version::TLS13);
        let sessions = Arc::clone(served.sessions());
        let part = || {
            let store = sessions.locked();
            let parts: Vec<Part> = store.entries.values().map(|entry| entry.part).collect();
            parts
        };
        assert_eq!(connect(&served, &client), HandshakeKind::Full, "{listener}");
        assert_eq!(part(), [Part::New], "{listener}");
        assert_eq!(
            connect(&served, &client),
            HandshakeKind::Resumed,
            "{listener}"
        );
        assert_eq!(part(), [Part::Resumed], "{listener}");
    }
}

/// A TLS 1.2 session moves to the resumed part once a client resumed it, and not when rustls read
/// it and refused it. The control offers the session under another server name: rustls reads it,
/// refuses it for the name, and makes a full handshake, and the session stays new.
#[tokio::test]
async fn a_tls12_session_moves_to_the_resumed_part_only_when_it_resumed() {
    for refused in [false, true] {
        let (certified, root) = another_certified();
        let served = crate::tls::server_config(certified, crate::tls::ClientOffer::Off).unwrap();
        let sessions = Arc::clone(served.sessions());
        let mut client = (*client_of_versions(root, &[b"dot"], &[&rustls::version::TLS12])).clone();
        client.resumption = Resumption::store(Arc::new(OneName::new()));
        let client = Arc::new(client);
        assert_eq!(connect(&served, &client), HandshakeKind::Full);
        let first = *sessions.locked().entries.keys().next().unwrap();
        let name = if refused {
            "other.test"
        } else {
            "example.test"
        };
        let (kind, _) = connect_to(&served, &client, ServerName::try_from(name).unwrap());
        let expected = if refused {
            (HandshakeKind::Full, Part::New)
        } else {
            (HandshakeKind::Resumed, Part::Resumed)
        };
        assert_eq!(
            (kind, sessions.locked().entries[&first].part),
            expected,
            "{refused}"
        );
    }
}

/// A resumption after a HelloRetryRequest continues the chain: the take of rustls comes in the
/// second ClientHello, after the callback of the view. The client sends its key share for P-384
/// while it prefers X25519, so the server asks again, which the test sees. The chain still ends
/// at 12 hours.
#[tokio::test(start_paused = true)]
async fn a_chain_goes_on_through_a_hello_retry_request() {
    let (served, plain) = pair(
        |key| crate::tls::server_config(key, crate::tls::ClientOffer::Off).unwrap(),
        b"dot",
        &rustls::version::TLS13,
    );
    let cache = Arc::new(ClientSessionMemoryCache::new(256));
    let mut client = (*plain).clone();
    client.resumption = Resumption::store(Arc::clone(&cache) as Arc<dyn ClientSessionStore>);
    let client = Arc::new(client);
    assert_eq!(connect(&served, &client), HandshakeKind::Full);
    for (advance, expected) in [
        (3600, HandshakeKind::Resumed),
        (LIFETIME.as_secs() - 3600 - 1, HandshakeKind::Resumed),
        (1, HandshakeKind::FullWithHelloRetryRequest),
    ] {
        tokio::time::advance(Duration::from_secs(advance)).await;
        cache.set_kx_hint(server_name(), NamedGroup::secp384r1);
        let (kind, retried) = connect_to(&served, &client, server_name());
        assert!(
            retried,
            "{advance}: no HelloRetryRequest, so the test proves nothing"
        );
        assert_eq!(kind, expected, "{advance}");
    }
}

/// A TLS 1.3 ticket serves once: the very hello that resumed, sent again, gets a full
/// handshake. This holds that rustls takes the ticket from the store rather than reading it,
/// which a later rustls could change.
#[tokio::test]
async fn one_ticket_resumes_one_handshake() {
    for (listener, build, alpn) in listeners() {
        let (served, client) = pair(build, alpn, &rustls::version::TLS13);
        assert_eq!(connect(&served, &client), HandshakeKind::Full, "{listener}");
        let resuming = hello(&client);
        assert_eq!(
            answer(&served, &resuming),
            HandshakeKind::Resumed,
            "{listener}: the control, the first use"
        );
        assert_eq!(
            answer(&served, &resuming),
            HandshakeKind::Full,
            "{listener}: a replayed ticket resumed a second time"
        );
    }
}

/// A client that keeps resuming holds one entry of the store, whatever the version: a TLS 1.3
/// resumption takes one ticket and gets one, and a TLS 1.2 resumption stores nothing. The
/// capacity still counts sessions that nobody resumed yet, and each full handshake stores one.
#[tokio::test]
async fn a_client_that_keeps_resuming_holds_one_entry() {
    for version in [&rustls::version::TLS12, &rustls::version::TLS13] {
        let (certified, root) = another_certified();
        let served = crate::tls::server_config(certified, crate::tls::ClientOffer::Off).unwrap();
        let sessions = Arc::clone(served.sessions());
        let client = client_of_versions(root, &[b"dot"], &[version]);
        assert_eq!(connect(&served, &client), HandshakeKind::Full);
        for _ in 0..20 {
            assert_eq!(
                connect(&served, &client),
                HandshakeKind::Resumed,
                "{version:?}"
            );
        }
        assert_eq!(sessions.locked().len(), 1, "{version:?}");
    }
}

/// The capacity counts sessions, not clients. Fifty clients that never resume leave fifty
/// entries beside the one of a client that resumes. Fill the store to its 4096 with sessions of
/// other clients, and one more full handshake pushes out the session of that client, the oldest.
/// The control is one session short of full: the last handshake fills the store, and the client
/// still resumes.
#[tokio::test]
async fn new_clients_past_the_capacity_push_out_a_resuming_client() {
    for over in [false, true] {
        let (certified, root) = another_certified();
        let served = crate::tls::server_config(certified, crate::tls::ClientOffer::Off).unwrap();
        let sessions = Arc::clone(served.sessions());
        let new_client = || client_of_versions(root.clone(), &[b"dot"], &[&rustls::version::TLS13]);
        let resuming = new_client();
        assert_eq!(connect(&served, &resuming), HandshakeKind::Full);
        for _ in 0..50 {
            assert_eq!(connect(&served, &new_client()), HandshakeKind::Full);
        }
        assert_eq!(
            sessions.locked().len(),
            51,
            "a client that never resumes left no entry"
        );
        // The sessions of other clients, put the way rustls puts one, up to one short of full,
        // or to full.
        let others = 4096 - 52 + usize::from(over);
        for turn in 0..u32::try_from(others).unwrap() {
            let mut id = vec![255; KEY_LENGTH];
            id[..4].copy_from_slice(&turn.to_be_bytes());
            assert!(view(&sessions).put(id, vec![0; 200]));
        }
        assert_eq!(connect(&served, &new_client()), HandshakeKind::Full);
        assert_eq!(sessions.locked().len(), 4096, "over: {over}");
        let expected = if over {
            HandshakeKind::Full
        } else {
            HandshakeKind::Resumed
        };
        assert_eq!(connect(&served, &resuming), expected, "over: {over}");
    }
}

/// `body` behind its length in two octets.
fn sized(body: &[u8]) -> Vec<u8> {
    let mut out = u16::try_from(body.len()).unwrap().to_be_bytes().to_vec();
    out.extend_from_slice(body);
    out
}

/// A TLS 1.3 ClientHello written by hand, as a client that picks its own identities would send
/// it: X25519, ECDSA P-256 with SHA-256 (the fixture key), AES-128-GCM, the server name `name`
/// where given, and a pre-shared key extension that offers each of `identities` with a binder
/// of 32 zeros. In records of 16384 octets at most.
fn hello_offering(identities: &[Vec<u8>], name: Option<&str>) -> Vec<u8> {
    let mut extensions = Vec::new();
    let mut extension = |kind: u16, body: &[u8]| {
        extensions.extend_from_slice(&kind.to_be_bytes());
        extensions.extend_from_slice(&sized(body));
    };
    if let Some(name) = name {
        let mut entry = vec![0];
        entry.extend_from_slice(&sized(name.as_bytes()));
        extension(0x0000, &sized(&entry));
    }
    extension(0x002b, &[2, 0x03, 0x04]);
    extension(0x000a, &[0, 2, 0x00, 0x1d]);
    extension(0x000d, &[0, 2, 0x04, 0x03]);
    // The base point of X25519, a public key that agrees.
    let mut share = vec![0x00, 0x1d, 0, 32, 9];
    share.extend_from_slice(&[0; 31]);
    extension(0x0033, &sized(&share));
    extension(0x002d, &[1, 1]);
    let (mut offered, mut binders) = (Vec::new(), Vec::new());
    for identity in identities {
        offered.extend_from_slice(&sized(identity));
        offered.extend_from_slice(&[0; 4]);
        binders.push(32);
        binders.extend_from_slice(&[0; 32]);
    }
    // The pre-shared key extension comes last (RFC 8446 section 4.2.11).
    extension(0x0029, &[sized(&offered), sized(&binders)].concat());

    let mut body = vec![0x03, 0x03];
    body.extend_from_slice(&[7; 32]);
    body.push(32);
    body.extend_from_slice(&[5; 32]);
    body.extend_from_slice(&[0, 2, 0x13, 0x01, 1, 0]);
    body.extend_from_slice(&sized(&extensions));
    let mut message = vec![1];
    message.extend_from_slice(&u32::try_from(body.len()).unwrap().to_be_bytes()[1..]);
    message.extend_from_slice(&body);
    message
        .chunks(16384)
        .flat_map(|chunk| [&[0x16, 0x03, 0x01][..], &sized(chunk)].concat())
        .collect()
}

/// A hello that offers 800 identities of 32 octets, or one of 60000, gets a full handshake, and
/// the session of another client still resumes after it. Each identity is a lookup under the
/// lock; the long one is refused before it (`a_key_of_another_length_is_refused_without_the_lock`).
#[tokio::test]
async fn a_hello_with_many_or_long_identities_gets_a_full_handshake() {
    let mut draw = 0x2545_f491_4f6c_dd1d_u64;
    let many: Vec<Vec<u8>> = (0..800)
        .map(|_| {
            (0..KEY_LENGTH)
                .map(|_| {
                    draw ^= draw << 13;
                    draw ^= draw >> 7;
                    draw ^= draw << 17;
                    draw.to_be_bytes()[0]
                })
                .collect()
        })
        .collect();
    for (offer, identities) in [("many", many), ("long", vec![vec![1; 60000]])] {
        let (served, client) = pair(
            |key| crate::tls::server_config(key, crate::tls::ClientOffer::Off).unwrap(),
            b"dot",
            &rustls::version::TLS13,
        );
        assert_eq!(connect(&served, &client), HandshakeKind::Full);
        let flood = hello_offering(&identities, None);
        assert!(
            flood.len() > 50000,
            "{offer}: the hello is not the size the test means"
        );
        let (config, view) = served.handshake(stranger());
        let mut server = ServerConnection::new(config).unwrap();
        view.mark(&mut server);
        let mut rest = &flood[..];
        while !rest.is_empty() {
            server.read_tls(&mut rest).unwrap();
            server.process_new_packets().unwrap();
        }
        assert_eq!(
            server.handshake_kind(),
            Some(HandshakeKind::Full),
            "{offer}"
        );
        assert!(server.wants_write(), "{offer}: no ServerHello");
        assert_eq!(
            connect(&served, &client),
            HandshakeKind::Resumed,
            "{offer}: the hello cost another client its session"
        );
    }
}

/// A TLS 1.3 client that trusts `roots`, offers `dot` and `suite` alone, and keeps its sessions
/// in `store`.
fn client_of_suite(
    roots: &Arc<rustls::RootCertStore>,
    suite: rustls::SupportedCipherSuite,
    store: Arc<dyn ClientSessionStore>,
) -> Arc<ClientConfig> {
    let mut provider = rustls::crypto::ring::default_provider();
    provider.cipher_suites = vec![suite];
    let mut config = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(Arc::clone(roots))
        .with_no_client_auth();
    config.alpn_protocols = vec![b"dot".to_vec()];
    config.resumption = Resumption::store(store);
    Arc::new(config)
}

/// A hello that offers a real ticket under its own server name with a wrong binder ends the
/// handshake with an alert. The ticket is gone, as a ticket that served is, and nothing new is
/// stored, so its client makes a full handshake. The control offers the same ticket with no
/// server name: rustls refuses it for the name before the binder and goes on to a full
/// handshake, and the ticket is gone too.
#[tokio::test]
async fn a_hello_with_a_wrong_binder_stores_nothing() {
    for name in [Some("example.test"), None] {
        let (certified, root) = another_certified();
        let served = crate::tls::server_config(certified, crate::tls::ClientOffer::Off).unwrap();
        let mut roots = rustls::RootCertStore::empty();
        roots.add(root).unwrap();
        // The suite of the hand-written hello, so rustls reaches the binder of its ticket.
        let client = client_of_suite(
            &Arc::new(roots),
            rustls::crypto::ring::cipher_suite::TLS13_AES_128_GCM_SHA256,
            Arc::new(ClientSessionMemoryCache::new(256)),
        );
        let sessions = Arc::clone(served.sessions());
        assert_eq!(connect(&served, &client), HandshakeKind::Full);
        let ticket = sessions.locked().keys.keys().next().copied().unwrap();
        let (config, view) = served.handshake(stranger());
        let mut server = ServerConnection::new(config).unwrap();
        view.mark(&mut server);
        let flood = hello_offering(&[ticket.to_vec()], name);
        let mut rest = &flood[..];
        server.read_tls(&mut rest).unwrap();
        let processed = server.process_new_packets();
        assert_eq!(processed.is_err(), name.is_some(), "{name:?}");
        assert_eq!(sessions.locked().len(), 0, "{name:?}");
        assert_eq!(connect(&served, &client), HandshakeKind::Full, "{name:?}");
    }
}

/// A key of another length is refused while another thread holds the lock, and a key of the
/// right length waits for it (the control).
#[test]
fn a_key_of_another_length_is_refused_without_the_lock() {
    let sessions = Arc::new(Sessions::new("tls", crate::tls::ClientOffer::Off));
    let held = sessions.locked();
    let (refused, refusal) = std::sync::mpsc::channel();
    let other = Arc::clone(&sessions);
    std::thread::spawn(move || {
        let _ = refused.send(
            view(&other).take(&[1; 60000]).is_none()
                && view(&other).get(&[1; KEY_LENGTH - 1]).is_none()
                && !view(&other).put(vec![1; KEY_LENGTH + 1], vec![1]),
        );
    });
    let (looked, lookup) = std::sync::mpsc::channel();
    let other = Arc::clone(&sessions);
    std::thread::spawn(move || {
        let _ = looked.send(view(&other).take(&key(1)).is_none());
    });
    assert_eq!(
        refusal.recv_timeout(Duration::from_secs(10)),
        Ok(true),
        "a refused key waited for the lock"
    );
    assert!(
        lookup.recv_timeout(Duration::from_millis(200)).is_err(),
        "the control: a key of 32 octets did not wait for the lock"
    );
    drop(held);
    assert_eq!(lookup.recv_timeout(Duration::from_secs(10)), Ok(true));
}

/// A resumed session takes no early data, on DoT and on DoH. The control is the same
/// configuration with early data allowed: its ticket lets the client write early, and the server
/// takes it. The listener's own tickets do not let a client write early at all, and the handshake
/// does not accept any.
#[tokio::test]
async fn a_resumed_session_takes_no_early_data() {
    for (listener, build, alpn) in listeners() {
        for allowed in [1024, 0] {
            let (certified, root) = another_certified();
            let mut config = build(certified);
            // The listener's own value stays as the builder made it; the control raises it.
            if allowed > 0 {
                config.template_mut().max_early_data_size = allowed;
            }
            let served = config;
            let mut client =
                (*client_of_versions(root, &[alpn], &[&rustls::version::TLS13])).clone();
            client.enable_early_data = true;
            let client = Arc::new(client);
            assert_eq!(connect(&served, &client), HandshakeKind::Full);

            let (config, view) = served.handshake(stranger());
            let mut server = ServerConnection::new(config).unwrap();
            view.mark(&mut server);
            let mut resuming = ClientConnection::new(Arc::clone(&client), server_name()).unwrap();
            let wrote = resuming
                .early_data()
                .map(|mut early| std::io::Write::write(&mut early, b"early").unwrap());
            while carry(&mut resuming, &mut server) | carry(&mut server, &mut resuming) {}
            let case = format!("{listener}, {allowed}");
            assert_eq!(
                server.handshake_kind(),
                Some(HandshakeKind::Resumed),
                "{case}"
            );
            if allowed > 0 {
                assert_eq!(wrote, Some(5), "{case}: the control could not write early");
                assert!(
                    resuming.is_early_data_accepted(),
                    "{case}: no early data taken"
                );
            } else {
                assert_eq!(wrote, None, "{case}: the ticket let the client write early");
                assert!(!resuming.is_early_data_accepted(), "{case}");
            }
        }
    }
}

/// What each entry of `store` is, by key: its part, its address and its chain.
fn shadow(store: &Store) -> Vec<(Key, (Part, IpAddr, Moment))> {
    store
        .entries
        .values()
        .map(|entry| (entry.key, (entry.part, entry.address, entry.chain)))
        .collect()
}

/// Check what one call that brought in an entry of `address` dropped, against `evicted`: the fresh
/// entries of `before` that are gone, other than `kept`, by part, equal the counts by reason, and
/// an eviction for the address or the prefix took an entry of it, a resumed one only where it held
/// no new one.
fn check_drops(
    before: &[(Key, (Part, IpAddr, Moment))],
    store: &Store,
    evicted: Evicted,
    (address, kept, now): (IpAddr, Key, Moment),
    step: u64,
) {
    let gone: Vec<(Part, IpAddr)> = before
        .iter()
        .filter(|(key, (_, _, chain))| {
            *key != kept && !store.keys.contains_key(key) && chain.age_at(now) < LIFETIME
        })
        .map(|(_, (part, owner, _))| (*part, *owner))
        .collect();
    let of = |part: Part| {
        gone.iter()
            .filter(|(gone_part, _)| *gone_part == part)
            .count()
    };
    let new =
        evicted.of(Reason::Address) + evicted.of(Reason::Prefix) + evicted.of(Reason::CapacityNew);
    let resumed = evicted.of(Reason::AddressResumed)
        + evicted.of(Reason::PrefixResumed)
        + evicted.of(Reason::CapacityResumed);
    assert_eq!(of(Part::New) as u64, new, "step {step}: new ones gone");
    assert_eq!(
        of(Part::Resumed) as u64,
        resumed,
        "step {step}: resumed ones gone"
    );
    let fresh_new = |inside: &dyn Fn(IpAddr) -> bool| {
        before.iter().any(|(key, (part, owner, chain))| {
            *key != kept && *part == Part::New && inside(*owner) && chain.age_at(now) < LIFETIME
        })
    };
    let same_address = |owner: IpAddr| owner == address;
    let same_prefix = |owner: IpAddr| prefix_of(owner) == prefix_of(address);
    for (reason, part, inside) in [
        (
            Reason::Address,
            Part::New,
            &same_address as &dyn Fn(IpAddr) -> bool,
        ),
        (Reason::AddressResumed, Part::Resumed, &same_address),
        (Reason::Prefix, Part::New, &same_prefix),
        (Reason::PrefixResumed, Part::Resumed, &same_prefix),
    ] {
        if evicted.of(reason) == 0 {
            continue;
        }
        assert!(
            gone.iter()
                .any(|(gone_part, owner)| *gone_part == part && inside(*owner)),
            "step {step}: {reason:?} took no entry of its own"
        );
        if part == Part::Resumed {
            assert!(
                !fresh_new(inside),
                "step {step}: {reason:?} while a new one was there"
            );
        }
    }
}

/// Over a seeded run of puts from 30 addresses in three prefixes, reads, takes, moves of chains,
/// parts and addresses, and steps of the clock, on a store of 600 with 800 keys: a value comes
/// back only under its own key, as the last one put there and not taken, and under 12 hours
/// after its chain began; a put is read back at once; what a put or a move drops matches its
/// counts by reason and the part rules of an address and a prefix; a put whose chain ended
/// changes nothing but the expiry, also where the store, the address or the key was full; and
/// after every step each index agrees with the entries and every bound holds, of the store, of an
/// address and of a prefix.
#[test]
fn a_drawn_run_of_the_store_keeps_its_bounds() {
    let mut draw = 0x9e37_79b9_7f4a_7c15_u64;
    let mut below = |bound: u64| {
        draw ^= draw << 13;
        draw ^= draw >> 7;
        draw ^= draw << 17;
        (draw >> 11) % bound
    };
    let key_of = |mark: u64| {
        let mut key = [0; KEY_LENGTH];
        key[..8].copy_from_slice(&mark.to_be_bytes());
        key
    };
    // How often each reason came up, so the run is known to reach each rule.
    let mut seen = [0_u64; Reason::ALL.len()];
    // How often a put of an ended chain met a full store, a full address and a key that held a
    // fresh entry, and how many such puts came at all.
    let mut ended = [0_u64; 4];
    let mut beside = 0x2545_f491_4f6c_dd1d_u64;
    let mut aside = |bound: u64| {
        beside ^= beside << 13;
        beside ^= beside >> 7;
        beside ^= beside << 17;
        (beside >> 11) % bound
    };
    // Three profiles: the size of the store, how many of four puts end resumed, and whether one
    // busy address sends a third of the puts. Each reaches other rules.
    for (capacity, resumed, busy, steps) in [
        (400, 2, true, 3_000_u64),
        (260, 2, true, 3_000),
        (300, 4, true, 3_000),
        (300, 4, false, 6_000),
    ] {
        let mut now = start() + LIFETIME;
        let mut store = Store::new(capacity);
        // The value last put under each mark, and the chain the test last gave it.
        let mut last: HashMap<u64, (Vec<u8>, Moment)> = HashMap::new();
        for step in 0..steps {
            let mark = below(800);
            if aside(5) == 0 {
                // A put of a chain that ended during its handshake, beside the drawn step, from a
                // draw of its own, so the steps of the run stay the ones they were. It changes
                // nothing but the expiry that every call runs first.
                let chain = now - LIFETIME - Duration::from_secs(aside(3600));
                let address = IpAddr::V4(Ipv4Addr::new(198, 51, 0, 1 + aside(3) as u8));
                let fresh: Vec<_> = shadow(&store)
                    .into_iter()
                    .filter(|(_, (_, _, chain))| chain.age_at(now) < LIFETIME)
                    .collect();
                let full = fresh.len() == store.capacity;
                let owned = fresh.iter().filter(|(_, (_, owner, _))| *owner == address);
                let at_limit = owned.count() == PER_ADDRESS;
                let held = fresh.iter().any(|(key, _)| *key == key_of(mark));
                let put = Put {
                    key: key_of(mark),
                    value: vec![0].into(),
                    chain,
                    marker: 0,
                    address,
                };
                assert_eq!(
                    store.put(now, put),
                    None,
                    "step {step}: an ended put stored"
                );
                let mut after = shadow(&store);
                let mut fresh = fresh;
                after.sort_by_key(|entry| entry.0);
                fresh.sort_by_key(|entry| entry.0);
                assert_eq!(after, fresh, "step {step}: an ended put changed the store");
                for (count, came) in ended.iter_mut().zip([true, full, at_limit, held]) {
                    *count += u64::from(came);
                }
            }
            let found = match below(6) {
                0 | 1 => {
                    let chain = now - Duration::from_secs(below(3600));
                    // A third of the puts come from one busy address, so its limit comes up.
                    let address = if busy && below(3) == 0 {
                        IpAddr::V4(Ipv4Addr::new(198, 51, 0, 1))
                    } else {
                        let prefix = u8::from(below(3) == 0);
                        IpAddr::V4(Ipv4Addr::new(198, 51, prefix, 2 + below(10) as u8))
                    };
                    let mut value = mark.to_be_bytes().to_vec();
                    value.extend_from_slice(&step.to_be_bytes());
                    let put = Put {
                        key: key_of(mark),
                        value: value.clone().into(),
                        chain,
                        marker: 0,
                        address,
                    };
                    let before = shadow(&store);
                    let (serial, evicted) = store.put(now, put).expect("a fresh chain");
                    check_drops(&before, &store, evicted, (address, key_of(mark), now), step);
                    for reason in Reason::ALL {
                        seen[reason.index()] += evicted.of(reason);
                    }
                    assert_eq!(
                        store
                            .get(now, &key_of(mark))
                            .map(|(value, _)| value)
                            .as_ref(),
                        Some(&value),
                        "step {step}"
                    );
                    last.insert(mark, (value.clone(), chain));
                    // A settle into a chain no later than the put, as a finish does, or a promotion
                    // from another address, as a TLS 1.2 resumption does.
                    match below(4) {
                        1 => {
                            let to = IpAddr::V4(Ipv4Addr::new(198, 51, 0, below(30) as u8));
                            let before = shadow(&store);
                            let evicted = store.promote(now, serial, to);
                            check_drops(&before, &store, evicted, (to, key_of(mark), now), step);
                        }
                        turn if turn < resumed => {
                            let moved = now - Duration::from_secs(below(LIFETIME.as_secs()));
                            store.settle(serial, moved, Part::Resumed);
                            last.insert(mark, (value, moved));
                        }
                        _ => {}
                    }
                    None
                }
                2 => store
                    .get(now, &key_of(mark))
                    .map(|(value, serial)| (value, store.entries[&serial].chain)),
                3 => {
                    let taken = store.take(now, &key_of(mark));
                    if let Some(taken) = &taken {
                        assert_eq!(
                            last.get(&mark).map(|(value, _)| value),
                            Some(&taken.value),
                            "step {step}: not the last value"
                        );
                    }
                    last.remove(&mark);
                    None
                }
                _ => {
                    now = now + Duration::from_secs(below(60));
                    None
                }
            };
            if let Some((value, chain)) = found {
                assert_eq!(
                    value[..8],
                    mark.to_be_bytes(),
                    "step {step}: under another key"
                );
                let (expected, expected_chain) = &last[&mark];
                assert_eq!(expected, &value, "step {step}: not the last value");
                assert_eq!(*expected_chain, chain, "step {step}: not its chain");
                assert!(chain.age_at(now) < LIFETIME, "step {step}: a stale value");
            }
            store.check();
        }
    }
    assert!(
        seen.iter().all(|&count| count > 0),
        "a reason never came up: {seen:?}"
    );
    assert!(
        ended.iter().all(|&count| count > 0),
        "an ended put never met a full store, address or key: {ended:?}"
    );
}

/// The memory of eight stores of 4096 sessions, from the resident size of the process, a store at
/// a time, printed rather than held. Each case runs in a process of its own, because a freed store
/// stays in the resident size.
fn measure_the_memory(case: &str, build: fn(&mut Store, Moment)) {
    fn resident() -> usize {
        let statm = std::fs::read_to_string("/proc/self/statm").unwrap();
        let pages: usize = statm.split_whitespace().nth(1).unwrap().parse().unwrap();
        pages * 4096
    }
    let before = resident();
    let stores: Vec<Store> = (0..8)
        .map(|_| {
            let mut store = Store::new(CAPACITY);
            build(&mut store, start());
            assert_eq!(store.entries.len(), CAPACITY);
            store
        })
        .collect();
    let after = resident();
    println!(
        "{case}: {:.2} MB a store of {CAPACITY} sessions",
        (after - before) as f64 / 8.0 / 1e6
    );
    drop(stores);
}

/// Put a session of `size` octets numbered `n` from `address`, half of them resumed.
fn put_sized(store: &mut Store, at: Moment, n: u32, size: usize, address: IpAddr) -> u64 {
    let put = Put {
        key: numbered(n),
        value: vec![7; size].into(),
        chain: at,
        marker: 0,
        address,
    };
    let serial = store.put(at, put).expect("a fresh chain").0;
    if n.is_multiple_of(2) {
        store.promote(at, serial, address);
    }
    serial
}

/// The worst case: each session holds 512 octets and has an address and a prefix of its own, and
/// the lists of 3840 of those addresses and prefixes once held 32 and 256 sessions. Run with
/// `cargo test --release -p server --lib measure_the_memory_of_the_worst_store -- --ignored
/// --nocapture`.
#[test]
#[ignore = "a measurement, not a check"]
fn measure_the_memory_of_the_worst_store() {
    measure_the_memory("worst", |store, at| {
        let mut n = 0;
        for prefix in 0..3840_u32 {
            // Fill the prefix to 256 from eight addresses, then take all but the first.
            let first = n;
            for host in 0..256_u32 {
                let address = IpAddr::V4(Ipv4Addr::from(0x0c00_0000 | (prefix << 8) | (host / 32)));
                put_sized(store, at, n, VALUE_MAX, address);
                n += 1;
            }
            for taken in first + 1..n {
                assert!(store.take(at, &numbered(taken)).is_some());
            }
        }
        for rest in 0..256_u32 {
            put_sized(store, at, n, VALUE_MAX, spread(rest));
            n += 1;
        }
    });
}

/// The worst case of a store of a listener that asks for client certificates, as
/// [`measure_the_memory_of_the_worst_store`] builds it, with the session of a real handshake in
/// each entry: the length and the capacity of the `Vec` that rustls handed the store, for a client
/// leaf whose session comes close to the bound of 2,560 octets. It prints the octets of the values,
/// the capacity that rustls handed in, and the resident size of the stores with every index, apart.
/// The store keeps each value at its own length, so the resident size follows the octets.
/// Run with `cargo test --release -p server --lib measure_the_memory_of_the_worst_certified_store
/// -- --ignored --nocapture`.
#[test]
#[ignore = "a measurement, not a check"]
fn measure_the_memory_of_the_worst_certified_store() {
    let (length, capacity) = certified_value();
    println!("a value of {length} octets in a Vec of {capacity}");
    println!(
        "values: {:.2} MB of octets, handed in {:.2} MB of capacity, in a store of {CAPACITY}",
        (CAPACITY * length) as f64 / 1e6,
        (CAPACITY * capacity) as f64 / 1e6
    );
    CERTIFIED.store(length << 16 | capacity, Ordering::SeqCst);
    measure_the_memory("worst-certified", |store, at| {
        let mut n = 0;
        for prefix in 0..3840_u32 {
            let first = n;
            for host in 0..256_u32 {
                let address = IpAddr::V4(Ipv4Addr::from(0x0c00_0000 | (prefix << 8) | (host / 32)));
                put_certified(store, at, n, address);
                n += 1;
            }
            for taken in first + 1..n {
                assert!(store.take(at, &numbered(taken)).is_some());
            }
        }
        for rest in 0..256_u32 {
            put_certified(store, at, n, spread(rest));
            n += 1;
        }
    });
}

/// The length and the capacity of the value of [`certified_value`], packed, for a builder that
/// takes no argument.
static CERTIFIED: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// Put a session numbered `n` from `address` with the length and the capacity of
/// [`CERTIFIED`], half of them resumed.
fn put_certified(store: &mut Store, at: Moment, n: u32, address: IpAddr) -> u64 {
    let packed = CERTIFIED.load(Ordering::SeqCst);
    let mut value = Vec::with_capacity(packed & 0xffff);
    value.resize(packed >> 16, 7);
    let serial = store
        .put(
            at,
            Put {
                key: numbered(n),
                value: value.into(),
                chain: at,
                marker: 0,
                address,
            },
        )
        .expect("a fresh chain")
        .0;
    if n.is_multiple_of(2) {
        store.promote(at, serial, address);
    }
    serial
}

/// The length and the capacity of the session value that rustls hands the store of a DoT
/// listener that asks for client certificates, for the largest client leaf whose session the store
/// keeps, found by trying leaves of growing size.
fn certified_value() -> (usize, usize) {
    /// A store that records what rustls hands it, and keeps nothing.
    #[derive(Debug, Default)]
    struct Seen(std::sync::Mutex<Vec<(usize, usize)>>);
    impl StoresServerSessions for Seen {
        fn put(&self, _: Vec<u8>, value: Vec<u8>) -> bool {
            self.0.lock().unwrap().push((value.len(), value.capacity()));
            false
        }
        fn get(&self, _: &[u8]) -> Option<Vec<u8>> {
            None
        }
        fn take(&self, _: &[u8]) -> Option<Vec<u8>> {
            None
        }
        fn can_cache(&self) -> bool {
            true
        }
    }
    let (certified, root) = another_certified();
    let mut served = crate::tls::server_config(certified, crate::tls::ClientOffer::On).unwrap();
    let mut best = (0, 0);
    for extension in (1000..2600).step_by(25) {
        let seen = Arc::new(Seen::default());
        served.template_mut().session_storage = Arc::clone(&seen) as _;
        let identity = crate::testing::Identity::made(|params| {
            params.custom_extensions = vec![rcgen::CustomExtension::from_oid_content(
                &[1, 3, 6, 1, 4, 1, 32473, 4],
                vec![0x04; extension],
            )];
        });
        let resolver = crate::testing::Showing::new(Some(identity.certified()));
        let tickets = crate::testing::Tickets::new();
        let client = crate::testing::client_showing(
            root.clone(),
            &[b"dot"],
            &[&rustls::version::TLS13],
            &resolver,
            &tickets,
        );
        let mut server = ServerConnection::new(Arc::new(served.template_mut().clone())).unwrap();
        let mut client = ClientConnection::new(client, server_name()).unwrap();
        while carry(&mut client, &mut server) | carry(&mut server, &mut client) {}
        let found = seen.0.lock().unwrap().first().copied().unwrap();
        if found.0 > VALUE_MAX_CERTIFIED {
            break;
        }
        best = found;
    }
    assert!(
        best.0 > VALUE_MAX_CERTIFIED - 100,
        "no leaf came close: {best:?}"
    );
    best
}

/// A usual case: 200 octets a session, from 256 addresses in 16 prefixes, 16 sessions an
/// address.
#[test]
#[ignore = "a measurement, not a check"]
fn measure_the_memory_of_a_usual_store() {
    measure_the_memory("usual", |store, at| {
        for n in 0..u32::try_from(CAPACITY).unwrap() {
            let host = u8::try_from(n / 16 % 16).unwrap();
            let address = IpAddr::V4(Ipv4Addr::new(10, u8::try_from(n % 16).unwrap(), 0, host));
            put_sized(store, at, n, 200, address);
        }
    });
}

/// What a flood costs, what the lock costs and what an expiry costs, printed rather than held,
/// because the numbers belong to the machine. Run with
/// `cargo test --release -p server --lib measure_the_store -- --ignored --nocapture`.
///
/// 1. Full handshakes on one thread, the client side included: the first 4096 fill the store, and
///    the next 1000 each push out the oldest entry.
/// 2. A store filled to 4096, and eight threads that each put 100000 keys of their own, so every
///    put pushes out an entry.
/// 3. A store of 4096 entries that all end at once, and the one call that drops them, 20 times.
#[test]
#[ignore = "a measurement, not a check"]
fn measure_the_store() {
    let (certified, root) = another_certified();
    let served = crate::tls::server_config(certified, crate::tls::ClientOffer::Off).unwrap();
    let sessions = Arc::clone(served.sessions());
    let client = || client_of_versions(root.clone(), &[b"dot"], &[&rustls::version::TLS13]);
    let started = std::time::Instant::now();
    for _ in 0..CAPACITY {
        assert_eq!(connect(&served, &client()), HandshakeKind::Full);
    }
    let filling = started.elapsed();
    assert_eq!(sessions.locked().len(), CAPACITY);
    let started = std::time::Instant::now();
    for _ in 0..1000 {
        assert_eq!(connect(&served, &client()), HandshakeKind::Full);
    }
    let evicting = started.elapsed();
    println!(
        "handshakes: {CAPACITY} that fill the store in {:.2} s ({:.0} a second), 1000 that each evict in {:.2} s ({:.0} a second)",
        filling.as_secs_f64(),
        CAPACITY as f64 / filling.as_secs_f64(),
        evicting.as_secs_f64(),
        1000.0 / evicting.as_secs_f64()
    );

    // Each thread puts from addresses of their own, so every put pushes out an entry of a full
    // store, or from one address of its own, so every put pushes out one of that address.
    for spread in [true, false] {
        let sessions = Arc::new(Sessions::new("tls", crate::tls::ClientOffer::Off));
        for turn in 0..u32::try_from(CAPACITY).unwrap() {
            let mut id = vec![255; KEY_LENGTH];
            id[..4].copy_from_slice(&turn.to_be_bytes());
            assert!(view(&sessions).put(id, vec![0; 200]));
        }
        let per_thread = 100_000_u32;
        let started = std::time::Instant::now();
        let threads: Vec<_> = (0..8_u8)
            .map(|thread| {
                let sessions = Arc::clone(&sessions);
                std::thread::spawn(move || {
                    let own = format!("192.0.2.{thread}");
                    for turn in 0..per_thread {
                        let mut id = vec![thread; KEY_LENGTH];
                        id[..4].copy_from_slice(&turn.to_be_bytes());
                        let view = if spread {
                            view(&sessions)
                        } else {
                            view_of(&sessions, &own)
                        };
                        view.put(id, vec![0; 200]);
                    }
                })
            })
            .collect();
        for thread in threads {
            thread.join().unwrap();
        }
        let elapsed = started.elapsed().as_secs_f64();
        let puts = 8.0 * f64::from(per_thread);
        println!(
            "evicting puts, {}: {:.0} a second over 8 threads, {:.2} us each",
            if spread { "store full" } else { "address full" },
            puts / elapsed,
            elapsed * 1e6 / puts
        );
    }

    let mut expiries = Vec::new();
    for _ in 0..20 {
        let at = start();
        let mut store = Store::new(CAPACITY);
        for turn in 0..u32::try_from(CAPACITY).unwrap() {
            let mut id = [0; KEY_LENGTH];
            id[..4].copy_from_slice(&turn.to_be_bytes());
            let put = Put {
                key: id,
                value: vec![0; 200].into(),
                chain: at,
                marker: 0,
                address: stranger(),
            };
            store.put(at, put).expect("a fresh chain");
        }
        let started = std::time::Instant::now();
        assert_eq!(read(&mut store, at + LIFETIME, 1), None);
        expiries.push(started.elapsed());
        assert_eq!(store.len(), 0);
    }
    expiries.sort();
    println!(
        "expiry of {CAPACITY} entries in one call: median {:.0} us, slowest {:.0} us",
        expiries[10].as_secs_f64() * 1e6,
        expiries[19].as_secs_f64() * 1e6
    );
}
