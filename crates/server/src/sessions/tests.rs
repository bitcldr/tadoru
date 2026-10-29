use super::*;
use std::sync::Arc;

use rustls::server::StoresServerSessions;
use rustls::{ClientConfig, ClientConnection, HandshakeKind, ServerConfig, ServerConnection};

use crate::testing::{Tally, another_certified, client_of_versions, server_name};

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

/// A builder of the configuration of a listener.
type Build = fn(rustls::sign::CertifiedKey) -> ServerConfig;

/// The two builders of a store of sessions, with the ALPN a client of each offers.
fn listeners() -> [(&'static str, Build, &'static [u8]); 2] {
    [
        ("dot", |key| crate::tls::server_config(key).unwrap(), b"dot"),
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
) -> (Arc<ServerConfig>, Arc<ClientConfig>) {
    let (certified, root) = another_certified();
    (
        Arc::new(build(certified)),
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

/// One connection, in memory and on this thread, so the store reads the clock of the test. It
/// runs until neither side has more to send, so a TLS 1.3 ticket reaches the client. What kind
/// of handshake the server made.
fn connect(served: &Arc<ServerConfig>, client: &Arc<ClientConfig>) -> HandshakeKind {
    let mut server = ServerConnection::new(Arc::clone(served)).unwrap();
    let mut client = ClientConnection::new(Arc::clone(client), server_name()).unwrap();
    while carry(&mut client, &mut server) | carry(&mut server, &mut client) {}
    assert!(!server.is_handshaking() && !client.is_handshaking());
    server.handshake_kind().unwrap()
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
fn answer(served: &Arc<ServerConfig>, hello: &[u8]) -> HandshakeKind {
    let mut server = ServerConnection::new(Arc::clone(served)).unwrap();
    let mut rest = hello;
    while !rest.is_empty() {
        server.read_tls(&mut rest).unwrap();
        server.process_new_packets().unwrap();
    }
    server.handshake_kind().unwrap()
}

/// A TLS 1.2 session resumes for 12 hours from its full handshake and not after, on DoT and on
/// DoH. A resumption inside the 12 hours does not move the end. Before ADR-175, a resumption
/// renewed the ticket with the same master secret, and the third connection resumed.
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

/// A TLS 1.3 ticket resumes for 12 hours from the handshake that issued it and not after.
#[tokio::test(start_paused = true)]
async fn a_tls13_ticket_resumes_inside_12_hours_and_not_past_them() {
    for (listener, build, alpn) in listeners() {
        // Two servers, each with a client of its own: one for the control and one past the bound.
        let (served, inside) = pair(build, alpn, &rustls::version::TLS13);
        let (served_past, past) = pair(build, alpn, &rustls::version::TLS13);
        assert_eq!(connect(&served, &inside), HandshakeKind::Full, "{listener}");
        assert_eq!(
            connect(&served_past, &past),
            HandshakeKind::Full,
            "{listener}"
        );
        tokio::time::advance(LIFETIME - Duration::from_secs(1)).await;
        assert_eq!(
            connect(&served, &inside),
            HandshakeKind::Resumed,
            "{listener}: the control, a second inside the bound"
        );
        tokio::time::advance(Duration::from_secs(2)).await;
        // `inside` holds the ticket of its resumption, a second old. `past` holds the ticket of
        // its full handshake, 12 hours and a second old.
        assert_eq!(
            connect(&served_past, &past),
            HandshakeKind::Full,
            "{listener}: a ticket past its 12 hours resumed"
        );
        assert_eq!(
            connect(&served, &inside),
            HandshakeKind::Resumed,
            "{listener}"
        );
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
        let sessions = Arc::new(Sessions::new("tls"));
        let mut config = crate::tls::server_config(certified).unwrap();
        config.session_storage = Arc::clone(&sessions) as Arc<dyn StoresServerSessions>;
        let served = Arc::new(config);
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
        let sessions = Arc::new(Sessions::new("tls"));
        let mut config = crate::tls::server_config(certified).unwrap();
        config.session_storage = Arc::clone(&sessions) as Arc<dyn StoresServerSessions>;
        let served = Arc::new(config);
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
            assert!(sessions.put(id, vec![0; 200]));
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
