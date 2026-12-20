//! No octet of a query in clear text leaves a link, whatever ends it. A relay in front of the fake
//! records every octet that the client sends, and reads it as a stream of records of TLS.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use dns_proto::Rcode;
use rustls::RootCertStore;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use super::exchange::{LIMITS, answer, apex, coded, soa, until, whole};
use super::fake::{Authority, Clients, Fake, Reply, Setup, TLS12, self_signed};
use super::{NAME, zone_policy};
use crate::UpstreamClient;
use crate::xot::{SharedGate, XotAsk, XotClients, ZoneTls};

/// The apex of the zone in the form of the wire, which a query in clear text holds.
const APEX_WIRE: &[u8] = b"\x03lab\x07example\x00";

/// A relay to `target` that records what each client sends.
async fn relay(target: SocketAddr) -> (SocketAddr, Arc<Mutex<Vec<u8>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let sent = Arc::new(Mutex::new(Vec::new()));
    let kept = Arc::clone(&sent);
    tokio::spawn(async move {
        while let Ok((client, _)) = listener.accept().await {
            let Ok(server) = TcpStream::connect(target).await else {
                return;
            };
            let kept = Arc::clone(&kept);
            tokio::spawn(async move {
                let (mut client_read, mut client_write) = client.into_split();
                let (mut server_read, mut server_write) = server.into_split();
                let up = async {
                    let mut buffer = [0u8; 4096];
                    while let Ok(read @ 1..) = client_read.read(&mut buffer).await {
                        kept.lock().unwrap().extend_from_slice(&buffer[..read]);
                        if server_write.write_all(&buffer[..read]).await.is_err() {
                            break;
                        }
                    }
                    let _ = server_write.shutdown().await;
                };
                let down = async {
                    let _ = tokio::io::copy(&mut server_read, &mut client_write).await;
                    let _ = client_write.shutdown().await;
                };
                tokio::join!(up, down);
            });
        }
    });
    (address, sent)
}

/// Whether `octets` is a stream of records of TLS: each of a content type from 20 to 23, the
/// version 0x0303, or 0x0301 on the first record alone, with a last record that a close can cut.
fn records_only(octets: &[u8]) -> Result<(), String> {
    let mut at = 0;
    let mut first = true;
    while at < octets.len() {
        let Some(header) = octets.get(at..at + 5) else {
            return Err(format!("a cut header at {at}"));
        };
        let kind = header[0];
        let version = u16::from_be_bytes([header[1], header[2]]);
        let length = usize::from(u16::from_be_bytes([header[3], header[4]]));
        if !(20..=23).contains(&kind) {
            return Err(format!("a record of the content type {kind} at {at}"));
        }
        if version != 0x0303 && !(first && version == 0x0301) {
            return Err(format!("a record of the version {version:#06x} at {at}"));
        }
        at += 5 + length;
        first = false;
    }
    Ok(())
}

/// One way that a link can end.
#[derive(Debug, Clone, Copy)]
enum Case {
    Tls12,
    NoAlpn,
    AnotherName,
    AnotherPin,
    AnotherKey,
    ClientCertificateRefused,
    Formerr,
    Refused,
    CutStream,
    Gate,
}

/// The run of `case` through a relay, and what the client sent.
async fn sent_in(case: Case) -> Vec<u8> {
    let authority = Authority::new();
    let leaf = match case {
        Case::AnotherName => authority.issue(&["ns2.lab.test"]),
        _ => self_signed(&[NAME]),
    };
    let other = self_signed(&[NAME]);
    let shows = match case {
        Case::AnotherKey => leaf.with_key_of(&other),
        _ => leaf.certified(),
    };
    let mut setup = Setup::dot(shows);
    match case {
        Case::Tls12 => setup.versions = TLS12,
        Case::NoAlpn => setup.alpn = None,
        Case::ClientCertificateRefused => setup.clients = Clients::Required,
        _ => {}
    }
    setup.answers = Some(Arc::new(move |_, query: &[u8]| match case {
        Case::Formerr => Reply::of(vec![coded(query, Rcode::FORMERR, None)]),
        Case::Refused => Reply::of(vec![coded(query, Rcode::REFUSED, None)]),
        Case::CutStream => Reply {
            frames: vec![answer(query, vec![soa(7)])],
            raw: vec![0x00, 0x40, 0x12],
            close: true,
            ..Reply::default()
        },
        _ => Reply::of(whole(query)),
    }));
    let fake = Fake::start(setup).await;
    let (address, sent) = relay(fake.address).await;
    let entry = tadoru_core::EncryptedPrimary::parse(&format!(
        "tls://{NAME}:{} (127.0.0.1)",
        address.port()
    ))
    .unwrap();
    let (roots, pins) = match case {
        Case::AnotherName => (authority.roots(), Vec::new()),
        Case::AnotherPin => (Arc::new(RootCertStore::empty()), vec![other.pin()]),
        _ => (Arc::new(RootCertStore::empty()), vec![leaf.pin()]),
    };
    let policy = zone_policy(&entry, &pins, false);
    let clients = XotClients::new(roots);
    let mut zone = ZoneTls::new(&clients, policy.clone()).unwrap();
    let holding = Arc::new(AtomicBool::new(true));
    let held = Arc::clone(&holding);
    let gate: SharedGate = Arc::new(move || held.load(Ordering::SeqCst));
    let linked = UpstreamClient::new()
        .link(&clients, &mut zone, &policy, &entry, until(), &gate)
        .await;
    if let Ok(mut link) = linked {
        if matches!(case, Case::Gate) {
            holding.store(false, Ordering::SeqCst);
        }
        let _ = link.check_soa(&apex(), None, until()).await;
        let _ = link
            .transfer(&apex(), XotAsk::Axfr, None, LIMITS, until())
            .await;
        link.close(until()).await;
    }
    drop(fake.seen(1).await);
    sent.lock().unwrap().clone()
}

/// Whatever ends a link, every octet that the client sent is in a record of TLS, and the apex of
/// the zone in the form of the wire shows nowhere. The tests bind no port below 1024, which this
/// host refuses to a user that is not root, and the client has no path to port 53.
///
/// Break: the SOA check over a new connection of plain TCP.
#[tokio::test]
async fn no_octet_of_a_plain_query_leaves_on_any_failure() {
    let cases = [
        Case::Tls12,
        Case::NoAlpn,
        Case::AnotherName,
        Case::AnotherPin,
        Case::AnotherKey,
        Case::ClientCertificateRefused,
        Case::Formerr,
        Case::Refused,
        Case::CutStream,
        Case::Gate,
    ];
    for case in cases {
        let octets = sent_in(case).await;
        assert!(!octets.is_empty(), "{case:?}: the client sent nothing");
        if let Err(fault) = records_only(&octets) {
            panic!("{case:?}: {fault}");
        }
        assert!(
            !octets
                .windows(APEX_WIRE.len())
                .any(|window| window == APEX_WIRE),
            "{case:?}: the apex in clear text"
        );
    }
}
