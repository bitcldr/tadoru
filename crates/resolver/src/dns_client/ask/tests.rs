//! The tests of `ask`, the one entry of the DNS client: which attempt each transport gets, and the
//! deadline of each, on a clock that only the test moves where time counts.

use std::net::SocketAddr;
use std::time::Duration;

use rustls::RootCertStore;
use tadoru_core::{AttemptTime, ClientTarget, Transport};
use tokio::time::Instant;

use super::*;
use crate::SocketBudget;
use crate::TlsClients;
use crate::dns_client::tcp::tests::{Untouched, ended, spin, tcp_query_to};
use crate::dns_client::udp::tests::{Silent, query_to, soon, watchdog};
use crate::dns_client::{Attempt, AttemptOutcome, ClientServer, Timeout};

const NAME: &str = "dns.example.test";

/// A query to `address` over the transport of `scheme`, with `NAME` as the name of the certificate.
fn encrypted(scheme: &str, address: SocketAddr) -> ClientQuery {
    let path = match scheme {
        "https" => "/dns-query",
        _ => "",
    };
    let text = format!(
        "{scheme}://{NAME}:{}{path} ({})",
        address.port(),
        address.ip()
    );
    let target = ClientTarget::parse(&text, None).unwrap();
    ClientQuery {
        server: ClientServer::pinned(&target, address.ip()).unwrap(),
        ..query_to(address)
    }
}

/// Transports with TLS clients that trust no root, so a handshake never ends well.
fn transports() -> Transports {
    Transports::new(SocketBudget::new(8))
        .with_tls(&TlsClients::new(RootCertStore::empty()).unwrap())
}

/// Each transport gets its own attempt, one each: a past deadline gives each a timeout with no
/// time left, on its own transport. Without TLS clients, DoT, DoH and DoQ each say that the machine
/// has no trust store, and the plain transports do not need one.
#[test]
fn each_transport_gets_its_attempt() {
    watchdog(10, false, || async {
        // The transports over UDP ask a socket that counts its datagrams, and those over TCP a
        // listener that counts its connections (review DH10-A-005).
        let silent = Silent::bind();
        let untouched = Untouched::bind();
        let (udp, tcp) = (silent.address(), untouched.address());
        let cases = [
            (query_to(udp), Transport::Udp),
            (tcp_query_to(tcp), Transport::Tcp),
            (encrypted("tls", tcp), Transport::Tls),
            (encrypted("https", tcp), Transport::Https),
            (encrypted("quic", udp), Transport::Quic),
        ];
        let lingering = Lingering::default();
        for (query, transport) in &cases {
            let reply = ask(
                query,
                Gate::Local,
                &transports(),
                &lingering,
                Instant::now(),
            )
            .await;
            let attempts: Vec<&Attempt> = reply.attempts().collect();
            assert_eq!(attempts.len(), 1, "{transport:?}");
            assert_eq!(attempts[0].transport(), *transport);
            assert_eq!(
                reply.outcome(),
                &AttemptOutcome::Timeout(Timeout::NoTimeLeft),
                "{transport:?}"
            );
        }
        let bare = Transports::new(SocketBudget::new(8));
        for (query, transport) in &cases[2..] {
            let reply = ask(query, Gate::Local, &bare, &lingering, soon(3000)).await;
            let attempts: Vec<&Attempt> = reply.attempts().collect();
            assert_eq!(attempts[0].transport(), *transport);
            assert!(
                matches!(reply.outcome(), AttemptOutcome::Tls(reason) if reason.contains("trust store")),
                "{transport:?}: {:?}",
                reply.outcome()
            );
        }
        assert_eq!(silent.queued(), 0, "no datagram left");
        assert_eq!(untouched.connections(), 0, "no connection came");
    });
}

/// An encrypted attempt ends at the smaller of its `attempt_time` and the deadline of the query: a
/// server that takes the connection and says nothing, with an attempt time of 300 ms, ends the
/// attempt at 200 ms where the deadline is 200 ms, and at 300 ms where the deadline is 500 ms.
#[test]
fn an_encrypted_attempt_ends_at_its_time_or_at_the_deadline() {
    watchdog(10, true, || async {
        let _spinner = spin();
        for (deadline, end) in [(200, 200), (500, 300)] {
            let untouched = Untouched::bind();
            let query = ClientQuery {
                attempt_time: AttemptTime::new(Duration::from_millis(300)).unwrap(),
                ..encrypted("tls", untouched.address())
            };
            let lingering = Lingering::default();
            let until = Instant::now() + Duration::from_millis(deadline);
            let asking = tokio::spawn(async move {
                ask(&query, Gate::Local, &transports(), &lingering, until).await
            });
            for _ in 0..200 {
                tokio::task::yield_now().await;
            }
            tokio::time::advance(Duration::from_millis(end - 1)).await;
            assert!(!ended(&asking).await, "{deadline}: still waits");
            tokio::time::advance(Duration::from_millis(1)).await;
            let reply = asking.await.unwrap();
            assert_eq!(reply.outcome(), &AttemptOutcome::Timeout(Timeout::Silent));
            let attempt = reply.attempts().next().unwrap();
            assert_eq!(attempt.elapsed(), Duration::from_millis(end), "{deadline}");
        }
    });
}

/// A plain server keeps the rule of [`ask_plain`]: the UDP attempt ends at its own time of 300 ms,
/// not at the deadline of 1 s.
#[test]
fn a_plain_attempt_ends_at_its_own_time() {
    watchdog(10, true, || async {
        let _spinner = spin();
        let silent = Silent::bind();
        let query = ClientQuery {
            attempt_time: AttemptTime::new(Duration::from_millis(300)).unwrap(),
            ..query_to(silent.address())
        };
        let lingering = Lingering::default();
        let until = Instant::now() + Duration::from_secs(1);
        let asking = tokio::spawn(async move {
            ask(&query, Gate::Local, &transports(), &lingering, until).await
        });
        for _ in 0..200 {
            tokio::task::yield_now().await;
        }
        tokio::time::advance(Duration::from_millis(300)).await;
        let reply = asking.await.unwrap();
        assert_eq!(reply.outcome(), &AttemptOutcome::Timeout(Timeout::Silent));
        assert_eq!(
            reply.attempts().next().unwrap().elapsed(),
            Duration::from_millis(300)
        );
    });
}

/// `ask` gives the register of the query to the attempt over DoQ: while the attempt waits on a
/// server that does not speak QUIC, the register holds its socket open.
#[test]
fn ask_over_doq_registers_its_socket() {
    watchdog(10, true, || async {
        let _spinner = spin();
        let silent = Silent::bind();
        let query = encrypted("quic", silent.address());
        let lingering = Lingering::default();
        let holding = lingering.clone();
        let until = Instant::now() + Duration::from_millis(300);
        let asking =
            tokio::spawn(
                async move { ask(&query, Gate::Local, &transports(), &holding, until).await },
            );
        for _ in 0..200 {
            tokio::task::yield_now().await;
        }
        assert!(silent.queued() > 0, "the Initial packets came");
        assert!(
            tokio::time::timeout(Duration::ZERO, lingering.closed())
                .await
                .is_err(),
            "the register holds the socket of the attempt"
        );
        tokio::time::advance(Duration::from_millis(300)).await;
        let reply = asking.await.unwrap();
        assert_eq!(reply.outcome(), &AttemptOutcome::Timeout(Timeout::Silent));
        assert_eq!(
            reply.attempts().next().unwrap().transport(),
            Transport::Quic
        );
    });
}
