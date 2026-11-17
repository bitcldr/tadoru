//! The queries of a forwarder whose route is a proxy (`11-console-parity/08-outbound-proxy.md`).

use std::time::Duration;

use dns_proto::{Class, Name, Question, RecordType};
use tadoru_core::{Proxy, ProxyKind, Route};

use super::*;
use crate::allowance::{Allowance, Budget};

fn question() -> Question<'static> {
    Question {
        name: Name::from_text("www.example.test.").unwrap(),
        qtype: RecordType::A,
        qclass: Class::IN,
    }
}

fn through(user: Option<&str>) -> Route {
    Route::Proxy {
        proxy: Proxy::new(ProxyKind::Socks5, "127.0.0.1:9".parse().unwrap()).unwrap(),
        user: user.map(str::to_owned),
    }
}

/// An upstream of each protocol at `192.0.2.1:853` on `route`, and whether its TCP opens a
/// connection for each query.
fn each_protocol(route: &Route) -> Vec<(Upstream, String)> {
    let socket: SocketAddr = "192.0.2.1:853".parse().unwrap();
    let name = rustls::pki_types::ServerName::try_from("dns.test").unwrap();
    let path = tadoru_core::UrlPath::parse("/dns-query").unwrap();
    [
        (Upstream::udp([socket]), "udp"),
        (Upstream::tcp([socket]), "tcp"),
        (Upstream::tcp_per_query([socket]), "tcp of one query"),
        (Upstream::tls(name.clone(), [socket]), "tls"),
        (
            Upstream::https(name.clone(), path.clone(), [socket]),
            "https",
        ),
        (Upstream::quic(name.clone(), [socket]), "quic"),
        (Upstream::http3(name, path, [socket]), "h3"),
    ]
    .into_iter()
    .map(|(upstream, case)| (upstream.routed_for_tests(route), String::from(case)))
    .collect()
}

/// Until the transports take a proxy, a route through one fails every protocol with `Unrouted`,
/// before anything is taken: no query of the allowance, none of the budget of the resolution, no
/// socket and no pool slot. The socket budget holds no place at all, so a socket or a pool connect
/// taken before the check fails with `no_sockets_left` instead. Break: take the allowance before
/// `direct` in `attempt` (the count is 1), or let a proxied route past `direct` (the label is
/// `no_sockets_left`).
#[tokio::test]
async fn a_proxied_route_fails_closed_before_anything_is_taken() {
    let peer = crate::dot::tests::peer(crate::dot::tests::NAME).await;
    let client = UpstreamClient::new()
        .with_max_sockets(0)
        .with_timeout(Duration::from_millis(300))
        .with_encrypted(Encrypted::new(
            &TlsClients::new(peer.roots.clone()).unwrap(),
        ));
    let budget = Budget::new(1);
    let request = Request::new(question());
    for route in [through(None), through(Some("user"))] {
        for (upstream, case) in each_protocol(&route) {
            let sends = Sends::within(Allowance::FULL).spending(&budget);
            let exchange = client
                .resolve_within(
                    &request,
                    &upstream,
                    Instant::now() + client.timeout(),
                    &sends,
                )
                .await;
            let case = format!("{case}, {route:?}");
            match &exchange.reply {
                Err(error @ UpstreamError::Unrouted { address }) => {
                    assert_eq!(address.to_string(), "192.0.2.1:853", "{case}");
                    assert_eq!(error.label(), "unrouted", "{case}");
                }
                other => panic!("{case}: {other:?}"),
            }
            assert_eq!(exchange.queries, 0, "{case}");
            assert_eq!(exchange.used.total(), 0, "{case}");
            assert_eq!(sends.count(), 0, "{case}");
            assert_eq!(budget.spent(), 0, "{case}");
        }
    }
}
