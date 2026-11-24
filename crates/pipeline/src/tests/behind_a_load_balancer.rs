use super::*;
use std::sync::atomic::Ordering;

/// The load balancer, which sends every query, and the client its header names.
const BALANCER: &str = "203.0.113.1";
const CLAIMED: &str = "192.0.2.10";

fn from_balancer() -> QueryContext {
    QueryContext {
        client: crate::tests::peer(SocketAddr::new(
            BALANCER.parse().expect("an address"),
            40000,
        )),
        ..context(Transport::Tcp)
    }
}

fn claiming(client: &str) -> QueryContext {
    from_balancer()
        .with_client_address(client.parse().expect("an address"))
        .expect("a client address")
}

fn one(text: &str) -> dns_proto::IpNet {
    dns_proto::IpNet::parse(text).expect("a range")
}

fn named(text: &str) -> Vec<u8> {
    let mut wire = Vec::new();
    Name::from_text(text).expect("a name").write(&mut wire);
    query_for(&wire, RecordType::A)
}

async fn ask(service: &DnsService, query: &[u8], ctx: QueryContext) -> (Response, Vec<u8>) {
    let mut out = Vec::new();
    let response = service.handle(query, ctx, &mut out).await;
    (response, out)
}

fn rcode(out: &[u8]) -> Rcode {
    Message::parse(out).expect("an answer").rcode()
}

/// A row behind the load balancer names the client in `client` and the load balancer in
/// `via`. A row from the load balancer itself has no relay, and with `store_clients` off
/// neither column is kept.
#[tokio::test]
async fn a_row_names_the_load_balancer_in_via() {
    let dir = tempfile::tempdir().expect("a directory");
    let telemetry = query_log(dir.path());
    let service = service()
        .with_query_log(telemetry.log.clone())
        .built_with(zoned_settings());
    let query = named("example.test");
    ask(&service, &query, claiming(CLAIMED)).await;
    let rows = wait_for_rows(&telemetry.store, 1);
    assert_eq!(rows[0].client, CLAIMED.parse().ok());
    assert_eq!(rows[0].via, BALANCER.parse().ok());

    ask(&service, &query, from_balancer()).await;
    let rows = wait_for_rows(&telemetry.store, 2);
    let direct = rows
        .iter()
        .find(|row| row.client == BALANCER.parse().ok())
        .expect("the row of the direct query");
    assert_eq!(direct.via, None, "a query with no header gained a relay");

    let running = service.settings();
    service.reload(
        2,
        Settings {
            privacy: query_log::Privacy {
                store_clients: false,
                ..query_log::Privacy::STORE_ALL
            },
            ..running.clone()
        },
    );
    ask(&service, &query, claiming(CLAIMED)).await;
    let rows = wait_for_rows(&telemetry.store, 3);
    let hidden = rows
        .iter()
        .filter(|row| row.client.is_none())
        .collect::<Vec<_>>();
    assert_eq!(hidden.len(), 1, "{rows:?}");
    assert_eq!(hidden[0].via, None, "the relay outlived store_clients");
}

/// A request on `doh.sock` names its client in the HTTP header, and its peer has no
/// address. The row names the client and no relay, and never the placeholder address
/// that stands in for the peer.
#[tokio::test]
async fn a_row_from_the_unix_socket_names_no_relay() {
    let dir = tempfile::tempdir().expect("a directory");
    let telemetry = query_log(dir.path());
    let service = service()
        .with_query_log(telemetry.log.clone())
        .built_with(zoned_settings());
    let header = service.settings().http_client_header.clone();
    let socket = QueryContext {
        client: crate::tests::peer(SocketAddr::new(std::net::Ipv4Addr::LOCALHOST.into(), 0)),
        relays: Relays::UnixSocket { header },
        ..context(Transport::Https)
    }
    .with_client_address(CLAIMED.parse().expect("an address"))
    .expect("a client address");
    let (response, _) = ask(&service, &named("example.test"), socket).await;
    assert_eq!(response, Response::Answered);
    let rows = wait_for_rows(&telemetry.store, 1);
    assert_eq!(rows[0].client, CLAIMED.parse().ok());
    assert_eq!(rows[0].via, None, "the placeholder address became a relay");
}

/// The plain access list, which a query over TCP reads, holds the client and not the load
/// balancer.
#[tokio::test]
async fn the_plain_access_list_reads_the_claimed_client() {
    let service = DnsService::new().built_with(Settings {
        recursion: allowing(vec![one("192.0.2.10/32")]),
        ..zoned_settings()
    });
    let away = named("www.example.com");
    let (_, refused) = ask(&service, &away, from_balancer()).await;
    assert_eq!(rcode(&refused), Rcode::REFUSED, "the balancer is outside");
    let (_, answered) = ask(&service, &away, claiming(CLAIMED)).await;
    assert_ne!(rcode(&answered), Rcode::REFUSED, "the client is inside");
}

/// The resolution limit counts each client behind the load balancer on its own.
#[tokio::test]
async fn the_resolution_limit_counts_the_claimed_client() {
    let (upstream, asked) = counting_upstream([203, 0, 113, 5]).await;
    let service = service().with_upstreams(vec![upstream]);
    let running = settings_of(&service);
    let service = service.built_with(Settings {
        recursion: everybody(),
        rates: tadoru_core::RateLimits::new(0, Vec::new()).with_resolutions(1, 10),
        ..running
    });
    let (_, first) = ask(&service, &named("a.example.com"), claiming(CLAIMED)).await;
    assert_eq!(rcode(&first), Rcode::NOERROR);
    let (_, second) = ask(&service, &named("b.example.com"), claiming(CLAIMED)).await;
    assert_eq!(
        rcode(&second),
        Rcode::REFUSED,
        "the client spent its budget"
    );
    assert_eq!(asked.load(Ordering::SeqCst), 1);
    let (_, other) = ask(&service, &named("c.example.com"), claiming("198.51.100.7")).await;
    assert_eq!(
        rcode(&other),
        Rcode::NOERROR,
        "another client keeps its own"
    );
    assert_eq!(asked.load(Ordering::SeqCst), 2);
}

/// `rate_bypass` reads the client: a listed client behind the load balancer is never
/// limited, and the load balancer itself is.
#[tokio::test]
async fn the_rate_bypass_reads_the_claimed_client() {
    let service = DnsService::new().built_with(Settings {
        recursion: everybody(),
        rates: tadoru_core::RateLimits::new(1, vec![one("192.0.2.10/32")]),
        ..zoned_settings()
    });
    let nas = named("nas.example.test");
    for _ in 0..3 {
        let (response, _) = ask(&service, &nas, claiming(CLAIMED)).await;
        assert_eq!(
            response,
            Response::Answered,
            "the bypassed client was limited"
        );
    }
    let (first, _) = ask(&service, &nas, from_balancer()).await;
    assert_eq!(first, Response::Answered);
    let (second, _) = ask(&service, &nas, from_balancer()).await;
    assert_eq!(
        second,
        Response::AnsweredThenClose,
        "the balancer is not bypassed"
    );
}

/// One client address gives one client, whether an HTTP header named it over DoH or a
/// PROXY header named it over TCP. A trusted subnet claim from that client comes first in
/// both.
#[tokio::test]
async fn one_address_is_one_client_through_either_header() {
    let mut clients = tadoru_core::Clients::default();
    let laptop = clients
        .add(
            ClientName::new("laptop").expect("a name"),
            tadoru_core::GroupId::DEFAULT,
        )
        .expect("a name");
    clients
        .claim_address("198.51.100.7".parse().expect("an address"), laptop)
        .expect("an address");
    let branch = clients
        .add(
            ClientName::new("branch").expect("a name"),
            tadoru_core::GroupId::DEFAULT,
        )
        .expect("a name");
    clients
        .claim_subnet(one("203.0.113.0/24"), branch)
        .expect("a subnet");
    let clients = Arc::new(clients);
    let plain = query_for(b"\x07example\x04test\x00", RecordType::A);
    let with_subnet = subnets::carrying(&[0, 1, 24, 0, 203, 0, 113]);
    for transport in [Transport::Https, Transport::Tcp] {
        for (query, want) in [(&plain, "laptop"), (&with_subnet, "branch")] {
            let dir = tempfile::tempdir().unwrap();
            let telemetry = query_log(dir.path());
            let service = service()
                .with_query_log(telemetry.log.clone())
                .built_with(Settings {
                    clients: Arc::clone(&clients),
                    subnets: tadoru_core::SubnetPolicy::new(
                        None,
                        true,
                        vec![one("198.51.100.7/32")],
                    ),
                    ..zoned_settings()
                });
            let ctx = QueryContext {
                transport,
                ..claiming("198.51.100.7")
            };
            ask(&service, query, ctx).await;
            let rows = wait_for_rows(&telemetry.store, 1);
            assert_eq!(rows[0].client_name.as_deref(), Some(want), "{transport:?}");
        }
    }
}

/// The setter keeps one form of each address: the mapped form becomes IPv4, and the
/// compatible form is refused. `::`, `::1` and a native IPv6 address stay as they are. A
/// compatible address set without the builder reads as no claim.
#[test]
fn the_setter_keeps_one_form_of_each_address() {
    let set = |text: &str| {
        from_balancer()
            .with_client_address(text.parse().expect("an address"))
            .map(|ctx| ctx.client_ip().to_string())
    };
    assert_eq!(set("::ffff:192.0.2.10").as_deref(), Some("192.0.2.10"));
    assert_eq!(set("192.0.2.10").as_deref(), Some("192.0.2.10"));
    assert_eq!(set("::192.0.2.10"), None);
    for kept in ["::", "::1", "2001:db8::7"] {
        assert_eq!(set(kept).as_deref(), Some(kept));
    }
    let direct = QueryContext {
        client_address: Some("::192.0.2.10".parse().expect("an address")),
        ..from_balancer()
    };
    assert_eq!(direct.claimed_address(), None);
    assert_eq!(direct.client_ip().to_string(), BALANCER);
}

/// One IPv4 client, named as `192.0.2.10` or as `::ffff:192.0.2.10`, through the HTTP
/// header over DoH or a PROXY header over TCP, gets one access rule, one rate key and one
/// client. Every rule reads `client_ip`, and the holds of a failed walk read it too.
#[tokio::test]
async fn both_forms_of_one_client_are_one_client() {
    let nas = named("nas.example.test");
    let away = named("www.example.com");
    for transport in [Transport::Https, Transport::Tcp] {
        let dir = tempfile::tempdir().unwrap();
        let telemetry = query_log(dir.path());
        let service = service()
            .with_query_log(telemetry.log.clone())
            .built_with(Settings {
                recursion: allowing(vec![one("192.0.2.10/32")]),
                encrypted_recursion: allowing(vec![one("192.0.2.10/32")]),
                rates: tadoru_core::RateLimits::new(2, Vec::new()),
                clients: Arc::new(super::named("laptop", CLAIMED)),
                ..zoned_settings()
            });
        let plain = QueryContext {
            transport,
            ..claiming(CLAIMED)
        };
        let mapped = QueryContext {
            transport,
            ..claiming("::ffff:192.0.2.10")
        };
        assert_eq!(plain.client_ip(), mapped.client_ip());
        let (_, out) = ask(&service, &away, mapped.clone()).await;
        assert_ne!(
            rcode(&out),
            Rcode::REFUSED,
            "the access list missed {transport:?}"
        );
        let _ = ask(&service, &nas, plain).await;
        let (limited, _) = ask(&service, &nas, mapped).await;
        assert_eq!(
            limited,
            Response::AnsweredThenClose,
            "the two forms counted apart over {transport:?}"
        );
        let rows = wait_for_rows(&telemetry.store, 2);
        assert!(
            rows.iter()
                .all(|row| row.client_name.as_deref() == Some("laptop")),
            "a form read as another client over {transport:?}"
        );
    }
}

/// The group of the client decides what is blocked. `192.0.2.10` is in the group that
/// names the source, and the load balancer is in `default`, which names none.
#[tokio::test]
async fn the_group_of_the_claimed_client_blocks() {
    let service = grouped(&["example.test"], &[], |key| {
        vec![Group {
            name: group("kids"),
            sources: vec![key],
            ..Group::default()
        }]
    });
    let query = query_for(b"\x07example\x04test\x00", RecordType::A);
    let (_, blocked) = ask(&service, &query, claiming(CLAIMED)).await;
    assert_eq!(
        Message::parse(&blocked).expect("an answer").answers[0].rdata,
        RData::A(std::net::Ipv4Addr::UNSPECIFIED),
        "the client's group was not applied"
    );
    let (_, open) = ask(&service, &query, from_balancer()).await;
    assert_eq!(
        Message::parse(&open).expect("an answer").answers[0].rdata,
        RData::A(std::net::Ipv4Addr::new(192, 168, 1, 1)),
        "the balancer's own group blocks nothing"
    );
}
