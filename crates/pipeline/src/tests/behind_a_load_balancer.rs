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
        Revision::new(2),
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

/// An update over UDP behind a PROXY header, judged before any rule reads the claim.
mod updates {
    use super::*;
    use crate::update::{UpdateAnswer, UpdateRequest, UpdateResult};
    use dns_proto::{Record, Ttl};
    use tokio::sync::mpsc;
    use zone::{NamePattern, UpdatePolicy, UpdateRule, UpdateTypes, Zone, ZoneId};

    /// A peer that is no load balancer, and that no rule names.
    const STRANGER: &str = "198.51.100.9";

    /// `example.test`, whose rule lets the claimed client and the load balancer change the A
    /// records below its apex, over UDP too, with the load balancer in `proxy_protocol_from`.
    /// Its updates go to the returned receiver.
    fn served() -> (DnsService, mpsc::UnboundedReceiver<UpdateRequest>) {
        let text = "$TTL 300\n@ IN SOA ns.example.test. admin.example.test. ( 1 3600 600 \
                    604800 300 )\n@ IN NS ns.example.test.\nns IN A 192.168.1.1\n";
        let apex = Name::from_text("example.test").expect("a name");
        let rule = UpdateRule::new(
            vec![one(CLAIMED), one(BALANCER)],
            vec![NamePattern::parse("*.example.test").expect("a pattern")],
            UpdateTypes::Only(vec![RecordType::A]),
            true,
        )
        .expect("a rule");
        let zone = Zone::read(ZoneId::new("example-test").expect("an id"), apex, text)
            .expect("a zone")
            .with_policy(UpdatePolicy::new(vec![rule]));
        let zones = zone::Zones::new(vec![zone], zone::Served::Upstream);
        let (channel, requests) = mpsc::unbounded_channel();
        let service = DnsService::new()
            .built_with(Settings {
                zones: Arc::new(zones.expect("zones")),
                proxy_protocol_from: vec![one(BALANCER)],
                ..settings()
            })
            .with_updates(channel);
        (service, requests)
    }

    /// An update of `zone` with `records` in its update section, and no OPT record.
    fn update_of(zone: &str, records: &[Record<'_>]) -> Vec<u8> {
        let mut out = vec![0x12, 0x34, 0x28, 0x00, 0x00, 0x01, 0x00, 0x00];
        out.extend_from_slice(&u16::try_from(records.len()).expect("a count").to_be_bytes());
        out.extend_from_slice(&[0x00, 0x00]);
        Name::from_text(zone).expect("a name").write(&mut out);
        out.extend_from_slice(&[0x00, 0x06, 0x00, 0x01]);
        for record in records {
            record.write(&mut out).expect("a record");
        }
        out
    }

    /// An add of an A record at `owner`, which the rule covers below the apex.
    fn adding(zone: &str, owner: &str) -> Vec<u8> {
        let record = Record::new(
            Name::from_text(owner).expect("a name"),
            dns_proto::Class::IN,
            Ttl::new(300).expect("a time to live"),
            RData::A("192.0.2.77".parse().expect("an address")),
        );
        update_of(zone, &[record])
    }

    /// An update of `example.test` whose one prerequisite does not read: a TTL that is not 0.
    fn broken() -> Vec<u8> {
        let mut query = update_of("example.test", &[]);
        query[7] = 1;
        Name::from_text("x.example.test")
            .expect("a name")
            .write(&mut query);
        query.extend_from_slice(&[0x00, 0x01, 0x00, 0x01, 0, 0, 0, 1, 0, 4, 192, 0, 2, 1]);
        query
    }

    /// A query from `peer` over `transport`, with `relays`, and the client a header named.
    fn from(
        peer: &str,
        transport: Transport,
        relays: Relays,
        claimed: Option<&str>,
    ) -> QueryContext {
        QueryContext {
            client: crate::tests::peer(SocketAddr::new(peer.parse().expect("an address"), 40000)),
            relays,
            client_address: claimed.map(|claimed| claimed.parse().expect("an address")),
            ..context(transport)
        }
    }

    /// A datagram from the load balancer with a PROXY header that named `claimed`, or no client.
    fn relayed(claimed: Option<&str>) -> QueryContext {
        let header = Relays::Ip {
            proxy_header: true,
            http: None,
        };
        from(BALANCER, Transport::Udp, header, claimed)
    }

    /// The sender of the request that reached the applier, which answers it NOERROR, or `None`
    /// where the update never reached it, with the code of the answer either way.
    async fn sent(
        service: &DnsService,
        requests: &mut mpsc::UnboundedReceiver<UpdateRequest>,
        query: Vec<u8>,
        ctx: QueryContext,
    ) -> (Option<std::net::IpAddr>, Rcode) {
        let service = service.clone();
        let mut task = tokio::spawn(async move {
            let mut out = Vec::new();
            service.handle(&query, ctx, &mut out).await;
            Message::parse(&out).expect("an answer").rcode()
        });
        tokio::select! {
            biased;
            request = requests.recv() => {
                let request = request.expect("a request");
                let sender = request.sender;
                request.reply.send(UpdateAnswer {
                    rcode: Rcode::NOERROR,
                    result: UpdateResult::Applied,
                    extended: None,
                });
                (Some(sender), task.await.expect("the query"))
            }
            answered = &mut task => (None, answered.expect("the query")),
        }
    }

    /// An update over UDP whose PROXY header names a client that the rule admits is REFUSED with
    /// no code, and never reaches the applier. It counts under `proxy_datagram` and as a refused
    /// update, and writes one row of the query log with the claimed client and the load balancer
    /// in `via`, as every refused update does. Break: no refusal, and the applier gets the update
    /// in the name of the claimed client; or a refusal that returns before the count and the row.
    #[test]
    fn an_update_over_udp_behind_a_proxy_header_is_refused() {
        let tally = browsing::Tally::default();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("a runtime");
        let dir = tempfile::tempdir().expect("a directory");
        let log = query_log(dir.path());
        metrics::with_local_recorder(&tally, || {
            runtime.block_on(async {
                let (service, mut requests) = served();
                let service = service.with_query_log(log.log.clone());
                let query = adding("example.test", "laptop.example.test");
                let (sender, rcode) =
                    sent(&service, &mut requests, query, relayed(Some(CLAIMED))).await;
                assert_eq!((sender, rcode), (None, Rcode::REFUSED));
            });
        });
        let refused = Some(("reason", telemetry::REFUSED_PROXY_DATAGRAM));
        assert_eq!(tally.of(telemetry::REFUSED, refused), 1, "the refusal");
        let updates = Some(("result", "refused"));
        assert_eq!(tally.of(telemetry::UPDATES, updates), 1, "the update");
        let rows = wait_for_rows(&log.store, 1);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].client, CLAIMED.parse().ok());
        assert_eq!(rows[0].via, BALANCER.parse().ok());
        assert_eq!(rows[0].rcode, Rcode::REFUSED.value());
    }

    /// A header that names no client, the `LOCAL` form, refuses the update too, though the rule
    /// names the load balancer itself. Break: a check that reads the claim alone.
    #[tokio::test]
    async fn a_header_that_names_no_client_refuses_an_update_too() {
        let (service, mut requests) = served();
        let query = adding("example.test", "laptop.example.test");
        let answer = sent(&service, &mut requests, query, relayed(None)).await;
        assert_eq!(answer, (None, Rcode::REFUSED));
    }

    /// A datagram with a claimed client and no header, from a peer outside `proxy_protocol_from`,
    /// is refused as a relayed one is: only a header gives a datagram a claim. Break: a check that
    /// reads the header alone.
    #[tokio::test]
    async fn a_claim_on_a_datagram_with_no_header_is_refused() {
        let (service, mut requests) = served();
        let query = adding("example.test", "laptop.example.test");
        let ctx = from(STRANGER, Transport::Udp, Relays::PLAIN, Some(CLAIMED));
        let answer = sent(&service, &mut requests, query, ctx).await;
        assert_eq!(answer, (None, Rcode::REFUSED));
    }

    /// The same update from the claimed address itself, over UDP, reaches the applier in its name
    /// and is applied. Break: a refusal of every update over UDP.
    #[tokio::test]
    async fn the_same_update_from_the_claimed_address_is_applied() {
        let (service, mut requests) = served();
        let query = adding("example.test", "laptop.example.test");
        let ctx = from(CLAIMED, Transport::Udp, Relays::PLAIN, None);
        let answer = sent(&service, &mut requests, query, ctx).await;
        assert_eq!(answer, (CLAIMED.parse().ok(), Rcode::NOERROR));
    }

    /// Over a stream the claim stays the sender: a PROXY header over TCP and over DNS over TLS that
    /// names the client, and DNS over QUIC, which reads no header. Each update reaches the
    /// applier in the name of the client. Break: a check that refuses every transport but TCP.
    #[tokio::test]
    async fn a_claim_over_a_stream_stays_the_sender() {
        let header = Relays::Ip {
            proxy_header: true,
            http: None,
        };
        let quic = Relays::Quic { http: None };
        for ctx in [
            from(BALANCER, Transport::Tcp, header.clone(), Some(CLAIMED)),
            from(BALANCER, Transport::Tls, header, Some(CLAIMED)),
            from(CLAIMED, Transport::Quic, quic, None),
        ] {
            let transport = ctx.transport;
            let (service, mut requests) = served();
            let query = adding("example.test", "laptop.example.test");
            let answer = sent(&service, &mut requests, query, ctx).await;
            assert_eq!(
                answer,
                (CLAIMED.parse().ok(), Rcode::NOERROR),
                "{transport:?}"
            );
        }
    }

    /// The refusal comes before the zone: an update below the apex, NOTAUTH from the claimed
    /// client itself, and an update that does not read, FORMERR from it, are both REFUSED with no
    /// code behind the header. So a forged datagram learns nothing of the zone. Break: the check
    /// after the verdict on the zone section.
    #[tokio::test]
    async fn the_refusal_comes_before_the_zone() {
        let (service, mut requests) = served();
        let below = || adding("sub.example.test", "laptop.sub.example.test");
        for (query, direct) in [(below(), Rcode::NOTAUTH), (broken(), Rcode::FORMERR)] {
            let ctx = from(CLAIMED, Transport::Udp, Relays::PLAIN, None);
            let answer = sent(&service, &mut requests, query.clone(), ctx).await;
            assert_eq!(answer, (None, direct), "from the client itself");
            let answer = sent(&service, &mut requests, query, relayed(Some(CLAIMED))).await;
            assert_eq!(answer, (None, Rcode::REFUSED), "behind the header");
        }
    }
}
