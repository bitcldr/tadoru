//! The answers of a zone to a client outside the recursion list, over plain UDP, count against its
//! rate in a table of strangers, and past the bar such a client gets an empty answer with TC set.
//!
//! The tests through [`DnsService::handle`] run under a window of 60 minutes, so no window ends
//! inside a test. The tests of the table itself charge it at a time they fix.

use super::*;

/// The client of these tests. It is outside [`HOUSE`], so this server does not resolve for it.
const STRANGER: &str = "198.51.100.7";

/// The one network this server resolves for in these tests.
const HOUSE: &str = "10.0.0.0/8";

/// The bar of a window: one query a minute over a window of 60 minutes.
const BAR: usize = 60;

fn net(text: &str) -> dns_proto::IpNet {
    dns_proto::IpNet::parse(text).unwrap_or_else(|| panic!("{text} is a range"))
}

/// `open.test`, which every client may ask, with a name of four sets, a long TXT set, a delegation with glue, and a chain of three aliases into `closed.test`. And
/// `closed.test`, which only the house may ask. And `a.`, with no data at its apex but its SOA and
/// NS sets.
fn zones() -> Arc<zone::Zones> {
    let long = format!("\"{}\"", "t".repeat(200));
    let open = format!(
        "$TTL 300\n\
         @ IN SOA ns admin ( 1 3600 600 604800 300 )\n\
         @ IN NS ns\n\
         ns IN A 192.0.2.1\n\
         host IN A 192.0.2.10\n\
         host IN AAAA 2001:db8::10\n\
         host IN MX 10 mail.open.test.\n\
         host IN TXT \"one\"\n\
         long IN TXT {long} {long} {long}\n\
         sub IN NS ns.sub\n\
         ns.sub IN A 192.0.2.53\n\
         a1 IN CNAME a2\n\
         a2 IN CNAME a3\n\
         a3 IN CNAME www.closed.test.\n"
    );
    let read = |id: &str, apex: &str, text: &str| {
        zone::Zone::read(
            zone::ZoneId::new(id).expect("an id"),
            Name::from_text(apex).expect("a name"),
            text,
        )
        .expect("a zone this test wrote")
    };
    let closed = read(
        "closed-test",
        "closed.test.",
        "$TTL 300\n@ IN SOA ns admin ( 1 3600 600 604800 300 )\n@ IN NS ns\nns IN A 10.0.0.1\n\
         www IN A 10.0.0.2\n",
    )
    .with_overrides(zone::Overrides::new(None, None, Some(vec![net(HOUSE)])));
    // The zone `a.`, whose apex a query can name with a pointer into its own header.
    let a = read(
        "a",
        "a.",
        "$TTL 300\n@ IN SOA ns admin ( 1 3600 600 604800 300 )\n@ IN NS ns\nns IN A 192.0.2.2\n",
    );
    Arc::new(
        zone::Zones::new(
            vec![read("open-test", "open.test.", &open), closed, a],
            zone::Served::Locally,
        )
        .expect("two zones"),
    )
}

/// The settings of these tests: the house alone resolves, every address may ask a zone that
/// writes no list, and each client is held to [`BAR`] queries a window.
fn settings_with(rates: tadoru_core::RateLimits) -> Settings {
    Settings {
        zones: zones(),
        recursion: allowing(vec![net(HOUSE)]),
        encrypted_recursion: allowing(vec![net(HOUSE)]),
        zone_query_from: vec![net("0.0.0.0/0"), net("::/0")],
        rates,
        rate_window: rate::Window::of_minutes(60),
        ..Settings::default()
    }
}

fn reflecting() -> DnsService {
    DnsService::new().built_with(settings_with(tadoru_core::RateLimits::new(1, Vec::new())))
}

fn ctx(client: &str, transport: Transport) -> QueryContext {
    let ip: std::net::IpAddr = client.parse().expect("an address");
    QueryContext {
        client: crate::tests::peer(SocketAddr::new(ip, 53535)),
        ..context(transport)
    }
}

async fn ask_from(
    service: &DnsService,
    query: &[u8],
    client: &str,
    transport: Transport,
) -> (Response, Vec<u8>) {
    let mut out = Vec::new();
    let response = service
        .handle(query, ctx(client, transport), &mut out)
        .await;
    (response, out)
}

fn any_at_host() -> Vec<u8> {
    query_with_edns(&wire_of("host.open.test"), RecordType::ANY, 1232)
}

/// Whether `out` is the empty answer with TC set: NOERROR, the question of `query`, and no record
/// in any section.
fn is_slip(out: &[u8], query: &[u8]) -> bool {
    let reply = Message::parse(out).expect("a reply");
    let asked = Message::parse(query).expect("a query");
    reply.flags.truncated()
        && reply.rcode() == Rcode::NOERROR
        && reply.answers.is_empty()
        && reply.authorities.is_empty()
        && reply.additionals.is_empty()
        && reply.questions == asked.questions
        && reply.id == asked.id
        && out.len() <= query.len()
}

/// The test of the audit of reflection: ten times the bar of ANY over UDP from a stranger. Each
/// answer up to the bar carries one set and is larger than its query. Each one past it is the empty
/// answer with TC set, no longer than its query. Break: take the charge out of `answer`, and the
/// answers past the bar are full.
#[tokio::test]
async fn a_stranger_past_the_bar_gets_an_empty_truncated_answer() {
    let service = reflecting();
    let query = any_at_host();
    for sent in 0..10 * BAR {
        let (response, out) = ask_from(&service, &query, STRANGER, Transport::Udp).await;
        assert_eq!(response, Response::Answered, "query {sent}");
        let reply = Message::parse(&out).expect("a reply");
        if sent < BAR {
            assert!(!reply.flags.truncated(), "query {sent} under the bar");
            assert!(!reply.answers.is_empty(), "query {sent} under the bar");
            assert!(out.len() > query.len(), "the control amplifies");
        } else {
            assert!(is_slip(&out, &query), "query {sent} past the bar");
        }
    }
}

/// Past its bar over UDP, the stranger asks again over TCP and gets every set: no query of a
/// stream is counted for it. The same over DoT. Break: charge streams too.
#[tokio::test]
async fn a_stranger_past_its_bar_is_answered_over_a_stream() {
    let service = reflecting();
    let query = any_at_host();
    for _ in 0..=BAR {
        ask_from(&service, &query, STRANGER, Transport::Udp).await;
    }
    let (_, out) = ask_from(&service, &query, STRANGER, Transport::Udp).await;
    assert!(is_slip(&out, &query));
    for transport in [Transport::Tcp, Transport::Tls] {
        for _ in 0..3 * BAR {
            let (response, out) = ask_from(&service, &query, STRANGER, transport).await;
            assert_eq!(response, Response::Answered, "{transport:?}");
            let reply = Message::parse(&out).expect("a reply");
            assert!(!reply.flags.truncated(), "{transport:?}");
            assert!(reply.answers.len() >= 4, "{transport:?}");
        }
    }
}

/// A bare REFUSED is never counted: a name in no zone, and a name of `closed.test`, each ten times
/// the bar. Then a zone answer is still answered in full. Break: drop the test of a bare refusal.
#[tokio::test]
async fn a_bare_refusal_to_a_stranger_is_not_counted() {
    let service = reflecting();
    for name in ["elsewhere.example", "www.closed.test"] {
        let query = query_for(&wire_of(name), RecordType::A);
        for _ in 0..10 * BAR {
            let (_, out) = ask_from(&service, &query, STRANGER, Transport::Udp).await;
            let reply = Message::parse(&out).expect("a reply");
            assert_eq!(reply.rcode(), Rcode::REFUSED, "{name}");
            assert!(reply.answers.is_empty(), "{name}");
        }
    }
    let query = any_at_host();
    let (_, out) = ask_from(&service, &query, STRANGER, Transport::Udp).await;
    assert!(!Message::parse(&out).expect("a reply").flags.truncated());
}

/// A REFUSED that carries the aliases of a chase counts as any zone answer: three aliases of
/// `open.test` that end in `closed.test`, which refuses the stranger. Break: count only an answer
/// that is not REFUSED.
#[tokio::test]
async fn a_refusal_with_aliases_counts() {
    let service = reflecting();
    let query = query_with_edns(&wire_of("a1.open.test"), RecordType::A, 1232);
    for sent in 0..2 * BAR {
        let (_, out) = ask_from(&service, &query, STRANGER, Transport::Udp).await;
        let reply = Message::parse(&out).expect("a reply");
        if sent < BAR {
            assert_eq!(reply.rcode(), Rcode::REFUSED, "query {sent}");
            assert_eq!(reply.answers.len(), 3, "query {sent}: the three aliases");
        } else {
            assert!(is_slip(&out, &query), "query {sent} past the bar");
        }
    }
}

/// A client in `rate_bypass`, and a server with both bars at 0, never count a stranger. Break: a
/// charge with a bar of its own, or one that skips the bypass list.
#[tokio::test]
async fn a_bypassed_stranger_and_a_server_with_no_bar_never_truncate() {
    let services = [
        DnsService::new().built_with(settings_with(tadoru_core::RateLimits::new(
            1,
            vec![net("198.51.100.0/24")],
        ))),
        DnsService::new().built_with(settings_with(tadoru_core::RateLimits::off())),
    ];
    let query = any_at_host();
    for (case, service) in services.iter().enumerate() {
        for _ in 0..3 * BAR {
            let (_, out) = ask_from(service, &query, STRANGER, Transport::Udp).await;
            assert!(
                !Message::parse(&out).expect("a reply").flags.truncated(),
                "case {case}"
            );
        }
    }
}

/// A client of the house past its bar over UDP still gets silence, as it did before strangers
/// counted. Break: the empty answer for every client.
#[tokio::test]
async fn a_client_of_the_house_past_its_bar_still_gets_silence() {
    let service = reflecting();
    let query = any_at_host();
    for _ in 0..BAR {
        let (response, _) = ask_from(&service, &query, "10.0.0.5", Transport::Udp).await;
        assert_eq!(response, Response::Answered);
    }
    let (response, out) = ask_from(&service, &query, "10.0.0.5", Transport::Udp).await;
    assert_eq!(response, Response::Drop);
    assert!(out.is_empty());
}

/// The empty answer keeps the identifier and the question, carries an OPT record where the query
/// had one, with this server's size, the DO bit of the query and no option, and none where the
/// query had none. RA is clear. Break: build it from the answer it replaces, which carries the
/// option of a client subnet back.
#[tokio::test]
async fn the_empty_answer_keeps_the_question_and_a_bare_opt() {
    let name = wire_of("host.open.test");
    let with_subnet = {
        let mut query = query_with_edns(&name, RecordType::ANY, 1232);
        // One option of a client subnet: code 8, seven octets, IPv4, a source of /24, a scope of
        // 0, and three octets of address.
        let option = [0, 8, 0, 7, 0, 1, 24, 0, 198, 51, 100];
        let length = query.len() - 2;
        query[length..].copy_from_slice(&(option.len() as u16).to_be_bytes());
        query.extend_from_slice(&option);
        query
    };
    let cases: [(&str, Vec<u8>, Option<bool>); 4] = [
        ("no OPT", query_for(&name, RecordType::ANY), None),
        (
            "an empty OPT",
            query_with_edns(&name, RecordType::ANY, 512),
            Some(false),
        ),
        (
            "DO set",
            query_with_dnssec_ok(&name, RecordType::ANY),
            Some(true),
        ),
        ("a client subnet", with_subnet, Some(false)),
    ];
    for (case, query, dnssec_ok) in cases {
        let service = reflecting();
        for _ in 0..BAR {
            ask_from(&service, &query, STRANGER, Transport::Udp).await;
        }
        let (response, out) = ask_from(&service, &query, STRANGER, Transport::Udp).await;
        assert_eq!(response, Response::Answered, "{case}");
        assert!(is_slip(&out, &query), "{case}");
        let reply = Message::parse(&out).expect("a reply");
        assert!(!reply.flags.recursion_available(), "{case}");
        assert!(reply.flags.authoritative(), "{case}");
        match (dnssec_ok, &reply.edns) {
            (None, None) => {}
            (Some(dnssec_ok), Some(edns)) => {
                assert_eq!(edns.dnssec_ok, dnssec_ok, "{case}");
                assert_eq!(edns.payload_size, Edns::DEFAULT_PAYLOAD_SIZE, "{case}");
                assert!(edns.client_subnet().is_none(), "{case}");
                assert!(edns.extended_errors().next().is_none(), "{case}");
                assert!(
                    edns.options().next().is_none(),
                    "{case}: an option came back"
                );
            }
            (want, got) => panic!("{case}: wanted an OPT {want:?}, got {got:?}"),
        }
    }
}

/// A question that points into the header grows when it is written out. Past the bar, the empty
/// answer to such a query would be longer than the datagram, so nothing goes out. Under the bar the
/// same name gets its answer. Break: send the empty answer whatever its length.
#[tokio::test]
async fn an_empty_answer_longer_than_its_query_is_dropped() {
    // The identifier 0x0161 reads as the label `a`, and the question points at offset 0: 18 octets
    // that write out to 19. The zone `a.` answers it NODATA, with its SOA.
    let short: Vec<u8> = vec![
        0x01, 0x61, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xc0, 0x00, 0x00,
        0x01, 0x00, 0x01,
    ];
    let service = reflecting();
    let (response, out) = ask_from(&service, &short, STRANGER, Transport::Udp).await;
    assert_eq!(response, Response::Answered);
    let reply = Message::parse(&out).expect("a reply");
    assert_eq!(reply.rcode(), Rcode::NOERROR, "the zone a. answers");
    assert!(!reply.authorities.is_empty(), "with its SOA");
    for _ in 1..BAR {
        ask_from(&service, &short, STRANGER, Transport::Udp).await;
    }
    let (response, out) = ask_from(&service, &short, STRANGER, Transport::Udp).await;
    assert_eq!(response, Response::Drop);
    assert!(out.is_empty());
}

/// The answer classes that still reflect under the bar, and are bounded past it: a long TXT set, a
/// NXDOMAIN with its SOA, a referral with glue, and an answer of a zone that this build serves
/// itself. A zone file takes no DNSKEY set yet, so that class comes with the signing of phase 13.
/// Each is larger than its query under the bar, and no larger past it. Break: count zone data only.
#[tokio::test]
async fn each_answer_class_is_bounded_past_the_bar() {
    let cases = [
        ("long.open.test", RecordType::TXT),
        ("missing.open.test", RecordType::A),
        ("www.sub.open.test", RecordType::A),
        ("1.0.168.192.in-addr.arpa", RecordType::PTR),
    ];
    for (name, qtype) in cases {
        let service = reflecting();
        let query = query_with_edns(&wire_of(name), qtype, 1232);
        let (_, out) = ask_from(&service, &query, STRANGER, Transport::Udp).await;
        let reply = Message::parse(&out).expect("a reply");
        assert_ne!(reply.rcode(), Rcode::REFUSED, "{name}: a zone answers it");
        assert!(out.len() > query.len(), "{name}: {} octets", out.len());
        for _ in 1..BAR {
            ask_from(&service, &query, STRANGER, Transport::Udp).await;
        }
        let (_, out) = ask_from(&service, &query, STRANGER, Transport::Udp).await;
        assert!(is_slip(&out, &query), "{name} past the bar");
    }
}

/// Past the bar, the counter of the limits moves once a refusal, one warning line names the key
/// for the window, and no row of the query log is written: the rows hold the answers of the bar
/// and the TCP query that follows the slips. Breaks: the line of a dropped query, a line per refusal, a row.
#[test]
fn a_slip_moves_the_counter_writes_one_line_and_no_row() {
    let tally = browsing::Tally::default();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime");
    let dir = tempfile::tempdir().expect("a directory");
    let telemetry = query_log(dir.path());
    let (kept, guard) = crate::capture::logging(tracing::Level::WARN);
    metrics::with_local_recorder(&tally, || {
        runtime.block_on(async {
            let service = reflecting().with_query_log(telemetry.log.clone());
            let any = any_at_host();
            for _ in 0..BAR + 3 {
                ask_from(&service, &any, STRANGER, Transport::Udp).await;
            }
            let a = query_for(&wire_of("host.open.test"), RecordType::A);
            ask_from(&service, &a, STRANGER, Transport::Tcp).await;
        });
    });
    drop(guard);
    let log = kept.text();
    let line = "a client outside allow_recursion reached a rate limit";
    assert_eq!(log.matches(line).count(), 1, "{log}");
    assert!(
        !log.contains("this server drops what goes past it"),
        "{log}"
    );
    for field in ["key=198.51.100.7", "length=32", "scope=\"address\""] {
        assert!(log.contains(field), "{field} in {log}");
    }
    let labels = [("limit", "queries"), ("scope", "address")];
    assert_eq!(tally.labelled(telemetry::RATE_LIMITED, &labels), 3);
    // The rows of the bar and the row of the TCP query, which is written after the slips. A row of
    // a slip would be one more of ANY, written before the row of A.
    let rows = wait_for_rows(&telemetry.store, BAR + 1);
    let of = |qtype: RecordType| rows.iter().filter(|row| row.qtype == qtype.value()).count();
    assert_eq!(of(RecordType::ANY), BAR, "a slip wrote a row");
    assert_eq!(of(RecordType::A), 1, "the row after the slips");
    assert_eq!(rows.len(), BAR + 1);
}

/// A revision keeps the counts of strangers, as it keeps those of the house, and shapes both
/// tables: a window of one minute put in force holds the bar to one. Break: a reload that leaves
/// the table of strangers in its old shape.
#[tokio::test]
async fn a_reload_shapes_the_table_of_strangers() {
    let service = reflecting();
    let query = any_at_host();
    ask_from(&service, &query, STRANGER, Transport::Udp).await;
    let running = service.settings();
    service.reload(
        2,
        Settings {
            rate_window: rate::Window::ONE_MINUTE,
            ..running
        },
    );
    let (_, out) = ask_from(&service, &query, STRANGER, Transport::Udp).await;
    assert!(
        is_slip(&out, &query),
        "the bar of one minute holds after the reload"
    );
}

/// The strangers count in a table of their own. A table of strangers of 32 keys, the address and
/// the prefix of 16 strangers, holds 16 addresses pinned at their bar, at a time this test fixes.
/// Ten thousand more strangers do not evict them, and the next stranger is held to the shared
/// bucket. A client of the house, charged at the same time, passes under its own bar. Break: charge
/// strangers to the table of the house.
#[test]
fn a_flood_of_strangers_fills_only_their_own_table() {
    let service = reflecting().with_strangers(rate::RateTable::holding(32, 1));
    let rates = tadoru_core::RateLimits::new(1, Vec::new());
    let now = Instant::now();
    let stranger =
        |n: u32| -> std::net::IpAddr { std::net::Ipv4Addr::from(0xC633_0000u32 + n * 256).into() };
    // Each of 16 strangers in a /24 of its own, past half of its bar of one a minute.
    for n in 0..16 {
        assert!(service.charge_stranger(stranger(n), &rates, now).is_ok());
    }
    for n in 16..10_016 {
        let _ = service.charge_stranger(stranger(n), &rates, now);
    }
    // The 16 pinned entries are each at their bar, so each is refused now: they were kept.
    for n in 0..16 {
        assert!(
            service.charge_stranger(stranger(n), &rates, now).is_err(),
            "the pinned entry of stranger {n} was evicted"
        );
    }
    // The shared bucket carries the limits of one address, which the flood spent.
    assert!(
        service
            .charge_stranger(stranger(20_000), &rates, now)
            .is_err()
    );
    // The house is untouched: its table holds none of this.
    let house: std::net::IpAddr = "10.0.0.5".parse().expect("an address");
    assert!(
        service
            .rates
            .charge_query(house, Transport::Udp, &rates, now)
            .is_ok()
    );
}

/// A prefix that the recursion list covers in part: strangers of 192.0.2.11 to 192.0.2.18 spend
/// eight times their bar, which is the bar of their /24, at a time this test fixes. The house
/// client 192.0.2.10 of the same /24 is still charged under its own bar. Break: one table.
#[test]
fn strangers_of_a_partly_trusted_prefix_spend_their_own_count() {
    // A table of one minute, so the bar is one a minute.
    let service = reflecting().with_strangers(rate::RateTable::default());
    let rates = tadoru_core::RateLimits::new(1, Vec::new());
    let now = Instant::now();
    for last in 11..=18u8 {
        let address = std::net::IpAddr::from([192, 0, 2, last]);
        assert!(service.charge_stranger(address, &rates, now).is_ok());
        assert!(service.charge_stranger(address, &rates, now).is_err());
    }
    let ninth = std::net::IpAddr::from([192, 0, 2, 19]);
    assert!(
        service.charge_stranger(ninth, &rates, now).is_err(),
        "the prefix of the strangers is spent"
    );
    let house = std::net::IpAddr::from([192, 0, 2, 10]);
    assert!(
        service
            .rates
            .charge_query(house, Transport::Udp, &rates, now)
            .is_ok(),
        "the house client lost its count to strangers"
    );
}
