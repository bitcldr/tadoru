/// A denial with no SOA, kept for the time an operator sets.
mod bare_denial;
/// The network of `ecs_network`. The routes of the walk need debug assertions.
#[cfg(debug_assertions)]
mod declared_network;
mod fallback;
/// What a client's read of the cache counts, claims and marks.
mod lookup_counts;
mod memory;
/// The lines of `/metrics` that a query writes.
mod meters;
/// One set of the name for ANY over UDP.
mod minimal_any;
/// The answers of a zone to a client outside the recursion list over UDP.
mod reflection;
/// The walk of work that nobody waits on. The routes of the walk need debug
/// assertions.
#[cfg(debug_assertions)]
mod walk_groups;

use super::*;
use crate::chase::{
    Chain, ChaseHold, Cut, MAX_CHAIN, MAX_DNAME_PROBES, Rebound, Rewrites, dname_rewrites,
    ended_in_zone, held_to_stops, joined_chain, upstream_of_walk,
};
use std::net::SocketAddr;
// Only the tests that need debug assertions read these.
#[cfg(debug_assertions)]
use crate::answer::UNWALKABLE_TEXT;
use crate::cached::{Trigger, from_cache, read_answer};
#[cfg(debug_assertions)]
use crate::chase::{ChaseState, alias_step, chain_failure, held_within, kept_before};
use crate::forward::{Failure, ForwardJudged, Judging, aged_to, fallback, forwarder_of};
use crate::policy::{Report, report_of, tests_nothing};
use crate::reply::{
    codes_received, in_wire_order, moment_text, one_set_of_any, refused_header, write_answer,
    written,
};
#[cfg(debug_assertions)]
use crate::route::RouteKind;
use crate::row::chain_json;
use dns_proto::{Edns, ExtendedError, MessageKind, TxtData};
use resolver::Resolution;
use std::sync::atomic::{AtomicUsize, Ordering};
use tadoru_core::ClientName;
#[cfg(debug_assertions)]
use tadoru_core::{NegativeAnswer, Via};

// The crate root holds a module of this name, which an import of its own shadows here.
use tadoru_core::cached;

/// The socket address of `address`, for a test whose upstreams all have one.
fn socket_at(address: &resolver::UpstreamAddress) -> std::net::SocketAddr {
    match address.peer() {
        tadoru_core::Destination::Address(socket) => *socket,
        tadoru_core::Destination::Name { .. } => panic!("{} has no address", address.peer()),
    }
}

/// The address of the server of `step`, for a test whose servers all have one.
fn socket_of(step: &resolver::path::Step) -> std::net::SocketAddr {
    match &step.server {
        tadoru_core::Destination::Address(socket) => *socket,
        tadoru_core::Destination::Name { .. } => {
            panic!("a step to {} has no address", step.server)
        }
    }
}

impl Forwarder {
    /// [`Forwarder::forward_for`] of a question that a client waits on, as most tests ask.
    async fn forward(
        &self,
        request: &Request<'_>,
        policy: &Arc<Policy>,
        seen: Option<(tadoru_core::Seen, &Arc<tadoru_core::Flushes>)>,
        spend: Option<&Spend>,
        traced: bool,
    ) -> Answer<'static> {
        self.forward_for(request, policy, seen, spend, traced, true)
            .await
    }
}

/// A recursion list of the allow entries `nets` alone, which the test holds to be one that
/// [`tadoru_core::AccessList::new`] reads. An empty `nets` resolves for nobody.
pub(crate) fn allowing(nets: Vec<dns_proto::IpNet>) -> tadoru_core::Recursion {
    let entries = nets
        .into_iter()
        .map(tadoru_core::AccessEntry::allow)
        .collect();
    tadoru_core::Recursion::of(tadoru_core::AccessList::new(entries).expect("a list"))
}

/// An access list of the entries `texts`, each of which can start with `!`, which the test
/// holds to be one that [`tadoru_core::AccessList::new`] reads.
pub(crate) fn access_list(texts: &[&str]) -> tadoru_core::AccessList {
    let entries = texts
        .iter()
        .map(|text| tadoru_core::AccessEntry::parse(text).expect("an entry"))
        .collect();
    tadoru_core::AccessList::new(entries).expect("a list")
}

/// The peer at `address`, which a test writes in a form that is not mapped.
pub(crate) fn peer(address: SocketAddr) -> PeerAddress {
    PeerAddress::new(address).expect("not mapped")
}

/// The seconds a chase took come off each time to live the client gets, and a time to live
/// shorter than them becomes zero.
#[test]
fn aged_records_lose_the_seconds_spent() {
    let short = Record {
        ttl: Ttl::new(2).unwrap(),
        ..a_record("short.example")
    };
    let after = aged(vec![a_record("www.example"), short], 3);
    let left: Vec<u32> = after.iter().map(|record| record.ttl.seconds()).collect();
    assert_eq!(left, [297, 0]);
    let kept = aged(vec![a_record("www.example")], 0);
    assert_eq!(kept[0].ttl.seconds(), 300);
}

fn context(transport: Transport) -> QueryContext {
    QueryContext::new(
        crate::tests::peer("192.0.2.1:53535".parse().expect("valid address")),
        "192.0.2.53:53".parse().expect("valid address"),
        transport,
        Edns::DEFAULT_PAYLOAD_SIZE,
        Relays::PLAIN,
    )
}

/// A recursion access list that holds every client, of either family.
///
/// Not a value an operator writes. It is what a test that is not about the list needs.
///
/// A range that stops reading panics rather than being dropped. `filter_map` here would
/// silently narrow the list, and every test that expects an answer would then fail with a
/// refusal that names nothing. Found by review.
fn everybody() -> tadoru_core::Recursion {
    allowing(
        ["0.0.0.0/0", "::/0"]
            .iter()
            .map(|text| {
                dns_proto::IpNet::parse(text).unwrap_or_else(|| panic!("{text} is a range"))
            })
            .collect(),
    )
}

/// The settings a test starts from: the defaults, with recursion open to every client.
///
/// A client here is a documentation address (RFC 5737), and the default list holds loopback
/// and the private ranges, so the default answers REFUSED wherever a test expects a cached
/// or a forwarded answer. Opening it in one place keeps the client addresses of every other
/// test saying what they say. The tests of the list itself write the list they mean.
fn settings() -> Settings {
    Settings {
        recursion: everybody(),
        // Every address asks the zones too, as every zone let it before the default narrowed.
        // The tests of `query_from` write the list they mean.
        zone_query_from: vec![
            dns_proto::IpNet::parse("0.0.0.0/0").expect("a range"),
            dns_proto::IpNet::parse("::/0").expect("a range"),
        ],
        // No limit, for the same reason: a test that sends a hundred misses from one address
        // is about the misses. The tests of the limits write the limits they mean.
        rates: tadoru_core::RateLimits::off(),
        ..Settings::default()
    }
}

/// A service running [`settings`], which is where nearly every test below starts.
fn service() -> DnsService {
    DnsService::new().built_with(settings())
}

/// A table of one client, holding one exact address.
///
/// Built here rather than read from a file, because `pipeline` cannot name `config`
/// and the table is what this crate reads.
fn named(name: &str, address: &str) -> tadoru_core::Clients {
    let mut clients = tadoru_core::Clients::default();
    let id = clients
        .add(
            ClientName::new(name).expect("a name this test wrote"),
            tadoru_core::GroupId::DEFAULT,
        )
        .expect("an empty table takes a name");
    clients
        .claim_address(address.parse().expect("valid address"), id)
        .expect("an empty table takes an address");
    clients
}

fn query_for(name: &[u8], qtype: RecordType) -> Vec<u8> {
    let mut bytes = vec![0x12, 0x34, 0x01, 0x00];
    bytes.extend_from_slice(&1u16.to_be_bytes());
    bytes.extend_from_slice(&0u16.to_be_bytes());
    bytes.extend_from_slice(&0u16.to_be_bytes());
    bytes.extend_from_slice(&0u16.to_be_bytes());
    bytes.extend_from_slice(name);
    bytes.extend_from_slice(&qtype.value().to_be_bytes());
    bytes.extend_from_slice(&Class::IN.value().to_be_bytes());
    bytes
}

/// A query carrying an OPT record that advertises `payload`.
///
/// Without one the peer is held to 512 bytes, so a test that means to
/// exercise a larger budget has to send this.
fn query_with_edns(name: &[u8], qtype: RecordType, payload: u16) -> Vec<u8> {
    let mut bytes = query_for(name, qtype);
    bytes[10..12].copy_from_slice(&1u16.to_be_bytes()); // arcount
    bytes.push(0); // root owner name
    bytes.extend_from_slice(&41u16.to_be_bytes()); // OPT
    bytes.extend_from_slice(&payload.to_be_bytes()); // the advertised size
    bytes.extend_from_slice(&0u32.to_be_bytes()); // version, flags
    bytes.extend_from_slice(&0u16.to_be_bytes()); // no options
    bytes
}

/// A query with the DNSSEC OK bit set, which is the top bit of the OPT record's flags.
///
/// The TTL field of an OPT record carries the extended response code, the version and then the
/// flags, so the bit sits in the last two of those four bytes.
fn query_with_dnssec_ok(name: &[u8], qtype: RecordType) -> Vec<u8> {
    let mut bytes = query_with_edns(name, qtype, 1232);
    let ttl = bytes.len() - 6;
    bytes[ttl..ttl + 4].copy_from_slice(&0x0000_8000u32.to_be_bytes());
    bytes
}

/// A DS query for `home.arpa` with the DNSSEC OK bit set leaves this server.
///
/// RFC 8375 section 4 item B: that question must get the real answer, with the records that
/// prove no DS record exists. The proof lives in the `arpa` zone, so the served zone cannot
/// write it. Every other question for the name stays here, which
/// the second half asserts.
#[tokio::test]
async fn a_ds_query_for_home_arpa_with_dnssec_ok_goes_upstream() {
    let upstream = fake_upstream([198, 51, 100, 7]).await;
    let service = forwarding_suffixes(served_zones_from(&[]), Vec::new(), vec![upstream]);

    // With the bit, it reaches the upstream, which answers this test's address.
    let query = query_with_dnssec_ok(b"\x04home\x04arpa\x00", RecordType::DS);
    let mut out = Vec::new();
    service
        .handle(&query, context(Transport::Udp), &mut out)
        .await;
    let message = Message::parse(&out).unwrap();
    assert_eq!(message.rcode(), Rcode::NOERROR, "{message:?}");
    assert!(
        !message.flags.authoritative(),
        "the answer came from the upstream"
    );

    // Without the bit, the served zone answers, and it holds no DS record.
    let query = query_for(b"\x04home\x04arpa\x00", RecordType::DS);
    let mut out = Vec::new();
    service
        .handle(&query, context(Transport::Udp), &mut out)
        .await;
    let message = Message::parse(&out).unwrap();
    assert_eq!(message.rcode(), Rcode::NOERROR, "the apex exists");
    assert!(message.answers.is_empty(), "and holds no DS record");
    assert!(message.flags.authoritative(), "this server holds the zone");

    // And a name under it keeps its own answer, bit or no bit. The exception is the one name.
    let query = query_with_dnssec_ok(b"\x03nas\x04home\x04arpa\x00", RecordType::DS);
    let mut out = Vec::new();
    service
        .handle(&query, context(Transport::Udp), &mut out)
        .await;
    let message = Message::parse(&out).unwrap();
    assert_eq!(message.rcode(), Rcode::NXDOMAIN);
    assert!(message.flags.authoritative());
}

/// The recursion list applies to that DS query, because it leaves the machine.
#[tokio::test]
async fn a_client_outside_the_list_is_refused_for_the_home_arpa_ds_query() {
    let upstream = fake_upstream([198, 51, 100, 7]).await;
    let service = service().with_upstreams(vec![upstream]);
    let settings = Settings {
        zones: served_zones_from(&[]),
        recursion: tadoru_core::Recursion::default(),
        ..settings_of(&service)
    };
    let service = service.built_with(settings);
    let query = query_with_dnssec_ok(b"\x04home\x04arpa\x00", RecordType::DS);

    let outside = context(Transport::Udp).with_client(crate::tests::peer(
        "198.51.100.9:53535".parse().expect("valid address"),
    ));
    let mut out = Vec::new();
    service.handle(&query, outside, &mut out).await;
    assert_eq!(
        Message::parse(&out).unwrap().rcode(),
        Rcode::REFUSED,
        "a stranger does not get this server to ask the arpa zone for them"
    );
}

/// The same, with an EDNS version number the caller chooses. The OPT
/// record's TTL field carries the extended response code, then the
/// version, then the flags.
fn query_with_edns_version(name: &[u8], qtype: RecordType, version: u8) -> Vec<u8> {
    let mut bytes = query_with_edns(name, qtype, 1232);
    let ttl = bytes.len() - 6;
    bytes[ttl + 1] = version;
    bytes
}

/// A query whose OPT record asks for DNSSEC records.
fn query_with_dnssec(name: &[u8], qtype: RecordType) -> Vec<u8> {
    let mut bytes = query_with_edns(name, qtype, 1232);
    // The DO bit is the top bit of the OPT record's flags, which are the
    // last two bytes of its TTL field.
    let flags = bytes.len() - 4;
    bytes[flags] |= 0b1000_0000;
    bytes
}

async fn answer(query: &[u8], transport: Transport) -> (Response, Vec<u8>) {
    answer_within(query, transport, Edns::DEFAULT_PAYLOAD_SIZE).await
}

/// Answer with `server_limit` as what this server is willing to send over
/// UDP, which is the other half of the budget.
async fn answer_within(
    query: &[u8],
    transport: Transport,
    server_limit: u16,
) -> (Response, Vec<u8>) {
    let mut out = Vec::new();
    let ctx = context(transport).with_max_udp_payload(server_limit);
    let service = service();
    service.reload(
        Revision::new(1),
        Settings {
            zones: zoned(),
            // The server's own limit is the setting, under a cap of the listener as large.
            edns_answer_payload: server_limit,
            ..settings()
        },
    );
    let response = service.handle(query, ctx, &mut out).await;
    (response, out)
}

/// The service reads the connection cap of the policy it runs, and the read takes nothing: a
/// client at its cap reads `false`, and reads `true` again once its connection closes.
#[test]
fn the_service_reads_the_connection_cap_of_its_policy() {
    let service = service();
    let client: std::net::IpAddr = "192.0.2.1".parse().unwrap();
    service.reload(
        Revision::new(1),
        Settings {
            rates: tadoru_core::RateLimits::off().with_connections(1),
            ..settings()
        },
    );
    assert!(service.admits_connection(client));
    assert!(
        service.admits_connection(client),
        "the first read took a place"
    );
    let permit = service.admit_connection(client).unwrap();
    assert!(!service.admits_connection(client));
    drop(permit);
    assert!(service.admits_connection(client));
}

/// A relayed connection is charged to the client its header names, and only while the load
/// balancer is listed. A relay that a revision removed spends nothing of the client's budget.
#[test]
fn a_relayed_connection_is_charged_to_its_client_while_listed() {
    let service = service();
    let balancer: std::net::IpAddr = "192.0.2.10".parse().unwrap();
    let client: std::net::IpAddr = "198.51.100.7".parse().unwrap();
    service.reload(
        Revision::new(1),
        Settings {
            rates: tadoru_core::RateLimits::off().with_connections(1),
            ..settings()
        },
    );
    assert!(
        service.admit_relayed_connection(balancer, client).is_none(),
        "unlisted"
    );
    assert!(
        service.admits_connection(client),
        "the unlisted relay spent the budget"
    );
    service.reload(
        Revision::new(2),
        Settings {
            rates: tadoru_core::RateLimits::off().with_connections(1),
            proxy_protocol_from: vec![dns_proto::IpNet::parse("192.0.2.10").unwrap()],
            ..settings()
        },
    );
    let permit = service
        .admit_relayed_connection(balancer, client)
        .expect("listed");
    assert!(
        !service.admits_connection(client),
        "the client was not charged"
    );
    assert!(
        service.admits_connection(balancer),
        "the balancer was charged"
    );
    drop(permit);
}

/// The list of load balancers comes from the policy that runs now, so a revision that adds a
/// source changes the next connection from it. A peer in the mapped form matches its IPv4
/// entry.
#[test]
fn a_revision_changes_who_must_send_a_proxy_header() {
    let service = service();
    let balancer: std::net::IpAddr = "192.0.2.10".parse().unwrap();
    let mapped: std::net::IpAddr = "::ffff:192.0.2.10".parse().unwrap();
    service.reload(Revision::new(1), settings());
    assert!(!service.expects_proxy_header(balancer));
    service.reload(
        Revision::new(2),
        Settings {
            proxy_protocol_from: vec![dns_proto::IpNet::parse("192.0.2.0/28").unwrap()],
            ..settings()
        },
    );
    assert!(service.expects_proxy_header(balancer));
    assert!(service.expects_proxy_header(mapped));
    assert!(!service.expects_proxy_header("192.0.2.16".parse().unwrap()));
    service.reload(Revision::new(3), settings());
    assert!(!service.expects_proxy_header(balancer));
}

/// How many addresses `big.example.test` holds.
///
/// Each record costs sixteen bytes once its owner name is a pointer, so this is about two
/// kilobytes: over the 1232 byte default, and well over the 512 byte floor. One name, one
/// type, one class, so it is a single record set, and the writer drops a set whole rather
/// than in part.
const BIG_ANSWER_RECORDS: u8 = 120;

/// The zone the tests answer from: `example.test`.
///
/// A real zone, read from a master file the way a revision reads one.
///
/// It holds what the tests need. The apex has one address. `big` has enough of them that
/// the answer does not fit a UDP datagram, which is what the truncation tests are about.
/// `files` is an alias inside the zone, `away` is one that leaves it, and `a.b` makes
/// `b.example.test` a name that exists with nothing on it.
///
/// The apex address is not `127.0.0.1`, which is what the deleted phase-01 stub answered
/// with. A test asserting that address passes on a server that grew a compiled-in answer
/// back, and it is the zone being read that these tests are about. Found by review.
fn zoned() -> Arc<zone::Zones> {
    let mut text = String::from(
        "$TTL 300\n\
         @     IN SOA ns.example.test. admin.example.test. ( 1 3600 600 604800 300 )\n\
         @     IN NS  ns.example.test.\n\
         @     IN A   192.168.1.1\n\
         ns    IN A   192.168.1.1\n\
         nas   IN A   192.168.1.10\n\
         nas   IN AAAA 2001:db8::10\n\
         files IN CNAME nas\n\
         away  IN CNAME outside.example.com.\n\
         a.b   IN TXT \"so b.example.test is a name with nothing on it\"\n",
    );
    for last in 1..=BIG_ANSWER_RECORDS {
        text.push_str(&format!("big IN A 10.0.0.{last}\n"));
    }
    zones_from(&[("example-test", "example.test.", &text)])
}

/// One `Zones` from a master file per zone, as the directory name, the apex and the text.
///
/// The built-in locally served zones stay out, so a test sees the zones it wrote and
/// nothing else. [`served_zones_from`] is the one that puts them in.
fn zones_from(each: &[(&str, &str, &str)]) -> Arc<zone::Zones> {
    built(each, zone::Served::Upstream)
}

/// One `Zones` from a master file per zone, beside the built-in locally served zones.
fn served_zones_from(each: &[(&str, &str, &str)]) -> Arc<zone::Zones> {
    built(each, zone::Served::Locally)
}

fn built(each: &[(&str, &str, &str)], served: zone::Served) -> Arc<zone::Zones> {
    let read = each
        .iter()
        .map(|(id, apex, text)| {
            zone::Zone::read(
                zone::ZoneId::new(id).expect("an id this test wrote"),
                Name::from_text(apex).expect("a name this test wrote"),
                text,
            )
            .expect("a zone this test wrote")
        })
        .collect();
    Arc::new(zone::Zones::new(read, served).expect("zones this test wrote"))
}

/// The observed part of an identity is the three things about the sender,
/// and none of the two about the answer.
#[test]
fn the_observed_part_carries_the_socket_and_nothing_else() {
    let ctx = context(Transport::Tcp);
    let observed = ctx.observed();
    assert_eq!(observed.client, ctx.client());
    assert_eq!(observed.arrived_on, ctx.arrived_on());
    assert_eq!(observed.transport, Transport::Tcp);
}

/// A query with many questions gets FORMERR, and the response echoes every
/// question it was sent. That echo can be larger than the budget, and the
/// failure path used to write it unbounded: a datagram bigger than the
/// client asked for, and this server amplifying by the size of the question
/// section. The `pipeline` fuzz target found it in seconds.
#[tokio::test]
async fn a_failure_answer_never_leaves_the_udp_budget() {
    // Twenty questions, each with a name of its own, so the section the
    // response has to echo is larger than the budget even after compression.
    const QUESTIONS: u16 = 20;
    let mut query = vec![0x12, 0x34, 0x01, 0x00];
    query.extend_from_slice(&QUESTIONS.to_be_bytes()); // qdcount
    query.extend_from_slice(&0u16.to_be_bytes());
    query.extend_from_slice(&0u16.to_be_bytes());
    query.extend_from_slice(&0u16.to_be_bytes());
    for n in 0..QUESTIONS {
        let label = format!("question-number-{n}-padded-out-to-be-long");
        query.push(label.len() as u8);
        query.extend_from_slice(label.as_bytes());
        query.extend_from_slice(b"\x07example\x04test\x00");
        query.extend_from_slice(&RecordType::A.value().to_be_bytes());
        query.extend_from_slice(&Class::IN.value().to_be_bytes());
    }

    let (response, out) = answer_within(&query, Transport::Udp, 512).await;

    // Whatever it decides, it must not put an oversized datagram on the wire.
    match response {
        Response::Drop => assert!(out.is_empty(), "silence means no bytes"),
        Response::Answered => {
            assert!(out.len() <= 512, "wrote {} bytes into 512", out.len());
            let message = Message::parse(&out).expect("an answer must parse");
            assert_eq!(message.rcode(), Rcode::FORMERR);
        }
        Response::AnsweredThenClose => unreachable!("a datagram never ends a connection"),
        Response::Close => unreachable!("a plain datagram carries no claim"),
    }
}

/// The oversized name is the fixture that shows a truncated answer on the
/// wire. The budget is the smaller of what the peer asks for
/// and what this server will send, and a peer that sends no OPT record is
/// held to 512 bytes, so each of those gets its own case. Without them, a
/// server that always clamped UDP to 512 would pass.
#[tokio::test]
async fn the_oversized_name_truncates_on_every_udp_budget() {
    const BIG: &[u8] = b"\x03big\x07example\x04test\x00";
    let server_limit = Edns::DEFAULT_PAYLOAD_SIZE;

    let cases = [
        (
            "no OPT record, so 512",
            query_for(BIG, RecordType::A),
            512usize,
        ),
        (
            "OPT asking for 512",
            query_with_edns(BIG, RecordType::A, 512),
            512,
        ),
        (
            "OPT asking for the default",
            query_with_edns(BIG, RecordType::A, server_limit),
            usize::from(server_limit),
        ),
        (
            "OPT asking for more than we send",
            query_with_edns(BIG, RecordType::A, 4096),
            usize::from(server_limit),
        ),
    ];

    for (label, query, budget) in cases {
        let (response, out) = answer_within(&query, Transport::Udp, server_limit).await;

        assert_eq!(response, Response::Answered, "{label}");
        assert!(out.len() <= budget, "{label}: wrote {} bytes", out.len());

        let message = Message::parse(&out).expect("a truncated answer still parses");
        assert!(message.flags.truncated(), "{label}: the client must retry");
        assert!(
            message.answers.is_empty(),
            "{label}: one record set is written whole or not at all"
        );
    }
}

/// The other side of the same rule: raise both halves of the budget above
/// the answer and it goes out over UDP whole, with no TC bit. Without this
/// the truncation cases above would also pass on a server that never
/// answers anything.
#[tokio::test]
async fn the_oversized_name_fits_udp_when_the_budget_is_large_enough() {
    const BIG: &[u8] = b"\x03big\x07example\x04test\x00";
    let query = query_with_edns(BIG, RecordType::A, 4096);

    let (response, out) = answer_within(&query, Transport::Udp, 4096).await;

    assert_eq!(response, Response::Answered);
    let message = Message::parse(&out).expect("the whole answer parses");
    assert!(
        !message.flags.truncated(),
        "it fits, so nothing was dropped"
    );
    assert_eq!(message.answers.len(), usize::from(BIG_ANSWER_RECORDS));
    assert!(
        out.len() > usize::from(Edns::DEFAULT_PAYLOAD_SIZE),
        "the fixture has to exceed the default budget, or it proves nothing"
    );
}

/// A stream transport has no datagram limit, so the whole set goes out.
#[tokio::test]
async fn the_oversized_name_fits_on_tcp() {
    let query = query_for(b"\x03big\x07example\x04test\x00", RecordType::A);

    let (response, out) = answer(&query, Transport::Tcp).await;

    assert_eq!(response, Response::Answered);
    let message = Message::parse(&out).expect("the whole answer parses");
    assert!(!message.flags.truncated());
    assert_eq!(message.answers.len(), usize::from(BIG_ANSWER_RECORDS));
}

/// The options of the OPT record of `bytes`, in order, as codes and lengths.
fn options_of(bytes: &[u8]) -> Vec<(u16, usize)> {
    Message::parse(bytes)
        .expect("the answer parses")
        .edns
        .iter()
        .flat_map(|edns| edns.options())
        .map(|(code, value)| (code, value.len()))
        .collect()
}

/// `query_with_edns` with a padding option of `len` zero octets in its OPT record.
fn query_with_padding(name: &[u8], qtype: RecordType, len: u16) -> Vec<u8> {
    let mut bytes = query_with_edns(name, qtype, 1232);
    let rdlength = bytes.len() - 2;
    bytes[rdlength..].copy_from_slice(&(4 + len).to_be_bytes());
    bytes.extend_from_slice(&dns_proto::PADDING.to_be_bytes());
    bytes.extend_from_slice(&len.to_be_bytes());
    bytes.extend(std::iter::repeat_n(0, usize::from(len)));
    bytes
}

/// An answer over DoT, DoH or DoQ to a query with an OPT record goes out padded to a block of
/// 468, with the padding option last. Plain UDP and TCP never pad, even for a query that
/// carried a padding option. A query with no OPT record gets no padding on any transport.
#[tokio::test]
async fn an_encrypted_transport_pads_the_answer_and_a_plain_one_does_not() {
    let name = b"\x07example\x04test\x00";
    let query = query_with_edns(name, RecordType::A, 1232);
    for transport in [
        Transport::Tls,
        Transport::Https,
        Transport::Quic,
        Transport::Http3,
    ] {
        let (response, out) = answer(&query, transport).await;
        assert_eq!(response, Response::Answered);
        assert_eq!(out.len(), 468, "{transport:?}");
        let options = options_of(&out);
        assert_eq!(options.len(), 1, "{transport:?}");
        assert_eq!(
            options[0],
            (dns_proto::PADDING, 468 - 4 - unpadded_len(&out))
        );
        assert_eq!(Message::parse(&out).unwrap().answers.len(), 1);
    }

    let padded = query_with_padding(name, RecordType::A, 40);
    for transport in [Transport::Udp, Transport::Tcp] {
        let (response, out) = answer(&padded, transport).await;
        assert_eq!(response, Response::Answered);
        assert!(out.len() < 468, "{transport:?} padded to {}", out.len());
        assert_eq!(options_of(&out), [], "{transport:?}");
    }

    let plain = query_for(name, RecordType::A);
    let (_, unpadded) = answer(&plain, Transport::Udp).await;
    for transport in [
        Transport::Tls,
        Transport::Https,
        Transport::Quic,
        Transport::Http3,
    ] {
        let (response, out) = answer(&plain, transport).await;
        assert_eq!(response, Response::Answered);
        assert_eq!(out, unpadded, "{transport:?}");
        assert!(Message::parse(&out).unwrap().edns.is_none());
    }
}

/// A query over DoH on HTTP/3 reads `encrypted_recursion`, as every encrypted transport does,
/// and plain UDP and TCP read `recursion`. The two lists are told apart by where they live.
/// Break: `Http3` under `recursion`.
#[test]
fn http3_reads_the_encrypted_list_of_recursion() {
    let settings = Settings::default();
    for transport in [Transport::Udp, Transport::Tcp] {
        assert!(std::ptr::eq(
            settings.recursion_for(transport),
            &settings.recursion
        ));
    }
    for transport in [
        Transport::Tls,
        Transport::Https,
        Transport::Quic,
        Transport::Http3,
    ] {
        assert!(
            std::ptr::eq(
                settings.recursion_for(transport),
                &settings.encrypted_recursion
            ),
            "{transport:?}"
        );
    }
}

/// The SERVFAIL that replaces an answer goes through the same helper, so it is padded on DoT
/// too. The path that reaches it in `handle` needs a query with no OPT record, which is never
/// padded, so this test calls the helper with a query that has one.
#[test]
fn the_helper_pads_a_servfail_as_it_pads_an_answer() {
    let bytes = query_with_edns(b"\x07example\x04test\x00", RecordType::A, 1232);
    let query = Message::parse(&bytes).unwrap();
    let mut failure = Message::response_to(&query, Edns::DEFAULT_PAYLOAD_SIZE);
    failure.set_rcode(Rcode::SERVFAIL);
    let mut out = Vec::new();
    let written = write_answer(&failure, &query, Transport::Tls, &mut out, MAX_MESSAGE_LEN)
        .expect("the failure writes");
    assert_eq!(written.padded, dns_proto::Padded::Yes);
    assert_eq!(out.len(), 468);
    assert_eq!(Message::parse(&out).unwrap().rcode(), Rcode::SERVFAIL);
}

/// The length `bytes` has without the 4 octets of the header of its padding option and the
/// octets in it.
fn unpadded_len(bytes: &[u8]) -> usize {
    let message = Message::parse(bytes).expect("the answer parses");
    let mut plain = message.clone();
    plain.edns = plain.edns.as_ref().map(Edns::without_padding);
    let mut out = Vec::new();
    plain.write(&mut out).expect("the answer writes");
    out.len()
}

/// DoT pads up to the size the query advertised, and DoH, on both versions of HTTP, and DoQ up
/// to the message limit. An answer of 1389 octets to a query that advertised 1232 goes out
/// unpadded over DoT, because it is past that ceiling. It goes out at 1404 over DoH and DoQ,
/// which is three blocks. Break: the ceiling of `Http3` that is the advertised size.
#[tokio::test]
async fn the_ceiling_of_the_padding_follows_the_transport() {
    let mut text = String::from(
        "$TTL 300\n\
         @   IN SOA ns.example.test. admin.example.test. ( 1 3600 600 604800 300 )\n\
         @   IN NS  ns.example.test.\n",
    );
    for last in 1..=84 {
        text.push_str(&format!("mid IN A 10.0.1.{last}\n"));
    }
    let service = serving(
        zones_from(&[("example-test", "example.test.", &text)]),
        vec![],
    );
    let query = query_with_edns(b"\x03mid\x07example\x04test\x00", RecordType::A, 1232);
    let mut sizes = Vec::new();
    for transport in [
        Transport::Tcp,
        Transport::Tls,
        Transport::Https,
        Transport::Quic,
        Transport::Http3,
    ] {
        let mut out = Vec::new();
        let response = service.handle(&query, context(transport), &mut out).await;
        assert_eq!(response, Response::Answered);
        assert_eq!(Message::parse(&out).unwrap().answers.len(), 84);
        sizes.push(out.len());
    }
    assert_eq!(sizes, [1389, 1389, 1404, 1404, 1404]);
}

#[tokio::test]
async fn answers_the_test_zone() {
    let query = query_for(b"\x07example\x04test\x00", RecordType::A);
    let (response, out) = answer(&query, Transport::Udp).await;

    assert_eq!(response, Response::Answered);
    let message = Message::parse(&out).unwrap();
    assert_eq!(message.id, 0x1234, "the identifier is echoed");
    assert_eq!(message.flags.kind(), MessageKind::Response);
    assert!(message.flags.authoritative());
    assert_eq!(message.rcode(), Rcode::NOERROR);
    assert_eq!(message.answers.len(), 1);
    assert!(
        matches!(
            message.answers[0].rdata,
            RData::A(address) if address == std::net::Ipv4Addr::new(192, 168, 1, 1)
        ),
        "the apex address the master file states"
    );
    assert_eq!(message.questions, Message::parse(&query).unwrap().questions);
}

/// A service answering from these zones, and forwarding to these upstreams.
///
/// An empty upstream list is a server with no forwarder, which is what the tests of a name
/// outside every zone need.
fn serving(zones: Arc<zone::Zones>, upstreams: Vec<Upstream>) -> DnsService {
    let service = service().with_upstreams(upstreams);
    let settings = Settings {
        zones,
        ..settings_of(&service)
    };
    service.built_with(settings)
}

/// The defaults with the test zone in them.
///
/// For a test that changes one field and spells the rest. `settings()` holds no
/// zone, so a test that asked for `example.test` under it lost the answer it was about.
fn zoned_settings() -> Settings {
    Settings {
        zones: zoned(),
        ..settings()
    }
}

/// The SOA of the zone that said no, with the negative lifetime rather than its own TTL.
///
/// [RFC 2308](https://datatracker.ietf.org/doc/html/rfc2308) section 3 puts it in the
/// authority section of both negative answers, which is what a resolver caches the denial
/// against. This zone states a TTL of 300 and a minimum of 60, so 60 is the number that
/// proves the pipeline sends the smaller of the two.
#[tokio::test]
async fn a_negative_answer_carries_the_soa_of_the_zone_that_denied_it() {
    let zones = zones_from(&[(
        "example-test",
        "example.test.",
        "$TTL 300\n\
         @   IN SOA ns.example.test. admin.example.test. ( 1 3600 600 604800 60 )\n\
         @   IN NS  ns.example.test.\n\
         nas IN A   192.168.1.10\n",
    )]);
    let service = serving(zones, Vec::new());

    for (name, qtype, rcode) in [
        (
            b"\x07nothing\x07example\x04test\x00".as_slice(),
            RecordType::A,
            Rcode::NXDOMAIN,
        ),
        (
            b"\x03nas\x07example\x04test\x00".as_slice(),
            RecordType::MX,
            Rcode::NOERROR,
        ),
    ] {
        let message = answer_from(&service, &query_for(name, qtype)).await;

        assert_eq!(message.rcode(), rcode);
        assert!(message.answers.is_empty(), "{rcode:?} answers with nothing");
        assert!(message.flags.authoritative(), "{rcode:?} is our own answer");
        assert_eq!(message.authorities.len(), 1, "{rcode:?} carries one record");
        let soa = &message.authorities[0];
        assert_eq!(soa.name.to_string(), "example.test.", "{rcode:?}");
        assert!(matches!(soa.rdata, RData::Soa(_)), "{rcode:?}");
        assert_eq!(soa.ttl.seconds(), 60, "{rcode:?} takes the smaller number");
    }
}

/// A name that exists because something is under it is NODATA, not NXDOMAIN.
///
/// `a.b.example.test` makes `b.example.test` a name with no records on it, which [RFC
/// 1034](https://datatracker.ietf.org/doc/html/rfc1034) section 4.3.2 answers NOERROR. A
/// resolver told NXDOMAIN caches the denial for the whole subtree and stops asking for
/// `a.b.example.test` as well.
#[tokio::test]
async fn an_empty_non_terminal_is_nodata_rather_than_nxdomain() {
    let service = serving(zoned(), Vec::new());
    let query = query_for(b"\x01b\x07example\x04test\x00", RecordType::A);

    let message = answer_from(&service, &query).await;

    assert_eq!(message.rcode(), Rcode::NOERROR);
    assert!(message.answers.is_empty());
    assert_eq!(message.authorities.len(), 1, "the SOA is still there");
    assert_eq!(message.authorities[0].name.to_string(), "example.test.");
    assert!(matches!(message.authorities[0].rdata, RData::Soa(_)));
}

/// The zone of the ANAME tests: an owner at the apex beside the SOA, the NS set and an MX, a
/// wildcard owner beside a TXT record, and an alias that leads to the apex.
fn aname_zone() -> Arc<zone::Zones> {
    zones_from(&[(
        "example-test",
        "example.test.",
        "$TTL 300\n\
         @   IN SOA ns.example.test. admin.example.test. ( 1 3600 600 604800 60 )\n\
         @   IN NS  ns.example.test.\n\
         @   IN ANAME lb.example.net.\n\
         @   IN MX  10 mail.example.net.\n\
         *.w IN ANAME lb.example.net.\n\
         *.w IN TXT \"any\"\n\
         www IN CNAME @\n",
    )])
}

/// The set of `owner` in the zone of the ANAME tests, fresh for `fresh` and kept a day.
fn flatten(service: &DnsService, owner: &str, a: &[&str], aaaa: &[&str], fresh: Duration) {
    let now = Instant::now();
    let key = flattened::OwnerKey::new(
        zone::ZoneId::new("example-test").expect("an id"),
        Name::from_text(owner).expect("a name"),
    );
    service.flattened().add(key.clone());
    let written = service.flattened().insert(
        &key,
        service.revision(),
        flattened::FlatSet::new(
            a.iter()
                .map(|text| text.parse().expect("an address"))
                .collect(),
            aaaa.iter()
                .map(|text| text.parse().expect("an address"))
                .collect(),
            now + fresh,
            now + Duration::from_secs(86_400),
        ),
    );
    assert!(written, "the slot of {owner}");
}

/// The text of each answer record, as owner, lifetime, type and data, in the order sent.
fn lines(message: &Message<'_>) -> Vec<String> {
    message
        .answers
        .iter()
        .map(|record| {
            format!(
                "{} {} {} {}",
                record.name,
                record.ttl.seconds(),
                record.record_type(),
                record.rdata
            )
        })
        .collect()
}

/// An A or AAAA question at an owner answers the addresses of that family from the set, owned
/// by the owner, with the AA bit and the time left on the set as the lifetime. ANY carries the
/// records of the name and both families, and never an ANAME. An alias to the owner leads to
/// the same addresses.
#[tokio::test]
async fn an_aname_owner_answers_the_addresses_of_its_set() {
    let service = serving(aname_zone(), Vec::new());
    flatten(
        &service,
        "example.test",
        &["192.0.2.2", "192.0.2.1"],
        &["2001:db8::1"],
        Duration::from_secs(120),
    );
    let apex = b"\x07example\x04test\x00".as_slice();

    let message = answer_from(&service, &query_for(apex, RecordType::A)).await;
    assert_eq!(message.rcode(), Rcode::NOERROR);
    assert!(message.flags.authoritative());
    let answered = lines(&message);
    assert!(
        answered
            == [
                "example.test. 119 A 192.0.2.1",
                "example.test. 119 A 192.0.2.2"
            ]
            || answered
                == [
                    "example.test. 120 A 192.0.2.1",
                    "example.test. 120 A 192.0.2.2"
                ],
        "{answered:?}"
    );

    let message = answer_from(&service, &query_for(apex, RecordType::AAAA)).await;
    assert_eq!(message.answers.len(), 1);
    assert!(matches!(message.answers[0].rdata, RData::Aaaa(_)));

    let message = answer_over_tcp(&service, &query_for(apex, RecordType::ANY)).await;
    let mut types: Vec<RecordType> = message
        .answers
        .iter()
        .map(|record| record.record_type())
        .collect();
    types.sort_by_key(|rtype| rtype.value());
    assert_eq!(
        types,
        [
            RecordType::A,
            RecordType::A,
            RecordType::NS,
            RecordType::SOA,
            RecordType::MX,
            RecordType::AAAA
        ]
    );

    let www = b"\x03www\x07example\x04test\x00".as_slice();
    let message = answer_from(&service, &query_for(www, RecordType::A)).await;
    assert!(matches!(message.answers[0].rdata, RData::Cname(_)));
    assert_eq!(message.answers.len(), 3);
    assert_eq!(message.answers[1].name.to_string(), "example.test.");
}

/// A family that the set does not hold answers NODATA with the SOA, as a name with no record
/// of that type does, after any alias that led there. The SOA holds no longer than the set.
#[tokio::test]
async fn a_family_with_no_address_answers_nodata() {
    let service = serving(aname_zone(), Vec::new());
    flatten(
        &service,
        "example.test",
        &["192.0.2.1"],
        &[],
        Duration::from_secs(120),
    );
    let apex = b"\x07example\x04test\x00".as_slice();
    let message = answer_from(&service, &query_for(apex, RecordType::AAAA)).await;
    assert_eq!(message.rcode(), Rcode::NOERROR);
    assert!(message.answers.is_empty());
    assert!(message.flags.authoritative());
    assert!(matches!(message.authorities[0].rdata, RData::Soa(_)));
    // The zone denies for 60 seconds, and the set holds for 120.
    assert_eq!(message.authorities[0].ttl.seconds(), 60);

    // An alias that leads to the owner keeps itself in the answer, beside the SOA.
    let www = b"\x03www\x07example\x04test\x00".as_slice();
    let message = answer_from(&service, &query_for(www, RecordType::AAAA)).await;
    assert_eq!(message.rcode(), Rcode::NOERROR);
    assert_eq!(message.answers.len(), 1);
    assert!(matches!(message.answers[0].rdata, RData::Cname(_)));
    assert!(matches!(message.authorities[0].rdata, RData::Soa(_)));

    // A set with less time left than the denial of the zone shortens the denial.
    flatten(
        &service,
        "example.test",
        &["192.0.2.1"],
        &[],
        Duration::from_millis(20_500),
    );
    let message = answer_from(&service, &query_for(apex, RecordType::AAAA)).await;
    let left = message.authorities[0].ttl.seconds();
    assert!((19..=20).contains(&left), "{left}");
}

/// A name under a wildcard owner answers the set of the wildcard owner, owned by the name that
/// was asked for.
#[tokio::test]
async fn a_wildcard_aname_answers_a_name_under_it() {
    let service = serving(aname_zone(), Vec::new());
    flatten(
        &service,
        "*.w.example.test",
        &["192.0.2.7"],
        &[],
        Duration::from_secs(120),
    );
    let under = b"\x01a\x01w\x07example\x04test\x00".as_slice();
    let message = answer_from(&service, &query_for(under, RecordType::A)).await;
    assert_eq!(message.answers.len(), 1);
    assert_eq!(message.answers[0].name.to_string(), "a.w.example.test.");
    assert!(matches!(message.answers[0].rdata, RData::A(_)));
    let message = answer_over_tcp(&service, &query_for(under, RecordType::ANY)).await;
    let mut types: Vec<RecordType> = message
        .answers
        .iter()
        .map(|record| record.record_type())
        .collect();
    types.sort_by_key(|rtype| rtype.value());
    assert_eq!(types, [RecordType::A, RecordType::TXT]);
    assert!(
        message
            .answers
            .iter()
            .all(|record| record.name.to_string() == "a.w.example.test.")
    );
}

/// The lifetime of an answer follows the set: zero for a set whose lifetime ran out within the
/// wait for its next lookup, 30 seconds for a set whose lookup failed, and the seconds left for
/// a stale set near its stale limit.
#[tokio::test]
async fn an_answer_from_a_set_carries_the_lifetime_of_the_set() {
    let service = serving(aname_zone(), Vec::new());
    let key = flattened::OwnerKey::new(
        zone::ZoneId::new("example-test").expect("an id"),
        Name::from_text("example.test").expect("a name"),
    );
    service.flattened().add(key.clone());
    let apex = b"\x07example\x04test\x00".as_slice();
    let address = || vec![std::net::Ipv4Addr::new(192, 0, 2, 1)];
    // Each set from its own reading of the clock, right before its query, so a slow run of an
    // earlier case cannot move the lifetime of a later one.
    let lifetime_zero =
        |now: Instant| flattened::FlatSet::read(address(), Vec::new(), now, Ttl::ZERO);
    let stale_for_an_hour = |now: Instant| {
        flattened::FlatSet::new(address(), Vec::new(), now, now + Duration::from_secs(3_600))
            .with_failed(true)
    };
    // Below the 30 seconds of a stale answer, and far enough from the limit for a slow runner.
    let stale_near_the_limit = |now: Instant| {
        flattened::FlatSet::new(address(), Vec::new(), now, now + Duration::from_secs(25))
            .with_failed(true)
    };
    // The highest lifetime of each case, and whether it counts down while the test runs.
    type Make<'a> = &'a dyn Fn(Instant) -> flattened::FlatSet;
    let cases: [(Make<'_>, u32, bool); 3] = [
        (&lifetime_zero, 0, false),
        (&stale_for_an_hour, 30, false),
        (&stale_near_the_limit, 25, true),
    ];
    for (make, highest, counts_down) in cases {
        let made = Instant::now();
        assert!(
            service
                .flattened()
                .insert(&key, service.revision(), make(made))
        );
        let message = answer_from(&service, &query_for(apex, RecordType::A)).await;
        assert_eq!(message.rcode(), Rcode::NOERROR);
        let ttl = message.answers[0].ttl.seconds();
        // A slow run moves a lifetime that counts down by the seconds it took, and no more.
        let taken = u32::try_from(made.elapsed().as_secs()).unwrap_or(u32::MAX);
        let lowest = match counts_down {
            true => highest.saturating_sub(taken + 1),
            false => highest,
        };
        assert!(
            (lowest..=highest).contains(&ttl),
            "{ttl} for {lowest}..={highest}"
        );
    }
}

/// The service with the zone of the ANAME tests, the default rebinding check, and `upstream`.
fn flattening(upstream: Upstream) -> DnsService {
    let service = service();
    service.reload(
        Revision::new(1),
        Settings {
            forwarding: Forwarding::to(vec![upstream]),
            rebinding: tadoru_core::Rebinding::default(),
            zones: aname_zone(),
            ..settings()
        },
    );
    service
}

/// The code and the answer section of one lookup of the flattening task.
async fn looked_up(service: &DnsService, target: &str, qtype: RecordType) -> (Rcode, usize) {
    match service.flatten_lookup(&name_of(target), qtype).await {
        Lookup::Answered { rcode, answers, .. } => (rcode, answers.len()),
        Lookup::Skipped => panic!("{target}: no place"),
    }
}

/// A lookup of the flattening task takes the path of a query with recursion: a target outside
/// the zones goes to the upstream, and an answer from there that points into this network is
/// refused by the rebinding check of its route, as it is for a client.
#[tokio::test]
async fn a_lookup_of_the_flattening_task_takes_the_path_of_a_query() {
    let (upstream, asked) =
        answering_upstream(vec![address_of("lb.example.net", [203, 0, 113, 9])]).await;
    let service = flattening(upstream);
    assert_eq!(
        looked_up(&service, "lb.example.net", RecordType::A).await,
        (Rcode::NOERROR, 1)
    );
    assert_eq!(asked.load(Ordering::Relaxed), 1);

    let (upstream, _) =
        answering_upstream(vec![address_of("lb.example.net", [192, 168, 1, 10])]).await;
    let service = flattening(upstream);
    assert_eq!(
        looked_up(&service, "lb.example.net", RecordType::A).await,
        (Rcode::SERVFAIL, 0)
    );
}

/// A lookup of the flattening task never reads a flattened set. A local alias to an owner fails
/// it, where a client gets the set, and so does an alias from outside that leads to an owner.
/// An alias to an owner off the chain of the target is no step of it, and fails nothing.
#[tokio::test]
async fn a_lookup_of_the_flattening_task_never_reads_a_set() {
    let (upstream, _) = answering_upstream(vec![alias("lb.example.net", "example.test")]).await;
    let service = flattening(upstream);
    flatten(
        &service,
        "example.test",
        &["192.0.2.1"],
        &[],
        Duration::from_secs(120),
    );
    let www = b"\x03www\x07example\x04test\x00".as_slice();
    let client = answer_from(&service, &query_for(www, RecordType::A)).await;
    assert_eq!(
        client.answers.len(),
        2,
        "a client gets the alias and the set"
    );
    assert_eq!(
        looked_up(&service, "www.example.test", RecordType::A).await,
        (Rcode::SERVFAIL, 0)
    );
    assert_eq!(
        looked_up(&service, "lb.example.net", RecordType::A).await,
        (Rcode::SERVFAIL, 0)
    );

    // An alias to an owner off the chain of the target is no step of it. The forward path
    // leaves such a record out of the answer, and the lookup stands.
    let (upstream, _) = answering_upstream(vec![
        address_of("lb.example.net", [203, 0, 113, 9]),
        alias("other.example.net", "example.test"),
    ])
    .await;
    let service = flattening(upstream);
    assert_eq!(
        looked_up(&service, "lb.example.net", RecordType::A).await,
        (Rcode::NOERROR, 1)
    );
}

/// A lookup of the flattening task whose chain from outside enters a stopped zone fails, at a
/// name that is no ANAME owner too. A stopped zone holds no record to tell an owner by. The
/// rebinding check is off, because its own reading of a stopped zone fails the lookup as well.
#[tokio::test]
async fn a_lookup_into_a_stopped_zone_fails() {
    let (upstream, _) = answering_upstream(vec![
        alias("lb.example.net", "x.example.test"),
        address_of("x.example.test", [203, 0, 113, 9]),
    ])
    .await;
    let service = flattening(upstream);
    let id = zone::ZoneId::new("example-test").expect("an id");
    let zones = service
        .settings()
        .zones
        .with_stopped(&[(id, Arc::from("damaged"))]);
    service.reload(
        Revision::new(2),
        Settings {
            zones: Arc::new(zones),
            rebinding: tadoru_core::Rebinding::new(false, Vec::new(), Vec::new(), Vec::new()),
            ..service.settings()
        },
    );
    assert_eq!(
        looked_up(&service, "lb.example.net", RecordType::A).await,
        (Rcode::SERVFAIL, 0)
    );
}

/// A lookup of the flattening task reads each name of its chain in the zone that answers it on
/// the query path. So a stopped zone at `arpa` does not fail a chain into `resolver.arpa`,
/// which the built-in zone answers, and a chain into the stopped zone itself still fails.
#[tokio::test]
async fn a_lookup_reads_resolver_arpa_beside_a_stopped_arpa() {
    let (upstream, asked) = answering_upstream(Vec::new()).await;
    let service = flattening(upstream);
    let zones = zones_from(&[
        (
            "arpa",
            "arpa.",
            "$TTL 300\n\
             @   IN SOA ns.example.test. admin.example.test. ( 1 3600 600 604800 60 )\n\
             @   IN NS  ns.example.test.\n\
             foo IN A   192.0.2.9\n",
        ),
        (
            "example-test",
            "example.test.",
            "$TTL 300\n\
             @          IN SOA ns.example.test. admin.example.test. ( 1 3600 600 604800 60 )\n\
             @          IN NS  ns.example.test.\n\
             ns         IN A   192.0.2.53\n\
             discovery  IN CNAME foo.resolver.arpa.\n\
             reverse    IN CNAME foo.arpa.\n",
        ),
    ]);
    let id = zone::ZoneId::new("arpa").expect("an id");
    let stopped = zones.with_stopped(&[(id, Arc::from("damaged"))]);
    let arpa = name_of("arpa");
    assert!(
        stopped
            .covering_in(&arpa, zone::Origin::Operator)
            .is_some_and(|zone| zone.stopped().is_some()),
        "the stop took"
    );
    // The served zone at `arpa` is the control: the chain into it reads its address.
    for (zones, reverse) in [
        (Arc::clone(&zones), (Rcode::NOERROR, 2)),
        (Arc::new(stopped), (Rcode::SERVFAIL, 0)),
    ] {
        service.reload(
            Revision::new(2),
            Settings {
                zones,
                ..service.settings()
            },
        );
        // The CNAME, and the NODATA of the built-in zone behind it (RFC 9462 section 6.4).
        assert_eq!(
            looked_up(&service, "discovery.example.test", RecordType::A).await,
            (Rcode::NOERROR, 1)
        );
        assert_eq!(
            looked_up(&service, "reverse.example.test", RecordType::A).await,
            reverse
        );
    }
    assert_eq!(asked.load(Ordering::Relaxed), 0, "every name is local");
}

/// The flattening task is background work. Where fewer than half the places are free, a lookup
/// that has to ask outside does not run, also behind a local alias. A local answer needs no
/// place.
#[tokio::test]
async fn a_lookup_of_the_flattening_task_needs_a_place() {
    let (upstream, asked) =
        answering_upstream(vec![address_of("lb.example.net", [203, 0, 113, 9])]).await;
    let service = flattening(upstream);
    service.reload(
        Revision::new(2),
        Settings {
            zones: zones_from(&[(
                "example-test",
                "example.test.",
                "$TTL 300\n\
                 @   IN SOA ns.example.test. admin.example.test. ( 1 3600 600 604800 60 )\n\
                 @   IN NS  ns.example.test.\n\
                 @   IN MX  10 mail.example.net.\n\
                 out IN CNAME lb.example.net.\n",
            )]),
            ..service.settings()
        },
    );
    let half = background_places(&service.settings());
    let _held: Vec<_> = (0..half)
        .map(|_| service.inner.capacity.start(usize::MAX).unwrap())
        .collect();
    for target in ["lb.example.net", "out.example.test"] {
        assert_eq!(
            service
                .flatten_lookup(&name_of(target), RecordType::A)
                .await,
            Lookup::Skipped,
            "{target}"
        );
    }
    assert_eq!(asked.load(Ordering::Relaxed), 0);
    // A target in a local zone needs no place, so it answers while the budget is full.
    assert_eq!(
        looked_up(&service, "example.test", RecordType::MX).await,
        (Rcode::NOERROR, 1)
    );
}

/// The lookups of the flattening task are no client's, so they charge no rate budget: with one
/// resolution a minute allowed, three lookups of three names that miss the cache all go out. A
/// cap of two leaves one place for them, and a cap of one leaves none.
#[tokio::test]
async fn the_lookups_of_the_flattening_task_charge_no_client() {
    let (upstream, asked) =
        answering_upstream(vec![address_of("lb.example.net", [203, 0, 113, 9])]).await;
    let service = service();
    service.reload(
        Revision::new(1),
        Settings {
            forwarding: Forwarding::to(vec![upstream]),
            zones: aname_zone(),
            rates: tadoru_core::RateLimits::new(1_000, Vec::new()).with_resolutions(1, 1),
            max_resolutions: 2,
            ..settings()
        },
    );
    for target in ["a.example.net", "b.example.net", "c.example.net"] {
        let looked = service
            .flatten_lookup(&name_of(target), RecordType::A)
            .await;
        assert!(
            matches!(
                looked,
                Lookup::Answered {
                    rcode: Rcode::NOERROR,
                    ..
                }
            ),
            "{target}: {looked:?}"
        );
    }
    assert_eq!(asked.load(Ordering::Relaxed), 3);
    service.reload(
        Revision::new(2),
        Settings {
            max_resolutions: 1,
            ..service.settings()
        },
    );
    assert_eq!(
        service
            .flatten_lookup(&name_of("d.example.net"), RecordType::A)
            .await,
        Lookup::Skipped
    );
}

/// An owner with no set, with a set past its stale limit, or with the set of another zone
/// answers SERVFAIL with Extended DNS Error 14, Not Ready, and so does a name under a wildcard
/// owner. An alias that led there stays in the answer. Every other type answers from the
/// records of the owner, with the AA bit.
#[tokio::test]
async fn an_aname_owner_with_no_set_answers_not_ready() {
    let service = serving(aname_zone(), Vec::new());
    let apex_key = flattened::OwnerKey::new(
        zone::ZoneId::new("example-test").expect("an id"),
        Name::from_text("example.test").expect("a name"),
    );
    service.flattened().add(apex_key.clone());
    let now = Instant::now();
    let dropped = flattened::FlatSet::new(
        vec![std::net::Ipv4Addr::new(192, 0, 2, 1)],
        Vec::new(),
        now,
        now,
    );
    assert!(
        service
            .flattened()
            .insert(&apex_key, service.revision(), dropped)
    );
    let other = flattened::OwnerKey::new(
        zone::ZoneId::new("other").expect("an id"),
        Name::from_text("*.w.example.test").expect("a name"),
    );
    service.flattened().add(other.clone());
    let written = service.flattened().insert(
        &other,
        service.revision(),
        flattened::FlatSet::new(
            vec![std::net::Ipv4Addr::new(192, 0, 2, 9)],
            Vec::new(),
            Instant::now() + Duration::from_secs(120),
            Instant::now() + Duration::from_secs(86_400),
        ),
    );
    assert!(written);
    let apex = b"\x07example\x04test\x00".as_slice();
    let under = b"\x01a\x01w\x07example\x04test\x00".as_slice();
    for (name, qtype) in [
        (apex, RecordType::A),
        (apex, RecordType::AAAA),
        (apex, RecordType::ANY),
        (under, RecordType::A),
        (under, RecordType::ANY),
    ] {
        let message = answer_from(&service, &query_with_edns(name, qtype, 1232)).await;
        assert_eq!(message.rcode(), Rcode::SERVFAIL, "{qtype}");
        assert!(message.answers.is_empty(), "{qtype}");
        let codes: Vec<u16> = message.edns.as_ref().map_or_else(Vec::new, |edns| {
            edns.extended_errors()
                .map(|error| error.expect("an option this server wrote").code().value())
                .collect()
        });
        assert_eq!(codes, [14], "{qtype}");
    }

    let message = answer_from(&service, &query_for(apex, RecordType::MX)).await;
    assert_eq!(message.rcode(), Rcode::NOERROR);
    assert!(message.flags.authoritative());
    assert!(matches!(message.answers[0].rdata, RData::Mx { .. }));
    let message = answer_from(&service, &query_for(under, RecordType::TXT)).await;
    assert_eq!(message.answers[0].name.to_string(), "a.w.example.test.");

    // An alias that led to the owner stays in the answer.
    let www = b"\x03www\x07example\x04test\x00".as_slice();
    let message = answer_from(&service, &query_with_edns(www, RecordType::A, 1232)).await;
    assert_eq!(message.rcode(), Rcode::SERVFAIL);
    assert_eq!(message.answers.len(), 1);
    assert!(matches!(message.answers[0].rdata, RData::Cname(_)));
}

/// A type that this build does not know goes in a zone in the generic form, and is served with
/// the bytes it was written with (RFC 3597 section 5).
#[tokio::test]
async fn an_unknown_type_is_served_as_it_was_written() {
    let zones = zones_from(&[(
        "example-test",
        "example.test.",
        "$TTL 300\n\
         @     IN SOA ns.example.test. admin.example.test. ( 1 3600 600 604800 60 )\n\
         @     IN NS  ns.example.test.\n\
         thing IN TYPE65000 \\# 4 0A000001\n",
    )]);
    let service = serving(zones, Vec::new());
    let query = query_for(b"\x05thing\x07example\x04test\x00", RecordType::new(65000));
    let message = answer_from(&service, &query).await;
    assert_eq!(message.rcode(), Rcode::NOERROR);
    assert!(message.flags.authoritative());
    assert_eq!(message.answers.len(), 1);
    assert_eq!(message.answers[0].record_type(), RecordType::new(65000));
    let mut wire = Vec::new();
    message.answers[0].rdata.write(&mut wire);
    assert_eq!(wire, [0x0a, 0, 0, 1]);
}

/// A reload where a rebinding setting changed with the check on drops every set before a query
/// reads the new policy, and the owner answers Not Ready until its next lookup: the check
/// turned on, another list of what it refuses, a name no longer allowed, and a forward that
/// turns its `rebind_protection` on. A reload that changes anything else, or that turns the
/// check off, keeps the sets. A set that a lookup of the revision before read is refused from
/// then on.
#[tokio::test]
async fn a_reload_that_changes_a_rebinding_setting_drops_the_sets() {
    let service = serving(aname_zone(), Vec::new());
    let apex = flattened::OwnerKey::new(
        zone::ZoneId::new("example-test").expect("an id"),
        Name::from_text("example.test").expect("a name"),
    );
    let forward = |destination: [u8; 4], protection: bool| {
        tadoru_core::Forwards::of(vec![tadoru_core::Forward::new(
            Name::from_text("example.net").expect("a name"),
            tadoru_core::Forwarder::Plain(SocketAddr::from((destination, 53))),
            Vec::new(),
            tadoru_core::Dnssec::Insecure { note: None },
            protection,
        )])
    };
    let check = |on: bool, inside: &[&str]| {
        tadoru_core::Rebinding::new(
            on,
            vec![
                Name::from_text("lb.example.net").expect("a name"),
                Name::from_text("other.example.net").expect("a name"),
            ],
            inside
                .iter()
                .map(|prefix| dns_proto::IpNet::parse(prefix).expect("a prefix"))
                .collect(),
            Vec::new(),
        )
    };
    // The forward is there from the start, because a suffix that comes drops every set
    // whatever the check says (`dropped_after`).
    service.reload(
        Revision::new(1),
        Settings {
            forwards: forward([192, 0, 2, 53], false),
            ..service.settings()
        },
    );
    let steps: [(&str, Settings, bool); 10] = [
        (
            "the check off",
            Settings {
                forwards: forward([192, 0, 2, 53], false),
                rebinding: check(false, &[]),
                ..service.settings()
            },
            true,
        ),
        (
            "another deadline",
            Settings {
                forwards: forward([192, 0, 2, 53], false),
                rebinding: check(false, &[]),
                deadline: Duration::from_secs(3),
                ..service.settings()
            },
            true,
        ),
        (
            "the check on",
            Settings {
                forwards: forward([192, 0, 2, 53], false),
                rebinding: check(true, &[]),
                ..service.settings()
            },
            false,
        ),
        (
            "a prefix inside",
            Settings {
                forwards: forward([192, 0, 2, 53], false),
                rebinding: check(true, &["198.51.100.0/24"]),
                ..service.settings()
            },
            false,
        ),
        (
            "the same entries in another order",
            Settings {
                forwards: forward([192, 0, 2, 53], false),
                rebinding: tadoru_core::Rebinding::new(
                    true,
                    vec![
                        Name::from_text("OTHER.example.net").expect("a name"),
                        Name::from_text("lb.example.net").expect("a name"),
                    ],
                    vec![dns_proto::IpNet::parse("198.51.100.0/24").expect("a prefix")],
                    Vec::new(),
                ),
                ..service.settings()
            },
            true,
        ),
        (
            "a forward that comes",
            Settings {
                forwards: tadoru_core::Forwards::of(vec![
                    tadoru_core::Forward::new(
                        Name::from_text("example.net").expect("a name"),
                        tadoru_core::Forwarder::Plain(SocketAddr::from(([192, 0, 2, 53], 53))),
                        Vec::new(),
                        tadoru_core::Dnssec::Insecure { note: None },
                        false,
                    ),
                    tadoru_core::Forward::new(
                        Name::from_text("example.org").expect("a name"),
                        tadoru_core::Forwarder::Plain(SocketAddr::from(([192, 0, 2, 55], 53))),
                        Vec::new(),
                        tadoru_core::Dnssec::Insecure { note: None },
                        true,
                    ),
                ]),
                rebinding: check(true, &["198.51.100.0/24"]),
                ..service.settings()
            },
            false,
        ),
        (
            "a forward that protects",
            Settings {
                forwards: forward([192, 0, 2, 53], true),
                rebinding: check(true, &["198.51.100.0/24"]),
                ..service.settings()
            },
            false,
        ),
        (
            "another destination of the forward",
            Settings {
                forwards: forward([192, 0, 2, 54], true),
                rebinding: check(true, &["198.51.100.0/24"]),
                ..service.settings()
            },
            true,
        ),
        (
            "a name no longer allowed",
            Settings {
                forwards: forward([192, 0, 2, 54], true),
                rebinding: tadoru_core::Rebinding::new(
                    true,
                    Vec::new(),
                    vec![dns_proto::IpNet::parse("198.51.100.0/24").expect("a prefix")],
                    Vec::new(),
                ),
                ..service.settings()
            },
            false,
        ),
        (
            "the check off again",
            Settings {
                forwards: forward([192, 0, 2, 54], true),
                rebinding: check(false, &[]),
                ..service.settings()
            },
            true,
        ),
    ];
    let query = query_with_edns(b"\x07example\x04test\x00", RecordType::A, 1232);
    for (revision, (step, settings, kept)) in (2..).zip(steps) {
        flatten(
            &service,
            "example.test",
            &["192.0.2.10"],
            &[],
            Duration::from_secs(300),
        );
        let before = service.flattened().get(&apex).expect("a set");
        service.reload(Revision::new(revision), settings);
        assert_eq!(service.flattened().get(&apex).is_some(), kept, "{step}");
        let message = answer_from(&service, &query).await;
        let rcode = if kept {
            Rcode::NOERROR
        } else {
            Rcode::SERVFAIL
        };
        assert_eq!(message.rcode(), rcode, "{step}");
        assert!(
            !service
                .flattened()
                .insert(&apex, Revision::new(revision - 1), (*before).clone()),
            "{step}: a set of the revision before"
        );
    }
}

/// The zone of [`aname_zone`], with a cut at `lab` where `cut` says so, and its own
/// `query_from` where `list` names one. Its ANAME records stay the same either way.
fn owner_zone(cut: bool, list: Option<&[&str]>) -> Arc<zone::Zones> {
    let mut text = String::from(
        "$TTL 300\n\
         @   IN SOA ns.example.test. admin.example.test. ( 1 3600 600 604800 60 )\n\
         @   IN NS  ns.example.test.\n\
         ns  IN A   192.0.2.1\n\
         @   IN ANAME lb.example.net.\n\
         www.lab IN A 192.0.2.7\n",
    );
    if cut {
        text = text.replace(
            "www.lab IN A 192.0.2.7\n",
            "lab IN NS ns.lab.example.test.\nns.lab IN A 192.0.2.8\n",
        );
    }
    let ranges = list.map(|list| {
        list.iter()
            .map(|text| dns_proto::IpNet::parse(text).expect("a range"))
            .collect()
    });
    let zone = zone::Zone::read(
        zone::ZoneId::new("example-test").expect("an id"),
        Name::from_text("example.test.").expect("a name"),
        &text,
    )
    .expect("a zone this test wrote")
    .with_overrides(zone::Overrides::new(None, None, ranges));
    Arc::new(zone::Zones::new(vec![zone], zone::Served::Upstream).expect("one zone"))
}

/// A reload judges the chain of each flattened set again under the policy that comes, and drops
/// a set that it refuses before a query reads the new policy: `allow_recursion`
/// narrowed, an encrypted listener that comes, `encrypted_allow_recursion` narrowed while one
/// answers, a forward or a stub that comes, a `query_from` of `[zones]` or of the zone widened,
/// and a cut that makes a forward answer a name of the chain, the forward unchanged. A reload
/// that leaves the chain allowed keeps the set: nothing changed, the encrypted list narrowed with
/// no listener, and a cut with no forward behind it. Review found a list of inputs that missed
/// the cut.
#[tokio::test]
async fn a_reload_judges_each_set_again() {
    let apex = flattened::OwnerKey::new(
        zone::ZoneId::new("example-test").expect("an id"),
        Name::from_text("example.test").expect("a name"),
    );
    let nets = |texts: &[&str]| -> Vec<dns_proto::IpNet> {
        texts
            .iter()
            .map(|text| dns_proto::IpNet::parse(text).expect("a range"))
            .collect()
    };
    let open = || allowing(nets(&["0.0.0.0/0", "::/0"]));
    let ten = || allowing(nets(&["10.0.0.0/8"]));
    let narrow = &["192.168.1.0/24"][..];
    let forward = |suffix: &str| {
        tadoru_core::Forwards::of(vec![tadoru_core::Forward::new(
            Name::from_text(suffix).expect("a name"),
            tadoru_core::Forwarder::Plain(SocketAddr::from(([192, 0, 2, 53], 53))),
            Vec::new(),
            tadoru_core::Dnssec::Insecure { note: None },
            false,
        )])
    };
    let stub = || {
        let text =
            "example.net. 300 IN NS dc1.example.net.\ndc1.example.net. 300 IN A 192.0.2.53\n";
        let apex = Name::from_text("example.net").expect("a name");
        let servers = zone::StubServers::read(&apex, text).expect("a stub");
        let stub = zone::StubZone::new(
            zone::ZoneId::new("example-net").expect("an id"),
            apex,
            true,
            zone::StubSource::Static(servers),
        )
        .expect("a stub zone");
        Arc::new(zone::Stubs::new(vec![stub], &owner_zone(false, None)).expect("stubs"))
    };
    // The rebinding check is off, so only the judge of the chain drops a set.
    let base = |service: &DnsService| Settings {
        zones: owner_zone(false, None),
        recursion: tadoru_core::Recursion::default(),
        encrypted_recursion: tadoru_core::Recursion::default(),
        rebinding: tadoru_core::Rebinding::new(false, Vec::new(), Vec::new(), Vec::new()),
        ..service.settings()
    };
    type Change<'c> = Box<dyn Fn(Settings) -> Settings + 'c>;
    let cases: Vec<(&str, &str, Change<'_>, Change<'_>, bool)> = vec![
        (
            "nothing",
            "lb.example.net",
            Box::new(|settings| Settings {
                forwards: forward("example.net"),
                zone_query_from: nets(narrow),
                ..settings
            }),
            Box::new(|settings| Settings {
                forwards: forward("example.net"),
                zone_query_from: nets(narrow),
                ..settings
            }),
            true,
        ),
        (
            "allow_recursion narrowed",
            "lb.example.net",
            Box::new(|settings| Settings {
                forwards: forward("example.net"),
                recursion: open(),
                ..settings
            }),
            Box::new(|settings| Settings {
                forwards: forward("example.net"),
                ..settings
            }),
            false,
        ),
        (
            "an encrypted listener comes",
            "lb.example.net",
            Box::new(|settings| Settings {
                forwards: forward("example.net"),
                zone_query_from: nets(narrow),
                encrypted_recursion: ten(),
                ..settings
            }),
            Box::new(|settings| Settings {
                forwards: forward("example.net"),
                zone_query_from: nets(narrow),
                encrypted_recursion: ten(),
                encrypted_listener: true,
                ..settings
            }),
            false,
        ),
        (
            "the encrypted list narrowed with a listener",
            "lb.example.net",
            Box::new(|settings| Settings {
                forwards: forward("example.net"),
                zone_query_from: nets(narrow),
                encrypted_listener: true,
                ..settings
            }),
            Box::new(|settings| Settings {
                forwards: forward("example.net"),
                zone_query_from: nets(narrow),
                encrypted_recursion: ten(),
                encrypted_listener: true,
                ..settings
            }),
            false,
        ),
        (
            "the encrypted list narrowed with no listener",
            "lb.example.net",
            Box::new(|settings| Settings {
                forwards: forward("example.net"),
                zone_query_from: nets(narrow),
                ..settings
            }),
            Box::new(|settings| Settings {
                forwards: forward("example.net"),
                zone_query_from: nets(narrow),
                encrypted_recursion: ten(),
                ..settings
            }),
            true,
        ),
        (
            "a forward comes",
            "lb.example.net",
            Box::new(|settings| settings),
            Box::new(|settings| Settings {
                forwards: forward("example.net"),
                ..settings
            }),
            false,
        ),
        (
            "a stub comes",
            "lb.example.net",
            Box::new(|settings| settings),
            Box::new(|settings| Settings {
                stubs: stub(),
                ..settings
            }),
            false,
        ),
        (
            "the query_from of [zones] widened",
            "lb.example.net",
            Box::new(|settings| Settings {
                forwards: forward("example.net"),
                zone_query_from: nets(narrow),
                ..settings
            }),
            Box::new(|settings| Settings {
                forwards: forward("example.net"),
                ..settings
            }),
            false,
        ),
        (
            "the query_from of the zone widened",
            "lb.example.net",
            Box::new(|settings| Settings {
                forwards: forward("example.net"),
                zones: owner_zone(false, Some(narrow)),
                ..settings
            }),
            Box::new(|settings| Settings {
                forwards: forward("example.net"),
                ..settings
            }),
            false,
        ),
        (
            "a cut that makes the forward answer",
            "www.lab.example.test",
            Box::new(|settings| Settings {
                forwards: forward("lab.example.test"),
                ..settings
            }),
            Box::new(|settings| Settings {
                forwards: forward("lab.example.test"),
                zones: owner_zone(true, None),
                ..settings
            }),
            false,
        ),
        (
            "a cut with no forward behind it",
            "www.lab.example.test",
            Box::new(|settings| settings),
            Box::new(|settings| Settings {
                zones: owner_zone(true, None),
                ..settings
            }),
            true,
        ),
    ];
    let query = query_with_edns(b"\x07example\x04test\x00", RecordType::A, 1232);
    for (step, target, before, after, kept) in cases {
        let service = serving(owner_zone(false, None), Vec::new());
        // Both revisions start from the same settings, so `after` sets every field it reads.
        let initial = base(&service);
        service.reload(Revision::new(1), before(initial.clone()));
        service.flattened().add(apex.clone());
        let now = Instant::now();
        let set = flattened::FlatSet::new(
            vec!["192.0.2.10".parse().expect("an address")],
            Vec::new(),
            now + Duration::from_secs(300),
            now + Duration::from_secs(86_400),
        )
        .with_chains(vec![(
            RecordType::A,
            vec![Name::from_text(target).expect("a name")],
        )]);
        assert!(
            service.flattened().insert(&apex, Revision::new(1), set),
            "{step}"
        );
        service.reload(Revision::new(2), after(initial));
        assert_eq!(service.flattened().get(&apex).is_some(), kept, "{step}");
        // The owner answers Not Ready rather than the old addresses, where its zone lets the
        // client of the test ask.
        if service.settings().zone_query_from == nets(&["0.0.0.0/0", "::/0"]) {
            let message = answer_from(&service, &query).await;
            let codes: Vec<u16> = message.edns.as_ref().map_or_else(Vec::new, |edns| {
                edns.extended_errors()
                    .map(|error| error.expect("an option this server wrote").code().value())
                    .collect()
            });
            let want = match kept {
                true => (Rcode::NOERROR, vec![]),
                false => (Rcode::SERVFAIL, vec![14]),
            };
            assert_eq!((message.rcode(), codes), want, "{step}");
        }
    }
}

/// A publish of new zones under the same revision judges each set again, so a cut that an
/// update adds, and that makes a forward answer a name of the chain, drops the set.
#[test]
fn a_publish_of_new_zones_judges_each_set_again() {
    let apex = flattened::OwnerKey::new(
        zone::ZoneId::new("example-test").expect("an id"),
        Name::from_text("example.test").expect("a name"),
    );
    let service = serving(owner_zone(false, None), Vec::new());
    service.reload(
        Revision::new(1),
        Settings {
            recursion: tadoru_core::Recursion::default(),
            forwards: tadoru_core::Forwards::of(vec![tadoru_core::Forward::new(
                Name::from_text("lab.example.test").expect("a name"),
                tadoru_core::Forwarder::Plain(SocketAddr::from(([192, 0, 2, 53], 53))),
                Vec::new(),
                tadoru_core::Dnssec::Insecure { note: None },
                false,
            )]),
            ..service.settings()
        },
    );
    service.flattened().add(apex.clone());
    let now = Instant::now();
    let set = flattened::FlatSet::new(
        vec!["192.0.2.10".parse().expect("an address")],
        Vec::new(),
        now + Duration::from_secs(300),
        now + Duration::from_secs(86_400),
    )
    .with_chains(vec![(
        RecordType::A,
        vec![Name::from_text("www.lab.example.test").expect("a name")],
    )]);
    assert!(
        service
            .flattened()
            .insert(&apex, Revision::new(1), set.clone())
    );
    service.reload_zones(owner_zone(false, None), None);
    assert!(service.flattened().get(&apex).is_some(), "the same zones");
    service.reload_zones(owner_zone(true, None), None);
    assert!(service.flattened().get(&apex).is_none(), "a cut added");
}

/// A reload that changes the ANAME records of an owner drops its set before a query reads the
/// new zones, because the set answers for the old targets, and so does a reload where the owner
/// goes or comes. An owner whose records stay keeps its set.
#[tokio::test]
async fn a_reload_drops_the_set_of_an_owner_whose_records_changed() {
    let service = serving(aname_zone(), Vec::new());
    flatten(
        &service,
        "example.test",
        &["192.0.2.10"],
        &[],
        Duration::from_secs(300),
    );
    flatten(
        &service,
        "*.w.example.test",
        &["192.0.2.11"],
        &[],
        Duration::from_secs(300),
    );
    let changed = zones_from(&[(
        "example-test",
        "example.test.",
        "$TTL 300\n\
         @   IN SOA ns.example.test. admin.example.test. ( 1 3600 600 604800 60 )\n\
         @   IN NS  ns.example.test.\n\
         @   IN ANAME other.example.net.\n\
         *.w IN ANAME lb.example.net.\n",
    )]);
    service.reload(
        Revision::new(1),
        Settings {
            zones: changed,
            ..service.settings()
        },
    );
    let key = |owner: &str| {
        flattened::OwnerKey::new(
            zone::ZoneId::new("example-test").expect("an id"),
            Name::from_text(owner).expect("a name"),
        )
    };
    assert_eq!(service.flattened().get(&key("example.test")), None);
    assert!(service.flattened().get(&key("*.w.example.test")).is_some());
    let message = answer_from(
        &service,
        &query_for(b"\x07example\x04test\x00", RecordType::A),
    )
    .await;
    assert_eq!(message.rcode(), Rcode::SERVFAIL);

    // An owner that goes loses its set at once, and so does one that comes back with other
    // targets before the task removed its slot.
    let zone_with = |apex: &str| {
        zones_from(&[(
            "example-test",
            "example.test.",
            &format!(
                "$TTL 300\n\
                 @   IN SOA ns.example.test. admin.example.test. ( 1 3600 600 604800 60 )\n\
                 @   IN NS  ns.example.test.\n\
                 {apex}\
                 *.w IN ANAME lb.example.net.\n"
            ),
        )])
    };
    for (revision, apex) in [(2, ""), (3, "@ IN ANAME lb.example.net.\n")] {
        flatten(
            &service,
            "example.test",
            &["192.0.2.10"],
            &[],
            Duration::from_secs(300),
        );
        service.reload(
            Revision::new(revision),
            Settings {
                zones: zone_with(apex),
                ..service.settings()
            },
        );
        assert_eq!(
            service.flattened().get(&key("example.test")),
            None,
            "{revision}"
        );
        assert!(service.flattened().get(&key("*.w.example.test")).is_some());
    }
}

/// A service built with new settings has a map of sets of its own, as it has a policy of its
/// own, so a set read under the zones of the service it came from does not answer under its
/// zones.
#[test]
fn a_built_service_has_its_own_sets() {
    let first = serving(aname_zone(), Vec::new());
    flatten(
        &first,
        "example.test",
        &["192.0.2.10"],
        &[],
        Duration::from_secs(300),
    );
    let second = first.clone().with_zones(aname_zone());
    let apex = flattened::OwnerKey::new(
        zone::ZoneId::new("example-test").expect("an id"),
        Name::from_text("example.test").expect("a name"),
    );
    assert_eq!(second.flattened().get(&apex), None);
    assert!(first.flattened().get(&apex).is_some());
}

/// One zone at `example.test` with a cut at `lab`. `extra` adds lines.
fn cut_zone(extra: &str) -> Arc<zone::Zones> {
    let text = format!(
        "$TTL 300\n\
         @      IN SOA ns.example.test. admin.example.test. ( 1 3600 600 604800 300 )\n\
         @      IN NS  ns.example.test.\n\
         ns     IN A   192.168.1.1\n\
         lab    IN NS  ns.lab.example.test.\n\
         lab    IN NS  ns.example.test.\n\
         ns.lab IN A   192.168.5.2\n\
         {extra}"
    );
    let one = zone::Zone::read(
        zone::ZoneId::new("example-test").expect("an id this test wrote"),
        Name::from_text("example.test.").expect("a name this test wrote"),
        &text,
    )
    .expect("a zone this test wrote");
    Arc::new(zone::Zones::new(vec![one], zone::Served::Upstream).expect("one zone"))
}

/// The zone of [`zoned`] with a DNAME at `old` that maps the names below it into
/// `target`.
fn dname_zone(target: &str) -> Arc<zone::Zones> {
    let text = format!(
        "$TTL 300\n\
         @     IN SOA ns.example.test. admin.example.test. ( 1 3600 600 604800 300 )\n\
         @     IN NS  ns.example.test.\n\
         ns    IN A   192.168.1.1\n\
         nas   IN A   192.168.1.10\n\
         old   600 IN DNAME {target}\n"
    );
    let one = zone::Zone::read(
        zone::ZoneId::new("example-test").expect("an id"),
        Name::from_text("example.test.").expect("a name"),
        &text,
    )
    .expect("a zone this test wrote");
    Arc::new(zone::Zones::new(vec![one], zone::Served::Upstream).expect("one zone"))
}

/// The addresses of an NS target go in the additional section (RFC 1034 section 4.3.2 step 6),
/// where the same zone holds them.
#[tokio::test]
async fn an_ns_answer_carries_the_addresses_of_its_server() {
    let service = serving(zoned(), Vec::new());
    let query = query_for(b"\x07example\x04test\x00", RecordType::NS);

    let message = answer_from(&service, &query).await;

    assert_eq!(message.answers.len(), 1);
    let additionals: Vec<String> = message
        .additionals
        .iter()
        .map(|record| format!("{} {}", record.name, record.rdata))
        .collect();
    assert_eq!(additionals, ["ns.example.test. 192.168.1.1"]);
}

/// A zone that the start stopped answers SERVFAIL for every name in it, and so does an alias
/// from another zone into it. The zone beside it still answers.
#[tokio::test]
async fn a_stopped_zone_answers_servfail() {
    let example = "$TTL 300\n\
                   @   IN SOA ns.example.test. admin.example.test. ( 1 3600 600 604800 300 )\n\
                   @   IN NS  ns.example.test.\n\
                   ns  IN A   192.168.1.1\n\
                   www IN CNAME host.other.test.\n";
    let other = "$TTL 300\n\
                 @      IN SOA ns.other.test. admin.other.test. ( 1 3600 600 604800 300 )\n\
                 @      IN NS  ns.other.test.\n\
                 ns     IN A   192.168.1.2\n\
                 host   IN A   192.168.1.3\n\
                 sub    IN NS  ns.sub.other.test.\n\
                 ns.sub IN A   192.168.1.4\n";
    let zones = zones_from(&[
        ("example-test", "example.test.", example),
        ("other-test", "other.test.", other),
    ]);
    let other_id = zone::ZoneId::new("other-test").expect("an id this test wrote");
    let stopped = Arc::new(zones.with_stopped(&[(other_id, Arc::from("damaged"))]));
    let service = serving(stopped, Vec::new());

    // Data, no data, no name and a referral alike.
    for (name, qtype) in [
        ("host.other.test", RecordType::A),
        ("host.other.test", RecordType::AAAA),
        ("missing.other.test", RecordType::A),
        ("deep.sub.other.test", RecordType::A),
    ] {
        let query = query_for(&wire_of(name), qtype);
        let message = answer_from(&service, &query).await;
        assert_eq!(message.rcode(), Rcode::SERVFAIL, "{name} {qtype}");
        assert!(message.answers.is_empty(), "{name} {qtype}");
    }
    // The alias that led into the zone stays in the answer.
    let alias = query_for(b"\x03www\x07example\x04test\x00", RecordType::A);
    let message = answer_from(&service, &alias).await;
    assert_eq!(message.rcode(), Rcode::SERVFAIL);
    assert_eq!(message.answers.len(), 1);
    let beside = query_for(b"\x02ns\x07example\x04test\x00", RecordType::A);
    let answered = answer_from(&service, &beside).await;
    assert_eq!(answered.rcode(), Rcode::NOERROR);
    assert_eq!(answered.answers.len(), 1);
}

/// An upstream that answers every query with `records`, and holds each reply until `gate` lets
/// one go, with the count of the asking.
async fn gated_upstream(
    records: Vec<Record<'static>>,
) -> (Upstream, Arc<AtomicUsize>, Arc<tokio::sync::Notify>) {
    let socket = tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
    let local = socket.local_addr().unwrap();
    let asked = Arc::new(AtomicUsize::new(0));
    let gate = Arc::new(tokio::sync::Notify::new());
    let (counter, held) = (Arc::clone(&asked), Arc::clone(&gate));
    tokio::spawn(async move {
        let socket = Arc::new(socket);
        let mut buffer = vec![0u8; 4096];
        while let Ok((len, from)) = socket.recv_from(&mut buffer).await {
            if crate::not_a_query(&buffer[..len]) {
                continue;
            }
            counter.fetch_add(1, Ordering::Relaxed);
            let Ok(query) = Message::parse(&buffer[..len]).map(Message::into_owned) else {
                continue;
            };
            let (records, socket, held) = (records.clone(), Arc::clone(&socket), Arc::clone(&held));
            tokio::spawn(async move {
                held.notified().await;
                let mut reply = Message::response_to(&query, 4096).into_owned();
                reply.answers = records;
                let mut out = Vec::new();
                reply.write(&mut out).unwrap();
                let _ = socket.send_to(&out, from).await;
            });
        }
    });
    (Upstream::udp([local]), asked, gate)
}

/// Wait, with a bound, until `asked` reaches `count`.
async fn asked_reaches(asked: &AtomicUsize, count: usize) {
    tokio::time::timeout(Duration::from_secs(5), async {
        while asked.load(Ordering::Relaxed) < count {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the upstream was asked");
}

/// Let a spawned query run up to the point where it waits, on the runtime of one thread.
async fn settle() {
    for _ in 0..64 {
        tokio::task::yield_now().await;
    }
}

/// The answers of spawned queries, with a bound on the wait.
async fn joined<const N: usize>(
    tasks: [tokio::task::JoinHandle<Message<'static>>; N],
) -> [Message<'static>; N] {
    tokio::time::timeout(Duration::from_secs(5), async {
        let mut answers = Vec::with_capacity(N);
        for task in tasks {
            answers.push(task.await.expect("the query ran"));
        }
        answers
    })
    .await
    .expect("each query answered")
    .try_into()
    .expect("one answer per query")
}

/// `example.test` with `host` at `address`, `printer` at a private address where it is given,
/// and `www` and `svc`, local aliases to the names of the same label in `example.com`.
fn example_with(address: &str, printer: Option<&str>) -> Arc<zone::Zones> {
    let printer = printer.map_or_else(String::new, |at| format!("printer IN A {at}\n"));
    let text = format!(
        "$TTL 300\n\
         @    IN SOA ns.example.test. admin.example.test. ( 1 3600 600 604800 300 )\n\
         @    IN NS  ns.example.test.\n\
         ns   IN A   192.0.2.53\n\
         host IN A   {address}\n\
         www  IN CNAME www.example.com.\n\
         svc  IN CNAME svc.example.com.\n{printer}"
    );
    zones_from(&[("example-test", "example.test.", &text)])
}

/// The check of rebinding on or off.
fn rebinding(on: bool) -> tadoru_core::Rebinding {
    tadoru_core::Rebinding::new(on, Vec::new(), Vec::new(), Vec::new())
}

/// An upstream that answers the first query with `records` and then stops listening.
async fn answering_once(records: Vec<Record<'static>>) -> Upstream {
    Upstream::udp([answering_once_at(records).await])
}

/// The address of a server that answers the first query with `records` and then stops
/// listening. A reply or a short datagram before it is skipped and does not use up the answer.
async fn answering_once_at(records: Vec<Record<'static>>) -> SocketAddr {
    let socket = tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
    let local = socket.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buffer = vec![0u8; 4096];
        while let Ok((len, from)) = socket.recv_from(&mut buffer).await {
            if crate::not_a_query(&buffer[..len]) {
                continue;
            }
            let Ok(query) = Message::parse(&buffer[..len]).map(Message::into_owned) else {
                continue;
            };
            let mut reply = Message::response_to(&query, 4096).into_owned();
            reply.answers = records;
            let mut out = Vec::new();
            reply.write(&mut out).unwrap();
            let _ = socket.send_to(&out, from).await;
            break;
        }
    });
    local
}

/// A datagram is no query where it is shorter than a header or has QR set, and a query
/// otherwise.
#[test]
fn a_datagram_is_no_query_when_it_is_short_or_has_qr_set() {
    assert!(crate::not_a_query(&[]));
    assert!(crate::not_a_query(&[0x12, 0x34]));
    let mut header = [0u8; 12];
    assert!(!crate::not_a_query(&header), "a header with QR clear");
    header[2] = 0x80;
    assert!(crate::not_a_query(&header), "a header with QR set");
    assert!(crate::not_a_query(&header[..11]), "a header one byte short");
}

/// A reply that reaches the one-shot server first does not use up its answer: the query that
/// follows is answered.
#[tokio::test]
async fn a_one_shot_server_answers_the_query_after_a_stray_reply() {
    let record = Record::new(
        Name::from_text("x.corp.example").unwrap(),
        Class::IN,
        Ttl::new(300).unwrap(),
        RData::A(std::net::Ipv4Addr::new(203, 0, 113, 80)),
    );
    let server = answering_once_at(vec![record]).await;
    let client = tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
    let query = query_for(b"\x01x\x04corp\x07example\x00", RecordType::A);
    let mut stray = query.clone();
    stray[..2].copy_from_slice(&[0xBE, 0xEF]);
    stray[2] |= 0x80;
    client.send_to(&stray, server).await.unwrap();
    client.send_to(&query, server).await.unwrap();
    let mut buffer = vec![0u8; 4096];
    let (len, _) = tokio::time::timeout(Duration::from_secs(5), client.recv_from(&mut buffer))
        .await
        .expect("an answer within five seconds")
        .unwrap();
    let answer = Message::parse(&buffer[..len]).unwrap();
    assert_eq!(answer.answers.len(), 1);
    assert_eq!(answer.id, 0x1234);
}

/// `reload_zones` puts a new set of zones and a designation in force, and keeps the rest. A
/// query answers from the new zone, and every other setting is the one before. The revision
/// does not move, and the forwarder, the forwards, the questions in flight and the cache
/// generation are the ones before. A question in flight before the swap is the one that a
/// question after it joins, so the upstream is asked once. An answer that the cache took before
/// it is still found, a name of the forward still goes there, and the flattened sets stay, with
/// their revision.
#[tokio::test]
async fn reload_zones_puts_the_zones_in_force_and_keeps_the_rest() {
    let host = query_for(&wire_of("host.example.test"), RecordType::A);
    let address = |message: Message<'static>| {
        message
            .answers
            .into_iter()
            .next()
            .map(|record| record.rdata)
    };
    let records = vec![
        address_of("www.example.com", [203, 0, 113, 9]),
        address_of("cached.example.com", [203, 0, 113, 10]),
    ];
    let (upstream, asked, gate) = gated_upstream(records).await;
    let (router, routed) =
        answering_upstream(vec![address_of("x.lab.example", [203, 0, 113, 11])]).await;
    let service = service();
    service.reload(
        Revision::new(5),
        Settings {
            forwarding: Forwarding::to(vec![upstream]),
            forwards: tadoru_core::Forwards::of(vec![forward_to(
                "lab.example",
                socket_at(&router.addresses()[0]),
            )]),
            zones: example_with("192.0.2.1", None),
            ..settings()
        },
    );
    flatten(
        &service,
        "owner.example.test",
        &["203.0.113.80"],
        &[],
        Duration::from_secs(120),
    );
    gate.notify_one();
    let cached = query_for(&wire_of("cached.example.com"), RecordType::A);
    answer_from(&service, &cached).await;
    let before = service.inner.policy.load_full();
    let blank = |settings: Settings| {
        format!(
            "{:?}",
            Settings {
                zones: Arc::default(),
                designation: None,
                ..settings
            }
        )
    };
    let unchanged = blank(service.settings());
    assert_eq!(
        address(answer_from(&service, &host).await),
        Some(RData::A([192, 0, 2, 1].into()))
    );
    let www = query_for(&wire_of("www.example.com"), RecordType::A);
    let first = tokio::spawn({
        let (service, www) = (service.clone(), www.clone());
        async move { answer_from(&service, &www).await }
    });
    asked_reaches(&asked, 2).await;

    let listening = designation::Listening {
        address: "192.0.2.53".parse().unwrap(),
        dot: vec![853],
        https: Vec::new(),
        doq: Vec::new(),
        http3: Vec::new(),
    };
    let target = name_of("dns.example.net");
    let designated = designation::Designation::new(&target, &[listening], "/dns-query");
    service.reload_zones(example_with("192.0.2.2", None), Some(designated.clone()));
    let second = tokio::spawn({
        let (service, www) = (service.clone(), www.clone());
        async move { answer_from(&service, &www).await }
    });
    settle().await;
    gate.notify_one();
    let [first, second] = joined([first, second]).await;
    assert_eq!((first.answers.len(), first.answers), (1, second.answers));
    assert_eq!(
        address(answer_from(&service, &host).await),
        Some(RData::A([192, 0, 2, 2].into()))
    );
    answer_from(&service, &cached).await;
    assert_eq!(
        asked.load(Ordering::Relaxed),
        2,
        "the cache and the flight held"
    );
    let lab = query_for(&wire_of("x.lab.example"), RecordType::A);
    answer_from(&service, &lab).await;
    assert_eq!(routed.load(Ordering::Relaxed), 1, "the forward");

    let after = service.inner.policy.load_full();
    assert_eq!(
        (service.revision(), after.cache_generation),
        (Revision::new(5), before.cache_generation)
    );
    let same = |old: &Option<Arc<Forwarder>>, new: &Option<Arc<Forwarder>>| matches!((old, new), (Some(old), Some(new)) if Arc::ptr_eq(old, new));
    assert!(same(&before.forwarder, &after.forwarder), "the forwarder");
    assert!(
        Arc::ptr_eq(&before.by_suffix[0].1, &after.by_suffix[0].1),
        "the forward"
    );
    assert!(Arc::ptr_eq(&before.asking, &after.asking), "the flights");
    assert_eq!(service.settings().designation, Some(designated));
    assert_eq!(blank(service.settings()), unchanged, "every other setting");

    let key = flattened::OwnerKey::new(
        zone::ZoneId::new("example-test").expect("an id"),
        name_of("owner.example.test"),
    );
    assert!(service.flattened().get(&key).is_some(), "the set");
    let now = Instant::now();
    let set = flattened::FlatSet::new(
        vec!["203.0.113.81".parse().expect("an address")],
        Vec::new(),
        now + Duration::from_secs(60),
        now + Duration::from_secs(600),
    );
    assert!(
        service.flattened().insert(&key, Revision::new(5), set),
        "a set of the revision"
    );
}

/// The alias check of rebinding reads the zones in force as an answer from outside leaves.
/// An answer that passed it and was cached, an HTTPS record in ServiceMode and a CNAME to a
/// name that a local zone does not hold, is refused from the cache once a change of the zone
/// gives that name a private address: asked straight, through a local alias that a chase
/// follows, and with RD clear. The entry stays, so the next query is refused from the cache
/// again, and once the address goes the same entry is served with no new question. An answer
/// that `fetch` refuses at once logs the source of the upstream, as the cache logs its own.
/// With the check off, the cached answer is served. Each refusal counts once.
#[test]
fn a_cached_alias_meets_the_zones_in_force() {
    use query_log::Source::{Cache, Forwarded};
    let tally = browsing::Tally::default();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime");
    let https = Record::new(
        name_of("svc.example.com"),
        Class::IN,
        Ttl::new(300).expect("a lifetime"),
        RData::Https(
            dns_proto::ServiceBinding::new(1, name_of("printer.example.test"), Vec::new())
                .expect("a binding"),
        ),
    );
    let cname = vec![
        alias("www.example.com", "printer.example.test"),
        address_of("printer.example.test", [203, 0, 113, 9]),
    ];
    let private = Some("192.168.1.20");
    metrics::with_local_recorder(&tally, || {
        runtime.block_on(async {
            for (records, label, qtype, served) in [
                (vec![https], "svc", RecordType::HTTPS, 1),
                (cname, "www", RecordType::A, 2),
            ] {
                let outside = query_for(&wire_of(&format!("{label}.example.com")), qtype);
                let chased = query_for(&wire_of(&format!("{label}.example.test")), qtype);
                let mut quiet = outside.clone();
                quiet[2] &= !0x01;
                for (way, on) in [
                    ("straight", true),
                    ("chase", true),
                    ("RD clear", true),
                    ("fresh", true),
                    ("off", false),
                ] {
                    let dir = tempfile::tempdir().expect("a directory");
                    let telemetry = query_log(dir.path());
                    let (upstream, asked) = answering_upstream(records.clone()).await;
                    let service = service().with_query_log(telemetry.log.clone());
                    let reload = |revision, printer| {
                        service.reload(
                            revision,
                            Settings {
                                forwarding: Forwarding::to(vec![upstream.clone()]),
                                zones: example_with("192.0.2.1", printer),
                                rebinding: rebinding(on),
                                ..settings()
                            },
                        );
                    };
                    let case = format!("{label} {way}");
                    reload(Revision::new(1), None);
                    if way != "fresh" {
                        let first = answer_from(&service, &outside).await;
                        assert_eq!(sized(&first), (Rcode::NOERROR, served), "{case}");
                    }
                    reload(Revision::new(2), private);
                    let (query, expected) = match way {
                        "chase" => (&chased, (Rcode::SERVFAIL, 1)),
                        "RD clear" => (&quiet, (Rcode::SERVFAIL, 0)),
                        "off" => (&outside, (Rcode::NOERROR, served)),
                        _ => (&outside, (Rcode::SERVFAIL, 0)),
                    };
                    assert_eq!(
                        sized(&answer_from(&service, query).await),
                        expected,
                        "{case}"
                    );
                    assert_eq!(asked.load(Ordering::Relaxed), 1, "{case}: asked once");
                    if way == "fresh" {
                        let rows = wait_for_rows(&telemetry.store, 1);
                        assert_eq!(rows[0].source, Forwarded, "{case}");
                    }
                    if way != "straight" {
                        continue;
                    }
                    let again = answer_from(&service, &outside).await;
                    assert_eq!(sized(&again), (Rcode::SERVFAIL, 0), "{case}: again");
                    reload(Revision::new(3), None);
                    let back = answer_from(&service, &outside).await;
                    assert_eq!(sized(&back), (Rcode::NOERROR, served), "{case}");
                    assert_eq!(asked.load(Ordering::Relaxed), 1, "{case}: from the cache");
                    let rows = wait_for_rows(&telemetry.store, 4);
                    let sources: Vec<_> = rows.iter().map(|row| row.source).collect();
                    assert_eq!(sources, [Cache, Cache, Cache, Forwarded], "{case}");
                }
            }
        });
    });
    // Each of the two answers is refused five times: twice from the cache straight, through
    // the chase, with RD clear, and by `fetch` at once.
    let refused = tally.of(
        telemetry::REFUSED,
        Some(("reason", telemetry::REFUSED_REBINDING)),
    );
    assert_eq!(refused, 10);
}

/// A stale answer meets the zones in force as well. Its upstream is gone, so the stale answer
/// is served where the zone is unchanged, and refused where the target of its CNAME turned
/// private meanwhile, twice, because the stale entry stays. The query log says `stale`.
#[tokio::test]
async fn a_stale_alias_meets_the_zones_in_force() {
    let ttl = Ttl::new(1).expect("a lifetime");
    let records = vec![
        Record::new(
            name_of("www.example.com"),
            Class::IN,
            ttl,
            RData::Cname(name_of("printer.example.test")),
        ),
        Record::new(
            name_of("printer.example.test"),
            Class::IN,
            ttl,
            RData::A([203, 0, 113, 9].into()),
        ),
    ];
    let query = query_for(&wire_of("www.example.com"), RecordType::A);
    let mut services = Vec::new();
    for (printer, expected) in [
        (None, (Rcode::NOERROR, 2)),
        (Some("192.168.1.20"), (Rcode::SERVFAIL, 0)),
    ] {
        let dir = tempfile::tempdir().expect("a directory");
        let telemetry = query_log(dir.path());
        let service = stale::serving_stale(answering_once(records.clone()).await, true)
            .with_query_log(telemetry.log.clone());
        let settings = service.settings();
        service.reload(
            Revision::new(1),
            Settings {
                zones: example_with("192.0.2.1", None),
                rebinding: rebinding(true),
                ..settings
            },
        );
        assert_eq!(
            sized(&answer_from(&service, &query).await),
            (Rcode::NOERROR, 2)
        );
        services.push((service, printer, expected, telemetry, dir));
    }
    tokio::time::sleep(Duration::from_millis(1_100)).await;
    for (service, printer, expected, telemetry, _dir) in services {
        let zones = example_with("192.0.2.1", printer);
        let settings = service.settings();
        service.reload(Revision::new(2), Settings { zones, ..settings });
        for _ in 0..2 {
            let message = answer_from(&service, &query).await;
            assert_eq!(sized(&message), expected, "{printer:?}");
        }
        let rows = wait_for_rows(&telemetry.store, 3);
        let sources: Vec<_> = rows.iter().map(|row| row.source).collect();
        use query_log::Source::{Forwarded, Stale};
        assert_eq!(sources, [Stale, Stale, Forwarded], "{printer:?}");
    }
}

/// The held chain of a failure of validation meets the zones in force for a client with CD
/// set, which reads it. Once the target of the chain turns private, that client gets SERVFAIL,
/// and the chain comes back once the address goes. A client without CD reads no held chain: it
/// gets the failure, and the counter of rebinding does not move for it.
#[test]
fn a_held_alias_meets_the_zones_in_force() {
    let tally = browsing::Tally::default();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime");
    let refused = || {
        tally.of(
            telemetry::REFUSED,
            Some(("reason", telemetry::REFUSED_REBINDING)),
        )
    };
    metrics::with_local_recorder(&tally, || {
        runtime.block_on(async {
            let (service, _) = signed_forwarding(|example| {
                let mut signed = example.sign(vec![alias("www.example", "x.example.test")]);
                signed[0].rdata = RData::Cname(name_of("printer.example.test"));
                signed
            })
            .await;
            let reload = |revision, printer| {
                let settings = service.settings();
                service.reload(
                    revision,
                    Settings {
                        zones: example_with("192.0.2.1", printer),
                        rebinding: rebinding(true),
                        ..settings
                    },
                );
            };
            let plain = query_for(&wire_of("www.example"), RecordType::A);
            let mut checking_disabled = plain.clone();
            checking_disabled[3] |= 0x10;
            reload(Revision::new(2), None);
            let data = answer_from(&service, &checking_disabled).await;
            assert_eq!(sized(&data), (Rcode::NOERROR, 1));
            reload(Revision::new(3), Some("192.168.1.20"));
            assert_eq!(
                sized(&answer_from(&service, &plain).await),
                (Rcode::SERVFAIL, 0)
            );
            assert_eq!(refused(), 0, "no held chain for a client without CD");
            let refusal = answer_from(&service, &checking_disabled).await;
            assert_eq!(sized(&refusal), (Rcode::SERVFAIL, 0));
            assert_eq!(refused(), 1);
            reload(Revision::new(4), None);
            let back = answer_from(&service, &checking_disabled).await;
            assert_eq!(sized(&back), (Rcode::NOERROR, 1));
        });
    });
}

/// A question that joins one in flight from before `reload_zones` meets the zones in force:
/// the update gave the target of its CNAME a private address, so it is refused. The question
/// that started before the swap gets the answer, and the upstream is asked once.
#[tokio::test]
async fn a_joined_flight_meets_the_zones_in_force() {
    let (upstream, asked, gate) = gated_upstream(vec![
        alias("www.example.com", "printer.example.test"),
        address_of("printer.example.test", [203, 0, 113, 9]),
    ])
    .await;
    let service = service();
    service.reload(
        Revision::new(1),
        Settings {
            forwarding: Forwarding::to(vec![upstream]),
            zones: example_with("192.0.2.1", None),
            rebinding: tadoru_core::Rebinding::new(true, Vec::new(), Vec::new(), Vec::new()),
            ..settings()
        },
    );
    let www = query_for(&wire_of("www.example.com"), RecordType::A);
    let ask = || {
        let (service, www) = (service.clone(), www.clone());
        tokio::spawn(async move { answer_from(&service, &www).await })
    };
    let first = ask();
    asked_reaches(&asked, 1).await;
    service.reload_zones(example_with("192.0.2.1", Some("192.168.1.20")), None);
    let second = ask();
    settle().await;
    gate.notify_one();
    let [first, second] = joined([first, second]).await;
    assert_eq!(sized(&first), (Rcode::NOERROR, 2));
    assert_eq!(sized(&second), (Rcode::SERVFAIL, 0));
    assert_eq!(asked.load(Ordering::Relaxed), 1);
}

/// The owners of a stopped zone are not flattened: the zone answers no query.
#[test]
fn a_stopped_zone_has_no_owners_to_flatten() {
    let text = "$TTL 300\n\
                @  IN SOA ns.example.test. admin.example.test. ( 1 3600 600 604800 300 )\n\
                @  IN NS  ns.example.test.\n\
                ns IN A   192.0.2.53\n\
                lb IN ANAME router.example.org.\n";
    let zones = zones_from(&[("example-test", "example.test.", text)]);
    assert_eq!(aname_owners_of(&zones).len(), 1);
    let id = zone::ZoneId::new("example-test").expect("an id this test wrote");
    let stopped = zones.with_stopped(&[(id, Arc::from("damaged"))]);
    assert!(aname_owners_of(&stopped).is_empty());
}

/// The owners of a zone turned off are not flattened, though the built-in zone that answers in
/// its place holds its apex.
#[test]
fn a_zone_turned_off_has_no_owners_to_flatten() {
    let text = "$TTL 300\n\
                @  IN SOA ns.home.arpa. admin.home.arpa. ( 1 3600 600 604800 300 )\n\
                @  IN NS  ns.home.arpa.\n\
                ns IN A   192.168.1.2\n\
                @  IN ANAME router.example.org.\n";
    let zone = |enabled: bool| {
        zone::Zone::read(
            zone::ZoneId::new("home-arpa").expect("an id this test wrote"),
            name_of("home.arpa"),
            text,
        )
        .expect("a zone this test wrote")
        .with_enabled(enabled)
    };
    let set = |enabled: bool| {
        zone::Zones::new(vec![zone(enabled)], zone::Served::Upstream).expect("a set")
    };
    assert_eq!(aname_owners_of(&set(true)).len(), 1);
    assert!(aname_owners_of(&set(false)).is_empty());
}

/// The flattening task reads its owners as the query path answers them. An owner at
/// `resolver.arpa` and one under it, in a zone at `arpa`, are left out, because the built-in
/// zone answers them. An owner elsewhere in that zone is kept. The sets that a revision drops
/// read the owners the same way.
#[test]
fn an_owner_under_resolver_arpa_is_not_flattened() {
    let text = "$TTL 300\n\
                @          IN SOA ns.example.test. admin.example.test. ( 1 3600 600 604800 300 )\n\
                @          IN NS  ns.example.test.\n\
                resolver   IN ANAME router.example.org.\n\
                x.resolver IN ANAME router.example.org.\n\
                www.other  IN ANAME router.example.org.\n";
    let zones = zones_from(&[("arpa", "arpa.", text)]);
    let owners: Vec<String> = aname_owners_of(&zones)
        .iter()
        .map(|(_, owner)| owner.name().to_string())
        .collect();
    assert_eq!(owners, ["www.other.arpa."]);

    // A revision that adds owners under `resolver.arpa` alone drops no set, because the
    // flattening task reads none of them.
    let bare = "$TTL 300\n\
                @          IN SOA ns.example.test. admin.example.test. ( 1 3600 600 604800 300 )\n\
                @          IN NS  ns.example.test.\n\
                www.other  IN ANAME router.example.org.\n";
    let before = Settings {
        zones: zones_from(&[("arpa", "arpa.", bare)]),
        ..settings()
    };
    let after = Settings {
        zones,
        ..settings()
    };
    assert_eq!(
        dropped_after(&before, &after),
        flattened::Dropped::These(Vec::new())
    );
}

/// A DS question at the apex of a zone whose parent is stopped goes to the parent, which
/// answers SERVFAIL, whether or not the files of the parent hold the cut: its journal can.
#[tokio::test]
async fn a_ds_question_under_a_stopped_parent_answers_servfail() {
    let parent = "$TTL 300\n\
                  @  IN SOA ns.example.test. admin.example.test. ( 1 3600 600 604800 300 )\n\
                  @  IN NS  ns.example.test.\n\
                  ns IN A   192.168.1.1\n";
    let child = "$TTL 300\n\
                 @  IN SOA ns admin ( 1 3600 600 604800 300 )\n\
                 @  IN NS  ns.lab.example.test.\n\
                 ns IN A   192.168.1.5\n";
    let zones = zones_from(&[
        ("example-test", "example.test.", parent),
        ("lab-example-test", "lab.example.test.", child),
    ]);
    let ds = query_for(&wire_of("lab.example.test"), RecordType::DS);
    let answering = serving(Arc::clone(&zones), Vec::new());
    assert_eq!(answer_from(&answering, &ds).await.rcode(), Rcode::NOERROR);
    let parent_id = zone::ZoneId::new("example-test").expect("an id this test wrote");
    let stopped = Arc::new(zones.with_stopped(&[(parent_id, Arc::from("damaged"))]));
    let service = serving(stopped, Vec::new());
    assert_eq!(answer_from(&service, &ds).await.rcode(), Rcode::SERVFAIL);
}

/// An upstream alias into a stopped zone is refused where the check of rebinding is on: the
/// files of the zone can lack the record an update added, so what the name leads to is not
/// known.
#[tokio::test]
async fn an_alias_into_a_stopped_zone_is_refused() {
    let text = "$TTL 300\n\
                @  IN SOA ns.example.test. admin.example.test. ( 1 3600 600 604800 300 )\n\
                @  IN NS  ns.example.test.\n\
                ns IN A   192.0.2.53\n";
    let zones = zones_from(&[("example-test", "example.test.", text)]);
    let id = zone::ZoneId::new("example-test").expect("an id this test wrote");
    for (stopped, rcode) in [(false, Rcode::NOERROR), (true, Rcode::SERVFAIL)] {
        let zones = match stopped {
            true => Arc::new(zones.with_stopped(&[(id.clone(), Arc::from("damaged"))])),
            false => Arc::clone(&zones),
        };
        let (upstream, _) =
            answering_upstream(vec![alias("www.example.com", "new.example.test")]).await;
        let service = service();
        service.reload(
            Revision::new(1),
            Settings {
                forwarding: Forwarding::to(vec![upstream]),
                zones,
                rebinding: tadoru_core::Rebinding::default(),
                ..settings()
            },
        );
        let message = answer_from(
            &service,
            &query_for(&wire_of("www.example.com"), RecordType::A),
        )
        .await;
        assert_eq!(message.rcode(), rcode, "stopped: {stopped}");
    }
}

/// The zones of the tests of an answer from outside into a stopped zone: `example.test` and
/// `arpa`, and `home.test` with an alias out of it, which is never stopped. The first two are
/// stopped where `stopped` says so, and checked to be.
fn stopping(stopped: bool) -> Arc<zone::Zones> {
    let zones = zones_from(&[
        (
            "example-test",
            "example.test.",
            "$TTL 300\n\
             @   IN SOA ns.example.test. admin.example.test. ( 1 3600 600 604800 300 )\n\
             @   IN NS  ns.example.test.\n\
             ns  IN A   192.0.2.53\n",
        ),
        (
            "arpa",
            "arpa.",
            "$TTL 300\n\
             @   IN SOA ns.example.test. admin.example.test. ( 1 3600 600 604800 300 )\n\
             @   IN NS  ns.example.test.\n",
        ),
        (
            "home-test",
            "home.test.",
            "$TTL 300\n\
             @   IN SOA ns.home.test. admin.home.test. ( 1 3600 600 604800 300 )\n\
             @   IN NS  ns.home.test.\n\
             ns  IN A   192.0.2.54\n\
             out IN CNAME www.example.com.\n",
        ),
    ]);
    if !stopped {
        return zones;
    }
    let ids = ["example-test", "arpa"].map(|id| {
        (
            zone::ZoneId::new(id).expect("an id this test wrote"),
            Arc::from("damaged"),
        )
    });
    let stopped = zones.with_stopped(&ids);
    for apex in ["example.test", "arpa"] {
        assert!(
            stopped
                .covering_in(&name_of(apex), zone::Origin::Operator)
                .is_some_and(|zone| zone.stopped().is_some()),
            "the stop of {apex} took"
        );
    }
    Arc::new(stopped)
}

/// A service that forwards to an upstream answering every question with `records`, over the
/// zones of [`stopping`], with the check of rebinding on or off, and the count of the asking.
async fn forwarding_into(
    records: Vec<Record<'static>>,
    stopped: bool,
    check: bool,
) -> (DnsService, Arc<AtomicUsize>) {
    let (upstream, asked) = answering_upstream(records).await;
    let service = service();
    service.reload(
        Revision::new(1),
        Settings {
            forwarding: Forwarding::to(vec![upstream]),
            zones: stopping(stopped),
            rebinding: tadoru_core::Rebinding::new(check, Vec::new(), Vec::new(), Vec::new()),
            ..settings()
        },
    );
    (service, asked)
}

/// The code and the size of the answer section of an answer.
fn sized(message: &Message<'_>) -> (Rcode, usize) {
    (message.rcode(), message.answers.len())
}

/// An SVCB or HTTPS record of `owner` with this priority, target and IPv4 hint.
fn binding(
    owner: &str,
    https: bool,
    priority: u16,
    target: &str,
    hint: Option<[u8; 4]>,
) -> Record<'static> {
    let hints = hint.map(|address| dns_proto::SvcParam::Ipv4Hint(vec![address.into()]));
    let binding =
        dns_proto::ServiceBinding::new(priority, name_of(target), hints.into_iter().collect())
            .expect("a binding this test wrote");
    let rdata = match https {
        true => RData::Https(binding),
        false => RData::Svcb(binding),
    };
    Record::new(
        name_of(owner),
        Class::IN,
        Ttl::new(300).expect("a lifetime"),
        rdata,
    )
}

/// `MAX_CHAIN` DNAMEs and one: `old.example.com` into `example.net`, which rewrites
/// `host.old.example.com`, and the rest under `o`, which rewrite no name of the answer. The
/// names are short, so the answer fits in a datagram of 512 bytes.
fn unrelated_dnames() -> Vec<Record<'static>> {
    let mut dnames = vec![dname("old.example.com", "example.net")];
    dnames.extend((1..=MAX_CHAIN).map(|n| dname(&format!("u{n}.o"), &format!("v{n}.o"))));
    dnames
}

/// A chain of `MAX_CHAIN` DNAMEs and one, each into the owner of the next: `d1.o` into `d2.o`,
/// and on to `d18.o`. A client that asks for `h.d1.o` follows every one of them.
fn chained_dnames() -> Vec<Record<'static>> {
    (1..=MAX_CHAIN + 1)
        .map(|n| dname(&format!("d{n}.o"), &format!("d{}.o", n + 1)))
        .collect()
}

/// A DNAME of `owner` into `target`.
fn dname(owner: &str, target: &str) -> Record<'static> {
    let ttl = Ttl::new(300).expect("a lifetime");
    Record::new(
        name_of(owner),
        Class::IN,
        ttl,
        RData::Dname(name_of(target)),
    )
}

/// The upstream answers of the tests below, each with its question and the size of the answer
/// that the zone served gives. Each passes with the zone served.
fn into_stopped_answers() -> Vec<(Vec<Record<'static>>, &'static str, RecordType, usize)> {
    let www = vec![
        alias("www.example.com", "h.example.test"),
        address_of("h.example.test", [203, 0, 113, 9]),
    ];
    let made = alias("host.old.example.com", "host.example.test");
    let host = "host.old.example.com";
    let service = "svc.example.com";
    let target = "host.example.test";
    vec![
        (www, "www.example.com", RecordType::A, 2),
        // A question for the alias itself reads its target, stricter than the query path.
        (
            vec![alias("www.example.com", "h.example.test")],
            "www.example.com",
            RecordType::CNAME,
            1,
        ),
        (
            vec![dname("old.example.com", "example.test")],
            host,
            RecordType::A,
            1,
        ),
        (
            vec![
                dname("old.example.com", "example.test"),
                made,
                address_of("host.example.test", [203, 0, 113, 9]),
            ],
            host,
            RecordType::A,
            3,
        ),
        (
            vec![
                dname("a.example.com", "b.example.net"),
                dname("b.example.net", "example.test"),
            ],
            "host.a.example.com",
            RecordType::A,
            2,
        ),
        (
            vec![binding(service, true, 0, target, None)],
            service,
            RecordType::HTTPS,
            1,
        ),
        (
            vec![binding(service, false, 0, target, None)],
            service,
            RecordType::SVCB,
            1,
        ),
        (
            vec![binding(service, true, 1, target, Some([203, 0, 113, 9]))],
            service,
            RecordType::HTTPS,
            1,
        ),
        (
            vec![dname("old.example.com", "example.test")],
            host,
            RecordType::ANY,
            1,
        ),
    ]
}

/// Answers whose chain of DNAMEs passes the bound of a walk, which no route takes from an
/// upstream whatever the zones, because the names past the bound are not read: a DNAME into a
/// name below its own owner, which makes names without end, and a chain of DNAMEs past the bound.
/// They were answered where the zone was served until the forwarder read a DNAME as a link.
fn past_the_bound_answers() -> Vec<(Vec<Record<'static>>, &'static str)> {
    vec![
        (
            vec![dname("loop.example.com", "a.loop.example.com")],
            "host.loop.example.com",
        ),
        (chained_dnames(), "h.d1.o"),
    ]
}

/// A forwarded answer that leads into a stopped zone answers SERVFAIL, with no record of the
/// upstream in it, whether the check of rebinding is on or off: each row of
/// [`into_stopped_answers`], with the zone served as the control. A chain under `resolver.arpa`
/// enters the built-in zone rather than the stopped `arpa`, so it passes, for a question of
/// type A and for one of type CNAME, and so does a CNAME into the served `home.test`. So do
/// many DNAMEs that rewrite no name of the walk. A question of type ANY reads no CNAME target,
/// so it passes with the check of rebinding off, which reads ANY as a question for an address
/// and refuses it on its own.
#[tokio::test]
async fn a_fresh_answer_into_a_stopped_zone_answers_servfail() {
    let passing = [
        (
            vec![alias("discovery.example.com", "foo.resolver.arpa")],
            "discovery.example.com",
            RecordType::A,
        ),
        // A question for the alias itself, whose target the built-in zone answers.
        (
            vec![alias("www.example.com", "foo.resolver.arpa")],
            "www.example.com",
            RecordType::CNAME,
        ),
        // And one whose target is in `home.test`, which stays served.
        (
            vec![alias("www.example.com", "x.home.test")],
            "www.example.com",
            RecordType::CNAME,
        ),
    ];
    for check in [false, true] {
        for stopped in [false, true] {
            for (records, name, qtype, served) in into_stopped_answers() {
                let (service, _) = forwarding_into(records, stopped, check).await;
                let message = answer_from(&service, &query_for(&wire_of(name), qtype)).await;
                let expected = match stopped {
                    true => (Rcode::SERVFAIL, 0),
                    false => (Rcode::NOERROR, served),
                };
                assert_eq!(
                    sized(&message),
                    expected,
                    "{name} {qtype} {check} {stopped}"
                );
            }
            for (records, name) in past_the_bound_answers() {
                let (service, _) = forwarding_into(records, stopped, check).await;
                let query = query_for(&wire_of(name), RecordType::A);
                let message = answer_from(&service, &query).await;
                assert_eq!(
                    sized(&message),
                    (Rcode::SERVFAIL, 0),
                    "{name} {check} {stopped}"
                );
            }
            for (records, name, qtype) in passing.clone() {
                let (service, _) = forwarding_into(records, stopped, check).await;
                let message = answer_from(&service, &query_for(&wire_of(name), qtype)).await;
                let expected = (Rcode::NOERROR, 1);
                assert_eq!(
                    sized(&message),
                    expected,
                    "{name} {qtype} {check} {stopped}"
                );
            }
            // A question for every type reads the target of an HTTPS record, as one for HTTPS
            // does.
            let https = vec![binding(
                "svc.example.com",
                true,
                1,
                "host.example.test",
                None,
            )];
            let (service, _) = forwarding_into(https, stopped, check).await;
            let query = query_for(&wire_of("svc.example.com"), RecordType::ANY);
            let expected = match stopped {
                true => (Rcode::SERVFAIL, 0),
                false => (Rcode::NOERROR, 1),
            };
            let message = answer_from(&service, &query).await;
            assert_eq!(sized(&message), expected, "ANY HTTPS {check} {stopped}");
            // One DNAME, the CNAME made from it, and `MAX_CHAIN` HTTPS records in
            // ServiceMode at its target, each to a host of its own: the targets are no steps
            // of the walk, so the answer passes beside a stopped zone.
            let mut fan_out = vec![
                dname("old.example.com", "n.o"),
                alias("svc.old.example.com", "svc.n.o"),
            ];
            fan_out.extend(
                (1..=MAX_CHAIN).map(|n| binding("svc.n.o", true, 1, &format!("t{n}.o"), None)),
            );
            let (service, _) = forwarding_into(fan_out, stopped, check).await;
            let query = query_for(&wire_of("svc.old.example.com"), RecordType::HTTPS);
            let message = answer_from(&service, &query).await;
            let expected = (Rcode::NOERROR, MAX_CHAIN + 2);
            assert_eq!(sized(&message), expected, "fan-out {check} {stopped}");
            // The DNAME that rewrites the name asked for is a step of the walk, so the scrub
            // reads the answer and keeps that DNAME alone: the rest rewrite no name of it. While
            // a DNAME with no CNAME stopped the walk, the scrub left all of them in.
            let (service, _) = forwarding_into(unrelated_dnames(), stopped, check).await;
            let query = query_for(&wire_of("host.old.example.com"), RecordType::A);
            let message = answer_from(&service, &query).await;
            let expected = (Rcode::NOERROR, 1);
            assert_eq!(sized(&message), expected, "unrelated {check} {stopped}");
            // The check of rebinding reads ANY as a question for an address, and refuses the
            // alias into the stopped zone on its own.
            let any = vec![alias("www.example.com", "h.example.test")];
            let (service, _) = forwarding_into(any, stopped, check).await;
            let query = query_for(&wire_of("www.example.com"), RecordType::ANY);
            let expected = match check && stopped {
                true => (Rcode::SERVFAIL, 0),
                false => (Rcode::NOERROR, 1),
            };
            let message = answer_from(&service, &query).await;
            assert_eq!(sized(&message), expected, "ANY {check} {stopped}");
        }
    }
}

/// An upstream that answers every query with `answers`, `authorities` in the authority section,
/// and `raw`, one record written by hand, at the end of the answer section.
async fn answering_wire(
    answers: Vec<Record<'static>>,
    authorities: Vec<Record<'static>>,
    raw: Vec<u8>,
) -> Upstream {
    let socket = tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
    let local = socket.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buffer = vec![0u8; 4096];
        while let Ok((len, from)) = socket.recv_from(&mut buffer).await {
            if crate::not_a_query(&buffer[..len]) {
                continue;
            }
            let Ok(query) = Message::parse(&buffer[..len]).map(Message::into_owned) else {
                continue;
            };
            let mut reply = Message::response_to(&query, 4096).into_owned();
            reply.answers = answers.clone();
            reply.authorities = authorities.clone();
            // No OPT record either, so the answer section ends the message.
            if !raw.is_empty() {
                reply.edns = None;
            }
            let mut out = Vec::new();
            reply.write(&mut out).unwrap();
            if !raw.is_empty() {
                assert!(
                    authorities.is_empty(),
                    "a raw record goes after the answers alone"
                );
                out.extend_from_slice(&raw);
                let count = u16::from_be_bytes([out[6], out[7]]) + 1;
                out[6..8].copy_from_slice(&count.to_be_bytes());
            }
            let _ = socket.send_to(&out, from).await;
        }
    });
    Upstream::udp([local])
}

/// Answers that lead into the stopped zone by a record that is no alias it can follow. A
/// question for the CNAME of a name below `old.example.com DNAME example.test`: the scrub takes
/// the DNAME out, and the target of the CNAME it made is read, with the SOA of `example.test`
/// where the upstream followed it and without. Each answers SERVFAIL where the zone is stopped,
/// with the check of rebinding on or off, and passes where it is served. An opaque DNAME, whose
/// payload holds a name and a byte more, above the name asked for, is a link that cannot be
/// read, so the forwarder takes it from no upstream and it answers SERVFAIL in both.
#[tokio::test]
async fn an_answer_that_names_a_stopped_zone_without_an_alias_answers_servfail() {
    let soa = Record::new(
        name_of("example.test"),
        Class::IN,
        Ttl::new(300).expect("a lifetime"),
        RData::Soa(dns_proto::Soa {
            mname: name_of("ns.example.test"),
            rname: name_of("admin.example.test"),
            serial: dns_proto::Serial::new(1),
            refresh: 3600,
            retry: 600,
            expire: 604_800,
            minimum: 300,
        }),
    );
    let made = alias("host.old.example.com", "host.example.test");
    let mut opaque = wire_of("old.example.com");
    opaque.extend_from_slice(&[0x00, 0x27, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2c]);
    let mut payload = wire_of("example.test");
    payload.push(0x01);
    opaque.extend_from_slice(&u16::try_from(payload.len()).unwrap().to_be_bytes());
    opaque.extend_from_slice(&payload);
    for check in [false, true] {
        for stopped in [false, true] {
            for (answers, authorities, raw, qtype, served) in [
                (
                    vec![dname("old.example.com", "example.test"), made.clone()],
                    vec![soa.clone()],
                    Vec::new(),
                    RecordType::CNAME,
                    1,
                ),
                (
                    vec![dname("old.example.com", "example.test"), made.clone()],
                    Vec::new(),
                    Vec::new(),
                    RecordType::CNAME,
                    1,
                ),
                // A DNAME whose payload is no name is a link that cannot be read, so no route
                // takes the answer, whatever the zone.
                (Vec::new(), Vec::new(), opaque.clone(), RecordType::A, 0),
            ] {
                let upstream = answering_wire(answers, authorities, raw).await;
                let service = service();
                service.reload(
                    Revision::new(1),
                    Settings {
                        forwarding: Forwarding::to(vec![upstream]),
                        zones: stopping(stopped),
                        rebinding: tadoru_core::Rebinding::new(
                            check,
                            Vec::new(),
                            Vec::new(),
                            Vec::new(),
                        ),
                        ..settings()
                    },
                );
                let query = query_for(&wire_of("host.old.example.com"), qtype);
                let message = answer_from(&service, &query).await;
                let expected = match (stopped, served) {
                    (true, _) | (_, 0) => (Rcode::SERVFAIL, 0),
                    (false, served) => (Rcode::NOERROR, served),
                };
                assert_eq!(sized(&message), expected, "{qtype} {check} {stopped}");
            }
        }
    }
}

/// A question of another type caches the CNAME that a DNAME makes, and the cache keeps no
/// DNAME. A later question for that CNAME, once the zone of its target stopped, answers
/// SERVFAIL from the cache, with RD clear too, and with the check of rebinding on or off. The
/// zone served is the control, and the cache answers each time.
#[tokio::test]
async fn a_cached_cname_made_by_a_dname_meets_the_zones_in_force() {
    let records = vec![
        dname("old.example.com", "example.test"),
        alias("host.old.example.com", "host.example.test"),
        address_of("host.example.test", [203, 0, 113, 9]),
    ];
    let address = query_for(&wire_of("host.old.example.com"), RecordType::A);
    let cname = query_for(&wire_of("host.old.example.com"), RecordType::CNAME);
    let mut quiet = cname.clone();
    quiet[2] &= !0x01;
    for check in [false, true] {
        for (stopped, expected) in [(false, (Rcode::NOERROR, 1)), (true, (Rcode::SERVFAIL, 0))] {
            let (service, asked) = forwarding_into(records.clone(), false, check).await;
            let first = answer_from(&service, &address).await;
            assert_eq!(sized(&first), (Rcode::NOERROR, 3), "{check} {stopped}");
            let zones = stopping(stopped);
            let settings = service.settings();
            service.reload(Revision::new(2), Settings { zones, ..settings });
            for query in [&cname, &quiet] {
                let message = answer_from(&service, query).await;
                assert_eq!(sized(&message), expected, "{check} {stopped}");
            }
            assert_eq!(
                asked.load(Ordering::Relaxed),
                1,
                "{check} {stopped}: the cache"
            );
        }
    }
}

/// The same from a stale entry: the upstream is gone, the CNAME that a DNAME made is served
/// stale where the zone of its target is served, and refused where it stopped.
#[tokio::test]
async fn a_stale_cname_made_by_a_dname_meets_the_zones_in_force() {
    let ttl = Ttl::new(1).expect("a lifetime");
    let records = vec![
        Record::new(
            name_of("old.example.com"),
            Class::IN,
            ttl,
            RData::Dname(name_of("example.test")),
        ),
        Record::new(
            name_of("host.old.example.com"),
            Class::IN,
            ttl,
            RData::Cname(name_of("host.example.test")),
        ),
        Record::new(
            name_of("host.example.test"),
            Class::IN,
            ttl,
            RData::A([203, 0, 113, 9].into()),
        ),
    ];
    let address = query_for(&wire_of("host.old.example.com"), RecordType::A);
    let cname = query_for(&wire_of("host.old.example.com"), RecordType::CNAME);
    let mut services = Vec::new();
    for (stopped, expected) in [(false, (Rcode::NOERROR, 1)), (true, (Rcode::SERVFAIL, 0))] {
        let dir = tempfile::tempdir().expect("a directory");
        let telemetry = query_log(dir.path());
        let service = stale::serving_stale(answering_once(records.clone()).await, true)
            .with_query_log(telemetry.log.clone());
        let settings = service.settings();
        service.reload(
            Revision::new(1),
            Settings {
                zones: stopping(false),
                ..settings
            },
        );
        assert_eq!(
            sized(&answer_from(&service, &address).await),
            (Rcode::NOERROR, 3)
        );
        services.push((service, stopped, expected, telemetry, dir));
    }
    tokio::time::sleep(Duration::from_millis(1_100)).await;
    for (service, stopped, expected, telemetry, _dir) in services {
        let zones = stopping(stopped);
        let settings = service.settings();
        service.reload(Revision::new(2), Settings { zones, ..settings });
        let message = answer_from(&service, &cname).await;
        assert_eq!(sized(&message), expected, "stopped {stopped}");
        if let Some(record) = message.answers.first() {
            assert_eq!(record.ttl.seconds(), 30, "the lifetime of a stale answer");
        }
        let rows = wait_for_rows(&telemetry.store, 2);
        let sources: Vec<_> = rows.iter().map(|row| row.source).collect();
        use query_log::Source::{Forwarded, Stale};
        assert_eq!(sources, [Stale, Forwarded], "stopped {stopped}");
    }
}

/// The walk of the DNAMEs makes at most `MAX_CHAIN` names, and reads at most `MAX_CHAIN`
/// DNAMEs that rewrite a name, and charges the names it starts from to neither bound.
#[test]
fn the_walk_of_the_dnames_keeps_its_bound() {
    let walk = |first: &[&str], dnames: &[Record<'static>]| {
        let first: Vec<Name<'static>> = first.iter().map(|name| name_of(name)).collect();
        dname_rewrites(
            &first.iter().collect::<Vec<_>>(),
            &dnames.iter().collect::<Vec<_>>(),
        )
        .0
    };
    let names = |texts: &[String]| -> Vec<Name<'static>> {
        texts.iter().map(|text| name_of(text)).collect()
    };

    // A DNAME into a name below its own owner makes names without end, and the walk stops
    // with `MAX_CHAIN` names made.
    let looped = walk(
        &["host.loop.example.com"],
        &[dname("loop.example.com", "a.loop.example.com")],
    );
    let Rewrites::Unread(made) = &looped else {
        panic!("{looped:?}");
    };
    assert_eq!(made.len(), MAX_CHAIN);

    // A chain of DNAMEs, each into the owner of the next. `MAX_CHAIN` of them make
    // `MAX_CHAIN` names, all read. One more makes a walk of `MAX_CHAIN` and two names, the
    // question with them, which stops short.
    let chain: Vec<Record<'static>> = (1..=MAX_CHAIN + 1)
        .map(|n| dname(&format!("d{n}.o"), &format!("d{}.o", n + 1)))
        .collect();
    let hosts: Vec<String> = (2..=MAX_CHAIN + 2).map(|n| format!("h.d{n}.o")).collect();
    assert_eq!(
        walk(&["h.d1.o"], &chain[..MAX_CHAIN]),
        Rewrites::Read(names(&hosts[..MAX_CHAIN]))
    );
    assert_eq!(
        walk(&["h.d1.o"], &chain),
        Rewrites::Unread(names(&hosts[..MAX_CHAIN]))
    );

    // `MAX_CHAIN` and one DNAMEs above the question `h.a17….a1.z`, each into what makes of it
    // the name `h.a17….a2.y.z`, make one name, and stop at the bound of the DNAMEs.
    let labels = |from: usize| -> Vec<String> {
        (from..=MAX_CHAIN + 1)
            .rev()
            .map(|n| format!("a{n}"))
            .collect()
    };
    let question = format!("h.{}.z", labels(1).join("."));
    let same: Vec<Record<'static>> = (1..=MAX_CHAIN + 1)
        .map(|depth| {
            let owner: Vec<String> = (1..=depth).rev().map(|n| format!("a{n}")).collect();
            let into: Vec<String> = (2..=depth).rev().map(|n| format!("a{n}")).collect();
            let into = match into.is_empty() {
                true => String::from("y.z"),
                false => format!("{}.y.z", into.join(".")),
            };
            dname(&format!("{}.z", owner.join(".")), &into)
        })
        .collect();
    let made = vec![format!("h.{}.y.z", labels(2).join("."))];
    assert_eq!(walk(&[&question], &same), Rewrites::Unread(names(&made)));
    assert_eq!(
        walk(&[&question], &same[..MAX_CHAIN]),
        Rewrites::Read(names(&made))
    );

    // Two DNAMEs one after the other make two names.
    let two = [
        dname("a.example.com", "b.example.net"),
        dname("b.example.net", "example.test"),
    ];
    let made = [
        String::from("host.b.example.net"),
        String::from("host.example.test"),
    ];
    assert_eq!(
        walk(&["host.a.example.com"], &two),
        Rewrites::Read(names(&made))
    );

    // A hostile answer: many names to start from, many DNAMEs that rewrite none of them, and
    // one DNAME above all of them. The names to start from cost no bound, so the walk makes
    // `MAX_CHAIN` names and stops there. Without that DNAME it makes none.
    let many: Vec<String> = (0..300).map(|n| format!("n{n}.x.o")).collect();
    let many: Vec<&str> = many.iter().map(String::as_str).collect();
    let mut unrelated: Vec<Record<'static>> = (0..300)
        .map(|n| dname(&format!("u{n}.o"), &format!("v{n}.o")))
        .collect();
    assert_eq!(walk(&many, &unrelated), Rewrites::Read(Vec::new()));
    unrelated.push(dname("x.o", "y.o"));
    let hostile = walk(&many, &unrelated);
    let Rewrites::Unread(made) = &hostile else {
        panic!("{hostile:?}");
    };
    assert_eq!(made.len(), MAX_CHAIN);
}

/// The walk of the DNAMEs reads the names above a name at the depths of the owners alone, and
/// no more than `MAX_DNAME_PROBES` of them. With no DNAME, thousands of deep targets read none.
/// With one DNAME, each name reads one, and the walk passes while it stays within the bound, and
/// is `Unread` past it.
#[test]
fn the_walk_of_the_dnames_keeps_its_cost() {
    let deep = |count: usize| -> Vec<Name<'static>> {
        let labels = vec!["l"; 60].join(".");
        (0..count)
            .map(|n| name_of(&format!("t{n}.{labels}.o")))
            .collect()
    };
    let probe = |names: &[Name<'static>], dnames: &[Record<'static>]| {
        dname_rewrites(
            &names.iter().collect::<Vec<_>>(),
            &dnames.iter().collect::<Vec<_>>(),
        )
    };
    let many = deep(3_000);
    assert_eq!(probe(&many, &[]), (Rewrites::Read(Vec::new()), 0));

    // An owner that is above none of them, at a depth of two labels.
    let elsewhere = [dname("x.p", "y.p")];
    let within = deep(MAX_DNAME_PROBES / 2);
    assert_eq!(
        probe(&within, &elsewhere),
        (Rewrites::Read(Vec::new()), MAX_DNAME_PROBES / 2)
    );
    assert_eq!(
        probe(&many, &elsewhere),
        (Rewrites::Unread(Vec::new()), MAX_DNAME_PROBES)
    );
}

/// The target of a CNAME that the cache gives back without the DNAME it was made from is read,
/// where no record of the answer is owned in the stopped zone: the guard refuses it there. The
/// zone served is the control.
#[test]
fn a_cached_synthesized_cname_into_a_stopped_zone_answers_servfail() {
    let question = Question {
        name: name_of("host.old.example.com"),
        qtype: RecordType::A,
        qclass: Class::IN,
    };
    let plain = Asked {
        dnssec_ok: false,
        checking_disabled: false,
        authentic_data: false,
    };
    for (stopped, rcode) in [(false, Rcode::NOERROR), (true, Rcode::SERVFAIL)] {
        let service = DnsService::new().built_with(Settings {
            zones: stopping(stopped),
            ..settings()
        });
        let policy = service.inner.policy.load_full();
        let answer = Answer {
            source: Source::Cache,
            ..Answer::authoritative(vec![alias("host.old.example.com", "host.example.test")])
        };
        let guarded = held_to_stops(&policy, &question, plain, answer);
        assert_eq!(guarded.rcode, rcode, "stopped {stopped}");
    }
}

/// A question for the CNAME of a name in class ANY, which the scrub leaves as it arrived: an
/// address owned in the stopped zone beside the CNAME out of it answers SERVFAIL. The zone
/// served is the control. The query path answers such a question NOTIMP before it asks anybody,
/// so this calls the guard itself.
#[test]
fn a_record_of_a_stopped_zone_beside_a_cname_in_class_any_answers_servfail() {
    let question = Question {
        name: name_of("host.old.example.com"),
        qtype: RecordType::CNAME,
        qclass: Class::ANY,
    };
    let plain = Asked {
        dnssec_ok: false,
        checking_disabled: false,
        authentic_data: false,
    };
    for (stopped, rcode) in [(false, Rcode::NOERROR), (true, Rcode::SERVFAIL)] {
        let service = DnsService::new().built_with(Settings {
            zones: stopping(stopped),
            ..settings()
        });
        let policy = service.inner.policy.load_full();
        let answer = Answer {
            source: Source::Forwarded,
            ..Answer::authoritative(vec![
                alias("host.old.example.com", "x.example.org"),
                address_of("h.example.test", [203, 0, 113, 9]),
            ])
        };
        let guarded = held_to_stops(&policy, &question, plain, answer);
        assert_eq!(guarded.rcode, rcode, "stopped {stopped}");
    }
}

/// The chain of a failure of validation that a client with CD set reads is read for a question
/// for the CNAME of a name: where its SOA is the SOA of the stopped zone, or where its CNAME
/// leads into that zone with no SOA, that client gets SERVFAIL. The zone served is the control,
/// and the held chain stays for the client.
#[test]
fn a_held_soa_of_a_stopped_zone_answers_servfail() {
    let soa = Record::new(
        name_of("example.test"),
        Class::IN,
        Ttl::new(300).expect("a lifetime"),
        RData::Soa(dns_proto::Soa {
            mname: name_of("ns.example.test"),
            rname: name_of("admin.example.test"),
            serial: dns_proto::Serial::new(1),
            refresh: 3600,
            retry: 600,
            expire: 604_800,
            minimum: 300,
        }),
    );
    let question = Question {
        name: name_of("host.old.example.com"),
        qtype: RecordType::CNAME,
        qclass: Class::IN,
    };
    let checking_disabled = Asked {
        dnssec_ok: false,
        checking_disabled: true,
        authentic_data: false,
    };
    // The SOA of the stopped zone beside a CNAME out of it, and a CNAME into it with no SOA.
    let held = [
        (
            alias("host.old.example.com", "host.other.example"),
            vec![soa.clone()],
        ),
        (
            alias("host.old.example.com", "host.example.test"),
            Vec::new(),
        ),
    ];
    for (cname, authorities) in held {
        for (stopped, rcode) in [(false, Rcode::NOERROR), (true, Rcode::SERVFAIL)] {
            let service = DnsService::new().built_with(Settings {
                zones: stopping(stopped),
                ..settings()
            });
            let policy = service.inner.policy.load_full();
            let answer = Answer {
                held: Some(Box::new(tadoru_core::BadAnswer {
                    rcode: Rcode::NOERROR,
                    answers: vec![cname.clone()],
                    authorities: authorities.clone(),
                })),
                source: Source::Cache,
                ..Answer::code(Rcode::SERVFAIL)
            };
            let guarded = held_to_stops(&policy, &question, checking_disabled, answer);
            let read = with_held(guarded, checking_disabled);
            assert_eq!(read.rcode, rcode, "{cname:?} stopped {stopped}");
        }
    }
}

/// An answer that the cache took while the zone was served answers SERVFAIL once the zone
/// stops, with the check of rebinding on or off, and with RD clear too. The query log says
/// that the cache answered. The cache still holds it: the upstream is asked once, and the
/// answer comes back when the zone is served again. A DNAME with no CNAME made from it is left
/// out, because the cache keeps no bare DNAME. The DNAME with its CNAME stays: the cache gives
/// the CNAME back without the DNAME, and its target is still read.
#[tokio::test]
async fn a_cached_answer_into_a_stopped_zone_answers_servfail() {
    use query_log::Source::{Cache, Forwarded};
    for check in [false, true] {
        let mut answers = into_stopped_answers();
        answers.retain(|(records, ..)| {
            records
                .iter()
                .all(|record| record.record_type() != RecordType::DNAME)
                || records
                    .iter()
                    .any(|record| matches!(record.rdata, RData::Cname(_)))
        });
        for (records, name, qtype, served) in answers {
            let dnames = records
                .iter()
                .filter(|record| record.record_type() == RecordType::DNAME)
                .count();
            let loud = query_for(&wire_of(name), qtype);
            let mut quiet = loud.clone();
            quiet[2] &= !0x01;
            let dir = tempfile::tempdir().expect("a directory");
            let telemetry = query_log(dir.path());
            let (service, asked) = forwarding_into(records, false, check).await;
            let service = service.with_query_log(telemetry.log.clone());
            // The first answer is the upstream's, and each one after it the cache's.
            let cached = served - dnames;
            for (revision, stopped, first, after) in [
                (1, false, (Rcode::NOERROR, served), (Rcode::NOERROR, cached)),
                (2, true, (Rcode::SERVFAIL, 0), (Rcode::SERVFAIL, 0)),
                (3, false, (Rcode::NOERROR, cached), (Rcode::NOERROR, cached)),
            ] {
                let zones = stopping(stopped);
                let settings = service.settings();
                service.reload(Revision::new(revision), Settings { zones, ..settings });
                for (query, expected) in [(&loud, first), (&quiet, after)] {
                    let message = answer_from(&service, query).await;
                    let case = format!("{name} {qtype} {check} {stopped} {}", query == &loud);
                    assert_eq!(sized(&message), expected, "{case}");
                }
            }
            assert_eq!(asked.load(Ordering::Relaxed), 1, "{name} {qtype} {check}");
            let rows = wait_for_rows(&telemetry.store, 6);
            let sources: Vec<_> = rows.iter().map(|row| row.source).collect();
            assert_eq!(sources, [Cache, Cache, Cache, Cache, Cache, Forwarded]);
        }
    }
}

/// A local alias whose target is outside, where the answer from there enters a stopped zone,
/// answers SERVFAIL with the local alias alone, as an alias into the stopped zone does. The
/// zone served is the control.
#[tokio::test]
async fn a_chase_into_a_stopped_zone_answers_servfail() {
    for (stopped, expected) in [(false, (Rcode::NOERROR, 3)), (true, (Rcode::SERVFAIL, 1))] {
        let records = into_stopped_answers().swap_remove(0).0;
        let (service, _) = forwarding_into(records, stopped, false).await;
        let query = query_for(&wire_of("out.home.test"), RecordType::A);
        let message = answer_from(&service, &query).await;
        assert_eq!(sized(&message), expected, "stopped {stopped}");
        let first = &message.answers[0];
        assert_eq!(
            (&first.name, &first.rdata),
            (
                &name_of("out.home.test"),
                &RData::Cname(name_of("www.example.com"))
            ),
            "stopped {stopped}"
        );
    }
}

/// The chain of a failure of validation, which the cache holds for a client with CD set, leads
/// into the stopped zone. Such a client gets SERVFAIL, twice and with RD clear, where the zone
/// served gives it the chain, from the cache the last two times: the upstream is asked once.
/// The refusal keeps the state of the answer: code 6, the row of the query log and the count of
/// a Bogus answer, as the zone served gives them. A client without CD reads no held chain, so it
/// gets the failure as it is, with code 6, served or stopped.
#[test]
fn a_held_chain_into_a_stopped_zone_answers_servfail() {
    for (stopped, expected) in [(false, (Rcode::NOERROR, 1)), (true, (Rcode::SERVFAIL, 0))] {
        let tally = browsing::Tally::default();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("a runtime");
        let dir = tempfile::tempdir().expect("a directory");
        let telemetry = query_log(dir.path());
        let rows = metrics::with_local_recorder(&tally, || {
            runtime.block_on(async {
                let (service, asked) = signed_forwarding(|example| {
                    let mut signed = example.sign(vec![alias("www.example", "x.example.test")]);
                    signed[0].rdata = RData::Cname(name_of("h.example.test"));
                    signed
                })
                .await;
                let service = service.with_query_log(telemetry.log.clone());
                // The check of rebinding off, because it refuses such an answer before the
                // cache.
                let rebinding =
                    tadoru_core::Rebinding::new(false, Vec::new(), Vec::new(), Vec::new());
                let zones = stopping(stopped);
                let settings = service.settings();
                service.reload(
                    Revision::new(2),
                    Settings {
                        zones,
                        rebinding,
                        ..settings
                    },
                );
                let plain = query_with_edns(&wire_of("www.example"), RecordType::A, 1232);
                let mut checking_disabled = plain.clone();
                checking_disabled[3] |= 0x10;
                let mut quiet = checking_disabled.clone();
                quiet[2] &= !0x01;
                for (query, expected) in [
                    (&checking_disabled, expected),
                    (&checking_disabled, expected),
                    (&quiet, expected),
                    (&plain, (Rcode::SERVFAIL, 0)),
                ] {
                    let message = answer_from(&service, query).await;
                    let codes: Vec<u16> = message.edns.as_ref().map_or_else(Vec::new, |edns| {
                        edns.extended_errors()
                            .map(|error| error.expect("a code").code().value())
                            .collect()
                    });
                    assert_eq!(
                        (sized(&message), codes),
                        (expected, vec![6]),
                        "stopped {stopped}"
                    );
                }
                let www = ("www.example.".to_string(), RecordType::A);
                let times = asked
                    .lock()
                    .unwrap()
                    .iter()
                    .filter(|key| **key == www)
                    .count();
                assert_eq!(times, 1, "stopped {stopped}");
                wait_for_rows(&telemetry.store, 4)
            })
        });
        let states: Vec<_> = rows.iter().map(|row| row.dnssec.as_deref()).collect();
        assert_eq!(states, [Some("bogus"); 4], "stopped {stopped}");
        let bogus = tally.of(telemetry::DNSSEC_BOGUS, Some(("fault", "signature")));
        assert_eq!(bogus, 4, "stopped {stopped}");
    }
}

/// A Secure chain into a stopped zone answers SERVFAIL with AD clear, though the refusal keeps
/// the state of the answer. The zone served is the control: there the chain answers with AD.
#[tokio::test]
async fn a_secure_chain_into_a_stopped_zone_has_no_ad() {
    let text = "$TTL 300\n\
                @  IN SOA ns.example.test. admin.example.test. ( 1 3600 600 604800 300 )\n\
                @  IN NS  ns.example.test.\n";
    let zones = zones_from(&[("host-example", "host.example.", text)]);
    let id = zone::ZoneId::new("host-example").expect("an id this test wrote");
    let stopped = Arc::new(zones.with_stopped(&[(id, Arc::from("damaged"))]));
    for (zones, rcode, authentic) in [
        (zones, Rcode::NOERROR, true),
        (stopped, Rcode::SERVFAIL, false),
    ] {
        let (service, _) = signed_forwarding(|example| {
            let mut chain = example.sign(vec![alias("www.example", "host.example")]);
            chain.extend(example.sign(vec![a_record("host.example")]));
            chain
        })
        .await;
        let rebinding = tadoru_core::Rebinding::new(false, Vec::new(), Vec::new(), Vec::new());
        let settings = service.settings();
        service.reload(
            Revision::new(2),
            Settings {
                zones,
                rebinding,
                ..settings
            },
        );
        let query = query_with_dnssec(&wire_of("www.example"), RecordType::A);
        let message = answer_from(&service, &query).await;
        assert_eq!(
            (message.rcode(), message.flags.authentic_data()),
            (rcode, authentic)
        );
    }
}

/// Each name of the chain is routed with the client's DO bit, not the one that a route that
/// validates sends. A DS question for `home.arpa` with DO set goes upstream (RFC 8375 section
/// 4), and without it a zone at `home.arpa` answers. So where that zone is stopped, a client
/// without DO whose chain enters it gets SERVFAIL: a resolution, an answer from the cache with
/// RD clear, and a chase out of a local alias. A client with DO gets the chain. The zone served
/// is the control. The chain is Secure up to `home.arpa`, which a negative trust anchor for
/// `arpa` makes Insecure, so no failure of validation hides the guard.
#[tokio::test]
async fn the_guard_routes_by_the_do_bit_of_the_client() {
    let text = "$TTL 300\n\
                @  IN SOA ns.example.test. admin.example.test. ( 1 3600 600 604800 300 )\n\
                @  IN NS  ns.example.test.\n";
    let local = "$TTL 300\n\
                 @   IN SOA ns.home.test. admin.home.test. ( 1 3600 600 604800 300 )\n\
                 @   IN NS  ns.home.test.\n\
                 ns  IN A   192.0.2.54\n\
                 out IN CNAME www.example.\n";
    let zones = zones_from(&[
        ("home-arpa", "home.arpa.", text),
        ("home-test", "home.test.", local),
    ]);
    let id = zone::ZoneId::new("home-arpa").expect("an id this test wrote");
    let stopped = Arc::new(zones.with_stopped(&[(id, Arc::from("damaged"))]));
    assert!(
        stopped
            .covering_in(&name_of("home.arpa"), zone::Origin::Operator)
            .is_some_and(|zone| zone.stopped().is_some()),
        "the stop took"
    );
    let ds = query_for(&wire_of("www.example"), RecordType::DS);
    let mut quiet = ds.clone();
    quiet[2] &= !0x01;
    let chased = query_for(&wire_of("out.home.test"), RecordType::DS);
    let with_do = query_with_dnssec(&wire_of("www.example"), RecordType::DS);
    for (zones, plain, chase) in [
        (zones, (Rcode::NOERROR, 2), (Rcode::NOERROR, 3)),
        (stopped, (Rcode::SERVFAIL, 0), (Rcode::SERVFAIL, 1)),
    ] {
        let root = resolver::testing::Signed::around_now(".");
        let example = resolver::testing::Signed::around_now("example");
        let mut table = std::collections::HashMap::new();
        table.insert((".".to_string(), RecordType::DNSKEY), root.key_set());
        let delegation = root.sign(vec![example.ds()]);
        table.insert(("example.".to_string(), RecordType::DS), delegation);
        table.insert(
            ("example.".to_string(), RecordType::DNSKEY),
            example.key_set(),
        );
        // The DS set at the end of the chain, unsigned under the negative anchor, so the
        // cache holds the whole answer.
        let mut chain = example.sign(vec![alias("www.example", "home.arpa")]);
        chain.push(Record {
            name: name_of("home.arpa"),
            ..example.ds()
        });
        table.insert(("www.example.".to_string(), RecordType::DS), chain);
        let (upstream, _) = scripted_upstream(table).await;
        let validator = validating(root.anchor());
        let until = std::time::SystemTime::now() + Duration::from_secs(3_600);
        let anchor = tadoru_core::NegativeAnchor::new(name_of("arpa"), until, None, true);
        let anchors = tadoru_core::NegativeAnchors::new(vec![anchor]);
        validator.negative.store(Arc::new(anchors));
        let service = DnsService::new().built_with(Settings {
            forwarding: Forwarding::to(vec![upstream]),
            dnssec: Some(validator),
            zones,
            rebinding: tadoru_core::Rebinding::new(false, Vec::new(), Vec::new(), Vec::new()),
            ..settings()
        });
        for (query, expected, case) in [
            (&ds, plain, "a resolution"),
            (&quiet, plain, "the cache with RD clear"),
            (&chased, chase, "a chase"),
        ] {
            let message = answer_from(&service, query).await;
            assert_eq!(sized(&message), expected, "{case}");
        }
        assert_eq!(
            answer_from(&service, &with_do).await.rcode(),
            Rcode::NOERROR,
            "DO"
        );
    }
}

/// The check of rebinding reads a name under `resolver.arpa` in the built-in zone, as the query
/// path answers it, ahead of a zone of an operator's at `arpa` and a `[[forward]]` for `arpa`.
/// So the private address that the zone at `arpa` holds there leads nowhere, and neither does
/// the forward that may answer private addresses. A name of the zone, and a name of the
/// forward, outside `resolver.arpa` are the controls, and they are refused.
#[tokio::test]
async fn the_check_of_rebinding_reads_resolver_arpa_in_the_built_in_zone() {
    let arpa = "$TTL 300\n\
                @             IN SOA ns.example.test. admin.example.test. ( 1 3600 600 604800 300 )\n\
                @             IN NS  ns.example.test.\n\
                _dns.resolver IN A   192.168.1.1\n\
                inside        IN A   192.168.1.1\n";
    let (router, _) = answering_upstream(Vec::new()).await;
    let router = socket_at(&router.addresses()[0]);
    let cases = [
        (
            zones_from(&[("arpa", "arpa.", arpa)]),
            None,
            "_dns.resolver.arpa",
            Rcode::NOERROR,
        ),
        (
            zones_from(&[("arpa", "arpa.", arpa)]),
            None,
            "inside.arpa",
            Rcode::SERVFAIL,
        ),
        (
            zones_from(&[]),
            Some(router),
            "foo.resolver.arpa",
            Rcode::NOERROR,
        ),
        (zones_from(&[]), Some(router), "foo.arpa", Rcode::SERVFAIL),
    ];
    for (zones, forward, target, rcode) in cases {
        let (upstream, _) = answering_upstream(vec![alias("www.example.com", target)]).await;
        let service = service();
        service.reload(
            Revision::new(1),
            Settings {
                forwarding: Forwarding::to(vec![upstream]),
                forwards: tadoru_core::Forwards::of(
                    forward
                        .map(|to| forward_to_router("arpa", to))
                        .into_iter()
                        .collect(),
                ),
                zones,
                rebinding: tadoru_core::Rebinding::new(true, Vec::new(), Vec::new(), Vec::new()),
                ..settings()
            },
        );
        let query = query_for(&wire_of("www.example.com"), RecordType::A);
        assert_eq!(
            answer_from(&service, &query).await.rcode(),
            rcode,
            "{target}"
        );
    }
}

/// An ANY answer at an apex that is its own server holds the address set already, so the
/// additional section does not repeat it. Found by review.
#[tokio::test]
async fn an_any_answer_does_not_repeat_its_own_addresses() {
    let text = "$TTL 300\n\
                @ IN SOA example.test. admin.example.test. ( 1 3600 600 604800 300 )\n\
                @ IN NS  example.test.\n\
                @ IN A   192.168.1.1\n";
    let service = serving(
        zones_from(&[("example-test", "example.test.", text)]),
        Vec::new(),
    );
    let query = query_for(b"\x07example\x04test\x00", RecordType::ANY);

    let message = answer_over_tcp(&service, &query).await;

    assert_eq!(message.answers.len(), 3);
    assert!(message.additionals.is_empty(), "{:?}", message.additionals);
}

/// The addresses of an MX target in the zone go in the additional section, and those of a
/// target in another zone of this server do not.
#[tokio::test]
async fn an_mx_answer_carries_the_addresses_of_its_target_in_the_same_zone() {
    let text = "$TTL 300\n\
                @    IN SOA ns.example.test. admin.example.test. ( 1 3600 600 604800 300 )\n\
                @    IN NS  ns.example.test.\n\
                ns   IN A   192.168.1.1\n\
                mail IN A   192.168.1.25\n\
                mail IN AAAA 2001:db8::25\n\
                @    IN MX  10 mail.example.test.\n\
                @    IN MX  10 mx.other.test.\n";
    let other = "$TTL 300\n\
                 @    IN SOA ns.example.test. admin.example.test. ( 1 3600 600 604800 300 )\n\
                 @    IN NS  ns.example.test.\n\
                 mx   IN A   192.168.2.25\n";
    let zones = Arc::new(
        zone::Zones::new(
            vec![
                zone::Zone::read(
                    zone::ZoneId::new("example-test").expect("an id"),
                    Name::from_text("example.test.").expect("a name"),
                    text,
                )
                .expect("the zone"),
                zone::Zone::read(
                    zone::ZoneId::new("other-test").expect("an id"),
                    Name::from_text("other.test.").expect("a name"),
                    other,
                )
                .expect("the other zone"),
            ],
            zone::Served::Upstream,
        )
        .expect("two zones"),
    );
    let service = serving(zones, Vec::new());
    let query = query_for(b"\x07example\x04test\x00", RecordType::MX);

    let message = answer_from(&service, &query).await;

    assert_eq!(message.answers.len(), 2);
    let additionals: Vec<String> = message
        .additionals
        .iter()
        .map(|record| format!("{} {}", record.name, record.rdata))
        .collect();
    assert_eq!(
        additionals,
        [
            "mail.example.test. 192.168.1.25",
            "mail.example.test. 2001:db8::25"
        ]
    );
}

/// An HTTPS answer carries what its target holds (RFC 9460 section 4.1): the addresses and the
/// HTTPS records of a named target, the addresses of the owner for a target of `.` in
/// ServiceMode, and nothing for a target of `.` in AliasMode. A target that is an alias adds
/// its CNAME and what the end of the chain holds.
#[tokio::test]
async fn an_https_answer_carries_what_its_target_holds() {
    let text = "$TTL 300\n\
                @     IN SOA ns.example.test. admin.example.test. ( 1 3600 600 604800 300 )\n\
                @     IN NS  ns.example.test.\n\
                ns    IN A   192.168.1.1\n\
                @     IN A   192.168.1.80\n\
                @     IN AAAA 2001:db8::80\n\
                @     IN HTTPS 1 . alpn=h2\n\
                www   IN HTTPS 1 svc.example.test. alpn=h2\n\
                svc   IN A   192.168.1.81\n\
                svc   IN HTTPS 1 . alpn=h3\n\
                alias IN HTTPS 0 svc.example.test.\n\
                gone  IN HTTPS 0 .\n\
                away  IN HTTPS 1 cdn.example.net. alpn=h2\n\
                via   IN HTTPS 1 svc-alias.example.test. alpn=h2\n\
                svc-alias IN CNAME svc\n\
                two   IN HTTPS 1 svc-alias.example.test. alpn=h2\n\
                two   IN HTTPS 2 svc-other.example.test. alpn=h2\n\
                svc-other IN CNAME svc\n\
                old   IN DNAME new.example.test.\n\
                host.new IN A 192.168.1.82\n\
                mapped IN HTTPS 1 host.old.example.test. alpn=h2\n\
                back  IN HTTPS 1 home.example.test. alpn=h2\n\
                home  IN CNAME back\n\
                loop  IN CNAME svc2\n\
                svc2  IN HTTPS 1 loop.example.test. alpn=h2\n";
    let service = serving(
        zones_from(&[("example-test", "example.test.", text)]),
        Vec::new(),
    );
    for (asked, expected) in [
        (
            &b"\x07example\x04test\x00"[..],
            &["example.test. 192.168.1.80", "example.test. 2001:db8::80"][..],
        ),
        (
            b"\x03www\x07example\x04test\x00",
            &[
                "svc.example.test. 192.168.1.81",
                "svc.example.test. 1 . alpn=h3",
            ],
        ),
        (
            b"\x05alias\x07example\x04test\x00",
            &[
                "svc.example.test. 192.168.1.81",
                "svc.example.test. 1 . alpn=h3",
            ],
        ),
        (b"\x04gone\x07example\x04test\x00", &[]),
        // A target that is an alias: the CNAME, then what its target holds.
        (
            b"\x03via\x07example\x04test\x00",
            &[
                "svc-alias.example.test. svc.example.test.",
                "svc.example.test. 192.168.1.81",
                "svc.example.test. 1 . alpn=h3",
            ],
        ),
        // Two aliases that end at one host add its records once.
        (
            b"\x03two\x07example\x04test\x00",
            &[
                "svc-alias.example.test. svc.example.test.",
                "svc.example.test. 192.168.1.81",
                "svc.example.test. 1 . alpn=h3",
                "svc-other.example.test. svc.example.test.",
            ],
        ),
        // A chain back to the owner adds its CNAME, and not the set the answer holds.
        (
            b"\x04back\x07example\x04test\x00",
            &["home.example.test. back.example.test."],
        ),
        // The answer holds the CNAME and the set already, so nothing repeats.
        (b"\x04loop\x07example\x04test\x00", &[]),
        // A target below a DNAME: the DNAME, the CNAME it makes, and the mapped host.
        (
            b"\x06mapped\x07example\x04test\x00",
            &[
                "old.example.test. new.example.test.",
                "host.old.example.test. host.new.example.test.",
                "host.new.example.test. 192.168.1.82",
            ],
        ),
        (b"\x04away\x07example\x04test\x00", &[]),
    ] {
        let query = query_for(asked, RecordType::HTTPS);
        let message = answer_from(&service, &query).await;
        assert!(!message.answers.is_empty(), "{message:?}");
        let additionals: Vec<String> = message
            .additionals
            .iter()
            .map(|record| format!("{} {}", record.name, record.rdata))
            .collect();
        assert_eq!(additionals, expected, "{:?}", message.answers);
    }
}

/// A name below a DNAME owner answers with the DNAME, the CNAME it makes with the lifetime of
/// the DNAME, and the data of the mapped name (RFC 6672 section 3.1), with AA set.
#[tokio::test]
async fn a_name_below_a_dname_is_answered_through_the_mapping() {
    let service = serving(dname_zone("example.test."), Vec::new());
    let query = query_for(b"\x03nas\x03old\x07example\x04test\x00", RecordType::A);

    let message = answer_from(&service, &query).await;

    assert_eq!(message.rcode(), Rcode::NOERROR);
    assert!(message.flags.authoritative());
    let answers: Vec<String> = message
        .answers
        .iter()
        .map(|record| format!("{} {} {}", record.name, record.ttl.seconds(), record.rdata))
        .collect();
    assert_eq!(
        answers,
        [
            "old.example.test. 600 example.test.",
            "nas.old.example.test. 600 nas.example.test.",
            "nas.example.test. 300 192.168.1.10"
        ]
    );
}

/// A mapping past 255 octets is YXDOMAIN, with the DNAME in the answer (RFC 6672 section 2.2).
#[tokio::test]
async fn a_mapping_too_long_for_a_name_is_yxdomain() {
    let target = format!(
        "{}.{}.{}.{}.example.test.",
        "a".repeat(63),
        "b".repeat(63),
        "c".repeat(63),
        "d".repeat(40)
    );
    let service = serving(dname_zone(&target), Vec::new());
    let mut query_name = vec![20u8];
    query_name.extend_from_slice(&[b'x'; 20]);
    query_name.extend_from_slice(b"\x03old\x07example\x04test\x00");
    let query = query_for(&query_name, RecordType::A);

    let message = answer_from(&service, &query).await;

    assert_eq!(message.rcode(), Rcode::YXDOMAIN);
    assert_eq!(message.answers.len(), 1);
    assert_eq!(message.answers[0].record_type(), RecordType::DNAME);
}

/// A name below a cut gets a referral (RFC 1034 section 4.3.2 step 3b): AA clear, no
/// answer, the NS set in the authority section, the glue inside the cut first, then the
/// address the zone holds as data for its other server.
#[tokio::test]
async fn a_name_below_a_cut_gets_a_referral() {
    let service = serving(cut_zone(""), Vec::new());
    let query = query_for(b"\x03www\x03lab\x07example\x04test\x00", RecordType::A);

    let message = answer_from(&service, &query).await;

    assert_eq!(message.rcode(), Rcode::NOERROR);
    assert!(
        !message.flags.authoritative(),
        "the zone below answers for the name"
    );
    assert!(!message.flags.truncated());
    assert!(message.answers.is_empty());
    let servers: Vec<String> = message
        .authorities
        .iter()
        .map(|record| format!("{} {}", record.name, record.rdata))
        .collect();
    assert_eq!(
        servers,
        [
            "lab.example.test. ns.lab.example.test.",
            "lab.example.test. ns.example.test."
        ]
    );
    let addresses: Vec<String> = message
        .additionals
        .iter()
        .map(|record| format!("{} {}", record.name, record.rdata))
        .collect();
    assert_eq!(
        addresses,
        [
            "ns.lab.example.test. 192.168.5.2",
            "ns.example.test. 192.168.1.1"
        ]
    );
}

/// A DS question at a cut answers from the zone above it, which holds the DS set of the cut,
/// with AA set (RFC 4035 section 5). This one holds none, so the answer is NODATA with the SOA
/// of the parent. Where this server holds the child zone too, the DS question for its apex goes
/// to the parent as well.
#[tokio::test]
async fn a_ds_question_at_a_cut_is_answered_by_the_parent() {
    let child = "$TTL 300\n\
                 @ IN SOA ns.lab.example.test. admin.example.test. ( 1 3600 600 604800 300 )\n\
                 @ IN NS  ns.lab.example.test.\n\
                 ns IN A  192.168.5.2\n";
    let parent = cut_zone("");
    let both = Arc::new(
        zone::Zones::new(
            vec![
                parent.iter().next().expect("the parent").clone(),
                zone::Zone::read(
                    zone::ZoneId::new("lab").expect("an id"),
                    Name::from_text("lab.example.test.").expect("a name"),
                    child,
                )
                .expect("the child"),
            ],
            zone::Served::Upstream,
        )
        .expect("two zones"),
    );
    for zones in [parent, both] {
        let service = serving(zones, Vec::new());
        let query = query_for(b"\x03lab\x07example\x04test\x00", RecordType::DS);
        let message = answer_from(&service, &query).await;
        assert_eq!(message.rcode(), Rcode::NOERROR);
        assert!(message.flags.authoritative());
        assert!(message.answers.is_empty());
        assert_eq!(message.authorities.len(), 1);
        assert_eq!(
            message.authorities[0].name.to_string(),
            "example.test.",
            "the SOA of the parent"
        );
    }
}

/// A zone of this server between the child and the zone that delegates it holds no cut at the
/// child's apex. The route walks past it to the zone that does.
#[tokio::test]
async fn a_ds_question_skips_a_zone_between_the_child_and_its_cut() {
    const SOA: &str = "$TTL 300\n\
                       @ IN SOA ns.example.org. admin.example.org. ( 1 3600 600 604800 300 )\n\
                       @ IN NS ns.example.org.\n";
    let top = zone::Zone::read(
        zone::ZoneId::new("example-test").expect("an id"),
        Name::from_text("example.test.").expect("a name"),
        &format!("{SOA}a.b IN NS ns.example.org.\n"),
    )
    .expect("the zone with the cut");
    let read = |id: &str, apex: &str| {
        zone::Zone::read(
            zone::ZoneId::new(id).expect("an id"),
            Name::from_text(apex).expect("a name"),
            SOA,
        )
        .expect("a zone this test wrote")
    };
    let zones = Arc::new(
        zone::Zones::new(
            vec![
                top,
                read("between", "b.example.test."),
                read("child", "a.b.example.test."),
            ],
            zone::Served::Upstream,
        )
        .expect("three zones"),
    );
    let service = serving(zones, Vec::new());
    let query = query_for(b"\x01a\x01b\x07example\x04test\x00", RecordType::DS);
    let message = answer_from(&service, &query).await;
    assert_eq!(message.rcode(), Rcode::NOERROR);
    assert_eq!(message.authorities[0].name.to_string(), "example.test.");
}

/// Two zones with no cut between them: the child answers its own DS question with NODATA, as
/// for any child without a cut, because the parent holds no name at the child's apex.
#[tokio::test]
async fn a_ds_question_at_a_child_apex_without_a_cut_stays_with_the_child() {
    let parent = "$TTL 300\n\
                  @ IN SOA ns.example.test. admin.example.test. ( 1 3600 600 604800 300 )\n\
                  @ IN NS  ns.example.test.\n\
                  ns IN A  192.168.1.1\n";
    let child = "$TTL 300\n\
                 @ IN SOA ns.example.test. admin.example.test. ( 1 3600 600 604800 300 )\n\
                 @ IN NS  ns.example.test.\n";
    let zones = zones_from(&[
        ("example-test", "example.test.", parent),
        ("lab", "lab.example.test.", child),
    ]);
    let service = serving(zones, Vec::new());
    let query = query_for(b"\x03lab\x07example\x04test\x00", RecordType::DS);
    let message = answer_from(&service, &query).await;
    assert_eq!(message.rcode(), Rcode::NOERROR);
    assert_eq!(message.authorities[0].name.to_string(), "lab.example.test.");
}

/// A client that asks for recursion and gets it is never given a referral (RFC 1034 section
/// 4.3.1). Its query below a cut takes the route of a name no zone holds, and the answer is
/// not authoritative. The same query with RD clear gets the referral.
#[tokio::test]
async fn a_recursive_query_below_a_cut_gets_the_answer() {
    let (upstream, asked) =
        answering_upstream(vec![address_of("www.lab.example.test", [203, 0, 113, 7])]).await;
    let service = serving(cut_zone(""), vec![upstream]);
    let query = query_for(b"\x03www\x03lab\x07example\x04test\x00", RecordType::A);

    let message = answer_from(&service, &query).await;
    assert_eq!(asked.load(Ordering::SeqCst), 1);
    assert_eq!(message.rcode(), Rcode::NOERROR);
    assert!(!message.flags.authoritative(), "the zone below answered");
    assert_eq!(message.answers.len(), 1);
    assert!(message.authorities.is_empty());

    let mut iterative = query.clone();
    iterative[2] &= !0x01;
    let message = answer_from(&service, &iterative).await;
    assert_eq!(asked.load(Ordering::SeqCst), 1, "a referral asks nobody");
    assert!(message.answers.is_empty());
    assert_eq!(message.authorities.len(), 2, "the NS set of the cut");
}

/// A local alias whose target sits below a cut: the alias stays in front, and the target is
/// chased through the route of a name no zone holds.
#[tokio::test]
async fn an_alias_into_a_cut_is_chased_for_a_recursive_client() {
    let (upstream, asked) =
        answering_upstream(vec![address_of("www.lab.example.test", [203, 0, 113, 7])]).await;
    let service = serving(
        cut_zone("files IN CNAME www.lab.example.test.\n"),
        vec![upstream],
    );
    let query = query_for(b"\x05files\x07example\x04test\x00", RecordType::A);

    let message = answer_from(&service, &query).await;
    assert_eq!(asked.load(Ordering::SeqCst), 1);
    assert_eq!(message.answers.len(), 2);
    assert_eq!(message.answers[0].record_type(), RecordType::CNAME);
    assert_eq!(message.answers[1].record_type(), RecordType::A);
    assert!(
        message.flags.authoritative(),
        "the alias is this server's own data"
    );
}

/// A referral after a local alias keeps the alias in the answer section with AA set, because
/// the first owner is in the zone. The authority and additional sections hold the referral.
#[tokio::test]
async fn a_referral_after_an_alias_keeps_the_alias() {
    let service = serving(
        cut_zone("files IN CNAME www.lab.example.test.\n"),
        Vec::new(),
    );
    let mut query = query_for(b"\x05files\x07example\x04test\x00", RecordType::A);
    query[2] &= !0x01;

    let message = answer_from(&service, &query).await;

    assert_eq!(message.rcode(), Rcode::NOERROR);
    assert!(
        message.flags.authoritative(),
        "the alias is this server's own data"
    );
    assert_eq!(message.answers.len(), 1);
    assert_eq!(message.answers[0].record_type(), RecordType::CNAME);
    assert_eq!(message.authorities.len(), 2, "the NS set of the cut");
    assert_eq!(
        message.additionals[0].name.to_string(),
        "ns.lab.example.test."
    );
}

/// The glue inside the cut is required. Where it does not fit in 512 bytes, the answer says
/// so with TC rather than leave it out (RFC 9471).
#[tokio::test]
async fn a_referral_whose_glue_does_not_fit_is_truncated() {
    // From .3, because the zone holds .2 already and a set holds each record once.
    let glue: String = (3..=42)
        .map(|last| format!("ns.lab IN A 192.168.5.{last}\n"))
        .collect();
    let service = serving(cut_zone(&glue), Vec::new());
    let query = query_for(b"\x03www\x03lab\x07example\x04test\x00", RecordType::A);

    let message = answer_from(&service, &query).await;

    assert!(message.flags.truncated(), "required glue went");
}

/// The addresses the zone holds for a server outside the cut are extra information. Where
/// they do not fit, they go without TC (RFC 2181 section 9), and the required glue stays.
#[tokio::test]
async fn a_referral_drops_extra_addresses_without_truncation() {
    let extra: String = (2..=60)
        .map(|last| format!("ns IN A 192.168.1.{last}\n"))
        .collect();
    let service = serving(cut_zone(&extra), Vec::new());
    let query = query_for(b"\x03www\x03lab\x07example\x04test\x00", RecordType::A);

    let message = answer_from(&service, &query).await;

    assert!(!message.flags.truncated(), "only extra information went");
    assert_eq!(message.authorities.len(), 2);
    assert_eq!(
        message.additionals.len(),
        1,
        "the glue inside the cut, alone"
    );
    assert_eq!(
        message.additionals[0].name.to_string(),
        "ns.lab.example.test."
    );
}

/// A question for the alias itself is answered with the alias and nothing else.
///
/// Chasing it would answer a question the client did not ask: `dig files.example.test
/// CNAME` wants the alias, and the target's address belongs to the question for the target.
#[tokio::test]
async fn a_cname_question_at_a_local_alias_is_answered_with_the_alias() {
    let service = serving(zoned(), Vec::new());
    let query = query_for(b"\x05files\x07example\x04test\x00", RecordType::CNAME);

    let message = answer_from(&service, &query).await;

    assert_eq!(message.rcode(), Rcode::NOERROR);
    assert_eq!(message.answers.len(), 1, "the alias, and no target record");
    assert_eq!(message.answers[0].record_type(), RecordType::CNAME);
    assert!(matches!(
        &message.answers[0].rdata,
        RData::Cname(target) if target.to_string() == "nas.example.test."
    ));
    assert!(message.flags.authoritative());
}

/// An alias inside the zone is followed here, and both records are in one answer.
///
/// A client that got the CNAME alone would ask again for the target, which doubles the
/// queries for every alias an operator writes.
#[tokio::test]
async fn a_local_alias_is_chased_inside_the_zone() {
    let service = serving(zoned(), Vec::new());
    let query = query_for(b"\x05files\x07example\x04test\x00", RecordType::A);

    let message = answer_from(&service, &query).await;

    assert_eq!(message.rcode(), Rcode::NOERROR);
    assert_eq!(message.answers.len(), 2, "the alias, then the address");
    assert_eq!(message.answers[0].record_type(), RecordType::CNAME);
    assert_eq!(message.answers[0].name.to_string(), "files.example.test.");
    assert_eq!(message.answers[1].name.to_string(), "nas.example.test.");
    assert!(matches!(
        message.answers[1].rdata,
        RData::A(address) if address == std::net::Ipv4Addr::new(192, 168, 1, 10)
    ));
    assert!(message.flags.authoritative());
}

/// An alias leaving the zone is resolved, and the answer stays authoritative.
///
/// The AA bit is about the question, and the question named a name this server holds. A
/// server that cleared it would make every alias out of the zone look like a forwarded
/// answer to the client.
#[tokio::test]
async fn an_alias_that_leaves_the_zone_is_chased_with_aa_still_set() {
    let (upstream, asked) = counting_upstream([203, 0, 113, 7]).await;
    let service = serving(zoned(), vec![upstream]);
    let query = query_for(b"\x04away\x07example\x04test\x00", RecordType::A);

    let message = answer_from(&service, &query).await;

    assert_eq!(message.rcode(), Rcode::NOERROR);
    assert_eq!(asked.load(Ordering::Relaxed), 1, "the target was asked for");
    assert_eq!(message.answers.len(), 2, "the local alias, then the answer");
    assert_eq!(message.answers[0].record_type(), RecordType::CNAME);
    assert_eq!(message.answers[1].name.to_string(), "outside.example.com.");
    assert!(
        matches!(
            message.answers[1].rdata,
            RData::A(address) if address == std::net::Ipv4Addr::new(203, 0, 113, 7)
        ),
        "the address the forwarder answered with"
    );
    assert!(message.flags.authoritative(), "the question was ours");
}

/// A client that cleared RD gets the alias and no chase.
///
/// RD clear asks for this server's own data. Following the alias off the zone would
/// recurse for a client that asked us not to, so the answer stops at the CNAME.
#[tokio::test]
async fn an_alias_that_leaves_the_zone_is_not_chased_without_rd() {
    let (upstream, asked) = counting_upstream([203, 0, 113, 7]).await;
    let service = serving(zoned(), vec![upstream]);
    let mut query = query_for(b"\x04away\x07example\x04test\x00", RecordType::A);
    query[2] &= !0x01; // clear RD

    let message = answer_from(&service, &query).await;

    assert_eq!(message.rcode(), Rcode::NOERROR);
    assert_eq!(asked.load(Ordering::Relaxed), 0, "nothing went out");
    assert_eq!(message.answers.len(), 1);
    assert_eq!(message.answers[0].record_type(), RecordType::CNAME);
    assert!(message.flags.authoritative());
}

/// A local alias whose target the lists block sends no query at all.
///
/// The privacy half of blocking is that a blocked name never reaches an upstream.
/// This path chased first and blocked the answer on the way
/// back, so the target of a local alias told a stranger's resolver what somebody's
/// television asks for. Found by review.
#[tokio::test]
async fn a_local_alias_to_a_blocked_target_sends_nothing() {
    let (upstream, asked) = counting_upstream([203, 0, 113, 7]).await;
    let service = blocking(&["outside.example.com"], &[], &[], &[]).with_upstreams(vec![upstream]);
    let query = query_for(b"\x04away\x07example\x04test\x00", RecordType::A);

    let message = answer_from(&service, &query).await;

    assert_eq!(
        asked.load(Ordering::Relaxed),
        0,
        "the query went out anyway"
    );
    assert_eq!(message.rcode(), Rcode::NOERROR);
    // The blocked shape of the target, behind the alias of the zone, which the chase builds.
    // What this test is about is the query that did not leave.
    assert!(
        message.answers.iter().any(|record| matches!(
            record.rdata,
            RData::A(address) if address == std::net::Ipv4Addr::UNSPECIFIED
        )),
        "{:?} holds no blocked address",
        message.answers
    );

    // And a target no list holds still goes out, so the gate is the lists rather than the
    // chase itself.
    let (upstream, asked) = counting_upstream([203, 0, 113, 7]).await;
    let service = blocking(&["somewhere.else.test"], &[], &[], &[]).with_upstreams(vec![upstream]);
    answer_from(&service, &query).await;
    assert_eq!(asked.load(Ordering::Relaxed), 1, "the chase stopped");
}

/// A local alias to a blocked target is blocked once, by the chase, under every blocking mode.
/// The alias of the zone stays in front of the block, `dns_blocked_total` counts one, and the
/// row names the target and the chain from the question's name. Nothing reaches the upstream.
/// With `store_names` off the row keeps the kind of rule and no name. For a NOERROR mode the
/// answer-side test once blocked the same target again, counted it twice and lost the alias.
/// Found by review.
#[test]
fn a_local_alias_to_a_blocked_target_is_blocked_once() {
    let tally = browsing::Tally::default();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime");
    let query = query_for(b"\x04away\x07example\x04test\x00", RecordType::A);
    let four = std::net::Ipv4Addr::new(192, 0, 2, 99);
    let modes = [
        (tadoru_core::Blocked::Zero, Rcode::NOERROR, 2),
        (tadoru_core::Blocked::V4(four), Rcode::NOERROR, 2),
        (tadoru_core::Blocked::NoData, Rcode::NOERROR, 1),
        (tadoru_core::Blocked::NxDomain, Rcode::NXDOMAIN, 1),
    ];
    metrics::with_local_recorder(&tally, || {
        runtime.block_on(async {
            for names in [true, false] {
                for (mode, rcode, held) in modes {
                    let dir = tempfile::tempdir().unwrap();
                    let telemetry = query_log(dir.path());
                    let (upstream, asked) = counting_upstream([203, 0, 113, 7]).await;
                    let service = blocking(&["outside.example.com"], &[], &[], &[]);
                    let mut settings = settings_of(&service);
                    settings.privacy.store_names = names;
                    settings.groups = Arc::new(Groups::new(
                        Group {
                            blocked: mode,
                            ..settings.groups.default.clone()
                        },
                        Vec::new(),
                    ));
                    service.reload(Revision::new(2), settings);
                    let service = service
                        .with_upstreams(vec![upstream])
                        .with_query_log(telemetry.log.clone());
                    let before = tally.total(blocklist::telemetry::BLOCKED);

                    let message = answer_from(&service, &query).await;

                    let case = format!("{mode:?} {names}");
                    assert_eq!(
                        (message.rcode(), message.answers.len()),
                        (rcode, held),
                        "{case}: {:?}",
                        message.answers
                    );
                    assert!(
                        matches!(&message.answers[0].rdata, RData::Cname(target) if target.to_string() == "outside.example.com."),
                        "{case}: the alias of the zone"
                    );
                    assert_eq!(asked.load(Ordering::Relaxed), 0, "{case}");
                    assert_eq!(
                        tally.total(blocklist::telemetry::BLOCKED),
                        before + 1,
                        "{case}: counted twice, or not at all"
                    );
                    let rows = wait_for_rows(&telemetry.store, 1);
                    assert_eq!(rows[0].source, query_log::Source::Blocked, "{case}");
                    assert_eq!(
                        rows[0].block_origin,
                        Some(query_log::BlockOrigin::Source),
                        "{case}"
                    );
                    let (name, chain) = match names {
                        true => (
                            Some("outside.example.com."),
                            Some(r#"["away.example.test.","outside.example.com."]"#),
                        ),
                        false => (None, None),
                    };
                    assert_eq!(rows[0].block_name.as_deref(), name, "{case}");
                    assert_eq!(rows[0].chain.as_deref(), chain, "{case}");
                }
            }
            // The control: a cloaked chain from an upstream, which no chase judged, is still the
            // answer-side test's to block, once.
            let (upstream, _) = answering_upstream(cloaked_chain()).await;
            let service = cloaking(&["tracker.adtech.test"], &[], upstream);
            let before = tally.total(blocklist::telemetry::BLOCKED);
            let message = answer_from(&service, &cloaked_query()).await;
            assert_eq!(
                message.answers[0].rdata,
                RData::A(std::net::Ipv4Addr::UNSPECIFIED)
            );
            assert_eq!(tally.total(blocklist::telemetry::BLOCKED), before + 1);
        });
    });
}

/// The answer-side test does not run for a client this server does not resolve for.
///
/// Such a client is answered from a local zone without the question going through the lists,
/// and the row reads `applied` because no rule was skipped for them (`manual/server/query-log.md`).
/// Reading that value alone ran the answer-side test for them, so a local alias chain came
/// back blocked, with the disable switch off as well. Found by review.
#[tokio::test]
async fn the_answer_side_test_does_not_run_outside_the_recursion_list() {
    let query = query_for(b"\x04away\x07example\x04test\x00", RecordType::A);
    // A stranger, for a name a zone of this server holds.
    let outside = context(Transport::Udp).with_client(crate::tests::peer(
        "198.51.100.7:53535".parse().expect("valid address"),
    ));

    // With the switch on and with it off, because the row value carried both cases.
    for switch in [
        tadoru_core::Switch::On,
        tadoru_core::Switch::OffUntilRestart,
    ] {
        let service = blocking(&["outside.example.com"], &[], &[], &[]);
        let settings = Settings {
            recursion: tadoru_core::Recursion::default(),
            ..settings_of(&service)
        };
        let service = service
            .built_with(settings)
            .with_switch(Arc::new(ArcSwap::from_pointee(switch)));

        let mut out = Vec::new();
        service.handle(&query, outside.clone(), &mut out).await;
        let message = Message::parse(&out).unwrap();

        assert_eq!(message.rcode(), Rcode::NOERROR, "{switch:?}");
        assert_eq!(
            message.answers.len(),
            1,
            "{switch:?}: the alias alone, because no forwarder holds the target"
        );
        assert_eq!(
            message.answers[0].record_type(),
            RecordType::CNAME,
            "{switch:?}"
        );
    }
}

/// The disable switch reaches the test that runs before a chase leaves.
///
/// `blocked` does not read the switch: `decide` reads it above the path that calls it. So the
/// first version of the early test blocked a local alias to a listed target while an operator
/// had blocking turned off. Found by review.
#[tokio::test]
async fn the_switch_reaches_the_test_before_a_chase() {
    let (upstream, asked) = counting_upstream([203, 0, 113, 7]).await;
    let service = blocking(&["outside.example.com"], &[], &[], &[])
        .with_upstreams(vec![upstream])
        .with_switch(Arc::new(ArcSwap::from_pointee(
            tadoru_core::Switch::OffUntilRestart,
        )));
    let query = query_for(b"\x04away\x07example\x04test\x00", RecordType::A);

    let message = answer_from(&service, &query).await;

    assert_eq!(asked.load(Ordering::Relaxed), 1, "the chase was blocked");
    assert_eq!(message.answers.len(), 2, "the alias, then the target");
    assert_eq!(message.answers[0].record_type(), RecordType::CNAME);
}

/// With no forwarder, an alias out of the zone answers the alias alone.
///
/// The alternative is SERVFAIL, which throws away a record this server does hold. A client
/// that wants the target can ask another server for it.
#[tokio::test]
async fn with_no_forwarder_an_alias_that_leaves_the_zone_answers_the_alias() {
    let service = serving(zoned(), Vec::new());
    let query = query_for(b"\x04away\x07example\x04test\x00", RecordType::A);

    let message = answer_from(&service, &query).await;

    assert_eq!(message.rcode(), Rcode::NOERROR);
    assert_eq!(message.answers.len(), 1);
    assert_eq!(message.answers[0].record_type(), RecordType::CNAME);
    assert!(matches!(
        &message.answers[0].rdata,
        RData::Cname(target) if target.to_string() == "outside.example.com."
    ));
}

/// A chase does not let a query outlive the deadline of the query that caused it.
///
/// The chase runs inside the caller's timeout, so a target that never answers costs the
/// deadline and not more. A chase that took a timeout of its own would double the wait a
/// client sees, and a client that gave up already is a client this server answers into
/// nowhere.
///
/// The silent upstream counts what it is asked. Without that count, a chase that never
/// started would pass this test by being fast. What is measured is the wait the client
/// sees. The forward task behind it is detached and outlives the answer by design, which
/// is how a late reply still reaches the cache.
#[tokio::test]
async fn a_chase_inherits_the_deadline() {
    // A bound socket that reads and never replies, so the chase spends the whole deadline.
    let socket = tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
    let dead = Upstream::udp([socket.local_addr().unwrap()]);
    let asked = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&asked);
    tokio::spawn(async move {
        let mut buffer = vec![0u8; 4096];
        while let Ok((len, _)) = socket.recv_from(&mut buffer).await {
            if crate::not_a_query(&buffer[..len]) {
                continue;
            }
            counter.fetch_add(1, Ordering::Relaxed);
        }
    });
    let deadline = Duration::from_millis(200);
    let service = serving(zoned(), vec![dead]).with_deadline(deadline);
    // Every other timer far above the window below, so the window proves which one fired.
    // Review pointed out that a SERVFAIL from any timer between one deadline and three passes
    // the assertions, and the resolver carries two of its own: the attempt timeout and the
    // resolution deadline. Both are five seconds here.
    let mut settings = service.settings();
    settings.forwarding.resolution = Resolution::new(
        resolver::UpstreamClient::new().with_timeout(Duration::from_secs(5)),
        resolver::RetryPolicy {
            deadline: Duration::from_secs(5),
            ..resolver::RetryPolicy::default()
        },
    );
    let service = service.built_with(settings);
    let query = query_for(b"\x04away\x07example\x04test\x00", RecordType::A);

    let started = std::time::Instant::now();
    let message = answer_from(&service, &query).await;
    let spent = started.elapsed();

    assert_eq!(
        message.rcode(),
        Rcode::SERVFAIL,
        "nobody answered the target"
    );
    assert!(asked.load(Ordering::Relaxed) > 0, "the chase did go out");
    assert!(
        spent >= deadline,
        "the chase spent {spent:?}, so it did not wait for the target at all"
    );
    assert!(
        spent < deadline * 3,
        "the chase spent {spent:?} against a {deadline:?} deadline"
    );
}

/// A transfer is refused, inside a local zone, outside every one of them, and at a name this
/// server answers from a table.
///
/// This build serves no transfer, and [RFC 5936](https://datatracker.ietf.org/doc/html/rfc5936)
/// section 6.1 tells a server in that position to say REFUSED. All three names are here
/// because each had its own wrong answer while the test moved up the pipeline. Inside a zone,
/// `AXFR` found no record of that type and answered NOERROR with the zone's SOA, which reads
/// as an empty zone. Outside every zone it went to the forwarder, which is a transfer request
/// sent to a server that did not ask for one. The canary answered NXDOMAIN, because the
/// built-in answers sit inside the blocking test and ran first. The upstream counts what it is
/// asked, so a forwarded transfer fails this test.
#[tokio::test]
async fn a_transfer_is_refused_wherever_the_name_is() {
    let (upstream, asked) = counting_upstream([203, 0, 113, 7]).await;
    let service = serving(zoned(), vec![upstream]);

    for name in [
        b"\x07example\x04test\x00".as_slice(),
        b"\x07example\x03com\x00".as_slice(),
        // Mozilla's canary domain, which the blocking test answers from a table.
        b"\x13use-application-dns\x03net\x00".as_slice(),
    ] {
        for qtype in [RecordType::AXFR, RecordType::IXFR] {
            let query = query_for(name, qtype);

            let message = answer_from(&service, &query).await;

            assert_eq!(message.rcode(), Rcode::REFUSED, "{qtype:?}");
            assert!(message.answers.is_empty(), "{qtype:?} answers nothing");
            assert!(
                message.authorities.is_empty(),
                "{qtype:?} carries no SOA either, because it is not a denial"
            );
        }
    }
    assert_eq!(asked.load(Ordering::Relaxed), 0, "nothing went upstream");
}

/// A chain that ends in a second local zone carries that zone's SOA, not the first one's.
///
/// The walk started in `example.test` and the name that does not exist is in
/// `iot.example.test`. A resolver caches the denial against the SOA it is given, so the
/// wrong SOA makes it remember the denial under the wrong zone. The two minimums differ
/// here, so the lifetime alone says which zone answered.
#[tokio::test]
async fn a_chain_into_a_second_zone_carries_that_zones_soa() {
    let zones = zones_from(&[
        (
            "example-test",
            "example.test.",
            "$TTL 300\n\
             @    IN SOA ns.example.test. admin.example.test. ( 1 3600 600 604800 300 )\n\
             @    IN NS  ns.example.test.\n\
             lamp IN CNAME bulb.iot.example.test.\n",
        ),
        (
            "iot-example-test",
            "iot.example.test.",
            "$TTL 300\n\
             @   IN SOA ns.iot.example.test. admin.example.test. ( 1 3600 600 604800 45 )\n\
             @   IN NS  ns.example.test.\n\
             hub IN A   10.0.0.3\n",
        ),
    ]);
    let service = serving(zones, Vec::new());
    let query = query_for(b"\x04lamp\x07example\x04test\x00", RecordType::A);

    let message = answer_from(&service, &query).await;

    assert_eq!(message.rcode(), Rcode::NXDOMAIN);
    assert_eq!(message.answers.len(), 1, "the alias the walk collected");
    assert_eq!(message.authorities.len(), 1);
    let soa = &message.authorities[0];
    assert_eq!(soa.name.to_string(), "iot.example.test.", "the inner zone");
    assert_eq!(soa.ttl.seconds(), 45, "and its own negative lifetime");
}

/// A chain that ends at a name the zone does not hold is NXDOMAIN, with the aliases kept.
///
/// [RFC 1034](https://datatracker.ietf.org/doc/html/rfc1034) section 4.3.2 keeps what the
/// walk collected: the client learns the alias, and the code says the target is not there.
#[tokio::test]
async fn a_chain_that_ends_at_a_missing_name_is_nxdomain_with_the_aliases() {
    let zones = zones_from(&[(
        "example-test",
        "example.test.",
        "$TTL 300\n\
         @    IN SOA ns.example.test. admin.example.test. ( 1 3600 600 604800 300 )\n\
         @    IN NS  ns.example.test.\n\
         gone IN CNAME nowhere\n",
    )]);
    let service = serving(zones, Vec::new());
    let query = query_for(b"\x04gone\x07example\x04test\x00", RecordType::A);

    let message = answer_from(&service, &query).await;

    assert_eq!(message.rcode(), Rcode::NXDOMAIN);
    assert_eq!(message.answers.len(), 1, "the alias the walk collected");
    assert_eq!(message.answers[0].record_type(), RecordType::CNAME);
    assert_eq!(message.authorities.len(), 1, "and the SOA that denied it");
}

/// Two zones, one under the other, and the longer apex answers.
///
/// An operator who carves `iot.example.test` out of `example.test` means the carved zone to
/// own its names. The shorter apex answering would make the inner zone unreachable.
///
/// Both orders of the list are asked, because a lookup that took the first covering zone it
/// met would pass one order and fail the other. Nothing promises which order a directory
/// walk gives a revision.
#[tokio::test]
async fn the_longest_apex_answers() {
    const OUTER: (&str, &str, &str) = (
        "example-test",
        "example.test.",
        "$TTL 300\n\
         @      IN SOA ns.example.test. admin.example.test. ( 1 3600 600 604800 300 )\n\
         @      IN NS  ns.example.test.\n\
         lamp.iot IN A 10.0.0.1\n",
    );
    const INNER: (&str, &str, &str) = (
        "iot-example-test",
        "iot.example.test.",
        "$TTL 300\n\
         @    IN SOA ns.example.test. admin.example.test. ( 1 3600 600 604800 300 )\n\
         @    IN NS  ns.example.test.\n\
         lamp IN A 10.0.0.2\n",
    );

    for (label, each) in [
        ("outer first", [OUTER, INNER]),
        ("inner first", [INNER, OUTER]),
    ] {
        let service = serving(zones_from(&each), Vec::new());
        let query = query_for(b"\x04lamp\x03iot\x07example\x04test\x00", RecordType::A);

        let message = answer_from(&service, &query).await;

        assert_eq!(message.answers.len(), 1, "{label}");
        assert!(
            matches!(
                message.answers[0].rdata,
                RData::A(address) if address == std::net::Ipv4Addr::new(10, 0, 0, 2)
            ),
            "{label}: the inner zone answered, not the outer one"
        );
    }
}

/// The apex of the four names that resolve nowhere answers NXDOMAIN, and nothing goes upstream.
///
/// `test`, `invalid`, `local` and `onion` all answer that the name is not there, and that includes
/// the name itself. [RFC 6761](https://datatracker.ietf.org/doc/html/rfc6761) asks for an immediate
/// negative answer for the first two, [RFC 6762](https://datatracker.ietf.org/doc/html/rfc6762)
/// section 22.1 item 4 asks a unicast server for NXDOMAIN under `local`, and
/// [RFC 7686](https://datatracker.ietf.org/doc/html/rfc7686) section 2 item 4 requires it for
/// `onion`.
///
/// The answer still carries the zone's SOA, so a resolver knows how long the absence holds (RFC
/// 2308 section 2.1). A counting upstream proves the built-in zone answered rather than a
/// forwarder: a query that left the machine for one of these names is the failure this prevents.
#[tokio::test]
async fn the_apex_of_a_name_that_resolves_nowhere_answers_nxdomain() {
    let (upstream, asked) = counting_upstream([203, 0, 113, 9]).await;
    let service = serving(served_zones_from(&[]), vec![upstream]);

    for (wire, text) in [
        (b"\x04test\x00".as_slice(), "test."),
        (b"\x07invalid\x00".as_slice(), "invalid."),
        (b"\x05local\x00".as_slice(), "local."),
        (b"\x05onion\x00".as_slice(), "onion."),
    ] {
        // Every type, the SOA included. The zone holds one for the authority section, and a
        // question for it is still a question about a name that is not there.
        for qtype in [
            RecordType::A,
            RecordType::AAAA,
            RecordType::SOA,
            RecordType::NS,
            RecordType::MX,
            RecordType::ANY,
        ] {
            let message = answer_from(&service, &query_for(wire, qtype)).await;
            assert_eq!(message.rcode(), Rcode::NXDOMAIN, "{text} {qtype:?}");
            assert!(message.answers.is_empty(), "{text} {qtype:?} holds nothing");
            assert!(message.flags.authoritative(), "{text} is our own answer");
            assert_eq!(
                message.authorities.len(),
                1,
                "{text} {qtype:?} carries one record"
            );
            assert_eq!(
                message.authorities[0].record_type(),
                RecordType::SOA,
                "{text} {qtype:?} carries a SOA"
            );
        }

        // A DS question with the DNSSEC OK bit set is answered here as well. That pair leaves
        // the machine for `home.arpa` alone, where the proof of no DS record lives in `arpa`,
        // and none of these four names is in that list.
        let message = answer_from(&service, &query_with_dnssec_ok(wire, RecordType::DS)).await;
        assert_eq!(message.rcode(), Rcode::NXDOMAIN, "{text} DS with DO");
        assert!(message.flags.authoritative(), "{text} DS is our own answer");

        // And a name under the apex answers the same way, which it did before this rule.
        let mut under = b"\x04deep".to_vec();
        under.extend_from_slice(wire);
        let message = answer_from(&service, &query_for(&under, RecordType::A)).await;
        assert_eq!(message.rcode(), Rcode::NXDOMAIN, "deep.{text}");
    }

    assert_eq!(
        asked.load(Ordering::Relaxed),
        0,
        "a query for a name that resolves nowhere left the machine"
    );
}

/// The apex of `home.arpa` answers its own records, because an operator takes that name over.
///
/// It is the one name of the seven a home network writes a zone for. The built-in zone is a
/// placeholder until then, and a placeholder that says the name is absent is the wrong
/// placeholder. RFC 8375 reserves the name for this and asks for no negative answer.
#[tokio::test]
async fn the_apex_of_home_arpa_answers_its_own_records() {
    let (upstream, asked) = counting_upstream([203, 0, 113, 9]).await;
    let service = serving(served_zones_from(&[]), vec![upstream]);
    let wire = b"\x04home\x04arpa\x00".as_slice();

    let message = answer_from(&service, &query_for(wire, RecordType::SOA)).await;
    assert_eq!(message.rcode(), Rcode::NOERROR, "home.arpa SOA");
    assert_eq!(message.answers.len(), 1, "home.arpa answers its own SOA");
    assert_eq!(message.answers[0].record_type(), RecordType::SOA);

    let message = answer_from(&service, &query_for(wire, RecordType::A)).await;
    assert_eq!(message.rcode(), Rcode::NOERROR, "home.arpa A is NODATA");
    assert!(message.answers.is_empty(), "home.arpa holds no address");

    let message = answer_from(
        &service,
        &query_for(b"\x03nas\x04home\x04arpa\x00", RecordType::A),
    )
    .await;
    assert_eq!(message.rcode(), Rcode::NXDOMAIN, "nas.home.arpa");

    assert_eq!(asked.load(Ordering::Relaxed), 0, "a query left the machine");
}

/// `localhost` and every name under it answer loopback, and nothing goes upstream.
///
/// [RFC 6761](https://datatracker.ietf.org/doc/html/rfc6761) section 6.3 gives the whole
/// subtree the same answer, so `db.localhost` is a loopback name as much as `localhost` is.
/// The owner of the answer is the name that was asked for, because a client that got
/// `localhost. A 127.0.0.1` back from a query for `db.localhost` has an answer for another
/// name. A counting upstream proves the built-in zone answered rather than a forwarder.
#[tokio::test]
async fn localhost_and_a_name_under_it_answer_loopback() {
    let (upstream, asked) = counting_upstream([203, 0, 113, 9]).await;
    let service = serving(served_zones_from(&[]), vec![upstream]);

    for (name, text) in [
        (b"\x09localhost\x00".as_slice(), "localhost."),
        (b"\x02db\x09localhost\x00".as_slice(), "db.localhost."),
    ] {
        for (qtype, expected) in [
            (RecordType::A, std::net::IpAddr::from([127, 0, 0, 1])),
            (
                RecordType::AAAA,
                std::net::IpAddr::from(std::net::Ipv6Addr::LOCALHOST),
            ),
        ] {
            let message = answer_from(&service, &query_for(name, qtype)).await;

            assert_eq!(message.rcode(), Rcode::NOERROR, "{text} {qtype:?}");
            assert!(message.flags.authoritative(), "{text} is our own answer");
            assert_eq!(message.answers.len(), 1, "{text} {qtype:?}");
            let record = &message.answers[0];
            assert_eq!(record.name.to_string(), text, "the name that was asked for");
            assert_eq!(record.record_type(), qtype, "{text}");
            let held = match record.rdata {
                RData::A(address) => std::net::IpAddr::from(address),
                RData::Aaaa(address) => std::net::IpAddr::from(address),
                ref other => panic!("{text} {qtype:?} answered {other:?}"),
            };
            assert_eq!(held, expected, "{text} {qtype:?}");
        }

        // NODATA is a positive answer with no records, and it carries the zone's SOA so a
        // resolver knows how long the absence holds (RFC 2308 section 2.2).
        let message = answer_from(&service, &query_for(name, RecordType::MX)).await;
        assert_eq!(message.rcode(), Rcode::NOERROR, "{text} MX is NODATA");
        assert!(message.answers.is_empty(), "{text} holds no MX");
        assert!(message.flags.authoritative(), "{text} MX is our own answer");
        assert_eq!(message.authorities.len(), 1, "{text} MX carries one record");
        let soa = &message.authorities[0];
        assert_eq!(soa.record_type(), RecordType::SOA, "{text} MX");
        assert_eq!(soa.name.to_string(), "localhost.", "the zone's own apex");
    }
    assert_eq!(asked.load(Ordering::Relaxed), 0, "nothing went upstream");
}

/// `test` is NXDOMAIN from the built-in zone, the apex included, and never goes out.
///
/// [RFC 6761](https://datatracker.ietf.org/doc/html/rfc6761) section 6.2 reserves `test` for
/// exactly this, so a query for it is a mistake or a test rather than a name to resolve. The apex
/// answered NODATA until the shape of these zones was settled against the server this project
/// follows, which answers NXDOMAIN for the name itself as well.
#[tokio::test]
async fn a_name_under_test_is_nxdomain_without_going_upstream() {
    let (upstream, asked) = counting_upstream([203, 0, 113, 9]).await;
    let service = serving(served_zones_from(&[]), vec![upstream]);

    for (name, label) in [
        (b"\x09something\x04test\x00".as_slice(), "a name under test"),
        (b"\x04test\x00".as_slice(), "the apex itself"),
    ] {
        let message = answer_from(&service, &query_for(name, RecordType::A)).await;

        assert_eq!(message.rcode(), Rcode::NXDOMAIN, "{label}");
        assert!(message.answers.is_empty(), "{label} answers with nothing");
        assert_eq!(message.authorities.len(), 1, "{label} carries the SOA");
        assert_eq!(message.authorities[0].name.to_string(), "test.", "{label}");
    }
    assert_eq!(asked.load(Ordering::Relaxed), 0, "nothing went upstream");
}

/// `local_zones = false` sends a private reverse query to the forwarder.
///
/// The setting decides whether the reverse zones are in the set at all, so the pipeline sees
/// the difference as a set that covers `168.192.in-addr.arpa` or a set that does not. Both
/// directions are asked here, because a test of one alone passes on a pipeline that ignores
/// the setting. `localhost`, `test` and `invalid` are in the set either way, and
/// `localhost_and_a_name_under_it_answer_loopback` covers them.
#[tokio::test]
async fn the_setting_decides_whether_a_private_reverse_query_goes_out() {
    let name = b"\x0210\x011\x03168\x03192\x07in-addr\x04arpa\x00".as_slice();

    for (label, zones, rcode, out) in [
        ("on", served_zones_from(&[]), Rcode::NXDOMAIN, 0),
        ("off", zones_from(&[]), Rcode::NOERROR, 1),
    ] {
        let (upstream, asked) = counting_upstream([203, 0, 113, 9]).await;
        let service = serving(zones, vec![upstream]);

        let message = answer_from(&service, &query_for(name, RecordType::PTR)).await;

        assert_eq!(message.rcode(), rcode, "local_zones {label}");
        assert_eq!(asked.load(Ordering::Relaxed), out, "local_zones {label}");
    }
}

/// One set of rules, from the names it blocks and the names it allows.
///
/// Every rule is a subtree rule, which is what a line of a published list compiles to.
/// One function for a source, for the baseline entries and for a group's own, because all
/// three are a `Rules`.
fn rules_of(block: &[&str], allow: &[&str]) -> (blocklist::Rules, blocklist::Counts) {
    let mut compiler = blocklist::Compiler::new(blocklist::Reading::default());
    for name in block {
        compiler
            .add(blocklist::Line::Block {
                name: blocklist::Name::new(name.as_bytes()).expect("a name"),
                subtree: true,
            })
            .expect("room for it");
    }
    for name in allow {
        compiler
            .add(blocklist::Line::Allow {
                name: blocklist::Name::new(name.as_bytes()).expect("a name"),
                subtree: true,
            })
            .expect("room for it");
    }
    compiler.finish()
}

/// `judged` keeps the allow rule that wins, and says `Unlisted` where nothing is about the name.
///
/// Breaks it: if the allow-pattern arm returned `Judged::Unlisted`, the pattern checks would
/// fail. If the `Allowed` arm of `decide` returned `Judged::Unlisted` again (the way
/// `hit_of` dropped the hit), the allowed name here would fail. If an unmatched name came back
/// as `Allowed` or `Blocked`, the unlisted name would fail.
#[test]
fn judged_keeps_the_allow_hit_and_says_unlisted_for_the_rest() {
    let (entries, _) = rules_of(&["ads.test"], &["ok.ads.test"]);
    let group = Group {
        entries: Arc::new(entries),
        ..Group::default()
    };
    let blocking = Blocking::default();
    let held = blocklist::Sources::empty();
    let judge = |text: &str| judged(&name_of(text), RecordType::A, &group, &blocking, &held);

    assert!(matches!(judge("x.ads.test"), Judged::Blocked(Hit::Name(_))));
    let allowed = judge("ok.ads.test");
    assert!(matches!(allowed, Judged::Allowed(Hit::Name(_))));
    assert!(allowed.blocked().is_none());
    assert!(matches!(judge("example.org"), Judged::Unlisted));
    let Judged::Allowed(Hit::Name(matched)) = allowed else {
        panic!("the allow entry wins");
    };
    assert!(matches!(matched.origin, blocklist::Origin::Group));

    // An allow pattern wins over a name the entries block, and over an unlisted name.
    let kids = tadoru_core::GroupName::new("kids").expect("a name");
    let group = Group {
        patterns: patterns_of(&[rule(r"^ok\.", blocklist::Action::Allow)], &kids),
        ..group
    };
    let judge = |text: &str| judged(&name_of(text), RecordType::A, &group, &blocking, &held);
    assert!(matches!(
        judge("ok.x.ads.test"),
        Judged::Allowed(Hit::Pattern(_))
    ));
    assert!(matches!(
        judge("ok.example.org"),
        Judged::Allowed(Hit::Pattern(_))
    ));
    assert!(matches!(judge("x.ads.test"), Judged::Blocked(Hit::Name(_))));
}

/// A group whose source holds allow rules alone takes the fast path, because the fast path
/// counts block rules and not the rules of the action of a source.
/// The control: one block rule in the same
/// source makes the group test. Break: count every rule of a set in `tests_nothing`.
#[test]
fn a_group_whose_sources_block_nothing_tests_nothing() {
    let group_over = |block: &[&str]| {
        let (rules, counts) = rules_of(block, &["ok.example.test", "fine.example.test"]);
        let compiled = Arc::new(blocklist::Compiled {
            id: blocklist::SourceId::new("fixes").expect("an id"),
            rules,
            scope: blocklist::Exceptions::Global,
            counts,
            inputs: blocklist::Checksum::new([5u8; 32]),
        });
        let group = Group {
            sources: vec![blocklist::SourceKey::of(&compiled)],
            ..Group::default()
        };
        let held = blocklist::Sources::empty().with(compiled);
        (group, held)
    };
    let blocking = Blocking::default();

    let (group, held) = group_over(&[]);
    assert!(tests_nothing(&group, &blocking, &held, RecordType::A));
    let (group, held) = group_over(&["ads.example.test"]);
    assert!(!tests_nothing(&group, &blocking, &held, RecordType::A));
}

/// A service whose blocklists hold these names, as one source and the operator's own
/// entries, with these addresses and subnets bypassing every rule.
fn blocking(
    source: &[&str],
    own_block: &[&str],
    own_allow: &[&str],
    bypass: &[&str],
) -> DnsService {
    // The operator's own entries, block and allow together in one set.
    let (entries, _) = rules_of(own_block, own_allow);

    let id = blocklist::SourceId::new("ours").expect("an id");
    let inputs = blocklist::Checksum::new([7u8; 32]);
    let (rules, counts) = rules_of(source, &[]);
    let compiled = blocklist::Compiled {
        id: id.clone(),
        rules,
        scope: blocklist::Exceptions::Source,
        counts,
        inputs,
    };
    let held = Arc::new(ArcSwap::from_pointee(
        blocklist::Sources::empty().with(Arc::new(compiled)),
    ));

    let service = service().with_sources(held);
    service.reload(
        Revision::new(1),
        Settings {
            blocking: Blocking {
                enabled: true,
                ttl: BLOCKED_TTL,
                report: true,
                bypass: bypass
                    .iter()
                    .map(|text| dns_proto::IpNet::parse(text).expect("a valid fixture"))
                    .collect(),
                entries: Arc::new(entries),
            },
            // The default group, holding the one source. Named only when there are rules
            // to hold: an empty `source` list means the fast path with no source and no
            // entry at all, which a test needs reachable rather than standing in for a
            // source with nothing compiled.
            groups: Arc::new(Groups::new(
                Group {
                    sources: match source.is_empty() {
                        true => Vec::new(),
                        false => vec![blocklist::SourceKey::new(id, inputs)],
                    },
                    ..Group::default()
                },
                Vec::new(),
            )),
            // The same zone every other test answers from, so a test can put a name this
            // server holds against a rule that blocks it.
            zones: zoned(),
            ..settings()
        },
    );
    service
}

/// One group name, for a test that writes several of them.
fn group(name: &str) -> tadoru_core::GroupName {
    tadoru_core::GroupName::new(name).expect("a name this test wrote")
}

/// A service whose groups this test writes, over one source called `strict`.
///
/// The clients are `192.0.2.10` upwards, one per group in the order `groups` returns them:
/// `192.0.2.10` is in the first group of the list, which is group id one. Every other
/// address is in the `default` group, which names no source here. Each client is named
/// after its group, so a row says which group answered twice over.
///
/// The closure takes the source key, because a group names its sources by key and only the
/// caller knows which group wants that source.
fn grouped(
    source: &[&str],
    baseline_block: &[&str],
    groups: impl FnOnce(blocklist::SourceKey) -> Vec<Group>,
) -> DnsService {
    grouped_over(
        source,
        &[],
        blocklist::Exceptions::Source,
        baseline_block,
        groups,
    )
}

/// The same, with the source's own allow rules and the scope they carry.
///
/// A second function rather than two more arguments on [`grouped`], because most tests are
/// about a block list and say nothing about an exception.
fn grouped_over(
    source: &[&str],
    source_allow: &[&str],
    scope: blocklist::Exceptions,
    baseline_block: &[&str],
    groups: impl FnOnce(blocklist::SourceKey) -> Vec<Group>,
) -> DnsService {
    let id = blocklist::SourceId::new("strict").expect("an id");
    let inputs = blocklist::Checksum::new([11u8; 32]);
    let (rules, counts) = rules_of(source, source_allow);
    let held = Arc::new(ArcSwap::from_pointee(blocklist::Sources::empty().with(
        Arc::new(blocklist::Compiled {
            id: id.clone(),
            rules,
            scope,
            counts,
            inputs,
        }),
    )));
    let written = groups(blocklist::SourceKey::new(id, inputs));

    let mut clients = tadoru_core::Clients::default();
    for (index, group) in written.iter().enumerate() {
        let at = tadoru_core::GroupId::at(index + 1).expect("a small group list");
        let client = clients
            .add(
                ClientName::new(group.name.as_str()).expect("a group name is a client name"),
                at,
            )
            .expect("a small table");
        let address = std::net::IpAddr::from([
            192,
            0,
            2,
            10 + u8::try_from(index).expect("a small group list"),
        ]);
        clients
            .claim_address(address, client)
            .expect("one address once");
    }

    let (entries, _) = rules_of(baseline_block, &[]);
    let service = service().with_sources(held);
    service.reload(
        Revision::new(1),
        Settings {
            blocking: Blocking {
                entries: Arc::new(entries),
                ..Blocking::default()
            },
            clients: Arc::new(clients),
            groups: Arc::new(Groups::new(Group::default(), written)),
            zones: zoned(),
            ..settings()
        },
    );
    service
}

/// The pattern rules of one group, compiled from rules this test wrote.
///
/// Both halves from one list, the way `config::patterns` builds them: one program out of every
/// rule, and each half then takes the rules that carry the action it is for.
fn patterns_of(
    rules: &[blocklist::RegexRule],
    name: &tadoru_core::GroupName,
) -> blocklist::GroupPatterns {
    let held: Vec<Arc<blocklist::RegexRule>> = rules.iter().cloned().map(Arc::new).collect();
    let programs = Arc::new(
        blocklist::Programs::compile(held.iter().map(|rule| rule.pattern.as_str()))
            .expect("a pattern this test wrote"),
    );
    let half = |action| {
        Arc::new(
            blocklist::Patterns::of(held.iter().map(Arc::clone), action, name, &programs)
                .expect("a rule this test wrote"),
        )
    };
    blocklist::GroupPatterns::new(
        Arc::clone(&programs),
        half(blocklist::Action::Allow),
        half(blocklist::Action::Block),
    )
    .expect("the program holds every pattern of these rules")
}

/// One rule of this action, for every type and every group.
fn rule(pattern: &str, action: blocklist::Action) -> blocklist::RegexRule {
    blocklist::RegexRule::new(0, pattern.to_owned(), action)
}

/// One answer from a service, with the bytes it wrote.
async fn answer_from(service: &DnsService, query: &[u8]) -> Message<'static> {
    let mut out = Vec::new();
    let outcome = service
        .handle(query, context(Transport::Udp), &mut out)
        .await;
    assert_eq!(outcome, Response::Answered, "it answered nothing");
    Message::parse(&out)
        .expect("a response this server wrote")
        .into_owned()
}

/// The answer of `query` over TCP, where ANY keeps every set of the name: for a test of the
/// data of an ANY answer rather than of its transport.
async fn answer_over_tcp(service: &DnsService, query: &[u8]) -> Message<'static> {
    let mut out = Vec::new();
    let outcome = service
        .handle(query, context(Transport::Tcp), &mut out)
        .await;
    assert_eq!(outcome, Response::Answered, "it answered nothing");
    Message::parse(&out)
        .expect("a response this server wrote")
        .into_owned()
}

/// The same, from a client at this address rather than the default one.
async fn answer_as(service: &DnsService, query: &[u8], client: &str) -> Message<'static> {
    let mut out = Vec::new();
    // Built from the parsed address rather than a formatted string, so a v6 address does
    // not turn into a socket address text cannot tell from a v4 one with extra colons.
    let ip: std::net::IpAddr = client.parse().expect("a valid address");
    let ctx = context(Transport::Udp).with_client(crate::tests::peer(SocketAddr::new(ip, 53535)));
    let outcome = service.handle(query, ctx, &mut out).await;
    assert_eq!(outcome, Response::Answered, "it answered nothing");
    Message::parse(&out)
        .expect("a response this server wrote")
        .into_owned()
}

/// What a service is running, for a test that reloads with one field changed.
///
/// The whole value rather than the blocking half of it. Which names are tested lives in
/// two fields now, the baseline entries and the group's own,
/// and a test that carried one of them across a reload lost the
/// other one quietly.
fn settings_of(service: &DnsService) -> Settings {
    service.inner.policy.load().settings.clone()
}

/// A name a source blocks answers with the null address, and so does a name under it.
#[tokio::test]
async fn a_blocked_name_answers_the_null_address() {
    let service = blocking(&["ads.example.com"], &[], &[], &[]);

    let message = answer_from(
        &service,
        &query_for(b"\x03ads\x07example\x03com\x00", RecordType::A),
    )
    .await;
    assert_eq!(message.rcode(), Rcode::NOERROR);
    assert_eq!(message.answers.len(), 1);
    assert_eq!(
        message.answers[0].rdata,
        RData::A(std::net::Ipv4Addr::UNSPECIFIED)
    );
    assert_eq!(
        message.answers[0].ttl.seconds(),
        2,
        "a blocked answer lives two seconds, so unblocking is not slow. The literal is the \
         point: comparing against the constant passes whatever the constant says"
    );
    assert!(
        !message.flags.authoritative(),
        "this server holds no zone for a blocked name"
    );
    assert!(
        message.authorities.is_empty(),
        "a SOA is what lets a client cache a block"
    );
    assert_eq!(
        message.questions,
        Message::parse(&query_for(b"\x03ads\x07example\x03com\x00", RecordType::A))
            .unwrap()
            .questions,
        "a client matches an answer on the question it asked"
    );

    // The same for an answer with no records, which is where a SOA would be the thing a
    // client caches. Asserting it only on a positive answer proved less than it looked.
    let empty = answer_from(
        &service,
        &query_for(b"\x03ads\x07example\x03com\x00", RecordType::MX),
    )
    .await;
    assert!(empty.answers.is_empty());
    assert!(
        empty.authorities.is_empty(),
        "a negative blocked answer carries no SOA either, so nothing caches it"
    );

    // The subtree rule, which is what a plain name in a published list means.
    let under = answer_from(
        &service,
        &query_for(b"\x03img\x03ads\x07example\x03com\x00", RecordType::A),
    )
    .await;
    assert_eq!(under.answers.len(), 1);
}

/// The name that a prefix test would block wrongly. Its reversed form has the rule as a
/// byte prefix, and only the label boundary keeps it out.
#[tokio::test]
async fn a_name_beside_a_blocked_one_is_not_blocked() {
    let service = blocking(&["ads.example.com"], &[], &[], &[]);
    let message = answer_from(
        &service,
        &query_for(b"\x06adsnot\x07example\x03com\x00", RecordType::A),
    )
    .await;
    assert_eq!(
        message.rcode(),
        Rcode::NXDOMAIN,
        "with no forwarder it is NXDOMAIN, which is what an unblocked name gets here"
    );
    assert!(message.answers.is_empty());
}

/// Every type a blocked name is asked for, and what each one answers.
#[tokio::test]
async fn a_blocked_name_answers_by_type() {
    let service = blocking(&["ads.example.com"], &[], &[], &[]);
    let name = b"\x03ads\x07example\x03com\x00";

    let aaaa = answer_from(&service, &query_for(name, RecordType::AAAA)).await;
    assert_eq!(
        aaaa.answers[0].rdata,
        RData::Aaaa(std::net::Ipv6Addr::UNSPECIFIED)
    );

    let any = answer_over_tcp(&service, &query_for(name, RecordType::ANY)).await;
    assert_eq!(any.answers.len(), 2, "ANY over TCP gets both addresses");

    // Every other type is an empty answer, except the one TXT carves out below: NOERROR
    // with no records, which RFC 2308 section 2.2 calls NODATA. A blocked MX answering an
    // address is a mail server that is not one.
    let mx = answer_from(&service, &query_for(name, RecordType::MX)).await;
    assert_eq!(mx.rcode(), Rcode::NOERROR);
    assert!(mx.answers.is_empty());

    // TXT explains the block instead, through the whole pipeline and back off the wire,
    // and it lives the same configured lifetime the address records do.
    let txt = answer_from(&service, &query_for(name, RecordType::TXT)).await;
    assert_eq!(txt.rcode(), Rcode::NOERROR);
    assert_eq!(txt.answers.len(), 1);
    assert_eq!(txt.answers[0].ttl.seconds(), 2);
    let RData::Txt(report) = &txt.answers[0].rdata else {
        panic!("TXT rdata that is not TXT");
    };
    assert_eq!(
        report.strings().next().expect("one string"),
        b"blocked by tadoru: list ours, rule *.ads.example.com"
    );

    // A zone transfer is refused. This server holds no zone for the name.
    let axfr = answer_from(&service, &query_for(name, RecordType::AXFR)).await;
    assert_eq!(axfr.rcode(), Rcode::REFUSED);
    assert!(axfr.answers.is_empty());

    let ixfr = answer_from(&service, &query_for(name, RecordType::IXFR)).await;
    assert_eq!(
        ixfr.rcode(),
        Rcode::REFUSED,
        "the incremental transfer is refused on the same ground as the full one"
    );
}

/// A client in `bypass` is answered as though no rule matched it, by address and by
/// subnet, of either family.
///
/// The name blocked is the local test zone itself, so a bypassed client's answer is the
/// real, positive, authoritative one: a proof a broken bypass that merely fell through to
/// some fixed answer of its own could not produce by accident.
#[tokio::test]
async fn a_bypassed_client_is_never_blocked() {
    let service = blocking(
        &[],
        &["example.test"],
        &[],
        &["192.0.2.1", "203.0.113.0/24", "2001:db8:20::1"],
    );
    let query = query_for(b"\x07example\x04test\x00", RecordType::A);

    // A client in none of the bypass entries is blocked.
    let blocked = answer_as(&service, &query, "198.51.100.1").await;
    assert_eq!(blocked.rcode(), Rcode::NOERROR);
    assert_eq!(
        blocked.answers[0].rdata,
        RData::A(std::net::Ipv4Addr::UNSPECIFIED)
    );

    // By its own bare address, inside a bypassed subnet, and by a v6 address: all three
    // reach the real zone.
    for client in ["192.0.2.1", "203.0.113.5", "2001:db8:20::1"] {
        let reached = answer_as(&service, &query, client).await;
        assert_eq!(reached.rcode(), Rcode::NOERROR, "{client}");
        assert_eq!(
            reached.answers[0].rdata,
            RData::A(std::net::Ipv4Addr::new(192, 168, 1, 1)),
            "{client}"
        );
    }
}

/// A bypassed client's query is still logged, with no block columns: the same row a name
/// nobody blocked gets.
#[tokio::test]
async fn a_bypassed_clients_row_carries_no_block_columns() {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = query_log(dir.path());
    let service =
        blocking(&[], &["example.test"], &[], &["192.0.2.1"]).with_query_log(telemetry.log.clone());

    answer_as(
        &service,
        &query_for(b"\x07example\x04test\x00", RecordType::A),
        "192.0.2.1",
    )
    .await;

    let rows = wait_for_rows(&telemetry.store, 1);
    assert_eq!(rows[0].source, query_log::Source::Local);
    assert_eq!(rows[0].block_list, None);
    assert_eq!(rows[0].block_rule, None);
    assert_eq!(rows[0].policy, query_log::PolicyState::Bypassed);
}

/// A bypassed client reads `bypassed` even where the file names no source and no entry at
/// all, which is the fast path the bypass check must not be skipped ahead of. Found by
/// review, which caught the two checks in the order that let this happen.
#[tokio::test]
async fn a_bypassed_clients_row_reads_bypassed_with_nothing_else_configured() {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = query_log(dir.path());
    let service = blocking(&[], &[], &[], &["192.0.2.1"]).with_query_log(telemetry.log.clone());

    answer_from(
        &service,
        &query_for(b"\x07example\x03com\x00", RecordType::A),
    )
    .await;

    let rows = wait_for_rows(&telemetry.store, 1);
    assert_eq!(rows[0].policy, query_log::PolicyState::Bypassed);
}

/// The decision that a client is bypassed is made before anything is awaited, so a
/// resolution that spends the whole deadline cannot lose it: the row still reads
/// `bypassed`, even though the answer itself became SERVFAIL. Found by review.
#[tokio::test]
async fn a_bypassed_clients_policy_survives_a_timeout() {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = query_log(dir.path());
    // A bound socket that never replies, so resolving spends the whole deadline.
    let socket = tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
    let dead = Upstream::udp([socket.local_addr().unwrap()]);
    let service = blocking(&[], &[], &[], &["192.0.2.1"])
        .with_upstreams(vec![dead])
        .with_deadline(Duration::from_millis(300))
        .with_query_log(telemetry.log.clone());

    let query = query_for(b"\x07example\x03com\x00", RecordType::A);
    let mut out = Vec::new();
    let outcome = service
        .handle(&query, context(Transport::Udp), &mut out)
        .await;
    assert_eq!(outcome, Response::Answered);
    assert_eq!(Message::parse(&out).unwrap().rcode(), Rcode::SERVFAIL);

    let rows = wait_for_rows(&telemetry.store, 1);
    assert_eq!(rows[0].policy, query_log::PolicyState::Bypassed);
}

/// `policy` describes the client, not the answer, so it survives a serialization failure
/// that replaces the answer with a local SERVFAIL. Found by review.
#[tokio::test]
async fn a_bypassed_clients_policy_survives_a_serialization_failure() {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = query_log(dir.path());
    let upstream = fake_upstream_with_code(Rcode::BADVERS).await;
    let service = blocking(&[], &[], &[], &["192.0.2.1"])
        .with_upstreams(vec![upstream])
        .with_query_log(telemetry.log.clone());

    // No OPT record in the query, so there is none in the response either, which is what
    // makes the extended code unwritable and forces the replacement.
    let query = query_for(b"\x07example\x03com\x00", RecordType::A);
    let mut out = Vec::new();
    let outcome = service
        .handle(&query, context(Transport::Udp), &mut out)
        .await;
    assert_eq!(outcome, Response::Answered);
    assert_eq!(Message::parse(&out).unwrap().rcode(), Rcode::SERVFAIL);

    let rows = wait_for_rows(&telemetry.store, 1);
    assert_eq!(rows[0].policy, query_log::PolicyState::Bypassed);
}

/// The switch off answers a name a list otherwise blocks as though nothing was configured at
/// all, and the row says `disabled` rather than leaving the block columns empty for no
/// stated reason.
///
/// Both positions of the switch, in one test and against one service. Only the `off` half
/// used to be here, which a build that never blocked anything passed. Found by review.
#[tokio::test]
async fn while_the_switch_is_off_a_blocked_name_answers_normally() {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = query_log(dir.path());
    let switch = Arc::new(ArcSwap::from_pointee(tadoru_core::Switch::OffUntilRestart));
    let service = blocking(&["ads.example.com"], &[], &[], &[])
        .with_switch(Arc::clone(&switch))
        .with_query_log(telemetry.log.clone());
    let query = query_for(b"\x03ads\x07example\x03com\x00", RecordType::A);

    let message = answer_from(&service, &query).await;
    // No upstream is configured, so a name this build does not block resolves to the
    // ordinary answer for one nothing serves, rather than to the blocked address.
    assert_eq!(message.rcode(), Rcode::NXDOMAIN);

    // The control: the same service and the same name, with the switch on. Without this the
    // NXDOMAIN above proves only that something answered.
    switch.store(Arc::new(tadoru_core::Switch::On));
    let blocked = answer_from(&service, &query).await;
    assert_eq!(
        blocked.answers[0].rdata,
        RData::A([0, 0, 0, 0].into()),
        "the switch on blocks the same name the switch off let through"
    );

    // Newest first, so the second query's row comes back before the first's.
    let rows = wait_for_rows(&telemetry.store, 2);
    assert_eq!(rows[0].policy, query_log::PolicyState::Applied);
    assert_eq!(rows[0].block_list.as_deref(), Some("ours"));
    // The rule as this server spells it, which is not the line the source held: a domain
    // rule covers the name and everything under it, so the row reads `*.ads.example.com`.
    assert_eq!(rows[0].block_rule.as_deref(), Some("*.ads.example.com"));
    assert_eq!(rows[1].policy, query_log::PolicyState::Disabled);
    assert_eq!(rows[1].block_list, None);
    assert_eq!(rows[1].block_rule, None);
}

/// A timed disable expires by being read: the first query inside the deadline is not
/// blocked, and the next one after it passes is blocked again with no further command and
/// no timer anywhere.
#[tokio::test]
async fn a_timed_disable_expires_on_its_own() {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = query_log(dir.path());
    let switch = Arc::new(ArcSwap::from_pointee(tadoru_core::Switch::On));
    let service = blocking(&["ads.example.com"], &[], &[], &[])
        .with_switch(Arc::clone(&switch))
        .with_query_log(telemetry.log.clone());
    let query = query_for(b"\x03ads\x07example\x03com\x00", RecordType::A);

    // The deadline starts after the setup, which a loaded runner can stretch past a short
    // window, so the first query reads a deadline that has not passed.
    let deadline = std::time::Instant::now() + Duration::from_secs(1);
    switch.store(Arc::new(tadoru_core::Switch::OffUntil(deadline)));
    let before = answer_from(&service, &query).await;
    assert_eq!(before.rcode(), Rcode::NXDOMAIN, "still inside the deadline");
    // A read inside the deadline leaves the pointer alone, so the deadline is still there to
    // pass. Without this a switch that normalized eagerly would pass the rest of the test.
    assert!(matches!(**switch.load(), tadoru_core::Switch::OffUntil(_)));

    tokio::time::sleep(
        deadline.saturating_duration_since(std::time::Instant::now()) + Duration::from_millis(100),
    )
    .await;
    let after = answer_from(&service, &query).await;
    assert_eq!(
        after.answers[0].rdata,
        RData::A([0, 0, 0, 0].into()),
        "the deadline passed, so the block is back"
    );
    // The read past the deadline wrote the pointer back, which is the swap in
    // `switch_off`. Deleting that swap left this test passing on the answer alone, because
    // `is_off` computes the same result every time without it. Found by review.
    assert_eq!(
        **switch.load(),
        tadoru_core::Switch::On,
        "the expiring read normalized the pointer, so nothing re-derives the deadline"
    );

    // Newest first, so the second query's row comes back before the first's.
    let rows = wait_for_rows(&telemetry.store, 2);
    assert_eq!(rows[0].policy, query_log::PolicyState::Applied);
    assert_eq!(rows[1].policy, query_log::PolicyState::Disabled);
}

/// The switch is read once per query, before anything is awaited, the same guarantee
/// `a_bypassed_clients_policy_survives_a_timeout` proves for bypass: a resolution that
/// spends the whole deadline cannot lose the decision that blocking was off for this query.
#[tokio::test]
async fn the_switchs_decision_survives_a_timeout() {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = query_log(dir.path());
    let socket = tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
    let dead = Upstream::udp([socket.local_addr().unwrap()]);
    let service = blocking(&["ads.example.com"], &[], &[], &[])
        .with_switch(Arc::new(ArcSwap::from_pointee(
            tadoru_core::Switch::OffUntilRestart,
        )))
        .with_upstreams(vec![dead])
        .with_deadline(Duration::from_millis(300))
        .with_query_log(telemetry.log.clone());

    let query = query_for(b"\x03ads\x07example\x03com\x00", RecordType::A);
    let mut out = Vec::new();
    let started = std::time::Instant::now();
    let outcome = service
        .handle(&query, context(Transport::Udp), &mut out)
        .await;
    let took = started.elapsed();
    assert_eq!(outcome, Response::Answered);
    assert_eq!(Message::parse(&out).unwrap().rcode(), Rcode::SERVFAIL);
    // The SERVFAIL came from the deadline rather than from anything answering, which is the
    // whole point: a SERVFAIL this query reached at once would prove nothing about a decision
    // surviving a timeout. Found by review.
    assert!(
        took >= Duration::from_millis(300),
        "the query returned in {took:?}, so nothing timed out"
    );

    let rows = wait_for_rows(&telemetry.store, 1);
    assert_eq!(rows[0].policy, query_log::PolicyState::Disabled);
}

/// The canary domain and the two Private Relay names, in the wire form a query carries them.
const CANARY: &[u8] = b"\x13use-application-dns\x03net\x00";
const MASK: &[u8] = b"\x04mask\x06icloud\x03com\x00";
const MASK_H2: &[u8] = b"\x07mask-h2\x06icloud\x03com\x00";

/// How long a query that reaches the silent upstream waits before it fails.
const DEAF: Duration = Duration::from_millis(300);

/// A service with an upstream that reads every query and answers none, and [`DEAF`] to wait.
///
/// It is what tells a built-in answer from an ordinary name. Without a forwarder every name
/// this server does not hold is NXDOMAIN, which is the answer the canary gets too, so a test
/// with no upstream proves nothing about which path answered. Here a name that goes upstream
/// is SERVFAIL after the deadline, and a built-in answer is NXDOMAIN at once.
///
/// A task owns the socket and reads into a bucket forever, which is the part review
/// fixed. The first version bound the port and dropped it on the way out. A send to a closed
/// local port is refused at once, so every test passed without a query ever leaving and
/// without the deadline ever elapsing, and the same port could be handed to something else.
async fn with_dead_upstream(service: DnsService) -> DnsService {
    let socket = tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
    let address = socket.local_addr().unwrap();
    tokio::spawn(async move {
        let mut bucket = [0u8; 1232];
        while socket.recv_from(&mut bucket).await.is_ok() {}
    });
    service
        .with_upstreams(vec![Upstream::udp([address])])
        .with_deadline(DEAF)
}

/// The canary answers NXDOMAIN for every type, with nothing in it and no SOA.
///
/// No SOA, so no resolver in between holds the refusal after the operator turns `canary` off.
/// The lists hold an unrelated name, so the answer comes from the
/// built-in table rather than from anything compiled.
#[tokio::test]
async fn the_canary_answers_nxdomain_for_every_type() {
    let service = with_dead_upstream(blocking(&["ads.example.com"], &[], &[], &[])).await;

    // `ANY` among them, because a client that sends it gets the same answer as one that asks
    // for a type. Review asked for it.
    for qtype in [
        RecordType::A,
        RecordType::AAAA,
        RecordType::TXT,
        RecordType::MX,
        RecordType::ANY,
    ] {
        let message = answer_from(&service, &query_for(CANARY, qtype)).await;
        assert_eq!(message.rcode(), Rcode::NXDOMAIN, "{qtype}");
        assert!(message.answers.is_empty(), "{qtype}");
        assert!(
            message.authorities.is_empty(),
            "a SOA would let a resolver hold the refusal: {qtype}"
        );
        assert!(
            !message.flags.authoritative(),
            "this server holds no zone for the canary: {qtype}"
        );
    }

    // The control, so the NXDOMAIN above is the table rather than the shape of every answer
    // here. An ordinary name spends the deadline on the upstream that never answers.
    let ordinary = answer_from(
        &service,
        &query_for(b"\x07example\x03com\x00", RecordType::A),
    )
    .await;
    assert_eq!(
        ordinary.rcode(),
        Rcode::SERVFAIL,
        "an ordinary name goes upstream, and this upstream never answers"
    );
}

/// The silent upstream is reached, and the deadline is what fails the query.
///
/// The control every test below leans on, so it is proved once here rather than assumed. An
/// ordinary name is SERVFAIL and it takes the deadline to get there, which is a query that
/// left the process. The canary is NXDOMAIN and it takes almost none, which is a query that
/// did not. Review asked for this: with the socket dropped, both answers were fast
/// failures and every assertion below held for the wrong reason.
#[tokio::test]
async fn an_ordinary_name_spends_the_deadline_and_the_canary_does_not() {
    let service = with_dead_upstream(blocking(&[], &[], &[], &[])).await;

    let started = std::time::Instant::now();
    let ordinary = answer_from(
        &service,
        &query_for(b"\x07example\x03com\x00", RecordType::A),
    )
    .await;
    let upstream_took = started.elapsed();
    assert_eq!(ordinary.rcode(), Rcode::SERVFAIL);
    assert!(
        upstream_took >= DEAF,
        "the query failed in {upstream_took:?}, so it never waited on the upstream"
    );

    let started = std::time::Instant::now();
    let canary = answer_from(&service, &query_for(CANARY, RecordType::A)).await;
    let built_in_took = started.elapsed();
    assert_eq!(canary.rcode(), Rcode::NXDOMAIN);
    assert!(
        built_in_took < DEAF,
        "the canary took {built_in_took:?}, so it went upstream rather than to the table"
    );
}

/// An allow entry does not turn the canary off.
///
/// The hole review found in the first draft. An allow entry is a rule about advertising, and
/// this answer is about which resolver a browser uses, so a broad entry written for one must
/// not decide the other.
#[tokio::test]
async fn an_allow_entry_does_not_reach_past_the_canary() {
    let service = with_dead_upstream(blocking(&[], &[], &["use-application-dns.net"], &[])).await;

    assert_eq!(
        answer_from(&service, &query_for(CANARY, RecordType::A))
            .await
            .rcode(),
        Rcode::NXDOMAIN,
        "an allow entry beat the canary"
    );
    // The control: the same entry list answers an ordinary name from upstream.
    assert_eq!(
        answer_from(
            &service,
            &query_for(b"\x07example\x03com\x00", RecordType::A)
        )
        .await
        .rcode(),
        Rcode::SERVFAIL
    );
}

/// Everything that stops filtering stops the canary too.
///
/// Three ways for an operator to say "do not filter this", each its own service: the disable
/// switch, a bypassed client, and a group with `blocking = false`. A server that filters
/// nothing must not tell Firefox that it filters, and an operator running
/// `tadoru blocking disable` to find out whether this server is the cause has to get a straight
/// answer. Review found the first draft, which answered the canary through all three.
#[tokio::test]
async fn what_stops_filtering_stops_the_canary() {
    let query = query_for(CANARY, RecordType::A);

    let disabled = with_dead_upstream(blocking(&[], &[], &[], &[]).with_switch(Arc::new(
        ArcSwap::from_pointee(tadoru_core::Switch::OffUntilRestart),
    )))
    .await;
    assert_eq!(
        answer_from(&disabled, &query).await.rcode(),
        Rcode::SERVFAIL,
        "the disable switch left the canary answered"
    );

    let bypassed = with_dead_upstream(blocking(&[], &[], &[], &["192.0.2.1"])).await;
    assert_eq!(
        answer_as(&bypassed, &query, "192.0.2.1").await.rcode(),
        Rcode::SERVFAIL,
        "a bypassed client still got the canary answered"
    );
    // And the bypass is a subnet rather than the whole world: a client outside it still does.
    assert_eq!(
        answer_as(&bypassed, &query, "192.0.2.9").await.rcode(),
        Rcode::NXDOMAIN,
        "a client outside the bypass list lost the canary"
    );

    let open = with_dead_upstream(grouped(&[], &[], |_| {
        vec![Group {
            name: group("open"),
            blocking: false,
            ..Group::default()
        }]
    }))
    .await;
    assert_eq!(
        answer_as(&open, &query, "192.0.2.10").await.rcode(),
        Rcode::SERVFAIL,
        "a group with blocking off still got the canary answered"
    );
}

/// The row of a query the switch turned off says `disabled`, canary or not.
///
/// The half of the reorder a rcode cannot show. A built-in answer ahead of the switch wrote
/// `applied` while blocking was off, which is a log an operator cannot read. Found by
/// review: the switch is the narrow form of a bypass of everything, and both have to mean the
/// same thing.
#[tokio::test]
async fn the_switch_writes_disabled_for_the_canary_too() {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = query_log(dir.path());
    let service = with_dead_upstream(
        blocking(&[], &[], &[], &[])
            .with_switch(Arc::new(ArcSwap::from_pointee(
                tadoru_core::Switch::OffUntilRestart,
            )))
            .with_query_log(telemetry.log.clone()),
    )
    .await;

    answer_from(&service, &query_for(CANARY, RecordType::A)).await;

    let rows = wait_for_rows(&telemetry.store, 1);
    let row = rows.first().expect("one row");
    assert_eq!(row.policy, query_log::PolicyState::Disabled);
    assert_eq!(row.block_origin, None, "nothing blocked this query");
}

/// `canary = false` on a group turns it off for that group and for no other.
#[tokio::test]
async fn a_group_can_turn_the_canary_off() {
    let service = with_dead_upstream(grouped(&[], &[], |_| {
        vec![
            Group {
                name: group("firefox"),
                canary: false,
                ..Group::default()
            },
            Group {
                name: group("strict"),
                ..Group::default()
            },
        ]
    }))
    .await;
    let query = query_for(CANARY, RecordType::A);

    // `192.0.2.10` is in the first group of the list, and `192.0.2.11` in the second.
    assert_eq!(
        answer_as(&service, &query, "192.0.2.10").await.rcode(),
        Rcode::SERVFAIL,
        "the group turned the canary off, so the name goes upstream"
    );
    assert_eq!(
        answer_as(&service, &query, "192.0.2.11").await.rcode(),
        Rcode::NXDOMAIN,
        "one group's setting reached another group"
    );
    assert_eq!(
        answer_as(&service, &query, "198.51.100.1").await.rcode(),
        Rcode::NXDOMAIN,
        "a client in no group takes the default group's answer, which is on"
    );
}

/// Private Relay resolves until the operator asks for it to stop, and then both names stop.
#[tokio::test]
async fn private_relay_answers_only_where_the_operator_asked() {
    let allowed = with_dead_upstream(blocking(&[], &[], &[], &[])).await;
    for name in [MASK, MASK_H2] {
        assert_eq!(
            answer_from(&allowed, &query_for(name, RecordType::A))
                .await
                .rcode(),
            Rcode::SERVFAIL,
            "the default is allow, so the name goes upstream"
        );
    }

    let blocked = with_dead_upstream(grouped(&[], &[], |_| {
        vec![Group {
            name: group("strict"),
            private_relay_blocked: true,
            ..Group::default()
        }]
    }))
    .await;
    for name in [MASK, MASK_H2] {
        for qtype in [RecordType::A, RecordType::AAAA, RecordType::TXT] {
            let message = answer_as(&blocked, &query_for(name, qtype), "192.0.2.10").await;
            assert_eq!(message.rcode(), Rcode::NXDOMAIN, "{qtype}");
            assert!(message.answers.is_empty(), "{qtype}");
            assert!(message.authorities.is_empty(), "{qtype}");
        }
    }

    // The group that asked for it, and no other. The default group here left the setting alone.
    assert_eq!(
        answer_as(&blocked, &query_for(MASK, RecordType::A), "198.51.100.1")
            .await
            .rcode(),
        Rcode::SERVFAIL,
        "one group's private_relay reached a client in another group"
    );
}

/// The names this server deliberately leaves alone, which is a test that nobody added a rule
/// for them later.
///
/// `_esni` goes upstream like any other name. `resolver.arpa` is a local zone of its own,
/// so a name under it
/// answers NODATA with the SOA of the zone, and no rule of the built-in table blocks it.
#[tokio::test]
async fn the_names_this_server_leaves_alone() {
    let service = with_dead_upstream(blocking(&[], &[], &[], &[])).await;
    let esni = answer_from(
        &service,
        &query_for(b"\x05_esni\x07example\x03com\x00", RecordType::TXT),
    )
    .await;
    assert_eq!(
        esni.rcode(),
        Rcode::SERVFAIL,
        "the name went somewhere other than upstream"
    );
    for name in [
        b"\x08resolver\x04arpa\x00".as_slice(),
        b"\x04_dns\x08resolver\x04arpa\x00".as_slice(),
    ] {
        let message = answer_from(&service, &query_for(name, RecordType::TXT)).await;
        assert_eq!(message.rcode(), Rcode::NOERROR, "{name:?}");
        assert!(message.answers.is_empty(), "{name:?}");
        assert_eq!(
            message.authorities.first().map(Record::record_type),
            Some(RecordType::SOA),
            "{name:?}"
        );
    }
}

/// The question of discovery, as wire bytes.
const DESIGNATION: &[u8] = b"\x04_dns\x08resolver\x04arpa\x00";

/// A recursion list of the ranges written here.
fn listing(ranges: &[&str]) -> tadoru_core::Recursion {
    allowing(
        ranges
            .iter()
            .map(|text| {
                dns_proto::IpNet::parse(text).unwrap_or_else(|| panic!("{text} is a range"))
            })
            .collect(),
    )
}

/// `service`, reloaded with the designation of a node whose plain address is the one
/// [`context`] arrives on, with DoT on 853 and DoH on 443, named `dns.example.net`, beside the
/// built-in zones. The encrypted listeners take every client, unless the test says otherwise.
fn designating(service: DnsService) -> DnsService {
    let listening = designation::Listening {
        address: "192.0.2.53".parse().unwrap(),
        dot: vec![853],
        https: vec![443],
        doq: Vec::new(),
        http3: Vec::new(),
    };
    let target = Name::from_text("dns.example.net").unwrap();
    let settings = Settings {
        designation: Some(designation::Designation::new(
            &target,
            &[listening],
            "/dns-query",
        )),
        encrypted_recursion: everybody(),
        zones: served_zones_from(&[]),
        ..settings_of(&service)
    };
    service.reload(Revision::new(2), settings);
    service
}

/// The answer from the built-in zone: NOERROR, no record, and the SOA of `resolver.arpa`.
fn assert_nodata(message: &Message<'_>, what: &str) {
    assert_eq!(message.rcode(), Rcode::NOERROR, "{what}");
    assert!(message.answers.is_empty(), "{what}");
    assert_eq!(
        message.authorities.first().map(Record::record_type),
        Some(RecordType::SOA),
        "{what}"
    );
}

/// SVCB at `_dns.resolver.arpa` answers the set of the address the query arrived on: the DoT
/// and the DoH records, the address record of the target in the additional section, and AA.
#[tokio::test]
async fn the_designation_answers_the_set_of_the_address_asked() {
    let service = designating(with_dead_upstream(service()).await);
    let message = answer_from(&service, &query_for(DESIGNATION, RecordType::SVCB)).await;
    assert_eq!(message.rcode(), Rcode::NOERROR);
    assert!(message.flags.authoritative());
    let types: Vec<RecordType> = message.answers.iter().map(Record::record_type).collect();
    assert_eq!(types, [RecordType::SVCB, RecordType::SVCB]);
    let [additional] = message.additionals.as_slice() else {
        panic!("one additional record: {:?}", message.additionals);
    };
    assert_eq!(additional.name, Name::from_text("dns.example.net").unwrap());
    assert_eq!(additional.rdata, RData::A("192.0.2.53".parse().unwrap()));
}

/// A query that arrives on a plain address with no set, another type at the same name, and a
/// client outside `encrypted_allow_recursion` each get NODATA.
#[tokio::test]
async fn the_designation_answers_nodata_outside_its_conditions() {
    let service = designating(with_dead_upstream(service()).await);
    let elsewhere = context(Transport::Udp).with_arrived_on("192.0.2.54:53".parse().unwrap());
    let mut out = Vec::new();
    let outcome = service
        .handle(
            &query_for(DESIGNATION, RecordType::SVCB),
            elsewhere,
            &mut out,
        )
        .await;
    assert_eq!(outcome, Response::Answered);
    assert_nodata(&Message::parse(&out).unwrap(), "another plain address");

    let a = answer_from(&service, &query_for(DESIGNATION, RecordType::A)).await;
    assert_nodata(&a, "type A");

    service.reload(
        Revision::new(3),
        Settings {
            encrypted_recursion: listing(&["10.0.0.0/8"]),
            ..settings_of(&service)
        },
    );
    let outside = answer_from(&service, &query_for(DESIGNATION, RecordType::SVCB)).await;
    assert_nodata(&outside, "a client outside the encrypted list");
}

/// A NODATA under `resolver.arpa` lives 300 seconds, the lifetime of the records, so a client
/// that asked before the endpoints were named sees them within five minutes.
#[tokio::test]
async fn the_nodata_of_resolver_arpa_lives_as_long_as_the_records() {
    let service = designating(with_dead_upstream(service()).await);
    let a = answer_from(&service, &query_for(DESIGNATION, RecordType::A)).await;
    let RData::Soa(soa) = &a.authorities[0].rdata else {
        panic!("the SOA of the zone");
    };
    assert_eq!(a.authorities[0].ttl, Ttl::new(300).unwrap());
    assert_eq!(soa.minimum, 300);
}

/// While no certificate serves, the designation names no listener, and it names them again
/// once one serves, with no revision between.
#[tokio::test]
async fn the_designation_waits_for_a_certificate() {
    let service = designating(with_dead_upstream(service()).await);
    let serves = Arc::new(std::sync::atomic::AtomicBool::new(false));
    service.reload(
        Revision::new(3),
        Settings {
            certificate_serves: Some(Arc::clone(&serves)),
            ..settings_of(&service)
        },
    );
    let query = query_for(DESIGNATION, RecordType::SVCB);
    assert_nodata(
        &answer_from(&service, &query).await,
        "no certificate serves",
    );
    serves.store(true, std::sync::atomic::Ordering::Release);
    assert_eq!(answer_from(&service, &query).await.answers.len(), 2);
}

/// A client inside `encrypted_allow_recursion` and outside `allow_recursion` asks over plain
/// DNS and gets NODATA. That answer of a built-in zone counts in the table of strangers too:
/// past a limit of one, the next two are the empty answer with TC set.
#[tokio::test]
async fn a_client_outside_the_plain_list_gets_nodata_and_counts_as_a_stranger() {
    let service = designating(with_dead_upstream(service()).await);
    service.reload(
        Revision::new(3),
        Settings {
            recursion: listing(&["10.0.0.0/8"]),
            rates: tadoru_core::RateLimits::new(1, Vec::new()),
            ..settings_of(&service)
        },
    );
    let message = answer_from(&service, &query_for(DESIGNATION, RecordType::SVCB)).await;
    assert_nodata(&message, "outside the plain list");
    for sent in 1..3 {
        let message = answer_from(&service, &query_for(DESIGNATION, RecordType::SVCB)).await;
        assert_eq!(message.rcode(), Rcode::NOERROR, "query {sent}");
        assert!(message.flags.truncated(), "query {sent}");
        assert!(message.answers.is_empty() && message.authorities.is_empty());
    }
}

/// A blocklist that holds `resolver.arpa` changes no answer under it: the designation still
/// answers, and so does the NODATA of the zone where no designation, no set, another type or
/// a client outside the encrypted list sends the query there.
#[tokio::test]
async fn a_blocklist_entry_for_resolver_arpa_changes_no_answer() {
    let blocked = || async {
        designating(
            with_dead_upstream(blocking(&["resolver.arpa"], &["resolver.arpa"], &[], &[])).await,
        )
    };
    let service = blocked().await;
    let records = answer_from(&service, &query_for(DESIGNATION, RecordType::SVCB)).await;
    assert_eq!(records.answers.len(), 2, "the designation still answers");

    let none = blocked().await;
    none.reload(
        Revision::new(3),
        Settings {
            designation: None,
            ..settings_of(&none)
        },
    );
    let answer = answer_from(&none, &query_for(DESIGNATION, RecordType::SVCB)).await;
    assert_nodata(&answer, "no designation");

    let other = blocked().await;
    let elsewhere = context(Transport::Udp).with_arrived_on("192.0.2.54:53".parse().unwrap());
    let mut out = Vec::new();
    other
        .handle(
            &query_for(DESIGNATION, RecordType::SVCB),
            elsewhere,
            &mut out,
        )
        .await;
    assert_nodata(&Message::parse(&out).unwrap(), "no set");

    let a = answer_from(&service, &query_for(DESIGNATION, RecordType::A)).await;
    assert_nodata(&a, "a type other than SVCB");

    service.reload(
        Revision::new(3),
        Settings {
            encrypted_recursion: listing(&["10.0.0.0/8"]),
            ..settings_of(&service)
        },
    );
    let outside = answer_from(&service, &query_for(DESIGNATION, RecordType::SVCB)).await;
    assert_nodata(&outside, "a client outside the encrypted list");
}

/// A client asks on the plain address A, follows the records, looks up the TargetName, and
/// connects to A. It keeps its group, its blocking and its DNS.
///
/// Two plain addresses, A and B, each with a DoT listener, and a local answer of A. An
/// `arrived_on` selector puts A in the group `kids`, which blocks `ads.example`, and B in the
/// default group, which blocks nothing. Every address the client meets on its way names A.
#[tokio::test]
async fn a_client_that_follows_the_records_keeps_its_group() {
    let a: std::net::IpAddr = "192.0.2.53".parse().unwrap();
    let b: std::net::IpAddr = "192.0.2.54".parse().unwrap();
    let service = grouped(&["ads.example"], &[], |key| {
        vec![Group {
            name: group("kids"),
            sources: vec![key],
            ..Group::default()
        }]
    })
    .with_upstreams(vec![fake_upstream([203, 0, 113, 7]).await]);
    let mut clients = tadoru_core::Clients::default();
    let on_a = clients
        .add(
            ClientName::new("lan-a").unwrap(),
            tadoru_core::GroupId::at(1).unwrap(),
        )
        .unwrap();
    clients.claim_arrived_on(a, on_a).unwrap();
    let zones = served_zones_from(&[(
        "home",
        "home.arpa",
        "$TTL 300\n@ IN SOA ns admin ( 1 3600 600 604800 300 )\n@ IN NS ns\n\
         dns IN A 192.0.2.53\n",
    )]);
    let target = Name::from_text("dns.home.arpa").unwrap();
    let listening = |address| designation::Listening {
        address,
        dot: vec![853],
        https: Vec::new(),
        doq: Vec::new(),
        http3: Vec::new(),
    };
    let [answered] = designation::local_answer(&zones, &target)[..] else {
        panic!("one local address");
    };
    let built = designation::Designation::new(&target, &[listening(a), listening(b)], "/")
        .keeping(answered);
    service.reload(
        Revision::new(2),
        Settings {
            designation: built,
            encrypted_recursion: everybody(),
            clients: Arc::new(clients),
            zones,
            ..settings_of(&service)
        },
    );
    let ask = |arrived_on: &str, transport, name: &'static [u8], qtype| {
        let ctx = context(transport).with_arrived_on(arrived_on.parse().unwrap());
        let service = &service;
        async move {
            let mut out = Vec::new();
            service.handle(&query_for(name, qtype), ctx, &mut out).await;
            Message::parse(&out).unwrap().into_owned()
        }
    };

    // The records, asked on A: the hint and the additional record name A.
    let records = ask(
        "192.0.2.53:53",
        Transport::Udp,
        DESIGNATION,
        RecordType::SVCB,
    )
    .await;
    let RData::Svcb(read) = &records.answers[0].rdata else {
        panic!("an SVCB record");
    };
    assert_eq!(read.target(), &target);
    assert!(read.params().contains(&dns_proto::SvcParam::Ipv4Hint(vec![
        "192.0.2.53".parse().unwrap()
    ])));
    assert_eq!(
        records.additionals[0].rdata,
        RData::A("192.0.2.53".parse().unwrap())
    );

    // The TargetName, looked up again on A, answers A.
    let looked_up = ask(
        "192.0.2.53:53",
        Transport::Udp,
        b"\x03dns\x04home\x04arpa\x00",
        RecordType::A,
    )
    .await;
    assert_eq!(
        looked_up.answers[0].rdata,
        RData::A("192.0.2.53".parse().unwrap())
    );

    // Over DoT on A, the group is the same: the blocked name stays blocked, and the rest
    // resolves.
    let blocked = ask(
        "192.0.2.53:853",
        Transport::Tls,
        b"\x03ads\x07example\x00",
        RecordType::A,
    )
    .await;
    assert_eq!(
        blocked.answers[0].rdata,
        RData::A(std::net::Ipv4Addr::UNSPECIFIED)
    );
    let resolved = ask(
        "192.0.2.53:853",
        Transport::Tls,
        b"\x03www\x07example\x00",
        RecordType::A,
    )
    .await;
    assert_eq!(resolved.answers[0].rdata, RData::A([203, 0, 113, 7].into()));

    // On B, the records name nothing, and the group there blocks nothing: that move is the one
    // the local answer of one address stops.
    let none = ask(
        "192.0.2.54:53",
        Transport::Udp,
        DESIGNATION,
        RecordType::SVCB,
    )
    .await;
    assert!(none.answers.is_empty());
    let unblocked = ask(
        "192.0.2.54:853",
        Transport::Tls,
        b"\x03ads\x07example\x00",
        RecordType::A,
    )
    .await;
    assert_eq!(
        unblocked.answers[0].rdata,
        RData::A([203, 0, 113, 7].into())
    );
}

/// The transports of the records `message` answers with.
fn alpns(message: &Message<'_>) -> Vec<Vec<u8>> {
    message
        .answers
        .iter()
        .map(|record| {
            let RData::Svcb(read) = &record.rdata else {
                panic!("an SVCB record");
            };
            match &read.params()[0] {
                dns_proto::SvcParam::Alpn(ids) => ids[0].to_vec(),
                other => panic!("alpn first: {other:?}"),
            }
        })
        .collect()
}

/// A discovery query is logged with the policy the blocking test of its TargetName met: the
/// switch off reads `disabled`, a client in the bypass list reads `bypassed`, and the rest read
/// `applied`.
#[tokio::test]
async fn a_discovery_row_names_the_policy_it_met() {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = query_log(dir.path());
    let switch = Arc::new(ArcSwap::from_pointee(tadoru_core::Switch::OffUntilRestart));
    let service = designating(
        blocking(&["ads.example.com"], &[], &[], &["192.0.2.9"])
            .with_switch(Arc::clone(&switch))
            .with_query_log(telemetry.log.clone()),
    );
    let query = query_for(DESIGNATION, RecordType::SVCB);
    answer_from(&service, &query).await;
    switch.store(Arc::new(tadoru_core::Switch::On));
    answer_from(&service, &query).await;
    answer_as(&service, &query, "192.0.2.9").await;
    // Newest first.
    let rows = wait_for_rows(&telemetry.store, 3);
    let policies: Vec<_> = rows.iter().map(|row| row.policy).collect();
    assert_eq!(
        policies,
        [
            query_log::PolicyState::Bypassed,
            query_log::PolicyState::Applied,
            query_log::PolicyState::Disabled,
        ]
    );
}

/// `service`, reloaded with the setting `enabled` of `blocking.toml` as given and every other
/// setting as it runs. A policy built by hand, as the binary builds one from the snapshot.
/// The switch is left as it is.
fn set_enabled(service: &DnsService, enabled: bool) {
    let running = settings_of(service);
    let revision = Revision::new(service.inner.policy.load().revision.value() + 1);
    service.reload(
        revision,
        Settings {
            blocking: Blocking {
                enabled,
                ..running.blocking.clone()
            },
            ..running
        },
    );
}

/// The setting off answers a name that a list blocks as though nothing was configured, and
/// the row says `disabled`, as the switch off does. The control is the same service with the
/// setting on, which blocks the name.
///
/// Breaks it: read the switch alone in the question test of `decide`.
#[tokio::test]
async fn the_setting_off_answers_a_blocked_name_normally() {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = query_log(dir.path());
    let service =
        blocking(&["ads.example.com"], &[], &[], &[]).with_query_log(telemetry.log.clone());
    let query = query_for(b"\x03ads\x07example\x03com\x00", RecordType::A);

    set_enabled(&service, true);
    let blocked = answer_from(&service, &query).await;
    assert_eq!(blocked.answers[0].rdata, RData::A([0, 0, 0, 0].into()));

    set_enabled(&service, false);
    let message = answer_from(&service, &query).await;
    // No upstream, so a name that is not blocked is NXDOMAIN, as with the switch off.
    assert_eq!(message.rcode(), Rcode::NXDOMAIN);
    assert!(message.answers.is_empty());

    // Newest first.
    let rows = wait_for_rows(&telemetry.store, 2);
    assert_eq!(rows[0].policy, query_log::PolicyState::Disabled);
    assert_eq!(rows[0].block_list, None);
    assert_eq!(rows[0].block_rule, None);
    assert_eq!(rows[1].policy, query_log::PolicyState::Applied);
    assert_eq!(rows[1].block_list.as_deref(), Some("ours"));
}

/// The setting off reaches the test before a chase: a local alias to a listed target goes out,
/// and the answer holds the alias and the address of the upstream. With the setting on, no
/// query leaves and the target answers blocked.
///
/// Breaks it: read the switch alone in the test of `chase_outside`.
#[tokio::test]
async fn the_setting_off_reaches_the_test_before_a_chase() {
    let (upstream, asked) = counting_upstream([203, 0, 113, 7]).await;
    let service = blocking(&["outside.example.com"], &[], &[], &[]).with_upstreams(vec![upstream]);
    let query = query_for(b"\x04away\x07example\x04test\x00", RecordType::A);

    set_enabled(&service, true);
    let blocked = answer_from(&service, &query).await;
    assert_eq!(asked.load(Ordering::Relaxed), 0, "the query went out");
    assert!(
        blocked.answers.iter().any(|record| matches!(
            record.rdata,
            RData::A(address) if address == std::net::Ipv4Addr::UNSPECIFIED
        )),
        "{:?} holds no blocked address",
        blocked.answers
    );

    set_enabled(&service, false);
    let message = answer_from(&service, &query).await;
    assert_eq!(asked.load(Ordering::Relaxed), 1, "the chase was blocked");
    let types: Vec<RecordType> = message.answers.iter().map(Record::record_type).collect();
    assert_eq!(types, [RecordType::CNAME, RecordType::A]);
    assert_eq!(message.answers[1].rdata, RData::A([203, 0, 113, 7].into()));
}

/// The setting off reaches the test of the names in an answer: an alias chain from upstream
/// that ends at a listed name answers as the upstream wrote it. With the setting on, the
/// client gets the blocked answer.
///
/// Breaks it: give `decide` the switch alone, so the row reads `applied` and the answer is
/// tested.
#[tokio::test]
async fn the_setting_off_reaches_the_test_of_an_answer() {
    let (upstream, _) = answering_upstream(cloaked_chain()).await;
    let service = cloaking(&["tracker.adtech.test"], &[], upstream);

    set_enabled(&service, true);
    let blocked = answer_from(&service, &cloaked_query()).await;
    assert_eq!(
        blocked.answers[0].rdata,
        RData::A(std::net::Ipv4Addr::UNSPECIFIED)
    );

    set_enabled(&service, false);
    let message = answer_from(&service, &cloaked_query()).await;
    assert_eq!(message.rcode(), Rcode::NOERROR);
    let types: Vec<RecordType> = message.answers.iter().map(Record::record_type).collect();
    assert_eq!(types, [RecordType::CNAME, RecordType::CNAME, RecordType::A]);
    assert_eq!(message.answers[2].rdata, RData::A([203, 0, 113, 5].into()));
}

/// The setting off reaches the blocking test of the TargetName of a designated resolver: a
/// target that a list blocks answers the set. With the setting on, it answers NODATA.
///
/// Breaks it: read the switch alone in `designated`.
#[tokio::test]
async fn the_setting_off_reaches_the_target_of_a_designation() {
    let service = designating(blocking(&["dns.example.net"], &[], &[], &[]));
    let query = query_for(DESIGNATION, RecordType::SVCB);

    set_enabled(&service, true);
    assert_nodata(&answer_from(&service, &query).await, "the setting on");

    set_enabled(&service, false);
    let message = answer_from(&service, &query).await;
    let types: Vec<RecordType> = message.answers.iter().map(Record::record_type).collect();
    assert_eq!(types, [RecordType::SVCB, RecordType::SVCB]);
}

/// A query under `resolver.arpa` with the setting off is logged `disabled`, and `applied`
/// with the setting on.
///
/// Breaks it: read the switch alone for the standing under `resolver.arpa`.
#[tokio::test]
async fn a_discovery_row_reads_disabled_with_the_setting_off() {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = query_log(dir.path());
    let service = designating(
        blocking(&["ads.example.com"], &[], &[], &[]).with_query_log(telemetry.log.clone()),
    );
    let query = query_for(DESIGNATION, RecordType::SVCB);

    set_enabled(&service, true);
    answer_from(&service, &query).await;
    set_enabled(&service, false);
    answer_from(&service, &query).await;

    // Newest first.
    let rows = wait_for_rows(&telemetry.store, 2);
    let policies: Vec<_> = rows.iter().map(|row| row.policy).collect();
    assert_eq!(
        policies,
        [
            query_log::PolicyState::Disabled,
            query_log::PolicyState::Applied,
        ]
    );
}

/// The setting off stops the canary, as the switch off does: the query goes upstream, and
/// the client reads the address of the upstream rather than the NXDOMAIN of the built-in
/// table. The row says `disabled`. With the setting on, the canary answers NXDOMAIN.
///
/// Breaks it: read the switch alone in the question test of `decide`.
#[tokio::test]
async fn the_setting_off_stops_the_canary() {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = query_log(dir.path());
    let service = blocking(&[], &[], &[], &[])
        .with_upstreams(vec![fake_upstream([203, 0, 113, 9]).await])
        .with_query_log(telemetry.log.clone());
    let query = query_for(CANARY, RecordType::A);

    set_enabled(&service, true);
    let built_in = answer_from(&service, &query).await;
    assert_eq!(built_in.rcode(), Rcode::NXDOMAIN);
    assert!(built_in.answers.is_empty());

    set_enabled(&service, false);
    let message = answer_from(&service, &query).await;
    assert_eq!(message.rcode(), Rcode::NOERROR);
    let [answer] = message.answers.as_slice() else {
        panic!("one answer from upstream: {:?}", message.answers);
    };
    assert_eq!(answer.rdata, RData::A([203, 0, 113, 9].into()));

    // Newest first.
    let rows = wait_for_rows(&telemetry.store, 2);
    assert_eq!(rows[0].policy, query_log::PolicyState::Disabled);
    assert_eq!(rows[0].block_origin, None, "nothing blocked this query");
    assert_eq!(rows[1].block_origin, Some(query_log::BlockOrigin::Canary));
}

/// The setting off stops the answer of Private Relay for a group that asked for it: both
/// names go upstream and read the address of the upstream. With the setting on, both answer
/// NXDOMAIN.
///
/// Breaks it: read the switch alone in the question test of `decide`.
#[tokio::test]
async fn the_setting_off_stops_private_relay() {
    let service = grouped(&[], &[], |_| {
        vec![Group {
            name: group("strict"),
            private_relay_blocked: true,
            ..Group::default()
        }]
    })
    .with_upstreams(vec![fake_upstream([203, 0, 113, 9]).await]);

    set_enabled(&service, true);
    for name in [MASK, MASK_H2] {
        let message = answer_as(&service, &query_for(name, RecordType::A), "192.0.2.10").await;
        assert_eq!(message.rcode(), Rcode::NXDOMAIN, "{name:?}");
        assert!(message.answers.is_empty(), "{name:?}");
    }

    set_enabled(&service, false);
    for name in [MASK, MASK_H2] {
        let message = answer_as(&service, &query_for(name, RecordType::A), "192.0.2.10").await;
        assert_eq!(message.rcode(), Rcode::NOERROR, "{name:?}");
        let [answer] = message.answers.as_slice() else {
            panic!(
                "one answer from upstream for {name:?}: {:?}",
                message.answers
            );
        };
        assert_eq!(answer.rdata, RData::A([203, 0, 113, 9].into()), "{name:?}");
    }
}

/// A client in `bypass` reads `disabled` with the setting off, because the setting comes before
/// the bypass subnets, as the switch does. With the setting on, the same client reads
/// `bypassed`.
///
/// Breaks it: read the setting inside `blocked`, after the bypass subnets.
#[tokio::test]
async fn a_bypassed_client_reads_disabled_with_the_setting_off() {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = query_log(dir.path());
    let service = blocking(&["ads.example.com"], &[], &[], &["192.0.2.9"])
        .with_query_log(telemetry.log.clone());
    let query = query_for(b"\x03ads\x07example\x03com\x00", RecordType::A);

    set_enabled(&service, true);
    answer_as(&service, &query, "192.0.2.9").await;
    set_enabled(&service, false);
    answer_as(&service, &query, "192.0.2.9").await;

    // Newest first.
    let rows = wait_for_rows(&telemetry.store, 2);
    let policies: Vec<_> = rows.iter().map(|row| row.policy).collect();
    assert_eq!(
        policies,
        [
            query_log::PolicyState::Disabled,
            query_log::PolicyState::Bypassed,
        ]
    );
}

/// A query writes back a timed disable that ended, whatever the setting says, so the switch
/// keeps its own state. With the setting on the query is blocked, and with it off it is not.
///
/// Breaks it: read the setting first in `blocking_off`, so `||` skips the switch.
#[tokio::test]
async fn a_query_ends_a_timed_disable_whatever_the_setting() {
    let query = query_for(b"\x03ads\x07example\x03com\x00", RecordType::A);
    for enabled in [true, false] {
        let switch = Arc::new(ArcSwap::from_pointee(tadoru_core::Switch::OffUntil(
            std::time::Instant::now(),
        )));
        let service =
            blocking(&["ads.example.com"], &[], &[], &[]).with_switch(Arc::clone(&switch));
        set_enabled(&service, enabled);

        let message = answer_from(&service, &query).await;
        let blocked = message.answers.first().map(|record| &record.rdata)
            == Some(&RData::A([0, 0, 0, 0].into()));
        assert_eq!(blocked, enabled, "enabled = {enabled}");
        assert_eq!(
            **switch.load(),
            tadoru_core::Switch::On,
            "enabled = {enabled}"
        );
    }
}

/// A timed disable that ends while the setting is false leaves blocking off in force: the
/// query that ends it is not blocked, nor is the next one. Its line names the switch and says
/// that the setting keeps blocking off. With the setting true, the line says the switch alone
/// and the next query is blocked.
///
/// Breaks it: write the line of the setting true for both, or read the switch alone for the
/// next query.
#[tokio::test]
async fn a_timed_disable_that_ends_while_the_setting_is_false_stays_off_in_force() {
    let query = query_for(b"\x03ads\x07example\x03com\x00", RecordType::A);
    for enabled in [false, true] {
        let switch = Arc::new(ArcSwap::from_pointee(tadoru_core::Switch::OffUntil(
            std::time::Instant::now(),
        )));
        let service =
            blocking(&["ads.example.com"], &[], &[], &[]).with_switch(Arc::clone(&switch));
        set_enabled(&service, enabled);
        let (kept, guard) = crate::capture::logging(tracing::Level::INFO);
        let first = answer_from(&service, &query).await;
        let next = answer_from(&service, &query).await;
        drop(guard);
        let logged = kept.text();
        let ended: Vec<&str> = logged
            .lines()
            .filter(|line| line.contains("the timed disable ended"))
            .collect();

        assert_eq!(
            **switch.load(),
            tadoru_core::Switch::On,
            "enabled = {enabled}"
        );
        let blocked = |message: &Message<'_>| {
            message.answers.first().map(|record| &record.rdata)
                == Some(&RData::A([0, 0, 0, 0].into()))
        };
        assert_eq!(
            (blocked(&first), blocked(&next)),
            (enabled, enabled),
            "enabled = {enabled}"
        );
        let [line] = ended.as_slice() else {
            panic!("one line of the end, enabled = {enabled}: {logged}");
        };
        assert!(line.contains("the switch is on again"), "{line}");
        assert_eq!(
            line.contains("the setting enabled = false of blocking.toml keeps blocking off"),
            !enabled,
            "{line}"
        );
    }
}

/// A group that blocks the TargetName gets NODATA, and another group gets the set.
#[tokio::test]
async fn a_group_that_blocks_the_target_gets_nodata() {
    let service = designating(grouped(&["dns.example.net"], &[], |key| {
        vec![Group {
            name: group("kids"),
            sources: vec![key],
            ..Group::default()
        }]
    }));
    let query = query_for(DESIGNATION, RecordType::SVCB);
    assert_nodata(&answer_as(&service, &query, "192.0.2.10").await, "kids");
    assert_eq!(
        answer_as(&service, &query, "192.0.2.1").await.answers.len(),
        2
    );
}

/// A rule that blocks the TargetName for AAAA alone gives NODATA, and so does one for A alone,
/// because the client looks up both.
#[tokio::test]
async fn a_rule_for_one_address_type_of_the_target_gives_nodata() {
    for qtype in [RecordType::AAAA, RecordType::A] {
        let kids = group("kids");
        let service = designating(grouped(&[], &[], |_| {
            let mut only = rule(r"^dns\.example\.net$", blocklist::Action::Block);
            only.qtype = Some(vec![qtype]);
            vec![Group {
                name: kids.clone(),
                patterns: patterns_of(&[only], &kids),
                ..Group::default()
            }]
        }));
        let answer = answer_as(
            &service,
            &query_for(DESIGNATION, RecordType::SVCB),
            "192.0.2.10",
        )
        .await;
        assert_nodata(&answer, &format!("a rule for {qtype}"));
    }
}

/// A blocklist refresh that adds the TargetName changes the next answer.
#[tokio::test]
async fn a_refresh_that_adds_the_target_changes_the_next_answer() {
    let id = blocklist::SourceId::new("ours").unwrap();
    let inputs = blocklist::Checksum::new([7u8; 32]);
    let compiled = |names: &[&str]| {
        let (rules, counts) = rules_of(names, &[]);
        Arc::new(
            blocklist::Sources::empty().with(Arc::new(blocklist::Compiled {
                id: id.clone(),
                rules,
                scope: blocklist::Exceptions::Source,
                counts,
                inputs,
            })),
        )
    };
    let held = Arc::new(ArcSwap::new(compiled(&["ads.example"])));
    let service = service().with_sources(Arc::clone(&held));
    service.reload(
        Revision::new(1),
        Settings {
            groups: Arc::new(Groups::new(
                Group {
                    sources: vec![blocklist::SourceKey::new(id.clone(), inputs)],
                    ..Group::default()
                },
                Vec::new(),
            )),
            ..settings()
        },
    );
    let service = designating(service);
    let query = query_for(DESIGNATION, RecordType::SVCB);
    assert_eq!(answer_from(&service, &query).await.answers.len(), 2);
    held.store(compiled(&["ads.example", "dns.example.net"]));
    assert_nodata(&answer_from(&service, &query).await, "after the refresh");
}

/// A client in `http_trust` gets the DoT record and no DoH record. A client in
/// `proxy_protocol_from` gets NODATA, because every listener wants a PROXY header from it.
#[tokio::test]
async fn a_relay_loses_the_records_it_cannot_follow() {
    let service = designating(service());
    service.reload(
        Revision::new(3),
        Settings {
            http_trust: crate::tests::access_list(&["192.0.2.1"]),
            ..settings_of(&service)
        },
    );
    let query = query_for(DESIGNATION, RecordType::SVCB);
    assert_eq!(
        alpns(&answer_from(&service, &query).await),
        [b"dot".to_vec()]
    );
    assert_eq!(
        alpns(&answer_as(&service, &query, "192.0.2.2").await),
        [b"dot".to_vec(), b"h2".to_vec()]
    );

    // A load balancer at 192.0.2.40 names a client that is itself in the list.
    service.reload(
        Revision::new(4),
        Settings {
            http_trust: tadoru_core::AccessList::default(),
            proxy_protocol_from: vec![dns_proto::IpNet::parse("192.0.2.0/24").unwrap()],
            ..settings_of(&service)
        },
    );
    let ctx = context(Transport::Udp)
        .with_client(crate::tests::peer("192.0.2.40:4000".parse().unwrap()))
        .with_relays(Relays::Ip {
            proxy_header: true,
            http: None,
        })
        .with_client_address("192.0.2.41".parse().unwrap())
        .unwrap();
    let mut out = Vec::new();
    service.handle(&query, ctx, &mut out).await;
    assert_nodata(
        &Message::parse(&out).unwrap(),
        "a client in proxy_protocol_from",
    );
}

/// The discovery reads the deny entries of `http_trust` as the listeners do. A
/// client that the list allows is a proxy, and gets no DoH record. A client that a deny entry
/// takes out of the range is a client to the DoH listener, and gets both records, as a client
/// outside the list does.
#[tokio::test]
async fn a_denied_proxy_keeps_the_records_of_doh() {
    let service = designating(service());
    service.reload(
        Revision::new(3),
        Settings {
            http_trust: crate::tests::access_list(&["192.0.2.0/24", "!192.0.2.1"]),
            ..settings_of(&service)
        },
    );
    let query = query_for(DESIGNATION, RecordType::SVCB);
    let both = [b"dot".to_vec(), b"h2".to_vec()];
    assert_eq!(alpns(&answer_from(&service, &query).await), both, "denied");
    assert_eq!(
        alpns(&answer_as(&service, &query, "192.0.2.2").await),
        [b"dot".to_vec()],
        "allowed"
    );
    assert_eq!(
        alpns(&answer_as(&service, &query, "198.51.100.2").await),
        both,
        "outside"
    );
}

/// `dns_designation_answers_total` counts the answers that name the endpoints, by transport,
/// and not the NODATA of the zone.
#[test]
fn the_counter_counts_the_answers_that_name_endpoints() {
    let tally = browsing::Tally::default();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime");
    metrics::with_local_recorder(&tally, || {
        runtime.block_on(async {
            let service = designating(service());
            let svcb = query_for(DESIGNATION, RecordType::SVCB);
            assert_eq!(answer_from(&service, &svcb).await.answers.len(), 2);
            let a = query_for(DESIGNATION, RecordType::A);
            assert!(answer_from(&service, &a).await.answers.is_empty());
        });
    });
    assert_eq!(
        tally.of(telemetry::DESIGNATION_ANSWERS, Some(("transport", "udp"))),
        1
    );
}

/// A built-in row names the kind of answer and nothing else.
///
/// No list, because no list holds the name. No rule, because nobody wrote one. That is what
/// tells this row from a blocked one, and it is how "why did Firefox stop using DNS over
/// HTTPS" has an answer in the log.
#[tokio::test]
async fn a_built_in_row_names_the_origin_and_no_rule() {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = query_log(dir.path());
    let service = grouped(&[], &[], |_| {
        vec![Group {
            name: group("strict"),
            private_relay_blocked: true,
            ..Group::default()
        }]
    })
    .with_query_log(telemetry.log.clone());

    for name in [CANARY, MASK] {
        answer_as(&service, &query_for(name, RecordType::A), "192.0.2.10").await;
    }

    let rows = wait_for_rows(&telemetry.store, 2);
    // By the name asked for rather than by the origin, so a row that carried the other
    // origin fails here. Found by review: the first version looked a row up by its
    // origin, which held with the two origins swapped.
    let found = |asked: &str| {
        rows.iter()
            .find(|row| row.name.as_deref() == Some(asked))
            .unwrap_or_else(|| panic!("no row for {asked}"))
    };
    for (asked, origin) in [
        ("use-application-dns.net.", query_log::BlockOrigin::Canary),
        ("mask.icloud.com.", query_log::BlockOrigin::PrivateRelay),
    ] {
        let row = found(asked);
        assert_eq!(row.block_origin, Some(origin), "{asked}");
        assert_eq!(row.source, query_log::Source::Blocked, "{asked}");
        assert_eq!(row.block_list, None, "no list holds {asked}");
        assert_eq!(row.block_rule, None, "nobody wrote a rule for {asked}");
        assert_eq!(
            row.block_name, None,
            "the name asked for is the name matched: {asked}"
        );
        assert_eq!(row.chain, None, "no alias chain led here: {asked}");
        assert_eq!(
            row.policy,
            query_log::PolicyState::Applied,
            "nothing bypassed or disabled this query: {asked}"
        );
    }
}

/// The counter labels of the two built-in answers cannot collide with a source id.
///
/// The brackets are what keeps them apart, the same as `blocklist::telemetry::OWN_ENTRIES`. A
/// source called `canary` would otherwise count under the canary's own label.
#[test]
fn a_built_in_label_is_not_a_source_id() {
    for kind in [BuiltIn::Canary, BuiltIn::PrivateRelay] {
        assert!(
            blocklist::SourceId::new(kind.label()).is_err(),
            "{} is a source id somebody can write",
            kind.label()
        );
    }
    // And apart from each other and from the other two bracketed labels, so no two kinds of
    // block share one line of the counter. Found by review, which pointed out that the
    // refusal above holds even where both labels read the same.
    let labels = [
        BuiltIn::Canary.label(),
        BuiltIn::PrivateRelay.label(),
        blocklist::telemetry::OWN_ENTRIES,
        blocklist::telemetry::OWN_PATTERNS,
    ];
    for (at, label) in labels.iter().enumerate() {
        assert!(
            !labels[at + 1..].contains(label),
            "{label} labels two kinds of block"
        );
    }
}

/// Every built-in name parses, and it parses to the name it is meant to be.
///
/// `built_in` compares a parsed const against the question, and a const that does not parse
/// matches nothing at all. So a wrong length byte turns the feature off in silence rather
/// than failing anywhere. That already happened once in this file, and review asked
/// for the test that catches it.
#[test]
fn every_built_in_name_parses_to_what_it_says() {
    for (wire, text) in [
        (CANARY, "use-application-dns.net."),
        (MASK, "mask.icloud.com."),
        (MASK_H2, "mask-h2.icloud.com."),
    ] {
        let (name, read) = Name::parse(wire, 0).expect("a built-in name that does not parse");
        assert_eq!(name.to_string(), text);
        assert_eq!(read, wire.len(), "a built-in name with bytes left over");
    }
}

/// A name in any mixture of cases is the same built-in name.
///
/// `Name` folds ASCII case in its comparison, and this is the test that holds it to that for
/// the path where it matters. A client that asks in capitals gets the same answer.
#[tokio::test]
async fn the_canary_in_capitals_is_the_canary() {
    let service = with_dead_upstream(blocking(&[], &[], &[], &[])).await;

    for wire in [
        b"\x13USE-APPLICATION-DNS\x03NET\x00".as_slice(),
        b"\x13Use-Application-Dns\x03Net\x00".as_slice(),
    ] {
        assert_eq!(
            answer_from(&service, &query_for(wire, RecordType::A))
                .await
                .rcode(),
            Rcode::NXDOMAIN,
            "a canary in capitals went upstream"
        );
    }
}

/// A malformed query never reaches the blocking test, and its row still reads `applied`:
/// the value says nothing bypassed or disabled it, not that the test specifically ran.
#[tokio::test]
async fn a_malformed_querys_row_reads_applied() {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = query_log(dir.path());
    let service = blocking(&[], &[], &[], &[]).with_query_log(telemetry.log.clone());

    // Say there are two questions, and append the same one again.
    let mut query = query_for(b"\x07example\x03com\x00", RecordType::A);
    query[4] = 0;
    query[5] = 2;
    let question = query[12..].to_vec();
    query.extend_from_slice(&question);

    let message = answer_from(&service, &query).await;
    assert_eq!(message.rcode(), Rcode::FORMERR);

    let rows = wait_for_rows(&telemetry.store, 1);
    assert_eq!(rows[0].policy, query_log::PolicyState::Applied);
}

/// A query the policy ran for, and that no rule matched, has empty block columns for the
/// same reason a bypassed one does, and `policy` is what tells the two apart.
#[tokio::test]
async fn an_unblocked_querys_row_reads_applied() {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = query_log(dir.path());
    let service =
        blocking(&["ads.example.com"], &[], &[], &[]).with_query_log(telemetry.log.clone());

    answer_from(
        &service,
        &query_for(b"\x07example\x04test\x00", RecordType::A),
    )
    .await;

    let rows = wait_for_rows(&telemetry.store, 1);
    assert_eq!(rows[0].block_list, None);
    assert_eq!(rows[0].policy, query_log::PolicyState::Applied);
}

/// Each of the four blocking modes answers its own way.
///
/// `Answer::blocked` is a pure function of its arguments, so this holds it to the per-type
/// table directly rather than through the whole pipeline. A transfer is not in the table,
/// because the policy step refuses one before the blocking test reads a list. The report
/// is off throughout, because `the_txt_report_explains_the_block` is where that is tested,
/// and this table is what a TXT question falls through to where it is.
#[test]
fn each_mode_answers_its_own_way() {
    let matched = Hit::Name(blocklist::Matched {
        origin: blocklist::Origin::Baseline,
        name: b"\x03ads\x07example\x03com",
        subtree: true,
    });
    let name = b"\x03ads\x07example\x03com\x00";

    // One answer, from one mode, for one type.
    let query_of =
        |name: &[u8], qtype: RecordType, mode: tadoru_core::Blocked| -> Answer<'static> {
            let query = query_for(name, qtype);
            let message = Message::parse(&query).expect("a query").into_owned();
            Answer::blocked(
                &message.questions[0],
                &matched,
                false,
                false,
                mode,
                BLOCKED_TTL,
                Report {
                    on: false,
                    option: false,
                },
            )
        };

    // Two types with no special case, standing in for "anything else".
    const OTHER_TYPES: [RecordType; 2] = [RecordType::MX, RecordType::TXT];

    // zero: the null address for A and AAAA, both for ANY, empty for anything else.
    let a = query_of(name, RecordType::A, tadoru_core::Blocked::Zero);
    assert_eq!(a.rcode, Rcode::NOERROR);
    assert_eq!(
        a.records[0].rdata,
        RData::A(std::net::Ipv4Addr::UNSPECIFIED)
    );
    let aaaa = query_of(name, RecordType::AAAA, tadoru_core::Blocked::Zero);
    assert_eq!(
        aaaa.records[0].rdata,
        RData::Aaaa(std::net::Ipv6Addr::UNSPECIFIED)
    );
    let any = query_of(name, RecordType::ANY, tadoru_core::Blocked::Zero);
    assert_eq!(
        any.records.iter().map(|r| &r.rdata).collect::<Vec<_>>(),
        vec![
            &RData::A(std::net::Ipv4Addr::UNSPECIFIED),
            &RData::Aaaa(std::net::Ipv6Addr::UNSPECIFIED)
        ],
        "ANY gets both null addresses"
    );
    for qtype in OTHER_TYPES {
        let answer = query_of(name, qtype, tadoru_core::Blocked::Zero);
        assert_eq!(answer.rcode, Rcode::NOERROR, "{qtype:?}");
        assert!(answer.records.is_empty(), "{qtype:?}");
    }

    // nodata: empty for every type, addresses included.
    for qtype in [RecordType::A, RecordType::AAAA, RecordType::ANY]
        .into_iter()
        .chain(OTHER_TYPES)
    {
        let answer = query_of(name, qtype, tadoru_core::Blocked::NoData);
        assert_eq!(answer.rcode, Rcode::NOERROR, "{qtype:?}");
        assert!(
            answer.records.is_empty(),
            "{qtype:?}: nodata answers nothing"
        );
    }

    // nxdomain: that response code for every type.
    for qtype in [RecordType::A, RecordType::AAAA, RecordType::ANY]
        .into_iter()
        .chain(OTHER_TYPES)
    {
        let answer = query_of(name, qtype, tadoru_core::Blocked::NxDomain);
        assert_eq!(answer.rcode, Rcode::NXDOMAIN, "{qtype:?}");
        assert!(answer.records.is_empty());
    }

    // address, v4 only: the other family gets an empty answer rather than a guess.
    let four = std::net::Ipv4Addr::new(10, 0, 0, 1);
    let a = query_of(name, RecordType::A, tadoru_core::Blocked::V4(four));
    assert_eq!(a.records[0].rdata, RData::A(four));
    let aaaa = query_of(name, RecordType::AAAA, tadoru_core::Blocked::V4(four));
    assert!(aaaa.records.is_empty(), "no AAAA address was configured");
    let any = query_of(name, RecordType::ANY, tadoru_core::Blocked::V4(four));
    assert_eq!(any.records.len(), 1, "only the configured family answers");
    assert_eq!(any.records[0].rdata, RData::A(four));

    // address, v6 only: the other family gets an empty answer rather than a guess.
    let six = std::net::Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1);
    let a = query_of(name, RecordType::A, tadoru_core::Blocked::V6(six));
    assert!(a.records.is_empty(), "no A address was configured");
    let aaaa = query_of(name, RecordType::AAAA, tadoru_core::Blocked::V6(six));
    assert_eq!(aaaa.records[0].rdata, RData::Aaaa(six));
    let any = query_of(name, RecordType::ANY, tadoru_core::Blocked::V6(six));
    assert_eq!(any.records.len(), 1, "only the configured family answers");
    assert_eq!(any.records[0].rdata, RData::Aaaa(six));

    // address, both families.
    let both = tadoru_core::Blocked::Both(four, six);
    let a = query_of(name, RecordType::A, both);
    assert_eq!(a.records[0].rdata, RData::A(four));
    let aaaa = query_of(name, RecordType::AAAA, both);
    assert_eq!(aaaa.records[0].rdata, RData::Aaaa(six));
    let any = query_of(name, RecordType::ANY, both);
    assert_eq!(
        any.records.iter().map(|r| &r.rdata).collect::<Vec<_>>(),
        vec![&RData::A(four), &RData::Aaaa(six)]
    );
}

/// The TXT report explains a block, and it does so ahead of the mode below it.
#[test]
fn the_txt_report_explains_the_block() {
    let name = b"\x03ads\x07example\x03com\x00";
    let query_of = |matched: blocklist::Matched<'_>,
                    mode: tadoru_core::Blocked,
                    report: bool|
     -> Answer<'static> {
        let query = query_for(name, RecordType::TXT);
        let message = Message::parse(&query).expect("a query").into_owned();
        Answer::blocked(
            &message.questions[0],
            &Hit::Name(matched),
            false,
            false,
            mode,
            BLOCKED_TTL,
            Report {
                on: report,
                option: false,
            },
        )
    };
    let text_of = |answer: &Answer<'_>| -> String {
        let RData::Txt(txt) = &answer.records[0].rdata else {
            panic!("a TXT answer that is not TXT rdata");
        };
        let string = txt.strings().next().expect("one string");
        assert!(txt.strings().nth(1).is_none(), "a second string");
        String::from_utf8(string.to_vec()).expect("ascii")
    };

    let id = blocklist::SourceId::new("hagezi-pro").expect("an id");
    let matched = blocklist::Matched {
        origin: blocklist::Origin::Source(&id),
        name: b"\x03com\x07example\x03ads",
        subtree: false,
    };

    // On, the report explains the block for every mode, including the one that would
    // otherwise answer NXDOMAIN for every other type.
    for mode in [
        tadoru_core::Blocked::Zero,
        tadoru_core::Blocked::NoData,
        tadoru_core::Blocked::NxDomain,
        tadoru_core::Blocked::V4(std::net::Ipv4Addr::new(10, 0, 0, 1)),
    ] {
        let answer = query_of(matched, mode, true);
        assert_eq!(answer.rcode, Rcode::NOERROR, "{mode:?}");
        assert_eq!(
            text_of(&answer),
            "blocked by tadoru: list hagezi-pro, rule ads.example.com"
        );
    }

    // Off, a TXT question gets whatever the mode says for any other type: an empty answer
    // for `zero`, and NXDOMAIN for `nxdomain`.
    let off = query_of(matched, tadoru_core::Blocked::Zero, false);
    assert_eq!(off.rcode, Rcode::NOERROR);
    assert!(off.records.is_empty());
    let off = query_of(matched, tadoru_core::Blocked::NxDomain, false);
    assert_eq!(off.rcode, Rcode::NXDOMAIN);

    // The operator's own entries belong to no list, so the report says so rather than
    // naming one.
    let own = blocklist::Matched {
        origin: blocklist::Origin::Baseline,
        name: b"\x03net\x07example\x04mine",
        subtree: true,
    };
    let answer = query_of(own, tadoru_core::Blocked::Zero, true);
    assert_eq!(
        text_of(&answer),
        "blocked by tadoru: list (entries), rule *.mine.example.net"
    );

    // A rule too long for one 255 octet string is cut, and the string ends `...`. The name
    // is at the real wire limit: four labels summing to 254 bytes, one below what RFC 1035
    // section 3.1 allows once the root is added. The report is never split into a second
    // string, which `text_of` above already checked.
    let mut long = Vec::new();
    for len in [63u8, 63, 63, 61] {
        long.push(len);
        long.extend(std::iter::repeat_n(b'a', usize::from(len)));
    }
    let long_matched = blocklist::Matched {
        origin: blocklist::Origin::Source(&id),
        name: &long,
        subtree: false,
    };
    let answer = query_of(long_matched, tadoru_core::Blocked::Zero, true);
    let text = text_of(&answer);
    assert_eq!(text.len(), 255, "cut to the octet limit exactly");
    assert!(text.ends_with("..."), "{text}");

    // A label that is not valid UTF-8 decodes to one three byte replacement character per
    // byte (`String::from_utf8_lossy`). The cut has to land inside one of those rather than
    // between two, so the fixture is not safe by luck: the assertion below fails loudly if
    // it ever stops landing there.
    let short_id = blocklist::SourceId::new("hz").expect("an id");
    let mut invalid = Vec::new();
    for _ in 0..2 {
        invalid.push(63u8);
        invalid.extend(std::iter::repeat_n(0xFFu8, 63));
    }
    let invalid_matched = blocklist::Matched {
        origin: blocklist::Origin::Source(&short_id),
        name: &invalid,
        subtree: false,
    };
    let full = format!(
        "blocked by tadoru: list {}, rule {}",
        short_id.as_str(),
        invalid_matched.rule()
    );
    assert!(
        !full.is_char_boundary(255 - 3),
        "the fixture needs to land the cut inside a replacement character"
    );
    let answer = query_of(invalid_matched, tadoru_core::Blocked::Zero, true);
    let text = text_of(&answer);
    assert!(text.len() <= 255, "{}", text.len());
    assert!(text.ends_with("..."), "{text}");
}

/// The operator's own entries beat every list, in both directions.
#[tokio::test]
async fn the_operators_own_entries_win() {
    let service = blocking(
        &["ads.example.com"],
        &["mine.example.net"],
        &["good.ads.example.com"],
        &[],
    );

    // A name the operator blocked, which no list holds.
    let mine = answer_from(
        &service,
        &query_for(b"\x04mine\x07example\x03net\x00", RecordType::A),
    )
    .await;
    assert_eq!(mine.answers.len(), 1);
    assert_eq!(
        mine.answers[0].rdata,
        RData::A(std::net::Ipv4Addr::UNSPECIFIED)
    );

    // A name the operator allowed, under one a list blocks. It is not blocked, so it takes
    // the path any other name takes.
    let good = answer_from(
        &service,
        &query_for(b"\x04good\x03ads\x07example\x03com\x00", RecordType::A),
    )
    .await;
    assert_eq!(good.rcode(), Rcode::NXDOMAIN);
    assert!(good.answers.is_empty());
}

/// A set compiled under settings this revision does not name is not read. Without that, a
/// request between a revision and the next pass answers by a policy nobody is running.
#[tokio::test]
async fn a_set_compiled_under_other_settings_is_not_read() {
    let service = blocking(&["ads.example.com"], &[], &[], &[]);
    // The same source id, and a fingerprint the revision does not name.
    let id = blocklist::SourceId::new("ours").expect("an id");
    service.reload(
        Revision::new(2),
        Settings {
            blocking: Blocking {
                enabled: true,
                ttl: BLOCKED_TTL,
                report: true,
                bypass: Vec::new(),
                entries: Arc::new(blocklist::Rules::empty()),
            },
            groups: Arc::new(Groups::new(
                Group {
                    sources: vec![blocklist::SourceKey::new(
                        id,
                        blocklist::Checksum::new([9u8; 32]),
                    )],
                    ..Group::default()
                },
                Vec::new(),
            )),
            ..settings()
        },
    );

    let message = answer_from(
        &service,
        &query_for(b"\x03ads\x07example\x03com\x00", RecordType::A),
    )
    .await;
    assert_eq!(
        message.rcode(),
        Rcode::NXDOMAIN,
        "a set built for other settings answered a request"
    );
}

/// Two groups answer one name in two ways, in the same second, out of one revision.
///
/// The group of the client that asked decides, and nothing else changed between the two
/// queries.
#[tokio::test]
async fn two_groups_answer_one_name_differently() {
    let service = grouped(&["example.test"], &[], |key| {
        vec![
            Group {
                name: group("kids"),
                sources: vec![key],
                ..Group::default()
            },
            // The same revision, and this group names no list.
            Group {
                name: group("trusted"),
                ..Group::default()
            },
        ]
    });
    let query = query_for(b"\x07example\x04test\x00", RecordType::A);

    let kids = answer_as(&service, &query, "192.0.2.10").await;
    assert_eq!(
        kids.answers[0].rdata,
        RData::A(std::net::Ipv4Addr::UNSPECIFIED),
        "the group that names the source was not blocked"
    );

    let trusted = answer_as(&service, &query, "192.0.2.11").await;
    assert_eq!(
        trusted.answers[0].rdata,
        RData::A(std::net::Ipv4Addr::new(192, 168, 1, 1)),
        "a group that names no source was blocked by another group's source"
    );
}

/// A group with `blocking = false` tests nothing: not its own entries, not the baseline
/// entries, and not the source it names. The row reads `group-off` rather than `applied`,
/// so a query log cannot look like a name nobody listed.
#[tokio::test]
async fn a_group_with_blocking_off_tests_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = query_log(dir.path());
    let service = grouped(&["example.test"], &["example.test"], |key| {
        vec![Group {
            name: group("off"),
            sources: vec![key],
            blocking: false,
            entries: Arc::new(rules_of(&["example.test"], &[]).0),
            ..Group::default()
        }]
    })
    .with_query_log(telemetry.log.clone());

    let message = answer_as(
        &service,
        &query_for(b"\x07example\x04test\x00", RecordType::A),
        "192.0.2.10",
    )
    .await;
    assert_eq!(
        message.answers[0].rdata,
        RData::A(std::net::Ipv4Addr::new(192, 168, 1, 1)),
        "three rules blocked a name for a group that tests nothing"
    );

    let rows = wait_for_rows(&telemetry.store, 1);
    assert_eq!(rows[0].policy, query_log::PolicyState::GroupOff);
    assert_eq!(
        rows[0].block_group, None,
        "nothing blocked the name, so no group owns the answer"
    );
}

/// A group's own allow entry cancels a baseline block entry, and the baseline still blocks
/// a name the group says nothing about. The whole path, rather than `blocklist::decide`
/// alone: the two tiers have to arrive in the right order.
#[tokio::test]
async fn a_groups_allow_entry_beats_a_baseline_block() {
    let service = grouped(&[], &["example.test", "ads.example.com"], |_| {
        vec![Group {
            name: group("trusted"),
            entries: Arc::new(rules_of(&[], &["example.test"]).0),
            ..Group::default()
        }]
    });

    let allowed = answer_as(
        &service,
        &query_for(b"\x07example\x04test\x00", RecordType::A),
        "192.0.2.10",
    )
    .await;
    assert_eq!(
        allowed.answers[0].rdata,
        RData::A(std::net::Ipv4Addr::new(192, 168, 1, 1)),
        "a baseline block beat the group's allow entry"
    );

    let blocked = answer_as(
        &service,
        &query_for(b"\x03ads\x07example\x03com\x00", RecordType::A),
        "192.0.2.10",
    )
    .await;
    assert_eq!(
        blocked.answers[0].rdata,
        RData::A(std::net::Ipv4Addr::UNSPECIFIED),
        "one allow entry turned the whole baseline tier off"
    );
}

/// Each group answers a blocked name with what that group asked for, rather than with the
/// `blocking.toml` answer.
#[tokio::test]
async fn each_group_answers_a_block_its_own_way() {
    let service = grouped(&["example.test"], &[], |key| {
        vec![
            Group {
                name: group("kids"),
                sources: vec![key.clone()],
                blocked: tadoru_core::Blocked::V4(std::net::Ipv4Addr::new(10, 0, 0, 1)),
                ..Group::default()
            },
            Group {
                name: group("guests"),
                sources: vec![key],
                blocked: tadoru_core::Blocked::NxDomain,
                ..Group::default()
            },
        ]
    });
    let query = query_for(b"\x07example\x04test\x00", RecordType::A);

    let kids = answer_as(&service, &query, "192.0.2.10").await;
    assert_eq!(
        kids.answers[0].rdata,
        RData::A(std::net::Ipv4Addr::new(10, 0, 0, 1))
    );

    let guests = answer_as(&service, &query, "192.0.2.11").await;
    assert_eq!(guests.rcode(), Rcode::NXDOMAIN);
    assert!(guests.answers.is_empty());
}

/// A blocked row names the group that blocked, and names nothing once the operator turns
/// client storage off. A group of one machine is that machine's name.
#[tokio::test]
async fn a_blocked_row_names_the_group_until_clients_go_off() {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = query_log(dir.path());
    let service = grouped(&["example.test"], &[], |key| {
        vec![Group {
            name: group("kids"),
            sources: vec![key],
            ..Group::default()
        }]
    })
    .with_query_log(telemetry.log.clone());
    let query = query_for(b"\x07example\x04test\x00", RecordType::A);

    answer_as(&service, &query, "192.0.2.10").await;
    let rows = wait_for_rows(&telemetry.store, 1);
    assert_eq!(rows[0].block_group.as_deref(), Some("kids"));

    // One field changed, so the group list and the client table are the ones that answered
    // the first query.
    service.reload(
        Revision::new(2),
        Settings {
            privacy: query_log::Privacy {
                store_clients: false,
                ..query_log::Privacy::STORE_ALL
            },
            ..settings_of(&service)
        },
    );
    answer_as(&service, &query, "192.0.2.10").await;

    // Counted rather than indexed, because the reader returns the newest row first.
    let rows = wait_for_rows(&telemetry.store, 2);
    assert!(
        rows.iter()
            .all(|row| row.source == query_log::Source::Blocked),
        "the second query was not blocked"
    );
    assert_eq!(
        rows.iter().filter(|row| row.block_group.is_some()).count(),
        1,
        "the group names the machine the operator asked not to store"
    );
}

/// Every row names the group of its client, blocked or not, and `default` for a client no
/// entry claims. With `store_clients` off, the row names none.
#[tokio::test]
async fn every_row_names_the_group_until_clients_go_off() {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = query_log(dir.path());
    let service = grouped(&[], &[], |_| {
        vec![Group {
            name: group("kids"),
            ..Group::default()
        }]
    })
    .with_query_log(telemetry.log.clone());
    let query = query_for(b"\x07example\x04test\x00", RecordType::A);

    answer_as(&service, &query, "192.0.2.10").await;
    let rows = wait_for_rows(&telemetry.store, 1);
    assert_eq!(rows[0].client_group.as_deref(), Some("kids"));
    assert_eq!(rows[0].block_group, None, "nothing blocked this query");

    answer_as(&service, &query, "192.0.2.99").await;
    let rows = wait_for_rows(&telemetry.store, 2);
    assert_eq!(rows[0].client_group.as_deref(), Some("default"));

    service.reload(
        Revision::new(2),
        Settings {
            privacy: query_log::Privacy {
                store_clients: false,
                ..query_log::Privacy::STORE_ALL
            },
            ..settings_of(&service)
        },
    );
    answer_as(&service, &query, "192.0.2.10").await;
    let rows = wait_for_rows(&telemetry.store, 3);
    assert_eq!(rows[0].client_group, None, "the group names the machine");
    assert_eq!(
        rows.iter().filter(|row| row.client_group.is_some()).count(),
        2
    );
}

/// A pattern blocks a name no list holds, and the row says a pattern did it.
#[tokio::test]
async fn a_pattern_blocks_a_name_no_list_holds() {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = query_log(dir.path());
    let kids = group("kids");
    let service = grouped(&[], &[], |_| {
        vec![Group {
            name: kids.clone(),
            patterns: patterns_of(&[rule(r"^ad[sv]\.", blocklist::Action::Block)], &kids),
            ..Group::default()
        }]
    })
    .with_query_log(telemetry.log.clone());

    let message = answer_as(
        &service,
        &query_for(b"\x03ads\x07example\x03com\x00", RecordType::A),
        "192.0.2.10",
    )
    .await;
    assert_eq!(
        message.answers[0].rdata,
        RData::A(std::net::Ipv4Addr::UNSPECIFIED),
        "the pattern did not block"
    );

    let rows = wait_for_rows(&telemetry.store, 1);
    assert_eq!(
        rows[0].block_origin,
        Some(query_log::BlockOrigin::Regex),
        "the row does not say a pattern blocked it"
    );
    assert_eq!(rows[0].block_list, None, "a pattern belongs to no list");
    assert_eq!(
        rows[0].block_rule.as_deref(),
        Some(r"^ad[sv]\."),
        "the row carries the pattern as it was written"
    );
    assert_eq!(rows[0].block_group.as_deref(), Some("kids"));

    // Names off takes the pattern out and leaves the origin, the same as a name rule.
    service.reload(
        Revision::new(2),
        Settings {
            privacy: query_log::Privacy {
                store_names: false,
                ..query_log::Privacy::STORE_ALL
            },
            ..settings_of(&service)
        },
    );
    answer_as(
        &service,
        &query_for(b"\x03ads\x07example\x03com\x00", RecordType::A),
        "192.0.2.10",
    )
    .await;
    let rows = wait_for_rows(&telemetry.store, 2);
    assert_eq!(
        rows.iter().filter(|row| row.block_rule.is_some()).count(),
        1,
        "the pattern was stored for a query that asked not to store names"
    );
    assert!(
        rows.iter()
            .all(|row| row.block_origin == Some(query_log::BlockOrigin::Regex)),
        "the origin is not a name, so it stays"
    );
}

/// An allow pattern cancels a block a list already found, because it is the last step of the
/// allow half rather than of the block half.
#[tokio::test]
async fn an_allow_pattern_cancels_a_block_from_a_list() {
    let kids = group("kids");
    let service = grouped(&["example.test", "ads.example.com"], &[], |key| {
        vec![Group {
            name: kids.clone(),
            sources: vec![key],
            patterns: patterns_of(&[rule(r"^example\.test$", blocklist::Action::Allow)], &kids),
            ..Group::default()
        }]
    });

    let allowed = answer_as(
        &service,
        &query_for(b"\x07example\x04test\x00", RecordType::A),
        "192.0.2.10",
    )
    .await;
    assert_eq!(
        allowed.answers[0].rdata,
        RData::A(std::net::Ipv4Addr::new(192, 168, 1, 1)),
        "the list block beat the allow pattern"
    );

    // And the allow pattern is about one name, so the rest of the list still blocks.
    let blocked = answer_as(
        &service,
        &query_for(b"\x03ads\x07example\x03com\x00", RecordType::A),
        "192.0.2.10",
    )
    .await;
    assert_eq!(
        blocked.answers[0].rdata,
        RData::A(std::net::Ipv4Addr::UNSPECIFIED),
        "one allow pattern turned the source off"
    );
}

/// The address of a host that a rule blocks stays out of the additional section of an answer
/// that names the host. Found by review.
#[tokio::test]
async fn a_blocked_host_adds_no_address_to_an_answer() {
    let kids = group("kids");
    let service = grouped(&[], &[], |_| {
        vec![Group {
            name: kids.clone(),
            patterns: patterns_of(
                &[rule(r"^ns\.example\.test$", blocklist::Action::Block)],
                &kids,
            ),
            ..Group::default()
        }]
    });
    let query = query_for(b"\x07example\x04test\x00", RecordType::NS);

    let kept = answer_as(&service, &query, "192.0.2.10").await;
    assert_eq!(kept.answers.len(), 1, "the NS record itself is data");
    assert!(kept.additionals.is_empty(), "{:?}", kept.additionals);

    let other = answer_as(&service, &query, "192.0.2.99").await;
    assert_eq!(
        other.additionals.len(),
        1,
        "a client of no group gets the address"
    );
}

/// A rule that names query types is about those types and no others, `ANY` included.
#[tokio::test]
async fn a_pattern_that_names_types_leaves_another_type_alone() {
    let kids = group("kids");
    let service = grouped(&[], &[], |_| {
        let mut only = rule(r"^example\.test$", blocklist::Action::Block);
        only.qtype = Some(vec![RecordType::AAAA]);
        vec![Group {
            name: kids.clone(),
            patterns: patterns_of(&[only], &kids),
            ..Group::default()
        }]
    });
    // The name this server answers itself, so a query nothing blocks has an answer to read
    // rather than the NXDOMAIN of a server with no forwarder.
    let name = b"\x07example\x04test\x00";

    let six = answer_as(&service, &query_for(name, RecordType::AAAA), "192.0.2.10").await;
    assert_eq!(
        six.answers[0].rdata,
        RData::Aaaa(std::net::Ipv6Addr::UNSPECIFIED),
        "the type the rule names was not blocked"
    );

    let four = answer_as(&service, &query_for(name, RecordType::A), "192.0.2.10").await;
    assert_eq!(
        four.answers[0].rdata,
        RData::A(std::net::Ipv4Addr::new(192, 168, 1, 1)),
        "a rule for AAAA blocked an A query"
    );
}

/// An inverted rule blocks every name the pattern does not match, which is the walled garden.
#[tokio::test]
async fn an_inverted_pattern_blocks_what_it_does_not_match() {
    let kids = group("kids");
    let service = grouped(&[], &[], |_| {
        let mut only = rule(r"^example\.test$", blocklist::Action::Block);
        only.invert = true;
        vec![Group {
            name: kids.clone(),
            patterns: patterns_of(&[only], &kids),
            ..Group::default()
        }]
    });

    // The garden holds the one name this server answers itself.
    let inside = answer_as(
        &service,
        &query_for(b"\x07example\x04test\x00", RecordType::A),
        "192.0.2.10",
    )
    .await;
    assert_eq!(
        inside.answers[0].rdata,
        RData::A(std::net::Ipv4Addr::new(192, 168, 1, 1)),
        "the one name the garden allows was blocked"
    );

    let outside = answer_as(
        &service,
        &query_for(b"\x03ads\x07example\x03com\x00", RecordType::A),
        "192.0.2.10",
    )
    .await;
    assert_eq!(
        outside.answers[0].rdata,
        RData::A(std::net::Ipv4Addr::UNSPECIFIED),
        "everything outside the garden is blocked"
    );
}

/// A rule with its own `mode` answers its way, and the group's answer is what a rule without
/// one gets.
#[tokio::test]
async fn a_patterns_own_mode_beats_the_groups() {
    let kids = group("kids");
    let service = grouped(&[], &[], |_| {
        let mut own = rule(r"^ads\.", blocklist::Action::Block);
        own.mode = Some(tadoru_core::Blocked::NxDomain);
        vec![Group {
            name: kids.clone(),
            blocked: tadoru_core::Blocked::V4(std::net::Ipv4Addr::new(10, 0, 0, 1)),
            patterns: patterns_of(&[own, rule(r"^tracker\.", blocklist::Action::Block)], &kids),
            ..Group::default()
        }]
    });

    let own = answer_as(
        &service,
        &query_for(b"\x03ads\x07example\x03com\x00", RecordType::A),
        "192.0.2.10",
    )
    .await;
    assert_eq!(own.rcode(), Rcode::NXDOMAIN, "the rule's own mode was lost");
    assert!(own.answers.is_empty());

    let shared = answer_as(
        &service,
        &query_for(b"\x07tracker\x04test\x00", RecordType::A),
        "192.0.2.10",
    )
    .await;
    assert_eq!(
        shared.answers[0].rdata,
        RData::A(std::net::Ipv4Addr::new(10, 0, 0, 1)),
        "a rule with no mode of its own takes the group's"
    );
}

/// A dot inside a label is escaped, so a pattern that spells a dot cannot match across two
/// labels.
///
/// One label can hold a dot, and a name written without the escape reads as two labels. Without
/// the escape, `ads.example` as one label and `ads` plus `example` as two produce one text, and
/// one pattern then answers for both. The escape is `%2e`, because a pattern engine walks
/// characters and can start a match after a backslash (`blocklist::escaped_text_of`).
#[tokio::test]
async fn a_dot_inside_a_label_does_not_match_across_labels() {
    let kids = group("kids");
    let service = grouped(&[], &[], |_| {
        vec![Group {
            name: kids.clone(),
            patterns: patterns_of(
                &[rule(r"^ads\.example\.com$", blocklist::Action::Block)],
                &kids,
            ),
            ..Group::default()
        }]
    });

    // Three labels, which is what the pattern is about.
    let three = answer_as(
        &service,
        &query_for(b"\x03ads\x07example\x03com\x00", RecordType::A),
        "192.0.2.10",
    )
    .await;
    assert_eq!(
        three.answers[0].rdata,
        RData::A(std::net::Ipv4Addr::UNSPECIFIED),
        "the name the pattern is about was not blocked"
    );

    // Two labels, the first holding a dot. A different name, so the pattern says nothing
    // about it, and this server holds no record for it either.
    let two = answer_as(
        &service,
        &query_for(b"\x0bads.example\x03com\x00", RecordType::A),
        "192.0.2.10",
    )
    .await;
    assert_eq!(
        two.rcode(),
        Rcode::NXDOMAIN,
        "a dot inside a label matched a pattern about a dot between labels"
    );
    assert!(two.answers.is_empty());
}

/// An allow pattern cancels a block the operator wrote in `blocking.toml`, the same as it
/// cancels one a list holds.
///
/// The baseline tier is the operator's own entries, and it is read before every source. An
/// allow pattern is still the last step of the allow half, so it beats this too.
#[tokio::test]
async fn an_allow_pattern_cancels_a_baseline_block() {
    let kids = group("kids");
    let service = grouped(&[], &["example.test"], |_| {
        vec![Group {
            name: kids.clone(),
            patterns: patterns_of(&[rule(r"^example\.test$", blocklist::Action::Allow)], &kids),
            ..Group::default()
        }]
    });

    let allowed = answer_as(
        &service,
        &query_for(b"\x07example\x04test\x00", RecordType::A),
        "192.0.2.10",
    )
    .await;
    assert_eq!(
        allowed.answers[0].rdata,
        RData::A(std::net::Ipv4Addr::new(192, 168, 1, 1)),
        "the baseline block beat the allow pattern"
    );
}

/// A name rule that blocked keeps its own rule in the row, even where a block pattern
/// matches the same name.
///
/// The block patterns are the end of the block half, so they run only where nothing else
/// blocked. A row that named the pattern would send an operator to `blocking.toml` for a
/// block a list did.
#[tokio::test]
async fn a_name_rule_that_blocked_keeps_its_rule_over_a_pattern() {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = query_log(dir.path());
    let kids = group("kids");
    let service = grouped(&["ads.example.com"], &[], |key| {
        vec![Group {
            name: kids.clone(),
            sources: vec![key],
            patterns: patterns_of(&[rule(r"^ads\.", blocklist::Action::Block)], &kids),
            ..Group::default()
        }]
    })
    .with_query_log(telemetry.log.clone());

    let message = answer_as(
        &service,
        &query_for(b"\x03ads\x07example\x03com\x00", RecordType::A),
        "192.0.2.10",
    )
    .await;
    assert_eq!(
        message.answers[0].rdata,
        RData::A(std::net::Ipv4Addr::UNSPECIFIED)
    );

    let rows = wait_for_rows(&telemetry.store, 1);
    assert_eq!(
        rows[0].block_origin,
        Some(query_log::BlockOrigin::Source),
        "the pattern took a block the list made"
    );
    assert_eq!(rows[0].block_list.as_deref(), Some("strict"));
    assert_eq!(
        rows[0].block_rule.as_deref(),
        Some("*.ads.example.com"),
        "the row carries the pattern rather than the list rule"
    );
}

/// A source with global exceptions stops a block pattern, and a source whose exceptions are
/// its own does not.
///
/// The scope is what the difference is about. A global exception is an allow rule of the
/// whole allow half, so it answers before any pattern runs. An exception scoped to its own
/// source cancels a block of that source and says nothing about the operator's patterns.
#[tokio::test]
async fn a_global_exception_stops_a_block_pattern_and_a_scoped_one_does_not() {
    let kids = group("kids");
    let of = |scope| {
        let kids = kids.clone();
        grouped_over(&[], &["example.test"], scope, &[], move |key| {
            vec![Group {
                name: kids.clone(),
                sources: vec![key],
                patterns: patterns_of(&[rule(r"^example\.test$", blocklist::Action::Block)], &kids),
                ..Group::default()
            }]
        })
    };
    let query = query_for(b"\x07example\x04test\x00", RecordType::A);

    let global = answer_as(&of(blocklist::Exceptions::Global), &query, "192.0.2.10").await;
    assert_eq!(
        global.answers[0].rdata,
        RData::A(std::net::Ipv4Addr::new(192, 168, 1, 1)),
        "a global exception did not stop the pattern"
    );

    let scoped = answer_as(&of(blocklist::Exceptions::Source), &query, "192.0.2.10").await;
    assert_eq!(
        scoped.answers[0].rdata,
        RData::A(std::net::Ipv4Addr::UNSPECIFIED),
        "an exception of one source cancelled a rule the operator wrote"
    );
}

/// An allow source answers a name that a block source blocks, for a group that uses both, and
/// the same name stays blocked for a group that uses the block source alone. The allow source
/// is compiled as `config` hands it over: its body read with the action `allow`, a plain name
/// as any other line, and the global scope. A group whose only source is the allow source
/// takes the fast path, because the allow source holds no block rule, and answers as it does
/// with no source. The search names the allow rule as the one that decides, with the origin
/// `source`. Break: compile the allow source with the block reading, or give it the scope of
/// its own source; count every rule of a set in `tests_nothing`.
#[tokio::test]
async fn an_allow_source_answers_a_name_that_a_block_source_blocks() {
    let compiled = |id: &str, action, scope, inputs: u8| {
        let mut compiler = blocklist::Compiler::new(blocklist::Reading {
            action,
            ..blocklist::Reading::default()
        });
        compiler
            .read_body(b"example.test\n")
            .expect("a body this test wrote");
        let (rules, counts) = compiler.finish();
        Arc::new(blocklist::Compiled {
            id: blocklist::SourceId::new(id).expect("an id"),
            rules,
            scope,
            counts,
            inputs: blocklist::Checksum::new([inputs; 32]),
        })
    };
    let ads = compiled(
        "ads",
        blocklist::Action::Block,
        blocklist::Exceptions::Source,
        21,
    );
    let fixes = compiled(
        "fixes",
        blocklist::Action::Allow,
        blocklist::Exceptions::Global,
        22,
    );
    assert_eq!(
        fixes.rules.block_rules(),
        0,
        "an allow source blocks nothing"
    );
    let (ads_key, fixes_key) = (
        blocklist::SourceKey::of(&ads),
        blocklist::SourceKey::of(&fixes),
    );
    let held = blocklist::Sources::empty()
        .with(Arc::clone(&ads))
        .with(Arc::clone(&fixes));
    let written = vec![
        Group {
            name: group("both"),
            sources: vec![ads_key.clone(), fixes_key.clone()],
            ..Group::default()
        },
        Group {
            name: group("alone"),
            sources: vec![ads_key],
            ..Group::default()
        },
        Group {
            name: group("only"),
            sources: vec![fixes_key],
            ..Group::default()
        },
    ];
    assert!(tests_nothing(
        &written[2],
        &Blocking::default(),
        &held,
        RecordType::A
    ));
    assert!(!tests_nothing(
        &written[0],
        &Blocking::default(),
        &held,
        RecordType::A
    ));

    let mut clients = tadoru_core::Clients::default();
    for (index, group) in written.iter().enumerate() {
        let at = tadoru_core::GroupId::at(index + 1).expect("a small group list");
        let client = clients
            .add(
                ClientName::new(group.name.as_str()).expect("a group name is a client name"),
                at,
            )
            .expect("a small table");
        let address = std::net::IpAddr::from([192, 0, 2, 10 + u8::try_from(index).unwrap()]);
        clients
            .claim_address(address, client)
            .expect("one address once");
    }
    let service = service().with_sources(Arc::new(ArcSwap::from_pointee(held)));
    service.reload(
        Revision::new(1),
        Settings {
            clients: Arc::new(clients),
            groups: Arc::new(Groups::new(Group::default(), written)),
            zones: zoned(),
            ..settings()
        },
    );

    let query = query_for(b"\x07example\x04test\x00", RecordType::A);
    let zone = RData::A(std::net::Ipv4Addr::new(192, 168, 1, 1));
    for (client, want) in [
        ("192.0.2.10", zone.clone()),
        ("192.0.2.11", RData::A(std::net::Ipv4Addr::UNSPECIFIED)),
        ("192.0.2.12", zone),
    ] {
        let message = answer_as(&service, &query, client).await;
        assert_eq!(message.answers[0].rdata, want, "{client}");
    }

    let search = |at: &str| {
        let ask = SearchAsk {
            name: name_of("example.test"),
            qtype: RecordType::A,
            client: SearchClient::Address(at.parse().expect("an address")),
        };
        match service.search(&ask) {
            Searched::Found(search) => search,
            Searched::NoClient => panic!("no client at {at}"),
        }
    };
    let rule = |list: &str| SearchRule {
        origin: query_log::BlockOrigin::Source,
        list: Some(list.to_owned()),
        text: Some(String::from("*.example.test")),
    };
    let both = search("192.0.2.10");
    assert_eq!(both.decision, Decision::Allowed(rule("fixes")));
    let decides: Vec<(blocklist::Action, &SearchRule)> = both
        .matches
        .iter()
        .filter(|entry| entry.effect == blocklist::Effect::Decides)
        .map(|entry| (entry.action, &entry.rule))
        .collect();
    assert_eq!(decides, [(blocklist::Action::Allow, &rule("fixes"))]);
    assert_eq!(
        search("192.0.2.11").decision,
        Decision::Blocked(rule("ads"))
    );
}

/// A pattern belongs to no list, so both places that name a source name the patterns
/// instead: the counter's `source` label and the TXT report.
#[tokio::test]
async fn a_pattern_names_the_patterns_where_a_list_would_be_named() {
    let matched = rule(r"^ads\.", blocklist::Action::Block);
    let hit = Hit::Pattern(&matched);
    assert_eq!(hit.held_by(), blocklist::telemetry::OWN_PATTERNS);
    assert_eq!(hit.held_by(), "(regex)");
    assert_eq!(hit.list(), None, "a pattern named a list");
    assert_eq!(
        report_of(&hit),
        r"blocked by tadoru: list (regex), rule ^ads\."
    );

    // And off the wire, which is what a device reads.
    let kids = group("kids");
    let service = grouped(&[], &[], |_| {
        vec![Group {
            name: kids.clone(),
            patterns: patterns_of(std::slice::from_ref(&matched), &kids),
            ..Group::default()
        }]
    });
    let txt = answer_as(
        &service,
        &query_for(b"\x03ads\x07example\x03com\x00", RecordType::TXT),
        "192.0.2.10",
    )
    .await;
    let RData::Txt(report) = &txt.answers[0].rdata else {
        panic!("TXT rdata that is not TXT");
    };
    assert_eq!(
        report.strings().next().expect("one string"),
        br"blocked by tadoru: list (regex), rule ^ads\."
    );
}

/// A reload can add a pattern, move it to another group and take it away, and each query
/// after it reads the revision that is running.
///
/// The sets travel inside the group, so moving one is moving a field of a group. A test for
/// it is a test that nothing outside the group list caches them.
#[tokio::test]
async fn a_reload_adds_moves_and_removes_a_pattern() {
    let kids = group("kids");
    let guests = group("guests");
    // Two groups and no rules at all, so the first pair of answers is the unblocked one.
    let service = grouped(&[], &[], |_| {
        vec![
            Group {
                name: kids.clone(),
                ..Group::default()
            },
            Group {
                name: guests.clone(),
                ..Group::default()
            },
        ]
    });
    let query = query_for(b"\x03ads\x07example\x03com\x00", RecordType::A);
    let blocked = |message: &Message<'_>| {
        message
            .answers
            .first()
            .is_some_and(|answer| answer.rdata == RData::A(std::net::Ipv4Addr::UNSPECIFIED))
    };

    // A pattern for one group at a time, in three revisions: nobody, then `kids`, then
    // `guests`, then nobody again.
    let revisions = [
        (1, None),
        (2, Some(&kids)),
        (3, Some(&guests)),
        (4, None::<&tadoru_core::GroupName>),
    ];
    for (revision, holder) in revisions {
        let running = settings_of(&service);
        let rest = [&kids, &guests]
            .map(|name| Group {
                name: name.clone(),
                patterns: match holder == Some(name) {
                    true => patterns_of(&[rule(r"^ads\.", blocklist::Action::Block)], name),
                    false => blocklist::GroupPatterns::default(),
                },
                ..Group::default()
            })
            .to_vec();
        service.reload(
            Revision::new(revision),
            Settings {
                groups: Arc::new(Groups::new(Group::default(), rest)),
                ..running
            },
        );

        let for_kids = answer_as(&service, &query, "192.0.2.10").await;
        let for_guests = answer_as(&service, &query, "192.0.2.11").await;
        assert_eq!(
            blocked(&for_kids),
            holder == Some(&kids),
            "revision {revision} answered kids wrongly"
        );
        assert_eq!(
            blocked(&for_guests),
            holder == Some(&guests),
            "revision {revision} answered guests wrongly"
        );
    }
}

/// A bypassed client and a group with blocking off reach no pattern, the same as they reach
/// no list.
#[tokio::test]
async fn a_pattern_is_not_tested_for_a_bypass_or_a_group_that_is_off() {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = query_log(dir.path());
    let kids = group("kids");
    let service = grouped(&[], &[], |_| {
        vec![Group {
            name: kids.clone(),
            blocking: false,
            patterns: patterns_of(&[rule(r"^example\.test$", blocklist::Action::Block)], &kids),
            ..Group::default()
        }]
    })
    .with_query_log(telemetry.log.clone());
    // The name this server answers itself, so a query the pattern never reached has an
    // answer to read.
    let query = query_for(b"\x07example\x04test\x00", RecordType::A);

    let off = answer_as(&service, &query, "192.0.2.10").await;
    assert_eq!(
        off.answers[0].rdata,
        RData::A(std::net::Ipv4Addr::new(192, 168, 1, 1)),
        "a group that tests nothing tested a pattern"
    );
    let rows = wait_for_rows(&telemetry.store, 1);
    assert_eq!(rows[0].policy, query_log::PolicyState::GroupOff);

    // The same group with blocking on, and the client in `bypass` instead.
    let running = settings_of(&service);
    let groups = Groups::new(
        Group::default(),
        vec![Group {
            blocking: true,
            ..running
                .groups
                .at(tadoru_core::GroupId::at(1).unwrap())
                .clone()
        }],
    );
    service.reload(
        Revision::new(2),
        Settings {
            blocking: Blocking {
                bypass: vec![dns_proto::IpNet::parse("192.0.2.10/32").expect("a subnet")],
                ..running.blocking.clone()
            },
            groups: Arc::new(groups),
            ..running
        },
    );

    let bypassed = answer_as(&service, &query, "192.0.2.10").await;
    assert_eq!(
        bypassed.answers[0].rdata,
        RData::A(std::net::Ipv4Addr::new(192, 168, 1, 1)),
        "a bypassed client was blocked by a pattern"
    );
    let rows = wait_for_rows(&telemetry.store, 2);
    assert_eq!(
        rows.iter()
            .filter(|row| row.policy == query_log::PolicyState::Bypassed)
            .count(),
        1
    );
}

/// A two-question message is a format error, and a blocked name in it changes nothing. A
/// blocked answer to a message this server cannot answer is a protocol error dressed as
/// policy.
#[tokio::test]
async fn a_two_question_message_is_still_a_format_error() {
    let service = blocking(&["ads.example.com"], &[], &[], &[]);
    let mut query = query_for(b"\x03ads\x07example\x03com\x00", RecordType::A);
    // Say there are two questions, and append the same one again.
    query[4] = 0;
    query[5] = 2;
    let question = query[12..].to_vec();
    query.extend_from_slice(&question);

    let message = answer_from(&service, &query).await;
    assert_eq!(message.rcode(), Rcode::FORMERR);
    assert!(message.answers.is_empty());
}

/// A blocked name never reaches an upstream, which is the privacy half of blocking: with the
/// test after the cache, the first query for every blocked name still tells a stranger's
/// resolver what somebody's television asks for.
///
/// The upstream counts what it was asked, because a test that only reads the answer passes
/// against a server that asks upstream and then throws the answer away. Found by review.
#[tokio::test]
async fn a_blocked_name_never_reaches_an_upstream() {
    let (upstream, asked) = counting_upstream([203, 0, 113, 9]).await;
    let service = blocking(&["ads.example.com"], &[], &[], &[]);
    service.reload(
        Revision::new(1),
        Settings {
            forwarding: Forwarding::to(vec![upstream]),
            ..settings_of(&service)
        },
    );

    let blocked = answer_from(
        &service,
        &query_for(b"\x03ads\x07example\x03com\x00", RecordType::A),
    )
    .await;
    assert_eq!(
        blocked.answers[0].rdata,
        RData::A(std::net::Ipv4Addr::UNSPECIFIED)
    );
    assert_eq!(
        asked.load(Ordering::Relaxed),
        0,
        "a blocked name was asked upstream"
    );

    // Every type, not the A question alone. An empty answer and a refusal are answers
    // this server made up too, so neither can be a question somebody else saw.
    for qtype in [
        RecordType::AAAA,
        RecordType::ANY,
        RecordType::MX,
        RecordType::AXFR,
        RecordType::IXFR,
    ] {
        answer_from(
            &service,
            &query_for(b"\x03ads\x07example\x03com\x00", qtype),
        )
        .await;
    }
    assert_eq!(
        asked.load(Ordering::Relaxed),
        0,
        "some type of question about a blocked name reached an upstream"
    );

    // And a name nobody blocked does reach it, so the counter is counting.
    answer_from(
        &service,
        &query_for(b"\x07example\x03com\x00", RecordType::A),
    )
    .await;
    assert_eq!(asked.load(Ordering::Relaxed), 1);
}

/// A name this server holds a record for is blocked before the record is read.
///
/// The local zone is tested after blocking, so a rule wins over an answer this server
/// owns. The test the placement needs is this one: with the order reversed, the local
/// answer goes out and no rule is ever consulted. Found by review.
#[tokio::test]
async fn a_blocked_name_beats_this_server_own_zone() {
    // `example.test` is the name this build answers itself.
    let service = blocking(&["example.test"], &[], &[], &[]);
    let message = answer_from(
        &service,
        &query_for(b"\x07example\x04test\x00", RecordType::A),
    )
    .await;
    assert_eq!(
        message.answers[0].rdata,
        RData::A(std::net::Ipv4Addr::UNSPECIFIED),
        "the local zone answered a name a rule blocks"
    );
    assert!(
        !message.flags.authoritative(),
        "a blocked answer claims no zone, and the local answer does"
    );
}

/// A name already in the cache is blocked before the cache is read.
///
/// The reverse of `the_cache_does_not_learn_a_block`: that one proves a block never
/// enters the cache, and this one proves a cached answer never leaves it for a name a
/// rule now blocks. With the test after the cache lookup, adding a list does nothing for
/// every name the house asked for in the last hour. Found by review.
#[tokio::test]
async fn a_cached_answer_does_not_beat_a_rule() {
    let (upstream, asked) = counting_upstream([203, 0, 113, 9]).await;
    let service = blocking(&["ads.example.com"], &[], &[], &[]);
    let running = settings_of(&service);

    // First with nothing blocked, so the real answer lands in the cache.
    service.reload(
        Revision::new(1),
        Settings {
            forwarding: Forwarding::to(vec![upstream.clone()]),
            ..settings()
        },
    );
    let query = query_for(b"\x03ads\x07example\x03com\x00", RecordType::A);
    let real = answer_from(&service, &query).await;
    assert_eq!(real.answers[0].rdata, RData::A([203, 0, 113, 9].into()));
    assert_eq!(asked.load(Ordering::Relaxed), 1);

    // Then with the list, which is what an operator adding a source looks like.
    service.reload(
        Revision::new(2),
        Settings {
            forwarding: Forwarding::to(vec![upstream]),
            ..running
        },
    );
    let after = answer_from(&service, &query).await;
    assert_eq!(
        after.answers[0].rdata,
        RData::A(std::net::Ipv4Addr::UNSPECIFIED),
        "the cache answered a name a rule blocks"
    );
    assert_eq!(
        asked.load(Ordering::Relaxed),
        1,
        "the blocked query went out to an upstream"
    );
}

/// The cache learns nothing from a blocked answer, which is what keeps it policy-neutral.
/// Asking as a blocked server and then as one with no lists must give the real
/// answer rather than the block again.
#[tokio::test]
async fn the_cache_does_not_learn_a_block() {
    let upstream = fake_upstream([203, 0, 113, 9]).await;
    let service = blocking(&["ads.example.com"], &[], &[], &[]);
    service.reload(
        Revision::new(1),
        Settings {
            forwarding: Forwarding::to(vec![upstream.clone()]),
            ..settings_of(&service)
        },
    );

    let query = query_for(b"\x03ads\x07example\x03com\x00", RecordType::A);
    let blocked = answer_from(&service, &query).await;
    assert_eq!(
        blocked.answers[0].rdata,
        RData::A(std::net::Ipv4Addr::UNSPECIFIED),
        "the first answer was not the block"
    );

    // The same service with the lists taken away, which is what an allow entry or a
    // removed source looks like to the query path.
    service.reload(
        Revision::new(2),
        Settings {
            forwarding: Forwarding::to(vec![upstream]),
            ..settings()
        },
    );
    let after = answer_from(&service, &query).await;
    assert_eq!(
        after.answers[0].rdata,
        RData::A([203, 0, 113, 9].into()),
        "the cache answered with a block it had learned"
    );
}

/// The wire form of a name, which is what a query and [`Name::parse`] both take.
///
/// The tests below write a chain of names, and a chain written as wire bytes is a chain
/// nobody can read. A label with a dot inside it is not a fixture this file writes.
fn wire_of(text: &str) -> Vec<u8> {
    let mut wire = Vec::new();
    for label in text.split('.').filter(|label| !label.is_empty()) {
        wire.push(u8::try_from(label.len()).expect("a short label"));
        wire.extend_from_slice(label.as_bytes());
    }
    wire.push(0);
    wire
}

/// A name from its text form.
fn name_of(text: &str) -> Name<'static> {
    Name::parse(&wire_of(text), 0)
        .expect("a name this test wrote")
        .0
        .into_owned()
}

/// One alias record of an answer a test writes.
fn alias(owner: &str, target: &str) -> Record<'static> {
    Record {
        name: name_of(owner),
        class: Class::IN,
        ttl: Ttl::new(300).expect("a lifetime this test wrote"),
        rdata: RData::Cname(name_of(target)),
    }
}

/// One address record of an answer a test writes.
fn address_of(owner: &str, address: [u8; 4]) -> Record<'static> {
    Record {
        name: name_of(owner),
        class: Class::IN,
        ttl: Ttl::new(300).expect("a lifetime this test wrote"),
        rdata: RData::A(address.into()),
    }
}

/// A name of three full labels whose every byte prints as an escape, so its presentation form
/// is near a thousand characters. `hop` makes each one different.
fn escaping_name(hop: usize) -> Name<'static> {
    let mut wire = Vec::new();
    for label in 0..3u8 {
        wire.push(63);
        wire.push(u8::try_from(hop).unwrap_or(0));
        wire.extend(std::iter::repeat_n(label, 62));
    }
    wire.push(0);
    Name::parse(&wire, 0)
        .expect("a name this test wrote")
        .0
        .into_owned()
}

/// One DNAME record.
fn dname_record(owner: &str, target: &str) -> Record<'static> {
    Record {
        name: name_of(owner),
        class: Class::IN,
        ttl: Ttl::new(300).expect("a lifetime this test wrote"),
        rdata: RData::Dname(name_of(target)),
    }
}

/// A signature over the records of `covered` at `owner`. The scrub reads the covered type
/// alone, so the other fields hold any value.
fn signature_over(owner: &str, covered: RecordType) -> Record<'static> {
    let signature = dns_proto::Rrsig::new(
        covered,
        dns_proto::Algorithm::ECDSAP256SHA256,
        2,
        300,
        2,
        1,
        7,
        name_of(owner),
        vec![0xAA; 64],
    );
    Record {
        name: name_of(owner),
        class: Class::IN,
        ttl: Ttl::new(300).expect("a lifetime this test wrote"),
        rdata: RData::Rrsig(signature),
    }
}

/// A TXT record at `owner`, holding `text`.
fn text_at(owner: &str, text: &str) -> Record<'static> {
    Record {
        name: name_of(owner),
        class: Class::IN,
        ttl: Ttl::new(300).expect("a lifetime this test wrote"),
        rdata: RData::Txt(
            TxtData::new(
                &[
                    [u8::try_from(text.len()).expect("a short string")].as_slice(),
                    text.as_bytes(),
                ]
                .concat(),
            )
            .expect("a payload this test wrote")
            .into_owned(),
        ),
    }
}

/// A chain of `hops` aliases from `h0.example.com`, with an address at the end of it.
fn long_chain(hops: usize) -> Vec<Record<'static>> {
    let mut records: Vec<Record<'static>> = (0..hops)
        .map(|hop| {
            alias(
                &format!("h{hop}.example.com"),
                &format!("h{}.example.com", hop + 1),
            )
        })
        .collect();
    records.push(address_of(
        &format!("h{hops}.example.com"),
        [203, 0, 113, 5],
    ));
    records
}

/// An upstream that answers every query with these records, and counts the asking.
///
/// The records are given in the order they go into the answer section, so a test can
/// shuffle a chain or put a record in one that no hop of the chain reaches.
async fn answering_upstream(records: Vec<Record<'static>>) -> (Upstream, Arc<AtomicUsize>) {
    answering_upstream_after(Duration::ZERO, records).await
}

/// The same, holding each answer back for `delay`.
///
/// The counter rises when the query arrives rather than when the answer goes out, so a test
/// can wait for the query to be in flight and then change what the server holds.
async fn answering_upstream_after(
    delay: Duration,
    records: Vec<Record<'static>>,
) -> (Upstream, Arc<AtomicUsize>) {
    let socket = tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
    let local = socket.local_addr().unwrap();
    let asked = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&asked);
    tokio::spawn(async move {
        let socket = Arc::new(socket);
        let mut buffer = vec![0u8; 4096];
        while let Ok((len, from)) = socket.recv_from(&mut buffer).await {
            if crate::not_a_query(&buffer[..len]) {
                continue;
            }
            counter.fetch_add(1, Ordering::Relaxed);
            let Ok(query) = Message::parse(&buffer[..len]).map(Message::into_owned) else {
                continue;
            };
            let records = records.clone();
            let socket = Arc::clone(&socket);
            tokio::spawn(async move {
                tokio::time::sleep(delay).await;
                let mut reply = Message::response_to(&query, 4096).into_owned();
                reply.answers = records;
                let mut out = Vec::new();
                reply.write(&mut out).unwrap();
                let _ = socket.send_to(&out, from).await;
            });
        }
    });
    (Upstream::udp([local]), asked)
}

/// A service of the tests that forwards to `upstream`, with a resolution deadline of
/// `resolution`, one attempt of `attempt` at most, and a query deadline of `query`.
fn forwarding_within(
    upstream: Upstream,
    (attempt, resolution, query): (Duration, Duration, Duration),
) -> DnsService {
    let resolution = resolver::Resolution::new(
        resolver::UpstreamClient::new().with_timeout(attempt),
        resolver::RetryPolicy {
            deadline: resolution,
            max_retries: 0,
            backoff: Duration::from_millis(1),
        },
    );
    DnsService::new().built_with(Settings {
        forwarding: Forwarding {
            resolution,
            ..Forwarding::to(vec![upstream])
        },
        deadline: query,
        ..settings()
    })
}

/// The SERVFAIL of a lookup of the server says that nothing answered in time where the
/// resolution ran out of its deadline, where the deadline of the query cut it first, and where
/// its one attempt timed out before either. A SERVFAIL and an NXDOMAIN that an upstream sent
/// say no such thing, and nor does the failure that the failure cache gives back after a
/// timeout. Breaks: leave `timed_out` false in
/// the failure of a forward, take `TimedOut` out of its `matches!`, or leave it false in the
/// cut of `lookup_as_server`.
#[tokio::test]
async fn a_lookup_says_when_nothing_answered_in_time() {
    let silent = tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
    let to_silent = || Upstream::udp([silent.local_addr().unwrap()]);
    let short = Duration::from_millis(300);
    let long = Duration::from_secs(10);
    let target = name_of("silent.example");
    let attempt = forwarding_within(to_silent(), (short, long, long));
    for (what, service) in [
        (
            "the resolution",
            forwarding_within(to_silent(), (long, short, long)),
        ),
        (
            "the query",
            forwarding_within(to_silent(), (long, long, short)),
        ),
        ("the attempt", attempt.clone()),
    ] {
        let looked = tokio::time::timeout(
            Duration::from_secs(5),
            service.flatten_lookup(&target, RecordType::A),
        )
        .await
        .expect("the lookup ends by its deadline");
        assert!(
            matches!(
                looked,
                Lookup::Answered {
                    rcode: Rcode::SERVFAIL,
                    timed_out: true,
                    ..
                }
            ),
            "{what}: {looked:?}"
        );
    }
    // The timeout of the attempt left a failure in the failure cache, which says nothing of
    // time when it is read back.
    let cached = tokio::time::timeout(
        Duration::from_secs(5),
        attempt.flatten_lookup(&target, RecordType::A),
    )
    .await
    .expect("the failure cache answers at once");
    assert!(
        matches!(
            cached,
            Lookup::Answered {
                rcode: Rcode::SERVFAIL,
                timed_out: false,
                ..
            }
        ),
        "the cached failure: {cached:?}"
    );
    for rcode in [Rcode::SERVFAIL, Rcode::NXDOMAIN] {
        let service = forwarding_within(
            Upstream::udp([coded_upstream(rcode).await]),
            (long, long, long),
        );
        let looked = tokio::time::timeout(
            Duration::from_secs(5),
            service.flatten_lookup(&target, RecordType::A),
        )
        .await
        .expect("the upstream answers at once");
        match looked {
            Lookup::Answered {
                rcode: got,
                timed_out,
                ..
            } => {
                assert_eq!(got, rcode, "{rcode}");
                assert!(!timed_out, "{rcode} came from the upstream");
            }
            Lookup::Skipped => panic!("{rcode}: the lookup found no place"),
        }
    }
    drop(silent);
}

/// The one source key the cloaking tests use, so a swapped set answers the group's key.
fn cloaking_key() -> blocklist::SourceKey {
    blocklist::SourceKey::new(
        blocklist::SourceId::new("ours").expect("an id"),
        blocklist::Checksum::new([19u8; 32]),
    )
}

/// That source, holding these names.
fn cloaking_sources(block: &[&str], allow: &[&str]) -> Arc<blocklist::Sources> {
    let key = cloaking_key();
    let (rules, counts) = rules_of(block, allow);
    Arc::new(
        blocklist::Sources::empty().with(Arc::new(blocklist::Compiled {
            id: key.id,
            rules,
            scope: blocklist::Exceptions::Source,
            counts,
            inputs: key.inputs,
        })),
    )
}

/// The chain of a cloaked answer, and the address it ends at.
fn cloaked_chain() -> Vec<Record<'static>> {
    vec![
        alias("metrics.example.com", "cdn.example.net"),
        alias("cdn.example.net", "tracker.adtech.test"),
        address_of("tracker.adtech.test", [203, 0, 113, 5]),
    ]
}

/// A service that forwards to `upstream` and tests these names, with the second test on.
///
/// One source holding `block` and `allow`, named by the default group, so every client is
/// under it. A test that wants a setting changed reloads with one field of
/// [`settings_of`] replaced.
fn cloaking(block: &[&str], allow: &[&str], upstream: Upstream) -> DnsService {
    let held = Arc::new(ArcSwap::new(cloaking_sources(block, allow)));
    let service = service().with_sources(held);
    service.reload(
        Revision::new(1),
        Settings {
            forwarding: Forwarding::to(vec![upstream]),
            groups: Arc::new(Groups::new(
                Group {
                    sources: vec![cloaking_key()],
                    ..Group::default()
                },
                Vec::new(),
            )),
            // The same zone every other test answers from, so a test can put a name this
            // server holds against a rule that blocks it.
            zones: zoned(),
            ..settings()
        },
    );
    service
}

/// A query for the name that the cloaked chain starts at.
fn cloaked_query() -> Vec<u8> {
    query_for(&wire_of("metrics.example.com"), RecordType::A)
}

/// The name the client asked for is on no list, and the name its answer ends at is. The
/// client gets the blocked answer, and the row names the target and the whole chain.
#[tokio::test]
async fn a_cloaked_name_is_blocked() {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = query_log(dir.path());
    let (upstream, _) = answering_upstream(cloaked_chain()).await;
    let service =
        cloaking(&["tracker.adtech.test"], &[], upstream).with_query_log(telemetry.log.clone());

    let message = answer_from(&service, &cloaked_query()).await;

    assert_eq!(message.rcode(), Rcode::NOERROR);
    assert_eq!(
        message.answers[0].rdata,
        RData::A(std::net::Ipv4Addr::UNSPECIFIED),
        "the tracker behind the alias answered for itself"
    );
    let rows = wait_for_rows(&telemetry.store, 1);
    assert_eq!(rows[0].source, query_log::Source::Blocked);
    assert_eq!(
        rows[0].block_name.as_deref(),
        Some("tracker.adtech.test."),
        "the row did not say which name in the chain matched"
    );
    assert_eq!(
        rows[0].chain.as_deref(),
        Some(r#"["metrics.example.com.","cdn.example.net.","tracker.adtech.test."]"#),
        "the chain is the walk, question's name first"
    );
}

/// A blocked name in an answer that no hop of the chain reaches is not tested. This is the
/// case that reading the answer section in order gets wrong.
#[tokio::test]
async fn an_unrelated_record_in_the_answer_is_not_tested() {
    let (upstream, _) = answering_upstream(vec![
        alias("metrics.example.com", "cdn.example.net"),
        address_of("cdn.example.net", [203, 0, 113, 5]),
        // A record about a name the chain never reaches. An upstream sends what it likes.
        address_of("tracker.adtech.test", [203, 0, 113, 9]),
        // And a second chain, of a name nothing in this answer points at. Review asked for
        // this record: an alias of a blocked name reads like a hop, and it is not one.
        alias("other.example.com", "tracker.adtech.test"),
    ])
    .await;
    let service = cloaking(&["tracker.adtech.test"], &[], upstream);

    let message = answer_from(&service, &cloaked_query()).await;

    assert_eq!(message.rcode(), Rcode::NOERROR);
    assert_eq!(
        message.answers[0].rdata,
        RData::Cname(name_of("cdn.example.net")),
        "an answer was blocked for a name its chain does not reach"
    );
}

/// The walk follows CNAME owners, so the order of the records changes nothing.
#[tokio::test]
async fn the_walk_follows_owners_rather_than_the_answer_order() {
    let mut shuffled = cloaked_chain();
    shuffled.reverse();
    let (upstream, _) = answering_upstream(shuffled).await;
    let service = cloaking(&["tracker.adtech.test"], &[], upstream);

    let message = answer_from(&service, &cloaked_query()).await;

    assert_eq!(
        message.answers[0].rdata,
        RData::A(std::net::Ipv4Addr::UNSPECIFIED),
        "a chain written backwards was not walked"
    );
}

/// A hop whose case differs is the same hop. An upstream that wrote a target in capitals
/// does not hide the rest of the chain, because a name comparison folds case (RFC 4343).
#[tokio::test]
async fn a_hop_written_in_capitals_is_still_walked() {
    let (upstream, _) = answering_upstream(vec![
        alias("metrics.example.com", "CDN.EXAMPLE.NET"),
        alias("cdn.example.net", "tracker.adtech.test"),
        address_of("tracker.adtech.test", [203, 0, 113, 5]),
    ])
    .await;
    let service = cloaking(&["tracker.adtech.test"], &[], upstream);

    let message = answer_from(&service, &cloaked_query()).await;

    assert_eq!(
        message.answers[0].rdata,
        RData::A(std::net::Ipv4Addr::UNSPECIFIED),
        "a capital letter in a target ended the walk"
    );
}

/// A name the first test blocks reports no chain, and its query never reaches an upstream.
/// The empty chain column is how a reader tells the two tests apart.
///
/// It does not count the reads of the name. Review was right that the first version of this
/// comment claimed that, and a test at this level cannot see them.
#[tokio::test]
async fn a_name_the_first_test_blocks_reports_no_chain() {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = query_log(dir.path());
    let (upstream, asked) = answering_upstream(cloaked_chain()).await;
    let service =
        cloaking(&["metrics.example.com"], &[], upstream).with_query_log(telemetry.log.clone());

    let message = answer_from(&service, &cloaked_query()).await;

    assert_eq!(
        message.answers[0].rdata,
        RData::A(std::net::Ipv4Addr::UNSPECIFIED)
    );
    assert_eq!(
        asked.load(Ordering::Relaxed),
        0,
        "a name the first test blocks never reaches an upstream"
    );
    let rows = wait_for_rows(&telemetry.store, 1);
    assert_eq!(rows[0].block_name, None, "the first test reported a target");
    assert_eq!(rows[0].chain, None, "the first test reported a chain");
}

/// Two blocked names in one chain, and the first one in chain order is the one reported.
#[tokio::test]
async fn the_first_blocked_target_is_the_one_reported() {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = query_log(dir.path());
    let (upstream, _) = answering_upstream(cloaked_chain()).await;
    let service = cloaking(&["cdn.example.net", "tracker.adtech.test"], &[], upstream)
        .with_query_log(telemetry.log.clone());

    answer_from(&service, &cloaked_query()).await;

    let rows = wait_for_rows(&telemetry.store, 1);
    assert_eq!(
        rows[0].block_name.as_deref(),
        Some("cdn.example.net."),
        "the walk reported a later hop than the one that stopped it"
    );

    // The same two blocked names with the records written backwards. Chain order is the
    // walk's, so the answer is the same one. Review asked for the two halves together: a
    // shuffled answer with one blocked name cannot tell chain order from section order.
    let dir = tempfile::tempdir().unwrap();
    let telemetry = query_log(dir.path());
    let mut shuffled = cloaked_chain();
    shuffled.reverse();
    let (upstream, _) = answering_upstream(shuffled).await;
    let service = cloaking(&["cdn.example.net", "tracker.adtech.test"], &[], upstream)
        .with_query_log(telemetry.log.clone());

    answer_from(&service, &cloaked_query()).await;

    let rows = wait_for_rows(&telemetry.store, 1);
    assert_eq!(
        rows[0].block_name.as_deref(),
        Some("cdn.example.net."),
        "the order of the answer section decided which blocked name was reported"
    );
    assert_eq!(
        rows[0].chain.as_deref(),
        Some(r#"["metrics.example.com.","cdn.example.net.","tracker.adtech.test."]"#),
        "the chain is the whole walk, in the order the walk read it"
    );
}

/// An allow entry exempts the name it is about and nothing else. So an allowed name in the
/// middle of a chain does not clear a blocked name after it, which is the laundering this
/// refuses.
#[tokio::test]
async fn an_allowed_name_in_the_middle_does_not_clear_a_later_block() {
    let (upstream, _) = answering_upstream(cloaked_chain()).await;
    let service = cloaking(&["tracker.adtech.test"], &["cdn.example.net"], upstream);

    let message = answer_from(&service, &cloaked_query()).await;

    assert_eq!(
        message.answers[0].rdata,
        RData::A(std::net::Ipv4Addr::UNSPECIFIED),
        "an allowed hop carried the tracker behind it"
    );
}

/// An allow entry for the name that matched answers the query, because that is the name the
/// entry is about.
#[tokio::test]
async fn an_allow_entry_for_the_final_target_answers_the_query() {
    let (upstream, _) = answering_upstream(cloaked_chain()).await;
    let service = cloaking(&["tracker.adtech.test"], &["tracker.adtech.test"], upstream);

    let message = answer_from(&service, &cloaked_query()).await;

    assert_eq!(message.rcode(), Rcode::NOERROR);
    assert_eq!(
        message.answers[0].rdata,
        RData::Cname(name_of("cdn.example.net")),
        "the allowed chain was blocked anyway"
    );
}

/// A chain of one hop past the bound is refused rather than walked further. The part past
/// the bound is where a tracker hides from this test, so the answer fails closed.
#[tokio::test]
async fn a_chain_past_the_bound_is_refused() {
    // Hops zero to seventeen, so the walk takes sixteen targets and a seventeenth is there.
    let long = long_chain(17);
    let (upstream, _) = answering_upstream(long.clone()).await;
    let service = cloaking(&["nothing.example.com"], &[], upstream);
    let query = query_for(&wire_of("h0.example.com"), RecordType::A);

    let message = answer_from(&service, &query).await;

    assert_eq!(
        message.rcode(),
        Rcode::SERVFAIL,
        "a chain longer than the walk was sent with a name nobody tested in it"
    );

    // The bound itself is answered: sixteen targets and no seventeenth hop.
    let mut inside = long;
    inside.truncate(16);
    inside.push(address_of("h16.example.com", [203, 0, 113, 5]));
    let (upstream, _) = answering_upstream(inside).await;
    let service = cloaking(&["nothing.example.com"], &[], upstream);

    let message = answer_from(&service, &query).await;

    assert_eq!(
        message.rcode(),
        Rcode::NOERROR,
        "a chain the walk covers whole was refused"
    );
}

/// An answer with no alias in it is sent as it is, which is nearly every answer. The walk
/// ends at the first hop.
///
/// What it costs is not measured here. The claim that the walk allocates nothing belongs to the
/// code and to the benchmarks, and this test cannot see an allocation.
#[tokio::test]
async fn an_answer_with_no_alias_is_sent_as_it_is() {
    let (upstream, _) =
        answering_upstream(vec![address_of("metrics.example.com", [203, 0, 113, 5])]).await;
    let service = cloaking(&["tracker.adtech.test"], &[], upstream);

    let message = answer_from(&service, &cloaked_query()).await;

    assert_eq!(message.answers.len(), 1);
    assert_eq!(message.answers[0].rdata, RData::A([203, 0, 113, 5].into()));
}

/// The cache holds the real answer, not the decision. A group with no source
/// reads the chain the upstream sent, and the upstream is asked once.
#[tokio::test]
async fn the_cache_holds_the_real_answer_behind_a_block() {
    let (upstream, asked) = answering_upstream(cloaked_chain()).await;
    let service = cloaking(&["tracker.adtech.test"], &[], upstream.clone());

    let blocked = answer_from(&service, &cloaked_query()).await;
    assert_eq!(
        blocked.answers[0].rdata,
        RData::A(std::net::Ipv4Addr::UNSPECIFIED),
        "the first answer was not the block"
    );

    // The same service with no list at all, which is what another group looks like to the
    // query path.
    service.reload(
        Revision::new(2),
        Settings {
            forwarding: Forwarding::to(vec![upstream]),
            ..settings()
        },
    );
    let after = answer_from(&service, &cloaked_query()).await;

    assert_eq!(
        after.answers[0].rdata,
        RData::Cname(name_of("cdn.example.net")),
        "the cache answered with a block it had learned"
    );
    assert_eq!(
        asked.load(Ordering::Relaxed),
        1,
        "the second query went out to an upstream"
    );
}

/// `cname_blocking = false` sends the answer through, and a policy change takes effect on
/// the next query rather than at the next expiry.
#[tokio::test]
async fn turning_the_second_test_on_takes_effect_on_the_next_query() {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = query_log(dir.path());
    let (upstream, asked) = answering_upstream(cloaked_chain()).await;
    let service =
        cloaking(&["tracker.adtech.test"], &[], upstream).with_query_log(telemetry.log.clone());
    let running = settings_of(&service);
    service.reload(
        Revision::new(1),
        Settings {
            groups: Arc::new(Groups::new(
                Group {
                    cname_blocking: false,
                    ..running.groups.at(tadoru_core::GroupId::DEFAULT).clone()
                },
                Vec::new(),
            )),
            ..running.clone()
        },
    );

    let through = answer_from(&service, &cloaked_query()).await;
    assert_eq!(
        through.answers[0].rdata,
        RData::Cname(name_of("cdn.example.net")),
        "the second test ran with the setting off"
    );
    let rows = wait_for_rows(&telemetry.store, 1);
    assert_eq!(
        rows[0].source,
        query_log::Source::Forwarded,
        "a row said blocked with the setting off"
    );

    // One field changed, and the answer the cache holds is the same one.
    service.reload(Revision::new(2), running);
    let after = answer_from(&service, &cloaked_query()).await;

    assert_eq!(
        after.answers[0].rdata,
        RData::A(std::net::Ipv4Addr::UNSPECIFIED),
        "the setting took effect at the next expiry rather than the next query"
    );
    assert_eq!(
        asked.load(Ordering::Relaxed),
        1,
        "the second query went out to an upstream"
    );
}

/// A DNAME with no CNAME beside it is walked. It is a permitted answer (RFC 6672 section
/// 5.3.1), and a client that knows the type follows it, so the name it rewrites into is a
/// target like any other: a rule that blocks it blocks the answer, and the row names it. The
/// same answer with no rule for the target is sent, the DNAME in it.
///
/// Review corrected this four times. The first version called a tracker behind a DNAME
/// invisible here. The second sent the answer through untested, on the claim that a bare DNAME
/// leads a client nowhere. The third refused it, as a rewrite this build could not read. The
/// maintainer chose on 2026-10-29 to walk it on the resolver's rule.
#[tokio::test]
async fn a_dname_with_no_alias_beside_it_is_walked() {
    // The DNAME and nothing else, which is the answer this is about. The first version added
    // an address for the rewritten name, which no server sends and which made the test a
    // test of another answer. Found by review.
    let bare = || vec![dname_record("example.com", "tracker.adtech.test")];
    let (upstream, _) = answering_upstream(bare()).await;
    let dir = tempfile::tempdir().unwrap();
    let telemetry = query_log(dir.path());
    let service = cloaking(&["metrics.tracker.adtech.test"], &[], upstream)
        .with_query_log(telemetry.log.clone());

    let message = answer_from(&service, &cloaked_query()).await;

    assert_eq!(
        message.answers[0].rdata,
        RData::A(std::net::Ipv4Addr::UNSPECIFIED),
        "a target behind a DNAME went untested"
    );
    let rows = wait_for_rows(&telemetry.store, 1);
    assert_eq!(
        rows[0].block_name.as_deref(),
        Some("metrics.tracker.adtech.test.")
    );
    assert_eq!(
        rows[0].chain.as_deref(),
        Some(r#"["metrics.example.com.","metrics.tracker.adtech.test."]"#)
    );

    let (upstream, _) = answering_upstream(bare()).await;
    let service = cloaking(&["elsewhere.test"], &[], upstream);
    let message = answer_from(&service, &cloaked_query()).await;
    assert_eq!(message.rcode(), Rcode::NOERROR);
    assert_eq!(
        message.answers.len(),
        1,
        "the DNAME, which explains the step"
    );
    assert_eq!(message.answers[0].record_type(), RecordType::DNAME);
}

/// A question for every type is tested through the chain, on the walk the resolver reads. The
/// walk stops `ChainEnd` at an ordinary CNAME for such a question, which is where its answer
/// is, and this walks on, because a forwarder can answer it with the chain walked and the
/// address in it.
#[tokio::test]
async fn an_any_question_is_tested_through_the_chain() {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = query_log(dir.path());
    let (upstream, _) = answering_upstream(cloaked_chain()).await;
    let service =
        cloaking(&["tracker.adtech.test"], &[], upstream).with_query_log(telemetry.log.clone());
    let query = query_for(&wire_of("metrics.example.com"), RecordType::ANY);

    let message = answer_from(&service, &query).await;

    assert!(
        !message
            .answers
            .iter()
            .any(|record| record.name == name_of("tracker.adtech.test")),
        "the tracker behind the alias reached the client: {message:?}"
    );
    let rows = wait_for_rows(&telemetry.store, 1);
    assert_eq!(rows[0].source, query_log::Source::Blocked);
    assert_eq!(rows[0].block_name.as_deref(), Some("tracker.adtech.test."));
}

/// A DNAME of a name the question is not under changes nothing. Only a rewrite of the name
/// the walk stopped at leaves a target untested, and a DNAME never rewrites its own owner
/// (RFC 6672 section 2.3).
#[tokio::test]
async fn a_dname_that_does_not_cover_the_question_is_answered() {
    let (upstream, _) = answering_upstream(vec![
        dname_record("other.example", "adtech.test"),
        dname_record("metrics.example.com", "adtech.test"),
        address_of("metrics.example.com", [203, 0, 113, 5]),
    ])
    .await;
    let service = cloaking(&["tracker.adtech.test"], &[], upstream);

    let message = answer_from(&service, &cloaked_query()).await;

    assert_eq!(
        message.rcode(),
        Rcode::NOERROR,
        "an answer was refused for a DNAME that rewrites no name in it"
    );
}

/// A server that answers from a DNAME sends the CNAME it synthesized beside it (RFC 6672
/// section 3.1). That CNAME is a hop like any other, so the target behind the DNAME is tested.
#[tokio::test]
async fn the_alias_a_dname_answer_carries_is_walked() {
    let (upstream, _) = answering_upstream(vec![
        dname_record("example.com", "adtech.test"),
        // What a conforming server puts beside the DNAME, and what the client follows.
        alias("metrics.example.com", "metrics.adtech.test"),
        address_of("metrics.adtech.test", [203, 0, 113, 5]),
    ])
    .await;
    let service = cloaking(&["metrics.adtech.test"], &[], upstream);

    let message = answer_from(&service, &cloaked_query()).await;

    assert_eq!(
        message.answers[0].rdata,
        RData::A(std::net::Ipv4Addr::UNSPECIFIED),
        "the target of the synthesized alias was not tested"
    );
}

/// The same conforming answer with nothing blocked reaches the client.
///
/// The test above blocks its target, so it returns before the DNAME test runs and passes even
/// where a conforming answer is refused. The walk follows the synthesized CNAME and stops at a
/// name the DNAME owner does not cover, so there is nothing left to refuse. Found by review.
#[tokio::test]
async fn a_dname_with_the_alias_beside_it_is_answered() {
    let (upstream, _) = answering_upstream(vec![
        dname_record("example.com", "adtech.test"),
        alias("metrics.example.com", "metrics.adtech.test"),
        address_of("metrics.adtech.test", [203, 0, 113, 5]),
    ])
    .await;
    let service = cloaking(&["tracker.adtech.test"], &[], upstream);

    let message = answer_from(&service, &cloaked_query()).await;

    assert_eq!(
        message.rcode(),
        Rcode::NOERROR,
        "a DNAME answer carrying the alias it synthesized was refused"
    );
    // The DNAME stays with the alias it synthesized, because `without_volunteered` reads its
    // payload and finds that this answer carries the rewrite the DNAME implies.
    assert_eq!(
        message.answers.len(),
        3,
        "the answer reached the client with a record missing"
    );
}

/// Two aliases of one name are refused. Which one a client follows depends on the order of
/// the answer section, so a harmless target above a blocked one would carry the blocked one
/// past this test.
#[tokio::test]
async fn two_aliases_of_one_name_are_refused() {
    let (upstream, _) = answering_upstream(vec![
        alias("metrics.example.com", "safe.example.net"),
        alias("metrics.example.com", "tracker.adtech.test"),
        address_of("safe.example.net", [203, 0, 113, 5]),
        address_of("tracker.adtech.test", [203, 0, 113, 9]),
    ])
    .await;
    let service = cloaking(&["tracker.adtech.test"], &[], upstream);

    let message = answer_from(&service, &cloaked_query()).await;

    assert_eq!(
        message.rcode(),
        Rcode::SERVFAIL,
        "an answer with two chains was sent, and the order decided which one"
    );

    // The same answer with one of the two aliases taken out, which the upstream and this
    // server both answer. Without it a SERVFAIL from anything else would pass this test.
    // Found by review.
    let (upstream, _) = answering_upstream(vec![
        alias("metrics.example.com", "safe.example.net"),
        address_of("safe.example.net", [203, 0, 113, 5]),
    ])
    .await;
    let service = cloaking(&["tracker.adtech.test"], &[], upstream);

    let one = answer_from(&service, &cloaked_query()).await;

    assert_eq!(
        one.rcode(),
        Rcode::NOERROR,
        "one alias was refused too, so the test above proves nothing"
    );
}

/// The same alias written twice is one alias. It has one next hop, so the walk goes on rather
/// than refusing the answer.
#[tokio::test]
async fn the_same_alias_written_twice_is_walked() {
    let mut twice = cloaked_chain();
    twice.insert(0, alias("metrics.example.com", "cdn.example.net"));
    let (upstream, _) = answering_upstream(twice).await;
    let service = cloaking(&["tracker.adtech.test"], &[], upstream);

    let message = answer_from(&service, &cloaked_query()).await;

    assert_eq!(
        message.answers[0].rdata,
        RData::A(std::net::Ipv4Addr::UNSPECIFIED),
        "a duplicated alias was read as two chains"
    );
}

/// The second test leaves an answer it cannot walk alone for a group with no rule that can
/// block, and refuses it for a group whose rule could block a name the walk never read. Called
/// on the answer itself: the forwarder takes such an answer from no upstream now, so the route
/// test below holds the forwarder, and this holds the gate. Found by review.
#[tokio::test]
async fn a_group_that_blocks_nothing_refuses_no_chain_it_cannot_walk() {
    let wire = query_for(&wire_of("h0.example.com"), RecordType::A);
    let request = Message::parse(&wire).expect("a query this test wrote");
    let question = &request.questions[0];
    let forked = vec![
        alias("h0.example.com", "a.example.net"),
        alias("h0.example.com", "b.example.net"),
        address_of("a.example.net", [203, 0, 113, 5]),
    ];
    let crowded = vec![
        alias("h0.example.com", "a.example.net"),
        alias("a.example.net", "b.example.net"),
        address_of("a.example.net", [203, 0, 113, 5]),
    ];
    let empty: &[&str] = &[];
    for (block, rcode) in [
        (empty, Rcode::NOERROR),
        (&["nothing.example.com"][..], Rcode::SERVFAIL),
    ] {
        let (upstream, _) = answering_upstream(Vec::new()).await;
        let service = cloaking(block, &[], upstream);
        let policy = service.inner.policy.load_full();
        let held = service.inner.sources.load_full();
        let group = policy.settings.group_of(tadoru_core::ClientId::default());
        for records in [long_chain(17), forked.clone(), crowded.clone()] {
            let answer = service.cloaked(
                question,
                Answer {
                    arrived: None,
                    records: records.clone(),
                    ..Answer::code(Rcode::NOERROR)
                },
                group,
                &policy,
                &held,
                false,
            );
            assert_eq!(answer.rcode, rcode, "{block:?} {records:?}");
            if rcode == Rcode::NOERROR {
                assert_eq!(answer.records, records, "{block:?}");
            }
        }
    }
}

/// A chain past the bound is refused where the group blocks nothing too. No rule is read
/// against it, but the scrub and the cache cannot read it either, so the forwarder takes it
/// from no upstream. A chain of sixteen links reaches the client. The first version sent the
/// long chain to a group with no rule.
#[tokio::test]
async fn a_long_chain_is_refused_where_the_group_blocks_nothing_too() {
    let (upstream, _) = answering_upstream(long_chain(17)).await;
    let service = cloaking(&[], &[], upstream.clone());
    // Every way to hold a rule empty, which is what a fresh install looks like. The group of
    // `cloaking` names a source, and a source with no rule in it is still a source.
    service.reload(
        Revision::new(2),
        Settings {
            forwarding: Forwarding::to(vec![upstream]),
            ..settings()
        },
    );
    let query = query_for(&wire_of("h0.example.com"), RecordType::A);

    let message = answer_from(&service, &query).await;

    assert_eq!(
        message.rcode(),
        Rcode::SERVFAIL,
        "a server that blocks nothing sent a chain nothing can read"
    );
    let (upstream, _) = answering_upstream(long_chain(16)).await;
    let within = cloaking(&[], &[], upstream.clone());
    within.reload(
        Revision::new(2),
        Settings {
            forwarding: Forwarding::to(vec![upstream]),
            ..settings()
        },
    );
    let message = answer_from(&within, &query).await;
    assert_eq!(
        (message.rcode(), message.answers.len()),
        (Rcode::NOERROR, 17)
    );
}

/// A query for a CNAME is answered rather than chased. Such a query asks for the alias record
/// itself, so RFC 1034 section 4.3.2 forbids following the chain it starts. `resolver::assemble`
/// reads the same rule, and review found this test breaking it.
#[tokio::test]
async fn a_cname_query_is_answered_rather_than_chased() {
    let (upstream, _) = answering_upstream(cloaked_chain()).await;
    let service = cloaking(&["tracker.adtech.test"], &[], upstream);
    let query = query_for(&wire_of("metrics.example.com"), RecordType::CNAME);

    let message = answer_from(&service, &query).await;

    assert_eq!(
        message.answers[0].rdata,
        RData::Cname(name_of("cdn.example.net")),
        "a query for the alias was answered with a block from behind it"
    );
}

/// The longest name there is fits the query log column that holds one name.
///
/// `state` cannot read `dns_proto`, so the crate that reads both holds the two numbers
/// together, the same as the pattern bound does above. A cut name is a row that names another
/// name, and a cut inside an escape names a third one. Found by
/// review, which found the bound held against a name five characters short of the longest.
#[test]
fn the_longest_name_fits_the_column_that_holds_one() {
    // Four labels of 63, 63, 63 and 61 zero bytes. With a length byte each and the root, that
    // is the 255 bytes a name gets. A zero byte writes as four characters, so the text is
    // 250 times four, plus the dot after each label.
    let mut wire = Vec::new();
    for label in [63usize, 63, 63, 61] {
        wire.push(u8::try_from(label).expect("a short label"));
        wire.resize(wire.len() + label, 0);
    }
    wire.push(0);
    assert_eq!(wire.len(), 255, "the longest a name is on the wire");

    let text = Name::parse(&wire, 0)
        .expect("a name this test wrote")
        .0
        .to_string();

    assert_eq!(text.len(), 1004, "the longest a name prints");
    assert!(
        text.len() <= query_log::MAX_NAME_TEXT,
        "the query log cuts the longest name"
    );
}

/// A rule that cannot block blocks nothing. Each shape here holds rules, and none of them can
/// block this query, so a cloaked chain no rule would test is sent as it arrived. The first
/// version held this with an answer of two aliases of one name, which the second test refused;
/// the forwarder now takes such an answer from no upstream, whatever the group,
/// so a chain to a target only a group that can block blocks holds it
/// instead.
///
/// Review found the first version of the test, which read whether a container was empty.
/// Allow-only rules, a named source the server does not hold, a held source of exceptions only
/// and a block pattern for another query type are all full containers that block nothing. The
/// second round of review found the third shape missing from here.
#[tokio::test]
async fn a_rule_that_cannot_block_leaves_an_answer_alone() {
    // A chain to a target that a group that can block blocks.
    let (upstream, _) = answering_upstream(cloaked_chain()).await;
    let name = Group::default().name;
    let mut other_type = rule(r"^tracker\.adtech\.test$", blocklist::Action::Block);
    other_type.qtype = Some(vec![RecordType::AAAA]);
    let shapes = [
        (
            "a group whose own entries hold an exception and no block",
            Group {
                entries: Arc::new(rules_of(&[], &["safe.example.net"]).0),
                ..Group::default()
            },
            Blocking::default(),
            Arc::new(blocklist::Sources::empty()),
        ),
        (
            "a group naming a source this server does not hold",
            Group {
                sources: vec![cloaking_key()],
                ..Group::default()
            },
            Blocking::default(),
            Arc::new(blocklist::Sources::empty()),
        ),
        (
            // A list of exceptions, which is a compiled set this server holds and reads and
            // which blocks nothing. The first version of this test left it out. Found by
            // review.
            "a held source whose compiled set holds exceptions only",
            Group {
                sources: vec![cloaking_key()],
                ..Group::default()
            },
            Blocking::default(),
            cloaking_sources(&[], &["safe.example.net"]),
        ),
        (
            "a block pattern for a query type this query is not",
            Group {
                patterns: patterns_of(&[other_type], &name),
                ..Group::default()
            },
            Blocking::default(),
            Arc::new(blocklist::Sources::empty()),
        ),
        (
            "baseline entries that hold an exception and no block",
            Group::default(),
            Blocking {
                entries: Arc::new(rules_of(&[], &["safe.example.net"]).0),
                ..Blocking::default()
            },
            Arc::new(blocklist::Sources::empty()),
        ),
    ];

    for (shape, group, blocking, sources) in shapes {
        // The sets this shape holds, which is nothing for every shape but the one about a
        // source. A shape naming a key an empty map does not hold is a source no query reads.
        let service = service().with_sources(Arc::new(ArcSwap::new(sources)));
        service.reload(
            Revision::new(1),
            Settings {
                forwarding: Forwarding::to(vec![upstream.clone()]),
                blocking,
                groups: Arc::new(Groups::new(group, Vec::new())),
                ..settings()
            },
        );

        let message = answer_from(&service, &cloaked_query()).await;

        assert_eq!(
            message.answers.last().map(|record| &record.rdata),
            cloaked_chain().last().map(|record| &record.rdata),
            "{shape} blocked an answer it can never block"
        );
    }

    // The same answer to a group that can block, which is the refusal the shapes above skip.
    let service = cloaking(&["tracker.adtech.test"], &[], upstream);

    let refused = answer_from(&service, &cloaked_query()).await;

    assert_eq!(
        refused.answers[0].rdata,
        RData::A(std::net::Ipv4Addr::UNSPECIFIED),
        "nothing blocks this answer, so the shapes above prove nothing"
    );
}

/// Two groups over one cached answer. The group with the second test on gets the block, and
/// the group with it off gets what the upstream sent, out of the same cache entry. The cache
/// holds the answer rather than the decision, so the setting is free to be per
/// group.
#[tokio::test]
async fn one_cached_answer_serves_a_group_with_the_test_off_and_one_with_it_on() {
    let (upstream, asked) = answering_upstream(cloaked_chain()).await;
    let service = cloaking(&["tracker.adtech.test"], &[], upstream);
    let running = settings_of(&service);
    let strict = running.groups.at(tadoru_core::GroupId::DEFAULT).clone();

    // One named client in a second group, which holds the same source with the test off.
    let mut clients = tadoru_core::Clients::default();
    let client = clients
        .add(
            ClientName::new("loose").expect("a name this test wrote"),
            tadoru_core::GroupId::at(1).expect("a group list of one"),
        )
        .expect("a small table");
    clients
        .claim_address(std::net::IpAddr::from([192, 0, 2, 11]), client)
        .expect("one address once");
    service.reload(
        Revision::new(2),
        Settings {
            clients: Arc::new(clients),
            groups: Arc::new(Groups::new(
                strict.clone(),
                vec![Group {
                    name: group("loose"),
                    cname_blocking: false,
                    ..strict
                }],
            )),
            ..running
        },
    );

    let blocked = answer_as(&service, &cloaked_query(), "192.0.2.9").await;
    let through = answer_as(&service, &cloaked_query(), "192.0.2.11").await;

    assert_eq!(
        blocked.answers[0].rdata,
        RData::A(std::net::Ipv4Addr::UNSPECIFIED),
        "the group with the test on was not given the block"
    );
    assert_eq!(
        through.answers[0].rdata,
        RData::Cname(name_of("cdn.example.net")),
        "the group with the test off was given the block of another group"
    );
    assert_eq!(
        asked.load(Ordering::Relaxed),
        1,
        "the second group went out to an upstream of its own"
    );
}

/// A query tests the lists the server held when it arrived. A refresh that commits while the
/// query waits on an upstream does not change its answer, because the query reads the sources
/// once. Found by review.
#[tokio::test]
async fn a_list_that_commits_while_a_query_waits_is_not_read_by_it() {
    let (upstream, asked) =
        answering_upstream_after(Duration::from_millis(200), cloaked_chain()).await;
    let service = cloaking(&[], &[], upstream);
    let waiting = {
        let service = service.clone();
        tokio::spawn(async move { answer_from(&service, &cloaked_query()).await })
    };

    // Wait for the query to reach the upstream, so the swap lands after the query read the
    // sources rather than before. A sleep on its own would race a loaded machine.
    while asked.load(Ordering::Relaxed) == 0 {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    service
        .inner
        .sources
        .store(cloaking_sources(&["tracker.adtech.test"], &[]));

    let message = waiting.await.expect("the query answered");

    assert_eq!(
        message.answers[0].rdata,
        RData::Cname(name_of("cdn.example.net")),
        "a list that arrived mid-query blocked it"
    );

    // The next query reads the set that committed. Without this the test would pass on a
    // set that blocks nothing. The name is the second hop of the same chain, so the walk from
    // it reaches the blocked target.
    let after = answer_from(
        &service,
        &query_for(&wire_of("cdn.example.net"), RecordType::A),
    )
    .await;

    assert_eq!(
        after.answers[0].rdata,
        RData::A(std::net::Ipv4Addr::UNSPECIFIED),
        "the committed set blocked nothing, so the test above proves nothing"
    );
}

/// A hop past the bound that goes back into the chain is not an untested name, so the answer
/// is sent. Only a name no rule was read against is worth a refusal. Found by review.
#[tokio::test]
async fn a_hop_past_the_bound_that_loops_back_is_answered() {
    // Sixteen hops, and the sixteenth points back at the first. Every name went through a
    // rule, and the walk still stopped at the bound.
    let mut looping: Vec<Record<'static>> = (0..16)
        .map(|hop| {
            alias(
                &format!("h{hop}.example.com"),
                &format!("h{}.example.com", hop + 1),
            )
        })
        .collect();
    looping.push(alias("h16.example.com", "h1.example.com"));
    let (upstream, _) = answering_upstream(looping).await;
    let service = cloaking(&["nothing.example.com"], &[], upstream);
    let query = query_for(&wire_of("h0.example.com"), RecordType::A);

    let message = answer_from(&service, &query).await;

    assert_eq!(
        message.rcode(),
        Rcode::NOERROR,
        "a chain that came back to a name already tested was refused"
    );
}

/// A failure is not turned into a block. An upstream that fails and sends a CNAME with its
/// failure would otherwise answer one query with a block and the next from the cached
/// failure. Found by review.
#[tokio::test]
async fn a_failure_carrying_an_alias_is_not_blocked() {
    let (upstream, _) = answering_upstream(cloaked_chain()).await;
    let service = cloaking(&["tracker.adtech.test"], &[], upstream);
    let policy = service.inner.policy.load_full();
    let held = service.inner.sources.load_full();
    let group = policy.settings.group_of(tadoru_core::ClientId::default());
    let wire = cloaked_query();
    let request = Message::parse(&wire).expect("a query this test wrote");
    let question = &request.questions[0];

    // The same records under two response codes, which is the whole difference.
    let failed = service.cloaked(
        question,
        Answer {
            arrived: None,
            records: cloaked_chain(),
            ..Answer::code(Rcode::SERVFAIL)
        },
        group,
        &policy,
        &held,
        false,
    );
    let succeeded = service.cloaked(
        question,
        Answer {
            arrived: None,
            records: cloaked_chain(),
            ..Answer::code(Rcode::NOERROR)
        },
        group,
        &policy,
        &held,
        false,
    );

    assert_eq!(failed.rcode, Rcode::SERVFAIL);
    assert_eq!(
        failed.records,
        cloaked_chain(),
        "a failure was answered with a block"
    );
    assert_eq!(
        succeeded.records[0].rdata,
        RData::A(std::net::Ipv4Addr::UNSPECIFIED),
        "the same chain under NOERROR was not blocked, so this test proves nothing"
    );
}

/// A chain too long for the column is left out whole. The queue cuts a long column to its
/// bound, and half a JSON array is a column nothing can read. Found by review.
#[test]
fn a_chain_too_long_for_the_column_is_left_out() {
    // Three labels of bytes that print as an escape each, so one name is near a thousand
    // characters. Sixteen plain names cannot pass the bound, and a name of any byte can
    // (RFC 1035 section 5.1).
    let long: Vec<Name<'static>> = (0..MAX_CHAIN).map(escaping_name).collect();
    let chain = Chain {
        targets: long.clone(),
        stop: Cut::Ended,
    };
    let wire = cloaked_query();
    let request = Message::parse(&wire).expect("a query this test wrote");

    let text = chain_json(&request.questions[0], &chain);

    assert!(
        text.is_none(),
        "a chain longer than the column was written, and the queue cuts it into broken JSON"
    );
    // One hop of the same size fits, so the bound rather than the shape is what left it out.
    let one = Chain {
        targets: vec![long[0].clone()],
        stop: Cut::Ended,
    };
    assert!(chain_json(&request.questions[0], &one).is_some());
}

/// `store_names = false` clears both name columns and leaves the row saying what kind of
/// rule matched, because a chain is a list of names.
#[tokio::test]
async fn store_names_off_clears_the_chain() {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = query_log(dir.path());
    let (upstream, _) = answering_upstream(cloaked_chain()).await;
    let service =
        cloaking(&["tracker.adtech.test"], &[], upstream).with_query_log(telemetry.log.clone());
    service.reload(
        Revision::new(2),
        Settings {
            privacy: query_log::Privacy {
                store_names: false,
                ..query_log::Privacy::STORE_ALL
            },
            ..settings_of(&service)
        },
    );

    answer_from(&service, &cloaked_query()).await;

    let rows = wait_for_rows(&telemetry.store, 1);
    assert_eq!(rows[0].source, query_log::Source::Blocked);
    assert_eq!(rows[0].block_name, None, "a matched name was written");
    assert_eq!(rows[0].chain, None, "a chain of names was written");
    assert_eq!(
        rows[0].block_origin,
        Some(query_log::BlockOrigin::Source),
        "the column under neither switch went with them"
    );
}

/// A fake upstream in the test process, so forwarding can be tested
/// without the network.
/// An upstream that answers with one response code and no records.
async fn fake_upstream_with_code(rcode: Rcode) -> Upstream {
    let socket = tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
    let local = socket.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buffer = vec![0u8; 4096];
        while let Ok((len, from)) = socket.recv_from(&mut buffer).await {
            if crate::not_a_query(&buffer[..len]) {
                continue;
            }
            let Ok(query) = Message::parse(&buffer[..len]) else {
                continue;
            };
            let mut reply = Message::response_to(&query, 1232).into_owned();
            reply.set_rcode(rcode);
            let mut out = Vec::new();
            reply.write(&mut out).unwrap();
            let _ = socket.send_to(&out, from).await;
        }
    });
    Upstream::udp([local])
}

/// An upstream that answers every query with an alias and the address at
/// its target, and counts what it was asked.
async fn aliasing_upstream(target: &[u8], address: [u8; 4]) -> (Upstream, Arc<AtomicUsize>) {
    let socket = tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
    let local = socket.local_addr().unwrap();
    let asked = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&asked);
    let target = Name::parse(target, 0).unwrap().0.into_owned();
    tokio::spawn(async move {
        let mut buffer = vec![0u8; 4096];
        while let Ok((len, from)) = socket.recv_from(&mut buffer).await {
            if crate::not_a_query(&buffer[..len]) {
                continue;
            }
            counter.fetch_add(1, Ordering::Relaxed);
            let Ok(query) = Message::parse(&buffer[..len]) else {
                continue;
            };
            let asked_for = query.questions[0].name.clone().into_owned();
            let mut reply = Message::response_to(&query, 1232).into_owned();
            reply.answers.push(Record {
                name: asked_for,
                class: Class::IN,
                ttl: Ttl::new(300).unwrap(),
                rdata: RData::Cname(target.clone()),
            });
            reply.answers.push(Record {
                name: target.clone(),
                class: Class::IN,
                ttl: Ttl::new(300).unwrap(),
                rdata: RData::A(address.into()),
            });
            let mut out = Vec::new();
            reply.write(&mut out).unwrap();
            let _ = socket.send_to(&out, from).await;
        }
    });
    (Upstream::udp([local]), asked)
}

/// An upstream that answers slowly, so a test can hold several queries in
/// flight at once, and counts what it was asked.
async fn slow_upstream(delay: Duration, address: [u8; 4]) -> (Upstream, Arc<AtomicUsize>) {
    let socket = tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
    let local = socket.local_addr().unwrap();
    let asked = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&asked);
    tokio::spawn(async move {
        let socket = Arc::new(socket);
        let mut buffer = vec![0u8; 4096];
        while let Ok((len, from)) = socket.recv_from(&mut buffer).await {
            if crate::not_a_query(&buffer[..len]) {
                continue;
            }
            counter.fetch_add(1, Ordering::Relaxed);
            let Ok(query) = Message::parse(&buffer[..len]).map(Message::into_owned) else {
                continue;
            };
            let socket = Arc::clone(&socket);
            tokio::spawn(async move {
                tokio::time::sleep(delay).await;
                let mut reply = Message::response_to(&query, 1232).into_owned();
                reply.answers.push(Record {
                    name: query.questions[0].name.clone().into_owned(),
                    class: Class::IN,
                    ttl: Ttl::new(300).unwrap(),
                    rdata: RData::A(address.into()),
                });
                let mut out = Vec::new();
                reply.write(&mut out).unwrap();
                let _ = socket.send_to(&out, from).await;
            });
        }
    });
    (Upstream::udp([local]), asked)
}

/// An upstream that denies every name it is asked about, and counts the
/// asking. `rcode` chooses which denial: NXDOMAIN, or NOERROR for a NODATA.
async fn denying_upstream(rcode: Rcode) -> (Upstream, Arc<AtomicUsize>) {
    let socket = tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
    let local = socket.local_addr().unwrap();
    let asked = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&asked);
    tokio::spawn(async move {
        let mut buffer = vec![0u8; 4096];
        while let Ok((len, from)) = socket.recv_from(&mut buffer).await {
            if crate::not_a_query(&buffer[..len]) {
                continue;
            }
            counter.fetch_add(1, Ordering::Relaxed);
            let Ok(query) = Message::parse(&buffer[..len]) else {
                continue;
            };
            let mut reply = Message::response_to(&query, 1232).into_owned();
            reply.set_rcode(rcode);
            // The zone above the name, which is where a real denial's SOA comes from. An
            // NXDOMAIN carrying the queried name's own SOA says that name is a zone apex,
            // and an apex exists, so `resolver::cacheable` refuses such an answer. This
            // fixture sent it until review asked for the rule.
            let zone = query.questions[0]
                .name
                .parent()
                .unwrap_or_else(|| query.questions[0].name.clone())
                .into_owned();
            reply.authorities.push(Record {
                name: zone,
                class: Class::IN,
                ttl: Ttl::new(3_600).unwrap(),
                rdata: RData::Soa(dns_proto::Soa {
                    mname: Name::parse(b"\x03ns1\x03com\x00", 0)
                        .unwrap()
                        .0
                        .into_owned(),
                    rname: Name::parse(b"\x04root\x03com\x00", 0)
                        .unwrap()
                        .0
                        .into_owned(),
                    serial: dns_proto::Serial::new(1),
                    refresh: 7_200,
                    retry: 3_600,
                    expire: 604_800,
                    minimum: 300,
                }),
            });
            let mut out = Vec::new();
            reply.write(&mut out).unwrap();
            let _ = socket.send_to(&out, from).await;
        }
    });
    (Upstream::udp([local]), asked)
}

/// An upstream that answers with `address` and counts what it was asked.
async fn counting_upstream(address: [u8; 4]) -> (Upstream, Arc<AtomicUsize>) {
    let socket = tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
    let local = socket.local_addr().unwrap();
    let asked = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&asked);
    tokio::spawn(async move {
        let mut buffer = vec![0u8; 4096];
        while let Ok((len, from)) = socket.recv_from(&mut buffer).await {
            if crate::not_a_query(&buffer[..len]) {
                continue;
            }
            counter.fetch_add(1, Ordering::Relaxed);
            let Ok(query) = Message::parse(&buffer[..len]) else {
                continue;
            };
            let mut reply = Message::response_to(&query, 1232).into_owned();
            reply.answers.push(Record {
                name: query.questions[0].name.clone().into_owned(),
                class: Class::IN,
                ttl: Ttl::new(300).unwrap(),
                rdata: RData::A(address.into()),
            });
            let mut out = Vec::new();
            reply.write(&mut out).unwrap();
            let _ = socket.send_to(&out, from).await;
        }
    });
    (Upstream::udp([local]), asked)
}

/// Answer twice through one service, so the second query meets the cache.
///
/// Holding the test zone, because the tests here divide into names this server owns and
/// names it forwards, and a helper without the zone can only test the second kind.
async fn answer_twice(query: &[u8], upstreams: Vec<Upstream>) -> (Vec<u8>, Vec<u8>) {
    let service = serving(zoned(), upstreams);
    let mut first = Vec::new();
    service
        .handle(query, context(Transport::Udp), &mut first)
        .await;
    let mut second = Vec::new();
    service
        .handle(query, context(Transport::Udp), &mut second)
        .await;
    (first, second)
}

async fn fake_upstream(address: [u8; 4]) -> Upstream {
    let socket = tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
    let local = socket.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buffer = vec![0u8; 4096];
        while let Ok((len, from)) = socket.recv_from(&mut buffer).await {
            if crate::not_a_query(&buffer[..len]) {
                continue;
            }
            let Ok(query) = Message::parse(&buffer[..len]) else {
                continue;
            };
            let mut reply = Message::response_to(&query, 1232).into_owned();
            reply.answers.push(Record {
                name: query.questions[0].name.clone().into_owned(),
                class: Class::IN,
                ttl: Ttl::new(300).unwrap(),
                rdata: RData::A(address.into()),
            });
            let mut out = Vec::new();
            reply.write(&mut out).unwrap();
            let _ = socket.send_to(&out, from).await;
        }
    });
    Upstream::udp([local])
}

/// The warn lines that a forwarded query writes, with the policy's `store_names` as given, when
/// the upstream writes the question back in lower case. The label has 26 letters and `example`
/// has seven, so a random case that comes out all lower case is one chance in 2^33.
async fn log_of_a_forward_answered_in_another_case(store_names: bool) -> String {
    let socket = tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
    let at = socket.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buffer = vec![0u8; 4096];
        while let Ok((len, from)) = socket.recv_from(&mut buffer).await {
            if crate::not_a_query(&buffer[..len]) {
                continue;
            }
            let Ok(query) = Message::parse(&buffer[..len]) else {
                continue;
            };
            let mut reply = Message::response_to(&query, 1232).into_owned();
            reply.answers.push(Record {
                name: query.questions[0].name.clone().into_owned(),
                class: Class::IN,
                ttl: Ttl::new(300).unwrap(),
                rdata: RData::A([192, 0, 2, 1].into()),
            });
            let mut out = Vec::new();
            reply.write(&mut out).unwrap();
            // The question goes back in lower case, whatever case it came in.
            let span =
                dns_proto::Header::LEN..dns_proto::Header::LEN + query.questions[0].name.wire_len();
            out[span].make_ascii_lowercase();
            let _ = socket.send_to(&out, from).await;
        }
    });
    let resolution = resolver::Resolution::new(
        resolver::UpstreamClient::new()
            .with_case_marks(Arc::default())
            .with_timeout(Duration::from_millis(300)),
        resolver::RetryPolicy {
            deadline: Duration::from_millis(400),
            max_retries: 0,
            backoff: Duration::from_millis(1),
        },
    );
    let service = DnsService::new().built_with(Settings {
        forwarding: Forwarding {
            resolution,
            ..Forwarding::to(vec![Upstream::udp([at])])
        },
        privacy: query_log::Privacy {
            store_names,
            ..query_log::Privacy::STORE_ALL
        },
        ..settings()
    });
    let (kept, guard) = crate::capture::logging(tracing::Level::WARN);
    let query = query_for(
        b"\x1aabcdefghijklmnopqrstuvwxyz\x07example\x00",
        RecordType::A,
    );
    let mut out = Vec::new();
    service
        .handle(&query, context(Transport::Udp), &mut out)
        .await;
    drop(guard);
    kept.text()
}

/// With `store_names` off, a forwarded query whose reply came back in another case writes the
/// warning and no name. Break: pass `true`
/// to `Request::from_query` in `ask_elsewhere`.
#[tokio::test]
async fn a_reply_in_another_case_names_no_question_when_the_policy_stores_no_names() {
    let log = log_of_a_forward_answered_in_another_case(false).await;
    assert!(log.contains("changed the case of the question"), "{log}");
    assert!(
        !log.to_ascii_lowercase()
            .contains("abcdefghijklmnopqrstuvwxyz"),
        "{log}"
    );
}

/// With `store_names` on, the same warning names the question. Break: pass `false`.
#[tokio::test]
async fn a_reply_in_another_case_names_the_question_when_the_policy_stores_names() {
    let log = log_of_a_forward_answered_in_another_case(true).await;
    assert!(log.contains("changed the case of the question"), "{log}");
    assert!(
        log.contains("name=abcdefghijklmnopqrstuvwxyz.example"),
        "{log}"
    );
}

/// The lines at `warn` that the second blocking test writes as it refuses the answer
/// `records`, with `store_names` as given. The group holds a rule that can block, so the chain
/// is walked. The test is called as the resolver path calls it, because the forwarder itself
/// takes such an answer from no upstream, and a cached one is the way a client meets it.
fn log_of_a_refused_chain(records: Vec<Record<'static>>, store_names: bool) -> String {
    let service = DnsService::new().built_with(Settings {
        privacy: query_log::Privacy {
            store_names,
            ..query_log::Privacy::STORE_ALL
        },
        ..settings()
    });
    let group = Group {
        entries: Arc::new(rules_of(&["tracker.adtech.test"], &[]).0),
        ..Group::default()
    };
    let question = Question {
        name: name_of("metrics.example.com"),
        qtype: RecordType::A,
        qclass: Class::IN,
    };
    let mut answer = Answer::code(Rcode::NOERROR);
    answer.records = records;
    let policy = service.inner.policy.load();
    let (kept, guard) = crate::capture::logging(tracing::Level::WARN);
    let refused = service.cloaked(
        &question,
        answer,
        &group,
        &policy,
        &blocklist::Sources::empty(),
        false,
    );
    drop(guard);
    assert_eq!(refused.rcode, Rcode::SERVFAIL, "the answer is refused");
    kept.text()
}

/// The three answers that have no one chain, each with the reason its line gives.
fn chains_with_no_end() -> [(&'static str, Vec<Record<'static>>); 3] {
    let long: Vec<Record<'static>> =
        std::iter::once(alias("metrics.example.com", "h1.example.net"))
            .chain((1..=MAX_CHAIN + 1).map(|n| {
                alias(
                    &format!("h{n}.example.net"),
                    &format!("h{}.example.net", n + 1),
                )
            }))
            .collect();
    [
        ("alias chain is longer", long),
        (
            "two aliases of one name",
            vec![
                alias("metrics.example.com", "a.example.net"),
                alias("metrics.example.com", "b.example.net"),
            ],
        ),
        (
            "alias owns other data",
            vec![
                alias("metrics.example.com", "a.example.net"),
                address_of("metrics.example.com", [192, 0, 2, 7]),
            ],
        ),
    ]
}

/// Each of the three lines about an alias chain takes the target `resolution`, and each keeps
/// its guard: the name of the question is in the line only with `store_names` on. Break: drop
/// the `target` of one line, or write the name for `false`.
#[test]
fn a_chain_with_no_end_logs_under_the_target_resolution_and_guards_the_name() {
    for (reason, records) in chains_with_no_end() {
        for names in [true, false] {
            let log = log_of_a_refused_chain(records.clone(), names);
            assert!(log.contains(reason), "{reason}: {log}");
            assert!(log.contains(" resolution: "), "{reason}: {log}");
            assert_eq!(
                log.contains("metrics.example.com"),
                names,
                "{reason} with store_names {names}: {log}"
            );
        }
    }
}

/// A record from upstream that does not read as its type reaches the client as it came, beside
/// the record of the same set that reads, and the reply is no failure. Every payload of HINFO,
/// APL, CAA, TLSA, SSHFP, HTTPS and URI passed this way before they had variants. The HTTPS
/// set is the exception: the rebinding check cannot read its hints, so it leaves the answer.
#[tokio::test]
async fn a_record_out_of_shape_from_upstream_leaves_the_rest_of_the_answer() {
    const TYPED: [RecordType; 7] = [
        RecordType::HINFO,
        RecordType::APL,
        RecordType::CAA,
        RecordType::TLSA,
        RecordType::SSHFP,
        RecordType::HTTPS,
        RecordType::URI,
    ];
    let hash = [0xAB; 32];
    let cases: [(RecordType, Vec<u8>, Vec<u8>); 7] = [
        (
            RecordType::HINFO,
            b"\x03ARM\x05Linux".to_vec(),
            b"\x03ARM".to_vec(),
        ),
        (
            RecordType::APL,
            vec![0, 1, 24, 3, 192, 0, 2],
            vec![0, 1, 24, 3, 192],
        ),
        (
            RecordType::CAA,
            b"\x00\x05issueca.example.net".to_vec(),
            b"\x00\x09issue".to_vec(),
        ),
        (
            RecordType::TLSA,
            [&[3, 1, 1][..], &hash].concat(),
            vec![3, 1],
        ),
        (RecordType::SSHFP, [&[4, 2][..], &hash].concat(), vec![4]),
        // A priority and no weight.
        (
            RecordType::URI,
            b"\x00\x0a\x00\x01https://example.com/".to_vec(),
            vec![0, 10, 0],
        ),
        // An `alpn` value that claims nine bytes and holds three. Keys out of order would not
        // do, because they read as a variant and only a zone refuses them.
        (
            RecordType::HTTPS,
            vec![0, 1, 0, 0, 1, 0, 3, 2, b'h', b'2'],
            vec![0, 1, 0, 0, 1, 0, 9, 2, b'h', b'2'],
        ),
    ];
    for (rtype, good, bad) in cases {
        let service = service().with_upstreams(vec![raw_upstream(&good, &bad).await]);
        let query = query_for(b"\x03www\x07example\x03com\x00", rtype);
        let mut out = Vec::new();
        service
            .handle(&query, context(Transport::Udp), &mut out)
            .await;
        let message = Message::parse(&out).unwrap();
        assert_eq!(message.rcode(), Rcode::NOERROR, "{rtype}: {message:?}");
        let mut payloads = Vec::new();
        for record in &message.answers {
            assert_eq!(record.rdata.record_type(), rtype);
            let mut data = Vec::new();
            record.rdata.write(&mut data);
            // The record that reads is its variant, and the one out of shape is opaque.
            let opaque = matches!(record.rdata, RData::Unknown(_));
            if data == good {
                assert_eq!(opaque, !TYPED.contains(&rtype), "{rtype}: {record:?}");
            } else {
                assert!(opaque, "{rtype}: {record:?}");
            }
            payloads.push(data);
        }
        payloads.sort();
        // The rebinding check, on by default, cannot read the hints of an HTTPS record out of
        // shape, so that set leaves the answer whole, as a client would reject it whole.
        let mut expected = match rtype {
            RecordType::HTTPS => Vec::new(),
            _ => vec![good, bad],
        };
        expected.sort();
        assert_eq!(
            payloads, expected,
            "{rtype}: the bytes came back as they went"
        );
        // The cache did not keep the set either, so the next question does not get it.
        if rtype == RecordType::HTTPS {
            let mut out = Vec::new();
            service
                .handle(&query, context(Transport::Udp), &mut out)
                .await;
            let again = Message::parse(&out).unwrap();
            assert!(again.answers.is_empty(), "{again:?}");
        }
    }
}

/// An HTTPS record from upstream whose `ipv4hint` points into this network makes the answer a
/// SERVFAIL, as an A record there does, and one with public hints is served.
#[tokio::test]
async fn a_hint_into_this_network_drops_the_answer() {
    // Priority 1, target `.`, then `alpn=h2` and an `ipv4hint` of one address.
    let hinted = |address: [u8; 4]| {
        [
            &[0, 1, 0, 0, 1, 0, 3, 2, b'h', b'2', 0, 4, 0, 4][..],
            &address,
        ]
        .concat()
    };
    let query = query_for(b"\x03www\x07example\x03com\x00", RecordType::HTTPS);
    let ask = |upstream| async {
        let service = service().with_upstreams(vec![upstream]);
        let mut out = Vec::new();
        service
            .handle(&query, context(Transport::Udp), &mut out)
            .await;
        Message::parse(&out).unwrap().into_owned()
    };
    let refused = ask(raw_upstream(&hinted([192, 0, 2, 1]), &hinted([192, 168, 1, 1])).await).await;
    assert_eq!(refused.rcode(), Rcode::SERVFAIL, "{refused:?}");
    assert!(refused.answers.is_empty());
    let served = ask(raw_upstream(&hinted([192, 0, 2, 1]), &hinted([198, 51, 100, 1])).await).await;
    assert_eq!(served.rcode(), Rcode::NOERROR, "{served:?}");
    assert_eq!(served.answers.len(), 2);
}

/// An upstream that answers each query with two records of the asked type, `good` and `bad`,
/// each payload as it is. A record built here cannot hold a payload that does not read as its
/// type, so each goes out with a private type, and the type is written over afterwards.
async fn raw_upstream(good: &[u8], bad: &[u8]) -> Upstream {
    const PRIVATE: u16 = 65_280;
    let socket = tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
    let local = socket.local_addr().unwrap();
    let payloads = [(PRIVATE, good.to_vec()), (PRIVATE + 1, bad.to_vec())];
    tokio::spawn(async move {
        let mut buffer = vec![0u8; 4096];
        while let Ok((len, from)) = socket.recv_from(&mut buffer).await {
            if crate::not_a_query(&buffer[..len]) {
                continue;
            }
            let Ok(query) = Message::parse(&buffer[..len]) else {
                continue;
            };
            let asked = query.questions[0].qtype;
            let mut reply = Message::response_to(&query, 1232).into_owned();
            for (private, payload) in &payloads {
                let data = dns_proto::UnknownRdata::new(RecordType::new(*private), payload);
                reply.answers.push(Record {
                    name: query.questions[0].name.clone().into_owned(),
                    class: Class::IN,
                    ttl: Ttl::new(300).unwrap(),
                    rdata: RData::Unknown(data.unwrap().into_owned()),
                });
            }
            let mut out = Vec::new();
            reply.write(&mut out).unwrap();
            for (private, _) in &payloads {
                let header = [private.to_be_bytes(), Class::IN.value().to_be_bytes()].concat();
                let at = out.windows(4).position(|bytes| bytes == header).unwrap();
                out[at..at + 2].copy_from_slice(&asked.value().to_be_bytes());
            }
            let _ = socket.send_to(&out, from).await;
        }
    });
    Upstream::udp([local])
}

/// One answer from a server that holds the test zone and forwards the rest.
async fn answer_forwarding(query: &[u8], upstreams: Vec<Upstream>) -> (Response, Vec<u8>) {
    let mut out = Vec::new();
    let response = serving(zoned(), upstreams)
        .handle(query, context(Transport::Udp), &mut out)
        .await;
    (response, out)
}

/// A fake upstream, with the address a `[[forward]]` names it by.
///
/// The same server `fake_upstream` makes, answering with a fixed address, and the socket it
/// listens on. A forward names a destination rather than an `Upstream`, so a test that points
/// one at this server needs the address.
async fn fake_router(address: [u8; 4]) -> (std::net::SocketAddr, Upstream) {
    let upstream = fake_upstream(address).await;
    let socket = socket_at(&upstream.addresses()[0]);
    (socket, upstream)
}

/// A fake router that answers every question with `address`, and the DO and CD bits of each
/// query it received, in order.
async fn bits_router(address: [u8; 4]) -> (std::net::SocketAddr, Arc<Mutex<Vec<(bool, bool)>>>) {
    let socket = tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
    let local = socket.local_addr().unwrap();
    let bits: Arc<Mutex<Vec<(bool, bool)>>> = Arc::default();
    let log = Arc::clone(&bits);
    tokio::spawn(async move {
        let mut buffer = vec![0u8; 4096];
        while let Ok((len, from)) = socket.recv_from(&mut buffer).await {
            if crate::not_a_query(&buffer[..len]) {
                continue;
            }
            let Ok(query) = Message::parse(&buffer[..len]) else {
                continue;
            };
            let dnssec_ok = query.edns.as_ref().is_some_and(|edns| edns.dnssec_ok);
            log.lock()
                .unwrap()
                .push((dnssec_ok, query.flags.checking_disabled()));
            let mut reply = Message::response_to(&query, 1232).into_owned();
            reply.answers.push(Record {
                name: query.questions[0].name.clone().into_owned(),
                class: Class::IN,
                ttl: Ttl::new(300).unwrap(),
                rdata: RData::A(address.into()),
            });
            let mut out = Vec::new();
            reply.write(&mut out).unwrap();
            let _ = socket.send_to(&out, from).await;
        }
    });
    (local, bits)
}

/// An upstream on loopback that answers each question from `table`, by lower-case name and
/// type, with AA clear as a resolver answers. Anything else is NXDOMAIN.
async fn scripted_upstream(
    table: std::collections::HashMap<(String, RecordType), Vec<Record<'static>>>,
) -> (Upstream, Arc<Mutex<Vec<(String, RecordType)>>>) {
    let (local, asked) = scripted_denying(table, Vec::new()).await;
    (Upstream::udp([local]), asked)
}

/// [`scripted_upstream`], whose NXDOMAIN carries `denial` in the authority section, at the
/// address it gives back.
async fn scripted_denying(
    table: std::collections::HashMap<(String, RecordType), Vec<Record<'static>>>,
    denial: Vec<Record<'static>>,
) -> (std::net::SocketAddr, Arc<Mutex<Vec<(String, RecordType)>>>) {
    let socket = tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
    let local = socket.local_addr().unwrap();
    let asked: Arc<Mutex<Vec<(String, RecordType)>>> = Arc::default();
    let log = Arc::clone(&asked);
    tokio::spawn(async move {
        let mut buffer = vec![0u8; 4096];
        while let Ok((len, from)) = socket.recv_from(&mut buffer).await {
            if crate::not_a_query(&buffer[..len]) {
                continue;
            }
            let Some(out) = scripted_reply(&table, &denial, &log, &buffer[..len]) else {
                continue;
            };
            let _ = socket.send_to(&out, from).await;
        }
    });
    (local, asked)
}

/// The reply of a scripted upstream to the bytes of `query`, and its question written to
/// `asked`: the records of `table` for the lower-case name and type, or NXDOMAIN with `denial`
/// in the authority section.
fn scripted_reply(
    table: &std::collections::HashMap<(String, RecordType), Vec<Record<'static>>>,
    denial: &[Record<'static>],
    asked: &Mutex<Vec<(String, RecordType)>>,
    query: &[u8],
) -> Option<Vec<u8>> {
    let query = Message::parse(query).ok()?;
    let question = query.questions.first()?;
    let key = (question.name.to_string().to_lowercase(), question.qtype);
    asked.lock().unwrap().push(key.clone());
    let mut reply = Message::response_to(&query, 1232).into_owned();
    match table.get(&key) {
        // An NSEC or NSEC3 record, and a signature over one, go in the authority section,
        // where a proof travels.
        Some(records) => {
            let (authorities, answers) = records.iter().cloned().partition(|record| {
                let rtype = match &record.rdata {
                    RData::Rrsig(rrsig) => rrsig.type_covered(),
                    _ => record.record_type(),
                };
                matches!(rtype, RecordType::NSEC | RecordType::NSEC3)
            });
            reply.answers = answers;
            reply.authorities = authorities;
        }
        None => {
            reply.set_rcode(Rcode::NXDOMAIN);
            reply.authorities = denial.to_vec();
        }
    }
    let mut out = Vec::new();
    reply.write(&mut out).unwrap();
    Some(out)
}

/// What a route validates with: `anchor` as the root's trust point, a clock a time client
/// set, and an empty chain store.
fn validating(anchor: resolver::TrustAnchors) -> Arc<resolver::Validator> {
    let clock = tadoru_core::ClockGate::new(std::time::UNIX_EPOCH, Instant::now(), Duration::ZERO);
    clock.witness();
    Arc::new(resolver::Validator {
        anchors: Arc::new(resolver::Anchors::new(anchor)),
        chain: Arc::new(resolver::Chain::default()),
        clock: Arc::new(clock),
        grace_names: Vec::new(),
        negative: Arc::default(),
        support: resolver::Support::default(),
        failure_ttl: Duration::from_secs(60),
        aggressive: true,
    })
}

/// A signed root and a signed `example` behind one upstream, with `www.example` as the
/// records `www` gives, and a service that forwards there and validates.
async fn signed_forwarding(
    www: impl FnOnce(&resolver::testing::Signed) -> Vec<Record<'static>>,
) -> (DnsService, Arc<Mutex<Vec<(String, RecordType)>>>) {
    let root = resolver::testing::Signed::around_now(".");
    let example = resolver::testing::Signed::around_now("example");
    let mut table = std::collections::HashMap::new();
    table.insert((".".to_string(), RecordType::DNSKEY), root.key_set());
    table.insert(
        ("example.".to_string(), RecordType::DS),
        root.sign(vec![example.ds()]),
    );
    table.insert(
        ("example.".to_string(), RecordType::DNSKEY),
        example.key_set(),
    );
    table.insert(("www.example.".to_string(), RecordType::A), www(&example));
    let (upstream, asked) = scripted_upstream(table).await;
    let settings = Settings {
        forwarding: Forwarding::to(vec![upstream]),
        dnssec: Some(validating(root.anchor())),
        ..settings()
    };
    (DnsService::new().built_with(settings), asked)
}

fn a_record(owner: &str) -> Record<'static> {
    Record {
        name: Name::from_text(owner).unwrap(),
        class: Class::IN,
        ttl: Ttl::new(300).unwrap(),
        rdata: RData::A([192, 0, 2, 7].into()),
    }
}

/// A lookup of the server whose forward answers at once, while every chain question of the
/// chase of its reply stays silent, answers SERVFAIL with `timed_out` once the chase runs out of
/// the resolution deadline. The control, a reply that the
/// chase finds Bogus at once, says nothing of time. Break: answer the deadline of the chase
/// with `Unjudged::Unknown`.
#[tokio::test]
async fn a_chase_that_runs_out_of_time_says_so() {
    let root = resolver::testing::Signed::around_now(".");
    let example = resolver::testing::Signed::around_now("example");
    let mut table = std::collections::HashMap::new();
    table.insert(
        ("www.example.".to_string(), RecordType::A),
        example.sign(vec![a_record("www.example")]),
    );
    let table = Arc::new(table);
    let socket = Arc::new(tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap());
    let local = socket.local_addr().unwrap();
    let asked: Arc<Mutex<Vec<(String, RecordType)>>> = Arc::default();
    let log = Arc::clone(&asked);
    tokio::spawn(async move {
        let mut buffer = vec![0u8; 4096];
        while let Ok((len, from)) = socket.recv_from(&mut buffer).await {
            let chain = Message::parse(&buffer[..len]).ok().and_then(|query| {
                let question = query.questions.first()?;
                matches!(question.qtype, RecordType::DS | RecordType::DNSKEY)
                    .then(|| (question.name.to_string(), question.qtype))
            });
            if let Some(chain) = chain {
                log.lock().unwrap().push(chain);
                continue;
            }
            if let Some(out) = scripted_reply(&table, &[], &log, &buffer[..len]) {
                let _ = socket.send_to(&out, from).await;
            }
        }
    });
    let resolution = resolver::Resolution::new(
        resolver::UpstreamClient::new().with_timeout(Duration::from_secs(10)),
        resolver::RetryPolicy {
            deadline: Duration::from_millis(400),
            max_retries: 0,
            backoff: Duration::from_millis(1),
        },
    );
    let service = DnsService::new().built_with(Settings {
        forwarding: Forwarding {
            resolution,
            ..Forwarding::to(vec![Upstream::udp([local])])
        },
        dnssec: Some(validating(root.anchor())),
        deadline: Duration::from_secs(10),
        ..settings()
    });
    let looked = tokio::time::timeout(
        Duration::from_secs(5),
        service.flatten_lookup(&name_of("www.example"), RecordType::A),
    )
    .await
    .expect("the chase ends by its deadline");
    assert!(
        matches!(
            looked,
            Lookup::Answered {
                rcode: Rcode::SERVFAIL,
                timed_out: true,
                ..
            }
        ),
        "{looked:?}"
    );
    assert!(
        asked
            .lock()
            .unwrap()
            .iter()
            .any(|(_, qtype)| matches!(*qtype, RecordType::DS | RecordType::DNSKEY)),
        "the chase asked a chain question"
    );
    let (bogus, _) = signed_forwarding(|_| vec![a_record("www.example")]).await;
    let looked = tokio::time::timeout(
        Duration::from_secs(5),
        bogus.flatten_lookup(&name_of("www.example"), RecordType::A),
    )
    .await
    .expect("the chase ends at once");
    assert!(
        matches!(
            looked,
            Lookup::Answered {
                rcode: Rcode::SERVFAIL,
                timed_out: false,
                ..
            }
        ),
        "a Bogus reply: {looked:?}"
    );
}

/// What an upstream of [`chain_upstream`] does with a DS or DNSKEY question that its table
/// does not hold.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Unheld {
    /// It sends no reply, so the attempt times out.
    Silent,
    /// It answers SERVFAIL at once, a failure that is no timeout.
    Failed,
    /// It answers at once with bytes that do not parse as a message, a failure that is no
    /// timeout. Over UDP the client drops such a datagram and waits on, as it drops a spoofed
    /// one, so the attempt would time out. This upstream serves TCP, where the bytes end the
    /// attempt. They start with the ID of the query, which the pooled connection matches a
    /// reply by, so the reply reaches the query that it answers.
    Garbage,
}

impl Unheld {
    /// The time of one attempt: short where the attempt is to time out, and long where it is
    /// not, so a control that answers at once cannot pass by a timeout.
    fn attempt(self) -> Duration {
        match self {
            Self::Silent => Duration::from_millis(200),
            Self::Failed | Self::Garbage => Duration::from_secs(2),
        }
    }

    /// The upstream at `at`, over the transport that it serves.
    fn upstream(self, at: std::net::SocketAddr) -> Upstream {
        match self {
            Self::Garbage => Upstream::tcp([at]),
            Self::Silent | Self::Failed => Upstream::udp([at]),
        }
    }
}

/// The reply of an upstream of [`chain_upstream`] to the bytes of `query`, or `None` for no
/// reply. A DS or DNSKEY question that `table` does not hold goes to `chain`.
fn chain_reply(
    table: &std::collections::HashMap<(String, RecordType), Vec<Record<'static>>>,
    unheld: Unheld,
    chain: &Mutex<Vec<(String, RecordType)>>,
    query: &[u8],
) -> Option<Vec<u8>> {
    if crate::not_a_query(query) {
        return None;
    }
    let parsed = Message::parse(query).ok()?;
    let question = parsed.questions.first()?;
    let key = (question.name.to_string().to_lowercase(), question.qtype);
    if table.contains_key(&key) || !matches!(key.1, RecordType::DS | RecordType::DNSKEY) {
        return scripted_reply(table, &[], &Mutex::new(Vec::new()), query);
    }
    chain.lock().unwrap().push(key);
    match unheld {
        Unheld::Silent => None,
        Unheld::Failed => {
            let mut reply = Message::response_to(&parsed, 1232).into_owned();
            reply.set_rcode(Rcode::SERVFAIL);
            let mut out = Vec::new();
            reply.write(&mut out).unwrap();
            Some(out)
        }
        Unheld::Garbage => Some(vec![query[0], query[1], 0xff, 0xff, 0xff]),
    }
}

/// An upstream on loopback that answers each question from `table`, as [`scripted_reply`]
/// does, and each DS or DNSKEY question that `table` does not hold as `unheld` says. It logs
/// each such chain question. It serves UDP, or TCP for [`Unheld::Garbage`], each message of a
/// connection in turn.
async fn chain_upstream(
    table: std::collections::HashMap<(String, RecordType), Vec<Record<'static>>>,
    unheld: Unheld,
) -> (std::net::SocketAddr, Arc<Mutex<Vec<(String, RecordType)>>>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let chain: Arc<Mutex<Vec<(String, RecordType)>>> = Arc::default();
    let log = Arc::clone(&chain);
    let table = Arc::new(table);
    if unheld == Unheld::Garbage {
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let local = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let (table, log) = (Arc::clone(&table), Arc::clone(&log));
                tokio::spawn(async move {
                    let mut length = [0u8; 2];
                    while stream.read_exact(&mut length).await.is_ok() {
                        let mut query = vec![0u8; usize::from(u16::from_be_bytes(length))];
                        if stream.read_exact(&mut query).await.is_err() {
                            return;
                        }
                        let Some(out) = chain_reply(&table, unheld, &log, &query) else {
                            continue;
                        };
                        let mut framed = u16::try_from(out.len()).unwrap().to_be_bytes().to_vec();
                        framed.extend_from_slice(&out);
                        if stream.write_all(&framed).await.is_err() {
                            return;
                        }
                    }
                });
            }
        });
        return (local, chain);
    }
    let socket = tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
    let local = socket.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buffer = vec![0u8; 4096];
        while let Ok((len, from)) = socket.recv_from(&mut buffer).await {
            if let Some(out) = chain_reply(&table, unheld, &log, &buffer[..len]) {
                let _ = socket.send_to(&out, from).await;
            }
        }
    });
    (local, chain)
}

/// A lookup of the server whose forward answers a signed reply at once, while a chain question
/// of its chase times out on its own attempt of 200 ms, with no retry and a resolution deadline
/// of 5 s, answers SERVFAIL with `timed_out`, long before that deadline. First every chain
/// question goes to the upstream of the answer. Then the answer comes from a `[[forward]]` for
/// `example`, which answers the keys of `example` too, and the questions that time out are the
/// DS of `example` and the keys of the root, which go through the ordinary forward. The
/// controls, attempts of 2 s whose chain questions are answered at once with SERVFAIL or, over
/// TCP, with bytes that do not parse, give no verdict either and say nothing of time. Breaks:
/// map a timeout of the upstreams to `Unjudged::Unknown` in `ask_unjudged`; end an unresolvable
/// chase `Unjudged::Unknown` whatever its chain questions heard; map every failure of the
/// upstreams to `Unjudged::Late`.
#[tokio::test]
async fn a_chain_question_that_times_out_on_its_own_says_so() {
    let root = resolver::testing::Signed::around_now(".");
    let example = resolver::testing::Signed::around_now("example");
    let www = ("www.example.".to_string(), RecordType::A);
    let lookup = |service: DnsService| async move {
        let started = tokio::time::Instant::now();
        let looked = tokio::time::timeout(
            Duration::from_secs(10),
            service.flatten_lookup(&name_of("www.example"), RecordType::A),
        )
        .await
        .expect("the chase ends by its deadline");
        (looked, started.elapsed())
    };
    for unheld in [Unheld::Silent, Unheld::Failed, Unheld::Garbage] {
        let timed_out = unheld == Unheld::Silent;
        let resolution = resolver::Resolution::new(
            resolver::UpstreamClient::new().with_timeout(unheld.attempt()),
            resolver::RetryPolicy {
                deadline: Duration::from_secs(5),
                max_retries: 0,
                backoff: Duration::from_millis(1),
            },
        );
        // The chain questions at the upstream of the answer.
        let table = std::collections::HashMap::from([(
            www.clone(),
            example.sign(vec![a_record("www.example")]),
        )]);
        let (alone, chain) = chain_upstream(table, unheld).await;
        let service = DnsService::new().built_with(Settings {
            forwarding: Forwarding {
                resolution: resolution.clone(),
                ..Forwarding::to(vec![unheld.upstream(alone)])
            },
            dnssec: Some(validating(root.anchor())),
            deadline: Duration::from_secs(10),
            ..settings()
        });
        let (looked, took) = lookup(service).await;
        assert!(
            matches!(
                looked,
                Lookup::Answered { rcode: Rcode::SERVFAIL, timed_out: t, .. } if t == timed_out
            ),
            "{unheld:?}: {looked:?}"
        );
        assert!(took < Duration::from_secs(3), "{unheld:?}: took {took:?}");
        assert!(
            !chain.lock().unwrap().is_empty(),
            "{unheld:?}: no chain question"
        );

        // The chain questions through another forward.
        let table = std::collections::HashMap::from([
            (www.clone(), example.sign(vec![a_record("www.example")])),
            (
                ("example.".to_string(), RecordType::DNSKEY),
                example.key_set(),
            ),
        ]);
        let (forward, kept) = chain_upstream(table, Unheld::Silent).await;
        let (ordinary, chain) = chain_upstream(std::collections::HashMap::new(), unheld).await;
        let service = DnsService::new().built_with(Settings {
            forwarding: Forwarding {
                resolution,
                ..Forwarding::to(vec![unheld.upstream(ordinary)])
            },
            forwards: tadoru_core::Forwards::of(vec![forward_to("example", forward)]),
            dnssec: Some(validating(root.anchor())),
            deadline: Duration::from_secs(10),
            ..settings()
        });
        let (looked, took) = lookup(service).await;
        assert!(
            matches!(
                looked,
                Lookup::Answered { rcode: Rcode::SERVFAIL, timed_out: t, .. } if t == timed_out
            ),
            "{unheld:?} through another forward: {looked:?}"
        );
        assert!(took < Duration::from_secs(3), "{unheld:?}: took {took:?}");
        assert!(
            kept.lock().unwrap().is_empty(),
            "the forward held every chain question it was asked: {:?}",
            kept.lock().unwrap()
        );
        assert!(
            !chain.lock().unwrap().is_empty(),
            "{unheld:?}: no chain question through the ordinary forward"
        );
    }
}

/// The forwarding driver judges a forwarded answer: the root's keys by the anchor, the DS set
/// of `example` by them, and the keys of `example` by it. A record the signature does not
/// cover is Bogus.
#[tokio::test]
async fn a_forwarded_answer_is_judged() {
    let request = Request::new(Question {
        name: Name::from_text("www.example").unwrap(),
        qtype: RecordType::A,
        qclass: Class::IN,
    });
    let (service, asked) =
        signed_forwarding(|example| example.sign(vec![a_record("www.example")])).await;
    let policy = service.inner.policy.load_full();
    let forwarder = policy.forwarder.clone().unwrap();
    let before = Instant::now();
    let answer = forwarder.forward(&request, &policy, None, None, true).await;
    assert_eq!(answer.validation(), tadoru_core::Validation::Secure);
    // Taken when the reply came, before the chase asked its three questions.
    assert!(answer.arrived.is_some_and(|arrived| arrived >= before));
    let chain: Vec<(String, RecordType)> = asked.lock().unwrap().clone();
    assert_eq!(
        chain.len(),
        4,
        "the answer and three chain questions: {chain:?}"
    );

    let (service, _) = signed_forwarding(|example| {
        let mut signed = example.sign(vec![a_record("www.example")]);
        signed[0] = Record {
            rdata: RData::A([192, 0, 2, 99].into()),
            ..signed[0].clone()
        };
        signed
    })
    .await;
    let policy = service.inner.policy.load_full();
    let forwarder = policy.forwarder.clone().unwrap();
    let answer = forwarder.forward(&request, &policy, None, None, true).await;
    assert_eq!(
        answer.validation(),
        tadoru_core::Validation::Bogus(tadoru_core::Fault::Signature)
    );
}

/// The line of an answer that failed validation keeps the target `pipeline`, with the name and
/// without it, and so does the trace line of a routed question. Breaks: drop `target: "pipeline"`
/// from either arm in `judged_state`, or from the trace line in `message_refusal`, and the line
/// reads `pipeline::steps`.
#[tokio::test]
async fn the_lines_of_a_bogus_answer_and_of_a_routed_question_have_the_target_pipeline() {
    let (service, _) = signed_forwarding(|example| {
        let mut signed = example.sign(vec![a_record("www.example")]);
        signed[0] = Record {
            rdata: RData::A([192, 0, 2, 99].into()),
            ..signed[0].clone()
        };
        signed
    })
    .await;
    let query = query_for(b"\x03www\x07example\x00", RecordType::A);
    for store_names in [true, false] {
        service.reload(
            Revision::new(2),
            Settings {
                privacy: query_log::Privacy {
                    store_names,
                    ..query_log::Privacy::STORE_ALL
                },
                ..service.settings()
            },
        );
        let (kept, guard) = crate::capture::logging(tracing::Level::TRACE);
        let answer = answer_from(&service, &query).await;
        drop(guard);
        assert_eq!(answer.rcode(), Rcode::SERVFAIL, "store_names {store_names}");
        let log = kept.text();
        let bogus = log
            .lines()
            .find(|line| line.contains("an answer failed DNSSEC validation"))
            .unwrap_or_else(|| panic!("no line of the bogus answer: {log}"));
        assert!(
            bogus.contains("DEBUG pipeline: an answer failed DNSSEC validation"),
            "{bogus}"
        );
        assert_eq!(
            bogus.contains("www.example"),
            store_names,
            "the name only where names stay: {bogus}"
        );
        assert!(log.contains("TRACE pipeline: routing"), "{log}");
    }
}

/// The rank of the reply where no candidate of a race passed, against literals: each rank beats
/// every rank after it in either order, two of one rank go to the earlier, a failure code goes
/// to the route, and two SERVFAIL answers of different causes, `Spent` and `Unjudged`, rank
/// apart. Breaks: swap two ranks of `Failure::rank`; take the later of a tie (`max` in place of
/// `min`); rank a failure code with the candidates.
#[test]
fn the_reply_where_no_candidate_passed_follows_its_rank() {
    use Failure::{Bogus, Code, Refused, Spent, Unjudged as Kind};
    let unknown = Kind(Unjudged::Unknown);
    let expired = Kind(Unjudged::StubExpired);
    // The order of the rank, written by hand, the best first.
    let order = [Spent, Bogus, unknown, Refused];
    for (better, first) in order.iter().enumerate() {
        for second in &order[better + 1..] {
            assert_eq!(
                fallback(&[*first, *second]),
                Some(0),
                "{first:?} before {second:?}"
            );
            assert_eq!(
                fallback(&[*second, *first]),
                Some(1),
                "{first:?} after {second:?}"
            );
        }
    }
    let cases: [(&[Failure], Option<usize>); 9] = [
        (&[], None),
        (&[Code], None),
        (&[Code, Refused], Some(1)),
        (&[unknown, expired], Some(0)),
        (&[expired, unknown], Some(0)),
        (&[Bogus, Bogus], Some(0)),
        (&[Refused, Code, Bogus], Some(2)),
        (&[unknown, Spent], Some(1)),
        (&[Refused, unknown, Refused, Spent, Bogus], Some(3)),
    ];
    for (failed, expected) in cases {
        assert_eq!(fallback(failed), expected, "{failed:?}");
    }
}

/// [`scripted_upstream`], whose every reply leaves `delay` after its query came, and the
/// replies of two queries do not wait for each other. `code` replaces the code of each reply
/// where it is given.
async fn scripted_after(
    table: std::collections::HashMap<(String, RecordType), Vec<Record<'static>>>,
    delay: Duration,
    code: Option<Rcode>,
) -> (Upstream, Arc<Mutex<Vec<(String, RecordType)>>>) {
    let socket = Arc::new(tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap());
    let local = socket.local_addr().unwrap();
    let asked: Arc<Mutex<Vec<(String, RecordType)>>> = Arc::default();
    let log = Arc::clone(&asked);
    let table = Arc::new(table);
    tokio::spawn(async move {
        let mut buffer = vec![0u8; 4096];
        while let Ok((len, from)) = socket.recv_from(&mut buffer).await {
            if crate::not_a_query(&buffer[..len]) {
                continue;
            }
            let Some(mut out) = scripted_reply(&table, &[], &log, &buffer[..len]) else {
                continue;
            };
            if let Some(code) = code {
                let mut reply = Message::parse(&out).unwrap().into_owned();
                reply.set_rcode(code);
                reply.answers.clear();
                out.clear();
                reply.write(&mut out).unwrap();
            }
            let socket = Arc::clone(&socket);
            tokio::spawn(async move {
                tokio::time::sleep(delay).await;
                let _ = socket.send_to(&out, from).await;
            });
        }
    });
    (Upstream::udp([local]), asked)
}

/// A service that forwards to `upstreams` with `concurrency`, with a sample for each upstream,
/// the first the fastest, so a turn of the counter at 0 is a turn of the fastest and the race
/// is the pair of the first two.
fn racing(
    upstreams: Vec<Upstream>,
    concurrency: Concurrency,
    dnssec: Option<Arc<resolver::Validator>>,
) -> DnsService {
    let sampled = vec![true; upstreams.len()];
    racing_with(
        &upstreams,
        &sampled,
        Settings {
            forwarding: Forwarding {
                concurrency,
                ..Forwarding::to(upstreams.clone())
            },
            dnssec,
            ..settings()
        },
    )
}

/// The count of `dns_forward_races_total` with `outcome` that `tally` holds.
fn races(tally: &browsing::Tally, outcome: &str) -> u64 {
    tally.of(telemetry::FORWARD_RACES, Some(("outcome", outcome)))
}

/// A race takes the first usable reply: a fast SERVFAIL and a slow answer
/// give the slow answer. The SERVFAIL is no candidate, because the schedule keeps a failure
/// code back, so the slow answer is the first candidate, and the race counts `first`. A fast
/// answer and a slow one give the fast one, and the slow server was asked too, `first` again.
/// With one at a time, the first upstream alone is asked, and nothing counts. A candidate that
/// reaches its judgement and fails it is the test of a Bogus candidate below. Break: never race
/// (the second server hears nothing).
#[tokio::test]
async fn a_race_gives_the_first_reply_that_passes() {
    let tally = browsing::Tally::default();
    let _recorder = metrics::set_default_local_recorder(&tally);
    let table = || {
        std::collections::HashMap::from([(
            ("www.example.".to_string(), RecordType::A),
            vec![a_record("www.example")],
        )])
    };
    let wire = b"\x03www\x07example\x00";

    let (failing, failed) = scripted_after(table(), Duration::ZERO, Some(Rcode::SERVFAIL)).await;
    let (slow, slow_asked) = scripted_after(table(), Duration::from_millis(80), None).await;
    let service = racing(vec![failing, slow], Concurrency::Two, None);
    let reply = answer_from(&service, &query_for(wire, RecordType::A)).await;
    assert_eq!(reply.rcode(), Rcode::NOERROR);
    assert_eq!(reply.answers.len(), 1);
    assert_eq!(
        (
            failed.lock().unwrap().len(),
            slow_asked.lock().unwrap().len()
        ),
        (1, 1)
    );
    assert_eq!(races(&tally, "first"), 1);

    let (fast, fast_asked) = scripted_after(table(), Duration::from_millis(10), None).await;
    let (slow, slow_asked) = scripted_after(table(), Duration::from_millis(80), None).await;
    let service = racing(vec![fast, slow], Concurrency::Two, None);
    let reply = answer_from(&service, &query_for(wire, RecordType::A)).await;
    assert_eq!(reply.rcode(), Rcode::NOERROR);
    assert_eq!(
        (
            fast_asked.lock().unwrap().len(),
            slow_asked.lock().unwrap().len()
        ),
        (1, 1)
    );
    assert_eq!(races(&tally, "first"), 2);

    let (fast, fast_asked) = scripted_after(table(), Duration::from_millis(10), None).await;
    let (slow, slow_asked) = scripted_after(table(), Duration::from_millis(80), None).await;
    let service = racing(vec![fast, slow], Concurrency::One, None);
    let reply = answer_from(&service, &query_for(wire, RecordType::A)).await;
    assert_eq!(reply.rcode(), Rcode::NOERROR);
    assert_eq!(
        (
            fast_asked.lock().unwrap().len(),
            slow_asked.lock().unwrap().len()
        ),
        (1, 0)
    );
    assert_eq!(races(&tally, "first"), 2, "one at a time is no race");
}

/// A fast Bogus answer and a slow Secure one: the Secure one wins, counted as `later`, and
/// nothing of the Bogus one is in the cache, as the next question, answered from the cache
/// with no question upstream, shows. Where every candidate is Bogus and the other server
/// fails, the Bogus data goes out to a client with CD, and the race counts `none`. Breaks:
/// let a Bogus candidate win; write the failure of a candidate that did not go out.
#[tokio::test]
async fn a_bogus_candidate_loses_to_a_secure_one() {
    let tally = browsing::Tally::default();
    let _recorder = metrics::set_default_local_recorder(&tally);
    let root = resolver::testing::Signed::around_now(".");
    let example = resolver::testing::Signed::around_now("example");
    let table = |bogus: bool| {
        let mut www = example.sign(vec![a_record("www.example")]);
        if bogus {
            www[0] = Record {
                rdata: RData::A([192, 0, 2, 99].into()),
                ..www[0].clone()
            };
        }
        std::collections::HashMap::from([
            ((".".to_string(), RecordType::DNSKEY), root.key_set()),
            (
                ("example.".to_string(), RecordType::DS),
                root.sign(vec![example.ds()]),
            ),
            (
                ("example.".to_string(), RecordType::DNSKEY),
                example.key_set(),
            ),
            (("www.example.".to_string(), RecordType::A), www),
        ])
    };
    let wire = b"\x03www\x07example\x00";

    let (bogus, _) = scripted_after(table(true), Duration::ZERO, None).await;
    let (secure, secure_asked) =
        scripted_after(table(false), Duration::from_millis(150), None).await;
    let service = racing(
        vec![bogus, secure],
        Concurrency::Two,
        Some(validating(root.anchor())),
    );
    let reply = answer_from(&service, &query_with_dnssec_ok(wire, RecordType::A)).await;
    assert_eq!(reply.rcode(), Rcode::NOERROR);
    assert!(
        reply
            .answers
            .iter()
            .any(|record| matches!(record.rdata, RData::A(_)))
    );
    assert_eq!(races(&tally, "later"), 1);
    let asked = secure_asked.lock().unwrap().len();
    let again = answer_from(&service, &query_with_dnssec_ok(wire, RecordType::A)).await;
    assert_eq!(
        again.rcode(),
        Rcode::NOERROR,
        "the Secure answer from the cache"
    );
    assert_eq!(
        secure_asked.lock().unwrap().len(),
        asked,
        "nothing asked again"
    );

    let (bogus, _) = scripted_after(table(true), Duration::ZERO, None).await;
    let (failing, _) = scripted_after(
        table(false),
        Duration::from_millis(50),
        Some(Rcode::SERVFAIL),
    )
    .await;
    let service = racing(
        vec![bogus, failing],
        Concurrency::Two,
        Some(validating(root.anchor())),
    );
    let mut cd = query_for(wire, RecordType::A);
    cd[3] |= 0x10;
    let reply = answer_from(&service, &cd).await;
    assert_eq!(
        reply.rcode(),
        Rcode::NOERROR,
        "a client with CD gets the Bogus data"
    );
    assert_eq!(races(&tally, "none"), 1);
}

/// Background work runs one at a time, whatever the route asks: a prefetch of a
/// route with `Two` asks one upstream, and a question that a client waits for asks both.
/// Break: race every trigger.
#[tokio::test]
async fn a_prefetch_never_races() {
    let table = || {
        std::collections::HashMap::from([(
            ("www.example.".to_string(), RecordType::A),
            vec![a_record("www.example")],
        )])
    };
    let request = Request::new(Question {
        name: Name::from_text("www.example").unwrap(),
        qtype: RecordType::A,
        qclass: Class::IN,
    });
    let client = std::net::IpAddr::from([192, 0, 2, 1]);
    for (trigger, heard) in [
        (Trigger::Prefetch { client }, (1, 0)),
        (Trigger::Query { client }, (1, 1)),
    ] {
        let (fast, fast_asked) = scripted_after(table(), Duration::from_millis(10), None).await;
        let (slow, slow_asked) = scripted_after(table(), Duration::from_millis(80), None).await;
        let service = racing(vec![fast, slow], Concurrency::Two, None);
        let policy = service.inner.policy.load_full();
        let forwarder = policy.forwarder.clone().unwrap();
        let answer = service
            .fetch(
                &forwarder,
                &request,
                false,
                Arc::clone(&policy),
                trigger,
                None,
            )
            .await;
        assert_eq!(answer.rcode, Rcode::NOERROR);
        tokio::time::sleep(Duration::from_millis(150)).await;
        let counts = (
            fast_asked.lock().unwrap().len(),
            slow_asked.lock().unwrap().len(),
        );
        assert_eq!(counts, heard, "{trigger:?}");
    }
}

/// A service that races over `upstreams` with `settings`, with a sample for each upstream
/// where `sampled` holds: the first the fastest, so a turn of the counter at 0 is a turn of the
/// fastest sampled one.
fn racing_with(upstreams: &[Upstream], sampled: &[bool], settings: Settings) -> DnsService {
    let service = DnsService::new().built_with(settings);
    let policy = service.inner.policy.load_full();
    let forwarder = policy.forwarder.clone().unwrap();
    for (n, upstream) in upstreams.iter().enumerate() {
        if !sampled[n] {
            continue;
        }
        let millis = 10 * (u64::try_from(n).unwrap() + 1);
        let socket = socket_at(&upstream.addresses()[0]);
        forwarder.health.record(
            n,
            0,
            &tadoru_core::Destination::Address(socket),
            "udp",
            Duration::from_millis(millis),
        );
    }
    service
}

/// Give the upstream at `n` of `service` a slow sample, so the chase of a candidate asks the
/// others first whatever the load of the machine does to their samples.
fn slowed(service: DnsService, upstreams: &[Upstream], n: usize) -> DnsService {
    let policy = service.inner.policy.load_full();
    let forwarder = policy.forwarder.clone().unwrap();
    let socket = socket_at(&upstreams[n].addresses()[0]);
    for _ in 0..8 {
        forwarder.health.record(
            n,
            0,
            &tadoru_core::Destination::Address(socket),
            "udp",
            Duration::from_secs(2),
        );
    }
    service
}

/// The forwarding of a race over `upstreams`, whose exchanges each wait up to `timeout`, under
/// a deadline of `deadline`, with `retries` after the first attempt.
fn patient(
    upstreams: Vec<Upstream>,
    timeout: Duration,
    deadline: Duration,
    retries: usize,
) -> Forwarding {
    Forwarding {
        concurrency: Concurrency::Two,
        resolution: resolver::Resolution::new(
            resolver::UpstreamClient::new().with_timeout(timeout),
            resolver::RetryPolicy {
                deadline,
                max_retries: retries,
                ..resolver::RetryPolicy::default()
            },
        ),
        ..Forwarding::to(upstreams)
    }
}

/// A scripted upstream over `table`, which the test can change and silence while it serves.
/// Each reply leaves `delay` after its query, from the table as it is when the query came, with
/// `code` in place of its own where given, and none goes out while `silent` holds.
async fn staged(
    table: Table,
    delay: Duration,
    code: Option<Rcode>,
) -> (
    Upstream,
    Arc<Mutex<Vec<(String, RecordType)>>>,
    Arc<std::sync::atomic::AtomicBool>,
) {
    let socket = Arc::new(tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap());
    let local = socket.local_addr().unwrap();
    let asked: Arc<Mutex<Vec<(String, RecordType)>>> = Arc::default();
    let silent = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let (log, quiet) = (Arc::clone(&asked), Arc::clone(&silent));
    tokio::spawn(async move {
        let mut buffer = vec![0u8; 4096];
        while let Ok((len, from)) = socket.recv_from(&mut buffer).await {
            if crate::not_a_query(&buffer[..len]) {
                continue;
            }
            let served = table.lock().unwrap().clone();
            let Some(mut out) = scripted_reply(&served, &[], &log, &buffer[..len]) else {
                continue;
            };
            if quiet.load(std::sync::atomic::Ordering::SeqCst) {
                continue;
            }
            if let Some(code) = code {
                let mut reply = Message::parse(&out).unwrap().into_owned();
                reply.set_rcode(code);
                reply.answers.clear();
                out.clear();
                reply.write(&mut out).unwrap();
            }
            let socket = Arc::clone(&socket);
            tokio::spawn(async move {
                tokio::time::sleep(delay).await;
                let _ = socket.send_to(&out, from).await;
            });
        }
    });
    (Upstream::udp([local]), asked, silent)
}

/// How many times `asked` holds the question of `owner` and `qtype`.
fn heard(asked: &Mutex<Vec<(String, RecordType)>>, owner: &str, qtype: RecordType) -> usize {
    asked
        .lock()
        .unwrap()
        .iter()
        .filter(|(name, rtype)| name == owner && *rtype == qtype)
        .count()
}

/// The chain of `www.example` under `root` and `example`, with `www` as the answer of
/// `www.example. A`.
fn chain_table(
    root: &resolver::testing::Signed,
    example: &resolver::testing::Signed,
    www: Vec<Record<'static>>,
) -> std::collections::HashMap<(String, RecordType), Vec<Record<'static>>> {
    std::collections::HashMap::from([
        ((".".to_string(), RecordType::DNSKEY), root.key_set()),
        (
            ("example.".to_string(), RecordType::DS),
            root.sign(vec![example.ds()]),
        ),
        (
            ("example.".to_string(), RecordType::DNSKEY),
            example.key_set(),
        ),
        (("www.example.".to_string(), RecordType::A), www),
    ])
}

/// `rdata` at `owner` with a lifetime of `ttl`, signed by `zone` behind `bad` signatures that
/// do not hold for it, each a failed crypto call, and without its true signature where `good`
/// is false.
fn signed_behind(
    zone: &resolver::testing::Signed,
    owner: &str,
    ttl: u32,
    rdata: RData<'static>,
    bad: u8,
    good: bool,
) -> Vec<Record<'static>> {
    let at = |rdata: RData<'static>| Record {
        name: name_of(owner),
        class: Class::IN,
        ttl: Ttl::new(ttl).unwrap(),
        rdata,
    };
    let mut signed = zone.sign(vec![at(rdata.clone())]);
    let mut records = vec![signed.remove(0)];
    for n in 0..bad {
        let other = match &rdata {
            RData::Cname(_) => RData::Cname(name_of(&format!("bad{n}.example"))),
            _ => RData::A([198, 51, 100, n].into()),
        };
        records.extend(
            zone.sign(vec![at(other)])
                .into_iter()
                .filter(|record| record.record_type() == RecordType::RRSIG),
        );
    }
    if good {
        records.extend(signed);
    }
    records
}

/// The question of `www.example A`, as `fetch` takes it.
fn www_request() -> Request<'static> {
    Request::new(Question {
        name: Name::from_text("www.example").unwrap(),
        qtype: RecordType::A,
        qclass: Class::IN,
    })
}

/// One budget for the question across the candidates of a race. A fast reply spends 15 of the
/// 16 failed crypto calls on bad signatures and ends Bogus. The slow Secure reply needs two
/// failed calls before its true signature, gets only what is left, runs out, and fails alone:
/// SERVFAIL, spent and not failed, so no failure entry holds the name and no prefix of the
/// client is held off. The next question of the same client, with the fast server silent, gets
/// the Secure answer on a whole budget. It holds for a plain query and for one with DNSSEC OK,
/// which this validating route caches as any other (the bypass and the recheck entry are the
/// two tests below); through `fetch` with no Spend of the caller, with a fresh one, and with
/// the Spend of a later half whose share is reduced, where the spent answer names no upstream.
/// Breaks: `alone` from `judging.inherited` alone (the slow reply ends Bogus, its failure entry
/// answers the next question SERVFAIL); a race that makes no Spend of its own (each candidate
/// gets a whole budget, and the slow one wins).
#[tokio::test]
async fn a_candidate_after_another_gets_what_the_first_left_of_the_budget() {
    let root = resolver::testing::Signed::around_now(".");
    let example = resolver::testing::Signed::around_now("example");
    let mut fast_www = signed_behind(
        &example,
        "www.example",
        300,
        RData::Cname(name_of("two.example")),
        7,
        true,
    );
    fast_www.extend(signed_behind(
        &example,
        "two.example",
        300,
        RData::A([192, 0, 2, 8].into()),
        8,
        false,
    ));
    let slow_www = signed_behind(
        &example,
        "www.example",
        300,
        RData::A([192, 0, 2, 7].into()),
        2,
        true,
    );
    let wire = b"\x03www\x07example\x00";
    let serve = || async {
        let table: Table = Arc::new(Mutex::new(chain_table(&root, &example, fast_www.clone())));
        let (fast, _, silent) = staged(table, Duration::ZERO, None).await;
        let (slow, slow_asked) = scripted_after(
            chain_table(&root, &example, slow_www.clone()),
            Duration::from_millis(100),
            None,
        )
        .await;
        let service = racing(
            vec![fast, slow],
            Concurrency::Two,
            Some(validating(root.anchor())),
        );
        (service, silent, slow_asked)
    };
    for (how, query) in [
        ("plain", query_for(wire, RecordType::A)),
        ("dnssec ok", query_with_dnssec_ok(wire, RecordType::A)),
    ] {
        let (service, silent, slow_asked) = serve().await;
        let first = answer_from(&service, &query).await;
        assert_eq!(first.rcode(), Rcode::SERVFAIL, "{how}");
        silent.store(true, std::sync::atomic::Ordering::SeqCst);
        let again = answer_from(&service, &query).await;
        assert_eq!(
            again.rcode(),
            Rcode::NOERROR,
            "{how}: nothing held the name"
        );
        assert_eq!(
            heard(&slow_asked, "www.example.", RecordType::A),
            2,
            "{how}"
        );
    }

    let client = std::net::IpAddr::from([192, 0, 2, 1]);
    let later = || {
        let spend = Spend::until(tokio::time::Instant::now() + Duration::from_secs(3));
        spend.follow();
        spend.give_share(resolver::Share {
            asked: 1,
            ..resolver::Share::default()
        });
        spend
    };
    for (how, spend) in [
        ("no spend", None),
        (
            "a fresh spend",
            Some(Spend::until(
                tokio::time::Instant::now() + Duration::from_secs(3),
            )),
        ),
        ("a later half", Some(later())),
    ] {
        let (service, _, _) = serve().await;
        let dir = tempfile::tempdir().unwrap();
        let telemetry = query_log(dir.path());
        let service = service.with_query_log(telemetry.log.clone());
        let policy = service.inner.policy.load_full();
        let forwarder = policy.forwarder.clone().unwrap();
        let answer = service
            .fetch(
                &forwarder,
                &www_request(),
                false,
                Arc::clone(&policy),
                Trigger::Query { client },
                spend.as_ref(),
            )
            .await;
        assert_eq!(answer.rcode, Rcode::SERVFAIL, "{how}");
        assert_eq!((answer.spent, answer.failed), (true, false), "{how}");
        assert_eq!(
            answer.upstream, None,
            "{how}: a spent answer is no upstream's"
        );
    }
}

/// A candidate that waits while another is judged keeps its own moment of arrival, and the race
/// goes on to its end while a judgement runs. The DS question of the first candidate's chase is
/// held until 2.5 seconds after the second server sent its reply, a Secure one with a lifetime
/// of three seconds, so the second waits in the queue and the race has no more to give while
/// the first is judged. The first ends Bogus, and the second goes out with exactly one second
/// left: it was aged from its arrival. The race counts `later`. Where the first is Secure, the
/// hold ends 200 ms after the second sent its reply, and the first wins after the second
/// completed: the answer names the first upstream, the second's step is lost, and its time is
/// the time to its reply, not to the end of the race, so it completed and was not dropped. The
/// race counts `first`. Break: judge a candidate with `Instant::now()` as its arrival (the
/// answer keeps three seconds).
#[tokio::test]
async fn a_queued_candidate_ages_from_its_arrival_while_another_is_judged() {
    let tally = browsing::Tally::default();
    let _recorder = metrics::set_default_local_recorder(&tally);
    let root = resolver::testing::Signed::around_now(".");
    let example = resolver::testing::Signed::around_now("example");
    let good = |ttl| {
        signed_behind(
            &example,
            "www.example",
            ttl,
            RData::A([192, 0, 2, 7].into()),
            0,
            true,
        )
    };
    let mut forged = good(3);
    forged[0].rdata = RData::A([192, 0, 2, 99].into());
    let wire = b"\x03www\x07example\x00";
    let ds = ("example.".to_string(), RecordType::DS);

    let held: Table = Arc::new(Mutex::new(chain_table(&root, &example, forged)));
    let (first, first_asked, came, release) = held_upstream(held, ds.clone(), 1).await;
    let (second, sent) = noted_after(
        chain_table(&root, &example, good(3)),
        Duration::from_millis(100),
    )
    .await;
    let upstreams = vec![first, second];
    let service = racing_with(
        &upstreams,
        &[true, true],
        Settings {
            forwarding: patient(
                upstreams.clone(),
                Duration::from_secs(5),
                Duration::from_secs(8),
                2,
            ),
            dnssec: Some(validating(root.anchor())),
            ..settings()
        },
    );
    let service = slowed(service, &upstreams, 1);
    let releasing = async {
        let asked = tokio::time::timeout(Duration::from_secs(5), came.notified()).await;
        assert!(
            asked.is_ok(),
            "the chase asked the held upstream for the DS set: {:?}",
            first_asked.lock().unwrap()
        );
        let replied = tokio::time::timeout(Duration::from_secs(5), sent.notified()).await;
        assert!(replied.is_ok(), "the second server replied");
        tokio::time::sleep(Duration::from_millis(2_500)).await;
        release.notify_one();
    };
    let query = query_with_dnssec_ok(wire, RecordType::A);
    let (reply, ()) = tokio::join!(answer_from(&service, &query), releasing);
    assert_eq!(reply.rcode(), Rcode::NOERROR);
    let address = reply
        .answers
        .iter()
        .find(|record| matches!(record.rdata, RData::A(_)))
        .expect("the address of the second");
    assert_eq!(address.rdata, RData::A([192, 0, 2, 7].into()));
    assert_eq!(address.ttl.seconds(), 1, "aged from its arrival");
    assert_eq!(races(&tally, "later"), 1);

    let held: Table = Arc::new(Mutex::new(chain_table(&root, &example, good(300))));
    let (first, _, came, release) = held_upstream(held, ds, 1).await;
    let first_at = socket_at(&first.addresses()[0]);
    let (second, sent) = noted_after(
        chain_table(&root, &example, good(300)),
        Duration::from_millis(100),
    )
    .await;
    let second_at = socket_at(&second.addresses()[0]);
    let upstreams = vec![first, second];
    let dir = tempfile::tempdir().unwrap();
    let telemetry = query_log(dir.path());
    let service = racing_with(
        &upstreams,
        &[true, true],
        Settings {
            forwarding: patient(
                upstreams.clone(),
                Duration::from_secs(5),
                Duration::from_secs(8),
                2,
            ),
            dnssec: Some(validating(root.anchor())),
            privacy: query_log::Privacy {
                store_names: true,
                ..query_log::Privacy::STORE_ALL
            },
            ..settings()
        },
    )
    .with_query_log(telemetry.log.clone());
    let service = slowed(service, &upstreams, 1);
    let policy = service.inner.policy.load_full();
    let forwarder = policy.forwarder.clone().unwrap();
    let releasing = async {
        let asked = tokio::time::timeout(Duration::from_secs(5), came.notified()).await;
        assert!(
            asked.is_ok(),
            "the chase asked the held upstream for the DS set"
        );
        let replied = tokio::time::timeout(Duration::from_secs(5), sent.notified()).await;
        assert!(replied.is_ok(), "the second server replied");
        tokio::time::sleep(Duration::from_millis(200)).await;
        release.notify_one();
    };
    let request = www_request();
    let (answer, ()) = tokio::join!(
        service.fetch(
            &forwarder,
            &request,
            false,
            Arc::clone(&policy),
            Trigger::Query {
                client: std::net::IpAddr::from([192, 0, 2, 1]),
            },
            None,
        ),
        releasing
    );
    assert_eq!(answer.rcode, Rcode::NOERROR);
    assert_eq!(
        answer.upstream,
        Some(tadoru_core::Destination::Address(first_at))
    );
    let path = answer.path.as_deref().expect("a path");
    let lost: Vec<_> = path
        .steps()
        .iter()
        .filter(|step| socket_of(step) == second_at && step.qtype == RecordType::A)
        .map(|step| (step.outcome, step.elapsed < Duration::from_millis(250)))
        .collect();
    assert_eq!(
        lost,
        [(resolver::path::Outcome::Lost, true)],
        "a reply that completed and lost: {path:?}"
    );
    assert_eq!(races(&tally, "first"), 1);
}

/// Rebinding protection reads each candidate on its own. A fast private address and a slow
/// public one: the public one goes out, and `dns_refused_total` counts no refusal, because none
/// went out. Two private addresses: SERVFAIL with the source, the upstream and the verdict of
/// the first, counted once. A fast alias into a zone of this server and a slow clean answer:
/// the clean one. A fast private address that `rebind_allow` covers: it goes out, and stays out
/// of the cache, so the next question asks again. Break: read every candidate as
/// `Rebound::Ordinary` (the private address goes out).
#[tokio::test]
async fn rebinding_protection_reads_each_candidate() {
    let tally = browsing::Tally::default();
    let _recorder = metrics::set_default_local_recorder(&tally);
    let refused = || {
        tally.of(
            telemetry::REFUSED,
            Some(("reason", telemetry::REFUSED_REBINDING)),
        )
    };
    let www = "www.example.com.";
    let table = |records: Vec<Record<'static>>| {
        std::collections::HashMap::from([((www.to_string(), RecordType::A), records)])
    };
    let address = |last: [u8; 4]| Record {
        name: name_of(www),
        class: Class::IN,
        ttl: Ttl::new(300).unwrap(),
        rdata: RData::A(last.into()),
    };
    let private = || address([192, 168, 1, 10]);
    let public = || address([203, 0, 113, 1]);
    let alias = || Record {
        name: name_of(www),
        class: Class::IN,
        ttl: Ttl::new(300).unwrap(),
        rdata: RData::Cname(name_of("nas.example.test")),
    };
    let race = |fast: Vec<Record<'static>>,
                slow: Vec<Record<'static>>,
                allowed: Vec<Name<'static>>| {
        let (fast, slow) = (table(fast), table(slow));
        async move {
            let (fast, fast_asked) = scripted_after(fast, Duration::ZERO, None).await;
            let (slow, _) = scripted_after(slow, Duration::from_millis(80), None).await;
            let fast_at = socket_at(&fast.addresses()[0]);
            let upstreams = vec![fast, slow];
            let service = racing_with(
                &upstreams,
                &[true, true],
                Settings {
                    forwarding: Forwarding {
                        concurrency: Concurrency::Two,
                        ..Forwarding::to(upstreams.clone())
                    },
                    rebinding: tadoru_core::Rebinding::new(true, allowed, Vec::new(), Vec::new()),
                    zones: zoned(),
                    privacy: query_log::Privacy {
                        store_names: true,
                        ..query_log::Privacy::STORE_ALL
                    },
                    ..settings()
                },
            );
            (service, fast_at, fast_asked)
        }
    };
    let query = query_for(&wire_of(www), RecordType::A);
    let data = |reply: &Message<'_>| -> Vec<RData<'static>> {
        reply
            .answers
            .iter()
            .map(|record| record.rdata.clone().into_owned())
            .collect()
    };

    let (service, ..) = race(vec![private()], vec![public()], Vec::new()).await;
    let reply = answer_from(&service, &query).await;
    assert_eq!(data(&reply), [public().rdata]);
    assert_eq!(refused(), 0, "a refused candidate that did not go out");

    let (service, fast_at, _) = race(vec![private()], vec![private()], Vec::new()).await;
    let dir = tempfile::tempdir().unwrap();
    let telemetry = query_log(dir.path());
    let service = service.with_query_log(telemetry.log.clone());
    let policy = service.inner.policy.load_full();
    let forwarder = policy.forwarder.clone().unwrap();
    let request = Request::new(Question {
        name: name_of(www),
        qtype: RecordType::A,
        qclass: Class::IN,
    });
    let answer = service
        .fetch(
            &forwarder,
            &request,
            false,
            Arc::clone(&policy),
            Trigger::Query {
                client: std::net::IpAddr::from([192, 0, 2, 1]),
            },
            None,
        )
        .await;
    assert_eq!(answer.rcode, Rcode::SERVFAIL);
    assert_eq!(answer.source, Source::Forwarded);
    assert_eq!(
        answer.upstream,
        Some(tadoru_core::Destination::Address(fast_at))
    );
    assert!(answer.verdict.is_none());
    assert_eq!(refused(), 1, "the refusal that went out");

    let (service, ..) = race(vec![alias()], vec![public()], Vec::new()).await;
    let reply = answer_from(&service, &query).await;
    assert_eq!(data(&reply), [public().rdata]);

    let (service, _, fast_asked) = race(vec![private()], vec![public()], vec![name_of(www)]).await;
    let reply = answer_from(&service, &query).await;
    assert_eq!(data(&reply), [private().rdata], "the allowed answer");
    answer_from(&service, &query).await;
    assert_eq!(
        heard(&fast_asked, www, RecordType::A),
        2,
        "an allowed answer is not cached"
    );
}

/// What goes out where no candidate passes, and what it names. A candidate whose chase gets
/// no reply to its DS question, beside a slow SERVFAIL: the SERVFAIL of the unjudged answer,
/// which names no upstream and keeps the steps of its chase. Two failure codes, which are no
/// candidates: the failure reply of the route, which names the upstream whose code it carries,
/// counted `none`. Two silent upstreams: the error answer, failed, naming nobody, counted
/// `none`. A later half whose deadline passed: no race starts, the answer is spent, and nobody
/// is asked.
#[tokio::test]
async fn a_race_where_nothing_passes_names_what_it_can() {
    let tally = browsing::Tally::default();
    let _recorder = metrics::set_default_local_recorder(&tally);
    let root = resolver::testing::Signed::around_now(".");
    let example = resolver::testing::Signed::around_now("example");
    let www = || {
        signed_behind(
            &example,
            "www.example",
            300,
            RData::A([192, 0, 2, 7].into()),
            0,
            true,
        )
    };
    let client = std::net::IpAddr::from([192, 0, 2, 1]);
    let fetched = |upstreams: Vec<Upstream>,
                   dnssec: Option<Arc<resolver::Validator>>,
                   spend: Option<Spend>| async move {
        let dir = tempfile::tempdir().unwrap();
        let telemetry = query_log(dir.path());
        let service = racing_with(
            &upstreams,
            &[true, true],
            Settings {
                forwarding: patient(
                    upstreams.clone(),
                    Duration::from_millis(300),
                    Duration::from_secs(2),
                    0,
                ),
                dnssec,
                privacy: query_log::Privacy {
                    store_names: true,
                    ..query_log::Privacy::STORE_ALL
                },
                ..settings()
            },
        )
        .with_query_log(telemetry.log.clone());
        let policy = service.inner.policy.load_full();
        let forwarder = policy.forwarder.clone().unwrap();
        service
            .fetch(
                &forwarder,
                &www_request(),
                false,
                Arc::clone(&policy),
                Trigger::Query { client },
                spend.as_ref(),
            )
            .await
    };

    let held: Table = Arc::new(Mutex::new(chain_table(&root, &example, www())));
    let (unjudged, ..) = held_upstream(held, ("example.".to_string(), RecordType::DS), 1).await;
    let (failing, _) = scripted_after(
        chain_table(&root, &example, www()),
        Duration::from_millis(50),
        Some(Rcode::SERVFAIL),
    )
    .await;
    let answer = fetched(
        vec![unjudged, failing],
        Some(validating(root.anchor())),
        None,
    )
    .await;
    assert_eq!(answer.rcode, Rcode::SERVFAIL);
    assert_eq!(answer.upstream, None, "this server's failure");
    let path = answer.path.as_deref().expect("a path");
    assert!(
        path.steps().iter().any(|step| step.qtype == RecordType::DS),
        "the steps of its chase: {path:?}"
    );

    let none = races(&tally, "none");
    let table = || chain_table(&root, &example, www());
    let (servfail, _) = scripted_after(table(), Duration::ZERO, Some(Rcode::SERVFAIL)).await;
    let (refused, _) =
        scripted_after(table(), Duration::from_millis(50), Some(Rcode::REFUSED)).await;
    let (servfail_at, refused_at) = (
        socket_at(&servfail.addresses()[0]),
        socket_at(&refused.addresses()[0]),
    );
    let answer = fetched(vec![servfail, refused], None, None).await;
    let carrier = match answer.rcode {
        Rcode::SERVFAIL => servfail_at,
        _ => refused_at,
    };
    assert_eq!(
        answer.upstream,
        Some(tadoru_core::Destination::Address(carrier)),
        "{:?}",
        answer.rcode
    );
    assert_eq!(races(&tally, "none"), none + 1);

    let silent_table = || Arc::new(Mutex::new(table()));
    let (one, _, quiet_one) = staged(silent_table(), Duration::ZERO, None).await;
    let (two, _, quiet_two) = staged(silent_table(), Duration::ZERO, None).await;
    quiet_one.store(true, std::sync::atomic::Ordering::SeqCst);
    quiet_two.store(true, std::sync::atomic::Ordering::SeqCst);
    let answer = fetched(vec![one, two], None, None).await;
    assert_eq!(answer.rcode, Rcode::SERVFAIL);
    assert!(answer.failed);
    assert_eq!(answer.upstream, None);
    assert_eq!(races(&tally, "none"), none + 2);

    let (one, one_asked) = scripted_after(table(), Duration::ZERO, None).await;
    let (two, two_asked) = scripted_after(table(), Duration::ZERO, None).await;
    let spend = Spend::until(tokio::time::Instant::now());
    spend.follow();
    let answer = fetched(vec![one, two], None, Some(spend)).await;
    assert_eq!(answer.rcode, Rcode::SERVFAIL);
    assert!(answer.spent, "a race that cannot start");
    assert_eq!(
        (
            one_asked.lock().unwrap().len(),
            two_asked.lock().unwrap().len()
        ),
        (0, 0)
    );
}

/// `dns_forward_races_total` counts a question where two exchanges went out, and no other (the
/// choice of the maintainer). With no sample, the first turn goes alone, and where it answers,
/// nothing counts. Where the upstream with no sample fails, the pair of the other two races,
/// and counts once. Break: count every race, whether two went out or not.
#[tokio::test]
async fn a_turn_alone_is_no_race() {
    let tally = browsing::Tally::default();
    let _recorder = metrics::set_default_local_recorder(&tally);
    let table = || {
        std::collections::HashMap::from([(
            ("www.example.".to_string(), RecordType::A),
            vec![a_record("www.example")],
        )])
    };
    let all = |tally: &browsing::Tally| {
        ["first", "later", "none"]
            .into_iter()
            .map(|outcome| races(tally, outcome))
            .sum::<u64>()
    };
    let wire = b"\x03www\x07example\x00";
    let settings_of = |upstreams: &[Upstream]| Settings {
        forwarding: Forwarding {
            concurrency: Concurrency::Two,
            ..Forwarding::to(upstreams.to_vec())
        },
        ..settings()
    };

    let (one, _) = scripted_after(table(), Duration::from_millis(10), None).await;
    let (two, _) = scripted_after(table(), Duration::from_millis(10), None).await;
    let upstreams = vec![one, two];
    let service = racing_with(&upstreams, &[false, false], settings_of(&upstreams));
    let reply = answer_from(&service, &query_for(wire, RecordType::A)).await;
    assert_eq!(reply.rcode(), Rcode::NOERROR);
    assert_eq!(all(&tally), 0, "a sampled turn that answers");

    let (failing, failed) = scripted_after(table(), Duration::ZERO, Some(Rcode::SERVFAIL)).await;
    let (one, _) = scripted_after(table(), Duration::from_millis(10), None).await;
    let (two, _) = scripted_after(table(), Duration::from_millis(40), None).await;
    let upstreams = vec![failing, one, two];
    let service = racing_with(&upstreams, &[false, true, true], settings_of(&upstreams));
    let reply = answer_from(&service, &query_for(wire, RecordType::A)).await;
    assert_eq!(reply.rcode(), Rcode::NOERROR);
    assert_eq!(failed.lock().unwrap().len(), 1, "the turn alone");
    assert_eq!(all(&tally), 1, "the pair after it");
}

/// The reply that goes out where no candidate passes is aged for its wait after its judgement.
/// A Bogus candidate with a lifetime of three seconds is judged at once, and the other exchange
/// fails after 2.1 seconds. A client with CD gets the Bogus data with exactly one second left.
/// Break: send the reply of `fallback` as it was judged (three seconds).
#[tokio::test]
async fn a_fallback_reply_is_aged_for_its_wait() {
    let root = resolver::testing::Signed::around_now(".");
    let example = resolver::testing::Signed::around_now("example");
    let mut forged = signed_behind(
        &example,
        "www.example",
        3,
        RData::A([192, 0, 2, 7].into()),
        0,
        true,
    );
    forged[0].rdata = RData::A([192, 0, 2, 99].into());
    let (bogus, _) =
        scripted_after(chain_table(&root, &example, forged), Duration::ZERO, None).await;
    let (failing, _) = scripted_after(
        chain_table(&root, &example, Vec::new()),
        Duration::from_millis(2_100),
        Some(Rcode::SERVFAIL),
    )
    .await;
    let upstreams = vec![bogus, failing];
    let service = racing_with(
        &upstreams,
        &[true, true],
        Settings {
            forwarding: patient(
                upstreams.clone(),
                Duration::from_secs(5),
                Duration::from_secs(8),
                2,
            ),
            dnssec: Some(validating(root.anchor())),
            ..settings()
        },
    );
    let mut cd = query_for(b"\x03www\x07example\x00", RecordType::A);
    cd[3] |= 0x10;
    let reply = answer_from(&service, &cd).await;
    assert_eq!(
        reply.rcode(),
        Rcode::NOERROR,
        "a client with CD gets the data"
    );
    let address = reply
        .answers
        .iter()
        .find(|record| matches!(record.rdata, RData::A(_)))
        .expect("the Bogus address");
    assert_eq!(address.ttl.seconds(), 1, "aged for its wait");
}

/// [`scripted_after`], which notifies `sent` after each reply goes out, so a test can wait for
/// the reply rather than for a timer.
async fn noted_after(
    table: std::collections::HashMap<(String, RecordType), Vec<Record<'static>>>,
    delay: Duration,
) -> (Upstream, Arc<tokio::sync::Notify>) {
    let socket = Arc::new(tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap());
    let local = socket.local_addr().unwrap();
    let asked: Arc<Mutex<Vec<(String, RecordType)>>> = Arc::default();
    let sent = Arc::new(tokio::sync::Notify::new());
    let noted = Arc::clone(&sent);
    let table = Arc::new(table);
    tokio::spawn(async move {
        let mut buffer = vec![0u8; 4096];
        while let Ok((len, from)) = socket.recv_from(&mut buffer).await {
            if crate::not_a_query(&buffer[..len]) {
                continue;
            }
            let Some(out) = scripted_reply(&table, &[], &asked, &buffer[..len]) else {
                continue;
            };
            let (socket, noted) = (Arc::clone(&socket), Arc::clone(&noted));
            tokio::spawn(async move {
                tokio::time::sleep(delay).await;
                let _ = socket.send_to(&out, from).await;
                noted.notify_one();
            });
        }
    });
    (Upstream::udp([local]), sent)
}

/// Whether the cache of `service` holds a failure entry of `request` on the ordinary route,
/// which is what a recheck entry is.
fn holds_failure(service: &DnsService, request: &Request<'_>) -> bool {
    let policy = service.inner.policy.load_full();
    let forwarder = policy.forwarder.clone().unwrap();
    service
        .look(request, &policy, &forwarder, None)
        .is_some_and(|found| found.negative() == Some("failed"))
}

/// The reply that goes out where no candidate passes is aged to the moment it goes out: the
/// whole seconds since its arrival, less the seconds its judgement took off already. With the
/// moments set by hand: a lifetime of one second judged at 0.6 s and sent at 1.2 s leaves with
/// none; one of five judged at 1.7 s (one second off) and sent at 2.2 s leaves with three;
/// judged at 1.4 s and sent at 1.9 s it keeps four; a lifetime of zero stays zero; an authority
/// record of ten sent at 3.5 s has seven; and an answer of this server, with no moment of
/// arrival, stays as it is. Breaks: subtract the wait since the judgement alone (the first case
/// keeps one second); subtract the whole time since the arrival again (the second leaves with
/// two).
#[test]
fn a_fallback_reply_ages_by_whole_seconds_since_its_arrival() {
    let arrived = Instant::now();
    let after = |millis: u64| arrived + Duration::from_millis(millis);
    let record = |ttl: u32| Record {
        ttl: Ttl::new(ttl).unwrap(),
        ..a_record("www.example")
    };
    let answer = |records: Vec<Record<'static>>, authorities: Vec<Record<'static>>| Answer {
        arrived: Some(arrived),
        records,
        authorities,
        ..Answer::code(Rcode::NOERROR)
    };
    let ttls = |answer: &Answer<'_>| -> (Vec<u32>, Vec<u32>) {
        (
            answer.records.iter().map(|r| r.ttl.seconds()).collect(),
            answer.authorities.iter().map(|r| r.ttl.seconds()).collect(),
        )
    };
    let cases = [
        (1, 0, 1_200, 0),
        (5, 1, 2_200, 3),
        (5, 1, 1_900, 4),
        (0, 0, 2_500, 0),
    ];
    for (ttl, judged_off, sent, left) in cases {
        // The judgement took its seconds off already.
        let judged = answer(vec![record(ttl - judged_off)], Vec::new());
        let aged = aged_to(judged, judged_off, after(sent));
        assert_eq!(
            ttls(&aged),
            (vec![left], Vec::new()),
            "{ttl} {judged_off} {sent}"
        );
    }
    let aged = aged_to(answer(Vec::new(), vec![record(10)]), 0, after(3_500));
    assert_eq!(ttls(&aged), (Vec::new(), vec![7]), "the authority section");
    let ours = Answer {
        arrived: None,
        records: vec![record(5)],
        ..Answer::code(Rcode::NOERROR)
    };
    assert_eq!(ttls(&aged_to(ours, 0, after(9_000))), (vec![5], Vec::new()));
}

/// Behind stale data, a race whose second candidate ran out of the share that the first left
/// writes no recheck entry: its answer is spent, a failure of this question and not of the
/// name, so the stale answer stays and nothing holds the name. A seed question puts a Secure
/// answer of one second in the cache, which is stale a moment later, and then the fast server
/// spends 15 of the 16 failed crypto calls. Break: write the recheck entry for a spent answer
/// behind stale data.
#[tokio::test]
async fn a_spent_race_writes_no_recheck_entry_behind_stale_data() {
    let root = resolver::testing::Signed::around_now(".");
    let example = resolver::testing::Signed::around_now("example");
    let mut fast_www = signed_behind(
        &example,
        "www.example",
        300,
        RData::Cname(name_of("two.example")),
        7,
        true,
    );
    fast_www.extend(signed_behind(
        &example,
        "two.example",
        300,
        RData::A([192, 0, 2, 8].into()),
        8,
        false,
    ));
    let short = signed_behind(
        &example,
        "www.example",
        1,
        RData::A([192, 0, 2, 7].into()),
        0,
        true,
    );
    let fast_table: Table = Arc::new(Mutex::new(chain_table(&root, &example, fast_www)));
    let slow_table: Table = Arc::new(Mutex::new(chain_table(&root, &example, short)));
    let (fast, _, quiet) = staged(fast_table, Duration::ZERO, None).await;
    quiet.store(true, std::sync::atomic::Ordering::SeqCst);
    let (slow, ..) = staged(Arc::clone(&slow_table), Duration::from_millis(100), None).await;
    let service = racing(
        vec![fast, slow],
        Concurrency::Two,
        Some(validating(root.anchor())),
    );
    let stale =
        cache::StaleLimits::new(Ttl::new(60).unwrap(), Ttl::new(30).unwrap()).expect("limits");
    service
        .inner
        .cache
        .reload(TtlLimits::default(), stale, Cache::DEFAULT_BYTES);
    let policy = service.inner.policy.load_full();
    let forwarder = policy.forwarder.clone().unwrap();
    let client = std::net::IpAddr::from([192, 0, 2, 1]);
    let request = www_request();
    let fetch = || {
        service.fetch(
            &forwarder,
            &request,
            false,
            Arc::clone(&policy),
            Trigger::Query { client },
            None,
        )
    };
    assert_eq!(fetch().await.rcode, Rcode::NOERROR, "the seed");
    tokio::time::sleep(Duration::from_millis(1_200)).await;
    *slow_table.lock().unwrap() = chain_table(
        &root,
        &example,
        signed_behind(
            &example,
            "www.example",
            300,
            RData::A([192, 0, 2, 7].into()),
            2,
            true,
        ),
    );
    quiet.store(false, std::sync::atomic::Ordering::SeqCst);
    let answer = fetch().await;
    assert_eq!((answer.rcode, answer.spent), (Rcode::SERVFAIL, true));
    assert!(
        service.stale(&www_request(), &policy, &forwarder).is_some(),
        "the stale answer stands"
    );
    assert!(!holds_failure(&service, &www_request()), "no recheck entry");
}

/// Where the route does not validate, a race takes the two paths of today after it ends. Behind
/// stale data, every member silent writes the recheck entry of RFC 8767 section 5. A query with
/// DNSSEC OK bypasses the cache on such a route: every member silent writes no entry, the
/// failure is costly for the question, and the next question of the same client is held off, so
/// nobody hears it; a later half past its deadline is spent and costly for the machine, which
/// holds nobody off. Breaks: no recheck entry where the refresh failed; no cost of the question
/// on the bypass path.
#[tokio::test]
async fn a_race_on_a_route_that_does_not_validate_keeps_the_cache_rules() {
    let short = Record {
        ttl: Ttl::new(1).unwrap(),
        ..a_record("www.example")
    };
    let table = || {
        Arc::new(Mutex::new(std::collections::HashMap::from([(
            ("www.example.".to_string(), RecordType::A),
            vec![short.clone()],
        )])))
    };
    let pair = || async {
        let (one, one_asked, one_quiet) = staged(table(), Duration::ZERO, None).await;
        let (two, two_asked, two_quiet) = staged(table(), Duration::from_millis(20), None).await;
        let upstreams = vec![one, two];
        let service = racing_with(
            &upstreams,
            &[true, true],
            Settings {
                forwarding: patient(
                    upstreams.clone(),
                    Duration::from_millis(300),
                    Duration::from_secs(1),
                    0,
                ),
                ..settings()
            },
        );
        let silence = move || {
            one_quiet.store(true, std::sync::atomic::Ordering::SeqCst);
            two_quiet.store(true, std::sync::atomic::Ordering::SeqCst);
        };
        let heard = move || one_asked.lock().unwrap().len() + two_asked.lock().unwrap().len();
        (service, silence, heard)
    };
    let client = std::net::IpAddr::from([192, 0, 2, 1]);
    let dnssec_ok = Request {
        dnssec_ok: true,
        ..www_request()
    };

    let (service, silence, _) = pair().await;
    let stale =
        cache::StaleLimits::new(Ttl::new(60).unwrap(), Ttl::new(30).unwrap()).expect("limits");
    service
        .inner
        .cache
        .reload(TtlLimits::default(), stale, Cache::DEFAULT_BYTES);
    let policy = service.inner.policy.load_full();
    let forwarder = policy.forwarder.clone().unwrap();
    let fetch = |request: Request<'static>, bypass: bool, spend: Option<Spend>| {
        let (service, policy, forwarder) =
            (service.clone(), Arc::clone(&policy), Arc::clone(&forwarder));
        async move {
            service
                .fetch(
                    &forwarder,
                    &request,
                    bypass,
                    policy,
                    Trigger::Query { client },
                    spend.as_ref(),
                )
                .await
        }
    };
    assert_eq!(
        fetch(www_request(), false, None).await.rcode,
        Rcode::NOERROR
    );
    tokio::time::sleep(Duration::from_millis(1_200)).await;
    silence();
    let failed = fetch(www_request(), false, None).await;
    assert!(failed.failed);
    assert!(holds_failure(&service, &www_request()), "the recheck entry");

    let (service, silence, _) = pair().await;
    silence();
    let policy = service.inner.policy.load_full();
    let forwarder = policy.forwarder.clone().unwrap();
    let bypassed = service
        .fetch(
            &forwarder,
            &dnssec_ok,
            true,
            Arc::clone(&policy),
            Trigger::Query { client },
            None,
        )
        .await;
    assert_eq!(
        (bypassed.failed, bypassed.costly),
        (true, Some(Cost::Question))
    );
    assert!(
        !holds_failure(&service, &www_request()),
        "the bypass writes nothing"
    );
    let late = Spend::until(tokio::time::Instant::now());
    late.follow();
    let spent = service
        .fetch(
            &forwarder,
            &dnssec_ok,
            true,
            Arc::clone(&policy),
            Trigger::Query { client },
            Some(&late),
        )
        .await;
    assert_eq!((spent.spent, spent.costly), (true, Some(Cost::Machine)));

    let (service, silence, heard_now) = pair().await;
    silence();
    let query = query_with_dnssec_ok(b"\x03www\x07example\x00", RecordType::A);
    assert_eq!(answer_from(&service, &query).await.rcode(), Rcode::SERVFAIL);
    let asked = heard_now();
    assert_eq!(answer_from(&service, &query).await.rcode(), Rcode::SERVFAIL);
    assert_eq!(heard_now(), asked, "the prefix of the client is held off");
}

/// The reply of the upstream of `service` to `request`, as the resolution of its forwarder
/// takes it, before any judgement.
async fn upstream_reply(service: &DnsService, request: &Request<'_>) -> Message<'static> {
    let policy = service.inner.policy.load_full();
    let forwarder = policy.forwarder.clone().unwrap();
    forwarder
        .resolution
        .resolve(request, &forwarder.upstreams, &forwarder.health)
        .await
        .unwrap()
}

/// `Forwarder::judge` types each way a reply fails, and ages a reply from when it arrived. On a
/// validating forward:
///
/// - a Secure reply passes, and a reply that arrived 30 s before its judgement has its TTL of
///   300 aged to 270 or 269, against 299 or 300 for one judged at once, and each answer keeps
///   the arrival it was given;
/// - a reply with a changed record is `Bogus`, and one with SERVFAIL is `Code`;
/// - a chase with its deadline spent gives no verdict, `Unjudged(Late)`, whose answer says that
///   nothing answered in time, and the same with `alone` is `Spent`, which says so too;
/// - a chase whose share of the budget is spent is Bogus by the budget, `Bogus`, and the same
///   with `alone` is `Spent`, with the answer of `spent()`.
///
/// Breaks: age from the moment of the judgement (the waited one keeps 300); give the answer
/// the moment of the judgement as its arrival; type a failure code as `None`; ignore `alone`
/// (no `Spent`).
#[tokio::test]
async fn a_judged_reply_says_why_it_fails() {
    let request = Request::new(Question {
        name: Name::from_text("www.example").unwrap(),
        qtype: RecordType::A,
        qclass: Class::IN,
    });
    let (service, _) =
        signed_forwarding(|example| example.sign(vec![a_record("www.example")])).await;
    let policy = service.inner.policy.load_full();
    let forwarder = policy.forwarder.clone().unwrap();
    let judge = |reply: Message<'static>,
                 arrived: Instant,
                 judging: Judging,
                 alone: bool,
                 spend: Option<Arc<Spend>>| {
        let (forwarder, policy, request) = (&forwarder, &policy, &request);
        async move {
            forwarder
                .judge(
                    reply,
                    arrived,
                    &judging,
                    alone,
                    request,
                    policy,
                    None,
                    spend.as_deref(),
                    &mut resolver::Path::off(),
                )
                .await
        }
    };
    let ttl = |judged: &ForwardJudged| judged.answer.records[0].ttl.seconds();
    let reply = upstream_reply(&service, &request).await;

    // Bounds rather than one value, because a second of the clock can pass during a judgement,
    // and the arrival as given.
    let at = Instant::now();
    let now = judge(
        reply.clone(),
        at,
        forwarder.judging(None, true),
        false,
        None,
    )
    .await;
    assert_eq!(now.failure, None);
    assert!(ttl(&now) >= 299, "aged {}", ttl(&now));
    assert_eq!(now.answer.arrived, Some(at));
    let earlier = Instant::now().checked_sub(Duration::from_secs(30)).unwrap();
    let waited = judge(
        reply.clone(),
        earlier,
        forwarder.judging(None, true),
        false,
        None,
    )
    .await;
    assert_eq!(waited.failure, None);
    assert!((269..=270).contains(&ttl(&waited)), "aged {}", ttl(&waited));
    assert_eq!(waited.answer.arrived, Some(earlier));

    let mut failing = reply.clone();
    failing.set_rcode(Rcode::SERVFAIL);
    let coded = judge(
        failing,
        Instant::now(),
        forwarder.judging(None, true),
        false,
        None,
    )
    .await;
    assert_eq!(coded.failure, Some(Failure::Code));

    let late = || Judging {
        deadline: tokio::time::Instant::now(),
        ..forwarder.judging(None, true)
    };
    let unknown = judge(reply.clone(), Instant::now(), late(), false, None).await;
    assert_eq!(unknown.failure, Some(Failure::Unjudged(Unjudged::Late)));
    assert!(unknown.answer.timed_out);
    let spent_late = judge(reply.clone(), Instant::now(), late(), true, None).await;
    assert_eq!(spent_late.failure, Some(Failure::Spent));
    assert!(spent_late.answer.spent);
    assert!(spent_late.answer.timed_out);

    let spent_share = || {
        let spend = Arc::new(Spend::until(
            tokio::time::Instant::now() + Duration::from_secs(10),
        ));
        spend.give_share(Spend::spent());
        spend
    };
    let budget = judge(
        reply.clone(),
        Instant::now(),
        forwarder.judging(None, true),
        false,
        Some(spent_share()),
    )
    .await;
    assert_eq!(budget.failure, Some(Failure::Bogus));
    let alone = judge(
        reply,
        Instant::now(),
        forwarder.judging(None, true),
        true,
        Some(spent_share()),
    )
    .await;
    assert_eq!(alone.failure, Some(Failure::Spent));
    assert!(alone.answer.spent);
    assert!(
        !alone.answer.timed_out,
        "a budget that ran out is no timeout"
    );

    let (service, _) = signed_forwarding(|example| {
        let mut signed = example.sign(vec![a_record("www.example")]);
        signed[0] = Record {
            rdata: RData::A([192, 0, 2, 99].into()),
            ..signed[0].clone()
        };
        signed
    })
    .await;
    let policy = service.inner.policy.load_full();
    let forwarder = policy.forwarder.clone().unwrap();
    let reply = upstream_reply(&service, &request).await;
    let bogus = forwarder
        .judge(
            reply,
            Instant::now(),
            &forwarder.judging(None, true),
            false,
            &request,
            &policy,
            None,
            None,
            &mut resolver::Path::off(),
        )
        .await;
    assert_eq!(bogus.failure, Some(Failure::Bogus));
}

/// An answer that fails validation fails a lookup of the flattening task, as it is SERVFAIL to
/// a client, so its addresses never enter a flattened set. The same answer signed as it was
/// answers.
#[tokio::test]
async fn a_bogus_answer_fails_a_lookup_of_the_flattening_task() {
    let (service, _) = signed_forwarding(|example| {
        let mut signed = example.sign(vec![a_record("www.example")]);
        signed[0] = Record {
            rdata: RData::A([192, 0, 2, 99].into()),
            ..signed[0].clone()
        };
        signed
    })
    .await;
    let looked = service
        .flatten_lookup(&name_of("www.example"), RecordType::A)
        .await;
    let Lookup::Answered { rcode, answers, .. } = &looked else {
        panic!("{looked:?}");
    };
    assert_eq!((*rcode, answers.len()), (Rcode::SERVFAIL, 0), "{looked:?}");

    let (service, _) =
        signed_forwarding(|example| example.sign(vec![a_record("www.example")])).await;
    let looked = service
        .flatten_lookup(&name_of("www.example"), RecordType::A)
        .await;
    assert!(
        matches!(
            looked,
            Lookup::Answered {
                rcode: Rcode::NOERROR,
                ..
            }
        ),
        "{looked:?}"
    );
}

/// The name, the type and the purpose of each step of the path of `answer`, in order.
fn path_of(answer: &Answer<'_>) -> Vec<(String, RecordType, resolver::path::Purpose)> {
    answer
        .path
        .as_deref()
        .map(|path| {
            path.steps()
                .iter()
                .map(|step| (step.name.to_string(), step.qtype, step.purpose))
                .collect()
        })
        .unwrap_or_default()
}

/// The path of a validating forward holds the question, then each chain question that its
/// chase asked, marked `chain`, in the order the upstream heard them, all at that upstream. A
/// second forward finds the links in the chain store, so its chase sends nothing and records
/// nothing. Break: absorb the child of a chain question as `answer`, or do not absorb it.
#[tokio::test]
async fn a_forwarded_answer_carries_its_question_and_its_chain_questions() {
    use resolver::path::Purpose::{Answer as Asked, Chain};
    let request = Request::new(Question {
        name: Name::from_text("www.example").unwrap(),
        qtype: RecordType::A,
        qclass: Class::IN,
    });
    let (service, asked) =
        signed_forwarding(|example| example.sign(vec![a_record("www.example")])).await;
    let policy = service.inner.policy.load_full();
    let forwarder = policy.forwarder.clone().unwrap();
    let answer = forwarder.forward(&request, &policy, None, None, true).await;
    assert_eq!(answer.validation(), tadoru_core::Validation::Secure);
    let heard: Vec<(String, RecordType, resolver::path::Purpose)> = asked
        .lock()
        .unwrap()
        .iter()
        .enumerate()
        .map(|(at, (name, qtype))| (name.clone(), *qtype, if at == 0 { Asked } else { Chain }))
        .collect();
    assert_eq!(heard.len(), 4, "{heard:?}");
    assert_eq!(path_of(&answer), heard);
    let path = answer.path.as_deref().unwrap();
    let server = socket_of(&path.steps()[0]);
    assert!(path.steps().iter().all(|step| socket_of(step) == server));
    assert_eq!(path.answered().map(|step| step.qtype), Some(RecordType::A));

    let again = forwarder.forward(&request, &policy, None, None, true).await;
    assert_eq!(
        path_of(&again),
        vec![("www.example.".to_string(), RecordType::A, Asked)]
    );
}

/// Two chases at once of one answer share the chain questions through the flight of the chain
/// store: whichever leads a question records it, and a waiter records nothing. So the chain
/// steps of the two paths together are the chain questions that the upstream heard, each
/// once. Break: record a step for a waiter.
#[tokio::test]
async fn a_chain_question_is_a_step_of_the_chase_that_asked_it() {
    use resolver::path::Purpose::Chain;
    let request = Request::new(Question {
        name: Name::from_text("www.example").unwrap(),
        qtype: RecordType::A,
        qclass: Class::IN,
    });
    let (service, asked) =
        signed_forwarding(|example| example.sign(vec![a_record("www.example")])).await;
    let policy = service.inner.policy.load_full();
    let forwarder = policy.forwarder.clone().unwrap();
    let (first, second) = tokio::join!(
        forwarder.forward(&request, &policy, None, None, true),
        forwarder.forward(&request, &policy, None, None, true),
    );
    let mut chained: Vec<(String, RecordType)> = [&first, &second]
        .into_iter()
        .flat_map(path_of)
        .filter(|(_, _, purpose)| *purpose == Chain)
        .map(|(name, qtype, _)| (name, qtype))
        .collect();
    let mut heard: Vec<(String, RecordType)> = asked
        .lock()
        .unwrap()
        .iter()
        .filter(|(name, qtype)| !(name == "www.example." && *qtype == RecordType::A))
        .cloned()
        .collect();
    chained.sort();
    heard.sort();
    assert_eq!(
        heard.len(),
        3,
        "each chain question went out once: {heard:?}"
    );
    assert_eq!(chained, heard);
}

/// What a chase held at the join of a chain question waits for.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Until {
    /// The other chase comes to the join of the same question. The other chase joins first, so
    /// the two share one flight.
    Arrives,
    /// A chase ended, after the flights it led were gone.
    Ended,
    /// The other chase led the flight of the question and answered or finished it. That chase
    /// then waits until the held one joined again.
    Answered,
    /// The test lets it go with [`let_go`].
    Released,
}

/// A chain question at whose join the first chase to reach it waits, on this thread. A test
/// arms it with [`hold_at`]. Each test of tokio runs its runtime on a thread of its own, so a
/// hold reaches the test that set it alone.
struct Hold {
    question: Question<'static>,
    until: Until,
    held: bool,
    release: Arc<tokio::sync::Notify>,
    /// For `Until::Answered`: set when the held chase is let go, and notified when it joined.
    released: bool,
    joined: Arc<tokio::sync::Notify>,
}

thread_local! {
    static HOLDS: std::cell::RefCell<Vec<Hold>> = const { std::cell::RefCell::new(Vec::new()) };
}

/// Hold the first chase that is about to join the flight of `question`, `until` the other
/// chase does what it says.
fn hold_at(question: Question<'static>, until: Until) {
    HOLDS.with(|holds| {
        holds.borrow_mut().push(Hold {
            question,
            until,
            held: false,
            release: Arc::new(tokio::sync::Notify::new()),
            released: false,
            joined: Arc::new(tokio::sync::Notify::new()),
        });
    });
}

/// Whether a chase was held at the join of `question`.
fn was_held(question: &Question<'_>) -> bool {
    HOLDS.with(|holds| {
        holds
            .borrow()
            .iter()
            .any(|hold| hold.held && hold.question == *question)
    })
}

/// Called by the chain loop between the step of a chase and its join of the flight of
/// `question`.
pub(super) async fn hold_before_join(question: &Question<'_>) {
    let release = HOLDS.with(|holds| {
        let mut holds = holds.borrow_mut();
        let hold = holds.iter_mut().find(|hold| hold.question == *question)?;
        match (hold.held, hold.until) {
            (false, _) => {
                hold.held = true;
                Some(Arc::clone(&hold.release))
            }
            (true, Until::Arrives) => {
                hold.release.notify_one();
                None
            }
            (true, Until::Ended | Until::Answered | Until::Released) => None,
        }
    });
    if let Some(release) = release {
        release.notified().await;
    }
}

/// Called by the chain loop where a chase joined the flight of `question`, as a leader or a
/// waiter. It tells a leader that waits in [`answered`] that the chase it let go joined.
pub(super) fn after_join(question: &Question<'_>) {
    HOLDS.with(|holds| {
        for hold in holds.borrow().iter() {
            if hold.released && hold.question == *question {
                hold.joined.notify_one();
            }
        }
    });
}

/// Called by the chain loop after the leader of `question` answered or finished it. It lets
/// the chase held `Until::Answered` go, and waits until it joined, so the leader goes on, and
/// stores its next links, only after that.
pub(super) async fn answered(question: &Question<'_>) {
    let joined = HOLDS.with(|holds| {
        let mut holds = holds.borrow_mut();
        let hold = holds.iter_mut().find(|hold| {
            hold.held
                && !hold.released
                && hold.until == Until::Answered
                && hold.question == *question
        })?;
        hold.released = true;
        hold.release.notify_one();
        Some(Arc::clone(&hold.joined))
    });
    if let Some(joined) = joined {
        joined.notified().await;
    }
    let after = AFTER.with(|after| {
        let mut after = after.borrow_mut();
        let at = after.iter().position(|(asked, _)| asked == question)?;
        Some(after.remove(at).1)
    });
    match after {
        Some(After::Panic) => panic!("a test unwinds the chase after it answered {question:?}"),
        Some(After::Run(check)) => check(),
        None => {}
    }
}

/// What the chase does once, right after it answered or finished a question, in a test.
enum After {
    /// It unwinds, as a panic in its blocking step does when the step comes back.
    Panic,
    /// It runs a check of the test while the chase stands there.
    Run(Box<dyn FnOnce()>),
}

/// What lets a held step go: a flag, and the condition its thread waits on.
type StepHold = Arc<(std::sync::Mutex<bool>, std::sync::Condvar)>;

/// The steps held by a test, by the chain store their chase validates with. A step runs on the
/// blocking pool, so this is a static of the process, keyed by the store, which is the test's
/// own.
static STEPS: std::sync::Mutex<Vec<(usize, StepHold)>> = std::sync::Mutex::new(Vec::new());

/// Hold every later step of a chase that validates with `chain`, on its blocking thread, until
/// the guard that this answers drops.
fn hold_steps(chain: &resolver::Chain) -> StepsHeld {
    let hold: StepHold = Arc::default();
    let key = std::ptr::from_ref(chain) as usize;
    STEPS.lock().unwrap().push((key, Arc::clone(&hold)));
    StepsHeld { key, hold }
}

/// The steps that [`hold_steps`] held. Its drop lets them go and removes its entry, on every
/// way out of the test, a failed assertion that unwinds included, so no blocked job keeps the
/// runtime from shutting down.
struct StepsHeld {
    key: usize,
    hold: StepHold,
}

impl Drop for StepsHeld {
    fn drop(&mut self) {
        let (released, wake) = &*self.hold;
        *released
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = true;
        wake.notify_all();
        STEPS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .retain(|(key, hold)| !(*key == self.key && Arc::ptr_eq(hold, &self.hold)));
    }
}

/// Called by the blocking step of a chase that validates with `chain`.
pub(super) fn in_step(chain: &resolver::Chain) {
    let key = std::ptr::from_ref(chain) as usize;
    let hold = STEPS
        .lock()
        .unwrap()
        .iter()
        .find(|(held, _)| *held == key)
        .map(|(_, hold)| Arc::clone(hold));
    if let Some(hold) = hold {
        let (released, wake) = &*hold;
        let mut released = released.lock().unwrap();
        while !*released {
            released = wake.wait(released).unwrap();
        }
    }
}

thread_local! {
    static AFTER: std::cell::RefCell<Vec<(Question<'static>, After)>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

/// Have the chase that answers `question` do `then` right after.
fn after_answer(question: Question<'static>, then: After) {
    AFTER.with(|after| after.borrow_mut().push((question, then)));
}

/// Let the chase held `Until::Released` at the join of `question` go.
fn let_go(question: &Question<'_>) {
    HOLDS.with(|holds| {
        for hold in holds.borrow().iter() {
            if hold.held && hold.until == Until::Released && hold.question == *question {
                hold.release.notify_one();
            }
        }
    });
}

/// Held by the chain loop for the whole of a chase. It is its first local, so it drops last,
/// after the flights that the chase led were gone, and it releases each chase held `Until`
/// a chase `Ended`.
pub(super) struct Ended;

impl Drop for Ended {
    fn drop(&mut self) {
        HOLDS.with(|holds| {
            for hold in holds.borrow().iter() {
                if hold.held && hold.until == Until::Ended {
                    hold.release.notify_one();
                }
            }
        });
    }
}

thread_local! {
    static WAITS: std::cell::RefCell<Vec<(Question<'static>, Arc<tokio::sync::Notify>)>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

/// What a test awaits to learn that a chase joined the flight of `question` as a waiter.
fn on_wait(question: Question<'static>) -> Arc<tokio::sync::Notify> {
    let joined = Arc::new(tokio::sync::Notify::new());
    WAITS.with(|waits| waits.borrow_mut().push((question, Arc::clone(&joined))));
    joined
}

/// Called by the chain loop where a chase joined the flight of `question` as a waiter.
pub(super) fn waiting(question: &Question<'_>) {
    WAITS.with(|waits| {
        for (waited, joined) in waits.borrow().iter() {
            if waited == question {
                joined.notify_one();
            }
        }
    });
}

/// The table of a scripted upstream, which a test can change while it serves.
type Table = Arc<Mutex<std::collections::HashMap<(String, RecordType), Vec<Record<'static>>>>>;

/// A scripted upstream over `table`, whose first `times` replies to `held` each wait until
/// `release` is notified once, after each notified `came`. Each reply is the one of the table
/// when its query came.
async fn held_upstream(
    table: Table,
    held: (String, RecordType),
    times: usize,
) -> (
    Upstream,
    Arc<Mutex<Vec<(String, RecordType)>>>,
    Arc<tokio::sync::Notify>,
    Arc<tokio::sync::Notify>,
) {
    let socket = Arc::new(tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap());
    let local = socket.local_addr().unwrap();
    let asked: Arc<Mutex<Vec<(String, RecordType)>>> = Arc::default();
    let came = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Notify::new());
    let (log, arrived, freed) = (Arc::clone(&asked), Arc::clone(&came), Arc::clone(&release));
    tokio::spawn(async move {
        let mut buffer = vec![0u8; 4096];
        let mut holding = times;
        while let Ok((len, from)) = socket.recv_from(&mut buffer).await {
            if crate::not_a_query(&buffer[..len]) {
                continue;
            }
            let Ok(query) = Message::parse(&buffer[..len]) else {
                continue;
            };
            let question = &query.questions[0];
            let key = (question.name.to_string().to_lowercase(), question.qtype);
            let served = table.lock().unwrap().clone();
            let Some(out) = scripted_reply(&served, &[], &log, &buffer[..len]) else {
                continue;
            };
            if holding > 0 && key == held {
                holding -= 1;
                arrived.notify_one();
                let (socket, freed) = (Arc::clone(&socket), Arc::clone(&freed));
                tokio::spawn(async move {
                    freed.notified().await;
                    let _ = socket.send_to(&out, from).await;
                });
            } else {
                let _ = socket.send_to(&out, from).await;
            }
        }
    });
    (Upstream::udp([local]), asked, came, release)
}

/// A signed root, a signed `example` whose DS set the root signs for other keys than its
/// own, the A set of `www.example` and the SOA set of `example`, behind an upstream whose
/// first `times` replies to `example. DS` wait. The service forwards there and validates.
/// Answers the root, the zone, the table and the upstream, with what `held_upstream` gives.
async fn flushed_forwarding(
    times: usize,
) -> (
    DnsService,
    resolver::testing::Signed,
    resolver::testing::Signed,
    Table,
    Arc<Mutex<Vec<(String, RecordType)>>>,
    Arc<tokio::sync::Notify>,
    Arc<tokio::sync::Notify>,
) {
    let root = resolver::testing::Signed::around_now(".");
    let example = resolver::testing::Signed::around_now("example");
    let other = resolver::testing::Signed::around_now("example");
    let mut table = std::collections::HashMap::new();
    table.insert((".".to_string(), RecordType::DNSKEY), root.key_set());
    table.insert(
        ("example.".to_string(), RecordType::DS),
        root.sign(vec![other.ds()]),
    );
    table.insert(
        ("example.".to_string(), RecordType::DNSKEY),
        example.key_set(),
    );
    table.insert(
        ("www.example.".to_string(), RecordType::A),
        example.sign(vec![a_record("www.example")]),
    );
    table.insert(
        ("example.".to_string(), RecordType::SOA),
        example.sign(vec![probe_soa()]),
    );
    let table: Table = Arc::new(Mutex::new(table));
    let (upstream, asked, came, release) = held_upstream(
        Arc::clone(&table),
        ("example.".to_string(), RecordType::DS),
        times,
    )
    .await;
    let service = DnsService::new().built_with(Settings {
        forwarding: Forwarding::to(vec![upstream]),
        dnssec: Some(validating(root.anchor())),
        ..settings()
    });
    (service, root, example, table, asked, came, release)
}

/// The SOA record of `example`.
fn probe_soa() -> Record<'static> {
    Record::new(
        Name::from_text("example").unwrap(),
        Class::IN,
        Ttl::new(300).unwrap(),
        RData::Soa(dns_proto::Soa {
            mname: Name::from_text("ns.example").unwrap(),
            rname: Name::from_text("admin.example").unwrap(),
            serial: dns_proto::Serial::new(1),
            refresh: 1,
            retry: 1,
            expire: 1,
            minimum: 300,
        }),
    )
}

/// The link of `example` in the store of the ordinary route.
fn example_link(service: &DnsService) -> Option<resolver::Link> {
    let policy = service.inner.policy.load_full();
    let chain = &policy.settings.dnssec.as_ref().unwrap().chain;
    chain
        .get(&Name::from_text("example").unwrap(), Instant::now())
        .map(|proved| proved.link().clone())
}

/// Where [`DnsService::flush`] calls [`in_flush`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum InFlush {
    /// After its begin, before its first removal.
    BeforeRemovals,
    /// After its last removal, before its end.
    AfterRemovals,
}

/// What a test has a flush do, and where.
type FlushHook = (InFlush, Box<dyn FnOnce()>);

thread_local! {
    static IN_FLUSH: std::cell::RefCell<Vec<FlushHook>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

/// Have the next flush on this thread run `then` at `at`, once.
fn at_flush(at: InFlush, then: impl FnOnce() + 'static) {
    IN_FLUSH.with(|hooks| hooks.borrow_mut().push((at, Box::new(then))));
}

/// Called by [`DnsService::flush`] at `at`, on the thread that flushes. It runs what the test
/// set there, once.
pub(super) fn in_flush(at: InFlush) {
    let then = IN_FLUSH.with(|hooks| {
        let mut hooks = hooks.borrow_mut();
        let found = hooks.iter().position(|(set, _)| *set == at)?;
        Some(hooks.remove(found).1)
    });
    if let Some(then) = then {
        then();
    }
}

/// A flush begins before its first removal: there, a count read before the flush no longer
/// holds, and nor does one read then. Break: begin the flush
/// after the removal of the cache, and both still hold at the hook.
#[tokio::test]
async fn a_flush_begins_before_its_first_removal() {
    let service = DnsService::new().built_with(settings());
    let before = service.flushes().seen();
    let held = Arc::new(Mutex::new(None));
    {
        let (service, held) = (service.clone(), Arc::clone(&held));
        at_flush(InFlush::BeforeRemovals, move || {
            let flushes = service.flushes();
            *held.lock().unwrap() = Some((flushes.since(before), flushes.since(flushes.seen())));
        });
    }
    service.flush(&tadoru_core::cached::Flush::All);
    assert_eq!(*held.lock().unwrap(), Some((true, true)));
    assert!(service.flushes().since(before));
    assert!(!service.flushes().since(service.flushes().seen()));
}

/// A count of the server's flushes read while a flush runs, after it passed the chain stores
/// and before its end, does not hold. A link written from it into the chain
/// store that the flush passed is refused there, as a resolution that starts during the flush
/// and reads the cuts of the walk before their removal writes it, and the store holds no link
/// after the flush. A count read after the flush stores. Breaks: a count read under a mark
/// holds, as before the task, or the flush ends before the hook; either way the link is stored.
#[tokio::test]
async fn a_link_from_a_count_read_during_a_flush_is_not_stored() {
    let validator = validating(resolver::testing::Signed::around_now(".").anchor());
    let service = DnsService::new().built_with(Settings {
        dnssec: Some(Arc::clone(&validator)),
        ..settings()
    });
    let zone = Name::from_text("example").unwrap();
    let write = {
        let (service, chain, zone) = (service.clone(), Arc::clone(&validator.chain), zone.clone());
        move || {
            let grounds = resolver::chain::Grounds {
                fence: &resolver::chain::Fence::EMPTY,
                seen: Some((service.flushes().seen(), service.flushes())),
            };
            let link = resolver::Link::Insecure(tadoru_core::Unsigned::Proved);
            let lives = Duration::from_secs(3600);
            let now = Instant::now();
            chain.insert(
                zone.clone(),
                link,
                lives,
                resolver::Above::Anchor,
                grounds,
                now,
            )
        }
    };
    let during = Arc::new(Mutex::new(None));
    {
        let (during, write) = (Arc::clone(&during), write.clone());
        at_flush(InFlush::AfterRemovals, move || {
            *during.lock().unwrap() = Some(write());
        });
    }
    service.flush(&tadoru_core::cached::Flush::All);
    assert_eq!(
        *during.lock().unwrap(),
        Some(false),
        "a write during the flush"
    );
    assert!(validator.chain.get(&zone, Instant::now()).is_none());
    assert!(write(), "a write after the flush");
    assert!(validator.chain.get(&zone, Instant::now()).is_some());
}

/// A flush between two chases of one question. Chase A starts and
/// asks `example. DS`, whose reply names keys that `example` does not have. While A waits, the
/// operator flushes, and the upstream comes to give the right DS set. Chase B starts after the
/// flush and waits on A's flight. A's reply is from a leader of before the flush, so B does not
/// use it: B asks alone, gets the right set, and reads Secure. A reads Bogus and stores nothing,
/// because its resolution saw the flush. The store holds the link that B proved. Break: let
/// B use any reply (`ChainReply::for_chase` always gives the message), and B reads Bogus.
#[tokio::test]
async fn a_chase_after_a_flush_does_not_use_a_reply_of_before_it() {
    let (service, root, example, table, asked, came, release) = flushed_forwarding(1).await;
    let request = Request::new(Question {
        name: Name::from_text("www.example").unwrap(),
        qtype: RecordType::A,
        qclass: Class::IN,
    });
    let policy = service.inner.policy.load_full();
    let forwarder = policy.forwarder.clone().unwrap();
    let ds = Question {
        name: Name::from_text("example").unwrap(),
        qtype: RecordType::DS,
        qclass: Class::IN,
    };
    let joined = on_wait(ds);
    let first = forwarder.forward(
        &request,
        &policy,
        Some((service.inner.flushes.seen(), &service.inner.flushes)),
        None,
        true,
    );
    let after = async {
        came.notified().await;
        service.flush(&cached::Flush::All);
        table.lock().unwrap().insert(
            ("example.".to_string(), RecordType::DS),
            root.sign(vec![example.ds()]),
        );
        let second = forwarder.forward(
            &request,
            &policy,
            Some((service.inner.flushes.seen(), &service.inner.flushes)),
            None,
            true,
        );
        let free = async {
            joined.notified().await;
            release.notify_one();
        };
        tokio::join!(second, free).0
    };
    let (first, second) = tokio::join!(first, after);
    assert!(
        matches!(first.validation(), tadoru_core::Validation::Bogus(_)),
        "{:?}",
        first.validation()
    );
    assert_eq!(second.validation(), tadoru_core::Validation::Secure);
    let ds_asked = asked
        .lock()
        .unwrap()
        .iter()
        .filter(|(name, qtype)| name == "example." && *qtype == RecordType::DS)
        .count();
    assert_eq!(ds_asked, 2, "B asked again");
    assert!(
        matches!(example_link(&service), Some(resolver::Link::Secure { .. })),
        "{:?}",
        example_link(&service)
    );
}

/// The probe of a negative trust anchor fences the chain replies of before its flush. Chase A
/// starts and asks `example. DS`, whose reply is wrong; while it waits, the probe of `example`
/// starts, flushes the links below `example`, and the upstream comes to give the right set. The
/// probe waits on A's flight, does not use A's reply, asks alone, and finds the chain Fixed. A
/// reads Bogus and stores nothing, because the flush moved the epoch of the store after A began
/// to ask. The store holds the link the probe proved. Break: let `Chain::flush` leave the
/// epoch, and A stores its Bogus link, which the probe then reads: Broken.
///
/// The reply to the probe's own `example. DS` waits until A ended. A stores the root keys,
/// which it asked after the flush, so without that wait the probe can skip the root question,
/// lead `example. DNSKEY` and store the link of `example` before A judges `example`. A then
/// reads that link from the store, and reads Secure.
#[tokio::test]
async fn a_probe_fences_the_chain_replies_of_before_its_flush() {
    let (service, root, example, table, asked, came, release) = flushed_forwarding(2).await;
    let request = Request::new(Question {
        name: Name::from_text("www.example").unwrap(),
        qtype: RecordType::A,
        qclass: Class::IN,
    });
    let policy = service.inner.policy.load_full();
    let forwarder = policy.forwarder.clone().unwrap();
    let ds = Question {
        name: Name::from_text("example").unwrap(),
        qtype: RecordType::DS,
        qclass: Class::IN,
    };
    let joined = on_wait(ds);
    let ended = tokio::sync::Notify::new();
    let first = async {
        let first = forwarder
            .forward(
                &request,
                &policy,
                Some((service.inner.flushes.seen(), &service.inner.flushes)),
                None,
                true,
            )
            .await;
        ended.notify_one();
        first
    };
    let probing = async {
        came.notified().await;
        table.lock().unwrap().insert(
            ("example.".to_string(), RecordType::DS),
            root.sign(vec![example.ds()]),
        );
        let suffix = Name::from_text("example").unwrap();
        let probe = service.probe(&suffix);
        // A's reply goes once the probe waits on A's flight, and the reply to the probe's own
        // question once A ended. A probe that used A's reply asks `example. DS` no more, so this
        // never ends, and the probe's outcome ends the select.
        let free = async {
            joined.notified().await;
            release.notify_one();
            came.notified().await;
            ended.notified().await;
            release.notify_one();
            std::future::pending::<Probed>().await
        };
        tokio::select! {
            probed = probe => probed,
            probed = free => probed,
        }
    };
    let (first, probed) = tokio::join!(first, probing);
    assert!(
        matches!(first.validation(), tadoru_core::Validation::Bogus(_)),
        "{:?}",
        first.validation()
    );
    assert_eq!(probed, Probed::Fixed);
    let ds_asked = asked
        .lock()
        .unwrap()
        .iter()
        .filter(|(name, qtype)| name == "example." && *qtype == RecordType::DS)
        .count();
    // A's question and the probe's own. A retransmit of the held one, past the timeout of the
    // upstream, can add a third.
    assert!(ds_asked >= 2, "the probe asked alone: {ds_asked}");
    assert!(
        matches!(example_link(&service), Some(resolver::Link::Secure { .. })),
        "{:?}",
        example_link(&service)
    );
}

/// The probe of a negative trust anchor fences the chain stores alone, so a chase hold written
/// before it still stands after it, and the count of flushes of the server does not move.
/// Control: a flush of the cache then ends the hold. Break: move the process-wide count of
/// flushes around the probe's flush, and the hold ends at the probe.
#[tokio::test]
async fn a_probe_leaves_the_chase_holds() {
    let (service, _, _, _, _, _, _) = flushed_forwarding(1).await;
    let now = Instant::now();
    let before = service.inner.flushes.seen();
    let generation = Generation::new(1);
    let key = (
        tadoru_core::Partition::from(generation),
        Name::from_text("held.example").unwrap(),
        RecordType::A,
        Class::IN,
        None,
    );
    let hold = ChaseHold {
        until: now + Duration::from_secs(60),
        seen: before,
        epochs: Vec::new(),
        generation,
        bogus: None,
    };
    assert!(service.inner.holds.hold(key.clone(), hold, now, |_| true));
    let suffix = Name::from_text("example").unwrap();
    let _ = service.probe(&suffix).await;
    assert!(
        !service.inner.flushes.since(before),
        "the count of flushes stood"
    );
    let read = || {
        service
            .inner
            .holds
            .read(&key, Vec::new, &service.inner.flushes, Instant::now())
    };
    assert!(read().is_some(), "the hold of before the probe stands");
    service.flush(&cached::Flush::Name(
        Name::from_text("other.example").unwrap(),
    ));
    assert!(read().is_none(), "control: a flush of the cache ends it");
}

/// A chain question.
fn chain_question(name: &str, qtype: RecordType) -> Question<'static> {
    Question {
        name: Name::from_text(name).unwrap(),
        qtype,
        qclass: Class::IN,
    }
}

/// The forwarding world of the open flights: a signed root and `example`, the A set of
/// `www.example`, an upstream whose first reply to `held` waits, and a validator whose chain
/// store charges its kept replies to a budget of its own.
struct OpenWorld {
    service: DnsService,
    settings: Settings,
    validator: Arc<resolver::Validator>,
    kept: Arc<resolver::KeptBytes>,
    root: resolver::testing::Signed,
    example: resolver::testing::Signed,
    table: Table,
    asked: Arc<Mutex<Vec<(String, RecordType)>>>,
    came: Arc<tokio::sync::Notify>,
}

impl OpenWorld {
    /// The world, with the DS set of `example` signed for other keys where `wrong`, and the
    /// resolution of the forwarder `resolution` where it is given.
    async fn new(held: (&str, RecordType), wrong: bool, resolution: Option<Resolution>) -> Self {
        let root = resolver::testing::Signed::around_now(".");
        let example = resolver::testing::Signed::around_now("example");
        let other = resolver::testing::Signed::around_now("example");
        let mut table = std::collections::HashMap::new();
        table.insert((".".to_string(), RecordType::DNSKEY), root.key_set());
        let ds = match wrong {
            true => other.ds(),
            false => example.ds(),
        };
        table.insert(
            ("example.".to_string(), RecordType::DS),
            root.sign(vec![ds]),
        );
        table.insert(
            ("example.".to_string(), RecordType::DNSKEY),
            example.key_set(),
        );
        table.insert(
            ("www.example.".to_string(), RecordType::A),
            example.sign(vec![a_record("www.example")]),
        );
        let table: Table = Arc::new(Mutex::new(table));
        // A held reply is never let go here: the tests that hold one end without it.
        let (upstream, asked, came, _) =
            held_upstream(Arc::clone(&table), (held.0.to_string(), held.1), 1).await;
        let kept = Arc::new(resolver::KeptBytes::new(resolver::Chain::KEPT_BYTES));
        let validator = Self::validator(&root, &kept);
        let mut settings = Settings {
            forwarding: Forwarding::to(vec![upstream]),
            dnssec: Some(Arc::clone(&validator)),
            ..settings()
        };
        if let Some(resolution) = resolution {
            settings.forwarding.resolution = resolution;
        }
        let service = DnsService::new().built_with(settings.clone());
        Self {
            service,
            settings,
            validator,
            kept,
            root,
            example,
            table,
            asked,
            came,
        }
    }

    /// A validator of `root` with a new chain store, charged to `kept`.
    fn validator(
        root: &resolver::testing::Signed,
        kept: &Arc<resolver::KeptBytes>,
    ) -> Arc<resolver::Validator> {
        let mut validator = (*validating(root.anchor())).clone();
        validator.chain = Arc::new(resolver::Chain::default().with_kept(Arc::clone(kept)));
        Arc::new(validator)
    }

    /// A forward of `www.example A` through the policy in force, counted under the flushes
    /// of now where `counted`.
    async fn forward(&self, counted: bool) -> Answer<'static> {
        let policy = self.service.inner.policy.load_full();
        let forwarder = policy.forwarder.clone().unwrap();
        let request = Request::new(chain_question("www.example", RecordType::A));
        let seen = counted.then(|| {
            (
                self.service.inner.flushes.seen(),
                &self.service.inner.flushes,
            )
        });
        forwarder.forward(&request, &policy, seen, None, true).await
    }

    /// How many times the upstream heard `name type`.
    fn heard(&self, name: &str, qtype: RecordType) -> usize {
        self.asked
            .lock()
            .unwrap()
            .iter()
            .filter(|(asked, rtype)| asked == name && *rtype == qtype)
            .count()
    }
}

/// The case of the DS set that a read of the store cannot close. Chase B is held before its
/// join of `example. DS`. Chase A leads it, answers, keeps it open, and waits until B joined.
/// The link of `example` is not stored yet, because A stores it only after the DNSKEY set, so
/// the second read of the store finds nothing. B joins as a waiter, reads the open flight, and
/// the upstream hears each chain question once. Every kept byte goes back when both chases end.
/// Break: finish the flight in place of keeping it open, and B leads the DS question again.
#[tokio::test]
async fn a_chase_that_joins_late_reads_the_open_flight() {
    let world = OpenWorld::new(("none.", RecordType::A), false, None).await;
    let ds = chain_question("example", RecordType::DS);
    hold_at(ds.clone(), Until::Answered);
    let waited = on_wait(ds.clone());
    let (first, second) = tokio::join!(world.forward(false), world.forward(false));
    assert!(was_held(&ds));
    for answer in [&first, &second] {
        assert_eq!(answer.validation(), tadoru_core::Validation::Secure);
    }
    assert!(
        tokio::time::timeout(Duration::ZERO, waited.notified())
            .await
            .is_ok(),
        "the held chase joined as a waiter"
    );
    for (name, qtype) in [
        (".", RecordType::DNSKEY),
        ("example.", RecordType::DS),
        ("example.", RecordType::DNSKEY),
    ] {
        assert_eq!(world.heard(name, qtype), 1, "{name} {qtype}");
    }
    drop((first, second));
    assert_eq!(world.kept.used(), 0, "every charge went back");
}

/// A flush while a flight is open. Chase A leads `example. DS`,
/// whose reply names other keys, keeps the flight open, and is held before its next join. The
/// operator flushes, and the upstream comes to give the right set. Chase B starts after the
/// flush, waits on A's open flight, does not use its reply, asks alone, and reads Secure. The
/// store holds the link B proved. Break: let B use any reply, and B reads Bogus.
#[tokio::test]
async fn a_chase_after_a_flush_does_not_use_an_open_flight_of_before_it() {
    let world = OpenWorld::new(("none.", RecordType::A), true, None).await;
    let dnskey = chain_question(".", RecordType::DNSKEY);
    hold_at(dnskey.clone(), Until::Ended);
    let waited = on_wait(chain_question("example", RecordType::DS));
    let after = async {
        while !was_held(&dnskey) {
            tokio::task::yield_now().await;
        }
        world.service.flush(&cached::Flush::All);
        world.table.lock().unwrap().insert(
            ("example.".to_string(), RecordType::DS),
            world.root.sign(vec![world.example.ds()]),
        );
        world.forward(true).await
    };
    let (_, second) = tokio::join!(world.forward(true), after);
    assert_eq!(second.validation(), tadoru_core::Validation::Secure);
    assert!(
        tokio::time::timeout(Duration::ZERO, waited.notified())
            .await
            .is_ok(),
        "B waited on the open flight"
    );
    assert_eq!(world.heard("example.", RecordType::DS), 2, "B asked again");
    assert!(
        matches!(
            example_link(&world.service),
            Some(resolver::Link::Secure { .. })
        ),
        "{:?}",
        example_link(&world.service)
    );
}

/// A chase cancelled while a flight it answered is open and another it leads still asks. A
/// waiter that read the open reply keeps it, and its charge stays counted until it lets it go;
/// a waiter of the flight that was still asking reads nothing; both questions are free again,
/// and every byte goes back.
#[tokio::test]
async fn a_cancelled_chase_lets_its_flights_go() {
    let world = OpenWorld::new((".", RecordType::DNSKEY), false, None).await;
    let store = &world.validator.chain;
    let ds = chain_question("example", RecordType::DS);
    let dnskey = chain_question(".", RecordType::DNSKEY);
    let mut first = Box::pin(world.forward(false));
    tokio::select! {
        _ = &mut first => panic!("the chase ended before its DNSKEY question"),
        () = world.came.notified() => {}
    }
    let held = world.kept.used();
    assert!(held > 0, "the DS reply is kept");
    let resolver::Joined::Waiter(mut early) = store.ask(&ds) else {
        panic!("the DS flight is open");
    };
    let reply = early.recv().await.expect("a reply").expect("the DS reply");
    let resolver::Joined::Waiter(mut late) = store.ask(&dnskey) else {
        panic!("the DNSKEY flight asks");
    };
    drop(first);
    assert!(
        late.recv().await.is_none(),
        "the question that was asking gives nothing"
    );
    assert!(matches!(store.ask(&ds), resolver::Joined::Leader(_)));
    assert!(matches!(store.ask(&dnskey), resolver::Joined::Leader(_)));
    assert_eq!(
        world.kept.used(),
        held,
        "the waiter still holds the DS reply"
    );
    drop((reply, early, late));
    assert_eq!(world.kept.used(), 0);
}

/// A chase that unwinds with a flight open, as a panic in its blocking step does when the
/// step comes back to the task. The question is free again and every
/// byte goes back.
#[tokio::test]
async fn a_chase_that_unwinds_lets_its_flights_go() {
    let world = OpenWorld::new(("none.", RecordType::A), false, None).await;
    let ds = chain_question("example", RecordType::DS);
    after_answer(ds.clone(), After::Panic);
    let unwound = {
        // Boxed: the future of the chase is over the size that the lint of large futures allows.
        let forward = std::panic::AssertUnwindSafe(Box::pin(world.forward(false)));
        panicked(forward).await
    };
    assert!(unwound, "the chase unwound");
    assert!(matches!(
        world.validator.chain.ask(&ds),
        resolver::Joined::Leader(_)
    ));
    assert_eq!(world.kept.used(), 0);
}

/// Poll `future` to its end, and answer whether it panicked.
async fn panicked<F: std::future::Future>(future: std::panic::AssertUnwindSafe<F>) -> bool {
    let mut future = std::pin::pin!(future);
    std::future::poll_fn(|context| {
        match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            future.as_mut().poll(context)
        })) {
            Ok(std::task::Poll::Ready(_)) => std::task::Poll::Ready(false),
            Ok(std::task::Poll::Pending) => std::task::Poll::Pending,
            Err(_) => std::task::Poll::Ready(true),
        }
    })
    .await
}

/// A chase that reaches its deadline with a flight open while a blocking step of it still runs.
/// After the DS question, every later step of the chase
/// is held on its blocking thread. The chase ends at its deadline, and while the step is still
/// held, the question is free again and every byte is back: the job holds the chase, not its
/// flights. Break: keep the open flights in the job's chase, and the DS flight is still open.
#[tokio::test]
async fn a_chase_at_its_deadline_lets_its_flights_go_before_its_step_ends() {
    let resolution = Resolution::new(
        resolver::UpstreamClient::new().with_timeout(Duration::from_millis(300)),
        resolver::RetryPolicy {
            deadline: Duration::from_millis(400),
            max_retries: 0,
            backoff: Duration::from_millis(1),
        },
    );
    let world = OpenWorld::new(("none.", RecordType::A), false, Some(resolution)).await;
    let ds = chain_question("example", RecordType::DS);
    let held: std::rc::Rc<std::cell::RefCell<Option<StepsHeld>>> = std::rc::Rc::default();
    let (slot, validator) = (std::rc::Rc::clone(&held), Arc::clone(&world.validator));
    after_answer(
        ds.clone(),
        After::Run(Box::new(move || {
            *slot.borrow_mut() = Some(hold_steps(&validator.chain));
        })),
    );
    let answer = world.forward(false).await;
    // Held until the end of the test, or until an assertion unwinds it.
    let _hold = held.borrow_mut().take().expect("the steps were held");
    assert_ne!(answer.validation(), tadoru_core::Validation::Secure);
    assert!(matches!(
        world.validator.chain.ask(&ds),
        resolver::Joined::Leader(_)
    ));
    assert_eq!(world.kept.used(), 0, "while the step is still held");
}

/// A leader that heard nothing finishes its flight at once, while its chase still runs. The
/// waiter that joined while it asked reads the empty answer. Right after the finish, with the
/// chase held there, another caller leads the question. Break: keep an empty flight open, and
/// that caller waits.
#[tokio::test]
async fn a_leader_that_heard_nothing_lets_its_flight_go_at_once() {
    let resolution = Resolution::new(
        resolver::UpstreamClient::new().with_timeout(Duration::from_millis(200)),
        resolver::RetryPolicy {
            deadline: Duration::from_millis(1500),
            max_retries: 0,
            backoff: Duration::from_millis(1),
        },
    );
    let world = OpenWorld::new(("example.", RecordType::DS), false, Some(resolution)).await;
    let ds = chain_question("example", RecordType::DS);
    let checked = std::rc::Rc::new(std::cell::Cell::new(false));
    let (seen, validator, question) = (
        std::rc::Rc::clone(&checked),
        Arc::clone(&world.validator),
        ds.clone(),
    );
    after_answer(
        ds.clone(),
        After::Run(Box::new(move || {
            assert!(
                matches!(validator.chain.ask(&question), resolver::Joined::Leader(_)),
                "the empty flight is gone while its chase runs"
            );
            seen.set(true);
        })),
    );
    let store = &world.validator.chain;
    let mut first = Box::pin(world.forward(false));
    tokio::select! {
        _ = &mut first => panic!("the chase ended before its DS question"),
        () = world.came.notified() => {}
    }
    let resolver::Joined::Waiter(mut waiting) = store.ask(&ds) else {
        panic!("the DS flight asks");
    };
    let (_, heard) = tokio::join!(first, waiting.recv());
    assert!(matches!(heard, Some(None)), "the empty answer");
    assert!(checked.get(), "the check ran");
    assert_eq!(world.kept.used(), 0);
}

/// A reply that no other chase may use is not kept open. The DS set
/// of `example` has a TTL of 0. Right after its leader hands it on, with its chase held there,
/// the question is free again and no byte is kept. Break: keep a flight open for any charged
/// reply, and the question waits behind a reply nobody can use.
#[tokio::test]
async fn a_reply_of_ttl_0_does_not_keep_its_flight() {
    let world = OpenWorld::new(("none.", RecordType::A), false, None).await;
    if let Some(records) = world
        .table
        .lock()
        .unwrap()
        .get_mut(&("example.".to_string(), RecordType::DS))
    {
        for record in records.iter_mut() {
            record.ttl = Ttl::new(0).unwrap();
        }
    }
    let ds = chain_question("example", RecordType::DS);
    let checked = std::rc::Rc::new(std::cell::Cell::new(false));
    let (seen, validator, kept, question) = (
        std::rc::Rc::clone(&checked),
        Arc::clone(&world.validator),
        Arc::clone(&world.kept),
        ds.clone(),
    );
    after_answer(
        ds,
        After::Run(Box::new(move || {
            assert!(
                matches!(validator.chain.ask(&question), resolver::Joined::Leader(_)),
                "the flight of a reply of TTL 0 is gone"
            );
            assert_eq!(kept.used(), 0, "and nothing is kept");
            seen.set(true);
        })),
    );
    let answer = world.forward(false).await;
    assert!(checked.get(), "the check ran");
    assert_eq!(answer.validation(), tadoru_core::Validation::Secure);
}

/// A reload while a flight is open. Chase A keeps its DS flight open, held before its next join
/// until the test lets it go. With the chain store kept, chase B of the new policy waits on
/// that flight and asks nothing. With a new store, chase C of the newer policy, while A's
/// flight is still open, leads the DS question itself. The two stores share one budget, and
/// every byte goes back when every chase has ended.
#[tokio::test]
async fn a_reload_keeps_or_leaves_the_open_flights_with_the_store() {
    let world = OpenWorld::new(("none.", RecordType::A), false, None).await;
    let dnskey = chain_question(".", RecordType::DNSKEY);
    hold_at(dnskey.clone(), Until::Released);
    let waited = on_wait(chain_question("example", RecordType::DS));
    let after = async {
        while !was_held(&dnskey) {
            tokio::task::yield_now().await;
        }
        world
            .service
            .reload(Revision::new(1), world.settings.clone());
        let kept = world.forward(false).await;
        assert!(
            tokio::time::timeout(Duration::ZERO, waited.notified())
                .await
                .is_ok(),
            "the kept store's flight was joined"
        );
        assert_eq!(world.heard("example.", RecordType::DS), 1);
        world.service.reload(
            Revision::new(2),
            Settings {
                dnssec: Some(OpenWorld::validator(&world.root, &world.kept)),
                ..world.settings.clone()
            },
        );
        let fresh = world.forward(false).await;
        assert!(
            tokio::time::timeout(Duration::ZERO, waited.notified())
                .await
                .is_err(),
            "the new store's chase did not wait"
        );
        assert_eq!(
            world.heard("example.", RecordType::DS),
            2,
            "it led the question"
        );
        assert!(was_held(&dnskey), "A was held all the while");
        let_go(&dnskey);
        (kept, fresh)
    };
    let (first, (kept, fresh)) = tokio::join!(world.forward(false), after);
    for answer in [&first, &kept, &fresh] {
        assert_eq!(answer.validation(), tadoru_core::Validation::Secure);
    }
    drop((first, kept, fresh));
    assert_eq!(world.kept.used(), 0, "the shared budget is whole again");
}

/// A race between two chases. Chase B's step read the store before chase A stored the root
/// keys, and B joins the flight of `. DNSKEY` only after A's whole chase ended. Every flight of
/// A is gone then, so B leads again. It reads the store first, finds the link, and asks
/// nothing. The upstream hears each chain question once, and the chain steps of the two paths
/// are those questions. The two chases meet at the join of `example. DS`, so they share it
/// whatever the load. Break: drop the second read of the store, and `. DNSKEY` goes out twice.
#[tokio::test]
async fn a_chase_held_before_its_join_asks_nothing_the_other_chase_stored() {
    use resolver::path::Purpose::Chain;
    let request = Request::new(Question {
        name: Name::from_text("www.example").unwrap(),
        qtype: RecordType::A,
        qclass: Class::IN,
    });
    let (service, asked) =
        signed_forwarding(|example| example.sign(vec![a_record("www.example")])).await;
    let policy = service.inner.policy.load_full();
    let forwarder = policy.forwarder.clone().unwrap();
    let question = |name: &str, qtype| Question {
        name: Name::from_text(name).unwrap(),
        qtype,
        qclass: Class::IN,
    };
    // The two chases share the flight of the DS set, so the test holds the one race it is
    // about: the root keys.
    hold_at(question("example", RecordType::DS), Until::Arrives);
    hold_at(question(".", RecordType::DNSKEY), Until::Ended);
    let (first, second) = tokio::join!(
        forwarder.forward(&request, &policy, None, None, true),
        forwarder.forward(&request, &policy, None, None, true),
    );
    assert!(
        was_held(&question(".", RecordType::DNSKEY)),
        "a chase was held before its join"
    );
    for answer in [&first, &second] {
        assert_eq!(answer.validation(), tadoru_core::Validation::Secure);
    }
    let mut heard: Vec<(String, RecordType)> = asked
        .lock()
        .unwrap()
        .iter()
        .filter(|(name, qtype)| !(name == "www.example." && *qtype == RecordType::A))
        .cloned()
        .collect();
    heard.sort();
    assert_eq!(
        heard,
        [
            (".".to_string(), RecordType::DNSKEY),
            ("example.".to_string(), RecordType::DS),
            ("example.".to_string(), RecordType::DNSKEY),
        ],
        "each chain question went out once"
    );
    let mut chained: Vec<(String, RecordType)> = [&first, &second]
        .into_iter()
        .flat_map(path_of)
        .filter(|(_, _, purpose)| *purpose == Chain)
        .map(|(name, qtype, _)| (name, qtype))
        .collect();
    chained.sort();
    assert_eq!(chained, heard);
}

/// A forward that every upstream failed carries the steps of its failure: a refusing upstream
/// is one step with its code, and the answer is SERVFAIL with that path. Break: give the path
/// only to an answer that succeeded.
#[tokio::test]
async fn a_failed_forward_carries_the_steps_of_its_failure() {
    let socket = tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
    let at = socket.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buffer = vec![0u8; 4096];
        while let Ok((len, from)) = socket.recv_from(&mut buffer).await {
            if crate::not_a_query(&buffer[..len]) {
                continue;
            }
            let Ok(query) = Message::parse(&buffer[..len]) else {
                continue;
            };
            let mut reply = Message::response_to(&query, 1232).into_owned();
            reply.set_rcode(Rcode::REFUSED);
            let mut out = Vec::new();
            reply.write(&mut out).unwrap();
            let _ = socket.send_to(&out, from).await;
        }
    });
    let settings = Settings {
        forwarding: Forwarding::to(vec![Upstream::udp([at])]),
        ..settings()
    };
    let service = DnsService::new().built_with(settings);
    let policy = service.inner.policy.load_full();
    let forwarder = policy.forwarder.clone().unwrap();
    let request = Request::new(Question {
        name: Name::from_text("www.example").unwrap(),
        qtype: RecordType::A,
        qclass: Class::IN,
    });
    let answer = forwarder.forward(&request, &policy, None, None, true).await;
    assert_eq!(answer.rcode, Rcode::REFUSED);
    let path = answer.path.as_deref().expect("the failure has its path");
    assert!(!path.steps().is_empty());
    assert!(path.steps().iter().all(|step| socket_of(step) == at
        && step.outcome == resolver::path::Outcome::Code(Rcode::REFUSED)));
}

/// The answer of `service` to the question of `query`, before it becomes a message, for a test
/// that reads what the query log is handed, such as the path. It asks as the server's own
/// lookup does, under a group that tests nothing.
pub(crate) async fn answer_inside(service: &DnsService, query: &[u8]) -> Answer<'static> {
    answer_logged(service, query, true).await
}

/// [`answer_inside`], with a query log where `logged`, so the answer carries its path where
/// the log stores it.
pub(crate) async fn answer_logged(
    service: &DnsService,
    query: &[u8],
    logged: bool,
) -> Answer<'static> {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = query_log(dir.path());
    let service = &match logged {
        true => service.clone().with_query_log(telemetry.log.clone()),
        false => service.clone(),
    };
    let policy = service.inner.policy.load_full();
    let request = Message::parse(query).unwrap().into_owned();
    let held = service.inner.sources.load_full();
    let group = Group {
        blocking: false,
        cname_blocking: false,
        canary: false,
        ..Group::default()
    };
    let deciding = Deciding {
        asker: Asker {
            client: tadoru_core::ClientId::FALLBACK,
            group: &group,
        },
        origin: Origin::Server,
        subnet: Subnet::Absent,
        held: &held,
    };
    let answer = service
        .resolve_or_answer_locally(&request, &policy, deciding, true)
        .await;
    Answer {
        records: answer.records.into_iter().map(Record::into_owned).collect(),
        authorities: answer
            .authorities
            .into_iter()
            .map(Record::into_owned)
            .collect(),
        additionals: answer
            .additionals
            .into_iter()
            .map(Record::into_owned)
            .collect(),
        ..answer
    }
}

/// A chain question whose one attempt the deadline of the chase cuts keeps that attempt as a
/// step: the chase of a validating forward, with an upstream silent on the DS question and a
/// deadline shorter than the timeout of an attempt, ends in a `chain` step with a timeout. The
/// control is the same upstream answering the DS question, whose path has no timeout. Break:
/// cut the resolution of the chain question from outside, and its step is lost.
#[tokio::test]
async fn a_chain_question_that_the_deadline_cuts_keeps_its_step() {
    use resolver::path::{Outcome, Purpose};
    for silent_on_ds in [true, false] {
        let root = resolver::testing::Signed::around_now(".");
        let example = resolver::testing::Signed::around_now("example");
        let mut table = std::collections::HashMap::new();
        table.insert((".".to_string(), RecordType::DNSKEY), root.key_set());
        table.insert(
            ("example.".to_string(), RecordType::DS),
            root.sign(vec![example.ds()]),
        );
        table.insert(
            ("example.".to_string(), RecordType::DNSKEY),
            example.key_set(),
        );
        table.insert(
            ("www.example.".to_string(), RecordType::A),
            example.sign(vec![a_record("www.example")]),
        );
        let socket = tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
        let at = socket.local_addr().unwrap();
        let asked: Arc<Mutex<Vec<(String, RecordType)>>> = Arc::default();
        let log = Arc::clone(&asked);
        tokio::spawn(async move {
            let mut buffer = vec![0u8; 4096];
            while let Ok((len, from)) = socket.recv_from(&mut buffer).await {
                if crate::not_a_query(&buffer[..len]) {
                    continue;
                }
                let Ok(query) = Message::parse(&buffer[..len]) else {
                    continue;
                };
                if silent_on_ds && query.questions[0].qtype == RecordType::DS {
                    continue;
                }
                let Some(out) = scripted_reply(&table, &[], &log, &buffer[..len]) else {
                    continue;
                };
                let _ = socket.send_to(&out, from).await;
            }
        });
        let settings = Settings {
            forwarding: Forwarding {
                resolution: resolver::Resolution::new(
                    resolver::UpstreamClient::new().with_timeout(Duration::from_secs(2)),
                    resolver::RetryPolicy {
                        deadline: Duration::from_millis(400),
                        max_retries: 0,
                        backoff: Duration::from_millis(1),
                    },
                ),
                ..Forwarding::to(vec![Upstream::udp([at])])
            },
            dnssec: Some(validating(root.anchor())),
            ..settings()
        };
        let service = DnsService::new().built_with(settings);
        let policy = service.inner.policy.load_full();
        let forwarder = policy.forwarder.clone().unwrap();
        let request = Request::new(Question {
            name: Name::from_text("www.example").unwrap(),
            qtype: RecordType::A,
            qclass: Class::IN,
        });
        let answer = forwarder.forward(&request, &policy, None, None, true).await;
        let path = answer.path.as_deref().expect("a path");
        let timed_out: Vec<_> = path
            .steps()
            .iter()
            .filter(|step| step.outcome == Outcome::Timeout)
            .map(|step| (step.name.to_string(), step.qtype, step.purpose))
            .collect();
        match silent_on_ds {
            true => assert_eq!(
                timed_out,
                vec![("example.".to_string(), RecordType::DS, Purpose::Chain)]
            ),
            false => assert!(timed_out.is_empty(), "{timed_out:?}"),
        }
    }
}

/// A later half of a chase across routes resolves until the deadline of its question, and
/// records its steps as the first half does. Break: give the later half a path that is off.
#[tokio::test]
async fn a_later_half_records_its_steps() {
    let (upstream, _) = answering_upstream(vec![a_record("www.example")]).await;
    let at = socket_at(&upstream.addresses()[0]);
    let service = DnsService::new().built_with(Settings {
        forwarding: Forwarding::to(vec![upstream]),
        ..settings()
    });
    let policy = service.inner.policy.load_full();
    let forwarder = policy.forwarder.clone().unwrap();
    let spend = Spend::until(tokio::time::Instant::now() + Duration::from_secs(2));
    spend.follow();
    let request = Request::new(Question {
        name: Name::from_text("www.example").unwrap(),
        qtype: RecordType::A,
        qclass: Class::IN,
    });
    let answer = forwarder
        .forward(&request, &policy, None, Some(&spend), true)
        .await;
    assert_eq!(answer.rcode, Rcode::NOERROR);
    let servers: Vec<_> = answer
        .path
        .as_deref()
        .map(|path| path.steps().iter().map(socket_of).collect())
        .unwrap_or_default();
    assert_eq!(servers, vec![at]);
}

/// The answer of a forward with validation off, which holds an alias into a zone of this
/// server, keeps the step of the upstream through the checks of the answer. Break: drop the
/// path where `forward` returns.
#[tokio::test]
async fn an_alias_into_a_local_zone_keeps_the_step_of_the_upstream() {
    let (upstream, _) =
        answering_upstream(vec![alias("evil.example.com", "nas.example.test")]).await;
    let at = socket_at(&upstream.addresses()[0]);
    let service = housed(
        tadoru_core::Rebinding::new(false, Vec::new(), Vec::new(), Vec::new()),
        upstream,
    );
    let answer = answer_inside(
        &service,
        &query_for(&wire_of("evil.example.com"), RecordType::A),
    )
    .await;
    assert_eq!(answer.rcode, Rcode::NOERROR);
    let servers: Vec<_> = answer
        .path
        .as_deref()
        .map(|path| path.steps().iter().map(socket_of).collect())
        .unwrap_or_default();
    assert_eq!(servers, vec![at]);
}

/// An upstream on loopback that answers every query with `rcode` and nothing else.
async fn coded_upstream(rcode: Rcode) -> std::net::SocketAddr {
    let socket = tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
    let at = socket.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buffer = vec![0u8; 4096];
        while let Ok((len, from)) = socket.recv_from(&mut buffer).await {
            if crate::not_a_query(&buffer[..len]) {
                continue;
            }
            let Ok(query) = Message::parse(&buffer[..len]) else {
                continue;
            };
            let mut reply = Message::response_to(&query, 1232).into_owned();
            reply.set_rcode(rcode);
            let mut out = Vec::new();
            reply.write(&mut out).unwrap();
            let _ = socket.send_to(&out, from).await;
        }
    });
    at
}

/// The row of a forwarded answer names the upstream that answered, and not the one that failed
/// before it, and its path holds both attempts in order: a `SERVFAIL` step, then an `answer`
/// step. With `store_names` off the row has neither. The writer filters both too, so this holds
/// the two together, and `row_for_writes_the_path_under_store_names` holds `row_for` alone.
/// Breaks: drop the upstream of `forward`, and the first row has none. Leave the path out of
/// the `Outcome`, and the first row has no path.
#[tokio::test]
async fn a_forwarded_row_names_the_upstream_that_answered() {
    let failing = coded_upstream(Rcode::SERVFAIL).await;
    let (good, _) = answering_upstream(vec![a_record("www.example")]).await;
    let good_at = socket_at(&good.addresses()[0]);
    let dir = tempfile::tempdir().unwrap();
    let telemetry = query_log(dir.path());
    let settings = Settings {
        forwarding: Forwarding::to(vec![Upstream::udp([failing]), good]),
        ..settings()
    };
    let service = DnsService::new()
        .built_with(settings)
        .with_query_log(telemetry.log.clone());
    let www = query_for(b"\x03www\x07example\x00", RecordType::A);
    let answer = answer_from(&service, &www).await;
    assert_eq!(answer.rcode(), Rcode::NOERROR);
    let rows = wait_for_rows(&telemetry.store, 1);
    assert_eq!(rows[0].upstream, Some(good_at.to_string()));
    let path: serde_json::Value =
        serde_json::from_str(rows[0].path.as_deref().expect("a path")).unwrap();
    let steps: Vec<_> = path["steps"]
        .as_array()
        .unwrap()
        .iter()
        .map(|step| {
            (
                step["server"].as_str().unwrap().to_owned(),
                step["answer"].as_str().unwrap().to_owned(),
                step["for"].as_str().unwrap().to_owned(),
            )
        })
        .collect();
    let step = |at: std::net::SocketAddr, answer: &str| {
        (at.to_string(), answer.to_owned(), String::from("answer"))
    };
    assert_eq!(
        steps,
        [step(failing, "SERVFAIL"), step(good_at, "answer")],
        "{path}"
    );
    assert_eq!(path["left_out"], 0);

    // Names off in the settings of the query, while the store still writes names: the row
    // that `row_for` hands over carries no upstream.
    service.reload(
        Revision::new(2),
        Settings {
            privacy: query_log::Privacy {
                store_names: false,
                ..query_log::Privacy::STORE_ALL
            },
            ..settings_of(&service)
        },
    );
    let mail = query_for(b"\x04mail\x07example\x00", RecordType::A);
    answer_from(&service, &mail).await;
    let rows = wait_for_rows(&telemetry.store, 2);
    let names_off = rows
        .iter()
        .find(|row| row.name.is_none())
        .expect("the row with names off");
    assert_eq!(names_off.upstream, None);
    assert_eq!(names_off.path, None);
}

/// Every waiter of a coalesced forward gets the path of the one resolution that answered it,
/// because that is the work that answered it. One query reaches the upstream, and both rows
/// hold the same path of one step. Break: give a waiter no path, and its row has none.
#[tokio::test]
async fn the_waiters_of_one_resolution_share_its_path() {
    let (upstream, asked, gate) = gated_upstream(vec![a_record("www.example")]).await;
    let at = socket_at(&upstream.addresses()[0]);
    let dir = tempfile::tempdir().unwrap();
    let telemetry = query_log(dir.path());
    let service = DnsService::new()
        .built_with(Settings {
            forwarding: Forwarding::to(vec![upstream]),
            ..settings()
        })
        .with_query_log(telemetry.log.clone());
    let www = query_for(b"\x03www\x07example\x00", RecordType::A);
    let ask = || {
        let (service, www) = (service.clone(), www.clone());
        tokio::spawn(async move { answer_from(&service, &www).await })
    };
    let (first, second) = (ask(), ask());
    asked_reaches(&asked, 1).await;
    settle().await;
    gate.notify_one();
    for answer in joined([first, second]).await {
        assert_eq!(answer.rcode(), Rcode::NOERROR);
    }
    assert_eq!(asked.load(Ordering::Relaxed), 1, "the two did not coalesce");

    let rows = wait_for_rows(&telemetry.store, 2);
    let paths: Vec<_> = rows.iter().map(|row| row.path.clone()).collect();
    let path = paths[0].as_deref().expect("a path");
    assert!(path.contains(&format!(r#""server":"{at}""#)), "{path}");
    assert_eq!(paths[0], paths[1]);
}

/// `row_for` leaves the upstream out where the settings of the query have `store_names` off,
/// before the row reaches the writer, and keeps it with names on, the control. The row goes
/// through a writer with both switches on, so what is missing was left out by the row. Break:
/// build the group of the names in `QueryRow::new` whatever the switch says.
#[test]
fn row_for_leaves_out_the_upstream_with_names_off() {
    let request = Message::parse(&query_for(b"\x03www\x07example\x00", RecordType::A))
        .unwrap()
        .into_owned();
    let response = Message::response_to(&request, 512).into_owned();
    let group = Group::default();
    let asker = Asker {
        client: tadoru_core::ClientId::FALLBACK,
        group: &group,
    };
    let outcome = || Outcome {
        source: Source::Forwarded,
        validation: None,
        upstream: Some(tadoru_core::Destination::Address(
            "192.0.2.53:53".parse().unwrap(),
        )),
        path: None,
        blocked: None,
        policy: query_log::PolicyState::default(),
        extended_errors: Vec::new(),
    };
    for (store_names, upstream) in [(true, Some("192.0.2.53:53")), (false, None)] {
        let settings = Settings {
            privacy: query_log::Privacy {
                store_names,
                ..query_log::Privacy::STORE_ALL
            },
            ..settings()
        };
        let row = row_for(
            &request,
            &response,
            &context(Transport::Udp),
            &settings,
            asker,
            outcome(),
            Duration::ZERO,
        );
        // Through the writer with both switches on, so what is missing was left out here.
        let row = query_log::testing::stored(row);
        assert_eq!(row.upstream.as_deref(), upstream, "names {store_names}");
    }
}

/// `row_for` writes the path of the answer as its text where the settings of the query have
/// `store_names` on, and leaves it out with names off, before the row reaches the writer.
/// Breaks: build the group of the names in `QueryRow::new` whatever the switch says, and the
/// second row has a path. Leave the path out of the facts, and the first has none.
#[test]
fn row_for_writes_the_path_under_store_names() {
    let request = Message::parse(&query_for(b"\x03www\x07example\x00", RecordType::A))
        .unwrap()
        .into_owned();
    let response = Message::response_to(&request, 512).into_owned();
    let group = Group::default();
    let asker = Asker {
        client: tadoru_core::ClientId::FALLBACK,
        group: &group,
    };
    let mut path = resolver::Path::new();
    path.record(|| resolver::path::Step {
        server: tadoru_core::Destination::Address("192.0.2.53:53".parse().unwrap()),
        protocol: resolver::UpstreamProtocol::Udp,
        zone: None,
        name: name_of("www.example"),
        qtype: RecordType::A,
        outcome: resolver::path::Outcome::Answer,
        queries: 1,
        elapsed: Duration::from_micros(250),
        purpose: resolver::path::Purpose::Answer,
    });
    let path = Arc::new(path);
    let text = path_text::path_json(&path).unwrap();
    assert!(text.contains(r#""server":"192.0.2.53:53""#), "{text}");
    for (store_names, expected) in [(true, Some(text.as_str())), (false, None)] {
        let row = row_for(
            &request,
            &response,
            &context(Transport::Udp),
            &Settings {
                privacy: query_log::Privacy {
                    store_names,
                    ..query_log::Privacy::STORE_ALL
                },
                ..settings()
            },
            asker,
            Outcome {
                source: Source::Forwarded,
                validation: None,
                upstream: None,
                path: Some(Arc::clone(&path)),
                blocked: None,
                policy: query_log::PolicyState::default(),
                extended_errors: Vec::new(),
            },
            Duration::ZERO,
        );
        let row = query_log::testing::stored(row);
        assert_eq!(row.path.as_deref(), expected, "names {store_names}");
    }
}

/// A SERVFAIL that this server wrote names no upstream, though its path holds the steps: a
/// validating forward whose upstream refuses the DNSKEY question of the chase cannot build the
/// chain, and answers SERVFAIL of its own. The control is the same route with the DNSKEY
/// answered, whose answer stays the upstream's and names it. Break: take the upstream of the
/// path whatever the source.
#[tokio::test]
async fn a_failure_this_server_wrote_names_no_upstream() {
    for refuses_dnskey in [true, false] {
        let root = resolver::testing::Signed::around_now(".");
        let example = resolver::testing::Signed::around_now("example");
        let mut table = std::collections::HashMap::new();
        table.insert((".".to_string(), RecordType::DNSKEY), root.key_set());
        table.insert(
            ("example.".to_string(), RecordType::DS),
            root.sign(vec![example.ds()]),
        );
        table.insert(
            ("example.".to_string(), RecordType::DNSKEY),
            example.key_set(),
        );
        table.insert(
            ("www.example.".to_string(), RecordType::A),
            example.sign(vec![a_record("www.example")]),
        );
        let socket = tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
        let at = socket.local_addr().unwrap();
        let log: Arc<Mutex<Vec<(String, RecordType)>>> = Arc::default();
        tokio::spawn(async move {
            let mut buffer = vec![0u8; 4096];
            while let Ok((len, from)) = socket.recv_from(&mut buffer).await {
                if crate::not_a_query(&buffer[..len]) {
                    continue;
                }
                let Ok(query) = Message::parse(&buffer[..len]) else {
                    continue;
                };
                let out = match refuses_dnskey && query.questions[0].qtype == RecordType::DNSKEY {
                    true => {
                        let mut reply = Message::response_to(&query, 1232).into_owned();
                        reply.set_rcode(Rcode::REFUSED);
                        let mut out = Vec::new();
                        reply.write(&mut out).unwrap();
                        out
                    }
                    false => match scripted_reply(&table, &[], &log, &buffer[..len]) {
                        Some(out) => out,
                        None => continue,
                    },
                };
                let _ = socket.send_to(&out, from).await;
            }
        });
        let service = DnsService::new().built_with(Settings {
            forwarding: Forwarding::to(vec![Upstream::udp([at])]),
            dnssec: Some(validating(root.anchor())),
            ..settings()
        });
        let policy = service.inner.policy.load_full();
        let forwarder = policy.forwarder.clone().unwrap();
        let request = Request::new(Question {
            name: Name::from_text("www.example").unwrap(),
            qtype: RecordType::A,
            qclass: Class::IN,
        });
        let answer = forwarder.forward(&request, &policy, None, None, true).await;
        assert!(answer.path.is_some(), "refuses {refuses_dnskey}");
        match refuses_dnskey {
            true => {
                assert_eq!(answer.source, Source::Local);
                assert_eq!(answer.rcode, Rcode::SERVFAIL);
                assert_eq!(answer.upstream, None);
            }
            false => {
                assert_eq!(answer.source, Source::Forwarded);
                assert_eq!(answer.upstream, Some(tadoru_core::Destination::Address(at)));
            }
        }
    }
}

/// The upstream of a chase across two routes is the one its joined path names: where the
/// later half came from the cache, or no server replied to it, the server of the first route
/// that replied. Where the later half replied, its server. Break: keep the later half's
/// upstream.
#[test]
fn the_upstream_of_a_joined_chain_is_the_one_its_path_names() {
    let single = |step: resolver::path::Step| {
        let mut path = resolver::Path::new();
        path.record(|| step);
        Some(Arc::new(path))
    };
    let prefix = || Answer {
        path: single(step_to(1)),
        upstream: Some(tadoru_core::Destination::Address(
            "192.0.2.1:53".parse().unwrap(),
        )),
        ..Answer::code(Rcode::NOERROR)
    };
    let cached = Answer::code(Rcode::NOERROR);
    assert_eq!(
        joined_chain(prefix(), cached)
            .upstream
            .as_ref()
            .map(ToString::to_string)
            .as_deref(),
        Some("192.0.2.1:53")
    );
    let silent = Answer {
        path: single(resolver::path::Step {
            outcome: resolver::path::Outcome::Timeout,
            ..step_to(2)
        }),
        ..Answer::code(Rcode::SERVFAIL)
    };
    assert_eq!(
        joined_chain(prefix(), silent)
            .upstream
            .as_ref()
            .map(ToString::to_string)
            .as_deref(),
        Some("192.0.2.1:53")
    );
    let answered = Answer {
        path: single(step_to(3)),
        upstream: Some(tadoru_core::Destination::Address(
            "192.0.2.3:53".parse().unwrap(),
        )),
        ..Answer::code(Rcode::NOERROR)
    };
    assert_eq!(
        joined_chain(prefix(), answered)
            .upstream
            .as_ref()
            .map(ToString::to_string)
            .as_deref(),
        Some("192.0.2.3:53")
    );
}

/// The upstream of a forward is the attempt whose reply the client got: where every upstream
/// failed, the last failure code, and not the silent upstream after it. A forward that no
/// server replied to names none. Break: take the server of the last step.
#[tokio::test]
async fn the_upstream_of_a_failed_forward_is_the_one_whose_code_came_back() {
    let refusing = coded_upstream(Rcode::REFUSED).await;
    let silent = tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
    let silent_at = silent.local_addr().unwrap();
    let request = Request::new(Question {
        name: Name::from_text("www.example").unwrap(),
        qtype: RecordType::A,
        qclass: Class::IN,
    });
    let fast = |upstreams: Vec<Upstream>| Settings {
        forwarding: Forwarding {
            resolution: resolver::Resolution::new(
                resolver::UpstreamClient::new().with_timeout(Duration::from_millis(60)),
                resolver::RetryPolicy {
                    deadline: Duration::from_millis(500),
                    max_retries: 0,
                    backoff: Duration::from_millis(1),
                },
            ),
            ..Forwarding::to(upstreams)
        },
        ..settings()
    };
    let service = DnsService::new().built_with(fast(vec![
        Upstream::udp([refusing]),
        Upstream::udp([silent_at]),
    ]));
    let policy = service.inner.policy.load_full();
    let forwarder = policy.forwarder.clone().unwrap();
    let answer = forwarder.forward(&request, &policy, None, None, true).await;
    assert_eq!(answer.rcode, Rcode::REFUSED);
    assert_eq!(
        answer.upstream,
        Some(tadoru_core::Destination::Address(refusing))
    );
    let last = socket_of(answer.path.as_deref().unwrap().steps().last().unwrap());
    assert_eq!(last, silent_at, "the silent upstream was asked after");

    let service = DnsService::new().built_with(fast(vec![Upstream::udp([silent_at])]));
    let policy = service.inner.policy.load_full();
    let forwarder = policy.forwarder.clone().unwrap();
    let answer = forwarder.forward(&request, &policy, None, None, true).await;
    assert_eq!(answer.upstream, None);
    drop(silent);
}

/// A later half that a server replied to, and that ended in a failure of this server, names
/// no upstream, and the joined chain names none: a walk referred, then its servers stayed
/// silent, and the SERVFAIL is local. The path keeps the referral. Break: read the upstream
/// from the joined path, and it names the server of the referral.
#[test]
fn a_joined_chain_that_failed_here_names_no_upstream() {
    let prefix = Answer {
        upstream: None,
        ..Answer::code(Rcode::NOERROR)
    };
    let mut walked = resolver::Path::new();
    walked.record(|| resolver::path::Step {
        outcome: resolver::path::Outcome::Referral,
        ..step_to(4)
    });
    walked.record(|| resolver::path::Step {
        outcome: resolver::path::Outcome::Timeout,
        ..step_to(5)
    });
    let failed = Answer {
        path: Some(Arc::new(walked)),
        ..Answer::code(Rcode::SERVFAIL)
    };
    assert_eq!(failed.source, Source::Local);
    let joined = joined_chain(prefix, failed);
    assert_eq!(joined.rcode, Rcode::SERVFAIL);
    assert_eq!(
        joined.path.as_deref().map(|path| path.steps().len()),
        Some(2)
    );
    assert_eq!(joined.upstream, None);
}

/// The answer of a zone of this server at the end of a chase names the upstream that the
/// chase before it named, and no server that its path names: a walk that filled its path, so
/// that its end was left out, named none. Break: read the upstream from the joined path, and
/// it names the server of a referral.
#[test]
fn a_chase_into_a_zone_keeps_the_upstream_before_it() {
    let mut full = resolver::Path::new();
    for _ in 0..resolver::path::MAX_STEPS {
        full.record(|| resolver::path::Step {
            outcome: resolver::path::Outcome::Referral,
            ..step_to(1)
        });
    }
    full.record(|| step_to(2));
    assert_eq!(full.left_out(), 1);
    let zone = Answer {
        records: vec![a_record("www.example")],
        ..Answer::code(Rcode::NOERROR)
    };
    let ended = ended_in_zone(zone, Some(&full), None, true, Source::Recursed);
    assert_eq!(ended.upstream, None);
    assert_eq!(
        ended.path.as_deref().map(|path| path.steps().len()),
        Some(resolver::path::MAX_STEPS)
    );
    assert!(ended.authoritative);
    assert_eq!(ended.source, Source::Recursed);
    let zone = Answer::code(Rcode::NOERROR);
    let named = ended_in_zone(
        zone,
        None,
        Some(tadoru_core::Destination::Address(
            "192.0.2.9:53".parse().unwrap(),
        )),
        true,
        Source::Forwarded,
    );
    assert_eq!(
        named.upstream.as_ref().map(ToString::to_string).as_deref(),
        Some("192.0.2.9:53")
    );
}

/// A walk that filled its path names no upstream: the step that ended it fell past
/// `MAX_STEPS`, and the last answer step kept is a server that only referred the walk on. The
/// control is the same walk with room for its end, which names the server of that end.
/// Break: drop the check of `left_out`, and the full walk names the referral's server.
#[test]
fn a_walk_whose_end_fell_out_of_its_path_names_no_upstream() {
    let walk = |referrals: usize| {
        let mut path = resolver::Path::new();
        for _ in 0..referrals {
            path.record(|| resolver::path::Step {
                outcome: resolver::path::Outcome::Referral,
                ..step_to(1)
            });
        }
        path.record(|| step_to(2));
        path
    };
    let roomy = walk(resolver::path::MAX_STEPS - 1);
    assert_eq!(roomy.left_out(), 0);
    assert_eq!(
        upstream_of_walk(&roomy)
            .as_ref()
            .map(ToString::to_string)
            .as_deref(),
        Some("192.0.2.2:53")
    );
    let full = walk(resolver::path::MAX_STEPS);
    assert_eq!(full.left_out(), 1);
    assert_eq!(
        upstream_of(Some(&full))
            .as_ref()
            .map(ToString::to_string)
            .as_deref(),
        Some("192.0.2.1:53"),
        "the path alone names the referral"
    );
    assert_eq!(upstream_of_walk(&full), None);
}

/// The upstream of a forwarded answer whose answering step went to an upstream that a proxy
/// reaches by its name is that name and its port, as the column `upstream` keeps it, and an
/// address keeps its form. Break: write the upstream from anything but the `Display` of the
/// peer, such as its host alone, and the first check fails.
#[test]
fn a_named_upstream_is_its_name_and_port() {
    let host = match tadoru_core::PeerName::parse("dns.example") {
        Some(tadoru_core::PeerName::Host(host)) => host,
        _ => panic!("a host name"),
    };
    let mut path = resolver::Path::new();
    path.record(|| step_to(1));
    path.record(|| resolver::path::Step {
        server: tadoru_core::Destination::Name { host, port: 853 },
        ..step_to(2)
    });
    assert_eq!(
        upstream_of(Some(&path))
            .as_ref()
            .map(ToString::to_string)
            .as_deref(),
        Some("dns.example:853")
    );
    let text = path_text::path_json(&path).unwrap();
    assert!(text.contains(r#""server":"dns.example:853""#), "{text}");
    let mut v6 = resolver::Path::new();
    v6.record(|| resolver::path::Step {
        server: tadoru_core::Destination::Address("[2001:db8::1]:853".parse().unwrap()),
        ..step_to(1)
    });
    assert_eq!(
        upstream_of(Some(&v6))
            .as_ref()
            .map(ToString::to_string)
            .as_deref(),
        Some("[2001:db8::1]:853")
    );
}

/// A step to `192.0.2.<last>` for the question, for the tests of a joined path.
fn step_to(last: u8) -> resolver::path::Step {
    resolver::path::Step {
        server: tadoru_core::Destination::Address(std::net::SocketAddr::from((
            [192, 0, 2, last],
            53,
        ))),
        protocol: resolver::UpstreamProtocol::Udp,
        zone: None,
        name: Name::from_text("www.example").unwrap(),
        qtype: RecordType::A,
        outcome: resolver::path::Outcome::Answer,
        queries: 1,
        elapsed: Duration::from_millis(1),
        purpose: resolver::path::Purpose::Answer,
    }
}

/// The answer of a chase across two routes carries both paths, the first route first, in one
/// path of 64 steps at most, and each half's own path stays as it was. One half without a path
/// gives the other's. Break: keep `..chased` alone for the path.
#[test]
fn a_chase_across_two_routes_joins_both_paths() {
    let path = |first: u8, count: u8| {
        let mut path = resolver::Path::new();
        for last in first..first + count {
            path.record(|| step_to(last));
        }
        Arc::new(path)
    };
    let prefix = Answer {
        path: Some(path(1, 40)),
        ..Answer::code(Rcode::NOERROR)
    };
    let chased = Answer {
        path: Some(path(101, 30)),
        ..Answer::code(Rcode::NOERROR)
    };
    let joined = joined_chain(prefix.clone(), chased.clone());
    let joined = joined.path.as_deref().unwrap();
    let servers: Vec<u8> = joined
        .steps()
        .iter()
        .map(|step| match socket_of(step).ip() {
            std::net::IpAddr::V4(address) => address.octets()[3],
            std::net::IpAddr::V6(_) => unreachable!("the tests use IPv4"),
        })
        .collect();
    let expected: Vec<u8> = (1..=40).chain(101..=124).collect();
    assert_eq!(servers, expected);
    assert_eq!(joined.left_out(), 6);
    assert_eq!(prefix.path.as_deref().unwrap().steps().len(), 40);
    assert_eq!(chased.path.as_deref().unwrap().steps().len(), 30);

    let alone = joined_chain(Answer::code(Rcode::NOERROR), chased.clone());
    assert_eq!(alone.path.as_deref().unwrap().steps().len(), 30);
    let none = joined_chain(Answer::code(Rcode::NOERROR), Answer::code(Rcode::NOERROR));
    assert!(none.path.is_none());
}

/// A resolution that asked nobody gives an answer with no path, and one that asked gives its
/// path. Break: give every answer its path.
#[test]
fn an_answer_that_asked_nobody_has_no_path() {
    let empty = Answer::code(Rcode::SERVFAIL).with_path(resolver::Path::new());
    assert!(empty.path.is_none());
    let mut path = resolver::Path::new();
    path.record(|| step_to(1));
    let asked = Answer::code(Rcode::SERVFAIL).with_path(path);
    assert_eq!(
        asked.path.as_deref().map(|path| path.steps().len()),
        Some(1)
    );
}

/// A validating `[[forward]]` whose destination is encrypted, answered through `DnsService`.
/// The cases of the client over every
/// protocol are in `resolver` (`dnssec_transports`). These hold the pipeline to the same
/// verdict over DoT, DoH on HTTP/2 and HTTP/3, and DoQ: the AD bit of a Secure answer, and
/// SERVFAIL for a Bogus one.
/// A `[[forward]]` to a plain destination has the cases of the `corp_forward` tests, and the
/// ordinary list those of `a_forwarded_answer_is_judged`.
mod encrypted_forward;

/// A signed root and a signed `example`, behind an upstream that denies every other name with
/// a signed SOA and one NSEC from the apex to `www.example`. That NSEC covers every name
/// between the two, and the wildcard of the apex. Gives the upstream, the questions it was
/// asked, and the root's trust anchor.
async fn signed_denying() -> (
    std::net::SocketAddr,
    Arc<Mutex<Vec<(String, RecordType)>>>,
    resolver::TrustAnchors,
) {
    let nsec = Record::new(
        name_of("example"),
        Class::IN,
        Ttl::new(300).unwrap(),
        RData::Nsec(dns_proto::Nsec {
            next_domain_name: name_of("www.example"),
            type_bit_maps: dns_proto::TypeBitmap::from_types(&[
                RecordType::SOA,
                RecordType::NS,
                RecordType::DNSKEY,
            ]),
        }),
    );
    signed_denying_with(vec![nsec]).await
}

/// [`signed_denying`] with `proof` in place of the NSEC. `example` signs each record of it as
/// a set of its own, beside the SOA. So two records of one owner and type do not make a proof:
/// the reply reads them as one set with two signatures, and the denial check drops that set.
async fn signed_denying_with(
    proof: Vec<Record<'static>>,
) -> (
    std::net::SocketAddr,
    Arc<Mutex<Vec<(String, RecordType)>>>,
    resolver::TrustAnchors,
) {
    let root = resolver::testing::Signed::around_now(".");
    let example = resolver::testing::Signed::around_now("example");
    let mut table = std::collections::HashMap::new();
    table.insert((".".to_string(), RecordType::DNSKEY), root.key_set());
    table.insert(
        ("example.".to_string(), RecordType::DS),
        root.sign(vec![example.ds()]),
    );
    table.insert(
        ("example.".to_string(), RecordType::DNSKEY),
        example.key_set(),
    );
    let soa = Record::new(
        name_of("example"),
        Class::IN,
        Ttl::new(300).unwrap(),
        RData::Soa(dns_proto::Soa {
            mname: name_of("ns.example"),
            rname: name_of("admin.example"),
            serial: dns_proto::Serial::new(1),
            refresh: 1,
            retry: 1,
            expire: 1,
            minimum: 300,
        }),
    );
    let mut denial = example.sign(vec![soa]);
    for record in proof {
        denial.extend(example.sign(vec![record]));
    }
    let (local, asked) = scripted_denying(table, denial).await;
    (local, asked, root.anchor())
}

/// A Secure NXDOMAIN keeps the spans of its proof, on the route that brought it. The ordinary
/// route fills `Via::Upstream`, and a `[[forward]]` fills its own suffix. A span proven on one
/// route answers nothing on another.
#[tokio::test]
async fn a_forwarded_denial_keeps_its_spans_on_its_route() {
    let (local, _, anchor) = signed_denying().await;
    let spanned = |service: &DnsService, via: &tadoru_core::Via<'_>| {
        let wall = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap();
        let wall = u32::try_from(wall.as_secs()).unwrap();
        service.inner.cache.read_spans(
            &name_of("example"),
            via,
            service.cache_generation(),
            Instant::now(),
            wall,
            |spans| spans.nsec_at_or_before(&name_of("nx.example")).is_some(),
        )
    };
    let asked = query_for(b"\x02nx\x07example\x00", RecordType::A);

    let ordinary = DnsService::new().built_with(Settings {
        forwarding: Forwarding::to(vec![Upstream::udp([local])]),
        dnssec: Some(validating(anchor.clone())),
        ..settings()
    });
    let message = answer_from(&ordinary, &asked).await;
    assert_eq!(message.rcode(), Rcode::NXDOMAIN);
    assert_eq!(spanned(&ordinary, &tadoru_core::Via::Upstream), Some(true));
    let forward = tadoru_core::Via::Forward(name_of("example"), 0);
    assert_eq!(spanned(&ordinary, &forward), None, "another route");

    // The keys of the root and the DS set of `example` sit above the suffix, so the chain
    // questions go by the ordinary route.
    let forwarded = DnsService::new().built_with(Settings {
        forwarding: Forwarding::to(vec![Upstream::udp([local])]),
        forwards: tadoru_core::Forwards::of(vec![forward_to("example", local)]),
        dnssec: Some(validating(anchor.clone())),
        ..settings()
    });
    let message = answer_from(&forwarded, &asked).await;
    assert_eq!(message.rcode(), Rcode::NXDOMAIN);
    assert_eq!(spanned(&forwarded, &forward), Some(true));
    assert_eq!(
        spanned(&forwarded, &tadoru_core::Via::Upstream),
        None,
        "the ordinary route"
    );
}
/// A second name in the gap of a Secure NXDOMAIN is answered from its span, with no question
/// upstream. A client that set DO gets the NSEC and the signatures with AD set, and a client
/// without DO gets the SOA alone (RFC 8198 section 5.1).
#[tokio::test]
async fn a_second_name_in_a_proven_gap_is_answered_from_the_span() {
    let (local, asked, anchor) = signed_denying().await;
    let service = DnsService::new().built_with(Settings {
        forwarding: Forwarding::to(vec![Upstream::udp([local])]),
        dnssec: Some(validating(anchor)),
        ..settings()
    });
    let first = answer_from(
        &service,
        &query_for(b"\x02nx\x07example\x00", RecordType::A),
    )
    .await;
    assert_eq!(first.rcode(), Rcode::NXDOMAIN);
    let before = asked.lock().unwrap().len();

    let other = b"\x05other\x07example\x00";
    let plain = answer_from(&service, &query_for(other, RecordType::A)).await;
    assert_eq!(plain.rcode(), Rcode::NXDOMAIN);
    let types: Vec<RecordType> = plain.authorities.iter().map(Record::record_type).collect();
    assert_eq!(types, [RecordType::SOA]);
    let signed = answer_from(&service, &query_with_dnssec(other, RecordType::MX)).await;
    assert_eq!(signed.rcode(), Rcode::NXDOMAIN);
    assert!(signed.flags.authentic_data());
    let types: Vec<RecordType> = signed.authorities.iter().map(Record::record_type).collect();
    assert!(types.contains(&RecordType::NSEC), "{types:?}");
    assert!(types.contains(&RecordType::RRSIG), "{types:?}");
    // A query with CD set reads the span too, because the span is the data the zone published.
    let mut unchecked = query_with_dnssec(other, RecordType::TXT);
    unchecked[3] |= 0x10;
    let unchecked = answer_from(&service, &unchecked).await;
    assert_eq!(unchecked.rcode(), Rcode::NXDOMAIN);
    assert_eq!(
        asked.lock().unwrap().len(),
        before,
        "no question went upstream"
    );
}

/// An answer the spans made is not a hit of the answer cache. Its row in the query log reads
/// `synthesized`, and a later hit of the stored denial still reads `cache`.
#[test]
fn a_span_answer_is_logged_as_synthesized_and_is_no_hit() {
    let tally = browsing::Tally::default();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime");
    let dir = tempfile::tempdir().unwrap();
    let telemetry = query_log(dir.path());
    let rows = metrics::with_local_recorder(&tally, || {
        runtime.block_on(async {
            let (local, _, anchor) = signed_denying().await;
            let service = DnsService::new()
                .built_with(Settings {
                    forwarding: Forwarding::to(vec![Upstream::udp([local])]),
                    dnssec: Some(validating(anchor)),
                    ..settings()
                })
                .with_query_log(telemetry.log.clone());
            let nx = query_for(b"\x02nx\x07example\x00", RecordType::A);
            let other = query_for(b"\x05other\x07example\x00", RecordType::A);
            for query in [&nx, &other, &nx] {
                assert_eq!(answer_from(&service, query).await.rcode(), Rcode::NXDOMAIN);
            }
            wait_for_rows(&telemetry.store, 3)
        })
    });
    // Newest first.
    let sources: Vec<_> = rows.iter().map(|row| row.source).collect();
    assert_eq!(
        sources,
        [
            query_log::Source::Cache,
            query_log::Source::Synthesized,
            query_log::Source::Forwarded,
        ]
    );
    assert_eq!(
        tally.of(cache::telemetry::HITS, None),
        1,
        "only the stored denial was a hit"
    );
    let kind = |kind| tally.of(cache::telemetry::SYNTHESIZED, Some(("kind", kind)));
    assert_eq!(kind("nxdomain"), 1, "the span answer counts by its kind");
    assert_eq!(kind("nodata") + kind("wildcard"), 0);
}

/// A read the spans made counts by its kind, and no hit. An answer with records is a wildcard,
/// a NOERROR with an SOA a NODATA, and an NXDOMAIN its own kind. A read of a stored entry counts
/// as a hit and not here.
#[test]
fn a_span_read_counts_by_its_kind() {
    let soa = || {
        vec![Record::new(
            name_of("example"),
            Class::IN,
            Ttl::new(300).unwrap(),
            RData::Soa(dns_proto::Soa {
                mname: name_of("ns.example"),
                rname: name_of("admin.example"),
                serial: dns_proto::Serial::new(1),
                refresh: 1,
                retry: 1,
                expire: 1,
                minimum: 300,
            }),
        )]
    };
    let read = |rcode, records, authorities, synthesized| resolver::CachedAnswer {
        rcode,
        records,
        authorities,
        freshness: cache::Freshness::Fresh,
        held: None,
        claimed: false,
        synthesized,
        validation: tadoru_core::Validation::Secure,
    };
    let tally = browsing::Tally::default();
    let meters = crate::meters::Meters::new();
    metrics::with_local_recorder(&tally, || {
        read_answer(
            read(Rcode::NOERROR, vec![a_record("www.example")], vec![], true),
            &meters,
        );
        read_answer(read(Rcode::NOERROR, vec![], soa(), true), &meters);
        read_answer(read(Rcode::NXDOMAIN, vec![], soa(), true), &meters);
        read_answer(read(Rcode::NXDOMAIN, vec![], soa(), false), &meters);
    });
    let kind = |kind| tally.of(cache::telemetry::SYNTHESIZED, Some(("kind", kind)));
    assert_eq!(
        [kind("wildcard"), kind("nodata"), kind("nxdomain")],
        [1, 1, 1]
    );
    assert_eq!(tally.of(cache::telemetry::HITS, None), 1);
}

/// A reload that turns `aggressive_nsec` off empties the span store and keeps the cache
/// generation, because no answer in the cache depends on it. The denial it holds still
/// answers its own name. A second name in the gap then goes upstream, and its proof fills no
/// span.
#[tokio::test]
async fn aggressive_nsec_off_asks_upstream_and_keeps_the_cache() {
    let (local, asked, anchor) = signed_denying().await;
    let with = |aggressive: bool| Settings {
        forwarding: Forwarding::to(vec![Upstream::udp([local])]),
        dnssec: Some(Arc::new(resolver::Validator {
            aggressive,
            ..resolver::Validator::clone(&validating(anchor.clone()))
        })),
        ..settings()
    };
    let service = DnsService::new().built_with(with(true));
    let nx = query_for(b"\x02nx\x07example\x00", RecordType::A);
    assert_eq!(answer_from(&service, &nx).await.rcode(), Rcode::NXDOMAIN);
    assert_eq!(service.inner.cache.span_zones(), 1);
    let generation = service.cache_generation();

    let off = with(false);
    assert!(!service.moves_cache_generation(&off));
    service.reload(Revision::new(2), off);
    assert_eq!(service.cache_generation(), generation);
    assert_eq!(service.inner.cache.span_zones(), 0, "the store is empty");
    let before = asked.lock().unwrap().len();
    assert_eq!(answer_from(&service, &nx).await.rcode(), Rcode::NXDOMAIN);
    assert_eq!(
        asked.lock().unwrap().len(),
        before,
        "the cache kept the denial"
    );

    let other = query_for(b"\x05other\x07example\x00", RecordType::A);
    assert_eq!(answer_from(&service, &other).await.rcode(), Rcode::NXDOMAIN);
    assert!(
        asked.lock().unwrap().len() > before,
        "the name went upstream"
    );
    assert_eq!(service.inner.cache.span_zones(), 0, "no span was written");
}

/// With `aggressive_nsec` off, a span in the store answers nothing. A proof in flight across
/// the reload that turned it off writes such a span. Here a second service fills it in the
/// cache the two share, and it answers again once the setting is on.
#[tokio::test]
async fn aggressive_nsec_off_reads_no_span() {
    let (local, asked, anchor) = signed_denying().await;
    let cache = Arc::new(Cache::new(
        TtlLimits::default(),
        cache::StaleLimits::OFF,
        Cache::DEFAULT_BYTES,
    ));
    let validator = |aggressive: bool| {
        Some(Arc::new(resolver::Validator {
            aggressive,
            ..resolver::Validator::clone(&validating(anchor.clone()))
        }))
    };
    let on = DnsService::new()
        .with_cache(Arc::clone(&cache))
        .built_with(Settings {
            forwarding: Forwarding::to(vec![Upstream::udp([local])]),
            dnssec: validator(true),
            ..settings()
        });
    // Built from the first, as each generation of one cache is given once: the setting moves
    // no generation, so the two read one part of the cache.
    let off = on.clone().built_with(Settings {
        dnssec: validator(false),
        ..on.settings()
    });
    assert_eq!(on.cache_generation(), off.cache_generation());
    let nx = query_for(b"\x02nx\x07example\x00", RecordType::A);
    assert_eq!(answer_from(&on, &nx).await.rcode(), Rcode::NXDOMAIN);
    assert_eq!(cache.span_zones(), 1);

    let before = asked.lock().unwrap().len();
    let other = query_for(b"\x05other\x07example\x00", RecordType::A);
    assert_eq!(answer_from(&off, &other).await.rcode(), Rcode::NXDOMAIN);
    assert!(
        asked.lock().unwrap().len() > before,
        "the name went upstream"
    );

    // With the setting on again, the same span answers a third name from the cache.
    let before = asked.lock().unwrap().len();
    let third = query_for(b"\x05third\x07example\x00", RecordType::A);
    assert_eq!(answer_from(&on, &third).await.rcode(), Rcode::NXDOMAIN);
    assert_eq!(asked.lock().unwrap().len(), before, "the span answered");
}

/// The probe names the route whose `. DNSKEY` answer carries no signature, and reports nothing
/// at all where no route validates.
#[tokio::test]
async fn the_probe_names_a_route_that_strips_the_signatures() {
    let root = resolver::testing::Signed::around_now(".");
    let found = tadoru_core::Signatures::default();

    let service = probed_route(Some(root.key_set()), Some(validating(root.anchor()))).await;
    service.probe_signatures(&found).await;
    assert_eq!(
        found.report(),
        Some(tadoru_core::Report::default()),
        "the keys came back with their signature"
    );

    // The same answer with the signatures taken out, which is what a home router does.
    let service = probed_route(Some(bare(&root)), Some(validating(root.anchor()))).await;
    service.probe_signatures(&found).await;
    assert_eq!(
        found.report(),
        Some(tadoru_core::Report {
            stripping: vec![String::from("upstreams")],
            no_answer: Vec::new(),
        }),
        "the ordinary route strips them"
    );

    // Validation off, so nothing probes and there is nothing to report.
    let service = probed_route(Some(bare(&root)), None).await;
    service.probe_signatures(&found).await;
    assert_eq!(found.report(), None, "no route validates");
}

/// The fetch of the anchor task gives the root's keys with their signature, as the route gave
/// them. It fails where the route brings no key back, and it asks nothing while validation is
/// off or while background work has no place.
#[tokio::test]
async fn the_root_keys_come_back_with_their_signature() {
    let root = resolver::testing::Signed::around_now(".");
    let service = probed_route(Some(root.key_set()), Some(validating(root.anchor()))).await;
    let RootKeys::Fetched(set) = service.root_keys().await else {
        panic!("the keys")
    };
    assert!(set.name().is_root());
    assert_eq!(set.rtype(), RecordType::DNSKEY);
    assert_eq!(set.signatures().len(), 1);

    // Unsigned is still a set: the tracker, not the fetch, decides what it proves.
    let service = probed_route(Some(bare(&root)), Some(validating(root.anchor()))).await;
    let RootKeys::Fetched(set) = service.root_keys().await else {
        panic!("the keys")
    };
    assert!(set.signatures().is_empty());

    let service = probed_route(None, Some(validating(root.anchor()))).await;
    assert_eq!(service.root_keys().await, RootKeys::Failed);

    let service = probed_route(Some(root.key_set()), None).await;
    assert_eq!(
        service.root_keys().await,
        RootKeys::Skipped,
        "validation is off"
    );

    let service = probed_route(Some(root.key_set()), Some(validating(root.anchor()))).await;
    let half = background_places(&service.inner.policy.load().settings);
    let _held: Vec<_> = (0..half)
        .map(|_| service.inner.capacity.start(usize::MAX).unwrap())
        .collect();
    assert_eq!(
        service.root_keys().await,
        RootKeys::Skipped,
        "half is in use"
    );
}

/// A route that brings no key back is named apart, and it is not a route that passed. A router
/// that drops the probe would otherwise read as a route that keeps the signatures.
#[tokio::test]
async fn a_route_that_brings_no_key_back_is_named_apart() {
    let root = resolver::testing::Signed::around_now(".");
    let found = tadoru_core::Signatures::default();
    let silent = tadoru_core::Report {
        stripping: Vec::new(),
        no_answer: vec![String::from("upstreams")],
    };

    // The upstream holds no keys, so it answers NXDOMAIN.
    let service = probed_route(None, Some(validating(root.anchor()))).await;
    service.probe_signatures(&found).await;
    assert_eq!(found.report(), Some(silent.clone()));
    assert!(!silent.ok(), "silence is not a pass");
}

/// A signature over something else does not count. An upstream that strips the keys' signature
/// and leaves another one in the answer is still an upstream that strips it.
#[tokio::test]
async fn a_signature_over_another_type_does_not_count() {
    let root = resolver::testing::Signed::around_now(".");
    // The keys with their own signature taken out, and a signed SOA of the root put in.
    let mut answer = bare(&root);
    answer.extend(root.sign(vec![Record {
        name: Name::root(),
        class: Class::IN,
        ttl: Ttl::new(300).expect("a time to live"),
        rdata: RData::A([192, 0, 2, 1].into()),
    }]));
    let service = probed_route(Some(answer), Some(validating(root.anchor()))).await;
    let found = tadoru_core::Signatures::default();
    service.probe_signatures(&found).await;
    assert_eq!(
        found.report(),
        Some(tadoru_core::Report {
            stripping: vec![String::from("upstreams")],
            no_answer: Vec::new(),
        }),
        "the RRSIG covers A rather than DNSKEY"
    );
}

/// A `[[forward]]` that strips the signatures is named by its suffix, which is the name the
/// operator wrote in the file.
#[tokio::test]
async fn a_forward_that_strips_them_is_named_by_its_suffix() {
    let root = resolver::testing::Signed::around_now(".");
    // The router answers the root's keys with the signatures taken out.
    let mut table = std::collections::HashMap::new();
    table.insert((".".to_string(), RecordType::DNSKEY), bare(&root));
    let (stripping_router, _asked) = scripted_upstream(table).await;
    let router = socket_at(&stripping_router.addresses()[0]);
    let service = forwarding_suffixes(
        zoned(),
        vec![tadoru_core::Forward::new(
            Name::from_text("corp.example").expect("a name"),
            tadoru_core::Forwarder::Plain(router),
            Vec::new(),
            tadoru_core::Dnssec::Validate,
            true,
        )],
        Vec::new(),
    );
    service.reload(
        Revision::new(2),
        Settings {
            dnssec: Some(validating(root.anchor())),
            ..service.inner.policy.load().settings.clone()
        },
    );
    let found = tadoru_core::Signatures::default();
    service.probe_signatures(&found).await;
    assert_eq!(
        found.report(),
        Some(tadoru_core::Report {
            stripping: vec![String::from("corp.example.")],
            no_answer: Vec::new(),
        }),
        "the suffix names the route"
    );
}

/// The recursive route is not asked at all, and it still counts as a route that validates. It
/// talks to the authoritative servers themselves, so there is no middle box to strip anything.
#[cfg(debug_assertions)]
#[tokio::test]
async fn the_recursive_route_is_not_probed() {
    let root = resolver::testing::Signed::around_now(".");
    let (upstream, asked) = scripted_upstream(std::collections::HashMap::new()).await;
    let hint = std::net::IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 1));
    let walk = resolver::Iteration::new(
        resolver::UpstreamClient::new().with_timeout(Duration::from_millis(200)),
        Arc::new(resolver::Delegations::default()),
        resolver::Limits::default(),
    )
    .with_hints(vec![hint])
    .with_route(hint, socket_at(&upstream.addresses()[0]));
    let service = DnsService::new().built_with(Settings {
        walk: Some(WalkBase::Root(walk)),
        dnssec: Some(validating(root.anchor())),
        ..settings()
    });

    let found = tadoru_core::Signatures::default();
    service.probe_signatures(&found).await;
    assert_eq!(
        found.report(),
        Some(tadoru_core::Report::default()),
        "validation is on, and no route strips the signatures"
    );
    assert!(
        asked.lock().unwrap().is_empty(),
        "the walk was asked nothing"
    );
}

/// The root's key set with every signature taken out.
fn bare(root: &resolver::testing::Signed) -> Vec<Record<'static>> {
    root.key_set()
        .into_iter()
        .filter(|record| record.record_type() != RecordType::RRSIG)
        .collect()
}

/// A service forwarding to one upstream, validating where a validator is given.
///
/// The upstream answers `. DNSKEY` with `keys`, and answers NXDOMAIN where `keys` is `None`,
/// which is a route that brings no key back.
async fn probed_route(
    keys: Option<Vec<Record<'static>>>,
    validator: Option<Arc<resolver::Validator>>,
) -> DnsService {
    let mut table = std::collections::HashMap::new();
    if let Some(keys) = keys {
        table.insert((".".to_string(), RecordType::DNSKEY), keys);
    }
    let (upstream, _asked) = scripted_upstream(table).await;
    let settings = Settings {
        forwarding: Forwarding::to(vec![upstream]),
        dnssec: validator,
        ..settings()
    };
    DnsService::new().built_with(settings)
}

/// A Secure answer that the wildcard `*.example` made is also stored at `*.example`, with its
/// signature. The spans then prove the next name under the wildcard, and that set answers it.
/// An answer that no wildcard made is stored under its own name alone.
#[tokio::test]
async fn a_secure_wildcard_answer_is_also_stored_at_its_source() {
    let at = |service: &DnsService, owner: &str| {
        let key = tadoru_core::CacheKey::new(name_of(owner), Class::IN, service.cache_generation());
        service.inner.cache.get(&key, RecordType::A, Instant::now())
    };
    let query = query_for(b"\x03www\x07example\x00", RecordType::A);

    let (service, _) = signed_forwarding(|example| {
        // The zone signs `*.example`, and the expansion keeps that signature under the name
        // asked. The NSEC at the wildcard covers `www.example`, so no closer name exists.
        let mut expanded = example.sign(vec![a_record("*.example")]);
        for record in &mut expanded {
            record.name = name_of("www.example");
        }
        let nsec = Record::new(
            name_of("*.example"),
            Class::IN,
            Ttl::new(300).unwrap(),
            RData::Nsec(dns_proto::Nsec {
                next_domain_name: name_of("zzz.example"),
                type_bit_maps: dns_proto::TypeBitmap::from_types(&[RecordType::A]),
            }),
        );
        expanded.extend(example.sign(vec![nsec]));
        expanded
    })
    .await;
    answer_from(&service, &query).await;
    let asked = at(&service, "www.example").expect("the answer is stored");
    assert_eq!(asked.validation, tadoru_core::Validation::Secure);
    let source = at(&service, "*.example").expect("the answer is stored at its source");
    assert_eq!(source.validation, tadoru_core::Validation::Secure);
    let tadoru_core::Value::Positive(set) = source.value else {
        panic!("a set")
    };
    assert_eq!(set.name(), &name_of("*.example"));
    assert_eq!(set.signatures().len(), 1, "with its signature");
    assert_eq!(set.proof(), None, "the spans are its proof");

    let (service, _) =
        signed_forwarding(|example| example.sign(vec![a_record("www.example")])).await;
    answer_from(&service, &query).await;
    assert!(at(&service, "www.example").is_some());
    assert!(at(&service, "*.example").is_none(), "no wildcard made it");
}

/// A forwarded answer goes to the cache with its state and its signatures, and a Bogus one
/// goes to its failure entry whole.
#[tokio::test]
async fn a_judged_answer_is_stored_with_its_state() {
    let key = |service: &DnsService| {
        tadoru_core::CacheKey::new(
            Name::from_text("www.example").unwrap(),
            Class::IN,
            service.cache_generation(),
        )
    };
    let query = query_for(b"\x03www\x07example\x00", RecordType::A);

    let (service, _) =
        signed_forwarding(|example| example.sign(vec![a_record("www.example")])).await;
    answer_from(&service, &query).await;
    let hit = service
        .inner
        .cache
        .get(&key(&service), RecordType::A, Instant::now())
        .expect("the answer is stored");
    assert_eq!(hit.validation, tadoru_core::Validation::Secure);
    let tadoru_core::Value::Positive(set) = hit.value else {
        panic!("a set")
    };
    assert_eq!(set.signatures().len(), 1, "with its signature");

    let (service, _) = signed_forwarding(|example| {
        let mut signed = example.sign(vec![a_record("www.example")]);
        signed[0] = Record {
            rdata: RData::A([192, 0, 2, 99].into()),
            ..signed[0].clone()
        };
        signed
    })
    .await;
    answer_from(&service, &query).await;
    // Held whole as the failure of its question, which a client with CD set reads.
    let held = service
        .inner
        .cache
        .get(&key(&service), RecordType::A, Instant::now())
        .expect("the failure entry");
    assert_eq!(
        held.validation,
        tadoru_core::Validation::Bogus(tadoru_core::Fault::Signature)
    );
    let tadoru_core::Value::Bogus(bad) = held.value else {
        panic!("the answer, held")
    };
    // The scrub keeps the signatures whoever led, so a CD client with DO set gets them.
    assert_eq!(bad.answers.len(), 2, "the record and its signature");
}

/// With validation on, a query with DO or CD reads and writes the cache, and every
/// combination of the two shares one resolution. The upstream is asked once.
#[tokio::test]
async fn a_dnssec_query_shares_the_cache_and_the_flight() {
    let wire = b"\x03www\x07example\x00";
    let (service, asked) =
        signed_forwarding(|example| example.sign(vec![a_record("www.example")])).await;
    let with_flag = |bit: u8| {
        let mut query = query_for(wire, RecordType::A);
        query[3] |= bit;
        query
    };
    let plain = answer_from(&service, &query_with_dnssec_ok(wire, RecordType::A)).await;
    assert_eq!(plain.rcode(), Rcode::NOERROR);
    let after = asked.lock().unwrap().len();
    for query in [
        query_for(wire, RecordType::A),
        with_flag(0x10),
        query_with_dnssec_ok(wire, RecordType::A),
    ] {
        let message = answer_from(&service, &query).await;
        assert_eq!(message.rcode(), Rcode::NOERROR);
        assert!(!message.answers.is_empty());
    }
    assert_eq!(
        asked.lock().unwrap().len(),
        after,
        "every combination read the cache"
    );
}

/// The NSEC record that proves no `www.example` exists, so a wildcard made its answer.
fn wildcard_proof() -> Record<'static> {
    Record {
        name: Name::from_text("w.example").unwrap(),
        class: Class::IN,
        ttl: Ttl::new(300).unwrap(),
        rdata: RData::Nsec(dns_proto::Nsec {
            next_domain_name: Name::from_text("x.example").unwrap(),
            type_bit_maps: dns_proto::TypeBitmap::from_types(&[
                RecordType::A,
                RecordType::NSEC,
                RecordType::RRSIG,
            ]),
        }),
    }
}

/// A wildcard answer keeps its proof for a client with DO, fresh and from the cache: the NSEC
/// set in the authority section with its signature, and AD set. A client with DO clear gets
/// no authority record, and AD for the AD it asked with (RFC 4035 section 3.1.3.3).
#[tokio::test]
async fn a_wildcard_answer_keeps_its_proof() {
    let wire = b"\x03www\x07example\x00";
    let (service, asked) = signed_forwarding(|example| {
        let mut records: Vec<Record<'static>> = example
            .sign(vec![a_record("*.example")])
            .into_iter()
            .map(|record| Record {
                name: Name::from_text("www.example").unwrap(),
                ..record
            })
            .collect();
        records.extend(example.sign(vec![wildcard_proof()]));
        records
    })
    .await;
    let proof = |message: &Message<'_>| -> Vec<(String, RecordType)> {
        message
            .authorities
            .iter()
            .map(|record| (record.name.to_string(), record.record_type()))
            .collect()
    };
    let expected = [
        ("w.example.".to_owned(), RecordType::NSEC),
        ("w.example.".to_owned(), RecordType::RRSIG),
    ];
    let fresh = answer_from(&service, &query_with_dnssec_ok(wire, RecordType::A)).await;
    assert_eq!(fresh.rcode(), Rcode::NOERROR);
    assert!(
        fresh.flags.authentic_data(),
        "a fresh Secure wildcard answer"
    );
    assert_eq!(proof(&fresh), expected, "fresh");
    let after = asked.lock().unwrap().len();

    let cached = answer_from(&service, &query_with_dnssec_ok(wire, RecordType::A)).await;
    assert_eq!(
        asked.lock().unwrap().len(),
        after,
        "the second read is the cache"
    );
    assert!(cached.flags.authentic_data(), "from the cache");
    assert_eq!(proof(&cached), expected, "from the cache");

    let mut plain = query_for(wire, RecordType::A);
    plain[3] |= 0x20;
    let plain = answer_from(&service, &plain).await;
    assert!(plain.flags.authentic_data(), "AD asked, DO clear");
    assert!(plain.authorities.is_empty(), "no proof without DO");
}

/// The query log's `dnssec` column holds the state in one word, and an answer this server
/// wrote itself leaves it empty.
#[tokio::test]
async fn the_query_log_records_the_state() {
    use tadoru_core::{Fault, Undecided, Unsigned, Validation};
    for (state, word) in [
        (Validation::Secure, "secure"),
        (Validation::Insecure(Unsigned::Proved), "insecure"),
        (Validation::Bogus(Fault::Signature), "bogus"),
        (Validation::Indeterminate(Undecided::Clock), "indeterminate"),
        (Validation::Unchecked, "unchecked"),
    ] {
        assert_eq!(state.word(), word);
    }
    let wire = b"\x03www\x07example\x00";
    let (service, _) =
        signed_forwarding(|example| example.sign(vec![a_record("www.example")])).await;
    let dir = tempfile::tempdir().unwrap();
    let telemetry = query_log(dir.path());
    let service = service.with_query_log(telemetry.log.clone());
    answer_from(&service, &query_for(wire, RecordType::A)).await;
    let rows = wait_for_rows(&telemetry.store, 1);
    assert_eq!(rows[0].dnssec.as_deref(), Some("secure"));

    // An answer this server wrote itself was judged by nobody.
    let zone = serving(zoned(), Vec::new()).with_query_log(telemetry.log.clone());
    answer_from(
        &zone,
        &query_for(b"\x03nas\x07example\x04test\x00", RecordType::A),
    )
    .await;
    let rows = wait_for_rows(&telemetry.store, 2);
    assert_eq!(rows[0].dnssec, None, "the newest row first");

    // An answer from elsewhere with the switch off reads `unchecked`: nobody looked, and that
    // is not the same as an answer this server wrote.
    let upstream = fake_upstream([192, 0, 2, 9]).await;
    let off = serving(zoned(), vec![upstream]).with_query_log(telemetry.log.clone());
    answer_from(&off, &query_for(b"\x03www\x07example\x00", RecordType::A)).await;
    let rows = wait_for_rows(&telemetry.store, 3);
    assert_eq!(rows[0].dnssec.as_deref(), Some("unchecked"));
}

/// A service that forwards to a signed root and `example`, whose clock no time client set yet.
/// `www.example` and the grace name `time.example` both answer with a signature that ended, so
/// the state of each is a failure on the times alone.
async fn unconfirmed_clock() -> (DnsService, Arc<resolver::Validator>) {
    clock_with_window(Duration::from_secs(600)).await
}

/// The service of `unconfirmed_clock`, with a grace window of `window`. A window of zero has
/// ended at the start, so the clock is `assumed` from the first query.
async fn clock_with_window(window: Duration) -> (DnsService, Arc<resolver::Validator>) {
    let root = resolver::testing::Signed::around_now(".");
    let mut table = std::collections::HashMap::new();
    table.insert((".".to_string(), RecordType::DNSKEY), root.key_set());
    // A signature that ended, so the state is a failure on the times alone.
    let example = resolver::testing::Signed::around_now("example");
    table.insert(
        ("example.".to_string(), RecordType::DS),
        root.sign(vec![example.ds()]),
    );
    table.insert(
        ("example.".to_string(), RecordType::DNSKEY),
        example.key_set(),
    );
    let ended = {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as u32;
        example.sign_within(vec![a_record("www.example")], (now - 7_200, now - 3_600))
    };
    table.insert(("www.example.".to_string(), RecordType::A), ended);
    let ended = {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as u32;
        example.sign_within(vec![a_record("time.example")], (now - 7_200, now - 3_600))
    };
    table.insert(("time.example.".to_string(), RecordType::A), ended);
    let (upstream, _) = scripted_upstream(table).await;
    // A gate with no witness, so the window decides between unconfirmed and assumed.
    let clock = tadoru_core::ClockGate::new(std::time::UNIX_EPOCH, Instant::now(), window);
    let validator = Arc::new(resolver::Validator {
        clock: Arc::new(clock),
        grace_names: vec![Name::from_text("time.example").unwrap()],
        ..resolver::Validator::clone(&validating(root.anchor()))
    });
    let service = DnsService::new().built_with(Settings {
        forwarding: Forwarding::to(vec![upstream]),
        dnssec: Some(Arc::clone(&validator)),
        ..settings()
    });
    (service, validator)
}

/// A clock this server does not trust answers a grace name with the data, and any other name
/// with SERVFAIL. A client with CD set asked
/// for the data, so it gets it either way.
#[tokio::test]
async fn the_clock_gate_answers_a_grace_name_and_refuses_the_rest() {
    let (service, validator) = unconfirmed_clock().await;
    let wire = b"\x03www\x07example\x00";
    let refused = answer_from(&service, &query_for(wire, RecordType::A)).await;
    assert_eq!(refused.rcode(), Rcode::SERVFAIL, "not a grace name");
    let mut cd = query_for(wire, RecordType::A);
    cd[3] |= 0x10;
    let with_cd = answer_from(&service, &cd).await;
    assert_eq!(with_cd.rcode(), Rcode::NOERROR, "CD asked for the data");
    assert!(!with_cd.flags.authentic_data());

    // A grace name gets the data, and it is the one answer the gate counts as graced. A CD
    // query is not validated, so the gate counts nothing for it.
    let grace = b"\x04time\x07example\x00";
    answer_from(&service, &query_for(grace, RecordType::A)).await;
    let report = validator
        .clock
        .report(std::time::SystemTime::now(), Instant::now());
    assert_eq!((report.graced, report.refused), (1, 1));
}

/// Under `assumed` the gate judges nothing, so a signature that ended is a Bogus answer and a
/// SERVFAIL, grace name or not. Each counts as refused, because a wrong clock makes that
/// failure. A client with CD set gets the data, and the gate counts nothing for it.
#[tokio::test]
async fn an_assumed_clock_counts_a_failure_on_the_times_as_refused() {
    let (service, validator) = clock_with_window(Duration::ZERO).await;
    let at = || (std::time::SystemTime::now(), Instant::now());
    let (wall, now) = at();
    assert_eq!(
        validator.clock.clock(wall, now),
        tadoru_core::Clock::Assumed
    );
    let wire = b"\x03www\x07example\x00";
    let refused = answer_from(&service, &query_for(wire, RecordType::A)).await;
    assert_eq!(refused.rcode(), Rcode::SERVFAIL);
    let grace = b"\x04time\x07example\x00";
    let grace = answer_from(&service, &query_for(grace, RecordType::A)).await;
    assert_eq!(grace.rcode(), Rcode::SERVFAIL, "no grace under assumed");
    let mut cd = query_for(wire, RecordType::A);
    cd[3] |= 0x10;
    assert_eq!(answer_from(&service, &cd).await.rcode(), Rcode::NOERROR);
    let (wall, now) = at();
    let report = validator.clock.report(wall, now);
    assert_eq!((report.graced, report.refused), (0, 2));

    // A clock a time client set is trusted, so a failure on the times says nothing of it.
    validator.clock.witness();
    answer_from(&service, &query_for(wire, RecordType::A)).await;
    let (wall, now) = at();
    assert_eq!(validator.clock.report(wall, now).refused, 2);
}

/// An entry the clock gate made is a hit while the gate holds the clock, and a miss once it
/// trusts it. So the first query after a time client sets the clock validates again.
#[test]
fn an_entry_the_clock_gate_made_is_a_miss_once_it_trusts_the_clock() {
    use tadoru_core::{Undecided, Validation};
    let clock = tadoru_core::ClockGate::new(
        std::time::UNIX_EPOCH,
        Instant::now(),
        Duration::from_secs(600),
    );
    let validator = Arc::new(resolver::Validator {
        clock: Arc::new(clock),
        ..resolver::Validator::clone(&validating(resolver::TrustAnchors::built_in(
            std::time::SystemTime::now(),
        )))
    });
    // The outbound direction on, as an entry of the store needs.
    let service = DnsService::new().built_with(Settings {
        dnssec: Some(Arc::clone(&validator)),
        subnets: tadoru_core::SubnetPolicy::new(
            Some(tadoru_core::SendBits { v4: 24, v6: 56 }),
            false,
            Vec::new(),
        ),
        ..settings()
    });
    let policy = service.inner.policy.load_full();
    let undecided = Validation::Indeterminate(Undecided::Clock);
    // The same entry in the store of tailored answers, which reads the same rule.
    let name = Name::from_text("www.example").unwrap();
    let addresses = RecordSet::new(vec![Record::new(
        name.clone(),
        Class::IN,
        Ttl::new(30).unwrap(),
        RData::A([192, 0, 2, 1].into()),
    )])
    .unwrap();
    service.inner.scoped.insert(
        &name,
        RecordType::A,
        Class::IN,
        policy.cache_generation,
        dns_proto::IpNet::parse("198.51.100.0/24").unwrap(),
        scoped::Match::Inside,
        vec![addresses],
        undecided,
        Instant::now(),
    );
    let request = Request::new(Question {
        name: name.clone(),
        qtype: RecordType::A,
        qclass: Class::IN,
    });
    let asker = || {
        Some(scoped::Asker {
            address: std::net::IpAddr::from([198, 51, 100, 7]),
            source: None,
        })
    };
    assert!(service.decided(undecided, &policy), "inside the window");
    assert!(service.decided(Validation::Secure, &policy));
    assert!(
        service
            .tailored(
                &forwarder_of(&policy.settings.forwarding, None),
                &request,
                &policy,
                asker(),
                None
            )
            .is_some(),
        "a tailored hit inside the window"
    );
    // A time client set the clock, so every entry the gate made is a miss.
    validator.clock.witness();
    assert!(!service.decided(undecided, &policy));
    assert!(
        service.decided(Validation::Secure, &policy),
        "and nothing else is"
    );
    assert!(
        service
            .tailored(
                &forwarder_of(&policy.settings.forwarding, None),
                &request,
                &policy,
                asker(),
                None
            )
            .is_none(),
        "and a tailored miss after it"
    );

    // With validation off, nothing made such an entry, and a stored one still answers.
    let plain = DnsService::new().built_with(settings());
    assert!(plain.decided(undecided, &plain.inner.policy.load_full()));
}

/// The writer's table: a Secure answer sets AD for a client that set DO or AD, and for no
/// other. A Bogus answer is SERVFAIL with CD clear, and the data with AD clear with CD set.
#[tokio::test]
async fn the_writer_reads_the_state_and_the_clients_bits() {
    let wire = b"\x03www\x07example\x00";
    let with_flag = |bit: u8| {
        let mut query = query_for(wire, RecordType::A);
        query[3] |= bit;
        query
    };
    let (service, _) =
        signed_forwarding(|example| example.sign(vec![a_record("www.example")])).await;
    let plain = answer_from(&service, &query_for(wire, RecordType::A)).await;
    assert_eq!(plain.rcode(), Rcode::NOERROR);
    assert!(!plain.flags.authentic_data(), "no DO and no AD");
    let dnssec = answer_from(&service, &query_with_dnssec_ok(wire, RecordType::A)).await;
    assert!(dnssec.flags.authentic_data(), "DO");
    let signatures = |message: &Message<'_>| {
        message
            .answers
            .iter()
            .filter(|record| record.record_type() == RecordType::RRSIG)
            .count()
    };
    assert_eq!(signatures(&dnssec), 1, "DO gets the signature");
    assert_eq!(signatures(&plain), 0, "no DO gets none");
    let ad = answer_from(&service, &with_flag(0x20)).await;
    assert!(ad.flags.authentic_data(), "AD in the query, from the cache");

    let (service, _) = signed_forwarding(|example| {
        let mut signed = example.sign(vec![a_record("www.example")]);
        signed[0] = Record {
            rdata: RData::A([192, 0, 2, 99].into()),
            ..signed[0].clone()
        };
        signed
    })
    .await;
    let refused = answer_from(&service, &query_for(wire, RecordType::A)).await;
    assert_eq!(refused.rcode(), Rcode::SERVFAIL);
    assert!(refused.answers.is_empty());
    let checking_disabled = answer_from(&service, &with_flag(0x10)).await;
    assert_eq!(checking_disabled.rcode(), Rcode::NOERROR);
    assert!(
        !checking_disabled.answers.is_empty(),
        "the data, with CD set"
    );
    assert!(!checking_disabled.flags.authentic_data());
    // From the cache, which holds the answer as the failure of its question.
    let from_cache = answer_from(&service, &with_flag(0x10)).await;
    assert_eq!(from_cache.rcode(), Rcode::NOERROR);
    assert!(!from_cache.answers.is_empty(), "the held answer");
    let refused_again = answer_from(&service, &query_for(wire, RecordType::A)).await;
    assert_eq!(
        refused_again.rcode(),
        Rcode::SERVFAIL,
        "and SERVFAIL beside it"
    );
}

/// A DS question for the apex of a `[[forward]]` goes to the ordinary route, because DS is data
/// of the parent. Every other chain question at or below the apex goes to the forward's
/// destination. Each route has a chain store of its own, and an insecure forward has none.
#[tokio::test]
async fn a_chain_question_follows_the_route_of_its_answer() {
    let (router, _) = fake_router([10, 0, 0, 1]).await;
    let upstream = fake_upstream([192, 0, 2, 1]).await;
    let settings = Settings {
        forwarding: Forwarding::to(vec![upstream]),
        forwards: tadoru_core::Forwards::of(vec![
            forward_to("corp.example", router),
            tadoru_core::Forward::new(
                Name::from_text("lab.example").unwrap(),
                tadoru_core::Forwarder::Plain(router),
                Vec::new(),
                tadoru_core::Dnssec::Insecure { note: None },
                true,
            ),
        ]),
        dnssec: Some(validating(resolver::TrustAnchors::built_in(
            std::time::SystemTime::now(),
        ))),
        ..settings()
    };
    let service = DnsService::new().built_with(settings.clone());
    let policy = service.inner.policy.load_full();
    let question = |name: &str, qtype| Question {
        name: Name::from_text(name).unwrap(),
        qtype,
        qclass: Class::IN,
    };
    let ordinary = policy.forwarder.clone().unwrap();
    let forward = Arc::clone(&policy.by_suffix[0].1);
    let route = |name: &str, qtype| match policy.chain_route(&question(name, qtype)) {
        ChainRoute::Ask(forwarder) => Arc::clone(forwarder),
        other => panic!("{other:?}"),
    };
    assert!(Arc::ptr_eq(
        &route("corp.example", RecordType::DS),
        &ordinary
    ));
    assert!(Arc::ptr_eq(
        &route("corp.example", RecordType::DNSKEY),
        &forward
    ));
    assert!(Arc::ptr_eq(
        &route("x.corp.example", RecordType::DS),
        &forward
    ));
    assert!(Arc::ptr_eq(
        &route("example", RecordType::DNSKEY),
        &ordinary
    ));
    // Each route proves its own links.
    let store = |forwarder: &Forwarder| Arc::clone(&forwarder.validator.as_ref().unwrap().chain);
    assert!(!Arc::ptr_eq(&store(&forward), &store(&ordinary)));
    // A forward the operator wrote `dnssec = "insecure"` for validates nothing, and sends
    // no DO of its own.
    let insecure = &policy.by_suffix[1].1;
    assert!(insecure.validator.is_none());

    // And one inside an insecure forward does not validate either: its chain runs through a
    // name the operator took out of validation.
    let nested = tadoru_core::Forwards::of(vec![
        tadoru_core::Forward::new(
            Name::from_text("lab.example").unwrap(),
            tadoru_core::Forwarder::Plain(router),
            Vec::new(),
            tadoru_core::Dnssec::Insecure { note: None },
            true,
        ),
        forward_to("inner.lab.example", router),
    ]);
    let service = DnsService::new().built_with(Settings {
        forwards: nested,
        ..settings.clone()
    });
    let policy = service.inner.policy.load_full();
    assert!(
        policy.by_suffix[1].1.validator.is_none(),
        "a validating forward inside an insecure one"
    );

    // The same at any depth: a validating forward between the two does not start a chain.
    // Found by review.
    let deeper = tadoru_core::Forwards::of(vec![
        tadoru_core::Forward::new(
            Name::from_text("lab.example").unwrap(),
            tadoru_core::Forwarder::Plain(router),
            Vec::new(),
            tadoru_core::Dnssec::Insecure { note: None },
            true,
        ),
        forward_to("inner.lab.example", router),
        forward_to("deep.inner.lab.example", router),
    ]);
    let service = DnsService::new().built_with(Settings {
        forwards: deeper,
        ..settings.clone()
    });
    let policy = service.inner.policy.load_full();
    let deep = policy
        .by_suffix
        .iter()
        .find(|(forward, _)| {
            *forward.suffix() == Name::from_text("deep.inner.lab.example").unwrap()
        })
        .expect("the deepest forward");
    assert!(
        deep.1.validator.is_none(),
        "a forward two levels inside an insecure one"
    );
}

/// With validation on for the server, an insecure `[[forward]]` sends the client's DO and CD
/// and sets neither of its own. A client with CD set is not cached there, because the cache
/// holds no state for an answer that route did not check.
#[tokio::test]
async fn an_insecure_forward_sends_the_clients_bits() {
    let (router, bits) = bits_router([10, 0, 0, 7]).await;
    let upstream = fake_upstream([192, 0, 2, 1]).await;
    let service = DnsService::new().built_with(Settings {
        forwarding: Forwarding::to(vec![upstream]),
        forwards: tadoru_core::Forwards::of(vec![tadoru_core::Forward::new(
            Name::from_text("lab.example").unwrap(),
            tadoru_core::Forwarder::Plain(router),
            Vec::new(),
            tadoru_core::Dnssec::Insecure { note: None },
            false,
        )]),
        dnssec: Some(validating(resolver::TrustAnchors::built_in(
            std::time::SystemTime::now(),
        ))),
        ..settings()
    });
    let plain = answer_from(
        &service,
        &query_for(b"\x01a\x03lab\x07example\x00", RecordType::A),
    )
    .await;
    assert_eq!(plain.rcode(), Rcode::NOERROR);
    assert_eq!(
        bits.lock().unwrap().clone(),
        [(false, false)],
        "no bit of its own"
    );

    let mut checking_disabled = query_for(b"\x01b\x03lab\x07example\x00", RecordType::A);
    checking_disabled[3] |= 0x10;
    for _ in 0..2 {
        let answer = answer_from(&service, &checking_disabled).await;
        assert_eq!(answer.rcode(), Rcode::NOERROR);
    }
    assert_eq!(
        bits.lock().unwrap()[1..],
        [(false, true), (false, true)],
        "the client's CD, and each one asked again"
    );
}

/// One `[[forward]]`, as `config` would have checked it, with the rebinding check on.
fn forward_to(suffix: &str, to: std::net::SocketAddr) -> tadoru_core::Forward {
    tadoru_core::Forward::new(
        Name::from_text(suffix).expect("a suffix this test wrote"),
        tadoru_core::Forwarder::Plain(to),
        Vec::new(),
        tadoru_core::Dnssec::default(),
        true,
    )
}

/// The same, with the rebinding check off, which is what a forward to a router carries.
fn forward_to_router(suffix: &str, to: std::net::SocketAddr) -> tadoru_core::Forward {
    tadoru_core::Forward::new(
        Name::from_text(suffix).expect("a suffix this test wrote"),
        tadoru_core::Forwarder::Plain(to),
        Vec::new(),
        tadoru_core::Dnssec::default(),
        false,
    )
}

/// A `[[forward]]` to an encrypted destination asks it over its protocol: one upstream per
/// address, each with the name that the certificate is checked against and the port of the
/// entry. The handshake and the check of
/// the certificate are those of `forwarders`, which `resolver` tests against DoT servers.
#[test]
fn a_forward_to_an_encrypted_destination_asks_it_over_its_protocol() {
    let entry = tadoru_core::EncryptedForwarder::new(
        tadoru_core::Encryption::Tls,
        tadoru_core::PeerName::parse("dns.corp.example").expect("a host name"),
        Some(8853),
        vec!["192.0.2.53".parse().unwrap(), "192.0.2.54".parse().unwrap()],
    )
    .expect("an entry this test wrote");
    let service = forwarding_suffixes(
        Arc::default(),
        vec![tadoru_core::Forward::new(
            Name::from_text("corp.example").expect("a name"),
            tadoru_core::Forwarder::Encrypted(entry),
            Vec::new(),
            tadoru_core::Dnssec::default(),
            true,
        )],
        Vec::new(),
    );
    let policy = service.inner.policy.load();
    let upstreams = &policy.by_suffix[0].1.upstreams;
    let seen: Vec<(resolver::UpstreamProtocol, SocketAddr, Option<String>)> = upstreams
        .iter()
        .map(|upstream| {
            let address = &upstream.addresses()[0];
            (
                upstream.protocol(),
                socket_at(address),
                address.server_name().map(|name| name.to_str().into_owned()),
            )
        })
        .collect();
    let name = Some(String::from("dns.corp.example"));
    assert_eq!(
        seen,
        [
            (
                resolver::UpstreamProtocol::Tls,
                "192.0.2.53:8853".parse().unwrap(),
                name.clone()
            ),
            (
                resolver::UpstreamProtocol::Tls,
                "192.0.2.54:8853".parse().unwrap(),
                name
            ),
        ]
    );
}

/// A service with these forwards, these zones, and this ordinary upstream list.
fn forwarding_suffixes(
    zones: Arc<zone::Zones>,
    forwards: Vec<tadoru_core::Forward>,
    upstreams: Vec<Upstream>,
) -> DnsService {
    let service = service().with_upstreams(upstreams);
    let settings = Settings {
        zones,
        forwards: tadoru_core::Forwards::of(forwards),
        recursion: everybody(),
        ..settings_of(&service)
    };
    service.built_with(settings)
}

/// The part of the cache of each route.
mod route_parts;

/// A zone turned off answers nothing. A name of it goes to the upstream, and a name of
/// `home.arpa`, where the zone of an operator is off, gets the answer of the built-in zone.
/// Turned on, each zone answers its own names.
#[tokio::test]
async fn a_zone_turned_off_sends_its_names_to_the_next_route() {
    let zone = |id: &str, apex: &str, enabled: bool| {
        let text = format!(
            "$TTL 300\n@ IN SOA ns.{apex}. admin.{apex}. ( 1 3600 600 604800 300 )\n\
             @ IN NS ns.{apex}.\nns IN A 192.0.2.53\nwww IN A 192.0.2.80\n"
        );
        zone::Zone::read(
            zone::ZoneId::new(id).expect("an id this test wrote"),
            name_of(apex),
            &text,
        )
        .expect("a zone this test wrote")
        .with_enabled(enabled)
    };
    let ask = |service: DnsService, name: &'static str| async move {
        let mut wire = Vec::new();
        name_of(name).write(&mut wire);
        let mut out = Vec::new();
        service
            .handle(
                &query_for(&wire, RecordType::A),
                context(Transport::Udp),
                &mut out,
            )
            .await;
        Message::parse(&out).expect("an answer").into_owned()
    };
    let address = |message: &Message<'_>| match message.answers.first().map(|r| &r.rdata) {
        Some(RData::A(address)) => Some(*address),
        _ => None,
    };
    for enabled in [false, true] {
        let zones = zone::Zones::new(
            vec![
                zone("corp", "corp.example", enabled),
                zone("home-arpa", "home.arpa", enabled),
            ],
            zone::Served::Upstream,
        )
        .expect("a set");
        let upstream = fake_upstream([203, 0, 113, 7]).await;
        let service = forwarding_suffixes(Arc::new(zones), Vec::new(), vec![upstream]);
        let corp = ask(service.clone(), "www.corp.example").await;
        let home = ask(service, "www.home.arpa").await;
        match enabled {
            false => {
                assert_eq!(address(&corp), Some([203, 0, 113, 7].into()), "{corp:?}");
                assert!(!corp.flags.authoritative(), "from the upstream");
                assert_eq!(home.rcode(), Rcode::NXDOMAIN, "{home:?}");
                assert!(home.flags.authoritative(), "from the built-in home.arpa");
            }
            true => {
                for message in [&corp, &home] {
                    assert_eq!(
                        address(message),
                        Some([192, 0, 2, 80].into()),
                        "{message:?}"
                    );
                    assert!(message.flags.authoritative());
                }
            }
        }
    }
}

/// A `[[forward]]` for `arpa` does not take `resolver.arpa`: every name under it answers from
/// the built-in zone, and the destination of the forward hears nothing. A name elsewhere under
/// `arpa` still goes there, so the forward is in force.
#[tokio::test]
async fn a_forward_for_arpa_leaves_resolver_arpa_here() {
    let (router, asked) = counting_upstream([198, 51, 100, 42]).await;
    let destination = socket_at(&router.addresses()[0]);
    let ordinary = fake_upstream([203, 0, 113, 7]).await;
    let service = forwarding_suffixes(
        served_zones_from(&[]),
        vec![forward_to_router("arpa", destination)],
        vec![ordinary],
    );
    for name in [
        b"\x08resolver\x04arpa\x00".as_slice(),
        b"\x04_dns\x08resolver\x04arpa\x00".as_slice(),
        b"\x03foo\x08RESOLVER\x04arpa\x00".as_slice(),
    ] {
        for qtype in [RecordType::SVCB, RecordType::A, RecordType::TXT] {
            let message = answer_from(&service, &query_for(name, qtype)).await;
            assert_eq!(message.rcode(), Rcode::NOERROR, "{name:?} {qtype}");
            assert!(message.answers.is_empty(), "{name:?} {qtype}");
        }
    }
    assert_eq!(
        asked.load(Ordering::Relaxed),
        0,
        "resolver.arpa left the machine"
    );

    let other = answer_from(
        &service,
        &query_for(b"\x05other\x04arpa\x00", RecordType::A),
    )
    .await;
    assert_eq!(other.rcode(), Rcode::NOERROR);
    assert_eq!(
        asked.load(Ordering::Relaxed),
        1,
        "the forward for arpa is in force"
    );
}

/// A zone of an operator's at `arpa` does not take `resolver.arpa` either. It holds no record
/// there, and it would answer NXDOMAIN where RFC 9462 section 6.4 asks for NODATA. A name of
/// its own still answers from it.
#[tokio::test]
async fn a_zone_at_arpa_leaves_resolver_arpa_here() {
    let (upstream, asked) = counting_upstream([203, 0, 113, 7]).await;
    let service = serving(
        served_zones_from(&[(
            "arpa",
            "arpa",
            "$TTL 300\n@ IN SOA ns admin ( 1 3600 600 604800 300 )\n@ IN NS ns\n\
             box IN A 192.168.1.9\n",
        )]),
        vec![upstream],
    );
    let message = answer_from(
        &service,
        &query_for(b"\x04_dns\x08resolver\x04arpa\x00", RecordType::SVCB),
    )
    .await;
    assert_eq!(message.rcode(), Rcode::NOERROR);
    assert!(message.answers.is_empty());
    let soa = message.authorities.first().expect("the SOA of the zone");
    assert_eq!(soa.record_type(), RecordType::SOA);
    assert_eq!(soa.name, Name::from_text("resolver.arpa").unwrap());

    let own = answer_from(&service, &query_for(b"\x03box\x04arpa\x00", RecordType::A)).await;
    assert_eq!(own.answers.len(), 1, "the zone still answers its own names");
    assert_eq!(asked.load(Ordering::Relaxed), 0);
}

/// A name inside a forwarded suffix goes to that suffix's destination and nowhere else.
///
/// The ordinary upstream answers a different address, so the answer says which one was asked.
/// An empty ordinary list would prove less: the name has to reach the router rather than merely
/// fail to reach anybody else.
#[tokio::test]
async fn a_name_in_a_forwarded_suffix_goes_to_its_own_destination() {
    let (router, _keep) = fake_router([198, 51, 100, 42]).await;
    let ordinary = fake_upstream([203, 0, 113, 7]).await;
    let service = forwarding_suffixes(
        zoned(),
        vec![forward_to("home.lan", router)],
        vec![ordinary],
    );

    let query = query_for(b"\x06tablet\x04home\x03lan\x00", RecordType::A);
    let mut out = Vec::new();
    let response = service
        .handle(&query, context(Transport::Udp), &mut out)
        .await;
    assert_eq!(response, Response::Answered);
    let message = Message::parse(&out).unwrap();
    assert_eq!(message.rcode(), Rcode::NOERROR, "{message:?}");
    assert_eq!(
        message.answers[0].rdata,
        RData::A([198, 51, 100, 42].into()),
        "the router answered, not the ordinary upstream"
    );
    assert!(
        !message.flags.authoritative(),
        "a forwarded answer is somebody else's"
    );

    // And a name outside every suffix still goes to the ordinary list.
    let query = query_for(b"\x07example\x03com\x00", RecordType::A);
    let mut out = Vec::new();
    service
        .handle(&query, context(Transport::Udp), &mut out)
        .await;
    let message = Message::parse(&out).unwrap();
    assert_eq!(message.answers[0].rdata, RData::A([203, 0, 113, 7].into()));
}

/// A `[[forward]]` at a cut sends a recursive query for a name below the cut to its own
/// destination rather than to the ordinary list, for the question name and for the
/// target of a local alias.
#[tokio::test]
async fn a_forward_at_a_cut_answers_below_it() {
    // A service each, so the second answer cannot come from the cache the first one filled.
    for (name, last) in [
        (&b"\x03www\x03lab\x07example\x04test\x00"[..], 0),
        (b"\x05files\x07example\x04test\x00", 1),
    ] {
        let (router, _keep) = fake_router([198, 51, 100, 42]).await;
        let ordinary = fake_upstream([203, 0, 113, 7]).await;
        let service = forwarding_suffixes(
            cut_zone("files IN CNAME www.lab.example.test.\n"),
            vec![forward_to("lab.example.test", router)],
            vec![ordinary],
        );
        let message = answer_from(&service, &query_for(name, RecordType::A)).await;
        assert_eq!(
            message.answers[last].rdata,
            RData::A([198, 51, 100, 42].into()),
            "the forward of the cut answered"
        );
    }
}

/// A router on this network, counting the queries it answered.
///
/// The count is what proves a second query was a cache hit rather than a second exchange.
async fn counting_router(address: [u8; 4]) -> (std::net::SocketAddr, Arc<AtomicUsize>) {
    let socket = tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
    let local = socket.local_addr().unwrap();
    let asked = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&asked);
    tokio::spawn(async move {
        let mut buffer = vec![0u8; 4096];
        while let Ok((len, from)) = socket.recv_from(&mut buffer).await {
            if crate::not_a_query(&buffer[..len]) {
                continue;
            }
            counter.fetch_add(1, Ordering::Relaxed);
            let Ok(query) = Message::parse(&buffer[..len]) else {
                continue;
            };
            let mut reply = Message::response_to(&query, 1232).into_owned();
            reply.answers.push(Record {
                name: query.questions[0].name.clone().into_owned(),
                class: Class::IN,
                ttl: Ttl::new(300).unwrap(),
                rdata: RData::A(address.into()),
            });
            let mut out = Vec::new();
            reply.write(&mut out).unwrap();
            let _ = socket.send_to(&out, from).await;
        }
    });
    (local, asked)
}

/// A destination that answers an alias into `into`, and the private address behind it.
///
/// It counts what it was asked, because a test that expects SERVFAIL passes on a destination that
/// answered nothing at all. Review found the first version of the test below able to do that.
async fn injecting_router(into: &'static str) -> (std::net::SocketAddr, Arc<AtomicUsize>) {
    let socket = tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
    let local = socket.local_addr().unwrap();
    let asked = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&asked);
    tokio::spawn(async move {
        let mut buffer = vec![0u8; 4096];
        while let Ok((len, from)) = socket.recv_from(&mut buffer).await {
            if crate::not_a_query(&buffer[..len]) {
                continue;
            }
            counter.fetch_add(1, Ordering::Relaxed);
            let Ok(query) = Message::parse(&buffer[..len]) else {
                continue;
            };
            let mut reply = Message::response_to(&query, 1232).into_owned();
            reply.answers.push(Record {
                name: query.questions[0].name.clone().into_owned(),
                class: Class::IN,
                ttl: Ttl::new(300).unwrap(),
                rdata: RData::Cname(name_of(into)),
            });
            reply.answers.push(Record {
                name: name_of(into),
                class: Class::IN,
                ttl: Ttl::new(300).unwrap(),
                rdata: RData::A([192, 168, 1, 9].into()),
            });
            let mut out = Vec::new();
            reply.write(&mut out).unwrap();
            let _ = socket.send_to(&out, from).await;
        }
    });
    (local, asked)
}

/// An unprotected parent forward exempts its own names and no nested forward's names.
///
/// The exemption is for the destination a name would be asked of. `home.lan` goes to a router with
/// `rebind_protection = false`, and a nested forward sends part of that subtree somewhere else. A
/// query inside the parent's own names is answered by the parent, and that answer carries a record
/// for a name the nested forward covers.
///
/// Both settings of the child are here, because the first fix only closed one of them. A protected
/// child obviously refuses. An unprotected child is the subtler case: it answers private addresses
/// too, but for its own destination, and the parent has no business filling the cache for it.
///
/// Each case counts the parent's queries, because SERVFAIL is also what a destination that never
/// answered gives.
#[tokio::test]
async fn an_unprotected_parent_exempts_only_the_names_it_answers_for() {
    let elsewhere = tokio::net::UdpSocket::bind(("127.0.0.1", 0))
        .await
        .unwrap()
        .local_addr()
        .unwrap();

    for protected in [true, false] {
        let (parent, asked) = injecting_router("vault.secure.home.lan").await;
        let child = match protected {
            true => forward_to("secure.home.lan", elsewhere),
            false => forward_to_router("secure.home.lan", elsewhere),
        };
        let service = forwarding_suffixes(
            zoned(),
            vec![forward_to_router("home.lan", parent), child],
            Vec::new(),
        );

        let message = answer_from(
            &service,
            &query_for(&wire_of("nas.home.lan"), RecordType::A),
        )
        .await;
        assert_eq!(
            asked.load(Ordering::Relaxed),
            1,
            "the parent was not the destination asked, so this proves nothing"
        );
        assert_eq!(
            message.rcode(),
            Rcode::SERVFAIL,
            "the parent exempted a name a nested forward covers, protected {protected}"
        );
    }
}

/// The same, for a rewrite owned by the nested forward's own names.
///
/// The test above puts the CNAME's owner under the parent, so the alias rule reads it through the
/// address at the end of the chain. Here the owner is under the child, which is the record the
/// exemption used to skip outright. Review found the gap.
#[tokio::test]
async fn an_unprotected_parent_cannot_rewrite_a_nested_forwards_own_name() {
    let socket = tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
    let parent = socket.local_addr().unwrap();
    let asked = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&asked);
    tokio::spawn(async move {
        let mut buffer = vec![0u8; 4096];
        while let Ok((len, from)) = socket.recv_from(&mut buffer).await {
            if crate::not_a_query(&buffer[..len]) {
                continue;
            }
            counter.fetch_add(1, Ordering::Relaxed);
            let Ok(query) = Message::parse(&buffer[..len]) else {
                continue;
            };
            let mut reply = Message::response_to(&query, 1232).into_owned();
            // The chain leaves the parent's own names at the first hop, so every record after it
            // is owned by a name the child covers.
            reply.answers.push(Record {
                name: query.questions[0].name.clone().into_owned(),
                class: Class::IN,
                ttl: Ttl::new(300).unwrap(),
                rdata: RData::Cname(name_of("door.secure.home.lan")),
            });
            reply.answers.push(Record {
                name: name_of("door.secure.home.lan"),
                class: Class::IN,
                ttl: Ttl::new(300).unwrap(),
                rdata: RData::Cname(name_of("nas.example.test")),
            });
            let mut out = Vec::new();
            reply.write(&mut out).unwrap();
            let _ = socket.send_to(&out, from).await;
        }
    });

    let elsewhere = tokio::net::UdpSocket::bind(("127.0.0.1", 0))
        .await
        .unwrap()
        .local_addr()
        .unwrap();
    let service = forwarding_suffixes(
        zoned(),
        vec![
            forward_to_router("home.lan", parent),
            forward_to_router("secure.home.lan", elsewhere),
        ],
        Vec::new(),
    );

    let message = answer_from(
        &service,
        &query_for(&wire_of("nas.home.lan"), RecordType::A),
    )
    .await;
    assert_eq!(asked.load(Ordering::Relaxed), 1, "the parent was not asked");
    assert_eq!(
        message.rcode(),
        Rcode::SERVFAIL,
        "a record owned by a nested forward's name was exempted by the parent"
    );
}

/// A nested forward takes nothing away from the parent's own names.
///
/// The two tests above pass on a rule that exempts nothing at all, so this is the other half. The
/// parent still answers private addresses for the names it covers, which is the whole reason the
/// exemption exists.
#[tokio::test]
async fn a_nested_forward_leaves_the_parents_own_names_exempt() {
    let (router, asked) = counting_router([192, 168, 1, 42]).await;
    let elsewhere = tokio::net::UdpSocket::bind(("127.0.0.1", 0))
        .await
        .unwrap()
        .local_addr()
        .unwrap();
    let service = forwarding_suffixes(
        zoned(),
        vec![
            forward_to_router("home.lan", router),
            forward_to("secure.home.lan", elsewhere),
        ],
        Vec::new(),
    );

    let message = answer_from(
        &service,
        &query_for(&wire_of("nas.home.lan"), RecordType::A),
    )
    .await;
    assert_eq!(
        message.rcode(),
        Rcode::NOERROR,
        "the nested forward took the exemption away from the parent's own names"
    );
    assert_eq!(message.answers[0].rdata, RData::A([192, 168, 1, 42].into()));
    assert_eq!(asked.load(Ordering::Relaxed), 1);
}

/// A router's own alias between two of its names is served, and one from outside into them is not.
///
/// The exemption is a subtree and not an answer. A `[[forward]]` with `rebind_protection = false`
/// exists so a router can answer the names it handed out, and an alias between two of those is
/// that router's business. An alias from a public name into the same suffix is the rebinding
/// attack with the router doing the last step, so it is read.
#[tokio::test]
async fn a_routers_own_alias_is_served_and_one_from_outside_into_it_is_not() {
    // The router answers an alias to another of its own names, for a query inside its suffix.
    let socket = tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
    let router = socket.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buffer = vec![0u8; 4096];
        while let Ok((len, from)) = socket.recv_from(&mut buffer).await {
            if crate::not_a_query(&buffer[..len]) {
                continue;
            }
            let Ok(query) = Message::parse(&buffer[..len]) else {
                continue;
            };
            let asked = query.questions[0].name.clone().into_owned();
            let mut reply = Message::response_to(&query, 1232).into_owned();
            // An alias into the suffix, then the private address at the end of it.
            reply.answers.push(Record {
                name: asked,
                class: Class::IN,
                ttl: Ttl::new(300).unwrap(),
                rdata: RData::Cname(name_of("real.home.lan")),
            });
            reply.answers.push(Record {
                name: name_of("real.home.lan"),
                class: Class::IN,
                ttl: Ttl::new(300).unwrap(),
                rdata: RData::A([192, 168, 1, 42].into()),
            });
            let mut out = Vec::new();
            reply.write(&mut out).unwrap();
            let _ = socket.send_to(&out, from).await;
        }
    });

    let (outside, _) = answering_upstream(vec![alias("evil.example.com", "real.home.lan")]).await;
    let service = forwarding_suffixes(
        zoned(),
        vec![forward_to_router("home.lan", router)],
        vec![outside],
    );

    // Inside the suffix: the router's alias and its private address both reach the client.
    let message = answer_from(
        &service,
        &query_for(&wire_of("nas.home.lan"), RecordType::A),
    )
    .await;
    assert_eq!(
        message.rcode(),
        Rcode::NOERROR,
        "the router's own alias inside its own suffix was refused"
    );
    assert_eq!(message.answers[1].rdata, RData::A([192, 168, 1, 42].into()));

    // From outside into the same suffix: refused, because the exemption is not the whole answer.
    let message = answer_from(
        &service,
        &query_for(&wire_of("evil.example.com"), RecordType::A),
    )
    .await;
    assert_eq!(
        message.rcode(),
        Rcode::SERVFAIL,
        "an alias from a public name into the forwarded suffix was served"
    );
}

/// `rebind_protection = false` on a forward lets that suffix answer private addresses.
///
/// This is the case the feature exists for: the router answers `192.168.1.42` for a name it
/// handed out, and an answer pointing at a private address is what the check refuses. Three
/// assertions, because the exemption has three edges.
///
/// The answer is cached, which the request count proves rather than assumes. Review found the
/// first version of this test passing with the caching removed.
#[tokio::test]
async fn a_forward_that_turns_the_rebinding_check_off_answers_private_addresses() {
    let (router, asked) = counting_router([192, 168, 1, 42]).await;
    let service = forwarding_suffixes(
        zoned(),
        vec![forward_to_router("home.lan", router)],
        Vec::new(),
    );
    assert!(
        service.inner.policy.load().settings.rebinding.is_on(),
        "the setting itself is on, which is the default"
    );

    let query = query_for(b"\x06tablet\x04home\x03lan\x00", RecordType::A);
    let mut out = Vec::new();
    service
        .handle(&query, context(Transport::Udp), &mut out)
        .await;
    let message = Message::parse(&out).unwrap();
    assert_eq!(message.rcode(), Rcode::NOERROR, "{message:?}");
    assert_eq!(message.answers[0].rdata, RData::A([192, 168, 1, 42].into()));
    assert_eq!(asked.load(Ordering::Relaxed), 1);

    // The second query is a cache hit, so the router is not asked again.
    let mut out = Vec::new();
    service
        .handle(&query, context(Transport::Udp), &mut out)
        .await;
    let message = Message::parse(&out).unwrap();
    assert_eq!(message.answers[0].rdata, RData::A([192, 168, 1, 42].into()));
    assert_eq!(
        asked.load(Ordering::Relaxed),
        1,
        "the exempt answer was cached, not served and dropped"
    );
}

/// The same suffix with `rebind_protection` left on is refused, which is the default.
#[tokio::test]
async fn a_forward_that_keeps_the_rebinding_check_refuses_a_private_answer() {
    let (router, _keep) = counting_router([192, 168, 1, 42]).await;
    let service = forwarding_suffixes(zoned(), vec![forward_to("home.lan", router)], Vec::new());

    let query = query_for(b"\x06tablet\x04home\x03lan\x00", RecordType::A);
    let mut out = Vec::new();
    service
        .handle(&query, context(Transport::Udp), &mut out)
        .await;
    assert_eq!(
        Message::parse(&out).unwrap().rcode(),
        Rcode::SERVFAIL,
        "a forward is as guarded as the ordinary list until an operator says otherwise"
    );
}

/// The exemption stops at the edge of its suffix.
///
/// The destination answers a chain that leaves the suffix and ends at a private address. The
/// name at the end is not one the operator forwarded, so it is refused, and nothing about it
/// reaches the cache. Without this edge, one reply from the router could put a private address
/// under any name at all, and a later direct query for that name would read it.
#[tokio::test]
async fn the_exemption_does_not_reach_a_name_outside_the_suffix() {
    let socket = tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
    let local = socket.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buffer = vec![0u8; 4096];
        while let Ok((len, from)) = socket.recv_from(&mut buffer).await {
            if crate::not_a_query(&buffer[..len]) {
                continue;
            }
            let Ok(query) = Message::parse(&buffer[..len]) else {
                continue;
            };
            let asked = query.questions[0].name.clone().into_owned();
            let target = Name::from_text("elsewhere.example.com").expect("a name");
            let mut reply = Message::response_to(&query, 1232).into_owned();
            reply.answers.push(Record {
                name: asked,
                class: Class::IN,
                ttl: Ttl::new(300).unwrap(),
                rdata: RData::Cname(target.clone()),
            });
            reply.answers.push(Record {
                name: target,
                class: Class::IN,
                ttl: Ttl::new(300).unwrap(),
                rdata: RData::A([192, 168, 1, 1].into()),
            });
            let mut out = Vec::new();
            reply.write(&mut out).unwrap();
            let _ = socket.send_to(&out, from).await;
        }
    });
    let service = forwarding_suffixes(
        zoned(),
        vec![forward_to_router("home.lan", local)],
        Vec::new(),
    );

    let query = query_for(b"\x06tablet\x04home\x03lan\x00", RecordType::A);
    let mut out = Vec::new();
    service
        .handle(&query, context(Transport::Udp), &mut out)
        .await;
    assert_eq!(
        Message::parse(&out).unwrap().rcode(),
        Rcode::SERVFAIL,
        "the private address is for a name outside the suffix"
    );
}

/// The longest matching suffix decides, whichever order the file wrote the two entries in.
#[tokio::test]
async fn the_longest_forwarded_suffix_wins() {
    let (specific, _keep) = fake_router([198, 51, 100, 42]).await;
    let (general, _keep) = fake_router([198, 51, 100, 43]).await;
    let deep = forward_to("iot.home.lan", specific);
    let shallow = forward_to("home.lan", general);

    for forwards in [
        vec![deep.clone(), shallow.clone()],
        vec![shallow, deep.clone()],
    ] {
        let service = forwarding_suffixes(zoned(), forwards, Vec::new());
        let query = query_for(b"\x04lamp\x03iot\x04home\x03lan\x00", RecordType::A);
        let mut out = Vec::new();
        service
            .handle(&query, context(Transport::Udp), &mut out)
            .await;
        let message = Message::parse(&out).unwrap();
        assert_eq!(
            message.answers[0].rdata,
            RData::A([198, 51, 100, 42].into()),
            "the deeper suffix answered"
        );
    }
}

/// A `[[forward]]` for `test` reaches the destination, which is the one RFC 6761 name it can.
///
/// Section 6.2 allows it: "unless configured otherwise by an administrator". An operator running
/// a lab under `.test` on a second server had no route to it, because this build answers the
/// name whatever `local_zones` says. A forward is that route, and
/// this is the test that shows the built-in zone losing to it.
#[tokio::test]
async fn a_forward_for_the_test_name_beats_the_zone_this_build_serves() {
    let (lab, _keep) = fake_router([198, 51, 100, 42]).await;
    let mine = "$TTL 300\n\
                @   IN SOA ns.example.test. admin.example.test. ( 1 3600 600 604800 300 )\n\
                @   IN NS  ns.example.test.\n";
    let served = served_zones_from(&[("example-test", "example.test.", mine)]);
    let query = query_for(b"\x03www\x04test\x00", RecordType::A);

    // Without the forward, the zone this build serves answers that the name does not exist.
    let service = forwarding_suffixes(Arc::clone(&served), Vec::new(), Vec::new());
    let mut out = Vec::new();
    service
        .handle(&query, context(Transport::Udp), &mut out)
        .await;
    let message = Message::parse(&out).unwrap();
    assert_eq!(message.rcode(), Rcode::NXDOMAIN);
    // From the zone this build serves, rather than from a name nothing covers. A served zone
    // carries its own SOA in the authority section, and the flag says this server holds it.
    assert!(message.flags.authoritative(), "the served zone answered");
    assert_eq!(message.authorities.len(), 1, "with its own SOA");

    // With it, the lab answers.
    let service = forwarding_suffixes(served, vec![forward_to("test", lab)], Vec::new());
    let mut out = Vec::new();
    service
        .handle(&query, context(Transport::Udp), &mut out)
        .await;
    let message = Message::parse(&out).unwrap();
    assert_eq!(message.rcode(), Rcode::NOERROR, "{message:?}");
    assert_eq!(
        message.answers[0].rdata,
        RData::A([198, 51, 100, 42].into())
    );
}

/// An alias out of a local zone into a forwarded suffix goes to that suffix's destination.
///
/// The chase is an ordinary query, so it takes the four classes the question's own name took.
/// The zone holds `away IN CNAME outside.example.com.`, and a forward for `example.com` has to
/// answer the chase rather than the ordinary upstream list.
#[tokio::test]
async fn an_alias_into_a_forwarded_suffix_is_chased_to_its_destination() {
    let (router, _keep) = fake_router([198, 51, 100, 42]).await;
    let ordinary = fake_upstream([203, 0, 113, 7]).await;
    let service = forwarding_suffixes(
        zoned(),
        vec![forward_to("example.com", router)],
        vec![ordinary],
    );

    let query = query_for(b"\x04away\x07example\x04test\x00", RecordType::A);
    let mut out = Vec::new();
    service
        .handle(&query, context(Transport::Udp), &mut out)
        .await;
    let message = Message::parse(&out).unwrap();
    assert_eq!(message.rcode(), Rcode::NOERROR, "{message:?}");
    // The alias, then the address the forward's destination gave for the target.
    assert_eq!(message.answers.len(), 2);
    assert!(matches!(message.answers[0].rdata, RData::Cname(_)));
    assert_eq!(
        message.answers[1].rdata,
        RData::A([198, 51, 100, 42].into()),
        "the destination of the target's suffix answered"
    );
}

/// An alias to `home.arpa`, asked for DS with DO, is chased by the route the caller read. RFC
/// 8375 sends that question to the ordinary list, so a forward for `home.arpa` hears nothing.
#[tokio::test]
async fn an_alias_to_home_arpa_asks_for_its_ds_where_the_rule_says() {
    let (router, bits) = bits_router([198, 51, 100, 42]).await;
    let ordinary = fake_upstream([203, 0, 113, 7]).await;
    let mine = "$TTL 300\n\
                @    IN SOA   ns.example.test. admin.example.test. ( 1 3600 600 604800 300 )\n\
                @    IN NS    ns.example.test.\n\
                home IN CNAME home.arpa.\n";
    let service = forwarding_suffixes(
        served_zones_from(&[("example-test", "example.test.", mine)]),
        vec![forward_to("home.arpa", router)],
        vec![ordinary],
    );
    let query = query_with_dnssec_ok(b"\x04home\x07example\x04test\x00", RecordType::DS);
    let mut out = Vec::new();
    service
        .handle(&query, context(Transport::Udp), &mut out)
        .await;
    let message = Message::parse(&out).unwrap();
    assert!(
        matches!(message.answers[0].rdata, RData::Cname(_)),
        "{message:?}"
    );
    assert!(bits.lock().unwrap().is_empty(), "the forward heard nothing");

    // Without DO, the forward answers for its suffix as before.
    let plain = query_for(b"\x04home\x07example\x04test\x00", RecordType::DS);
    let mut out = Vec::new();
    service
        .handle(&plain, context(Transport::Udp), &mut out)
        .await;
    assert_eq!(bits.lock().unwrap().len(), 1, "the forward's own question");
}

/// The four classes hold their order, in one test, over one revision.
///
/// An operator's zone beats a forward for a name inside it. A forward beats the reverse zone
/// this build serves. And a name nothing covers goes to the ordinary list. The zone is
/// `example.test`, the forward is the reverse of `10.0.0.0/8`, and the ordinary upstream answers
/// everything else.
#[tokio::test]
async fn the_four_classes_answer_in_their_order() {
    let (router, _keep) = fake_router([198, 51, 100, 42]).await;
    let ordinary = fake_upstream([203, 0, 113, 7]).await;
    // The built-in reverse zones are in this set, because class 3 is one of them.
    let mine = "$TTL 300\n\
                @   IN SOA ns.example.test. admin.example.test. ( 1 3600 600 604800 300 )\n\
                @   IN NS  ns.example.test.\n\
                nas IN A   192.168.1.10\n";
    let service = forwarding_suffixes(
        served_zones_from(&[("example-test", "example.test.", mine)]),
        vec![
            forward_to("10.in-addr.arpa", router),
            forward_to("example.test", router),
        ],
        vec![ordinary],
    );

    // Class 1: the operator's own zone, for a name a forward does cover. The second entry
    // overlaps the zone on purpose, which `config` refuses and this settings value can hold, so
    // the assertion is about the order rather than about there being nothing to order.
    let query = query_for(b"\x03nas\x07example\x04test\x00", RecordType::A);
    let mut out = Vec::new();
    service
        .handle(&query, context(Transport::Udp), &mut out)
        .await;
    let message = Message::parse(&out).unwrap();
    assert_eq!(message.answers[0].rdata, RData::A([192, 168, 1, 10].into()));
    assert!(message.flags.authoritative(), "the zone is this server's");

    // Class 2: the forward, for a reverse name the built-in zone also covers.
    let query = query_for(
        b"\x015\x010\x010\x0210\x07in-addr\x04arpa\x00",
        RecordType::A,
    );
    let mut out = Vec::new();
    service
        .handle(&query, context(Transport::Udp), &mut out)
        .await;
    let message = Message::parse(&out).unwrap();
    assert_eq!(
        message.answers[0].rdata,
        RData::A([198, 51, 100, 42].into()),
        "the forward beat the zone this build serves"
    );

    // Class 3: the built-in zone, for a reverse name no forward covers.
    let query = query_for(
        b"\x015\x011\x03168\x03192\x07in-addr\x04arpa\x00",
        RecordType::PTR,
    );
    let mut out = Vec::new();
    service
        .handle(&query, context(Transport::Udp), &mut out)
        .await;
    let message = Message::parse(&out).unwrap();
    assert_eq!(message.rcode(), Rcode::NXDOMAIN, "an empty served zone");
    assert!(message.answers.is_empty());

    // Class 4: the ordinary list, for a name nothing else covers.
    let query = query_for(b"\x07example\x03com\x00", RecordType::A);
    let mut out = Vec::new();
    service
        .handle(&query, context(Transport::Udp), &mut out)
        .await;
    let message = Message::parse(&out).unwrap();
    assert_eq!(message.answers[0].rdata, RData::A([203, 0, 113, 7].into()));
}

/// A client outside the recursion list is refused for a forwarded name.
///
/// The name is the reverse of a private address, which a zone this build serves covers. Under
/// the rule for names that a zone covers, such a name passes the gate. A forward takes the
/// query off this machine, so the gate has to close: asking a router for a stranger is work
/// done for them.
#[tokio::test]
async fn a_client_outside_the_list_is_refused_for_a_forwarded_name() {
    let (router, _keep) = fake_router([198, 51, 100, 42]).await;
    let service = service();
    let settings = Settings {
        zones: zoned(),
        forwards: tadoru_core::Forwards::of(vec![forward_to("10.in-addr.arpa", router)]),
        recursion: tadoru_core::Recursion::default(),
        ..settings_of(&service)
    };
    let service = service.built_with(settings);
    let query = query_for(
        b"\x015\x010\x010\x0210\x07in-addr\x04arpa\x00",
        RecordType::PTR,
    );

    // A stranger on the internet, for the same name.
    let outside = context(Transport::Udp).with_client(crate::tests::peer(
        "198.51.100.7:53535".parse().expect("valid address"),
    ));
    let mut out = Vec::new();
    service.handle(&query, outside, &mut out).await;
    let message = Message::parse(&out).unwrap();
    assert_eq!(
        message.rcode(),
        Rcode::REFUSED,
        "a forward sends the query off this machine"
    );

    // The same name, for a client of the house, reaches the router.
    let inside = context(Transport::Udp).with_client(crate::tests::peer(
        "10.0.0.5:53535".parse().expect("valid address"),
    ));
    let mut out = Vec::new();
    service.handle(&query, inside, &mut out).await;
    assert_eq!(Message::parse(&out).unwrap().rcode(), Rcode::NOERROR);
}

/// A query with RD clear is not forwarded, whatever suffix it names.
///
/// That client asked for this server's own data alone, and a forward is somebody else's.
#[tokio::test]
async fn a_query_with_no_recursion_desired_is_not_forwarded() {
    let (router, _keep) = fake_router([198, 51, 100, 42]).await;
    let service = forwarding_suffixes(zoned(), vec![forward_to("home.lan", router)], Vec::new());

    let mut query = query_for(b"\x06tablet\x04home\x03lan\x00", RecordType::A);
    query[2] = 0x00; // RD clear
    let mut out = Vec::new();
    service
        .handle(&query, context(Transport::Udp), &mut out)
        .await;
    assert_eq!(Message::parse(&out).unwrap().rcode(), Rcode::REFUSED);
}

/// A destination that does not answer is SERVFAIL, and the log line names the suffix.
///
/// The address is one nothing listens on, so the resolution spends its deadline. The service
/// carries a short one, or the test waits the default four seconds.
#[tokio::test]
async fn a_forward_whose_destination_is_silent_is_servfail() {
    let silent: std::net::SocketAddr = "127.0.0.1:1".parse().expect("an address");
    let service = service();
    let settings = Settings {
        zones: zoned(),
        forwards: tadoru_core::Forwards::of(vec![forward_to("home.lan", silent)]),
        recursion: everybody(),
        forwarding: Forwarding {
            resolution: Resolution::new(
                resolver::UpstreamClient::new().with_timeout(Duration::from_millis(100)),
                resolver::RetryPolicy {
                    deadline: Duration::from_millis(300),
                    max_retries: 0,
                    ..resolver::RetryPolicy::default()
                },
            ),
            ..Forwarding::to(Vec::new())
        },
        ..settings_of(&service)
    };
    let service = service.built_with(settings);

    let query = query_for(b"\x06tablet\x04home\x03lan\x00", RecordType::A);
    let mut out = Vec::new();
    service
        .handle(&query, context(Transport::Udp), &mut out)
        .await;
    assert_eq!(
        Message::parse(&out).unwrap().rcode(),
        Rcode::SERVFAIL,
        "a router that does not answer is not NXDOMAIN"
    );
    // The field the log line names. This reads the value rather than the line, because
    // capturing a `tracing` event needs a subscriber this crate's tests do not install. A
    // forwarder with no suffix would log the ordinary upstream list going down instead.
    let policy = service.inner.policy.load();
    let name = Name::from_text("tablet.home.lan").expect("a name");
    let (_, forwarder) = policy.forward_for(&name).expect("the suffix covers it");
    assert_eq!(
        forwarder.suffix.as_ref(),
        Some(&Name::from_text("home.lan").expect("a name"))
    );
}

/// A forward keeps its own health, so a slow destination does not slow another one.
///
/// Two suffixes, and the `Arc` behind each one's health is a different allocation. A shared
/// value would average the two, and a router that is slow would make a public upstream look
/// slow.
#[tokio::test]
async fn each_forward_keeps_its_own_health() {
    let (first, _keep) = fake_router([198, 51, 100, 42]).await;
    let (second, _keep) = fake_router([198, 51, 100, 43]).await;
    let service = forwarding_suffixes(
        zoned(),
        vec![
            forward_to("home.lan", first),
            forward_to("iot.example", second),
        ],
        Vec::new(),
    );
    let policy = service.inner.policy.load();
    assert_eq!(policy.by_suffix.len(), 2);
    assert!(
        !Arc::ptr_eq(&policy.by_suffix[0].1.health, &policy.by_suffix[1].1.health),
        "two suffixes share no health"
    );
    // Each names its suffix in the log lines and the counter of a rest. Break: build each
    // forward with `forwarder_of`, and both say `ordinary`.
    let mut routes: Vec<&str> = policy
        .by_suffix
        .iter()
        .map(|(_, forward)| forward.health.route())
        .collect();
    routes.sort_unstable();
    assert_eq!(routes, ["home.lan.", "iot.example."]);
    // And neither shares with the ordinary list, where there is one.
    assert!(policy.forwarder.is_none(), "this test writes no upstreams");
}

/// A reload keeps the health of a suffix whose destinations did not change.
///
/// Matched by suffix rather than by place in the file, so an entry added above another one does
/// not throw away what was measured about it.
#[tokio::test]
async fn a_reload_keeps_the_health_of_an_unchanged_suffix() {
    let (kept, _keep) = fake_router([198, 51, 100, 42]).await;
    let (added, _keep) = fake_router([198, 51, 100, 43]).await;
    let service = forwarding_suffixes(zoned(), vec![forward_to("home.lan", kept)], Vec::new());
    let before = Arc::clone(&service.inner.policy.load().by_suffix[0].1.health);
    // The history is a real table rather than an empty one, or this test would hold two empty
    // values to each other and pass however the matching went. Review asked for that.
    assert_eq!(before.len(), 1, "one destination, one slot");

    // The new entry is a name under the kept one, and it goes first. So `home.lan` moves from
    // place 0 to place 1, and a lookup for `iot.home.lan` matches both suffixes.
    let settings = Settings {
        forwards: tadoru_core::Forwards::of(vec![
            forward_to("iot.home.lan", added),
            forward_to("home.lan", kept),
        ]),
        ..settings_of(&service)
    };
    service.reload(Revision::new(2), settings);
    let policy = service.inner.policy.load();
    assert_eq!(policy.by_suffix.len(), 2);
    assert!(
        Arc::ptr_eq(&policy.by_suffix[1].1.health, &before),
        "the unchanged suffix kept its measurements"
    );
    assert!(
        !Arc::ptr_eq(&policy.by_suffix[0].1.health, &before),
        "the child suffix is a different entry and starts with none"
    );
    // And the deeper suffix is the one a name inside both resolves to.
    let inside = Name::from_text("lamp.iot.home.lan").expect("a name");
    let (forward, _) = policy.forward_for(&inside).expect("both suffixes cover it");
    assert_eq!(
        forward.suffix(),
        &Name::from_text("iot.home.lan").expect("a name")
    );
}

/// Changing a forward moves the cache generation, so answers under the old map are not found.
///
/// Two destinations can answer one name differently, which is the whole point of a forward, so
/// an answer fetched under the old map is not an answer under the new one.
#[tokio::test]
async fn changing_a_forward_moves_the_cache_generation() {
    let (first, _keep) = fake_router([198, 51, 100, 42]).await;
    let (second, _keep) = fake_router([198, 51, 100, 43]).await;
    let service = forwarding_suffixes(zoned(), vec![forward_to("home.lan", first)], Vec::new());
    let before = service.cache_generation();

    // The same suffix, a different destination.
    let settings = Settings {
        forwards: tadoru_core::Forwards::of(vec![forward_to("home.lan", second)]),
        ..settings_of(&service)
    };
    service.reload(Revision::new(2), settings.clone());
    let moved = service.cache_generation();
    assert_ne!(moved, before, "a changed destination is a changed answer");

    // The same map again changes nothing, so an edit elsewhere keeps the cache.
    service.reload(Revision::new(3), settings);
    assert_eq!(service.cache_generation(), moved);
}

/// A forward to the TLS port of one address, written as a resolver over TLS with this name.
fn forward_over_tls(suffix: &str, name: &str) -> tadoru_core::Forward {
    let encrypted = tadoru_core::EncryptedForwarder::new(
        tadoru_core::Encryption::Tls,
        tadoru_core::PeerName::parse(name).expect("a name this test wrote"),
        None,
        vec![std::net::IpAddr::from([192, 0, 2, 53])],
    )
    .expect("a forwarder this test wrote");
    tadoru_core::Forward::new(
        Name::from_text(suffix).expect("a suffix this test wrote"),
        tadoru_core::Forwarder::Encrypted(encrypted),
        Vec::new(),
        tadoru_core::Dnssec::default(),
        true,
    )
}

/// A forward that moves from plain to TLS on the same address and port moves the cache
/// generation. So no answer that came in plain text is served as one that came encrypted. The
/// same encrypted forward, built again, keeps the cache.
#[tokio::test]
async fn a_forward_that_turns_encrypted_moves_the_cache_generation() {
    let plain = forward_to("corp.example", SocketAddr::from(([192, 0, 2, 53], 853)));
    let service = forwarding_suffixes(zoned(), vec![plain], Vec::new());
    let encrypted = |name: &str| Settings {
        forwards: tadoru_core::Forwards::of(vec![forward_over_tls("corp.example", name)]),
        ..settings_of(&service)
    };
    assert!(
        service.moves_cache_generation(&encrypted("dns.corp.example")),
        "plain to encrypted on the same socket is a different route"
    );
    service.reload(Revision::new(2), encrypted("dns.corp.example"));
    assert!(
        !service.moves_cache_generation(&encrypted("dns.corp.example")),
        "the same encrypted forward built again"
    );
    assert!(
        service.moves_cache_generation(&encrypted("other.corp.example")),
        "a certificate name of its own is a different resolver"
    );
}

/// A reload keeps the health of an encrypted forward that it builds again the same. Where only
/// the certificate name changed, the forward starts with no health.
#[tokio::test]
async fn a_reload_keeps_the_health_of_an_encrypted_forward_alone_if_its_name_holds() {
    let service = forwarding_suffixes(
        zoned(),
        vec![forward_over_tls("corp.example", "dns.corp.example")],
        Vec::new(),
    );
    let before = Arc::clone(&service.inner.policy.load().by_suffix[0].1.health);
    assert_eq!(before.len(), 1, "one address, one slot");
    let reload = |revision: u64, name: &str| {
        service.reload(
            Revision::new(revision),
            Settings {
                forwards: tadoru_core::Forwards::of(vec![forward_over_tls("corp.example", name)]),
                ..settings_of(&service)
            },
        );
    };
    reload(2, "dns.corp.example");
    assert!(
        Arc::ptr_eq(&service.inner.policy.load().by_suffix[0].1.health, &before),
        "the same forward kept its measurements"
    );
    reload(3, "other.corp.example");
    assert!(
        !Arc::ptr_eq(&service.inner.policy.load().by_suffix[0].1.health, &before),
        "another certificate name is another resolver, with no history"
    );
}

/// A change to the bits of a client's address that go out moves the cache generation, and a
/// change to whom this server trusts does not.
#[tokio::test]
async fn changing_ecs_send_moves_the_cache_generation() {
    let service = DnsService::new().built_with(zoned_settings());
    let before = service.cache_generation();
    let sending = |bits: Option<tadoru_core::SendBits>, trust: &str| Settings {
        subnets: tadoru_core::SubnetPolicy::new(
            bits,
            true,
            vec![dns_proto::IpNet::parse(trust).expect("a range")],
        ),
        ..settings_of(&service)
    };
    let bits = Some(tadoru_core::SendBits { v4: 24, v6: 56 });
    service.reload(Revision::new(2), sending(bits, "192.0.2.0/24"));
    let moved = service.cache_generation();
    assert_ne!(moved, before, "a subnet now goes out");
    service.reload(Revision::new(3), sending(bits, "198.51.100.0/24"));
    assert_eq!(
        service.cache_generation(),
        moved,
        "trust decides no stored answer"
    );
    service.reload(
        Revision::new(4),
        sending(
            Some(tadoru_core::SendBits { v4: 16, v6: 56 }),
            "192.0.2.0/24",
        ),
    );
    assert_ne!(service.cache_generation(), moved, "another number of bits");
}

/// None of the serve-stale settings moves the cache generation, because none of them changes
/// what a stored answer is.
#[tokio::test]
async fn the_stale_settings_do_not_move_the_cache_generation() {
    let service = DnsService::new().built_with(zoned_settings());
    let before = service.cache_generation();
    service.reload(
        Revision::new(2),
        Settings {
            stale_wait: Duration::ZERO,
            stale_reset_ttl: Ttl::new(300).unwrap(),
            ..settings_of(&service)
        },
    );
    assert_eq!(service.cache_generation(), before);
}

/// A change to `ecs_exclude` moves the cache generation, and the same list in another order
/// does not. Found by review.
#[tokio::test]
async fn changing_ecs_exclude_moves_the_cache_generation() {
    let delegations = Arc::new(resolver::Delegations::default());
    let walking = |excluded: &[&str]| {
        resolver::Iteration::new(
            resolver::UpstreamClient::new(),
            Arc::clone(&delegations),
            resolver::Limits::default(),
        )
        .with_subnet_exclusions(
            excluded
                .iter()
                .map(|suffix| Name::from_text(suffix).expect("a name"))
                .collect(),
        )
    };
    let service = DnsService::new().built_with(zoned_settings());
    let recursing = |excluded: &[&str]| Settings {
        walk: Some(WalkBase::Root(walking(excluded))),
        ..settings_of(&service)
    };
    service.reload(Revision::new(2), recursing(&["a.example", "b.example"]));
    let before = service.cache_generation();
    service.reload(Revision::new(3), recursing(&["b.example", "a.example"]));
    assert_eq!(service.cache_generation(), before, "the same list");
    service.reload(Revision::new(4), recursing(&["a.example"]));
    assert_ne!(service.cache_generation(), before, "a suffix left the list");
}

/// The DNSSEC policy and the note reach the policy the pipeline runs.
///
/// The validation reads them where a query is sent, through `Policy::forward_for`. This test
/// asserts the values arrive rather than what validation does with them.
#[tokio::test]
async fn the_dnssec_policy_and_the_note_reach_the_running_policy() {
    let (router, _keep) = fake_router([198, 51, 100, 42]).await;
    let insecure = tadoru_core::Dnssec::parse("insecure")
        .and_then(|policy| policy.with_note(String::from("the vendor's chain is broken")))
        .expect("insecure takes a note");
    let service = forwarding_suffixes(
        zoned(),
        vec![tadoru_core::Forward::new(
            Name::from_text("broken.example").expect("a name"),
            tadoru_core::Forwarder::Plain(router),
            Vec::new(),
            insecure,
            true,
        )],
        Vec::new(),
    );

    let policy = service.inner.policy.load();
    let name = Name::from_text("www.broken.example").expect("a name");
    let (forward, _) = policy.forward_for(&name).expect("the suffix covers it");
    assert_eq!(forward.dnssec().as_str(), "insecure");
    assert_eq!(forward.note(), Some("the vendor's chain is broken"));

    // A name no suffix covers has no forward to read a policy from.
    let outside = Name::from_text("example.com").expect("a name");
    assert!(policy.forward_for(&outside).is_none());
}

/// The phase goal: a name this server does not hold is answered by asking
/// somebody who does.
#[tokio::test]
async fn a_name_we_do_not_hold_is_forwarded() {
    let upstream = fake_upstream([203, 0, 113, 7]).await;
    let query = query_for(b"\x07example\x03com\x00", RecordType::A);

    let (response, out) = answer_forwarding(&query, vec![upstream]).await;

    assert_eq!(response, Response::Answered);
    let message = Message::parse(&out).unwrap();
    assert_eq!(
        message.id, 0x1234,
        "the client's identifier, not the upstream's"
    );
    assert_eq!(message.rcode(), Rcode::NOERROR);
    assert_eq!(message.answers.len(), 1);
    assert_eq!(
        message.answers[0].rdata,
        RData::A([203, 0, 113, 7].into()),
        "the upstream's answer reached the client"
    );
    assert!(
        !message.flags.authoritative(),
        "repeating somebody else's answer is not authority"
    );
    assert!(
        message.flags.recursion_available(),
        "a forwarding server offers recursion and must say so"
    );
}

/// Without an upstream list there is nothing to forward to, so the server
/// must not claim recursion it cannot provide.
#[tokio::test]
async fn without_upstreams_nothing_is_forwarded() {
    let query = query_for(b"\x07example\x03com\x00", RecordType::A);
    let (_, out) = answer(&query, Transport::Udp).await;

    let message = Message::parse(&out).unwrap();
    assert_eq!(message.rcode(), Rcode::NXDOMAIN);
    assert!(!message.flags.recursion_available());
}

/// A name this server does hold is answered from its own data, not
/// forwarded, even when a forwarder is configured.
#[tokio::test]
async fn a_local_name_is_not_forwarded() {
    let upstream = fake_upstream([203, 0, 113, 7]).await;
    let query = query_for(b"\x07example\x04test\x00", RecordType::A);

    let (_, out) = answer_forwarding(&query, vec![upstream]).await;

    let message = Message::parse(&out).unwrap();
    assert!(message.flags.authoritative(), "this one is ours");
    assert_eq!(message.answers[0].rdata, RData::A([192, 168, 1, 1].into()));
}

/// RD clear asks for an answer from our own data only. Forwarding anyway
/// would recurse on behalf of a client that asked us not to.
#[tokio::test]
async fn a_query_that_forbids_recursion_is_refused_rather_than_forwarded() {
    let upstream = fake_upstream([203, 0, 113, 7]).await;
    let mut query = query_for(b"\x07example\x03com\x00", RecordType::A);
    query[2] &= !0x01; // clear RD

    let (_, out) = answer_forwarding(&query, vec![upstream]).await;

    let message = Message::parse(&out).unwrap();
    assert_eq!(message.rcode(), Rcode::REFUSED);
    assert!(message.answers.is_empty());
}

/// An upstream that never answers becomes SERVFAIL, not silence. Silence
/// would make the client wait out its own timeout for nothing.
#[tokio::test]
async fn a_dead_upstream_becomes_servfail() {
    // A bound socket that never replies.
    let socket = tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
    let dead = Upstream::udp([socket.local_addr().unwrap()]);
    let query = query_for(b"\x07example\x03com\x00", RecordType::A);

    let mut out = Vec::new();
    let service = service()
        .with_upstreams(vec![dead])
        .with_deadline(Duration::from_millis(300));
    let response = service
        .handle(&query, context(Transport::Udp), &mut out)
        .await;

    assert_eq!(response, Response::Answered);
    assert_eq!(Message::parse(&out).unwrap().rcode(), Rcode::SERVFAIL);
}

/// RFC 6891 section 6.1.3: an EDNS version this server does not implement
/// is answered with BADVERS. Forwarding it instead would ask an upstream a
/// question whose answer has no agreed way back to the client.
#[tokio::test]
async fn an_unsupported_edns_version_is_badvers_and_is_not_forwarded() {
    let upstream = fake_upstream([203, 0, 113, 9]).await;
    let query = query_with_edns_version(b"\x07example\x03com\x00", RecordType::A, 1);

    let (outcome, bytes) = answer_forwarding(&query, vec![upstream]).await;

    assert_eq!(outcome, Response::Answered);
    let reply = Message::parse(&bytes).unwrap();
    assert_eq!(reply.rcode(), Rcode::BADVERS);
    assert!(
        reply.answers.is_empty(),
        "the query was forwarded and the upstream's answer came back"
    );
    // The response says which version this server does implement.
    assert_eq!(reply.edns.as_ref().map(|edns| edns.version), Some(0));
}

/// A response this server cannot serialize becomes SERVFAIL, and that
/// SERVFAIL carries the same flags as any other answer.
///
/// The path is reached by a client that did not ask for EDNS and an
/// upstream that answered with an extended response code. The code needs an
/// OPT record to carry its upper bits, the response to this client has
/// none, so the write fails. The replacement has no such code and fits.
#[tokio::test]
async fn a_response_that_will_not_serialize_becomes_servfail() {
    let upstream = fake_upstream_with_code(Rcode::BADVERS).await;
    // No OPT record in the query, so there is none in the response either.
    let query = query_for(b"\x07example\x03com\x00", RecordType::A);

    let (outcome, out) = answer_forwarding(&query, vec![upstream]).await;

    assert_eq!(outcome, Response::Answered);
    let reply = Message::parse(&out).unwrap();
    assert_eq!(
        reply.rcode(),
        Rcode::SERVFAIL,
        "an extended code reached a client that cannot read one"
    );
    assert!(
        reply.flags.recursion_available(),
        "the failure reply dropped RA"
    );
}

/// The warning of a response that does not serialize keeps the target `pipeline`, which a
/// filter of the log and an operator read, wherever in the crate the write lives. Break: drop
/// `target: "pipeline"` from the warning in `finalized`, and the line reads `pipeline::steps`.
#[tokio::test]
async fn the_warning_of_a_response_that_does_not_serialize_has_the_target_pipeline() {
    let upstream = fake_upstream_with_code(Rcode::BADVERS).await;
    let query = query_for(b"\x07example\x03com\x00", RecordType::A);
    let (kept, guard) = crate::capture::logging(tracing::Level::WARN);
    let (outcome, _) = answer_forwarding(&query, vec![upstream]).await;
    drop(guard);
    assert_eq!(outcome, Response::Answered);
    let log = kept.text();
    assert!(
        log.contains("WARN pipeline: could not serialize a response"),
        "{log}"
    );
}

/// The point of the cache: the same question is not asked upstream twice.
#[tokio::test]
async fn a_second_query_is_answered_from_the_cache() {
    let (upstream, asked) = counting_upstream([203, 0, 113, 20]).await;
    let query = query_for(b"\x07example\x03com\x00", RecordType::A);

    let (first, second) = answer_twice(&query, vec![upstream]).await;

    for bytes in [&first, &second] {
        let reply = Message::parse(bytes).unwrap();
        assert_eq!(reply.rcode(), Rcode::NOERROR);
        assert_eq!(reply.answers.len(), 1);
        assert_eq!(reply.answers[0].rdata, RData::A([203, 0, 113, 20].into()));
    }
    assert_eq!(
        asked.load(Ordering::Relaxed),
        1,
        "the upstream was asked twice"
    );
}

/// A name whose answer is an alias must be answered from the cache too.
/// Both halves are stored under their own names, so a lookup that asked
/// only for the type at the queried name would miss every aliased name,
/// which is most of the popular internet.
#[tokio::test]
async fn an_aliased_name_is_answered_from_the_cache() {
    let (upstream, asked) =
        aliasing_upstream(b"\x03cdn\x05other\x03com\x00", [203, 0, 113, 40]).await;
    let query = query_for(b"\x03www\x07example\x03com\x00", RecordType::A);

    let (first, second) = answer_twice(&query, vec![upstream]).await;

    for bytes in [&first, &second] {
        let reply = Message::parse(bytes).unwrap();
        assert_eq!(reply.answers.len(), 2, "the chain lost a link");
        assert_eq!(reply.answers[0].record_type(), RecordType::CNAME);
        assert_eq!(reply.answers[1].rdata, RData::A([203, 0, 113, 40].into()));
    }
    assert_eq!(
        asked.load(Ordering::Relaxed),
        1,
        "an aliased name was fetched twice"
    );
}

/// A name that does not exist is an answer, and asking again must not go
/// back out on the wire. A network generates a surprising amount of traffic
/// for names that do not exist.
#[tokio::test]
async fn an_nxdomain_is_answered_from_the_cache() {
    let (upstream, asked) = denying_upstream(Rcode::NXDOMAIN).await;
    let query = query_for(b"\x07missing\x03com\x00", RecordType::A);

    let (first, second) = answer_twice(&query, vec![upstream]).await;

    for bytes in [&first, &second] {
        let reply = Message::parse(bytes).unwrap();
        assert_eq!(reply.rcode(), Rcode::NXDOMAIN);
        assert_eq!(
            reply.authorities.len(),
            1,
            "RFC 2308 section 6 wants the SOA with a cached denial"
        );
    }
    assert_eq!(asked.load(Ordering::Relaxed), 1, "the denial was not kept");
}

/// An NXDOMAIN denies every type at the name, so a question about another
/// type is answered from the same entry.
#[tokio::test]
async fn a_cached_nxdomain_answers_another_type() {
    let (upstream, asked) = denying_upstream(Rcode::NXDOMAIN).await;
    let service = service().with_upstreams(vec![upstream]);
    let mut out = Vec::new();

    let addresses = query_for(b"\x07missing\x03com\x00", RecordType::A);
    service
        .handle(&addresses, context(Transport::Udp), &mut out)
        .await;
    out.clear();
    let mail = query_for(b"\x07missing\x03com\x00", RecordType::MX);
    service
        .handle(&mail, context(Transport::Udp), &mut out)
        .await;

    let reply = Message::parse(&out).unwrap();
    assert_eq!(reply.rcode(), Rcode::NXDOMAIN);
    assert_eq!(asked.load(Ordering::Relaxed), 1, "one denial, every type");
}

/// A NODATA denies one type and says nothing about the others, so a
/// question about another type still goes upstream.
#[tokio::test]
async fn a_cached_nodata_denies_one_type_only() {
    let (upstream, asked) = denying_upstream(Rcode::NOERROR).await;
    let service = service().with_upstreams(vec![upstream]);
    let mut out = Vec::new();

    let six = query_for(b"\x07example\x03com\x00", RecordType::AAAA);
    service
        .handle(&six, context(Transport::Udp), &mut out)
        .await;
    out.clear();
    service
        .handle(&six, context(Transport::Udp), &mut out)
        .await;
    let reply = Message::parse(&out).unwrap();
    assert_eq!(reply.rcode(), Rcode::NOERROR);
    assert!(reply.answers.is_empty());
    assert_eq!(asked.load(Ordering::Relaxed), 1, "the NODATA was not kept");

    out.clear();
    let four = query_for(b"\x07example\x03com\x00", RecordType::A);
    service
        .handle(&four, context(Transport::Udp), &mut out)
        .await;
    assert_eq!(
        asked.load(Ordering::Relaxed),
        2,
        "a NODATA for one type answered a question about another"
    );
}

/// RFC 9520 section 3.2: a resolver must cache a resolution failure and
/// suppress the queries that would repeat it. Without that, an upstream
/// outage is a flood this server aims at itself: every client retries,
/// every retry is an upstream query with its own timeout, and the queue
/// grows until the sockets run out.
#[tokio::test]
async fn a_resolution_failure_is_remembered() {
    // An upstream that refuses everything. No answer is obtained, which is
    // a resolution failure whether it arrives as a response code or as
    // silence, and this arrives quickly.
    let (upstream, asked) = denying_upstream(Rcode::SERVFAIL).await;
    let query = query_for(b"\x07example\x03com\x00", RecordType::A);

    let (first, second) = answer_twice(&query, vec![upstream]).await;

    for bytes in [&first, &second] {
        assert_eq!(Message::parse(bytes).unwrap().rcode(), Rcode::SERVFAIL);
    }
    // Three attempts for the first query, which is the retry policy, and
    // none at all for the second.
    assert!(
        asked.load(Ordering::Relaxed) <= 3,
        "the failure was asked again: {} attempts",
        asked.load(Ordering::Relaxed)
    );
}

/// The retry policy that came with the forwarding is the one spent.
///
/// Counted against an upstream that refuses everything, so the number of
/// attempts is the policy made visible. Reading the field back would pass
/// if `with_forwarding` threw the policy away and used the default.
#[tokio::test]
async fn the_configured_retry_policy_is_the_one_spent() {
    use resolver::{RetryPolicy, UpstreamClient};

    let attempts = |max_retries| async move {
        let (upstream, asked) = denying_upstream(Rcode::SERVFAIL).await;
        let service = service().with_forwarding(Forwarding {
            upstreams: vec![upstream],
            resolution: Resolution::new(
                UpstreamClient::new(),
                RetryPolicy {
                    max_retries,
                    ..RetryPolicy::default()
                },
            ),
            latency_alpha: 20,
            concurrency: Concurrency::One,
            routes: tadoru_core::Routes::direct(),
        });
        let query = query_for(b"\x07example\x03com\x00", RecordType::A);
        let mut out = Vec::new();
        service
            .handle(&query, context(Transport::Udp), &mut out)
            .await;
        asked.load(Ordering::Relaxed)
    };

    // No retries is one attempt. The default policy allows two more.
    assert_eq!(attempts(0).await, 1, "a retry was spent that was refused");
    assert!(
        attempts(2).await > 1,
        "the configured retries were not spent"
    );
}

/// The configured lifetime is the lifetime a remembered failure gets.
///
/// One second, then a wait past it, then the upstream is asked again. The
/// default is sixty seconds, so this fails if the constant is still in use.
/// It costs a real second, which is why there is one of these and not one
/// per setting.
#[tokio::test]
async fn the_configured_failure_lifetime_is_the_one_used() {
    let (upstream, asked) = denying_upstream(Rcode::SERVFAIL).await;
    let query = query_for(b"\x07example\x03com\x00", RecordType::A);

    let one_second = Ttl::new(1).expect("1 is a TTL");
    let service = service()
        .with_upstreams(vec![upstream])
        .with_failure_ttl(one_second);

    let mut out = Vec::new();
    service
        .handle(&query, context(Transport::Udp), &mut out)
        .await;
    let after_first = asked.load(Ordering::Relaxed);

    // Inside the lifetime: remembered, so nothing is asked.
    let mut out = Vec::new();
    service
        .handle(&query, context(Transport::Udp), &mut out)
        .await;
    assert_eq!(
        asked.load(Ordering::Relaxed),
        after_first,
        "the failure was not remembered at all"
    );

    // Past it: forgotten, so the upstream is asked again. Sixty seconds,
    // the default, would leave this equal.
    tokio::time::sleep(Duration::from_millis(1100)).await;
    let mut out = Vec::new();
    service
        .handle(&query, context(Transport::Udp), &mut out)
        .await;
    assert!(
        asked.load(Ordering::Relaxed) > after_first,
        "the failure outlived the one second it was given"
    );
}

/// The cache the service answers from is the one it was given, so the
/// binary can report the size of the cache that is actually serving.
#[test]
fn the_cache_given_is_the_cache_used() {
    let mine = Arc::new(Cache::new(
        TtlLimits::default(),
        cache::StaleLimits::OFF,
        1 << 20,
    ));
    let service = service().with_cache(mine.clone());
    assert!(
        Arc::ptr_eq(service.cache(), &mine),
        "the service built its own cache instead"
    );
}

/// A generation that changed the upstream list changes where the next query
/// goes, without a restart.
#[tokio::test]
async fn a_reload_changes_where_the_next_query_goes() {
    let (first, asked_first) = counting_upstream([192, 0, 2, 1]).await;
    let (second, asked_second) = counting_upstream([192, 0, 2, 2]).await;

    let service = service().with_upstreams(vec![first]);
    let mut out = Vec::new();
    service
        .handle(
            &query_for(b"\x03one\x07example\x03com\x00", RecordType::A),
            context(Transport::Udp),
            &mut out,
        )
        .await;
    assert_eq!(asked_first.load(Ordering::Relaxed), 1);

    service.reload(
        Revision::new(2),
        Settings {
            forwarding: Forwarding::to(vec![second]),
            ..settings()
        },
    );

    // A different name, so the cache cannot answer it and the question has
    // to go somewhere.
    let mut out = Vec::new();
    service
        .handle(
            &query_for(b"\x03two\x07example\x03com\x00", RecordType::A),
            context(Transport::Udp),
            &mut out,
        )
        .await;

    assert_eq!(asked_second.load(Ordering::Relaxed), 1, "the new upstream");
    assert_eq!(
        asked_first.load(Ordering::Relaxed),
        1,
        "the old upstream was asked after it was replaced"
    );
    assert_eq!(service.revision(), 2);
}

/// The cache survives a reload, which is the whole point of hot reload.
#[tokio::test]
async fn the_cache_survives_a_reload() {
    let (upstream, asked) = counting_upstream([192, 0, 2, 1]).await;
    let service = service().with_upstreams(vec![upstream]);
    let question = query_for(b"\x04kept\x07example\x03com\x00", RecordType::A);

    let mut out = Vec::new();
    service
        .handle(&question, context(Transport::Udp), &mut out)
        .await;
    assert_eq!(asked.load(Ordering::Relaxed), 1);

    // A new generation that changes a setting the answer does not depend on.
    let mut settings = service.settings();
    settings.deadline = Duration::from_secs(3);
    service.reload(Revision::new(2), settings);

    let mut again = Vec::new();
    service
        .handle(&question, context(Transport::Udp), &mut again)
        .await;
    assert_eq!(
        asked.load(Ordering::Relaxed),
        1,
        "the reload emptied the cache, so the question went upstream again"
    );

    // The same answer, from the cache. Not the same bytes: a cached answer
    // is served with the time it has left rather than the time it arrived
    // with (RFC 2181 section 8), so the TTL is one second shorter or less.
    let first = Message::parse(&out).unwrap();
    let second = Message::parse(&again).unwrap();
    assert_eq!(second.answers[0].rdata, first.answers[0].rdata);
    assert!(second.answers[0].ttl <= first.answers[0].ttl);
}

/// A reload that leaves the upstreams alone keeps what has been measured
/// about them.
///
/// Latency is measured, not configured. Rebuilding it because a retry count
/// changed would send the next queries to whichever upstream comes first in
/// the list instead of to the one answering fastest.
///
/// The upstream **timeout** is the exception, and it is why this test
/// changes two things separately. A sample of an upstream that did not answer
/// is the timeout itself, so averages taken under one timeout say something
/// different from averages taken under another. Found by review.
#[tokio::test]
async fn a_reload_keeps_the_latency_history_unless_it_stops_being_comparable() {
    let (upstream, _) = counting_upstream([192, 0, 2, 1]).await;
    let service = service().with_upstreams(vec![upstream.clone()]);

    // A real sample, so what is kept or dropped is a measurement rather than
    // an empty table.
    let mut out = Vec::new();
    service
        .handle(
            &query_for(b"\x07sampled\x03com\x00", RecordType::A),
            context(Transport::Udp),
            &mut out,
        )
        .await;
    let before = service
        .inner
        .policy
        .load()
        .forwarder
        .clone()
        .expect("forwarding");
    let measured = before
        .health
        .smoothed(0)
        .expect("a sample was taken, or this test proves nothing");

    // A retry count is not what latency was measured against.
    let mut settings = service.settings();
    settings.forwarding.resolution = Resolution::new(
        resolver::UpstreamClient::new().with_timeout(before.resolution.upstream_timeout()),
        resolver::RetryPolicy {
            max_retries: 7,
            ..resolver::RetryPolicy::default()
        },
    );
    service.reload(Revision::new(2), settings);
    let kept = service
        .inner
        .policy
        .load()
        .forwarder
        .clone()
        .expect("forwarding");
    assert!(
        Arc::ptr_eq(&before.health, &kept.health),
        "a changed retry count threw away what had been measured"
    );
    assert_eq!(kept.health.smoothed(0), Some(measured));

    // The deadline is: a suspicion and a rest count only the attempts that had their whole
    // timeout, which the deadline decides. Break: leave it out of the check, and the health
    // is kept.
    let mut settings = service.settings();
    settings.forwarding.resolution = Resolution::new(
        resolver::UpstreamClient::new().with_timeout(before.resolution.upstream_timeout()),
        resolver::RetryPolicy {
            deadline: Duration::from_secs(4),
            ..resolver::RetryPolicy::default()
        },
    );
    service.reload(Revision::new(2), settings);
    let other = service
        .inner
        .policy
        .load()
        .forwarder
        .clone()
        .expect("forwarding");
    assert!(
        !Arc::ptr_eq(&kept.health, &other.health),
        "rests learned under another deadline were kept"
    );
    let kept = other;

    // The timeout is. A sample of a silent upstream is the timeout, so the
    // old averages stop being comparable with the new ones.
    let mut settings = service.settings();
    settings.forwarding.resolution = Resolution::new(
        resolver::UpstreamClient::new().with_timeout(Duration::from_secs(5)),
        resolver::RetryPolicy::default(),
    );
    service.reload(Revision::new(3), settings);
    let fresh = service
        .inner
        .policy
        .load()
        .forwarder
        .clone()
        .expect("forwarding");
    assert!(
        !Arc::ptr_eq(&kept.health, &fresh.health),
        "measurements taken against another timeout were kept"
    );

    // A changed list is a different set of upstreams, so what was measured
    // about the old ones says nothing about the new ones.
    let (other, _) = counting_upstream([192, 0, 2, 2]).await;
    let mut settings = service.settings();
    settings.forwarding = Forwarding::to(vec![upstream, other]);
    service.reload(Revision::new(4), settings);
    let changed = service
        .inner
        .policy
        .load()
        .forwarder
        .clone()
        .expect("forwarding");
    assert!(
        !Arc::ptr_eq(&fresh.health, &changed.health),
        "a new upstream inherited a history that was not about it"
    );
}

/// A query already in flight finishes under the configuration it started
/// with, whatever is published while it waits.
#[tokio::test]
async fn a_query_in_flight_finishes_on_the_settings_it_started_with() {
    let (slow, asked_slow) = slow_upstream(Duration::from_millis(300), [192, 0, 2, 1]).await;
    let (fast, asked_fast) = counting_upstream([192, 0, 2, 2]).await;

    let service = service().with_upstreams(vec![slow]);
    let question = query_for(b"\x08inflight\x07example\x03com\x00", RecordType::A);

    let answering = {
        let service = service.clone();
        tokio::spawn(async move {
            let mut out = Vec::new();
            service
                .handle(&question, context(Transport::Udp), &mut out)
                .await;
            out
        })
    };

    // Long enough for the query to have reached the slow upstream, and well
    // short of its answer.
    tokio::time::sleep(Duration::from_millis(50)).await;
    service.reload(
        Revision::new(2),
        Settings {
            forwarding: Forwarding::to(vec![fast]),
            ..settings()
        },
    );

    let out = answering.await.unwrap();
    let answer = Message::parse(&out).unwrap();
    assert_eq!(answer.rcode(), Rcode::NOERROR);
    assert_eq!(
        asked_slow.load(Ordering::Relaxed),
        1,
        "the query did not reach the upstream it started against"
    );
    assert_eq!(
        asked_fast.load(Ordering::Relaxed),
        0,
        "a query in flight was moved onto the new upstream"
    );
}

/// Queries and reloads at the same time. Every answer is a whole answer.
///
/// What this is looking for is a torn read: a query that took the deadline
/// from one generation and the forwarder from another. The policy is one
/// pointer for exactly that reason, and a test that only reloaded between
/// queries could not tell the difference.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn queries_and_reloads_at_once_answer_completely() {
    let (upstream, _) = counting_upstream([192, 0, 2, 1]).await;
    let service = service().with_upstreams(vec![upstream.clone()]);

    // Both sides wait here, so the reloads certainly overlap the queries.
    // Without it the queries can all finish before the first reload, and the
    // test then proves that reloading an idle server is safe.
    let start = Arc::new(tokio::sync::Barrier::new(41));

    let reloading = {
        let service = service.clone();
        let upstream = upstream.clone();
        let start = Arc::clone(&start);
        tokio::spawn(async move {
            start.wait().await;
            for revision in 2..60 {
                let mut settings = service.settings();
                // Alternate between two lists, so the forwarder is rebuilt
                // half the time and kept the other half.
                settings.forwarding = if revision % 2 == 0 {
                    Forwarding::to(vec![upstream.clone()])
                } else {
                    Forwarding::to(Vec::new())
                };
                settings.deadline = Duration::from_millis(500 + revision);
                service.reload(Revision::new(revision), settings);
                tokio::task::yield_now().await;
            }
        })
    };

    let mut asking = tokio::task::JoinSet::new();
    for n in 0..40u8 {
        let service = service.clone();
        let start = Arc::clone(&start);
        asking.spawn(async move {
            start.wait().await;
            // Built as wire bytes: one length byte per label. A distinct
            // name per task, so no two of them share a cache entry.
            let label = format!("load{n:03}");
            let mut wire = vec![u8::try_from(label.len()).unwrap()];
            wire.extend_from_slice(label.as_bytes());
            wire.extend_from_slice(b"\x07example\x03com\x00");
            let mut out = Vec::new();
            let response = service
                .handle(
                    &query_for(&wire, RecordType::A),
                    context(Transport::Udp),
                    &mut out,
                )
                .await;
            (response, out)
        });
    }

    reloading.await.unwrap();
    while let Some(answered) = asking.join_next().await {
        let (response, out) = answered.unwrap();
        assert_eq!(response, Response::Answered, "a query was refused");
        let message = Message::parse(&out).expect("every answer is a whole message");
        assert_eq!(message.questions.len(), 1);
    }
}

/// An empty list is no forwarding, whatever policy came with it.
#[test]
fn forwarding_to_nowhere_is_not_forwarding() {
    let empty = Forwarding::to(Vec::new());
    let service = service().with_forwarding(empty);
    assert!(service.inner.policy.load().forwarder.is_none());
}

/// The other way a resolution fails: the resolver itself reports an error
/// rather than an upstream answering. An unsupported protocol gets there
/// without waiting for a timeout.
#[tokio::test]
async fn a_resolver_error_is_remembered_too() {
    let unreachable = Upstream::tls(
        rustls::pki_types::ServerName::try_from("dns.example.test").unwrap(),
        ["127.0.0.1:853".parse().unwrap()],
    );
    let query = query_for(b"\x07example\x03com\x00", RecordType::A);
    let service = service().with_upstreams(vec![unreachable]);

    let mut out = Vec::new();
    service
        .handle(&query, context(Transport::Udp), &mut out)
        .await;
    assert_eq!(Message::parse(&out).unwrap().rcode(), Rcode::SERVFAIL);

    // The failure is remembered, so the second query is answered from the
    // cache. With no upstream that works there is no observable difference
    // in the reply, so the cache is asked directly.
    let key = tadoru_core::CacheKey::new(
        Name::parse(b"\x07example\x03com\x00", 0)
            .unwrap()
            .0
            .into_owned(),
        Class::IN,
        service.cache_generation(),
    );
    assert!(
        service
            .cache()
            .get(&key, RecordType::A, Instant::now())
            .is_some(),
        "a resolver error was not remembered"
    );
}

/// A failure is remembered for the question that failed, not for the name.
/// Another type at that name is a different question, and nothing has been
/// learned about it.
#[tokio::test]
async fn a_remembered_failure_covers_one_question_only() {
    let (upstream, asked) = denying_upstream(Rcode::SERVFAIL).await;
    let service = service().with_upstreams(vec![upstream]);

    let mut out = Vec::new();
    let addresses = query_for(b"\x07example\x03com\x00", RecordType::A);
    service
        .handle(&addresses, context(Transport::Udp), &mut out)
        .await;
    let after_first = asked.load(Ordering::Relaxed);

    out.clear();
    let mail = query_for(b"\x07example\x03com\x00", RecordType::MX);
    service
        .handle(&mail, context(Transport::Udp), &mut out)
        .await;

    assert!(
        asked.load(Ordering::Relaxed) > after_first,
        "a failure for one type answered a question about another"
    );
}

/// A remembered failure answers until it expires, and a new upstream list
/// is not "until it expires".
///
/// The suppression RFC 9520 asks for is about asking the same upstreams the
/// same question again. An operator who changes the upstream list has
/// changed what the question is asked of, so the failure recorded against
/// the old list says nothing about the new one. It is left where it is and
/// stops being found, because the list is part of the cache key.
///
/// The first version of this test asserted the opposite, from a phase where
/// the list could not change while the server ran. Review found that a
/// failure cached against a dead upstream then suppressed every query after
/// a working one replaced it.
#[tokio::test]
async fn a_new_upstream_list_is_not_covered_by_the_old_ones_failure() {
    let (refusing, _) = denying_upstream(Rcode::SERVFAIL).await;
    let query = query_for(b"\x07example\x03com\x00", RecordType::A);

    let service = service().with_upstreams(vec![refusing]);
    let mut out = Vec::new();
    service
        .handle(&query, context(Transport::Udp), &mut out)
        .await;
    assert_eq!(Message::parse(&out).unwrap().rcode(), Rcode::SERVFAIL);

    // The same cache, now with an upstream that answers.
    let (working, asked) = counting_upstream([203, 0, 113, 50]).await;
    let mut settings = service.settings();
    settings.forwarding = Forwarding::to(vec![working]);
    service.reload(Revision::new(2), settings);
    out.clear();
    service
        .handle(&query, context(Transport::Udp), &mut out)
        .await;

    assert_eq!(
        Message::parse(&out).unwrap().rcode(),
        Rcode::NOERROR,
        "the failure of the upstreams that were replaced was still served"
    );
    assert_eq!(
        asked.load(Ordering::Relaxed),
        1,
        "the new upstream was not asked"
    );
}

/// The saving that coalescing exists for. Fifty clients asking one question in
/// one moment produce fifty cache misses, and without coalescing that is
/// fifty upstream queries.
#[tokio::test]
async fn identical_questions_at_once_cost_one_upstream_query() {
    let (upstream, asked) = slow_upstream(Duration::from_millis(80), [203, 0, 113, 60]).await;
    let service = Arc::new(service().with_upstreams(vec![upstream]));
    let query = query_for(b"\x07example\x03com\x00", RecordType::A);

    let mut clients = tokio::task::JoinSet::new();
    for _ in 0..50 {
        let service = Arc::clone(&service);
        let query = query.clone();
        clients.spawn(async move {
            let mut out = Vec::new();
            service
                .handle(&query, context(Transport::Udp), &mut out)
                .await;
            out
        });
    }

    let mut answered = 0;
    while let Some(out) = clients.join_next().await {
        let out = out.unwrap();
        let reply = Message::parse(&out).unwrap();
        assert_eq!(reply.rcode(), Rcode::NOERROR);
        assert_eq!(reply.answers[0].rdata, RData::A([203, 0, 113, 60].into()));
        answered += 1;
    }

    assert_eq!(answered, 50, "every client must get an answer");
    assert_eq!(
        asked.load(Ordering::Relaxed),
        1,
        "fifty clients cost {} upstream queries",
        asked.load(Ordering::Relaxed)
    );
}

/// Fifty **different** questions are fifty queries. Without this, a bug
/// that coalesces everything into one answer passes the test above.
#[tokio::test]
async fn different_questions_do_not_coalesce() {
    let (upstream, asked) = slow_upstream(Duration::from_millis(20), [203, 0, 113, 61]).await;
    let service = Arc::new(service().with_upstreams(vec![upstream]));

    let mut clients = tokio::task::JoinSet::new();
    for n in 0..50u8 {
        let service = Arc::clone(&service);
        clients.spawn(async move {
            let label = format!("host{n}");
            let mut wire = vec![u8::try_from(label.len()).unwrap()];
            wire.extend_from_slice(label.as_bytes());
            wire.extend_from_slice(b"\x03com\x00");
            let mut out = Vec::new();
            service
                .handle(
                    &query_for(&wire, RecordType::A),
                    context(Transport::Udp),
                    &mut out,
                )
                .await;
            out
        });
    }
    while clients.join_next().await.is_some() {}

    assert_eq!(
        asked.load(Ordering::Relaxed),
        50,
        "fifty different questions became fewer queries"
    );
}

/// A failure is shared like an answer. The alternative is the herd retrying
/// together the moment the leader gives up.
#[tokio::test]
async fn a_failure_is_shared_with_every_waiter() {
    let (upstream, asked) = denying_upstream(Rcode::SERVFAIL).await;
    let service = Arc::new(service().with_upstreams(vec![upstream]));
    let query = query_for(b"\x07example\x03com\x00", RecordType::A);

    let mut clients = tokio::task::JoinSet::new();
    for _ in 0..20 {
        let service = Arc::clone(&service);
        let query = query.clone();
        clients.spawn(async move {
            let mut out = Vec::new();
            service
                .handle(&query, context(Transport::Udp), &mut out)
                .await;
            out
        });
    }

    let mut refused = 0;
    while let Some(out) = clients.join_next().await {
        let out = out.unwrap();
        assert_eq!(Message::parse(&out).unwrap().rcode(), Rcode::SERVFAIL);
        refused += 1;
    }
    assert_eq!(refused, 20);
    // Three attempts is the retry policy for one resolution. Twenty clients
    // retrying together would be sixty.
    assert!(
        asked.load(Ordering::Relaxed) <= 3,
        "the herd retried together: {} attempts",
        asked.load(Ordering::Relaxed)
    );
}

/// A client that goes away does not cancel the query. The answer is worth
/// having for the cache even when the client that asked has gone.
#[tokio::test]
async fn a_client_leaving_does_not_cancel_the_query() {
    let (upstream, asked) = slow_upstream(Duration::from_millis(60), [203, 0, 113, 62]).await;
    let service = Arc::new(service().with_upstreams(vec![upstream]));
    let query = query_for(b"\x07example\x03com\x00", RecordType::A);

    // One client asks and then gives up before the answer arrives.
    let leaving = {
        let service = Arc::clone(&service);
        let query = query.clone();
        tokio::spawn(async move {
            let mut out = Vec::new();
            service
                .handle(&query, context(Transport::Udp), &mut out)
                .await;
        })
    };
    tokio::time::sleep(Duration::from_millis(20)).await;
    leaving.abort();

    // The answer still reaches the cache, so a later client pays nothing.
    tokio::time::sleep(Duration::from_millis(120)).await;
    let mut out = Vec::new();
    service
        .handle(&query, context(Transport::Udp), &mut out)
        .await;
    let reply = Message::parse(&out).unwrap();
    assert_eq!(reply.answers[0].rdata, RData::A([203, 0, 113, 62].into()));
    assert_eq!(
        asked.load(Ordering::Relaxed),
        1,
        "the abandoned query was asked again"
    );
}

/// A cached answer is served even while a query for the same question is
/// in flight. Joining the query instead would make a client wait for an
/// upstream although the answer was already to hand.
#[tokio::test]
async fn a_cached_answer_beats_a_query_in_flight() {
    let (upstream, _) = slow_upstream(Duration::from_secs(2), [203, 0, 113, 63]).await;
    let service = Arc::new(service().with_upstreams(vec![upstream]));
    let query = query_for(b"\x07example\x03com\x00", RecordType::A);

    // One client asks, and its query is in flight for two seconds.
    let leading = {
        let service = Arc::clone(&service);
        let query = query.clone();
        tokio::spawn(async move {
            let mut out = Vec::new();
            service
                .handle(&query, context(Transport::Udp), &mut out)
                .await;
        })
    };
    tokio::time::sleep(Duration::from_millis(50)).await;

    // The answer arrives in the cache by another route, which is what the
    // leader itself does just before it sends.
    let owner = Name::parse(b"\x07example\x03com\x00", 0)
        .unwrap()
        .0
        .into_owned();
    let set = tadoru_core::RecordSet::new(vec![Record {
        name: owner,
        class: Class::IN,
        ttl: Ttl::new(300).unwrap(),
        rdata: RData::A([198, 51, 100, 7].into()),
    }])
    .unwrap();
    service.cache().insert(
        service.cache_generation(),
        set,
        tadoru_core::Kept::UNCHECKED,
        Instant::now(),
    );

    // A second client joins the question in flight and must not wait.
    let started = Instant::now();
    let mut out = Vec::new();
    service
        .handle(&query, context(Transport::Udp), &mut out)
        .await;

    assert!(
        started.elapsed() < Duration::from_millis(500),
        "the waiter waited {:?} for a query whose answer was cached",
        started.elapsed()
    );
    let reply = Message::parse(&out).unwrap();
    assert_eq!(reply.answers[0].rdata, RData::A([198, 51, 100, 7].into()));
    leading.abort();
}

/// A query that goes past the cache is still coalesced. What separates it
/// is what it may store, not who may share it: two clients asking the same
/// question with the same DNSSEC bits want the same answer.
#[tokio::test]
async fn queries_that_bypass_the_cache_are_still_coalesced() {
    let (upstream, asked) = slow_upstream(Duration::from_millis(80), [203, 0, 113, 64]).await;
    let service = Arc::new(service().with_upstreams(vec![upstream]));
    let query = query_with_dnssec(b"\x07example\x03com\x00", RecordType::A);

    let mut clients = tokio::task::JoinSet::new();
    for _ in 0..20 {
        let service = Arc::clone(&service);
        let query = query.clone();
        clients.spawn(async move {
            let mut out = Vec::new();
            service
                .handle(&query, context(Transport::Udp), &mut out)
                .await;
            out
        });
    }
    let mut answered = 0;
    while let Some(out) = clients.join_next().await {
        let out = out.unwrap();
        assert_eq!(Message::parse(&out).unwrap().rcode(), Rcode::NOERROR);
        answered += 1;
    }

    assert_eq!(answered, 20);
    assert_eq!(
        asked.load(Ordering::Relaxed),
        1,
        "twenty DNSSEC queries cost {} upstream queries",
        asked.load(Ordering::Relaxed)
    );
}

/// And such an answer is still not remembered. Sharing it with the clients
/// who asked the same way is not the same as storing it for the clients who
/// did not.
#[tokio::test]
async fn a_coalesced_bypass_answer_is_not_stored() {
    let (upstream, asked) = counting_upstream([203, 0, 113, 65]).await;
    let service = service().with_upstreams(vec![upstream]);
    let mut out = Vec::new();

    let signed = query_with_dnssec(b"\x07example\x03com\x00", RecordType::A);
    service
        .handle(&signed, context(Transport::Udp), &mut out)
        .await;

    out.clear();
    let plain = query_for(b"\x07example\x03com\x00", RecordType::A);
    service
        .handle(&plain, context(Transport::Udp), &mut out)
        .await;

    assert_eq!(
        asked.load(Ordering::Relaxed),
        2,
        "an answer fetched for a DNSSEC query was served to a plain one"
    );
}

/// Ask `query` twice. The first leads, and the second arrives at the moment its leader has
/// sent the answer and not yet left, which the hook of `resolver::InFlight` holds open: the
/// leader's task waits in it, on a thread of its own, until the second query has its answer.
/// It returns once the leader has left, so a query the caller asks next leads a new flight.
#[cfg(debug_assertions)]
async fn ask_at_the_send(
    service: &Arc<DnsService>,
    query: &[u8],
) -> (Message<'static>, Message<'static>) {
    let flights = Arc::clone(&service.inner.policy.load().asking);
    let (sent, at_the_send) = tokio::sync::oneshot::channel();
    let (release, held) = std::sync::mpsc::channel::<()>();
    flights.after_send(move || {
        let _ = sent.send(());
        // Off the worker, so the runtime still drives its timers and sockets while the leader
        // waits. A test that panics drops `release`, which lets this go as well.
        tokio::task::block_in_place(|| {
            let _ = held.recv();
        });
    });
    let mut leading = {
        let service = Arc::clone(service);
        let query = query.to_vec();
        tokio::spawn(async move {
            let mut out = Vec::new();
            service
                .handle(&query, context(Transport::Udp), &mut out)
                .await;
            out
        })
    };
    // The send, or the end of the first query. A first query that ends or panics before its
    // leader sends fails here at once, rather than waiting for a hook that never runs. The
    // first query also ends once it reads the answer from the channel that the leader filled,
    // in two orders. Most often the hook says it sent, `block_in_place` hands the first query
    // to another thread, that query ends, and both are ready when this looks: an unbiased
    // select took the end half of the time, and `biased` takes the send first. More rarely the
    // first query ends before the hook runs. Its flight is still in the map then, because the
    // leader leaves after the hook. So an end with the flight there waits on for the send, and
    // an end with no flight left fails.
    let mut at_the_send = at_the_send;
    let mut ended_first = None;
    let sent = tokio::time::timeout(Duration::from_secs(5), async {
        tokio::select! {
            biased;
            sent = &mut at_the_send => return sent.is_ok(),
            ended = &mut leading => ended_first = Some(ended),
        }
        loop {
            tokio::select! {
                biased;
                sent = &mut at_the_send => return sent.is_ok(),
                () = tokio::task::yield_now() => {
                    if flights.is_empty() {
                        panic!(
                            "the first query ended before its leader sent: {:?}",
                            ended_first.as_ref().map(|ended| ended
                                .as_ref()
                                .map(|out| Message::parse(out).map(|reply| reply.rcode())))
                        );
                    }
                }
            }
        }
    })
    .await;
    assert_eq!(
        sent,
        Ok(true),
        "the leader sent nothing within five seconds"
    );
    // A second inside the deadline of the pipeline, so a waiter that never hears fails here
    // and not on the SERVFAIL of that deadline.
    let mut late = Vec::new();
    let joined = tokio::time::timeout(
        Duration::from_secs(1),
        service.handle(query, context(Transport::Udp), &mut late),
    )
    .await;
    let _ = release.send(());
    assert!(
        joined.is_ok(),
        "the second query waited for an answer already sent"
    );
    let first = match ended_first {
        Some(ended) => ended.unwrap(),
        None => leading.await.unwrap(),
    };
    // The first client has its answer, and the leader may not have left yet: it leaves after
    // the hook returns, on its own task. A query asked now could still join the flight and
    // read the answer it kept, which is the very thing the caller means to rule out. So wait
    // for the flight to empty, and yield rather than sleep so the leader's task can run.
    tokio::time::timeout(Duration::from_secs(5), async {
        while !flights.is_empty() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the leader did not leave within five seconds");
    (
        Message::parse(&first).unwrap().into_owned(),
        Message::parse(&late).unwrap().into_owned(),
    )
}

/// The helper above fails at once where the first query ends before its leader sends. A panic
/// in the leader's task does that, and so does an answer that never reaches the flight. The
/// helper otherwise waited for a hook that never runs.
#[cfg(debug_assertions)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[should_panic(expected = "the first query ended before its leader sent")]
async fn a_first_query_that_ends_before_its_send_fails_at_once() {
    let (upstream, _) = counting_upstream([203, 0, 113, 68]).await;
    let service = Arc::new(service().with_upstreams(vec![upstream]));
    // EDNS version 1 is answered BADVERS before any resolution starts.
    let query = query_with_edns_version(b"\x07example\x03com\x00", RecordType::A, 1);
    let _ = ask_at_the_send(&service, &query).await;
}

/// A query with DO and no validator reads no cache, so the flight is the one thing that can
/// answer it. One that joins after the leader sent its answer and before the leader left gets
/// that answer. It got SERVFAIL while the flight sent on a broadcast channel, which a waiter
/// that subscribed after the send never heard.
#[cfg(debug_assertions)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_dnssec_query_that_joins_after_the_send_gets_the_answer() {
    let (upstream, asked) = counting_upstream([203, 0, 113, 66]).await;
    let service = Arc::new(service().with_upstreams(vec![upstream]));
    let query = query_with_dnssec(b"\x07example\x03com\x00", RecordType::A);

    let (first, late) = ask_at_the_send(&service, &query).await;

    for reply in [&first, &late] {
        assert_eq!(reply.rcode(), Rcode::NOERROR);
        assert_eq!(reply.answers[0].rdata, RData::A([203, 0, 113, 66].into()));
    }
    assert_eq!(
        asked.load(Ordering::Relaxed),
        1,
        "the late query asked again"
    );
    // Nothing was stored for it, so the cache could not have answered the late one.
    answer_from(&service, &query).await;
    assert_eq!(
        asked.load(Ordering::Relaxed),
        2,
        "a DNSSEC query read the cache"
    );
}

/// A plain query whose answer the leader did not store, here for a lifetime of zero. Its
/// second look in the cache finds nothing, and the flight answers it.
#[cfg(debug_assertions)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_plain_query_that_joins_after_an_unstored_send_gets_the_answer() {
    let owner = Name::parse(b"\x07example\x03com\x00", 0)
        .unwrap()
        .0
        .into_owned();
    let (upstream, asked) = answering_upstream(vec![Record {
        name: owner,
        class: Class::IN,
        ttl: Ttl::ZERO,
        rdata: RData::A([203, 0, 113, 67].into()),
    }])
    .await;
    let service = Arc::new(service().with_upstreams(vec![upstream]));
    let query = query_for(b"\x07example\x03com\x00", RecordType::A);

    let (first, late) = ask_at_the_send(&service, &query).await;

    for reply in [&first, &late] {
        assert_eq!(reply.rcode(), Rcode::NOERROR);
        assert_eq!(reply.answers[0].rdata, RData::A([203, 0, 113, 67].into()));
    }
    assert_eq!(
        asked.load(Ordering::Relaxed),
        1,
        "the late query asked again"
    );
    answer_from(&service, &query).await;
    assert_eq!(
        asked.load(Ordering::Relaxed),
        2,
        "an answer of lifetime zero was stored"
    );
}

/// A cached answer is never authoritative and always offers recursion. It
/// is somebody else's answer, repeated.
#[tokio::test]
async fn a_cached_answer_carries_the_right_flags() {
    let (upstream, _) = counting_upstream([203, 0, 113, 21]).await;
    let query = query_for(b"\x07example\x03com\x00", RecordType::A);

    let (_, second) = answer_twice(&query, vec![upstream]).await;

    let reply = Message::parse(&second).unwrap();
    assert!(
        !reply.flags.authoritative(),
        "a repeated answer claimed the zone"
    );
    assert!(reply.flags.recursion_available());
}

/// A cache is per service and not per query, so two services do not share
/// one. This is the test that fails if the cache is built inside `handle`.
#[tokio::test]
async fn each_service_has_its_own_cache() {
    let (upstream, asked) = counting_upstream([203, 0, 113, 22]).await;
    let query = query_for(b"\x07example\x03com\x00", RecordType::A);

    let mut out = Vec::new();
    service()
        .with_upstreams(vec![upstream.clone()])
        .handle(&query, context(Transport::Udp), &mut out)
        .await;
    service()
        .with_upstreams(vec![upstream])
        .handle(&query, context(Transport::Udp), &mut out)
        .await;

    assert_eq!(asked.load(Ordering::Relaxed), 2);
}

/// Clones share one cache, because every transport worker holds a clone and
/// a cache per worker would divide the hit ratio by the number of workers.
#[tokio::test]
async fn clones_of_one_service_share_a_cache() {
    let (upstream, asked) = counting_upstream([203, 0, 113, 23]).await;
    let query = query_for(b"\x07example\x03com\x00", RecordType::A);
    let service = service().with_upstreams(vec![upstream]);

    let mut out = Vec::new();
    service
        .clone()
        .handle(&query, context(Transport::Udp), &mut out)
        .await;
    service
        .clone()
        .handle(&query, context(Transport::Udp), &mut out)
        .await;

    assert_eq!(
        asked.load(Ordering::Relaxed),
        1,
        "the clones cached separately"
    );
}

/// A clone of the service is one count of the value that the clones share, and no store of it
/// counts one more holder.
#[test]
fn a_clone_of_the_service_is_one_count() {
    let service = service();
    let stores = |service: &DnsService| {
        (
            Arc::strong_count(&service.inner.cache),
            Arc::strong_count(&service.inner.rates),
            Arc::strong_count(&service.inner.policy),
            Arc::strong_count(&service.inner.scoped),
        )
    };
    let before = stores(&service);
    assert_eq!(Arc::strong_count(&service.inner), 1);
    let clone = service.clone();
    assert_eq!(Arc::strong_count(&service.inner), 2);
    assert!(Arc::ptr_eq(&service.inner, &clone.inner));
    assert_eq!(stores(&service), before, "a store counted the clone");
    drop(clone);
    assert_eq!(Arc::strong_count(&service.inner), 1);
}

/// A reload through any clone reaches every clone: a clone made before it, and a clone of that
/// clone, read the revision, the settings and the zones it put in force.
#[tokio::test]
async fn a_reload_is_seen_by_every_clone() {
    let first = service();
    let second = first.clone();
    let third = second.clone();
    let nas = query_for(b"\x03nas\x07example\x04test\x00", RecordType::A);
    let mut out = Vec::new();
    first.handle(&nas, context(Transport::Udp), &mut out).await;
    let before = Message::parse(&out).unwrap().into_owned();
    assert!(before.answers.is_empty(), "no zone yet");

    third.reload(
        Revision::new(7),
        Settings {
            deadline: Duration::from_millis(1_234),
            ..zoned_settings()
        },
    );
    for (clone, which) in [(&first, "first"), (&second, "second"), (&third, "third")] {
        assert_eq!(clone.revision(), 7, "{which}");
        assert_eq!(
            clone.settings().deadline,
            Duration::from_millis(1_234),
            "{which}"
        );
    }
    out.clear();
    first.handle(&nas, context(Transport::Udp), &mut out).await;
    let after = Message::parse(&out).unwrap().into_owned();
    assert_eq!(after.rcode(), Rcode::NOERROR);
    assert_eq!(after.answers.len(), 1, "the zone of the reload answered");
}

/// Two clones share the cache and the rate table: what one cached, the other reads, and what
/// one client asked through either counts against one limit.
#[tokio::test]
async fn two_clones_share_the_cache_and_the_rate_table() {
    let (upstream, asked) = counting_upstream([203, 0, 113, 42]).await;
    let service = DnsService::new()
        .built_with(Settings {
            rates: tadoru_core::RateLimits::new(3, Vec::new()),
            ..settings()
        })
        .with_upstreams(vec![upstream]);
    let (one, other) = (service.clone(), service.clone());
    let query = query_for(b"\x07example\x03com\x00", RecordType::A);
    let mut out = Vec::new();
    let answered = |response: Response| response == Response::Answered;
    assert!(answered(
        one.handle(&query, context(Transport::Udp), &mut out).await
    ));
    assert!(answered(
        other
            .handle(&query, context(Transport::Udp), &mut out)
            .await
    ));
    assert_eq!(
        asked.load(Ordering::Relaxed),
        1,
        "the second clone read the cache"
    );
    assert!(answered(
        other
            .handle(&query, context(Transport::Udp), &mut out)
            .await
    ));
    assert_eq!(
        one.handle(&query, context(Transport::Udp), &mut out).await,
        Response::Drop,
        "the fourth query of one client, across two clones, is past the limit"
    );
}

/// A builder on a clone changes the service it returns and leaves the one it was cloned from as
/// it was: its settings, the reach of its reloads, and the counts of its rate table.
#[tokio::test]
async fn a_builder_on_a_clone_leaves_the_original_alone() {
    let original = DnsService::new().built_with(Settings {
        rates: tadoru_core::RateLimits::new(1, Vec::new()),
        ..zoned_settings()
    });
    let deadline = original.settings().deadline;
    let built = original.clone().with_deadline(Duration::from_millis(777));
    assert_eq!(built.settings().deadline, Duration::from_millis(777));
    assert_eq!(original.settings().deadline, deadline, "the original moved");
    assert!(!Arc::ptr_eq(&original.inner, &built.inner));

    original.reload(Revision::new(9), settings_of(&original));
    assert_eq!(original.revision(), 9);
    assert_ne!(
        built.revision(),
        9,
        "a reload of the original reached the built one"
    );

    let nas = query_for(b"\x03nas\x07example\x04test\x00", RecordType::A);
    let mut out = Vec::new();
    assert_eq!(
        original
            .handle(&nas, context(Transport::Udp), &mut out)
            .await,
        Response::Answered
    );
    assert_eq!(
        original
            .handle(&nas, context(Transport::Udp), &mut out)
            .await,
        Response::Drop,
        "the original is past its limit"
    );
    assert_eq!(
        built.handle(&nas, context(Transport::Udp), &mut out).await,
        Response::Answered,
        "the built one counts on a table of its own"
    );
}

/// An ANY query is forwarded every time, and nothing from its response is
/// stored: not the response, and not the records inside it. A cached ANY
/// answer cannot say whether it held every type at the name, and an ANY
/// response is not a statement that the absent types are absent.
#[tokio::test]
async fn an_any_query_is_never_answered_from_the_cache() {
    let (upstream, asked) = counting_upstream([203, 0, 113, 24]).await;
    let any = query_for(b"\x07example\x03com\x00", RecordType::ANY);

    let _ = answer_twice(&any, vec![upstream.clone()]).await;
    assert_eq!(asked.load(Ordering::Relaxed), 2, "an ANY answer was reused");

    // And the records inside it are not filed under their own types. The
    // fake upstream answers every question with an address, so an ANY
    // response holds an A record; a later A query must still be forwarded.
    let service = service().with_upstreams(vec![upstream]);
    let mut out = Vec::new();
    service
        .handle(&any, context(Transport::Udp), &mut out)
        .await;
    let addresses = query_for(b"\x07example\x03com\x00", RecordType::A);
    service
        .handle(&addresses, context(Transport::Udp), &mut out)
        .await;

    assert_eq!(
        asked.load(Ordering::Relaxed),
        4,
        "the records inside an ANY response were filed under their own type"
    );
}

/// A name this server holds itself is answered from its own data, so the
/// cache never sees it and the answer stays authoritative.
#[tokio::test]
async fn a_local_name_does_not_go_through_the_cache() {
    let (upstream, asked) = counting_upstream([203, 0, 113, 25]).await;
    let query = query_for(b"\x07example\x04test\x00", RecordType::A);

    let (_, second) = answer_twice(&query, vec![upstream]).await;

    let reply = Message::parse(&second).unwrap();
    assert!(reply.flags.authoritative());
    assert_eq!(asked.load(Ordering::Relaxed), 0);
}

/// A query with checking disabled asks the upstream for data it would
/// otherwise refuse, so its answer must not become everybody's answer, and
/// it must not be answered from a cache that cannot say what was hidden.
#[tokio::test]
async fn a_checking_disabled_query_goes_past_the_cache() {
    let (upstream, asked) = counting_upstream([203, 0, 113, 30]).await;
    let mut query = query_for(b"\x07example\x03com\x00", RecordType::A);
    // The CD bit, in the second flags byte.
    query[3] |= 0b0001_0000;

    let _ = answer_twice(&query, vec![upstream.clone()]).await;
    assert_eq!(asked.load(Ordering::Relaxed), 2, "a CD answer was reused");

    // And the other direction: what a CD query fetched is not served to an
    // ordinary one.
    let plain = query_for(b"\x07example\x03com\x00", RecordType::A);
    let service = service().with_upstreams(vec![upstream]);
    let mut out = Vec::new();
    service
        .handle(&query, context(Transport::Udp), &mut out)
        .await;
    service
        .handle(&plain, context(Transport::Udp), &mut out)
        .await;
    assert_eq!(
        asked.load(Ordering::Relaxed),
        4,
        "an ordinary query was answered with what a CD query fetched"
    );
}

/// A query that wants DNSSEC records wants the signatures, and nothing here
/// stores them. A cached answer would be an unsigned copy of a signed name,
/// which a validating client has to treat as an attack.
#[tokio::test]
async fn a_dnssec_query_goes_past_the_cache() {
    let (upstream, asked) = counting_upstream([203, 0, 113, 31]).await;
    let query = query_with_dnssec(b"\x07example\x03com\x00", RecordType::A);

    let _ = answer_twice(&query, vec![upstream]).await;

    assert_eq!(asked.load(Ordering::Relaxed), 2, "a DO answer was reused");
}

#[tokio::test]
async fn an_unknown_name_is_nxdomain() {
    let query = query_for(b"\x07unknown\x04test\x00", RecordType::A);
    let (response, out) = answer(&query, Transport::Udp).await;

    assert_eq!(response, Response::Answered);
    let message = Message::parse(&out).unwrap();
    assert_eq!(message.rcode(), Rcode::NXDOMAIN);
    assert!(message.answers.is_empty());
}

/// A name that exists without a record of the asked type is NOERROR with no
/// answers, not NXDOMAIN. Conflating the two breaks negative caching.
#[tokio::test]
async fn a_known_name_without_the_type_is_noerror() {
    let query = query_for(b"\x07example\x04test\x00", RecordType::AAAA);
    let (response, out) = answer(&query, Transport::Udp).await;

    assert_eq!(response, Response::Answered);
    let message = Message::parse(&out).unwrap();
    assert_eq!(message.rcode(), Rcode::NOERROR);
    assert!(message.answers.is_empty());
}

#[tokio::test]
async fn an_unreadable_packet_gets_silence() {
    for garbage in [
        b"".as_slice(),
        b"\x00",
        b"\xff\xff\xff",
        b"not a dns message",
    ] {
        let (response, out) = answer(garbage, Transport::Udp).await;
        assert_eq!(response, Response::Drop, "input {garbage:?}");
        assert!(out.is_empty(), "input {garbage:?}");
    }
}

/// Answering a response starts a loop between two servers.
#[tokio::test]
async fn a_response_gets_silence() {
    let mut query = query_for(b"\x07example\x04test\x00", RecordType::A);
    query[2] |= 0x80; // set QR

    let (response, out) = answer(&query, Transport::Udp).await;
    assert_eq!(response, Response::Drop);
    assert!(out.is_empty());
}

#[tokio::test]
async fn an_unsupported_opcode_is_notimp() {
    let mut query = query_for(b"\x07example\x04test\x00", RecordType::A);
    // Opcode 2, STATUS. Opcode 5 is an update, which goes its own way (`update.rs`).
    query[2] |= 0x10;

    let (_, out) = answer(&query, Transport::Udp).await;
    assert_eq!(Message::parse(&out).unwrap().rcode(), Rcode::NOTIMP);
}

/// The response format answers one question. Zero or two both get FORMERR.
///
/// One case does not reach this rule. A header that claims zero questions
/// while the question bytes are still present is a malformed packet, because
/// the parser accounts for every byte. That packet is dropped, not
/// answered.
#[tokio::test]
async fn a_query_without_exactly_one_question_is_formerr() {
    // No questions at all: a bare header.
    let empty = vec![0x12, 0x34, 0x01, 0x00, 0, 0, 0, 0, 0, 0, 0, 0];
    let (response, out) = answer(&empty, Transport::Udp).await;
    assert_eq!(response, Response::Answered);
    assert_eq!(Message::parse(&out).unwrap().rcode(), Rcode::FORMERR);

    // Two questions, both present and counted.
    let mut two = query_for(b"\x07example\x04test\x00", RecordType::A);
    two[5] = 0x02;
    two.extend_from_slice(b"\x07example\x04test\x00");
    two.extend_from_slice(&RecordType::AAAA.value().to_be_bytes());
    two.extend_from_slice(&Class::IN.value().to_be_bytes());

    let (response, out) = answer(&two, Transport::Udp).await;
    assert_eq!(response, Response::Answered);
    assert_eq!(Message::parse(&out).unwrap().rcode(), Rcode::FORMERR);
}

/// A header that lies about its counts is malformed, so it gets silence.
#[tokio::test]
async fn a_lying_question_count_gets_silence() {
    let mut query = query_for(b"\x07example\x04test\x00", RecordType::A);
    query[5] = 0x00; // claims no questions, but the bytes are still there

    let (response, out) = answer(&query, Transport::Udp).await;
    assert_eq!(response, Response::Drop);
    assert!(out.is_empty());
}

/// The response must never reflect flags the client set. AA, RA, and AD are
/// ours to decide.
///
/// A name under `example.com`, which no zone here holds. `test` is a zone this server serves
/// itself (RFC 6761), so a name under it would be an authoritative answer and AA would be
/// ours and set.
#[tokio::test]
async fn the_response_does_not_reflect_client_flags() {
    let mut query = query_for(b"\x07unknown\x07example\x03com\x00", RecordType::A);
    query[2] |= 0x04; // AA
    query[3] |= 0xA0; // RA and AD

    let (_, out) = answer(&query, Transport::Udp).await;
    let message = Message::parse(&out).unwrap();
    assert!(
        !message.flags.authoritative(),
        "AA is ours, and this is NXDOMAIN"
    );
    assert!(!message.flags.recursion_available());
    assert!(!message.flags.authentic_data());
}

/// A stream transport is not held to the EDNS payload size, so the same
/// query yields the same answer with a much larger budget.
#[tokio::test]
async fn a_stream_transport_uses_the_whole_message_limit() {
    let query = query_for(b"\x07example\x04test\x00", RecordType::A);
    let (response, out) = answer(&query, Transport::Tcp).await;

    assert_eq!(response, Response::Answered);
    assert_eq!(Message::parse(&out).unwrap().answers.len(), 1);
}

#[tokio::test]
async fn every_prefix_of_a_valid_query_is_safe() {
    let query = query_for(b"\x07example\x04test\x00", RecordType::A);
    for len in 0..query.len() {
        let mut out = Vec::new();
        let _ = service()
            .handle(&query[..len], context(Transport::Udp), &mut out)
            .await;
    }
}

/// Every answered query becomes a row, and the row says what happened.
#[tokio::test]
async fn an_answered_query_becomes_a_row() {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = query_log(dir.path());
    let service = serving(zoned(), Vec::new()).with_query_log(telemetry.log.clone());

    let query = query_for(b"\x07example\x04test\x00", RecordType::A);
    let mut out = Vec::new();
    let response = service
        .handle(&query, context(Transport::Udp), &mut out)
        .await;
    assert_eq!(response, Response::Answered);

    // The writer batches, so the row arrives within its wait rather than at
    // once. This is the same wait a dashboard would see.
    let rows = wait_for_rows(&telemetry.store, 1);
    assert_eq!(rows.len(), 1);
    let row = &rows[0];
    assert_eq!(row.name.as_deref(), Some("example.test."));
    assert_eq!(row.qtype, RecordType::A.value());
    assert_eq!(row.rcode, Rcode::NOERROR.value());
    assert_eq!(row.answers, 1);
    assert_eq!(row.source, query_log::Source::Local);
    assert_eq!(
        row.client.map(|c| c.to_string()).as_deref(),
        Some("192.0.2.1")
    );
    assert!(row.at > 0, "the row has no time on it");
}

/// A packet this server will not answer produces no row. There is no client
/// waiting to account for.
#[tokio::test]
async fn a_query_that_is_dropped_becomes_no_row() {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = query_log(dir.path());
    let service = serving(zoned(), Vec::new()).with_query_log(telemetry.log.clone());

    let mut out = Vec::new();
    let response = service
        .handle(b"not a message", context(Transport::Udp), &mut out)
        .await;
    assert_eq!(response, Response::Drop);

    std::thread::sleep(std::time::Duration::from_millis(700));
    assert!(read_rows(&telemetry.store).is_empty());
}

/// With names off, the name is nowhere in the row, and the row is still there
/// with its counts. The address is still there, because the two switches are
/// separate decisions.
#[tokio::test]
async fn with_names_off_the_client_is_still_there() {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = query_log(dir.path());
    let service = service()
        .with_query_log(telemetry.log.clone())
        .built_with(Settings {
            privacy: query_log::Privacy {
                store_names: false,
                ..query_log::Privacy::STORE_ALL
            },
            ..zoned_settings()
        });

    let query = query_for(b"\x07example\x04test\x00", RecordType::A);
    let mut out = Vec::new();
    service
        .handle(&query, context(Transport::Udp), &mut out)
        .await;

    let rows = wait_for_rows(&telemetry.store, 1);
    assert_eq!(rows[0].name, None);
    assert_eq!(
        rows[0].client.map(|address| address.to_string()).as_deref(),
        Some("192.0.2.1")
    );
}

/// With clients off, the name is still there and the row still counts.
#[tokio::test]
async fn with_clients_off_the_name_is_still_there() {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = query_log(dir.path());
    let service = service()
        .with_query_log(telemetry.log.clone())
        .built_with(Settings {
            privacy: query_log::Privacy {
                store_clients: false,
                ..query_log::Privacy::STORE_ALL
            },
            ..zoned_settings()
        });

    let query = query_for(b"\x07example\x04test\x00", RecordType::A);
    let mut out = Vec::new();
    service
        .handle(&query, context(Transport::Udp), &mut out)
        .await;

    let rows = wait_for_rows(&telemetry.store, 1);
    assert_eq!(rows[0].client, None);
    assert_eq!(rows[0].name.as_deref(), Some("example.test."));
    assert_eq!(rows[0].answers, 1);
}

/// The one thing this switch must not leave behind.
///
/// An address gone and `kids-tablet` still in the row says which machine asked, which
/// is the fact the operator turned off.
#[tokio::test]
async fn with_clients_off_the_client_name_goes_too() {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = query_log(dir.path());
    let service = service()
        .with_query_log(telemetry.log.clone())
        .built_with(Settings {
            privacy: query_log::Privacy {
                store_clients: false,
                ..query_log::Privacy::STORE_ALL
            },
            clients: Arc::new(named("kids-tablet", "192.0.2.1")),
            ..zoned_settings()
        });

    let query = query_for(b"\x07example\x04test\x00", RecordType::A);
    let mut out = Vec::new();
    service
        .handle(&query, context(Transport::Udp), &mut out)
        .await;

    let rows = wait_for_rows(&telemetry.store, 1);
    assert_eq!(rows[0].client, None);
    assert_eq!(rows[0].client_name, None);
}

/// A row carries the name the operator wrote, which is the point of the file.
#[tokio::test]
async fn a_row_carries_the_name_of_the_client_that_asked() {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = query_log(dir.path());
    let service = service()
        .with_query_log(telemetry.log.clone())
        .built_with(Settings {
            clients: Arc::new(named("kids-tablet", "192.0.2.1")),
            ..zoned_settings()
        });

    let query = query_for(b"\x07example\x04test\x00", RecordType::A);
    let mut out = Vec::new();
    service
        .handle(&query, context(Transport::Udp), &mut out)
        .await;

    let rows = wait_for_rows(&telemetry.store, 1);
    assert_eq!(rows[0].client_name.as_deref(), Some("kids-tablet"));
}

/// A query no selector names is the default client, and the row says so rather than
/// leaving the column empty. Empty is what an older build wrote.
#[tokio::test]
async fn a_client_nothing_names_is_the_default_client() {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = query_log(dir.path());
    let service = service()
        .with_query_log(telemetry.log.clone())
        .built_with(Settings {
            clients: Arc::new(named("office", "198.51.100.7")),
            ..zoned_settings()
        });

    let query = query_for(b"\x07example\x04test\x00", RecordType::A);
    let mut out = Vec::new();
    service
        .handle(&query, context(Transport::Udp), &mut out)
        .await;

    let rows = wait_for_rows(&telemetry.store, 1);
    assert_eq!(rows[0].client_name.as_deref(), Some("default"));
}

/// A change to the switches applies to the next query, with no restart. That is
/// what makes them settings rather than startup flags.
#[tokio::test]
async fn turning_a_switch_off_applies_to_the_next_query() {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = query_log(dir.path());
    let service = serving(zoned(), Vec::new()).with_query_log(telemetry.log.clone());

    let query = query_for(b"\x07example\x04test\x00", RecordType::A);
    let mut out = Vec::new();
    service
        .handle(&query, context(Transport::Udp), &mut out)
        .await;
    assert_eq!(
        wait_for_rows(&telemetry.store, 1)[0].name.as_deref(),
        Some("example.test.")
    );

    service.reload(
        Revision::new(2),
        Settings {
            privacy: query_log::Privacy {
                store_names: false,
                ..query_log::Privacy::STORE_ALL
            },
            ..zoned_settings()
        },
    );
    out.clear();
    service
        .handle(&query, context(Transport::Udp), &mut out)
        .await;

    let rows = wait_for_rows(&telemetry.store, 2);
    // Newest first, so the row from after the change is the first one.
    assert_eq!(rows[0].name, None, "the change waited for a restart");
    assert_eq!(rows[1].name.as_deref(), Some("example.test."));
}

/// The row keeps the transport that the query came over, and the AA bit of the response that
/// the client got. A zone of this server sets it. A
/// REFUSED that this server writes does not, and neither does a forwarded answer whose
/// upstream set it, because this server repeats somebody else's answer. An alias in a zone to
/// a name outside it keeps the bit of the zone and is `forwarded`, so the hourly counts tell
/// it from a zone answer by its source. Breaks: write `true` for every local source, and the
/// REFUSED has the bit. Copy the bit of the upstream, and the forwarded row has it.
#[tokio::test]
async fn the_row_keeps_the_transport_and_the_aa_bit_that_went_out() {
    let socket = tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
    let local = socket.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buffer = vec![0u8; 4096];
        while let Ok((len, from)) = socket.recv_from(&mut buffer).await {
            if crate::not_a_query(&buffer[..len]) {
                continue;
            }
            let Ok(query) = Message::parse(&buffer[..len]).map(Message::into_owned) else {
                continue;
            };
            let mut reply = Message::response_to(&query, 4096).into_owned();
            reply.flags = reply.flags.with_authoritative(true);
            reply.answers = vec![address_of("www.example.com", [192, 0, 2, 1])];
            let mut out = Vec::new();
            reply.write(&mut out).unwrap();
            let _ = socket.send_to(&out, from).await;
        }
    });
    let dir = tempfile::tempdir().unwrap();
    let telemetry = query_log(dir.path());
    let service =
        serving(zoned(), vec![Upstream::udp([local])]).with_query_log(telemetry.log.clone());

    let mut out = Vec::new();
    let zone = query_for(b"\x07example\x04test\x00", RecordType::A);
    service
        .handle(&zone, context(Transport::Tls), &mut out)
        .await;
    out.clear();
    let away = query_for(b"\x03www\x07example\x03com\x00", RecordType::A);
    service
        .handle(&away, context(Transport::Udp), &mut out)
        .await;
    assert!(
        !Message::parse(&out).unwrap().flags.authoritative(),
        "the upstream set AA, and the server does not repeat it"
    );
    // An alias in the zone to a name outside it: the zone begins the answer, so it has the
    // AA bit, and the upstream finishes it, so its source is `forwarded`. The hourly counts
    // read the source for this, and the row keeps the bit as it went.
    out.clear();
    let chased = query_for(b"\x04away\x07example\x04test\x00", RecordType::A);
    service
        .handle(&chased, context(Transport::Tcp), &mut out)
        .await;

    // Then nobody may recurse, so the same name outside the zones is a REFUSED that this
    // server writes.
    service.reload(
        Revision::new(2),
        Settings {
            recursion: allowing(Vec::new()),
            ..settings_of(&service)
        },
    );
    out.clear();
    service
        .handle(&away, context(Transport::Quic), &mut out)
        .await;
    assert_eq!(Message::parse(&out).unwrap().rcode(), Rcode::REFUSED);

    let rows = wait_for_rows(&telemetry.store, 4);
    let facts: Vec<_> = rows
        .iter()
        .map(|row| (row.source, row.transport, row.authoritative))
        .collect();
    assert_eq!(
        facts,
        [
            (Source::Local, Some(Transport::Quic), Some(false)),
            (Source::Forwarded, Some(Transport::Tcp), Some(true)),
            (Source::Forwarded, Some(Transport::Udp), Some(false)),
            (Source::Local, Some(Transport::Tls), Some(true)),
        ]
    );
}

/// The row's moment is when the query arrived, not when the answer was
/// finished. A slow query recorded at the end lands in the wrong minute.
#[tokio::test]
async fn the_row_says_when_the_query_arrived() {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = query_log(dir.path());
    let service = serving(zoned(), Vec::new()).with_query_log(telemetry.log.clone());

    // A context that says the query arrived a second ago, which is what a slow
    // resolution looks like from here.
    let ctx = context(Transport::Udp).with_received_at(Instant::now() - Duration::from_secs(1));
    let before = crate::row::unix_millis().value();
    let query = query_for(b"\x07example\x04test\x00", RecordType::A);
    let mut out = Vec::new();
    service.handle(&query, ctx, &mut out).await;

    let rows = wait_for_rows(&telemetry.store, 1);
    let at = rows[0].at;
    assert!(
        at <= before - 900 && at >= before - 1100,
        "the row says {at} and the query arrived about {} ",
        before - 1000
    );
    assert!(rows[0].elapsed_us >= 1_000_000, "{}", rows[0].elapsed_us);
}

/// With both off, nothing of either is anywhere in the row.
#[tokio::test]
async fn what_is_not_stored_is_not_in_the_row() {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = query_log(dir.path());
    let service = service()
        .with_query_log(telemetry.log.clone())
        .built_with(Settings {
            privacy: query_log::Privacy {
                store_names: false,
                store_clients: false,
            },
            ..zoned_settings()
        });

    let query = query_for(b"\x07example\x04test\x00", RecordType::A);
    let mut out = Vec::new();
    service
        .handle(&query, context(Transport::Udp), &mut out)
        .await;

    let rows = wait_for_rows(&telemetry.store, 1);
    let row = &rows[0];
    assert_eq!(row.name, None);
    assert_eq!(row.client, None);
    // The whole row, not only the two columns: a redaction that leaves the
    // value in a third place is not a redaction.
    let whole = format!("{row:?}");
    assert!(!whole.contains("example"), "{whole}");
    assert!(!whole.contains("192.0.2.1"), "{whole}");
    // And what the row is for still works.
    assert_eq!(row.qtype, RecordType::A.value());
    assert_eq!(row.answers, 1);
    // The transport follows the address, and the AA bit follows neither switch. The log
    // allows both, so this is the filter of `row_for`.
    assert_eq!(row.transport, None);
    assert_eq!(row.authoritative, Some(true));
}

/// A query log that may write everything, the way a running server's first
/// commit leaves it. The store opens knowing nothing about the privacy switches,
/// so a test that does not say what it allows records rows with the sensitive
/// columns empty.
pub(crate) fn query_log(state_root: &std::path::Path) -> query_log::Telemetry {
    let retention = query_log::Retention::default();
    let telemetry = query_log::TelemetryStore::open(state_root, retention).expect("a query log");
    telemetry
        .store
        .reload(retention, query_log::Privacy::STORE_ALL);
    telemetry
}

/// `dns_updates_total` counts each update by what became of it: a stranger is `refused`, a
/// server that takes no update `failed`, and an update that the applier answers counts as the
/// applier says, `applied` and then `unchanged`. An update whose query went counts once too,
/// with no query log to write its row. An update that the applier applies after the deadline
/// of its query counts `applied`, with the query log on and off, and its row says SERVFAIL,
/// which is what the client was told.
#[test]
fn each_update_counts_by_its_result() {
    let tally = browsing::Tally::default();
    // A clock that stands still until every task waits, so a deadline passes at once.
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .expect("a runtime");
    let dir = tempfile::tempdir().expect("a directory");
    let telemetry = query_log(dir.path());
    let text = "$TTL 300\n\
                @  IN SOA ns.example.test. admin.example.test. ( 1 3600 600 604800 300 )\n\
                @  IN NS  ns.example.test.\n\
                ns IN A   192.0.2.53\n";
    let rule = zone::UpdateRule::new(
        vec![dns_proto::IpNet::parse("192.0.2.1").expect("a network")],
        vec![zone::NamePattern::parse("*.example.test").expect("a pattern")],
        zone::UpdateTypes::Only(vec![RecordType::A]),
        true,
    )
    .expect("a rule");
    let zone = zone::Zone::read(
        zone::ZoneId::new("example-test").expect("an id"),
        name_of("example.test"),
        text,
    )
    .expect("a zone")
    .with_policy(zone::UpdatePolicy::new(vec![rule]));
    let zones = Arc::new(zone::Zones::new(vec![zone], zone::Served::Upstream).expect("zones"));
    // An add of `laptop.example.test A 192.0.2.77`.
    let mut add = vec![0x12, 0x34, 0x28, 0x00, 0, 1, 0, 0, 0, 1, 0, 0];
    add.extend_from_slice(&wire_of("example.test"));
    add.extend_from_slice(&[0, 6, 0, 1]);
    add.extend_from_slice(&wire_of("laptop.example.test"));
    add.extend_from_slice(&[0, 1, 0, 1, 0, 0, 1, 0x2c, 0, 4, 192, 0, 2, 77]);
    let ask = |service: &DnsService, client: &'static str| {
        let (service, add) = (service.clone(), add.clone());
        async move {
            let mut out = Vec::new();
            let peer = crate::tests::peer(format!("{client}:53535").parse().expect("an address"));
            let ctx = context(Transport::Udp).with_client(peer);
            service.handle(&add, ctx, &mut out).await;
        }
    };
    metrics::with_local_recorder(&tally, || {
        runtime.block_on(async {
            let idle = DnsService::new()
                .with_zones(Arc::clone(&zones))
                .open_to_every_address();
            ask(&idle, "198.51.100.7").await;
            ask(&idle, "192.0.2.1").await;
            let (channel, mut requests) = tokio::sync::mpsc::unbounded_channel();
            let applying = DnsService::new()
                .with_zones(Arc::clone(&zones))
                .open_to_every_address()
                .with_updates(channel);
            let applied = |result| UpdateAnswer {
                rcode: Rcode::NOERROR,
                result,
                extended: None,
            };
            for result in [UpdateResult::Applied, UpdateResult::Unchanged] {
                let task = tokio::spawn(ask(&applying, "192.0.2.1"));
                let request: UpdateRequest = requests.recv().await.expect("a request");
                request.reply.send(applied(result));
                task.await.expect("the query");
            }
            // A query that goes while it waits, as the futures of a closed TCP connection
            // go: its update counts as the applier answers it after, and as `failed` where
            // the applier drops it unanswered.
            for answers in [true, false] {
                let task = tokio::spawn(ask(&applying, "192.0.2.1"));
                let request: UpdateRequest = requests.recv().await.expect("a request");
                task.abort();
                assert!(task.await.expect_err("aborted").is_cancelled());
                match answers {
                    true => request.reply.send(applied(UpdateResult::Applied)),
                    false => drop(request),
                }
            }
            // An update that the applier still holds when the deadline passes, and applies
            // after: the client gets SERVFAIL, and the update counts as the applier did it.
            let (channel, mut logged_requests) = tokio::sync::mpsc::unbounded_channel();
            let logged = DnsService::new()
                .with_zones(Arc::clone(&zones))
                .open_to_every_address()
                .with_query_log(telemetry.log.clone())
                .with_updates(channel);
            for (service, requests) in [(&applying, &mut requests), (&logged, &mut logged_requests)]
            {
                let task = tokio::spawn(ask(service, "192.0.2.1"));
                let held: UpdateRequest = requests.recv().await.expect("a request");
                task.await.expect("the query, answered at its deadline");
                held.reply.send(applied(UpdateResult::Applied));
            }
            // And one that the applier drops after the deadline, which counts `failed`.
            let task = tokio::spawn(ask(&applying, "192.0.2.1"));
            let held: UpdateRequest = requests.recv().await.expect("a request");
            task.await.expect("the query, answered at its deadline");
            drop(held);
        });
    });
    let counted = |result: &str| tally.of(telemetry::UPDATES, Some(("result", result)));
    let counts: Vec<u64> = ["applied", "unchanged", "refused", "failed"]
        .into_iter()
        .map(counted)
        .collect();
    assert_eq!(counts, [4, 1, 1, 3]);
    let rows = wait_for_rows(&telemetry.store, 1);
    let codes: Vec<u16> = rows.iter().map(|row| row.rcode).collect();
    assert_eq!(codes, [Rcode::SERVFAIL.value()], "{rows:?}");
}

/// A blocked query becomes a row that names the list and the rule, all the way to the
/// database.
///
/// The unit test above reads the answer. This reads what an operator reads, which is a row
/// the writer put on disk, so it covers the row builder and the privacy filter as well.
///
/// A transfer request for the same blocked name is in it for the opposite reason. The refusal
/// happens above the blocking test, for every name, so its row names no rule. A row that
/// named one would say the lists refused the transfer, which is false.
#[tokio::test]
async fn a_blocked_query_becomes_a_row_naming_the_rule() {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = query_log(dir.path());
    let service =
        blocking(&["ads.example.com"], &[], &[], &[]).with_query_log(telemetry.log.clone());
    let running = settings_of(&service);

    for qtype in [RecordType::A, RecordType::AXFR] {
        answer_from(
            &service,
            &query_for(b"\x03ads\x07example\x03com\x00", qtype),
        )
        .await;
    }

    let rows = wait_for_rows(&telemetry.store, 2);
    assert_eq!(rows.len(), 2);
    let blocked = rows
        .iter()
        .find(|row| row.qtype == RecordType::A.value())
        .expect("the blocked question wrote no row");
    assert_eq!(blocked.source, query_log::Source::Blocked);
    assert_eq!(blocked.policy, query_log::PolicyState::Applied);
    assert_eq!(blocked.block_group.as_deref(), Some("default"));
    assert_eq!(blocked.block_list.as_deref(), Some("ours"));
    assert_eq!(blocked.block_rule.as_deref(), Some("*.ads.example.com"));

    let refused = rows
        .iter()
        .find(|row| row.qtype == RecordType::AXFR.value())
        .expect("the refused transfer wrote no row");
    assert_eq!(refused.source, query_log::Source::Local);
    assert_eq!(refused.block_group, None);
    assert_eq!(refused.block_list, None);
    assert_eq!(refused.block_rule, None);

    // With names off, the rule goes and the list and the group stay: neither is a name.
    telemetry.store.reload(
        query_log::Retention::default(),
        query_log::Privacy {
            store_names: false,
            store_clients: true,
        },
    );
    service.reload(
        Revision::new(2),
        Settings {
            privacy: query_log::Privacy {
                store_names: false,
                ..query_log::Privacy::STORE_ALL
            },
            ..running
        },
    );
    answer_from(
        &service,
        &query_for(b"\x03ads\x07example\x03com\x00", RecordType::A),
    )
    .await;

    let rows = wait_for_rows(&telemetry.store, 3);
    let quiet = rows
        .iter()
        .find(|row| row.block_rule.is_none())
        .expect("a row written with names off");
    assert_eq!(quiet.name, None);
    assert_eq!(quiet.block_list.as_deref(), Some("ours"));
    assert_eq!(quiet.block_group.as_deref(), Some("default"));
}

/// A blocked row names the kind of rule that matched, beside the list that holds it.
///
/// Three tiers answer here and each one names itself. A source reports `source` with its
/// id, a top-level entry of `blocking.toml` reports `baseline` with no id, and the group's
/// own entry reports `group`. A source id is any name an operator picks, so the word is its
/// own column rather than a value in `block_list`.
#[tokio::test]
async fn a_blocked_row_names_the_kind_of_rule_that_matched() {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = query_log(dir.path());
    let service = grouped(
        &["ads.example.com"],
        &["tracker.example.net", "both.example.com"],
        |key| {
            vec![Group {
                name: group("kids"),
                sources: vec![key],
                entries: Arc::new(rules_of(&["own.example.org", "both.example.com"], &[]).0),
                ..Group::default()
            }]
        },
    )
    .with_query_log(telemetry.log.clone());

    for name in [
        b"\x03ads\x07example\x03com\x00".as_slice(),
        b"\x07tracker\x07example\x03net\x00".as_slice(),
        b"\x03own\x07example\x03org\x00".as_slice(),
        b"\x04both\x07example\x03com\x00".as_slice(),
    ] {
        answer_as(&service, &query_for(name, RecordType::A), "192.0.2.10").await;
    }

    // By the rule rather than by position: the four rows share a millisecond, and the
    // rule is what says which tier answered a question.
    let rows = wait_for_rows(&telemetry.store, 4);
    let found = |rule: &str| {
        let row = rows
            .iter()
            .find(|row| row.block_rule.as_deref() == Some(rule))
            .unwrap_or_else(|| panic!("no row carries {rule}"));
        (row.block_origin, row.block_list.clone())
    };

    assert_eq!(
        found("*.ads.example.com"),
        (
            Some(query_log::BlockOrigin::Source),
            Some("strict".to_string())
        )
    );
    assert_eq!(
        found("*.tracker.example.net"),
        (Some(query_log::BlockOrigin::Baseline), None),
        "the baseline entries are nobody's list"
    );
    assert_eq!(
        found("*.own.example.org"),
        (Some(query_log::BlockOrigin::Group), None),
        "a group's own entry is not the source the group names"
    );
    // The caller states the order as well as the word, so a name in two tiers reports the
    // first of them. Without this, a swapped pair of tiers writes the wrong word and
    // nothing else notices. Found by review.
    assert_eq!(
        found("*.both.example.com"),
        (Some(query_log::BlockOrigin::Group), None),
        "the group tier is asked before the baseline one"
    );
}

/// A blocked row keeps `block_origin` with both privacy switches off.
///
/// The column names a kind of rule, and neither the machine that asked nor the name it
/// asked for. So neither switch covers it, the same as `policy` and `block_list`.
#[tokio::test]
async fn the_origin_survives_both_privacy_switches() {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = query_log(dir.path());
    let service =
        blocking(&["ads.example.com"], &[], &[], &[]).with_query_log(telemetry.log.clone());
    let running = settings_of(&service);

    // The writer checks the switches as well as the pipeline, so both have to be told.
    telemetry.store.reload(
        query_log::Retention::default(),
        query_log::Privacy {
            store_names: false,
            store_clients: false,
        },
    );
    service.reload(
        Revision::new(2),
        Settings {
            privacy: query_log::Privacy {
                store_names: false,
                store_clients: false,
            },
            ..running
        },
    );

    answer_from(
        &service,
        &query_for(b"\x03ads\x07example\x03com\x00", RecordType::A),
    )
    .await;

    let rows = wait_for_rows(&telemetry.store, 1);
    let row = &rows[0];
    assert_eq!(row.name, None);
    assert_eq!(row.client, None);
    assert_eq!(row.block_rule, None, "the rule is a name");
    assert_eq!(row.block_group, None, "a group of one machine is a client");
    assert_eq!(row.policy, query_log::PolicyState::Applied);
    assert_eq!(row.block_list.as_deref(), Some("ours"));
    assert_eq!(
        row.block_origin,
        Some(query_log::BlockOrigin::Source),
        "the column under neither switch went with them"
    );
}

/// A server that resolves for the house and nobody else, holding the test zone.
///
/// The list is [`tadoru_core::Recursion::default`], which is what a first start runs with:
/// loopback and the private ranges. So `10.0.0.5` is a client of the house and
/// `198.51.100.7` is a stranger on the internet.
fn housebound(upstreams: Vec<Upstream>) -> DnsService {
    let service = service().with_upstreams(upstreams);
    let settings = Settings {
        recursion: tadoru_core::Recursion::default(),
        zones: zoned(),
        ..settings_of(&service)
    };
    service.built_with(settings)
}

/// A client in the list is resolved for, and a client outside it is refused.
///
/// The refusal carries RA clear, because recursion is the thing this client is not offered.
/// The upstream count is the other half: a refused query never becomes somebody else's
/// traffic, which is what stops this server being used to amplify (RFC 5358).
#[tokio::test]
async fn a_client_in_the_list_is_resolved_for_and_one_outside_is_refused() {
    let (upstream, asked) = counting_upstream([203, 0, 113, 4]).await;
    let service = housebound(vec![upstream]);
    let query = query_for(b"\x07example\x03com\x00", RecordType::A);

    let inside = answer_as(&service, &query, "10.0.0.5").await;
    assert_eq!(inside.rcode(), Rcode::NOERROR);
    assert_eq!(
        inside.answers[0].rdata,
        RData::A(std::net::Ipv4Addr::new(203, 0, 113, 4))
    );
    assert!(
        inside.flags.recursion_available(),
        "a client we resolve for was told we do not"
    );
    assert_eq!(asked.load(Ordering::Relaxed), 1);

    let outside = answer_as(&service, &query, "198.51.100.7").await;
    assert_eq!(outside.rcode(), Rcode::REFUSED);
    assert!(
        !outside.flags.recursion_available(),
        "a refusal claimed recursion it then declined"
    );
    assert!(outside.answers.is_empty(), "a refusal carried an answer");
    assert_eq!(
        asked.load(Ordering::Relaxed),
        1,
        "a refused query reached the upstream"
    );
}

/// A cached answer needs the list as much as an upstream one does.
///
/// The cache is work this server did for somebody else, with the cost already paid.
/// Answering a stranger from it answers a question they had no right to ask, and it is the
/// half of the rule a gate at the forwarder alone would miss.
#[tokio::test]
async fn a_cached_answer_needs_the_list_too() {
    let (upstream, asked) = counting_upstream([203, 0, 113, 4]).await;
    let service = housebound(vec![upstream]);
    let query = query_for(b"\x07example\x03com\x00", RecordType::A);

    let first = answer_as(&service, &query, "10.0.0.5").await;
    assert_eq!(first.rcode(), Rcode::NOERROR);
    // The same client twice, and one upstream query. That is what proves the cache holds
    // the name, so the refusal below is a refusal of a cached answer rather than of a name
    // this server never had. Without it the test passes on a cold cache. Found by review.
    let again = answer_as(&service, &query, "10.0.0.5").await;
    assert_eq!(
        again.answers[0].rdata,
        RData::A(std::net::Ipv4Addr::new(203, 0, 113, 4))
    );
    assert_eq!(
        asked.load(Ordering::Relaxed),
        1,
        "the second query went out, so the cache did not answer it"
    );

    let stranger = answer_as(&service, &query, "198.51.100.7").await;

    assert_eq!(stranger.rcode(), Rcode::REFUSED);
    assert!(stranger.answers.is_empty(), "a stranger read the cache");
    assert_eq!(
        asked.load(Ordering::Relaxed),
        1,
        "a refused query reached the upstream"
    );
}

/// A blocked name is refused for a client outside the list, rather than blocked.
///
/// The blocking test answers from local data, ahead of any lookup, so the first draft's gate
/// at the forwarder never saw it. A stranger got a blocked answer, and `block_report` makes
/// that answer a TXT record larger than the query that asked for it. Review found it, and the
/// gate moved above the blocking test.
#[tokio::test]
async fn a_stranger_asking_a_blocked_name_is_refused() {
    let service = blocking(&["ads.example.com"], &[], &[], &[]);
    let settings = Settings {
        recursion: tadoru_core::Recursion::default(),
        ..settings_of(&service)
    };
    let service = service.built_with(settings);
    let query = query_for(b"\x03ads\x07example\x03com\x00", RecordType::A);

    let stranger = answer_as(&service, &query, "198.51.100.7").await;
    assert_eq!(stranger.rcode(), Rcode::REFUSED);
    assert!(stranger.answers.is_empty(), "a refusal carried an answer");

    // The same name for a client of the house, which is the blocked answer. So the refusal
    // above is the list talking and not blocking having stopped working.
    let inside = answer_as(&service, &query, "10.0.0.5").await;
    assert_eq!(inside.rcode(), Rcode::NOERROR);
    assert_eq!(
        inside.answers[0].rdata,
        RData::A(std::net::Ipv4Addr::UNSPECIFIED)
    );
}

/// A name a local zone holds is answered from the zone for a stranger, with no blocking.
///
/// The zone exception let the query past the gate, and the blocking test then sat between the
/// gate and the zone lookup. So an operator whose zone covers a blocked name handed a stranger
/// a `block_report` TXT answer, which is larger than the query. The second review found it, and
/// a client outside the list now reaches the zone alone.
#[tokio::test]
async fn a_stranger_reads_the_zone_and_meets_no_blocking() {
    let service = blocking(&["nas.example.test"], &[], &[], &[]);
    let settings = Settings {
        recursion: tadoru_core::Recursion::default(),
        zones: zoned(),
        ..settings_of(&service)
    };
    let service = service.built_with(settings);
    let query = query_for(b"\x03nas\x07example\x04test\x00", RecordType::A);

    let stranger = answer_as(&service, &query, "198.51.100.7").await;
    assert_eq!(stranger.rcode(), Rcode::NOERROR);
    assert_eq!(
        stranger.answers[0].rdata,
        RData::A(std::net::Ipv4Addr::new(192, 168, 1, 10)),
        "the zone answered, and not the blocklist"
    );
    assert!(stranger.flags.authoritative(), "the zone holds the name");

    // The same name for a client of the house, which is blocked. A blocked name is blocked
    // whoever holds it, so this half proves the list is what changed the answer above.
    let inside = answer_as(&service, &query, "10.0.0.5").await;
    assert_eq!(
        inside.answers[0].rdata,
        RData::A(std::net::Ipv4Addr::UNSPECIFIED),
        "the house met the blocking test"
    );
}

/// A client outside the list gets the aliases of a local zone and no chase.
///
/// `away.example.test` is an alias whose target no zone holds. The aliases are this server's
/// own data, so they are answered. Following the target is work on somebody's behalf, so it
/// does not happen. The upstream count is how the test tells the two apart.
#[tokio::test]
async fn a_chase_out_of_a_zone_needs_the_list() {
    let (upstream, asked) = counting_upstream([203, 0, 113, 4]).await;
    let service = housebound(vec![upstream]);
    let query = query_for(b"\x04away\x07example\x04test\x00", RecordType::A);

    let stranger = answer_as(&service, &query, "198.51.100.7").await;
    assert_eq!(stranger.rcode(), Rcode::NOERROR);
    assert_eq!(stranger.answers.len(), 1, "the alias, and nothing chased");
    assert!(
        matches!(stranger.answers[0].rdata, RData::Cname(_)),
        "the alias itself is the answer"
    );
    assert!(stranger.flags.authoritative(), "the zone holds the name");
    assert_eq!(
        asked.load(Ordering::Relaxed),
        0,
        "a stranger's chase went out"
    );

    // The same query from the house, which does chase.
    let inside = answer_as(&service, &query, "10.0.0.5").await;
    assert_eq!(inside.answers.len(), 2, "the alias and the address");
    assert_eq!(asked.load(Ordering::Relaxed), 1);
}

/// A local zone answers a client outside the list.
///
/// This server holds the data, so answering costs it nothing and hides nothing. The answer
/// is the real, authoritative one, which a gate in front of the whole pipeline would have
/// turned into a refusal.
#[tokio::test]
async fn a_local_zone_answers_a_client_outside_the_list() {
    let service = housebound(Vec::new());
    let query = query_for(b"\x07example\x04test\x00", RecordType::A);

    let message = answer_as(&service, &query, "198.51.100.7").await;

    assert_eq!(message.rcode(), Rcode::NOERROR);
    assert_eq!(
        message.answers[0].rdata,
        RData::A(std::net::Ipv4Addr::new(192, 168, 1, 1))
    );
    assert!(message.flags.authoritative(), "the zone's own answer");
}

/// A refusal carries the question back and no records, so it cannot amplify.
///
/// That is the property that makes REFUSED safe to send to an address that did not ask. An
/// answer larger than its query is an amplifier, whoever the source address belongs to.
///
/// This server holds no upstream here, and the answer is REFUSED rather than SERVFAIL. The
/// gate reads the list before it reads the forwarder, so a stranger learns nothing about
/// whether this server resolves at all.
#[tokio::test]
async fn a_refusal_is_not_larger_than_the_query() {
    let service = housebound(Vec::new());
    let query = query_for(b"\x07example\x03com\x00", RecordType::A);
    let mut out = Vec::new();
    let ctx = context(Transport::Udp).with_client(crate::tests::peer(
        "198.51.100.7:53535".parse().expect("a valid address"),
    ));

    service.handle(&query, ctx, &mut out).await;

    assert_eq!(
        Message::parse(&out).expect("a response").rcode(),
        Rcode::REFUSED
    );
    assert!(
        out.len() <= query.len(),
        "a refusal of {} octets answered a query of {}",
        out.len(),
        query.len()
    );
}

/// A question that arrived compressed grows when the refusal writes the name out.
///
/// A query has nothing before its question to compress against except the header, so no client
/// sends one. These two do, and they measure how far it goes. The first points at offset 0,
/// where the two octets of the ID read as the one-label name `a.`: 18 octets in, 19 out. The
/// second gives offset 0 a length of 15, so one label runs from the ID across the rest of the
/// header and into the question's own bytes: 18 octets in, 33 out. Review built the second one
/// after the first version of this test read the header as the limit of the reach, which it is
/// not. A label starts inside the header and keeps going.
///
/// So a refusal is not always smaller than its query, and both reviews were right to press the
/// claim. What bounds it is the refusal carrying no records: the header, one question and
/// nothing else. A name is 255 octets at the outside, so a refusal is 271 octets at the
/// outside, whatever the query was. That is below the 512 octets every DNS client accepts, so
/// the cap holds without a budget, and `write_within` could not enforce one here anyway: it
/// writes the question before it counts, and a refusal without its question tells the client
/// nothing.
#[tokio::test]
async fn a_compressed_question_expands_when_the_refusal_writes_it_out() {
    let service = housebound(Vec::new());
    let ctx = || {
        context(Transport::Udp).with_client(crate::tests::peer(
            "198.51.100.7:53535".parse().expect("a valid address"),
        ))
    };

    // Header: the ID reads as the name, no flags, one question. Then the question: a pointer
    // to offset 0, type A, class IN. RD is clear, which does not matter here, because the
    // list is read before RD is.
    let short: Vec<u8> = vec![
        0x01, 0x61, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xc0, 0x00, 0x00,
        0x01, 0x00, 0x01,
    ];
    let mut out = Vec::new();
    service.handle(&short, ctx(), &mut out).await;
    let refusal = Message::parse(&out).expect("a response");
    assert_eq!(refusal.rcode(), Rcode::REFUSED);
    assert_eq!(refusal.questions[0].name.to_string(), "a.");
    assert!(refusal.answers.is_empty(), "a refusal carried an answer");
    assert!(refusal.authorities.is_empty(), "and none in the authority");
    assert_eq!(short.len(), 18);
    assert_eq!(
        out.len(),
        19,
        "the header, the name written out, and the type and class"
    );

    // The same 18 octets, arranged for the longest name a query this size can point at. The
    // label is 15 octets, so it ends at offset 16, which is also the first octet of the class.
    let long: Vec<u8> = vec![
        0x0f, 0x61, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xc0, 0x00, 0x00,
        0x01, 0x00, 0x01,
    ];
    let mut out = Vec::new();
    service.handle(&long, ctx(), &mut out).await;
    let refusal = Message::parse(&out).expect("a response");
    assert_eq!(refusal.rcode(), Rcode::REFUSED);
    assert!(refusal.answers.is_empty(), "a refusal carried an answer");
    assert_eq!(long.len(), 18);
    assert_eq!(
        out.len(),
        33,
        "the header, one label of 15 octets written out, and the type and class"
    );
    assert!(
        out.len() <= 271,
        "a refusal is the header, one name and the type and class, and nothing more"
    );
}

/// A padded answer moves `dns_padded_responses_total{transport="tls"}`, and a plain answer
/// over TCP does not.
#[test]
fn a_padded_answer_moves_the_counter() {
    let tls = CountOf::labelled(telemetry::PADDED, "transport", "tls");
    let tcp = CountOf::labelled(telemetry::PADDED, "transport", "tcp");
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime");
    let query = query_with_edns(b"\x07example\x04test\x00", RecordType::A, 1232);
    for (recorder, transport) in [(&tls, Transport::Tls), (&tcp, Transport::Tcp)] {
        metrics::with_local_recorder(recorder, || {
            runtime.block_on(async {
                let (response, _) = answer(&query, transport).await;
                assert_eq!(response, Response::Answered);
            });
        });
    }
    assert_eq!(tls.count().load(Ordering::Relaxed), 1, "the padded answer");
    assert_eq!(tcp.count().load(Ordering::Relaxed), 0, "the plain answer");
}

/// A refusal moves `dns_refused_total{reason="recursion"}`.
///
/// The counter is how an operator sees a scan. A resolver on a public address gets found,
/// and without this the server looks busy for no reason a graph can name.
///
/// A plain test rather than `#[tokio::test]`, because the recorder is installed for this
/// thread and the runtime has to run inside it.
#[test]
fn a_refusal_moves_the_counter() {
    let recorder = CountOf::new(telemetry::REFUSED, telemetry::REFUSED_RECURSION);
    let count = recorder.count();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime");

    metrics::with_local_recorder(&recorder, || {
        runtime.block_on(async {
            let service = housebound(Vec::new());
            let query = query_for(b"\x07example\x03com\x00", RecordType::A);
            let refused = answer_as(&service, &query, "198.51.100.7").await;
            assert_eq!(refused.rcode(), Rcode::REFUSED);
        });
    });

    assert_eq!(count.load(Ordering::Relaxed), 1, "the counter did not move");
}

/// Counts one counter with one label, a reason unless [`CountOf::labelled`] names another, and
/// ignores everything else.
///
/// `metrics` drops every measurement where no recorder is installed, so a test that asserts
/// a counter moved has to install one. This recorder is local to a closure rather than
/// global, so a test running beside it counts nothing here.
struct CountOf {
    name: &'static str,
    label: &'static str,
    value: &'static str,
    count: Arc<std::sync::atomic::AtomicU64>,
}

impl CountOf {
    fn new(name: &'static str, reason: &'static str) -> Self {
        Self::labelled(name, "reason", reason)
    }

    /// Counts one counter with one label of this key and value.
    fn labelled(name: &'static str, label: &'static str, value: &'static str) -> Self {
        Self {
            name,
            label,
            value,
            count: Arc::new(std::sync::atomic::AtomicU64::new(0)),
        }
    }

    fn count(&self) -> Arc<std::sync::atomic::AtomicU64> {
        Arc::clone(&self.count)
    }
}

impl metrics::Recorder for CountOf {
    fn describe_counter(
        &self,
        _key: metrics::KeyName,
        _unit: Option<metrics::Unit>,
        _description: metrics::SharedString,
    ) {
    }

    fn describe_gauge(
        &self,
        _key: metrics::KeyName,
        _unit: Option<metrics::Unit>,
        _description: metrics::SharedString,
    ) {
    }

    fn describe_histogram(
        &self,
        _key: metrics::KeyName,
        _unit: Option<metrics::Unit>,
        _description: metrics::SharedString,
    ) {
    }

    fn register_counter(
        &self,
        key: &metrics::Key,
        _metadata: &metrics::Metadata<'_>,
    ) -> metrics::Counter {
        // Exactly one label, and it is the reason asked for. `any` alone counts a counter
        // that grew a second label, which is a label set a dashboard reads differently.
        // Found by review.
        let mut labels = key.labels();
        let wanted = key.name() == self.name
            && labels
                .next()
                .is_some_and(|label| label.key() == self.label && label.value() == self.value)
            && labels.next().is_none();
        if wanted {
            metrics::Counter::from_arc(Arc::clone(&self.count))
        } else {
            metrics::Counter::noop()
        }
    }

    fn register_gauge(
        &self,
        _key: &metrics::Key,
        _metadata: &metrics::Metadata<'_>,
    ) -> metrics::Gauge {
        metrics::Gauge::noop()
    }

    fn register_histogram(
        &self,
        _key: &metrics::Key,
        _metadata: &metrics::Metadata<'_>,
    ) -> metrics::Histogram {
        metrics::Histogram::noop()
    }
}

/// A service forwarding to `upstream`, with the rebinding check set as asked.
///
/// The zones of every other test come with it, so a test can put a name this server holds
/// against the rule.
fn housed(check: tadoru_core::Rebinding, upstream: Upstream) -> DnsService {
    let service = service();
    service.reload(
        Revision::new(1),
        Settings {
            forwarding: Forwarding::to(vec![upstream]),
            rebinding: check,
            zones: zoned(),
            ..settings()
        },
    );
    service
}

/// One IPv6 address record of an answer a test writes.
fn address6_of(owner: &str, text: &str) -> Record<'static> {
    Record {
        name: name_of(owner),
        class: Class::IN,
        ttl: Ttl::new(300).expect("a lifetime this test wrote"),
        rdata: RData::Aaaa(text.parse().expect("an address this test wrote")),
    }
}

/// An upstream that answers `rcode` and carries `records` in the answer section anyway.
///
/// A failure with records in it is what a broken or a hostile upstream sends. The rebinding
/// check leaves it to the failure path.
async fn failing_upstream(
    rcode: Rcode,
    records: Vec<Record<'static>>,
) -> (Upstream, Arc<AtomicUsize>) {
    let socket = tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
    let local = socket.local_addr().unwrap();
    let asked = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&asked);
    tokio::spawn(async move {
        let mut buffer = vec![0u8; 4096];
        while let Ok((len, from)) = socket.recv_from(&mut buffer).await {
            if crate::not_a_query(&buffer[..len]) {
                continue;
            }
            counter.fetch_add(1, Ordering::Relaxed);
            let Ok(query) = Message::parse(&buffer[..len]) else {
                continue;
            };
            let mut reply = Message::response_to(&query, 4096).into_owned();
            reply.set_rcode(rcode);
            reply.answers = records.clone();
            let mut out = Vec::new();
            reply.write(&mut out).unwrap();
            let _ = socket.send_to(&out, from).await;
        }
    });
    (Upstream::udp([local]), asked)
}

/// An answer for a public name that points at a private address is refused.
#[tokio::test]
async fn a_private_address_for_a_public_name_is_refused() {
    let (upstream, asked) =
        answering_upstream(vec![address_of("tracker.example.com", [192, 168, 1, 1])]).await;
    let service = housed(tadoru_core::Rebinding::default(), upstream);

    let message = answer_from(
        &service,
        &query_for(&wire_of("tracker.example.com"), RecordType::A),
    )
    .await;

    assert_eq!(message.rcode(), Rcode::SERVFAIL);
    assert!(
        message.answers.is_empty(),
        "a refused answer carries none of the records that got it refused"
    );
    assert_eq!(asked.load(Ordering::Relaxed), 1);
}

/// The refusal line of a client query whose upstream holds its private answer while a reload
/// moves `store_names` from `before` to `after`.
async fn refusal_line_across_a_reload(before: bool, after: bool) -> String {
    let key = ("tracker.example.com.".to_string(), RecordType::A);
    let table: Table = Arc::new(Mutex::new(std::collections::HashMap::from([(
        key.clone(),
        vec![address_of("tracker.example.com", [192, 168, 1, 1])],
    )])));
    let (upstream, _, came, release) = held_upstream(table, key, 1).await;
    let service = housed(tadoru_core::Rebinding::default(), upstream);
    service.reload(
        Revision::new(2),
        Settings {
            privacy: query_log::Privacy {
                store_names: before,
                ..query_log::Privacy::STORE_ALL
            },
            ..service.settings()
        },
    );
    let (kept, guard) = crate::capture::logging(tracing::Level::WARN);
    let asking = {
        let service = service.clone();
        tokio::spawn(async move {
            answer_from(
                &service,
                &query_for(&wire_of("tracker.example.com"), RecordType::A),
            )
            .await
        })
    };
    tokio::time::timeout(Duration::from_secs(5), came.notified())
        .await
        .expect("the query reaches the upstream");
    service.reload(
        Revision::new(3),
        Settings {
            privacy: query_log::Privacy {
                store_names: after,
                ..query_log::Privacy::STORE_ALL
            },
            ..service.settings()
        },
    );
    release.notify_one();
    let message = tokio::time::timeout(Duration::from_secs(5), asking)
        .await
        .expect("the query ends")
        .unwrap();
    drop(guard);
    assert_eq!(message.rcode(), Rcode::SERVFAIL);
    kept.text()
}

/// A refusal line names its question only where names were on as the resolution started and
/// are on as the line is written. On, then off:
/// no name. Off, then on: no name, because the question was asked while names were off. On
/// throughout, the control: the name. Each line holds the address. A client query here, so
/// this holds for every caller, the lookup of the DNS client included. Break: read the start
/// setting alone, or the setting in force alone.
#[tokio::test]
async fn a_refusal_line_names_its_question_only_where_names_stay_on() {
    for (before, after, named) in [
        (true, false, false),
        (false, true, false),
        (true, true, true),
    ] {
        let log = refusal_line_across_a_reload(before, after).await;
        assert!(log.contains("points at a private address"), "{log}");
        assert!(log.contains("192.168.1.1"), "{log}");
        assert_eq!(
            log.contains("tracker"),
            named,
            "{before} then {after}: {log}"
        );
    }
}

/// A lookup of the server itself (`flatten_lookup`) names no question in a line of the
/// resolver, with names on: the warning of a reply in another case holds no name. The resolver
/// reads its setting once, as a resolution starts, so a lookup of the DNS client keeps its host
/// name out of such a line however the setting moves. The control, a client query that writes
/// the name, is `a_reply_in_another_case_names_the_question_when_the_policy_stores_names`.
/// Break: pass the setting alone to `Request::from_query`.
#[tokio::test]
async fn a_lookup_of_the_server_names_no_question_in_a_line_of_the_resolver() {
    let socket = tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
    let at = socket.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buffer = vec![0u8; 4096];
        while let Ok((len, from)) = socket.recv_from(&mut buffer).await {
            if crate::not_a_query(&buffer[..len]) {
                continue;
            }
            let Ok(query) = Message::parse(&buffer[..len]) else {
                continue;
            };
            let mut reply = Message::response_to(&query, 1232).into_owned();
            reply.answers.push(Record {
                name: query.questions[0].name.clone().into_owned(),
                class: Class::IN,
                ttl: Ttl::new(300).unwrap(),
                rdata: RData::A([192, 0, 2, 1].into()),
            });
            let mut out = Vec::new();
            reply.write(&mut out).unwrap();
            // The question goes back in lower case, whatever case it came in.
            let span =
                dns_proto::Header::LEN..dns_proto::Header::LEN + query.questions[0].name.wire_len();
            out[span].make_ascii_lowercase();
            let _ = socket.send_to(&out, from).await;
        }
    });
    let resolution = resolver::Resolution::new(
        resolver::UpstreamClient::new()
            .with_case_marks(Arc::default())
            .with_timeout(Duration::from_millis(300)),
        resolver::RetryPolicy {
            deadline: Duration::from_millis(400),
            max_retries: 0,
            backoff: Duration::from_millis(1),
        },
    );
    let service = DnsService::new().built_with(Settings {
        forwarding: Forwarding {
            resolution,
            ..Forwarding::to(vec![Upstream::udp([at])])
        },
        privacy: query_log::Privacy {
            store_names: true,
            ..query_log::Privacy::STORE_ALL
        },
        ..settings()
    });
    let (kept, guard) = crate::capture::logging(tracing::Level::WARN);
    let target = name_of("abcdefghijklmnopqrstuvwxyz.example");
    let _ = service.flatten_lookup(&target, RecordType::A).await;
    drop(guard);
    let log = kept.text();
    assert!(log.contains("changed the case of the question"), "{log}");
    assert!(
        !log.to_ascii_lowercase()
            .contains("abcdefghijklmnopqrstuvwxyz"),
        "{log}"
    );
}

/// A chain that ends inside the network is refused over its last hop.
#[tokio::test]
async fn a_chain_that_ends_inside_is_refused() {
    let (upstream, _) = answering_upstream(vec![
        alias("metrics.example.com", "cdn.example.net"),
        address_of("cdn.example.net", [10, 0, 0, 5]),
    ])
    .await;
    let service = housed(tadoru_core::Rebinding::default(), upstream);

    let message = answer_from(
        &service,
        &query_for(&wire_of("metrics.example.com"), RecordType::A),
    )
    .await;

    assert_eq!(message.rcode(), Rcode::SERVFAIL);
    assert!(
        message.answers.is_empty(),
        "the alias that led inside went with the refusal"
    );
}

/// A refused answer is remembered nowhere, so the next query asks again.
///
/// This is what makes the rule recoverable. An operator who corrects the upstream or names
/// the name in `rebind_allow` gets the answer on the next query rather than after a TTL.
#[tokio::test]
async fn a_refused_answer_never_reaches_the_cache() {
    let (upstream, asked) =
        answering_upstream(vec![address_of("tracker.example.com", [192, 168, 1, 1])]).await;
    let service = housed(tadoru_core::Rebinding::default(), upstream);
    let query = query_for(&wire_of("tracker.example.com"), RecordType::A);

    for _ in 0..2 {
        assert_eq!(answer_from(&service, &query).await.rcode(), Rcode::SERVFAIL);
    }

    assert_eq!(
        asked.load(Ordering::Relaxed),
        2,
        "the second query was answered from something the first one left behind"
    );
}

/// A private record about a name the chain never reaches does not refuse the answer.
///
/// It does not reach the client either. The rebinding check reads the answer as it arrived, so
/// this proves the two rules together: the record earns no refusal, and it is taken out of the
/// answer section with every other record nobody asked for. Review found the client getting
/// what the cache refused.
#[tokio::test]
async fn an_unrelated_private_record_is_served() {
    let (upstream, _) = answering_upstream(vec![
        address_of("www.example.com", [203, 0, 113, 5]),
        address_of("other.example.com", [10, 0, 0, 5]),
    ])
    .await;
    let service = housed(tadoru_core::Rebinding::default(), upstream);

    let message = answer_from(
        &service,
        &query_for(&wire_of("www.example.com"), RecordType::A),
    )
    .await;

    assert_eq!(message.rcode(), Rcode::NOERROR);
    assert_eq!(
        message.answers.len(),
        1,
        "the record nobody asked for travelled to the client"
    );
    assert_eq!(
        message.answers[0].name.to_string(),
        "www.example.com.",
        "the name the question reaches answered"
    );
    assert_eq!(
        message.answers[0].rdata,
        RData::A([203, 0, 113, 5].into()),
        "the name the question reaches answered"
    );
}

/// An ANY answer keeps every record it holds, because they are at the queried name.
///
/// Nothing of an ANY answer is cached, so the scrub cannot take its shape
/// from what the cache kept. It takes it from the names the chain reached, and the queried
/// name is the first of those.
#[tokio::test]
async fn an_any_answer_keeps_what_it_holds() {
    let (upstream, _) = answering_upstream(vec![
        address_of("www.example.com", [203, 0, 113, 5]),
        address_of("www.example.com", [203, 0, 113, 6]),
    ])
    .await;
    let service = housed(tadoru_core::Rebinding::default(), upstream);

    let message = answer_from(
        &service,
        &query_for(&wire_of("www.example.com"), RecordType::ANY),
    )
    .await;

    assert_eq!(message.rcode(), Rcode::NOERROR);
    assert_eq!(message.answers.len(), 2, "an ANY answer lost a record");
}

/// An alias chain keeps every hop and the answer at the end of it.
#[tokio::test]
async fn a_chain_keeps_every_hop_it_reached() {
    let (upstream, _) = answering_upstream(vec![
        alias("www.example.com", "cdn.example.net"),
        address_of("cdn.example.net", [203, 0, 113, 9]),
        // And one nobody asked about, beside them.
        address_of("bank.example.com", [203, 0, 113, 10]),
    ])
    .await;
    let service = housed(tadoru_core::Rebinding::default(), upstream);

    let message = answer_from(
        &service,
        &query_for(&wire_of("www.example.com"), RecordType::A),
    )
    .await;

    assert_eq!(message.rcode(), Rcode::NOERROR);
    assert_eq!(message.answers.len(), 2, "the chain lost a record");
    assert_eq!(message.answers[0].record_type(), RecordType::CNAME);
    assert_eq!(message.answers[1].name.to_string(), "cdn.example.net.");
}

/// A question for an alias keeps the alias alone, and does not follow it.
///
/// RFC 1034 section 4.3.2 says such a query is answered with the alias, and the chain it
/// starts is not followed. So the cache keeps the alias alone, and following the chain here
/// carried a record for the target to the client. Found by review.
#[tokio::test]
async fn a_cname_question_keeps_the_alias_alone() {
    let (upstream, _) = answering_upstream(vec![
        alias("www.example.com", "bank.example.com"),
        address_of("bank.example.com", [203, 0, 113, 11]),
    ])
    .await;
    let service = housed(tadoru_core::Rebinding::default(), upstream);

    let message = answer_from(
        &service,
        &query_for(&wire_of("www.example.com"), RecordType::CNAME),
    )
    .await;

    assert_eq!(message.rcode(), Rcode::NOERROR);
    assert_eq!(message.answers.len(), 1, "the target travelled as well");
    assert_eq!(message.answers[0].record_type(), RecordType::CNAME);
}

/// A DNAME beside a chain that answers without it does not travel to the client.
///
/// The chain here ends cleanly, at a name the DNAME owner does not cover, so nothing refuses
/// the answer. The DNAME rewrites every name under its owner for a client that reads it, and it
/// explains no step of this chain, so the scrub takes it out. A DNAME above the name asked for
/// that disagrees with the alias there is the other shape: a reply that says two things about
/// one name, which the forwarder takes from no upstream, so the client gets SERVFAIL. The first
/// version scrubbed that one too and sent the alias. Found by review.
#[tokio::test]
async fn a_dname_beside_an_answer_does_not_travel() {
    let chain = || {
        vec![
            alias("metrics.example.com", "elsewhere.test"),
            address_of("elsewhere.test", [203, 0, 113, 12]),
        ]
    };
    let mut beside = chain();
    beside.push(dname_record("other.example.com", "attacker.test"));
    let (upstream, _) = answering_upstream(beside).await;
    let service = housed(tadoru_core::Rebinding::default(), upstream);
    let query = query_for(&wire_of("metrics.example.com"), RecordType::A);

    let message = answer_from(&service, &query).await;

    assert_eq!(message.rcode(), Rcode::NOERROR);
    assert_eq!(
        message.answers.len(),
        2,
        "a DNAME nobody can read travelled to the client"
    );
    assert!(
        !message
            .answers
            .iter()
            .any(|record| record.record_type() == RecordType::DNAME),
        "a DNAME nobody can read travelled to the client"
    );

    let mut above = chain();
    above.push(dname_record("example.com", "attacker.test"));
    let (upstream, _) = answering_upstream(above).await;
    let service = housed(tadoru_core::Rebinding::default(), upstream);
    let message = answer_from(&service, &query).await;
    assert_eq!(
        (message.rcode(), message.answers.len()),
        (Rcode::SERVFAIL, 0),
        "an alias that its DNAME contradicts was sent"
    );
}

/// The signature of a record that stays travels with it, and the scrub still runs.
///
/// A client with the DO bit asked for the signatures, and an answer without them is one it
/// cannot read. The DO bit is not a way past the scrub either, because it says the client
/// accepts DNSSEC records rather than that it validates them. Found by review.
#[tokio::test]
async fn a_signature_travels_and_the_scrub_still_runs() {
    let (upstream, _) = answering_upstream(vec![
        address_of("www.example.com", [203, 0, 113, 5]),
        signature_over("www.example.com", RecordType::A),
        address_of("other.example.com", [203, 0, 113, 6]),
        signature_over("other.example.com", RecordType::A),
    ])
    .await;
    let service = housed(tadoru_core::Rebinding::default(), upstream);

    let message = answer_from(
        &service,
        &query_with_dnssec_ok(&wire_of("www.example.com"), RecordType::A),
    )
    .await;

    assert_eq!(message.rcode(), Rcode::NOERROR);
    assert_eq!(
        message.answers.len(),
        2,
        "the address and its signature did not both travel"
    );
    assert!(
        message
            .answers
            .iter()
            .all(|record| record.name.to_string() == "www.example.com."),
        "a record nobody asked about travelled with the DO bit set"
    );
}

/// An upstream that answers every query with `rcode` and these authority records.
async fn denying_with(rcode: Rcode, authorities: Vec<Record<'static>>) -> Upstream {
    let socket = tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
    let local = socket.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buffer = vec![0u8; 4096];
        while let Ok((len, from)) = socket.recv_from(&mut buffer).await {
            if crate::not_a_query(&buffer[..len]) {
                continue;
            }
            let Ok(query) = Message::parse(&buffer[..len]).map(Message::into_owned) else {
                continue;
            };
            let mut reply = Message::response_to(&query, 4096).into_owned();
            reply.set_rcode(rcode);
            reply.authorities = authorities.clone();
            let mut out = Vec::new();
            reply.write(&mut out).unwrap();
            let _ = socket.send_to(&out, from).await;
        }
    });
    Upstream::udp([local])
}

/// The proof of a denial reaches a client that set DO, and no other. RFC 4035 section 3.2.1
/// sends DNSSEC records to a request with the DO bit alone, and an upstream can send them
/// unasked in the authority section.
#[tokio::test]
async fn the_proof_of_a_denial_reaches_only_a_client_that_set_do() {
    let soa = Record::new(
        name_of("example.com"),
        Class::IN,
        Ttl::new(300).unwrap(),
        RData::Soa(dns_proto::Soa {
            mname: name_of("ns.example.com"),
            rname: name_of("admin.example.com"),
            serial: dns_proto::Serial::new(1),
            refresh: 1,
            retry: 1,
            expire: 1,
            minimum: 300,
        }),
    );
    let nsec = Record::new(
        name_of("a.example.com"),
        Class::IN,
        Ttl::new(300).unwrap(),
        RData::Nsec(dns_proto::Nsec {
            next_domain_name: name_of("z.example.com"),
            type_bit_maps: dns_proto::TypeBitmap::from_types(&[RecordType::A]),
        }),
    );
    let authorities = vec![
        soa,
        signature_over("example.com", RecordType::SOA),
        nsec,
        signature_over("a.example.com", RecordType::NSEC),
    ];
    let types = |message: &Message<'_>| -> Vec<RecordType> {
        message
            .authorities
            .iter()
            .map(Record::record_type)
            .collect()
    };

    let plain = housed(
        tadoru_core::Rebinding::default(),
        denying_with(Rcode::NXDOMAIN, authorities.clone()).await,
    );
    let message = answer_from(
        &plain,
        &query_for(&wire_of("www.example.com"), RecordType::A),
    )
    .await;
    assert_eq!(message.rcode(), Rcode::NXDOMAIN);
    assert_eq!(
        types(&message),
        [RecordType::SOA],
        "no DNSSEC record without DO"
    );

    let signed = housed(
        tadoru_core::Rebinding::default(),
        denying_with(Rcode::NXDOMAIN, authorities).await,
    );
    let message = answer_from(
        &signed,
        &query_with_dnssec_ok(&wire_of("www.example.com"), RecordType::A),
    )
    .await;
    assert_eq!(
        types(&message),
        [
            RecordType::SOA,
            RecordType::RRSIG,
            RecordType::NSEC,
            RecordType::RRSIG
        ]
    );
}

/// A signature travels to nobody who did not ask for one.
///
/// RFC 4035 section 3.2.1 sends the signatures to a request with the DO bit and to no other. An
/// upstream that sends them anyway is answering a question nobody asked. Found by review.
#[tokio::test]
async fn a_signature_travels_to_nobody_who_did_not_ask() {
    let (upstream, _) = answering_upstream(vec![
        address_of("www.example.com", [203, 0, 113, 5]),
        signature_over("www.example.com", RecordType::A),
    ])
    .await;
    let service = housed(tadoru_core::Rebinding::default(), upstream);

    let message = answer_from(
        &service,
        &query_for(&wire_of("www.example.com"), RecordType::A),
    )
    .await;

    assert_eq!(message.rcode(), Rcode::NOERROR);
    assert_eq!(
        message.answers.len(),
        1,
        "a signature travelled to a request that asked for none"
    );
    assert_eq!(message.answers[0].record_type(), RecordType::A);
}

/// A signature over a record set this took out does not travel with what is left.
///
/// The first field of the payload is the type it covers (RFC 4034 section 3.1), so a signature
/// of the TXT record beside the address goes with that record. Review found the signature
/// staying because nothing read that field.
#[tokio::test]
async fn a_signature_of_a_record_taken_out_does_not_travel() {
    let (upstream, _) = answering_upstream(vec![
        address_of("www.example.com", [203, 0, 113, 5]),
        signature_over("www.example.com", RecordType::A),
        text_at("www.example.com", "v=spf1 -all"),
        signature_over("www.example.com", RecordType::TXT),
        // A signature of a set the answer does not hold at all. It covers nothing here, so it
        // travels to nobody. Also found by review.
        signature_over("www.example.com", RecordType::AAAA),
    ])
    .await;
    let service = housed(tadoru_core::Rebinding::default(), upstream);

    let message = answer_from(
        &service,
        &query_with_dnssec_ok(&wire_of("www.example.com"), RecordType::A),
    )
    .await;

    assert_eq!(message.rcode(), Rcode::NOERROR);
    assert_eq!(
        message.answers.len(),
        2,
        "the answer holds something other than the address and its signature"
    );
    assert!(
        message
            .answers
            .iter()
            .all(|record| record.record_type() != RecordType::TXT),
        "the TXT record travelled"
    );
}

/// Only the DNAME the answer explains travels, and two DNAME records at one owner are refused.
///
/// Each DNAME is read on its own payload. Reading the owner instead let the DNAME that explains
/// the answer carry the one beside it, which is the rewrite of a subtree this cannot check.
/// Found by review. A second DNAME of another subtree is taken out by the scrub. A second one at
/// the same owner says two things about every name under it (RFC 6672 section 2.4), so the
/// forwarder takes that answer from no upstream, and the client gets SERVFAIL.
#[tokio::test]
async fn only_the_dname_the_answer_explains_travels() {
    let answer = |second: Record<'static>| {
        vec![
            dname_record("example.com", "adtech.test"),
            second,
            alias("metrics.example.com", "metrics.adtech.test"),
            address_of("metrics.adtech.test", [203, 0, 113, 5]),
        ]
    };
    let query = query_for(&wire_of("metrics.example.com"), RecordType::A);
    let (upstream, _) =
        answering_upstream(answer(dname_record("other.example.com", "attacker.test"))).await;
    let service = housed(tadoru_core::Rebinding::default(), upstream);

    let message = answer_from(&service, &query).await;

    assert_eq!(message.rcode(), Rcode::NOERROR);
    assert_eq!(
        message.answers.len(),
        3,
        "the second DNAME travelled, or the first one did not"
    );
    let dnames: Vec<&Record<'_>> = message
        .answers
        .iter()
        .filter(|record| record.record_type() == RecordType::DNAME)
        .collect();
    assert_eq!(dnames.len(), 1, "both DNAME records travelled");
    assert_eq!(
        dnames[0].rdata,
        dname_record("example.com", "adtech.test").rdata,
        "the DNAME that explains nothing travelled"
    );

    let (upstream, _) =
        answering_upstream(answer(dname_record("example.com", "attacker.test"))).await;
    let service = housed(tadoru_core::Rebinding::default(), upstream);
    let message = answer_from(&service, &query).await;
    assert_eq!(
        message.rcode(),
        Rcode::SERVFAIL,
        "two DNAMEs of one owner were read"
    );
}

/// A question for a DNAME is answered with the DNAME.
///
/// The scrub keeps a DNAME beside the alias it implies, and a query for the record itself has no
/// alias beside it. Testing the type asked for first is what keeps such an answer whole. Found by
/// review, which read the rule in the wrong order and lost the answer.
#[tokio::test]
async fn a_dname_question_is_answered_with_the_dname() {
    let (upstream, _) = answering_upstream(vec![dname_record("example.com", "adtech.test")]).await;
    let service = housed(tadoru_core::Rebinding::default(), upstream);

    let message = answer_from(
        &service,
        &query_for(&wire_of("example.com"), RecordType::DNAME),
    )
    .await;

    assert_eq!(message.rcode(), Rcode::NOERROR);
    assert_eq!(
        message.answers.len(),
        1,
        "the record the question asked for did not travel"
    );
    assert_eq!(message.answers[0].record_type(), RecordType::DNAME);
}

/// A record of another type at the queried name does not travel either.
///
/// `resolver::cacheable` keeps the type that was asked for and no other, so a TXT record beside
/// the address is a record the cache drops and the client used to get. Found by review.
#[tokio::test]
async fn another_type_at_the_queried_name_does_not_travel() {
    let (upstream, _) = answering_upstream(vec![
        address_of("www.example.com", [203, 0, 113, 5]),
        text_at("www.example.com", "v=spf1 -all"),
    ])
    .await;
    let service = housed(tadoru_core::Rebinding::default(), upstream);

    let message = answer_from(
        &service,
        &query_for(&wire_of("www.example.com"), RecordType::A),
    )
    .await;

    assert_eq!(message.rcode(), Rcode::NOERROR);
    assert_eq!(
        message.answers.len(),
        1,
        "a record of another type travelled to the client"
    );
    assert_eq!(message.answers[0].record_type(), RecordType::A);
}

/// An upstream answering `0.0.0.0` is serving a blocked name rather than pointing inside.
#[tokio::test]
async fn an_upstream_answering_zero_is_served() {
    let (upstream, _) = answering_upstream(vec![address_of("ads.example.com", [0, 0, 0, 0])]).await;
    let service = housed(tadoru_core::Rebinding::default(), upstream);

    let message = answer_from(
        &service,
        &query_for(&wire_of("ads.example.com"), RecordType::A),
    )
    .await;

    assert_eq!(message.rcode(), Rcode::NOERROR);
    assert_eq!(
        message.answers[0].rdata,
        RData::A([0, 0, 0, 0].into()),
        "the record a filtering upstream sent reached the client"
    );
}

/// The rest of `0.0.0.0/8` is not the exception, and neither is a carrier range.
///
/// The exception is the one address an upstream filter answers with. Review found the code let
/// the whole range through while only one address is the exception.
#[tokio::test]
async fn a_range_beside_the_zero_exception_is_refused() {
    for inside in [
        [0, 0, 0, 1],
        [100, 64, 0, 1],
        [198, 18, 0, 1],
        [192, 0, 0, 1],
    ] {
        let (upstream, _) =
            answering_upstream(vec![address_of("tracker.example.com", inside)]).await;
        let service = housed(tadoru_core::Rebinding::default(), upstream);

        let message = answer_from(
            &service,
            &query_for(&wire_of("tracker.example.com"), RecordType::A),
        )
        .await;

        assert_eq!(message.rcode(), Rcode::SERVFAIL, "{inside:?} was served");
    }
}

/// An IPv4 address inside an IPv6 answer is caught, in both forms.
#[tokio::test]
async fn a_mapped_private_address_is_refused() {
    for text in ["::ffff:192.168.1.5", "::192.168.1.5"] {
        let (upstream, _) =
            answering_upstream(vec![address6_of("tracker.example.com", text)]).await;
        let service = housed(tadoru_core::Rebinding::default(), upstream);

        let message = answer_from(
            &service,
            &query_for(&wire_of("tracker.example.com"), RecordType::AAAA),
        )
        .await;

        assert_eq!(message.rcode(), Rcode::SERVFAIL, "{text} was served");
    }
}

/// An alias from outside into a zone this server holds is refused.
///
/// The attack this closes. `evil.example.com CNAME nas.example.test` carries no address, so the
/// check that reads addresses finds nothing. Without this rule the client takes the alias, asks
/// this server for `nas.example.test`, and gets 192.168.1.10 from the zone with nothing reading
/// that answer. The page it loaded is still `evil.example.com`, so its script has same-origin
/// access to the machine at that address.
#[tokio::test]
async fn an_alias_from_outside_into_a_local_zone_is_refused() {
    let (upstream, asked) =
        answering_upstream(vec![alias("evil.example.com", "nas.example.test")]).await;
    let service = housed(tadoru_core::Rebinding::default(), upstream);

    let message = answer_from(
        &service,
        &query_for(&wire_of("evil.example.com"), RecordType::A),
    )
    .await;

    assert_eq!(message.rcode(), Rcode::SERVFAIL);
    assert!(
        message.answers.is_empty(),
        "the alias that led inside went with the refusal"
    );
    assert_eq!(asked.load(Ordering::Relaxed), 1);

    // And the refusal is remembered nowhere, so a corrected upstream is asked again. The
    // address case is held to this too, and an alias refused into the cache would answer every
    // later client from one bad answer.
    let message = answer_from(
        &service,
        &query_for(&wire_of("evil.example.com"), RecordType::A),
    )
    .await;
    assert_eq!(message.rcode(), Rcode::SERVFAIL);
    assert_eq!(
        asked.load(Ordering::Relaxed),
        2,
        "a refused answer was cached, so the next client never reaches a fixed upstream"
    );
}

/// A prefix an operator calls inside reaches both halves of the rule from one setting.
///
/// `rebind_inside` exists for the IPv6 prefix a provider delegates to one house. Those are
/// global addresses, so the built-in ranges cannot name them, and both halves of the rule have
/// to read the setting. The address half refuses an answer that carries such an address. The
/// alias half refuses an alias into a zone that answers with one. A setting that reached one
/// half and missed the other is the drift `Rebinding::points_inside` exists to stop.
///
/// One prefix for both halves, and it is the size a provider delegates. The zone here answers
/// inside that prefix, so the same `/56` decides both cases, and each case is asked again on a
/// server that wrote no prefix. Review found the first version using two prefixes of different
/// sizes, which proved less than it looked.
#[tokio::test]
async fn a_prefix_this_house_wrote_is_refused_as_an_address_and_as_an_alias() {
    const DELEGATED: &str = "2001:db8:1234::/56";
    let zones = zones_from(&[(
        "house-test",
        "house.test.",
        "$TTL 300\n\
         @   IN SOA ns.house.test. admin.house.test. ( 1 3600 600 604800 300 )\n\
         @   IN NS  ns.house.test.\n\
         nas IN AAAA 2001:db8:1234:5::10\n",
    )]);
    let housed_here = |check: tadoru_core::Rebinding, upstream: Upstream| {
        let service = service();
        service.reload(
            Revision::new(1),
            Settings {
                forwarding: Forwarding::to(vec![upstream]),
                rebinding: check,
                zones: Arc::clone(&zones),
                ..settings()
            },
        );
        service
    };
    let house = tadoru_core::Rebinding::new(
        true,
        Vec::new(),
        vec![dns_proto::IpNet::parse(DELEGATED).expect("a prefix this test wrote")],
        Vec::new(),
    );

    // The address half. A global address inside the delegated prefix is refused.
    let answer = || vec![address6_of("tracker.example.com", "2001:db8:1234:5::10")];
    let query = query_for(&wire_of("tracker.example.com"), RecordType::AAAA);
    let (upstream, _) = answering_upstream(answer()).await;
    let service = housed_here(house.clone(), upstream);
    assert_eq!(answer_from(&service, &query).await.rcode(), Rcode::SERVFAIL);

    // The same answer with no setting is served, so the prefix is what refused it.
    let (upstream, _) = answering_upstream(answer()).await;
    let service = housed_here(tadoru_core::Rebinding::default(), upstream);
    let message = answer_from(&service, &query).await;
    assert_eq!(message.rcode(), Rcode::NOERROR);
    assert_eq!(message.answers.len(), 1);

    // The alias half. The zone answers `2001:db8:1234:5::10` for this name, so an alias into it
    // leads inside once the same prefix says that address is this house's.
    let alias_query = query_for(&wire_of("evil.example.com"), RecordType::AAAA);
    let aliased = || vec![alias("evil.example.com", "nas.house.test")];
    let (upstream, _) = answering_upstream(aliased()).await;
    let service = housed_here(house, upstream);
    assert_eq!(
        answer_from(&service, &alias_query).await.rcode(),
        Rcode::SERVFAIL,
        "the alias led to an address this house calls its own"
    );

    // And the same alias with no setting is served, because the zone's AAAA is a public address.
    let (upstream, _) = answering_upstream(aliased()).await;
    let service = housed_here(tadoru_core::Rebinding::default(), upstream);
    assert_eq!(
        answer_from(&service, &alias_query).await.rcode(),
        Rcode::NOERROR,
        "no setting, and the target's own address is public"
    );
}

/// A NAT64 answer is refused by what it carries, and served by what it carries.
///
/// The pair that says the rule is right. Both answers come from the same prefix, and only the
/// embedded address differs. `64:ff9b::192.168.1.5` carries a private address, and
/// `64:ff9b::203.0.113.5` carries a global one the translator reaches for a client with no IPv4
/// address of its own. A rule
/// that called the whole prefix inside would refuse the second one, which is most of the reason
/// a network runs NAT64 at all.
#[tokio::test]
async fn a_nat64_answer_is_refused_by_the_address_it_carries() {
    let translated = || {
        tadoru_core::Rebinding::new(
            true,
            Vec::new(),
            Vec::new(),
            vec![dns_proto::IpNet::parse("64:ff9b::/96").expect("a prefix")],
        )
    };
    let query = query_for(&wire_of("tracker.example.com"), RecordType::AAAA);

    for (text, rcode, why) in [
        (
            "64:ff9b::192.168.1.5",
            Rcode::SERVFAIL,
            "the translator reaches a machine on this network through this one",
        ),
        (
            "64:ff9b::203.0.113.5",
            Rcode::NOERROR,
            "the translator reaches a global address through this one",
        ),
    ] {
        let (upstream, _) =
            answering_upstream(vec![address6_of("tracker.example.com", text)]).await;
        let service = housed(translated(), upstream);
        assert_eq!(answer_from(&service, &query).await.rcode(), rcode, "{why}");
    }

    // And with no setting the answers are the same, because the well-known prefix is read
    // whether or not `rebind_nat64` names it. An address inside it carries an IPv4 address by
    // definition, and leaving it to the setting let the private one through on a network with
    // 464XLAT, where the client's own stack translates it. Found by review.
    for (text, rcode) in [
        ("64:ff9b::192.168.1.5", Rcode::SERVFAIL),
        ("64:ff9b::203.0.113.5", Rcode::NOERROR),
    ] {
        let (upstream, _) =
            answering_upstream(vec![address6_of("tracker.example.com", text)]).await;
        let service = housed(
            tadoru_core::Rebinding::new(true, Vec::new(), Vec::new(), Vec::new()),
            upstream,
        );
        assert_eq!(
            answer_from(&service, &query).await.rcode(),
            rcode,
            "{text} with no setting"
        );
    }
}

/// A prefix that arrives leaves the answers cached before it behind.
///
/// The cache is read without reading the rule, so an answer stored while the setting was empty
/// keeps answering past a setting that now refuses it. `cache_generation_after` moves the
/// generation for the same reason it moves it when the check goes from off to on. Review found
/// the first version keeping the cache, and an answer that outlived the fix by its whole time to
/// live.
#[tokio::test]
async fn a_prefix_that_arrives_leaves_the_cache_behind() {
    let (upstream, asked) = answering_upstream(vec![address6_of(
        "tracker.example.com",
        "2001:db8:1234:5::10",
    )])
    .await;
    let service = service();
    let empty = Settings {
        forwarding: Forwarding::to(vec![upstream]),
        ..settings()
    };
    service.reload(Revision::new(1), empty.clone());
    let query = query_for(&wire_of("tracker.example.com"), RecordType::AAAA);

    assert_eq!(answer_from(&service, &query).await.rcode(), Rcode::NOERROR);
    assert_eq!(answer_from(&service, &query).await.rcode(), Rcode::NOERROR);
    assert_eq!(
        asked.load(Ordering::Relaxed),
        1,
        "the second answer came from the cache"
    );

    service.reload(
        Revision::new(2),
        Settings {
            rebinding: tadoru_core::Rebinding::new(
                true,
                Vec::new(),
                vec![
                    dns_proto::IpNet::parse("2001:db8:1234::/56")
                        .expect("a prefix this test wrote"),
                ],
                Vec::new(),
            ),
            ..empty
        },
    );
    assert_eq!(
        answer_from(&service, &query).await.rcode(),
        Rcode::SERVFAIL,
        "the cache answered past the prefix that arrived"
    );
}

/// A NAT64 prefix that arrives leaves the answers cached before it behind, the same way.
///
/// The setting moves answers in both directions, so the cache cannot keep either kind. A
/// translated private address starts being refused, and a translated public one stops being
/// refused where the prefix sits inside a range `rebind_inside` holds. Review found the first
/// version comparing `rebind_inside` alone.
#[tokio::test]
async fn a_nat64_prefix_that_arrives_leaves_the_cache_behind() {
    // A prefix an operator writes rather than the well-known one, which is read whatever the
    // setting says: the answer has to be served under the first revision for this to be about
    // the cache. The address carries `10.0.0.1` under `2001:db8:122::/48`.
    let (upstream, asked) = answering_upstream(vec![address6_of(
        "tracker.example.com",
        "2001:db8:122:a00:0:100::",
    )])
    .await;
    let service = service();
    let empty = Settings {
        forwarding: Forwarding::to(vec![upstream]),
        ..settings()
    };
    service.reload(Revision::new(1), empty.clone());
    let query = query_for(&wire_of("tracker.example.com"), RecordType::AAAA);

    assert_eq!(answer_from(&service, &query).await.rcode(), Rcode::NOERROR);
    assert_eq!(answer_from(&service, &query).await.rcode(), Rcode::NOERROR);
    assert_eq!(
        asked.load(Ordering::Relaxed),
        1,
        "the second answer came from the cache"
    );

    service.reload(
        Revision::new(2),
        Settings {
            rebinding: tadoru_core::Rebinding::new(
                true,
                Vec::new(),
                Vec::new(),
                vec![
                    dns_proto::IpNet::parse("2001:db8:122::/48").expect("a prefix this test wrote"),
                ],
            ),
            ..empty
        },
    );
    assert_eq!(
        answer_from(&service, &query).await.rcode(),
        Rcode::SERVFAIL,
        "the cache answered past the NAT64 prefix that arrived"
    );
}

/// An alias into a local name whose HTTPS record carries a private hint is refused for an
/// HTTPS question, as an alias to a private address is for an A question. One into a local name
/// with a public hint is served.
#[tokio::test]
async fn an_alias_into_a_local_hint_is_refused() {
    let text = "$TTL 300\n\
                @   IN SOA ns.example.test. admin.example.test. ( 1 3600 600 604800 300 )\n\
                @   IN NS  ns.example.test.\n\
                ns  IN A   192.0.2.53\n\
                svc IN HTTPS 1 . alpn=h2 ipv4hint=192.168.1.20\n\
                pub IN HTTPS 1 . alpn=h2 ipv4hint=192.0.2.20\n\
                via IN HTTPS 0 svc.example.test.\n\
                out IN HTTPS 0 pub.example.test.\n\
                gone IN HTTPS 0 .\n";
    // An HTTPS record in AliasMode sends a client on to its target, as a CNAME does.
    for (target, rcode) in [
        ("svc.example.test", Rcode::SERVFAIL),
        ("pub.example.test", Rcode::NOERROR),
        ("via.example.test", Rcode::SERVFAIL),
        ("out.example.test", Rcode::NOERROR),
        ("gone.example.test", Rcode::NOERROR),
    ] {
        let (upstream, _) = answering_upstream(vec![alias("www.example.com", target)]).await;
        let service = service();
        service.reload(
            Revision::new(1),
            Settings {
                forwarding: Forwarding::to(vec![upstream]),
                zones: zones_from(&[("example-test", "example.test.", text)]),
                ..settings()
            },
        );
        let message = answer_from(
            &service,
            &query_for(&wire_of("www.example.com"), RecordType::HTTPS),
        )
        .await;
        assert_eq!(message.rcode(), rcode, "{target}");
    }
}

/// An HTTPS record from upstream whose target is a host of this network sends a browser there
/// for the origin it asked about, as an alias does (RFC 9460 sections 2.4.2 and 2.5.2). So does
/// an alias to a local HTTPS record whose target is such a host. Each is refused, and a target
/// with public addresses is served.
#[tokio::test]
async fn a_service_target_into_this_network_is_refused() {
    let text = "$TTL 300\n\
                @    IN SOA ns.example.test. admin.example.test. ( 1 3600 600 604800 300 )\n\
                @    IN NS  ns.example.test.\n\
                ns   IN A   192.0.2.53\n\
                nas  IN A   192.168.1.10\n\
                open IN A   192.0.2.10\n\
                home IN HTTPS 1 . alpn=h2\n\
                home IN A   192.168.1.30\n\
                far  IN HTTPS 1 nas.example.test. alpn=h2\n";
    let https = |priority: u16, target: &str| Record {
        name: name_of("www.example.com"),
        class: Class::IN,
        ttl: Ttl::new(300).expect("a lifetime"),
        rdata: RData::Https(
            dns_proto::ServiceBinding::new(priority, name_of(target), Vec::new())
                .expect("a binding"),
        ),
    };
    for (record, rcode) in [
        (https(1, "nas.example.test"), Rcode::SERVFAIL),
        (https(1, "open.example.test"), Rcode::NOERROR),
        (https(0, "home.example.test"), Rcode::SERVFAIL),
        (
            alias("www.example.com", "far.example.test"),
            Rcode::SERVFAIL,
        ),
    ] {
        let shown = format!("{} {}", record.name, record.rdata);
        let (upstream, _) = answering_upstream(vec![record]).await;
        let service = service();
        service.reload(
            Revision::new(1),
            Settings {
                forwarding: Forwarding::to(vec![upstream]),
                zones: zones_from(&[("example-test", "example.test.", text)]),
                ..settings()
            },
        );
        let message = answer_from(
            &service,
            &query_for(&wire_of("www.example.com"), RecordType::HTTPS),
        )
        .await;
        assert_eq!(message.rcode(), rcode, "{shown}");
    }
}

/// An alias from upstream to an ANAME owner leads where the set of the owner leads, for the
/// family asked for. A set that holds an address of this network makes the alias the attack,
/// so the answer is refused. A set of public addresses, a set with no address of the family
/// asked for, and no set at all let the alias through, because the target is outside.
#[tokio::test]
async fn an_alias_to_an_aname_owner_reads_its_set() {
    let text = "$TTL 300\n\
                @   IN SOA ns.example.test. admin.example.test. ( 1 3600 600 604800 300 )\n\
                @   IN NS  ns.example.test.\n\
                ns  IN A   192.0.2.53\n\
                lb  IN ANAME www.example.org.\n";
    let inside: &[&str] = &["192.168.1.10"];
    let public: &[&str] = &["192.0.2.10"];
    let inside_six: &[&str] = &["fd00::10"];
    for (set, qtype, rcode) in [
        (Some((inside, &[][..])), RecordType::A, Rcode::SERVFAIL),
        (Some((inside, &[][..])), RecordType::ANY, Rcode::SERVFAIL),
        (Some((public, &[][..])), RecordType::A, Rcode::NOERROR),
        (Some((inside, &[][..])), RecordType::AAAA, Rcode::NOERROR),
        (
            Some((&[][..], inside_six)),
            RecordType::AAAA,
            Rcode::SERVFAIL,
        ),
        (None, RecordType::A, Rcode::NOERROR),
    ] {
        let (upstream, _) =
            answering_upstream(vec![alias("www.example.com", "lb.example.test")]).await;
        let service = service();
        service.reload(
            Revision::new(1),
            Settings {
                forwarding: Forwarding::to(vec![upstream]),
                zones: zones_from(&[("example-test", "example.test.", text)]),
                ..settings()
            },
        );
        if let Some((a, aaaa)) = set {
            let key = flattened::OwnerKey::new(
                zone::ZoneId::new("example-test").expect("an id"),
                name_of("lb.example.test"),
            );
            service.flattened().add(key.clone());
            let now = Instant::now();
            let written = service.flattened().insert(
                &key,
                service.revision(),
                flattened::FlatSet::new(
                    a.iter()
                        .map(|text| text.parse().expect("an address"))
                        .collect(),
                    aaaa.iter()
                        .map(|text| text.parse().expect("an address"))
                        .collect(),
                    now + Duration::from_secs(120),
                    now + Duration::from_secs(86_400),
                ),
            );
            assert!(written);
        }
        let message = answer_from(&service, &query_for(&wire_of("www.example.com"), qtype)).await;
        assert_eq!(message.rcode(), rcode, "{set:?} {qtype}");
    }
}

/// An ANAME owner leads where its targets lead, set or no set, for the family asked for. A
/// target in a local zone with an address of this network makes an alias to the owner the
/// attack before any lookup has run, so no such alias waits in the cache for the set. A target
/// behind an alias of the zone counts the same.
#[tokio::test]
async fn an_alias_to_an_aname_owner_reads_its_targets() {
    let text = "$TTL 300\n\
                @    IN SOA ns.example.test. admin.example.test. ( 1 3600 600 604800 300 )\n\
                @    IN NS  ns.example.test.\n\
                ns   IN A   192.0.2.53\n\
                nas  IN A   192.168.1.10\n\
                open IN A   192.0.2.10\n\
                via  IN CNAME nas\n\
                lb   IN ANAME nas.example.test.\n\
                lb2  IN ANAME via.example.test.\n\
                lb3  IN ANAME open.example.test.\n";
    for (owner, qtype, rcode) in [
        ("lb.example.test", RecordType::A, Rcode::SERVFAIL),
        ("lb.example.test", RecordType::AAAA, Rcode::NOERROR),
        ("lb2.example.test", RecordType::A, Rcode::SERVFAIL),
        ("lb3.example.test", RecordType::A, Rcode::NOERROR),
    ] {
        let (upstream, _) = answering_upstream(vec![alias("www.example.com", owner)]).await;
        let service = service();
        service.reload(
            Revision::new(1),
            Settings {
                forwarding: Forwarding::to(vec![upstream]),
                zones: zones_from(&[("example-test", "example.test.", text)]),
                ..settings()
            },
        );
        let message = answer_from(&service, &query_for(&wire_of("www.example.com"), qtype)).await;
        assert_eq!(message.rcode(), rcode, "{owner} {qtype}");
    }
}

/// A target in the allow list can answer an address of this network to the flattening task, so
/// an alias to its owner is refused before any set exists, and so is one to an owner whose
/// target is a local alias to such a name. An HTTPS record in AliasMode at a
/// target that leads back to the owner ends the reading at the owner, so an ANY question
/// through it is answered rather than walked forever.
#[tokio::test]
async fn an_owner_whose_target_can_answer_inside_is_read_as_inside() {
    let text = "$TTL 300\n\
                @   IN SOA ns.example.test. admin.example.test. ( 1 3600 600 604800 300 )\n\
                @   IN NS  ns.example.test.\n\
                ns  IN A   192.0.2.53\n\
                lb  IN ANAME router.example.org.\n\
                lb2 IN ANAME svc.example.test.\n\
                svc IN HTTPS 0 lb2.example.test.\n\
                svc IN A   192.0.2.20\n\
                lb3 IN ANAME src.example.test.\n\
                src IN CNAME router.example.org.\n";
    let allowed = tadoru_core::Rebinding::new(
        true,
        vec![name_of("router.example.org")],
        Vec::new(),
        Vec::new(),
    );
    for (owner, qtype, rcode) in [
        ("lb.example.test", RecordType::A, Rcode::SERVFAIL),
        ("lb3.example.test", RecordType::A, Rcode::SERVFAIL),
        ("lb2.example.test", RecordType::A, Rcode::NOERROR),
        ("lb2.example.test", RecordType::ANY, Rcode::NOERROR),
    ] {
        let (upstream, _) = answering_upstream(vec![alias("www.example.com", owner)]).await;
        let service = service();
        service.reload(
            Revision::new(1),
            Settings {
                forwarding: Forwarding::to(vec![upstream]),
                zones: zones_from(&[("example-test", "example.test.", text)]),
                rebinding: allowed.clone(),
                ..settings()
            },
        );
        let message = answer_from(&service, &query_for(&wire_of("www.example.com"), qtype)).await;
        assert_eq!(message.rcode(), rcode, "{owner} {qtype}");
    }
}

/// The same alias, one hop further along a chain.
///
/// A chain is where the address check reads every record rather than the question alone, and the
/// alias check has the same reason: the alias into this network can be the last hop.
#[tokio::test]
async fn an_alias_into_a_local_zone_deeper_in_a_chain_is_refused() {
    let (upstream, _) = answering_upstream(vec![
        alias("ads.example.com", "cdn.example.net"),
        alias("cdn.example.net", "nas.example.test"),
    ])
    .await;
    let service = housed(tadoru_core::Rebinding::default(), upstream);

    let message = answer_from(
        &service,
        &query_for(&wire_of("ads.example.com"), RecordType::A),
    )
    .await;
    assert_eq!(message.rcode(), Rcode::SERVFAIL);
}

/// An alias between two names nobody here holds is an ordinary answer.
///
/// The rule is about a target this server answers itself. A public name aliased at another
/// public name is how most of the internet is arranged, and refusing it would break the web
/// rather than protect anything.
#[tokio::test]
async fn an_alias_between_two_outside_names_is_served() {
    let (upstream, _) = answering_upstream(vec![
        alias("www.example.com", "cdn.example.net"),
        address_of("cdn.example.net", [203, 0, 113, 9]),
    ])
    .await;
    let service = housed(tadoru_core::Rebinding::default(), upstream);

    let message = answer_from(
        &service,
        &query_for(&wire_of("www.example.com"), RecordType::A),
    )
    .await;
    assert_eq!(message.rcode(), Rcode::NOERROR);
    assert_eq!(message.answers.len(), 2, "the whole chain was served");
}

/// `rebind_allow` covers an alias as well as an address.
///
/// Somebody who aliased a public name at their own machine on purpose writes that name here, and
/// the same setting that excuses an address excuses the alias that leads to one.
#[tokio::test]
async fn rebind_allow_covers_an_alias_into_a_local_zone() {
    let allowed = tadoru_core::Rebinding::new(
        true,
        vec![name_of("mine.example.com")],
        Vec::new(),
        Vec::new(),
    );
    let (upstream, _) =
        answering_upstream(vec![alias("mine.example.com", "nas.example.test")]).await;
    let service = housed(allowed, upstream);

    let message = answer_from(
        &service,
        &query_for(&wire_of("mine.example.com"), RecordType::A),
    )
    .await;
    assert_eq!(message.rcode(), Rcode::NOERROR);
    assert_eq!(
        message.answers[0].rdata,
        RData::Cname(name_of("nas.example.test")),
        "the exception is worth nothing without the alias in the answer"
    );
}

/// The check off serves the alias, the same as it serves a private address.
#[tokio::test]
async fn the_check_off_serves_an_alias_into_a_local_zone() {
    let (upstream, _) =
        answering_upstream(vec![alias("evil.example.com", "nas.example.test")]).await;
    let service = housed(
        tadoru_core::Rebinding::new(false, Vec::new(), Vec::new(), Vec::new()),
        upstream,
    );

    let message = answer_from(
        &service,
        &query_for(&wire_of("evil.example.com"), RecordType::A),
    )
    .await;
    assert_eq!(message.rcode(), Rcode::NOERROR);
}

/// A query for the alias record itself is answered, because nothing connects to it.
///
/// The address check returns early on a CNAME question for this reason (RFC 1034 section 4.3.2
/// says the chain is not followed), and the alias check sits behind the same return. A client
/// asking what the alias is gets told.
#[tokio::test]
async fn asking_for_the_alias_itself_is_answered() {
    let (upstream, _) =
        answering_upstream(vec![alias("evil.example.com", "nas.example.test")]).await;
    let service = housed(tadoru_core::Rebinding::default(), upstream);

    let message = answer_from(
        &service,
        &query_for(&wire_of("evil.example.com"), RecordType::CNAME),
    )
    .await;
    assert_eq!(message.rcode(), Rcode::NOERROR);
    assert_eq!(
        message.answers[0].rdata,
        RData::Cname(name_of("nas.example.test"))
    );
}

/// An alias into an unprotected forward is refused, even where a served zone holds the name.
///
/// The order is the whole of this test. `Policy::route` asks an operator's zone, then a forward,
/// then a zone this build serves, and this rule asks in the same order for the same reason. A
/// first version asked the zones first, so an operator who sent `home.arpa` to their router had
/// the empty built-in zone at that name answer the question, and the alias walked past the check.
#[tokio::test]
async fn an_alias_into_an_unprotected_forward_is_refused_behind_a_served_zone() {
    let (router, _) = counting_router([192, 168, 1, 42]).await;
    let (outside, _) = answering_upstream(vec![alias("evil.example.com", "nas.home.arpa")]).await;
    let service = forwarding_suffixes(
        served_zones_from(&[]),
        vec![forward_to_router("home.arpa", router)],
        vec![outside],
    );

    let message = answer_from(
        &service,
        &query_for(&wire_of("evil.example.com"), RecordType::A),
    )
    .await;
    assert_eq!(
        message.rcode(),
        Rcode::SERVFAIL,
        "the empty built-in zone answered for a name the operator forwards to a router"
    );
}

/// The answer to an `A` question for `evil.example.com` from an upstream that aliases it at
/// `target`, on a service with these zones and these forwards.
async fn alias_answer(
    zones: Arc<zone::Zones>,
    forwards: Vec<tadoru_core::Forward>,
    records: Vec<Record<'static>>,
) -> Message<'static> {
    let (outside, _) = answering_upstream(records).await;
    let service = forwarding_suffixes(zones, forwards, vec![outside]);
    answer_from(
        &service,
        &query_for(&wire_of("evil.example.com"), RecordType::A),
    )
    .await
}

/// An outside alias below a cut that no forward covers passes the name check, and the check of
/// addresses still reads what the alias leads to.
///
/// The name below the cut is not data of the zone. A recursive client that asks for it gets the
/// answer of the ordinary route, which the check of addresses reads. So a public delegation such
/// as a CDN works, and a private address below it is still refused.
#[tokio::test]
async fn an_alias_below_a_cut_with_no_route_is_read_by_its_addresses() {
    for (address, rcode) in [
        ([203, 0, 113, 9], Rcode::NOERROR),
        ([192, 168, 5, 9], Rcode::SERVFAIL),
    ] {
        let message = alias_answer(
            cut_zone(""),
            Vec::new(),
            vec![
                alias("evil.example.com", "edge.lab.example.test"),
                address_of("edge.lab.example.test", address),
            ],
        )
        .await;
        assert_eq!(message.rcode(), rcode, "{address:?}");
    }
}

/// An outside alias below a cut takes the rebinding setting of the forward that covers it, at
/// the cut or above it.
///
/// A forward with the check off answers private addresses for its names, so an alias into one
/// is the attack. A forward that keeps the check reads its own answers, so the alias passes.
#[tokio::test]
async fn an_alias_below_a_cut_takes_the_setting_of_its_forward() {
    let router: std::net::SocketAddr = "127.0.0.1:9".parse().expect("an address");
    for (forward, rcode, why) in [
        (
            forward_to_router("lab.example.test", router),
            Rcode::SERVFAIL,
            "a forward at the cut with the check off",
        ),
        (
            forward_to_router("test", router),
            Rcode::SERVFAIL,
            "a forward above the zone with the check off",
        ),
        (
            forward_to("lab.example.test", router),
            Rcode::NOERROR,
            "a forward at the cut that keeps the check",
        ),
    ] {
        let message = alias_answer(
            cut_zone(""),
            vec![forward],
            vec![alias("evil.example.com", "dc1.lab.example.test")],
        )
        .await;
        assert_eq!(message.rcode(), rcode, "{why}");
    }
}

/// An outside alias below a local DNAME is followed to the name it maps to.
///
/// `old` maps into `example.test`, which holds `nas` at a private address. So an alias to
/// `nas.old.example.test` leads into this network, and one to a name the mapping does not hold
/// leads nowhere.
#[tokio::test]
async fn an_alias_below_a_local_dname_is_followed() {
    for (target, rcode) in [
        ("nas.old.example.test", Rcode::SERVFAIL),
        ("pub.old.example.test", Rcode::NOERROR),
    ] {
        let message = alias_answer(
            dname_zone("example.test."),
            Vec::new(),
            vec![alias("evil.example.com", target)],
        )
        .await;
        assert_eq!(message.rcode(), rcode, "{target}");
    }
}

/// An outside alias whose local DNAME mapping is longer than a name can be leads nowhere.
///
/// This server answers such a name with YXDOMAIN and no name to ask for next
/// (RFC 6672 section 2.2), so nothing on this network is behind it.
#[tokio::test]
async fn an_alias_whose_dname_mapping_is_too_long_is_served() {
    let long = [
        "a".repeat(60),
        "b".repeat(60),
        "c".repeat(60),
        "d".repeat(50),
    ]
    .join(".");
    let target = format!("{}.old.example.test", "e".repeat(60));
    let message = alias_answer(
        dname_zone(&format!("{long}.example.")),
        Vec::new(),
        vec![alias("evil.example.com", &target)],
    )
    .await;
    assert_eq!(message.rcode(), Rcode::NOERROR);
}

/// A bare DNAME that rewrites into a local zone is refused.
///
/// A DNAME rewrites a subtree and a client synthesizes the alias itself (RFC 6672 section 5.3.1),
/// so an answer carrying one and nothing else still leads a client inside. The only other rule
/// that reads a DNAME is a blocking rule, which does nothing on a server that blocks nothing.
#[tokio::test]
async fn a_bare_dname_that_rewrites_into_a_local_zone_is_refused() {
    let (upstream, _) =
        answering_upstream(vec![dname_record("evil.example.com", "example.test")]).await;
    let service = housed(tadoru_core::Rebinding::default(), upstream);

    let message = answer_from(
        &service,
        &query_for(&wire_of("nas.evil.example.com"), RecordType::A),
    )
    .await;
    assert_eq!(
        message.rcode(),
        Rcode::SERVFAIL,
        "a bare DNAME rewrote a question into the local zone and was served"
    );
}

/// A DNAME that rewrites into an empty served zone is answered.
///
/// The name a client ends up asking for is what decides it, rather than the subtree. A rewrite
/// into `test` gives NXDOMAIN, so nothing leads inside and the answer is ordinary.
#[tokio::test]
async fn a_dname_that_rewrites_into_an_empty_zone_is_answered() {
    let (upstream, _) = answering_upstream(vec![
        dname_record("evil.example.com", "adtech.test"),
        address_of("nas.adtech.test", [203, 0, 113, 4]),
    ])
    .await;
    let service = housed(tadoru_core::Rebinding::default(), upstream);

    let message = answer_from(
        &service,
        &query_for(&wire_of("nas.evil.example.com"), RecordType::A),
    )
    .await;
    assert_eq!(message.rcode(), Rcode::NOERROR);
}

/// An alias at a local name that leads back out is answered.
///
/// `away IN CNAME outside.example.com.` in the zone these tests share. An alias from outside at
/// `away.example.test` leads through this server and out again, so nothing private is at the end
/// of it. A first version of the rule called every local alias a way in, which refuses this.
#[tokio::test]
async fn an_alias_at_a_local_name_that_leads_out_is_answered() {
    let (upstream, _) =
        answering_upstream(vec![alias("evil.example.com", "away.example.test")]).await;
    let service = housed(tadoru_core::Rebinding::default(), upstream);

    let message = answer_from(
        &service,
        &query_for(&wire_of("evil.example.com"), RecordType::A),
    )
    .await;
    assert_eq!(
        message.rcode(),
        Rcode::NOERROR,
        "an alias at a local name whose own alias leads out was refused"
    );
}

/// An alias into a local zone is read for an address question and not for another type.
///
/// The attack needs a client to connect to something. A question for TXT that gets an alias into
/// a local zone leads to a TXT record there, and nothing connects to one.
///
/// `AAAA` is here as a served case rather than a refused one, and the reason is the address the
/// zone holds. `nas.example.test` answers `2001:db8::10`, which is the documentation prefix of
/// RFC 3849 and not one of the ranges this rule calls inside. The rule reads the question's own
/// type, so it refuses the A and serves the AAAA, which is what the addresses say. An earlier
/// version of this test expected both to be refused and was wrong about the fixture.
#[tokio::test]
async fn the_alias_rule_reads_an_address_question_only() {
    for (qtype, refused) in [
        (RecordType::A, true),
        (RecordType::AAAA, false),
        (RecordType::TXT, false),
        (RecordType::MX, false),
    ] {
        let (upstream, _) =
            answering_upstream(vec![alias("evil.example.com", "nas.example.test")]).await;
        let service = housed(tadoru_core::Rebinding::default(), upstream);

        let message = answer_from(&service, &query_for(&wire_of("evil.example.com"), qtype)).await;
        match refused {
            true => assert_eq!(
                message.rcode(),
                Rcode::SERVFAIL,
                "a {qtype} question was served an alias into the local zone"
            ),
            false => assert_eq!(
                message.rcode(),
                Rcode::NOERROR,
                "a {qtype} question was refused, and nothing there points inside"
            ),
        }
    }
}

/// An alias into `localhost` is refused, and an alias into an empty served zone is not.
///
/// `localhost` is the sharpest case of the rule. It answers 127.0.0.1 because RFC 6761 section
/// 6.3 requires it, so `evil.example.com CNAME localhost` gives a page's script same-origin
/// access to whatever the victim runs on their own machine.
///
/// The other served zones are the opposite case, and they are why this rule reads what a zone
/// holds rather than which zone covers a name. A name under `test` or under a private reverse
/// zone answers NXDOMAIN, so an alias there leads nowhere and the answer is served.
#[tokio::test]
async fn an_alias_into_localhost_is_refused_and_one_into_an_empty_served_zone_is_not() {
    let zones = served_zones_from(&[]);

    for (target, refused) in [
        ("localhost", true),
        ("nothing.test", false),
        ("5.1.168.192.in-addr.arpa", false),
    ] {
        let (upstream, _) = answering_upstream(vec![alias("evil.example.com", target)]).await;
        let service = service();
        service.reload(
            Revision::new(1),
            Settings {
                forwarding: Forwarding::to(vec![upstream]),
                rebinding: tadoru_core::Rebinding::default(),
                zones: Arc::clone(&zones),
                ..settings()
            },
        );

        let message = answer_from(
            &service,
            &query_for(&wire_of("evil.example.com"), RecordType::A),
        )
        .await;
        match refused {
            true => assert_eq!(
                message.rcode(),
                Rcode::SERVFAIL,
                "an alias into {target} was served"
            ),
            false => assert_eq!(
                message.rcode(),
                Rcode::NOERROR,
                "an alias into {target} was refused, and that zone holds nothing"
            ),
        }
    }
}

/// `rebind_allow` lets a named exception through, and only that name.
#[tokio::test]
async fn rebind_allow_covers_one_name() {
    let allowed = tadoru_core::Rebinding::new(
        true,
        vec![name_of("nas.example.com")],
        Vec::new(),
        Vec::new(),
    );

    let (upstream, _) =
        answering_upstream(vec![address_of("nas.example.com", [192, 168, 1, 5])]).await;
    let service = housed(allowed.clone(), upstream);
    let message = answer_from(
        &service,
        &query_for(&wire_of("nas.example.com"), RecordType::A),
    )
    .await;
    assert_eq!(message.rcode(), Rcode::NOERROR);
    assert_eq!(
        message.answers[0].rdata,
        RData::A([192, 168, 1, 5].into()),
        "the exception is worth nothing without the address in the answer"
    );

    let (upstream, _) =
        answering_upstream(vec![address_of("other.nas.example.com", [192, 168, 1, 5])]).await;
    let service = housed(allowed, upstream);
    let message = answer_from(
        &service,
        &query_for(&wire_of("other.nas.example.com"), RecordType::A),
    )
    .await;
    assert_eq!(
        message.rcode(),
        Rcode::SERVFAIL,
        "a name under an exception is a different name"
    );
}

/// An allowed answer reaches the client that asked and reaches the cache for nobody.
///
/// The cache is keyed by name and shared by every client, and the set at the end of a chain is
/// stored under its own name. So a cached exception would hand the private address to a client
/// asking the chain's target directly, which no exception names. Review found this open.
#[tokio::test]
async fn an_allowed_answer_is_cached_for_nobody() {
    let allowed = tadoru_core::Rebinding::new(
        true,
        vec![name_of("nas.example.com")],
        Vec::new(),
        Vec::new(),
    );
    let (upstream, asked) = answering_upstream(vec![
        alias("nas.example.com", "box.example.net"),
        address_of("box.example.net", [192, 168, 1, 5]),
    ])
    .await;
    let service = housed(allowed, upstream);

    let message = answer_from(
        &service,
        &query_for(&wire_of("nas.example.com"), RecordType::A),
    )
    .await;
    assert_eq!(message.rcode(), Rcode::NOERROR, "the exception was ignored");

    let message = answer_from(
        &service,
        &query_for(&wire_of("box.example.net"), RecordType::A),
    )
    .await;
    assert_eq!(
        message.rcode(),
        Rcode::SERVFAIL,
        "the chain's target answered from the cache, for a client with no exception"
    );
    assert_eq!(
        asked.load(Ordering::Relaxed),
        2,
        "the second question was answered out of what the first one stored"
    );
}

/// A local zone answers its own private addresses, whatever the check says.
///
/// The zone answers before the resolver, so this answer never passes the check at all. The
/// test is here because a private address is the whole point of a name like `nas.home.arpa`,
/// and a refactor that moved the check would take it away without failing anything else.
#[tokio::test]
async fn a_local_zone_answers_a_private_address() {
    let (upstream, asked) = answering_upstream(Vec::new()).await;
    let service = housed(tadoru_core::Rebinding::default(), upstream);

    let message = answer_from(
        &service,
        &query_for(&wire_of("nas.example.test"), RecordType::A),
    )
    .await;

    assert_eq!(message.rcode(), Rcode::NOERROR);
    assert_eq!(message.answers[0].rdata, RData::A([192, 168, 1, 10].into()));
    assert_eq!(asked.load(Ordering::Relaxed), 0, "nobody was asked");
}

/// A chain this server cannot walk is refused, on a server that blocks nothing, with the check
/// of rebinding off and on.
///
/// Two aliases of one name leave the walk with no chain to follow, so the address can sit on a
/// name no walk reached. The check of rebinding refused such an answer for itself, and the
/// cloaking test only where a rule tests the question. The forwarder now takes such an answer
/// from no upstream, so both checks read it nowhere. Review found the
/// first hole, and then the second.
#[tokio::test]
async fn a_chain_this_server_cannot_walk_is_refused() {
    let answer = vec![
        alias("evil.example.com", "one.example.net"),
        alias("evil.example.com", "two.example.net"),
        address_of("two.example.net", [10, 0, 0, 5]),
    ];

    let (upstream, _) = answering_upstream(answer.clone()).await;
    let service = housed(
        tadoru_core::Rebinding::new(false, Vec::new(), Vec::new(), Vec::new()),
        upstream,
    );
    let message = answer_from(
        &service,
        &query_for(&wire_of("evil.example.com"), RecordType::A),
    )
    .await;
    assert_eq!(
        message.rcode(),
        Rcode::SERVFAIL,
        "with the check off this answer was served"
    );

    let (upstream, _) = answering_upstream(answer).await;
    let service = housed(tadoru_core::Rebinding::default(), upstream);
    let message = answer_from(
        &service,
        &query_for(&wire_of("evil.example.com"), RecordType::A),
    )
    .await;
    assert_eq!(message.rcode(), Rcode::SERVFAIL);
}

/// The rebinding check reads every record of an answer it cannot walk, called on the answer
/// itself. No route brings it one now, because the forwarder takes such an answer from no
/// upstream, so the route test above holds the forwarder and this holds the check. For each
/// shape that stops the walk, an address inside the network on a name the walk never reached is
/// refused. The readable twin holds the same address off its chain, a record no client follows
/// a link to, and passes. Found by review.
#[tokio::test]
async fn the_rebinding_check_reads_every_record_of_a_chain_it_cannot_walk() {
    let (upstream, _) = answering_upstream(Vec::new()).await;
    let service = housed(tadoru_core::Rebinding::default(), upstream);
    let policy = service.inner.policy.load_full();
    let forwarder = policy.forwarder.as_ref().expect("the ordinary route");
    let private = address_of("off.example.net", [192, 168, 1, 5]);
    let mut long = long_chain(17);
    long.push(private.clone());
    let shapes = [
        ("past the bound", long, true),
        (
            "forked",
            vec![
                alias("h0.example.com", "a.example.net"),
                alias("h0.example.com", "b.example.net"),
                address_of("a.example.net", [203, 0, 113, 5]),
                private.clone(),
            ],
            true,
        ),
        (
            "crowded",
            vec![
                alias("h0.example.com", "a.example.net"),
                alias("a.example.net", "b.example.net"),
                address_of("a.example.net", [203, 0, 113, 5]),
                private.clone(),
            ],
            true,
        ),
        (
            "readable",
            vec![
                alias("h0.example.com", "a.example.net"),
                address_of("a.example.net", [203, 0, 113, 5]),
                private,
            ],
            false,
        ),
    ];
    let request = Request::new(Question {
        name: name_of("h0.example.com"),
        qtype: RecordType::A,
        qclass: Class::IN,
    });
    for (shape, records, refused) in shapes {
        let answer = Answer {
            arrived: None,
            records,
            ..Answer::code(Rcode::NOERROR)
        };
        let rebound = service.rebound(&request, &answer, &policy, forwarder);
        assert_eq!(
            matches!(rebound, Rebound::Refused(_)),
            refused,
            "{shape}: {rebound:?}"
        );
    }
}

/// A failure that carries a private record stays the failure it was.
///
/// The records of a SERVFAIL are whatever the upstream sent beside it. Refusing one of those
/// would write a second failure that the failure cache never sees, so every client would ask
/// again. Review found it.
#[tokio::test]
async fn a_failure_that_carries_a_private_record_stays_a_failure() {
    let (upstream, asked) = failing_upstream(
        Rcode::SERVFAIL,
        vec![address_of("tracker.example.com", [192, 168, 1, 1])],
    )
    .await;
    let service = housed(tadoru_core::Rebinding::default(), upstream);
    let query = query_for(&wire_of("tracker.example.com"), RecordType::A);

    for _ in 0..2 {
        assert_eq!(answer_from(&service, &query).await.rcode(), Rcode::SERVFAIL);
    }

    // Three attempts for the first query, which is the retry policy, and none for the second.
    // A refusal instead would be remembered nowhere, and the second query would spend three
    // more.
    assert!(
        asked.load(Ordering::Relaxed) <= 3,
        "the failure was refused instead of remembered: {} attempts",
        asked.load(Ordering::Relaxed)
    );
}

/// A question of another type is served, private address record and all.
///
/// A name that publishes a private address for something else still answers a TXT question,
/// and a query for the alias itself is answered with the alias. Neither answer carries an
/// address a client connects to, and neither is stored under this question. Review found the
/// first refused.
#[tokio::test]
async fn a_question_of_another_type_is_served() {
    for qtype in [RecordType::TXT, RecordType::CNAME] {
        let (upstream, _) = answering_upstream(vec![
            alias("nas.example.com", "box.example.net"),
            address_of("box.example.net", [192, 168, 1, 5]),
        ])
        .await;
        let service = housed(tadoru_core::Rebinding::default(), upstream);

        let message = answer_from(&service, &query_for(&wire_of("nas.example.com"), qtype)).await;

        assert_eq!(message.rcode(), Rcode::NOERROR, "{qtype} was refused");
    }
}

/// Turning the check on leaves behind what the cache took while it was off.
///
/// A lookup reads the cache without reading the rule, so an entry the cache already holds
/// would answer past the check forever. The cache generation is what moves.
#[tokio::test]
async fn turning_the_check_on_leaves_the_cache_behind() {
    let (upstream, asked) =
        answering_upstream(vec![address_of("tracker.example.com", [192, 168, 1, 1])]).await;
    let off = Settings {
        forwarding: Forwarding::to(vec![upstream]),
        rebinding: tadoru_core::Rebinding::new(false, Vec::new(), Vec::new(), Vec::new()),
        ..settings()
    };
    let service = service();
    service.reload(Revision::new(1), off.clone());
    let query = query_for(&wire_of("tracker.example.com"), RecordType::A);

    assert_eq!(answer_from(&service, &query).await.rcode(), Rcode::NOERROR);
    assert_eq!(answer_from(&service, &query).await.rcode(), Rcode::NOERROR);
    assert_eq!(
        asked.load(Ordering::Relaxed),
        1,
        "the second query did not come from the cache, so this proves nothing yet"
    );

    service.reload(
        Revision::new(2),
        Settings {
            rebinding: tadoru_core::Rebinding::default(),
            ..off
        },
    );

    assert_eq!(
        answer_from(&service, &query).await.rcode(),
        Rcode::SERVFAIL,
        "an entry the cache took while the check was off answered past it"
    );
}

/// An edit that reorders the allow list keeps the cache.
///
/// While the check is on, nothing that points inside is stored, so a list that gains, loses or
/// reorders a name has nothing in the cache to hide. Throwing the cache away for such an edit
/// costs every client a slow answer for nothing. Review found the earlier rule did.
#[tokio::test]
async fn reordering_the_allow_list_keeps_the_cache() {
    let (upstream, asked) =
        answering_upstream(vec![address_of("www.example.com", [203, 0, 113, 5])]).await;
    let first = Settings {
        forwarding: Forwarding::to(vec![upstream]),
        rebinding: tadoru_core::Rebinding::new(
            true,
            vec![name_of("nas.example.com"), name_of("printer.example.com")],
            Vec::new(),
            Vec::new(),
        ),
        ..settings()
    };
    let service = service();
    service.reload(Revision::new(1), first.clone());
    let query = query_for(&wire_of("www.example.com"), RecordType::A);

    assert_eq!(answer_from(&service, &query).await.rcode(), Rcode::NOERROR);

    service.reload(
        Revision::new(2),
        Settings {
            rebinding: tadoru_core::Rebinding::new(
                true,
                vec![name_of("printer.example.com"), name_of("nas.example.com")],
                Vec::new(),
                Vec::new(),
            ),
            ..first
        },
    );

    assert_eq!(answer_from(&service, &query).await.rcode(), Rcode::NOERROR);
    assert_eq!(
        asked.load(Ordering::Relaxed),
        1,
        "the reordered list threw the cache away"
    );
}

/// A rebinding refusal moves `dns_refused_total{reason="rebinding"}`.
///
/// A plain test rather than `#[tokio::test]`, because the recorder is installed for this
/// thread and the runtime has to run inside it.
#[test]
fn a_rebinding_refusal_moves_the_counter() {
    let recorder = CountOf::new(telemetry::REFUSED, telemetry::REFUSED_REBINDING);
    let count = recorder.count();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime");

    metrics::with_local_recorder(&recorder, || {
        runtime.block_on(async {
            let (upstream, _) =
                answering_upstream(vec![address_of("tracker.example.com", [192, 168, 1, 1])]).await;
            let service = housed(tadoru_core::Rebinding::default(), upstream);
            let refused = answer_from(
                &service,
                &query_for(&wire_of("tracker.example.com"), RecordType::A),
            )
            .await;
            assert_eq!(refused.rcode(), Rcode::SERVFAIL);
        });
    });

    assert_eq!(count.load(Ordering::Relaxed), 1, "the counter did not move");
}

/// The rows the log holds, read the way the API reads them.
fn read_rows(store: &query_log::TelemetryStore) -> Vec<query_log::StoredRow> {
    store
        .reader()
        .expect("a reader")
        .between(0, i64::MAX, None, 100)
        .expect("a range")
        .rows
}

/// Wait for the writer's batch, which is 500 milliseconds at the outside.
pub(crate) fn wait_for_rows(
    store: &query_log::TelemetryStore,
    want: usize,
) -> Vec<query_log::StoredRow> {
    for _ in 0..40 {
        let rows = read_rows(store);
        if rows.len() >= want {
            return rows;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    panic!("the query log never held {want} rows");
}

/// The inbound direction of EDNS Client Subnet.
/// A query that a trusted proxy forwards, with the client it names.
/// Each test sends one query with a claim and one
/// without, so the reader is held to the claimed address rather than to the proxy's.
mod behind_a_proxy;

/// `handle` checks the claims a transport acted on against the policy that admits the query.
mod relays;

/// The getters of `QueryContext`, each of which gives the one form of its address.
mod context;

/// A query that a load balancer relays over plain TCP, with the client that its PROXY header
/// named. The header fills the same field as
/// the HTTP header of `behind_a_proxy`, so these tests hold the rules that module leaves out:
/// the plain access list, the resolution limit, `rate_bypass` and the client group. Each one
/// fails where the rule reads the load balancer.
mod behind_a_load_balancer;

mod subnets;

/// `edns_answer_payload`: the largest answer over UDP and the size that each answer offers,
/// under the cap of 4096 that each listener passes (RFC 6891 section 6.2.5).
mod answer_payload;

/// The query limit.
mod rating;

/// Answers whose alias chain cannot be walked, on every route that takes an answer from
/// outside. Each route answers SERVFAIL with code 0 where no server
/// gave a clean answer, keeps the failure in the failure cache, and answers the readable twin.
// Its walk test routes the queries of a walk to a server on loopback, through a hook that a
// build without debug assertions does not hold.
#[cfg(debug_assertions)]
mod unwalkable;

// Its tests route the queries of a walk to servers on loopback, through a hook that a build
// without debug assertions does not hold.
#[cfg(debug_assertions)]
mod recursing;

/// Serve-stale, end to end through `resolve`.
mod stale;

/// Hit prefetch, end to end through `resolve`.
mod prefetching;

/// The cache snapshot through the pipeline: the identity and the restore.
mod snapshots;

/// The flush and the browse of the three stores, through `DnsService`.
pub(crate) mod browsing;

/// The Extended DNS Errors `handle` writes.
mod extended_errors;

/// `query_from` of `[zones]`: who gets answers from a zone an operator wrote.
mod query_from;

/// The probe of a negative trust anchor.
mod probe;

/// The route of a stub zone.
// Its tests route the queries of a walk to servers on loopback, through a hook that a build
// without debug assertions does not hold.
#[cfg(debug_assertions)]
mod stub_route;

/// The blocking search, which asks the functions of the query path.
mod searching;

/// The route of each kind of name.
mod routing;
