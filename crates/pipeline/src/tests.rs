/// A denial with no SOA, kept for the time an operator sets.
mod bare_denial;
/// The network of `ecs_network`. The routes of the walk need debug assertions.
#[cfg(debug_assertions)]
mod declared_network;
mod fallback;
/// The forward of a signed update by a secondary to its primaries.
mod forward_updates;
/// A client that asks for the key set of a zone first. The routes of the walk need debug assertions.
#[cfg(debug_assertions)]
mod key_questions;
/// What a client's read of the cache counts, claims and marks.
mod lookup_counts;
mod memory;
/// The lines of `/metrics` that a query writes.
mod meters;
/// One set of the name for ANY over UDP.
mod minimal_any;
/// The answers of a zone to a client outside the recursion list over UDP.
mod reflection;
/// A signed zone behind the other steps. The zone with no chain needs debug assertions.
#[cfg(debug_assertions)]
mod signed_zone;
/// The bar of a stranger and the budget of the server that every stranger shares.
mod stranger_budget;
/// The TSIG step of every request, and its refusals.
pub(crate) mod tsig;
/// The condition `key` of the rules of transfers.
mod tsig_rules;
/// The signature of every answer to a signed request.
mod tsig_signed;
mod tsig_updates;
/// The walk of work that nobody waits on. The routes of the walk need debug
/// assertions.
#[cfg(debug_assertions)]
mod walk_groups;

use super::*;
use crate::chase::{
    AliasChain, ChaseHold, Cut, MAX_CHAIN, MAX_DNAME_PROBES, Rebound, Rewrites, dname_rewrites,
    ended_in_zone, held_to_stops, joined_chain, upstream_of_walk,
};
use std::net::SocketAddr;
// Only the tests that need debug assertions read these.
#[cfg(debug_assertions)]
use crate::answer::UNWALKABLE_TEXT;
use crate::cached::{Trigger, from_cache, read_answer};
#[cfg(debug_assertions)]
use crate::chase::{ChaseState, alias_step, chain_failure, held_within, kept_before};
use crate::forward::{Failure, ForwardJudged, Judging, aged_to, forwarder_of};
use crate::policy::{Report, report_of, tests_nothing};
use crate::reply::{
    codes_received, moment_text, one_set_of_any, refused_header, write_answer, written,
};
#[cfg(debug_assertions)]
use crate::route::RouteKind;
use crate::row::chain_json;
use dns_proto::{Edns, ExtendedError, MessageKind, TxtData};
use resolver::{RaceFailure, Resolution, fallback};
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
        self.forward_for(
            request,
            policy,
            seen,
            spend,
            (traced, true),
            &crate::stop::Clock::new(),
        )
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

/// The code and the answer section of one lookup of the flattening task.
async fn looked_up(service: &DnsService, target: &str, qtype: RecordType) -> (Rcode, usize) {
    match service.flatten_lookup(&name_of(target), qtype).await {
        Lookup::Answered { rcode, answers, .. } => (rcode, answers.len()),
        Lookup::Skipped => panic!("{target}: no place"),
    }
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

/// A service whose blocklists hold these names, as one source and the operator's own
/// entries, with these addresses and subnets bypassing every rule.
pub(super) fn blocking(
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
/// Both halves from one list, the way `settings::patterns` builds them: one program out of every
/// rule, and each half then takes the rules that carry the action it is for.
pub(super) fn patterns_of(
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
pub(super) fn rule(pattern: &str, action: blocklist::Action) -> blocklist::RegexRule {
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

/// The question of discovery, as wire bytes.
const DESIGNATION: &[u8] = b"\x04_dns\x08resolver\x04arpa\x00";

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

/// How many times `asked` holds the question of `owner` and `qtype`.
fn heard(asked: &Mutex<Vec<(String, RecordType)>>, owner: &str, qtype: RecordType) -> usize {
    asked
        .lock()
        .unwrap()
        .iter()
        .filter(|(name, rtype)| name == owner && *rtype == qtype)
        .count()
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

/// The moment of the clock of each blocking step of a chase, by the chain store that the chase
/// validates with, as [`crate::stop::Clock::moment_of`] names it. A step runs on the blocking pool,
/// so this is a static of the process, keyed by the store, which is the test's own.
static STEP_CLOCKS: std::sync::Mutex<Vec<(usize, usize)>> = std::sync::Mutex::new(Vec::new());

/// Take the moments of the clocks that the blocking steps of the chases that validate with `chain`
/// took so far. The key is the address of the store, and a later store of the same test can get the
/// address of a dropped one, so a test takes the moments before its own chase too.
pub(crate) fn take_step_clocks(chain: &resolver::Chain) -> Vec<usize> {
    let key = std::ptr::from_ref(chain) as usize;
    let mut held = STEP_CLOCKS.lock().unwrap();
    let mut taken = Vec::new();
    held.retain(|(of, moment)| {
        let ours = *of == key;
        if ours {
            taken.push(*moment);
        }
        !ours
    });
    taken
}

/// Called by the blocking step of a chase that validates with `chain`, with the clock of the step.
pub(super) fn in_step(chain: &resolver::Chain, clock: &crate::stop::Clock) {
    let key = std::ptr::from_ref(chain) as usize;
    STEP_CLOCKS.lock().unwrap().push((key, clock.moment_of()));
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

/// A retry of a query that a test holds before its admission ([`hold_retry`]).
struct RetryHold {
    question: Question<'static>,
    arrived: Arc<tokio::sync::Notify>,
    release: Arc<tokio::sync::Notify>,
}

thread_local! {
    static RETRIES: std::cell::RefCell<Vec<RetryHold>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

/// Hold the next retry of `question` on this thread, after the flight that it read left and
/// before its admission. The first notify says that it got there, and it waits there until the
/// second is notified.
pub(crate) fn hold_retry(
    question: Question<'static>,
) -> (Arc<tokio::sync::Notify>, Arc<tokio::sync::Notify>) {
    let (arrived, release) = (Arc::default(), Arc::default());
    RETRIES.with(|retries| {
        retries.borrow_mut().push(RetryHold {
            question,
            arrived: Arc::clone(&arrived),
            release: Arc::clone(&release),
        });
    });
    (arrived, release)
}

/// Called by the retry of a query of `question`, before its admission.
pub(super) async fn before_retry(question: &Question<'_>) {
    let hold = RETRIES.with(|retries| {
        let mut retries = retries.borrow_mut();
        let at = retries.iter().position(|hold| hold.question == *question)?;
        Some(retries.remove(at))
    });
    if let Some(hold) = hold {
        hold.arrived.notify_one();
        hold.release.notified().await;
    }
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
        clock: &crate::stop::Clock::new(),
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

/// A query log of segments on the disk of `state_root` that may write everything, the way a
/// running server's first commit leaves it, once its run has its ids.
pub(crate) fn query_log(state_root: &std::path::Path) -> query_log::testing::ShownSoon {
    query_log::testing::shown_soon_on_disk(state_root, query_log::Privacy::STORE_ALL)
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
            metrics::Counter::from_arc(
                Arc::clone(&self.count) as Arc<dyn metrics::CounterFn + Send + Sync>
            )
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

/// The rows that the reads of the log see once they see `want` of them, newest first, read the
/// way a page of the API reads them, with every field of each row.
pub(crate) fn wait_for_rows(store: &query_log::LogStore, want: usize) -> Vec<query_log::StoredRow> {
    query_log::testing::rows(store, want)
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

/// What each upstream did in the last hour, and what a reload keeps of it.
mod upstream_report;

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

/// The states in a browse, and the search over every cached name.
mod held_names;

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

/// The cap of connections of a policy, a relayed connection and the list of PROXY senders.
mod connections;

/// The UDP budget of an answer, its truncation, and the padding of each transport.
mod budget;

/// The answers of a zone: the SOA of a denial, empty non-terminals, the addresses of an NS, a
/// stopped zone.
mod zones;

/// The answers of a secondary zone: its SERVFAIL with no copy or an expired one, and EDNS EXPIRE.
mod secondary;

/// A copy past its deadline on the query path, and the two forms of a stop that other tests share.
pub(crate) mod expired;

/// The address sets of ANAME owners, and the lookups of the flattening task.
mod flattening;

/// `reload_zones`, and the aliases and chains that meet a zone in force or a stopped zone.
mod zones_in_force;

/// The answers this server makes itself: additionals, DNAME, cuts and referrals, local aliases and
/// built-in names.
mod local_answers;

/// The blocking test: the lists, the modes, bypass, the switch, the canary, private relay and the
/// setting off.
mod block_answers;

/// The names under `resolver.arpa`: the designation of this node and what blocking does to its
/// target.
mod resolver_name;

/// The rows of built-in names, the report of a block, groups and patterns, and the order of the
/// tests.
mod groups_and_patterns;

/// The second blocking test, on the names inside an answer.
mod cloaking;

/// Upstream doubles and their replies: the case of a reply, a chain with no end, a record out of
/// shape.
mod forward_replies;

/// The time of a chase, the race of candidates, and the judge of a forwarded answer.
mod races;

/// Flushes and probes, the flights of a chase, and the path and the upstream of a row.
mod parent_ds;
mod paths;

/// Spans, the probe of a route, the root keys, wildcard proofs and the clock gate.
mod dnssec;

/// Suffix forwards, an encrypted forward, the health of a forward and the cache generation.
mod forwards;

/// The forward and the cache: the failure cache, reloads, the single flight and clones of a
/// service.
mod cache_reads;

/// The protocol answers: silence, FORMERR, NOTIMP, the flags and every prefix of a query.
mod messages;

/// The rows of the query log.
mod rows;

/// The recursion access list and the answers to a client outside it.
mod recursion_list;

/// Rebinding protection.
mod rebinding;
