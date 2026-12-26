//! The decision on a zone transfer, and its stream.
//!
//! The denial comes first in every group: each refusal has the same client allowed beside it as
//! its control, and each control reads its stream back through `Reader` to the records of the
//! zone.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Instant;

use dns_proto::Serial;
use dns_proto::transfer::{Limits, Mode, Reader, Step, Transferred};
use dns_proto::{
    Class, Edns, IpNet, Message, Name, Opcode, Question, RData, Rcode, Record, RecordType, Ttl,
};

use crate::{DnsService, QueryContext, Relays, Response, Streamed, Transfer, Transport};

// The incremental answers, read back through the strict apply of `zone::testing`, which builds with
// debug assertions alone.
#[cfg(debug_assertions)]
mod ixfr;
// The place of a transfer and the runs in the retained budget, which read the counts of
// `Transfers::reserved`, a hook of the tests with debug assertions.
#[cfg(debug_assertions)]
mod runs;
// The transfers out of the copy of a secondary, and EDNS EXPIRE on their first message.
mod copied;
// The serial that a transfer of a signed zone reads: the served one, not the one of its source.
mod served_serial;
// The transfers of a signed request, each message signed by the seal of its transfer.
mod signed;
// The gate of the transport and its session, the channel, and the transport in the counter and
// the lines.
mod encrypted;
// The padding of the messages of a transfer over TLS and QUIC.
mod padded;

/// The zone of most tests: its apex, a delegation with glue, and names of its own.
pub(super) const EXAMPLE: &str = "$TTL 300\n\
    @     IN SOA ns.example.test. admin.example.test. ( 7 3600 600 604800 300 )\n\
    @     IN NS  ns.example.test.\n\
    ns    IN A   192.0.2.53\n\
    www   IN A   192.0.2.80\n\
    Www2  IN TXT \"a name in its own case\"\n\
    lab   IN NS  ns.lab.example.test.\n\
    ns.lab IN A  192.0.2.54\n";

pub(super) fn nets(list: &[&str]) -> Vec<IpNet> {
    list.iter()
        .map(|net| IpNet::parse(net).expect("a network this test wrote"))
        .collect()
}

/// Transfer rules, one rule for each list of networks.
pub(super) fn rules(each: &[&[&str]]) -> zone::TransferRules {
    zone::TransferRules::new(
        each.iter()
            .map(|from| zone::TransferRule::new(nets(from)).expect("a rule this test wrote"))
            .collect(),
    )
    .expect("rules this test wrote")
}

/// A zone with its `query_from` and its own rules, each `None` where `zone.toml` names none.
pub(super) fn zone_of(
    apex: &str,
    text: &str,
    query_from: Option<&[&str]>,
    transfer: Option<zone::TransferRules>,
) -> zone::Zone {
    zone::Zone::read(
        zone::ZoneId::new(&apex.trim_end_matches('.').replace('.', "-")).expect("an id"),
        Name::from_text(apex).expect("a name this test wrote"),
        text,
    )
    .expect("a zone this test wrote")
    .with_overrides(zone::Overrides::new(None, None, query_from.map(nets)).with_transfer(transfer))
}

/// A set of `zones`, as the binary builds one.
pub(super) fn set(zones: Vec<zone::Zone>) -> Arc<zone::Zones> {
    Arc::new(zone::Zones::new(zones, zone::Served::Upstream).expect("zones this test wrote"))
}

/// Limits with room for the many queries of one test from one client. The tests of the limits
/// set their own.
pub(super) fn roomy() -> super::TransferLimits {
    super::TransferLimits {
        starts: 1_000,
        prefix_starts: 1_000,
        ..super::TransferLimits::default()
    }
}

/// A service with `zones` and the rules of `[zones]`.
pub(super) fn service(zones: Vec<zone::Zone>, transfer: zone::TransferRules) -> DnsService {
    let service = DnsService::new()
        .with_transfer_limits(roomy())
        .with_zones(set(zones))
        .open_to_every_address();
    let settings = crate::Settings {
        zone_transfer: transfer,
        ..service.settings()
    };
    service.built_with(settings)
}

/// The service of most tests: `example.test`, open to 192.0.2.1 by the rules of `[zones]`.
pub(super) fn example() -> DnsService {
    service(
        vec![zone_of("example.test.", EXAMPLE, None, None)],
        rules(&[&["192.0.2.1"]]),
    )
}

pub(super) fn context(client: &str, transport: Transport) -> QueryContext {
    let ip: IpAddr = client.parse().expect("an address this test wrote");
    QueryContext::new(
        crate::tests::peer(SocketAddr::new(ip, 53535)),
        "192.0.2.53:53".parse().expect("an address"),
        transport,
        Edns::DEFAULT_PAYLOAD_SIZE,
        Relays::PLAIN,
    )
}

/// A query for `name` of `qtype`, with an OPT record where `opt` is true.
pub(super) fn query(name: &str, qtype: RecordType, opt: bool) -> Message<'static> {
    let mut message = Message::query(
        0x4242,
        Opcode::QUERY,
        Question {
            name: Name::from_text(name).expect("a name this test wrote"),
            qtype,
            qclass: Class::IN,
        },
    );
    if opt {
        message.edns = Some(Edns::new(1232));
    }
    message
}

/// An AXFR query for `example.test.` with an OPT record.
pub(super) fn axfr() -> Message<'static> {
    query("example.test.", RecordType::AXFR, true)
}

pub(super) fn wire(message: &Message<'_>) -> Vec<u8> {
    let mut out = Vec::new();
    message.write(&mut out).expect("a query this test wrote");
    out
}

/// What the stream entry answers `message` from `ctx`, and the bytes of a single answer.
pub(super) async fn ask(
    service: &DnsService,
    message: &Message<'_>,
    ctx: QueryContext,
) -> (Streamed, Vec<u8>) {
    let mut out = Vec::new();
    let streamed = service.handle_stream(&wire(message), ctx, &mut out).await;
    (streamed, out)
}

/// The single answer of `streamed`, and its Extended DNS Errors with their texts.
pub(super) fn single(streamed: &(Streamed, Vec<u8>)) -> (Message<'static>, Vec<(u16, String)>) {
    let (Streamed::Once(Response::Answered), out) = streamed else {
        panic!("not one answer: {:?}", streamed.0);
    };
    let message = Message::parse(out)
        .expect("an answer that reads")
        .into_owned();
    let codes = message.edns.as_ref().map_or_else(Vec::new, |edns| {
        edns.extended_errors()
            .map(|error| {
                let error = error.expect("a code that reads");
                (error.code().value(), error.text().to_owned())
            })
            .collect()
    });
    (message, codes)
}

/// The code and the Extended DNS Errors of a single answer.
pub(super) fn coded(streamed: &(Streamed, Vec<u8>)) -> (Rcode, Vec<(u16, String)>) {
    let (message, codes) = single(streamed);
    (message.rcode(), codes)
}

/// Code 18 with no text.
pub(super) fn prohibited() -> (Rcode, Vec<(u16, String)>) {
    (Rcode::REFUSED, vec![(18, String::new())])
}

/// The transfer of `streamed`.
pub(super) fn transfer(streamed: (Streamed, Vec<u8>)) -> Transfer {
    match streamed.0 {
        Streamed::Transfer(transfer) => transfer,
        Streamed::Once(response) => panic!("one answer, not a transfer: {response:?}"),
    }
}

/// The answer of a whole stream of `transfer`, as `Reader` gives it in `mode`.
pub(super) fn read_back(transfer: &Transfer, mode: Mode) -> Transferred {
    let limits = Limits {
        records: 1_000_000,
        messages: 100_000,
        octets: 1 << 30,
    };
    let apex = transfer.apex().clone();
    let mut reader = Reader::new(transfer.id(), apex, mode, limits);
    for message in transfer.messages() {
        match reader.read(&message.expect("no record too large")) {
            Ok(Step::More(next)) => reader = next,
            Ok(Step::Done(done)) => return done,
            Err(error) => panic!("the stream does not read: {error}"),
        }
    }
    panic!("the stream ended early: {}", reader.finish());
}

/// Records as a sorted list of their text, so two sets compare.
pub(super) fn sorted<'r>(records: impl IntoIterator<Item = &'r Record<'static>>) -> Vec<String> {
    let mut texts: Vec<String> = records.into_iter().map(ToString::to_string).collect();
    texts.sort();
    texts
}

/// The stream of `transfer` reads back whole, to the records of `Zone::transfer_order`.
pub(super) fn reads_whole(transfer: &Transfer) {
    let Transferred::Whole { soa, records } = read_back(transfer, Mode::Axfr) else {
        panic!("not a whole zone");
    };
    let mut got = records;
    got.push(soa);
    let order: Vec<&Record<'static>> = transfer.zone().transfer_order().collect();
    // The closing SOA is the opening one again, which the reader does not repeat.
    assert_eq!(
        sorted(&got),
        sorted(order[..order.len() - 1].iter().copied())
    );
}

/// A stranger gets one answer for the apex, a name below it and a name outside every zone:
/// REFUSED with code 18 and no record, with RA and AA clear. The same queries from a client that a
/// rule allows get the zone, NOTAUTH with code 20, and the same refusal outside every zone.
#[tokio::test]
async fn a_stranger_gets_the_same_refusal_at_the_apex_below_it_and_outside_every_zone() {
    let service = example();
    for name in ["example.test.", "www.example.test.", "example.com."] {
        let stranger = context("198.51.100.7", Transport::Tcp);
        let asked = ask(&service, &query(name, RecordType::AXFR, true), stranger).await;
        let (message, codes) = single(&asked);
        assert_eq!((message.rcode(), codes), prohibited(), "{name}");
        assert!(message.answers.is_empty() && message.authorities.is_empty());
        assert!(!message.flags.recursion_available(), "{name}");
        assert!(!message.flags.authoritative(), "{name}");
    }
    let allowed = || context("192.0.2.1", Transport::Tcp);
    reads_whole(&transfer(ask(&service, &axfr(), allowed()).await));
    let below = query("www.example.test.", RecordType::AXFR, true);
    let asked = ask(&service, &below, allowed()).await;
    assert_eq!(coded(&asked), (Rcode::NOTAUTH, vec![(20, String::new())]));
    let outside = query("example.com.", RecordType::AXFR, true);
    assert_eq!(
        coded(&ask(&service, &outside, allowed()).await),
        prohibited()
    );
}

/// A client that a rule allows is refused where the `query_from` of the zone leaves it out.
#[tokio::test]
async fn a_client_outside_query_from_is_refused_whatever_the_rules_say() {
    for (list, gets) in [("10.0.0.0/8", false), ("192.0.2.0/24", true)] {
        let service = service(
            vec![zone_of("example.test.", EXAMPLE, Some(&[list]), None)],
            rules(&[&["192.0.2.1"]]),
        );
        let asked = ask(&service, &axfr(), context("192.0.2.1", Transport::Tcp)).await;
        match gets {
            true => reads_whole(&transfer(asked)),
            false => assert_eq!(coded(&asked), prohibited()),
        }
    }
}

/// With the default of `query_from`, the private ranges alone, a secondary outside them that a rule
/// names is refused, and one inside them that the same rule names takes the zone. Break: the world
/// as the default.
#[tokio::test]
async fn the_default_of_query_from_refuses_a_public_secondary_and_takes_a_private_one() {
    let service = DnsService::new()
        .with_transfer_limits(roomy())
        .with_zones(set(vec![zone_of("example.test.", EXAMPLE, None, None)]));
    let settings = crate::Settings {
        zone_transfer: rules(&[&["192.0.2.1", "192.168.1.2"]]),
        ..service.settings()
    };
    let service = service.built_with(settings);
    let outside = ask(&service, &axfr(), context("192.0.2.1", Transport::Tcp)).await;
    assert_eq!(coded(&outside), prohibited());
    let inside = ask(&service, &axfr(), context("192.168.1.2", Transport::Tcp)).await;
    reads_whole(&transfer(inside));
}

/// The requester is the client that a trusted PROXY header names, read canonical. A relay that no
/// rule allows, carrying a client that one allows, gets the zone, the client in the IPv4-mapped
/// form included. The inverse is refused.
#[tokio::test]
async fn the_requester_is_the_client_that_a_trusted_proxy_names() {
    let behind = |relay: &str, claimed: &str| {
        context(relay, Transport::Tcp)
            .with_client_address(claimed.parse().expect("an address"))
            .expect("a claim a rule can name")
            .with_relays(Relays::Ip {
                proxy_header: true,
                http: None,
            })
    };
    let trusting = |relays: &str| {
        let service = example();
        let settings = crate::Settings {
            proxy_protocol_from: nets(&[relays]),
            ..service.settings()
        };
        service.built_with(settings)
    };
    let service = trusting("203.0.113.0/24");
    for claimed in ["192.0.2.1", "::ffff:192.0.2.1"] {
        let asked = ask(&service, &axfr(), behind("203.0.113.9", claimed)).await;
        reads_whole(&transfer(asked));
    }
    let service = trusting("192.0.2.1");
    let asked = ask(&service, &axfr(), behind("192.0.2.1", "198.51.100.7")).await;
    assert_eq!(coded(&asked), prohibited());
}

/// `handle` asks for no transfer: the allowed client over TCP gets REFUSED with code 18 there, and
/// the zone through `handle_stream`.
#[tokio::test]
async fn handle_asks_for_no_transfer() {
    let service = example();
    let mut out = Vec::new();
    let allowed = || context("192.0.2.1", Transport::Tcp);
    let response = service.handle(&wire(&axfr()), allowed(), &mut out).await;
    let (message, codes) = single(&(Streamed::Once(response), out));
    assert_eq!((message.rcode(), codes), prohibited());
    assert!(message.answers.is_empty());
    reads_whole(&transfer(ask(&service, &axfr(), allowed()).await));
}

/// With no session of TLS, plain TCP alone carries a transfer through the stream entry. UDP gets
/// REFUSED with no code, even with an OPT record, and each encrypted transport REFUSED with code 18,
/// because no session says TLS 1.3 and its ALPN. `encrypted.rs` holds the cases with a session.
#[tokio::test]
async fn only_plain_tcp_carries_a_transfer() {
    let service = example();
    for (transport, codes) in [
        (Transport::Udp, (Rcode::REFUSED, vec![])),
        (Transport::Tls, prohibited()),
        (Transport::Https, prohibited()),
        (Transport::Quic, prohibited()),
    ] {
        let asked = ask(&service, &axfr(), context("192.0.2.1", transport)).await;
        assert_eq!(coded(&asked), codes, "{transport:?}");
    }
    let asked = ask(&service, &axfr(), context("192.0.2.1", Transport::Tcp)).await;
    reads_whole(&transfer(asked));
}

/// A record in the answer or the authority section of an AXFR query is FORMERR with no code, to an
/// allowed client and to a stranger alike. A TSIG record meets the TSIG step before the shape: its
/// key is one that this server does not hold, so it gets BADKEY, NOTAUTH with an unsigned record
/// and no code, to both alike. An OPT record alone is the control.
#[tokio::test]
async fn a_fault_of_shape_is_formerr_with_no_code() {
    let service = example();
    let record = |rdata: RData<'static>| {
        Record::new(
            Name::from_text("example.test.").expect("a name"),
            Class::IN,
            Ttl::new(0).expect("a lifetime"),
            rdata,
        )
    };
    let address = || record(RData::A([192, 0, 2, 9].into()));
    let mut faults = Vec::new();
    let mut answer = axfr();
    answer.answers.push(address());
    faults.push(answer);
    let mut authority = axfr();
    authority.authorities.push(address());
    faults.push(authority);
    let faults: Vec<Vec<u8>> = faults.iter().map(|fault| wire(fault)).collect();
    // A TSIG record after the OPT record, as a signed query carries it (RFC 8945 section 5.2):
    // the root as the name of the algorithm, a time, a fudge, no MAC, the ID, no error and no
    // other data.
    let mut signed = wire(&axfr());
    let count = u16::from_be_bytes([signed[10], signed[11]]) + 1;
    signed[10..12].copy_from_slice(&count.to_be_bytes());
    signed.extend_from_slice(&[0, 0, 250, 0, 255, 0, 0, 0, 0, 0, 17]);
    signed.extend_from_slice(&[0, 0, 0, 0, 0, 0, 1, 1, 44, 0, 0, 0x42, 0x42, 0, 0, 0, 0]);
    for fault in &faults {
        for client in ["192.0.2.1", "198.51.100.7"] {
            let mut out = Vec::new();
            let ctx = context(client, Transport::Tcp);
            let streamed = service.handle_stream(fault, ctx, &mut out).await;
            assert_eq!(
                coded(&(streamed, out)),
                (Rcode::FORMERR, vec![]),
                "{client}"
            );
        }
    }
    for client in ["192.0.2.1", "198.51.100.7"] {
        let mut out = Vec::new();
        let ctx = context(client, Transport::Tcp);
        let streamed = service.handle_stream(&signed, ctx, &mut out).await;
        assert!(matches!(streamed, Streamed::Once(Response::Answered)));
        let found = dns_proto::tsig::find(&out)
            .expect("a refusal that reads")
            .expect("a TSIG record");
        assert_eq!(found.record().error(), dns_proto::tsig::TsigError::BADKEY);
        assert!(found.record().mac().is_empty(), "{client}");
        let refusal = Message::parse(&out).expect("a refusal");
        assert_eq!(refusal.rcode(), Rcode::NOTAUTH, "{client}");
        let codes = refusal
            .edns
            .iter()
            .flat_map(|edns| edns.extended_errors())
            .count();
        assert_eq!(codes, 0, "{client}: no code");
    }
    let asked = ask(&service, &axfr(), context("192.0.2.1", Transport::Tcp)).await;
    reads_whole(&transfer(asked));
}

/// The rules of a zone's `zone.toml` replace those of `[zones]` whole: a zone with none takes the
/// rules of `[zones]`, a zone with its own takes those alone, and an empty list of its own closes
/// the zone under open rules of `[zones]`. Across rules, any one allows.
#[tokio::test]
async fn the_rules_of_a_zone_replace_those_of_zones_whole() {
    let (of_zones, of_zone) = ("192.0.2.1", "192.0.2.2");
    for (own, allowed) in [
        (None, vec![of_zones]),
        (Some(rules(&[&[of_zone]])), vec![of_zone]),
        (Some(rules(&[])), vec![]),
    ] {
        let service = service(
            vec![zone_of("example.test.", EXAMPLE, None, own.clone())],
            rules(&[&[of_zones]]),
        );
        for client in [of_zones, of_zone] {
            let asked = ask(&service, &axfr(), context(client, Transport::Tcp)).await;
            let transferred = matches!(asked.0, Streamed::Transfer(_));
            assert_eq!(transferred, allowed.contains(&client), "{own:?} {client}");
        }
    }
    let service = service(
        vec![zone_of("example.test.", EXAMPLE, None, None)],
        rules(&[&["192.0.2.1"], &["192.0.2.2"]]),
    );
    for (client, transferred) in [
        ("192.0.2.1", true),
        ("192.0.2.2", true),
        ("192.0.2.3", false),
    ] {
        let asked = ask(&service, &axfr(), context(client, Transport::Tcp)).await;
        let got = matches!(asked.0, Streamed::Transfer(_));
        assert_eq!(got, transferred, "{client}");
    }
}

/// An Extended DNS Error goes out only where the query carried an OPT record.
#[tokio::test]
async fn a_code_goes_out_only_where_the_query_had_an_opt_record() {
    let service = example();
    for (opt, codes) in [(false, vec![]), (true, vec![(18, String::new())])] {
        let stranger = context("198.51.100.7", Transport::Tcp);
        let asked = ask(
            &service,
            &query("example.test.", RecordType::AXFR, opt),
            stranger,
        )
        .await;
        let (message, got) = single(&asked);
        assert_eq!(message.edns.is_some(), opt);
        assert_eq!((message.rcode(), got), (Rcode::REFUSED, codes));
    }
}

/// A query that is no transfer gets from `handle_stream` exactly the bytes that `handle` gives.
#[tokio::test]
async fn handle_stream_answers_an_ordinary_query_as_handle_does() {
    let service = example();
    let ordinary = query("www.example.test.", RecordType::A, true);
    let mut out = Vec::new();
    let allowed = || context("192.0.2.1", Transport::Tcp);
    let response = service.handle(&wire(&ordinary), allowed(), &mut out).await;
    let (streamed, streamed_out) = ask(&service, &ordinary, allowed()).await;
    assert!(matches!(streamed, Streamed::Once(once) if once == response));
    assert_eq!(streamed_out, out);
    assert_eq!(Message::parse(&out).expect("an answer").answers.len(), 1);
}

/// A zone that `example.test` delegates at `lab`, or holds below its own names.
fn hosted(apex: &str, query_from: &[&str]) -> zone::Zone {
    let text = format!(
        "$TTL 300\n@ IN SOA ns.{apex} admin.{apex} ( 1 3600 600 604800 300 )\n\
         @ IN NS ns.{apex}\nns IN A 192.0.2.54\n"
    );
    zone_of(apex, &text, Some(query_from), None)
}

/// A hosted zone below the zone keeps its secrets, at a cut of the zone, below a cut and
/// with no cut: a client allowed by `example.test` and outside the `query_from` of the zone below
/// gets REFUSED with the text of the descendant. Inside that list, it gets the zone. A descendant
/// turned off refuses nothing, and a stopped one still refuses.
#[tokio::test]
async fn a_descendant_keeps_its_secrets() {
    let narrow = &["10.1.0.0/24"];
    for apex in [
        "lab.example.test.",
        "x.lab.example.test.",
        "www.example.test.",
    ] {
        for (list, refused) in [(narrow, true), (&["192.0.2.0/24"], false)] {
            let service = service(
                vec![
                    zone_of("example.test.", EXAMPLE, None, None),
                    hosted(apex, list),
                ],
                rules(&[&["192.0.2.1"]]),
            );
            let asked = ask(&service, &axfr(), context("192.0.2.1", Transport::Tcp)).await;
            match refused {
                true => assert_eq!(
                    coded(&asked),
                    (Rcode::REFUSED, vec![(18, super::DESCENDANT.to_owned())]),
                    "{apex}"
                ),
                false => reads_whole(&transfer(asked)),
            }
        }
    }
    let zones = |below: zone::Zone| set(vec![zone_of("example.test.", EXAMPLE, None, None), below]);
    let off = zones(hosted("lab.example.test.", narrow).with_enabled(false));
    let id = zone::ZoneId::new("lab-example-test").expect("an id");
    let stopped =
        zones(hosted("lab.example.test.", narrow)).with_stopped(&[(id, Arc::from("a test"))]);
    for (zones, refused) in [(off, false), (Arc::new(stopped), true)] {
        let service = example().with_zones(zones);
        let asked = ask(&service, &axfr(), context("192.0.2.1", Transport::Tcp)).await;
        assert_eq!(matches!(asked.0, Streamed::Once(_)), refused);
    }
}

/// A stub reads as a name outside every zone, at the name of the stub, which is a cut of the
/// primary, and below it. The same names without the stub are names of the primary.
#[tokio::test]
async fn a_stub_reads_as_a_name_outside_every_zone() {
    let apex = Name::from_text("lab.example.test.").expect("a name");
    let text = "lab.example.test. 300 IN NS ns.lab.example.test.\n\
                ns.lab.example.test. 300 IN A 192.0.2.54\n";
    let servers = zone::StubServers::read(&apex, text).expect("the servers of a stub");
    for enabled in [true, false] {
        let stub = zone::StubZone::new(
            zone::ZoneId::new("lab-example-test").expect("an id"),
            apex.clone(),
            enabled,
            zone::StubSource::Static(servers.clone()),
        )
        .expect("a stub");
        let service = example();
        let stubs = zone::Stubs::new(vec![stub], &service.settings().zones).expect("stubs");
        let settings = crate::Settings {
            stubs: Arc::new(stubs),
            ..service.settings()
        };
        let service = service.built_with(settings);
        let mut names = vec!["lab.example.test."];
        if enabled {
            names.push("x.lab.example.test.");
        }
        for name in names {
            let asked = ask(
                &service,
                &query(name, RecordType::AXFR, true),
                context("192.0.2.1", Transport::Tcp),
            )
            .await;
            assert_eq!(coded(&asked), prohibited(), "{name} {enabled}");
        }
    }
    let service = example();
    for name in ["lab.example.test.", "x.lab.example.test."] {
        let asked = ask(
            &service,
            &query(name, RecordType::AXFR, true),
            context("192.0.2.1", Transport::Tcp),
        )
        .await;
        assert_eq!(
            coded(&asked),
            (Rcode::NOTAUTH, vec![(20, String::new())]),
            "{name}"
        );
    }
}

/// A zone turned off is no zone, and neither is a zone that this build serves itself.
#[tokio::test]
async fn a_zone_turned_off_or_built_in_is_no_zone() {
    let off = example().with_zones(set(vec![
        zone_of("example.test.", EXAMPLE, None, None).with_enabled(false),
    ]));
    let asked = ask(&off, &axfr(), context("192.0.2.1", Transport::Tcp)).await;
    assert_eq!(coded(&asked), prohibited());
    // A zone turned off below an allowed zone is no name of that zone either: no NOTAUTH.
    let below = example().with_zones(set(vec![
        zone_of("example.test.", EXAMPLE, None, None),
        hosted("lab.example.test.", &["192.0.2.0/24"]).with_enabled(false),
    ]));
    let lab = query("lab.example.test.", RecordType::AXFR, true);
    let asked = ask(&below, &lab, context("192.0.2.1", Transport::Tcp)).await;
    assert_eq!(coded(&asked), prohibited());
    let built_in =
        Arc::new(zone::Zones::new(Vec::new(), zone::Served::Locally).expect("the built-in zones"));
    let served = example().with_zones(built_in);
    let reverse = query("10.in-addr.arpa.", RecordType::AXFR, true);
    let asked = ask(&served, &reverse, context("192.0.2.1", Transport::Tcp)).await;
    assert_eq!(coded(&asked), prohibited());
    // The control: an operator's zone at the same apex transfers.
    let text = "$TTL 300\n@ IN SOA ns.example.test. admin.example.test. ( 1 3600 600 604800 300 )\n\
                @ IN NS ns.example.test.\n";
    let operator = example().with_zones(set(vec![zone_of("10.in-addr.arpa.", text, None, None)]));
    reads_whole(&transfer(
        ask(&operator, &reverse, context("192.0.2.1", Transport::Tcp)).await,
    ));
}

/// A stopped zone answers SERVFAIL with no code to a client that it allows, and a zone with an
/// ANAME REFUSED with its text. A stranger gets the refusal of a stranger for both, because the
/// client comes first. The zone as a copy past its deadline, with no stop published, answers as the
/// stopped zone. A frozen zone transfers. Break: the read of `zone.stopped()` alone in the decision
/// of a transfer streams the copy past its deadline.
#[tokio::test]
async fn the_state_of_a_zone_answers_an_allowed_client_alone() {
    let id = || zone::ZoneId::new("example-test").expect("an id");
    let stopped = |how| {
        let served = set(vec![zone_of("example.test.", EXAMPLE, None, None)]);
        let (stopped, _cells) =
            crate::tests::expired::stopped_as(&served, &[(id(), Arc::from("a test"))], how);
        example().with_zones(Arc::new(stopped))
    };
    let published = stopped(crate::tests::expired::Stop::Published);
    let expired = stopped(crate::tests::expired::Stop::Expired);
    let aname = format!("{EXAMPLE}flat IN ANAME www.example.test.\n");
    let aname = example().with_zones(set(vec![zone_of("example.test.", &aname, None, None)]));
    for (service, allowed) in [
        (&published, (Rcode::SERVFAIL, vec![])),
        (&expired, (Rcode::SERVFAIL, vec![])),
        (
            &aname,
            (Rcode::REFUSED, vec![(18, super::ANAME.to_owned())]),
        ),
    ] {
        let asked = ask(service, &axfr(), context("192.0.2.1", Transport::Tcp)).await;
        assert_eq!(coded(&asked), allowed);
        let asked = ask(service, &axfr(), context("198.51.100.7", Transport::Tcp)).await;
        assert_eq!(coded(&asked), prohibited());
    }
    let freeze = zone::journal::Frozen {
        sequence: 1,
        serial: Serial::new(7),
        since: 0,
    };
    let frozen =
        set(vec![zone_of("example.test.", EXAMPLE, None, None)]).with_frozen(&[(id(), freeze)]);
    let frozen = example().with_zones(Arc::new(frozen));
    reads_whole(&transfer(
        ask(&frozen, &axfr(), context("192.0.2.1", Transport::Tcp)).await,
    ));
}

/// A zone with a signing policy and no signed form, and a name that the set withholds under a wider
/// zone, answer SERVFAIL to a client that they allow: a transfer of the whole zone and of its
/// changes, over UDP and over TCP. Nothing of the source and of the wider zone goes out. Break:
/// `Zone::stopped` with no look at the policy.
#[tokio::test]
async fn a_zone_that_waits_for_its_signature_gives_no_transfer() {
    let policy = zone::SigningPolicy::new(
        zone::PolicyAlgorithm::EcdsaP256Sha256,
        zone::signed_file::Denial::Nsec,
        14,
        false,
    );
    let zone = zone_of("example.test.", EXAMPLE, None, None);
    let overrides = zone.overrides().clone().with_signing(Some(policy));
    let waits = example().with_zones(set(vec![zone.with_overrides(overrides)]));
    let wide = "$TTL 300\n@ IN SOA ns.example.test. admin.example.test. ( 1 3600 600 604800 300 )\n\
                @ IN NS ns.example.test.\n*.example IN A 192.0.2.77\n";
    let apex = Name::from_text("example.test.").expect("a name");
    let withheld =
        set(vec![zone_of("test.", wide, None, None)]).with_withheld(&[(apex, Arc::from("a test"))]);
    let withheld = example().with_zones(Arc::new(withheld));
    for (case, service) in [("waits", waits), ("withheld", withheld)] {
        for (kind, message) in [("AXFR", axfr()), ("IXFR", ixfr(SERIAL - 1))] {
            let asked = ask(&service, &message, context("192.0.2.1", Transport::Tcp)).await;
            assert_eq!(coded(&asked), (Rcode::SERVFAIL, vec![]), "{case}, {kind}");
        }
        let settings = crate::Settings {
            ixfr: crate::Ixfr::Incremental,
            ..service.settings()
        };
        let service = service.built_with(settings).open_to_every_address();
        // A whole zone over UDP is refused before the zone is looked up.
        for (message, code) in [
            (axfr(), Rcode::REFUSED),
            (ixfr(SERIAL - 1), Rcode::SERVFAIL),
        ] {
            let mut out = Vec::new();
            let udp = context("192.0.2.1", Transport::Udp);
            service.handle(&wire(&message), udp, &mut out).await;
            let answer = Message::parse(&out).expect("an answer");
            assert_eq!(answer.rcode(), code, "{case} over UDP");
            assert!(answer.answers.is_empty(), "{case} over UDP");
        }
    }
}

/// A transfer writes one row, with qtype 252, NOERROR and no count of records, and a refusal its
/// row with its code. Each REFUSED and NOTAUTH answer to a transfer counts under the reason
/// `transfer`, and a FORMERR does not.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_transfer_writes_one_row_and_counts_its_refusals() {
    let dir = tempfile::tempdir().expect("a directory");
    let telemetry = crate::tests::query_log(dir.path());
    let service = example().with_query_log(telemetry.log.clone());
    let tally = crate::tests::browsing::Tally::default();
    let mut malformed = axfr();
    malformed.answers.push(Record::new(
        Name::from_text("example.test.").expect("a name"),
        Class::IN,
        Ttl::new(0).expect("a lifetime"),
        RData::A([192, 0, 2, 9].into()),
    ));
    let queries = [
        (axfr(), "192.0.2.1"),
        (axfr(), "198.51.100.7"),
        (
            query("www.example.test.", RecordType::AXFR, true),
            "192.0.2.1",
        ),
        (malformed, "192.0.2.1"),
    ];
    metrics::with_local_recorder(&tally, || {
        tokio::task::block_in_place(|| {
            tokio::runtime::Handle::current().block_on(async {
                for (message, client) in &queries {
                    let _ = ask(&service, message, context(client, Transport::Tcp)).await;
                }
            });
        });
    });
    let refused = tally.of("dns_refused_total", Some(("reason", "transfer")));
    assert_eq!(refused, 2);
    let rows = crate::tests::wait_for_rows(&telemetry.store, 4);
    let mut codes: Vec<(u16, u16, u32)> = rows
        .iter()
        .map(|row| (row.qtype, row.rcode, row.answers))
        .collect();
    codes.sort_unstable();
    assert_eq!(
        codes,
        vec![(252, 0, 0), (252, 1, 0), (252, 5, 0), (252, 9, 0)]
    );
}

/// The SOA record of a client of `example.test.` at `serial`.
fn soa_at(owner: &str, class: Class, serial: u32) -> Record<'static> {
    Record::new(
        Name::from_text(owner).expect("a name"),
        class,
        Ttl::new(300).expect("a lifetime"),
        RData::Soa(dns_proto::Soa {
            mname: Name::from_text("ns.example.test.").expect("a name"),
            rname: Name::from_text("admin.example.test.").expect("a name"),
            serial: Serial::new(serial),
            refresh: 3600,
            retry: 600,
            expire: 604_800,
            minimum: 300,
        }),
    )
}

/// An IXFR query for `example.test.` from a client at `serial`.
fn ixfr(serial: u32) -> Message<'static> {
    let mut message = query("example.test.", RecordType::IXFR, true);
    message
        .authorities
        .push(soa_at("example.test.", Class::IN, serial));
    message
}

/// The serial of `example.test.` in [`EXAMPLE`].
const SERIAL: u32 = 7;

/// An IXFR at the serial of the zone, or ahead of it inside half the serial space, gets one
/// message with the SOA of the zone: NOERROR, AA set, RA clear, the question of type IXFR and an
/// OPT record. The reader reads it as current. One behind gets the whole zone.
#[tokio::test]
async fn an_ixfr_at_or_ahead_of_the_serial_gets_one_soa() {
    let service = example();
    let allowed = || context("192.0.2.1", Transport::Tcp);
    for client in [SERIAL, SERIAL + 1, SERIAL.wrapping_add((1 << 31) - 1)] {
        let asked = ask(&service, &ixfr(client), allowed()).await;
        let (message, codes) = single(&asked);
        assert_eq!(
            (message.rcode(), codes),
            (Rcode::NOERROR, vec![]),
            "{client}"
        );
        assert!(message.flags.authoritative() && !message.flags.recursion_available());
        assert_eq!(message.questions[0].qtype, RecordType::IXFR);
        assert!(message.edns.is_some());
        let zone = service.settings().zones;
        let zone = zone
            .at_apex(&Name::from_text("example.test.").expect("a name"))
            .expect("the zone");
        assert_eq!(
            message.answers.iter().collect::<Vec<_>>(),
            zone.transfer_order().take(1).collect::<Vec<_>>()
        );
        let mode = Mode::Ixfr {
            serial: Serial::new(client),
            datagram: false,
        };
        let reader = Reader::new(
            0x4242,
            zone.apex().clone(),
            mode,
            Limits {
                records: 10,
                messages: 10,
                octets: 1 << 20,
            },
        );
        assert!(
            matches!(
                reader.read(&asked.1),
                Ok(Step::Done(Transferred::Current { .. }))
            ),
            "{client}"
        );
    }
    let behind = transfer(ask(&service, &ixfr(SERIAL - 1), allowed()).await);
    assert_eq!(behind.kind(), crate::TransferKind::IxfrWhole);
}

/// An IXFR behind the serial gets the whole zone in the form of AXFR, with its question of type
/// IXFR, and so does one at a distance of exactly 2^31, where neither serial is ahead.
#[tokio::test]
async fn an_ixfr_behind_or_half_the_space_away_gets_the_whole_zone() {
    let service = example();
    for client in [SERIAL - 1, SERIAL.wrapping_add(1 << 31)] {
        let whole = transfer(
            ask(
                &service,
                &ixfr(client),
                context("192.0.2.1", Transport::Tcp),
            )
            .await,
        );
        assert_eq!(whole.kind(), crate::TransferKind::IxfrWhole, "{client}");
        let first = whole
            .messages()
            .next()
            .expect("a message")
            .expect("no record too large");
        let first = Message::parse(&first).expect("a message");
        assert_eq!(first.questions[0].qtype, RecordType::IXFR);
        let mode = Mode::Ixfr {
            serial: Serial::new(client),
            datagram: false,
        };
        let Transferred::Whole { soa, records } = read_back(&whole, mode) else {
            panic!("not the whole zone for {client}");
        };
        let mut got = records;
        got.push(soa);
        let order: Vec<&Record<'static>> = whole.zone().transfer_order().collect();
        assert_eq!(
            sorted(&got),
            sorted(order[..order.len() - 1].iter().copied())
        );
    }
}

/// The authority section of an IXFR holds exactly one SOA of class IN at the name of the question.
/// None, two, an NS, an SOA at another name or of class CH, and a record in the answer section are
/// FORMERR. The name in another case is the same name.
#[tokio::test]
async fn the_authority_of_an_ixfr_is_one_soa_at_its_name() {
    let service = example();
    let ns = Record::new(
        Name::from_text("example.test.").expect("a name"),
        Class::IN,
        Ttl::new(300).expect("a lifetime"),
        RData::Ns(Name::from_text("ns.example.test.").expect("a name")),
    );
    let with = |authorities: Vec<Record<'static>>, answers: Vec<Record<'static>>| {
        let mut message = query("example.test.", RecordType::IXFR, true);
        message.authorities = authorities;
        message.answers = answers;
        message
    };
    let soa = |owner: &str, class: Class| soa_at(owner, class, SERIAL);
    let faults = [
        with(vec![], vec![]),
        with(
            vec![
                soa("example.test.", Class::IN),
                soa("example.test.", Class::IN),
            ],
            vec![],
        ),
        with(vec![ns.clone()], vec![]),
        with(vec![soa("other.test.", Class::IN)], vec![]),
        with(vec![soa("example.test.", Class::CH)], vec![]),
        with(vec![soa("example.test.", Class::IN)], vec![ns]),
    ];
    for (at, fault) in faults.iter().enumerate() {
        let asked = ask(&service, fault, context("192.0.2.1", Transport::Tcp)).await;
        assert_eq!(coded(&asked), (Rcode::FORMERR, vec![]), "case {at}");
    }
    let good = with(vec![soa("EXAMPLE.test.", Class::IN)], vec![]);
    let asked = ask(&service, &good, context("192.0.2.1", Transport::Tcp)).await;
    assert_eq!(coded(&asked), (Rcode::NOERROR, vec![]));
}

/// An IXFR over UDP is refused with no code, and over DNS over TLS with code 18, and a stranger
/// learns no serial: REFUSED with code 18 at the serial of the zone.
#[tokio::test]
async fn an_ixfr_off_plain_tcp_or_from_a_stranger_is_refused() {
    let service = example();
    for (client, transport, codes) in [
        ("192.0.2.1", Transport::Udp, (Rcode::REFUSED, vec![])),
        ("192.0.2.1", Transport::Tls, prohibited()),
        ("198.51.100.7", Transport::Tcp, prohibited()),
    ] {
        let asked = ask(&service, &ixfr(SERIAL), context(client, transport)).await;
        assert_eq!(coded(&asked), codes, "{client} {transport:?}");
        assert!(single(&asked).0.answers.is_empty());
    }
    let asked = ask(
        &service,
        &ixfr(SERIAL),
        context("192.0.2.1", Transport::Tcp),
    )
    .await;
    assert_eq!(single(&asked).0.answers.len(), 1);
}

/// The tests of the limits, on the counts alone with an explicit clock, and through the decision.
mod limits {
    use super::super::{Limit, TransferLimits, Transfers};
    use super::*;
    use std::time::Duration;

    fn ip(text: &str) -> IpAddr {
        text.parse().expect("an address this test wrote")
    }

    /// A service of `zones`, open to every address, under `limits`.
    fn open(zones: Vec<zone::Zone>, limits: TransferLimits) -> DnsService {
        service(zones, rules(&[&["0.0.0.0/0", "::/0"]])).with_transfer_limits(limits)
    }

    fn of_example(limits: TransferLimits) -> DnsService {
        open(vec![zone_of("example.test.", EXAMPLE, None, None)], limits)
    }

    /// What the decision answers an AXFR of `example.test.` from `client`.
    async fn from(service: &DnsService, client: &str) -> (Streamed, Vec<u8>) {
        ask(service, &axfr(), context(client, Transport::Tcp)).await
    }

    fn busy(asked: &(Streamed, Vec<u8>)) -> bool {
        matches!(asked.0, Streamed::Once(_)) && coded(asked) == (Rcode::SERVFAIL, vec![])
    }

    /// Ten transfers at once on the server, and two for one address and for one prefix. A dropped
    /// transfer gives its place back, and its version with it.
    #[tokio::test]
    async fn the_places_of_the_server_of_an_address_and_of_a_prefix() {
        let service = of_example(roomy());
        let mut held = Vec::new();
        for n in 0..10 {
            held.push(transfer(from(&service, &format!("10.0.{n}.1")).await));
        }
        assert!(busy(&from(&service, "10.0.10.1").await), "the eleventh");
        held.pop();
        let eleventh = transfer(from(&service, "10.0.10.1").await);
        drop((held, eleventh));
        assert_eq!(service.inner.transfers.holding(), (0, 0));
        let two: Vec<Transfer> = vec![
            transfer(from(&service, "10.9.0.1").await),
            transfer(from(&service, "10.9.0.1").await),
        ];
        assert!(
            busy(&from(&service, "10.9.0.1").await),
            "the third of one address"
        );
        assert!(
            busy(&from(&service, "10.9.0.2").await),
            "the third of one prefix"
        );
        assert!(matches!(
            from(&service, "10.9.1.1").await.0,
            Streamed::Transfer(_)
        ));
        drop(two);
    }

    /// `DnsService::transfer_places` reads the places of an address and of its prefix, which the
    /// plan of the NOTIFY rounds reads. Two transfers of one address read 2 and 2, and another
    /// address of the prefix reads 0 and 1 for one of its own. A dropped transfer gives its place
    /// back. The IPv6 form of an IPv4 address reads the same, and an IPv6 prefix is a `/56`.
    #[tokio::test]
    async fn the_places_that_a_client_and_its_prefix_hold() {
        let service = of_example(roomy());
        let places = |client: &str| service.transfer_places(ip(client));
        let read = |address, prefix| crate::TransferPlaces { address, prefix };
        assert_eq!(places("192.0.2.1"), read(0, 0));
        let first = transfer(from(&service, "192.0.2.1").await);
        assert_eq!(places("192.0.2.1"), read(1, 1));
        let second = transfer(from(&service, "192.0.2.1").await);
        assert_eq!(places("192.0.2.1"), read(2, 2));
        assert_eq!(places("::ffff:192.0.2.1"), read(2, 2));
        assert_eq!(places("192.0.2.2"), read(0, 2));
        drop((first, second));
        let other = transfer(from(&service, "192.0.2.2").await);
        assert_eq!(places("192.0.2.1"), read(0, 1));
        assert_eq!(places("192.0.2.2"), read(1, 1));
        assert_eq!(places("192.0.3.1"), read(0, 0));
        drop(other);
        assert_eq!(places("192.0.2.2"), read(0, 0));
        let six = transfer(from(&service, "2001:db8:0:1::1").await);
        assert_eq!(places("2001:db8:0:ff::2"), read(0, 1));
        assert_eq!(places("2001:db8:0:100::1"), read(0, 0));
        drop(six);
    }

    /// The limits of a transfer keep their `/24` and `/56` whatever the grouping of the policy
    /// says, because they limit the peers of this server, not its clients. With `"32/128"` in
    /// force, a transfer of 192.0.2.1 holds a place of the prefix of 192.0.2.2 and none of
    /// 192.0.3.1, and one of `2001:db8:0:1::1` a place of the prefix of `2001:db8:0:ff::2` and none
    /// of `2001:db8:0:100::1`. Break: `Key::of` of the transfer limits that groups by the setting.
    #[tokio::test]
    async fn the_limits_of_a_transfer_keep_the_24_under_any_rate_prefix() {
        let service = of_example(roomy());
        let mut settings = service.settings();
        settings.rate_prefix = crate::rate::Grouping::of_lengths(32, 128);
        service.reload(
            tadoru_core::Revision::new(service.revision().value() + 1),
            settings,
        );
        let places = |client: &str| service.transfer_places(ip(client));
        let read = |address, prefix| crate::TransferPlaces { address, prefix };
        let four = transfer(from(&service, "192.0.2.1").await);
        assert_eq!(places("192.0.2.1"), read(1, 1));
        assert_eq!(places("192.0.2.2"), read(0, 1));
        assert_eq!(places("192.0.3.1"), read(0, 0));
        let six = transfer(from(&service, "2001:db8:0:1::1").await);
        assert_eq!(places("2001:db8:0:ff::2"), read(0, 1));
        assert_eq!(places("2001:db8:0:100::1"), read(0, 0));
        drop((four, six));
    }

    /// The places count every transfer that runs, whatever it holds: a place alone, a place that
    /// holds a run of differences of an incremental transfer, and one that holds a version of its
    /// zone. Each reads 1 for the address and the prefix, and two read 2. Another address of the
    /// prefix reads them in its prefix alone. Break: count the holders of the versions in place of
    /// the places, and the place alone and the run read 0.
    #[test]
    fn the_places_count_a_place_a_run_and_a_version() {
        let zone = Arc::new(zone_of("example.test.", EXAMPLE, None, None));
        let counts = Arc::new(Transfers::new(roomy()));
        let (client, other) = (ip("192.0.2.1"), ip("192.0.2.2"));
        let read = |address, prefix| crate::TransferPlaces { address, prefix };
        counts.start(client, Instant::now());
        let place = counts.place(client, Instant::now()).expect("a place");
        assert_eq!(counts.places_of(client), read(1, 1));
        let run = place.with_run(4096).expect("room for the run");
        assert_eq!(counts.places_of(client), read(1, 1));
        let version = counts
            .place(client, Instant::now())
            .expect("a place")
            .with_version(&zone)
            .expect("room for the version");
        assert_eq!(counts.places_of(client), read(2, 2));
        assert_eq!(counts.places_of(other), read(0, 2));
        drop(run);
        assert_eq!(counts.places_of(client), read(1, 1));
        drop(version);
        assert_eq!(counts.places_of(client), read(0, 0));
    }

    /// The starts of one address count every transfer query on plain TCP, a FORMERR and a refusal
    /// included, and their limit is enforced after the checks of the client. The seventh query of a
    /// minute keeps its FORMERR where it is malformed, and its REFUSED where no rule allows it.
    /// Allowed and valid, it gets SERVFAIL. The sixth, allowed and valid, transfers.
    #[tokio::test]
    async fn the_seventh_start_keeps_a_code_decided_before_the_limit() {
        let mut malformed = axfr();
        malformed
            .authorities
            .push(soa_at("example.test.", Class::IN, 1));
        let closed = query("closed.test.", RecordType::AXFR, true);
        for (seventh, code) in [
            (&malformed, Rcode::FORMERR),
            (&closed, Rcode::REFUSED),
            (&axfr(), Rcode::SERVFAIL),
        ] {
            let service = open(
                vec![
                    zone_of("example.test.", EXAMPLE, None, None),
                    zone_of(
                        "closed.test.",
                        &EXAMPLE.replace("example.test", "closed.test"),
                        None,
                        Some(rules(&[])),
                    ),
                ],
                TransferLimits::default(),
            );
            for sixth in 1..=6 {
                let asked = from(&service, "192.0.2.1").await;
                assert!(matches!(asked.0, Streamed::Transfer(_)), "start {sixth}");
            }
            let asked = ask(&service, seventh, context("192.0.2.1", Transport::Tcp)).await;
            assert_eq!(coded(&asked).0, code);
            // An IXFR that would be current spends the starts too.
            let mut current = query("example.test.", RecordType::IXFR, true);
            current
                .authorities
                .push(soa_at("example.test.", Class::IN, 7));
            let asked = ask(&service, &current, context("192.0.2.1", Transport::Tcp)).await;
            assert_eq!(coded(&asked).0, Rcode::SERVFAIL);
        }
    }

    /// The window of the starts is a minute, and a prefix gets twelve. An address that is the first
    /// address of its own prefix keeps two counts: it gets its sixth start and loses its seventh,
    /// where one shared count would lose its fourth.
    #[test]
    fn the_starts_of_an_address_and_of_its_prefix_are_two_counts() {
        let now = Instant::now();
        for base in ["192.0.2.0", "2001:db8::"] {
            let counts = Transfers::new(TransferLimits::default());
            for start in 1..=6 {
                counts.start(ip(base), now);
                assert_eq!(
                    counts.starts_within(ip(base), now),
                    Ok(()),
                    "{base} {start}"
                );
            }
            counts.start(ip(base), now);
            assert_eq!(counts.starts_within(ip(base), now), Err(Limit::Starts));
            counts.start(ip(base), now + Duration::from_secs(60));
            assert_eq!(
                counts.starts_within(ip(base), now + Duration::from_secs(60)),
                Ok(())
            );
        }
        let counts = Transfers::new(TransferLimits::default());
        for n in 1..=12 {
            counts.start(ip(&format!("192.0.2.{n}")), now);
        }
        assert_eq!(counts.starts_within(ip("192.0.2.12"), now), Ok(()));
        counts.start(ip("192.0.2.13"), now);
        assert_eq!(
            counts.starts_within(ip("192.0.2.13"), now),
            Err(Limit::Starts)
        );
    }

    /// A transfer starts only where what is left of the octets of the hour holds one message of
    /// 65,535 octets. With 65,534 left the client is busy. With 65,535 left it is admitted, and
    /// gives its first message. The hour ends.
    #[tokio::test]
    async fn a_client_with_less_than_a_message_left_is_busy() {
        const LIMIT: u64 = 1 << 20;
        let limits = TransferLimits {
            octets: LIMIT,
            ..roomy()
        };
        let now = Instant::now();
        let service = of_example(limits);
        service
            .inner
            .transfers
            .spend(ip("192.0.2.1"), LIMIT - 65_534, now);
        assert!(busy(&from(&service, "192.0.2.1").await), "65,534 left");
        let service = of_example(limits);
        service
            .inner
            .transfers
            .spend(ip("192.0.2.1"), LIMIT - 65_535, now);
        let admitted = transfer(from(&service, "192.0.2.1").await);
        assert!(
            admitted
                .messages()
                .next()
                .is_some_and(|first| first.is_ok()),
            "65,535 left gives the first message"
        );
        drop(admitted);
        service.inner.transfers.spend(ip("192.0.2.1"), 1, now);
        assert!(busy(&from(&service, "192.0.2.1").await));
        let zone = Arc::clone(
            service
                .settings()
                .zones
                .at_apex(&Name::from_text("example.test.").expect("a name"))
                .expect("the zone"),
        );
        let later = now + Duration::from_secs(3600);
        service.inner.transfers.start(ip("192.0.2.1"), later);
        assert!(
            service
                .inner
                .transfers
                .admit(ip("192.0.2.1"), &zone, later)
                .is_ok()
        );
    }

    /// `example.test` with the serial `serial`.
    fn version(serial: u32) -> zone::Zone {
        zone_of(
            "example.test.",
            &EXAMPLE.replace("( 7 ", &format!("( {serial} ")),
            None,
            None,
        )
    }

    /// A third retained version of one zone is busy: two transfers hold two versions, and the live
    /// set moved on to a third. Once one ends, the next one passes. A transfer of a version that
    /// one holds shares it.
    #[tokio::test]
    async fn a_third_retained_version_is_busy() {
        let service = open(vec![version(1)], roomy());
        let first = transfer(from(&service, "10.0.1.1").await);
        service.reload_zones(set(vec![version(2)]), None);
        let second = transfer(from(&service, "10.0.2.1").await);
        let shared = transfer(from(&service, "10.0.3.1").await);
        assert!(Arc::ptr_eq(second.zone(), shared.zone()));
        service.reload_zones(set(vec![version(3)]), None);
        assert!(busy(&from(&service, "10.0.4.1").await));
        drop(first);
        let third = transfer(from(&service, "10.0.4.1").await);
        assert_eq!(service.inner.transfers.holding().0, 2);
        drop((second, shared, third));
    }

    /// The bound of versions counts each version that transfers hold once, the live one included
    /// where a transfer holds it. A live version that no transfer holds takes no room: with v1
    /// held, a query that took v2 is admitted after a reload published v3. A third version held at
    /// once is busy, a held one is shared, and v3 passes once v1 drops.
    #[test]
    fn a_live_version_that_no_transfer_holds_takes_no_room() {
        let now = Instant::now();
        let counts = Arc::new(Transfers::new(roomy()));
        let [v1, v2, v3] = [1, 2, 3].map(|serial| Arc::new(version(serial)));
        let admit = |client: &str, zone: &Arc<zone::Zone>| {
            counts.start(ip(client), now);
            counts.admit(ip(client), zone, now)
        };
        let first = admit("10.0.1.1", &v1).expect("v1");
        let second = admit("10.0.2.1", &v2).expect("v2 beside v1, with v3 live and unheld");
        assert_eq!(admit("10.0.3.1", &v3).err(), Some(Limit::Versions));
        let shared = admit("10.0.4.1", &v2).expect("a held version is shared");
        drop(first);
        let third = admit("10.0.3.1", &v3).expect("v3 once v1 drops");
        assert_eq!(counts.holding(), (2, 3));
        drop((second, shared, third));
        assert_eq!(counts.holding(), (0, 0));
    }

    /// The budget charges every version that a transfer holds, live or not, so it holds across a
    /// reload. With a budget between the larger footprint and the sum, a transfer of A passes and
    /// one of B is busy while A is held. A reload of A while it is held admits no transfer of the
    /// new A. The control: B alone passes, and passes again after A drops.
    #[tokio::test]
    async fn the_budget_holds_across_a_reload() {
        let other = |serial: u32| {
            zone_of(
                "other.test.",
                &EXAMPLE
                    .replace("example.test", "other.test")
                    .replace("( 7 ", &format!("( {serial} ")),
                None,
                None,
            )
        };
        let (a, b) = (version(1).footprint(), other(1).footprint());
        let limits = TransferLimits {
            budget: a.max(b) + a.min(b) / 2,
            ..roomy()
        };
        let service = open(vec![version(1), other(1)], limits);
        let to_b = query("other.test.", RecordType::AXFR, true);
        let alone = transfer(ask(&service, &to_b, context("10.0.1.1", Transport::Tcp)).await);
        drop(alone);
        let first = transfer(from(&service, "10.0.2.1").await);
        assert!(busy(
            &ask(&service, &to_b, context("10.0.3.1", Transport::Tcp)).await
        ));
        service.reload_zones(set(vec![version(2), other(1)]), None);
        assert!(
            busy(&from(&service, "10.0.4.1").await),
            "the new A beside the old one"
        );
        drop(first);
        drop(transfer(
            ask(&service, &to_b, context("10.0.5.1", Transport::Tcp)).await,
        ));
        assert_eq!(service.inner.transfers.holding(), (0, 0));
    }

    /// `Zone::footprint` runs only for a version that no transfer holds, after the cheap checks: a
    /// client past its starts, its places or its octets costs none, and a second transfer of a held
    /// version costs none.
    #[tokio::test]
    async fn footprint_runs_only_for_a_version_that_no_transfer_holds() {
        let limits = TransferLimits {
            per_client: 1,
            starts: 2,
            octets: 1 << 20,
            ..roomy()
        };
        let service = of_example(limits);
        let held = transfer(from(&service, "192.0.2.1").await);
        assert_eq!(service.inner.transfers.measured(), 1);
        assert!(busy(&from(&service, "192.0.2.1").await), "past its places");
        let shared = transfer(from(&service, "198.51.100.1").await);
        service
            .inner
            .transfers
            .spend(ip("203.0.113.1"), 1 << 20, Instant::now());
        assert!(
            busy(&from(&service, "203.0.113.1").await),
            "past its octets"
        );
        drop((held, shared));
        assert!(busy(&from(&service, "192.0.2.1").await), "past its starts");
        assert_eq!(service.inner.transfers.measured(), 1);
        drop(transfer(from(&service, "198.51.100.1").await));
        assert_eq!(service.inner.transfers.measured(), 2);
    }

    /// A revision resets no count: a client past its starts stays past them after a reload.
    #[tokio::test]
    async fn a_revision_does_not_reset_a_count() {
        let service = of_example(TransferLimits {
            starts: 1,
            ..roomy()
        });
        drop(transfer(from(&service, "192.0.2.1").await));
        assert!(busy(&from(&service, "192.0.2.1").await));
        let settings = service.settings();
        service.reload(tadoru_core::Revision::new(2), settings);
        assert!(busy(&from(&service, "192.0.2.1").await));
    }

    /// A full table of counts refuses an allowed client that it has no count for, after the checks
    /// of the client. The table drops a count that holds no place, whose minute is over and whose
    /// hour holds no octets, and keeps one with octets in its hour. It keeps the prefix of that one
    /// too, which holds no octets, so the client it counts keeps both halves of its count:
    /// 192.0.2.1 stays within its starts where 198.51.100.1 gets no count.
    #[tokio::test]
    async fn a_full_table_of_counts_refuses_a_client_it_cannot_count() {
        let service = of_example(TransferLimits { keys: 2, ..roomy() });
        drop(transfer(from(&service, "192.0.2.1").await));
        assert!(busy(&from(&service, "198.51.100.1").await));
        let stranger = query("example.com.", RecordType::AXFR, true);
        let asked = ask(&service, &stranger, context("203.0.113.1", Transport::Tcp)).await;
        assert_eq!(
            coded(&asked),
            prohibited(),
            "a refusal decided before the limit wins"
        );
        let now = Instant::now();
        let counts = Transfers::new(TransferLimits { keys: 3, ..roomy() });
        counts.start(ip("192.0.2.1"), now);
        counts.spend(ip("192.0.2.1"), 10, now);
        let later = now + Duration::from_secs(61);
        counts.start(ip("198.51.100.1"), later);
        assert_eq!(
            counts.starts_within(ip("198.51.100.1"), later),
            Err(Limit::Keys)
        );
        counts.start(ip("192.0.2.1"), later);
        assert_eq!(counts.starts_within(ip("192.0.2.1"), later), Ok(()));
        assert_eq!(counts.octets_of(ip("192.0.2.1")), 10);
        let much_later = now + Duration::from_secs(3601);
        counts.start(ip("198.51.100.1"), much_later);
        assert_eq!(counts.starts_within(ip("198.51.100.1"), much_later), Ok(()));
    }

    /// A start makes the two keys of its client together or not at all. With the table one key
    /// short of both, a start counts against neither. Once the table has room again, the client
    /// gets its six starts of the minute and loses its seventh.
    #[test]
    fn a_start_the_table_has_no_room_for_counts_against_neither_key() {
        let now = Instant::now();
        let counts = Transfers::new(TransferLimits {
            keys: 3,
            ..TransferLimits::default()
        });
        counts.start(ip("10.0.0.1"), now);
        let client = ip("192.0.2.1");
        let full = now + Duration::from_secs(59);
        counts.start(client, full);
        assert_eq!(counts.starts_within(client, full), Err(Limit::Keys));
        let room = now + Duration::from_secs(60);
        for start in 1..=6 {
            counts.start(client, room);
            assert_eq!(counts.starts_within(client, room), Ok(()), "start {start}");
        }
        counts.start(client, room);
        assert_eq!(counts.starts_within(client, room), Err(Limit::Starts));
    }
}

/// The tests of the stream: what it sends, how it ends, and what it counts.
mod stream {
    use super::super::{Stop, TransferLimits};
    use super::*;
    use crate::{CutReason, Ended};

    /// The text of `example.test` at `serial` with `extra` records of addresses, each at its own
    /// name, so a stream takes several messages.
    fn large(serial: u32, extra: usize) -> String {
        let mut text = EXAMPLE.replace("( 7 ", &format!("( {serial} "));
        for n in 0..extra {
            text.push_str(&format!("host{n} IN A 10.{}.{}.1\n", n / 256, n % 256));
        }
        text
    }

    fn of(text: &str, limits: TransferLimits) -> DnsService {
        service(
            vec![zone_of("example.test.", text, None, None)],
            rules(&[&["192.0.2.1"]]),
        )
        .with_transfer_limits(limits)
    }

    async fn transfer_of(service: &DnsService) -> Transfer {
        transfer(ask(service, &axfr(), context("192.0.2.1", Transport::Tcp)).await)
    }

    /// A zone drawn from `seed`: up to 300 records of A, AAAA, TXT and MX, at owners in mixed case.
    fn drawn(seed: u64) -> String {
        let mut state = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        let mut text = EXAMPLE.to_owned();
        for n in 0..(next() % 300) {
            let owner: String = format!("n{n}x")
                .chars()
                .map(|letter| match next() % 2 {
                    0 => letter.to_ascii_uppercase(),
                    _ => letter,
                })
                .collect();
            let line = match next() % 4 {
                0 => format!("{owner} IN A 10.0.{}.{}\n", next() % 256, next() % 256),
                1 => format!("{owner} IN AAAA 2001:db8::{:x}\n", next() % 65_536),
                2 => format!(
                    "{owner} IN TXT \"{}\"\n",
                    "t".repeat(usize::try_from(next() % 200).unwrap_or(1) + 1)
                ),
                _ => format!(
                    "{owner} IN MX {} mail{}.example.test.\n",
                    next() % 100,
                    next() % 9
                ),
            };
            text.push_str(&line);
        }
        text
    }

    /// Every stream of a drawn zone reads back through `Reader` to the records of
    /// `Zone::transfer_order`, each owner in its own case. The control: the stream of one zone is
    /// not the set of another.
    #[tokio::test]
    async fn every_stream_reads_back_to_its_zone() {
        for seed in 1..=32 {
            let service = of(&drawn(seed), super::roomy());
            reads_whole(&transfer_of(&service).await);
        }
        let one = transfer_of(&of(&drawn(1), super::roomy())).await;
        let other = transfer_of(&of(&drawn(2), super::roomy())).await;
        let Transferred::Whole { records, .. } = read_back(&one, Mode::Axfr) else {
            panic!("not a whole zone");
        };
        assert_ne!(sorted(&records), sorted(other.zone().transfer_order()));
        let txt = transfer_of(&example()).await;
        let Transferred::Whole { records, .. } = read_back(&txt, Mode::Axfr) else {
            panic!("not a whole zone");
        };
        assert!(
            records
                .iter()
                .any(|record| record.name.to_string() == "Www2.example.test.")
        );
    }

    /// A transfer sends the version it started with. An update that moves the serial and adds a
    /// record lands after its first message, and the rest of the stream, both SOA records included,
    /// comes from the old version. The next transfer sends the new one.
    #[tokio::test]
    async fn a_transfer_sends_the_version_it_started_with() {
        let service = of(&large(1, 2_000), super::roomy());
        let started = transfer_of(&service).await;
        let mut messages = started.messages();
        let first = messages.next().expect("a message").expect("no stop");
        let added = format!("{}added IN A 192.0.2.99\n", large(2, 2_000));
        service.reload_zones(
            set(vec![zone_of("example.test.", &added, None, None)]),
            None,
        );
        let mut reader = Reader::new(
            started.id(),
            started.zone().apex().clone(),
            Mode::Axfr,
            Limits {
                records: 10_000,
                messages: 1_000,
                octets: 1 << 26,
            },
        );
        let mut done = None;
        for message in std::iter::once(Ok(first)).chain(messages) {
            match reader
                .read(&message.expect("no stop"))
                .expect("a stream that reads")
            {
                Step::More(next) => reader = next,
                Step::Done(whole) => {
                    done = Some(whole);
                    break;
                }
            }
        }
        let Some(Transferred::Whole { soa, records }) = done else {
            panic!("the stream did not end whole");
        };
        let serial = |record: &Record<'_>| match &record.rdata {
            RData::Soa(soa) => soa.serial,
            _ => Serial::new(0),
        };
        assert_eq!(serial(&soa), 1);
        assert!(
            !records
                .iter()
                .any(|record| record.name.to_string().starts_with("added"))
        );
        let next = transfer_of(&service).await;
        let Transferred::Whole { soa, records } = read_back(&next, Mode::Axfr) else {
            panic!("not a whole zone");
        };
        assert_eq!(serial(&soa), 2);
        assert!(
            records
                .iter()
                .any(|record| record.name.to_string().starts_with("added"))
        );
    }

    /// The terminator is one SERVFAIL with the ID, QR set, AA and RA clear, the question and an OPT
    /// record, and a reader that read part of the stream ends with that code.
    #[tokio::test]
    async fn the_terminator_ends_a_transfer_with_one_servfail() {
        let started = transfer_of(&of(&large(1, 2_000), super::roomy())).await;
        let end = started.terminator(Rcode::SERVFAIL);
        let message = Message::parse(&end).expect("a message");
        assert_eq!((message.id, message.rcode()), (0x4242, Rcode::SERVFAIL));
        assert!(message.flags.kind() == dns_proto::MessageKind::Response);
        assert!(!message.flags.authoritative() && !message.flags.recursion_available());
        assert_eq!(message.questions[0].qtype, RecordType::AXFR);
        assert!(message.edns.is_some() && message.answers.is_empty());
        let reader = Reader::new(
            started.id(),
            started.zone().apex().clone(),
            Mode::Axfr,
            Limits {
                records: 10_000,
                messages: 1_000,
                octets: 1 << 26,
            },
        );
        let first = started
            .messages()
            .next()
            .expect("a message")
            .expect("no stop");
        let Ok(Step::More(reader)) = reader.read(&first) else {
            panic!("the first message does not read");
        };
        assert!(matches!(
            reader.read(&end),
            Err(dns_proto::transfer::TransferError::Rcode(Rcode::SERVFAIL))
        ));
    }

    /// The octets of an hour are a bound. A stream of `n` octets with `n - 1` left gives the
    /// messages that fit and then `Stop::Octets`, and charges no more than `n - 1`. With exactly
    /// `n` left it gives the whole stream and no stop. The stream passes 65,535 octets, so both
    /// start.
    #[tokio::test]
    async fn the_octets_of_an_hour_bound_a_stream() {
        // One zone, cloned, so every stream packs its records in one order.
        let zone = zone_of("example.test.", &large(1, 6_000), None, None);
        let with = |limits: TransferLimits| {
            service(vec![zone.clone()], rules(&[&["192.0.2.1"]])).with_transfer_limits(limits)
        };
        let whole: Vec<Vec<u8>> = transfer_of(&with(super::roomy()))
            .await
            .messages()
            .map(|message| message.expect("no stop"))
            .collect();
        assert!(whole.len() > 2);
        let n: usize = whole.iter().map(Vec::len).sum();
        assert!(n > 65_536, "{n}");
        for (left, stops) in [(n - 1, true), (n, false)] {
            let service = with(TransferLimits {
                octets: u64::try_from(left).expect("a length"),
                ..super::roomy()
            });
            let started = transfer_of(&service).await;
            let given: Vec<Result<Vec<u8>, Stop>> = started.messages().collect();
            assert_eq!(
                matches!(given.last(), Some(Err(Stop::Octets))),
                stops,
                "{left}"
            );
            let sent: usize = given
                .iter()
                .filter_map(|message| message.as_ref().ok())
                .map(Vec::len)
                .sum();
            assert!(sent <= left, "{sent} past {left}");
            let charged = service
                .inner
                .transfers
                .octets_of("192.0.2.1".parse().expect("an address"));
            assert_eq!(charged, u64::try_from(sent).expect("a length"));
        }
    }

    /// A record that fits no message stops the stream after the messages before it, once.
    #[tokio::test]
    async fn a_record_too_large_stops_the_stream() {
        let strings = format!(
            "{} \"{}\"",
            vec![format!("\"{}\"", "x".repeat(255)); 255].join(" "),
            "x".repeat(254)
        );
        let text = format!("{EXAMPLE}big IN TXT {strings}\n");
        let started = transfer_of(&of(&text, super::roomy())).await;
        let given: Vec<Result<Vec<u8>, Stop>> = started.messages().collect();
        assert!(
            matches!(given.last(), Some(Err(Stop::Oversized(_)))),
            "{}",
            given.len()
        );
        assert_eq!(given.iter().filter(|message| message.is_err()).count(), 1);
        let small = transfer_of(&of(EXAMPLE, super::roomy())).await;
        assert!(small.messages().all(|message| message.is_ok()));
    }

    /// Each transfer query counts once by its kind and its outcome: `sent` for a whole transfer and
    /// for an IXFR that is current, `cut` for one that ended early or was dropped with no word,
    /// `busy` past a limit and `failed` at a stopped zone. The octets of every message count, and
    /// the places come back.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_counts_of_a_transfer() {
        let tally = crate::tests::browsing::Tally::default();
        let service = of(
            EXAMPLE,
            TransferLimits {
                transfers: 1,
                ..super::roomy()
            },
        );
        let id = zone::ZoneId::new("example-test").expect("an id");
        let stopped = example().with_zones(Arc::new(
            set(vec![zone_of("example.test.", EXAMPLE, None, None)])
                .with_stopped(&[(id, Arc::from("a test"))]),
        ));
        let mut current = query("example.test.", RecordType::IXFR, true);
        current
            .authorities
            .push(soa_at("example.test.", Class::IN, 7));
        let mut octets = 0;
        metrics::with_local_recorder(&tally, || {
            tokio::task::block_in_place(|| {
                tokio::runtime::Handle::current().block_on(async {
                    let sent = transfer_of(&service).await;
                    octets = sent
                        .messages()
                        .map(|message| message.expect("no stop").len())
                        .sum();
                    let busy = ask(&service, &axfr(), context("192.0.2.1", Transport::Tcp)).await;
                    assert_eq!(coded(&busy).0, Rcode::SERVFAIL);
                    // A poll with an IXFR that is current takes no place, so a full server answers
                    // it.
                    let polled =
                        ask(&service, &current, context("192.0.2.1", Transport::Tcp)).await;
                    assert_eq!(single(&polled).0.answers.len(), 1);
                    sent.end(Ended::Sent);
                    transfer_of(&service)
                        .await
                        .end(Ended::Cut(CutReason::TimeLimit));
                    drop(transfer_of(&service).await);
                    let failed = ask(&stopped, &axfr(), context("192.0.2.1", Transport::Tcp)).await;
                    assert_eq!(coded(&failed).0, Rcode::SERVFAIL);
                });
            });
        });
        let of = |kind: &str, outcome: &str| {
            tally.labelled(
                "dns_transfers_total",
                &[("kind", kind), ("outcome", outcome), ("transport", "tcp")],
            )
        };
        assert_eq!(
            (
                of("axfr", "sent"),
                of("axfr", "cut"),
                of("axfr", "busy"),
                of("axfr", "failed"),
                of("ixfr", "sent")
            ),
            (1, 2, 1, 1, 1)
        );
        assert_eq!(
            tally.total("dns_transfer_bytes_total"),
            u64::try_from(octets).expect("a length")
        );
        assert_eq!(service.inner.transfers.holding(), (0, 0));
    }
}
