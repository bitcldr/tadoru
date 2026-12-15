//! The condition `key` of the rules of transfers, as the decision of a transfer reads it: the
//! requester carries the key whose signature passed the TSIG step.
//!
//! Each case is an IXFR over TCP at the serial of the zone, which an allowed client answers with
//! the one SOA of the zone and a refused one with REFUSED, signed where the request was. So the
//! answer tells the two apart, before and after the signed stream of a whole transfer.

use super::tsig::{KEY, key, now};
use super::*;
use tadoru_core::tsig::{Asked as ClientSide, Replays};
use tadoru_core::{TsigAlgorithm, TsigKey, TsigKeys};

/// A second key that the service holds, which no rule names.
const SECOND: &str = "second.example.test.";

/// The secret of the keys of [`super::tsig`].
const SECRET: &[u8] = b"a secret of thirty-two octets!!!";

/// The zone of these tests, at serial 7, with a delegation to `sub.example.test.`.
const EXAMPLE: &str = "$TTL 300\n\
    @     IN SOA ns.example.test. admin.example.test. ( 7 3600 600 604800 300 )\n\
    @     IN NS  ns.example.test.\n\
    ns    IN A   192.0.2.53\n\
    www   IN A   192.0.2.80\n";

/// The zone below, which this server also holds.
const SUB: &str = "$TTL 300\n\
    @     IN SOA ns.example.test. admin.example.test. ( 3 3600 600 604800 300 )\n\
    @     IN NS  ns.example.test.\n";

fn nets(list: &[&str]) -> Vec<dns_proto::IpNet> {
    list.iter()
        .map(|net| dns_proto::IpNet::parse(net).expect("a range"))
        .collect()
}

/// A rule of `from` and of the keys `keys`.
fn rule(from: &[&str], keys: &[&str]) -> zone::TransferRule {
    zone::TransferRule::with_keys(
        nets(from),
        keys.iter()
            .map(|name| Name::from_text(name).expect("a name"))
            .collect(),
    )
    .expect("a rule")
}

/// A service that holds [`KEY`] and [`SECOND`], whose `[zones]` rules are `rules`, whose zones
/// answer every address, and where `sub` names the `query_from` of the zone below where given.
fn service(
    rules: Vec<zone::TransferRule>,
    query_from: &[&str],
    sub: Option<&[&str]>,
) -> DnsService {
    let mut zones = vec![
        zone::Zone::read(
            zone::ZoneId::new("example-test").expect("an id"),
            Name::from_text("example.test.").expect("a name"),
            EXAMPLE,
        )
        .expect("a zone"),
    ];
    if let Some(sub) = sub {
        zones.push(
            zone::Zone::read(
                zone::ZoneId::new("sub-example-test").expect("an id"),
                Name::from_text("sub.example.test.").expect("a name"),
                SUB,
            )
            .expect("a zone")
            .with_overrides(zone::Overrides::new(None, None, Some(nets(sub)))),
        );
    }
    let mut keys = TsigKeys::new();
    for name in [KEY, SECOND] {
        keys.add(
            TsigKey::new(
                &Name::from_text(name).expect("a name"),
                TsigAlgorithm::HmacSha256,
                SECRET,
            )
            .expect("a key"),
        )
        .expect("room");
    }
    let settings = Settings {
        zones: Arc::new(zone::Zones::new(zones, zone::Served::Upstream).expect("zones")),
        zone_transfer: zone::TransferRules::new(rules).expect("rules"),
        recursion: allowing(nets(&["192.0.2.1"])),
        encrypted_recursion: allowing(nets(&["192.0.2.1"])),
        zone_query_from: nets(query_from),
        rates: tadoru_core::RateLimits::off(),
        rate_window: rate::Window::of_minutes(60),
        ..Settings::default()
    };
    DnsService::new()
        .with_transfer_limits(transfer::TransferLimits {
            starts: 1_000,
            prefix_starts: 1_000,
            ..transfer::TransferLimits::default()
        })
        .built_with(settings)
        .with_tsig(
            Arc::new(ArcSwap::from_pointee(keys)),
            Arc::new(Replays::new()),
        )
}

const EVERY: &[&str] = &["0.0.0.0/0", "::/0"];

/// The ID of the next query, so no two queries of a test carry the same octets: the replay book
/// refuses a signed transfer query that it saw.
static NEXT_ID: std::sync::atomic::AtomicU16 = std::sync::atomic::AtomicU16::new(0x7d00);

/// A transfer query of `qtype` for `name`, with the SOA of serial 7 for an IXFR.
fn query(name: &str, qtype: RecordType) -> Vec<u8> {
    let question = Question {
        name: Name::from_text(name).expect("a name"),
        qtype,
        qclass: Class::IN,
    };
    let id = NEXT_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let mut message = Message::query(id, Opcode::QUERY, question);
    message.edns = Some(Edns::new(1232));
    if qtype == RecordType::IXFR {
        message.authorities.push(Record::new(
            Name::from_text(name).expect("a name"),
            Class::IN,
            Ttl::new(300).expect("a ttl"),
            RData::Soa(dns_proto::Soa {
                mname: Name::from_text("ns.example.test.").expect("a name"),
                rname: Name::from_text("admin.example.test.").expect("a name"),
                serial: dns_proto::Serial::new(7),
                refresh: 3600,
                retry: 600,
                expire: 604_800,
                minimum: 300,
            }),
        ));
    }
    let mut bytes = Vec::new();
    message.write(&mut bytes).expect("a query");
    bytes
}

/// What `service` answers `query` from `client` over TCP, signed by `signer` where given: the
/// answer read, checked by the client side for a signed query, or `None` for a stream.
async fn asked(
    service: &DnsService,
    qtype: RecordType,
    name: &str,
    client: &str,
    signer: Option<&str>,
) -> Option<Message<'static>> {
    let mut bytes = query(name, qtype);
    let check = signer.map(|signer| {
        ClientSide::sign(&mut bytes, key(signer, TsigAlgorithm::HmacSha256), now())
            .expect("a signature")
    });
    let ip: std::net::IpAddr = client.parse().expect("an address");
    let ctx = context(Transport::Tcp).with_client(crate::tests::peer(SocketAddr::new(ip, 53535)));
    let mut out = Vec::new();
    let streamed = service.handle_stream(&bytes, ctx, &mut out).await;
    if !matches!(streamed, Streamed::Once(_)) {
        return None;
    }
    let read = match check {
        Some(asked) => asked
            .check_reply(&out, now())
            .unwrap_or_else(|fault| panic!("the answer does not check: {fault:?}")),
        None => out,
    };
    Some(Message::parse(&read).expect("an answer").into_owned())
}

/// The one answer of a query that does not stream.
async fn once(
    service: &DnsService,
    qtype: RecordType,
    name: &str,
    client: &str,
    signer: Option<&str>,
) -> Message<'static> {
    asked(service, qtype, name, client, signer)
        .await
        .expect("one answer")
}

/// The Extended DNS Errors of `answer`.
fn codes(answer: &Message<'_>) -> Vec<u16> {
    answer
        .edns
        .iter()
        .flat_map(|edns| edns.extended_errors())
        .filter_map(Result::ok)
        .map(|error| error.code().value())
        .collect()
}

/// Whether `service` gives the client its one SOA: the IXFR is allowed.
async fn allowed(service: &DnsService, client: &str, signer: Option<&str>) -> bool {
    let answer = once(service, RecordType::IXFR, "example.test.", client, signer).await;
    match answer.rcode() {
        Rcode::NOERROR => true,
        Rcode::REFUSED => {
            assert_eq!(codes(&answer), [18], "a refusal of the rules");
            false
        }
        other => panic!("{other:?}"),
    }
}

/// The denial first: a rule of a key alone refuses an unsigned client and a client of another key
/// that the server holds, and allows its key from any address. Break: the requester built without
/// its key, which refuses the key holder too, or a key condition that any key meets.
#[tokio::test]
async fn a_rule_of_a_key_allows_its_key_alone() {
    let service = service(vec![rule(&[], &[KEY])], EVERY, None);
    assert!(!allowed(&service, "203.0.113.9", None).await, "unsigned");
    assert!(
        !allowed(&service, "203.0.113.9", Some(SECOND)).await,
        "another key"
    );
    assert!(allowed(&service, "203.0.113.9", Some(KEY)).await, "the key");
    assert!(
        allowed(&service, "2001:db8::9", Some(KEY)).await,
        "the key over IPv6"
    );
}

/// Inside a rule both conditions must match, and across rules one is enough. Break: the two
/// conditions read as an OR, or the rules read as one.
#[tokio::test]
async fn the_and_of_a_rule_and_the_or_of_rules() {
    let both = service(vec![rule(&["203.0.113.0/24"], &[KEY])], EVERY, None);
    assert!(
        !allowed(&both, "203.0.113.5", None).await,
        "the address, unsigned"
    );
    assert!(
        !allowed(&both, "198.51.100.5", Some(KEY)).await,
        "the key, outside the from"
    );
    assert!(allowed(&both, "203.0.113.5", Some(KEY)).await, "both");
    let either = service(
        vec![rule(&["192.0.2.1"], &[]), rule(&[], &[KEY])],
        EVERY,
        None,
    );
    assert!(allowed(&either, "192.0.2.1", None).await, "the address");
    assert!(allowed(&either, "198.51.100.9", Some(KEY)).await, "the key");
    assert!(!allowed(&either, "198.51.100.9", None).await, "neither");
    // A rule of `from` alone takes a signed client of its network.
    assert!(
        allowed(&either, "192.0.2.1", Some(SECOND)).await,
        "signed, by address"
    );
}

/// A key holder outside the `query_from` of the zone is refused: `query_from` stays a rule of the
/// address. Break: a signed requester that skips `query_from`.
#[tokio::test]
async fn a_key_holder_outside_query_from_is_refused() {
    let service = service(vec![rule(&[], &[KEY])], &["192.0.2.0/24"], None);
    assert!(
        !allowed(&service, "198.51.100.9", Some(KEY)).await,
        "outside"
    );
    assert!(
        allowed(&service, "192.0.2.9", Some(KEY)).await,
        "the control"
    );
}

/// Below the apex of a zone that a key alone can transfer, an unsigned client gets the refusal of
/// a name outside every zone, and learns nothing of the zone. The key holder gets NOTAUTH. Break:
/// the check below the apex with a requester that holds any key.
#[tokio::test]
async fn below_the_apex_an_unsigned_client_learns_nothing() {
    let service = service(vec![rule(&[], &[KEY])], EVERY, None);
    let unsigned = once(
        &service,
        RecordType::AXFR,
        "www.example.test.",
        "198.51.100.9",
        None,
    )
    .await;
    assert_eq!(unsigned.rcode(), Rcode::REFUSED, "unsigned");
    assert_eq!(codes(&unsigned), [18]);
    let signed = once(
        &service,
        RecordType::AXFR,
        "www.example.test.",
        "198.51.100.9",
        Some(KEY),
    )
    .await;
    assert_eq!(signed.rcode(), Rcode::NOTAUTH, "the key holder");
}

/// A key holder that the `query_from` of a zone below refuses is refused the whole zone, as an
/// address would be. Break: the check of the zones below skipped for a signed requester.
#[tokio::test]
async fn a_key_holder_that_a_zone_below_refuses_is_refused() {
    let service = service(vec![rule(&[], &[KEY])], EVERY, Some(&["192.0.2.0/24"]));
    let answer = once(
        &service,
        RecordType::IXFR,
        "example.test.",
        "198.51.100.9",
        Some(KEY),
    )
    .await;
    assert_eq!(answer.rcode(), Rcode::REFUSED);
    assert_eq!(codes(&answer), [18]);
    assert!(
        allowed(&service, "192.0.2.9", Some(KEY)).await,
        "the control"
    );
}

/// A signed AXFR that a rule of a key allows streams, and the stream checks as a signed stream:
/// each message carries its record, each checks in order with the client side, the whole stream
/// checks, and the SOA of the zone opens and closes it. The same AXFR unsigned gets the refusal of
/// the rules. Breaks: the requester built without its key, and an allowed signed AXFR answered
/// with a REFUSED.
#[tokio::test]
async fn a_signed_axfr_of_a_key_streams_and_checks() {
    let service = service(vec![rule(&[], &[KEY])], EVERY, None);
    let mut bytes = query("example.test.", RecordType::AXFR);
    let check = ClientSide::sign(&mut bytes, key(KEY, TsigAlgorithm::HmacSha256), now())
        .expect("a signature");
    let ip: std::net::IpAddr = "198.51.100.9".parse().expect("an address");
    let ctx = context(Transport::Tcp).with_client(crate::tests::peer(SocketAddr::new(ip, 53535)));
    let mut out = Vec::new();
    let Streamed::Transfer(transfer) = service.handle_stream(&bytes, ctx, &mut out).await else {
        panic!(
            "one answer, not a stream: {:?}",
            Message::parse(&out).map(|m| m.rcode())
        );
    };
    let seal = transfer.seal().expect("the seal of a signed transfer");
    let mut stream = check.stream();
    let mut types = Vec::new();
    for message in transfer.messages() {
        let mut message = message.expect("no record too large");
        seal.sign(&mut message).expect("the room of the record");
        assert!(
            dns_proto::tsig::find(&message).ok().flatten().is_some(),
            "a record"
        );
        let without = stream
            .next(&message, now())
            .unwrap_or_else(|fault| panic!("a message does not check: {fault:?}"));
        let read = Message::parse(&without).expect("a message").into_owned();
        types.extend(read.answers.iter().map(Record::record_type));
    }
    stream.finish().expect("the stream checks");
    assert_eq!(types.first(), Some(&RecordType::SOA), "{types:?}");
    assert_eq!(types.last(), Some(&RecordType::SOA), "{types:?}");
    let soas = types
        .iter()
        .filter(|kind| **kind == RecordType::SOA)
        .count();
    assert!(
        soas == 2 && types.len() > 2,
        "the SOA at both ends alone: {types:?}"
    );
    let unsigned = once(
        &service,
        RecordType::AXFR,
        "example.test.",
        "198.51.100.9",
        None,
    )
    .await;
    assert_eq!(unsigned.rcode(), Rcode::REFUSED);
    assert_eq!(codes(&unsigned), [18]);
}
