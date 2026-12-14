//! The signature of every answer to a signed request: each path of an answer signed and checked by
//! the client side of `tadoru-core`, the room of the record in each budget, the TC answer, the
//! padding to the block with the record, the slip of a stranger, and a transfer of a signed
//! request, which gets a signed REFUSED until its stream is signed.

use super::tsig::{KEY, key, now, signing};
use super::*;
use tadoru_core::tsig::{Asked as ClientSide, Replays};
use tadoru_core::{TsigAlgorithm, TsigKey, TsigKeys};

/// `unsigned` signed by `key` now, and the check of its answer.
fn signed(mut unsigned: Vec<u8>, key: &Arc<TsigKey>) -> (Vec<u8>, ClientSide) {
    let asked = ClientSide::sign(&mut unsigned, Arc::clone(key), now()).expect("a signature");
    (unsigned, asked)
}

/// The key of the service, as a client holds it.
fn ours() -> Arc<TsigKey> {
    key(KEY, TsigAlgorithm::HmacSha256)
}

/// A request of `opcode` for `name` and `qtype`, with an OPT record of `payload` where it has one.
fn request(opcode: Opcode, name: &str, qtype: RecordType, payload: Option<u16>) -> Vec<u8> {
    let question = Question {
        name: Name::from_text(name).expect("a name"),
        qtype,
        qclass: Class::IN,
    };
    let mut message = Message::query(0x7b02, opcode, question);
    message.flags = message
        .flags
        .with_recursion_desired(opcode == Opcode::QUERY);
    message.edns = payload.map(Edns::new);
    let mut bytes = Vec::new();
    message.write(&mut bytes).expect("a request");
    bytes
}

/// What `service` answers `query` from `client` over `transport`.
async fn ask(
    service: &DnsService,
    query: &[u8],
    client: &str,
    transport: Transport,
) -> (Streamed, Vec<u8>) {
    let ip: std::net::IpAddr = client.parse().expect("an address");
    let ctx = context(transport).with_client(crate::tests::peer(SocketAddr::new(ip, 53535)));
    let mut out = Vec::new();
    let streamed = match transport {
        Transport::Tcp | Transport::Tls => service.handle_stream(query, ctx, &mut out).await,
        _ => Streamed::Once(service.handle(query, ctx, &mut out).await),
    };
    (streamed, out)
}

/// The answer in `out`, checked by `asked` as a client checks it, read without its record.
fn checked(asked: &ClientSide, out: &[u8]) -> Message<'static> {
    let without = asked
        .check_reply(out, now())
        .unwrap_or_else(|fault| panic!("the answer does not check: {fault:?}"));
    Message::parse(&without)
        .expect("an answer that reads")
        .into_owned()
}

/// The client inside the recursion list, and one outside it.
const NAMED: &str = "192.0.2.1";
const STRANGER: &str = "198.51.100.7";

/// Each path of an answer to a signed request comes back signed, and checks: a zone, the cache, a
/// forward, the REFUSED of the recursion list over TCP, the answer of an update, the answer of an
/// IXFR over UDP, the REFUSED of a limited resolution over TCP, the FORMERR of two questions,
/// SERVFAIL after the deadline, and the REFUSED of a signed transfer. Break: the exit signs
/// `Answered` alone, and the REFUSED of the limited resolution goes unsigned.
#[tokio::test]
async fn each_path_of_an_answer_is_signed() {
    let (service, _) = signing();
    // Each path, beside the code that the same request unsigned gets: a signed transfer gets
    // REFUSED in place of its stream.
    let cases: Vec<(&str, Vec<u8>, &str, Transport)> = vec![
        (
            "a zone",
            request(
                Opcode::QUERY,
                "www.example.test.",
                RecordType::A,
                Some(1232),
            ),
            NAMED,
            Transport::Udp,
        ),
        (
            "the refusal of the recursion list",
            request(
                Opcode::QUERY,
                "elsewhere.example.",
                RecordType::A,
                Some(1232),
            ),
            STRANGER,
            Transport::Tcp,
        ),
        (
            "an update",
            request(Opcode::UPDATE, "example.test.", RecordType::SOA, Some(1232)),
            NAMED,
            Transport::Udp,
        ),
        (
            "an IXFR over UDP",
            request(Opcode::QUERY, "example.test.", RecordType::IXFR, Some(1232)),
            NAMED,
            Transport::Udp,
        ),
        (
            "a transfer",
            request(Opcode::QUERY, "example.test.", RecordType::AXFR, Some(1232)),
            NAMED,
            Transport::Tcp,
        ),
    ];
    for (path, unsigned, client, transport) in cases {
        let control = match ask(&service, &unsigned, client, transport).await {
            (Streamed::Transfer(_), _) => Rcode::REFUSED,
            (Streamed::Once(_), out) => Message::parse(&out).expect("an answer").rcode(),
        };
        let (query, asked) = signed(unsigned, &ours());
        let (streamed, out) = ask(&service, &query, client, transport).await;
        assert!(
            matches!(streamed, Streamed::Once(Response::Answered)),
            "{path}"
        );
        let answer = checked(&asked, &out);
        assert_eq!(answer.rcode(), control, "{path}");
    }
    // Two questions: FORMERR of the decision.
    let mut two = request(Opcode::QUERY, "www.example.test.", RecordType::A, None);
    two[5] = 2;
    two.extend_from_slice(b"\x03www\x07example\x04test\x00\x00\x01\x00\x01");
    let (query, asked) = signed(two, &ours());
    let (_, out) = ask(&service, &query, NAMED, Transport::Udp).await;
    assert_eq!(checked(&asked, &out).rcode(), Rcode::FORMERR);
    // The cache and a forward, from an upstream that answers.
    let record = Record::new(
        Name::from_text("far.example.").expect("a name"),
        Class::IN,
        Ttl::new(300).expect("a ttl"),
        RData::A(std::net::Ipv4Addr::new(192, 0, 2, 99)),
    );
    let (upstream, _) = answering_upstream(vec![record]).await;
    let forwarding = signing().0.with_upstreams(vec![upstream]);
    let settings = Settings {
        recursion: allowing(vec![dns_proto::IpNet::parse(NAMED).expect("a range")]),
        ..settings_of(&forwarding)
    };
    let forwarding = forwarding.built_with(settings);
    for path in ["a forward", "the cache"] {
        let (query, asked) = signed(
            request(Opcode::QUERY, "far.example.", RecordType::A, Some(1232)),
            &ours(),
        );
        let (_, out) = ask(&forwarding, &query, NAMED, Transport::Udp).await;
        let answer = checked(&asked, &out);
        assert_eq!(answer.rcode(), Rcode::NOERROR, "{path}");
        assert_eq!(answer.answers.len(), 1, "{path}");
    }
    // SERVFAIL after the deadline, from an upstream that never answers.
    let deaf = with_dead_upstream(signing().0).await;
    let (query, asked) = signed(
        request(Opcode::QUERY, "deaf.example.", RecordType::A, Some(1232)),
        &ours(),
    );
    let (_, out) = ask(&deaf, &query, NAMED, Transport::Udp).await;
    assert_eq!(checked(&asked, &out).rcode(), Rcode::SERVFAIL);
}

/// The REFUSED of a resolution that the rate limit of resolutions refused, after the TSIG step,
/// goes out signed over TCP, and the connection closes after it. Break: the exit signs `Answered`
/// alone.
#[tokio::test]
async fn the_refusal_of_a_limited_resolution_is_signed() {
    let (upstream, _) = answering_upstream(Vec::new()).await;
    let base = signing().0.with_upstreams(vec![upstream]);
    let settings = Settings {
        rates: tadoru_core::RateLimits::new(1_000, Vec::new()).with_resolutions(1, 1),
        rate_window: rate::Window::default(),
        ..settings_of(&base)
    };
    let service = base.built_with(settings);
    let (first, _) = signed(
        request(Opcode::QUERY, "one.example.", RecordType::A, Some(1232)),
        &ours(),
    );
    ask(&service, &first, NAMED, Transport::Tcp).await;
    let (second, asked) = signed(
        request(Opcode::QUERY, "two.example.", RecordType::A, Some(1232)),
        &ours(),
    );
    let (streamed, out) = ask(&service, &second, NAMED, Transport::Tcp).await;
    assert!(matches!(
        streamed,
        Streamed::Once(Response::AnsweredThenClose)
    ));
    assert_eq!(checked(&asked, &out).rcode(), Rcode::REFUSED);
}

/// A signed AXFR spends no start of the client: under the default limit of 6 starts a minute, 7
/// signed AXFRs each get the signed REFUSED with code 21, and an unsigned AXFR after them still
/// streams. Break: the refusal comes after the limit of the starts, so the unsigned one gets the
/// SERVFAIL of a busy client.
#[tokio::test]
async fn a_signed_transfer_spends_no_start() {
    let service = DnsService::new()
        .built_with(super::tsig::settings_with(tadoru_core::RateLimits::off()))
        .with_tsig(
            Arc::new(ArcSwap::from_pointee(super::tsig::held())),
            Arc::new(Replays::new()),
        );
    for sent in 0..7 {
        let unsigned = {
            let mut bytes = request(Opcode::QUERY, "example.test.", RecordType::AXFR, Some(1232));
            bytes[1] = u8::try_from(sent).expect("a small count");
            bytes
        };
        let (query, asked) = signed(unsigned, &ours());
        let (streamed, out) = ask(&service, &query, NAMED, Transport::Tcp).await;
        assert!(
            matches!(streamed, Streamed::Once(Response::Answered)),
            "signed {sent}"
        );
        assert_eq!(
            checked(&asked, &out).rcode(),
            Rcode::REFUSED,
            "signed {sent}"
        );
    }
    let plain = request(Opcode::QUERY, "example.test.", RecordType::AXFR, Some(1232));
    let (streamed, out) = ask(&service, &plain, NAMED, Transport::Tcp).await;
    let code = Message::parse(&out).map(|message| message.rcode()).ok();
    assert!(
        matches!(streamed, Streamed::Transfer(_)),
        "the unsigned AXFR after them streams, not {code:?}"
    );
}

/// A signed AXFR and a signed IXFR over TCP from the client that the rule names get one signed
/// REFUSED with code 21 each, no stream, and no count of a transfer. Break: the transfer streams.
#[tokio::test]
async fn a_signed_transfer_gets_a_signed_refusal() {
    let (service, _) = signing();
    for qtype in [RecordType::AXFR, RecordType::IXFR] {
        let mut unsigned = request(Opcode::QUERY, "example.test.", qtype, Some(1232));
        if qtype == RecordType::IXFR {
            // An IXFR with no SOA of its client is FORMERR before the decision of a transfer.
            unsigned = {
                let mut message = Message::parse(&unsigned).expect("a request").into_owned();
                message.authorities.push(Record::new(
                    Name::from_text("example.test.").expect("a name"),
                    Class::IN,
                    Ttl::new(300).expect("a ttl"),
                    RData::Soa(dns_proto::Soa {
                        mname: Name::from_text("ns.example.test.").expect("a name"),
                        rname: Name::from_text("admin.example.test.").expect("a name"),
                        serial: dns_proto::Serial::new(6),
                        refresh: 3600,
                        retry: 600,
                        expire: 604_800,
                        minimum: 300,
                    }),
                ));
                let mut bytes = Vec::new();
                message.write(&mut bytes).expect("a request");
                bytes
            };
        }
        let (query, asked) = signed(unsigned, &ours());
        let (streamed, out) = ask(&service, &query, NAMED, Transport::Tcp).await;
        assert!(
            matches!(streamed, Streamed::Once(Response::Answered)),
            "{qtype:?}"
        );
        let answer = checked(&asked, &out);
        assert_eq!(answer.rcode(), Rcode::REFUSED, "{qtype:?}");
        let codes: Vec<u16> = answer
            .edns
            .iter()
            .flat_map(|edns| edns.extended_errors())
            .filter_map(Result::ok)
            .map(|error| error.code().value())
            .collect();
        assert_eq!(codes, [21], "{qtype:?}");
    }
}

/// The first label of a second owner of the large set, so a key name can share a long suffix with
/// its question.
const LONG_OWNER: &str = "aaaaaaaaaaaaaaaaaaaa.big";

/// A service of [`signing`] with a zone `big.test.` whose TXT set at `big`, and at [`LONG_OWNER`],
/// holds `octets` of text, and the key set `keys`.
fn with_big(octets: usize, keys: TsigKeys) -> DnsService {
    let chunks: Vec<String> = (0..octets.div_ceil(200))
        .map(|chunk| {
            let size = (octets - chunk * 200).min(200);
            format!("\"{}\"", "t".repeat(size))
        })
        .collect();
    let text = format!(
        "$TTL 300\n@ IN SOA ns admin ( 1 3600 600 604800 300 )\n@ IN NS ns\nns IN A 192.0.2.1\n\
         big IN TXT {set}\nalias IN CNAME big\n{LONG_OWNER} IN TXT {set}\n",
        set = chunks.join(" ")
    );
    let zone = zone::Zone::read(
        zone::ZoneId::new("big-test").expect("an id"),
        Name::from_text("big.test.").expect("a name"),
        &text,
    )
    .expect("a zone");
    let base = signing().0;
    let settings = Settings {
        zones: Arc::new(zone::Zones::new(vec![zone], zone::Served::Upstream).expect("zones")),
        ..settings_of(&base)
    };
    base.built_with(settings).with_tsig(
        Arc::new(ArcSwap::from_pointee(keys)),
        Arc::new(Replays::new()),
    )
}

/// The key set of the service, and the same key by a name of 128 octets under `hmac-sha512`.
fn keys_with_long() -> (TsigKeys, Arc<TsigKey>) {
    let long = format!("{}.{}.", "a".repeat(63), "b".repeat(62));
    let mut keys = TsigKeys::new();
    let secret = b"a secret of thirty-two octets!!!";
    keys.add(
        TsigKey::new(
            &Name::from_text(KEY).expect("a name"),
            TsigAlgorithm::HmacSha256,
            secret,
        )
        .expect("a key"),
    )
    .expect("room");
    let named = Name::from_text(&long).expect("a name");
    keys.add(TsigKey::new(&named, TsigAlgorithm::HmacSha512, secret).expect("a key"))
        .expect("room");
    (
        keys,
        Arc::new(TsigKey::new(&named, TsigAlgorithm::HmacSha512, secret).expect("a key")),
    )
}

/// A name of 255 octets in wire form under `big.test.`, so its question takes 259 octets.
fn longest_question() -> String {
    // 3 labels of 63 octets and one of 52, then `big.test.` (10 octets): 64 * 3 + 53 + 10 = 255.
    format!(
        "{}.{}.{}.{}.big.test.",
        "x".repeat(63),
        "y".repeat(63),
        "z".repeat(63),
        "w".repeat(52)
    )
}

/// A large answer over UDP to a signed request comes back as the question alone with TC set and
/// NOERROR, signed, and checks: the alias of a large set, which the writer cuts to its CNAME. At the bound, EDNS 512, a question of 259 octets and a key name of
/// 128 octets under `hmac-sha512`, the question and the OPT record pass the budget less the record:
/// the TC answer goes without the OPT record, is at most 512 octets, and checks. Break: the
/// truncated answer goes as the writer gave it, and the bound case is dropped.
#[tokio::test]
async fn a_large_answer_over_udp_is_the_question_alone_with_tc() {
    let (keys, long) = keys_with_long();
    let service = with_big(1_500, keys);
    // The alias and the large set: the writer keeps the CNAME and drops the set with TC, and the
    // signed answer is the question alone in its place.
    let (query, asked) = signed(
        request(Opcode::QUERY, "alias.big.test.", RecordType::TXT, None),
        &ours(),
    );
    let (streamed, out) = ask(&service, &query, NAMED, Transport::Udp).await;
    assert!(matches!(streamed, Streamed::Once(Response::Answered)));
    assert!(out.len() <= 512);
    let answer = checked(&asked, &out);
    assert!(answer.flags.truncated());
    assert_eq!(answer.rcode(), Rcode::NOERROR);
    assert_eq!(answer.questions.len(), 1);
    assert!(answer.answers.is_empty() && answer.authorities.is_empty());
    let name = longest_question();
    assert_eq!(Name::from_text(&name).expect("a name").wire_len(), 255);
    let (query, asked) = signed(
        request(Opcode::QUERY, &name, RecordType::TXT, Some(512)),
        &long,
    );
    let (streamed, out) = ask(&service, &query, NAMED, Transport::Udp).await;
    assert!(
        matches!(streamed, Streamed::Once(Response::Answered)),
        "the bound case"
    );
    assert!(out.len() <= 512, "{}", out.len());
    let answer = checked(&asked, &out);
    assert!(answer.flags.truncated());
    assert_eq!(answer.rcode(), Rcode::NOERROR);
    assert!(answer.edns.is_none(), "no room for the OPT record");
}

/// An answer that fills its payload over UDP still fits with its record: for a TXT set of each
/// size whose unsigned answer is within the record of 1232 octets, the signed answer is at most
/// 1232 octets and checks. Break: the budget keeps no room.
#[tokio::test]
async fn an_answer_that_fills_its_payload_fits_with_its_record() {
    let mut met = 0;
    for octets in (900..1232).step_by(4) {
        let (keys, _) = keys_with_long();
        let service = with_big(octets, keys);
        let plain = request(Opcode::QUERY, "big.big.test.", RecordType::TXT, Some(1232));
        let (_, unsigned) = ask(&service, &plain, NAMED, Transport::Udp).await;
        let (query, asked) = signed(plain, &ours());
        let room = 1232 - 160;
        if unsigned.len() <= room || unsigned.len() > 1232 {
            continue;
        }
        met += 1;
        let (_, out) = ask(&service, &query, NAMED, Transport::Udp).await;
        assert!(out.len() <= 1232, "{octets}: {}", out.len());
        checked(&asked, &out);
    }
    assert!(met > 0, "no size met the bound");
}

/// The answers to signed requests over DoT end on the block of 468 with their record, stay under
/// the ceiling, and check. A key name that shares the labels of the question (`k.example.test.`)
/// goes as a pointer, so the record is shorter than its bound. A question that points into the
/// header of its request, `a.` read from the ID `01 61` and the first octet of the flags, is
/// written in full in the answer, and the key `k.a.` points into it there. Break: the appended
/// length is counted from the request, or taken as the bound.
#[tokio::test]
async fn a_signed_answer_over_dot_ends_on_its_block() {
    let secret = b"a secret of thirty-two octets!!!";
    let mut keys = TsigKeys::new();
    for name in ["k.example.test.", "k.a."] {
        keys.add(
            TsigKey::new(
                &Name::from_text(name).expect("a name"),
                TsigAlgorithm::HmacSha256,
                secret,
            )
            .expect("a key"),
        )
        .expect("room");
    }
    let service = with_big(100, keys);
    let near = key("k.example.test.", TsigAlgorithm::HmacSha256);
    let (query, asked) = signed(
        request(
            Opcode::QUERY,
            "www.example.test.",
            RecordType::A,
            Some(1232),
        ),
        &near,
    );
    let (_, out) = ask(&service, &query, NAMED, Transport::Tls).await;
    assert_eq!(out.len() % 468, 0, "{}", out.len());
    checked(&asked, &out);
    // The ID 0x0161 and a first octet of the flags of 0: `a.` at offset 0 of the header.
    let mut pointed = vec![
        0x01, 0x61, 0x00, 0x00, 0, 1, 0, 0, 0, 0, 0, 1, 0xc0, 0, 0, 1, 0, 1,
    ];
    pointed.extend_from_slice(&[0, 0, 41, 0x04, 0xd0, 0, 0, 0, 0, 0, 0]);
    let request_without = Message::parse(&pointed).expect("a request that reads");
    assert_eq!(request_without.questions[0].name.to_string(), "a.");
    let (query, asked) = signed(pointed, &key("k.a.", TsigAlgorithm::HmacSha256));
    let (streamed, out) = ask(&service, &query, NAMED, Transport::Tls).await;
    assert!(matches!(streamed, Streamed::Once(Response::Answered)));
    assert_eq!(out.len() % 468, 0, "{}", out.len());
    let answer = checked(&asked, &out);
    assert_eq!(answer.questions[0].name.to_string(), "a.");
}

/// The slip of a stranger past the bar of the table of strangers keeps the code of the answer
/// that it replaces, NXDOMAIN of the zone, and is signed: it checks. At the bound of
/// [`a_large_answer_over_udp_is_the_question_alone_with_tc`] the slip goes without its OPT record
/// and checks, and a versioned request there, whose slip needs the OPT record for BADVERS, gets
/// nothing. Break: the slip keeps its OPT record where it does not fit, and the BADVERS goes out
/// as its low four bits.
#[tokio::test]
async fn the_slip_of_a_stranger_is_signed() {
    let (keys, long) = keys_with_long();
    let base = with_big(100, keys);
    let settings = Settings {
        rates: tadoru_core::RateLimits::new(1, Vec::new()).with_strangers(1, 0),
        rate_window: rate::Window::of_minutes(1),
        ..settings_of(&base)
    };
    let service = base.built_with(settings);
    let (query, asked) = signed(
        request(
            Opcode::QUERY,
            "nothing.big.test.",
            RecordType::A,
            Some(1232),
        ),
        &ours(),
    );
    let (_, first) = ask(&service, &query, STRANGER, Transport::Udp).await;
    assert_eq!(checked(&asked, &first).rcode(), Rcode::NXDOMAIN);
    let (query, asked) = signed(
        request(
            Opcode::QUERY,
            "nothing.big.test.",
            RecordType::A,
            Some(1232),
        ),
        &ours(),
    );
    let (_, out) = ask(&service, &query, STRANGER, Transport::Udp).await;
    let slip = checked(&asked, &out);
    assert!(slip.flags.truncated(), "the slip");
    assert_eq!(slip.rcode(), Rcode::NXDOMAIN);
    assert!(slip.answers.is_empty() && slip.authorities.is_empty());
    let name = longest_question();
    let (query, asked) = signed(
        request(Opcode::QUERY, &name, RecordType::A, Some(512)),
        &long,
    );
    let (streamed, out) = ask(&service, &query, STRANGER, Transport::Udp).await;
    assert!(matches!(streamed, Streamed::Once(Response::Answered)));
    assert!(out.len() <= 512, "{}", out.len());
    let slip = checked(&asked, &out);
    assert!(slip.flags.truncated());
    assert!(slip.edns.is_none(), "no room for the OPT record");
    let mut versioned = request(Opcode::QUERY, &name, RecordType::A, Some(512));
    let at = versioned.len() - 5;
    versioned[at] = 1;
    let (query, _) = signed(versioned, &long);
    let (streamed, out) = ask(&service, &query, STRANGER, Transport::Udp).await;
    assert!(
        matches!(streamed, Streamed::Once(Response::Drop)),
        "{out:?}"
    );
}

/// An unsigned request is answered on each path of these tests, as it was before the step, and
/// its answer carries no TSIG record. Break: the step passes an unsigned request on with ARCOUNT
/// less one, so the request with its OPT record no longer reads and gets no answer.
#[tokio::test]
async fn an_unsigned_request_gets_no_record() {
    let (service, _) = signing();
    for (name, qtype, client, transport) in [
        ("www.example.test.", RecordType::A, NAMED, Transport::Udp),
        (
            "elsewhere.example.",
            RecordType::A,
            STRANGER,
            Transport::Tcp,
        ),
        ("example.test.", RecordType::AXFR, NAMED, Transport::Udp),
        ("www.example.test.", RecordType::A, NAMED, Transport::Tls),
    ] {
        let query = request(Opcode::QUERY, name, qtype, Some(1232));
        let (streamed, out) = ask(&service, &query, client, transport).await;
        assert!(
            matches!(streamed, Streamed::Once(Response::Answered)),
            "{name} {transport:?}: answered as before the step"
        );
        assert!(
            dns_proto::tsig::find(&out).expect("walks").is_none(),
            "{name} {transport:?}"
        );
    }
}

/// The gauge of the keys follows the set of the service when the binary calls it, under a recorder
/// that came after the set. Break: `note_tsig_keys` sets nothing.
#[test]
fn the_gauge_of_the_keys_reads_the_set_of_the_service() {
    let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
    let handle = recorder.handle();
    let (keys, _) = keys_with_long();
    let service = signing().0.with_tsig(
        Arc::new(ArcSwap::from_pointee(keys)),
        Arc::new(Replays::new()),
    );
    metrics::with_local_recorder(&recorder, || service.note_tsig_keys());
    let page = handle.render();
    assert!(page.contains("dns_tsig_keys 2"), "{page}");
}

/// Distinct valid signed UPDATEs over UDP from a stranger meet the table of strangers, as every
/// signed answer does: past the bar of the client, 60 over the window of these tests, and past the
/// budget of the server, one a second, no answer goes. Each update has its own ID, so its own MAC,
/// and the replay book refuses none. Break: the branch of an update skips the charge.
#[tokio::test]
async fn a_signed_update_to_a_stranger_meets_the_table_of_strangers() {
    let update = |id: u16| {
        let mut bytes = request(Opcode::UPDATE, "example.test.", RecordType::SOA, Some(1232));
        bytes[..2].copy_from_slice(&id.to_be_bytes());
        signed(bytes, &ours())
    };
    let bar = super::tsig::settings_with(
        tadoru_core::RateLimits::new(1, Vec::new()).with_strangers(1, 0),
    );
    let budget = super::tsig::settings_with(
        tadoru_core::RateLimits::new(1, Vec::new()).with_strangers(0, 1),
    );
    for (limit, settings, sends) in [("the bar", bar, 61_u16), ("the budget", budget, 10)] {
        let service = DnsService::new().built_with(settings).with_tsig(
            Arc::new(ArcSwap::from_pointee(super::tsig::held())),
            Arc::new(Replays::new()),
        );
        let mut answered = 0;
        for id in 0..sends {
            let (query, asked) = update(id);
            let (streamed, out) = ask(&service, &query, STRANGER, Transport::Udp).await;
            if matches!(streamed, Streamed::Once(Response::Answered)) {
                checked(&asked, &out);
                answered += 1;
            }
        }
        match limit {
            "the bar" => assert_eq!(answered, 60, "{limit}"),
            _ => assert!(answered <= 3, "{limit}: {answered} answered"),
        }
    }
}

/// A signed answer near the limit of a message over DoH still ends on its block: the budget keeps
/// the room of the longest record out of 65,535, and the padding counts the record of this answer
/// once more, against its own ceiling alone. An answer of about 65,000 octets pads to the last
/// block, 65,520, with its record, and checks. Break: the padding takes the room off the budget a
/// second time, and the answer stops short of the block.
#[tokio::test]
async fn a_signed_answer_near_the_limit_of_a_message_ends_on_its_block() {
    let mut met = false;
    for octets in (64_600..=65_000).step_by(50) {
        let (keys, _) = keys_with_long();
        let service = with_big(octets, keys);
        let plain = request(Opcode::QUERY, "big.big.test.", RecordType::TXT, Some(1232));
        let (_, unsigned) = ask(&service, &plain, NAMED, Transport::Tcp).await;
        if unsigned.len() <= 64_963 || unsigned.len() > 65_431 {
            continue;
        }
        met = true;
        let (query, asked) = signed(plain, &ours());
        let (streamed, out) = ask(&service, &query, NAMED, Transport::Https).await;
        assert!(matches!(streamed, Streamed::Once(Response::Answered)));
        assert_eq!(out.len(), 65_520, "{octets}: unsigned {}", unsigned.len());
        let answer = checked(&asked, &out);
        assert_eq!(answer.answers.len(), 1, "{octets}");
        break;
    }
    assert!(met, "no size met the window");
}

/// Near the limit of a message over DoH, the key name `k.aaaaaaaaaaaaaaaaaaaa.big.big.test.` shares
/// 35 octets of suffix with the question, so the record of the answer is 33 octets shorter than its
/// bound. The write of the padded answer keeps the record of this answer alone, and the signed
/// answer ends on the last block, 65,520 octets, and checks. Break: the write keeps the room of the
/// bound, and the answer stops short of the block.
#[tokio::test]
async fn a_record_shorter_than_its_bound_still_ends_on_the_last_block() {
    let secret = b"a secret of thirty-two octets!!!";
    let owner = format!("{LONG_OWNER}.big.test.");
    let near = format!("k.{owner}");
    let mut met = false;
    for octets in (64_600..=65_000).step_by(25) {
        let mut keys = TsigKeys::new();
        keys.add(
            TsigKey::new(
                &Name::from_text(&near).expect("a name"),
                TsigAlgorithm::HmacSha256,
                secret,
            )
            .expect("a key"),
        )
        .expect("room");
        let service = with_big(octets, keys);
        let plain = request(Opcode::QUERY, &owner, RecordType::TXT, Some(1232));
        let (_, unsigned) = ask(&service, &plain, NAMED, Transport::Tcp).await;
        // The window where the answer pads to the last block, under the bound of the record.
        if unsigned.len() <= 64_973 || unsigned.len() > 65_427 {
            continue;
        }
        met = true;
        let (query, asked) = signed(plain, &key(&near, TsigAlgorithm::HmacSha256));
        let (streamed, out) = ask(&service, &query, NAMED, Transport::Https).await;
        assert!(matches!(streamed, Streamed::Once(Response::Answered)));
        assert_eq!(out.len(), 65_520, "{octets}: unsigned {}", unsigned.len());
        assert_eq!(checked(&asked, &out).answers.len(), 1);
        break;
    }
    assert!(met, "no size met the window");
}

/// A signed IXFR over TCP at the serial of the zone, or ahead of it, gets the one SOA of the zone,
/// signed, and checks. It spends a start of the client as an unsigned one does: under the default
/// limit of 6 starts a minute, the seventh such poll gets SERVFAIL, signed. Break: every signed
/// IXFR gets REFUSED with code 21. Break: a signed IXFR spends no start.
#[tokio::test]
async fn a_signed_ixfr_that_holds_the_serial_gets_its_signed_soa() {
    let service = DnsService::new()
        .built_with(super::tsig::settings_with(tadoru_core::RateLimits::off()))
        .with_tsig(
            Arc::new(ArcSwap::from_pointee(super::tsig::held())),
            Arc::new(Replays::new()),
        );
    let ixfr = |serial: u32, id: u16| {
        let mut message = Message::parse(&request(
            Opcode::QUERY,
            "example.test.",
            RecordType::IXFR,
            Some(1232),
        ))
        .expect("a request")
        .into_owned();
        message.id = id;
        message.authorities.push(Record::new(
            Name::from_text("example.test.").expect("a name"),
            Class::IN,
            Ttl::new(300).expect("a ttl"),
            RData::Soa(dns_proto::Soa {
                mname: Name::from_text("ns.example.test.").expect("a name"),
                rname: Name::from_text("admin.example.test.").expect("a name"),
                serial: dns_proto::Serial::new(serial),
                refresh: 3600,
                retry: 600,
                expire: 604_800,
                minimum: 300,
            }),
        ));
        let mut bytes = Vec::new();
        message.write(&mut bytes).expect("a request");
        signed(bytes, &ours())
    };
    for poll in 0..7_u16 {
        let serial = if poll % 2 == 0 { 7 } else { 8 };
        let (query, asked) = ixfr(serial, 0x7c00 + poll);
        let (streamed, out) = ask(&service, &query, NAMED, Transport::Tcp).await;
        assert!(
            matches!(streamed, Streamed::Once(Response::Answered)),
            "{poll}"
        );
        let answer = checked(&asked, &out);
        if poll < 6 {
            assert_eq!(
                answer.rcode(),
                Rcode::NOERROR,
                "poll {poll} at serial {serial}"
            );
            assert!(
                matches!(answer.answers.as_slice(), [soa] if soa.record_type() == RecordType::SOA),
                "poll {poll}: the one SOA"
            );
        } else {
            assert_eq!(answer.rcode(), Rcode::SERVFAIL, "the seventh poll");
        }
    }
}

/// The signed REFUSED of a transfer counts in `dns_refused_total` with the reason `transfer`, as
/// every refusal of a transfer does. Break: the refusal counts nothing.
#[test]
fn the_signed_refusal_of_a_transfer_counts_as_a_refused_transfer() {
    let tally = super::tsig::Tally::default();
    super::tsig::counted(&tally, async {
        let (service, _) = signing();
        let (query, _) = signed(
            request(Opcode::QUERY, "example.test.", RecordType::AXFR, Some(1232)),
            &ours(),
        );
        ask(&service, &query, NAMED, Transport::Tcp).await;
    });
    assert_eq!(tally.of(telemetry::REFUSED, "reason=transfer"), 1);
}
