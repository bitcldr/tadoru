//! The tests of the stream mode, the seeds and the checks of its oracle.

use std::path::Path;

use dns_proto::{Class, Edns, Question, Record, Soa, Ttl};

use super::*;

/// A query of `qtype` for `name`, with an OPT record, and an SOA at `serial` in its authority
/// section where one is given.
pub(super) fn query(name: &str, qtype: RecordType, serial: Option<u32>) -> Message<'static> {
    let question = Question {
        name: Name::from_text(name).unwrap(),
        qtype,
        qclass: Class::IN,
    };
    let mut message = Message::query(0x6a01, Opcode::QUERY, question);
    message.edns = Some(Edns::new(1232));
    if let Some(serial) = serial {
        message.authorities.push(Record::new(
            Name::from_text(name).unwrap(),
            Class::IN,
            Ttl::new(300).unwrap(),
            RData::Soa(Soa {
                mname: Name::from_text("ns.home.arpa").unwrap(),
                rname: Name::from_text("admin.home.arpa").unwrap(),
                serial: Serial::new(serial),
                refresh: 3600,
                retry: 600,
                expire: 604_800,
                minimum: 300,
            }),
        ));
    }
    message
}

/// `message`, whose OPT record asks for EDNS EXPIRE with no data.
fn asking_expire(mut message: Message<'static>) -> Message<'static> {
    message.edns = message
        .edns
        .map(|edns| edns.with_expire(Some(dns_proto::Expire::Asked)));
    message
}

/// An input of the target: the control byte, the payload size, and the query.
pub(super) fn input(control: u8, message: &Message<'_>) -> Vec<u8> {
    let mut bytes = vec![control, 0x04, 0xd0];
    message.write(&mut bytes).unwrap();
    bytes
}

/// [`input`] of `message` with a TSIG record of a key that the service does not hold, with MAC
/// Size 0, which the TSIG step refuses with BADKEY.
fn of_a_stranger_key(control: u8, message: &Message<'_>) -> Vec<u8> {
    let mut query = Vec::new();
    message.write(&mut query).unwrap();
    badkey(control, query)
}

/// `query` with that record, behind the control byte `control` and the payload size.
pub(super) fn badkey(control: u8, mut query: Vec<u8>) -> Vec<u8> {
    let record = dns_proto::tsig::Tsig::new(
        Name::from_text("key.").unwrap(),
        Name::from_text("hmac-sha256.").unwrap(),
        1,
        300,
        0x6a01,
    )
    .unwrap();
    dns_proto::tsig::append(&mut query, &record).unwrap();
    let mut bytes = vec![control, 0x04, 0xd0];
    bytes.extend_from_slice(&query);
    bytes
}

/// The control byte of TCP from the named client, of TCP from a stranger, and of TLS from the
/// named client, in the stream mode.
const TCP: u8 = 6;
const TCP_STRANGER: u8 = 16;
const TLS: u8 = 7;

/// The control bytes of a session, from the named client but where it says a stranger: the
/// session 1 (TLS 1.3 with [`PIN`]) over TCP, TLS and QUIC and over TLS from a stranger, the
/// session 2 (no key) over TLS and QUIC, and the session 3 (TLS 1.2) over TLS and QUIC.
const S1_TCP: u8 = 86;
const S1_TLS: u8 = 87;
const S1_QUIC: u8 = 89;
const S1_TLS_STRANGER: u8 = 97;
const S2_TLS: u8 = 167;
const S2_QUIC: u8 = 169;
const S3_TLS: u8 = 247;
const S3_QUIC: u8 = 249;

/// The seeds of the stream mode, each with what the stream entry must do with it, by hand.
fn seeds() -> Vec<(String, Vec<u8>, Outcome)> {
    let seeds = shut()
        .into_iter()
        .map(|(label, bytes, outcome)| (label.to_owned(), bytes, outcome));
    #[cfg(debug_assertions)]
    let seeds = seeds.chain(super::ixfr::tests::seeds());
    seeds.collect()
}

/// The seeds of the gate shut.
fn shut() -> Vec<(&'static str, Vec<u8>, Outcome)> {
    let with_answer = {
        let mut message = query("home.arpa", RecordType::AXFR, None);
        message
            .answers
            .push(query("home.arpa", RecordType::A, Some(1)).authorities[0].clone());
        message
    };
    let wide_with_do = {
        let mut message = asking_expire(query(WIDE, RecordType::AXFR, None));
        message.edns = message.edns.map(|mut edns| {
            edns.dnssec_ok = true;
            edns
        });
        message
    };
    let wide_without_edns = {
        let mut message = query(WIDE, RecordType::AXFR, None);
        message.edns = None;
        message
    };
    let encrypted_without_edns = {
        let mut message = query(ENCRYPTED, RecordType::AXFR, None);
        message.edns = None;
        message
    };
    let axfr = |name: &str| query(name, RecordType::AXFR, None);
    // An AXFR with an SOA in its authority section, which its shape refuses.
    let with_authority = |mut message: Message<'static>| {
        let soa = query("home.arpa", RecordType::IXFR, Some(1)).authorities[0].clone();
        message.authorities.push(soa);
        message
    };
    // A query that advertises `size` octets.
    let advertising = |mut message: Message<'static>, size: u16| {
        message.edns = message.edns.map(|mut edns| {
            edns.payload_size = size;
            edns
        });
        message
    };
    // A query whose OPT record names the version `version`.
    let of_version = |mut message: Message<'static>, version: u8| {
        message.edns = message.edns.map(|mut edns| {
            edns.version = version;
            edns
        });
        message
    };
    // A query with a client subnet option of scope 0, which the check of EDNS takes.
    let with_subnet = |mut message: Message<'static>| {
        message.edns = message.edns.map(|edns| {
            let subnet = dns_proto::ClientSubnet::new([192, 168, 0, 0].into(), 24);
            edns.with_client_subnet(Some(&subnet))
        });
        message
    };
    vec![
        (
            "stream-axfr",
            input(TCP, &query("home.arpa", RecordType::AXFR, None)),
            Outcome::Transfer,
        ),
        (
            "stream-axfr-wide",
            input(TCP, &wide_with_do),
            Outcome::Transfer,
        ),
        (
            "stream-axfr-wide-no-edns",
            input(TCP, &wide_without_edns),
            Outcome::Transfer,
        ),
        (
            "stream-axfr-stranger",
            input(TCP_STRANGER, &query("home.arpa", RecordType::AXFR, None)),
            Outcome::Once(Rcode::REFUSED),
        ),
        (
            "stream-axfr-case",
            input(TCP, &query("HOME.Arpa", RecordType::AXFR, None)),
            Outcome::Transfer,
        ),
        (
            "stream-ixfr-current",
            input(TCP, &query("home.arpa", RecordType::IXFR, Some(1))),
            Outcome::Once(Rcode::NOERROR),
        ),
        (
            "stream-ixfr-behind",
            input(TCP, &query("home.arpa", RecordType::IXFR, Some(0))),
            Outcome::Transfer,
        ),
        (
            "stream-ixfr-half-space",
            input(
                TCP,
                &query("home.arpa", RecordType::IXFR, Some(1 + (1 << 31))),
            ),
            Outcome::Transfer,
        ),
        (
            "stream-axfr-below",
            input(TCP, &query("nas.home.arpa", RecordType::AXFR, None)),
            Outcome::Once(Rcode::NOTAUTH),
        ),
        (
            "stream-axfr-below-stranger",
            input(
                TCP_STRANGER,
                &query("nas.home.arpa", RecordType::AXFR, None),
            ),
            Outcome::Once(Rcode::REFUSED),
        ),
        (
            "stream-axfr-with-answer",
            input(TCP, &with_answer),
            Outcome::Once(Rcode::FORMERR),
        ),
        (
            "stream-axfr-tls",
            input(TLS, &query("home.arpa", RecordType::AXFR, None)),
            Outcome::Once(Rcode::REFUSED),
        ),
        (
            "stream-a",
            input(TCP, &query("nas.home.arpa", RecordType::A, None)),
            Outcome::Once(Rcode::NOERROR),
        ),
        (
            "stream-axfr-expire",
            input(
                TCP,
                &asking_expire(query("home.arpa", RecordType::AXFR, None)),
            ),
            Outcome::Transfer,
        ),
        (
            "stream-axfr-copy",
            input(TCP, &query("copy.test", RecordType::AXFR, None)),
            Outcome::Transfer,
        ),
        (
            "stream-axfr-copy-expire",
            input(
                TCP,
                &asking_expire(query("copy.test", RecordType::AXFR, None)),
            ),
            Outcome::Transfer,
        ),
        (
            "stream-ixfr-copy-behind",
            input(
                TCP,
                &asking_expire(query("copy.test", RecordType::IXFR, Some(6))),
            ),
            Outcome::Transfer,
        ),
        (
            "stream-ixfr-copy-current",
            input(TCP, &query("copy.test", RecordType::IXFR, Some(7))),
            Outcome::Once(Rcode::NOERROR),
        ),
        (
            "stream-ixfr-copy-current-expire",
            input(
                TCP,
                &asking_expire(query("copy.test", RecordType::IXFR, Some(7))),
            ),
            Outcome::Once(Rcode::NOERROR),
        ),
        (
            "stream-axfr-copy-stranger",
            input(TCP_STRANGER, &query("copy.test", RecordType::AXFR, None)),
            Outcome::Once(Rcode::REFUSED),
        ),
        (
            "stream-axfr-corp",
            input(TCP, &query("corp.test", RecordType::AXFR, None)),
            Outcome::Once(Rcode::SERVFAIL),
        ),
        (
            "stream-axfr-gone",
            input(
                TCP,
                &asking_expire(query("gone.test", RecordType::AXFR, None)),
            ),
            Outcome::Once(Rcode::SERVFAIL),
        ),
        (
            "stream-ixfr-gone",
            input(TCP, &query("gone.test", RecordType::IXFR, Some(1))),
            Outcome::Once(Rcode::SERVFAIL),
        ),
        (
            "stream-axfr-below-corp",
            input(TCP, &query("www.corp.test", RecordType::AXFR, None)),
            Outcome::Once(Rcode::NOTAUTH),
        ),
        (
            "stream-axfr-gone-stranger",
            input(TCP_STRANGER, &query("gone.test", RecordType::AXFR, None)),
            Outcome::Once(Rcode::REFUSED),
        ),
        (
            "stream-axfr-badkey",
            of_a_stranger_key(TCP, &query("home.arpa", RecordType::AXFR, None)),
            Outcome::Once(Rcode::NOTAUTH),
        ),
        (
            "stream-axfr-badkey-stranger",
            of_a_stranger_key(TCP_STRANGER, &query("home.arpa", RecordType::AXFR, None)),
            Outcome::Once(Rcode::NOTAUTH),
        ),
        (
            "stream-a-badkey-tls",
            of_a_stranger_key(TLS, &query("nas.home.arpa", RecordType::A, None)),
            Outcome::Once(Rcode::NOTAUTH),
        ),
        (
            "stream-axfr-pin-tls",
            input(S1_TLS, &axfr(PINNED)),
            Outcome::Transfer,
        ),
        (
            "stream-axfr-pin-quic",
            input(S1_QUIC, &axfr(PINNED)),
            Outcome::Transfer,
        ),
        (
            "stream-axfr-pin-no-key",
            input(S2_TLS, &axfr(PINNED)),
            Outcome::Once(Rcode::REFUSED),
        ),
        (
            "stream-axfr-pin-tcp",
            input(S1_TCP, &axfr(PINNED)),
            Outcome::Once(Rcode::REFUSED),
        ),
        (
            "stream-ixfr-encrypted-current-tls",
            input(S1_TLS, &query(ENCRYPTED, RecordType::IXFR, Some(1))),
            Outcome::Once(Rcode::NOERROR),
        ),
        (
            "stream-axfr-encrypted-quic",
            input(S2_QUIC, &axfr(ENCRYPTED)),
            Outcome::Transfer,
        ),
        (
            "stream-axfr-encrypted-tcp",
            input(TCP, &axfr(ENCRYPTED)),
            Outcome::Once(Rcode::REFUSED),
        ),
        (
            "stream-axfr-encrypted-tcp-no-edns",
            input(TCP, &encrypted_without_edns),
            Outcome::Once(Rcode::REFUSED),
        ),
        (
            "stream-axfr-encrypted-tcp-session",
            input(S1_TCP, &axfr(ENCRYPTED)),
            Outcome::Once(Rcode::REFUSED),
        ),
        (
            "stream-axfr-encrypted-tls-no-session",
            input(TLS, &axfr(ENCRYPTED)),
            Outcome::Once(Rcode::REFUSED),
        ),
        (
            "stream-axfr-encrypted-stranger-tls",
            input(S1_TLS_STRANGER, &axfr(ENCRYPTED)),
            Outcome::Once(Rcode::REFUSED),
        ),
        (
            "stream-axfr-tls12",
            input(S3_TLS, &axfr("home.arpa")),
            Outcome::Once(Rcode::REFUSED),
        ),
        (
            "stream-axfr-tls12-quic",
            input(S3_QUIC, &axfr("home.arpa")),
            Outcome::Once(Rcode::REFUSED),
        ),
        (
            "stream-axfr-encrypted-expire-quic",
            input(S2_QUIC, &asking_expire(axfr(ENCRYPTED))),
            Outcome::Transfer,
        ),
        (
            "stream-ixfr-pin-current-expire-tls",
            input(
                S1_TLS,
                &asking_expire(query(PINNED, RecordType::IXFR, Some(1))),
            ),
            Outcome::Once(Rcode::NOERROR),
        ),
        (
            "stream-axfr-tls12-authority",
            input(S3_TLS, &with_authority(axfr("home.arpa"))),
            Outcome::Once(Rcode::REFUSED),
        ),
        (
            "stream-axfr-encrypted-tcp-subnet",
            input(TCP, &with_subnet(axfr(ENCRYPTED))),
            Outcome::Once(Rcode::REFUSED),
        ),
        (
            "stream-axfr-wide-tls",
            input(S1_TLS, &advertising(axfr(WIDE), u16::MAX)),
            Outcome::Transfer,
        ),
        (
            "stream-ixfr-encrypted-subnet-tls",
            input(
                S1_TLS,
                &with_subnet(query(ENCRYPTED, RecordType::IXFR, Some(1))),
            ),
            Outcome::Once(Rcode::NOERROR),
        ),
        (
            "stream-axfr-below-encrypted-tcp",
            input(TCP, &axfr("nas.tls.test")),
            Outcome::Once(Rcode::REFUSED),
        ),
        (
            "stream-ixfr-tls-no-session",
            input(TLS, &query("home.arpa", RecordType::IXFR, Some(1))),
            Outcome::Once(Rcode::REFUSED),
        ),
        (
            "stream-axfr-tls12-badvers",
            input(S3_TLS, &of_version(axfr("home.arpa"), 1)),
            Outcome::Once(Rcode::BADVERS),
        ),
        (
            "stream-axfr-tls-authority",
            input(S2_TLS, &with_authority(axfr("home.arpa"))),
            Outcome::Once(Rcode::FORMERR),
        ),
        (
            "stream-pointer-badkey",
            // The first name points at the low octet of QDCOUNT in the header, so the
            // refusal copies no question.
            badkey(
                TCP,
                vec![
                    0x6a, 0x01, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0xc0, 5, 0, 1, 0, 1,
                ],
            ),
            Outcome::Once(Rcode::NOTAUTH),
        ),
        // The seeds of a signed request. The service holds `KEY` and reads the clock at `NOW`.
        (
            "stream-a-signed-tcp",
            signed_input(TCP, &query("nas.home.arpa", RecordType::A, None), NOW),
            Outcome::Once(Rcode::NOERROR),
        ),
        (
            "stream-axfr-signed-tcp",
            signed_input(TCP, &axfr("home.arpa"), NOW),
            Outcome::Transfer,
        ),
        (
            "stream-axfr-signed-wide",
            signed_input(TCP, &axfr(WIDE), NOW),
            Outcome::Transfer,
        ),
        (
            "stream-axfr-signed-tls",
            signed_input(S2_TLS, &axfr("home.arpa"), NOW),
            Outcome::Transfer,
        ),
        (
            "stream-axfr-signed-edge",
            signed_input(TCP, &axfr("home.arpa"), NOW - 300),
            Outcome::Transfer,
        ),
        (
            "stream-axfr-signed-other-id",
            with_id(signed_input(TCP, &axfr("home.arpa"), NOW), 0x5a5a),
            Outcome::Transfer,
        ),
        (
            "stream-axfr-signed-stranger",
            signed_input(TCP_STRANGER, &axfr("home.arpa"), NOW),
            Outcome::Once(Rcode::REFUSED),
        ),
        (
            "stream-axfr-signed-stale",
            signed_input(TCP, &axfr("home.arpa"), NOW - 301),
            Outcome::Once(Rcode::NOTAUTH),
        ),
        (
            "stream-ixfr-signed-current",
            signed_input(TCP, &query("home.arpa", RecordType::IXFR, Some(1)), NOW),
            Outcome::Once(Rcode::NOERROR),
        ),
    ]
}

/// `message` signed by `KEY` at `at`, the seconds since 1970, behind the control byte `control`
/// and the payload size of [`input`].
pub(super) fn signed_input(control: u8, message: &Message<'_>, at: u64) -> Vec<u8> {
    let mut query = wire(message);
    let key = Arc::new(crate::notify::fuzzing::key().unwrap());
    tadoru_core::tsig::TsigAsked::sign(&mut query, key, at).unwrap();
    let mut bytes = vec![control, 0x04, 0xd0];
    bytes.extend_from_slice(&query);
    bytes
}

/// `input` with the header ID `id`, which the signature does not cover: the MAC takes the
/// Original ID of the record in its place.
pub(super) fn with_id(mut input: Vec<u8>, id: u16) -> Vec<u8> {
    input[3..5].copy_from_slice(&id.to_be_bytes());
    input
}

/// The seeds of the stream mode, with the gate shut and open:
/// `TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p pipeline seeds` writes them, and each passes the
/// checks with the outcome it was written for. So each seed reaches its branch, and a check
/// that a seed reaches fails here, not first in CI.
#[cfg(debug_assertions)]
#[tokio::test]
async fn seeds_of_the_stream_mode_hold() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("fuzz/seeds/pipeline");
    let write = std::env::var_os("TADORU_WRITE_FUZZ_SEEDS").is_some();
    for (label, bytes, wanted) in seeds() {
        assert_eq!(checked(&bytes).await, Some(Ok(wanted)), "{label}");
        assert_eq!(stream_for_fuzzing(&bytes).await, Some(Ok(())), "{label}");
        let path = dir.join(&label);
        if write {
            std::fs::write(&path, &bytes).unwrap();
        }
        assert!(
            std::fs::read(&path).unwrap_or_default() == bytes,
            "{label} is stale: TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p pipeline seeds"
        );
    }
}

/// What the service of the mode, which holds `KEY` and reads `NOW` while the caller holds a
/// `FixedNow` at `NOW`, does with the input `data`
/// of the gate shut: the stream, the octets, and the query as it came and without its record.
async fn ran_keyed(data: &[u8]) -> (Streamed, Vec<u8>, Vec<u8>, Vec<u8>) {
    let input = stream_input(data).unwrap();
    let service = keyed(
        DnsService::new()
            .with_zones(zones())
            .with_answer_payload(u16::MAX)
            .open_to_every_address(),
    );
    let sender = if input.named { NAMED } else { STRANGER };
    let mut out = Vec::new();
    let streamed = entered(
        &service,
        input.query,
        on_session(
            context(sender, input.transport, input.server_limit).unwrap(),
            input.session,
        ),
        &mut out,
    )
    .await;
    let plain = signed::plain_of(input.query, input.transport).unwrap_or_default();
    (streamed, out, input.query.to_vec(), plain)
}

/// The `Asked` of `data` as the mode reads it, from the named client over TCP.
fn asked_of_seed<'a>(query: &'a [u8], signed: Option<&'a [u8]>) -> Asked<'a> {
    Asked {
        transport: Transport::Tcp,
        named: true,
        server_limit: 1232,
        query,
        outside: None,
        session: None,
        signed,
    }
}

/// The messages of a signed transfer go through its seal in order, and each checks with
/// `StreamCheck`: the AXFR of the wide zone takes several messages, each with a record, and the
/// seal of another transfer, whose chain starts at another request MAC, fails. Break: the first
/// message not signed over the request MAC, or the seal of a transfer skipping every second
/// message.
#[cfg(debug_assertions)]
#[tokio::test]
async fn the_messages_of_a_signed_transfer_check_in_order() {
    let _now = FixedNow::at(NOW);
    let ask = |at| signed_input(TCP, &query(WIDE, RecordType::AXFR, None), at);
    let (first, _, signed_query, _) = ran_keyed(&ask(NOW)).await;
    let (second, _, other_query, _) = ran_keyed(&ask(NOW - 1)).await;
    let (Streamed::Transfer(first), Streamed::Transfer(second)) = (first, second) else {
        panic!("a signed AXFR of the wide zone is a transfer")
    };
    let messages = || first.messages().collect::<Vec<_>>();
    let plain = signed::unseal_stream(&signed_query, first.seal().unwrap(), messages()).unwrap();
    assert!(plain.len() >= 3, "{} messages", plain.len());
    // The seal of the first transfer has signed messages already, so a new check of the same
    // request reads a chain that runs on from them: it fails at the first message.
    let failure = signed::unseal_stream(&other_query, second.seal().unwrap(), messages()).unwrap();
    assert_eq!(
        failure.len(),
        plain.len(),
        "the other request checks on its own"
    );
    let wrong = signed::unseal_stream(&other_query, first.seal().unwrap(), messages());
    assert!(wrong.is_err_and(|failure| failure.contains("does not check")));
}

/// The seal follows the request: a signed request whose stream has no seal, and an unsigned
/// request whose stream has one, each fail. Break: the two arms of the match on the seal left
/// out.
#[tokio::test]
async fn the_seal_follows_the_request() {
    let _now = FixedNow::at(NOW);
    let axfr = |at: Option<u64>| match at {
        Some(at) => signed_input(TCP, &query("home.arpa", RecordType::AXFR, None), at),
        None => input(TCP, &query("home.arpa", RecordType::AXFR, None)),
    };
    let (streamed, out, query, plain) = ran_keyed(&axfr(Some(NOW))).await;
    assert!(matches!(streamed, Streamed::Transfer(_)));
    let failure = check(&zones(), &asked_of_seed(&plain, None), streamed, &out);
    assert!(failure.is_err_and(|failure| failure.contains("an unsigned request got a signed")));
    let _ = query;
    let (streamed, out, query, _) = ran_keyed(&axfr(None)).await;
    assert!(matches!(streamed, Streamed::Transfer(_)));
    let failure = check(
        &zones(),
        &asked_of_seed(&query[..], Some(&query[..])),
        streamed,
        &out,
    );
    assert!(failure.is_err_and(|failure| failure.contains("a signed request got an unsigned")));
}

/// A signed answer of one message checks with `TsigAsked`: the current IXFR of `home.arpa` passes,
/// and fails with one octet of its MAC changed, and with a time that the check refuses.
/// Break: the check of the MAC left out, or each answer signed 301 seconds off.
#[cfg(debug_assertions)]
#[tokio::test]
async fn a_signed_answer_of_one_message_checks() {
    let _now = FixedNow::at(NOW);
    let data = seeds()
        .into_iter()
        .find(|(label, ..)| label == "stream-ixfr-signed-current")
        .unwrap()
        .1;
    let (streamed, out, query, plain) = ran_keyed(&data).await;
    let ask = asked_of_seed(&plain, Some(&query));
    let again = || match &streamed {
        Streamed::Once(response) => Streamed::Once(*response),
        Streamed::Transfer(_) => panic!("an IXFR of the current serial is one message"),
    };
    assert_eq!(
        check(&zones(), &ask, again(), &out),
        Ok(Outcome::Once(Rcode::NOERROR))
    );
    // The MAC ends 6 octets before the end: the Original ID, the Error and the Other Data.
    let mut bad = out.clone();
    let at = bad.len() - 7;
    bad[at] ^= 1;
    let failure = check(&zones(), &ask, again(), &bad).unwrap_err();
    assert!(failure.contains("does not check"), "{failure}");
    // The same octets as an answer to an unsigned request: a record that no signature covers.
    let failure = check(&zones(), &asked_of_seed(&plain, None), again(), &out).unwrap_err();
    assert!(failure.contains("carries"), "{failure}");
}

/// An answer to a request with no record carries none. Break: the rule of the answer with no
/// signature left out of `signature_rules`.
#[cfg(debug_assertions)]
#[tokio::test]
async fn an_unsigned_answer_carries_no_record() {
    let _now = FixedNow::at(NOW);
    let data = input(TCP, &query("nas.home.arpa", RecordType::A, None));
    let (streamed, mut out, query, _) = ran_keyed(&data).await;
    let ask = asked_of_seed(&query, None);
    let again = || match &streamed {
        Streamed::Once(response) => Streamed::Once(*response),
        Streamed::Transfer(_) => panic!("a query of A is one message"),
    };
    assert_eq!(
        check(&zones(), &ask, again(), &out),
        Ok(Outcome::Once(Rcode::NOERROR))
    );
    let record = dns_proto::tsig::Tsig::new(
        crate::notify::fuzzing::key().unwrap().name().clone(),
        Name::from_text("hmac-sha256.").unwrap(),
        NOW,
        300,
        0x6a01,
    )
    .unwrap();
    dns_proto::tsig::append(&mut out, &record).unwrap();
    let failure = check(&zones(), &ask, again(), &out).unwrap_err();
    assert!(failure.contains("carries"), "{failure}");
}

/// A request that the TSIG step refuses with `KEY`, a stale signature over TCP, may not be
/// dropped. Break: the oracle judges with the set of a service that holds no key, which takes
/// the request for one of a key that the service does not hold only.
#[tokio::test]
async fn the_oracle_requires_the_refusal_of_a_stale_signature() {
    let data = signed_input(TCP, &query("nas.home.arpa", RecordType::A, None), NOW - 301);
    let query = &data[3..];
    let dropped = check(
        &zones(),
        &asked_of_seed(query, None),
        Streamed::Once(Response::Drop),
        &[],
    );
    assert!(dropped.is_err_and(|failure| failure.contains("no answer over a stream")));
}

/// The oracle requires the refusal of the TSIG step over a stream: a query of A with a TSIG
/// record of a key that the service does not hold, over TCP, may not be dropped, and its
/// refusal passes. Break: the oracle takes a drop of such a query as silence.
#[tokio::test]
async fn the_oracle_requires_the_refusal_over_a_stream() {
    let data = badkey(TCP, wire(&query("nas.home.arpa", RecordType::A, None)));
    let query = &data[3..];
    let asked = Asked {
        transport: Transport::Tcp,
        named: true,
        server_limit: 1232,
        query,
        outside: None,
        session: None,
        signed: None,
    };
    let dropped = check(&zones(), &asked, Streamed::Once(Response::Drop), &[]);
    assert!(
        dropped.is_err_and(|failure| failure.contains("no answer over a stream")),
        "a drop over a stream passed"
    );
    assert_eq!(
        checked(&data).await,
        Some(Ok(Outcome::Once(Rcode::NOTAUTH)))
    );
}

/// The bytes of `message`.
pub(super) fn wire(message: &Message<'_>) -> Vec<u8> {
    let mut bytes = Vec::new();
    message.write(&mut bytes).unwrap();
    bytes
}

/// What the stream entry answers `query` over `transport`, from the named client or a
/// stranger, as one message.
async fn answer_of(query: &[u8], transport: Transport, named: bool) -> Vec<u8> {
    let sender = if named { NAMED } else { STRANGER };
    let context = QueryContext::new(
        crate::PeerAddress::new(SocketAddr::from((sender, 53535))).unwrap(),
        SocketAddr::from(([192, 0, 2, 53], 53)),
        transport,
        1232,
        Relays::PLAIN,
    );
    let mut out = Vec::new();
    let service = DnsService::new()
        .with_zones(zones())
        .open_to_every_address();
    match service.handle_stream(query, context, &mut out).await {
        Streamed::Once(Response::Answered) => out,
        other => panic!("not one answer: {other:?}"),
    }
}

/// The oracle of a refusal that is due reads every Extended DNS Error. The refusal of a TLS
/// context with no session, code 18 with no text, passes. The same answer with one more
/// Extended DNS Error of a single octet, which does not read, fails, though the error that it
/// wants is still there.
#[tokio::test]
async fn the_oracle_refuses_an_extended_error_that_does_not_read() {
    let request = query("home.arpa", RecordType::AXFR, None);
    let context = context(NAMED, Transport::Tls, 1232).unwrap();
    let service = DnsService::new()
        .with_zones(zones())
        .open_to_every_address();
    let mut out = Vec::new();
    let streamed = service
        .handle_stream(&wire(&request), context, &mut out)
        .await;
    assert!(matches!(streamed, Streamed::Once(Response::Answered)));
    let due = due(&request, Transport::Tls, None, true).unwrap();
    assert_eq!(due, Due::Refused(""));
    let answer = Message::parse(&out).unwrap();
    assert_eq!(holds_due(&request, &answer, due), Ok(()));
    // The OPT record is the last record, so its options end the message, and its RDLENGTH
    // stands right before them.
    let options: usize = answer
        .edns
        .iter()
        .flat_map(|edns| edns.options())
        .map(|(_, value)| 4 + value.len())
        .sum();
    let at = out.len() - options - 2;
    let length = u16::from_be_bytes([out[at], out[at + 1]]);
    assert_eq!(usize::from(length), options);
    let mut bad = out.clone();
    bad[at..at + 2].copy_from_slice(&(length + 5).to_be_bytes());
    bad.extend_from_slice(&[0, 15, 0, 1, 7]);
    let answer = Message::parse(&bad).unwrap();
    assert!(holds_due(&request, &answer, due).is_err());
}

/// The oracle of the padding of a stream takes one padding option, the last one, and no other
/// form of the same length. The first message of a transfer of `wide.test` over TLS on the
/// session 1, to a query that advertises 65,535 octets, passes. The same message with its
/// padding split into two options, of the same total length, fails. So does the message with a
/// padding option in front of another option.
#[tokio::test]
async fn the_oracle_takes_one_padding_option_and_the_last() {
    // A query that advertises 65,535 octets, so the first message pads over TLS.
    let mut request = query(WIDE, RecordType::AXFR, None);
    request.edns = Some(Edns::new(u16::MAX));
    let session = session_of(1, Transport::Tls).unwrap();
    let context = context(NAMED, Transport::Tls, 1232)
        .unwrap()
        .with_session(Arc::new(session));
    let service = DnsService::new()
        .with_zones(zones())
        .open_to_every_address();
    let mut out = Vec::new();
    let Streamed::Transfer(transfer) = service
        .handle_stream(&wire(&request), context, &mut out)
        .await
    else {
        panic!("no transfer");
    };
    let message = transfer.messages().next().unwrap().unwrap();
    transfer.end(Ended::Sent);
    assert_eq!(padded_message(&request, Transport::Tls, &message), Ok(()));
    // The padding option is the last one, and its octets are zeros: write a second header
    // inside it, so two options fill the same octets.
    let read = Message::parse(&message).unwrap();
    let len = read
        .edns
        .iter()
        .flat_map(|edns| edns.options())
        .find(|(code, _)| *code == PADDING)
        .map(|(_, data)| data.len())
        .unwrap();
    assert!(len >= 8, "{len} octets of padding");
    let start = message.len() - 4 - len;
    let mut split = message.clone();
    split[start + 2..start + 4].copy_from_slice(&4u16.to_be_bytes());
    split[start + 8..start + 10].copy_from_slice(&PADDING.to_be_bytes());
    split[start + 10..start + 12].copy_from_slice(&u16::try_from(len - 8).unwrap().to_be_bytes());
    assert_eq!(split.len(), message.len());
    assert!(padded_message(&request, Transport::Tls, &split).is_err());
    // The second option takes another code, so the one padding option is not the last.
    let mut first = split.clone();
    first[start + 8..start + 10].copy_from_slice(&65_001u16.to_be_bytes());
    assert!(padded_message(&request, Transport::Tls, &first).is_err());
}

/// The rules of every answer hold in the stream mode too. The answers of the A query over TCP
/// and over TLS pass, each under its own transport. The padded one fails as an answer over TCP,
/// the unpadded one fails as an answer over TLS, and either fails as the answer to the same
/// query with QR set.
#[tokio::test]
async fn every_answer_keeps_the_rules_of_both_modes() {
    let query = wire(&query("nas.home.arpa", RecordType::A, None));
    let tcp = answer_of(&query, Transport::Tcp, true).await;
    let tls = answer_of(&query, Transport::Tls, true).await;
    assert_eq!(
        answer_for_fuzzing(&query, &tcp, Transport::Tcp, 1232),
        Ok(())
    );
    assert_eq!(
        answer_for_fuzzing(&query, &tls, Transport::Tls, 1232),
        Ok(())
    );
    assert_eq!(
        answer_for_fuzzing(&query, &tls, Transport::Tcp, 1232),
        Err("padding over Tcp or without an OPT record".to_owned())
    );
    assert!(
        answer_for_fuzzing(&query, &tcp, Transport::Tls, 1232)
            .is_err_and(|failure| failure.contains("went out unpadded")),
        "an unpadded answer over TLS"
    );
    let mut response = query.clone();
    response[2] |= 0x80;
    assert_eq!(
        answer_for_fuzzing(&response, &tcp, Transport::Tcp, 1232),
        Err("answering a response starts a loop between two servers".to_owned())
    );
}

/// A dropped query leaves nothing to send, and its control, with the bytes of an answer left
/// behind, fails.
#[test]
fn a_dropped_query_leaves_nothing_to_send() {
    let query = wire(&query("home.arpa", RecordType::AXFR, None));
    let asked = Asked {
        transport: Transport::Tcp,
        named: true,
        server_limit: 1232,
        query: &query,
        outside: None,
        session: None,
        signed: None,
    };
    let dropped = || Streamed::Once(Response::Drop);
    assert_eq!(check(&zones(), &asked, dropped(), &[]), Ok(Outcome::Silent));
    assert_eq!(
        check(&zones(), &asked, dropped(), &query),
        Err("a dropped query left bytes to send".to_owned())
    );
}

/// With the gate shut, the SOA alone that answers an IXFR at the serial of `home.arpa` over TCP
/// carries the OPT record of a transfer: the payload size of the server. The real reply passes,
/// and the same reply with another payload size fails. Break: the check of that reply with no
/// payload size, which takes any.
#[tokio::test]
async fn the_soa_alone_over_tcp_carries_the_payload_size_of_the_server() {
    let query = wire(&query("home.arpa", RecordType::IXFR, Some(1)));
    let asked = Asked {
        transport: Transport::Tcp,
        named: true,
        server_limit: 1232,
        query: &query,
        outside: None,
        session: None,
        signed: None,
    };
    let answered = || Streamed::Once(Response::Answered);
    let reply = answer_of(&query, Transport::Tcp, true).await;
    assert_eq!(
        check(&zones(), &asked, answered(), &reply),
        Ok(Outcome::Once(Rcode::NOERROR))
    );
    let mut sized = Message::parse(&reply).unwrap().into_owned();
    sized.edns = sized.edns.map(|mut edns| {
        edns.payload_size = 4096;
        edns
    });
    let sized = wire(&sized);
    assert!(
        check(&zones(), &asked, answered(), &sized)
            .is_err_and(|error| error.contains("OPT record")),
        "another payload size passed"
    );
}

/// A stranger gets a refusal with every section empty, equal to the one outside every zone, and
/// nothing else. The control is the refusal that the pipeline writes. The same refusal with the
/// SOA of the zone in its authority section fails, and so does each other code, an Extended DNS
/// Error whose text names the zone, and the AA bit.
#[tokio::test]
async fn a_stranger_learns_nothing_of_the_zone() {
    let query = wire(&query("nas.home.arpa", RecordType::AXFR, None));
    let service = DnsService::new()
        .with_zones(zones())
        .open_to_every_address();
    let outside = outside_answer(&service, &query, (Transport::Tcp, None), 1232)
        .await
        .unwrap();
    let asked = Asked {
        transport: Transport::Tcp,
        named: false,
        server_limit: 1232,
        query: &query,
        outside: Some(&outside),
        session: None,
        signed: None,
    };
    let refused = answer_of(&query, Transport::Tcp, false).await;
    let answered = || Streamed::Once(Response::Answered);
    assert_eq!(
        check(&zones(), &asked, answered(), &refused),
        Ok(Outcome::Once(Rcode::REFUSED))
    );
    let apex = Name::from_text("home.arpa").unwrap();
    let soa = zones()
        .at_apex(&apex)
        .unwrap()
        .transfer_order()
        .next()
        .cloned()
        .unwrap();
    let mut leaked = Message::parse(&refused).unwrap();
    leaked.authorities.push(soa);
    let leaked = wire(&leaked);
    assert!(
        check(&zones(), &asked, answered(), &leaked).is_err(),
        "an authority SOA"
    );
    for code in [0u8, 2, 3, 9] {
        let mut other = refused.clone();
        other[3] = (other[3] & 0xf0) | code;
        assert!(
            check(&zones(), &asked, answered(), &other).is_err(),
            "the code {code}"
        );
    }
    let mut named = Message::parse(&refused).unwrap();
    named.edns = named.edns.map(|edns| {
        edns.with_extended_errors(&[
            dns_proto::ExtendedError::new(dns_proto::InfoCode::PROHIBITED).with_text("zone exists"),
        ])
    });
    let named = wire(&named);
    assert!(
        check(&zones(), &asked, answered(), &named)
            .is_err_and(|failure| failure.contains("differs from the one outside")),
        "an Extended DNS Error whose text names the zone"
    );
    let mut authoritative = refused.clone();
    authoritative[2] |= 0x04;
    assert!(
        check(&zones(), &asked, answered(), &authoritative)
            .is_err_and(|failure| failure.contains("differs from the one outside")),
        "the AA bit"
    );
}

/// The stream gives nothing after the message that ends the transfer. The control is the stream
/// that the pipeline gives, which reads whole. The same stream with its last message sent again
/// fails.
#[tokio::test]
async fn nothing_follows_the_end_of_a_transfer() {
    let query = wire(&query("home.arpa", RecordType::AXFR, None));
    let context = QueryContext::new(
        crate::PeerAddress::new(SocketAddr::from((NAMED, 53535))).unwrap(),
        SocketAddr::from(([192, 0, 2, 53], 53)),
        Transport::Tcp,
        1232,
        Relays::PLAIN,
    );
    let mut out = Vec::new();
    let service = DnsService::new()
        .with_zones(zones())
        .open_to_every_address();
    let Streamed::Transfer(transfer) = service.handle_stream(&query, context, &mut out).await
    else {
        panic!("no transfer");
    };
    let messages: Vec<_> = transfer.messages().collect();
    transfer.end(Ended::Sent);
    let reader = || {
        let limits = Limits {
            records: 100,
            messages: 10,
            octets: 1 << 20,
        };
        Reader::new(
            0x6a01,
            Name::from_text("home.arpa").unwrap(),
            Mode::Axfr,
            limits,
        )
    };
    assert!(matches!(
        read_stream(reader(), messages.clone().into_iter()),
        Ok(Transferred::Whole { .. })
    ));
    let mut longer = messages;
    longer.push(longer.last().cloned().unwrap());
    assert_eq!(
        read_stream(reader(), longer.into_iter()).err(),
        Some("a message after the end of the transfer".to_owned())
    );
}

/// Every seed and every regression of the target that is of the stream mode passes it, so a
/// regression of a transfer runs under `cargo test` as the target runs it.
/// `tests/regressions.rs` replays the regressions through `handle` alone.
#[cfg(debug_assertions)]
#[tokio::test]
async fn every_input_of_the_stream_mode_passes() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("fuzz");
    let mut streamed = 0;
    for dir in ["seeds", "regressions"] {
        for entry in std::fs::read_dir(root.join(dir).join("pipeline")).unwrap() {
            let path = entry.unwrap().path();
            let bytes = std::fs::read(&path).unwrap();
            if let Some(result) = checked(&bytes).await {
                assert!(result.is_ok(), "{}: {result:?}", path.display());
                streamed += 1;
            }
        }
    }
    assert!(streamed >= 11, "only {streamed} inputs of the stream mode");
}

/// A transfer of `wide.test` takes several messages, so the seeds of it reach the OPT record of
/// a later message. Break: the OPT record of a later message left out, which the seeds of
/// `wide.test` then fail.
#[tokio::test]
async fn a_transfer_of_the_wide_zone_takes_several_messages() {
    let zones = zones();
    let (zone, apex) = serving(&zones, &Name::from_text(WIDE).unwrap()).unwrap();
    let question = Question {
        name: apex,
        qtype: RecordType::AXFR,
        qclass: Class::IN,
    };
    let messages = dns_proto::transfer::Pack::new(
        1,
        question,
        false,
        Some(&Edns::new(1232)),
        1232,
        0,
        zone.transfer_order(),
    )
    .count();
    assert!(messages >= 3, "{messages}");
    for label in ["stream-axfr-wide", "stream-axfr-wide-no-edns"] {
        let (_, bytes, _) = seeds().into_iter().find(|(l, ..)| l == label).unwrap();
        assert_eq!(
            checked(&bytes).await,
            Some(Ok(Outcome::Transfer)),
            "{label}"
        );
    }
}

/// The inputs of the other modes are not of this one: an update, a datagram transport with the
/// gate shut, DoH and DoQ, and a control byte whose quotient by 5 is even, which keeps the entry
/// of `handle`. UDP with the gate open, 25, is of this mode.
#[test]
fn the_other_modes_keep_their_inputs() {
    let axfr = query("home.arpa", RecordType::AXFR, None);
    for control in [0, 1, 2, 3, 4, 5, 8, 9, 11, 28] {
        assert_eq!(stream_input(&input(control, &axfr)), None, "{control}");
    }
    let mut update = Message::query(1, Opcode::UPDATE, axfr.questions[0].clone());
    update.questions[0].qtype = RecordType::SOA;
    assert_eq!(stream_input(&input(TCP, &update)), None, "an update");
    assert!(stream_input(&input(TCP, &axfr)).is_some(), "the control");
    assert!(stream_input(&input(25, &axfr)).is_some_and(|input| input.open));
    for control in 250..=u8::MAX {
        assert_eq!(stream_input(&input(control, &axfr)), None, "{control}");
    }
}

/// Every byte below 250 picks the transport and the quotient that the saved inputs were written
/// with, and every byte from 250 is DoH on HTTP/3 with the quotient from 0, so the seeds of
/// `h3-update-*` reach the named sender, the stranger and the frozen zone. No saved input starts
/// with a byte from 250. Break: `byte % 6`, or HTTP/3 from 200.
#[test]
fn the_control_byte_keeps_the_meaning_of_saved_inputs() {
    let old = [
        Transport::Udp,
        Transport::Tcp,
        Transport::Tls,
        Transport::Https,
        Transport::Quic,
    ];
    for control in 0..250u8 {
        assert_eq!(
            fuzz_control(control),
            (old[usize::from(control % 5)], control / 5),
            "{control}"
        );
    }
    for (control, quotient) in (250..=u8::MAX).zip(0..) {
        assert_eq!(fuzz_control(control), (Transport::Http3, quotient));
    }
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("fuzz");
    for dir in ["seeds", "regressions"] {
        for entry in std::fs::read_dir(root.join(dir).join("pipeline")).unwrap() {
            let path = entry.unwrap().path();
            let name = path.file_name().unwrap().to_string_lossy().into_owned();
            let first = std::fs::read(&path).unwrap()[0];
            assert_eq!(
                first >= HTTP3_FROM,
                name.starts_with("h3-"),
                "{name} starts with {first}"
            );
        }
    }
}

/// The first byte of an input decides the gate and the tight budget. Break: read
/// the tight budget from another byte.
#[test]
fn the_first_byte_of_an_input_gives_the_gate_and_the_tight_budget() {
    // Divided by 20 an odd byte opens the gate, and divided by 40 an odd one makes it tight.
    let tight = stream_input(&[65, 0, 0]).unwrap();
    assert!(tight.open && tight.tight);
    let loose = stream_input(&[25, 0, 0]).unwrap();
    assert!(loose.open && !loose.tight);
}
