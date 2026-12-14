//! The UDP budget of an answer, its truncation, and the padding of each transport.

use super::*;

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
    let written = write_answer(
        &failure,
        &query,
        &context(Transport::Tls),
        &mut out,
        MAX_MESSAGE_LEN,
    )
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
