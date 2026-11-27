//! The protocol answers: silence, FORMERR, NOTIMP, the flags and every prefix of a query.

use super::*;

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
