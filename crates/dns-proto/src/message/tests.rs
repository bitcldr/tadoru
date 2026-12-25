#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::*;
use crate::{
    Class, EXTENDED_ERROR, ExtendedError, InfoCode, MessageKind, Name, Opcode, RData, Record,
    RecordType, Ttl,
};
use std::net::{Ipv4Addr, Ipv6Addr};

/// A complete response to `example.com A`: header, question, one answer whose
/// name is compressed back to the question.
///
/// Every type and class is a hand-written literal, not `RecordType::A.value()`,
/// so a symmetric mistake in the constants and the parser cannot pass.
fn response() -> Vec<u8> {
    let mut message = Vec::new();
    message.extend_from_slice(&[0x12, 0x34]); // id
    message.extend_from_slice(&[0x81, 0x80]); // QR, RD, RA
    message.extend_from_slice(&[0x00, 0x01]); // qdcount 1
    message.extend_from_slice(&[0x00, 0x01]); // ancount 1
    message.extend_from_slice(&[0x00, 0x00]); // nscount 0
    message.extend_from_slice(&[0x00, 0x00]); // arcount 0

    message.extend_from_slice(b"\x07example\x03com\x00"); // QNAME at 12
    message.extend_from_slice(&[0x00, 0x01]); // QTYPE A
    message.extend_from_slice(&[0x00, 0x01]); // QCLASS IN

    message.extend_from_slice(b"\xC0\x0C"); // answer name -> 12
    message.extend_from_slice(&[0x00, 0x01]); // TYPE A
    message.extend_from_slice(&[0x00, 0x01]); // CLASS IN
    message.extend_from_slice(&[0x00, 0x00, 0x01, 0x2C]); // TTL 300
    message.extend_from_slice(&[0x00, 0x04]); // RDLENGTH 4
    message.extend_from_slice(&[93, 184, 216, 34]);
    message
}

#[test]
fn parses_a_whole_response() {
    let bytes = response();
    let message = Message::parse(&bytes).unwrap();

    assert_eq!(message.id, 0x1234);
    assert_eq!(message.flags.kind(), MessageKind::Response);

    assert_eq!(message.questions.len(), 1);
    assert_eq!(message.questions[0].name.to_string(), "example.com.");
    assert_eq!(message.questions[0].qtype, RecordType::A);

    assert_eq!(message.answers.len(), 1);
    assert_eq!(message.answers[0].name.to_string(), "example.com.");
    assert_eq!(
        message.answers[0].rdata,
        RData::A(Ipv4Addr::new(93, 184, 216, 34))
    );
    assert_eq!(message.answers[0].ttl, Ttl::new(300).unwrap());

    assert!(message.authorities.is_empty());
    assert!(message.additionals.is_empty());
}

/// A parse and a write give back the same message. The bytes can differ,
/// because the writer decides for itself where a pointer saves space.
#[test]
fn round_trips_through_write_and_parse() {
    let bytes = response();
    let message = Message::parse(&bytes).unwrap();

    let mut out = Vec::new();
    message.write(&mut out).unwrap();
    assert_eq!(Message::parse(&out).unwrap(), message);

    // The answer repeats the question name, so the writer points at it.
    assert_eq!(out.len(), bytes.len());
}

/// A message carries no counts, so a constructed one is stable under write
/// and parse. Stored counts break this test, because `Header::response_to`
/// zeroes every count while the message still holds a question.
#[test]
fn a_constructed_response_survives_a_round_trip() {
    let bytes = response();
    let query = Message::parse(&bytes).unwrap();
    let response = Message::response_to(&query, Edns::DEFAULT_PAYLOAD_SIZE);

    let mut out = Vec::new();
    response.write(&mut out).unwrap();

    assert_eq!(Message::parse(&out).unwrap(), response);
    assert_eq!(response.header().unwrap().qdcount(), 1);
}

#[test]
fn counts_are_derived_from_the_sections() {
    let bytes = response();
    let mut message = Message::parse(&bytes).unwrap();
    message.answers.clear();

    assert_eq!(message.header().unwrap().ancount(), 0);

    let mut out = Vec::new();
    message.write(&mut out).unwrap();
    let written = Header::parse(&out).unwrap();
    assert_eq!(written.ancount(), 0, "the header follows the sections");
    assert_eq!(written.qdcount(), 1);
}

/// Counts that no message of this size can honour are refused before any
/// section is parsed.
#[test]
fn rejects_counts_the_message_cannot_hold() {
    let mut bytes = response();
    bytes[6] = 0xFF; // ancount high
    bytes[7] = 0xFF; // ancount low

    let error = Message::parse(&bytes).unwrap_err();
    match error {
        ProtoError::ImpossibleCounts { needed, available } => {
            assert!(needed > available);
            assert_eq!(available, bytes.len() - Header::LEN);
        }
        other => panic!("expected ImpossibleCounts, got {other:?}"),
    }
}

/// A count that is merely wrong, rather than impossible, still fails. It
/// fails later, on the missing bytes.
#[test]
fn rejects_a_count_that_outruns_the_bytes() {
    let mut bytes = response();
    bytes[7] = 0x02; // claim two answers, carry one

    assert!(matches!(
        Message::parse(&bytes).unwrap_err(),
        ProtoError::UnexpectedEnd { .. } | ProtoError::ImpossibleCounts { .. }
    ));
}

/// Both transports deliver an exact boundary, so anything after the last
/// section means we and the sender disagree about the message.
#[test]
fn rejects_trailing_bytes() {
    let mut bytes = response();
    let good = bytes.len();
    bytes.push(0x00);

    assert_eq!(
        Message::parse(&bytes).unwrap_err(),
        ProtoError::TrailingBytes {
            offset: good,
            len: 1
        }
    );

    // The classic smuggling shape: an empty message with a payload glued on.
    let mut empty = vec![0x12, 0x34, 0x01, 0x20];
    empty.extend_from_slice(&[0x00; 8]); // all counts zero
    empty.extend_from_slice(b"smuggled");
    assert!(matches!(
        Message::parse(&empty).unwrap_err(),
        ProtoError::TrailingBytes { .. }
    ));
}

#[test]
fn rejects_a_truncated_message() {
    let bytes = response();
    for len in 0..bytes.len() {
        assert!(
            Message::parse(&bytes[..len]).is_err(),
            "length {len} must be rejected"
        );
    }
}

#[test]
fn builds_a_query() {
    let name = Name::parse(b"\x07example\x03com\x00", 0).unwrap().0;
    let question = Question {
        name,
        qtype: RecordType::A,
        qclass: Class::IN,
    };
    let message = Message::query(0xBEEF, Opcode::QUERY, question);

    let mut out = Vec::new();
    message.write(&mut out).unwrap();

    let reparsed = Message::parse(&out).unwrap();
    assert_eq!(reparsed.id, 0xBEEF);
    assert_eq!(reparsed.flags.kind(), MessageKind::Query);
    assert_eq!(reparsed.questions.len(), 1);
    assert_eq!(reparsed.header().unwrap().qdcount(), 1);
}

/// Distinct counts and distinguishable records per section, so transposing
/// two sections cannot pass.
#[test]
fn keeps_the_sections_apart() {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&[0x00, 0x01]); // id
    bytes.extend_from_slice(&[0x84, 0x00]); // response, authoritative
    bytes.extend_from_slice(&[0x00, 0x00]); // no questions
    bytes.extend_from_slice(&[0x00, 0x01]); // 1 answer
    bytes.extend_from_slice(&[0x00, 0x02]); // 2 authority
    bytes.extend_from_slice(&[0x00, 0x03]); // 3 additional

    // Each record's name says which section it belongs to.
    let mut push = |label: &str, rtype: [u8; 2], rdata: &[u8]| {
        bytes.push(label.len() as u8);
        bytes.extend_from_slice(label.as_bytes());
        bytes.push(0x00);
        bytes.extend_from_slice(&rtype);
        bytes.extend_from_slice(&[0x00, 0x01]); // IN
        bytes.extend_from_slice(&[0x00, 0x00, 0x00, 0x3C]); // TTL 60
        bytes.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        bytes.extend_from_slice(rdata);
    };
    push("an", [0x00, 0x01], &[1, 1, 1, 1]); // answer: A
    push("ns1", [0x00, 0x02], b"\x02ns\x00"); // authority: NS
    push("ns2", [0x00, 0x02], b"\x02ns\x00");
    push("ar1", [0x00, 0x01], &[2, 2, 2, 2]); // additional: A
    push("ar2", [0x00, 0x01], &[3, 3, 3, 3]);
    push("ar3", [0x00, 0x01], &[4, 4, 4, 4]);

    let message = Message::parse(&bytes).unwrap();
    assert!(message.questions.is_empty());
    assert_eq!(message.answers.len(), 1);
    assert_eq!(message.authorities.len(), 2);
    assert_eq!(message.additionals.len(), 3);

    assert_eq!(message.answers[0].name.to_string(), "an.");
    assert_eq!(message.answers[0].record_type(), RecordType::A);
    assert_eq!(message.authorities[0].name.to_string(), "ns1.");
    assert_eq!(message.authorities[0].record_type(), RecordType::NS);
    assert_eq!(message.additionals[2].name.to_string(), "ar3.");

    // The two NS records share the payload `ns.`, so the second one points
    // at the first. Everything else is written in full, because nothing
    // else repeats.
    let mut out = Vec::new();
    message.write(&mut out).unwrap();

    // Header 12, then `an` A 18 bytes, then `ns1` NS 19 bytes. The payload
    // of `ns1` therefore starts at 45, and the payload of `ns2` at 64.
    let first_payload = 45;
    let second_rdlength = 62;
    assert_eq!(&bytes[first_payload..first_payload + 4], b"\x02ns\x00");
    assert_eq!(
        &bytes[second_rdlength + 2..second_rdlength + 6],
        b"\x02ns\x00"
    );

    let mut expected = bytes[..second_rdlength].to_vec();
    expected.extend_from_slice(&2u16.to_be_bytes()); // RDLENGTH is now a pointer
    expected.extend_from_slice(&NameOffsets::pointer(first_payload as u16));
    expected.extend_from_slice(&bytes[second_rdlength + 6..]);
    assert_eq!(out, expected);

    assert_eq!(Message::parse(&out).unwrap(), message);
}

/// A failed write must leave the buffer exactly as it was found, not a
/// partial message whose header promises records nobody wrote.
#[test]
fn a_failed_write_leaves_the_buffer_untouched() {
    // A TXT payload too large for RDLENGTH makes the record unwritable.
    let mut encoded = Vec::new();
    for _ in 0..258 {
        encoded.push(255u8);
        encoded.extend(std::iter::repeat_n(b'x', 255));
    }
    let record = Record::new(
        Name::root(),
        Class::IN,
        Ttl::new(60).expect("inside the limit"),
        RData::Txt(crate::TxtData::new(&encoded).expect("valid encoding")),
    );

    let bytes = response();
    let mut message = Message::parse(&bytes).unwrap();
    message.answers.push(record);

    let mut out = b"untouched".to_vec();
    assert!(message.write(&mut out).is_err());
    assert_eq!(out, b"untouched", "a failed write must roll back entirely");
}

/// A message with EDNS: the OPT record is lifted out of the additional
/// section, and put back when writing.
#[test]
fn lifts_opt_out_of_the_additional_section() {
    let mut bytes = response();
    bytes[11] = 0x01; // arcount 1
    bytes.extend_from_slice(&[0x00]); // root owner name
    bytes.extend_from_slice(&[0x00, 0x29]); // TYPE 41
    bytes.extend_from_slice(&[0x04, 0xD0]); // payload size 1232
    bytes.extend_from_slice(&[0x00, 0x00, 0x80, 0x00]); // DO set
    bytes.extend_from_slice(&[0x00, 0x00]); // RDLENGTH 0

    let message = Message::parse(&bytes).unwrap();

    let edns = message.edns.as_ref().expect("OPT record lifted out");
    assert_eq!(edns.payload_size, 1232);
    assert!(edns.dnssec_ok);
    assert!(
        message.additionals.is_empty(),
        "OPT is not a resource record"
    );

    // Written back into the additional section, and ARCOUNT counts it.
    let mut out = Vec::new();
    message.write(&mut out).unwrap();
    assert_eq!(Header::parse(&out).unwrap().arcount(), 1);
    assert_eq!(Message::parse(&out).unwrap(), message);
}

#[test]
fn rejects_a_second_opt_record() {
    let mut bytes = response();
    bytes[11] = 0x02; // arcount 2
    for _ in 0..2 {
        bytes.extend_from_slice(&[0x00, 0x00, 0x29, 0x04, 0xD0, 0x00, 0x00, 0x00, 0x00]);
        bytes.extend_from_slice(&[0x00, 0x00]);
    }

    assert!(matches!(
        Message::parse(&bytes).unwrap_err(),
        ProtoError::MultipleOptRecords { .. }
    ));
}

/// OPT belongs only in the additional section. One in the answer section is
/// refused by `Record::parse`, so no separate check is needed.
#[test]
fn rejects_an_opt_record_in_the_answer_section() {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&[0x12, 0x34, 0x81, 0x80]);
    bytes.extend_from_slice(&[0x00, 0x00]); // no questions
    bytes.extend_from_slice(&[0x00, 0x01]); // one answer
    bytes.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]);
    bytes.extend_from_slice(&[0x00, 0x00, 0x29, 0x04, 0xD0, 0x00, 0x00, 0x00, 0x00]);
    bytes.extend_from_slice(&[0x00, 0x00]);

    assert!(matches!(
        Message::parse(&bytes).unwrap_err(),
        ProtoError::MisplacedOptRecord { .. }
    ));
}

/// The response code spans the header and the OPT record. A value above 15
/// needs the OPT record. Written without one, it becomes a different code
/// that looks entirely valid.
#[test]
fn the_response_code_spans_the_header_and_the_opt_record() {
    let bytes = response();
    let mut message = Message::parse(&bytes).unwrap();

    // No OPT record. A small code writes. An extended one is refused at the
    // moment the answer is fixed, not when it is set, because attaching EDNS
    // afterwards makes it writable.
    assert!(message.edns.is_none());
    message.set_rcode(Rcode::NXDOMAIN);
    assert_eq!(message.rcode(), Rcode::NXDOMAIN);

    message.set_rcode(Rcode::BADVERS);
    assert_eq!(
        message.rcode(),
        Rcode::BADVERS,
        "the value is kept whole, not narrowed to what the wire can hold"
    );
    assert_eq!(
        message.write(&mut Vec::new()).unwrap_err(),
        ProtoError::ExtendedRcodeWithoutOpt { rcode: 16 },
        "writing it would silently emit NOERROR, so it fails instead"
    );

    // With an OPT record the upper bits have somewhere to live.
    message.edns = Some(Edns::new(Edns::DEFAULT_PAYLOAD_SIZE));
    message.set_rcode(Rcode::BADVERS);
    assert_eq!(message.rcode(), Rcode::BADVERS);

    // And the split survives the wire: low nibble in the header, upper eight
    // in the OPT record.
    let mut out = Vec::new();
    message.write(&mut out).unwrap();
    assert_eq!(out[3] & 0x0F, 0x00, "BADVERS is 16: nothing in the nibble");
    assert_eq!(Message::parse(&out).unwrap().rcode(), Rcode::BADVERS);
}

/// RFC 6891 section 6.1.1: a response carries an OPT record if and only if
/// the query did.
#[test]
fn a_response_carries_opt_only_when_the_query_did() {
    let bytes = response();
    let without = Message::parse(&bytes).unwrap();
    assert!(
        Message::response_to(&without, Edns::DEFAULT_PAYLOAD_SIZE)
            .edns
            .is_none()
    );

    let mut with_opt = without.clone();
    with_opt.edns = Some(Edns::new(4096));
    let response = Message::response_to(&with_opt, Edns::DEFAULT_PAYLOAD_SIZE);
    let edns = response.edns.expect("query had OPT, so the response does");
    assert_eq!(
        edns.payload_size,
        Edns::DEFAULT_PAYLOAD_SIZE,
        "we advertise our own size, not the peer's"
    );
}

/// RFC 3225 section 3: the DO bit is copied from the query. A cleared bit
/// tells a validating resolver that we are not DNSSEC aware.
///
/// The bit must be set in the query for this test to mean anything. An
/// earlier version built the query with DO already clear, and cannot fail.
#[test]
fn a_response_copies_the_dnssec_ok_bit() {
    let bytes = response();
    let base = Message::parse(&bytes).unwrap();

    for wanted in [true, false] {
        let mut query = base.clone();
        let mut edns = Edns::new(4096);
        edns.dnssec_ok = wanted;
        query.edns = Some(edns);

        let response = Message::response_to(&query, Edns::DEFAULT_PAYLOAD_SIZE);
        assert_eq!(
            response.edns.expect("OPT present").dnssec_ok,
            wanted,
            "DO must be echoed, not invented"
        );
    }
}

/// RFC 6891 section 6.1.3: a version we do not implement is answered with
/// BADVERS, and the response advertises the highest version we support.
#[test]
fn an_unsupported_edns_version_is_answered_with_badvers() {
    let bytes = response();
    let base = Message::parse(&bytes).unwrap();

    let mut query = base.clone();
    let mut edns = Edns::new(4096);
    edns.version = 1;
    query.edns = Some(edns);

    let response = Message::response_to(&query, Edns::DEFAULT_PAYLOAD_SIZE);
    assert_eq!(response.rcode(), Rcode::BADVERS);
    assert_eq!(
        response.edns.as_ref().expect("OPT present").version,
        Edns::SUPPORTED_VERSION,
        "the response advertises the version we do support"
    );

    // And it survives the wire: BADVERS is 16, so the header nibble is zero
    // and the whole code lives in the OPT record.
    let mut out = Vec::new();
    response.write(&mut out).unwrap();
    assert_eq!(out[3] & 0x0F, 0x00);
    assert_eq!(Message::parse(&out).unwrap().rcode(), Rcode::BADVERS);

    // A version we do support is answered normally.
    let mut supported = base.clone();
    supported.edns = Some(Edns::new(4096));
    assert_eq!(
        Message::response_to(&supported, Edns::DEFAULT_PAYLOAD_SIZE).rcode(),
        Rcode::NOERROR
    );
}

/// The response code is stored whole, so dropping the EDNS state cannot
/// quietly rewrite it.
///
/// This once narrowed 0x123 to NXDOMAIN. Worse, it turned BADVERS into NOERROR. That is the
/// exact substitution `set_rcode` existed to prevent, and ordinary field assignment reached it.
#[test]
fn removing_edns_cannot_rewrite_the_response_code() {
    let bytes = response();
    let mut message = Message::parse(&bytes).unwrap();
    message.edns = Some(Edns::new(Edns::DEFAULT_PAYLOAD_SIZE));

    let extended = Rcode::new(0x123).expect("inside twelve bits");
    message.set_rcode(extended);
    assert_eq!(message.rcode(), extended);

    message.edns = None;
    assert_eq!(
        message.rcode(),
        extended,
        "the value is unchanged; only its writability changed"
    );
    assert_eq!(
        message.write(&mut Vec::new()).unwrap_err(),
        ProtoError::ExtendedRcodeWithoutOpt { rcode: 0x123 }
    );

    // BADVERS is the dangerous case. Its low nibble is zero, so a narrowing
    // write emits NOERROR and looks entirely valid.
    message.set_rcode(Rcode::BADVERS);
    assert_eq!(
        message.write(&mut Vec::new()).unwrap_err(),
        ProtoError::ExtendedRcodeWithoutOpt { rcode: 16 }
    );

    // Attaching EDNS again makes it writable, with no re-set required.
    message.edns = Some(Edns::new(Edns::DEFAULT_PAYLOAD_SIZE));
    let mut out = Vec::new();
    message.write(&mut out).unwrap();
    assert_eq!(Message::parse(&out).unwrap().rcode(), Rcode::BADVERS);
}

/// OPT must go back where it was found. Appended last, it lands behind a
/// trailing TSIG record, and RFC 8945 section 5.2 requires TSIG to be last.
/// A rewrite turns a valid signed message into one that every peer
/// rejects before it checks the signature.
///
/// TSIG is type 250, which parses today through the unknown-RDATA path, so
/// this is reachable now rather than only once TSIG is implemented.
#[test]
fn opt_keeps_its_place_among_the_additional_records() {
    const TSIG: u16 = 250;

    // Header, one question, then additionals: OPT first, then a TSIG.
    let mut bytes = vec![0x12, 0x34, 0x81, 0x80];
    bytes.extend_from_slice(&1u16.to_be_bytes()); // qdcount
    bytes.extend_from_slice(&0u16.to_be_bytes()); // ancount
    bytes.extend_from_slice(&0u16.to_be_bytes()); // nscount
    bytes.extend_from_slice(&2u16.to_be_bytes()); // arcount: OPT + TSIG
    bytes.extend_from_slice(b"\x07example\x03com\x00\x00\x01\x00\x01");

    let opt_at = bytes.len();
    bytes.extend_from_slice(&[0, 0, 41, 0x04, 0xD0, 0, 0, 0, 0, 0, 0]);

    bytes.extend_from_slice(b"\x03key\x00");
    bytes.extend_from_slice(&TSIG.to_be_bytes());
    bytes.extend_from_slice(&Class::ANY.value().to_be_bytes());
    bytes.extend_from_slice(&0u32.to_be_bytes());
    bytes.extend_from_slice(&2u16.to_be_bytes());
    bytes.extend_from_slice(&[0xAA, 0xBB]);

    let message = Message::parse(&bytes).unwrap();
    assert_eq!(
        message.additionals.len(),
        1,
        "TSIG only; OPT was lifted out"
    );
    assert!(message.edns.is_some());

    let mut out = Vec::new();
    message.write(&mut out).unwrap();
    assert_eq!(out, bytes, "the rewrite must reproduce the original order");
    assert_eq!(
        out[opt_at], 0,
        "OPT still precedes TSIG rather than being appended after it"
    );
}

/// ARCOUNT counts the OPT record even though it is not stored in the
/// section. With ordinary records on both sides of it, a count that forgot
/// to add one, or added one twice, cannot hide.
#[test]
fn arcount_counts_opt_alongside_ordinary_records() {
    let mut bytes = vec![0x12, 0x34, 0x81, 0x80];
    bytes.extend_from_slice(&1u16.to_be_bytes());
    bytes.extend_from_slice(&0u16.to_be_bytes());
    bytes.extend_from_slice(&0u16.to_be_bytes());
    bytes.extend_from_slice(&3u16.to_be_bytes()); // A, OPT, A
    bytes.extend_from_slice(b"\x07example\x03com\x00\x00\x01\x00\x01");

    let address = |last: u8, out: &mut Vec<u8>| {
        out.extend_from_slice(b"\x03www\x00");
        out.extend_from_slice(&RecordType::A.value().to_be_bytes());
        out.extend_from_slice(&Class::IN.value().to_be_bytes());
        out.extend_from_slice(&300u32.to_be_bytes());
        out.extend_from_slice(&4u16.to_be_bytes());
        out.extend_from_slice(&[10, 0, 0, last]);
    };
    address(1, &mut bytes);
    bytes.extend_from_slice(&[0, 0, 41, 0x04, 0xD0, 0, 0, 0, 0, 0, 0]);
    address(2, &mut bytes);

    let message = Message::parse(&bytes).unwrap();
    assert_eq!(message.additionals.len(), 2);
    assert_eq!(
        message.header().unwrap().arcount(),
        3,
        "two ordinary records plus the OPT record"
    );

    // The second A record repeats `www.`, so it is written as a pointer to
    // the first. The OPT record between them does not move.
    let www_at = 29;
    assert_eq!(&bytes[www_at..www_at + 5], b"\x03www\x00");
    // The last record is 19 bytes: a five-byte name and fourteen fixed
    // bytes. Only the name changes, into a two-byte pointer.
    let last = bytes.len() - 19;
    let mut expected = bytes[..last].to_vec();
    expected.extend_from_slice(&NameOffsets::pointer(www_at as u16));
    expected.extend_from_slice(&bytes[last + 5..]);

    let mut out = Vec::new();
    message.write(&mut out).unwrap();
    assert_eq!(out, expected, "OPT goes back between the two A records");
    assert_eq!(Message::parse(&out).unwrap(), message);
}

/// A wire-format name, kept alive so a `Name` can borrow it.
fn wire_name(labels: &[&str]) -> Vec<u8> {
    let mut bytes = Vec::new();
    for label in labels {
        bytes.push(label.len() as u8);
        bytes.extend_from_slice(label.as_bytes());
    }
    bytes.push(0);
    bytes
}

fn question_for<'a>(name: Name<'a>, qtype: RecordType) -> Question<'a> {
    Question {
        name,
        qtype,
        qclass: Class::IN,
    }
}

/// The whole point of compression: a response that repeats one name pays for
/// it once.
#[test]
fn repeated_names_cost_two_bytes_after_the_first() {
    let wire = wire_name(&["host", "example", "com"]);
    let name = Name::parse(&wire, 0).unwrap().0;

    let query = Message::query(
        0x1234,
        Opcode::QUERY,
        question_for(name.clone(), RecordType::A),
    );
    let mut message = Message::response_to(&query, Edns::DEFAULT_PAYLOAD_SIZE);
    for last in 1..=4u8 {
        message.answers.push(Record::new(
            name.clone(),
            Class::IN,
            Ttl::new(300).unwrap(),
            RData::A(Ipv4Addr::new(10, 0, 0, last)),
        ));
    }

    let mut out = Vec::new();
    message.write(&mut out).unwrap();

    // Header 12, question 18 + 4, then four records of 2 + 14 bytes. The
    // query carried no OPT record, so the response has none either.
    assert!(message.edns.is_none());
    assert_eq!(wire.len(), 18);
    assert_eq!(out.len(), 12 + 22 + 4 * 16);
    assert_eq!(Message::parse(&out).unwrap(), message);
}

/// A pointer must not aim into bytes that truncation removed. Nothing is
/// written after a truncation today, so this test states the rule rather
/// than catching a live bug: whatever survives must still parse, and every
/// name in it must still resolve.
#[test]
fn a_truncated_message_holds_no_pointer_into_dropped_bytes() {
    let apex_wire = wire_name(&["example", "com"]);
    let host_wires: Vec<Vec<u8>> = (1..=20u8)
        .map(|last| wire_name(&[&format!("host{last}"), "example", "com"]))
        .collect();

    let apex = Name::parse(&apex_wire, 0).unwrap().0;
    let query = Message::query(
        0x1234,
        Opcode::QUERY,
        question_for(apex.clone(), RecordType::A),
    );
    let mut message = Message::response_to(&query, Edns::DEFAULT_PAYLOAD_SIZE);
    for (index, wire) in host_wires.iter().enumerate() {
        message.answers.push(Record::new(
            Name::parse(wire, 0).unwrap().0,
            Class::IN,
            Ttl::new(300).unwrap(),
            RData::A(Ipv4Addr::new(10, 0, 0, index as u8 + 1)),
        ));
    }

    let mut full = Vec::new();
    message.write(&mut full).unwrap();

    // Every limit that drops something must still give a message that
    // parses, keeps its question, and holds a prefix of the answers.
    for limit in 40..full.len() {
        let mut out = Vec::new();
        let truncated = message.write_within(&mut out, limit).unwrap().truncated;

        assert!(truncated, "limit {limit} is below the whole message");
        assert!(out.len() <= limit, "limit {limit}");

        let parsed = Message::parse(&out).unwrap();
        assert!(parsed.flags.truncated(), "limit {limit}");
        assert_eq!(parsed.questions[0].name, apex, "limit {limit}");
        for (index, answer) in parsed.answers.iter().enumerate() {
            assert_eq!(answer, &message.answers[index], "limit {limit}");
        }
    }
}

/// A legacy type whose payload holds a compressed name must be rewritten
/// with the name in full. The pointer keeps the offset it had in the packet
/// that arrived, and in the packet we write that offset means something
/// else, so the record would resolve to the wrong name.
///
/// PX is type 26, one of the types RFC 3597 section 4 lists: a preference and
/// two names. It parses through the unknown-RDATA path, so this is reachable.
/// RP was the example until the record catalog gave it a variant.
#[test]
fn a_legacy_payload_keeps_its_names_when_offsets_move() {
    const PX: u16 = 26;

    let mut bytes = vec![0x12, 0x34, 0x81, 0x80];
    bytes.extend_from_slice(&1u16.to_be_bytes()); // qdcount
    bytes.extend_from_slice(&1u16.to_be_bytes()); // ancount
    bytes.extend_from_slice(&0u16.to_be_bytes()); // nscount
    bytes.extend_from_slice(&1u16.to_be_bytes()); // arcount
    bytes.extend_from_slice(b"\x07example\x03com\x00\x00\x01\x00\x01");

    // An NS record whose target is `ns.example.com`, written as one label
    // and a pointer to the question.
    bytes.extend_from_slice(&NameOffsets::pointer(12));
    bytes.extend_from_slice(&2u16.to_be_bytes()); // NS
    bytes.extend_from_slice(&Class::IN.value().to_be_bytes());
    bytes.extend_from_slice(&300u32.to_be_bytes());
    bytes.extend_from_slice(&5u16.to_be_bytes());
    let target_at = bytes.len();
    bytes.extend_from_slice(b"\x02ns");
    bytes.extend_from_slice(&NameOffsets::pointer(12));

    // A PX record whose two names both point at that target.
    bytes.extend_from_slice(&NameOffsets::pointer(12));
    bytes.extend_from_slice(&PX.to_be_bytes());
    bytes.extend_from_slice(&Class::IN.value().to_be_bytes());
    bytes.extend_from_slice(&0u32.to_be_bytes());
    bytes.extend_from_slice(&6u16.to_be_bytes());
    bytes.extend_from_slice(&10u16.to_be_bytes());
    bytes.extend_from_slice(&NameOffsets::pointer(target_at as u16));
    bytes.extend_from_slice(&NameOffsets::pointer(target_at as u16));

    let message = Message::parse(&bytes).unwrap();
    let full = [&[0, 10][..], &b"\x02ns\x07example\x03com\x00".repeat(2)].concat();
    match &message.additionals[0].rdata {
        RData::Unknown(unknown) => assert_eq!(
            unknown.data(),
            full,
            "the payload still holds pointers into the packet it came from"
        ),
        other => panic!("expected Unknown, got {other:?}"),
    }

    // The written message must carry the same two names, whatever offsets
    // its own compression chose.
    let mut out = Vec::new();
    message.write(&mut out).unwrap();
    let reparsed = Message::parse(&out).unwrap();
    assert_eq!(reparsed, message);
    match &reparsed.additionals[0].rdata {
        RData::Unknown(unknown) => assert_eq!(unknown.data(), full),
        other => panic!("expected Unknown, got {other:?}"),
    }
}

/// A message that arrived truncated must stay truncated. Rewriting it
/// inside a limit it already fits would otherwise clear TC, and the client
/// would take an incomplete answer for a complete one.
#[test]
fn a_message_that_arrived_truncated_keeps_its_tc_bit() {
    let wire = wire_name(&["example", "com"]);
    let query = Message::query(
        0x1234,
        Opcode::QUERY,
        question_for(Name::parse(&wire, 0).unwrap().0, RecordType::A),
    );
    let mut message = Message::response_to(&query, Edns::DEFAULT_PAYLOAD_SIZE);
    message.flags = message.flags.with_truncated(true);
    message.answers.push(Record::new(
        Name::parse(&wire, 0).unwrap().0,
        Class::IN,
        Ttl::new(300).unwrap(),
        RData::A(Ipv4Addr::new(10, 0, 0, 1)),
    ));

    let mut out = Vec::new();
    let dropped = message.write_within(&mut out, 512).unwrap().truncated;

    assert!(!dropped, "everything fit, so this call dropped nothing");
    assert!(
        Message::parse(&out).unwrap().flags.truncated(),
        "the TC bit the message arrived with is gone"
    );
}

/// A set can be scattered through a section. Dropping only the records at
/// the end would leave the earlier members of a split set behind.
#[test]
fn an_interleaved_set_is_dropped_whole() {
    let one = wire_name(&["one", "example", "com"]);
    let two = wire_name(&["two", "example", "com"]);
    let apex = wire_name(&["example", "com"]);

    let query = Message::query(
        0x1234,
        Opcode::QUERY,
        question_for(Name::parse(&apex, 0).unwrap().0, RecordType::A),
    );
    let mut message = Message::response_to(&query, Edns::DEFAULT_PAYLOAD_SIZE);

    // Two sets, interleaved: one, two, one. A limit that fits the first two
    // records must drop both records of set `one`, not just the last.
    for wire in [&one, &two, &one] {
        message.answers.push(Record::new(
            Name::parse(wire, 0).unwrap().0,
            Class::IN,
            Ttl::new(300).unwrap(),
            RData::A(Ipv4Addr::new(10, 0, 0, 1)),
        ));
    }

    let mut full = Vec::new();
    message.write(&mut full).unwrap();

    let mut out = Vec::new();
    let dropped = message
        .write_within(&mut out, full.len() - 1)
        .unwrap()
        .truncated;

    assert!(dropped);
    let parsed = Message::parse(&out).unwrap();
    assert_eq!(parsed.answers.len(), 1, "only the complete set survives");
    assert_eq!(parsed.answers[0].name.to_string(), "two.example.com.");
}

/// Every limit must give a message that fits, parses, and splits no set.
///
/// This sweeps the retry loop rather than aiming at one case. The records
/// share a long suffix and their sets are interleaved, so dropping a set
/// takes a pointer target away from records that stay, and the writer has to
/// measure again.
#[test]
fn no_limit_produces_an_oversized_or_split_message() {
    let long = "l".repeat(60);
    let apex = wire_name(&[&long, "example", "com"]);
    // Interleaved: the two `host` records sit either side of the others.
    let names: Vec<Vec<u8>> = ["host", "one", "two", "three", "host", "four"]
        .iter()
        .map(|label| wire_name(&[label, &long, "example", "com"]))
        .collect();

    let query = Message::query(
        0x1234,
        Opcode::QUERY,
        question_for(Name::parse(&apex, 0).unwrap().0, RecordType::A),
    );
    let mut message = Message::response_to(&query, Edns::DEFAULT_PAYLOAD_SIZE);
    for (index, wire) in names.iter().enumerate() {
        message.answers.push(Record::new(
            Name::parse(wire, 0).unwrap().0,
            Class::IN,
            Ttl::new(300).unwrap(),
            RData::A(Ipv4Addr::new(10, 0, 0, index as u8)),
        ));
    }

    let mut full = Vec::new();
    message.write(&mut full).unwrap();

    for limit in 90..full.len() + 20 {
        let mut out = Vec::new();
        let truncated = message.write_within(&mut out, limit).unwrap().truncated;

        assert!(
            out.len() <= limit,
            "limit {limit} produced {} bytes",
            out.len()
        );
        let parsed = Message::parse(&out).unwrap();
        assert_eq!(parsed.flags.truncated(), truncated, "limit {limit}");

        // Every set that appears must appear whole.
        for original in &message.answers {
            let kept = parsed
                .answers
                .iter()
                .filter(|written| same_set(written, original))
                .count();
            let total = message
                .answers
                .iter()
                .filter(|other| same_set(other, original))
                .count();
            assert!(kept == 0 || kept == total, "limit {limit} split a set");
        }
    }
}

/// The signatures of one name are a set for each type that they cover. A cut at
/// the signatures of the NSEC record keeps those of the SOA at the same owner,
/// and two signatures over one type go together.
#[test]
fn the_signatures_of_two_types_at_one_name_are_two_sets() {
    let apex = wire_name(&["example", "com"]);
    let apex = Name::parse(&apex, 0).unwrap().0;
    let query = Message::query(
        0x1234,
        Opcode::QUERY,
        question_for(apex.clone(), RecordType::A),
    );
    let mut message = Message::response_to(&query, Edns::DEFAULT_PAYLOAD_SIZE);
    let mut signature = |covered, key_tag| {
        let rrsig = crate::Rrsig::new(
            covered,
            crate::Algorithm::ED25519,
            2,
            300,
            2,
            1,
            key_tag,
            apex.clone(),
            vec![7; 64],
        );
        let ttl = Ttl::new(300).unwrap();
        let record = Record::new(apex.clone(), Class::IN, ttl, RData::Rrsig(rrsig));
        message.authorities.push(record);
    };
    for (covered, key_tag) in [
        (RecordType::SOA, 1),
        (RecordType::SOA, 2),
        (RecordType::NSEC, 1),
        (RecordType::NSEC, 2),
    ] {
        signature(covered, key_tag);
    }
    let mut full = Vec::new();
    message.write(&mut full).unwrap();

    let mut kept = std::collections::BTreeSet::new();
    for limit in 60..=full.len() {
        let mut out = Vec::new();
        message.write_within(&mut out, limit).unwrap();
        let parsed = Message::parse(&out).unwrap();
        assert_eq!(
            parsed.authorities,
            message.authorities[..parsed.authorities.len()]
        );
        kept.insert(parsed.authorities.len());
    }
    assert_eq!(kept.into_iter().collect::<Vec<_>>(), [0, 2, 4]);
}

/// The last attempt keeps nothing from the section that overflowed, and the
/// writer relies on that attempt fitting whenever a larger plan was tried.
/// The premise is checked directly: a plan that keeps nothing from a section
/// writes no more than a plan that keeps part of it.
#[test]
fn giving_up_a_section_never_writes_more_than_keeping_part_of_it() {
    let apex = wire_name(&["example", "com"]);
    let wires: Vec<Vec<u8>> = (0..6u8)
        .map(|n| wire_name(&[&format!("h{n}"), "example", "com"]))
        .collect();

    let query = Message::query(
        0x1234,
        Opcode::QUERY,
        question_for(Name::parse(&apex, 0).unwrap().0, RecordType::A),
    );
    let mut message = Message::response_to(&query, Edns::DEFAULT_PAYLOAD_SIZE);
    for (index, wire) in wires.iter().enumerate() {
        let record = Record::new(
            Name::parse(wire, 0).unwrap().0,
            Class::IN,
            Ttl::new(300).unwrap(),
            RData::A(Ipv4Addr::new(10, 0, 0, index as u8)),
        );
        match index % 3 {
            0 => message.answers.push(record),
            1 => message.authorities.push(record),
            _ => message.additionals.push(record),
        }
    }

    let sections = [&message.answers, &message.authorities, &message.additionals];
    let generous = usize::from(u16::MAX);

    for (section, records) in sections.iter().enumerate() {
        assert!(
            !records.is_empty(),
            "the test needs records in every section"
        );

        let mut given_up = Vec::new();
        let Ok(Body::Fits(counts)) = message.write_body(
            &mut given_up,
            0,
            generous,
            message.edns.as_ref(),
            section,
            0,
        ) else {
            panic!("a plan that keeps nothing from section {section} must fit");
        };
        for (index, count) in counts.iter().enumerate().skip(section) {
            assert_eq!(*count, 0, "section {index} was written under a cut of 0");
        }

        for cut in 1..=records.len() {
            let mut partial = Vec::new();
            let Ok(Body::Fits(_)) = message.write_body(
                &mut partial,
                0,
                generous,
                message.edns.as_ref(),
                section,
                cut,
            ) else {
                panic!("a generous limit fits any plan");
            };
            assert!(
                given_up.len() < partial.len(),
                "section {section}, cut {cut}: giving up did not write less"
            );
        }
    }
}

/// An answer section built so that dropping one set makes the rest grow past the limit, and
/// the limit that lands one byte under the whole message.
///
/// In order: `deep`, a name of ten labels, as an A record whose set reaches past the cut;
/// one A record for each of `fillers`; four AAAA records on `deep`; the second A record on
/// `deep`, which is the one that overflows. With the table of offsets never full,
/// dropping the first A record costs less than it frees: the first AAAA record writes `deep`
/// in full, and the others point at it. With 256 entries taken by the fillers, `deep` cannot
/// be recorded again, so each of the four writes its 31 bytes.
fn growing_when_a_set_is_dropped(fillers: &[String]) -> (Message<'static>, usize) {
    let deep = "r0.r1.r2.r3.r4.r5.r6.r7.r8.r9.";
    let query = Message::query(
        0x1234,
        Opcode::QUERY,
        question_for(Name::from_text("q.").unwrap(), RecordType::A),
    );
    let mut message = Message::response_to(&query, Edns::DEFAULT_PAYLOAD_SIZE).into_owned();
    let record = |name: &str, rdata: RData<'static>| {
        Record::new(
            Name::from_text(name).unwrap(),
            Class::IN,
            Ttl::new(300).unwrap(),
            rdata,
        )
    };
    let a = RData::A(Ipv4Addr::new(10, 0, 0, 1));
    message.answers.push(record(deep, a.clone()));
    for filler in fillers {
        message.answers.push(record(filler, a.clone()));
    }
    for _ in 0..4 {
        message
            .answers
            .push(record(deep, RData::Aaaa(Ipv6Addr::LOCALHOST)));
    }
    message.answers.push(record(deep, a));

    let mut whole = Vec::new();
    message.write(&mut whole).unwrap();
    (message, whole.len() - 1)
}

/// `count` names of one label each.
fn short_names(count: usize) -> Vec<String> {
    (0..count).map(|n| format!("f{n:03}.")).collect()
}

/// A name of 127 labels of the letter `letter`, the longest a name can be. Written in full it
/// adds 127 entries to the table of offsets.
fn long_name(letter: char) -> String {
    format!("{letter}.").repeat(127)
}

/// The fillers of the compact message: two names that take 254 entries, and a short one.
fn compact_fillers() -> Vec<String> {
    vec![long_name('a'), long_name('b'), "c.".to_owned()]
}

/// The compact message of the fuzz seed `third-attempt-full-offsets-table`: the input of the
/// `write_within` target, which is the limit, a block, a ceiling, and the message. The bytes of
/// the message are those the writer makes of it.
fn third_attempt_seed() -> Vec<u8> {
    let (message, limit) = growing_when_a_set_is_dropped(&compact_fillers());
    let mut bytes = u16::try_from(limit).unwrap().to_be_bytes().to_vec();
    bytes.extend_from_slice(&[0, 0]);
    message.write(&mut bytes).unwrap();
    bytes
}

/// The write of `message` under `limit`: the number of answers it keeps, with TC set, and
/// the bytes within the limit.
fn kept_answers(message: &Message<'_>, limit: usize) -> usize {
    let mut out = Vec::new();
    let written = message.write_within(&mut out, limit).unwrap();
    assert!(out.len() <= limit);
    assert!(written.truncated);
    Message::parse(&out).unwrap().answers.len()
}

/// A third attempt is reachable. The table of offsets holds 256 entries and then stops
/// recording. The first record is the only holder of `deep` in the first attempt, so the four
/// AAAA records point at it. The second attempt drops it, because its set reaches past the cut
/// (the last record of the message is another A record on `deep`), and the fillers have taken
/// every entry before a AAAA record can record `deep`, so each of the four writes it in full
/// and the message grows past the limit. Only the third attempt, which gives up the answer
/// section, fits.
///
/// The controls have too few fillers to fill the table. The same plan then fits on the second
/// attempt and keeps every record that is not in the dropped set. The compact message is the
/// seed of the fuzz target, with three fillers where the other has 300.
#[test]
fn a_full_table_of_offsets_makes_the_second_attempt_overflow() {
    let cases = [
        ("300 short fillers", short_names(300), 0),
        ("100 short fillers", short_names(100), 104),
        ("two long fillers and a short one", compact_fillers(), 0),
        (
            "one long filler and a short one",
            vec![long_name('a'), "c.".to_owned()],
            6,
        ),
    ];
    for (label, fillers, kept) in cases {
        let (message, limit) = growing_when_a_set_is_dropped(&fillers);
        assert_eq!(kept_answers(&message, limit), kept, "{label}");
    }
    assert!(third_attempt_seed().len() < 1024);
}

/// The seed of the `write_within` target that reaches the third attempt:
/// `TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p dns-proto seeds`.
#[test]
fn seeds_for_the_write_within_target() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("fuzz/seeds/write_within/third-attempt-full-offsets-table");
    let bytes = third_attempt_seed();
    if std::env::var_os("TADORU_WRITE_FUZZ_SEEDS").is_some() {
        std::fs::write(&path, &bytes).unwrap();
    }
    assert!(
        std::fs::read(&path).unwrap() == bytes,
        "the seed is stale: TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p dns-proto seeds"
    );
}

/// The last attempt gives up the section instead of measuring it again.
#[test]
fn the_last_attempt_gives_up_the_section() {
    assert_eq!(
        next_plan(1, 2, 7),
        (2, 7),
        "an early attempt keeps the prefix"
    );
    assert_eq!(
        next_plan(MAX_ATTEMPTS - 1, 2, 7),
        (2, 0),
        "the last attempt gives up the section"
    );
}

/// A message with one answer, then two additional sets: `glue` at the front, which the
/// answer can mark required, and `extra` after it.
fn with_additionals() -> Message<'static> {
    let apex = Name::from_text("example.com.").unwrap();
    let query = Message::query(
        0x1234,
        Opcode::QUERY,
        question_for(apex.clone(), RecordType::A),
    );
    let mut message = Message::response_to(&query, Edns::DEFAULT_PAYLOAD_SIZE).into_owned();
    message.answers.push(Record::new(
        apex,
        Class::IN,
        Ttl::new(300).unwrap(),
        RData::A(Ipv4Addr::new(10, 0, 0, 1)),
    ));
    for (owner, last) in [("glue.example.com.", 2), ("extra.example.org.", 3)] {
        message.additionals.push(Record::new(
            Name::from_text(owner).unwrap(),
            Class::IN,
            Ttl::new(300).unwrap(),
            RData::A(Ipv4Addr::new(10, 0, 0, last)),
        ));
    }
    message
}

/// The bytes of `message` without its last additional record, which is how long a limit
/// must be to keep everything but that record.
fn without_the_last(message: &Message<'_>) -> usize {
    let mut shorter = message.clone();
    shorter.additionals.pop();
    let mut out = Vec::new();
    shorter.write(&mut out).unwrap();
    out.len()
}

/// An additional record that the answer does not need goes without TC (RFC 2181 section 9).
#[test]
fn an_extra_additional_record_goes_without_truncation() {
    let message = with_additionals();
    let mut out = Vec::new();
    let written = message
        .write_within(&mut out, without_the_last(&message))
        .unwrap();
    assert!(!written.truncated);
    let parsed = Message::parse(&out).unwrap();
    assert!(!parsed.flags.truncated());
    assert_eq!(parsed.additionals.len(), 1, "the extra record went");
}

/// A required record in a set that reaches past the cut goes with the whole set, and that
/// sets TC although the cut itself sits past the required count.
#[test]
fn a_required_record_whose_set_goes_whole_sets_truncation() {
    let mut message = with_additionals();
    // A second address of the same name, after the first: one set of two, the first marked.
    let mut second = message.additionals[0].clone();
    second.rdata = RData::A(Ipv4Addr::new(10, 0, 0, 9));
    message.additionals.insert(1, second);
    message.set_required_additionals(1);
    let mut answer_only = message.clone();
    answer_only.additionals.clear();
    let mut short = Vec::new();
    answer_only.write(&mut short).unwrap();
    // Room for one address record of 16 octets, so the cut falls after the first.
    let mut out = Vec::new();
    let written = message.write_within(&mut out, short.len() + 16).unwrap();
    let parsed = Message::parse(&out).unwrap();
    assert!(parsed.additionals.is_empty(), "the set went whole");
    assert!(written.truncated);
    assert!(parsed.flags.truncated());
}

/// A required additional record that does not fit sets TC rather than go quietly, and an
/// extra one after it that fits still sets nothing.
#[test]
fn a_required_additional_record_that_does_not_fit_sets_truncation() {
    let mut message = with_additionals();
    message.set_required_additionals(1);
    let mut out = Vec::new();
    let written = message
        .write_within(&mut out, without_the_last(&message))
        .unwrap();
    assert!(!written.truncated, "the required record fit");

    // Too short for the first additional record, the required one.
    let mut answer_only = message.clone();
    answer_only.additionals.clear();
    let mut short = Vec::new();
    answer_only.write(&mut short).unwrap();
    let mut out = Vec::new();
    let written = message.write_within(&mut out, short.len()).unwrap();
    assert!(written.truncated);
    assert!(Message::parse(&out).unwrap().flags.truncated());
}

/// Truncation and the OPT record together. The OPT record keeps its place
/// among the additional records even when the records after it are dropped.
#[test]
fn a_truncated_additional_section_still_places_opt() {
    const TSIG: u16 = 250;

    let mut bytes = vec![0x12, 0x34, 0x81, 0x80];
    bytes.extend_from_slice(&1u16.to_be_bytes()); // qdcount
    bytes.extend_from_slice(&0u16.to_be_bytes()); // ancount
    bytes.extend_from_slice(&0u16.to_be_bytes()); // nscount
    bytes.extend_from_slice(&3u16.to_be_bytes()); // A, OPT, TSIG
    bytes.extend_from_slice(b"\x07example\x03com\x00\x00\x01\x00\x01");

    bytes.extend_from_slice(b"\x03www\x00");
    bytes.extend_from_slice(&RecordType::A.value().to_be_bytes());
    bytes.extend_from_slice(&Class::IN.value().to_be_bytes());
    bytes.extend_from_slice(&300u32.to_be_bytes());
    bytes.extend_from_slice(&4u16.to_be_bytes());
    bytes.extend_from_slice(&[10, 0, 0, 1]);

    bytes.extend_from_slice(&[0, 0, 41, 0x04, 0xD0, 0, 0, 0, 0, 0, 0]); // OPT

    bytes.extend_from_slice(b"\x03key\x00");
    bytes.extend_from_slice(&TSIG.to_be_bytes());
    bytes.extend_from_slice(&Class::ANY.value().to_be_bytes());
    bytes.extend_from_slice(&0u32.to_be_bytes());
    bytes.extend_from_slice(&2u16.to_be_bytes());
    bytes.extend_from_slice(&[0xAA, 0xBB]);

    let message = Message::parse(&bytes).unwrap();
    assert_eq!(message.additionals.len(), 2, "the A record and the TSIG");

    let mut full = Vec::new();
    message.write(&mut full).unwrap();

    // One byte short of the whole message drops the TSIG record.
    let mut out = Vec::new();
    let truncated = message
        .write_within(&mut out, full.len() - 1)
        .unwrap()
        .truncated;

    assert!(truncated);
    let parsed = Message::parse(&out).unwrap();
    assert!(parsed.edns.is_some(), "the OPT record is never dropped");
    assert_eq!(parsed.additionals.len(), 1, "the TSIG record went");
    assert_eq!(parsed.additionals[0].record_type(), RecordType::A);
    assert!(parsed.flags.truncated());
}

/// RFC 8945 section 5.2 requires TSIG last. A truncating write that appends
/// OPT after everything else puts it behind TSIG.
#[test]
fn a_truncating_write_keeps_opt_ahead_of_tsig() {
    // TSIG is type 250, which parses today through the unknown-RDATA path.
    const TSIG: u16 = 250;

    let mut bytes = vec![0x12, 0x34, 0x81, 0x80];
    bytes.extend_from_slice(&1u16.to_be_bytes()); // qdcount
    bytes.extend_from_slice(&0u16.to_be_bytes()); // ancount
    bytes.extend_from_slice(&0u16.to_be_bytes()); // nscount
    bytes.extend_from_slice(&2u16.to_be_bytes()); // arcount: OPT + TSIG
    bytes.extend_from_slice(b"\x07example\x03com\x00\x00\x01\x00\x01");

    let opt_at = bytes.len();
    bytes.extend_from_slice(&[0, 0, 41, 0x04, 0xD0, 0, 0, 0, 0, 0, 0]);

    bytes.extend_from_slice(b"\x03key\x00");
    bytes.extend_from_slice(&TSIG.to_be_bytes());
    bytes.extend_from_slice(&Class::ANY.value().to_be_bytes());
    bytes.extend_from_slice(&0u32.to_be_bytes());
    bytes.extend_from_slice(&2u16.to_be_bytes());
    bytes.extend_from_slice(&[0xAA, 0xBB]);

    let message = Message::parse(&bytes).unwrap();
    assert!(message.edns.is_some());
    assert_eq!(
        message.additionals.len(),
        1,
        "TSIG only; OPT was lifted out"
    );

    let mut out = Vec::new();
    let dropped = message.write_within(&mut out, 512).unwrap().truncated;

    assert!(!dropped, "everything fit");
    assert_eq!(out, bytes, "OPT must stay ahead of TSIG");
    assert_eq!(
        out[opt_at], 0,
        "OPT still precedes TSIG rather than being appended after it"
    );
}

/// A message with something in every section, several payload shapes, and
/// an OPT record that is not last. Built for the ownership tests, which
/// cannot see a field they never populate.
fn crowded_message() -> Vec<u8> {
    const UNKNOWN: u16 = 64000;
    let mut bytes = vec![0x12, 0x34, 0x81, 0x80];
    bytes.extend_from_slice(&1u16.to_be_bytes()); // qdcount
    bytes.extend_from_slice(&4u16.to_be_bytes()); // ancount
    bytes.extend_from_slice(&1u16.to_be_bytes()); // nscount
    bytes.extend_from_slice(&3u16.to_be_bytes()); // arcount: A, OPT, unknown

    bytes.extend_from_slice(b"\x07example\x03com\x00");
    bytes.extend_from_slice(&RecordType::MX.value().to_be_bytes());
    bytes.extend_from_slice(&Class::IN.value().to_be_bytes());

    let record = |name: &[u8], rtype: u16, ttl: u32, rdata: &[u8], out: &mut Vec<u8>| {
        out.extend_from_slice(name);
        out.extend_from_slice(&rtype.to_be_bytes());
        out.extend_from_slice(&Class::IN.value().to_be_bytes());
        out.extend_from_slice(&ttl.to_be_bytes());
        out.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        out.extend_from_slice(rdata);
    };

    // Answers: MX, TXT, SRV, MINFO. Distinct TTLs, so a swap shows up.
    let mut mx = vec![0, 10];
    mx.extend_from_slice(b"\x04mail\x07example\x03com\x00");
    record(b"\x07example\x03com\x00", 15, 111, &mx, &mut bytes);
    record(b"\x07example\x03com\x00", 16, 222, b"\x05hello", &mut bytes);
    let mut srv = vec![0, 1, 0, 2, 1, 187];
    srv.extend_from_slice(b"\x04host\x07example\x03com\x00");
    record(b"\x07example\x03com\x00", 33, 333, &srv, &mut bytes);
    record(
        b"\x07example\x03com\x00",
        14,
        444,
        b"\x02rm\x07example\x03com\x00\x02em\x07example\x03com\x00",
        &mut bytes,
    );

    // Authority: an SOA, which holds two names and five numbers.
    let mut soa = b"\x03ns1\x07example\x03com\x00\x04root\x07example\x03com\x00".to_vec();
    for field in [7u32, 8, 9, 10, 11] {
        soa.extend_from_slice(&field.to_be_bytes());
    }
    record(b"\x07example\x03com\x00", 6, 555, &soa, &mut bytes);

    // Additional: an A record, then OPT, then an opaque payload. OPT in the
    // middle so `opt_position` has a value that is not the default.
    record(
        b"\x04host\x07example\x03com\x00",
        1,
        666,
        &[10, 0, 0, 7],
        &mut bytes,
    );
    // OPT: root name, type 41, payload size 1232, DO set, two options.
    bytes.extend_from_slice(&[0, 0, 41, 0x04, 0xD0, 0, 0, 0x80, 0x00]);
    let options: &[u8] = &[0x00, 0x0A, 0x00, 0x02, 0xAB, 0xCD];
    bytes.extend_from_slice(&(options.len() as u16).to_be_bytes());
    bytes.extend_from_slice(options);
    record(
        b"\x04host\x07example\x03com\x00",
        UNKNOWN,
        777,
        &[0xAA, 0xBB],
        &mut bytes,
    );
    bytes
}

/// The point of `into_owned`: the message keeps working after the bytes it
/// was parsed from are gone. Without it, an answer from an upstream dies
/// with the read buffer it arrived in.
///
/// The comparison is against the message **before** conversion. Comparing a
/// converted message with itself, which an earlier version of this test did,
/// passes even when the conversion drops a section or resets a field.
#[test]
fn owning_a_message_changes_nothing_but_its_lifetime() {
    let packet = crowded_message();
    let parsed = Message::parse(&packet).expect("the fixture parses");

    assert_eq!(parsed.clone().into_owned(), parsed, "conversion lost data");
}

/// And the owned message survives the buffer.
#[test]
fn an_owned_message_outlives_the_packet() {
    let owned = {
        let packet = crowded_message();
        Message::parse(&packet)
            .expect("the fixture parses")
            .into_owned()
    };

    // `packet` is gone. Everything below reads what `owned` now holds.
    assert_eq!(owned.id, 0x1234);
    assert_eq!(owned.questions[0].name.to_string(), "example.com.");
    assert_eq!(owned.answers.len(), 4);
    assert_eq!(owned.authorities.len(), 1);
    assert_eq!(
        owned.additionals.len(),
        2,
        "OPT is lifted out of the section"
    );

    // Distinct TTLs, so a swapped or reset field is visible.
    let ttls: Vec<u32> = owned.answers.iter().map(|r| r.ttl.seconds()).collect();
    assert_eq!(ttls, vec![111, 222, 333, 444]);

    // One assertion per borrowing payload shape.
    match &owned.answers[0].rdata {
        RData::Mx {
            preference,
            exchange,
        } => {
            assert_eq!(*preference, 10);
            assert_eq!(exchange.to_string(), "mail.example.com.");
        }
        other => panic!("expected MX, got {other:?}"),
    }
    match &owned.answers[1].rdata {
        RData::Txt(txt) => assert_eq!(txt.as_bytes(), b"\x05hello"),
        other => panic!("expected TXT, got {other:?}"),
    }
    match &owned.answers[2].rdata {
        RData::Srv { port, target, .. } => {
            assert_eq!(*port, 443);
            assert_eq!(target.to_string(), "host.example.com.");
        }
        other => panic!("expected SRV, got {other:?}"),
    }
    match &owned.answers[3].rdata {
        RData::Minfo { rmailbx, emailbx } => {
            assert_eq!(rmailbx.to_string(), "rm.example.com.");
            assert_eq!(emailbx.to_string(), "em.example.com.");
        }
        other => panic!("expected MINFO, got {other:?}"),
    }
    match &owned.authorities[0].rdata {
        RData::Soa(soa) => {
            assert_eq!(soa.mname.to_string(), "ns1.example.com.");
            assert_eq!(soa.rname.to_string(), "root.example.com.");
            assert_eq!(
                (
                    soa.serial.value(),
                    soa.refresh,
                    soa.retry,
                    soa.expire,
                    soa.minimum
                ),
                (7, 8, 9, 10, 11)
            );
        }
        other => panic!("expected SOA, got {other:?}"),
    }
    match &owned.additionals[1].rdata {
        RData::Unknown(unknown) => assert_eq!(unknown.data(), &[0xAA, 0xBB]),
        other => panic!("expected Unknown, got {other:?}"),
    }

    // EDNS: the option bytes are the ones that used to borrow the packet.
    let edns = owned.edns.as_ref().expect("the fixture carries OPT");
    assert_eq!(edns.payload_size, 1232);
    assert!(edns.dnssec_ok, "the DO bit survives");
    let options: Vec<(u16, Vec<u8>)> = edns
        .options()
        .map(|(code, value)| (code, value.to_vec()))
        .collect();
    assert_eq!(options, vec![(10u16, vec![0xAB, 0xCD])]);

    // And it still writes what it parsed, with OPT back where it was.
    let mut out = Vec::new();
    owned.write(&mut out).expect("an owned message writes");
    assert_eq!(Message::parse(&out).expect("and parses back"), owned);
}

/// A pointer can aim at a name that itself ends in a pointer, so a careless
/// writer builds a chain. Every reader limits how far it follows one, ours
/// at 64 jumps, so the writer must limit the chain it builds. Without that
/// limit these records give a message our own parser rejects.
#[test]
fn a_deep_name_never_builds_a_chain_the_parser_rejects() {
    // `a.`, `a.a.`, `a.a.a.`, up to 66 labels. Each name ends in the one
    // before it, which is the shape that chains.
    let wires: Vec<Vec<u8>> = (1..=66)
        .map(|labels| {
            let mut wire = b"\x01a".repeat(labels);
            wire.push(0);
            wire
        })
        .collect();

    let query = Message::query(
        0x1234,
        Opcode::QUERY,
        question_for(Name::root(), RecordType::A),
    );
    let mut message = Message::response_to(&query, Edns::DEFAULT_PAYLOAD_SIZE);
    for wire in &wires {
        message.answers.push(Record::new(
            Name::parse(wire, 0).unwrap().0,
            Class::IN,
            Ttl::new(300).unwrap(),
            RData::A(Ipv4Addr::new(10, 0, 0, 1)),
        ));
    }

    let mut out = Vec::new();
    message.write(&mut out).unwrap();
    assert_eq!(
        Message::parse(&out).unwrap(),
        message,
        "the writer built a chain the parser will not follow"
    );

    // The parser's budget is 64 jumps, so parsing alone would still pass
    // with a much deeper chain. Count what the writer actually built.
    // Header 12, then the root question: one byte of name plus four of type
    // and class.
    let mut at = Header::LEN + 5;
    let mut deepest = 0;
    for _ in 0..message.answers.len() {
        let (jumps, end) = count_jumps(&out, at);
        deepest = deepest.max(jumps);
        at = end + 14; // type, class, TTL, RDLENGTH, and four bytes of A
    }
    assert!(deepest > 0, "the writer compressed nothing");
    assert!(deepest <= 8, "the chain reached {deepest} jumps");
}

/// How many pointers a reader follows to read the name at `start`, and
/// where the name ends in the enclosing record.
fn count_jumps(message: &[u8], start: usize) -> (usize, usize) {
    let mut at = start;
    let mut jumps = 0;
    let mut end = None;
    loop {
        let byte = message[at];
        if byte & 0xC0 == 0xC0 {
            // The name ends at the first pointer. Everything after it lives
            // somewhere else in the message.
            end.get_or_insert(at + 2);
            at = usize::from(u16::from_be_bytes([byte & 0x3F, message[at + 1]]));
            jumps += 1;
            continue;
        }
        if byte == 0 {
            return (jumps, end.unwrap_or(at + 1));
        }
        at += 1 + usize::from(byte);
    }
}

/// RFC 3597 section 4 forbids a pointer inside the payload of a type the
/// receiver can not be assumed to know. RFC 2782 says the same about the SRV
/// target.
#[test]
fn an_srv_target_is_never_compressed() {
    let wire = wire_name(&["service", "example", "com"]);
    let target_wire = wire_name(&["host", "example", "com"]);
    let name = Name::parse(&wire, 0).unwrap().0;
    let target = Name::parse(&target_wire, 0).unwrap().0;

    let query = Message::query(
        0x1234,
        Opcode::QUERY,
        question_for(name.clone(), RecordType::SRV),
    );
    let mut message = Message::response_to(&query, Edns::DEFAULT_PAYLOAD_SIZE);
    message.answers.push(Record::new(
        name.clone(),
        Class::IN,
        Ttl::new(300).unwrap(),
        RData::Srv {
            priority: 0,
            weight: 0,
            port: 443,
            target: target.clone(),
        },
    ));
    // The address of the target, which is what a client asks for next.
    message.additionals.push(Record::new(
        target,
        Class::IN,
        Ttl::new(300).unwrap(),
        RData::A(Ipv4Addr::new(10, 0, 0, 1)),
    ));

    let mut out = Vec::new();
    message.write(&mut out).unwrap();

    // The target inside the payload is written in full, because a receiver
    // that does not know SRV would copy a pointer without resolving it.
    let target_at = out
        .windows(target_wire.len())
        .position(|w| w == target_wire)
        .expect("the SRV target, written in full");
    assert_eq!(
        out.windows(target_wire.len())
            .filter(|w| *w == target_wire)
            .count(),
        1,
        "written once, then pointed at"
    );

    // The target is the last field of the SRV payload, so the additional
    // record starts right after it. Its owner is the same name, and a
    // record's own name may be a pointer wherever the name lives.
    let owner_at = target_at + target_wire.len();
    assert_eq!(
        &out[owner_at..owner_at + 2],
        &NameOffsets::pointer(target_at as u16),
        "the address record points into the SRV payload"
    );
    assert_eq!(Message::parse(&out).unwrap(), message);
}

/// A DNAME target is written in full (RFC 6672 section 2.5), even where it shares a suffix with
/// a name before it. The owner of a later record can point into it.
#[test]
fn a_dname_target_is_never_compressed() {
    let owner_wire = wire_name(&["example", "com"]);
    let target_wire = wire_name(&["other", "example", "com"]);
    let question_wire = wire_name(&["x", "example", "com"]);
    let question = Name::parse(&question_wire, 0).unwrap().0;
    let owner = Name::parse(&owner_wire, 0).unwrap().0;
    let target = Name::parse(&target_wire, 0).unwrap().0;

    let query = Message::query(0x1234, Opcode::QUERY, question_for(question, RecordType::A));
    let mut message = Message::response_to(&query, Edns::DEFAULT_PAYLOAD_SIZE);
    message.answers.push(Record::new(
        owner,
        Class::IN,
        Ttl::new(300).unwrap(),
        RData::Dname(target.clone()),
    ));
    message.additionals.push(Record::new(
        target,
        Class::IN,
        Ttl::new(300).unwrap(),
        RData::A(Ipv4Addr::new(10, 0, 0, 1)),
    ));

    let mut out = Vec::new();
    message.write(&mut out).unwrap();

    let target_at = out
        .windows(target_wire.len())
        .position(|w| w == target_wire)
        .expect("the DNAME target, written in full");
    assert_eq!(
        out.windows(target_wire.len())
            .filter(|w| *w == target_wire)
            .count(),
        1,
        "written once, then pointed at"
    );
    let owner_at = target_at + target_wire.len();
    assert_eq!(
        &out[owner_at..owner_at + 2],
        &NameOffsets::pointer(target_at as u16),
        "the address record points into the DNAME payload"
    );
    let back = Message::parse(&out).unwrap();
    assert_eq!(back, message);
    assert!(matches!(back.answers[0].rdata, RData::Dname(_)));
}

/// A name inside an MX payload can be a pointer, because MX is an RFC 1035
/// type and every receiver knows its layout.
#[test]
fn an_mx_exchange_is_compressed() {
    let apex_wire = wire_name(&["example", "com"]);
    let mail_wire = wire_name(&["mail", "example", "com"]);

    let query = Message::query(
        0x1234,
        Opcode::QUERY,
        question_for(Name::parse(&mail_wire, 0).unwrap().0, RecordType::MX),
    );
    let mut message = Message::response_to(&query, Edns::DEFAULT_PAYLOAD_SIZE);
    message.answers.push(Record::new(
        Name::parse(&apex_wire, 0).unwrap().0,
        Class::IN,
        Ttl::new(300).unwrap(),
        RData::Mx {
            preference: 10,
            exchange: Name::parse(&mail_wire, 0).unwrap().0,
        },
    ));

    let mut out = Vec::new();
    message.write(&mut out).unwrap();

    let copies = out
        .windows(mail_wire.len())
        .filter(|w| *w == mail_wire)
        .count();
    assert_eq!(copies, 1, "the question name, pointed at by the payload");
    assert_eq!(Message::parse(&out).unwrap(), message);
}

/// The style guide asks for exhaustive coverage of a small domain and for
/// setter locality. Twelve bits is 4096 values, so test all of them, and
/// check that nothing else about the message moves.
#[test]
fn every_response_code_round_trips_without_disturbing_anything_else() {
    let bytes = response();
    let base = Message::parse(&bytes).unwrap();

    for raw in 0..=Rcode::MAX {
        let rcode = Rcode::new(raw).expect("inside twelve bits");

        let mut message = base.clone();
        message.edns = Some(Edns::new(4096));
        message.edns.as_mut().unwrap().dnssec_ok = true;
        message.set_rcode(rcode);

        let mut out = Vec::new();
        message.write(&mut out).unwrap();
        let reparsed = Message::parse(&out).unwrap();

        assert_eq!(reparsed.rcode(), rcode, "raw {raw:#05x}");

        let edns = reparsed.edns.expect("OPT record survives");
        assert_eq!(edns.payload_size, 4096, "raw {raw:#05x}");
        assert!(edns.dnssec_ok, "raw {raw:#05x}");
        assert_eq!(edns.version, 0, "raw {raw:#05x}");
        assert_eq!(reparsed.id, base.id, "raw {raw:#05x}");
        assert_eq!(reparsed.questions, base.questions, "raw {raw:#05x}");
    }
}

/// Setting a basic code after an extended one must clear the upper byte,
/// not leave it behind in the OPT record.
#[test]
fn narrowing_the_response_code_clears_the_upper_byte() {
    let bytes = response();
    let mut message = Message::parse(&bytes).unwrap();
    message.edns = Some(Edns::new(Edns::DEFAULT_PAYLOAD_SIZE));

    message.set_rcode(Rcode::new(0xABC).expect("inside twelve bits"));
    message.set_rcode(Rcode::NXDOMAIN);

    let mut out = Vec::new();
    message.write(&mut out).unwrap();
    assert_eq!(Message::parse(&out).unwrap().rcode(), Rcode::NXDOMAIN);
}

/// Build a response with `count` answer records, each a distinct name so no
/// two share a record set.
fn response_with_answers(count: usize) -> Vec<u8> {
    let mut bytes = vec![0x12, 0x34, 0x81, 0x80];
    bytes.extend_from_slice(&1u16.to_be_bytes());
    bytes.extend_from_slice(&(count as u16).to_be_bytes());
    bytes.extend_from_slice(&0u16.to_be_bytes());
    bytes.extend_from_slice(&0u16.to_be_bytes());
    bytes.extend_from_slice(b"\x07example\x03com\x00\x00\x01\x00\x01");

    for index in 0..count {
        let label = format!("h{index}");
        bytes.push(label.len() as u8);
        bytes.extend_from_slice(label.as_bytes());
        bytes.push(0);
        bytes.extend_from_slice(&RecordType::A.value().to_be_bytes());
        bytes.extend_from_slice(&Class::IN.value().to_be_bytes());
        bytes.extend_from_slice(&300u32.to_be_bytes());
        bytes.extend_from_slice(&4u16.to_be_bytes());
        bytes.extend_from_slice(&[10, 0, 0, index as u8]);
    }
    bytes
}

#[test]
fn a_message_that_fits_is_not_truncated() {
    let bytes = response_with_answers(3);
    let message = Message::parse(&bytes).unwrap();

    let mut out = Vec::new();
    let truncated = message.write_within(&mut out, 512).unwrap().truncated;

    assert!(!truncated);
    assert_eq!(out, bytes);
    assert!(!Message::parse(&out).unwrap().flags.truncated());
}

/// The TC bit tells the peer to retry over TCP. It must be set exactly when
/// records were dropped, and the counts must describe what was written.
#[test]
fn a_message_over_the_limit_drops_records_and_sets_tc() {
    let bytes = response_with_answers(10);
    let message = Message::parse(&bytes).unwrap();

    let mut out = Vec::new();
    let truncated = message.write_within(&mut out, 80).unwrap().truncated;

    assert!(truncated);
    assert!(out.len() <= 80, "wrote {} bytes", out.len());

    let parsed = Message::parse(&out).unwrap();
    assert!(parsed.flags.truncated());
    assert_eq!(parsed.questions, message.questions, "the question survives");
    assert!(!parsed.answers.is_empty(), "some answers still fit");
    assert!(parsed.answers.len() < 10, "and some were dropped");
    assert_eq!(
        parsed.answers.len(),
        parsed.header().unwrap().ancount() as usize,
        "the count describes what was written, not what was asked for"
    );
}

/// Our policy, stricter than RFC 2181 section 9: a set is all or nothing.
/// Four records share one name, type, and class, so a limit that fits three
/// must drop all four.
#[test]
fn a_record_set_is_never_split() {
    let mut bytes = vec![0x12, 0x34, 0x81, 0x80];
    bytes.extend_from_slice(&1u16.to_be_bytes());
    bytes.extend_from_slice(&4u16.to_be_bytes());
    bytes.extend_from_slice(&0u16.to_be_bytes());
    bytes.extend_from_slice(&0u16.to_be_bytes());
    bytes.extend_from_slice(b"\x07example\x03com\x00\x00\x01\x00\x01");
    for last in 1..=4u8 {
        bytes.extend_from_slice(b"\x03www\x00");
        bytes.extend_from_slice(&RecordType::A.value().to_be_bytes());
        bytes.extend_from_slice(&Class::IN.value().to_be_bytes());
        bytes.extend_from_slice(&300u32.to_be_bytes());
        bytes.extend_from_slice(&4u16.to_be_bytes());
        bytes.extend_from_slice(&[10, 0, 0, last]);
    }

    let message = Message::parse(&bytes).unwrap();

    // The limit comes from what the writer produces, not from the input.
    // The four records repeat one name, so the written message is shorter.
    let mut full = Vec::new();
    message.write(&mut full).unwrap();

    // One byte short of the whole set.
    let mut out = Vec::new();
    let truncated = message
        .write_within(&mut out, full.len() - 1)
        .unwrap()
        .truncated;

    assert!(truncated);
    let parsed = Message::parse(&out).unwrap();
    assert_eq!(
        parsed.answers.len(),
        0,
        "the set does not fit whole, so none of it is written"
    );
}

/// The OPT record carries the payload size and the DO bit, so a truncated
/// answer keeps it. Its space is reserved before any record is written.
#[test]
fn truncation_keeps_the_opt_record() {
    let bytes = response_with_answers(10);
    let mut message = Message::parse(&bytes).unwrap();
    message.edns = Some(Edns::new(1232));

    let mut out = Vec::new();
    let truncated = message.write_within(&mut out, 90).unwrap().truncated;

    assert!(truncated);
    assert!(out.len() <= 90);
    let parsed = Message::parse(&out).unwrap();
    assert!(parsed.flags.truncated());
    let edns = parsed.edns.expect("OPT survives truncation");
    assert_eq!(edns.payload_size, 1232);
}

/// A response echoes its question. A limit too small for the header, the
/// question, and the OPT record fails. The alternative is a message the peer
/// cannot match to its query.
#[test]
fn a_limit_below_the_question_is_an_error() {
    let bytes = response_with_answers(1);
    let message = Message::parse(&bytes).unwrap();

    let mut out = b"untouched".to_vec();
    let error = message.write_within(&mut out, 20).unwrap_err();

    assert!(matches!(error, ProtoError::MessageTooLong { .. }));
    assert_eq!(out, b"untouched", "a failed write rolls back");
}

/// The 512-byte floor for a peer without EDNS is the case that matters in
/// practice: it is what makes a large answer retry over TCP.
#[test]
fn the_no_edns_budget_truncates_a_large_answer() {
    let bytes = response_with_answers(40);
    let message = Message::parse(&bytes).unwrap();
    assert!(message.edns.is_none());

    let limit = message.effective_payload_size(4096) as usize;
    assert_eq!(
        limit, 512,
        "no OPT record means the original 512-byte limit"
    );

    let mut out = Vec::new();
    let truncated = message.write_within(&mut out, limit).unwrap().truncated;
    assert!(truncated);
    assert!(out.len() <= 512);
    assert!(Message::parse(&out).unwrap().flags.truncated());
}

/// A response with `answers` A records and an OPT record that carries `errors`.
fn explained(answers: usize, errors: &[ExtendedError<'_>]) -> Message<'static> {
    let bytes = response_with_answers(answers);
    let mut message = Message::parse(&bytes).unwrap().into_owned();
    message.edns = Some(Edns::new(1232).with_extended_errors(errors));
    message
}

/// The length of `message` written whole.
fn whole_len(message: &Message<'_>) -> usize {
    let mut out = Vec::new();
    message.write(&mut out).unwrap();
    out.len()
}

/// The errors of a written message, as code and text.
fn errors_of(out: &[u8]) -> Vec<(u16, String)> {
    let parsed = Message::parse(out).unwrap();
    parsed
        .edns
        .unwrap()
        .extended_errors()
        .map(|error| {
            let error = error.unwrap();
            (error.code().value(), error.text().to_owned())
        })
        .collect()
}

fn nta(suffix: &str, rest: &str) -> ExtendedError<'static> {
    ExtendedError::new(InfoCode::NEGATIVE_TRUST_ANCHOR)
        .with_text(format!("{suffix}{rest}"))
        .with_kept(suffix.len())
}

#[test]
fn a_message_whose_errors_fit_goes_out_whole() {
    let message = explained(3, &[nta("a.example.", " until 2026-10-01")]);
    let mut out = Vec::new();
    let written = message.write_within(&mut out, 512).unwrap();

    assert_eq!(
        written,
        Written {
            truncated: false,
            extended_errors: Kept::Whole,
            padded: Padded::NotRequested,
        }
    );
    assert_eq!(
        errors_of(&out),
        [(33, "a.example. until 2026-10-01".to_owned())]
    );
}

/// Step 2: the codes stay with their kept part, every record stays, and TC stays clear.
#[test]
fn a_message_that_fits_without_its_texts_keeps_the_codes() {
    let errors = [
        nta("a.example.", " until 2026-10-01, a note"),
        nta("b.example.", " until 2026-10-02"),
        ExtendedError::new(InfoCode::STALE_ANSWER).with_text("no kept part"),
    ];
    let message = explained(3, &errors);
    let cut = explained(
        3,
        &[
            nta("a.example.", ""),
            nta("b.example.", ""),
            ExtendedError::new(InfoCode::STALE_ANSWER),
        ],
    );
    let limit = whole_len(&cut);
    assert!(whole_len(&message) > limit);

    let mut out = Vec::new();
    let written = message.write_within(&mut out, limit).unwrap();

    assert_eq!(
        written,
        Written {
            truncated: false,
            extended_errors: Kept::Codes,
            padded: Padded::NotRequested,
        }
    );
    let parsed = Message::parse(&out).unwrap();
    assert!(!parsed.flags.truncated());
    assert_eq!(parsed.answers, message.answers);
    assert_eq!(
        errors_of(&out),
        [
            (33, "a.example.".to_owned()),
            (33, "b.example.".to_owned()),
            (3, String::new()),
        ]
    );
}

/// Step 3: every error goes, every record that fits stays, and TC is set even where every
/// record fits.
#[test]
fn a_message_that_fits_only_without_errors_sets_tc() {
    let message = explained(3, &[nta("a.example.", " until 2026-10-01")]);
    let bare = explained(3, &[]);
    let limit = whole_len(&bare);

    let mut out = Vec::new();
    let written = message.write_within(&mut out, limit).unwrap();

    assert_eq!(
        written,
        Written {
            truncated: true,
            extended_errors: Kept::Nothing,
            padded: Padded::NotRequested,
        }
    );
    let parsed = Message::parse(&out).unwrap();
    assert!(parsed.flags.truncated());
    assert_eq!(parsed.answers, message.answers, "every record fits");
    assert!(errors_of(&out).is_empty());
    assert!(parsed.edns.is_some(), "the OPT record stays");
}

/// Step 3 drops records where the message still does not fit without its errors.
#[test]
fn step_three_drops_records_where_they_still_do_not_fit() {
    let message = explained(10, &[ExtendedError::new(InfoCode::DNSSEC_BOGUS)]);
    let mut out = Vec::new();
    let written = message.write_within(&mut out, 100).unwrap();

    assert_eq!(written.extended_errors, Kept::Nothing);
    assert!(written.truncated);
    let parsed = Message::parse(&out).unwrap();
    assert!(parsed.answers.len() < message.answers.len());
    assert!(errors_of(&out).is_empty());
}

/// A text too long for a 512-byte client made the whole write fail, and the client got
/// SERVFAIL for an explanation. Step 2 now sends the code alone.
#[test]
fn a_text_larger_than_the_limit_no_longer_fails_the_write() {
    let long = ExtendedError::new(InfoCode::DNSSEC_BOGUS).with_text("x".repeat(600));
    let message = explained(1, &[long]);
    let mut out = Vec::new();
    let written = message.write_within(&mut out, 512).unwrap();

    assert_eq!(written.extended_errors, Kept::Codes);
    assert!(!written.truncated);
    assert_eq!(errors_of(&out), [(6, String::new())]);
}

/// Where no text is longer than its kept part, step 2 is the same message, and the writer
/// goes to step 3.
#[test]
fn step_two_is_skipped_where_it_cuts_nothing() {
    let message = explained(3, &[ExtendedError::new(InfoCode::DNSSEC_BOGUS)]);
    let limit = whole_len(&explained(3, &[]));

    let mut out = Vec::new();
    let written = message.write_within(&mut out, limit).unwrap();

    assert_eq!(written.extended_errors, Kept::Nothing);
    assert!(written.truncated);
}

/// Options other than code 15 keep their place and their bytes through step 2.
#[test]
fn step_two_leaves_the_other_options_alone() {
    let subnet = crate::ClientSubnet::parse(&[0, 1, 24, 0, 192, 0, 2]).unwrap();
    let mut message = explained(3, &[nta("a.example.", " until 2026-10-01")]);
    let edns = message.edns.take().unwrap();
    message.edns = Some(edns.with_client_subnet(Some(&subnet)));
    let mut cut = explained(3, &[nta("a.example.", "")]);
    let edns = cut.edns.take().unwrap();
    cut.edns = Some(edns.with_client_subnet(Some(&subnet)));

    let mut out = Vec::new();
    let written = message.write_within(&mut out, whole_len(&cut)).unwrap();

    assert_eq!(written.extended_errors, Kept::Codes);
    let parsed = Message::parse(&out).unwrap();
    let codes: Vec<u16> = parsed
        .edns
        .unwrap()
        .options()
        .map(|(code, _)| code)
        .collect();
    assert_eq!(codes, [EXTENDED_ERROR, crate::CLIENT_SUBNET]);
    assert_eq!(errors_of(&out), [(33, "a.example.".to_owned())]);
}

/// An error read from the wire has no kept part, so step 2 leaves its code alone, and a
/// malformed one stays as it came.
#[test]
fn step_two_cuts_a_parsed_error_to_its_code() {
    let mut message = explained(3, &[]);
    let edns = message.edns.take().unwrap();
    message.edns = Some(edns.with_extended_errors(&[
        ExtendedError::new(InfoCode::DNSSEC_BOGUS).with_text("from the wire"),
    ]));
    // Through the wire and back, so the record forgets every kept part.
    let mut bytes = Vec::new();
    message.write(&mut bytes).unwrap();
    let parsed = Message::parse(&bytes).unwrap();
    let limit = whole_len(&explained(3, &[ExtendedError::new(InfoCode::DNSSEC_BOGUS)]));

    let mut out = Vec::new();
    let written = parsed.write_within(&mut out, limit).unwrap();

    assert_eq!(written.extended_errors, Kept::Codes);
    assert_eq!(errors_of(&out), [(6, String::new())]);
}

#[test]
fn never_panics_on_arbitrary_input() {
    let full = response();
    let corpus: &[&[u8]] = &[
        b"",
        b"\x00",
        &[0xFF; 12],
        &[0xFF; 32],
        b"\x00\x00\x00\x00\xFF\xFF\xFF\xFF\xFF\xFF\xFF\xFF",
        &full,
    ];

    for bytes in corpus {
        if let Ok(message) = Message::parse(bytes) {
            let mut out = Vec::new();
            let _ = message.write(&mut out);
        }
    }
}
