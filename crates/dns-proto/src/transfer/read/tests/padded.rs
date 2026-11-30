//! The reader of a padded stream, [`Reader::padded`]: a later message with no answer record, which
//! a primary over TLS or QUIC may send to hide the size of its zone (RFC 9103 sections 7.9.1 and
//! 7.10.3). Each test puts the plain reader beside the padded one.

use super::*;
use crate::{Padded, Padding};
use std::num::NonZeroU16;

/// A change of one message, which a test makes to break one rule.
type Edit = fn(&mut Message<'static>);

/// The limits of a transfer in, as the secondary sets them: 65,536 messages and 64 MiB.
const IN: Limits = Limits {
    records: 1_000,
    messages: 65_536,
    octets: 64 << 20,
};

/// A reader of an AXFR of `example.com.`, padded where `padded` is true.
fn axfr(padded: bool, limits: Limits) -> Reader {
    let reader = Reader::new(ID, name("example.com."), Mode::Axfr, limits);
    if padded { reader.padded() } else { reader }
}

/// A reader of an IXFR of `example.com.` from the client serial `client`.
fn ixfr(padded: bool, client: u32, datagram: bool) -> Reader {
    let mode = Mode::Ixfr {
        serial: crate::Serial::new(client),
        datagram,
    };
    let reader = Reader::new(ID, name("example.com."), mode, WIDE);
    if padded { reader.padded() } else { reader }
}

/// Read every message, and finish where the reader still waits.
fn read_with(mut reader: Reader, messages: &[Vec<u8>]) -> Result<Transferred, TransferError> {
    for message in messages {
        match reader.read(message)? {
            Step::More(next) => reader = next,
            Step::Done(done) => return Ok(done),
        }
    }
    Err(reader.finish())
}

/// `message` with an OPT record of 65,535 octets, padded to the block of an answer, 468 octets.
fn padded_wire(message: &Message<'_>) -> Vec<u8> {
    let mut message = message.clone();
    message.edns = Some(Edns::new(65_535));
    let mut out = Vec::new();
    let padding = Padding::new(NonZeroU16::new(468).unwrap(), 65_535);
    let written = message
        .write_within_padded(&mut out, 65_535, padding)
        .unwrap();
    assert_eq!(written.padded, Padded::Yes);
    out
}

/// A message with no record and no question, in its two forms: an OPT record with the padding
/// option alone, of 468 octets, and nothing at all, the 12 octets of the header.
fn empties() -> [(&'static str, Vec<u8>); 2] {
    let empty = message(Vec::new(), Vec::new());
    let padded = padded_wire(&empty);
    let bare = wire(&empty);
    assert_eq!(padded.len(), 468);
    assert_eq!(bare.len(), 12);
    [("padding alone", padded), ("nothing", bare)]
}

/// The base answer with `empty` after its first and after its second message.
fn with_empties(empty: &[u8]) -> Vec<Vec<u8>> {
    let mut messages: Vec<Vec<u8>> = base().iter().map(wire).collect();
    messages.insert(2, empty.to_vec());
    messages.insert(1, empty.to_vec());
    messages
}

/// An empty later message, in both forms, passes the padded reader, which gives the same zone as
/// the base answer without it. The plain reader refuses it as `Empty`.
#[test]
fn an_empty_later_message_passes_padded_and_is_empty_without() {
    for (form, empty) in empties() {
        let messages = with_empties(&empty);
        assert_eq!(
            read_with(axfr(true, WIDE), &messages),
            Ok(whole()),
            "{form}"
        );
        assert_eq!(
            read_with(axfr(false, WIDE), &messages),
            Err(TransferError::Empty),
            "{form}"
        );
    }
}

/// An empty first message, with its question, is `FirstNotSoa` in both readers and in both forms,
/// because the first message must begin with the SOA. The control is the base answer after it
/// alone, which reads whole.
#[test]
fn an_empty_first_message_is_first_not_soa_in_both() {
    let first = message(vec![question()], Vec::new());
    for (form, first) in [
        ("padding alone", padded_wire(&first)),
        ("nothing", wire(&first)),
    ] {
        let mut messages: Vec<Vec<u8>> = base().iter().map(wire).collect();
        assert_eq!(read_with(axfr(true, WIDE), &messages), Ok(whole()));
        messages.insert(0, first);
        for padded in [true, false] {
            assert_eq!(
                read_with(axfr(padded, WIDE), &messages),
                Err(TransferError::FirstNotSoa),
                "{form}, padded {padded}"
            );
        }
    }
}

/// Every message of a stream padded, as a primary over TLS pads each: both readers leave the OPT
/// record alone and read the zone whole.
#[test]
fn each_message_padded_reads_whole_in_both() {
    let messages: Vec<Vec<u8>> = base().iter().map(padded_wire).collect();
    assert!(messages.iter().all(|message| message.len() == 468));
    for padded in [true, false] {
        assert_eq!(read_with(axfr(padded, WIDE), &messages), Ok(whole()));
    }
}

/// A primary that sends empty messages without end meets the limit of messages: after the first
/// message, 65,535 empty messages make 65,536 and the reader waits, and the 65,536th empty message
/// is `TooLarge` of messages. The control is the closing SOA in place of that last empty message,
/// which ends the zone at exactly 65,536 messages.
#[test]
fn empty_messages_end_at_the_bound_of_messages() {
    let first = wire(&message(
        vec![question()],
        vec![soa(), a("www.example.com.", 1)],
    ));
    let closing = wire(&message(Vec::new(), vec![soa()]));
    let [(_, empty), _] = empties();
    let mut reader = axfr(true, IN);
    reader = match reader.read(&first) {
        Ok(Step::More(next)) => next,
        other => panic!("the first message: {other:?}"),
    };
    for at in 1..65_536 {
        reader = match reader.read(&empty) {
            Ok(Step::More(next)) => next,
            other => panic!("empty message {at}: {other:?}"),
        };
    }
    let full = Transferred::Whole {
        soa: soa(),
        records: vec![a("www.example.com.", 1)],
    };
    let mut control = axfr(true, IN);
    for message in std::iter::once(&first).chain(std::iter::repeat_n(&empty, 65_534)) {
        control = match control.read(message) {
            Ok(Step::More(next)) => next,
            other => panic!("the control: {other:?}"),
        };
    }
    assert!(matches!(control.read(&closing), Ok(Step::Done(done)) if done == full));
    assert!(matches!(
        reader.read(&empty),
        Err(TransferError::TooLarge(Bound::Messages))
    ));
}

/// Empty messages count their octets too: with room for the first message and three empty ones of
/// 468 octets, the fourth is `TooLarge` of octets. The control has two empty messages and the
/// closing SOA, which fits.
#[test]
fn empty_messages_end_at_the_bound_of_octets() {
    let first = wire(&message(
        vec![question()],
        vec![soa(), a("www.example.com.", 1)],
    ));
    let closing = wire(&message(Vec::new(), vec![soa()]));
    let [(_, empty), _] = empties();
    let limits = Limits {
        octets: first.len() + 3 * 468,
        ..IN
    };
    let mut endless = vec![first.clone()];
    endless.extend(std::iter::repeat_n(empty.clone(), 4));
    assert_eq!(
        read_with(axfr(true, limits), &endless),
        Err(TransferError::TooLarge(Bound::Octets))
    );
    assert_eq!(
        read_with(axfr(true, limits), &endless[..4]),
        Err(TransferError::Unfinished)
    );
    let mut closed = endless[..3].to_vec();
    closed.push(closing);
    assert!(matches!(
        read_with(axfr(true, limits), &closed),
        Ok(Transferred::Whole { .. })
    ));
}

/// An IXFR message of `example.com.` with `answers`, with its question where `first` is true.
fn ixfr_message(first: bool, answers: Vec<Record<'static>>) -> Message<'static> {
    let mut question = question();
    question.qtype = RecordType::IXFR;
    message(if first { vec![question] } else { Vec::new() }, answers)
}

/// `parts` as messages, the first with its question, and `empty`, where there is one, after each
/// but the last.
fn ixfr_stream(parts: &[Vec<Record<'static>>], empty: Option<&[u8]>) -> Vec<Vec<u8>> {
    let mut messages = Vec::new();
    for (at, answers) in parts.iter().enumerate() {
        if let (Some(empty), true) = (empty, at > 0) {
            messages.push(empty.to_vec());
        }
        messages.push(wire(&ixfr_message(at == 0, answers.clone())));
    }
    messages
}

/// An IXFR takes empty later messages in each place of its answer: after a lone SOA, where the
/// next message decides the form; in the form of AXFR; and in the incremental form, among the
/// deleted records and among the added ones. Each reads as the same answer with no empty message,
/// and the plain reader refuses each as `Empty`. The server is at 7.
#[test]
fn an_ixfr_takes_empty_later_messages_in_each_form() {
    let www = |last| a("www.example.com.", last);
    let at = |serial| soa_at("example.com.", serial);
    let whole = Transferred::Whole {
        soa: soa(),
        records: vec![www(1)],
    };
    let incremental = Transferred::Incremental {
        soa: soa(),
        differences: vec![
            crate::transfer::Difference::new(at(5), at(6), vec![www(1)], vec![www(2)]).unwrap(),
            crate::transfer::Difference::new(at(6), soa(), vec![www(3)], vec![www(4)]).unwrap(),
        ],
    };
    let cases = [
        (
            "after a lone SOA",
            6,
            vec![vec![soa()], vec![www(1), soa()]],
            whole.clone(),
        ),
        (
            "form of AXFR",
            6,
            vec![vec![soa(), www(1)], vec![soa()]],
            whole,
        ),
        (
            "incremental form",
            5,
            vec![
                vec![soa(), at(5)],
                vec![www(1), at(6)],
                vec![www(2), at(6)],
                vec![www(3), soa()],
                vec![www(4), soa()],
            ],
            incremental,
        ),
    ];
    for (form, empty) in empties() {
        for (case, client, parts, expected) in &cases {
            assert_eq!(
                read_with(ixfr(false, *client, false), &ixfr_stream(parts, None)),
                Ok(expected.clone()),
                "{case}: the control"
            );
            let messages = ixfr_stream(parts, Some(&empty));
            assert_eq!(
                read_with(ixfr(true, *client, false), &messages),
                Ok(expected.clone()),
                "{case}, {form}"
            );
            assert_eq!(
                read_with(ixfr(false, *client, false), &messages),
                Err(TransferError::Empty),
                "{case}, {form}"
            );
        }
    }
}

/// Over UDP the one message holds the whole answer, padded or not: a message that does not end the
/// zone is `Unfinished` at once in both readers, so no empty message ever follows it.
#[test]
fn over_udp_a_padded_reader_still_takes_one_message() {
    let part = wire(&ixfr_message(true, vec![soa(), a("www.example.com.", 1)]));
    for padded in [true, false] {
        assert!(matches!(
            ixfr(padded, 6, true).read(&part),
            Err(TransferError::Unfinished)
        ));
    }
}

/// An empty later message still meets each check before check 9 in the padded reader: a query,
/// another ID, an error code, a question of another type, of another class or of another name, two
/// questions, and an authority record. The control is the same empty message unchanged, which
/// passes.
#[test]
fn an_empty_later_message_still_meets_the_checks_before_check_9() {
    let other_type = |m: &mut Message<'static>| {
        let mut asked = question();
        asked.qtype = RecordType::A;
        m.questions = vec![asked];
    };
    let other_class = |m: &mut Message<'static>| {
        let mut asked = question();
        asked.qclass = Class::CH;
        m.questions = vec![asked];
    };
    let other_name = |m: &mut Message<'static>| {
        let mut asked = question();
        asked.name = name("example.net.");
        m.questions = vec![asked];
    };
    let cases: [(&str, Edit, TransferError); 8] = [
        (
            "query",
            |m| m.flags = m.flags.with_kind(MessageKind::Query),
            TransferError::NotAnAnswer,
        ),
        (
            "id",
            |m| m.id = 0x9999,
            TransferError::WrongId {
                expected: ID,
                got: 0x9999,
            },
        ),
        (
            "refused",
            |m| m.set_rcode(Rcode::REFUSED),
            TransferError::Rcode(Rcode::REFUSED),
        ),
        ("another type", other_type, TransferError::Question),
        ("another class", other_class, TransferError::Question),
        ("another name", other_name, TransferError::Question),
        (
            "two questions",
            |m| m.questions = vec![question(), question()],
            TransferError::Question,
        ),
        (
            "authority",
            |m| {
                m.authorities = vec![record(
                    "example.com.",
                    Class::IN,
                    RData::Ns(name("ns.example.com.")),
                )]
            },
            TransferError::Authority,
        ),
    ];
    let with = |change: Edit| {
        let mut empty = message(Vec::new(), Vec::new());
        change(&mut empty);
        read_with(axfr(true, WIDE), &with_empties(&padded_wire(&empty)))
    };
    assert_eq!(with(|_| {}), Ok(whole()));
    for (label, change, error) in cases {
        assert_eq!(with(change), Err(error), "{label}");
    }
}

/// The wire form of a TSIG record, type 250, with no data, at `www.example.com.`.
fn tsig_wire() -> Vec<u8> {
    let mut bytes = Vec::new();
    name("www.example.com.").write(&mut bytes);
    bytes.extend(b"\x00\xfa\x00\x01\x00\x00\x00\x00\x00\x00");
    bytes
}

fn tsig() -> Record<'static> {
    Record::parse(&tsig_wire(), 0).unwrap().0.into_owned()
}

/// A later message with no answer record whose additional section holds an OPT record with padding
/// and then a TSIG record passes the padded reader. Signed XoT needs this: a primary that signs
/// its transfer and pads it with empty messages sends such a message, with the TSIG record last
/// (RFC 8945 section 5.2). The plain reader refuses the message as `Empty`.
#[test]
fn an_empty_signed_message_passes_padded_and_is_empty_without() {
    // Read back once, so the OPT record keeps its place before the TSIG record when written again.
    let mut signed = Message::parse(&padded_wire(&message(Vec::new(), Vec::new())))
        .unwrap()
        .into_owned();
    signed.additionals.push(tsig());
    let empty = padded_wire(&signed);
    let read = Message::parse(&empty).unwrap();
    assert!(read.answers.is_empty() && read.edns.is_some());
    assert_eq!(read.additionals, vec![tsig()]);
    assert!(empty.ends_with(&tsig_wire()), "the TSIG record is last");
    assert_eq!(empty.len() % 468, 0);
    let messages = vec![
        wire(&message(
            vec![question()],
            vec![soa(), a("www.example.com.", 1)],
        )),
        empty,
        wire(&message(Vec::new(), vec![soa()])),
    ];
    let full = Transferred::Whole {
        soa: soa(),
        records: vec![a("www.example.com.", 1)],
    };
    assert_eq!(read_with(axfr(true, WIDE), &messages), Ok(full));
    assert_eq!(
        read_with(axfr(false, WIDE), &messages),
        Err(TransferError::Empty)
    );
}
