use super::*;
use crate::transfer::Pack;
use crate::{Edns, RData, Soa, Ttl};
use std::net::Ipv4Addr;

const ID: u16 = 0x1234;

/// A change of the base answer, which a test makes to break one rule.
type Change = fn(&mut Vec<Message<'static>>);

fn name(text: &str) -> Name<'static> {
    Name::from_text(text).unwrap()
}

fn record(owner: &str, class: Class, rdata: RData<'static>) -> Record<'static> {
    Record::new(name(owner), class, Ttl::new(300).unwrap(), rdata)
}

fn a(owner: &str, last: u8) -> Record<'static> {
    record(owner, Class::IN, RData::A(Ipv4Addr::new(192, 0, 2, last)))
}

fn soa_at(owner: &str, serial: u32) -> Record<'static> {
    record(
        owner,
        Class::IN,
        RData::Soa(Soa {
            mname: name("ns.example.com."),
            rname: name("admin.example.com."),
            serial,
            refresh: 3600,
            retry: 600,
            expire: 86400,
            minimum: 300,
        }),
    )
}

fn soa() -> Record<'static> {
    soa_at("example.com.", 7)
}

fn question() -> Question<'static> {
    Question {
        name: name("example.com."),
        qtype: RecordType::AXFR,
        qclass: Class::IN,
    }
}

/// An answer message of the transfer with `answers`, built by hand so that a test can break any
/// field of it.
fn message(questions: Vec<Question<'static>>, answers: Vec<Record<'static>>) -> Message<'static> {
    let mut message = Message::query(ID, Opcode::QUERY, question());
    message.flags = message
        .flags
        .with_kind(MessageKind::Response)
        .with_authoritative(true);
    message.questions = questions;
    message.answers = answers;
    message
}

fn wire(message: &Message<'_>) -> Vec<u8> {
    let mut out = Vec::new();
    message.write(&mut out).unwrap();
    out
}

const WIDE: Limits = Limits {
    records: 1_000,
    messages: 100,
    octets: 1 << 20,
};

/// Read every message, and finish where the reader still waits.
fn read_all(messages: &[Vec<u8>], limits: Limits) -> Result<Transferred, TransferError> {
    let mut reader = Reader::new(ID, name("example.com."), Mode::Axfr, limits);
    for message in messages {
        match reader.read(message)? {
            Step::More(next) => reader = next,
            Step::Done(done) => return Ok(done),
        }
    }
    Err(reader.finish())
}

/// The base answer of the tests: three messages, the first with the question, the SOA and an A
/// record, the second with two more A records of the same set, the third with the closing SOA.
fn base() -> Vec<Message<'static>> {
    vec![
        message(vec![question()], vec![soa(), a("www.example.com.", 1)]),
        message(
            Vec::new(),
            vec![a("www.example.com.", 2), a("www.example.com.", 3)],
        ),
        message(Vec::new(), vec![soa()]),
    ]
}

fn whole() -> Transferred {
    Transferred::Whole {
        soa: soa(),
        records: (1..=3).map(|last| a("www.example.com.", last)).collect(),
    }
}

fn read_base(
    change: impl FnOnce(&mut Vec<Message<'static>>),
) -> Result<Transferred, TransferError> {
    let mut messages = base();
    change(&mut messages);
    read_all(&messages.iter().map(wire).collect::<Vec<_>>(), WIDE)
}

/// The control of every test below: the base answer reads whole, with a set split across two
/// messages, and so does the same zone as `Pack` writes it, in one message and in many.
#[test]
fn an_answer_reads_whole_across_messages() {
    assert_eq!(read_base(|_| {}), Ok(whole()));
    let records = [
        soa(),
        a("www.example.com.", 1),
        a("www.example.com.", 2),
        a("www.example.com.", 3),
        soa(),
    ];
    for aim in [crate::transfer::TRANSFER_MESSAGE, 60] {
        let sent: Vec<Vec<u8>> = Pack::new(
            ID,
            question(),
            false,
            Some(&Edns::new(1232)),
            1232,
            records.iter(),
        )
        .with_aim(aim)
        .map(Result::unwrap)
        .collect();
        assert_eq!(sent.len() > 1, aim == 60);
        assert_eq!(read_all(&sent, WIDE), Ok(whole()), "aim {aim}");
    }
}

/// The checks of the header, each against the base: bytes that do not read, a query, an UPDATE,
/// another ID, and an error code in the first and in a later message.
#[test]
fn each_check_of_the_header_fails_the_answer() {
    assert!(matches!(
        read_all(&[b"\x12\x34\x80".to_vec()], WIDE),
        Err(TransferError::Malformed(_))
    ));
    assert_eq!(
        read_all(&[vec![0; 65_536]], WIDE),
        Err(TransferError::Malformed(ProtoError::MessageTooLong {
            len: 65_536
        }))
    );
    let cases: [(&str, Change, TransferError); 5] = [
        (
            "query",
            |m| m[1].flags = m[1].flags.with_kind(MessageKind::Query),
            TransferError::NotAnAnswer,
        ),
        (
            "update",
            |m| m[0].flags = m[0].flags.with_opcode(Opcode::UPDATE),
            TransferError::NotAnAnswer,
        ),
        (
            "id",
            |m| m[2].id = 0x9999,
            TransferError::WrongId {
                expected: ID,
                got: 0x9999,
            },
        ),
        (
            "refused",
            |m| m[0].set_rcode(Rcode::REFUSED),
            TransferError::Rcode(Rcode::REFUSED),
        ),
        (
            "notauth",
            |m| m[2].set_rcode(Rcode::NOTAUTH),
            TransferError::Rcode(Rcode::NOTAUTH),
        ),
    ];
    for (label, change, error) in cases {
        assert_eq!(read_base(change), Err(error), "{label}");
    }
}
