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
            serial: crate::Serial::new(serial),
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
            0,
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

/// The question of the first message is the apex in any case, class IN and type AXFR; a later
/// message holds none or that one. The controls: the apex in capitals, and a later message that
/// repeats the question.
#[test]
fn the_question_is_the_one_of_the_query() {
    let other = |change: fn(&mut Question<'static>)| {
        let mut question = question();
        change(&mut question);
        question
    };
    let cases: [(&str, Vec<Question<'static>>, usize); 6] = [
        ("none in the first", Vec::new(), 0),
        ("two", vec![question(), question()], 0),
        (
            "another name",
            vec![other(|q| q.name = name("example.net."))],
            0,
        ),
        ("class CH", vec![other(|q| q.qclass = Class::CH)], 0),
        ("type A", vec![other(|q| q.qtype = RecordType::A)], 0),
        (
            "another in a later one",
            vec![other(|q| q.name = name("example.net."))],
            1,
        ),
    ];
    for (label, questions, at) in cases {
        let result = read_base(|m| m[at].questions = questions);
        assert_eq!(result, Err(TransferError::Question), "{label}");
    }
    let capitals = read_base(|m| m[0].questions = vec![other(|q| q.name = name("EXAMPLE.COM."))]);
    assert_eq!(capitals, Ok(whole()));
    assert_eq!(
        read_base(|m| m[1].questions = vec![question()]),
        Ok(whole())
    );
}

/// The checks of the records, each against the base: an authority record, a first record that is
/// not the SOA of the apex in class IN, a first message with no record, a class other than IN,
/// an owner outside the zone, an SOA that is not the first one, an empty later message, and a
/// record after the closing SOA in its message.
#[test]
fn each_check_of_the_records_fails_the_answer() {
    let cases: [(&str, Change, TransferError); 13] = [
        (
            "authority",
            |m| {
                m[1].authorities = vec![record(
                    "example.com.",
                    Class::IN,
                    RData::Ns(name("ns.example.com.")),
                )]
            },
            TransferError::Authority,
        ),
        (
            "first is an A",
            |m| m[0].answers.swap(0, 1),
            TransferError::FirstNotSoa,
        ),
        (
            "first below the apex",
            |m| m[0].answers[0] = soa_at("www.example.com.", 7),
            TransferError::FirstNotSoa,
        ),
        (
            "first of class CH",
            |m| m[0].answers[0].class = Class::CH,
            TransferError::FirstNotSoa,
        ),
        (
            "first message empty",
            |m| m[0].answers.clear(),
            TransferError::FirstNotSoa,
        ),
        (
            "class CH",
            |m| m[1].answers[0].class = Class::CH,
            TransferError::Class(Class::CH),
        ),
        (
            "outside",
            |m| m[1].answers[1] = a("example.net.", 4),
            TransferError::OutOfZone(name("example.net.")),
        ),
        (
            "above",
            |m| m[1].answers[1] = a("com.", 4),
            TransferError::OutOfZone(name("com.")),
        ),
        (
            "another serial",
            |m| m[1].answers[1] = soa_at("example.com.", 8),
            TransferError::SoaMismatch,
        ),
        (
            "another lifetime",
            |m| m[2].answers[0].ttl = Ttl::new(60).unwrap(),
            TransferError::SoaMismatch,
        ),
        (
            "an SOA below the apex",
            |m| m[1].answers[1] = soa_at("sub.example.com.", 7),
            TransferError::SoaMismatch,
        ),
        (
            "empty later message",
            |m| m[1].answers.clear(),
            TransferError::Empty,
        ),
        (
            "after the end",
            |m| m[2].answers.push(a("www.example.com.", 4)),
            TransferError::AfterEnd,
        ),
    ];
    for (label, change, error) in cases {
        assert_eq!(read_base(change), Err(error), "{label}");
    }
}

/// A client does not read TC, and need not read AA (RFC 5936 sections 2 and 2.2.1). The control
/// is the same message with REFUSED, which fails.
#[test]
fn the_tc_and_aa_bits_do_not_matter() {
    let set = |m: &mut Vec<Message<'static>>| {
        m[1].flags = m[1].flags.with_truncated(true).with_authoritative(false);
    };
    assert_eq!(read_base(set), Ok(whole()));
    let refused = read_base(|m| {
        set(m);
        m[1].set_rcode(Rcode::REFUSED);
    });
    assert_eq!(refused, Err(TransferError::Rcode(Rcode::REFUSED)));
}

/// A stream that stops before its closing SOA is `Unfinished` at `finish`.
#[test]
fn a_stream_that_ends_early_is_unfinished() {
    let messages: Vec<Vec<u8>> = base().iter().take(2).map(wire).collect();
    assert_eq!(read_all(&messages, WIDE), Err(TransferError::Unfinished));
}

/// Each limit, inclusive. The base answer is 3 messages and 5 records; its octets are the sum of
/// its messages. One less of any is `TooLarge` of that bound.
#[test]
fn each_limit_holds_exactly_what_arrives() {
    let messages: Vec<Vec<u8>> = base().iter().map(wire).collect();
    let octets = messages.iter().map(Vec::len).sum();
    let exact = Limits {
        records: 5,
        messages: 3,
        octets,
    };
    assert_eq!(read_all(&messages, exact), Ok(whole()));
    for (limits, bound) in [
        (
            Limits {
                records: 4,
                ..exact
            },
            Bound::Records,
        ),
        (
            Limits {
                messages: 2,
                ..exact
            },
            Bound::Messages,
        ),
        (
            Limits {
                octets: octets - 1,
                ..exact
            },
            Bound::Octets,
        ),
    ] {
        assert_eq!(
            read_all(&messages, limits),
            Err(TransferError::TooLarge(bound))
        );
    }
}

/// A primary that sends one record without end reaches the limit of records, which counts each
/// copy. The control has room for the eleven records and the closing SOA.
#[test]
fn a_record_repeated_is_stopped_by_the_limit() {
    let mut answers = vec![soa()];
    answers.extend((0..10).map(|_| a("www.example.com.", 1)));
    answers.push(soa());
    let messages = [wire(&message(vec![question()], answers))];
    let limits = |records| Limits { records, ..WIDE };
    assert_eq!(
        read_all(&messages, limits(11)),
        Err(TransferError::TooLarge(Bound::Records))
    );
    assert!(matches!(
        read_all(&messages, limits(12)),
        Ok(Transferred::Whole { .. })
    ));
}

/// A record of the type `value`, with no data, at `owner`, read from its wire form as a record of
/// the network is.
fn typed(owner: &str, value: u16) -> Record<'static> {
    let mut bytes = Vec::new();
    name(owner).write(&mut bytes);
    bytes.extend(value.to_be_bytes());
    bytes.extend(b"\x00\x01\x00\x00\x01\x2c\x00\x00");
    Record::parse(&bytes, 0).unwrap().0.into_owned()
}

/// A type that holds no data of a zone fails the answer with `NotData`: TSIG, the first and a
/// middle meta type, and the reserved 0 and 65535 (RFC 6895 section 3.1). ANY never gets so far:
/// the reader of a message refuses a question type as a record. The controls are the types next to
/// each edge, which read.
#[test]
fn a_type_that_holds_no_data_fails_the_answer() {
    for value in [250, 128, 200, 0, 65_535] {
        let result = read_base(|m| m[1].answers.push(typed("www.example.com.", value)));
        let error = Some(TransferError::NotData(RecordType::new(value)));
        assert_eq!(result.err(), error, "TYPE{value}");
    }
    let mut messages: Vec<Vec<u8>> = base().iter().map(wire).collect();
    let mut any = wire(&message(Vec::new(), vec![a("www.example.com.", 4)]));
    // The TYPE of the one answer record, after the 12 octets of the header and its owner of 17.
    any[12 + 17..12 + 19].copy_from_slice(&255u16.to_be_bytes());
    messages.insert(1, any);
    assert!(matches!(
        read_all(&messages, WIDE),
        Err(TransferError::Malformed(_))
    ));
    for value in [127, 256, 65_534] {
        let result = read_base(|m| m[1].answers.push(typed("www.example.com.", value)));
        assert!(
            matches!(result, Ok(Transferred::Whole { .. })),
            "TYPE{value}: {result:?}"
        );
    }
}

/// Two faults in one answer, each pair from two rows of the order next to each other: the row that
/// comes first wins. Each fault alone is a test above, so each pair shows the order and not the
/// check.
#[test]
fn of_two_faults_the_earlier_row_wins() {
    let limits = |records, octets| Limits {
        records,
        messages: 100,
        octets,
    };
    let cases: [(&str, Limits, Change, TransferError); 10] = [
        (
            "query of another id",
            WIDE,
            |m| {
                m[1].flags = m[1].flags.with_kind(MessageKind::Query);
                m[1].id = 0x9999;
            },
            TransferError::NotAnAnswer,
        ),
        (
            "another id refused",
            WIDE,
            |m| {
                m[1].id = 0x9999;
                m[1].set_rcode(Rcode::REFUSED);
            },
            TransferError::WrongId {
                expected: ID,
                got: 0x9999,
            },
        ),
        (
            "refused with no question",
            WIDE,
            |m| {
                m[0].set_rcode(Rcode::REFUSED);
                m[0].questions.clear();
            },
            TransferError::Rcode(Rcode::REFUSED),
        ),
        (
            "another question and an authority record",
            WIDE,
            |m| {
                m[0].questions[0].qtype = RecordType::A;
                m[0].authorities = vec![a("example.com.", 9)];
            },
            TransferError::Question,
        ),
        (
            "an authority record in an empty message",
            WIDE,
            |m| {
                m[1].authorities = vec![a("example.com.", 9)];
                m[1].answers.clear();
            },
            TransferError::Authority,
        ),
        (
            "after the end, of class CH",
            WIDE,
            |m| {
                let mut late = a("www.example.com.", 4);
                late.class = Class::CH;
                m[2].answers.push(late);
            },
            TransferError::AfterEnd,
        ),
        (
            "class CH outside the zone",
            WIDE,
            |m| {
                let mut far = a("example.net.", 4);
                far.class = Class::CH;
                m[1].answers.push(far);
            },
            TransferError::Class(Class::CH),
        ),
        (
            "TSIG outside the zone",
            WIDE,
            |m| {
                m[1].answers.push(typed("example.net.", 250));
            },
            TransferError::OutOfZone(name("example.net.")),
        ),
        (
            "TSIG past the limit of records",
            limits(4, 1 << 20),
            |m| {
                m[1].answers.insert(0, typed("www.example.com.", 250));
            },
            TransferError::NotData(RecordType::new(250)),
        ),
        (
            "the first record an A at no room for records",
            limits(0, 1 << 20),
            |m| {
                m[0].answers.swap(0, 1);
            },
            TransferError::FirstNotSoa,
        ),
    ];
    for (label, limits, change, error) in cases {
        let mut messages = base();
        change(&mut messages);
        let wire: Vec<Vec<u8>> = messages.iter().map(wire).collect();
        assert_eq!(read_all(&wire, limits), Err(error), "{label}");
    }
    // The octets of a message count before it is read: a message past the limit that does not
    // read is `TooLarge`. And the limit of records counts a closing SOA that does not match.
    assert_eq!(
        read_all(&[b"\x12\x34\x80".to_vec()], limits(10, 2)),
        Err(TransferError::TooLarge(Bound::Octets))
    );
    let mut messages = base();
    messages[2].answers[0] = soa_at("example.com.", 8);
    let wire: Vec<Vec<u8>> = messages.iter().map(wire).collect();
    assert_eq!(
        read_all(&wire, limits(4, 1 << 20)),
        Err(TransferError::TooLarge(Bound::Records))
    );
}

/// A copy of a record in another case is the same record (RFC 4034 section 6.2): the first copy
/// stays, in its case. The control is a record with other data, which stays too.
#[test]
fn a_copy_in_another_case_is_dropped() {
    let result = read_base(|m| {
        m[1].answers.push(a("WWW.Example.com.", 1));
        m[1].answers.push(a("www.example.com.", 9));
    });
    let Ok(Transferred::Whole { records, .. }) = result else {
        panic!("{result:?}")
    };
    let mut expected: Vec<_> = (1..=3).map(|last| a("www.example.com.", last)).collect();
    expected.push(a("www.example.com.", 9));
    assert_eq!(records, expected);
    assert!(records[0].name.eq_exact(&name("www.example.com.")));
}

/// Copies that differ in their TTL alone are one record, in the place of the first copy, with the
/// lowest TTL, whichever comes first (RFC 2181 section 5.2).
#[test]
fn copies_keep_the_place_of_the_first_and_the_lowest_ttl() {
    let at = |ttl: u32| Record {
        ttl: Ttl::new(ttl).unwrap(),
        ..a("x.example.com.", 1)
    };
    for (first, second) in [(300, 60), (60, 300)] {
        let result = read_base(|m| {
            m[0].answers.insert(1, at(first));
            m[1].answers.push(at(second));
        });
        let Ok(Transferred::Whole { records, .. }) = result else {
            panic!("{result:?}")
        };
        let mut expected = vec![at(60)];
        expected.extend((1..=3).map(|last| a("www.example.com.", last)));
        assert_eq!(records, expected, "{first} then {second}");
    }
}

/// Read `messages` of an IXFR answer from the client serial `serial`, each message given its
/// question of type IXFR where it holds one. `None` where the reader still waits after the last.
fn read_ixfr(
    serial: u32,
    datagram: bool,
    mut messages: Vec<Message<'static>>,
) -> Option<Result<Transferred, TransferError>> {
    let mode = Mode::Ixfr {
        serial: crate::Serial::new(serial),
        datagram,
    };
    let mut reader = Reader::new(ID, name("example.com."), mode, WIDE);
    for message in &mut messages {
        for question in &mut message.questions {
            question.qtype = RecordType::IXFR;
        }
        match reader.read(&wire(message)) {
            Ok(Step::More(next)) => reader = next,
            Ok(Step::Done(done)) => return Some(Ok(done)),
            Err(error) => return Some(Err(error)),
        }
    }
    None
}

fn lone() -> Vec<Message<'static>> {
    vec![message(vec![question()], vec![soa()])]
}

/// A lone SOA at the serial of the client, or behind it, is `Current` over TCP and over UDP. One
/// ahead of the client, or 2^31 away where neither is ahead, is `OverTcp` over UDP and goes on over
/// TCP, where the next message holds the whole zone. The serial of the server is 7.
#[test]
fn a_lone_soa_takes_its_form_from_the_serials() {
    let current = Some(Ok(Transferred::Current { soa: soa() }));
    let over_tcp = Some(Ok(Transferred::OverTcp { soa: soa() }));
    for (client, case) in [(7, "at"), (8, "behind"), (7 + 1_000, "far behind")] {
        assert_eq!(read_ixfr(client, false, lone()), current, "{case} over TCP");
        assert_eq!(read_ixfr(client, true, lone()), current, "{case} over UDP");
    }
    let rest = message(Vec::new(), vec![a("www.example.com.", 1), soa()]);
    let whole = Transferred::Whole {
        soa: soa(),
        records: vec![a("www.example.com.", 1)],
    };
    for (client, case) in [(6, "ahead"), (7u32.wrapping_add(1 << 31), "2^31")] {
        assert_eq!(read_ixfr(client, true, lone()), over_tcp, "{case} over UDP");
        assert_eq!(read_ixfr(client, false, lone()), None, "{case} over TCP");
        let mut messages = lone();
        messages.push(rest.clone());
        assert_eq!(
            read_ixfr(client, false, messages),
            Some(Ok(whole.clone())),
            "{case}"
        );
    }
}

/// The record after the first SOA decides, and the first row that matches wins: the same SOA in
/// full is a zone of one SOA; an SOA of the apex at the serial of the client begins the incremental
/// form, which waits here for its end; any other SOA of the apex is `Sequence`; an SOA below the
/// apex is `SoaMismatch` before any form; any other record begins the whole zone, even where the
/// server is at the serial of the client.
#[test]
fn the_record_after_the_first_soa_decides_the_form() {
    let first =
        |second: Record<'static>| vec![message(vec![question()], vec![soa(), second, soa()])];
    let one_soa = vec![message(vec![question()], vec![soa(), soa()])];
    let empty = Transferred::Whole {
        soa: soa(),
        records: Vec::new(),
    };
    assert_eq!(read_ixfr(6, false, one_soa), Some(Ok(empty)));
    assert_eq!(read_ixfr(6, false, first(soa_at("example.com.", 6))), None);
    assert_eq!(
        read_ixfr(6, false, first(soa_at("example.com.", 5))),
        Some(Err(TransferError::Sequence))
    );
    let below = first(soa_at("sub.example.com.", 6));
    assert_eq!(
        read_ixfr(6, false, below),
        Some(Err(TransferError::SoaMismatch))
    );
    for client in [6, 7] {
        let read = read_ixfr(client, true, first(a("www.example.com.", 1)));
        let whole = Transferred::Whole {
            soa: soa(),
            records: vec![a("www.example.com.", 1)],
        };
        assert_eq!(read, Some(Ok(whole)), "client {client}");
    }
}

/// Over UDP the one message holds the whole answer: a zone that its message does not end is
/// `Unfinished` at once. The control over TCP waits for the next message.
#[test]
fn over_udp_one_message_holds_the_answer() {
    let part = || {
        vec![message(
            vec![question()],
            vec![soa(), a("www.example.com.", 1)],
        )]
    };
    assert_eq!(
        read_ixfr(6, true, part()),
        Some(Err(TransferError::Unfinished))
    );
    assert_eq!(read_ixfr(6, false, part()), None);
}

/// The question of an IXFR answer has the type IXFR, and the one of an AXFR answer AXFR.
#[test]
fn the_question_has_the_type_of_the_mode() {
    let mut reader = Reader::new(
        ID,
        name("example.com."),
        Mode::Ixfr {
            serial: crate::Serial::new(7),
            datagram: false,
        },
        WIDE,
    );
    let axfr = wire(&lone()[0]);
    assert!(matches!(reader.read(&axfr), Err(TransferError::Question)));
    reader = Reader::new(ID, name("example.com."), Mode::Axfr, WIDE);
    assert!(matches!(reader.read(&axfr), Ok(Step::More(_))));
}

/// Over UDP, a message with TC set is `Truncated`, so the caller asks again over TCP. Over TCP the
/// bit means nothing and the answer reads. The control over UDP is the same message without TC.
/// Of two faults, a code comes before TC, and TC before the question.
#[test]
fn tc_over_udp_is_truncated_and_over_tcp_is_left_alone() {
    let truncated = || {
        let mut messages = lone();
        messages[0].flags = messages[0].flags.with_truncated(true);
        messages
    };
    let current = Some(Ok(Transferred::Current { soa: soa() }));
    assert_eq!(
        read_ixfr(7, true, truncated()),
        Some(Err(TransferError::Truncated))
    );
    assert_eq!(read_ixfr(7, false, truncated()), current);
    assert_eq!(read_ixfr(7, true, lone()), current);
    let mut refused = truncated();
    refused[0].set_rcode(Rcode::REFUSED);
    assert_eq!(
        read_ixfr(7, true, refused),
        Some(Err(TransferError::Rcode(Rcode::REFUSED)))
    );
    let mut no_question = truncated();
    no_question[0].questions.clear();
    assert_eq!(
        read_ixfr(7, true, no_question),
        Some(Err(TransferError::Truncated))
    );
}

mod incremental;
mod padded;
