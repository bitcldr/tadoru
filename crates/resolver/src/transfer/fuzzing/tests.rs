//! The seeds of the target `transfer_in`, each with what it must give. Every seed runs through the
//! checks of the target on each `cargo test`. `TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p resolver
//! seeds` writes them to `fuzz/seeds/transfer_in/`. Without it, a seed that is on the disk must be
//! the one written here.

use std::net::Ipv4Addr;
use std::path::Path;

use dns_proto::{Edns, Opcode, Question, Record, Soa, Ttl};

use super::*;

fn name(text: &str) -> Name<'static> {
    Name::from_text(text).unwrap()
}

fn soa(serial: u32) -> Record<'static> {
    let data = Soa {
        mname: name("ns.example.test."),
        rname: name("admin.example.test."),
        serial: Serial::new(serial),
        refresh: 3600,
        retry: 600,
        expire: 86_400,
        minimum: 300,
    };
    Record::new(
        apex().unwrap(),
        Class::IN,
        Ttl::new(3600).unwrap(),
        RData::Soa(data),
    )
}

fn ns() -> Record<'static> {
    Record::new(
        apex().unwrap(),
        Class::IN,
        Ttl::new(3600).unwrap(),
        RData::Ns(name("ns.example.test.")),
    )
}

fn address(owner: &str, last: u8) -> Record<'static> {
    Record::new(
        name(owner),
        Class::IN,
        Ttl::new(3600).unwrap(),
        RData::A(Ipv4Addr::new(192, 0, 2, last)),
    )
}

/// The query that an answer goes to: AXFR or IXFR of the apex, with an OPT record where `edns`.
fn query(qtype: RecordType, edns: bool) -> Message<'static> {
    let mut query = Message::query(
        0,
        Opcode::QUERY,
        Question {
            name: apex().unwrap(),
            qtype,
            qclass: Class::IN,
        },
    );
    query.edns = edns.then(|| Edns::new(1232));
    query
}

/// One message of the answer to `query`, with AA set and `records`, and an OPT record with
/// `expire` where the query carried one.
fn message(
    query: &Message<'static>,
    records: Vec<Record<'static>>,
    expire: Option<u32>,
) -> Vec<u8> {
    let mut reply = Message::response_to(query, 1232).into_owned();
    reply.flags = reply.flags.with_authoritative(true);
    reply.answers = records;
    reply.edns = query
        .edns
        .as_ref()
        .map(|_| Edns::new(1232).with_expire(expire.map(Expire::Seconds)));
    let mut wire = Vec::new();
    reply.write(&mut wire).unwrap();
    wire
}

/// An answer to `query` with the code `rcode` and nothing else.
fn code(query: &Message<'static>, rcode: Rcode) -> Vec<u8> {
    let mut reply = Message::response_to(query, 1232).into_owned();
    reply.set_rcode(rcode);
    reply.edns = None;
    let mut wire = Vec::new();
    reply.write(&mut wire).unwrap();
    wire
}

/// `message`, with an EDNS EXPIRE of `value` written by hand into its OPT record, the last record,
/// whose data is empty.
fn with_option(mut wire: Vec<u8>, value: &[u8]) -> Vec<u8> {
    let len = wire.len();
    let data = 4 + u16::try_from(value.len()).unwrap();
    wire[len - 2..].copy_from_slice(&data.to_be_bytes());
    wire.extend([0x00, 0x09]);
    wire.extend(u16::try_from(value.len()).unwrap().to_be_bytes());
    wire.extend(value);
    wire
}

/// The octets of `messages`, each after its length.
fn framed(messages: &[Vec<u8>]) -> Vec<u8> {
    let mut octets = Vec::new();
    for message in messages {
        octets.extend(u16::try_from(message.len()).unwrap().to_be_bytes());
        octets.extend(message);
    }
    octets
}

/// An input: the flags, the serial of the copy, and the octets of the two connections.
fn input(flags: u8, copy: u32, first: &[u8], second: &[u8]) -> Vec<u8> {
    let mut data = vec![flags];
    data.extend(copy.to_be_bytes());
    data.extend(u16::try_from(first.len()).unwrap().to_be_bytes());
    data.extend(first);
    data.extend(second);
    data
}

const IXFR: u8 = 1;
const EDNS: u8 = 2;
const TIGHT_LIMITS: u8 = 4;
const FIRST_ALONE: u8 = 8;
const SIGNED: u8 = 0x10;
const MIDDLE_UNSIGNED: u8 = 0x20;
const CHANGED_MAC: u8 = 0x40;

/// The whole zone at serial 7 in three messages to `query`, the first with `expire`.
fn whole(query: &Message<'static>, expire: Option<u32>) -> Vec<Vec<u8>> {
    vec![
        message(query, vec![soa(7), ns()], expire),
        message(
            query,
            vec![
                address("ns.example.test.", 1),
                address("www.example.test.", 2),
            ],
            None,
        ),
        message(query, vec![soa(7)], None),
    ]
}

fn whole_zone() -> Transferred {
    Transferred::Whole {
        soa: soa(7),
        records: vec![
            ns(),
            address("ns.example.test.", 1),
            address("www.example.test.", 2),
        ],
    }
}

/// A message of the answer whose one record has its owner at offset 0, in the ID: the reader
/// reads the octets of the ID as a name, so its error follows the ID that the client picked. Found
/// by the first run of the target, against a model with an ID of its own.
fn into_the_id() -> Vec<u8> {
    let mut wire = vec![0, 0, 0x84, 0, 0, 1, 0, 1, 0, 0, 0, 0];
    wire.extend(b"\x07example\x04test\x00\x00\xfc\x00\x01");
    wire.extend([0xc0, 0x00, 0, 1, 0, 1, 0, 0, 0x0e, 0x10, 0, 4, 192, 0, 2, 9]);
    wire
}

/// A FORMERR whose question name points to offset 0, in the ID. Under an ID whose first octet is
/// 0 the name is the root and the message reads, so the client asks again with no OPT record.
/// Under an ID whose first octet is 0x40 to 0x7f the name does not read, and the client stops.
fn formerr_into_the_id() -> Vec<u8> {
    let mut wire = vec![0, 0, 0x80, 0x01, 0, 1, 0, 0, 0, 0, 0, 0];
    wire.extend([0xc0, 0x00, 0x00, 0xfc, 0x00, 0x01]);
    wire
}

type Holds = fn(&Seen) -> bool;

/// The seeds, each its name, its input, and what it must give.
fn seeds() -> Vec<(&'static str, Vec<u8>, Holds)> {
    let axfr = query(RecordType::AXFR, true);
    let plain = query(RecordType::AXFR, false);
    let ixfr = query(RecordType::IXFR, true);
    let mut cut = framed(&[message(&plain, vec![soa(7), ns()], None)]);
    cut.extend([0, 100, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10]);
    let four = with_option(
        message(&axfr, vec![soa(7), ns()], None),
        b"\x00\x01\x51\x80",
    );
    let three = with_option(message(&axfr, vec![soa(7), ns()], None), b"\x00\x01\x51");
    let mut whole_four = whole(&axfr, None);
    whole_four[0] = four;
    let mut whole_three = whole(&axfr, None);
    whole_three[0] = three;
    vec![
        (
            "axfr-whole",
            input(EDNS, 0, &framed(&whole(&axfr, None)), &[]),
            |seen| {
                seen.outcome == Ok(whole_zone())
                    && seen.edns
                    && seen.expire.is_none()
                    && seen.connections == 1
            },
        ),
        (
            "ixfr-incremental",
            input(
                IXFR | EDNS,
                5,
                &framed(&[message(
                    &ixfr,
                    vec![
                        soa(7),
                        soa(5),
                        address("www.example.test.", 2),
                        soa(7),
                        address("www.example.test.", 3),
                        soa(7),
                    ],
                    None,
                )]),
                &[],
            ),
            |seen| matches!(seen.outcome, Ok(Transferred::Incremental { .. })),
        ),
        (
            "ixfr-current",
            input(
                IXFR | EDNS,
                7,
                &framed(&[message(&ixfr, vec![soa(7)], None)]),
                &[],
            ),
            |seen| seen.outcome == Ok(Transferred::Current { soa: soa(7) }),
        ),
        (
            "formerr-then-whole",
            input(
                EDNS,
                0,
                &framed(&[code(&axfr, Rcode::FORMERR)]),
                &framed(&whole(&plain, None)),
            ),
            |seen| seen.outcome == Ok(whole_zone()) && !seen.edns && seen.connections == 2,
        ),
        ("cut-inside-frame", input(0, 0, &cut, &[]), |seen| {
            seen.outcome == Err(Fault::Reader(TransferError::Unfinished))
        }),
        (
            "outside-the-zone",
            input(
                0,
                0,
                &framed(&[
                    message(&plain, vec![soa(7), ns()], None),
                    message(&plain, vec![address("www.other.test.", 9)], None),
                ]),
                &[],
            ),
            |seen| {
                matches!(
                    seen.outcome,
                    Err(Fault::Reader(TransferError::OutOfZone(_)))
                )
            },
        ),
        (
            "past-the-records",
            input(
                TIGHT_LIMITS,
                0,
                &framed(&[message(
                    &plain,
                    vec![
                        soa(7),
                        ns(),
                        address("ns.example.test.", 1),
                        address("www.example.test.", 2),
                        soa(7),
                    ],
                    None,
                )]),
                &[],
            ),
            |seen| matches!(seen.outcome, Err(Fault::Reader(TransferError::TooLarge(_)))),
        ),
        (
            "pointer-into-the-id",
            input(
                0,
                0,
                &framed(&[message(&plain, vec![soa(7), ns()], None), into_the_id()]),
                &[],
            ),
            |seen| seen.outcome.is_err() && seen.connections == 1,
        ),
        (
            // Two connections and the whole zone, or one and a refusal, as the ID of the first
            // query gives. The model decides which, and the checks hold it to the client.
            "formerr-into-the-id",
            input(
                EDNS,
                0,
                &framed(&[formerr_into_the_id()]),
                &framed(&whole(&plain, None)),
            ),
            |seen| match seen.connections {
                2 => seen.outcome == Ok(whole_zone()) && !seen.edns,
                _ => seen.outcome.is_err() && seen.ids.len() == 1,
            },
        ),
        (
            // The later frames keep the ID 0 of the input, so the second one is refused, unless
            // the client picked 0 for its query.
            "first-frame-alone",
            input(FIRST_ALONE, 0, &framed(&whole(&plain, None)), &[]),
            |seen| match seen.ids.as_slice() {
                [0] => seen.outcome == Ok(whole_zone()),
                [id] => {
                    seen.outcome
                        == Err(Fault::Reader(TransferError::WrongId {
                            expected: *id,
                            got: 0,
                        }))
                }
                _ => false,
            },
        ),
        (
            "expire-of-four",
            input(EDNS, 0, &framed(&whole_four), &[]),
            |seen| seen.outcome == Ok(whole_zone()) && seen.expire == Some(86_400),
        ),
        (
            "expire-of-three",
            input(EDNS, 0, &framed(&whole_three), &[]),
            |seen| seen.outcome == Ok(whole_zone()) && seen.expire.is_none(),
        ),
        (
            "signed-whole",
            input(SIGNED | EDNS, 0, &framed(&whole(&axfr, None)), &[]),
            |seen| seen.outcome == Ok(whole_zone()) && seen.edns && seen.connections == 1,
        ),
        (
            "signed-unsigned-middle",
            input(
                SIGNED | MIDDLE_UNSIGNED,
                0,
                &framed(&whole(&plain, None)),
                &[],
            ),
            |seen| seen.outcome == Ok(whole_zone()) && seen.connections == 1,
        ),
        (
            "signed-changed-mac",
            input(SIGNED | CHANGED_MAC, 0, &framed(&whole(&plain, None)), &[]),
            |seen| seen.outcome == Err(Fault::Tsig(ReplyFault::Mac)) && seen.connections == 1,
        ),
        (
            "signed-formerr-retry",
            input(
                SIGNED | EDNS,
                0,
                &framed(&[code(&axfr, Rcode::FORMERR)]),
                &framed(&whole(&plain, None)),
            ),
            |seen| seen.outcome == Ok(whole_zone()) && !seen.edns && seen.connections == 2,
        ),
    ]
}

/// Each seed gives what it must through the checks of the target, and the seed on the disk is the
/// one written here. Breaks: a fake that sends the frames with no ID of the query, so the whole
/// AXFR gives `WrongId`; a model with no retry, so the FORMERR seed fails its check.
#[tokio::test]
async fn seeds_hold_and_are_the_ones_on_the_disk() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("fuzz/seeds/transfer_in");
    let write = std::env::var_os("TADORU_WRITE_FUZZ_SEEDS").is_some();
    if write {
        std::fs::create_dir_all(&dir).unwrap();
    }
    for (name, data, holds) in seeds() {
        let seen = transfer_in_for_fuzzing(&data)
            .await
            .expect("an input of the target")
            .unwrap_or_else(|failure| panic!("{name}: {failure}"));
        assert!(holds(&seen), "{name}: {seen:?}");
        let path = dir.join(name);
        if write {
            std::fs::write(&path, &data).unwrap();
        } else {
            let on_disk =
                std::fs::read(&path).unwrap_or_else(|error| panic!("{}: {error}", path.display()));
            assert_eq!(
                on_disk, data,
                "{name} on the disk is not the seed of this test"
            );
        }
    }
}

/// The ID of the first query decides the connections where a name points into it: the FORMERR of
/// [`formerr_into_the_id`] reads under an ID whose first octet is 0, and asks again, and does not
/// read under 0x51, and stops. So no model with an ID of its own can tell the connections.
#[test]
fn the_id_of_the_first_query_decides_the_connections() {
    let plain = query(RecordType::AXFR, false);
    let data = input(
        EDNS,
        0,
        &framed(&[formerr_into_the_id()]),
        &framed(&whole(&plain, None)),
    );
    let input = Input::read(&data).unwrap();
    let served = |id| {
        [
            Served::unsigned(&input, 0, id),
            Served::unsigned(&input, 1, id),
        ]
    };
    assert_eq!(model(&input, &served(0x0012)).unwrap().1, 2);
    assert_eq!(model(&input, &served(0x5157)).unwrap().1, 1);
}

/// An input shorter than its control bytes is no input of the target.
#[tokio::test]
async fn an_input_shorter_than_its_control_is_none() {
    assert!(transfer_in_for_fuzzing(&[2, 0, 0, 0]).await.is_none());
}

/// A signed input with a frame that the fixture cannot sign, here three octets that are no
/// message, is no case of the target: the fake could not sign it as a primary does. The same
/// frames unsigned are a case. Break: a signed input sends such a frame unsigned.
#[tokio::test]
async fn a_signed_input_that_the_fixture_cannot_sign_is_no_case() {
    let frames = framed(&[vec![1, 2, 3]]);
    assert!(
        transfer_in_for_fuzzing(&input(SIGNED, 0, &frames, &[]))
            .await
            .is_none()
    );
    assert!(
        transfer_in_for_fuzzing(&input(0, 0, &frames, &[]))
            .await
            .is_some()
    );
}
