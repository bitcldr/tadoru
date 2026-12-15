//! The incremental form of an IXFR answer.

use super::*;
use crate::transfer::Difference;

/// The SOA of version `serial` of the zone of RFC 1995 section 7.
fn jain(serial: u32) -> Record<'static> {
    Record::new(
        name("JAIN.AD.JP."),
        Class::IN,
        Ttl::new(600).unwrap(),
        RData::Soa(Soa {
            mname: name("NS.JAIN.AD.JP."),
            rname: name("mohta.jain.ad.jp."),
            serial: crate::Serial::new(serial),
            refresh: 600,
            retry: 600,
            expire: 3_600_000,
            minimum: 604_800,
        }),
    )
}

fn host(owner: &str, address: [u8; 4]) -> Record<'static> {
    record(owner, Class::IN, RData::A(Ipv4Addr::from(address)))
}

fn nezu() -> Record<'static> {
    host("NEZU.JAIN.AD.JP.", [133, 69, 136, 5])
}

fn bb(address: [u8; 4]) -> Record<'static> {
    host("JAIN-BB.JAIN.AD.JP.", address)
}

/// The messages that `Pack` writes for `records` at `aim`, for an IXFR of `apex`.
pub(super) fn packed(apex: &str, records: &[Record<'static>], aim: usize) -> Vec<Vec<u8>> {
    let question = Question {
        name: name(apex),
        qtype: RecordType::IXFR,
        qclass: Class::IN,
    };
    Pack::new(
        ID,
        question,
        false,
        Some(&Edns::new(1232)),
        1232,
        0,
        records.iter(),
    )
    .with_aim(aim)
    .map(Result::unwrap)
    .collect()
}

/// Read `messages` of an IXFR answer for `apex` from the client serial `serial`. `None` where the
/// reader still waits after the last.
pub(super) fn read_from(
    apex: &str,
    serial: u32,
    datagram: bool,
    messages: &[Vec<u8>],
) -> Option<Result<Transferred, TransferError>> {
    let mode = Mode::Ixfr {
        serial: crate::Serial::new(serial),
        datagram,
    };
    let mut reader = Reader::new(ID, name(apex), mode, WIDE);
    for message in messages {
        match reader.read(message) {
            Ok(Step::More(next)) => reader = next,
            Ok(Step::Done(done)) => return Some(Ok(done)),
            Err(error) => return Some(Err(error)),
        }
    }
    None
}

/// One message of an IXFR answer for `example.com.` that holds `records`, read from `client`.
pub(super) fn one(
    client: u32,
    records: &[Record<'static>],
) -> Option<Result<Transferred, TransferError>> {
    read_from(
        "example.com.",
        client,
        false,
        &packed("example.com.", records, crate::transfer::TRANSFER_MESSAGE),
    )
}

/// The incremental answer of RFC 1995 section 7, from serial 1 to serial 3.
fn rfc_incremental() -> Vec<Record<'static>> {
    vec![
        jain(3),
        jain(1),
        nezu(),
        jain(2),
        bb([133, 69, 136, 4]),
        bb([192, 41, 197, 2]),
        jain(2),
        bb([133, 69, 136, 4]),
        jain(3),
        bb([133, 69, 136, 3]),
        jain(3),
    ]
}

fn rfc_differences() -> Vec<Difference> {
    vec![
        Difference::new(
            jain(1),
            jain(2),
            vec![nezu()],
            vec![bb([133, 69, 136, 4]), bb([192, 41, 197, 2])],
        )
        .unwrap(),
        Difference::new(
            jain(2),
            jain(3),
            vec![bb([133, 69, 136, 4])],
            vec![bb([133, 69, 136, 3])],
        )
        .unwrap(),
    ]
}

/// The four answers of RFC 1995 section 7 to an IXFR from serial 1, written by hand: the whole
/// zone, the incremental answer, the condensed one, and over UDP the SOA alone. Each reads as its
/// form. The control is the incremental answer read from serial 2, where the second SOA is not the
/// one of the client: `Sequence`.
#[test]
fn the_answers_of_rfc_1995_section_7_read_as_their_forms() {
    let read = |records: &[Record<'static>], serial: u32, datagram: bool| {
        let messages = packed("JAIN.AD.JP.", records, crate::transfer::TRANSFER_MESSAGE);
        read_from("jain.ad.jp.", serial, datagram, &messages)
    };
    let zone = vec![
        record("JAIN.AD.JP.", Class::IN, RData::Ns(name("NS.JAIN.AD.JP."))),
        host("NS.JAIN.AD.JP.", [133, 69, 136, 1]),
        bb([133, 69, 136, 3]),
        bb([192, 41, 197, 2]),
    ];
    let mut full = vec![jain(3)];
    full.extend(zone.iter().cloned());
    full.push(jain(3));
    let whole = Transferred::Whole {
        soa: jain(3),
        records: zone,
    };
    assert_eq!(read(&full, 1, false), Some(Ok(whole)));

    let incremental = Transferred::Incremental {
        soa: jain(3),
        differences: rfc_differences(),
    };
    assert_eq!(read(&rfc_incremental(), 1, false), Some(Ok(incremental)));

    let condensed = [
        jain(3),
        jain(1),
        nezu(),
        jain(3),
        bb([133, 69, 136, 3]),
        bb([192, 41, 197, 2]),
        jain(3),
    ];
    let one_change = Difference::new(
        jain(1),
        jain(3),
        vec![nezu()],
        vec![bb([133, 69, 136, 3]), bb([192, 41, 197, 2])],
    )
    .unwrap();
    let condensed_read = Transferred::Incremental {
        soa: jain(3),
        differences: vec![one_change],
    };
    assert_eq!(read(&condensed, 1, false), Some(Ok(condensed_read)));

    let over_tcp = Transferred::OverTcp { soa: jain(3) };
    assert_eq!(read(&[jain(3)], 1, true), Some(Ok(over_tcp)));

    assert_eq!(
        read(&rfc_incremental(), 2, false),
        Some(Err(TransferError::Sequence))
    );
}

/// The incremental answer of the example also reads as `Pack` writes it at an aim of 60, in many
/// messages, with differences across them. The control is the answer in one message.
#[test]
fn an_incremental_answer_reads_across_messages() {
    let expected = Some(Ok(Transferred::Incremental {
        soa: jain(3),
        differences: rfc_differences(),
    }));
    for aim in [crate::transfer::TRANSFER_MESSAGE, 60] {
        let messages = packed("JAIN.AD.JP.", &rfc_incremental(), aim);
        assert_eq!(messages.len() > 2, aim == 60, "aim {aim}");
        assert_eq!(read_from("jain.ad.jp.", 1, false, &messages), expected);
    }
}

/// An SOA of the apex at the serial of the client begins the incremental form only where the
/// server is ahead of the client. The control is the server one ahead, with a difference of its
/// two SOA records alone. The server at the client with another TTL, behind the client, and 2^31
/// from it give `SerialOrder` at the second SOA, before any record more. The server is at 7.
#[test]
fn an_soa_at_the_serial_of_the_client_needs_the_server_ahead() {
    let at = |serial: u32| soa_at("example.com.", serial);
    let empty_change = Difference::new(at(6), soa(), Vec::new(), Vec::new()).unwrap();
    assert_eq!(
        one(6, &[soa(), at(6), soa(), soa()]),
        Some(Ok(Transferred::Incremental {
            soa: soa(),
            differences: vec![empty_change],
        }))
    );
    let mut other_ttl = soa();
    other_ttl.ttl = Ttl::new(60).unwrap();
    let far = 7u32.wrapping_add(1 << 31);
    for (client, second) in [(7, other_ttl), (8, at(8)), (far, at(far))] {
        assert_eq!(
            one(client, &[soa(), second]),
            Some(Err(TransferError::SerialOrder)),
            "client {client}"
        );
    }
}

/// Where the server is at the client, `[SOA, SOA]` is a zone of one SOA: that row comes before the
/// row of an SOA at the serial of the client. The same SOA means the same data octet for octet:
/// with MNAME in capitals, the second SOA is at the serial of the client and not equal, so it is
/// `SerialOrder`, and from client 6 it is another SOA of the apex, `Sequence`. The owner is the
/// apex in any case, so an owner in capitals is the same SOA.
#[test]
fn a_zone_of_one_soa_is_the_same_soa_in_full() {
    let one_soa = Some(Ok(Transferred::Whole {
        soa: soa(),
        records: Vec::new(),
    }));
    assert_eq!(one(7, &[soa(), soa()]), one_soa);
    assert_eq!(one(7, &[soa(), soa_at("EXAMPLE.COM.", 7)]), one_soa);
    let mut capitals = soa();
    if let RData::Soa(data) = &mut capitals.rdata {
        data.mname = name("NS.EXAMPLE.COM.");
    }
    assert_eq!(
        one(7, &[soa(), capitals.clone()]),
        Some(Err(TransferError::SerialOrder))
    );
    assert_eq!(
        one(6, &[soa(), capitals]),
        Some(Err(TransferError::Sequence))
    );
}

/// The closing SOA of the form of AXFR has the data of the first SOA octet for octet: one with its
/// MNAME in capitals is `SoaMismatch`. The owner compares in any case, so a closing SOA with its
/// owner in capitals ends the zone. The control is the exact copy.
#[test]
fn the_closing_soa_of_a_whole_zone_keeps_the_case_of_its_data() {
    let mut mname = soa();
    if let RData::Soa(data) = &mut mname.rdata {
        data.mname = name("NS.EXAMPLE.COM.");
    }
    for (closing, expected) in [
        (soa_at("EXAMPLE.COM.", 7), Ok(whole())),
        (mname, Err(TransferError::SoaMismatch)),
        (soa(), Ok(whole())),
    ] {
        let read = read_base(|messages| messages[2].answers = vec![closing.clone()]);
        assert_eq!(read, expected, "{closing}");
    }
}

/// The SOA of `example.com.` at `serial`, as `soa()` is at 7.
fn at(serial: u32) -> Record<'static> {
    soa_at("example.com.", serial)
}

/// `soa` with one change made to it.
fn but(mut soa: Record<'static>, change: impl FnOnce(&mut Record<'static>)) -> Record<'static> {
    change(&mut soa);
    soa
}

fn with_mname(soa: Record<'static>, mname: &str) -> Record<'static> {
    but(soa, |soa| {
        if let RData::Soa(data) = &mut soa.rdata {
            data.mname = name(mname);
        }
    })
}

fn with_rname(soa: Record<'static>, rname: &str) -> Record<'static> {
    but(soa, |soa| {
        if let RData::Soa(data) = &mut soa.rdata {
            data.rname = name(rname);
        }
    })
}

fn with_ttl(soa: Record<'static>, seconds: u32) -> Record<'static> {
    but(soa, |soa| soa.ttl = Ttl::new(seconds).unwrap())
}

fn www(last: u8) -> Record<'static> {
    a("www.example.com.", last)
}

/// Two differences from 5 to 7, with `boundary` as the older SOA of the second one.
fn two_changes(boundary: Record<'static>) -> Vec<Record<'static>> {
    vec![
        soa(),
        at(5),
        www(1),
        at(6),
        www(2),
        boundary,
        www(3),
        soa(),
        www(4),
        soa(),
    ]
}

fn two_read() -> Transferred {
    Transferred::Incremental {
        soa: soa(),
        differences: vec![
            Difference::new(at(5), at(6), vec![www(1)], vec![www(2)]).unwrap(),
            Difference::new(at(6), soa(), vec![www(3)], vec![www(4)]).unwrap(),
        ],
    }
}

/// A boundary is the newer SOA before it in full: one with the right serial and another TTL,
/// another MNAME, MNAME or RNAME in another case alone, or another serial, is `Sequence`. The
/// controls are the exact copy, and the owner in another case, which is the apex in any case.
#[test]
fn each_boundary_is_the_newer_soa_before_it_in_full() {
    assert_eq!(one(5, &two_changes(at(6))), Some(Ok(two_read())));
    let owner = soa_at("Example.com.", 6);
    assert_eq!(one(5, &two_changes(owner)), Some(Ok(two_read())));
    for boundary in [
        with_ttl(at(6), 60),
        with_mname(at(6), "ns2.example.com."),
        with_mname(at(6), "NS.example.com."),
        with_rname(at(6), "ADMIN.example.com."),
        at(5),
    ] {
        assert_eq!(
            one(5, &two_changes(boundary.clone())),
            Some(Err(TransferError::Sequence)),
            "{boundary}"
        );
    }
}

/// The newer SOA at the serial of the server, and the closing SOA after it, are the first SOA in
/// full: another TTL, or MNAME in another case alone, is `SoaMismatch`, and so is a further
/// difference from the server. The controls are the exact copy, and the owner in another case.
#[test]
fn the_soa_at_the_server_and_the_closing_soa_are_the_first_in_full() {
    let answer = |newer: Record<'static>, closing: Record<'static>| {
        one(6, &[soa(), at(6), www(1), newer, www(2), closing])
    };
    let read = Transferred::Incremental {
        soa: soa(),
        differences: vec![Difference::new(at(6), soa(), vec![www(1)], vec![www(2)]).unwrap()],
    };
    assert_eq!(answer(soa(), soa()), Some(Ok(read.clone())));
    let owner = soa_at("EXAMPLE.com.", 7);
    assert_eq!(answer(owner.clone(), soa()), Some(Ok(read.clone())));
    assert_eq!(answer(soa(), owner), Some(Ok(read)));
    for other in [with_ttl(soa(), 60), with_mname(soa(), "NS.EXAMPLE.COM.")] {
        let mismatch = Some(Err(TransferError::SoaMismatch));
        assert_eq!(answer(other.clone(), soa()), mismatch, "newer {other}");
        assert_eq!(answer(soa(), other.clone()), mismatch, "closing {other}");
    }
    assert_eq!(answer(soa(), at(8)), Some(Err(TransferError::SoaMismatch)));
}

/// Each difference climbs on the arc from the client to the server: a newer SOA at the serial of
/// its older one, behind it, past the server, or a chain that would loop round the circle, is
/// `SerialOrder`. The control is a chain across the wrap of 2^32, from 2^32 - 2 to 3.
#[test]
fn the_serials_climb_from_the_client_to_the_server() {
    for newer in [5, 4, 8, 5u32.wrapping_add(1 << 31)] {
        assert_eq!(
            one(5, &[soa(), at(5), at(newer)]),
            Some(Err(TransferError::SerialOrder)),
            "newer {newer}"
        );
    }
    // From 0 to 2^31 - 1, the second step is ahead of the first, and passes the server.
    let top = (1 << 31) - 1;
    let looping = [
        at(top),
        at(0),
        at(1 << 30),
        at(1 << 30),
        at((1 << 31) + (1 << 29)),
    ];
    assert_eq!(one(0, &looping), Some(Err(TransferError::SerialOrder)));
    let start = u32::MAX - 1;
    let wrap = [at(3), at(start), www(1), at(1), at(1), www(2), at(3), at(3)];
    let read = Transferred::Incremental {
        soa: at(3),
        differences: vec![
            Difference::new(at(start), at(1), vec![www(1)], Vec::new()).unwrap(),
            Difference::new(at(1), at(3), vec![www(2)], Vec::new()).unwrap(),
        ],
    };
    assert_eq!(one(start, &wrap), Some(Ok(read)));
}

/// An answer cannot close before the serial of the server: the first SOA after a difference that
/// ends below it is `Sequence`. The control goes on to the server.
#[test]
fn an_answer_closes_only_at_the_server() {
    let early = [soa(), at(5), www(1), at(6), www(2), soa()];
    assert_eq!(one(5, &early), Some(Err(TransferError::Sequence)));
    assert_eq!(one(5, &two_changes(at(6))), Some(Ok(two_read())));
}

/// The end of an incremental answer: a record after the closing SOA in its message is `AfterEnd`;
/// a stream that stops after the newer SOA at the server waits, so `finish` is `Unfinished`; and a
/// later message with no record is `Empty`. The control is the whole answer.
#[test]
fn an_incremental_answer_ends_at_its_closing_soa() {
    let mut whole = two_changes(at(6));
    assert_eq!(one(5, &whole), Some(Ok(two_read())));
    whole.push(www(9));
    assert_eq!(one(5, &whole), Some(Err(TransferError::AfterEnd)));
    let open = &two_changes(at(6))[..9];
    assert_eq!(one(5, open), None);
    let first = message(vec![question()], two_changes(at(6))[..4].to_vec());
    let rest = message(Vec::new(), two_changes(at(6))[4..].to_vec());
    let empty = message(Vec::new(), Vec::new());
    assert_eq!(
        read_ixfr(5, false, vec![first.clone(), rest.clone()]),
        Some(Ok(two_read()))
    );
    assert_eq!(
        read_ixfr(5, false, vec![first, empty, rest]),
        Some(Err(TransferError::Empty))
    );
}

/// Over UDP the one message holds the whole answer: an incremental answer that it holds whole
/// reads, and one cut before its closing SOA is `Unfinished` at once. The control over TCP waits.
#[test]
fn over_udp_an_incremental_answer_is_whole_in_one_message() {
    let whole = message(vec![question()], two_changes(at(6)));
    assert_eq!(read_ixfr(5, true, vec![whole]), Some(Ok(two_read())));
    let cut = || message(vec![question()], two_changes(at(6))[..9].to_vec());
    assert_eq!(
        read_ixfr(5, true, vec![cut()]),
        Some(Err(TransferError::Unfinished))
    );
    assert_eq!(read_ixfr(5, false, vec![cut()]), None);
}

/// A copy in one list merges into the first one, which keeps its case and its place with the
/// lowest TTL. One record in both lists stays in both. The control is other data, which stays.
#[test]
fn copies_in_a_list_merge_and_both_lists_keep_their_records() {
    let mut copy = with_ttl(www(1), 60);
    copy.name = name("WWW.example.com.");
    let answer = [soa(), at(6), www(1), copy, www(2), soa(), www(1), soa()];
    let lowest = with_ttl(www(1), 60);
    let read = Transferred::Incremental {
        soa: soa(),
        differences: vec![
            Difference::new(at(6), soa(), vec![lowest.clone(), www(2)], vec![www(1)]).unwrap(),
        ],
    };
    assert_eq!(one(6, &answer), Some(Ok(read)));
    let Some(Ok(Transferred::Incremental { differences, .. })) = one(6, &answer) else {
        unreachable!()
    };
    assert_eq!(differences[0].deleted()[0].name.wire(), www(1).name.wire());
    assert_eq!(differences[0].deleted()[0].ttl, lowest.ttl);
}

/// The limit of records counts every SOA: the answer of two differences is ten records, and reads
/// at a limit of ten. At nine it is `TooLarge`.
#[test]
fn the_limit_of_records_counts_each_soa() {
    let read = |records: usize| {
        let limits = Limits { records, ..WIDE };
        let mode = Mode::Ixfr {
            serial: crate::Serial::new(5),
            datagram: false,
        };
        let reader = Reader::new(ID, name("example.com."), mode, limits);
        let messages = packed("example.com.", &two_changes(at(6)), 16_000);
        match reader.read(&messages[0]) {
            Ok(Step::Done(done)) => Ok(done),
            Ok(Step::More(_)) => Err(TransferError::Unfinished),
            Err(error) => Err(error),
        }
    };
    assert_eq!(read(10), Ok(two_read()));
    assert_eq!(read(9), Err(TransferError::TooLarge(Bound::Records)));
}

/// Two faults in one record of an incremental answer: the row that comes first wins. A newer SOA
/// of class CH past the server is `Class` (12 before 17). A newer SOA past the server, or a closing
/// SOA that differs, as the record past the limit, is `TooLarge` (16 before 17 and 18). Over UDP,
/// TC with a bad boundary is `Truncated` (6 before 17).
#[test]
fn of_two_faults_in_the_incremental_form_the_earlier_row_wins() {
    let ch = but(at(9), |soa| soa.class = Class::CH);
    assert_eq!(
        one(6, &[soa(), at(6), ch]),
        Some(Err(TransferError::Class(Class::CH)))
    );
    let limited = |records: usize, answer: &[Record<'static>]| {
        let mode = Mode::Ixfr {
            serial: crate::Serial::new(6),
            datagram: false,
        };
        let limits = Limits { records, ..WIDE };
        let messages = packed("example.com.", answer, 16_000);
        Reader::new(ID, name("example.com."), mode, limits)
            .read(&messages[0])
            .err()
    };
    let too_large = Some(TransferError::TooLarge(Bound::Records));
    assert_eq!(limited(2, &[soa(), at(6), at(9)]), too_large);
    assert_eq!(
        limited(3, &[soa(), at(6), at(9)]),
        Some(TransferError::SerialOrder)
    );
    let closing = [soa(), at(6), soa(), with_ttl(soa(), 60)];
    assert_eq!(limited(3, &closing), too_large);
    assert_eq!(limited(4, &closing), Some(TransferError::SoaMismatch));
    let mut truncated = message(vec![question()], two_changes(at(5)));
    truncated.flags = truncated.flags.with_truncated(true);
    assert_eq!(
        read_ixfr(5, true, vec![truncated.clone()]),
        Some(Err(TransferError::Truncated))
    );
    assert_eq!(
        read_ixfr(5, false, vec![truncated]),
        Some(Err(TransferError::Sequence))
    );
}
