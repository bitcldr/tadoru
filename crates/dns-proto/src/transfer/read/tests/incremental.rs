//! The incremental form of an IXFR answer (`docs/12-zone-replication/03-ixfr.md`, "The reader").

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
            serial,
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
    let mode = Mode::Ixfr { serial, datagram };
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
/// row of an SOA at the serial of the client (F7). The same SOA means the same data octet for
/// octet: with MNAME in capitals, the second SOA is at the serial of the client and not equal, so
/// it is `SerialOrder`, and from client 6 it is another SOA of the apex, `Sequence` (IX-001). The
/// owner is the apex in any case, so an owner in capitals is the same SOA (R-IXA-002).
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
