//! Each check of `Received::read`, each altered field beside the request that conforms, against
//! octets written by hand.

use crate::notify::{Notify, NotifyError, Received};
use crate::{Class, Name, Opcode, RData, Record, Soa, Ttl};

/// `example.com` in wire form.
const APEX: &[u8] = b"\x07example\x03com\x00";

/// The question of a request that conforms.
const ASKED: (&[u8], u16, u16) = (APEX, 6, 1);

/// A record by hand, every name in full.
fn record(owner: &[u8], rtype: u16, class: u16, ttl: u32, rdata: &[u8]) -> Vec<u8> {
    let mut bytes = owner.to_vec();
    bytes.extend_from_slice(&rtype.to_be_bytes());
    bytes.extend_from_slice(&class.to_be_bytes());
    bytes.extend_from_slice(&ttl.to_be_bytes());
    bytes.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
    bytes.extend_from_slice(rdata);
    bytes
}

/// An SOA record of class IN at `owner` with `serial`.
fn soa(owner: &[u8], serial: u32) -> Vec<u8> {
    let mut rdata = b"\x02ns\x07example\x03com\x00\x05admin\x07example\x03com\x00".to_vec();
    for number in [serial, 3600, 900, 604_800, 300] {
        rdata.extend_from_slice(&number.to_be_bytes());
    }
    record(owner, 6, 1, 3600, &rdata)
}

fn address(owner: &[u8]) -> Vec<u8> {
    record(owner, 1, 1, 300, &[192, 0, 2, 1])
}

/// An OPT record of a payload of 1232 octets, with `high` as the upper eight bits of the code.
fn opt(high: u8) -> Vec<u8> {
    vec![0, 0, 41, 0x04, 0xD0, high, 0, 0, 0, 0, 0]
}

/// A TSIG record, type 250, class ANY, which reads as data of an unknown type.
fn tsig() -> Vec<u8> {
    record(b"\x03key\x00", 250, 255, 0, &[0xAA, 0xBB])
}

/// A request by hand: ID `0x1234`, the flags word, the questions, and the three sections.
fn request(
    flags: u16,
    questions: &[(&[u8], u16, u16)],
    answers: &[Vec<u8>],
    authorities: &[Vec<u8>],
    additionals: &[Vec<u8>],
) -> Vec<u8> {
    let mut bytes = vec![0x12, 0x34];
    bytes.extend_from_slice(&flags.to_be_bytes());
    for count in [
        questions.len(),
        answers.len(),
        authorities.len(),
        additionals.len(),
    ] {
        bytes.extend_from_slice(&(count as u16).to_be_bytes());
    }
    for (owner, qtype, qclass) in questions {
        bytes.extend_from_slice(owner);
        bytes.extend_from_slice(&qtype.to_be_bytes());
        bytes.extend_from_slice(&qclass.to_be_bytes());
    }
    for section in [answers, authorities, additionals] {
        for record in section {
            bytes.extend_from_slice(record);
        }
    }
    bytes
}

/// A request that conforms in every field but `flags`, with the SOA of serial 7 as its hint.
fn with_flags(flags: u16) -> Vec<u8> {
    request(flags, &[ASKED], &[soa(APEX, 7)], &[], &[])
}

fn name(text: &str) -> Name<'static> {
    Name::from_text(text).unwrap()
}

/// The control of every check: AA set, NOERROR, one question of SOA and IN, and the SOA of the
/// apex as the hint.
#[test]
fn a_conforming_request_reads() {
    let read = Received::read(&with_flags(0x2400)).unwrap();
    assert_eq!(read.id(), 0x1234);
    assert!(read.apex().eq_exact(&name("example.com.")));
    assert_eq!(read.serial(), Some(crate::Serial::new(7)));
    assert_eq!(read.edns(), None);
    assert!(!read.signed());
}

/// Step 4: AA clear, the codes 1, 2 and 15, and TC, RD, RA and Z each set alone.
#[test]
fn a_request_outside_the_profile_is_refused() {
    for flags in [
        0x2000, 0x2401, 0x2402, 0x240F, 0x2600, 0x2500, 0x2480, 0x2440,
    ] {
        assert_eq!(
            Received::read(&with_flags(flags)),
            Err(NotifyError::Profile),
            "{flags:#06x}"
        );
    }
}

/// The code is the whole code: an OPT record that carries the upper bits of BADVERS puts a request
/// with NOERROR in its header outside the profile. Its control, the OPT record with no upper bits,
/// reads.
#[test]
fn an_extended_code_is_outside_the_profile() {
    let extended = request(0x2400, &[ASKED], &[], &[], &[opt(1)]);
    assert_eq!(Received::read(&extended), Err(NotifyError::Profile));
    let plain = request(0x2400, &[ASKED], &[], &[], &[opt(0)]);
    assert_eq!(
        Received::read(&plain)
            .unwrap()
            .edns()
            .map(|edns| edns.payload_size),
        Some(1232)
    );
}

/// AD and CD are read as 0: a request with each set still reads.
#[test]
fn ad_and_cd_are_read_as_zero() {
    for flags in [0x2420, 0x2410, 0x2430] {
        assert_eq!(
            Received::read(&with_flags(flags)).map(|read| read.serial()),
            Ok(Some(crate::Serial::new(7))),
            "{flags:#06x}"
        );
    }
}

/// Steps 2 and 3: a response, and another opcode.
#[test]
fn a_request_needs_qr_clear_and_the_opcode_of_notify() {
    assert_eq!(
        Received::read(&with_flags(0xA400)),
        Err(NotifyError::NotARequest)
    );
    assert_eq!(
        Received::read(&with_flags(0x0400)),
        Err(NotifyError::Opcode(Opcode::QUERY))
    );
    assert_eq!(
        Received::read(&with_flags(0x2C00)),
        Err(NotifyError::Opcode(Opcode::UPDATE))
    );
}

/// Step 5: no question, two, another type, and another class.
#[test]
fn a_request_needs_one_question_of_soa_and_in() {
    for questions in [
        vec![],
        vec![ASKED, ASKED],
        vec![(APEX, 1, 1)],
        vec![(APEX, 6, 3)],
    ] {
        assert_eq!(
            Received::read(&request(0x2400, &questions, &[], &[], &[])),
            Err(NotifyError::Question),
            "{questions:?}"
        );
    }
}

/// Step 1: a message that does not read whole, cut short or with octets after its sections.
#[test]
fn a_request_that_does_not_read_is_malformed() {
    let whole = with_flags(0x2400);
    let mut trailing = whole.clone();
    trailing.push(0);
    for bytes in [&whole[..whole.len() - 1], &trailing[..]] {
        assert!(
            matches!(Received::read(bytes), Err(NotifyError::Malformed(_))),
            "{bytes:?}"
        );
    }
}

/// The order of the checks: QR before the opcode, the opcode before the profile, the profile
/// before the question.
#[test]
fn the_checks_of_a_request_run_in_their_order() {
    assert_eq!(
        Received::read(&with_flags(0x8100)),
        Err(NotifyError::NotARequest)
    );
    assert_eq!(
        Received::read(&with_flags(0x0100)),
        Err(NotifyError::Opcode(Opcode::QUERY))
    );
    assert_eq!(
        Received::read(&request(0x2500, &[], &[], &[], &[])),
        Err(NotifyError::Profile)
    );
}

/// Step 6: one SOA at the apex in another case gives its serial.
#[test]
fn the_hint_is_one_soa_at_the_apex_in_any_case() {
    let upper = request(
        0x2400,
        &[ASKED],
        &[soa(b"\x07EXAMPLE\x03Com\x00", 9)],
        &[],
        &[],
    );
    assert_eq!(
        Received::read(&upper).unwrap().serial(),
        Some(crate::Serial::new(9))
    );
}

/// Step 6: an SOA of class CH at the apex gives no hint, and the request reads. Its control, the
/// same SOA of class IN, gives its serial.
#[test]
fn the_hint_is_an_soa_of_class_in() {
    let mut chaos = soa(APEX, 9);
    let class_at = APEX.len() + 2;
    chaos[class_at..class_at + 2].copy_from_slice(&3u16.to_be_bytes());
    let read = Received::read(&request(0x2400, &[ASKED], &[chaos], &[], &[])).unwrap();
    assert_eq!(read.serial(), None);
    let control = request(0x2400, &[ASKED], &[soa(APEX, 9)], &[], &[]);
    assert_eq!(
        Received::read(&control).unwrap().serial(),
        Some(crate::Serial::new(9))
    );
}

/// Step 6: two SOA records, an A record, an A record beside the SOA, and an SOA at another name
/// each give no hint, and the request reads.
#[test]
fn any_other_answer_section_gives_no_hint() {
    let below = b"\x03www\x07example\x03com\x00";
    for answers in [
        vec![soa(APEX, 7), soa(APEX, 8)],
        vec![address(APEX)],
        vec![address(APEX), soa(APEX, 7)],
        vec![soa(below, 7)],
        vec![],
    ] {
        let read = Received::read(&request(0x2400, &[ASKED], &answers, &[], &[])).unwrap();
        assert_eq!(read.serial(), None, "{answers:?}");
        assert_eq!(read.id(), 0x1234);
    }
}

/// Step 7: the authority section is not read. An SOA there gives no hint, and it does not change
/// the hint of the answer section.
#[test]
fn authority_records_are_not_read() {
    let authorities = [soa(APEX, 9), address(APEX)];
    let hinted = request(0x2400, &[ASKED], &[soa(APEX, 7)], &authorities, &[]);
    assert_eq!(
        Received::read(&hinted).unwrap().serial(),
        Some(crate::Serial::new(7))
    );
    let bare = request(0x2400, &[ASKED], &[], &authorities, &[]);
    assert_eq!(Received::read(&bare).unwrap().serial(), None);
}

/// Step 7: an OPT record reads, and a TSIG record sets `signed`, after the OPT record or alone. The
/// control, the request with neither, is not signed.
#[test]
fn an_opt_record_reads_and_a_tsig_record_marks_the_request_signed() {
    let both = request(0x2400, &[ASKED], &[soa(APEX, 7)], &[], &[opt(0), tsig()]);
    let read = Received::read(&both).unwrap();
    assert_eq!(read.edns().map(|edns| edns.payload_size), Some(1232));
    assert!(read.signed());
    assert_eq!(read.serial(), Some(crate::Serial::new(7)));

    let alone = request(0x2400, &[ASKED], &[], &[], &[tsig()]);
    assert!(Received::read(&alone).unwrap().signed());
    let other = request(0x2400, &[ASKED], &[], &[], &[address(APEX)]);
    assert!(!Received::read(&other).unwrap().signed());
}

/// A round trip: the request that `Notify::new` writes reads back with its ID, its apex in its case
/// and its serial, and with no hint where it has no SOA.
#[test]
fn a_request_of_notify_reads_back() {
    let apex = name("Example.com.");
    let record = Record::new(
        name("example.com."),
        Class::IN,
        Ttl::new(3600).unwrap(),
        RData::Soa(Soa {
            mname: name("ns.example.com."),
            rname: name("admin.example.com."),
            serial: crate::Serial::new(2_026_110_101),
            refresh: 3600,
            retry: 900,
            expire: 604_800,
            minimum: 300,
        }),
    );
    let read = Received::read(Notify::new(0x4321, &apex, Some(&record), 0).wire()).unwrap();
    assert_eq!(read.id(), 0x4321);
    assert!(read.apex().eq_exact(&apex));
    assert_eq!(read.serial(), Some(crate::Serial::new(2_026_110_101)));
    assert!(!read.signed());

    let read = Received::read(Notify::new(0x4321, &apex, None, 0).wire()).unwrap();
    assert_eq!(read.serial(), None);
}
