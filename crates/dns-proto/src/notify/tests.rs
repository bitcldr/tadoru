//! The request that `Notify::new` writes, against octets written by hand, and each check of
//! `Notify::check_reply` beside a reply that conforms.

use std::net::Ipv4Addr;

use super::{NOTIFY_LIMIT, Notify, NotifyError};
use crate::{Class, Name, Opcode, RData, Rcode, Record, Soa, Ttl};

fn name(text: &str) -> Name<'static> {
    Name::from_text(text).unwrap()
}

fn soa(owner: &str, mname: &str, rname: &str, serial: u32) -> Record<'static> {
    Record::new(
        name(owner),
        Class::IN,
        Ttl::new(3600).unwrap(),
        RData::Soa(Soa {
            mname: name(mname),
            rname: name(rname),
            serial,
            refresh: 3600,
            retry: 900,
            expire: 604_800,
            minimum: 300,
        }),
    )
}

/// `example.com` in wire form.
const APEX: &[u8] = b"\x07example\x03com\x00";

/// The header and the question of the request with ID `0x1234` and no answer.
fn bare_request() -> Vec<u8> {
    let mut bytes = vec![0x12, 0x34, 0x24, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
    bytes.extend_from_slice(APEX);
    bytes.extend_from_slice(&[0, 6, 0, 1]);
    bytes
}

/// The request of `example.com` with its SOA, octet by octet (RFC 1996 section 3.7, RFC 1035
/// section 4.1). Every name after the question points at the apex at offset 12.
#[test]
fn the_request_holds_the_flags_word_the_question_and_the_soa() {
    let record = soa("example.com.", "ns.example.com.", "admin.example.com.", 7);
    let notify = Notify::new(0x1234, &name("example.com."), Some(&record), 0);

    let mut expected = vec![0x12, 0x34, 0x24, 0x00, 0, 1, 0, 1, 0, 0, 0, 0];
    expected.extend_from_slice(APEX);
    expected.extend_from_slice(&[0, 6, 0, 1]);
    expected.extend_from_slice(&[0xC0, 0x0C, 0, 6, 0, 1, 0, 0, 0x0E, 0x10, 0, 33]);
    expected.extend_from_slice(b"\x02ns\xC0\x0C\x05admin\xC0\x0C");
    expected.extend_from_slice(&[0, 0, 0, 7, 0, 0, 0x0E, 0x10, 0, 0, 0x03, 0x84]);
    expected.extend_from_slice(&[0, 0x09, 0x3A, 0x80, 0, 0, 0x01, 0x2C]);
    assert_eq!(notify.wire(), expected);
    assert_eq!(notify.id(), 0x1234);
}

/// No SOA gives the question alone.
#[test]
fn a_request_with_no_soa_holds_the_question_alone() {
    let notify = Notify::new(0x1234, &name("example.com."), None, 0);
    assert_eq!(notify.wire(), bare_request());
}

/// The question keeps the case of the apex that the caller gives.
#[test]
fn the_question_keeps_the_case_of_the_apex() {
    let notify = Notify::new(0x1234, &name("Example.COM."), None, 0);
    assert_eq!(&notify.wire()[12..25], b"\x07Example\x03COM\x00");
}

/// A record that a reader does not take as the hint stays out: another type, another owner,
/// another class. Its control, the SOA of the apex in another case, goes in.
#[test]
fn only_an_soa_of_the_apex_goes_in_the_answer_section() {
    let apex = name("example.com.");
    let address = Record::new(
        apex.clone(),
        Class::IN,
        Ttl::new(300).unwrap(),
        RData::A(Ipv4Addr::new(192, 0, 2, 1)),
    );
    let below = soa(
        "www.example.com.",
        "ns.example.com.",
        "admin.example.com.",
        7,
    );
    let mut chaos = soa("example.com.", "ns.example.com.", "admin.example.com.", 7);
    chaos.class = Class::CH;
    for record in [&address, &below, &chaos] {
        let notify = Notify::new(0x1234, &apex, Some(record), 0);
        assert_eq!(notify.wire(), bare_request(), "{record}");
    }

    let upper = soa("EXAMPLE.com.", "ns.example.com.", "admin.example.com.", 7);
    let notify = Notify::new(0x1234, &apex, Some(&upper), 0);
    assert_eq!(&notify.wire()[6..8], [0, 1]);
}

/// A label of `len` copies of `fill`, with its length octet.
fn label(fill: char, len: usize) -> String {
    let mut text: String = core::iter::repeat_n(fill, len).collect();
    text.push('.');
    text
}

/// An SOA of `example.com` whose request is `61 + mname + rname` octets: header 12, question 17,
/// owner pointer 2, type to length 10, and 20 of numbers. MNAME is three labels of 63 and one of
/// 31 before a pointer to the apex, 226 octets. RNAME is three of 63 and one of `last` before the
/// pointer, `last + 195` octets.
fn long_soa(last: usize) -> Record<'static> {
    let mut mname = String::new();
    let mut rname = String::new();
    for fill in ['a', 'b', 'c'] {
        mname.push_str(&label(fill, 63));
    }
    for fill in ['e', 'f', 'g'] {
        rname.push_str(&label(fill, 63));
    }
    mname.push_str(&label('d', 31));
    rname.push_str(&label('h', last));
    mname.push_str("example.com.");
    rname.push_str("example.com.");
    soa("example.com.", &mname, &rname, 7)
}

/// The edge of 512 octets (ADR-313). An RNAME label of 30 makes the request 61 + 226 + 225 = 512
/// octets, and it keeps its SOA. One of 31 makes it 513, and the answer section is empty.
#[test]
fn the_soa_goes_in_where_the_request_fits_in_512_octets() {
    let apex = name("example.com.");
    let fits = Notify::new(0x1234, &apex, Some(&long_soa(30)), 0);
    assert_eq!(fits.wire().len(), 512);
    assert_eq!(&fits.wire()[6..8], [0, 1]);

    let over = Notify::new(0x1234, &apex, Some(&long_soa(31)), 0);
    assert_eq!(over.wire(), bare_request());
    assert_eq!(NOTIFY_LIMIT, 512);
}

/// `room` moves the edge by its octets: with a room of 1, the request of 512 drops its SOA, and
/// the one of 511 keeps it.
#[test]
fn room_moves_the_edge_by_one() {
    let apex = name("example.com.");
    let dropped = Notify::new(0x1234, &apex, Some(&long_soa(30)), 1);
    assert_eq!(dropped.wire(), bare_request());

    let kept = Notify::new(0x1234, &apex, Some(&long_soa(29)), 1);
    assert_eq!(kept.wire().len(), 511);
    assert_eq!(&kept.wire()[6..8], [0, 1]);
}

/// A reply by hand: the ID, the flags word, and the questions, each a name in wire form, a type
/// and a class. `rest` follows the question section, and `ancount` counts it.
fn reply(
    id: u16,
    flags: u16,
    questions: &[(&[u8], u16, u16)],
    ancount: u16,
    rest: &[u8],
) -> Vec<u8> {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&id.to_be_bytes());
    bytes.extend_from_slice(&flags.to_be_bytes());
    bytes.extend_from_slice(&(questions.len() as u16).to_be_bytes());
    bytes.extend_from_slice(&ancount.to_be_bytes());
    bytes.extend_from_slice(&[0, 0, 0, 0]);
    for (owner, qtype, qclass) in questions {
        bytes.extend_from_slice(owner);
        bytes.extend_from_slice(&qtype.to_be_bytes());
        bytes.extend_from_slice(&qclass.to_be_bytes());
    }
    bytes.extend_from_slice(rest);
    bytes
}

/// The question of the request.
const ASKED: (&[u8], u16, u16) = (APEX, 6, 1);

fn request() -> Notify {
    Notify::new(0x1234, &name("example.com."), None, 0)
}

/// The control of every check: QR 1, OPCODE 4, AA 1, the ID and the question.
#[test]
fn a_conforming_reply_gives_its_code() {
    let notify = request();
    assert_eq!(
        notify.check_reply(&reply(0x1234, 0xA400, &[ASKED], 0, b"")),
        Ok(Rcode::NOERROR)
    );
}

/// Step 2: a request is no reply, and another opcode is none either.
#[test]
fn a_reply_needs_qr_and_the_opcode_of_notify() {
    let notify = request();
    assert_eq!(
        notify.check_reply(&reply(0x1234, 0x2400, &[ASKED], 0, b"")),
        Err(NotifyError::NotAReply)
    );
    assert_eq!(
        notify.check_reply(&reply(0x1234, 0x8400, &[ASKED], 0, b"")),
        Err(NotifyError::Opcode(Opcode::QUERY))
    );
}

/// Step 3: another ID.
#[test]
fn a_reply_needs_the_id_of_the_request() {
    let notify = request();
    assert_eq!(
        notify.check_reply(&reply(0x1235, 0xA400, &[ASKED], 0, b"")),
        Err(NotifyError::Id {
            expected: 0x1234,
            got: 0x1235
        })
    );
}

/// Step 4: TC, RD, RA and Z, each set alone, fail a reply that conforms in every other field.
#[test]
fn a_reply_with_tc_rd_ra_or_z_is_outside_the_profile() {
    let notify = request();
    for bit in [0x0200, 0x0100, 0x0080, 0x0040] {
        assert_eq!(
            notify.check_reply(&reply(0x1234, 0xA400 | bit, &[ASKED], 0, b"")),
            Err(NotifyError::Profile),
            "{bit:#06x}"
        );
    }
}

/// Step 4: a NOERROR needs AA, and an error code does not.
#[test]
fn a_noerror_needs_aa_and_a_refused_does_not() {
    let notify = request();
    assert_eq!(
        notify.check_reply(&reply(0x1234, 0xA000, &[ASKED], 0, b"")),
        Err(NotifyError::Profile)
    );
    assert_eq!(
        notify.check_reply(&reply(0x1234, 0xA005, &[ASKED], 0, b"")),
        Ok(Rcode::REFUSED)
    );
}

/// AD and CD are not read: a reply with both set still gives its code.
#[test]
fn ad_and_cd_are_not_read() {
    let notify = request();
    assert_eq!(
        notify.check_reply(&reply(0x1234, 0xA430, &[ASKED], 0, b"")),
        Ok(Rcode::NOERROR)
    );
}

/// Step 5: another name, type or class, two questions, and no question each fail. The apex in
/// another case passes.
#[test]
fn a_reply_needs_the_question_of_the_request() {
    let notify = request();
    let other: &[u8] = b"\x07example\x03org\x00";
    for questions in [
        vec![(other, 6, 1)],
        vec![(APEX, 1, 1)],
        vec![(APEX, 6, 3)],
        vec![ASKED, ASKED],
        vec![],
    ] {
        assert_eq!(
            notify.check_reply(&reply(0x1234, 0xA400, &questions, 0, b"")),
            Err(NotifyError::Question),
            "{questions:?}"
        );
    }
    let upper: &[u8] = b"\x07EXAMPLE\x03Com\x00";
    assert_eq!(
        notify.check_reply(&reply(0x1234, 0xA400, &[(upper, 6, 1)], 0, b"")),
        Ok(Rcode::NOERROR)
    );
}

/// Every reply needs the question, an error reply too (NT1P-003): a REFUSED with none is dropped,
/// and a REFUSED with it gives REFUSED.
#[test]
fn a_refused_with_no_question_is_dropped() {
    let notify = request();
    assert_eq!(
        notify.check_reply(&reply(0x1234, 0xA005, &[], 0, b"")),
        Err(NotifyError::Question)
    );
    assert_eq!(
        notify.check_reply(&reply(0x1234, 0xA405, &[ASKED], 0, b"")),
        Ok(Rcode::REFUSED)
    );
    assert_eq!(
        notify.check_reply(&reply(0x1234, 0xA004, &[ASKED], 0, b"")),
        Ok(Rcode::NOTIMP)
    );
}

/// Step 1: a header cut short, and a question that the count promises and the octets do not hold.
#[test]
fn a_reply_that_does_not_read_is_malformed() {
    let notify = request();
    let whole = reply(0x1234, 0xA400, &[ASKED], 0, b"");
    for cut in [&whole[..11], &whole[..20]] {
        assert!(
            matches!(notify.check_reply(cut), Err(NotifyError::Malformed(_))),
            "{cut:?}"
        );
    }
}

/// `bytes` with `records` added to its additional section.
fn with_additionals(mut bytes: Vec<u8>, records: &[&[u8]]) -> Vec<u8> {
    let count = u16::from_be_bytes([bytes[10], bytes[11]]) + records.len() as u16;
    bytes[10..12].copy_from_slice(&count.to_be_bytes());
    for record in records {
        bytes.extend_from_slice(record);
    }
    bytes
}

/// An A record of `example.com`, and an OPT record of 1232 octets with `high` as the upper eight
/// bits of the code.
const ADDRESS: &[u8] = b"\xC0\x0C\x00\x01\x00\x01\x00\x00\x01\x2C\x00\x04\xC0\x00\x02\x01";

fn opt(high: u8) -> [u8; 11] {
    [0, 0, 41, 0x04, 0xD0, high, 0, 0, 0, 0, 0]
}

/// Step 4: the walk passes records that read. An A record in the answer section and another in the
/// additional section leave the code as it is, and an OPT record after them is found.
#[test]
fn the_walk_passes_records_that_read() {
    let notify = request();
    let answered = reply(0x1234, 0xA400, &[ASKED], 1, ADDRESS);
    assert_eq!(
        notify.check_reply(&with_additionals(answered.clone(), &[ADDRESS])),
        Ok(Rcode::NOERROR)
    );
    assert_eq!(
        notify.check_reply(&with_additionals(answered, &[ADDRESS, &opt(1)])),
        Err(NotifyError::Profile)
    );
}

/// Step 6 (R-NT6-001): a damaged record after the question ends the walk, and a reply that matches
/// keeps its code. A count with nothing behind it, octets that no record makes, octets after the
/// last section, and an OPT record behind a damaged one each give NOERROR. Break: read the whole
/// reply with `Message::parse`, and each of these is `Malformed`.
#[test]
fn a_damaged_record_after_the_question_ends_the_walk() {
    let notify = request();
    let damaged: &[u8] = b"\xC0\x0C\x00\x01";
    let mut behind = damaged.to_vec();
    behind.extend_from_slice(&opt(1));
    let mut trailing = reply(0x1234, 0xA400, &[ASKED], 0, b"");
    trailing.push(0);
    for bytes in [
        with_additionals(reply(0x1234, 0xA400, &[ASKED], 0, b""), &[damaged]),
        reply(0x1234, 0xA400, &[ASKED], 5, b"\xFF\xFF\xFF"),
        trailing,
        with_additionals(reply(0x1234, 0xA400, &[ASKED], 0, b""), &[&behind]),
    ] {
        assert_eq!(notify.check_reply(&bytes), Ok(Rcode::NOERROR), "{bytes:?}");
    }
}

/// Step 4: the request carries no OPT record, so a reply with one is outside the profile (RFC 6891
/// section 7). A reply whose OPT record makes the code BADVERS is refused, and so is one whose OPT
/// record leaves NOERROR. The control, the same reply with no OPT record, gives NOERROR.
#[test]
fn a_reply_with_an_opt_record_is_outside_the_profile() {
    let notify = request();
    let plain = reply(0x1234, 0xA400, &[ASKED], 0, b"");
    for high in [1, 0] {
        assert_eq!(
            notify.check_reply(&with_additionals(plain.clone(), &[&opt(high)])),
            Err(NotifyError::Profile),
            "{high}"
        );
    }
    assert_eq!(notify.check_reply(&plain), Ok(Rcode::NOERROR));
}

/// The order of the checks: QR before the ID, the ID before the profile, the profile before the
/// question.
#[test]
fn the_checks_of_a_reply_run_in_their_order() {
    let notify = request();
    assert_eq!(
        notify.check_reply(&reply(0x9999, 0x2400, &[ASKED], 0, b"")),
        Err(NotifyError::NotAReply)
    );
    assert_eq!(
        notify.check_reply(&reply(0x9999, 0xA500, &[ASKED], 0, b"")),
        Err(NotifyError::Id {
            expected: 0x1234,
            got: 0x9999
        })
    );
    assert_eq!(
        notify.check_reply(&reply(0x1234, 0xA500, &[], 0, b"")),
        Err(NotifyError::Profile)
    );
}
