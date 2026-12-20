//! The copy whose names cannot read the header, the reads that take the counts of the real header,
//! and the reply to an update with its echo.

use super::*;
use crate::tsig;
use crate::{Header, Update};

/// `home.arpa.` on the wire, right after the header.
const ZONE: &[u8] = b"\x04home\x04arpa\x00";
/// `laptop.home.arpa.` on the wire.
const LAPTOP: &[u8] = b"\x06laptop\x04home\x04arpa\x00";
/// A pointer to the zone name at offset 12.
const TO_ZONE: &[u8] = &[0xc0, 0x0c];
/// A pointer to offset 4, QDCOUNT, whose first octet is 0: the root name in the message as it
/// came, and a name that does not read in the copy.
const TO_QDCOUNT: &[u8] = &[0xc0, 0x04];
/// A pointer to offset 0, the ID, whose high octet is 0 in [`message`]: the root name in the
/// message as it came.
const TO_ID: &[u8] = &[0xc0, 0x00];
/// A pointer to offset 10, ARCOUNT, whose high octet is 0 in a message of one additional record.
const TO_ARCOUNT: &[u8] = &[0xc0, 0x0a];

/// A message with the ID 0x0012, the flags `flags`, the counts `counts`, the zone section `zone`
/// of type SOA and class IN where `zone` is some, and the octets `after`.
fn message(flags: [u8; 2], counts: [u16; 4], zone: Option<&[u8]>, after: &[u8]) -> Vec<u8> {
    let mut out = vec![0x00, 0x12, flags[0], flags[1]];
    for count in counts {
        out.extend_from_slice(&count.to_be_bytes());
    }
    if let Some(zone) = zone {
        out.extend_from_slice(zone);
        out.extend_from_slice(&[0x00, 0x06, 0x00, 0x01]);
    }
    out.extend_from_slice(after);
    out
}

/// An update of `home.arpa.` with `after` in its sections.
fn update(counts: [u16; 4], after: &[u8]) -> Vec<u8> {
    message([0x28, 0x00], counts, Some(ZONE), after)
}

/// One record: the owner, type, class, lifetime and data, each as on the wire.
fn record(name: &[u8], rtype: u16, class: u16, ttl: u32, data: &[u8]) -> Vec<u8> {
    let mut out = name.to_vec();
    out.extend_from_slice(&rtype.to_be_bytes());
    out.extend_from_slice(&class.to_be_bytes());
    out.extend_from_slice(&ttl.to_be_bytes());
    out.extend_from_slice(&u16::try_from(data.len()).unwrap().to_be_bytes());
    out.extend_from_slice(data);
    out
}

/// A TSIG record with the owner `owner` on the wire, `hmac-sha256`, a MAC of 32 octets, and the
/// Original ID 0x0012.
fn tsig_record(owner: &[u8]) -> Vec<u8> {
    let mut data = b"\x0bhmac-sha256\x00".to_vec();
    data.extend_from_slice(&[0, 0, 0x5f, 0x5e, 0x10, 0x00]);
    data.extend_from_slice(&300u16.to_be_bytes());
    data.extend_from_slice(&32u16.to_be_bytes());
    data.extend_from_slice(&[0xab; 32]);
    data.extend_from_slice(&0x0012u16.to_be_bytes());
    data.extend_from_slice(&[0, 0, 0, 0]);
    record(owner, 250, 255, 0, &data)
}

/// An add of an A record for `laptop.home.arpa.`.
fn add() -> Vec<u8> {
    record(LAPTOP, 1, 1, 300, &[192, 0, 2, 7])
}

fn header(wire: &[u8]) -> Header {
    Header::parse(wire).unwrap()
}

/// The copy holds 0x40 for each octet of the header and the rest as it came. A message shorter than
/// a header is masked whole.
#[test]
fn the_copy_masks_the_header_alone() {
    let wire = update([1, 0, 1, 0], &add());
    let free = header_free(&wire);
    assert_eq!(&free[..12], &[MASK; 12]);
    assert_eq!(&free[12..], &wire[12..]);
    assert_eq!(header_free(&[1, 2, 3]), vec![MASK; 3]);
}

/// A valid signed update reads on its copy with the counts of its real header: the update is the
/// one that `Update::parse` reads from the message as it came, and `find_counted` finds the same
/// TSIG record. The copy read with its own header holds no count that walks, so a reader that took
/// the counts of the copy refuses every valid packet. Break: read the counts of the copy.
#[test]
fn a_signed_update_reads_on_its_copy_with_the_real_counts() {
    let mut after = add();
    after.extend_from_slice(&tsig_record(b"\x03key\x00"));
    let wire = update([1, 0, 1, 1], &after);
    let free = header_free(&wire);
    let real = header(&wire);
    assert_eq!(
        Update::parse_counted(&free, &real).unwrap(),
        Update::parse(&wire).unwrap()
    );
    let found = tsig::find_counted(&free, &real).unwrap().unwrap();
    let direct = tsig::find(&wire).unwrap().unwrap();
    assert_eq!(found.record(), direct.record());
    assert_eq!(found.offset(), direct.offset());
    assert!(Header::parse(&free).is_ok());
    assert!(tsig::find(&free).is_err() || tsig::find(&free).unwrap().is_none());
}

/// A name that points into the header reads in the message as it came, and fails in the copy: in
/// the zone section, in the owner of a record, in the target of a CNAME, and in the owner of the
/// TSIG record. A pointer into the ID alone and into ARCOUNT alone fail too. Break: drop the mask.
#[test]
fn a_name_that_reads_the_header_fails_in_the_copy() {
    let in_zone = message([0x28, 0x00], [1, 0, 0, 0], Some(TO_QDCOUNT), &[]);
    let in_owner = update(
        [1, 0, 1, 0],
        &record(TO_QDCOUNT, 1, 1, 300, &[192, 0, 2, 7]),
    );
    let in_target = update([1, 0, 1, 0], &record(LAPTOP, 5, 1, 300, TO_QDCOUNT));
    let in_id = update([1, 0, 1, 0], &record(TO_ID, 1, 1, 300, &[192, 0, 2, 7]));
    let in_arcount = {
        let mut after = record(TO_ARCOUNT, 1, 1, 300, &[192, 0, 2, 7]);
        after.extend_from_slice(&tsig_record(b"\x03key\x00"));
        update([1, 0, 1, 1], &after)
    };
    for (case, wire) in [
        ("zone", &in_zone),
        ("owner", &in_owner),
        ("target", &in_target),
        ("id", &in_id),
        ("arcount", &in_arcount),
    ] {
        assert!(Update::parse(wire).is_ok(), "{case} reads as it came");
        assert!(
            Update::parse_counted(&header_free(wire), &header(wire)).is_err(),
            "{case}"
        );
        assert!(
            UpdateReply::parse_counted(&header_free(wire), &header(wire)).is_err(),
            "{case} as a reply"
        );
    }
    let mut after = add();
    after.extend_from_slice(&tsig_record(TO_ARCOUNT));
    let in_tsig_owner = update([1, 0, 1, 1], &after);
    assert!(tsig::find(&in_tsig_owner).unwrap().is_some());
    assert!(tsig::find_counted(&header_free(&in_tsig_owner), &header(&in_tsig_owner)).is_err());
}

/// A reply with the header alone, a reply with the zone alone, and a reply that copies the update
/// read. Two zones, and a tail, do not. Break: refuse a reply with no zone.
#[test]
fn a_reply_reads_with_no_zone_one_zone_or_the_echo() {
    let alone = message([0xa8, 0x00], [0, 0, 0, 0], None, &[]);
    let read = UpdateReply::parse_counted(&alone, &header(&alone)).unwrap();
    assert_eq!((read.rcode(), read.zone()), (Rcode::NOERROR, None));
    let zone = message([0xa8, 0x05], [1, 0, 0, 0], Some(ZONE), &[]);
    let read = UpdateReply::parse_counted(&zone, &header(&zone)).unwrap();
    assert_eq!(read.rcode(), Rcode::REFUSED);
    assert_eq!(
        read.zone().map(|zone| zone.name.clone()),
        Some(Name::from_text("home.arpa").unwrap())
    );
    let echo = message([0xa8, 0x00], [1, 0, 1, 0], Some(ZONE), &add());
    assert!(UpdateReply::parse_counted(&echo, &header(&echo)).is_ok());
    let mut two = zone.clone();
    two[5] = 2;
    two.extend_from_slice(ZONE);
    two.extend_from_slice(&[0x00, 0x06, 0x00, 0x01]);
    assert!(UpdateReply::parse_counted(&two, &header(&two)).is_err());
    let mut tail = zone;
    tail.push(0);
    assert!(UpdateReply::parse_counted(&tail, &header(&tail)).is_err());
}

/// The code keeps the upper bits of the OPT record: BADVERS is 16, 0 in the header and 1 in the
/// OPT record. Break: read the four bits of the header alone.
#[test]
fn a_reply_keeps_its_full_code() {
    let opt = [
        0x00, 0x00, 0x29, 0x04, 0xd0, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];
    let wire = message([0xa8, 0x00], [1, 0, 0, 1], Some(ZONE), &opt);
    let read = UpdateReply::parse_counted(&wire, &header(&wire)).unwrap();
    assert_eq!(read.rcode(), Rcode::BADVERS);
}

/// The echo compares each record as it came. The update itself echoes, a compressed echo whose
/// names are the same echoes, and an owner in another case echoes. One changed owner, lifetime or
/// octet of data does not, and nor does a lifetime with its top bit set against 0, which the reader
/// of a lifetime reads as the same 0. No section at all echoes. Break: compare the lifetimes as read.
#[test]
fn an_echo_compares_each_record_as_it_came() {
    let request = update([1, 0, 1, 0], &record(LAPTOP, 5, 1, 300, LAPTOP));
    let ours = UpdateReply::parse_counted(&request, &header(&request)).unwrap();
    let echo_of = |after: Vec<u8>| {
        let wire = message([0xa8, 0x00], [1, 0, 1, 0], Some(ZONE), &after);
        UpdateReply::parse_counted(&wire, &header(&wire))
            .unwrap()
            .echoes(&ours)
    };
    assert!(echo_of(record(LAPTOP, 5, 1, 300, LAPTOP)));
    let mut compressed = b"\x06laptop".to_vec();
    compressed.extend_from_slice(TO_ZONE);
    let mut target = b"\x06laptop".to_vec();
    target.extend_from_slice(TO_ZONE);
    assert!(echo_of(record(&compressed, 5, 1, 300, &target)));
    assert!(echo_of(record(
        b"\x06LAPTOP\x04home\x04arpa\x00",
        5,
        1,
        300,
        LAPTOP
    )));
    assert!(!echo_of(record(
        b"\x06laptoq\x04home\x04arpa\x00",
        5,
        1,
        300,
        LAPTOP
    )));
    assert!(!echo_of(record(LAPTOP, 5, 1, 301, LAPTOP)));
    assert!(!echo_of(record(
        LAPTOP,
        5,
        1,
        300,
        b"\x06laptoq\x04home\x04arpa\x00"
    )));
    let none = message([0xa8, 0x00], [1, 0, 0, 0], Some(ZONE), &[]);
    assert!(
        UpdateReply::parse_counted(&none, &header(&none))
            .unwrap()
            .echoes(&ours)
    );

    let zero = update([1, 0, 1, 0], &record(LAPTOP, 255, 255, 0, &[]));
    let deletion = UpdateReply::parse_counted(&zero, &header(&zero)).unwrap();
    let top = message(
        [0xa8, 0x00],
        [1, 0, 1, 0],
        Some(ZONE),
        &record(LAPTOP, 255, 255, 0x8000_0000, &[]),
    );
    assert!(
        !UpdateReply::parse_counted(&top, &header(&top))
            .unwrap()
            .echoes(&deletion)
    );
}

/// The echo of an AFSDB record, a legacy type that this crate keeps opaque, compares its target
/// as a name: written in full in the update and compressed in another case in the echo, it echoes.
/// Another target does not. Break: compare the octets of the data as they came.
#[test]
fn an_echo_of_a_legacy_type_compares_its_names() {
    let mut full = vec![0, 1];
    full.extend_from_slice(LAPTOP);
    let request = update([1, 0, 1, 0], &record(LAPTOP, 18, 1, 300, &full));
    let ours = UpdateReply::parse_counted(&request, &header(&request)).unwrap();
    let echo_of = |data: &[u8]| {
        let wire = message(
            [0xa8, 0x00],
            [1, 0, 1, 0],
            Some(ZONE),
            &record(LAPTOP, 18, 1, 300, data),
        );
        UpdateReply::parse_counted(&header_free(&wire), &header(&wire))
            .unwrap()
            .echoes(&ours)
    };
    let mut compressed = vec![0, 1];
    compressed.extend_from_slice(b"\x06LAPTOP");
    compressed.extend_from_slice(TO_ZONE);
    assert!(echo_of(&compressed));
    assert!(echo_of(&full));
    let mut other = vec![0, 1];
    other.extend_from_slice(b"\x06laptoq\x04home\x04arpa\x00");
    assert!(!echo_of(&other));
    let mut number = vec![0, 2];
    number.extend_from_slice(LAPTOP);
    assert!(!echo_of(&number));
}
