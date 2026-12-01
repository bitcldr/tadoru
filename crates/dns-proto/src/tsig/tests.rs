//! `find` against messages written by hand: each fault of the place and the form of a TSIG record
//! beside its control, and `without` and `append` against octets written by hand.

mod input;

use super::{Found, Tsig, TsigError, TsigFault, append, appended_len, find, without};
use crate::{Class, Name, ProtoError, Section};

/// The question `example.com. A IN`.
const QUESTION: &[u8] = b"\x07example\x03com\x00\x00\x01\x00\x01";

/// A TSIG record of the key `key.example.com.` with `hmac-sha256`, Time Signed 1,700,000,000
/// (`0x6553F100`), Fudge 300, a MAC of 4 octets, Original ID `0x1234`, NOERROR and no Other Data.
const TSIG: &[u8] = b"\x03key\x07example\x03com\x00\
    \x00\xFA\x00\xFF\x00\x00\x00\x00\x00\x21\
    \x0Bhmac-sha256\x00\
    \x00\x00\x65\x53\xF1\x00\x01\x2C\x00\x04\xDE\xAD\xBE\xEF\x12\x34\x00\x00\x00\x00";

/// The same record with the key name as a pointer to `example.com.` of the question, at 12.
const TSIG_POINTER: &[u8] = b"\x03key\xC0\x0C\
    \x00\xFA\x00\xFF\x00\x00\x00\x00\x00\x21\
    \x0Bhmac-sha256\x00\
    \x00\x00\x65\x53\xF1\x00\x01\x2C\x00\x04\xDE\xAD\xBE\xEF\x12\x34\x00\x00\x00\x00";

/// An A record of `example.com.`, its owner a pointer to the question.
const A: &[u8] = b"\xC0\x0C\x00\x01\x00\x01\x00\x00\x0E\x10\x00\x04\xC0\x00\x02\x01";

/// An OPT record of 1232 octets.
const OPT: &[u8] = b"\x00\x00\x29\x04\xD0\x00\x00\x00\x00\x00\x00";

/// A query with ID `0x1234`, RD set, the question, and these records in its three sections.
fn message(answers: &[&[u8]], authorities: &[&[u8]], additionals: &[&[u8]]) -> Vec<u8> {
    let count = |records: &[&[u8]]| u16::try_from(records.len()).unwrap().to_be_bytes();
    let mut wire = vec![0x12, 0x34, 0x01, 0x00, 0, 1];
    wire.extend_from_slice(&count(answers));
    wire.extend_from_slice(&count(authorities));
    wire.extend_from_slice(&count(additionals));
    wire.extend_from_slice(QUESTION);
    for record in answers.iter().chain(authorities).chain(additionals) {
        wire.extend_from_slice(record);
    }
    wire
}

fn name(text: &str) -> Name<'static> {
    Name::from_text(text).unwrap()
}

/// The record that `TSIG` holds.
fn record() -> Tsig<'static> {
    Tsig::new(
        name("key.example.com."),
        name("hmac-sha256."),
        1_700_000_000,
        300,
        0x1234,
    )
    .unwrap()
    .with_mac(&b"\xDE\xAD\xBE\xEF"[..])
}

fn found(message: &[u8]) -> Found<'_> {
    find(message).unwrap().unwrap()
}

#[test]
fn a_tsig_record_last_of_the_additional_section_reads_with_each_field() {
    let wire = message(&[A], &[], &[OPT, TSIG]);
    let found = found(&wire);
    let tsig = found.record();
    assert!(tsig.name().eq_exact(&name("key.example.com.")));
    assert!(tsig.algorithm().eq_exact(&name("hmac-sha256.")));
    assert_eq!(tsig.time_signed(), 1_700_000_000);
    assert_eq!(tsig.fudge(), 300);
    assert_eq!(tsig.mac(), b"\xDE\xAD\xBE\xEF");
    assert_eq!(tsig.original_id(), 0x1234);
    assert_eq!(tsig.error(), TsigError::NOERROR);
    assert_eq!(tsig.other_data(), b"");
    assert_eq!(found.offset(), wire.len() - TSIG.len());
    assert_eq!(*tsig, record());
}

#[test]
fn a_message_with_no_tsig_record_has_none() {
    assert_eq!(find(&message(&[A], &[A], &[OPT])), Ok(None));
    assert_eq!(find(&message(&[], &[], &[])), Ok(None));
}

#[test]
fn a_message_with_no_record_reads_nothing_past_its_header() {
    // A question that does not read, and no record: nothing is read past the counts.
    let mut wire = message(&[], &[], &[]);
    wire.truncate(14);
    assert_eq!(find(&wire), Ok(None));
    // With one record, the same question is read and refused.
    let mut wire = message(&[], &[], &[TSIG]);
    wire.truncate(14);
    assert!(matches!(find(&wire), Err(TsigFault::Malformed(_))));
}

#[test]
fn a_tsig_record_in_the_answer_section_is_a_fault() {
    assert_eq!(
        find(&message(&[TSIG], &[], &[])),
        Err(TsigFault::Section(Section::Answer))
    );
    assert_eq!(
        find(&message(&[A, TSIG], &[A], &[OPT])),
        Err(TsigFault::Section(Section::Answer))
    );
    assert!(find(&message(&[A], &[A], &[OPT, TSIG])).unwrap().is_some());
}

#[test]
fn a_tsig_record_in_the_authority_section_is_a_fault() {
    assert_eq!(
        find(&message(&[], &[TSIG], &[])),
        Err(TsigFault::Section(Section::Authority))
    );
    assert_eq!(
        find(&message(&[A], &[A, TSIG], &[OPT])),
        Err(TsigFault::Section(Section::Authority))
    );
    assert!(find(&message(&[A], &[A], &[TSIG])).unwrap().is_some());
}

#[test]
fn a_tsig_record_that_is_not_last_is_a_fault() {
    assert_eq!(
        find(&message(&[], &[], &[TSIG, OPT])),
        Err(TsigFault::NotLast)
    );
    assert_eq!(
        find(&message(&[], &[], &[TSIG, A])),
        Err(TsigFault::NotLast)
    );
    assert!(find(&message(&[], &[], &[OPT, TSIG])).unwrap().is_some());
    assert!(find(&message(&[], &[], &[A, TSIG])).unwrap().is_some());
}

#[test]
fn two_tsig_records_are_a_fault_wherever_they_are() {
    assert_eq!(
        find(&message(&[], &[], &[TSIG, TSIG])),
        Err(TsigFault::Repeated)
    );
    assert_eq!(
        find(&message(&[TSIG], &[], &[TSIG])),
        Err(TsigFault::Repeated)
    );
    assert_eq!(
        find(&message(&[], &[TSIG], &[OPT, TSIG])),
        Err(TsigFault::Repeated)
    );
    assert!(find(&message(&[], &[], &[OPT, TSIG])).unwrap().is_some());
}

#[test]
fn octets_after_the_tsig_record_are_a_fault() {
    let mut wire = message(&[], &[], &[TSIG]);
    let end = wire.len();
    wire.push(0);
    assert_eq!(
        find(&wire),
        Err(TsigFault::Malformed(ProtoError::TrailingBytes {
            offset: end,
            len: 1
        }))
    );
    wire.pop();
    assert!(find(&wire).unwrap().is_some());
}

#[test]
fn a_record_that_does_not_walk_is_a_fault() {
    // An A record whose data runs past the message, before the TSIG record.
    let short = b"\xC0\x0C\x00\x01\x00\x01\x00\x00\x0E\x10\x00\x04\xC0";
    let wire = message(&[short], &[], &[]);
    assert!(matches!(
        find(&wire),
        Err(TsigFault::Malformed(ProtoError::UnexpectedEnd { .. }))
    ));
    // Where the TSIG record is cut, the walk cannot read its data either.
    let wire = message(&[], &[], &[&TSIG[..TSIG.len() - 1]]);
    assert!(matches!(
        find(&wire),
        Err(TsigFault::Malformed(ProtoError::UnexpectedEnd { .. }))
    ));
    assert!(find(&message(&[A], &[], &[TSIG])).unwrap().is_some());
}

/// `TSIG` with the octets from `at` replaced by `with`.
fn changed(at: usize, with: &[u8]) -> Vec<u8> {
    let mut record = TSIG.to_vec();
    record[at..at + with.len()].copy_from_slice(with);
    record
}

/// Where the fields of `TSIG` sit: the class after the owner of 17 octets and the type.
const CLASS_AT: usize = 19;
const TTL_AT: usize = 21;
const RDLENGTH_AT: usize = 25;
const MAC_SIZE_AT: usize = 27 + 13 + 8;

#[test]
fn a_tsig_record_of_another_class_is_a_fault() {
    let record = changed(CLASS_AT, b"\x00\x01");
    assert_only_differs(&record, CLASS_AT..CLASS_AT + 2);
    assert_eq!(
        find(&message(&[], &[], &[&record])),
        Err(TsigFault::Class(Class::IN))
    );
    // The control: the same record with its class ANY.
    assert_eq!(&TSIG[CLASS_AT..CLASS_AT + 2], b"\x00\xFF");
    assert!(find(&message(&[], &[], &[TSIG])).unwrap().is_some());
}

/// `record` is `TSIG` with the octets of `field` changed, and no other octet.
fn assert_only_differs(record: &[u8], field: core::ops::Range<usize>) {
    assert_eq!(record.len(), TSIG.len());
    for (at, (&mine, &base)) in record.iter().zip(TSIG).enumerate() {
        if !field.contains(&at) {
            assert_eq!(mine, base, "octet {at}");
        }
    }
    assert_ne!(&record[field.clone()], &TSIG[field]);
}

#[test]
fn a_tsig_record_with_a_ttl_is_a_fault() {
    let record = changed(TTL_AT, b"\x00\x00\x00\x01");
    assert_only_differs(&record, TTL_AT..TTL_AT + 4);
    assert_eq!(find(&message(&[], &[], &[&record])), Err(TsigFault::Ttl(1)));
    // A TTL with its top bit set, which a reader of other records takes as 0, is a fault too.
    let record = changed(TTL_AT, b"\x80\x00\x00\x00");
    assert_eq!(
        find(&message(&[], &[], &[&record])),
        Err(TsigFault::Ttl(0x8000_0000))
    );
    // The control: the same record with its TTL 0.
    assert_eq!(&TSIG[TTL_AT..TTL_AT + 4], b"\x00\x00\x00\x00");
    assert!(find(&message(&[], &[], &[TSIG])).unwrap().is_some());
}

#[test]
fn a_compressed_algorithm_name_is_a_fault() {
    // The algorithm name `hmac-sha256.example.com.` as one label and a pointer to the question.
    let compressed = b"\x03key\x07example\x03com\x00\
        \x00\xFA\x00\xFF\x00\x00\x00\x00\x00\x22\
        \x0Bhmac-sha256\xC0\x0C\
        \x00\x00\x65\x53\xF1\x00\x01\x2C\x00\x04\xDE\xAD\xBE\xEF\x12\x34\x00\x00\x00\x00";
    assert_eq!(
        find(&message(&[], &[], &[compressed])),
        Err(TsigFault::CompressedAlgorithm)
    );
    // A pointer to the root octet of the question name, the shortest that a pointer can save.
    let to_root = b"\x03key\x07example\x03com\x00\
        \x00\xFA\x00\xFF\x00\x00\x00\x00\x00\x22\
        \x0Bhmac-sha256\xC0\x18\
        \x00\x00\x65\x53\xF1\x00\x01\x2C\x00\x04\xDE\xAD\xBE\xEF\x12\x34\x00\x00\x00\x00";
    assert_eq!(
        find(&message(&[], &[], &[to_root])),
        Err(TsigFault::CompressedAlgorithm)
    );
    // The same name in full reads.
    let full = b"\x03key\x07example\x03com\x00\
        \x00\xFA\x00\xFF\x00\x00\x00\x00\x00\x2D\
        \x0Bhmac-sha256\x07example\x03com\x00\
        \x00\x00\x65\x53\xF1\x00\x01\x2C\x00\x04\xDE\xAD\xBE\xEF\x12\x34\x00\x00\x00\x00";
    let wire = message(&[], &[], &[full]);
    let found = found(&wire);
    assert!(
        found
            .record()
            .algorithm()
            .eq_exact(&name("hmac-sha256.example.com."))
    );
}

#[test]
fn data_that_does_not_fill_its_length_is_a_fault() {
    // One octet more in RDLENGTH than the fields use, and the octet in the message.
    let mut longer = changed(RDLENGTH_AT, b"\x00\x22");
    longer.push(0);
    assert_eq!(
        find(&message(&[], &[], &[&longer])),
        Err(TsigFault::Data(ProtoError::RdataLengthMismatch {
            offset: 56,
            declared: 34,
            used: 33
        }))
    );
    // A MAC Size past the end of the data.
    let past = changed(MAC_SIZE_AT, b"\x00\x05");
    assert!(matches!(
        find(&message(&[], &[], &[&past])),
        Err(TsigFault::Data(ProtoError::UnexpectedEnd { .. }))
    ));
    // An algorithm name that runs past the data.
    let name_past = changed(RDLENGTH_AT, b"\x00\x05");
    let name_past = name_past[..27 + 5].to_vec();
    assert!(matches!(
        find(&message(&[], &[], &[&name_past])),
        Err(TsigFault::Data(ProtoError::UnexpectedEnd { .. }))
    ));
    // A MAC of 5 octets with its octet and RDLENGTH reads.
    let mut five = changed(MAC_SIZE_AT, b"\x00\x05");
    five.insert(MAC_SIZE_AT + 2 + 4, 0xAA);
    five[RDLENGTH_AT..RDLENGTH_AT + 2].copy_from_slice(b"\x00\x22");
    let wire = message(&[], &[], &[&five]);
    assert_eq!(found(&wire).record().mac(), b"\xDE\xAD\xBE\xEF\xAA");
}

#[test]
fn a_key_name_as_a_pointer_reads_as_the_name_in_full() {
    let wire = message(&[], &[], &[TSIG_POINTER]);
    let found = found(&wire);
    assert!(found.record().name().eq_exact(&name("key.example.com.")));
    assert_eq!(
        found.record().name().wire(),
        b"\x03key\x07example\x03com\x00"
    );
    assert_eq!(*found.record(), record());
}

#[test]
fn a_tsig_record_with_other_data_and_an_error_reads() {
    // BADTIME (18), Other Len 6, and the time of a server, 1,700,000,256.
    let badtime = b"\x03key\x07example\x03com\x00\
        \x00\xFA\x00\xFF\x00\x00\x00\x00\x00\x27\
        \x0Bhmac-sha256\x00\
        \x00\x00\x65\x53\xF1\x00\x01\x2C\x00\x04\xDE\xAD\xBE\xEF\x12\x34\x00\x12\x00\x06\
        \x00\x00\x65\x53\xF2\x00";
    let wire = message(&[], &[], &[badtime]);
    let found = found(&wire);
    assert_eq!(found.record().error(), TsigError::BADTIME);
    assert_eq!(found.record().other_data(), b"\x00\x00\x65\x53\xF2\x00");
}

#[test]
fn a_message_longer_than_a_message_can_be_is_a_fault() {
    let mut wire = message(&[], &[], &[TSIG]);
    wire.resize(65_536, 0);
    assert_eq!(
        find(&wire),
        Err(TsigFault::Malformed(ProtoError::MessageTooLong {
            len: 65_536
        }))
    );
}

#[test]
fn without_takes_the_record_out_and_one_from_arcount() {
    let wire = message(&[A], &[], &[OPT, TSIG]);
    let found = found(&wire);
    // ARCOUNT 2 goes to 1, and the ID stays.
    let mut expected = b"\x12\x34\x01\x00\x00\x01\x00\x01\x00\x00\x00\x01".to_vec();
    expected.extend_from_slice(QUESTION);
    expected.extend_from_slice(A);
    expected.extend_from_slice(OPT);
    assert_eq!(without(&found), expected);
}

#[test]
fn without_keeps_the_header_id_of_a_forwarded_request() {
    let mut wire = message(&[], &[], &[TSIG]);
    wire[..2].copy_from_slice(b"\xBE\xEF");
    let found = found(&wire);
    assert_eq!(found.record().original_id(), 0x1234);
    assert_eq!(&without(&found)[..2], b"\xBE\xEF");
}

#[test]
fn append_writes_the_key_name_as_a_pointer_into_the_question() {
    let mut wire = message(&[], &[], &[]);
    append(&mut wire, &record()).unwrap();
    assert_eq!(wire, message(&[], &[], &[TSIG_POINTER]));
}

#[test]
fn append_matches_the_question_in_any_case() {
    let mut wire = message(&[], &[], &[]);
    let key = record();
    let mixed = Tsig::new(
        name("KEY.Example.COM."),
        name("HMAC-SHA256."),
        1_700_000_000,
        300,
        0x1234,
    )
    .unwrap()
    .with_mac(key.mac().to_vec());
    append(&mut wire, &mixed).unwrap();
    let mut expected = message(&[], &[], &[TSIG_POINTER]);
    let at = expected.len() - TSIG_POINTER.len();
    expected[at + 1..at + 4].copy_from_slice(b"KEY");
    expected[at + 17..at + 28].copy_from_slice(b"HMAC-SHA256");
    assert_eq!(wire, expected);
}

#[test]
fn append_writes_a_key_name_in_full_where_it_shares_no_name_with_the_question() {
    let mut wire = message(&[], &[], &[]);
    let other = Tsig::new(
        name("key.example.net."),
        name("hmac-sha256."),
        1_700_000_000,
        300,
        0x1234,
    )
    .unwrap()
    .with_mac(&b"\xDE\xAD\xBE\xEF"[..]);
    append(&mut wire, &other).unwrap();
    let mut record = TSIG.to_vec();
    record[13..16].copy_from_slice(b"net");
    assert_eq!(wire, message(&[], &[], &[&record]));
}

#[test]
fn append_points_at_the_longest_name_that_the_two_share() {
    // The question `www.example.com.`, and the key `key.www.example.com.`: a pointer to 12.
    let mut wire = b"\x00\x01\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x03www\x07example\x03com\x00\x00\x01\x00\x01"
        .to_vec();
    let key = Tsig::new(
        name("key.www.example.com."),
        name("hmac-sha256."),
        0,
        300,
        1,
    )
    .unwrap();
    append(&mut wire, &key).unwrap();
    assert_eq!(&wire[33..39], b"\x03key\xC0\x0C");
    // The key `key.com.`: a pointer to `com.` of the question, at 12 + 12.
    let mut wire = wire[..33].to_vec();
    wire[10..12].copy_from_slice(&[0, 0]);
    let key = Tsig::new(name("key.com."), name("hmac-sha256."), 0, 300, 1).unwrap();
    append(&mut wire, &key).unwrap();
    assert_eq!(&wire[33..39], b"\x03key\xC0\x18");
    assert!(
        find(&wire)
            .unwrap()
            .unwrap()
            .record()
            .name()
            .eq_exact(&name("key.com."))
    );
}

#[test]
fn append_writes_the_key_name_in_full_where_the_question_is_compressed_or_absent() {
    let tail = &TSIG[17..];
    // No question.
    let mut wire = b"\x12\x34\x80\x00\x00\x00\x00\x00\x00\x00\x00\x00".to_vec();
    append(&mut wire, &record()).unwrap();
    assert_eq!(&wire[12..], TSIG);
    // A question that ends in a pointer to the header: its octets are not the name.
    let mut wire =
        b"\x12\x34\x80\x00\x00\x01\x00\x00\x00\x00\x00\x00\x03com\xC0\x0B\x00\x01\x00\x01".to_vec();
    let at = wire.len();
    let other = Tsig::new(
        name("key.com."),
        name("hmac-sha256."),
        1_700_000_000,
        300,
        0x1234,
    )
    .unwrap()
    .with_mac(&b"\xDE\xAD\xBE\xEF"[..]);
    append(&mut wire, &other).unwrap();
    assert_eq!(&wire[at..at + 9], b"\x03key\x03com\x00");
    assert_eq!(&wire[at + 9..], tail);
}

#[test]
fn append_points_only_at_the_start_of_a_label_of_the_question() {
    // The question `zz\001b.`: its last three octets read `\001b\000`, the name `b.`, from inside
    // its one label. The key `key.b.` is written in full.
    let question =
        b"\x12\x34\x80\x00\x00\x01\x00\x00\x00\x00\x00\x00\x04zz\x01b\x00\x00\x01\x00\x01";
    let mut wire = question.to_vec();
    let key = Tsig::new(name("key.b."), name("hmac-sha256."), 0, 300, 1).unwrap();
    append(&mut wire, &key).unwrap();
    assert_eq!(
        &wire[question.len()..question.len() + 7],
        b"\x03key\x01b\x00"
    );
    // The control: the key `key.zz\001b.` points at the question.
    let mut wire = question.to_vec();
    let key = Tsig::new(name("key.zz\\001b."), name("hmac-sha256."), 0, 300, 1).unwrap();
    append(&mut wire, &key).unwrap();
    assert_eq!(
        &wire[question.len()..question.len() + 6],
        b"\x03key\xC0\x0C"
    );
}

#[test]
fn append_and_find_give_back_each_field() {
    let tsig = record()
        .with_error(TsigError::BADTIME)
        .with_other_data(&b"\x00\x00\x65\x53\xF2\x00"[..]);
    let mut wire = message(&[A], &[], &[OPT]);
    append(&mut wire, &tsig).unwrap();
    assert_eq!(&wire[10..12], b"\x00\x02");
    let found = found(&wire);
    assert_eq!(*found.record(), tsig);
    assert_eq!(found.offset(), message(&[A], &[], &[OPT]).len());
}

#[test]
fn append_refuses_what_does_not_fit_and_leaves_the_message() {
    let tsig = record();
    let mut short = vec![0; 11];
    assert!(matches!(
        append(&mut short, &tsig),
        Err(ProtoError::UnexpectedEnd { .. })
    ));
    assert_eq!(short, vec![0; 11]);

    let mut full = message(&[], &[], &[]);
    full[10..12].copy_from_slice(b"\xFF\xFF");
    let before = full.clone();
    assert_eq!(
        append(&mut full, &tsig),
        Err(ProtoError::SectionTooLong {
            section: Section::Additional,
            len: 65_536
        })
    );
    assert_eq!(full, before);

    let mut wire = message(&[], &[], &[]);
    let huge = tsig.clone().with_mac(vec![0; 65_535]);
    assert!(matches!(
        append(&mut wire, &huge),
        Err(ProtoError::RdataTooLong { .. })
    ));
    assert_eq!(wire, message(&[], &[], &[]));

    // The record fits 65,535 octets exactly, and one octet more does not.
    let base = message(&[], &[], &[]).len() + 6 + 10 + 13 + 16;
    let fits = tsig.clone().with_mac(vec![0; 65_535 - base]);
    let mut wire = message(&[], &[], &[]);
    append(&mut wire, &fits).unwrap();
    assert_eq!(wire.len(), 65_535);
    let over = tsig.with_mac(vec![0; 65_535 - base + 1]);
    let mut wire = message(&[], &[], &[]);
    assert_eq!(
        append(&mut wire, &over),
        Err(ProtoError::MessageTooLong { len: 65_536 })
    );
    assert_eq!(wire, message(&[], &[], &[]));
}

#[test]
fn time_signed_fits_48_bits() {
    let at = |time| Tsig::new(name("key."), name("hmac-sha256."), time, 300, 1);
    assert_eq!(
        at(0xFFFF_FFFF_FFFF).unwrap().time_signed(),
        0xFFFF_FFFF_FFFF
    );
    assert_eq!(at(0x1_0000_0000_0000), None);
    let mut wire = message(&[], &[], &[]);
    append(&mut wire, &at(0xFFFF_FFFF_FFFF).unwrap()).unwrap();
    let found = found(&wire);
    assert_eq!(found.record().time_signed(), 0xFFFF_FFFF_FFFF);
}

#[test]
fn the_tsig_errors_have_the_numbers_and_names_of_rfc_8945() {
    let named = [
        (TsigError::NOERROR, 0, "NOERROR"),
        (TsigError::BADSIG, 16, "BADSIG"),
        (TsigError::BADKEY, 17, "BADKEY"),
        (TsigError::BADTIME, 18, "BADTIME"),
        (TsigError::BADTRUNC, 22, "BADTRUNC"),
    ];
    for (error, value, text) in named {
        assert_eq!(error.value(), value);
        assert_eq!(error.to_string(), text);
    }
    assert_eq!(TsigError::new(21).to_string(), "21");
}

#[test]
fn each_fault_has_its_words() {
    let cases = [
        (
            TsigFault::Malformed(ProtoError::MessageTooLong { len: 65_536 }),
            "the message does not read: serialized message is 65536 bytes, over the 65535 byte limit",
        ),
        (
            TsigFault::Repeated,
            "the message holds more than one TSIG record",
        ),
        (
            TsigFault::Section(Section::Answer),
            "a TSIG record is in the answer section, and it belongs in the additional section",
        ),
        (
            TsigFault::NotLast,
            "the TSIG record is not the last record of the additional section",
        ),
        (
            TsigFault::Class(Class::IN),
            "the TSIG record has the class IN, and a TSIG record has the class ANY",
        ),
        (
            TsigFault::Ttl(1),
            "the TSIG record has the TTL 1, and a TSIG record has the TTL 0",
        ),
        (
            TsigFault::CompressedAlgorithm,
            "the algorithm name of the TSIG record is compressed, and it must be in full",
        ),
        (
            TsigFault::Section(Section::Authority),
            "a TSIG record is in the authority section, and it belongs in the additional section",
        ),
        (
            TsigFault::Data(ProtoError::RdataLengthMismatch {
                offset: 56,
                declared: 34,
                used: 33,
            }),
            "the data of the TSIG record does not read: RDATA at offset 56 declared 34 bytes but its \
             fields used 33",
        ),
    ];
    for (fault, text) in cases {
        assert_eq!(fault.to_string(), text);
    }
}

/// `append` grows `message` by exactly `appended_len` of it, and returns the octets it added.
fn grows_by_appended_len(message: &[u8], record: &Tsig<'_>) -> Vec<u8> {
    let expected = appended_len(message, record);
    let mut wire = message.to_vec();
    append(&mut wire, record).unwrap();
    assert_eq!(wire.len() - message.len(), expected);
    wire[message.len()..].to_vec()
}

#[test]
fn appended_len_is_what_append_adds() {
    let rest = &TSIG[17..];
    // A key name below the question: its first label and a pointer, 6 octets.
    let added = grows_by_appended_len(&message(&[], &[], &[]), &record());
    assert_eq!(added, TSIG_POINTER);
    assert_eq!(
        appended_len(&message(&[], &[], &[]), &record()),
        6 + 10 + 33
    );
    // A key name that shares no name with the question: in full, 17 octets.
    let net = Tsig::new(
        name("key.example.net."),
        name("hmac-sha256."),
        1_700_000_000,
        300,
        0x1234,
    )
    .unwrap()
    .with_mac(&b"\xDE\xAD\xBE\xEF"[..]);
    let added = grows_by_appended_len(&message(&[], &[], &[]), &net);
    assert_eq!(added.len(), 17 + 10 + 33);
    assert_eq!(&added[..17], b"\x03key\x07example\x03net\x00");
    // A key name in mixed case points at the question in its own case.
    let mixed = Tsig::new(
        name("KEY.Example.COM."),
        name("hmac-sha256."),
        1_700_000_000,
        300,
        0x1234,
    )
    .unwrap()
    .with_mac(&b"\xDE\xAD\xBE\xEF"[..]);
    let added = grows_by_appended_len(&message(&[], &[], &[]), &mixed);
    assert_eq!(&added[..6], b"\x03KEY\xC0\x0C");
    // A key name that is the question name: the pointer alone, 2 octets.
    let same = Tsig::new(
        name("example.com."),
        name("hmac-sha256."),
        1_700_000_000,
        300,
        0x1234,
    )
    .unwrap()
    .with_mac(&b"\xDE\xAD\xBE\xEF"[..]);
    let added = grows_by_appended_len(&message(&[], &[], &[]), &same);
    assert_eq!(&added[..2], b"\xC0\x0C");
    assert_eq!(&added[2..], rest);
    // No question: in full, 17 octets, as `Tsig::wire_len` counts.
    let bare = b"\x12\x34\x80\x00\x00\x00\x00\x00\x00\x00\x00\x00";
    let added = grows_by_appended_len(bare, &record());
    assert_eq!(added, TSIG);
    assert_eq!(appended_len(bare, &record()), record().wire_len());
    // The bound: never more than `wire_len`, and fewer where the name is a pointer.
    assert!(appended_len(&message(&[], &[], &[]), &record()) < record().wire_len());
}

#[test]
fn append_reads_no_question_where_the_header_counts_none() {
    // No question, and an answer whose owner `example.com.` is written in full right after the
    // header. The key `key.example.com.` is written in full: only a question serves.
    let mut wire = b"\x12\x34\x84\x00\x00\x00\x00\x01\x00\x00\x00\x00".to_vec();
    wire.extend_from_slice(
        b"\x07example\x03com\x00\x00\x01\x00\x01\x00\x00\x0E\x10\x00\x04\xC0\x00\x02\x01",
    );
    let at = wire.len();
    assert_eq!(appended_len(&wire, &record()), TSIG.len());
    append(&mut wire, &record()).unwrap();
    assert_eq!(&wire[at..], TSIG);
    // The control: the same octets counted as a question give the pointer.
    let mut asked = message(&[], &[], &[]);
    append(&mut asked, &record()).unwrap();
    assert_eq!(&asked[asked.len() - TSIG_POINTER.len()..], TSIG_POINTER);
}

#[test]
fn appended_len_counts_what_append_would_add_where_append_refuses() {
    // ARCOUNT 65,535: `append` refuses, and the count is still the octets it would add, with the
    // key name `key.example.com.` as a pointer into the question: 6 + 10 + 33.
    let mut full = message(&[], &[], &[]);
    full[10..12].copy_from_slice(b"\xFF\xFF");
    assert_eq!(appended_len(&full, &record()), 49);
    assert_eq!(
        append(&mut full, &record()),
        Err(ProtoError::SectionTooLong {
            section: Section::Additional,
            len: 65_536
        })
    );
    // A header that does not read: the key name in full, 17 + 10 + 33.
    assert_eq!(appended_len(&full[..11], &record()), 60);
    // The count reads only the header and the question: the same message with records after the
    // question gives the same count.
    assert_eq!(
        appended_len(&message(&[A], &[A], &[OPT]), &record()),
        appended_len(&message(&[], &[], &[]), &record())
    );
}
