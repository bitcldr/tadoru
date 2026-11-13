//! The tests of [`Message::parse_keeping_classes`] and of the driver of its fuzz target. Every
//! message here is written octet by octet, so a fault that the writer and the reader share does not
//! pass (11.03 task 11b).

use super::*;
use crate::Opcode;

const IN: u16 = 1;
const CH: u16 = 3;
const HS: u16 = 4;

/// The most pointers that one name follows, `limit::JUMPS` of `name.rs`.
const JUMPS: usize = 64;

/// The wire form of a name of `labels`, in full.
fn wire(labels: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::new();
    for label in labels {
        out.push(u8::try_from(label.len()).unwrap());
        out.extend_from_slice(label);
    }
    out.push(0);
    out
}

/// The name of the question of [`reply`]: mixed case, a dot, a backslash, a zero and a high octet
/// inside its labels, so a read that changes a label shows.
fn odd_name() -> Vec<u8> {
    wire(&[b"VeRsIoN", b"a.b\\c", &[0x00, 0xff], b"BiNd"])
}

/// A reply with the question [`odd_name`] CH TXT, at the offset 12, and `records` in the answer
/// section, with `extra` more records in the additional section.
fn reply(records: &[Vec<u8>], extra: &[Vec<u8>]) -> Vec<u8> {
    let mut out = vec![0x12, 0x34, 0x81, 0x80, 0, 1];
    out.extend_from_slice(&u16::try_from(records.len()).unwrap().to_be_bytes());
    out.extend_from_slice(&[0, 0]);
    out.extend_from_slice(&u16::try_from(extra.len()).unwrap().to_be_bytes());
    out.extend_from_slice(&odd_name());
    out.extend_from_slice(&[0, 16, 0, 3]);
    for record in records.iter().chain(extra) {
        out.extend_from_slice(record);
    }
    out
}

/// One record: an owner that points at the question, the type, the class, a TTL of 300 and `data`.
fn record(rtype: u16, class: u16, data: &[u8]) -> Vec<u8> {
    let mut out = vec![0xc0, 0x0c];
    out.extend_from_slice(&rtype.to_be_bytes());
    out.extend_from_slice(&class.to_be_bytes());
    out.extend_from_slice(&[0, 0, 1, 44]);
    out.extend_from_slice(&u16::try_from(data.len()).unwrap().to_be_bytes());
    out.extend_from_slice(data);
    out
}

/// The payload of the first answer of `octets`, read by the new reader, which must be opaque.
fn kept_data(octets: &[u8]) -> Vec<u8> {
    kept_data_of(octets, 0)
}

/// The payload of the answer `index` of `octets`, read by the new reader, which must be opaque.
fn kept_data_of(octets: &[u8], index: usize) -> Vec<u8> {
    let message = Message::parse_keeping_classes(octets).unwrap();
    let RData::Unknown(unknown) = &message.answers[index].rdata else {
        panic!("typed: {:?}", message.answers[index]);
    };
    unknown.data().to_vec()
}

fn holds(octets: &[u8]) {
    if let Err(failure) = message_parse_keeping_for_fuzzing(octets) {
        panic!("{failure}: {octets:02x?}");
    }
}

// The data of a class other than IN.

/// A CH TXT keeps its octets, and the record keeps its class and type.
#[test]
fn a_ch_txt_keeps_its_octets() {
    let data = [5, b'H', b'e', b'L', b'l', b'0', 0];
    let octets = reply(&[record(16, CH, &data)], &[]);
    assert_eq!(kept_data(&octets), data);
    let message = Message::parse_keeping_classes(&octets).unwrap();
    assert_eq!(message.answers[0].class, Class::CH);
    assert_eq!(message.answers[0].record_type(), RecordType::TXT);
    holds(&octets);
}

/// A CH A that holds a name and 16 bits (RFC 1035 section 3.4.1) reads, where `Message::parse`
/// refuses it. A CH A of 4 octets is opaque, not an IPv4 address. An A of class IN is an address.
#[test]
fn a_ch_a_is_not_an_address() {
    let mut chaos = wire(&[b"Host", b"CH"]);
    chaos.extend_from_slice(&[0x01, 0x02]);
    let octets = reply(&[record(1, CH, &chaos)], &[]);
    assert!(Message::parse(&octets).is_err());
    assert_eq!(kept_data(&octets), chaos);
    holds(&octets);

    let octets = reply(&[record(1, CH, &[192, 0, 2, 1])], &[]);
    assert_eq!(kept_data(&octets), [192, 0, 2, 1]);
    let octets = reply(&[record(1, IN, &[192, 0, 2, 1])], &[]);
    let message = Message::parse_keeping_classes(&octets).unwrap();
    assert_eq!(message.answers[0].rdata, RData::A([192, 0, 2, 1].into()));
}

/// Each of the eleven types of RFC 1035 that hold names, in class CH, with a pointer to the
/// question in each name: the names are written out in full, with every octet of each label, and
/// every other octet stays (reviews MP11-P-001 and MP11-P-003).
#[test]
fn each_name_of_a_type_of_rfc_1035_is_written_out_in_full() {
    let name = odd_name();
    let pointer = [0xc0, 0x0c];
    let other = wire(&[b"MaIl", b"eXaMpLe"]);
    let one = |rtype: u16| (rtype, pointer.to_vec(), name.clone());
    let mut cases = vec![
        one(2),  // NS
        one(3),  // MD
        one(4),  // MF
        one(5),  // CNAME
        one(7),  // MB
        one(8),  // MG
        one(9),  // MR
        one(12), // PTR
    ];
    // MX: a preference of two octets, then the host.
    cases.push((
        15,
        [&[0xab, 0xcd][..], &pointer].concat(),
        [&[0xab, 0xcd][..], &name].concat(),
    ));
    // MINFO: a name with a pointer, then a name in full.
    cases.push((
        14,
        [&pointer[..], &other].concat(),
        [&name[..], &other].concat(),
    ));
    // SOA: a name with a pointer, a name in full, and the 20 octets of the five numbers.
    let numbers: Vec<u8> = (1..=20).collect();
    cases.push((
        6,
        [&pointer[..], &other, &numbers].concat(),
        [&name[..], &other, &numbers].concat(),
    ));
    for (rtype, data, expected) in cases {
        let octets = reply(&[record(rtype, CH, &data)], &[]);
        assert_eq!(kept_data(&octets), expected, "type {rtype}");
        holds(&octets);
    }
}

/// The cases of the typed types of RFC 3597 section 4 and of RRSIG and DNAME, in class CH: the
/// type, a payload with a pointer to the question in each name, and the payload with the names
/// written out in full. A mixed-case name in full, the strings of NAPTR, and the octets around the
/// signer of RRSIG, `c0 0c` among them, stay as they came (reviews MP11-001 and MP11-A-001).
fn named_cases() -> Vec<(u16, Vec<u8>, Vec<u8>)> {
    let name = odd_name();
    let pointer = [0xc0, 0x0c];
    let other = wire(&[b"MaIl", b"eXaMpLe"]);
    let srv = [0x00, 0x01, 0x00, 0x02, 0x00, 0x35];
    let strings = [&[1, b'S'][..], &[7], b"SIP+D2U", &[6], b"!^.*$!"].concat();
    let naptr = [&[0x00, 0x0a, 0x00, 0x14][..], &strings].concat();
    let fields: Vec<u8> = (0x01..=0x12).collect();
    let signature = [0xc0, 0x0c, 0x41, 0xff];
    vec![
        // RP: a mailbox with a pointer, then a name in full.
        (
            17,
            [&pointer[..], &other].concat(),
            [&name[..], &other].concat(),
        ),
        // SRV: a priority, a weight and a port, then the target.
        (
            33,
            [&srv[..], &pointer].concat(),
            [&srv[..], &name].concat(),
        ),
        // NAPTR: two numbers, three strings, then the replacement.
        (
            35,
            [&naptr[..], &pointer].concat(),
            [&naptr[..], &name].concat(),
        ),
        // RRSIG: eighteen octets, the signer, then the signature.
        (
            46,
            [&fields[..], &pointer, &signature].concat(),
            [&fields[..], &name, &signature].concat(),
        ),
        // DNAME: one name.
        (39, pointer.to_vec(), name.clone()),
    ]
}

/// SRV, RP, NAPTR, RRSIG and DNAME of class CH have each name written out in full, and every other
/// octet kept. The payload is the one that the typed reader gives for the same payload in class IN,
/// written out (reviews MP11-001 and MP11-A-001).
#[test]
fn each_name_of_the_other_typed_types_is_written_out_in_full() {
    for (rtype, data, expected) in named_cases() {
        let octets = reply(&[record(rtype, CH, &data)], &[]);
        assert_eq!(kept_data(&octets), expected, "type {rtype}");
        holds(&octets);
        let in_class = reply(&[record(rtype, IN, &data)], &[]);
        let typed = Message::parse(&in_class).unwrap();
        let mut written = Vec::new();
        typed.answers[0].rdata.write(&mut written);
        assert_eq!(written, expected, "type {rtype} in class IN");
    }
}

/// A DNAME of class CH keeps the rule of the typed reader of DNAME: a payload that is not one name
/// and holds no pointer stays as it came, and one with a pointer that is not one name is refused,
/// with the error of `Message::parse` (decision of 11b, review MP11-A-001).
#[test]
fn a_dname_outside_in_keeps_the_rule_of_its_typed_reader() {
    let octets = reply(&[record(39, CH, &[5, b'a'])], &[]);
    assert_eq!(kept_data(&octets), [5, b'a']);
    holds(&octets);
    let octets = reply(&[record(39, CH, &[1, b'a', 0xc0, 0x0c, 7])], &[]);
    let kept = Message::parse_keeping_classes(&octets);
    assert_eq!(
        kept,
        Err(ProtoError::RdataLengthMismatch {
            offset: 51,
            declared: 5,
            used: 4,
        })
    );
    assert_eq!(kept, Message::parse(&octets));
}

/// HS and class 65535 keep their octets too, and so does a CH record of a type with no variant.
/// A record of class IN beside them is read by its type.
#[test]
fn other_classes_and_types_keep_their_octets() {
    let data = [0xc0, 0x0c, 0x00, 0xff];
    for class in [HS, 65535] {
        let octets = reply(&[record(2000, class, &data)], &[]);
        assert_eq!(kept_data(&octets), data, "class {class}");
        holds(&octets);
    }
    let octets = reply(
        &[record(2000, CH, &data)],
        &[record(1, IN, &[192, 0, 2, 9])],
    );
    let message = Message::parse_keeping_classes(&octets).unwrap();
    assert_eq!(
        message.additionals[0].rdata,
        RData::A([192, 0, 2, 9].into())
    );
    holds(&octets);
}

/// Each section keeps the data of a class other than IN: a CH A of a name and 16 bits, which
/// `Message::parse` refuses, and a CH NS whose name is a pointer, in the answer, the authority and
/// the additional section.
#[test]
fn each_section_keeps_the_data_of_other_classes() {
    let mut chaos = wire(&[b"Host", b"CH"]);
    chaos.extend_from_slice(&[0x01, 0x02]);
    let records = [record(1, CH, &chaos), record(2, CH, &[0xc0, 0x0c])];
    for section in 0..3 {
        let mut octets = vec![0x12, 0x34, 0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0];
        octets[6 + 2 * section + 1] = 2;
        octets.extend_from_slice(&odd_name());
        octets.extend_from_slice(&[0, 16, 0, 3]);
        for record in &records {
            octets.extend_from_slice(record);
        }
        assert!(Message::parse(&octets).is_err(), "section {section}");
        let message = Message::parse_keeping_classes(&octets).unwrap();
        let read = [&message.answers, &message.authorities, &message.additionals][section];
        let data: Vec<&[u8]> = read
            .iter()
            .map(|record| match &record.rdata {
                RData::Unknown(unknown) => unknown.data(),
                typed => panic!("section {section}: typed {typed:?}"),
            })
            .collect();
        assert_eq!(data, [&chaos[..], &odd_name()[..]], "section {section}");
        holds(&octets);
    }
}

/// A record moved into a message with other offsets holds the same payload: its names hold no
/// pointer into the message that it came from (review MP11-P-003).
#[test]
fn a_record_moved_into_another_message_keeps_its_payload() {
    let mut cases = vec![(2, vec![0xc0, 0x0c], odd_name())];
    cases.extend(named_cases());
    for (rtype, data, expected) in cases {
        let octets = reply(&[record(rtype, CH, &data)], &[]);
        let read = Message::parse_keeping_classes(&octets).unwrap();
        let mut moved = Message::query(
            7,
            Opcode::QUERY,
            crate::Question {
                name: Name::from_text("a.much.longer.name.than.before.example.").unwrap(),
                qtype: RecordType::A,
                qclass: Class::IN,
            },
        );
        moved.answers.push(read.answers[0].clone());
        let mut written = Vec::new();
        moved.write(&mut written).unwrap();
        let again = Message::parse_keeping_classes(&written).unwrap();
        assert_eq!(again.answers[0], read.answers[0], "type {rtype}");
        assert_eq!(kept_data_of(&written, 0), expected, "type {rtype}");
    }
}

// The bounds of a name (review MP11-P-001).

/// A record of `rtype` CH whose payload is `data`, then a valid CH TXT, so a read past the payload
/// reads the next record.
fn then_a_record(rtype: u16, data: &[u8]) -> Vec<u8> {
    reply(&[record(rtype, CH, data), record(16, CH, &[1, b'x'])], &[])
}

/// A label that crosses the end of the payload, and half a pointer at its end, are refused, with
/// the error that `Message::parse` gives for the same octets, though a valid record follows.
#[test]
fn a_name_cannot_read_past_its_payload() {
    for data in [&[3, b'a', b'b'][..], &[0xc0][..], &[1, b'a', 0xc0][..]] {
        let octets = then_a_record(2, data);
        let kept = Message::parse_keeping_classes(&octets);
        assert!(kept.is_err(), "{data:02x?}");
        assert_eq!(kept, Message::parse(&octets), "{data:02x?}");
        holds(&octets);
    }
}

/// A pointer to itself and one forward, the limit of jumps, and the reserved kinds of a label are
/// refused, as `Message::parse` refuses them.
#[test]
fn a_bad_pointer_or_label_is_refused() {
    // The payload of the first record starts at 12 + 23 + 4 + 12 = 51.
    let payload = 12 + odd_name().len() + 4 + 12;
    let at = u8::try_from(payload).unwrap();
    let cases: Vec<Vec<u8>> = vec![
        vec![0xc0, at],
        vec![0xc0, at + 4],
        vec![0x40, 0],
        vec![0x80, 0],
    ];
    for data in cases {
        let octets = then_a_record(2, &data);
        let kept = Message::parse_keeping_classes(&octets);
        assert!(kept.is_err(), "{data:02x?}");
        assert_eq!(kept, Message::parse(&octets), "{data:02x?}");
    }
    // A chain of pointers, each to the one before it, in the payload of a type with no layout,
    // which both readers keep as it is. A CH NS that points at the end of the chain reads where
    // the chain is as long as the limit, and is refused one jump past it.
    for (links, reads) in [(JUMPS - 1, true), (JUMPS, false)] {
        let mut chain = vec![0xc0, 0x0c];
        for step in 1..links {
            let back = u16::try_from(payload + 2 * (step - 1)).unwrap();
            chain.extend_from_slice(&(0xc000 | back).to_be_bytes());
        }
        let last = u16::try_from(payload + chain.len() - 2).unwrap();
        let octets = reply(
            &[
                record(2000, CH, &chain),
                record(2, CH, &(0xc000 | last).to_be_bytes()),
            ],
            &[],
        );
        let kept = Message::parse_keeping_classes(&octets);
        assert_eq!(kept.is_ok(), reads, "{links} links: {kept:?}");
        match kept {
            Ok(_) => assert_eq!(kept_data_of(&octets, 1), odd_name()),
            Err(_) => assert_eq!(kept, Message::parse(&octets), "{links} links"),
        }
        holds(&octets);
    }
}

/// A name of 255 octets, once written out, reads, and one of 256 is refused, as `Message::parse`
/// refuses it.
#[test]
fn a_name_written_out_holds_the_limit_of_255_octets() {
    // A name of 4 labels of 62 and one of 1: 4 * 63 + 2 + 1 = 255 with the root.
    let long = [61u8; 62];
    let full = wire(&[&long, &long, &long, &long, b"z"]);
    assert_eq!(full.len(), 255);
    let mut octets = vec![0x12, 0x34, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0];
    octets.extend_from_slice(&full);
    octets.extend_from_slice(&[0, 16, 0, 3]);
    octets.extend_from_slice(&record(2, CH, &[0xc0, 0x0c]));
    let message = Message::parse_keeping_classes(&octets).unwrap();
    let RData::Unknown(unknown) = &message.answers[0].rdata else {
        panic!("typed");
    };
    assert_eq!(unknown.data(), full);
    holds(&octets);

    // One label more in front of the pointer makes 257 octets: 2 + 255.
    let mut octets = vec![0x12, 0x34, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0];
    octets.extend_from_slice(&full);
    octets.extend_from_slice(&[0, 16, 0, 3]);
    octets.extend_from_slice(&record(2, CH, &[1, b'x', 0xc0, 0x0c]));
    let kept = Message::parse_keeping_classes(&octets);
    assert!(kept.is_err());
    assert_eq!(kept, Message::parse(&octets));
}

/// A payload that does not match its layout is refused: a name with an octet after it, an SOA
/// short of its numbers, and an MX of one octet.
#[test]
fn a_payload_out_of_its_layout_is_refused() {
    let octets = reply(&[record(2, CH, &[0xc0, 0x0c, 7])], &[]);
    assert!(matches!(
        Message::parse_keeping_classes(&octets),
        Err(ProtoError::RdataLengthMismatch { .. })
    ));
    let mut soa = vec![0xc0, 0x0c, 0];
    soa.extend_from_slice(&[9; 19]);
    let octets = reply(&[record(6, CH, &soa)], &[]);
    assert!(matches!(
        Message::parse_keeping_classes(&octets),
        Err(ProtoError::UnexpectedEnd {
            needed: 20,
            available: 19,
            ..
        })
    ));
    let octets = reply(&[record(15, CH, &[7])], &[]);
    assert!(matches!(
        Message::parse_keeping_classes(&octets),
        Err(ProtoError::UnexpectedEnd { .. })
    ));
}

// The canonical form (review MP11-P-002).

/// The canonical form of an opaque NS, MX, SOA, RP, SRV, NAPTR, RRSIG or DNAME of class CH
/// lowercases its names and keeps every other octet, the strings of NAPTR and the fields and the
/// signature of RRSIG included. The ordinary writer keeps the case. Each is the canonical form that
/// the typed writer gives for the same payload in class IN (reviews MP11-P-002 and MP11-002).
#[test]
fn the_canonical_form_lowercases_the_names_outside_in() {
    let mixed = wire(&[b"MiXeD", b"ExAmPlE"]);
    let lower = wire(&[b"mixed", b"example"]);
    let numbers: Vec<u8> = (0x41..=0x54).collect();
    let srv = [0x00, 0x01, 0x00, 0x02, 0x00, 0x35];
    let naptr = [
        &[0x00, 0x0a, 0x00, 0x14, 1, b'S', 3][..],
        b"SIP",
        &[2],
        b"Ab",
    ]
    .concat();
    let fields: Vec<u8> = (0x41..=0x52).collect();
    let signature = [0x4d, 0x69, 0x58];
    let cases = [
        (
            17,
            [&mixed[..], &mixed].concat(),
            [&lower[..], &lower].concat(),
        ),
        (33, [&srv[..], &mixed].concat(), [&srv[..], &lower].concat()),
        (
            35,
            [&naptr[..], &mixed].concat(),
            [&naptr[..], &lower].concat(),
        ),
        (
            46,
            [&fields[..], &mixed, &signature].concat(),
            [&fields[..], &lower, &signature].concat(),
        ),
        (39, mixed.clone(), lower.clone()),
        (2, mixed.clone(), lower.clone()),
        (
            15,
            [&[0x4d, 0x58][..], &mixed].concat(),
            [&[0x4d, 0x58][..], &lower].concat(),
        ),
        (
            6,
            [&mixed[..], &mixed, &numbers].concat(),
            [&lower[..], &lower, &numbers].concat(),
        ),
    ];
    for (rtype, data, canonical) in cases {
        let octets = reply(&[record(rtype, CH, &data)], &[]);
        let message = Message::parse_keeping_classes(&octets).unwrap();
        let rdata = &message.answers[0].rdata;
        let mut written = Vec::new();
        rdata.write(&mut written);
        assert_eq!(written, data, "type {rtype}: the writer keeps the case");
        let mut folded = Vec::new();
        rdata.write_canonical(&mut folded).unwrap();
        assert_eq!(folded, canonical, "type {rtype}");
        let in_class = reply(&[record(rtype, IN, &data)], &[]);
        let typed = Message::parse(&in_class).unwrap();
        let mut typed_folded = Vec::new();
        typed.answers[0]
            .rdata
            .write_canonical(&mut typed_folded)
            .unwrap();
        assert_eq!(typed_folded, canonical, "type {rtype} in class IN");
    }
}

// The rules of the message, the same as Message::parse.

/// Each error of the structure is the error of `Message::parse` for the same octets: a short
/// header, counts that the octets cannot hold, a record of a question type and an OPT record in the
/// answer section of class CH, two OPT records, an OPT whose owner is not the root, and trailing
/// octets.
#[test]
fn each_error_of_the_structure_is_that_of_message_parse() {
    let opt = |owner: &[u8]| {
        let mut out = owner.to_vec();
        out.extend_from_slice(&[0, 41, 4, 208, 0, 0, 0, 0, 0, 0]);
        out
    };
    let mut trailing = reply(&[record(16, CH, &[1, b'x'])], &[]);
    trailing.push(0);
    let mut counts = reply(&[], &[]);
    counts[7] = 200;
    let cases: Vec<Vec<u8>> = vec![
        vec![0x12, 0x34, 0x81],
        counts,
        reply(&[record(255, CH, &[])], &[]),
        reply(&[record(41, CH, &[])], &[]),
        reply(&[], &[opt(&[0]), opt(&[0])]),
        reply(&[], &[opt(&[1, b'a', 0])]),
        trailing,
    ];
    for octets in cases {
        let kept = Message::parse_keeping_classes(&octets);
        assert!(kept.is_err(), "{octets:02x?}");
        assert_eq!(kept, Message::parse(&octets), "{octets:02x?}");
        holds(&octets);
    }
}

/// `RData::parse_kept` refuses OPT and a question type itself, with the errors of
/// `RData::parse`. Through `Record::parse_keeping_classes` an OPT record never reaches it, because
/// the record refuses OPT first, so this guard holds for any other caller in the crate.
#[test]
fn the_kept_payload_refuses_opt_and_a_question_type_itself() {
    let octets = [0u8; 4];
    assert_eq!(
        RData::parse_kept(&octets, RecordType::OPT, 2..4),
        Err(ProtoError::MisplacedOptRecord { offset: 2 })
    );
    assert_eq!(
        RData::parse_kept(&octets, RecordType::ANY, 2..4),
        Err(ProtoError::QuestionOnlyRecordType {
            offset: 2,
            rtype: RecordType::ANY,
        })
    );
}

// The write (review MP11-P-004).

/// Names written out in full can grow the message past 65535 octets: each CH NS of a pointer of 2
/// octets to a name of 255 grows by 253. The message reads, and its write gives `MessageTooLong`.
#[test]
fn names_written_out_can_grow_the_message_past_its_limit() {
    let long = [61u8; 62];
    let full = wire(&[&long, &long, &long, &long, b"z"]);
    let records: Vec<Vec<u8>> = (0..400).map(|_| record(2, CH, &[0xc0, 0x0c])).collect();
    let mut octets = vec![0x12, 0x34, 0x81, 0x80, 0, 1];
    octets.extend_from_slice(&400u16.to_be_bytes());
    octets.extend_from_slice(&[0, 0, 0, 0]);
    octets.extend_from_slice(&full);
    octets.extend_from_slice(&[0, 16, 0, 3]);
    for record in &records {
        octets.extend_from_slice(record);
    }
    assert!(octets.len() < 65535);
    let message = Message::parse_keeping_classes(&octets).unwrap();
    let mut written = Vec::new();
    assert!(matches!(
        message.write(&mut written),
        Err(ProtoError::MessageTooLong { .. })
    ));
    holds(&octets);
}

/// A SIG of class CH whose signer arrived as a pointer, in a payload of 65535 octets, grows past
/// RDLENGTH once its signer is written out. The reader takes a message longer than 65535 octets, as
/// the fixture `sig-signer-name-expands-past-rdlength` of `message_parse` does. It reads, and its
/// write gives `RdataTooLong`.
#[test]
fn a_signer_written_out_can_grow_a_payload_past_rdlength() {
    let long = [61u8; 62];
    let full = wire(&[&long, &long, &long, &long, b"z"]);
    let mut octets = vec![0x12, 0x34, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0];
    octets.extend_from_slice(&full);
    octets.extend_from_slice(&[0, 16, 0, 3]);
    let mut sig = vec![0; 18];
    sig.extend_from_slice(&[0xc0, 0x0c]);
    sig.resize(65535, 0xaa);
    octets.extend_from_slice(&record(24, CH, &sig));
    let message = Message::parse_keeping_classes(&octets).unwrap();
    let mut written = Vec::new();
    assert!(matches!(
        message.write(&mut written),
        Err(ProtoError::RdataTooLong { .. })
    ));
    holds(&octets);
}

// The properties.

/// A source of drawn values.
struct Draws(u64);

impl Draws {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, bound: u64) -> u64 {
        self.next() % bound
    }

    fn chance(&mut self, one_in: u64) -> bool {
        self.below(one_in) == 0
    }
}

/// A message drawn from parts: records of the typed types and of the name types, in class IN
/// alone where `in_only`, and in IN, CH and HS otherwise, names with and without pointers, an OPT,
/// counts that do not match, and cuts.
fn drawn(draws: &mut Draws, in_only: bool) -> Vec<u8> {
    let count = draws.below(5) as usize;
    let mut records = Vec::new();
    for _ in 0..count {
        let class = match (in_only, draws.below(3)) {
            (true, _) | (false, 0) => IN,
            (false, 1) => CH,
            _ => HS,
        };
        let data: Vec<u8> = match draws.below(14) {
            0 => vec![192, 0, 2, 1],
            1 => vec![1, 2, 3],
            2 => vec![0xc0, 0x0c],
            3 => wire(&[b"Ns", b"Example"]),
            4 => [&[0, 10][..], &[0xc0, 0x0c]].concat(),
            5 => [&[0xc0, 0x0c][..], &wire(&[b"H"]), &[7; 20]].concat(),
            6 => vec![3, b'a', b'b'],
            7 => vec![5, b'h', b'e', b'l', b'l', b'o'],
            8 => vec![0xc0, 0xff],
            9 => vec![0xc0, 0x0c, 0xc0, 0x0c],
            10 => vec![0, 1, 0, 2, 0, 3, 0xc0, 0x0c],
            11 => vec![0, 1, 0, 2, 1, b'U', 0, 0, 0xc0, 0x0c],
            12 => [&[0; 18][..], &[0xc0, 0x0c, 9]].concat(),
            _ => vec![],
        };
        let rtype =
            [1, 2, 5, 6, 12, 15, 16, 14, 24, 2000, 17, 33, 35, 46, 39][draws.below(15) as usize];
        records.push(record(rtype, class, &data));
    }
    let mut extra = Vec::new();
    if draws.chance(3) {
        extra.push(vec![0, 0, 41, 4, 208, 0, 0, 0, 0, 0, 0]);
    }
    let mut octets = reply(&records, &extra);
    if draws.chance(8) {
        octets[7] = octets[7].wrapping_add(1);
    }
    if draws.chance(8) {
        let cut = draws.below(octets.len() as u64) as usize;
        octets.truncate(cut);
    }
    if draws.chance(8) {
        let at = draws.below(octets.len().max(1) as u64) as usize;
        if let Some(octet) = octets.get_mut(at) {
            *octet = draws.next() as u8;
        }
    }
    octets
}

/// Where every record that the scan reaches is of class IN, the two readers give the same result,
/// the error included, for drawn messages of every shape (review MP11-P-006). A drawn change of an
/// octet can make a class other than IN, so the scan picks the messages to compare.
#[test]
fn the_readers_agree_where_every_record_is_in() {
    let mut draws = Draws(0x9e37_79b9_7f4a_7c15);
    let (mut compared, mut read) = (0, 0);
    for _ in 0..20_000 {
        let octets = drawn(&mut draws, true);
        let all_in = scan(&octets)
            .iter()
            .all(|record| record.class == Class::IN || record.rtype == RecordType::OPT);
        if !all_in {
            continue;
        }
        let parsed = Message::parse(&octets);
        compared += 1;
        read += usize::from(parsed.is_ok());
        assert_eq!(
            Message::parse_keeping_classes(&octets),
            parsed,
            "{octets:02x?}"
        );
    }
    assert!(compared > 15_000, "{compared} compared");
    assert!(
        read > 1000 && read < compared - 1000,
        "{read} of {compared} read"
    );
}

/// The checks of the fuzz target hold for drawn messages of every class.
#[test]
fn the_checks_of_the_target_hold_for_drawn_messages() {
    let mut draws = Draws(0x2545_f491_4f6c_dd1d);
    let mut kept = 0;
    for _ in 0..20_000 {
        let octets = drawn(&mut draws, false);
        kept += usize::from(Message::parse_keeping_classes(&octets).is_ok());
        holds(&octets);
    }
    assert!(kept > 1000, "{kept} read");
}

// The seeds and the replay (review MP11-P-005).

/// The seeds of the target: each layout outside IN, the expansions of the write, the errors of the
/// structure, and records of class IN beside the others.
fn seeds() -> Vec<(&'static str, Vec<u8>)> {
    let pointer = [0xc0, 0x0c];
    let mut out: Vec<(&'static str, Vec<u8>)> = vec![
        (
            "ch-txt",
            reply(&[record(16, CH, &[5, b'H', b'e', b'L', b'l', b'0'])], &[]),
        ),
        ("ch-a-name", {
            let mut data = wire(&[b"Host", b"CH"]);
            data.extend_from_slice(&[1, 2]);
            reply(&[record(1, CH, &data)], &[])
        }),
        ("ch-a-four", reply(&[record(1, CH, &[192, 0, 2, 1])], &[])),
        (
            "hs-unknown",
            reply(&[record(2000, HS, &[0xc0, 0x0c, 0, 0xff])], &[]),
        ),
        (
            "in-beside-ch",
            reply(
                &[record(2, CH, &pointer)],
                &[record(1, IN, &[192, 0, 2, 9])],
            ),
        ),
        ("ch-ns-past-payload", then_a_record(2, &[3, b'a', b'b'])),
        ("ch-ns-half-pointer", then_a_record(2, &[0xc0])),
        (
            "ch-ns-trailing",
            reply(&[record(2, CH, &[0xc0, 0x0c, 7])], &[]),
        ),
    ];
    for (name, rtype) in [
        ("ch-ns", 2u16),
        ("ch-md", 3),
        ("ch-mf", 4),
        ("ch-cname", 5),
        ("ch-mb", 7),
        ("ch-mg", 8),
        ("ch-mr", 9),
        ("ch-ptr", 12),
    ] {
        out.push((name, reply(&[record(rtype, CH, &pointer)], &[])));
    }
    out.push((
        "ch-mx",
        reply(&[record(15, CH, &[0xab, 0xcd, 0xc0, 0x0c])], &[]),
    ));
    out.push((
        "ch-minfo",
        reply(&[record(14, CH, &[0xc0, 0x0c, 0xc0, 0x0c])], &[]),
    ));
    out.push((
        "ch-soa",
        reply(
            &[record(6, CH, &[&pointer[..], &pointer, &[7; 20]].concat())],
            &[],
        ),
    ));
    for (name, rtype, data) in [
        ("ch-afsdb", 18u16, vec![0, 1, 0xc0, 0x0c]),
        ("ch-rt", 21, vec![0, 1, 0xc0, 0x0c]),
        ("ch-kx", 36, vec![0, 1, 0xc0, 0x0c]),
        ("ch-px", 26, vec![0, 1, 0xc0, 0x0c, 0xc0, 0x0c]),
        ("ch-nxt", 30, vec![0xc0, 0x0c, 0x40]),
        ("ch-sig", 24, [&[0; 18][..], &[0xc0, 0x0c, 9, 9]].concat()),
        ("ch-dname-opaque", 39, vec![5, b'a']),
        ("ch-dname-refused", 39, vec![1, b'a', 0xc0, 0x0c, 7]),
    ] {
        out.push((name, reply(&[record(rtype, CH, &data)], &[])));
    }
    for ((rtype, data, _), name) in named_cases()
        .into_iter()
        .zip(["ch-rp", "ch-srv", "ch-naptr", "ch-rrsig", "ch-dname"])
    {
        out.push((name, reply(&[record(rtype, CH, &data)], &[])));
    }
    out.push(("ch-any", reply(&[record(255, CH, &[])], &[])));
    out
}

/// The seeds of the target, which the encoder writes:
/// `TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p dns-proto seeds`.
#[test]
fn seeds_for_the_message_parse_keeping_target() {
    let dir =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fuzz/seeds/message_parse_keeping");
    if std::env::var_os("TADORU_WRITE_FUZZ_SEEDS").is_some() {
        std::fs::create_dir_all(&dir).unwrap();
        for (name, octets) in seeds() {
            std::fs::write(dir.join(name), octets).unwrap();
        }
    }
    for (name, octets) in seeds() {
        let on_disk = std::fs::read(dir.join(name)).unwrap_or_default();
        assert!(
            on_disk == octets,
            "the seed {name} is stale: TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p dns-proto seeds"
        );
    }
}

/// The checks of the target hold for every seed, and every input of its regressions, where it has
/// any: the replay of `tests/regressions.rs` for this target, which is private to the crate.
#[test]
fn the_target_holds_for_its_seeds_and_regressions() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fuzz");
    let mut replayed = 0;
    for dir in [
        "seeds/message_parse_keeping",
        "regressions/message_parse_keeping",
    ] {
        let Ok(entries) = std::fs::read_dir(root.join(dir)) else {
            continue;
        };
        for entry in entries {
            let path = entry.unwrap().path();
            holds(&std::fs::read(&path).unwrap());
            replayed += 1;
        }
    }
    assert!(replayed >= seeds().len(), "{replayed} replayed");
}

/// Each seed reads or gives its exact error, so no seed is skipped by a refusal that the test did
/// not name. The payload of the first record of each seed starts at 51.
#[test]
fn each_seed_reads_or_gives_its_error() {
    for (name, octets) in seeds() {
        let expected = match name {
            "ch-ns-past-payload" => Err(ProtoError::UnexpectedEnd {
                offset: 51,
                needed: 4,
                available: 3,
            }),
            "ch-ns-half-pointer" => Err(ProtoError::UnexpectedEnd {
                offset: 51,
                needed: 2,
                available: 1,
            }),
            "ch-ns-trailing" => Err(ProtoError::RdataLengthMismatch {
                offset: 51,
                declared: 3,
                used: 2,
            }),
            "ch-dname-refused" => Err(ProtoError::RdataLengthMismatch {
                offset: 51,
                declared: 5,
                used: 4,
            }),
            "ch-any" => Err(ProtoError::QuestionOnlyRecordType {
                offset: 51,
                rtype: RecordType::ANY,
            }),
            _ => Ok(()),
        };
        let kept = Message::parse_keeping_classes(&octets).map(|_| ());
        assert_eq!(kept, expected, "{name}");
    }
}
