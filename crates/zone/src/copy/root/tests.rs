//! The tests of [`RootRecords`]: each refusal of [`RootRecords::whole`] first, each beside a signed
//! root that loads. Then the identity of a record, the strict apply and its rule after it, the
//! copy file of a signed root and its read back, the built-in list of sources, and the seeds of the
//! fuzz target `root_records`.

use std::net::SocketAddr;
use std::time::{Duration, SystemTime};

use dns_proto::transfer::Difference;
use dns_proto::{Class, RData, Record, RecordType, Serial};

use super::super::{Copy, CopyMark, CopyReadError, ROOT_SOURCES};
use super::*;
use crate::{MAX_NAMES, MAX_RECORDS, Problem, master};

fn name(text: &str) -> Name<'static> {
    Name::from_text(text).unwrap()
}

fn id() -> ZoneId {
    ZoneId::new("root").unwrap()
}

fn name_wire(text: &str) -> Vec<u8> {
    let mut bytes = Vec::new();
    name(text).write(&mut bytes);
    bytes
}

/// One record from its wire form, as the reader of a transfer reads it: the owner, the type, the
/// class, the lifetime field as the wire carries it, and the data.
fn wire(owner: &str, rtype: u16, class: Class, ttl: u32, data: &[u8]) -> Record<'static> {
    let mut bytes = name_wire(owner);
    bytes.extend_from_slice(&rtype.to_be_bytes());
    bytes.extend_from_slice(&class.value().to_be_bytes());
    bytes.extend_from_slice(&ttl.to_be_bytes());
    bytes.extend_from_slice(&u16::try_from(data.len()).unwrap().to_be_bytes());
    bytes.extend_from_slice(data);
    Record::parse(&bytes, 0).unwrap().0.into_owned()
}

fn record(owner: &str, rtype: u16, ttl: u32, data: &[u8]) -> Record<'static> {
    wire(owner, rtype, Class::IN, ttl, data)
}

/// The data of the SOA of the root at `serial`.
fn soa_data(serial: u32) -> Vec<u8> {
    let mut data = name_wire("a.root-servers.net.");
    data.extend(name_wire("nstld.verisign-grs.com."));
    for field in [serial, 1800, 900, 604_800, 86_400] {
        data.extend_from_slice(&field.to_be_bytes());
    }
    data
}

/// The data of an RRSIG over the SOA of the root: algorithm 8, no label, the lifetime 86400, the
/// expiration 0x6a000000, the inception 0x69000000, the key tag 12345, the root as the signer,
/// and a signature of four octets.
const RRSIG_SOA: [u8; 23] = [
    0, 6, 8, 0, 0, 1, 0x51, 0x80, 0x6a, 0, 0, 0, 0x69, 0, 0, 0, 0x30, 0x39, 0, 0xab, 0xab, 0xab,
    0xab,
];

/// The data of an NSEC record: the next owner `next`, then the type bitmap `bitmap`.
fn nsec_data(next: &str, bitmap: &[u8]) -> Vec<u8> {
    [name_wire(next), bitmap.to_vec()].concat()
}

/// The data of an RRSIG over the DS set of `com.`, of one label.
fn rrsig_ds() -> Vec<u8> {
    let mut data = vec![
        0, 43, 8, 1, 0, 1, 0x51, 0x80, 0x6a, 0, 0, 0, 0x69, 0, 0, 0, 0x30, 0x39,
    ];
    data.push(0);
    data.extend_from_slice(&[0xcd; 8]);
    data
}

/// A small signed root: the apex with its SOA, its NS, its key, the signature over its SOA, its
/// NSEC and its ZONEMD, and the TLD `com.` with its NS set, its DS set, its NSEC, the signature
/// over its DS set, and the address of its server.
fn signed_root() -> Vec<Record<'static>> {
    let mut dnskey = vec![1, 1, 3, 8, 3, 1, 0, 1];
    dnskey.extend_from_slice(&[0x5a; 32]);
    let mut ds = vec![0x4d, 0x06, 13, 2];
    ds.extend_from_slice(&[0x77; 32]);
    let mut zonemd = 2_026_113_000_u32.to_be_bytes().to_vec();
    zonemd.extend_from_slice(&[1, 1]);
    zonemd.extend_from_slice(&[0x3c; 48]);
    vec![
        record(".", 6, 86_400, &soa_data(2_026_113_000)),
        record(".", 2, 518_400, &name_wire("a.root-servers.net.")),
        record(".", 48, 172_800, &dnskey),
        record(".", 46, 86_400, &RRSIG_SOA),
        // NS, SOA, RRSIG, NSEC and DNSKEY. The next owner is in upper case, as a source can send
        // it, so a read back that lost the case fails.
        record(
            ".",
            47,
            86_400,
            &nsec_data("COM.", &[0, 7, 0x22, 0, 0, 0, 0, 0x03, 0x80]),
        ),
        record(".", 63, 86_400, &zonemd),
        record("com.", 2, 172_800, &name_wire("ns.com.")),
        record("com.", 43, 86_400, &ds),
        // NS, DS, RRSIG and NSEC.
        record(
            "com.",
            47,
            86_400,
            &nsec_data(".", &[0, 6, 0x20, 0, 0, 0, 0, 0x13]),
        ),
        record("com.", 46, 86_400, &rrsig_ds()),
        record("ns.com.", 1, 172_800, &[192, 0, 2, 53]),
    ]
}

fn with(extra: Vec<Record<'static>>) -> Result<RootRecords, CopyError> {
    RootRecords::whole(id(), [signed_root(), extra].concat())
}

/// The exact wire forms of `records`, sorted.
fn exact<'r>(records: impl Iterator<Item = &'r Record<'static>>) -> Vec<Vec<u8>> {
    let mut forms: Vec<Vec<u8>> = records
        .map(|record| {
            let mut out = Vec::new();
            record.write(&mut out).unwrap();
            out
        })
        .collect();
    forms.sort_unstable();
    forms
}

/// A record of class CH, or of a type that holds no data of a zone, refuses the copy and is named.
/// The control is the signed root, which loads.
#[test]
fn a_record_of_another_class_or_of_no_data_is_refused() {
    assert!(with(Vec::new()).is_ok());
    let address = [192, 0, 2, 1];
    assert_eq!(
        with(vec![wire("ns.com.", 1, Class::CH, 60, &address)]),
        Err(CopyError::Class {
            id: id(),
            name: name("ns.com."),
            rtype: RecordType::A,
            class: Class::CH,
        })
    );
    for rtype in [0, 128, 200] {
        assert_eq!(
            with(vec![record("com.", rtype, 60, &address)]),
            Err(CopyError::NotData {
                id: id(),
                name: name("com."),
                rtype: RecordType::new(rtype),
            }),
            "type {rtype}"
        );
    }
}

/// No record is ever an OPT record: the reader of the wire refuses one, and so does the reader of
/// a copy file, beside the same line of an A record, which reads.
#[test]
fn an_opt_record_reaches_no_copy_of_the_root() {
    let mut bytes = name_wire("com.");
    bytes.extend_from_slice(&[0, 41, 0, 1, 0, 0, 0, 60, 0, 0]);
    assert!(Record::parse(&bytes, 0).is_err());

    let text = text_of_signed_root();
    let line = |rtype: &str| format!("{text}com. 60 IN {rtype} \\# 4 C0000201\n");
    assert!(RootRecords::read(id(), &line("A")).is_ok());
    match RootRecords::read(id(), &line("TYPE41")) {
        Err(CopyReadError::Line(ZoneError::Line { problem, .. })) => assert_eq!(
            problem,
            Problem::NotRecordData {
                rtype: RecordType::OPT
            }
        ),
        other => panic!("an OPT line read as {other:?}"),
    }
}

/// NSEC3 and NSEC3PARAM refuse a copy of the root with the reason of their own, the first in
/// canonical order. The NSEC records of the control stay.
#[test]
fn nsec3_and_nsec3param_are_refused_for_their_own_reason() {
    let mut nsec3 = vec![1, 0, 0, 0, 0, 20];
    nsec3.extend_from_slice(&[0x11; 20]);
    nsec3.extend_from_slice(&[0, 1, 0x40]);
    let hashed = record("com.", 50, 86_400, &nsec3);
    let param = record(".", 51, 0, &[1, 0, 0, 0, 0]);
    assert_eq!(
        with(vec![hashed.clone()]),
        Err(CopyError::RootNsec3 {
            id: id(),
            name: name("com."),
            rtype: RecordType::NSEC3,
        })
    );
    assert_eq!(
        with(vec![hashed, param]),
        Err(CopyError::RootNsec3 {
            id: id(),
            name: Name::root(),
            rtype: RecordType::NSEC3PARAM,
        })
    );
    let loaded = with(Vec::new()).unwrap();
    assert_eq!(
        loaded
            .received()
            .filter(|record| record.record_type() == RecordType::NSEC)
            .count(),
        2
    );
}

/// A copy of the root with no SOA, two at the root, or one below it is refused. The control is the
/// signed root with its one SOA.
#[test]
fn a_copy_with_no_soa_two_or_one_below_the_root_is_refused() {
    let no_soa: Vec<Record<'static>> = signed_root()
        .into_iter()
        .filter(|record| record.record_type() != RecordType::SOA)
        .collect();
    assert_eq!(
        RootRecords::whole(id(), no_soa),
        Err(CopyError::Zone(ZoneError::NoSoa {
            id: id(),
            apex: Name::root(),
        }))
    );
    assert_eq!(
        with(vec![record(".", 6, 86_400, &soa_data(7))]),
        Err(CopyError::Zone(ZoneError::TwoSoa { id: id(), found: 2 }))
    );
    assert_eq!(
        with(vec![record("com.", 6, 86_400, &soa_data(7))]),
        Err(CopyError::Zone(ZoneError::SoaPlace {
            id: id(),
            apex: Name::root(),
            name: name("com."),
        }))
    );
    assert_eq!(
        with(Vec::new()).unwrap().serial(),
        Serial::new(2_026_113_000)
    );
}

/// One record more than [`MAX_RECORDS`] refuses the copy. The control is the same records with one
/// of them twice, which is one record, so the copy holds the bound and loads.
#[test]
fn the_bound_of_records() {
    let root = signed_root();
    let room = MAX_RECORDS - root.len();
    let addresses: Vec<Record<'static>> = (0..=room)
        .map(|at| {
            let [_, a, b, c] = u32::try_from(at).unwrap().to_be_bytes();
            record("ns.com.", 1, 60, &[10, a, b, c])
        })
        .collect();
    assert_eq!(
        RootRecords::whole(id(), [root.clone(), addresses.clone()].concat()),
        Err(CopyError::Zone(ZoneError::TooManyRecords {
            id: id(),
            records: MAX_RECORDS + 1,
            limit: MAX_RECORDS,
        }))
    );
    let mut twice = addresses;
    let last = twice.len() - 1;
    twice[last] = twice[0].clone();
    let loaded = RootRecords::whole(id(), [root, twice].concat()).unwrap();
    assert_eq!(loaded.received().count(), MAX_RECORDS);
}

/// One name more than [`MAX_NAMES`] refuses the copy, the names above an owner that hold no
/// record counted. The control names [`MAX_NAMES`] exactly, and loads.
#[test]
fn the_bound_of_names() {
    // An owner `depth` labels below a TLD of its own names `depth + 1` names of its own.
    let deep = |tld: usize, depth: usize| {
        let owner = format!("{}t{tld}.", "x.".repeat(depth));
        record(&owner, 1, 60, &[192, 0, 2, 1])
    };
    // The signed root names three: the root, com. and ns.com.
    let full = (MAX_NAMES - 3) / 100;
    let rest = MAX_NAMES - 3 - 100 * full;
    let names = |last: usize| -> Vec<Record<'static>> {
        let mut owners: Vec<Record<'static>> = (0..full).map(|tld| deep(tld, 99)).collect();
        owners.push(deep(full, last - 1));
        owners
    };
    assert_eq!(
        with(names(rest + 1)),
        Err(CopyError::Zone(ZoneError::TooManyNames {
            id: id(),
            names: MAX_NAMES + 1,
            limit: MAX_NAMES,
        }))
    );
    assert!(with(names(rest)).is_ok());
}

/// A signed root loads with every record as the source sent it, the records of its signer kept as
/// the variants of their types, and the serial of its SOA.
#[test]
fn a_signed_root_loads_with_the_records_of_its_signer() {
    let records = signed_root();
    let loaded = RootRecords::whole(id(), records.clone()).unwrap();
    assert_eq!(exact(loaded.received()), exact(records.iter()));
    let of = |rtype: RecordType| {
        loaded
            .received()
            .filter(|record| record.record_type() == rtype)
            .map(|record| &record.rdata)
            .collect::<Vec<_>>()
    };
    assert!(matches!(
        of(RecordType::RRSIG)[..],
        [RData::Rrsig(_), RData::Rrsig(_)]
    ));
    assert!(matches!(
        of(RecordType::NSEC)[..],
        [RData::Nsec(_), RData::Nsec(_)]
    ));
    assert!(matches!(of(RecordType::DNSKEY)[..], [RData::Dnskey(_)]));
    assert_eq!(loaded.serial(), Serial::new(2_026_113_000));
}

/// A record twice is held once, in the case of its first copy and at the lowest lifetime of its
/// copies, and a lifetime with the top bit set reads as 0.
#[test]
fn a_record_is_held_once_by_its_identity() {
    let first = record("com.", 2, 172_800, &name_wire("ns.com."));
    let again = record("COM.", 2, 60, &name_wire("NS.COM."));
    let top = record("ns.com.", 1, 0x8000_0001, &[192, 0, 2, 54]);
    let loaded = with(vec![again, top]).unwrap();
    let ns: Vec<_> = loaded
        .received()
        .filter(|record| record.record_type() == RecordType::NS && !record.name.is_root())
        .collect();
    assert_eq!(ns.len(), 1);
    assert_eq!(ns[0].name.to_string(), first.name.to_string());
    assert_eq!(ns[0].ttl.seconds(), 60);
    let top = loaded
        .received()
        .find(|record| record.rdata == RData::A([192, 0, 2, 54].into()))
        .unwrap();
    assert_eq!(top.ttl.seconds(), 0);
}

fn soa(serial: u32) -> Record<'static> {
    record(".", 6, 86_400, &soa_data(serial))
}

fn difference(
    from: u32,
    to: u32,
    deleted: Vec<Record<'static>>,
    added: Vec<Record<'static>>,
) -> Difference {
    Difference::new(soa(from), soa(to), deleted, added).unwrap()
}

/// An apply that adds a TLD gives the copy that a whole transfer of the same records gives.
#[test]
fn an_apply_gives_the_copy_of_a_whole_transfer() {
    let copy = with(Vec::new()).unwrap();
    let org = record("org.", 2, 172_800, &name_wire("ns.org."));
    let glue = record("ns.org.", 1, 172_800, &[192, 0, 2, 99]);
    let applied = copy
        .apply([&difference(
            2_026_113_000,
            2_026_113_001,
            Vec::new(),
            vec![org.clone(), glue.clone()],
        )])
        .unwrap();
    let mut expected: Vec<Record<'static>> = signed_root()
        .into_iter()
        .filter(|record| record.record_type() != RecordType::SOA)
        .collect();
    expected.extend([soa(2_026_113_001), org, glue]);
    assert_eq!(applied, RootRecords::whole(id(), expected).unwrap());
    assert_eq!(applied.serial(), Serial::new(2_026_113_001));
}

/// An apply that adds NSEC3 meets the rule of a whole copy, and is refused for its reason. Its
/// control adds an NSEC, which a copy of the root keeps.
#[test]
fn an_apply_meets_the_rules_of_a_whole_copy() {
    let copy = with(Vec::new()).unwrap();
    let mut nsec3 = vec![1, 0, 0, 0, 0, 20];
    nsec3.extend_from_slice(&[0x11; 20]);
    nsec3.extend_from_slice(&[0, 1, 0x40]);
    let adding = |added: Record<'static>| {
        copy.apply([&difference(
            2_026_113_000,
            2_026_113_001,
            Vec::new(),
            vec![added],
        )])
    };
    assert_eq!(
        adding(record("com.", 50, 86_400, &nsec3)),
        Err(CopyApplyError::Refused(CopyError::RootNsec3 {
            id: id(),
            name: name("com."),
            rtype: RecordType::NSEC3,
        }))
    );
    let nsec = record("ns.com.", 47, 86_400, &nsec_data(".", &[0, 1, 0x40]));
    let applied = adding(nsec.clone()).unwrap();
    assert!(applied.received().any(|record| *record == nsec));
}

/// A fault of the strict apply refuses the differences, and the copy stays as it was: a first
/// serial that is not the copy, and a deletion of a record that the copy does not hold.
#[test]
fn a_fault_of_the_apply_refuses_the_differences() {
    let copy = with(Vec::new()).unwrap();
    let before = copy.clone();
    assert_eq!(
        copy.apply([&difference(5, 6, Vec::new(), Vec::new())]),
        Err(CopyApplyError::Start {
            serial: Serial::new(2_026_113_000),
            starts: Serial::new(5),
        })
    );
    let absent = record("org.", 2, 60, &name_wire("ns.org."));
    assert_eq!(
        copy.apply([&difference(
            2_026_113_000,
            2_026_113_001,
            vec![absent.clone()],
            Vec::new(),
        )]),
        Err(CopyApplyError::Missing {
            at: 0,
            record: Box::new(absent),
        })
    );
    assert_eq!(copy, before);
}

/// The words of the refusal that is new with the copy of the root, held by a literal.
#[test]
fn the_words_of_a_root_with_nsec3() {
    let refusal = CopyError::RootNsec3 {
        id: id(),
        name: name("com."),
        rtype: RecordType::NSEC3,
    };
    assert_eq!(
        refusal.to_string(),
        "zone root: the copy of the root holds a NSEC3 record at com., and a copy of the root \
         proves a denial with NSEC alone"
    );
}

fn from() -> SocketAddr {
    "192.0.32.132:53".parse().unwrap()
}

/// 2026-11-30T10:00:00Z.
fn transferred() -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_secs(1_796_032_800)
}

/// 2026-12-07T10:00:00Z.
fn expires() -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_secs(1_796_637_600)
}

/// The mark of a copy of the root that a verification by SHA-384 loaded.
const MARK: CopyMark = CopyMark::Verified {
    scheme: crate::zonemd::Scheme::Simple,
    algorithm: crate::zonemd::HashAlgorithm::Sha384,
};

fn text_of_signed_root() -> String {
    with(Vec::new())
        .unwrap()
        .to_text(from(), transferred(), expires(), MARK)
}

/// The copy file of a signed root holds each record of its signer in the generic form, and reads
/// back as the same copy, each of those records as the variant of its type. The copy that reads
/// back writes the same text, octet for octet.
#[test]
fn a_copy_file_of_a_signed_root_reads_back_byte_for_byte() {
    let copy = with(Vec::new()).unwrap();
    let text = copy.to_text(from(), transferred(), expires(), MARK);
    assert!(text.starts_with(
        ";tadoru secondary copy, form 2\n;serial=2026113000\n;from=192.0.32.132:53\n\
         ;transferred=2026-11-30T10:00:00Z\n;expires=2026-12-07T10:00:00Z\n\
         ;zonemd=verified 1 1\n"
    ));
    let line = ". 86400 IN RRSIG \\# 23 00060800000151806A00000069000000303900ABABABAB\n";
    assert!(text.contains(line), "{text}");
    for (word, count) in [
        (" IN RRSIG \\# ", 2),
        (" IN NSEC \\# ", 2),
        (" IN DNSKEY \\# ", 1),
    ] {
        assert_eq!(text.matches(word).count(), count, "{word}");
    }
    let (header, back) = RootRecords::read(id(), &text).unwrap();
    assert_eq!(header.serial(), Serial::new(2_026_113_000));
    assert_eq!(header.mark(), Some(MARK));
    assert_eq!(back, copy);
    assert_eq!(exact(back.received()), exact(copy.received()));
    assert!(back.received().all(|record| match record.record_type() {
        RecordType::RRSIG => matches!(record.rdata, RData::Rrsig(_)),
        RecordType::NSEC => matches!(record.rdata, RData::Nsec(_)),
        RecordType::DNSKEY => matches!(record.rdata, RData::Dnskey(_)),
        _ => true,
    }));
    assert_eq!(back.to_text(from(), transferred(), expires(), MARK), text);
}

/// A copy of the root writes each mark, reads it back, and refuses a mark that does not read, as a
/// copy of a secondary does. A text of form 1 of the root reads with no mark.
#[test]
fn a_copy_of_the_root_holds_its_mark() {
    let copy = with(Vec::new()).unwrap();
    for mark in [MARK, CopyMark::Absent, CopyMark::Unsupported, CopyMark::Off] {
        let text = copy.to_text(from(), transferred(), expires(), mark);
        let (header, back) = RootRecords::read(id(), &text).unwrap();
        assert_eq!((header.mark(), &back), (Some(mark), &copy), "{mark}");
    }
    let text = text_of_signed_root();
    let bad = text.replacen(";zonemd=verified 1 1\n", ";zonemd=verified 1 9\n", 1);
    assert_ne!(bad, text);
    assert_eq!(
        RootRecords::read(id(), &bad),
        Err(CopyReadError::Header(
            super::super::CopyHeaderError::Field {
                line: 6,
                field: super::super::CopyField::Zonemd,
            }
        ))
    );
    let older = text
        .replacen("form 2\n", "form 1\n", 1)
        .replacen(";zonemd=verified 1 1\n", "", 1);
    let (header, back) = RootRecords::read(id(), &older).unwrap();
    assert_eq!((header.mark(), back), (None, copy));
}

/// The reader of a copy takes the types that a signer makes in the generic form, and a zone file
/// refuses the same line. The reader of a copy still refuses the text form of such a type. The copy of
/// the root refuses the NSEC3 and the NSEC3PARAM record that it read, and `Copy::read` each of them.
#[test]
fn the_reader_of_a_copy_takes_a_signer_type_that_a_zone_file_refuses() {
    let line = ". 86400 IN RRSIG \\# 23 00060800000151806A00000069000000303900ABABABAB\n";
    let text = text_of_signed_root();
    let zone_file = format!(
        "$TTL 300\n@ IN SOA a.root-servers.net. nstld.verisign-grs.com. 1 1800 900 604800 86400\n\
         @ IN NS a.root-servers.net.\n{line}"
    );
    match master::read(&zone_file, &Name::root()) {
        Err(refused) => assert_eq!(
            refused.problem,
            Problem::SignedType {
                rtype: RecordType::RRSIG
            }
        ),
        Ok(_) => panic!("a zone file read an RRSIG"),
    }
    let without: String = text.lines().filter(|held| *held != line.trim_end()).fold(
        String::new(),
        |mut kept, held| {
            kept.push_str(held);
            kept.push('\n');
            kept
        },
    );
    assert_ne!(without, text);
    let (_, back) = RootRecords::read(id(), &format!("{without}{line}")).unwrap();
    assert_eq!(back, with(Vec::new()).unwrap());

    let refused = |added: &str| match RootRecords::read(id(), &format!("{text}{added}")) {
        Err(CopyReadError::Line(ZoneError::Line { problem, .. })) => problem,
        other => panic!("{added} read as {other:?}"),
    };
    // The generic form reads, and the rule of the root then refuses the record.
    for (rtype, data) in [
        (
            RecordType::NSEC3,
            "\\# 26 010000000014 0101010101010101010101010101010101010101",
        ),
        (RecordType::NSEC3PARAM, "\\# 5 0100000000"),
    ] {
        let read = RootRecords::read(id(), &format!("{text}com. 60 IN {rtype} {data}\n"));
        assert_eq!(
            read,
            Err(CopyReadError::Refused(CopyError::RootNsec3 {
                id: id(),
                name: name("com"),
                rtype,
            }))
        );
    }
    assert_eq!(
        refused("com. 60 IN NSEC ns.com. A\n"),
        Problem::SignedType {
            rtype: RecordType::NSEC
        }
    );

    let secondary = ";tadoru secondary copy, form 1\n;serial=1\n;from=10.0.0.53:53\n\
         ;transferred=2026-11-29T10:00:00Z\n;expires=2026-12-06T10:00:00Z\n\
         home.arpa. 300 IN SOA ns.home.arpa. admin.home.arpa. 1 3600 600 604800 300\n\
         home.arpa. 300 IN NS ns.home.arpa.\nns.home.arpa. 300 IN A 192.0.2.1\n\
         home.arpa. 300 IN RRSIG \\# 23 00060800000151806A00000069000000303900ABABABAB\n";
    assert_eq!(
        Copy::read(
            ZoneId::new("home-arpa").unwrap(),
            name("home.arpa"),
            secondary
        ),
        Err(CopyReadError::Refused(CopyError::Signed {
            id: ZoneId::new("home-arpa").unwrap(),
            name: name("home.arpa"),
            rtype: RecordType::RRSIG,
        }))
    );
}

/// The built-in sources are the eight of RFC 8806 Appendix A, each at one IPv4 and one IPv6
/// address at port 53, with no address twice, written here from Appendix B by hand, with B root
/// at its addresses of today.
#[test]
fn the_built_in_sources_of_a_copy_of_the_root() {
    let expected = [
        "170.247.170.2:53",
        "[2801:1b8:10::b]:53",
        "192.33.4.12:53",
        "[2001:500:2::c]:53",
        "199.7.91.13:53",
        "[2001:500:2d::d]:53",
        "192.5.5.241:53",
        "[2001:500:2f::f]:53",
        "192.112.36.4:53",
        "[2001:500:12::d0d]:53",
        "193.0.14.129:53",
        "[2001:7fd::1]:53",
        "192.0.47.132:53",
        "[2620:0:2830:202::132]:53",
        "192.0.32.132:53",
        "[2620:0:2d0:202::132]:53",
    ];
    let written: Vec<String> = ROOT_SOURCES.iter().map(ToString::to_string).collect();
    assert_eq!(written, expected);
    assert_eq!(
        ROOT_SOURCES
            .iter()
            .filter(|source| source.is_ipv4())
            .count(),
        8
    );
    assert_eq!(
        ROOT_SOURCES
            .iter()
            .filter(|source| source.is_ipv6())
            .count(),
        8
    );
    let mut distinct: Vec<_> = ROOT_SOURCES.iter().map(SocketAddr::ip).collect();
    distinct.sort();
    distinct.dedup();
    assert_eq!(distinct.len(), 16, "no address twice");
    assert!(ROOT_SOURCES.iter().all(|source| source.port() == 53));
}

/// The seeds of the fuzz target `root_records`, in the bytes that it reads: a count of drawn
/// records and each, then the differences, each a byte of its older SOA, its steps, and its
/// deleted and added records. The signed root alone, a record of class CH, an NSEC3, an SOA twice
/// and one below the root, a new TLD added, a first serial elsewhere, a deletion and an addition
/// that are faults, a change of a lifetime and of the case, records of a signer added, and an
/// NSEC3 added. Written by `TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p zone seeds`, and held to that
/// writer here.
#[test]
fn seeds_for_the_root_records_target() {
    // A drawn record: its owner of OWNERS, its type of TYPES, its class and lifetime, its data.
    let ns_org = [4, 2, 3, 5];
    let glue_org = [5, 0, 3, 192, 0, 2, 9];
    let ch = [3, 0, 0x81, 192, 0, 2, 7];
    let mut nsec3 = vec![1, 8, 2, 29, 1, 0, 0, 0, 0, 20];
    nsec3.extend_from_slice(&[0x11; 20]);
    nsec3.extend_from_slice(&[0, 1, 0x40]);
    let two_soa = [0, 10, 2, 7];
    let soa_below = [2, 10, 2, 7];
    let mut rrsig = vec![4, 5, 2, 23];
    rrsig.extend_from_slice(&RRSIG_SOA);
    let nsec = [4, 6, 2, 4, 0, 0, 1, 0x40];
    // A difference: its older SOA, its steps, its deleted records and its added records.
    let adds = |records: &[&[u8]]| -> Vec<u8> {
        let mut bytes = vec![1, 0, 0, u8::try_from(records.len()).unwrap()];
        for record in records {
            bytes.push(0);
            bytes.extend_from_slice(record);
        }
        bytes
    };
    let seeds: Vec<(&str, Vec<u8>)> = vec![
        ("whole", vec![0]),
        ("class", [&[1][..], &ch].concat()),
        ("nsec3", [&[1][..], &nsec3].concat()),
        ("two-soa", [&[1][..], &two_soa].concat()),
        ("soa-below", [&[1][..], &soa_below].concat()),
        ("add-tld", [&[0][..], &adds(&[&ns_org, &glue_org])].concat()),
        ("start", vec![0, 0, 4, 0, 0, 0]),
        ("missing", [&[0, 1, 0, 1, 2][..], &ns_org, &[0]].concat()),
        ("present", vec![0, 1, 0, 0, 1, 1, 6]),
        ("lifetime", vec![0, 1, 0, 1, 1, 6, 1, 2, 0]),
        ("signer", [&[0][..], &adds(&[&rrsig, &nsec])].concat()),
        ("nsec3-added", [&[0][..], &adds(&[&nsec3])].concat()),
    ];
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fuzz/seeds/root_records");
    for (label, bytes) in seeds {
        if std::env::var_os("TADORU_WRITE_FUZZ_SEEDS").is_some() {
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join(label), &bytes).unwrap();
        }
        assert_eq!(
            std::fs::read(dir.join(label)).unwrap(),
            bytes,
            "{label} is stale: TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p zone seeds"
        );
    }
}

/// The witness digest of `records`, made here with no code of `ContentDigest`: BLAKE3 in the
/// derived-key mode of version 1, the count of the wire forms, each sorted form after its length,
/// then the count 0 of an empty ANAME part, each count and length as eight octets in network order.
fn witness_digest_of(records: &[Record<'static>]) -> [u8; 32] {
    let forms = exact(records.iter());
    let mut hasher =
        blake3::Hasher::new_derive_key("tadoru 2026-10-28 zone content digest version 1");
    hasher.update(&(forms.len() as u64).to_be_bytes());
    for form in &forms {
        hasher.update(&(form.len() as u64).to_be_bytes());
        hasher.update(form);
    }
    hasher.update(&0_u64.to_be_bytes());
    *hasher.finalize().as_bytes()
}

/// The witness digest of [`signed_root`], which [`witness_digest_of`] made once.
const SIGNED_ROOT_DIGEST: &str = "a2c29323664b6d40b1d71a90881080c6d7dcdc364852988da72384809cbf519d";

fn hex(octets: [u8; 32]) -> String {
    octets.iter().map(|octet| format!("{octet:02x}")).collect()
}

/// A root with no record of a signer gives the witness digest of a zone of the same records, and
/// one changed lifetime changes it.
#[test]
fn the_witness_digest_of_a_root_is_that_of_a_zone_of_the_same_records() {
    let records = vec![
        record(".", 6, 86_400, &soa_data(2_026_113_000)),
        record(".", 2, 518_400, &name_wire("a.root-servers.net.")),
        record("com.", 2, 172_800, &name_wire("ns.com.")),
        record("ns.com.", 1, 172_800, &[192, 0, 2, 53]),
    ];
    let root = RootRecords::whole(id(), records.clone()).unwrap();
    let copy = Copy::whole(id(), Name::root(), records.clone()).unwrap();
    assert_eq!(root.digest(), copy.zone().digest());
    let mut longer = records;
    longer[3] = record("ns.com.", 1, 172_801, &[192, 0, 2, 53]);
    assert_ne!(
        RootRecords::whole(id(), longer).unwrap().digest(),
        root.digest()
    );
}

/// The witness digest of a signed root covers the records of its signer: it is the digest that a
/// reader with no code of `ContentDigest` makes, and one changed RRSIG, NSEC or DNSKEY changes it.
#[test]
fn the_witness_digest_of_a_signed_root_holds_its_signer_records() {
    let root = with(Vec::new()).unwrap();
    let held: Vec<Record<'static>> = root.received().cloned().collect();
    assert_eq!(hex(witness_digest_of(&held)), SIGNED_ROOT_DIGEST);
    assert_eq!(hex(root.digest().octets()), SIGNED_ROOT_DIGEST);
    let changed = |at: usize, data: Vec<u8>, rtype: u16| {
        let mut records = signed_root();
        let (owner, ttl) = (records[at].name.to_string(), records[at].ttl.seconds());
        records[at] = record(&owner, rtype, ttl, &data);
        RootRecords::whole(id(), records).unwrap().digest()
    };
    let mut rrsig = RRSIG_SOA.to_vec();
    rrsig[22] ^= 1;
    let nsec = nsec_data("COM.", &[0, 7, 0x22, 0, 0, 0, 0, 0x03, 0x81]);
    let mut dnskey = vec![1, 0, 3, 8, 3, 1, 0, 1];
    dnskey.extend_from_slice(&[0x5a; 32]);
    for (at, data, rtype) in [(3, rrsig, 46), (4, nsec, 47), (2, dnskey, 48)] {
        assert_ne!(changed(at, data, rtype), root.digest(), "type {rtype}");
    }
}

/// [`signed_root`] with an apex ZONEMD whose SHA-384 digest is that of its records.
fn verifiable_root() -> Vec<Record<'static>> {
    let mut records: Vec<Record<'static>> = signed_root()
        .into_iter()
        .filter(|record| record.record_type() != RecordType::ZONEMD)
        .collect();
    let digest = crate::zonemd::simple_digest(
        &Name::root(),
        records.iter(),
        crate::zonemd::HashAlgorithm::Sha384,
    );
    let mut zonemd = 2_026_113_000_u32.to_be_bytes().to_vec();
    zonemd.extend_from_slice(&[1, 1]);
    zonemd.extend_from_slice(&digest);
    records.push(record(".", 63, 86_400, &zonemd));
    // The signature over the ZONEMD itself, which the digest leaves out.
    let mut over_zonemd = RRSIG_SOA.to_vec();
    over_zonemd[..2].copy_from_slice(&63_u16.to_be_bytes());
    records.push(record(".", 46, 86_400, &over_zonemd));
    records
}

/// A signed root verifies its ZONEMD over every record that its source sent, those of its signer
/// included. One changed octet of an RRSIG fails the digest, and a root with no ZONEMD is absent.
#[test]
fn a_signed_root_verifies_its_zonemd() {
    use crate::zonemd::{HashAlgorithm, Scheme, ZonemdFailure, ZonemdOutcome};
    let root = RootRecords::whole(id(), verifiable_root()).unwrap();
    assert_eq!(
        root.verify_zonemd_hashing(),
        (
            ZonemdOutcome::Verified {
                scheme: Scheme::Simple,
                algorithm: HashAlgorithm::Sha384,
            },
            true
        )
    );
    let mut records = verifiable_root();
    let mut rrsig = RRSIG_SOA.to_vec();
    rrsig[22] ^= 1;
    records[3] = record(".", 46, 86_400, &rrsig);
    assert_eq!(
        RootRecords::whole(id(), records).unwrap().verify_zonemd(),
        ZonemdOutcome::Failed(ZonemdFailure::Digest {
            scheme: Scheme::Simple,
            algorithm: HashAlgorithm::Sha384,
        })
    );
    let unsigned: Vec<Record<'static>> = verifiable_root()
        .into_iter()
        .filter(|record| record.record_type() != RecordType::ZONEMD)
        .collect();
    assert_eq!(
        RootRecords::whole(id(), unsigned).unwrap().verify_zonemd(),
        ZonemdOutcome::Absent
    );
}

/// The SOA, the count and the footprint of a copy of the root.
#[test]
fn a_copy_of_the_root_gives_its_soa_its_count_and_its_footprint() {
    let root = with(Vec::new()).unwrap();
    assert_eq!(root.soa().serial, Serial::new(2_026_113_000));
    assert_eq!((root.soa().refresh, root.soa().expire), (1800, 604_800));
    assert_eq!(root.received_len(), signed_root().len());
    assert_eq!(root.id(), &id());
    let more = with(vec![record("org.", 2, 172_800, &name_wire("ns.org."))]).unwrap();
    assert!(root.footprint() > 0);
    assert!(more.footprint() > root.footprint());
}
