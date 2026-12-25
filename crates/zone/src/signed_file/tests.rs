//! The files of a signed version: what a write gives, and each way a read can fail.

use dns_proto::{
    Algorithm, Class, Dnskey, DnskeyFlags, Name, Nsec, Nsec3Hash, Nsec3Param, RData, Record,
    RecordType, Rrsig, Serial, Ttl, TypeBitmap,
};

use super::{
    Base, CHECKSUM, Change, Denial, Encoded, FailureClass, HeaderField, Limits, Made, NotWritten,
    OtherSource, PREFIX, Policy, SignedFile, SignedFileError, VersionId, checksum,
};
use crate::digest::{Hasher, wire_form};
use crate::fixtures::signed_chain;
use crate::journal::JournalId;
use crate::{ContentDigest, Owners, SignedError, Zone, ZoneId};

const S: u32 = 5;
const N: u32 = 1_000_000;

fn name(text: &str) -> Name<'static> {
    Name::from_text(text).unwrap()
}

fn apex() -> Name<'static> {
    name("example.test")
}

fn read_at(serial: u32, body: &str) -> Zone {
    let text = format!(
        "$TTL 300\n@ IN SOA ns admin {serial} 3600 600 604800 300\n@ IN NS ns\n\
         ns IN A 192.0.2.1\n{body}"
    );
    Zone::read(ZoneId::new("example-test").unwrap(), apex(), &text).unwrap()
}

const BODY: &str = "www IN A 192.0.2.80\nMixed IN TXT \"text\"\nsub IN NS ns.sub\n\
                    sub IN DS 1 13 2 0000000000000000000000000000000000000000000000000000000000000000\n\
                    ns.sub IN A 192.0.2.2\n";

fn source() -> Zone {
    read_at(S, BODY)
}

fn record(owner: &str, ttl: u32, rdata: RData<'static>) -> Record<'static> {
    Record::new(name(owner), Class::IN, Ttl::new(ttl).unwrap(), rdata)
}

fn key() -> Dnskey<'static> {
    Dnskey::new(
        DnskeyFlags::new(257),
        Dnskey::PROTOCOL,
        Algorithm::ECDSAP256SHA256,
        vec![1; 64],
    )
}

fn dnskey() -> Record<'static> {
    record("example.test", 3_600, RData::Dnskey(key()))
}

/// What a signature of the tests holds beside its owner and its covered type.
struct Signature {
    ttl: u32,
    tag: u16,
    signer: &'static str,
    octets: Vec<u8>,
}

fn signature_of(owner: &str, covered: RecordType, fields: Signature) -> Record<'static> {
    let signature = Rrsig::new(
        covered,
        Algorithm::ECDSAP256SHA256,
        u8::try_from(name(owner).rrsig_label_count()).unwrap(),
        fields.ttl,
        2_000_000_000,
        1_900_000_000,
        fields.tag,
        name(fields.signer),
        fields.octets,
    );
    record(owner, fields.ttl, RData::Rrsig(signature))
}

fn fitting(covered: RecordType, mark: u8) -> Signature {
    Signature {
        ttl: match covered {
            RecordType::SOA | RecordType::DNSKEY => 3_600,
            _ => 300,
        },
        tag: key().key_tag(),
        signer: "example.test",
        octets: vec![mark; 64],
    }
}

fn rrsig(owner: &str, covered: RecordType, mark: u8) -> Record<'static> {
    let mut fields = fitting(covered, mark);
    // The SOA of the sources has the TTL of the file.
    if covered == RecordType::SOA {
        fields.ttl = 300;
    }
    signature_of(owner, covered, fields)
}

/// The DNSKEY set and the signatures over the sets of the source.
fn sets(mark: u8) -> Vec<Record<'static>> {
    vec![
        dnskey(),
        rrsig("example.test", RecordType::SOA, mark),
        rrsig("example.test", RecordType::DNSKEY, 1),
        rrsig("ns.example.test", RecordType::A, mark),
        rrsig("Mixed.example.test", RecordType::TXT, mark),
        rrsig("sub.example.test", RecordType::DS, 1),
    ]
}

/// [`sets`] with the chain of the source.
fn overlay(mark: u8) -> Vec<Record<'static>> {
    let mut records = sets(mark);
    records.extend(signed_chain(&source(), key().key_tag(), 1));
    records
}

fn soa(zone: &Zone, serial: u32) -> Record<'static> {
    let mut record = zone
        .holds()
        .find(|record| record.record_type() == RecordType::SOA)
        .unwrap()
        .clone();
    let RData::Soa(soa) = &mut record.rdata else {
        panic!("no SOA");
    };
    soa.serial = Serial::new(serial);
    record
}

fn sign(zone: Zone, serial: u32, mark: u8) -> Zone {
    let soa = soa(&zone, serial);
    zone.with_signed(soa, overlay(mark)).unwrap()
}

fn signed() -> Zone {
    sign(source(), N, 7)
}

fn made() -> Made {
    Made {
        key: [3; 32],
        policy: Policy {
            algorithm: Algorithm::ECDSAP256SHA256,
            split_keys: false,
            denial: Denial::Nsec,
            signature_days: 30,
        },
        base: Base::NoRow,
        change: Change::Renewal,
    }
}

fn file_of(zone: &Zone, made: &Made) -> Vec<u8> {
    let mut file = Vec::new();
    Encoded::of(zone)
        .unwrap()
        .write_to(made, &mut file)
        .unwrap();
    file
}

/// The version of `zone` with no form of a chain, so the header can name each form.
fn of_any_kind(zone: &Zone) -> Encoded {
    let mut encoded = Encoded::of(zone).unwrap();
    encoded.denial = None;
    encoded
}

fn read(file: &[u8]) -> Result<SignedFile, SignedFileError> {
    SignedFile::read_from(&apex(), file.len() as u64, &mut &file[..])
}

fn refused(file: &[u8]) -> SignedFileError {
    read(file).unwrap_err()
}

/// The octets of the header of `file`.
fn header_of(file: &[u8]) -> usize {
    usize::from(u16::from_be_bytes([file[PREFIX - 2], file[PREFIX - 1]]))
}

/// `file` with the checksum of its header made again.
fn resummed(mut file: Vec<u8>) -> Vec<u8> {
    let end = header_of(&file) - CHECKSUM;
    let sum = checksum(&file[..end]);
    file[end..end + CHECKSUM].copy_from_slice(&sum);
    file
}

/// A file with a right header and a right digest over `forms`, in the order that they have.
fn crafted(forms: Vec<Vec<u8>>) -> Vec<u8> {
    crafted_as(forms, &made())
}

/// [`crafted`] with the header of `made`.
fn crafted_as(forms: Vec<Vec<u8>>, made: &Made) -> Vec<u8> {
    let mut hasher = Hasher::new(forms.len() as u64);
    for form in &forms {
        hasher.form(form);
    }
    let encoded = Encoded {
        apex: apex(),
        source: source().source_digest(),
        version: VersionId {
            serial: Serial::new(N),
            digest: hasher.finish(&[]),
        },
        denial: None,
        octets: forms.iter().map(|form| form.len() as u64).sum(),
        forms,
    };
    let mut file = Vec::new();
    encoded.write_to(made, &mut file).unwrap();
    file
}

/// The sorted forms of the signed zone of the tests, after `change`.
fn changed(change: impl FnOnce(&mut Vec<Record<'static>>)) -> Vec<Vec<u8>> {
    changed_from(&signed(), change)
}

fn changed_from(zone: &Zone, change: impl FnOnce(&mut Vec<Record<'static>>)) -> Vec<Vec<u8>> {
    let mut records: Vec<Record<'static>> = zone.served_records().cloned().collect();
    change(&mut records);
    let mut forms: Vec<Vec<u8>> = records.iter().map(wire_form).collect();
    forms.sort();
    forms
}

fn is_soa(record: &Record<'_>) -> bool {
    record.record_type() == RecordType::SOA
}

#[test]
fn each_octet_changed_and_each_cut_of_a_file_is_refused() {
    let file = file_of(&signed(), &made());
    assert!(read(&file).is_ok());
    for at in 0..file.len() {
        let mut broken = file.clone();
        broken[at] ^= 0x80;
        let error = refused(&broken);
        // The two octets of the form name a later form, which is no proof of damage.
        let expected = match at {
            8 | 9 => FailureClass::Foreign,
            _ => FailureClass::Damaged,
        };
        assert_eq!(error.class(), expected, "octet {at}: {error}");
    }
    for cut in 0..file.len() {
        let error = refused(&file[..cut]);
        assert_eq!(error.class(), FailureClass::Damaged, "cut {cut}: {error}");
        // A file that shrank under its reader.
        let error =
            SignedFile::read_from(&apex(), file.len() as u64, &mut &file[..cut]).unwrap_err();
        assert!(
            matches!(error, SignedFileError::Short),
            "cut {cut}: {error}"
        );
    }
    let claimed = SignedFile::read_from(&apex(), file.len() as u64 + 1, &mut &file[..]);
    assert!(matches!(claimed, Err(SignedFileError::Rest)), "{claimed:?}");
    let mut longer = file.clone();
    longer.push(0);
    assert!(matches!(refused(&longer), SignedFileError::Rest));
    let grown = SignedFile::read_from(&apex(), file.len() as u64, &mut &longer[..]).unwrap_err();
    assert!(matches!(grown, SignedFileError::Rest), "{grown}");
}

#[test]
fn a_record_changed_under_the_same_digest_is_refused_for_the_digest() {
    let mut file = file_of(&signed(), &made());
    // The last octet of the body raises the last form, so the order stays.
    let last = file.len() - 1;
    file[last] += 1;
    assert!(matches!(refused(&file), SignedFileError::Digest));
}

/// Each kind of change, each base and each policy come back as they were written, and the body is
/// the transferable part of the zone.
#[test]
fn a_written_file_reads_back_with_its_header() {
    let zone = signed();
    let changes = [
        Change::Journal {
            journal: JournalId::new([1; 16]),
            sequence: 9,
            checksum: [2; 32],
            command: [4; 16],
        },
        Change::Decision {
            command: "a".repeat(128),
        },
        Change::Decision {
            command: String::from("apply:7#2"),
        },
        Change::Renewal,
        Change::Release { audit: [5; 16] },
    ];
    let bases = [
        Base::NoRow,
        Base::Row {
            serial: Serial::new(3),
            digest_version: 1,
            digest: Some([6; 32]),
        },
        Base::Row {
            serial: Serial::new(u32::MAX),
            digest_version: 9,
            digest: None,
        },
    ];
    let policies = [
        (Algorithm::RSASHA256, false, Denial::Nsec, 14),
        (Algorithm::ECDSAP256SHA256, true, Denial::Nsec3, 90),
        (Algorithm::ED25519, false, Denial::Nsec3, 30),
    ];
    for change in &changes {
        for base in bases {
            for (algorithm, split_keys, denial, signature_days) in policies {
                let made = Made {
                    key: [8; 32],
                    policy: Policy {
                        algorithm,
                        split_keys,
                        denial,
                        signature_days,
                    },
                    base,
                    change: change.clone(),
                };
                let mut file = Vec::new();
                let encoded = of_any_kind(&zone);
                let written = encoded.write_to(&made, &mut file).unwrap();
                // The reader of the whole file holds the header to the chain of the body.
                if denial == Denial::Nsec {
                    assert_eq!(*read(&file).unwrap().header(), written);
                }
                assert_eq!(*written.made(), made);
                assert_eq!(written.version(), encoded.version());
                assert_eq!(written.version().digest, zone.digest());
                assert_eq!(written.version().serial.value(), N);
                assert_eq!(written.source(), zone.source_digest());
                assert_eq!(file[header_of(&file)..], zone.transferable().concat());
                assert_eq!(super::Header::read_from(&mut &file[..]).unwrap(), written);
            }
        }
    }
}

/// The header of form 1, octet by octet: a later build reads these octets.
#[test]
fn the_header_of_form_1_has_these_octets() {
    let zone = signed();
    let made = Made {
        key: [0x33; 32],
        policy: Policy {
            algorithm: Algorithm::ED25519,
            split_keys: true,
            denial: Denial::Nsec3,
            signature_days: 90,
        },
        base: Base::Row {
            serial: Serial::new(0x0102_0304),
            digest_version: 0x0506,
            digest: Some([0x44; 32]),
        },
        change: Change::Journal {
            journal: JournalId::new([0x55; 16]),
            sequence: 0x0807_0605_0403_0201,
            checksum: [0x66; 32],
            command: [0x77; 16],
        },
    };
    let mut file = Vec::new();
    of_any_kind(&zone).write_to(&made, &mut file).unwrap();
    let body = file.len() - header_of(&file);
    let mut header = Vec::new();
    header.extend_from_slice(b"TDRSIGN\0\x00\x01\x00\x00");
    header.extend_from_slice(b"\x07example\x04test\0");
    header.extend_from_slice(&[0, 1]);
    header.extend_from_slice(&zone.source_digest().octets());
    header.extend_from_slice(&[0x33; 32]);
    header.extend_from_slice(&[0x00, 0x0f, 0x42, 0x40]);
    header.extend_from_slice(&zone.digest().octets());
    header.extend_from_slice(&[15, 1, 1, 0, 90]);
    header.extend_from_slice(&[1, 1, 2, 3, 4, 5, 6, 1]);
    header.extend_from_slice(&[0x44; 32]);
    header.push(1);
    header.extend_from_slice(&[0x55; 16]);
    header.extend_from_slice(&[8, 7, 6, 5, 4, 3, 2, 1]);
    header.extend_from_slice(&[0x66; 32]);
    header.extend_from_slice(&[0x77; 16]);
    header.extend_from_slice(
        &u32::try_from(zone.transferable().len())
            .unwrap()
            .to_be_bytes(),
    );
    header.extend_from_slice(&(body as u64).to_be_bytes());
    let length = u16::try_from(header.len() + CHECKSUM).unwrap();
    header[10..12].copy_from_slice(&length.to_be_bytes());
    header.extend_from_slice(
        blake3::Hasher::new_derive_key("tadoru 2026-12-24 signed file header")
            .update(&header)
            .finalize()
            .as_bytes(),
    );
    assert_eq!(&file[..header_of(&file)], header);
}

#[test]
fn a_later_form_and_other_digest_rules_are_no_damage() {
    let file = file_of(&signed(), &made());
    let mut later = file.clone();
    later[9] = 2;
    let error = refused(&resummed(later));
    assert!(matches!(error, SignedFileError::LaterForm(2)), "{error}");
    assert_eq!(error.class(), FailureClass::Foreign);

    let mut rules = file.clone();
    let at = PREFIX + apex().wire_len() + 1;
    rules[at] = 2;
    let error = refused(&resummed(rules));
    assert!(
        matches!(error, SignedFileError::OtherDigestRules(2)),
        "{error}"
    );
    assert_eq!(error.class(), FailureClass::Foreign);

    let error =
        SignedFile::read_from(&name("other.test"), file.len() as u64, &mut &file[..]).unwrap_err();
    assert!(matches!(error, SignedFileError::OtherApex(_)), "{error}");
    assert_eq!(error.class(), FailureClass::Foreign);

    let mut none = file.clone();
    none[9] = 0;
    assert!(matches!(
        refused(&resummed(none)),
        SignedFileError::Header(HeaderField::Form)
    ));
    let failed = SignedFileError::Io(std::io::ErrorKind::Other.into());
    assert_eq!(failed.class(), FailureClass::Temporary);
}

/// Each field with a value that no writer puts there, under a right checksum.
#[test]
fn each_wrong_field_of_a_header_is_refused_by_its_name() {
    let file = file_of(&signed(), &made());
    let apex_end = PREFIX + apex().wire_len();
    let policy = apex_end + 2 + 32 + 32 + 4 + 32;
    let cases = [
        (PREFIX + 1, b'E', HeaderField::Apex),
        (policy, 7, HeaderField::Algorithm),
        (policy + 1, 2, HeaderField::SplitKeys),
        (policy + 2, 2, HeaderField::Denial),
        (policy + 4, 13, HeaderField::SignatureDays),
        (policy + 4, 91, HeaderField::SignatureDays),
        (policy + 5, 2, HeaderField::Base),
        (policy + 6, 5, HeaderField::Change),
    ];
    for (at, octet, field) in cases {
        let mut broken = file.clone();
        broken[at] = octet;
        match refused(&resummed(broken)) {
            SignedFileError::Header(found) => assert_eq!(found, field, "octet {at}"),
            other => panic!("octet {at}: {other}"),
        }
    }
}

#[test]
fn a_command_that_no_header_holds_is_not_written() {
    let encoded = Encoded::of(&signed()).unwrap();
    for command in [
        "",
        "a b",
        "\n",
        "ä",
        "a/b",
        "#1",
        "apply#",
        "apply#oops",
        "a#1#2",
        &"a".repeat(129),
    ] {
        let mut made = made();
        made.change = Change::Decision {
            command: command.to_owned(),
        };
        let mut file = Vec::new();
        assert!(encoded.write_to(&made, &mut file).is_err(), "{command:?}");
        assert!(file.is_empty(), "{command:?}");
    }
    for (algorithm, signature_days) in [
        (Algorithm::RSASHA1, 30),
        (Algorithm::ED25519, 13),
        (Algorithm::ED25519, 91),
    ] {
        let mut made = made();
        made.policy.algorithm = algorithm;
        made.policy.signature_days = signature_days;
        assert!(encoded.write_to(&made, &mut Vec::new()).is_err());
    }
}

/// A header with a right checksum holds no command that the ledger cannot record.
#[test]
fn a_command_outside_the_grammar_of_the_ledger_is_not_read() {
    let mut made = made();
    made.change = Change::Decision {
        command: String::from("apply:7#2"),
    };
    let file = file_of(&signed(), &made);
    assert!(read(&file).is_ok());
    let at = file
        .windows(9)
        .position(|window| window == b"apply:7#2")
        .unwrap();
    for (offset, octet) in [(8, b'x'), (0, b'#'), (5, b'/')] {
        let mut broken = file.clone();
        broken[at + offset] = octet;
        let error = refused(&resummed(broken));
        assert!(
            matches!(error, SignedFileError::Header(HeaderField::Command)),
            "{offset}: {error}"
        );
    }
}

#[test]
fn records_out_of_order_or_twice_are_refused_for_the_order() {
    let forms = changed(|_| {});
    assert!(read(&crafted(forms.clone())).is_ok());
    let mut swapped = forms.clone();
    swapped.swap(1, 2);
    let error = refused(&crafted(swapped));
    assert!(matches!(error, SignedFileError::Order { at: 2 }), "{error}");
    let mut twice = forms;
    let second = twice[1].clone();
    twice.insert(1, second);
    let error = refused(&crafted(twice));
    assert!(matches!(error, SignedFileError::Order { at: 2 }), "{error}");
}

#[test]
fn a_form_that_is_not_the_full_wire_form_of_a_record_is_refused() {
    let forms = changed(|_| {});
    let at = forms
        .iter()
        .position(|form| {
            Record::parse(form, 0).unwrap().0.record_type() == RecordType::NS
                && form.starts_with(b"\x07example")
        })
        .unwrap();
    let data = apex().wire_len() + super::FIXED;
    // The owner as a pointer.
    let mut owner = forms.clone();
    owner[at] = [&[0xc0, 0x00][..], &forms[at][apex().wire_len()..]].concat();
    // The data as a pointer to the owner, which parses and writes other octets.
    let mut rdata = forms.clone();
    rdata[at].truncate(data);
    rdata[at][data - 2..data].copy_from_slice(&[0, 2]);
    rdata[at].extend_from_slice(&[0xc0, 0x00]);
    for forms in [owner, rdata] {
        let error = refused(&crafted(forms));
        assert!(
            matches!(error, SignedFileError::Record { at: found } if found == at as u64),
            "{error}"
        );
    }
}

/// Each file here has a right header, a right order and a right digest, so the rules of the body
/// alone refuse it.
#[test]
fn each_rule_of_the_body_is_held_under_a_right_digest() {
    let refusal = |change: fn(&mut Vec<Record<'static>>)| refused(&crafted(changed(change)));
    let soa_error = |change| {
        let error = refusal(change);
        assert!(matches!(error, SignedFileError::Soa), "{error}");
    };
    soa_error(|records| {
        records
            .iter_mut()
            .filter(|record| is_soa(record))
            .for_each(|record| {
                let RData::Soa(soa) = &mut record.rdata else {
                    panic!("no SOA");
                };
                soa.serial = Serial::new(N + 1);
            });
    });
    soa_error(|records| {
        let mut second = records
            .iter()
            .find(|record| is_soa(record))
            .unwrap()
            .clone();
        second.ttl = Ttl::new(299).unwrap();
        records.push(second);
    });
    soa_error(|records| {
        records
            .iter_mut()
            .filter(|record| is_soa(record))
            .for_each(|record| record.name = name("www.example.test"));
    });
    soa_error(|records| records.retain(|record| !is_soa(record)));

    let error = refusal(|records| {
        records.push(record(
            "other.test",
            300,
            RData::A("192.0.2.9".parse().unwrap()),
        ));
    });
    assert!(matches!(error, SignedFileError::Outside { .. }), "{error}");
    let error = refusal(|records| {
        let mut chaos = record(
            "www.example.test",
            300,
            RData::A("192.0.2.9".parse().unwrap()),
        );
        chaos.class = Class::CH;
        records.push(chaos);
    });
    assert!(matches!(error, SignedFileError::Class { .. }), "{error}");

    let overlay = |change| match refusal(change) {
        SignedFileError::Overlay(error) => error,
        other => panic!("{other}"),
    };
    let error = overlay(|records| {
        records.retain(|record| record.record_type() != RecordType::DNSKEY);
    });
    assert_eq!(error, SignedError::NoKeys);
    let error = overlay(|records| {
        records.push(signature_of(
            "www.example.test",
            RecordType::A,
            Signature {
                signer: "www.example.test",
                ..fitting(RecordType::A, 1)
            },
        ));
    });
    assert!(matches!(error, SignedError::Signer { .. }), "{error}");
    let error = overlay(|records| {
        records.push(record("www.example.test", 3_600, RData::Dnskey(key())));
    });
    assert!(matches!(error, SignedError::Owner { .. }), "{error}");
    let error = overlay(|records| {
        let mut second = dnskey();
        second.ttl = Ttl::new(60).unwrap();
        records.push(second);
    });
    assert!(matches!(error, SignedError::Ttl { .. }), "{error}");

    let error = refusal(|records| {
        records.push(signature_of(
            "www.example.test",
            RecordType::A,
            Signature {
                tag: key().key_tag().wrapping_add(1),
                ..fitting(RecordType::A, 1)
            },
        ));
    });
    assert!(matches!(error, SignedFileError::NoKey { .. }), "{error}");
}

#[test]
fn a_zone_with_no_signed_version_gives_no_file() {
    assert_eq!(Encoded::of(&source()).unwrap_err(), NotWritten::NotSigned);
    let stopped = signed().with_stopped(std::sync::Arc::from("behind"));
    assert_eq!(Encoded::of(&stopped).unwrap_err(), NotWritten::Stopped);
    let mut records = overlay(1);
    records.push(signature_of(
        "www.example.test",
        RecordType::A,
        Signature {
            tag: key().key_tag().wrapping_add(1),
            ..fitting(RecordType::A, 1)
        },
    ));
    let soa = soa(&source(), N);
    let zone = source().with_signed(soa, records).unwrap();
    assert!(matches!(Encoded::of(&zone), Err(NotWritten::NoKey { .. })));
}

#[test]
fn a_file_goes_onto_the_source_that_it_was_made_from() {
    let zone = signed();
    let file = file_of(&zone, &made());
    let onto = |source| read(&file).unwrap().onto(source);

    let back = onto(source()).unwrap();
    assert_eq!(back.digest(), zone.digest());
    assert_eq!(back.served_soa(), zone.served_soa());
    assert_eq!(back.soa().serial.value(), S);
    assert_eq!(back.signed(), zone.signed());
    assert_eq!(back.transferable(), zone.transferable());
    let next = sign(source(), N + 1, 8);
    assert_eq!(
        back.difference(&next, Owners::All, usize::MAX).unwrap(),
        zone.difference(&next, Owners::All, usize::MAX).unwrap()
    );

    // A record that is turned off and a note are no part of the source.
    let off = read_at(S, &format!("{BODY};off old IN A 192.0.2.99\n"));
    assert!(onto(off).is_ok());
    let noted = read_at(S, &BODY.replace("192.0.2.80", "192.0.2.80 ; a note"));
    assert!(onto(noted).is_ok());

    for other in [
        read_at(S + 1, BODY),
        read_at(S, &format!("{BODY}more IN A 192.0.2.99\n")),
        read_at(S, &BODY.replace("Mixed", "mixed")),
    ] {
        assert_eq!(onto(other).unwrap_err(), OtherSource::Source);
    }
}

/// A file can give its digest and hold records that the source does not take.
#[test]
fn a_file_whose_records_do_not_fit_the_source_gives_no_zone() {
    let refused = |change: fn(&mut Vec<Record<'static>>)| {
        read(&crafted(changed(change)))
            .unwrap()
            .onto(source())
            .unwrap_err()
    };
    let error = refused(|records| {
        records.push(rrsig("nothing.example.test", RecordType::A, 1));
    });
    assert!(matches!(error, OtherSource::Refused(_)), "{error}");
    let error = refused(|records| {
        records.push(record(
            "extra.example.test",
            300,
            RData::A("192.0.2.9".parse().unwrap()),
        ));
    });
    assert_eq!(error, OtherSource::Digest);
}

/// The signed zone of the tests with its NSEC chain, in canonical order.
fn chained() -> Zone {
    use RecordType as T;
    let names: [(&str, &[T]); 5] = [
        ("example.test", &[T::NS, T::SOA, T::DNSKEY]),
        ("mixed.example.test", &[T::TXT]),
        ("ns.example.test", &[T::A]),
        ("sub.example.test", &[T::NS, T::DS]),
        ("www.example.test", &[T::A]),
    ];
    let mut records = sets(7);
    for (at, (owner, types)) in names.iter().enumerate() {
        let nsec = Nsec {
            next_domain_name: name(names[(at + 1) % names.len()].0),
            type_bit_maps: TypeBitmap::from_types(&[*types, &[T::RRSIG, T::NSEC]].concat()),
        };
        records.push(record(owner, 300, RData::Nsec(nsec)));
        records.push(rrsig(owner, T::NSEC, 7));
    }
    let zone = source();
    let soa = soa(&zone, N);
    zone.with_signed(soa, records).unwrap()
}

#[test]
fn a_version_with_a_chain_comes_back_through_its_file() {
    let zone = chained();
    let file = file_of(&zone, &made());
    let back = read(&file).unwrap().onto(source()).unwrap();
    assert_eq!(back.signed(), zone.signed());
    assert_eq!(back.digest(), zone.digest());
    assert_eq!(file_of(&back, &made()), file);

    // The file goes through the gate: a chain that does not fit the source gives no zone.
    let forms = changed_from(&zone, |records| {
        records.retain(|record| {
            let covered = match &record.rdata {
                RData::Rrsig(rrsig) => rrsig.type_covered(),
                _ => return true,
            };
            record.name != name("sub.example.test") || covered != RecordType::NSEC
        });
    });
    let error = read(&crafted(forms)).unwrap().onto(source()).unwrap_err();
    let unsigned = SignedError::ChainUnsigned {
        name: name("sub.example.test"),
    };
    assert_eq!(error, OtherSource::Refused(unsigned));
}

/// What is wrong with one record alone is refused in the file and by the gate in the same words.
#[test]
fn an_empty_signature_and_a_capital_in_the_chain_are_refused_in_a_file_and_by_the_gate() {
    use RecordType as T;
    let covers = |record: &Record<'_>, rtype| matches!(&record.rdata, RData::Rrsig(rrsig) if rrsig.type_covered() == rtype);
    type Edit = Box<dyn Fn(&mut Record<'static>)>;
    let emptied = |owner: &'static str, covered| -> Edit {
        Box::new(move |record| {
            if record.name == name(owner) && covers(record, covered) {
                let mut fields = fitting(covered, 7);
                fields.ttl = record.ttl.seconds();
                fields.octets.clear();
                *record = signature_of(owner, covered, fields);
            }
        })
    };
    let empty = |owner: &str, covered| SignedError::EmptySignature {
        name: name(owner),
        covered,
    };
    let (apex, sub, mixed) = ("example.test", "sub.example.test", "Mixed.example.test");
    let mut cases: Vec<(Edit, SignedError)> = Vec::new();
    for (owner, covered) in [
        (apex, T::SOA),
        (apex, T::DNSKEY),
        (apex, T::NSEC),
        (sub, T::DS),
        (sub, T::NSEC),
        (mixed, T::TXT),
    ] {
        cases.push((emptied(owner, covered), empty(owner, covered)));
    }
    let capitals = |rtype, owner| SignedError::Capitals {
        name: name(owner),
        rtype,
    };
    // The owner, the next name, and the owner of the signature.
    cases.push((
        Box::new(move |record| {
            if record.name == name(mixed) && record.record_type() == T::NSEC {
                record.name = name(mixed);
            }
        }),
        capitals(T::NSEC, mixed),
    ));
    cases.push((
        Box::new(move |record| {
            if let (RData::Nsec(nsec), true) = (&mut record.rdata, record.name == name(apex)) {
                nsec.next_domain_name = name(mixed);
            }
        }),
        capitals(T::NSEC, apex),
    ));
    cases.push((
        Box::new(move |record| {
            if record.name == name(mixed) && covers(record, T::NSEC) {
                record.name = name(mixed);
            }
        }),
        capitals(T::RRSIG, mixed),
    ));
    let zone = chained();
    for (edit, expected) in cases {
        let mut records: Vec<Record<'static>> = zone.signed().unwrap().records().cloned().collect();
        records.iter_mut().for_each(&edit);
        let attached = source().with_signed(soa(&zone, N), records);
        assert_eq!(attached.unwrap_err(), expected);
        let forms = changed_from(&zone, |records| records.iter_mut().for_each(&edit));
        match read(&crafted(forms)).unwrap_err() {
            SignedFileError::Overlay(error) => assert_eq!(error, expected),
            other => panic!("{other:?} and not {expected:?}"),
        }
    }
}

/// A file of a build before the chain reads, and goes onto no source.
///
/// Break: let the gate pass an overlay with no record of a chain where a header names its form.
#[test]
fn a_file_with_no_chain_reads_and_gives_no_zone() {
    let forms = changed_from(&chained(), |records| {
        records.retain(|record| {
            let covers_nsec = matches!(&record.rdata,
                RData::Rrsig(rrsig) if rrsig.type_covered() == RecordType::NSEC);
            record.record_type() != RecordType::NSEC && !covers_nsec
        });
    });
    for denial in [Denial::Nsec, Denial::Nsec3] {
        let mut made = made();
        made.policy.denial = denial;
        let file = read(&crafted_as(forms.clone(), &made)).unwrap();
        assert_eq!(file.header().made().policy.denial, denial);
        let error = file.onto(source()).unwrap_err();
        assert_eq!(
            error,
            OtherSource::Refused(SignedError::NoChain),
            "{denial:?}"
        );
    }
}

/// The writer makes no such file, so the test takes the form of the chain away from it.
#[test]
fn a_file_that_names_another_chain_than_it_has_is_not_written_and_not_read() {
    let mut other = made();
    other.policy.denial = Denial::Nsec3;
    let mut encoded = Encoded::of(&chained()).unwrap();
    let mut file = Vec::new();
    assert!(encoded.write_to(&other, &mut file).is_err());
    assert!(file.is_empty());
    encoded.denial = None;
    encoded.write_to(&other, &mut file).unwrap();
    let error = refused(&file);
    assert_eq!(error.class(), FailureClass::Damaged);
    assert!(
        matches!(error, SignedFileError::Overlay(SignedError::OtherDenial)),
        "{error}"
    );
    // The gate holds the same rule for itself.
    let records = chained().signed().unwrap().records().cloned().collect();
    let gate = source().with_signed_by(soa(&source(), N), records, Denial::Nsec3);
    assert_eq!(gate.unwrap_err(), SignedError::OtherDenial);
}

/// Each record is right on its own, and so is the digest over the body.
#[test]
fn a_file_with_records_of_both_chains_is_not_read() {
    let zone = chained();
    assert!(read(&crafted(changed_from(&zone, |_| {}))).is_ok());
    let both = changed_from(&zone, |records| {
        let parameters = Nsec3Param::new(Nsec3Hash::SHA1, 0, 0, Vec::new()).unwrap();
        records.push(record("example.test", 300, RData::Nsec3Param(parameters)));
    });
    let error = refused(&crafted(both));
    assert!(
        matches!(error, SignedFileError::Overlay(SignedError::TwoChains)),
        "{error}"
    );
}

#[test]
fn the_apex_is_compared_without_its_case() {
    let file = file_of(&signed(), &made());
    let upper = name("EXAMPLE.test");
    let back = SignedFile::read_from(&upper, file.len() as u64, &mut &file[..]).unwrap();
    assert_eq!(back.header().apex().wire(), apex().wire());
    assert!(back.onto(source()).is_ok());
}

/// The same small limit holds in the writer and in the reader.
#[test]
fn the_limits_of_a_file_hold_in_the_writer_and_the_reader() {
    let zone = signed();
    let forms = zone.transferable();
    let exact = Limits {
        records: forms.len() as u64,
        octets: forms.concat().len() as u64,
    };
    let file = file_of(&zone, &made());
    let read = |limits| SignedFile::read_under(&apex(), file.len() as u64, &mut &file[..], limits);
    assert!(Encoded::of_under(&zone, exact).is_ok());
    assert!(read(exact).is_ok());
    for limits in [
        Limits {
            records: exact.records - 1,
            ..exact
        },
        Limits {
            octets: exact.octets - 1,
            ..exact
        },
    ] {
        assert_eq!(
            Encoded::of_under(&zone, limits).unwrap_err(),
            NotWritten::AboveLimit {
                records: exact.records,
                octets: exact.octets,
            }
        );
        assert!(matches!(read(limits), Err(SignedFileError::TooLarge)));
    }
    assert!(SignedFile::fits(1_000_000, 256 << 20));
    assert!(!SignedFile::fits(1_000_001, 256 << 20));
    assert!(!SignedFile::fits(1_000_000, (256 << 20) + 1));
}

/// A file longer than the largest one is judged by its magic and its form first, and nothing
/// after them is read.
#[test]
fn a_length_past_the_largest_file_reads_the_prefix_alone() {
    struct PrefixAlone(Vec<u8>, usize);
    impl std::io::Read for PrefixAlone {
        fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
            assert!(
                self.1 + out.len() <= 10,
                "a read past the magic and the form"
            );
            out.copy_from_slice(&self.0[self.1..self.1 + out.len()]);
            self.1 += out.len();
            Ok(out.len())
        }
    }
    let length = SignedFile::MAX_OCTETS + 2_000;
    let prefix = |form: u16| {
        let mut octets = b"TDRSIGN\0".to_vec();
        octets.extend_from_slice(&form.to_be_bytes());
        octets.extend_from_slice(&[0, 200]);
        PrefixAlone(octets, 0)
    };
    let error = SignedFile::read_from(&apex(), length, &mut prefix(1)).unwrap_err();
    assert!(matches!(error, SignedFileError::TooLarge), "{error}");
    assert_eq!(error.class(), FailureClass::Damaged);
    let error = SignedFile::read_from(&apex(), length, &mut prefix(2)).unwrap_err();
    assert!(matches!(error, SignedFileError::LaterForm(2)), "{error}");
    assert_eq!(error.class(), FailureClass::Foreign);
}

/// The form is all that a later form promises, so a file that ends right after it, or one octet
/// later, is no damage.
#[test]
fn a_later_form_that_ends_after_its_form_is_foreign() {
    for more in [&[][..], &[0]] {
        let mut file = b"TDRSIGN\0\0\x02".to_vec();
        file.extend_from_slice(more);
        for error in [
            refused(&file),
            super::Header::read_from(&mut &file[..]).unwrap_err(),
        ] {
            assert!(matches!(error, SignedFileError::LaterForm(2)), "{error}");
            assert_eq!(error.class(), FailureClass::Foreign);
        }
    }
}

/// A small deterministic generator, so a failure names its seed.
struct Draw(u64);

impl Draw {
    fn below(&mut self, limit: u64) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1);
        (self.0 >> 33) % limit
    }
}

/// Random signed zones of many record types come back through their files, and one version gives
/// one file.
#[test]
fn a_random_signed_zone_comes_back_through_its_file() {
    let types = [
        ("A 192.0.2.7", RecordType::A),
        ("AAAA 2001:db8::7", RecordType::AAAA),
        ("TXT \"a b\" \"C\"", RecordType::TXT),
        ("MX 10 Mail.Example.Test.", RecordType::MX),
        ("SRV 0 5 53 ns", RecordType::SRV),
        ("CAA 0 issue \"ca.example\"", RecordType::CAA),
        ("HTTPS 1 . alpn=h2", RecordType::HTTPS),
        ("TYPE65280 \\# 3 010203", RecordType::new(65_280)),
    ];
    for seed in 0..100_u64 {
        let mut draw = Draw(seed);
        let mut lines = String::new();
        let mut sets = Vec::new();
        for host in 0..draw.below(12) {
            let at = draw.below(types.len() as u64) as usize;
            let (data, rtype) = types[at];
            let owner = match draw.below(3) {
                0 => format!("H{host}"),
                1 => format!("*.h{host}"),
                _ => format!("h{host}.Deep"),
            };
            lines.push_str(&format!("{owner} IN {data}\n"));
            sets.push((format!("{owner}.example.test"), rtype));
        }
        let serial = 1 + draw.below(1_000) as u32;
        let zone = read_at(serial, &lines);
        let mut records = vec![dnskey(), rrsig("example.test", RecordType::SOA, 1)];
        for (owner, rtype) in &sets {
            if draw.below(4) != 0 {
                let mut fields = fitting(*rtype, 2);
                fields.octets = vec![3; 1 + draw.below(100) as usize];
                records.push(signature_of(owner, *rtype, fields));
            }
        }
        records.extend(signed_chain(&zone, key().key_tag(), 4));
        let served = soa(&zone, draw.below(u64::from(u32::MAX)) as u32);
        let signed = zone.clone().with_signed(served, records).unwrap();
        let file = file_of(&signed, &made());
        assert_eq!(file, file_of(&signed, &made()), "seed {seed}");
        let back = read(&file)
            .unwrap_or_else(|error| panic!("seed {seed}: {error}"))
            .onto(zone)
            .unwrap();
        assert_eq!(back.signed(), signed.signed(), "seed {seed}");
        assert_eq!(back.digest(), signed.digest(), "seed {seed}");
        assert_eq!(file_of(&back, &made()), file, "seed {seed}");
    }
}

/// The largest file that the reader takes: 1,000,000 records of 256 MiB, almost all of them
/// signatures, which the reader keeps. Run in a release build, alone:
/// `cargo test -p zone --release --lib largest -- --ignored --nocapture`.
#[test]
#[ignore = "takes a gigabyte and tens of seconds: run it alone in release"]
fn the_largest_file_reads_back() {
    let records = SignedFile::MAX_RECORDS;
    let soa = {
        let zone = source();
        soa(&zone, N)
    };
    let mut forms = vec![wire_form(&dnskey()), wire_form(&soa)];
    let signature = |host: u64, octets: usize| {
        let mut fields = fitting(RecordType::A, 1);
        fields.octets = vec![5; octets];
        wire_form(&signature_of(
            &format!("h{host:07}.example.test"),
            RecordType::A,
            fields,
        ))
    };
    let count = records - forms.len() as u64;
    let taken: u64 = forms.iter().map(|form| form.len() as u64).sum();
    let base = signature(0, 0).len() as u64;
    let spare = SignedFile::MAX_OCTETS - taken - count * base;
    let (each, mut more) = (spare / count, spare % count);
    for host in 0..count {
        let extra = u64::from(more > 0);
        more -= extra;
        forms.push(signature(host, usize::try_from(each + extra).unwrap()));
    }
    forms.sort();
    let octets: u64 = forms.iter().map(|form| form.len() as u64).sum();
    assert_eq!(
        (forms.len() as u64, octets),
        (records, SignedFile::MAX_OCTETS)
    );
    let file = crafted(forms);
    let started = std::time::Instant::now();
    let back = read(&file).unwrap();
    println!(
        "read {} records, {} octets in {:?}",
        back.header().records(),
        back.header().octets(),
        started.elapsed()
    );
    assert_eq!(back.overlay.len() as u64, records - 1);
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    for line in status.lines().filter(|line| line.starts_with("VmHWM")) {
        println!("{line} (the file of the test included)");
    }
}

/// A content digest of another name is no file of this zone.
#[test]
fn the_digest_of_the_body_is_the_digest_of_the_zone() {
    let zone = signed();
    let encoded = Encoded::of(&zone).unwrap();
    assert_eq!(encoded.version().digest, zone.digest());
    assert_ne!(encoded.version().digest, ContentDigest::new([0; 32]));
}
