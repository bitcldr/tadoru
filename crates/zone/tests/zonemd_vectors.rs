//! The example zones of RFC 8976 Appendix A, as files of `tests/data/zonemd/`, and the reader of
//! those files.
//!
//! Each file holds one record on each line, with every name in full, and a line that starts with
//! `;` is a comment. The reader below splits a line into its words, keeps a quoted word as one
//! word, and reads the data with `RData::from_text`. It is not the reader of a zone file, which
//! refuses DNSKEY, RRSIG and NSEC: the signed zone of A.4 holds them. A later task of `resolver`
//! reads the same files, with a copy of this reader.

#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::path::Path;

use dns_proto::text::Word;
use dns_proto::{Class, Name, RData, Record, RecordType, Ttl};
use zone::zonemd::{HashAlgorithm, simple_digest};
use zone::{Line, LineError, Problem, Zone, ZoneError, ZoneId, read_line};

/// The words of one line: a quoted word keeps its escapes and loses its quotes, and a bare word
/// ends at a blank.
fn words_of(line: &str) -> Vec<Word> {
    let mut words = Vec::new();
    let mut chars = line.chars().peekable();
    while let Some(&first) = chars.peek() {
        if first.is_ascii_whitespace() {
            chars.next();
            continue;
        }
        let quoted = first == '"';
        if quoted {
            chars.next();
        }
        let mut text = String::new();
        while let Some(char) = chars.next() {
            match char {
                '"' if quoted => break,
                '\\' => {
                    text.push(char);
                    text.extend(chars.next());
                }
                blank if !quoted && blank.is_ascii_whitespace() => break,
                other => text.push(other),
            }
        }
        words.push(Word::new(text, quoted));
    }
    words
}

/// The records of a file of `tests/data/zonemd/`, in the order of the file. `origin` completes a
/// relative name in the data, which the files do not hold.
fn read_vectors(file: &str, origin: &str) -> Vec<Record<'static>> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/data/zonemd")
        .join(file);
    let text = std::fs::read_to_string(&path).expect("the file of a test vector");
    let origin = Name::from_text(origin).expect("an origin");
    let mut records = Vec::new();
    for (at, line) in text.lines().enumerate() {
        if line.trim().is_empty() || line.starts_with(';') {
            continue;
        }
        let words = words_of(line);
        let [owner, ttl, class, rtype, data @ ..] = &words[..] else {
            panic!(
                "{file} line {}: an owner, a lifetime, a class and a type",
                at + 1
            );
        };
        assert!(
            owner.text().ends_with('.'),
            "{file} line {}: an owner in full",
            at + 1
        );
        assert_eq!(class.text(), "IN", "{file} line {}", at + 1);
        let owner = Name::from_text(owner.text()).expect("an owner");
        let ttl = Ttl::new(ttl.text().parse().expect("a lifetime")).expect("a lifetime");
        let rtype = RecordType::parse(rtype.text()).expect("a type");
        let rdata = RData::from_text(rtype, data, &origin)
            .unwrap_or_else(|error| panic!("{file} line {}: {error}", at + 1));
        records.push(Record::new(owner, Class::IN, ttl, rdata));
    }
    records
}

/// The wire form of data, whose bytes keep the case of each name.
fn wire_of(rdata: &RData<'_>) -> Vec<u8> {
    let mut wire = Vec::new();
    rdata.write(&mut wire);
    wire
}

/// The generic form of RFC 3597 section 5 of data: `\#`, its length and its octets in hex.
fn generic_of(rdata: &RData<'_>) -> String {
    let wire = wire_of(rdata);
    let hex: String = wire.iter().map(|byte| format!("{byte:02X}")).collect();
    format!("\\# {} {hex}", wire.len())
}

/// Each zone of Appendix A reads whole, with the count of records and the types that the RFC
/// prints.
#[test]
fn every_zone_of_appendix_a_reads() {
    let count = |records: &[Record<'static>], rtype: RecordType| {
        records
            .iter()
            .filter(|record| record.record_type() == rtype)
            .count()
    };
    for (file, origin, records, zonemd) in [
        ("a1-example.zone", "example.", 6, 1),
        ("a2-example.zone", "example.", 21, 2),
        ("a3-example.zone", "example.", 10, 4),
        ("a4-uri.arpa.zone", "uri.arpa.", 35, 1),
        ("a5-root-servers.net.zone", "root-servers.net.", 44, 1),
    ] {
        let read = read_vectors(file, origin);
        assert_eq!(read.len(), records, "{file}");
        assert_eq!(count(&read, RecordType::ZONEMD), zonemd, "{file}");
    }
    let a4 = read_vectors("a4-uri.arpa.zone", "uri.arpa.");
    for (rtype, expected) in [
        (RecordType::SOA, 1),
        (RecordType::NS, 5),
        (RecordType::MX, 1),
        (RecordType::DNSKEY, 3),
        (RecordType::NSEC, 5),
        (RecordType::NAPTR, 4),
        (RecordType::RRSIG, 15),
    ] {
        assert_eq!(count(&a4, rtype), expected, "{rtype}");
    }
    let a5 = read_vectors("a5-root-servers.net.zone", "root-servers.net.");
    assert_eq!(
        count(&a5, RecordType::SOA),
        2,
        "the SOA at the start and at the end"
    );
}

/// Each record of A.4 writes a wire form that reads back to the same octets, and a text form
/// that reads back to them too.
#[test]
fn each_record_of_a4_reads_and_writes_back_the_same_wire_form() {
    let origin = Name::from_text("uri.arpa.").unwrap();
    for record in read_vectors("a4-uri.arpa.zone", "uri.arpa.") {
        let rtype = record.record_type();
        let wire = wire_of(&record.rdata);
        let back = RData::parse(&wire, rtype, 0..wire.len()).expect("the wire form");
        assert_eq!(wire_of(&back), wire, "{rtype} through the wire");
        assert_eq!(back.into_owned(), record.rdata, "{rtype}");

        let written = record.rdata.to_string();
        let again = RData::from_text(rtype, &words_of(&written), &origin)
            .unwrap_or_else(|error| panic!("{rtype} wrote {written}: {error}"));
        assert_eq!(wire_of(&again), wire, "{rtype} wrote {written}");
    }
}

/// The fields of the signed records of A.4 are those that the RFC prints: the three keys have the
/// tags that the signatures name, each signature covers a set at its owner, its two times are
/// those of the RFC, and the NSEC of the apex names ZONEMD.
#[test]
fn the_signed_records_of_a4_hold_the_fields_of_the_rfc() {
    let records = read_vectors("a4-uri.arpa.zone", "uri.arpa.");
    let mut tags: Vec<(u16, u16)> = records
        .iter()
        .filter_map(|record| match &record.rdata {
            RData::Dnskey(key) => Some((key.flags().value(), key.key_tag())),
            _ => None,
        })
        .collect();
    tags.sort_unstable();
    assert_eq!(tags, [(256, 37444), (257, 12670), (257, 30577)]);

    for record in &records {
        let RData::Rrsig(signature) = &record.rdata else {
            continue;
        };
        assert!(
            tags.iter().any(|(_, tag)| *tag == signature.key_tag()),
            "{}",
            signature.key_tag()
        );
        assert!(
            records.iter().any(|other| other.name == record.name
                && other.record_type() == signature.type_covered()),
            "{} covers {}",
            record.name,
            signature.type_covered()
        );
        // 2021-02-17 23:24:40 and 2021-01-20 23:24:40 UTC.
        assert_eq!(signature.signature_expiration(), 1_613_604_280);
        assert_eq!(signature.signature_inception(), 1_611_185_080);
        assert_eq!(signature.signer_name().to_string(), "uri.arpa.");
        assert_eq!(
            signature.labels(),
            u8::try_from(record.name.label_count()).unwrap()
        );
        assert_eq!(signature.original_ttl(), record.ttl.seconds());
    }

    let apex = records
        .iter()
        .find_map(|record| match &record.rdata {
            RData::Nsec(nsec) if record.name.to_string() == "uri.arpa." => Some(nsec),
            _ => None,
        })
        .expect("the NSEC of the apex");
    assert_eq!(apex.next_domain_name.to_string(), "ftp.uri.arpa.");
    let types: Vec<RecordType> = apex.type_bit_maps.types().collect();
    assert_eq!(
        types,
        [
            RecordType::NS,
            RecordType::SOA,
            RecordType::MX,
            RecordType::RRSIG,
            RecordType::NSEC,
            RecordType::DNSKEY,
            RecordType::ZONEMD
        ]
    );
}

/// The reader of a zone file and the reader of a record line still refuse DNSKEY, RRSIG and NSEC,
/// in the text form of A.4 and in the generic form, by the name of the type and by its number,
/// though `RData::from_text` reads each of them. The same file less the line reads.
#[test]
fn the_reader_of_a_zone_file_still_refuses_the_three_signer_types() {
    let records = read_vectors("a4-uri.arpa.zone", "uri.arpa.");
    let apex = Name::from_text("uri.arpa.").unwrap();
    let head = "uri.arpa. 3600 IN SOA sns.dns.icann.org. noc.dns.icann.org. 2018100702 10800 3600 \
                1209600 3600\nuri.arpa. 86400 IN NS a.iana-servers.net.\n";
    let zone = |text: &str| Zone::read(ZoneId::new("uri-arpa").unwrap(), apex.clone(), text);
    assert!(zone(head).is_ok(), "the zone less the line");
    for rtype in [RecordType::DNSKEY, RecordType::RRSIG, RecordType::NSEC] {
        let record = records
            .iter()
            .find(|record| record.record_type() == rtype)
            .expect("a record of the type");
        let start = format!("{} {} IN", record.name, record.ttl.seconds());
        let generic = generic_of(&record.rdata);
        for line in [
            format!("{start} {rtype} {}", record.rdata),
            format!("{start} {rtype} {generic}"),
            format!("{start} TYPE{} {generic}", rtype.value()),
        ] {
            match zone(&format!("{head}{line}\n")) {
                Err(ZoneError::Line {
                    line: 3,
                    problem: Problem::SignedType { rtype: refused },
                    ..
                }) => assert_eq!(refused, rtype, "{line}"),
                other => panic!("{line}: {other:?}"),
            }
            match read_line(&line) {
                Ok(Line::Signed(refused)) => assert_eq!(refused, rtype, "{line}"),
                other => panic!("{line}: {other:?}"),
            }
        }
    }
    // A record line of a type that a zone holds still reads, so the refusal is the type's.
    assert!(matches!(
        read_line("uri.arpa. 600 IN MX 10 pechora.icann.org."),
        Ok(Line::Record { .. })
    ));
    assert!(matches!(
        read_line("uri.arpa. 600 IN MX 10"),
        Err(LineError::Record(Problem::MissingWords { .. }))
    ));
}

/// The digests that RFC 8976 Appendix A prints, copied from its text: the file, the apex, the
/// algorithm and the digest. The errata page of RFC 8976, read on 2026-11-30, holds one erratum,
/// 6425, held for a document update: the private record of A.3 with the algorithm SHA-384 holds
/// 20 octets, not 48. The digest leaves every apex ZONEMD out, so it changes none of these.
const APPENDIX_A: [(&str, &str, HashAlgorithm, &str); 6] = [
    (
        "a1-example.zone",
        "example.",
        HashAlgorithm::Sha384,
        "c68090d90a7aed716bc459f9340e3d7c1370d4d24b7e2fc3a1ddc0b9a87153b9a9713b3c9ae5cc27777f98b8e730044c",
    ),
    (
        "a2-example.zone",
        "example.",
        HashAlgorithm::Sha384,
        "a3b69bad980a3504e1cffcb0fd6397f93848071c93151f552ae2f6b1711d4bd2d8b39808226d7b9db71e34b72077f8fe",
    ),
    (
        "a3-example.zone",
        "example.",
        HashAlgorithm::Sha384,
        "62e6cf51b02e54b9b5f967d547ce43136792901f9f88e637493daaf401c92c279dd10f0edb1c56f8080211f8480ee306",
    ),
    (
        "a3-example.zone",
        "example.",
        HashAlgorithm::Sha512,
        "08cfa1115c7b948c4163a901270395ea226a930cd2cbcf2fa9a5e6eb85f37c8a4e114d884e66f176eab121cb02db7d652e0cc4827e7a3204f166b47e5613fd27",
    ),
    (
        "a4-uri.arpa.zone",
        "uri.arpa.",
        HashAlgorithm::Sha384,
        "0dbc3c4dbfd75777c12ca19c337854b1577799901307c482e9d91d5d15cd934d16319d98e30c4201cf25a1d5a0254960",
    ),
    (
        "a5-root-servers.net.zone",
        "root-servers.net.",
        HashAlgorithm::Sha384,
        "f1ca0ccd91bd5573d9f431c00ee0101b2545c97602be0a978a3b11dbfc1c776d5b3e86ae3d973d6b5349ba7f04340f79",
    ),
];

fn hex(octets: &[u8]) -> String {
    octets.iter().map(|octet| format!("{octet:02x}")).collect()
}

fn digest_of(apex: &str, records: &[Record<'static>], algorithm: HashAlgorithm) -> String {
    hex(&simple_digest(
        &Name::from_text(apex).unwrap(),
        records,
        algorithm,
    ))
}

/// Each digest of Appendix A, by the algorithm that the RFC names for it: A.2 straight from its
/// records, its duplicate, its hidden record and its record outside the zone among them, and A.5
/// in the form of a transfer, with its SOA twice. The apex ZONEMD of the file holds the same
/// digest, so the file and the text of the RFC agree.
#[test]
fn the_digests_of_appendix_a_are_those_that_the_rfc_prints() {
    for (file, apex, algorithm, expected) in APPENDIX_A {
        let records = read_vectors(file, apex);
        assert_eq!(
            digest_of(apex, &records, algorithm),
            expected,
            "{file} {algorithm:?}"
        );
        let apex = Name::from_text(apex).unwrap();
        let held = records.iter().any(|record| match &record.rdata {
            RData::Zonemd(zonemd) => {
                record.name == apex
                    && zonemd.scheme() == 1
                    && zonemd.algorithm() == algorithm.value()
                    && hex(zonemd.digest()) == expected
            }
            _ => false,
        });
        assert!(held, "{file}: the apex ZONEMD of {algorithm:?}");
    }
}

/// xorshift64 of a fixed seed, so a failure names the same case on each run.
struct Draw(u64);

impl Draw {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, bound: usize) -> usize {
        usize::try_from(self.next() % u64::try_from(bound).unwrap()).unwrap()
    }
}

/// `name` with the case of each ASCII letter drawn anew.
fn recased(draw: &mut Draw, name: &Name<'_>) -> Name<'static> {
    let text: String = name
        .to_string()
        .chars()
        .map(|char| match draw.next() % 2 {
            0 => char.to_ascii_uppercase(),
            _ => char.to_ascii_lowercase(),
        })
        .collect();
    Name::from_text(&text).unwrap()
}

/// For each zone of Appendix A, in many draws: the records in another order, each owner in
/// another case, and copies of some records at their lifetime or a higher one. The digest stays
/// the one that the RFC prints.
#[test]
fn the_digest_stays_for_another_order_another_case_of_an_owner_and_a_duplicate() {
    let mut draw = Draw(0x9e37_79b9_7f4a_7c15);
    for (file, apex, algorithm, expected) in APPENDIX_A {
        let records = read_vectors(file, apex);
        for round in 0..64 {
            let mut drawn = records.clone();
            for at in (1..drawn.len()).rev() {
                drawn.swap(at, draw.below(at + 1));
            }
            for record in &mut drawn {
                record.name = recased(&mut draw, &record.name);
            }
            for _ in 0..1 + draw.below(4) {
                let mut twin = drawn[draw.below(drawn.len())].clone();
                twin.ttl =
                    Ttl::new(twin.ttl.seconds() + u32::try_from(draw.below(3)).unwrap()).unwrap();
                let place = draw.below(drawn.len() + 1);
                drawn.insert(place, twin);
            }
            assert_eq!(
                digest_of(apex, &drawn, algorithm),
                expected,
                "{file} round {round}"
            );
        }
    }
}

/// The ZONEMD of the apex of A.4 and the RRSIG of the apex that covers it: each one taken out, a
/// digest, a serial or a lifetime changed, another record of each pair added, and the owner of
/// either in capitals. The digest stays. The control: the same changes of the RRSIG that covers
/// the SOA each change the digest.
#[test]
fn the_digest_stays_for_a_change_of_the_apex_zonemd_or_of_the_apex_rrsig_that_covers_it() {
    let (file, apex, algorithm, expected) = APPENDIX_A[4];
    let records = read_vectors(file, apex);
    let covers = |record: &Record<'_>, rtype: RecordType| match &record.rdata {
        RData::Rrsig(signature) => signature.type_covered() == rtype,
        _ => false,
    };
    let is_zonemd = |record: &Record<'_>| record.record_type() == RecordType::ZONEMD;
    let flipped = |rdata: &RData<'static>, from_end: usize| {
        let mut wire = wire_of(rdata);
        let at = wire.len() - from_end;
        wire[at] ^= 0x01;
        RData::parse(&wire, rdata.record_type(), 0..wire.len())
            .unwrap()
            .into_owned()
    };
    let changes = |pick: &dyn Fn(&Record<'_>) -> bool| {
        let at = records.iter().position(pick).unwrap();
        let mut each = Vec::new();
        let mut gone = records.clone();
        gone.remove(at);
        each.push(("taken out", gone));
        for from_end in [1, 20] {
            let mut changed = records.clone();
            changed[at].rdata = flipped(&records[at].rdata, from_end);
            each.push(("data changed", changed));
        }
        let mut longer = records.clone();
        longer[at].ttl = Ttl::new(records[at].ttl.seconds() + 1).unwrap();
        each.push(("lifetime changed", longer));
        let mut capitals = records.clone();
        capitals[at].name = Name::from_text("URI.ARPA.").unwrap();
        capitals[at].rdata = flipped(&records[at].rdata, 1);
        each.push(("owner in capitals, data changed", capitals));
        each
    };
    let mut cases = changes(&is_zonemd);
    cases.extend(changes(&|record| covers(record, RecordType::ZONEMD)));
    // The record in place of the apex ZONEMD, and a second record beside it: a serial that is not
    // that of the SOA, the same pair, another algorithm and a private scheme.
    let zonemd_at = records.iter().position(is_zonemd).unwrap();
    for (serial, scheme, algorithm) in [(1, 1, 1), (2018100702, 1, 2), (2018100702, 241, 1)] {
        let line = format!("{serial} {scheme} {algorithm} {}", "ab".repeat(48));
        let rdata = RData::from_text(RecordType::ZONEMD, &words_of(&line), &Name::root()).unwrap();
        let mut instead = records.clone();
        instead[zonemd_at].rdata = rdata.clone();
        cases.push(("the apex ZONEMD replaced", instead));
        let mut more = records.clone();
        more.push(Record::new(
            Name::from_text("Uri.Arpa.").unwrap(),
            Class::IN,
            Ttl::new(60).unwrap(),
            rdata,
        ));
        cases.push(("another apex ZONEMD", more));
    }
    for (what, case) in &cases {
        assert_ne!(case, &records, "{what}");
        assert_eq!(digest_of(apex, case, algorithm), expected, "{what}");
    }
    for (what, case) in changes(&|record| covers(record, RecordType::SOA)) {
        assert_ne!(
            digest_of(apex, &case, algorithm),
            expected,
            "the RRSIG of the SOA, {what}"
        );
    }
}

/// `rdata` with one octet changed, as near its end as a change still reads by its type and gives
/// other canonical data, or `None` where no such octet is found.
fn changed_data(rdata: &RData<'static>) -> Option<RData<'static>> {
    let canonical = |rdata: &RData<'_>| {
        let mut octets = Vec::new();
        rdata.write_canonical(&mut octets).map(|()| octets).ok()
    };
    let wire = wire_of(rdata);
    let before = canonical(rdata);
    (0..wire.len()).rev().find_map(|at| {
        let mut changed = wire.clone();
        changed[at] ^= 0x01;
        let parsed = RData::parse(&changed, rdata.record_type(), 0..changed.len()).ok()?;
        (canonical(&parsed) != before).then(|| parsed.into_owned())
    })
}

/// For each zone of Appendix A, each record that the digest takes, alone of its kind: the digest
/// changes where the record is taken out, where its data changes, and where its lifetime
/// changes. It changes where a record is added below the apex too, and where a ZONEMD below the
/// apex of A.2, or an RRSIG there that covers it, changes.
#[test]
fn the_digest_changes_for_each_record_added_taken_out_or_changed() {
    let mut checked = 0;
    for (file, apex, algorithm, expected) in APPENDIX_A {
        let records = read_vectors(file, apex);
        let zone = Name::from_text(apex).unwrap();
        for (at, record) in records.iter().enumerate() {
            let left_out = record.name == zone
                && (record.record_type() == RecordType::ZONEMD
                    || matches!(&record.rdata, RData::Rrsig(signature)
                        if signature.type_covered() == RecordType::ZONEMD));
            let twin = records.iter().enumerate().any(|(other, held)| {
                other != at
                    && held.name == record.name
                    && wire_of(&held.rdata) == wire_of(&record.rdata)
            });
            if left_out || twin || !record.name.is_subdomain_of(&zone) {
                continue;
            }
            let mut gone = records.clone();
            gone.remove(at);
            assert_ne!(
                digest_of(apex, &gone, algorithm),
                expected,
                "{file}: {record} out"
            );

            let mut longer = records.clone();
            longer[at].ttl = Ttl::new(record.ttl.seconds() + 1).unwrap();
            assert_ne!(
                digest_of(apex, &longer, algorithm),
                expected,
                "{file}: {record} lifetime"
            );

            let mut changed = records.clone();
            changed[at].rdata = changed_data(&record.rdata)
                .unwrap_or_else(|| panic!("{file}: no change of the data of {record}"));
            assert_ne!(
                digest_of(apex, &changed, algorithm),
                expected,
                "{file}: {record} data"
            );
            checked += 1;
        }
        let mut added = records.clone();
        added.push(Record::new(
            Name::from_text(&format!("added.{apex}")).unwrap(),
            Class::IN,
            Ttl::new(300).unwrap(),
            RData::from_text(RecordType::A, &words_of("192.0.2.1"), &Name::root()).unwrap(),
        ));
        assert_ne!(
            digest_of(apex, &added, algorithm),
            expected,
            "{file}: added"
        );
    }
    // Every record of the five zones, A.3 once for each algorithm, less the apex ZONEMD records,
    // the apex RRSIG of A.4 that covers ZONEMD, the record outside the zone and the two copies of
    // the duplicate of A.2, and the two copies of the SOA of A.5.
    assert_eq!(
        checked,
        (6 - 1) + (21 - 1 - 1 - 2) + 2 * (10 - 4) + (35 - 2) + (44 - 1 - 2)
    );

    // The ZONEMD below the apex of A.2 is an ordinary record, and so is an RRSIG there that covers
    // it, here the apex RRSIG of A.4 that covers ZONEMD, moved below the apex of A.2.
    let (file, apex, algorithm, expected) = APPENDIX_A[1];
    let records = read_vectors(file, apex);
    let below = Name::from_text("non-apex.example.").unwrap();
    let at = records
        .iter()
        .position(|record| record.name == below && record.record_type() == RecordType::ZONEMD)
        .unwrap();
    let mut changed = records.clone();
    changed[at].rdata = changed_data(&records[at].rdata).unwrap();
    assert_ne!(
        digest_of(apex, &changed, algorithm),
        expected,
        "the ZONEMD below the apex"
    );
    let signature = read_vectors("a4-uri.arpa.zone", "uri.arpa.")
        .into_iter()
        .find(|record| {
            matches!(&record.rdata, RData::Rrsig(signature)
                if signature.type_covered() == RecordType::ZONEMD)
        })
        .unwrap();
    let mut signed = records.clone();
    signed.push(Record::new(
        below.clone(),
        Class::IN,
        signature.ttl,
        signature.rdata.clone(),
    ));
    let with_signature = digest_of(apex, &signed, algorithm);
    assert_ne!(
        with_signature, expected,
        "an RRSIG below the apex that covers ZONEMD"
    );
    let last = signed.len() - 1;
    signed[last].rdata = changed_data(&signature.rdata).unwrap();
    assert_ne!(
        digest_of(apex, &signed, algorithm),
        with_signature,
        "that RRSIG changed"
    );
}
