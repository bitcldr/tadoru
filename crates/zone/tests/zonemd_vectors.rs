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
