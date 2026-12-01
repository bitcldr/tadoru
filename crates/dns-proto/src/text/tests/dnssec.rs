//! The text forms of DNSKEY, RRSIG and NSEC (RFC 4034 sections 2.2, 3.2 and 4.2).

use super::{origin, read, refusal, round_trip};
use crate::text::{TextError, Word};
use crate::{Algorithm, Dnskey, DnskeyFlags, Name, Nsec, RData, RecordType, Rrsig, TypeBitmap};

/// The key of the example of RFC 4034 section 2.3, as the RFC splits it over seven words.
const RFC_KEY: &str = "AQPSKmynfzW4kyBv015MUG2DeIQ3 Cbl+BBZH4b/0PY1kxkmvHjcZc8no \
                       kfzj31GajIQKY+5CptLr3buXA10h WqTkF7H6RfoRqXQeogmMHfpftf6z \
                       Mv1LyBUgia7za6ZEzOJBOztyvhjL 742iU/TpPSEDhm2SNKLijfUppn1U aNvv4w==";

/// The signature of the example of RFC 4034 section 3.3, over five words.
const RFC_SIGNATURE: &str = "oJB1W6WNGv+ldvQ3WDG0MQkg5IEhjRip8WTr PYGv07h108dUKGMeDPKijVCHX3DDKdfb+v6o \
                             B9wfuh3DTJXUAfI/M0zmO/zz8bW0Rznl8O3t GNazPwQKkRN20XPXV6nwwfoXmJQbsLNrLfkG \
                             J5D6fwFm8nN+6pBzeDQfsS3Ap3o=";

fn key(text: &str) -> Dnskey<'static> {
    match read(RecordType::DNSKEY, text) {
        RData::Dnskey(key) => key,
        other => panic!("{text} read as {other:?}"),
    }
}

fn signature(text: &str) -> Rrsig<'static> {
    match read(RecordType::RRSIG, text) {
        RData::Rrsig(signature) => signature,
        other => panic!("{text} read as {other:?}"),
    }
}

fn nsec(text: &str) -> Nsec<'static> {
    match read(RecordType::NSEC, text) {
        RData::Nsec(nsec) => nsec,
        other => panic!("{text} read as {other:?}"),
    }
}

/// The wire form of data, whose bytes keep the case of each name.
fn wire_of(rdata: &RData<'_>) -> Vec<u8> {
    let mut wire = Vec::new();
    rdata.write(&mut wire);
    wire
}

/// The key of RFC 4034 section 2.3 reads over its seven words, with the tag 2642 that the
/// signature of section 3.3 names it by. The base64 joins before it is read, so another split of
/// the same text reads the same key, and the algorithm reads as its mnemonic too.
#[test]
fn the_key_of_rfc_4034_reads_from_its_text_form() {
    let example = key(&format!("256 3 5 {RFC_KEY}"));
    assert_eq!(example.flags(), DnskeyFlags::new(256));
    assert_eq!(example.protocol(), 3);
    assert_eq!(example.algorithm(), Algorithm::RSASHA1);
    assert_eq!(example.key_tag(), 2642);
    let joined: String = RFC_KEY.split_whitespace().collect();
    assert_eq!(key(&format!("256 3 5 {joined}")), example);
    let (head, tail) = joined.split_at(5);
    assert_eq!(key(&format!("256 3 RSASHA1 {head} {tail}")), example);
    assert_eq!(key(&format!("256 3 rsasha1 {joined}")), example);
    // The wire form: the flags, the protocol, the algorithm, then the key (RFC 4034 section 2.1).
    assert_eq!(
        wire_of(&read(RecordType::DNSKEY, "257 3 8 AwEAAQ==")),
        [0x01, 0x01, 3, 8, 3, 1, 0, 1]
    );
}

/// The signature of RFC 4034 section 3.3 reads over its five words, with the two times in the
/// form `YYYYMMDDHHmmSS` and as seconds since 1970, which give the same record.
#[test]
fn the_signature_of_rfc_4034_reads_from_its_text_form() {
    let example = signature(&format!(
        "A 5 3 86400 20030322173103 20030220173103 2642 example.com. {RFC_SIGNATURE}"
    ));
    assert_eq!(example.type_covered(), RecordType::A);
    assert_eq!(example.algorithm(), Algorithm::RSASHA1);
    assert_eq!(example.labels(), 3);
    assert_eq!(example.original_ttl(), 86_400);
    assert_eq!(example.signature_expiration(), 1_048_354_263);
    assert_eq!(example.signature_inception(), 1_045_762_263);
    assert_eq!(example.key_tag(), 2642);
    assert_eq!(example.signer_name().to_string(), "example.com.");
    assert_eq!(
        signature(&format!(
            "A RSASHA1 3 86400 1048354263 1045762263 2642 example.com. {RFC_SIGNATURE}"
        )),
        example
    );
    // The wire form, by hand from RFC 4034 section 3.1: the type covered, the algorithm, the
    // labels, the original lifetime, the two times, the key tag, the signer, the signature.
    let mut wire = vec![0, 1, 5, 3];
    for number in [86_400u32, 0x3e7c_9dd7, 0x3e55_10d7] {
        wire.extend(number.to_be_bytes());
    }
    wire.extend([0x0a, 0x52]);
    wire.extend(b"\x07example\x03com\x00");
    wire.extend([1, 2, 3]);
    assert_eq!(
        wire_of(&read(
            RecordType::RRSIG,
            "A 5 3 86400 20030322173103 20030220173103 2642 example.com. AQID"
        )),
        wire
    );
}

/// The NSEC of RFC 4034 section 4.3 reads into the 37 octets of its bitmap. The types read in any
/// order and case, by name or in the form `TYPE1234`, and a type named twice is one bit.
#[test]
fn the_nsec_of_rfc_4034_reads_from_its_text_form() {
    let mut bitmap = vec![0x00, 0x06, 0x40, 0x01, 0x00, 0x00, 0x00, 0x03, 0x04, 0x1b];
    bitmap.extend([0; 26]);
    bitmap.push(0x20);
    let example = nsec("host.example.com. A MX RRSIG NSEC TYPE1234");
    assert_eq!(example.type_bit_maps.as_bytes(), bitmap);
    assert_eq!(example.next_domain_name.to_string(), "host.example.com.");
    assert_eq!(
        nsec("host.example.com. TYPE1234 nsec rrsig mx a A TYPE1"),
        example
    );
    assert_eq!(
        nsec("host.example.com. TYPE1 TYPE15 TYPE46 TYPE47 TYPE1234"),
        example
    );
    let mut wire = b"\x04host\x07example\x03com\x00".to_vec();
    wire.extend(&bitmap);
    assert_eq!(
        wire_of(&read(
            RecordType::NSEC,
            "host.example.com. A MX RRSIG NSEC TYPE1234"
        )),
        wire
    );
    // A name alone is a bitmap of no types, and a relative name takes the origin.
    let empty = nsec("host");
    assert!(empty.type_bit_maps.as_bytes().is_empty());
    assert_eq!(
        empty.next_domain_name,
        Name::from_text("host.home.arpa.").unwrap()
    );
}

/// Each form of the three types reads what it writes.
#[test]
fn each_dnssec_type_round_trips() {
    round_trip(RecordType::DNSKEY, &format!("256 3 5 {RFC_KEY}"));
    round_trip(
        RecordType::DNSKEY,
        "257 3 15 AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",
    );
    round_trip(RecordType::DNSKEY, "0 0 0 AA==");
    round_trip(
        RecordType::RRSIG,
        &format!("A 5 3 86400 20030322173103 20030220173103 2642 example.com. {RFC_SIGNATURE}"),
    );
    round_trip(RecordType::RRSIG, "TYPE65000 253 0 0 0 4294967295 0 . AQID");
    round_trip(
        RecordType::RRSIG,
        "NSEC 8 2 3600 1 2 3 Signer.Example. AA==",
    );
    round_trip(
        RecordType::NSEC,
        "host.example.com. A MX RRSIG NSEC TYPE1234",
    );
    round_trip(RecordType::NSEC, "next TYPE0 TYPE65535 ZONEMD");
    round_trip(RecordType::NSEC, "Next.Example.");
    round_trip(RecordType::NSEC, ".");
    // The data reads back to the same octets as well, so a name that lost its case would show.
    for (rtype, text) in [
        (
            RecordType::RRSIG,
            "NSEC 8 2 3600 1 2 3 Signer.Example. AA==",
        ),
        (RecordType::NSEC, "Next.Example. A"),
        (RecordType::DNSKEY, "257 3 8 AwEAAQ=="),
    ] {
        let first = read(rtype, text);
        let again = read(rtype, &first.to_string());
        assert_eq!(wire_of(&again), wire_of(&first), "{text}");
    }
    assert_eq!(
        wire_of(&read(
            RecordType::RRSIG,
            "NSEC 8 2 3600 1 2 3 Signer.Example. AA=="
        ))[18..34],
        *b"\x06Signer\x07Example\x00"
    );
}

/// A time reads as `YYYYMMDDHHmmSS` from 1970 to the last second of the field in 2106, and as a
/// number of seconds. A date that is not one, a time out of the range, and text of another shape
/// are refused.
#[test]
fn a_time_of_a_signature_reads_in_both_forms_and_refuses_the_rest() {
    let at = |time: &str| {
        signature(&format!("A 8 2 300 {time} 0 1 example.com. AQID")).signature_expiration()
    };
    for (time, seconds) in [
        ("19700101000000", 0),
        ("19700101000001", 1),
        ("21060207062815", u32::MAX),
        ("20000229120000", 951_825_600),
        ("20240229000000", 1_709_164_800),
        ("20210217232440", 1_613_604_280),
        ("0", 0),
        ("4294967295", u32::MAX),
        ("1613604280", 1_613_604_280),
        ("0000000001", 1),
    ] {
        assert_eq!(at(time), seconds, "{time}");
    }
    let refused = |time: &str| {
        refusal(
            RecordType::RRSIG,
            &format!("A 8 2 300 {time} 0 1 example.com. AQID"),
        )
    };
    for time in [
        "21060207062816",
        "19691231235959",
        "99991231235959",
        "00000000000000",
        "20210229000000",
        "21000229000000",
        "20240230000000",
        "20210431000000",
        "20211301000000",
        "20210001000000",
        "20210100000000",
        "20210101240000",
        "20210101006000",
        "20210101000060",
        "4294967296",
        "2021010100000",
        "202101010000000",
        "+1613604280",
        "-1",
        "1613604280x",
        "2021-01-01",
    ] {
        assert!(
            matches!(refused(time), TextError::BadTime { .. }),
            "{time}: {:?}",
            refused(time)
        );
    }
    assert_eq!(
        RData::from_text(
            RecordType::RRSIG,
            &[
                Word::new("A", false),
                Word::new("8", false),
                Word::new("2", false),
                Word::new("300", false),
                Word::new("20210101000000", true),
                Word::new("0", false),
                Word::new("1", false),
                Word::new("example.com.", false),
                Word::new("AQID", false),
            ],
            &origin()
        ),
        Err(TextError::QuotedWord)
    );
}

/// Every second of the field writes a date that reads back to it, at the edges and at a stride
/// over the whole range, and the date reads to the same second as the number.
#[test]
fn every_time_of_a_signature_writes_a_date_that_reads_back() {
    let edges = [
        0,
        1,
        59,
        60,
        86_399,
        86_400,
        951_825_599,
        951_825_600,
        u32::MAX - 1,
        u32::MAX,
    ];
    let stride = (0..=u32::MAX).step_by(65_521);
    for seconds in edges.into_iter().chain(stride) {
        let written = RData::Rrsig(Rrsig::new(
            RecordType::A,
            Algorithm::ECDSAP256SHA256,
            2,
            300,
            seconds,
            seconds,
            1,
            Name::from_text("example.com.").unwrap(),
            vec![1, 2, 3],
        ));
        let text = written.to_string();
        let date = text.split(' ').nth(4).unwrap();
        assert_eq!(date.len(), 14, "{seconds} wrote {text}");
        assert_eq!(read(RecordType::RRSIG, &text), written, "{text}");
        let by_number = text.replacen(date, &seconds.to_string(), 2);
        assert_eq!(read(RecordType::RRSIG, &by_number), written, "{by_number}");
    }
}

/// The words of a key that are not its form are refused, each for its reason.
#[test]
fn a_key_that_is_not_one_is_refused() {
    let refused = |text: &str| refusal(RecordType::DNSKEY, text);
    assert!(matches!(refused("256 3 8"), TextError::MissingWords { .. }));
    assert!(matches!(refused(""), TextError::MissingWords { .. }));
    assert!(matches!(
        refused("65536 3 8 AQID"),
        TextError::BadNumber { .. }
    ));
    assert!(matches!(
        refused("256 256 8 AQID"),
        TextError::BadNumber { .. }
    ));
    assert!(matches!(refused("x 3 8 AQID"), TextError::BadNumber { .. }));
    assert!(matches!(
        refused("256 3 NOPE AQID"),
        TextError::BadAlgorithm { .. }
    ));
    assert!(matches!(
        refused("256 3 8 AQI"),
        TextError::BadBase64 { .. }
    ));
    assert!(matches!(
        refused("256 3 8 AQ== AQID"),
        TextError::BadBase64 { .. }
    ));
    assert!(matches!(
        refused("256 3 8 AQ!D"),
        TextError::BadBase64 { .. }
    ));
    assert!(matches!(
        refused("256 3 8 AR=="),
        TextError::BadBase64 { .. }
    ));
    assert!(matches!(
        refused(r#"256 3 8 "AQID""#),
        TextError::QuotedWord
    ));
    // A key that fills the record data to its limit reads. One octet more is refused, and so is
    // text that is longer than any key that fits, which stops before the rest is joined. Each
    // refusal names the size of the record data.
    let words_of =
        |count: usize, last: &str| format!("256 3 8 {} {last}", vec!["AAAA"; count].join(" "));
    let RData::Dnskey(full) = read(RecordType::DNSKEY, &words_of(21_843, "AAA=")) else {
        panic!("a key");
    };
    assert_eq!(4 + full.public_key().len(), RData::MAX_LEN);
    let too_long = |bytes: usize| TextError::RdataTooLong {
        bytes,
        limit: RData::MAX_LEN,
    };
    assert_eq!(refused(&words_of(21_843, "AAAA")), too_long(4 + 65_532));
    assert_eq!(refused(&words_of(21_844, "AAAA")), too_long(4 + 65_533));
    assert_eq!(refused(&words_of(21_843, "AAAAA")), too_long(4 + 65_533));
}

/// The limit of the record data counts the signer of an RRSIG. With a signer of 255 octets, a
/// signature that fills the data to 65,535 octets reads, and one octet more is refused, with the
/// size of the data that it would make.
#[test]
fn the_signer_counts_in_the_limit_of_a_signature() {
    let signer = format!("{a}.{a}.{a}.{b}.", a = "a".repeat(63), b = "b".repeat(61));
    assert_eq!(Name::from_text(&signer).unwrap().wire_len(), 255);
    let fits = 65_535 - 18 - 255;
    assert_eq!(fits % 3, 0);
    let groups = vec!["AAAA"; fits / 3].join(" ");
    let RData::Rrsig(full) = read(
        RecordType::RRSIG,
        &format!("A 8 5 300 1 0 1 {signer} {groups}"),
    ) else {
        panic!("a signature");
    };
    assert_eq!(full.signature().len(), fits);
    assert_eq!(18 + 255 + full.signature().len(), RData::MAX_LEN);
    assert_eq!(
        refusal(
            RecordType::RRSIG,
            &format!("A 8 5 300 1 0 1 {signer} {groups} AA==")
        ),
        TextError::RdataTooLong {
            bytes: 65_536,
            limit: RData::MAX_LEN
        }
    );
}

/// The words of a signature that are not its form are refused, each for its reason.
#[test]
fn a_signature_that_is_not_one_is_refused() {
    let refused = |text: &str| refusal(RecordType::RRSIG, text);
    let good = "A 8 2 300 1 0 1 example.com. AQID";
    assert!(matches!(read(RecordType::RRSIG, good), RData::Rrsig(_)));
    for (text, expected) in [
        ("A 8 2 300 1 0 1 example.com.", "missing"),
        ("A 8 2 300 1 0 1", "missing"),
        ("NOPE 8 2 300 1 0 1 example.com. AQID", "type"),
        ("TYPE65536 8 2 300 1 0 1 example.com. AQID", "type"),
        ("A NOPE 2 300 1 0 1 example.com. AQID", "algorithm"),
        ("A 8 256 300 1 0 1 example.com. AQID", "number"),
        ("A 8 2 1h 1 0 1 example.com. AQID", "number"),
        ("A 8 2 4294967296 1 0 1 example.com. AQID", "number"),
        ("A 8 2 300 1 0 65536 example.com. AQID", "number"),
        ("A 8 2 300 1 0 1 bad..name. AQID", "name"),
        ("A 8 2 300 1 0 1 example.com. AQI", "base64"),
    ] {
        let error = refused(text);
        let kind = match error {
            TextError::MissingWords { .. } => "missing",
            TextError::BadType { .. } => "type",
            TextError::BadAlgorithm { .. } => "algorithm",
            TextError::BadNumber { .. } => "number",
            TextError::BadName { .. } => "name",
            TextError::BadBase64 { .. } => "base64",
            _ => "other",
        };
        assert_eq!(kind, expected, "{text}: {error:?}");
    }
}

/// The words of an NSEC that are not its form are refused: no name, a word that is no type, and a
/// quoted word.
#[test]
fn an_nsec_that_is_not_one_is_refused() {
    let refused = |text: &str| refusal(RecordType::NSEC, text);
    assert!(matches!(refused(""), TextError::MissingWords { .. }));
    assert_eq!(
        refused("host A NOPE"),
        TextError::BadType {
            word: String::from("NOPE")
        }
    );
    assert!(matches!(
        refused("host A TYPE65536"),
        TextError::BadType { .. }
    ));
    assert!(matches!(
        refused("host A TYPE+1"),
        TextError::BadType { .. }
    ));
    assert!(matches!(refused(r#"host "A""#), TextError::QuotedWord));
    assert!(matches!(refused("bad..name. A"), TextError::BadName { .. }));
}

/// An NSEC whose bitmap is not the shortest of its types, with a window whose octets are all zero
/// or a zero octet at its end, which a sender must not write and a reader takes, has no text form
/// that gives its octets back. So it writes the generic form, which reads back to the same octets. An NSEC
/// with the shortest bitmap writes its text form.
#[test]
fn an_nsec_with_a_bitmap_that_is_not_the_shortest_writes_the_generic_form() {
    let next = b"\x04host\x00";
    for bitmap in [
        &[0x00, 0x02, 0x40, 0x00][..],
        &[0x00, 0x01, 0x00],
        &[0x00, 0x01, 0x40, 0x01, 0x01, 0x00],
    ] {
        let mut data = next.to_vec();
        data.extend(bitmap);
        let rdata = RData::parse(&data, RecordType::NSEC, 0..data.len()).unwrap();
        assert!(matches!(rdata, RData::Nsec(_)), "{bitmap:02x?}");
        let written = rdata.to_string();
        assert!(written.starts_with(r"\# "), "{bitmap:02x?} wrote {written}");
        assert_eq!(
            wire_of(&read(RecordType::NSEC, &written)),
            data,
            "{written}"
        );
    }
    let shortest = nsec("host. A");
    let shown = RData::Nsec(shortest.clone()).to_string();
    assert_eq!(shown, "host. A");
    let bitmap = TypeBitmap::new(vec![0x00, 0x01, 0x40]).unwrap();
    assert_eq!(shortest.type_bit_maps, bitmap);
}
