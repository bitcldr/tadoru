use dns_proto::{Class, Name, RData, Record, RecordType, Ttl};

use super::*;
use crate::master::HELD;

/// The octets of `hex`, two digits to an octet.
fn octets(hex: &str) -> Vec<u8> {
    assert_eq!(hex.len() % 2, 0, "{hex}");
    (0..hex.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&hex[at..at + 2], 16).unwrap())
        .collect()
}

/// The data of `rtype` read from `wire` as a reply holds it, owned.
fn data(rtype: RecordType, wire: &[u8]) -> RData<'static> {
    RData::parse(wire, rtype, 0..wire.len())
        .unwrap_or_else(|error| panic!("{rtype} {wire:02X?}: {error}"))
        .into_owned()
}

/// The name of the wire form `wire`, owned.
fn name(wire: &[u8]) -> Name<'static> {
    Name::parse(wire, 0).unwrap().0.into_owned()
}

/// A record of class IN at `owner` with a lifetime of 300 and the data of `rtype` in `hex`.
fn record_at(owner: Name<'static>, rtype: RecordType, hex: &str) -> Record<'static> {
    Record::new(
        owner,
        Class::IN,
        Ttl::new(300).unwrap(),
        data(rtype, &octets(hex)),
    )
}

/// A record at `x.example.`.
fn record(rtype: RecordType, hex: &str) -> Record<'static> {
    record_at(Name::from_text("x.example.").unwrap(), rtype, hex)
}

/// The octets of data with every name in full and in its case.
fn wire(rdata: &RData<'_>) -> Vec<u8> {
    let mut out = Vec::new();
    rdata.write(&mut out);
    out
}

/// Whether `line`, read by the reader of the change of records, is `record`: the owner in its
/// case, the lifetime, the type and the octets of the data.
fn reads_as(line: &str, record: &Record<'_>) -> bool {
    match read_line(line) {
        Ok(Line::Record {
            owner,
            lifetime,
            rdata,
        }) => {
            owner.eq_exact(&record.name)
                && lifetime == Some(record.ttl)
                && rdata.record_type() == record.record_type()
                && wire(&rdata) == wire(&record.rdata)
        }
        _ => false,
    }
}

/// `record` gives `line`, and `line` reads back as `record`.
fn gives(record: &Record<'_>, line: &str) {
    assert_eq!(record_line(record).as_deref(), Ok(line));
    assert!(reads_as(line, record), "{line}: {:?}", read_line(line));
}

/// The data of a record of each type of `HELD`, in octets, with the line that the record gives.
/// The SOA gives no line, so its row holds the line of the export.
const EACH_HELD: [(RecordType, &str, &str); 23] = [
    (
        RecordType::SOA,
        "026E73076578616D706C65000561646D696E076578616D706C650000000007\
         00000E100000025800093A800000012C",
        "x.example. 300 IN SOA ns.example. admin.example. 7 3600 600 604800 300",
    ),
    (
        RecordType::NS,
        "026E73076578616D706C6500",
        "x.example. 300 IN NS ns.example.",
    ),
    (
        RecordType::DS,
        "30390D023E8A8FB6A1E2D9F8C9A0B1C2D3E4F5061728394A5B6C7D8E9F00112233445566",
        "x.example. 300 IN DS 12345 13 2 \
         3E8A8FB6A1E2D9F8C9A0B1C2D3E4F5061728394A5B6C7D8E9F00112233445566",
    ),
    (RecordType::A, "C0000201", "x.example. 300 IN A 192.0.2.1"),
    (
        RecordType::AAAA,
        "20010DB8000000000000000000000001",
        "x.example. 300 IN AAAA 2001:db8::1",
    ),
    (
        RecordType::CNAME,
        "03577777074578616D706C6500",
        "x.example. 300 IN CNAME Www.Example.",
    ),
    (
        RecordType::DNAME,
        "076578616D706C65036E657400",
        "x.example. 300 IN DNAME example.net.",
    ),
    (RecordType::PTR, "0141014200", "x.example. 300 IN PTR A.B."),
    (
        RecordType::TXT,
        "05612062225C03FF0001",
        r#"x.example. 300 IN TXT "a b\"\\" "\255\000\001""#,
    ),
    (
        RecordType::MX,
        "000A046D61696C076578616D706C6500",
        "x.example. 300 IN MX 10 mail.example.",
    ),
    (
        RecordType::SRV,
        "0000000513C403736970076578616D706C6500",
        "x.example. 300 IN SRV 0 5 5060 sip.example.",
    ),
    (
        RecordType::HINFO,
        "0341524D054C696E7578",
        r#"x.example. 300 IN HINFO "ARM" "Linux""#,
    ),
    (
        RecordType::RP,
        "0561646D696E076578616D706C650003747874076578616D706C6500",
        "x.example. 300 IN RP admin.example. txt.example.",
    ),
    (
        RecordType::NAPTR,
        "0064000A0153075349502B44325500045F736970045F756470076578616D706C6500",
        r#"x.example. 300 IN NAPTR 100 10 "S" "SIP+D2U" "" _sip._udp.example."#,
    ),
    (
        RecordType::APL,
        "00011002C0A800011883C0A801",
        "x.example. 300 IN APL 1:192.168.0.0/16 !1:192.168.1.0/24",
    ),
    (
        RecordType::CAA,
        "000569737375656C657473656E63727970742E6F7267",
        r#"x.example. 300 IN CAA 0 issue "letsencrypt.org""#,
    ),
    (
        RecordType::TLSA,
        "0301012BB183AF0718293A4B5C6D7E8F90A1B2C3D4E5F60718293A4B5C6D7E8F904A3C",
        "x.example. 300 IN TLSA 3 1 1 \
         2BB183AF0718293A4B5C6D7E8F90A1B2C3D4E5F60718293A4B5C6D7E8F904A3C",
    ),
    (
        RecordType::SSHFP,
        "04029D3E11F6A1B2C3D4E5F60718293A4B5C6D7E8F90A1B2C3D4E5F60718293AB2E1",
        "x.example. 300 IN SSHFP 4 2 \
         9D3E11F6A1B2C3D4E5F60718293A4B5C6D7E8F90A1B2C3D4E5F60718293AB2E1",
    ),
    (
        RecordType::SVCB,
        "000103737663076578616D706C6500000100030268320003000220FB",
        "x.example. 300 IN SVCB 1 svc.example. alpn=h2 port=8443",
    ),
    (
        RecordType::HTTPS,
        "0001000001000602683302683200040004C0000201",
        "x.example. 300 IN HTTPS 1 . alpn=h3,h2 ipv4hint=192.0.2.1",
    ),
    (
        RecordType::URI,
        "000A00016674703A2F2F667470312E6578616D706C652E636F6D2F7075626C6963",
        r#"x.example. 300 IN URI 10 1 "ftp://ftp1.example.com/public""#,
    ),
    (
        RecordType::DHCID,
        "000201636FC0B8271C82825BB1AC5C41CF5351AA69B4FEBD94E8F17CDB95000DA48C40",
        "x.example. 300 IN DHCID AAIBY2/AuCccgoJbsaxcQc9TUapptP69lOjxfNuVAA2kjEA=",
    ),
    (
        RecordType::ZONEMD,
        "7848B78C0101000102030405060708090A0B0C0D",
        "x.example. 300 IN ZONEMD 2018031500 1 1 000102030405060708090a0b0c0d",
    ),
];

/// The record of each type of `HELD` from the octets of a reply gives its line in the text form,
/// and the line reads back to the same record. The SOA gives none, and its line of the export
/// reads back all the same. The table covers `HELD`, so no type of the list is left out.
#[test]
fn each_held_type_gives_a_line_that_reads_back() {
    for (rtype, hex, line) in EACH_HELD {
        let made = record(rtype, hex);
        assert_eq!(Zone::master_line(&made), line, "{rtype}");
        if rtype == RecordType::SOA {
            assert_eq!(record_line(&made), Err(NotAddable::Soa));
            assert!(reads_as(line, &made), "{line}");
        } else {
            gives(&made, line);
        }
    }
    let mut types: Vec<RecordType> = EACH_HELD.iter().map(|(rtype, ..)| *rtype).collect();
    let mut held = HELD.to_vec();
    types.sort_by_key(|rtype| rtype.value());
    held.sort_by_key(|rtype| rtype.value());
    assert_eq!(types, held);
}

/// The read back holds each part of the record: the owner in its case, the lifetime, the type, and
/// the octets of the data. A part that differs makes no line, also where the data compares equal
/// without case, and where the octets are the same under another type.
#[test]
fn a_line_is_the_record_only_where_each_part_is_the_same() {
    let made = record_at(
        Name::from_text("Www.Example.").unwrap(),
        RecordType::MX,
        "000A044D61696C074578616D706C6500",
    );
    let read = |owner: &str, lifetime: Option<u32>, rdata: RData<'static>| Line::Record {
        owner: Name::from_text(owner).unwrap(),
        lifetime: lifetime.map(|seconds| Ttl::new(seconds).unwrap()),
        rdata,
    };
    assert!(is_record(
        &read("Www.Example.", Some(300), made.rdata.clone()),
        &made
    ));
    for other in [
        read("Www.Example.", Some(301), made.rdata.clone()),
        read("Www.Example.", None, made.rdata.clone()),
        read("www.example.", Some(300), made.rdata.clone()),
        Line::Aname,
        Line::Signed(RecordType::RRSIG),
    ] {
        assert!(!is_record(&other, &made), "{other:?}");
    }
    // `mail.example.` in lower case: equal to `Mail.Example.` as data, and other octets.
    let lower = data(RecordType::MX, &octets("000A046D61696C076578616D706C6500"));
    assert_eq!(lower, made.rdata);
    assert!(!is_record(&read("Www.Example.", Some(300), lower), &made));
    // The four octets of an A record, under the type 65000.
    let address = record(RecordType::A, "C0000201");
    let opaque = data(RecordType::new(65000), &octets("C0000201"));
    assert!(!is_record(&read("x.example.", Some(300), opaque), &address));
}

/// The data of an SVCB record in AliasMode whose `mandatory` lists the keys 1 to 32,764: 65,535
/// octets, the most that a record holds. AliasMode needs none of the keys in the record.
fn longest_mandatory() -> Vec<u8> {
    // The priority 0, the root, and the key of `mandatory`, then its length.
    let mut bytes = octets("00000000000000");
    bytes[5..7].copy_from_slice(&(32_764_u16 * 2).to_be_bytes());
    for key in 1..=32_764_u16 {
        bytes.extend_from_slice(&key.to_be_bytes());
    }
    bytes
}

/// The longest line that a record gives, about 284 KB: an SVCB in AliasMode whose `mandatory` lists
/// the keys 1 to 32,764, the seven with a name by their name and the rest as `keyNNNNN`. It reads
/// back.
#[test]
fn the_longest_mandatory_gives_the_longest_line() {
    let wire = longest_mandatory();
    assert_eq!(wire.len(), 65_535);
    let mut names: Vec<String> = [
        "alpn",
        "no-default-alpn",
        "port",
        "ipv4hint",
        "ech",
        "ipv6hint",
        "dohpath",
    ]
    .map(String::from)
    .to_vec();
    names.extend((8..=32_764).map(|key| format!("key{key}")));
    let line = format!("x.example. 300 IN SVCB 0 . mandatory={}", names.join(","));
    assert!(
        (283_000..290_000).contains(&line.len()),
        "{} octets",
        line.len()
    );
    let made = Record::new(
        Name::from_text("x.example.").unwrap(),
        Class::IN,
        Ttl::new(300).unwrap(),
        data(RecordType::SVCB, &wire),
    );
    gives(&made, &line);
}

/// MINFO is known to `dns-proto` and has no text form in a zone, so it goes in the generic form,
/// with its names in full where the reply compressed them. A type that nothing here knows goes in
/// the generic form too, with data and empty, and so does NULL.
#[test]
fn minfo_and_an_unknown_type_go_in_the_generic_form() {
    gives(
        &record(RecordType::MINFO, "016100016200"),
        r"x.example. 300 IN MINFO \# 6 016100016200",
    );
    // `a.example.` at 0, then the data at 11: `b` and a pointer to 0, then a pointer to 0.
    let message = octets("0161076578616D706C65000162C000C000");
    let compressed = RData::parse(&message, RecordType::MINFO, 11..17)
        .unwrap()
        .into_owned();
    let made = Record::new(
        Name::from_text("x.example.").unwrap(),
        Class::IN,
        Ttl::new(300).unwrap(),
        compressed,
    );
    gives(
        &made,
        r"x.example. 300 IN MINFO \# 24 01620161076578616D706C65000161076578616D706C6500",
    );
    gives(
        &record(RecordType::new(65000), "ABCDEF"),
        r"x.example. 300 IN TYPE65000 \# 3 ABCDEF",
    );
    gives(
        &record(RecordType::new(65000), ""),
        r"x.example. 300 IN TYPE65000 \# 0",
    );
    gives(
        &record(RecordType::new(10), "AB"),
        r"x.example. 300 IN TYPE10 \# 1 AB",
    );
    // A CAA whose tag has a capital, which the text form reads in lower case, goes in the generic
    // form, which keeps its octets. In lower case, the text form.
    gives(
        &record(RecordType::CAA, "000549737375656361"),
        r"x.example. 300 IN CAA \# 9 000549737375656361",
    );
    gives(
        &record(RecordType::CAA, "000569737375656361"),
        r#"x.example. 300 IN CAA 0 issue "ca""#,
    );
}

/// An owner whose label holds each byte that a zone file reads as something else, in mixed case,
/// and names of the data that need escapes, keep their octets. The root is an owner too, and the
/// lifetimes 0 and the largest read back as themselves.
#[test]
fn an_escaped_owner_and_escaped_names_in_the_data_keep_their_octets() {
    let mut owner = vec![20];
    owner.extend_from_slice(b"a.b c\"d\\e;f(g)h@i$j\xC8");
    owner.extend_from_slice(b"\x07Example\x00");
    let made = record_at(name(&owner), RecordType::A, "C0000201");
    gives(
        &made,
        r#"a\.b\032c\"d\\e\;f\(g\)h\@i\$j\200.Example. 300 IN A 192.0.2.1"#,
    );
    // An exchange `M;X$@()` in `Example.`, and a CNAME to a label of a dot and a blank.
    gives(
        &record(RecordType::MX, "000A074D3B5824402829074578616D706C6500"),
        r"x.example. 300 IN MX 10 M\;X\$\@\(\).Example.",
    );
    gives(
        &record(RecordType::CNAME, "032E200A076578616D706C6500"),
        r"x.example. 300 IN CNAME \.\032\010.example.",
    );
    gives(
        &record_at(Name::root(), RecordType::A, "C0000201"),
        ". 300 IN A 192.0.2.1",
    );
    for (seconds, line) in [
        (0, "x.example. 0 IN A 192.0.2.1"),
        (2_147_483_647, "x.example. 2147483647 IN A 192.0.2.1"),
    ] {
        let mut made = record(RecordType::A, "C0000201");
        made.ttl = Ttl::new(seconds).unwrap();
        gives(&made, line);
    }
}

/// Empty data gives a line where its type takes empty data: one empty string of TXT, an APL with
/// no item, whose line ends in the blank after its type, a DHCID and an unknown type. A URI with
/// no target and a TLSA of a hash with no octets break a rule of their type, so they give none.
#[test]
fn empty_data_gives_a_line_where_its_type_takes_it() {
    gives(
        &record(RecordType::TXT, "00"),
        r#"x.example. 300 IN TXT """#,
    );
    gives(&record(RecordType::APL, ""), "x.example. 300 IN APL ");
    gives(
        &record(RecordType::DHCID, ""),
        r"x.example. 300 IN DHCID \# 0",
    );
    gives(
        &record(RecordType::new(65534), ""),
        r"x.example. 300 IN TYPE65534 \# 0",
    );
    assert_eq!(
        record_line(&record(RecordType::URI, "000A0001")),
        Err(NotAddable::Data)
    );
    assert_eq!(
        record_line(&record(RecordType::TLSA, "030101")),
        Err(NotAddable::Data)
    );
}

/// Data that no zone line reads gives no line: data that stays opaque for a type with a variant,
/// and data that breaks a rule of its type. The record of the same type in `EACH_HELD`
/// is the control, which gives its line.
#[test]
fn data_that_no_zone_line_reads_is_data() {
    for (rtype, hex) in [
        // One string, where HINFO holds two.
        (RecordType::HINFO, "0141"),
        // A label with no end, which is not one name.
        (RecordType::DNAME, "0100"),
        // A parameter that runs past the end of the data.
        (RecordType::SVCB, "0001000001000302683200"),
        (RecordType::HTTPS, "0001000001000302683200"),
        // An issue value of a NUL, which names no authority.
        (RecordType::CAA, "0005697373756500"),
        // A SHA-256 fingerprint of one octet.
        (RecordType::SSHFP, "040201"),
        // A URI that holds no scheme.
        (RecordType::URI, "000A0001410A"),
        // A ZONEMD digest of 11 octets, and data too short for the three fields.
        (RecordType::ZONEMD, "000000010101000102030405060708090A"),
        (RecordType::ZONEMD, "0000000101"),
    ] {
        let made = record(rtype, hex);
        assert_eq!(record_line(&made), Err(NotAddable::Data), "{rtype} {hex}");
        let (_, control, line) = EACH_HELD.iter().find(|(held, ..)| *held == rtype).unwrap();
        gives(&record(rtype, control), line);
    }
}

/// A record of a class other than IN gives no line, whatever its type. The same record of class IN
/// is the control.
#[test]
fn a_record_of_another_class_is_class() {
    let made = record(RecordType::A, "C0000201");
    gives(&made, "x.example. 300 IN A 192.0.2.1");
    for class in [
        Class::CS,
        Class::CH,
        Class::HS,
        Class::NONE,
        Class::ANY,
        Class::new(0),
        Class::new(65280),
    ] {
        let mut other = made.clone();
        other.class = class;
        assert_eq!(record_line(&other), Err(NotAddable::Class), "{class}");
    }
    let mut soa = record(RecordType::SOA, EACH_HELD[0].1);
    soa.class = Class::CH;
    assert_eq!(record_line(&soa), Err(NotAddable::Class));
}

/// Each of the 65,536 types against lists written out by hand: OPT is `opt`,
/// the reserved 0 and 65535 and the 128 types from 128 to 255 are `not-data`, type 200 among them,
/// the SOA is `soa`, the five types that a signer makes are `signer-type`, and every other type is
/// taken, CDS and CDNSKEY among them.
#[test]
fn addable_refuses_each_type_by_its_reason() {
    let mut taken = 0_usize;
    for value in 0..=u16::MAX {
        let want = match value {
            41 => Err(NotAddable::Opt),
            0 | 65535 | 128..=255 => Err(NotAddable::NotData),
            6 => Err(NotAddable::Soa),
            46 | 47 | 48 | 50 | 51 => Err(NotAddable::SignerType),
            _ => Ok(()),
        };
        assert_eq!(addable(RecordType::new(value)), want, "type {value}");
        taken += usize::from(want.is_ok());
    }
    assert_eq!(taken, 65536 - 1 - 2 - 128 - 1 - 5);
    assert_eq!(addable(RecordType::new(200)), Err(NotAddable::NotData));
    for value in [10, 43, 59, 60, 127, 256, 65534] {
        assert_eq!(addable(RecordType::new(value)), Ok(()), "type {value}");
    }
    let reasons = [
        (NotAddable::Class, "class"),
        (NotAddable::Soa, "soa"),
        (NotAddable::SignerType, "signer-type"),
        (NotAddable::Opt, "opt"),
        (NotAddable::NotData, "not-data"),
        (NotAddable::Data, "data"),
    ];
    for (reason, token) in reasons {
        assert_eq!(reason.reason(), token);
    }
}

/// Data that reads as each type that a reply can hold and that `record_line` takes: the row of
/// `EACH_HELD`, a hand-written payload for each type with a layout of names or a typed variant
/// outside `HELD`, and three octets for every other type.
fn payload_of(rtype: RecordType) -> &'static str {
    if let Some((_, hex, _)) = EACH_HELD.iter().find(|(held, ..)| *held == rtype) {
        return hex;
    }
    match rtype.value() {
        // MD, MF, MB, MG and MR: one name.
        3 | 4 | 7 | 8 | 9 => "016D00",
        // MINFO: two names.
        14 => "0000",
        // AFSDB, RT and KX: a number, then a host (RFC 3597 section 4).
        18 | 21 | 36 => "000100",
        // PX: a preference, then two names.
        26 => "000A0000",
        // SIG: the fields of RRSIG, the root as the signer, and one octet of signature.
        24 => "00010D020000012C0000000000000000303900AB",
        // NXT: the root as the next name, then a bitmap.
        30 => "0040",
        _ => "010203",
    }
}

/// Each of the 65,536 types that `addable` takes gives a line from data that reads as it, and the
/// line reads back. So the name of each type that `Display` writes is a name that the reader reads,
/// and no type falls out: the count of the types that gave a line is the count that `addable`
/// takes.
#[test]
fn every_type_that_addable_takes_reads_back_in_some_form() {
    let mut lines = 0_usize;
    for value in 0..=u16::MAX {
        let rtype = RecordType::new(value);
        if addable(rtype).is_err() {
            continue;
        }
        let made = record(rtype, payload_of(rtype));
        let line = record_line(&made).unwrap_or_else(|reason| panic!("type {value}: {reason}"));
        assert!(reads_as(&line, &made), "{line}");
        lines += 1;
    }
    assert_eq!(lines, 65536 - 1 - 2 - 128 - 1 - 5);
}

/// A generator of fixed seed (xorshift64), so the run is the same each time and needs no crate.
struct Octets(u64);

impl Octets {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, bound: usize) -> usize {
        usize::try_from(self.next() % u64::try_from(bound).unwrap()).unwrap()
    }

    fn octet(&mut self) -> u8 {
        u8::try_from(self.next() & 0xFF).unwrap()
    }
}

/// An owner of one to four labels of random octets, of the letters and digits, the bytes that a
/// zone file escapes and any other octet, in mixed case.
fn random_owner(source: &mut Octets) -> Name<'static> {
    const BYTES: &[u8] = b"aZ0-_.\\\"();@$ \x00\x7F\xC8";
    let mut wire = Vec::new();
    for _ in 0..=source.below(4) {
        let len = 1 + source.below(12);
        wire.push(u8::try_from(len).unwrap());
        for _ in 0..len {
            let byte = match source.below(2) {
                0 => BYTES[source.below(BYTES.len())],
                _ => source.octet(),
            };
            wire.push(byte);
        }
    }
    wire.push(0);
    name(&wire)
}

/// The generic line of `record`, which this test writes itself: `\#`, the length, and the octets
/// in hex.
fn generic_line(record: &Record<'_>) -> String {
    let data = wire(&record.rdata);
    let hex: String = data.iter().map(|byte| format!("{byte:02X}")).collect();
    let mut line = format!(
        "{} {} IN {} \\# {}",
        record.name,
        record.ttl.seconds(),
        record.record_type(),
        data.len()
    );
    if !hex.is_empty() {
        line.push(' ');
        line.push_str(&hex);
    }
    line
}

/// 20,000 payloads from a generator of fixed seed, for each type of `HELD` but the SOA, MINFO, the
/// types of one name, NULL and an unknown type: half are random octets, and half are the payload of
/// `payload_of` with octets changed, cut or added. Each one that reads as its type gives a line that
/// reads back, or gives `data`. Then its generic line does not read back either, its owner reads
/// back as itself, and its data at `x.example.` with a lifetime of 300 gives `data` too. So `data`
/// is never a writer that fails a record that a zone can hold. Both outcomes come up often.
#[test]
fn records_from_any_wire_data_read_back_or_say_data() {
    let mut types: Vec<RecordType> = HELD
        .iter()
        .copied()
        .filter(|rtype| *rtype != RecordType::SOA)
        .collect();
    types.extend([3, 7, 9, 10, 14, 18, 26, 65000].map(RecordType::new));
    let mut source = Octets(0x5EED_0F7A_D000_0001);
    let (mut lines, mut refused) = (0_usize, 0_usize);
    for _ in 0..20_000 {
        let rtype = types[source.below(types.len())];
        let mut payload = match source.below(2) {
            0 => (0..source.below(65)).map(|_| source.octet()).collect(),
            _ => octets(payload_of(rtype)),
        };
        for _ in 0..source.below(4) {
            match source.below(3) {
                0 if !payload.is_empty() => {
                    let at = source.below(payload.len());
                    payload[at] = source.octet();
                }
                1 => payload.truncate(source.below(payload.len() + 1)),
                _ => payload.push(source.octet()),
            }
        }
        let Ok(rdata) = RData::parse(&payload, rtype, 0..payload.len()) else {
            continue;
        };
        let ttl = Ttl::new(u32::try_from(source.below(1 << 31)).unwrap()).unwrap();
        let made = Record::new(random_owner(&mut source), Class::IN, ttl, rdata);
        match record_line(&made) {
            Ok(line) => {
                assert!(reads_as(&line, &made), "{line}");
                lines += 1;
            }
            Err(NotAddable::Data) => {
                let generic = generic_line(&made);
                assert!(
                    !reads_as(&generic, &made),
                    "{generic} reads, and {made:?} gave data"
                );
                // The data is the reason, not the owner or the lifetime: the owner reads back as
                // itself, and the same data at a plain owner gives data too.
                let owner = crate::master::read_owner(&made.name.to_string());
                assert!(
                    owner.is_ok_and(|owner| owner.eq_exact(&made.name)),
                    "{made:?}"
                );
                let plain = Record::new(
                    Name::from_text("x.example.").unwrap(),
                    Class::IN,
                    Ttl::new(300).unwrap(),
                    made.rdata.clone(),
                );
                assert_eq!(record_line(&plain), Err(NotAddable::Data), "{made:?}");
                refused += 1;
            }
            Err(other) => panic!("{rtype}: {other}"),
        }
    }
    // The seed is fixed, so the counts are too: 6,465 lines and 4,250 refusals.
    assert!(lines > 5_000, "{lines} lines");
    assert!(refused > 3_000, "{refused} refused");
}

/// One record on the wire, after an octet that says where it starts: the owner `owner` in wire
/// form, the type, the class, the lifetime of 300, and `data`.
fn seed(owner: &[u8], rtype: u16, class: u16, data: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0];
    bytes.extend_from_slice(owner);
    bytes.extend_from_slice(&rtype.to_be_bytes());
    bytes.extend_from_slice(&class.to_be_bytes());
    bytes.extend_from_slice(&300_u32.to_be_bytes());
    bytes.extend_from_slice(&u16::try_from(data.len()).unwrap().to_be_bytes());
    bytes.extend_from_slice(data);
    bytes
}

/// The data of an SVCB record of 60,007 octets: priority 1, the root, 10,000 empty parameters, and
/// a `mandatory` that lists them all, which the check of self-consistency walks.
fn long_mandatory() -> Vec<u8> {
    let mut bytes = octets("0001000000");
    bytes.extend_from_slice(&20_000_u16.to_be_bytes());
    for key in 1000..11_000_u16 {
        bytes.extend_from_slice(&key.to_be_bytes());
    }
    for key in 1000..11_000_u16 {
        bytes.extend_from_slice(&key.to_be_bytes());
        bytes.extend_from_slice(&[0, 0]);
    }
    bytes
}

/// The seeds of the fuzz target `record_line`: a record of each type of `HELD`, the generic forms,
/// an escaped owner, a compressed reply, each reason, and the long SVCB, written by
/// `TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p zone seeds` and held to `record_line` here.
#[test]
fn seeds_for_the_record_line_target() {
    let x = b"\x01x\x07example\x00".to_vec();
    let mut seeds: Vec<(String, Vec<u8>, Result<(), NotAddable>)> = EACH_HELD
        .iter()
        .map(|(rtype, hex, _)| {
            let want = match *rtype {
                RecordType::SOA => Err(NotAddable::Soa),
                _ => Ok(()),
            };
            let label = format!("held-{}", rtype.to_string().to_ascii_lowercase());
            (label, seed(&x, rtype.value(), 1, &octets(hex)), want)
        })
        .collect();
    let mut escaped = vec![20];
    escaped.extend_from_slice(b"a.b c\"d\\e;f(g)h@i$j\xC8\x07Example\x00");
    // The record starts at 11 of the message, after `a.example.` at 0. Its owner and both names of
    // its MINFO point back at that name.
    let compressed = octets("0B0161076578616D706C6500C000000E00010000012C00060162C000C000");
    for (label, bytes, want) in [
        ("minfo", seed(&x, 14, 1, &octets("016100016200")), Ok(())),
        ("minfo-compressed", compressed, Ok(())),
        ("unknown", seed(&x, 65000, 1, &octets("ABCDEF")), Ok(())),
        ("unknown-empty", seed(&x, 65000, 1, &[]), Ok(())),
        ("null", seed(&x, 10, 1, &octets("AB")), Ok(())),
        ("escaped", seed(&escaped, 1, 1, &octets("C0000201")), Ok(())),
        (
            "caa-capital",
            seed(&x, 257, 1, &octets("000549737375656361")),
            Ok(()),
        ),
        ("svcb-long", seed(&x, 64, 1, &long_mandatory()), Ok(())),
        (
            "svcb-alias-longest",
            seed(&x, 64, 1, &longest_mandatory()),
            Ok(()),
        ),
        (
            "hinfo-opaque",
            seed(&x, 13, 1, &octets("0141")),
            Err(NotAddable::Data),
        ),
        (
            "dname-opaque",
            seed(&x, 39, 1, &octets("0100")),
            Err(NotAddable::Data),
        ),
        (
            "svcb-opaque",
            seed(&x, 64, 1, &octets("0001000001000302683200")),
            Err(NotAddable::Data),
        ),
        (
            "caa-nul",
            seed(&x, 257, 1, &octets("0005697373756500")),
            Err(NotAddable::Data),
        ),
        (
            "sshfp-short",
            seed(&x, 44, 1, &octets("040201")),
            Err(NotAddable::Data),
        ),
        (
            "tlsa-empty",
            seed(&x, 52, 1, &octets("030101")),
            Err(NotAddable::Data),
        ),
        (
            "class-ch",
            seed(&x, 1, 3, &octets("C0000201")),
            Err(NotAddable::Class),
        ),
        ("type-200", seed(&x, 200, 1, &[]), Err(NotAddable::NotData)),
        (
            "dnskey",
            seed(&x, 48, 1, &octets("0101030D01")),
            Err(NotAddable::SignerType),
        ),
    ] {
        seeds.push((label.to_owned(), bytes, want));
    }
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fuzz/seeds/record_line");
    for (label, bytes, want) in seeds {
        let (start, message) = bytes.split_first().unwrap();
        let (made, _) = Record::parse(message, usize::from(*start))
            .unwrap_or_else(|error| panic!("{label}: {error}"));
        assert_eq!(record_line(&made).map(|_| ()), want, "{label}");
        if std::env::var_os("TADORU_WRITE_FUZZ_SEEDS").is_some() {
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join(&label), &bytes).unwrap();
        }
        assert_eq!(
            std::fs::read(dir.join(&label)).unwrap(),
            bytes,
            "{label} is stale: TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p zone seeds"
        );
    }
}
