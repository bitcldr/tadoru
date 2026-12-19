//! The tests of the text of `secondary.zone`: the text of a copy octet for octet, its read back,
//! each fault of the header lines, each fault of the body, and a round trip over seeded copies.
//! The mark of a copy and the read of form 1 are in `mark_tests`.

use std::time::Duration;

use dns_proto::{Class, RData, Record, RecordType, Ttl};

use super::*;
use crate::ZoneWarning;
use crate::testing::Draw;

fn name(text: &str) -> Name<'static> {
    Name::from_text(text).unwrap()
}

fn id() -> ZoneId {
    ZoneId::new("home-arpa").unwrap()
}

fn apex() -> Name<'static> {
    name("home.arpa")
}

fn records(text: &str) -> Vec<Record<'static>> {
    master::read(text, &apex()).unwrap().records
}

/// The copy of a zone with an address, a cut with no glue, which a copy takes with a warning, and
/// an MX at an alias, which it takes with a warning too.
fn copy() -> Copy {
    Copy::whole(
        id(),
        apex(),
        records(
            "$TTL 300\n@ IN SOA ns admin 2026112901 3600 600 604800 300\n@ IN NS ns\n\
             ns IN A 192.0.2.1\nwww 60 IN A 192.0.2.80\nsub IN NS ns.sub\n\
             alias IN CNAME www\n@ IN MX 10 alias\n",
        ),
    )
    .unwrap()
}

fn from() -> SocketAddr {
    "10.0.0.53:53".parse().unwrap()
}

/// 2026-11-29T10:00:00Z, with half a second, which the text drops.
fn transferred() -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_millis(1_795_946_400_500)
}

/// 2026-12-06T10:00:00Z.
fn expires() -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_secs(1_796_551_200)
}

/// The mark of the copies of these tests, which hold no ZONEMD record.
const MARK: CopyMark = CopyMark::Absent;

/// The text of the copy, written by hand: the header lines of form 2, then each record in
/// canonical order with its owner in full and its own lifetime.
const TEXT: &str = ";tadoru secondary copy, form 2\n\
                    ;serial=2026112901\n\
                    ;from=10.0.0.53:53\n\
                    ;transferred=2026-11-29T10:00:00Z\n\
                    ;expires=2026-12-06T10:00:00Z\n\
                    ;zonemd=absent\n\
                    home.arpa. 300 IN NS ns.home.arpa.\n\
                    home.arpa. 300 IN SOA ns.home.arpa. admin.home.arpa. 2026112901 3600 600 \
                    604800 300\n\
                    home.arpa. 300 IN MX 10 alias.home.arpa.\n\
                    alias.home.arpa. 300 IN CNAME www.home.arpa.\n\
                    ns.home.arpa. 300 IN A 192.0.2.1\n\
                    sub.home.arpa. 300 IN NS ns.sub.home.arpa.\n\
                    www.home.arpa. 60 IN A 192.0.2.80\n";

/// The text of a copy is the header lines and one line for each record, octet for octet.
#[test]
fn a_copy_writes_its_header_and_one_line_for_each_record() {
    assert_eq!(copy().to_text(from(), transferred(), expires(), MARK), TEXT);
}

/// The text reads back into the same copy, with its warnings, and the header that was written.
#[test]
fn the_text_of_a_copy_reads_back_with_its_warnings() {
    let (header, read) = Copy::read(id(), apex(), TEXT).unwrap();
    assert_eq!(read, copy());
    assert!(
        read.zone()
            .warnings()
            .iter()
            .any(|warning| matches!(warning, ZoneWarning::TargetIsAlias { .. })),
        "{:?}",
        read.zone().warnings()
    );
    assert_eq!(header.serial(), Serial::new(2_026_112_901));
    assert_eq!(header.from(), from());
    assert_eq!(
        header.transferred(),
        SystemTime::UNIX_EPOCH + Duration::from_secs(1_795_946_400)
    );
    assert_eq!(header.expires(), expires());
    assert_eq!(header.mark(), Some(MARK));
    assert_eq!(CopyHeader::read(TEXT).unwrap(), header);
}

/// A primary at an IPv6 address and another port writes as the address in brackets, and reads
/// back.
#[test]
fn a_primary_at_an_ipv6_address_reads_back() {
    let six: SocketAddr = "[2001:db8::53]:5300".parse().unwrap();
    let text = copy().to_text(six, transferred(), expires(), MARK);
    assert!(text.contains("\n;from=[2001:db8::53]:5300\n"), "{text}");
    assert_eq!(CopyHeader::read(&text).unwrap().from(), six);
}

/// `TEXT` with the line `line`, counted from 1, replaced by `with`.
fn with_line(line: usize, with: &str) -> String {
    TEXT.split_inclusive('\n')
        .enumerate()
        .map(|(at, text)| match at + 1 == line {
            true => format!("{with}\n"),
            false => text.to_owned(),
        })
        .collect()
}

/// Each fault of the first line refuses the text with `Form`: a form that this build does not
/// know, such as form 4 of a newer build, and each change of the line of form 1 or form 2.
#[test]
fn a_first_line_of_another_form_does_not_read() {
    for first in [
        ";tadoru secondary copy, form 4",
        ";tadoru secondary copy, form 0",
        ";tadoru secondary copy, form 12",
        ";tadoru secondary copy, form 21",
        ";tadoru secondary copy, form 02",
        ";tadoru secondary copy, form 2 ",
        ";tadoru secondary copy,  form 2",
        ";tadoru secondary copy,  form 1",
        "; tadoru secondary copy, form 1",
        ";Tadoru secondary copy, form 2",
        ";tadoru secondary copy, form 1\r",
        ";tadoru secondary copy, form 2\r",
        "",
    ] {
        let text = with_line(1, first);
        assert_eq!(
            CopyHeader::read(&text),
            Err(CopyHeaderError::Form),
            "{first:?}"
        );
        assert_eq!(
            Copy::read(id(), apex(), &text),
            Err(CopyReadError::Header(CopyHeaderError::Form))
        );
    }
    assert_eq!(CopyHeader::read(""), Err(CopyHeaderError::Form));
    for unended in [
        ";tadoru secondary copy, form 1",
        ";tadoru secondary copy, form 2",
    ] {
        assert_eq!(
            CopyHeader::read(unended),
            Err(CopyHeaderError::Form),
            "no line feed"
        );
    }
    assert_eq!(
        CopyHeaderError::Form.to_string(),
        "line 1 is not `;tadoru secondary copy, form 1`, `;tadoru secondary copy, form 2` or \
         `;tadoru secondary copy, form 3`"
    );
}

/// Each field: a value that does not read, another key, a space, a CR, and the line missing, each
/// refused with its line and its field.
#[test]
fn a_header_field_that_does_not_read_names_its_line() {
    let cases: [(usize, CopyField, &[&str]); 4] = [
        (
            2,
            CopyField::Serial,
            &[
                ";serial=",
                ";serial=+1",
                ";serial=-1",
                ";serial=4294967296",
                ";serial=12a",
                ";serial= 1",
                ";serial=1\r",
                "; serial=1",
                ";serial:1",
                ";Serial=1",
                ";from=10.0.0.53:53",
            ],
        ),
        (
            3,
            CopyField::From,
            &[
                ";from=10.0.0.53",
                ";from=dc1.home.arpa:53",
                ";from=2001:db8::53:53",
                ";from=10.0.0.53:65536",
                ";from=",
            ],
        ),
        (
            4,
            CopyField::Transferred,
            &[
                ";transferred=2026-11-29T10:00:00",
                ";transferred=2026-11-29T10:00:00+00:00",
                ";transferred=2026-02-30T10:00:00Z",
                ";transferred=1969-12-31T23:59:59Z",
                ";transferred=2026-11-29 10:00:00Z",
                ";transferred=1795946400",
            ],
        ),
        (
            5,
            CopyField::Expires,
            &[
                ";expires=2026-12-06T24:00:00Z",
                ";expires=2026-12-06t10:00:00z",
                ";expires=",
                ";expiry=2026-12-06T10:00:00Z",
            ],
        ),
    ];
    for (line, field, values) in cases {
        for value in values {
            let text = with_line(line, value);
            let refused = CopyHeaderError::Field { line, field };
            assert_eq!(CopyHeader::read(&text), Err(refused), "{value:?}");
        }
        // The text cut before the line, and cut inside it with no line feed.
        let cut: String = TEXT.split_inclusive('\n').take(line - 1).collect();
        assert_eq!(
            CopyHeader::read(&cut),
            Err(CopyHeaderError::Field { line, field }),
            "cut before line {line}"
        );
        let unended = format!("{cut};{}=1", field.key());
        assert_eq!(
            CopyHeader::read(&unended),
            Err(CopyHeaderError::Field { line, field }),
            "no line feed on line {line}"
        );
    }
    assert_eq!(
        CopyHeaderError::Field {
            line: 3,
            field: CopyField::From
        }
        .to_string(),
        "line 3 does not hold `;from=` with a value that reads"
    );
    // The control: the largest serial reads.
    let top = with_line(2, ";serial=4294967295");
    assert_eq!(
        CopyHeader::read(&top).unwrap().serial(),
        Serial::new(u32::MAX)
    );
}

/// A line of the records that the reader refuses names `secondary.zone` and its line, counted with
/// the header lines, and so does an `$INCLUDE`.
#[test]
fn a_record_line_that_does_not_read_names_its_line_in_the_file() {
    for (line, bad) in [
        (9, "home.arpa. 300 IN MX ten alias.home.arpa."),
        (13, "$INCLUDE other.zone"),
    ] {
        let text = with_line(line, bad);
        match Copy::read(id(), apex(), &text) {
            Err(CopyReadError::Line(ZoneError::Line {
                id: refused,
                file,
                line: at,
                ..
            })) => {
                assert_eq!((refused, file.as_str(), at), (id(), "secondary.zone", line));
            }
            other => panic!("{bad}: {other:?}"),
        }
    }
    let text = with_line(9, "home.arpa. 300 IN MX ten alias.home.arpa.");
    let Err(refused) = Copy::read(id(), apex(), &text) else {
        panic!("read");
    };
    assert!(refused.to_string().contains("secondary.zone"), "{refused}");
}

/// Records that break a rule of a copy refuse the text: a record outside the zone, a record that a
/// signer makes, and no SOA record. Each beside the text with the line taken out, which reads.
#[test]
fn records_that_break_a_rule_of_a_copy_do_not_read() {
    let outside = format!("{TEXT}www.example.net. 300 IN A 192.0.2.9\n");
    assert!(matches!(
        Copy::read(id(), apex(), &outside),
        Err(CopyReadError::Refused(CopyError::Zone(
            ZoneError::Outside { .. }
        )))
    ));
    let signed = format!(
        "{TEXT}www.home.arpa. 60 IN RRSIG A 8 3 60 20261231000000 20261201000000 12345 \
         home.arpa. AAAA\n"
    );
    // The reader of a master file refuses the type before any rule of a copy.
    assert!(matches!(
        Copy::read(id(), apex(), &signed),
        Err(CopyReadError::Line(ZoneError::Line { line: 14, .. }))
    ));
    let no_soa = with_line(8, "home.arpa. 300 IN TXT \"no soa\"");
    assert!(matches!(
        Copy::read(id(), apex(), &no_soa),
        Err(CopyReadError::Refused(CopyError::Zone(
            ZoneError::NoSoa { .. }
        )))
    ));
    assert!(Copy::read(id(), apex(), TEXT).is_ok(), "the control");
}

/// An ANAME line or a record turned off, which no transfer gives, refuses the text.
#[test]
fn a_line_that_no_transfer_gives_does_not_read() {
    for extra in [
        "home.arpa. 300 IN ANAME www.home.arpa.",
        ";off www.home.arpa. 60 IN A 192.0.2.81",
    ] {
        let text = format!("{TEXT}{extra}\n");
        assert_eq!(
            Copy::read(id(), apex(), &text),
            Err(CopyReadError::NotTransferred),
            "{extra}"
        );
    }
}

/// A header whose serial is not that of the SOA record refuses the text.
#[test]
fn a_header_of_another_serial_does_not_read() {
    let text = with_line(2, ";serial=2026112902");
    assert_eq!(
        Copy::read(id(), apex(), &text),
        Err(CopyReadError::Serial {
            header: Serial::new(2_026_112_902),
            soa: Serial::new(2_026_112_901),
        })
    );
    assert_eq!(
        CopyReadError::Serial {
            header: Serial::new(2),
            soa: Serial::new(1),
        }
        .to_string(),
        "secondary.zone names the serial 2, and its SOA record holds 1"
    );
}

/// One line of a drawn copy at home.arpa: addresses at a few lifetimes, aliases, cuts with and
/// without glue, MX targets that can be aliases, a DNAME, a wildcard, text with escapes and a type
/// in the generic form.
fn drawn_line(draw: &mut Draw) -> String {
    let (owner, other, last) = (draw.below(8), draw.below(8), draw.below(250));
    match draw.below(12) {
        0 => format!("h{owner} {} IN A 192.0.2.{last}", 60 * draw.below(5)),
        1 => format!("h{owner} IN AAAA 2001:db8::{last:x}"),
        2 => format!("c{owner} IN CNAME h{other}"),
        3 => format!("s{owner} IN NS ns.s{owner}"),
        4 => format!("s{owner} IN NS ns.example.net."),
        5 => format!("ns.s{owner} IN A 192.0.2.{last}"),
        6 => format!("@ IN MX {last} c{owner}"),
        7 => format!("d{owner} IN DNAME example.net."),
        8 => format!("*.w{owner} IN TXT \"t{last} \\\"q\\\" ; x\""),
        9 => format!("h{owner} IN TYPE65280 \\# 2 {last:04x}"),
        10 => format!("x\\.{owner} IN TXT \"\\200{last}\""),
        _ => format!("H{owner} IN TXT \"T{last}\""),
    }
}

/// For each seeded copy, the text reads back into a copy of the same records with the same
/// warnings, which writes the same text.
#[test]
fn every_drawn_copy_reads_back_from_its_text() {
    let mut built = 0;
    for seed in 1..=600u64 {
        let mut draw = Draw(seed);
        let mut text = String::from(
            "$TTL 300\n@ IN SOA ns admin 7 3600 600 604800 300\n@ IN NS ns\nns IN A 192.0.2.1\n",
        );
        for _ in 0..draw.below(30) {
            text.push_str(&drawn_line(&mut draw));
            text.push('\n');
        }
        let Ok(copy) = Copy::whole(id(), apex(), records(&text)) else {
            continue;
        };
        built += 1;
        let written = copy.to_text(from(), transferred(), expires(), MARK);
        let (header, read) = Copy::read(id(), apex(), &written)
            .unwrap_or_else(|refused| panic!("seed {seed}: {refused}\n{written}"));
        // The text is in canonical order, so it is the same where the records, their case and
        // their lifetimes are. A set can hold its records in another order than the copy that
        // was written.
        assert_eq!(
            read.to_text(from(), transferred(), expires(), MARK),
            written,
            "seed {seed}"
        );
        assert_eq!(read.zone().digest(), copy.zone().digest(), "seed {seed}");
        assert!(read.received().eq(copy.received()), "seed {seed}");
        // The warnings follow the order of the records, so they compare as a set.
        let warnings = |copy: &Copy| {
            let mut all: Vec<String> = copy
                .zone()
                .warnings()
                .iter()
                .map(|warning| format!("{warning:?}"))
                .collect();
            all.sort();
            all
        };
        assert_eq!(warnings(&read), warnings(&copy), "seed {seed}");
        assert_eq!(header.serial(), Serial::new(7));
    }
    assert!(built > 200, "{built} copies built");
}

/// Each line carries the lifetime of its own record as the primary sent it, so a set of two
/// lifetimes keeps both on the disk, reads back with both, and serves at the lower one.
#[test]
fn each_line_carries_the_lifetime_that_the_primary_sent() {
    let copy = Copy::whole(
        id(),
        apex(),
        records(
            "$TTL 300\n@ IN SOA ns admin 1 3600 600 604800 300\n@ IN NS ns\n\
             ns IN A 192.0.2.1\nwww 300 IN A 192.0.2.1\nwww 60 IN A 192.0.2.2\n\
             b 2147483647 IN A 192.0.2.3\n",
        ),
    )
    .unwrap();
    let text = copy.to_text(from(), transferred(), expires(), MARK);
    for line in [
        "\nwww.home.arpa. 300 IN A 192.0.2.1\n",
        "\nwww.home.arpa. 60 IN A 192.0.2.2\n",
        "\nb.home.arpa. 2147483647 IN A 192.0.2.3\n",
    ] {
        assert!(text.contains(line), "{line:?} in {text}");
    }
    let (_, read) = Copy::read(id(), apex(), &text).unwrap();
    let lifetimes = |records: Vec<&Record<'static>>| -> Vec<u32> {
        let www = name("www.home.arpa");
        let mut found: Vec<u32> = records
            .into_iter()
            .filter(|record| record.name == www)
            .map(|record| record.ttl.seconds())
            .collect();
        found.sort_unstable();
        found
    };
    assert_eq!(lifetimes(read.received().collect()), [60, 300]);
    assert_eq!(lifetimes(read.zone().holds().collect()), [60, 60]);
    assert_eq!(read, copy);
}

/// The record at `owner` of `rtype` whose data is `hex` as a wire reader reads it.
fn wire(owner: &str, rtype: RecordType, hex: &str) -> Record<'static> {
    let octets: Vec<u8> = (0..hex.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&hex[at..at + 2], 16).unwrap())
        .collect();
    let rdata = RData::parse(&octets, rtype, 0..octets.len())
        .unwrap()
        .into_owned();
    Record::new(name(owner), Class::IN, Ttl::new(300).unwrap(), rdata)
}

/// The copy of the home zone with `more` beside its SOA, its NS and the address of `ns`.
fn copy_with(more: Vec<Record<'static>>) -> Result<Copy, CopyError> {
    let mut all = records(
        "$TTL 300\n@ IN SOA ns admin 7 3600 600 604800 300\n@ IN NS ns\nns IN A 192.0.2.1\n",
    );
    all.extend(more);
    Copy::whole(id(), apex(), all)
}

/// A record that a primary sent and that no text form holds goes on the disk in the generic form,
/// and reads back as itself, byte for byte: an HINFO of one string, an SSHFP with a fingerprint of
/// one octet, and a TLSA with an empty hash, each beside an HINFO of two strings, which keeps its
/// text form.
#[test]
fn a_record_that_no_text_form_holds_reads_back_in_the_generic_form() {
    let copy = copy_with(vec![
        wire("a.home.arpa", RecordType::HINFO, "0141"),
        wire("b.home.arpa", RecordType::SSHFP, "040201"),
        wire("c.home.arpa", RecordType::TLSA, "030101"),
        wire("d.home.arpa", RecordType::HINFO, "01410142"),
    ])
    .unwrap();
    let text = copy.to_text(from(), transferred(), expires(), MARK);
    for line in [
        "\na.home.arpa. 300 IN HINFO \\# 2 0141\n",
        "\nb.home.arpa. 300 IN SSHFP \\# 3 040201\n",
        "\nc.home.arpa. 300 IN TLSA \\# 3 030101\n",
        "\nd.home.arpa. 300 IN HINFO \"A\" \"B\"\n",
    ] {
        assert!(text.contains(line), "{line:?} in {text}");
    }
    let (_, read) = Copy::read(id(), apex(), &text).unwrap();
    assert!(read.received().eq(copy.received()), "{text}");
    assert_eq!(read, copy);
    // The reader of a zone file keeps the rules of its types: the same line is refused there.
    assert!(Zone::read(id(), apex(), &text).is_err());
}

/// A ZONEMD that a primary sends goes on the disk on one line: its text form, with the digest as
/// one word of small letters, where the digest holds 12 octets or more, and the generic form for a
/// digest of 11 octets and for data of 5 octets, which no text form holds. Each reads back as
/// itself. The line of the text form reads back in a zone file too. A zone file refuses the short
/// digest by the rule of the type, and the data of 5 octets as data that is not a ZONEMD, also
/// under the number of the type, as an older build wrote it. The reader of a copy takes all three.
#[test]
fn a_zonemd_goes_on_one_line_and_a_short_one_reads_back_in_the_generic_form() {
    let digest = "febe3d4ce2ec2ffa4ba99d46cd69d6d29711e55217057bee\
                  7eb1a7b641a47ba7fed2dd5b97ae499fafa4f22c6bd647de";
    let copy = copy_with(vec![
        wire(
            "home.arpa",
            RecordType::ZONEMD,
            &format!("7848B78C0101{digest}"),
        ),
        wire(
            "a.home.arpa",
            RecordType::ZONEMD,
            "000000070101000102030405060708090A",
        ),
        wire("b.home.arpa", RecordType::ZONEMD, "0000000701"),
    ])
    .unwrap();
    let text = copy.to_text(from(), transferred(), expires(), MARK);
    let full = format!("home.arpa. 300 IN ZONEMD 2018031500 1 1 {digest}\n");
    let short = "a.home.arpa. 300 IN ZONEMD \\# 17 000000070101000102030405060708090A\n";
    let opaque = "b.home.arpa. 300 IN ZONEMD \\# 5 0000000701\n";
    for line in [full.as_str(), short, opaque] {
        assert!(text.contains(&format!("\n{line}")), "{line:?} in {text}");
    }
    assert_eq!(
        text.lines().filter(|line| line.contains("ZONEMD")).count(),
        3,
        "one line each: {text}"
    );
    let (_, read) = Copy::read(id(), apex(), &text).unwrap();
    assert!(read.received().eq(copy.received()), "{text}");
    assert_eq!(read, copy);

    let at_apex = copy
        .received()
        .find(|record| record.record_type() == RecordType::ZONEMD && record.name == apex())
        .unwrap();
    assert!(is_record(&read_line(full.trim()).unwrap(), at_apex));
    let base = copy_with(Vec::new())
        .unwrap()
        .to_text(from(), transferred(), expires(), MARK);
    assert!(Zone::read(id(), apex(), &format!("{base}{full}")).is_ok());
    // The older build wrote the same opaque data under the number of the type.
    let numbered = "b.home.arpa. 300 IN TYPE63 \\# 5 0000000101\n";
    let refused = |line: &str| match Zone::read(id(), apex(), &format!("{base}{line}")).err() {
        Some(ZoneError::Line { problem, .. }) => problem,
        other => panic!("{line}: {other:?}"),
    };
    assert_eq!(
        refused(short),
        crate::master::Problem::BreaksRule {
            rtype: RecordType::ZONEMD,
            rule: "a ZONEMD digest holds at least 12 octets",
        }
    );
    // The words that `manual/server/troubleshooting.md` shows for such a line.
    for line in [opaque, numbered] {
        assert_eq!(
            refused(line).to_string(),
            "the generic form holds no ZONEMD record: unexpected end of message at offset 4: \
             needed 2 bytes, 1 available",
            "{line}"
        );
        assert!(
            matches!(
                refused(line),
                crate::master::Problem::NotItsType {
                    rtype: RecordType::ZONEMD,
                    ..
                }
            ),
            "{line}"
        );
    }
    for line in [short, opaque, numbered] {
        let with = format!("{base}{line}");
        assert!(Copy::read(id(), apex(), &with).is_ok(), "{line}");
    }
}

/// More records that a primary can send and no text form holds, each of which a copy builds, read
/// back as themselves: an opaque DNAME, an SVCB whose parameter runs past its end, a CAA with a NUL
/// in its value, and a URI with no scheme.
#[test]
fn more_records_that_no_text_form_holds_read_back() {
    let cases = [
        ("e.home.arpa", RecordType::DNAME, "03616263"),
        ("f.home.arpa", RecordType::SVCB, "000100000100050161"),
        ("g.home.arpa", RecordType::CAA, "000300616200"),
        ("h.home.arpa", RecordType::URI, "000a000a6e6f2d736368656d65"),
    ];
    for (owner, rtype, hex) in cases {
        let copy = match copy_with(vec![wire(owner, rtype, hex)]) {
            Ok(copy) => copy,
            Err(refused) => panic!("{rtype}: {refused}"),
        };
        let text = copy.to_text(from(), transferred(), expires(), MARK);
        let (_, read) = Copy::read(id(), apex(), &text)
            .unwrap_or_else(|refused| panic!("{rtype}: {refused}\n{text}"));
        assert!(read.received().eq(copy.received()), "{rtype}\n{text}");
    }
}

/// The generic form of a copy reads only well formed octets: a length that is not the count of its
/// octets, a word that is not hex, a pointer out of the octets, and a name compressed against the
/// octets before it are each refused with its line.
#[test]
fn a_generic_form_that_does_not_read_is_refused() {
    let base = copy_with(Vec::new())
        .unwrap()
        .to_text(from(), transferred(), expires(), MARK);
    for bad in [
        "a.home.arpa. 300 IN HINFO \\# 3 0141",
        "a.home.arpa. 300 IN HINFO \\# 2 01 41 00",
        "a.home.arpa. 300 IN HINFO \\# 2 01G1",
        "a.home.arpa. 300 IN HINFO \\# two 0141",
        "a.home.arpa. 300 IN CNAME \\# 2 C00C",
        "a.home.arpa. 300 IN MINFO \\# 5 016100C000",
    ] {
        let text = format!("{base}{bad}\n");
        assert!(
            matches!(
                Copy::read(id(), apex(), &text),
                Err(CopyReadError::Line(ZoneError::Line { line: 10, .. }))
            ),
            "{bad}"
        );
    }
    for good in [
        "a.home.arpa. 300 IN HINFO \\# 2 01 41",
        "a.home.arpa. 300 IN MINFO \\# 6 016100016100",
    ] {
        let text = format!("{base}{good}\n");
        assert!(
            Copy::read(id(), apex(), &text).is_ok(),
            "the control {good}"
        );
    }
}

/// The longest line of a copy, an owner of 255 octets that each write as `\DDD` and data of 65,535
/// octets in the generic form, is within `Copy::MAX_LINE`, and the bound is no looser than a line
/// end and a few words.
#[test]
fn the_longest_line_of_a_copy_is_within_its_bound() {
    let label = "\\000".repeat(63);
    let owner = format!("{label}.{label}.{label}.{}", "\\000".repeat(61));
    let owner = Name::from_text(&owner).unwrap();
    assert_eq!(owner.wire_len(), 255);
    let data = RData::parse(&[0u8; 65_535], RecordType::new(65_280), 0..65_535)
        .unwrap()
        .into_owned();
    let record = Record::new(owner, Class::IN, Ttl::new(2_147_483_647).unwrap(), data);
    let line = super::line_of(&record);
    assert!(line.contains(" \\# 65535 "), "{}", &line[..80]);
    // The line and its line end.
    assert!(
        line.len() < Copy::MAX_LINE,
        "{} > {}",
        line.len() + 1,
        Copy::MAX_LINE
    );
    assert!(
        Copy::MAX_LINE - (line.len() + 1) < 64,
        "{}",
        Copy::MAX_LINE - line.len()
    );
    // The header lines with the line of the longest key.
    assert_eq!(Copy::MAX_TEXT, 1_539 + 100_000 * Copy::MAX_LINE as u64);
    // A text whose text form is four octets for each octet of its data goes in the generic form,
    // which is shorter, so it stays within the bound too.
    let mut escapes = Vec::new();
    for _ in 0..256 {
        escapes.push(254u8);
        escapes.extend([0x80u8; 254]);
    }
    let text = RData::parse(&escapes, RecordType::TXT, 0..escapes.len())
        .unwrap()
        .into_owned();
    let record = Record::new(name("t.home.arpa"), Class::IN, Ttl::new(300).unwrap(), text);
    assert!(Zone::master_line(&record).len() > Copy::MAX_LINE);
    let line = super::line_of(&record);
    assert!(line.contains(" \\# 65280 "), "{}", &line[..80]);
    assert!(line.len() < Copy::MAX_LINE);
}

/// The reader of a copy takes its text up to the bound it is given, and refuses one octet more,
/// beside a zone file, which keeps its own bound.
#[test]
fn the_reader_of_a_copy_takes_its_text_to_its_bound() {
    let text = copy_with(Vec::new())
        .unwrap()
        .to_text(from(), transferred(), expires(), MARK);
    assert!(master::read_files(&Files::for_copy(&text, text.len()), &apex()).is_ok());
    let refused = master::read_files(&Files::for_copy(&text, text.len() - 1), &apex())
        .expect_err("one octet past the bound");
    let crate::Problem::TooMuchText { limit } = refused.refused.problem else {
        panic!("{refused:?}");
    };
    assert_eq!(limit, text.len() - 1);
}
