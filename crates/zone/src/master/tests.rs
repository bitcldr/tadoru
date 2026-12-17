#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::*;
use dns_proto::{Soa, TxtData};

fn name(text: &str) -> Name<'static> {
    Name::from_text(text).unwrap_or_else(|| panic!("a name this test wrote: {text}"))
}

fn records(text: &str) -> Result<Vec<Record<'static>>, Refused> {
    read(text, &name("home.arpa")).map(|file| file.records)
}

/// The one record of a file, so a test says what it reads and nothing else.
fn one(text: &str) -> Record<'static> {
    let read = records(&format!("$TTL 300\n{text}\n")).unwrap_or_else(|refused| {
        panic!("{refused}");
    });
    assert_eq!(read.len(), 1, "one record: {read:?}");
    read.into_iter().next().expect("the one record")
}

fn refusal(text: &str) -> Refused {
    records(&format!("$TTL 300\n{text}\n")).expect_err("a refusal")
}

/// The file of `text` after a `$TTL` line, read against `home.arpa`.
fn file_of(text: &str) -> Result<File, Refused> {
    read(&format!("$TTL 300\n{text}\n"), &name("home.arpa"))
}

/// A line whose comment starts with the exact mark `;off ` and holds nothing before it is a
/// record turned off, also with blanks before the mark. Every other comment is a
/// comment: after a record, with another case, without the space, or with a space inside.
#[test]
fn an_off_line_is_a_record_turned_off() {
    let file = file_of(
        "nas IN A 192.168.1.10\n\
             ;off www IN A 192.0.2.1\n\
             \t ;off old 60 IN TXT \"a ; b\"\n\
             nas IN A 192.168.1.11 ;off x IN A 192.0.2.2\n\
             ; off y IN A 192.0.2.3\n\
             ;OFF z IN A 192.0.2.4\n\
             ;offw IN A 192.0.2.5\n\
             ;off\n",
    )
    .expect("a file with records turned off");
    let off: Vec<(String, RecordType, u32)> = file
        .off
        .iter()
        .map(|record| {
            (
                record.name.to_string(),
                record.record_type(),
                record.ttl.seconds(),
            )
        })
        .collect();
    assert_eq!(
        off,
        [
            (String::from("www.home.arpa."), RecordType::A, 300),
            (String::from("old.home.arpa."), RecordType::TXT, 60),
        ]
    );
    assert_eq!(file.records.len(), 2, "{:?}", file.records);
    let RData::Txt(text) = &file.off[1].rdata else {
        panic!("a TXT record");
    };
    assert_eq!(text, &TxtData::new(b"\x05a ; b").expect("a text"));
}

/// A record turned off leaves the last lifetime a record stated as it was, as a reader that
/// reads the mark as a comment leaves it. The owner in force is the same, and the test of an
/// included file holds it, because a line that takes it cannot follow an `;off` line.
#[test]
fn an_off_record_leaves_the_lifetime_as_it_was() {
    let file = read(
        "@ 60 IN SOA ns admin ( 1 3600 600 604800 300 )\n\
             a IN A 192.0.2.1\n\
             ;off b 999 IN A 192.0.2.2\n\
             c IN A 192.0.2.3\n\
             \x20 IN A 192.0.2.4\n",
        &name("home.arpa"),
    )
    .expect("a file");
    let seen: Vec<(String, u32)> = file
        .records
        .iter()
        .map(|record| (record.name.to_string(), record.ttl.seconds()))
        .collect();
    assert_eq!(
        seen,
        [
            (String::from("home.arpa."), 60),
            (String::from("a.home.arpa."), 60),
            (String::from("c.home.arpa."), 60),
            (String::from("c.home.arpa."), 60),
        ]
    );
}

/// The line after a record turned off names its owner: a line that starts with a blank would
/// take the owner of the line above the mark, and not the one it seems to. A directive or a
/// comment between them does not end the rule, and a record does.
#[test]
fn the_line_after_an_off_record_names_its_owner() {
    for between in ["", "; a note\n", "$ORIGIN home.arpa.\n", "\n"] {
        let refused = file_of(&format!(
            "a IN A 192.0.2.1\n;off b IN A 192.0.2.2\n{between}  IN A 192.0.2.3"
        ))
        .expect_err("a line that takes an owner");
        assert_eq!(refused.problem, Problem::OwnerAfterOff, "{between:?}");
    }
    let file = file_of("a IN A 192.0.2.1\n;off b IN A 192.0.2.2\nc IN A 192.0.2.3\n  IN TXT x")
        .expect("a record between");
    assert_eq!(file.records.len(), 3);
}

/// An `;off` line that holds no record is refused, with its line: nothing after the mark, a
/// record with no owner, a directive, an ANAME, a SOA in either form, a parenthesis with no
/// partner on the line, a backslash before the line end as on a served line, and a record that
/// does not read.
#[test]
fn an_off_line_that_is_no_record_is_refused() {
    for (line, problem) in [
        (";off ", Problem::OffEmpty),
        (";off ;off www IN A 192.0.2.1", Problem::OffEmpty),
        (";off  IN A 192.0.2.1", Problem::OffWithoutOwner),
        (";off $TTL 60", Problem::OffDirective),
        (";off www IN ANAME lb.example.net.", Problem::OffAname),
        (";off www IN A ( 192.0.2.1", Problem::UnmatchedParenthesis),
        (
            ";off www IN A ( 192.0.2.1 ;)",
            Problem::UnmatchedParenthesis,
        ),
        (";off www IN TXT a\\", Problem::EscapedLineEnd),
        (
            ";off @ IN SOA ns admin 2 3600 600 604800 300",
            Problem::OffSoa,
        ),
        (
            ";off @ IN TYPE6 \\# 31 026E7300 0561646D696E00 00000002 00000E10 00000258 \
                 00093A80 0000012C",
            Problem::OffSoa,
        ),
        (
            ";off www IN WHATEVER 1",
            Problem::UnknownType {
                word: String::from("WHATEVER"),
            },
        ),
        (
            ";off www IN RRSIG A 8 2 300 1 2 3 example.org. AAAA",
            Problem::SignedType {
                rtype: RecordType::RRSIG,
            },
        ),
    ] {
        let refused = file_of(&format!("nas IN A 192.168.1.10\n{line}")).expect_err(line);
        assert_eq!((refused.line, &refused.problem), (3, &problem), "{line}");
    }
    let refused = file_of("nas IN A 192.168.1.10\n;off www IN A 300.1.1.1").expect_err("data");
    assert_eq!(refused.line, 3, "{refused}");
}

/// A time that the mark tests write, 2026-10-21T12:00:00Z, and its seconds since 1970.
const MARKED: &str = "2026-10-21T12:00:00Z";
const MARKED_AT: u64 = 1_792_584_000;

fn at(seconds: u64) -> crate::Refreshed {
    crate::Refreshed::new(seconds).unwrap()
}

/// The records of `text` with no mark, and the place and time of each mark, for a text after
/// a `$TTL` line.
fn marks(text: &str) -> (Vec<Record<'static>>, Vec<(usize, crate::Refreshed)>) {
    let file = file_of(text).unwrap_or_else(|refused| panic!("{text:?}: {refused}"));
    (file.records, file.refreshed)
}

/// A comment that opens with `;refreshed=` and a time of the one form gives its record that
/// time, wherever the line where the record ends holds it: after a blank or none, after a
/// tab, before the rest of the comment, after a `)`, on an indented line, before CRLF and at
/// the end of a text with no line end. The records are those of the text without the mark.
#[test]
fn a_refreshed_mark_gives_its_record_a_time() {
    let mark = format!(";refreshed={MARKED}");
    for (text, plain) in [
        (
            format!("nas IN A 192.168.1.10 {mark}"),
            "nas IN A 192.168.1.10",
        ),
        (
            format!("nas IN A 192.168.1.10{mark}"),
            "nas IN A 192.168.1.10",
        ),
        (
            format!("nas IN A 192.168.1.10\t{mark}\t"),
            "nas IN A 192.168.1.10",
        ),
        (
            format!("nas IN A 192.168.1.10 {mark} dhcp lease ; refreshed=x"),
            "nas IN A 192.168.1.10",
        ),
        (
            format!("nas IN A 192.168.1.10 {mark}\r"),
            "nas IN A 192.168.1.10",
        ),
        (
            format!("nas IN TXT ( \"a\" ; first\n \"b\" ) {mark}"),
            "nas IN TXT ( \"a\"\n \"b\" )",
        ),
        (
            format!("nas IN A 192.168.1.10\n  IN AAAA 2001:db8::1 {mark}"),
            "nas IN A 192.168.1.10\n  IN AAAA 2001:db8::1",
        ),
    ] {
        let (records, refreshed) = marks(&text);
        let (plain_records, none) = marks(plain);
        assert_eq!(records, plain_records, "{text:?}");
        assert!(none.is_empty(), "{plain:?}");
        assert_eq!(
            refreshed,
            vec![(records.len() - 1, at(MARKED_AT))],
            "{text:?}"
        );
    }
    // No line end after the mark, at the end of the text.
    let file = read(
        &format!("$TTL 300\nnas IN A 192.168.1.10 {mark}"),
        &name("home.arpa"),
    )
    .unwrap();
    assert_eq!(file.refreshed, vec![(0, at(MARKED_AT))]);
    // The first and the last moment that the form writes, and a leap day.
    for (time, seconds) in [
        ("1970-01-01T00:00:01Z", 1),
        ("2024-02-29T23:59:59Z", 1_709_251_199),
        ("9999-12-31T23:59:59Z", 253_402_300_799),
    ] {
        let (_, refreshed) = marks(&format!("nas IN A 192.168.1.10 ;refreshed={time}"));
        assert_eq!(refreshed, vec![(0, at(seconds))], "{time}");
    }
    // Each mark names the record of its own entry, in the order of the text.
    let (_, refreshed) = marks(&format!(
        "a IN A 192.0.2.1 {mark}\nb IN A 192.0.2.2 ; no mark\nc IN A 192.0.2.3 \
             ;refreshed=1970-01-01T00:00:01Z"
    ));
    assert_eq!(refreshed, vec![(0, at(MARKED_AT)), (2, at(1))]);
}

/// A mark in an included file names the place of its record among the records of every file.
#[test]
fn a_mark_in_an_included_file_names_its_record() {
    let file = with_files(
        "$TTL 300\na IN A 192.0.2.1\n$INCLUDE b.zone\nc IN A 192.0.2.3 \
             ;refreshed=1970-01-01T00:00:01Z\n",
        &[(
            "b.zone",
            "b IN A 192.0.2.2 ;refreshed=2026-10-21T12:00:00Z\n",
        )],
    )
    .unwrap();
    assert_eq!(file.refreshed, vec![(1, at(MARKED_AT)), (2, at(1))]);
}

/// Only the exact text `;refreshed=` at the start of a comment is a mark. A comment with a
/// space, in another case, with no `=`, or with the text later in it is a comment, on a line
/// of its own as after a record.
#[test]
fn a_comment_that_is_no_mark_is_a_comment() {
    for comment in [
        "; refreshed=junk",
        ";REFRESHED=junk",
        ";Refreshed=2026-10-21T12:00:00Z",
        ";refreshed",
        ";refreshedjunk",
        ";;refreshed=junk",
        "; note ;refreshed=junk",
    ] {
        for text in [
            format!("nas IN A 192.168.1.10 {comment}"),
            format!("{comment}\nnas IN A 192.168.1.10"),
        ] {
            let (records, refreshed) = marks(&text);
            assert_eq!(records.len(), 1, "{text:?}");
            assert!(refreshed.is_empty(), "{text:?}");
        }
    }
}

/// A comment that opens with a mark and holds a second `;refreshed=` right after the time, or
/// at the start of a later word after a blank, a tab or other words, is refused at its line,
/// also before CRLF and at the end of a text with no line end. A record has one time. The text
/// inside a later word is comment: after other letters, after a backslash, or in a URL.
#[test]
fn a_second_mark_is_refused() {
    let mark = format!(";refreshed={MARKED}");
    for comment in [
        format!("{mark}{mark}"),
        format!("{mark} {mark}"),
        format!("{mark}\t{mark}"),
        format!("{mark} dhcp lease {mark}"),
        format!("{mark} dhcp lease ;refreshed=x"),
        format!("{mark} {mark}\r"),
        String::from(";refreshed=;refreshed=x"),
    ] {
        let text = format!("nas IN A 192.168.1.10\nwww IN A 192.0.2.1 {comment}");
        let refused = file_of(&text).expect_err(&comment);
        assert_eq!(
            (refused.line, refused.problem),
            (3, Problem::RefreshedTwice),
            "{comment:?}"
        );
        let refused =
            read(&format!("$TTL 300\n{text}"), &name("home.arpa")).expect_err("no line end");
        assert_eq!(refused.problem, Problem::RefreshedTwice, "{comment:?}");
    }
    for comment in [
        format!("{mark} note;refreshed=x"),
        format!("{mark} \\;refreshed=x"),
        format!("{mark} see https://example.net/a;refreshed=b"),
        format!("{mark} see a;refreshed=b;refreshed=c"),
    ] {
        let (_, refreshed) = marks(&format!("www IN A 192.0.2.1 {comment}"));
        assert_eq!(refreshed, vec![(0, at(MARKED_AT))], "{comment:?}");
    }
}

/// A mark whose time is not of the one form is refused at its line, with the word after the
/// `=`: no time, a time with no `Z`, an offset, a fraction, a lowercase letter, a blank inside,
/// a word after the time with no blank, a time of 0 or before it, a day that the month lacks,
/// and an hour, a minute or a second out of range.
#[test]
fn a_mark_that_does_not_read_is_refused() {
    for (time, word) in [
        ("", ""),
        ("2026-10-21T12:00:00", "2026-10-21T12:00:00"),
        ("2026-10-21T12:00:00+00:00", "2026-10-21T12:00:00+00:00"),
        ("2026-10-21T12:00:00.5Z", "2026-10-21T12:00:00.5Z"),
        ("2026-10-21t12:00:00z", "2026-10-21t12:00:00z"),
        ("2026-10-21 12:00:00Z", "2026-10-21"),
        ("2026-10-21T12:00:00Zjunk", "2026-10-21T12:00:00Zjunk"),
        ("1970-01-01T00:00:00Z", "1970-01-01T00:00:00Z"),
        ("1969-12-31T23:59:59Z", "1969-12-31T23:59:59Z"),
        ("2025-02-29T00:00:00Z", "2025-02-29T00:00:00Z"),
        ("2026-04-31T00:00:00Z", "2026-04-31T00:00:00Z"),
        ("2026-06-31T00:00:00Z", "2026-06-31T00:00:00Z"),
        ("2026-09-31T00:00:00Z", "2026-09-31T00:00:00Z"),
        ("2026-11-31T00:00:00Z", "2026-11-31T00:00:00Z"),
        ("2026-13-01T00:00:00Z", "2026-13-01T00:00:00Z"),
        ("2026-10-21T24:00:00Z", "2026-10-21T24:00:00Z"),
        ("2026-10-21T23:60:00Z", "2026-10-21T23:60:00Z"),
        ("2026-10-21T23:59:60Z", "2026-10-21T23:59:60Z"),
        ("+026-10-21T12:00:00Z", "+026-10-21T12:00:00Z"),
        ("２026-10-21T12:00:00Z", "２026-10-21T12:00:00Z"),
    ] {
        let text = format!("nas IN A 192.168.1.10\nwww IN A 192.0.2.1 ;refreshed={time}");
        let refused = file_of(&text).expect_err(time);
        assert_eq!(
            (refused.line, refused.problem),
            (
                3,
                Problem::RefreshedForm {
                    text: word.to_owned()
                }
            ),
            "{time:?}"
        );
    }
}

/// A mark stands only in the comment of the line where a record ends. A mark on a line of its
/// own, on a line inside parentheses or on a directive is refused at the line of the mark, and
/// so is a mark on an `;off` line, on a SOA in either form and on an ANAME. An ANAME has no
/// record on the wire, and an ANAME line with a mark that read before as a comment is refused
/// now.
#[test]
fn a_mark_where_no_record_ends_is_refused() {
    let mark = format!(";refreshed={MARKED}");
    for (text, line, problem) in [
        (
            format!("{mark}\nnas IN A 192.168.1.10"),
            2,
            Problem::RefreshedPlace,
        ),
        (format!("  {mark}"), 2, Problem::RefreshedPlace),
        (
            format!("nas IN A 192.168.1.10\n\n{mark}"),
            4,
            Problem::RefreshedPlace,
        ),
        (
            format!("nas IN TXT ( \"a\" {mark}\n \"b\" )"),
            2,
            Problem::RefreshedPlace,
        ),
        (
            format!("nas IN TXT (\n {mark}\n \"a\" )"),
            3,
            Problem::RefreshedPlace,
        ),
        (format!("( ) {mark}"), 2, Problem::RefreshedPlace),
        (format!("$TTL 60 {mark}"), 2, Problem::RefreshedPlace),
        (
            format!("$ORIGIN home.arpa. {mark}"),
            2,
            Problem::RefreshedPlace,
        ),
        (
            format!("nas IN A 192.168.1.10\n;off www IN A 192.0.2.1 {mark}"),
            3,
            Problem::RefreshedOff,
        ),
        (
            format!("nas IN A 192.168.1.10\n;off {mark}"),
            3,
            Problem::RefreshedOff,
        ),
        (
            format!("@ IN SOA ns admin 1 3600 600 604800 300 {mark}"),
            2,
            Problem::RefreshedSoa,
        ),
        (
            format!("@ IN SOA ns admin (\n 1 3600 600 604800 300\n ) {mark}"),
            4,
            Problem::RefreshedSoa,
        ),
        (
            format!(
                "@ 300 IN TYPE6 \\# 31 026E7300 0561646D696E00 00000002 00000E10 00000258 \
                     00093A80 0000012C {mark}"
            ),
            2,
            Problem::RefreshedSoa,
        ),
        (
            format!("www IN aname lb.example.net. {mark}"),
            2,
            Problem::RefreshedAname,
        ),
    ] {
        let refused = file_of(&text).expect_err(&text);
        assert_eq!((refused.line, refused.problem), (line, problem), "{text:?}");
    }
    // A mark that is no time on a line where no mark goes is refused for its place.
    let refused = file_of(";refreshed=junk").expect_err("a mark alone");
    assert_eq!(refused.problem, Problem::RefreshedPlace);
    // The same ANAME with a comment that is no mark reads, as it did before.
    let file = file_of("www IN ANAME lb.example.net. ; refreshed=2026-10-21T12:00:00Z").unwrap();
    assert_eq!(file.anames.len(), 1);
}

/// A record turned off counts toward [`crate::MAX_RECORDS`] with the records of the file.
#[test]
fn an_off_record_counts_toward_the_limit() {
    let mut text = String::new();
    for step in 0..crate::MAX_RECORDS - 1 {
        text.push_str(&format!("h{step} IN A 192.0.2.1\n"));
    }
    text.push_str(";off last IN A 192.0.2.2\n");
    let file = file_of(&text).expect("the limit itself");
    assert_eq!(file.records.len() + file.off.len(), crate::MAX_RECORDS);
    text.push_str(";off past IN A 192.0.2.3\n");
    let refused = file_of(&text).expect_err("one past the limit");
    assert_eq!(
        refused.problem,
        Problem::TooManyRecords {
            limit: crate::MAX_RECORDS
        }
    );
}

/// An `;off` line reads in a file that an `$INCLUDE` names, as in the start. The rule of the
/// line after an `;off` line reaches into the included file, whose first line comes next, so
/// a first line there that takes the owner above is refused. Review found it read.
#[test]
fn an_off_line_reads_in_an_included_file() {
    let start = "$TTL 300\nnas IN A 192.168.1.10\n;off b IN A 192.0.2.2\n$INCLUDE hosts.zone\n";
    let mut files = Files::one(start);
    files.insert(
        "hosts.zone",
        "; the printers\n  IN TXT inherited\n;off printer IN A 192.168.1.20\n",
    );
    let refused = read_files(&files, &name("home.arpa")).expect_err("an inherited owner");
    assert_eq!(refused.file, "hosts.zone");
    assert_eq!(
        (refused.refused.line, refused.refused.problem),
        (2, Problem::OwnerAfterOff)
    );

    files.insert(
        "hosts.zone",
        "printer IN TXT named\n  IN TXT inherited\n;off printer IN A 192.168.1.20\n",
    );
    let file = read_files(&files, &name("home.arpa")).expect("two files");
    let off: Vec<Name<'static>> = file.off.iter().map(|record| record.name.clone()).collect();
    assert_eq!(off, [name("b.home.arpa"), name("printer.home.arpa")]);
}

/// An ANAME reads apart from the records, with its owner, its lifetime and a target read
/// against the origin. The type word reads in any case, as every type word does.
#[test]
fn an_aname_reads_apart_from_the_records() {
    let file = read(
        "$TTL 300\n@ IN ANAME lb.example.net.\nwww 60 aname web\nnas IN A 192.168.1.10\n",
        &name("home.arpa"),
    )
    .expect("a file with ANAME records");
    assert_eq!(file.records.len(), 1);
    assert_eq!(
        file.anames,
        vec![
            crate::Aname {
                owner: name("home.arpa"),
                ttl: Ttl::new(300).expect("a lifetime"),
                target: name("lb.example.net"),
            },
            crate::Aname {
                owner: name("www.home.arpa"),
                ttl: Ttl::new(60).expect("a lifetime"),
                target: name("web.home.arpa"),
            },
        ]
    );
}

/// ANAME has no type number, so the generic form cannot hold it. An ANAME with no target or
/// with two is refused, and so is a target that is not a name.
#[test]
fn an_aname_that_is_not_one_name_is_refused() {
    assert_eq!(
        refusal(r"@ IN ANAME \# 4 C0A8010A").problem,
        Problem::AnameGeneric
    );
    for text in ["@ IN ANAME", "@ IN ANAME lb.example.net. lb2.example.net."] {
        assert_eq!(refusal(text).problem, Problem::AnameWords, "{text}");
    }
    assert_eq!(refusal(r#"@ IN ANAME "a b""#).line, 2);
}

/// A type this build holds reads from the generic form of RFC 3597 as well, and is that type.
/// A type it does not hold is refused by its name in either form.
#[test]
fn a_held_type_reads_from_the_generic_form() {
    assert_eq!(
        one(r"nas IN A \# 4 C0A8010A").rdata,
        RData::A(std::net::Ipv4Addr::new(192, 168, 1, 10))
    );
    assert_eq!(
        one(r"files IN TYPE5 \# 15 036E617304686F6D65046172706100").rdata,
        RData::Cname(name("nas.home.arpa"))
    );
    assert_eq!(
        refusal(r"nas IN NSEC \# 1 00").problem,
        Problem::SignedType {
            rtype: RecordType::NSEC
        }
    );
    assert_eq!(
        refusal(r"nas IN A \# 4 C0A801").problem,
        Problem::GenericLength {
            declared: 4,
            found: 3
        }
    );
    let refused = refusal(r"old IN DNAME \# 4 01610000");
    assert!(
        matches!(refused.problem, Problem::NotItsType { .. }),
        "{refused}"
    );
}

/// The ZONEMD of RFC 8976 section 2.4 reads from a zone file as the RFC writes it, over three
/// lines inside parentheses, here with the digits of the second line in small letters, and the
/// generic form of the same octets reads to the same record. The fields are written from the text
/// of the RFC.
#[test]
fn a_zonemd_reads_over_several_lines_as_the_rfc_writes_it() {
    let read = one("@ 86400 IN ZONEMD 2018031500 1 1 (\n\
         \x20   FEBE3D4CE2EC2FFA4BA99D46CD69D6D29711E55217057BEE\n\
         \x20   7eb1a7b641a47ba7fed2dd5b97ae499fafa4f22c6bd647de )");
    assert_eq!(read.name, name("home.arpa"));
    assert_eq!(read.ttl.seconds(), 86400);
    let RData::Zonemd(zonemd) = &read.rdata else {
        panic!("a ZONEMD record: {read:?}");
    };
    assert_eq!(zonemd.serial(), dns_proto::Serial::new(2_018_031_500));
    assert_eq!((zonemd.scheme(), zonemd.algorithm()), (1, 1));
    let digest: String = zonemd
        .digest()
        .iter()
        .map(|octet| format!("{octet:02X}"))
        .collect();
    assert_eq!(
        digest,
        "FEBE3D4CE2EC2FFA4BA99D46CD69D6D29711E55217057BEE\
         7EB1A7B641A47BA7FED2DD5B97AE499FAFA4F22C6BD647DE"
    );
    let generic = one(&format!(
        "@ 86400 IN ZONEMD \\# 54 7848B78C0101{}",
        digest.to_lowercase()
    ));
    assert_eq!(generic, read);
}

/// A ZONEMD digest of 11 octets is refused in a zone file, in the text form and in the generic
/// form, with its line and the rule. A digest of 12 octets reads, the control.
#[test]
fn a_zonemd_digest_under_twelve_octets_is_refused_in_a_zone_file() {
    let rule = Problem::BreaksRule {
        rtype: RecordType::ZONEMD,
        rule: "a ZONEMD digest holds at least 12 octets",
    };
    for line in [
        "@ IN ZONEMD 1 1 1 000102030405060708090A",
        "@ IN ZONEMD 1 1 1 ( 0001020304 05060708090A )",
        "@ IN ZONEMD \\# 17 000000010101000102030405060708090A",
    ] {
        let refused = refusal(line);
        assert_eq!(refused.problem, rule, "{line}");
        assert_eq!(refused.line, 2, "{line}");
        assert!(
            refused
                .to_string()
                .contains("a ZONEMD digest holds at least 12 octets"),
            "{refused}"
        );
    }
    for line in [
        "@ IN ZONEMD 1 1 1 000102030405060708090A0B",
        "@ IN ZONEMD \\# 18 000000010101000102030405060708090A0B",
    ] {
        assert!(
            matches!(one(line).rdata, RData::Zonemd(_)),
            "the control {line}"
        );
    }
}

/// A NAPTR that breaks a rule of RFC 3403 is refused, and the message names the rule.
#[test]
fn a_naptr_that_breaks_a_rule_is_refused() {
    let refused = refusal(r#"sip IN NAPTR 100 10 "u" "E2U+sip" "!^.*$!x!" sip.example."#);
    assert_eq!(
        refused.problem,
        Problem::BreaksRule {
            rtype: RecordType::NAPTR,
            rule: "a regular expression and a replacement exclude each other"
        }
    );
    assert!(
        refused.to_string().contains("exclude each other"),
        "{refused}"
    );
}

#[test]
fn reads_every_type_this_build_holds() {
    assert_eq!(
        one("nas IN A 192.168.1.10").rdata,
        RData::A("192.168.1.10".parse().unwrap())
    );
    assert_eq!(
        one("nas IN AAAA 2001:db8::10").rdata,
        RData::Aaaa("2001:db8::10".parse().unwrap())
    );
    assert_eq!(
        one("files IN CNAME nas").rdata,
        RData::Cname(name("nas.home.arpa"))
    );
    assert_eq!(one("@ IN NS ns").rdata, RData::Ns(name("ns.home.arpa")));
    assert_eq!(
        one("10 IN PTR nas").rdata,
        RData::Ptr(name("nas.home.arpa"))
    );
    let RData::Soa(soa) = one("@ IN SOA ns admin ( 7 3600 600 604800 300 )").rdata else {
        panic!("a SOA record");
    };
    assert_eq!(soa.mname, name("ns.home.arpa"));
    assert_eq!(soa.serial, 7);
    assert_eq!(soa.minimum, 300);
}

#[test]
fn a_relative_name_and_an_absolute_name_mean_one_record() {
    let relative = one("nas IN A 192.168.1.10");
    let absolute = one("nas.home.arpa. IN A 192.168.1.10");
    assert_eq!(relative.name, absolute.name);
    assert_eq!(relative.name.to_string(), "nas.home.arpa.");
}

#[test]
fn the_at_sign_is_the_origin() {
    assert_eq!(one("@ IN A 192.168.1.2").name, name("home.arpa"));
}

#[test]
fn an_origin_line_changes_what_a_relative_name_means() {
    let read = records("$TTL 300\n$ORIGIN iot\nlight IN A 192.168.1.30\n").unwrap();
    assert_eq!(read[0].name, name("light.iot.home.arpa"));

    // And an absolute origin replaces it rather than joining it.
    let read = records("$TTL 300\n$ORIGIN example.com.\nwww IN A 192.0.2.1\n").unwrap();
    assert_eq!(read[0].name, name("www.example.com"));
}

#[test]
fn a_line_that_starts_with_a_space_takes_the_owner_above_it() {
    let read = records("$TTL 300\nnas IN A 192.168.1.10\n\tIN AAAA 2001:db8::10\n").unwrap();
    assert_eq!(read.len(), 2);
    assert_eq!(read[1].name, name("nas.home.arpa"));
}

/// The cases of `tools/differential/layouts/cases.py`, by name and in its order: one AAAA record in
/// an entry that opens with `(`, after the head and the record `above`.
fn paren_cases() -> Vec<(String, String)> {
    let after = [
        ("none", ""),
        ("blank", " "),
        ("tab", "\t"),
        ("comment", " ; c"),
        ("tight-comment", "; c"),
    ];
    let next = [
        ("indent", " IN AAAA 2001:db8::2 )"),
        ("owner", "www IN AAAA 2001:db8::2 )"),
        ("class", "IN AAAA 2001:db8::2 )"),
        ("lifetime", "60 IN AAAA 2001:db8::2 )"),
        ("type", "AAAA 2001:db8::2 )"),
        ("indented-owner", " www IN AAAA 2001:db8::2 )"),
        ("digit-owner", "1host IN AAAA 2001:db8::2 )"),
    ];
    let inline = [
        ("inline-owner", "( www IN AAAA 2001:db8::2 )"),
        ("inline-tight-owner", "(www IN AAAA 2001:db8::2 )"),
        ("inline-class", "( IN AAAA 2001:db8::2 )"),
        ("inline-lifetime", "( 60 IN AAAA 2001:db8::2 )"),
        ("indented-inline-owner", " ( www IN AAAA 2001:db8::2 )"),
        ("inline-digit-owner", "( 1host IN AAAA 2001:db8::2 )"),
    ];
    let extra = [
        ("extra-spf", "spf IN AAAA 2001:db8::2 )"),
        ("extra-afsdb", "afsdb IN AAAA 2001:db8::2 )"),
        ("extra-big-number", "4294967296 IN AAAA 2001:db8::2 )"),
    ];
    let head = [
        "$TTL 300",
        "@ IN SOA ns admin 1 3600 600 604800 300",
        "@ IN NS ns.example.org.",
        "above IN A 192.0.2.1",
    ];
    let file = |lines: &[&str], eol: &str| {
        let all: Vec<&str> = head.iter().copied().chain(lines.iter().copied()).collect();
        all.join(eol) + eol
    };
    let mut cases = Vec::new();
    for (place, paren) in [("alone", "("), ("indented", " (")] {
        for (name, rest) in after {
            for (start, line) in next {
                let opening = format!("{paren}{rest}");
                let text = file(&[&opening, line], "\n");
                cases.push((format!("{place}-{name}-{start}"), text));
            }
        }
    }
    for (name, line) in inline {
        cases.push((String::from(name), file(&[line], "\n")));
    }
    for (name, line) in extra {
        cases.push((String::from(name), file(&["( ", line], "\n")));
    }
    for (place, paren) in [("alone", "("), ("indented", " (")] {
        for (start, line) in next {
            cases.push((
                format!("crlf-{place}-{start}"),
                file(&[paren, line], "\r\n"),
            ));
        }
    }
    cases
}

/// What a case of the probe reads into: the owner of its AAAA record, or the refusal.
#[derive(Debug, Clone, Copy)]
enum Decided {
    Owner(&'static str),
    Refusal(&'static str),
}
use Decided::{Owner, Refusal};

/// Every case of the probe of a `(` that opens an entry reads as the table says. The table is
/// written from two runs of `tools/differential/layouts.sh` against BIND 9.20, on the reader of
/// 9d9f03d and on this one.
///
/// A read row is the owner that the reader of 9d9f03d gave the AAAA record, where it read the
/// case. It is BIND's owner where that reader refused the case and BIND read it: a written
/// owner after a `(` at the start of its line with a blank after it or an indent before the
/// owner, a first word that starts with a digit and is no lifetime, and a type name of other
/// servers. And `above` keeps its A record. A refused row is a case that both refuse, with the
/// message that the reader of 9d9f03d gave.
#[test]
fn a_paren_that_opens_an_entry_reads_as_the_probe_decided() {
    let decided: [(&str, Decided); 93] = [
        ("alone-none-indent", Owner("above")),
        ("alone-none-owner", Owner("www")),
        ("alone-none-class", Owner("in")),
        ("alone-none-lifetime", Owner("60")),
        (
            "alone-none-type",
            Refusal(
                "line 6: 2001:db8::2 is not a lifetime: write seconds, or units such as 1h30m, at most 2147483647 seconds",
            ),
        ),
        ("alone-none-indented-owner", Owner("www")),
        ("alone-none-digit-owner", Owner("1host")),
        ("alone-blank-indent", Owner("above")),
        ("alone-blank-owner", Owner("www")),
        ("alone-blank-class", Owner("above")),
        ("alone-blank-lifetime", Owner("above")),
        ("alone-blank-type", Owner("above")),
        ("alone-blank-indented-owner", Owner("www")),
        ("alone-blank-digit-owner", Owner("1host")),
        ("alone-tab-indent", Owner("above")),
        ("alone-tab-owner", Owner("www")),
        ("alone-tab-class", Owner("above")),
        ("alone-tab-lifetime", Owner("above")),
        ("alone-tab-type", Owner("above")),
        ("alone-tab-indented-owner", Owner("www")),
        ("alone-tab-digit-owner", Owner("1host")),
        ("alone-comment-indent", Owner("above")),
        ("alone-comment-owner", Owner("www")),
        ("alone-comment-class", Owner("above")),
        ("alone-comment-lifetime", Owner("above")),
        ("alone-comment-type", Owner("above")),
        ("alone-comment-indented-owner", Owner("www")),
        ("alone-comment-digit-owner", Owner("1host")),
        ("alone-tight-comment-indent", Owner("above")),
        ("alone-tight-comment-owner", Owner("www")),
        ("alone-tight-comment-class", Owner("in")),
        ("alone-tight-comment-lifetime", Owner("60")),
        (
            "alone-tight-comment-type",
            Refusal(
                "line 6: 2001:db8::2 is not a lifetime: write seconds, or units such as 1h30m, at most 2147483647 seconds",
            ),
        ),
        ("alone-tight-comment-indented-owner", Owner("www")),
        ("alone-tight-comment-digit-owner", Owner("1host")),
        ("indented-none-indent", Owner("above")),
        (
            "indented-none-owner",
            Refusal("line 6: www is not a record type"),
        ),
        ("indented-none-class", Owner("above")),
        ("indented-none-lifetime", Owner("above")),
        ("indented-none-type", Owner("above")),
        (
            "indented-none-indented-owner",
            Refusal("line 6: www is not a record type"),
        ),
        (
            "indented-none-digit-owner",
            Refusal(
                "line 6: 1host is not a lifetime: write seconds, or units such as 1h30m, at most 2147483647 seconds",
            ),
        ),
        ("indented-blank-indent", Owner("above")),
        (
            "indented-blank-owner",
            Refusal("line 6: www is not a record type"),
        ),
        ("indented-blank-class", Owner("above")),
        ("indented-blank-lifetime", Owner("above")),
        ("indented-blank-type", Owner("above")),
        (
            "indented-blank-indented-owner",
            Refusal("line 6: www is not a record type"),
        ),
        (
            "indented-blank-digit-owner",
            Refusal(
                "line 6: 1host is not a lifetime: write seconds, or units such as 1h30m, at most 2147483647 seconds",
            ),
        ),
        ("indented-tab-indent", Owner("above")),
        (
            "indented-tab-owner",
            Refusal("line 6: www is not a record type"),
        ),
        ("indented-tab-class", Owner("above")),
        ("indented-tab-lifetime", Owner("above")),
        ("indented-tab-type", Owner("above")),
        (
            "indented-tab-indented-owner",
            Refusal("line 6: www is not a record type"),
        ),
        (
            "indented-tab-digit-owner",
            Refusal(
                "line 6: 1host is not a lifetime: write seconds, or units such as 1h30m, at most 2147483647 seconds",
            ),
        ),
        ("indented-comment-indent", Owner("above")),
        (
            "indented-comment-owner",
            Refusal("line 6: www is not a record type"),
        ),
        ("indented-comment-class", Owner("above")),
        ("indented-comment-lifetime", Owner("above")),
        ("indented-comment-type", Owner("above")),
        (
            "indented-comment-indented-owner",
            Refusal("line 6: www is not a record type"),
        ),
        (
            "indented-comment-digit-owner",
            Refusal(
                "line 6: 1host is not a lifetime: write seconds, or units such as 1h30m, at most 2147483647 seconds",
            ),
        ),
        ("indented-tight-comment-indent", Owner("above")),
        (
            "indented-tight-comment-owner",
            Refusal("line 6: www is not a record type"),
        ),
        ("indented-tight-comment-class", Owner("above")),
        ("indented-tight-comment-lifetime", Owner("above")),
        ("indented-tight-comment-type", Owner("above")),
        (
            "indented-tight-comment-indented-owner",
            Refusal("line 6: www is not a record type"),
        ),
        (
            "indented-tight-comment-digit-owner",
            Refusal(
                "line 6: 1host is not a lifetime: write seconds, or units such as 1h30m, at most 2147483647 seconds",
            ),
        ),
        ("inline-owner", Owner("www")),
        ("inline-tight-owner", Owner("www")),
        ("inline-class", Owner("above")),
        ("inline-lifetime", Owner("above")),
        (
            "indented-inline-owner",
            Refusal("line 5: www is not a record type"),
        ),
        ("inline-digit-owner", Owner("1host")),
        ("extra-spf", Owner("spf")),
        ("extra-afsdb", Owner("afsdb")),
        ("extra-big-number", Owner("4294967296")),
        ("crlf-alone-indent", Owner("above")),
        ("crlf-alone-owner", Owner("www")),
        ("crlf-alone-class", Owner("above")),
        ("crlf-alone-lifetime", Owner("above")),
        ("crlf-alone-type", Owner("above")),
        ("crlf-alone-indented-owner", Owner("www")),
        ("crlf-alone-digit-owner", Owner("1host")),
        ("crlf-indented-indent", Owner("above")),
        (
            "crlf-indented-owner",
            Refusal("line 6: www is not a record type"),
        ),
        ("crlf-indented-class", Owner("above")),
        ("crlf-indented-lifetime", Owner("above")),
        ("crlf-indented-type", Owner("above")),
        (
            "crlf-indented-indented-owner",
            Refusal("line 6: www is not a record type"),
        ),
        (
            "crlf-indented-digit-owner",
            Refusal(
                "line 6: 1host is not a lifetime: write seconds, or units such as 1h30m, at most 2147483647 seconds",
            ),
        ),
    ];
    let cases = paren_cases();
    assert_eq!(cases.len(), decided.len());
    let above = format!("{:?}", one("above IN A 192.0.2.1"));
    for ((name, text), (named, want)) in cases.iter().zip(decided) {
        assert_eq!(name, named, "the table follows the cases");
        match (records(text), want) {
            (Ok(read), Owner(owner)) => {
                let aaaa = read
                    .iter()
                    .find(|record| record.record_type() == RecordType::AAAA)
                    .map(|record| record.name.to_string().to_ascii_lowercase());
                assert_eq!(
                    aaaa,
                    Some(format!("{owner}.home.arpa.")),
                    "{name}: {text:?}"
                );
                let kept = read.iter().any(|record| format!("{record:?}") == above);
                assert!(kept, "{name}: above lost its A record: {read:?}");
            }
            (Err(refused), Refusal(message)) => {
                assert_eq!(refused.to_string(), message, "{name}: {text:?}");
            }
            (got, want) => panic!("{name}: {got:?}, and the table says {want:?}"),
        }
    }
}

/// A first word names an owner after a `(` at the start of its line only where it can be no
/// lifetime, class or type. A word that starts with a digit and reads as no lifetime names one,
/// and so does a type name of other servers that the frozen list lacks. A quoted word, a
/// directive and ANAME name none.
#[test]
fn a_first_word_names_an_owner_where_it_can_be_nothing_else() {
    for (text, owner) in [
        ("www", true),
        ("\\#", true),
        ("1host", true),
        ("4294967296", true),
        ("spf", true),
        ("afsdb", true),
        ("TYPE65536", true),
        ("in", false),
        ("CLASS1", false),
        ("60", false),
        ("1h", false),
        ("2147483647", false),
        ("aaaa", false),
        ("TYPE65280", false),
        ("MB", false),
        ("aname", false),
        ("$TTL", false),
    ] {
        let word = Word::new(String::from(text), false);
        assert_eq!(names_an_owner(&word), owner, "{text}");
    }
    assert!(!names_an_owner(&Word::new(String::from("www"), true)));
}

/// The names of types that `dns-proto` learned after the type words froze. Each reads as a type
/// after an owner, and names an owner as the first word of an entry, as it did before.
const LEARNED_LATER: [&str; 1] = ["ZONEMD"];

/// The type words of the rule are the names that `RecordType::parse` read at 9d9f03d, and
/// ANAME. Every name that `dns-proto` prints for a type is one of them or a name of
/// `LEARNED_LATER`, so a name that it learns later fails here until one of the two lists takes it
/// on purpose: a new type word turns an owner of a file that loads into a type. Each word but
/// ANAME still reads as a type, and each name learned later still names an owner, in a file too,
/// as the first word after a `(` at the start of its line.
#[test]
fn the_type_words_are_frozen() {
    for value in 0..=u16::MAX {
        let printed = RecordType::new(value).to_string();
        if printed != format!("TYPE{value}") {
            assert!(
                TYPE_WORDS.contains(&printed.as_str()) || LEARNED_LATER.contains(&printed.as_str()),
                "{printed} is not frozen"
            );
        }
    }
    for name in LEARNED_LATER {
        assert!(RecordType::parse(name).is_some(), "{name}");
        assert!(!TYPE_WORDS.contains(&name), "{name}");
        for text in [name.to_owned(), name.to_ascii_lowercase()] {
            assert!(names_an_owner(&Word::new(text.clone(), false)), "{text}");
            let read = records(&format!(
                "$TTL 300\nabove IN A 192.0.2.1\n( \n{text} IN AAAA 2001:db8::2 )\n"
            ))
            .unwrap_or_else(|refused| panic!("{text}: {refused}"));
            let owners: Vec<String> = read.iter().map(|record| record.name.to_string()).collect();
            let owner = format!("{text}.home.arpa.");
            assert_eq!(owners, ["above.home.arpa.", owner.as_str()], "{text}");
        }
    }
    for word in TYPE_WORDS.iter().filter(|word| **word != "ANAME") {
        assert!(RecordType::parse(word).is_some(), "{word}");
        assert!(is_type_word(&word.to_ascii_lowercase()), "{word}");
    }
    assert!(is_type_word("type65535") && !is_type_word("TYPE+1") && !is_type_word("TYPE"));
}

#[test]
fn an_indented_first_record_has_no_owner_to_take() {
    let refused = records("$TTL 300\n\tIN A 192.168.1.10\n").expect_err("no owner anywhere");
    assert_eq!(refused.problem, Problem::NoOwner);
    assert_eq!(refused.line, 2);
}

#[test]
fn the_lifetime_comes_from_the_record_then_from_the_file() {
    assert_eq!(one("nas IN A 192.168.1.10").ttl.seconds(), 300, "from $TTL");
    assert_eq!(
        one("nas 60 IN A 192.168.1.10").ttl.seconds(),
        60,
        "the record's own"
    );
    assert_eq!(
        one("nas IN 60 A 192.168.1.10").ttl.seconds(),
        60,
        "either order"
    );

    let refused = records("nas IN A 192.168.1.10\n").expect_err("nothing gives a lifetime");
    assert_eq!(refused.problem, Problem::NoTtl);
}

/// RFC 1035 section 5.1: a record with no lifetime of its own takes the last one a record
/// stated. A file written before `$TTL` existed uses that rule, and review found it
/// refused.
#[test]
fn a_record_with_no_lifetime_takes_the_last_one_stated() {
    let read = records(
        "@ 300 IN SOA ns admin ( 1 3600 600 604800 300 )\n   IN NS ns\nnas 60 IN A 192.168.1.10\nprinter IN A 192.168.1.11\n",
    )
    .unwrap_or_else(|refused| panic!("{refused}"));
    let seconds: Vec<u32> = read.iter().map(|record| record.ttl.seconds()).collect();
    assert_eq!(seconds, vec![300, 300, 60, 60]);

    // `$TTL` still wins over the last one stated, which is the rule RFC 2308 section 4
    // added and what every file written this century means.
    let read = records("nas 60 IN A 192.168.1.10\n$TTL 300\nprinter IN A 192.168.1.11\n")
        .unwrap_or_else(|refused| panic!("{refused}"));
    assert_eq!(read.last().expect("the second record").ttl.seconds(), 300);
}

#[test]
fn a_class_other_than_in_is_refused() {
    assert!(matches!(
        refusal("nas CH A 192.168.1.10").problem,
        Problem::Class { .. }
    ));
    assert!(matches!(
        refusal("nas CLASS3 A 192.168.1.10").problem,
        Problem::Class { .. }
    ));
    assert_eq!(one("nas IN A 192.168.1.10").class, Class::IN);
    assert_eq!(
        one("nas A 192.168.1.10").class,
        Class::IN,
        "the class can be left out"
    );
    // `CLASS1` is IN written the numbered way (RFC 3597 section 5), so it is the same class.
    // Review found it refused along with the classes this server does not answer for.
    assert_eq!(
        one("nas CLASS1 A 192.168.1.10").class,
        Class::IN,
        "the numbered spelling of IN"
    );
    // Every other class word is read without case, so this one is too. Review asked for the
    // test, because the accepted list is matched without case and nothing exercised it.
    assert_eq!(
        one("nas class1 A 192.168.1.10").class,
        Class::IN,
        "the numbered spelling in lower case"
    );
}

#[test]
fn a_comment_and_a_blank_line_hold_no_record() {
    let read =
        records("$TTL 300\n; a comment\n\n   \nnas IN A 192.168.1.10 ; and one here\n").unwrap();
    assert_eq!(read.len(), 1);
}

#[test]
fn parentheses_join_lines_into_one_record() {
    let read =
        records("$TTL 300\n@ IN SOA ns admin (\n 1 ; the serial\n 3600\n 600\n 604800\n 300 )\n")
            .unwrap();
    assert_eq!(read.len(), 1);
    let RData::Soa(soa) = &read[0].rdata else {
        panic!("a SOA record");
    };
    assert_eq!(soa.expire, 604_800);
}

#[test]
fn a_parenthesis_without_a_partner_is_refused() {
    assert_eq!(
        records("$TTL 300\n@ IN SOA ns admin ( 1 3600 600 604800 300\n")
            .expect_err("no closing parenthesis")
            .problem,
        Problem::UnmatchedParenthesis
    );
    assert_eq!(
        refusal("@ IN SOA ns admin ) 1 3600 600 604800 300").problem,
        Problem::UnmatchedParenthesis
    );
}

#[test]
fn a_txt_record_holds_its_strings() {
    let RData::Txt(txt) = one("note IN TXT \"hello world\"").rdata else {
        panic!("a TXT record");
    };
    assert_eq!(txt.strings().collect::<Vec<_>>(), vec![b"hello world"]);

    let RData::Txt(txt) = one("note IN TXT \"one\" \"two\"").rdata else {
        panic!("two strings");
    };
    assert_eq!(
        txt.strings().collect::<Vec<_>>(),
        vec![b"one".as_slice(), b"two".as_slice()]
    );

    let RData::Txt(txt) = one("note IN TXT bare").rdata else {
        panic!("an unquoted string is one string");
    };
    assert_eq!(txt.strings().collect::<Vec<_>>(), vec![b"bare"]);
}

/// `\DDD` and `\X` read in every word of a line, the owner included (RFC 1035 section 5.1): a
/// dot inside a label of the owner, a letter as three digits in the owner and in a name of the
/// data, and both in an unquoted string.
#[test]
fn escapes_read_in_every_word_the_owner_included() {
    let dotted = one(r"a\.b IN A 192.0.2.1");
    assert_eq!(
        dotted.name.label_count(),
        name("home.arpa").label_count() + 1
    );
    assert_eq!(dotted.name.to_string(), r"a\.b.home.arpa.");
    assert_eq!(one(r"\097x IN A 192.0.2.1").name, name("ax.home.arpa"));
    assert_eq!(
        one(r"x IN CNAME t\097rget").rdata,
        RData::Cname(name("target.home.arpa"))
    );
    let RData::Txt(txt) = one(r"note IN TXT \065b\c").rdata else {
        panic!("a TXT record");
    };
    assert_eq!(txt.strings().collect::<Vec<_>>(), vec![b"Abc"]);
}

#[test]
fn a_quoted_string_holds_what_would_otherwise_end_it() {
    let RData::Txt(txt) = one("note IN TXT \"a ; b ( c \\\" d\"").rdata else {
        panic!("a TXT record");
    };
    assert_eq!(
        txt.strings().collect::<Vec<_>>(),
        vec![b"a ; b ( c \" d".as_slice()],
        "a semicolon, a parenthesis and an escaped quote are all content"
    );
}

#[test]
fn a_string_over_255_bytes_is_refused() {
    let long = "a".repeat(RData::MAX_STRING + 1);
    assert!(matches!(
        refusal(&format!("note IN TXT \"{long}\"")).problem,
        Problem::StringTooLong { .. }
    ));
    let edge = "a".repeat(RData::MAX_STRING);
    one(&format!("note IN TXT \"{edge}\""));
}

#[test]
fn a_string_that_does_not_end_on_its_line_is_refused() {
    assert_eq!(
        refusal("note IN TXT \"open").problem,
        Problem::UnterminatedString
    );
    assert_eq!(
        records("$TTL 300\nnote IN TXT \"open\nnas IN A 192.168.1.10\n")
            .expect_err("the quote never closes")
            .problem,
        Problem::UnterminatedString
    );
}

#[test]
fn an_unknown_type_is_refused_and_names_the_word_and_the_line() {
    let refused = refusal("nas IN WIDGET 1");
    assert_eq!(
        refused.problem,
        Problem::UnknownType {
            word: String::from("WIDGET")
        }
    );
    assert_eq!(refused.line, 2);
    assert!(refused.to_string().contains("line 2"), "{refused}");
    assert!(refused.to_string().contains("WIDGET"), "{refused}");
}

/// A type with no text form here reads from the generic form alone, and its text form is
/// refused with a message that names the generic form. An unknown type keeps its
/// bytes as they came.
#[test]
fn a_type_with_no_text_form_reads_from_the_generic_form_alone() {
    for (text, rtype) in [
        ("nas IN TYPE18 1 host", RecordType::new(18)),
        ("nas IN TYPE9999 1", RecordType::new(9999)),
    ] {
        let refused = refusal(text);
        assert_eq!(refused.problem, Problem::TypeNotHeld { rtype }, "{text}");
        assert!(refused.to_string().contains("generic form"), "{refused}");
    }
    let unknown = one(r"nas IN TYPE65000 \# 4 0A000001");
    assert_eq!(unknown.record_type(), RecordType::new(65000));
    assert_eq!(unknown.rdata.to_string(), r"\# 4 0A000001");
    // AFSDB holds a number and a host (RFC 3597 section 4), so its bytes are read as that.
    let afsdb = one(r"nas IN TYPE18 \# 7 0001 03616673 00");
    assert_eq!(afsdb.record_type(), RecordType::new(18));
    assert!(
        afsdb.rdata.to_string().starts_with(r"\# 7 "),
        "{}",
        afsdb.rdata
    );
    let refused = refusal(r"nas IN TYPE18 \# 0");
    assert!(
        refused.to_string().contains("generic form holds no TYPE18"),
        "{refused}"
    );
}

#[test]
fn a_type_reads_in_any_case() {
    assert_eq!(
        one("nas in aaaa 2001:db8::10").rdata,
        RData::Aaaa("2001:db8::10".parse().unwrap())
    );
}

#[test]
fn the_wrong_number_of_words_is_refused() {
    assert_eq!(
        refusal("nas IN A 192.168.1.10 192.168.1.11").problem,
        Problem::ExtraWords {
            rtype: RecordType::A
        }
    );
    assert_eq!(
        refusal("nas IN A").problem,
        Problem::MissingWords {
            rtype: RecordType::A
        }
    );
    assert_eq!(
        refusal("@ IN SOA ns admin 1 3600 600").problem,
        Problem::MissingWords {
            rtype: RecordType::SOA
        }
    );
    assert_eq!(refusal("nas").problem, Problem::NothingAfterTheOwner);
}

#[test]
fn an_address_of_the_wrong_kind_is_refused() {
    assert!(matches!(
        refusal("nas IN A 2001:db8::10").problem,
        Problem::BadAddress { .. }
    ));
    assert!(matches!(
        refusal("nas IN AAAA 192.168.1.10").problem,
        Problem::BadAddress { .. }
    ));
}

#[test]
fn a_number_that_is_not_a_number_is_refused() {
    assert!(matches!(
        refusal("@ IN SOA ns admin ( 1h 3600 600 604800 300 )").problem,
        Problem::BadNumber { .. }
    ));
}

#[test]
fn a_lifetime_outside_the_range_is_refused() {
    assert!(matches!(
        records("$TTL 4294967295\nnas IN A 192.168.1.10\n")
            .expect_err("over the 31 bits a lifetime holds")
            .problem,
        Problem::BadTtl { .. }
    ));
}

/// The lifetime column and `$TTL` read units, as BIND writes them, and a record holds the
/// seconds. A lifetime past 2147483647 seconds is refused, as it was in seconds.
#[test]
fn a_lifetime_reads_with_units_in_the_column_and_in_ttl() {
    let read = records("$TTL 1h\nnas IN A 192.0.2.1\nprinter 1H30M IN A 192.0.2.2\n")
        .expect("lifetimes with units");
    let seconds: Vec<u32> = read.iter().map(|record| record.ttl.seconds()).collect();
    assert_eq!(seconds, [3_600, 5_400]);
    assert_eq!(one("nas 2d IN A 192.0.2.1").ttl.seconds(), 172_800);
    for text in ["nas 1h30 IN A 192.0.2.1", "nas 1x IN A 192.0.2.1"] {
        let refused = records(&format!("$TTL 300\n{text}\n")).expect_err(text);
        assert!(
            refused.to_string().contains("units such as 1h30m"),
            "{text}: {refused}"
        );
    }
    let refused = records("$TTL 300\nnas 2147483648 IN A 192.0.2.1\n").expect_err("past the cap");
    assert!(matches!(refused.problem, Problem::BadTtl { .. }));
    assert_eq!(
        one("nas 2147483647 IN A 192.0.2.1").ttl.seconds(),
        2_147_483_647
    );
    // The tokenizer of SVCB and HTTPS finds the type past a lifetime with units as well.
    let https = one(r#"@ 1h IN HTTPS 1 . alpn="h3,h2""#);
    assert_eq!(https.ttl.seconds(), 3_600);
    assert_eq!(https.record_type(), RecordType::HTTPS);
}

/// A directive this build does not read is refused by its name, `$GENERATE` included: a file
/// that uses it is expanded first, by the server that wrote it.
#[test]
fn a_directive_this_build_does_not_read_is_refused() {
    // One text holds no other file, so an include from it names a file that is not there.
    assert_eq!(
        records("$INCLUDE other.zone\n")
            .expect_err("no other file here")
            .problem,
        Problem::IncludeMissing {
            file: "other.zone".to_owned()
        }
    );
    let refused = records("$GENERATE 1-10 host$ A 192.0.2.$\n").expect_err("no generate here");
    assert!(matches!(refused.problem, Problem::UnknownDirective { .. }));
    assert!(refused.to_string().contains("$GENERATE"), "{refused}");
    assert!(matches!(
        records("$TTL\n").expect_err("nothing after it").problem,
        Problem::EmptyDirective { .. }
    ));
}

#[test]
fn a_word_after_what_a_directive_takes_is_refused() {
    // Reading the value and dropping the rest of the line hides a mistake in the file.
    // Review found both directives doing that.
    assert!(matches!(
        records("$ORIGIN iot.home.arpa. garbage\n")
            .expect_err("one value, not two")
            .problem,
        Problem::ExtraAfterDirective { .. }
    ));
    assert!(matches!(
        records("$TTL 300 600\n")
            .expect_err("one value, not two")
            .problem,
        Problem::ExtraAfterDirective { .. }
    ));
    let refused = records("$INCLUDE iot.zone iot garbage\n").expect_err("two values, not three");
    assert!(
        matches!(refused.problem, Problem::ExtraAfterDirective { .. }),
        "{refused:?}"
    );
    assert!(
        refused.to_string().contains("a file and an origin"),
        "{refused}"
    );
}

/// The SOA and NS of `home.arpa`, which every zone of the include tests starts with.
const TOP: &str = "$TTL 300\n@ SOA ns admin 1 3600 600 604800 300\n@ NS ns\n";

/// Read `start` as `records.zone`, with `others` beside it in the zone's directory.
fn with_files(start: &str, others: &[(&str, &str)]) -> Result<File, InFile> {
    let mut files = Files::one(start);
    for (file, text) in others {
        files.insert(file, text);
    }
    read_files(&files, &name("home.arpa"))
}

/// The owner and the data of every A record, in the order the files gave them.
fn addresses(file: &File) -> Vec<(String, String)> {
    file.records
        .iter()
        .filter(|record| record.record_type() == RecordType::A)
        .map(|record| (record.name.to_string(), record.rdata.to_string()))
        .collect()
}

fn pair(owner: &str, address: &str) -> (String, String) {
    (owner.to_owned(), address.to_owned())
}

/// An include reads against the origin its line names, and the origin of the file that
/// includes it comes back after it (RFC 1035 section 5.1). A `$ORIGIN` inside the included file
/// stays inside it.
#[test]
fn an_include_reads_with_its_own_origin() {
    let start = format!("{TOP}$INCLUDE iot.zone iot\nnas A 192.168.1.10\n");
    let iot = "plug A 192.168.2.1\n$ORIGIN cams.iot.home.arpa.\ndoor A 192.168.2.2\n";
    let file = with_files(&start, &[("iot.zone", iot)]).expect("a zone of two files");
    assert_eq!(
        addresses(&file),
        [
            pair("plug.iot.home.arpa.", "192.168.2.1"),
            pair("door.cams.iot.home.arpa.", "192.168.2.2"),
            pair("nas.home.arpa.", "192.168.1.10"),
        ]
    );

    // With no origin on its line, the included file reads against the origin in force.
    let start = format!("{TOP}$ORIGIN lab\n$INCLUDE hosts.zone\n");
    let file =
        with_files(&start, &[("hosts.zone", "box A 192.168.3.1\n")]).expect("a zone of two files");
    assert_eq!(
        addresses(&file),
        [pair("box.lab.home.arpa.", "192.168.3.1")]
    );
}

/// An included file starts with the owner in force, and the file that includes it keeps its
/// own owner after it, as BIND reads them. So the first line of the included file can start
/// with a space, and an indented line after the include takes the owner from above the
/// include.
#[test]
fn an_include_starts_with_the_owner_in_force() {
    let start = format!("{TOP}nas A 192.168.1.10\n$INCLUDE more.zone\n  A 192.168.1.11\n");
    let more = "  A 192.168.1.12\nprinter A 192.168.1.20\n";
    let file = with_files(&start, &[("more.zone", more)]).expect("a zone of two files");
    assert_eq!(
        addresses(&file),
        [
            pair("nas.home.arpa.", "192.168.1.10"),
            pair("nas.home.arpa.", "192.168.1.12"),
            pair("printer.home.arpa.", "192.168.1.20"),
            pair("nas.home.arpa.", "192.168.1.11"),
        ]
    );
}

/// `$TTL` and the last lifetime a record stated carry on across files, as BIND reads them, so
/// a `$TTL` in an included file holds below its `$INCLUDE` line too.
#[test]
fn a_lifetime_carries_across_files() {
    let start = format!("{TOP}$INCLUDE ttl.zone\nnas A 192.168.1.10\n");
    let file = with_files(&start, &[("ttl.zone", "$TTL 60\n")]).expect("a zone of two files");
    let nas = file
        .records
        .iter()
        .find(|record| record.record_type() == RecordType::A)
        .expect("the record of nas");
    assert_eq!(Some(nas.ttl), Ttl::new(60));
}

/// One file included twice, side by side, is no loop: a template read at two origins.
#[test]
fn a_file_included_twice_side_by_side_reads_twice() {
    let start = format!("{TOP}$INCLUDE host.zone one\n$INCLUDE host.zone two\n");
    let file =
        with_files(&start, &[("host.zone", "@ A 192.168.4.1\n")]).expect("a template read twice");
    assert_eq!(
        addresses(&file),
        [
            pair("one.home.arpa.", "192.168.4.1"),
            pair("two.home.arpa.", "192.168.4.1"),
        ]
    );
}

/// A file that is already open above an include would read forever, so the include is refused,
/// and the refusal names the file whose line it is.
#[test]
fn an_include_loop_is_refused() {
    let start = format!("{TOP}$INCLUDE a.zone\n");
    let refused = with_files(
        &start,
        &[
            ("a.zone", "$INCLUDE b.zone\n"),
            ("b.zone", "\n$INCLUDE a.zone\n"),
        ],
    )
    .expect_err("a loop");
    assert_eq!(refused.file, "b.zone");
    assert_eq!(refused.refused.line, 2);
    assert_eq!(
        refused.refused.problem,
        Problem::IncludeLoop {
            file: "a.zone".to_owned()
        }
    );
    // The start is in every chain.
    let start = format!("{TOP}$INCLUDE records.zone\n");
    let refused = with_files(&start, &[]).expect_err("a loop through the start");
    assert_eq!(refused.file, Files::START);
    assert!(matches!(
        refused.refused.problem,
        Problem::IncludeLoop { .. }
    ));
}

/// Includes nest four deep. The start is level 0, so the file at level 4 reads, and an include
/// in it is refused.
#[test]
fn a_fifth_level_of_include_is_refused() {
    let levels: Vec<(String, String)> = (1..=5)
        .map(|level| {
            let next = format!("$INCLUDE level{}.zone\n", level + 1);
            (
                format!("level{level}.zone"),
                format!("host{level} A 192.168.5.{level}\n"),
                next,
            )
        })
        .map(|(file, record, next)| (file, format!("{record}{next}")))
        .collect();
    let others: Vec<(&str, &str)> = levels
        .iter()
        .map(|(file, text)| (file.as_str(), text.as_str()))
        .collect();
    let start = format!("{TOP}$INCLUDE level1.zone\n");

    let refused = with_files(&start, &others).expect_err("a fifth level");
    assert_eq!(refused.file, "level4.zone");
    assert_eq!(
        refused.refused.problem,
        Problem::IncludeDepth {
            limit: crate::MAX_INCLUDE_DEPTH
        }
    );

    // Level 4 with no include of its own reads, so four levels is the edge.
    let mut four = others.clone();
    four[3] = ("level4.zone", "host4 A 192.168.5.4\n");
    let file = with_files(&start, &four).expect("four levels");
    assert_eq!(addresses(&file).len(), crate::MAX_INCLUDE_DEPTH);
}

/// An include names a `*.zone` file of the zone's own directory, by its name alone.
#[test]
fn an_include_of_a_path_is_refused() {
    for name in [
        "sub/hosts.zone",
        "../other/records.zone",
        "/etc/hosts.zone",
        "sub\\\\hosts.zone",
        ".hidden.zone",
        ".zone",
        "zone.toml",
        "hosts",
        "h\\032osts.zone",
        "caf\u{e9}.zone",
        "$hosts.zone",
    ] {
        let start = format!("{TOP}$INCLUDE {name}\n");
        let refused = with_files(&start, &[(name, "")]).expect_err("not a file of the zone");
        assert!(
            matches!(refused.refused.problem, Problem::IncludeName { .. }),
            "{name}: {:?}",
            refused.refused
        );
    }
}

/// One zone reads 64 files, the start and each include counted, so one file included again and
/// again reaches the limit.
#[test]
fn an_include_past_the_count_of_files_is_refused() {
    let includes = |count: usize| format!("{TOP}{}", "$INCLUDE host.zone\n".repeat(count));
    let others = [("host.zone", ";\n")];
    with_files(&includes(crate::MAX_FILES - 1), &others).expect("64 files, the start counted");
    let refused = with_files(&includes(crate::MAX_FILES), &others).expect_err("65 files");
    assert_eq!(refused.refused.line, 4 + crate::MAX_FILES - 1);
    assert_eq!(
        refused.refused.problem,
        Problem::TooManyFiles {
            limit: crate::MAX_FILES
        }
    );
}

/// The text of one zone is 32 MiB at most, the start and each include counted, so an include
/// cannot multiply the bound of one file. Two files of half the bound each are the shape that
/// `config` passes, which bounds one file at 16 MiB.
#[test]
fn an_include_past_the_bytes_of_text_is_refused() {
    let start = format!("{TOP}$INCLUDE a.zone\n$INCLUDE b.zone\n");
    // A comment line of `bytes` bytes.
    let comment = |bytes: usize| format!(";{}\n", "x".repeat(bytes - 2));
    let half = crate::MAX_TEXT_BYTES / 2;
    let a = comment(half);
    let edge = comment(crate::MAX_TEXT_BYTES - half - start.len());
    with_files(&start, &[("a.zone", &a), ("b.zone", &edge)]).expect("32 MiB of text in all");

    let over = comment(crate::MAX_TEXT_BYTES - half - start.len() + 1);
    let refused =
        with_files(&start, &[("a.zone", &a), ("b.zone", &over)]).expect_err("one byte past");
    assert_eq!(refused.file, Files::START);
    assert_eq!(refused.refused.line, 5, "the line of the second include");
    assert_eq!(
        refused.refused.problem,
        Problem::TooMuchText {
            limit: crate::MAX_TEXT_BYTES
        }
    );
}

/// The start counts against the text of the zone too, for a caller that reads one text.
#[test]
fn a_start_past_the_bytes_of_text_is_refused() {
    let text = format!("{TOP};{}\n", "x".repeat(crate::MAX_TEXT_BYTES));
    let refused = read(&text, &name("home.arpa")).expect_err("one file past the bound");
    assert_eq!(refused.line, 1);
    assert_eq!(
        refused.problem,
        Problem::TooMuchText {
            limit: crate::MAX_TEXT_BYTES
        }
    );
}

#[test]
fn a_txt_record_over_the_rdata_limit_is_refused() {
    // RDLENGTH is 16 bits, so a record over 65,535 bytes cannot go on the wire. The reader
    // refuses it while it reads the strings, rather than holding the whole thing first.
    let string = format!("\"{}\"", "a".repeat(RData::MAX_STRING));
    let strings = vec![string; 300].join(" ");
    let refused = refusal(&format!("note IN TXT {strings}"));
    assert!(
        matches!(
            refused.problem,
            Problem::RdataTooLong {
                limit: RData::MAX_LEN,
                ..
            }
        ),
        "{refused:?}"
    );
}

#[test]
fn a_line_of_more_words_than_any_record_takes_is_refused() {
    // Review found every word of a line held before the record was read, so a line of two
    // million words allocated all of them first. The bound is on the words, not the record.
    let words = vec!["x"; MAX_WORDS + 2].join(" ");
    let refused = refusal(&format!("host IN A 192.168.1.10 {words}"));
    assert_eq!(refused.problem, Problem::TooManyWords { limit: MAX_WORDS });
}

#[test]
fn two_words_with_no_space_between_them_are_refused() {
    // Reading them as two words accepts a line that is missing a space, and a TXT record
    // whose strings run together means something else than the line says. Review found it.
    assert_eq!(
        refusal("note IN TXT \"left\"\"right\"").problem,
        Problem::JoinedWords
    );
    assert_eq!(
        refusal("note IN TXT left\"right\"").problem,
        Problem::JoinedWords
    );

    // A parenthesis and a comment are not words, so they still need no space.
    one("note IN TXT \"left\" \"right\"");
    one("host IN A 192.168.1.10;the one host");
    assert_eq!(
        records("$TTL 300\n@ IN SOA ns admin (1 3600 600 604800 300)\n")
            .expect("a soa with no space inside its parentheses")
            .len(),
        1
    );
}

/// OPT and the types 128 to 255 are no data of a record, and a signer makes the five DNSSEC
/// types. Each refusal names its reason, by the name of the type and in the generic
/// form. A type that a build can hold one day keeps its own message.
#[test]
fn a_signer_type_and_a_meta_type_are_refused_for_their_reason() {
    let signed = |rtype| Problem::SignedType { rtype };
    let meta = |rtype| Problem::NotRecordData { rtype };
    for (line, problem) in [
        ("@ IN RRSIG x", signed(RecordType::RRSIG)),
        ("@ IN NSEC x", signed(RecordType::NSEC)),
        ("@ IN DNSKEY x", signed(RecordType::DNSKEY)),
        ("@ IN NSEC3 x", signed(RecordType::NSEC3)),
        ("@ IN NSEC3PARAM x", signed(RecordType::NSEC3PARAM)),
        ("@ IN TYPE46 \\# 0", signed(RecordType::RRSIG)),
        ("@ IN TYPE48 \\# 0", signed(RecordType::DNSKEY)),
        ("@ IN OPT x", meta(RecordType::OPT)),
        ("@ IN TYPE41 \\# 0", meta(RecordType::OPT)),
        ("@ IN TYPE255 \\# 0", meta(RecordType::ANY)),
        ("@ IN AXFR x", meta(RecordType::AXFR)),
        ("@ IN TSIG x", meta(RecordType::new(250))),
        ("@ IN TYPE128 \\# 0", meta(RecordType::new(128))),
        ("@ IN ANY x", meta(RecordType::ANY)),
        ("@ 300 IN ANY x", meta(RecordType::ANY)),
        ("@ IN TKEY x", meta(RecordType::TKEY)),
        ("@ IN MAILA x", meta(RecordType::MAILA)),
        ("@ IN MAILB x", meta(RecordType::MAILB)),
        ("@ IN TYPE0 \\# 0", meta(RecordType::new(0))),
        ("@ IN TYPE65535 \\# 0", meta(RecordType::new(65535))),
    ] {
        assert_eq!(refusal(line).problem, problem, "{line}");
    }
    // A type that is neither a signer type nor a meta type reads from the generic form.
    let afsdb = one(r"@ IN TYPE18 \# 7 0001 03616673 00");
    assert_eq!(afsdb.record_type(), RecordType::new(18));
    assert!(HELD.iter().all(|rtype| !SIGNED.contains(rtype)));
    // ANY first is the class, which the reader refuses as a class.
    assert_eq!(
        refusal("@ ANY A 192.168.1.10").problem,
        Problem::Class {
            word: String::from("ANY")
        }
    );
}

/// A bare `key=` and a quoted value right after it are one word, the form of a parameter of
/// SVCB and HTTPS (RFC 9460 Appendix A). Its escapes stay as written, as in any word.
#[test]
fn a_key_and_a_quoted_value_are_one_paired_word() {
    let mut cut = Cut::new("@ IN SVCB 1 . alpn=\"h3,h2\" key65000=\"a\\\"b c\" port=53\n");
    let entry = cut.next_entry().unwrap().unwrap();
    let words: Vec<(&str, bool, bool)> = entry
        .words
        .iter()
        .map(|word| (word.text(), word.quoted(), word.paired()))
        .collect();
    assert_eq!(
        words[5..],
        [
            ("alpn=h3,h2", false, true),
            ("key65000=a\\\"b c", false, true),
            ("port=53", false, false),
        ]
    );
}

/// No record this build holds takes a paired word, and neither does the owner, the class or
/// the type. Each refuses it as two words with no space between them, as before it was one.
#[test]
fn a_paired_word_outside_a_service_binding_is_refused_as_joined() {
    for line in [
        "note IN TXT a=\"b\"",
        "note IN TXT \"x\" a=\"b c\"",
        "a=\"b\" IN A 192.168.1.10",
        "host IN A=\"x\" 192.168.1.10",
        "host 300=\"x\" IN A 192.168.1.10",
        "host IN CAA 0 issue=\"ca.example.net\"",
        "svcb IN A=\"x\" 192.168.1.10",
        "host 300 NSEC a=\"b\"",
        "host BOGUS SVCB a=\"b\"",
        "host \"SVCB\" a=\"b\"",
        "host 300 400 SVCB a=\"b\"",
    ] {
        assert_eq!(refusal(line).problem, Problem::JoinedWords, "{line}");
    }
    // The same before any other problem of the entry: no lifetime, no owner, a directive, and a
    // broken quote after it, on the line of the word.
    assert_eq!(
        refusal("note IN TXT a=\"b\" \"unterminated").problem,
        Problem::JoinedWords
    );
    assert_eq!(
        refusal("note IN TXT a=\"unterminated").problem,
        Problem::JoinedWords
    );
    let refused = records("$TTL 300\nnote IN TXT (\n a=\"b\"\n)\n").expect_err("joined");
    assert_eq!((refused.line, refused.problem), (3, Problem::JoinedWords));
    for file in [
        "host 300=\"x\" IN A 192.168.1.10\n",
        "host IN=\"x\" A 192.168.1.10\n",
        "  a=\"b\" IN A 192.168.1.10\n",
        "$TTL=\"300\"\n",
        "$ORIGIN SVCB a=\"b\"\n",
    ] {
        let refused = records(file).expect_err(file);
        assert_eq!(refused.problem, Problem::JoinedWords, "{file}");
    }
    // An `=` that a backslash escapes ends no key, so the quote after it still joins two words,
    // in the data of SVCB too. An escaped backslash before the `=` leaves the `=` bare.
    let mut cut = Cut::new("@ SVCB 1 . a\\=\"b\"\n");
    assert_eq!(cut.next_entry().unwrap_err().problem, Problem::JoinedWords);
    let mut cut = Cut::new("@ SVCB 1 . a\\\\=\"b\"\n");
    let entry = cut.next_entry().unwrap().unwrap();
    assert!(
        entry.words[4].paired(),
        "an escaped backslash leaves the = bare"
    );
}

#[test]
fn a_word_does_not_carry_the_line_end_after_an_escape() {
    // Review found both escape arms taking the next byte whatever it was, so a backslash
    // before the line end stored the line end and read on into the next line. The word then
    // held a byte no name holds, and every later refusal named a line above the true one.
    assert_eq!(
        records("$TTL 300\nnote IN TXT \"first\\\nsecond\"\n")
            .expect_err("a quoted string that runs past its line")
            .problem,
        Problem::EscapedLineEnd
    );
    assert_eq!(
        records("$TTL 300\nnote IN TXT first\\\nsecond\n")
            .expect_err("an unquoted word that runs past its line")
            .problem,
        Problem::EscapedLineEnd
    );

    // An escape of anything else still reads, including an escaped backslash at the end.
    assert_eq!(
        records("$TTL 300\nnote IN TXT one\\.two\n")
            .expect("an escaped dot inside a word")
            .len(),
        1
    );
}

/// The TXT strings of the one record at `owner` of `file`, as bytes.
fn strings_at(file: &File, owner: &str) -> Vec<Vec<u8>> {
    let record = file
        .records
        .iter()
        .chain(&file.off)
        .find(|record| record.name == name(owner))
        .unwrap_or_else(|| panic!("a record at {owner}: {file:?}"));
    let RData::Txt(text) = &record.rdata else {
        panic!("a TXT record: {record:?}");
    };
    text.strings().map(<[u8]>::to_vec).collect()
}

/// A backslash at the very end of a file, with no line end after it, escapes nothing. The
/// reader drops it, as every build did, and notes the file and the line of it. Two
/// backslashes are one escaped backslash, and a backslash in a comment or in a quoted string is
/// none, so none of them gives a mark. A backslash before a line end is refused as before.
#[test]
fn a_backslash_at_the_end_of_a_file_reads_with_a_mark() {
    let apex = name("home.arpa");
    let start = || String::from(Files::START);
    let file = read("$TTL 300\nnote IN TXT a\\", &apex).expect("a file that loads today");
    assert_eq!(file.dangling, [(start(), 2)]);
    assert_eq!(strings_at(&file, "note.home.arpa"), [b"a".to_vec()]);
    // The same in a file with CRLF line ends, and on the last line of an entry that
    // parentheses join over two lines.
    let file = read("$TTL 300\r\nnote IN TXT a\\", &apex).expect("a CRLF file");
    assert_eq!(file.dangling, [(start(), 2)]);
    let file = read("$TTL 300\nnote IN TXT ( a\n b ) c\\", &apex).expect("an entry");
    assert_eq!(file.dangling, [(start(), 3)]);
    assert_eq!(
        strings_at(&file, "note.home.arpa"),
        [b"a".to_vec(), b"b".to_vec(), b"c".to_vec()]
    );
    // A lone backslash after a word is an empty word, which a TXT record reads as an empty
    // string. That is why the words of the warning name `""`.
    let file = read("$TTL 300\nnote IN TXT ( a )\\", &apex).expect("an empty word");
    assert_eq!(file.dangling, [(start(), 2)]);
    assert_eq!(
        strings_at(&file, "note.home.arpa"),
        [b"a".to_vec(), Vec::new()]
    );

    // The controls, each with no mark.
    let file = read("$TTL 300\nnote IN TXT a\\\\", &apex).expect("an escaped backslash");
    assert!(file.dangling.is_empty(), "{:?}", file.dangling);
    assert_eq!(strings_at(&file, "note.home.arpa"), [b"a\\".to_vec()]);
    let file = read("$TTL 300\nnote IN TXT a ; a comment \\", &apex).expect("a comment");
    assert!(file.dangling.is_empty(), "{:?}", file.dangling);
    let file = read("$TTL 300\nnote IN TXT a\n", &apex).expect("a line end");
    assert!(file.dangling.is_empty(), "{:?}", file.dangling);
    let quoted = read("$TTL 300\nnote IN TXT \"a\\", &apex).expect_err("an open quote");
    assert_eq!(quoted.problem, Problem::UnterminatedString);
    let escaped = read("$TTL 300\nnote IN TXT a\\\n", &apex).expect_err("an escaped end");
    assert_eq!(escaped.problem, Problem::EscapedLineEnd);
}

/// The record of an `;off` line on the last line of a file is cut apart, and its mark is the
/// mark of the file. An included file has its own mark, with its own line, and a file that two
/// `$INCLUDE` lines read has one.
#[test]
fn a_backslash_at_the_end_of_an_off_line_or_an_include_is_marked() {
    let apex = name("home.arpa");
    let file = read("$TTL 300\nnas IN A 192.0.2.1\n;off note IN TXT a\\", &apex)
        .expect("a record turned off");
    assert_eq!(file.dangling, [(String::from(Files::START), 3)]);
    assert_eq!(strings_at(&file, "note.home.arpa"), [b"a".to_vec()]);
    assert_eq!(file.off.len(), 1, "{:?}", file.off);

    let start = "$TTL 300\n@ IN SOA ns admin 1 3600 600 604800 300\n@ IN NS ns\n\
                     $INCLUDE a.zone one\n$INCLUDE a.zone two\n";
    let mut files = Files::one(start);
    files.insert("a.zone", "ns IN A 192.0.2.1\nnote IN TXT a\\");
    let file = read_files(&files, &apex).expect("a template read twice");
    assert_eq!(file.dangling, [(String::from("a.zone"), 2)]);
    let notes = file
        .records
        .iter()
        .filter(|record| record.record_type() == RecordType::TXT)
        .count();
    assert_eq!(notes, 2, "both includes read the record");
}

/// The marks of a backslash right before a CRLF line end of `file`: each file, its first line
/// and its count.
fn crlf(file: &File) -> Vec<(String, usize, usize)> {
    file.crlf_escapes
        .iter()
        .map(|escapes| (escapes.file.clone(), escapes.line, escapes.lines))
        .collect()
}

/// A backslash right before a CRLF line end escapes the CR, and the word keeps it, as every
/// build read it. The cut marks the first such line of a file and counts them, on any
/// line, inside parentheses and in the record of an `;off` line. A backslash before a CR with no
/// LF right after it escapes a blank and gives no mark: mid-word, before a second CR and at the
/// very end. An escaped backslash, a comment and a quoted string give none either.
#[test]
fn a_backslash_before_a_crlf_line_end_keeps_the_cr_and_is_marked() {
    let apex = name("home.arpa");
    let start = || String::from(Files::START);
    let cr = |text: &str| text.replace('\n', "\r\n");
    for (text, strings, mark) in [
        ("note IN TXT a\\\n", vec![&b"a\r"[..]], Some((2, 1))),
        ("note IN TXT a\\\\\\\n", vec![&b"a\\\r"[..]], Some((2, 1))),
        (
            "note IN TXT ( a ) \\\n",
            vec![&b"a"[..], &b"\r"[..]],
            Some((2, 1)),
        ),
        (
            "note IN TXT ( a\\\n b\\\n )\n",
            vec![&b"a\r"[..], &b"b\r"[..]],
            Some((2, 2)),
        ),
        ("note IN TXT a\\\\\n", vec![&b"a\\"[..]], None),
        ("note IN TXT a ; c\\\n", vec![&b"a"[..]], None),
    ] {
        let text = cr(&format!("$TTL 300\n{text}"));
        let file = read(&text, &apex).unwrap_or_else(|refused| panic!("{text:?}: {refused}"));
        let mark = mark.map(|(line, lines)| (start(), line, lines));
        assert_eq!(crlf(&file), Vec::from_iter(mark), "{text:?}");
        let strings: Vec<Vec<u8>> = strings.into_iter().map(<[u8]>::to_vec).collect();
        assert_eq!(strings_at(&file, "note.home.arpa"), strings, "{text:?}");
    }
    // A CR with no LF right after it: before a second CR, mid-word, at the very end, and in a
    // quoted string. Each word keeps the CR, and no line is marked.
    for text in [
        "note IN TXT a\\\r\r\n",
        "note IN TXT a\\\rb\n",
        "note IN TXT a\\\r",
        "note IN TXT \"a\\\r\"\n",
    ] {
        let text = format!("$TTL 300\n{text}");
        let file = read(&text, &apex).unwrap_or_else(|refused| panic!("{text:?}: {refused}"));
        assert_eq!(crlf(&file), [], "{text:?}");
        assert!(file.dangling.is_empty(), "{text:?}");
        assert!(
            strings_at(&file, "note.home.arpa")[0].contains(&b'\r'),
            "{text:?}"
        );
    }
    // Lines of other records count, and the first stays first.
    let text = "$TTL 300\nnas IN TXT a\\\r\nwww IN A 192.0.2.1\nnote IN TXT b\\\r\n";
    let file = read(text, &apex).expect("a mixed file");
    assert_eq!(crlf(&file), [(start(), 2, 2)]);
    // The record of an `;off` line is marked at its line. Inside parentheses the line is a
    // comment, and gives no mark.
    let text = cr("$TTL 300\nnas IN A 192.0.2.1\n;off note IN TXT a\\\n");
    let file = read(&text, &apex).expect("a record turned off");
    assert_eq!(crlf(&file), [(start(), 3, 1)]);
    assert_eq!(strings_at(&file, "note.home.arpa"), [b"a\r".to_vec()]);
    let text = cr("$TTL 300\nnote IN TXT ( a\n;off x IN TXT b\\\n)\n");
    let file = read(&text, &apex).expect("a comment in parentheses");
    assert_eq!(crlf(&file), []);
    // Before an LF alone, the backslash is refused as before, and so is a quoted string that
    // the escaped CR leaves open.
    let escaped = read("$TTL 300\nnote IN TXT a\\\n", &apex).expect_err("an LF");
    assert_eq!(escaped.problem, Problem::EscapedLineEnd);
    let quoted = read("$TTL 300\r\nnote IN TXT \"a\\\r\n", &apex).expect_err("a quote");
    assert_eq!(quoted.problem, Problem::UnterminatedString);
}

/// An included file has its own mark, with its own line, and a file that two `$INCLUDE` lines
/// read has one.
#[test]
fn a_backslash_before_a_crlf_line_end_of_an_include_is_marked_once() {
    let apex = name("home.arpa");
    let start = "$TTL 300\n@ IN SOA ns admin 1 3600 600 604800 300\n@ IN NS ns\n\
                     $INCLUDE a.zone one\n$INCLUDE a.zone two\n";
    let mut files = Files::one(start);
    files.insert("a.zone", "ns IN A 192.0.2.1\r\nnote IN TXT a\\\r\n");
    let file = read_files(&files, &apex).expect("a template read twice");
    assert_eq!(crlf(&file), [(String::from("a.zone"), 2, 1)]);
}

/// The check of a new text reads the last line by the rules of `bare`: a comment, a quoted
/// string and an escaped backslash at the end are no such backslash, and a last `;off` line
/// holds a record. Where the cut reads a text to its end, the check agrees with its mark. An
/// error before the end hides nothing: the cut refuses each text of the second list, on the
/// last line or on a line above it, and the check finds the backslash all the same.
#[test]
fn the_check_of_a_new_text_finds_the_end_whatever_comes_before_it() {
    for (text, line) in [
        ("note IN TXT a\\", Some(1)),
        ("$TTL 300\n\nnote IN TXT a b\\", Some(3)),
        (";off note IN TXT a\\", Some(1)),
        (" \t;off note IN TXT a\\", Some(1)),
        ("note IN TXT ( a )\\", Some(1)),
        ("note IN TXT \"a;b\" c\\", Some(1)),
        ("note IN TXT a", None),
        ("note IN TXT a\\\\", None),
        ("note IN TXT a ; \\", None),
        ("note IN TXT \"a\\\\\"", None),
        ("note IN TXT a ;off b\\", None),
        // A form feed is a word to the cut, so the `;` after it opens a comment.
        ("\x0c;off note IN TXT a\\", None),
        // Parentheses that close above the last line, or that a quoted string, a comment or an
        // escape holds, leave none open for the mark.
        ("bad IN TXT ( a )\n;off note IN TXT a\\", Some(2)),
        ("note IN TXT ( a\n b ) c\\", Some(2)),
        ("bad IN TXT \"(\"\n;off note IN TXT a\\", Some(2)),
        ("bad IN TXT a ; (\n;off note IN TXT a\\", Some(2)),
        ("bad IN TXT a\\(\n;off note IN TXT a\\", Some(2)),
        (
            "off IN TXT a\n;off x IN TXT ( a )\n;off note IN TXT a\\",
            Some(3),
        ),
        ("", None),
        ("\\\\", None),
    ] {
        assert_eq!(dangling_line(text), line, "{text:?}");
        let mut cut = Cut::new(text);
        let read = loop {
            match cut.next_entry() {
                Ok(Some(_)) => {}
                Ok(None) => break true,
                Err(_) => break false,
            }
        };
        assert!(read, "the cut reads {text:?}");
        assert_eq!(cut.dangling, line, "the mark of the cut in {text:?}");
    }
    for (text, line) in [
        ("note IN TXT ( a\\", 1),
        ("note IN TXT \"a\"b c\\", 1),
        ("bad IN TXT \"open\nspare IN A 192.0.2.8\\", 2),
        ("bad IN TXT ( a\nspare IN A 192.0.2.8\\", 2),
        ("first\\\nsecond IN A 192.0.2.8\\", 2),
    ] {
        let mut cut = Cut::new(text);
        let refused = loop {
            match cut.next_entry() {
                Ok(Some(_)) => {}
                Ok(None) => break false,
                Err(_) => break true,
            }
        };
        assert!(refused, "the cut refuses {text:?}");
        assert_eq!(dangling_line(text), Some(line), "{text:?}");
    }
    // A backslash inside a quoted string that does not end escapes no end of a word.
    assert_eq!(dangling_line("note IN TXT \"a\\"), None);
    // A last line that opens with the mark inside parentheses is a comment to the cut, which
    // refuses the parenthesis, and no backslash ends a word there.
    for text in [
        "bad IN TXT (\n;off note IN TXT a\\",
        "bad IN TXT ( a\n\n  ;off note IN TXT a\\",
    ] {
        assert!(Cut::new(text).next_entry().is_err(), "{text:?}");
        assert_eq!(dangling_line(text), None, "{text:?}");
    }
}

/// The scan of a text for a backslash right before a CRLF line end reads every line by the
/// rules of `bare`: an escaped backslash, a comment, a quoted string, a CR before
/// another CR or a byte, the last line, and a mark `;off ` inside parentheses or after a word
/// give none. Where the cut reads a text to its end, the first line and the count of the scan
/// are those of its mark. An error before such a line hides nothing: the cut refuses each text
/// of the second list, on that line or above it, and the scan finds the backslash all the same.
#[test]
fn the_scan_of_crlf_escapes_finds_each_whatever_comes_before_it() {
    let scan = |text: &str| -> Vec<usize> {
        crlf_escapes(text)
            .map(|escape| {
                assert_eq!(
                    text.as_bytes().get(escape.at..escape.at + 3),
                    Some(&b"\\\r\n"[..]),
                    "{text:?}"
                );
                escape.line
            })
            .collect()
    };
    // Two places, written by hand: the backslash is the byte before the CR.
    let at: Vec<usize> = crlf_escapes("note IN TXT a\\\r\nb IN TXT c\\\r\n")
        .map(|escape| escape.at)
        .collect();
    assert_eq!(at, [13, 26]);
    for (text, lines) in [
        (
            "note IN TXT a\\\r\nmore IN TXT b\r\nlast IN TXT c\\\r\n",
            vec![1, 3],
        ),
        ("$TTL 300\r\n\r\nnote IN TXT a b\\\r\n", vec![3]),
        ("a IN TXT b\\\r\nc IN TXT d\n", vec![1]),
        (";off note IN TXT a\\\r\n", vec![1]),
        (" \t;off note IN TXT a\\\r\n", vec![1]),
        ("note IN TXT ( a\\\r\n b\\\r\n )\r\n", vec![1, 2]),
        ("note IN TXT \"a;b\" c\\\r\n", vec![1]),
        ("note IN TXT ( a ) \\\r\n", vec![1]),
        ("bad IN TXT ( a )\r\n;off note IN TXT a\\\r\n", vec![2]),
        ("bad IN TXT \"(\"\r\n;off note IN TXT a\\\r\n", vec![2]),
        ("bad IN TXT a\\(\r\n;off note IN TXT a\\\r\n", vec![2]),
        (
            "off IN TXT a\r\n;off x IN TXT ( a )\r\n;off note IN TXT a\\\r\n",
            vec![3],
        ),
        ("note IN TXT a\\\\\r\n", vec![]),
        ("note IN TXT a ; \\\r\n", vec![]),
        ("note IN TXT \"a\\\r\"\r\n", vec![]),
        ("note IN TXT a\\\r\r\n", vec![]),
        ("note IN TXT a\\\rb\r\n", vec![]),
        ("note IN TXT a\\\r", vec![]),
        ("note IN TXT a ;off b\\\r\n", vec![]),
        ("note IN TXT ( a\r\n;off x IN TXT b\\\r\n)\r\n", vec![]),
        ("\x0c;off note IN TXT a\\\r\n", vec![]),
        ("", vec![]),
        ("\\\\\r\n", vec![]),
    ] {
        assert_eq!(scan(text), lines, "{text:?}");
        let mut cut = Cut::new(text);
        let read = loop {
            match cut.next_entry() {
                Ok(Some(_)) => {}
                Ok(None) => break true,
                Err(_) => break false,
            }
        };
        assert!(read, "the cut reads {text:?}");
        assert_eq!(
            (cut.crlf_first, cut.crlf_count),
            (lines.first().copied(), lines.len()),
            "the mark of the cut in {text:?}"
        );
    }
    for (text, lines) in [
        ("note IN TXT ( a\\\r\n", vec![1]),
        ("note IN TXT \"a\"b c\\\r\n", vec![1]),
        ("bad IN TXT \"open\r\nspare IN TXT a\\\r\n", vec![2]),
        ("first\\\nsecond IN TXT a\\\r\n", vec![2]),
        // The parentheses of a record turned off do not leak into the lines below it.
        (";off x IN TXT ( a\r\n;off note IN TXT b\\\r\n", vec![2]),
    ] {
        let mut cut = Cut::new(text);
        let refused = loop {
            match cut.next_entry() {
                Ok(Some(_)) => {}
                Ok(None) => break false,
                Err(_) => break true,
            }
        };
        assert!(refused, "the cut refuses {text:?}");
        assert_eq!(scan(text), lines, "{text:?}");
    }
}

/// The scan of every line end takes a backslash right before an LF alone too, by the same
/// rules, in the order of the lines whatever their line ends: an odd run counts and an even run
/// does not, a quoted string and a comment give none, and the record of an `;off` line counts.
#[test]
fn the_scan_of_every_line_end_takes_a_backslash_before_an_lf_too() {
    for (text, lines) in [
        ("a IN TXT b\\\nc IN TXT d\\\r\n", vec![1, 2]),
        ("a IN TXT b\\\r\nc IN TXT d\\\n", vec![1, 2]),
        ("a IN TXT b\\\\\\\n", vec![1]),
        ("a IN TXT b\\\\\n", vec![]),
        ("a IN TXT \"b\\\n", vec![]),
        ("a IN TXT b ; c\\\n", vec![]),
        (";off a IN TXT b\\\n", vec![1]),
        ("a IN TXT ( b\n;off c IN TXT d\\\n)\n", vec![]),
        ("a IN TXT b\\", vec![]),
    ] {
        let found: Vec<usize> = line_end_escapes(text).map(|escape| escape.line).collect();
        assert_eq!(found, lines, "{text:?}");
        for escape in line_end_escapes(text) {
            let after = text.as_bytes().get(escape.at..).unwrap_or_default();
            assert!(
                after.starts_with(b"\\\n") || after.starts_with(b"\\\r\n"),
                "{text:?}"
            );
        }
    }
    // The CRLF scan alone leaves a backslash before an LF out.
    let crlf: Vec<usize> = crlf_escapes("a IN TXT b\\\nc IN TXT d\\\r\n")
        .map(|escape| escape.line)
        .collect();
    assert_eq!(crlf, [2]);
}

#[test]
fn a_quoted_name_is_refused() {
    assert_eq!(refusal("nas IN CNAME \"nas\"").problem, Problem::QuotedWord);
    assert_eq!(
        refusal("\"nas\" IN A 192.168.1.10").problem,
        Problem::QuotedWord
    );
}

#[test]
fn a_name_with_an_escaped_dot_is_one_label() {
    let record = one("odd\\.name IN A 192.168.1.10");
    assert_eq!(record.name.label_count(), 3, "the escaped dot is content");
    assert_eq!(record.name.to_string(), "odd\\.name.home.arpa.");
}

#[test]
fn a_name_that_is_not_a_name_is_refused() {
    assert!(matches!(
        refusal("nas.. IN A 192.168.1.10").problem,
        Problem::BadName { .. }
    ));
}

/// A wildcard owner compiles into a label named `*`, the same as any other label.
///
/// RFC 1034 section 4.3.3 gives that label a meaning the query path reads at lookup time
/// (`Zone::wildcard_look_up`), so the parser's job stops at reading the name correctly,
/// including the escaped and the origin-built spellings of it.
#[test]
fn a_wildcard_owner_compiles() {
    for text in [
        "*.home.arpa. IN A 192.168.1.10",
        "* IN A 192.168.1.10",
        // The same label written as an escape, which a text test walks past. The escape is
        // decimal (RFC 1035 section 5.1), so the star is `\042` rather than the `\052` of
        // its octal value. Review named the octal one, and the octal one is the digit 4.
        "\\042 IN A 192.168.1.10",
        "\\042.sub IN A 192.168.1.10",
    ] {
        let name = one(text).name;
        assert_eq!(
            name.labels().next(),
            Some(b"*".as_slice()),
            "{text} did not keep its wildcard label"
        );
    }

    // And the star arriving through the origin rather than through the owner.
    let star_origin = records("$TTL 300\n$ORIGIN *.example.\n@ IN A 192.168.1.10\n")
        .expect("the origin can name a wildcard");
    assert_eq!(star_origin[0].name.to_string(), "*.example.");

    // Inside a payload it is a name like any other, and nothing here promises it exists.
    let record = one("alias IN CNAME *.example.");
    assert_eq!(record.name.to_string(), "alias.home.arpa.");
    let dns_proto::RData::Cname(target) = &record.rdata else {
        panic!("a CNAME record");
    };
    assert_eq!(target.to_string(), "*.example.", "the target lost its star");
}

#[test]
fn never_panics_on_arbitrary_text() {
    // The shapes a fuzz target reaches quickly, kept here so a change to the reader runs
    // them without a nightly toolchain.
    for text in [
        "",
        "\n",
        "(",
        ")",
        "\"",
        "\\",
        "$",
        "$TTL",
        "$ORIGIN",
        ";",
        "@",
        "@ IN",
        "@ IN SOA",
        "\t",
        "a\0b IN A 1.2.3.4",
        "nas IN A (((",
        "nas IN TXT \"\\",
        "\u{1F600} IN A 1.2.3.4",
        "$TTL 1\n@ IN SOA . . 0 0 0 0 0\n",
        "$ORIGIN .\nnas IN A 1.2.3.4\n",
        ";refreshed=",
        "@ IN A 1.2.3.4 ;refreshed=",
        "@ IN A 1.2.3.4 ;refreshed=\r",
        "@ IN A 1.2.3.4 ;refreshed=\u{1F600}",
        "@ IN A 1.2.3.4 ;refreshed=;refreshed=",
        ";off ;refreshed=",
        "( ;refreshed=",
    ] {
        let _ = records(text);
    }
}

/// The heading the type table sits under. The scan reads that table and no other.
const TYPES: &str = "## The types you can write";

/// The count words, by how many. The page opens its types section with one of them.
const COUNTS: [&str; 24] = [
    "None",
    "One",
    "Two",
    "Three",
    "Four",
    "Five",
    "Six",
    "Seven",
    "Eight",
    "Nine",
    "Ten",
    "Eleven",
    "Twelve",
    "Thirteen",
    "Fourteen",
    "Fifteen",
    "Sixteen",
    "Seventeen",
    "Eighteen",
    "Nineteen",
    "Twenty",
    "Twenty-one",
    "Twenty-two",
    "Twenty-three",
];

/// The manual page names every type this reader holds, in its table and in its sentence.
///
/// Three ways the page goes wrong, and one assertion each. A type missing from the table. A
/// row for a type this build refuses, which sends somebody to write one. A sentence that
/// disagrees with the table it introduces, count included.
///
/// The rows come from the one table of the types section rather than from a search of the
/// page, so another table cannot add a type or hide one.
#[test]
fn the_manual_names_every_type() {
    let page = crate::manual::section(TYPES);

    let mut rows = Vec::new();
    for line in page
        .lines()
        .skip_while(|line| !line.starts_with("| ---"))
        .skip(1)
        .take_while(|line| line.starts_with('|'))
    {
        let cell = line.split('|').nth(1).unwrap_or_default().trim();
        let rtype = RecordType::parse(cell).unwrap_or_else(|| {
            panic!("the type table of manual/server/zones.md has a row for {cell}")
        });
        rows.push(rtype);
    }
    assert!(
        !rows.is_empty(),
        "the types section of manual/server/zones.md has no table"
    );
    assert_eq!(rows, HELD, "the type table of manual/server/zones.md");

    // The sentence the table sits under, count and names. `Six: SOA, ... TXT` passed while
    // the count was thrown away, which review found.
    let sentence = page
        .lines()
        .find(|line| line.contains(": "))
        .expect("the types section opens with a sentence naming them");
    let (count, names) = sentence
        .trim_end_matches('.')
        .split_once(": ")
        .expect("a count, then the names");
    let named: Vec<&str> = names
        .split(',')
        .flat_map(|part| part.split(" and "))
        .map(str::trim)
        .collect();
    let want: Vec<String> = HELD.iter().map(RecordType::to_string).collect();
    assert_eq!(named, want, "the sentence above the type table");
    assert_eq!(
        count,
        COUNTS
            .get(HELD.len())
            .copied()
            .unwrap_or("a count this test cannot spell"),
        "the count the sentence opens with"
    );
}

/// The types section names the two refusals by their reason, and the paragraph of the signer
/// names every type of `SIGNED`, so a type added there is a type the page tells an operator
/// not to write. It names the generic form, which every held type reads from as well.
#[test]
fn the_manual_names_every_signed_type_and_the_generic_form() {
    let page = crate::manual::section(TYPES);
    let paragraphs: Vec<&str> = page.split("\n\n").collect();
    let generic = paragraphs
        .iter()
        .find(|paragraph| paragraph.contains("generic form of RFC 3597"))
        .expect("the types section says that a held type reads from the generic form");
    assert!(generic.contains(r"`\#`"), "{generic}");

    let refused = paragraphs
        .iter()
        .find(|paragraph| paragraph.contains("come from signing a zone"))
        .expect("the types section says which types a signer makes");
    // The sentence of the signer, whose names before `records` are exactly `SIGNED`.
    let flat = refused.replace('\n', " ");
    let sentence = flat
        .split(". ")
        .find(|sentence| sentence.contains("come from signing a zone"))
        .expect("a sentence");
    assert!(
        sentence.contains("a zone file does not hold them"),
        "{sentence}"
    );
    let (names, _) = sentence
        .split_once(" records come from")
        .expect("the names, then what makes them");
    let mut named: Vec<String> = names
        .split(',')
        .flat_map(|part| part.split(" and "))
        .map(|name| name.trim().to_owned())
        .collect();
    named.sort();
    let mut want: Vec<String> = SIGNED.iter().map(RecordType::to_string).collect();
    want.sort();
    assert_eq!(named, want, "the signer sentence of manual/server/zones.md");

    // The types that are no record data, each named with its range.
    for said in ["OPT", "128 to 255", "TYPE0", "TYPE65535", "reserved"] {
        assert!(flat.contains(said), "the paragraph names {said}");
    }
}

/// The manual page names both directives, and nothing this reader refuses.
///
/// Read from the code spans of the prose, because an example carries a directive as well.
#[test]
fn the_manual_names_every_directive() {
    let prose = crate::manual::prose();
    let mut said: std::collections::BTreeSet<&str> = std::collections::BTreeSet::new();
    // The scan below is a parity count of one character, which two of them in a row break. A
    // double-backtick span would then hide a directive from this test, so refuse one instead
    // of reading it wrong. The page has no need of one.
    assert!(
        !prose.contains("``"),
        "manual/server/zones.md holds a double-backtick span, which this test cannot read"
    );
    // A backslash in front of one hides it from the parity count the same way.
    assert!(
        !prose.contains("\\`"),
        "manual/server/zones.md escapes a backtick, which this test cannot read"
    );
    // Every span this counts is between two of them, so an odd number means the parity below
    // reads prose as code from that point on.
    assert!(
        prose.matches('`').count().is_multiple_of(2),
        "manual/server/zones.md leaves a code span open"
    );
    for (index, span) in prose.split('`').enumerate() {
        if index % 2 == 0 {
            continue; // Outside a code span.
        }
        match span.split_whitespace().next() {
            Some(word) if word.starts_with('$') => said.insert(word),
            _ => continue,
        };
    }
    let want: std::collections::BTreeSet<&str> = DIRECTIVES.iter().copied().collect();
    assert_eq!(said, want, "the directives of manual/server/zones.md");

    // And the count the page states beside them, which a third directive leaves stale.
    let count = COUNTS
        .get(DIRECTIVES.len())
        .copied()
        .expect("a count this test can spell")
        .to_lowercase();
    let said = format!("{count} directives this build reads");
    assert!(
        crate::manual::flowed().contains(&said),
        "manual/server/zones.md does not say {said:?}"
    );
}

/// The manual page names every class word a record line can carry, and no other.
///
/// Read from the class sentence rather than from the whole page, because `IN` is in an example
/// on nearly every line. Review found this list unheld.
#[test]
fn the_manual_names_every_class() {
    let sentence = crate::manual::flowed()
        .split(". ")
        .find(|part| part.starts_with("The class is"))
        .map(str::to_string)
        .expect("manual/server/zones.md has a sentence starting `The class is`");
    let mut said: Vec<&str> = Vec::new();
    for (index, span) in sentence.split('`').enumerate() {
        if index % 2 == 1 {
            said.push(span);
        }
    }
    assert_eq!(
        said,
        ACCEPTED_CLASSES.to_vec(),
        "the class words of manual/server/zones.md"
    );
}

/// The manual page names every unit of a lifetime that the reader takes, in the order of the
/// list, and the example it gives reads as the number it says.
#[test]
fn the_manual_names_every_unit() {
    let page = crate::manual::flowed();
    let sentence = page
        .split(". ")
        .find(|part| part.starts_with("The letters"))
        .expect("manual/server/zones.md has a sentence starting `The letters`");
    let said: Vec<&str> = sentence.split('`').skip(1).step_by(2).collect();
    let want: Vec<String> = text::LIFETIME_UNITS
        .iter()
        .map(|(letter, _)| char::from(*letter).to_string())
        .collect();
    assert_eq!(said, want, "the units of manual/server/zones.md");

    // One place says what the example reads as, so a second, right one cannot hide a wrong one.
    let example = Word::new("1h30m", false);
    let seconds = text::seconds_of(&example).expect("the example of the page");
    let claims: Vec<&str> = page.split("`1h30m` reads as ").skip(1).collect();
    assert_eq!(
        claims.len(),
        1,
        "manual/server/zones.md says what 1h30m reads as once"
    );
    let said: String = claims[0].chars().take_while(char::is_ascii_digit).collect();
    assert_eq!(said, seconds.to_string(), "what 1h30m reads as");
}

/// The manual page states the rule of a name an `$INCLUDE` gives: a name that ends in `.zone`
/// and does not start with a dot, of letters, digits and the punctuation the sentence lists.
/// Each printable character is tried against [`Files::is_file_name`], so the page and the reader
/// cannot part.
#[test]
fn the_manual_names_the_rule_of_an_included_file() {
    let page = crate::manual::flowed();
    let sentence = page
        .split(". ")
        .find(|part| part.starts_with("The name ends in `.zone`"))
        .expect("manual/server/zones.md has a sentence starting `The name ends in `.zone``");
    let listed = sentence
        .split("holds letters, digits,")
        .nth(1)
        .expect("the sentence lists what a name holds");
    // Each span is one character, or a span such as `--` would read as a claim about `-`.
    let said: Vec<char> = listed
        .split('`')
        .skip(1)
        .step_by(2)
        .map(|span| {
            let mut characters = span.chars();
            match (characters.next(), characters.next()) {
                (Some(character), None) => character,
                _ => {
                    panic!("manual/server/zones.md lists {span:?}, which is not one character")
                }
            }
        })
        .collect();
    for byte in 0x21_u8..0x7f {
        let character = char::from(byte);
        let named = character.is_ascii_alphanumeric() || said.contains(&character);
        // In the middle of a name, and first, where the page refuses a dot alone.
        for (name, held) in [
            (format!("a{character}b.zone"), named),
            (format!("{character}a.zone"), named && character != '.'),
        ] {
            assert_eq!(
                Files::is_file_name(&name),
                held,
                "manual/server/zones.md and the reader part on {name:?}"
            );
        }
    }
    assert!(sentence.contains("does not start with a dot"));
    // The name ends in `.zone`, and in nothing after it.
    for name in [".a.zone", "a.toml", "a.zone.bak", "a.zonex", "a.ZONE"] {
        assert!(!Files::is_file_name(name), "{name}");
    }
}

/// The manual page names the two lengths one record answers to.
///
/// Each phrase carries its subject, so the two numbers cannot swap places and still pass.
#[test]
fn the_manual_names_every_length() {
    let page = crate::manual::flowed();
    for text in [
        format!(
            "TXT string holds {} bytes at most",
            crate::manual::number(RData::MAX_STRING)
        ),
        format!(
            "record's data holds {} bytes",
            crate::manual::number(RData::MAX_LEN)
        ),
    ] {
        assert!(
            page.contains(&text),
            "manual/server/zones.md does not say {text:?}"
        );
    }
}

/// Each record of a type this build holds, written as text by `dns-proto`, reads back as the
/// same record. The two halves of RFC 1035 section 5.1 then hold each other to one form. The
/// names carry each byte a master file reads as something else, and every type in `HELD` has
/// a case, so a type added there without one fails here.
#[test]
fn a_written_record_reads_back_as_the_same_record() {
    let name = |text: &str| Name::from_text(text).unwrap();
    let odd = name(r#"a\;b\(c\)\"d\@\$\001\ e.home.arpa"#);
    let second: &[u8] = b"a \"b\" \\c\x01;(\x7f\xff";
    let mut txt = vec![5];
    txt.extend_from_slice(b"hello");
    txt.push(u8::try_from(second.len()).unwrap());
    txt.extend_from_slice(second);
    // An empty string between the two, which is still a string.
    txt.push(0);
    let written = [
        RData::A("192.0.2.1".parse().unwrap()),
        RData::Aaaa("2001:db8::1".parse().unwrap()),
        RData::Ns(odd.clone()),
        RData::Cname(name("Target.EXAMPLE")),
        RData::Ptr(Name::root()),
        RData::Soa(Soa {
            mname: name(r"\@.Home.arpa"),
            rname: odd.clone(),
            serial: dns_proto::Serial::new(7),
            refresh: 3600,
            retry: 900,
            expire: 604_800,
            minimum: 300,
        }),
        RData::Txt(TxtData::new(&txt).unwrap().into_owned()),
        RData::Dname(odd.clone()),
        RData::Ds(dns_proto::Ds::new(
            20326,
            dns_proto::Algorithm::RSASHA256,
            dns_proto::DigestType::SHA256,
            (0..32).collect::<Vec<u8>>(),
        )),
        RData::Dhcid(dns_proto::Dhcid::new((0..35).collect::<Vec<u8>>())),
        RData::Zonemd(dns_proto::Zonemd::new(
            dns_proto::Serial::new(u32::MAX),
            240,
            254,
            (0..64).collect::<Vec<u8>>(),
        )),
        RData::Mx {
            preference: 10,
            exchange: odd.clone(),
        },
        RData::Srv {
            priority: 0,
            weight: 5,
            port: 5060,
            target: odd.clone(),
        },
        RData::Hinfo(dns_proto::Hinfo::new(second.to_vec(), Vec::new()).unwrap()),
        RData::Rp(dns_proto::Rp {
            mailbox: odd.clone(),
            text: Name::root(),
        }),
        RData::Apl(dns_proto::Apl::new(vec![
            dns_proto::AplItem::new(1, 21, true, vec![192, 168, 32]).unwrap(),
            dns_proto::AplItem::new(2, 32, false, vec![0x20, 0x01, 0x0d, 0xb8]).unwrap(),
        ])),
        RData::Caa(dns_proto::Caa::new(128, b"tbs".to_vec(), second.to_vec()).unwrap()),
        RData::Tlsa(dns_proto::Tlsa::new(3, 1, 1, vec![0xAB; 32])),
        RData::Sshfp(dns_proto::Sshfp::new(4, 2, vec![0x0F; 32])),
        RData::Uri(dns_proto::Uri::new(
            10,
            1,
            b"https://www.example.com/".to_vec(),
        )),
        RData::Svcb(
            dns_proto::ServiceBinding::new(
                16,
                Name::from_text("foo.example.org").unwrap(),
                vec![
                    dns_proto::SvcParam::Unknown {
                        key: 0,
                        value: vec![0, 1, 0, 4].into(),
                    },
                    dns_proto::SvcParam::Alpn(vec![b"h2".as_slice().into()]),
                    dns_proto::SvcParam::Ipv4Hint(vec!["192.0.2.1".parse().unwrap()]),
                    dns_proto::SvcParam::DohPath("/dns-query{?dns}".into()),
                ],
            )
            .unwrap(),
        ),
        RData::Https(
            dns_proto::ServiceBinding::new(
                1,
                Name::root(),
                vec![dns_proto::SvcParam::Alpn(vec![
                    b"h3".as_slice().into(),
                    b"h2".as_slice().into(),
                ])],
            )
            .unwrap(),
        ),
        RData::Naptr(
            dns_proto::Naptr::new(
                100,
                10,
                b"S".to_vec(),
                second.to_vec(),
                Vec::new(),
                odd.clone(),
            )
            .unwrap(),
        ),
    ];
    let mut types: Vec<RecordType> = written.iter().map(RData::record_type).collect();
    let mut held = HELD.to_vec();
    types.sort_by_key(|rtype| rtype.value());
    held.sort_by_key(|rtype| rtype.value());
    assert_eq!(types, held, "a held type without a case");
    for rdata in written {
        let record = Record {
            name: odd.clone(),
            class: Class::IN,
            ttl: Ttl::new(300).unwrap(),
            rdata,
        };
        let line = record.to_string();
        let read = one(&line);
        // The wire bytes, because `==` on a record reads names without case.
        let (mut wrote, mut again) = (Vec::new(), Vec::new());
        record.rdata.write(&mut wrote);
        read.rdata.write(&mut again);
        assert_eq!(again, wrote, "{line}");
        assert_eq!(read, record, "{line}");
        assert!(read.name.eq_exact(&record.name), "{line}");
    }
}
