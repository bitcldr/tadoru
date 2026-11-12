use super::*;

/// 2099-01-01T00:00:00Z, an expiry time of a file.
const LATE: u64 = 4_070_908_800;

fn apex() -> Name<'static> {
    Name::from_text("home.arpa.").unwrap()
}

fn read(text: &str, replace: bool) -> RecordImport {
    RecordImport::read(text, &apex(), replace).unwrap()
}

/// A file of `count` A records at new names, after `$TTL 300`.
fn plain(count: usize) -> String {
    let mut text = String::from("$TTL 300\n");
    for at in 0..count {
        text.push_str(&format!("h{at} IN A 192.0.2.1\n"));
    }
    text
}

/// The parse stops past 10,000 records, the skipped ones counted, at the line of the record that
/// passes them: after a directive, a blank line, a record of three lines, a SOA and a record
/// turned off (review ZI-P-005).
#[test]
fn the_parse_stops_past_ten_thousand_records_at_their_line() {
    let head = "$TTL 300\n\nm IN TXT ( \"a\"\n \"b\"\n )\n@ IN SOA ns admin 1 2 3 4 5\n\
                ;off z IN A 192.0.2.4\n";
    // Lines 1 to 7 hold three records, so the plain records start at line 8.
    let file = |count: usize| format!("{head}{}", &plain(count)["$TTL 300\n".len()..]);
    assert_eq!(read(&file(9_997), false).len(), 9_998);
    assert_eq!(
        RecordImport::read(&file(9_998), &apex(), false),
        Err(ImportRefusal::TooManyRecords {
            line: 8 + 9_997,
            limit: 10_000
        })
    );
}

/// Each refusal of the parse names its line of the file.
#[test]
fn each_refusal_of_the_parse_names_its_line() {
    let refusal = |text: &str| RecordImport::read(text, &apex(), false).unwrap_err();
    assert_eq!(
        refusal("www 300 IN A 192.0.2.1\n$INCLUDE other.zone\n"),
        ImportRefusal::Include { line: 2 }
    );
    assert!(matches!(
        refusal("www 300 IN A 192.0.2.1\n\nwww IN A 192.0.2\n"),
        ImportRefusal::Line { line: 3, .. }
    ));
    assert!(matches!(
        refusal(
            "www 300 IN A 192.0.2.1\nx IN RRSIG A 13 2 300 20261101000000 20261001000000 1 x AA==\n"
        ),
        ImportRefusal::Line {
            line: 2,
            problem: Problem::SignedType { .. }
        }
    ));
    assert!(matches!(
        refusal(";off a 300 IN A 192.0.2.4 ;refreshed=2001-01-01T00:00:00Z\n"),
        ImportRefusal::Line { line: 1, .. }
    ));
    assert_eq!(
        refusal("www 300 IN A 192.0.2.1\nlb IN ANAME lb.example.net.\n"),
        ImportRefusal::Aname { line: 2 }
    );
    // An ANAME turned off is a refusal of the reader, which comes first (review ZI-A-007).
    assert!(matches!(
        refusal(";off lb 300 IN ANAME lb.example.net.\n"),
        ImportRefusal::Line {
            line: 1,
            problem: Problem::OffAname
        }
    ));
    let rule = |text: &str| {
        let refused = refusal(text);
        (refused.rule(), refused.line())
    };
    assert_eq!(
        rule(&format!(
            "www 300 IN A 192.0.2.1\nx IN A 192.0.2.2 ; {}\n",
            "c".repeat(1_025)
        )),
        (Some("comment-form"), Some(2))
    );
    // A comment of 1,024 octets is the control.
    assert_eq!(
        read(
            &format!("x 300 IN A 192.0.2.2 ; {}\n", "c".repeat(1_024)),
            false
        )
        .len(),
        1
    );
    assert_eq!(
        rule("x 300 IN A 192.0.2.2\nwww IN A 192.0.2.1\nX IN A 192.0.2.2\n"),
        (Some("named-twice"), Some(3))
    );
    assert_eq!(
        rule("x 600 IN A 192.0.2.2\nx 300 IN A 192.0.2.3\n"),
        (Some("two-lifetimes"), Some(1))
    );
    assert_eq!(
        rule("x 300 IN CNAME b.example.\nx IN CNAME a.example.\n"),
        (Some("replaces-itself"), Some(1))
    );
    // A comment of a record that the merge skips is no comment of the merge.
    assert_eq!(
        read(
            &format!(";off x 300 IN A 192.0.2.2 ; {}\n", "c".repeat(1_025)),
            false
        )
        .skipped(),
        1
    );
}

/// The SOA records and the records turned off of a file are skipped and counted, with and without
/// `replace`, and a file with no record at all is `NoRecord`.
#[test]
fn the_skipped_records_are_counted() {
    let text = "@ 300 IN SOA ns admin 9 3600 600 604800 300\n;off a 300 IN A 192.0.2.40\n\
                ;off b 300 IN A 192.0.2.41\nx 300 IN A 192.0.2.1\n";
    for replace in [false, true] {
        let import = read(text, replace);
        assert_eq!((import.skipped(), import.len()), (3, 1));
        assert_eq!(import.replace(), replace);
        assert_eq!(import.adds()[0].line(), 4);
    }
    for text in ["", "$TTL 300\n", "; a comment alone\n\n"] {
        assert_eq!(
            RecordImport::read(text, &apex(), false),
            Err(ImportRefusal::NoRecord),
            "{text:?}"
        );
    }
}

/// Each record takes the lifetime that the file gives it: `$TTL`, or the last record that states
/// one (RFC 1035 section 5.1). A record with neither is a line that does not read.
#[test]
fn each_record_takes_the_lifetime_of_the_file() {
    let lifetimes = |text: &str| -> Vec<Option<u32>> {
        read(text, false)
            .adds()
            .iter()
            .map(|imported| imported.add().lifetime.map(Ttl::seconds))
            .collect()
    };
    assert_eq!(lifetimes("$TTL 900\nx IN A 192.0.2.30\n"), [Some(900)]);
    assert_eq!(
        lifetimes("y 700 IN A 192.0.2.31\nz IN A 192.0.2.32\n"),
        [Some(700), Some(700)]
    );
    assert!(matches!(
        RecordImport::read("x IN A 192.0.2.30\n", &apex(), false),
        Err(ImportRefusal::Line {
            line: 1,
            problem: Problem::NoTtl
        })
    ));
}

/// The comment and the expiry time of each record of the file are read, and a `;refreshed=` mark
/// gives none.
#[test]
fn the_notes_of_the_file_are_read() {
    let text = "a 300 IN A 192.0.2.5 ; one\nb IN A 192.0.2.6 ;expires=2099-01-01T00:00:00Z two\n\
                c IN A 192.0.2.7 ;refreshed=2001-01-01T00:00:00Z\n";
    let import = read(text, false);
    let notes: Vec<(Option<&str>, Option<u64>)> = import
        .adds()
        .iter()
        .map(|imported| {
            (
                imported.comment().map(RecordComment::as_str),
                imported.expiry().map(Expiry::get),
            )
        })
        .collect();
    assert_eq!(
        notes,
        [(Some("one"), None), (Some("two"), Some(LATE)), (None, None)]
    );
}
