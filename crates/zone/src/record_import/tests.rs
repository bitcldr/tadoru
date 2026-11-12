use std::time::{Duration, SystemTime, UNIX_EPOCH};

use dns_proto::{Class, RData, Record, Ttl};

use super::*;
use crate::{
    AddLifetimes, EditError, EditRefusal, Edited, Files, Line, MAX_CHANGE_OCTETS, Outcomes,
    SerialScheme, ZoneId,
};

/// 2099-01-01T00:00:00Z, an expiry time of a file.
const LATE: u64 = 4_070_908_800;
/// 2098-01-01T00:00:00Z, the expiry time that a record of the zone holds.
const OWN: u64 = 4_039_372_800;

/// A zone of two apex NS, one with no expiry time, a TXT record with notes of its own, a set at
/// 600 and a record turned off.
const ZONE: &str = "$TTL 300
@ IN SOA ns admin ( 7 3600 600 604800 300 )
@ IN NS ns
@ IN NS ns2
ns IN A 192.0.2.1
ns2 IN A 192.0.2.2
held IN TXT \"h\" ;expires=2098-01-01T00:00:00Z own
www 600 IN A 192.0.2.10
www 600 IN A 192.0.2.13
;off gone IN A 192.0.2.9
";

fn apex() -> Name<'static> {
    Name::from_text("home.arpa.").unwrap()
}

fn name(text: &str) -> Name<'static> {
    Name::from_text(text).unwrap()
}

/// [`ZONE`], with `record_expiry` where `expiry` says so. Without it the mark is a comment.
fn zone(expiry: bool) -> Zone {
    zone_of(ZONE, expiry)
}

fn zone_of(text: &str, expiry: bool) -> Zone {
    let files = Files::one(text).with_record_expiry(expiry);
    Zone::read_files(ZoneId::new("home-arpa").unwrap(), apex(), &files).unwrap()
}

/// The time of the lock, 2001-09-09.
fn now() -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(1_000_000_000)
}

fn read(text: &str, replace: bool) -> RecordImport {
    RecordImport::read(text, &apex(), replace).unwrap()
}

/// The merge of `text` into `zone`, and the lines of its edit.
fn merge(zone: &Zone, text: &str, replace: bool) -> (Result<Edited, EditError>, ImportLines) {
    let import = read(text, replace);
    let (edit, lines) = Edit::of_import(&import, zone).unwrap();
    let lifetimes = AddLifetimes::new(Ttl::new(300).unwrap());
    (
        zone.edit(&edit, SerialScheme::Increment, lifetimes, now()),
        lines,
    )
}

/// The zone after the merge of `text`, which applies.
fn applied(zone: &Zone, text: &str, replace: bool) -> (Zone, Outcomes) {
    match merge(zone, text, replace).0 {
        Ok(Edited::Applied { applied, outcomes }) => (applied.zone, outcomes),
        other => panic!("{text}: {other:?}"),
    }
}

/// The refusal of the planner for the merge of `text`, and the line of the file it names.
fn refused(zone: &Zone, text: &str, replace: bool) -> (&'static str, Option<usize>) {
    let (result, lines) = merge(zone, text, replace);
    match result {
        Err(EditError::Refused(refusal)) => (
            refusal.rule(),
            refusal.line().and_then(|line| lines.line_of(line)),
        ),
        other => panic!("{text}: {other:?}"),
    }
}

fn a(owner: &str, last: u8, seconds: u32) -> Record<'static> {
    Record::new(
        name(&format!("{owner}.home.arpa.")),
        Class::IN,
        Ttl::new(seconds).unwrap(),
        RData::A([192, 0, 2, last].into()),
    )
}

fn txt(owner: &str, text: &str) -> Record<'static> {
    let line = format!("{owner}.home.arpa. 300 IN TXT \"{text}\"");
    let Ok(Line::Record { owner, rdata, .. }) = crate::read_line(&line) else {
        panic!("{line}");
    };
    Record::new(owner, Class::IN, Ttl::new(300).unwrap(), rdata)
}

/// The records that `zone` serves of `owner`, `@` for the apex, and `rtype`, by their data and
/// lifetime.
fn served(zone: &Zone, owner: &str, rtype: RecordType) -> Vec<(String, u32)> {
    let at = match owner {
        "@" => apex(),
        _ => name(&format!("{owner}.home.arpa.")),
    };
    let mut found: Vec<(String, u32)> = zone
        .holds()
        .filter(|held| held.name == at && held.record_type() == rtype)
        .map(|held| (held.rdata.to_string(), held.ttl.seconds()))
        .collect();
    found.sort();
    found
}

/// A file of `count` A records at new names, after `$TTL 300`.
fn plain(count: usize) -> String {
    let mut text = String::from("$TTL 300\n");
    for at in 0..count {
        text.push_str(&format!("h{at} IN A 192.0.2.1\n"));
    }
    text
}

/// The largest file of plain records that passes the cap of the change, 9,998, with and without
/// `replace`: with the two SOA records of the serial, 10,000 records. One more is
/// `change-too-large`, by its records and not its octets (review ZI-P-001).
#[test]
fn the_largest_file_of_plain_records_passes() {
    let before = zone(false);
    for replace in [false, true] {
        let (after, outcomes) = applied(&before, &plain(9_998), replace);
        assert_eq!(after.holds().count(), before.holds().count() + 9_998);
        assert_eq!(outcomes.taken(), 0);
        let (result, _) = merge(&before, &plain(9_999), replace);
        assert!(
            matches!(
                result,
                Err(EditError::Refused(EditRefusal::ChangeTooLarge {
                    records: 10_001,
                    octets: None
                }))
            ),
            "{result:?}"
        );
    }
}

/// A large file that the zone holds already is unchanged, so the size of the input alone never
/// makes `change-too-large` (review ZI-P-001).
#[test]
fn a_large_file_in_effect_is_unchanged() {
    let text = plain(9_999);
    let before = zone_of(&format!("{ZONE}{}", &text["$TTL 300\n".len()..]), false);
    for replace in [false, true] {
        let (result, _) = merge(&before, &text, replace);
        assert!(
            matches!(result, Ok(Edited::Unchanged { serial: 7, .. })),
            "{result:?}"
        );
    }
}

/// A file with a comment on each record passes the 1 MiB of the frame before it passes the count:
/// 4,000 records with comments of 1,000 octets are 8,002 records with their notes, and more than
/// 4 MB. The control, comments of 100 octets, passes.
#[test]
fn a_file_of_comments_passes_the_frame_first() {
    let before = zone(false);
    let with = |octets: usize| {
        let comment = "c".repeat(octets);
        let mut text = String::from("$TTL 300\n");
        for at in 0..4_000 {
            text.push_str(&format!("h{at} IN A 192.0.2.1 ; {comment}\n"));
        }
        text
    };
    let (result, _) = merge(&before, &with(1_000), false);
    match result {
        Err(EditError::Refused(EditRefusal::ChangeTooLarge {
            records: 8_002,
            octets: Some(octets),
        })) => assert!(octets > MAX_CHANGE_OCTETS, "{octets}"),
        other => panic!("{other:?}"),
    }
    let (after, _) = applied(&before, &with(100), false);
    assert_eq!(
        after
            .comment_of(&a("h7", 1, 300))
            .map(RecordComment::as_str),
        Some("c".repeat(100).as_str())
    );
}

/// A file of skipped records alone, a SOA and two records turned off, is unchanged with and
/// without `replace`, and journals nothing. A file with no record at all is `NoRecord`.
#[test]
fn a_file_of_skipped_records_alone_is_unchanged() {
    let text = "@ 300 IN SOA ns admin 9 3600 600 604800 300\n;off a 300 IN A 192.0.2.40\n\
                ;off b 300 IN A 192.0.2.41\n";
    for replace in [false, true] {
        let import = read(text, replace);
        assert_eq!((import.skipped(), import.len()), (3, 0));
        let (result, _) = merge(&zone(false), text, replace);
        let Ok(Edited::Unchanged { outcomes, serial }) = result else {
            panic!("{result:?}");
        };
        assert_eq!((outcomes.lines().len(), serial), (0, 7));
    }
    for text in ["", "$TTL 300\n", "; a comment alone\n\n"] {
        assert_eq!(
            RecordImport::read(text, &apex(), false),
            Err(ImportRefusal::NoRecord),
            "{text:?}"
        );
    }
    // A record turned off in a set that the zone serves names no set for `replace`: the set
    // stays. The control, the same record served, replaces the set (review ZI-A-006).
    let before = zone(false);
    let off = ";off www 600 IN A 192.0.2.10\n";
    let (result, _) = merge(&before, off, true);
    assert!(matches!(result, Ok(Edited::Unchanged { .. })), "{result:?}");
    let (after, outcomes) = applied(&before, "www 600 IN A 192.0.2.10\n", true);
    assert_eq!(
        served(&after, "www", RecordType::A),
        [("192.0.2.10".into(), 600)]
    );
    assert_eq!(outcomes.taken(), 1);
}

/// Without `replace`, a merge into a set that the zone serves adds to it and takes nothing: the
/// zone after serves every record that it served and the records of the file, each at its
/// lifetime, with its notes and its time (review ZI-002).
#[test]
fn a_merge_without_replace_keeps_every_record_of_a_set() {
    let before = zone(true);
    let (after, outcomes) = applied(&before, "www 600 IN A 192.0.2.11 ; new\n", false);
    assert_eq!(
        served(&after, "www", RecordType::A),
        [
            ("192.0.2.10".into(), 600),
            ("192.0.2.11".into(), 600),
            ("192.0.2.13".into(), 600)
        ]
    );
    assert_eq!(outcomes.taken(), 0);
    let kept = a("www", 10, 600);
    assert_eq!(after.time_of(&kept), before.time_of(&kept));
    assert_eq!(
        after
            .comment_of(&a("www", 11, 600))
            .map(RecordComment::as_str),
        Some("new")
    );
    assert_eq!(
        after
            .comment_of(&txt("held", "h"))
            .map(RecordComment::as_str),
        Some("own")
    );
    assert_eq!(after.turned_off(), before.turned_off());
}

/// A `;refreshed=` mark on a record that the merge adds gives it no time (ADR-156 point 1).
#[test]
fn a_refreshed_mark_gives_no_time() {
    let text = "www2 300 IN A 192.0.2.3 ;refreshed=2001-01-01T00:00:00Z\n";
    let (after, _) = applied(&zone(false), text, false);
    assert!(after.holds().any(|held| *held == a("www2", 3, 300)));
    assert_eq!(after.time_of(&a("www2", 3, 300)), None);
}

/// The notes after a merge, for each mix of a comment and an expiry time in the file, on the record
/// that the zone holds with notes of its own and on a new one, with and without `replace`: 16
/// cases, each written by hand from the table of `Edit::of_import`.
#[test]
fn each_mix_of_notes_resolves_by_the_table() {
    let before = zone(true);
    let marks = [
        ("", None, None),
        (" ; file", Some("file"), None),
        (" ;expires=2099-01-01T00:00:00Z", None, Some(LATE)),
        (
            " ;expires=2099-01-01T00:00:00Z file",
            Some("file"),
            Some(LATE),
        ),
    ];
    for (mark, comment, expiry) in marks {
        for replace in [false, true] {
            // The held record: its own notes without replace, and the notes of the file with it.
            let text = format!("held 300 IN TXT \"h\"{mark}\n");
            let want = match replace {
                false => (Some("own"), Some(OWN)),
                true => (comment, expiry),
            };
            let after = match merge(&before, &text, replace).0 {
                Ok(Edited::Applied { applied, .. }) => applied.zone,
                Ok(Edited::Unchanged { .. }) => before.clone(),
                Err(error) => panic!("{text}: {error}"),
            };
            let record = txt("held", "h");
            let got = (
                after.comment_of(&record).map(RecordComment::as_str),
                after.expiry_of(&record).map(Expiry::get),
            );
            assert_eq!(got, want, "held {text} replace={replace}");
            // A new record: the notes of the file, with and without replace.
            let text = format!("new 300 IN TXT \"n\"{mark}\n");
            let (after, _) = applied(&before, &text, replace);
            let record = txt("new", "n");
            let got = (
                after.comment_of(&record).map(RecordComment::as_str),
                after.expiry_of(&record).map(Expiry::get),
            );
            assert_eq!(got, (comment, expiry), "new {text} replace={replace}");
        }
    }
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

/// The lifetime of each add is the one that the file gives, from `$TTL` or from the last record
/// that states one (RFC 1035 section 5.1). Where the zone serves its set at another lifetime, the
/// add is `lifetime-differs` at its line, and with `replace` the set takes it.
#[test]
fn each_add_takes_the_lifetime_of_the_file() {
    let before = zone(false);
    let (after, _) = applied(&before, "$TTL 900\nx IN A 192.0.2.30\n", false);
    assert_eq!(
        served(&after, "x", RecordType::A),
        [("192.0.2.30".into(), 900)]
    );
    let (after, _) = applied(&before, "y 700 IN A 192.0.2.31\nz IN A 192.0.2.32\n", false);
    assert_eq!(
        served(&after, "z", RecordType::A),
        [("192.0.2.32".into(), 700)]
    );
    let text = "$TTL 300\n\nwww IN A 192.0.2.10\n";
    assert_eq!(refused(&before, text, false), ("lifetime-differs", Some(3)));
    // With replace, the set takes the records and the lifetime of the file: .13 goes, and .10 is
    // retimed.
    let (after, outcomes) = applied(&before, text, true);
    assert_eq!(
        served(&after, "www", RecordType::A),
        [("192.0.2.10".into(), 300)]
    );
    assert_eq!(outcomes.taken(), 1);
    // A retime alone takes no record.
    let text = "$TTL 300\nwww IN A 192.0.2.10\nwww IN A 192.0.2.13\n";
    let (after, outcomes) = applied(&before, text, true);
    assert_eq!(
        served(&after, "www", RecordType::A),
        [("192.0.2.10".into(), 300), ("192.0.2.13".into(), 300)]
    );
    assert_eq!(outcomes.taken(), 0);
}

/// The refusals of the planner name the line of the file.
#[test]
fn the_refusals_of_the_zone_name_the_line_of_the_file() {
    let before = zone(false);
    assert_eq!(
        refused(
            &before,
            "x 300 IN A 192.0.2.1\nwww.example.com. IN A 192.0.2.1\n",
            false
        ),
        ("outside-zone", Some(2))
    );
    assert_eq!(
        refused(
            &before,
            "x 300 IN A 192.0.2.1\n\ngone IN A 192.0.2.9\n",
            false
        ),
        ("turned-off", Some(3))
    );
}

/// In a zone without `record_expiry`, an expiry time of the file is `expiry-off` at its line,
/// on a record that the zone serves and on a new one, with and without `replace`. A record turned
/// off in the file is skipped with its mark, and a rule that the planner runs first wins. In a
/// zone with `record_expiry` the same file merges (review ZI-P-002).
#[test]
fn an_expiry_time_in_a_zone_without_record_expiry_is_expiry_off() {
    let off = zone(false);
    for replace in [false, true] {
        for text in [
            "x 300 IN A 192.0.2.1\nheld IN TXT \"h\" ;expires=2099-01-01T00:00:00Z\n",
            "x 300 IN A 192.0.2.1\nnew IN TXT \"n\" ;expires=2099-01-01T00:00:00Z\n",
        ] {
            assert_eq!(
                refused(&off, text, replace),
                ("expiry-off", Some(2)),
                "{text}"
            );
            // The control: the zone with `record_expiry` takes the time (review ZI-A-005).
            let (after, _) = applied(&zone(true), text, replace);
            let owner = if text.contains("held") { "held" } else { "new" };
            let record = txt(owner, if owner == "held" { "h" } else { "n" });
            // The held record keeps its own time without replace, by the table.
            let want = match (owner, replace) {
                ("held", false) => OWN,
                _ => LATE,
            };
            assert_eq!(
                after.expiry_of(&record).map(Expiry::get),
                Some(want),
                "{text}"
            );
            assert!(after.holds().any(|held| *held == a("x", 1, 300)), "{text}");
        }
        let skipped =
            ";off y 300 IN A 192.0.2.7 ;expires=2099-01-01T00:00:00Z\nx 300 IN A 192.0.2.1\n";
        let (after, _) = applied(&off, skipped, replace);
        assert!(after.holds().any(|held| *held == a("x", 1, 300)));
        assert!(!after.holds().any(|held| held.name == name("y.home.arpa.")));
        // Outside the zone comes first, though its line is later.
        let both =
            "new 300 IN TXT \"n\" ;expires=2099-01-01T00:00:00Z\nwww.example.com. IN A 192.0.2.1\n";
        assert_eq!(refused(&off, both, replace), ("outside-zone", Some(2)));
    }
}

/// A replace of the apex NS set takes the NS records that the file does not name, and a file whose
/// apex NS all have an expiry time is `apex-ns-expiry` at the line of the note that gives one.
#[test]
fn a_replace_of_the_apex_ns_set_follows_its_rules() {
    let before = zone(true);
    let (after, outcomes) = applied(&before, "@ 300 IN NS ns3\nns3 IN A 192.0.2.3\n", true);
    assert_eq!(
        served(&after, "@", RecordType::NS),
        [("ns3.home.arpa.".into(), 300)]
    );
    assert_eq!(outcomes.taken(), 2);
    assert_eq!(
        refused(
            &before,
            "\n@ 300 IN NS ns3 ;expires=2099-01-01T00:00:00Z\n",
            true
        ),
        ("apex-ns-expiry", Some(2))
    );
}

/// A file in effect, merged again, is unchanged: the second import of the same file.
#[test]
fn the_same_file_again_is_unchanged() {
    let before = zone(true);
    let text =
        "x 300 IN A 192.0.2.30 ; a note\nheld IN TXT \"h\" ;expires=2099-01-01T00:00:00Z file\n";
    for replace in [false, true] {
        let (after, _) = applied(&before, text, replace);
        let (again, _) = merge(&after, text, replace);
        assert!(matches!(again, Ok(Edited::Unchanged { .. })), "{again:?}");
    }
}

/// A stress check in release, `cargo test --release -p zone -- --ignored stress`: 4,000 replaced
/// sets of 24 records each, 92,000 records taken, which the cap refuses after the plan. The plan
/// groups the records that each replace takes once (review ZI-P-003).
#[test]
#[ignore = "a stress check of the planner, run in release"]
fn stress_many_replaced_sets() {
    let mut text = String::from(ZONE);
    let mut file = String::from("$TTL 300\n");
    for set in 0..4_000 {
        for last in 0..24 {
            text.push_str(&format!("s{set} IN A 10.0.{}.{last}\n", set % 250));
        }
        file.push_str(&format!("s{set} IN A 10.0.{}.0\n", set % 250));
    }
    let before = zone_of(&text, false);
    let started = std::time::Instant::now();
    let (result, _) = merge(&before, &file, true);
    let took = started.elapsed();
    assert!(
        matches!(
            result,
            Err(EditError::Refused(EditRefusal::ChangeTooLarge { .. }))
        ),
        "{result:?}"
    );
    eprintln!("the plan of 4,000 replaced sets took {took:?}");
    assert!(took < Duration::from_secs(10), "{took:?}");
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

/// The seeds of the fuzz target `record_import`: a byte of choices, bit 0 for `replace` and bit 1
/// for a zone with `record_expiry`, then the text of a file. Bit 2 makes the target build a file
/// that is known to merge from the octets after it, in the seeds `valid-*`. Written by
/// `TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p zone seeds` and held to the parse here.
#[test]
fn seeds_for_the_record_import_target() {
    let files: [(&str, u8, &str); 15] = [
        ("populated", 0, "www 600 IN A 192.0.2.11 ; new\n"),
        (
            "plain",
            0,
            "$TTL 300\nx IN A 192.0.2.30\ny IN AAAA 2001:db8::1\n",
        ),
        (
            "plain-replace",
            1,
            "$TTL 300\nx IN A 192.0.2.30\ny IN AAAA 2001:db8::1\n",
        ),
        (
            "held-notes",
            3,
            "held 300 IN TXT \"h\" ;expires=2099-01-01T00:00:00Z file\n",
        ),
        ("held-clear", 3, "held 300 IN TXT \"h\"\n"),
        ("held-keep", 2, "held 300 IN TXT \"h\" ; file\n"),
        (
            "expiry-off",
            0,
            "x 300 IN A 192.0.2.1\nnew IN TXT \"n\" ;expires=2099-01-01T00:00:00Z\n",
        ),
        (
            "retime",
            1,
            "$TTL 300\nwww IN A 192.0.2.10\nwww IN A 192.0.2.13\n",
        ),
        ("replace-www", 1, "$TTL 300\n\nwww IN A 192.0.2.10\n"),
        ("apex-ns", 3, "@ 300 IN NS ns3\nns3 IN A 192.0.2.3\n"),
        (
            "apex-ns-expiry",
            3,
            "\n@ 300 IN NS ns3 ;expires=2099-01-01T00:00:00Z\n",
        ),
        (
            "skipped",
            1,
            "@ 300 IN SOA ns admin 9 3600 600 604800 300\n;off a 300 IN A 192.0.2.40\n",
        ),
        (
            "turned-off",
            0,
            "x 300 IN A 192.0.2.1\n\ngone IN A 192.0.2.9\n",
        ),
        (
            "refreshed",
            0,
            "www2 300 IN A 192.0.2.3 ;refreshed=2001-01-01T00:00:00Z\n",
        ),
        (
            "comments",
            0,
            "$TTL 300\na IN A 192.0.2.5 ; one\nb IN A 192.0.2.6 ; two\n",
        ),
    ];
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fuzz/seeds/record_import");
    let mut seeds: Vec<(&str, Vec<u8>)> = Vec::new();
    for (label, choice, text) in files {
        assert!(
            RecordImport::read(text, &apex(), choice & 1 == 1).is_ok(),
            "{label}"
        );
        seeds.push((label, [&[choice][..], text.as_bytes()].concat()));
    }
    // Files that the target builds to merge: each kind of record, with and without replace and
    // record_expiry.
    let built = b"\x00\x03\x04\x01\x06\x08\x02\x09\x0c\x03\x00\x00\x04\x05\x06";
    for (label, choice) in [
        ("valid", 4),
        ("valid-replace", 5),
        ("valid-expiry", 6),
        ("valid-all", 7),
    ] {
        seeds.push((label, [&[choice][..], built].concat()));
    }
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

/// A stress check in release, `cargo test --release -p zone -- --ignored stress`: 9,998 WKS
/// records added to a set of 89,000 WKS records at one name, each of another address, so the
/// zone stays under the 100,000 records of a zone. The plan
/// reads what each add replaces from a map built once (review ZI-A-001).
#[test]
#[ignore = "a stress check of the planner, run in release"]
fn stress_a_large_wks_set() {
    let wks = |at: u32| format!("x IN TYPE11 \\# 6 {at:08X}0680\n");
    let mut text = String::from(ZONE);
    for at in 0..89_000 {
        text.push_str(&wks(0x0A00_0000 + at));
    }
    let mut file = String::from("$TTL 300\n");
    for at in 0..9_998 {
        file.push_str(&wks(0x0B00_0000 + at));
    }
    let before = zone_of(&text, false);
    let started = std::time::Instant::now();
    let (result, _) = merge(&before, &file, false);
    let took = started.elapsed();
    assert!(matches!(result, Ok(Edited::Applied { .. })), "{result:?}");
    eprintln!("the plan of 9,998 WKS adds to a set of 89,000 took {took:?}");
    assert!(took < Duration::from_secs(10), "{took:?}");
}
