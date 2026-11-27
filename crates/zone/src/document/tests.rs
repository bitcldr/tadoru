#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::*;
use crate::Change;
use crate::master::{File, Files, read_document};
use dns_proto::Name;

fn apex() -> Name<'static> {
    Name::from_text("home.arpa").unwrap()
}

fn read(text: &str) -> (File, Document) {
    read_document(&Files::one(text), &apex()).unwrap()
}

/// The text of each entry, whether it wrote its owner, and the type it holds, or `ANAME`.
fn spans(document: &Document) -> Vec<(&str, bool, String)> {
    let held = |held: &Held| match held {
        Held::Record(record) => record.record_type().to_string(),
        Held::Aname(_) => String::from("ANAME"),
        Held::Off(record) => format!("off {}", record.record_type()),
    };
    let text = |entry: &Entry| document.text.get(entry.span.clone()).unwrap();
    let entries = document.entries.iter();
    entries
        .map(|entry| (text(entry), entry.owner_written, held(&entry.held)))
        .collect()
}

/// Each entry spans the whole lines of its record: from the start of its first line, its
/// indent included, to its line end, a comment on its last line included. A comment or a blank
/// line of its own, and a directive, is no entry. Parentheses join lines into one entry, a `(`
/// on a line before the first word included, and the last line of the text is an entry with no
/// line end.
#[test]
fn each_entry_spans_the_lines_of_its_record() {
    let text = "; the zone\n$TTL 300\n@ IN SOA ns admin (\n  1 ; serial\n  3600 600 604800 300 )\n\
                    \n  IN NS ns.example.org. ; the server\nwww IN A 192.0.2.1\n; next\n\
                    \tIN AAAA 2001:db8::1\n(; open\nmail IN A 192.0.2.25 )\n\
                    $ORIGIN lab.home.arpa.\nnas 60 IN ANAME lb.example.net.\ntxt IN TXT \"a ; b ( c\"";
    let (_, document) = read(text);
    let soa = "@ IN SOA ns admin (\n  1 ; serial\n  3600 600 604800 300 )\n";
    let expected = [
        (soa, true, "SOA"),
        ("  IN NS ns.example.org. ; the server\n", false, "NS"),
        ("www IN A 192.0.2.1\n", true, "A"),
        ("\tIN AAAA 2001:db8::1\n", false, "AAAA"),
        ("(; open\nmail IN A 192.0.2.25 )\n", true, "A"),
        ("nas 60 IN ANAME lb.example.net.\n", true, "ANAME"),
        ("txt IN TXT \"a ; b ( c\"", true, "TXT"),
    ];
    let expected = expected.map(|(span, written, held)| (span, written, String::from(held)));
    assert_eq!(spans(&document), expected);
    let origins: Vec<String> = document
        .entries
        .iter()
        .map(|entry| entry.origin.to_string())
        .collect();
    let (home, lab) = ("home.arpa.", "lab.home.arpa.");
    assert_eq!(origins, [home, home, home, home, home, lab, lab]);
    assert!(!document.includes);
}

/// Hold the document of `text` to the text. The spans go up through the text without overlap,
/// each from the start of a line to the end of one. The text with every span taken out holds no
/// record, so no record sits outside its entry. And the text of each span, read alone against
/// the origin of its entry, with its owner written in front where it took one, holds the one
/// record or ANAME of its entry, its owner in the same case.
fn hold(text: &str) {
    let (file, document) = read(text);
    assert_eq!(
        document.entries.len(),
        file.records.len() + file.anames.len() + file.off.len(),
        "{text:?}"
    );
    let mut outside = String::new();
    let mut after = 0;
    for entry in &document.entries {
        let Range { start, end } = entry.span.clone();
        assert!(after <= start && start < end, "{text:?}: {start}..{end}");
        let bytes = text.as_bytes();
        assert!(
            start == 0 || bytes.get(start - 1) == Some(&b'\n'),
            "{text:?}"
        );
        assert!(
            end == text.len() || bytes.get(end - 1) == Some(&b'\n'),
            "{text:?}"
        );
        outside.push_str(text.get(after..start).unwrap());
        after = end;

        let (owner, ttl) = match &entry.held {
            Held::Record(record) | Held::Off(record) => (&record.name, record.ttl),
            Held::Aname(aname) => (&aname.owner, aname.ttl),
        };
        let written = match entry.owner_written {
            true => String::new(),
            false => format!("{owner} "),
        };
        let span = text.get(start..end).unwrap();
        let alone = format!(
            "$ORIGIN {}\n$TTL {}\n{written}{span}",
            entry.origin,
            ttl.seconds()
        );
        let (one, _) = read(&alone);
        let got = match &entry.held {
            Held::Record(_) => format!("{:?}", one.records),
            Held::Aname(_) => format!("{:?}", one.anames),
            Held::Off(_) => format!("{:?}", one.off),
        };
        let want = match &entry.held {
            Held::Record(record) | Held::Off(record) => format!("{:?}", [record]),
            Held::Aname(aname) => format!("{:?}", [aname]),
        };
        assert_eq!(got, want, "{alone:?}");
    }
    outside.push_str(text.get(after..).unwrap());
    let (left, _) = read(&outside);
    let left = (left.records.len(), left.anames.len(), left.off.len());
    assert_eq!(left, (0, 0, 0), "{outside:?}");
}

/// Texts written by hand, each with a layout that a span can miss.
#[test]
fn the_entries_hold_every_record_of_the_text() {
    let texts = [
        "$TTL 300\n@ IN SOA ns admin ( 1 3600 600 604800 300 )\n@ IN NS ns\nns IN A 192.0.2.1\n",
        "$TTL 300\r\n@ IN SOA ns admin 1 3600 600 604800 300\r\n IN NS ns\r\nns IN A 192.0.2.1\r\n",
        "@ 300 IN SOA ns admin 1 3600 600 604800 300\n\n; a comment\n IN NS ns\n IN MX 10 mail\n\
             mail IN A 192.0.2.25\n IN AAAA 2001:db8::25\n$ORIGIN lab.home.arpa.\n@ IN TXT \"x\"\n",
        "$TTL 1h\n@ IN SOA ns admin ( 1 ; one\n 3600 ; two\n 600 604800 300 )\n@ IN NS ns\n\
             www IN ANAME lb.example.net.\n IN ANAME lb.example.org.\nns IN A 192.0.2.1",
        "$TTL 300\n@ IN SOA ns admin 1 3600 600 604800 300\n(\nwww IN A 192.0.2.1 )\n\
             ( ; note\n IN AAAA 2001:db8::1 )\n",
        "$TTL 300\r\n@ IN SOA ns admin 1 3600 600 604800 300\r\nwww IN A 192.0.2.1\r\n\
             (\r\n IN AAAA 2001:db8::1 )\r\n",
        "@ 300 IN SOA ns admin 1 3600 600 604800 300\n IN NS ns\n;off www IN A 192.0.2.9\n\
             \t;off www 60 IN TXT \"a ; b\" ; note\r\nwww IN A 192.0.2.1\n;off x IN A 192.0.2.2",
    ];
    for text in texts {
        hold(text);
    }
}

/// The next number of a small generator, so a test of many layouts runs the same every time.
fn next(state: &mut u64) -> usize {
    *state = state
        .wrapping_mul(6_364_136_223_846_793_005)
        .wrapping_add(1_442_695_040_888_963_407);
    usize::try_from(*state >> 33).unwrap_or(0)
}

/// One text of the generator: a `$TTL`, a SOA, and up to seven records.
fn layout(seed: u64) -> String {
    layout_of(seed).0
}

/// One text of the generator, and each record it holds as a line of its own with its owner
/// absolute and its lifetime stated, as the reader of 6184ce7 reads the text, or as BIND
/// reads it where that reader refused it.
///
/// The SOA stands on one line, over three with the serial on a line of its own, or after an NS
/// line whose owner it takes. Each record writes its owner or takes the one above, states its
/// lifetime or not, and holds an address, a quoted string with `;` and `(` inside, or an MX. A
/// `(` stands before the owner, on its own line or on the line of the owner, after the class,
/// or nowhere, with a comment inside it or not, or alone on an indented line before the rest of
/// an entry that takes the owner above. The lines end in LF or CRLF, and the last one has a
/// line end or not.
///
/// A blank or a CR after a `(` at the start of its line marks the entry indented, apart from a
/// first word that can be no lifetime, class or type, which is the owner, as BIND reads it.
/// The reader of 6184ce7 refused such an entry with a written owner.
fn layout_of(seed: u64) -> (String, Vec<String>) {
    let mut state = seed;
    let mut pick = |count: usize| next(&mut state) % count;
    let eol = ["\n", "\r\n"][pick(2)];
    let soa = "ns admin 1 3600 600 604800 300";
    let mut lines = vec![format!("home.arpa. 300 IN SOA {soa}")];
    let mut text = format!("$TTL 300{eol}");
    match pick(3) {
        0 => text.push_str(&format!("@ IN SOA {soa}{eol}")),
        1 => text.push_str(&format!(
            "@ IN SOA ns admin ({eol} 1 ; serial{eol} 3600 600 604800 300 ){eol}"
        )),
        _ => {
            text.push_str(&format!("@ IN NS ns{eol} IN SOA {soa}{eol}"));
            lines.insert(0, String::from("home.arpa. 300 IN NS ns"));
        }
    }
    let mut owner_now = String::from("home.arpa.");
    for at in 0..=pick(7) {
        let mut owner = match pick(3) {
            0 => String::new(),
            1 => String::from("www"),
            _ => format!("h{at}"),
        };
        let ttl = ["", "60 "][pick(2)];
        let data = match pick(3) {
            0 => format!("A 192.0.2.{at}"),
            1 => format!("TXT \"a;b({at}\""),
            _ => format!("MX 10 mail{at}"),
        };
        let note = ["", "; note", " ; note"][pick(3)];
        let place = pick(5);
        if place == 3 {
            owner.clear();
        }
        if !owner.is_empty() {
            owner_now = format!("{owner}.home.arpa.");
        }
        let written = match owner.is_empty() {
            true => String::from(" "),
            false => format!("{owner} "),
        };
        let entry = match place {
            0 => format!("({note}{eol}{written}{ttl}IN {data} ){eol}"),
            1 => format!("{written}{ttl}IN ({note}{eol} {data} ){eol}"),
            // An indented `(` marks the entry indented, whatever the next line starts with.
            3 => format!(" ({note}{eol}{ttl}IN {data} ){eol}"),
            4 => format!("( {written}{ttl}IN {data} ){eol}"),
            _ => format!("{written}{ttl}IN {data}{eol}"),
        };
        text.push_str(&entry);
        let seconds = if ttl.is_empty() { "300" } else { "60" };
        lines.push(format!("{owner_now} {seconds} IN {data}"));
    }
    if pick(2) == 0 {
        text.truncate(text.trim_end_matches(['\r', '\n']).len());
    }
    (text, lines)
}

/// The same rules over 300 layouts of the generator, which hold each layout it can make.
#[test]
fn the_entries_hold_every_record_of_each_layout() {
    let layouts: Vec<String> = (0..300).map(layout).collect();
    for text in &layouts {
        hold(text);
    }
    let made = |part: &str| layouts.iter().any(|text| text.contains(part));
    let parts = [
        "(\n",
        "(\r\n ",
        "( ; note\n ",
        "(; note\n",
        "IN (\r\n",
        "\r\n ",
        "\n ",
        "TXT \"a;b(",
        " 1 ; serial",
        " IN SOA",
        " (\nIN ",
        " (; note\r\n",
        "( ; note\nwww ",
        "(\r\nh",
        "( www ",
        "(  IN ",
    ];
    for part in parts {
        assert!(made(part), "no layout holds {part:?}");
    }
    assert!(layouts.iter().any(|text| !text.ends_with('\n')));
}

/// The reader of the records gives each layout the records that the generator wrote, as the
/// reader of 6184ce7 read them, and as BIND reads the layouts that reader refused: a written
/// owner after a `(` at the start of its line and a blank. The document changes nothing of
/// what it reads.
#[test]
fn each_layout_reads_as_it_did_before() {
    for seed in 0..300 {
        let (text, lines) = layout_of(seed);
        let got = crate::master::read_files(&Files::one(&text), &apex()).unwrap();
        let written = format!("$TTL 300\n{}\n", lines.join("\n"));
        let expected = crate::master::read_files(&Files::one(&written), &apex()).unwrap();
        let (got_records, expected_records) = (&got.records, &expected.records);
        assert_eq!(
            format!("{got_records:?}"),
            format!("{expected_records:?}"),
            "{text:?}"
        );
        let (kept, _) = read(&text);
        assert_eq!(kept, got, "{text:?}");
    }
}

/// The document is the text of the start. An entry of a file that `$INCLUDE` reads is no
/// entry of it, and the document says the text includes one.
#[test]
fn an_include_leaves_its_records_out_of_the_document() {
    let start = "$TTL 300\n@ IN SOA ns admin 1 3600 600 604800 300\n$INCLUDE a.zone\n@ IN NS ns\n";
    let mut files = Files::one(start);
    files.insert("a.zone", "ns IN A 192.0.2.1\n");
    let (file, document) = read_document(&files, &apex()).unwrap();
    assert_eq!(file.records.len(), 3);
    let types: Vec<String> = spans(&document)
        .into_iter()
        .map(|(_, _, held)| held)
        .collect();
    assert_eq!(types, ["SOA", "NS"]);
    assert!(document.includes);
    assert_eq!(document.text, start);
}

/// The text of `text` with `change` applied.
fn applied(text: &str, change: Change) -> Result<String, Rewrite> {
    read(text).1.apply(&change)
}

/// The one record of `line`, read in a zone at home.arpa with `$TTL 300`.
fn record(line: &str) -> Record<'static> {
    let (mut file, _) = read(&format!("$TTL 300\n{line}\n"));
    assert_eq!(file.records.len(), 1, "{line}");
    file.records.remove(0)
}

fn removing(lines: &[&str]) -> Change {
    Change {
        removed: lines.iter().map(|line| record(line)).collect(),
        added: Vec::new(),
        ..Change::default()
    }
}

fn adding(lines: &[&str]) -> Change {
    Change {
        removed: Vec::new(),
        added: lines.iter().map(|line| record(line)).collect(),
        ..Change::default()
    }
}

const HEAD: &str = "$TTL 300\n@ IN SOA ns admin 1 3600 600 604800 300\n  IN NS ns\n";

/// The comment of each entry, as the text of its span and the blanks before it.
fn comments(document: &Document) -> Vec<Option<(&str, &str)>> {
    document
        .entries
        .iter()
        .map(|entry| {
            let comment = entry.words.comment.as_ref()?;
            Some((
                &document.text[comment.span.clone()],
                &document.text[comment.after_words..comment.span.start],
            ))
        })
        .collect()
}

/// The comment of an entry is the one on the line where it ends, from its `;` to the line
/// end with no CR, and the blanks before it start after the last word, also after a word that
/// ends in an escaped blank. A comment inside parentheses or on a line of its own is none of
/// an entry. An `;off` line keeps its comment by its bytes in the text.
#[test]
fn an_entry_holds_the_comment_of_its_last_line() {
    for (text, expected) in [
        ("a IN A 192.0.2.1\n", vec![None]),
        ("a IN A 192.0.2.1 ; hi\n", vec![Some(("; hi", " "))]),
        ("a IN A 192.0.2.1;hi", vec![Some((";hi", ""))]),
        ("a IN A 192.0.2.1 \t; hi\r\n", vec![Some(("; hi", " \t"))]),
        (
            "; above\na IN TXT ( \"x\" ; inside\n \"y\" ) ; last\n; below\n",
            vec![Some(("; last", " "))],
        ),
        ("a IN TXT ( \"x\" ; inside\n \"y\" )\n", vec![None]),
        (
            "a IN TXT ( \"x\" )  ; after\n",
            vec![Some(("; after", "  "))],
        ),
        ("a IN TXT x\\  ; escaped\n", vec![Some(("; escaped", " "))]),
        ("a IN TXT x\\ ;escaped\n", vec![Some((";escaped", ""))]),
        (
            "a IN A 192.0.2.1\n;off b IN A 192.0.2.2  ; was b\n  ;off c IN A 192.0.2.3\n",
            vec![None, Some(("; was b", "  ")), None],
        ),
    ] {
        let (_, document) = read(&format!("$TTL 300\n{text}"));
        assert_eq!(comments(&document), expected, "{text:?}");
    }
}

/// The mark of an entry is the bytes from the `;` of its comment to the end of its time, and
/// the comment keeps the rest after it.
#[test]
fn an_entry_holds_its_mark() {
    let text = "$TTL 300\na IN A 192.0.2.1 ;refreshed=2026-10-21T12:00:00Z lease\r\n\
                    b IN A 192.0.2.2 ; no mark\n";
    let (_, document) = read(text);
    let marks: Vec<Option<(&str, u64)>> = document
        .entries
        .iter()
        .map(|entry| {
            let mark = entry.words.comment.as_ref()?.mark.as_ref()?;
            Some((&document.text[mark.span.clone()], mark.time.get()))
        })
        .collect();
    assert_eq!(
        marks,
        vec![
            Some((";refreshed=2026-10-21T12:00:00Z", 1_792_584_000)),
            None
        ]
    );
    assert_eq!(
        comments(&document),
        vec![
            Some((";refreshed=2026-10-21T12:00:00Z lease", " ")),
            Some(("; no mark", " "))
        ]
    );
}

/// Rule 9 with a mark. A record turned off in place loses its `;refreshed=` mark, because a
/// record turned off has no time and the reader refuses a mark on an `;off` line. A comment
/// that holds the mark alone goes with the blanks before it, back to the end of the last word,
/// so a word that ends in an escaped blank keeps it. Otherwise the `;` and the rest of the
/// comment stay. The text reads back with the record turned off.
#[test]
fn a_record_turned_off_loses_its_mark() {
    let mark = ";refreshed=2026-10-21T12:00:00Z";
    let address = "www IN A 192.0.2.1";
    let escaped = "www IN TXT x\\ ";
    let tab = "www IN TXT x\\\t";
    for (line, plain, written) in [
        (
            format!("{address} {mark}\n"),
            address,
            ";off www IN A 192.0.2.1\n",
        ),
        (
            format!("{address}{mark}\n"),
            address,
            ";off www IN A 192.0.2.1\n",
        ),
        (
            format!("{address} \t{mark} \t\r\n"),
            address,
            ";off www IN A 192.0.2.1\r\n",
        ),
        (
            format!("{address} {mark}"),
            address,
            ";off www IN A 192.0.2.1",
        ),
        (
            format!("{address} {mark} the printer\n"),
            address,
            ";off www IN A 192.0.2.1 ; the printer\n",
        ),
        (
            format!("{address} {mark}\tthe printer\r\n"),
            address,
            ";off www IN A 192.0.2.1 ;\tthe printer\r\n",
        ),
        (
            format!("{escaped}{mark}\n"),
            escaped,
            ";off www IN TXT x\\ \n",
        ),
        (
            format!("{escaped} {mark}\n"),
            escaped,
            ";off www IN TXT x\\ \n",
        ),
        (format!("{tab}{mark}\n"), tab, ";off www IN TXT x\\\t\n"),
        (format!("{escaped}{mark}"), escaped, ";off www IN TXT x\\ "),
    ] {
        let turned = record(plain);
        let off = Change {
            removed: vec![turned.clone()],
            off_added: vec![turned.clone()],
            ..Change::default()
        };
        let text = format!("{HEAD}{line}");
        let result = applied(&text, off).unwrap();
        assert_eq!(result, format!("{HEAD}{written}"), "{line:?}");
        let (file, _) = read(&result);
        assert_eq!(file.off, vec![turned], "{result:?}");
        assert!(file.refreshed.is_empty(), "{result:?}");
    }
    // A record that keeps its place keeps its mark, byte for byte.
    let text = format!("{HEAD}www IN A 192.0.2.1 {mark}\nnas IN A 192.0.2.2\n");
    let result = applied(&text, removing(&["nas IN A 192.0.2.2"])).unwrap();
    assert_eq!(result, format!("{HEAD}www IN A 192.0.2.1 {mark}\n"));
}

/// Rule 9. A record turned off becomes an `;off` line in its place, and the entry below that
/// took its owner gets it written. A record turned on takes the place of its `;off` line. A
/// record deleted while off loses its line. A record added off goes after the last entry of
/// its owner, or at the end of the text. Each text reads back with the records and the records
/// turned off of the change.
#[test]
fn a_record_turned_off_or_on_keeps_its_place() {
    // `old` has an entry after its `;off` line, so a record turned on that went beside its
    // owner would go there.
    let text = format!(
        "{HEAD}www 60 IN A 192.0.2.1\n  IN AAAA 2001:db8::1\n;off old 60 IN A 192.0.2.9\n\
             mail IN A 192.0.2.25\nold IN TXT \"kept\"\n"
    );
    let www = record("www 60 IN A 192.0.2.1");
    let old = record("old 60 IN A 192.0.2.9");
    let extra = record("mail 300 IN A 192.0.2.26");
    let ftp = record("ftp 300 IN A 192.0.2.21");
    let cases = [
        (
            Change {
                removed: vec![www.clone()],
                off_added: vec![www.clone()],
                ..Change::default()
            },
            ";off www 60 IN A 192.0.2.1\nwww  IN AAAA 2001:db8::1\n;off old 60 IN A 192.0.2.9\n\
                 mail IN A 192.0.2.25\nold IN TXT \"kept\"\n",
        ),
        (
            Change {
                added: vec![old.clone()],
                off_removed: vec![old.clone()],
                ..Change::default()
            },
            "www 60 IN A 192.0.2.1\n  IN AAAA 2001:db8::1\nold 60 IN A 192.0.2.9\n\
                 mail IN A 192.0.2.25\nold IN TXT \"kept\"\n",
        ),
        (
            Change {
                off_removed: vec![old.clone()],
                ..Change::default()
            },
            "www 60 IN A 192.0.2.1\n  IN AAAA 2001:db8::1\nmail IN A 192.0.2.25\n\
                 old IN TXT \"kept\"\n",
        ),
        (
            Change {
                off_added: vec![extra.clone(), ftp.clone()],
                ..Change::default()
            },
            "www 60 IN A 192.0.2.1\n  IN AAAA 2001:db8::1\n;off old 60 IN A 192.0.2.9\n\
                 mail IN A 192.0.2.25\n;off mail 300 IN A 192.0.2.26\nold IN TXT \"kept\"\n\
                 ;off ftp 300 IN A 192.0.2.21\n",
        ),
    ];
    let (file, _) = read(&text);
    let ids = |records: &[Record<'static>]| {
        let mut ids: Vec<Identity> = records.iter().map(identity).collect();
        ids.sort();
        ids
    };
    for (change, body) in cases {
        let written = applied(&text, change.clone()).unwrap();
        assert_eq!(written, format!("{HEAD}{body}"), "{change:?}");
        let (read_back, _) = read(&written);
        let gone =
            |from: &[Record<'static>], less: &[Record<'static>], more: &[Record<'static>]| {
                let less = ids(less);
                let mut out: Vec<Record<'static>> = from
                    .iter()
                    .filter(|record| !less.contains(&identity(record)))
                    .cloned()
                    .collect();
                out.extend(more.iter().cloned());
                ids(&out)
            };
        assert_eq!(
            ids(&read_back.records),
            gone(&file.records, &change.removed, &change.added),
            "{written}"
        );
        assert_eq!(
            ids(&read_back.off),
            gone(&file.off, &change.off_removed, &change.off_added),
            "{written}"
        );
    }
    // An `;off` line that no entry holds does not map.
    assert_eq!(
        applied(
            &text,
            Change {
                off_removed: vec![record("old 61 IN A 192.0.2.9")],
                ..Change::default()
            }
        ),
        Err(Rewrite::Canonical)
    );
}

/// Rule 9 in place. A record turned off that is the record of the list as written, on one line
/// with no parenthesis, takes the mark at the start of its line and keeps its comment and its
/// lifetime from `$TTL`. One that took its owner from the line above gets it after the mark,
/// and the line below it gets its owner written. A record turned on loses the mark and keeps
/// its comment. A record turned on in another case or with another lifetime, and an entry in
/// parentheses, are written as a line of their own, which keeps the comment of the line that
/// went, as the replay keeps the notes of the record (rule 11). Review found every line
/// rewritten, so its comment went. Break: carry no notes in `Document::carried`.
#[test]
fn a_record_turned_off_or_on_keeps_its_line() {
    let text = format!(
        "{HEAD}www IN A 192.0.2.1 ; the printer\n  IN AAAA 2001:db8::1 ; its v6\n\
             ;off old IN A 192.0.2.9 ; the old one\nmail IN A ( 192.0.2.25 ) ; paren\n"
    );
    let www = record("www IN A 192.0.2.1");
    let aaaa = record("www IN AAAA 2001:db8::1");
    let old = record("old IN A 192.0.2.9");
    let mail = record("mail IN A 192.0.2.25");
    let longer = record("OLD 61 IN A 192.0.2.9");
    let cases = [
        (
            Change {
                removed: vec![www.clone()],
                off_added: vec![www],
                ..Change::default()
            },
            ";off www IN A 192.0.2.1 ; the printer\nwww  IN AAAA 2001:db8::1 ; its v6\n\
                 ;off old IN A 192.0.2.9 ; the old one\nmail IN A ( 192.0.2.25 ) ; paren\n",
        ),
        (
            Change {
                removed: vec![aaaa.clone()],
                off_added: vec![aaaa],
                ..Change::default()
            },
            "www IN A 192.0.2.1 ; the printer\n;off www  IN AAAA 2001:db8::1 ; its v6\n\
                 ;off old IN A 192.0.2.9 ; the old one\nmail IN A ( 192.0.2.25 ) ; paren\n",
        ),
        (
            Change {
                added: vec![old.clone()],
                off_removed: vec![old.clone()],
                ..Change::default()
            },
            "www IN A 192.0.2.1 ; the printer\n  IN AAAA 2001:db8::1 ; its v6\n\
                 old IN A 192.0.2.9 ; the old one\nmail IN A ( 192.0.2.25 ) ; paren\n",
        ),
        (
            Change {
                added: vec![longer],
                off_removed: vec![old],
                ..Change::default()
            },
            "www IN A 192.0.2.1 ; the printer\n  IN AAAA 2001:db8::1 ; its v6\n\
                 OLD 61 IN A 192.0.2.9 ; the old one\nmail IN A ( 192.0.2.25 ) ; paren\n",
        ),
        (
            Change {
                removed: vec![mail.clone()],
                off_added: vec![mail],
                ..Change::default()
            },
            "www IN A 192.0.2.1 ; the printer\n  IN AAAA 2001:db8::1 ; its v6\n\
                 ;off old IN A 192.0.2.9 ; the old one\n;off mail 300 IN A 192.0.2.25 ; paren\n",
        ),
    ];
    let ids = |records: &[Record<'static>]| {
        let mut ids: Vec<Identity> = records.iter().map(identity).collect();
        ids.sort();
        ids
    };
    for (change, body) in cases {
        let written = applied(&text, change.clone()).unwrap();
        assert_eq!(written, format!("{HEAD}{body}"), "{change:?}");
        let (before, _) = read(&text);
        let (after, _) = read(&written);
        let moved =
            |from: &[Record<'static>], less: &[Record<'static>], more: &[Record<'static>]| {
                let less = ids(less);
                let mut out: Vec<Record<'static>> = from
                    .iter()
                    .filter(|record| !less.contains(&identity(record)))
                    .cloned()
                    .collect();
                out.extend(more.iter().cloned());
                ids(&out)
            };
        assert_eq!(
            ids(&after.records),
            moved(&before.records, &change.removed, &change.added)
        );
        assert_eq!(
            ids(&after.off),
            moved(&before.off, &change.off_removed, &change.off_added)
        );
    }
    // A mark after blanks goes with the blanks, or the line would take the owner above it.
    let indented = format!("{HEAD}www IN A 192.0.2.1\n  ;off old IN A 192.0.2.9 ; kept\n");
    let old = record("old IN A 192.0.2.9");
    let change = Change {
        added: vec![old.clone()],
        off_removed: vec![old],
        ..Change::default()
    };
    assert_eq!(
        applied(&indented, change),
        Ok(format!(
            "{HEAD}www IN A 192.0.2.1\nold IN A 192.0.2.9 ; kept\n"
        ))
    );
}

/// A removed record loses the lines of its entry, its comment on the same line included. A
/// comment and a blank line of their own stay, and every other byte stays as it was.
#[test]
fn a_removed_record_leaves_the_rest_of_the_file() {
    let text = format!(
        "{HEAD}\n; the printer, on the second floor\nprinter IN A ( 192.0.2.11 ) ; old\n\
             www IN A 192.0.2.80\n"
    );
    let expected = format!("{HEAD}\n; the printer, on the second floor\nwww IN A 192.0.2.80\n");
    let change = removing(&["printer IN A 192.0.2.11"]);
    assert_eq!(applied(&text, change), Ok(expected));
}

/// Removing the first record of a name whose next entry starts with a space gives that entry
/// the owner, relative to the origin in force there. The entry after it then takes the owner
/// from it, and keeps its line. Removing both gives the third the owner.
#[test]
fn a_removed_owner_line_moves_its_owner_down() {
    let text = format!(
        "{HEAD}$ORIGIN lab.home.arpa.\nwww IN A 192.0.2.1\n IN AAAA 2001:db8::1\n\t\tIN TXT \"x\"\n"
    );
    let a = "www.lab IN A 192.0.2.1";
    let aaaa = "www.lab IN AAAA 2001:db8::1";
    let one = format!("{HEAD}$ORIGIN lab.home.arpa.\nwww IN AAAA 2001:db8::1\n\t\tIN TXT \"x\"\n");
    assert_eq!(applied(&text, removing(&[a])), Ok(one));
    let two = format!("{HEAD}$ORIGIN lab.home.arpa.\nwww\t\tIN TXT \"x\"\n");
    assert_eq!(applied(&text, removing(&[a, aaaa])), Ok(two));
    // The middle one taken out leaves the owner of the third where it was.
    let middle = format!("{HEAD}$ORIGIN lab.home.arpa.\nwww IN A 192.0.2.1\n\t\tIN TXT \"x\"\n");
    assert_eq!(applied(&text, removing(&[aaaa])), Ok(middle));
}

/// An added record goes after the last entry of its owner and type, else after the last entry
/// of its owner, else at the end of the text, on a line end of its own. Its owner is relative
/// to the origin in force there, or absolute where it is not below it. A type outside the text
/// list goes in the generic form. An entry after it that took its owner in another case gets
/// that owner written out.
#[test]
fn an_added_record_lands_beside_its_owner() {
    let text = format!(
        "{HEAD}WWW IN A 192.0.2.1\n IN AAAA 2001:db8::1\nmail IN MX 10 www\n\
             $ORIGIN lab.home.arpa.\nnas IN A 192.0.2.5\nprinter.home.arpa. IN A 192.0.2.11"
    );
    let change = adding(&[
        "www IN A 192.0.2.2",
        "mail IN TXT \"post\"",
        "nas.lab IN TYPE65280 \\# 2 ABCD",
        "printer IN AAAA 2001:db8::11",
        "new IN A 192.0.2.99",
    ]);
    let expected = format!(
        "{HEAD}WWW IN A 192.0.2.1\nwww 300 IN A 192.0.2.2\nWWW IN AAAA 2001:db8::1\n\
             mail IN MX 10 www\nmail 300 IN TXT \"post\"\n$ORIGIN lab.home.arpa.\n\
             nas IN A 192.0.2.5\nnas 300 IN TYPE65280 \\# 2 ABCD\n\
             printer.home.arpa. IN A 192.0.2.11\nprinter.home.arpa. 300 IN AAAA 2001:db8::11\n\
             new.home.arpa. 300 IN A 192.0.2.99\n"
    );
    assert_eq!(applied(&text, change), Ok(expected));
}

/// A change that does not map onto the text gives the canonical fallback: a removed record
/// that no entry holds, and any change to a zone that `$INCLUDE` splits.
#[test]
fn a_change_that_does_not_map_falls_back_to_the_export() {
    let text = format!("{HEAD}www IN A 192.0.2.1\n");
    let change = removing(&["www IN A 192.0.2.2"]);
    assert_eq!(applied(&text, change), Err(Rewrite::Canonical));
    let mut files =
        Files::one("$TTL 300\n@ IN SOA ns admin 1 3600 600 604800 300\n$INCLUDE a.zone\n");
    files.insert("a.zone", "@ IN NS ns\n");
    let (_, document) = read_document(&files, &apex()).unwrap();
    let change = adding(&["www IN A 192.0.2.1"]);
    assert_eq!(document.apply(&change), Err(Rewrite::Canonical));
}

/// The records of `text` as `Change` counts them, sorted.
fn identities(text: &str) -> Vec<Identity> {
    let (file, _) = read(text);
    let mut all: Vec<Identity> = file.records.iter().map(identity).collect();
    all.sort();
    all
}

/// The changes that the property runs on the records of `file`: the removal of each record, an
/// add at its owner, and both at once; a new lifetime of each set; and a new serial.
fn changes_of(file: &File) -> Vec<Change> {
    let mut changes = Vec::new();
    for record in &file.records {
        let mut add = self::record("x 60 IN TXT \"added\"");
        add.name = record.name.clone();
        let one = |removed: bool, added: bool| Change {
            removed: removed.then(|| record.clone()).into_iter().collect(),
            added: added.then(|| add.clone()).into_iter().collect(),
            ..Change::default()
        };
        changes.extend([one(true, false), one(false, true), one(true, true)]);
    }
    // Each set by its owner as written and its type, in the order of the file.
    let mut sets: Vec<Vec<&Record<'static>>> = Vec::new();
    for record in &file.records {
        let same = |set: &&mut Vec<&Record<'static>>| {
            set.first().is_some_and(|first| {
                first.name.eq_exact(&record.name) && first.record_type() == record.record_type()
            })
        };
        match sets.iter_mut().find(same) {
            Some(set) => set.push(record),
            None => sets.push(vec![record]),
        }
    }
    let retimed = |record: &Record<'static>| {
        let mut again = record.clone();
        again.ttl = Ttl::new(77).unwrap();
        again
    };
    for set in sets {
        changes.push(Change {
            removed: set.iter().map(|record| (*record).clone()).collect(),
            added: set.iter().map(|record| retimed(record)).collect(),
            ..Change::default()
        });
    }
    for record in &file.records {
        if let RData::Soa(soa) = &record.rdata {
            let mut again = record.clone();
            again.rdata = RData::Soa(Soa {
                serial: soa.serial.plus(1),
                ..soa.clone()
            });
            changes.push(Change {
                removed: vec![record.clone()],
                added: vec![again],
                ..Change::default()
            });
        }
    }
    // Rule 9: each record but the SOA turned off, each record turned off turned on or
    // deleted, and a record added off at each owner.
    for record in &file.records {
        if record.record_type() == dns_proto::RecordType::SOA {
            continue;
        }
        let mut add = self::record("x 60 IN TXT \"added off\"");
        add.name = record.name.clone();
        changes.push(Change {
            removed: vec![record.clone()],
            off_added: vec![record.clone()],
            ..Change::default()
        });
        changes.push(Change {
            off_added: vec![add],
            ..Change::default()
        });
    }
    for record in &file.off {
        changes.push(Change {
            added: vec![record.clone()],
            off_removed: vec![record.clone()],
            ..Change::default()
        });
        changes.push(Change {
            off_removed: vec![record.clone()],
            ..Change::default()
        });
    }
    changes
}

/// The texts of the property: some by hand, and layouts of the generator with `$TTL` and
/// without it, where the SOA states the first lifetime.
fn rewrite_texts() -> Vec<String> {
    // A SOA in the generic form, which has no serial word.
    let soa = record("@ IN SOA ns admin 7 3600 600 604800 300");
    let mut wire = Vec::new();
    soa.rdata.write(&mut wire);
    let hex: String = wire.iter().map(|byte| format!("{byte:02X}")).collect();
    let generic = format!(
        "$TTL 300\n@ IN SOA \\# {} {hex}\n IN NS ns\nwww IN A 192.0.2.1\n",
        wire.len()
    );
    let mut texts = vec![
        generic,
        format!(
            "{HEAD}www IN A 192.0.2.1\n IN AAAA 2001:db8::1\n\n; c\n IN TXT \"x\"\nns IN A 192.0.2.53"
        ),
        format!(
            "{HEAD}$ORIGIN lab.home.arpa.\n@ IN A 192.0.2.1\n IN ANAME lb.example.net.\n\
                 nas 60 IN A 192.0.2.5\n IN A 192.0.2.6\n$ORIGIN home.arpa.\nx IN TXT \"y\"\n"
        ),
        String::from(
            "@ 300 IN SOA ns admin ( 1\n 3600 600 604800 300 )\n IN NS ns\n IN MX 10 mail\n\
                 mail 60 IN A 192.0.2.25\n IN AAAA 2001:db8::25\nnas IN A 192.0.2.5\n\
                 $TTL 30\nlate IN A 192.0.2.30\n",
        ),
        // `$TTL` after a lifetime that a record stated.
        String::from(
            "@ 300 IN SOA ns admin ( 1\n 3600 600 604800 300 )\n$TTL 1h\n IN NS ns\n\
                 IN MX 10 mail\nmail IN A 192.0.2.25\n",
        ),
        // No `$TTL`, and every record states its lifetime.
        String::from(
            "@ 300 IN SOA ns admin 1 3600 600 604800 300\n 300 IN NS ns\nwww 60 IN A 192.0.2.1\n",
        ),
        // No `$TTL`, and records that take the lifetime stated above them.
        String::from(
            "@ 300 IN SOA ns admin 1 3600 600 604800 300\n IN NS ns\nwww 60 IN A 192.0.2.1\n\
                 \x20IN AAAA 2001:db8::1\nmail IN A 192.0.2.25\n",
        ),
        // Records turned off between the records of an owner, after the last one, and at the
        // end of the text.
        format!(
            "{HEAD}www IN A 192.0.2.1\n;off www IN A 192.0.2.9\nwww IN AAAA 2001:db8::1\n\
                 \x20IN TXT \"t\"\n;off old 60 IN TXT \"a ; b\"\nmail IN A 192.0.2.25\n\
                 ;off mail IN MX 10 mail\n"
        ),
        // No `$TTL`, and `;off` lines that take the lifetime stated above them, which a change
        // above them must write out (rule 7).
        String::from(
            "@ 300 IN SOA ns admin 1 3600 600 604800 300\n IN NS ns\nwww 60 IN A 192.0.2.1\n\
                 ;off www IN AAAA 2001:db8::9\nmail 30 IN A 192.0.2.25\n;off mail IN TXT \"off\"\n\
                 nas IN A 192.0.2.5\n",
        ),
        // Words that end in an escaped blank before a comment and before the line end, which
        // a mark of rule 9 must not take away.
        format!("{HEAD}www IN TXT x\\ \nnas IN TXT a\\\t ; c\n"),
    ];
    for seed in 0..60 {
        let text = layout(seed);
        let without = text
            .replacen("$TTL 300", "", 1)
            .replacen("@ IN SOA", "@ 300 IN SOA", 1)
            .replacen("@ IN NS ns", "@ 300 IN NS ns", 1);
        texts.extend([text, without]);
    }
    texts
}

/// For each text and each change of [`changes_of`], the text that `apply` gives reads back as
/// the changed zone: the records of the text, less the removed, with the added, and the same
/// for the records turned off. The ANAMEs stay. The fuzz target `zone_rewrite` is to hold the
/// same rule.
#[test]
fn the_applied_text_reads_back_as_the_changed_zone() {
    for text in &rewrite_texts() {
        let (file, document) = read(text);
        for change in changes_of(&file) {
            let result = document.apply(&change).unwrap();
            let mut expected = identities(text);
            for gone in &change.removed {
                let at = expected
                    .iter()
                    .position(|one| *one == identity(gone))
                    .unwrap();
                expected.remove(at);
            }
            expected.extend(change.added.iter().map(identity));
            expected.sort();
            assert_eq!(
                identities(&result),
                expected,
                "{text:?}\n{change:?}\n{result}"
            );
            assert_eq!(read(&result).0.anames, file.anames, "{result}");
            let ids = |records: &[Record<'static>]| {
                let mut ids: Vec<Identity> = records.iter().map(identity).collect();
                ids.sort();
                ids
            };
            let mut off = ids(&file.off);
            for gone in &change.off_removed {
                let at = off.iter().position(|one| *one == identity(gone)).unwrap();
                off.remove(at);
            }
            off.extend(change.off_added.iter().map(identity));
            off.sort();
            assert_eq!(ids(&read(&result).0.off), off, "{change:?}\n{result}");
            keeps_the_rest(&document, &change, &result);
            // A record turned off in place: the text before its entry is as it was, so its
            // `;off` line starts where its entry started.
            let plan = document.plan(&change).unwrap();
            for (at, entry) in document.entries.iter().enumerate() {
                if plan.marked[at] && change.removed.len() == 1 {
                    assert!(
                        result[entry.span.start..].starts_with(MARK),
                        "{change:?}\n{result}"
                    );
                }
            }
        }
    }
}

/// `text` with a `;refreshed=` mark on the last line of each entry of a served record but the
/// SOA, right after the `;` of its comment or at the end of the line, and the times of the
/// marks in the order of the text. Each time is another one, so a mark that names the wrong
/// record shows.
fn marked(text: &str) -> (String, Vec<u64>) {
    let (_, document) = read(text);
    let mut edits = Vec::new();
    let mut times = Vec::new();
    for entry in &document.entries {
        let Held::Record(record) = &entry.held else {
            continue;
        };
        if record.record_type() == dns_proto::RecordType::SOA {
            continue;
        }
        let time = 1 + 86_399 * 1_000 * u64::try_from(times.len()).unwrap();
        let mark = crate::civil::moment_text(time);
        times.push(time);
        match &entry.words.comment {
            Some(comment) => edits.push((comment.span.start + 1, format!("refreshed={mark} "))),
            None => {
                let line = &text[entry.span.clone()];
                let end = entry.span.start + line.trim_end_matches(['\r', '\n']).len();
                edits.push((end, format!(" ;refreshed={mark}")));
            }
        }
    }
    let mut out = text.to_owned();
    for (at, mark) in edits.into_iter().rev() {
        out.insert_str(at, &mark);
    }
    (out, times)
}

/// A mark changes no record. Each text of the property, with a mark on every record that can
/// hold one, reads as the text without the marks: the same records, ANAMEs and records turned
/// off, with each mark the time of its own record. A change of nothing gives it back byte for
/// byte, and every change of [`changes_of`] gives a text that reads, with the records and the
/// records turned off that the same change gives the text without the marks.
#[test]
fn a_mark_changes_no_record() {
    for text in &rewrite_texts() {
        let (with, times) = marked(text);
        let (plain, plain_document) = read(text);
        let (file, document) = read(&with);
        assert_eq!(file.records, plain.records, "{with:?}");
        assert_eq!(file.anames, plain.anames, "{with:?}");
        assert_eq!(file.off, plain.off, "{with:?}");
        let served: Vec<usize> = (0..file.records.len())
            .filter(|&at| file.records[at].record_type() != dns_proto::RecordType::SOA)
            .collect();
        let expected: Vec<(usize, crate::Refreshed)> = served
            .into_iter()
            .zip(&times)
            .map(|(at, &time)| (at, crate::Refreshed::new(time).unwrap()))
            .collect();
        assert_eq!(file.refreshed, expected, "{with:?}");
        assert_eq!(
            document.apply(&Change::default()).as_deref(),
            Ok(with.as_str())
        );
        for change in changes_of(&plain) {
            let result = document.apply(&change).unwrap();
            let plain_result = plain_document.apply(&change).unwrap();
            assert_eq!(
                identities(&result),
                identities(&plain_result),
                "{change:?}\n{result}"
            );
            let (after, _) = read(&result);
            let (plain_after, _) = read(&plain_result);
            assert_eq!(after.off, plain_after.off, "{change:?}\n{result}");
        }
    }
}

/// Hold that `result`, which `apply` gave for `change`, keeps the rest of the text: every byte
/// between entries, and every entry that the plan does not name, in their order. An entry that
/// rule 2 or rule 7 can write into keeps its text from the word after its owner. Where the
/// change names no entry to remove and no record to add, as a new serial or lifetime, the
/// text keeps its number of lines.
fn keeps_the_rest(document: &Document, change: &Change, result: &str) {
    let plan = document.plan(change).unwrap();
    let text = document.text.as_str();
    let mut pieces: Vec<&str> = Vec::new();
    let mut cursor = 0;
    for (at, entry) in document.entries.iter().enumerate() {
        pieces.push(text.get(cursor..entry.span.start).unwrap());
        cursor = entry.span.end;
        let named = plan.gone.get(at).copied().unwrap_or(false)
            || plan.marked.get(at).copied().unwrap_or(false)
            || plan.unmarked.get(at).copied().unwrap_or(false)
            || plan.retimed.contains_key(&at)
            || plan.serials.contains_key(&at)
            || plan.marks.contains_key(&at);
        if named {
            continue;
        }
        let whole = entry.owner_written && entry.words.lifetime != Lifetime::Last;
        let from = if whole {
            entry.span.start
        } else {
            entry.words.after_owner
        };
        pieces.push(text.get(from..entry.span.end).unwrap());
    }
    pieces.push(text.get(cursor..).unwrap());
    let mut at = 0;
    for piece in pieces {
        let found = result.get(at..).and_then(|rest| rest.find(piece));
        let found = found.unwrap_or_else(|| panic!("{piece:?} is not in order in {result:?}"));
        at += found + piece.len();
    }
    let in_place =
        plan.gone.iter().all(|gone| !gone) && plan.added.is_empty() && plan.off.is_empty();
    if in_place {
        let lines = |text: &str| text.matches('\n').count();
        assert_eq!(lines(result), lines(text), "{result:?}");
    }
}

/// A removal that leaves an `;off` line right above an entry that took its owner writes the
/// owner into that entry (rule 8), so the text still reads. An entry that the removal leaves
/// below a record keeps taking its owner.
#[test]
fn a_removal_below_an_off_line_writes_the_owner_of_the_next_entry() {
    let text = format!(
        "{HEAD}www IN A 192.0.2.1\n;off www IN A 192.0.2.9\nwww IN AAAA 2001:db8::1\n\
             \x20IN TXT \"t\"\n IN MX 10 mail\n"
    );
    let (file, document) = read(&text);
    assert_eq!(file.off.len(), 1);
    let result = document.apply(&removing(&["www IN AAAA 2001:db8::1"]));
    let expected = format!(
        "{HEAD}www IN A 192.0.2.1\n;off www IN A 192.0.2.9\nwww IN TXT \"t\"\n IN MX 10 mail\n"
    );
    assert_eq!(result, Ok(expected.clone()));
    assert_eq!(read(&expected).0.off, file.off);
}

/// Without `$TTL`, an `;off` line that takes the lifetime stated above it gets that lifetime
/// written out where a removal above it leaves another stated (rule 7), and it passes no
/// lifetime on to the line below. Review found its lifetime moved by a checkpoint.
#[test]
fn an_off_line_keeps_its_inherited_lifetime() {
    let text = "@ 300 IN SOA ns admin 1 3600 600 604800 300\n IN NS ns\n\
                    www 60 IN A 192.0.2.1\n;off www IN AAAA 2001:db8::9\nmail IN A 192.0.2.25\n";
    let (file, document) = read(text);
    let result = document.apply(&removing(&["www 60 IN A 192.0.2.1"]));
    let expected = "@ 300 IN SOA ns admin 1 3600 600 604800 300\n IN NS ns\n\
                        ;off www 60 IN AAAA 2001:db8::9\nmail 60 IN A 192.0.2.25\n";
    assert_eq!(result.as_deref(), Ok(expected));
    assert_eq!(read(expected).0.off, file.off);
}

/// An ANAME written twice at one owner is two entries, and both lines stay where a change
/// takes out the record above them. The first then names the owner, and the second still takes
/// it. `Change` carries no ANAME, so no change removes one.
#[test]
fn an_aname_written_twice_is_two_entries() {
    let text =
        format!("{HEAD}www IN TXT \"t\"\n IN ANAME lb.example.net.\n IN ANAME lb.example.net.\n");
    let (file, document) = read(&text);
    let anames = spans(&document)
        .into_iter()
        .filter(|(_, _, held)| held == "ANAME");
    assert_eq!(anames.count(), 2);
    let result = document.apply(&removing(&["www IN TXT \"t\""]));
    let expected = format!("{HEAD}www IN ANAME lb.example.net.\n IN ANAME lb.example.net.\n");
    assert_eq!(result, Ok(expected.clone()));
    assert_eq!(read(&expected).0.anames, file.anames);
}

/// A text whose last byte is a backslash that escapes nothing reads as it always did, and a
/// change to it gives the canonical fallback: a line end written after the backslash would join
/// the next line to its word. Two backslashes at the end are one escaped backslash, and an add
/// after them reads back.
#[test]
fn a_backslash_at_the_end_of_the_text_falls_back_to_the_export() {
    let text = format!("{HEAD}x IN TXT a\\");
    let (file, document) = read(&text);
    assert_eq!(file.records.len(), 3);
    let change = adding(&["y IN A 192.0.2.1"]);
    assert_eq!(document.apply(&change), Err(Rewrite::Canonical));
    let text = format!("{HEAD}x IN TXT a\\\\");
    let added = applied(&text, change).unwrap();
    assert_eq!(
        identities(&added).len(),
        identities(&text).len() + 1,
        "{added}"
    );
}

/// An added line ends as the lines of the text end: CRLF where the first line ends so, the line
/// end that goes before a line added after a last line with none included.
#[test]
fn an_added_line_takes_the_line_end_of_the_text() {
    let text =
        "$TTL 300\r\n@ IN SOA ns admin 1 3600 600 604800 300\r\n IN NS ns\r\nwww IN A 192.0.2.1";
    let change = adding(&["@ IN TXT \"t\"", "www IN A 192.0.2.2"]);
    let result = applied(text, change).unwrap();
    let bare = result
        .char_indices()
        .filter(|(at, letter)| *letter == '\n' && !result[..*at].ends_with('\r'));
    assert_eq!(bare.count(), 0, "{result:?}");
    assert_eq!(result.matches("\r\n").count(), 6, "{result:?}");
    assert_eq!(identities(&result).len(), identities(text).len() + 2);
}

/// A new serial changes the serial word in place, inside its parentheses, and every other byte
/// stays. A SOA with another refresh as well is a new SOA: its entry goes, and a line comes in
/// its place, which the NS below still takes its owner from. So is a SOA with a server name in
/// another case.
#[test]
fn a_new_serial_changes_its_word_in_place() {
    let text = "$TTL 300\n@ IN SOA ns admin ( 2024010101 ; serial\n 3600 600 604800 300 )\n\
                    \x20 IN NS ns\n";
    let before = record("@ IN SOA ns admin 2024010101 3600 600 604800 300");
    let after = record("@ IN SOA ns admin 2024010102 3600 600 604800 300");
    let change = Change {
        removed: vec![before.clone()],
        added: vec![after],
        ..Change::default()
    };
    let expected = "$TTL 300\n@ IN SOA ns admin ( 2024010102 ; serial\n 3600 600 604800 300 )\n\
                        \x20 IN NS ns\n";
    assert_eq!(applied(text, change), Ok(String::from(expected)));
    let other = record("@ IN SOA ns admin 2024010102 7200 600 604800 300");
    let change = Change {
        removed: vec![before],
        added: vec![other],
        ..Change::default()
    };
    let expected = "$TTL 300\n@ 300 IN SOA ns.home.arpa. admin.home.arpa. 2024010102 7200 600 \
                        604800 300\n  IN NS ns\n";
    assert_eq!(applied(text, change), Ok(String::from(expected)));
    // A server name in another case beside the new serial is a new SOA too, so the case comes
    // through.
    let cased = record("@ IN SOA NS admin 2024010102 3600 600 604800 300");
    let change = Change {
        removed: vec![record("@ IN SOA ns admin 2024010101 3600 600 604800 300")],
        added: vec![cased.clone()],
        ..Change::default()
    };
    let result = applied(text, change).unwrap();
    assert!(
        result.contains("IN SOA NS.home.arpa. admin.home.arpa. 2024010102"),
        "{result}"
    );
    assert!(identities(&result).contains(&identity(&cased)), "{result}");
}

/// A new lifetime of a set changes the lifetime word of each entry of the set in place. An
/// entry that took its lifetime from `$TTL` gets one written after its owner, and an entry that
/// took its owner as well gets one before its class. The other sets stay.
#[test]
fn a_new_lifetime_of_a_set_changes_each_entry() {
    let text = format!(
        "{HEAD}www 60 IN A 192.0.2.1\n IN A 192.0.2.2\nmail IN A 192.0.2.25\nwww IN AAAA 2001:db8::1\n"
    );
    let set = ["www 60 IN A 192.0.2.1", "www IN A 192.0.2.2"];
    let mail = "mail IN A 192.0.2.25";
    let retimed = |lines: &[&str]| {
        let removed: Vec<Record<'static>> = lines.iter().map(|line| record(line)).collect();
        let added = removed
            .iter()
            .map(|one| Record {
                ttl: Ttl::new(120).unwrap(),
                ..one.clone()
            })
            .collect();
        Change {
            removed,
            added,
            ..Change::default()
        }
    };
    let expected = format!(
        "{HEAD}www 120 IN A 192.0.2.1\n 120 IN A 192.0.2.2\nmail IN A 192.0.2.25\n\
             www IN AAAA 2001:db8::1\n"
    );
    assert_eq!(applied(&text, retimed(&set)), Ok(expected));
    let expected = format!(
        "{HEAD}www 60 IN A 192.0.2.1\n IN A 192.0.2.2\nmail 120 IN A 192.0.2.25\n\
             www IN AAAA 2001:db8::1\n"
    );
    assert_eq!(applied(&text, retimed(&[mail])), Ok(expected));
}

/// In a file with no `$TTL`, an entry that took the last lifetime stated above it keeps its
/// lifetime: the change above it writes the lifetime out on it, and stops at the next entry
/// that states one. That holds for a removal, an add and a new lifetime above it.
#[test]
fn an_inherited_lifetime_is_written_out_before_it_moves() {
    let text = "@ 300 IN SOA ns admin 1 3600 600 604800 300\n IN NS ns\nwww 60 IN A 192.0.2.1\n\
                    \x20IN AAAA 2001:db8::1\nmail IN A 192.0.2.25\nnas 30 IN A 192.0.2.5\n IN TXT \"n\"\n";
    let tail = "mail IN A 192.0.2.25\nnas 30 IN A 192.0.2.5\n IN TXT \"n\"\n";
    let head = "@ 300 IN SOA ns admin 1 3600 600 604800 300\n IN NS ns\n";
    let a = record("www 60 IN A 192.0.2.1");

    let removed = Change {
        removed: vec![a.clone()],
        added: Vec::new(),
        ..Change::default()
    };
    let expected = format!("{head}www 60 IN AAAA 2001:db8::1\n{tail}");
    assert_eq!(applied(text, removed), Ok(expected));

    let added = adding(&["www IN A 192.0.2.9"]);
    let expected = format!(
        "{head}www 60 IN A 192.0.2.1\nwww 300 IN A 192.0.2.9\n 60 IN AAAA 2001:db8::1\n{tail}"
    );
    assert_eq!(applied(text, added), Ok(expected));

    let retimed = Change {
        removed: vec![a.clone()],
        added: vec![Record {
            ttl: Ttl::new(90).unwrap(),
            ..a
        }],
        ..Change::default()
    };
    let expected = format!("{head}www 90 IN A 192.0.2.1\n 60 IN AAAA 2001:db8::1\n{tail}");
    assert_eq!(applied(text, retimed), Ok(expected));
}

/// The seeds of the `zone_rewrite` fuzz target: each text of the property, a text that ends in
/// a backslash that escapes nothing, and texts with a backslash right before a CRLF line end,
/// one before a mark and one at the end, and then the steps of a change after a NUL byte, three
/// bytes to a step. Here a removal, an add with a lifetime of 60, a new lifetime of a set, a
/// new serial, a record turned off and then on, a record added off, a record turned off and
/// deleted while off, and two replays with a flag rewritten. Then the seeds of the steps of
/// time, whose change part starts with the byte 0xA2, four bytes to a step, and the seeds of
/// the steps of notes, whose change part starts with the byte 0xB1. Written with
/// `TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p zone seeds`, and held to that writer here.
#[test]
fn seeds_for_the_zone_rewrite_target() {
    let steps = [
        0u8, 3, 0, 1, 2, 60, 2, 4, 76, 3, 0, 1, 4, 1, 0, 5, 0, 0, 6, 2, 30, 4, 5, 0, 7, 0, 0, 8, 1,
        1, 8, 2, 2,
    ];
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fuzz/seeds/zone_rewrite");
    // The hand texts, with marks and without, and every tenth layout of the generator with
    // and without `$TTL`.
    let texts = rewrite_texts();
    let (hand, layouts) = texts.split_at(texts.len() - 120);
    let escape = format!("{HEAD}x IN TXT a\\");
    // A backslash before a CRLF line end beside a comment that holds one, and a word that ends
    // in an escaped CR at the very end, after which an add puts a line.
    let crlf =
        format!("{HEAD}x IN TXT a\\\r\nwww IN A 192.0.2.1 ; c\\\r\nmore IN TXT ( b\\\r\n c )\r\n");
    let crlf_end = format!("{HEAD}www IN A 192.0.2.1\nx IN TXT a\\\r");
    let with_marks: Vec<String> = hand.iter().map(|text| marked(text).0).collect();
    let chosen = hand
        .iter()
        .enumerate()
        .map(|(at, text)| (format!("text-{at}"), text))
        .chain(
            with_marks
                .iter()
                .enumerate()
                .map(|(at, text)| (format!("marked-{at}"), text)),
        )
        .chain([
            (String::from("escape"), &escape),
            (String::from("escaped-crlf"), &crlf),
            (String::from("escaped-cr-end"), &crlf_end),
        ])
        .chain(
            layouts
                .iter()
                .enumerate()
                .step_by(10)
                .map(|(at, text)| (format!("layout-{at}"), text)),
        );
    // The steps of time: after the byte 0xA2, four bytes to a step, and a step of time where
    // the first byte has its high bit set. Here a set, a new lifetime of a set, a clear, a set
    // at the last moment of a mark, a set past it, a record turned off and on, a record added,
    // and a set on it. They go on the hand texts, with marks and without.
    let timed = [
        0xA2u8, 0x80, 3, 0x12, 0x34, 0x02, 2, 76, 0, 0xC0, 3, 0, 0, 0x80, 1, 0xFF, 0xFE, 0x80, 4,
        0xFF, 0xFF, 0x04, 2, 0, 0, 0x05, 0, 0, 0, 0x01, 5, 60, 0, 0x80, 5, 1, 2, 0x80, 0, 7, 7,
    ];
    // A word that ends in an escaped CR before a mark, which a clear takes away.
    let crlf_mark =
        format!("{HEAD}www IN A 192.0.2.1\nx IN TXT a\\\r ;refreshed=2020-01-01T00:00:00Z\n");
    // And the text that the target found refused: a comment with no mark and a later word of a
    // mark, which takes no mark.
    let later = format!(
        "{HEAD}www IN A 192.0.2.1 ;refresh AAAA 2001:db8::25 ;refreshed=1979-03-19T23:10:01Z\n\
             nas IN A 192.0.2.5 ;refreshed=1980-12-13T22:53:21Z\n"
    );
    // Such words beside clean records, which take their marks: in a comment that a CR cuts,
    // inside quoted text, which is no comment, and inside a word of a comment, which takes a
    // mark.
    let beside = [
        (
            "times-later-inside-a-word",
            format!(
                "{HEAD}www IN A 192.0.2.1 ; see;refreshed=x\n\
                     nas IN A 192.0.2.5 ;a;refreshed=y\nmail IN A 192.0.2.25\n"
            ),
        ),
        (
            "times-later-beside-cr",
            format!(
                "{HEAD}nas IN A 192.0.2.5 ; a\r;refreshed=x\nwww IN A 192.0.2.1\n\
                     mail IN A 192.0.2.25 ;\r;refreshed=x\n"
            ),
        ),
        (
            "times-later-quoted",
            format!(
                "{HEAD}nas IN TXT \"a ;refreshed=x\" \"a;b;refreshed=x\"\n\
                     www IN A 192.0.2.1 ; note\nmail IN A 192.0.2.25\n"
            ),
        ),
    ];
    let timed_texts: Vec<(String, &String)> = hand
        .iter()
        .enumerate()
        .map(|(at, text)| (format!("times-text-{at}"), text))
        .chain(
            with_marks
                .iter()
                .enumerate()
                .map(|(at, text)| (format!("times-marked-{at}"), text)),
        )
        .chain([
            (String::from("times-later-mark"), &later),
            (String::from("times-escaped-cr-mark"), &crlf_mark),
        ])
        .chain(
            beside
                .iter()
                .map(|(label, text)| (String::from(*label), text)),
        )
        .collect();
    // The steps of notes: after the byte
    // 0xB1 and the byte of `record_expiry`, four bytes to a step, and a step of notes where
    // the first byte is 0x40 to 0x7F. Here a hard comment and an expiry time set, a comment of
    // the step, a time set, an expiry time moved, a record turned off, a clear of both, a
    // record removed, and a comment that reads as a mark after one. They go on the hand texts,
    // with the key and without it, and on a text with `;expires=` marks and comments.
    let noting = |on: u8| {
        [
            0xB1, on, 0x40, 3, 0x0A, 1, 0x40, 4, 0x03, 0, 0x80, 3, 0x12, 0x34, 0x40, 3, 0x08, 0x77,
            0x04, 2, 0, 0, 0x40, 2, 0x05, 0, 0x00, 6, 0, 0, 0x40, 1, 0x02, 3,
        ]
    };
    let (with_key, without_key) = (noting(1), noting(0));
    let expiring = format!(
        "{HEAD}www IN A 192.0.2.1 ;expires=2026-12-01T00:00:00Z the web\n\
             nas IN A 192.0.2.5 ;refreshed=2026-10-21T12:00:00Z ;expires=2026-12-01T00:00:00Z\n\
             ;off old IN A 192.0.2.9 ;expires=2026-12-01T00:00:00Z gone\nmail IN A ( 192.0.2.25 ) ; m\n"
    );
    // A SOA in the generic form with a comment, which every change writes anew.
    let generic_soa = String::from(
        "$TTL 300\n@ IN SOA \\# 51 026e7304686f6d650461727061000561646d696e04686f6d650461727061\
             000000000100000e100000025800093a800000012c ; the authority\n  IN NS ns\n\
             www IN A 192.0.2.1 ; the web\nnas IN A 192.0.2.5\n",
    );
    let noted_texts: Vec<(String, &String, &[u8])> = hand
        .iter()
        .enumerate()
        .flat_map(|(at, text)| {
            [
                (format!("notes-text-{at}"), text, &with_key[..]),
                (format!("notes-off-text-{at}"), text, &without_key[..]),
            ]
        })
        .chain(
            with_marks
                .iter()
                .enumerate()
                .map(|(at, text)| (format!("notes-marked-{at}"), text, &with_key[..])),
        )
        .chain([
            (String::from("notes-expiring"), &expiring, &with_key[..]),
            (
                String::from("notes-generic-soa"),
                &generic_soa,
                &with_key[..],
            ),
        ])
        .collect();
    let all = chosen
        .map(|(label, text)| (label, text, &steps[..]))
        .chain(
            timed_texts
                .iter()
                .map(|(label, text)| (label.clone(), *text, &timed[..])),
        )
        .chain(
            noted_texts
                .iter()
                .map(|(label, text, steps)| (label.clone(), *text, *steps)),
        );
    for (label, text, steps) in all {
        let bytes = [text.as_bytes(), &[0], steps].concat();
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

/// A time of the tests of rule 5, 2026-10-22T00:00:00Z, and an older one, 2020-01-01T00:00:00Z.
const NEW_TIME: u64 = 1_792_627_200;
const OLD_TIME: u64 = 1_577_836_800;

fn time(seconds: u64) -> crate::Refreshed {
    crate::Refreshed::new(seconds).unwrap()
}

/// The record of `text` at `owner` of `rtype`, as the file holds it, and its time there.
fn held(text: &str, owner: &str, rtype: dns_proto::RecordType) -> (Record<'static>, Option<u64>) {
    let (file, _) = read(text);
    let name = Name::from_text(owner).unwrap();
    let at = file
        .records
        .iter()
        .position(|record| record.name.eq_exact(&name) && record.record_type() == rtype)
        .unwrap_or_else(|| panic!("no {rtype} at {owner} in {text:?}"));
    let time = file
        .refreshed
        .iter()
        .find(|(place, _)| *place == at)
        .map(|(_, time)| time.get());
    (file.records[at].clone(), time)
}

/// The change of the time of `record` alone, in its form of a frame: an add alone of the record
/// as it is held, with `time` for a set and none for a clear.
fn retimed(record: &Record<'static>, time: Option<u64>) -> Change {
    timed(
        Change {
            added: vec![record.clone()],
            ..Change::default()
        },
        time.map(|time| (record.clone(), self::time(time)))
            .into_iter()
            .collect(),
    )
}

/// `change` with `times`, through `Change::with_times`, as every writer sets them.
fn timed(change: Change, times: Vec<(Record<'static>, crate::Refreshed)>) -> Change {
    change
        .with_times(crate::Times::new(times).unwrap())
        .unwrap()
}

/// Rule 5 on the line of `www` of each layout: the mark is set at the end of a line with no
/// comment, right after the `;` of a comment (with a blank only where the rest of the comment
/// starts with no blank, and none for a `;` alone), changed in place, and taken away, alone or
/// with the rest of its comment kept. Each result is exact, keeps every other byte, and reads
/// back with the record and its time. Breaks: the blank always added; the mark put before
/// trailing blanks lost or after the line end; the end of the words found by trimming the
/// line, which cuts an escaped blank or puts the mark inside parentheses.
#[test]
fn rule_5_writes_the_mark_where_the_reader_reads_it() {
    let (t, o) = (
        crate::civil::moment_text(NEW_TIME),
        crate::civil::moment_text(OLD_TIME),
    );
    let fill = |text: &str| {
        text.replace(";r=", ";refreshed=")
            .replace("{t}", &t)
            .replace("{o}", &o)
    };
    let (a, txt) = (dns_proto::RecordType::A, dns_proto::RecordType::TXT);
    let set = Some(NEW_TIME);
    let www = "www IN A 192.0.2.1";
    // The record, the rest of its line before and after the change, with `;r=` for the mark,
    // `{t}` for the new time and `{o}` for the old one.
    let cases = [
        (www, a, set, "\n", " ;r={t}\n"),
        (www, a, set, "   \n", " ;r={t}   \n"),
        (www, a, set, "  \r\n", " ;r={t}  \r\n"),
        (www, a, set, " ;\n", " ;r={t}\n"),
        (www, a, set, " ; note\n", " ;r={t} note\n"),
        (www, a, set, " ;\tnote\n", " ;r={t}\tnote\n"),
        (www, a, set, " ;note\n", " ;r={t} note\n"),
        (www, a, set, " ; n;refreshed=x\n", " ;r={t} n;refreshed=x\n"),
        (www, a, set, " ;r={o} note\n", " ;r={t} note\n"),
        (www, a, None, " ;r={o} note\n", " ; note\n"),
        (www, a, None, " ;r={o}\n", "\n"),
        (www, a, None, " ; note\n", " ; note\n"),
        ("www IN TXT \"a;b\"", txt, set, "\n", " ;r={t}\n"),
        ("www IN TXT x\\ ", txt, set, "\n", " ;r={t}\n"),
        ("www IN TXT ( \"a\"\n  \"b\" )", txt, set, "\n", " ;r={t}\n"),
    ];
    for (record, rtype, time, before, after) in cases {
        let line = format!("{record}{}", fill(before));
        let text = format!("{HEAD}{line}nas IN A 192.0.2.5 ; kept\n");
        let (held_record, _) = held(&text, "www.home.arpa", rtype);
        let result = applied(&text, retimed(&held_record, time)).unwrap();
        let want = format!("{HEAD}{record}{}nas IN A 192.0.2.5 ; kept\n", fill(after));
        assert_eq!(result, want, "{line:?}");
        let (again, found) = held(&result, "www.home.arpa", rtype);
        assert_eq!(identity(&again), identity(&held_record), "{line:?}");
        assert_eq!(found, time, "{line:?}");
    }
    // The same time changes nothing.
    let text = format!("{HEAD}www IN A 192.0.2.1 ;refreshed={t} note\n");
    let (record, _) = held(&text, "www.home.arpa", a);
    assert_eq!(applied(&text, retimed(&record, set)), Ok(text.clone()));
}

/// A comment with no mark whose later word starts `;refreshed=` is a comment, and a mark in
/// front of it would make that word a second mark, which the reader refuses. So a set there
/// gives `Canonical`, while a clear leaves the line as it is. The fuzz target `zone_rewrite`
/// found the text that the reader refused. Break: the check of the later words taken out.
#[test]
fn a_comment_with_a_later_word_of_a_mark_takes_no_mark() {
    for comment in [
        "; see ;refreshed=x",
        ";refresh AAAA 2001:db8::25 ;refreshed=1979-03-19T23:10:01Z",
        // A CR delimits a word of a comment, as a space and a tab do.
        "; a\r;refreshed=x",
        ";\r;refreshed=x",
    ] {
        let text = format!("{HEAD}www IN A 192.0.2.1 {comment}\n");
        let (record, time) = held(&text, "www.home.arpa", dns_proto::RecordType::A);
        assert_eq!(time, None, "{comment}");
        assert_eq!(
            applied(&text, retimed(&record, Some(NEW_TIME))),
            Err(Rewrite::Canonical),
            "{comment}"
        );
        assert_eq!(applied(&text, retimed(&record, None)), Ok(text.clone()));
    }
    // Inside a word, the text is comment, and the mark goes in front of it.
    let text = format!("{HEAD}www IN A 192.0.2.1 ; see;refreshed=x\n");
    let (record, _) = held(&text, "www.home.arpa", dns_proto::RecordType::A);
    assert!(applied(&text, retimed(&record, Some(NEW_TIME))).is_ok());
    // The rule holds for the line of the record alone: a clean record beside such a comment, or
    // beside quoted text that holds the words, takes its mark.
    let t = crate::civil::moment_text(NEW_TIME);
    for (other, rtype) in [
        (
            "nas IN A 192.0.2.5 ; see ;refreshed=x",
            dns_proto::RecordType::A,
        ),
        ("nas IN TXT \"a ;refreshed=x\"", dns_proto::RecordType::TXT),
        (
            "nas IN TXT \"a;b;refreshed=x\" ; note",
            dns_proto::RecordType::TXT,
        ),
    ] {
        let text = format!("{HEAD}{other}\nwww IN A 192.0.2.1\n");
        let (record, _) = held(&text, "www.home.arpa", dns_proto::RecordType::A);
        assert_eq!(
            applied(&text, retimed(&record, Some(NEW_TIME))),
            Ok(format!(
                "{HEAD}{other}\nwww IN A 192.0.2.1 ;refreshed={t}\n"
            )),
            "{other}"
        );
        // And the quoted words are no comment of their own line.
        if rtype == dns_proto::RecordType::TXT {
            let (txt, _) = held(&text, "nas.home.arpa", rtype);
            assert!(
                applied(&text, retimed(&txt, Some(NEW_TIME))).is_ok(),
                "{other}"
            );
        }
    }
}

/// A removal and an add again of a record with a mark, with no time, is a clear: the mark goes,
/// the rest of the line stays, and the record reads back with no time. Break: the pair that
/// writes a mark only for a set, which keeps the old mark.
#[test]
fn the_same_record_removed_and_added_with_no_time_loses_its_mark() {
    let o = crate::civil::moment_text(OLD_TIME);
    for (line, expected) in [
        (
            format!("www 60 IN A 192.0.2.1 ;refreshed={o} note\n"),
            "www 60 IN A 192.0.2.1 ; note\n",
        ),
        (
            format!("www 60 IN A 192.0.2.1 ;refreshed={o}\n"),
            "www 60 IN A 192.0.2.1\n",
        ),
    ] {
        let text = format!("{HEAD}{line}nas IN A 192.0.2.5\n");
        let (record, time) = held(&text, "www.home.arpa", dns_proto::RecordType::A);
        assert_eq!(time, Some(OLD_TIME));
        let pair = Change {
            removed: vec![record.clone()],
            added: vec![record.clone()],
            ..Change::default()
        };
        let result = applied(&text, pair).unwrap();
        assert_eq!(result, format!("{HEAD}{expected}nas IN A 192.0.2.5\n"));
        let (again, found) = held(&result, "www.home.arpa", dns_proto::RecordType::A);
        assert_eq!(identity(&again), identity(&record));
        assert_eq!(found, None);
    }
}

/// A change of a time alone keeps the lifetime as written, whether the line states it, takes it
/// from `$TTL`, or takes it from the line above, in the add alone of a frame and in a removal
/// and an add of the same record. Break: rule 6 taking the add, which writes a lifetime.
#[test]
fn a_change_of_a_time_alone_keeps_the_lifetime_as_written() {
    let t = crate::civil::moment_text(NEW_TIME);
    let texts = [
        (
            format!("{HEAD}www IN A 192.0.2.1\n"),
            format!("{HEAD}www IN A 192.0.2.1 ;refreshed={t}\n"),
        ),
        (
            format!("{HEAD}www 60 IN A 192.0.2.1\n"),
            format!("{HEAD}www 60 IN A 192.0.2.1 ;refreshed={t}\n"),
        ),
        (
            "@ 300 IN SOA ns admin 1 3600 600 604800 300\n IN NS ns\nwww 60 IN A 192.0.2.1\n\
                 \x20IN AAAA 2001:db8::1\n"
                .to_string(),
            format!(
                "@ 300 IN SOA ns admin 1 3600 600 604800 300\n IN NS ns\n\
                     www 60 IN A 192.0.2.1\n IN AAAA 2001:db8::1 ;refreshed={t}\n"
            ),
        ),
    ];
    for (text, expected) in texts {
        let rtype = match text.contains("AAAA") {
            true => dns_proto::RecordType::AAAA,
            false => dns_proto::RecordType::A,
        };
        let (record, _) = held(&text, "www.home.arpa", rtype);
        assert_eq!(
            applied(&text, retimed(&record, Some(NEW_TIME))),
            Ok(expected.clone())
        );
        let pair = Change {
            removed: vec![record.clone()],
            ..retimed(&record, Some(NEW_TIME))
        };
        assert_eq!(applied(&text, pair), Ok(expected), "{text:?}");
    }
}

/// Rule 6, rule 9 and rule 3 carry the time of their added record: a new lifetime with a time
/// keeps the line, its lifetime and its mark changed; a record turned on in place gets the mark
/// of its time; a new record ends its line with its mark; and a new lifetime with no time takes
/// the mark of the line away, since the checkpoint gives every time. Breaks: the time of rule 6
/// or rule 9 dropped; a new lifetime with no time that keeps the old mark.
#[test]
fn rules_6_9_and_3_carry_the_time_of_the_added_record() {
    let t = crate::civil::moment_text(NEW_TIME);
    let o = crate::civil::moment_text(OLD_TIME);
    let a = dns_proto::RecordType::A;
    // Rule 6.
    let text = format!("{HEAD}www 60 IN A 192.0.2.1 ;refreshed={o}\n");
    let (record, _) = held(&text, "www.home.arpa", a);
    let mut longer = record.clone();
    longer.ttl = dns_proto::Ttl::new(90).unwrap();
    let change = timed(
        Change {
            removed: vec![record.clone()],
            added: vec![longer.clone()],
            ..Change::default()
        },
        vec![(longer.clone(), time(NEW_TIME))],
    );
    assert_eq!(
        applied(&text, change),
        Ok(format!("{HEAD}www 90 IN A 192.0.2.1 ;refreshed={t}\n"))
    );
    // With no time, the line loses its mark: the checkpoint gives every time.
    let cleared = Change {
        removed: vec![record.clone()],
        added: vec![longer],
        ..Change::default()
    };
    assert_eq!(
        applied(&text, cleared),
        Ok(format!("{HEAD}www 90 IN A 192.0.2.1\n"))
    );
    // Rule 9, a record turned on in place, with the time of its record at the head.
    let text = format!("{HEAD}www IN A 192.0.2.1\n;off www IN A 192.0.2.9\n");
    let (file, _) = read(&text);
    let off = file.off[0].clone();
    let change = timed(
        Change {
            off_removed: vec![off.clone()],
            added: vec![off.clone()],
            ..Change::default()
        },
        vec![(off.clone(), time(NEW_TIME))],
    );
    let result = applied(&text, change).unwrap();
    assert_eq!(
        result,
        format!("{HEAD}www IN A 192.0.2.1\nwww IN A 192.0.2.9 ;refreshed={t}\n")
    );
    // Rule 3.
    let text = format!("{HEAD}www IN A 192.0.2.1\n");
    let new = self::record("www IN AAAA 2001:db8::1");
    let change = timed(
        Change {
            added: vec![new.clone()],
            ..Change::default()
        },
        vec![(new, time(NEW_TIME))],
    );
    let result = applied(&text, change).unwrap();
    let (_, found) = held(&result, "www.home.arpa", dns_proto::RecordType::AAAA);
    assert_eq!(found, Some(NEW_TIME), "{result}");
    assert!(result.ends_with(&format!(" ;refreshed={t}\n")), "{result}");
    // Rule 3 at the end of the text, for an owner that no entry holds.
    let new = self::record("new IN A 192.0.2.7");
    let change = timed(
        Change {
            added: vec![new.clone()],
            ..Change::default()
        },
        vec![(new, time(NEW_TIME))],
    );
    let result = applied(&text, change).unwrap();
    let (_, found) = held(&result, "new.home.arpa", a);
    assert_eq!(found, Some(NEW_TIME), "{result}");
    assert!(
        result.ends_with(&format!("192.0.2.7 ;refreshed={t}\n")),
        "{result}"
    );
}

/// A backslash right before a CRLF line end is written as `\013` in place in every text that
/// `apply` gives, and every other byte stays: in a change of nothing and with an added record,
/// after a mark that a clear takes away, and before a line that an add puts after a text that
/// ends in such a word. The text reads as the same records, with no such backslash. A comment,
/// an escaped backslash, a quoted string and a CR before a CR stay.
#[test]
fn a_backslash_before_a_crlf_line_end_is_written_as_a_decimal_escape() {
    let kept = "; a comment\\\r\nwww IN A 192.0.2.1 ; kept\r\nesc IN TXT a\\\\\r\n\
                    q IN TXT \"a\\\r\" ; q\r\ncr IN TXT a\\\r\r\n";
    let text = format!("{HEAD}note IN TXT a\\\r\n{kept}more IN TXT ( b\\\r\n c )\r\n");
    let want = format!("{HEAD}note IN TXT a\\013\r\n{kept}more IN TXT ( b\\013\r\n c )\r\n");
    assert_eq!(applied(&text, Change::default()), Ok(want.clone()));
    let added = applied(&text, adding(&["nas IN A 192.0.2.5"]));
    assert_eq!(added, Ok(format!("{want}nas 300 IN A 192.0.2.5\n")));
    let (before, _) = read(&text);
    let (after, _) = read(&want);
    assert_eq!(after.records, before.records);
    assert_eq!(before.crlf_escapes.len(), 1);
    assert!(after.crlf_escapes.is_empty(), "{:?}", after.crlf_escapes);

    // A clear of a mark takes it away back to the end of the word, which ends in an escaped CR.
    let marked = format!(
        "{HEAD}note IN TXT a\\\r ;refreshed={}\n",
        crate::civil::moment_text(NEW_TIME)
    );
    let (record, time) = held(&marked, "note.home.arpa", dns_proto::RecordType::TXT);
    assert_eq!(time, Some(NEW_TIME));
    assert_eq!(
        applied(&marked, retimed(&record, None)),
        Ok(format!("{HEAD}note IN TXT a\\013\r\n"))
    );
    // A line that an add puts after a text that ends in such a word, with the LF of the text.
    let ended = format!("{HEAD}note IN TXT a\\\r");
    assert_eq!(
        applied(&ended, adding(&["nas IN A 192.0.2.5"])),
        Ok(format!(
            "{HEAD}note IN TXT a\\013\r\nnas 300 IN A 192.0.2.5\n"
        ))
    );
}

/// A time that no line can hold gives `Canonical`: a time of a record that the change does not
/// add, a time on the SOA, and a time past the last moment of a mark, while the last moment
/// itself is written. An ANAME beside a change of time keeps its line byte for byte.
#[test]
fn a_time_that_no_line_can_hold_is_canonical() {
    let text = format!("{HEAD}www IN A 192.0.2.1\nnas IN ANAME lb.example.net.\n");
    let (www, _) = held(&text, "www.home.arpa", dns_proto::RecordType::A);
    let (soa, _) = held(&text, "home.arpa", dns_proto::RecordType::SOA);
    // `Change::with_times` refuses both of these, so the test sets the times past it, as no
    // writer can, to hold the document to its own refusal.
    let unnamed = Change {
        times: crate::Times::new(vec![(www.clone(), time(NEW_TIME))]).unwrap(),
        ..Change::default()
    };
    assert_eq!(applied(&text, unnamed), Err(Rewrite::Canonical));
    let on_soa = Change {
        added: vec![soa.clone()],
        times: crate::Times::new(vec![(soa.clone(), time(NEW_TIME))]).unwrap(),
        ..Change::default()
    };
    assert_eq!(applied(&text, on_soa), Err(Rewrite::Canonical));
    // A time past the last moment of a mark is no `Refreshed`, so no change carries it.
    let last = crate::Refreshed::MAX;
    assert_eq!(crate::Refreshed::new(last + 1), None);
    let result = applied(&text, retimed(&www, Some(last))).unwrap();
    assert!(
        result.contains("www IN A 192.0.2.1 ;refreshed=9999-12-31T23:59:59Z\n"),
        "{result}"
    );
    assert!(
        result.contains("\nnas IN ANAME lb.example.net.\n"),
        "{result}"
    );
    assert_eq!(read(&result).0.anames, read(&text).0.anames);
}

/// Each text of the property, with a mark on every record that can hold one, takes a set, a
/// change and a clear of the time of each record: the text reads back with the times of the
/// change, by record, and keeps every entry that the plan does not name.
#[test]
fn every_change_of_a_time_reads_back() {
    for text in &rewrite_texts() {
        for with in [text.clone(), marked(text).0] {
            let (file, document) = read(&with);
            for (at, record) in file.records.iter().enumerate() {
                if record.record_type() == dns_proto::RecordType::SOA {
                    continue;
                }
                let before = file
                    .refreshed
                    .iter()
                    .find(|(place, _)| *place == at)
                    .map(|(_, time)| time.get());
                for after in [Some(NEW_TIME), Some(OLD_TIME + 1), None] {
                    let change = retimed(record, after);
                    let result = document.apply(&change).unwrap();
                    let (again, _) = read(&result);
                    assert_eq!(again.records, file.records, "{with:?}\n{result}");
                    let found = again
                        .refreshed
                        .iter()
                        .find(|(place, _)| *place == at)
                        .map(|(_, time)| time.get());
                    assert_eq!(found, after, "{with:?}\n{result}");
                    // Every other record keeps its time.
                    let others = |refreshed: &[(usize, crate::Refreshed)]| -> Vec<(usize, u64)> {
                        refreshed
                            .iter()
                            .filter(|(place, _)| *place != at)
                            .map(|(place, time)| (*place, time.get()))
                            .collect()
                    };
                    assert_eq!(others(&again.refreshed), others(&file.refreshed));
                    keeps_the_rest(&document, &change, &result);
                    if after == before {
                        assert_eq!(result, with, "no change of the time");
                    }
                }
            }
        }
    }
}
