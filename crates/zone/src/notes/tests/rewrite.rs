//! The notes of a record written into the line that holds it: `Document::apply` sets, changes and
//! clears a comment and a mark of an expiry time in place, and keeps the rest of the line (rule 11
//! of `09-authoritative-zones/04-zone-files.md`, task 9 of `11-console-parity/01-zone-editing.md`).

use dns_proto::{Class, Name, RData, Record, RecordType, Ttl};

use crate::journal::{Noted, Transaction};
use crate::{
    Change, Document, Expiry, Files, Notes, NotesError, RecordComment, Rewrite, Zone, ZoneId,
};

use super::{HEAD, held};

/// 2026-12-01T00:00:00Z and 2027-01-01T00:00:00Z, counted by hand: 2026-12-01 is 20,423 days
/// after 1970-01-01, and December has 31 days.
const DECEMBER: u64 = 1_796_083_200;
const JANUARY: u64 = 1_798_761_600;
const D: &str = "2026-12-01T00:00:00Z";
const J: &str = "2027-01-01T00:00:00Z";
const R: &str = "2026-10-21T12:00:00Z";

/// The zone of `text` and its document, read with `record_expiry` set to `on`.
fn read(text: &str, on: bool) -> (Zone, Document) {
    Zone::read_document(
        ZoneId::new("home-arpa").unwrap(),
        Name::from_text("home.arpa").unwrap(),
        &Files::one(text).with_record_expiry(on),
    )
    .unwrap_or_else(|error| panic!("{error}\n{text}"))
}

/// The notes of `comment` and of the expiry time `expiry`, none where both are none.
fn notes(comment: Option<&str>, expiry: Option<u64>) -> Option<Notes> {
    Notes::new(
        comment.map(|text| RecordComment::new(text).unwrap()),
        expiry.map(|seconds| Expiry::new(seconds).unwrap()),
    )
}

/// The change of the notes of `record` alone, to `comment` and `expiry`.
fn noting(record: &Record<'static>, comment: Option<&str>, expiry: Option<u64>) -> Change {
    with_note(Change::default(), record, comment, expiry)
}

/// `change` with the note of `record`, through `Change::with_notes`, as every writer sets it.
fn with_note(
    change: Change,
    record: &Record<'static>,
    comment: Option<&str>,
    expiry: Option<u64>,
) -> Change {
    let noted = Noted {
        record: record.clone(),
        notes: notes(comment, expiry),
    };
    change.with_notes(vec![noted]).unwrap()
}

/// The A record of `owner` below the apex at `ttl`, at 192.0.2.`last`.
fn host(owner: &str, ttl: u32, last: u8) -> Record<'static> {
    let name = Name::from_text(&format!("{owner}.home.arpa")).unwrap();
    let address = std::net::Ipv4Addr::new(192, 0, 2, last);
    Record::new(name, Class::IN, Ttl::new(ttl).unwrap(), RData::A(address))
}

/// The comment and the expiry time of `record` in `zone`.
fn notes_in(zone: &Zone, record: &Record<'_>) -> (Option<String>, Option<u64>) {
    let comment = zone.comment_of(record).map(|c| c.as_str().to_owned());
    (comment, zone.expiry_of(record).map(Expiry::get))
}

/// A case of [`each_note_rewrites_its_line_in_place`]: the record, its type, the rest of its line
/// before the change, the comment and the expiry time of the note, and the rest of the line after.
type Case = (
    &'static str,
    RecordType,
    &'static str,
    Option<&'static str>,
    Option<u64>,
    &'static str,
);

/// Each edit of rule 11 on the line of `www`: a comment set at the end of the words, changed in
/// place with the blanks around it kept, glued after a `;` unless it would read as a mark there,
/// and cleared back to the end of the words; an expiry time set before the comment, changed in
/// its word, and cleared with the comment kept; both beside a time mark, on a CRLF line, after
/// the `)` of a record of several lines, and on an `;off` line; and a note in effect, which
/// changes no byte. Each result is exact, and reads back with the key as the notes of the change,
/// and `nas` keeps its comment. Breaks: drop the blank of a glued text in `Document::note`, and
/// `refreshed=x` reads as a mark; write the comment anew where only the expiry time moves, and
/// the three blanks go.
#[test]
fn each_note_rewrites_its_line_in_place() {
    let fill = |text: &str| text.replace("{d}", D).replace("{j}", J).replace("{r}", R);
    let (a, txt) = (RecordType::A, RecordType::TXT);
    let www = "www IN A 192.0.2.80";
    let some = |text: &'static str| Some(text);
    let cases: [Case; 21] = [
        (www, a, "\n", some("the web"), None, " ; the web\n"),
        (
            www,
            a,
            "   ;  the old web  \n",
            some("the web"),
            None,
            "   ;  the web  \n",
        ),
        (www, a, " ;old\n", some("new"), None, " ;new\n"),
        (
            www,
            a,
            " ;old\n",
            some("refreshed=x"),
            None,
            " ; refreshed=x\n",
        ),
        (www, a, " ;old\n", some("expires=x"), None, " ; expires=x\n"),
        (www, a, "\t; the web\n", None, None, "\n"),
        (www, a, "\n", None, Some(DECEMBER), " ;expires={d}\n"),
        (
            www,
            a,
            " ; the web\n",
            some("the web"),
            Some(DECEMBER),
            " ;expires={d} the web\n",
        ),
        (
            www,
            a,
            " ;expires={d}   the web\n",
            some("the web"),
            Some(JANUARY),
            " ;expires={j}   the web\n",
        ),
        (
            www,
            a,
            " ;expires={d} the web\n",
            some("the web"),
            None,
            " ; the web\n",
        ),
        (www, a, " ;expires={d} the web\n", None, None, "\n"),
        (
            www,
            a,
            " ;expires={d} the web\n",
            some("a new web"),
            Some(DECEMBER),
            " ;expires={d} a new web\n",
        ),
        (
            www,
            a,
            " ;refreshed={r} the web\n",
            some("the web"),
            Some(DECEMBER),
            " ;refreshed={r} ;expires={d} the web\n",
        ),
        (
            www,
            a,
            " ;refreshed={r} ;expires={d} the web\n",
            None,
            None,
            " ;refreshed={r}\n",
        ),
        (
            www,
            a,
            " ;refreshed={r}  ;expires={d}\n",
            some("the web"),
            Some(DECEMBER),
            " ;refreshed={r} ;expires={d} the web\n",
        ),
        (
            www,
            a,
            " ; the old web\r\n",
            some("the web"),
            None,
            " ; the web\r\n",
        ),
        (www, a, " ; the old web\r\n", None, None, "\r\n"),
        (
            "www IN TXT ( \"a\" ; inside\n  \"b\" )",
            txt,
            "\n",
            some("c"),
            Some(DECEMBER),
            " ;expires={d} c\n",
        ),
        (
            ";off www IN A 192.0.2.80",
            a,
            " ; old\n",
            some("old"),
            Some(DECEMBER),
            " ;expires={d} old\n",
        ),
        (
            ";off www IN A 192.0.2.80",
            a,
            " ;expires={d} old\n",
            None,
            None,
            "\n",
        ),
        (
            www,
            a,
            " ;expires={d} the web\n",
            some("the web"),
            Some(DECEMBER),
            " ;expires={d} the web\n",
        ),
    ];
    for (record, rtype, before, comment, expiry, after) in cases {
        let line = format!("{record}{}", fill(before));
        let text = format!("{HEAD}{line}nas IN A 192.0.2.10 ; kept\n");
        let (zone, document) = read(&text, true);
        let target = held(&zone, "www", rtype).clone();
        let result = document.apply(&noting(&target, comment, expiry)).unwrap();
        let want = format!("{HEAD}{record}{}nas IN A 192.0.2.10 ; kept\n", fill(after));
        assert_eq!(result, want, "{line:?}");
        let (again, _) = read(&result, true);
        let wanted = (comment.map(str::to_owned), expiry);
        assert_eq!(notes_in(&again, &target), wanted, "{line:?}");
        let nas = held(&again, "nas", a);
        assert_eq!(notes_in(&again, nas), (Some("kept".to_owned()), None));
        assert_eq!(again.turned_off(), zone.turned_off(), "{line:?}");
    }
}

/// A note in the same change as a time, a turn off and a turn on of its record: the line ends with
/// the time mark of rule 5, then the notes of rule 11, and a record turned off loses its time mark
/// beside them. Breaks: give `Document::note` the time of the line before the change in place of
/// `Document::time_after`, and the first case keeps no mark; let rule 9 take the mark away beside
/// a note, and the second case gives two edits of one comment, `Canonical`.
#[test]
fn a_note_goes_with_a_time_a_turn_off_and_a_turn_on() {
    let www = "www IN A 192.0.2.80";
    let text = format!("{HEAD}{www} ; the web\n");
    let (zone, document) = read(&text, true);
    let record = held(&zone, "www", RecordType::A).clone();
    let time = crate::Refreshed::new(1_792_584_000).unwrap();
    let timed = Change {
        added: vec![record.clone()],
        ..Change::default()
    }
    .with_times(crate::Times::new(vec![(record.clone(), time)]).unwrap())
    .unwrap();
    let both = with_note(timed, &record, Some("the web"), Some(DECEMBER));
    assert_eq!(
        document.apply(&both),
        Ok(format!("{HEAD}{www} ;refreshed={R} ;expires={D} the web\n"))
    );

    let text = format!("{HEAD}{www} ;refreshed={R} the web\n");
    let (zone, document) = read(&text, true);
    let record = held(&zone, "www", RecordType::A).clone();
    let off = Change {
        removed: vec![record.clone()],
        off_added: vec![record.clone()],
        ..Change::default()
    };
    let off = with_note(off, &record, Some("gone"), None);
    let result = document.apply(&off).unwrap();
    assert_eq!(result, format!("{HEAD};off {www} ; gone\n"));

    let (zone, document) = read(&format!("{HEAD};off {www} ;expires={D} old\n"), true);
    let record = held(&zone, "www", RecordType::A).clone();
    let on = Change {
        added: vec![record.clone()],
        off_removed: vec![record.clone()],
        ..Change::default()
    };
    let on = with_note(on, &record, None, None);
    assert_eq!(document.apply(&on), Ok(format!("{HEAD}{www}\n")));
}

/// A line that the change writes takes the notes of its note, and else the notes of the line of
/// the same identity that goes: an added record, an added `;off` line, and a record turned on in
/// another case, with a note and with none. Breaks: write no notes in `Document::end_of`, and
/// the first line has none; take the carried notes before the note, and the last case keeps
/// `the old one`.
#[test]
fn a_line_written_anew_takes_its_notes() {
    let (zone, document) = read(
        &format!("{HEAD};off old IN A 192.0.2.9 ; the old one\n"),
        true,
    );
    let new = host("new", 300, 7);
    let added = Change {
        added: vec![new.clone()],
        off_added: vec![host("gone", 60, 8)],
        ..Change::default()
    };
    let added = with_note(added, &new, Some("the new one"), Some(DECEMBER));
    assert_eq!(
        document.apply(&added),
        Ok(format!(
            "{HEAD};off old IN A 192.0.2.9 ; the old one\n\
             new 300 IN A 192.0.2.7 ;expires={D} the new one\n;off gone 60 IN A 192.0.2.8\n"
        ))
    );
    let old = zone.turned_off()[0].clone();
    let other_case = host("OLD", 300, 9);
    let on = Change {
        added: vec![other_case.clone()],
        off_removed: vec![old],
        ..Change::default()
    };
    assert_eq!(
        document.apply(&on),
        Ok(format!("{HEAD}OLD 300 IN A 192.0.2.9 ; the old one\n"))
    );
    let renamed = with_note(on, &other_case, Some("the new one"), None);
    assert_eq!(
        document.apply(&renamed),
        Ok(format!("{HEAD}OLD 300 IN A 192.0.2.9 ; the new one\n"))
    );
}

/// A note that no line can hold gives `Canonical`: a note of the SOA, a note of a record that the
/// text does not hold after the change, an expiry time in a text read without the key, and a
/// comment with a word of a mark after a mark. Each has its control, which gives a text. Breaks:
/// drop the count of the placed notes in `Document::apply`, and the note of `absent` gives the
/// text; drop the key from `notes_of`, and the mark goes into a text that reads it as comment.
#[test]
fn a_note_that_no_line_can_hold_is_canonical() {
    let text = format!("{HEAD}www IN A 192.0.2.80 ;refreshed={R}\nnas IN A 192.0.2.10\n");
    let (zone, document) = read(&text, true);
    let soa = zone.soa_record().unwrap().clone();
    // `Change::with_notes` refuses a note of the SOA, so the test sets it past the check.
    let on_soa = Change {
        notes: vec![Noted {
            record: soa,
            notes: notes(Some("x"), None),
        }],
        ..Change::default()
    };
    assert_eq!(document.apply(&on_soa), Err(Rewrite::Canonical));
    let absent = host("absent", 300, 99);
    assert_eq!(
        document.apply(&noting(&absent, Some("x"), None)),
        Err(Rewrite::Canonical)
    );
    let nas = held(&zone, "nas", RecordType::A).clone();
    let www = held(&zone, "www", RecordType::A).clone();
    let (_, without) = read(&text, false);
    assert_eq!(
        without.apply(&noting(&nas, None, Some(DECEMBER))),
        Err(Rewrite::Canonical)
    );
    assert_eq!(
        without.apply(&noting(&nas, Some("x"), None)),
        Ok(format!(
            "{HEAD}www IN A 192.0.2.80 ;refreshed={R}\nnas IN A 192.0.2.10 ; x\n"
        ))
    );
    assert!(document.apply(&noting(&nas, None, Some(DECEMBER))).is_ok());
    let word = "see ;refreshed=x";
    assert_eq!(
        document.apply(&noting(&www, Some(word), None)),
        Err(Rewrite::Canonical)
    );
    assert_eq!(
        document.apply(&noting(&nas, Some(word), None)),
        Ok(format!(
            "{HEAD}www IN A 192.0.2.80 ;refreshed={R}\nnas IN A 192.0.2.10 ; {word}\n"
        ))
    );
}

/// An expiry time set and cleared on a record whose comment passes 65,535 octets, the most that a
/// length of two octets says: the mark goes before the comment, and goes again, and the comment
/// stays whole. The note goes through a frame of the journal, which `Transaction::change` writes
/// from the change, and the replay gives the zone that the text reads back as. Break: write no
/// note in `Transaction::change`, and the frame holds none.
#[test]
fn an_expiry_time_comes_and_goes_beside_a_long_comment() {
    let long = "a long note ".repeat(6_000);
    let long = long.trim_end();
    assert!(long.len() > 65_535);
    let line = format!("www IN A 192.0.2.80 ; {long}\n");
    let text = format!("{HEAD}{line}");
    let (zone, document) = read(&text, true);
    let www = held(&zone, "www", RecordType::A).clone();
    let set = noting(&www, Some(long), Some(DECEMBER));
    let serial = zone.soa().serial;
    let frame = Transaction::change(1, (serial, serial), 1, [0; 16], &set).unwrap();
    assert_eq!(frame.noted, set.notes().to_vec());
    let at_head = zone.replay(&frame).unwrap();
    assert_eq!(
        notes_in(&at_head, &www),
        (Some(long.to_owned()), Some(DECEMBER))
    );
    let noted = zone.noted_to(&at_head);
    let timed = document
        .apply(&Change::default().with_notes(noted).unwrap())
        .unwrap();
    assert_eq!(
        timed,
        format!("{HEAD}www IN A 192.0.2.80 ;expires={D} {long}\n")
    );
    let (again, document) = read(&timed, true);
    assert_eq!(notes_in(&again, &www), notes_in(&at_head, &www));
    let cleared = document.apply(&noting(&www, Some(long), None)).unwrap();
    assert_eq!(cleared, text);
}

/// `Zone::noted_to` gives a note for each record that the zone after holds with other notes: a
/// new comment, a comment of a record that had none, and a clear of a record that stays, but no
/// note of a record that left, and none for the same notes. Break: give a clear for every record
/// whose notes went, and `old`, which left, gets one.
#[test]
fn the_notes_to_a_zone_name_each_record_whose_notes_differ() {
    let (before, _) = read(
        &format!(
            "{HEAD}www IN A 192.0.2.80 ; the web\nnas IN A 192.0.2.10 ; the nas\n\
             mail IN A 192.0.2.25\n;off old IN A 192.0.2.9 ; old\nsame IN A 192.0.2.5 ; same\n"
        ),
        true,
    );
    let (after, _) = read(
        &format!(
            "{HEAD}www IN A 192.0.2.80 ; a new web\nnas IN A 192.0.2.10\n\
             mail IN A 192.0.2.25 ;expires={D}\nsame IN A 192.0.2.5 ; same\n"
        ),
        true,
    );
    let named: Vec<(String, Option<Notes>)> = before
        .noted_to(&after)
        .into_iter()
        .map(|noted| (noted.record.name.to_string(), noted.notes))
        .collect();
    assert_eq!(
        named,
        [
            ("mail.home.arpa.".to_owned(), notes(None, Some(DECEMBER))),
            ("www.home.arpa.".to_owned(), notes(Some("a new web"), None)),
            ("nas.home.arpa.".to_owned(), None),
        ]
    );
    assert!(before.noted_to(&before).is_empty());
}

/// `Change::with_notes` refuses what the replay refuses: a note of the SOA and one identity twice,
/// here in two cases of its owner. A change of a note alone is no empty change, and the bound of
/// the text after it counts the comment and 3 more for `; `, as the zone after it counts. Breaks:
/// count no notes in `Change::is_empty`; take no note in `Change::text_bound_after`, and the
/// bound misses 103 octets; take the old notes away with a saturating subtraction, and the bound
/// of 102 gives `Some(0)` (review NW-001).
#[test]
fn a_change_takes_its_notes_as_the_replay_does() {
    let (zone, _) = read(&format!("{HEAD}www IN A 192.0.2.80\n"), true);
    let www = held(&zone, "www", RecordType::A).clone();
    let soa = zone.soa_record().unwrap().clone();
    let note = |record: &Record<'static>| Noted {
        record: record.clone(),
        notes: notes(Some("x"), None),
    };
    assert_eq!(
        Change::default().with_notes(vec![note(&soa)]),
        Err(NotesError::Soa)
    );
    let mut upper = www.clone();
    upper.name = Name::from_text("WWW.home.arpa").unwrap();
    assert_eq!(
        Change::default().with_notes(vec![note(&www), note(&upper)]),
        Err(NotesError::Twice {
            name: upper.name.clone(),
            rtype: RecordType::A,
        })
    );
    let comment = "c".repeat(100);
    let change = noting(&www, Some(&comment), None);
    assert!(!change.is_empty());
    let before = zone.text_bound();
    assert_eq!(change.text_bound_after(&zone, before), Some(before + 103));
    let serial = zone.soa().serial;
    let frame = Transaction::change(1, (serial, serial), 1, [0; 16], &change).unwrap();
    let after = zone.replay(&frame).unwrap();
    assert_eq!(after.text_bound(), before + 103);
    let cleared = noting(&www, None, None);
    assert_eq!(cleared.text_bound_after(&after, before + 103), Some(before));
    // A bound that drifted below the notes that a clear takes away is no bound (review NW-001).
    assert_eq!(cleared.text_bound_after(&after, 103), Some(0));
    assert_eq!(cleared.text_bound_after(&after, 102), None);
}

/// The SOA of `HEAD` in the generic form of RFC 3597, at serial 1, which has no serial word.
const GENERIC_SOA: &str = "@ IN SOA \\# 51 026e7304686f6d650461727061000561646d696e04686f6d65\
                           0461727061000000000100000e100000025800093a800000012c";

/// A SOA in the generic form has no serial word, so a move of its serial writes its line anew by
/// rule 3. The new line keeps the comment of the SOA, which the zone carries to each new SOA,
/// though the serial gives the SOA another identity (review NW-002). Break: key the SOA by its
/// identity in `carried_key`, and the new line has no comment.
#[test]
fn a_soa_written_anew_keeps_its_comment() {
    let text = format!("$TTL 300\n{GENERIC_SOA} ; the authority\n@ IN NS ns\nns IN A 192.0.2.1\n");
    let (zone, document) = read(&text, true);
    assert_eq!(
        zone.soa_comment().map(RecordComment::as_str),
        Some("the authority")
    );
    let before = zone.soa_record().unwrap().clone();
    let mut after = before.clone();
    if let RData::Soa(soa) = &mut after.rdata {
        soa.serial = 2;
    }
    let moved = Change {
        removed: vec![before],
        added: vec![after],
        ..Change::default()
    };
    let result = document.apply(&moved).unwrap();
    let (again, _) = read(&result, true);
    assert_eq!(again.soa().serial, 2, "{result}");
    assert_eq!(
        again.soa_comment().map(RecordComment::as_str),
        Some("the authority"),
        "{result}"
    );
}

/// A note whose comment ends in a backslash, on the last line of a text with no line end, leaves
/// the text ending in that backslash. The line then takes its line end, so the text keeps the
/// comment, and a change of nothing gives it back byte for byte rather than `Canonical` (review
/// NW-A-002). Break: write no line end after such a comment in `Document::apply`.
#[test]
fn a_comment_that_ends_in_a_backslash_ends_its_line() {
    let text = format!("{HEAD}www IN A 192.0.2.80");
    let (zone, document) = read(&text, true);
    let www = held(&zone, "www", RecordType::A).clone();
    let result = document.apply(&noting(&www, Some("C:\\"), None)).unwrap();
    assert_eq!(result, format!("{HEAD}www IN A 192.0.2.80 ; C:\\\n"));
    let (again, document) = read(&result, true);
    assert_eq!(notes_in(&again, &www), (Some("C:\\".to_owned()), None));
    assert_eq!(document.apply(&Change::default()), Ok(result));
}
