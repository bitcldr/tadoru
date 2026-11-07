//! The mark `;expires=` of a record, read where the zone has `record_expiry`, its refusals, its
//! round trip through the export, and the rewrite of a line that holds it (ADR-334 points 1 and 2,
//! task 6 of `11-console-parity/01-zone-editing.md`).

use std::collections::HashMap;

use dns_proto::{Name, RecordType};

use crate::master::Problem;
use crate::{
    Change, Document, Expiry, Files, Notes, RecordComment, Times, Zone, ZoneError, ZoneId,
    record_key,
};

use super::{HEAD, comment, held};

/// 2026-12-01T00:00:00Z and 2026-10-21T12:00:00Z, counted by hand from the calendar.
const DECEMBER: u64 = 1_796_083_200;
const OCTOBER: u64 = 1_792_584_000;

/// The files of `text`, read with `record_expiry` set to `on`.
fn read(text: &str, on: bool) -> Result<Zone, ZoneError> {
    Zone::read_files(
        ZoneId::new("home-arpa").unwrap(),
        Name::from_text("home.arpa").unwrap(),
        &Files::one(text).with_record_expiry(on),
    )
}

/// The zone of [`HEAD`] and `lines`, read with `record_expiry` set to `on`.
fn with(lines: &str, on: bool) -> Zone {
    let text = format!("{HEAD}{lines}");
    read(&text, on).unwrap_or_else(|error| panic!("{error}\n{text}"))
}

/// The expiry time of the record at `owner` with `rtype`, in seconds.
fn expiry(zone: &Zone, owner: &str, rtype: RecordType) -> Option<u64> {
    zone.expiry_of(held(zone, owner, rtype)).map(Expiry::get)
}

/// The line and the problem of the refusal of `text`.
fn refusal(text: &str) -> (usize, Problem) {
    match read(text, true) {
        Err(ZoneError::Line { line, problem, .. }) => (line, problem),
        other => panic!("{text:?} gave {other:?}"),
    }
}

/// With the key, the mark is the first word of the comment or the word right after the
/// `;refreshed=` mark, after any blanks, and the comment follows both. The exact text alone is a
/// mark: in another case, after a blank, inside a word, or in a later word of a comment that opens
/// with no mark, it is comment, as `;refreshed=` is. Breaks: read the mark
/// after the `;refreshed=` word with no blank skipped in `expiry_at`, and `tabbed` has none; start
/// the comment after the `;refreshed=` mark in `record_comment`, and `both` takes the mark as text.
#[test]
fn the_mark_follows_the_time_and_comes_before_the_comment() {
    let zone = with(
        "both IN A 192.0.2.8 ;refreshed=2026-10-21T12:00:00Z ;expires=2026-12-01T00:00:00Z test page\n\
         tabbed IN A 192.0.2.9 ;refreshed=2026-10-21T12:00:00Z \t;expires=2026-12-01T00:00:00Z\n\
         alone IN A 192.0.2.10 ;expires=2026-12-01T00:00:00Z  a guest \n\
         upper IN A 192.0.2.11 ;EXPIRES=2026-12-01T00:00:00Z\n\
         spaced IN A 192.0.2.12 ; expires=2026-12-01T00:00:00Z\n\
         url IN A 192.0.2.13 ; see http://x/;expires=2026-12-01T00:00:00Z\n\
         later IN A 192.0.2.14 ; note ;expires=2026-12-01T00:00:00Z\n",
        true,
    );
    let a = RecordType::A;
    assert_eq!(expiry(&zone, "both", a), Some(DECEMBER));
    assert_eq!(
        zone.time_of(held(&zone, "both", a))
            .map(crate::Refreshed::get),
        Some(OCTOBER)
    );
    assert_eq!(comment(&zone, "both", a).as_deref(), Some("test page"));
    assert_eq!(expiry(&zone, "tabbed", a), Some(DECEMBER));
    assert_eq!(comment(&zone, "tabbed", a), None);
    assert_eq!(expiry(&zone, "alone", a), Some(DECEMBER));
    assert_eq!(comment(&zone, "alone", a).as_deref(), Some("a guest"));
    for owner in ["upper", "spaced", "url"] {
        assert_eq!(expiry(&zone, owner, a), None, "{owner}");
        assert!(comment(&zone, owner, a).is_some(), "{owner}");
    }
    assert_eq!(expiry(&zone, "later", a), None);
    assert_eq!(
        comment(&zone, "later", a).as_deref(),
        Some("note ;expires=2026-12-01T00:00:00Z")
    );
    assert_eq!(zone.notes().len(), 7);
}

/// With the key, each refusal of "The expiry time of a record" names the line of its mark: a time
/// of another form, an offset, 0, a day the month lacks and a time past the range; a second mark
/// right after the time, inside its word, or at the start of a later word; a mark on a line of its
/// own, inside parentheses, on a directive, and in a later word after a `;refreshed=` mark; a
/// `;refreshed=` word after the mark; and a mark on the SOA and on an ANAME. A `;refreshed=` mark on an `;off` line keeps its own refusal. Breaks:
/// drop the check of a later word in `expiry_mark`, and the second mark reads; drop the check of
/// `soa`, and the SOA takes a time; drop the refusal where no entry is open, and the mark of a
/// line of its own reads.
#[test]
fn each_misplaced_or_malformed_mark_is_refused_at_its_line() {
    let t = "2026-12-01T00:00:00Z";
    let r = "2026-10-21T12:00:00Z";
    let form = |text: &str| Problem::ExpiresForm {
        text: text.to_owned(),
    };
    let www = "www IN A 192.0.2.8";
    let cases = [
        (
            format!("{www} ;expires=2026-12-01T00:00:00+01:00"),
            form("2026-12-01T00:00:00+01:00"),
        ),
        (
            format!("{www} ;expires=1970-01-01T00:00:00Z"),
            form("1970-01-01T00:00:00Z"),
        ),
        (
            format!("{www} ;expires=2026-02-30T00:00:00Z"),
            form("2026-02-30T00:00:00Z"),
        ),
        (
            format!("{www} ;expires=2026-12-01t00:00:00z"),
            form("2026-12-01t00:00:00z"),
        ),
        (
            format!("{www} ;expires=10000-01-01T00:00:00Z"),
            form("10000-01-01T00:00:00Z"),
        ),
        (format!("{www} ;expires= note"), form("")),
        (
            format!("{www} ;expires={t} ;expires={t}"),
            Problem::ExpiresTwice,
        ),
        (
            format!("{www} ;expires={t};expires={t}"),
            Problem::ExpiresTwice,
        ),
        (
            format!("{www} ;refreshed={r} ;expires={t} note ;expires={t}"),
            Problem::ExpiresTwice,
        ),
        (
            format!("{www} ;refreshed={r} note ;expires={t}"),
            Problem::ExpiresPlace,
        ),
        // The check of a second `;refreshed=` mark runs first.
        (
            format!("{www} ;refreshed={r} ;expires={t} ;refreshed={r}"),
            Problem::RefreshedTwice,
        ),
        (
            format!("{www} ;expires={t} ;refreshed={r}"),
            Problem::ExpiresBeforeRefreshed,
        ),
        (
            format!("{www} ;expires={t} note ;refreshed=x"),
            Problem::ExpiresBeforeRefreshed,
        ),
        (format!(";expires={t}"), Problem::ExpiresPlace),
        (format!("  ;expires={t}"), Problem::ExpiresPlace),
        (
            format!("txt IN TXT ( \"a\" ;expires={t}\n \"b\" )"),
            Problem::ExpiresPlace,
        ),
        (format!("$TTL 300 ;expires={t}"), Problem::ExpiresPlace),
        (
            format!("lb IN ANAME lb.provider.net. ;expires={t}"),
            Problem::ExpiresAname,
        ),
        (
            format!(";off {www} ;refreshed={r} ;expires={t}"),
            Problem::RefreshedOff,
        ),
    ];
    for (line, problem) in cases {
        let text = format!("{HEAD}{line}\nnas IN A 192.0.2.5\n");
        assert_eq!(refusal(&text), (5, problem), "{line:?}");
    }
    let soa = format!("$TTL 300\n@ IN SOA ns admin 1 3600 600 604800 300 ;expires={t}\n");
    assert_eq!(refusal(&soa), (2, Problem::ExpiresSoa));
    let soa = format!("$TTL 300\n@ IN SOA ns admin ( 1 3600\n 600 604800 300 ) ;expires={t}\n");
    assert_eq!(refusal(&soa), (3, Problem::ExpiresSoa));
}

/// Without the key, the text `;expires=` is comment text, with a time in the past too, and each
/// line that the key refuses reads. With the key, the same past time is the expiry time of its
/// record: the reader holds no clock, and the zone keeps the key. Breaks: read the mark whatever
/// the key, as `Cut::new(text).with_expiry(true)` in `read_file`, and the zone without the key has
/// a time; leave `zone.record_expiry` unset in `Zone::from_file`, and the zone has no key.
#[test]
fn without_the_key_the_mark_is_comment_text() {
    let line = "www IN A 192.0.2.8 ;expires=2020-01-01T00:00:00Z test page\n";
    let off = with(line, false);
    assert_eq!(expiry(&off, "www", RecordType::A), None);
    assert_eq!(
        comment(&off, "www", RecordType::A).as_deref(),
        Some("expires=2020-01-01T00:00:00Z test page")
    );
    let on = with(line, true);
    assert!(on.record_expiry() && !off.record_expiry());
    assert_eq!(expiry(&on, "www", RecordType::A), Some(1_577_836_800));
    assert_eq!(
        comment(&on, "www", RecordType::A).as_deref(),
        Some("test page")
    );
    let t = "2026-12-01T00:00:00Z";
    for refused in [
        format!(";expires={t}\n"),
        format!("www IN A 192.0.2.8 ;expires=x ;expires={t}\n"),
        format!("$TTL 300 ;expires={t}\n"),
        format!("lb IN ANAME lb.provider.net. ;expires={t}\n"),
    ] {
        let zone = with(&refused, false);
        assert!(
            zone.notes()
                .iter()
                .all(|(_, notes)| notes.expiry().is_none()),
            "{refused:?}"
        );
    }
}

/// An `;off` line takes the mark, and the record turned off keeps its expiry time and its comment
/// (decision 6). Breaks: push no `off_expiries` in the reader, and the record turned off has no
/// time.
#[test]
fn an_off_line_takes_the_mark() {
    let zone = with(
        ";off old IN A 192.168.1.11 ;expires=2026-12-01T00:00:00Z before the move\n",
        true,
    );
    let old = held(&zone, "old", RecordType::A);
    assert!(zone.turned_off().contains(old));
    assert_eq!(zone.expiry_of(old).map(Expiry::get), Some(DECEMBER));
    assert_eq!(
        comment(&zone, "old", RecordType::A).as_deref(),
        Some("before the move")
    );
}

/// The export of a zone that the reader read with the key reads back with the key as the same
/// zone, notes and times included, and a second export is the first. A comment that the export
/// writes with a space reads back as the same note of its record. Breaks: write the `;expires=`
/// mark before the `;refreshed=` mark in `write_end`, and the export is refused; take `expiry` as
/// false in `Zone::comment_as_written`, and the second export is refused.
#[test]
fn the_export_reads_back_with_the_key() {
    let zone = with(
        "www IN A 192.0.2.8 ;refreshed=2026-10-21T12:00:00Z ;expires=2026-12-01T00:00:00Z test page\n\
         guest IN A 192.0.2.9 ;expires=2026-12-01T00:00:00Z\n\
         ;off old IN A 192.0.2.11 ;expires=2026-12-01T00:00:00Z before the move\n",
        true,
    );
    let exported = zone.export();
    assert!(
        exported.contains(
            "www   IN A   192.0.2.8 ;refreshed=2026-10-21T12:00:00Z ;expires=2026-12-01T00:00:00Z \
             test page\n"
        ),
        "{exported}"
    );
    let again = read(&exported, true).unwrap();
    assert_eq!(again, zone);
    assert_eq!(again.export(), exported);
    let mut spaced = with("www IN A 192.0.2.8\n", true);
    let key = record_key(held(&spaced, "www", RecordType::A));
    let text = RecordComment::read("a ;expires=x b ;refreshed=y").unwrap();
    let notes = Notes::new(Some(text), Expiry::new(DECEMBER)).unwrap();
    spaced.keep_notes(HashMap::from([(key, notes)]), None);
    let again = read(&spaced.export(), true).unwrap();
    assert_eq!(expiry(&again, "www", RecordType::A), Some(DECEMBER));
    assert_eq!(
        comment(&again, "www", RecordType::A).as_deref(),
        Some("a ; expires=x b ; refreshed=y")
    );
}

/// A checkpoint that keeps the layout keeps the `;expires=` mark of a line where it sets, clears or
/// moves the `;refreshed=` mark, and where it turns the record off or on, so the text reads back
/// with the key and the same expiry time. Breaks: take the `;refreshed=` mark after its `;` alone
/// in `Document::unmark`, and the mark is left after a `;`; put the time right after the `;` of a
/// comment that opens with the mark in `Document::mark`, and the mark becomes text.
#[test]
fn a_rewrite_keeps_the_mark_of_an_expiry_time() {
    let r = "2026-10-21T12:00:00Z";
    let t = "2026-12-01T00:00:00Z";
    let www = format!("www IN A 192.0.2.8 ;refreshed={r} ;expires={t} note\n");
    let text = format!("{HEAD}{www}");
    let id = ZoneId::new("home-arpa").unwrap();
    let apex = Name::from_text("home.arpa").unwrap();
    let files = Files::one(&text).with_record_expiry(true);
    let (zone, document): (Zone, Document) = Zone::read_document(id, apex, &files).unwrap();
    let record = held(&zone, "www", RecordType::A).clone();
    let time = |seconds| {
        Times::new(vec![(
            record.clone(),
            crate::Refreshed::new(seconds).unwrap(),
        )])
    };
    let add = Change {
        added: vec![record.clone()],
        ..Change::default()
    };
    let cleared = add
        .clone()
        .with_times(Times::new(Vec::new()).unwrap())
        .unwrap();
    assert_eq!(
        document.apply(&cleared).unwrap(),
        format!("{HEAD}www IN A 192.0.2.8 ;expires={t} note\n")
    );
    let moved = add.clone().with_times(time(1).unwrap()).unwrap();
    assert_eq!(
        document.apply(&moved).unwrap(),
        format!("{HEAD}www IN A 192.0.2.8 ;refreshed=1970-01-01T00:00:01Z ;expires={t} note\n")
    );
    let off = Change {
        removed: vec![record.clone()],
        off_added: vec![record.clone()],
        ..Change::default()
    };
    let turned = document.apply(&off).unwrap();
    assert_eq!(
        turned,
        format!("{HEAD};off www IN A 192.0.2.8 ;expires={t} note\n")
    );
    // The `;off` line turned on again with a time takes the mark before the expiry time.
    let files = Files::one(&turned).with_record_expiry(true);
    let id = ZoneId::new("home-arpa").unwrap();
    let apex = Name::from_text("home.arpa").unwrap();
    let (again, document) = Zone::read_document(id, apex, &files).unwrap();
    assert_eq!(again.expiry_of(&record).map(Expiry::get), Some(DECEMBER));
    let on = Change {
        added: vec![record.clone()],
        off_removed: vec![record.clone()],
        ..Change::default()
    }
    .with_times(time(OCTOBER).unwrap())
    .unwrap();
    let result = document.apply(&on).unwrap();
    assert_eq!(result, format!("{HEAD}{www}"));
    assert_eq!(
        read(&result, true)
            .unwrap()
            .expiry_of(&record)
            .map(Expiry::get),
        Some(DECEMBER)
    );
}

/// In a zone with the key, a comment with no mark whose word starts `;expires=` takes no time mark
/// in place: in front of it, the word would read as the `;expires=` mark, a time that nobody set,
/// or as one that the reader refuses. So the rewrite gives way to the export, for a served record
/// and for an `;off` line turned on with a time. Without the key the word is comment, and the time
/// goes in place. Break: drop the check of `has_word(rest, EXPIRES)` in `Document::mark`, and the
/// first line gets an expiry time on read back.
#[test]
fn a_time_mark_goes_before_no_word_that_would_read_as_an_expiry_mark() {
    let t = "2026-12-01T00:00:00Z";
    let document = |text: &str, on: bool| {
        let id = ZoneId::new("home-arpa").unwrap();
        let apex = Name::from_text("home.arpa").unwrap();
        Zone::read_document(id, apex, &Files::one(text).with_record_expiry(on)).unwrap()
    };
    let timed = |record: &dns_proto::Record<'static>, change: Change| {
        let times = Times::new(vec![(
            record.clone(),
            crate::Refreshed::new(OCTOBER).unwrap(),
        )]);
        change.with_times(times.unwrap()).unwrap()
    };
    let r = "2026-10-21T12:00:00Z";
    for (line, kept) in [
        (
            format!("www IN A 192.0.2.8 ; ;expires={t} guest\n"),
            format!("www IN A 192.0.2.8 ;refreshed={r} ;expires={t} guest\n"),
        ),
        (
            format!("www IN A 192.0.2.8 ; note ;expires={t}\n"),
            format!("www IN A 192.0.2.8 ;refreshed={r} note ;expires={t}\n"),
        ),
    ] {
        let text = format!("{HEAD}{line}");
        let (zone, with_key) = document(&text, true);
        let record = held(&zone, "www", RecordType::A).clone();
        let add = Change {
            added: vec![record.clone()],
            ..Change::default()
        };
        assert_eq!(
            with_key.apply(&timed(&record, add.clone())),
            Err(crate::Rewrite::Canonical),
            "{line:?}"
        );
        let (_, without) = document(&text, false);
        let written = without.apply(&timed(&record, add)).unwrap();
        assert_eq!(written, format!("{HEAD}{kept}"), "{line:?}");
    }
    let text = format!("{HEAD};off www IN A 192.0.2.8 ; note ;expires={t}\n");
    let (zone, with_key) = document(&text, true);
    let record = held(&zone, "www", RecordType::A).clone();
    let on = Change {
        added: vec![record.clone()],
        off_removed: vec![record.clone()],
        ..Change::default()
    };
    assert_eq!(
        with_key.apply(&timed(&record, on.clone())),
        Err(crate::Rewrite::Canonical)
    );
    let (_, without) = document(&text, false);
    assert_eq!(
        without.apply(&timed(&record, on)).unwrap(),
        format!("{HEAD}www IN A 192.0.2.8 ;refreshed=2026-10-21T12:00:00Z note ;expires={t}\n")
    );
}
