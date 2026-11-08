//! The comment of a record, read, kept and exported (ADR-334 points 1 and 5).

#![allow(clippy::unwrap_used, clippy::expect_used)]

use dns_proto::{Name, RData, Record, RecordType};

use crate::journal::Transaction;
use crate::{Change, Refreshed, Zone, ZoneId};

mod apex_ns;
mod expiry;
mod expiry_mark;
mod rewrite;

const HEAD: &str =
    "$TTL 300\n@ IN SOA ns admin 1 3600 600 604800 300\n@ IN NS ns\nns IN A 192.0.2.1\n";

fn zone(text: &str) -> Zone {
    Zone::read(
        ZoneId::new("home-arpa").unwrap(),
        Name::from_text("home.arpa").unwrap(),
        text,
    )
    .unwrap_or_else(|error| panic!("{error}\n{text}"))
}

/// The zone of [`HEAD`] and `lines`.
fn with(lines: &str) -> Zone {
    zone(&format!("{HEAD}{lines}"))
}

/// The record that the zone holds, served or off, at `owner` below the apex with `rtype`.
fn held<'z>(zone: &'z Zone, owner: &str, rtype: RecordType) -> &'z Record<'static> {
    let name = Name::from_text(&format!("{owner}.home.arpa")).unwrap();
    zone.holds()
        .chain(zone.turned_off())
        .find(|record| record.name == name && record.record_type() == rtype)
        .unwrap_or_else(|| panic!("no {rtype} at {owner}"))
}

/// The comment of the record at `owner` with `rtype`, as text.
fn comment(zone: &Zone, owner: &str, rtype: RecordType) -> Option<String> {
    zone.comment_of(held(zone, owner, rtype))
        .map(|comment| comment.as_str().to_owned())
}

/// The comment of each record of `zone`, and of its SOA, as text, to compare two zones by.
fn comments(zone: &Zone) -> (Option<String>, Vec<(String, String)>) {
    let soa = zone
        .soa_comment()
        .map(|comment| comment.as_str().to_owned());
    let notes = zone
        .notes()
        .into_iter()
        .map(|(record, notes)| {
            let text = notes
                .comment()
                .map(|c| c.as_str().to_owned())
                .unwrap_or_default();
            (Zone::master_line(record), text)
        })
        .collect();
    (soa, notes)
}

/// The SOA of `zone`.
fn soa(zone: &Zone) -> Record<'static> {
    zone.holds()
        .find(|record| record.record_type() == RecordType::SOA)
        .unwrap()
        .clone()
}

/// The comment after a record, the comment after its mark, and the comment of an `;off` line, as
/// the feature file writes them. A comment of blanks alone and a mark alone give none. Breaks: take
/// the comment from its `;` whatever its mark in `master::record_comment`, and `test page` reads
/// with the mark; push no `off_comments` in the reader, and the `;off` line has none.
#[test]
fn a_comment_after_a_record_after_its_marks_and_on_an_off_line() {
    let zone = with(
        "nas  IN A  192.168.1.10 ; the NAS in the hall\n\
         www  IN A  192.168.1.80 ;refreshed=2026-10-21T12:00:00Z  test page \t\n\
         ;off old IN A 192.168.1.11 ; before the move\n\
         bare IN A 192.168.1.12 ;   \r\n\
         dhcp IN A 192.168.1.13 ;refreshed=2026-10-21T12:00:00Z\n\
         tight IN A 192.168.1.14 ;no blank;after\n",
    );
    assert_eq!(
        comment(&zone, "nas", RecordType::A).as_deref(),
        Some("the NAS in the hall")
    );
    assert_eq!(
        comment(&zone, "www", RecordType::A).as_deref(),
        Some("test page")
    );
    assert!(zone.time_of(held(&zone, "www", RecordType::A)).is_some());
    assert_eq!(
        comment(&zone, "old", RecordType::A).as_deref(),
        Some("before the move")
    );
    assert_eq!(comment(&zone, "bare", RecordType::A), None);
    assert_eq!(comment(&zone, "dhcp", RecordType::A), None);
    assert_eq!(
        comment(&zone, "tight", RecordType::A).as_deref(),
        Some("no blank;after")
    );
    assert_eq!(zone.notes().len(), 4);
}

/// A comment after the `)` of a record of several lines is its comment. A comment inside the
/// parentheses, a comment on a line of its own, and the comment of a directive or an ANAME line
/// belong to no record. Breaks: take a comment in `Cut::comment` while a parenthesis is open, and
/// `inside` gives `the first line`; keep a comment of its own line for the next entry, and `after`
/// takes `alone`.
#[test]
fn only_the_comment_of_the_line_where_a_record_ends_is_its_comment() {
    let zone = with(
        "txt IN TXT ( \"one\" ; the first line\n\
         \t\"two\" ) ; the whole set\n\
         inside IN TXT ( \"one\" ; the first line\n\
         \t\"two\" )\n\
         ; alone\n\
         after IN A 192.0.2.7\n\
         $TTL 600 ; a directive\n\
         lb IN ANAME lb.provider.net. ; an alias\n",
    );
    assert_eq!(
        comment(&zone, "txt", RecordType::TXT).as_deref(),
        Some("the whole set")
    );
    assert_eq!(comment(&zone, "inside", RecordType::TXT), None);
    assert_eq!(comment(&zone, "after", RecordType::A), None);
    assert_eq!(zone.notes().len(), 1, "{:?}", comments(&zone));
    assert_eq!(zone.soa_comment(), None);
}

/// A comment of 70,000 octets loads, as any comment of a file that runs today, and the export
/// keeps it whole. The comment after the `)` of the SOA is the comment of the SOA, held apart from
/// the notes by identity. Breaks: cut a comment at 65,535 octets in `RecordComment::read`; keep the
/// comment of the SOA in the notes in `Zone::from_file`, and `notes_of` gives it.
#[test]
fn a_long_comment_loads_and_the_soa_keeps_its_own() {
    let long = "x".repeat(70_000);
    let text = format!(
        "$TTL 300\n@ IN SOA ns admin ( 1 3600 600 604800 300\n\t) ; the start of authority\n\
         @ IN NS ns\nns IN A 192.0.2.1 ; {long}\n"
    );
    let zone = zone(&text);
    assert_eq!(
        comment(&zone, "ns", RecordType::A).map(|c| c.len()),
        Some(70_000)
    );
    let soa = soa(&zone);
    assert_eq!(
        zone.soa_comment().map(|c| c.as_str()),
        Some("the start of authority")
    );
    assert_eq!(
        zone.comment_of(&soa).map(|c| c.as_str()),
        Some("the start of authority")
    );
    assert_eq!(zone.notes_of(&soa), None);
    assert_eq!(zone.notes().len(), 1);

    let again = self::zone(&zone.export());
    assert_eq!(comments(&again), comments(&zone));
}

/// The export writes each comment where the record ends: after the mark, as `; <comment>` with no
/// mark, on an `;off` line, and after the `)` of the SOA. It reads back with the same comments, and
/// the same records. Break: write the comment before the mark in `write_end`, and the time is lost.
#[test]
fn an_export_writes_each_comment_and_reads_back() {
    let zone = zone(
        "$TTL 300\n@ IN SOA ns admin ( 1 3600 600 604800 300 ) ; authority\n@ IN NS ns\n\
         ns IN A 192.0.2.1 ; the name server\n\
         www IN A 192.0.2.80 ;refreshed=2026-10-21T12:00:00Z a lease\n\
         ;off old IN A 192.0.2.9 ; before the move\n\
         t IN TYPE65280 \\# 1 2A ; generic\n",
    );
    let text = zone.export();
    let ends = |owner: &str| {
        text.lines()
            .find(|line| line.split_whitespace().next() == Some(owner))
            .map(|line| line.split_once(" ;").map(|(_, end)| end.to_owned()))
    };
    assert_eq!(ends("ns"), Some(Some(String::from(" the name server"))));
    assert_eq!(
        ends("www"),
        Some(Some(String::from("refreshed=2026-10-21T12:00:00Z a lease")))
    );
    assert_eq!(ends("t"), Some(Some(String::from(" generic"))));
    assert!(
        text.lines()
            .any(|line| line == ";off old IN A 192.0.2.9 ; before the move"),
        "{text}"
    );
    assert!(
        text.lines()
            .any(|line| line.trim_start() == ") ; authority"),
        "{text}"
    );
    let again = self::zone(&text);
    assert_eq!(comments(&again), comments(&zone));
    assert_eq!(again.times(), zone.times());
    assert_eq!(again.export(), text);
}

/// A zone with no comment exports octet for octet as the build before, the SOA, a mark and an
/// `;off` line included, and so does a zone whose comments are on lines of their own or inside
/// parentheses. Breaks: end the SOA with a line end in `write_soa` as well as in `write_end`; write
/// ` ; ` for a record with no comment.
#[test]
fn a_zone_with_no_comment_of_a_record_exports_as_before() {
    let expected = "$ORIGIN home.arpa.\n\
                    $TTL 300\n\
                    @   IN SOA ns.home.arpa. admin.home.arpa. (\n\
                    \x20          1          ; serial\n\
                    \x20          3600       ; refresh\n\
                    \x20          600        ; retry\n\
                    \x20          604800     ; expire\n\
                    \x20          300        ; minimum\n\
                    \x20          )\n\
                    @   IN NS  ns.home.arpa.\n\
                    ns  IN A   192.0.2.1\n\
                    ;off old IN A 192.0.2.9\n\
                    www IN A   192.0.2.80 ;refreshed=2026-10-21T12:00:00Z\n";
    let plain =
        with("www IN A 192.0.2.80 ;refreshed=2026-10-21T12:00:00Z\n;off old IN A 192.0.2.9\n");
    assert_eq!(plain.export(), expected);
    let aside = zone(
        "; a file of the hall\n$TTL 300\n@ IN SOA ns admin ( 1 ; the first serial\n\
         3600 600 604800 300 )\n@ IN NS ns\nns IN A 192.0.2.1\n; the web\n\
         www IN A 192.0.2.80 ;refreshed=2026-10-21T12:00:00Z\n;off old IN A 192.0.2.9\n",
    );
    assert_eq!(aside.export(), expected);
}

/// The bound of the text counts the octets of each comment and 3 more, the comment of the SOA and
/// of a record turned off included, and holds the export. Break: leave `notes_text_bound` out of
/// `Zone::text_bound`, and the export of 70,000 octets of comment passes its bound.
#[test]
fn the_bound_counts_each_comment() {
    let long = "y".repeat(70_000);
    let lines = "www IN A 192.0.2.80 ;refreshed=2026-10-21T12:00:00Z\n;off old IN A 192.0.2.9\n";
    let plain = with(lines);
    let noted = zone(&format!(
        "$TTL 300\n@ IN SOA ns admin ( 1 3600 600 604800 300 ) ; soa\n@ IN NS ns\n\
         ns IN A 192.0.2.1 ; {long}\n\
         www IN A 192.0.2.80 ;refreshed=2026-10-21T12:00:00Z a lease\n\
         ;off old IN A 192.0.2.9 ; gone\n"
    ));
    let added = [70_000u64, 3, 7, 4]
        .iter()
        .map(|octets| octets + 3)
        .sum::<u64>();
    assert_eq!(noted.text_bound(), plain.text_bound() + added);
    assert!(noted.export().len() as u64 <= noted.text_bound());
}

/// A comment is no data of a record: the records, the answers, the transfer and the digest of a
/// zone with comments are those of the zone without them. Break: hash the comment of each record
/// into `Zone::transferable`.
#[test]
fn the_notes_change_nothing_that_the_zone_serves() {
    let lines = "www IN A 192.0.2.80\n;off old IN A 192.0.2.9\n";
    let plain = with(lines);
    let noted = zone(
        "$TTL 300\n@ IN SOA ns admin 1 3600 600 604800 300 ; soa\n@ IN NS ns ; ns\n\
         ns IN A 192.0.2.1 ; a\nwww IN A 192.0.2.80 ; b\n;off old IN A 192.0.2.9 ; c\n",
    );
    let records = |zone: &Zone| {
        let mut lines: Vec<String> = zone.holds().map(Zone::master_line).collect();
        lines.sort();
        lines
    };
    assert_eq!(records(&noted), records(&plain));
    assert_eq!(noted.turned_off(), plain.turned_off());
    assert_eq!(noted.transferable(), plain.transferable());
    assert_eq!(noted.digest(), plain.digest());
    let www = held(&noted, "www", RecordType::A).name.clone();
    assert_eq!(
        format!("{:?}", noted.look_up(&www, RecordType::A)),
        format!("{:?}", plain.look_up(&www, RecordType::A))
    );
    assert_ne!(noted, plain, "a zone compares its notes, as its times");
}

/// On a line with a mark, a comment with a word that starts `;refreshed=` would read as a second
/// mark. A record that a file gives such a comment with no mark, and that a change gives a time,
/// exports with its time and its comment on its own line, each such word written as
/// `; refreshed=`, so it reads back as text of the same comment (decision 269). A second export of
/// that read writes the same text, and its read keeps the comment, so it stays the note of the
/// record through every export. A word that only holds the text inside it stays as it is, and the
/// bound holds the octet that each such word gains. With no time the comment goes out as it is.
/// Breaks: write the comment as it is after the mark, and the export is refused; count no octet
/// for each such word in `comment_text_bound`, and the bound misses 40 octets.
#[test]
fn a_comment_that_would_read_as_a_second_mark_stays_with_its_record() {
    let words = ";refreshed=x ".repeat(40);
    let zone = with(&format!(
        "www IN A 192.0.2.80 ; see ;refreshed=2020-01-01T00:00:00Z a;refreshed=b\n\
         nas IN A 192.0.2.10 ; {words}end\n"
    ));
    assert_eq!(
        comment(&zone, "www", RecordType::A).as_deref(),
        Some("see ;refreshed=2020-01-01T00:00:00Z a;refreshed=b")
    );
    let www = held(&zone, "www", RecordType::A).clone();
    let nas = held(&zone, "nas", RecordType::A).clone();
    let time = Refreshed::new(1_790_812_800);
    let (_, timed) = zone
        .time_change(vec![(www.clone(), time), (nas.clone(), time)])
        .unwrap();
    assert_eq!(timed.respaced().len(), 2);
    let first = timed.export();
    assert!(
        first.lines().any(|line| line.starts_with("www ")
            && line.ends_with(
                " ;refreshed=2026-10-01T00:00:00Z see ; refreshed=2020-01-01T00:00:00Z \
                 a;refreshed=b"
            )),
        "{first}"
    );
    assert!(first.len() as u64 <= timed.text_bound(), "{first}");
    // The bound counts the comment of `nas`, 3 more, and one more for each of its 40 words.
    let plain = with(
        "www IN A 192.0.2.80 ; see ;refreshed=2020-01-01T00:00:00Z a;refreshed=b\n\
                      nas IN A 192.0.2.10\n",
    );
    let (_, plain) = plain
        .time_change(vec![(www.clone(), time), (nas.clone(), time)])
        .unwrap();
    let long = comment(&timed, "nas", RecordType::A).unwrap().len() as u64;
    assert_eq!(timed.text_bound() - plain.text_bound(), long + 3 + 40);
    let once = self::zone(&first);
    assert_eq!(once.time_of(&www), time);
    assert_eq!(
        comment(&once, "www", RecordType::A).as_deref(),
        Some("see ; refreshed=2020-01-01T00:00:00Z a;refreshed=b")
    );
    assert!(once.respaced().is_empty());
    let second = once.export();
    assert_eq!(second, first);
    let twice = self::zone(&second);
    assert_eq!(comments(&twice), comments(&once));
    // With no time the comment goes out whole, and reads back as it was.
    assert_eq!(comments(&self::zone(&zone.export())), comments(&zone));
}

/// The notes follow the identity of their record through a change: a new lifetime, a turn off and
/// a turn on keep them, and a record that leaves the zone loses them for good. The comment of the
/// SOA follows the SOA to each new serial. Breaks: keep no note in `with_records_and_off`; keep
/// the notes there without the filter of `keep_notes`, and `www` added again takes its old comment.
#[test]
fn the_notes_follow_their_record_through_a_change() {
    let zone = zone(
        "$TTL 300\n@ IN SOA ns admin ( 1 3600 600 604800 300 ) ; authority\n@ IN NS ns\n\
         ns IN A 192.0.2.1\nwww 60 IN A 192.0.2.80 ; the web\nnas IN A 192.0.2.10 ; the NAS\n",
    );
    let www = held(&zone, "www", RecordType::A).clone();
    let longer = Record {
        ttl: dns_proto::Ttl::new(600).unwrap(),
        ..www.clone()
    };
    let retimed = zone
        .replay(&moving(
            &zone,
            Change {
                removed: vec![www.clone()],
                added: vec![longer.clone()],
                ..Change::default()
            },
        ))
        .unwrap();
    assert_eq!(
        comment(&retimed, "www", RecordType::A).as_deref(),
        Some("the web")
    );
    assert_eq!(retimed.soa().serial, 2);
    assert_eq!(retimed.soa_comment().map(|c| c.as_str()), Some("authority"));

    let off = retimed
        .replay(&moving(
            &retimed,
            Change {
                removed: vec![longer.clone()],
                off_added: vec![longer.clone()],
                ..Change::default()
            },
        ))
        .unwrap();
    assert_eq!(
        comment(&off, "www", RecordType::A).as_deref(),
        Some("the web")
    );
    let on = off
        .replay(&moving(
            &off,
            Change {
                off_removed: vec![longer.clone()],
                added: vec![longer.clone()],
                ..Change::default()
            },
        ))
        .unwrap();
    assert_eq!(
        comment(&on, "www", RecordType::A).as_deref(),
        Some("the web")
    );

    let gone = on
        .replay(&moving(
            &on,
            Change {
                removed: vec![longer.clone()],
                ..Change::default()
            },
        ))
        .unwrap();
    let back = gone
        .replay(&moving(
            &gone,
            Change {
                added: vec![www.clone()],
                ..Change::default()
            },
        ))
        .unwrap();
    assert_eq!(comment(&back, "www", RecordType::A), None);
    assert_eq!(
        comment(&back, "nas", RecordType::A).as_deref(),
        Some("the NAS")
    );
    assert_eq!(back.soa().serial, 6);
    assert_eq!(back.soa_comment().map(|c| c.as_str()), Some("authority"));
}

/// The fold of a run gives what the replay one by one gives: a record that leaves in one
/// transaction and comes back in a later one has lost its notes. Break: change no note for
/// `left_by` in `Zone::folded`, and the fold keeps the old comment.
#[test]
fn a_fold_drops_the_notes_of_a_record_that_left_as_the_replay_does() {
    let zone = with("www IN A 192.0.2.80 ; the web\nnas IN A 192.0.2.10 ; the NAS\n");
    let www = held(&zone, "www", RecordType::A).clone();
    let first = moving(
        &zone,
        Change {
            removed: vec![www.clone()],
            ..Change::default()
        },
    );
    let gone = zone.replay(&first).unwrap();
    let mut second = moving(
        &gone,
        Change {
            added: vec![www.clone()],
            ..Change::default()
        },
    );
    second.sequence = 2;
    let each = gone.replay(&second).unwrap();
    let folded = zone.replay_all([&first, &second]).unwrap();
    assert_eq!(comment(&each, "www", RecordType::A), None);
    assert_eq!(comments(&folded), comments(&each));
    assert_eq!(folded, each);
}

/// The bound that a change carries is the bound of the zone after it, with the comments of the
/// records that leave and join. Break: count no note in the lines of `Change::text_bound_after`.
#[test]
fn the_bound_of_a_change_carries_the_comments() {
    let zone = with(
        "www 60 IN A 192.0.2.80 ; the web server of the hall\n\
         nas IN A 192.0.2.10 ; the NAS\n;off old IN A 192.0.2.9 ; before the move\n",
    );
    let www = held(&zone, "www", RecordType::A).clone();
    let nas = held(&zone, "nas", RecordType::A).clone();
    let old = held(&zone, "old", RecordType::A).clone();
    let longer = Record {
        ttl: dns_proto::Ttl::new(600).unwrap(),
        ..www.clone()
    };
    let changes = [
        Change {
            removed: vec![nas.clone()],
            ..Change::default()
        },
        Change {
            removed: vec![www.clone()],
            added: vec![longer],
            ..Change::default()
        },
        Change {
            removed: vec![nas.clone()],
            off_added: vec![nas],
            ..Change::default()
        },
        Change {
            off_removed: vec![old.clone()],
            added: vec![old.clone()],
            ..Change::default()
        },
        Change {
            off_removed: vec![old],
            ..Change::default()
        },
    ];
    for change in changes {
        let frame = moving(&zone, change.clone());
        let after = zone.replay(&frame).unwrap();
        let mut whole = change;
        whole.removed.insert(0, soa(&zone));
        whole.added.insert(0, soa(&after));
        assert_eq!(
            whole.text_bound_after(&zone, zone.text_bound()),
            Some(after.text_bound()),
            "{whole:?}"
        );
    }
}

/// The transaction of `change` on `zone`, which moves the serial on by one.
fn moving(zone: &Zone, mut change: Change) -> Transaction {
    let before = soa(zone);
    let mut after = before.clone();
    if let RData::Soa(soa) = &mut after.rdata {
        soa.serial += 1;
    }
    let serial = zone.soa().serial;
    change.removed.insert(0, before);
    change.added.insert(0, after);
    Transaction::change(1, (serial, serial + 1), 1, [0; 16], &change).unwrap()
}

/// The fold looks only at the identities with notes. A run of many transactions that move the
/// serial and remove and add a record with no note leaves nothing to forget, and the removal of the
/// one record with a note leaves one identity (review CR-003). Break: drop the filter of the notes
/// in `Zone::left_by`, and each SOA and each `nas` that a transaction removes joins the set.
#[test]
fn the_fold_tracks_only_the_identities_with_notes() {
    let zone = with("www IN A 192.0.2.80 ; the web\nnas IN A 192.0.2.10\n");
    let nas = held(&zone, "nas", RecordType::A).clone();
    let www = held(&zone, "www", RecordType::A).clone();
    let mut replaying = crate::update::Replaying::of_zone(&zone);
    let mut off = crate::replay::Off::of(zone.turned_off());
    let mut at = zone.clone();
    let mut left = std::collections::HashSet::new();
    for step in 0..50 {
        let change = match step % 2 {
            0 => Change {
                removed: vec![nas.clone()],
                ..Change::default()
            },
            _ => Change {
                added: vec![nas.clone()],
                ..Change::default()
            },
        };
        let frame = moving(&at, change);
        Zone::onto(&frame, &mut replaying, &mut off).unwrap();
        left.extend(Zone::left_by(
            |key| zone.notes.contains_key(key),
            &frame,
            &replaying,
            &mut off,
        ));
        at = at.replay(&frame).unwrap();
    }
    assert!(left.is_empty(), "{left:?}");
    let frame = moving(
        &at,
        Change {
            removed: vec![www],
            ..Change::default()
        },
    );
    Zone::onto(&frame, &mut replaying, &mut off).unwrap();
    left.extend(Zone::left_by(
        |key| zone.notes.contains_key(key),
        &frame,
        &replaying,
        &mut off,
    ));
    assert_eq!(left.len(), 1);
}

/// A comment is taken as it stands where the reader of a file keeps the same text: not empty, with
/// no space, tab or CR at either end, and no line feed, which would end the line of its record in
/// the export. Blanks inside, a word `;refreshed=` and letters of several octets stay. Each comment
/// that the reader keeps is taken again as it stands (ADR-334 point 4).
#[test]
fn a_comment_is_taken_as_it_stands_or_not_at_all() {
    for text in [
        "x",
        "the NAS",
        "a \t\r b",
        "été ;refreshed=x ;expires=y",
        "\u{7f}",
    ] {
        let comment = crate::RecordComment::new(text).unwrap_or_else(|| panic!("{text:?}"));
        assert_eq!(comment.as_str(), text);
        assert_eq!(comment, crate::RecordComment::read(text).unwrap());
    }
    for text in [
        "", " ", " x", "x ", "\tx", "x\t", "\rx", "x\r", "x\ny", "\n", "x\n",
    ] {
        assert_eq!(crate::RecordComment::new(text), None, "{text:?}");
    }
    let file = with("a IN A 192.0.2.5 ;  the  NAS \t\nb IN A 192.0.2.6 ;\t été\r\n");
    for owner in ["a", "b"] {
        let kept = file.comment_of(held(&file, owner, RecordType::A)).unwrap();
        assert_eq!(
            crate::RecordComment::new(kept.as_str()).as_ref(),
            Some(kept)
        );
    }
}
