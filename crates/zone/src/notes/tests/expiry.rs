//! The expiry time of a record in its notes, the export of its mark, its bound and its carry
//! through a change (ADR-334 points 1, 2 and 5, task 6 of `11-console-parity/01-zone-editing.md`).
//! The zones here take their expiry times through `Zone::keep_notes`, as a writer gives them.

use std::collections::HashMap;

use dns_proto::RecordType;

use crate::{Change, Expiry, Notes, RecordComment, Zone, record_key};

use super::{held, with};

/// 2026-12-01T00:00:00Z, counted by hand from the calendar.
const DECEMBER: u64 = 1_796_083_200;

/// The zone of `lines`, as a zone with `record_expiry` holds it where `on` says so.
fn keyed(lines: &str, on: bool) -> Zone {
    let mut zone = with(lines);
    zone.record_expiry = on;
    zone
}

/// `zone` with `notes` as its notes: the owner and the type of each record, its comment and its
/// expiry time.
fn noted(mut zone: Zone, notes: &[(&str, RecordType, Option<&str>, Option<u64>)]) -> Zone {
    let notes = notes
        .iter()
        .map(|(owner, rtype, comment, expiry)| {
            let comment = comment.and_then(RecordComment::read);
            let expiry = expiry.and_then(Expiry::new);
            let key = record_key(held(&zone, owner, *rtype));
            (key, Notes::new(comment, expiry).unwrap())
        })
        .collect::<HashMap<_, _>>();
    zone.keep_notes(notes, None);
    zone
}

/// The expiry time of the record at `owner` with `rtype`, in seconds.
fn expiry(zone: &Zone, owner: &str, rtype: RecordType) -> Option<u64> {
    zone.expiry_of(held(zone, owner, rtype)).map(Expiry::get)
}

/// An expiry time is in the range of a mark or it is none. The bounds are literals. Breaks: take
/// `seconds < Self::MAX` in `Expiry::new`, or let 0 pass.
#[test]
fn an_expiry_time_is_in_the_range_of_a_mark() {
    assert_eq!(Expiry::new(0), None);
    assert_eq!(Expiry::new(1).map(Expiry::get), Some(1));
    assert_eq!(
        Expiry::new(253_402_300_799).map(Expiry::get),
        Some(253_402_300_799)
    );
    assert_eq!(Expiry::new(253_402_300_800), None);
}

/// The export writes the mark of each record with an expiry time, served or off, after its
/// `;refreshed=` mark and before its comment, and never on the SOA or an ANAME. Breaks: write no
/// expiry in `write_end`, and the literal fails; write the comment of a line with an expiry mark
/// alone after `; `, and the line of `old` fails.
#[test]
fn the_export_writes_the_mark() {
    let a = RecordType::A;
    let zone = noted(
        keyed(
            "www IN A 192.0.2.8 ;refreshed=2026-10-21T12:00:00Z\nguest IN A 192.0.2.9\n\
             ;off old IN A 192.0.2.11\n",
            true,
        ),
        &[
            ("www", a, Some("test page"), Some(DECEMBER)),
            ("guest", a, None, Some(DECEMBER)),
            ("old", a, Some("before the move"), Some(DECEMBER)),
        ],
    );
    let expected = "$ORIGIN home.arpa.\n\
                    $TTL 300\n\
                    @     IN SOA ns.home.arpa. admin.home.arpa. (\n\
                    \x20            1          ; serial\n\
                    \x20            3600       ; refresh\n\
                    \x20            600        ; retry\n\
                    \x20            604800     ; expire\n\
                    \x20            300        ; minimum\n\
                    \x20            )\n\
                    @     IN NS  ns.home.arpa.\n\
                    guest IN A   192.0.2.9 ;expires=2026-12-01T00:00:00Z\n\
                    ns    IN A   192.0.2.1\n\
                    ;off old IN A 192.0.2.11 ;expires=2026-12-01T00:00:00Z before the move\n\
                    www   IN A   192.0.2.8 ;refreshed=2026-10-21T12:00:00Z ;expires=2026-12-01T00:00:00Z test page\n";
    assert_eq!(zone.export(), expected);
}

/// Where the export writes a mark, in a zone with the key, a word of the comment that starts
/// `;expires=` or `;refreshed=` goes out with a space after its `;`, so it reads as no mark. A zone
/// takes such a comment where a file with no mark held it and a change then gave its record an
/// expiry time. With no mark on the line, the comment stays as it is. In a zone without the key a
/// word `;expires=` is comment wherever it stands, so it stays as it is too. Breaks: take `expiry`
/// as false in `Zone::comment_as_written`, and `www` keeps `;expires=x`; take it as true, and the
/// zone without the key writes the word with a space.
#[test]
fn a_comment_that_would_read_as_a_mark_is_written_with_a_space() {
    let a = RecordType::A;
    let text = Some("a ;expires=x b ;refreshed=y");
    let zone = noted(
        keyed("www IN A 192.0.2.8\nnas IN A 192.0.2.9\n", true),
        &[("www", a, text, Some(DECEMBER)), ("nas", a, text, None)],
    );
    let exported = zone.export();
    assert!(
        exported.contains(
            "www IN A   192.0.2.8 ;expires=2026-12-01T00:00:00Z a ; expires=x b ; refreshed=y\n"
        ),
        "{exported}"
    );
    assert!(
        exported.contains("nas IN A   192.0.2.9 ; a ;expires=x b ;refreshed=y\n"),
        "{exported}"
    );
    assert_eq!(zone.respaced(), vec![held(&zone, "www", a)]);
    assert!(exported.len() as u64 <= zone.text_bound());
    let plain = noted(
        keyed("www IN A 192.0.2.8\n", false),
        &[("www", a, text, Some(DECEMBER))],
    );
    assert!(
        plain
            .export()
            .contains(";expires=2026-12-01T00:00:00Z a ;expires=x b ; refreshed=y\n"),
        "{}",
        plain.export()
    );
    assert_eq!(plain.respaced().len(), 1);
}

/// The bound of ADR-094 counts 32 octets for each record with an expiry time, served or off, as
/// for a time of aging, and a change counts them where a record leaves. Breaks: count no expiry in
/// `Notes::text_bound`, and the bound does not move.
#[test]
fn the_bound_counts_each_expiry_time() {
    let a = RecordType::A;
    let lines = "www IN A 192.0.2.8\n;off old IN A 192.0.2.11\n";
    let bare = keyed(lines, true);
    let timed = noted(
        keyed(lines, true),
        &[
            ("www", a, None, Some(DECEMBER)),
            ("old", a, None, Some(DECEMBER)),
        ],
    );
    assert_eq!(timed.text_bound(), bare.text_bound() + 64);
    assert!(timed.export().len() as u64 <= timed.text_bound());
    let www = held(&timed, "www", a).clone();
    let gone = Change {
        removed: vec![www.clone()],
        ..Change::default()
    };
    let before = timed.text_bound();
    let after = gone.text_bound_after(&timed, before).unwrap();
    assert_eq!(before - after, Zone::record_text_bound(&www, None) + 32);
}

/// The expiry time follows its record through a change, as its comment does: a new lifetime and
/// a turn off keep it, and a record that leaves the zone loses it. The zone keeps the key through
/// each replay, so its export writes the words of a comment by it. Breaks: leave
/// `zone.record_expiry` out of the zone after a change in `update.rs`, and the replayed zone has
/// no key; drop the expiry time in `Notes::new`, and the replay loses it.
#[test]
fn the_expiry_time_and_the_key_follow_the_zone_through_a_change() {
    let zone = noted(
        keyed("www 60 IN A 192.0.2.8\n", true),
        &[("www", RecordType::A, Some("the web"), Some(DECEMBER))],
    );
    assert!(zone.record_expiry());
    assert!(!with("").record_expiry());
    let www = held(&zone, "www", RecordType::A).clone();
    let longer = dns_proto::Record {
        ttl: dns_proto::Ttl::new(600).unwrap(),
        ..www.clone()
    };
    let retimed = zone
        .replay(&super::moving(
            &zone,
            Change {
                removed: vec![www.clone()],
                added: vec![longer.clone()],
                ..Change::default()
            },
        ))
        .unwrap();
    assert!(retimed.record_expiry());
    assert_eq!(expiry(&retimed, "www", RecordType::A), Some(DECEMBER));
    let off = retimed
        .replay(&super::moving(
            &retimed,
            Change {
                removed: vec![longer.clone()],
                off_added: vec![longer.clone()],
                ..Change::default()
            },
        ))
        .unwrap();
    assert_eq!(expiry(&off, "www", RecordType::A), Some(DECEMBER));
    let gone = off
        .replay(&super::moving(
            &off,
            Change {
                off_removed: vec![longer.clone()],
                ..Change::default()
            },
        ))
        .unwrap();
    assert!(gone.notes().is_empty());
    assert!(gone.record_expiry());
}
