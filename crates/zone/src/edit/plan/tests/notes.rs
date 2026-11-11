//! The list `notes` of a record change (ADR-334 point 8, task 12b of
//! `11-console-parity/01-zone-editing.md`): what a note does to the notes of its record, the serial
//! of a change of notes alone, and each refusal of a note under the lock.

use super::*;

use crate::edit::{Note, NoteField, Replace};
use crate::{Expiry, Files, RecordComment};

/// 2027-01-15T08:00:00Z, the time of each mark `;expires=` of these tests.
const MARKED: u64 = 1_800_000_000;

/// The time of the lock in these tests, after [`MARKED`].
const NOW: u64 = 1_900_000_000;

/// The zone of [`ZONE`] with a comment on `nas .6`, an expiry time on `www .10` and on the record
/// `gone .9` turned off, read with `record_expiry` where `keyed` says so.
fn noted(keyed: bool) -> Zone {
    let text = ZONE
        .replacen(
            "nas 300 IN A 192.0.2.6\n",
            "nas 300 IN A 192.0.2.6 ; the NAS\n",
            1,
        )
        .replacen(
            "www 600 IN A 192.0.2.10\n",
            "www 600 IN A 192.0.2.10 ;expires=2027-01-15T08:00:00Z\n",
            1,
        )
        .replacen(
            ";off gone IN A 192.0.2.9\n",
            ";off gone IN A 192.0.2.9 ;expires=2027-01-15T08:00:00Z\n",
            1,
        );
    let text = match keyed {
        true => text,
        false => text.replace(" ;expires=2027-01-15T08:00:00Z", ""),
    };
    let files = Files::one(&text).with_record_expiry(keyed);
    Zone::read_files(ZoneId::new("home-arpa").unwrap(), name("home.arpa"), &files).unwrap()
}

fn note(item: Item, comment: NoteField<String>, expires_at: NoteField<u64>) -> Note {
    Note {
        item,
        comment,
        expires_at,
    }
}

fn set(text: &str) -> NoteField<String> {
    NoteField::Set(String::from(text))
}

fn edit_at(zone: &Zone, lists: Lists, now: u64) -> Result<Edited, EditError> {
    zone.edit(
        &Edit::new(lists).unwrap(),
        SerialScheme::Increment,
        AddLifetimes::new(ttl(3600)),
        SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(now),
    )
}

fn applied_at(zone: &Zone, lists: Lists) -> (Zone, Outcomes, crate::Change) {
    match edit_at(zone, lists, NOW).unwrap() {
        Edited::Applied { applied, outcomes } => (applied.zone, outcomes, applied.change),
        Edited::Unchanged { .. } => panic!("unchanged"),
    }
}

fn refusal_at(zone: &Zone, lists: Lists) -> EditRefusal {
    match edit_at(zone, lists, NOW) {
        Err(EditError::Refused(refusal)) => refusal,
        other => panic!("{other:?}"),
    }
}

fn notes_only(notes: Vec<Note>) -> Lists {
    Lists {
        notes,
        ..Lists::default()
    }
}

/// A note sets, keeps and clears each field, and one whose result the record has is in effect. A
/// change of notes alone keeps the serial, and its frame replays at an equal serial to the zone
/// after. Break: move the serial for a change of notes alone.
#[test]
fn a_note_sets_keeps_and_clears_and_notes_alone_keep_the_serial() {
    let zone = noted(true);
    let lists = notes_only(vec![
        // The comment set, the time kept: acts.
        note(item("nas", 6), set("the NAS in the hall"), NoteField::Keep),
        // The time cleared, the comment kept (none): acts.
        note(item("www", 10), NoteField::Keep, NoteField::Clear),
        // The comment that the record has, set again: in effect.
        note(item("ns", 1), NoteField::Clear, NoteField::Keep),
    ]);
    let (after, outcomes_of, change) = applied_at(&zone, lists);
    assert_eq!(
        outcomes(&outcomes_of),
        [
            (EditList::Notes, Outcome::Acted),
            (EditList::Notes, Outcome::Acted),
            (EditList::Notes, Outcome::InEffect),
        ]
    );
    let nas = a("nas", 6, 300);
    assert_eq!(
        after.comment_of(&nas).map(RecordComment::as_str),
        Some("the NAS in the hall")
    );
    assert_eq!(after.notes_of(&a("www", 10, 600)), None);
    assert_eq!(after.soa().serial, zone.soa().serial, "notes alone");
    assert!(change.removed.is_empty() && change.added.is_empty());
    assert_eq!(change.notes().len(), 2);
    let serial = zone.soa().serial;
    let frame = Transaction::change(1, (serial, serial), 0, [0; 16], &change).unwrap();
    assert_eq!(zone.replay(&frame).unwrap(), after);
    // The same notes again are in effect, and so the request is unchanged.
    let again = notes_only(vec![note(
        item("nas", 6),
        set("the NAS in the hall"),
        NoteField::Keep,
    )]);
    assert!(matches!(
        edit_at(&after, again, NOW),
        Ok(Edited::Unchanged { .. })
    ));
}

/// A note of a record that the same request adds gives it its notes, and an add that no note names
/// has none. A note of a record that the request turns off goes with it to the list. The serial
/// moves once. Break: judge a note against the records before the request alone (`absent`).
#[test]
fn a_note_names_a_record_that_the_request_adds_or_turns_off() {
    let zone = noted(true);
    let lists = Lists {
        add: vec![add("n1", 30, None), add("n2", 31, None)],
        turn_off: vec![sent(item("www", 13))],
        notes: vec![
            note(item("n1", 30), set("new"), NoteField::Set(NOW + 60)),
            note(item("www", 13), set("parked"), NoteField::Keep),
        ],
        ..Lists::default()
    };
    let (after, outcomes_of, _) = applied_at(&zone, lists);
    assert!(
        outcomes_of
            .lines()
            .iter()
            .all(|(_, o)| *o == Outcome::Acted)
    );
    let added = a("n1", 30, 3600);
    assert_eq!(
        after.comment_of(&added).map(RecordComment::as_str),
        Some("new")
    );
    assert_eq!(after.expiry_of(&added).map(Expiry::get), Some(NOW + 60));
    assert_eq!(after.notes_of(&a("n2", 31, 3600)), None);
    let parked = after
        .turned_off()
        .iter()
        .find(|record| record.rdata == RData::A([192, 0, 2, 13].into()))
        .unwrap();
    assert_eq!(
        after.comment_of(parked).map(RecordComment::as_str),
        Some("parked")
    );
    assert_eq!(after.soa().serial, zone.soa().serial + 1);
}

/// The refusals of a note under the lock, each with its list and its index: `outside-zone`,
/// `absent` (a record that a removal takes, that a replace takes, and that the zone does not
/// hold), and `expiry-off` in a zone without the key, with the zone with the key as the control.
/// Break, one at a time: leave the removals out of what a note can name, and drop the check of the
/// key.
#[test]
fn a_note_of_a_record_that_the_request_does_not_leave_is_refused() {
    let zone = noted(true);
    let first = line(EditList::Notes, 0);
    let outside = notes_only(vec![note(
        Item::new(name("www.example.org"), RData::A([192, 0, 2, 1].into())),
        set("x"),
        NoteField::Keep,
    )]);
    assert_eq!(
        refusal_at(&zone, outside),
        EditRefusal::OutsideZone { line: first }
    );
    let not_held = notes_only(vec![note(item("www", 99), set("x"), NoteField::Keep)]);
    assert_eq!(
        refusal_at(&zone, not_held),
        EditRefusal::Absent { line: first }
    );
    let removed = Lists {
        remove: vec![sent(item("nas", 6))],
        notes: vec![note(item("nas", 6), set("x"), NoteField::Keep)],
        ..Lists::default()
    };
    assert_eq!(
        refusal_at(&zone, removed),
        EditRefusal::Absent { line: first }
    );
    let taken = Lists {
        add: vec![add("www", 10, None)],
        replace: vec![Replace {
            owner: name("www.home.arpa"),
            rtype: RecordType::A,
        }],
        notes: vec![note(item("www", 13), set("x"), NoteField::Keep)],
        ..Lists::default()
    };
    assert_eq!(
        refusal_at(&zone, taken),
        EditRefusal::Absent { line: first }
    );
    let timed = || {
        notes_only(vec![note(
            item("nas", 6),
            NoteField::Keep,
            NoteField::Set(NOW + 60),
        )])
    };
    assert_eq!(
        refusal_at(&noted(false), timed()),
        EditRefusal::ExpiryOff { line: first }
    );
    let (after, _, _) = applied_at(&zone, timed());
    assert_eq!(
        after.expiry_of(&a("nas", 6, 300)).map(Expiry::get),
        Some(NOW + 60)
    );
    // A clear of a time in a zone without the key is in effect, and no refusal.
    let cleared = notes_only(vec![note(
        item("nas", 6),
        NoteField::Keep,
        NoteField::Clear,
    )]);
    assert!(matches!(
        edit_at(&noted(false), cleared, NOW),
        Ok(Edited::Unchanged { .. })
    ));
}

/// Decision 480: a time that a note keeps, or sets to the time that the record has, is not judged
/// against the clock, so the comment of a record past its time changes, served or turned off. A
/// note that sets another time at or before `now` is `expiry-time`, and one after it acts. Break:
/// judge every time that a note sets.
#[test]
fn an_expiry_time_that_a_note_does_not_change_is_not_judged() {
    let zone = noted(true);
    for record in [item("www", 10), item("gone", 9)] {
        for expires_at in [NoteField::Keep, NoteField::Set(MARKED)] {
            let lists = notes_only(vec![note(record.clone(), set("still here"), expires_at)]);
            let (after, outcomes_of, _) = applied_at(&zone, lists);
            assert!(!outcomes_of.unchanged());
            let held = after
                .holds()
                .chain(after.turned_off())
                .find(|held| held.rdata == *record.rdata())
                .unwrap();
            assert_eq!(after.expiry_of(held).map(Expiry::get), Some(MARKED));
            assert_eq!(
                after.comment_of(held).map(RecordComment::as_str),
                Some("still here")
            );
        }
        for past in [MARKED - 1, MARKED + 1, NOW] {
            let lists = notes_only(vec![note(record.clone(), set("x"), NoteField::Set(past))]);
            assert_eq!(
                refusal_at(&zone, lists),
                EditRefusal::ExpiryTime {
                    line: line(EditList::Notes, 0)
                },
                "{past}"
            );
        }
        let later = notes_only(vec![note(
            record.clone(),
            NoteField::Keep,
            NoteField::Set(NOW + 1),
        )]);
        let (after, _, _) = applied_at(&zone, later);
        let held = after
            .holds()
            .chain(after.turned_off())
            .find(|held| held.rdata == *record.rdata())
            .unwrap();
        assert_eq!(after.expiry_of(held).map(Expiry::get), Some(NOW + 1));
    }
}

/// The zone of [`ZONE`] with the key and no expiry time, so `ns` and `ns2` are the NS records of
/// the apex without one.
fn keyed_plain() -> Zone {
    let files = Files::one(ZONE).with_record_expiry(true);
    Zone::read_files(ZoneId::new("home-arpa").unwrap(), name("home.arpa"), &files).unwrap()
}

/// A note that leaves no NS of the apex without an expiry time is `apex-ns-expiry`, and names the
/// note of the lowest rank among those that set a time on an NS that the apex serves after, in
/// each order sent (review ZR-P-001). A note that clears a time mends a removal. Break: name the
/// first note sent.
#[test]
fn a_note_that_times_the_last_ns_of_the_apex_is_named() {
    let zone = keyed_plain();
    let timed = |server: &str| note(ns_item(server), NoteField::Keep, NoteField::Set(NOW + 60));
    let after = applied_at(&zone, notes_only(vec![timed("ns2")])).0;
    assert_eq!(
        after
            .expiry_of(&Record::new(
                name("home.arpa"),
                Class::IN,
                ttl(300),
                RData::Ns(name("ns2.home.arpa"))
            ))
            .map(Expiry::get),
        Some(NOW + 60)
    );
    let both = |order: [&str; 2]| {
        let lists = notes_only(vec![
            note(item("nas", 6), set("x"), NoteField::Keep),
            timed(order[0]),
            timed(order[1]),
        ]);
        let edit = Edit::new(lists.clone()).unwrap();
        let refusal = refusal_at(&zone, lists);
        let EditRefusal::ApexNsExpiry { line: Some(named) } = refusal else {
            panic!("{refusal:?}");
        };
        edit.text(named).unwrap().into_owned()
    };
    let named = both(["ns", "ns2"]);
    assert_eq!(named, both(["ns2", "ns"]));
    assert!(
        named.starts_with("home.arpa. IN NS ns.home.arpa. "),
        "{named}"
    );
    // With a time on `ns`, a removal of `ns2` names no note, and a note that clears the time of
    // `ns` mends it.
    let removal = || Lists {
        remove: vec![sent(ns_item("ns2"))],
        ..Lists::default()
    };
    let with_ns = applied_at(&zone, notes_only(vec![timed("ns")])).0;
    assert_eq!(
        refusal_at(&with_ns, removal()),
        EditRefusal::ApexNsExpiry { line: None }
    );
    let mended = Lists {
        notes: vec![note(ns_item("ns"), NoteField::Keep, NoteField::Clear)],
        ..removal()
    };
    assert!(matches!(
        edit_at(&with_ns, mended, NOW),
        Ok(Edited::Applied { .. })
    ));
}

/// The record of a note is the record as the zone after holds it: a record of a set that a replace
/// retimes goes into the frame at the new lifetime (review ZR-P-003). Break: take the lifetime that
/// the zone before served.
#[test]
fn a_note_holds_its_record_at_the_lifetime_of_the_zone_after() {
    let lists = Lists {
        add: vec![add("www", 10, Some(300)), add("www", 13, None)],
        notes: vec![note(item("www", 13), set("kept"), NoteField::Keep)],
        replace: vec![Replace {
            owner: name("www.home.arpa"),
            rtype: RecordType::A,
        }],
        ..Lists::default()
    };
    let zone = noted(false);
    let (after, _, change) = applied_at(&zone, lists);
    let serials = (zone.soa().serial, after.soa().serial);
    let frame = Transaction::change(1, serials, 0, [0; 16], &change).unwrap();
    assert_eq!(frame.noted.len(), 1);
    assert_eq!(frame.noted[0].record.ttl, ttl(300));
    assert_eq!(zone.replay(&frame).unwrap(), after);
}

/// A note counts as a record toward the cap of a change: a set_ttl item of 4,999 records fits, and
/// one more note does not. Break: leave the notes out of the count.
#[test]
fn a_note_counts_toward_the_cap_of_a_change() {
    let zone = big(4_999);
    let retime = |notes: Vec<Note>| Lists {
        set_ttl: vec![set_ttl("big", 60)],
        notes,
        ..Lists::default()
    };
    assert!(matches!(
        edit_on(&zone, retime(Vec::new())),
        Ok(Edited::Applied { .. })
    ));
    let one = note(
        Item::new(name("big.home.arpa"), RData::A([10, 0, 0, 1].into())),
        set("x"),
        NoteField::Keep,
    );
    assert_eq!(
        edit_on(&zone, retime(vec![one]))
            .err()
            .and_then(|error| error.rule()),
        Some("change-too-large")
    );
}

/// A note that keeps the time of an NS of the apex, or moves it, takes no NS without a time away,
/// so where a removal leaves the apex with no NS without a time, the refusal names no line (review
/// ZR-A-001). The control: a note that gives the last NS without a time its first time is named.
/// Break: name each note that sets a time.
#[test]
fn only_a_note_that_gives_an_ns_its_first_time_is_named() {
    let zone = keyed_plain();
    let later = NOW + 60;
    let with_ns = applied_at(
        &zone,
        notes_only(vec![note(
            ns_item("ns"),
            NoteField::Keep,
            NoteField::Set(later),
        )]),
    )
    .0;
    for time in [later, later + 1] {
        let lists = Lists {
            remove: vec![sent(ns_item("ns2"))],
            notes: vec![note(ns_item("ns"), set("x"), NoteField::Set(time))],
            ..Lists::default()
        };
        assert_eq!(
            refusal_at(&with_ns, lists),
            EditRefusal::ApexNsExpiry { line: None },
            "{time}"
        );
    }
    let first = notes_only(vec![
        note(ns_item("ns"), set("x"), NoteField::Set(later)),
        note(ns_item("ns2"), NoteField::Keep, NoteField::Set(later)),
    ]);
    let edit = Edit::new(first.clone()).unwrap();
    let EditRefusal::ApexNsExpiry { line: Some(named) } = refusal_at(&with_ns, first) else {
        panic!("the note of ns2 is named");
    };
    assert!(
        edit.text(named)
            .unwrap()
            .starts_with("home.arpa. IN NS ns2.home.arpa. "),
        "{:?}",
        edit.text(named)
    );
}

/// The note of a record that the same request adds carries the record of the add, in the case of
/// the add and at the lifetime of its set, octet for octet, as the zone after holds it (reviews
/// ZR-001 and ZR-A-002). Break: build the record from the note.
#[test]
fn a_note_of_an_added_record_carries_the_record_of_the_add() {
    let zone = noted(false);
    let added = Item::new(name("New.home.arpa"), RData::A([192, 0, 2, 30].into()));
    let lists = Lists {
        add: vec![Sent {
            item: Add {
                item: added,
                lifetime: None,
            },
            text: String::from("a line"),
        }],
        notes: vec![note(item("new", 30), set("fresh"), NoteField::Keep)],
        ..Lists::default()
    };
    let (after, _, change) = applied_at(&zone, lists);
    let serials = (zone.soa().serial, after.soa().serial);
    let frame = Transaction::change(1, serials, 0, [0; 16], &change).unwrap();
    let wire = |record: &Record<'_>| {
        let mut out = Vec::new();
        record.write(&mut out).unwrap();
        out
    };
    let held = after
        .holds()
        .find(|record| record.rdata == RData::A([192, 0, 2, 30].into()))
        .unwrap();
    let mut wanted = b"\x03New\x04home\x04arpa\x00".to_vec();
    wanted.extend_from_slice(&[0, 1, 0, 1, 0, 0, 0x0e, 0x10, 0, 4, 192, 0, 2, 30]);
    assert_eq!(wire(held), wanted, "the zone after holds the add");
    assert_eq!(frame.noted.len(), 1);
    assert_eq!(wire(&frame.noted[0].record), wanted);
}
