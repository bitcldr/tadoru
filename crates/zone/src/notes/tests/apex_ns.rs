//! The rule of the NS record of the apex with no expiry time in the read of files, the replay of
//! a frame and the fold of a run (ADR-334 point 5, task 11 of
//! `11-console-parity/01-zone-editing.md`, reviews NE-P-003 and Q4 of its plan pass).

use crate::journal::{Noted, Transaction};
use crate::{Change, Expiry, Files, Notes, ReplayError, Zone, ZoneError, ZoneId};
use dns_proto::{Class, Name, RData, Record, Ttl};

/// 2027-01-15T08:00:00Z, the time of each mark here.
const LATER: u64 = 1_800_000_000;

/// The head of a zone whose NS `ns` has an expiry time and `ns2` has none.
const TIMED: &str = "$TTL 300\n@ IN SOA ns admin 1 3600 600 604800 300\n\
                     @ IN NS ns ;expires=2027-01-15T08:00:00Z\n@ IN NS ns2\n\
                     ns IN A 192.0.2.1\nns2 IN A 192.0.2.2\n";

fn apex() -> Name<'static> {
    Name::from_text("home.arpa").unwrap()
}

/// The zone of `text`, read with `record_expiry` where `keyed` says so.
fn read(text: &str, keyed: bool) -> Result<Zone, ZoneError> {
    let files = Files::one(text).with_record_expiry(keyed);
    Zone::read_files(ZoneId::new("home-arpa").unwrap(), apex(), &files)
}

/// The NS record of the apex that names `server`, a name of the zone.
fn ns(server: &str) -> Record<'static> {
    let target = Name::from_text(&format!("{server}.home.arpa")).unwrap();
    Record::new(apex(), Class::IN, Ttl::new(300).unwrap(), RData::Ns(target))
}

/// The SOA of the zone of these tests at `serial`.
fn soa(zone: &Zone, serial: u32) -> Record<'static> {
    let mut soa = zone.soa().clone();
    soa.serial = serial;
    Record::new(apex(), Class::IN, Ttl::new(300).unwrap(), RData::Soa(soa))
}

/// The expiry time of the NS that names `server` in `zone`.
fn expiry(zone: &Zone, server: &str) -> Option<u64> {
    zone.expiry_of(&ns(server)).map(Expiry::get)
}

/// A note of the NS that names `server`: an expiry time, or a clear for `None`.
fn noted(server: &str, expiry: Option<u64>) -> Noted {
    Noted {
        record: ns(server),
        notes: expiry.and_then(|time| Notes::new(None, Expiry::new(time))),
    }
}

/// The frame `sequence` of a change of `removed`, `added` and `notes`, from the serial `from` to
/// `to`.
fn frame(
    sequence: u64,
    (from, to): (u32, u32),
    removed: Vec<Record<'static>>,
    added: Vec<Record<'static>>,
    notes: Vec<Noted>,
) -> Transaction {
    let change = Change {
        removed,
        added,
        ..Change::default()
    }
    .with_notes(notes)
    .unwrap();
    Transaction::change(sequence, (from, to), 1, [7; 16], &change).unwrap()
}

/// The frame of notes alone that gives `ns2` an expiry time, so no NS of the apex is left
/// without one.
fn ns2_timed(sequence: u64) -> Transaction {
    frame(
        sequence,
        (1, 1),
        Vec::new(),
        Vec::new(),
        vec![noted("ns2", Some(LATER))],
    )
}

/// The refusal of a replay at `sequence` for the rule.
fn broken_at(sequence: u64) -> ReplayError {
    ReplayError::Broken {
        sequence,
        error: ZoneError::ApexNsExpiry {
            id: ZoneId::new("home-arpa").unwrap(),
            apex: apex(),
        },
    }
}

/// With the key, a zone whose every NS of the apex has an expiry time is refused, and one NS
/// without a mark reads. Break: take the check out of `Zone::from_file`.
#[test]
fn the_reader_refuses_an_apex_whose_every_ns_has_an_expiry_time() {
    let zone = read(TIMED, true).unwrap();
    assert_eq!(
        (expiry(&zone, "ns"), expiry(&zone, "ns2")),
        (Some(LATER), None)
    );
    let both = TIMED.replace(
        "@ IN NS ns2\n",
        "@ IN NS ns2 ;expires=2027-01-15T08:00:00Z\n",
    );
    let refused = read(&both, true).unwrap_err();
    assert_eq!(
        refused,
        ZoneError::ApexNsExpiry {
            id: ZoneId::new("home-arpa").unwrap(),
            apex: apex(),
        }
    );
    assert_eq!(
        refused.to_string(),
        "zone home-arpa serves no NS record at home.arpa. without an expiry time, and the apex \
         keeps one, so that no expiry time takes the last name server of the zone"
    );
}

/// An NS record turned off serves nothing, so a timeless NS turned off beside served NS that all
/// have an expiry time is refused. Break: count the records turned off in
/// `check_apex_ns_expiry`.
#[test]
fn an_ns_turned_off_does_not_count() {
    let off = TIMED.replace("@ IN NS ns2\n", ";off @ IN NS ns2\n");
    assert!(matches!(
        read(&off, true),
        Err(ZoneError::ApexNsExpiry { .. })
    ));
}

/// The control: without the key both marks are the text of a comment, so the zone reads and holds
/// no expiry time. Break: read the marks of the text in the check in place of the expiry times.
#[test]
fn without_the_key_the_marks_are_comments() {
    let both = TIMED.replace(
        "@ IN NS ns2\n",
        "@ IN NS ns2 ;expires=2027-01-15T08:00:00Z\n",
    );
    let zone = read(&both, false).unwrap();
    assert_eq!((expiry(&zone, "ns"), expiry(&zone, "ns2")), (None, None));
}

/// A frame that leaves no NS of the apex without an expiry time is damage, one by one and in a
/// run: a frame of notes alone that gives `ns2` its time, and a frame that removes `ns2`. Breaks:
/// drop the check from `with_records_off_and_notes`, and both replay; check before the notes of
/// the frame, and the first one replays.
#[test]
fn a_frame_that_breaks_the_rule_is_damage() {
    let zone = read(TIMED, true).unwrap();
    let noted = ns2_timed(1);
    assert_eq!(zone.replay(&noted).unwrap_err(), broken_at(1));
    assert_eq!(zone.replay_all([&noted]).unwrap_err(), broken_at(1));
    let removed = frame(
        1,
        (1, 2),
        vec![ns("ns2"), soa(&zone, 1)],
        vec![soa(&zone, 2)],
        vec![],
    );
    assert_eq!(zone.replay(&removed).unwrap_err(), broken_at(1));
    assert_eq!(zone.replay_all([&removed]).unwrap_err(), broken_at(1));
}

/// A frame that removes `ns2` and clears the expiry time of `ns` in its notes holds the rule
/// once its notes apply, so it replays, one by one and folded. Break: check the rule in
/// `with_records_off_and_notes` before the notes of the frame.
#[test]
fn a_frame_whose_notes_mend_its_removal_replays() {
    let zone = read(TIMED, true).unwrap();
    let mended = frame(
        1,
        (1, 2),
        vec![ns("ns2"), soa(&zone, 1)],
        vec![soa(&zone, 2)],
        vec![noted("ns", None)],
    );
    let one = zone.replay(&mended).unwrap();
    assert_eq!(expiry(&one, "ns"), None);
    assert_eq!(one.notes(), Vec::new());
    assert_eq!(zone.replay_all([&mended]).unwrap(), one);
}

/// Frame A gives `ns2` its time and frame B clears it. A alone is refused, one by one and folded.
/// The whole run folds to the zone that its end holds, as every rule of a zone runs on the zone at
/// the end of a fold, with the notes and the records exact. A run whose last frame breaks the rule
/// names that frame, and a run that breaks it at A and never mends it names A (review NE-P-003).
/// Breaks: check the rule inside each step of the fold, and the run of A and B is refused; skip
/// the check in the fold, and the run of A and a frame of an address folds.
#[test]
fn a_run_folds_where_its_end_holds_the_rule() {
    let zone = read(TIMED, true).unwrap();
    let (a, b) = (
        ns2_timed(1),
        frame(2, (1, 1), Vec::new(), Vec::new(), vec![noted("ns2", None)]),
    );
    assert_eq!(zone.replay(&a).unwrap_err(), broken_at(1));
    assert_eq!(zone.replay_all([&a]).unwrap_err(), broken_at(1));
    let folded = zone.replay_all([&a, &b]).unwrap();
    assert_eq!(
        (expiry(&folded, "ns"), expiry(&folded, "ns2")),
        (Some(LATER), None)
    );
    assert_eq!(folded.notes(), zone.notes());
    assert_eq!(folded.records(), zone.records());

    let first = frame(1, (1, 1), Vec::new(), Vec::new(), vec![noted("ns", None)]);
    let fine = zone.replay(&first).unwrap();
    assert_eq!(expiry(&fine, "ns"), None);
    let both_timed = frame(
        2,
        (1, 1),
        Vec::new(),
        Vec::new(),
        vec![noted("ns", Some(LATER)), noted("ns2", Some(LATER))],
    );
    assert_eq!(
        zone.replay_all([&first, &both_timed]).unwrap_err(),
        broken_at(2)
    );

    let host = Record::new(
        Name::from_text("note.home.arpa").unwrap(),
        Class::IN,
        Ttl::new(300).unwrap(),
        RData::A(std::net::Ipv4Addr::new(192, 0, 2, 9)),
    );
    let later = frame(
        2,
        (1, 2),
        vec![soa(&zone, 1)],
        vec![soa(&zone, 2), host],
        vec![],
    );
    assert_eq!(zone.replay_all([&a, &later]).unwrap_err(), broken_at(1));
}

/// Inside `without_apex_ns_expiry` the reader takes a zone that breaks the rule, and only there:
/// after it returns, after a panic inside it, after a nested call, and on another thread inside
/// it, the rule holds. Breaks: no drop guard, and the read after the panic takes the zone; a
/// global in place of a thread-local, and the other thread takes it.
#[test]
fn the_hook_lifts_the_rule_on_its_thread_alone_and_puts_it_back() {
    let both = TIMED.replace(
        "@ IN NS ns2\n",
        "@ IN NS ns2 ;expires=2027-01-15T08:00:00Z\n",
    );
    let refused = |text: &str| matches!(read(text, true), Err(ZoneError::ApexNsExpiry { .. }));
    assert!(refused(&both));
    crate::testing::without_apex_ns_expiry(|| {
        assert!(read(&both, true).is_ok());
        crate::testing::without_apex_ns_expiry(|| assert!(read(&both, true).is_ok()));
        assert!(
            read(&both, true).is_ok(),
            "the nested call puts back what it found"
        );
        let other = both.clone();
        let seen = std::thread::spawn(move || {
            matches!(read(&other, true), Err(ZoneError::ApexNsExpiry { .. }))
        })
        .join()
        .unwrap();
        assert!(seen, "another thread still checks");
    });
    assert!(refused(&both));
    let panicked = std::panic::catch_unwind(|| {
        crate::testing::without_apex_ns_expiry(|| panic!("inside the hook"));
    });
    assert!(panicked.is_err());
    assert!(
        refused(&both),
        "the drop guard puts the rule back after a panic"
    );
}
