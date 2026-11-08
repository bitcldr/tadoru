//! The notes of a frame of the journal, as this build replays and folds them (ADR-334 point 4,
//! "The notes in the journal" in `11-console-parity/01-zone-editing.md`).
//!
//! No writer of this build writes a note yet, so each frame with notes is made by hand. The notes
//! that each case wants are written out as literal lists, never computed by the code under test.

use std::num::NonZeroU64;

use super::*;
use crate::journal::{Header, JournalId, Noted};
use crate::{Expiry, Notes, RecordComment};

/// A zone with the comment of its SOA, of `www` and of `old`, which is turned off.
const NOTED: &str = "$TTL 300\n@ IN SOA ns admin ( 1 3600 600 604800 300 ) ; authority\n\
                     @ IN NS ns\nns IN A 192.0.2.1\nwww 60 IN A 192.0.2.80 ; the web\n\
                     ;off old 60 IN A 192.0.2.9 ; before the move\nmail IN A 192.0.2.25\n";

/// An expiry time that a mark can hold: 2027-01-15T08:00:00Z.
const LATER: u64 = 1_800_000_000;

fn noted_zone() -> Zone {
    Zone::read(
        ZoneId::new("home-arpa").unwrap(),
        Name::from_text("home.arpa").unwrap(),
        NOTED,
    )
    .unwrap()
}

/// The note of the one record of `line` with `comment` and `expiry`, or a note that clears its
/// notes where it has neither.
fn note(line: &str, comment: Option<&str>, expiry: Option<u64>) -> Noted {
    Noted {
        record: record(line),
        notes: Notes::new(
            comment.map(|text| RecordComment::new(text).unwrap()),
            expiry.map(|seconds| Expiry::new(seconds).unwrap()),
        ),
    }
}

/// The notes of `zone`: one `owner type comment expiry` for each record with notes, in canonical
/// order, with `-` for a part that it lacks.
fn notes(zone: &Zone) -> Vec<String> {
    zone.notes()
        .into_iter()
        .map(|(record, notes)| {
            format!(
                "{} {} {} {}",
                record.name.to_string().to_ascii_lowercase(),
                record.record_type(),
                notes.comment().map_or("-", RecordComment::as_str),
                notes.expiry().map_or(0, Expiry::get),
            )
        })
        .collect()
}

/// A frame at the serial of `zone` that removes nothing and adds `added`, with the notes `noted`.
fn equal(zone: &Zone, added: Vec<Added>, noted: Vec<Noted>) -> Transaction {
    let serial = zone.soa().serial;
    Transaction {
        kind: Kind::Change,
        sequence: 1,
        serial_before: serial,
        serial_after: serial,
        time: 1,
        command: [0; 16],
        removed: Vec::new(),
        added,
        noted,
    }
}

/// `change` on `zone` as a frame that moves the serial, with the notes `noted`, at `sequence`.
fn moving_noted(zone: &Zone, change: Change, noted: Vec<Noted>, sequence: u64) -> Transaction {
    let mut frame = moving(zone, change);
    frame.noted = noted;
    frame.sequence = sequence;
    frame
}

/// A frame with notes, and the notes after it, from [`NOTED`]: it removes `www` at 60 and adds it
/// at 600, adds `nas`, deletes `mail`, and notes `www`, `nas` and `old`, which stays off. A note
/// applies after the removals and the adds: so `www` takes the comment of its note and `nas` its
/// expiry time, and `mail` has none to lose.
fn after_the_adds() -> (Transaction, Vec<String>) {
    let zone = noted_zone();
    let frame = moving_noted(
        &zone,
        Change {
            removed: vec![
                record("www 60 IN A 192.0.2.80"),
                record("mail IN A 192.0.2.25"),
            ],
            added: vec![
                record("www 600 IN A 192.0.2.80"),
                record("nas IN A 192.0.2.10"),
            ],
            ..Change::default()
        },
        vec![
            note("WWW 600 IN A 192.0.2.80", Some("the new web"), None),
            note("nas IN A 192.0.2.10", None, Some(LATER)),
            note("old 60 IN A 192.0.2.9", Some("kept off"), Some(LATER)),
        ],
        1,
    );
    let want = vec![
        format!("nas.home.arpa. A - {LATER}"),
        format!("old.home.arpa. A kept off {LATER}"),
        String::from("www.home.arpa. A the new web 0"),
    ];
    (frame, want)
}

/// A note applies after the removals and the adds of its frame: it names a record that the frame
/// adds, one that it adds again at another lifetime, and one that stays off, and each takes the
/// notes of its note, whole. The fold gives the same zone. A note of a record that the frame
/// removes, of one that the zone never held, of the SOA, and of a record of class CH is damage.
/// Breaks: take no note in `Zone::replay`, and `www` keeps `the web`; check the notes against the
/// zone before the adds, and the note of `nas` is refused; drop the check of the notes in
/// `Zone::onto`, and the note of `mail` is taken.
#[test]
fn a_note_applies_after_the_removals_and_the_adds() {
    let zone = noted_zone();
    assert_eq!(
        notes(&zone),
        [
            "old.home.arpa. A before the move 0",
            "www.home.arpa. A the web 0"
        ]
    );
    let (frame, want) = after_the_adds();
    let after = zone.replay(&frame).unwrap();
    assert_eq!(notes(&after), want);
    assert_eq!(zone.replay_all([&frame]), Ok(after));

    let refused = |noted: Noted| {
        let frame = moving_noted(
            &zone,
            Change {
                removed: vec![record("mail IN A 192.0.2.25")],
                ..Change::default()
            },
            vec![noted],
            1,
        );
        let each = zone.replay(&frame);
        assert_eq!(zone.replay_all([&frame]), each, "the fold");
        each.unwrap_err()
    };
    let not_held = |owner: &str| ReplayError::NotedNotHeld {
        sequence: 1,
        name: Name::from_text(owner).unwrap(),
        rtype: RecordType::A,
    };
    assert_eq!(
        refused(note("mail IN A 192.0.2.25", Some("gone"), None)),
        not_held("mail.home.arpa")
    );
    assert_eq!(
        refused(note("nowhere IN A 203.0.113.1", None, None)),
        not_held("nowhere.home.arpa")
    );
    let mut soa = note("www 60 IN A 192.0.2.80", Some("x"), None);
    soa.record = zone
        .holds()
        .find(|record| record.record_type() == RecordType::SOA)
        .unwrap()
        .clone();
    assert_eq!(refused(soa), ReplayError::NotedSoa { sequence: 1 });
    let mut chaos = note("www 60 IN A 192.0.2.80", Some("x"), None);
    chaos.record.class = Class::CH;
    assert!(matches!(
        refused(chaos),
        ReplayError::Class {
            class: Class::CH,
            ..
        }
    ));
    // The control: the same frame with a note of a record that it keeps replays.
    let kept = moving_noted(
        &zone,
        Change {
            removed: vec![record("mail IN A 192.0.2.25")],
            ..Change::default()
        },
        vec![note("www 60 IN A 192.0.2.80", None, None)],
        1,
    );
    assert_eq!(
        notes(&zone.replay(&kept).unwrap()),
        ["old.home.arpa. A before the move 0"]
    );
}

/// The run of [`a_record_keeps_its_notes_until_it_leaves`] from [`NOTED`], each frame with the
/// notes after it: a frame of notes alone gives `www` a comment and an expiry time; a new lifetime,
/// a turn off and a turn on keep them; a removal takes them, and the add after it brings none back.
fn identity_run() -> Vec<(Transaction, Vec<String>)> {
    let mut zone = noted_zone();
    let (www_60, www_600) = (
        record("www 60 IN A 192.0.2.80"),
        record("www 600 IN A 192.0.2.80"),
    );
    let old = String::from("old.home.arpa. A before the move 0");
    let set = format!("www.home.arpa. A set by the journal {LATER}");
    let steps = vec![
        (None, vec![old.clone(), set.clone()]),
        (
            Some(Change {
                removed: vec![www_60.clone()],
                added: vec![www_600.clone()],
                ..Change::default()
            }),
            vec![old.clone(), set.clone()],
        ),
        (
            Some(Change {
                removed: vec![www_600.clone()],
                off_added: vec![www_600.clone()],
                ..Change::default()
            }),
            vec![old.clone(), set.clone()],
        ),
        (
            Some(Change {
                off_removed: vec![www_600.clone()],
                added: vec![www_600.clone()],
                ..Change::default()
            }),
            vec![old.clone(), set],
        ),
        (
            Some(Change {
                removed: vec![www_600],
                ..Change::default()
            }),
            vec![old.clone()],
        ),
        (
            Some(Change {
                added: vec![www_60],
                ..Change::default()
            }),
            vec![old],
        ),
    ];
    let mut run = Vec::new();
    for ((change, want), sequence) in steps.into_iter().zip(1..) {
        let mut frame = match change {
            None => equal(
                &zone,
                Vec::new(),
                vec![note(
                    "www 60 IN A 192.0.2.80",
                    Some("set by the journal"),
                    Some(LATER),
                )],
            ),
            Some(change) => moving_noted(&zone, change, Vec::new(), sequence),
        };
        frame.sequence = sequence;
        zone = zone.replay(&frame).unwrap();
        run.push((frame, want));
    }
    run
}

/// The notes follow the identity of their record through the frames of a run, as the replay of
/// each frame and the fold of each part of the run give them: a new lifetime, a turn off and a
/// turn on keep the notes of a frame, and a record that leaves loses them, though a later frame
/// adds it again. The comment of the SOA follows the SOA to each serial. Breaks: take no note in
/// `Zone::replay`; take no note away for `left_by` in `Zone::folded`, and the fold of the whole run
/// keeps the comment of `www`.
#[test]
fn a_record_keeps_its_notes_until_it_leaves() {
    let zone = noted_zone();
    let run = identity_run();
    let frames: Vec<Transaction> = run.iter().map(|(frame, _)| frame.clone()).collect();
    let mut at = zone.clone();
    for (count, (frame, want)) in run.iter().enumerate() {
        at = at.replay(frame).unwrap();
        assert_eq!(notes(&at), *want, "after frame {}", frame.sequence);
        assert_eq!(
            zone.replay_all(&frames[..=count]),
            Ok(at.clone()),
            "the fold of frames 1 to {}",
            frame.sequence
        );
        assert_eq!(
            at.soa_comment().map(RecordComment::as_str),
            Some("authority")
        );
    }
    assert_eq!(at.soa().serial, 6);
}

/// A frame keeps its serial where it changes no record: a frame of times alone, of notes alone
/// and of both. Each moves the head and no serial. A frame of notes alone may move the serial too.
/// The controls at an equal serial are refused as before: notes beside a removal, notes beside a
/// new record, and a frame of nothing. Break: keep the serial only for a frame with an add in
/// `Zone::alone`, and the frame of notes alone is refused.
#[test]
fn a_frame_of_times_or_notes_alone_keeps_its_serial() {
    let zone = noted_zone();
    let time = NonZeroU64::new(1_790_000_000);
    let www = |refreshed| Added {
        record: record("www 60 IN A 192.0.2.80"),
        refreshed,
        how: Addition::New,
    };
    let www_note = || note("www 60 IN A 192.0.2.80", Some("timed"), None);
    let www_time = format!("www.home.arpa. A 192.0.2.80 {}", 1_790_000_000);
    let times = |zone: &Zone| -> Vec<String> {
        zone.times()
            .into_iter()
            .map(|(record, time)| format!("{} A {} {}", record.name, record.rdata, time.get()))
            .collect()
    };
    for (label, frame, want_times, want_notes) in [
        (
            "times alone",
            equal(&zone, vec![www(time)], Vec::new()),
            vec![www_time.clone()],
            vec![
                "old.home.arpa. A before the move 0",
                "www.home.arpa. A the web 0",
            ],
        ),
        (
            "notes alone",
            equal(&zone, Vec::new(), vec![www_note()]),
            Vec::new(),
            vec![
                "old.home.arpa. A before the move 0",
                "www.home.arpa. A timed 0",
            ],
        ),
        (
            "both",
            equal(&zone, vec![www(time)], vec![www_note()]),
            vec![www_time.clone()],
            vec![
                "old.home.arpa. A before the move 0",
                "www.home.arpa. A timed 0",
            ],
        ),
    ] {
        let after = zone.replay(&frame).unwrap();
        assert_eq!(after.soa().serial, 1, "{label}");
        assert_eq!(times(&after), want_times, "{label}");
        assert_eq!(notes(&after), want_notes, "{label}");
        assert_eq!(zone.replay_all([&frame]), Ok(after), "{label}: the fold");
    }
    let moved = moving_noted(&zone, Change::default(), vec![www_note()], 1);
    let after = zone.replay(&moved).unwrap();
    assert_eq!(after.soa().serial, 2);
    assert_eq!(
        notes(&after),
        [
            "old.home.arpa. A before the move 0",
            "www.home.arpa. A timed 0"
        ]
    );

    let not_ahead = ReplayError::SerialNotAhead {
        sequence: 1,
        before: 1,
        after: 1,
    };
    let mut removal = equal(&zone, Vec::new(), vec![www_note()]);
    removal.removed.push(Removed {
        record: record("mail IN A 192.0.2.25"),
        how: Removal::Deleted,
    });
    let new = equal(
        &zone,
        vec![Added {
            record: record("nas IN A 192.0.2.10"),
            refreshed: None,
            how: Addition::New,
        }],
        vec![www_note()],
    );
    let nothing = equal(&zone, Vec::new(), Vec::new());
    for (label, frame) in [("removal", removal), ("new", new), ("nothing", nothing)] {
        assert_eq!(zone.replay(&frame), Err(not_ahead.clone()), "{label}");
        assert_eq!(zone.replay_all([&frame]), Err(not_ahead.clone()), "{label}");
    }
}

/// The octets of a frame of `fields` sealed after a header of base 0: its length, the check of the
/// length, the fields and the checksum, as the journal frames each transaction.
fn sealed(fields: &[u8]) -> Vec<u8> {
    let mut bytes = Vec::new();
    Header {
        zone: ZoneId::new("home-arpa").unwrap(),
        id: JournalId::new([1; 16]),
        base: 0,
        base_checksum: [0; 32],
        replacement: None,
    }
    .write(&mut bytes);
    let length = u32::try_from(fields.len() + 32).unwrap().to_be_bytes();
    let start = bytes.len();
    bytes.extend_from_slice(&length);
    bytes.extend_from_slice(&blake3::hash(&length).as_bytes()[..4]);
    bytes.extend_from_slice(fields);
    let checksum = *blake3::hash(&bytes[start..]).as_bytes();
    bytes.extend_from_slice(&checksum);
    bytes
}

/// A frame of times alone as the writer before ADR-334 wrote it, written out by hand: a change of
/// sequence 1 at serial 1 to 1, at the time 1, of command 0, that removes nothing and adds
/// `www.home.arpa 60 IN A 192.0.2.80` as new with the time 1,790,000,000, and holds no section of
/// notes. It reads with no note, and it replays and folds as before: it sets the time of `www`,
/// keeps the serial and the comments. Break: keep the serial only for a frame with a note in
/// `Zone::alone`, and it is refused.
#[test]
fn a_literal_frame_of_times_alone_of_today_replays_and_folds_as_before() {
    let fields = concat!(
        "00",                               // a change
        "0000000000000001",                 // its sequence
        "00000001",                         // the serial before
        "00000001",                         // the serial after
        "0000000000000001",                 // the time
        "00000000000000000000000000000000", // the command
        "00000000",                         // no removal
        "00000001",                         // one add:
        "037777770468",                     // www.home.arpa
        "6f6d650461727061",
        "00",
        "0001", // A
        "0001", // IN
        "0000003c",
        "0004",
        "c0000250",         // 192.0.2.80
        "000000006ab13b80", // 1,790,000,000
        "00",               // as new
    );
    let fields: Vec<u8> = (0..fields.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&fields[at..at + 2], 16).unwrap())
        .collect();
    let reading = crate::journal::read(&sealed(&fields)).unwrap();
    let frames: Vec<Transaction> = reading
        .transactions
        .into_iter()
        .map(|(transaction, _)| transaction)
        .collect();
    assert_eq!(frames.len(), 1);
    assert!(frames[0].noted.is_empty());
    let zone = noted_zone();
    let after = zone.replay(&frames[0]).unwrap();
    assert_eq!(after.soa().serial, 1);
    assert_eq!(
        after
            .times()
            .into_iter()
            .map(|(record, time)| format!("{} {}", record.name, time.get()))
            .collect::<Vec<_>>(),
        ["www.home.arpa. 1790000000"]
    );
    assert_eq!(
        notes(&after),
        [
            "old.home.arpa. A before the move 0",
            "www.home.arpa. A the web 0"
        ]
    );
    assert_eq!(zone.replay_all(&frames), Ok(after));
}

/// The comment of the SOA follows the SOA across each move of the serial, in the journal read
/// back from its octets: the zone after the fold and after the replay one by one holds it, its
/// export writes it after the `)` of the SOA, and the export reads back with it. Break: keep no
/// comment of the SOA in `with_records_and_off`, and the replay one by one loses it.
#[test]
fn the_comment_of_the_soa_follows_each_move_of_the_serial() {
    let zone = noted_zone();
    let run = identity_run();
    let mut bytes = Vec::new();
    Header {
        zone: ZoneId::new("home-arpa").unwrap(),
        id: JournalId::new([1; 16]),
        base: 0,
        base_checksum: [0; 32],
        replacement: None,
    }
    .write(&mut bytes);
    for (frame, _) in &run {
        frame.write(&mut bytes).unwrap();
    }
    let reading = crate::journal::read(&bytes).unwrap();
    let frames: Vec<Transaction> = reading
        .transactions
        .into_iter()
        .map(|(transaction, _)| transaction)
        .collect();
    let head = zone.replay_all(&frames).unwrap();
    assert_eq!(one_by_one(&zone, &frames), Ok(head.clone()));
    assert_eq!(head.soa().serial, 6);
    assert_eq!(
        head.soa_comment().map(RecordComment::as_str),
        Some("authority")
    );
    let text = head.export();
    assert!(
        text.lines()
            .any(|line| line.trim_start() == ") ; authority"),
        "{text}"
    );
    let again = Zone::read(
        ZoneId::new("home-arpa").unwrap(),
        Name::from_text("home.arpa").unwrap(),
        &text,
    )
    .unwrap();
    assert_eq!(again.soa().serial, 6);
    assert_eq!(
        again.soa_comment().map(RecordComment::as_str),
        Some("authority")
    );
    assert_eq!(notes(&again), notes(&head));
}

/// A fold copies the notes of the zone that it starts from once, into the zone that it builds,
/// and each note of the run once: here 50 comments of the files and 10 notes of the frames, with
/// no copy of the notes of the files for the run itself (review NR-A-001). The zone that it gives
/// is the zone of the replay one by one. Break: start the map of the run from a copy of the notes
/// of the zone, and the fold copies 110.
#[test]
fn a_fold_copies_the_notes_once() {
    let lines: String = (1..=50)
        .map(|at| format!("h{at} IN A 192.0.2.{at} ; host {at}\n"))
        .collect();
    let zone = Zone::read(
        ZoneId::new("home-arpa").unwrap(),
        Name::from_text("home.arpa").unwrap(),
        &format!("$TTL 300\n@ IN SOA ns admin 1 3600 600 604800 300\n@ IN NS ns\n{lines}"),
    )
    .unwrap();
    let mut at = zone.clone();
    let mut frames = Vec::new();
    for step in 1..=10u64 {
        let frame = moving_noted(
            &at,
            Change::default(),
            vec![note(
                &format!("h{step} IN A 192.0.2.{step}"),
                Some("new"),
                None,
            )],
            step,
        );
        at = at.replay(&frame).unwrap();
        frames.push(frame);
    }
    crate::notes::COMMENTS_COPIED.with(|copied| copied.set(0));
    let folded = zone.replay_all(&frames).unwrap();
    assert_eq!(crate::notes::COMMENTS_COPIED.with(std::cell::Cell::get), 60);
    assert_eq!(folded, at);
    assert_eq!(folded.notes().len(), 50);
}

/// Drawn notes on the records that `zone` holds, served or off: up to three, each a comment, an
/// expiry time, both, or a clear. An NS record of the apex takes no expiry time, so a drawn frame
/// never breaks the rule of the NS of the apex with no expiry time, which `notes/tests/apex_ns.rs`
/// holds (ADR-334 point 5).
fn drawn_notes(draw: &mut Draw, zone: &Zone) -> Vec<Noted> {
    let mut held: Vec<Record<'static>> = zone
        .holds()
        .chain(zone.turned_off())
        .filter(|record| record.record_type() != RecordType::SOA)
        .cloned()
        .collect();
    held.sort_by_cached_key(identity);
    let mut noted: Vec<Noted> = Vec::new();
    for _ in 0..draw.below(4) {
        let record = held[draw.below(held.len())].clone();
        if noted
            .iter()
            .any(|other| record_key(&other.record) == record_key(&record))
        {
            continue;
        }
        let comment = ["the NAS", "a printer", "été"][draw.below(3)];
        let (comment, expiry) = match draw.below(4) {
            0 => (Some(comment), None),
            1 => (
                None,
                Some(LATER + 60 * u64::try_from(draw.below(100)).unwrap()),
            ),
            2 => (Some(comment), Some(LATER)),
            _ => (None, None),
        };
        let expiry = expiry
            .filter(|_| record.record_type() != RecordType::NS || record.name != *zone.apex());
        noted.push(Noted {
            record,
            notes: Notes::new(
                comment.map(|text| RecordComment::new(text).unwrap()),
                expiry.map(|seconds| Expiry::new(seconds).unwrap()),
            ),
        });
    }
    noted
}

/// The fold of a journal with notes gives what the replay one by one gives: the same zone, its
/// notes included. Each journal is drawn as the fold test draws one, and each frame gains drawn
/// notes of the records that it leaves in the zone, with now and then a frame of notes alone at
/// an equal serial. With one note made wrong, a note of a record that the zone does not hold, it
/// is the same error at the same frame. Breaks: take no note away for `left_by` in `Zone::folded`;
/// take no note in `Zone::folded`.
#[test]
fn a_fold_of_notes_gives_what_the_replay_one_by_one_gives() {
    let mut draw = Draw(0x0a7e_5eed_f01d_cafe);
    let mut noted = 0;
    for round in 0..150 {
        let (start, _) = drawn_zone(&mut draw);
        let (journal, _) = drawn_journal(&mut draw, &start);
        let mut zone = start.clone();
        let mut frames = Vec::new();
        for mut frame in journal {
            if frame.kind == Kind::Change {
                let after = zone.replay(&frame).unwrap();
                frame.noted = drawn_notes(&mut draw, &after);
            }
            zone = zone.replay(&frame).unwrap();
            noted += frame.noted.len();
            frames.push(frame);
            if draw.below(4) == 0 {
                let alone = equal(&zone, Vec::new(), drawn_notes(&mut draw, &zone));
                if let Ok(after) = zone.replay(&alone) {
                    zone = after;
                    frames.push(alone);
                }
            }
        }
        for (frame, sequence) in frames.iter_mut().zip(1..) {
            frame.sequence = sequence;
        }
        assert_eq!(start.replay_all(&frames), Ok(zone), "round {round}");
        let changes: Vec<usize> = (0..frames.len())
            .filter(|at| frames[*at].kind == Kind::Change)
            .collect();
        if changes.is_empty() {
            continue;
        }
        let mut wrong = frames.clone();
        wrong[changes[draw.below(changes.len())]].noted.push(note(
            "nowhere IN A 203.0.113.1",
            Some("x"),
            None,
        ));
        assert_eq!(
            start.replay_all(&wrong),
            one_by_one(&start, &wrong),
            "round {round}"
        );
    }
    assert!(noted > 1_000, "{noted} notes");
}

/// The seeds of the fuzz target `replay_fold` for the notes: the frame of
/// [`a_note_applies_after_the_removals_and_the_adds`], the run of
/// [`a_record_keeps_its_notes_until_it_leaves`], a frame of notes alone, and a note of a record
/// that the frame removes, each on [`NOTED`]. Written by `TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p
/// zone seeds`, and held to that writer here.
#[test]
fn seeds_of_notes_for_the_replay_fold_target() {
    let zone = noted_zone();
    let alone = equal(
        &zone,
        Vec::new(),
        vec![note("old 60 IN A 192.0.2.9", None, Some(LATER))],
    );
    let gone = moving_noted(
        &zone,
        Change {
            removed: vec![record("mail IN A 192.0.2.25")],
            ..Change::default()
        },
        vec![note("mail IN A 192.0.2.25", Some("gone"), None)],
        1,
    );
    let run: Vec<Transaction> = identity_run().into_iter().map(|(frame, _)| frame).collect();
    let seeds = [
        ("notes-after-the-adds", vec![after_the_adds().0]),
        ("notes-follow-the-identity", run),
        ("notes-alone", vec![alone]),
        ("notes-not-held", vec![gone]),
    ];
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fuzz/seeds/replay_fold");
    for (label, frames) in seeds {
        let bytes = fold_input(NOTED, &frames);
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
