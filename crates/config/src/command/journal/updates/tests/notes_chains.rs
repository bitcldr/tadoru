//! The notes of records over a restart, a cut, a checkpoint, a prune and a
//! rollback, each with a restart. No writer of
//! this build writes a note yet, so the test writes three frames of notes alone into the journal by
//! hand, in the places of updates, as `aging_chains` writes its frames of times alone.

use super::aging_chains::frames_of;
use super::aging_chains::host;
use super::aging_chains::{address, checkpointed_text, files, renumbered, update_of};
use dns_proto::Serial;
// The writer of a journal by hand is a hook of a build with debug assertions alone.
use super::aging_chains::rewrite;
use super::*;
use zone::journal::Noted;

/// `example.test` with the comment of its SOA, of `www` at 60 and of `web`.
const NOTED: &str = "$TTL 300\n\
     @   IN SOA ns.example.test. admin.example.test. ( 1 3600 600 604800 300 ) ; authority\n\
     @   IN NS  ns.example.test.\n\
     ns  IN A   192.0.2.1\n\
     www 60 IN A 192.0.2.80 ; the web\n\
     web IN A   192.0.2.81 ; the old site\n";

/// The notes of the zone that `live` serves: `label comment` for each record with notes, sorted,
/// and the comment of its SOA.
fn notes_in(live: &Live) -> (Vec<String>, Option<String>) {
    let snapshot = live.load();
    let zone = snapshot
        .zones
        .iter()
        .find(|zone| zone.id() == &example_test())
        .expect("the zone");
    let mut notes: Vec<String> = zone
        .notes()
        .into_iter()
        .map(|(record, notes)| {
            let comment = notes.comment().map_or("-", zone::RecordComment::as_str);
            format!("{} {comment}", record.name)
        })
        .collect();
    notes.sort();
    let soa = zone
        .soa_comment()
        .map(|comment| comment.as_str().to_owned());
    (notes, soa)
}

/// The notes after the first `frames` frames of [`noted_journal`], written out. Each frame changes
/// them, so a point that keeps one frame too many or too few shows. The SOA keeps its comment.
fn after(frames: u64) -> (Vec<String>, Option<String>) {
    let www = |comment: &str| format!("www.example.test. {comment}");
    let web = |comment: &str| format!("web.example.test. {comment}");
    let notes = match frames {
        0 => vec![web("the old site"), www("the web")],
        1 | 2 => vec![web("the old site"), www("set by the journal")],
        3 => vec![web("a new site"), www("set by the journal")],
        4 => vec![www("set by the journal")],
        _ => vec![www("the last word")],
    };
    (notes, Some(String::from("authority")))
}

/// A change of notes alone at `sequence` and `serial` that gives `record` the comment `comment`.
fn alone(
    sequence: u64,
    serial: u32,
    record: dns_proto::Record<'static>,
    comment: &str,
) -> Transaction {
    Transaction {
        kind: Kind::Change,
        sequence,
        serial_before: Serial::new(serial),
        serial_after: Serial::new(serial),
        time: 220,
        command: [u8::try_from(sequence).unwrap(); 16],
        removed: Vec::new(),
        added: Vec::new(),
        noted: vec![Noted {
            record,
            notes: zone::Notes::new(zone::RecordComment::new(comment), None),
        }],
    }
}

/// A journal of five frames on the noted zone, each with an effect on the notes:
///
/// 1. a change of notes alone that gives `www` the comment `set by the journal`;
/// 2. an update that gives `www` the lifetime 600, which keeps that comment;
/// 3. a change of notes alone that gives `web` the comment `a new site`;
/// 4. an update that deletes `web`, and its notes with it;
/// 5. a change of notes alone that gives `www` the comment `the last word`.
///
/// No writer of this build writes frames 1, 3 and 5, so updates of other names stand in their
/// places, and the test writes them in after, as `timed_journal` does. Where `damaged`, the head
/// mark holds another checksum, so a start stops the zone for its journal and a cut can take
/// frames 0 to 4. Gives the directory and the revision that put the noted files in place.
fn noted_journal(damaged: bool) -> (tempfile::TempDir, u64) {
    let (dir, manager) = manager();
    let live = Arc::new(Live::starting());
    let manager = manager.with_live(Arc::clone(&live));
    generation(
        &manager,
        "add-zone",
        Payload::Batch(vec![
            files("zone.toml", ZONE_META),
            files("records.zone", NOTED),
        ]),
        100,
    );
    let noted = manager.generations.current().unwrap().unwrap();
    manager
        .zones()
        .submit_update(command("u1", add("x", 9)), UnixSeconds::new(200))
        .unwrap();
    generation(&manager, "note-1", note_at("one"), 210);
    drop(manager);
    let first = alone(1, 1, host("www", 80, 60), "set by the journal");
    rewrite(&dir, std::slice::from_ref(&first), false);

    let (manager, live, replayed) = restarted(&dir);
    assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);
    assert_eq!(notes_in(&live), after(1), "frame 1 before the update");
    let new_lifetime = update_of(&[address("www", 80, 254, 0), address("www", 80, 1, 600)]);
    for (name, update) in [
        ("u2", new_lifetime),
        ("u3", add("y", 8)),
        ("u4", update_of(&[address("web", 81, 254, 0)])),
        ("u5", add("z", 7)),
    ] {
        manager
            .zones()
            .submit_update(command(name, update), UnixSeconds::new(230))
            .unwrap();
    }
    generation(&manager, "note-2", note_at("two"), 250);
    drop(manager);
    let real = frames_of(&dir);
    let frames = [
        first,
        real[1].clone(),
        alone(3, 2, host("web", 81, 300), "a new site"),
        renumbered(&real[3], 4, (2, 3)),
        alone(5, 3, host("www", 80, 600), "the last word"),
    ];
    rewrite(&dir, &frames, damaged);
    (dir, noted.value())
}

/// A start replays the five frames and gives the notes of the last, and a second start the same.
/// Break: take no note in `Zone::folded`, and frames 1, 3 and 5 change nothing.
#[test]
fn a_start_gives_the_notes_of_the_journal() {
    let (dir, _) = noted_journal(false);
    let (manager, live, replayed) = restarted(&dir);
    assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);
    assert_eq!(notes_in(&live), after(5));
    drop(manager);
    let (_manager, live, _) = restarted(&dir);
    assert_eq!(notes_in(&live), after(5), "a second start");
}

/// A cut at each point from 0 to 4 keeps the notes of the frames up to it, over a restart. A cut
/// takes a zone that the start stops for its journal, so the head mark holds another checksum.
/// Break: take no note in `Zone::folded`, which the start runs, and the notes of each point after
/// 0 differ.
#[test]
fn a_cut_keeps_the_notes_of_its_point() {
    for at in 0..=4u64 {
        let (dir, _) = noted_journal(true);
        let decided = cut_at(&dir, Some(at), "cut-1", 5);
        assert!(
            matches!(decided, CutDecision::Cut(_)),
            "at {at}: {decided:?}"
        );
        let (_manager, live, replayed) = restarted(&dir);
        assert!(
            replayed.stopped.is_empty(),
            "at {at}: {:?}",
            replayed.stopped
        );
        assert_eq!(notes_in(&live), after(at), "the cut at {at}");
    }
}

/// A checkpoint after the five frames writes the notes of the head into the file, in place: the
/// layout of the file stays, with the comment of `www` that frame 5 gave at its new lifetime, no
/// line of `web`, and the comment of the SOA after its `)`, at the serial that the frames moved it
/// to (rule 11). A restart serves the same notes. Then eleven revisions drop every revision from
/// before the checkpoint, an update follows, and the prune drops the frames that gave the notes: a
/// restart serves them all the same, from the file. Breaks: take no note in `Zone::folded`, and
/// the text keeps `the web`; give the change of a checkpoint no notes in `change_between`, and the
/// export comes in place of the kept text.
#[test]
fn a_checkpoint_and_a_prune_keep_the_notes_of_the_head() {
    let (dir, _) = noted_journal(false);
    let (manager, live, _) = restarted(&dir);
    let applied = made(manager.zones().checkpoint(
        &example_test(),
        (
            crate::command::tests::by_hand(),
            tadoru_core::rights::Authority::Socket,
            tadoru_core::Acting::server(),
        ),
        UnixSeconds::new(300),
    ));
    let text = checkpointed_text(&manager, &applied);
    let kept = NOTED
        .replace("( 1 3600", "( 3 3600")
        .replace(
            "www 60 IN A 192.0.2.80 ; the web",
            "www 600 IN A 192.0.2.80 ; the last word",
        )
        .replace("web IN A   192.0.2.81 ; the old site\n", "");
    assert_eq!(text, kept);
    assert_eq!(notes_in(&live), after(5));
    for turn in 0..11 {
        generation(
            &manager,
            &format!("kept-{turn}"),
            note_at(&format!("kept-{turn}")),
            310 + i64::from(turn),
        );
    }
    manager
        .zones()
        .submit_update(command("u6", add("f", 6)), UnixSeconds::new(400))
        .unwrap();
    drop(manager);
    let (manager, live, _) = restarted(&dir);
    assert_eq!(notes_in(&live), after(5), "restarted after the checkpoint");
    state::prune_lock::PruneLock::make(&dir.path().join("state")).unwrap();
    crate::command::prune::journal_prune::DUE_AT_ONE.with(|due| due.set(true));
    let ran = manager
        .zones()
        .run_one_due_prune(std::time::Instant::now(), false);
    crate::command::prune::journal_prune::DUE_AT_ONE.with(|due| due.set(false));
    assert!(
        matches!(
            ran,
            Some((_, Ok(crate::command::Pruned::Done { base: 5, .. })))
        ),
        "{ran:?}"
    );
    let left: Vec<u64> = frames_of(&dir).iter().map(|frame| frame.sequence).collect();
    assert_eq!(left, [6], "the frames of the notes are gone");
    drop(manager);
    let (_manager, live, replayed) = restarted(&dir);
    assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);
    assert_eq!(notes_in(&live), after(5), "restarted after the prune");
}

/// A rollback to the revision that put the noted files in place, after the journal set and dropped
/// notes, serves the notes of those files exactly, and so does a restart. The frames of the journal
/// replay over none of them. Break: keep no note of the files in `Zone::from_file`, and the
/// rollback serves none.
#[test]
fn a_rollback_takes_the_notes_of_its_files() {
    let (dir, noted) = noted_journal(false);
    let (manager, live, _) = restarted(&dir);
    assert_eq!(notes_in(&live), after(5));
    generation(
        &manager,
        "back",
        Payload::Rollback {
            to: Revision::new(noted),
        },
        300,
    );
    assert_eq!(notes_in(&live), after(0));
    drop(manager);
    let (_manager, live, _) = restarted(&dir);
    assert_eq!(notes_in(&live), after(0), "after a restart");
}

/// The expiry time of `www` in the zone that `live` serves.
fn expiry_in(live: &Live) -> Option<u64> {
    let snapshot = live.load();
    let zone = snapshot
        .zones
        .iter()
        .find(|zone| zone.id() == &example_test())
        .expect("the zone");
    zone.expiry_of(&host("www", 80, 60)).map(zone::Expiry::get)
}

/// A frame of notes alone that gives `www` an expiry time, written in by hand, in a zone without
/// `record_expiry`, which no writer of this build gives one. The checkpoint reads its text back
/// with the key of the zone, which is off, so no text reads as the head, and the checkpoint is
/// refused rather than lose the time: `records.zone` keeps its text, the prune takes no frame, and
/// a restart still serves the time. `expiry_key` holds the checkpoint of a zone
/// with the key, which writes the mark. Break: compare no expiry time in `same_checkpoint_state`, and the
/// kept text, which has no mark, passes, so the checkpoint drops the time.
#[test]
fn a_checkpoint_that_would_lose_an_expiry_time_is_refused() {
    let (dir, manager) = manager();
    let live = Arc::new(Live::starting());
    let manager = manager.with_live(Arc::clone(&live));
    generation(
        &manager,
        "add-zone",
        Payload::Batch(vec![
            files("zone.toml", ZONE_META),
            files("records.zone", NOTED),
        ]),
        100,
    );
    manager
        .zones()
        .submit_update(command("u1", add("x", 9)), UnixSeconds::new(200))
        .unwrap();
    generation(&manager, "note-1", note_at("one"), 210);
    drop(manager);
    let mut timed = alone(1, 1, host("www", 80, 60), "the web");
    timed.noted[0].notes = zone::Notes::new(
        zone::RecordComment::new("the web"),
        zone::Expiry::new(1_800_000_000),
    );
    rewrite(&dir, std::slice::from_ref(&timed), false);
    let (manager, live, replayed) = restarted(&dir);
    assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);
    assert_eq!(expiry_in(&live), Some(1_800_000_000));

    let refused = manager
        .zones()
        .checkpoint(
            &example_test(),
            (
                crate::command::tests::by_hand(),
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server(),
            ),
            UnixSeconds::new(300),
        )
        .unwrap_err();
    assert!(
        refused
            .to_string()
            .contains("the export of the zone does not read back as the zone"),
        "{refused}"
    );
    let running = manager.generations.current().unwrap().unwrap();
    let files = manager.files_of(running).unwrap();
    let (text, _) = &files[&std::path::PathBuf::from("zones/example-test/records.zone")];
    assert_eq!(String::from_utf8_lossy(text), NOTED);
    state::prune_lock::PruneLock::make(&dir.path().join("state")).unwrap();
    crate::command::prune::journal_prune::DUE_AT_ONE.with(|due| due.set(true));
    let ran = manager
        .zones()
        .run_one_due_prune(std::time::Instant::now(), false);
    crate::command::prune::journal_prune::DUE_AT_ONE.with(|due| due.set(false));
    assert!(
        !matches!(ran, Some((_, Ok(crate::command::Pruned::Done { .. })))),
        "{ran:?}"
    );
    assert_eq!(frames_of(&dir), [timed]);
    drop(manager);
    let (_manager, live, replayed) = restarted(&dir);
    assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);
    assert_eq!(expiry_in(&live), Some(1_800_000_000), "after a restart");
}
