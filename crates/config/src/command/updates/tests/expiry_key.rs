//! The key `record_expiry` through the checkpoint (ADR-334 point 2, task 10 of
//! `11-console-parity/01-zone-editing.md`). No writer of this build writes a note through the API
//! yet, so the tests write a frame of notes alone into the journal by hand with
//! `Transaction::change`, as `notes_chains` does.
#![cfg_attr(not(debug_assertions), allow(dead_code, unused_imports))]

use super::aging_chains::{checkpointed_text, files, frames_of, host, rewrite};
use super::*;
use zone::journal::Noted;

/// The `zone.toml` of `example.test` with `record_expiry` set to `on`, before its update rules.
fn meta(on: bool) -> String {
    ZONE_META.replacen(
        "kind = \"primary\"\n",
        &format!("kind = \"primary\"\nrecord_expiry = {on}\n"),
        1,
    )
}

/// The zone `example.test` that `live` serves.
fn served(live: &Live) -> zone::Zone {
    live.load()
        .zones
        .iter()
        .find(|zone| zone.id() == &example_test())
        .expect("the zone")
        .clone()
}

/// The expiry time and the comment of `www` at 60 in the zone that `live` serves.
fn www_in(live: &Live) -> (Option<u64>, Option<String>) {
    let zone = served(live);
    let www = host("www", 80, 60);
    (
        zone.expiry_of(&www).map(zone::Expiry::get),
        zone.comment_of(&www)
            .map(|comment| comment.as_str().to_owned()),
    )
}

/// A manager over a new state root that publishes to the live snapshot it gives.
fn serving_manager() -> (tempfile::TempDir, ConfigManager, Arc<Live>) {
    let (dir, manager) = manager();
    let live = Arc::new(Live::starting());
    let manager = manager.with_live(Arc::clone(&live));
    (dir, manager, live)
}

/// A zone with `record_expiry` from its first revision, its records at `records`, and a journal
/// of one frame of notes alone that gives `www` the notes `notes`, written by
/// `Transaction::change`. Where `damaged`, the head mark holds another checksum, so a start stops
/// the zone for its journal.
#[cfg(debug_assertions)]
fn noted_zone(records: &str, notes: Option<zone::Notes>, damaged: bool) -> tempfile::TempDir {
    let (dir, manager, _live) = serving_manager();
    generation(
        &manager,
        "add-zone",
        Payload::Batch(vec![
            files("zone.toml", &meta(true)),
            files("records.zone", records),
        ]),
        100,
    );
    manager
        .submit_update(command("u1", add("x", 9)), 200)
        .unwrap();
    generation(&manager, "note-1", note_at("one"), 210);
    drop(manager);
    let change = zone::Change::default()
        .with_notes(vec![Noted {
            record: host("www", 80, 60),
            notes,
        }])
        .unwrap();
    let frame = Transaction::change(1, (1, 1), 220, [1; 16], &change).unwrap();
    rewrite(&dir, std::slice::from_ref(&frame), damaged);
    dir
}

/// The notes of `comment`, with the expiry time `expiry` where there is one.
fn notes(comment: &str, expiry: Option<u64>) -> Option<zone::Notes> {
    zone::Notes::new(
        zone::RecordComment::new(comment),
        expiry.and_then(zone::Expiry::new),
    )
}

/// The checkpoint of a zone with the key reads its text back with the key (task 10), so it writes
/// the expiry time that a frame of the journal gave `www` as a mark in place, and keeps the rest of
/// the file. A restart serves the time from the file, and the prune then takes the frame. In a zone
/// without the key the same checkpoint is refused, which `notes_chains` holds. Break: read the text
/// back without the key in `read_entry`, and the checkpoint is refused.
#[cfg(debug_assertions)]
#[test]
fn a_checkpoint_of_a_zone_with_the_key_writes_the_expiry_time_of_the_journal() {
    let plain = format!("{ZONE_RECORDS}www 60 IN A 192.0.2.80 ; the web\n");
    let dir = noted_zone(&plain, notes("the web", Some(1_900_000_000)), false);
    let (manager, live, _) = restarted(&dir);
    let applied = made(manager.checkpoint(&example_test(), crate::command::tests::by_hand(), 300));
    assert_eq!(
        checkpointed_text(&manager, &applied),
        plain.replace("; the web", ";expires=2030-03-17T17:46:40Z the web")
    );
    assert_eq!(
        www_in(&live),
        (Some(1_900_000_000), Some(String::from("the web")))
    );
    for turn in 0..11 {
        generation(
            &manager,
            &format!("kept-{turn}"),
            note_at(&format!("kept-{turn}")),
            310 + i64::from(turn),
        );
    }
    manager
        .submit_update(command("u2", add("f", 6)), 400)
        .unwrap();
    state::prune_lock::PruneLock::make(&dir.path().join("state")).unwrap();
    super::super::super::journal_prune::DUE_AT_ONE.with(|due| due.set(true));
    let ran = manager.run_one_due_prune(std::time::Instant::now(), false);
    super::super::super::journal_prune::DUE_AT_ONE.with(|due| due.set(false));
    assert!(
        matches!(ran, Some((_, Ok(super::super::super::Pruned::Done { .. })))),
        "{ran:?}"
    );
    assert!(
        frames_of(&dir).iter().all(|frame| frame.noted.is_empty()),
        "the frame of the note is gone"
    );
    drop(manager);
    let (_manager, live, replayed) = restarted(&dir);
    assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);
    assert_eq!(
        www_in(&live),
        (Some(1_900_000_000), Some(String::from("the web"))),
        "after a restart, from the file"
    );
}

/// A zone of ten records whose comments open with `;expires=2030-01-01T00:00:00Z the web`, with
/// `record_expiry = false`, and an update past the base that the running revision marks, so the room of the set counts the bound
/// of its head, which the writers keep. Turned on, each such comment counts 3 octets more: 42 for
/// the time and `the web`, in place of 39 for the whole text. `zone.toml` loses one octet.
fn ten_marks() -> (tempfile::TempDir, ConfigManager, Arc<Live>) {
    let (dir, manager, live) = serving_manager();
    let mut records = String::from(ZONE_RECORDS);
    for last in 10..20u8 {
        records.push_str(&format!(
            "h{last} 60 IN A 192.0.2.{last} ;expires=2030-01-01T00:00:00Z the web\n"
        ));
    }
    generation(
        &manager,
        "add-zone",
        Payload::Batch(vec![
            files("zone.toml", &meta(false)),
            files("records.zone", &records),
        ]),
        100,
    );
    manager
        .submit_update(command("u1", add("x", 9)), 200)
        .unwrap();
    // A generation after the update marks the journal, so the zone has the same base in the
    // running revision and in the turn.
    generation(&manager, "note-1", note_at("one"), 210);
    (dir, manager, live)
}

/// The command that turns `record_expiry` of `example.test` on, as a `PATCH` does.
fn turn_on(name: &str) -> crate::command::Command {
    crate::command::tests::command(
        name,
        Payload::Set {
            path: std::path::PathBuf::from("zones/example-test/zone.toml"),
            setting: String::from("record_expiry"),
            value: String::from("true"),
        },
    )
}

/// The room of the set after the key turns on, and the room before: the turn keeps the journal
/// and counts the head as read with the key.
fn rooms() -> (u64, u64) {
    let (_dir, manager, live) = ten_marks();
    let before = running_room(&manager, &live);
    manager.submit(turn_on("on"), 300).unwrap();
    (before, running_room(&manager, &live))
}

/// The room of a generation that turns `record_expiry` on counts the head of the zone as read
/// with the key, though the journal still replays over it (RE-C-001). The rooms differ by 29
/// octets, as `ten_marks` says. With the cap one octet under that room, the turn is refused, and
/// at the room it is taken: the journal replays, and the records take their expiry times. Break:
/// take the digest of `zone.toml` from the parent for an unchanged zone in `generation_set`, and
/// the bound that the writers kept for the key off is reused, so the turn passes a cap that it
/// does not fit.
#[cfg(debug_assertions)]
#[test]
fn the_room_of_a_turn_of_the_key_counts_the_head_with_the_key() {
    let (before, after) = rooms();
    assert_eq!(after, before + 29);
    let (_dir, manager, live) = ten_marks();
    manager.set_room_for_tests(u64::MAX, after - 1);
    let refused = invalid(manager.submit(turn_on("on-short"), 300));
    assert!(
        refused.contains("once each zone with updates is checkpointed"),
        "{refused}"
    );
    assert!(!served(&live).record_expiry());
    manager.set_room_for_tests(u64::MAX, after);
    manager.submit(turn_on("on"), 310).unwrap();
    assert!(serves(&live, "x"), "the journal still replays");
    let h10 = host("h10", 10, 60);
    assert_eq!(
        served(&live).expiry_of(&h10).map(zone::Expiry::get),
        Some(1_893_456_000)
    );
}

/// The same turn by a process with no live snapshot and no bound that it keeps, as a command of
/// the command line with the server stopped: the lower bound of the running revision leaves the
/// zone out, because the turn changes how its records read, so the growth is not taken for a
/// set that does not grow (RE-C-001). Break: count the zone in `parent_floor` for an unchanged
/// zone whatever its `zone.toml`, and the turn passes a cap that it does not fit.
#[cfg(debug_assertions)]
#[test]
fn the_room_of_a_turn_of_the_key_with_no_bound_kept_leaves_the_zone_out_of_the_floor() {
    let (_, after) = rooms();
    let (dir, manager, _live) = ten_marks();
    drop(manager);
    let mut manager = stopped(&dir);
    manager.live = None;
    manager.recover(250).unwrap();
    manager.set_room_for_tests(u64::MAX, after - 1);
    let refused = invalid(manager.submit(turn_on("on-short"), 300));
    assert!(
        refused.contains("once each zone with updates is checkpointed"),
        "{refused}"
    );
    manager.set_room_for_tests(u64::MAX, after);
    manager.submit(turn_on("on"), 310).unwrap();
    drop(manager);
    let (_manager, live, replayed) = restarted(&dir);
    assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);
    assert!(serves(&live, "x"), "the journal still replays");
    assert!(served(&live).record_expiry());
}
