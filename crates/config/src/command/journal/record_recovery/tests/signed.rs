//! The start over a zone that was served signed: no step of it changes its rows in the ledger, a
//! command that waits, or a file of its journal, whatever a crash left. Only the proof of the
//! journal takes a frame that was cut short, and a thaw that the running generation commits and that
//! no decision names goes in.

use super::*;
use crate::command::journal::updates::tests::{ledger, thaw_not_appended, tree};
use crate::command::signing::guard::tests::{hold, serve_signed};

/// The files of example-test in the state root of `dir`, with their octets, and what the ledger
/// holds of every command and journal.
fn left(dir: &tempfile::TempDir) -> impl PartialEq + std::fmt::Debug + use<> {
    let control = state::ControlStore::open(&dir.path().join("state")).unwrap();
    let journals = format!("{:?}", control.journals_of("example-test", &[]).unwrap());
    let zone = dir.path().join("state/zones/example-test");
    (tree(&zone), ledger(dir), journals)
}

/// Append `part` of the octets of the journal of `dir` that come after its header, as a crash in
/// the middle of an append leaves it.
pub(super) fn torn(dir: &tempfile::TempDir, part: usize) {
    let path = journal(dir);
    let mut bytes = std::fs::read(&path).unwrap();
    let mut header = Vec::new();
    zone::journal::read(&bytes)
        .unwrap()
        .header
        .write(&mut header);
    let frame = bytes[header.len()..header.len() + part].to_vec();
    bytes.extend_from_slice(&frame);
    std::fs::write(&path, bytes).unwrap();
}

/// A new journal in `updates.jnl.new`, which the ledger knows and which did not take its place.
fn new_journal(dir: &tempfile::TempDir, manager: &ConfigManager) {
    let zones = dir.path().join("state").join(crate::ZONES_DIR);
    let header = Header {
        zone: id(),
        id: new_id(),
        base: 0,
        base_checksum: [0; 32],
        replacement: None,
    };
    Journal::write_new(&zones, &header).unwrap();
    let revision = manager.generations.current().unwrap().unwrap();
    manager
        .control
        .record_journal(header.id.octets(), "example-test", 0, [0; 32], revision)
        .unwrap();
}

/// What a crash left of a zone stays as it is over two starts where the zone was served signed: a new
/// journal that did not take its place, the copy of a prune, and a thaw that its generation commits.
/// A frame cut short goes, because the proof of the journal takes it, and the thaw goes in, because no
/// decision names it. The control: the start settles, cuts, moves, deletes and appends for a zone that
/// was never signed.
/// Breaks: each of `finish_row_journals` and `remove_prune_copies` with no look at the barred zones.
/// The bar skips the thaw.
#[test]
fn a_start_changes_nothing_that_a_crash_left_of_a_signed_zone() {
    for case in ["a torn frame", "a new journal", "a prune", "a thaw"] {
        for signed in [true, false] {
            let dir = match case {
                "a thaw" => thaw_not_appended().0,
                _ => {
                    let (dir, manager, _live) = two_zones();
                    let sent = submission("example-test", "k1", None, "op");
                    assert!(landed(&answer(&manager, &sent, 200)));
                    if case == "a new journal" {
                        new_journal(&dir, &manager);
                    }
                    drop(manager);
                    match case {
                        "a torn frame" => torn(&dir, 20),
                        "a prune" => {
                            let copy = journal(&dir).with_file_name("updates.jnl.prune");
                            std::fs::write(copy, b"left by a crash").unwrap();
                        }
                        _ => {}
                    }
                    dir
                }
            };
            if signed {
                serve_signed(&dir, "example.test");
            }
            let before = left(&dir);
            for start in [1, 2] {
                drop(restarted_recovered(&dir));
                let stays = signed && ["a new journal", "a prune"].contains(&case);
                assert_eq!(left(&dir) == before, stays, "{case}, start {start}");
            }
        }
    }
}

/// A plain command of a signed zone that no journal holds changed nothing, so the start ends it as
/// failed, as it does for any other zone.
/// Break: the bar before the look for the places of the command.
#[cfg(debug_assertions)]
#[test]
fn a_start_ends_a_command_that_wrote_nothing_for_a_signed_zone() {
    let (dir, manager, _live) = two_zones();
    let command = CommandId::new("u9").unwrap();
    manager
        .control
        .record_without_revision(
            &command,
            &update("u9", add("c", 3)).origin,
            &tadoru_core::Acting::server(),
            "an update",
            &["example-test"],
            UnixSeconds::new(150),
        )
        .unwrap();
    drop(manager);
    serve_signed(&dir, "example.test");
    let (manager, _live, _replayed, recovered) = restarted_recovered(&dir);
    assert_eq!(recovered.discarded, std::slice::from_ref(&command));
    assert_eq!(state_of(&manager, &command), CommandState::Failed);
}

/// Give the `zone.toml` of example-test in the generation `revision` other octets than its record.
fn damage(manager: &ConfigManager, revision: Revision) {
    let directory = manager.generations.directory(revision);
    let file = directory.join("zones/example-test/zone.toml");
    if file.exists() {
        std::fs::remove_file(&file).unwrap();
        std::fs::write(&file, "name = \"other.test\"\n").unwrap();
    }
}

/// Where the `zone.toml` of the running generation does not read, the same file of another
/// generation says the name of the zone. Where none does, the zone can be the one of a protected name, so
/// its rows wait. A server that protects no name settles them as before.
/// Breaks: such a zone counts as unsigned. No look at another generation. A bar with nothing
/// protected.
#[test]
fn a_start_settles_no_row_of_a_zone_whose_file_does_not_read() {
    for (damaged, protected, waits) in [
        ("none", None, false),
        ("the running one", None, false),
        ("each", None, false),
        ("the running one", Some("example.test"), true),
        ("the running one", Some("beside.test"), false),
        ("each", Some("beside.test"), true),
    ] {
        let (dir, manager, _live) = two_zones();
        let sent = submission("example-test", "k1", None, "op");
        CRASH_AFTER.with(|crash| crash.set(Some(LandStep::Row)));
        answer(&manager, &sent, 200);
        let revisions = manager.generations.revisions();
        assert!(revisions.len() > 1, "an older generation is there");
        for revision in revisions {
            let running = manager.generations.current().unwrap() == Some(revision);
            if damaged == "each" || (running && damaged == "the running one") {
                damage(&manager, revision);
            }
        }
        drop(manager);
        if let Some(apex) = protected {
            serve_signed(&dir, apex);
        }
        let manager = reopened(&dir);
        manager.recover(UnixSeconds::new(190)).unwrap();
        let row = manager
            .control
            .stored_record_change(&sent.key(), UnixSeconds::new(9_999))
            .unwrap()
            .unwrap();
        let pending = matches!(row.result(), state::RecordResult::Pending { .. });
        assert_eq!(pending, waits, "{damaged}, {protected:?}: {row:?}");
    }
}

/// An ordinary thaw moved the pointer and its append failed, and then the facts of the signing are
/// lost. While a key file does not say its name, nothing says what the zone is: the thaw waits, and
/// each change of the configuration is refused with that reason. The start that knows the names holds
/// the zone, and the thaw goes in: the frame is there, the hold stays, and another change is taken.
/// The start after it changes nothing.
/// Breaks: the bar skips the waiting thaw. The thaw goes in while the facts are lost, also by the hold
/// of the own key file of the zone.
#[test]
fn a_waiting_thaw_of_a_held_zone_goes_in() {
    use crate::command::signing::guard::STOP_HELD;
    use crate::command::signing::guard::tests::{at, name, word};
    use crate::command::signing::lost::tests::{Keys, lose, start_with};
    let frames = |dir: &tempfile::TempDir| {
        let octets = std::fs::read(journal(dir)).unwrap();
        let frames = zone::journal::outline(&octets).unwrap().frames;
        frames.iter().map(|frame| frame.kind).collect::<Vec<_>>()
    };
    let (dir, _) = thaw_not_appended();
    let waits = frames(&dir);
    lose(&dir);
    let (manager, _live) = start_with(&dir, 500, Keys::default().damaged("example-test"));
    assert_eq!(frames(&dir), waits);
    let change = |id: &str| crate::command::tests::command(id, note());
    let refused = manager.submit(change("lost"), UnixSeconds::new(501));
    let refused = refused.unwrap_err().to_string();
    assert!(
        refused.contains("while the facts of the signing are lost"),
        "{refused}"
    );
    drop(manager);
    // The start holds the zone by its own key file. The loss stands, because another one does not read.
    let keys = || Keys::default().of("example-test", "example.test");
    let octets = std::fs::read(journal(&dir)).unwrap();
    let (manager, live) = start_with(&dir, 550, keys().damaged("other-test"));
    assert_ne!(word(&at(&live, "example.test")), "serves");
    assert!(manager.is_held_at(&name("example.test")));
    assert_eq!(std::fs::read(journal(&dir)).unwrap(), octets);
    let refused = manager.submit(change("still-lost"), UnixSeconds::new(551));
    let refused = refused.unwrap_err().to_string();
    assert!(
        refused.contains("while the facts of the signing are lost")
            && refused.contains("other-test/keys.toml"),
        "{refused}"
    );
    drop(manager);

    for start in [1, 2] {
        let now = 600 + start;
        let (manager, live) = start_with(&dir, now, keys());
        let there = frames(&dir);
        assert_eq!(there[..waits.len()], waits, "start {start}");
        assert_eq!(
            there[waits.len()..],
            [zone::journal::Kind::Thaw],
            "start {start}"
        );
        if start == 1 {
            let taken = manager.submit(change("known"), UnixSeconds::new(now));
            taken.unwrap();
        }
        assert_eq!(word(&at(&live, "example.test")), STOP_HELD, "start {start}");
    }
}

/// A `zone.toml` that is damaged in each generation of a server that signs nothing keeps no waiting
/// thaw from the start, so no thaw stands in the way of a rollback. The record of the running
/// revision says that the zone is a primary, so the rollback lands and the server takes changes.
/// At a name that was served signed, or that is held, the thaw goes in too, and the server takes changes
/// again. The rollback writes nothing to the journal of the zone, and the name still answers nothing after
/// the next start.
/// Breaks: a bar with nothing protected. A hold that does not protect the name.
#[test]
fn a_damaged_file_leaves_the_way_out_of_an_unsigned_server() {
    use crate::command::signing::guard::tests::{at, word};
    use crate::command::signing::guard::{STOP_HELD, STOP_UNSIGNED};
    use crate::command::signing::lost::tests::{Keys, start_with};
    let start = UnixSeconds::new(500);
    for stop in [None, Some(STOP_UNSIGNED), Some(STOP_HELD)] {
        let dir = thaw_not_appended().0;
        let manager = reopened(&dir);
        let running = manager.generations.current().unwrap().unwrap();
        let first = manager.generations.revisions()[0];
        assert!(first < running);
        // Each generation is damaged at the start, so none of them says the name of the zone.
        let mut good = Vec::new();
        for revision in manager.generations.revisions() {
            let file = manager.generations.directory(revision);
            let file = file.join("zones/example-test/zone.toml");
            good.push((file.clone(), std::fs::read(&file).unwrap()));
            damage(&manager, revision);
        }
        drop(manager);
        match stop {
            None => {}
            Some(STOP_HELD) => hold(&dir, "example.test"),
            Some(_) => serve_signed(&dir, "example.test"),
        }
        let recovered = reopened(&dir).recover(start).unwrap();
        assert_eq!(recovered.thawed, [id()], "{recovered:?}");
        // The rollback goes to a generation that reads.
        let (file, octets) = good.pop().unwrap();
        for (file, octets) in good {
            std::fs::write(file, octets).unwrap();
        }
        let manager = reopened(&dir);
        assert_eq!(manager.zones().waiting_thaw().unwrap(), None);
        let back = crate::command::Payload::Rollback { to: first };
        let octets_before = std::fs::read(journal(&dir)).unwrap();
        let answer = manager.submit(crate::command::tests::command("back", back), start);
        assert_eq!(std::fs::read(journal(&dir)).unwrap(), octets_before);
        let now = manager.generations.current().unwrap().unwrap();
        drop(manager);
        assert_eq!(answer.unwrap().revision, now);
        std::fs::write(file, octets).unwrap();
        let (manager, live) = start_with(&dir, 600, Keys::default());
        let later = manager.submit(crate::command::tests::command("later", note()), start);
        later.unwrap();
        assert_eq!(word(&at(&live, "example.test")), stop.unwrap_or("serves"));
    }
}

/// The configuration no longer holds a zone that was served signed, and its directory in the state
/// root is still there. Two starts leave the copy of a prune, and the command whose frame the old
/// journal holds. The last generation that had the zone says which name it had, and where its file
/// is damaged, an older name does not. The control is the same zone with no protected name.
/// Breaks: a zone that the running generation does not hold counts as unsigned. An older name counts.
#[cfg(debug_assertions)]
#[test]
fn a_start_leaves_the_journal_of_a_signed_zone_that_is_gone() {
    let gone = || {
        let gone = ["zone.toml", "records.zone"].map(|file| crate::command::Payload::DeleteFile {
            path: format!("zones/example-test/{file}").into(),
        });
        crate::command::Payload::Batch(gone.to_vec())
    };
    for (renamed, signed) in [(false, true), (false, false), (true, true), (true, false)] {
        let (dir, manager, _live) = two_zones();
        let mut name = "example.test";
        if renamed {
            // The last generation with the zone gives it another name, and its file is damaged below.
            name = "renamed.test";
            generation(&manager, "gone-before", gone(), 130);
            let create = [
                ("zone.toml", crate::command::tests::ZONE_META),
                ("records.zone", crate::command::tests::ZONE_RECORDS),
            ]
            .map(|(file, text)| crate::command::Payload::CreateFile {
                path: format!("zones/example-test/{file}").into(),
                content: text.replace("example.test", name),
            });
            let create = crate::command::Payload::Batch(create.to_vec());
            generation(&manager, "renamed", create, 140);
        }
        let last = manager.generations.current().unwrap().unwrap();
        generation(&manager, "gone", gone(), 150);
        if renamed {
            damage(&manager, last);
        }
        let plain = CommandId::new("u1").unwrap();
        left_received(&manager, &plain);
        drop(manager);
        let copy = journal(&dir).with_file_name("updates.jnl.prune");
        std::fs::write(&copy, b"left by a crash").unwrap();
        if signed {
            serve_signed(&dir, name);
        }
        for start in [1, 2] {
            let (manager, _live, _replayed, _recovered) = restarted_recovered(&dir);
            assert_eq!(copy.exists(), signed, "{name}, start {start}");
            let state = match signed {
                true => CommandState::Received,
                false => CommandState::Activated,
            };
            assert_eq!(state_of(&manager, &plain), state, "{name}, start {start}");
        }
    }
}

/// A failed read of the ledger bars a zone for that step alone: the next step asks again.
/// Break: the start keeps each answer.
#[cfg(debug_assertions)]
#[test]
fn a_start_asks_again_after_a_read_that_failed() {
    let (dir, manager, _live) = two_zones();
    drop(manager);
    serve_signed(&dir, "beside.test");
    let manager = reopened(&dir);
    let bars = manager.start_bars();
    let rename = |from: &str, to: &str| {
        let sql = format!("ALTER TABLE {from} RENAME TO {to}");
        manager
            .control
            .lock_for_tests()
            .execute_batch(&sql)
            .unwrap();
    };
    rename("commands", "commands_away");
    assert!(bars.of(&id()).is_some());
    rename("commands_away", "commands");
    assert_eq!(bars.of(&id()), None);
}

/// A row that waits for the replay of the start is not settled where the name is protected only
/// after the recovery read the store. Break: `settle_recovering` asks no bar.
#[test]
fn a_zone_that_is_protected_after_the_recovery_settles_no_row() {
    let (dir, manager, _live) = two_zones();
    let (key, command) = crashed_after_its_frame(&manager, "k1");
    drop(manager);
    let (manager, _live, _replayed) = restarted_with(&dir, |_| serve_signed(&dir, "example.test"));
    let row = manager
        .control
        .stored_record_change(&key, UnixSeconds::new(9_999))
        .unwrap()
        .unwrap();
    assert!(
        matches!(row.result(), state::RecordResult::Pending { .. }),
        "{row:?}"
    );
    assert_eq!(state_of(&manager, &command), CommandState::Received);
}

/// A start ends no command of a zone that was served signed, because the change is served only with
/// its signature: neither that of a settled change of records nor that of an update whose frame is
/// in the journal. The commands stay as they are for the next start.
#[cfg(debug_assertions)]
#[test]
fn a_start_ends_no_command_of_a_signed_zone() {
    let (dir, manager, _live) = two_zones();
    let sent = submission("example-test", "k1", None, "op");
    assert!(landed(&answer(&manager, &sent, 200)));
    let settled = manager
        .control
        .record_change_of(&sent.key())
        .unwrap()
        .unwrap()
        .command()
        .clone();
    let plain = CommandId::new("u1").unwrap();
    left_received(&manager, &settled);
    left_received(&manager, &plain);
    drop(manager);
    serve_signed(&dir, "example.test");
    let (manager, _live, _replayed, recovered) = restarted_recovered(&dir);
    assert!(recovered.repaired.is_empty(), "{recovered:?}");
    for command in [&settled, &plain] {
        assert_eq!(state_of(&manager, command), CommandState::Received);
    }
    assert_eq!(recovered.owed_records, std::slice::from_ref(&settled));
    assert!(recovered.waiting.contains(&plain), "{recovered:?}");
}

/// A change of records whose frame is whole in the journal, and whose row a crash left pending,
/// stays pending over the start of a zone that was served signed. Without the hold, the start
/// settles it as applied. The next writer finds the result still owed.
#[cfg(debug_assertions)]
#[test]
fn a_start_settles_no_pending_change_of_a_signed_zone() {
    for signed in [true, false] {
        let (dir, manager, _live) = two_zones();
        let (key, command) = crashed_after_its_frame(&manager, "k1");
        drop(manager);
        if signed {
            serve_signed(&dir, "example.test");
        }
        let (manager, _live, _replayed, _recovered) = restarted_recovered(&dir);
        let row = manager
            .control
            .stored_record_change(&key, UnixSeconds::new(9_999))
            .unwrap()
            .unwrap();
        let pending = matches!(row.result(), state::RecordResult::Pending { .. });
        assert_eq!(pending, signed, "{row:?}");
        let state = match signed {
            true => CommandState::Received,
            false => CommandState::Activated,
        };
        assert_eq!(state_of(&manager, &command), state);
        assert_eq!(manager.owed_barrier(&id()).is_some(), signed);
    }
}
