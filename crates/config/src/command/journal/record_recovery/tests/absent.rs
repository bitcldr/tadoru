//! What a start says of a frame that the journal of a protected zone does not hold: a pending change
//! of records ends once the end of the journal is proven, and nothing is proven of a journal that is
//! gone, that another one replaced, or that the start must not write.

use super::proven::last_of;
use super::signed::torn;
use super::undurable::{waits, without_row};
use super::*;
use crate::command::journal::updates::tests::{generation_of_files, ledger, tree};
use crate::command::journal::updates::{Absence, Source, command_digest};
use crate::command::signing::guard::STOP_LOST;
use crate::command::signing::guard::tests::{serve_signed, word};
use crate::command::signing::lost::tests::{Keys, lose};
use crate::command::tests::{ZONE_RECORDS, replace};
use zone_store::journal::RETRACT_FAILS_AT;

/// Whether the row of `key` settled as `not-in-journal`, or `None` while it is pending.
fn settled_of(manager: &ConfigManager, key: &state::RecordKey) -> Option<bool> {
    let row = manager
        .control
        .stored_record_change(key, UnixSeconds::new(9_999))
        .unwrap()
        .unwrap();
    match row.result() {
        state::RecordResult::Pending { .. } => None,
        state::RecordResult::Settled { body, settled, .. } => Some(
            matches!(settled, state::RecordSettled::Failed { .. })
                && body
                    .as_bytes()
                    .windows(14)
                    .any(|part| part == b"not-in-journal"),
        ),
    }
}

/// Keep the header of the journal of `dir` and no frame.
fn header_alone(dir: &tempfile::TempDir) {
    let path = journal(dir);
    let octets = std::fs::read(&path).unwrap();
    let mut header = Vec::new();
    zone::journal::read(&octets)
        .unwrap()
        .header
        .write(&mut header);
    std::fs::write(&path, header).unwrap();
}

/// A pending change of records of a protected zone ends as `not-in-journal` where the journal ends
/// right before its place, whoever took the short frame away: the replay, the proof for another
/// command that waits, or a start before this one that did not settle it. The first frame of a
/// journal is no other case. Where the disk does not take the proof, or where the journal ends
/// earlier, the row stays pending.
/// Breaks: only a frame that this replay cut counts. The published version is asked for. The base is
/// no end. The end of the journal is not compared.
#[test]
fn a_pending_change_ends_where_the_journal_ends_before_its_place() {
    for (case, ends) in [
        ("torn", true),
        ("torn, and another command waits", true),
        ("the short frame went before", true),
        ("the first frame", true),
        ("the first frame, and the short frame went before", true),
        ("the disk does not take it", false),
        ("the journal ends earlier", false),
    ] {
        let (dir, manager, _live) = match case.starts_with("the first") {
            true => {
                let (dir, manager, live) = serving();
                add_room_zone(&manager);
                (dir, manager, live)
            }
            false => two_zones(),
        };
        let (key, command) = super::pending::crashed(&manager, "k1", LandStep::Row);
        if case.contains("another") {
            waits(&manager, "u9", &["example-test"]);
        }
        drop(manager);
        match case {
            "the first frame" => {
                let path = journal(&dir);
                let mut octets = std::fs::read(&path).unwrap();
                octets.extend_from_slice(&[0, 0, 1]);
                std::fs::write(&path, octets).unwrap();
            }
            "the journal ends earlier" => header_alone(&dir),
            _ if case.contains("went before") => {}
            _ => torn(&dir, 20),
        }
        serve_signed(&dir, "example.test");
        if case.contains("the disk") {
            RETRACT_FAILS_AT.with(|at| at.set(Some(0)));
        }
        let (manager, ..) = restarted_recovered(&dir);
        let state = match ends {
            true => CommandState::Failed,
            false => CommandState::Received,
        };
        assert_eq!(state_of(&manager, &command), state, "{case}");
        assert_eq!(settled_of(&manager, &key), ends.then_some(true), "{case}");
        assert_eq!(manager.owed_barrier(&id()).is_none(), ends, "{case}");
        drop(manager);
        // The answer stays, and the disk takes the proof now.
        let (manager, ..) = restarted_recovered(&dir);
        let ends = ends || case.contains("the disk");
        assert_eq!(settled_of(&manager, &key), ends.then_some(true), "{case}");
    }
}

/// The replay takes the short frame, and the ledger does not take the receipt. The next start finds no
/// frame, stores the receipt once, and a third start keeps it.
/// Break: a row with no frame is no row that waits for the replay.
#[test]
fn a_receipt_that_the_ledger_refused_comes_at_the_next_start() {
    let (dir, manager, _live) = two_zones();
    let (key, command) = super::pending::crashed(&manager, "k1", LandStep::Row);
    drop(manager);
    torn(&dir, 20);
    serve_signed(&dir, "example.test");
    let run = |manager: &ConfigManager, sql: &str| {
        manager.control.lock_for_tests().execute_batch(sql).unwrap();
    };
    let (manager, _live, replayed) = restarted_with(&dir, |manager| {
        run(
            manager,
            "CREATE TRIGGER no_receipt BEFORE UPDATE ON record_changes
             BEGIN SELECT RAISE(ABORT, 'no receipt, for a test'); END",
        );
    });
    assert_eq!(replayed.cut, [id()]);
    assert_eq!(settled_of(&manager, &key), None);
    run(&manager, "DROP TRIGGER no_receipt");
    drop(manager);
    let mut answers = Vec::new();
    for start in [2, 3] {
        let (manager, _live, replayed) = restarted_with(&dir, |_| {});
        assert!(replayed.cut.is_empty(), "{start}");
        assert_eq!(settled_of(&manager, &key), Some(true), "{start}");
        assert_eq!(state_of(&manager, &command), CommandState::Failed);
        let row = manager.control.record_change_of(&key).unwrap().unwrap();
        answers.push(row.result().clone());
    }
    assert_eq!(answers[0], answers[1]);
}

/// The journal of a zone that was served signed is gone, with the zone or not, and the ledger knows
/// it. So a command that names the zone, one that names no zone, and a change of records with no row
/// each wait. With no protected name, each of them ends, because no journal holds it.
/// Breaks: a journal that the scan did not read is not asked for. Only the running generation says
/// that a journal is there. The zones of the ledger are not listed.
#[test]
fn a_journal_that_is_gone_ends_no_command() {
    for (name, zones) in [
        ("u9", &["example-test"][..]),
        ("u9", &[][..]),
        ("a change of records with no row", &["other-test"][..]),
    ] {
        for (signed, folder) in [(true, true), (true, false), (false, true), (false, false)] {
            let (dir, manager, _live) = two_zones();
            let (manager, command) = match name {
                "u9" => {
                    deleted(&manager);
                    let command = waits(&manager, name, zones);
                    (manager, command)
                }
                // The process that made the row owes its result, and takes no change of the zone.
                _ => {
                    let command = without_row(&manager);
                    drop(manager);
                    let manager = reopened(&dir);
                    deleted(&manager);
                    (manager, command)
                }
            };
            drop(manager);
            match folder {
                true => std::fs::remove_file(journal(&dir)).unwrap(),
                false => std::fs::remove_dir_all(journal(&dir).parent().unwrap()).unwrap(),
            }
            if signed {
                serve_signed(&dir, "example.test");
            }
            let state = match signed {
                true => CommandState::Received,
                false => CommandState::Failed,
            };
            for start in [1, 2] {
                let (manager, ..) = restarted_recovered(&dir);
                let is = state_of(&manager, &command);
                assert_eq!(is, state, "{name}, {zones:?}, {signed}, {folder}, {start}");
            }
        }
    }
}

/// The frame of a change of records with no row can be in any journal. So the change waits while a
/// journal that the ledger knows is gone with its directory, also where no zone is signed. A command
/// that names another zone ends.
/// Break: only the zones of the generation and of the command are looked at.
#[test]
fn a_change_with_no_row_waits_for_each_journal_of_the_ledger() {
    for without in [true, false] {
        let (dir, manager, _live) = two_zones();
        let command = match without {
            true => without_row(&manager),
            false => waits(&manager, "u9", &["other-test"]),
        };
        drop(manager);
        std::fs::remove_dir_all(journal(&dir).parent().unwrap()).unwrap();
        let state = match without {
            true => CommandState::Received,
            false => CommandState::Failed,
        };
        let (manager, ..) = restarted_recovered(&dir);
        assert_eq!(state_of(&manager, &command), state, "{without}");
    }
}

/// Delete the zone example-test, which leaves its journal and the rows of it in the ledger.
fn deleted(manager: &ConfigManager) {
    delete(manager, "example-test");
}

fn delete(manager: &ConfigManager, zone: &str) {
    let gone = ["zone.toml", "records.zone"].map(|file| crate::command::Payload::DeleteFile {
        path: format!("zones/{zone}/{file}").into(),
    });
    let gone = crate::command::Payload::Batch(gone.to_vec());
    generation(manager, &format!("gone-{zone}"), gone, 150);
}

/// The state root of another machine after a restore of an archive of `dir`, which carries the
/// generation that runs and no journal, as each archive.
fn restored_elsewhere(dir: &tempfile::TempDir) -> tempfile::TempDir {
    use crate::command::witness::tests::restores::built;
    let roots = crate::command::tests::roots_of(dir);
    let manager = ConfigManager::open(&roots).unwrap();
    let revision = manager.generations.current().unwrap().unwrap();
    let record = manager.recorded_generation(revision).unwrap().unwrap();
    drop(manager);
    let files = record.manifest.iter().map(|entry| entry.path.clone());
    let files = files.collect();
    // A backup asks for the lock file of the prune, which a server makes at its start.
    state::prune_lock::PruneLock::make(&roots.state.path).unwrap();
    let what = state::backup::What {
        state_root: roots.state.path,
        carry: state::backup::Carry::These(vec![state::backup::Wanted { revision, files }]),
        telemetry: false,
        passphrase: None,
        revision,
        version: String::from("0.1.0"),
        witness: true,
    };
    let scratch = tempfile::tempdir().unwrap();
    let archive = scratch.path().join("archive");
    state::backup::write(&what, &archive).unwrap();
    let staged = state::backup::stage(&archive, "0.1.0", None).unwrap();

    let (other, manager) = crate::command::tests::manager();
    drop(manager);
    let root = crate::command::tests::roots_of(&other).state.path;
    let pinned = state::backup::PinnedRoot::open(&root).unwrap();
    state::backup::put_in_place(&staged, &pinned).unwrap();
    let [ledger, serials] = ["ledger", "witness"].map(|name| scratch.path().join(name));
    for part in [&ledger, &serials] {
        std::fs::create_dir(part).unwrap();
    }
    let staged_ledger = staged.ledger().unwrap();
    let opened = state::ControlStore::open_copy(&staged_ledger, &ledger).unwrap();
    opened.close().unwrap();
    let copy = staged.witness_copy().unwrap().unwrap();
    let copy = state::SerialWitness::open_copy(&copy, &serials).unwrap();
    let at = UnixSeconds::new(180);
    let witness = state::state_file::RestoreWitness::Unowned { at };
    built(&other, &ledger, Some(&copy), 180, witness);
    other
}

/// The journal of a deleted zone is gone, the ledger knows it, and another name is protected. A
/// change of records with no row ends where a generation says that the zone was no signed one, and
/// where no generation holds the zone, also after a restore on another machine. It waits where a
/// generation does not read, and where the row of a protected name has the id of the zone.
/// Breaks: a journal that the ledger knows makes each change wait. A generation that does not read
/// is one that does not hold the zone. The rows of the witness are not asked.
#[test]
fn a_deleted_zone_with_no_journal_holds_no_change() {
    for (case, state) in [
        ("a generation says its name", CommandState::Failed),
        ("no generation holds it", CommandState::Failed),
        ("a restore on another machine", CommandState::Failed),
        ("a generation does not read", CommandState::Received),
        ("it was served signed", CommandState::Received),
    ] {
        let (dir, manager, _live) = two_zones();
        let command = without_row(&manager);
        drop(manager);
        let manager = reopened(&dir);
        if case == "a restore on another machine" {
            // The archive has no journal, and a zone that runs with none holds each such change.
            delete(&manager, "other-test");
        }
        deleted(&manager);
        let mut older = manager.generations.try_revisions().unwrap();
        older.pop();
        drop(manager);
        serve_signed(&dir, "another.test");
        std::fs::remove_dir_all(journal(&dir).parent().unwrap()).unwrap();
        let dir = match case {
            "a restore on another machine" => restored_elsewhere(&dir),
            _ => dir,
        };
        let folder = dir.path().join("state/generations");
        for revision in older {
            let revision = folder.join(revision.to_string());
            match case {
                "no generation holds it" | "it was served signed" => {
                    std::fs::remove_dir_all(revision).unwrap();
                }
                "a generation does not read" => {
                    std::fs::remove_dir_all(revision.join("zones")).unwrap();
                    std::fs::write(revision.join("zones"), "no directory").unwrap();
                }
                _ => {}
            }
        }
        if case == "it was served signed" {
            let file = dir.path().join("state").join(state::STATE_FILE);
            let row = "INSERT INTO witness (apex, name, first, serial, digest, digest_version,
                           state, zone_id, served_at)
                       SELECT apex, name, 1, 1, NULL, 1, 'served', 'example-test', 1
                       FROM served_signed";
            let store = rusqlite::Connection::open(file).unwrap();
            assert_eq!(store.execute(row, []).unwrap(), 1);
        }
        for start in [1, 2] {
            let (manager, _, _, recovered) = restarted_recovered(&dir);
            let bar = manager.signing_bar(&id());
            let named = case == "a generation says its name";
            assert_eq!(bar.is_none(), named, "{case}: {bar:?}");
            let is = state_of(&manager, &command);
            assert_eq!(is, state, "{case}, {start}: {:?}", recovered.waiting);
        }
    }
}

/// The proof is one of the journal that the scan read. Where another journal is in its place, or the
/// same one with another end, nothing is proven and no octet of it goes.
/// Breaks: no look at the id. No look at the last sequence.
#[test]
fn a_journal_that_changed_after_the_scan_proves_nothing() {
    for case in ["the same", "another id", "another end"] {
        let (dir, manager, _live) = two_zones();
        let command = waits(&manager, "u9", &["example-test"]);
        let digest = command_digest(&command);
        serve_signed(&dir, "example.test");
        let manager = {
            drop(manager);
            reopened(&dir)
        };
        let wanted = std::collections::HashSet::from([digest]);
        let scan = manager.scan_journals(&wanted);
        match case {
            "another id" => {
                let octets = std::fs::read(journal(&dir)).unwrap();
                let read = zone::journal::read(&octets).unwrap();
                let (mut other, mut own) = (Vec::new(), Vec::new());
                read.header.write(&mut own);
                let header = Header {
                    id: new_id(),
                    ..read.header.clone()
                };
                header.write(&mut other);
                other.extend_from_slice(&octets[own.len()..]);
                std::fs::write(journal(&dir), other).unwrap();
            }
            "another end" => header_alone(&dir),
            _ => {}
        }
        torn_after(&dir);
        let left = std::fs::read(journal(&dir)).unwrap();
        let bars = manager.start_bars();
        let mut absence = Absence::new(&manager, &bars, &wanted);
        let proven = absence.of(&digest, &[String::from("example-test")], &scan);
        let same = case == "the same";
        assert_eq!(proven.is_ok(), same, "{case}: {proven:?}");
        assert_eq!(
            std::fs::read(journal(&dir)).unwrap() == left,
            !same,
            "{case}"
        );
    }
}

/// Three octets of a frame after the last octet of the journal of `dir`.
fn torn_after(dir: &tempfile::TempDir) {
    let mut octets = std::fs::read(journal(dir)).unwrap();
    octets.extend_from_slice(&[0, 0, 1]);
    std::fs::write(journal(dir), octets).unwrap();
}

/// A zone has no journal only where the ledger knows none. A header that was cut short stays in its
/// place, and a new journal that did not take its place is one that the ledger knows. Neither
/// changes over two starts.
/// Breaks: the header goes aside. The ledger is not asked.
#[test]
fn a_journal_that_is_not_whole_is_not_no_journal() {
    for case in ["a short header", "a new journal", "none"] {
        let (dir, manager, _live) = serving();
        let zones = dir.path().join("state").join(crate::ZONES_DIR);
        let header = Header {
            zone: id(),
            id: new_id(),
            base: 0,
            base_checksum: [0; 32],
            replacement: None,
        };
        match case {
            "a short header" => {
                drop(Journal::create(&zones, &header).unwrap());
                let octets = std::fs::read(journal(&dir)).unwrap();
                std::fs::write(journal(&dir), &octets[..9]).unwrap();
            }
            "a new journal" => {
                Journal::write_new(&zones, &header).unwrap();
                let revision = manager.generations.current().unwrap().unwrap();
                manager
                    .control
                    .record_journal(header.id.octets(), "example-test", 0, [0; 32], revision)
                    .unwrap();
            }
            _ => std::fs::create_dir_all(zones.join("example-test")).unwrap(),
        }
        drop(manager);
        serve_signed(&dir, "example.test");
        let before = tree(&zones);
        for start in [1, 2] {
            let (_manager, _live, replayed) = restarted_with(&dir, |_| {});
            let source = replayed.source_of(&id());
            let is_none = matches!(source, Source::NoJournal { .. });
            assert_eq!(is_none, case == "none", "{case}, {start}: {source:?}");
            assert_eq!(tree(&zones), before, "{case}, {start}");
        }
    }
}

/// Where only the lost facts of the signing stop a primary, nothing says that it is a signed zone.
/// So a start takes no octet of its journal, not even a frame cut short, and it ends no command and
/// no change of it. The stop keeps its reason. Once the key file says its apex, the start does all
/// of it, as for any zone.
/// Breaks: the replay cuts, or proves. The recovery takes the frame back for the command. The row
/// ends with no proof.
#[test]
fn a_start_with_lost_facts_writes_nothing_to_a_journal() {
    for (torn_frame, plain) in [(true, true), (true, false), (false, true)] {
        let (dir, manager, _live) = two_zones();
        let (key, command) = super::pending::crashed(&manager, "k1", LandStep::Row);
        if plain {
            waits(&manager, "u9", &["example-test"]);
        }
        drop(manager);
        if torn_frame {
            torn(&dir, 20);
        }
        lose(&dir);
        let start = |keys: Keys| {
            let live = Arc::new(Live::starting());
            let manager = keys.given(
                ConfigManager::open(&crate::command::tests::roots_of(&dir))
                    .unwrap()
                    .with_live(Arc::clone(&live)),
            );
            let at = UnixSeconds::new(190);
            manager.witness().open_witness(at).unwrap();
            manager.recover(at).unwrap();
            let replayed = crate::command::witness::tests::replay(&manager, &live, true).unwrap();
            (manager, live, replayed)
        };
        let zones = dir.path().join("state").join(crate::ZONES_DIR);
        let before = (tree(&zones), ledger(&dir));
        for turn in [1, 2] {
            let (manager, live, replayed) = start(Keys::default().damaged("bad"));
            assert_eq!(*replayed.source_of(&id()), Source::Unknown, "{turn}");
            assert!(replayed.cut.is_empty(), "{turn}");
            for zone in [id(), other_id()] {
                let reason = stop_of(&live, &zone).unwrap();
                assert_eq!(word(&reason), STOP_LOST, "{turn}: {reason}");
            }
            assert_eq!(settled_of(&manager, &key), None, "{turn}");
            drop(manager);
            assert_eq!((tree(&zones), ledger(&dir)), before, "{turn}");
        }
        let (manager, live, _replayed) = start(Keys::default());
        assert_eq!(stop_of(&live, &id()), None);
        assert_eq!(state_of(&manager, &command), CommandState::Failed);
        assert_ne!(tree(&zones) == before.0, torn_frame);
    }
}

/// The journal of a protected zone is read and proven, and the set of the start does not take what
/// it gives. The zone is stopped, so its journal says nothing of what it serves. The control is the
/// same start with nothing in the way of the set.
/// Break: the explicit stop of the zone is not asked for.
#[test]
fn a_journal_that_the_set_does_not_take_proves_nothing() {
    for refused in [true, false] {
        crate::command::hand_edit::uncheck_hand_edits();
        let (dir, manager, _live) = serving();
        let delegated =
            format!("{ZONE_RECORDS}iot IN NS ns.iot.example.test.\nns.iot IN A 192.0.2.53\n");
        let records = replace("zones/example-test/records.zone", &delegated);
        generation(&manager, "cut", records, 150);
        let delete = crate::command::journal::updates::tests::update(
            &[0, 2, 0, 255, 0, 0, 0, 0, 0, 0],
            b"\x03iot",
        );
        manager
            .zones()
            .submit_update(update("u1", delete), UnixSeconds::new(200))
            .unwrap();
        if refused {
            let forward = "[[forward]]\nsuffix = \"iot.example.test\"\nto = [\"192.0.2.53\"]\n";
            generation_of_files(&manager, "forward", replace("server.toml", forward), 280);
        }
        drop(manager);
        serve_signed(&dir, "example.test");
        let (_manager, live, replayed) = restarted_with(&dir, |_| {});
        assert_eq!(stop_of(&live, &id()).is_some(), refused);
        let last = last_of(replayed.source_of(&id())).map(|last| last.0);
        assert_eq!(last, (!refused).then_some(1));
    }
}
