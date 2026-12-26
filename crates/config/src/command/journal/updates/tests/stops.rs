//! The stop of a zone for its journal or its files, and an update of a stopped zone.

use super::*;

/// A journal cut back to a whole frame, below what this process appended or what the ledger
/// holds, is refused as lost, and nothing is appended or published.
#[cfg(debug_assertions)]
#[test]
fn a_journal_short_of_what_is_known_is_refused() {
    let (dir, manager, live) = serving();
    manager
        .zones()
        .submit_update(command("u1", add("a", 1)), UnixSeconds::new(200))
        .unwrap();
    let after_one = std::fs::read(journal(&dir)).unwrap();
    manager
        .zones()
        .submit_update(command("u2", add("b", 2)), UnixSeconds::new(210))
        .unwrap();
    std::fs::write(journal(&dir), &after_one).unwrap();
    for restarted in [false, true] {
        if restarted {
            // The heads of this process are gone after a restart, and the ledger still knows.
            manager.heads.lock().unwrap().clear();
        }
        let name = format!("u3-{restarted}");
        let error = manager
            .zones()
            .submit_update(command(&name, add("c", 3)), UnixSeconds::new(220))
            .expect_err("the journal ends short");
        assert_eq!(error.rcode(), Rcode::SERVFAIL, "{error}");
        assert_eq!(transactions(&dir).len(), 1);
        let row = manager.control.get(&id(&name)).unwrap().unwrap();
        assert_eq!(row.state, CommandState::Failed);
    }
    let c = dns_proto::Name::from_text("c.example.test").unwrap();
    assert!(
        !live
            .load()
            .zones
            .iter()
            .any(|zone| zone.holds().any(|record| record.name == c))
    );
}

/// The check of a generation replays the journal and writes nothing, and a zone that the
/// change does not touch refuses nothing. A damaged journal stops its zone, as the start does,
/// and the file stays as it is. A torn tail stays, and the zone is served replayed. A header
/// cut short stays too. The next start cuts the tail and moves the header aside.
#[test]
fn the_check_of_a_generation_writes_nothing_and_stops_what_the_start_stops() {
    for case in ["damaged", "torn", "header"] {
        let (dir, manager, live) = serving();
        if case == "header" {
            std::fs::create_dir_all(journal(&dir).parent().unwrap()).unwrap();
            std::fs::write(journal(&dir), b"TAD").unwrap();
        } else {
            for (name, label, last) in [("u1", "a", 1), ("u2", "b", 2)] {
                manager
                    .zones()
                    .submit_update(command(name, add(label, last)), UnixSeconds::new(200))
                    .unwrap();
            }
        }
        let mut bytes = std::fs::read(journal(&dir)).unwrap();
        match case {
            "damaged" => *bytes.last_mut().unwrap() ^= 1,
            "torn" => bytes.extend_from_slice(&[0, 0, 1]),
            _ => {}
        }
        std::fs::write(journal(&dir), &bytes).unwrap();
        generation(&manager, "note", note(), 300);
        assert_eq!(std::fs::read(journal(&dir)).unwrap(), bytes, "{case}");
        match case {
            "damaged" => {
                let reason = stop_of(&live).flatten().expect("stopped");
                assert!(reason.contains("damaged"), "{reason}");
                let states = manager.zones().zone_states(&live.snapshot());
                assert_eq!(states[0].1, ZoneState::Stopped, "{states:?}");
            }
            "torn" => assert!(serves(&live, "b"), "{case}"),
            _ => assert_eq!(stop_of(&live), Some(None), "{case}"),
        }
        drop(manager);
        let (_manager, _live, replayed) = restarted(&dir);
        match case {
            "damaged" => assert_eq!(replayed.stopped.len(), 1, "{case}"),
            _ => assert_eq!(replayed.cut, [example_test()], "{case}"),
        }
    }
}

/// A rollback and a restore list a zone whose current journal under the parent is lost,
/// though the parent neither marks nor lists it. The journal was made under the
/// parent and is missing, and the ledger knows sequence 1 of it. A missing journal that took
/// no update is not lost, and the generation records nothing for its zone, unless a command
/// that names the zone waits. A file that holds another empty journal of the zone is lost, and
/// so is a header cut short in place while a command waits. A restore submits
/// `Payload::Adopt` over the generation that it put back.
#[cfg(debug_assertions)]
#[test]
fn a_rollback_and_a_restore_list_a_zone_whose_journal_is_lost() {
    // What stands in place of the journal at the rollback.
    #[derive(Debug, Clone, Copy)]
    enum Left {
        Missing,
        AnotherEmptyJournal,
        HeaderCutShort,
    }
    // The put-back command, whether the journal took an update, what is left of it, whether a
    // command waits for the zone, and whether the generation lists the zone.
    let cases = [
        (
            Payload::Rollback {
                to: Revision::new(1),
            },
            true,
            Left::Missing,
            false,
            true,
        ),
        (
            Payload::Rollback {
                to: Revision::new(1),
            },
            false,
            Left::Missing,
            false,
            false,
        ),
        (
            Payload::Rollback {
                to: Revision::new(1),
            },
            false,
            Left::Missing,
            true,
            true,
        ),
        (
            Payload::Rollback {
                to: Revision::new(1),
            },
            true,
            Left::AnotherEmptyJournal,
            false,
            true,
        ),
        (
            Payload::Rollback {
                to: Revision::new(1),
            },
            false,
            Left::HeaderCutShort,
            true,
            true,
        ),
        (Payload::Adopt, true, Left::Missing, false, true),
    ];
    for (put_back, updated, left, waits, lost) in cases {
        let (dir, manager, _live) = serving();
        generation(&manager, "n1", note_at("one"), 150);
        let revision = manager.generations.current().unwrap().unwrap();
        if updated {
            manager
                .zones()
                .submit_update(command("u1", add("a", 1)), UnixSeconds::new(200))
                .unwrap();
        } else {
            let header = Header {
                zone: example_test(),
                id: new_id(),
                base: 0,
                base_checksum: [0; 32],
                replacement: None,
            };
            let zones = dir.path().join("state").join(crate::ZONES_DIR);
            manager
                .control
                .record_journal(header.id.octets(), "example-test", 0, [0; 32], revision)
                .unwrap();
            drop(Journal::create(&zones, &header).unwrap());
            manager.control.record_in_place(header.id.octets()).unwrap();
        }
        let (journals, unmarked) = running_record(&manager);
        assert!(
            journals.is_empty() && unmarked.is_empty(),
            "{journals:?} {unmarked:?}"
        );
        let bytes = std::fs::read(journal(&dir)).unwrap();
        std::fs::remove_file(journal(&dir)).unwrap();
        match left {
            Left::Missing => {}
            // An empty journal that the ledger does not know: the old rules mark an empty
            // journal at its base, so only the lost reading lists the zone.
            Left::AnotherEmptyJournal => {
                let (header, _) = Header::read(&bytes).unwrap();
                let other = Header {
                    id: new_id(),
                    ..header
                };
                let zones = dir.path().join("state").join(crate::ZONES_DIR);
                drop(Journal::create(&zones, &other).unwrap());
            }
            Left::HeaderCutShort => std::fs::write(journal(&dir), &bytes[..10]).unwrap(),
        }
        manager.heads.lock().unwrap().clear();
        if waits {
            // A command at `received` that names the zone can be in the journal in place.
            manager
                .control
                .record_without_revision(
                    &id("u9"),
                    &origin(),
                    &tadoru_core::Acting::server(),
                    "update",
                    &["example-test"],
                    UnixSeconds::new(290),
                )
                .unwrap();
        }
        generation(&manager, "back", put_back.clone(), 300);
        let (journals, unmarked) = running_record(&manager);
        assert!(journals.is_empty(), "{put_back:?} {left:?}: {journals:?}");
        if lost {
            assert_eq!(unmarked, ["example-test"], "{put_back:?} {left:?}");
        } else {
            assert!(unmarked.is_empty(), "{put_back:?} {left:?}: {unmarked:?}");
        }
    }
}

/// A start with no record, after a crash in a bumped thaw, writes the bumped text through no
/// link and reads no file that is not regular: a zone directory that is a link to a place out
/// of the config root, which holds the edit, is left as it is, and a pipe in place of the
/// `records.zone` does not hold the start. Review found the path read and written as it stood.
#[test]
fn a_start_with_no_record_writes_the_bump_through_no_link_and_no_pipe() {
    // A link to a directory out of the config root that holds the edit.
    let (dir, manager, _live, frozen) = frozen_serving();
    let (edit, _bumped) = bump_edit(&dir, frozen);
    thaw_crashing(manager, crate::command::CrashBefore::Projection);
    std::fs::remove_file(dir.path().join("state/projected.toml")).unwrap();
    let zone_dir = dir.path().join("config/zones/example-test");
    let outside = dir.path().join("outside");
    std::fs::rename(&zone_dir, &outside).unwrap();
    std::os::unix::fs::symlink(&outside, &zone_dir).unwrap();
    let _ = restarted(&dir);
    assert_eq!(
        std::fs::read_to_string(outside.join("records.zone")).unwrap(),
        edit,
        "the file out of the config root is unchanged"
    );

    // A pipe in place of the `records.zone`.
    let (dir, manager, _live, frozen) = frozen_serving();
    bump_edit(&dir, frozen);
    thaw_crashing(manager, crate::command::CrashBefore::Projection);
    std::fs::remove_file(dir.path().join("state/projected.toml")).unwrap();
    std::fs::remove_file(root_records(&dir)).unwrap();
    let made = std::process::Command::new("mkfifo")
        .arg(root_records(&dir))
        .status()
        .unwrap();
    assert!(made.success(), "a pipe");
    let (sent, received) = std::sync::mpsc::channel();
    let path = dir.path().to_path_buf();
    std::thread::spawn(move || {
        let live = Arc::new(Live::starting());
        let roots = crate::command::tests::roots_of_path(&path);
        let manager = ConfigManager::open(&roots).unwrap().with_live(live);
        let recovered = manager.recover(UnixSeconds::new(190)).is_ok();
        let _ = sent.send(recovered);
    });
    let recovered = received
        .recv_timeout(std::time::Duration::from_secs(10))
        .expect("the start does not wait on the pipe");
    assert!(recovered, "the recovery ends");
}

/// The applier reads the text that a bump replaced through held directories. The zone
/// directory swapped for a link to a place out of the config root that holds the edit, right
/// before the read opens it, is no text of the root, so the thaw bound to the digest of the
/// edit is refused. A read by the path followed the link and took the edit outside for the
/// text of the root.
#[test]
fn the_applier_reads_the_text_a_bump_replaced_through_no_link() {
    use sha2::Digest as _;
    let (dir, manager, _live, frozen) = frozen_serving();
    let (edit, bumped) = bump_edit(&dir, frozen);
    let thaw = crate::generation::ThawRecord {
        bumped_from: Some(<[u8; 32]>::from(sha2::Sha256::digest(edit.as_bytes()))),
        ..thaw_of(frozen, frozen.serial.plus(1).value())
    };
    let zone = dir.path().join("config/zones/example-test");
    let outside = dir.path().join("outside");
    let fired = std::rc::Rc::new(std::cell::Cell::new(false));
    let _hooked = {
        let (zone, outside, raised) = (zone.clone(), outside.clone(), fired.clone());
        crate::walk::hook(move |path, point| {
            if !raised.get() && point == crate::walk::Point::Directory && path == zone {
                raised.set(true);
                std::fs::rename(&zone, &outside).unwrap();
                std::os::unix::fs::symlink(&outside, &zone).unwrap();
            }
        })
    };
    let error = manager
        .submit(thaw_command("thaw-1", bumped, thaw), UnixSeconds::new(400))
        .expect_err("the link was followed")
        .to_string();
    assert!(fired.get(), "the hook never ran");
    assert!(error.contains("does not hold"), "{error}");
}

/// A start with no record writes the bumped text through held directories: the zone
/// directory swapped for a link to a place out of the config root right before the start reads
/// the edit leaves the place out of the root as it was. A write by the path wrote there.
#[test]
fn a_start_with_no_record_writes_the_bump_through_no_swapped_link() {
    let (dir, manager, _live, frozen) = frozen_serving();
    let (edit, _bumped) = bump_edit(&dir, frozen);
    thaw_crashing(manager, crate::command::CrashBefore::Projection);
    std::fs::remove_file(dir.path().join("state/projected.toml")).unwrap();
    let zone = dir.path().join("config/zones/example-test");
    let outside = dir.path().join("outside");
    std::fs::create_dir(&outside).unwrap();
    std::fs::write(outside.join("records.zone"), &edit).unwrap();
    let moved = dir.path().join("moved");
    let fired = std::rc::Rc::new(std::cell::Cell::new(false));
    let _hooked = {
        let (zone, outside, raised) = (zone.clone(), outside.clone(), fired.clone());
        crate::walk::hook(move |path, point| {
            if !raised.get()
                && point == crate::walk::Point::File
                && path == zone.join("records.zone")
            {
                raised.set(true);
                std::fs::rename(&zone, &moved).unwrap();
                std::os::unix::fs::symlink(&outside, &zone).unwrap();
            }
        })
    };
    let _ = restarted(&dir);
    assert!(fired.get(), "the hook never ran");
    assert_eq!(
        std::fs::read_to_string(outside.join("records.zone")).unwrap(),
        edit,
        "the file out of the config root is unchanged"
    );
}

/// A creation of a file that the configuration holds is [`CommandError::Exists`], and a
/// deletion of one that it does not hold is [`CommandError::Missing`], so a route that makes or
/// deletes a whole zone answers them as a zone that exists or that is not there.
#[test]
fn a_file_that_exists_or_is_missing_is_a_typed_refusal() {
    let (_dir, manager, _live) = serving();
    let exists = Payload::CreateFile {
        path: zone_file("example-test", "zone.toml"),
        content: String::from(
            "name = \"other.test\"\nkind = \"primary\"\nquery_from = [\"0.0.0.0/0\", \"::/0\"]\n",
        ),
    };
    let error = manager
        .submit(
            crate::command::tests::command("exists", exists),
            UnixSeconds::new(300),
        )
        .expect_err("the file exists");
    assert!(matches!(error, CommandError::Exists(_)), "{error}");
    let missing = Payload::DeleteFile {
        path: zone_file("nothing-here", "zone.toml"),
    };
    let error = manager
        .submit(
            crate::command::tests::command("missing", missing),
            UnixSeconds::new(310),
        )
        .expect_err("the file is missing");
    assert!(matches!(error, CommandError::Missing(_)), "{error}");
}

/// After a start, a remade journal takes updates: the marks of the journal before it do not
/// count, and the zone served holds the remake, which holds nothing past its floor. Once the
/// ledger knows a sequence past its end, the next update is refused as lost.
#[cfg(debug_assertions)]
#[test]
fn a_remade_journal_takes_updates_until_it_is_lost() {
    let (dir, remake, ledger) = remade(true, |zones, header, _| {
        drop(Journal::create(zones, header).unwrap());
    });
    let (manager, _live, replayed) = restarted(&dir);
    assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);
    assert_eq!(
        manager
            .zones()
            .submit_update(command("u2", add("b", 2)), UnixSeconds::new(300))
            .unwrap(),
        UpdateDone::Applied
    );
    assert_eq!(
        manager.control.places_of(&id("u2")).unwrap()[0].journal,
        remake
    );

    ledger
        .lock_for_tests()
        .execute(
            "UPDATE journal_highest SET sequence = 9 WHERE journal = ?1",
            [remake.as_slice()],
        )
        .unwrap();
    let error = manager
        .zones()
        .submit_update(command("u3", add("c", 3)), UnixSeconds::new(310))
        .expect_err("the journal is lost");
    assert!(error.to_string().contains("is lost"), "{error}");
}

/// A journal that the marks name and that is missing is lost, and its zone is stopped. A
/// journal made under one revision and missing when the next was made is lost at that
/// generation, which keeps its anchor, so the start replays it when it comes back.
#[test]
fn a_lost_journal_stops_and_one_lost_at_a_generation_comes_back() {
    let (dir, manager, _live) = serving();
    manager
        .zones()
        .submit_update(command("u1", add("a", 1)), UnixSeconds::new(200))
        .unwrap();
    generation(&manager, "note", note(), 250);
    drop(manager);
    std::fs::remove_file(journal(&dir)).unwrap();
    let (_manager, _live, replayed) = restarted(&dir);
    assert_eq!(replayed.stopped.len(), 1);
    // The missing journal does not reach the head mark, so it is lost.
    assert!(
        replayed.stopped[0].1.contains("is lost"),
        "{}",
        replayed.stopped[0].1
    );

    // Made under revision 1, aside when revision 2 was made, back for the start. The journal
    // was lost at revision 2, because the ledger knew sequence 1 of it, so revision 2 kept the
    // anchor as base and head, and the start replays the journal that came back.
    let (dir, manager, _live) = serving();
    manager
        .zones()
        .submit_update(command("u1", add("a", 1)), UnixSeconds::new(200))
        .unwrap();
    let path = journal(&dir);
    let aside = path.with_extension("aside");
    std::fs::rename(&path, &aside).unwrap();
    generation(&manager, "note", note(), 250);
    let marks = running_marks(&manager);
    assert_eq!((marks.base.sequence, marks.head.sequence), (0, 0));
    std::fs::rename(&aside, &path).unwrap();
    drop(manager);
    let (_manager, live, replayed) = restarted(&dir);
    assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);
    assert!(replayed.at_files.is_empty(), "{:?}", replayed.at_files);
    assert!(serves(&live, "a"));
}

/// Where no zone replays, the start checks the set at its files with each zone that it
/// stops by its name. `other.test` is stopped for its damaged journal, so the MX at
/// `mail.other.test` breaks no rule, and the start serves it.
#[test]
fn the_start_checks_the_set_at_its_files_with_its_stops() {
    // The marks of the journal across a hand edit of a dynamic zone.
    crate::command::hand_edit::uncheck_hand_edits();
    let dir = mended_then_damaged();
    let (_manager, live, replayed) = restarted(&dir);
    let stopped: Vec<_> = replayed.stopped.iter().map(|(id, _)| id.clone()).collect();
    assert_eq!(stopped, [other_test()]);
    assert!(serves(&live, "mx"));
}

/// An update of a stopped zone that reaches `Zone::update` fails as `Failed`, with SERVFAIL.
/// Its problem row reads back the same.
#[test]
fn an_update_of_a_stopped_zone_fails() {
    let (_dir, _manager, live) = serving();
    let held = live.load();
    let zone = held.zones.iter().find(|zone| *zone.id() == example_test());
    let stopped = zone
        .expect("the zone")
        .clone()
        .with_stopped(Arc::from("damaged"));
    let now = std::time::SystemTime::now();
    let error = stopped.update(&add("a", 1), zone::SerialScheme::default(), now);
    let failed = UpdateFailed::from_update(error.expect_err("a stopped zone"));
    assert!(matches!(failed, UpdateFailed::Failed { .. }), "{failed}");
    assert_eq!(failed.rcode(), Rcode::SERVFAIL);
    let read = UpdateFailed::from_problem(&failed.problem()).expect("a problem that reads");
    assert!(matches!(read, UpdateFailed::Failed { .. }), "{read}");
    assert_eq!(read.to_string(), failed.to_string());
}

/// The passes of the start read each replayed zone that a set does not keep as stopped.
/// `example.test` and `other.test` each take a cut at `iot` through an update, and a forward
/// sits at each cut. `third.test` and `fourth.test` lose their cut at `iot`, under a forward
/// too. A pass that read a zone not yet kept at its files found the forward of that zone inside
/// it. Then every set with both zones that break a check was refused, and all four zones were
/// stopped. Now the two zones with their new cuts keep their replays.
#[test]
fn the_passes_of_the_start_count_a_zone_not_yet_kept_as_stopped() {
    let (dir, manager, _live) = serving();
    add_other(&manager);
    add_cut_zone(&manager, "third", 121);
    add_cut_zone(&manager, "fourth", 122);
    let mut cut = vec![0, 2, 0, 1, 0, 0, 1, 0x2c, 0, 16];
    cut.extend_from_slice(b"\x02ns\x07example\x03org\x00");
    manager
        .zones()
        .submit_update(
            command("e1", update(&cut, b"\x03iot")),
            UnixSeconds::new(200),
        )
        .unwrap();
    manager
        .zones()
        .submit_update(
            command_other("o1", update_in(OTHER, &cut, b"\x03iot")),
            UnixSeconds::new(201),
        )
        .unwrap();
    forward_under_deleted_cuts(&manager, &["third", "fourth"]);
    drop(manager);
    let mut forwards = String::new();
    for label in ["example", "other", "third", "fourth"] {
        forwards.push_str(&format!(
            "[[forward]]\nsuffix = \"iot.{label}.test\"\nto = [\"192.0.2.53\"]\n"
        ));
    }
    let (_live, started) = started_with_server(&dir, &forwards);
    let replayed = started.unwrap();
    let mut kept: Vec<_> = replayed
        .replayed
        .iter()
        .map(|(id, _)| id.as_str())
        .collect();
    kept.sort_unstable();
    assert_eq!(
        kept,
        ["example-test", "other-test"],
        "{:?}",
        replayed.stopped
    );
    let mut stopped: Vec<_> = replayed.stopped.iter().map(|(id, _)| id.as_str()).collect();
    stopped.sort_unstable();
    assert_eq!(stopped, ["fourth-test", "third-test"]);
}

/// The journal of the zone of such a forward is damaged. A change of `server.toml` still
/// passes, because the check reads the zone that it stops by its name alone. The start then
/// stops that zone, and serves `other.test`.
#[test]
fn a_damaged_zone_under_such_a_forward_stops_alone() {
    let (dir, manager, live) = serving();
    add_other(&manager);
    manager
        .zones()
        .submit_update(command("a", add("a", 1)), UnixSeconds::new(190))
        .unwrap();
    forward_at_added_cut(&manager);
    let mut bytes = std::fs::read(journal(&dir)).unwrap();
    let at = bytes.len() - 40;
    bytes[at] ^= 0x01;
    std::fs::write(journal(&dir), &bytes).unwrap();
    let toml = crate::command::tests::replace("server.toml", &format!("{FORWARD}# a change\n"));
    generation(&manager, "server", toml, 270);
    assert!(matches!(stop_of(&live), Some(Some(_))));
    drop(manager);
    let (_manager, live, replayed) = restarted(&dir);
    assert_eq!(replayed.stopped.len(), 1);
    assert!(matches!(stop_of(&live), Some(Some(_))));
    let other = dns_proto::Name::from_text("ns.other.test").unwrap();
    assert!(
        live.snapshot()
            .zones
            .covering(&other)
            .is_some_and(|zone| zone.stopped().is_none())
    );
}

/// A zone that the start stops keeps the stop, with its reason, through a later generation.
/// The stop goes with the zone once a generation deletes it. A zone made again over the kept
/// damaged journal is stopped again by the check of that generation, as the start would.
#[test]
fn a_stopped_zone_stays_stopped_through_a_generation() {
    let dir = damaged_journal();
    let (manager, live, replayed) = restarted(&dir);
    assert_eq!(replayed.stopped.len(), 1);
    let reason = stop_of(&live).flatten().expect("the zone is stopped");
    assert!(reason.contains("damaged"), "{reason}");
    generation(&manager, "note", note(), 300);
    assert_eq!(stop_of(&live), Some(Some(reason.clone())));
    assert_eq!(
        manager.zones().zone_states(&live.snapshot()),
        [(
            example_test(),
            ZoneState::Stopped,
            Arc::from(reason.as_str())
        )]
    );
    let files = |name: &str| std::path::PathBuf::from(format!("zones/example-test/{name}"));
    generation(
        &manager,
        "delete",
        Payload::Batch(vec![
            Payload::DeleteFile {
                path: files("zone.toml"),
            },
            Payload::DeleteFile {
                path: files("records.zone"),
            },
        ]),
        310,
    );
    assert_eq!(stop_of(&live), None);
    assert!(manager.zones().zone_states(&live.snapshot()).is_empty());
    generation(
        &manager,
        "again",
        Payload::Batch(vec![
            Payload::CreateFile {
                path: files("zone.toml"),
                content: ZONE_META.into(),
            },
            Payload::CreateFile {
                path: files("records.zone"),
                content: ZONE_RECORDS.into(),
            },
        ]),
        320,
    );
    let again = stop_of(&live)
        .flatten()
        .expect("the zone made again is stopped");
    assert!(again.contains("damaged"), "{again}");
}

/// A stop alone is published. The reconcile of the start publishes the zone stopped for its
/// damaged journal before the replay, as its check reads it. The replay of the start replays
/// no zone, and publishes the stop again.
#[test]
fn a_stop_alone_is_published() {
    let dir = damaged_journal();
    let (_manager, live, replayed) = restarted_with(&dir, |manager| {
        generation(manager, "note", note(), 250);
        let live = manager.live.as_ref().expect("a live pointer");
        assert!(matches!(stop_of(live), Some(Some(_))), "before the replay");
    });
    assert!(replayed.replayed.is_empty());
    assert_eq!(replayed.stopped.len(), 1);
    assert!(matches!(stop_of(&live), Some(Some(_))));
}

/// A stopped zone refuses an update with its own reason, even once its journal is gone, so
/// nothing is written onto files that can lack an answered update.
#[test]
fn a_stopped_zone_takes_no_update() {
    let dir = damaged_journal();
    let (manager, _live, replayed) = restarted(&dir);
    assert_eq!(replayed.stopped.len(), 1);
    std::fs::rename(journal(&dir), journal(&dir).with_extension("aside")).unwrap();
    let refused = manager
        .zones()
        .submit_update(command("u3", add("c", 3)), UnixSeconds::new(300));
    assert!(
        matches!(&refused, Err(UpdateFailed::Failed { reason }) if reason.contains("stopped")),
        "{refused:?}"
    );
    assert!(!journal(&dir).exists());
}

/// The check of an update reads a zone stopped for its journal by its name alone. An update of
/// `other.test` makes the target of its ANAME an alias into the cut `lab` of `example.test`.
/// Where `example.test` is served, the chain leaves at the cut. The server has no route, so the
/// update is refused. Where the start stopped `example.test` for a damaged journal, the chain
/// ends in it, and the update passes.
#[test]
fn an_update_reads_a_stopped_zone_by_its_name() {
    // The marks of the journal across a hand edit of a dynamic zone.
    crate::command::hand_edit::uncheck_hand_edits();
    for damaged in [false, true] {
        let (dir, manager, _live) = serving();
        let delegated = format!("{ZONE_RECORDS}lab IN NS ns.example.org.\n");
        let records = crate::command::tests::replace("zones/example-test/records.zone", &delegated);
        generation(&manager, "cut", records, 110);
        let other = |name: &str, content: &str| Payload::CreateFile {
            path: std::path::PathBuf::from(format!("zones/other-test/{name}")),
            content: content.into(),
        };
        generation(
            &manager,
            "add-other",
            Payload::Batch(vec![
                other("zone.toml", &meta("other.test")),
                other(
                    "records.zone",
                    "$TTL 300\n@ IN SOA ns.other.test. admin.other.test. (1 3600 600 604800 \
                     300)\n@ IN NS ns.other.test.\nns IN A 192.0.2.2\n@ IN ANAME t.other.test.\n",
                ),
            ]),
            120,
        );
        for (name, label, last) in [("u1", "a", 1), ("u2", "b", 2)] {
            manager
                .zones()
                .submit_update(command(name, add(label, last)), UnixSeconds::new(200))
                .unwrap();
        }
        drop(manager);
        if damaged {
            let mut bytes = std::fs::read(journal(&dir)).unwrap();
            let at = bytes.len() - 40;
            bytes[at] ^= 0x01;
            std::fs::write(journal(&dir), &bytes).unwrap();
        }
        let (manager, _live, replayed) = restarted(&dir);
        assert_eq!(replayed.stopped.len(), usize::from(damaged));
        let mut alias = vec![0, 5, 0, 1, 0, 0, 1, 0x2c, 0, 22];
        alias.extend_from_slice(b"\x03www\x03lab\x07example\x04test\x00");
        let outcome = manager.zones().submit_update(
            command_other("o1", update_in(OTHER, &alias, b"\x01t")),
            UnixSeconds::new(300),
        );
        if damaged {
            assert_eq!(outcome.unwrap(), UpdateDone::Applied);
        } else {
            let error = outcome.expect_err("no route reaches the cut");
            assert_eq!(error.rcode(), Rcode::REFUSED, "{error}");
            assert!(error.to_string().contains("No route"), "{error}");
        }
    }
}

/// A journal behind a link to nothing is not taken as no journal: the zone is stopped for the
/// rest of the process, and the next start reads the journal again.
#[cfg(unix)]
#[test]
fn a_journal_behind_a_link_to_nothing_stops_the_zone() {
    let (dir, manager, _live) = serving();
    manager
        .zones()
        .submit_update(command("u1", add("a", 1)), UnixSeconds::new(200))
        .unwrap();
    drop(manager);
    let zone_dir = journal(&dir).parent().unwrap().to_path_buf();
    let moved = zone_dir.with_extension("moved");
    std::fs::rename(&zone_dir, &moved).unwrap();
    std::os::unix::fs::symlink(dir.path().join("nowhere"), &zone_dir).unwrap();
    let (_manager, live, replayed) = restarted(&dir);
    assert_eq!(replayed.stopped.len(), 1);
    assert!(
        replayed.stopped[0].1.contains("link"),
        "{}",
        replayed.stopped[0].1
    );
    assert!(!serves(&live, "a"));
}

/// The same where the zones directory itself is a link to nothing.
#[cfg(unix)]
#[test]
fn a_zones_directory_behind_a_link_to_nothing_stops_the_zone() {
    let (dir, manager, _live) = serving();
    manager
        .zones()
        .submit_update(command("u1", add("a", 1)), UnixSeconds::new(200))
        .unwrap();
    drop(manager);
    let zones_dir = dir.path().join("state").join(crate::ZONES_DIR);
    std::fs::rename(&zones_dir, zones_dir.with_extension("moved")).unwrap();
    std::os::unix::fs::symlink(dir.path().join("nowhere"), &zones_dir).unwrap();
    let (_manager, live, replayed) = restarted(&dir);
    assert_eq!(replayed.stopped.len(), 1);
    assert!(
        replayed.stopped[0].1.contains("link"),
        "{}",
        replayed.stopped[0].1
    );
    assert!(!serves(&live, "a"));
}

/// The policy comes before the stop, as on the query path. In a zone that the start stopped, an
/// update that the policy refuses answers REFUSED, and one that it lets in answers SERVFAIL
/// with the stop.
#[test]
fn the_policy_refuses_before_the_stop() {
    let dir = damaged_journal();
    let (manager, _live, replayed) = restarted(&dir);
    assert_eq!(replayed.stopped.len(), 1);
    let stranger = sent_by(command("s1", add("c", 3)), stranger(), Transport::Tcp);
    let error = manager
        .zones()
        .submit_update(stranger, UnixSeconds::new(300))
        .expect_err("no rule names it");
    assert_eq!(error.rcode(), Rcode::REFUSED, "{error}");
    let error = manager
        .zones()
        .submit_update(command("s2", add("c", 3)), UnixSeconds::new(300))
        .expect_err("a stopped zone");
    assert!(
        matches!(&error, UpdateFailed::Failed { reason } if reason.contains("stopped")),
        "{error}"
    );
}

/// A zones hook that panics leaves the transaction on disk and the query path on the zones
/// before it, so the zone takes no further update in this process.
#[cfg(debug_assertions)]
#[test]
fn a_publish_that_did_not_return_stops_the_zone() {
    use std::sync::atomic::{AtomicBool, Ordering};
    let (dir, manager) = crate::command::tests::manager();
    let live = Arc::new(Live::starting());
    let panicked = Arc::new(AtomicBool::new(false));
    let manager = {
        let panicked = Arc::clone(&panicked);
        manager
            .with_live(Arc::clone(&live))
            .with_zones_commit(Box::new(move |_: &std::sync::Arc<zone::Zones>| {
                if !panicked.swap(true, Ordering::SeqCst) {
                    panic!("a zones hook that fails once");
                }
            }))
    };
    let files = |name: &str, content: &str| Payload::CreateFile {
        path: std::path::PathBuf::from(format!("zones/example-test/{name}")),
        content: content.into(),
    };
    generation(
        &manager,
        "add-zone",
        Payload::Batch(vec![
            files("zone.toml", ZONE_META),
            files("records.zone", ZONE_RECORDS),
        ]),
        100,
    );
    let first = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        manager
            .zones()
            .submit_update(command("u1", add("a", 1)), UnixSeconds::new(200))
    }));
    assert!(first.is_err(), "the hook panicked");
    assert!(!holds_new_named(&live, "a.example.test"));
    let error = manager
        .zones()
        .submit_update(command("u2", add("b", 2)), UnixSeconds::new(210))
        .expect_err("the zone is unsettled");
    assert!(
        matches!(&error, UpdateFailed::Failed { reason } if reason.contains("did not settle")),
        "{error}"
    );
    assert_eq!(transactions(&dir), [(1, 1, 2)]);
    let row = manager.control.get(&id("u1")).unwrap().unwrap();
    assert_eq!(row.state, CommandState::Received);
}

/// A head of an earlier revision still binds the journal it wrote: a journal replaced by an
/// empty one with another id after a generation is lost.
#[cfg(debug_assertions)]
#[test]
fn a_journal_replaced_after_a_generation_is_lost() {
    for files_alone in [false, true] {
        let (dir, manager, _live) = serving();
        manager
            .zones()
            .submit_update(command("u1", add("a", 1)), UnixSeconds::new(200))
            .unwrap();
        std::fs::remove_file(journal(&dir)).unwrap();
        note_of(&manager, files_alone);
        let other = Header {
            zone: zone::ZoneId::new("example-test").unwrap(),
            id: new_id(),
            base: 0,
            base_checksum: [0; 32],
            replacement: None,
        };
        let mut bytes = Vec::new();
        other.write(&mut bytes);
        std::fs::write(journal(&dir), &bytes).unwrap();
        let error = manager
            .zones()
            .submit_update(command("u2", add("b", 2)), UnixSeconds::new(300))
            .expect_err("this process wrote another journal");
        assert!(
            refused_and_stopped(&manager, &error, files_alone, "the journal is lost"),
            "{error}"
        );
        assert!(transactions(&dir).is_empty());
    }
}

/// A listed zone with no anchor whose last recorded journal is in place, has no link out and
/// is missing keeps its waiting update, and so does one whose header is cut short.
/// With the file there and the ledger not past it, the scan of the zone is complete. Where the
/// last journal of the zone is not in place, the update is decided, whatever a journal of
/// another zone recorded after it.
#[test]
fn a_listed_zone_with_its_last_journal_missing_keeps_its_update() {
    // The marks of the journal across a hand edit of a dynamic zone.
    crate::command::hand_edit::uncheck_hand_edits();
    let cases = [
        ("missing", true),
        ("there", false),
        ("missing, a later journal not in place", false),
        ("header cut short", true),
    ];
    for (case, waits) in cases {
        let (dir, manager, _live) = serving();
        manager
            .zones()
            .submit_update(command("u1", add("a", 1)), UnixSeconds::new(200))
            .unwrap();
        with_records(&manager, "host IN A 192.0.2.80\n");
        let revision = manager.generations.current().unwrap().unwrap();
        let record = manager.recorded_generation(revision).unwrap().unwrap();
        assert_eq!(record.unmarked, ["example-test"]);
        match case {
            "missing" => std::fs::remove_file(journal(&dir)).unwrap(),
            "there" => {}
            "missing, a later journal not in place" => {
                std::fs::remove_file(journal(&dir)).unwrap();
                let later = new_id().octets();
                manager
                    .control
                    .record_journal(later, "example-test", 0, [0; 32], revision)
                    .unwrap();
                let other = new_id().octets();
                manager
                    .control
                    .record_journal(other, "other-zone", 0, [0; 32], revision)
                    .unwrap();
                manager.control.record_in_place(other).unwrap();
            }
            _ => {
                let bytes = std::fs::read(journal(&dir)).unwrap();
                std::fs::write(journal(&dir), &bytes[..10]).unwrap();
            }
        }
        manager
            .control
            .record_without_revision(
                &id("u9"),
                &origin(),
                &tadoru_core::Acting::server(),
                "update",
                &["example-test"],
                UnixSeconds::new(300),
            )
            .unwrap();
        let recovered = manager.recover(UnixSeconds::new(400)).unwrap();
        if waits {
            assert_eq!(recovered.waiting, [id("u9")], "{case}");
        } else {
            assert!(
                recovered.waiting.is_empty(),
                "{case}: {:?}",
                recovered.waiting
            );
            assert_eq!(recovered.discarded, [id("u9")], "{case}");
        }
    }
}

/// A missing pointer in a store that cannot be listed is not a first boot either: the update
/// stays at `received` at this start. The start refuses this state before the recovery, so no
/// adopt hides the marks.
#[cfg(unix)]
#[cfg(debug_assertions)]
#[test]
fn a_lost_pointer_in_a_store_that_cannot_be_listed_keeps_the_update_received() {
    use std::os::unix::fs::PermissionsExt as _;
    let (dir, manager, _live) = serving();
    journal_naming(&dir, "u2");
    manager
        .control
        .record_without_revision(
            &id("u2"),
            &origin(),
            &tadoru_core::Acting::server(),
            "update",
            &["example-test"],
            UnixSeconds::new(150),
        )
        .unwrap();
    let store = dir.path().join("state").join("generations");
    std::fs::remove_file(store.join("current")).unwrap();
    // The pointer path still resolves to nothing, and the listing fails.
    std::fs::set_permissions(&store, std::fs::Permissions::from_mode(0o300)).unwrap();
    if std::fs::read_dir(&store).is_ok() {
        // Running as root, which lists it anyway, and then this proves nothing.
        std::fs::set_permissions(&store, std::fs::Permissions::from_mode(0o755)).unwrap();
        return;
    }
    let recovered = manager.recover(UnixSeconds::new(200));
    std::fs::set_permissions(&store, std::fs::Permissions::from_mode(0o755)).unwrap();
    if let Ok(recovered) = recovered {
        assert_eq!(recovered.waiting, [id("u2")]);
    }
    assert_eq!(
        manager.control.get(&id("u2")).unwrap().unwrap().state,
        CommandState::Received
    );
}

/// A file whose header base is the base of the ledger with another checksum, and one whose base
/// is below the base of the ledger, are damage by the rule of the header base. The start stops
/// the zone, and the recovery leaves a command that waits for it at `received`. Review found
/// both served, and a command finished.
#[test]
fn a_file_base_that_breaks_the_rule_stops_the_zone() {
    let broken = |case: &str| {
        let (dir, journal) = checkpointed_at_three();
        match case {
            "checksum" => header_changed(&dir, |header| header.base_checksum[0] ^= 1),
            _ => {
                let bytes = std::fs::read(super::tests::journal(&dir)).unwrap();
                let reading = zone::journal::read(&bytes).unwrap();
                let checksum = reading.transactions[1].1;
                stopped(&dir)
                    .control
                    .record_pruned_base(journal, 2, checksum)
                    .unwrap();
            }
        }
        dir
    };
    for case in ["checksum", "below"] {
        let dir = broken(case);
        let (_manager, _live, replayed) = restarted(&dir);
        assert_eq!(replayed.stopped.len(), 1, "{case}: {:?}", replayed.stopped);

        let dir = broken(case);
        let manager = waiting_at_five(&dir);
        let recovered = manager.recover(UnixSeconds::new(500)).unwrap();
        assert!(recovered.journaled.is_empty(), "{case}: {recovered:?}");
        assert_eq!(
            manager.control.get(&id("u5")).unwrap().unwrap().state,
            CommandState::Received,
            "{case}"
        );
    }
}

/// A head at the end of its journal with another history than the file holds there does not
/// pass with time, so it lasts as damage at the end, as a damaged frame does.
#[test]
fn another_history_at_the_served_end_lasts_as_damage() {
    let (dir, manager, _live, _journal) = due_for_a_prune();
    let Some(Head::At {
        place,
        revision,
        header_base,
        ..
    }) = manager.head(&example_test())
    else {
        panic!("a head");
    };
    manager.set_head(
        &example_test(),
        Head::At {
            place,
            history: [1; 32],
            revision,
            header_base,
        },
    );
    let end = std::fs::metadata(journal(&dir)).unwrap().len();
    assert_eq!(
        prune_now(&manager),
        Some(crate::command::Pruned::Damaged {
            offset: end,
            why: zone_store::journal::Lasting::OtherHistory,
        })
    );
    assert!(manager.prune_damaged_at(&example_test()).is_some());
    assert!(!copy_of(&dir).exists());
}

/// The check after the rename looks at the name last, with no link followed. A file of the same
/// octets renamed over the name after the check opened the copy, a file whose frame 6 is
/// written again with a valid checksum renamed so, and a link to a file of the same octets put
/// in place of the name, each stop the zone, though the open file is the copy and reads as it
/// should. The next generation serves none of the octets of that file. Review found the name
/// never looked at again after the open, and then a zone left to serve such a file after the
/// check found it.
#[cfg(unix)]
#[cfg(debug_assertions)]
#[test]
fn a_name_that_changes_after_the_open_of_the_check_stops_the_zone() {
    let swapped = |path: &std::path::Path| swap_in(path, &std::fs::read(path).unwrap());
    let rewritten = |path: &std::path::Path| swap_in(path, &rewritten_journal(path));
    let linked = |path: &std::path::Path| {
        let target = path.with_extension("target");
        std::fs::copy(path, &target).unwrap();
        let link = path.with_extension("link");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        std::fs::rename(&link, path).unwrap();
    };
    for change in [rewritten, swapped, linked] {
        renamed_and_changed(
            Box::new(change),
            &zone_store::journal::rewrite::AFTER_RENAMED_OPEN,
        );
    }
}

/// A zone that this process stops because its journal differs from what it wrote refuses each
/// later generation that changes it, with the reason of its stop, and stays stopped. The first
/// generation that finds the difference and changes the zone is refused, and stops it too. The
/// words say that this process stops the zone until a start reads the journal again, and never
/// what the next start does. That is true: with the journal kept, a start has no head, and
/// serves the journal as the disk holds it, frame 6 written again included.
#[test]
fn a_zone_stopped_for_a_journal_that_differs_refuses_each_change_of_it() {
    crate::command::hand_edit::uncheck_hand_edits();
    let words = "zone example-test changes, and this process stops it for its journal until \
                 a start of the server reads the journal again: the journal differs from \
                 what this process wrote: the file holds another history up to transaction 6";
    for first in ["note", "edit"] {
        let (dir, manager, live, _journal) = due_for_a_prune();
        assert!(
            matches!(
                prune_now(&manager),
                Some(crate::command::Pruned::Done { base: 5, .. })
            ),
            "{first}"
        );
        let path = journal(&dir);
        std::fs::write(&path, rewritten_journal(&path)).unwrap();
        if first == "note" {
            generation(
                &manager,
                "note-first",
                crate::command::tests::replace("notes/a.md", "after\n"),
                510,
            );
            assert!(matches!(stop_of(&live), Some(Some(_))), "{first}");
        }
        let records = dir.path().join("config/zones/example-test/records.zone");
        for turn in 0..2 {
            let text = std::fs::read_to_string(&records).unwrap();
            let edit = crate::command::tests::replace(
                "zones/example-test/records.zone",
                &format!("{text}host{turn} IN A 192.0.2.80\n"),
            );
            let refused = manager
                .submit(
                    crate::command::tests::command(&format!("edit-{turn}"), edit),
                    UnixSeconds::new(520 + turn),
                )
                .unwrap_err()
                .to_string();
            assert!(refused.contains(words), "{first} {turn}: {refused}");
            assert!(!refused.contains("next start"), "{first} {turn}: {refused}");
            assert!(
                matches!(stop_of(&live), Some(Some(_))),
                "{first} {turn}: the zone stays stopped"
            );
        }
        let refused = manager
            .zones()
            .checkpoint(
                &example_test(),
                (
                    crate::command::tests::by_hand(),
                    tadoru_core::rights::Authority::Socket,
                    tadoru_core::Acting::server(),
                ),
                UnixSeconds::new(540),
            )
            .unwrap_err()
            .to_string();
        assert!(!refused.contains("next start"), "{first}: {refused}");
        drop(manager);
        let (_manager, live, replayed) = restarted(&dir);
        assert!(
            replayed.stopped.is_empty(),
            "{first}: {:?}",
            replayed.stopped
        );
        assert!(holds_seven(&live), "{first}");
    }
}

/// A published deletion takes the stop of a zone for a journal that differs, and its head, with
/// the zone. A zone made again under the id is another zone: it is not stopped, it serves its
/// files and not frame 6 written again, and a change of it goes through.
#[test]
fn a_zone_made_again_after_a_stop_for_its_journal_is_another_zone() {
    crate::command::hand_edit::uncheck_hand_edits();
    let (dir, manager, live, _journal) = due_for_a_prune();
    assert!(matches!(
        prune_now(&manager),
        Some(crate::command::Pruned::Done { base: 5, .. })
    ));
    let path = journal(&dir);
    std::fs::write(&path, rewritten_journal(&path)).unwrap();
    generation(
        &manager,
        "note-first",
        crate::command::tests::replace("notes/a.md", "after\n"),
        510,
    );
    assert!(matches!(stop_of(&live), Some(Some(_))));
    let files = |name: &str| std::path::PathBuf::from(format!("zones/example-test/{name}"));
    generation(
        &manager,
        "delete",
        Payload::Batch(vec![
            Payload::DeleteFile {
                path: files("zone.toml"),
            },
            Payload::DeleteFile {
                path: files("records.zone"),
            },
        ]),
        520,
    );
    assert_eq!(stop_of(&live), None);
    assert_eq!(manager.head(&example_test()), None);
    assert_eq!(
        manager.locked_for_tests(|locked| locked.stopped_for_difference(&example_test())),
        None
    );
    generation(
        &manager,
        "again",
        Payload::Batch(vec![
            Payload::CreateFile {
                path: files("zone.toml"),
                content: ZONE_META.into(),
            },
            Payload::CreateFile {
                path: files("records.zone"),
                content: ZONE_RECORDS.into(),
            },
        ]),
        530,
    );
    assert_eq!(stop_of(&live), Some(None));
    assert!(!holds_seven(&live));
    generation(
        &manager,
        "edit",
        crate::command::tests::replace(
            "zones/example-test/records.zone",
            &format!("{ZONE_RECORDS}host IN A 192.0.2.80\n"),
        ),
        540,
    );
    assert_eq!(stop_of(&live), Some(None));
}
