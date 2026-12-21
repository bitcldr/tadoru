//! The state of each zone, as `zone_states` reports it.
#![cfg_attr(not(debug_assertions), allow(dead_code, unused_imports))]

use super::*;

/// A zone turned off stays in the live set, turned off, with its journal. The health report
/// names it `Off`, and an update that reaches the applier all the same is REFUSED, as the
/// update of a name outside every zone, and writes no transaction and no row. Turned on again,
/// it takes updates on the journal it had.
#[cfg(debug_assertions)]
#[test]
fn a_zone_turned_off_is_held_named_and_takes_no_update() {
    let (dir, manager, live) = serving();
    manager
        .zones()
        .submit_update(command("u1", add_host()), UnixSeconds::new(200))
        .unwrap();
    let meta = |text: String| Payload::ReplaceFile {
        path: std::path::PathBuf::from("zones/example-test/zone.toml"),
        content: text,
    };
    generation(
        &manager,
        "off",
        meta(format!("enabled = false\n{ZONE_META}")),
        300,
    );
    let snapshot = live.snapshot();
    let held = snapshot
        .zones
        .iter()
        .find(|zone| zone.id().as_str() == "example-test")
        .expect("the zone stays in the set");
    assert!(!held.enabled());
    assert!(holds_new(&live), "with the update of its journal");
    let states = manager.zones().zone_states(&snapshot);
    assert_eq!(states.len(), 1, "{states:?}");
    assert_eq!(states[0].1, ZoneState::Off);
    let refused = manager
        .zones()
        .submit_update(command("u2", add("other", 7)), UnixSeconds::new(400))
        .expect_err("a zone turned off");
    assert!(
        matches!(
            refused,
            UpdateFailed::Refused {
                rcode: Rcode::REFUSED,
                ..
            }
        ),
        "{refused:?}"
    );
    assert!(
        manager.control.get(&id("u2")).unwrap().is_none(),
        "no row for it"
    );
    assert_eq!(transactions(&dir).len(), 1, "no transaction for it");

    generation(&manager, "on", meta(ZONE_META.to_string()), 500);
    assert!(manager.zones().zone_states(&live.snapshot()).is_empty());
    let done = manager
        .zones()
        .submit_update(command("u3", add("other", 7)), UnixSeconds::new(600))
        .unwrap();
    assert_eq!(done, UpdateDone::Applied);
    assert_eq!(transactions(&dir).len(), 2, "on the journal it had");
}

/// A generation after an update serves the zone with its journal replayed, and the zone takes
/// the next update. After a generation checked against its files alone, the zone served lacks
/// the journal. The next update is then refused rather than journaled against the older zone.
#[cfg(debug_assertions)]
#[test]
fn an_update_after_a_generation_follows_the_journal() {
    for files_alone in [false, true] {
        let (dir, manager, live) = serving();
        manager
            .zones()
            .submit_update(command("u1", add("a", 1)), UnixSeconds::new(200))
            .unwrap();
        if files_alone {
            generation_of_files(&manager, "note", note(), 300);
            let error = manager
                .zones()
                .submit_update(command("u2", add("b", 2)), UnixSeconds::new(400))
                .expect_err("the zone does not hold the journal");
            assert_eq!(error.rcode(), Rcode::SERVFAIL, "{error}");
            assert_eq!(transactions(&dir), [(1, 1, 2)]);
            continue;
        }
        generation(&manager, "note", note(), 300);
        assert!(serves(&live, "a"), "the replayed zone");
        assert!(manager.zones().zone_states(&live.snapshot()).is_empty());
        manager
            .zones()
            .submit_update(command("u2", add("b", 2)), UnixSeconds::new(400))
            .unwrap();
        assert_eq!(transactions(&dir), [(1, 1, 2), (2, 2, 3)]);
    }
}

/// A missing journal of a zone with an anchor, that the ledger records in place and that is
/// not lost, leaves the zone at its files: the health report names it. A command that waits at
/// `received` and names the zone makes the journal lost for the remake, so the
/// update makes no remake, and `bound`, which reads no waiting command, refuses it as missing.
#[cfg(debug_assertions)]
#[test]
fn a_missing_journal_in_place_leaves_its_zone_at_its_files() {
    let (dir, manager, _live) = serving();
    let header = Header {
        zone: example_test(),
        id: new_id(),
        base: 0,
        base_checksum: [0; 32],
        replacement: None,
    };
    let revision = manager.generations.current().unwrap().unwrap();
    manager
        .control
        .record_journal(header.id.octets(), "example-test", 0, [0; 32], revision)
        .unwrap();
    let zones = dir.path().join("state").join(crate::ZONES_DIR);
    drop(Journal::create(&zones, &header).unwrap());
    manager.control.record_in_place(header.id.octets()).unwrap();
    drop(manager);
    std::fs::remove_file(journal(&dir)).unwrap();
    let (manager, live, replayed) = restarted(&dir);
    assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);
    assert_eq!(replayed.at_files.len(), 1, "{:?}", replayed.at_files);
    let states = manager.zones().zone_states(&live.snapshot());
    assert_eq!(states.len(), 1);
    assert_eq!(states[0].1, ZoneState::AtFiles);
    // A command that waits at `received` and names the zone does not make the journal lost
    // for `bound`, because the update that `bound` binds waits there itself.
    manager
        .control
        .record_without_revision(
            &id("u0"),
            &origin(),
            "update",
            &["example-test"],
            UnixSeconds::new(250),
        )
        .unwrap();
    let error = manager
        .zones()
        .submit_update(command("u1", add("a", 1)), UnixSeconds::new(300))
        .expect_err("the zone takes no update");
    assert!(error.to_string().contains("missing"), "{error}");
    assert!(!error.to_string().contains("lost"), "{error}");
}

/// The reconcile of the start can publish a revision before the replay. Where the final check
/// of the start then refuses the set, the start ends there. The revision of the reconcile stays
/// live, with the head that its check set, and the replay settles nothing. No generation of
/// this build gives that set, so the test hands the start a forward inside `other.test`, which
/// has no journal and serves its files.
#[test]
fn a_start_refused_after_its_reconcile_keeps_what_the_reconcile_published() {
    let (dir, manager, _live) = serving();
    add_other(&manager);
    manager
        .zones()
        .submit_update(command("a", add("a", 1)), UnixSeconds::new(200))
        .unwrap();
    drop(manager);
    let live = Arc::new(Live::starting());
    let manager = ConfigManager::open(&crate::command::tests::roots_of(&dir))
        .unwrap()
        .with_live(Arc::clone(&live));
    manager.recover(UnixSeconds::new(250)).unwrap();
    generation(&manager, "reconcile", note(), 260);
    let published = live.revision();
    let head = manager.head(&example_test());
    assert!(matches!(head, Some(Head::At { .. })), "{head:?}");
    let mut snapshot = manager.snapshot_of(published).unwrap();
    let forward = "[[forward]]\nsuffix = \"x.other.test\"\nto = [\"192.0.2.53\"]\n";
    let raw: settings::raw::Server = toml::from_str(forward).unwrap();
    let path = std::path::Path::new(settings::server::FILE);
    snapshot.server = settings::server::Server::validate(raw, path).unwrap();
    let error = manager
        .zones()
        .replay_and_publish(snapshot, |snapshot| {
            live.publish(snapshot);
            Ok::<(), crate::command::CommandError>(())
        })
        .expect_err("the files of other.test answer the name of the forward");
    assert!(error.to_string().contains("forward[0].suffix"), "{error}");
    assert_eq!(live.revision(), published);
    assert!(live.snapshot().server.forwards().iter().count() == 0);
    assert!(serves(&live, "a"));
    assert_eq!(manager.head(&example_test()), head);
    assert!(manager.zones().zone_states(&live.snapshot()).is_empty());
}

/// An edit of the records after an update lists the zone as unmarked. The start then serves the
/// edited files, which a generation of the process before served, and does not stop it. Two
/// updates, so that the end of the journal is its last transaction and not its first.
#[test]
fn a_records_edit_after_an_update_leaves_the_zone_its_files() {
    // The marks of the journal across a hand edit of a dynamic zone.
    crate::command::hand_edit::uncheck_hand_edits();
    let (dir, manager, _live) = serving();
    manager
        .zones()
        .submit_update(command("u1", add("a", 1)), UnixSeconds::new(200))
        .unwrap();
    manager
        .zones()
        .submit_update(command("u2", add("b", 2)), UnixSeconds::new(201))
        .unwrap();
    with_records(&manager, "host IN A 192.0.2.80\n");
    drop(manager);
    let (manager, live, replayed) = restarted(&dir);
    assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);
    assert_eq!(replayed.at_files.len(), 1, "{:?}", replayed.at_files);
    assert!(replayed.at_files[0].1.contains("unmarked"));
    assert_eq!(stop_of(&live), Some(None));
    assert!(serves(&live, "host"));
    assert!(!serves(&live, "a"));
    generation(&manager, "note", note(), 300);
    assert_eq!(
        stop_of(&live),
        Some(None),
        "a later generation does not stop it"
    );
    let statuses = manager.zones().zone_states(&live.snapshot());
    assert_eq!(statuses.len(), 1);
    assert_eq!(statuses[0].0, example_test());
    assert_eq!(statuses[0].1, ZoneState::AtFiles);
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
    assert!(
        manager.zones().zone_states(&live.snapshot()).is_empty(),
        "the zone went with its status"
    );
    assert!(
        manager.at_files.lock().unwrap().is_empty(),
        "the reason of the start went with the zone"
    );
}

/// A journal with history whose first revision the ledger does not hold, and that no revision
/// marks, is not replayed: the zone serves its files and takes no update.
#[cfg(debug_assertions)]
#[test]
fn a_journal_with_no_first_revision_leaves_the_zone_its_files() {
    let (dir, manager, _live) = serving();
    let header = Header {
        zone: example_test(),
        id: new_id(),
        base: 0,
        base_checksum: [0; 32],
        replacement: None,
    };
    Journal::create(&dir.path().join("state").join(crate::ZONES_DIR), &header).unwrap();
    manager
        .zones()
        .submit_update(command("u1", add("a", 1)), UnixSeconds::new(200))
        .unwrap();
    drop(manager);
    let (manager, live, replayed) = restarted(&dir);
    assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);
    assert_eq!(replayed.at_files.len(), 1, "{:?}", replayed.at_files);
    assert!(replayed.at_files[0].1.contains("made while"));
    assert_eq!(stop_of(&live), Some(None));
    assert!(!serves(&live, "a"));
    let states = manager.zones().zone_states(&live.snapshot());
    assert_eq!(states.len(), 1, "{states:?}");
    assert!(states[0].2.contains("made while"), "{}", states[0].2);
    // An update that the zone refuses leaves the state.
    assert!(
        manager
            .zones()
            .submit_update(command("u2", add("b", 2)), UnixSeconds::new(290))
            .is_err()
    );
    assert_eq!(manager.zones().zone_states(&live.snapshot()).len(), 1);

    // An update that the zone accepts ends the state, even one that changes nothing: here the
    // journal is gone.
    std::fs::remove_file(journal(&dir)).unwrap();
    let nothing = update(&[0, 1, 0, 255, 0, 0, 0, 0, 0, 0], b"\x04none");
    assert!(matches!(
        manager
            .zones()
            .submit_update(command("u3", nothing), UnixSeconds::new(300)),
        Ok(UpdateDone::Unchanged)
    ));
    assert!(manager.zones().zone_states(&live.snapshot()).is_empty());
}

/// A generation checked against its files alone after an update serves the zone from its
/// files. The zone takes no update until the next start, and the states name it at its files,
/// once, in the order of the ids. A generation with the replay then serves the zones replayed.
#[test]
fn a_generation_after_an_update_names_the_zone_at_its_files() {
    // The marks of the journal across a hand edit of a dynamic zone.
    crate::command::hand_edit::uncheck_hand_edits();
    let (_dir, manager, live) = serving();
    add_other(&manager);
    assert!(manager.zones().zone_states(&live.snapshot()).is_empty());
    let more = update_in(
        OTHER,
        &[0, 1, 0, 1, 0, 0, 1, 0x2c, 0, 4, 192, 0, 2, 26],
        b"\x04more",
    );
    manager
        .zones()
        .submit_update(command_other("o1", more), UnixSeconds::new(200))
        .unwrap();
    manager
        .zones()
        .submit_update(command("u1", add("a", 1)), UnixSeconds::new(201))
        .unwrap();
    assert!(manager.zones().zone_states(&live.snapshot()).is_empty());
    generation_of_files(&manager, "note", note(), 250);
    let states = manager.zones().zone_states(&live.snapshot());
    let ids: Vec<&str> = states.iter().map(|(id, _, _)| id.as_str()).collect();
    assert_eq!(ids, ["example-test", "other-test"]);
    for (_, state, reason) in &states {
        assert_eq!(*state, ZoneState::AtFiles);
        assert!(
            reason.contains("a change of the configuration served"),
            "{reason}"
        );
    }
    // A generation with the replay serves both zones replayed again, at its heads.
    with_records(&manager, "host IN A 192.0.2.80\n");
    let states = manager.zones().zone_states(&live.snapshot());
    assert!(states.is_empty(), "{states:?}");

    // A zone made again over its kept journal: no head and no reason of the start name it,
    // and the revision lists it.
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
        300,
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
        310,
    );
    let states = manager.zones().zone_states(&live.snapshot());
    let example = states
        .iter()
        .find(|(id, _, _)| *id == example_test())
        .expect("the zone made again is named");
    assert_eq!(example.1, ZoneState::AtFiles);
    assert!(example.2.contains("unmarked"), "{}", example.2);
}

/// A later listing gives its own reason ahead of the reason the start gave a zone at its files.
#[cfg(debug_assertions)]
#[test]
fn a_later_listing_names_its_own_reason() {
    // The marks of the journal across a hand edit of a dynamic zone.
    crate::command::hand_edit::uncheck_hand_edits();
    let (dir, manager, _live) = serving();
    hand_made_journal(&dir);
    manager
        .zones()
        .submit_update(command("u1", add("a", 1)), UnixSeconds::new(200))
        .unwrap();
    drop(manager);
    let (manager, live, replayed) = restarted(&dir);
    assert_eq!(replayed.at_files.len(), 1);
    assert!(replayed.at_files[0].1.contains("made while"));
    with_records(&manager, "host IN A 192.0.2.80\n");
    let states = manager.zones().zone_states(&live.snapshot());
    assert_eq!(states.len(), 1, "{states:?}");
    assert_eq!(states[0].1, ZoneState::AtFiles);
    assert!(states[0].2.contains("unmarked"), "{}", states[0].2);
}

/// The listing of the revision names the reason of a zone that a rollback put back over an
/// update, ahead of the head of that update: a start does not lift a listing.
#[test]
fn a_listed_zone_is_named_for_its_listing() {
    let (_dir, manager, live) = serving();
    manager
        .zones()
        .submit_update(command("u1", add("a", 1)), UnixSeconds::new(200))
        .unwrap();
    generation(&manager, "note", note(), 250);
    generation(
        &manager,
        "back",
        Payload::Rollback {
            to: Revision::new(1),
        },
        300,
    );
    let states = manager.zones().zone_states(&live.snapshot());
    assert_eq!(states.len(), 1, "{states:?}");
    assert_eq!(states[0].1, ZoneState::AtFiles);
    assert!(states[0].2.contains("unmarked"), "{}", states[0].2);
}

/// A head names a zone at its files only where the update came under an earlier revision
/// than the one of the snapshot: a snapshot older than the update names nothing.
#[test]
fn a_head_names_the_zone_only_under_a_later_revision() {
    let (_dir, manager, live) = serving();
    let first = live.revision();
    generation(&manager, "note", note(), 250);
    manager
        .zones()
        .submit_update(command("u1", add("a", 1)), UnixSeconds::new(300))
        .unwrap();
    assert!(manager.zones().zone_states(&live.snapshot()).is_empty());
    let older = crate::command::tests::served_of(&manager, first.value());
    assert!(manager.zones().zone_states(&older).is_empty());
}

/// An append whose publish did not return leaves a head `Unsettled`: the zone takes no
/// update in this process, and the states name it.
#[test]
fn an_unsettled_zone_is_named() {
    let (_dir, manager) = crate::command::tests::manager();
    let live = Arc::new(Live::starting());
    let manager = manager
        .with_live(Arc::clone(&live))
        .with_zones_commit(Box::new(|_: &std::sync::Arc<zone::Zones>| {
            panic!("a zones hook that fails")
        }));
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
    assert!(first.is_err());
    let states = manager.zones().zone_states(&live.snapshot());
    assert_eq!(states.len(), 1, "{states:?}");
    assert_eq!(states[0].1, ZoneState::Unsettled);
    assert!(states[0].2.contains("did not finish"), "{}", states[0].2);
}

/// The health report names a secondary with no copy `Stopped` with the reason `unloaded`, read
/// from the stop of the zone alone: no serial, since its SOA is a stand-in that it never served.
/// Turned off, it is `Off`, as every zone that is off. A secondary has no states of its own in
/// the report yet. Breaks: the zones that the stops name filtered by `Zone::held_soa`, which leaves
/// the secondary unnamed; and a stopped zone left out of the zones turned off, which names the
/// secondary turned off `Stopped`.
#[test]
fn the_health_report_names_a_secondary_with_no_copy_stopped_unloaded() {
    let (_dir, manager, live) = super::secondaries::secondary();
    let states = manager.zones().zone_states(&live.snapshot());
    assert_eq!(
        states,
        [(
            example_test(),
            ZoneState::Stopped,
            Arc::from(zone::Zone::UNLOADED)
        )]
    );
    super::stub_patch::submitted(
        &manager,
        "off",
        super::stub_patch::replace(
            "zone.toml",
            &format!("enabled = false\n{}", super::secondaries::SECONDARY),
        ),
        200,
    )
    .expect("a secondary turned off");
    let states = manager.zones().zone_states(&live.snapshot());
    assert_eq!(states.len(), 1, "{states:?}");
    assert_eq!(
        (&states[0].0, states[0].1),
        (&example_test(), ZoneState::Off)
    );
}
