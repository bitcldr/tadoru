//! The room of a zone file and of the set: the caps, the bounds and the dry runs.

use super::*;

/// An update that grows a zone past the room of one master file is REFUSED, is recorded, and
/// appends nothing. A removal in a zone over the room shrinks it and passes, and the room it
/// frees takes an add again.
#[cfg(debug_assertions)]
#[test]
fn an_update_past_the_room_of_a_zone_file_is_refused() {
    let (dir, manager, live) = serving();
    manager
        .zones()
        .submit_update(command("u1", add("h1", 1)), UnixSeconds::new(200))
        .unwrap();
    let room = text_bound(&live);
    manager.set_room_for_tests(room, u64::MAX);
    let refused = manager
        .zones()
        .submit_update(command("u2", add("h2", 2)), UnixSeconds::new(210));
    let Err(UpdateFailed::Refused { rcode, reason }) = refused else {
        panic!("an update past the room is refused: {refused:?}");
    };
    assert_eq!(rcode, Rcode::REFUSED);
    assert!(reason.contains("one zone file holds"), "{reason}");
    assert_eq!(transactions(&dir).len(), 1, "nothing appended");
    let row = manager.control.get(&id("u2")).unwrap().unwrap();
    assert_eq!(row.state, CommandState::Failed);

    // A cap under the bound and at the export: the zone is past it by its bound alone.
    let export = live
        .load()
        .zones
        .iter()
        .find(|zone| zone.id() == &example_test())
        .unwrap()
        .export()
        .len();
    manager.set_room_for_tests(u64::try_from(export).unwrap(), u64::MAX);
    let removal = update(&[0, 1, 0, 0xfe, 0, 0, 0, 0, 0, 4, 192, 0, 2, 1], b"\x02h1");
    manager
        .zones()
        .submit_update(command("u3", removal), UnixSeconds::new(220))
        .unwrap();
    assert!(!serves(&live, "h1"));
    let refused = manager
        .zones()
        .submit_update(command("u4", add("h3", 1)), UnixSeconds::new(230));
    assert!(
        matches!(refused, Err(UpdateFailed::Refused { .. })),
        "{refused:?}"
    );
    manager.set_room_for_tests(room, u64::MAX);
    manager
        .zones()
        .submit_update(command("u5", add("h3", 1)), UnixSeconds::new(240))
        .unwrap();
    assert!(serves(&live, "h3"));
}

/// The bound of a zone is counted record by record once, and then carried by each change,
/// which keeps it equal to the bound of the zone served. A new revision counts it once again.
#[test]
fn the_bound_of_a_zone_is_carried_from_update_to_update() {
    let (_dir, manager, live) = serving();
    let counts = || crate::command::zone_files::room::TEXT_COUNTS.with(std::cell::Cell::get);
    let start = counts();
    for (name, label) in [("u1", "h1"), ("u2", "h2"), ("u3", "h3")] {
        manager
            .zones()
            .submit_update(command(name, add(label, 1)), UnixSeconds::new(200))
            .unwrap();
        assert_eq!(
            manager.kept_text_bound(&example_test()),
            Some(text_bound(&live))
        );
    }
    assert_eq!(counts() - start, 1, "counted once");
    // A revision that changes no file of the zone keeps the bound, and so does the checkpoint
    // of the zone, which keeps it under the files it writes.
    generation(&manager, "note", note(), 210);
    manager
        .zones()
        .submit_update(command("u4", add("h4", 1)), UnixSeconds::new(220))
        .unwrap();
    made(manager.zones().checkpoint(
        &example_test(),
        (
            crate::command::tests::by_hand(),
            tadoru_core::rights::Authority::Socket,
            tadoru_core::Acting::server(),
        ),
        UnixSeconds::new(230),
    ));
    manager
        .zones()
        .submit_update(command("u5", add("h5", 1)), UnixSeconds::new(240))
        .unwrap();
    assert_eq!(counts() - start, 1, "carried across both revisions");
    assert_eq!(
        manager.kept_text_bound(&example_test()),
        Some(text_bound(&live))
    );
}

/// A bound that drifted below the records that an update removes refuses the update and is
/// dropped, and the next update counts it again.
#[cfg(debug_assertions)]
#[test]
fn a_bound_that_drifted_refuses_and_is_counted_again() {
    let (dir, manager, live) = serving();
    manager
        .zones()
        .submit_update(command("u1", add("h1", 1)), UnixSeconds::new(200))
        .unwrap();
    manager.set_text_bound_for_tests(&example_test(), 1);
    let removal = || update(&[0, 1, 0, 0xfe, 0, 0, 0, 0, 0, 4, 192, 0, 2, 1], b"\x02h1");
    let refused = manager
        .zones()
        .submit_update(command("u2", removal()), UnixSeconds::new(210));
    let Err(UpdateFailed::Failed { reason }) = refused else {
        panic!("a drifted bound refuses: {refused:?}");
    };
    assert!(reason.contains("counted again"), "{reason}");
    assert_eq!(transactions(&dir).len(), 1, "nothing appended");
    assert_eq!(manager.kept_text_bound(&example_test()), None);
    manager
        .zones()
        .submit_update(command("u3", removal()), UnixSeconds::new(220))
        .unwrap();
    assert_eq!(
        manager.kept_text_bound(&example_test()),
        Some(text_bound(&live))
    );
}

/// A zone past the cap of one master file takes no change whose export grows, though its bound
/// falls: the delete of a name of many short records and the add of one long TXT record.
#[test]
fn a_zone_past_the_file_cap_takes_no_change_that_grows_its_text() {
    let (_dir, manager, live) = serving();
    crate::command::hand_edit::uncheck_hand_edits();
    let many: String = (1..=10)
        .map(|last| format!("big IN A 192.0.2.{last}\n"))
        .collect();
    generation(
        &manager,
        "many",
        Payload::ReplaceFile {
            path: std::path::PathBuf::from("zones/example-test/records.zone"),
            content: format!("{ZONE_RECORDS}{many}"),
        },
        150,
    );
    manager.set_room_for_tests(1, u64::MAX);
    // The delete of the name `big`, then an add of a TXT record of 600 octets at `t`.
    let mut bytes = vec![0x12, 0x34, 0x28, 0x00, 0, 1, 0, 0, 0, 2, 0, 0];
    bytes.extend_from_slice(b"\x07example\x04test\x00\x00\x06\x00\x01");
    bytes.extend_from_slice(b"\x03big\x07example\x04test\x00\x00\xff\x00\xff\0\0\0\0\0\0");
    bytes.extend_from_slice(b"\x01t\x07example\x04test\x00\x00\x10\x00\x01\0\0\x01\x2c");
    bytes.extend_from_slice(&603u16.to_be_bytes());
    for _ in 0..3 {
        bytes.push(200);
        bytes.extend_from_slice(&[b'x'; 200]);
    }
    let update = Update::parse(&bytes).unwrap().into_owned();
    let before = live
        .load()
        .zones
        .iter()
        .find(|zone| zone.id() == &example_test())
        .unwrap()
        .clone();
    let applied = before
        .update(
            &update,
            zone::SerialScheme::Increment,
            std::time::SystemTime::now(),
        )
        .unwrap();
    let bound = before.text_bound();
    assert!(
        applied.change.text_bound_after(&before, bound) < Some(bound),
        "the bound falls"
    );
    assert!(
        applied.zone.export().len() > before.export().len(),
        "the text grows"
    );
    let refused = manager
        .zones()
        .submit_update(command("u1", update), UnixSeconds::new(200));
    let Err(UpdateFailed::Refused { reason, .. }) = refused else {
        panic!("a change that grows the text past a cap is refused: {refused:?}");
    };
    assert!(reason.contains("one zone file holds"), "{reason}");
}

/// A zone past the cap of one file by its export takes no change that only shortens the export:
/// the export after must fit the file, which a checkpoint falls back to. Where it fits, the
/// shorter text passes, though the bound stays past the cap.
#[test]
fn a_zone_past_the_cap_by_its_export_takes_a_shorter_text_only_where_it_fits() {
    let (_dir, manager, live) = serving();
    crate::command::hand_edit::uncheck_hand_edits();
    let many: String = (1..=10)
        .map(|last| format!("big IN A 192.0.2.{last}\n"))
        .collect();
    generation(
        &manager,
        "many",
        Payload::ReplaceFile {
            path: std::path::PathBuf::from("zones/example-test/records.zone"),
            content: format!("{ZONE_RECORDS}{many}"),
        },
        150,
    );
    let removal = || update(&[0, 1, 0, 0xfe, 0, 0, 0, 0, 0, 4, 192, 0, 2, 1], b"\x03big");
    let before = live
        .load()
        .zones
        .iter()
        .find(|zone| zone.id() == &example_test())
        .unwrap()
        .clone();
    let after = before
        .update(
            &removal(),
            zone::SerialScheme::Increment,
            std::time::SystemTime::now(),
        )
        .unwrap()
        .zone;
    let export = u64::try_from(after.export().len()).unwrap();
    assert!(export < u64::try_from(before.export().len()).unwrap());
    assert!(after.text_bound() > export, "the bound stays past the cap");
    manager.set_room_for_tests(export - 1, u64::MAX);
    let refused = manager
        .zones()
        .submit_update(command("u1", removal()), UnixSeconds::new(200));
    assert!(
        matches!(refused, Err(UpdateFailed::Refused { .. })),
        "a shorter export past the file is refused: {refused:?}"
    );
    // The export after must fit the set too, with every other file of the revision.
    let snapshot = live.load();
    let record = manager
        .recorded_generation(snapshot.revision)
        .unwrap()
        .unwrap();
    let path = std::path::PathBuf::from("zones/example-test/records.zone");
    let file = record
        .manifest
        .iter()
        .find(|entry| entry.path == path)
        .unwrap()
        .bytes;
    let others = record.manifest.iter().map(|entry| entry.bytes).sum::<u64>() - file;
    manager.set_room_for_tests(export, others + export - 1);
    let refused = manager
        .zones()
        .submit_update(command("u2", removal()), UnixSeconds::new(205));
    assert!(
        matches!(refused, Err(UpdateFailed::Refused { .. })),
        "a shorter export past the set is refused: {refused:?}"
    );
    manager.set_room_for_tests(export, others + export);
    manager
        .zones()
        .submit_update(command("u3", removal()), UnixSeconds::new(210))
        .unwrap();
}

/// A zone that the running revision lists as unmarked serves its files, so it counts one whole
/// master file in the room of the set, as a zone held stopped does: here after a rollback,
/// with its head from before.
#[test]
fn a_zone_listed_unmarked_counts_a_whole_file_in_the_room_of_the_set() {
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
    add_room_zone(&manager);
    let snapshot = live.load();
    let record = manager
        .recorded_generation(snapshot.revision)
        .unwrap()
        .unwrap();
    assert_eq!(record.unmarked, ["example-test"]);
    assert!(matches!(
        manager.head(&example_test()),
        Some(Head::At { .. })
    ));
    let size = |zone: &str| {
        let path = std::path::PathBuf::from(format!("zones/{zone}/records.zone"));
        record
            .manifest
            .iter()
            .find(|entry| entry.path == path)
            .unwrap()
            .bytes
    };
    let bound = |id: &str| {
        snapshot
            .zones
            .iter()
            .find(|zone| zone.id().as_str() == id)
            .unwrap()
            .text_bound()
    };
    let total: u64 = record.manifest.iter().map(|entry| entry.bytes).sum();
    // Room for the add with `example-test` at the bound of its files, and none with a whole
    // file for it.
    let set = total - size("other-test")
        + bound("other-test")
        + (bound("example-test") - size("example-test"))
        + 300;
    manager.set_room_for_tests(4000, set);
    let refused = manager
        .zones()
        .submit_update(other_command("o1", 7), UnixSeconds::new(400));
    let Err(UpdateFailed::Refused { reason, .. }) = refused else {
        panic!("the unmarked zone takes a whole file: {refused:?}");
    };
    assert!(reason.contains("a whole configuration holds"), "{reason}");
}

/// The bound is kept under the digest of the journal up to the head, so another history at the
/// same place does not take it.
#[test]
fn the_kept_bound_names_the_history_of_its_journal() {
    let (_dir, manager, _live) = serving();
    manager
        .zones()
        .submit_update(command("u1", add("a", 1)), UnixSeconds::new(200))
        .unwrap();
    let Some(Head::At { history, .. }) = manager.head(&example_test()) else {
        panic!("a head at the append");
    };
    assert_eq!(manager.kept_history(&example_test()), Some(history));
}

/// The real bytes of the files of the running revision.
fn real_bytes(manager: &ConfigManager, live: &Live) -> u64 {
    let record = manager
        .recorded_generation(live.load().revision)
        .unwrap()
        .unwrap();
    record.manifest.iter().map(|entry| entry.bytes).sum()
}

/// An edit of the operator that raises the room of the set past the whole configuration is
/// refused, writes no generation, and notes the zones with updates due. The same edit passes
/// where no zone has updates past its base, because then only the real bytes count, and a
/// smaller edit passes.
#[test]
fn an_edit_that_raises_the_room_of_the_set_past_the_whole_is_refused() {
    let (_dir, manager, live) = serving();
    let set = real_bytes(&manager, &live) + 1500;
    manager.set_room_for_tests(u64::MAX, set);
    // No zone with updates: the real bytes alone, which fit.
    generation(&manager, "fits", sized_note("fits", 1000), 150);
    manager
        .submit(
            crate::command::tests::command(
                "gone",
                Payload::DeleteFile {
                    path: std::path::PathBuf::from("notes/fits.md"),
                },
            ),
            UnixSeconds::new(160),
        )
        .unwrap();

    manager
        .zones()
        .submit_update(command("u1", add("a", 1)), UnixSeconds::new(200))
        .unwrap();
    assert!(running_room(&manager, &live) > real_bytes(&manager, &live) + 500);
    let revision = manager.generations.current().unwrap();
    let refused = manager.submit(
        crate::command::tests::command("big", sized_note("big", 1000)),
        UnixSeconds::new(210),
    );
    let Err(CommandError::Invalid(error)) = refused else {
        panic!("the edit is refused: {refused:?}");
    };
    assert!(
        error
            .to_string()
            .contains("once each zone with updates is checkpointed"),
        "{error}"
    );
    assert_eq!(
        manager.generations.current().unwrap(),
        revision,
        "no generation"
    );
    assert!(due(&manager), "the zone with updates is due");
    generation(&manager, "small", sized_note("small", 10), 220);
}

/// The dry run says what the save says. Each change is
/// checked, then saved, and both answer the same, written here by hand: a value out of its
/// range, a refusal of the hook that binds nothing, a stale `If-Match`, a `[[forward]]` at a
/// cut that an update removed, a good change and the same change again. The hooks stand for
/// those of the binary: the preflight runs the check, then binds. A change that is not a hand
/// edit is refused by the dry run alone.
#[test]
fn a_dry_run_says_what_the_save_says() {
    crate::command::hand_edit::uncheck_hand_edits();
    let refuses = |snapshot: &settings::live::Snapshot| match snapshot.server.max_retries() {
        7 => Err(crate::MachineRefusal::Certificate(
            crate::command::SettingRefusal::new(
                "tls_certificate_file",
                "the certificate does not read",
            ),
        )),
        _ => Ok(()),
    };
    // The revision of each snapshot that the hook of the dry run sees.
    let judged: Arc<std::sync::Mutex<Vec<u64>>> = Arc::default();
    let seen = Arc::clone(&judged);
    let (_dir, manager, _live) = serving_with(|manager| {
        manager
            .with_preflight(Box::new(refuses))
            .with_check(Box::new(move |snapshot: &settings::Snapshot| {
                seen.lock().unwrap().push(snapshot.revision.value());
                refuses(snapshot)
            }))
    });
    let set = |name: &str, value: &str| {
        crate::command::tests::command(
            name,
            Payload::Set {
                path: std::path::PathBuf::from("server.toml"),
                setting: "max_retries".into(),
                value: value.into(),
            },
        )
    };
    for (value, says) in [
        ("11", "max_retries"),
        ("7", "the certificate does not read"),
    ] {
        let checked = invalid(
            manager
                .check(&set("dry", value), true, UnixSeconds::new(200))
                .outcome,
        );
        assert!(checked.contains(says), "{checked}");
        assert_eq!(
            invalid(manager.submit(set(value, value), UnixSeconds::new(200))),
            checked
        );
    }

    // The tag of the running revision with another record, as from before a restore.
    let current = manager.generations.current().unwrap().expect("a revision");
    let mut stale = set("stale", "4");
    let mut other = crate::command::tests::against(&manager, current.value());
    other.tags[0].record[0] ^= 1;
    stale.revision = Some(other);
    for answer in [
        manager
            .check(&stale, true, UnixSeconds::new(210))
            .outcome
            .map(drop),
        manager.submit(stale, UnixSeconds::new(210)).map(drop),
    ] {
        let said = format!("revision {current}");
        assert!(
            matches!(&answer, Err(CommandError::Stale { submitted, .. }) if *submitted == said),
            "{answer:?}"
        );
    }

    let checked = manager
        .check(&set("dry", "4"), true, UnixSeconds::new(220))
        .outcome
        .unwrap();
    let crate::CheckedChange::Passed { revision, .. } = checked else {
        panic!("the good change did not pass: {checked:?}");
    };
    assert_eq!(revision, Some(Revision::new(current.value())));
    let workers = Payload::Set {
        path: std::path::PathBuf::from("node.toml"),
        setting: "udp_workers".into(),
        value: "3".into(),
    };
    let checked = manager
        .check(
            &crate::command::tests::command("dry", workers),
            true,
            UnixSeconds::new(220),
        )
        .outcome;
    let Ok(crate::CheckedChange::Passed { node, .. }) = checked else {
        panic!("the change of node.toml did not pass: {checked:?}");
    };
    let three = std::num::NonZeroUsize::new(3).map(settings::node::Workers::Fixed);
    assert_eq!(Some(node.udp_workers()), three, "the node of the change");
    let applied = manager
        .submit_if_changed(set("good", "4"), UnixSeconds::new(220))
        .unwrap();
    // The three refused saves above spent numbers, so the save is not the revision after the
    // running one. The dry runs of the refusal of the hook and of the good change judged the
    // number that their saves got.
    assert_eq!(applied.revision, current.value() + 4);
    let judged = judged.lock().unwrap().clone();
    assert_eq!(
        judged,
        [
            current.value() + 2,
            current.value() + 4,
            current.value() + 4
        ]
    );
    assert_eq!(
        manager.generations.current().unwrap(),
        Some(applied.revision)
    );
    let again = manager
        .check(&set("dry", "4"), true, UnixSeconds::new(230))
        .outcome
        .unwrap();
    assert!(
        matches!(again, crate::CheckedChange::Unchanged { revision, .. } if revision == applied.revision),
        "{again:?}"
    );
    let repeated = manager.submit_if_changed(set("again", "4"), UnixSeconds::new(230));
    assert!(
        matches!(&repeated, Err(CommandError::AlreadyApplied(done)) if done.revision == applied.revision),
        "{repeated:?}"
    );

    // A `[[forward]]` at a cut that an update removed, which the replay of the journal refuses.
    let delegated =
        format!("{ZONE_RECORDS}iot IN NS ns.iot.example.test.\nns.iot IN A 192.0.2.53\n");
    let cut = crate::command::tests::replace("zones/example-test/records.zone", &delegated);
    generation(&manager, "cut", cut, 240);
    let delete = update(&[0, 2, 0, 255, 0, 0, 0, 0, 0, 0], b"\x03iot");
    manager
        .zones()
        .submit_update(command("u1", delete), UnixSeconds::new(250))
        .unwrap();
    let forward = crate::command::tests::replace(
        "server.toml",
        "[[forward]]\nsuffix = \"iot.example.test\"\nto = [\"192.0.2.53\"]\n",
    );
    let checked = invalid(
        manager
            .check(
                &crate::command::tests::command("dry", forward.clone()),
                true,
                UnixSeconds::new(260),
            )
            .outcome,
    );
    assert!(checked.contains("forward"), "{checked}");
    let saved = manager.submit(
        crate::command::tests::command("forward", forward),
        UnixSeconds::new(260),
    );
    assert_eq!(invalid(saved), checked);

    let head = manager.journal_head(&example_test()).unwrap();
    for payload in [
        Payload::Rollback {
            to: Revision::new(1),
        },
        Payload::Checkpoint {
            zone: example_test(),
            head,
        },
    ] {
        let refused = invalid(
            manager
                .check(
                    &crate::command::tests::command("dry", payload),
                    true,
                    UnixSeconds::new(270),
                )
                .outcome,
        );
        assert!(
            refused.contains("a dry run checks a change of the files"),
            "{refused}"
        );
    }
    // A payload that makes no revision meets the words of its save.
    let checked = invalid(
        manager
            .check(&command("u2", add("b", 2)), true, UnixSeconds::new(280))
            .outcome,
    );
    assert!(
        checked.contains("an update of a zone changes no file"),
        "{checked}"
    );
    assert_eq!(
        invalid(manager.submit(command("u2", add("b", 2)), UnixSeconds::new(280))),
        checked
    );

    // A manager that is stopping refuses both.
    manager.close();
    for answer in [
        manager
            .check(&set("dry", "5"), true, UnixSeconds::new(290))
            .outcome
            .map(drop),
        manager
            .submit(set("closed", "5"), UnixSeconds::new(290))
            .map(drop),
    ] {
        assert!(matches!(answer, Err(CommandError::Stopping)), "{answer:?}");
    }

    // A thaw whose append failed waits for the start, and holds back both.
    let (dir, manager, _live, frozen) = frozen_serving();
    // A command in the ledger, whose key the thaw that waits still holds back, as the record
    // of its save comes after the thaw.
    manager
        .submit(set("early", "3"), UnixSeconds::new(390))
        .unwrap();
    std::fs::write(
        root_records(&dir),
        records_at(frozen.serial.plus(1).value(), "new IN A 192.0.2.9\n"),
    )
    .unwrap();
    crate::command::zone_files::thaw::FAIL_THAW_APPEND.with(|fail| fail.set(true));
    manager
        .zones()
        .thaw(
            &example_test(),
            id("thaw-1"),
            (
                operator(),
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server(),
            ),
            UnixSeconds::new(400),
            crate::ThawSerial::AsWritten,
        )
        .unwrap();
    let checked = invalid(
        manager
            .check(&set("dry", "5"), true, UnixSeconds::new(410))
            .outcome,
    );
    assert!(
        checked.contains("a thaw of zone example-test waits for the start to append it"),
        "{checked}"
    );
    assert_eq!(
        invalid(manager.submit(set("waiting", "5"), UnixSeconds::new(410))),
        checked
    );
    assert_eq!(
        invalid(
            manager
                .check(&set("early", "3"), false, UnixSeconds::new(410))
                .outcome
        ),
        checked
    );
    assert_eq!(
        invalid(manager.submit(set("early", "3"), UnixSeconds::new(410))),
        checked
    );
}

/// A dry run for a save with a key answers as that save: a key that names a command gets the
/// answer of its repeat, applied or refused, and a key that names none runs every check, though
/// the change writes what runs, where the dry run without a key answers unchanged. It records
/// nothing, so the save of a key that a dry run checked makes its revision. The answer says
/// where a zone owes the result of a change of records.
#[test]
fn a_keyed_dry_run_answers_as_the_keyed_save() {
    let (dir, manager, _live) = serving();
    let set = |name: &str, value: &str| {
        crate::command::tests::command(
            name,
            Payload::Set {
                path: std::path::PathBuf::from("server.toml"),
                setting: "max_retries".into(),
                value: value.into(),
            },
        )
    };
    let applied = manager
        .submit(set("first", "4"), UnixSeconds::new(200))
        .unwrap();
    let refused = invalid(manager.submit(set("bad", "11"), UnixSeconds::new(210)));
    let before = (
        tree(dir.path()),
        ledger(&dir),
        manager.generations.current().unwrap(),
    );

    for answer in [
        manager
            .check(&set("first", "4"), false, UnixSeconds::new(220))
            .outcome
            .map(drop),
        manager
            .submit(set("first", "4"), UnixSeconds::new(220))
            .map(drop),
    ] {
        assert!(
            matches!(&answer, Err(CommandError::AlreadyApplied(done)) if *done == applied),
            "{answer:?}"
        );
    }
    // A repeat of a refused change gets that refusal, with a key and without, as the save of
    // it does: the keyless save of the same body against the same revision is the same
    // command.
    for answer in [
        manager
            .check(&set("bad", "11"), false, UnixSeconds::new(220))
            .outcome
            .map(drop),
        manager
            .submit(set("bad", "11"), UnixSeconds::new(220))
            .map(drop),
        manager
            .check(&set("bad", "11"), true, UnixSeconds::new(220))
            .outcome
            .map(drop),
        manager
            .submit_if_changed(set("bad", "11"), UnixSeconds::new(220))
            .map(drop),
    ] {
        assert!(
            matches!(&answer, Err(CommandError::AlreadyFailed { problem, .. }) if refused.contains(problem.as_str())),
            "{answer:?}"
        );
    }
    // The same change under a key that names nothing: no shortcut, where the dry run without
    // a key answers unchanged.
    let unkeyed = manager.check(&set("other", "4"), true, UnixSeconds::new(220));
    assert!(
        matches!(unkeyed.outcome, Ok(crate::CheckedChange::Unchanged { revision, .. }) if revision == applied.revision),
        "{unkeyed:?}"
    );
    assert!(!unkeyed.results_owed);
    let keyed = manager.check(&set("fresh", "4"), false, UnixSeconds::new(220));
    assert!(
        matches!(
            keyed.outcome,
            Ok(crate::CheckedChange::Passed { revision: Some(revision), .. })
                if revision == applied.revision
        ),
        "{keyed:?}"
    );
    assert!(!keyed.results_owed);
    let after = (
        tree(dir.path()),
        ledger(&dir),
        manager.generations.current().unwrap(),
    );
    assert!(before == after, "a keyed dry run wrote something");
    // The key stayed free: its save makes a revision of the same content.
    let saved = manager
        .submit(set("fresh", "4"), UnixSeconds::new(230))
        .unwrap();
    assert!(saved.revision > applied.revision, "{saved:?}");

    // A stale `If-Match` without a key, refused by its save: its repeat gets that refusal.
    let current = manager.generations.current().unwrap().expect("a revision");
    let stale = || {
        let mut stale = set("stale", "5");
        let mut other = crate::command::tests::against(&manager, current.value());
        other.tags[0].record[0] ^= 1;
        stale.revision = Some(other);
        stale
    };
    let first = manager.submit_if_changed(stale(), UnixSeconds::new(240));
    assert!(
        matches!(first, Err(CommandError::Stale { .. })),
        "{first:?}"
    );
    for answer in [
        manager
            .check(&stale(), true, UnixSeconds::new(250))
            .outcome
            .map(drop),
        manager
            .submit_if_changed(stale(), UnixSeconds::new(250))
            .map(drop),
    ] {
        assert!(
            matches!(&answer, Err(CommandError::AlreadyFailed { .. })),
            "{answer:?}"
        );
    }
}

/// A dry run says where the try of the save can change its answer: a zone owes a result of its
/// own that the try settles. That holds for a refusal as for a pass. An entry of every zone,
/// which the try holds as it is, says nothing, and neither does no entry.
#[test]
fn a_dry_run_says_where_the_try_of_the_save_can_change_it() {
    let (_dir, manager, live) = serving();
    let set = real_bytes(&manager, &live) + 1500;
    manager.set_room_for_tests(u64::MAX, set);
    manager
        .zones()
        .submit_update(command("u1", add("a", 1)), UnixSeconds::new(200))
        .unwrap();
    let big = || crate::command::tests::command("big", sized_note("big", 1000));
    let small = || crate::command::tests::command("small", sized_note("small", 10));
    assert!(
        !manager
            .check(&small(), true, UnixSeconds::new(210))
            .results_owed
    );

    manager.owed.lock().unwrap().insert(
        None,
        crate::command::Owed::Unread {
            row: "the test's".into(),
        },
    );
    let every = manager.check(&small(), true, UnixSeconds::new(210));
    assert!(!every.results_owed, "{every:?}");
    manager.owed.lock().unwrap().clear();

    let room = "once each zone with updates is checkpointed";
    let refused = manager.check(&big(), true, UnixSeconds::new(215));
    assert!(
        matches!(&refused.outcome, Err(CommandError::Invalid(error)) if error.to_string().contains(room)),
        "{refused:?}"
    );
    assert!(!refused.results_owed);

    // The zone owes a result that the try settles. The dry run judges the zone as it holds
    // it, owing, so the room passes, and the save settles it first and refuses. The answer
    // says so, on a refusal as on a pass.
    let head = manager.head(&example_test()).unwrap();
    manager.owe_audited_change_for_tests(&example_test(), head);
    let out_of_range = crate::command::tests::command(
        "range",
        Payload::Set {
            path: std::path::PathBuf::from("server.toml"),
            setting: "max_retries".into(),
            value: "11".into(),
        },
    );
    let refused = manager.check(&out_of_range, true, UnixSeconds::new(220));
    assert!(
        matches!(&refused.outcome, Err(CommandError::Invalid(_))),
        "{refused:?}"
    );
    assert!(
        refused.results_owed,
        "a refusal said nothing of the owed result"
    );
    let passed = manager.check(&big(), true, UnixSeconds::new(220));
    assert!(
        matches!(passed.outcome, Ok(crate::CheckedChange::Passed { .. })) && passed.results_owed,
        "{passed:?}"
    );
    let saved = invalid(manager.submit(big(), UnixSeconds::new(230)));
    assert!(saved.contains(room), "{saved}");
}

/// A dry run over a journal that the next start stops logs no error that the zone is stopped,
/// because it stops nothing, and it passes. The save of the same change is the control: it
/// logs the stop.
#[test]
fn a_dry_run_over_a_damaged_journal_says_no_zone_is_stopped() {
    let (dir, manager, _live) = serving();
    add_other(&manager);
    for (name, last) in [("o1", 26), ("o2", 27)] {
        let address = [0, 1, 0, 1, 0, 0, 1, 0x2c, 0, 4, 192, 0, 2, last];
        let more = update_in(OTHER, &address, b"\x04more");
        manager
            .zones()
            .submit_update(command_other(name, more), UnixSeconds::new(200))
            .unwrap();
    }
    damage_other(&dir);
    let note = || crate::command::tests::command("note", sized_note("note", 10));
    let mut checked = None;
    let logged = warnings("the zone is stopped", || {
        checked = Some(manager.check(&note(), true, UnixSeconds::new(210)).outcome);
    });
    assert_eq!(logged, 0, "the dry run logged a stop");
    assert!(
        matches!(checked, Some(Ok(crate::CheckedChange::Passed { .. }))),
        "{checked:?}"
    );
    let logged = warnings("the zone is stopped", || {
        manager.submit(note(), UnixSeconds::new(220)).unwrap();
    });
    assert_eq!(logged, 1, "the save logged no stop");
}

/// A dry run keeps nothing: no file of either root, no row, no revision, no zone noted due for
/// room and no bound of a text, whether it passes or is refused. The save of the same change is
/// the control: it notes the zone due, and it keeps a bound.
#[test]
fn a_dry_run_keeps_nothing() {
    let (dir, manager, live) = serving();
    let set = real_bytes(&manager, &live) + 1500;
    manager.set_room_for_tests(u64::MAX, set);
    manager
        .zones()
        .submit_update(command("u1", add("a", 1)), UnixSeconds::new(200))
        .unwrap();
    manager.checkpoints.lock().unwrap().texts.clear();
    let before = (
        tree(dir.path()),
        ledger(&dir),
        manager.generations.current().unwrap(),
    );
    let big = || crate::command::tests::command("big", sized_note("big", 1000));
    let small = || crate::command::tests::command("small", sized_note("small", 10));
    let refused = invalid(manager.check(&big(), true, UnixSeconds::new(210)).outcome);
    assert!(
        refused.contains("once each zone with updates is checkpointed"),
        "{refused}"
    );
    let passed = manager
        .check(&small(), true, UnixSeconds::new(210))
        .outcome
        .unwrap();
    assert!(
        matches!(passed, crate::CheckedChange::Passed { .. }),
        "{passed:?}"
    );
    let after = (
        tree(dir.path()),
        ledger(&dir),
        manager.generations.current().unwrap(),
    );
    assert!(before == after, "the dry run wrote something");
    assert!(!due(&manager), "the dry run noted the zone due for room");
    assert!(
        manager.checkpoints.lock().unwrap().texts.is_empty(),
        "the dry run kept the bound of a text"
    );

    assert_eq!(
        invalid(manager.submit(big(), UnixSeconds::new(220))),
        refused
    );
    assert!(due(&manager), "the save noted the zone due for room");
    manager.checkpoints.lock().unwrap().due.clear();
    manager.checkpoints.lock().unwrap().texts.clear();
    manager.submit(small(), UnixSeconds::new(230)).unwrap();
    assert!(
        !manager.checkpoints.lock().unwrap().texts.is_empty(),
        "the save kept no bound"
    );
}

/// A generation that does not raise the room of the set passes, even past the whole, so an
/// operator can always make the configuration smaller.
#[test]
fn an_edit_that_lowers_the_room_of_the_set_passes_past_the_whole() {
    let (_dir, manager, live) = serving();
    generation(&manager, "note", sized_note("old", 2000), 150);
    manager
        .zones()
        .submit_update(command("u1", add("a", 1)), UnixSeconds::new(200))
        .unwrap();
    let before = running_room(&manager, &live);
    manager.set_room_for_tests(u64::MAX, before - 3000);
    let refused = manager.submit(
        crate::command::tests::command("more", sized_note("more", 1)),
        UnixSeconds::new(210),
    );
    assert!(
        matches!(refused, Err(CommandError::Invalid(_))),
        "{refused:?}"
    );
    manager
        .submit(
            crate::command::tests::command(
                "less",
                Payload::DeleteFile {
                    path: std::path::PathBuf::from("notes/old.md"),
                },
            ),
            UnixSeconds::new(220),
        )
        .unwrap();
}

/// A zone held stopped counts one whole master file in the room of the set of a generation, so
/// an edit that fits without it is refused with it.
#[test]
fn a_zone_held_stopped_counts_a_whole_file_in_the_room_of_a_generation() {
    let (_dir, manager, live) = serving();
    add_room_zone(&manager);
    let other = zone::ZoneId::new("other-test").unwrap();
    let set = running_room(&manager, &live) + 200;
    manager.set_room_for_tests(4000, set);
    manager.locked_for_tests(|locked| {
        locked.zone_book().stop_for_tests(
            other.clone(),
            std::sync::Arc::from("a test holds it stopped"),
        )
    });
    let refused = manager.submit(
        crate::command::tests::command("n1", sized_note("n1", 100)),
        UnixSeconds::new(200),
    );
    assert!(
        matches!(refused, Err(CommandError::Invalid(_))),
        "{refused:?}"
    );
    manager.locked_for_tests(|locked| locked.zone_book().unstop_for_tests(&other));
    generation(&manager, "n2", sized_note("n2", 100), 210);
}

/// A zone that the new marks list as unmarked counts one whole master file in the room of the
/// set of a generation: here after a rollback, which lists the zone.
#[test]
fn a_zone_listed_unmarked_counts_a_whole_file_in_the_room_of_a_generation() {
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
    let record = manager
        .recorded_generation(live.load().revision)
        .unwrap()
        .unwrap();
    assert_eq!(record.unmarked, ["example-test"]);
    let real = real_bytes(&manager, &live);
    manager.set_room_for_tests(4000, real + 1000);
    let refused = manager.submit(
        crate::command::tests::command("n1", sized_note("n1", 100)),
        UnixSeconds::new(400),
    );
    let Err(CommandError::Invalid(error)) = refused else {
        panic!("the edit is refused: {refused:?}");
    };
    // The refusal names the zone and what frees it, and promises no checkpoint for it.
    let error = error.to_string();
    assert!(
        error.contains("example-test") && error.contains("tadoru zone checkpoint <zone-id>"),
        "{error}"
    );
    assert!(!error.contains("noted due"), "{error}");
}

/// With no live snapshot of the running revision, as in the command line and at the reconcile
/// of a start, an edit that does not raise the count still passes past the whole, and one that
/// raises it is still refused: the count of the running revision has a lower bound from its
/// own files.
#[test]
fn with_no_live_snapshot_an_edit_that_lowers_the_room_still_passes() {
    for starting in [false, true] {
        let (_dir, mut manager, live) = serving();
        generation(&manager, "old", sized_note("old", 3000), 150);
        manager
            .zones()
            .submit_update(command("u1", add("a", 1)), UnixSeconds::new(200))
            .unwrap();
        let before = running_room(&manager, &live);
        manager.set_room_for_tests(u64::MAX, before - 4000);
        manager.live = starting.then(|| Arc::new(Live::starting()));
        let refused = manager.submit(
            crate::command::tests::command("more", sized_note("more", 10)),
            UnixSeconds::new(210),
        );
        assert!(
            matches!(refused, Err(CommandError::Invalid(_))),
            "{refused:?}"
        );
        manager
            .submit(
                crate::command::tests::command(
                    "less",
                    Payload::DeleteFile {
                        path: std::path::PathBuf::from("notes/old.md"),
                    },
                ),
                UnixSeconds::new(220),
            )
            .unwrap_or_else(|error| panic!("starting {starting}: {error}"));
    }
}

/// With no live snapshot, a zone that this process holds stopped and that the edit leaves
/// unchanged counts its room past its file in the lower bound of the running count too. Without
/// it the bound falls short by that room, and an edit that deletes a smaller note is refused.
#[test]
fn with_no_live_snapshot_a_stopped_zone_counts_in_the_bound_of_the_running_room() {
    for starting in [false, true] {
        let (_dir, mut manager, live) = serving();
        generation(&manager, "old", sized_note("old", 3000), 150);
        manager
            .zones()
            .submit_update(command("u1", add("a", 1)), UnixSeconds::new(200))
            .unwrap();
        // The file is larger than the zone, so the stopped zone takes room past its file.
        manager.set_room_for_tests(60_000, u64::MAX);
        manager.locked_for_tests(|locked| {
            locked
                .zone_book()
                .stop(&example_test(), Arc::from("held stopped"));
        });
        let before = running_room(&manager, &live);
        manager.set_room_for_tests(60_000, before - 4000);
        manager.live = starting.then(|| Arc::new(Live::starting()));
        manager
            .submit(
                crate::command::tests::command(
                    "less",
                    Payload::DeleteFile {
                        path: std::path::PathBuf::from("notes/old.md"),
                    },
                ),
                UnixSeconds::new(220),
            )
            .unwrap_or_else(|error| panic!("starting {starting}: {error}"));
    }
}

/// A rollback past the room of the set activates with a warning: a rollback is the way out of
/// a bad revision. The rollback lists the zone with updates, which then counts a whole file.
/// After it, an update that grows another zone is refused by the room of the writers.
#[test]
fn a_rollback_past_the_room_of_the_set_warns_and_activates() {
    let (_dir, manager, live) = serving();
    add_room_zone(&manager);
    generation(&manager, "big", sized_note("big", 4000), 160);
    let with_big = manager.generations.current().unwrap().unwrap();
    manager
        .zones()
        .submit_update(command("u1", add("a", 1)), UnixSeconds::new(200))
        .unwrap();
    manager
        .submit(
            crate::command::tests::command(
                "gone",
                Payload::DeleteFile {
                    path: std::path::PathBuf::from("notes/big.md"),
                },
            ),
            UnixSeconds::new(210),
        )
        .unwrap();
    manager.set_room_for_tests(4000, running_room(&manager, &live) + 100);
    let warned = room_warnings();
    generation(&manager, "back", Payload::Rollback { to: with_big }, 300);
    assert_eq!(room_warnings(), warned + 1, "one warning");
    assert_eq!(
        manager.generations.current().unwrap(),
        Some(Revision::new(with_big.value() + 2)),
        "activated"
    );
    let refused = manager
        .zones()
        .submit_update(other_command("o1", 7), UnixSeconds::new(310));
    let Err(UpdateFailed::Refused { reason, .. }) = refused else {
        panic!("a growing update after the warning is refused: {refused:?}");
    };
    assert!(reason.contains("a whole configuration holds"), "{reason}");
}

/// Past the whole, an edit that lowers the count passes, and the next edit is held to the
/// count after it, so a sequence of edits cannot climb back up.
#[test]
fn a_sequence_of_edits_past_the_whole_cannot_climb_back() {
    let (_dir, manager, live) = serving();
    generation(&manager, "old", sized_note("old", 3000), 150);
    manager
        .zones()
        .submit_update(command("u1", add("a", 1)), UnixSeconds::new(200))
        .unwrap();
    let first = running_room(&manager, &live);
    manager.set_room_for_tests(u64::MAX, first - 4000);
    manager
        .submit(
            crate::command::tests::command(
                "less",
                Payload::DeleteFile {
                    path: std::path::PathBuf::from("notes/old.md"),
                },
            ),
            UnixSeconds::new(210),
        )
        .unwrap();
    // Below the count before the first edit, and above the count after it.
    let refused = manager.submit(
        crate::command::tests::command("back", sized_note("back", 2000)),
        UnixSeconds::new(220),
    );
    assert!(
        matches!(refused, Err(CommandError::Invalid(_))),
        "{refused:?}"
    );
}

/// A rollback that lowers the count but leaves it past the whole still warns: the escape
/// keeps an operator able to make the configuration smaller, and a way out of a bad revision
/// says where it stands.
#[test]
fn a_rollback_that_lowers_the_room_past_the_whole_still_warns() {
    let (_dir, manager, live) = serving();
    let first = manager.generations.current().unwrap().unwrap();
    generation(&manager, "big", sized_note("big", 4000), 150);
    manager
        .zones()
        .submit_update(command("u1", add("a", 1)), UnixSeconds::new(200))
        .unwrap();
    manager.set_room_for_tests(4000, running_room(&manager, &live) - 6000);
    let warned = room_warnings();
    generation(&manager, "back", Payload::Rollback { to: first }, 300);
    assert_eq!(room_warnings(), warned + 1, "one warning");
}

/// An adoption past the room of the set, as a restore submits it with the server stopped,
/// activates with a warning: a refusal there would leave no way to the restored revision.
#[test]
fn an_adoption_past_the_room_of_the_set_warns_and_activates() {
    let (_dir, mut manager, _live) = serving();
    manager
        .zones()
        .submit_update(command("u1", add("a", 1)), UnixSeconds::new(200))
        .unwrap();
    // The restore runs with no live pointer, so the room of the running revision is unknown.
    manager.live = None;
    manager.set_room_for_tests(u64::MAX, 1);
    let warned = room_warnings();
    let before = manager.generations.current().unwrap();
    manager
        .submit(
            crate::command::tests::command("adopt", Payload::Adopt),
            UnixSeconds::new(300),
        )
        .unwrap();
    assert_ne!(manager.generations.current().unwrap(), before, "activated");
    assert_eq!(room_warnings(), warned + 1, "one warning");
}

/// A generation that leaves a zone with updates as it was counts no bound again: the bound
/// that the update carried serves.
#[test]
fn a_generation_counts_no_bound_that_an_update_carried() {
    let (_dir, manager, _live) = serving();
    manager
        .zones()
        .submit_update(command("u1", add("a", 1)), UnixSeconds::new(200))
        .unwrap();
    let counts = || crate::command::zone_files::room::TEXT_COUNTS.with(std::cell::Cell::get);
    let start = counts();
    generation(&manager, "n1", sized_note("n1", 10), 210);
    generation(&manager, "n2", sized_note("n2", 10), 220);
    assert_eq!(counts(), start, "no count");
}

/// A zone held stopped counts one whole master file in the room of the set, because the zone
/// served lacks its journal: the update of another zone that fits without it is refused with
/// it.
#[test]
fn a_zone_held_stopped_counts_a_whole_file_in_the_room_of_the_set() {
    let (_dir, manager, live) = serving();
    add_room_zone(&manager);
    let other = zone::ZoneId::new("other-test").unwrap();
    let snapshot = live.load();
    let record = manager
        .recorded_generation(snapshot.revision)
        .unwrap()
        .unwrap();
    let size = |zone: &str| {
        let path = std::path::PathBuf::from(format!("zones/{zone}/records.zone"));
        record
            .manifest
            .iter()
            .find(|entry| entry.path == path)
            .unwrap()
            .bytes
    };
    let total: u64 = record.manifest.iter().map(|entry| entry.bytes).sum();
    let file_cap = 4000;
    let set = total - size("example-test") + text_bound(&live) + 400;
    assert!(file_cap - size("other-test") > 400);
    manager.set_room_for_tests(file_cap, set);
    manager.locked_for_tests(|locked| {
        locked.zone_book().stop_for_tests(
            other.clone(),
            std::sync::Arc::from("a test holds it stopped"),
        )
    });
    let refused = manager
        .zones()
        .submit_update(command("u1", add("h1", 1)), UnixSeconds::new(200));
    let Err(UpdateFailed::Refused { reason, .. }) = refused else {
        panic!("the stopped zone takes its room: {refused:?}");
    };
    assert!(reason.contains("a whole configuration holds"), "{reason}");
    manager.locked_for_tests(|locked| locked.zone_book().unstop_for_tests(&other));
    manager
        .zones()
        .submit_update(command("u2", add("h1", 1)), UnixSeconds::new(210))
        .unwrap();
}

/// The room of the set counts every zone with updates past its base: two zones that each fit
/// alone refuse the update that their sum passes, and a checkpoint of one, which writes no more
/// than its room, makes the room for the other.
#[test]
fn the_room_of_the_set_counts_every_zone_with_updates() {
    let (_dir, manager, live) = serving();
    add_room_zone(&manager);
    manager
        .zones()
        .submit_update(command("u1", add("h1", 1)), UnixSeconds::new(200))
        .unwrap();
    manager
        .zones()
        .submit_update(other_command("o1", 7), UnixSeconds::new(210))
        .unwrap();

    // The set as the room counts it now: every file, and each zone at its bound in place of
    // its file.
    let snapshot = live.load();
    let record = manager
        .recorded_generation(snapshot.revision)
        .unwrap()
        .unwrap();
    let size = |zone: &str| {
        let path = std::path::PathBuf::from(format!("zones/{zone}/records.zone"));
        record
            .manifest
            .iter()
            .find(|entry| entry.path == path)
            .unwrap()
            .bytes
    };
    let other = snapshot
        .zones
        .iter()
        .find(|zone| zone.id().as_str() == "other-test")
        .unwrap()
        .text_bound();
    let total: u64 = record.manifest.iter().map(|entry| entry.bytes).sum();
    let other_room = other - size("other-test");
    let now = total + (text_bound(&live) - size("example-test")) + other_room;
    assert!(
        other_room > 200,
        "the other zone takes more than an add: {other_room}"
    );
    manager.set_room_for_tests(u64::MAX, now + 50);
    let refused = manager
        .zones()
        .submit_update(command("u2", add("h2", 2)), UnixSeconds::new(220));
    let Err(UpdateFailed::Refused { reason, .. }) = refused else {
        panic!("an update past the room of the set is refused: {refused:?}");
    };
    assert!(reason.contains("a whole configuration holds"), "{reason}");

    made(manager.zones().checkpoint(
        &zone::ZoneId::new("other-test").unwrap(),
        (
            crate::command::tests::by_hand(),
            tadoru_core::rights::Authority::Socket,
            tadoru_core::Acting::server(),
        ),
        UnixSeconds::new(230),
    ));
    manager
        .zones()
        .submit_update(command("u3", add("h2", 2)), UnixSeconds::new(240))
        .unwrap();
    assert!(serves(&live, "h2"));
}

/// The serve of the command line counts what the start counts: a zone whose journal is
/// missing and that the start serves at its files counts one whole master file, so the room
/// that a checkpoint of another zone keeps is the room after a start. The serve writes
/// nothing. Review found the zones at their files dropped.
#[test]
fn the_serve_with_the_server_stopped_counts_the_zones_that_the_start_serves_at_their_files() {
    let (dir, manager, _live) = serving();
    add_room_zone(&manager);
    manager
        .zones()
        .submit_update(other_command("o1", 1), UnixSeconds::new(200))
        .unwrap();
    made(manager.zones().checkpoint(
        &other_test(),
        (
            crate::command::tests::by_hand(),
            tadoru_core::rights::Authority::Socket,
            tadoru_core::Acting::server(),
        ),
        UnixSeconds::new(210),
    ));
    manager
        .zones()
        .submit_update(command("u1", add("h1", 1)), UnixSeconds::new(220))
        .unwrap();
    drop(manager);
    std::fs::remove_file(
        dir.path()
            .join("state")
            .join(crate::ZONES_DIR)
            .join("other-test")
            .join(FILE),
    )
    .unwrap();
    let caps = (1_000_000, 1_500_000);

    let (offline, live) = stopped_manager(&dir);
    offline.set_room_for_tests(caps.0, caps.1);
    let revision = offline.generations.current().unwrap().unwrap();
    let state = tree(&dir.path().join("state"));
    let rows = ledger(&dir);
    {
        let applying = offline.hold_applying().unwrap();
        applying
            .locked()
            .serve_without_writes(&live, revision.value())
            .unwrap();
    }
    assert_eq!(
        tree(&dir.path().join("state")),
        state,
        "the serve writes nothing"
    );
    assert_eq!(ledger(&dir), rows, "nor in the ledger");
    assert!(offline.at_files.lock().unwrap().contains_key(&other_test()));
    let room_offline = {
        offline.locked_for_tests(|locked| {
            locked
                .checkpoint_room(&example_test(), &live.snapshot())
                .unwrap()
        })
    };
    drop(offline);

    let (online, live, _replayed) = restarted(&dir);
    online.set_room_for_tests(caps.0, caps.1);
    assert!(online.at_files.lock().unwrap().contains_key(&other_test()));
    let room_online = {
        online.locked_for_tests(|locked| {
            locked
                .checkpoint_room(&example_test(), &live.snapshot())
                .unwrap()
        })
    };
    assert!(room_online < caps.0, "the zone at its files takes room");
    assert_eq!(room_offline, room_online);
}

/// While the server runs, `bound` refuses a file that holds another journal of the zone, a
/// file whose header base is not the floor that the ledger records, and a journal that changed
/// the transaction that a counting mark names.
#[cfg(debug_assertions)]
#[test]
fn bound_refuses_a_file_that_differs_from_its_chain() {
    let replace = |dir: &tempfile::TempDir, header: &Header| {
        std::fs::remove_file(journal(dir)).unwrap();
        let zones = dir.path().join("state").join(crate::ZONES_DIR);
        drop(Journal::create(&zones, header).unwrap());
    };
    // Another journal of the zone in place of the remake.
    let (dir, _, _ledger) = remade(true, |zones, header, _| {
        drop(Journal::create(zones, header).unwrap());
    });
    let (manager, _live, _) = restarted(&dir);
    let stranger = Header {
        zone: example_test(),
        id: new_id(),
        base: 0,
        base_checksum: [0; 32],
        replacement: None,
    };
    replace(&dir, &stranger);
    let error = manager
        .zones()
        .submit_update(command("u2", add("b", 2)), UnixSeconds::new(300))
        .expect_err("another journal");
    assert!(error.to_string().contains("is lost"), "{error}");
    drop(manager);

    // The remake with another checksum at its floor.
    let (dir, _, _ledger) = remade(true, |zones, header, _| {
        drop(Journal::create(zones, header).unwrap());
    });
    let (manager, _live, _) = restarted(&dir);
    let bytes = std::fs::read(journal(&dir)).unwrap();
    let (mut header, _) = Header::read(&bytes).unwrap();
    header.base_checksum = [1; 32];
    replace(&dir, &header);
    let error = manager
        .zones()
        .submit_update(command("u2", add("b", 2)), UnixSeconds::new(300))
        .expect_err("another floor");
    assert!(error.to_string().contains("does not hold"), "{error}");
    drop(manager);

    // A marked journal whose transaction at the head mark changed.
    let (dir, manager, _live) = serving();
    manager
        .zones()
        .submit_update(command("u1", add("a", 1)), UnixSeconds::new(200))
        .unwrap();
    generation(&manager, "note", note(), 250);
    let bytes = std::fs::read(journal(&dir)).unwrap();
    let mut reading = zone::journal::read(&bytes).unwrap();
    let header = reading.header.clone();
    let (mut changed, _) = reading.transactions.remove(0);
    changed.time += 1;
    replace(&dir, &header);
    let zones = dir.path().join("state").join(crate::ZONES_DIR);
    let (mut rewritten, _) = Journal::open(&zones, &example_test()).unwrap();
    rewritten.append(&changed).unwrap();
    drop(rewritten);
    let error = manager
        .zones()
        .submit_update(command("u2", add("b", 2)), UnixSeconds::new(300))
        .expect_err("a changed mark");
    assert!(error.to_string().contains("is lost"), "{error}");
}

/// The zone left out of the set keeps the refusal of the whole set as its reason, which is
/// the set the start serves with that zone in it. `third.test` names `mail.example.test` in
/// an MX record too, so its last pass met that host as an alias, which the start does not
/// serve. Its reason names the forward under its deleted cut.
#[test]
fn the_zone_left_out_keeps_the_reason_of_the_whole_set() {
    // The marks of the journal across a hand edit of a dynamic zone.
    crate::command::hand_edit::uncheck_hand_edits();
    let (dir, manager, _live) = serving();
    add_other(&manager);
    add_cut_zone(&manager, "third", 121);
    need_each_other(&manager);
    let third_mx = update_in(
        b"\x05third\x04test\x00",
        &mx_to(b"\x07example\x04test\x00"),
        b"\x02mx",
    );
    manager
        .zones()
        .submit_update(command_in("third", "t-mx", third_mx), UnixSeconds::new(210))
        .unwrap();
    forward_under_deleted_cuts(&manager, &["third"]);
    drop(manager);
    let (_manager, _live, replayed) = restarted(&dir);
    assert_eq!(replayed.stopped.len(), 1);
    assert_eq!(replayed.stopped[0].0.as_str(), "third-test");
    let reason = &replayed.stopped[0].1;
    assert!(reason.contains("across the files"), "{reason}");
    assert!(!reason.contains("alias"), "{reason}");
}

/// A tail past the bound of the last step that lands while the copy is checked is not read
/// under the lock of the applier. The last hold measures it, lets the lock go, and the round
/// after copies it outside. No hold of the lock reads an octet of a frame. The tail is one
/// frame of 17 records of 65,535 octets, about 1.1 MiB, past the 1 MiB of the last step.
#[cfg(debug_assertions)]
#[test]
fn a_tail_past_the_bound_is_not_read_under_the_lock() {
    let (dir, manager, _live, _journal) = due_for_a_prune();
    let path = journal(&dir);
    zone_store::journal::rewrite::BEFORE_CHECK.with(|hook| {
        *hook.borrow_mut() = Some((
            0,
            Box::new(move |_: &std::path::Path| {
                let mut bytes = std::fs::read(&path).unwrap();
                let reading = zone::journal::read(&bytes).unwrap();
                let mut large = reading.transactions.last().unwrap().0.clone();
                large.sequence += 1;
                let data: &'static [u8] = Box::leak(vec![7u8; 65_535].into_boxed_slice());
                let owner = dns_proto::Name::from_text("big.example.test").unwrap();
                large.added = Vec::new();
                large.removed = (0..17)
                    .map(|_| zone::journal::Removed {
                        record: dns_proto::Record::new(
                            owner.clone(),
                            dns_proto::Class::IN,
                            dns_proto::Ttl::new(300).unwrap(),
                            dns_proto::RData::Unknown(
                                dns_proto::UnknownRdata::new(
                                    dns_proto::RecordType::new(65_280),
                                    data,
                                )
                                .unwrap(),
                            ),
                        ),
                        how: zone::journal::Removal::Deleted,
                    })
                    .collect();
                let before = bytes.len();
                large.write(&mut bytes).unwrap();
                assert!(bytes.len() - before > 1024 * 1024);
                std::fs::write(&path, bytes).unwrap();
            }),
        ));
    });
    zone_store::journal::rewrite::READ_UNDER_LOCK.with(|read| read.set(0));
    let pruned = prune_now(&manager);
    let read = zone_store::journal::rewrite::READ_UNDER_LOCK.with(std::cell::Cell::get);
    assert!(
        matches!(pruned, Some(crate::command::Pruned::Done { base: 5, .. })),
        "{pruned:?}"
    );
    assert_eq!(read, 0, "a hold of the lock read frames of the tail");
    assert_eq!(journal_frames(&dir), (5, vec![6, 7]));
}
