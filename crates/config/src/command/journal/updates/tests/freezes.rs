//! The freeze of a zone through the applier, and how a frozen zone meets the other writers.

#[cfg(debug_assertions)]
use super::stub_patch::When;
use super::*;

/// A freeze reads the journal of its zone before it appends. Where that reading finds the
/// journal unlike what this process wrote, the freeze is refused with true words, and it stops
/// the zone. Review found no test of the freeze.
#[test]
fn a_freeze_of_a_zone_whose_journal_differs_stops_it() {
    let (_dir, manager, live) = serving();
    update_n(&manager, 0, 200);
    update_n(&manager, 1, 200);
    with_another_history(&manager);
    let refused = manager
        .zones()
        .freeze(
            &example_test(),
            tadoru_core::CommandId::new("f1").unwrap(),
            (
                crate::command::tests::by_hand(),
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server(),
            ),
            UnixSeconds::new(250),
        )
        .unwrap_err()
        .to_string();
    assert!(refused.contains(&differs_words(2)), "{refused}");
    assert!(!refused.contains("next start"), "{refused}");
    assert!(matches!(stop_of(&live), Some(Some(_))));
}

/// The freeze at sequence 2 of `example-test`, after one update at `serial`.
#[cfg(debug_assertions)]
fn freeze_at(serial: u32) -> zone::journal::Frozen {
    zone::journal::Frozen {
        sequence: 2,
        serial: Serial::new(serial),
        since: 1_791_374_400,
    }
}

/// A journal that ends in a freeze starts its zone frozen, with the serial and the time of
/// the freeze, and the zone answers as before.
#[cfg(debug_assertions)]
#[test]
fn a_journal_that_ends_in_a_freeze_starts_its_zone_frozen() {
    let (_dir, manager, live, replayed, serial) = frozen_start();
    assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);
    assert_eq!(replayed.frozen, [(example_test(), freeze_at(serial))]);
    assert_eq!(example_served(&live).frozen(), Some(freeze_at(serial)));
    assert!(serves(&live, "h0"), "a frozen zone answers as before");
    assert_eq!(
        manager.frozen.lock().unwrap().get(&example_test()),
        Some(&freeze_at(serial))
    );
}

/// A change after a freeze is an order that no writer makes. The check of a generation stops
/// the zone, and so does the start, and the zone is not frozen.
#[cfg(debug_assertions)]
#[test]
fn a_change_after_a_freeze_stops_the_zone() {
    let (dir, manager, live) = serving();
    update_n(&manager, 0, 200);
    let serial = last_serial(&dir);
    let record = dns_proto::Record::new(
        dns_proto::Name::from_text("late.example.test").unwrap(),
        dns_proto::Class::IN,
        dns_proto::Ttl::new(300).unwrap(),
        dns_proto::RData::A([192, 0, 2, 9].into()),
    );
    let change = Transaction {
        kind: Kind::Change,
        sequence: 3,
        serial_before: Serial::new(serial),
        serial_after: Serial::new(serial + 1),
        time: 1_791_374_500,
        command: [7; 16],
        removed: Vec::new(),
        added: vec![zone::journal::Added {
            record,
            refreshed: None,
            how: zone::journal::Addition::New,
        }],
        noted: Vec::new(),
    };
    append_marks(
        &dir,
        &manager,
        &[
            Transaction::freeze(2, Serial::new(serial), 1_791_374_400, [6; 16]),
            change,
        ],
    );
    generation(&manager, "note", note(), 210);
    let stopped = example_served(&live);
    assert!(
        stopped
            .stopped()
            .is_some_and(|reason| reason.contains("out of order")),
        "{:?}",
        stopped.stopped()
    );
    drop(manager);
    let (_manager, live, replayed) = restarted(&dir);
    assert!(
        replayed
            .stopped
            .iter()
            .any(|(id, reason)| *id == example_test() && reason.contains("out of order")),
        "{:?}",
        replayed.stopped
    );
    assert!(replayed.frozen.is_empty());
    assert_eq!(example_served(&live).frozen(), None);
}

/// A generation keeps a frozen zone frozen, though it builds the zone from its files, and a
/// generation that deletes the zone forgets its freeze.
#[cfg(debug_assertions)]
#[test]
fn a_generation_keeps_a_frozen_zone_frozen() {
    // A generation that changes the files of a frozen zone, which a restore still makes.
    crate::command::hand_edit::uncheck_hand_edits();
    let (_dir, manager, live, _replayed, serial) = frozen_start();
    generation(&manager, "note", note(), 300);
    assert_eq!(example_served(&live).frozen(), Some(freeze_at(serial)));
    generation(
        &manager,
        "delete",
        Payload::Batch(vec![
            Payload::DeleteFile {
                path: std::path::PathBuf::from("zones/example-test/zone.toml"),
            },
            Payload::DeleteFile {
                path: std::path::PathBuf::from("zones/example-test/records.zone"),
            },
        ]),
        310,
    );
    assert!(manager.frozen.lock().unwrap().is_empty());
}

/// A start whose reconcile publishes a generation before the replay already publishes a frozen
/// zone frozen, because the check of the generation reads the journal too.
#[cfg(debug_assertions)]
#[test]
fn the_reconcile_of_a_start_publishes_a_frozen_zone_frozen() {
    let (dir, manager, _live) = serving();
    update_n(&manager, 0, 200);
    let serial = last_serial(&dir);
    append_marks(
        &dir,
        &manager,
        &[Transaction::freeze(
            2,
            Serial::new(serial),
            1_791_374_400,
            [6; 16],
        )],
    );
    drop(manager);
    let (_manager, live, _replayed) = restarted_with(&dir, |manager| {
        generation(manager, "reconcile", note(), 250);
        let live = manager.live.as_ref().unwrap();
        assert_eq!(
            example_served(live).frozen(),
            Some(freeze_at(serial)),
            "the reconciled snapshot"
        );
    });
    assert_eq!(example_served(&live).frozen(), Some(freeze_at(serial)));
}

/// A zone that a generation deletes keeps its journal, so a zone made again over it by a
/// generation is frozen again, as its journal says, in this process and after a restart alike.
#[cfg(debug_assertions)]
#[test]
fn a_zone_made_again_over_a_frozen_journal_is_frozen_alike() {
    // A generation that changes the files of a frozen zone, which a restore still makes.
    crate::command::hand_edit::uncheck_hand_edits();
    let (dir, manager, live, _replayed, serial) = frozen_start();
    let files = |name: &str, content: &str| Payload::CreateFile {
        path: std::path::PathBuf::from(format!("zones/example-test/{name}")),
        content: content.into(),
    };
    generation(
        &manager,
        "delete",
        Payload::Batch(vec![
            Payload::DeleteFile {
                path: std::path::PathBuf::from("zones/example-test/zone.toml"),
            },
            Payload::DeleteFile {
                path: std::path::PathBuf::from("zones/example-test/records.zone"),
            },
        ]),
        300,
    );
    assert!(manager.frozen.lock().unwrap().is_empty(), "deleted");
    generation(
        &manager,
        "again",
        Payload::Batch(vec![
            files("zone.toml", ZONE_META),
            files("records.zone", ZONE_RECORDS),
        ]),
        310,
    );
    let in_process = example_served(&live).frozen();
    assert_eq!(in_process, Some(freeze_at(serial)));
    assert_eq!(
        manager.frozen.lock().unwrap().get(&example_test()).copied(),
        in_process
    );
    drop(manager);
    let (_manager, live, replayed) = restarted(&dir);
    assert_eq!(
        example_served(&live).frozen(),
        in_process,
        "after a restart"
    );
    assert!(
        replayed
            .at_files
            .iter()
            .any(|(zone, _)| *zone == example_test()),
        "the journal is of another revision, so the zone is at its files: {:?}",
        replayed.at_files
    );
}

/// A generation that stops a frozen zone for the order of its marks drops it from the freezes
/// that the applier keeps, as the published zone is stopped and thawed.
#[cfg(debug_assertions)]
#[test]
fn a_generation_that_stops_a_frozen_zone_forgets_its_freeze() {
    let (dir, manager, live, _replayed, serial) = frozen_start();
    let mut change = Transaction::freeze(3, Serial::new(serial), 1_791_374_500, [7; 16]);
    change.kind = Kind::Change;
    change.serial_after = Serial::new(serial + 1);
    append_marks(&dir, &manager, &[change]);
    generation(&manager, "note", note(), 300);
    let served = example_served(&live);
    assert!(served.stopped().is_some() && served.frozen().is_none());
    assert!(manager.frozen.lock().unwrap().is_empty());

    // A zone that this process holds stopped, whose journal replays and ends in a freeze, is
    // not kept frozen by a generation either.
    let (_dir, manager, live, _replayed, _serial) = frozen_start();
    manager.locked_for_tests(|locked| {
        locked
            .zone_book()
            .stop_for_tests(example_test(), Arc::from("a test"))
    });
    generation(&manager, "note", note(), 300);
    assert_eq!(example_served(&live).frozen(), None);
    assert!(manager.frozen.lock().unwrap().is_empty());
}

/// A journal that the applier did not make, and that no revision marks, leaves its zone at
/// its files, and is read for its freeze all the same.
#[cfg(debug_assertions)]
#[test]
fn a_journal_of_unknown_origin_is_read_for_its_freeze() {
    let (dir, manager, _live) = serving();
    let header = Header {
        zone: example_test(),
        id: new_id(),
        base: 0,
        base_checksum: [0; 32],
        replacement: None,
    };
    Journal::create(&dir.path().join("state").join(crate::ZONES_DIR), &header).unwrap();
    update_n(&manager, 0, 200);
    let serial = last_serial(&dir);
    append_marks(
        &dir,
        &manager,
        &[Transaction::freeze(
            2,
            Serial::new(serial),
            1_791_374_400,
            [6; 16],
        )],
    );
    drop(manager);
    let (_manager, live, replayed) = restarted(&dir);
    assert!(
        replayed
            .at_files
            .iter()
            .any(|(zone, reason)| *zone == example_test() && reason.contains("made while")),
        "{:?}",
        replayed.at_files
    );
    assert_eq!(example_served(&live).frozen(), Some(freeze_at(serial)));
}

/// A triggered checkpoint of a frozen zone is refused, whatever path brings it: the reading
/// of a trigger that does not read leads to it, and so does this direct call.
#[cfg(debug_assertions)]
#[test]
fn a_triggered_checkpoint_of_a_frozen_zone_is_refused() {
    let (_dir, manager, _live, _replayed, _serial) = frozen_start();
    let current = manager.generations.current().unwrap();
    let mut tried = manager.hold_applying_tried().unwrap();
    let error = manager
        .checkpoint_locked(
            tried.generation().unwrap(),
            &example_test(),
            400,
            current.map(Revision::value),
            (
                crate::command::zone_files::checkpoint::Asked::Trigger,
                tadoru_core::Acting::server(),
            ),
        )
        .expect_err("a trigger takes no frozen zone");
    assert!(error.to_string().contains("frozen"), "{error}");
}

/// A listed zone serves its files, and its journal is read all the same: a freeze at its end
/// publishes it frozen, and a change after the freeze stops it.
#[cfg(debug_assertions)]
#[test]
fn a_listed_zone_is_read_for_its_freeze() {
    let listed = |transactions: &[Transaction]| {
        let (dir, manager, _live) = serving();
        let header = Header {
            zone: example_test(),
            id: new_id(),
            base: 0,
            base_checksum: [0; 32],
            replacement: None,
        };
        let mut made =
            Journal::create(&dir.path().join("state").join(crate::ZONES_DIR), &header).unwrap();
        for transaction in transactions {
            made.append(transaction).unwrap();
        }
        drop(made);
        // The ledger loses the table of the highest places, as a rename loses it, and gets it
        // back at the drop.
        let lost = manager.control.lose_table_for_tests("journal_highest");
        generation_of_files(&manager, "note", note(), 250);
        drop(lost);
        let running = manager.generations.current().unwrap().unwrap();
        assert!(marks_at(&manager, running.value()).1, "the zone is listed");
        drop(manager);
        let (_manager, live, replayed) = restarted(&dir);
        (example_served(&live), replayed)
    };
    let mut change = Transaction::freeze(1, Serial::new(1), 1, [5; 16]);
    change.kind = Kind::Change;
    change.serial_after = Serial::new(2);
    let freeze = Transaction::freeze(2, Serial::new(2), 1_791_374_400, [6; 16]);
    let (served, replayed) = listed(&[change.clone(), freeze.clone()]);
    assert!(
        replayed
            .at_files
            .iter()
            .any(|(zone, _)| *zone == example_test())
    );
    assert_eq!(served.frozen(), Some(freeze_at(2)));

    let mut after = change.clone();
    after.sequence = 3;
    after.serial_before = Serial::new(2);
    after.serial_after = Serial::new(3);
    let (served, replayed) = listed(&[change, freeze, after]);
    assert!(
        replayed
            .stopped
            .iter()
            .any(|(zone, reason)| *zone == example_test() && reason.contains("out of order")),
        "{:?}",
        replayed.stopped
    );
    assert_eq!(served.frozen(), None);
}

/// A freeze that the reconcile of a start cached is forgotten where the replay of the start then
/// stops the zone: here its journal cannot be opened for its appends.
#[cfg(debug_assertions)]
#[cfg(unix)]
#[test]
fn a_freeze_cached_by_the_reconcile_goes_where_the_start_stops_the_zone() {
    use std::os::unix::fs::PermissionsExt as _;
    let (dir, manager, _live) = serving();
    update_n(&manager, 0, 200);
    let serial = last_serial(&dir);
    append_marks(
        &dir,
        &manager,
        &[Transaction::freeze(
            2,
            Serial::new(serial),
            1_791_374_400,
            [6; 16],
        )],
    );
    drop(manager);
    let path = journal(&dir);
    let (manager, live, replayed) = restarted_with(&dir, |manager| {
        generation(manager, "reconcile", note(), 250);
        assert!(
            manager.frozen.lock().unwrap().contains_key(&example_test()),
            "the reconcile caches the freeze"
        );
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o444)).unwrap();
    });
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(
        replayed
            .stopped
            .iter()
            .any(|(zone, _)| *zone == example_test()),
        "{:?}",
        replayed.stopped
    );
    assert!(manager.frozen.lock().unwrap().is_empty());
    assert_eq!(example_served(&live).frozen(), None);
}

/// A zone whose journal ends in a freeze, and that the rules of the set stop at the start, is
/// not kept frozen: the start keeps no freeze of a zone that it stops. Its journal is whole, so no
/// refusal gives the steps that move it away. Break: the move for each refusal of the cut.
#[cfg(debug_assertions)]
#[test]
fn a_frozen_zone_that_the_start_stops_is_not_kept_frozen() {
    // The marks of the journal across a hand edit of a dynamic zone.
    crate::command::hand_edit::uncheck_hand_edits();
    let (dir, manager, _live) = serving();
    let made = manager.generations.current().unwrap().unwrap();
    let delegated =
        format!("{ZONE_RECORDS}iot IN NS ns.iot.example.test.\nns.iot IN A 192.0.2.53\n");
    generation(
        &manager,
        "cut",
        crate::command::tests::replace("zones/example-test/records.zone", &delegated),
        150,
    );
    let delete = update(&[0, 2, 0, 255, 0, 0, 0, 0, 0, 0], b"\x03iot");
    manager
        .zones()
        .submit_update(command("u1", delete), UnixSeconds::new(200))
        .unwrap();
    generation_of_files(
        &manager,
        "forward",
        crate::command::tests::replace(
            "server.toml",
            "[[forward]]\nsuffix = \"iot.example.test\"\nto = [\"192.0.2.53\"]\n",
        ),
        280,
    );
    let serial = last_serial(&dir);
    append_marks(
        &dir,
        &manager,
        &[Transaction::freeze(
            2,
            Serial::new(serial),
            1_791_374_400,
            [6; 16],
        )],
    );
    drop(manager);
    let (manager, live, replayed) = restarted(&dir);
    assert!(
        replayed
            .stopped
            .iter()
            .any(|(zone, reason)| *zone == example_test() && reason.contains("across the files")),
        "{:?}",
        replayed.stopped
    );
    assert_eq!(replayed.frozen, [(example_test(), freeze_at(serial))]);
    assert!(manager.frozen.lock().unwrap().is_empty());
    assert_eq!(example_served(&live).frozen(), None);

    // Its files wait all the same, and a deletion names the freeze that it drops.
    let held = manager.files_held(&example_test());
    assert_eq!(
        held,
        crate::command::zone_files::freeze::Held::Stopped(freeze_at(serial))
    );

    let edit = crate::command::tests::replace(
        "zones/example-test/records.zone",
        &format!("{ZONE_RECORDS}host IN A 192.0.2.89\n"),
    );
    // The check of a hand edit is off on this thread alone.
    let on_another = |name, payload| {
        std::thread::scope(|scope| {
            let refused = scope.spawn(|| refused_edit(&manager, name, payload));
            refused.join().unwrap()
        })
    };
    let back = on_another("back", Payload::Rollback { to: made });
    assert!(back.contains("takes no rollback of its files"), "{back}");
    let refused = on_another("whole", edit);
    assert!(refused.contains("it was frozen before"), "{refused}");
    drop(manager);
    let manager = stopped(&dir);
    let cut = manager.stopped().decide_cut(&example_test(), None);
    let remake = manager.stopped().decide_remake(&example_test());
    for text in [
        refused,
        cut.map(drop).unwrap_err().to_string(),
        remake.map(drop).unwrap_err().to_string(),
    ] {
        assert!(
            text.contains("start the server again") && !text.contains("another name"),
            "{text}"
        );
    }
}

/// A frozen zone takes no checkpoint from a trigger: the start notes it not, though it is past
/// its limit, and the tick drops an entry that names it.
#[cfg(debug_assertions)]
#[test]
fn a_frozen_zone_takes_no_checkpoint_from_a_trigger() {
    let (dir, manager, _live) = serving();
    for n in 0..3 {
        update_n(&manager, n, 200);
    }
    let serial = last_serial(&dir);
    append_marks(
        &dir,
        &manager,
        &[Transaction::freeze(
            4,
            Serial::new(serial),
            1_791_374_400,
            [6; 16],
        )],
    );
    drop(manager);
    let (manager, _live, _replayed) = restarted_with(&dir, |manager| {
        crate::set_checkpoint_limits_for_tests(manager, 1, u64::MAX)
    });
    assert!(!due(&manager), "not at the start");
    crate::note_due_for_tests(&manager, &example_test());
    assert!(
        manager
            .zones()
            .run_one_due_checkpoint(UnixSeconds::new(300), std::time::Instant::now(), false)
            .is_none()
    );
    assert!(!due(&manager), "the tick drops it");

    // The same zone with no freeze is due at the start, and the tick checkpoints it. A thaw
    // after the freeze is no control: it is a base, and no replay crosses it before its task.
    let (dir, manager, _live) = serving();
    for n in 0..3 {
        update_n(&manager, n, 200);
    }
    drop(manager);
    let (manager, _live, _replayed) = restarted_with(&dir, |manager| {
        crate::set_checkpoint_limits_for_tests(manager, 1, u64::MAX)
    });
    assert!(due(&manager), "the control is due at the start");
    assert!(matches!(
        manager.zones().run_one_due_checkpoint(
            UnixSeconds::new(300),
            std::time::Instant::now(),
            false
        ),
        Some((_, Ok(crate::command::Checkpointed::Made(_))))
    ));
}

/// A frozen zone takes no quiet checkpoint either: a generation that takes its policy away
/// notes it not, where the same zone with no freeze is noted quiet.
#[cfg(debug_assertions)]
#[test]
fn a_frozen_zone_takes_no_quiet_checkpoint() {
    // A generation that changes the files of a frozen zone, which a restore still makes.
    crate::command::hand_edit::uncheck_hand_edits();
    let (_dir, manager, _live, _replayed, _serial) = frozen_start();
    without_policy(&manager, 1_200);
    assert!(!due(&manager), "frozen");

    let (_dir, manager, _live) = serving();
    update_n(&manager, 0, 200);
    without_policy(&manager, 1_200);
    assert!(due(&manager), "the control is quiet");
}

/// A pass that asks where a new zone came from reads the `zone.toml` of each frozen zone of
/// the running generation through held directories and to its bound, so a pipe in its place
/// does not hold the pass. The read by the path waited on the pipe for a writer, holding the
/// lock of the applier. The new zone names the apex of the frozen one, so with the
/// `zone.toml` read it waits as that zone moved there and makes no command, and with a pipe
/// there nothing names that apex, so it is a command: the answer comes from the read.
#[test]
fn a_pass_does_not_wait_on_a_pipe_for_the_zone_toml_of_a_frozen_zone() {
    for piped in [false, true] {
        let (dir, manager, _live, _frozen) = frozen_serving();
        let revision = manager.generations.current().unwrap().unwrap();
        let meta = manager
            .generations
            .directory(revision)
            .join("zones/example-test/zone.toml");
        if piped {
            std::fs::remove_file(&meta).unwrap();
            let made = std::process::Command::new("mkfifo")
                .arg(&meta)
                .status()
                .expect("mkfifo runs on every Unix");
            assert!(made.success(), "mkfifo said {made}");
        }
        let new = dir.path().join("config/zones/new-test");
        std::fs::create_dir(&new).unwrap();
        std::fs::write(new.join("zone.toml"), "name = \"example.test\"\n").unwrap();
        std::fs::write(new.join("records.zone"), records_at(1, "; new\n")).unwrap();

        let (sent, got) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let reconciler = crate::watcher::Reconciler::new(Arc::new(manager));
            let done = reconciler
                .reconcile(UnixSeconds::new(500))
                .map_err(|error| error.to_string());
            let _ = sent.send(done);
            drop(dir);
        });
        let done = got
            .recv_timeout(std::time::Duration::from_secs(60))
            .expect("the pass waited on the pipe")
            .expect("the pass ends");
        // A new zone that waits makes no command. One that does not is a command, applied or
        // refused.
        let commands = done.applied.len() + done.refused.len();
        assert_eq!(commands > 0, piped, "piped {piped}: {done:?}");
    }
}

/// A zone stopped for a damaged tail after its freeze, whose journal header holds a base
/// checksum that the ledger does not keep, takes no cut at the freeze: the ledger refuses it.
/// So the refusal of its hand edit and that of the cut move the journal away, and neither names a
/// command that refuses. A base moved past the freeze leaves no freeze that reads, which is the dead
/// end that the message of a stopped zone with no freeze names. Break: the remake alone after the
/// refusal of the cut.
#[test]
fn a_stopped_frozen_zone_whose_base_checksum_moved_moves_its_journal_away() {
    let (dir, manager, _live, frozen) = frozen_serving();
    drop(manager);
    let bytes = std::fs::read(journal(&dir)).unwrap();
    let (mut header, length) = Header::read(&bytes).unwrap();
    header.base_checksum[0] ^= 1;
    let mut changed = Vec::new();
    header.write(&mut changed);
    changed.extend_from_slice(&bytes[length..]);
    changed.extend_from_slice(&[0xff; 64]);
    std::fs::write(journal(&dir), &changed).unwrap();
    let (manager, _live, replayed) = restarted(&dir);
    assert_eq!(replayed.stopped.len(), 1, "{:?}", replayed.stopped);
    let edit = crate::command::tests::replace(
        "zones/example-test/records.zone",
        &format!("{ZONE_RECORDS}host IN A 192.0.2.89\n"),
    );
    let text = refused_edit(&manager, "moved-checksum", edit);
    let aside = crate::command::witness::journal_aside(&example_test());
    assert!(
        text.contains(&aside) && !text.contains("tadoru zone journal cut"),
        "{text}"
    );
    drop(manager);
    let cut = stopped(&dir)
        .stopped()
        .decide_cut(&example_test(), Some(frozen.sequence))
        .map(drop)
        .expect_err("the cut that the message does not name is refused");
    assert!(cut.to_string().contains("the ledger keeps base"), "{cut}");
    assert!(cut.to_string().ends_with(&aside), "{cut}");
}

/// A frozen zone whose freeze frame is damaged reads as no freeze, so no journal command keeps
/// it: the refusal of its hand edit names that dead end and a backup, not the cut.
#[test]
fn a_stopped_zone_with_a_damaged_freeze_frame_names_a_backup() {
    let (dir, manager, _live, _frozen) = frozen_serving();
    drop(manager);
    let mut bytes = std::fs::read(journal(&dir)).unwrap();
    let last = bytes.len() - 1;
    bytes[last] ^= 0xff;
    std::fs::write(journal(&dir), &bytes).unwrap();
    let (manager, _live, replayed) = restarted(&dir);
    assert_eq!(replayed.stopped.len(), 1, "{:?}", replayed.stopped);
    let edit = crate::command::tests::replace(
        "zones/example-test/records.zone",
        &format!("{ZONE_RECORDS}host IN A 192.0.2.91\n"),
    );
    let text = refused_edit(&manager, "dead-end", edit);
    assert!(
        text.contains("known dead end")
            && text.contains("backup")
            && !text.contains("cut the journal back to the freeze"),
        "{text}"
    );
}

/// A command that changes a file of a frozen zone is refused, whatever the file and whatever
/// the zone: its edits wait in the configuration root for the thaw. A command that deletes the
/// frozen zone whole is refused too, and a change of another file passes.
#[test]
fn a_command_that_changes_a_file_of_a_frozen_zone_is_refused() {
    let (_dir, manager, live) = serving();
    static_zone(&manager);
    let id = zone::ZoneId::new("static-test").unwrap();
    manager
        .zones()
        .freeze(
            &id,
            crate::command::tests::id("freeze-static"),
            (
                operator(),
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server(),
            ),
            UnixSeconds::new(320),
        )
        .unwrap();
    let frozen = "zone static-test is frozen: edit the files in the configuration root, then \
                  tadoru zone thaw static-test";
    let records = crate::command::tests::replace(
        "zones/static-test/records.zone",
        &format!(
            "{}other IN A 192.0.2.86\n",
            ZONE_RECORDS.replace("example.test", "static.test")
        ),
    );
    let text = refused_edit(&manager, "records", records);
    assert!(text.contains(frozen), "{text}");
    // The freeze comes before the check of the files: a text that does not read, and a
    // deletion that leaves the zone without its records, are refused for the freeze.
    let broken = crate::command::tests::replace("zones/static-test/records.zone", "@ IN SOA (((\n");
    assert!(refused_edit(&manager, "broken", broken).contains(frozen));
    let records_gone = Payload::DeleteFile {
        path: zone_file("static-test", "records.zone"),
    };
    assert!(refused_edit(&manager, "gone", records_gone).contains(frozen));
    let meta = crate::command::tests::replace(
        "zones/static-test/zone.toml",
        "name = \"static.test\"\nkind = \"primary\"\nquery_from = [\"0.0.0.0/0\", \"::/0\"]\n# a note\n",
    );
    assert!(refused_edit(&manager, "meta", meta.clone()).contains(frozen));
    let batch = Payload::Batch(vec![note(), meta]);
    assert!(refused_edit(&manager, "batch", batch).contains(frozen));
    let delete = Payload::Batch(vec![
        Payload::DeleteFile {
            path: zone_file("static-test", "zone.toml"),
        },
        Payload::DeleteFile {
            path: zone_file("static-test", "records.zone"),
        },
    ]);
    let text = refused_edit(&manager, "delete", delete);
    assert!(text.contains("thaw it first"), "{text}");
    generation(&manager, "note", note(), 330);
    let served = live
        .load()
        .zones
        .iter()
        .find(|zone| zone.id() == &id)
        .unwrap()
        .clone();
    assert!(served.frozen().is_some());
}

/// A change of a frozen zone is [`CommandError::Frozen`], a conflict with the state of the zone
/// that its thaw ends: an edit of a file, a `Set` of `zone.toml`, a deletion of the zone and a
/// rollback over it. A hand edit that the zone cannot take for another reason stays
/// [`CommandError::Invalid`]. The API answers the first with a 409 and the second with a 422.
#[test]
fn a_change_of_a_frozen_zone_is_a_conflict_and_other_refusals_stay_invalid() {
    let (_dir, manager, _live) = serving();
    let made = static_zone(&manager);
    // A zone with an update policy takes no hand edit of its records, and is not frozen.
    let dynamic = crate::command::tests::replace(
        "zones/example-test/records.zone",
        &format!("{ZONE_RECORDS}other IN A 192.0.2.86\n"),
    );
    let error = manager
        .submit(
            crate::command::tests::command("dynamic", dynamic),
            UnixSeconds::new(315),
        )
        .expect_err("a hand edit of a dynamic zone");
    assert!(matches!(error, CommandError::Invalid(_)), "{error}");
    let id = zone::ZoneId::new("static-test").unwrap();
    manager
        .zones()
        .freeze(
            &id,
            crate::command::tests::id("freeze-static"),
            (
                operator(),
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server(),
            ),
            UnixSeconds::new(320),
        )
        .unwrap();
    let set = Payload::Set {
        path: zone_file("static-test", "zone.toml"),
        setting: String::from("enabled"),
        value: String::from("false"),
    };
    let delete = Payload::Batch(vec![
        Payload::DeleteFile {
            path: zone_file("static-test", "zone.toml"),
        },
        Payload::DeleteFile {
            path: zone_file("static-test", "records.zone"),
        },
    ]);
    let back = Payload::Rollback {
        to: Revision::new(made),
    };
    // A key that the file cannot hold: its files do not build, and the freeze still comes
    // first.
    let unwritable = Payload::Set {
        path: zone_file("static-test", "zone.toml"),
        setting: String::from("nosuch.key"),
        value: String::from("1"),
    };
    for (name, payload) in [
        ("set", set),
        ("delete", delete),
        ("back", back),
        ("unwritable", unwritable),
    ] {
        let error = manager
            .submit(
                crate::command::tests::command(name, payload),
                UnixSeconds::new(330),
            )
            .expect_err("a change of a frozen zone");
        assert!(matches!(error, CommandError::Frozen(_)), "{name}: {error}");
        assert!(error.to_string().contains("frozen"), "{name}: {error}");
    }
}

/// An `Unset` of a key of a frozen zone meets the freeze as a `Set` of the key does: a key
/// the file holds, a key it does not hold, so that the files do not change, and a key that
/// cannot be taken out, so that the files do not build. Each is [`CommandError::Frozen`], and
/// the file stays as it was.
#[test]
fn an_unset_of_a_frozen_zone_meets_the_freeze_as_a_set_does() {
    let (_dir, manager, _live) = serving();
    static_zone(&manager);
    let id = zone::ZoneId::new("static-test").unwrap();
    manager
        .zones()
        .freeze(
            &id,
            crate::command::tests::id("freeze"),
            (
                operator(),
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server(),
            ),
            UnixSeconds::new(320),
        )
        .unwrap();
    let revision = manager.generations.current().unwrap();
    let meta = zone_file("static-test", "zone.toml");
    let before = manager.files_of(revision.unwrap()).unwrap()[&meta].clone();
    let unset = |setting: &str| Payload::Unset {
        path: meta.clone(),
        setting: setting.into(),
    };
    let set = Payload::Set {
        path: meta.clone(),
        setting: String::from("kind"),
        value: String::from("\"primary\""),
    };
    for (name, payload) in [
        ("set", set),
        ("unset", unset("kind")),
        ("absent", unset("enabled")),
        ("unwritable", unset("nosuch.key")),
        ("batch", Payload::Batch(vec![unset("kind")])),
    ] {
        let error = manager
            .submit(
                crate::command::tests::command(name, payload),
                UnixSeconds::new(330),
            )
            .expect_err("a change of a frozen zone");
        assert!(matches!(error, CommandError::Frozen(_)), "{name}: {error}");
        assert_eq!(manager.generations.current().unwrap(), revision, "{name}");
    }
    let after = manager.files_of(revision.unwrap()).unwrap()[&meta].clone();
    assert_eq!(after, before);
}

/// A freeze waits until the queue of updates of its zone is empty before it takes the lock of
/// the applier: it asks the queue again until the queue says none, and then freezes. A queue
/// that never empties holds it back for the longest wait of an update at most, and the freeze
/// then goes on. The queue of another zone does not hold it.
#[test]
fn a_freeze_waits_for_the_queue_of_its_zone() {
    let asked = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let shut = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let opened = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let (_dir, manager, _live) = serving_with({
        let asked = Arc::clone(&asked);
        let (shut, opened) = (Arc::clone(&shut), Arc::clone(&opened));
        move |manager| {
            manager.with_updates_waiting(Box::new(Queue {
                waiting: Box::new(move |zone: &zone::ZoneId| {
                    if zone.as_str() != "example-test" {
                        return 1;
                    }
                    let seen = asked.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    usize::from(seen < 3)
                }),
                longest: Box::new(|_: &zone::ZoneId| std::time::Duration::from_secs(30)),
                close: Box::new({
                    let shut = Arc::clone(&shut);
                    move |_: &zone::ZoneId| {
                        shut.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    }
                }),
                open: Box::new({
                    let opened = Arc::clone(&opened);
                    move |_: &zone::ZoneId| {
                        opened.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    }
                }),
            }))
        }
    });
    let id = zone::ZoneId::new("example-test").unwrap();
    let started = std::time::Instant::now();
    let frozen = manager
        .zones()
        .freeze(
            &id,
            crate::command::tests::id("freeze-waits"),
            (
                operator(),
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server(),
            ),
            UnixSeconds::new(300),
        )
        .unwrap();
    assert!(
        matches!(frozen, crate::command::Freeze::Made(_)),
        "{frozen:?}"
    );
    assert_eq!(asked.load(std::sync::atomic::Ordering::SeqCst), 4);
    // The queue was closed for the wait and opened after it.
    assert_eq!(shut.load(std::sync::atomic::Ordering::SeqCst), 1);
    assert_eq!(opened.load(std::sync::atomic::Ordering::SeqCst), 1);
    // A second freeze answers the freeze that stands, as its journal reads. A queue that says
    // none at the first look is not asked again.
    let again = manager
        .zones()
        .freeze(
            &id,
            crate::command::tests::id("freeze-again"),
            (
                operator(),
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server(),
            ),
            UnixSeconds::new(310),
        )
        .unwrap();
    assert!(
        matches!(again, crate::command::Freeze::Already(_)),
        "{again:?}"
    );
    assert_eq!(asked.load(std::sync::atomic::Ordering::SeqCst), 5);
    assert_eq!(opened.load(std::sync::atomic::Ordering::SeqCst), 2);
    // A freeze that is refused at once, here of a stopped zone, closes no queue and asks none.
    manager.locked_for_tests(|locked| {
        locked
            .zone_book()
            .stop_for_tests(id.clone(), Arc::from("a damaged tail"))
    });
    let error = manager
        .zones()
        .freeze(
            &id,
            crate::command::tests::id("freeze-stopped"),
            (
                operator(),
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server(),
            ),
            UnixSeconds::new(320),
        )
        .expect_err("a stopped zone");
    assert!(error.to_string().contains("stopped"), "{error}");
    assert_eq!(shut.load(std::sync::atomic::Ordering::SeqCst), 2);
    assert_eq!(asked.load(std::sync::atomic::Ordering::SeqCst), 5);
    assert!(started.elapsed() < std::time::Duration::from_secs(10));

    let (_dir, manager, _live) = serving_with(|manager| {
        manager.with_updates_waiting(Box::new(Queue {
            waiting: Box::new(|_: &zone::ZoneId| 1),
            longest: Box::new(|_: &zone::ZoneId| std::time::Duration::from_millis(100)),
            close: Box::new(|_: &zone::ZoneId| {}),
            open: Box::new(|_: &zone::ZoneId| {}),
        }))
    });
    let started = std::time::Instant::now();
    let frozen = manager
        .zones()
        .freeze(
            &id,
            crate::command::tests::id("freeze-bound"),
            (
                operator(),
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server(),
            ),
            UnixSeconds::new(300),
        )
        .unwrap();
    assert!(
        matches!(frozen, crate::command::Freeze::Made(_)),
        "{frozen:?}"
    );
    let waited = started.elapsed();
    assert!(
        waited >= std::time::Duration::from_millis(100),
        "{waited:?}"
    );
}

/// A rollback that changes the files of a frozen zone is refused, because the projection leaves
/// them alone and the zone would serve files that its directory does not show. A rollback that
/// leaves them passes.
#[cfg(debug_assertions)]
#[test]
fn a_rollback_past_an_edit_of_a_frozen_zone_is_refused() {
    let (_dir, manager, _live) = serving();
    let made = static_zone(&manager);
    generation(&manager, "note", note(), 315);
    let edited = manager.generations.current().unwrap().unwrap();
    let id = zone::ZoneId::new("static-test").unwrap();
    manager
        .zones()
        .freeze(
            &id,
            crate::command::tests::id("freeze-static"),
            (
                operator(),
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server(),
            ),
            UnixSeconds::new(320),
        )
        .unwrap();
    let text = refused_edit(
        &manager,
        "back",
        Payload::Rollback {
            to: Revision::new(made),
        },
    );
    assert!(
        text.contains("zone static-test is frozen, and this rollback changes its files"),
        "{text}"
    );
    generation(
        &manager,
        "back-note",
        Payload::Rollback {
            to: Revision::new(edited.value() - 1),
        },
        330,
    );

    // A record of the running revision that names another revision proves nothing about the
    // files that run, so a rollback over a frozen zone is refused.
    let running = manager.generations.current().unwrap().unwrap();
    let mut broken = manager.recorded_generation(running).unwrap().unwrap();
    broken.revision = Revision::new(99);
    manager.control.stage_again_for_tests(
        &crate::command::tests::id("back-note"),
        &broken.to_bytes().unwrap(),
    );
    let error = manager
        .submit(
            crate::command::tests::command(
                "blind",
                Payload::Rollback {
                    to: Revision::new(made),
                },
            ),
            UnixSeconds::new(400),
        )
        .expect_err("a blind rollback over a frozen zone");
    assert!(error.to_string().contains("nothing proves"), "{error}");
    assert!(matches!(error, CommandError::Frozen(_)), "{error}");

    // A record whose bytes do not read at all proves nothing either, and the freeze comes
    // first rather than the error of the record.
    manager
        .control
        .lock_for_tests()
        .execute(
            "UPDATE commands SET generation = ?1 WHERE revision = ?2",
            (
                b"not a generation".to_vec(),
                i64::try_from(running.value()).unwrap(),
            ),
        )
        .unwrap();
    let error = manager
        .submit(
            crate::command::tests::command(
                "blind-bytes",
                Payload::Rollback {
                    to: Revision::new(made),
                },
            ),
            UnixSeconds::new(410),
        )
        .expect_err("a rollback over a frozen zone with a record that does not read");
    assert!(matches!(error, CommandError::Frozen(_)), "{error}");
}

/// A rollback leaves the freeze of a zone as it was, whether the rollback is refused or passes:
/// the freeze is a transaction of the journal, and a rollback appends none. The journal keeps
/// its bytes. When the rows of a rollback land, this test holds them to the rule.
#[test]
fn a_rollback_leaves_a_frozen_zone_frozen() {
    let (_dir, manager, _live) = serving();
    let made = static_zone(&manager);
    generation(&manager, "note", note(), 315);
    let edited = manager.generations.current().unwrap().unwrap();
    let id = zone::ZoneId::new("static-test").unwrap();
    manager
        .zones()
        .freeze(
            &id,
            crate::command::tests::id("freeze-static"),
            (
                operator(),
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server(),
            ),
            UnixSeconds::new(320),
        )
        .unwrap();
    let journal = std::fs::read(manager.journal_path(&id)).unwrap();
    let frozen = || matches!(manager.files_held(&id), crate::command::Held::Frozen(_));
    assert!(frozen());

    let text = refused_edit(
        &manager,
        "back",
        Payload::Rollback {
            to: Revision::new(made),
        },
    );
    assert!(text.contains("is frozen"), "{text}");
    assert!(frozen(), "a refused rollback thawed the zone");
    assert_eq!(std::fs::read(manager.journal_path(&id)).unwrap(), journal);

    generation(
        &manager,
        "back-note",
        Payload::Rollback {
            to: Revision::new(edited.value() - 1),
        },
        330,
    );
    let passed = manager.generations.current().unwrap().unwrap();
    assert!(passed > edited, "the rollback did not run");
    assert!(frozen(), "a rollback that passed thawed the zone");
    assert_eq!(std::fs::read(manager.journal_path(&id)).unwrap(), journal);
}

/// Before a replay, a journal that does not read says nothing of a freeze, so a command that
/// changes a file of its zone is refused with the reason.
#[test]
fn a_journal_that_does_not_say_whether_its_zone_is_frozen_refuses_an_edit() {
    let (dir, manager, _live) = serving();
    update_n(&manager, 0, 200);
    drop(manager);
    std::fs::write(journal(&dir), b"not a journal").unwrap();
    let manager = ConfigManager::open(&crate::command::tests::roots_of(&dir)).unwrap();
    let policy = ZONE_META.replace("types = [\"*\"]", "types = [\"A\"]");
    let text = refused_edit(
        &manager,
        "policy",
        crate::command::tests::replace("zones/example-test/zone.toml", &policy),
    );
    assert!(
        text.contains("does not say whether the zone is frozen"),
        "{text}"
    );
}

/// The record of the running revision of `manager`, staged again under the command `name` as
/// revision 99, so it names another revision and says nothing of the files that run.
#[cfg(debug_assertions)]
fn blind_record(manager: &ConfigManager, name: &str) {
    let running = manager.generations.current().unwrap().unwrap();
    let mut broken = manager.recorded_generation(running).unwrap().unwrap();
    broken.revision = Revision::new(99);
    manager.control.stage_again_for_tests(
        &crate::command::tests::id(name),
        &broken.to_bytes().unwrap(),
    );
}

/// With no record of the running revision, a rollback is refused where the directory of the
/// running generation does not list, because a frozen zone can be among its zones, here one
/// that the target revision lacks.
#[cfg(debug_assertions)]
#[cfg(unix)]
#[test]
fn a_blind_rollback_is_refused_where_the_running_zones_do_not_list() {
    use std::os::unix::fs::PermissionsExt;
    let (_dir, manager, _live) = serving();
    generation(&manager, "note", note(), 150);
    let before = manager.generations.current().unwrap().unwrap();
    static_zone(&manager);
    let id = zone::ZoneId::new("static-test").unwrap();
    manager
        .zones()
        .freeze(
            &id,
            crate::command::tests::id("freeze-static"),
            (
                operator(),
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server(),
            ),
            UnixSeconds::new(320),
        )
        .unwrap();
    blind_record(&manager, "static-edit");
    let running = manager.generations.current().unwrap().unwrap();
    let zones = manager
        .generations
        .directory(running)
        .join(crate::ZONES_DIR);
    let mode = |mode| std::fs::Permissions::from_mode(mode);
    std::fs::set_permissions(&zones, mode(0o000)).unwrap();
    // A user that the mode does not stop, such as root, cannot run this test.
    if std::fs::read_dir(&zones).is_ok() {
        std::fs::set_permissions(&zones, mode(0o755)).unwrap();
        return;
    }
    let result = manager.submit(
        crate::command::tests::command("blind", Payload::Rollback { to: before }),
        UnixSeconds::new(400),
    );
    std::fs::set_permissions(&zones, mode(0o755)).unwrap();
    let error = result.expect_err("nothing proves the rollback leaves the frozen zone");
    assert!(error.to_string().contains("does not list"), "{error}");
}

/// With no record of the running revision, a rollback counts only the zones of the running and
/// the target generation. A frozen journal of a zone that neither holds refuses nothing.
#[cfg(debug_assertions)]
#[test]
fn a_blind_rollback_passes_a_frozen_journal_of_no_zone_that_runs() {
    let (_dir, manager, _live) = serving();
    generation(&manager, "note", note(), 150);
    let before = manager.generations.current().unwrap().unwrap();
    static_zone(&manager);
    let id = zone::ZoneId::new("static-test").unwrap();
    manager
        .zones()
        .freeze(
            &id,
            crate::command::tests::id("freeze-static"),
            (
                operator(),
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server(),
            ),
            UnixSeconds::new(320),
        )
        .unwrap();
    // The frozen zone goes, by a path that the check would refuse, and its journal stays.
    std::thread::scope(|scope| {
        scope.spawn(|| {
            crate::command::hand_edit::uncheck_hand_edits();
            generation(
                &manager,
                "gone",
                Payload::Batch(vec![
                    Payload::DeleteFile {
                        path: zone_file("static-test", "zone.toml"),
                    },
                    Payload::DeleteFile {
                        path: zone_file("static-test", "records.zone"),
                    },
                ]),
                330,
            );
        });
    });
    blind_record(&manager, "gone");
    // A fresh process, which reads each journal itself, as the command line does.
    let dir = _dir;
    drop(manager);
    let manager = ConfigManager::open(&crate::command::tests::roots_of(&dir)).unwrap();
    assert!(matches!(
        manager.files_held(&id),
        crate::command::Held::Frozen(_)
    ));
    generation(&manager, "blind", Payload::Rollback { to: before }, 400);
}

/// A freeze after updates checkpoints the zone, so its files hold the updates, then appends a
/// freeze at the serial of the zone and publishes the zone frozen. A start reads it frozen.
#[test]
fn a_freeze_checkpoints_appends_and_publishes() {
    let (dir, manager, live) = serving();
    for n in 0..3 {
        update_n(&manager, n, 200);
    }
    let serial = last_serial(&dir);
    let alice = tadoru_core::Acting::session("a-1", "alice", "s-1", None);
    let crate::command::Freeze::Made(frozen) = manager
        .zones()
        .freeze(
            &example_test(),
            id("freeze-1"),
            (
                operator(),
                tadoru_core::rights::Authority::Socket,
                alice.clone(),
            ),
            UnixSeconds::new(300),
        )
        .unwrap()
    else {
        panic!("a freeze is made");
    };
    assert_eq!(
        frozen,
        zone::journal::Frozen {
            sequence: 4,
            serial: Serial::new(serial),
            since: 300
        }
    );
    // The freeze and the checkpoint that it made both name the person.
    let rows = manager.audit(UnixSeconds::new(300), 10).unwrap();
    assert_eq!(rows.len(), 2, "{rows:?}");
    for row in rows {
        let given = manager.control.given(&row.id).unwrap().unwrap();
        assert_eq!(given.id.as_deref(), Some("a-1"), "{row:?}");
        assert_eq!(given.name.as_deref(), Some("alice"), "{row:?}");
        assert_eq!(given.credential.as_deref(), Some("s-1"), "{row:?}");
    }
    let (marks, _) = running_record(&manager);
    let marks = marks
        .iter()
        .find(|marks| marks.zone == "example-test")
        .unwrap();
    assert_eq!(
        (marks.base.sequence, marks.head.sequence),
        (3, 3),
        "the checkpoint holds the updates"
    );
    let last = journal_of(&dir).pop().unwrap();
    assert_eq!(
        last,
        Transaction::freeze(4, Serial::new(serial), 300, last.command)
    );
    assert_eq!(example_served(&live).frozen(), Some(frozen));
    assert!(serves(&live, "h2"));
    drop(manager);
    let (_manager, live, replayed) = restarted(&dir);
    assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);
    assert_eq!(example_served(&live).frozen(), Some(frozen));
    assert!(serves(&live, "h2"));
}

/// A static zone, with no journal, needs no checkpoint and gets none: its freeze makes the
/// first journal of the zone, which holds the freeze alone. A second freeze answers the first,
/// and writes nothing.
#[test]
fn a_freeze_of_a_static_zone_makes_its_journal_and_a_second_answers_the_first() {
    let (dir, manager, _live) = serving();
    let revision = manager.generations.current().unwrap();
    let crate::command::Freeze::Made(frozen) = manager
        .zones()
        .freeze(
            &example_test(),
            id("freeze-1"),
            (
                operator(),
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server(),
            ),
            UnixSeconds::new(300),
        )
        .unwrap()
    else {
        panic!("a freeze is made");
    };
    assert_eq!(
        manager.generations.current().unwrap(),
        revision,
        "no checkpoint"
    );
    let transactions = journal_of(&dir);
    assert_eq!(transactions.len(), 1);
    assert_eq!(transactions[0].kind, Kind::Freeze);
    assert_eq!(frozen.serial, 1, "the serial of the file");
    let bytes = std::fs::read(journal(&dir)).unwrap();
    assert_eq!(
        manager
            .zones()
            .freeze(
                &example_test(),
                id("freeze-2"),
                (
                    operator(),
                    tadoru_core::rights::Authority::Socket,
                    tadoru_core::Acting::server()
                ),
                UnixSeconds::new(310)
            )
            .unwrap(),
        crate::command::Freeze::Already(frozen)
    );
    assert_eq!(
        std::fs::read(journal(&dir)).unwrap(),
        bytes,
        "nothing written"
    );
}

/// A freeze is refused, before it writes anything, where this process holds the zone stopped,
/// where its last update did not settle, where the revision holds no such zone, and where its
/// configuration turns it off. Each refusal says why, and leaves no row and no journal.
#[cfg(debug_assertions)]
#[test]
fn a_freeze_of_a_zone_that_cannot_take_one_is_refused() {
    let refused =
        |manager: &ConfigManager, dir: &tempfile::TempDir, zone: &zone::ZoneId, why: &str| {
            let error = manager
                .zones()
                .freeze(
                    zone,
                    id("freeze"),
                    (
                        operator(),
                        tadoru_core::rights::Authority::Socket,
                        tadoru_core::Acting::server(),
                    ),
                    UnixSeconds::new(300),
                )
                .expect_err("the freeze is refused");
            assert!(error.to_string().contains("takes no freeze"), "{error}");
            assert!(error.to_string().contains(why), "{error}");
            assert!(
                manager.control.get(&id("freeze")).unwrap().is_none(),
                "no row"
            );
            let journal = dir
                .path()
                .join("state")
                .join(crate::ZONES_DIR)
                .join(zone.as_str())
                .join(FILE);
            assert!(!journal.exists(), "no journal written");
        };
    let (dir, manager, _live) = serving();
    manager.locked_for_tests(|locked| {
        locked
            .zone_book()
            .stop_for_tests(example_test(), Arc::from("a test"))
    });
    refused(&manager, &dir, &example_test(), "stopped");

    let (dir, manager, _live) = serving();
    manager.set_head(
        &example_test(),
        Head::Unsettled {
            known: JournalPlace {
                journal: [1; 16],
                sequence: 0,
            },
        },
    );
    refused(&manager, &dir, &example_test(), "did not settle");

    let (dir, manager, _live) = serving();
    refused(
        &manager,
        &dir,
        &zone::ZoneId::new("other-test").unwrap(),
        "holds no such zone",
    );

    let (dir, manager, _live) = serving();
    generation(
        &manager,
        "off",
        crate::command::tests::replace(
            "zones/example-test/zone.toml",
            &format!("enabled = false\n{ZONE_META}"),
        ),
        150,
    );
    refused(&manager, &dir, &example_test(), "turns it off");

    // An unfinished command of a revision, and an unfinished update of the zone, which a start
    // settles first.
    let (dir, manager, _live) = serving();
    manager
        .control
        .record(
            &id("staged"),
            &ChangeOrigin::Filesystem,
            &tadoru_core::Acting::server(),
            "an edit",
            UnixSeconds::new(290),
        )
        .unwrap();
    refused(&manager, &dir, &example_test(), "a start settles it first");
    let (dir, manager, _live) = serving();
    manager
        .control
        .record_without_revision(
            &id("waiting"),
            &operator(),
            &tadoru_core::Acting::server(),
            "an update",
            &["example-test"],
            UnixSeconds::new(290),
        )
        .unwrap();
    refused(&manager, &dir, &example_test(), "a start settles it first");
    // A row from before the ledger named the zones of a command names none, and waits for
    // every zone.
    let (dir, manager, _live) = serving();
    manager
        .control
        .record_without_revision(
            &id("old"),
            &operator(),
            &tadoru_core::Acting::server(),
            "an update",
            &["other-test"],
            UnixSeconds::new(290),
        )
        .unwrap();
    manager
        .control
        .lock_for_tests()
        .execute("DELETE FROM command_zones", [])
        .unwrap();
    refused(&manager, &dir, &example_test(), "a start settles it first");
}

/// A freeze where the live snapshot serves another revision than the one running is refused:
/// a start or a generation settles the two first.
#[test]
fn a_freeze_under_a_live_snapshot_of_another_revision_is_refused() {
    let (dir, manager, live) = serving();
    let mut other = (*live.snapshot()).clone();
    other.revision = Revision::new(other.revision.value() + 100);
    live.publish(other);
    let error = manager
        .zones()
        .freeze(
            &example_test(),
            id("freeze-1"),
            (
                operator(),
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server(),
            ),
            UnixSeconds::new(300),
        )
        .expect_err("two revisions");
    assert!(error.to_string().contains("settles them first"), "{error}");
    assert!(!journal(&dir).exists());
}

/// A zone at its files, which the revision lists because nothing says which updates they hold,
/// takes no freeze: the checkpoint of a freeze would bind the journal to files that lack its
/// update. The files and the journal stay as they were.
#[test]
fn a_freeze_of_a_zone_at_its_files_is_refused() {
    // The marks of the journal across a hand edit of a dynamic zone.
    crate::command::hand_edit::uncheck_hand_edits();
    let (dir, manager, _live) = serving();
    update_n(&manager, 0, 200);
    with_records(&manager, "host IN A 192.0.2.80\n");
    assert_eq!(running_record(&manager).1, ["example-test"], "listed");
    let revision = manager.generations.current().unwrap();
    let journal_bytes = std::fs::read(journal(&dir)).unwrap();
    let error = manager
        .zones()
        .freeze(
            &example_test(),
            id("freeze-1"),
            (
                operator(),
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server(),
            ),
            UnixSeconds::new(300),
        )
        .expect_err("a zone at its files takes no freeze");
    assert!(error.to_string().contains("serves its files"), "{error}");
    assert_eq!(
        manager.generations.current().unwrap(),
        revision,
        "no checkpoint"
    );
    assert_eq!(std::fs::read(journal(&dir)).unwrap(), journal_bytes);
    assert!(manager.control.get(&id("freeze-1")).unwrap().is_none());
}

/// A zone whose journal in place is missing, and not lost, serves its files, so the
/// journal was made again with no update yet. The refusal of its freeze names the way out, and
/// not a remake, which refuses such a zone: one update first, then the freeze. The way out
/// works: an RFC 2136 update makes the journal again, and the freeze lands. Breaks: name the
/// remake again, and the words differ; refuse the freeze after the update, and it fails.
#[cfg(debug_assertions)]
#[test]
fn a_freeze_of_a_zone_whose_journal_is_missing_names_the_first_update() {
    let (dir, manager, _live) = serving();
    let gone = missing_in_place(&dir, &manager);
    drop(manager);
    let (manager, _live, replayed) = restarted(&dir);
    assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);

    let refused = manager
        .zones()
        .freeze(
            &example_test(),
            id("freeze-1"),
            (
                operator(),
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server(),
            ),
            UnixSeconds::new(300),
        )
        .expect_err("a zone at its files takes no freeze")
        .to_string();
    assert!(
        refused.ends_with(
            "zone example-test takes no freeze: it serves its files, because the journal is \
             missing, and the next update makes it again. A freeze would bind its journal to \
             files that may lack its updates. Make one update of the zone first, a change of \
             its records through POST /api/zones/example-test/records or an RFC 2136 update \
             that its update policy allows, which makes its journal again. Then freeze the \
             zone"
        ),
        "{refused}"
    );
    // The way that the refusal named before goes nowhere: a remake refuses the zone.
    let remake = manager
        .stopped()
        .decide_remake(&example_test())
        .map(drop)
        .expect_err("a remake of a zone that serves its files")
        .to_string();
    assert!(
        remake.contains("the start does not stop it for its journal"),
        "{remake}"
    );
    assert!(!journal(&dir).exists(), "nothing made the journal");

    manager
        .zones()
        .submit_update(command("u1", add("a", 1)), UnixSeconds::new(310))
        .unwrap();
    let (_, reading) = Journal::open(
        &dir.path().join("state").join(crate::ZONES_DIR),
        &example_test(),
    )
    .unwrap();
    assert_eq!(
        reading.header.replacement,
        Some(zone::journal::Replacement::Remake { from: Some(gone) }),
        "the update makes the journal again as a remake"
    );
    assert!(matches!(
        manager.zones().freeze(
            &example_test(),
            id("freeze-2"),
            (
                operator(),
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server()
            ),
            UnixSeconds::new(320)
        ),
        Ok(crate::command::Freeze::Made(_))
    ));
}

/// A journal that ends in a freeze answers that freeze only where the next start would serve
/// it so: a zone that the revision no longer holds, a zone turned off, and a freeze at a serial
/// that is not the serial of the zone are refused.
#[cfg(debug_assertions)]
#[test]
fn a_standing_freeze_is_answered_only_as_the_start_reads_it() {
    // A generation that changes the files of a frozen zone, which a restore still makes.
    crate::command::hand_edit::uncheck_hand_edits();
    let (dir, manager, _live) = serving();
    update_n(&manager, 0, 200);
    let serial = last_serial(&dir);
    append_marks(
        &dir,
        &manager,
        &[Transaction::freeze(
            2,
            Serial::new(serial + 5),
            1_791_374_400,
            [6; 16],
        )],
    );
    let error = manager
        .zones()
        .freeze(
            &example_test(),
            id("freeze-1"),
            (
                operator(),
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server(),
            ),
            UnixSeconds::new(300),
        )
        .expect_err("the freeze is at another serial");
    assert!(error.to_string().contains("stops it"), "{error}");

    let (dir, manager, _live) = serving();
    manager
        .zones()
        .freeze(
            &example_test(),
            id("freeze-1"),
            (
                operator(),
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server(),
            ),
            UnixSeconds::new(300),
        )
        .unwrap();
    generation(
        &manager,
        "off",
        crate::command::tests::replace(
            "zones/example-test/zone.toml",
            &format!("enabled = false\n{ZONE_META}"),
        ),
        310,
    );
    let error = manager
        .zones()
        .freeze(
            &example_test(),
            id("freeze-2"),
            (
                operator(),
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server(),
            ),
            UnixSeconds::new(320),
        )
        .expect_err("a zone turned off");
    assert!(error.to_string().contains("turns it off"), "{error}");
    generation(
        &manager,
        "delete",
        Payload::Batch(vec![
            Payload::DeleteFile {
                path: std::path::PathBuf::from("zones/example-test/zone.toml"),
            },
            Payload::DeleteFile {
                path: std::path::PathBuf::from("zones/example-test/records.zone"),
            },
        ]),
        330,
    );
    assert!(journal(&dir).exists(), "the journal is kept");
    let error = manager
        .zones()
        .freeze(
            &example_test(),
            id("freeze-3"),
            (
                operator(),
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server(),
            ),
            UnixSeconds::new(340),
        )
        .expect_err("a zone that is gone");
    assert!(error.to_string().contains("holds no such zone"), "{error}");
}

/// A freeze run again after a crash that left its checkpoint finds nothing past the base, and
/// appends. The same command run twice is refused the second time, and writes nothing.
#[test]
fn a_freeze_after_its_checkpoint_appends_and_a_repeated_id_writes_nothing() {
    let (dir, manager, _live) = serving();
    update_n(&manager, 0, 200);
    assert!(matches!(
        manager
            .zones()
            .checkpoint(
                &example_test(),
                (
                    crate::command::tests::by_hand(),
                    tadoru_core::rights::Authority::Socket,
                    tadoru_core::Acting::server()
                ),
                UnixSeconds::new(250)
            )
            .unwrap(),
        crate::command::Checkpointed::Made(_)
    ));
    let revision = manager.generations.current().unwrap();
    let crate::command::Freeze::Made(frozen) = manager
        .zones()
        .freeze(
            &example_test(),
            id("freeze-1"),
            (
                operator(),
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server(),
            ),
            UnixSeconds::new(300),
        )
        .unwrap()
    else {
        panic!("a freeze is made");
    };
    assert_eq!(
        manager.generations.current().unwrap(),
        revision,
        "no second checkpoint"
    );
    assert_eq!(frozen.sequence, 2);

    let (dir2, manager, _live) = serving();
    manager
        .control
        .record_without_revision(
            &id("freeze-1"),
            &operator(),
            &tadoru_core::Acting::server(),
            "done",
            &["example-test"],
            UnixSeconds::new(290),
        )
        .unwrap();
    manager
        .control
        .set_state(
            &id("freeze-1"),
            CommandState::Activated,
            None,
            UnixSeconds::new(290),
        )
        .unwrap();
    let error = manager
        .zones()
        .freeze(
            &example_test(),
            id("freeze-1"),
            (
                operator(),
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server(),
            ),
            UnixSeconds::new(300),
        )
        .expect_err("a repeated id");
    assert!(error.to_string().contains("recorded before"), "{error}");
    assert!(!journal(&dir2).exists(), "nothing written");
    drop(dir);

    // Where the zone needs a checkpoint, a repeated id is refused before it, so it makes no
    // revision either.
    let (dir3, manager, _live) = serving();
    update_n(&manager, 0, 200);
    manager
        .control
        .record_without_revision(
            &id("freeze-1"),
            &operator(),
            &tadoru_core::Acting::server(),
            "done",
            &["example-test"],
            UnixSeconds::new(290),
        )
        .unwrap();
    manager
        .control
        .set_state(
            &id("freeze-1"),
            CommandState::Activated,
            None,
            UnixSeconds::new(290),
        )
        .unwrap();
    let revision = manager.generations.current().unwrap();
    let bytes = std::fs::read(journal(&dir3)).unwrap();
    let error = manager
        .zones()
        .freeze(
            &example_test(),
            id("freeze-1"),
            (
                operator(),
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server(),
            ),
            UnixSeconds::new(300),
        )
        .expect_err("a repeated id");
    assert!(error.to_string().contains("recorded before"), "{error}");
    assert_eq!(
        manager.generations.current().unwrap(),
        revision,
        "no checkpoint"
    );
    assert_eq!(std::fs::read(journal(&dir3)).unwrap(), bytes);
}

/// A zones hook that panics after the freeze is on the disk leaves the zone unsettled, so the
/// next update meets the unsettled zone and not a thawed one.
#[test]
fn a_freeze_whose_publish_panics_leaves_the_zone_unsettled() {
    let (_dir, manager, _live) = serving();
    let armed = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let panicking = Arc::clone(&armed);
    let manager = manager.with_zones_commit(Box::new(move |_: &std::sync::Arc<zone::Zones>| {
        if panicking.swap(false, std::sync::atomic::Ordering::SeqCst) {
            panic!("a zones hook that panics once");
        }
    }));
    armed.store(true, std::sync::atomic::Ordering::SeqCst);
    let froze = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        manager.zones().freeze(
            &example_test(),
            id("freeze-1"),
            (
                operator(),
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server(),
            ),
            UnixSeconds::new(300),
        )
    }));
    assert!(froze.is_err());
    assert!(matches!(
        manager.head(&example_test()),
        Some(Head::Unsettled { .. })
    ));
    // The files of the zone wait, by the map that this process reads after its replay.
    assert!(
        manager
            .frozen_read
            .load(std::sync::atomic::Ordering::Acquire)
    );
    assert!(matches!(
        manager.files_held(&example_test()),
        crate::command::Held::Frozen(_)
    ));
    assert!(
        manager
            .zones()
            .submit_update(command("u1", add("a", 1)), UnixSeconds::new(310))
            .is_err()
    );
}

/// A freeze whose row the ledger does not finish is made and served all the same, as an update
/// is: the ledger takes its place alone, and the next start finishes the row.
#[cfg(debug_assertions)]
#[test]
fn a_freeze_whose_row_the_ledger_does_not_finish_is_witnessed_by_its_place() {
    let (dir, manager, live) = serving();
    refuse_inserts(&manager, "journal_places");
    let crate::command::Freeze::Made(frozen) = manager
        .zones()
        .freeze(
            &example_test(),
            id("freeze-1"),
            (
                operator(),
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server(),
            ),
            UnixSeconds::new(300),
        )
        .unwrap()
    else {
        panic!("a freeze is made");
    };
    assert_eq!(example_served(&live).frozen(), Some(frozen));
    let row = manager.control.get(&id("freeze-1")).unwrap().unwrap();
    assert_eq!(row.state, CommandState::Received);
    let Some(Head::At { place, .. }) = manager.head(&example_test()) else {
        panic!("the freeze set a head");
    };
    assert_eq!(
        manager.control.highest_sequence(place.journal).unwrap(),
        Some(place.sequence)
    );
    manager
        .control
        .lock_for_tests()
        .execute_batch("DROP TRIGGER no_journal_places")
        .unwrap();
    drop(manager);
    let (manager, live, _replayed) = restarted(&dir);
    let row = manager.control.get(&id("freeze-1")).unwrap().unwrap();
    assert_eq!(row.state, CommandState::Activated);
    assert_eq!(example_served(&live).frozen(), Some(frozen));
    // And a generation after the restart keeps the first freeze of a static zone.
    generation(&manager, "note", note(), 400);
    assert_eq!(example_served(&live).frozen(), Some(frozen));
}

/// The ledger records the place of the freeze, as it records the place of an update, so a
/// journal of a frozen zone that goes missing reads as lost, and the start stops the zone.
#[test]
fn a_lost_journal_of_a_frozen_zone_stops_it() {
    let (dir, manager, _live) = serving();
    manager
        .zones()
        .freeze(
            &example_test(),
            id("freeze-1"),
            (
                operator(),
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server(),
            ),
            UnixSeconds::new(300),
        )
        .unwrap();
    drop(manager);
    std::fs::remove_file(journal(&dir)).unwrap();
    let (_manager, _live, replayed) = restarted(&dir);
    assert!(
        replayed
            .stopped
            .iter()
            .any(|(zone, reason)| *zone == example_test() && reason.contains("lost")),
        "{:?}",
        replayed.stopped
    );
}

/// A frozen zone refuses an update with REFUSED, and its journal takes nothing, and it refuses
/// a checkpoint by hand, so its files wait for the edit and the thaw.
#[cfg(debug_assertions)]
#[test]
fn a_frozen_zone_refuses_an_update_and_a_checkpoint_by_hand() {
    let (dir, manager, _live) = serving();
    update_n(&manager, 0, 200);
    manager
        .zones()
        .freeze(
            &example_test(),
            id("freeze-1"),
            (
                operator(),
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server(),
            ),
            UnixSeconds::new(300),
        )
        .unwrap();
    let bytes = std::fs::read(journal(&dir)).unwrap();
    let refused = manager
        .zones()
        .submit_update(command("u-late", add("late", 9)), UnixSeconds::new(310))
        .expect_err("a frozen zone takes no update");
    assert_eq!(refused.rcode(), Rcode::REFUSED, "{refused}");
    assert!(refused.to_string().contains("frozen"), "{refused}");
    assert_eq!(
        std::fs::read(journal(&dir)).unwrap(),
        bytes,
        "nothing appended"
    );

    let (_dir, manager, _live, _replayed, _serial) = frozen_start();
    let error = manager
        .zones()
        .checkpoint(
            &example_test(),
            (
                crate::command::tests::by_hand(),
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server(),
            ),
            UnixSeconds::new(400),
        )
        .expect_err("a frozen zone takes no checkpoint by hand");
    assert!(error.to_string().contains("frozen"), "{error}");
}

/// `example-test` made at revision 1, with one update and then a freeze in its journal, and
/// deleted by revision 2, which keeps the journal: the running revision does not hold the zone, and
/// its journal ends in a freeze. With the serial of the freeze.
#[cfg(debug_assertions)]
pub(super) fn deleted_over_a_frozen_journal() -> (tempfile::TempDir, ConfigManager, u32) {
    let (dir, manager, _live) = serving();
    update_n(&manager, 0, 200);
    let serial = last_serial(&dir);
    let gone = |name: &str| Payload::DeleteFile {
        path: zone_file("example-test", name),
    };
    generation(
        &manager,
        "delete",
        Payload::Batch(vec![gone("zone.toml"), gone("records.zone")]),
        210,
    );
    append_marks(
        &dir,
        &manager,
        &[Transaction::freeze(
            2,
            Serial::new(serial),
            1_791_374_400,
            [6; 16],
        )],
    );
    (dir, manager, serial)
}

/// The two writers that make `example-test` again: the rollback to revision 1, which held it, and
/// a command that makes it, with the same files.
#[cfg(debug_assertions)]
pub(super) fn makes_example() -> [(&'static str, Payload); 2] {
    let file = |name: &str, content: &str| Payload::CreateFile {
        path: zone_file("example-test", name),
        content: content.into(),
    };
    [
        (
            "back",
            Payload::Rollback {
                to: Revision::new(1),
            },
        ),
        (
            "make",
            Payload::Batch(vec![
                file("zone.toml", ZONE_META),
                file("records.zone", ZONE_RECORDS),
            ]),
        ),
    ]
}

/// Send `payload` as `name` with `manager`, which must land: the revision moves, the journal stays
/// byte for byte, and the snapshot that the generation publishes holds `example-test` frozen at
/// `serial`, as the applier does.
#[cfg(debug_assertions)]
pub(super) fn lands_frozen(
    dir: &tempfile::TempDir,
    manager: &ConfigManager,
    (name, payload): (&str, Payload),
    serial: u32,
    case: &str,
) {
    let before = manager.generations.current().unwrap();
    let bytes = std::fs::read(journal(dir)).unwrap();
    manager
        .submit(
            crate::command::tests::command(name, payload),
            UnixSeconds::new(300),
        )
        .unwrap_or_else(|error| panic!("{case}: {error}"));
    assert_ne!(manager.generations.current().unwrap(), before, "{case}");
    assert_eq!(std::fs::read(journal(dir)).unwrap(), bytes, "{case}");
    assert_eq!(
        journal_of(dir).last().map(|transaction| transaction.kind),
        Some(Kind::Freeze),
        "{case}"
    );
    // The snapshot of the generation itself, before any start could put a lost freeze back.
    let live = manager.live.as_ref().unwrap();
    serves_the_files_frozen(live, serial, case);
    assert_eq!(
        manager.frozen.lock().unwrap().get(&example_test()).copied(),
        Some(freeze_at(serial)),
        "{case}"
    );
}

/// `live` serves `example-test` frozen at `serial`, with the records of its files at serial 1: the
/// update of the journal after the revision that held the zone, `h0`, is not served, since that
/// journal is of another revision.
#[cfg(debug_assertions)]
fn serves_the_files_frozen(live: &Live, serial: u32, case: &str) {
    let served = example_served(live);
    assert_eq!(served.frozen(), Some(freeze_at(serial)), "{case}");
    assert_eq!(served.soa().serial, Serial::new(1), "{case}");
    assert!(serves(live, "ns"), "{case}: the records of the files");
    assert!(!serves(live, "h0"), "{case}: the update of the journal");
}

/// A rollback that makes a zone over a journal that ends in a freeze lands as a command that makes
/// the zone does, in the process, before the replay of a new start and after it: the revision
/// moves, the journal stays, and the zone is published frozen, so an update is refused as frozen.
/// The zone serves the records of its files, not the update of the journal after the revision that
/// held it, right after the command and after a fresh start. The projection leaves the files of the
/// frozen zone alone. Before the replay, each writer is the
/// first write of its process, where the freeze is read from the journal file. The control is the
/// command that makes the zone. Break: the freeze of a zone that the rollback makes refused, which
/// refuses the rollback before the replay and names a thaw that the zone cannot take.
#[cfg(debug_assertions)]
#[test]
fn a_rollback_that_makes_a_zone_over_a_frozen_journal_lands_as_a_make() {
    use crate::command::zone_files::freeze::Held;
    for when in [When::InProcess, When::BeforeReplay, When::AfterReplay] {
        for writer in makes_example() {
            let case = format!("{when:?} {}", writer.0);
            let (dir, manager, serial) = deleted_over_a_frozen_journal();
            let manager = match when {
                When::InProcess => {
                    lands_frozen(&dir, &manager, writer, serial, &case);
                    manager
                }
                When::BeforeReplay => {
                    drop(manager);
                    let (manager, _live, _replayed) = restarted_with(&dir, |manager| {
                        let held = manager.files_held(&example_test());
                        assert!(matches!(held, Held::Frozen(_)), "{case}: {held:?}");
                        lands_frozen(&dir, manager, writer, serial, &case);
                    });
                    manager
                }
                When::AfterReplay => {
                    drop(manager);
                    let (manager, _live, _replayed) = restarted(&dir);
                    lands_frozen(&dir, &manager, writer, serial, &case);
                    manager
                }
            };
            serves_the_files_frozen(manager.live.as_ref().unwrap(), serial, &case);
            let refused = manager
                .zones()
                .submit_update(command("u-frozen", add("b", 8)), UnixSeconds::new(400))
                .unwrap_err();
            assert!(
                matches!(refused, UpdateFailed::Frozen { .. }),
                "{case}: {refused}"
            );
            let root = dir.path().join("config/zones/example-test");
            for name in ["zone.toml", "records.zone"] {
                assert!(!root.join(name).exists(), "{case}: {name} waits");
            }
            // A fresh start serves the same.
            drop(manager);
            let (_manager, live, _replayed) = restarted(&dir);
            serves_the_files_frozen(&live, serial, &format!("{case}, a fresh start"));
        }
    }
}

/// A rollback that changes the files of a frozen zone that runs, and one that drops it, are still
/// refused as a frozen zone, with the words of a thaw, in the process, before the replay of a new
/// start and after it. Breaks: the freeze of a rollback taken away for every zone, or for a zone
/// that the rollback drops, which lands them.
#[cfg(debug_assertions)]
#[test]
fn a_rollback_over_a_frozen_zone_that_runs_is_refused_in_each_timing() {
    use crate::command::zone_files::freeze::Held;
    let static_test = zone::ZoneId::new("static-test").unwrap();
    let refused = |manager: &ConfigManager, made: u64, case: &str| {
        for (name, to) in [("change", made), ("drop", made - 1)] {
            let before = manager.generations.current().unwrap();
            let error = manager
                .submit(
                    crate::command::tests::command(
                        &format!("{name}-{case}"),
                        Payload::Rollback {
                            to: Revision::new(to),
                        },
                    ),
                    UnixSeconds::new(400),
                )
                .unwrap_err();
            assert!(
                matches!(error, CommandError::Frozen(_)),
                "{case} {name}: {error:?}"
            );
            assert!(
                error.to_string().contains(
                    "zone static-test is frozen, and this rollback changes its files: thaw it \
                     first with tadoru zone thaw static-test"
                ),
                "{case} {name}: {error}"
            );
            assert_eq!(
                manager.generations.current().unwrap(),
                before,
                "{case} {name}"
            );
        }
    };
    for when in [When::InProcess, When::BeforeReplay, When::AfterReplay] {
        let case = format!("{when:?}");
        let (dir, manager, _live) = serving();
        let made = static_zone(&manager);
        manager
            .zones()
            .freeze(
                &static_test,
                crate::command::tests::id("freeze-static"),
                (
                    operator(),
                    tadoru_core::rights::Authority::Socket,
                    tadoru_core::Acting::server(),
                ),
                UnixSeconds::new(320),
            )
            .unwrap();
        match when {
            When::InProcess => refused(&manager, made, &case),
            When::BeforeReplay => {
                drop(manager);
                restarted_with(&dir, |manager| {
                    let held = manager.files_held(&static_test);
                    assert!(matches!(held, Held::Frozen(_)), "{case}: {held:?}");
                    refused(manager, made, &case);
                });
            }
            When::AfterReplay => {
                drop(manager);
                let (manager, _live, _replayed) = restarted(&dir);
                refused(&manager, made, &case);
            }
        }
    }
}
