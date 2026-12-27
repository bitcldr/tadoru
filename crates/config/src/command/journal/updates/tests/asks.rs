//! An update through the applier: its answer, its record and what it writes.

use super::*;

/// An update that applied and is sent again after its zone was turned off gets the answer of
/// its row, and writes nothing new. A new update of that zone is refused.
#[cfg(debug_assertions)]
#[test]
fn an_update_sent_again_to_a_zone_turned_off_gets_its_answer() {
    let (dir, manager, _live) = serving();
    let first = command("u1", add_host());
    let done = manager
        .zones()
        .submit_update(first.clone(), UnixSeconds::new(200))
        .unwrap();
    assert_eq!(done, UpdateDone::Applied);
    generation(
        &manager,
        "off",
        Payload::ReplaceFile {
            path: std::path::PathBuf::from("zones/example-test/zone.toml"),
            content: format!("enabled = false\n{ZONE_META}"),
        },
        300,
    );
    let row = manager.control.get(&id("u1")).unwrap();
    let again = manager
        .zones()
        .submit_update(first, UnixSeconds::new(400))
        .expect("its first answer");
    assert_eq!(again, UpdateDone::Repeated);
    assert_eq!(transactions(&dir).len(), 1, "no new transaction");
    assert_eq!(
        manager.control.get(&id("u1")).unwrap(),
        row,
        "the row as it was"
    );
    let refused = manager
        .zones()
        .submit_update(command("u2", add("other", 7)), UnixSeconds::new(500))
        .expect_err("a new update of a zone turned off");
    assert_eq!(refused.rcode(), Rcode::REFUSED, "{refused}");
}

/// An update of a zone turned off whose journal is missing under an anchor makes no journal
/// again and writes no row: the refusal comes before the remake. Review found the remake first.
#[test]
fn a_zone_turned_off_makes_no_journal_again() {
    let (dir, manager, _live) = serving();
    manager
        .zones()
        .submit_update(command("u1", add_host()), UnixSeconds::new(200))
        .unwrap();
    generation(
        &manager,
        "off",
        Payload::ReplaceFile {
            path: std::path::PathBuf::from("zones/example-test/zone.toml"),
            content: format!("enabled = false\n{ZONE_META}"),
        },
        300,
    );
    std::fs::remove_file(journal(&dir)).unwrap();
    let refused = manager
        .zones()
        .submit_update(command("u2", add("other", 7)), UnixSeconds::new(400))
        .expect_err("a zone turned off");
    assert_eq!(refused.rcode(), Rcode::REFUSED, "{refused}");
    assert!(!journal(&dir).exists(), "no journal was made again");
    assert!(
        manager.control.get(&id("u2")).unwrap().is_none(),
        "no row for it"
    );
}

/// An update appends one transaction, publishes the zone, makes no revision, and records its
/// place in the ledger.
#[cfg(debug_assertions)]
#[test]
fn an_update_is_journaled_published_and_makes_no_revision() {
    let (dir, manager, live) = serving();
    assert!(!holds_new(&live));
    let done = manager
        .zones()
        .submit_update(command("u1", add_host()), UnixSeconds::new(200))
        .unwrap();
    assert_eq!(done, UpdateDone::Applied);
    assert!(holds_new(&live), "the live pointer holds the new record");

    let zones = dir.path().join("state").join(crate::ZONES_DIR);
    let (_, reading) =
        Journal::open_reading(&zones, &zone::ZoneId::new("example-test").unwrap()).unwrap();
    assert_eq!(reading.transactions.len(), 1);
    let (transaction, _) = &reading.transactions[0];
    assert_eq!((transaction.kind, transaction.sequence), (Kind::Change, 1));
    assert_eq!(transaction.added.len(), 2, "the record, and the new SOA");
    assert_eq!(transaction.serial_after, transaction.serial_before.plus(1));

    assert_eq!(
        manager.generations.current().unwrap(),
        Some(Revision::new(1)),
        "no new generation"
    );
    assert_eq!(live.revision(), 1, "and no new revision");
    let row = manager.control.get(&id("u1")).unwrap().unwrap();
    assert_eq!((row.revision, row.state), (None, CommandState::Activated));
    let places = manager.control.places_of(&id("u1")).unwrap();
    assert_eq!(places.len(), 1);
    assert_eq!(places[0].sequence, 1);
    assert_eq!(
        manager.control.highest_sequence(places[0].journal).unwrap(),
        Some(1)
    );
    // The ledger names the zone of the command and of the journal it made, with the header
    // base, and records the journal in place.
    assert_eq!(
        manager.control.zones_of(&id("u1")).unwrap(),
        ["example-test"]
    );
    let row = manager.control.journal(places[0].journal).unwrap().unwrap();
    assert_eq!(
        (
            row.zone.as_deref(),
            row.base,
            row.base_checksum,
            row.in_place
        ),
        (Some("example-test"), 0, [0; 32], true)
    );
}

/// A refusal is recorded as failed, with its code for the client and its reason for the log,
/// and writes nothing. A prerequisite that fails is NXRRSET, and a zone this server does not
/// hold is NOTAUTH.
#[test]
fn a_refused_update_is_recorded_and_writes_nothing() {
    let (dir, manager, live) = serving();
    // The prerequisite "new.example.test has an A record" fails.
    let mut bytes = vec![0x12, 0x34, 0x28, 0x00, 0, 1, 0, 1, 0, 0, 0, 0];
    bytes.extend_from_slice(b"\x07example\x04test\x00\x00\x06\x00\x01");
    bytes.extend_from_slice(
        b"\x03new\x07example\x04test\x00\x00\x01\x00\xff\x00\x00\x00\x00\x00\x00",
    );
    let failing = Update::parse(&bytes).unwrap().into_owned();
    let error = manager
        .zones()
        .submit_update(command("u1", failing.clone()), UnixSeconds::new(200))
        .expect_err("the prerequisite fails");
    assert_eq!(error.rcode(), Rcode::NXRRSET, "{error}");
    let row = manager.control.get(&id("u1")).unwrap().unwrap();
    assert_eq!(row.state, CommandState::Failed);
    assert!(row.problem.is_some());
    // A retry of a refused command gets the same code back.
    let again = manager
        .zones()
        .submit_update(command("u1", failing), UnixSeconds::new(210))
        .expect_err("refused before");
    assert_eq!(again.rcode(), Rcode::NXRRSET, "{again}");
    // The same identifier with another update is another change, and is refused.
    let other = manager
        .zones()
        .submit_update(command("u1", add_host()), UnixSeconds::new(215))
        .expect_err("another change under one identifier");
    assert!(matches!(other, UpdateFailed::Failed { .. }), "{other}");

    let other = Command {
        payload: Payload::ZoneUpdate {
            zone: zone::ZoneId::new("nothing-here").unwrap(),
            update: add_host(),
            sender: zone::Sender::new(sender(), zone::Transport::Stream),
            transport: Transport::Tcp,
        },
        ..command("u2", add_host())
    };
    let error = manager
        .zones()
        .submit_update(other, UnixSeconds::new(220))
        .expect_err("no such zone");
    assert_eq!(error.rcode(), Rcode::NOTAUTH, "{error}");
    assert!(!holds_new(&live));
    let zones = dir.path().join("state").join(crate::ZONES_DIR);
    assert!(
        !zones.join("example-test").join(FILE).exists(),
        "no journal was made"
    );
}

/// Two changes in a row: the second appends after the first, from the serial it left.
#[cfg(debug_assertions)]
#[test]
fn two_updates_in_a_row_follow_each_other() {
    let (dir, manager, _live) = serving();
    manager
        .zones()
        .submit_update(command("u1", add("a", 1)), UnixSeconds::new(200))
        .unwrap();
    manager
        .zones()
        .submit_update(command("u2", add("b", 2)), UnixSeconds::new(210))
        .unwrap();
    assert_eq!(transactions(&dir), [(1, 1, 2), (2, 2, 3)]);
}

/// A reading that says nothing of the journal refuses the generation, whether the generation
/// changes the zone or not. The zone keeps serving as it was. The ledger cannot give the
/// highest sequences in two cases. In the others, the start cannot open the journal for its
/// appends, or cannot open the directory of the zone to sync it.
#[cfg(debug_assertions)]
#[test]
fn a_journal_that_cannot_be_read_refuses_the_generation() {
    // The marks of the journal across a hand edit of a dynamic zone.
    crate::command::hand_edit::uncheck_hand_edits();
    for case in ["ledger", "ledger, changed", "read-only", "directory"] {
        let (dir, manager, live) = serving();
        manager
            .zones()
            .submit_update(command("u1", add("a", 1)), UnixSeconds::new(200))
            .unwrap();
        if case == "read-only" {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = std::fs::Permissions::from_mode(0o444);
                std::fs::set_permissions(journal(&dir), mode).unwrap();
            }
            // A user that the mode does not stop, such as root, cannot run this case.
            let opens = std::fs::OpenOptions::new().write(true).open(journal(&dir));
            if opens.is_ok() {
                continue;
            }
        } else if case == "directory" {
            // The directory of the zone can be passed through and not read, so the start
            // cannot sync it.
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = std::fs::Permissions::from_mode(0o311);
                std::fs::set_permissions(journal(&dir).parent().unwrap(), mode).unwrap();
            }
            if std::fs::File::open(journal(&dir).parent().unwrap()).is_ok() {
                continue;
            }
        } else {
            manager
                .control
                .lock_for_tests()
                .execute_batch("DROP TABLE journal_highest")
                .unwrap();
        }
        let payload = match case {
            "ledger, changed" => {
                let records = format!("{ZONE_RECORDS}host IN A 192.0.2.80\n");
                crate::command::tests::replace("zones/example-test/records.zone", &records)
            }
            _ => note(),
        };
        let error = manager
            .submit(
                crate::command::tests::command("change", payload),
                UnixSeconds::new(300),
            )
            .expect_err("nothing says whether the journal replays");
        // Before the asserts, so a failed assert leaves a directory that can be removed.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::Permissions::from_mode(0o755);
            std::fs::set_permissions(journal(&dir).parent().unwrap(), mode).unwrap();
        }
        let error = error.to_string();
        assert!(error.contains("can be submitted again"), "{case}: {error}");
        if case == "directory" {
            let directory = journal(&dir).parent().unwrap().display().to_string();
            assert!(error.contains("open the directory"), "{case}: {error}");
            assert!(error.contains(&directory), "{case}: {error}");
        }
        assert!(serves(&live, "a") && stop_of(&live) == Some(None), "{case}");
    }
}

/// A refusal of `append` that comes before anything is written is settled: the row says
/// `failed`, and the zone is not stopped. A sequence past what the ledger records, and one
/// past what a number holds, are both refused that way, and neither panics.
#[cfg(debug_assertions)]
#[test]
fn a_refusal_of_the_journal_before_any_write_is_settled() {
    for base in [u64::try_from(i64::MAX).unwrap(), u64::MAX] {
        let (dir, manager, _live) = serving();
        let header = Header {
            zone: zone::ZoneId::new("example-test").unwrap(),
            id: new_id(),
            base,
            base_checksum: [0; 32],
            replacement: None,
        };
        Journal::create(&dir.path().join("state").join(crate::ZONES_DIR), &header).unwrap();
        for name in ["u1", "u2"] {
            let error = manager
                .zones()
                .submit_update(command(name, add("a", 1)), UnixSeconds::new(200))
                .expect_err("past the highest sequence");
            assert!(
                matches!(error, UpdateFailed::Failed { .. }),
                "{base}: {error}"
            );
            let row = manager.control.get(&id(name)).unwrap().unwrap();
            assert_eq!(row.state, CommandState::Failed, "{base}");
        }
        assert!(transactions(&dir).is_empty());
    }
}

/// A path that leaves the directory of a zone, such as `zones/<id>/..`, names no file of the
/// zone, so the check reads no journal for it, and the check of the files refuses the path.
#[test]
fn a_path_out_of_a_zone_reads_no_journal() {
    let (dir, manager, _live) = serving();
    update_n(&manager, 0, 200);
    drop(manager);
    // A fresh process, which reads a journal for each zone that a command edits.
    let manager = ConfigManager::open(&crate::command::tests::roots_of(&dir)).unwrap();
    let revision = manager.generations.current().unwrap();
    let files = manager.files_of(revision.unwrap()).unwrap();
    let reads = crate::command::JOURNAL_READS.with(std::cell::Cell::get);
    let escape = crate::command::tests::replace("zones/example-test/..", "x\n");
    manager
        .check_frozen(&escape, revision, &files, None)
        .unwrap();
    assert_eq!(
        crate::command::JOURNAL_READS.with(std::cell::Cell::get),
        reads
    );
    // The same check of a file of the zone reads its journal.
    let edit = crate::command::tests::replace("zones/example-test/records.zone", "x\n");
    manager.check_frozen(&edit, revision, &files, None).unwrap();
    assert_eq!(
        crate::command::JOURNAL_READS.with(std::cell::Cell::get),
        reads + 1
    );
    // The command is refused for its path.
    let error = manager
        .submit(
            crate::command::tests::command("escape", escape),
            UnixSeconds::new(300),
        )
        .expect_err("the path is refused");
    assert!(!error.to_string().contains("frozen"), "{error}");
}

/// A change that does not replay fails as `Failed`, with SERVFAIL, and every other reason of
/// `Zone::update` is refused with its own code. Each reads back from the ledger as the same
/// variant, so a retry gets the same answer.
#[test]
fn an_update_error_is_refused_or_failed_by_its_kind() {
    let name = dns_proto::Name::from_text("a.example.test").unwrap();
    let unreplayable = zone::UpdateError::Unreplayable {
        name: name.clone(),
        rtype: dns_proto::RecordType::A,
    };
    let failed = UpdateFailed::from_update(unreplayable);
    assert!(matches!(failed, UpdateFailed::Failed { .. }));
    assert!(matches!(
        UpdateFailed::from_problem(&failed.problem()),
        Some(UpdateFailed::Failed { .. })
    ));
    let refused = UpdateFailed::from_update(zone::UpdateError::NotZone { name });
    assert!(matches!(
        refused,
        UpdateFailed::Refused {
            rcode: Rcode::NOTZONE,
            ..
        }
    ));
    assert!(matches!(
        UpdateFailed::from_problem(&refused.problem()),
        Some(UpdateFailed::Refused {
            rcode: Rcode::NOTZONE,
            ..
        })
    ));
    // The refusal of a frozen zone is REFUSED, and reads back as itself, so a retry of the
    // same command carries the code 18 of a frozen zone too.
    let frozen = UpdateFailed::Frozen {
        reason: String::from("zone example-test is frozen"),
    };
    assert_eq!(frozen.rcode(), Rcode::REFUSED);
    assert!(matches!(
        UpdateFailed::from_problem(&frozen.problem()),
        Some(UpdateFailed::Frozen { .. })
    ));
}

/// An empty journal that no revision marks needs no first revision in the ledger: the zone
/// replays nothing, serves its files, and takes the next update on that journal.
#[cfg(debug_assertions)]
#[test]
fn an_empty_journal_needs_no_first_revision() {
    let (dir, manager, _live) = serving();
    drop(manager);
    let zones_dir = dir.path().join("state").join(crate::ZONES_DIR);
    let header = Header {
        zone: example_test(),
        id: new_id(),
        base: 0,
        base_checksum: [0; 32],
        replacement: None,
    };
    drop(Journal::create(&zones_dir, &header).unwrap());
    let (manager, _live, replayed) = restarted(&dir);
    assert!(replayed.stopped.is_empty(), "{:?}", replayed.stopped);
    assert!(replayed.replayed.is_empty());
    manager
        .zones()
        .submit_update(command("u1", add("a", 1)), UnixSeconds::new(300))
        .unwrap();
    let (_, reading) = Journal::open(&zones_dir, &example_test()).unwrap();
    assert_eq!(
        reading.header.id, header.id,
        "the update took the same journal"
    );
}

/// Whether a zone in the live snapshot holds a record at `name`.
fn holds_name(live: &Live, name: &str) -> bool {
    let name = dns_proto::Name::from_text(name).unwrap();
    live.load()
        .zones
        .iter()
        .any(|zone| zone.holds().any(|record| record.name == name))
}

/// The set that leaving one zone out keeps holds the zones that the passes kept before it.
/// `fourth.test` passes alone in the first pass, the two zones that need each other stall,
/// and `third.test` is left out.
#[test]
fn leaving_a_zone_out_keeps_the_zones_of_the_passes() {
    // The marks of the journal across a hand edit of a dynamic zone.
    crate::command::hand_edit::uncheck_hand_edits();
    let (dir, manager, _live) = serving();
    add_other(&manager);
    add_cut_zone(&manager, "third", 121);
    add_cut_zone(&manager, "fourth", 122);
    need_each_other(&manager);
    let k = update_in(
        b"\x06fourth\x04test\x00",
        &[0, 1, 0, 1, 0, 0, 1, 0x2c, 0, 4, 192, 0, 2, 99],
        b"\x01k",
    );
    manager
        .zones()
        .submit_update(command_in("fourth", "f1", k), UnixSeconds::new(210))
        .unwrap();
    forward_under_deleted_cuts(&manager, &["third"]);
    drop(manager);
    let (manager, live, replayed) = restarted(&dir);
    assert!(holds_name(&live, "k.fourth.test"), "{:?}", replayed.stopped);
    assert!(serves(&live, "mx"));
    let k2 = update_in(
        b"\x06fourth\x04test\x00",
        &[0, 1, 0, 1, 0, 0, 1, 0x2c, 0, 4, 192, 0, 2, 98],
        b"\x02k2",
    );
    manager
        .zones()
        .submit_update(command_in("fourth", "f2", k2), UnixSeconds::new(300))
        .unwrap();
    assert!(holds_name(&live, "k.fourth.test") && holds_name(&live, "k2.fourth.test"));
}

/// After a generation checked against its files alone, the zone served lacks the journal. So
/// an update that would change nothing there and a prerequisite that would fail there are
/// refused, not answered.
#[cfg(debug_assertions)]
#[test]
fn nothing_is_decided_against_a_zone_that_lacks_its_journal() {
    let (dir, manager, _live) = serving();
    manager
        .zones()
        .submit_update(command("u1", add("a", 1)), UnixSeconds::new(200))
        .unwrap();
    generation_of_files(&manager, "note", note(), 250);
    // Delete the A set at a.example.test: class ANY, type A, no data.
    let delete = update(&[0, 1, 0, 255, 0, 0, 0, 0, 0, 0], b"\x01a");
    // The prerequisite "a.example.test has an A set": class ANY, type A, no data.
    let mut bytes = vec![0x12, 0x34, 0x28, 0x00, 0, 1, 0, 1, 0, 0, 0, 0];
    bytes.extend_from_slice(b"\x07example\x04test\x00\x00\x06\x00\x01");
    bytes
        .extend_from_slice(b"\x01a\x07example\x04test\x00\x00\x01\x00\xff\x00\x00\x00\x00\x00\x00");
    let condition = Update::parse(&bytes).unwrap().into_owned();
    for (name, update) in [("delete", delete), ("condition", condition)] {
        let error = manager
            .zones()
            .submit_update(command(name, update), UnixSeconds::new(300))
            .expect_err("the zone lacks its journal");
        assert!(
            matches!(error, UpdateFailed::Failed { .. }),
            "{name}: {error}"
        );
        let row = manager.control.get(&id(name)).unwrap().unwrap();
        assert_eq!(row.state, CommandState::Failed, "{name}");
    }
    assert_eq!(transactions(&dir), [(1, 1, 2)]);
}

/// A zone listed as unmarked is refused even where its journal holds no transaction, because
/// the list says nothing binds the journal to the files until a task clears the entry.
#[cfg(debug_assertions)]
#[test]
fn a_listed_zone_is_refused_whatever_its_journal_holds() {
    let (dir, manager, _live) = serving();
    let header = Header {
        zone: zone::ZoneId::new("example-test").unwrap(),
        id: new_id(),
        base: 0,
        base_checksum: [0; 32],
        replacement: None,
    };
    Journal::create(&dir.path().join("state").join(crate::ZONES_DIR), &header).unwrap();
    generation(&manager, "note", note(), 150);
    generation(
        &manager,
        "back",
        Payload::Rollback {
            to: Revision::new(1),
        },
        160,
    );
    let running = manager.generations.current().unwrap().unwrap();
    let record = manager.recorded_generation(running).unwrap().unwrap();
    assert_eq!(record.unmarked, ["example-test"]);
    let error = manager
        .zones()
        .submit_update(command("u1", add("a", 1)), UnixSeconds::new(200))
        .expect_err("the zone is listed");
    assert!(matches!(error, UpdateFailed::Failed { .. }), "{error}");
    assert!(transactions(&dir).is_empty());
}

/// A running record that does not decode is a failure that wrote nothing, and the row says
/// `failed`.
#[cfg(debug_assertions)]
#[test]
fn a_record_that_does_not_decode_is_a_failure() {
    let (_dir, manager, _live) = serving();
    manager
        .control
        .stage_again_for_tests(&id("add-zone"), b"not a generation");
    let error = manager
        .zones()
        .submit_update(command("u1", add("a", 1)), UnixSeconds::new(200))
        .expect_err("the record does not decode");
    assert!(matches!(error, UpdateFailed::Failed { .. }), "{error}");
    let row = manager.control.get(&id("u1")).unwrap().unwrap();
    assert_eq!(row.state, CommandState::Failed);
}

/// Before the start publishes, an update is a failure of the server, not NOTAUTH.
#[test]
fn an_update_before_the_first_publish_is_a_failure() {
    let (_dir, manager) = crate::command::tests::manager();
    let manager = manager.with_live(Arc::new(Live::starting()));
    let error = manager
        .zones()
        .submit_update(command("u1", add("a", 1)), UnixSeconds::new(200))
        .expect_err("nothing is published");
    assert!(matches!(error, UpdateFailed::Failed { .. }), "{error}");
    let row = manager.control.get(&id("u1")).unwrap().unwrap();
    assert_eq!(row.state, CommandState::Failed);
}

/// `submit` refuses an update before it spends a revision, alone or in a batch.
#[test]
fn submit_refuses_an_update_and_records_nothing() {
    let (_dir, manager, _live) = serving();
    for (name, payload) in [
        ("alone", command("x", add("a", 1)).payload),
        (
            "batched",
            Payload::Batch(vec![command("x", add("a", 1)).payload]),
        ),
    ] {
        let error = manager
            .submit(
                crate::command::tests::command(name, payload),
                UnixSeconds::new(200),
            )
            .expect_err("an update is not a change of the configuration");
        assert!(
            matches!(error, crate::command::CommandError::Invalid(_)),
            "{error}"
        );
        assert!(manager.control.get(&id(name)).unwrap().is_none());
    }
    assert_eq!(
        manager.generations.current().unwrap(),
        Some(Revision::new(1))
    );
}

/// An update publishes through the zones hook, never the hook of a generation.
#[test]
fn an_update_runs_the_zones_hook_alone() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let (_dir, manager) = manager();
    let live = Arc::new(Live::starting());
    let commits = Arc::new(AtomicUsize::new(0));
    let zone_commits = Arc::new(AtomicUsize::new(0));
    let manager = {
        let commits = Arc::clone(&commits);
        let zone_commits = Arc::clone(&zone_commits);
        manager
            .with_live(Arc::clone(&live))
            .with_commit(Box::new(move |_: &settings::Snapshot| {
                commits.fetch_add(1, Ordering::SeqCst);
            }))
            .with_zones_commit(Box::new(move |_: &std::sync::Arc<zone::Zones>| {
                zone_commits.fetch_add(1, Ordering::SeqCst);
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
    assert_eq!(commits.load(Ordering::SeqCst), 1);
    manager
        .zones()
        .submit_update(command("u1", add("a", 1)), UnixSeconds::new(200))
        .unwrap();
    assert_eq!(commits.load(Ordering::SeqCst), 1, "the generation hook ran");
    assert_eq!(zone_commits.load(Ordering::SeqCst), 1);
}

/// The finish of what an earlier writer left runs before the policy skips the remake. A remake
/// of the command line stops after step 3, so `updates.jnl.new` holds the recorded remake and
/// the file of the zone is missing. An update from a sender that no rule names finishes it,
/// and is refused.
#[cfg(debug_assertions)]
#[test]
fn a_refused_update_still_finishes_what_an_earlier_writer_left() {
    let (dir, first) = marked();
    stopped(&dir)
        .control
        .lock_for_tests()
        .execute(
            "UPDATE journal_highest SET sequence = 9 WHERE journal = ?1",
            [first.as_slice()],
        )
        .unwrap();
    let decided = remake_lost(&dir, "remake-1", 3);
    assert!(matches!(decided, RemakeDecision::Remake(_)), "{decided:?}");
    let new = journal(&dir).with_file_name(format!("{FILE}.new"));
    assert!(new.exists() && !journal(&dir).exists());
    let (manager, _live, _replayed) = restarted(&dir);
    let refused = sent_by(command("s1", add("c", 3)), stranger(), Transport::Tcp);
    let error = manager
        .zones()
        .submit_update(refused, UnixSeconds::new(600))
        .expect_err("no rule names it");
    assert_eq!(error.rcode(), Rcode::REFUSED, "{error}");
    assert!(
        journal(&dir).exists() && !new.exists(),
        "the remake is finished"
    );
    let bytes = std::fs::read(journal(&dir)).unwrap();
    let (header, _) = Header::read(&bytes).unwrap();
    let row = manager.control.journal(header.id.octets()).unwrap();
    assert!(row.is_some_and(|row| row.remake && row.in_place));
}

/// An update is asked whether it is still wanted under the lock of the applier, before
/// anything is read or made for it. The journal of `example.test` is missing and not lost, so
/// the next update would make it again. Each ask holds that the lock is held then. An
/// update that nobody wants at the first ask leaves no journal made again, no row and no
/// transaction. The control: a wanted update makes the journal again and applies.
#[cfg(debug_assertions)]
#[test]
fn an_update_is_asked_under_the_lock_before_anything_is_made() {
    for wanted in [false, true] {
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
        let (manager, _live, _replayed) = restarted(&dir);
        let asked = || {
            assert!(manager.applier.held_for_tests(), "asked under the lock");
            wanted
        };
        let outcome = manager.zones().submit_update_while(
            command("u1", add("a", 1)),
            UnixSeconds::new(300),
            waits_while(&asked),
            &|| UnixSeconds::new(300),
        );
        if wanted {
            assert_eq!(outcome.unwrap(), UpdateDone::Applied);
            assert!(journal(&dir).exists(), "made again");
        } else {
            assert!(
                matches!(outcome, Err(UpdateFailed::Abandoned)),
                "{outcome:?}"
            );
            assert!(!journal(&dir).exists(), "no journal made again");
            assert!(manager.control.get(&id("u1")).unwrap().is_none());
        }
    }
}

/// The second point where an update is decided is just before its row. A `wanted` that says
/// yes once the lock is held and no before the row leaves no row and no journal.
#[test]
fn an_update_that_nobody_waits_for_before_its_row_writes_nothing() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let (dir, manager, _live) = serving();
    let asked = AtomicUsize::new(0);
    let wanted = || {
        assert!(manager.applier.held_for_tests(), "asked under the lock");
        asked.fetch_add(1, Ordering::SeqCst) == 0
    };
    let outcome = manager.zones().submit_update_while(
        command("u1", add("a", 1)),
        UnixSeconds::new(200),
        waits_while(&wanted),
        &|| UnixSeconds::new(200),
    );
    assert!(
        matches!(outcome, Err(UpdateFailed::Abandoned)),
        "{outcome:?}"
    );
    assert_eq!(asked.load(Ordering::SeqCst), 2);
    assert!(manager.control.get(&id("u1")).unwrap().is_none());
    assert!(!journal(&dir).exists());
}

/// An update that nobody waits for once it holds the lock of the applier writes nothing: no
/// row and no journal. The control: one that is still wanted applies.
#[test]
fn an_update_that_nobody_waits_for_under_the_lock_writes_nothing() {
    let (dir, manager, _live) = serving();
    let outcome = manager.zones().submit_update_while(
        command("u1", add("a", 1)),
        UnixSeconds::new(200),
        waits_while(&|| false),
        &|| UnixSeconds::new(200),
    );
    assert!(
        matches!(outcome, Err(UpdateFailed::Abandoned)),
        "{outcome:?}"
    );
    assert!(manager.control.get(&id("u1")).unwrap().is_none());
    assert!(!journal(&dir).exists());
    let outcome = manager.zones().submit_update_while(
        command("u2", add("a", 1)),
        UnixSeconds::new(210),
        waits_while(&|| true),
        &|| UnixSeconds::new(210),
    );
    assert_eq!(outcome.unwrap(), UpdateDone::Applied);
}

/// A record of the running generation that does not decode keeps the update undecided, and
/// the start then stops on that record.
#[cfg(debug_assertions)]
#[test]
fn a_record_that_does_not_decode_keeps_the_update_undecided() {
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
    manager
        .control
        .stage_again_for_tests(&id("add-zone"), b"not a generation");
    manager
        .control
        .set_state(
            &id("add-zone"),
            CommandState::Activated,
            None,
            UnixSeconds::new(160),
        )
        .unwrap();
    assert!(manager.recover(UnixSeconds::new(200)).is_err());
    assert_eq!(
        manager.control.get(&id("u2")).unwrap().unwrap().state,
        CommandState::Received
    );
}

/// How long step 3 of an update takes on a set of one million records, phase by phase, and
/// what a whole update costs beside it, for the benchmarks. Ignored, because
/// it builds ten zones of 100,000 records ([`Million`]):
/// `cargo test --release -p config --lib -- --ignored --nocapture measure_step_three`.
///
/// The update of `zone0` that changes it gives one host a new address, so the zone keeps its
/// size. The update that changes nothing adds a record that the zone holds. The phases of step 3
/// are timed one by one: `bound`, which decodes the record of the live revision and opens the
/// journal with its three syncs of directories and its read; `Zone::update`;
/// `Zones::with_zone`; and `cross_file::check`. The whole `submit_update` is timed for an
/// update that changes nothing, which ends at its decision, and for one that changes the zone,
/// which also appends, syncs, publishes and records. `bound` reads the whole journal, so
/// `bound` and the update that changes nothing are timed with the journal at one transaction
/// and again at `GROWN`, each checked before it runs.
///
/// Each timed part holds the step alone. Its input is built before the clock starts, and its
/// output is dropped after the clock stops. A whole call still drops what it builds or
/// replaces inside its time, as the server does: the zone that `Zone::update` built where
/// nothing changes, what `bound` gave, and the zones that a publish replaces. Every phase runs again and again on the files
/// that the one before read, so the page cache holds them: the numbers are warm.
#[cfg(debug_assertions)]
#[test]
#[ignore]
fn measure_step_three() {
    /// How many times each phase runs.
    const RUNS: usize = 20;
    /// The transactions in the journal for the second reading of `bound`.
    const GROWN: usize = 100;

    let started = std::time::Instant::now();
    let mut million = Million::new();
    let id0 = Million::id();

    // `bound` and the update that changes nothing, with the journal at `transactions`.
    let journal_phases = |million: &mut Million, transactions: usize| {
        million.journal_holds(transactions, transactions);
        let revision = million.live.revision();
        let bound: Vec<_> = (0..RUNS)
            .map(|_| {
                let (took, bound) = timed(|| million.manager.bound(&id0, revision.value()));
                drop(bound.expect("the bound of zone0"));
                took
            })
            .collect();
        report(&format!("bound, journal of {transactions}"), bound);
        let nothing: Vec<_> = (0..RUNS)
            .map(|run| {
                let name = format!("nothing-{transactions}-{run}");
                let command = Million::command(&name, Million::unchanged());
                let now = million.tick();
                let (took, done) = timed(|| {
                    million
                        .manager
                        .zones()
                        .submit_update(command, UnixSeconds::new(now))
                });
                assert_eq!(done.expect("an update"), UpdateDone::Unchanged);
                took
            })
            .collect();
        report(
            &format!("submit_update that changes nothing, journal of {transactions}"),
            nothing,
        );
    };
    journal_phases(&mut million, 1);

    // The phases of step 3 that read no journal, on the zone and the set served now.
    let published = million.live.snapshot();
    let before = published
        .zones
        .iter()
        .find(|zone| zone.origin() == Origin::Operator && zone.id() == &id0)
        .expect("zone0");
    assert_eq!(before.holds().count(), zone::MAX_RECORDS, "zone0");
    let at = SystemTime::UNIX_EPOCH + Duration::from_secs(1_791_979_200);
    let change = Million::moved(1, 1);
    let mut kept = None;
    let updates: Vec<_> = (0..RUNS)
        .map(|_| {
            let (took, applied) =
                timed(|| before.update(&change, zone::SerialScheme::default(), at));
            let applied = applied.expect("the update applies");
            // The first zone stays for the phases below, and every other one goes here.
            if kept.is_none() {
                kept = Some(applied);
            }
            took
        })
        .collect();
    report("Zone::update", updates);
    let after = kept.expect("an applied update").zone;
    assert_eq!(after.holds().count(), zone::MAX_RECORDS, "zone0 after");
    let zones = &published.zones;
    let mut kept = None;
    let sets: Vec<_> = (0..RUNS)
        .map(|_| {
            let zone = after.clone();
            let (took, with) = timed(move || zones.with_zone(zone));
            let with = with.expect("the set");
            if kept.is_none() {
                kept = Some(with);
            }
            took
        })
        .collect();
    report("Zones::with_zone", sets);
    let with = kept.expect("a set");
    let checks: Vec<_> = (0..RUNS)
        .map(|_| {
            let (took, checked) = timed(|| {
                settings::cross_file::check(
                    &million.manager.roots.config.path,
                    &published.blocking,
                    &published.clients,
                    Some(&published.node),
                    &published.server,
                    &with,
                    &published.stubs,
                )
            });
            checked.expect("the set passes");
            took
        })
        .collect();
    report("cross_file::check", checks);
    drop(with);
    drop(published);

    // Whole updates that change the zone, until the journal holds `GROWN` transactions.
    let changes: Vec<_> = (1..GROWN)
        .map(|step| million.apply(&format!("move-{step}"), Million::moved(step, step)))
        .collect();
    report("submit_update that changes the zone", changes);
    journal_phases(&mut million, GROWN);
    println!("the whole measurement took {:?}", started.elapsed());
}
