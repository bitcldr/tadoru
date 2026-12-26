//! The commands of `tadoru zone witness` with the server stopped: the open of a command and `list`.

use super::*;
use crate::command::witness::command::WitnessCommandStop;
use crate::command::witness::hooks::stop_next_witness_command_for_tests;
use crate::command::witness::{
    WitnessCommandDone, WitnessCommandError, WitnessListing, witness_list,
};
use dns_proto::Serial;
use tadoru_core::UnixSeconds;

/// A manager over `dir` with no witness, as the command line has it with the server stopped.
pub(super) fn stopped(dir: &tempfile::TempDir) -> ConfigManager {
    ConfigManager::open(&roots_of(dir)).unwrap()
}

/// Each name of the state root of `dir` that begins with the name of the state file, with its
/// octets. A reader that writes no page can leave an empty `-wal` and a `-shm` beside a file in
/// write-ahead logging, which hold no row, so those two are left out.
fn store_files(dir: &tempfile::TempDir) -> Vec<(String, Vec<u8>)> {
    let mut files: Vec<(String, Vec<u8>)> = std::fs::read_dir(state_root(dir))
        .unwrap()
        .map(|entry| entry.unwrap())
        .filter(|entry| {
            entry
                .file_name()
                .to_string_lossy()
                .starts_with("state.sqlite")
        })
        .map(|entry| {
            (
                entry.file_name().to_string_lossy().into_owned(),
                std::fs::read(entry.path()).unwrap_or_default(),
            )
        })
        .filter(|(name, octets)| {
            !(name.ends_with("-shm") || (name.ends_with("-wal") && octets.is_empty()))
        })
        .collect();
    files.sort();
    files
}

/// `list` over `dir`, as after a server that ran and stopped: the lock file of the state root
/// stands, and nobody holds it.
pub(super) fn listed(dir: &tempfile::TempDir) -> Result<WitnessListing, WitnessCommandError> {
    drop(state::owner::testing::take(&state_root(dir)).unwrap());
    witness_list(&roots_of(dir))
}

/// Whether the state file of `dir` holds the part `serials`, read with no write.
pub(super) fn store_stands(dir: &tempfile::TempDir) -> bool {
    let file = state_root(dir).join(state::STATE_FILE);
    let connection =
        rusqlite::Connection::open_with_flags(&file, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
            .unwrap();
    connection
        .query_row(
            "SELECT count(*) FROM schema_parts WHERE part = 'serials'",
            [],
            |row| row.get::<_, i64>(0),
        )
        .unwrap()
        > 0
}

/// With no mark, `list` says that no start made the witness, and no command makes the part. The
/// control: after a start, `list` reads the rows. Break: let a command open the store with no
/// mark, and the part appears.
#[test]
fn with_no_mark_no_command_makes_the_witness() {
    let (dir, manager, _live) = serving();
    drop(manager);
    assert!(matches!(listed(&dir).unwrap(), WitnessListing::NotMade));
    let error = stopped(&dir).open_for_command("reset", NOW).unwrap_err();
    assert!(
        matches!(error, WitnessCommandError::NotMade("reset")),
        "{error}"
    );
    assert!(!store_stands(&dir));
    assert_eq!(mark_of(&dir), None);

    let (manager, _live, _witness, replayed) = started(&dir, NOW, |_| {});
    replayed.unwrap();
    drop(manager);
    match listed(&dir).unwrap() {
        WitnessListing::Read { file, rows, .. } => {
            assert_eq!(file.history_lost, None);
            assert_eq!(rows.rows.len(), 1);
        }
        other => panic!("{other:?}"),
    }
}

/// The three states that `list` tells apart. A part with no mark is a first start that did not
/// finish: `list` and a command say so, and the command writes no mark. A part whose last rows sit
/// in the `-wal` of the state file reads with them, and `list` changes no byte of the file or of
/// its log. A command opens it as it stands, which is the control. A mark with no part `serials` is
/// a loss: `list` moves nothing, and a command refuses it and makes nothing, because only a start
/// makes the witness again. Breaks: open the part as a writer before the look, and the part
/// appears. Make the witness again in a command.
#[test]
fn list_and_a_command_tell_an_unfinished_start_a_log_and_a_loss_apart() {
    let (dir, manager, _live) = serving();
    drop(manager);
    drop(state::testing::witness(&state_root(&dir)).unwrap());
    assert!(matches!(
        listed(&dir).unwrap(),
        WitnessListing::FirstStartUnfinished
    ));
    let error = stopped(&dir).open_for_command("accept", NOW).unwrap_err();
    assert!(
        matches!(error, WitnessCommandError::FirstStartUnfinished),
        "{error}"
    );
    assert_eq!(mark_of(&dir), None);

    // A start marks it, and a write that a crash leaves in the log: the file, its `-wal` and its
    // `-shm` are copied while the connection holds them, and put back after it closes.
    let (manager, _live, _witness, replayed) = started(&dir, NOW, |_| {});
    replayed.unwrap();
    drop(manager);
    let store = state::testing::witness(&state_root(&dir)).unwrap();
    let mut held = row(&store.read_all().unwrap(), "example.test")
        .unwrap()
        .clone();
    held.serial = Serial::new(9);
    store.write_row_as_is(&held).unwrap();
    let names = ["state.sqlite", "state.sqlite-wal", "state.sqlite-shm"];
    let crashed: Vec<Vec<u8>> = names
        .iter()
        .map(|name| std::fs::read(state_root(&dir).join(name)).unwrap())
        .collect();
    drop(store);
    for (name, bytes) in names.iter().zip(&crashed) {
        std::fs::write(state_root(&dir).join(name), bytes).unwrap();
    }
    assert!(!crashed[1].is_empty());
    let file_and_log = |dir: &tempfile::TempDir| -> Vec<(String, Vec<u8>)> {
        store_files(dir)
            .into_iter()
            .filter(|(name, _)| !name.ends_with("-shm"))
            .collect()
    };
    let before = file_and_log(&dir);
    match listed(&dir).unwrap() {
        WitnessListing::Read { rows, .. } => {
            assert_eq!(
                row(&rows, "example.test").map(|row| row.serial),
                Some(Serial::new(9))
            );
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(file_and_log(&dir), before);
    let opened = stopped(&dir).open_for_command("accept", NOW).unwrap();
    assert_eq!(opened.found, WitnessFound::Marked);
    drop(opened);

    state::testing::witness_dropped(&state_root(&dir)).unwrap();
    assert!(matches!(listed(&dir).unwrap(), WitnessListing::Lost { .. }));
    assert!(!store_stands(&dir));
    let error = stopped(&dir).open_for_command("accept", NOW).unwrap_err();
    assert!(matches!(error, WitnessCommandError::Lost(_)), "{error}");
    assert!(
        error.to_string().contains("Start the server once"),
        "{error}"
    );
    assert!(!store_stands(&dir), "the command made nothing");
}

/// A command, the list and the preflight of a restore leave a state file with no part `serials`
/// as it was, beside the mark and without it: the file keeps every byte, and `schema_parts` names
/// no `serials`. Break: open the part where the look says `Absent`, and the part appears.
#[test]
fn a_state_file_with_no_part_stays_as_it_was() {
    for marked in [true, false] {
        let (dir, manager, _live) = serving();
        drop(manager);
        let (manager, _live, _witness, replayed) = started(&dir, NOW, |_| {});
        replayed.unwrap();
        drop(manager);
        let file = state_root(&dir).join(state::STATE_FILE);
        {
            let hand = rusqlite::Connection::open(&file).unwrap();
            let mut statements = String::from("BEGIN;");
            for table in [
                "store",
                "witness",
                "applied",
                "quarantine",
                "uncovered",
                "rekey_pending",
                "signing_targets",
                "signing_decisions",
                "signing_waits",
                "signing_servers",
                "signing_parent",
                "signing_holds",
                "served_signed",
            ] {
                statements.push_str(&format!("DROP TABLE IF EXISTS \"{table}\";"));
            }
            statements.push_str("DELETE FROM schema_parts WHERE part = 'serials'; COMMIT;");
            hand.execute_batch(&statements).unwrap();
        }
        if !marked {
            rusqlite::Connection::open(state_root(&dir).join(state::STATE_FILE))
                .unwrap()
                .execute("DELETE FROM witness_since", [])
                .unwrap();
        }
        let before = std::fs::read(&file).unwrap();
        let listing = listed(&dir).unwrap();
        match marked {
            true => assert!(
                matches!(listing, WitnessListing::Lost { .. }),
                "{listing:?}"
            ),
            false => assert!(matches!(listing, WitnessListing::NotMade), "{listing:?}"),
        }
        let error = stopped(&dir).open_for_command("reset", NOW).unwrap_err();
        match marked {
            true => assert!(matches!(error, WitnessCommandError::Lost(_)), "{error}"),
            false => assert!(
                matches!(error, WitnessCommandError::NotMade("reset")),
                "{error}"
            ),
        }
        let here = state::SerialWitness::read_at_restore(
            &state_root(&dir),
            &ControlStore::open(&state_root(&dir)).unwrap(),
        )
        .unwrap();
        assert_eq!(
            matches!(here, state::WitnessHere::Lost { .. }),
            marked,
            "{here:?}"
        );
        assert_eq!(std::fs::read(&file).unwrap(), before, "marked {marked}");
        let parts: i64 = rusqlite::Connection::open(&file)
            .unwrap()
            .query_row(
                "SELECT COUNT(*) FROM schema_parts WHERE part = 'serials'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(parts, 0, "marked {marked}");
    }
}

/// `list` names a store of an older build as one that the next open brings to this build, and
/// never as lost. The control: the same store at its version reads. Break: read an older schema
/// as damage.
#[test]
fn list_reads_an_older_store_as_one_to_upgrade() {
    let (dir, manager, _live) = serving();
    drop(manager);
    let (manager, _live, _witness, replayed) = started(&dir, NOW, |_| {});
    replayed.unwrap();
    drop(manager);
    assert!(matches!(listed(&dir).unwrap(), WitnessListing::Read { .. }));
    rusqlite::Connection::open(state_root(&dir).join("state.sqlite"))
        .unwrap()
        .execute(
            "UPDATE schema_parts SET version = version - 1 WHERE part = 'serials'",
            [],
        )
        .unwrap();
    let listed = listed(&dir).unwrap();
    assert!(matches!(listed, WitnessListing::Older { .. }), "{listed:?}");
}

/// The open of a command settles the audit row that the last run left at `received` before it
/// writes: `failed` where the store holds no entry of it, `applied` where it does. The control:
/// with no audit row, nothing settles. Break: skip the settle, and the next step 1 is refused
/// for the row that waits.
#[test]
fn the_open_of_a_command_settles_what_the_last_run_left() {
    for (landed, expected) in [(false, AuditState::Failed), (true, AuditState::Applied)] {
        let (dir, manager, _live) = serving();
        drop(manager);
        let (manager, _live, _witness, replayed) = started(&dir, NOW, |_| {});
        replayed.unwrap();
        drop(manager);
        let opened = stopped(&dir).open_for_command("raise", NOW).unwrap();
        assert_eq!(opened.settled, []);
        drop(opened);
        {
            let control = ControlStore::open(&state_root(&dir)).unwrap();
            raised_by_hand(&dir, &control, [7; 16], 50, NOW, landed);
        }
        let opened = stopped(&dir).open_for_command("raise", NOW + 1).unwrap();
        assert_eq!(
            opened
                .settled
                .iter()
                .map(|settled| (settled.command, settled.state))
                .collect::<Vec<_>>(),
            [([7; 16], expected)]
        );
    }
}

/// A row past the bound reads apart from the good rows in `list`, so its apex is named for a reset.
/// The control: the good row of another apex reads as a row.
#[test]
fn list_gives_a_row_past_the_bound_apart() {
    let (dir, manager, _live) = serving();
    add_zone(&manager, "other", 7, 110);
    drop(manager);
    let (manager, _live, _witness, replayed) = started(&dir, NOW, |_| {});
    replayed.unwrap();
    drop(manager);
    {
        let store = state::testing::witness(&state_root(&dir)).unwrap();
        let mut held = row(&store.read_all().unwrap(), "example.test")
            .unwrap()
            .clone();
        held.serial = held.first.plus(1 << 31);
        store.write_row_as_is(&held).unwrap();
    }
    match listed(&dir).unwrap() {
        WitnessListing::Read { rows, .. } => {
            assert_eq!(
                rows.past_bound
                    .iter()
                    .map(|row| row.apex.clone())
                    .collect::<Vec<_>>(),
                [wire("example.test")]
            );
            assert!(row(&rows, "other.test").is_some());
        }
        other => panic!("{other:?}"),
    }
}

/// Step 1 of an audited `raise` of `example.test` to W `serial`, with the id `command`, at `at`,
/// and step 2 too where `landed`: what a run that stopped before its settle leaves.
pub(super) fn raised_by_hand(
    dir: &tempfile::TempDir,
    control: &ControlStore,
    command: [u8; 16],
    serial: u32,
    at: i64,
    landed: bool,
) {
    let store = state::testing::witness(&state_root(dir)).unwrap();
    let old = row(&store.read_all().unwrap(), "example.test")
        .unwrap()
        .clone();
    let writes = [state::WitnessWrite::Raise {
        row: WitnessRow {
            serial: Serial::new(serial),
            digest: None,
            ..old
        },
        head: state::FreezeHead::NotFrozen,
        stated_expire: None,
        stated_old: None,
    }];
    let intent = store
        .intent_of(WitnessCommandKind::Raise, &writes, UnixSeconds::new(at))
        .unwrap();
    let audit = control
        .record_witness_command(
            command,
            &intent,
            "uid:0",
            &store.file().unwrap(),
            UnixSeconds::new(at),
        )
        .unwrap();
    if landed {
        store
            .record_command(&audit.applied_command(), &writes, UnixSeconds::new(at))
            .unwrap();
    }
}

/// A finished witness whose mark is gone and whose part does not read is refused by a command with
/// no mark: the store may hold a whole history whose mark alone was lost. `list` names it as a loss
/// that a start reads first, and the command leaves every name and octet of the state file and no
/// mark. With the mark, the command refuses it too, and says that a start makes it again. A root
/// whose state file is gone takes no command, because the open of the manager refuses it first.
/// Break: remake the part in a command, and the files change.
#[test]
fn a_command_with_no_mark_refuses_a_damaged_store_and_changes_nothing() {
    for marked in [true, false] {
        let (dir, manager, _live) = serving();
        drop(manager);
        let (manager, _live, _witness, replayed) = started(&dir, NOW, |_| {});
        replayed.unwrap();
        drop(manager);
        if !marked {
            ControlStore::open(&state_root(&dir))
                .unwrap()
                .lock_for_tests()
                .execute("DELETE FROM witness_since", [])
                .unwrap();
        }
        let file = state_root(&dir).join("state.sqlite");
        rusqlite::Connection::open(&file)
            .unwrap()
            .execute_batch("DELETE FROM store")
            .unwrap();
        let before = store_files(&dir);
        let listed = listed(&dir).unwrap();
        match marked {
            true => assert!(matches!(listed, WitnessListing::Lost { .. }), "{listed:?}"),
            false => assert!(
                matches!(listed, WitnessListing::UnmarkedLoss { .. }),
                "{listed:?}"
            ),
        }
        let opened = stopped(&dir).open_for_command("reset", NOW + 10);
        match marked {
            true => {
                let error = opened.unwrap_err();
                assert!(matches!(error, WitnessCommandError::Lost(_)), "{error}");
                assert!(error.to_string().contains("Start the server once"));
                assert_eq!(store_files(&dir), before);
            }
            false => {
                let error = opened.unwrap_err();
                assert!(matches!(error, WitnessCommandError::Unmarked), "{error}");
                assert!(error.to_string().contains("Start the server first"));
                assert_eq!(store_files(&dir), before);
                assert_eq!(mark_of(&dir), None);
            }
        }
    }
}

/// `list` takes the lock of the state root, so it never reads a file that a server changes under
/// it: with the lock held it refuses and names the stop of the server. The control: with the server
/// stopped it reads. A part with no mark is a first start that did not finish.
/// Break: read with no lock, and the first case lists the rows.
#[test]
fn list_refuses_while_a_server_holds_the_state_root() {
    let (dir, manager, _live) = serving();
    drop(manager);
    let (manager, _live, _witness, replayed) = started(&dir, NOW, |_| {});
    replayed.unwrap();
    drop(manager);
    let held = state::owner::testing::take(&state_root(&dir)).unwrap();
    let refused = witness_list(&roots_of(&dir)).unwrap_err();
    assert!(matches!(refused, WitnessCommandError::Held(_)), "{refused}");
    assert!(refused.to_string().contains("Stop the server"), "{refused}");
    drop(held);
    assert!(matches!(listed(&dir).unwrap(), WitnessListing::Read { .. }));

    ControlStore::open(&state_root(&dir))
        .unwrap()
        .lock_for_tests()
        .execute("DELETE FROM witness_since", [])
        .unwrap();
    assert!(matches!(
        listed(&dir).unwrap(),
        WitnessListing::FirstStartUnfinished
    ));
}

/// `list` refuses a state root with no lock file: no server ran on it yet, or one is starting now,
/// and either can change the store under the read. The control: the same state root with its lock
/// file, which reads. Break: read where the lock file is missing.
#[test]
fn list_refuses_a_state_root_with_no_lock_file() {
    let (dir, manager, _live) = serving();
    drop(manager);
    let (manager, _live, _witness, replayed) = started(&dir, NOW, |_| {});
    replayed.unwrap();
    drop(manager);
    let _ = std::fs::remove_file(state_root(&dir).join(state::owner::FILE));
    let refused = witness_list(&roots_of(&dir)).unwrap_err();
    assert!(matches!(refused, WitnessCommandError::NoLock), "{refused}");
    assert!(
        refused.to_string().contains("Start the server once"),
        "{refused}"
    );
    assert!(matches!(listed(&dir).unwrap(), WitnessListing::Read { .. }));
}

/// `list` holds the lock of the state root to its last read: at the point after the last read of
/// the stores and of the running revision, a second owner cannot take the state root, and the take
/// after `list` can. The control: the take after the listing works, so the lock was the listing's.
/// Break: drop the lock of `witness_list` before its reads, and the take at the point works.
#[test]
fn list_holds_the_lock_of_the_state_root_to_its_last_read() {
    let (dir, manager, _live) = serving();
    drop(manager);
    let (manager, _live, _witness, replayed) = started(&dir, NOW, |_| {});
    replayed.unwrap();
    drop(manager);
    let taken = std::rc::Rc::new(std::cell::RefCell::new(None));
    let seen = std::rc::Rc::clone(&taken);
    crate::command::witness::hooks::at_last_read_of_the_listing(move |state_root| {
        *seen.borrow_mut() = Some(state::Owner::take_existing(state_root).map(drop));
    });
    assert!(matches!(listed(&dir).unwrap(), WitnessListing::Read { .. }));
    let at_last_read = taken.borrow_mut().take().expect("the point ran");
    assert!(
        matches!(at_last_read, Err(state::StoreError::Owned { .. })),
        "{at_last_read:?}"
    );
    drop(state::owner::testing::take_existing(&state_root(&dir)).unwrap());
}

/// A store whose row of `example.test` lies past the bound, after a first start: the zone stops
/// with `witness-bound` at the next start.
fn past_the_bound() -> tempfile::TempDir {
    let (dir, manager, _live) = serving();
    drop(manager);
    let (manager, _live, _witness, replayed) = started(&dir, NOW, |_| {});
    replayed.unwrap();
    drop(manager);
    let store = state::testing::witness(&state_root(&dir)).unwrap();
    let mut held = row(&store.read_all().unwrap(), "example.test")
        .unwrap()
        .clone();
    held.serial = held.first.plus(1 << 31);
    store.write_row_as_is(&held).unwrap();
    dir
}

/// `reset` lifts `witness-bound`: the next start serves the zone, with F at W, and IXFR sends the
/// whole zone until the deadline that the command names. The control: with no reset, the next
/// start stops the zone again. Break: give the apex `Forget` where a zone serves it, and the zone
/// starts a new history at its own serial instead.
#[test]
fn a_reset_lifts_witness_bound() {
    for reset in [false, true] {
        let dir = past_the_bound();
        if reset {
            let done = stopped(&dir)
                .witness()
                .reset_witness("example.test", "uid:1000", UnixSeconds::new(NOW + 10))
                .unwrap();
            assert_eq!(done.rows.len(), 1);
            let after = done.rows[0].new.unwrap();
            assert_eq!(after.first, after.serial);
            assert_eq!(
                done.quarantine
                    .iter()
                    .map(|row| row.until.value())
                    .collect::<Vec<_>>(),
                [NOW + 10 + 604_800]
            );
        }
        let (manager, live, _witness, replayed) = started(&dir, NOW + 20, |_| {});
        replayed.unwrap();
        // The zone serves 1, exactly 2^31 from the row, so it moves past the row first.
        manager
            .witness()
            .run_serial_moves(UnixSeconds::new(NOW + 20));
        let stop = stop_in(&live, "example-test").unwrap();
        match reset {
            true => assert_eq!(stop, None),
            false => assert!(stop.unwrap().starts_with(STOP_BOUND)),
        }
        drop(manager);
    }
}

/// `reset` of an apex that no zone serves deletes its row, and keeps its quarantine row, so a zone
/// made there later still waits for the deadline. An apex whose zone is turned off keeps its row,
/// with F at W, so the zone cannot start over behind what it served once it is turned on. Break:
/// count only a zone turned on as a zone at the apex, and the row of `off.test` goes.
#[test]
fn a_reset_forgets_an_apex_with_no_zone_and_keeps_one_turned_off() {
    let (dir, manager, _live) = serving();
    let off = |name: &str, content: String| Payload::CreateFile {
        path: std::path::PathBuf::from(format!("zones/off-test/{name}")),
        content,
    };
    generation(
        &manager,
        "off",
        Payload::Batch(vec![
            off(
                "zone.toml",
                String::from("name = \"off.test\"\nkind = \"primary\"\nenabled = false\n"),
            ),
            off(
                "records.zone",
                ZONE_RECORDS.replace("example.test", "off.test"),
            ),
        ]),
        111,
    );
    drop(manager);
    let (manager, _live, _witness, replayed) = started(&dir, NOW, |_| {});
    replayed.unwrap();
    drop(manager);
    {
        let store = state::testing::witness(&state_root(&dir)).unwrap();
        let template = row(&store.read_all().unwrap(), "example.test")
            .unwrap()
            .clone();
        for name in ["gone.test", "off.test"] {
            store
                .record(&[state::WitnessWrite::Serve(WitnessRow {
                    apex: wire(name),
                    first: Serial::new(40),
                    serial: Serial::new(40),
                    ..template.clone()
                })])
                .unwrap();
        }
        // The zone turned off served 45 since, so its reset has a first serial to move.
        store
            .record(&[state::WitnessWrite::Serve(WitnessRow {
                apex: wire("off.test"),
                first: Serial::new(40),
                serial: Serial::new(45),
                ..template
            })])
            .unwrap();
    }
    let manager = stopped(&dir);
    let gone = manager
        .witness()
        .reset_witness("gone.test", "uid:1000", UnixSeconds::new(NOW + 10))
        .unwrap();
    assert_eq!(gone.rows[0].new, None);
    let kept = manager
        .witness()
        .reset_witness("off.test.", "uid:1000", UnixSeconds::new(NOW + 10))
        .unwrap();
    assert_eq!(
        kept.rows[0].new.map(|row| (row.first, row.serial)),
        Some((Serial::new(45), Serial::new(45)))
    );
    let rows = rows_of(&dir);
    assert!(row(&rows, "gone.test").is_none());
    assert!(row(&rows, "off.test").is_some());
    // `list` gives the quarantine row of the apex with no witness row, beside the good row, once
    // the command is gone, as the command line runs one at a time.
    drop(manager);
    match listed(&dir).unwrap() {
        WitnessListing::Read { rows, .. } => {
            assert!(row(&rows, "gone.test").is_none());
            assert!(row(&rows, "off.test").is_some());
            assert!(
                rows.quarantine
                    .iter()
                    .any(|row| row.apex == wire("gone.test"))
            );
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(
        rows.quarantine
            .iter()
            .filter(|row| row.apex == wire("gone.test"))
            .count(),
        1
    );
}

/// A failed step 2 writes the witness rows and the quarantine rows together, or neither: a write
/// that fails before its commit changes no row and settles `failed`, and one that commits and then
/// fails holds both and settles `applied`. The control: with no fault, both land and settle
/// `applied`. Break: write the quarantine row in a transaction of its own after the rows.
#[test]
fn a_failed_step_2_leaves_the_rows_and_the_quarantine_together() {
    for stop in [
        None,
        Some(WitnessCommandStop::StepTwoFails),
        Some(WitnessCommandStop::StepTwoFailsAfterCommit),
    ] {
        let dir = past_the_bound();
        let before = rows_of(&dir);
        if let Some(stop) = stop {
            stop_next_witness_command_for_tests(stop);
        }
        let done = stopped(&dir).witness().reset_witness(
            "example.test",
            "uid:1000",
            UnixSeconds::new(NOW + 10),
        );
        let rows = rows_of(&dir);
        let reset = rows.past_bound.is_empty();
        let quarantined = !rows.quarantine.is_empty();
        assert_eq!(reset, quarantined, "{stop:?}");
        match stop {
            None => assert!(done.is_ok() && reset),
            Some(WitnessCommandStop::StepTwoFails) => {
                assert!(matches!(
                    done,
                    Err(WitnessCommandError::StepTwo {
                        settled: Some(AuditState::Failed),
                        ..
                    })
                ));
                assert_eq!(rows, before);
            }
            Some(_) => {
                assert!(matches!(
                    done,
                    Err(WitnessCommandError::StepTwo {
                        settled: Some(AuditState::Applied),
                        ..
                    })
                ));
                assert!(reset);
            }
        }
    }
}

/// The crash after the open of a command and before its step 1, with a healthy part, leaves its
/// lineage, no mark of a lost history, and rows as they were, and the ledger holds no audit row.
/// Where the witness is lost, the command refuses and makes nothing, and the next start makes the
/// part with the mark of a lost history and stops each zone with no row. Break: make the part again
/// in the command.
#[test]
fn a_crash_before_step_1_after_a_remake_leaves_the_mark_of_a_lost_history() {
    for lost in [false, true] {
        let dir = past_the_bound();
        let (lineage, rows) = {
            let store = state::testing::witness(&state_root(&dir)).unwrap();
            (store.file().unwrap().lineage, store.read_all().unwrap())
        };
        if lost {
            state::testing::witness_dropped(&state_root(&dir)).unwrap();
            let refused = stopped(&dir).witness().reset_witness(
                "example.test",
                "uid:1000",
                UnixSeconds::new(NOW + 10),
            );
            assert!(
                matches!(refused, Err(WitnessCommandError::Lost(_))),
                "{refused:?}"
            );
            assert!(!store_stands(&dir), "no command makes it");
        } else {
            stop_next_witness_command_for_tests(WitnessCommandStop::BeforeStepOne);
            let stopped_here = stopped(&dir).witness().reset_witness(
                "example.test",
                "uid:1000",
                UnixSeconds::new(NOW + 10),
            );
            assert!(stopped_here.is_err());
        }
        let control = ControlStore::open(&state_root(&dir)).unwrap();
        assert_eq!(control.received_witness_commands().unwrap(), []);
        drop(control);
        if !lost {
            let store = state::testing::witness(&state_root(&dir)).unwrap();
            let file = store.file().unwrap();
            assert_eq!((file.history_lost, file.lineage), (None, lineage));
            assert_eq!(store.read_all().unwrap(), rows);
        }
        let (manager, live, witness, replayed) = started(&dir, NOW + 20, |_| {});
        replayed.unwrap();
        assert_eq!(witness.history_lost, lost);
        let stop = stop_in(&live, "example-test").unwrap().unwrap();
        let expected = match lost {
            true => STOP_HISTORY_LOST,
            false => STOP_BOUND,
        };
        assert!(stop.starts_with(expected), "{stop}");
        drop(manager);
    }
}

/// A reset waits for a command that the next start decides. A generation made with the server
/// stopped stages the zone `gone-test` at serial 1 and crashes before its flip, while the witness
/// holds 100 for its apex. The reset is refused and the row stays, so the start that finishes the
/// generation moves the zone past 100 and never serves behind it. The control: with no command
/// left, the reset of an apex with no zone deletes its row. Break: leave out the guard, and the
/// reset deletes the row, and the start serves serial 1.
#[test]
fn a_reset_waits_for_a_command_that_the_next_start_decides() {
    for pending in [false, true] {
        let (dir, manager, _live) = super::generation::running(1);
        super::generation::seat_row(&manager, "gone.test", 100);
        drop(manager);
        if pending {
            super::generation::crashed_at(
                stopped(&dir),
                crate::command::CrashBefore::Flip,
                "gone",
                super::generation::zone_files("gone-test", "gone.test", 1, 9),
            );
        }
        let reset = stopped(&dir).witness().reset_witness(
            "gone.test",
            "uid:1000",
            UnixSeconds::new(NOW + 20),
        );
        match pending {
            false => {
                assert_eq!(reset.unwrap().rows[0].new, None);
                assert!(row(&rows_of(&dir), "gone.test").is_none());
                continue;
            }
            true => {
                let words = refusal(reset);
                assert!(words.contains("which the next start decides"), "{words}");
                assert_eq!(
                    row(&rows_of(&dir), "gone.test").map(|row| row.serial),
                    Some(Serial::new(100))
                );
            }
        }
        let (manager, live, _moved) = super::start::a_start(&dir, NOW + 30);
        let serial = served(&live, "gone-test").0;
        assert!(
            Serial::new(serial).is_ahead_of(Serial::new(100)),
            "{serial}"
        );
        drop(manager);
    }
}

/// The rows of a command that landed stay its answer where the read of its quarantine rows fails
/// after step 3: the command is done, its audit row is applied, its quarantine is empty, and the
/// failed read is in the answer, with the rows that it wrote. The control: with no fault, the
/// quarantine row is in the answer. Break: return the failed read as an error, and the first case
/// is no answer.
#[test]
fn a_read_that_fails_after_step_3_leaves_the_command_done() {
    for fails in [false, true] {
        let dir = past_the_bound();
        if fails {
            stop_next_witness_command_for_tests(WitnessCommandStop::ReadFailsAfterStepThree);
        }
        let done = stopped(&dir)
            .witness()
            .reset_witness("example.test", "uid:1000", UnixSeconds::new(NOW + 10))
            .unwrap();
        assert_eq!(done.unread.is_some(), fails);
        assert_eq!(done.quarantine.is_empty(), fails);
        // The rows that the command wrote come back either way: the row past the bound with F moved
        // to W, as the audit row names it.
        assert_eq!(done.rows.len(), 1);
        assert_eq!(done.rows[0].apex, wire("example.test"));
        let (old, new) = (done.rows[0].old.unwrap(), done.rows[0].new.unwrap());
        assert_eq!((new.first, new.serial), (old.serial, old.serial));
        assert_ne!(old.first, new.first);
        let audit = ControlStore::open(&state_root(&dir))
            .unwrap()
            .witness_command(done.command.unwrap())
            .unwrap()
            .unwrap();
        assert_eq!(audit.state, AuditState::Applied);
        assert!(rows_of(&dir).past_bound.is_empty());
    }
}

/// The words of a refusal of `done`.
fn refusal(done: Result<WitnessCommandDone, WitnessCommandError>) -> String {
    match done {
        Err(WitnessCommandError::Refused(words)) => words,
        other => panic!("{other:?}"),
    }
}

/// From F at 0, a `raise` to 2^31 - 1 is refused, because no serial would be left after it, and a
/// `raise` to 2^31 - 2 is taken and keeps F. The next start moves the zone to 2^31 - 1 and serves
/// it. Break: hold the room to W alone, and the first raise is taken.
#[test]
fn a_raise_keeps_room_for_one_more_serial() {
    let (dir, manager, _live) = serving();
    add_zone(&manager, "other", 0, 110);
    drop(manager);
    let (manager, _live, _witness, replayed) = started(&dir, NOW, |_| {});
    replayed.unwrap();
    drop(manager);
    let words = refusal(stopped(&dir).witness().raise_witness(
        "other.test",
        Serial::new((1 << 31) - 1),
        None,
        None,
        "uid:1000",
        UnixSeconds::new(NOW + 10),
    ));
    assert!(words.contains("is 2147483646"), "{words}");
    stopped(&dir)
        .witness()
        .raise_witness(
            "other.test",
            Serial::new((1 << 31) - 2),
            None,
            None,
            "uid:1000",
            UnixSeconds::new(NOW + 10),
        )
        .unwrap();
    let raised = row(&rows_of(&dir), "other.test").unwrap().clone();
    assert_eq!(
        (raised.first, raised.serial),
        (Serial::new(0), Serial::new((1 << 31) - 2))
    );
    let (manager, live, _witness, replayed) = started(&dir, NOW + 20, |_| {});
    replayed.unwrap();
    manager
        .witness()
        .run_serial_moves(UnixSeconds::new(NOW + 20));
    assert_eq!(stop_in(&live, "other-test"), Some(None));
    assert_eq!(served(&live, "other-test").0, (1 << 31) - 1);
}

/// A `raise` of an apex with no row starts its history at the serial, F and W both. One of an apex
/// that no zone serves needs `--max-expire`, and its quarantine row counts the stated value. The
/// control: an apex with a zone takes the EXPIRE of its SOA by default. Break: default to the
/// largest EXPIRE where no zone serves the apex, and the first raise is taken.
#[test]
fn a_raise_of_an_apex_with_no_zone_needs_its_expire() {
    let (dir, manager, _live) = serving();
    drop(manager);
    let (manager, _live, _witness, replayed) = started(&dir, NOW, |_| {});
    replayed.unwrap();
    drop(manager);
    let words = refusal(stopped(&dir).witness().raise_witness(
        "new.test",
        Serial::new(70),
        None,
        None,
        "uid:1000",
        UnixSeconds::new(NOW),
    ));
    assert!(words.contains("--max-expire"), "{words}");
    let done = stopped(&dir)
        .witness()
        .raise_witness(
            "new.test",
            Serial::new(70),
            Some(100),
            None,
            "uid:1000",
            UnixSeconds::new(NOW),
        )
        .unwrap();
    assert_eq!(done.rows[0].stated, Some(100));
    assert_eq!(
        done.quarantine
            .iter()
            .map(|row| row.until.value())
            .collect::<Vec<_>>(),
        [NOW + 100]
    );
    let new = row(&rows_of(&dir), "new.test").unwrap().clone();
    assert_eq!(
        (new.first, new.serial, new.digest),
        (Serial::new(70), Serial::new(70), None)
    );
    let done = stopped(&dir)
        .witness()
        .raise_witness(
            "example.test",
            Serial::new(9),
            None,
            None,
            "uid:1000",
            UnixSeconds::new(NOW),
        )
        .unwrap();
    assert_eq!(done.rows[0].stated, Some(604_800));
}

/// After a lost witness, a `raise` of one apex lifts that zone alone: the next start moves it past
/// the serial and serves it, and every other zone stays stopped with `witness-history-lost`. The
/// control: the start before the raise stops both. Break: let `raise` write a row for each zone.
#[test]
fn a_raise_after_a_lost_witness_lifts_its_apex_alone() {
    let (dir, manager, _live) = serving();
    add_zone(&manager, "lab", 3, 110);
    drop(manager);
    let (manager, _live, _witness, replayed) = started(&dir, NOW, |_| {});
    replayed.unwrap();
    drop(manager);
    state::testing::witness_dropped(&state_root(&dir)).unwrap();
    let (manager, live, _witness, replayed) = started(&dir, NOW + 10, |_| {});
    replayed.unwrap();
    for id in ["example-test", "lab-test"] {
        let stop = stop_in(&live, id).unwrap().unwrap();
        assert!(stop.starts_with(STOP_HISTORY_LOST), "{stop}");
    }
    drop(manager);
    stopped(&dir)
        .witness()
        .raise_witness(
            "example.test",
            Serial::new(5),
            None,
            None,
            "uid:1000",
            UnixSeconds::new(NOW + 20),
        )
        .unwrap();
    let (manager, live, _witness, replayed) = started(&dir, NOW + 30, |_| {});
    replayed.unwrap();
    manager
        .witness()
        .run_serial_moves(UnixSeconds::new(NOW + 30));
    assert_eq!(stop_in(&live, "example-test"), Some(None));
    assert!(Serial::new(served(&live, "example-test").0).is_ahead_of(Serial::new(5)));
    let stop = stop_in(&live, "lab-test").unwrap().unwrap();
    assert!(stop.starts_with(STOP_HISTORY_LOST), "{stop}");
}

/// On a frozen zone at H, and on a zone whose freeze state is not certain with H at the head of
/// its journal, a `raise` to H plus 2^31 and to H plus 2^31 plus 1 is refused and names the thaw,
/// and none of the refusals names `reset`. A `raise` to H plus 2^31 - 2 is taken. The control: the
/// same zone not frozen is refused at H plus 2^31 with the words of the bound from F, which name
/// no thaw. Break: give a zone in doubt `NotFrozen`, and its raise to H plus 2^31 names no thaw.
#[test]
fn a_raise_of_a_frozen_zone_keeps_one_step_from_its_head() {
    for case in ["frozen", "uncertain", "free"] {
        let dir = super::freeze::seeded_pair();
        match case {
            "frozen" => offline(&dir, NOW + 5, |manager| {
                super::thaws::freeze(manager, "example-test", NOW + 5);
            }),
            "uncertain" => std::fs::remove_file(super::freeze::example_journal(&dir)).unwrap(),
            _ => {}
        }
        let head = row(&rows_of(&dir), "example.test").unwrap().serial;
        for past in [1u32 << 31, (1 << 31) + 1] {
            let words = refusal(stopped(&dir).witness().raise_witness(
                "example.test",
                head.plus(past),
                None,
                None,
                "uid:1000",
                UnixSeconds::new(NOW + 10),
            ));
            assert!(!words.contains("reset"), "{words}");
            assert_eq!(
                words.contains("Thaw the zone first"),
                case != "free",
                "{words}"
            );
        }
        if case != "free" {
            stopped(&dir)
                .witness()
                .raise_witness(
                    "example.test",
                    head.plus((1 << 31) - 2),
                    None,
                    None,
                    "uid:1000",
                    UnixSeconds::new(NOW + 10),
                )
                .unwrap();
        }
    }
}

/// A zone in doubt whose journal does not read has no head to hold the bound from, so a `raise`
/// of its apex is refused with the words of a head that does not read. The control: the same zone
/// with its journal whole takes the raise.
#[test]
fn a_raise_of_a_zone_whose_head_does_not_read_is_refused() {
    for damaged in [false, true] {
        let dir = super::freeze::seeded_pair();
        if damaged {
            std::fs::write(super::freeze::example_journal(&dir), b"not a journal").unwrap();
        }
        let done = stopped(&dir).witness().raise_witness(
            "example.test",
            Serial::new(9),
            None,
            None,
            "uid:1000",
            UnixSeconds::new(NOW + 10),
        );
        match damaged {
            true => {
                let words = refusal(done);
                assert!(words.contains("does not read"), "{words}");
            }
            false => {
                done.unwrap();
            }
        }
    }
}

/// `example.test` with one update in its journal and the static zone `lab.test` at 3, after a
/// first start, with the witness then deleted and a start that made it again with the mark of a
/// lost history: both zones stop.
pub(super) fn lost_pair() -> tempfile::TempDir {
    let (dir, manager, _live) = serving();
    manager
        .zones()
        .submit_update(command("u1", add("a", 1)), UnixSeconds::new(100))
        .unwrap();
    add_zone(&manager, "lab", 3, 110);
    drop(manager);
    let (manager, _live, _witness, replayed) = started(&dir, NOW, |_| {});
    replayed.unwrap();
    drop(manager);
    state::testing::witness_dropped(&state_root(&dir)).unwrap();
    let (manager, live, _witness, replayed) = started(&dir, NOW + 10, |_| {});
    replayed.unwrap();
    for id in ["example-test", "lab-test"] {
        assert!(
            stop_in(&live, id)
                .unwrap()
                .unwrap()
                .starts_with(STOP_HISTORY_LOST)
        );
    }
    drop(manager);
    dir
}

/// After a lost witness, `accept` lifts every zone that serves, and the start after it writes no
/// row and no journal frame, and moves no serial. The control: a record of the static zone changed
/// by hand with the server stopped after the accept, with its serial kept, which that start moves
/// exactly once. Break: give `accept` the digest of the files of a zone in place of its head, and
/// the start moves the zone of `example.test`, whose head took an update.
#[test]
fn the_start_after_accept_moves_nothing() {
    for edited in [false, true] {
        let dir = lost_pair();
        let accepted = stopped(&dir)
            .witness()
            .accept_witness(None, "uid:1000", UnixSeconds::new(NOW + 20))
            .unwrap();
        assert_eq!(accepted.left_out, []);
        assert_eq!(accepted.written.unwrap().rows.len(), 2);
        let rows = rows_of(&dir).rows;
        let journal = std::fs::read(super::freeze::example_journal(&dir)).ok();
        if edited {
            let path = dir.path().join("config/zones/lab-test/records.zone");
            let text = std::fs::read_to_string(&path).unwrap();
            std::fs::write(&path, format!("{text}extra IN A 192.0.2.9\n")).unwrap();
        }
        let (manager, live, moved) = super::start::a_start(&dir, NOW + 30);
        assert_eq!(moved, []);
        assert_eq!(stop_in(&live, "example-test"), Some(None));
        assert_eq!(stop_in(&live, "lab-test"), Some(None));
        assert_eq!(
            std::fs::read(super::freeze::example_journal(&dir)).ok(),
            journal
        );
        let lab = served(&live, "lab-test").0;
        drop(manager);
        match edited {
            false => {
                assert_eq!(rows_of(&dir).rows, rows);
                assert_eq!(lab, 3);
            }
            true => assert_eq!(lab, 4),
        }
    }
}

/// A fenced row that names other records at the serial that its zone serves is left out, with
/// `raise` and `reset` named, and the zone stays fenced. The control: the same serial with the same
/// records is taken, and lifts the fence. A run again after a `raise` of that apex finds nothing
/// stopped, and writes nothing. Break: compare the serials alone, and the first is taken.
#[test]
fn an_accept_of_other_records_at_the_serial_of_the_row_is_left_out() {
    for same in [false, true] {
        let (dir, manager, _live) = serving();
        drop(manager);
        let (manager, _live, _witness, replayed) = started(&dir, NOW, |_| {});
        replayed.unwrap();
        drop(manager);
        {
            let store = state::testing::witness(&state_root(&dir)).unwrap();
            let mut held = row(&store.read_all().unwrap(), "example.test")
                .unwrap()
                .clone();
            held.state = WitnessState::Fenced;
            if !same {
                held.digest = Some([9; 32]);
            }
            store.write_row_as_is(&held).unwrap();
        }
        let accepted = stopped(&dir)
            .witness()
            .accept_witness(None, "uid:1000", UnixSeconds::new(NOW + 20))
            .unwrap();
        let state = row(&rows_of(&dir), "example.test").unwrap().state;
        match same {
            true => {
                assert_eq!(accepted.left_out, []);
                assert_eq!(state, WitnessState::Served);
            }
            false => {
                assert!(accepted.written.is_none());
                let (id, why) = &accepted.left_out[0];
                assert_eq!(id.as_str(), "example-test");
                assert!(
                    why.contains("witness raise") && why.contains("witness reset"),
                    "{why}"
                );
                assert_eq!(state, WitnessState::Fenced);
                stopped(&dir)
                    .witness()
                    .raise_witness(
                        "example.test",
                        Serial::new(5),
                        None,
                        None,
                        "uid:1000",
                        UnixSeconds::new(NOW + 30),
                    )
                    .unwrap();
                let again = stopped(&dir)
                    .witness()
                    .accept_witness(None, "uid:1000", UnixSeconds::new(NOW + 40))
                    .unwrap();
                assert!(again.written.is_none() && again.left_out.is_empty());
            }
        }
    }
}

/// An `accept` of a fenced row whose zone serves ahead of it keeps F and takes the serial of the
/// zone, and a zone with a served row is not covered: no row of the intent names it, and it gets
/// no quarantine row. Break: cover every zone of the running revision.
#[test]
fn an_accept_covers_only_the_zones_that_the_witness_stops() {
    let (dir, manager, _live) = serving();
    add_zone(&manager, "lab", 3, 110);
    drop(manager);
    let (manager, _live, _witness, replayed) = started(&dir, NOW, |_| {});
    replayed.unwrap();
    drop(manager);
    {
        let store = state::testing::witness(&state_root(&dir)).unwrap();
        let mut held = row(&store.read_all().unwrap(), "example.test")
            .unwrap()
            .clone();
        (held.first, held.serial, held.state) =
            (Serial::new(0), Serial::new(0), WitnessState::Fenced);
        store.write_row_as_is(&held).unwrap();
    }
    let written = stopped(&dir)
        .witness()
        .accept_witness(None, "uid:1000", UnixSeconds::new(NOW + 20))
        .unwrap()
        .written
        .unwrap();
    assert_eq!(
        written
            .rows
            .iter()
            .map(|row| row.apex.clone())
            .collect::<Vec<_>>(),
        [wire("example.test")]
    );
    let rows = rows_of(&dir);
    let example = row(&rows, "example.test").unwrap();
    assert_eq!(
        (example.first, example.serial),
        (Serial::new(0), Serial::new(1))
    );
    assert!(
        rows.quarantine
            .iter()
            .all(|row| row.apex != wire("lab.test"))
    );
}

/// After a lost witness, `accept` with no flag counts the EXPIRE of the SOA of each zone in its
/// quarantine row, and `--max-expire 3628800` counts 3,628,800. The audit row holds the value and
/// the actor. Break: leave the stated value out of the write, and the second deadline is the
/// first.
#[test]
fn an_accept_counts_the_stated_expire() {
    for (stated, counted) in [(None, 604_800), (Some(3_628_800), 3_628_800)] {
        let dir = lost_pair();
        let written = stopped(&dir)
            .witness()
            .accept_witness(stated, "uid:1000", UnixSeconds::new(NOW + 20))
            .unwrap()
            .written
            .unwrap();
        assert!(
            written
                .quarantine
                .iter()
                .all(|row| row.until == UnixSeconds::new(NOW + 20 + i64::from(counted)))
        );
        let audit = ControlStore::open(&state_root(&dir))
            .unwrap()
            .witness_command(written.command.unwrap())
            .unwrap()
            .unwrap();
        assert_eq!(audit.actor, "uid:1000");
        assert_eq!(audit.state, AuditState::Applied);
        assert!(
            audit
                .intent
                .rows
                .iter()
                .all(|row| row.stated == Some(counted))
        );
    }
}

/// On a frozen zone, `accept` writes H. A frozen zone whose fenced row lies 2^31 - 1 past H is left
/// out and names the reset and then the thaw with the server stopped, since no raise has room one
/// thaw frame from H, and the other zone lands in the same one audit row. The control: the frozen
/// zone with no row is written at H, with no edit and with an edit of its files in the
/// configuration root that changes a record and writes H + 5. Break: write the serial of the edited
/// files of a frozen zone, and the edited case writes H + 5.
#[test]
fn an_accept_of_a_frozen_zone_writes_its_head() {
    for (far, edited) in [(false, false), (false, true), (true, false)] {
        let dir = lost_pair();
        offline(&dir, NOW + 15, |manager| {
            super::thaws::freeze(manager, "example-test", NOW + 15);
        });
        let head = super::thaws::frames_of(&dir, "example-test")
            .last()
            .map(|frame| frame.2)
            .unwrap();
        if edited {
            let path = dir.path().join("config/zones/example-test/records.zone");
            let text = std::fs::read_to_string(&path).unwrap();
            // The serial of the SOA moves to H + 5 on the line that the export marks `; serial`.
            let moved: String = text
                .lines()
                .map(|line| match line.trim_end().ends_with("; serial") {
                    true => line.replacen(&head.to_string(), &(head + 5).to_string(), 1),
                    false => line.to_string(),
                })
                .map(|line| line + "\n")
                .collect();
            assert_ne!(moved, text, "the SOA line of {text}");
            std::fs::write(&path, format!("{moved}edited IN A 192.0.2.77\n")).unwrap();
        }
        if far {
            let store = state::testing::witness(&state_root(&dir)).unwrap();
            let serial = head.wrapping_add((1 << 31) - 1);
            store
                .write_row_as_is(&WitnessRow {
                    apex: wire("example.test"),
                    first: Serial::new(serial),
                    serial: Serial::new(serial),
                    digest: Some([9; 32]),
                    digest_version: 1,
                    state: WitnessState::Fenced,
                    zone_id: None,
                    served_at: UnixSeconds::new(NOW),
                    max_expire: Some(604_800),
                    spent_at: None,
                })
                .unwrap();
        }
        let accepted = stopped(&dir)
            .witness()
            .accept_witness(None, "uid:1000", UnixSeconds::new(NOW + 20))
            .unwrap();
        let rows = rows_of(&dir);
        assert!(row(&rows, "lab.test").is_some());
        match far {
            false => {
                assert_eq!(accepted.left_out, []);
                assert_eq!(row(&rows, "example.test").unwrap().serial, head);
            }
            true => {
                let (id, why) = &accepted.left_out[0];
                assert_eq!(id.as_str(), "example-test");
                // No raise past the row has room one thaw frame from H, so the reset comes first,
                // then the thaw with the server stopped.
                assert!(
                    why.contains("tadoru zone witness reset example.test."),
                    "{why}"
                );
                assert!(why.contains("with the server still stopped"), "{why}");
                assert_eq!(accepted.written.unwrap().rows.len(), 1);
            }
        }
    }
}

/// Each of `accept`, `raise` and `reset` refuses a finished witness whose mark is gone and whose
/// file does not read, and leaves every name and octet of the state file and no mark. With the
/// mark, `reset` refuses it too, as a loss that only a start makes again, and changes nothing.
/// Break: open the part as a start does, and a command moves the damaged file aside.
#[test]
fn every_command_with_no_mark_leaves_a_damaged_store_as_it_is() {
    for marked in [false, true] {
        let (dir, manager, _live) = serving();
        drop(manager);
        let (manager, _live, _witness, replayed) = started(&dir, NOW, |_| {});
        replayed.unwrap();
        drop(manager);
        if !marked {
            ControlStore::open(&state_root(&dir))
                .unwrap()
                .lock_for_tests()
                .execute("DELETE FROM witness_since", [])
                .unwrap();
        }
        rusqlite::Connection::open(state_root(&dir).join("state.sqlite"))
            .unwrap()
            .execute_batch("DELETE FROM store")
            .unwrap();
        let before = store_files(&dir);
        if marked {
            let refused = stopped(&dir)
                .witness()
                .reset_witness("example.test", "uid:1000", UnixSeconds::new(NOW + 10))
                .unwrap_err();
            assert!(matches!(refused, WitnessCommandError::Lost(_)), "{refused}");
            assert_eq!(store_files(&dir), before);
            assert!(mark_of(&dir).is_some());
            continue;
        }
        let refused = [
            stopped(&dir)
                .witness()
                .accept_witness(None, "uid:1000", UnixSeconds::new(NOW + 10))
                .map(|_| ()),
            stopped(&dir)
                .witness()
                .raise_witness(
                    "example.test",
                    Serial::new(9),
                    None,
                    None,
                    "uid:1000",
                    UnixSeconds::new(NOW + 10),
                )
                .map(|_| ()),
            stopped(&dir)
                .witness()
                .reset_witness("example.test", "uid:1000", UnixSeconds::new(NOW + 10))
                .map(|_| ()),
        ];
        for refused in refused {
            assert!(
                matches!(refused, Err(WitnessCommandError::Unmarked)),
                "{refused:?}"
            );
        }
        assert_eq!(store_files(&dir), before);
        assert_eq!(mark_of(&dir), None);
    }
}
