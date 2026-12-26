//! The tests of the part `control` of the state file at a start: the rule of a lost file, a ledger
//! that a start refuses, the copy of the ledger by a salvage, the older file of the ledger, and the
//! first snapshot of a backup.

use std::path::Path;

use tadoru_core::UnixSeconds;

use super::*;
use crate::publish::FILE;
use crate::record_times::tests::{raw, unchecked, written};

fn opened(root: &Path) -> Result<OpenedState, StateFileError> {
    open_at_start(root, &mut |_| {})
}

/// The bytes of each name under `root` that a read with no write keeps, folders aside: every name
/// but a `-shm`, which a reader can build, and an empty `-wal`, which a reader can make.
fn bytes_of(root: &Path) -> Vec<(String, Vec<u8>)> {
    let mut found: Vec<(String, Vec<u8>)> = std::fs::read_dir(root)
        .unwrap()
        .map(|entry| entry.unwrap())
        .filter(|entry| entry.file_type().unwrap().is_file())
        .map(|entry| {
            (
                entry.file_name().to_string_lossy().into_owned(),
                std::fs::read(entry.path()).unwrap(),
            )
        })
        .filter(|(name, bytes)| {
            !(name.ends_with("-shm") || (name.ends_with("-wal") && bytes.is_empty()))
        })
        .collect();
    found.sort();
    found
}

/// The ledger and the witness that a start of `root` gives, with what it found of the witness.
fn started(root: &Path) -> (ControlStore, WitnessFound) {
    let mut state = opened(root).unwrap();
    let control = state.control().unwrap();
    let found = state.witness(&control).unwrap().found;
    (control, found)
}

/// g1 and g2, the rule of a lost file: with no state file, a root that shows a first start gives a
/// file with no mark, and a root with `generations/current`, with an older file of the ledger, or
/// with an older file of the witness lost its file, so the new file holds the mark `witness_since`
/// and the witness the mark of a lost history from its first commit. Breaks: read no file as a
/// first start; read every missing file as a loss.
#[test]
fn with_no_file_the_root_decides_a_first_start_or_a_loss() {
    for beside in [
        None,
        Some("generations/current"),
        Some(crate::older_build::CONTROL),
        Some(crate::older_build::SERIALS),
    ] {
        let root = tempfile::tempdir().unwrap();
        if let Some(beside) = beside {
            let path = root.path().join(beside);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(&path, "1\n").unwrap();
        }
        let (control, found) = started(root.path());
        match beside {
            None => {
                assert_eq!(found, WitnessFound::First);
                assert_eq!(control.witness_since().unwrap(), None);
            }
            Some(_) => {
                assert!(
                    matches!(found, WitnessFound::Lost { .. }),
                    "{beside:?}: {found:?}"
                );
                assert!(control.witness_since().unwrap().is_some(), "{beside:?}");
            }
        }
    }
}

/// g9: an older ledger file beside a state file that reads is never opened: the start passes,
/// and the older file and its `-wal`, which holds a commit that a crash of the older build left
/// there, keep their bytes, with no `-shm` or `-journal` beside them. Any open of the file reads
/// the `-wal` and folds it in at its close, so a read alone changes the bytes. Break: read its
/// mark.
#[test]
fn an_older_file_of_the_ledger_is_never_opened() {
    let root = tempfile::tempdir().unwrap();
    testing::state_file(root.path()).unwrap();
    let older = root.path().join(crate::older_build::CONTROL);
    let wal = root
        .path()
        .join(format!("{}-wal", crate::older_build::CONTROL));
    let crashed = tempfile::tempdir().unwrap();
    testing::older_ledger_file(crashed.path()).unwrap();
    let left = crashed.path().join(crate::older_build::CONTROL);
    let connection = rusqlite::Connection::open(&left).unwrap();
    connection
        .pragma_update_and_check(None, "journal_mode", "wal", |row| row.get::<_, String>(0))
        .unwrap();
    connection
        .pragma_update(None, "wal_autocheckpoint", 0)
        .unwrap();
    connection.pragma_update(None, "user_version", 9).unwrap();
    std::fs::copy(&left, &older).unwrap();
    std::fs::copy(
        crashed
            .path()
            .join(format!("{}-wal", crate::older_build::CONTROL)),
        &wal,
    )
    .unwrap();
    drop(connection);
    let before = (std::fs::read(&older).unwrap(), std::fs::read(&wal).unwrap());
    assert!(!before.1.is_empty(), "the -wal holds the commit");
    let (control, found) = started(root.path());
    assert_eq!(found, WitnessFound::Unmarked);
    assert_eq!(control.witness_since().unwrap(), None);
    let after = (std::fs::read(&older).unwrap(), std::fs::read(&wal).unwrap());
    assert!(
        after == before,
        "the older file and its -wal keep their bytes"
    );
    for side in ["-shm", "-journal"] {
        let name = format!("{}{side}", crate::older_build::CONTROL);
        assert!(!root.path().join(name).exists(), "{side}");
    }
}

/// g3: a stop of the publication of the new file of a start on a root with no state file, for a
/// first start and for a loss, then a start again. A stop before the marker leaves no decision:
/// the start again decides as a start with no stop, with the same marks. A stop after the marker
/// leaves the decision in the new file: the start again finishes the publication, puts that file
/// at the name (the same inode), makes no second file, and its marks stand. Break: run the look of
/// the root after the clean-up of a stop before the marker, or decide again after the marker.
#[test]
fn a_stop_around_the_marker_of_a_new_file_keeps_the_decision() {
    use std::os::unix::fs::MetadataExt as _;
    let stops = [
        (crate::publish::Event::SyncedNew, false),
        (crate::publish::Event::SyncedPlaced, true),
    ];
    for loss in [false, true] {
        let make = || {
            let root = tempfile::tempdir().unwrap();
            if loss {
                let current = root.path().join("generations/current");
                std::fs::create_dir_all(current.parent().unwrap()).unwrap();
                std::fs::write(&current, "1\n").unwrap();
            }
            root
        };
        let control_root = make();
        let (control, found) = started(control_root.path());
        let marks = (found, control.witness_since().unwrap().is_some());
        drop(control);
        for (stop, placed) in stops {
            let case = format!("loss {loss}, {stop:?}");
            let root = make();
            crate::publish::hooks::set(None, Some(stop));
            let stopped = opened(root.path());
            crate::publish::hooks::set(None, None);
            assert!(
                matches!(&stopped, Err(StateFileError::Publish(error))
                    if error.to_string().contains(crate::publish::hooks::STOPPED)),
                "{case}: {stopped:?}"
            );
            let new = root.path().join(crate::publish::NEW_FILE);
            let inode = std::fs::metadata(&new).unwrap().ino();
            let (control, found) = started(root.path());
            let marked = control.witness_since().unwrap().is_some();
            match placed {
                false => assert_eq!((found, marked), marks, "{case}"),
                true => assert_eq!(marked, marks.1, "{case}"),
            }
            assert!(!new.exists(), "{case}: a new file stands");
            assert!(
                !root.path().join(sqlite_base::part::MARKER).exists(),
                "{case}: the marker stands"
            );
            if placed {
                assert_eq!(
                    std::fs::metadata(root.path().join(FILE)).unwrap().ino(),
                    inode,
                    "{case}: the start made a second file"
                );
            }
        }
    }
}

/// A state root whose file the start made and checked, with one command in its ledger and the
/// mark `witness_since` at 77, every connection closed.
fn with_a_ledger(root: &Path) {
    written(root);
    let control = crate::state_file::testing::control(root).unwrap();
    control.mark_witness_since(UnixSeconds::new(77)).unwrap();
    let client = Some("192.0.2.7".parse().unwrap());
    control
        .record(
            &tadoru_core::CommandId::new("kept").unwrap(),
            &tadoru_core::ChangeOrigin::Api {
                user: String::from("operator"),
            },
            &tadoru_core::Acting::session("a-1", "operator", "s-1", client),
            "a command that the salvage keeps",
            UnixSeconds::new(10),
        )
        .unwrap();
    control.close().unwrap();
}

/// g5 and g7: a ledger that the start reads damaged refuses with `PartDamaged` of the part
/// `control`, and the file keeps each byte: no part at all, no row of the part with its tables in
/// place, a missing table, an extra column, an extra trigger on a table of the ledger, and a row
/// that the start reads with a value that breaks its rule. Breaks: make the part by its steps; skip
/// the hold of the schema before the steps; take the damage as a loss that the salvage makes again;
/// skip the check of the rows.
#[test]
fn a_ledger_that_the_start_reads_damaged_refuses_and_changes_nothing() {
    let no_part: String = Part::Control
        .tables()
        .iter()
        .map(|table| format!("DROP TABLE IF EXISTS \"{table}\";"))
        .chain([String::from(
            "DELETE FROM schema_parts WHERE part = 'control'",
        )])
        .collect();
    let cases = [
        no_part.as_str(),
        "DELETE FROM schema_parts WHERE part = 'control'",
        "DROP TABLE freeze_statements",
        "ALTER TABLE journal_highest ADD COLUMN extra INTEGER",
        "CREATE TRIGGER extra AFTER INSERT ON commands BEGIN SELECT 1; END",
        "INSERT INTO journal_highest (journal, sequence) VALUES (x'00', 1)",
    ];
    for case in cases {
        let root = tempfile::tempdir().unwrap();
        with_a_ledger(root.path());
        unchecked(root.path(), case);
        let before = bytes_of(root.path());
        let refused = opened(root.path()).unwrap_err();
        assert!(
            matches!(
                &refused,
                StateFileError::PartDamaged {
                    part: Part::Control,
                    ..
                }
            ),
            "{case}: {refused:?}"
        );
        assert!(refused.to_string().contains("Restore an archive"), "{case}");
        assert_eq!(bytes_of(root.path()), before, "{case}");
    }
}

/// A state root with a ledger that holds the mark, no part `serials`, and the root page of the
/// table of the mark damaged, every connection closed.
fn with_a_damaged_mark(root: &Path) {
    with_a_ledger(root);
    testing::witness_dropped(root).unwrap();
    let path = root.join(FILE);
    let (page, size): (u64, u64) = {
        let connection = rusqlite::Connection::open(&path).unwrap();
        let size = connection
            .query_row("PRAGMA page_size", [], |row| row.get(0))
            .unwrap();
        let page = connection
            .query_row(
                "SELECT rootpage FROM sqlite_master WHERE name = 'witness_since'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        (page, size)
    };
    let mut bytes = std::fs::read(&path).unwrap();
    bytes[usize::try_from((page - 1) * size).unwrap()] = 0xFF;
    std::fs::write(&path, bytes).unwrap();
}

/// A start of a file with no witness reads the mark of the ledger, and a page of the mark that
/// does not read refuses with `PartDamaged` of the part `control`, with the file kept. Break: give
/// the error of the read as it is, a refusal of the store.
#[test]
fn a_mark_that_the_start_cannot_read_is_damage_of_the_ledger() {
    let root = tempfile::tempdir().unwrap();
    with_a_damaged_mark(root.path());
    let before = bytes_of(root.path());
    let refused = opened(root.path()).unwrap_err();
    assert!(
        matches!(
            &refused,
            StateFileError::PartDamaged {
                part: Part::Control,
                ..
            }
        ),
        "{refused:?}"
    );
    assert_eq!(bytes_of(root.path()), before);
}

/// The checks of a restore decide the witness by the preflight, so they ask with no mark and read
/// no page of the ledger here: a damaged page of the mark does not stop them. Break: read the mark
/// at a restore too.
#[test]
fn the_checks_of_a_restore_read_no_mark_of_the_ledger_here() {
    let root = tempfile::tempdir().unwrap();
    with_a_damaged_mark(root.path());
    let mut asked = Vec::new();
    let checked = check::parts(root.path(), check::Reach::Migrated, &mut |marked| {
        asked.push(marked);
        Ok(check::NoWitness::Lost)
    });
    assert!(
        matches!(checked, Ok(check::Checked::WitnessLost)),
        "{checked:?}"
    );
    assert_eq!(asked, [false]);
}

/// g6: a ledger past the build refuses the start before any open of a writer, and the file keeps
/// each byte. Break: `Later::Damage` for the part `control`, and an administrator opens the file
/// first.
#[test]
fn a_ledger_past_the_build_refuses_with_no_writer() {
    let root = tempfile::tempdir().unwrap();
    with_a_ledger(root.path());
    let known = crate::control::MIGRATIONS
        .iter()
        .map(|m| m.version)
        .max()
        .unwrap();
    unchecked(
        root.path(),
        &format!(
            "UPDATE schema_parts SET version = {} WHERE part = 'control'",
            known + 1
        ),
    );
    let before = bytes_of(root.path());
    let counted = writer_opens_counted();
    let refused = opened(root.path()).unwrap_err();
    assert!(
        matches!(
            &refused,
            StateFileError::Store(StoreError::PartFromTheFuture { part: "control", found, .. })
                if *found == known + 1
        ),
        "{refused:?}"
    );
    assert_eq!(writer_opens_counted(), counted);
    assert_eq!(bytes_of(root.path()), before);
}

/// g8: a salvage for damaged times copies the ledger whole, with its command and its mark, and a
/// ledger that does not copy whole refuses the salvage, with the file kept. Break: make the ledger
/// by its steps in the salvage.
#[test]
fn a_salvage_copies_the_ledger_whole_or_refuses() {
    let root = tempfile::tempdir().unwrap();
    with_a_ledger(root.path());
    unchecked(root.path(), "UPDATE times SET off = 2");
    let mut state = opened(root.path()).unwrap();
    let times = state.record_times().unwrap();
    assert!(matches!(times.found, TimesFound::Damaged { .. }));
    let control = state.control().unwrap();
    assert_eq!(control.witness_since().unwrap(), Some(UnixSeconds::new(77)));
    let kept = control
        .get(&tadoru_core::CommandId::new("kept").unwrap())
        .unwrap()
        .expect("the salvage kept the command");
    assert_eq!(kept.summary, "a command that the salvage keeps");
    let given = control.given(&kept.id).unwrap().unwrap();
    assert_eq!(given.credential.as_deref(), Some("s-1"));
    assert_eq!(given.client, Some("192.0.2.7".parse().unwrap()));
    assert_eq!(state.witness(&control).unwrap().found, WitnessFound::Marked);
    drop((times, control, state));

    // The times damaged, and the ledger with a trigger of its own on a table that the times do not
    // read: the check of the times runs first, and the copy of the ledger refuses.
    let root = tempfile::tempdir().unwrap();
    with_a_ledger(root.path());
    unchecked(
        root.path(),
        "UPDATE times SET off = 2; \
         CREATE TRIGGER extra AFTER INSERT ON commands BEGIN SELECT 1; END",
    );
    let before = bytes_of(root.path());
    let refused = opened(root.path()).unwrap_err();
    assert!(
        matches!(
            &refused,
            StateFileError::PartDamaged {
                part: Part::Control,
                ..
            }
        ),
        "{refused:?}"
    );
    assert_eq!(bytes_of(root.path()), before);
}

/// A start of a file with the ledger at 22, with enough stored answers of record changes that the
/// rebuild of migration 23 frees many pages, brings the part to the build in the step, and the open
/// of the ledger from that start gives back the space that the rebuild freed: g16, the give-back
/// where the start migrates the part. Break: give back only where the open of the ledger itself
/// migrates.
#[test]
fn a_start_that_migrates_the_ledger_from_22_gives_its_space_back() {
    let root = tempfile::tempdir().unwrap();
    let connection = testing::ledger_through(root.path(), 22).unwrap();
    connection
        .execute_batch("PRAGMA foreign_keys = OFF; BEGIN;")
        .unwrap();
    for at in 0..300_u32 {
        let key = (u128::from(at) + 1).to_be_bytes();
        let hex: String = key.iter().map(|octet| format!("{octet:02x}")).collect();
        let id = format!("records:{hex}:{}", "ab".repeat(16));
        connection
            .execute(
                "INSERT INTO commands (id, origin, summary, state, received_at)
                 VALUES (?1, 'api', 'a change of records', 'activated', 100)",
                [&id],
            )
            .unwrap();
        connection
            .execute(
                "INSERT INTO command_zones (command, zone) VALUES (?1, 'example-test')",
                [&id],
            )
            .unwrap();
        connection
            .execute(
                &format!(
                    "INSERT INTO record_changes (key_id, command, caller, fingerprint, revision,
                        result, settled_at, outcomes, serial, version, status, body)
                     VALUES (?1, ?2, 'account-1', x'{}', 4, 'unchanged', 100, x'01', 1, x'{}',
                             200, randomblob(8192))",
                    "11".repeat(32),
                    "05".repeat(16)
                ),
                rusqlite::params![key.as_slice(), id],
            )
            .unwrap();
    }
    connection
        .execute_batch("COMMIT; PRAGMA wal_checkpoint(TRUNCATE);")
        .unwrap();
    drop(connection);
    let mut state = opened(root.path()).unwrap();
    let freed: i64 = raw(root.path())
        .query_row("PRAGMA freelist_count", [], |row| row.get(0))
        .unwrap();
    assert!(
        freed > 100,
        "the step left the pages of the old table: {freed}"
    );
    let control = state.control().unwrap();
    drop(control);
    let free: i64 = raw(root.path())
        .query_row("PRAGMA freelist_count", [], |row| row.get(0))
        .unwrap();
    assert_eq!(free, 0);
}

/// g10: the first snapshot of a backup copies the accounts and the ledger from one read: a write of
/// both parts between the two copies reaches neither copy. The copy of the accounts holds the
/// account and the session as they were before the write, and the copy of the ledger its mark.
/// Break: two reads, one for each part.
#[test]
fn the_first_snapshot_copies_both_parts_from_one_read() {
    let root = tempfile::tempdir().unwrap();
    with_a_ledger(root.path());
    super::accounts_tests::with_a_session(root.path(), "keeper");
    let writer = root.path().to_path_buf();
    ledger::hooks::between_the_copies_run(move || {
        let connection = raw(&writer);
        connection
            .execute_batch(
                "UPDATE witness_since SET at = 99;
                 UPDATE accounts SET name = 'changed';
                 DELETE FROM sessions;",
            )
            .unwrap();
    });
    let parts = tempfile::tempdir().unwrap();
    let snapshot = first_snapshot(root.path(), parts.path()).unwrap();
    let ledger = rusqlite::Connection::open(snapshot.ledger.unwrap()).unwrap();
    let at: i64 = ledger
        .query_row("SELECT at FROM witness_since", [], |row| row.get(0))
        .unwrap();
    assert_eq!(at, 77, "the ledger was read after the write");
    let accounts = rusqlite::Connection::open(snapshot.accounts.unwrap()).unwrap();
    let names: Vec<String> = accounts
        .prepare("SELECT name FROM accounts")
        .unwrap()
        .query_map([], |row| row.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(names, ["keeper"], "the accounts were read after the write");
    let session: String = accounts
        .query_row("SELECT id FROM sessions", [], |row| row.get(0))
        .unwrap();
    assert_eq!(session, "keeper-session");
    // The write landed in the file, after the read.
    let connection = raw(root.path());
    let at: i64 = connection
        .query_row("SELECT at FROM witness_since", [], |row| row.get(0))
        .unwrap();
    assert_eq!(at, 99);
    let sessions: i64 = connection
        .query_row("SELECT count(*) FROM sessions", [], |row| row.get(0))
        .unwrap();
    assert_eq!(sessions, 0);
}

/// A file of the ledger alone, as an archive carries it, copies into a state file of its own with
/// its rows, and one that holds no ledger refuses. Break: take a database with no part as a ledger
/// with no row.
#[test]
fn the_ledger_of_an_archive_copies_into_a_state_file_of_its_own() {
    let root = tempfile::tempdir().unwrap();
    with_a_ledger(root.path());
    let parts = tempfile::tempdir().unwrap();
    let ledger = first_snapshot(root.path(), parts.path())
        .unwrap()
        .ledger
        .unwrap();
    let staged = tempfile::tempdir().unwrap();
    let store = ControlStore::open_copy(&ledger, staged.path()).unwrap();
    assert_eq!(store.witness_since().unwrap(), Some(UnixSeconds::new(77)));
    assert!(staged.path().join(FILE).is_file());

    let empty = parts.path().join("empty.sqlite");
    drop(sqlite_base::part::make(&empty).unwrap());
    let other = tempfile::tempdir().unwrap();
    let refused = ControlStore::open_copy(&empty, other.path()).err().unwrap();
    assert!(
        matches!(refused, StoreError::Unreadable { .. }),
        "{refused}"
    );
    assert!(!other.path().join(FILE).exists());
}
