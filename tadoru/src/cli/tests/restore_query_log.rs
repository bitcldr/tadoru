//! What a restore says of the query log of an archive from an older build, at versions 9 to 15.
//! From version 20 the upgrade copies the log, so an archive of any older version asks for room.
//! The check runs on the staged copy, as the restore runs it.

use query_log::gate::{self, Reported, Room};

use super::*;
use crate::cli::archive::backup;
use crate::cli::restore::{STAGED_HOOK, restore};
use crate::cli::restore_query_log::{query_log_note, query_log_warning};
use crate::cli::restore_usable::usable_staged;

/// A staged state root holding a query log at `version` with some rows.
fn staged_at(version: usize) -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    query_log::write_old_log(dir.path(), version, 50);
    dir
}

/// An archive at 9, 10 or 11 with no room in the staging folder is not called unreadable: the note
/// names the staging folder and the room, the file stays at its version, and the same files with
/// room upgrade and give no note. At 11 the room is the room of the index of the sort. Break: send `NoRoom` to the arm of a file this build cannot read,
/// and the note says the file is not one this build can read.
#[test]
fn an_archive_at_9_10_or_11_with_no_room_says_what_the_upgrade_needs() {
    for version in [9, 10, 11] {
        let dir = staged_at(version);
        {
            let _room = Room::report(dir.path(), Reported::Free(0)).unwrap();
            let note = query_log_warning(dir.path()).unwrap().expect("a note");
            assert!(
                note.contains("its upgrade writes much of it"),
                "{version}: {note}"
            );
            assert!(
                note.contains("and had 0 in the staging directory"),
                "{version}: {note}"
            );
            assert!(
                note.contains(&dir.path().canonicalize().unwrap().display().to_string())
                    || note.contains(&dir.path().display().to_string()),
                "{version}: {note}"
            );
            assert!(!note.contains("copies it once"), "{note}");
            assert!(!note.contains("not one this build can read"), "{note}");
        }
        assert_eq!(gate::version(dir.path()).unwrap(), version as u32);

        let _room = Room::report(dir.path(), Reported::Free(u64::MAX)).unwrap();
        assert_eq!(query_log_warning(dir.path()).unwrap(), None, "{version}");
        assert!(gate::version(dir.path()).unwrap() > version as u32);
    }
}

/// An archive at `version`, 12 to 14, with no room in the staging folder at all: the steps up to
/// 19 run, since they write no row, and the copy of version 20 asks for its room. So the note
/// names the room, and the file is at 19. With room, the same files upgrade to the newest version
/// and give no note, and the rows are there after it.
fn no_room_stops_at_the_copy_of_20(version: usize) {
    let dir = staged_at(version);
    {
        let _room = Room::report(dir.path(), Reported::Free(0)).unwrap();
        let note = query_log_warning(dir.path()).unwrap().expect("a note");
        assert!(
            note.contains("its upgrade writes much of it"),
            "{version}: {note}"
        );
        assert!(
            note.contains("and had 0 in the staging directory"),
            "{version}: {note}"
        );
    }
    assert_eq!(gate::version(dir.path()).unwrap(), 19, "{version}");
    let _room = Room::report(dir.path(), Reported::Free(u64::MAX)).unwrap();
    assert_eq!(query_log_warning(dir.path()).unwrap(), None, "{version}");
    assert!(gate::version(dir.path()).unwrap() > 19);
    let log = query_log::TelemetryStore::open(dir.path(), query_log::Retention::default()).unwrap();
    assert_eq!(log.store.reader().unwrap().count().unwrap(), 50);
}

/// An archive at 12 with no room in the staging folder at all reaches 19: the column of the path
/// that migration 13 adds writes no row. Only the copy of version 20 asks for room. Break: check the
/// room of the index for version 13 too, and the file stays at 12.
#[test]
fn an_archive_at_12_upgrades_with_no_room() {
    no_room_stops_at_the_copy_of_20(12);
}

/// An archive at 13 with no room in the staging folder at all reaches 19: the columns of the
/// transport and of the AA bit that migration 14 adds write no row. Only the copy of version 20 asks
/// for room. Break: check the room of the index for version 14 too, and the file stays at 13.
#[test]
fn an_archive_at_13_upgrades_with_no_room() {
    no_room_stops_at_the_copy_of_20(13);
}

/// An archive at 14 with no room in the staging folder at all reaches 19: migration 15 adds the
/// counts of an hour and an empty table, and rewrites no row. Only the copy of version 20 asks for
/// room. Break: check the room of the index for version 15 too, and the file stays at 14.
#[test]
fn an_archive_at_14_upgrades_with_no_room() {
    no_room_stops_at_the_copy_of_20(14);
}

/// An archive with no query log gives no note, and the check makes no file. Break: drop the test
/// for the file, and the open makes an empty log in the staged root.
#[test]
fn an_archive_with_no_query_log_gives_no_note() {
    let dir = tempfile::tempdir().unwrap();
    assert_eq!(query_log_warning(dir.path()).unwrap(), None);
    assert!(!dir.path().join(query_log::FILE).exists());
}

/// An upgrade that fails on a real fixture says so and names the version it stopped at. A trigger
/// on `queries` at version 9 stops migration 10 and leaves 9; a `client_group` added by hand at
/// version 10 finds a schema that is not its own at migration 11. Break: say "version N" without
/// the step before it, or send `schema: true` to the plain arm.
#[test]
fn an_upgrade_that_fails_says_where_the_file_stands() {
    let dir = staged_at(9);
    query_log::alter_log(
        dir.path(),
        "CREATE TRIGGER t_count AFTER INSERT ON queries BEGIN DELETE FROM drops WHERE 0; END",
    );
    let note = query_log_warning(dir.path()).unwrap().expect("a note");
    assert!(note.contains("did not finish"), "{note}");
    assert!(
        note.contains("last step that committed, version 9"),
        "{note}"
    );
    assert_eq!(gate::version(dir.path()).unwrap(), 9);

    let dir = staged_at(10);
    query_log::alter_log(
        dir.path(),
        "ALTER TABLE queries ADD COLUMN client_group TEXT",
    );
    let note = query_log_warning(dir.path()).unwrap().expect("a note");
    assert!(note.contains("not the one its version names"), "{note}");
    assert_eq!(gate::version(dir.path()).unwrap(), 10);
}

/// An archive with a version 9 log, taken by the backup and staged by the restore, goes through
/// `usable` and installs a log that opens at the latest version with its rows. The control of the test below.
#[test]
fn a_restore_of_an_archive_at_version_9_installs_an_upgraded_log() {
    let (dir, roots) = adopted();
    query_log::write_old_log(&roots.state.path, 9, 50);
    let archive = dir.path().join("backup.tar.gz");
    backup(&roots, Some(archive.clone()), true, None, "0.1.0").unwrap();
    std::fs::remove_file(roots.state.path.join(query_log::FILE)).unwrap();

    let staged = state::backup::stage(&archive, "0.1.0", None).unwrap();
    usable_staged(&staged).unwrap();
    drop(staged);
    restore(&roots, &archive, None, true, "0.1.0").unwrap();
    assert!(gate::version(&roots.state.path).unwrap() > 9);
    let log = query_log::TelemetryStore::open(&roots.state.path, query_log::Retention::default())
        .unwrap();
    assert_eq!(log.store.reader().unwrap().count().unwrap(), 50);
}

/// The size of the write-ahead log beside the query log under `root`.
fn wal_of(root: &Path) -> u64 {
    std::fs::metadata(root.join("telemetry.sqlite-wal")).map_or(0, |found| found.len())
}

/// Frames left in the staged write-ahead log would be lost at the install, which copies the main
/// file alone. A read held on the staged log keeps the checkpoint from cutting the frames that the
/// probe writes (they cannot exist before the probe, which is what writes them), and the checks
/// refuse, with frames left in the log, and say how to go on. The control has no reader and
/// passes. Break: drop the `settle` call, and the checks accept a file that mixes versions.
#[test]
fn frames_left_in_the_staged_log_stop_the_checks() {
    let (dir, roots) = adopted();
    query_log::write_old_log(&roots.state.path, 9, 50);
    let archive = dir.path().join("backup.tar.gz");
    backup(&roots, Some(archive.clone()), true, None, "0.1.0").unwrap();

    let staged = state::backup::stage(&archive, "0.1.0", None).unwrap();
    let root = staged.directory.path().join("state");
    let held = query_log::hold_read(&root);
    let refused = usable_staged(&staged).expect_err("frames are left");
    assert!(
        refused.contains("Free space on the disk of the state root"),
        "{refused}"
    );
    assert!(refused.contains("Nothing was replaced"), "{refused}");
    assert!(
        wal_of(&root) > 0,
        "the refusal is for frames that are there"
    );
    drop(held);
    drop(staged);

    let staged = state::backup::stage(&archive, "0.1.0", None).unwrap();
    usable_staged(&staged).unwrap();
}

/// The same refusal through the restore: it replaces nothing, and the state root is as it was.
/// Break: drop the `settle` call, and the restore installs the log.
#[test]
fn a_restore_with_frames_left_in_the_staged_log_changes_nothing() {
    let (dir, roots) = adopted();
    query_log::write_old_log(&roots.state.path, 9, 50);
    let archive = dir.path().join("backup.tar.gz");
    backup(&roots, Some(archive.clone()), true, None, "0.1.0").unwrap();
    let log = std::fs::read(roots.state.path.join(query_log::FILE)).unwrap();
    let ledger = std::fs::read(roots.state.path.join(state::STATE_FILE)).unwrap();

    let held = std::rc::Rc::new(std::cell::RefCell::new(Vec::<Box<dyn std::any::Any>>::new()));
    let keep = std::rc::Rc::clone(&held);
    STAGED_HOOK.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(move |root: &Path| {
            keep.borrow_mut().push(Box::new(query_log::hold_read(root)));
        }));
    });
    let refused = restore(&roots, &archive, None, true, "0.1.0").expect_err("frames are left");
    assert!(refused.contains("could not be written whole"), "{refused}");
    held.borrow_mut().clear();

    assert!(!state::backup::unfinished(&roots.state.path));
    let after = std::fs::read(roots.state.path.join(query_log::FILE)).unwrap();
    assert_eq!(after, log);
    let after = std::fs::read(roots.state.path.join(state::STATE_FILE)).unwrap();
    assert_eq!(after, ledger);
}

/// A staged log that cannot be opened has no write-ahead log to fold, so the check does not open
/// it again: the note of the probe stands and the restore goes on. A garbage file is
/// `SQLITE_NOTADB`, which the note calls a file this build cannot read. Break: open the file in
/// `settle` before the size of the log, and the check refuses.
#[test]
fn a_staged_log_that_is_not_a_database_gets_its_note_and_the_restore_goes_on() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join(query_log::FILE),
        b"this is not a database, and it is longer than a header of one",
    )
    .unwrap();
    let note = query_log_warning(dir.path()).unwrap().expect("a note");
    assert!(note.contains("not one this build can read"), "{note}");
}

/// Versions are contiguous, so a step that fails leaves the file at the step before it: a
/// migration to version N that fails leaves N-1. The file at 10 with a `client_group` of its own
/// fails migration 11 and stays at 10, which the note of `an_upgrade_that_fails_says_where_the_file_stands`
/// names. Here the migrations are read from a file that went through all of them.
#[test]
fn the_migrations_are_contiguous() {
    let dir = staged_at(9);
    assert_eq!(gate::version(dir.path()).unwrap(), 9);
    let _room = Room::report(dir.path(), Reported::Free(u64::MAX)).unwrap();
    assert_eq!(query_log_warning(dir.path()).unwrap(), None);
    let latest = gate::version(dir.path()).unwrap();
    for version in 9..latest {
        let dir = staged_at(version as usize);
        assert_eq!(gate::version(dir.path()).unwrap(), version);
    }
}

/// The note tells three cases apart, and each names what is true. A log with no room for its
/// upgrade gives the room and the staging folder, and no "copies it once". A migration that
/// failed names the staging folder and the error, and says the restored server tries again.
/// A file this build cannot read keeps its note. Break: send `MigrationFailed` to the arm of
/// an unreadable file, and its note says the file is not one this build can read.
#[test]
fn the_note_of_a_query_log_tells_the_three_failures_apart() {
    let path = || std::path::PathBuf::from("/state/telemetry.sqlite");
    let short = query_log_note(&state::StoreError::NoRoom {
        path: path(),
        needed: 2_000,
        free: 1_000,
    });
    assert!(
        short.contains("needs 2000 bytes free and had 1000 in the staging directory /state,"),
        "{short}"
    );
    assert!(short.contains("upgrades it at its start"), "{short}");
    assert!(!short.contains("copies it once"), "{short}");
    assert!(!short.contains("not one this build can read"), "{short}");

    let failed = query_log_note(&state::StoreError::MigrationFailed {
        path: path(),
        version: 11,
        problem: String::from("database or disk is full"),
        schema: false,
    });
    assert!(
        failed.contains("did not finish in the staging directory /state,"),
        "{failed}"
    );
    assert!(
        failed.contains("migration to version 11 failed"),
        "{failed}"
    );
    assert!(failed.contains("database or disk is full"), "{failed}");
    assert!(
        failed.contains("tries the upgrade again at its start"),
        "{failed}"
    );
    assert!(!failed.contains("not one this build can read"), "{failed}");

    let schema = query_log_note(&state::StoreError::MigrationFailed {
        path: path(),
        version: 11,
        problem: String::from("duplicate column name: client_group"),
        schema: true,
    });
    assert!(schema.contains("not the one its version names"), "{schema}");
    assert!(schema.contains("until you replace that file"), "{schema}");
    assert!(!schema.contains("tries the upgrade again"), "{schema}");

    let full = query_log_note(&state::StoreError::Unopenable {
        path: path(),
        problem: String::from("database or disk is full"),
    });
    assert!(
        full.contains("the open of this archive's query log failed"),
        "{full}"
    );
    assert!(!full.contains("not one this build can read"), "{full}");
    let damaged = query_log_note(&state::StoreError::NotADatabase {
        path: path(),
        problem: String::from("file is not a database"),
    });
    assert!(damaged.contains("not one this build can read"), "{damaged}");

    let other = query_log_note(&state::StoreError::SchemaFromTheFuture {
        path: path(),
        found: 12,
        known: 11,
    });
    assert!(other.contains("not one this build can read"), "{other}");
    assert!(!other.contains("staging directory"), "{other}");
}

/// A staged query log that the check before its upgrade finds damaged gives the note that the
/// restored server sets it aside, and the probe of the restore moves nothing in the staging
/// directory. The note names the damage once, and no path of the staging directory. Break: drop
/// the arm, and the note says that the file is not one this build can read.
#[test]
fn a_damaged_archive_says_that_the_restored_server_sets_it_aside() {
    let dir = tempfile::tempdir().unwrap();
    query_log::testing::damaged_at_nineteen(dir.path(), query_log::testing::Damage::LeafTwice);
    let note = query_log_warning(dir.path()).unwrap().expect("a note");
    assert!(
        note.starts_with(
            "this archive's query log failed the check before its upgrade copies it: "
        ),
        "{note}"
    );
    assert_eq!(note.matches("failed the check").count(), 1, "{note}");
    assert!(
        !note.contains(&dir.path().display().to_string()),
        "no staging path: {note}"
    );
    assert!(
        note.contains("sets this file aside at its start and records into a new log"),
        "{note}"
    );
    assert!(!note.contains("not one this build can read"), "{note}");
    assert!(dir.path().join(query_log::FILE).exists());
    let aside = std::fs::read_dir(dir.path())
        .unwrap()
        .filter_map(Result::ok)
        .any(|entry| entry.file_name().to_string_lossy().contains(".damaged-"));
    assert!(!aside, "the probe of the restore moved nothing");
}
