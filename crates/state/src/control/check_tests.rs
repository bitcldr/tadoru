//! The check of the ledger at its open, and the one snapshot of a read of the ledger alone.

#![allow(clippy::unwrap_used)]

use std::path::Path;

use rusqlite::Connection;
use tadoru_core::{ChangeOrigin, CommandId, CommandState, Revision, UnixSeconds};

use super::{ControlStore, FILE, JournalPlace};
use crate::error::StoreError;

fn id(name: &str) -> CommandId {
    CommandId::new(name).unwrap()
}

fn api() -> ChangeOrigin {
    ChangeOrigin::Api {
        user: String::from("alice"),
    }
}

/// A ledger at the newest version, closed, with an unfinished command at revision 1, the highest
/// place of a journal and the mark of the witness.
fn ledger() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    let store = ControlStore::open(dir.path()).unwrap();
    store
        .record(&id("c-1"), &api(), "a change", UnixSeconds::new(100))
        .unwrap();
    store
        .record_highest(JournalPlace {
            journal: [3; 16],
            sequence: 1,
        })
        .unwrap();
    store.mark_witness_since(UnixSeconds::new(100)).unwrap();
    store.close().unwrap();
    dir
}

/// The bytes of the ledger in `dir`, each of them: an open sets `auto_vacuum` only where the file
/// holds another mode, so a refused open writes no byte, its header too.
fn bytes(dir: &Path) -> Vec<u8> {
    std::fs::read(dir.join(FILE)).unwrap()
}

/// The open of the ledger in `dir` refuses with damage of `table`, and the file keeps each byte. A
/// read alone refuses it the same way.
fn refused(dir: &Path, table: &str, words: &str) {
    let before = bytes(dir);
    let Err(alone) = ControlStore::open_read_only(dir) else {
        panic!("a damaged ledger read alone, {table}");
    };
    assert!(
        matches!(&alone, StoreError::Unreadable { table: found, .. } if *found == table),
        "{table}: {alone:?}"
    );
    assert!(alone.to_string().contains(words), "{alone}");
    let opened = ControlStore::open(dir);
    let Err(error) = opened else {
        panic!("a damaged ledger opened, {table}");
    };
    assert!(
        matches!(&error, StoreError::Unreadable { table: found, .. } if *found == table),
        "{table}: {error:?}"
    );
    let text = error.to_string();
    assert!(text.contains("of the part control"), "{text}");
    assert!(text.contains(words), "{text}");
    assert_eq!(bytes(dir), before, "{table}: the open changed the file");
}

/// A missing table, a missing column, an extra trigger on a table of the ledger, the text of an
/// index changed, and each kind of object named `schema_parts`: each refuses the open as damage of
/// the schema, with the part named, and the file keeps each byte. Breaks: skip the check, and the
/// open goes on; hold the names of the tables alone, and the column, the trigger and the index
/// pass; pass the objects named `schema_parts`, as the rule of a part does.
#[test]
fn a_changed_schema_refuses_the_open() {
    // An index of `commands` at the newest version, by the ledger itself.
    let index: String = {
        let dir = ledger();
        Connection::open(dir.path().join(FILE))
            .unwrap()
            .query_row(
                "SELECT name FROM sqlite_master
                 WHERE type = 'index' AND tbl_name = 'commands' AND sql IS NOT NULL
                 ORDER BY name LIMIT 1",
                [],
                |row| row.get(0),
            )
            .unwrap()
    };
    let changed_index = format!("DROP INDEX {index}; CREATE INDEX {index} ON commands (summary)");
    for (damage, words) in [
        ("DROP TABLE journal_first_revision", "is missing"),
        ("ALTER TABLE commands DROP COLUMN changes", "with its text"),
        (
            "CREATE TRIGGER extra AFTER INSERT ON journals BEGIN SELECT 1; END",
            "the trigger \"extra\"",
        ),
        (changed_index.as_str(), index.as_str()),
        // The rule of a part passes each object named `schema_parts`, which a ledger of its own
        // never holds: a trigger, a table in another case, and an index.
        (
            "CREATE TRIGGER schema_parts AFTER INSERT ON commands BEGIN SELECT 1; END",
            "the trigger \"schema_parts\"",
        ),
        (
            "CREATE TABLE SCHEMA_PARTS (part TEXT)",
            "the table \"SCHEMA_PARTS\"",
        ),
        (
            "CREATE TABLE schema_parts (part TEXT)",
            "the table \"schema_parts\"",
        ),
        (
            "CREATE INDEX schema_parts ON commands (summary)",
            "the index \"schema_parts\"",
        ),
    ] {
        let dir = ledger();
        Connection::open(dir.path().join(FILE))
            .unwrap()
            .execute_batch(damage)
            .unwrap();
        refused(dir.path(), "sqlite_master", words);
    }
}

/// The schema version of the ledger in `dir`.
fn version(dir: &Path) -> u32 {
    Connection::open(dir.join(FILE))
        .unwrap()
        .query_row("SELECT MAX(version) FROM schema_version", [], |row| {
            row.get(0)
        })
        .unwrap()
}

/// A ledger at version 22 with an index that no version makes refuses the open before a migration
/// runs on it: the file stays at version 22, and keeps each byte, also through a state root under
/// a linked directory. The same ledger with no such index opens, and migrates. Breaks: hold the
/// schema after the migrations alone, and the migrations run on the file and change it before the
/// refusal; open the path as given, so a link in it fails the open and passes the check.
#[test]
fn an_older_ledger_with_a_changed_schema_refuses_before_its_migrations() {
    let older = |extra: &str| {
        let dir = tempfile::tempdir().unwrap();
        let connection = super::open(
            &dir.path().join(FILE),
            super::Durability::Flush,
            &super::MIGRATIONS[..22],
        )
        .unwrap();
        connection.execute_batch(extra).unwrap();
        drop(connection);
        dir
    };
    let dir = older("CREATE INDEX extra ON commands (summary)");
    let before = bytes(dir.path());
    let Err(error) = ControlStore::open(dir.path()) else {
        panic!("an older ledger with an extra index opened");
    };
    assert!(
        matches!(
            &error,
            StoreError::Unreadable {
                table: "sqlite_master",
                ..
            }
        ),
        "{error:?}"
    );
    assert!(error.to_string().contains("the index \"extra\""), "{error}");
    assert_eq!(version(dir.path()), 22);
    assert_eq!(bytes(dir.path()), before, "the open changed the file");

    // The same ledger through a state root under a directory that is a link: the check reads the
    // path that the open takes, so it refuses there too.
    let links = tempfile::tempdir().unwrap();
    let linked = links.path().join("root");
    std::os::unix::fs::symlink(dir.path(), &linked).unwrap();
    let Err(error) = ControlStore::open(&linked) else {
        panic!("an older ledger with an extra index opened through a linked directory");
    };
    assert!(error.to_string().contains("the index \"extra\""), "{error}");
    assert_eq!(version(dir.path()), 22);
    assert_eq!(bytes(dir.path()), before, "the open changed the file");

    let dir = older("");
    ControlStore::open(dir.path()).unwrap().close().unwrap();
    assert!(version(dir.path()) > 22);
}

/// The check before the migrations reads the version and the objects in one snapshot: a migration
/// by another connection between the two reads, from 22 to 23, leaves the check with the objects
/// of 22, which pass. Break: read the two outside one transaction, and the objects of 23 meet the
/// reference of 22.
#[test]
fn the_check_before_the_migrations_reads_one_snapshot() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(FILE);
    drop(super::open(&path, super::Durability::Flush, &super::MIGRATIONS[..22]).unwrap());
    let migrated = path.clone();
    let through_23 = &super::MIGRATIONS[..23];
    super::check::between_for_tests(move || {
        drop(super::open(&migrated, super::Durability::Flush, through_23).unwrap());
    });
    super::check::before_migrations(&path).unwrap();
    assert_eq!(
        version(dir.path()),
        23,
        "the migration ran between the two reads"
    );
}

/// A damaged first page that reads as an empty schema, a leaf with no cells, refuses the open
/// before a migration makes the ledger again over the pages that it lost, and the file keeps each
/// byte. A file of no bytes, and a file with only an empty table of the versions, as a first open
/// that stopped part way leaves it, still open as new. Break: pass a file that reads as new with no
/// check of its pages, and the open goes on to the migrations, which fail on the damaged file with
/// `MigrationFailed` in place of a refusal of the part.
#[test]
fn a_first_page_that_reads_as_an_empty_schema_refuses_the_open() {
    use std::io::{Seek as _, SeekFrom, Write as _};
    let dir = ledger();
    let path = dir.path().join(FILE);
    let mut file = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
    file.seek(SeekFrom::Start(100)).unwrap();
    file.write_all(&[0x0D]).unwrap();
    file.seek(SeekFrom::Start(103)).unwrap();
    file.write_all(&[0, 0]).unwrap();
    file.sync_all().unwrap();
    drop(file);
    let before = bytes(dir.path());
    let Err(error) = ControlStore::open(dir.path()) else {
        panic!("a ledger whose first page lost its schema opened");
    };
    assert!(
        matches!(
            &error,
            StoreError::Unreadable {
                table: "sqlite_master",
                id,
                ..
            } if id == super::check::OF_THE_PART
        ),
        "{error:?}"
    );
    assert_eq!(bytes(dir.path()), before, "the open changed the file");

    let empty = tempfile::tempdir().unwrap();
    std::fs::write(empty.path().join(FILE), b"").unwrap();
    ControlStore::open(empty.path()).unwrap().close().unwrap();
    assert!(version(empty.path()) > 22);

    let stopped = tempfile::tempdir().unwrap();
    Connection::open(stopped.path().join(FILE))
        .unwrap()
        .execute_batch("CREATE TABLE IF NOT EXISTS schema_version (version INTEGER NOT NULL)")
        .unwrap();
    ControlStore::open(stopped.path()).unwrap().close().unwrap();
    assert!(version(stopped.path()) > 22);
}

/// A full ledger whose page 1 is the page 1 of an empty file, which counts one page, passes a check
/// of the file, which visits only the pages that the header counts. The open refuses it before a
/// migration makes the ledger again over the pages past that count, and the file keeps each byte.
/// Break: drop the check of the size of the file.
#[test]
fn a_page_1_of_an_empty_file_over_a_ledger_refuses_the_open() {
    let dir = ledger();
    let path = dir.path().join(FILE);
    let page_size: usize = Connection::open(&path)
        .unwrap()
        .query_row("PRAGMA page_size", [], |row| row.get(0))
        .unwrap();
    let empty = tempfile::tempdir().unwrap();
    let fresh = Connection::open(empty.path().join(FILE)).unwrap();
    fresh
        .execute_batch(&format!(
            "PRAGMA page_size = {page_size}; CREATE TABLE t (a); DROP TABLE t; VACUUM;"
        ))
        .unwrap();
    drop(fresh);
    let first = std::fs::read(empty.path().join(FILE)).unwrap();
    assert_eq!(first.len(), page_size, "an empty file of one page");
    let mut whole = bytes(dir.path());
    assert!(whole.len() > page_size * 2, "a ledger of many pages");
    whole[..page_size].copy_from_slice(&first);
    std::fs::write(&path, &whole).unwrap();
    let check: String = Connection::open(&path)
        .unwrap()
        .query_row("PRAGMA quick_check", [], |row| row.get(0))
        .unwrap();
    assert_eq!(
        check, "ok",
        "the check of the file passes the pages that it counts"
    );
    let before = bytes(dir.path());
    let Err(error) = ControlStore::open(dir.path()) else {
        panic!("a page 1 of an empty file over a ledger opened");
    };
    assert!(
        matches!(
            &error,
            StoreError::Unreadable {
                table: "sqlite_master",
                id,
                ..
            } if id == super::check::OF_THE_PART
        ),
        "{error:?}"
    );
    assert!(
        error
            .to_string()
            .contains("past the 1 that its snapshot counts"),
        "{error}"
    );
    assert_eq!(bytes(dir.path()), before, "the open changed the file");
}

/// Fill the page at `page`, from 1, of the ledger in `dir` with octets that no page of SQLite
/// holds.
fn damage_page(dir: &Path, page: u64) {
    use std::io::{Seek as _, SeekFrom, Write as _};
    let size: u64 = Connection::open(dir.join(FILE))
        .unwrap()
        .query_row("PRAGMA page_size", [], |row| row.get(0))
        .unwrap();
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .open(dir.join(FILE))
        .unwrap();
    file.seek(SeekFrom::Start((page - 1) * size)).unwrap();
    file.write_all(&vec![0xA5; usize::try_from(size).unwrap()])
        .unwrap();
}

/// The root page of the table `table` of the ledger in `dir`.
fn root_of(dir: &Path, table: &str) -> u64 {
    Connection::open(dir.join(FILE))
        .unwrap()
        .query_row(
            "SELECT rootpage FROM sqlite_master WHERE type = 'table' AND name = ?1",
            [table],
            |row| row.get(0),
        )
        .unwrap()
}

/// A damaged page under the rows that a start reads: the unfinished commands, the highest place
/// of a journal, the mark of the witness and the era. Each refuses the open as damage of its
/// table, with the part named, the file keeps each byte, and no open makes the ledger again.
/// Break: skip the reads of the rows in the check, and the open goes on or fails with no damage
/// named.
#[test]
fn a_damaged_page_under_a_row_that_a_start_reads_refuses_the_open() {
    for table in [
        "commands",
        "journal_highest",
        "witness_since",
        "record_change_era",
    ] {
        let dir = ledger();
        let root = root_of(dir.path(), table);
        damage_page(dir.path(), root);
        refused(dir.path(), table, "a damaged page");
        refused(dir.path(), table, "a damaged page");
    }
}

/// A value that the start does not read in a row that it reads refuses the open as damage of the
/// part: a state that this build does not know on an unfinished command, an actor that is no text,
/// a summary that is no UTF-8, and an era of 0, as a damaged byte of the file leaves it. Breaks:
/// skip the decode of the unfinished commands, and the state passes; leave the actor out of the
/// check of the values, and the open fails in its decode with no part named; pass the error of the
/// decode as it comes, and the part is not named; take a value that does not decode as a failure
/// of SQLite, and the summary fails with no part named.
#[test]
fn a_value_that_a_start_does_not_read_refuses_the_open() {
    for case in ["state", "actor", "utf8", "era"] {
        let dir = ledger();
        let connection = Connection::open(dir.path().join(FILE)).unwrap();
        let table = match case {
            "era" => "record_change_era",
            _ => "commands",
        };
        match case {
            "state" => connection
                .execute_batch("UPDATE commands SET state = 'later'")
                .unwrap(),
            "actor" => connection
                .execute_batch("UPDATE commands SET actor = x'00'")
                .unwrap(),
            // Text that is no UTF-8 passes the class of its column, and fails its decode.
            "utf8" => connection
                .execute_batch("UPDATE commands SET summary = CAST(x'ff' AS TEXT)")
                .unwrap(),
            _ => {
                // The trigger that holds the era to moving up goes for the write, and comes back
                // with its own text, so the schema stays as the reference holds it.
                let trigger: String = connection
                    .query_row(
                        "SELECT sql FROM sqlite_master WHERE name = 'record_change_era_moves_up'",
                        [],
                        |row| row.get(0),
                    )
                    .unwrap();
                connection
                    .execute_batch(&format!(
                        "PRAGMA ignore_check_constraints = ON;
                         DROP TRIGGER record_change_era_moves_up;
                         UPDATE record_change_era SET era = 0;
                         {trigger};"
                    ))
                    .unwrap();
            }
        }
        drop(connection);
        let before = bytes(dir.path());
        let Err(error) = ControlStore::open(dir.path()) else {
            panic!("{case}: a value that the start does not read");
        };
        assert!(
            matches!(&error, StoreError::Unreadable { table: found, .. } if *found == table),
            "{case}: {error:?}"
        );
        assert!(
            error.to_string().contains("row of the part control holds"),
            "{case}: {error}"
        );
        if case == "state" || case == "utf8" {
            assert!(error.to_string().contains("in the command c-1"), "{error}");
        }
        if case == "utf8" {
            assert!(
                error
                    .to_string()
                    .contains("a value that this build does not read"),
                "{error}"
            );
        }
        assert_eq!(
            bytes(dir.path()),
            before,
            "{case}: the open changed the file"
        );
    }
}

/// A read of the ledger alone keeps one snapshot for its whole life: a writer beside it changes a
/// command and records another, and commits, and the reads of the store after the commit still
/// show the ledger as of its open. A new read sees the change. Break: no read transaction, and
/// the second read shows the change.
#[test]
fn a_read_alone_keeps_one_snapshot() {
    let dir = tempfile::tempdir().unwrap();
    let writer = ControlStore::open(dir.path()).unwrap();
    writer
        .record(&id("c-1"), &api(), "a change", UnixSeconds::new(100))
        .unwrap();
    let read = ControlStore::open_read_only(dir.path()).unwrap();
    let state = |store: &ControlStore| {
        store
            .by_revision(Revision::new(1))
            .unwrap()
            .map(|row| row.state)
    };
    assert_eq!(state(&read), Some(CommandState::Received));
    writer
        .set_state(
            &id("c-1"),
            CommandState::Activated,
            None,
            UnixSeconds::new(110),
        )
        .unwrap();
    writer
        .record(&id("c-2"), &api(), "another", UnixSeconds::new(120))
        .unwrap();
    assert_eq!(state(&read), Some(CommandState::Received), "the old value");
    assert!(read.by_revision(Revision::new(2)).unwrap().is_none());
    assert_eq!(read.unfinished().unwrap().len(), 1);
    drop(read);
    let again = ControlStore::open_read_only(dir.path()).unwrap();
    assert_eq!(state(&again), Some(CommandState::Activated));
    assert!(again.by_revision(Revision::new(2)).unwrap().is_some());
}

/// Each read of the ledger that ran a transaction of its own now takes a savepoint, so it runs
/// inside the one read transaction of a read alone: the lists of the record changes that are
/// placed and owed, the commands of record changes, a record change by its key and as stored, the
/// newest attempt and the answer of an id, and the commands of the witness, received and by id.
/// Each reads, and a row that a writer adds meanwhile stays out of each. Break: any of them back on
/// a transaction of its own, which SQLite refuses inside another.
#[test]
fn each_read_runs_inside_the_one_transaction_of_a_read_alone() {
    use tadoru_core::Again;
    let dir = ledger();
    let alone = ControlStore::open_read_only(dir.path()).unwrap();
    let writer = ControlStore::open(dir.path()).unwrap();
    writer
        .record(&id("c-2"), &api(), "a change", UnixSeconds::new(200))
        .unwrap();
    let key = super::RecordKey::new([7; 16]);
    assert!(alone.placed_record_changes().unwrap().is_empty());
    assert!(alone.owed_record_changes().unwrap().is_empty());
    assert!(
        alone
            .record_change_commands(&[id("c-1"), id("c-2")])
            .unwrap()
            .is_empty()
    );
    assert!(alone.record_change_of(&key).unwrap().is_none());
    assert!(
        alone
            .stored_record_change(&key, UnixSeconds::new(300))
            .unwrap()
            .is_none()
    );
    assert!(alone.newest_attempt(&id("c-1")).unwrap().is_some());
    assert!(alone.newest_attempt(&id("c-2")).unwrap().is_none());
    assert!(alone.answer_of(&id("c-2"), Again::Never).unwrap().is_none());
    assert!(alone.received_witness_commands().unwrap().is_empty());
    assert!(alone.witness_command([1; 16]).unwrap().is_none());
}

/// A read alone refuses a `-wal` or a `-shm` with a second name, and one that is a link, before
/// SQLite opens the ledger, so it writes nothing through the other name: a read writes the `-shm`
/// and can make the `-wal`. Break: open with no look at the side files, and the read goes on and
/// writes the `-shm` through its second name.
#[test]
fn a_read_alone_refuses_a_side_file_with_a_second_name_or_of_another_kind() {
    for side in ["-wal", "-shm"] {
        let dir = ledger();
        let name = dir.path().join(format!("{FILE}{side}"));
        if !name.exists() {
            std::fs::write(&name, b"").unwrap();
        }
        let elsewhere = tempfile::tempdir().unwrap();
        let other = elsewhere.path().join("other");
        std::fs::hard_link(&name, &other).unwrap();
        let before = std::fs::read(&other).unwrap();
        let Err(error) = ControlStore::open_read_only(dir.path()) else {
            panic!("{side}: a side file with two names read");
        };
        assert!(
            error
                .to_string()
                .contains("has 2 names, so a read of the ledger would write a file outside the state root. Remove"),
            "{side}: {error}"
        );
        assert_eq!(std::fs::read(&other).unwrap(), before, "{side}");

        let dir = ledger();
        let name = dir.path().join(format!("{FILE}{side}"));
        let _ = std::fs::remove_file(&name);
        std::os::unix::fs::symlink(&other, &name).unwrap();
        let Err(error) = ControlStore::open_read_only(dir.path()) else {
            panic!("{side}: a side file that is a link read");
        };
        assert!(
            error
                .to_string()
                .contains("is a link or another kind of file, not a regular file. Move it away"),
            "{side}: {error}"
        );
        assert_eq!(std::fs::read(&other).unwrap(), before, "{side}");
    }
}

/// A row that stands only in the `-wal`, which the writer keeps open so that no checkpoint folds
/// it, reads alone. Break: open the file as `immutable`, which reads the file alone and misses the
/// row.
#[test]
fn a_row_only_in_the_log_reads_alone() {
    let dir = tempfile::tempdir().unwrap();
    // The first open makes the tables, and its close folds them into the file.
    ControlStore::open(dir.path()).unwrap().close().unwrap();
    let writer = ControlStore::open(dir.path()).unwrap();
    writer
        .lock_for_tests()
        .execute_batch("PRAGMA wal_autocheckpoint = 0")
        .unwrap();
    writer
        .record(&id("c-1"), &api(), "a change", UnixSeconds::new(100))
        .unwrap();
    let main: i64 = Connection::open_with_flags(
        format!(
            "file:{}?mode=ro&immutable=1",
            dir.path().join(FILE).display()
        ),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_URI,
    )
    .unwrap()
    .query_row("SELECT count(*) FROM commands", [], |row| row.get(0))
    .unwrap();
    assert_eq!(main, 0, "the row stands in the log alone");
    let read = ControlStore::open_read_only(dir.path()).unwrap();
    assert!(read.by_revision(Revision::new(1)).unwrap().is_some());
    drop(read);
    drop(writer);
}

/// The test helper that sets triggers aside for a write puts each one back with its own text,
/// after a write that passes and after one that fails, so the schema stays as its reference and
/// the open checks it. Breaks: put no trigger back, and the check refuses; put them back only
/// after a write that passes, and the case of the failed write refuses.
#[test]
fn the_triggers_come_back_after_a_write_without_them() {
    for (write, passes) in [
        ("UPDATE record_change_era SET era = era", true),
        ("INSERT INTO no_such_table VALUES (1)", false),
    ] {
        let dir = ledger();
        let connection = Connection::open(dir.path().join(FILE)).unwrap();
        let wrote = ControlStore::without_triggers_for_tests(
            &connection,
            &["record_change_era_moves_up", "record_change_era_stays"],
            write,
        );
        assert_eq!(wrote.is_ok(), passes, "{write}: {wrote:?}");
        super::check::check(&connection).unwrap_or_else(|error| panic!("{write}: {error}"));
        drop(connection);
        ControlStore::open(dir.path()).unwrap();
    }
}

/// A table that the ledger loses fails each statement that names it, on a store that holds it
/// and on a store that opens it after, while the trigger of another table still reaches it. The
/// open passes its check. The drop of the guard gives it back. Breaks: no authorizer at the open,
/// and the store that opens it reads the table; no new authorizer on the store that holds it, and
/// its cached statement reads the table.
#[test]
fn a_lost_table_fails_the_reads_that_name_it() {
    let dir = ledger();
    let store = ControlStore::open(dir.path()).unwrap();
    assert_eq!(store.highest_sequence([3; 16]).unwrap(), Some(1));
    let lost = store.lose_table_for_tests("journal_highest");
    assert!(
        store.highest_sequence([3; 16]).is_err(),
        "the store that holds it"
    );
    drop(store);
    let store = ControlStore::open(dir.path()).unwrap();
    assert!(
        store.highest_sequence([3; 16]).is_err(),
        "a store that opens it"
    );
    drop(lost);
    assert_eq!(store.highest_sequence([3; 16]).unwrap(), Some(1));
    let lost = ControlStore::lose_table_at_for_tests(dir.path(), "journal_highest");
    let store = ControlStore::open(dir.path()).unwrap();
    assert!(
        store.highest_sequence([3; 16]).is_err(),
        "a loss by the root"
    );
    drop(lost);
}

/// The statements of each open run after its check, on each store that opens the ledger while
/// the guard stands, and a `TEMP` trigger among them leaves the schema of the file as it is.
/// Break: run no statement at the open, and the write passes.
#[test]
fn the_statements_of_each_open_run_after_its_check() {
    let dir = ledger();
    let guard = ControlStore::on_each_open_for_tests(
        dir.path(),
        "CREATE TEMP TRIGGER no_highest BEFORE INSERT ON main.journal_highest
         BEGIN SELECT RAISE(ABORT, 'a test refuses the write'); END;",
    );
    let place = JournalPlace {
        journal: [4; 16],
        sequence: 1,
    };
    for _ in 0..2 {
        let store = ControlStore::open(dir.path()).unwrap();
        let refused = store.record_highest(place).unwrap_err().to_string();
        assert!(refused.contains("a test refuses the write"), "{refused}");
    }
    drop(guard);
    ControlStore::open(dir.path())
        .unwrap()
        .record_highest(place)
        .unwrap();
}

/// The reference that the check keeps for a version is the one that the steps of the build make
/// at that version, at the newest version and at an older one, at a first read and at the next.
/// Break: a reference kept by no version, and the older version reads the newest.
#[test]
fn the_kept_reference_is_the_one_that_the_steps_make() {
    let newest = super::MIGRATIONS.iter().map(|m| m.version).max().unwrap();
    for version in [newest, newest - 1, newest] {
        let fresh =
            crate::part_copy::schema::objects(&super::check::reference(version).unwrap(), "main")
                .unwrap();
        assert_eq!(*super::check::wanted(version).unwrap(), *fresh, "{version}");
        assert_eq!(*super::check::wanted(version).unwrap(), *fresh, "{version}");
    }
}

/// The check makes the reference of a version once in a process: once a version is kept, each open
/// and each read alone reads the kept one. Break: no reference kept, and each open makes one.
#[test]
fn an_open_makes_no_reference_once_one_is_kept() {
    let dir = ledger();
    let newest = super::MIGRATIONS.iter().map(|m| m.version).max().unwrap();
    super::check::wanted(newest).unwrap();
    let before = super::check::makes_for_tests();
    for _ in 0..3 {
        ControlStore::open(dir.path()).unwrap().close().unwrap();
        drop(ControlStore::open_read_only(dir.path()).unwrap());
    }
    assert_eq!(super::check::makes_for_tests(), before);
}

/// The check before the migrations of an older ledger reads the kept reference of its version too:
/// once the references of version 22 and of the newest are kept, an open that migrates a ledger at
/// version 22 makes none. Break: the check of an older ledger makes its reference itself.
#[test]
fn an_open_of_an_older_ledger_makes_no_reference_once_one_is_kept() {
    let dir = tempfile::tempdir().unwrap();
    drop(
        super::open(
            &dir.path().join(FILE),
            super::Durability::Flush,
            &super::MIGRATIONS[..22],
        )
        .unwrap(),
    );
    let older = version(dir.path());
    let newest = super::MIGRATIONS.iter().map(|m| m.version).max().unwrap();
    assert!(older < newest, "{older}");
    super::check::wanted(older).unwrap();
    super::check::wanted(newest).unwrap();
    let before = super::check::makes_for_tests();
    ControlStore::open(dir.path()).unwrap().close().unwrap();
    assert_eq!(version(dir.path()), newest, "the open migrated");
    assert_eq!(super::check::makes_for_tests(), before);
}
