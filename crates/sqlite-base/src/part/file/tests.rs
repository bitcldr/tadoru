//! The steps of the open of a part that a test reaches only from inside: the replace of the file
//! between the read of its header and the open of SQLite, and a step that finds its work done or a
//! newer version under its lock.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::cell::RefCell;

use super::*;

thread_local! {
    /// What runs between the read of the header and the open of SQLite, once, on this thread.
    static BETWEEN: RefCell<Option<Box<dyn FnOnce()>>> = const { RefCell::new(None) };
}

/// The hook of [`open_part`] between its two opens.
pub(super) fn between_the_opens() {
    if let Some(hook) = BETWEEN.with(|between| between.borrow_mut().take()) {
        hook();
    }
}

thread_local! {
    /// The modes of the side files of each open on this thread right after the first reads of
    /// SQLite, before the narrowing that comes after them.
    static FIRST_READ: RefCell<Vec<Vec<(String, u32)>>> = const { RefCell::new(Vec::new()) };
}

/// The hook of [`open_part`] after the first reads of SQLite: it records the mode of each side
/// file that stands.
pub(super) fn after_the_first_read(opened: &Path) {
    use std::os::unix::fs::PermissionsExt as _;

    let modes = super::header::SIDES
        .iter()
        .filter_map(|name| {
            let mode = std::fs::metadata(super::header::side(opened, name)).ok()?;
            Some((String::from(*name), mode.permissions().mode() & 0o777))
        })
        .collect();
    FIRST_READ.with(|seen| seen.borrow_mut().push(modes));
}

/// A file in write-ahead logging with no side file, readable by all, has its mode narrowed before
/// SQLite opens it, so the `-wal` and the `-shm` that SQLite makes at its first read are 0600 from
/// their first moment. No other user can open them while they are readable. Break: narrow only
/// after the first reads, and the side files are 0644 at the hook.
#[test]
fn the_side_files_that_the_first_read_makes_are_never_readable_by_all() {
    use std::os::unix::fs::PermissionsExt as _;

    let (dir, path) = new_root();
    drop(open_part(dir.path(), Part::Auth, &[], Busy::Handled).unwrap());
    assert!(!super::header::side(&path, "-wal").exists());
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    FIRST_READ.with(|seen| seen.borrow_mut().clear());

    drop(open_part(dir.path(), Part::Auth, &[], Busy::Handled).unwrap());
    let seen = FIRST_READ.with(|seen| seen.borrow().clone());
    assert_eq!(
        seen,
        [vec![
            (String::from("-wal"), 0o600),
            (String::from("-shm"), 0o600)
        ]]
    );
}

const STEPS: &[Migration] = &[
    Migration {
        version: 1,
        statements: "CREATE TABLE points (zone TEXT PRIMARY KEY) STRICT",
    },
    Migration {
        version: 2,
        statements: "CREATE TABLE times (zone TEXT REFERENCES points (zone)) STRICT",
    },
];

fn new_root() -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(FILE);
    drop(make(&path).unwrap());
    (dir, path)
}

/// A name replaced between the read of the header and the open of SQLite is refused, even where the
/// new file is a state file too, and the mode of that file stays as it was. Break: drop the compare
/// of the identities, and the open takes the other file and narrows its mode.
#[test]
fn a_name_replaced_between_the_two_opens_is_refused() {
    use std::os::unix::fs::PermissionsExt as _;

    let (dir, path) = new_root();
    let other = dir.path().join("other.sqlite");
    drop(make(&other).unwrap());
    std::fs::set_permissions(&other, std::fs::Permissions::from_mode(0o644)).unwrap();
    let (from, to) = (other.clone(), path.clone());
    BETWEEN.with(|between| {
        *between.borrow_mut() = Some(Box::new(move || std::fs::rename(from, to).unwrap()));
    });

    let refused = open_part(dir.path(), Part::Auth, &[], Busy::Handled).unwrap_err();
    assert!(
        matches!(refused, StoreError::NotTheStateFile { .. }),
        "{refused}"
    );
    let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o644);
}

/// A step that finds under its lock that another opener ran it writes nothing and gives the
/// version it found. Its statements would fail on the table that stands. Break: drop the read
/// under the lock, and the step fails on a table that exists.
#[test]
fn a_step_that_another_opener_ran_is_passed_over_under_its_lock() {
    let (_dir, path) = new_root();
    let connection = Connection::open(&path).unwrap();
    migrate_part(&connection, &path, Part::RecordTimes, STEPS).unwrap();

    let found = apply_step(&connection, &path, Part::RecordTimes, &STEPS[0], 2).unwrap();
    assert_eq!(found, 2);
    assert_eq!(
        version_of(&connection, &path, Part::RecordTimes).unwrap(),
        2
    );
}

/// A step that finds under its lock a version past the build, which a newer opener wrote after the
/// read of the version, writes nothing and refuses. Break: take any version at or past the step
/// for work done, and an older build goes on over a newer schema.
#[test]
fn a_step_that_finds_a_newer_version_under_its_lock_refuses() {
    let (_dir, path) = new_root();
    let connection = Connection::open(&path).unwrap();
    connection
        .execute(
            "INSERT INTO schema_parts (part, version) VALUES ('record_times', 9)",
            [],
        )
        .unwrap();

    let refused = apply_step(&connection, &path, Part::RecordTimes, &STEPS[0], 2).unwrap_err();
    assert!(
        matches!(
            refused,
            StoreError::PartFromTheFuture {
                found: 9,
                known: 2,
                ..
            }
        ),
        "{refused}"
    );
    let tables: i64 = connection
        .query_row(
            "SELECT count(*) FROM sqlite_master WHERE name = 'points'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(tables, 0);
}

/// The check of the foreign keys after a step looks at the tables of the part that stand, so a
/// first step that makes one table of two does not fail on the other. Break: check every table of
/// the list, and the first step fails with "no such table".
#[test]
fn the_check_of_the_keys_passes_over_a_table_that_a_later_step_makes() {
    let (_dir, path) = new_root();
    let connection = Connection::open(&path).unwrap();
    migrate_part(&connection, &path, Part::RecordTimes, &STEPS[..1]).unwrap();
    migrate_part(&connection, &path, Part::RecordTimes, STEPS).unwrap();
    assert_eq!(
        version_of(&connection, &path, Part::RecordTimes).unwrap(),
        2
    );
}

/// A broken key in a table of another part does not stop the migration of this part, and a broken
/// key in a table of this part does. Break: check the keys of the whole file.
#[test]
fn the_check_of_the_keys_reads_the_tables_of_the_part_alone() {
    let (_dir, path) = new_root();
    let connection = Connection::open(&path).unwrap();
    connection
        .execute_batch(
            "PRAGMA foreign_keys = OFF;
             CREATE TABLE accounts (id TEXT PRIMARY KEY);
             CREATE TABLE sessions (account TEXT REFERENCES accounts (id));
             INSERT INTO sessions VALUES ('gone');",
        )
        .unwrap();
    migrate_part(&connection, &path, Part::RecordTimes, STEPS).unwrap();

    let breaks: &[Migration] = &[Migration {
        version: 3,
        statements: "INSERT INTO times VALUES ('gone')",
    }];
    let steps: Vec<Migration> = STEPS
        .iter()
        .chain(breaks)
        .map(|step| Migration {
            version: step.version,
            statements: step.statements,
        })
        .collect();
    let refused = migrate_part(&connection, &path, Part::RecordTimes, &steps).unwrap_err();
    assert!(
        matches!(refused, StoreError::MigrationFailed { version: 3, .. }),
        "{refused}"
    );
    assert_eq!(
        version_of(&connection, &path, Part::RecordTimes).unwrap(),
        2
    );
}

/// The open of an administrator refuses a file of another application id with every byte of the
/// file and of its side files as it was: the read of the header comes before SQLite opens the
/// file, so no statement runs and no log is folded. On the state file it changes nothing of the
/// schema: no write-ahead logging, no migration and no row of `schema_parts`, and no authorizer, so
/// it reads a table of any part. Breaks: open SQLite before the read of the header (the log is
/// folded), set write-ahead logging, or install the authorizer of a part.
#[test]
fn the_open_of_an_administrator_reads_the_header_first_and_changes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(FILE);
    let foreign = Connection::open(&path).unwrap();
    foreign
        .execute_batch(&format!(
            "PRAGMA journal_mode = WAL; {SCHEMA_PARTS_TABLE}; PRAGMA application_id = 7;"
        ))
        .unwrap();
    let wal = super::header::side(&path, "-wal");
    let shm = super::header::side(&path, "-shm");
    let (log, index) = (std::fs::read(&wal).unwrap(), std::fs::read(&shm).unwrap());
    drop(foreign);
    std::fs::write(&wal, &log).unwrap();
    std::fs::write(&shm, &index).unwrap();
    let before = [&path, &wal, &shm].map(|name| std::fs::read(name).unwrap());
    BETWEEN.with(|between| {
        *between.borrow_mut() = Some(Box::new(|| panic!("the open went on to SQLite")));
    });
    let refused = open_administrator(dir.path()).unwrap_err();
    BETWEEN.with(|between| between.borrow_mut().take());
    assert!(
        matches!(&refused, StoreError::NotTheStateFile { problem, .. } if problem.contains("Nothing was changed")),
        "{refused}"
    );
    assert_eq!(
        [&path, &wal, &shm].map(|name| std::fs::read(name).unwrap()),
        before
    );

    let (dir, path) = new_root();
    let connection = open_administrator(dir.path()).unwrap();
    let mode: String = connection
        .query_row("PRAGMA journal_mode", [], |row| row.get(0))
        .unwrap();
    assert_eq!(mode, "delete");
    connection
        .execute_batch("CREATE TABLE accounts (name TEXT); SELECT count(*) FROM accounts;")
        .unwrap();
    let rows: i64 = connection
        .query_row("SELECT count(*) FROM schema_parts", [], |row| row.get(0))
        .unwrap();
    assert_eq!(rows, 0);
    drop(connection);
    assert!(!super::header::side(&path, "-wal").exists());
}

/// The names in `dir`, each with its bytes and its mode.
fn names_in(dir: &Path) -> std::collections::BTreeMap<String, (Vec<u8>, u32)> {
    use std::os::unix::fs::PermissionsExt as _;

    std::fs::read_dir(dir)
        .unwrap()
        .map(|entry| {
            let entry = entry.unwrap();
            let mode = entry.metadata().unwrap().permissions().mode() & 0o777;
            (
                entry.file_name().to_string_lossy().into_owned(),
                (std::fs::read(entry.path()).unwrap(), mode),
            )
        })
        .collect()
}

/// A state file whose part `record_times` holds the zones `a.test` and `b.test` at the version of
/// [`STEPS`], closed, so no side file stands.
fn filled_root() -> (tempfile::TempDir, PathBuf) {
    let (dir, path) = new_root();
    let connection = open_part(dir.path(), Part::RecordTimes, STEPS, Busy::Handled).unwrap();
    connection
        .execute_batch("INSERT INTO points VALUES ('a.test'), ('b.test')")
        .unwrap();
    drop(connection);
    assert!(!super::header::side(&path, "-wal").exists());
    (dir, path)
}

/// The zones of the part `record_times` that `connection` reads.
fn zones(connection: &Connection) -> Vec<String> {
    let mut statement = connection
        .prepare("SELECT zone FROM points ORDER BY zone")
        .unwrap();
    statement
        .query_map([], |row| row.get(0))
        .unwrap()
        .collect::<rusqlite::Result<Vec<_>>>()
        .unwrap()
}

/// The copy of SQLite that this build carries reads a part opened to read alone, refuses its
/// writes, and leaves the bytes and the mode of the file as they were. Beside the file, which is in
/// write-ahead logging, it leaves only an empty `-wal` and a `-shm`, at the mode of the file.
/// Break: open the file to read and write, and the close of the last connection deletes the two.
#[test]
fn a_part_opened_to_read_alone_reads_and_changes_no_byte_of_the_file() {
    let (dir, path) = filled_root();
    let before = std::fs::read(&path).unwrap();

    let (connection, version) = open_part_read_only(dir.path(), Part::RecordTimes, STEPS).unwrap();
    assert_eq!(version, 2);
    assert_eq!(zones(&connection), ["a.test", "b.test"]);
    let refused = connection
        .execute("INSERT INTO points VALUES ('c.test')", [])
        .unwrap_err();
    assert_eq!(
        refused.sqlite_error_code(),
        Some(rusqlite::ErrorCode::ReadOnly),
        "{refused}"
    );
    drop(connection);

    let after = names_in(dir.path());
    assert_eq!(after[FILE], (before, 0o600));
    let sides: Vec<&str> = after
        .keys()
        .map(String::as_str)
        .filter(|name| *name != FILE)
        .collect();
    assert_eq!(sides, ["state.sqlite-shm", "state.sqlite-wal"], "{after:?}");
    assert_eq!(after["state.sqlite-wal"], (Vec::new(), 0o600));
    assert_eq!(after["state.sqlite-shm"].1, 0o600);
}

/// A connection to read alone reaches the tables of its part alone, as one of [`open_part`] does.
/// Break: install no authorizer, and the read of a table of another part goes through.
#[test]
fn a_part_opened_to_read_alone_reaches_its_own_tables_alone() {
    let (dir, _path) = filled_root();
    let (connection, version) = open_part_read_only(dir.path(), Part::Auth, &[]).unwrap();
    assert_eq!(version, 0);
    let refused = connection
        .prepare("SELECT zone FROM points")
        .map(|_| ())
        .unwrap_err();
    assert_eq!(
        refused.sqlite_error_code(),
        Some(rusqlite::ErrorCode::AuthorizationForStatementDenied),
        "{refused}"
    );
}

/// A part past the newest step of the build refuses an open to read alone, and the file stays as
/// it was. Break: drop the compare with the steps, and the open gives the connection.
#[test]
fn a_part_past_the_build_refuses_an_open_to_read_alone() {
    let (dir, path) = filled_root();
    let administrator = open_administrator(dir.path()).unwrap();
    administrator
        .execute(
            "UPDATE schema_parts SET version = 9 WHERE part = 'record_times'",
            [],
        )
        .unwrap();
    drop(administrator);
    let before = std::fs::read(&path).unwrap();

    let refused = open_part_read_only(dir.path(), Part::RecordTimes, STEPS).unwrap_err();
    assert!(
        matches!(
            refused,
            StoreError::PartFromTheFuture {
                found: 9,
                known: 2,
                ..
            }
        ),
        "{refused}"
    );
    assert_eq!(std::fs::read(&path).unwrap(), before);
}

/// A marker of a publication refuses an open to read alone before SQLite opens the file, as it
/// refuses an open of a part. Break: pass over the markers for an open to read alone.
#[test]
fn a_publication_that_waits_refuses_an_open_to_read_alone() {
    for marker in [MARKER, MARKER_NEW] {
        let (dir, _path) = filled_root();
        std::fs::write(dir.path().join(marker), b"").unwrap();
        let refused = open_part_read_only(dir.path(), Part::RecordTimes, STEPS).unwrap_err();
        assert!(
            matches!(refused, StoreError::PublicationPending { .. }),
            "{marker}: {refused}"
        );
    }
}

/// A copy of the state file and of its hot journal, which a write cut short left: the file in
/// rollback-journal mode, as a make leaves it, with the zone `a.test` committed and a write of many
/// more zones whose pages the journal holds. Gives the folder of the copy and its file.
fn hot_journal_image() -> (tempfile::TempDir, PathBuf) {
    let (dir, path) = new_root();
    let live = Connection::open(&path).unwrap();
    migrate_part(&live, &path, Part::RecordTimes, STEPS).unwrap();
    live.execute_batch(
        "INSERT INTO points VALUES ('a.test');
         PRAGMA cache_size = 2;
         BEGIN IMMEDIATE;
         WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 2000)
         INSERT INTO points SELECT printf('%0400d.test', i) FROM n;",
    )
    .unwrap();
    let journal = super::header::side(&path, "-journal");
    assert!(std::fs::metadata(&journal).unwrap().len() > 0);
    let image = tempfile::tempdir().unwrap();
    let copy = image.path().join(FILE);
    std::fs::copy(&path, &copy).unwrap();
    std::fs::copy(&journal, super::header::side(&copy, "-journal")).unwrap();
    drop(live);
    drop(dir);
    (image, copy)
}

/// A hot journal, which only a writer rolls back, refuses an open to read alone, which says to
/// start the server once, and the file and the journal stay as they were. An open of the part
/// rolls it back and reads the zone that was committed. Break: open to read and write, and the
/// open rolls the journal back.
#[test]
fn a_hot_journal_refuses_an_open_to_read_alone() {
    let (image, path) = hot_journal_image();
    let before = names_in(image.path());
    assert!(before.contains_key("state.sqlite-journal"), "{before:?}");

    let refused = open_part_read_only(image.path(), Part::RecordTimes, STEPS).unwrap_err();
    let words = refused.to_string();
    assert!(words.contains("Start the server once"), "{words}");
    assert!(words.contains("no page of it was changed"), "{words}");
    let after = names_in(image.path());
    assert_eq!(after.len(), before.len(), "{after:?}");
    for (name, (bytes, _)) in &before {
        assert_eq!(&after[name].0, bytes, "{name}");
    }

    let connection = open_part(image.path(), Part::RecordTimes, STEPS, Busy::Handled).unwrap();
    assert_eq!(zones(&connection), ["a.test"]);
    drop(connection);
    let _ = path;
}

/// A copy of the state file in write-ahead logging and of its `-wal`, which holds the commit of the
/// zone `c.test` that no checkpoint folded in, with no `-shm`, as a crash leaves them on a disk that
/// kept no shared memory. Gives the folder of the copy and its file.
fn log_image() -> (tempfile::TempDir, PathBuf) {
    log_image_with(false)
}

/// [`log_image`], and where `index`, with a copy of the `-shm` that the writer held at the crash.
fn log_image_with(index: bool) -> (tempfile::TempDir, PathBuf) {
    let (dir, path) = filled_root();
    let live = Connection::open(&path).unwrap();
    live.execute_batch(
        "PRAGMA wal_autocheckpoint = 0;
         INSERT INTO points VALUES ('c.test');",
    )
    .unwrap();
    let log = super::header::side(&path, "-wal");
    assert!(std::fs::metadata(&log).unwrap().len() > 0);
    let image = tempfile::tempdir().unwrap();
    let copy = image.path().join(FILE);
    std::fs::copy(&path, &copy).unwrap();
    std::fs::copy(&log, super::header::side(&copy, "-wal")).unwrap();
    if index {
        let shm = super::header::side(&path, "-shm");
        assert!(std::fs::metadata(&shm).unwrap().len() > 0);
        std::fs::copy(&shm, super::header::side(&copy, "-shm")).unwrap();
    }
    drop(live);
    drop(dir);
    (image, copy)
}

/// A log with frames beside the `-shm` that its writer held at a crash reads whole to a
/// connection to read alone, which folds nothing in: the file and the log keep each byte. The
/// index is the one side file that a reader may change, as it takes its marks of a read there.
/// Break: open to read and write, and the close folds the log into the file.
#[test]
fn a_log_with_the_index_of_a_crash_reads_whole_to_an_open_to_read_alone() {
    let (image, path) = log_image_with(true);
    let file = std::fs::read(&path).unwrap();
    let log = std::fs::read(super::header::side(&path, "-wal")).unwrap();

    let (connection, _) = open_part_read_only(image.path(), Part::RecordTimes, STEPS).unwrap();
    assert_eq!(zones(&connection), ["a.test", "b.test", "c.test"]);
    drop(connection);
    assert_eq!(std::fs::read(&path).unwrap(), file);
    assert_eq!(
        std::fs::read(super::header::side(&path, "-wal")).unwrap(),
        log
    );
    assert!(super::header::side(&path, "-shm").exists());
}

/// A log with frames and no `-shm`, in a folder where SQLite can make one, reads whole to a
/// connection to read alone, which builds the index again and folds nothing in: the file and the
/// log keep each byte. Break: open to read and write, and the close folds the log into the file.
#[test]
fn a_log_with_no_index_reads_whole_to_an_open_to_read_alone() {
    let (image, path) = log_image();
    let file = std::fs::read(&path).unwrap();
    let log = std::fs::read(super::header::side(&path, "-wal")).unwrap();

    let (connection, _) = open_part_read_only(image.path(), Part::RecordTimes, STEPS).unwrap();
    assert_eq!(zones(&connection), ["a.test", "b.test", "c.test"]);
    drop(connection);
    assert_eq!(std::fs::read(&path).unwrap(), file);
    assert_eq!(
        std::fs::read(super::header::side(&path, "-wal")).unwrap(),
        log
    );
}

/// A log with frames and no `-shm`, in a folder where SQLite cannot make one, refuses an open to
/// read alone, which says to start the server once, and the file and the log stay as they were.
/// Root writes every folder, so the test does not run as root. Break: map no error of SQLite to
/// the refusal, and its words do not say how to go on.
#[test]
fn a_log_with_no_index_in_a_folder_that_refuses_writes_refuses_an_open_to_read_alone() {
    use std::os::unix::fs::PermissionsExt as _;

    if rustix::process::geteuid().is_root() {
        return;
    }
    let (image, path) = log_image();
    let before = names_in(image.path());
    std::fs::set_permissions(image.path(), std::fs::Permissions::from_mode(0o500)).unwrap();
    let refused = open_part_read_only(image.path(), Part::RecordTimes, STEPS);
    std::fs::set_permissions(image.path(), std::fs::Permissions::from_mode(0o700)).unwrap();

    let words = refused.unwrap_err().to_string();
    assert!(words.contains("Start the server once"), "{words}");
    let after = names_in(image.path());
    assert_eq!(after.len(), before.len(), "{after:?}");
    for (name, (bytes, _)) in &before {
        assert_eq!(&after[name].0, bytes, "{name}");
    }
    let _ = path;
}

/// An open to read alone narrows a file of a looser mode to 0600 before SQLite reads it, as every
/// open of the file does, so the side files that SQLite makes are 0600 too. Beside the `-wal` and
/// the `-shm` that an earlier open to read alone left, it keeps the names and changes no byte of
/// the file or of the `-wal`. The `-shm` can change, as a reader takes its marks of a read there.
/// Break: narrow nothing in an open to read alone, and the file stays 0640.
#[test]
fn an_open_to_read_alone_narrows_the_modes_and_keeps_every_byte() {
    use std::os::unix::fs::PermissionsExt as _;

    let (dir, path) = filled_root();
    drop(open_part_read_only(dir.path(), Part::RecordTimes, STEPS).unwrap());
    let before = names_in(dir.path());
    assert_eq!(before.len(), 3, "{before:?}");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).unwrap();

    let (connection, _) = open_part_read_only(dir.path(), Part::RecordTimes, STEPS).unwrap();
    assert_eq!(zones(&connection), ["a.test", "b.test"]);
    drop(connection);
    let after = names_in(dir.path());
    assert_eq!(
        after.keys().collect::<Vec<_>>(),
        before.keys().collect::<Vec<_>>()
    );
    for (name, (bytes, mode)) in &after {
        assert_eq!(*mode, before[name].1, "{name}");
        if !name.ends_with("-shm") {
            assert_eq!(*bytes, before[name].0, "{name}");
        }
    }
}

/// The steps of [`STEPS`] and one more, so a part at the version of [`STEPS`] is below them.
const MORE_STEPS: &[Migration] = &[
    Migration {
        version: 1,
        statements: "CREATE TABLE points (zone TEXT PRIMARY KEY) STRICT",
    },
    Migration {
        version: 2,
        statements: "CREATE TABLE times (zone TEXT REFERENCES points (zone)) STRICT",
    },
    Migration {
        version: 3,
        statements: "CREATE TABLE later (zone TEXT) STRICT",
    },
];

/// The names in `dir` with their bytes, the `-shm` left out: the index of a log, where every open
/// to read alone takes its marks.
fn bytes_but_the_index(dir: &Path) -> std::collections::BTreeMap<String, Vec<u8>> {
    names_in(dir)
        .into_iter()
        .filter(|(name, _)| !name.ends_with("-shm"))
        .map(|(name, (bytes, _))| (name, bytes))
        .collect()
}

/// An open of a part that a start made refuses a part below its steps and changes nothing: the
/// file stays in rollback-journal mode with no `-wal`, and keeps each byte. At the newest step it
/// opens and runs no step. Break: run `migrate_part` in it, and the part is made.
#[test]
fn an_open_of_a_made_part_refuses_a_part_below_its_steps_and_changes_nothing() {
    // The part made in rollback-journal mode, as a make leaves the file, with no side file.
    let (dir, path) = new_root();
    let live = Connection::open(&path).unwrap();
    migrate_part(&live, &path, Part::RecordTimes, STEPS).unwrap();
    live.execute_batch("INSERT INTO points VALUES ('a.test'), ('b.test')")
        .unwrap();
    drop(live);
    let before = std::fs::read(&path).unwrap();

    let refused =
        open_part_made(dir.path(), Part::RecordTimes, MORE_STEPS, Busy::Handled).unwrap_err();
    let words = refused.to_string();
    assert!(matches!(refused, StoreError::Refused { .. }), "{words}");
    assert!(words.contains("at version 2"), "{words}");
    assert!(words.contains("Start the server once"), "{words}");
    assert_eq!(std::fs::read(&path).unwrap(), before);
    assert!(!super::header::side(&path, "-wal").exists());
    assert!(!super::header::side(&path, "-journal").exists());

    let connection = open_part_made(dir.path(), Part::RecordTimes, STEPS, Busy::Handled).unwrap();
    assert_eq!(zones(&connection), ["a.test", "b.test"]);
    assert_eq!(
        version_of(&connection, &path, Part::RecordTimes).unwrap(),
        2
    );
}

/// An open of a part that a start made refuses each crash image, of a part below its steps and of
/// a part past the build, in a file with a hot journal and in a file with frames in its log, and
/// the file, its `-journal` and its `-wal` keep each byte. A hot journal refuses as a file that
/// waits for the recovery of a writer. A log reads alone, so the part below refuses with the words
/// of a start, and the part past the build as one. Break: the writable open first, which rolls the
/// journal back or folds the log into the file at its close.
#[test]
fn an_open_of_a_made_part_refuses_a_crash_image_and_changes_nothing() {
    let past: &[Migration] = &STEPS[..1];
    for (image, name) in [
        (hot_journal_image as fn() -> _, "a hot journal"),
        (log_image, "a log"),
    ] {
        for (steps, kind) in [(MORE_STEPS, "below"), (past, "past")] {
            let (image, _path) = image();
            let before = bytes_but_the_index(image.path());
            let refused =
                open_part_made(image.path(), Part::RecordTimes, steps, Busy::Handled).unwrap_err();
            let words = refused.to_string();
            match (name, kind) {
                ("a hot journal", _) => assert!(words.contains("Start the server once"), "{words}"),
                (_, "below") => {
                    assert!(
                        matches!(refused, StoreError::Refused { .. }),
                        "{name}: {words}"
                    );
                }
                _ => assert!(
                    matches!(refused, StoreError::PartFromTheFuture { found: 2, .. }),
                    "{name}: {words}"
                ),
            }
            assert_eq!(
                bytes_but_the_index(image.path()),
                before,
                "{name}, a part {kind}"
            );
        }
    }
}
