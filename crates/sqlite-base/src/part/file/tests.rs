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
