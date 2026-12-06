//! What the tests of another crate need of the state file. Only the feature `test-support` builds
//! it, and the tests of this crate. The make of the file and the opens of a store are in each such
//! build. What breaks a table, holds the lock of the file or hooks a write is only in a build with
//! debug assertions too, so a release build of the tests has none of it.
//!
//! Only a start and a restore make the state file, so a test that opens a part makes the file first
//! as a start does.

use std::path::Path;

#[cfg(any(test, debug_assertions))]
use rusqlite::Connection;
use sqlite_base::part;

use super::StateFileError;
use crate::auth::AuthStore;
pub use crate::auth::older::older_accounts_file;
use crate::error::StoreError;
use crate::witness::SerialWitness;

/// Make the state file of `state_root`, as the open of a start makes it, and close it: the fixture
/// of a state root that a server started on. Where the directory does not stand, it is made first,
/// mode 0700, as a start makes its roots.
///
/// # Errors
///
/// The errors of the make of the directory and of [`super::open_at_start`].
pub fn state_file(state_root: &Path) -> Result<(), StateFileError> {
    use std::os::unix::fs::DirBuilderExt;
    if !state_root.is_dir() {
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(state_root)
            .map_err(|error| StoreError::failed("making the state root", &error))?;
    }
    super::open_at_start(state_root, &mut |_| {}).map(drop)
}

/// The part `auth` of the state file of `state_root`, as a server opens it: the file is made as a
/// start makes it, where it does not stand, and every write goes through the write queue of the
/// process.
///
/// # Errors
///
/// The errors of [`super::open_at_start`] and of the open of a part.
pub fn auth_store(state_root: &Path) -> Result<AuthStore, StateFileError> {
    let mut opened = super::open_at_start(state_root, &mut |_| {})?;
    Ok(opened.auth()?)
}

/// The part `auth` of the state file of `state_root`, as a command of a person opens it: the file
/// is made as a start makes it, where it does not stand, and each write waits on the lock of the
/// file as `tadoru accounts` waits.
///
/// # Errors
///
/// The errors of [`super::open_at_start`] and of the open of a part.
pub fn command_store(state_root: &Path) -> Result<AuthStore, StateFileError> {
    if !super::stands(&state_root.join(part::FILE))? {
        state_file(state_root)?;
    }
    Ok(AuthStore::open(state_root)?)
}

/// The part `serials` of the state file of `state_root`, as the server opens it after the step of
/// the state file: the file is made as a start makes it, where it does not stand, and the part with
/// it, as a first start makes it, with a new lineage. Every write goes through the write queue of
/// the process.
///
/// # Errors
///
/// The errors of [`super::open_at_start`] and of the open of a part.
pub fn witness(state_root: &Path) -> Result<SerialWitness, StateFileError> {
    if !super::stands(&state_root.join(part::FILE))? {
        state_file(state_root)?;
    }
    Ok(SerialWitness::open(state_root)?)
}

/// The copy of the witness of `state_root` that a backup puts in an archive, opened as a restore
/// opens it: the part alone is copied as the second snapshot of a backup copies it, into a folder
/// under `directory`, and that copy into a state file of its own in another folder there.
///
/// # Errors
///
/// [`StoreError::Refused`] where the backup would carry no copy, and the errors of the snapshot
/// and of [`SerialWitness::open_copy`].
pub fn witness_copy(state_root: &Path, directory: &Path) -> Result<SerialWitness, StoreError> {
    let archived = directory.join("archived");
    let file = match super::witness_snapshot(state_root, &archived)? {
        super::WitnessSnapshot::Copied(file) => file,
        other => {
            return Err(StoreError::refused(&format!(
                "the backup carries no copy of the witness: {other:?}"
            )));
        }
    };
    let opened = directory.join("opened");
    std::fs::create_dir_all(&opened)
        .map_err(|error| StoreError::failed("making a place for the copy", &error))?;
    SerialWitness::open_copy(&file, &opened)
}

/// A database of the part `serials` alone at `path`, as an archive carries it, made with the first
/// `steps` steps of the part, so a test writes the copy of an older build by hand on the connection
/// that it gives.
///
/// # Errors
///
/// The errors of the make of the database and of the steps.
#[cfg(test)]
pub(crate) fn witness_part_at(
    path: &Path,
    steps: usize,
) -> Result<rusqlite::Connection, StoreError> {
    let connection = part::make(path)?;
    let steps = crate::witness::MIGRATIONS
        .get(..steps)
        .ok_or_else(|| StoreError::refused(&format!("the part has fewer steps than {steps}")))?;
    part::migrate_part(&connection, path, part::Part::Serials, steps)?;
    Ok(connection)
}

/// The tables that [`break_table`] takes, the ones that the part checks at its open.
#[cfg(any(test, debug_assertions))]
const TABLES: [&str; 4] = crate::auth::TABLES;

/// Rename `table` of the part `auth` of the state file under `state_root`, through a connection of
/// its own, while a store may have it open. Every later read or write of that table fails with a
/// store error. Only `state` touches the file, so a test of the API that needs a store which fails
/// at one step calls this and not SQLite. A name that is not a table of the part is refused, so
/// the call runs one statement on a known table and nothing else.
///
/// # Errors
///
/// [`StoreError::Refused`] for a name that is not a table of the part, and the errors of SQLite.
#[cfg(any(test, debug_assertions))]
pub fn break_table(state_root: &Path, table: &str) -> Result<(), StoreError> {
    if !TABLES.contains(&table) {
        return Err(StoreError::refused(&format!(
            "{table} is not a table of the store"
        )));
    }
    let path = state_root.join(part::FILE);
    let connection =
        Connection::open(&path).map_err(|error| StoreError::unopenable(&path, &error))?;
    connection
        .execute(&format!("ALTER TABLE {table} RENAME TO {table}_broken"), [])
        .map(|_| ())
        .map_err(|error| StoreError::failed("breaking a table", &error))
}

/// A connection of its own that holds the write lock of the state file, as a `tadoru accounts`
/// command holds it in its transaction. Dropped, it gives the lock back.
#[cfg(any(test, debug_assertions))]
#[derive(Debug)]
pub struct WriteHeld(Connection);

#[cfg(any(test, debug_assertions))]
impl Drop for WriteHeld {
    fn drop(&mut self) {
        let _ = self.0.execute_batch("ROLLBACK");
    }
}

/// Take the write lock of the state file under `state_root` on a connection of its own, so a write
/// of a part waits for it, with the lock of that part held.
///
/// # Errors
///
/// The errors of SQLite.
#[cfg(any(test, debug_assertions))]
pub fn hold_writes(state_root: &Path) -> Result<WriteHeld, StoreError> {
    let path = state_root.join(part::FILE);
    let connection =
        Connection::open(&path).map_err(|error| StoreError::unopenable(&path, &error))?;
    connection
        .execute_batch("BEGIN IMMEDIATE")
        .map_err(|error| StoreError::failed("holding the write lock", &error))?;
    Ok(WriteHeld(connection))
}

/// A point of a write of the state file where a test runs a hook once, on the thread of the write.
#[cfg(any(test, debug_assertions))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WritePoint {
    /// In a write of the times of records, after its rows and before its commit: the lock of the
    /// file is held.
    TimesBeforeCommit,
    /// In a write of an account command, at the first time that the begin of its transaction
    /// finds the lock of the file held by another writer, as SQLite tells it: the command waits
    /// from there.
    CommandBusy,
}

/// The hooks that wait for their point, by point, on this thread.
#[cfg(any(test, debug_assertions))]
type Hooks = Vec<(WritePoint, Box<dyn FnOnce()>)>;

#[cfg(any(test, debug_assertions))]
thread_local! {
    static HOOKS: std::cell::RefCell<Hooks> = const { std::cell::RefCell::new(Vec::new()) };
}

/// Run `hook` once, at the next `point` that a write on this thread reaches.
#[cfg(any(test, debug_assertions))]
pub fn at_the_next(point: WritePoint, hook: impl FnOnce() + 'static) {
    HOOKS.with(|hooks| hooks.borrow_mut().push((point, Box::new(hook))));
}

/// The write on this thread reached `point`: run the first hook that waits for it.
#[cfg(any(test, debug_assertions))]
pub(crate) fn reached(point: WritePoint) {
    let hook = HOOKS.with(|hooks| {
        let mut hooks = hooks.borrow_mut();
        let found = hooks.iter().position(|(at, _)| *at == point)?;
        Some(hooks.remove(found).1)
    });
    if let Some(hook) = hook {
        hook();
    }
}

#[cfg(any(test, debug_assertions))]
thread_local! {
    /// Where a hook waits for [`WritePoint::CommandBusy`]: when the begin started, and how long the
    /// command waits for the lock of the file.
    static WAITING: std::cell::Cell<Option<(std::time::Instant, std::time::Duration)>> =
        const { std::cell::Cell::new(None) };
}

/// Before the begin of a write of a command on `connection`, which waits up to `wait`: where a hook
/// waits for [`WritePoint::CommandBusy`] on this thread, a handler of SQLite in place of its busy
/// timeout, which runs the hook at the first busy answer and then waits as the timeout waits, up
/// to `wait`. It says whether it put the handler in place.
#[cfg(any(test, debug_assertions))]
pub(crate) fn watch_busy(connection: &mut Connection, wait: std::time::Duration) -> bool {
    let hooked = HOOKS.with(|hooks| {
        hooks
            .borrow()
            .iter()
            .any(|(at, _)| *at == WritePoint::CommandBusy)
    });
    if !hooked {
        return false;
    }
    WAITING.with(|waiting| waiting.set(Some((std::time::Instant::now(), wait))));
    connection.busy_handler(Some(busy)).is_ok()
}

/// After the write: the busy timeout of `wait` again, where [`watch_busy`] put its handler in
/// place.
#[cfg(any(test, debug_assertions))]
pub(crate) fn unwatch_busy(connection: &mut Connection, watched: bool, wait: std::time::Duration) {
    if watched {
        WAITING.with(|waiting| waiting.set(None));
        let _ = connection.busy_timeout(wait);
    }
}

/// The handler of [`watch_busy`]: `tries` is how many times SQLite called it for this begin.
#[cfg(any(test, debug_assertions))]
fn busy(tries: i32) -> bool {
    if tries == 0 {
        reached(WritePoint::CommandBusy);
    }
    let Some((began, wait)) = WAITING.with(std::cell::Cell::get) else {
        return false;
    };
    if began.elapsed() >= wait {
        return false;
    }
    std::thread::sleep(std::time::Duration::from_millis(1));
    true
}
