//! The hooks of the ledger, which only a test build and a debug build with the feature
//! `test-support` hold. A build without them has the fallbacks of `control.rs`, which do nothing.
//!
//! The hooks damage the ledger in place of a change of its schema, which the check at its open
//! refuses: a write with triggers set aside and put back, a table that the store loses as a rename
//! loses it, and statements that each open runs after its check. A test can also run a command of
//! another store right after an open to read alone takes its snapshot. A take of the connection by
//! a test lifts the guard of the part while it stands, so the test can damage the ledger as a
//! writer that breaks the rules does. A test can fail the next write of `activated`, the next
//! close, or step into the writes of the ledger in the write queue of the process.

use std::ops::{Deref, DerefMut};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use rusqlite::Connection;
use rusqlite::hooks::{AuthAction, AuthContext, Authorization};
use sqlite_base::part::Part;

use super::ControlStore;
use crate::error::StoreError;
use crate::part_lock::Taken;

/// The durability of the make of a ledger for the tests, beside [`open`].
#[cfg(test)]
pub(super) use crate::open::Durability;

/// The make of a ledger at the steps `migrations`, for the tests of the steps of the ledger: where
/// `path` names the state file, the part `control` of a new state file, with every other part at
/// this build, or the part of the file that stands, brought to those steps. Every other path is a
/// database of the ledger alone, as an older build kept it.
#[cfg(test)]
pub(super) fn open(
    path: &Path,
    durability: crate::open::Durability,
    migrations: &[crate::open::Migration],
) -> Result<Connection, StoreError> {
    match path.file_name() == Some(std::ffi::OsStr::new(sqlite_base::part::FILE)) {
        true => crate::state_file::testing::hooks::ledger_with(path, migrations),
        false => crate::open::open(path, durability, migrations),
    }
}

/// The tables that the ledger of a state root lost, each with the number of its guard.
static LOST: Mutex<Vec<(PathBuf, &'static str, u64)>> = Mutex::new(Vec::new());

/// The statements that each open of the ledger of a state root runs, each with the number of its
/// guard.
static ON_OPEN: Mutex<Vec<(PathBuf, String, u64)>> = Mutex::new(Vec::new());

/// The number of the next guard.
static NEXT: AtomicU64 = AtomicU64::new(0);

thread_local! {
    /// What the next open of a ledger to read alone on this thread runs once its snapshot is
    /// taken, such as a command of another store of the file.
    static AFTER_READ_ALONE: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::RefCell::new(None) };
}

/// The ledger of `state_root`, with every link of the root resolved, so each open of one root
/// finds its hooks.
fn key(state_root: &Path) -> PathBuf {
    std::fs::canonicalize(state_root)
        .unwrap_or_else(|_| state_root.to_path_buf())
        .join(crate::state_file::STATE_FILE)
}

/// The ledger of the database `path` of a store.
fn key_of(path: &Path) -> PathBuf {
    key(path.parent().unwrap_or(Path::new(".")))
}

/// While it stands, every statement of a store of its ledger that names its table fails at its
/// prepare, as after a rename of the table. A trigger reads and writes the table as before, as
/// SQLite renames the table in the text of a trigger. The drop gives the table back.
#[must_use = "the table comes back at the drop"]
pub struct LostTable {
    number: u64,
}

impl Drop for LostTable {
    fn drop(&mut self) {
        LOST.lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .retain(|(_, _, number)| *number != self.number);
    }
}

/// While it stands, each open of its ledger with a writer runs its statements after the check,
/// such as a `TEMP` trigger, which stands outside the schema of the file. The drop ends it.
#[must_use = "the statements end at the drop"]
pub struct OnOpen {
    number: u64,
}

impl Drop for OnOpen {
    fn drop(&mut self) {
        ON_OPEN
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .retain(|(_, _, number)| *number != self.number);
    }
}

/// Whether the ledger `key` lost `table`.
fn lost(key: &Path, table: &str) -> bool {
    LOST.lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .iter()
        .any(|(lost, name, _)| lost == key && *name == table)
}

/// Set on `connection` of the ledger `key` the authorizer that refuses the tables that it lost.
/// The set expires every statement that the connection prepared, so a statement cached before
/// the loss is prepared again under it.
fn authorize(connection: &mut Connection, key: PathBuf) -> rusqlite::Result<()> {
    connection.authorizer(Some(move |context: AuthContext<'_>| {
        if context.accessor.is_some() {
            return Authorization::Allow;
        }
        let table = match context.action {
            AuthAction::Read { table_name, .. }
            | AuthAction::Insert { table_name }
            | AuthAction::Update { table_name, .. }
            | AuthAction::Delete { table_name } => table_name,
            _ => return Authorization::Allow,
        };
        match lost(&key, table) {
            true => Authorization::Deny,
            false => Authorization::Allow,
        }
    }))
}

/// Whether the ledger `key` lost a table.
fn any_lost(key: &Path) -> bool {
    LOST.lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .iter()
        .any(|(lost, ..)| lost == key)
}

/// Take the authorizer off `connection`, so a statement of a test runs as on a file with no guard.
fn lift(connection: &mut Connection) -> rusqlite::Result<()> {
    connection.authorizer(None::<fn(AuthContext<'_>) -> Authorization>)
}

/// Set on `connection` of the ledger `key` the authorizer of its open: the guard of the part, or
/// the authorizer of the tables that it lost, which takes the place of the guard.
fn guarded(connection: &mut Connection, key: PathBuf) -> rusqlite::Result<()> {
    match any_lost(&key) {
        true => authorize(connection, key),
        false => Part::Control.guard(connection),
    }
}

/// The hooks of the open of the ledger `path` on `connection`, after its check: at the open of a
/// writer, the statements of each open, with the guard of the part lifted, the authorizer where
/// the ledger lost a table, and at an open to read alone, what a test runs once there.
pub(super) fn opened(
    connection: &mut Connection,
    path: &Path,
    writer: bool,
) -> Result<(), StoreError> {
    let key = key_of(path);
    let failed = |error: rusqlite::Error| StoreError::failed("running a hook of a test", &error);
    let statements: Vec<String> = ON_OPEN
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .iter()
        .filter(|(on, ..)| writer && *on == key)
        .map(|(_, sql, _)| sql.clone())
        .collect();
    if !statements.is_empty() {
        lift(connection).map_err(failed)?;
        let ran = statements
            .iter()
            .try_for_each(|sql| connection.execute_batch(sql));
        guarded(connection, key.clone()).map_err(failed)?;
        ran.map_err(failed)?;
    }
    if any_lost(&key) {
        authorize(connection, key).map_err(failed)?;
    }
    if !writer && let Some(run) = AFTER_READ_ALONE.with(std::cell::RefCell::take) {
        run();
    }
    Ok(())
}

/// The take of the connection of a ledger by a test, with the guard of the part lifted while it
/// stands. The drop sets the authorizer of the open again.
pub(super) struct Unguarded<'a> {
    taken: Taken<'a>,
    key: PathBuf,
}

impl<'a> Unguarded<'a> {
    /// Lift the guard of `taken`, the connection of the ledger `path`.
    ///
    /// # Panics
    ///
    /// Where the authorizer does not come off, which a test build alone meets.
    pub(super) fn of(mut taken: Taken<'a>, path: &Path) -> Self {
        if let Err(error) = lift(&mut taken) {
            panic!("lifting the guard of the ledger for a test: {error}");
        }
        Self {
            taken,
            key: key_of(path),
        }
    }
}

impl Deref for Unguarded<'_> {
    type Target = Connection;

    fn deref(&self) -> &Connection {
        &self.taken
    }
}

impl DerefMut for Unguarded<'_> {
    fn deref_mut(&mut self) -> &mut Connection {
        &mut self.taken
    }
}

impl Drop for Unguarded<'_> {
    fn drop(&mut self) {
        if let Err(error) = guarded(&mut self.taken, self.key.clone()) {
            // A drop in a panic must not panic again.
            if !std::thread::panicking() {
                panic!("setting the guard of the ledger again after a test: {error}");
            }
        }
    }
}

impl ControlStore {
    /// Drop the triggers `triggers` of the ledger on `connection`, run `write`, and make each
    /// trigger again from its own text, whether the write passed or not. So the write plants a
    /// row that the triggers refuse, and the schema stays as the check of the open holds it.
    ///
    /// # Errors
    ///
    /// The error of the write, or else of a read, a drop or a make of a trigger.
    #[doc(hidden)]
    #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
    pub fn without_triggers_for_tests(
        connection: &Connection,
        triggers: &[&str],
        write: &str,
    ) -> rusqlite::Result<()> {
        let mut texts = Vec::new();
        for trigger in triggers {
            let text: String = connection.query_row(
                "SELECT sql FROM sqlite_master WHERE type = 'trigger' AND name = ?1",
                [trigger],
                |row| row.get(0),
            )?;
            texts.push(text);
        }
        let mut dropped = Vec::new();
        let mut set_aside = Ok(());
        for (trigger, text) in triggers.iter().zip(&texts) {
            match connection.execute_batch(&format!("DROP TRIGGER \"{trigger}\"")) {
                Ok(()) => dropped.push(text),
                Err(error) => {
                    set_aside = Err(error);
                    break;
                }
            }
        }
        let wrote = set_aside.and_then(|()| connection.execute_batch(write));
        let mut back = Ok(());
        for text in dropped {
            if let Err(error) = connection.execute_batch(text) {
                back = back.and(Err(error));
            }
        }
        wrote.and(back)
    }

    /// Lose `table` of the ledger of `state_root` for each store that opens it while the guard
    /// stands, as a rename of the table loses it.
    #[doc(hidden)]
    #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
    pub fn lose_table_at_for_tests(state_root: &Path, table: &'static str) -> LostTable {
        let number = NEXT.fetch_add(1, Ordering::Relaxed);
        LOST.lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push((key(state_root), table, number));
        LostTable { number }
    }

    /// Lose `table` of this ledger for this store, and for each store that opens it, while the
    /// guard stands, as a rename of the table loses it.
    ///
    /// # Panics
    ///
    /// Where the authorizer does not take, which a test build alone meets.
    #[doc(hidden)]
    #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
    pub fn lose_table_for_tests(&self, table: &'static str) -> LostTable {
        let key = key_of(&self.path);
        let number = NEXT.fetch_add(1, Ordering::Relaxed);
        LOST.lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push((key.clone(), table, number));
        let guard = LostTable { number };
        if let Err(error) = authorize(&mut self.lock_for_tests(), key) {
            panic!("the authorizer of a lost table: {error}");
        }
        guard
    }

    /// Run `run` once on this thread, right after the next open of a ledger to read alone takes
    /// its snapshot and passes its check, before the open returns.
    #[doc(hidden)]
    #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
    pub fn after_the_next_read_alone_open_for_tests(run: impl FnOnce() + 'static) {
        AFTER_READ_ALONE.with(|after| *after.borrow_mut() = Some(Box::new(run)));
    }

    /// Run `sql` at each open of the ledger of `state_root` after its check, while the guard
    /// stands.
    #[doc(hidden)]
    #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
    pub fn on_each_open_for_tests(state_root: &Path, sql: &str) -> OnOpen {
        let number = NEXT.fetch_add(1, Ordering::Relaxed);
        ON_OPEN
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push((key(state_root), sql.to_string(), number));
        OnOpen { number }
    }
}

/// The databases whose next write of `activated` fails, set by
/// [`ControlStore::fail_next_activation_for_tests`].
static FAIL_ACTIVATION: Mutex<Vec<PathBuf>> = Mutex::new(Vec::new());

impl ControlStore {
    /// The next write of the state `activated` of this ledger fails, as a full disk fails it,
    /// after the revision of the command is in force.
    #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
    pub fn fail_next_activation_for_tests(&self) {
        FAIL_ACTIVATION
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(self.path.clone());
    }
}

/// The failure of a write of `state` that [`ControlStore::fail_next_activation_for_tests`] asked
/// for on the ledger at `path`, once.
pub(super) fn activation_fails(
    path: &Path,
    state: tadoru_core::CommandState,
) -> Result<(), StoreError> {
    if state != tadoru_core::CommandState::Activated {
        return Ok(());
    }
    let mut failing = FAIL_ACTIVATION
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    match failing.iter().position(|failing| failing == path) {
        Some(at) => {
            failing.remove(at);
            Err(StoreError::Failed {
                operation: "setting a command's state",
                problem: String::from("a test fails the write of activated"),
            })
        }
        None => Ok(()),
    }
}

/// The ledgers whose writes of `acts` fail, set by [`ControlStore::fail_acts_for_tests`].
static FAIL_ACTS: Mutex<Vec<PathBuf>> = Mutex::new(Vec::new());

impl ControlStore {
    /// Each write of `acts` of this ledger fails while `fails`, as a full disk fails it.
    #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
    pub fn fail_acts_for_tests(&self, fails: bool) {
        let mut failing = FAIL_ACTS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        failing.retain(|path| path != &self.path);
        if fails {
            failing.push(self.path.clone());
        }
    }
}

/// The failure that [`ControlStore::fail_acts_for_tests`] asked for on the ledger at `path`.
pub(super) fn act_fails(path: &Path) -> Result<(), StoreError> {
    let failing = FAIL_ACTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    match failing.iter().any(|failing| failing == path) {
        true => Err(StoreError::Failed {
            operation: "recording an act",
            problem: String::from("a test fails the writes of the acts"),
        }),
        false => Ok(()),
    }
}

thread_local! {
    /// Set by [`ControlStore::fail_next_close_for_tests`]: the next close on this thread fails.
    static FAIL_NEXT_CLOSE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Whether [`ControlStore::fail_next_close_for_tests`] asked the close on this thread to fail, once.
pub(super) fn close_fails() -> bool {
    FAIL_NEXT_CLOSE.with(|fail| fail.replace(false))
}

impl ControlStore {
    /// The connection, for a test that has to write a row this API cannot.
    ///
    /// Recovery has to cope with rows an earlier version or an interrupted run
    /// left behind, and the only way to test that is to write one.
    ///
    /// A test can hold it beside the connection of another store of the same part, such as a
    /// second connection of the file that watches the writer lock, so it takes the mutex by the
    /// way in of a copy. A second take of the same store still panics. The guard of the part is
    /// off while the take stands, so a test can change the schema or a pragma as a writer that
    /// breaks the rules does, and its drop sets the guard again.
    #[doc(hidden)]
    #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
    pub fn lock_for_tests(&self) -> impl std::ops::DerefMut<Target = Connection> + '_ {
        Unguarded::of(self.connection.take_beside_a_copy(), &self.path)
    }

    /// Stage `id` with `generation` whatever its record holds, for a test that forges a record.
    /// [`ControlStore::stage`] writes a record once, and nothing else in the server writes one.
    #[doc(hidden)]
    #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
    pub fn stage_again_for_tests(&self, id: &tadoru_core::CommandId, generation: &[u8]) {
        let _ = self.lock().execute(
            "UPDATE commands SET state = ?2, generation = ?3 WHERE id = ?1",
            rusqlite::params![
                id.as_str(),
                tadoru_core::CommandState::Staged.label(),
                generation
            ],
        );
    }

    /// Fail the next [`ControlStore::close`] on this thread before its checkpoint, as a checkpoint
    /// that fails does, for a test of a restore that must then refuse before its mark.
    #[doc(hidden)]
    #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
    pub fn fail_next_close_for_tests() {
        FAIL_NEXT_CLOSE.with(|fail| fail.set(true));
    }
}

/// A step of the give-back after migration 23, for the hooks of the tests of the write queue.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum GiveBack {
    /// A chunk of `incremental_vacuum`, which commits.
    Chunk,
    /// A checkpoint that cuts the log.
    Checkpoint,
}

/// The hook of each write of the ledger right after its begin, which the tests of the write queue
/// set.
#[cfg(test)]
pub(super) fn began() {
    super::queue_tests::began();
}

/// The hook of each write of the ledger right before `Ask::write` takes its place in the queue.
#[cfg(test)]
pub(super) fn asking_the_queue() {
    super::queue_tests::asking_the_queue();
}

/// The hook right before the ask of a step of the give-back.
#[cfg(test)]
pub(super) fn asking(step: GiveBack) {
    super::queue_tests::asking(step);
}

/// The hook right after a step of the give-back ended well.
#[cfg(test)]
pub(super) fn gave(step: GiveBack) {
    super::queue_tests::gave(step);
}

/// Outside the tests of this crate, the hooks of the write queue do nothing.
#[cfg(not(test))]
#[inline(always)]
pub(super) fn began() {}

#[cfg(not(test))]
#[inline(always)]
pub(super) fn asking_the_queue() {}

#[cfg(not(test))]
#[inline(always)]
pub(super) fn asking(_: GiveBack) {}

#[cfg(not(test))]
#[inline(always)]
pub(super) fn gave(_: GiveBack) {}

/// What the tests of another crate need of the ledger. Only the feature `test-support` builds it,
/// and only in a build with debug assertions. Only the tests of `tadoru`, `api` and `config` turn
/// the feature on.
#[cfg(all(debug_assertions, feature = "test-support"))]
pub mod testing {
    use std::cell::Cell;
    use std::path::Path;

    use crate::error::StoreError;

    thread_local! {
        static DRAWN: Cell<Option<[u8; 16]>> = const { Cell::new(None) };
    }

    /// Draw `octets` as the random part of the id of each change of records that this thread
    /// starts, or draw at random again with `None`. Two copies of a root then start one change
    /// under one command id, so a test can hold the answer that a start recovers to the answer of a
    /// landing.
    pub fn draw_record_ids(octets: Option<[u8; 16]>) {
        DRAWN.with(|drawn| drawn.set(octets));
    }

    /// The octets that [`draw_record_ids`] set, where it set them.
    pub(crate) fn drawn() -> Option<[u8; 16]> {
        DRAWN.with(Cell::get)
    }

    /// Make the state file of `state_root`, which holds none, with the ledger at its first
    /// `migrations` migrations alone, as an older build left it, and every other part at this
    /// build, and give a connection to the file back. A count past the last takes them all.
    ///
    /// # Errors
    ///
    /// [`StoreError::Refused`] where a state file stands, and the errors of the make and the steps.
    pub fn open_through(
        state_root: &Path,
        migrations: usize,
    ) -> Result<rusqlite::Connection, StoreError> {
        crate::state_file::testing::hooks::ledger_through(state_root, migrations)
    }
}

/// The octets of the id of each change of records that a test of another crate drew on this
/// thread, where it drew them.
#[cfg(all(debug_assertions, feature = "test-support"))]
pub(super) fn drawn() -> Option<[u8; 16]> {
    testing::drawn()
}

/// Without the feature `test-support`, no test draws the ids.
#[cfg(not(all(debug_assertions, feature = "test-support")))]
#[inline(always)]
pub(super) fn drawn() -> Option<[u8; 16]> {
    None
}
