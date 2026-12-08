//! The hooks of a test build that damage the ledger in place of a change of its schema, which the
//! check at its open refuses: a write with triggers set aside and put back, a table that the store
//! loses as a rename loses it, and statements that each open runs after its check.

use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use rusqlite::Connection;
use rusqlite::hooks::{AuthAction, AuthContext, Authorization};

use super::{ControlStore, FILE};
use crate::error::StoreError;

/// The tables that the ledger of a state root lost, each with the number of its guard.
static LOST: Mutex<Vec<(PathBuf, &'static str, u64)>> = Mutex::new(Vec::new());

/// The statements that each open of the ledger of a state root runs, each with the number of its
/// guard.
static ON_OPEN: Mutex<Vec<(PathBuf, String, u64)>> = Mutex::new(Vec::new());

/// The number of the next guard.
static NEXT: AtomicU64 = AtomicU64::new(0);

/// The ledger of `state_root`, with every link of the root resolved, so each open of one root
/// finds its hooks.
fn key(state_root: &Path) -> PathBuf {
    std::fs::canonicalize(state_root)
        .unwrap_or_else(|_| state_root.to_path_buf())
        .join(FILE)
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

/// The hooks of the open of the ledger `path` on `connection`, after its check: the authorizer
/// where the ledger lost a table, and, at the open of a writer, the statements of each open.
pub(super) fn opened(
    connection: &mut Connection,
    path: &Path,
    writer: bool,
) -> Result<(), StoreError> {
    let key = key_of(path);
    let failed = |error: rusqlite::Error| StoreError::failed("running a hook of a test", &error);
    let any_lost = LOST
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .iter()
        .any(|(lost, ..)| *lost == key);
    if any_lost {
        authorize(connection, key.clone()).map_err(failed)?;
    }
    let statements: Vec<String> = ON_OPEN
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .iter()
        .filter(|(on, ..)| writer && *on == key)
        .map(|(_, sql, _)| sql.clone())
        .collect();
    for sql in statements {
        connection.execute_batch(&sql).map_err(failed)?;
    }
    Ok(())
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
