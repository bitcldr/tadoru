//! The authorizer of the connection of a part: the wall between the parts of the one file.
//!
//! SQLite asks it at the prepare of each statement, once for each action, with the names of the
//! table and of the database. It denies by default, so a statement that names anything outside
//! its list fails at its prepare with `SQLITE_AUTH`, and it costs nothing for each row.
//!
//! An action with no name of a database is a read or a write of `main`: the authorizer denies
//! `ATTACH`, which `VACUUM` uses too, and every `temp` object, so `main` is the only database
//! that a part can reach. The open refuses a connection that sees a temporary object before it
//! installs this, so none can stand in for a table of the part.

use rusqlite::hooks::{AuthAction, AuthContext, Authorization};

use super::{Part, shared_read};

/// What the authorizer of `part` answers to one action. `Deny`, never `Ignore`: an ignored read
/// gives a null in place of the value, which a store would take for a value.
pub(super) fn decide(part: Part, context: &AuthContext<'_>) -> Authorization {
    match allowed(part, context) {
        true => Authorization::Allow,
        false => Authorization::Deny,
    }
}

fn allowed(part: Part, context: &AuthContext<'_>) -> bool {
    let main = context
        .database_name
        .is_none_or(|database| database.eq_ignore_ascii_case("main"));
    match context.action {
        AuthAction::Select
        | AuthAction::Transaction { .. }
        | AuthAction::Savepoint { .. }
        | AuthAction::Function { .. } => true,
        AuthAction::Read { table_name, .. } => {
            main && (part.holds(table_name) || shared_read(table_name))
        }
        AuthAction::Insert { table_name }
        | AuthAction::Update { table_name, .. }
        | AuthAction::Delete { table_name } => main && part.holds(table_name),
        AuthAction::Pragma {
            pragma_name,
            pragma_value,
        } => main && pragma(part, pragma_name, pragma_value),
        // `ATTACH`, `DETACH`, every `CREATE`, `DROP` and `ALTER`, `REINDEX`, `ANALYZE`, a virtual
        // table, a recursive query, and every action that a later SQLite adds.
        _ => false,
    }
}

/// Whether `part` may run the pragma `name` with the argument `value`. SQLite reads the name of a
/// pragma and the name of a table with no regard to the case of their ASCII letters, and gives the
/// argument with its quotes taken off.
fn pragma(part: Part, name: &str, value: Option<&str>) -> bool {
    let named = |pragma: &str| name.eq_ignore_ascii_case(pragma);
    if named("busy_timeout") {
        return true;
    }
    if named("journal_size_limit") {
        return value.is_none();
    }
    if named("foreign_key_check") || named("integrity_check") || named("quick_check") {
        return value.is_some_and(|table| part.holds(table));
    }
    if named("wal_checkpoint") {
        return part.maintains()
            && value.is_some_and(|mode| {
                mode.eq_ignore_ascii_case("TRUNCATE") || mode.eq_ignore_ascii_case("PASSIVE")
            });
    }
    if named("incremental_vacuum") {
        return part.maintains()
            && value.is_none_or(|pages| {
                !pages.is_empty() && pages.bytes().all(|byte| byte.is_ascii_digit())
            });
    }
    false
}
