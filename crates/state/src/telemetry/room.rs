//! What migration 10 of the query log checks before it copies `queries`
//! (`10-web-console/06-query-log.md`, "The identifier of a row").
//!
//! The copy drops the old table, so an object that depends on it stops the step first. The step
//! does not begin, nothing is written, and the log is off for this run. The next start checks
//! again.

use std::path::Path;

use rusqlite::{Connection, OptionalExtension as _};

use crate::error::StoreError;

/// The migration that copies `queries`.
pub(super) const COPY: u32 = 10;

/// The indexes of `queries` that every build makes, and that the copy makes again.
const OWN_INDEXES: [&str; 3] = ["queries_by_time", "queries_by_client", "queries_by_name"];

/// Prepare the step that makes `version`. Every step but the copy goes on at once.
///
/// `cancelled` says whether a stop gave up on the open. A copy that would roll back anyway does
/// not begin.
///
/// This runs before the transaction of the step, without its lock. So before it refuses, it reads
/// the version again: another opener can have made version 10 meanwhile, and then there is
/// nothing to refuse. It answers `Ok`, and the step, which reads the version again under its
/// lock, finds the work done. Review found a refusal of a file at version 10 (MB-01).
pub(super) fn prepare(
    connection: &Connection,
    path: &Path,
    version: u32,
    cancelled: &dyn Fn() -> bool,
) -> Result<(), StoreError> {
    if version != COPY {
        return Ok(());
    }
    let checked = match cancelled() {
        true => Err(refused(
            path,
            String::from("the stop gave up on the open, so the copy does not begin"),
        )),
        false => dependents(connection, path),
    };
    match checked {
        Err(_) if applied(connection) => Ok(()),
        checked => checked,
    }
}

/// Whether the file is at the version of the copy or past it, as its committed rows say now.
fn applied(connection: &Connection) -> bool {
    connection
        .query_row("SELECT MAX(version) FROM schema_version", [], |row| {
            row.get::<_, Option<u32>>(0)
        })
        .is_ok_and(|version| version.is_some_and(|version| version >= COPY))
}

/// The step of the copy, refused for `problem`. Nothing of the copy is written, and the database
/// stays at version 9.
fn refused(path: &Path, problem: String) -> StoreError {
    StoreError::MigrationFailed {
        path: path.to_path_buf(),
        version: COPY,
        problem,
        // A refusal before the copy began, not a schema that differs from its version. Only the
        // serial witness reads this.
        schema: false,
    }
}

/// Refuse the copy where an object other than the three indexes of every build depends on
/// `queries`: a trigger or an index on it, a view or a trigger whose text names it, a foreign key
/// to it, or a `queries_new` that is there already. No build makes any of them, so each is a hand
/// edit. The drop of the copy would remove it without a word, or leave it pointing at a table that
/// changed. The match on the text is broad, and a refusal names the object.
fn dependents(connection: &Connection, path: &Path) -> Result<(), StoreError> {
    let found: Option<(String, String)> = connection
        .query_row(
            r#"SELECT type, name FROM sqlite_master
                WHERE tbl_name = 'queries' COLLATE NOCASE
                  AND name <> 'queries' COLLATE NOCASE
                  AND NOT (type = 'index' AND name COLLATE NOCASE IN (?1, ?2, ?3))
               UNION ALL
               SELECT type, name FROM sqlite_master
                WHERE type IN ('view', 'trigger') AND tbl_name <> 'queries' COLLATE NOCASE
                  AND sql LIKE '%queries%'
               UNION ALL
               SELECT 'foreign key of table', m.name
                 FROM sqlite_master AS m, pragma_foreign_key_list(m.name) AS f
                WHERE m.type = 'table' AND f."table" = 'queries' COLLATE NOCASE
               UNION ALL
               SELECT type, name FROM sqlite_master WHERE name = 'queries_new' COLLATE NOCASE
               LIMIT 1"#,
            OWN_INDEXES,
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()
        .map_err(|error| refused(path, format!("listing what depends on queries: {error}")))?;
    match found {
        None => Ok(()),
        Some((kind, name)) => Err(refused(
            path,
            format!(
                "{kind} {name} depends on the table queries, and the upgrade would drop or change \
                 it. Remove it, and start the server again"
            ),
        )),
    }
}
