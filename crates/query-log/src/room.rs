//! What migration 10 of the query log checks before it copies `queries`,
//! what migration 11 checks
//! before it folds the names that builds since migration 10 wrote in mixed case, and what
//! migration 18 checks before it copies the types and the codes of the hours.
//!
//! The copy drops the old table, so an object that depends on it stops the step first. The copy
//! needs about twice the table in free space, so too little stops it too. Either way the step does
//! not begin, nothing is written, and the log is off for this run. The next start checks again.
//!
//! The check does not cover the temporary files that the sort of an index can write past the page
//! cache. SQLite puts them in `SQLITE_TMPDIR`, `TMPDIR`, `/var/tmp`, `/usr/tmp` or `/tmp`, which
//! can be another file system. The manual says so, and how to move them.
//!
//! After the copy, [`give_back`] gives the free pages of the old table back to the file system,
//! before the log is ready. The prune gives free pages back with it too.

use std::path::Path;
use std::time::Duration;

use rusqlite::{Connection, OptionalExtension as _};

pub(super) mod redaction;

use super::upkeep::Deadline;
use crate::error::StoreError;

/// The target of the events here. It is fixed, so that a move of the module keeps the target that
/// `manual/server/observability.md` names.
const TARGET: &str = "state::telemetry::room";

/// The migration that copies `queries`.
pub(super) const COPY: u32 = 10;

/// The migration that folds the names of `queries` to lower case in place.
pub(super) const FOLD: u32 = 11;

/// The migration that builds `queries_by_duration`, the index of the sort by time taken.
pub(super) const INDEX: u32 = 12;

/// The migration that copies `stats_qtypes` and `stats_rcodes` into tables without a rowid.
pub(super) const TALLIES: u32 = 18;

/// The migration that copies `queries` again, with each address as its bytes and two indexes fewer.
pub(super) const COMPACT: u32 = 20;

/// The migrations that copy a table whole. The open checks the file before the first of them that
/// is pending (`damage.rs`), and a test holds each copy of `MIGRATIONS` to this list.
pub(super) const WHOLE_COPIES: [u32; 3] = [COPY, TALLIES, COMPACT];

/// The trees of the two tables that migration 18 copies, as `dbstat` names them.
const TALLY_TREES: [&str; 4] = [
    "stats_qtypes",
    "sqlite_autoindex_stats_qtypes_1",
    "stats_rcodes",
    "sqlite_autoindex_stats_rcodes_1",
];

/// The bytes that one entry of `queries_by_duration` can take in the file, at most. An entry holds
/// three integers of up to 8 bytes each, a record header of 4 and a cell header of 2, and its
/// pointer in the page of 2: 32 bytes. Twice that covers leaves that are half full, and the
/// interior pages above them.
pub(super) const INDEX_BYTES_PER_ROW: u64 = 64;

/// The pages that the fold of one row can write, past the pages of its text: the leaf of the
/// table, the last page of its overflow, the two leaves of `queries_by_name` that its old and its
/// new key sit in, and a split of the new one with its parent.
const FOLD_PAGES_PER_ROW: u64 = 6;

/// The bytes of a row past its text: the header of its record and its numbers.
const ROW_OVERHEAD: u64 = 64;

/// The bytes of one frame of the write-ahead log past its page.
const FRAME_HEADER: u64 = 24;

/// Free space past twice the table and its indexes: the schema, the pointer map, the sequence and
/// rounding.
pub(super) const ROOM_MARGIN: u64 = 8 * 1024 * 1024;

/// The indexes of `queries` that every build makes, and that the copy of version 10 makes again.
const OWN_INDEXES: [&str; 3] = ["queries_by_time", "queries_by_client", "queries_by_name"];

/// The indexes of `queries` at version 19, which the copy of version 20 drops with its table.
const INDEXES_AT_19: [&str; 4] = [
    "queries_by_time",
    "queries_by_client",
    "queries_by_name",
    "queries_by_duration",
];

/// Prepare the step that makes `version`. Every step but the copy and the fold goes on at once.
///
/// `cancelled` says whether a stop gave up on the open. A copy or a fold that would roll back
/// anyway does not begin.
///
/// This runs before the transaction of the step, without its lock. So before it refuses, it reads
/// the version again: another opener can have made the version meanwhile, and then there is nothing
/// to refuse. It answers `Ok`, and the step, which reads the version again under its lock, finds
/// the work done. Review found a refusal of a file at version 10.
pub(super) fn prepare(
    connection: &Connection,
    path: &Path,
    version: u32,
    cancelled: &dyn Fn() -> bool,
) -> Result<(), StoreError> {
    let checked = match version {
        COPY if cancelled() => Err(refused(
            path,
            COPY,
            String::from("the stop gave up on the open, so the copy does not begin"),
        )),
        COPY => dependents(connection, path, COPY, &OWN_INDEXES)
            .and_then(|()| room(connection, path, COPY, &OWN_INDEXES)),
        FOLD if cancelled() => Err(refused(
            path,
            FOLD,
            String::from("the stop gave up on the open, so the fold does not begin"),
        )),
        FOLD => fold_room(connection, path),
        INDEX if cancelled() => Err(refused(
            path,
            INDEX,
            String::from("the stop gave up on the open, so the index does not begin"),
        )),
        INDEX => index_room(connection, path),
        TALLIES if cancelled() => Err(refused(
            path,
            TALLIES,
            String::from("the stop gave up on the open, so the copy of the tallies does not begin"),
        )),
        TALLIES => tallies_room(connection, path),
        COMPACT if cancelled() => Err(refused(
            path,
            COMPACT,
            String::from("the stop gave up on the open, so the copy does not begin"),
        )),
        COMPACT => dependents(connection, path, COMPACT, &INDEXES_AT_19)
            .and_then(|()| room(connection, path, COMPACT, &INDEXES_AT_19)),
        _ => return Ok(()),
    };
    match checked {
        Err(_) if applied(connection, version) => Ok(()),
        checked => {
            if matches!(checked, Err(StoreError::NoRoom { .. })) {
                super::admit::writer::note_refused_step(version);
            }
            checked
        }
    }
}

/// Whether the file is at `version` or past it, as its committed rows say now.
pub(super) fn applied(connection: &Connection, version: u32) -> bool {
    connection
        .query_row("SELECT MAX(version) FROM schema_version", [], |row| {
            row.get::<_, Option<u32>>(0)
        })
        .is_ok_and(|found| found.is_some_and(|found| found >= version))
}

/// The step that makes `version`, refused for `problem`. Nothing of the step is written, and the
/// database stays at the version before it.
fn refused(path: &Path, version: u32, problem: String) -> StoreError {
    StoreError::MigrationFailed {
        path: path.to_path_buf(),
        version,
        problem,
        // A refusal before the copy began, not a schema that differs from its version. Only the
        // serial witness reads this.
        schema: false,
    }
}

/// Refuse the copy that makes `version` where an object other than `own`, the indexes of every
/// build, depends on `queries`: a trigger or an index on it, a view or a trigger whose text names it, a foreign key
/// to it, or a `queries_new` that is there already. No build makes any of them, so each is a hand
/// edit. The drop of the copy would remove it without a word, or leave it pointing at a table that
/// changed. The match on the text is broad, and a refusal names the object.
fn dependents(
    connection: &Connection,
    path: &Path,
    version: u32,
    own: &[&str],
) -> Result<(), StoreError> {
    let marks = vec!["?"; own.len()].join(", ");
    let found: Option<(String, String)> = connection
        .query_row(
            &format!(
                r#"SELECT type, name FROM sqlite_master
                WHERE tbl_name = 'queries' COLLATE NOCASE
                  AND name <> 'queries' COLLATE NOCASE
                  AND NOT (type = 'index' AND name COLLATE NOCASE IN ({marks}))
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
               LIMIT 1"#
            ),
            rusqlite::params_from_iter(own),
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()
        .map_err(|error| {
            refused(
                path,
                version,
                format!("listing what depends on queries: {error}"),
            )
        })?;
    match found {
        None => Ok(()),
        Some((kind, name)) => Err(refused(
            path,
            version,
            format!(
                "{kind} {name} depends on the table queries, and the upgrade would drop or change \
                 it. Remove it, and start the server again"
            ),
        )),
    }
}

/// Refuse the copy that makes `version` where the file system of the database has less free space
/// than it needs. `own` are the indexes of `queries` before the copy.
fn room(
    connection: &Connection,
    path: &Path,
    version: u32,
    own: &[&str],
) -> Result<(), StoreError> {
    let any: bool = connection
        .query_row("SELECT EXISTS (SELECT 1 FROM queries)", [], |row| {
            row.get(0)
        })
        .map_err(|error| refused(path, version, format!("reading queries: {error}")))?;
    // A table with no row copies in milliseconds. A new file and almost every test end here.
    if !any {
        return Ok(());
    }

    // The write-ahead log first, so a log left by a crash in an earlier copy gives its space
    // back before the measure.
    let Some(free) = measured_free(connection, path, version)? else {
        return Ok(());
    };

    // The live pages of the whole file first, a bound that reads no row. The statistics can be
    // large, so where that bound does not fit, the exact size of the table and its indexes.
    let bound = live_bound(
        pragma(connection, path, version, "page_count")?,
        pragma(connection, path, version, "freelist_count")?,
        pragma(connection, path, version, "page_size")?,
    );
    let mut needed = bound.map_or(u64::MAX, needed_for);
    if needed > free {
        needed = needed_for(table_bytes(connection, path, version, own)?);
    }
    match version {
        COPY => tracing::info!(target: TARGET,
            needed,
            free,
            "the query log copies its rows once, to give each one an identifier"
        ),
        _ => tracing::info!(target: TARGET,
            needed,
            free,
            "the query log copies its rows once, to keep each address as its bytes"
        ),
    }
    if needed > free {
        return Err(StoreError::NoRoom {
            path: path.to_path_buf(),
            needed,
            free,
        });
    }
    Ok(())
}

/// The free space of the file system of the database, after a checkpoint, or `None` where it
/// cannot be read, and the step goes on without the check. A write-ahead log that the checkpoint
/// leaves gets no credit: the step can append to it.
///
/// In memory it is the smaller of the free room of the mount and the room less what the store takes
/// now (`telemetry::admit`), and a measure that fails refuses the step of `version` rather than
/// letting it run unchecked on a shared `/run`.
fn measured_free(
    connection: &Connection,
    path: &Path,
    version: u32,
) -> Result<Option<u64>, StoreError> {
    match checkpoint_now(connection, path) {
        Checkpointed::Truncated => {}
        Checkpointed::Held { wal_bytes } | Checkpointed::Failed { wal_bytes } => {
            tracing::debug!(target: TARGET,
                wal_bytes,
                "the query log's write-ahead log is not folded in, so its space does not count as free"
            )
        }
    }
    let mount = free_bytes(path);
    if let Some(room) = super::admit::writer::room() {
        return match super::admit::free_for_a_step(connection, path, room, mount.ok()) {
            Ok(free) => Ok(Some(free)),
            Err(unmeasured) => {
                let error = refused(
                    path,
                    version,
                    format!(
                        "the room of the query log in memory could not be measured: {unmeasured}"
                    ),
                );
                super::admit::writer::note_unmeasured(unmeasured);
                Err(error)
            }
        };
    }
    match mount {
        Ok(free) => Ok(Some(free)),
        Err(error) => {
            tracing::warn!(target: TARGET,
                %error,
                "could not read the free space of the state root, so the upgrade of the query log \
                 runs without the check"
            );
            Ok(None)
        }
    }
}

/// Refuse the copy of migration 18 where the file system of the database has less free space than
/// it needs: twice the pages of the two tables and their indexes, and the margin, as for the copy of
/// migration 10. The new tables and the write-ahead log of the step take that much at most before
/// the old ones go. Tables with no row copy in milliseconds, and are not measured.
fn tallies_room(connection: &Connection, path: &Path) -> Result<(), StoreError> {
    let any: bool = connection
        .query_row(
            "SELECT EXISTS (SELECT 1 FROM stats_qtypes) OR EXISTS (SELECT 1 FROM stats_rcodes)",
            [],
            |row| row.get(0),
        )
        .map_err(|error| refused(path, TALLIES, format!("reading the tallies: {error}")))?;
    if !any {
        return Ok(());
    }
    let Some(free) = measured_free(connection, path, TALLIES)? else {
        return Ok(());
    };
    let bytes: i64 = connection
        .query_row(
            "SELECT COALESCE(SUM(pgsize), 0) FROM dbstat
              WHERE aggregate = 1 AND name IN (?1, ?2, ?3, ?4)",
            TALLY_TREES,
            |row| row.get(0),
        )
        .map_err(|error| refused(path, TALLIES, format!("measuring the tallies: {error}")))?;
    let needed = needed_for(bytes.unsigned_abs());
    tracing::info!(target: TARGET,
        needed,
        free,
        "the query log copies the types and the codes of its hours once, into tables without a rowid"
    );
    if needed > free {
        return Err(StoreError::NoRoom {
            path: path.to_path_buf(),
            needed,
            free,
        });
    }
    Ok(())
}

/// Refuse the fold of migration 11 where the file system of the database has less free space
/// than it can need.
///
/// One read of the table finds the rows whose name is not in lower case, and the bytes of their
/// text. A log with none, which is every log that a release wrote and every log that migration 10
/// just copied, is not measured: the fold writes nothing there.
///
/// The fold writes each page that it changes to the write-ahead log, and the checkpoint after it
/// grows the file by the pages that it added. So the room is the lesser of two bounds, and the
/// margin past it:
///
/// - the pages that the rows can write: [`FOLD_PAGES_PER_ROW`] each, and the pages of their text
///   twice over, for the overflow pages of a long row that SQLite writes again whole.
/// - twice the live pages of the file. One transaction writes a page to the log once, so the log
///   holds at most each live page and each new one. The new pages are splits of
///   `queries_by_name`, which is smaller than the table, because each of its entries holds less
///   than the row that it points at.
fn fold_room(connection: &Connection, path: &Path) -> Result<(), StoreError> {
    let (rows, text): (i64, i64) = connection
        .query_row(
            "SELECT COUNT(*), COALESCE(SUM(
                    length(CAST(COALESCE(client, '') AS BLOB))
                  + length(CAST(name AS BLOB))
                  + length(CAST(source AS BLOB))
                  + length(CAST(COALESCE(upstream, '') AS BLOB))
                  + length(CAST(COALESCE(dnssec, '') AS BLOB))
                  + length(CAST(COALESCE(block_group, '') AS BLOB))
                  + length(CAST(COALESCE(block_list, '') AS BLOB))
                  + length(CAST(COALESCE(block_rule, '') AS BLOB))
                  + length(CAST(COALESCE(block_name, '') AS BLOB))
                  + length(CAST(COALESCE(chain, '') AS BLOB))
                  + length(CAST(policy AS BLOB))
                  + length(CAST(COALESCE(client_name, '') AS BLOB))
                  + length(CAST(COALESCE(block_origin, '') AS BLOB))
                  + length(CAST(COALESCE(extended_errors, '') AS BLOB))
                  + length(CAST(COALESCE(via, '') AS BLOB))
                  + length(CAST(kind AS BLOB))), 0)
               FROM queries WHERE name <> lower(name)",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .map_err(|error| refused(path, FOLD, format!("reading queries: {error}")))?;
    // No row to fold, so the step changes the schema alone.
    if rows == 0 {
        return Ok(());
    }
    let (rows, text) = (rows.unsigned_abs(), text.unsigned_abs());

    let Some(free) = measured_free(connection, path, FOLD)? else {
        return Ok(());
    };
    let page_size = pragma(connection, path, FOLD, "page_size")?;
    let needed = fold_needed(
        rows,
        text,
        page_size,
        live_bound(
            pragma(connection, path, FOLD, "page_count")?,
            pragma(connection, path, FOLD, "freelist_count")?,
            page_size,
        ),
    );
    tracing::info!(target: TARGET,
        rows,
        needed,
        free,
        "the query log writes the names of these rows in lower case once"
    );
    if needed > free {
        return Err(StoreError::NoRoom {
            path: path.to_path_buf(),
            needed,
            free,
        });
    }
    Ok(())
}

/// Refuse the index of migration 12 where the file system of the database has less free space
/// than it can need.
///
/// The rows are counted, a read of the smallest index and no row: a bound from the span of the ids
/// counted the gaps that pruning leaves, and refused a log whose index fits. Each row takes
/// [`INDEX_BYTES_PER_ROW`] at most. The new pages go to the write-ahead log first, each with the
/// header of its frame. The checkpoint after the step moves them into the file, which reuses its
/// free pages first and grows by the rest. So the room is the pages in the log, the growth of the
/// file past its free pages, and the margin. The temporary files of the sort that builds the index
/// are not counted: SQLite writes them past its page cache, in `SQLITE_TMPDIR` or `TMPDIR`. A full
/// disk there fails the step, which rolls back, and the next start builds it again.
fn index_room(connection: &Connection, path: &Path) -> Result<(), StoreError> {
    let rows: i64 = connection
        .query_row("SELECT COUNT(*) FROM queries", [], |row| row.get(0))
        .map_err(|error| refused(path, INDEX, format!("reading queries: {error}")))?;
    // A table with no row builds its index in milliseconds.
    if rows <= 0 {
        return Ok(());
    }
    let Some(free) = measured_free(connection, path, INDEX)? else {
        return Ok(());
    };
    let needed = index_needed(
        rows.unsigned_abs(),
        pragma(connection, path, INDEX, "page_size")?,
        pragma(connection, path, INDEX, "freelist_count")?,
    );
    tracing::info!(target: TARGET,
        rows,
        needed,
        free,
        "the query log builds the index of the sort by time taken once"
    );
    if needed > free {
        return Err(StoreError::NoRoom {
            path: path.to_path_buf(),
            needed,
            free,
        });
    }
    Ok(())
}

/// The free space that the index of `rows` rows needs, in a file of pages of `page_size` bytes
/// that holds `free_pages` free pages already.
pub(super) fn index_needed(rows: u64, page_size: u64, free_pages: u64) -> u64 {
    let page_size = page_size.max(1);
    let index = rows.saturating_mul(INDEX_BYTES_PER_ROW);
    let logged = index
        .div_ceil(page_size)
        .saturating_mul(page_size.saturating_add(FRAME_HEADER));
    let grown = index.saturating_sub(free_pages.saturating_mul(page_size));
    logged.saturating_add(grown).saturating_add(ROOM_MARGIN)
}

/// The free space that the fold of `rows` rows, with `text` bytes of text between them, needs in a
/// file of `live` bytes of live pages of `page_size` bytes. Where `live` is unknown, the bound of
/// the rows alone.
fn fold_needed(rows: u64, text: u64, page_size: u64, live: Option<u64>) -> u64 {
    let frame = page_size.saturating_add(FRAME_HEADER);
    let written = rows
        .saturating_mul(FOLD_PAGES_PER_ROW)
        .saturating_mul(frame)
        .saturating_add(
            text.saturating_add(rows.saturating_mul(ROW_OVERHEAD))
                .saturating_mul(2),
        );
    let whole = live.map_or(u64::MAX, |live| {
        (live / page_size.max(1))
            .saturating_mul(frame)
            .saturating_mul(2)
    });
    written.min(whole).saturating_add(ROOM_MARGIN)
}

/// The free space that a copy of `size` bytes needs. The copy writes its pages to the write-ahead
/// log, and the checkpoint after it grows the file by them while the log still holds them.
fn needed_for(size: u64) -> u64 {
    size.saturating_mul(2).saturating_add(ROOM_MARGIN)
}

/// A number from a pragma, or the refusal of the step that makes `version` where it cannot be read.
/// Read as 0, a failed pragma made the bound 0, and the copy went on unchecked. Review found it.
fn pragma(
    connection: &Connection,
    path: &Path,
    version: u32,
    name: &str,
) -> Result<u64, StoreError> {
    connection
        .query_row(&format!("PRAGMA {name}"), [], |row| row.get::<_, i64>(0))
        .map(i64::unsigned_abs)
        .map_err(|error| refused(path, version, format!("reading {name}: {error}")))
}

/// The pages of the file that hold data, in bytes: a bound on the table and its indexes that reads
/// no row. `None` where the numbers cannot be a file that holds the table, so the exact size is
/// read instead.
fn live_bound(page_count: u64, freelist_count: u64, page_size: u64) -> Option<u64> {
    if page_count == 0 || page_size == 0 || freelist_count >= page_count {
        return None;
    }
    Some((page_count - freelist_count).saturating_mul(page_size))
}

/// The bytes of `queries` and its indexes `own`. It reads every page of those trees.
fn table_bytes(
    connection: &Connection,
    path: &Path,
    version: u32,
    own: &[&str],
) -> Result<u64, StoreError> {
    let marks = vec!["?"; own.len()].join(", ");
    connection
        .query_row(
            &format!(
                "SELECT COALESCE(SUM(pgsize), 0) FROM dbstat
                  WHERE aggregate = 1 AND name IN ('queries', {marks})"
            ),
            rusqlite::params_from_iter(own),
            |row| row.get::<_, i64>(0),
        )
        .map(|bytes| u64::try_from(bytes).unwrap_or(0))
        .map_err(|error| refused(path, version, format!("measuring queries: {error}")))
}

/// The free space of the file system that holds the database, for the service account. A test
/// can give it instead (`gate::Room`).
fn free_bytes(path: &Path) -> std::io::Result<u64> {
    if let Some(reported) = super::gate::reported(path) {
        return reported;
    }
    let resolved = crate::open::resolved(path).map_err(std::io::Error::other)?;
    let directory = resolved.parent().unwrap_or_else(|| Path::new("."));
    let measured = rustix::fs::statvfs(directory)
        .map_err(|error| std::io::Error::from_raw_os_error(error.raw_os_error()))?;
    Ok(measured.f_bavail.saturating_mul(measured.f_frsize))
}

/// What a checkpoint with no wait did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Checkpointed {
    /// Every frame went into the file, and the write-ahead log was cut to nothing.
    Truncated,
    /// A reader or a writer held the log. The log keeps this many bytes.
    Held { wal_bytes: u64 },
    /// The checkpoint did not run or failed, or the file has no write-ahead log. The log keeps
    /// this many bytes.
    Failed { wal_bytes: u64 },
}

/// Fold the write-ahead log into the file and cut it, without waiting for a reader.
///
/// The busy wait goes to 0 for the checkpoint and back after it. While migrations run it is
/// `MIGRATION_WAIT`, and a checkpoint in `TRUNCATE` mode waits that long for a reader to end.
pub(super) fn checkpoint_now(connection: &Connection, path: &Path) -> Checkpointed {
    let wal_bytes = || super::wal_bytes(path);
    #[cfg(test)]
    if failing::checkpoint(connection, path) {
        return Checkpointed::Failed {
            wal_bytes: wal_bytes(),
        };
    }
    // A wait that cannot be read cannot be set back, so there is no checkpoint. Setting it to 0
    // left the connection with no wait. Review found it.
    let Ok(wait) = connection.query_row("PRAGMA busy_timeout", [], |row| row.get::<_, u64>(0))
    else {
        return Checkpointed::Failed {
            wal_bytes: wal_bytes(),
        };
    };
    let _ = connection.busy_timeout(Duration::ZERO);
    let outcome: rusqlite::Result<(i64, i64, i64)> =
        connection.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |row| {
            Ok((row.get(0)?, row.get(1)?, row.get(2)?))
        });
    let _ = connection.busy_timeout(Duration::from_millis(wait));
    match outcome {
        // Not busy, and a write-ahead log at all: `log` is -1 for a file that has none.
        Ok((0, log, _)) if log >= 0 => Checkpointed::Truncated,
        Ok((1, _, _)) => Checkpointed::Held {
            wal_bytes: wal_bytes(),
        },
        _ => Checkpointed::Failed {
            wal_bytes: wal_bytes(),
        },
    }
}

/// A checkpoint that fails, for the tests, by the directory of the store: as a checkpoint that
/// meets a full mount, the one of SQLite after each commit fails too, so the log keeps growing.
/// Once cleared, the next checkpoint runs, and the automatic one comes back.
#[cfg(test)]
pub(crate) mod failing {
    use std::path::{Path, PathBuf};
    use std::sync::Mutex;

    use rusqlite::Connection;

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Armed {
        /// Each checkpoint fails. `saved` is the automatic checkpoint of the connection, once it is
        /// turned off.
        Fails { saved: Option<i64> },
        /// Cleared: the next checkpoint runs, and sets the automatic one back first.
        Cleared { saved: Option<i64> },
    }

    static ARMED: Mutex<Vec<(PathBuf, Armed)>> = Mutex::new(Vec::new());

    fn lock() -> std::sync::MutexGuard<'static, Vec<(PathBuf, Armed)>> {
        ARMED
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub(crate) fn fail(directory: &Path) {
        lock().push((directory.to_path_buf(), Armed::Fails { saved: None }));
    }

    pub(crate) fn clear(directory: &Path) {
        for (_, armed) in lock().iter_mut().filter(|(armed, _)| armed == directory) {
            if let Armed::Fails { saved } = *armed {
                *armed = Armed::Cleared { saved };
            }
        }
    }

    /// Whether the checkpoint of the store at `path` fails now.
    pub(super) fn checkpoint(connection: &Connection, path: &Path) -> bool {
        let directory = path.parent().unwrap_or(path);
        let mut armed = lock();
        let Some(index) = armed.iter().position(|(armed, _)| armed == directory) else {
            return false;
        };
        match armed[index].1 {
            Armed::Cleared { saved } => {
                armed.remove(index);
                if let Some(pages) = saved {
                    let _ = connection.query_row(
                        &format!("PRAGMA wal_autocheckpoint = {pages}"),
                        [],
                        |_| Ok(()),
                    );
                }
                false
            }
            Armed::Fails { saved: Some(_) } => true,
            Armed::Fails { saved: None } => {
                let saved = connection
                    .query_row("PRAGMA wal_autocheckpoint", [], |row| row.get::<_, i64>(0))
                    .ok();
                let _ = connection.query_row("PRAGMA wal_autocheckpoint = 0", [], |_| Ok(()));
                armed[index].1 = Armed::Fails {
                    saved: saved.or(Some(1000)),
                };
                true
            }
        }
    }
}

/// Whether a reader holds the write-ahead log now, by a checkpoint without a wait. A page that
/// moves while a reader holds the log is a frame that the reader keeps, and the size prune counts
/// the log, so the prune, the give-back and the scrub move no page then. A checkpoint that fails is
/// no reader: the move goes on, and its own checkpoint says what failed.
pub(super) fn held_now(connection: &Connection, path: &Path) -> bool {
    matches!(checkpoint_now(connection, path), Checkpointed::Held { .. })
}

thread_local! {
    /// The pages that a give-back gave back before the budget of the open paused it, on the writer thread, so
    /// the first pass of the writer goes on with it rather than waiting for the share of free pages
    /// to start one again.
    static PAUSED_AT_OPEN: std::cell::Cell<Option<u64>> = const { std::cell::Cell::new(None) };
}

/// Keep the give-back of the open that the budget paused, which gave `freed` pages back.
pub(super) fn paused_at_open(freed: u64) {
    PAUSED_AT_OPEN.with(|slot| slot.set(Some(freed)));
}

/// The give-back of the open that the budget paused on this thread, once.
pub(super) fn take_paused_at_open() -> Option<u64> {
    PAUSED_AT_OPEN.with(std::cell::Cell::take)
}

/// How many pages one chunk of the give-back frees. 16 MiB at the page of 4 KiB, so one chunk is a
/// short transaction. A write-ahead log that a reader holds grows by a few times one chunk at
/// most: a chunk moves its pages and writes the pages that point at them. The tests take chunks of
/// 128 pages, so a log of a few MiB gives its space back in many.
#[cfg(not(test))]
const GIVE_BACK_PAGES: u64 = 4096;
#[cfg(test)]
pub(super) const GIVE_BACK_PAGES: u64 = 128;

/// Free `pages` pages, in one transaction of its own.
///
/// The pragma frees one page each time it is stepped, and answers a row for each. So every row is
/// read: `execute_batch` and `pragma_update` step once, and free one page. The prune freed one page
/// a pass that way until review found it.
pub(super) fn incremental_vacuum(connection: &Connection, pages: u64) -> rusqlite::Result<()> {
    let mut statement = connection.prepare(&format!("PRAGMA incremental_vacuum({pages})"))?;
    let mut rows = statement.query([])?;
    while rows.next()?.is_some() {}
    Ok(())
}

/// Whether the file gives free pages back with `incremental_vacuum`. 2 is incremental. Every
/// build makes the file so (`open.rs`), but a file made by hand or restored from elsewhere may not
/// be, and there the pragma frees nothing.
pub(super) fn incremental(connection: &Connection) -> bool {
    super::pragma_number(connection, "auto_vacuum") == 2
}

/// How the give-back of the free pages ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum GaveBack {
    /// The file is not mostly free pages, so there is nothing worth giving back.
    NotNeeded,
    /// The file was made without incremental vacuum, so the prune's `VACUUM` gives its space back.
    Skipped,
    /// No page is free now, or a chunk freed none, and the checkpoint after the last chunk folded
    /// it in, so the file is this many bytes smaller.
    Done { bytes: u64 },
    /// A reader holds the write-ahead log, so the chunks stop. This many bytes stay in the file.
    Held { stays_bytes: u64 },
    /// The checkpoint after a chunk did not run or failed, so the chunks stop. This many bytes
    /// stay in the file.
    Unfolded { stays_bytes: u64 },
    /// A stop came. This many bytes stay in the file.
    Stopped { stays_bytes: u64 },
    /// The budget of the upkeep of the pass ended with free pages left, so the next pass goes on.
    /// This many bytes stay in the file until then.
    Paused { stays_bytes: u64 },
    /// A chunk failed. This many bytes stay in the file.
    Failed { stays_bytes: u64 },
}

/// Give the free pages of a file that is mostly free back to the file system, in chunks, and log
/// how it ended.
///
/// The copy of migration 10 leaves the old pages free in the middle of the file. Without this the
/// first prune would rewrite the file whole with `VACUUM`, which holds the writer and needs room
/// for a second copy. Each chunk is a transaction of its own, which moves pages and no row, so a
/// crash in it loses that chunk alone. The trigger is the shape of the file, not the migration,
/// so the next start, or the prune, goes on where this one ended.
///
/// `stopped` says whether a stop came. It is read before each chunk. This give-back has no budget
/// of time: the command line and a store opened by [`super::TelemetryStore::open`] wait for it.
pub(super) fn give_back(
    connection: &Connection,
    path: &Path,
    stopped: &dyn Fn() -> bool,
) -> GaveBack {
    give_back_within(
        connection,
        path,
        stopped,
        &Deadline::none(path),
        Begin::Start,
    )
}

/// How a give-back begins.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Begin {
    /// A new give-back, which runs only where the file is mostly free.
    Start,
    /// A give-back that earlier passes began, and which gave `freed` pages back. It goes on while a
    /// page is free, whatever the share of free pages left, and its line counts those pages too.
    Continue { freed: u64 },
}

/// [`give_back`] within the budget of the upkeep of a pass: the budget is read before each chunk
/// but the first, and a give-back that it ends is [`GaveBack::Paused`].
pub(super) fn give_back_within(
    connection: &Connection,
    path: &Path,
    stopped: &dyn Fn() -> bool,
    deadline: &Deadline,
    begin: Begin,
) -> GaveBack {
    let gave_back = chunks(connection, path, stopped, deadline, begin);
    match gave_back {
        GaveBack::NotNeeded => {}
        GaveBack::Skipped => tracing::info!(target: TARGET,
            "the query log was made without incremental vacuum, so its free space comes back at \
             the first prune, which rewrites it"
        ),
        GaveBack::Done { bytes } => {
            tracing::info!(target: TARGET, bytes, "gave back free space of the query log")
        }
        GaveBack::Held { stays_bytes } => tracing::info!(target: TARGET,
            stays_bytes,
            "a reader holds the query log's write-ahead log, so part of its free space stays in \
             the file until the next prune"
        ),
        GaveBack::Unfolded { stays_bytes } => tracing::warn!(target: TARGET,
            stays_bytes,
            "could not fold the query log's write-ahead log into its file, so part of its free \
             space stays in the file until the next prune"
        ),
        GaveBack::Stopped { stays_bytes } => tracing::info!(target: TARGET,
            stays_bytes,
            "the stop came while the query log gave back free space. Its upgrade is done, and the \
             next start goes on with the rest"
        ),
        GaveBack::Paused { stays_bytes } => tracing::debug!(target: TARGET,
            stays_bytes,
            "the budget of the pass ended the give-back of free space of the query log, and the \
             next pass goes on"
        ),
        // Logged where it failed, with its error.
        GaveBack::Failed { .. } => {}
    }
    gave_back
}

fn chunks(
    connection: &Connection,
    path: &Path,
    stopped: &dyn Fn() -> bool,
    deadline: &Deadline,
    begin: Begin,
) -> GaveBack {
    // The share of free pages starts a give-back. One that began goes on while any page is free,
    // so it does not stop where its own chunks took the file under the share.
    if begin == Begin::Start && !super::mostly_free(connection) {
        return GaveBack::NotNeeded;
    }
    if !incremental(connection) {
        return GaveBack::Skipped;
    }
    let page_size = super::pragma_number(connection, "page_size");
    // What stays in the file: its size on disk past its live pages. Until a checkpoint folds a
    // chunk in, the file keeps its size, so the free pages alone count low by that chunk.
    let stays_bytes = || {
        let live = super::pragma_number(connection, "page_count")
            .saturating_sub(super::pragma_number(connection, "freelist_count"))
            .saturating_mul(page_size);
        std::fs::metadata(path)
            .map_or(0, |metadata| metadata.len())
            .saturating_sub(live)
    };
    // No page moves while a reader holds the log (`held_now`).
    if held_now(connection, path) {
        return GaveBack::Held {
            stays_bytes: stays_bytes(),
        };
    }
    let mut free = super::pragma_number(connection, "freelist_count");
    // The pages that the file gave back, counted by its page count, so pages that new rows took
    // between two passes do not count as given back.
    let freed_before = match begin {
        Begin::Start => 0,
        Begin::Continue { freed } => freed,
    };
    let pages_at_start = super::pragma_number(connection, "page_count");
    let given = || {
        freed_before
            .saturating_add(
                pages_at_start.saturating_sub(super::pragma_number(connection, "page_count")),
            )
            .saturating_mul(page_size)
    };
    if free == 0 {
        return GaveBack::Done { bytes: given() };
    }
    loop {
        if stopped() {
            return GaveBack::Stopped {
                stays_bytes: stays_bytes(),
            };
        }
        if !deadline.may_go() {
            return GaveBack::Paused {
                stays_bytes: stays_bytes(),
            };
        }
        // In memory each chunk is admitted against a fresh measure, after a checkpoint that cut
        // the log.
        if super::admit::steps::in_memory()
            && !super::admit::steps::may_move_pages(connection, path)
        {
            return GaveBack::Unfolded {
                stays_bytes: stays_bytes(),
            };
        }
        let pages = GIVE_BACK_PAGES.min(super::admit::writer::budget().pages);
        if let Err(error) = incremental_vacuum(connection, pages) {
            tracing::warn!(target: TARGET,
                %error,
                stays_bytes = stays_bytes(),
                "could not give back free space of the query log, so part of it stays in the file \
                 until the next prune"
            );
            return GaveBack::Failed {
                stays_bytes: stays_bytes(),
            };
        }
        deadline.stepped(super::upkeep::Step::GiveBackChunk);
        super::gate::reach(super::gate::Point::GiveBack, path);
        let left = super::pragma_number(connection, "freelist_count");
        let checkpointed = checkpoint_now(connection, path);
        // No page free, or a chunk that freed nothing, so the loop cannot spin. It is done only
        // where the checkpoint folded the last chunk in: before that, the file keeps its size, and
        // a held or failed checkpoint ends as it does after any other chunk.
        let last = left == 0 || left >= free;
        match checkpointed {
            Checkpointed::Truncated if last => return GaveBack::Done { bytes: given() },
            Checkpointed::Truncated => free = left,
            Checkpointed::Held { .. } => {
                return GaveBack::Held {
                    stays_bytes: stays_bytes(),
                };
            }
            Checkpointed::Failed { .. } => {
                return GaveBack::Unfolded {
                    stays_bytes: stays_bytes(),
                };
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    /// The bound is the pages that hold data, and numbers that cannot be a file holding the table
    /// give no bound, so the exact size is read. Break: a page size or a count of 0 read as a
    /// bound of 0, and the copy goes on unchecked.
    #[test]
    fn the_bound_of_the_live_pages_needs_numbers_of_a_file() {
        assert_eq!(live_bound(100, 20, 4096), Some(80 * 4096));
        assert_eq!(live_bound(100, 0, 1024), Some(100 * 1024));
        assert_eq!(live_bound(0, 0, 4096), None);
        assert_eq!(live_bound(100, 20, 0), None);
        assert_eq!(live_bound(100, 100, 4096), None);
        assert_eq!(live_bound(100, 120, 4096), None);
    }

    /// The fold needs the lesser of what its rows can write and twice the file, and the margin
    /// past it. Break: `max` for `min`, and one row in a large file asks for twice the file.
    #[test]
    fn the_fold_needs_the_lesser_of_its_rows_and_twice_the_file() {
        let frame = 4096 + FRAME_HEADER;
        let one = 6 * frame + 2 * (100 + ROW_OVERHEAD);
        assert_eq!(fold_needed(1, 100, 4096, Some(1 << 30)), one + ROOM_MARGIN);
        assert_eq!(
            fold_needed(1_000_000, 100, 4096, Some(10 * 4096)),
            20 * frame + ROOM_MARGIN
        );
        assert_eq!(fold_needed(1, 100, 4096, None), one + ROOM_MARGIN);
        assert_eq!(fold_needed(u64::MAX, u64::MAX, 4096, None), u64::MAX);
    }
}
