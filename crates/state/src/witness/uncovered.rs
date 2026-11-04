//! The apexes whose old serials no quarantine row holds: the table `uncovered` of
//! `serials.sqlite` (ADR-322 point 2, decision 122, `docs/12-zone-replication/03-ixfr.md`, "The
//! whole-zone time").
//!
//! A witness row says what this node served from its first serial F on. A quarantine row holds the
//! serials that a secondary can still hold of the histories before F. An apex is uncovered where no
//! quarantine row can say that: a row that stood before migration 5, whose quarantine row a build
//! before it pruned at its deadline; a row that an import adds or changes, which brings a history of
//! another store; a mark of a restored copy; and a row that the first start of the witness seeds,
//! whose zone served serials before it. A `reset` of an uncovered apex counts every serial, and each
//! audited command takes its apex out, because its quarantine row then holds what lies before F.

use rusqlite::{Connection, Transaction, params};

use super::{MAX_WITNESS_ROWS, apex_text};
use crate::error::StoreError;

/// The fifth migration of `serials.sqlite`: the table, with each witness row that stands.
pub(super) const MIGRATION_5: &str = "
    -- Each apex whose serials before the first serial of its witness row no quarantine row
    -- holds: a build before this migration pruned a quarantine row at its deadline, an import
    -- brings a history of another store, and a first start seeds a zone that served before it.
    CREATE TABLE uncovered (
        -- The apex in lowercased wire form.
        apex BLOB PRIMARY KEY
    ) STRICT;
    INSERT INTO uncovered (apex) SELECT apex FROM witness;
";

/// Every column of the table, for the check of the schema at a start.
pub(super) const SCHEMA: &str = "apex";

/// Every apex of the table, in order, at most [`MAX_WITNESS_ROWS`]: an apex is marked with its
/// witness row, and the mark goes with it.
///
/// # Errors
///
/// [`StoreError::Unreadable`] for an apex that is no lowercased name in wire form, and for more
/// apexes than the witness holds rows, which no write makes. A mark that does not read can hide an
/// unknown history, so the whole file does not read. A file without the table does not read either.
pub(super) fn read(connection: &Connection) -> Result<Vec<Vec<u8>>, StoreError> {
    let mut statement = connection
        .prepare(&format!(
            "SELECT apex FROM uncovered ORDER BY apex LIMIT {}",
            MAX_WITNESS_ROWS + 1
        ))
        .map_err(|error| StoreError::failed("reading the uncovered apexes", &error))?;
    let apexes = statement
        .query_map([], |row| row.get::<_, Vec<u8>>(0))
        .map_err(|error| StoreError::failed("reading the uncovered apexes", &error))?;
    let mut read = Vec::new();
    for (count, apex) in apexes.enumerate() {
        let apex =
            apex.map_err(|error| StoreError::failed("reading the uncovered apexes", &error))?;
        if count == MAX_WITNESS_ROWS {
            return Err(StoreError::unreadable(
                "uncovered",
                format!("{}", count + 1),
                format!("an apex past the limit of {MAX_WITNESS_ROWS}, which no write makes"),
            ));
        }
        if apex_text(&apex).is_none() {
            return Err(StoreError::unreadable(
                "uncovered",
                super::hex(&apex),
                "an apex that is no name in lowercased wire form",
            ));
        }
        read.push(apex);
    }
    Ok(read)
}

/// Whether `apex` is in the table.
pub(super) fn is_uncovered(transaction: &Transaction<'_>, apex: &[u8]) -> Result<bool, StoreError> {
    transaction
        .query_row(
            "SELECT EXISTS (SELECT 1 FROM uncovered WHERE apex = ?1)",
            params![apex],
            |row| row.get(0),
        )
        .map_err(|error| StoreError::failed("reading the uncovered apexes", &error))
}

/// Put `apex` in the table.
pub(super) fn uncover(transaction: &Transaction<'_>, apex: &[u8]) -> Result<(), StoreError> {
    transaction
        .execute(
            "INSERT INTO uncovered (apex) VALUES (?1) ON CONFLICT (apex) DO NOTHING",
            params![apex],
        )
        .map(|_| ())
        .map_err(|error| StoreError::failed("uncovering an apex", &error))
}

/// Take `apex` out of the table: an audited command wrote its quarantine row.
pub(super) fn cover(transaction: &Transaction<'_>, apex: &[u8]) -> Result<(), StoreError> {
    transaction
        .execute("DELETE FROM uncovered WHERE apex = ?1", params![apex])
        .map(|_| ())
        .map_err(|error| StoreError::failed("covering an apex", &error))
}

/// Take the marks `archived` of the copy of an archive into `transaction`, for each apex where the
/// merged store holds a witness row, whatever the merge did to that row (R-14B-001). A mark says
/// that the copy did not know what came before its history, and a row that the merge leaves as it
/// was here is that same history. The caller merged the witness rows first.
pub(super) fn union(transaction: &Transaction<'_>, archived: &[Vec<u8>]) -> Result<(), StoreError> {
    for apex in archived {
        transaction
            .execute(
                "INSERT OR IGNORE INTO uncovered (apex)
                 SELECT ?1 WHERE EXISTS (SELECT 1 FROM witness WHERE apex = ?1)",
                params![apex],
            )
            .map_err(|error| StoreError::failed("merging an uncovered apex", &error))?;
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
