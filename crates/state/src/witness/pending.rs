//! The apexes whose copy of a secondary is in a rekey that its batch has not written yet: the table
//! `rekey_pending` of the part `serials`.
//!
//! The load of the first whole copy under a new TSIG key, which moves the witness row back, marks
//! its apex before it puts the copy in place ([`WitnessWrite::RekeyPending`]). The batch of that
//! rekey takes the mark out, with the row and the quarantine row, in one transaction. Each other
//! load of a zone whose copy the key did not sign takes it out too, with the row that it writes or
//! in a batch of its own ([`WitnessWrite::RekeyCleared`]), and so do a reset and a forget of the
//! apex. So a mark that a start finds says that a crash came between the mark and its row: the copy on the disk can be the new
//! one, behind its row, and its key proves nothing yet. A start then holds that copy with no key,
//! so the next whole copy under the key is a rekey again. A copy behind its row with no mark, as
//! after a raise of the row or a restored backup, keeps its key and the rules of the witness.
//!
//! [`WitnessWrite::RekeyPending`]: super::WitnessWrite::RekeyPending
//! [`WitnessWrite::RekeyCleared`]: super::WitnessWrite::RekeyCleared

use rusqlite::{Connection, Transaction, params};

use super::{MAX_WITNESS_ROWS, apex_text};
use crate::error::StoreError;

/// The seventh migration of the part `serials`: the table, with no mark.
pub(super) const MIGRATION_7: &str = "
    -- Each apex whose copy of a secondary is in a rekey: the load marks it before it puts the
    -- copy in place, and the batch of the rekey takes the mark out with the witness row.
    CREATE TABLE rekey_pending (
        -- The apex in lowercased wire form.
        apex BLOB PRIMARY KEY
    ) STRICT;
";

/// Every column of the table, for the check of the schema at a start.
pub(super) const SCHEMA: &str = "apex";

/// Every apex of the table, in order, at most [`MAX_WITNESS_ROWS`].
///
/// # Errors
///
/// [`StoreError::Unreadable`] for an apex that is no lowercased name in wire form, and for more
/// apexes than the witness holds rows, which no write makes. A mark that does not read could hide a
/// copy that proves nothing, so the whole file does not read, and every zone stops.
pub(super) fn read(connection: &Connection) -> Result<Vec<Vec<u8>>, StoreError> {
    let mut statement = connection
        .prepare(&format!(
            "SELECT apex FROM rekey_pending ORDER BY apex LIMIT {}",
            MAX_WITNESS_ROWS + 1
        ))
        .map_err(|error| {
            super::read_failed("reading the rekeys that wait", "rekey_pending", &error)
        })?;
    let apexes = statement
        .query_map([], |row| row.get::<_, Vec<u8>>(0))
        .map_err(|error| {
            super::read_failed("reading the rekeys that wait", "rekey_pending", &error)
        })?;
    let mut read = Vec::new();
    for (count, apex) in apexes.enumerate() {
        let apex = apex.map_err(|error| {
            super::read_failed("reading the rekeys that wait", "rekey_pending", &error)
        })?;
        if count == MAX_WITNESS_ROWS {
            return Err(StoreError::unreadable(
                "rekey_pending",
                format!("{}", count + 1),
                format!("an apex past the limit of {MAX_WITNESS_ROWS}, which no write makes"),
            ));
        }
        if apex_text(&apex).is_none() {
            return Err(StoreError::unreadable(
                "rekey_pending",
                super::hex(&apex),
                "an apex that is no name in lowercased wire form",
            ));
        }
        read.push(apex);
    }
    Ok(read)
}

/// Mark `apex`: a rekey of its copy is about to put the copy in place.
pub(super) fn mark(transaction: &Transaction<'_>, apex: &[u8]) -> Result<(), StoreError> {
    transaction
        .execute(
            "INSERT INTO rekey_pending (apex) VALUES (?1) ON CONFLICT (apex) DO NOTHING",
            params![apex],
        )
        .map(|_| ())
        .map_err(|error| StoreError::failed("marking a rekey that waits", &error))
}

/// Take the mark of `apex` out: the batch of its rekey writes its row.
pub(super) fn clear(transaction: &Transaction<'_>, apex: &[u8]) -> Result<(), StoreError> {
    transaction
        .execute("DELETE FROM rekey_pending WHERE apex = ?1", params![apex])
        .map(|_| ())
        .map_err(|error| StoreError::failed("clearing a rekey that waits", &error))
}
