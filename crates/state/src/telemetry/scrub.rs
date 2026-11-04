//! What a redaction of the query log does to the bytes of the file, past the values (ADR-324).
//!
//! The values go in the redaction's own transaction. [`Redacting`] runs it with
//! `secure_delete = ON`, so the rows that it changes and the pages that it frees are zeroed in that
//! commit, and with `synchronous = FULL`, so a power failure cannot take back a redaction that
//! answered. Every other write of the log runs with `secure_delete = FAST` (`open.rs`, `Freed`).

use rusqlite::Connection;

use super::StoreError;

/// The settings of the transaction of a redaction, until this is dropped: `secure_delete = ON`, so
/// the cells that the redaction drops and the pages that it frees are zeroed in its commit, and
/// `synchronous = FULL`, so its commit is on the disk when it answers (ADR-324 points 1 and 2).
///
/// Begun before the `BEGIN`, because SQLite refuses a change of `synchronous` inside a
/// transaction. The drop sets back the two settings that the connection had before, on every exit,
/// so a writer that runs at `ON` for every write keeps it.
pub(super) struct Redacting<'c> {
    connection: &'c Connection,
    /// `secure_delete` and `synchronous` before, as SQLite reads them back.
    before: (i64, i64),
}

impl<'c> Redacting<'c> {
    pub(super) fn begin(connection: &'c Connection) -> Result<Self, StoreError> {
        let read = |name: &str| -> Result<i64, StoreError> {
            connection
                .query_row(&format!("PRAGMA {name}"), [], |row| row.get(0))
                .map_err(|error| StoreError::failed("setting up a redaction", &error))
        };
        let before = (read("secure_delete")?, read("synchronous")?);
        // Made before the first change, so a setting that fails half way is set back by the drop.
        let guard = Self { connection, before };
        let zeroing: i64 = connection
            .query_row("PRAGMA secure_delete = ON", [], |row| row.get(0))
            .map_err(|error| StoreError::failed("zeroing what a redaction frees", &error))?;
        connection
            .pragma_update(None, "synchronous", "FULL")
            .map_err(|error| StoreError::failed("syncing the commit of a redaction", &error))?;
        let synchronous = read("synchronous")?;
        // 1 is `ON`, and 2 is `FULL`.
        if zeroing != 1 || synchronous != 2 {
            return Err(StoreError::Failed {
                operation: "setting up a redaction",
                problem: format!(
                    "secure_delete reads {zeroing} and synchronous {synchronous}, not 1 and 2"
                ),
            });
        }
        Ok(guard)
    }
}

impl Drop for Redacting<'_> {
    fn drop(&mut self) {
        let (zeroing, synchronous) = self.before;
        // By its word: SQLite reads a number here as a boolean, so 2 would set `ON`, not `FAST`.
        let zeroing = match zeroing {
            0 => "OFF",
            2 => "FAST",
            _ => "ON",
        };
        let zeroed =
            self.connection
                .query_row(&format!("PRAGMA secure_delete = {zeroing}"), [], |row| {
                    row.get::<_, i64>(0)
                });
        let synced = self
            .connection
            .pragma_update(None, "synchronous", synchronous);
        // Left at `ON` or `FULL`, the writer zeroes and syncs more than it needs: safe, and slower.
        if zeroed.is_err() || synced.is_err() {
            tracing::warn!(
                "could not set the query log back to its settings after a redaction, so its \
                 writes zero and sync more than they need until it opens again"
            );
        }
    }
}
