//! The largest SOA EXPIRE that an apex served, and the table `quarantine` of `serials.sqlite`
//! (ADR-195 point 6, `docs/12-zone-replication/01-serial-witness.md`, "The largest EXPIRE and the
//! whole-zone time").
//!
//! After `reset`, `accept` or `raise`, a serial of the new history of an apex can reuse the number
//! of an old one, which a secondary that was cut off can still hold. So the apex sends the whole
//! zone for every IXFR until a deadline: the time of the command plus the largest EXPIRE that a
//! copy of the zone can still be held for. A quarantine row holds that deadline, by apex. It is a
//! table of its own, because a `reset` of an apex with no zone deletes the witness row, and a
//! zone made again at the apex must still wait (IXC-001).

use rusqlite::Connection;

use super::{apex_text, hex};
use crate::error::StoreError;

/// The third migration of `serials.sqlite`.
pub(super) const MIGRATION_3: &str = "
    -- The largest SOA EXPIRE that the apex served, in seconds. Each serve raises it, and no write
    -- lowers it. A row from before this migration holds NULL.
    ALTER TABLE witness ADD COLUMN max_expire INTEGER
        CHECK (max_expire IS NULL OR max_expire BETWEEN 0 AND 4294967295);

    -- One row per apex after a new history of it: no IXFR answer sends differences before
    -- `until`. A reset of an apex with no zone deletes its witness row and keeps this one.
    CREATE TABLE quarantine (
        -- The apex in lowercased wire form.
        apex       BLOB    PRIMARY KEY,
        -- The apex as text, for a person.
        name       TEXT    NOT NULL,
        -- Seconds since 1970: no difference before this time.
        until      INTEGER NOT NULL,
        -- The EXPIRE that the deadline counts, in seconds, or NULL where none was known.
        max_expire INTEGER CHECK (max_expire IS NULL OR max_expire BETWEEN 0 AND 4294967295),
        -- The id of the audited command that wrote it last.
        command    BLOB    NOT NULL CHECK (length(command) = 16)
    ) STRICT;
";

/// The EXPIRE that a deadline counts where no row and no statement gives one: 2^32 - 1 seconds,
/// the largest value of the field. Only a reset of a row from before migration 3 meets it.
pub const UNKNOWN_EXPIRE: u32 = u32::MAX;

/// How many apexes the quarantine holds. It is a limit of its own, apart from the one of the
/// witness rows, so a reset of an apex with no zone frees a place of the witness at once. A
/// command that needs a new quarantine row while the table is full is refused (ADR-177).
pub const MAX_QUARANTINE_ROWS: usize = 100_000;

/// The quarantine row of one apex: no IXFR answer sends differences of it before `until`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuarantineRow {
    /// The apex in lowercased wire form.
    pub apex: Vec<u8>,
    /// Seconds since 1970. A later command never moves it back.
    pub until: i64,
    /// The EXPIRE that the deadline counts, in seconds, or `None` where no row and no statement
    /// gave one, and the deadline counted [`UNKNOWN_EXPIRE`]. A later command never lowers it.
    pub max_expire: Option<u32>,
    /// The id of the audited command that wrote it last.
    pub command: [u8; 16],
}

pub(super) const COLUMNS: &str = "apex, until, max_expire, command";

/// Every column of the table, for the check of the schema at a start: the read takes nothing from
/// `name`, and a write writes it.
pub(super) const SCHEMA: &str = "apex, name, until, max_expire, command";

/// Every quarantine row, in the order of the apex, at most [`MAX_QUARANTINE_ROWS`].
///
/// # Errors
///
/// [`StoreError::Unreadable`] for a row whose apex is no lowercased name in wire form, or whose
/// columns do not read, and for a table of more rows than the limit, which no write makes. A row
/// that does not read can hide the deadline of an apex, so the whole file does not read.
pub(super) fn read(connection: &Connection) -> Result<Vec<QuarantineRow>, StoreError> {
    let mut statement = connection
        .prepare(&format!(
            "SELECT {COLUMNS} FROM quarantine ORDER BY apex LIMIT {}",
            MAX_QUARANTINE_ROWS + 1
        ))
        .map_err(|error| StoreError::failed("reading the quarantine", &error))?;
    let rows = statement
        .query_map([], read_row)
        .map_err(|error| StoreError::failed("reading the quarantine", &error))?;
    let mut read = Vec::new();
    for (count, row) in rows.enumerate() {
        if count == MAX_QUARANTINE_ROWS {
            return Err(StoreError::unreadable(
                "quarantine",
                format!("{}", count + 1),
                format!("a row past the limit of {MAX_QUARANTINE_ROWS}, which no write makes"),
            ));
        }
        read.push(row.map_err(|error| StoreError::failed("reading the quarantine", &error))??);
    }
    Ok(read)
}

fn read_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<Result<QuarantineRow, StoreError>> {
    let apex: Vec<u8> = row.get(0)?;
    let command: Vec<u8> = row.get(3)?;
    let max_expire: Option<i64> = row.get(2)?;
    let Some(text) = apex_text(&apex) else {
        return Ok(Err(StoreError::unreadable(
            "quarantine",
            hex(&apex),
            "an apex that is no lowercased name in wire form",
        )));
    };
    let unreadable = |problem: &str| StoreError::unreadable("quarantine", text.clone(), problem);
    let built = (|| {
        Ok(QuarantineRow {
            until: row.get(1).map_err(|error| unreadable(&error.to_string()))?,
            max_expire: max_expire
                .map(u32::try_from)
                .transpose()
                .map_err(|_| unreadable("an EXPIRE out of range"))?,
            command: <[u8; 16]>::try_from(command.as_slice())
                .map_err(|_| unreadable("an id of another size"))?,
            apex: apex.clone(),
        })
    })();
    Ok(built)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
