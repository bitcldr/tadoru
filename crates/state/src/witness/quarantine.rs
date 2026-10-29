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

use rusqlite::{Connection, OptionalExtension as _, Transaction, params};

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

/// The quarantine row of `apex`, or `None`.
fn stored(transaction: &Transaction<'_>, apex: &[u8]) -> Result<Option<QuarantineRow>, StoreError> {
    transaction
        .query_row(
            &format!("SELECT {COLUMNS} FROM quarantine WHERE apex = ?1"),
            params![apex],
            read_row,
        )
        .optional()
        .map_err(|error| StoreError::failed("reading a row of the quarantine", &error))?
        .transpose()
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

/// Write the quarantine row of `apex` for the command `command` at `now`, with the EXPIRE of the
/// witness row and the stated one in `counted`. A row that stands adds its own EXPIRE, so a reset
/// counts what an earlier statement gave before the fallback (R5AA-002). `until` becomes `now`
/// plus the larger, or plus [`UNKNOWN_EXPIRE`] where none holds one. A row that stands keeps the
/// later `until` and the larger EXPIRE. The caller checked the apex, and pruned the passed rows.
///
/// # Errors
///
/// [`StoreError::QuarantineFull`] where `apex` has no row and the table holds
/// [`MAX_QUARANTINE_ROWS`] already.
pub(super) fn write(
    transaction: &Transaction<'_>,
    apex: &[u8],
    counted: Option<u32>,
    command: [u8; 16],
    now: i64,
) -> Result<(), StoreError> {
    let old = stored(transaction, apex)?;
    let counted = counted.max(old.as_ref().and_then(|old| old.max_expire));
    let until = now.saturating_add(i64::from(counted.unwrap_or(UNKNOWN_EXPIRE)));
    let until = match &old {
        Some(old) => old.until.max(until),
        None => {
            let rows: i64 = transaction
                .query_row("SELECT COUNT(*) FROM quarantine", [], |row| row.get(0))
                .map_err(|error| StoreError::failed("counting the quarantine", &error))?;
            if usize::try_from(rows).unwrap_or(usize::MAX) >= MAX_QUARANTINE_ROWS {
                return Err(StoreError::QuarantineFull {
                    apex: apex_text(apex).unwrap_or_default(),
                    limit: MAX_QUARANTINE_ROWS,
                });
            }
            until
        }
    };
    let max_expire = counted;
    transaction
        .execute(
            "INSERT INTO quarantine (apex, name, until, max_expire, command)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT (apex) DO UPDATE SET name = ?2, until = ?3, max_expire = ?4,
               command = ?5",
            params![
                apex,
                apex_text(apex).unwrap_or_default(),
                until,
                max_expire,
                command.as_slice(),
            ],
        )
        .map(|_| ())
        .map_err(|error| StoreError::failed("writing a row of the quarantine", &error))
}

/// Delete each quarantine row whose `until` is at or before `now`, and give how many went.
pub(super) fn prune(transaction: &Transaction<'_>, now: i64) -> Result<usize, StoreError> {
    transaction
        .execute("DELETE FROM quarantine WHERE until <= ?1", params![now])
        .map_err(|error| StoreError::failed("pruning the quarantine", &error))
}

impl super::SerialWitness {
    /// Delete each quarantine row whose deadline passed at `now`, and give how many went. The
    /// start and the hourly tick run it beside [`super::SerialWitness::prune_applied`], and each
    /// audited command runs it first.
    pub fn prune_quarantine(&self, now: i64) -> Result<usize, StoreError> {
        let mut connection = self.lock();
        let transaction = connection
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|error| StoreError::failed("beginning a transaction", &error))?;
        let pruned = prune(&transaction, now)?;
        transaction
            .commit()
            .map_err(|error| StoreError::failed("pruning the quarantine", &error))?;
        Ok(pruned)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
