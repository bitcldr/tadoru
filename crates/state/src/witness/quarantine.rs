//! The largest SOA EXPIRE that an apex served, and the table `quarantine` of the part `serials`,
//! which give the time that an IXFR answers with the whole zone.
//!
//! After `reset`, `accept` or `raise`, a serial of the new history of an apex can reuse the number
//! of an old one, which a secondary that was cut off can still hold. So the apex sends the whole
//! zone for every IXFR until a deadline: the time of the command plus the largest EXPIRE that a
//! copy of the zone can still be held for. A quarantine row holds that deadline, by apex. It is a
//! table of its own, because a `reset` of an apex with no zone deletes the witness row, and a zone
//! made again at the apex must still wait.

use dns_proto::Serial;
use rusqlite::{Connection, OptionalExtension as _, Transaction, params};
use tadoru_core::UnixSeconds;

use super::{OldSerials, QuarantineContent, apex_text, hex};
use crate::error::StoreError;

/// The third migration of the part `serials`.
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

/// The sixth migration of the part `serials`: the old serials of each quarantine row.
pub(super) const MIGRATION_6: &str = "
    -- The arc of every serial that a secondary can still hold of the old histories of the apex,
    -- from `old_first` forward to `old_last` by RFC 1982 steps. The arc from 1 to 0 holds every
    -- serial, and each row from before this migration holds it: its old serials are not known.
    ALTER TABLE quarantine ADD COLUMN old_first INTEGER NOT NULL DEFAULT 1
        CHECK (old_first BETWEEN 0 AND 4294967295);
    ALTER TABLE quarantine ADD COLUMN old_last INTEGER NOT NULL DEFAULT 0
        CHECK (old_last BETWEEN 0 AND 4294967295);
";

/// The EXPIRE that a deadline counts where no row and no statement gives one: 2^32 - 1 seconds,
/// the largest value of the field. Only a reset of a row from before migration 3 meets it.
pub const UNKNOWN_EXPIRE: u32 = u32::MAX;

/// How many apexes the quarantine holds. It is a limit of its own, apart from the one of the
/// witness rows, so a reset of an apex with no zone frees a place of the witness at once. A
/// command that needs a new quarantine row while the table is full is refused.
pub const MAX_QUARANTINE_ROWS: usize = 100_000;

/// The quarantine row of one apex: no IXFR answer sends differences of it before `until`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuarantineRow {
    /// The apex in lowercased wire form.
    pub apex: Vec<u8>,
    /// Seconds since 1970. A later command never moves it back.
    pub until: UnixSeconds,
    /// The EXPIRE that the deadline counts, in seconds, or `None` where no row and no statement
    /// gave one, and the deadline counted [`UNKNOWN_EXPIRE`]. A later command never lowers it.
    pub max_expire: Option<u32>,
    /// The id of the audited command that set `until`, so it tells where the deadline came from.
    /// A later command that leaves `until` as it was leaves the id too. After the merge of a
    /// restore, it is the id of the row whose `until` stayed, of this node or of the archive.
    pub command: [u8; 16],
    /// Every serial that a secondary can still hold of the old histories of the apex.
    /// IXFR sends whole zones until the zone serves a serial ahead of it.
    pub old: OldSerials,
}

/// The columns that a read selects. `read_row` takes nothing from `name`, which comes last, but
/// the select loads it, so a read of the rows meets each value of the table: the check of the part
/// at a start reads its rows through this, and `integrity_check` reads no value of `name`.
pub(super) const COLUMNS: &str = "apex, until, max_expire, command, old_first, old_last, name";

/// Every column of the table, for the check of the schema at a start: a write writes `name`.
pub(super) const SCHEMA: &str = "apex, name, until, max_expire, command, old_first, old_last";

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
        .map_err(|error| super::read_failed("reading the quarantine", "quarantine", &error))?;
    let rows = statement
        .query_map([], read_row)
        .map_err(|error| super::read_failed("reading the quarantine", "quarantine", &error))?;
    let mut read = Vec::new();
    for (count, row) in rows.enumerate() {
        if count == MAX_QUARANTINE_ROWS {
            return Err(StoreError::unreadable(
                "quarantine",
                format!("{}", count + 1),
                format!("a row past the limit of {MAX_QUARANTINE_ROWS}, which no write makes"),
            ));
        }
        read.push(row.map_err(|error| {
            super::read_failed("reading the quarantine", "quarantine", &error)
        })??);
    }
    Ok(read)
}

/// The arc of old serials of the quarantine row of `apex`, or `None` where it has none.
pub(super) fn old_serials_of(
    transaction: &Transaction<'_>,
    apex: &[u8],
) -> Result<Option<OldSerials>, StoreError> {
    Ok(stored(transaction, apex)?.map(|row| row.old))
}

/// The quarantine row of `apex`, or `None`.
pub(super) fn stored(
    transaction: &Transaction<'_>,
    apex: &[u8],
) -> Result<Option<QuarantineRow>, StoreError> {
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
    let serial = |column: usize| {
        let value: i64 = row
            .get(column)
            .map_err(|error| unreadable(&error.to_string()))?;
        u32::try_from(value)
            .map(Serial::new)
            .map_err(|_| unreadable("an old serial out of range"))
    };
    let built = (|| {
        Ok(QuarantineRow {
            until: UnixSeconds::new(row.get(1).map_err(|error| unreadable(&error.to_string()))?),
            max_expire: max_expire
                .map(u32::try_from)
                .transpose()
                .map_err(|_| unreadable("an EXPIRE out of range"))?,
            command: <[u8; 16]>::try_from(command.as_slice())
                .map_err(|_| unreadable("an id of another size"))?,
            old: OldSerials::new(serial(4)?, serial(5)?),
            apex: apex.clone(),
        })
    })();
    Ok(built)
}

/// How a command writes the old serials of a quarantine row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum OldWrite {
    /// The shortest arc that holds the arc that stands and this one: a reset.
    Take(OldSerials),
    /// This arc, in place of the one that stands: `accept` and `raise`, which write every serial.
    /// Every serial holds the arc that stands.
    Replace(OldSerials),
}

/// Write the quarantine row of `apex` for the command `command` at `now`, with the EXPIRE of the
/// witness row and the stated one in `counted`, and the old serials of `old_serials`. A row that
/// stands adds its own EXPIRE, so a reset counts what an earlier statement gave before the
/// fallback. `until` becomes `now` plus the larger, or plus [`UNKNOWN_EXPIRE`] where none holds
/// one. A row that stands keeps the later `until` and the larger EXPIRE, and `command` takes its
/// place only where it moves `until` ahead, so the id names the command of the deadline. The arc is
/// taken with the one that stands, or put in its place, as `old_serials` says. The caller checked
/// the apex, and pruned the passed rows. It gives the row before and after, by what each says, for
/// the intent of the command.
///
/// # Errors
///
/// [`StoreError::QuarantineFull`] where `apex` has no row and the table holds
/// [`MAX_QUARANTINE_ROWS`] already.
pub(super) fn write(
    transaction: &Transaction<'_>,
    apex: &[u8],
    counted: Option<u32>,
    old_serials: OldWrite,
    command: [u8; 16],
    now: UnixSeconds,
) -> Result<(Option<QuarantineContent>, QuarantineContent), StoreError> {
    let old = stored(transaction, apex)?;
    let old_serials = match (old_serials, &old) {
        (OldWrite::Take(arc), Some(old)) => old.old.with(arc),
        (OldWrite::Take(arc) | OldWrite::Replace(arc), _) => arc,
    };
    let counted = counted.max(old.as_ref().and_then(|old| old.max_expire));
    let until = UnixSeconds::new(
        now.value()
            .saturating_add(i64::from(counted.unwrap_or(UNKNOWN_EXPIRE))),
    );
    let (until, command) = match &old {
        Some(old) if old.until >= until => (old.until, old.command),
        Some(_) => (until, command),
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
            (until, command)
        }
    };
    let max_expire = counted;
    transaction
        .execute(
            "INSERT INTO quarantine (apex, name, until, max_expire, command, old_first, old_last)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
             ON CONFLICT (apex) DO UPDATE SET name = ?2, until = ?3, max_expire = ?4,
               command = ?5, old_first = ?6, old_last = ?7",
            params![
                apex,
                apex_text(apex).unwrap_or_default(),
                until.value(),
                max_expire,
                command.as_slice(),
                old_serials.first().value(),
                old_serials.last().value(),
            ],
        )
        .map_err(|error| StoreError::failed("writing a row of the quarantine", &error))?;
    let before = old.map(|old| QuarantineContent {
        until: old.until,
        max_expire: old.max_expire,
        old: Some(old.old),
    });
    Ok((
        before,
        QuarantineContent {
            until,
            max_expire,
            old: Some(old_serials),
        },
    ))
}

/// Take the quarantine rows `archived` of the copy of an archive into `transaction`, at `now`, by
/// the union of their apexes. For an apex on both sides, the later `until`, the larger
/// EXPIRE and the shortest arc that holds both arcs of old serials stay, with the id of
/// the command of the row whose `until` stays, the local one where the two are equal. A row that
/// the prune deletes counts nowhere: the local ones go first, and one of the copy stays out.
/// The caller merged the witness rows first, which the prune reads, and held
/// the rows of the copy to [`check_copy`].
///
/// # Errors
///
/// [`StoreError::QuarantineUnionFull`] where the union passes [`MAX_QUARANTINE_ROWS`], before the
/// first row of the union, with the earliest deadline of a row of the union that the prune can
/// delete, when a place frees.
pub(super) fn union(
    transaction: &Transaction<'_>,
    archived: &[QuarantineRow],
    now: UnixSeconds,
) -> Result<(), StoreError> {
    prune(transaction, now)?;
    let mut incoming: Vec<(&QuarantineRow, Option<QuarantineRow>)> = Vec::new();
    for row in archived {
        if !prunable(transaction, row, now)? {
            incoming.push((row, stored(transaction, &row.apex)?));
        }
    }
    let held: i64 = transaction
        .query_row("SELECT COUNT(*) FROM quarantine", [], |row| row.get(0))
        .map_err(|error| StoreError::failed("counting the quarantine", &error))?;
    let rows = usize::try_from(held)
        .unwrap_or(usize::MAX)
        .saturating_add(incoming.iter().filter(|(_, old)| old.is_none()).count());
    if rows > MAX_QUARANTINE_ROWS {
        // Only a row of an apex with no witness row goes by its deadline.
        let held: Option<i64> = transaction
            .query_row(
                "SELECT MIN(until) FROM quarantine
                 WHERE apex NOT IN (SELECT apex FROM witness)",
                [],
                |row| row.get(0),
            )
            .map_err(|error| StoreError::failed("reading the quarantine", &error))?;
        let mut earliest = held;
        for (row, _) in &incoming {
            if !has_witness_row(transaction, &row.apex)? {
                earliest =
                    Some(earliest.map_or(row.until.value(), |held| held.min(row.until.value())));
            }
        }
        return Err(StoreError::QuarantineUnionFull {
            rows,
            limit: MAX_QUARANTINE_ROWS,
            earliest: earliest.unwrap_or(now.value()),
        });
    }
    for (archive, old) in incoming {
        let merged = match old {
            None => archive.clone(),
            Some(old) => {
                let merged = QuarantineRow {
                    apex: old.apex.clone(),
                    until: old.until.max(archive.until),
                    max_expire: old.max_expire.max(archive.max_expire),
                    command: if archive.until > old.until {
                        archive.command
                    } else {
                        old.command
                    },
                    old: old.old.with(archive.old),
                };
                if merged == old {
                    continue;
                }
                merged
            }
        };
        transaction
            .execute(
                "INSERT INTO quarantine (apex, name, until, max_expire, command, old_first, old_last)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
                 ON CONFLICT (apex) DO UPDATE SET name = ?2, until = ?3, max_expire = ?4,
                   command = ?5, old_first = ?6, old_last = ?7",
                params![
                    merged.apex,
                    apex_text(&merged.apex).unwrap_or_default(),
                    merged.until.value(),
                    merged.max_expire,
                    merged.command.as_slice(),
                    merged.old.first().value(),
                    merged.old.last().value(),
                ],
            )
            .map_err(|error| StoreError::failed("merging a row of the quarantine", &error))?;
    }
    Ok(())
}

/// The latest deadline that a write of this server can hold at `now`: a command at `now` or before
/// it, plus [`UNKNOWN_EXPIRE`]. A union keeps the later `until` of one row and the larger EXPIRE of
/// another, and a command that does not move `until` raises the EXPIRE alone, so a row can hold an
/// `until` past its time plus its own EXPIRE, and no smaller bound holds.
pub(super) fn latest_until(now: UnixSeconds) -> UnixSeconds {
    UnixSeconds::new(now.value().saturating_add(i64::from(UNKNOWN_EXPIRE)))
}

/// Hold each quarantine row of the copy of an archive, `archived`, to [`latest_until`] at `now`.
/// No write makes a row past it, so such a row is damage of the copy. It would hold a place of the
/// quarantine long after any secondary could hold the zone, and no command frees it, so a restore
/// merges nothing of the copy.
///
/// # Errors
///
/// [`StoreError::QuarantineCopyPastBound`] for the first such row, in the order of the apex.
pub(super) fn check_copy(archived: &[QuarantineRow], now: UnixSeconds) -> Result<(), StoreError> {
    let bound = latest_until(now);
    match archived.iter().find(|row| row.until > bound) {
        Some(row) => Err(StoreError::QuarantineCopyPastBound {
            apex: apex_text(&row.apex).unwrap_or_default(),
            until: row.until.value(),
            bound: bound.value(),
        }),
        None => Ok(()),
    }
}

/// Whether a witness row stands at `apex`.
fn has_witness_row(transaction: &Transaction<'_>, apex: &[u8]) -> Result<bool, StoreError> {
    transaction
        .query_row(
            "SELECT EXISTS (SELECT 1 FROM witness WHERE apex = ?1)",
            params![apex],
            |row| row.get(0),
        )
        .map_err(|error| StoreError::failed("reading the witness", &error))
}

/// Whether the prune deletes `row` at `now`: its `until` passed, and no witness row stands at its
/// apex.
fn prunable(
    transaction: &Transaction<'_>,
    row: &QuarantineRow,
    now: UnixSeconds,
) -> Result<bool, StoreError> {
    Ok(row.until <= now && !has_witness_row(transaction, &row.apex)?)
}

/// Delete each quarantine row whose `until` is at or before `now` and whose apex has no witness
/// row, and give how many went. No zone served at such an apex since the command, because a serve
/// makes a witness row, so each secondary failed every refresh for the largest EXPIRE, and dropped
/// its copy. Any other row stays until a command replaces it, also once the zone serves past its
/// old serials: a secondary that refreshed while the served serial was behind its own still holds
/// its copy.
pub(super) fn prune(transaction: &Transaction<'_>, now: UnixSeconds) -> Result<usize, StoreError> {
    transaction
        .execute(
            "DELETE FROM quarantine
             WHERE until <= ?1 AND apex NOT IN (SELECT apex FROM witness)",
            params![now.value()],
        )
        .map_err(|error| StoreError::failed("pruning the quarantine", &error))
}

/// One batch of [`super::SerialWitness::prune_quarantine`] in `transaction`: the deletes of
/// [`prune`], `most` of them at most.
fn prune_at_most(
    transaction: &Transaction<'_>,
    now: UnixSeconds,
    most: usize,
) -> Result<usize, StoreError> {
    transaction
        .execute(
            "DELETE FROM quarantine WHERE apex IN (SELECT apex FROM quarantine
             WHERE until <= ?1 AND apex NOT IN (SELECT apex FROM witness) LIMIT ?2)",
            params![now.value(), i64::try_from(most).unwrap_or(i64::MAX)],
        )
        .map_err(|error| StoreError::failed("pruning the quarantine", &error))
}

impl super::SerialWitness {
    /// Delete each quarantine row whose deadline passed at `now` and whose apex has no witness row,
    /// and give how many went. The start runs it beside
    /// [`super::SerialWitness::prune_applied`], and each audited command and each restore run it
    /// first, the command inside its own transaction. This one deletes in batches, each a long
    /// write of its own, as the prunes of the witness do.
    pub fn prune_quarantine(&self, now: UnixSeconds) -> Result<usize, StoreError> {
        self.pruned(|transaction, most| prune_at_most(transaction, now, most))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
