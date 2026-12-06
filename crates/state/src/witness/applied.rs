//! The table `applied` of the part `serials`: one entry per audited command, `accept`, `raise` or
//! `reset`, written in the transaction of its rows.
//!
//! The command writes its audit row in `control.sqlite` first, at `received`. Then it writes its
//! rows here with its entry, in one transaction. The entry holds the id of the command, the lineage
//! of this store and the fingerprint of the intent. So a settle of an audit row that a crash left
//! at `received` reads the id here and compares no values.

use rusqlite::{OptionalExtension as _, Transaction, params};
use tadoru_core::UnixSeconds;

use super::{SerialWitness, WitnessFile};
use crate::error::StoreError;

/// The second migration of the part `serials`.
pub(super) const MIGRATION_2: &str = "
    -- One entry per audited command. `settled` is 'open' from the transaction of the rows until
    -- the settle, and `settled_at` is set exactly when it is not 'open'.
    CREATE TABLE applied (
        command     BLOB    PRIMARY KEY CHECK (length(command) = 16),
        lineage     BLOB    NOT NULL CHECK (length(lineage) = 16),
        fingerprint BLOB    NOT NULL CHECK (length(fingerprint) = 32),
        at          INTEGER NOT NULL,
        settled     TEXT    NOT NULL CHECK (settled IN ('open', 'applied', 'failed', 'unknown')),
        settled_at  INTEGER,
        CHECK ((settled = 'open') = (settled_at IS NULL))
    ) STRICT;
    -- The prune and the reserve read the settled entries, oldest first.
    CREATE INDEX applied_by_settle ON applied (settled, settled_at);
";

/// How many entries `applied` holds.
pub const MAX_APPLIED: usize = 100_000;

/// How many entries a restore leaves in `applied` at most ([`SerialWitness::merge`]). The last
/// [`MAX_APPLIED`] - `MAX_RESTORED_APPLIED` places belong to `accept`, `raise` and `reset`, so the
/// cap never refuses a command of recovery.
pub const MAX_RESTORED_APPLIED: usize = 99_000;

/// How long a settled entry stays, in seconds: 30 days. An open entry stays until its settle.
pub const APPLIED_KEEP_SECONDS: i64 = 30 * 86_400;

/// How the audit row of an entry settled, as the entry keeps it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AppliedState {
    /// From the transaction of the rows until the settle of the audit row.
    Open,
    /// The command landed.
    Applied,
    /// The command did not land. An entry exists only where its rows landed, so only a settle of
    /// another kind of record writes it.
    Failed,
    /// Nothing can prove what the command did, such as an entry whose audit row a restore replaced.
    Unknown,
}

impl AppliedState {
    pub(super) fn label(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Applied => "applied",
            Self::Failed => "failed",
            Self::Unknown => "unknown",
        }
    }

    fn from_label(label: &str) -> Option<Self> {
        match label {
            "open" => Some(Self::Open),
            "applied" => Some(Self::Applied),
            "failed" => Some(Self::Failed),
            "unknown" => Some(Self::Unknown),
            _ => None,
        }
    }
}

/// What step 2 of an audited command holds of its audit row: the id, the kind, the witness that
/// the audit row names, and the fingerprint of its intent. Step 2 is refused where any of them
/// does not hold.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AppliedCommand {
    /// The id of the command: 128 fresh random bits, so no older ledger can make it again.
    pub command: [u8; 16],
    /// The kind of the command. Each write of step 2 is of it.
    pub kind: super::WitnessCommandKind,
    /// The lineage of the store that the audit row names. The write is refused where the store
    /// has another.
    pub lineage: [u8; 16],
    /// The mark of a lost history of that store at step 1. The write is refused where it changed.
    pub history_lost: Option<UnixSeconds>,
    /// The fingerprint of the intent ([`super::WitnessIntent::fingerprint`]). The write is refused
    /// where the rows that it meets and writes give another.
    pub fingerprint: [u8; 32],
}

/// One entry of `applied`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AppliedEntry {
    pub command: [u8; 16],
    pub lineage: [u8; 16],
    pub fingerprint: [u8; 32],
    /// When the rows landed, in seconds since 1970.
    pub at: UnixSeconds,
    pub settled: AppliedState,
    /// When the entry settled, or `None` while it is open.
    pub settled_at: Option<UnixSeconds>,
}

impl SerialWitness {
    /// The entry of `command`, or `None` where `applied` holds none.
    pub fn applied(&self, command: [u8; 16]) -> Result<Option<AppliedEntry>, StoreError> {
        let connection = self.lock();
        connection
            .query_row(
                &format!("SELECT {COLUMNS} FROM applied WHERE command = ?1"),
                params![command.as_slice()],
                read_entry,
            )
            .optional()
            .map_err(|error| StoreError::failed("reading an entry of applied", &error))?
            .transpose()
    }

    /// Every entry that is open, oldest first. At most one is, because a command refuses to start
    /// beside an open entry.
    pub fn open_applied(&self) -> Result<Vec<AppliedEntry>, StoreError> {
        let connection = self.lock();
        let mut statement = connection
            .prepare(&format!(
                "SELECT {COLUMNS} FROM applied WHERE settled = 'open' ORDER BY at, command"
            ))
            .map_err(|error| StoreError::failed("reading applied", &error))?;
        let entries = statement
            .query_map([], read_entry)
            .map_err(|error| StoreError::failed("reading applied", &error))?;
        entries
            .map(|entry| entry.map_err(|error| StoreError::failed("reading applied", &error))?)
            .collect()
    }

    /// Settle the open entry of `command` as `settled`, at `now`. A second settle with the same
    /// state changes nothing.
    ///
    /// # Errors
    ///
    /// [`StoreError::Refused`] for a settle as `Open`, for an id that `applied` does not hold, and
    /// for an entry that settled already with another state.
    pub fn settle_applied(
        &self,
        command: [u8; 16],
        settled: AppliedState,
        now: UnixSeconds,
    ) -> Result<(), StoreError> {
        if settled == AppliedState::Open {
            return Err(StoreError::refused(
                &"a settle names a state other than open",
            ));
        }
        #[cfg(any(test, all(feature = "test-support", debug_assertions)))]
        if FAIL_NEXT_SETTLE.with(|fail| fail.replace(false)) {
            return Err(StoreError::failed(
                "settling an entry of applied",
                &"the test seam failed this settle",
            ));
        }
        self.short(|transaction| {
            let found: Option<String> = transaction
                .query_row(
                    "SELECT settled FROM applied WHERE command = ?1",
                    params![command.as_slice()],
                    |row| row.get(0),
                )
                .optional()
                .map_err(|error| StoreError::failed("reading an entry of applied", &error))?;
            match found.as_deref().and_then(AppliedState::from_label) {
                None => {
                    return Err(StoreError::refused(
                        &"applied holds no entry of the command",
                    ));
                }
                Some(AppliedState::Open) => {
                    transaction
                        .execute(
                            "UPDATE applied SET settled = ?1, settled_at = ?2 WHERE command = ?3",
                            params![settled.label(), now.value(), command.as_slice()],
                        )
                        .map_err(|error| {
                            StoreError::failed("settling an entry of applied", &error)
                        })?;
                }
                Some(same) if same == settled => {}
                Some(_) => {
                    return Err(StoreError::refused(
                        &"the entry of the command settled already, with another state",
                    ));
                }
            }
            Ok(())
        })
    }

    /// Every entry, in the order of the id: what a merge of a restore takes from a copy.
    pub(super) fn entries(&self) -> Result<Vec<AppliedEntry>, StoreError> {
        let connection = self.lock();
        let mut statement = connection
            .prepare(&format!("SELECT {COLUMNS} FROM applied ORDER BY command"))
            .map_err(|error| StoreError::failed("reading applied", &error))?;
        let entries = statement
            .query_map([], read_entry)
            .map_err(|error| StoreError::failed("reading applied", &error))?;
        entries
            .map(|entry| entry.map_err(|error| StoreError::failed("reading applied", &error))?)
            .collect()
    }

    /// Delete each settled entry that settled [`APPLIED_KEEP_SECONDS`] or more before `now`, and
    /// give how many went. An open entry stays. The start and the hourly tick run it, and each
    /// audited command runs it first. It deletes in batches, each a long write of its own, as
    /// [`super::SerialWitness`] prunes.
    ///
    /// The time is a [`UnixSeconds`], so a bare number is refused:
    ///
    /// ```compile_fail,E0308
    /// fn takes(witness: &state::SerialWitness) {
    ///     let _ = witness.prune_applied(1_000_i64);
    /// }
    /// ```
    ///
    /// The same call with a time builds:
    ///
    /// ```
    /// fn takes(witness: &state::SerialWitness) {
    ///     let _ = witness.prune_applied(tadoru_core::UnixSeconds::new(1_000));
    /// }
    /// ```
    pub fn prune_applied(&self, now: UnixSeconds) -> Result<usize, StoreError> {
        self.pruned(|transaction, most| prune_at_most(transaction, now, most))
    }
}

#[cfg(any(test, all(feature = "test-support", debug_assertions)))]
thread_local! {
    /// The seam of a failed settle of an entry, for this thread.
    static FAIL_NEXT_SETTLE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Make the next [`SerialWitness::settle_applied`] of this thread fail before it writes, so a test
/// of `config` reaches a settle at a start that fails after another settle stood. It builds as
/// [`SerialWitness::fail_next_write`] does.
#[cfg(any(test, all(feature = "test-support", debug_assertions)))]
pub fn fail_next_settle_for_tests() {
    FAIL_NEXT_SETTLE.with(|fail| fail.set(true));
}

/// The twin of [`fail_next_settle_for_tests`], as for the hook of a failed write.
#[cfg(all(not(test), not(debug_assertions), feature = "test-support"))]
#[allow(dead_code)]
fn fail_next_settle_for_tests() {}

pub(super) const COLUMNS: &str = "command, lineage, fingerprint, at, settled, settled_at";

pub(super) fn read_entry(
    row: &rusqlite::Row<'_>,
) -> rusqlite::Result<Result<AppliedEntry, StoreError>> {
    let (command, lineage, fingerprint): (Vec<u8>, Vec<u8>, Vec<u8>) =
        (row.get(0)?, row.get(1)?, row.get(2)?);
    let settled: String = row.get(4)?;
    let unreadable =
        |problem: &str| StoreError::unreadable("applied", super::hex(&command), problem);
    let built = (|| {
        Ok(AppliedEntry {
            command: <[u8; 16]>::try_from(command.as_slice())
                .map_err(|_| unreadable("an id of another size"))?,
            lineage: <[u8; 16]>::try_from(lineage.as_slice())
                .map_err(|_| unreadable("a lineage of another size"))?,
            fingerprint: <[u8; 32]>::try_from(fingerprint.as_slice())
                .map_err(|_| unreadable("a fingerprint of another size"))?,
            at: UnixSeconds::new(row.get(3).map_err(|error| unreadable(&error.to_string()))?),
            settled: AppliedState::from_label(&settled)
                .ok_or_else(|| unreadable("an unknown settle"))?,
            settled_at: row
                .get::<_, Option<i64>>(5)
                .map_err(|error| unreadable(&error.to_string()))?
                .map(UnixSeconds::new),
        })
    })();
    Ok(built)
}

/// The deletes of [`SerialWitness::prune_applied`], all of them, in `transaction`: a command and
/// a merge prune first in their own transaction.
pub(super) fn prune(transaction: &Transaction<'_>, now: UnixSeconds) -> Result<usize, StoreError> {
    transaction
        .execute(
            "DELETE FROM applied WHERE settled <> 'open' AND settled_at <= ?1",
            params![now.value().saturating_sub(APPLIED_KEEP_SECONDS)],
        )
        .map_err(|error| StoreError::failed("pruning applied", &error))
}

/// One batch of [`SerialWitness::prune_applied`] in `transaction`: the same deletes, `most` of
/// them at most.
fn prune_at_most(
    transaction: &Transaction<'_>,
    now: UnixSeconds,
    most: usize,
) -> Result<usize, StoreError> {
    transaction
        .execute(
            "DELETE FROM applied WHERE command IN (SELECT command FROM applied
             WHERE settled <> 'open' AND settled_at <= ?1 LIMIT ?2)",
            params![
                now.value().saturating_sub(APPLIED_KEEP_SECONDS),
                i64::try_from(most).unwrap_or(i64::MAX)
            ],
        )
        .map_err(|error| StoreError::failed("pruning applied", &error))
}

/// Open the entry of `command` in the transaction of its rows: refuse another lineage, an open
/// entry of another command and an id that `applied` holds, prune, make a place where the table is
/// full, and write the entry at `now`.
pub(super) fn open_entry(
    transaction: &Transaction<'_>,
    file: &WitnessFile,
    command: &AppliedCommand,
    now: UnixSeconds,
) -> Result<(), StoreError> {
    let id = super::hex(&command.command);
    if command.lineage != file.lineage {
        return Err(StoreError::WitnessLineage { command: id });
    }
    if command.history_lost != file.history_lost {
        return Err(StoreError::WitnessHistoryChanged { command: id });
    }
    let open: Option<Vec<u8>> = transaction
        .query_row(
            "SELECT command FROM applied WHERE settled = 'open' LIMIT 1",
            [],
            |row| row.get(0),
        )
        .optional()
        .map_err(|error| StoreError::failed("reading applied", &error))?;
    if let Some(open) = open {
        return Err(StoreError::WitnessCommandOpen {
            command: super::hex(&open),
        });
    }
    let taken: bool = transaction
        .query_row(
            "SELECT EXISTS (SELECT 1 FROM applied WHERE command = ?1)",
            params![command.command.as_slice()],
            |row| row.get(0),
        )
        .map_err(|error| StoreError::failed("reading applied", &error))?;
    if taken {
        return Err(StoreError::WitnessCommandTaken { command: id });
    }
    prune(transaction, now)?;
    // The reserve: where the table is full, the oldest settled entries give way, whatever their
    // age. No entry is open here, so each entry can give way.
    let entries: i64 = transaction
        .query_row("SELECT COUNT(*) FROM applied", [], |row| row.get(0))
        .map_err(|error| StoreError::failed("counting applied", &error))?;
    let over = usize::try_from(entries)
        .unwrap_or(usize::MAX)
        .saturating_add(1)
        .saturating_sub(MAX_APPLIED);
    if over > 0 {
        transaction
            .execute(
                "DELETE FROM applied WHERE command IN (SELECT command FROM applied
                   WHERE settled <> 'open' ORDER BY settled_at, at, command LIMIT ?1)",
                params![i64::try_from(over).unwrap_or(i64::MAX)],
            )
            .map_err(|error| StoreError::failed("making a place in applied", &error))?;
    }
    transaction
        .execute(
            "INSERT INTO applied (command, lineage, fingerprint, at, settled, settled_at)
             VALUES (?1, ?2, ?3, ?4, 'open', NULL)",
            params![
                command.command.as_slice(),
                command.lineage.as_slice(),
                command.fingerprint.as_slice(),
                now.value(),
            ],
        )
        .map_err(|error| StoreError::failed("writing an entry of applied", &error))?;
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
