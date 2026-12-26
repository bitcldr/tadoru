//! The settlement of a pending record change, and the reads of the rows
//! that the recovery of a start makes: the rows owed a result, and the commands that rows name.

use std::collections::HashSet;

use rusqlite::{OptionalExtension as _, params};
use tadoru_core::{CommandId, CommandState, UnixSeconds};

use super::super::{ControlStore, Length, MAX_TEXT, hex, truncated};
use super::kinds::{
    AnswerBody, ProblemStatus, RecordChange, RecordKey, RecordResult, RecordSettled, RecordsVersion,
};
use super::stored::raw_record_change;
use crate::error::StoreError;

/// What the problem of an `unknown` command starts with, so the audit does not say that the change
/// failed.
const NOT_KNOWN: &str = "the outcome is not known: ";

/// The problem of a command that the repair of the start moves on: the ledger settled the change
/// and its command stayed at `received`, which the repair says, and nothing more.
const REPAIRED: &str = "the ledger settled the change, and the start moved its command";

/// How a pending record change settles: the results that come after a pending row alone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecordSettlement {
    /// The append landed at its place. The version is `None` where the recovery could not read the
    /// record of the revision.
    Applied {
        version: Option<RecordsVersion>,
        body: AnswerBody,
    },
    /// The append did not land at its place.
    Failed {
        status: ProblemStatus,
        problem: String,
        body: AnswerBody,
    },
    /// Whether the append landed is not known. The store puts "the outcome is not known: " before
    /// the problem.
    Unknown { problem: String, body: AnswerBody },
}

/// What [`ControlStore::settle_record_change`] found, and what it did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SettledRecordChange {
    /// The row settled now, as it reads after the commit.
    Now(RecordChange),
    /// The row held the same settlement already, so nothing is written.
    Already(RecordChange),
    /// The row settled otherwise: another result, another answer, or its command at another state
    /// or problem. The ledger and the caller disagree, so nothing is written, and the caller logs
    /// both. This is the row as it reads.
    Otherwise(RecordChange),
    /// The key holds no row of the command: no row, or the row of a later command, which a start
    /// put in after the row of this one left its window. Nothing is written, and the builder is
    /// not called.
    Gone,
}

/// A settlement as the ledger keeps it: the settled result of the row, and the state and the
/// problem of its command, with the problem prefixed and cut.
struct Canonical {
    settled: RecordSettled,
    body: AnswerBody,
    state: CommandState,
    problem: Option<String>,
}

impl Canonical {
    /// The canonical form of `settlement` of `row`: its place, and for `applied` its outcomes,
    /// come from the row. `None` where the row settled in a way that no such settlement matches:
    /// with no journal, or `failed` or `unknown` for an `applied` settlement.
    fn of(row: &RecordChange, settlement: RecordSettlement) -> Option<Self> {
        let (place, outcomes) = match row.result() {
            RecordResult::Pending { place, outcomes } => (place, Some(outcomes)),
            RecordResult::Settled { settled, .. } => match settled {
                RecordSettled::Applied {
                    place, outcomes, ..
                } => (place, Some(outcomes)),
                RecordSettled::Failed { place, .. } | RecordSettled::Unknown { place } => {
                    (place, None)
                }
                _ => return None,
            },
        };
        Some(match settlement {
            RecordSettlement::Applied { version, body } => Self {
                settled: RecordSettled::Applied {
                    place: *place,
                    outcomes: outcomes?.clone(),
                    version,
                },
                body,
                state: CommandState::Activated,
                problem: None,
            },
            RecordSettlement::Failed {
                status,
                problem,
                body,
            } => Self {
                settled: RecordSettled::Failed {
                    place: *place,
                    status,
                },
                body,
                state: CommandState::Failed,
                problem: Some(truncated(&problem, MAX_TEXT)),
            },
            RecordSettlement::Unknown { problem, body } => Self {
                settled: RecordSettled::Unknown { place: *place },
                body,
                state: CommandState::Failed,
                problem: Some(truncated(&format!("{NOT_KNOWN}{problem}"), MAX_TEXT)),
            },
        })
    }
}

impl ControlStore {
    /// Settle the pending record change of `key` and of the command `command` as `settle` gives it
    /// from the row, in one SQL transaction, in this order: the witnesses of `applied`, its place
    /// in `journal_places` and the highest sequence of its journal, then the result and the answer,
    /// then the state and the problem of the command. A place that another command holds is
    /// [`StoreError::PlaceHeld`], and a place that the command holds already stays.
    ///
    /// A key with no row of `command` is [`SettledRecordChange::Gone`], before `settle` runs: a key
    /// names a later command once the row of an earlier one left its window, so a late settlement
    /// never settles the row of another command. A row that holds the same settlement already, the
    /// problem prefixed and cut as the ledger keeps it, gives [`SettledRecordChange::Already`] and
    /// writes nothing: the settled row is frozen, so a second call compares. A row settled
    /// otherwise is [`SettledRecordChange::Otherwise`], with nothing written.
    ///
    /// `settle` runs while the store holds its lock and the write transaction, so it must be fast,
    /// and it must not call the store. It gives the settlement and the body of its answer from the
    /// row as it reads, pending or, for a second call, settled: its command, its outcomes and its
    /// serial.
    pub fn settle_record_change(
        &self,
        key: &RecordKey,
        command: &CommandId,
        now: UnixSeconds,
        settle: impl FnOnce(&RecordChange) -> RecordSettlement,
    ) -> Result<SettledRecordChange, StoreError> {
        let now = now.value();
        let failed =
            |error: rusqlite::Error| StoreError::failed("settling a record change", &error);
        let refused = |problem: &str| StoreError::Refused {
            problem: problem.to_string(),
        };
        // `BEGIN IMMEDIATE`, so a second settlement of the key waits for the first and compares.
        self.queued(Length::Short, |transaction| {
        let row = match raw_record_change(transaction, key)? {
            Some(row) if row.command() == command => row,
            _ => return Ok(SettledRecordChange::Gone),
        };
        let command = command.as_str();
        let state_of = || -> Result<(String, Option<String>), StoreError> {
            transaction
                .query_row(
                    "SELECT state, problem FROM commands WHERE id = ?1",
                    [command],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .map_err(failed)
        };
        let Some(canonical) = Canonical::of(&row, settle(&row)) else {
            return Ok(SettledRecordChange::Otherwise(row));
        };
        if let RecordResult::Settled {
            settled,
            body: kept,
            ..
        } = row.result()
        {
            let (state, problem) = state_of()?;
            let same = &canonical.settled == settled
                && &canonical.body == kept
                && state == canonical.state.label()
                && problem == canonical.problem;
            return Ok(match same {
                true => SettledRecordChange::Already(row),
                false => SettledRecordChange::Otherwise(row),
            });
        }
        if let RecordSettled::Applied { place, .. } = &canonical.settled {
            let (journal, sequence) = place.place().row()?;
            let holder: Option<String> = transaction
                .query_row(
                    "SELECT command FROM journal_places WHERE journal = ?1 AND sequence = ?2",
                    params![journal.as_slice(), sequence],
                    |row| row.get(0),
                )
                .optional()
                .map_err(failed)?;
            match holder {
                Some(holder) if holder == command => {}
                Some(holder) => {
                    return Err(StoreError::PlaceHeld {
                        journal: hex(&journal),
                        sequence,
                        holder,
                    });
                }
                None => {
                    transaction
                        .execute(
                            "INSERT INTO journal_places (command, journal, sequence)
                             VALUES (?1, ?2, ?3)",
                            params![command, journal.as_slice(), sequence],
                        )
                        .map_err(failed)?;
                }
            }
            transaction
                .execute(
                    "INSERT INTO journal_highest (journal, sequence) VALUES (?1, ?2)
                     ON CONFLICT (journal) DO UPDATE SET sequence = MAX(sequence, excluded.sequence)",
                    params![journal.as_slice(), sequence],
                )
                .map_err(failed)?;
        }
        let (result, version, status) = match &canonical.settled {
            RecordSettled::Applied { version, .. } => (
                "applied",
                version.map(|version| version.octets().to_vec()),
                200,
            ),
            RecordSettled::Failed { status, .. } => ("failed", None, status.get()),
            RecordSettled::Unknown { .. } => ("unknown", None, 500),
            _ => return Err(refused("a settlement that writes no journal")),
        };
        let counted = result == "applied";
        transaction
            .execute(
                "UPDATE record_changes
                 SET result = ?2, settled_at = ?3, version = ?4, status = ?5, body = ?6,
                     outcomes = CASE WHEN ?7 THEN outcomes END,
                     serial = CASE WHEN ?7 THEN serial END,
                     added = CASE WHEN ?7 THEN added END,
                     removed = CASE WHEN ?7 THEN removed END,
                     in_effect = CASE WHEN ?7 THEN in_effect END,
                     skipped = CASE WHEN ?7 THEN skipped END
                 WHERE key_id = ?1",
                params![
                    key.octets().as_slice(),
                    result,
                    now,
                    version,
                    status,
                    canonical.body.as_bytes(),
                    counted,
                ],
            )
            .map_err(failed)?;
        transaction
            .execute(
                "UPDATE commands SET state = ?2, problem = ?3, finished_at = ?4 WHERE id = ?1",
                params![command, canonical.state.label(), canonical.problem, now],
            )
            .map_err(failed)?;
        let settled = raw_record_change(transaction, key)?
            .ok_or_else(|| refused("no record change has the key"))?;
        Ok(SettledRecordChange::Now(settled))
        })
    }
}

impl ControlStore {
    /// Every row of `record_changes` that the recovery of a start has to see, in the order of its
    /// key: each row that is owed a result, as it reads with every rule of the read but the
    /// window, and each row that does not read, as its [`StoreError::Unreadable`]. A row is owed a
    /// result where it is pending, or where it settled `applied`, `failed` or `unknown` and its
    /// command stayed at `received`. The recovery and the try of an owed result read it.
    ///
    /// No row that does not read is passed over, and none is taken as done, so a damaged row
    /// never hides the others: the recovery settles what reads and reports the rest. Each key id
    /// is held to its 16 octets before it is read, and a row whose key id is not is named by its
    /// row id, after the rows with a key. An error of SQL is the error of the whole list.
    pub fn owed_record_changes(&self) -> Result<Vec<Result<RecordChange, StoreError>>, StoreError> {
        let failed =
            |error: rusqlite::Error| StoreError::failed("listing owed record changes", &error);
        let mut connection = self.lock();
        let transaction = connection.savepoint().map_err(failed)?;
        let ids: Vec<(i64, Option<Vec<u8>>)> = {
            let mut statement = transaction
                .prepare(
                    "SELECT rowid, CASE WHEN typeof(key_id) = 'blob' AND octet_length(key_id) = 16
                                        THEN key_id END
                     FROM record_changes ORDER BY rowid",
                )
                .map_err(failed)?;
            statement
                .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
                .map_err(failed)?
                .collect::<Result<_, _>>()
                .map_err(failed)?
        };
        let mut keys = Vec::with_capacity(ids.len());
        let mut damaged = Vec::new();
        for (rowid, key) in ids {
            match key.and_then(|key| <[u8; 16]>::try_from(key).ok()) {
                Some(key) => keys.push(RecordKey::new(key)),
                None => damaged.push(rowid),
            }
        }
        keys.sort_by_key(RecordKey::octets);
        damaged.sort_unstable();
        let mut owed = Vec::new();
        for key in keys {
            match raw_record_change(&transaction, &key) {
                Ok(Some(row)) => {
                    if owes(&transaction, &row)? {
                        owed.push(Ok(row));
                    }
                }
                Ok(None) => {}
                Err(error @ StoreError::Unreadable { .. }) => owed.push(Err(error)),
                Err(error) => return Err(error),
            }
        }
        owed.extend(damaged.into_iter().map(|rowid| {
            Err(StoreError::unreadable(
                "record_changes",
                format!("row {rowid}"),
                "a key id that is not 16 octets",
            ))
        }));
        Ok(owed)
    }

    /// The commands of `commands` that a row of `record_changes` names, in one read. It reads the
    /// column of the command alone, by its unique index, so a row whose other columns do not
    /// read is found too. The start decides by it which command at `received` of a record change
    /// a row holds, which only the recovery of a record change may settle, and which has no row,
    /// which the generic recovery takes. An error of SQL is the error of the whole set.
    pub fn record_change_commands(
        &self,
        commands: &[CommandId],
    ) -> Result<HashSet<CommandId>, StoreError> {
        let failed = |error: rusqlite::Error| {
            StoreError::failed("reading the commands of record changes", &error)
        };
        let mut connection = self.lock();
        let transaction = connection.savepoint().map_err(failed)?;
        let mut found = HashSet::new();
        {
            let mut statement = transaction
                .prepare("SELECT EXISTS (SELECT 1 FROM record_changes WHERE command = ?1)")
                .map_err(failed)?;
            for command in commands {
                let named: bool = statement
                    .query_row([command.as_str()], |row| row.get(0))
                    .map_err(failed)?;
                if named {
                    found.insert(command.clone());
                }
            }
        }
        Ok(found)
    }

    /// Move the command `command` of the record change of `key` to the state that follows its
    /// result, where the row settled as `applied`, `failed` or `unknown` and its command stayed at
    /// `received`, in one IMMEDIATE transaction: `activated` for `applied`, `failed` with a fixed
    /// problem for the others, which says what the repair knows and no more. The row must read,
    /// its witnesses included. A command that is at that state already stays as it is. Any other
    /// row, a row of another command, and a key with no row, are refused.
    pub fn repair_record_change(
        &self,
        key: &RecordKey,
        command: &CommandId,
        now: UnixSeconds,
    ) -> Result<(), StoreError> {
        let now = now.value();
        let failed =
            |error: rusqlite::Error| StoreError::failed("repairing a record change", &error);
        let refused = |problem: &str| StoreError::Refused {
            problem: problem.to_string(),
        };
        self.queued(Length::Short, |transaction| {
            let row = match raw_record_change(transaction, key)? {
                Some(row) if row.command() == command => row,
                _ => return Err(refused("the key holds no record change of the command")),
            };
            let (state, problem) = match row.result() {
                RecordResult::Settled {
                    settled: RecordSettled::Applied { .. },
                    ..
                } => (CommandState::Activated, None),
                RecordResult::Settled {
                    settled: RecordSettled::Failed { .. },
                    ..
                } => (CommandState::Failed, Some(REPAIRED.to_string())),
                RecordResult::Settled {
                    settled: RecordSettled::Unknown { .. },
                    ..
                } => (CommandState::Failed, Some(format!("{NOT_KNOWN}{REPAIRED}"))),
                _ => return Err(refused("a record change that no repair moves")),
            };
            let changed = transaction
                .execute(
                    "UPDATE commands SET state = ?2, problem = ?3, finished_at = ?4
                 WHERE id = ?1 AND state = 'received'",
                    params![command.as_str(), state.label(), problem, now],
                )
                .map_err(failed)?;
            if changed != 1 {
                let stands: Option<String> = transaction
                    .query_row(
                        "SELECT state FROM commands WHERE id = ?1",
                        [command.as_str()],
                        |row| row.get(0),
                    )
                    .optional()
                    .map_err(failed)?;
                if stands.as_deref() != Some(state.label()) {
                    return Err(refused("a record change whose command is not at received"));
                }
            }
            Ok(())
        })
    }
}

/// Whether `row`, which reads, is owed a result: pending, or settled with a journal and its
/// command still at `received`.
fn owes(connection: &rusqlite::Connection, row: &RecordChange) -> Result<bool, StoreError> {
    match row.result() {
        RecordResult::Pending { .. } => Ok(true),
        RecordResult::Settled {
            settled:
                RecordSettled::Applied { .. }
                | RecordSettled::Failed { .. }
                | RecordSettled::Unknown { .. },
            ..
        } => connection
            .query_row(
                "SELECT state = 'received' FROM commands WHERE id = ?1",
                [row.command().as_str()],
                |row| row.get(0),
            )
            .map_err(|error| StoreError::failed("listing owed record changes", &error)),
        RecordResult::Settled { .. } => Ok(false),
    }
}

#[cfg(test)]
mod tests;
