//! The settlement of a pending record change, and the reads of the rows
//! that the recovery of a start makes: the rows owed a result, and the commands that rows name.

use std::collections::HashSet;

use rusqlite::{OptionalExtension as _, params};
use tadoru_core::{CommandId, CommandState};

use super::super::{ControlStore, MAX_TEXT, hex, truncated};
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
        now: i64,
        settle: impl FnOnce(&RecordChange) -> RecordSettlement,
    ) -> Result<SettledRecordChange, StoreError> {
        let failed =
            |error: rusqlite::Error| StoreError::failed("settling a record change", &error);
        let refused = |problem: &str| StoreError::Refused {
            problem: problem.to_string(),
        };
        let mut connection = self.lock();
        // `BEGIN IMMEDIATE`, so a second settlement of the key waits for the first and compares.
        let transaction = connection
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(failed)?;
        let row = match raw_record_change(&transaction, key)? {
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
        let settled = raw_record_change(&transaction, key)?
            .ok_or_else(|| refused("no record change has the key"))?;
        transaction.commit().map_err(failed)?;
        Ok(SettledRecordChange::Now(settled))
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
        let transaction = connection.transaction().map_err(failed)?;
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
        let transaction = connection.transaction().map_err(failed)?;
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
    /// its witnesses included. Any other row, a row of another command, and a key with no row,
    /// are refused.
    pub fn repair_record_change(
        &self,
        key: &RecordKey,
        command: &CommandId,
        now: i64,
    ) -> Result<(), StoreError> {
        let failed =
            |error: rusqlite::Error| StoreError::failed("repairing a record change", &error);
        let refused = |problem: &str| StoreError::Refused {
            problem: problem.to_string(),
        };
        let mut connection = self.lock();
        let transaction = connection
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(failed)?;
        let row = match raw_record_change(&transaction, key)? {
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
            return Err(refused("a record change whose command is not at received"));
        }
        transaction.commit().map_err(failed)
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
#[allow(clippy::unwrap_used)]
mod tests {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::mpsc;
    use std::time::Duration;

    use tadoru_core::CommandId;

    use super::super::super::{ControlStore, JournalPlace, MAX_TEXT};
    use super::super::insert::{RecordRequest, RecordStart, RecordStarted};
    use super::super::kinds::{
        AnswerBody, ProblemStatus, RECORD_CHANGE_WINDOW, RecordChange, RecordKey, RecordList,
        RecordOutcome, RecordOutcomes, RecordPlace, RecordRefusal, RecordResult, RecordSettled,
        RecordsVersion,
    };
    use super::{RecordSettlement, SettledRecordChange};
    use crate::error::StoreError;

    /// Limits that no test of this module reaches.
    const WIDE: super::super::insert::RecordLimits = super::super::insert::RecordLimits {
        caller_journal: std::num::NonZeroU64::MAX,
        caller_quiet: std::num::NonZeroU64::MAX,
        zone_journal: std::num::NonZeroU64::MAX,
        server_journal: std::num::NonZeroU64::MAX,
        audit_rows: std::num::NonZeroU64::MAX,
        audit_seconds: std::num::NonZeroU64::MAX,
        zone_pinned: std::num::NonZeroU64::MAX,
        server_pinned: std::num::NonZeroU64::MAX,
    };

    fn request(octet: u8) -> RecordRequest<'static> {
        RecordRequest {
            key: RecordKey::new([octet; 16]),
            caller: "account-1",
            fingerprint: [0x11; 32],
            precondition: None,
            revision: 4,
            zone: "example-test",
            user: "operator",
            summary: "zone records example-test: 1 add",
            counts_shared_quotas: true,
            kind: crate::RecordKind::Change,
        }
    }

    fn place(octet: u8) -> RecordPlace {
        RecordPlace::new(JournalPlace {
            journal: [octet; 16],
            sequence: 3,
        })
        .unwrap()
    }

    fn outcomes() -> RecordOutcomes {
        let line = RecordOutcome {
            list: RecordList::Add,
            acted: true,
        };
        RecordOutcomes::new(vec![line], dns_proto::Serial::new(2026102101)).unwrap()
    }

    /// Start a pending record change of the key of `octet` at `now`, at the place of `journal`.
    fn pending_at(
        store: &ControlStore,
        octet: u8,
        journal: u8,
        now: i64,
    ) -> (RecordKey, CommandId) {
        let request = request(octet);
        let started =
            store.start_record_change(&request, &WIDE, &crate::JournalBases::new(4), now, |_| {
                RecordStart::Pending {
                    place: place(journal),
                    outcomes: outcomes(),
                }
            });
        let Ok(RecordStarted::New(command)) = started else {
            panic!("{started:?}")
        };
        (request.key, command)
    }

    /// The store with a pending record change of the key of `octet`, at the place of `octet`.
    fn pending(store: &ControlStore, octet: u8) -> (RecordKey, CommandId) {
        pending_at(store, octet, octet, 100)
    }

    fn body(text: &str) -> AnswerBody {
        AnswerBody::new(text.as_bytes().to_vec()).unwrap()
    }

    fn applied(version: Option<RecordsVersion>) -> RecordSettlement {
        RecordSettlement::Applied {
            version,
            body: body("{\"result\":\"applied\"}"),
        }
    }

    fn failed(problem: &str) -> RecordSettlement {
        RecordSettlement::Failed {
            status: ProblemStatus::new(422).unwrap(),
            problem: problem.into(),
            body: body("{}"),
        }
    }

    fn unknown(problem: &str) -> RecordSettlement {
        RecordSettlement::Unknown {
            problem: problem.into(),
            body: body("{\"type\":\"unknown\"}"),
        }
    }

    /// Every row of the tables that a settlement writes, each column quoted, in a fixed order.
    fn rows(store: &ControlStore) -> Vec<String> {
        let connection = store.lock_for_tests();
        let mut found = Vec::new();
        for query in [
            "SELECT quote(id) || quote(state) || quote(problem) || quote(finished_at)
             FROM commands ORDER BY id",
            "SELECT quote(command) || quote(zone) FROM command_zones ORDER BY command",
            "SELECT quote(key_id) || quote(command) || quote(result) || quote(settled_at) ||
                    quote(outcomes) || quote(serial) || quote(version) || quote(status) ||
                    quote(body)
             FROM record_changes ORDER BY key_id",
            "SELECT quote(command) || quote(journal) || quote(sequence) FROM journal_places
             ORDER BY journal, sequence",
            "SELECT quote(journal) || quote(sequence) FROM journal_highest ORDER BY journal",
        ] {
            let mut statement = connection.prepare(query).unwrap();
            found.extend(
                statement
                    .query_map([], |row| row.get::<_, String>(0))
                    .unwrap()
                    .map(Result::unwrap),
            );
        }
        found
    }

    fn command_of(store: &ControlStore, key: &RecordKey) -> (String, Option<String>, Option<i64>) {
        let row = store.stored_record_change(key, 200).unwrap().unwrap();
        store
            .lock_for_tests()
            .query_row(
                "SELECT state, problem, finished_at FROM commands WHERE id = ?1",
                [row.command().as_str()],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .unwrap()
    }

    fn places(store: &ControlStore, octet: u8) -> (i64, Option<i64>) {
        let journal = [octet; 16];
        let connection = store.lock_for_tests();
        let places = connection
            .query_row(
                "SELECT count(*) FROM journal_places WHERE journal = ?1",
                [journal.as_slice()],
                |row| row.get(0),
            )
            .unwrap();
        let highest = connection
            .query_row(
                "SELECT max(sequence) FROM journal_highest WHERE journal = ?1",
                [journal.as_slice()],
                |row| row.get(0),
            )
            .unwrap();
        (places, highest)
    }

    /// Put the command `other` of a dynamic update at sequence 3 of the journal of `octet`.
    fn held_by_other(store: &ControlStore, octet: u8) {
        let connection = store.lock_for_tests();
        connection
            .execute(
                "INSERT INTO commands (id, origin, summary, state, received_at)
                 VALUES ('other', 'dynamic-update', 'an update', 'activated', 1)",
                [],
            )
            .unwrap();
        connection
            .execute(
                "INSERT INTO journal_places VALUES ('other', ?1, 3)",
                [[octet; 16].as_slice()],
            )
            .unwrap();
    }

    /// Each settlement of a pending row writes its result, its answer and the state of its
    /// command, and `applied` alone its place and the highest sequence of its journal. The
    /// builder gets the pending row.
    #[test]
    fn each_settlement_writes_its_row_its_command_and_its_witnesses() {
        let dir = tempfile::tempdir().unwrap();
        let store = ControlStore::open(dir.path()).unwrap();
        let version = RecordsVersion::new([5; 16]);
        let cases = [
            (1, applied(Some(version)), "activated", None, (1, Some(3))),
            (2, applied(None), "activated", None, (1, Some(3))),
            (
                3,
                failed("the change is not in the zone"),
                "failed",
                Some("the change is not in the zone".to_string()),
                (0, None),
            ),
            (
                4,
                unknown("the sync failed"),
                "failed",
                Some("the outcome is not known: the sync failed".to_string()),
                (0, None),
            ),
        ];
        for (octet, settlement, state, problem, witnessed) in cases {
            let (key, command) = pending(&store, octet);
            let mut seen = None;
            let how = store.settle_record_change(&key, &command, 200, |row| {
                seen = Some(row.result().clone());
                settlement.clone()
            });
            let Ok(SettledRecordChange::Now(row)) = how else {
                panic!("{how:?}")
            };
            assert!(
                matches!(seen, Some(RecordResult::Pending { .. })),
                "{seen:?}"
            );
            let RecordResult::Settled { at, settled, .. } = row.result() else {
                panic!("{row:?}")
            };
            assert_eq!(*at, 200);
            let expected = match settlement {
                RecordSettlement::Applied { version, .. } => RecordSettled::Applied {
                    place: place(octet),
                    outcomes: outcomes(),
                    version,
                },
                RecordSettlement::Failed { status, .. } => RecordSettled::Failed {
                    place: place(octet),
                    status,
                },
                RecordSettlement::Unknown { .. } => RecordSettled::Unknown {
                    place: place(octet),
                },
            };
            assert_eq!(settled, &expected);
            assert_eq!(
                command_of(&store, &key),
                (state.to_string(), problem, Some(200))
            );
            assert_eq!(places(&store, octet), witnessed);
        }
    }

    /// For `applied`, a place that another command holds is refused with nothing written, and a
    /// place that the command holds already stays. The highest sequence of a journal moves up
    /// alone: it goes in where there is none, it rises where it is lower, and it stays where it is
    /// higher.
    #[test]
    fn the_witness_of_applied_holds_its_place() {
        let dir = tempfile::tempdir().unwrap();
        let store = ControlStore::open(dir.path()).unwrap();
        let (key, command) = pending(&store, 1);
        held_by_other(&store, 1);
        let before = rows(&store);
        let held = store.settle_record_change(&key, &command, 200, |_| applied(None));
        assert!(
            matches!(&held, Err(StoreError::PlaceHeld { holder, sequence: 3, .. }) if holder == "other"),
            "{held:?}"
        );
        assert_eq!(rows(&store), before);

        for (octet, highest) in [(2, Some(9)), (3, Some(1)), (4, None)] {
            let (own, command) = pending(&store, octet);
            {
                let connection = store.lock_for_tests();
                connection
                    .execute(
                        "INSERT INTO journal_places VALUES (?1, ?2, 3)",
                        rusqlite::params![command.as_str(), [octet; 16].as_slice()],
                    )
                    .unwrap();
                if let Some(highest) = highest {
                    connection
                        .execute(
                            "INSERT INTO journal_highest VALUES (?1, ?2)",
                            rusqlite::params![[octet; 16].as_slice(), highest],
                        )
                        .unwrap();
                }
            }
            let how = store.settle_record_change(&own, &command, 200, |_| applied(None));
            assert!(matches!(how, Ok(SettledRecordChange::Now(_))), "{how:?}");
            let raised = highest.map_or(3, |highest: i64| highest.max(3));
            assert_eq!(places(&store, octet), (1, Some(raised)), "{highest:?}");
        }
    }

    /// `failed` and `unknown` take no place, so another command at the place that the change
    /// meant does not stop them: the row settles, the command of the change gains no witness, and
    /// the witness of the other command stays.
    #[test]
    fn failed_and_unknown_settle_beside_another_command_at_the_place() {
        let dir = tempfile::tempdir().unwrap();
        let store = ControlStore::open(dir.path()).unwrap();
        held_by_other(&store, 1);
        for (octet, settlement) in [
            (2, failed("lost the place")),
            (3, unknown("lost the place")),
        ] {
            let (key, command) = pending_at(&store, octet, 1, 100);
            let how = store.settle_record_change(&key, &command, 200, |_| settlement);
            assert!(matches!(how, Ok(SettledRecordChange::Now(_))), "{how:?}");
            let witnesses: i64 = store
                .lock_for_tests()
                .query_row(
                    "SELECT count(*) FROM journal_places WHERE command = ?1",
                    [command.as_str()],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(witnesses, 0);
        }
        let holder: String = store
            .lock_for_tests()
            .query_row(
                "SELECT command FROM journal_places WHERE journal = ?1 AND sequence = 3",
                [[1u8; 16].as_slice()],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(holder, "other");
        assert_eq!(places(&store, 1), (1, None));
    }

    /// A second call compares the settlement as the ledger keeps it, the problem prefixed and cut,
    /// and writes nothing where it is the same. Another problem, body or result is `Otherwise`,
    /// and a key with no row is `Gone`, each with nothing written.
    #[test]
    fn a_second_settlement_compares_and_writes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let store = ControlStore::open(dir.path()).unwrap();
        let long = format!("{}é", "p".repeat(MAX_TEXT));
        let (key, command) = pending(&store, 1);
        let first = store.settle_record_change(&key, &command, 200, |_| unknown(&long));
        assert!(
            matches!(first, Ok(SettledRecordChange::Now(_))),
            "{first:?}"
        );
        let (_, problem, _) = command_of(&store, &key);
        let problem = problem.unwrap();
        assert!(problem.starts_with("the outcome is not known: "));
        assert_eq!(problem.len(), MAX_TEXT);
        let before = rows(&store);
        let again = store.settle_record_change(&key, &command, 300, |row| {
            assert!(matches!(row.result(), RecordResult::Settled { .. }));
            unknown(&long)
        });
        assert!(
            matches!(again, Ok(SettledRecordChange::Already(_))),
            "{again:?}"
        );
        assert_eq!(rows(&store), before, "a second call writes nothing");
        let others = [
            unknown("another problem"),
            RecordSettlement::Unknown {
                problem: long.clone(),
                body: body("{}"),
            },
            applied(None),
            RecordSettlement::Failed {
                status: ProblemStatus::new(500).unwrap(),
                problem: long.clone(),
                body: body("{\"type\":\"unknown\"}"),
            },
        ];
        for other in others {
            let otherwise = store.settle_record_change(&key, &command, 300, |_| other.clone());
            assert!(
                matches!(&otherwise, Ok(SettledRecordChange::Otherwise(row)) if row.key() == key),
                "{other:?}: {otherwise:?}"
            );
        }
        assert_eq!(rows(&store), before);

        let (key, command) = pending(&store, 2);
        store
            .settle_record_change(&key, &command, 200, |_| applied(None))
            .unwrap();
        let again = store.settle_record_change(&key, &command, 300, |_| applied(None));
        assert!(
            matches!(again, Ok(SettledRecordChange::Already(_))),
            "{again:?}"
        );
        let other = store.settle_record_change(&key, &command, 300, |_| {
            applied(Some(RecordsVersion::new([5; 16])))
        });
        assert!(
            matches!(other, Ok(SettledRecordChange::Otherwise(_))),
            "{other:?}"
        );

        let none =
            store.settle_record_change(&RecordKey::new([9; 16]), &command, 200, |_| applied(None));
        assert_eq!(none.unwrap(), SettledRecordChange::Gone);
    }

    /// A settlement names its command, so a late one never settles a later command of its key:
    /// once the row of the first command left its window, a start of the key puts the row of a
    /// second one in, and the settlement of the first is `Gone`, with the builder not called and
    /// nothing written. An id that no row has is `Gone` too.
    #[test]
    fn a_settlement_of_another_command_is_gone() {
        let dir = tempfile::tempdir().unwrap();
        let store = ControlStore::open(dir.path()).unwrap();
        let (key, first) = pending(&store, 1);
        store
            .settle_record_change(&key, &first, 200, |_| applied(None))
            .unwrap();
        let (again, second) = pending_at(&store, 1, 2, 200 + RECORD_CHANGE_WINDOW);
        assert_eq!(again, key);
        assert_ne!(first, second);
        let before = rows(&store);
        for command in [&first, &key.command([0xab; 16]).unwrap()] {
            let late = store.settle_record_change(&key, command, 300, |_| -> RecordSettlement {
                panic!("the builder runs for another command")
            });
            assert_eq!(late.unwrap(), SettledRecordChange::Gone);
            assert_eq!(rows(&store), before);
        }
        let row = store.stored_record_change(&key, 300).unwrap().unwrap();
        assert_eq!(row.command(), &second);
        assert!(matches!(row.result(), RecordResult::Pending { .. }));
        assert_eq!(places(&store, 2), (0, None));
    }

    /// An abort at each statement of the settlement leaves the row pending, its command at
    /// `received` and no witness: the place, the highest sequence, the row, the command.
    #[test]
    fn an_abort_at_each_statement_writes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let store = ControlStore::open(dir.path()).unwrap();
        let (key, command) = pending(&store, 1);
        let before = rows(&store);
        for (table, event) in [
            ("journal_places", "INSERT"),
            ("journal_highest", "INSERT"),
            ("record_changes", "UPDATE"),
            ("commands", "UPDATE"),
        ] {
            store
                .lock_for_tests()
                .execute_batch(&format!(
                    "CREATE TRIGGER abort_here BEFORE {event} ON {table}
                     BEGIN SELECT RAISE(ABORT, 'aborted for the test'); END;"
                ))
                .unwrap();
            let aborted = store.settle_record_change(&key, &command, 200, |_| applied(None));
            assert!(
                matches!(aborted, Err(StoreError::Failed { .. })),
                "{table}: {aborted:?}"
            );
            assert_eq!(rows(&store), before, "{table}");
            store
                .lock_for_tests()
                .execute_batch("DROP TRIGGER abort_here")
                .unwrap();
        }
        let how = store.settle_record_change(&key, &command, 200, |_| applied(None));
        assert!(matches!(how, Ok(SettledRecordChange::Now(_))), "{how:?}");
    }

    static BUSY_REACHED: AtomicBool = AtomicBool::new(false);

    /// A busy handler that says that the second store waits, for about ten seconds at most.
    fn busy(tries: i32) -> bool {
        BUSY_REACHED.store(true, Ordering::SeqCst);
        std::thread::sleep(Duration::from_millis(1));
        tries < 10_000
    }

    /// Two stores on one file settle one key: the second waits for the first in its busy
    /// handler, then finds the settlement and gets `Already`.
    #[test]
    fn a_second_store_waits_and_finds_the_settlement() {
        BUSY_REACHED.store(false, Ordering::SeqCst);
        let dir = tempfile::tempdir().unwrap();
        let first = ControlStore::open(dir.path()).unwrap();
        let second = ControlStore::open(dir.path()).unwrap();
        second.lock_for_tests().busy_handler(Some(busy)).unwrap();
        let (key, command) = pending(&first, 1);
        let (inside, waiting) = mpsc::channel();
        let (go, released) = mpsc::channel::<()>();
        let (first, second, command) = (&first, &second, &command);
        let (settled, again) = std::thread::scope(|scope| {
            let writer = scope.spawn(move || {
                first.settle_record_change(&key, command, 200, |_| {
                    inside.send(()).unwrap();
                    released.recv().unwrap();
                    applied(None)
                })
            });
            waiting.recv().unwrap();
            let reader = scope
                .spawn(move || second.settle_record_change(&key, command, 200, |_| applied(None)));
            while !BUSY_REACHED.load(Ordering::SeqCst) && !reader.is_finished() {
                std::thread::yield_now();
            }
            go.send(()).unwrap();
            (writer.join().unwrap(), reader.join().unwrap())
        });
        assert!(
            matches!(settled, Ok(SettledRecordChange::Now(_))),
            "{settled:?}"
        );
        assert!(
            matches!(again, Ok(SettledRecordChange::Already(_))),
            "{again:?}"
        );
    }

    static RACE_BUSY: AtomicBool = AtomicBool::new(false);

    fn race_busy(tries: i32) -> bool {
        RACE_BUSY.store(true, Ordering::SeqCst);
        std::thread::sleep(Duration::from_millis(1));
        tries < 10_000
    }

    /// A late settlement of a first command races a start of its key past the window on another
    /// store: the settlement waits for the start, then finds the pending row of the second command
    /// and is `Gone`, so that row stays pending with no witness.
    #[test]
    fn a_late_settlement_beside_a_start_of_its_key_is_gone() {
        RACE_BUSY.store(false, Ordering::SeqCst);
        let dir = tempfile::tempdir().unwrap();
        let first = ControlStore::open(dir.path()).unwrap();
        let second = ControlStore::open(dir.path()).unwrap();
        second
            .lock_for_tests()
            .busy_handler(Some(race_busy))
            .unwrap();
        let (key, old) = pending(&first, 1);
        first
            .settle_record_change(&key, &old, 200, |_| applied(None))
            .unwrap();
        let (inside, waiting) = mpsc::channel();
        let (go, released) = mpsc::channel::<()>();
        let (first, second, old) = (&first, &second, &old);
        let later = 200 + RECORD_CHANGE_WINDOW;
        let (started, late) = std::thread::scope(|scope| {
            let writer = scope.spawn(move || {
                first.start_record_change(
                    &request(1),
                    &WIDE,
                    &crate::JournalBases::new(4),
                    later,
                    |_| {
                        inside.send(()).unwrap();
                        released.recv().unwrap();
                        RecordStart::Pending {
                            place: place(2),
                            outcomes: outcomes(),
                        }
                    },
                )
            });
            waiting.recv().unwrap();
            let settler = scope
                .spawn(move || second.settle_record_change(&key, old, later, |_| applied(None)));
            while !RACE_BUSY.load(Ordering::SeqCst) && !settler.is_finished() {
                std::thread::yield_now();
            }
            go.send(()).unwrap();
            (writer.join().unwrap(), settler.join().unwrap())
        });
        let Ok(RecordStarted::New(new)) = started else {
            panic!("{started:?}")
        };
        assert_eq!(late.unwrap(), SettledRecordChange::Gone);
        let row = first.stored_record_change(&key, later).unwrap().unwrap();
        assert_eq!(row.command(), &new);
        assert!(matches!(row.result(), RecordResult::Pending { .. }));
        assert_eq!(places(first, 2), (0, None));
    }

    /// The command of the record change of `key`.
    fn command(store: &ControlStore, key: &RecordKey) -> CommandId {
        store
            .lock_for_tests()
            .query_row(
                "SELECT command FROM record_changes WHERE key_id = ?1",
                [key.octets().as_slice()],
                |row| row.get::<_, String>(0),
            )
            .map(|id| CommandId::new(id).unwrap())
            .unwrap()
    }

    /// Run `damage` past the trigger that holds the state of a command to its result, then put
    /// the trigger back from the text of migration 10, so what follows runs under it.
    fn past_the_state_trigger(store: &ControlStore, damage: &str, params: impl rusqlite::Params) {
        let connection = store.lock_for_tests();
        connection
            .execute_batch("DROP TRIGGER record_change_state_follows_result")
            .unwrap();
        connection.execute(damage, params).unwrap();
        let migration = super::super::MIGRATION_10;
        let start = migration
            .find("CREATE TRIGGER record_change_state_follows_result")
            .unwrap();
        let length = migration[start..].find("END;").unwrap() + "END;".len();
        connection
            .execute_batch(&migration[start..start + length])
            .unwrap();
    }

    /// Put the command of the record change of `key` back at `received`, as a writer that broke
    /// the order would leave it.
    fn left_received(store: &ControlStore, key: &RecordKey) {
        let command = command(store, key);
        past_the_state_trigger(
            store,
            "UPDATE commands SET state = 'received', problem = NULL, finished_at = NULL
             WHERE id = ?1",
            [command.as_str()],
        );
    }

    fn owed_keys(store: &ControlStore) -> Vec<Result<RecordKey, String>> {
        store
            .owed_record_changes()
            .unwrap()
            .into_iter()
            .map(|row| match row {
                Ok(row) => Ok(row.key()),
                Err(StoreError::Unreadable { id, .. }) => Err(id),
                Err(error) => panic!("{error:?}"),
            })
            .collect()
    }

    /// The owed list holds each pending row and each `applied`, `failed` or `unknown` row whose
    /// command stayed at `received`, in the order of its key. The repair moves each such command
    /// to the state that follows its result, with a fixed problem, under the trigger of the
    /// state, and refuses a pending row, a row whose command moved already, a row of another
    /// command, and a key with no row.
    #[test]
    fn the_repair_moves_a_command_that_stayed_at_received() {
        let dir = tempfile::tempdir().unwrap();
        let store = ControlStore::open(dir.path()).unwrap();
        let (waiting, _) = pending(&store, 4);
        let settlements = [
            (
                3,
                unknown("the sync failed"),
                "failed",
                Some(
                    "the outcome is not known: the ledger settled the change, and the start moved its command",
                ),
            ),
            (1, applied(None), "activated", None),
            (
                2,
                failed("the change is not in the zone"),
                "failed",
                Some("the ledger settled the change, and the start moved its command"),
            ),
        ];
        for (octet, settlement, _, _) in &settlements {
            let (key, command) = pending(&store, *octet);
            store
                .settle_record_change(&key, &command, 200, |_| settlement.clone())
                .unwrap();
        }
        let [(octet, quiet), ..] = quiet_starts();
        store
            .start_record_change(
                &request(octet),
                &WIDE,
                &crate::JournalBases::new(4),
                100,
                |_| quiet,
            )
            .unwrap();
        assert_eq!(owed_keys(&store), [Ok(waiting)], "the pending row alone");
        for octet in [2, 3, 1] {
            left_received(&store, &RecordKey::new([octet; 16]));
        }
        let key = |octet: u8| RecordKey::new([octet; 16]);
        assert_eq!(
            owed_keys(&store),
            [Ok(key(1)), Ok(key(2)), Ok(key(3)), Ok(waiting)]
        );
        let other = key(1).command([0xab; 16]).unwrap();
        for other in [other.clone(), command(&store, &key(2))] {
            let refused = store.repair_record_change(&key(1), &other, 300);
            assert!(
                matches!(refused, Err(StoreError::Refused { .. })),
                "{refused:?}"
            );
        }
        for (octet, _, state, problem) in &settlements {
            let command = command(&store, &key(*octet));
            store
                .repair_record_change(&key(*octet), &command, 300)
                .unwrap();
            assert_eq!(
                command_of(&store, &key(*octet)),
                (state.to_string(), problem.map(str::to_string), Some(300))
            );
            let again = store.repair_record_change(&key(*octet), &command, 300);
            assert!(
                matches!(again, Err(StoreError::Refused { .. })),
                "{again:?}"
            );
        }
        assert_eq!(owed_keys(&store), [Ok(waiting)]);
        let pending_refused = store.repair_record_change(&waiting, &command(&store, &waiting), 300);
        assert!(
            matches!(pending_refused, Err(StoreError::Refused { .. })),
            "{pending_refused:?}"
        );
        let none = store.repair_record_change(&key(9), &other, 300);
        assert!(matches!(none, Err(StoreError::Refused { .. })), "{none:?}");
    }

    /// A second settlement compares the state of the command too. For `applied`, `failed` and
    /// `unknown`, the same settlement is `Already` while the command is at the state that follows
    /// the result, and `Otherwise`, with nothing written, once the command is back at `received`.
    #[test]
    fn a_second_settlement_compares_the_state_of_its_command() {
        let dir = tempfile::tempdir().unwrap();
        let store = ControlStore::open(dir.path()).unwrap();
        for (octet, settlement) in [
            (1, applied(None)),
            (2, failed("the change is not in the zone")),
            (3, unknown("the sync failed")),
        ] {
            let (key, command) = pending(&store, octet);
            store
                .settle_record_change(&key, &command, 200, |_| settlement.clone())
                .unwrap();
            let before = rows(&store);
            let again = store.settle_record_change(&key, &command, 300, |_| settlement.clone());
            assert!(
                matches!(again, Ok(SettledRecordChange::Already(_))),
                "{octet}: {again:?}"
            );
            assert_eq!(rows(&store), before);
            left_received(&store, &key);
            let before = rows(&store);
            let again = store.settle_record_change(&key, &command, 300, |_| settlement.clone());
            assert!(
                matches!(again, Ok(SettledRecordChange::Otherwise(_))),
                "{octet}: {again:?}"
            );
            assert_eq!(rows(&store), before);
        }
    }

    fn quiet_starts() -> [(u8, RecordStart); 3] {
        [
            (
                5,
                RecordStart::Unchanged {
                    outcomes: RecordOutcomes::new(
                        vec![RecordOutcome {
                            list: RecordList::Add,
                            acted: false,
                        }],
                        dns_proto::Serial::new(1),
                    )
                    .unwrap(),
                    version: RecordsVersion::new([5; 16]),
                    body: body("{}"),
                },
            ),
            (
                6,
                RecordStart::NotHeld {
                    problem: "the zone is not held".into(),
                    body: body("{}"),
                },
            ),
            (
                7,
                RecordStart::Refused {
                    refusal: RecordRefusal::new("cname-beside-data", None).unwrap(),
                    status: ProblemStatus::new(422).unwrap(),
                    problem: "a CNAME beside data".into(),
                    body: body("{}"),
                },
            ),
        ]
    }

    /// A row that writes no journal, `unchanged`, `not_held` or `refused`, with its command at
    /// `received`, does not read: the read and the repair are `Unreadable`, and the owed list
    /// names it as unreadable, beside the rows that read.
    #[test]
    fn a_quiet_row_at_received_does_not_read() {
        let dir = tempfile::tempdir().unwrap();
        let store = ControlStore::open(dir.path()).unwrap();
        let (waiting, _) = pending(&store, 1);
        let mut named = vec![Ok(waiting)];
        for (octet, start) in quiet_starts() {
            let request = request(octet);
            let started = store.start_record_change(
                &request,
                &WIDE,
                &crate::JournalBases::new(4),
                100,
                |_| start,
            );
            let Ok(RecordStarted::New(command)) = started else {
                panic!("{started:?}")
            };
            left_received(&store, &request.key);
            let read = store.stored_record_change(&request.key, 100);
            assert!(
                matches!(read, Err(StoreError::Unreadable { .. })),
                "{octet}: {read:?}"
            );
            let repaired = store.repair_record_change(&request.key, &command, 300);
            assert!(
                matches!(repaired, Err(StoreError::Unreadable { .. })),
                "{octet}: {repaired:?}"
            );
            named.push(Err(format!("{:032x}", u128::from_be_bytes([octet; 16]))));
        }
        assert_eq!(owed_keys(&store), named);
    }

    /// The repair of an `applied` row whose place went is refused: the row does not read. The
    /// owed list names it as unreadable and still lists the rows that read, and a row whose key
    /// id is not 16 octets comes last, by its row id.
    #[test]
    fn a_damaged_row_hides_no_other_owed_row() {
        let dir = tempfile::tempdir().unwrap();
        let store = ControlStore::open(dir.path()).unwrap();
        let (key, command) = pending(&store, 2);
        store
            .settle_record_change(&key, &command, 200, |_| applied(None))
            .unwrap();
        left_received(&store, &key);
        let (first, _) = pending(&store, 3);
        let (last, _) = pending(&store, 1);
        // An applied row whose command is activated, so it is owed nothing while it reads.
        let (done, finished) = pending(&store, 4);
        store
            .settle_record_change(&done, &finished, 200, |_| applied(None))
            .unwrap();
        assert_eq!(owed_keys(&store), [Ok(last), Ok(key), Ok(first)]);
        store
            .lock_for_tests()
            .execute_batch(
                "DROP TRIGGER record_change_place_on_delete;
                 DELETE FROM journal_places;",
            )
            .unwrap();
        let repaired = store.repair_record_change(&key, &command, 300);
        assert!(
            matches!(repaired, Err(StoreError::Unreadable { .. })),
            "{repaired:?}"
        );
        let damaged = format!("{:032x}", u128::from_be_bytes([2; 16]));
        let also = format!("{:032x}", u128::from_be_bytes([4; 16]));
        assert_eq!(
            owed_keys(&store),
            [Ok(last), Err(damaged.clone()), Ok(first), Err(also.clone())]
        );
        let rowid: i64 = {
            let connection = store.lock_for_tests();
            connection
                .execute_batch(
                    "DROP TRIGGER record_change_settles_once;
                     PRAGMA ignore_check_constraints = ON;",
                )
                .unwrap();
            connection
                .execute(
                    "UPDATE record_changes SET key_id = ?1 WHERE key_id = ?2",
                    [[3u8; 17].as_slice(), first.octets().as_slice()],
                )
                .unwrap();
            connection
                .query_row(
                    "SELECT rowid FROM record_changes WHERE key_id = ?1",
                    [[3u8; 17].as_slice()],
                    |row| row.get(0),
                )
                .unwrap()
        };
        assert_eq!(
            owed_keys(&store),
            [
                Ok(last),
                Err(damaged),
                Err(also),
                Err(format!("row {rowid}"))
            ]
        );
    }

    /// The name of the result of `row`, as the table has it.
    fn result_of(row: &RecordChange) -> &'static str {
        match row.result() {
            RecordResult::Pending { .. } => "pending",
            RecordResult::Settled { settled, .. } => match settled {
                RecordSettled::Applied { .. } => "applied",
                RecordSettled::Unchanged { .. } => "unchanged",
                RecordSettled::NotHeld => "not_held",
                RecordSettled::Refused { .. } => "refused",
                RecordSettled::Failed { .. } => "failed",
                RecordSettled::Unknown { .. } => "unknown",
            },
        }
    }

    /// The read holds the state and the problem of the command to its result, every pairing
    /// tried: `received` with no problem for `pending`, and for `applied`, `failed` and `unknown`
    /// left behind; `activated` with none for `applied` and `unchanged`; `failed` with a problem
    /// for the rest, of 4,096 octets at most, after "the outcome is not known" for `unknown`.
    #[test]
    fn the_read_holds_the_command_to_its_result() {
        let dir = tempfile::tempdir().unwrap();
        let store = ControlStore::open(dir.path()).unwrap();
        let mut keys = Vec::new();
        let (key, _) = pending(&store, 1);
        keys.push(("pending", key));
        for (octet, settlement, result) in [
            (2, applied(None), "applied"),
            (3, failed("a problem"), "failed"),
            (4, unknown("a problem"), "unknown"),
        ] {
            let (key, command) = pending(&store, octet);
            store
                .settle_record_change(&key, &command, 200, |_| settlement)
                .unwrap();
            keys.push((result, key));
        }
        for ((_, start), result) in
            quiet_starts()
                .into_iter()
                .zip(["unchanged", "not_held", "refused"])
        {
            let request = request(10 + keys.len() as u8);
            store
                .start_record_change(&request, &WIDE, &crate::JournalBases::new(4), 100, |_| {
                    start
                })
                .unwrap();
            keys.push((result, request.key));
        }
        let not_known = "the outcome is not known: a problem".to_string();
        let long = format!("the outcome is not known: {}", "p".repeat(4096));
        let pairings: [(&str, Option<String>, &[&str]); 9] = [
            (
                "received",
                None,
                &["pending", "applied", "failed", "unknown"],
            ),
            ("received", Some("a problem".into()), &[]),
            ("activated", None, &["applied", "unchanged"]),
            ("activated", Some("a problem".into()), &[]),
            ("failed", None, &[]),
            (
                "failed",
                Some("a problem".into()),
                &["not_held", "refused", "failed"],
            ),
            (
                "failed",
                Some(not_known),
                &["not_held", "refused", "failed", "unknown"],
            ),
            ("failed", Some(long), &[]),
            ("staged", None, &[]),
        ];
        for (state, problem, readable) in pairings {
            for (result, key) in &keys {
                let command = command(&store, key);
                let (old_state, old_problem): (String, Option<String>) = store
                    .lock_for_tests()
                    .query_row(
                        "SELECT state, problem FROM commands WHERE id = ?1",
                        [command.as_str()],
                        |row| Ok((row.get(0)?, row.get(1)?)),
                    )
                    .unwrap();
                past_the_state_trigger(
                    &store,
                    "UPDATE commands SET state = ?2, problem = ?3 WHERE id = ?1",
                    rusqlite::params![command.as_str(), state, problem],
                );
                let read = store.stored_record_change(key, 200);
                let shown = problem
                    .as_ref()
                    .map(|problem| &problem[..problem.len().min(30)]);
                if readable.contains(result) {
                    let Ok(Some(row)) = &read else {
                        panic!("{result} with {state} {shown:?}: {read:?}")
                    };
                    assert_eq!(result_of(row), *result, "{state} {shown:?}");
                } else {
                    assert!(
                        matches!(read, Err(StoreError::Unreadable { .. })),
                        "{result} with {state} {shown:?}: {read:?}"
                    );
                }
                past_the_state_trigger(
                    &store,
                    "UPDATE commands SET state = ?2, problem = ?3 WHERE id = ?1",
                    rusqlite::params![command.as_str(), old_state, old_problem],
                );
            }
        }
        // A problem that is no text.
        let (_, key) = keys[2];
        past_the_state_trigger(
            &store,
            "UPDATE commands SET problem = x'61' WHERE id = ?1",
            [command(&store, &key).as_str()],
        );
        let read = store.stored_record_change(&key, 200);
        assert!(
            matches!(read, Err(StoreError::Unreadable { .. })),
            "{read:?}"
        );
    }

    /// A start of a key whose row is past its window, `applied`, `failed` or `unknown`, with its
    /// command at `received`, is `RecoveryOwed`, with its builder not called and nothing written:
    /// the repair finds that row by its key. Once the command is repaired, a start replaces the
    /// row.
    #[test]
    fn a_start_keeps_a_row_that_waits_for_the_repair() {
        let dir = tempfile::tempdir().unwrap();
        let store = ControlStore::open(dir.path()).unwrap();
        let later = 200 + RECORD_CHANGE_WINDOW;
        for (octet, settlement) in [
            (1, applied(None)),
            (2, failed("the change is not in the zone")),
            (3, unknown("the sync failed")),
        ] {
            let (key, command) = pending(&store, octet);
            store
                .settle_record_change(&key, &command, 200, |_| settlement)
                .unwrap();
            left_received(&store, &key);
            let before = rows(&store);
            let owed = store.start_record_change(
                &request(octet),
                &WIDE,
                &crate::JournalBases::new(4),
                later,
                |_| -> RecordStart {
                    panic!("the builder runs for a row that waits for the repair")
                },
            );
            let hex = format!("{octet:02x}").repeat(16);
            assert!(
                matches!(&owed, Err(StoreError::RecoveryOwed { key }) if key == &hex),
                "{octet}: {owed:?}"
            );
            assert_eq!(rows(&store), before);
            store.repair_record_change(&key, &command, later).unwrap();
            let started = store.start_record_change(
                &request(octet),
                &WIDE,
                &crate::JournalBases::new(4),
                later,
                |_| RecordStart::Pending {
                    place: place(octet + 10),
                    outcomes: outcomes(),
                },
            );
            assert!(matches!(started, Ok(RecordStarted::New(_))), "{started:?}");
        }
    }

    /// An import starts, settles and lists as a change does, with its kind and its counts in place
    /// of its outcomes: a pending import whose counts are all 0 (a note alone) is taken, `applied`
    /// keeps the counts, `failed` clears them and keeps the kind, an unchanged import that adds a
    /// record is refused, and a refusal keeps its line of the file. A start whose effect or line is
    /// of the other route writes nothing. Break: the counts left out of the insert, or the check of
    /// the route dropped.
    #[test]
    fn an_import_starts_settles_and_lists_with_its_counts() {
        use crate::{LinePlace, RecordCounts, RecordKind};
        let dir = tempfile::tempdir().unwrap();
        let store = ControlStore::open(dir.path()).unwrap();
        let import = |octet| RecordRequest {
            kind: RecordKind::Import,
            ..request(octet)
        };
        let counts = |added, removed| RecordCounts {
            added,
            removed,
            in_effect: 5,
            skipped: 1,
        };
        let counted = |added, removed| {
            RecordOutcomes::counted(counts(added, removed), dns_proto::Serial::new(7))
        };
        let start = |request: &RecordRequest<'_>, start: RecordStart| {
            store.start_record_change(request, &WIDE, &crate::JournalBases::new(4), 100, |_| start)
        };
        let columns = |octet: u8| -> (String, Option<i64>, Option<i64>, Option<i64>, Option<i64>) {
            store
                .lock_for_tests()
                .query_row(
                    "SELECT kind, added, removed, in_effect, skipped FROM record_changes
                     WHERE key_id = ?1",
                    [[octet; 16].as_slice()],
                    |row| {
                        Ok((
                            row.get(0)?,
                            row.get(1)?,
                            row.get(2)?,
                            row.get(3)?,
                            row.get(4)?,
                        ))
                    },
                )
                .unwrap()
        };

        // Pending with nothing added or removed, then applied: the counts stay.
        let pending = RecordStart::Pending {
            place: place(1),
            outcomes: counted(0, 0),
        };
        let Ok(RecordStarted::New(command)) = start(&import(1), pending) else {
            panic!("a pending import is refused")
        };
        let key = import(1).key;
        let row = store.stored_record_change(&key, 100).unwrap().unwrap();
        assert_eq!(row.kind(), RecordKind::Import);
        assert_eq!(
            row.result(),
            &RecordResult::Pending {
                place: place(1),
                outcomes: counted(0, 0),
            }
        );
        let placed = store.placed_record_changes().unwrap();
        let [Ok(placed)] = placed.as_slice() else {
            panic!("{placed:?}")
        };
        assert_eq!((placed.change(), placed.command()), (&row, &command));
        let how = store.settle_record_change(&key, &command, 200, |_| applied(None));
        let Ok(SettledRecordChange::Now(row)) = how else {
            panic!("{how:?}")
        };
        let RecordResult::Settled {
            settled: RecordSettled::Applied { outcomes: kept, .. },
            ..
        } = row.result()
        else {
            panic!("{row:?}")
        };
        assert_eq!(kept, &counted(0, 0));
        assert_eq!(
            columns(1),
            ("import".into(), Some(0), Some(0), Some(5), Some(1))
        );

        // Pending, then failed: the counts go and the kind stays.
        let pending = RecordStart::Pending {
            place: place(2),
            outcomes: counted(3, 2),
        };
        let Ok(RecordStarted::New(command)) = start(&import(2), pending) else {
            panic!("a pending import is refused")
        };
        assert_eq!(
            columns(2),
            ("import".into(), Some(3), Some(2), Some(5), Some(1))
        );
        let how = store.settle_record_change(&import(2).key, &command, 200, |_| failed("a test"));
        assert!(matches!(how, Ok(SettledRecordChange::Now(_))), "{how:?}");
        assert_eq!(columns(2), ("import".into(), None, None, None, None));
        let row = store
            .stored_record_change(&import(2).key, 200)
            .unwrap()
            .unwrap();
        assert_eq!(row.kind(), RecordKind::Import);

        // Unchanged: nothing added or removed is taken, and anything else is not.
        let unchanged = |added, removed| RecordStart::Unchanged {
            outcomes: counted(added, removed),
            version: RecordsVersion::new([5; 16]),
            body: body("{}"),
        };
        assert!(matches!(
            start(&import(3), unchanged(0, 0)),
            Ok(RecordStarted::New(_))
        ));
        assert_eq!(
            columns(3),
            ("import".into(), Some(0), Some(0), Some(5), Some(1))
        );
        for (octet, added, removed) in [(4, 1, 0), (5, 0, 1)] {
            let refused = start(&import(octet), unchanged(added, removed));
            assert!(
                matches!(refused, Err(StoreError::Refused { .. })),
                "{refused:?}"
            );
        }

        // A refusal keeps its line of the file.
        let excerpt = crate::Excerpt::new("www 300 IN A 192.0.2.1").unwrap();
        let in_file = crate::RefusedLine::in_file(70_000, excerpt.clone()).unwrap();
        let refused = |line| RecordStart::Refused {
            refusal: RecordRefusal::new("lifetime-differs", Some(line)).unwrap(),
            status: ProblemStatus::new(422).unwrap(),
            problem: "a test".into(),
            body: body("{}"),
        };
        assert!(matches!(
            start(&import(6), refused(in_file.clone())),
            Ok(RecordStarted::New(_))
        ));
        let row = store
            .stored_record_change(&import(6).key, 100)
            .unwrap()
            .unwrap();
        let RecordResult::Settled {
            settled: RecordSettled::Refused { refusal, .. },
            ..
        } = row.result()
        else {
            panic!("{row:?}")
        };
        assert_eq!(
            refusal.line().map(|line| line.place()),
            Some(LinePlace::File { line: 70_000 })
        );
        assert_eq!(columns(6), ("import".into(), None, None, None, None));

        // An effect or a line of the other route writes nothing.
        let in_list = crate::RefusedLine::new(RecordList::Add, 0, excerpt).unwrap();
        let before = store.placed_record_changes().unwrap().len();
        let crossed = [
            (
                request(7),
                RecordStart::Pending {
                    place: place(7),
                    outcomes: counted(1, 0),
                },
            ),
            (
                import(8),
                RecordStart::Pending {
                    place: place(8),
                    outcomes: outcomes(),
                },
            ),
            (request(9), refused(in_file)),
            (import(10), refused(in_list)),
        ];
        for (request, crossed) in crossed {
            let refused = start(&request, crossed);
            assert!(
                matches!(refused, Err(StoreError::Refused { .. })),
                "{refused:?}"
            );
            assert_eq!(store.stored_record_change(&request.key, 100).unwrap(), None);
        }
        assert_eq!(store.placed_record_changes().unwrap().len(), before);
    }
}
