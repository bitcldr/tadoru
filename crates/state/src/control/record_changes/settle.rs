//! The settlement of a pending record change (ADR-095, Decision 6).

use rusqlite::{OptionalExtension as _, params};
use tadoru_core::{CommandId, CommandState};

use super::super::{ControlStore, MAX_TEXT, hex, truncated};
use super::kinds::{
    AnswerBody, ProblemStatus, RecordChange, RecordKey, RecordResult, RecordSettled, RecordsVersion,
};
use super::stored::raw_record_change;
use crate::error::StoreError;

/// What the problem of an `unknown` command starts with, so the audit does not say that the change
/// failed (ADR-095 Decision 6).
const NOT_KNOWN: &str = "the outcome is not known: ";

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
    /// both (ADR-095 Decision 6). This is the row as it reads.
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
    /// from the row, in one SQL transaction, in the order of ADR-095 Decision 6: the witnesses of
    /// `applied`, its place in `journal_places` and the highest sequence of its journal, then the
    /// result and the answer, then the state and the problem of the command. A place that another
    /// command holds is [`StoreError::PlaceHeld`], and a place that the command holds already
    /// stays.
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
                     serial = CASE WHEN ?7 THEN serial END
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
        AnswerBody, ProblemStatus, RECORD_CHANGE_WINDOW, RecordKey, RecordList, RecordOutcome,
        RecordOutcomes, RecordPlace, RecordResult, RecordSettled, RecordsVersion,
    };
    use super::{RecordSettlement, SettledRecordChange};
    use crate::error::StoreError;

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
        RecordOutcomes::new(vec![line], 2026102101).unwrap()
    }

    /// Start a pending record change of the key of `octet` at `now`, at the place of `journal`.
    fn pending_at(
        store: &ControlStore,
        octet: u8,
        journal: u8,
        now: i64,
    ) -> (RecordKey, CommandId) {
        let request = request(octet);
        let started = store.start_record_change(&request, now, |_| RecordStart::Pending {
            place: place(journal),
            outcomes: outcomes(),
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
                first.start_record_change(&request(1), later, |_| {
                    inside.send(()).unwrap();
                    released.recv().unwrap();
                    RecordStart::Pending {
                        place: place(2),
                        outcomes: outcomes(),
                    }
                })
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
}
