//! The era of record changes that a restore moves up.
//!
//! A restore puts the archive's ledger in place, and then moves the era up by one, so
//! every row of the archive answers no more. That closes the rows only where each holds an era
//! that the ledger has had, and only where the move itself takes, so one rule here holds the
//! ledger to both: before the files are replaced, by a move that it rolls back, and again in the
//! transaction that moves the era.

use rusqlite::{Connection, ErrorCode, Transaction};

use super::super::{ControlStore, Length, kept_nothing};
use crate::error::StoreError;

/// The refusal of a ledger whose era is at its maximum.
const AT_ITS_MAXIMUM: &str = "the era of the record changes of this ledger is at its maximum, \
                              so a restore cannot close its stored answers";

/// The refusal of a ledger that holds an era it has not had.
const NOT_AN_ERA: &str = "the record changes of this ledger hold an era that it has not had, so \
                          a restore cannot close their stored answers";

/// The refusal of a ledger whose era does not take the move up.
const NOT_MOVED: &str = "the era of the record changes of this ledger does not move up by one, \
                         so a restore cannot close its stored answers";

fn refused(problem: &str) -> StoreError {
    StoreError::Refused {
        problem: problem.to_string(),
    }
}

/// The current era of `connection`, where a move up closes every row of `record_changes`: exactly
/// one row of `record_change_era`, with the id 1 and an integer era from 1 and below `i64::MAX`,
/// and every row of `record_changes` of an integer era from 1 through it. Any other ledger is
/// refused, so a restore never makes a row of a damaged era current.
fn closable(connection: &Connection) -> Result<i64, StoreError> {
    let failed =
        |error: rusqlite::Error| StoreError::failed("reading the era of record changes", &error);
    let (rows, kept, era): (i64, i64, Option<i64>) = connection
        .query_row(
            "SELECT count(*),
                    coalesce(sum(id = 1 AND typeof(era) = 'integer' AND era >= 1), 0),
                    max(CASE WHEN typeof(era) = 'integer' THEN era END)
             FROM record_change_era",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .map_err(failed)?;
    let era = match (rows, kept, era) {
        (1, 1, Some(era)) => era,
        _ => return Err(refused(NOT_AN_ERA)),
    };
    if era == i64::MAX {
        return Err(refused(AT_ITS_MAXIMUM));
    }
    match outside(connection, era).map_err(failed)? {
        true => Err(refused(NOT_AN_ERA)),
        false => Ok(era),
    }
}

/// Whether a row of `record_changes` holds an era outside 1 through `through`.
fn outside(connection: &Connection, through: i64) -> rusqlite::Result<bool> {
    connection.query_row(
        "SELECT EXISTS (SELECT 1 FROM record_changes
                         WHERE typeof(era) <> 'integer' OR era < 1 OR era > ?1)",
        [through],
        |row| row.get(0),
    )
}

/// Move the era of `transaction` from `era` up by one, and hold the move to what it has to do:
/// one row changed in the whole statement, its triggers included, one row of the era left, with
/// the id 1 and the new era, and every row of `record_changes` still of an era through `era`, so
/// below the new one. A trigger of the ledger that ignores the update, aborts it, or writes beside
/// it, in any table, is refused, because the stored answers would stay open or their rows would
/// change. Nothing commits here.
fn move_up(transaction: &Transaction<'_>, era: i64) -> Result<i64, StoreError> {
    let failed =
        |error: rusqlite::Error| StoreError::failed("moving the era of record changes", &error);
    let new = era + 1;
    // Every row that the statement and its triggers change counts here. Review found a trigger that
    // deleted the rows of `record_changes` beside the move.
    let before = transaction.total_changes();
    let changed = transaction
        .execute("UPDATE record_change_era SET era = ?1 WHERE id = 1", [new])
        .map_err(|error| match error.sqlite_error_code() {
            // A trigger that aborts the move is the ledger's own, not the disk.
            Some(ErrorCode::ConstraintViolation) => refused(NOT_MOVED),
            _ => failed(error),
        })?;
    let all = transaction.total_changes().wrapping_sub(before);
    let (rows, now): (i64, Option<i64>) = transaction
        .query_row(
            "SELECT count(*), max(CASE WHEN id = 1 AND typeof(era) = 'integer' THEN era END)
             FROM record_change_era",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .map_err(failed)?;
    if changed != 1
        || all != 1
        || rows != 1
        || now != Some(new)
        || outside(transaction, era).map_err(failed)?
    {
        return Err(refused(NOT_MOVED));
    }
    Ok(new)
}

impl ControlStore {
    /// The current era of record changes, where a restore of this ledger can close every row of
    /// it by a move up, and [`StoreError::Refused`] where it cannot: an era at its maximum, a
    /// table of the era, or a row, that holds an era the ledger has not had, or an era that does
    /// not take the move. It runs the move in a transaction that it rolls back, so it writes
    /// nothing. A restore runs it on the staged copy of the archive, after its migrations and
    /// before anything is replaced, or on the ledger of the state root where the archive carries
    /// none, and [`ControlStore::advance_record_change_era`] holds the
    /// ledger to the same rule.
    pub fn check_record_change_era(&self) -> Result<u64, StoreError> {
        let era = self.queued(Length::Short, |transaction| {
            kept_nothing(transaction, |transaction| {
                let era = closable(transaction)?;
                move_up(transaction, era)?;
                Ok(era)
            })
        })?;
        Ok(u64::try_from(era).unwrap_or(0))
    }

    /// Move the era of record changes up by one, in one IMMEDIATE transaction, and give the new
    /// era back, so every row of the ledger answers no more: a settled row is replaced by a start
    /// of its key, and a pending row, or a row that waits for the repair, holds its key until the
    /// recovery. A ledger that [`ControlStore::check_record_change_era`] refuses is refused here
    /// the same way, with nothing written, also where the move does not take. A restore calls it
    /// right after the files of the archive are in place, and before its mark clears.
    pub fn advance_record_change_era(&self) -> Result<u64, StoreError> {
        let era = self.queued(Length::Short, |transaction| {
            move_up(transaction, closable(transaction)?)
        })?;
        Ok(u64::try_from(era).unwrap_or(0))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::num::NonZeroU64;
    use std::sync::mpsc;
    use tadoru_core::{Revision, UnixSeconds};

    use tadoru_core::CommandId;

    use super::super::super::queue_tests::{
        BOUND, alone, last_began, let_go, tell_when_asked, waits,
    };
    use super::super::super::{ControlStore, JournalPlace};
    use super::super::audit::JournalBases;
    use super::super::insert::{RecordLimits, RecordRequest, RecordStart, RecordStarted};
    use super::super::kinds::{
        AnswerBody, RecordKey, RecordList, RecordOutcome, RecordOutcomes, RecordPlace,
        RecordsVersion,
    };
    use super::super::settle::RecordSettlement;
    use crate::error::StoreError;

    const WIDE: RecordLimits = RecordLimits {
        caller_journal: NonZeroU64::MAX,
        caller_quiet: NonZeroU64::MAX,
        zone_journal: NonZeroU64::MAX,
        server_journal: NonZeroU64::MAX,
        audit_rows: NonZeroU64::MAX,
        audit_seconds: NonZeroU64::MAX,
        zone_pinned: NonZeroU64::MAX,
        server_pinned: NonZeroU64::MAX,
    };

    fn request(octet: u8, fingerprint: u8) -> RecordRequest<'static> {
        RecordRequest {
            key: RecordKey::new([octet; 16]),
            caller: "alice",
            fingerprint: [fingerprint; 32],
            precondition: None,
            revision: Revision::new(4),
            zone: "a-test",
            user: "operator",
            by: crate::control::tests::tester(),
            summary: "zone records",
            counts_shared_quotas: true,
            kind: crate::RecordKind::Change,
        }
    }

    fn outcomes(acted: bool) -> RecordOutcomes {
        let line = RecordOutcome {
            list: RecordList::Add,
            acted,
        };
        RecordOutcomes::new(vec![line], dns_proto::Serial::new(1)).unwrap()
    }

    fn pending(octet: u8) -> RecordStart {
        RecordStart::Pending {
            place: RecordPlace::new(JournalPlace {
                journal: [octet; 16],
                sequence: 1,
            })
            .unwrap(),
            outcomes: outcomes(true),
        }
    }

    fn unchanged() -> RecordStart {
        RecordStart::Unchanged {
            outcomes: outcomes(false),
            version: RecordsVersion::new([5; 16]),
            body: AnswerBody::new(b"{}".to_vec()).unwrap(),
        }
    }

    fn start(
        store: &ControlStore,
        octet: u8,
        fingerprint: u8,
        build: impl FnOnce(&CommandId) -> RecordStart,
    ) -> Result<RecordStarted, StoreError> {
        store.start_record_change(
            &request(octet, fingerprint),
            &WIDE,
            &JournalBases::new(Revision::new(4)),
            UnixSeconds::new(100),
            build,
        )
    }

    fn era(store: &ControlStore) -> i64 {
        store
            .lock_for_tests()
            .query_row("SELECT era FROM record_change_era", [], |row| row.get(0))
            .unwrap()
    }

    fn fresh() -> (tempfile::TempDir, ControlStore) {
        let dir = tempfile::tempdir().unwrap();
        let store = crate::state_file::testing::control(dir.path()).unwrap();
        (dir, store)
    }

    /// A settled row, a pending row and a row that waits for the repair, of the keys 1, 2 and 3.
    fn three_rows(store: &ControlStore) {
        assert!(matches!(
            start(store, 1, 1, |_| unchanged()),
            Ok(RecordStarted::New(_))
        ));
        assert!(matches!(
            start(store, 2, 1, |_| pending(2)),
            Ok(RecordStarted::New(_))
        ));
        let Ok(RecordStarted::New(command)) = start(store, 3, 1, |_| pending(3)) else {
            panic!("no start")
        };
        store
            .settle_record_change(
                &RecordKey::new([3; 16]),
                &command,
                UnixSeconds::new(100),
                |_| RecordSettlement::Applied {
                    version: None,
                    body: AnswerBody::new(b"{}".to_vec()).unwrap(),
                },
            )
            .unwrap();
        super::super::tests::without_the_prefix_rule(store);
        let connection = store.lock_for_tests();
        connection
            .execute_batch("DROP TRIGGER record_change_state_follows_result")
            .unwrap();
        connection
            .execute(
                "UPDATE commands SET state = 'received', problem = NULL, finished_at = NULL
                 WHERE id = ?1",
                [command.as_str()],
            )
            .unwrap();
    }

    /// A move of the era up by one closes every row of the ledger, of the first era and of each
    /// later one: before it, each key is held; after it, a start of the settled key goes, with
    /// another fingerprint too, and a start of the pending key and of the key that waits for the
    /// repair is `RecoveryOwed`. The check before it writes nothing. Review found the rows of era 2
    /// and later untested through the start.
    #[test]
    fn a_move_of_the_era_closes_every_row() {
        for moved in 0..3 {
            let (_dir, store) = fresh();
            for _ in 0..moved {
                store.advance_record_change_era().unwrap();
            }
            let at = moved + 1;
            three_rows(&store);
            for octet in [1, 2, 3] {
                let held = start(&store, octet, 1, |_| unchanged());
                assert!(
                    matches!(
                        held,
                        Ok(RecordStarted::Held(_)) | Err(StoreError::RecoveryOwed { .. })
                    ),
                    "{at} {octet}: {held:?}"
                );
            }
            assert_eq!(store.check_record_change_era().unwrap(), at);
            assert_eq!(era(&store), at.cast_signed());
            assert_eq!(store.advance_record_change_era().unwrap(), at + 1);
            assert_eq!(era(&store), (at + 1).cast_signed());
            for octet in [1, 2, 3] {
                assert_eq!(
                    store
                        .stored_record_change(&RecordKey::new([octet; 16]), UnixSeconds::new(100))
                        .unwrap(),
                    None
                );
            }
            let replaced = start(&store, 1, 9, |_| unchanged());
            assert!(
                matches!(replaced, Ok(RecordStarted::New(_))),
                "{at}: {replaced:?}"
            );
            for octet in [2, 3] {
                let owed = start(&store, octet, 9, |_| unchanged());
                assert!(
                    matches!(owed, Err(StoreError::RecoveryOwed { .. })),
                    "{at} {octet}: {owed:?}"
                );
            }
            assert_eq!(store.advance_record_change_era().unwrap(), at + 2);
        }
    }

    fn rows(store: &ControlStore) -> Vec<String> {
        let connection = store.lock_for_tests();
        let mut found = Vec::new();
        for query in [
            "SELECT quote(id) || quote(era) FROM record_change_era ORDER BY id",
            "SELECT quote(key_id) || quote(era) || quote(result) FROM record_changes
             ORDER BY key_id",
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

    fn refused(store: &ControlStore, words: &str) {
        let before = rows(store);
        for found in [
            store.check_record_change_era(),
            store.advance_record_change_era(),
        ] {
            assert!(
                matches!(&found, Err(StoreError::Refused { problem }) if problem.contains(words)),
                "{found:?}"
            );
        }
        assert_eq!(rows(store), before, "nothing written");
    }

    /// An era at its maximum has no room to move up: the check and the move refuse it, and write
    /// nothing.
    #[test]
    fn an_era_at_its_maximum_is_refused() {
        let (_dir, store) = fresh();
        three_rows(&store);
        store
            .lock_for_tests()
            .execute("UPDATE record_change_era SET era = ?1", [i64::MAX])
            .unwrap();
        refused(&store, "at its maximum");
        // One below goes, to the maximum, and then no further.
        let (_dir, store) = fresh();
        store
            .lock_for_tests()
            .execute("UPDATE record_change_era SET era = ?1", [i64::MAX - 1])
            .unwrap();
        assert_eq!(
            store.advance_record_change_era().unwrap(),
            i64::MAX.unsigned_abs()
        );
        refused(&store, "at its maximum");
    }

    /// A ledger that holds an era it has not had is refused, with nothing written: a row of an
    /// era past the current one, which a move would make current, a row of era 0, a row whose
    /// era is no integer, and a table of the era with a second row or an era of 0. The table of
    /// the era is `STRICT`, so its era is an integer.
    #[test]
    fn a_ledger_with_an_era_it_has_not_had_is_refused() {
        let damages = [
            "UPDATE record_changes SET era = 2 WHERE key_id = x'KEY'",
            "UPDATE record_changes SET era = 0 WHERE key_id = x'KEY'",
            "UPDATE record_changes SET era = 1.0 WHERE key_id = x'KEY'",
            "UPDATE record_changes SET era = NULL WHERE key_id = x'KEY'",
            "INSERT INTO record_change_era (id, era) VALUES (2, 1)",
            "UPDATE record_change_era SET era = 0",
            // One row, of another id, which the update of the move would not reach.
            "UPDATE record_change_era SET id = 2",
        ];
        for damage in damages {
            let (_dir, store) = fresh();
            three_rows(&store);
            super::super::era::loosen(&store);
            store
                .lock_for_tests()
                .execute_batch(&format!(
                    "PRAGMA ignore_check_constraints = ON;
                     DROP TRIGGER IF EXISTS record_change_keeps_its_era;
                     DROP TRIGGER IF EXISTS record_change_settles_once;
                     DROP TRIGGER IF EXISTS record_change_era_starts_once;
                     DROP TRIGGER IF EXISTS record_change_era_moves_up;
                     {};",
                    damage.replace("KEY", &"01".repeat(16))
                ))
                .unwrap();
            refused(&store, "has not had");
        }
    }

    /// A ledger whose own trigger keeps the move from closing its rows is refused by the check and
    /// by the move, with nothing written: one that aborts the update, one that ignores it, and one
    /// that moves the rows of `record_changes` up with the era. Review found the check blind to all
    /// three, and the move reporting a move that did not take.
    #[test]
    fn a_ledger_whose_trigger_keeps_the_move_from_taking_is_refused() {
        let triggers = [
            "CREATE TRIGGER abort_here BEFORE UPDATE ON record_change_era
             BEGIN SELECT RAISE(ABORT, 'aborted for the test'); END;",
            "CREATE TRIGGER ignore_here BEFORE UPDATE ON record_change_era
             BEGIN SELECT RAISE(IGNORE); END;",
            "DROP TRIGGER record_change_keeps_its_era;
             DROP TRIGGER record_change_settles_once;
             CREATE TRIGGER follow_here AFTER UPDATE ON record_change_era
             BEGIN UPDATE record_changes SET era = NEW.era; END;",
            // Writes beside the move, which leave the era and the rows of its eras as the move
            // wants them: a delete of the stored answers, and a change of a command.
            "CREATE TRIGGER wipe_here AFTER UPDATE ON record_change_era
             BEGIN DELETE FROM record_changes WHERE result = 'unchanged'; END;",
            "CREATE TRIGGER touch_here AFTER UPDATE ON record_change_era
             BEGIN UPDATE commands SET summary = 'touched'; END;",
        ];
        for trigger in triggers {
            let (_dir, store) = fresh();
            three_rows(&store);
            store.lock_for_tests().execute_batch(trigger).unwrap();
            refused(&store, "does not move up");
            assert_eq!(era(&store), 1, "{trigger}");
        }
    }

    /// A check runs the move and rolls it back, so a check, however often, leaves the era where
    /// it was, and the move after it moves once.
    #[test]
    fn a_check_moves_nothing() {
        let (_dir, store) = fresh();
        three_rows(&store);
        let before = rows(&store);
        for _ in 0..3 {
            assert_eq!(store.check_record_change_era().unwrap(), 1);
        }
        assert_eq!(rows(&store), before);
        assert_eq!(store.advance_record_change_era().unwrap(), 2);
    }

    /// Two stores on one file move the era one after the other: the first holds the lock of
    /// SQLite outside the write queue, as another process does, and the second waits for it in the
    /// busy handler of its write, begins only after the first commits, and the era is up by two.
    /// The restore holds the lock of the state root, so this is the rule of SQLite alone; no two
    /// restores run at once. It runs alone, in a child process, so the second meets no write of
    /// another test in the queue and sleeps in the busy handler alone.
    #[test]
    fn two_stores_move_the_era_one_after_the_other() {
        if !alone(
            "control::record_changes::era_move::tests::two_stores_move_the_era_one_after_the_other",
        ) {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let first = crate::state_file::testing::control(dir.path()).unwrap();
        let second = crate::state_file::testing::control(dir.path()).unwrap();
        let (inside, waiting) = mpsc::channel();
        let (go, released) = mpsc::channel::<()>();
        let (asked, has_asked) = mpsc::channel();
        let (first, second) = (&first, &second);
        let ((two, began), committing, waited) = std::thread::scope(|scope| {
            let holder = scope.spawn(move || {
                let connection = first.lock_for_tests();
                connection.execute_batch("BEGIN IMMEDIATE").unwrap();
                connection
                    .execute("UPDATE record_change_era SET era = era + 1", [])
                    .unwrap();
                let _ = inside.send(());
                let let_go = let_go(&released, BOUND);
                let committing = std::time::Instant::now();
                connection.execute_batch("COMMIT").unwrap();
                (committing, let_go)
            });
            let held = waiting.recv_timeout(BOUND).is_ok();
            let mover = scope.spawn(move || {
                tell_when_asked(asked);
                let moved = held.then(|| second.advance_record_change_era());
                (moved, last_began())
            });
            // The second meets the lock of the first in its busy handler, and sleeps there. Every
            // failure lets the first go before a join.
            let waited = match held {
                true => waits(&has_asked, BOUND),
                false => Err("the first never held the lock"),
            };
            drop(go);
            let committing = holder.join().unwrap();
            (mover.join().unwrap(), committing, waited)
        });
        if let Err(problem) = waited {
            panic!("{problem}");
        }
        let Some(two) = two else {
            panic!("the second moved");
        };
        let (committing, let_go) = committing;
        if let Err(problem) = let_go {
            panic!("{problem}");
        }
        assert_eq!(two.unwrap(), 3);
        assert!(
            began.unwrap() >= committing,
            "the second began after the commit of the first"
        );
    }

    /// A ledger from before migrations 11 and 12, as an old archive holds one: its rows take era
    /// 1 when the restore opens the staged copy, and a move to 2 closes them.
    #[test]
    fn a_ledger_from_before_migrations_11_and_12_is_closed() {
        for migrations in [10, 11] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join(crate::state_file::STATE_FILE);
            {
                let connection = super::super::super::open(
                    &path,
                    super::super::super::Durability::Flush,
                    &super::super::super::MIGRATIONS[..migrations],
                )
                .unwrap();
                connection
                    .execute_batch(&format!(
                        "INSERT INTO commands (id, origin, actor, summary, state, received_at,
                                               finished_at)
                         VALUES ('records:{key}:{tail}', 'api', 'operator', 'old', 'activated',
                                 1, 1);
                         INSERT INTO command_zones VALUES ('records:{key}:{tail}', 'a-test');
                         INSERT INTO record_changes (key_id, command, caller, fingerprint,
                           revision, result, settled_at, outcomes, serial, version, status, body)
                         VALUES (x'{key}', 'records:{key}:{tail}', 'alice', x'{fingerprint}', 4,
                                 'unchanged', 100, x'00', 1, x'{version}', 200, x'7b7d');",
                        key = "01".repeat(16),
                        tail = "ab".repeat(16),
                        fingerprint = "11".repeat(32),
                        version = "05".repeat(16),
                    ))
                    .unwrap();
            }
            let store = crate::state_file::testing::control(dir.path()).unwrap();
            assert!(
                store
                    .stored_record_change(&RecordKey::new([1; 16]), UnixSeconds::new(100))
                    .unwrap()
                    .is_some()
            );
            assert_eq!(store.check_record_change_era().unwrap(), 1, "{migrations}");
            assert_eq!(store.advance_record_change_era().unwrap(), 2);
            assert_eq!(
                store
                    .stored_record_change(&RecordKey::new([1; 16]), UnixSeconds::new(100))
                    .unwrap(),
                None
            );
        }
    }
}
