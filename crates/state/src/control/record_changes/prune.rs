//! The prune of the window of record changes (ADR-095, Decision 10).

use super::super::ControlStore;
use super::kinds::RECORD_CHANGE_WINDOW;
use crate::error::StoreError;

/// The most rows that one prune deletes, whatever limit it is given, so it holds the write lock
/// for a bounded time. The caller calls again while a batch is full.
pub const MAX_PRUNE_ROWS: usize = 1_000;

/// The most rows that each walk of one prune reads, those that it keeps included, so the rows
/// that it keeps never make a batch long. A row that waits for the repair of the next start, or
/// a pending row of an earlier era, is kept until that start, so more than this many of them
/// ahead of a row that can go hold that row back until the start.
pub(super) const MAX_PRUNE_READ: i64 = 1_000;

/// The rows that a walk reads, with what the prune needs of each: its rowid, its command where
/// it is `unchanged`, read only within its bound, and whether it can go. A pending row, a result
/// past its bound, and a row of `applied`, `failed` or `unknown` whose command stayed at
/// `received` cannot. Each walk holds the era to an integer, because a real of the same value is
/// no era that the ledger has had.
macro_rules! walk {
    ($range:literal, $order:literal) => {
        concat!(
            "SELECT r.rowid,
                    CASE WHEN octet_length(r.command) <= 73 AND r.result = 'unchanged'
                         THEN r.command END,
                    coalesce(octet_length(r.result) <= 9 AND r.result <> 'pending'
                      AND NOT EXISTS (
                        SELECT 1 FROM commands c
                         WHERE c.state = 'received'
                           AND c.id = CASE WHEN octet_length(r.command) <= 73
                                            AND r.result IN ('applied', 'failed', 'unknown')
                                           THEN r.command END), 0)
             FROM record_changes r INDEXED BY record_changes_window
             WHERE r.settled_at IS NOT NULL AND typeof(r.era) = 'integer' AND ",
            $range,
            "
             ORDER BY ",
            $order
        )
    };
}

/// The settled rows of an era before the current one (`?1`), which a restore closed, by era, time
/// and key, `?2` of them at most. An era below 1 is none that the ledger has had, so it stays.
pub(super) const EARLIER: &str = concat!(
    walk!("r.era >= 1 AND r.era < ?1", "r.era, r.settled_at, r.key_id"),
    " LIMIT ?2"
);

/// The settled rows of the current era (`?1`) past the window by the rule of `answers_at`
/// (`?2` is the first time of settlement that still answers), by time and key, `?3` of them at
/// most.
pub(super) const PAST: &str = concat!(
    walk!("r.era = ?1 AND r.settled_at < ?2", "r.settled_at, r.key_id"),
    " LIMIT ?3"
);

impl ControlStore {
    /// Delete at most `limit` settled rows of `record_changes` that no longer answer at `now`, and
    /// never more than [`MAX_PRUNE_ROWS`], in one IMMEDIATE transaction: first the rows of an era
    /// before the current one, which a restore closed, by era, time and key, then the rows of the
    /// current era past the window ([`super::RECORD_CHANGE_WINDOW`]), by time and key. The two
    /// walks share the one budget. Each seeks its rows in the index of the window, so a batch
    /// reads no row of the current era in the window, and each reads a bounded number of rows,
    /// those that it keeps included. An `unchanged` row takes its row of `commands` with it, which
    /// takes its zone. Every other command stays as audit, with its zone and its places, and the
    /// highest sequence of each journal stays.
    ///
    /// A pending row of any era never goes, and nor does a row of `applied`, `failed` or `unknown`
    /// whose command stayed at `received`, because the repair of the next start finds it by its
    /// key. The window is a rule of time, so the read and the quotas never wait for the prune.
    /// The count comes back, so a caller calls again while a batch is full. Task 9 adds the calls.
    pub fn prune_record_changes(&self, now: i64, limit: usize) -> Result<usize, StoreError> {
        self.prune_record_changes_between(now, limit, &mut || {})
    }

    /// [`ControlStore::prune_record_changes`], with `between` run after the walks and before the
    /// deletes, so a test holds the prune there while another store waits.
    fn prune_record_changes_between(
        &self,
        now: i64,
        limit: usize,
        between: &mut dyn FnMut(),
    ) -> Result<usize, StoreError> {
        let failed = |error: rusqlite::Error| StoreError::failed("pruning record changes", &error);
        let mut room = limit.min(MAX_PRUNE_ROWS);
        // The first time of settlement that still answers at `now`, by `answers_at`.
        let first = now
            .checked_sub(RECORD_CHANGE_WINDOW - 1)
            .unwrap_or(i64::MIN);
        let mut connection = self.lock();
        let transaction = connection
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(failed)?;
        let era: i64 = transaction
            .query_row(
                "SELECT era FROM record_change_era WHERE id = 1",
                [],
                |row| row.get(0),
            )
            .map_err(failed)?;
        let mut prunable: Vec<(i64, Option<String>)> = Vec::new();
        let walks: [(&str, &[&dyn rusqlite::ToSql]); 2] = [
            (EARLIER, &[&era, &MAX_PRUNE_READ]),
            (PAST, &[&era, &first, &MAX_PRUNE_READ]),
        ];
        for (walk, parameters) in walks {
            if room == 0 {
                break;
            }
            let mut statement = transaction.prepare(walk).map_err(failed)?;
            let mut rows = statement.query(parameters).map_err(failed)?;
            while room > 0 {
                let Some(row) = rows.next().map_err(failed)? else {
                    break;
                };
                if row.get::<_, bool>(2).map_err(failed)? {
                    prunable.push((row.get(0).map_err(failed)?, row.get(1).map_err(failed)?));
                    room -= 1;
                }
            }
        }
        between();
        for (rowid, command) in &prunable {
            transaction
                .execute("DELETE FROM record_changes WHERE rowid = ?1", [rowid])
                .map_err(failed)?;
            if let Some(command) = command {
                transaction
                    .execute("DELETE FROM commands WHERE id = ?1", [command])
                    .map_err(failed)?;
            }
        }
        transaction.commit().map_err(failed)?;
        Ok(prunable.len())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::mpsc;
    use std::time::Duration;

    use tadoru_core::CommandId;

    use super::super::super::{ControlStore, JournalPlace};
    use super::super::era::loosen;
    use super::super::insert::{RecordLimits, RecordRequest, RecordStart, RecordStarted};
    use super::super::kinds::{
        AnswerBody, ProblemStatus, RECORD_CHANGE_WINDOW, RecordKey, RecordList, RecordOutcome,
        RecordOutcomes, RecordPlace, RecordRefusal, RecordsVersion, answers_at,
    };
    use super::super::settle::RecordSettlement;
    use super::{EARLIER, MAX_PRUNE_ROWS, PAST};
    use crate::error::StoreError;

    const WIDE: RecordLimits = RecordLimits {
        caller_journal: std::num::NonZeroU64::MAX,
        caller_quiet: std::num::NonZeroU64::MAX,
        zone_journal: std::num::NonZeroU64::MAX,
        server_journal: std::num::NonZeroU64::MAX,
        audit_rows: std::num::NonZeroU64::MAX,
        audit_seconds: std::num::NonZeroU64::MAX,
        zone_pinned: std::num::NonZeroU64::MAX,
        server_pinned: std::num::NonZeroU64::MAX,
    };

    /// A time well past the window of every row that the tests settle at 100.
    const NOW: i64 = 1_000_000;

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

    fn body() -> AnswerBody {
        AnswerBody::new(b"{}".to_vec()).unwrap()
    }

    fn outcomes(acted: bool) -> RecordOutcomes {
        let line = RecordOutcome {
            list: RecordList::Add,
            acted,
        };
        RecordOutcomes::new(vec![line], 1).unwrap()
    }

    fn start(store: &ControlStore, octet: u8, at: i64, start: RecordStart) -> CommandId {
        let started = store.start_record_change(
            &request(octet),
            &WIDE,
            &crate::JournalBases::new(4),
            at,
            |_| start,
        );
        let Ok(RecordStarted::New(command)) = started else {
            panic!("{started:?}")
        };
        command
    }

    fn unchanged() -> RecordStart {
        RecordStart::Unchanged {
            outcomes: outcomes(false),
            version: RecordsVersion::new([5; 16]),
            body: body(),
        }
    }

    fn not_held() -> RecordStart {
        RecordStart::NotHeld {
            problem: "the zone is not held".into(),
            body: body(),
        }
    }

    fn refused() -> RecordStart {
        RecordStart::Refused {
            refusal: RecordRefusal::new("cname-beside-data", None).unwrap(),
            status: ProblemStatus::new(422).unwrap(),
            problem: "a CNAME beside data".into(),
            body: body(),
        }
    }

    fn pending(octet: u8) -> RecordStart {
        RecordStart::Pending {
            place: RecordPlace::new(JournalPlace {
                journal: [octet; 16],
                sequence: 3,
            })
            .unwrap(),
            outcomes: outcomes(true),
        }
    }

    /// A pending start of the key of `octet` at `at`, settled at once by `settlement`.
    fn settled(
        store: &ControlStore,
        octet: u8,
        at: i64,
        settlement: RecordSettlement,
    ) -> CommandId {
        let command = start(store, octet, at, pending(octet));
        store
            .settle_record_change(&RecordKey::new([octet; 16]), &command, at, |_| settlement)
            .unwrap();
        command
    }

    fn applied() -> RecordSettlement {
        RecordSettlement::Applied {
            version: None,
            body: body(),
        }
    }

    fn failed() -> RecordSettlement {
        RecordSettlement::Failed {
            status: ProblemStatus::new(422).unwrap(),
            problem: "a test".into(),
            body: body(),
        }
    }

    fn unknown() -> RecordSettlement {
        RecordSettlement::Unknown {
            problem: "a test".into(),
            body: body(),
        }
    }

    /// The first octet of the key of each row, in the order of the key.
    fn keys(store: &ControlStore) -> Vec<u8> {
        let connection = store.lock_for_tests();
        let mut statement = connection
            .prepare("SELECT key_id FROM record_changes ORDER BY key_id")
            .unwrap();
        statement
            .query_map([], |row| row.get::<_, Vec<u8>>(0))
            .unwrap()
            .map(|key| key.unwrap()[0])
            .collect()
    }

    fn count(store: &ControlStore, sql: &str, command: &CommandId) -> i64 {
        store
            .lock_for_tests()
            .query_row(sql, [command.as_str()], |row| row.get(0))
            .unwrap()
    }

    /// Every row of the tables that the prune can touch, each column quoted, in a fixed order.
    fn rows(store: &ControlStore) -> Vec<String> {
        let connection = store.lock_for_tests();
        let mut found = Vec::new();
        for query in [
            "SELECT quote(id) || quote(state) FROM commands ORDER BY id",
            "SELECT quote(command) || quote(zone) FROM command_zones ORDER BY command",
            "SELECT quote(key_id) || quote(result) || quote(era) FROM record_changes
             ORDER BY key_id",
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

    fn next_era(store: &ControlStore) {
        store
            .lock_for_tests()
            .execute("UPDATE record_change_era SET era = era + 1", [])
            .unwrap();
    }

    /// Put the command `command` back at `received` past the trigger of its state, as a writer
    /// that broke the order would leave it.
    fn left_received(store: &ControlStore, command: &CommandId) {
        let connection = store.lock_for_tests();
        connection
            .execute_batch("DROP TRIGGER IF EXISTS record_change_state_follows_result")
            .unwrap();
        connection
            .execute(
                "UPDATE commands SET state = 'received', problem = NULL, finished_at = NULL
                 WHERE id = ?1",
                [command.as_str()],
            )
            .unwrap();
    }

    /// Each settled row past the window goes, an `unchanged` one with its command and its zone.
    /// The command of every other result stays, with its zone and its places, and the highest
    /// sequence of its journal stays. A row in the window and a pending row stay.
    #[test]
    fn the_prune_takes_each_row_past_the_window() {
        let dir = tempfile::tempdir().unwrap();
        let store = ControlStore::open(dir.path()).unwrap();
        let quiet = start(&store, 1, 100, unchanged());
        let kept = [
            start(&store, 2, 100, not_held()),
            start(&store, 3, 100, refused()),
            settled(&store, 4, 100, applied()),
            settled(&store, 5, 100, failed()),
            settled(&store, 6, 100, unknown()),
        ];
        let recent = start(&store, 7, NOW - 10, unchanged());
        start(&store, 8, 100, pending(8));
        assert_eq!(store.prune_record_changes(NOW, 100).unwrap(), 6);
        assert_eq!(keys(&store), [7, 8]);
        let commands = "SELECT count(*) FROM commands WHERE id = ?1";
        let zones = "SELECT count(*) FROM command_zones WHERE command = ?1";
        assert_eq!(count(&store, commands, &quiet), 0);
        assert_eq!(count(&store, zones, &quiet), 0);
        for command in kept.iter().chain([&recent]) {
            assert_eq!(count(&store, commands, command), 1, "{command:?}");
            assert_eq!(count(&store, zones, command), 1, "{command:?}");
        }
        let places = "SELECT count(*) FROM journal_places WHERE command = ?1";
        assert_eq!(count(&store, places, &kept[2]), 1);
        let highest: i64 = store
            .lock_for_tests()
            .query_row(
                "SELECT sequence FROM journal_highest WHERE journal = ?1",
                [[4u8; 16].as_slice()],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(highest, 3);
        assert_eq!(store.prune_record_changes(NOW, 100).unwrap(), 0);
    }

    /// A settled row of an earlier era goes, though it is in its window. A pending row of an
    /// earlier era stays, and so does a row of `applied`, `failed` or `unknown` whose command
    /// stayed at `received`, in either era, until the repair moves its command on. The rows of the
    /// current era in the window stay.
    #[test]
    fn the_prune_takes_the_settled_rows_of_an_earlier_era() {
        let dir = tempfile::tempdir().unwrap();
        let store = ControlStore::open(dir.path()).unwrap();
        start(&store, 1, NOW - 10, unchanged());
        settled(&store, 2, NOW - 10, applied());
        start(&store, 3, NOW - 10, pending(3));
        let mut owed = Vec::new();
        for (octet, settlement) in [(4, applied()), (6, failed()), (7, unknown())] {
            let command = settled(&store, octet, 100, settlement);
            left_received(&store, &command);
            owed.push((octet, command));
        }
        next_era(&store);
        start(&store, 5, NOW - 10, unchanged());
        for (octet, settlement) in [(8, applied()), (9, failed()), (10, unknown())] {
            let command = settled(&store, octet, 100, settlement);
            left_received(&store, &command);
            owed.push((octet, command));
        }
        assert_eq!(store.prune_record_changes(NOW, 100).unwrap(), 2);
        assert_eq!(keys(&store), [3, 4, 5, 6, 7, 8, 9, 10]);
        assert_eq!(store.prune_record_changes(NOW, 100).unwrap(), 0);
        for (octet, command) in &owed {
            store
                .repair_record_change(&RecordKey::new([*octet; 16]), command, NOW)
                .unwrap();
        }
        assert_eq!(store.prune_record_changes(NOW, 100).unwrap(), 6);
        assert_eq!(keys(&store), [3, 5]);
    }

    /// Damage `octet`'s row to `sql` past the `CHECK`s and the triggers that hold a settled row.
    fn damage(store: &ControlStore, octet: u8, sql: &str) {
        let connection = store.lock_for_tests();
        connection
            .execute_batch(
                "PRAGMA ignore_check_constraints = ON;
                 DROP TRIGGER IF EXISTS record_change_keeps_its_era;
                 DROP TRIGGER IF EXISTS record_change_settles_once;",
            )
            .unwrap();
        connection
            .execute(
                &format!("UPDATE record_changes SET {sql} WHERE key_id = ?1"),
                [[octet; 16].as_slice()],
            )
            .unwrap();
    }

    /// A row whose era is none that the ledger has had, 0 or below, or no integer, is a row of no
    /// earlier era and not of the current one, so the prune keeps it, in its window and past it.
    /// In its window the read and the start stay unreadable; past it, the start replaces it.
    #[test]
    fn a_row_of_an_era_the_ledger_has_not_had_stays() {
        let dir = tempfile::tempdir().unwrap();
        let store = ControlStore::open(dir.path()).unwrap();
        loosen(&store);
        next_era(&store);
        for (octet, sql) in [
            (1, "era = 0"),
            (2, "era = -3"),
            (3, "era = 1.5"),
            (4, "era = 1.0"),
        ] {
            start(&store, octet, NOW - 10, unchanged());
            damage(&store, octet, sql);
        }
        let before = rows(&store);
        assert_eq!(store.prune_record_changes(NOW, 100).unwrap(), 0);
        assert_eq!(
            store
                .prune_record_changes(NOW + RECORD_CHANGE_WINDOW, 100)
                .unwrap(),
            0
        );
        assert_eq!(rows(&store), before);
        for octet in [1, 2, 3, 4] {
            let key = RecordKey::new([octet; 16]);
            let read = store.stored_record_change(&key, NOW);
            assert!(
                matches!(read, Err(StoreError::Unreadable { .. })),
                "{read:?}"
            );
            let again = store.start_record_change(
                &request(octet),
                &WIDE,
                &crate::JournalBases::new(4),
                NOW,
                |_| unchanged(),
            );
            assert!(
                matches!(again, Err(StoreError::Unreadable { .. })),
                "{again:?}"
            );
        }
    }

    /// A batch takes at most `limit` rows, the oldest settlement first and then the key.
    #[test]
    fn the_prune_goes_in_batches_oldest_first() {
        let dir = tempfile::tempdir().unwrap();
        let store = ControlStore::open(dir.path()).unwrap();
        for (octet, at) in [(5, 300), (3, 200), (1, 200), (2, 100), (4, 400)] {
            start(&store, octet, at, unchanged());
        }
        let before = rows(&store);
        assert_eq!(store.prune_record_changes(NOW, 0).unwrap(), 0);
        assert_eq!(rows(&store), before);
        assert_eq!(store.prune_record_changes(NOW, 2).unwrap(), 2);
        assert_eq!(keys(&store), [3, 4, 5]);
        assert_eq!(store.prune_record_changes(NOW, 2).unwrap(), 2);
        assert_eq!(keys(&store), [4]);
        assert_eq!(store.prune_record_changes(NOW, 2).unwrap(), 1);
        assert_eq!(store.prune_record_changes(NOW, 2).unwrap(), 0);
    }

    /// The prune takes a row where `answers_at` says that it no longer answers, at the edges of
    /// the window and of the range of the time.
    #[test]
    fn the_window_of_the_prune_is_answers_at() {
        let nows = [
            NOW,
            i64::MIN + 5,
            i64::MIN + RECORD_CHANGE_WINDOW - 1,
            i64::MIN + RECORD_CHANGE_WINDOW,
            i64::MAX,
        ];
        for now in nows {
            let settled_values = [
                now.saturating_sub(RECORD_CHANGE_WINDOW),
                now.saturating_sub(RECORD_CHANGE_WINDOW - 1),
                now,
                i64::MIN,
                i64::MAX - RECORD_CHANGE_WINDOW,
                i64::MAX - RECORD_CHANGE_WINDOW + 1,
                i64::MAX,
            ];
            for settled in settled_values {
                let dir = tempfile::tempdir().unwrap();
                let store = ControlStore::open(dir.path()).unwrap();
                start(&store, 1, settled, unchanged());
                let pruned = store.prune_record_changes(now, 10).unwrap();
                assert_eq!(
                    pruned == 1,
                    !answers_at(Some(settled), now),
                    "now {now} settled {settled}"
                );
            }
        }
    }

    /// Each walk of the prune seeks its rows in the index of the window, in the order of the index:
    /// the earlier eras by a range of the era, the current era by the era and a range of the time.
    /// Neither scans a table or sorts.
    #[test]
    fn the_prune_seeks_the_index_of_the_window() {
        let dir = tempfile::tempdir().unwrap();
        let store = ControlStore::open(dir.path()).unwrap();
        let connection = store.lock_for_tests();
        let plan = |sql: &str, parameters: &[&dyn rusqlite::ToSql]| -> Vec<String> {
            let mut statement = connection
                .prepare(&format!("EXPLAIN QUERY PLAN {sql}"))
                .unwrap();
            statement
                .query_map(parameters, |row| row.get::<_, String>(3))
                .unwrap()
                .map(Result::unwrap)
                .collect()
        };
        for (details, search) in [
            (
                plan(EARLIER, &[&2, &10]),
                "SEARCH r USING INDEX record_changes_window (era>? AND era<?)",
            ),
            (
                plan(PAST, &[&2, &0, &10]),
                "SEARCH r USING INDEX record_changes_window (era=? AND settled_at>? AND settled_at<?)",
            ),
        ] {
            assert!(details.iter().any(|detail| detail == search), "{details:?}");
            assert!(
                !details
                    .iter()
                    .any(|detail| detail.starts_with("SCAN") || detail.contains("TEMP B-TREE")),
                "{details:?}"
            );
        }
    }

    /// How many steps of the virtual machine `sql` takes to run to its end, and how many steps of
    /// a full scan.
    fn steps(store: &ControlStore, sql: &str, parameters: &[&dyn rusqlite::ToSql]) -> (i32, i32) {
        let connection = store.lock_for_tests();
        let mut statement = connection.prepare(sql).unwrap();
        let mut rows = statement.query(parameters).unwrap();
        while rows.next().unwrap().is_some() {}
        drop(rows);
        (
            statement.get_status(rusqlite::StatementStatus::VmStep),
            statement.get_status(rusqlite::StatementStatus::FullscanStep),
        )
    }

    /// The work of a batch does not grow with the rows that it keeps: with many rows of the
    /// current era in the window, and a pending row and a row that waits for the repair of an
    /// earlier era, each walk takes about as many steps as with none, and scans nothing. A row of
    /// an earlier era settled in the future goes at once.
    #[test]
    fn the_work_of_a_batch_does_not_grow_with_the_rows_it_keeps() {
        let dir = tempfile::tempdir().unwrap();
        let store = ControlStore::open(dir.path()).unwrap();
        store
            .lock_for_tests()
            .execute_batch("PRAGMA synchronous = OFF")
            .unwrap();
        start(&store, 1, NOW + 5_000, unchanged());
        start(&store, 2, NOW - 10, pending(2));
        let owed = settled(&store, 3, 100, failed());
        left_received(&store, &owed);
        next_era(&store);
        let first = NOW - (RECORD_CHANGE_WINDOW - 1);
        let measure = |store: &ControlStore| {
            (
                steps(store, EARLIER, &[&2, &1_000]),
                steps(store, PAST, &[&2, &first, &1_000]),
            )
        };
        let few = measure(&store);
        for octet in 10..=250 {
            start(&store, octet, NOW - 10, unchanged());
        }
        let many = measure(&store);
        // 241 rows more cost a few steps of a deeper index at most, and not a step for each.
        for (before, after) in [(few.0, many.0), (few.1, many.1)] {
            assert!(after.0 <= before.0 + 20, "{before:?} {after:?}");
            assert_eq!(after.1, 0, "no full scan");
        }
        assert_eq!(store.prune_record_changes(NOW, 10).unwrap(), 1);
        assert!(keys(&store).contains(&2) && keys(&store).contains(&3));
        assert!(!keys(&store).contains(&1));
    }

    /// A batch never takes more than `MAX_PRUNE_ROWS`, whatever its limit, so the caller calls
    /// again.
    #[test]
    fn a_batch_takes_at_most_its_cap() {
        let dir = tempfile::tempdir().unwrap();
        let store = ControlStore::open(dir.path()).unwrap();
        store
            .lock_for_tests()
            .execute_batch("PRAGMA synchronous = OFF")
            .unwrap();
        let rows_past = MAX_PRUNE_ROWS + 3;
        for index in 0..rows_past {
            let mut octets = [0u8; 16];
            octets[..8].copy_from_slice(&u64::try_from(index).unwrap().to_be_bytes());
            let request = RecordRequest {
                key: RecordKey::new(octets),
                ..request(0)
            };
            let started = store.start_record_change(
                &request,
                &WIDE,
                &crate::JournalBases::new(4),
                100,
                |_| unchanged(),
            );
            assert!(matches!(started, Ok(RecordStarted::New(_))), "{started:?}");
        }
        assert_eq!(
            store.prune_record_changes(NOW, usize::MAX).unwrap(),
            MAX_PRUNE_ROWS
        );
        assert_eq!(store.prune_record_changes(NOW, usize::MAX).unwrap(), 3);
        assert_eq!(store.prune_record_changes(NOW, usize::MAX).unwrap(), 0);
    }

    /// A row past its window whose columns pass their bounds goes, and the prune reads none of
    /// them, though SQLite refuses any value past 1,000 octets: a body of 5,000 octets, and a
    /// command past its bound, which stays as audit.
    #[test]
    fn a_row_past_its_bounds_goes_unread() {
        let dir = tempfile::tempdir().unwrap();
        let store = ControlStore::open(dir.path()).unwrap();
        let long_command = format!("records:{}:{}", "02".repeat(16), "a".repeat(60));
        let normal = request(1)
            .key
            .command([0xab; 16])
            .unwrap()
            .as_str()
            .to_string();
        let written = [
            (1, normal.clone(), vec![b'b'; 5000]),
            (2, long_command.clone(), b"{}".to_vec()),
        ];
        {
            let connection = store.lock_for_tests();
            connection
                .execute_batch(
                    "PRAGMA ignore_check_constraints = ON;
                     DROP TRIGGER record_change_starts_unsettled;",
                )
                .unwrap();
            for (octet, command, body) in &written {
                connection
                    .execute(
                        "INSERT INTO commands (id, origin, actor, summary, state, received_at,
                                               finished_at)
                         VALUES (?1, 'api', 'operator', 'old', 'activated', 1, 1)",
                        [command],
                    )
                    .unwrap();
                connection
                    .execute(
                        "INSERT INTO command_zones VALUES (?1, 'example-test')",
                        [command],
                    )
                    .unwrap();
                connection
                    .execute(
                        &format!(
                            "INSERT INTO record_changes (key_id, command, caller, fingerprint,
                               revision, result, settled_at, outcomes, serial, version, status,
                               body)
                             VALUES (x'{}', ?1, 'account-1', x'{}', 4, 'unchanged', 1, x'00', 1,
                                     x'{}', 200, ?2)",
                            format!("{octet:02x}").repeat(16),
                            "11".repeat(32),
                            "05".repeat(16)
                        ),
                        rusqlite::params![command, body],
                    )
                    .unwrap();
            }
            connection
                .set_limit(rusqlite::limits::Limit::SQLITE_LIMIT_LENGTH, 1000)
                .unwrap();
        }
        assert_eq!(store.prune_record_changes(NOW, 10).unwrap(), 2);
        assert_eq!(keys(&store), Vec::<u8>::new());
        let kept = |command: &str| -> i64 {
            store
                .lock_for_tests()
                .query_row(
                    "SELECT count(*) FROM commands WHERE id = ?1",
                    [command],
                    |row| row.get(0),
                )
                .unwrap()
        };
        assert_eq!(kept(&normal), 0);
        assert_eq!(
            kept(&long_command),
            1,
            "a command past its bound stays as audit"
        );
    }

    /// An abort at a delete leaves every row as it was.
    #[test]
    fn an_abort_in_the_prune_writes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let store = ControlStore::open(dir.path()).unwrap();
        start(&store, 1, 100, refused());
        start(&store, 2, 100, unchanged());
        let before = rows(&store);
        store
            .lock_for_tests()
            .execute_batch(
                "CREATE TRIGGER abort_here BEFORE DELETE ON commands
                 BEGIN SELECT RAISE(ABORT, 'aborted for the test'); END;",
            )
            .unwrap();
        let aborted = store.prune_record_changes(NOW, 10);
        assert!(
            matches!(aborted, Err(StoreError::Failed { .. })),
            "{aborted:?}"
        );
        assert_eq!(rows(&store), before);
    }

    /// A busy handler that says that its store waits, for about ten seconds at most, through a
    /// signal of its own, so the tests of two stores that run at once never read each other's.
    macro_rules! busy_handler {
        ($signal:ident, $handler:ident) => {
            static $signal: AtomicBool = AtomicBool::new(false);
            fn $handler(tries: i32) -> bool {
                $signal.store(true, Ordering::SeqCst);
                std::thread::sleep(Duration::from_millis(1));
                tries < 10_000
            }
        };
    }
    busy_handler!(WAITED_FOR_A_START, busy_for_a_start);
    busy_handler!(WAITED_FOR_A_SETTLEMENT, busy_for_a_settlement);
    busy_handler!(WAITED_FOR_A_PRUNE, busy_for_a_prune);

    /// A prune on one store beside a start of a key past its window on another: the prune waits
    /// for the start, then leaves the pending row of the start and takes the other expired row.
    #[test]
    fn a_prune_beside_a_start_of_one_key() {
        let dir = tempfile::tempdir().unwrap();
        let first = ControlStore::open(dir.path()).unwrap();
        let second = ControlStore::open(dir.path()).unwrap();
        second
            .lock_for_tests()
            .busy_handler(Some(busy_for_a_start))
            .unwrap();
        start(&first, 1, 100, unchanged());
        start(&first, 2, 100, unchanged());
        let (inside, waiting) = mpsc::channel();
        let (go, released) = mpsc::channel::<()>();
        let (first, second) = (&first, &second);
        let (started, pruned) = std::thread::scope(|scope| {
            let writer = scope.spawn(move || {
                first.start_record_change(
                    &request(1),
                    &WIDE,
                    &crate::JournalBases::new(4),
                    NOW,
                    |_| {
                        inside.send(()).unwrap();
                        released.recv().unwrap();
                        pending(1)
                    },
                )
            });
            waiting.recv().unwrap();
            let pruner = scope.spawn(move || second.prune_record_changes(NOW, 10));
            while !WAITED_FOR_A_START.load(Ordering::SeqCst) && !pruner.is_finished() {
                std::thread::yield_now();
            }
            go.send(()).unwrap();
            (writer.join().unwrap(), pruner.join().unwrap())
        });
        assert!(matches!(started, Ok(RecordStarted::New(_))), "{started:?}");
        assert_eq!(pruned.unwrap(), 1);
        assert_eq!(keys(first), [1]);
        assert!(
            first
                .stored_record_change(&RecordKey::new([1; 16]), NOW)
                .unwrap()
                .is_some()
        );
    }

    /// A prune on one store beside a settlement of one key on another: the prune waits for the
    /// settlement, then keeps the row that settled now and takes the other expired row. A start
    /// after a prune of the expired row of its key finds no row, and goes.
    #[test]
    fn a_prune_beside_a_settlement_and_before_a_start() {
        let dir = tempfile::tempdir().unwrap();
        let first = ControlStore::open(dir.path()).unwrap();
        let second = ControlStore::open(dir.path()).unwrap();
        second
            .lock_for_tests()
            .busy_handler(Some(busy_for_a_settlement))
            .unwrap();
        let command = start(&first, 1, NOW - 10, pending(1));
        start(&first, 2, 100, unchanged());
        let (inside, waiting) = mpsc::channel();
        let (go, released) = mpsc::channel::<()>();
        let (first, second, command) = (&first, &second, &command);
        let (settled, pruned) = std::thread::scope(|scope| {
            let writer = scope.spawn(move || {
                first.settle_record_change(&RecordKey::new([1; 16]), command, NOW, |_| {
                    inside.send(()).unwrap();
                    released.recv().unwrap();
                    applied()
                })
            });
            waiting.recv().unwrap();
            let pruner = scope.spawn(move || second.prune_record_changes(NOW, 10));
            while !WAITED_FOR_A_SETTLEMENT.load(Ordering::SeqCst) && !pruner.is_finished() {
                std::thread::yield_now();
            }
            go.send(()).unwrap();
            (writer.join().unwrap(), pruner.join().unwrap())
        });
        assert!(settled.is_ok(), "{settled:?}");
        assert_eq!(pruned.unwrap(), 1);
        assert_eq!(keys(first), [1]);

        start(first, 3, 100, unchanged());
        assert_eq!(first.prune_record_changes(NOW, 10).unwrap(), 1);
        let again = first.start_record_change(
            &request(3),
            &WIDE,
            &crate::JournalBases::new(4),
            NOW,
            |_| unchanged(),
        );
        assert!(matches!(again, Ok(RecordStarted::New(_))), "{again:?}");
    }

    /// A start of a key on one store waits behind a prune on another that takes the expired row
    /// of that key, and then finds no row and goes.
    #[test]
    fn a_start_waits_behind_a_prune_of_its_key() {
        let dir = tempfile::tempdir().unwrap();
        let first = ControlStore::open(dir.path()).unwrap();
        let second = ControlStore::open(dir.path()).unwrap();
        second
            .lock_for_tests()
            .busy_handler(Some(busy_for_a_prune))
            .unwrap();
        start(&first, 1, 100, unchanged());
        let (inside, waiting) = mpsc::channel();
        let (go, released) = mpsc::channel::<()>();
        let (first, second) = (&first, &second);
        let (pruned, started) = std::thread::scope(|scope| {
            let pruner = scope.spawn(move || {
                first.prune_record_changes_between(NOW, 10, &mut || {
                    inside.send(()).unwrap();
                    released.recv().unwrap();
                })
            });
            waiting.recv().unwrap();
            let writer = scope.spawn(move || {
                second.start_record_change(
                    &request(1),
                    &WIDE,
                    &crate::JournalBases::new(4),
                    NOW,
                    |_| unchanged(),
                )
            });
            while !WAITED_FOR_A_PRUNE.load(Ordering::SeqCst) && !writer.is_finished() {
                std::thread::yield_now();
            }
            go.send(()).unwrap();
            (pruner.join().unwrap(), writer.join().unwrap())
        });
        assert_eq!(pruned.unwrap(), 1);
        let Ok(RecordStarted::New(command)) = started else {
            panic!("{started:?}")
        };
        let row = first
            .stored_record_change(&RecordKey::new([1; 16]), NOW)
            .unwrap()
            .unwrap();
        assert_eq!(row.command(), &command);
    }

    /// Write `count` settled rows of `failed` at `settled`, from the key index `from` on, in the
    /// current era, straight into the tables, with their commands at `state`. A command at
    /// `received` makes its row wait for the repair, so the prune keeps it.
    fn bulk(store: &ControlStore, from: u32, count: u32, settled: i64, state: &str) {
        let connection = store.lock_for_tests();
        connection
            .execute_batch(
                "PRAGMA synchronous = OFF;
                 DROP TRIGGER IF EXISTS record_change_starts_unsettled;
                 BEGIN;",
            )
            .unwrap();
        for index in from..from + count {
            let mut octets = [0xee; 16];
            octets[12..].copy_from_slice(&index.to_be_bytes());
            let key: String = octets.iter().map(|octet| format!("{octet:02x}")).collect();
            let id = format!("records:{key}:{}", "ab".repeat(16));
            let problem = (state != "received").then_some("a test");
            connection
                .execute(
                    "INSERT INTO commands (id, origin, actor, summary, state, problem,
                                           received_at)
                     VALUES (?1, 'api', 'operator', 'zone records', ?2, ?3, 1)",
                    rusqlite::params![id, state, problem],
                )
                .unwrap();
            connection
                .execute("INSERT INTO command_zones VALUES (?1, 'a-test')", [&id])
                .unwrap();
            connection
                .execute(
                    &format!(
                        "INSERT INTO record_changes (key_id, command, caller, fingerprint,
                           revision, result, settled_at, journal, sequence, status, body, era)
                         VALUES (x'{key}', ?1, 'account-1', x'{}', 4, 'failed', ?2, x'{}', 1,
                                 422, x'7b7d', (SELECT era FROM record_change_era))",
                        "11".repeat(32),
                        "07".repeat(16)
                    ),
                    rusqlite::params![id, settled],
                )
                .unwrap();
        }
        connection.execute_batch("COMMIT;").unwrap();
    }

    fn record_rows(store: &ControlStore) -> i64 {
        store
            .lock_for_tests()
            .query_row("SELECT count(*) FROM record_changes", [], |row| row.get(0))
            .unwrap()
    }

    /// The rows that a walk keeps do not make it long: with 1,500 or 3,000 rows of an earlier era
    /// that wait for the repair ahead of one that can go, the walk takes as many steps, and scans
    /// nothing, and the row behind them waits for the next batch after the repair. A walk with
    /// ten of them ahead takes the row behind them.
    #[test]
    fn the_rows_that_a_walk_keeps_do_not_make_it_long() {
        let measured = |kept: u32| {
            let dir = tempfile::tempdir().unwrap();
            let store = ControlStore::open(dir.path()).unwrap();
            bulk(&store, 0, kept, 100, "received");
            bulk(&store, kept, 1, 200, "failed");
            next_era(&store);
            let (steps, scans) = steps(&store, EARLIER, &[&2, &super::MAX_PRUNE_READ]);
            let pruned = store.prune_record_changes(NOW, 10).unwrap();
            (steps, scans, pruned)
        };
        let (_, _, pruned) = measured(10);
        assert_eq!(pruned, 1, "a row behind ten kept rows goes");
        let (many, scans, pruned) = measured(1_500);
        let (more, _, _) = measured(3_000);
        assert_eq!(many, more, "the walk reads no more rows for more kept rows");
        assert_eq!((scans, pruned), (0, 0));
    }

    /// The two walks share one budget: a limit of 1 takes the row of the earlier era alone, and
    /// more rows than the cap in both walks give the cap and no more.
    #[test]
    fn the_two_walks_share_one_budget() {
        let dir = tempfile::tempdir().unwrap();
        let store = ControlStore::open(dir.path()).unwrap();
        bulk(&store, 0, 1, NOW - 10, "failed");
        next_era(&store);
        bulk(&store, 1, 1, 100, "failed");
        assert_eq!(store.prune_record_changes(NOW, 1).unwrap(), 1);
        let left: Vec<i64> = {
            let connection = store.lock_for_tests();
            let mut statement = connection
                .prepare("SELECT era FROM record_changes")
                .unwrap();
            statement
                .query_map([], |row| row.get(0))
                .unwrap()
                .map(Result::unwrap)
                .collect()
        };
        assert_eq!(left, [2], "the earlier row went first");

        let dir = tempfile::tempdir().unwrap();
        let store = ControlStore::open(dir.path()).unwrap();
        let over = u32::try_from(MAX_PRUNE_ROWS).unwrap() + 5;
        bulk(&store, 0, over, NOW - 10, "failed");
        next_era(&store);
        bulk(&store, over, over, 100, "failed");
        let before = record_rows(&store);
        assert_eq!(
            store.prune_record_changes(NOW, usize::MAX).unwrap(),
            MAX_PRUNE_ROWS
        );
        assert_eq!(
            record_rows(&store),
            before - i64::try_from(MAX_PRUNE_ROWS).unwrap()
        );
    }

    /// A real era of the value of the current era is no era that the ledger has had, so a row
    /// with it past the window stays.
    #[test]
    fn a_real_era_of_the_current_value_stays() {
        let dir = tempfile::tempdir().unwrap();
        let store = ControlStore::open(dir.path()).unwrap();
        loosen(&store);
        start(&store, 1, 100, unchanged());
        damage(&store, 1, "era = 1.0");
        start(&store, 2, 100, unchanged());
        assert_eq!(store.prune_record_changes(NOW, 10).unwrap(), 1);
        assert_eq!(keys(&store), [1]);
    }
}
