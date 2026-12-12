//! The tests of the part `query_log`: the ids of each start against each loss of the part, of the
//! newest frames and of the clock, the rule of a loss, the make, and the records of the redactions.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::os::unix::fs::PermissionsExt as _;
use std::sync::Arc;

use rusqlite::Connection;
use rustix::io::Errno;

use crate::Column;
use crate::durable::hooks::Recorder;
use crate::durable::{DurableError, Step, Tree, Untrusted};
use crate::part::hooks;
use crate::part::{Again, Began, Exhausted, Log, Part, PartError, Redaction, Started, StoreId};
use crate::{Hold, KeepBackupsOut, StoreError};

/// 2 December 2025, 18:13:20 UTC, in milliseconds.
const NOW: i64 = 1_764_699_200_000;

/// The clock line of [`NOW`]: `NOW` times 1024.
const NOW_LINE: u64 = 1_807_051_980_800_000;

fn free() -> Arc<dyn KeepBackupsOut> {
    Arc::new(|| Ok(Some(Box::new(()) as Hold)))
}

/// A state root with the folder of the store in it.
fn root() -> (tempfile::TempDir, Tree) {
    let root = tempfile::tempdir().unwrap();
    let tree = Tree::make(root.path(), "telemetry", free()).unwrap();
    (root, tree)
}

fn start(tree: &Tree, log: Log, now_ms: i64) -> Result<Started, PartError> {
    let out = tree.backups_out().unwrap().unwrap();
    Part::start(tree, &out, log, now_ms)
}

fn file(tree: &Tree) -> std::path::PathBuf {
    tree.path().join("state.sqlite")
}

/// A connection of the test to the file of the part, with no authorizer.
fn raw(tree: &Tree) -> Connection {
    Connection::open(file(tree)).unwrap()
}

fn reserved(tree: &Tree) -> i64 {
    raw(tree)
        .query_row("SELECT reserved FROM query_log_ids", [], |row| row.get(0))
        .unwrap()
}

fn store_row(tree: &Tree) -> Vec<u8> {
    raw(tree)
        .query_row("SELECT store FROM query_log_store", [], |row| row.get(0))
        .unwrap()
}

fn records(tree: &Tree) -> i64 {
    raw(tree)
        .query_row("SELECT count(*) FROM query_log_redactions", [], |row| {
            row.get(0)
        })
        .unwrap()
}

/// Each file of the folder of the part, with its bytes.
fn files(tree: &Tree) -> Vec<(String, Vec<u8>)> {
    let mut found: Vec<(String, Vec<u8>)> = std::fs::read_dir(tree.path())
        .unwrap()
        .map(|entry| entry.unwrap())
        .filter(|entry| entry.file_type().unwrap().is_file())
        .map(|entry| {
            let name = entry.file_name().into_string().unwrap();
            (name, std::fs::read(entry.path()).unwrap())
        })
        .collect();
    found.sort();
    found
}

/// A log whose segments name `store`, with `newest` as the last id of its newest frame.
fn log(store: StoreId, newest: u64) -> Log {
    Log {
        store: Some(store),
        newest: Some(newest),
        made: None,
    }
}

fn redaction(who: &str) -> Redaction {
    Redaction {
        job: 1,
        request: 0,
        at_ms: NOW,
        column: Column::Client,
        rows: 12,
        who: who.to_owned(),
        deleted: None,
    }
}

/// Delete the file of the part and its side files, as a loss of the part does.
fn lose(tree: &Tree) {
    for name in ["state.sqlite", "state.sqlite-wal", "state.sqlite-shm"] {
        let _ = std::fs::remove_file(tree.path().join(name));
    }
}

// --- The ids of a start --------------------------------------------------------------------

/// A first start makes the part in its own file, and gives its first id at the clock line, only
/// once the end of its range is in the file. Break: write `first` in place of `end` in `begin`, or
/// drop the clock line from `first_id`.
#[test]
fn a_first_start_makes_the_part_and_reserves_its_range_at_the_clock_line() {
    let (_root, tree) = root();
    let started = start(&tree, Log::default(), NOW).unwrap();
    assert_eq!(started.began, Began::Above);
    assert_eq!(started.made.at_ms, NOW);
    assert!(!started.made.lost);
    assert_eq!(started.ids.next(), NOW_LINE);
    assert_eq!(started.ids.end(), NOW_LINE + 1_048_576);
    drop(started.part);

    assert_eq!(reserved(&tree), 1_807_051_981_848_576);
    assert_eq!(store_row(&tree), started.store.bytes());
    assert_eq!(
        std::fs::metadata(file(&tree)).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let id: i64 = raw(&tree)
        .query_row("PRAGMA application_id", [], |row| row.get(0))
        .unwrap();
    assert_eq!(id, 0x5444_5354);
    assert!(!tree.path().join("state.sqlite.make").exists());
}

/// A new log takes the store that the start of the segments wrote into its first head, and a log
/// whose segments name a store keeps that one. Break: drop `made` from the store of a new log.
#[test]
fn a_new_log_takes_the_store_of_the_head_that_the_segments_made() {
    let (_root, tree) = root();
    let made = StoreId::of_bytes([7; 16]);
    let log = Log {
        store: None,
        newest: None,
        made: Some(made),
    };
    let started = start(&tree, log, NOW).unwrap();
    assert_eq!(started.store, made);
    assert_eq!(store_row(&tree), [7; 16]);
    drop(started);
    let named = Log {
        store: Some(made),
        newest: None,
        made: Some(StoreId::of_bytes([8; 16])),
    };
    assert_eq!(start(&tree, named, NOW).unwrap().store, made);
}

/// A restart goes on at the reserved end, also where the run before gave no id at all, and keeps
/// the store of the segments. Its one segment holds no row yet. Break: drop the reserved end from
/// `first_id`.
#[test]
fn a_restart_goes_on_at_the_reserved_end() {
    let (_root, tree) = root();
    let first = start(&tree, Log::default(), NOW).unwrap();
    let (store, end) = (first.store, first.ids.end());
    drop(first);
    let segment = Log {
        store: Some(store),
        newest: None,
        made: None,
    };
    let again = start(&tree, segment, NOW).unwrap();
    assert_eq!(again.ids.next(), 1_807_051_981_848_576);
    assert_eq!(again.ids.next(), end);
    assert_eq!(again.store, store);
    assert_eq!(again.began, Began::Above);
}

/// A step of the clock back by a day keeps the ids above every reserved one, also those of a
/// later reservation. Break: drop the reserved end from `first_id`, or let `reserve` write no row.
#[test]
fn a_step_of_the_clock_back_keeps_the_ids_apart() {
    let (_root, tree) = root();
    let mut first = start(&tree, Log::default(), NOW).unwrap();
    let reserved = first.part.reserve(first.ids.end()).unwrap();
    assert_eq!(reserved.end(), NOW_LINE + 2 * 1_048_576);
    first.ids.extend(reserved);
    let store = first.store;
    drop(first);

    let back = start(&tree, log(store, NOW_LINE + 3), NOW - 86_400_000).unwrap();
    assert_eq!(back.ids.next(), 1_807_051_982_897_152);
    assert_eq!(back.began, Began::Above);
}

/// The loss of the part alone: the ids go on a whole range past the newest frame of the log, the
/// start says that they can begin again, and the store comes back from the segments. With the
/// clock at 1970 the clock line gives no room, so the floor past the newest frame alone keeps the
/// ids of the log apart. Break: drop the floor from `first_id`, or the arm of `Again::Lost` in
/// `began`.
#[test]
fn the_loss_of_the_part_goes_on_above_the_newest_frame_and_says_so() {
    let (_root, tree) = root();
    let first = start(&tree, Log::default(), 0).unwrap();
    assert_eq!(first.ids.next(), 1);
    let store = first.store;
    drop(first);
    lose(&tree);

    let again = start(&tree, log(store, 5_000_000), 0).unwrap();
    assert_eq!(again.ids.next(), 6_048_577);
    assert_eq!(again.began, Began::Again(Again::Lost));
    assert!(again.made.lost);
    assert_eq!(again.store, store);
    drop(again);
    assert_eq!(store_row(&tree), store.bytes());
}

/// The control of the loss of the part: the same history with the part kept goes on at the
/// reserved end, and says that the ids are above every id given.
#[test]
fn the_loss_of_the_newest_frames_alone_goes_on_at_the_reserved_end() {
    let (_root, tree) = root();
    let mut first = start(&tree, Log::default(), 0).unwrap();
    let reserved = first.part.reserve(first.ids.end()).unwrap();
    first.ids.extend(reserved);
    let store = first.store;
    drop(first);
    // The frames are cut back to id 10, far below the ids given.
    let again = start(&tree, log(store, 10), 0).unwrap();
    assert_eq!(again.ids.next(), 2_097_153);
    assert_eq!(again.began, Began::Above);
    assert!(!again.made.lost);
}

/// A part that holds a reserved end at or below the newest id of the log is older than the log.
/// Break: drop the arm of `Again::Behind` in `began`.
#[test]
fn a_part_behind_the_log_says_that_the_ids_can_begin_again() {
    let (_root, tree) = root();
    let first = start(&tree, Log::default(), 0).unwrap();
    let store = first.store;
    drop(first);
    let again = start(&tree, log(store, 1_048_577), 0).unwrap();
    assert_eq!(again.ids.next(), 2_097_154);
    assert_eq!(again.began, Began::Again(Again::Behind));
}

/// The store is that of the segments, and a new one where no segment names one, whatever the part
/// held: a log with no segment of its store is a new log. Break: keep the store of the part where
/// no segment stands, or let it win over the segments.
#[test]
fn the_store_is_that_of_the_segments_or_new_where_none_stands() {
    let (_root, tree) = root();
    let first = start(&tree, Log::default(), NOW).unwrap();
    let held = first.store;
    drop(first);
    let empty = start(&tree, Log::default(), NOW).unwrap();
    assert_ne!(empty.store, held, "no segment names a store");
    let made = empty.store;
    drop(empty);
    assert_eq!(store_row(&tree), made.bytes());
    let segments = start(&tree, log(held, 1), NOW).unwrap();
    assert_eq!(segments.store, held, "the segments win over the part");
    drop(segments);
    assert_eq!(store_row(&tree), held.bytes());
}

// --- The bound of 2^53 --------------------------------------------------------------------

/// A reservation at the bound changes nothing of the file. Break: drop the check of `next_end`.
#[test]
fn a_reservation_at_two_to_the_53_is_refused_and_writes_nothing() {
    let (_root, tree) = root();
    let mut started = start(&tree, Log::default(), 0).unwrap();
    assert!(matches!(
        started.part.reserve(9_007_199_254_740_992),
        Err(PartError::Exhausted(Exhausted {
            from: 9_007_199_254_740_992
        }))
    ));
    assert_eq!(reserved(&tree), 1_048_577);
}

// --- The ids in memory ---------------------------------------------------------------------

/// A reservation stays in the file, moves the ids in memory, and the next start goes on above it.
/// Break: let `reserve` write no row, or give back the end it had.
#[test]
fn a_reservation_stays_and_the_next_start_goes_on_above_it() {
    let (_root, tree) = root();
    let Started {
        mut part, mut ids, ..
    } = start(&tree, Log::default(), 0).unwrap();
    let next = part.reserve(ids.end()).unwrap();
    assert_eq!(next.end(), 2_097_153);
    ids.extend(next);
    assert_eq!(ids.end(), 2_097_153);
    assert_eq!(reserved(&tree), 2_097_153);
    drop(part);
    let after = start(&tree, Log::default(), 0).unwrap();
    assert_eq!(after.ids.next(), 2_097_153);
}

/// A write that cannot take the lock of the file gives no id and no reservation. Break: give the
/// ids of a start before the commit of `begin`.
#[test]
fn a_write_that_cannot_take_the_lock_gives_no_ids() {
    let (_root, tree) = root();
    let mut first = start(&tree, Log::default(), 0).unwrap();
    let holder = raw(&tree);
    holder.execute_batch("BEGIN IMMEDIATE").unwrap();
    assert!(first.part.reserve(first.ids.end()).is_err());
    drop(first);
    assert!(start(&tree, Log::default(), 0).is_err());
    holder.execute_batch("ROLLBACK").unwrap();
    drop(holder);
    assert_eq!(reserved(&tree), 1_048_577);
    let after = start(&tree, Log::default(), 0).unwrap();
    assert_eq!(after.ids.next(), 1_048_577);
}

/// A commit that fails, of a start and of a reservation, gives no `Started` and no `Reserved`, and
/// the file keeps its durable end, from which a retry starts. Break: give the ids or the end before
/// the commit, or let `begin` take the end as written before the commit.
#[test]
fn a_commit_that_fails_gives_no_ids_and_a_retry_starts_at_the_durable_end() {
    let (_root, tree) = root();
    let first = start(&tree, Log::default(), 0).unwrap();
    assert_eq!(first.ids.end(), 1_048_577);
    drop(first);

    hooks::fail_next_commit();
    let failed = start(&tree, Log::default(), 0);
    assert!(matches!(
        failed,
        Err(PartError::Store(StoreError::Failed { .. }))
    ));
    assert_eq!(reserved(&tree), 1_048_577);

    let Started {
        mut part, mut ids, ..
    } = start(&tree, Log::default(), 0).unwrap();
    assert_eq!(ids.next(), 1_048_577, "the retry starts at the durable end");
    hooks::fail_next_commit();
    let refused = part.reserve(ids.end());
    assert!(matches!(
        refused,
        Err(PartError::Store(StoreError::Failed { .. }))
    ));
    assert_eq!(ids.end(), 2_097_153);
    assert_eq!(reserved(&tree), 2_097_153);
    let next = part.reserve(ids.end()).unwrap();
    ids.extend(next);
    assert_eq!(ids.end(), 3_145_729);
    assert_eq!(reserved(&tree), 3_145_729);
}

// --- The rule of a loss ---------------------------------------------------------------------

/// Start once, record a redaction, and give the store and the tree back.
fn started_with_a_record() -> (tempfile::TempDir, Tree, StoreId) {
    let (root, tree) = root();
    let mut first = start(&tree, Log::default(), 0).unwrap();
    first.part.record(&redaction("admin")).unwrap();
    let store = first.store;
    drop(first);
    (root, tree, store)
}

/// A start over a damaged part makes it again, empty, says that it was lost, and goes on above the
/// newest frame. Break: give back the error of a damaged part in place of a make.
fn made_again(tree: &Tree, store: StoreId) {
    let again = start(tree, log(store, 70), 0).unwrap();
    assert!(again.made.lost, "a damaged part is a lost part");
    assert_eq!(again.ids.next(), 1_048_647);
    assert_eq!(again.began, Began::Again(Again::Lost));
    assert_eq!(again.part.redactions().unwrap(), []);
}

fn write_over(tree: &Tree, bytes: &[u8]) {
    lose(tree);
    std::fs::write(file(tree), bytes).unwrap();
}

#[test]
fn a_part_of_garbage_is_made_again() {
    let (_root, tree, store) = started_with_a_record();
    write_over(&tree, &[0xA5; 8192]);
    made_again(&tree, store);
}

#[test]
fn a_part_of_zeros_is_made_again() {
    let (_root, tree, store) = started_with_a_record();
    write_over(&tree, &[0; 4096]);
    made_again(&tree, store);
}

#[test]
fn an_empty_part_is_made_again() {
    let (_root, tree, store) = started_with_a_record();
    write_over(&tree, &[]);
    made_again(&tree, store);
}

/// A database of the state file with no table of versions is a part damaged.
#[test]
fn a_part_with_no_table_of_versions_is_made_again() {
    let (_root, tree, store) = started_with_a_record();
    raw(&tree).execute_batch("DROP TABLE schema_parts").unwrap();
    made_again(&tree, store);
}

/// Each row that breaks its rule, written past the checks of SQLite. The integrity check finds
/// each, and so does the check of the rows. Break: drop the integrity check together with the
/// check of the length of the store, of `lost`, or of the bounds of the end, in `check`.
#[test]
fn a_row_that_breaks_its_rule_is_damage() {
    for statement in [
        "UPDATE query_log_store SET store = zeroblob(15)",
        "UPDATE query_log_store SET lost = 2",
        "UPDATE query_log_ids SET reserved = 0",
        "UPDATE query_log_ids SET reserved = 9007199254740993",
    ] {
        let (_root, tree, store) = started_with_a_record();
        raw(&tree)
            .execute_batch(&format!(
                "PRAGMA ignore_check_constraints = ON; {statement}"
            ))
            .unwrap();
        made_again(&tree, store);
    }
}

/// A page of a table that does not read is damage. The integrity check and the read of the rows
/// each find it. Break: drop the loop of the integrity check, and map a damaged read of a row to
/// an error that is no loss.
#[test]
fn a_damaged_page_of_a_table_is_made_again() {
    let (_root, tree, store) = started_with_a_record();
    let page: i64 = raw(&tree)
        .query_row(
            "SELECT rootpage FROM sqlite_master WHERE name = 'query_log_ids'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert!(!tree.path().join("state.sqlite-wal").exists());
    let mut bytes = std::fs::read(file(&tree)).unwrap();
    let at = usize::try_from(page - 1).unwrap() * 4096;
    bytes[at..at + 4096].fill(0xA5);
    std::fs::write(file(&tree), &bytes).unwrap();
    made_again(&tree, store);
}

/// Each table of the part that is missing at its version is damage. Break: drop the check of the
/// tables in `check`, so the integrity check of a missing table fails and the start refuses.
#[test]
fn a_missing_table_of_the_part_is_made_again() {
    for table in ["query_log_store", "query_log_ids", "query_log_redactions"] {
        let (_root, tree, store) = started_with_a_record();
        raw(&tree)
            .execute_batch(&format!("DROP TABLE {table}"))
            .unwrap();
        made_again(&tree, store);
    }
}

/// A read of a row that fails for the disk, a lock, the memory or the protocol of the lock is no
/// damage: the start gives the error and the part keeps its end and its record. A read that SQLite
/// calls damaged, the control, makes the part again. Break: map every error of a read of a row to
/// `Unreadable`.
#[test]
fn a_read_that_fails_for_another_cause_than_damage_keeps_the_part() {
    for code in [
        rusqlite::ffi::SQLITE_IOERR,
        rusqlite::ffi::SQLITE_BUSY,
        rusqlite::ffi::SQLITE_NOMEM,
        rusqlite::ffi::SQLITE_PROTOCOL,
    ] {
        let (_root, tree, _) = started_with_a_record();
        hooks::fail_next_read(code);
        let refused = start(&tree, Log::default(), 0).unwrap_err();
        assert!(
            matches!(refused, PartError::Store(StoreError::Unopenable { .. })),
            "{code}: {refused}"
        );
        assert_eq!(reserved(&tree), 1_048_577, "{code}");
        assert_eq!(records(&tree), 1, "{code}");
        assert!(!tree.path().join("state.sqlite.make").exists());
    }
    let (_root, tree, store) = started_with_a_record();
    hooks::fail_next_read(rusqlite::ffi::SQLITE_CORRUPT);
    made_again(&tree, store);
}

/// A side file that is no regular file, beside the part, makes the start refuse before it deletes
/// anything: the part keeps its end and its record. So does a damaged part beside it. Break: drop
/// the check of the names before the first remove of `make`.
#[test]
fn a_side_file_that_is_no_file_refuses_before_anything_goes() {
    let (_root, tree, _) = started_with_a_record();
    std::fs::create_dir(tree.path().join("state.sqlite-wal")).unwrap();
    assert!(start(&tree, Log::default(), 0).is_err());
    std::fs::remove_dir(tree.path().join("state.sqlite-wal")).unwrap();
    assert_eq!(reserved(&tree), 1_048_577);
    assert_eq!(records(&tree), 1);

    let (_root, tree, _) = started_with_a_record();
    write_over(&tree, &[0xA5; 8192]);
    std::fs::create_dir(tree.path().join("state.sqlite-journal")).unwrap();
    let refused = start(&tree, Log::default(), 0).unwrap_err();
    assert!(
        matches!(
            refused,
            PartError::Durable(DurableError::Untrusted {
                why: Untrusted::NotAFile,
                ..
            })
        ),
        "{refused}"
    );
    assert_eq!(std::fs::read(file(&tree)).unwrap(), [0xA5; 8192]);
}

/// A part file whose main header holds the application id of the state file, beside a committed
/// write-ahead log that holds another one, is a database of another program: the start refuses and
/// every file stays as it was. Break: read the application id of the main file alone in `ours`.
#[test]
fn a_log_of_another_program_beside_the_part_stays() {
    let (_root, tree) = root();
    let other = tempfile::tempdir().unwrap();
    let path = other.path().join("other.sqlite");
    let writer = Connection::open(&path).unwrap();
    writer
        .execute_batch(
            "PRAGMA application_id = 1413763924; CREATE TABLE schema_parts (x);
             PRAGMA journal_mode = WAL; PRAGMA wal_autocheckpoint = 0;
             PRAGMA application_id = 305419896; CREATE TABLE mine (x);",
        )
        .unwrap();
    std::fs::copy(&path, file(&tree)).unwrap();
    std::fs::copy(
        other.path().join("other.sqlite-wal"),
        tree.path().join("state.sqlite-wal"),
    )
    .unwrap();
    drop(writer);
    assert_eq!(&std::fs::read(file(&tree)).unwrap()[68..72], b"TDST");
    let before = files(&tree);
    let refused = start(&tree, Log::default(), 0).unwrap_err();
    assert!(
        matches!(
            refused,
            PartError::Store(StoreError::NotTheStateFile { .. })
        ),
        "{refused}"
    );
    assert_eq!(files(&tree), before);
}

/// The same with a hot journal that puts back a first page of another program: the start refuses
/// and every file stays as it was. Break: read the application id of the main file alone in `ours`.
#[test]
fn a_hot_journal_of_another_program_beside_the_part_stays() {
    let (_root, tree) = root();
    let other = tempfile::tempdir().unwrap();
    let path = other.path().join("other.sqlite");
    let writer = Connection::open(&path).unwrap();
    writer
        .execute_batch(
            "PRAGMA journal_mode = DELETE; PRAGMA application_id = 305419896;
             CREATE TABLE mine (x);
             PRAGMA cache_size = 1; PRAGMA cache_spill = 1;
             BEGIN;
             PRAGMA application_id = 1413763924;
             WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 2000)
             INSERT INTO mine SELECT zeroblob(500) FROM n;",
        )
        .unwrap();
    let journal = std::fs::read(other.path().join("other.sqlite-journal")).unwrap();
    assert!(
        !journal.is_empty(),
        "the transaction spilled into its journal"
    );
    let mut main = std::fs::read(&path).unwrap();
    main[68..72].copy_from_slice(b"TDST");
    std::fs::write(file(&tree), &main).unwrap();
    std::fs::write(tree.path().join("state.sqlite-journal"), &journal).unwrap();
    writer.execute_batch("ROLLBACK").unwrap();
    drop(writer);
    let before = files(&tree);
    let refused = start(&tree, Log::default(), 0).unwrap_err();
    assert!(
        matches!(
            refused,
            PartError::Store(StoreError::NotTheStateFile { .. })
        ),
        "{refused}"
    );
    assert_eq!(files(&tree), before);
}

/// A part of the state file with no table of versions, beside a journal whose header a commit
/// zeroed, as a journal of `PERSIST` leaves it, is the part, damaged: the open read the application
/// id of the state file through SQLite, which plays back no such journal, so it settled whose file
/// it is, and the start makes the part again. A database of another program beside the same
/// journal stays. Break: drop the check of `settled` in `open`, or let it take any refusal.
#[test]
fn a_damaged_part_beside_a_cold_journal_is_made_again() {
    let mut journal = vec![0u8; 28];
    journal.extend_from_slice(&[0x5A; 4096]);
    let (_root, tree, store) = started_with_a_record();
    raw(&tree).execute_batch("DROP TABLE schema_parts").unwrap();
    std::fs::write(tree.path().join("state.sqlite-journal"), &journal).unwrap();
    made_again(&tree, store);

    let (_root, tree) = root();
    raw(&tree)
        .execute_batch("PRAGMA application_id = 305419896; CREATE TABLE mine (x);")
        .unwrap();
    std::fs::write(tree.path().join("state.sqlite-journal"), &journal).unwrap();
    let before = files(&tree);
    let refused = start(&tree, Log::default(), 0).unwrap_err();
    assert!(
        matches!(
            refused,
            PartError::Store(StoreError::NotTheStateFile { .. })
        ),
        "{refused}"
    );
    assert_eq!(files(&tree), before);
}

/// A write-ahead log of another database beside a missing part goes before the new file takes the
/// name, so SQLite never replays it into the new part. Break: drop the remove of the side files in
/// `make`.
#[test]
fn a_stale_log_beside_a_missing_part_goes_first() {
    let (_root, tree) = root();
    let other = tempfile::tempdir().unwrap();
    let path = other.path().join("other.sqlite");
    let writer = Connection::open(&path).unwrap();
    writer
        .execute_batch(
            "PRAGMA journal_mode = WAL; PRAGMA wal_autocheckpoint = 0;
             CREATE TABLE stranger (x); INSERT INTO stranger VALUES (1);",
        )
        .unwrap();
    std::fs::copy(
        other.path().join("other.sqlite-wal"),
        tree.path().join("state.sqlite-wal"),
    )
    .unwrap();
    drop(writer);

    let started = start(&tree, Log::default(), 0).unwrap();
    assert_eq!(started.ids.next(), 1);
    drop(started);
    let names: Vec<String> = raw(&tree)
        .prepare("SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name")
        .unwrap()
        .query_map([], |row| row.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(
        names,
        [
            "query_log_ids",
            "query_log_redactions",
            "query_log_store",
            "schema_parts"
        ]
    );
}

/// A make that a cut left, with its journal, is deleted and made again. Break: drop the remove of
/// the staged file in `make`.
#[test]
fn a_make_that_a_cut_left_is_made_again() {
    let (_root, tree) = root();
    std::fs::write(tree.path().join("state.sqlite.make"), [7; 300]).unwrap();
    std::fs::write(tree.path().join("state.sqlite.make-journal"), [9; 600]).unwrap();
    let started = start(&tree, Log::default(), 0).unwrap();
    assert_eq!(started.ids.next(), 1);
    assert!(!tree.path().join("state.sqlite.make").exists());
    assert!(!tree.path().join("state.sqlite.make-journal").exists());
}

/// Each refusal that is no loss gives its error and leaves the file as it was: a database of
/// another program, a part of a later build, and the marker of a publication. Break: count
/// `PartFromTheFuture` as a loss, or drop `foreign`, or the check of the markers.
#[test]
fn a_refusal_that_is_no_loss_changes_nothing() {
    let (_root, tree) = root();
    let stranger = raw(&tree);
    stranger
        .execute_batch("PRAGMA application_id = 305419896; CREATE TABLE mine (x);")
        .unwrap();
    drop(stranger);
    let before = std::fs::read(file(&tree)).unwrap();
    let refused = start(&tree, Log::default(), 0).unwrap_err();
    assert!(
        matches!(
            refused,
            PartError::Store(StoreError::NotTheStateFile { .. })
        ),
        "{refused}"
    );
    assert_eq!(std::fs::read(file(&tree)).unwrap(), before);

    let (_root, tree, _) = started_with_a_record();
    raw(&tree)
        .execute_batch("UPDATE schema_parts SET version = 99 WHERE part = 'query_log'")
        .unwrap();
    let refused = start(&tree, Log::default(), 0).unwrap_err();
    assert!(
        matches!(
            refused,
            PartError::Store(StoreError::PartFromTheFuture { found: 99, .. })
        ),
        "{refused}"
    );
    let kept: i64 = raw(&tree)
        .query_row("SELECT count(*) FROM query_log_redactions", [], |row| {
            row.get(0)
        })
        .unwrap();
    assert_eq!(kept, 1);

    for marker in ["state.sqlite.aside", "state.sqlite.aside.new"] {
        let (_root, tree) = root();
        std::fs::write(tree.path().join(marker), b"").unwrap();
        let refused = start(&tree, Log::default(), 0).unwrap_err();
        assert!(
            matches!(
                refused,
                PartError::Store(StoreError::PublicationPending { .. })
            ),
            "{refused}"
        );
        assert!(!file(&tree).exists(), "a refusal makes no part");
    }
}

// --- The make through the layer of files ---------------------------------------------------

/// The new file takes the name by a rename that replaces nothing and a sync of its folder, after
/// the old file and its side files went. Break: rename over the name, or skip the sync.
#[test]
fn a_make_puts_the_whole_file_at_the_name_and_syncs_its_folder() {
    let root = tempfile::tempdir().unwrap();
    let recorder = Recorder::attach(root.path());
    let tree = Tree::make(root.path(), "telemetry", free()).unwrap();
    std::fs::write(tree.path().join("state.sqlite"), [0xA5; 100]).unwrap();
    std::fs::write(tree.path().join("state.sqlite-wal"), [0xA5; 100]).unwrap();
    let mark = recorder.mark();
    drop(start(&tree, Log::default(), 0).unwrap());
    assert_eq!(
        recorder.lines(mark),
        [
            "unlink telemetry/state.sqlite",
            "fsync telemetry",
            "unlink telemetry/state.sqlite-wal",
            "fsync telemetry",
            "rename-noreplace telemetry/state.sqlite.make telemetry/state.sqlite",
            "fsync telemetry",
        ]
    );
}

/// A sync of the folder that fails after the rename gives no ids, and a start after the restart
/// goes on. Break: give back the ids of a make whose sync failed.
#[test]
fn a_failed_sync_of_the_make_gives_no_ids() {
    let root = tempfile::tempdir().unwrap();
    let recorder = Recorder::attach(root.path());
    let tree = Tree::make(root.path(), "telemetry", free()).unwrap();
    recorder.fail(Step::Sync, "telemetry", Errno::IO);
    let failed = start(&tree, Log::default(), 0).unwrap_err();
    assert!(
        matches!(
            failed,
            PartError::Durable(DurableError::Failed {
                step: Step::Sync,
                ..
            })
        ),
        "{failed}"
    );
    drop(tree);
    recorder.restart();
    let tree = Tree::make(root.path(), "telemetry", free()).unwrap();
    let after = start(&tree, Log::default(), 0).unwrap();
    assert_eq!(after.ids.next(), 1);
}

/// A rename that fails leaves no part, and the next start makes it.
#[test]
fn a_failed_rename_of_the_make_leaves_no_part() {
    let root = tempfile::tempdir().unwrap();
    let recorder = Recorder::attach(root.path());
    let tree = Tree::make(root.path(), "telemetry", free()).unwrap();
    recorder.fail(Step::Rename, "telemetry/state.sqlite.make", Errno::IO);
    assert!(start(&tree, Log::default(), 0).is_err());
    assert!(!file(&tree).exists());
    let after = start(&tree, Log::default(), 0).unwrap();
    assert_eq!(after.ids.next(), 1);
}

// --- The records of the redactions -----------------------------------------------------------

/// The record of a redaction reads back, the newest first, and a record past the bound pushes out
/// the oldest. Break: delete at `<=` in `TRIM`, or order the read by `id` up.
#[test]
fn the_records_keep_the_newest_ten_thousand() {
    let (_root, tree) = root();
    let first = start(&tree, Log::default(), 0).unwrap();
    drop(first);
    let filler = raw(&tree);
    filler
        .execute_batch(
            "BEGIN;
             WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 10000)
             INSERT INTO query_log_redactions (id, job, request, at, column_name, rows, who)
             SELECT i, i + 1, 0, i, 'name', i, 'filler' FROM n;
             COMMIT;",
        )
        .unwrap();
    drop(filler);
    let mut part = start(&tree, Log::default(), 0).unwrap().part;
    part.record(&redaction("admin")).unwrap();
    let records = part.redactions().unwrap();
    assert_eq!(records.len(), 10_000);
    assert_eq!(records[0], redaction("admin"));
    assert_eq!(records[1].at_ms, 10_000);
    assert_eq!(records[9_999].at_ms, 2, "the oldest record went");
}

/// A part with more records than the bound, as a later build can leave, is held to it at a start.
/// Break: drop the trim of `begin`.
#[test]
fn a_start_holds_the_records_to_their_bound() {
    let (_root, tree) = root();
    drop(start(&tree, Log::default(), 0).unwrap());
    raw(&tree)
        .execute_batch(
            "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 10005)
             INSERT INTO query_log_redactions (id, job, request, at, column_name, rows, who)
             SELECT i, i, 0, i, 'client', 0, 'filler' FROM n;",
        )
        .unwrap();
    let part = start(&tree, Log::default(), 0).unwrap().part;
    let records = part.redactions().unwrap();
    assert_eq!(records.len(), 10_000);
    assert_eq!(records[9_999].at_ms, 6);
}

/// The name of who asked takes 1 to 1024 bytes, counted in bytes and not in characters, in the
/// code and in the table. Break: count `chars` in `record`, or drop the cast of the check.
#[test]
fn the_name_of_who_asked_is_held_to_its_bound_in_bytes() {
    let (_root, tree) = root();
    let mut part = start(&tree, Log::default(), 0).unwrap().part;
    assert!(matches!(
        part.record(&redaction("")),
        Err(PartError::Who { bytes: 0 })
    ));
    assert!(matches!(
        part.record(&redaction(&"é".repeat(513))),
        Err(PartError::Who { bytes: 1026 })
    ));
    part.record(&redaction(&"é".repeat(512))).unwrap();
    let refused = raw(&tree)
        .execute(
            "INSERT INTO query_log_redactions (job, request, at, column_name, rows, who)
             VALUES (2, 0, 0, 'name', 0, ?1)",
            [&"é".repeat(600)],
        )
        .unwrap_err();
    assert!(
        refused.to_string().contains("CHECK constraint failed")
            && refused.to_string().contains("who"),
        "600 characters of 1200 bytes: {refused}"
    );
    assert_eq!(part.redactions().unwrap().len(), 1);
}

/// The record of request `request` of the job `job`, of `column`, with `deleted`.
fn of_job(job: u64, request: u32, column: Column, deleted: Option<Vec<String>>) -> Redaction {
    Redaction {
        job,
        request,
        column,
        deleted,
        ..redaction("admin")
    }
}

/// 12c-18: migration 1 keys the records by job, request and column. A record that stands for
/// the same key keeps its row: a later write with names puts them on it, and one with none keeps
/// them. Break: no unique key, so a second write adds a row.
#[test]
fn the_records_are_keyed_by_job_request_and_column() {
    let (_root, tree) = root();
    let mut part = start(&tree, Log::default(), 0).unwrap().part;
    let sql: String = raw(&tree)
        .query_row(
            "SELECT sql FROM sqlite_master WHERE name = 'query_log_redactions'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert!(sql.contains("UNIQUE (job, request, column_name)"), "{sql}");
    let names = Some(vec!["set-aside/a".to_owned(), "+3".to_owned()]);
    part.record_job(&[
        of_job(4, 0, Column::Name, None),
        of_job(4, 1, Column::Client, None),
    ])
    .unwrap();
    part.record_job(&[
        of_job(4, 0, Column::Name, names.clone()),
        of_job(4, 1, Column::Client, None),
    ])
    .unwrap();
    part.record_job(&[of_job(4, 0, Column::Name, None)])
        .unwrap();
    let records = part.redactions().unwrap();
    assert_eq!(records.len(), 2, "{records:?}");
    let first = records.iter().find(|record| record.request == 0).unwrap();
    assert_eq!(first.deleted, names);
    let duplicate = raw(&tree).execute(
        "INSERT INTO query_log_redactions (job, request, at, column_name, rows, who)
         VALUES (4, 1, 0, 'client', 0, 'admin')",
        [],
    );
    assert!(
        duplicate
            .unwrap_err()
            .to_string()
            .contains("UNIQUE constraint failed")
    );
    // Another column of the same request is another record.
    part.record_job(&[of_job(4, 1, Column::Name, None)])
        .unwrap();
    assert_eq!(part.redactions().unwrap().len(), 3);
}

/// The table of the records in an older form of migration 1, with no columns of a job or with
/// no key: `columns` and `key` say which of the two it holds.
fn older_records(tree: &Tree, columns: bool, key: bool) {
    let job = match columns {
        true => "job INTEGER NOT NULL, request INTEGER NOT NULL, deleted TEXT,",
        false => "",
    };
    let unique = match key {
        true => ", UNIQUE (at, column_name, who)",
        false => "",
    };
    raw(tree)
        .execute_batch(&format!(
            "DROP TABLE query_log_redactions;
             CREATE TABLE query_log_redactions (
                 id          INTEGER PRIMARY KEY,
                 {job}
                 at          INTEGER NOT NULL,
                 column_name TEXT    NOT NULL CHECK (column_name IN ('name', 'client')),
                 rows        INTEGER NOT NULL CHECK (rows >= 0),
                 who         TEXT    NOT NULL CHECK (length(CAST(who AS BLOB)) BETWEEN 1 AND 1024)
                 {unique}
             ) STRICT;"
        ))
        .unwrap();
}

/// 12c-18b: a part whose table of the records lacks the columns of a job, or has them with no
/// key of a job, is damage at a start, and is made again: a record of a job could not be written
/// to it. Break: the check of the part reads no columns, or no key.
#[test]
fn a_part_with_an_older_table_of_records_is_made_again() {
    for (columns, key) in [(false, false), (false, true), (true, false)] {
        let (_root, tree, store) = started_with_a_record();
        older_records(&tree, columns, key);
        made_again(&tree, store);
        let mut part = start(&tree, Log::default(), 0).unwrap().part;
        part.record_job(&[of_job(5, 0, Column::Name, None)])
            .unwrap();
    }
}

/// A fresh part passes the check of its records at each later start: it is not lost, and keeps
/// its record. Break: a check of the key by a name that SQLite does not give.
#[test]
fn a_fresh_part_passes_the_check_of_its_records() {
    let (_root, tree, store) = started_with_a_record();
    let again = start(&tree, log(store, 0), 0).unwrap();
    assert!(!again.made.lost);
    assert_eq!(again.part.redactions().unwrap(), [redaction("admin")]);
}

/// 12c-21: a job of two records whose second fails a check of the table: the write gives the
/// error, and no record of the job is written. Break: `INSERT OR IGNORE`, which passes over the
/// row that fails.
#[test]
fn a_record_that_fails_a_check_writes_no_record_of_its_job() {
    let (_root, tree) = root();
    let mut part = start(&tree, Log::default(), 0).unwrap().part;
    let error = part
        .record_job(&[
            of_job(6, 0, Column::Name, None),
            of_job(0, 1, Column::Client, None),
        ])
        .unwrap_err();
    assert!(
        error.to_string().contains("recording a redaction"),
        "{error}"
    );
    assert_eq!(part.redactions().unwrap(), []);
    part.record_job(&[of_job(6, 0, Column::Name, None)])
        .unwrap();
    assert_eq!(part.redactions().unwrap().len(), 1);
}

/// The read of one record by its job and request decodes one row of 10,000, by the filter in
/// SQL. A list of deleted names that does not read leaves its record with none, and fails no
/// read. Breaks: the filter after the read of the whole table; a bad list fails the read.
#[test]
fn a_read_of_one_record_decodes_one_row() {
    let (_root, tree) = root();
    drop(start(&tree, Log::default(), 0).unwrap());
    raw(&tree)
        .execute_batch(
            "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 10000)
             INSERT INTO query_log_redactions (job, request, at, column_name, rows, who, deleted)
             SELECT i, 0, i, 'name', i, 'filler', '[\"set-aside/a\"]' FROM n;
             UPDATE query_log_redactions SET deleted = '[1, 2' WHERE job = 77;",
        )
        .unwrap();
    let path = file(&tree);
    let one = crate::part::read_redactions(&path, Some((5_000, 0))).unwrap();
    assert_eq!(one.len(), 1);
    assert_eq!((one[0].job, one[0].rows), (5_000, 5_000));
    assert_eq!(one[0].deleted, Some(vec!["set-aside/a".to_owned()]));
    assert_eq!(hooks::decoded_rows(&path), Some(1));
    assert_eq!(
        crate::part::read_redactions(&path, Some((5_000, 1))).unwrap(),
        []
    );
    let bad = crate::part::read_redactions(&path, Some((77, 0))).unwrap();
    assert_eq!(bad[0].deleted, None);
    let all = crate::part::read_redactions(&path, None).unwrap();
    assert_eq!(all.len(), 10_000);
    assert_eq!(hooks::decoded_rows(&path), Some(10_000));
}

/// The read of one record searches the index of the key of the records, with no scan of the
/// table. Break: one statement for both reads, whose filter on a null job scans the table.
#[test]
fn the_read_of_one_record_searches_the_index_of_the_key() {
    let (_root, tree) = root();
    drop(start(&tree, Log::default(), 0).unwrap());
    let connection = raw(&tree);
    let mut statement = connection
        .prepare(&format!("EXPLAIN QUERY PLAN {}", crate::part::READ_ONE))
        .unwrap();
    let plan: Vec<String> = statement
        .query_map(rusqlite::params![5_000_i64, 0_i64], |row| row.get(3))
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap();
    assert!(
        plan.iter()
            .any(|step| step.starts_with("SEARCH query_log_redactions")
                && step.contains("sqlite_autoindex_query_log_redactions_1")),
        "{plan:?}"
    );
    assert!(
        !plan
            .iter()
            .any(|step| step.starts_with("SCAN query_log_redactions")),
        "{plan:?}"
    );
}
