//! The tests of the part `query_log`: the ids of each start against each loss of the part, of the
//! newest frames and of the clock, the open of the part in the state file, its writes in the write
//! queue, the judges of its rows, and the records of the redactions. The salvage of a part that
//! does not read is a step of the start of the server, whose tests are in `state`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;
use std::sync::Arc;

use rusqlite::Connection;
use sqlite_base::write::WriteQueue;

use crate::Column;
use crate::durable::Tree;
use crate::part::hooks;
use crate::part::{
    Again, Began, Exhausted, FoundRecord, Log, Noted, Part, PartError, Redaction, Started, StoreId,
    judge_record,
};
use crate::{Hold, KeepBackupsOut, StoreError};

/// 2 December 2025, 18:13:20 UTC, in milliseconds.
const NOW: i64 = 1_764_699_200_000;

/// The clock line of [`NOW`]: `NOW` times 1024.
const NOW_LINE: u64 = 1_807_051_980_800_000;

fn free() -> Arc<dyn KeepBackupsOut> {
    Arc::new(|| Ok(Some(Box::new(()) as Hold)))
}

/// A state root with the folder of the store in it, and its state file with the part, as the step
/// of the start of the server makes it.
fn root() -> (tempfile::TempDir, Tree) {
    let root = tempfile::tempdir().unwrap();
    let tree = Tree::make(root.path(), "telemetry", free()).unwrap();
    crate::testing::state_file(root.path());
    (root, tree)
}

/// The state root above `tree`.
fn state(tree: &Tree) -> &Path {
    tree.path().parent().unwrap()
}

/// A start whose writes wait in a write queue of its own, so that no write of another test takes the
/// time that a write of this one has in the queue.
fn start(tree: &Tree, log: Log, now_ms: i64) -> Result<Started, PartError> {
    Part::start(state(tree), own_queue(), log, now_ms)
}

/// [`start`], with how the ids began and when the part was made.
fn start_noted(tree: &Tree, log: Log, now_ms: i64) -> (Started, Noted) {
    Part::start_noted(state(tree), own_queue(), log, now_ms).unwrap()
}

/// The state file that holds the part.
fn file(tree: &Tree) -> std::path::PathBuf {
    state(tree).join("state.sqlite")
}

/// A connection of the test to the state file, with no authorizer.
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

/// Each file of the state root, with its bytes, the index of the log left out: an open to read
/// alone takes its marks there.
fn files(tree: &Tree) -> Vec<(String, Vec<u8>)> {
    let mut found: Vec<(String, Vec<u8>)> = std::fs::read_dir(state(tree))
        .unwrap()
        .map(|entry| entry.unwrap())
        .filter(|entry| entry.file_type().unwrap().is_file())
        .filter(|entry| !entry.file_name().to_string_lossy().ends_with("-shm"))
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
        remade: false,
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

/// Make the part again, empty, as the step of a start makes it after a loss of the state file.
fn lose(tree: &Tree) {
    for name in ["state.sqlite", "state.sqlite-wal", "state.sqlite-shm"] {
        let _ = std::fs::remove_file(state(tree).join(name));
    }
    crate::testing::state_file(state(tree));
}

// --- The ids of a start --------------------------------------------------------------------

/// A first start writes the part in the state file, and gives its first id at the clock line, only
/// once the end of its range is in the file. Break: write `first` in place of `end` in `begin`, or
/// drop the clock line from `first_id`.
#[test]
fn a_first_start_makes_the_part_and_reserves_its_range_at_the_clock_line() {
    let (_root, tree) = root();
    let (started, noted) = start_noted(&tree, Log::default(), NOW);
    assert_eq!(noted.began, Began::Above);
    assert_eq!(noted.made.at_ms, NOW);
    assert!(!noted.made.lost);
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
    assert!(!tree.path().join("state.sqlite").exists());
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
        remade: false,
    };
    let started = start(&tree, log, NOW).unwrap();
    assert_eq!(started.store, made);
    assert_eq!(store_row(&tree), [7; 16]);
    drop(started);
    let named = Log {
        store: Some(made),
        newest: None,
        made: Some(StoreId::of_bytes([8; 16])),
        remade: false,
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
        remade: false,
    };
    let (again, noted) = start_noted(&tree, segment, NOW);
    assert_eq!(again.ids.next(), 1_807_051_981_848_576);
    assert_eq!(again.ids.next(), end);
    assert_eq!(again.store, store);
    assert_eq!(noted.began, Began::Above);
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

    let (back, noted) = start_noted(&tree, log(store, NOW_LINE + 3), NOW - 86_400_000);
    assert_eq!(back.ids.next(), 1_807_051_982_897_152);
    assert_eq!(noted.began, Began::Above);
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

    let (again, noted) = start_noted(&tree, log(store, 5_000_000), 0);
    assert_eq!(again.ids.next(), 6_048_577);
    assert_eq!(noted.began, Began::Again(Again::Lost));
    assert!(noted.made.lost);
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
    let (again, noted) = start_noted(&tree, log(store, 10), 0);
    assert_eq!(again.ids.next(), 2_097_153);
    assert_eq!(noted.began, Began::Above);
    assert!(!noted.made.lost);
}

/// A part that holds a reserved end at or below the newest id of the log is older than the log.
/// Break: drop the arm of `Again::Behind` in `began`.
#[test]
fn a_part_behind_the_log_says_that_the_ids_can_begin_again() {
    let (_root, tree) = root();
    let first = start(&tree, Log::default(), 0).unwrap();
    let store = first.store;
    drop(first);
    let (again, noted) = start_noted(&tree, log(store, 1_048_577), 0);
    assert_eq!(again.ids.next(), 2_097_154);
    assert_eq!(noted.began, Began::Again(Again::Behind));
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

// --- The open of the part in the state file -----------------------------------------------

/// Start once, record a redaction, and give the store and the tree back.
fn started_with_a_record() -> (tempfile::TempDir, Tree, StoreId) {
    let (root, tree) = root();
    let mut first = start(&tree, Log::default(), 0).unwrap();
    first.part.record(&redaction("admin")).unwrap();
    let store = first.store;
    drop(first);
    (root, tree, store)
}

/// A start with no state file refuses, and makes no file in the state root or in the tree: only
/// the step of the start of the server makes it. Break: make the file where none stands.
#[test]
fn a_start_of_the_part_opens_the_state_file_and_makes_nothing() {
    let root = tempfile::tempdir().unwrap();
    let tree = Tree::make(root.path(), "telemetry", free()).unwrap();
    let refused = start(&tree, Log::default(), NOW).unwrap_err();
    assert!(
        matches!(refused, PartError::Store(StoreError::NoStateFile { .. })),
        "{refused}"
    );
    assert!(!root.path().join("state.sqlite").exists());
    assert!(!tree.path().join("state.sqlite").exists());
}

/// A state file of an earlier build, with its other parts and no part of the query log, refuses a
/// start of the part, which says to start the server once and changes no byte of the file or of its
/// log. The file is in write-ahead logging, once with frames in its `-wal` under an open
/// connection, and once closed, with no `-wal`: there the refusal leaves no `-wal` either. Breaks:
/// open with `open_part`, which makes the part; take no empty `-wal` away after the refusal of the
/// version.
#[test]
fn a_start_of_the_part_on_a_file_of_four_parts_refuses_and_changes_nothing() {
    for closed in [false, true] {
        let root = tempfile::tempdir().unwrap();
        let tree = Tree::make(root.path(), "telemetry", free()).unwrap();
        let path = root.path().join("state.sqlite");
        let connection = sqlite_base::part::make(&path).unwrap();
        let other = [sqlite_base::open::Migration {
            version: 1,
            statements: "CREATE TABLE commands (id INTEGER PRIMARY KEY) STRICT",
        }];
        sqlite_base::part::migrate_part(
            &connection,
            &path,
            sqlite_base::part::Part::Control,
            &other,
        )
        .unwrap();
        connection
            .execute_batch(
                "PRAGMA journal_mode = WAL; PRAGMA wal_autocheckpoint = 0;
                 INSERT INTO commands VALUES (1);",
            )
            .unwrap();
        // The close as the last connection folds the log and deletes it.
        let connection = (!closed).then_some(connection);
        let wal = state(&tree).join("state.sqlite-wal");
        let before = files(&tree);
        assert_eq!(
            before
                .iter()
                .any(|(name, bytes)| name == "state.sqlite-wal" && !bytes.is_empty()),
            !closed,
            "closed {closed}: {:?}",
            before.iter().map(|(name, _)| name).collect::<Vec<_>>()
        );
        let refused = start(&tree, Log::default(), NOW).unwrap_err();
        let words = refused.to_string();
        assert!(
            matches!(refused, PartError::Store(StoreError::Refused { .. })),
            "closed {closed}: {words}"
        );
        assert!(
            words.contains("Start the server once"),
            "closed {closed}: {words}"
        );
        assert_eq!(files(&tree), before, "closed {closed}");
        assert_eq!(wal.exists(), !closed, "closed {closed}");
        drop(connection);
    }
}

/// A part whose rows break their rule, written past the checks of SQLite, refuses the start of the
/// log as damage, and keeps every byte: the next start of the server salvages it. Break: clear the
/// rows in place, or drop the check of the length of the store, of `lost`, or of the bounds of the
/// end.
#[test]
fn a_damaged_part_at_the_start_of_the_log_refuses_and_changes_nothing() {
    for statement in [
        "UPDATE query_log_store SET store = zeroblob(15)",
        "UPDATE query_log_store SET lost = 2",
        "UPDATE query_log_ids SET reserved = 0",
        "UPDATE query_log_ids SET reserved = 9007199254740993",
    ] {
        let (_root, tree, _) = started_with_a_record();
        raw(&tree)
            .execute_batch(&format!(
                "PRAGMA ignore_check_constraints = ON; {statement}"
            ))
            .unwrap();
        let before = files(&tree);
        let refused = start(&tree, Log::default(), 0).unwrap_err();
        assert!(
            matches!(refused, PartError::Store(StoreError::NotADatabase { .. })),
            "{statement}: {refused}"
        );
        assert_eq!(files(&tree), before, "{statement}");
    }
}

/// The two refusals of a start that the rows of the part give, each with the statement that makes
/// it: a store row that breaks its rule, and a reserved end that leaves no room for a range.
const REFUSED_BY_THE_ROWS: [(&str, bool); 2] = [
    ("UPDATE query_log_store SET lost = 2", false),
    ("UPDATE query_log_ids SET reserved = 9007199254740992", true),
];

/// Whether `refused` is the refusal of the rows that `exhausted` names: no room for the ids, or
/// damage.
fn refused_by_the_rows(refused: &PartError, exhausted: bool) -> bool {
    match exhausted {
        true => matches!(refused, PartError::Exhausted(_)),
        false => matches!(refused, PartError::Store(StoreError::NotADatabase { .. })),
    }
}

/// A part in a file in rollback-journal mode whose rows refuse the start of the log keeps every
/// byte: the file stays in its mode, with no `-wal`. Break: open to write before the judge of the
/// rows, which turns the file to write-ahead logging.
#[test]
fn a_refusal_by_the_rows_keeps_a_file_in_rollback_journal_mode_as_it_was() {
    for (statement, exhausted) in REFUSED_BY_THE_ROWS {
        let (_root, tree, _) = started_with_a_record();
        raw(&tree)
            .execute_batch(&format!(
                "PRAGMA journal_mode = DELETE; PRAGMA ignore_check_constraints = ON; {statement}"
            ))
            .unwrap();
        let before = files(&tree);
        assert!(
            before.iter().all(|(name, _)| name == "state.sqlite"),
            "{statement}: {:?}",
            before.iter().map(|(name, _)| name).collect::<Vec<_>>()
        );
        let refused = start(&tree, Log::default(), 0).unwrap_err();
        assert!(
            refused_by_the_rows(&refused, exhausted),
            "{statement}: {refused}"
        );
        assert_eq!(files(&tree), before, "{statement}");
    }
}

/// A part whose rows refuse the start of the log from frames of a `-wal` that no checkpoint folded
/// into the file keeps every byte of the file and of its `-wal`. Break: open to write before the
/// judge of the rows, whose close as the last connection folds the log into the file.
#[test]
fn a_refusal_by_the_rows_keeps_a_log_that_no_checkpoint_folded() {
    for (statement, exhausted) in REFUSED_BY_THE_ROWS {
        let (_root, tree, _) = started_with_a_record();
        let wal = state(&tree).join("state.sqlite-wal");
        let writer = raw(&tree);
        writer
            .execute_batch(&format!(
                "PRAGMA wal_autocheckpoint = 0; PRAGMA ignore_check_constraints = ON; {statement}"
            ))
            .unwrap();
        let (file_bytes, log) = (
            std::fs::read(file(&tree)).unwrap(),
            std::fs::read(&wal).unwrap(),
        );
        assert!(!log.is_empty(), "{statement}");
        // The close folds the log and deletes it, so the image comes back as the writer left it.
        drop(writer);
        std::fs::write(file(&tree), &file_bytes).unwrap();
        std::fs::write(&wal, &log).unwrap();
        let _ = std::fs::remove_file(state(&tree).join("state.sqlite-shm"));
        let before = files(&tree);
        let refused = start(&tree, Log::default(), 0).unwrap_err();
        assert!(
            refused_by_the_rows(&refused, exhausted),
            "{statement}: {refused}"
        );
        assert_eq!(files(&tree), before, "{statement}");
        assert_eq!(std::fs::read(&wal).unwrap(), log, "{statement}");
    }
}

/// A read of a row that fails for the disk, a lock, the memory or the protocol of the lock is no
/// damage: the start gives the error, and the part keeps its end and its record. A read that SQLite
/// calls damaged gives damage. Neither changes the part. Break: map every error of a read of a row
/// to `Unreadable`.
#[test]
fn a_read_that_fails_at_the_start_changes_nothing() {
    for code in [
        rusqlite::ffi::SQLITE_IOERR,
        rusqlite::ffi::SQLITE_BUSY,
        rusqlite::ffi::SQLITE_NOMEM,
        rusqlite::ffi::SQLITE_PROTOCOL,
        rusqlite::ffi::SQLITE_CORRUPT,
    ] {
        let (_root, tree, _) = started_with_a_record();
        hooks::fail_next_read(code);
        let refused = start(&tree, Log::default(), 0).unwrap_err();
        match code {
            rusqlite::ffi::SQLITE_CORRUPT => assert!(
                matches!(refused, PartError::Store(StoreError::NotADatabase { .. })),
                "{code}: {refused}"
            ),
            _ => assert!(
                matches!(refused, PartError::Store(StoreError::Unopenable { .. })),
                "{code}: {refused}"
            ),
        }
        assert_eq!(reserved(&tree), 1_048_577, "{code}");
        assert_eq!(records(&tree), 1, "{code}");
    }
}

/// A start after the step of the start of the server made the part again from a loss says so in
/// the store row, also with no segment of the log. Break: leave `remade` out of the loss.
#[test]
fn a_start_made_again_from_damage_says_lost() {
    let (_root, tree) = root();
    let remade = Log {
        remade: true,
        ..Log::default()
    };
    let (started, noted) = start_noted(&tree, remade, NOW);
    assert!(noted.made.lost);
    drop(started);
    let lost: i64 = raw(&tree)
        .query_row("SELECT lost FROM query_log_store", [], |row| row.get(0))
        .unwrap();
    assert_eq!(lost, 1);
    // The next start keeps the row of the make.
    assert!(start_noted(&tree, Log::default(), NOW).1.made.lost);
}

/// A write queue of a test, which lives as long as the process.
fn own_queue() -> &'static WriteQueue {
    Box::leak(Box::new(WriteQueue::new()))
}

/// The part of a server writes in the write queue of the process, as every other part does. The
/// tests give the part a queue of their own, so no other test sees it. Break: a queue of its own in
/// `PartAt::new`.
#[test]
fn the_part_of_a_server_writes_in_the_write_queue_of_the_process() {
    let part = crate::flow::PartAt::new("a-state-root");
    assert!(std::ptr::eq(part.queue(), WriteQueue::of_the_process()));
    assert!(std::ptr::eq(
        part.remade(true).queue(),
        WriteQueue::of_the_process()
    ));
}

/// A write of the part waits for its place in the write queue that its start got, behind a writer of
/// another part, and at its deadline it fails and writes nothing. Breaks: `BEGIN IMMEDIATE` outside
/// the queue, or an ask of another queue, so the reservation commits at once.
#[test]
fn a_write_of_the_part_waits_in_the_write_queue_of_its_start() {
    let (_root, tree) = root();
    let queue = own_queue();
    let Started {
        mut part, mut ids, ..
    } = Part::start(state(&tree), queue, Log::default(), 0).unwrap();
    // A writer of another file holds the one place of the queue until the test lets it go.
    let other = tempfile::tempdir().unwrap();
    let other = crate::testing::state_file(other.keep().as_path());
    let (held, holding) = std::sync::mpsc::channel();
    let (go, gone) = std::sync::mpsc::channel::<()>();
    let holder = std::thread::spawn(move || {
        let mut connection = Connection::open(&other).unwrap();
        queue
            .ask()
            .write(&mut connection, |_| {
                held.send(()).unwrap();
                let _ = gone.recv_timeout(std::time::Duration::from_secs(30));
                Ok(())
            })
            .unwrap();
    });
    holding.recv().unwrap();
    let began = std::time::Instant::now();
    let refused = part.reserve(ids.end()).unwrap_err();
    assert!(
        began.elapsed() >= sqlite_base::write::WRITE_WAIT,
        "{refused}"
    );
    assert!(refused.to_string().contains("deadline"), "{refused}");
    assert_eq!(reserved(&tree), 1_048_577);
    go.send(()).unwrap();
    holder.join().unwrap();
    ids.extend(part.reserve(ids.end()).unwrap());
    assert_eq!(reserved(&tree), 2_097_153);
}

/// A take of the mutex of another part inside a write of the part is a fault that a build with
/// debug assertions stops: the writer thread holds the mark of the part for the whole write.
/// Break: no mark around the write.
#[cfg(debug_assertions)]
#[test]
fn a_take_of_the_mutex_of_another_part_inside_a_write_of_the_query_log_panics() {
    let (_root, tree) = root();
    let Started { mut part, ids, .. } = start(&tree, Log::default(), 0).unwrap();
    hooks::inside_the_next_write(|| {
        drop(sqlite_base::write::mark(
            sqlite_base::part::Part::Auth,
            1,
            sqlite_base::write::Take::Alone,
        ));
    });
    let end = ids.end();
    let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| part.reserve(end)));
    let words = panicked.unwrap_err();
    let words = words
        .downcast_ref::<String>()
        .map(String::as_str)
        .or_else(|| words.downcast_ref::<&str>().copied())
        .unwrap_or_default();
    assert!(words.contains("holds the mutex of query_log"), "{words}");
}

/// A read of the records holds the authorizer of the part: a table of the part that a view put
/// over another table refuses the read, where an open with no authorizer gives the rows of that
/// table. Break: the open of the file with no authorizer.
#[test]
fn a_reader_of_the_records_reaches_no_other_table() {
    let (_root, tree, _) = started_with_a_record();
    raw(&tree)
        .execute_batch(
            "BEGIN;
             CREATE TABLE accounts AS SELECT * FROM query_log_redactions;
             UPDATE accounts SET who = 'a secret';
             DROP TABLE query_log_redactions;
             CREATE VIEW query_log_redactions AS SELECT * FROM accounts;
             COMMIT;",
        )
        .unwrap();
    let read = crate::part::read_redactions(state(&tree), None);
    assert!(read.is_err(), "{read:?}");
}

/// The judge of a record breaks a record whose name of who asked or whose column is not text, or
/// whose column this build does not know, and keeps a record whose list of deleted files does not
/// read, with no list. Break: a judge that breaks a record on its list.
#[test]
fn the_judge_of_a_record_keeps_a_list_that_does_not_read() {
    let found = FoundRecord {
        id: 3,
        job: 1,
        request: 0,
        at: NOW,
        column: b"name".to_vec(),
        rows: 2,
        who: b"admin".to_vec(),
        deleted: Some(b"[1, 2".to_vec()),
    };
    let kept = judge_record(&found).unwrap();
    assert_eq!((kept.deleted, kept.who.as_str()), (None, "admin"));
    for broken in [
        FoundRecord {
            who: vec![0xc3, 0x28, 0xff],
            ..found.clone()
        },
        FoundRecord {
            column: vec![0xff],
            ..found.clone()
        },
        FoundRecord {
            column: b"time".to_vec(),
            ..found.clone()
        },
    ] {
        let judged = judge_record(&broken).unwrap_err();
        assert_eq!(judged.table, "query_log_redactions", "{judged}");
    }
}

/// A list of deleted files that does not read leaves its record with no list in a read of the
/// records and at a start, and the other records and the reserved end stay. Break: a judge that
/// breaks a record on its list.
#[test]
fn a_list_of_deleted_files_that_does_not_read_keeps_its_record() {
    let (_root, tree, store) = started_with_a_record();
    raw(&tree)
        .execute_batch(
            "INSERT INTO query_log_redactions (job, request, at, column_name, rows, who, deleted)
             VALUES (9, 0, 1, 'name', 1, 'admin', 'not json')",
        )
        .unwrap();
    let records = crate::part::read_redactions(state(&tree), None).unwrap();
    assert_eq!(records.len(), 2);
    assert_eq!(records[0].deleted, None);
    let (again, noted) = start_noted(&tree, log(store, 0), 0);
    assert!(!noted.made.lost);
    assert_eq!(again.part.redactions().unwrap().len(), 2);
    drop(again);
    assert!(reserved(&tree) > 1_048_577);
}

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

/// A fresh part passes the check of its records at each later start: it is not lost, and keeps
/// its record. Break: a check of the key by a name that SQLite does not give.
#[test]
fn a_fresh_part_passes_the_check_of_its_records() {
    let (_root, tree, store) = started_with_a_record();
    let (again, noted) = start_noted(&tree, log(store, 0), 0);
    assert!(!noted.made.lost);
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
    let one = crate::part::read_redactions(state(&tree), Some((5_000, 0))).unwrap();
    assert_eq!(one.len(), 1);
    assert_eq!((one[0].job, one[0].rows), (5_000, 5_000));
    assert_eq!(one[0].deleted, Some(vec!["set-aside/a".to_owned()]));
    assert_eq!(hooks::decoded_rows(&path), Some(1));
    assert_eq!(
        crate::part::read_redactions(state(&tree), Some((5_000, 1))).unwrap(),
        []
    );
    let bad = crate::part::read_redactions(state(&tree), Some((77, 0))).unwrap();
    assert_eq!(bad[0].deleted, None);
    let all = crate::part::read_redactions(state(&tree), None).unwrap();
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
