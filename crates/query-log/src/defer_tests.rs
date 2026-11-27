//! The prune by size waits while a fold reads on its snapshot, on the disk.
//!
//! Each delete of the prune writes a frame for each page that it touches into the log that the
//! snapshot of a fold holds, and the writer cancels the fold past its allowance. So while a fold
//! reads, the rows give way by size only where the data is over its size by more than the margin
//! of a fold (`prune::fold_margin`). The pass that waits ends `Deferred`, which keeps the prune due
//! at every turn of the writer, so the first turn after the fold ends or is cancelled prunes.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::time::Duration;

use rusqlite::params;
use tadoru_core::UnixMillis;

use super::folding_tests::held::{self, Stop};
use super::folding_tests::prune_now;
use super::prune::{Pruning, fold_margin};
use super::*;
use crate::prune::rows::PRUNE_ROWS;

/// How long a test waits for the writer at most.
const OUTER: Duration = Duration::from_secs(10);

/// Rows that the store of a test holds.
const ROWS: u64 = 2000;

/// A store of `rows` rows, `step` milliseconds apart and ending a minute ago, written by SQL,
/// with no name, and the bytes of its data.
fn filled_with(dir: &Path, rows: u64, step: i64) -> (PathBuf, u64) {
    let path = dir.join(FILE);
    drop(TelemetryStore::open(dir, Retention::default()).unwrap());
    let connection = Connection::open(&path).unwrap();
    let first = now_millis() - 60_000 - step * i64::try_from(rows).unwrap();
    connection
        .execute(
            "WITH RECURSIVE n(i) AS (SELECT 0 UNION ALL SELECT i + 1 FROM n WHERE i < ?2 - 1)
             INSERT INTO queries (at, client, name, qtype, rcode, answers, elapsed_us,
                                  source, kind, transport)
             SELECT ?1 + i * ?3, unhex(printf('c00002%02x', i % 200)), NULL, 1, 0, 1, i,
                    'forwarded', 'query', 'udp'
             FROM n",
            params![first, i64::try_from(rows).unwrap(), step],
        )
        .unwrap();
    checkpoint(&connection);
    let data = data_bytes(&connection);
    (path, data)
}

/// A store of [`ROWS`] rows of the last minute and a half.
fn filled(dir: &Path) -> (PathBuf, u64) {
    filled_with(dir, ROWS, 10)
}

/// Bounds whose size the data of the store passes by `over` bytes.
fn over_by(data: u64, over: u64) -> Retention {
    Retention {
        max_bytes: data - over,
        ..Retention::default()
    }
}

/// The writer of a store of [`ROWS`] rows over its size by `over` bytes, with a fold that reads on
/// its snapshot and is held after its `pending`. No prune ran yet: the first is a minute away.
fn reading_over_its_size(dir: &Path, over: u64) -> (Telemetry, PathBuf, held::Held, u64) {
    let (path, data) = filled(dir);
    reading(dir, path, data, over)
}

/// [`reading_over_its_size`] for the store at `path`, whose data is `data` bytes.
fn reading(
    dir: &Path,
    path: PathBuf,
    data: u64,
    over: u64,
) -> (Telemetry, PathBuf, held::Held, u64) {
    let retention = over_by(data, over);
    let telemetry = TelemetryStore::open(dir, retention).unwrap();
    let held = held::at(&path, &[Stop::Pending]);
    telemetry.store.reload(retention, crate::Privacy::STORE_ALL);
    held.reached(Stop::Pending);
    (telemetry, path, held, data)
}

/// Run one pass of the prune at the next turn of the writer, and wait for it.
fn prune_once(path: &Path) {
    prune_now::ask(path, 0)
        .recv_timeout(OUTER)
        .expect("the writer did not prune");
}

/// Wait until the store holds fewer than [`ROWS`] rows.
fn wait_for_a_prune(telemetry: &Telemetry, what: &str) {
    wait_for_fewer(telemetry, ROWS, what);
}

/// Wait until the store holds fewer than `rows` rows.
fn wait_for_fewer(telemetry: &Telemetry, rows: u64, what: &str) {
    let reader = telemetry.store.reader().unwrap();
    let stop = Instant::now() + OUTER;
    while reader.count().unwrap() >= rows {
        assert!(Instant::now() < stop, "{what}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn count(telemetry: &Telemetry) -> u64 {
    telemetry.store.reader().unwrap().count().unwrap()
}

/// The margin is the allowance of a fold: a sixteenth of the size, and the floor at least.
#[test]
fn the_margin_is_the_allowance_of_a_fold() {
    let floor = super::folding::GROWTH_FLOOR;
    assert_eq!(fold_margin(0), floor);
    assert_eq!(fold_margin(16 * floor), floor);
    assert_eq!(fold_margin(32 * floor), 2 * floor);
}

/// While a fold reads, a store over its size by less than the margin deletes no row by size. Once
/// the fold is written, the next turns prune at once, not at the next minute. Breaks: no wait for
/// the fold, and rows go while it reads; a deferred pass that is not due at once, and the rows wait
/// a minute after the fold.
#[test]
fn the_prune_by_size_waits_for_a_fold_that_reads_and_runs_when_it_ends() {
    let dir = tempfile::tempdir().unwrap();
    let (telemetry, path, held, data) = reading_over_its_size(dir.path(), 16 * 1024);
    assert!(16 * 1024 < fold_margin(data), "control: within the margin");

    prune_once(&path);
    assert_eq!(count(&telemetry), ROWS, "a row went while the fold read");
    prune_once(&path);
    assert_eq!(count(&telemetry), ROWS, "a row went at the next turn");

    held.go();
    assert!(held.ended(), "the read of the fold failed");
    wait_for_a_prune(&telemetry, "no prune after the fold ended");
    drop(telemetry);
}

/// Past the margin the size comes first: the prune runs while the fold reads. Break: wait for the
/// fold whatever the data, and every row stays.
#[test]
fn past_the_margin_the_prune_runs_while_a_fold_reads() {
    let dir = tempfile::tempdir().unwrap();
    let over = 2 * super::folding::GROWTH_FLOOR;
    let (telemetry, path, held, data) = reading_over_its_size(dir.path(), over);
    assert!(over > fold_margin(data - over), "control: past the margin");

    prune_once(&path);
    assert!(count(&telemetry) < ROWS, "no row went past the margin");
    held.go();
    drop(telemetry);
}

/// A deferral, then a lower size that takes the data past the margin: the next turns prune while
/// the fold still reads, with no ask. Break: a deferred pass that is not due at once, and no turn
/// prunes within the wait.
#[test]
fn a_lower_size_during_a_deferral_prunes_at_the_next_turn() {
    let dir = tempfile::tempdir().unwrap();
    let (telemetry, path, held, data) = reading_over_its_size(dir.path(), 16 * 1024);
    prune_once(&path);
    assert_eq!(count(&telemetry), ROWS, "control: the prune waited");

    let lower = over_by(data, 2 * super::folding::GROWTH_FLOOR);
    telemetry.store.reload(lower, crate::Privacy::STORE_ALL);
    wait_for_a_prune(&telemetry, "no turn pruned past the margin");
    assert!(!held.ended_now(), "control: the fold still reads");
    held.go();
    drop(telemetry);
}

/// A deferral, then a cancel of the fold while its thread is still held open: the next turns prune
/// at once, and do not wait for the thread to end. A redaction that clears nothing cancels the fold. Breaks: read the
/// fold as reading while it is cancelled, and every row stays until the thread ends; a deferred pass
/// that is not due at once, and no turn prunes within the wait.
#[test]
fn a_cancel_of_the_fold_ends_the_wait_while_its_thread_is_open() {
    let dir = tempfile::tempdir().unwrap();
    let (telemetry, path, held, _) = reading_over_its_size(dir.path(), 16 * 1024);
    prune_once(&path);
    assert_eq!(count(&telemetry), ROWS, "control: the prune waited");

    // A redaction cancels the fold that reads. The rows carry no name, so a redaction of the
    // names clears nothing, and the store stays over its size. A redaction of the clients would
    // fold the rows that wait first, and grow the data.
    let cleared = telemetry
        .log
        .redact(Column::Name, false, "alice", UnixMillis::new(now_millis()))
        .unwrap();
    assert_eq!(cleared, 0, "control: the redaction cleared nothing");
    wait_for_a_prune(&telemetry, "no turn pruned after the cancel");
    assert!(
        !held.ended_now(),
        "control: the thread of the fold is still open"
    );
    held.go();
    drop(telemetry);
}

/// A deferred pass raises the reference of the catch-up of the prune by size to its data, and
/// stays due. So the pass after the wait removes what the wait let in within the cap of a pass,
/// `PRUNE_ROWS`, and not in one catch-up of the whole margin. The store is over its size by about
/// 30,000 rows, within the margin. Breaks: keep the old reference at a deferral, and the pass after
/// the wait removes every row past the size in one go; a deferred pass that is not due, and `due`
/// is false.
#[test]
fn a_deferred_pass_raises_the_catch_up_so_the_next_pass_keeps_its_cap() {
    let dir = tempfile::tempdir().unwrap();
    let many = 1_000_000;
    let (path, data) = filled_with(dir.path(), many, 1);
    let over = data / many * 30_000;
    let retention = over_by(data, over);
    assert!(
        over < fold_margin(retention.max_bytes),
        "control: within the margin"
    );
    let connection = open(&path, Durability::Relaxed, MIGRATIONS).unwrap();
    let limits = Limits::new(retention);
    limits.set(retention);
    let mut pruning = Pruning::new().catching_up_to(retention.max_bytes);

    // The first passes wait for the measure of the lists, on a snapshot of its own.
    let stop = Instant::now() + OUTER;
    loop {
        pruning.run_with(&connection, limits.for_a_pass(), &path, None, true);
        if pruning.deferred() {
            break;
        }
        assert!(Instant::now() < stop, "the pass did not wait");
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(
        pruning.catch_up(),
        Some(data),
        "the reference is not the data of the wait"
    );
    assert!(pruning.due(), "a deferred pass is not due");
    assert_eq!(rows(&connection), many, "a row went while the fold read");

    pruning.run_with(&connection, limits.for_a_pass(), &path, None, false);
    assert!(!pruning.deferred());
    let removed = pruning.removed().by_size;
    assert!(removed > 0, "no row went with no fold");
    assert!(removed <= PRUNE_ROWS, "{removed} rows went in one pass");
}

/// The waits for folds end after the time cap of a fold in all: a chain of folds does not hold the
/// data over its size for longer. Break: no cap, and the pass waits.
#[test]
fn the_waits_for_folds_end_after_the_time_cap() {
    let dir = tempfile::tempdir().unwrap();
    let (path, data) = filled(dir.path());
    let connection = open(&path, Durability::Relaxed, MIGRATIONS).unwrap();
    let limits = Limits::new(over_by(data, 16 * 1024));
    limits.set(over_by(data, 16 * 1024));
    let mut pruning = Pruning::new();
    pruning.waiting_since(super::folding::TIME_CAP + Duration::from_secs(1));

    pruning.run_with(&connection, limits.for_a_pass(), &path, None, true);
    assert!(!pruning.deferred(), "the pass waited past the cap");
    assert!(rows(&connection) < ROWS, "no row went past the cap");
}

/// A fold that answered no longer holds the prune: with a backlog, the first fold stops at its bound
/// and the next starts in the same turn, and the prune by size runs at that turn, before the next
/// fold reads. The rows span 30 hours, more than one fold reads, and the store is large enough that
/// the publication of the first fold keeps the data within the margin. Break: count a fold that
/// answered as reading, and every row stays while the next fold reads.
#[test]
fn the_prune_runs_between_two_folds_of_a_backlog() {
    let dir = tempfile::tempdir().unwrap();
    let many = 60_000;
    let (path, data) = filled_with(
        dir.path(),
        many,
        30 * HOUR_MS / i64::try_from(many).unwrap(),
    );
    let (telemetry, path, first, _) = reading(dir.path(), path, data, 16 * 1024);
    prune_once(&path);
    assert_eq!(count(&telemetry), many, "control: the prune waited");

    let next = held::at(&path, &[Stop::Pending]);
    first.go();
    assert!(first.ended(), "the read of the first fold failed");
    next.reached(Stop::Pending);
    wait_for_fewer(&telemetry, many, "no prune between the two folds");
    assert!(!next.ended_now(), "control: the next fold still reads");
    next.go();
    drop(telemetry);
}

/// Add `rows` rows at `at`, by SQL: the rows of one turn of the writer.
fn add_rows(connection: &Connection, rows: u64, at: i64) {
    connection
        .execute(
            "WITH RECURSIVE n(i) AS (SELECT 0 UNION ALL SELECT i + 1 FROM n WHERE i < ?2 - 1)
             INSERT INTO queries (at, client, name, qtype, rcode, answers, elapsed_us,
                                  source, kind, transport)
             SELECT ?1, unhex(printf('c00002%02x', i % 200)), NULL, 1, 0, 1, i, 'forwarded', 'query', 'udp'
             FROM n",
            params![at, i64::try_from(rows).unwrap()],
        )
        .unwrap();
}

/// After a wait, the data comes back to the size even where the rows come faster than the budget
/// of a pass removes them: while the data is over the reference from before the wait, a pass goes
/// past its budget, up to its cap of rows. The budget lets one delete of 1,000 rows run a pass, and
/// each turn adds 3,000. Breaks: no way back past the budget, and the raised reference holds the
/// data near the size and the margin; a way back past the cap too, and one pass removes more than
/// the cap.
#[test]
fn after_a_wait_the_data_comes_back_to_its_size_past_the_budget() {
    let dir = tempfile::tempdir().unwrap();
    let many = 1_000_000;
    let (path, data) = filled_with(dir.path(), many, 1);
    let row = data / many;
    let retention = over_by(data, row * 30_000);
    assert!(
        row * 30_000 < fold_margin(retention.max_bytes),
        "control: within the margin"
    );
    let connection = open(&path, Durability::Relaxed, MIGRATIONS).unwrap();
    let limits = Limits::new(retention);
    limits.set(retention);
    let mut pruning = Pruning::new().catching_up_to(retention.max_bytes);
    let stop = Instant::now() + OUTER;
    while !pruning.deferred() {
        assert!(Instant::now() < stop, "the pass did not wait");
        pruning.run_with(&connection, limits.for_a_pass(), &path, None, true);
    }
    assert_eq!(
        pruning.ease_to(),
        Some(retention.max_bytes),
        "the way back is not the old reference"
    );

    let controlled = super::upkeep::clock::control(dir.path());
    controlled.budget(Duration::ZERO);
    let turn = 3_000;
    let mut references = vec![pruning.catch_up().unwrap()];
    let mut back = false;
    for _ in 0..12 {
        add_rows(&connection, turn, now_millis());
        pruning.run_with(&connection, limits.for_a_pass(), &path, None, false);
        assert!(
            pruning.removed().by_size <= PRUNE_ROWS,
            "a pass passed its cap of rows"
        );
        references.extend(pruning.catch_up());
        if data_bytes(&connection) <= retention.max_bytes + row * turn {
            back = true;
            break;
        }
    }
    assert!(
        back,
        "the data did not come back to its size: references {references:?}"
    );
    assert!(
        references.windows(2).any(|pair| pair[1] < pair[0]),
        "the reference did not fall: {references:?}"
    );
}

/// A pass that waits, and whose prune by age then takes the data under its size, ends under its
/// size: its wait ends, with its timer, its reference and its way back. So a later wait has a
/// timer of its own. The excess goes by age between two waits, and comes back. Break: end such a
/// pass as a wait, and the old timer stays.
#[test]
fn a_prune_by_age_that_ends_the_excess_ends_the_wait() {
    let dir = tempfile::tempdir().unwrap();
    let (path, recent) = filled(dir.path());
    let connection = open(&path, Durability::Relaxed, MIGRATIONS).unwrap();
    let limits = Limits::new(over_by(recent, 16 * 1024));
    limits.set(over_by(recent, 16 * 1024));
    let mut pruning = Pruning::new();
    pruning.run_with(&connection, limits.for_a_pass(), &path, None, true);
    assert!(pruning.deferred(), "control: the first pass waited");
    pruning.waiting_since(super::folding::TIME_CAP - Duration::from_secs(30));

    // Old rows, past the age of the log, take the data over a size between the two.
    add_rows(&connection, 500, now_millis() - 40 * 24 * HOUR_MS);
    checkpoint(&connection);
    let old = data_bytes(&connection) - recent;
    let between = Retention {
        max_bytes: recent + old / 2,
        ..Retention::default()
    };
    assert!(
        old / 2 < fold_margin(between.max_bytes),
        "control: within the margin"
    );
    limits.set(between);
    pruning.run_with(&connection, limits.for_a_pass(), &path, None, true);
    assert!(
        data_bytes(&connection) <= between.max_bytes,
        "control: the old rows went by age"
    );
    assert!(!pruning.deferred(), "a pass under its size ended as a wait");
    assert_eq!(
        pruning.deferred_since(),
        None,
        "the timer of the wait stayed"
    );
    assert_eq!(pruning.catch_up(), None, "the reference stayed");
    assert_eq!(pruning.ease_to(), None, "the way back stayed");

    limits.set(over_by(recent, 16 * 1024));
    pruning.run_with(&connection, limits.for_a_pass(), &path, None, true);
    assert!(
        pruning.deferred(),
        "control: the excess came back, and the pass waited"
    );
    let since = pruning.deferred_since().unwrap();
    assert!(
        since.elapsed() < Duration::from_secs(60),
        "the new wait took the old timer"
    );
}

fn rows(connection: &Connection) -> u64 {
    connection
        .query_row("SELECT COUNT(*) FROM queries", [], |row| {
            row.get::<_, i64>(0)
        })
        .map(|count| u64::try_from(count).unwrap())
        .unwrap()
}
