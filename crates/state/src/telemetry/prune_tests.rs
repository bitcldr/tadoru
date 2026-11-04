//! A pass of the prune (`prune.rs`): it waits for the bounds of a generation, it keeps the bounds
//! that it read for the whole pass, and it says when nothing is left to remove.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;

use super::prune::{Pruned, Pruning, in_a_pass, pass};
use super::share::{Lists, hold_lists};
use super::*;

const DAY_MS: i64 = 24 * HOUR_MS;

const MIB: u64 = 1024 * 1024;

/// The start of the hour `back` hours before the current one.
fn hour_back(back: i64) -> i64 {
    (now_millis() / HOUR_MS - back) * HOUR_MS
}

/// The hours that a table holds, oldest first.
fn hours_in(connection: &Connection, table: &str) -> Vec<i64> {
    connection
        .prepare(&format!("SELECT DISTINCT hour FROM {table} ORDER BY hour"))
        .unwrap()
        .query_map([], |row| row.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect()
}

/// A log at the newest version, on a connection of the test's own, with no writer.
fn log() -> (tempfile::TempDir, Connection, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(FILE);
    let connection = open(&path, Durability::Relaxed, MIGRATIONS).unwrap();
    (dir, connection, path)
}

/// `many` questions at `at`, by SQL.
fn rows_at(connection: &Connection, at: i64, many: usize) {
    connection.execute_batch("BEGIN").unwrap();
    {
        let mut statement = connection
            .prepare(
                "INSERT INTO queries (at, qtype, rcode, answers, elapsed_us, source, kind)
                 VALUES (?1, 1, 0, 0, 0, 'forwarded', 'query')",
            )
            .unwrap();
        for _ in 0..many {
            statement.execute(params![at]).unwrap();
        }
    }
    connection.execute_batch("COMMIT").unwrap();
}

/// A pass, and what it left.
fn pruned(connection: &Connection, limits: &Limits, path: &Path) -> Option<Pruned> {
    pass(connection, limits, path)
}

fn rows(connection: &Connection) -> i64 {
    connection
        .query_row("SELECT COUNT(*) FROM queries", [], |row| row.get(0))
        .unwrap()
}

/// Bounds that keep a row for `days`, with room for every row.
fn days(days: u64) -> Retention {
    Retention {
        max_age: Duration::from_secs(days * 24 * 60 * 60),
        max_bytes: u64::MAX,
    }
}

/// Before a generation gives bounds, a pass deletes nothing, even a row that the bounds the store
/// opened with (30 days) would delete. A generation that keeps 50 days keeps it too. One that keeps
/// 10 days deletes it. Break: `for_a_pass` answers the bounds whether or not they were given, and
/// the row of 40 days goes in the first pass.
#[test]
fn no_pass_prunes_before_a_generation_gives_its_bounds() {
    let (_dir, connection, path) = log();
    rows_at(&connection, now_millis() - 40 * DAY_MS, 1);
    let limits = Limits::new(Retention::default());

    assert_eq!(pruned(&connection, &limits, &path), None);
    assert_eq!(
        rows(&connection),
        1,
        "the bounds that stand in deleted a row"
    );

    limits.set(days(50));
    assert_eq!(pruned(&connection, &limits, &path), Some(Pruned::Under));
    assert_eq!(rows(&connection), 1, "50 days keep a row of 40");

    limits.set(days(10));
    assert_eq!(pruned(&connection, &limits, &path), Some(Pruned::Under));
    assert_eq!(rows(&connection), 0, "10 days delete a row of 40");
}

/// A change of the bounds inside a pass reaches the next pass and not that one: the pass that read
/// 50 days keeps the row of 40, and the next one, with 10 days, deletes it. Break: read the bounds
/// after the hook, as a step that read them again would, and the first pass deletes the row.
#[test]
fn a_pass_keeps_the_bounds_that_it_read() {
    let (_dir, connection, path) = log();
    rows_at(&connection, now_millis() - 40 * DAY_MS, 1);
    let limits = Arc::new(Limits::new(Retention::default()));
    limits.set(days(50));

    let changing = Arc::clone(&limits);
    in_a_pass::set(move || changing.set(days(10)));
    let first = pruned(&connection, &limits, &path);
    in_a_pass::clear();
    assert_eq!(first, Some(Pruned::Under));
    assert_eq!(
        rows(&connection),
        1,
        "the pass took the bounds given in the middle of it"
    );

    pruned(&connection, &limits, &path);
    assert_eq!(
        rows(&connection),
        0,
        "the next pass did not take the new bounds"
    );
}

/// A store over its size removes at most 20 000 rows a pass and says it is over, so the next pass
/// follows at once. When no row is left and it is still over, the pass says it is spent, and the
/// writer waits its minute rather than passing on every turn. A store under its size is under.
/// Breaks: answer `Over` where the size loop found nothing, and the second pass is not `Spent`;
/// `over` set for `Spent` too, and the writer stays due.
#[test]
fn a_store_with_no_row_left_leaves_the_loop_of_the_prune() {
    let (_dir, connection, path) = log();
    rows_at(&connection, now_millis(), 25_000);
    let limits = Limits::new(Retention::default());
    limits.set(Retention {
        max_bytes: 1,
        ..days(10)
    });

    let mut pruning = Pruning::new();
    pruning.run(&connection, &limits, &path);
    assert_eq!(rows(&connection), 5_000);
    assert!(
        pruning.due(),
        "a pass that stopped with rows to remove is followed at once"
    );

    assert_eq!(pruned(&connection, &limits, &path), Some(Pruned::Spent));
    assert_eq!(rows(&connection), 0);
    pruning.run(&connection, &limits, &path);
    assert!(
        !pruning.due(),
        "a spent store passes on every turn of the writer"
    );

    limits.set(days(10));
    assert_eq!(pruned(&connection, &limits, &path), Some(Pruned::Under));
}

/// `many` buckets in the hours from `oldest` on, by SQL.
fn buckets_from(connection: &Connection, oldest: i64, many: i64) {
    connection.execute_batch("BEGIN").unwrap();
    for at in 0..many {
        connection
            .execute(
                "INSERT INTO stats_hourly (hour, queries, blocked, cached, failed, p50_us, p95_us,
                                           p99_us)
                 VALUES (?1, 1, 1, 0, 0, 0, 0, 0)",
                [oldest + at * HOUR_MS],
            )
            .unwrap();
    }
    connection.execute_batch("COMMIT").unwrap();
}

/// The bytes of the pages of one table, read by the test itself.
fn table_bytes(connection: &Connection, table: &str) -> u64 {
    connection
        .query_row(
            "SELECT COALESCE(SUM(pgsize), 0) FROM dbstat WHERE name = ?1",
            [table],
            |row| row.get::<_, i64>(0),
        )
        .map(|bytes| u64::try_from(bytes).unwrap())
        .unwrap()
}

/// A prune of many old buckets writes its pages to the write-ahead log, and the log counts against
/// the size. With the data within the size once the buckets are gone, no recent row goes: the pass
/// folds the log in before the rows give way. Break: no checkpoint after the prune of the buckets,
/// and a thousand recent rows go to make room for the log.
#[test]
fn a_prune_of_old_buckets_takes_no_row_for_its_log() {
    let (_dir, connection, path) = log();
    // Older than the five years of the counts, so every commit of the stack prunes them.
    buckets_from(
        &connection,
        hour_back(2000 * 24) - 100_000 * HOUR_MS,
        100_000,
    );
    rows_at(&connection, now_millis(), 20_000);
    checkpoint(&connection);
    let buckets = table_bytes(&connection, "stats_hourly");
    let before = live_bytes(&connection, &path);
    assert!(
        buckets > MIB,
        "the buckets take {buckets} bytes, short of the case"
    );
    let limits = Limits::new(Retention::default());
    limits.set(Retention {
        max_bytes: before - buckets / 2,
        ..days(30)
    });

    assert_eq!(pruned(&connection, &limits, &path), Some(Pruned::Under));
    assert_eq!(
        rows(&connection),
        20_000,
        "a recent row gave way to the log of the prune"
    );
    assert_eq!(hours_in(&connection, "stats_hourly"), [] as [i64; 0]);
}

/// A delete of rows that fails is not a store with no row left: the pass says it failed, keeps
/// every row, does not warn that it is spent, and waits its minute. Break: read the error as zero
/// rows removed, and the pass says the store is spent.
#[test]
fn a_prune_of_rows_that_fails_is_not_a_store_with_no_row_left() {
    let (_dir, connection, path) = log();
    rows_at(&connection, now_millis(), 100);
    connection
        .execute_batch(
            "CREATE TRIGGER fail BEFORE DELETE ON queries
             BEGIN SELECT RAISE(ABORT, 'injected'); END;",
        )
        .unwrap();
    let limits = Limits::new(Retention::default());
    limits.set(Retention {
        max_bytes: 1,
        ..days(10)
    });

    assert_eq!(pruned(&connection, &limits, &path), Some(Pruned::Failed));
    assert_eq!(rows(&connection), 100);
    let mut pruning = Pruning::new();
    pruning.run(&connection, &limits, &path);
    assert!(
        !pruning.due(),
        "a pass that failed runs again on every turn of the writer"
    );
}

/// The fold of the log after a prune of the buckets does not wait for a reader. A reader that
/// holds a snapshot pins the log, and a checkpoint that waits held the only writer of the query log
/// for its busy wait of five seconds. The pass returns at once, the buckets are gone, and the busy
/// wait of the connection is what it was. Break: the checkpoint that waits, and the pass takes
/// the five seconds.
#[test]
fn the_fold_of_the_log_after_a_prune_of_buckets_does_not_wait_for_a_reader() {
    let (_dir, connection, path) = log();
    buckets_from(&connection, hour_back(2000 * 24) - 1_000 * HOUR_MS, 1_000);
    rows_at(&connection, now_millis(), 100);
    checkpoint(&connection);
    let reader = open(&path, Durability::Relaxed, MIGRATIONS).unwrap();
    reader.execute_batch("BEGIN").unwrap();
    let _: i64 = reader
        .query_row("SELECT COUNT(*) FROM queries", [], |row| row.get(0))
        .unwrap();
    let wait = |connection: &Connection| -> i64 {
        connection
            .query_row("PRAGMA busy_timeout", [], |row| row.get(0))
            .unwrap()
    };
    let before = wait(&connection);
    assert!(
        before >= 1_000,
        "a busy wait of {before} ms is short of the case"
    );
    let limits = Limits::new(Retention::default());
    limits.set(days(30));

    let began = std::time::Instant::now();
    assert_eq!(pruned(&connection, &limits, &path), Some(Pruned::Under));
    let took = began.elapsed();
    assert!(
        took < Duration::from_millis(900),
        "the pass waited {took:?} for the reader"
    );
    assert_eq!(wait(&connection), before);
    assert_eq!(hours_in(&connection, "stats_hourly"), [] as [i64; 0]);
    reader.execute_batch("COMMIT").unwrap();
}

/// The same reader, with a size that the log it pins pushes the store past: the rows give way by
/// size, a thousand at a time, and the fold after each thousand does not wait either. The pass
/// returns at once and the busy wait is what it was. Break: the checkpoint that waits back in the
/// loop of the rows, and each thousand rows costs five seconds.
#[test]
fn the_rows_that_give_way_to_a_pinned_log_do_not_wait_for_its_reader() {
    let (_dir, connection, path) = log();
    buckets_from(&connection, hour_back(2000 * 24) - 1_000 * HOUR_MS, 1_000);
    rows_at(&connection, now_millis(), 3_000);
    checkpoint(&connection);
    let data = live_bytes(&connection, &path);
    let reader = open(&path, Durability::Relaxed, MIGRATIONS).unwrap();
    reader.execute_batch("BEGIN").unwrap();
    let _: i64 = reader
        .query_row("SELECT COUNT(*) FROM queries", [], |row| row.get(0))
        .unwrap();
    let wait = |connection: &Connection| -> i64 {
        connection
            .query_row("PRAGMA busy_timeout", [], |row| row.get(0))
            .unwrap()
    };
    let before = wait(&connection);
    let limits = Limits::new(Retention::default());
    limits.set(Retention {
        max_bytes: data,
        ..days(30)
    });

    let began = std::time::Instant::now();
    pruned(&connection, &limits, &path);
    let took = began.elapsed();
    assert!(
        rows(&connection) < 3_000,
        "no row gave way, so the loop of the rows never ran"
    );
    assert!(
        took < Duration::from_secs(2),
        "the pass waited {took:?} for the reader"
    );
    assert_eq!(wait(&connection), before);
    reader.execute_batch("COMMIT").unwrap();
}

/// A bucket for each hour, and `per_list` rows in each of its three lists, under names of about
/// `long` bytes.
fn lists_of(connection: &Connection, hours: &[i64], per_list: usize, long: usize) {
    connection.execute_batch("BEGIN").unwrap();
    for &hour in hours {
        connection
            .execute(
                "INSERT INTO stats_hourly (hour, queries, blocked, cached, failed, p50_us, p95_us,
                                           p99_us)
                 VALUES (?1, 1, 1, 0, 0, 0, 0, 0)",
                [hour],
            )
            .unwrap();
        for at in 0..per_list {
            let name = format!("{at}.{}.example.", "x".repeat(long));
            connection
                .execute(
                    "INSERT INTO stats_domains (hour, name, queries, blocked) VALUES (?1, ?2, 1, 0)",
                    params![hour, name],
                )
                .unwrap();
            connection
                .execute(
                    "INSERT INTO stats_clients (hour, client, queries, blocked) VALUES (?1, ?2, 1, 0)",
                    params![hour, name],
                )
                .unwrap();
            connection
                .execute(
                    "INSERT INTO stats_blocked (hour, name, blocked) VALUES (?1, ?2, 1)",
                    params![hour, name],
                )
                .unwrap();
        }
    }
    connection.execute_batch("COMMIT").unwrap();
}

/// The bytes of the pages of the three lists and their indexes, read by the test itself.
fn measured(connection: &Connection) -> u64 {
    connection
        .query_row(
            "SELECT COALESCE(SUM(pgsize), 0) FROM dbstat WHERE name IN
                 (SELECT name FROM sqlite_schema
                   WHERE tbl_name IN ('stats_domains', 'stats_clients', 'stats_blocked'))",
            [],
            |row| row.get::<_, i64>(0),
        )
        .map(|bytes| u64::try_from(bytes).unwrap())
        .unwrap()
}

/// The three lists, named by the test.
const LISTS_OF_TEST: [&str; 3] = ["stats_domains", "stats_clients", "stats_blocked"];

/// At the share the lists stay, and one byte past it the lists of the oldest hour go and the others
/// stay: an excess of one byte cuts the least the step cuts, one hour. Breaks: `<` for `<=`, and
/// the lists at their share lose an hour; cut from the newest hour, and the third hour goes.
#[test]
fn the_lists_at_their_share_stay_and_one_byte_past_it_lose_their_oldest_hour() {
    let (_dir, connection, path) = log();
    let hours = [hour_back(3), hour_back(2), hour_back(1)];
    lists_of(&connection, &hours, 50, 40);
    let bytes = measured(&connection);
    let at = |max_bytes| Retention {
        max_bytes,
        ..days(30)
    };

    assert_eq!(
        hold_lists(&connection, at(4 * bytes), &path).unwrap(),
        Lists::Within
    );
    assert_eq!(hours_in(&connection, "stats_blocked"), hours);

    assert_eq!(
        hold_lists(&connection, at(4 * bytes - 4), &path).unwrap(),
        Lists::Cut
    );
    for table in LISTS_OF_TEST {
        assert_eq!(hours_in(&connection, table), hours[1..], "{table}");
    }
    assert_eq!(
        hours_in(&connection, "stats_hourly"),
        hours,
        "a bucket went with its lists"
    );
}

/// The cut of the lists is one transaction: a failure at its last table leaves every list of every
/// hour as it was, and the cut after it removes them. The failure is a trigger on the file, so the
/// real statements run up to it (the crash test of the step). Break: each `DELETE` on its own, with
/// no `BEGIN`, and the names and the clients of the hours are gone after the failure.
#[test]
fn a_cut_of_the_lists_that_fails_changes_no_list() {
    let (_dir, connection, path) = log();
    let hours = [hour_back(3), hour_back(2), hour_back(1)];
    lists_of(&connection, &hours, 10, 20);
    connection
        .execute_batch(
            "CREATE TRIGGER fail BEFORE DELETE ON stats_blocked
             BEGIN SELECT RAISE(ABORT, 'injected'); END;",
        )
        .unwrap();
    let tight = Retention {
        max_bytes: 4,
        ..days(30)
    };

    hold_lists(&connection, tight, &path).unwrap_err();
    for table in LISTS_OF_TEST {
        assert_eq!(hours_in(&connection, table), hours, "{table}");
    }

    connection.execute_batch("DROP TRIGGER fail").unwrap();
    assert_eq!(hold_lists(&connection, tight, &path).unwrap(), Lists::Cut);
    for table in LISTS_OF_TEST {
        assert_eq!(hours_in(&connection, table), [] as [i64; 0], "{table}");
    }
    assert_eq!(hours_in(&connection, "stats_hourly"), hours);
}

/// A cut of the lists folds its log in without waiting for a reader that pins it. The cut returns
/// at once, and the busy wait is what it was. Break: the checkpoint that waits after the cut, and
/// it takes the five seconds.
#[test]
fn a_cut_of_the_lists_does_not_wait_for_a_reader() {
    let (_dir, connection, path) = log();
    let hours = [hour_back(3), hour_back(2), hour_back(1)];
    lists_of(&connection, &hours, 10, 20);
    checkpoint(&connection);
    let reader = open(&path, Durability::Relaxed, MIGRATIONS).unwrap();
    reader.execute_batch("BEGIN").unwrap();
    let _: i64 = reader
        .query_row("SELECT COUNT(*) FROM stats_blocked", [], |row| row.get(0))
        .unwrap();
    let wait = |connection: &Connection| -> i64 {
        connection
            .query_row("PRAGMA busy_timeout", [], |row| row.get(0))
            .unwrap()
    };
    let before = wait(&connection);
    let tight = Retention {
        max_bytes: 4,
        ..days(30)
    };

    let began = std::time::Instant::now();
    assert_eq!(hold_lists(&connection, tight, &path).unwrap(), Lists::Cut);
    let took = began.elapsed();
    assert!(
        took < Duration::from_millis(900),
        "the cut waited {took:?} for the reader"
    );
    assert_eq!(wait(&connection), before);
    reader.execute_batch("COMMIT").unwrap();
}
