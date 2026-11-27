//! A pass of the prune (`prune.rs`): it waits for the bounds of a generation, it keeps the bounds
//! that it read for the whole pass, and it says when nothing is left to remove.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;

use rusqlite::params;

use super::prune::{Known, Pruned, Pruning, in_a_pass, pass};
use super::recount::Recount;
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

/// A pass that knows nothing of the lists, and what it left.
fn pruned(connection: &Connection, limits: &Limits, path: &Path) -> Option<Pruned> {
    pass(
        connection,
        limits.for_a_pass(),
        path,
        Known::Unmeasured,
        true,
        &mut Recount::new(),
        None,
        false,
        &mut super::prune::Upkeep {
            deadline: &super::upkeep::Deadline::none(path),
            catch_up: None,
            ease_to: None,
            give_backs: &mut super::prune::GiveBacks::default(),
        },
    )
    .map(|passed| passed.pruned)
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
        ..Retention::default()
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

/// The same reader, with a store one page over its size by its data. It has no old buckets, because
/// their prune frees more than a page and brings the store under on its own. The rows give way by
/// size, a thousand at a time, and the fold of the log after each thousand does not wait for the
/// reader. The log that the reader pins does not count, so one chunk brings the store
/// under its size, and the pass returns at once with the busy wait as it was. Breaks: the
/// checkpoint that waits back in the loop of the rows, and the chunk costs five seconds; count the
/// log, and the rows that it pins give way past the one chunk.
#[test]
fn a_pinned_log_takes_no_row_and_the_pass_does_not_wait() {
    let (_dir, connection, path) = log();
    rows_at(&connection, now_millis(), 3_000);
    checkpoint(&connection);
    let data = data_bytes(&connection);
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
        max_bytes: data - 4096,
        ..days(30)
    });

    let began = std::time::Instant::now();
    assert_eq!(pruned(&connection, &limits, &path), Some(Pruned::Under));
    let took = began.elapsed();
    assert_eq!(rows(&connection), 2_000, "not one chunk of rows gave way");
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
        hold_lists(&connection, at(4 * bytes), &path, &mut Recount::new()).unwrap(),
        Lists::Within
    );
    assert_eq!(hours_in(&connection, "stats_blocked"), hours);

    assert_eq!(
        hold_lists(&connection, at(4 * bytes - 4), &path, &mut Recount::new()).unwrap(),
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

    hold_lists(&connection, tight, &path, &mut Recount::new()).unwrap_err();
    for table in LISTS_OF_TEST {
        assert_eq!(hours_in(&connection, table), hours, "{table}");
    }

    connection.execute_batch("DROP TRIGGER fail").unwrap();
    assert_eq!(
        hold_lists(&connection, tight, &path, &mut Recount::new()).unwrap(),
        Lists::Cut
    );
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
    assert_eq!(
        hold_lists(&connection, tight, &path, &mut Recount::new()).unwrap(),
        Lists::Cut
    );
    let took = began.elapsed();
    assert!(
        took < Duration::from_millis(900),
        "the cut waited {took:?} for the reader"
    );
    assert_eq!(wait(&connection), before);
    reader.execute_batch("COMMIT").unwrap();
}

/// `many` questions an hour old, each with a name of about `long` bytes.
fn named_rows(connection: &Connection, many: usize, long: usize) {
    let at = now_millis() - HOUR_MS;
    connection.execute_batch("BEGIN").unwrap();
    {
        let mut statement = connection
            .prepare(
                "INSERT INTO queries (at, qtype, rcode, answers, elapsed_us, source, name, kind)
                 VALUES (?1, 1, 0, 0, 0, 'forwarded', ?2, 'query')",
            )
            .unwrap();
        for one in 0..many {
            statement
                .execute(params![at, format!("{one}.{}.example.", "y".repeat(long))])
                .unwrap();
        }
    }
    connection.execute_batch("COMMIT").unwrap();
}

/// At 64 MiB and 30 days, lists of about 40 MiB beside rows of about 40 MiB: the store is over its
/// size, and the lists are over their quarter of 16 MiB. The passes cut the lists of the oldest
/// hours to their share and keep every row, every bucket and the lists of the newest hour, and
/// then the writer leaves the loop of the prune. Breaks: let the rows give way by size while the
/// lists are still over, and rows are lost; leave out the step of the lists, and they stay at
/// 40 MiB and every row goes.
#[test]
fn the_lists_give_way_to_their_share_before_the_rows() {
    let (_dir, connection, path) = log();
    let hours: Vec<i64> = (0..160).rev().map(hour_back).collect();
    lists_of(&connection, &hours, 170, 200);
    // No index holds the name, so the rows of about 40 MiB are 120,000 of them.
    named_rows(&connection, 120_000, 200);
    // The write-ahead log of the inserts out of the measure, so the case is the data alone.
    checkpoint(&connection);
    let before = rows(&connection);
    let lists = measured(&connection);
    assert!(
        lists > 30 * MIB,
        "the lists take {lists} bytes, short of the case"
    );
    let limits = Limits::new(Retention::default());
    let retention = Retention {
        max_bytes: 64 * MIB,
        ..days(30)
    };
    limits.set(retention);
    let room = live_bytes(&connection, &path);
    assert!(
        room > 64 * MIB,
        "the store takes {room} bytes, short of the case"
    );

    // The pass of the minute, then each pass that it makes due at once, as the writer runs them.
    let mut pruning = Pruning::new();
    let mut turns = 0;
    loop {
        pruning.run(&connection, &limits, &path);
        turns += 1;
        assert!(turns < 50, "the writer never left the loop of the prune");
        if !pruning.due() {
            break;
        }
    }

    let lists = measured(&connection);
    assert!(
        lists <= 16 * MIB,
        "the lists take {lists} bytes after the passes"
    );
    assert!(
        lists > 8 * MIB,
        "the passes cut far past the share: {lists} bytes left"
    );
    assert_eq!(rows(&connection), before, "a row gave way to the lists");
    assert_eq!(hours_in(&connection, "stats_hourly"), hours);
    for table in LISTS_OF_TEST {
        let kept = hours_in(&connection, table);
        assert_eq!(kept.last(), hours.last(), "{table} lost its newest hour");
        assert!(!kept.contains(&hours[0]), "{table} kept its oldest hour");
    }
}

/// The writer's passes, from the pass of the minute through each that it makes due at once.
fn passes_until_settled(
    pruning: &mut Pruning,
    connection: &Connection,
    limits: &Limits,
    path: &Path,
) {
    let mut turns = 0;
    loop {
        pruning.run(connection, limits, path);
        turns += 1;
        assert!(turns < 100, "the writer never left the loop of the prune");
        if !pruning.due() {
            break;
        }
    }
}

/// Lists of 200-byte names in 30 hours, and rows an hour old until the data takes at least
/// `tenths` tenths of the bytes of the lists. Answers the bytes of the lists and of the data, after a
/// checkpoint, so the write-ahead log of the inserts is out of the case.
fn lists_and_rows(connection: &Connection, path: &Path, tenths: u64) -> (u64, u64) {
    let hours: Vec<i64> = (1..=30).rev().map(hour_back).collect();
    lists_of(connection, &hours, 100, 200);
    checkpoint(connection);
    let lists = measured(connection);
    while live_bytes(connection, path) * 10 < tenths * lists {
        named_rows(connection, 500, 200);
        checkpoint(connection);
    }
    (lists, live_bytes(connection, path))
}

/// Bounds of `max_bytes`, with every row kept by age.
fn room(max_bytes: u64) -> Retention {
    Retention {
        max_bytes,
        ..days(30)
    }
}

/// A reload of a smaller size, with no fold after it, measures the lists again. A pass at a
/// share just over the lists finds them within it, with the data past the size less the share,
/// so the measure runs. Then a size a little under the data, whose share is under the lists: the
/// lists come down to the new share, and no row goes, because that is room enough. Break: keep
/// the lists known within whatever the share, and the rows give way to them.
#[test]
fn a_reload_of_a_smaller_size_measures_the_lists_again() {
    let (_dir, connection, path) = log();
    let (lists, data) = lists_and_rows(&connection, &path, 33);
    let data_tenths = data * 10 / lists;
    assert!(
        (33..=36).contains(&data_tenths),
        "the data is {data_tenths} tenths of the lists"
    );
    let before = rows(&connection);
    let limits = Limits::new(Retention::default());
    let mut pruning = Pruning::new();
    limits.set(room(4 * (lists + lists / 16)));
    passes_until_settled(&mut pruning, &connection, &limits, &path);
    assert_eq!(
        measured(&connection),
        lists,
        "the lists within their share were cut"
    );

    let smaller = room(data - lists / 8);
    limits.set(smaller);
    passes_until_settled(&mut pruning, &connection, &limits, &path);
    let left = measured(&connection);
    assert!(
        left <= smaller.share(),
        "the lists take {left} of a share of {}",
        smaller.share()
    );
    assert_eq!(rows(&connection), before, "a row gave way to the lists");
}

/// The same reload in the middle of a pass: the pass ends with the share it read, and the next
/// pass, with the new share, measures again. Break: record the share of the limits at the end of
/// the pass rather than the share that it read, and the next pass skips the measure.
#[test]
fn a_reload_in_the_middle_of_a_pass_measures_the_lists_at_the_next() {
    let (_dir, connection, path) = log();
    let (lists, data) = lists_and_rows(&connection, &path, 33);
    let before = rows(&connection);
    let limits = Arc::new(Limits::new(Retention::default()));
    let mut pruning = Pruning::new();
    limits.set(room(4 * (lists + lists / 16)));
    let smaller = room(data - lists / 8);
    let changing = Arc::clone(&limits);
    in_a_pass::set(move || changing.set(smaller));
    pruning.run(&connection, &limits, &path);
    in_a_pass::clear();
    assert_eq!(
        measured(&connection),
        lists,
        "the pass took the share given in the middle of it"
    );

    passes_until_settled(&mut pruning, &connection, &limits, &path);
    let left = measured(&connection);
    assert!(
        left <= smaller.share(),
        "the lists take {left} of a share of {}",
        smaller.share()
    );
    assert_eq!(rows(&connection), before, "a row gave way to the lists");
}

/// The oldest hours hold short names and the newest long ones, so the cut that the count of
/// rows sizes frees far less than the excess. The rows wait for a measure within the share, and
/// none of them goes, while the lists come down to their share. Break: let the rows give way by
/// size after a cut, and rows go while the lists are still over.
#[test]
fn rows_wait_for_a_measure_within_the_share_after_a_cut() {
    let (_dir, connection, path) = log();
    let old: Vec<i64> = (21..=40).rev().map(hour_back).collect();
    let new: Vec<i64> = (1..=20).rev().map(hour_back).collect();
    lists_of(&connection, &old, 100, 5);
    lists_of(&connection, &new, 100, 400);
    checkpoint(&connection);
    let lists = measured(&connection);
    while live_bytes(&connection, &path) < lists * 5 / 2 {
        named_rows(&connection, 1_000, 200);
        checkpoint(&connection);
    }
    let data = live_bytes(&connection, &path);
    let before = rows(&connection);
    // The share is a third of the rest of the data and an eighth of the lists more, so the rest
    // and the share fit, and the data with every list does not.
    let rest = data - lists;
    let bounds = room(rest * 4 / 3 + lists / 8);
    assert!(data > bounds.max_bytes && bounds.share() < lists);
    let limits = Limits::new(Retention::default());
    limits.set(bounds);

    let mut pruning = Pruning::new();
    passes_until_settled(&mut pruning, &connection, &limits, &path);
    let left = measured(&connection);
    assert!(
        left <= bounds.share(),
        "the lists take {left} of a share of {}",
        bounds.share()
    );
    assert_eq!(rows(&connection), before, "a row gave way to the lists");
}

/// A cut that fails leaves the lists to be measured, and the next pass after its minute, with no
/// fold between, measures and cuts them. The failed pass does not run again at once. Break: take
/// a failed measure for a measure within the share, and the next pass cuts nothing.
#[test]
fn a_cut_that_failed_is_tried_again_at_the_next_pass() {
    let (_dir, connection, path) = log();
    let hours: Vec<i64> = (1..=10).rev().map(hour_back).collect();
    lists_of(&connection, &hours, 100, 200);
    named_rows(&connection, 2_000, 200);
    checkpoint(&connection);
    let lists = measured(&connection);
    let data = live_bytes(&connection, &path);
    // Room for every row, and a share under the lists.
    let bounds = room(data + data / 10);
    assert!(bounds.share() < lists);
    connection
        .execute_batch(
            "CREATE TRIGGER fail BEFORE DELETE ON stats_blocked
             BEGIN SELECT RAISE(ABORT, 'injected'); END;",
        )
        .unwrap();
    let limits = Limits::new(Retention::default());
    limits.set(bounds);

    let mut pruning = Pruning::new();
    pruning.run(&connection, &limits, &path);
    assert_eq!(measured(&connection), lists);
    assert!(
        !pruning.due(),
        "a failed cut runs again on every turn of the writer"
    );

    connection.execute_batch("DROP TRIGGER fail").unwrap();
    pruning.end_the_wait_of_the_lists();
    pruning.run(&connection, &limits, &path);
    let left = measured(&connection);
    assert!(left < lists, "the pass after the failure cut nothing");
}

/// A store with nothing left to remove stays spent while its lists are cut: the cut is not room
/// for the rows, so the log does not say that the room came back and then that it went again.
/// Break: clear `spent` on a cut of the lists.
#[test]
fn a_cut_of_the_lists_does_not_end_a_spent_store() {
    let (_dir, connection, path) = log();
    let limits = Limits::new(Retention::default());
    limits.set(room(4));
    let mut pruning = Pruning::new();
    pruning.run(&connection, &limits, &path);
    assert!(pruning.is_spent());

    lists_of(&connection, &[hour_back(2), hour_back(1)], 10, 20);
    pruning.lists_changed();
    pruning.run(&connection, &limits, &path);
    assert!(
        hours_in(&connection, "stats_blocked").len() < 2,
        "the lists were not cut"
    );
    assert!(pruning.is_spent(), "a cut of the lists ended a spent store");
}

/// A failed cut waits its own minute, apart from the catch-up of the rows. With more than 20 000
/// recent rows over the size, the failed pass stops at its bound of rows and makes the next pass
/// due at once. That pass does not try the lists again, though the failure is gone by then. It
/// ends the catch-up, and the end of the minute of the lists makes a pass due, which cuts them.
/// The rows give way by size meanwhile, as after any failure of the lists. Breaks: try the lists
/// in every pass, and the pass at once cuts them; leave the deadline out of `due`, and no pass is
/// due when it ends.
#[test]
fn a_failed_cut_waits_its_minute_while_the_rows_catch_up() {
    let (_dir, connection, path) = log();
    let hours: Vec<i64> = (1..=30).rev().map(hour_back).collect();
    lists_of(&connection, &hours, 100, 200);
    named_rows(&connection, 30_000, 200);
    checkpoint(&connection);
    let lists = measured(&connection);
    let data = live_bytes(&connection, &path);
    // The data with 20 000 rows fewer is still over the size, and the share is under the lists.
    let bounds = room(data / 3);
    assert!(bounds.share() < lists);
    connection
        .execute_batch(
            "CREATE TRIGGER fail BEFORE DELETE ON stats_blocked
             BEGIN SELECT RAISE(ABORT, 'injected'); END;",
        )
        .unwrap();
    let limits = Limits::new(Retention::default());
    limits.set(bounds);

    let mut pruning = Pruning::new();
    pruning.run(&connection, &limits, &path);
    assert_eq!(rows(&connection), 10_000);
    assert!(
        pruning.due(),
        "the rows over the size do not catch up at once"
    );
    connection.execute_batch("DROP TRIGGER fail").unwrap();
    pruning.run(&connection, &limits, &path);
    assert_eq!(
        measured(&connection),
        lists,
        "the pass at once tried the lists again"
    );
    // The catch-up of the rows ended before the minute of the lists, and set back the minute of
    // the passes. The end of the minute of the lists still makes a pass due.
    assert!(!pruning.due(), "the catch-up of the rows did not end");
    pruning.end_the_wait_of_the_lists();
    assert!(
        pruning.due(),
        "the end of the wait of the lists made no pass due"
    );
    pruning.run(&connection, &limits, &path);
    assert!(
        measured(&connection) < lists,
        "the pass after the minute cut nothing"
    );
}

/// The counts and the lists of an hour go at `stats_max_age`, after a reload. With five years, a
/// bucket of 30 days and one of 3 days stay. A reload of 10 days takes the bucket of 30 days with
/// its lists in the next pass and keeps the other. Break: prune at the 400 days of the old
/// `BUCKET_DAYS`, and the bucket of 30 days stays.
#[test]
fn the_counts_go_at_the_age_of_a_reload() {
    let (_dir, connection, path) = log();
    let hours = [hour_back(30 * 24), hour_back(3 * 24)];
    lists_of(&connection, &hours, 2, 10);
    let limits = Limits::new(Retention::default());
    limits.set(Retention::default());
    pruned(&connection, &limits, &path);
    assert_eq!(hours_in(&connection, "stats_hourly"), hours);

    limits.set(Retention {
        stats_max_age: Duration::from_secs(10 * 24 * 60 * 60),
        ..Retention::default()
    });
    pruned(&connection, &limits, &path);
    for table in [
        "stats_hourly",
        "stats_domains",
        "stats_clients",
        "stats_blocked",
    ] {
        assert_eq!(hours_in(&connection, table), hours[1..], "{table}");
    }
}

/// A prune by age of the counts whose delete fails does not make the next pass due at once: only a
/// pass that the deadline or its cap stopped after a step leaves hours for the next pass. So a
/// lasting failure waits the interval of the prune, and does not warn every turn. Break: say that
/// hours are left whenever old counts stay, and the pass is due at once.
#[test]
fn a_failed_prune_of_the_counts_waits_its_interval() {
    let (_dir, connection, path) = log();
    let old = now_millis() - 40 * 24 * HOUR_MS;
    connection
        .execute(
            "INSERT INTO queries_counted (hour, facet, value, count) VALUES (?1, 0, 0, 1)",
            [old - old.rem_euclid(HOUR_MS)],
        )
        .unwrap();
    connection
        .execute_batch(
            "CREATE TRIGGER fail BEFORE DELETE ON queries_counted
             BEGIN SELECT RAISE(ABORT, 'injected'); END;",
        )
        .unwrap();
    let limits = Limits::new(Retention::default());
    limits.set(days(10));
    let mut pruning = Pruning::new();
    pruning.run(&connection, &limits, &path);
    assert!(
        !pruning.due(),
        "a failed prune of the counts is due at once"
    );
}
