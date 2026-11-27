//! What the rows behind the figures were kept as: the state that the fold writes into each bucket,
//! the state of a clock hour counted from its rows, and the state of a range of hours, in the
//! hourly counts and in the two top lists.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::atomic::{AtomicU64, Ordering};

use rusqlite::{OptionalExtension, params};

use super::counted::{Counts, flush};
use super::kept::{HourKept, RangeKept};
use super::live::Live;
use super::live_tests::{HOUR, Log, NOW, asked, log, log_in, log_with};
use super::*;
use crate::QueryFacts;
use crate::fold::aggregate;
use crate::testing as t;

/// Four hours, the last of them [`HOUR`].
const H1: i64 = HOUR - 3 * HOUR_MS;
const H2: i64 = HOUR - 2 * HOUR_MS;
const H3: i64 = HOUR - HOUR_MS;
const H4: i64 = HOUR;

/// A moment when no hour of the tests is a clock hour, so every read answers the buckets.
const LATER: i64 = HOUR + 4 * HOUR_MS;

fn question(at: i64) -> QueryFacts<'static> {
    asked(at, 1, 1, 0, Source::Forwarded)
}

/// A question kept as a row of one in `n`.
fn kept(at: i64, n: u32) -> QueryRow {
    t::row(question(at)).kept_one_in(OneIn::of(n))
}

/// A transfer: always a row, with no N.
fn transfer(at: i64) -> QueryRow {
    t::row(asked(at, 2, 252, 0, Source::Local))
}

/// A dynamic update: not a question, with no N.
fn update(at: i64) -> QueryRow {
    t::row(QueryFacts {
        kind: Kind::Update,
        ..asked(at, 3, 6, 0, Source::Local)
    })
}

/// `n` questions at `at` and after, counted and not kept.
fn counts(log: &Log, at: i64, n: i64) {
    let mut map = Counts::default();
    for step in 0..n {
        map.add(
            &QueryCount::new(&question(at + step), Privacy::STORE_ALL),
            Privacy::STORE_ALL,
        );
    }
    flush(&log.writer, &map.take(), Privacy::STORE_ALL).unwrap();
}

/// The value that the bucket of `hour` stores, or `None` where it is NULL or there is no bucket.
fn stored(log: &Log, hour: i64) -> Option<i64> {
    log.writer
        .query_row(
            "SELECT one_in FROM stats_hourly WHERE hour = ?1",
            [hour],
            |row| row.get(0),
        )
        .optional()
        .unwrap()
        .flatten()
}

/// The state of the range from `from` to `to`, read at `now`, from both top lists. They agree, as
/// they share the walk of the buckets.
fn range(log: &Log, from: i64, to: i64, now: i64) -> Kept {
    let top = log
        .reader
        .top_at(Top::Domains, from, to, 10, now)
        .unwrap()
        .kept;
    let blocked = log.reader.top_blocked_at(from, to, 10, now).unwrap().kept;
    assert_eq!(top, blocked, "the two top lists read the range apart");
    top
}

/// The state of each hour of `hourly` from `from` to `to`, read at `now`.
fn hours(log: &Log, from: i64, to: i64, now: i64) -> Vec<(i64, Kept)> {
    log.reader
        .hourly_at(from, to, now)
        .unwrap()
        .iter()
        .map(|hour| (hour.hour, hour.kept))
        .collect()
}

fn one_in(n: u32) -> Kept {
    Kept::OneIn(OneIn::of(n))
}

/// Folds every hour that waits.
fn fold_all(log: &Log) {
    while aggregate(&log.writer, &log.privacy).unwrap().more {}
}

/// An hour of rows at one in 10, beside counts, reads 10 in the hourly counts and in both lists,
/// counted from its rows as a clock hour and from its bucket once folded, and the bucket stores
/// 10. Break: store 1 for every hour, and the folded read says `All`.
#[test]
fn an_hour_at_one_n_reads_that_n_live_and_folded() {
    let log = log();
    log.write(&[kept(HOUR + 1, 10), kept(HOUR + 11, 10)]);
    counts(&log, HOUR + 2, 9);
    assert_eq!(hours(&log, HOUR, HOUR, NOW), [(HOUR, one_in(10))]);
    assert_eq!(range(&log, HOUR, HOUR, NOW), one_in(10));
    log.fold();
    assert_eq!(stored(&log, HOUR), Some(10));
    assert_eq!(hours(&log, HOUR, HOUR, LATER), [(HOUR, one_in(10))]);
    assert_eq!(range(&log, HOUR, HOUR, LATER), one_in(10));
}

/// What a test reads: the state of a range, or of each hour of it, each of at most two hours.
#[derive(Debug, Clone, Copy)]
enum Ask {
    Range(i64, i64),
    Hours(i64, i64),
}

/// What a read gives.
#[derive(Debug, PartialEq, Eq)]
enum Read {
    Range(Kept),
    Hours(Vec<(i64, Kept)>),
}

/// The reads of `asked`. Before the fold (`live`), each reads at a moment in the hour of its end,
/// so its hours are the clock hours, counted from their rows. After it, each reads the buckets.
fn reads(log: &Log, asked: &[Ask], live: bool) -> Vec<Read> {
    let at = |to: i64| match live {
        true => to + HOUR_MS / 2,
        false => LATER,
    };
    asked
        .iter()
        .map(|ask| match *ask {
            Ask::Range(from, to) => Read::Range(range(log, from, to, at(to))),
            Ask::Hours(from, to) => Read::Hours(hours(log, from, to, at(to))),
        })
        .collect()
}

/// The reads of `asked` before every fold and after it: the clock hours counted from their rows
/// give what their buckets give, which is `expected`.
fn before_and_after(log: &Log, asked: &[Ask], expected: &[Read]) {
    let before = reads(log, asked, true);
    fold_all(log);
    let after = reads(log, asked, false);
    assert_eq!(
        before, after,
        "counted from the rows, then from the buckets"
    );
    assert_eq!(after, expected);
}

/// Rows at 1 and then at 10 in one hour are mixed, and so is a range of it. Rows at 10 and then at
/// 20 are mixed too. Two hours each of one N read their own N, and the range of both is mixed. Each
/// read gives the same from the rows of the clock hours as from the buckets. Break: answer the N of
/// the newest hour of the range, and the range of the two reads 10.
#[test]
fn a_change_of_n_is_mixed() {
    let log = log();
    log.write(&[kept(H1 + 1, 1), kept(H1 + 2, 1), kept(H1 + 3, 10)]);
    counts(&log, H1 + 4, 9);
    log.write(&[kept(H2 + 1, 10), kept(H2 + 2, 20)]);
    counts(&log, H2 + 3, 19);
    log.write(&[kept(H3 + 1, 1)]);
    log.write(&[kept(H4 + 1, 10)]);
    counts(&log, H4 + 2, 9);
    before_and_after(
        &log,
        &[
            Ask::Range(H1, H1),
            Ask::Range(H2, H2),
            Ask::Hours(H3, H4),
            Ask::Range(H3, H4),
            Ask::Range(H4, H4),
        ],
        &[
            Read::Range(Kept::Mixed),
            Read::Range(Kept::Mixed),
            Read::Hours(vec![(H3, Kept::All), (H4, one_in(10))]),
            Read::Range(Kept::Mixed),
            Read::Range(one_in(10)),
        ],
    );
    assert_eq!(stored(&log, H1), Some(-1));
    assert_eq!(stored(&log, H2), Some(-1));
}

/// An hour of counts alone reads `CountsAlone`, alone and as a range. Beside an hour at 10 the
/// range is 10, as no row of it weighs another N. Beside an hour at 1 the range is mixed: its
/// questions were skipped under an N above 1 that no row shows. The clock hours read the same from
/// their rows. Break: leave the hours of counts alone out of the rule of a range, and the last
/// range reads `All`. A second: store -2 for an hour of counts alone, and the first reads `All`.
#[test]
fn an_hour_of_counts_alone_joins_the_range() {
    let log = log();
    counts(&log, H1 + 1, 5);
    log.write(&[kept(H2 + 1, 10)]);
    counts(&log, H2 + 2, 9);
    log.write(&[kept(H3 + 1, 1)]);
    counts(&log, H4 + 1, 5);
    before_and_after(
        &log,
        &[
            Ask::Hours(H1, H1),
            Ask::Range(H1, H1),
            Ask::Range(H1, H2),
            Ask::Range(H3, H4),
        ],
        &[
            Read::Hours(vec![(H1, Kept::CountsAlone)]),
            Read::Range(Kept::CountsAlone),
            Read::Range(one_in(10)),
            Read::Range(Kept::Mixed),
        ],
    );
    assert_eq!(stored(&log, H1), Some(0));
}

/// Rows at 1 beside counts in one hour are mixed, from the rows and from the bucket. Break: drop
/// that arm of the rule, and the hour reads `All`.
#[test]
fn rows_at_one_beside_counts_are_mixed() {
    let log = log();
    log.write(&[kept(HOUR + 1, 1), kept(HOUR + 2, 1)]);
    counts(&log, HOUR + 3, 4);
    before_and_after(
        &log,
        &[Ask::Hours(HOUR, HOUR)],
        &[Read::Hours(vec![(HOUR, Kept::Mixed)])],
    );
    assert_eq!(stored(&log, HOUR), Some(-1));
}

/// The transfers and the updates of an hour say nothing of its N: an hour at 10 whose first rows
/// are an update and a transfer, after an hour at 1, reads 10, from the rows and from the bucket.
/// Break: take the span of every row of the hour, as its weight does, and the hour reads two N,
/// mixed.
#[test]
fn transfers_and_updates_do_not_mix_an_hour() {
    let log = log();
    log.write(&[kept(H3 + 1, 1)]);
    log.write(&[
        update(HOUR + 1),
        transfer(HOUR + 2),
        kept(HOUR + 3, 10),
        update(HOUR + 4),
        transfer(HOUR + 5),
        kept(HOUR + 6, 10),
    ]);
    counts(&log, HOUR + 7, 9);
    before_and_after(
        &log,
        &[Ask::Range(HOUR, HOUR), Ask::Hours(H3, HOUR)],
        &[
            Read::Range(one_in(10)),
            Read::Hours(vec![(H3, Kept::All), (HOUR, one_in(10))]),
        ],
    );
    assert_eq!(stored(&log, HOUR), Some(10));
}

/// A question with no type, which a message of no question gives and the row holds as type 0, is a
/// row that holds an N, as the weight of the lists reads it: an hour of counts and one such row at
/// one in 10 reads 10, not counts alone. Break: leave the rows of type 0 out of the span, and the
/// hour reads counts alone.
#[test]
fn a_question_with_no_type_holds_its_n() {
    let log = log();
    log.write(&[t::row(asked(HOUR + 1, 1, 0, 1, Source::Local)).kept_one_in(OneIn::of(10))]);
    counts(&log, HOUR + 2, 9);
    before_and_after(
        &log,
        &[Ask::Hours(HOUR, HOUR)],
        &[Read::Hours(vec![(HOUR, one_in(10))])],
    );
    assert_eq!(stored(&log, HOUR), Some(10));
}

/// The type of a question row is never NULL: the table refuses it, and a question with no type is
/// type 0. So a test of the type in SQL never meets NULL, in the span of an hour or in the weight
/// of its lists. Break: none in this crate; it holds the schema that the span relies on.
#[test]
fn the_type_of_a_row_is_never_null() {
    let log = log();
    let refused = log.writer.execute(
        "INSERT INTO queries (at, name, qtype, rcode, answers, elapsed_us, source)
         VALUES (?1, 'host.example.', NULL, 0, 1, 10, 'forwarded')",
        [HOUR],
    );
    assert!(refused.is_err(), "{refused:?}");
}

/// An hour of transfers alone, with no count, stores -2: on its own it reads `All`, and in a range
/// it adds nothing, so beside an hour at 10 the range is 10. With counts it is counts alone. The
/// clock hours read the same from their rows. Break: store 1 for it, and the range reads mixed.
#[test]
fn an_hour_of_transfers_alone_is_neutral() {
    let log = log();
    log.write(&[transfer(H1 + 1), transfer(H1 + 2)]);
    log.write(&[kept(H2 + 1, 10)]);
    counts(&log, H2 + 2, 9);
    log.write(&[transfer(H3 + 1)]);
    counts(&log, H3 + 2, 3);
    before_and_after(
        &log,
        &[
            Ask::Hours(H1, H1),
            Ask::Range(H1, H2),
            Ask::Range(H1, H1),
            Ask::Hours(H3, H3),
        ],
        &[
            Read::Hours(vec![(H1, Kept::All)]),
            Read::Range(one_in(10)),
            Read::Range(Kept::All),
            Read::Hours(vec![(H3, Kept::CountsAlone)]),
        ],
    );
    assert_eq!(stored(&log, H1), Some(-2));
    assert_eq!(stored(&log, H3), Some(0));
}

/// A clock hour of updates alone, counted from its rows, has no bucket and adds nothing: folded
/// hours at 10 beside it read 10. Break: give the empty bucket the state `All`, and the range is
/// mixed.
#[test]
fn a_live_hour_of_updates_alone_adds_nothing() {
    let log = log();
    log.write(&[kept(H3 + 1, 10)]);
    counts(&log, H3 + 2, 9);
    log.fold();
    log.write(&[update(HOUR + 1), update(HOUR + 2)]);
    assert_eq!(range(&log, H3, HOUR, NOW), one_in(10));
}

/// A clock hour that the read did not count, past the bound of the live read, answers what its
/// bucket stores. Break: leave every clock hour out of the walk of the buckets, as the counted ones
/// are, and the range reads `All`.
#[test]
fn an_uncounted_clock_hour_answers_its_bucket() {
    let log = log_with(Live::bounded(2));
    log.write(&[kept(HOUR + 1, 10)]);
    counts(&log, HOUR + 2, 9);
    log.fold();
    // Three more rows of the hour, past the bound of two: the read answers the bucket.
    log.write(&[
        kept(HOUR + 20, 10),
        kept(HOUR + 30, 10),
        kept(HOUR + 40, 10),
    ]);
    let hourly = log.reader.hourly_at(HOUR, HOUR, NOW).unwrap();
    assert!(hourly[0].behind, "{hourly:?}");
    assert_eq!(hourly[0].kept, one_in(10));
    assert_eq!(range(&log, HOUR, HOUR, NOW), one_in(10));
}

/// The bucket keeps the state after its rows and their runs are gone, as the buckets outlive both.
/// Break: read the state from `sample_runs` at the read, and the range reads `All`.
#[test]
fn the_bucket_outlives_its_rows_and_runs() {
    let log = log();
    log.write(&[kept(H1 + 1, 10)]);
    counts(&log, H1 + 2, 9);
    log.write(&[kept(H3 + 1, 1)]);
    fold_all(&log);
    log.writer
        .execute("DELETE FROM queries WHERE at < ?1", [H2])
        .unwrap();
    runs::prune(&log.writer).unwrap();
    let left: i64 = log
        .writer
        .query_row("SELECT COUNT(*) FROM sample_runs", [], |row| row.get(0))
        .unwrap();
    assert_eq!(left, 0, "the runs of the hour are gone");
    assert_eq!(range(&log, H1, H1, LATER), one_in(10));
    assert_eq!(hours(&log, H1, H1, LATER), [(H1, one_in(10))]);
}

/// Each value that a bucket can store reads back as the state that wrote it, and every other value
/// reads mixed: an N of 0 is not 1, as `OneIn::of` reads it. Break: decode with `OneIn::of`, and 0
/// reads `All`.
#[test]
fn a_stored_value_decodes_into_one_state() {
    for (value, state) in [
        (0, HourKept::Kept(Kept::CountsAlone)),
        (1, HourKept::Kept(Kept::All)),
        (7, HourKept::Kept(one_in(7))),
        (1000, HourKept::Kept(one_in(1000))),
        (1001, HourKept::Kept(Kept::Mixed)),
        (5000, HourKept::Kept(Kept::Mixed)),
        (-1, HourKept::Kept(Kept::Mixed)),
        (-2, HourKept::Neutral),
        (-3, HourKept::Kept(Kept::Mixed)),
        (i64::MIN, HourKept::Kept(Kept::Mixed)),
    ] {
        assert_eq!(HourKept::of_stored(value), state, "{value}");
    }
    for state in [
        HourKept::Neutral,
        HourKept::Kept(Kept::All),
        HourKept::Kept(one_in(2)),
        HourKept::Kept(one_in(1000)),
        HourKept::Kept(Kept::Mixed),
        HourKept::Kept(Kept::CountsAlone),
    ] {
        assert_eq!(HourKept::of_stored(state.stored()), state);
    }
}

/// An N past the bounds of the setting in `sample_runs`, which only an edited file holds, makes the
/// hour mixed. Break: read the N of the run with `OneIn::of`, and the N of 0 reads `All`.
#[test]
fn a_run_past_the_bounds_makes_its_hour_mixed() {
    for bad in [0, 5000] {
        let log = log();
        log.write(&[kept(HOUR + 1, 10)]);
        counts(&log, HOUR + 2, 9);
        log.writer
            .execute_batch("PRAGMA ignore_check_constraints = ON")
            .unwrap();
        log.writer
            .execute("UPDATE sample_runs SET one_in = ?1", [bad])
            .unwrap();
        log.fold();
        assert_eq!(stored(&log, HOUR), Some(-1), "{bad}");
    }
}

/// A stored value past the bounds, written past the check, reads mixed in a range, from both top
/// lists, as it does in an hour. Break: leave the values past the bounds out of the statement of
/// the range, and the range reads the 10 of the other hour.
#[test]
fn a_stored_value_past_the_bounds_makes_the_range_mixed() {
    for bad in [-3, 5000] {
        let log = log();
        log.write(&[kept(H1 + 1, 10)]);
        counts(&log, H1 + 2, 9);
        log.write(&[kept(H2 + 1, 10)]);
        counts(&log, H2 + 2, 9);
        fold_all(&log);
        log.writer
            .execute_batch("PRAGMA ignore_check_constraints = ON")
            .unwrap();
        log.writer
            .execute(
                "UPDATE stats_hourly SET one_in = ?1 WHERE hour = ?2",
                params![bad, H1],
            )
            .unwrap();
        assert_eq!(range(&log, H1, H2, LATER), Kept::Mixed, "{bad}");
        assert_eq!(hours(&log, H1, H1, LATER), [(H1, Kept::Mixed)], "{bad}");
    }
}

/// A fold again of an hour writes its new state over the old one. Break: leave `one_in` out of the
/// update of a bucket that is there, and the second fold leaves 1.
#[test]
fn a_fold_again_writes_the_new_state() {
    let log = log();
    log.write(&[kept(H1 + 1, 1)]);
    log.fold();
    assert_eq!(stored(&log, H1), Some(1));
    log.write(&[kept(H1 + 2, 10)]);
    counts(&log, H1 + 3, 9);
    log.fold();
    assert_eq!(stored(&log, H1), Some(-1));
    log.write(&[kept(H2 + 1, 20)]);
    counts(&log, H2 + 2, 19);
    log.fold();
    assert_eq!(stored(&log, H2), Some(20));
    assert_eq!(stored(&log, H1), Some(-1));
}

/// The limit of a change between two N above 1: the counter goes on across the change, so the
/// questions skipped under the new N before its first row, and those skipped under the old N after
/// its last row, can fall in an hour whose rows show the other N. Here the log keeps one in 5 in
/// H1, goes to 10 in H2, which holds counts alone, and keeps its first row at 10 in H3. H1 reads 5,
/// and the range of H2 and H3 reads 10, though some counts of H2 were skipped under 5. The test
/// holds the limit as the docs state it, so a change of the rule shows here.
#[test]
fn a_change_between_two_n_above_one_reads_as_the_docs_state() {
    let log = log();
    log.write(&[kept(H1 + 1, 5), kept(H1 + 6, 5)]);
    counts(&log, H1 + 2, 4);
    counts(&log, H1 + 7, 4);
    counts(&log, H2 + 1, 13);
    log.write(&[kept(H3 + 1, 10)]);
    counts(&log, H3 + 2, 9);
    fold_all(&log);
    assert_eq!(range(&log, H1, H1, LATER), one_in(5));
    assert_eq!(hours(&log, H2, H2, LATER), [(H2, Kept::CountsAlone)]);
    assert_eq!(range(&log, H2, H3, LATER), one_in(10));
    assert_eq!(range(&log, H1, H3, LATER), Kept::Mixed);
}

/// The rule of a range, case by case, on the states of its hours.
#[test]
fn the_rule_of_a_range() {
    let all = HourKept::Kept(Kept::All);
    let ten = HourKept::Kept(one_in(10));
    let twenty = HourKept::Kept(one_in(20));
    let mixed = HourKept::Kept(Kept::Mixed);
    let alone = HourKept::Kept(Kept::CountsAlone);
    let neutral = HourKept::Neutral;
    for (hours, expected) in [
        (vec![], Kept::All),
        (vec![neutral], Kept::All),
        (vec![all, all], Kept::All),
        (vec![all, neutral], Kept::All),
        (vec![ten, ten, neutral], one_in(10)),
        (vec![ten, alone], one_in(10)),
        (vec![alone, alone], Kept::CountsAlone),
        (vec![all, alone], Kept::Mixed),
        (vec![all, ten], Kept::Mixed),
        (vec![ten, twenty], Kept::Mixed),
        (vec![ten, mixed], Kept::Mixed),
        (vec![alone, mixed], Kept::Mixed),
    ] {
        let mut range = RangeKept::default();
        for hour in &hours {
            range.add(*hour);
        }
        assert_eq!(range.kept(), expected, "{hours:?}");
    }
}

/// A file at `version` with three buckets of the hours H1 to H3, folded before the mark, and with
/// H2 in `stats_sampled` where the file has that table. Then the open of the store takes it to the
/// newest version, and the log is on it.
fn migrated_from(version: usize) -> Log {
    let dir = tempfile::tempdir().unwrap();
    let connection = open(
        &dir.path().join(FILE),
        Durability::Relaxed,
        &MIGRATIONS[..version],
    )
    .unwrap();
    for hour in [H1, H2, H3] {
        connection
            .execute(
                "INSERT INTO stats_hourly
                     (hour, queries, blocked, cached, failed, p50_us, p95_us, p99_us)
                 VALUES (?1, 3, 0, 0, 0, 10, 10, 10)",
                [hour],
            )
            .unwrap();
    }
    if version >= 21 {
        connection
            .execute("INSERT INTO stats_sampled (hour) VALUES (?1)", [H2])
            .unwrap();
    }
    drop(connection);
    log_in(dir, Live::default())
}

/// A file at version 21 takes the mark with no write to its buckets: each reads NULL, which is
/// every question a row where `stats_sampled` does not hold the hour, and mixed where it does. A
/// fold of the sampled hour after the upgrade writes its real N, and a NULL bucket outside
/// `stats_sampled` beside a new bucket at 10 is a range of two N. Break: read NULL as mixed
/// whatever the hour, and H1 reads mixed.
#[test]
fn a_file_of_version_21_reads_its_old_buckets() {
    let log = migrated_from(21);
    assert_eq!(gate::version(log.path.parent().unwrap()).unwrap(), 22);
    assert_eq!(stored(&log, H1), None);
    assert_eq!(
        hours(&log, H1, H3, LATER),
        [(H1, Kept::All), (H2, Kept::Mixed), (H3, Kept::All)]
    );
    assert_eq!(range(&log, H1, H1, LATER), Kept::All);
    assert_eq!(range(&log, H1, H3, LATER), Kept::Mixed);
    assert_eq!(range(&log, H2, H2, LATER), Kept::Mixed);

    log.write(&[kept(H4 + 1, 10)]);
    counts(&log, H4 + 2, 9);
    log.fold();
    assert_eq!(range(&log, H3, H4, LATER), Kept::Mixed);

    log.write(&[kept(H2 + 1, 10)]);
    counts(&log, H2 + 2, 9);
    fold_all(&log);
    assert_eq!(stored(&log, H2), Some(10));
    assert_eq!(hours(&log, H2, H2, LATER), [(H2, one_in(10))]);
}

/// A file at version 20 runs the steps of 21 and of 22 in one open. It has no `stats_sampled`, so
/// no hour of it was sampled, and each old bucket reads every question a row.
#[test]
fn a_file_of_version_20_takes_both_steps() {
    let log = migrated_from(20);
    assert_eq!(gate::version(log.path.parent().unwrap()).unwrap(), 22);
    assert_eq!(
        hours(&log, H1, H3, LATER),
        [(H1, Kept::All), (H2, Kept::All), (H3, Kept::All)]
    );
    assert_eq!(range(&log, H1, H3, LATER), Kept::All);
    log.write(&[kept(H2 + 1, 10)]);
    counts(&log, H2 + 2, 9);
    fold_all(&log);
    assert_eq!(hours(&log, H2, H2, LATER), [(H2, one_in(10))]);
}

/// The steps of SQLite that one run of `statements` takes on `connection`.
fn steps_of(connection: &mut Connection, run: impl FnOnce(&Connection)) -> u64 {
    let counted = Arc::new(AtomicU64::new(0));
    let counting = Arc::clone(&counted);
    connection
        .progress_handler(
            1,
            Some(move || {
                counting.fetch_add(1, Ordering::Relaxed);
                false
            }),
        )
        .unwrap();
    run(connection);
    connection
        .progress_handler(0, None::<fn() -> bool>)
        .unwrap();
    counted.load(Ordering::Relaxed)
}

/// The step of version 22 costs the same on a file of 100,000 rows as on an empty one: it adds a
/// column to the buckets alone. Break: add the column to `queries`, and the full file takes far more
/// steps.
#[test]
fn the_step_of_version_22_does_not_read_the_rows() {
    let steps = |rows: i64| -> u64 {
        let dir = tempfile::tempdir().unwrap();
        let mut connection = open(
            &dir.path().join(FILE),
            Durability::Relaxed,
            &MIGRATIONS[..21],
        )
        .unwrap();
        connection.execute_batch("BEGIN").unwrap();
        for id in 1..=rows {
            connection
                .execute(
                    "INSERT INTO queries (id, at, name, qtype, rcode, answers, elapsed_us, source)
                     VALUES (?1, ?2, 'host.example.', 1, 0, 1, 10, 'forwarded')",
                    params![id, HOUR + id],
                )
                .unwrap();
        }
        connection.execute_batch("COMMIT").unwrap();
        let step = MIGRATIONS
            .iter()
            .find(|migration| migration.version == 22)
            .unwrap();
        steps_of(&mut connection, |connection| {
            connection.execute_batch(step.statements).unwrap();
        })
    };
    let (empty, full) = (steps(0), steps(100_000));
    assert_eq!(
        empty, full,
        "the step read rows: {empty} steps empty, {full} full"
    );
}

/// 744 hours of one row each at one in `n`, with no count, folded: at 1 every bucket stores 1.
fn folded_hours(n: u32) -> Log {
    let log = log();
    let rows: Vec<QueryRow> = (0..744_i64)
        .map(|at| kept(H1 - at * HOUR_MS + 1, n))
        .collect();
    log.write(&rows);
    fold_all(&log);
    log
}

/// The steps of SQLite of the totals of a range, which give its state from their walk of the
/// buckets, on 744 folded hours. The sums alone took 17 steps a bucket. With the state, stored
/// buckets take at most 70 a bucket, at one in 1 and at one in 10 alike, within 4 a bucket. Buckets
/// that a build before the mark folded, all NULL, take at most 100: each reads the join of
/// `stats_sampled`, and a join that finds no row costs more than one that finds it. The correlated
/// `EXISTS` in place of the join took 105 to 121 a bucket for them. Break: read the state of each
/// hour with a statement of its own, and the stored buckets pass 70.
#[test]
fn the_state_of_a_range_has_a_bound_of_steps_for_each_bucket() {
    const BUCKETS: u64 = 744;
    let totals_steps = |log: &mut Log| -> u64 {
        let from = H1 - 743 * HOUR_MS;
        let mut reader = Reader {
            connection: Connection::open_with_flags(
                &log.path,
                rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
            )
            .unwrap()
            .into(),
            privacy: Arc::clone(&log.privacy),
            live: Arc::clone(&log.live),
        };
        let totals = |reader: &Reader| {
            reader
                .with_live(from, H1, LATER, |seen| reader.totals(seen, from, H1))
                .unwrap()
        };
        // The schema is read at the first statement, so a first read runs before the count.
        totals(&reader);
        let counted = Arc::new(AtomicU64::new(0));
        let counting = Arc::clone(&counted);
        reader
            .connection
            .progress_handler(
                1,
                Some(move || {
                    counting.fetch_add(1, Ordering::Relaxed);
                    false
                }),
            )
            .unwrap();
        assert_eq!(totals(&reader).queries, BUCKETS);
        counted.load(Ordering::Relaxed)
    };
    let mut every = folded_hours(1);
    let mut sampled = folded_hours(10);
    let mut old = folded_hours(1);
    old.writer
        .execute_batch("UPDATE stats_hourly SET one_in = NULL")
        .unwrap();
    let (every, sampled, old) = (
        totals_steps(&mut every),
        totals_steps(&mut sampled),
        totals_steps(&mut old),
    );
    let stored = [every, sampled];
    assert!(
        stored.iter().all(|&count| count <= 70 * BUCKETS),
        "stored buckets: {stored:?} steps for {BUCKETS}"
    );
    assert!(every.abs_diff(sampled) <= 4 * BUCKETS, "{stored:?}");
    assert!(
        old <= 100 * BUCKETS,
        "NULL buckets: {old} steps for {BUCKETS}"
    );
}
