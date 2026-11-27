//! The lists and the count tables that the fold of a redaction of `client` writes and frees
//! (`room/redaction.rs`). The tests build old lists and count tables by SQL where the
//! writer would not write them.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use rusqlite::params;

use super::gate::{Reported, Room};
use super::live_tests::{HOUR, Log, asked, log};
use super::redact_room_tests::{long_named, redact, redact_redacting, redactions, root, sizes};
use super::room::redaction::tests::{exact_figure, quick_figure};
use super::room::redaction::{Figure, needed};
use super::*;
use crate::QueryFacts;
use crate::fold::aggregate;
use crate::testing as t;
use crate::writer::redaction::redact_column;

/// The pages of the three lists and their indexes, as SQLite counts them.
fn list_pages(log: &Log) -> u64 {
    log.writer
        .query_row(
            "SELECT COUNT(*) FROM dbstat WHERE name IN (SELECT name FROM sqlite_schema
              WHERE tbl_name IN ('stats_domains', 'stats_blocked', 'stats_clients'))",
            [],
            |row| row.get::<_, i64>(0),
        )
        .unwrap()
        .unsigned_abs()
}

/// Set the count of the list pages to what SQLite counts, so the quick figure knows it.
fn know_the_lists(log: &Log) -> u64 {
    let pages = list_pages(log);
    log.writer
        .execute(
            "UPDATE stats_lists_pages SET pages = ?1, known = 1",
            params![i64::try_from(pages).unwrap()],
        )
        .unwrap();
    pages
}

/// `many` updates in `hour`, which wait for the fold.
fn updates(hour: i64, many: i64) -> Vec<QueryRow> {
    (0..many)
        .map(|row| {
            t::row(QueryFacts {
                kind: Kind::Update,
                ..asked(hour + 5000 + row, 2, 6, 0, Source::Local)
            })
        })
        .collect()
}

/// Three hours of long names, folded with both switches on, whose questions then go as a prune
/// takes them, and updates that wait in those hours. Both switches are off after it. `kept` leaves
/// one question in each hour, so its hours are not empty.
fn old_lists(kept: bool) -> Log {
    let log = log();
    for back in 0..3 {
        log.write(&long_named(HOUR - back * HOUR_MS, 1000, 1000));
    }
    log.fold();
    let spared = match kept {
        true => "AND at % 3600000 <> 0",
        false => "",
    };
    log.writer
        .execute(
            &format!("DELETE FROM queries WHERE kind = 'query' {spared}"),
            [],
        )
        .unwrap();
    for back in 0..3 {
        log.write(&updates(HOUR - back * HOUR_MS, 50));
    }
    know_the_lists(&log);
    log.privacy.set(crate::Privacy {
        store_names: false,
        store_clients: false,
    });
    room::checkpoint_now(&log.writer, &log.path);
    log
}

/// The frames that a redaction of `client` writes to the write-ahead log of `log`.
fn frames_of_a_redaction(log: &mut Log) -> u64 {
    let before = sizes(&log.path).1;
    redact_redacting(log, Column::Client, false).unwrap();
    sizes(&log.path).1.saturating_sub(before)
}

/// A witness that review found: with both switches off, the fold of hours of updates alone clears
/// their old lists, and `ON` zeroes their pages. The quick figure counts at least those pages, and
/// the frames of the redaction stay under it. Control: with a question left in each hour, the fold
/// frees no list, and its frames stay under the figure too. Break: count the freed lists by the
/// switches, and the quick fold holds two pages of counts an hour.
#[test]
fn the_quick_fold_frees_the_old_lists_with_both_switches_off() {
    let mut log = old_lists(false);
    let frame = pages::number(&log.writer, "page_size").unwrap() + 24;
    let lists = list_pages(&log);
    let quick = quick_figure(&log.writer, Column::Client, false);
    assert!(quick.fold >= lists * frame, "{lists} list pages, {quick:?}");
    let _room = Room::report(&root(&log), Reported::Free(u64::MAX)).unwrap();
    let frames = frames_of_a_redaction(&mut log);
    assert!(frames <= quick.frames(), "{frames} {quick:?}");

    let mut control = old_lists(true);
    let quick = quick_figure(&control.writer, Column::Client, false);
    let _room = Room::report(&root(&control), Reported::Free(u64::MAX)).unwrap();
    let frames = frames_of_a_redaction(&mut control);
    assert!(frames <= quick.frames(), "{frames} {quick:?}");
}

/// The same old lists, on a disk one byte short of the exact figure: the redaction refuses, folds
/// nothing, clears nothing and writes nothing down. Control: with the exact figure free, it clears.
/// Break: count the freed lists by the switches, and the quick figure fits the short disk, so the
/// redaction clears.
#[test]
fn a_fold_of_old_lists_refuses_where_the_disk_holds_less() {
    let mut log = old_lists(false);
    let (exact, _) = exact_figure(&log.writer, Column::Client, false);
    let figure = needed(&exact, true);
    let watermark = log.watermark();
    let carried = super::redact_room_tests::carrying(&log, Column::Client);
    {
        let _room = Room::report(&root(&log), Reported::Free(figure - 1)).unwrap();
        assert!(
            matches!(
                redact(&mut log, Column::Client, false),
                Err(StoreError::NoRoomToRedact { .. })
            ),
            "a redaction past the room of its fold ran"
        );
    }
    assert_eq!(log.watermark(), watermark);
    assert_eq!(
        super::redact_room_tests::carrying(&log, Column::Client),
        carried
    );
    assert_eq!(redactions(&log), 0);
    let _room = Room::report(&root(&log), Reported::Free(figure)).unwrap();
    assert_eq!(redact(&mut log, Column::Client, false).unwrap(), 150);
}

/// Fold every row that waits, pass after pass.
fn fold_all(log: &Log) {
    while aggregate(&log.writer, &log.privacy).unwrap().more {}
}

/// Many hours of buckets and tallies and no list, then one update waiting in every tenth of 200 of
/// those hours, whose questions are gone: the fold of each such hour deletes its rows in the four
/// count trees, and `ON` zeroes what it frees. The list pages are few and known. The frames of the
/// redaction stay under both figures. Break: charge no page of the count trees, and the exact
/// figure is short of them.
#[test]
fn the_count_tables_of_empty_hours_count() {
    let mut log = log();
    log.privacy.set(crate::Privacy {
        store_names: false,
        store_clients: false,
    });
    let hours = 2000;
    for hour in 0..hours {
        let at = HOUR - (hours - hour) * HOUR_MS;
        log.write(
            &(0..10u16)
                .map(|row| {
                    t::row(asked(
                        at + i64::from(row),
                        1,
                        row + 1,
                        row % 6,
                        Source::Forwarded,
                    ))
                })
                .collect::<Vec<_>>(),
        );
    }
    fold_all(&log);
    log.writer
        .execute("DELETE FROM queries WHERE kind = 'query'", [])
        .unwrap();
    for hour in (0..hours).step_by(10) {
        log.write(&updates(HOUR - (hours - hour) * HOUR_MS, 1));
    }
    know_the_lists(&log);
    room::checkpoint_now(&log.writer, &log.path);
    let quick = quick_figure(&log.writer, Column::Client, false);
    let (exact, _) = exact_figure(&log.writer, Column::Client, false);
    let _room = Room::report(&root(&log), Reported::Free(u64::MAX)).unwrap();
    let frames = frames_of_a_redaction(&mut log);
    assert!(frames <= exact.frames(), "{frames} {exact:?}");
    assert!(frames <= quick.frames(), "{frames} {quick:?}");
}

/// Lists that an older build could have left: two hours with 4,000 names of 3,000 bytes in each
/// of the lists of names, past what the fold of this build writes, written by SQL, with their count
/// known. Updates wait in those hours, so the fold clears them. On a disk that holds the quick
/// figure, which decides, the frames of the redaction stay under it. Break: bound the freed lists
/// by three full lists for each rebuild, and the frames pass it.
#[test]
fn old_long_lists_count_where_the_quick_figure_decides() {
    let mut log = log();
    for back in 0..2 {
        let hour = HOUR - back * HOUR_MS;
        log.writer
            .execute(
                "WITH RECURSIVE n(i) AS (SELECT 0 UNION ALL SELECT i + 1 FROM n WHERE i < 3999)
                 INSERT INTO stats_domains (hour, name, queries, blocked)
                 SELECT ?1, printf('%06d', i) || substr(hex(zeroblob(1500)), 1, 2994), 1, 0 FROM n",
                params![hour],
            )
            .unwrap();
        log.writer
            .execute(
                "WITH RECURSIVE n(i) AS (SELECT 0 UNION ALL SELECT i + 1 FROM n WHERE i < 3999)
                 INSERT INTO stats_blocked (hour, name, blocked)
                 SELECT ?1, printf('%06d', i) || substr(hex(zeroblob(1500)), 1, 2994), 1 FROM n",
                params![hour],
            )
            .unwrap();
        log.write(&updates(hour, 10));
    }
    know_the_lists(&log);
    room::checkpoint_now(&log.writer, &log.path);
    let quick = quick_figure(&log.writer, Column::Client, false);
    let _room = Room::report(&root(&log), Reported::Free(needed(&quick, true))).unwrap();
    let frames = frames_of_a_redaction(&mut log);
    assert!(frames <= quick.frames(), "{frames} {quick:?}");
}

/// Three hours of long names, folded with the names off, so their hours hold no list of names,
/// then both switches off, and more rows in those hours that wait. A fold with the names on writes
/// new lists of names for them. The count of the list pages is known. The exact figure with the
/// switches off.
fn lists_to_come_back() -> (Log, Figure) {
    let log = log();
    for back in 0..3 {
        log.write(&long_named(HOUR - back * HOUR_MS, 600, 1000));
    }
    log.privacy.set(crate::Privacy {
        store_names: false,
        store_clients: true,
    });
    log.fold();
    log.privacy.set(crate::Privacy {
        store_names: false,
        store_clients: false,
    });
    for back in 0..3 {
        log.write(&long_named(HOUR - back * HOUR_MS + 700_000, 10, 1000));
    }
    know_the_lists(&log);
    room::checkpoint_now(&log.writer, &log.path);
    let (exact, _) = exact_figure(&log.writer, Column::Client, false);
    (log, exact)
}

/// The switches are off at the measure, and a reload turns both on before the fold, which then
/// writes new lists of names for its hours. The frames stay under the figure that decided. Break:
/// count the lists that the fold writes and frees by the switches at the measure, and the frames
/// pass the figure.
#[test]
fn a_switch_turned_on_after_the_measure_is_counted() {
    let (mut log, exact) = lists_to_come_back();
    let privacy = Arc::clone(&log.privacy);
    crate::writer::redaction::redaction_steps::set(move |step| {
        if step == crate::writer::redaction::redaction_steps::Step::Fold {
            privacy.set(crate::Privacy::STORE_ALL);
        }
    });
    let _room = Room::report(&root(&log), Reported::Free(needed(&exact, true))).unwrap();
    let frames = frames_of_a_redaction(&mut log);
    crate::writer::redaction::redaction_steps::clear();
    assert!(frames <= exact.frames(), "{frames} {exact:?}");
}

/// The switches are off at the measure and at the first pass of the fold, and a reload turns both
/// on during it, so the second pass writes new lists of names for its 24 hours. The frames stay
/// under the figure that decided. Break: count the lists by the switches at the measure, and the
/// frames pass the figure.
#[test]
fn a_switch_turned_on_between_passes_is_counted() {
    let mut log = log();
    for hour in 0..48 {
        log.write(&long_named(HOUR - (50 - hour) * HOUR_MS, 800, 1000));
    }
    log.privacy.set(crate::Privacy {
        store_names: false,
        store_clients: true,
    });
    fold_all(&log);
    log.privacy.set(crate::Privacy {
        store_names: false,
        store_clients: false,
    });
    for hour in 0..48 {
        log.write(&long_named(HOUR - (50 - hour) * HOUR_MS + 900_000, 1, 1000));
    }
    know_the_lists(&log);
    room::checkpoint_now(&log.writer, &log.path);
    let (exact, _) = exact_figure(&log.writer, Column::Client, false);
    let privacy = Arc::clone(&log.privacy);
    super::folding_tests::between_writes::set(move || privacy.set(crate::Privacy::STORE_ALL));
    let _room = Room::report(&root(&log), Reported::Free(needed(&exact, true))).unwrap();
    let frames = frames_of_a_redaction(&mut log);
    super::folding_tests::between_writes::clear();
    assert!(log.privacy.reading().store_names, "the hook did not run");
    assert!(frames <= exact.frames(), "{frames} {exact:?}");
}

/// The switches are not known at the measure, and the first reload can land before the fold, which
/// then folds the waiting rows: on a disk one byte short of the exact figure with the fold, the
/// redaction refuses. Control: with that figure free, and the first reload at the step of the fold,
/// it clears, and its frames stay under the figure. Break: count no fold where the switches are not
/// known, and the short disk holds the figure, so the redaction clears. The
/// writer refuses such a redaction before its measure, so only a call of
/// `redact_column` that does not pass through it reaches this measure.
#[test]
fn the_switches_not_known_still_count_the_fold() {
    let (mut log, _) = lists_to_come_back();
    let unknown = Arc::new(Switches::default());
    let (exact, _) = exact_figure(&log.writer, Column::Client, false);
    let redact_unknown = |connection: &mut Connection, path: &std::path::Path| {
        redact_column(
            connection,
            path,
            Column::Client,
            false,
            "test",
            super::live_tests::NOW,
            &unknown,
        )
    };
    {
        let _room = Room::report(&root(&log), Reported::Free(needed(&exact, true) - 1)).unwrap();
        assert!(
            matches!(
                redact_unknown(&mut log.writer, &log.path),
                Err(StoreError::NoRoomToRedact { .. })
            ),
            "a redaction before the first reload ran past the room of its fold"
        );
    }
    let reloaded = Arc::clone(&unknown);
    crate::writer::redaction::redaction_steps::set(move |step| {
        if step == crate::writer::redaction::redaction_steps::Step::Fold {
            reloaded.set(crate::Privacy::STORE_ALL);
        }
    });
    let _room = Room::report(&root(&log), Reported::Free(needed(&exact, true))).unwrap();
    let before = sizes(&log.path).1;
    {
        let mut redacting = scrub::Redacting::begin(&mut log.writer).unwrap();
        redact_unknown(redacting.connection(), &log.path).unwrap();
    }
    crate::writer::redaction::redaction_steps::clear();
    let frames = sizes(&log.path).1.saturating_sub(before);
    assert!(frames <= exact.frames(), "{frames} {exact:?}");
}

/// Lists of one hour whose rows are scattered through the table of a list: 1,000 names of 300 bytes
/// of one hour, written one by one between those of ten other hours, so a delete of that hour
/// changes about every leaf of the table. An update waits in that hour alone, so the fold clears
/// its lists. The frames of the redaction stay under both figures, which charge every list page of
/// the file. Break: charge in the exact figure the lists of each waiting hour by their count and
/// their longest key, and the frames pass it.
#[test]
fn scattered_lists_of_one_hour_count_in_both_figures() {
    let mut log = log();
    let hours: Vec<i64> = (0..11).map(|back| HOUR - back * HOUR_MS).collect();
    {
        let mut insert = log
            .writer
            .prepare(
                "INSERT INTO stats_domains (hour, name, queries, blocked) VALUES (?1, ?2, 1, 0)",
            )
            .unwrap();
        for row in 0..1000 {
            for &hour in &hours {
                insert
                    .execute(params![hour, format!("{row:06}{}", "s".repeat(294))])
                    .unwrap();
            }
        }
    }
    log.write(&updates(HOUR, 1));
    know_the_lists(&log);
    log.privacy.set(crate::Privacy {
        store_names: false,
        store_clients: false,
    });
    room::checkpoint_now(&log.writer, &log.path);
    let quick = quick_figure(&log.writer, Column::Client, false);
    let (exact, _) = exact_figure(&log.writer, Column::Client, false);
    let _room = Room::report(&root(&log), Reported::Free(u64::MAX)).unwrap();
    let frames = frames_of_a_redaction(&mut log);
    assert!(frames <= exact.frames(), "{frames} {exact:?}");
    assert!(frames <= quick.frames(), "{frames} {quick:?}");
}

/// Dense count trees: 2,000 hours folded, each with 33 record types and 17 codes, and no list.
/// Then the questions go as a prune takes them, but in every tenth hour, whose types and codes are
/// deleted by SQL, and the file packed with `VACUUM`. A question waits in each of those 200 hours.
/// The fold inserts 50 rows of tallies into the packed trees 200 times, which splits their pages.
/// The frames of the redaction stay under both figures. Break: charge neither the
/// count trees nor the lists that a rebuild writes, and the frames pass the exact figure. The count
/// trees alone are covered here by the lists that each rebuild may write, whatever the switches.
#[test]
fn a_fold_into_dense_count_trees_stays_under_its_figure() {
    let mut log = log();
    log.privacy.set(crate::Privacy {
        store_names: false,
        store_clients: false,
    });
    let hours = 2000;
    let start = |hour: i64| HOUR - (hours - hour) * HOUR_MS;
    for chunk in 0..hours / 100 {
        let rows: Vec<QueryRow> = (chunk * 100..(chunk + 1) * 100)
            .flat_map(|hour| {
                (0..33u16).map(move |row| {
                    asked(
                        start(hour) + i64::from(row),
                        1,
                        row + 1,
                        row % 17,
                        Source::Forwarded,
                    )
                })
            })
            .map(t::row)
            .collect();
        log.write(&rows);
    }
    fold_all(&log);
    log.writer
        .execute(
            "DELETE FROM queries WHERE (at - ?1) / ?2 % 10 <> 0",
            params![start(0), HOUR_MS],
        )
        .unwrap();
    for table in ["stats_qtypes", "stats_rcodes"] {
        log.writer
            .execute(
                &format!("DELETE FROM {table} WHERE (hour - ?1) / ?2 % 10 = 0"),
                params![start(0), HOUR_MS],
            )
            .unwrap();
    }
    // Packed pages, so the inserts of the fold split them.
    log.writer.execute_batch("VACUUM").unwrap();
    for hour in (0..hours).step_by(10) {
        log.write(&[t::row(asked(start(hour) + 100, 1, 1, 0, Source::Forwarded))]);
    }
    know_the_lists(&log);
    room::checkpoint_now(&log.writer, &log.path);
    let quick = quick_figure(&log.writer, Column::Client, false);
    let (exact, _) = exact_figure(&log.writer, Column::Client, false);
    let _room = Room::report(&root(&log), Reported::Free(u64::MAX)).unwrap();
    let frames = frames_of_a_redaction(&mut log);
    assert!(frames <= exact.frames(), "{frames} {exact:?}");
    assert!(frames <= quick.frames(), "{frames} {quick:?}");
}
