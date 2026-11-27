//! The figure of a redaction: what it can write, by part (`room/redaction.rs`). The
//! figure reads the file and writes nothing, so these tests change the rows by SQL.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::atomic::AtomicU64;

use rusqlite::params;

use super::live_tests::{HOUR, Log, asked, log};
use super::room::redaction::shape;
use super::room::redaction::tests::{backlog_of, pages_of_a_list, quick_figure};
use super::*;
use crate::QueryFacts;
use crate::testing as t;

/// A long path, so the row of a question takes overflow pages, which the redaction frees.
pub(super) fn long_path(row: usize) -> String {
    format!(
        r#"{{"steps":[{{"server":"192.0.2.53:53","name":"{}"}}]}}"#,
        "p".repeat(3000 + row)
    )
}

/// `many` questions in `hour`, each of a name of its own, every third with a long path.
pub(super) fn questions(hour: i64, many: usize) -> Vec<QueryRow> {
    (0..many)
        .map(|row| {
            t::row(QueryFacts {
                name: Some(t::name(&format!("host{row}.example."))),
                path: (row % 3 == 0).then(|| long_path(row)),
                ..asked(
                    hour + i64::try_from(row).unwrap(),
                    u8::try_from(row % 200).unwrap(),
                    1,
                    0,
                    Source::Forwarded,
                )
            })
        })
        .collect()
}

/// A log of `many` questions in the hour before [`HOUR`], folded.
pub(super) fn filled(many: usize) -> Log {
    let log = log();
    log.write(&questions(HOUR - HOUR_MS, many));
    log.fold();
    log
}

/// The page size, the page count and the free pages of the file of `log`.
pub(super) fn header(log: &Log) -> (u64, u64, u64) {
    let number = |name: &str| pages::number(&log.writer, name).unwrap();
    (
        number("page_size"),
        number("page_count"),
        number("freelist_count"),
    )
}

/// The quick figure reads the header alone: the table and the index are at most the live pages,
/// counted twice, and once more as new pages past the free ones; the lists are not counted where
/// their count is not known and no purge drops them. Break: count the table and the index apart in
/// the quick bound, and the frames of the log are three times the live pages.
#[test]
fn the_quick_figure_is_of_the_header() {
    let log = filled(300);
    let (page_size, count, free) = header(&log);
    let live = count - free;
    let frame = page_size + 24;
    let figure = quick_figure(&log.writer, Column::Name, false);
    assert_eq!(figure.wal, 2 * live * frame);
    assert_eq!(figure.purge, 0);
    assert_eq!(figure.kept, 0);
    assert_eq!(figure.fold, 0);
    let new_maps = (live * 5).div_ceil(page_size) + 1;
    assert_eq!(
        figure.growth,
        (live + new_maps).saturating_sub(free) * page_size
    );
    let maps = (count * 5).div_ceil(page_size) + 1 + new_maps;
    assert!(figure.meta >= maps * frame, "{figure:?}");
    assert_eq!(figure.scrub, 3 * scrub::SCRUB_PAGES * frame);
    assert_eq!(figure.margin, room::ROOM_MARGIN);
    // A purge with the count of the lists not known counts every live page as a list.
    let purged = quick_figure(&log.writer, Column::Name, true);
    assert_eq!(purged.purge, live * frame);
    // With the count known, the lists leave the quick bound of the table and the index.
    log.writer
        .execute(
            "UPDATE stats_lists_pages SET pages = ?1, known = 1",
            params![live / 2],
        )
        .unwrap();
    let known = quick_figure(&log.writer, Column::Name, true);
    assert_eq!(known.wal, 2 * (live - live / 2) * frame);
    assert_eq!(known.purge, (live / 2) * frame);
}

/// The quick figure folds the hours that the waiting rows are in, not every hour of the log: one
/// waiting row is one hour, and a second in the next hour is two. Break: count every hour of the
/// log as waiting, and a log of 20 hours with one waiting row counts 20 hours.
#[test]
fn the_quick_fold_is_of_the_waiting_rows() {
    let log = log();
    for hour in 1..=20 {
        log.write(&questions(HOUR - hour * HOUR_MS, 3));
    }
    log.fold();
    let hours = || backlog_of(&log.writer).hours;
    assert_eq!(hours(), 0);
    let none = quick_figure(&log.writer, Column::Client, false);
    assert_eq!(none.fold, 0, "{none:?}");
    log.write(&questions(HOUR, 1));
    assert_eq!(hours(), 1);
    assert!(quick_figure(&log.writer, Column::Client, false).fold > 0);
    log.write(&questions(HOUR + HOUR_MS, 1));
    assert_eq!(hours(), 2);
}

/// The rows of the waiting hours are counted in each hour that a waiting row is in, each at most up
/// to its bound: two waiting hours give the larger of them, and a row far from them adds its own
/// hour and no more. Past 24 hours, every row of the log. Break: count the hours between the
/// waiting rows, and the row 30 hours on gives every row. A second: drop the bound of 24 hours, and
/// 25 waiting hours give their largest.
#[test]
fn the_rows_of_the_waiting_hours_are_probed() {
    let log = log();
    log.write(
        &(0..2000)
            .map(|row| t::row(asked(HOUR - 5 * HOUR_MS + row, 1, 1, 0, Source::Forwarded)))
            .collect::<Vec<_>>(),
    );
    log.fold();
    log.write(
        &(0..600)
            .map(|row| t::row(asked(HOUR - HOUR_MS + row, 1, 1, 0, Source::Forwarded)))
            .collect::<Vec<_>>(),
    );
    log.write(
        &(0..400)
            .map(|row| t::row(asked(HOUR + row, 1, 1, 0, Source::Forwarded)))
            .collect::<Vec<_>>(),
    );
    assert_eq!(backlog_of(&log.writer).hour_rows, 600);
    log.write(&[t::row(asked(
        HOUR + 30 * HOUR_MS,
        1,
        1,
        0,
        Source::Forwarded,
    ))]);
    assert_eq!(backlog_of(&log.writer).hour_rows, 600);
    log.write(
        &(2..=23)
            .map(|hour| t::row(asked(HOUR + hour * HOUR_MS, 1, 1, 0, Source::Forwarded)))
            .collect::<Vec<_>>(),
    );
    let probed = backlog_of(&log.writer);
    assert_eq!((probed.hours, probed.hour_rows), (25, 3023));
}

/// The shape of the file is a few seeks, whatever the rows: the SQLite steps of its statement do
/// not grow with the table. Break: one statement with the four aggregates, and the steps grow with
/// every row.
#[test]
fn the_shape_of_the_file_is_seeks() {
    let steps = |rows: usize| -> u64 {
        let mut log = log();
        log.write(
            &(0..rows)
                .map(|row| {
                    t::row(asked(
                        HOUR + i64::try_from(row).unwrap(),
                        1,
                        1,
                        0,
                        Source::Forwarded,
                    ))
                })
                .collect::<Vec<_>>(),
        );
        let counted = Arc::new(AtomicU64::new(0));
        let seen = Arc::clone(&counted);
        crate::guard::put_handler(&mut log.writer, 1, move || {
            seen.fetch_add(1, Ordering::SeqCst);
            false
        })
        .unwrap();
        shape(&log.writer).unwrap();
        log.writer
            .progress_handler(1, None::<fn() -> bool>)
            .unwrap();
        counted.load(Ordering::SeqCst)
    };
    let (few, many) = (steps(100), steps(20_000));
    assert!(
        many <= few + 50,
        "{few} steps for 100 rows, {many} for 20,000"
    );
}

/// The bound of a list holds the pages that SQLite gives it: 1,001 keys of 1,004 bytes, the longest
/// name of a row with every byte escaped, in a table and the index of its primary key as the lists
/// have, at pages of 4, 8 and 16 KiB. Break: leave the overflow pages out of the bound, and the
/// index of the long keys passes it.
#[test]
fn the_bound_of_a_list_holds_its_pages() {
    for page_size in [4096u64, 8192, 16384] {
        let connection = Connection::open_in_memory().unwrap();
        connection
            .execute_batch(&format!(
                "PRAGMA page_size = {page_size};
                 CREATE TABLE list (hour INTEGER NOT NULL, name TEXT NOT NULL,
                     queries INTEGER NOT NULL, blocked INTEGER NOT NULL,
                     PRIMARY KEY (hour, name)) STRICT;"
            ))
            .unwrap();
        let mut rng = 7u64;
        for row in 0..1001u64 {
            rng = rng
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            let name = format!("{:016x}{}", rng, "x".repeat(988));
            connection
                .execute(
                    "INSERT INTO list VALUES (?1, ?2, ?3, ?4)",
                    params![1_789_000_000_000i64, name, 2_000_000_000i64, row],
                )
                .unwrap();
        }
        let taken: i64 = connection
            .query_row(
                "SELECT COUNT(*) FROM dbstat WHERE name IN ('list', 'sqlite_autoindex_list_1')",
                [],
                |row| row.get(0),
            )
            .unwrap();
        let bound = pages_of_a_list(1001, 1004, page_size);
        assert!(
            taken.unsigned_abs() <= bound,
            "{page_size}: {taken} pages, bound {bound}"
        );
    }
}

/// A log of 1 GiB with 4,194,304 rows, a current hour of 5,000 rows that a fold waits for, on a
/// disk of 32 GiB that is half full: the quick figure of a redaction of `client` fits the 16 GiB
/// free. Break: charge the sort of the fold with every row of the log, about 17 GiB, and it does
/// not.
#[test]
fn a_redaction_of_a_large_log_fits_a_half_full_disk() {
    let figure = room::redaction::tests::quick_of(
        4096,
        262_144,
        4_194_304,
        720,
        5_000,
        5_000,
        Column::Client,
    );
    let half = 16 * 1024 * 1024 * 1024;
    assert!(room::redaction::needed(&figure, true) <= half, "{figure:?}");
}
