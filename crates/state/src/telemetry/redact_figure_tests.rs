//! The figure of a redaction: what it can write, by part (`telemetry/room/redaction.rs`, ADR-333).
//! The figure reads the file and writes nothing, so these tests change the rows by SQL.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::live_tests::{HOUR, Log, asked, log};
use super::room::redaction::shape;
use super::room::redaction::tests::quick_figure;
use super::*;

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
        .map(|row| QueryRow {
            name: Some(format!("host{row}.example.")),
            path: (row % 3 == 0).then(|| long_path(row)),
            ..asked(
                hour + i64::try_from(row).unwrap(),
                u8::try_from(row % 200).unwrap(),
                1,
                0,
                Source::Forwarded,
            )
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
    let figure = quick_figure(&log.writer, Column::Name, false, &log.privacy);
    assert_eq!(figure.wal, 2 * live * frame);
    assert_eq!(figure.purge, 0);
    assert_eq!(figure.kept, 0);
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
    let purged = quick_figure(&log.writer, Column::Name, true, &log.privacy);
    assert_eq!(purged.purge, live * frame);
    // With the count known, the lists leave the quick bound of the table and the index.
    log.writer
        .execute(
            "UPDATE stats_lists_pages SET pages = ?1, known = 1",
            params![live / 2],
        )
        .unwrap();
    let known = quick_figure(&log.writer, Column::Name, true, &log.privacy);
    assert_eq!(known.wal, 2 * (live - live / 2) * frame);
    assert_eq!(known.purge, (live / 2) * frame);
}

/// The shape of the file is a few seeks, whatever the rows: the SQLite steps of its statement do
/// not grow with the table. Break: one statement with the four aggregates, and the steps grow with
/// every row (review RC-001).
#[test]
fn the_shape_of_the_file_is_seeks() {
    let steps = |rows: usize| -> u64 {
        let log = log();
        log.write(
            &(0..rows)
                .map(|row| {
                    asked(
                        HOUR + i64::try_from(row).unwrap(),
                        1,
                        1,
                        0,
                        Source::Forwarded,
                    )
                })
                .collect::<Vec<_>>(),
        );
        let counted = Arc::new(AtomicU64::new(0));
        let seen = Arc::clone(&counted);
        log.writer.progress_handler(
            1,
            Some(move || {
                seen.fetch_add(1, Ordering::SeqCst);
                false
            }),
        );
        shape(&log.writer).unwrap();
        log.writer.progress_handler(1, None::<fn() -> bool>);
        counted.load(Ordering::SeqCst)
    };
    let (few, many) = (steps(100), steps(20_000));
    assert!(
        many <= few + 50,
        "{few} steps for 100 rows, {many} for 20,000"
    );
}
