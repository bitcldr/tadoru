//! The exact figure of a redaction, from the trees that it writes and the hours that wait
//! (`telemetry/room/redaction.rs`, ADR-333). The figure reads the file and writes nothing, so these
//! tests change the rows by SQL.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::live_tests::{HOUR, log};
use super::redact_figure_tests::{filled, header, questions};
use super::room::redaction::Found;
use super::room::redaction::tests::exact_figure;
use super::*;

/// Large lists and few rows: the exact figure counts the table and the index of the rows, not the
/// whole file, and the pages of the lists of the column only for a purge. Break: count every live
/// page as the table, and the frames of the log pass half the file.
#[test]
fn the_exact_figure_counts_the_trees_of_the_rows() {
    let log = log();
    for hour in 1..=40 {
        log.write(&questions(HOUR - hour * HOUR_MS, 120));
    }
    log.fold();
    log.writer
        .execute(
            "DELETE FROM queries WHERE at < ?1",
            params![HOUR - 2 * HOUR_MS],
        )
        .unwrap();
    let (kept, found) = exact_figure(&log.writer, Column::Name, false, &log.privacy);
    let (purged, _) = exact_figure(&log.writer, Column::Name, true, &log.privacy);
    assert_eq!(found, Found::Exact);
    assert_eq!(kept.purge, 0);
    let (page_size, count, free) = header(&log);
    let live = (count - free) * (page_size + 24);
    // The table and its index of the few rows are a part of the file, and the lists the rest.
    assert!(kept.wal < live / 2, "{kept:?} {live}");
    assert!(purged.purge > 0, "{purged:?}");
    assert_eq!(purged.wal, kept.wal);
}

/// The figure of a redaction of `client` counts the fold of the waiting rows inside its
/// transaction and the rows of `stats_kept`. Before the switches are known the redaction folds
/// nothing, and the figure has no fold. Break: leave the fold out of the figure, and its term reads
/// 0 with an hour waiting.
#[test]
fn the_figure_of_clients_counts_the_fold() {
    let log = filled(100);
    log.write(&questions(HOUR, 50));
    let (figure, found) = exact_figure(&log.writer, Column::Client, false, &log.privacy);
    assert_eq!(found, Found::Exact);
    assert!(figure.fold > 0, "{figure:?}");
    assert!(figure.kept > 0);
    let unknown = Privacy::default();
    let (silent, _) = exact_figure(&log.writer, Column::Client, false, &unknown);
    assert_eq!(silent.fold, 0);
}

/// A column that no row carries any more has no table, no index and no temporary files in the
/// figure: the `UPDATE` reads every row and writes none. Break: count the trees of a cleared column,
/// and the frames of the log are those of the table.
#[test]
fn a_cleared_column_has_no_table_in_its_figure() {
    let log = filled(300);
    log.writer
        .execute(
            "UPDATE queries SET name = NULL, block_rule = NULL, block_name = NULL, chain = NULL,
                    upstream = NULL, path = NULL",
            [],
        )
        .unwrap();
    let (figure, found) = exact_figure(&log.writer, Column::Name, false, &log.privacy);
    assert_eq!(found, Found::NothingToClear);
    assert_eq!(
        (figure.wal, figure.growth, figure.temp),
        (0, 0, 0),
        "{figure:?}"
    );
}
