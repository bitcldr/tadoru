//! The rewrite of the types and the codes of an hour in place (`write_tally`).

#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::live_tests::{HOUR, log};
use super::*;
use crate::fold::write_tally;

/// The rows of a tally of `hour`, by key.
fn tally(connection: &Connection, hour: i64) -> Vec<(i64, i64)> {
    connection
        .prepare("SELECT qtype, queries FROM stats_qtypes WHERE hour = ?1 ORDER BY qtype")
        .unwrap()
        .query_map([hour], |row| Ok((row.get(0)?, row.get(1)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect()
}

/// A rewrite in place leaves the list that it was given, and nothing else: a key that stays takes
/// its new count, a key that left goes, a new key comes, and the tally of another hour stays. Break:
/// skip the delete of the keys that left, and type 28 stays at its old count.
#[test]
fn a_tally_rewritten_in_place_is_the_new_list() {
    let log = log();
    let connection = &log.writer;
    let list = |pairs: &[(i64, u64)]| -> Vec<Tallied> {
        pairs
            .iter()
            .map(|&(key, queries)| Tallied { key, queries })
            .collect()
    };
    let other = HOUR + HOUR_MS;
    write_tally(connection, other, Tally::Types, &list(&[(28, 9)])).unwrap();
    write_tally(
        connection,
        HOUR,
        Tally::Types,
        &list(&[(1, 5), (28, 3), (REMAINDER, 2)]),
    )
    .unwrap();
    write_tally(
        connection,
        HOUR,
        Tally::Types,
        &list(&[(1, 6), (65, 1), (REMAINDER, 2)]),
    )
    .unwrap();
    assert_eq!(tally(connection, HOUR), [(REMAINDER, 2), (1, 6), (65, 1)]);
    assert_eq!(tally(connection, other), [(28, 9)]);
    // The same list again writes the same rows.
    write_tally(
        connection,
        HOUR,
        Tally::Types,
        &list(&[(1, 6), (65, 1), (REMAINDER, 2)]),
    )
    .unwrap();
    assert_eq!(tally(connection, HOUR), [(REMAINDER, 2), (1, 6), (65, 1)]);
    write_tally(connection, HOUR, Tally::Types, &[]).unwrap();
    assert!(tally(connection, HOUR).is_empty());
}
