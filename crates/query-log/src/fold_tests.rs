//! The two halves of the fold of an hour, so a busy hour does not stop the writer: `read_hour`
//! reads, and writes nothing, inside one read transaction with the `pending` of its pass;
//! `write_folds` writes what was read, and reads no row of the log.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::live_tests::{HOUR, asked, log};
use super::*;
use crate::QueryFacts;
use crate::fold::{Counted, HourFold, Marks, Names, read_hour, write_folds};
use crate::kept::HourKept;
use crate::testing as t;

/// Four questions of one hour, from 192.0.2.1 to .4, which `asked` gives 100 to 400 µs.
fn four_questions() -> Vec<QueryRow> {
    vec![
        t::row(asked(HOUR + 1, 1, 1, 0, Source::Forwarded)),
        t::row(asked(HOUR + 2, 2, 1, 0, Source::Cache)),
        t::row(asked(HOUR + 3, 3, 28, 0, Source::Blocked)),
        t::row(asked(HOUR + 4, 4, 1, 0, Source::Blocked)),
    ]
}

/// A read of an hour writes nothing, and holds the counts of its rows: 4 questions, 2 blocked, 1
/// from the cache, and the nearest-rank percentiles of 100, 200, 300 and 400 µs (p50 the second,
/// p95 and p99 the fourth). A switch that is off reads no list. Break: write the tallies in
/// `read_hour`, and the changes of the connection move.
#[test]
fn a_read_of_an_hour_writes_nothing() {
    let log = log();
    log.write(&four_questions());
    let before = log.writer.total_changes();

    let HourFold::Counted(counted) = read_hour(
        &log.writer,
        HOUR,
        Privacy {
            store_names: true,
            store_clients: false,
        },
    )
    .unwrap() else {
        panic!("an hour of questions read as empty");
    };
    assert_eq!(log.writer.total_changes(), before, "the read wrote");
    let bucket = counted.bucket;
    assert_eq!((bucket.queries, bucket.blocked, bucket.cached), (4, 2, 1));
    assert_eq!(
        (bucket.p50_us, bucket.p95_us, bucket.p99_us),
        (200, 400, 400)
    );
    let names = counted.names.expect("the names were not read");
    assert_eq!(names.domains.len(), 4);
    let mut blocked: Vec<String> = names.blocked.into_iter().map(|ranked| ranked.key).collect();
    blocked.sort();
    assert_eq!(blocked, ["host3.example.", "host4.example."]);
    assert_eq!(counted.clients, None, "a list read with its switch off");
    let buckets: i64 = log
        .writer
        .query_row("SELECT COUNT(*) FROM stats_hourly", [], |row| row.get(0))
        .unwrap();
    assert_eq!(buckets, 0);
}

/// An hour of updates alone reads as empty.
#[test]
fn a_read_of_an_hour_of_updates_alone_is_empty() {
    let log = log();
    log.write(&[t::row(QueryFacts {
        kind: Kind::Update,
        ..asked(HOUR + 1, 1, 6, 0, Source::Local)
    })]);
    assert_eq!(
        read_hour(
            &log.writer,
            HOUR,
            Privacy {
                store_names: true,
                store_clients: true,
            },
        )
        .unwrap(),
        HourFold::Empty { hour: HOUR }
    );
}

fn ranked(key: &str, queries: u64, blocked: u64) -> Ranked {
    Ranked {
        key: key.to_owned(),
        queries,
        blocked,
    }
}

/// The rows of a list table of `hour`, as (key, queries) by key.
fn list_of(connection: &Connection, table: &str, column: &str, hour: i64) -> Vec<(String, i64)> {
    let count = if table == "stats_blocked" {
        "blocked"
    } else {
        "queries"
    };
    connection
        .prepare(&format!(
            "SELECT {column}, {count} FROM {table} WHERE hour = ?1 ORDER BY {column}"
        ))
        .unwrap()
        .query_map([hour], |row| Ok((row.get(0)?, row.get(1)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect()
}

/// A write puts down what was read, as it was read, and reads no row of the log: there is none
/// here. A list read with its switch off is left as it is, and so are the devices of a bucket
/// written with `store_clients` off. An empty hour then drops the bucket and every list. Breaks:
/// write an empty list where none was read, and the clients of the first write go; drop the rule
/// of `devices`, and they become 99.
#[test]
fn a_write_of_a_fold_puts_down_what_was_read() {
    let log = log();
    let connection = &log.writer;
    let counted = |devices: i64, clients: bool, names: bool| Counted {
        hour: HOUR,
        bucket: Bucket {
            queries: 3,
            blocked: 1,
            cached: 0,
            failed: 0,
            p50_us: 10,
            p95_us: 20,
            p99_us: 30,
            devices: Some(devices),
            breakdown: Breakdown::default(),
            bands: None,
            kept: HourKept::Kept(Kept::All),
        },
        names: names.then(|| Names {
            domains: vec![ranked("a.example.", 2, 1), ranked(OTHER, 1, 0)],
            blocked: vec![BlockedRanked {
                key: "a.example.".to_owned(),
                blocked: 1,
            }],
        }),
        clients: clients.then(|| vec![ranked("192.0.2.9", 3, 1)]),
        types: vec![Tallied { key: 1, queries: 3 }],
        codes: vec![Tallied { key: 0, queries: 3 }],
    };
    let write = |fold: HourFold, newest: i64| {
        connection.execute_batch("BEGIN").unwrap();
        write_folds(
            connection,
            &[fold],
            Marks {
                rows: newest,
                counted: 0,
            },
        )
        .unwrap();
        connection.execute_batch("COMMIT").unwrap();
    };

    write(HourFold::Counted(Box::new(counted(7, true, true))), 5);
    // Read again with `store_clients` off and a count of devices that it must not write.
    write(HourFold::Counted(Box::new(counted(99, false, true))), 9);

    let bucket: (i64, i64, i64, i64, i64, Option<i64>) = connection
        .query_row(
            "SELECT queries, blocked, p50_us, p95_us, p99_us, devices FROM stats_hourly
              WHERE hour = ?1",
            [HOUR],
            |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                    row.get(5)?,
                ))
            },
        )
        .unwrap();
    assert_eq!(bucket, (3, 1, 10, 20, 30, Some(7)));
    assert_eq!(
        list_of(connection, "stats_domains", "name", HOUR),
        [("a.example.".to_owned(), 2), (OTHER.to_owned(), 1)]
    );
    assert_eq!(
        list_of(connection, "stats_clients", "client", HOUR),
        [("192.0.2.9".to_owned(), 3)],
        "a list read with its switch off was written"
    );
    assert_eq!(
        list_of(connection, "stats_blocked", "name", HOUR),
        [("a.example.".to_owned(), 1)]
    );
    let tallies: (i64, i64) = connection
        .query_row(
            "SELECT (SELECT queries FROM stats_qtypes WHERE hour = ?1 AND qtype = 1),
                    (SELECT queries FROM stats_rcodes WHERE hour = ?1 AND rcode = 0)",
            [HOUR],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap();
    assert_eq!(tallies, (3, 3));
    let watermark: i64 = connection
        .query_row(
            "SELECT folded_rowid FROM stats_watermark WHERE id = 1",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(watermark, 9);

    write(HourFold::Empty { hour: HOUR }, 12);
    for (table, column) in [
        ("stats_hourly", "hour"),
        ("stats_domains", "name"),
        ("stats_clients", "client"),
        ("stats_blocked", "name"),
        ("stats_qtypes", "qtype"),
        ("stats_rcodes", "rcode"),
    ] {
        let rows: i64 = connection
            .query_row(
                &format!("SELECT COUNT({column}) FROM {table} WHERE hour = ?1"),
                [HOUR],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(rows, 0, "{table}");
    }
}
