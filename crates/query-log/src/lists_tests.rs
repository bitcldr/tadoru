//! The lists of an hour that migration 16 keeps: the record types, the response codes and the
//! blocked names, as `tally_of` and `blocked_of` count them from the rows.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use rusqlite::params;
use tadoru_core::UnixMillis;

use super::*;
use crate::QueryFacts;
use crate::prune::buckets::prune_buckets_before;
use crate::reader::between_reads;
use crate::testing as t;

/// The start of an hour, in milliseconds since the Unix epoch.
const HOUR: i64 = 400 * 24 * HOUR_MS;

/// Every switch on.
const BOTH: Privacy = Privacy {
    store_names: true,
    store_clients: true,
};

/// A log at the newest version, opened on a connection of the test's own, with no writer. The
/// rows go in with SQL, so a test can write a value that no `QueryRow` holds, such as a type of
/// -1, and tens of thousands of rows at once.
fn log() -> (tempfile::TempDir, Connection) {
    let dir = tempfile::tempdir().unwrap();
    let connection = open(&dir.path().join(FILE), Durability::Relaxed, MIGRATIONS).unwrap();
    (dir, connection)
}

/// One row of `queries`: the moment, the type, the code, the source, the name and the kind.
#[derive(Clone, Copy)]
struct Row<'a> {
    at: i64,
    qtype: i64,
    rcode: i64,
    source: &'a str,
    name: Option<&'a str>,
    kind: &'a str,
}

impl Row<'_> {
    /// A question of `HOUR` that was forwarded, with no name.
    const fn asked(qtype: i64, rcode: i64) -> Self {
        Row {
            at: HOUR + 1,
            qtype,
            rcode,
            source: "forwarded",
            name: None,
            kind: "query",
        }
    }
}

fn insert(connection: &Connection, rows: &[Row<'_>]) {
    connection.execute_batch("BEGIN").unwrap();
    {
        let mut statement = connection
            .prepare(
                "INSERT INTO queries (at, qtype, rcode, answers, elapsed_us, source, name, kind)
                 VALUES (?1, ?2, ?3, 0, 0, ?4, ?5, ?6)",
            )
            .unwrap();
        for row in rows {
            statement
                .execute(params![
                    row.at, row.qtype, row.rcode, row.source, row.name, row.kind
                ])
                .unwrap();
        }
    }
    connection.execute_batch("COMMIT").unwrap();
}

/// `many` copies of a row.
fn times<'a>(row: Row<'a>, many: usize) -> impl Iterator<Item = Row<'a>> {
    (0..many).map(move |_| row)
}

fn pairs(list: &[Tallied]) -> Vec<(i64, u64)> {
    list.iter()
        .map(|tallied| (tallied.key, tallied.queries))
        .collect()
}

/// 40 valid types and three values that name no type, -1 the most frequent of the hour: an hour keeps the 32 most frequent, ties
/// by the number, and one row under -1 holds the other eight and every bad value, so the rows
/// sum to the questions. A -1 that a damaged file holds goes into that one row, so the key is
/// written once. An update counts nowhere. Breaks: `LIMIT 31`, and the list is 31 long; no
/// remainder, and the sum is short; list the bad values, and -1 comes twice; drop
/// `kind = 'query'`, and the SOA of the update is listed.
#[test]
fn an_hour_keeps_its_32_types_and_one_row_for_the_rest() {
    let (_dir, connection) = log();
    let mut rows = Vec::new();
    // Types 1 to 30 by falling counts, 40 to 11, and types 31 to 40 at 5 each: the cut falls
    // inside a tie, which the number decides.
    for qtype in 1..=40_i64 {
        let many = if qtype <= 30 { 41 - qtype } else { 5 };
        rows.extend(times(Row::asked(qtype, 0), usize::try_from(many).unwrap()));
    }
    // -1 is the most frequent value of the hour, so a list that took it would put it first.
    for (bad, many) in [(-1, 50), (-7, 2), (70_000, 4)] {
        rows.extend(times(Row::asked(bad, 0), many));
    }
    rows.push(Row {
        kind: "update",
        ..Row::asked(6, 0)
    });
    insert(&connection, &rows);

    let list = tally_of(&connection, HOUR, Tally::Types).unwrap();
    let mut want: Vec<(i64, u64)> = (1..=30_i64)
        .map(|qtype| (qtype, u64::try_from(41 - qtype).unwrap()))
        .collect();
    want.extend([(31, 5), (32, 5)]);
    // Types 33 to 40, eight times five, and the 56 bad values.
    want.push((REMAINDER, 40 + 56));
    assert_eq!(pairs(&list), want);
    let questions = u64::try_from(rows.len() - 1).unwrap();
    assert_eq!(
        list.iter().map(|tallied| tallied.queries).sum::<u64>(),
        questions
    );
}

/// 20 codes give the 16 most frequent and one row for the rest. The extended code 4095 is a
/// code; 5000 and -1 are not, and go into the rest. Three codes give three rows and no rest.
/// Breaks: `LIMIT 15`; the bound of the codes at 4094, and 4095 joins the rest; write the rest
/// where it is 0, and the hour of three codes gains a row.
#[test]
fn an_hour_keeps_its_16_codes_and_one_row_for_the_rest() {
    let (_dir, connection) = log();
    let mut rows = Vec::new();
    // 0 to 18 at 30 down to 12, and 4095 at 40, so it is first.
    for rcode in 0..=18_i64 {
        rows.extend(times(
            Row::asked(1, rcode),
            usize::try_from(30 - rcode).unwrap(),
        ));
    }
    rows.extend(times(Row::asked(1, 4_095), 40));
    rows.extend(times(Row::asked(1, 5_000), 2));
    rows.extend(times(Row::asked(1, -1), 1));
    insert(&connection, &rows);

    let list = tally_of(&connection, HOUR, Tally::Codes).unwrap();
    let mut want = vec![(4_095, 40)];
    want.extend((0..=14_i64).map(|rcode| (rcode, u64::try_from(30 - rcode).unwrap())));
    // Codes 15 to 18, 15 + 14 + 13 + 12, and the three bad values.
    want.push((REMAINDER, 54 + 3));
    assert_eq!(pairs(&list), want);
    assert_eq!(
        list.iter().map(|tallied| tallied.queries).sum::<u64>(),
        u64::try_from(rows.len()).unwrap()
    );

    let next = HOUR + HOUR_MS;
    let few: Vec<Row<'_>> = [(0, 3), (3, 2), (2, 1)]
        .into_iter()
        .flat_map(|(rcode, many)| {
            times(
                Row {
                    at: next,
                    ..Row::asked(1, rcode)
                },
                many,
            )
        })
        .collect();
    insert(&connection, &few);
    assert_eq!(
        pairs(&tally_of(&connection, next, Tally::Codes).unwrap()),
        [(0, 3), (3, 2), (2, 1)]
    );
}

/// 2000 blocked names: the list keeps the 1000 most blocked, and `other` holds the rest, a blocked
/// question with no name, and the blocks of a name that reads `other`. The rows sum to the blocked
/// questions, and a question of a listed name that was not blocked counts nowhere. Breaks:
/// `LIMIT TOP_PER_HOUR - 1`, and 999 names are listed; no remainder, and the sum is short; filter
/// `other` after the `LIMIT`, and 999 names are listed.
#[test]
fn an_hour_keeps_its_1000_most_blocked_names_and_the_rest_in_other() {
    let (_dir, connection) = log();
    let names: Vec<String> = (0..2000).map(|at| format!("n{at:04}.example.")).collect();
    let mut rows = Vec::new();
    for (at, name) in names.iter().enumerate() {
        // The first ten are blocked three times, and the rest once.
        let many = if at < 10 { 3 } else { 1 };
        let blocked = Row {
            source: "blocked",
            name: Some(name.as_str()),
            ..Row::asked(1, 0)
        };
        rows.extend(times(blocked, many));
    }
    // Asked and answered, not blocked: no count of the list.
    rows.extend(times(
        Row {
            name: Some(names[1999].as_str()),
            ..Row::asked(1, 0)
        },
        5,
    ));
    rows.push(Row {
        source: "blocked",
        ..Row::asked(1, 0)
    });
    rows.extend(times(
        Row {
            source: "blocked",
            name: Some(OTHER),
            ..Row::asked(1, 0)
        },
        2,
    ));
    insert(&connection, &rows);

    let list = blocked_of(&connection, HOUR, BOTH).unwrap();
    assert_eq!(list.len(), TOP_PER_HOUR + 1);
    assert_eq!(
        (list[0].key.as_str(), list[0].blocked),
        ("n0000.example.", 3)
    );
    assert_eq!(
        (list[999].key.as_str(), list[999].blocked),
        ("n0999.example.", 1)
    );
    let rest = &list[TOP_PER_HOUR];
    // 2020 blocked questions of names less the 1020 listed, the one with no name, and the two of
    // the name that reads `other`.
    assert_eq!((rest.key.as_str(), rest.blocked), (OTHER, 1000 + 1 + 2));
    assert_eq!(
        list.iter().map(|ranked| ranked.blocked).sum::<u64>(),
        2020 + 1 + 2
    );
    assert_eq!(list.iter().filter(|ranked| ranked.key == OTHER).count(), 1);
}

/// A name blocked 50 times in an hour of 1000 names asked 51 times each: the list of blocked
/// names ranks it first, and the list of names puts it in `other`, which is why it needs a list
/// of its own. Break: rank by every question of the name, and it is outside the list.
#[test]
fn a_name_outside_the_busiest_names_is_first_of_the_blocked() {
    let (_dir, connection) = log();
    connection
        .execute_batch(&format!(
            "WITH RECURSIVE n(i) AS (SELECT 0 UNION ALL SELECT i + 1 FROM n WHERE i < 50999)
             INSERT INTO queries (at, qtype, rcode, answers, elapsed_us, source, name)
             SELECT {HOUR} + 1, 1, 0, 0, 0, 'forwarded', printf('busy%04d.example.', i % 1000)
             FROM n;"
        ))
        .unwrap();
    insert(
        &connection,
        &times(
            Row {
                source: "blocked",
                name: Some("tracker.example."),
                ..Row::asked(1, 0)
            },
            50,
        )
        .collect::<Vec<_>>(),
    );

    let blocked = blocked_of(&connection, HOUR, BOTH).unwrap();
    assert_eq!(
        blocked,
        [BlockedRanked {
            key: String::from("tracker.example."),
            blocked: 50
        }]
    );
    let names = top_of(&connection, HOUR, Top::Domains, BOTH).unwrap();
    assert!(names.iter().all(|ranked| ranked.key != "tracker.example."));
    let other = names.iter().find(|ranked| ranked.key == OTHER).unwrap();
    assert_eq!((other.queries, other.blocked), (50, 50));
}

/// With `store_names` off the list of blocked names is empty, as the list of names is, and the
/// types and the codes do not follow the switch. Break: leave out the test of the switch.
#[test]
fn names_off_lists_no_blocked_name_and_still_counts_types_and_codes() {
    let (_dir, connection) = log();
    insert(
        &connection,
        &[Row {
            source: "blocked",
            name: Some("ads.example."),
            ..Row::asked(28, 5)
        }],
    );
    let off = Privacy {
        store_names: false,
        store_clients: true,
    };
    assert!(blocked_of(&connection, HOUR, off).unwrap().is_empty());
    assert_eq!(
        pairs(&tally_of(&connection, HOUR, Tally::Types).unwrap()),
        [(28, 1)]
    );
    assert_eq!(
        pairs(&tally_of(&connection, HOUR, Tally::Codes).unwrap()),
        [(5, 1)]
    );
}

/// A small generator, so the property below needs no new dependency: xorshift64, seeded.
struct Draw(u64);

impl Draw {
    fn below(&mut self, bound: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0 % bound
    }
}

/// Over 60 hours of random rows, each list sums to its total, holds at most one remainder row,
/// keeps its bound, has no key twice, and is ordered by count. The draws reach past each bound in
/// most hours, and hold bad types and codes, names that read `other`, and blocked questions with
/// no name. Break: take one from the remainder, and a sum fails.
#[test]
fn every_list_of_an_hour_sums_to_its_total() {
    let (_dir, connection) = log();
    let mut draw = Draw(0x9e37_79b9_7f4a_7c15);
    let names = ["a.example.", "b.example.", OTHER, "c.example."];
    for hour in (0..60).map(|step| HOUR + step * HOUR_MS) {
        let many = draw.below(400) + 1;
        let mut rows = Vec::new();
        let (mut questions, mut blocked) = (0u64, 0u64);
        for _ in 0..many {
            // Mostly 0 to 59, sometimes -1 or a number past every type.
            let qtype = match draw.below(20) {
                0 => -1,
                1 => 70_000,
                _ => i64::try_from(draw.below(60)).unwrap(),
            };
            let rcode = match draw.below(25) {
                0 => -1,
                _ => i64::try_from(draw.below(24)).unwrap(),
            };
            let is_blocked = draw.below(3) == 0;
            let name = match draw.below(6) {
                0 => None,
                at @ 1..=4 => Some(names[usize::try_from(at - 1).unwrap()]),
                _ => Some("d.example."),
            };
            let kind = if draw.below(10) == 0 {
                "update"
            } else {
                "query"
            };
            if kind == "query" {
                questions += 1;
                blocked += u64::from(is_blocked);
            }
            rows.push(Row {
                at: hour + i64::try_from(draw.below(3_600_000)).unwrap(),
                qtype,
                rcode,
                source: if is_blocked { "blocked" } else { "forwarded" },
                name,
                kind,
            });
        }
        insert(&connection, &rows);

        for (which, bound) in [
            (Tally::Types, TOP_TYPES_PER_HOUR),
            (Tally::Codes, TOP_CODES_PER_HOUR),
        ] {
            let list = tally_of(&connection, hour, which).unwrap();
            assert_eq!(
                list.iter().map(|tallied| tallied.queries).sum::<u64>(),
                questions,
                "{which:?} at {hour}"
            );
            let (rest, listed): (Vec<&Tallied>, Vec<&Tallied>) =
                list.iter().partition(|tallied| tallied.key == REMAINDER);
            assert!(
                rest.len() <= 1 && listed.len() <= bound,
                "{which:?}: {list:?}"
            );
            assert!(rest.iter().all(|tallied| tallied.queries > 0));
            let mut keys: Vec<i64> = listed.iter().map(|tallied| tallied.key).collect();
            keys.sort_unstable();
            keys.dedup();
            assert_eq!(keys.len(), listed.len(), "{list:?}");
            assert!(
                listed
                    .windows(2)
                    .all(|pair| pair[0].queries >= pair[1].queries)
            );
        }

        let list = blocked_of(&connection, hour, BOTH).unwrap();
        assert_eq!(
            list.iter().map(|ranked| ranked.blocked).sum::<u64>(),
            blocked,
            "{list:?}"
        );
        assert!(list.iter().filter(|ranked| ranked.key == OTHER).count() <= 1);
        assert!(list.iter().all(|ranked| ranked.blocked > 0));
    }
}

/// A log with its writer, that may write everything, the way a running server's first commit
/// leaves it.
fn served(state_root: &Path) -> Telemetry {
    let telemetry = TelemetryStore::open(state_root, Retention::default()).unwrap();
    telemetry
        .store
        .reload(Retention::default(), crate::Privacy::STORE_ALL);
    telemetry
}

/// A connection of the test's own to the file of `telemetry`, beside its writer.
fn beside(telemetry: &Telemetry) -> Connection {
    open(
        telemetry.store.path().unwrap(),
        Durability::Relaxed,
        MIGRATIONS,
    )
    .unwrap()
}

/// A question of `hour` with this type, code, source and name.
fn question(at: i64, qtype: u16, rcode: u16, source: Source, name: &str) -> QueryFacts<'static> {
    QueryFacts {
        client: Some(IpAddr::from([192, 0, 2, 1])),
        name: Some(t::name(name)),
        ..t::facts(at, qtype, rcode, source)
    }
}

/// Every row of the tables that a fold writes, the watermark, the rows of `queries` and the
/// records of the redactions, as text, in a fixed order. Two equal snapshots are one state.
fn snapshot(connection: &Connection) -> Vec<String> {
    let mut found = Vec::new();
    for (table, order) in [
        ("stats_hourly", "hour"),
        ("stats_domains", "hour, name"),
        ("stats_clients", "hour, client"),
        ("stats_kept", "hour"),
        ("stats_qtypes", "hour, qtype"),
        ("stats_rcodes", "hour, rcode"),
        ("stats_blocked", "hour, name"),
        ("stats_watermark", "id"),
        ("queries", "id"),
        ("redactions", "at"),
    ] {
        let mut statement = connection
            .prepare(&format!("SELECT * FROM {table} ORDER BY {order}"))
            .unwrap();
        let width = statement.column_count();
        let rows = statement
            .query_map([], |row| {
                let mut text = String::from(table);
                for at in 0..width {
                    let value: rusqlite::types::Value = row.get(at)?;
                    text.push_str(&format!(" {value:?}"));
                }
                Ok(text)
            })
            .unwrap();
        found.extend(rows.map(Result::unwrap));
    }
    found
}

/// The rows of one list of `hour`, as (key, count) in the order of the key.
fn list_of(connection: &Connection, table: &str, hour: i64) -> Vec<(String, i64)> {
    let (key, count) = match table {
        "stats_qtypes" => ("qtype", "queries"),
        "stats_rcodes" => ("rcode", "queries"),
        _ => ("name", "blocked"),
    };
    let mut statement = connection
        .prepare(&format!(
            "SELECT CAST({key} AS TEXT), {count} FROM {table} WHERE hour = ?1 ORDER BY {key}"
        ))
        .unwrap();
    statement
        .query_map([hour], |row| Ok((row.get(0)?, row.get(1)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect()
}

fn keyed(rows: &[(&str, i64)]) -> Vec<(String, i64)> {
    rows.iter()
        .map(|(key, count)| ((*key).to_owned(), *count))
        .collect()
}

/// Two hours of questions, and an update in the first, folded.
fn two_hours(telemetry: &Telemetry) {
    for row in [
        question(HOUR + 1, 1, 0, Source::Forwarded, "a.example."),
        question(HOUR + 2, 28, 3, Source::Blocked, "ads.example."),
        question(HOUR + 3, 28, 0, Source::Blocked, "ads.example."),
        question(HOUR + HOUR_MS + 1, 15, 2, Source::Blocked, "mx.example."),
    ] {
        telemetry.log.record(t::row(row));
    }
    telemetry.log.record(t::row(QueryFacts {
        kind: Kind::Update,
        ..question(HOUR + 4, 6, 5, Source::Local, "zone.example.")
    }));
    telemetry.store.fold_now(&telemetry.log).unwrap();
}

/// The fold writes the three lists of each hour from its rows, and the update of a mixed hour
/// counts in none of them. Folding every hour again from the start writes the same rows. Breaks:
/// leave out the `DELETE` of `write_tally`, and the second fold fails on the key; drop
/// `kind = 'query'` from `tally_of`, and the SOA (6) and the REFUSED (5) of the update appear.
#[test]
fn the_fold_writes_the_lists_and_a_second_fold_the_same_rows() {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = served(dir.path());
    two_hours(&telemetry);
    let connection = beside(&telemetry);
    assert_eq!(
        list_of(&connection, "stats_qtypes", HOUR),
        keyed(&[("1", 1), ("28", 2)])
    );
    assert_eq!(
        list_of(&connection, "stats_rcodes", HOUR),
        keyed(&[("0", 2), ("3", 1)])
    );
    assert_eq!(
        list_of(&connection, "stats_blocked", HOUR),
        keyed(&[("ads.example.", 2)])
    );
    assert_eq!(
        list_of(&connection, "stats_blocked", HOUR + HOUR_MS),
        keyed(&[("mx.example.", 1)])
    );

    let before = snapshot(&connection);
    connection
        .execute("UPDATE stats_watermark SET folded_rowid = 0", [])
        .unwrap();
    assert_eq!(telemetry.store.fold_now(&telemetry.log).unwrap().hours, 2);
    assert_eq!(snapshot(&connection), before);
}

/// An hour whose questions went, with an update left, keeps no row in the three lists, as it
/// keeps no bucket. Break: leave `stats_blocked` out of the clear of an empty hour.
#[test]
fn an_hour_of_updates_alone_keeps_no_list() {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = served(dir.path());
    two_hours(&telemetry);
    let connection = beside(&telemetry);
    connection
        .execute(
            "DELETE FROM queries WHERE kind = 'query' AND at < ?1",
            [HOUR + HOUR_MS],
        )
        .unwrap();
    telemetry.log.record(t::row(QueryFacts {
        kind: Kind::Update,
        ..question(HOUR + 9, 6, 0, Source::Local, "zone.example.")
    }));
    telemetry.store.fold_now(&telemetry.log).unwrap();
    for table in ["stats_qtypes", "stats_rcodes", "stats_blocked"] {
        assert!(list_of(&connection, table, HOUR).is_empty(), "{table}");
        assert!(
            !list_of(&connection, table, HOUR + HOUR_MS).is_empty(),
            "{table}"
        );
    }
}

/// The prune takes the lists of the hours past the cutoff with their buckets, and leaves the
/// later hours. Break: leave `stats_qtypes` out of the prune.
#[test]
fn the_prune_takes_the_lists_with_the_buckets() {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = served(dir.path());
    two_hours(&telemetry);
    let connection = beside(&telemetry);
    prune_buckets_before(&connection, HOUR + HOUR_MS).unwrap();
    for table in [
        "stats_hourly",
        "stats_qtypes",
        "stats_rcodes",
        "stats_blocked",
    ] {
        let hours: Vec<i64> = connection
            .prepare(&format!("SELECT DISTINCT hour FROM {table}"))
            .unwrap()
            .query_map([], |row| row.get(0))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        assert_eq!(hours, [HOUR + HOUR_MS], "{table}");
    }
}

/// The prune is one transaction: a failure at its last table leaves every table as it was.
/// The failure is a trigger on the file, so the real statements run up to it. Break: run each
/// `DELETE` on its own, with no `BEGIN`, and the bucket of the first hour is gone.
#[test]
fn a_prune_that_fails_changes_no_table() {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = served(dir.path());
    two_hours(&telemetry);
    let connection = beside(&telemetry);
    let before = snapshot(&connection);
    connection
        .execute_batch(
            "CREATE TRIGGER fail BEFORE DELETE ON stats_blocked
             BEGIN SELECT RAISE(ABORT, 'injected'); END;",
        )
        .unwrap();
    prune_buckets_before(&connection, HOUR + HOUR_MS).unwrap_err();
    assert_eq!(snapshot(&connection), before);
    connection.execute_batch("DROP TRIGGER fail").unwrap();
    prune_buckets_before(&connection, HOUR + HOUR_MS).unwrap();
    assert!(list_of(&connection, "stats_blocked", HOUR).is_empty());
}

/// A fold that fails after it rewrote the bucket, the names, the blocked names and the types of
/// an hour leaves all of them, the watermark and the rows as they were, and the next fold counts
/// the new rows. Break: `COMMIT` in place of the `ROLLBACK` of a failed pass, and the bucket holds
/// the new question.
#[test]
fn a_fold_that_fails_changes_no_list() {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = served(dir.path());
    two_hours(&telemetry);
    let connection = beside(&telemetry);
    let before = snapshot(&connection);
    // The codes are the last list that a fold writes.
    connection
        .execute_batch(
            "CREATE TRIGGER fail BEFORE INSERT ON stats_rcodes
             BEGIN SELECT RAISE(ABORT, 'injected'); END;",
        )
        .unwrap();
    telemetry.log.record(t::row(question(
        HOUR + 5,
        65,
        2,
        Source::Blocked,
        "new.example.",
    )));
    telemetry.store.fold_now(&telemetry.log).unwrap_err();
    let after: Vec<String> = snapshot(&connection)
        .into_iter()
        .filter(|row| !row.contains("new.example."))
        .collect();
    assert_eq!(after, before);

    connection.execute_batch("DROP TRIGGER fail").unwrap();
    telemetry.store.fold_now(&telemetry.log).unwrap();
    assert_eq!(
        list_of(&connection, "stats_qtypes", HOUR),
        keyed(&[("1", 1), ("28", 2), ("65", 1)])
    );
    assert_eq!(
        list_of(&connection, "stats_blocked", HOUR),
        keyed(&[("ads.example.", 2), ("new.example.", 1)])
    );
}

/// A purge of `name` drops the blocked names with the names, and keeps the types and the codes. A
/// redaction of `name` alone keeps the list, as it keeps the list of names, and a purge of
/// `client` keeps it too. Break: leave `stats_blocked` out of the purge of `name`.
#[test]
fn a_purge_of_name_drops_the_blocked_names() {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = served(dir.path());
    two_hours(&telemetry);
    let connection = beside(&telemetry);
    let count = |table: &str| -> i64 {
        connection
            .query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |row| {
                row.get(0)
            })
            .unwrap()
    };
    telemetry
        .log
        .redact(Column::Client, true, "test", UnixMillis::new(10))
        .unwrap();
    telemetry
        .log
        .redact(Column::Name, false, "test", UnixMillis::new(11))
        .unwrap();
    assert_eq!(count("stats_blocked"), 2);
    telemetry
        .log
        .redact(Column::Name, true, "test", UnixMillis::new(12))
        .unwrap();
    assert_eq!((count("stats_blocked"), count("stats_domains")), (0, 0));
    assert_eq!((count("stats_qtypes"), count("stats_rcodes")), (3, 3));
}

/// A purge that fails at its last statement, after it cleared the rows and dropped the names,
/// leaves the rows, every list and the record of the redactions as they were. The writer is out of
/// the failed transaction then: the same purge, sent again once the failure is gone, clears the
/// names, drops both lists and records itself, and a row written after it is kept. Breaks: leave
/// out the `ROLLBACK` of a failed `DELETE`, and the second purge fails at its `BEGIN`; `COMMIT`
/// after the `DELETE` of `stats_domains`, and the names are gone after the first.
#[test]
fn a_purge_that_fails_changes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = served(dir.path());
    two_hours(&telemetry);
    let connection = beside(&telemetry);
    let before = snapshot(&connection);
    connection
        .execute_batch(
            "CREATE TRIGGER fail BEFORE DELETE ON stats_blocked
             BEGIN SELECT RAISE(ABORT, 'injected'); END;",
        )
        .unwrap();
    telemetry
        .log
        .redact(Column::Name, true, "test", UnixMillis::new(10))
        .unwrap_err();
    assert_eq!(snapshot(&connection), before);

    connection.execute_batch("DROP TRIGGER fail").unwrap();
    telemetry
        .log
        .redact(Column::Name, true, "test", UnixMillis::new(11))
        .unwrap();
    let count = |sql: &str| -> i64 { connection.query_row(sql, [], |row| row.get(0)).unwrap() };
    assert_eq!(
        count("SELECT COUNT(*) FROM queries WHERE name IS NOT NULL"),
        0
    );
    assert_eq!(count("SELECT COUNT(*) FROM stats_blocked"), 0);
    assert_eq!(count("SELECT COUNT(*) FROM stats_domains"), 0);
    assert_eq!(
        count("SELECT COUNT(*) FROM redactions WHERE column_name = 'name' AND at = 11"),
        1
    );
    telemetry
        .log
        .record(t::row(t::facts(HOUR + 8, 1, 0, Source::Forwarded)));
    telemetry.store.fold_now(&telemetry.log).unwrap();
    assert_eq!(count("SELECT COUNT(*) FROM queries"), 6);
}

/// With `store_names` off, a fold keeps the blocked names of an hour that a fold with the switch
/// on listed, lists none for an hour it folds first, and still writes the types and the codes of
/// both. Break: write the blocked names whatever the switch, and the first hour loses its list.
#[test]
fn names_off_keeps_the_blocked_names_that_are_there() {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = served(dir.path());
    two_hours(&telemetry);
    telemetry.store.reload(
        Retention::default(),
        crate::Privacy {
            store_names: false,
            store_clients: true,
        },
    );
    let third = HOUR + 2 * HOUR_MS;
    for row in [
        t::row(t::facts(HOUR + 6, 33, 0, Source::Blocked)),
        t::row(t::facts(third + 1, 33, 0, Source::Blocked)),
    ] {
        telemetry.log.record(row);
    }
    telemetry.store.fold_now(&telemetry.log).unwrap();
    let connection = beside(&telemetry);
    assert_eq!(
        list_of(&connection, "stats_blocked", HOUR),
        keyed(&[("ads.example.", 2)])
    );
    assert!(list_of(&connection, "stats_blocked", third).is_empty());
    assert_eq!(
        list_of(&connection, "stats_qtypes", HOUR),
        keyed(&[("1", 1), ("28", 2), ("33", 1)])
    );
    assert_eq!(
        list_of(&connection, "stats_qtypes", third),
        keyed(&[("33", 1)])
    );
}

/// The rule of an exact list of blocked names for one folded hour: the rows of the hour sum to
/// `blocked` of its bucket, and none is `other`. The rule of the first design, no `other` row
/// alone, called three kinds of hour exact that hold no list of their blocks: one that an older
/// build folded, one first folded with `store_names` off, and one after a purge of `name`. The full
/// list of an hour is exact under both rules, the control. The route of the blocked names reads the
/// rule with its task.
#[test]
fn an_hour_is_exact_only_where_its_list_sums_to_its_blocks() {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = served(dir.path());
    two_hours(&telemetry);
    let connection = beside(&telemetry);
    let exact = |hour: i64| -> (bool, bool) {
        let (blocked, listed, other): (i64, i64, i64) = connection
            .query_row(
                "SELECT h.blocked,
                        (SELECT COALESCE(SUM(blocked), 0) FROM stats_blocked WHERE hour = ?1),
                        (SELECT COUNT(*) FROM stats_blocked WHERE hour = ?1 AND name = ?2)
                 FROM stats_hourly AS h WHERE h.hour = ?1",
                params![hour, OTHER],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .unwrap();
        (listed == blocked && other == 0, other == 0)
    };
    // The control: both hours have their full lists.
    assert_eq!(exact(HOUR), (true, true));
    assert_eq!(exact(HOUR + HOUR_MS), (true, true));

    // An hour that an older build folded: a bucket with blocks, and no list.
    let old = HOUR + 5 * HOUR_MS;
    connection
        .execute(
            "INSERT INTO stats_hourly
                 (hour, queries, blocked, cached, failed, p50_us, p95_us, p99_us)
             VALUES (?1, 4, 2, 0, 0, 1, 1, 1)",
            [old],
        )
        .unwrap();
    assert_eq!(exact(old), (false, true));

    // An hour first folded with `store_names` off.
    telemetry.store.reload(
        Retention::default(),
        crate::Privacy {
            store_names: false,
            store_clients: true,
        },
    );
    let off = HOUR + 6 * HOUR_MS;
    telemetry
        .log
        .record(t::row(t::facts(off + 1, 1, 0, Source::Blocked)));
    telemetry.store.fold_now(&telemetry.log).unwrap();
    assert_eq!(exact(off), (false, true));
    telemetry
        .store
        .reload(Retention::default(), crate::Privacy::STORE_ALL);

    // Every hour after a purge of `name`.
    telemetry
        .log
        .redact(Column::Name, true, "test", UnixMillis::new(10))
        .unwrap();
    assert_eq!(exact(HOUR), (false, true));
}

/// The keys and counts of a list that `Reader::hourly` gives.
fn read_pairs(list: Option<&Vec<Tallied>>) -> Option<Vec<(i64, u64)>> {
    list.map(|list| pairs(list))
}

/// `Reader::hourly` gives each folded hour its types and codes, the most frequent first, and an
/// hour that an older build folded none. Break: leave the read of the lists out, and the folded
/// hour has none.
#[test]
fn the_hourly_read_gives_the_types_and_codes_of_each_hour() {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = served(dir.path());
    two_hours(&telemetry);
    let old = HOUR + 5 * HOUR_MS;
    beside(&telemetry)
        .execute(
            "INSERT INTO stats_hourly
                 (hour, queries, blocked, cached, failed, p50_us, p95_us, p99_us)
             VALUES (?1, 4, 0, 0, 0, 1, 1, 1)",
            [old],
        )
        .unwrap();

    let hours = telemetry.store.reader().unwrap().hourly(HOUR, old).unwrap();
    assert_eq!(hours.len(), 3);
    assert_eq!(
        read_pairs(hours[0].qtypes.as_ref()),
        Some(vec![(28, 2), (1, 1)])
    );
    assert_eq!(
        read_pairs(hours[0].rcodes.as_ref()),
        Some(vec![(0, 2), (3, 1)])
    );
    assert_eq!(read_pairs(hours[1].qtypes.as_ref()), Some(vec![(15, 1)]));
    assert_eq!(read_pairs(hours[1].rcodes.as_ref()), Some(vec![(2, 1)]));
    assert_eq!(
        (hours[2].qtypes.as_ref(), hours[2].rcodes.as_ref()),
        (None, None)
    );
}

/// A fold that commits between the read of the buckets and the read of their lists does not reach
/// the answer: the bucket and both its lists are of one snapshot, and the lists sum to the bucket.
/// The late question has a type and a code of its own, so each list shows it. The next read sees
/// the fold. Breaks: read without the transaction, and the lists hold the new question while the
/// bucket does not; read the codes alone after the end of the snapshot, and the codes hold it.
#[test]
fn the_buckets_and_their_lists_are_read_in_one_snapshot() {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = served(dir.path());
    two_hours(&telemetry);
    let (log, store) = (telemetry.log.clone(), telemetry.store.clone());
    between_reads::set(move || {
        log.record(t::row(question(
            HOUR + 7,
            99,
            5,
            Source::Forwarded,
            "late.example.",
        )));
        store.fold_now(&log).unwrap();
    });
    let reader = telemetry.store.reader().unwrap();
    let hours = reader.hourly(HOUR, HOUR).unwrap();
    between_reads::clear();
    assert_eq!(hours[0].queries, 3);
    assert_eq!(
        read_pairs(hours[0].qtypes.as_ref()),
        Some(vec![(28, 2), (1, 1)])
    );
    assert_eq!(
        read_pairs(hours[0].rcodes.as_ref()),
        Some(vec![(0, 2), (3, 1)])
    );

    let hours = reader.hourly(HOUR, HOUR).unwrap();
    assert_eq!(hours[0].queries, 4);
    assert_eq!(
        read_pairs(hours[0].qtypes.as_ref()),
        Some(vec![(28, 2), (1, 1), (99, 1)])
    );
    assert_eq!(
        read_pairs(hours[0].rcodes.as_ref()),
        Some(vec![(0, 2), (3, 1), (5, 1)])
    );
}

/// Insert `many` distinct names, each blocked `each` times, in `hour`, with SQL.
fn block_names(connection: &Connection, hour: i64, prefix: &str, many: usize, each: usize) {
    connection
        .execute(
            "WITH RECURSIVE n(i) AS (SELECT 0 UNION ALL SELECT i + 1 FROM n WHERE i < ?3 - 1)
             INSERT INTO queries (at, qtype, rcode, answers, elapsed_us, source, name)
             SELECT ?1 + 1, 1, 0, 0, 0, 'blocked', printf('%s%04d.example.', ?2, i % ?4)
             FROM n",
            params![
                hour,
                prefix,
                i64::try_from(many * each).unwrap(),
                i64::try_from(many).unwrap()
            ],
        )
        .unwrap();
}

/// A range ranks the names across its hours, the most blocked first, and a limit leaves the rest
/// in one `other` row, so the answer sums to the blocked questions of the range. The lists are
/// whole, so it is exact. Breaks: sort ascending, and the order fails; drop the remainder, and the
/// limited answer is short; drop `lower(name)` from the grouping and the sum of a name in two
/// cases splits; leave the hour range out of the statement, and the one-hour range lists both hours.
#[test]
fn a_range_ranks_its_names_and_a_limit_leaves_the_rest_in_other() {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = served(dir.path());
    two_hours(&telemetry);
    // The third hour holds a name of the first in capitals, as an older build wrote it.
    let connection = beside(&telemetry);
    let third = HOUR + 2 * HOUR_MS;
    connection
        .execute_batch(&format!(
            "INSERT INTO stats_hourly (hour, queries, blocked, cached, failed, p50_us, p95_us, p99_us)
             VALUES ({third}, 4, 4, 0, 0, 1, 1, 1);
             INSERT INTO stats_blocked (hour, name, blocked) VALUES ({third}, 'ADS.example.', 4);"
        ))
        .unwrap();
    let reader = telemetry.store.reader().unwrap();
    let all = reader.top_blocked(0, third, 10).unwrap();
    let pairs: Vec<(&str, u64)> = all
        .names
        .iter()
        .map(|ranked| (ranked.key.as_str(), ranked.blocked))
        .collect();
    assert_eq!(pairs, [("ads.example.", 6), ("mx.example.", 1)]);
    assert!(all.exact);

    let one = reader.top_blocked(0, third, 1).unwrap();
    let pairs: Vec<(&str, u64)> = one
        .names
        .iter()
        .map(|ranked| (ranked.key.as_str(), ranked.blocked))
        .collect();
    assert_eq!(pairs, [("ads.example.", 6), (OTHER, 1)]);
    assert!(one.exact);

    let first = reader.top_blocked(0, HOUR, 10).unwrap();
    assert_eq!(first.names.len(), 1);
    assert_eq!(first.names[0].blocked, 2);

    // No folded hour: empty and exact.
    let none = reader
        .top_blocked(third + HOUR_MS, third + 2 * HOUR_MS, 10)
        .unwrap();
    assert!(none.names.is_empty() && none.exact);
}

/// A name blocked 50 times in an hour of 1100 busier names (51 questions each) is first of the
/// blocked names of the range after the fold, and the names of `top` hold it in `other`. Break: rank `blocked_of` by
/// every question of the name, and it is not first.
#[test]
fn a_blocked_name_outside_the_busiest_names_is_first_in_a_range() {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = served(dir.path());
    let connection = beside(&telemetry);
    connection
        .execute_batch(&format!(
            "WITH RECURSIVE n(i) AS (SELECT 0 UNION ALL SELECT i + 1 FROM n WHERE i < 56099)
             INSERT INTO queries (at, qtype, rcode, answers, elapsed_us, source, name)
             SELECT {HOUR} + 1, 1, 0, 0, 0, 'forwarded', printf('busy%04d.example.', i % 1100)
             FROM n;"
        ))
        .unwrap();
    insert(
        &connection,
        &times(
            Row {
                source: "blocked",
                name: Some("tracker.example."),
                ..Row::asked(1, 0)
            },
            50,
        )
        .collect::<Vec<_>>(),
    );
    telemetry.store.fold_now(&telemetry.log).unwrap();
    let reader = telemetry.store.reader().unwrap();
    let blocked = reader.top_blocked(0, HOUR + HOUR_MS, 10).unwrap();
    assert_eq!(
        blocked,
        BlockedTop {
            names: vec![BlockedRanked {
                key: String::from("tracker.example."),
                blocked: 50
            }],
            exact: true,
            names_since: Some(HOUR),
            names_missing: false,
            kept: Kept::All,
        }
    );
    // A limit past the 1100 busy names, so a name that is absent is in `other`.
    let names = reader
        .top(Top::Domains, 0, HOUR + HOUR_MS, 2000)
        .unwrap()
        .ranked;
    assert!(names.iter().all(|ranked| ranked.key != "tracker.example."));
    let other = names.iter().find(|ranked| ranked.key == OTHER).unwrap();
    // The 100 busy names past the 1000 of the hour, and the 50 blocked questions.
    assert_eq!((other.queries, other.blocked), (100 * 51 + 50, 50));
}

/// `exact` names a list that can be wrong. 10 blocked names an hour over two hours are exact. An
/// hour of 1200 blocked names is not, and its `other` row shows in the answer. An hour that an
/// older build folded, an hour first folded with `store_names` off and an hour after a purge of
/// `name`, each with blocks, are not exact either. Each of those is a range of its own hour.
/// Breaks: test for an `other` row alone, and the last three read exact; test the sum alone, and
/// the hour of 1200 names reads exact; answer `true` always, and the first range that is not
/// exact fails.
#[test]
fn exact_says_whether_every_hour_of_the_range_holds_its_whole_list() {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = served(dir.path());
    let connection = beside(&telemetry);
    let reader = || telemetry.store.reader().unwrap();
    let hours = |count: i64| HOUR + count * HOUR_MS;

    // Two hours of 10 names each.
    block_names(&connection, hours(0), "a", 10, 2);
    block_names(&connection, hours(1), "b", 10, 1);
    // One hour of 1200 names, an older build's hour, a store_names-off hour come later.
    block_names(&connection, hours(2), "c", 1200, 1);
    telemetry.store.fold_now(&telemetry.log).unwrap();
    let small = reader().top_blocked(hours(0), hours(1), 5).unwrap();
    assert!(small.exact, "{small:?}");
    assert_eq!(small.names.len(), 6, "five names and `other`");

    let big = reader().top_blocked(hours(2), hours(2), 2000).unwrap();
    assert!(!big.exact);
    assert_eq!(big.names.len(), TOP_PER_HOUR + 1);
    assert_eq!(
        big.names
            .last()
            .map(|ranked| (ranked.key.as_str(), ranked.blocked)),
        Some((OTHER, 200))
    );
    // One hour that is not exact makes a whole range that holds it not exact.
    assert!(!reader().top_blocked(hours(0), hours(2), 5).unwrap().exact);

    // An hour that an older build folded: a bucket with blocks and no list.
    let old = hours(5);
    connection
        .execute(
            "INSERT INTO stats_hourly
                 (hour, queries, blocked, cached, failed, p50_us, p95_us, p99_us)
             VALUES (?1, 4, 2, 0, 0, 1, 1, 1)",
            [old],
        )
        .unwrap();
    assert!(!reader().top_blocked(old, old, 5).unwrap().exact);

    // An hour first folded with `store_names` off.
    telemetry.store.reload(
        Retention::default(),
        crate::Privacy {
            store_names: false,
            store_clients: true,
        },
    );
    let off = hours(6);
    telemetry
        .log
        .record(t::row(t::facts(off + 1, 1, 0, Source::Blocked)));
    telemetry.store.fold_now(&telemetry.log).unwrap();
    telemetry
        .store
        .reload(Retention::default(), crate::Privacy::STORE_ALL);
    assert!(!reader().top_blocked(off, off, 5).unwrap().exact);

    // Every hour after a purge of `name`.
    assert!(reader().top_blocked(hours(0), hours(0), 5).unwrap().exact);
    telemetry
        .log
        .redact(Column::Name, true, "test", UnixMillis::new(10))
        .unwrap();
    assert!(!reader().top_blocked(hours(0), hours(0), 5).unwrap().exact);
}

/// A fold that commits between the read of the names and the read of the bucket totals does not
/// reach the answer: the `other` row is built from the totals of the same snapshot, so there is
/// none, and the answer is still exact. The next read sees the fold. Break: read without the
/// transaction, and the late block shows as an `other` row of 1.
#[test]
fn the_blocked_names_and_the_totals_are_read_in_one_snapshot() {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = served(dir.path());
    two_hours(&telemetry);
    let (log, store) = (telemetry.log.clone(), telemetry.store.clone());
    between_reads::set(move || {
        log.record(t::row(question(
            HOUR + 7,
            1,
            0,
            Source::Blocked,
            "late.example.",
        )));
        store.fold_now(&log).unwrap();
    });
    let reader = telemetry.store.reader().unwrap();
    let before = reader.top_blocked(HOUR, HOUR, 10).unwrap();
    between_reads::clear();
    assert_eq!(
        before,
        BlockedTop {
            names: vec![BlockedRanked {
                key: String::from("ads.example."),
                blocked: 2
            }],
            exact: true,
            names_since: Some(HOUR),
            names_missing: false,
            kept: Kept::All,
        }
    );
    let after = reader.top_blocked(HOUR, HOUR, 10).unwrap();
    assert_eq!(
        after.names.iter().map(|ranked| ranked.blocked).sum::<u64>(),
        3
    );
}
