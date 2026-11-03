//! The lists of an hour that migration 16 keeps (`10-web-console/07-hourly-stats.md`, "Three new
//! tables"): the record types, the response codes and the blocked names, as `tally_of` and
//! `blocked_of` count them from the rows.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::*;

/// The start of an hour, in milliseconds since the Unix epoch.
const HOUR: i64 = 400 * 24 * HOUR_MS;

/// Every switch on.
const BOTH: Reading = Reading {
    names: true,
    clients: true,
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
    let off = Reading {
        names: false,
        clients: true,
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
