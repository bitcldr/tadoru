#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use dns_proto::Name;
use rusqlite::{Connection, OpenFlags};

use super::{
    Bound, Cursor, Direction, Edge, Filter, MAX_PAGE, Order, Page, Position, Range, Sort, Walk,
    edge, rows as between, window_count, window_rows,
};
use crate::QueryFacts;
use crate::error::StoreError;
use crate::testing as t;
use crate::writer::write_batch;
use crate::{
    Live, NameFilter, NamePart, QueryRow, Reader, Retention, Source, Switches, TelemetryStore,
    Values,
};

/// A query log at the schema of today, with a connection that writes and prunes as the writer
/// thread would, and a reader on its own connection, so each page reads its own snapshot.
struct Log {
    _dir: tempfile::TempDir,
    writer: Connection,
    reader: Reader,
    privacy: Switches,
}

const A: &str = "192.0.2.1";
const B: &str = "192.0.2.2";

/// The names of the rows, by `at % 5`. Under `example.` are the first two alone: the dot of
/// `a\.example.` is escaped, and `xexample.` only ends in the same letters.
const NAMES: [Option<&str>; 5] = [
    Some("example."),
    Some("www.example."),
    Some("a\\.example."),
    Some("xexample."),
    None,
];

/// The parts that the walks ask for, and the empty text twice, which is no part. `ple.` is in the
/// first four names, `www` in one, `\\.e` in the escaped one, `.` in every name and `zz` in none.
const PARTS: [&str; 7] = ["ple.", "www", "\\.e", ".", "zz", "", ""];

fn log() -> Log {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = TelemetryStore::open(dir.path(), Retention::default()).unwrap();
    let path = telemetry.store.path().unwrap().to_path_buf();
    drop(telemetry);
    let privacy = Switches::default();
    privacy.set(crate::Privacy::STORE_ALL);
    let reader = Reader {
        connection: Connection::open_with_flags(&path, OpenFlags::SQLITE_OPEN_READ_ONLY)
            .unwrap()
            .into(),
        privacy: std::sync::Arc::default(),
        live: std::sync::Arc::default(),
    };
    Log {
        writer: Connection::open(&path).unwrap(),
        reader,
        privacy,
        _dir: dir,
    }
}

impl Log {
    /// Write one batch, and answer the ids that it took. A row whose `at` divides by 3 asks
    /// for AAAA, and every other row for A. The name of a row is `NAMES[at % 5]`.
    fn write(&self, rows: &[(i64, &str)]) -> Vec<i64> {
        let rows: Vec<QueryRow> = rows
            .iter()
            .map(|&(at, client)| {
                t::row(QueryFacts {
                    client: Some(client.parse().unwrap()),
                    name: (NAMES[usize::try_from(at.rem_euclid(5)).unwrap()].map(str::to_string))
                        .as_deref()
                        .map(t::name),
                    ..t::facts(at, if at % 3 == 0 { 28 } else { 1 }, 0, Source::Forwarded)
                })
            })
            .collect();
        write_batch(&self.writer, &rows, &self.privacy, &Live::default()).unwrap();
        let last = self.writer.last_insert_rowid();
        let first = last - i64::try_from(rows.len()).unwrap() + 1;
        (first..=last).collect()
    }

    fn prune(&self, id: i64) {
        self.writer
            .execute("DELETE FROM queries WHERE id = ?1", [id])
            .unwrap();
    }

    fn page(&self, cursor: Cursor, limit: usize) -> Page {
        self.reader
            .page(i64::MIN, i64::MAX, None, cursor, limit)
            .unwrap()
    }
}

fn ids(page: &Page) -> Vec<i64> {
    page.rows.iter().map(|logged| logged.id).collect()
}

/// Rows of one millisecond, past a page, come once each. Break: compare `id <= ?6`, or keep the
/// position by `at` alone, as the paging by `to` did.
#[test]
fn rows_of_one_millisecond_come_once_across_pages() {
    let log = log();
    log.write(&[(100, A); 5]);
    let first = log.page(Cursor::Newest, 2);
    assert_eq!(ids(&first), [5, 4]);
    let second = log.page(Cursor::Before(first.before.unwrap()), 2);
    assert_eq!(ids(&second), [3, 2]);
    let third = log.page(Cursor::Before(second.before.unwrap()), 2);
    assert_eq!(ids(&third), [1]);
    assert_eq!(third.before, None);
}

/// A walk whose last page is full ends on it, with no empty page after. Break: answer `before`
/// where the page holds `limit` rows, rather than reading one row past it.
#[test]
fn the_last_full_page_leaves_before_out() {
    let log = log();
    log.write(&[(10, A), (20, A), (30, A), (40, A)]);
    let first = log.page(Cursor::Newest, 2);
    assert!(first.before.is_some());
    let second = log.page(Cursor::Before(first.before.unwrap()), 2);
    assert_eq!(ids(&second), [2, 1]);
    assert_eq!(second.before, None);
}

/// A row written late, with an `at` older than the rows already given, comes in the next newer
/// read and not in the older walk. The paging by `to` misses it, which is the control. Break:
/// drop `id <= ceiling` from the older walk, or read newer rows by `at`.
#[test]
fn a_late_row_comes_in_the_newer_read_and_not_the_older() {
    let log = log();
    log.write(&[(100, A), (200, A), (300, A)]);
    let first = log.page(Cursor::Newest, 2);
    assert_eq!(
        (ids(&first), first.after, first.caught_up),
        (vec![3, 2], 3, true)
    );
    assert_eq!(log.write(&[(150, A)]), [4]);

    let older = log.page(Cursor::Before(first.before.unwrap()), 10);
    assert_eq!(
        (ids(&older), older.before, older.caught_up),
        (vec![1], None, false)
    );
    let newer = log.page(Cursor::After(first.after), 10);
    assert_eq!(
        (ids(&newer), newer.after, newer.caught_up),
        (vec![4], 4, true)
    );
    let polled = log.reader.between(301, i64::MAX, None, 10).unwrap();
    assert!(
        polled.rows.is_empty(),
        "the control: a poll by time misses it"
    );
}

/// A newer read walks `id` from `after`, a page at a time, and answers newest first by `at`.
/// Break: order the newer read by `at`, which gives the oldest row of the log first here.
#[test]
fn a_newer_read_pages_by_id_and_answers_newest_first() {
    let log = log();
    log.write(&[(50, A), (40, A), (60, A), (20, A), (10, A)]);
    let first = log.page(Cursor::After(0), 2);
    assert_eq!(
        (ids(&first), first.after, first.caught_up),
        (vec![1, 2], 2, false)
    );
    let second = log.page(Cursor::After(first.after), 2);
    assert_eq!((ids(&second), second.after), (vec![3, 4], 4));
    let third = log.page(Cursor::After(second.after), 2);
    assert_eq!(
        (ids(&third), third.after, third.caught_up),
        (vec![5], 5, true)
    );
    assert_eq!(third.before, None);
}

/// `limit` reads as 1 to `MAX_PAGE`, and the page says which. Break: drop the clamp, and 0 reads
/// no row while 5000 reads every row.
#[test]
fn limit_reads_from_one_to_the_most_a_page_holds() {
    let log = log();
    log.write(&vec![(1, A); MAX_PAGE + 1]);
    let none = log.page(Cursor::Newest, 0);
    assert_eq!((ids(&none), none.limit), (vec![1001], 1));
    let most = log.page(Cursor::Newest, 5000);
    assert_eq!((most.rows.len(), most.limit), (MAX_PAGE, MAX_PAGE));
    assert_eq!(most.before.map(|position| position.id), Some(2));
}

/// A cursor past the largest `id` that the log ever gave, as from a log made again from nothing or
/// an older backup restored, starts again, so the rows of this log are not hidden behind it. A
/// ceiling at or below that `id` holds, the ones of pruned rows too. Break: clamp `after` and the
/// ceiling to the largest `id`, and rows 1 to 3 never come.
#[test]
fn a_cursor_from_another_log_starts_again() {
    let log = log();
    log.write(&[(10, A), (20, A), (30, A)]);
    let newer = log.page(Cursor::After(1000), 10);
    assert_eq!(
        (ids(&newer), newer.after, newer.caught_up),
        (vec![3, 2, 1], 3, true)
    );
    let far = Position::newest_first(25, i64::MAX, 1000);
    let older = log.page(Cursor::Before(far), 2);
    assert_eq!(ids(&older), [3, 2]);
    assert_eq!(older.before.map(|position| position.ceiling), Some(3));

    // The newest row pruned: the ceiling of the walk stays, and no later row takes its id.
    log.prune(3);
    log.write(&[(5, A)]);
    let held = Position { ceiling: 3, ..far };
    assert_eq!(ids(&log.page(Cursor::Before(held), 10)), [2, 1]);
    let next = log.page(Cursor::Before(older.before.unwrap()), 10);
    assert_eq!((ids(&next), next.before), (vec![1], None));
    assert_eq!(ids(&log.page(Cursor::After(3), 10)), [4]);
}

/// A deep page of the older walk reads about `limit` rows of its index, not every row above its
/// position, on either index, and so does the read of the far end of its first step. The position
/// is 5000 rows deep, past one whole step, in a log of more than two steps. Break: bind `to` and the
/// position as two upper ends on `at`, and SQLite starts the range at `to`. Start the walk with a
/// step of 4096, and the far end reads 4096 rows where the page needs 11.
#[test]
fn a_deep_page_reads_only_its_rows() {
    let log = log();
    let rows: Vec<(i64, &str)> = (0..10_000)
        .map(|at| (at, if at % 2 == 0 { A } else { B }))
        .collect();
    log.write(&rows);
    for client in [None, Some(A.parse().unwrap())] {
        let filter = Filter {
            client,
            ..Filter::default()
        };
        let start = Walk::Older(Position::newest_first(0, 0, 0));
        let range = Range { from: 0, to: 0 };
        let statements = [
            between(start, None, range, &filter).text,
            edge(start, range, 1).text,
        ];
        let steps = |cursor: Cursor| {
            log.reader
                .page(i64::MIN, i64::MAX, client, cursor, 10)
                .unwrap();
            statements.clone().map(|sql| {
                let cached = log.reader.connection.prepare_cached(&sql).unwrap();
                let steps = cached.get_status(rusqlite::StatementStatus::VmStep);
                cached.reset_status(rusqlite::StatementStatus::VmStep);
                steps
            })
        };
        let first = steps(Cursor::Newest);
        let deep = steps(Cursor::Before(Position::newest_first(5000, 5001, 10_000)));
        for (statement, (deep, first)) in ["rows", "far end"]
            .into_iter()
            .zip(deep.into_iter().zip(first))
        {
            assert!(
                first > 0 && deep <= first * 2,
                "{client:?}, {statement}: {deep} steps deep, {first} at the top"
            );
        }
        // The far end of the first step is 64 rows along, so its read is far below one step.
        assert!(first[1] < 4096, "{client:?}: {} steps", first[1]);
    }
}

/// With no row that matches, one page reads `most` rows and answers no row and a cursor at the
/// last row it read. A walk of such cursors reaches `from`, finds the one row that matches on the
/// way, and ends. The newer reads go the same way. Break: drop the return at `bound.most`, and
/// the first page reads all 250 rows.
#[test]
fn a_page_reads_a_bounded_number_of_rows() {
    let log = log();
    log.write(&[(0, B)]);
    log.write(&vec![(1, A); 249]);
    // The steps grow from 11, which is `limit + 1`, to 22 and then 32, and the last is cut to 3.
    let bound = Bound {
        first: 2,
        step: 32,
        most: 100,
        window: 0,
    };
    let none = Filter {
        rcode: Values::new(vec![2]),
        ..Filter::default()
    };
    let page = |filter: &Filter, cursor: Cursor| {
        log.reader
            .bounded(i64::MIN, i64::MAX, filter, cursor, 10, bound)
            .unwrap()
    };
    let first = page(&none, Cursor::Newest);
    let at = |id| Position::newest_first(1, id, 250);
    assert_eq!((ids(&first), first.before), (vec![], Some(at(151))));
    let second = page(&none, Cursor::Before(at(151)));
    assert_eq!((ids(&second), second.before), (vec![], Some(at(51))));
    let third = page(&none, Cursor::Before(at(51)));
    assert_eq!((ids(&third), third.before), (vec![], None));

    let mut after = 0;
    for (want, caught_up) in [(100, false), (200, false), (250, true)] {
        let newer = page(&none, Cursor::After(after));
        assert_eq!(
            (ids(&newer), newer.after, newer.caught_up),
            (vec![], want, caught_up)
        );
        after = newer.after;
    }

    // The one row of `B` comes at the end of the walk along time, as for every filter: no index
    // holds the client.
    let client = Filter {
        client: Some(B.parse().unwrap()),
        ..Filter::default()
    };
    let first = page(&client, Cursor::Newest);
    assert_eq!((ids(&first), first.before), (vec![], Some(at(151))));
    let found = page(&client, Cursor::Before(at(51)));
    assert_eq!((ids(&found), found.before), (vec![1], None));
    let aaaa = Filter {
        qtype: Values::new(vec![28]),
        ..Filter::default()
    };
    let found = page(&aaaa, Cursor::Before(at(51)));
    assert_eq!((ids(&found), found.before), (vec![1], None));
}

/// A row that this build cannot read is passed over and counted, and both walks go on past it.
/// Break: fail the page on it, as `between` does, and no walk gets past row 2.
#[test]
fn a_row_this_build_cannot_read_is_passed_over() {
    let log = log();
    log.write(&[(10, A), (20, A), (30, A)]);
    log.writer
        .execute("UPDATE queries SET kind = 'future' WHERE id = 2", [])
        .unwrap();
    let first = log.page(Cursor::Newest, 2);
    assert_eq!((ids(&first), first.unreadable), (vec![3], 1));
    let rest = log.page(Cursor::Before(first.before.unwrap()), 2);
    assert_eq!(
        (ids(&rest), rest.unreadable, rest.before),
        (vec![1], 0, None)
    );
    let one = log.page(Cursor::After(1), 1);
    assert_eq!((ids(&one), one.unreadable, one.after), (vec![], 1, 2));
    let newer = log.page(Cursor::After(one.after), 1);
    assert_eq!(
        (ids(&newer), newer.after, newer.caught_up),
        (vec![3], 3, true)
    );
}

/// A position whose row pruning removed still bounds the walk, and the rows past it come.
/// Break: read the position from the row of its `id`.
#[test]
fn a_position_whose_row_was_pruned_still_bounds_the_walk() {
    let log = log();
    log.write(&[(10, A), (20, A), (30, A), (40, A), (50, A)]);
    let first = log.page(Cursor::Newest, 2);
    assert_eq!(ids(&first), [5, 4]);
    log.prune(4);
    log.prune(3);
    let second = log.page(Cursor::Before(first.before.unwrap()), 10);
    assert_eq!((ids(&second), second.before), (vec![2, 1], None));
}

/// Each walk reads along its index, with no sort of the rows, and the far end of a step from the
/// index alone. The older walk reads `queries_by_time` for every filter, a client and a name too,
/// since no index holds either. It seeks both parts of its key, `at` and the rowid, at each end of
/// a step. Break: a `queries_by_client` in the file and `INDEXED BY` it for a client. Break: drop `NOT INDEXED`, and the newer read takes `queries_by_time` and
/// sorts the range by `id`. Drop `COLLATE BINARY` from `ID`, and the seek of SQLite 3.50 stops at
/// `at`.
#[test]
fn each_walk_reads_along_its_index() {
    let log = log();
    let plan = |sql: String| -> String {
        let mut explained = log
            .reader
            .connection
            .prepare(&format!("EXPLAIN QUERY PLAN {sql}"))
            .unwrap();
        let details: Vec<String> = explained
            .query_map(
                rusqlite::params_from_iter(vec![
                    rusqlite::types::Null;
                    explained.parameter_count()
                ]),
                |row| row.get(3),
            )
            .unwrap()
            .map(Result::unwrap)
            .collect();
        details.join("; ")
    };
    let older = Walk::Older(Position::newest_first(0, 0, 0));
    let newer = Walk::Newer { after: 0 };
    let client = Some(A.parse().unwrap());
    let zone = Name::from_text("example.com.").unwrap();
    let name = Some(NameFilter::exact(&zone));
    let subtree = NameFilter::subtree(&zone);
    let range = Range { from: 0, to: 0 };
    let edge_at = Some(Edge {
        value: 0,
        at: 0,
        id: 0,
    });
    // The index of each older walk, and the key of the filter before `at` in it: none, now.
    for (walk, filter, index, key) in [
        (older, Filter::default(), "queries_by_time", ""),
        (
            older,
            Filter {
                client,
                ..Filter::default()
            },
            "queries_by_time",
            "",
        ),
        (
            older,
            Filter {
                name: name.clone(),
                client,
                ..Filter::default()
            },
            "queries_by_time",
            "",
        ),
        (
            older,
            Filter {
                name: subtree.clone(),
                ..Filter::default()
            },
            "queries_by_time",
            "",
        ),
        (
            older,
            Filter {
                name: subtree,
                client,
                ..Filter::default()
            },
            "queries_by_time",
            "",
        ),
        (
            newer,
            Filter {
                name,
                client,
                ..Filter::default()
            },
            "",
            "",
        ),
    ] {
        let (rows_along, edge_along) = match walk {
            Walk::Older(_) => (
                format!("USING INDEX {index} ({key}(at,rowid)>(?,?) AND (at,rowid)<(?,?))"),
                format!("USING COVERING INDEX {index} ({key}at>? AND (at,rowid)<(?,?))"),
            ),
            Walk::Newer { .. } => (
                "USING INTEGER PRIMARY KEY (rowid>? AND rowid<?)".to_string(),
                "USING INTEGER PRIMARY KEY (rowid>?)".to_string(),
            ),
        };
        let rows = plan(between(walk, edge_at, range, &filter).text);
        assert!(rows.contains(&rows_along), "{rows}");
        assert!(!rows.contains("TEMP B-TREE"), "{rows}");
        let edge = plan(edge(walk, range, 4096).text);
        assert!(edge.contains(&edge_along), "{edge}");
        assert!(!edge.contains("TEMP B-TREE"), "{edge}");
    }
}

/// A small generator of the property test, seeded so a failure repeats.
struct Seeded(u64);

impl Seeded {
    fn next(&mut self) -> u64 {
        // xorshift64*
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    fn below(&mut self, bound: u64) -> u64 {
        self.next() % bound
    }

    fn at(&mut self) -> i64 {
        i64::try_from(self.below(200)).unwrap()
    }
}

/// Walks backward and forward from one first read, while batches with any `at` land and rows of
/// any `id` are pruned between the pages, with filters or none, a name among them, and a low
/// bound of rows read. Each row comes once, in the order of its walk, each one
/// that matched when it came, and every row that matches and outlives the walks comes: from the
/// older walk under the ceiling, and from the newer reads above it.
#[test]
fn each_row_comes_once_while_rows_are_written_and_pruned() {
    for seed in 1..=64_u64 {
        let mut random = Seeded(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15));
        let log = log();
        let (from, to) = if random.below(2) == 0 {
            (i64::MIN, i64::MAX)
        } else {
            (40, 160)
        };
        let client: Option<IpAddr> = (random.below(2) == 0).then(|| A.parse().unwrap());
        let aaaa = random.below(3) == 0;
        // No name, one of the four names alone, or the subtree of `example.`.
        let named = random.below(6);
        let zone = Name::from_text("example.").unwrap();
        let name = match named {
            0..=3 => {
                let text = NAMES[usize::try_from(named).unwrap()].unwrap();
                Some(NameFilter::exact(&Name::from_text(text).unwrap()))
            }
            4 => NameFilter::subtree(&zone),
            _ => None,
        };
        // No part, or one of a few, which `str::contains` checks on the name of each row.
        let part = PARTS[usize::try_from(random.below(7)).unwrap()];
        let filter = Filter {
            name,
            name_contains: NamePart::new(part),
            client,
            qtype: Values::new(vec![28]).filter(|_| aaaa),
            ..Filter::default()
        };
        // Low, so that walks stop at the bound as well as at `limit`.
        let bound = Bound {
            first: 1,
            step: usize::try_from(random.below(3) + 1).unwrap(),
            most: usize::try_from(random.below(8) + 1).unwrap(),
            window: 0,
        };
        let matches = |at: i64, row_client: &str| {
            let place = at.rem_euclid(5);
            (from..=to).contains(&at)
                && client.is_none_or(|asked| asked.to_string() == row_client)
                && (!aaaa || at % 3 == 0)
                && match named {
                    0..=3 => place == i64::try_from(named).unwrap(),
                    4 => place <= 1,
                    _ => true,
                }
                && (part.is_empty()
                    || NAMES[usize::try_from(place).unwrap()]
                        .is_some_and(|name| name.contains(part)))
        };
        let mut alive: BTreeMap<i64, (i64, &str)> = BTreeMap::new();
        let write = |random: &mut Seeded, alive: &mut BTreeMap<i64, (i64, &str)>| {
            let count = random.below(4) + 1;
            let rows: Vec<(i64, &str)> = (0..count)
                .map(|_| (random.at(), if random.below(2) == 0 { A } else { B }))
                .collect();
            for (id, row) in log.write(&rows).into_iter().zip(rows) {
                alive.insert(id, row);
            }
        };
        for _ in 0..random.below(8) {
            write(&mut random, &mut alive);
        }
        let read = |cursor: Cursor, random: &mut Seeded, alive: &BTreeMap<i64, (i64, &str)>| {
            let limit = usize::try_from(random.below(5) + 1).unwrap();
            let page = log
                .reader
                .bounded(from, to, &filter, cursor, limit, bound)
                .unwrap();
            for logged in &page.rows {
                let (at, row_client) = alive[&logged.id];
                assert_eq!(logged.row.at, at, "seed {seed}");
                assert!(
                    matches(at, row_client),
                    "seed {seed}: {} does not match",
                    logged.id
                );
            }
            let order: Vec<(i64, i64)> = page.rows.iter().map(|l| (l.row.at, l.id)).collect();
            assert!(
                order.windows(2).all(|pair| pair[0] > pair[1]),
                "seed {seed}: {order:?}"
            );
            let newest = alive.keys().next_back().copied().unwrap_or(0);
            assert_eq!(page.caught_up, page.after >= newest, "seed {seed}");
            page
        };

        let first = read(Cursor::Newest, &mut random, &alive);
        let ceiling = first.after;
        let mut older: Vec<(i64, i64)> = Vec::new();
        let mut newer: Vec<i64> = Vec::new();
        older.extend(first.rows.iter().map(|l| (l.row.at, l.id)));
        let (mut before, mut after) = (first.before, first.after);
        let mut step = 0;
        while step < 60
            || before.is_some()
            || after < alive.keys().next_back().copied().unwrap_or(0)
        {
            step += 1;
            // Past the writes, each read moves a walk by a row at least, so it ends.
            assert!(step < 1000, "seed {seed}: the walks did not end");
            match (step < 60).then(|| random.below(4)) {
                Some(0) => write(&mut random, &mut alive),
                Some(1) if !alive.is_empty() => {
                    let skip = usize::try_from(random.below(alive.len() as u64)).unwrap();
                    let id = *alive.keys().nth(skip).unwrap();
                    log.prune(id);
                    alive.remove(&id);
                }
                Some(2) | None if before.is_some() => {
                    let position = before.unwrap();
                    let page = read(Cursor::Before(position), &mut random, &alive);
                    for logged in &page.rows {
                        assert!(
                            logged.id <= ceiling,
                            "seed {seed}: {} past the ceiling",
                            logged.id
                        );
                        assert!(
                            (logged.row.at, logged.id) < (position.at, position.id),
                            "seed {seed}"
                        );
                    }
                    older.extend(page.rows.iter().map(|l| (l.row.at, l.id)));
                    before = page.before;
                }
                _ => {
                    let page = read(Cursor::After(after), &mut random, &alive);
                    assert!(ids(&page).iter().all(|&id| id > after), "seed {seed}");
                    newer.extend(ids(&page));
                    after = page.after;
                }
            }
        }

        assert!(
            older.windows(2).all(|pair| pair[0] > pair[1]),
            "seed {seed}: {older:?}"
        );
        let older: BTreeSet<i64> = older.into_iter().map(|(_, id)| id).collect();
        let newer_set: BTreeSet<i64> = newer.iter().copied().collect();
        assert_eq!(
            newer_set.len(),
            newer.len(),
            "seed {seed}: a newer row came twice"
        );
        assert!(older.is_disjoint(&newer_set), "seed {seed}");
        for (&id, &(at, row_client)) in &alive {
            if matches(at, row_client) {
                let walk = if id <= ceiling { &older } else { &newer_set };
                assert!(walk.contains(&id), "seed {seed}: row {id} never came");
            }
        }
    }
}

const ORDERS: [Order; 4] = [
    Order::NEWEST_FIRST,
    Order {
        sort: Sort::Time,
        direction: Direction::Ascending,
    },
    Order {
        sort: Sort::Duration,
        direction: Direction::Descending,
    },
    Order {
        sort: Sort::Duration,
        direction: Direction::Ascending,
    },
];

/// The key of a row in `order`, written apart from the code, from what the test wrote.
fn key_of(order: Order, at: i64, elapsed_us: i64, id: i64) -> (i64, i64, i64) {
    match order.sort {
        Sort::Time => (at, at, id),
        Sort::Duration => (elapsed_us, at, id),
    }
}

/// Whether `pair` runs strictly in `order`.
fn runs(order: Order, pair: &[(i64, i64, i64)]) -> bool {
    match order.direction {
        Direction::Descending => pair[0] > pair[1],
        Direction::Ascending => pair[0] < pair[1],
    }
}

impl Log {
    /// Write one batch of `(at, client, elapsed_us)`, and answer the ids that it took. The name
    /// of a row is `NAMES[at % 5]`, as for [`Log::write`].
    fn write_timed(&self, rows: &[(i64, &str, u64)]) -> Vec<i64> {
        let rows: Vec<QueryRow> = rows
            .iter()
            .map(|&(at, client, elapsed_us)| {
                t::row(QueryFacts {
                    client: Some(client.parse().unwrap()),
                    name: (NAMES[usize::try_from(at.rem_euclid(5)).unwrap()].map(str::to_string))
                        .as_deref()
                        .map(t::name),
                    elapsed: std::time::Duration::from_micros(elapsed_us),
                    ..t::facts(at, if at % 3 == 0 { 28 } else { 1 }, 0, Source::Forwarded)
                })
            })
            .collect();
        write_batch(&self.writer, &rows, &self.privacy, &Live::default()).unwrap();
        let last = self.writer.last_insert_rowid();
        let first = last - i64::try_from(rows.len()).unwrap() + 1;
        (first..=last).collect()
    }

    fn walk(&self, order: Order, cursor: Cursor, filter: &Filter, bound: Bound) -> Page {
        self.reader
            .walked(
                Range {
                    from: i64::MIN,
                    to: i64::MAX,
                },
                filter,
                order,
                cursor,
                3,
                bound,
            )
            .unwrap()
    }
}

/// In each of the four orders, under filters of the client, the type and the name, the subtree
/// among them, the pages of one walk, put end to end, are the rows that match,
/// sorted by the key of the order, ties and all, with none left out and none twice. Where rows
/// land and go between the pages, each row still comes once, in order, under the ceiling, and
/// every row that matches and outlives the walk comes. The durations are few, so most keys tie on
/// their first part, and the bound is low, so walks stop at it as well as at `limit`. Break: order
/// a duration walk by `elapsed_us, id`, and the ties come in the wrong order. Start an ascending
/// walk at the top, and it gives no row.
#[test]
fn each_order_gives_every_row_once_in_its_order() {
    for seed in 1..=96_u64 {
        let mut random = Seeded(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15));
        let order = ORDERS[usize::try_from(seed % 4).unwrap()];
        let moving = seed % 8 >= 4;
        let log = log();
        let (from, to) = if random.below(2) == 0 {
            (i64::MIN, i64::MAX)
        } else {
            (40, 160)
        };
        let client: Option<IpAddr> = (random.below(3) == 0).then(|| A.parse().unwrap());
        let aaaa = random.below(3) == 0;
        // No name, one of the four names alone, or the subtree of `example.`.
        let named = random.below(6);
        let zone = Name::from_text("example.").unwrap();
        let name = match named {
            0..=3 => {
                let text = NAMES[usize::try_from(named).unwrap()].unwrap();
                Some(NameFilter::exact(&Name::from_text(text).unwrap()))
            }
            4 => NameFilter::subtree(&zone),
            _ => None,
        };
        // No part, or one of a few, which `str::contains` checks on the name of each row.
        let part = PARTS[usize::try_from(random.below(7)).unwrap()];
        let filter = Filter {
            name,
            name_contains: NamePart::new(part),
            client,
            qtype: Values::new(vec![28]).filter(|_| aaaa),
            ..Filter::default()
        };
        // The window is low too, so a page reads a range whole or walks the duration index, by
        // the count of its range, and the next page can take the other way.
        let most = usize::try_from(random.below(8) + 1).unwrap();
        let bound = Bound {
            first: 1,
            step: usize::try_from(random.below(3) + 1).unwrap(),
            most,
            window: usize::try_from(random.below(5)).unwrap().min(most / 2),
        };
        let matches = |&(at, row_client, _): &(i64, &str, u64)| {
            let place = at.rem_euclid(5);
            (from..=to).contains(&at)
                && client.is_none_or(|asked| asked.to_string() == row_client)
                && (!aaaa || at % 3 == 0)
                && match named {
                    0..=3 => place == i64::try_from(named).unwrap(),
                    4 => place <= 1,
                    _ => true,
                }
                && (part.is_empty()
                    || NAMES[usize::try_from(place).unwrap()]
                        .is_some_and(|name| name.contains(part)))
        };
        let mut alive: BTreeMap<i64, (i64, &str, u64)> = BTreeMap::new();
        let write = |random: &mut Seeded, alive: &mut BTreeMap<i64, (i64, &str, u64)>| {
            let rows: Vec<(i64, &str, u64)> = (0..random.below(6) + 1)
                .map(|_| {
                    let client = if random.below(2) == 0 { A } else { B };
                    (random.at(), client, random.below(4) * 1000)
                })
                .collect();
            for (id, row) in log.write_timed(&rows).into_iter().zip(rows) {
                alive.insert(id, row);
            }
        };
        for _ in 0..random.below(10) + 1 {
            write(&mut random, &mut alive);
        }
        let key = |id: i64, &(at, _, elapsed): &(i64, &str, u64)| {
            key_of(order, at, i64::try_from(elapsed).unwrap(), id)
        };
        let mut reference: Vec<(i64, i64, i64)> = alive
            .iter()
            .filter(|(_, row)| matches(row))
            .map(|(&id, row)| key(id, row))
            .collect();
        reference.sort_unstable();
        if order.direction == Direction::Descending {
            reference.reverse();
        }

        let mut walked: Vec<(i64, i64, i64)> = Vec::new();
        let mut cursor = Cursor::Newest;
        let mut ceiling = None;
        for step in 0.. {
            assert!(step < 2000, "seed {seed}: the walk did not end");
            if moving && step < 40 {
                match random.below(3) {
                    0 => write(&mut random, &mut alive),
                    1 if !alive.is_empty() => {
                        let skip = usize::try_from(random.below(alive.len() as u64)).unwrap();
                        let id = *alive.keys().nth(skip).unwrap();
                        log.prune(id);
                        alive.remove(&id);
                    }
                    _ => {}
                }
            }
            let limit = usize::try_from(random.below(4) + 1).unwrap();
            let page = log
                .reader
                .walked(Range { from, to }, &filter, order, cursor, limit, bound)
                .unwrap();
            let ceiling = *ceiling.get_or_insert(page.after);
            let keys: Vec<(i64, i64, i64)> = page
                .rows
                .iter()
                .map(|logged| {
                    let row = &alive[&logged.id];
                    assert!(matches(row), "seed {seed}: {} does not match", logged.id);
                    assert!(logged.id <= ceiling, "seed {seed}: past the ceiling");
                    key(logged.id, row)
                })
                .collect();
            assert!(keys.windows(2).all(|pair| runs(order, pair)), "seed {seed}");
            walked.extend(keys);
            match page.before {
                Some(position) => {
                    assert_eq!(position.order, order, "seed {seed}");
                    cursor = Cursor::Before(position);
                }
                None => break,
            }
        }

        assert!(
            walked.windows(2).all(|pair| runs(order, pair)),
            "seed {seed}: {walked:?}"
        );
        if moving {
            let came: BTreeSet<i64> = walked.iter().map(|key| key.2).collect();
            let ceiling = ceiling.unwrap();
            for (&id, row) in &alive {
                if matches(row) && id <= ceiling {
                    assert!(came.contains(&id), "seed {seed}: row {id} never came");
                }
            }
        } else {
            assert_eq!(walked, reference, "seed {seed}: {order:?}");
        }
    }
}

/// A position read under another order is refused, both ways, because its place means nothing
/// there. Break: drop the check, and the newest-first position walks the duration index from the
/// time of a row.
#[test]
fn a_position_of_another_order_is_refused() {
    let log = log();
    log.write_timed(&[(10, A, 5), (20, A, 7)]);
    let bound = super::BOUND;
    let newest = log.walk(
        Order::NEWEST_FIRST,
        Cursor::Newest,
        &Filter::default(),
        bound,
    );
    assert_eq!(ids(&newest), [2, 1]);
    let slow = ORDERS[2];
    let held = Position::newest_first(20, 2, 2);
    for (order, position) in [
        (slow, held),
        (
            Order::NEWEST_FIRST,
            Position {
                order: slow,
                value: 7,
                ..held
            },
        ),
    ] {
        let refused = log.reader.sorted(
            i64::MIN,
            i64::MAX,
            &Filter::default(),
            order,
            Cursor::Before(position),
            10,
        );
        assert!(
            matches!(&refused, Err(StoreError::Refused { problem }) if problem.contains("order")),
            "{refused:?}"
        );
    }
}

/// A duration walk counts the entries that it reads outside the range too, and each page that
/// stops at the bound moves the walk past them. So a walk of `before` cursors through 300 slow
/// rows outside the range, ten pages with no row, reaches the three fast rows inside it, gives each
/// once, and ends. Break: answer the cursor at the start of the step where the bound stops it, and
/// the walk never ends.
#[test]
fn a_walk_past_rows_outside_the_range_reaches_the_rows_inside_it() {
    let log = log();
    let outside: Vec<(i64, &str, u64)> = (0..300).map(|n| (5000 + n, A, 900_000)).collect();
    log.write_timed(&outside);
    let inside = log.write_timed(&[(100, A, 30), (101, B, 20), (102, A, 20)]);
    let bound = Bound {
        first: 4,
        step: 16,
        most: 32,
        // No range is read whole, so the walk goes along the duration index.
        window: 0,
    };
    let range = Range { from: 0, to: 1000 };
    let mut cursor = Cursor::Newest;
    let (mut came, mut empty) = (Vec::new(), 0);
    for step in 0.. {
        assert!(step < 100, "the walk did not end");
        let page = log
            .reader
            .walked(range, &Filter::default(), ORDERS[2], cursor, 10, bound)
            .unwrap();
        if page.rows.is_empty() {
            empty += 1;
        }
        came.extend(ids(&page));
        match page.before {
            Some(position) => cursor = Cursor::Before(position),
            None => break,
        }
    }
    assert_eq!(came, [inside[0], inside[2], inside[1]]);
    assert!(empty >= 300 / 32, "{empty} empty pages");
}

/// A newer read takes the same rows in every order, the rows past its `id`, and puts them on the
/// page in that order. Break: walk the newer read along the index of the order, and the rows of a
/// duration order come by duration from the start.
#[test]
fn a_newer_read_takes_the_same_rows_in_every_order() {
    let log = log();
    log.write_timed(&[(30, A, 9), (10, B, 1), (20, A, 5), (20, B, 5)]);
    let mut sets = Vec::new();
    for order in ORDERS {
        let page = log.walk(order, Cursor::After(1), &Filter::default(), super::BOUND);
        assert_eq!(page.after, 4);
        let keys: Vec<(i64, i64, i64)> = page
            .rows
            .iter()
            .map(|l| {
                key_of(
                    order,
                    l.row.at,
                    i64::try_from(l.row.elapsed_us).unwrap(),
                    l.id,
                )
            })
            .collect();
        assert!(keys.windows(2).all(|pair| runs(order, pair)), "{order:?}");
        let mut set = ids(&page);
        set.sort_unstable();
        sets.push(set);
    }
    assert!(sets.iter().all(|set| set == &[2, 3, 4]), "{sets:?}");
}

/// The duration walk reads `queries_by_duration` as a range of its key, and the oldest-first walk
/// reads the index of its filter, each with no sort. Break: leave `at` out of the index, and the
/// rows of a step need a sort by the key. Compare the key column by column, and the position is
/// no range. Drop `COLLATE BINARY` from `ID`, and the range stops before the rowid.
#[test]
fn each_sorted_walk_reads_along_its_index() {
    let log = log();
    let plan = |sql: String| -> String {
        let mut explained = log
            .reader
            .connection
            .prepare(&format!("EXPLAIN QUERY PLAN {sql}"))
            .unwrap();
        let count = explained.parameter_count();
        explained
            .query_map(rusqlite::params_from_iter(vec![0_i64; count]), |row| {
                row.get::<_, String>(3)
            })
            .unwrap()
            .map(Result::unwrap)
            .collect::<Vec<String>>()
            .join("; ")
    };
    let range = Range { from: 0, to: 0 };
    let far = Some(Edge {
        value: 0,
        at: 0,
        id: 0,
    });
    let client = Filter {
        client: Some(A.parse().unwrap()),
        ..Filter::default()
    };
    let name = Filter {
        name: Some(NameFilter::exact(&Name::from_text("example.").unwrap())),
        ..Filter::default()
    };
    for (order, filter, index) in [
        (ORDERS[1], Filter::default(), "queries_by_time"),
        // No index holds a client or a name, so their walks read along the time.
        (ORDERS[1], client.clone(), "queries_by_time"),
        (ORDERS[1], name.clone(), "queries_by_time"),
        (ORDERS[2], name, "queries_by_duration"),
        (ORDERS[2], Filter::default(), "queries_by_duration"),
        (ORDERS[3], client, "queries_by_duration"),
    ] {
        let walk = Walk::Older(Position {
            order,
            ..Position::newest_first(0, 0, 0)
        });
        // How many ends of each read seek on the key: by duration, and by time, whose rows with
        // no far end still stop at `to` as a comparison of row values.
        for ((duration, time), sql) in [
            ((2, 2), between(walk, far, range, &filter).text),
            ((1, 2), between(walk, None, range, &filter).text),
            ((1, 1), edge(walk, range, 64).text),
        ] {
            let plan = plan(sql);
            // The rows of a step between two ends seek on both: the position and the far end,
            // each on every part of the key, the rowid too.
            let (key, bounds) = match order.sort {
                Sort::Duration => ("(elapsed_us,at,rowid)", duration),
                Sort::Time => ("(at,rowid)", time),
            };
            assert_eq!(plan.matches(key).count(), bounds, "{plan}");
            assert!(plan.contains(index), "{order:?}: {plan}");
            assert!(!plan.contains("TEMP B-TREE"), "{order:?}: {plan}");
        }
    }
}

/// A duration sort reads a range whole where `queries_by_time` holds `window` entries of it
/// or fewer, so the first page is full at once. One entry more, and it walks the duration index
/// from the slowest row, past the 300 slow rows outside the range, with an empty page, and the
/// count is charged to its bound. Break: count with `<` in place of `<=`, and the first case
/// walks the index. Charge nothing for the count, and the walk reads 64 entries.
#[test]
fn a_small_range_is_read_whole_and_a_larger_one_walks_the_index() {
    let bound = Bound {
        first: 4,
        step: 16,
        most: 64,
        window: 16,
    };
    for inside in [16, 17] {
        let log = log();
        let outside: Vec<(i64, &str, u64)> = (0..300).map(|n| (5000 + n, A, 900_000)).collect();
        log.write_timed(&outside);
        let rows: Vec<(i64, &str, u64)> = (0..inside)
            .map(|n| (100 + n, A, u64::try_from(n % 4).unwrap()))
            .collect();
        let written = log.write_timed(&rows);
        let range = Range { from: 0, to: 1000 };
        let page = log
            .reader
            .walked(
                range,
                &Filter::default(),
                ORDERS[2],
                Cursor::Newest,
                20,
                bound,
            )
            .unwrap();
        if inside == 16 {
            let mut keys: Vec<(u64, i64, i64)> = rows
                .iter()
                .zip(&written)
                .map(|(&(at, _, elapsed), &id)| (elapsed, at, id))
                .collect();
            keys.sort_unstable_by(|a, b| b.cmp(a));
            let want: Vec<i64> = keys.iter().map(|key| key.2).collect();
            assert_eq!((ids(&page), page.before), (want, None));
        } else {
            assert!(page.rows.is_empty(), "{:?}", page.rows);
            // The count read 17 entries, so the walk reads 47 of the 64: from id 300 to 254.
            assert_eq!(page.before.map(|position| position.id), Some(254));
        }
    }
}

/// Where `subtree` passes over rows that SQL kept, the window runs again past the last row it
/// read, and where the bound leaves no room for that, the page stops there with a cursor. Either
/// way the walk gives each row under the zone once, in order. The range counts 6 entries, so a
/// bound of 18 has room for a second read and 17 has not: the first page stops at the second or
/// the fourth row passed over, with no row. Break: start the next run at `start` again, and the
/// walk gives no row; answer the end where the run was cut, and it gives none either; refuse a
/// read that fills the bound exactly, and the bound of 18 stops after one read.
#[test]
fn a_window_runs_again_past_the_rows_that_subtree_passes_over() {
    let filter = Filter {
        name: NameFilter::subtree(&Name::from_text("example.").unwrap()),
        ..Filter::default()
    };
    // `a\.example.` at 2, 7, 12 and 17 is the slowest and not under the zone. `www.example.`
    // at 1 and 6 is.
    // The ids of the slow rows run 1 to 4, oldest first, so the walk passes over 4 and 3 first.
    for (most, stops, first_stop) in [(64, false, 6), (18, true, 1), (17, true, 3)] {
        let log = log();
        let rows: Vec<(i64, &str, u64)> = [2, 7, 12, 17]
            .map(|at| (at, A, 900))
            .into_iter()
            .chain([(1, A, 10), (6, A, 10)])
            .collect();
        let written = log.write_timed(&rows);
        let bound = Bound {
            first: 1,
            step: 4,
            most,
            window: 16,
        };
        let range = Range { from: 0, to: 100 };
        let (mut came, mut empty, mut cursor) = (Vec::new(), 0, Cursor::Newest);
        for step in 0.. {
            assert!(step < 20, "the walk did not end");
            let page = log
                .reader
                .walked(range, &filter, ORDERS[2], cursor, 1, bound)
                .unwrap();
            if step == 0 {
                let stop = page.before.map(|position| position.id);
                assert_eq!(stop, Some(written[first_stop - 1]), "most {most}");
            }
            empty += usize::from(page.rows.is_empty());
            came.extend(page.rows.iter().map(|logged| logged.id));
            match page.before {
                Some(position) => cursor = Cursor::Before(position),
                None => break,
            }
        }
        assert_eq!(came, [written[5], written[4]], "most {most}");
        assert_eq!(empty > 0, stops, "most {most}");
    }
}

/// The count of a small range reads the index of its filter alone, and the read of the range walks
/// that index too and sorts what it finds, each on the key of the index and both ends of the range.
/// Break: count `FROM queries` with no index named, and SQLite can read the table; write `+at` in
/// either, and the range is no longer a seek.
#[test]
fn a_small_range_is_counted_and_read_along_its_index() {
    let log = log();
    let plan = |sql: super::Sql| -> String {
        let mut explained = log
            .reader
            .connection
            .prepare(&format!("EXPLAIN QUERY PLAN {}", sql.text))
            .unwrap();
        explained
            .query_map(rusqlite::params_from_iter(&sql.values), |row| {
                row.get::<_, String>(3)
            })
            .unwrap()
            .map(Result::unwrap)
            .collect::<Vec<String>>()
            .join("; ")
    };
    let range = Range { from: 0, to: 0 };
    let client = Filter {
        client: Some(A.parse().unwrap()),
        ..Filter::default()
    };
    let name = Filter {
        name: Some(NameFilter::exact(&Name::from_text("example.").unwrap())),
        ..Filter::default()
    };
    let start = Position {
        order: ORDERS[2],
        ..Position::newest_first(0, 0, 0)
    };
    // Each seeks both ends of the range in `queries_by_time`, so neither reads past it. No index
    // holds a client or a name, so their filters read the same entries.
    for (filter, seek) in [
        (Filter::default(), "queries_by_time (at>? AND at<?)"),
        (client, "queries_by_time (at>? AND at<?)"),
        (name, "queries_by_time (at>? AND at<?)"),
    ] {
        let counted = plan(window_count(range, 16));
        assert!(
            counted.contains(&format!("SEARCH queries USING COVERING INDEX {seek}")),
            "{counted}"
        );
        let read = plan(window_rows(start, range, &filter, 4));
        assert!(
            read.contains(&format!("SEARCH queries USING INDEX {seek}")),
            "{read}"
        );
    }
}

/// One walk that reads its range whole, then walks the index, then reads the range whole again:
/// a row written above the ceiling takes the count past the window, and two prunes take it back
/// under. The pages give the rows of the reference, in order, and never the late row, which sorts
/// after the walk's place. Break: leave the ceiling out of the whole read, and the third page
/// gives the late row.
#[test]
fn a_walk_switches_between_the_two_reads_and_keeps_its_ceiling() {
    let log = log();
    let bound = Bound {
        first: 1,
        step: 2,
        most: 64,
        window: 8,
    };
    let range = Range { from: 0, to: 1000 };
    let filter = Filter::default();
    // Eight rows, from 80 µs down to 10 µs.
    let rows: Vec<(i64, &str, u64)> = (0..8_u64)
        .map(|n| (100 + i64::try_from(n).unwrap(), A, 80 - 10 * n))
        .collect();
    let written = log.write_timed(&rows);
    let walk = |cursor| {
        log.reader
            .walked(range, &filter, ORDERS[2], cursor, 2, bound)
            .unwrap()
    };
    let counted = || log.reader.counted(range, bound.window).unwrap();

    assert_eq!(counted(), 8, "the first page reads the range whole");
    let first = walk(Cursor::Newest);
    let ceiling = first.after;
    // The fastest row, above the ceiling.
    let late = log.write_timed(&[(107, A, 5)])[0];
    assert_eq!(counted(), 9, "the second page walks the index");
    let second = walk(Cursor::Before(first.before.unwrap()));
    log.prune(written[5]);
    log.prune(written[6]);
    assert_eq!(counted(), 7, "the third page reads the range whole again");
    let third = walk(Cursor::Before(second.before.unwrap()));
    assert_eq!(third.before, None);

    let came: Vec<i64> = [&first, &second, &third]
        .into_iter()
        .flat_map(ids)
        .collect();
    let want = [0, 1, 2, 3, 4, 7].map(|n| written[n]);
    assert_eq!(came, want);
    assert!(
        came.iter().all(|&id| id <= ceiling && id != late),
        "{came:?}"
    );
}

/// The filters of the tests of the places, each alone and in the pairs that matter. Each one
/// matches no row of the log of [`Log::write`] where it can, so a read that scans reads its bound.
fn place_filters() -> [(&'static str, Filter); 14] {
    let name = |text: &str| Some(NameFilter::exact(&Name::from_text(text).unwrap()));
    let none = Filter::default();
    [
        ("none", none.clone()),
        (
            "name",
            Filter {
                name: name("absent."),
                ..none.clone()
            },
        ),
        (
            "client",
            Filter {
                client: Some(C.parse().unwrap()),
                ..none.clone()
            },
        ),
        (
            "name with client",
            Filter {
                name: name("example."),
                client: Some(C.parse().unwrap()),
                ..none.clone()
            },
        ),
        (
            "client with qtype",
            Filter {
                client: Some(A.parse().unwrap()),
                qtype: Values::new(vec![99]),
                ..none.clone()
            },
        ),
        (
            "subtree",
            Filter {
                name: NameFilter::subtree(&Name::from_text("zz.").unwrap()),
                ..none.clone()
            },
        ),
        (
            "name_contains",
            Filter {
                name_contains: NamePart::new("zz"),
                ..none.clone()
            },
        ),
        (
            "qtype",
            Filter {
                qtype: Values::new(vec![99]),
                ..none.clone()
            },
        ),
        (
            "rcode",
            Filter {
                rcode: Values::new(vec![2]),
                ..none.clone()
            },
        ),
        (
            "failure",
            Filter {
                failure: Some(true),
                ..none.clone()
            },
        ),
        (
            "source",
            Filter {
                source: Values::new(vec![Source::Blocked]),
                ..none.clone()
            },
        ),
        (
            "policy",
            Filter {
                policy: Values::new(vec![crate::PolicyState::Bypassed]),
                ..none.clone()
            },
        ),
        (
            "group",
            Filter {
                group: Some("nobody".to_string()),
                ..none.clone()
            },
        ),
        (
            "client_name",
            Filter {
                client_name: Some("nobody".to_string()),
                ..none
            },
        ),
    ]
}

/// An address that no row of the tests holds.
const C: &str = "192.0.2.3";

/// Which reads take a place, by the table of `Filter::scans`: each cursor, a `before` with a
/// ceiling at, below and far above the rows, each sort and direction, each filter, and the ranges
/// that the newer walk reads on its rows. Breaks: judge `name` alone or `client` alone by an index
/// that the file no longer holds, judge `name` with `client` by its name, a
/// duration sort as a time sort, a `before` as the first page, the `after` of `client` as cheap,
/// or `from` past 0 as no range, and a row fails.
#[test]
fn which_reads_take_a_place() {
    let before = |order, ceiling| {
        Cursor::Before(Position {
            order,
            ..Position::newest_first(50, 51, ceiling)
        })
    };
    for (label, filter) in place_filters() {
        // No index holds a name or a client, so only the read with no filter reads its index alone.
        let keyed = label == "none";
        for order in ORDERS {
            for cursor in [
                Cursor::Newest,
                before(order, 99),
                before(order, 1),
                before(order, i64::MAX),
            ] {
                let scans = match (cursor, order.sort) {
                    (Cursor::Newest, Sort::Time) => !keyed,
                    _ => true,
                };
                for (from, to) in [(0, i64::MAX), (50, 60), (i64::MIN, -1)] {
                    assert_eq!(
                        filter.scans(from, to, order, cursor),
                        scans,
                        "{label}, {order:?}, {cursor:?}, {from}..={to}"
                    );
                }
            }
            for after in [0, 50, i64::MAX] {
                for (from, to, cheap) in [
                    (0, i64::MAX, true),
                    (i64::MIN, i64::MAX, true),
                    (1, i64::MAX, false),
                    (0, i64::MAX - 1, false),
                    (0, 5, false),
                ] {
                    assert_eq!(
                        filter.scans(from, to, order, Cursor::After(after)),
                        !(cheap && label == "none"),
                        "{label}, {order:?}, after {after}, {from}..={to}"
                    );
                }
            }
        }
    }
}

/// The work of one page in operations of SQLite, every statement of it counted.
fn work(log: &mut Log, read: (i64, i64, &Filter, Order, Cursor)) -> u64 {
    let (from, to, filter, order, cursor) = read;
    work_of(log, |log| {
        log.reader
            .sorted(from, to, filter, order, cursor, 10)
            .unwrap();
    })
}

/// The work of `read` in operations of SQLite on the connection of the reader.
fn work_of(log: &mut Log, read: impl FnOnce(&Log)) -> u64 {
    let counted = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
    let sink = std::sync::Arc::clone(&counted);
    crate::guard::put_handler(&mut log.reader.connection, 1, move || {
        sink.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        false
    })
    .unwrap();
    read(log);
    log.reader
        .connection
        .progress_handler(1, None::<fn() -> bool>)
        .unwrap();
    counted.load(std::sync::atomic::Ordering::Relaxed)
}

/// Each read that `Filter::scans` lets go with no place does the work of its own rows, the same
/// in a log four times larger: the newest page in both directions, a range, the keyed filters
/// with rows and with none, and `after` with no condition, from 0, from past the sequence and by
/// duration. Each read that it names, on a filter that matches no row or a ceiling below every
/// row, does work that grows with the log. A deep page of a walk that the console made is cheap,
/// but its `before` comes from the caller, so it takes a place too. So the
/// rule follows the SQL of each walk. Every row has its own time:
/// `a_deep_page_in_one_millisecond_reads_only_its_rows` tests rows of one millisecond. Breaks:
/// seek the newer walk by time, or judge `name` with `client`, `client` by duration, a `before`,
/// or the `after` of a `client` as cheap, and a row fails.
#[test]
fn reads_with_no_place_do_the_work_of_their_rows() {
    let mut log = log();
    let rows = |from: i64, to: i64| -> Vec<(i64, &str)> {
        (from..to)
            .map(|at| (at, if at % 2 == 0 { A } else { B }))
            .collect()
    };
    let name = |text: &str| Some(NameFilter::exact(&Name::from_text(text).unwrap()));
    let none = Filter::default();
    let some_name = Filter {
        name: name("example."),
        ..none.clone()
    };
    let some_client = Filter {
        client: Some(A.parse().unwrap()),
        ..none.clone()
    };
    let [_, no_name, no_client, ..] = place_filters().map(|(_, filter)| filter);
    let rcode = Filter {
        rcode: Values::new(vec![2]),
        ..none.clone()
    };
    let name_with_client = Filter {
        client: Some(C.parse().unwrap()),
        ..some_name.clone()
    };
    /// What a read costs: no place and the work of its rows, a place and the work of its rows
    /// (a deep page of a walk that the console made), or a place and work that grows.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Cost {
        Free,
        Held,
        Grows,
    }
    let [newest, oldest, slowest, _] = ORDERS;
    let deep = |order, last: i64| {
        Cursor::Before(Position {
            order,
            ..Position::newest_first(last / 2, last / 2 + 1, last + 1)
        })
    };
    // Each read, for a log whose last row is at `last`, with id `last + 1`.
    let reads = |last: i64| {
        let all = (0, i64::MAX);
        vec![
            ("newest", all, &none, newest, Cursor::Newest, Cost::Free),
            // No index holds a name or a client: a read of one that the log holds reads about its
            // own rows along the time, and one that it does not reads up to the bound.
            ("name", all, &some_name, newest, Cursor::Newest, Cost::Held),
            (
                "absent name",
                all,
                &no_name,
                newest,
                Cursor::Newest,
                Cost::Grows,
            ),
            (
                "client",
                all,
                &some_client,
                newest,
                Cursor::Newest,
                Cost::Held,
            ),
            (
                "absent client",
                all,
                &no_client,
                newest,
                Cursor::Newest,
                Cost::Grows,
            ),
            (
                "client, oldest first",
                all,
                &some_client,
                oldest,
                Cursor::Newest,
                Cost::Held,
            ),
            ("deep", all, &none, newest, deep(newest, last), Cost::Held),
            (
                "deep, oldest first",
                all,
                &none,
                oldest,
                deep(oldest, last),
                Cost::Held,
            ),
            (
                "deep client",
                all,
                &some_client,
                newest,
                deep(newest, last),
                Cost::Held,
            ),
            (
                "a range",
                (last / 2, last / 2 + 100),
                &none,
                newest,
                Cursor::Newest,
                Cost::Free,
            ),
            ("after 0", all, &none, newest, Cursor::After(0), Cost::Free),
            (
                "after past the sequence",
                all,
                &none,
                newest,
                Cursor::After(1 << 40),
                Cost::Free,
            ),
            (
                "after, by duration",
                all,
                &none,
                slowest,
                Cursor::After(0),
                Cost::Free,
            ),
            ("rcode", all, &rcode, newest, Cursor::Newest, Cost::Grows),
            (
                "name with client",
                all,
                &name_with_client,
                newest,
                Cursor::Newest,
                Cost::Grows,
            ),
            (
                "by duration",
                all,
                &none,
                slowest,
                Cursor::Newest,
                Cost::Grows,
            ),
            (
                "client by duration",
                all,
                &some_client,
                slowest,
                Cursor::Newest,
                Cost::Grows,
            ),
            (
                "after, absent name",
                all,
                &no_name,
                newest,
                Cursor::After(0),
                Cost::Grows,
            ),
            (
                "after, absent client",
                all,
                &no_client,
                newest,
                Cursor::After(0),
                Cost::Grows,
            ),
            (
                "after, from",
                (last + 1, i64::MAX),
                &none,
                newest,
                Cursor::After(0),
                Cost::Grows,
            ),
            (
                "after, to",
                (i64::MIN, -1),
                &none,
                newest,
                Cursor::After(0),
                Cost::Grows,
            ),
            (
                "after past the sequence, rcode",
                all,
                &rcode,
                newest,
                Cursor::After(1 << 40),
                Cost::Grows,
            ),
            (
                "a low ceiling",
                all,
                &none,
                newest,
                Cursor::Before(Position::newest_first(last, last + 1, 1)),
                Cost::Grows,
            ),
            // A walk oldest first that reaches the rows written since its first page, and a cursor
            // made by hand with a ceiling of 0.
            (
                "oldest first past the ceiling",
                all,
                &none,
                oldest,
                Cursor::Before(Position {
                    order: oldest,
                    ..Position::newest_first(last / 2, last / 2 + 1, last / 2 + 1)
                }),
                Cost::Grows,
            ),
            (
                "a ceiling of 0",
                all,
                &none,
                newest,
                Cursor::Before(Position::newest_first(i64::MAX, i64::MAX, 0)),
                Cost::Grows,
            ),
        ]
    };
    log.write(&rows(0, 2_000));
    let small: Vec<u64> = reads(1_999)
        .into_iter()
        .map(|(_, (from, to), filter, order, cursor, _)| {
            work(&mut log, (from, to, filter, order, cursor))
        })
        .collect();
    log.write(&rows(2_000, 8_000));
    for ((label, (from, to), filter, order, cursor, cost), small) in
        reads(7_999).into_iter().zip(small)
    {
        let place = cost != Cost::Free;
        assert_eq!(filter.scans(from, to, order, cursor), place, "{label}");
        let large = work(&mut log, (from, to, filter, order, cursor));
        if cost == Cost::Grows {
            assert!(
                large >= small * 3,
                "{label}: {small} operations, then {large}"
            );
        } else {
            assert!(
                large <= small * 2,
                "{label}: {small} operations, then {large}"
            );
        }
    }
}

/// A deep page whose place is inside many rows of one millisecond does the same work in 1,000 such
/// rows and in 100,000, in both directions, on each index of the walks, and gives the next rows
/// of the walk past its place. Its place is halfway, so half the rows of that millisecond are
/// above it in the order of the walk. Every row takes the same time too, so the key of the
/// duration sort ties on `elapsed_us` and `at`. Break: bound `at`
/// alone and check `(at < ? OR id < ?)` on each entry, as `older_upper` and `newer_lower` did, or
/// drop `COLLATE BINARY` from `ID`, and the seek passes over every row of the millisecond before
/// the place: the work grows about a hundred times.
#[test]
fn a_deep_page_in_one_millisecond_reads_only_its_rows() {
    const AT: i64 = 100;
    let mut log = log();
    let name = Filter {
        name: Some(NameFilter::exact(&Name::from_text("example.").unwrap())),
        ..Filter::default()
    };
    let client = Filter {
        client: Some(A.parse().unwrap()),
        ..Filter::default()
    };
    let [newest, oldest, slowest, fastest] = ORDERS;
    // `Log::write` gives client `A` to the rows of an odd id here, and every row the name
    // `example.`, because `AT` divides by 5. A window of 0 walks the duration index for any
    // range, as a range of more than `MAX_EXAMINED / 2` rows does.
    let walked = Bound {
        window: 0,
        ..super::BOUND
    };
    /// An index, a filter that walks it, which ids of the log the filter keeps, and two orders.
    type DeepRead = (&'static str, Filter, fn(i64) -> bool, [Order; 2]);
    let reads: [DeepRead; 4] = [
        (
            "queries_by_time",
            Filter::default(),
            |_| true,
            [newest, oldest],
        ),
        // A client and a name walk the time too: no index holds them.
        (
            "queries_by_time, client",
            client,
            |id| id % 2 == 1,
            [newest, oldest],
        ),
        ("queries_by_time, name", name, |_| true, [newest, oldest]),
        (
            "queries_by_duration",
            Filter::default(),
            |_| true,
            [slowest, fastest],
        ),
    ];
    let range = Range {
        from: i64::MIN,
        to: i64::MAX,
    };
    let measure = |log: &mut Log, rows: i64| -> Vec<u64> {
        let place = rows / 2 + 1;
        let mut work_done = Vec::new();
        for (index, filter, keeps, orders) in &reads {
            for order in *orders {
                let cursor = Cursor::Before(Position {
                    order,
                    value: if order.sort == Sort::Time { AT } else { 0 },
                    ..Position::newest_first(AT, place, rows)
                });
                let read = |log: &Log| {
                    log.reader
                        .walked(range, filter, order, cursor, 10, walked)
                        .unwrap()
                };
                let want: Vec<i64> = match order.direction {
                    Direction::Descending => (1..place).rev().filter(|&id| keeps(id)).collect(),
                    Direction::Ascending => (place + 1..=rows).filter(|&id| keeps(id)).collect(),
                };
                assert_eq!(
                    ids(&read(log)),
                    want[..10],
                    "{index}, {order:?}, {rows} rows"
                );
                work_done.push(work_of(log, |log| {
                    read(log);
                }));
            }
        }
        work_done
    };
    let rows = |count: usize| [(AT, A), (AT, B)].repeat(count / 2);
    log.write(&rows(1_000));
    let small = measure(&mut log, 1_000);
    log.write(&rows(99_000));
    let large = measure(&mut log, 100_000);
    let labels = reads
        .iter()
        .flat_map(|(index, _, _, orders)| orders.map(|order| (*index, order.direction)));
    for ((label, small), large) in labels.zip(small).zip(large) {
        assert!(
            small > 0 && large * 10 <= small * 11,
            "{label:?}: {small} operations in 1,000 rows, {large} in 100,000"
        );
    }
}

/// A page with a filter outside the key of its index that matches nothing reads its bound of rows
/// in steps, in 100,000 rows of one millisecond as in 100,000 rows of their own times, in both
/// directions. Each step reads the rows between its two ends, so each far end stops the read of
/// the rows at its place. SQLite checks a bound of row values again on
/// each row that it reads, and the `id` part of that check runs only where `at` ties, so a row of
/// one millisecond costs more: about 1.4 times the work, for the same rows. Break: bound the far
/// end of the rows of either direction by `at` alone and check `id` on each entry, as `rows` did,
/// and each step of that direction reads the rest of the millisecond past its far end: about 18
/// times the work.
#[test]
fn a_page_that_matches_nothing_reads_its_bound_in_one_millisecond() {
    const AT: i64 = 100;
    let nothing = Filter {
        qtype: Values::new(vec![99]),
        ..Filter::default()
    };
    let mut spread = log();
    let times: Vec<(i64, &str)> = (0..100_000)
        .map(|at| (at, if at % 2 == 0 { A } else { B }))
        .collect();
    spread.write(&times);
    let mut tied = log();
    tied.write(&[(AT, A), (AT, B)].repeat(50_000));
    let [newest, oldest, ..] = ORDERS;
    for order in [newest, oldest] {
        let [(spread_work, spread_end), (tied_work, tied_end)] =
            [&mut spread, &mut tied].map(|log| {
                let page = log
                    .reader
                    .sorted(i64::MIN, i64::MAX, &nothing, order, Cursor::Newest, 10)
                    .unwrap();
                assert!(page.rows.is_empty(), "{order:?}");
                let end = page.before.map(|position| position.id);
                (
                    work(log, (i64::MIN, i64::MAX, &nothing, order, Cursor::Newest)),
                    end,
                )
            });
        // Both read the same entries, `MAX_EXAMINED` of them, and stop at the same row.
        assert!(spread_end.is_some() && spread_end == tied_end, "{order:?}");
        assert!(
            spread_work > 0 && tied_work * 2 <= spread_work * 3,
            "{:?}: {spread_work} operations in rows of their own times, {tied_work} in one \
             millisecond",
            order.direction
        );
    }
}
