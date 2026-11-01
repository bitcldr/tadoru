#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use dns_proto::Name;
use rusqlite::{Connection, OpenFlags};

use super::{
    Bound, Cursor, Edge, Filter, MAX_PAGE, Page, Position, Range, Walk, edge, rows as between,
};
use crate::telemetry::{
    NameFilter, Privacy, QueryRow, Reader, Retention, Source, TelemetryStore, Values, write_batch,
};

/// A query log at the schema of today, with a connection that writes and prunes as the writer
/// thread would, and a reader on its own connection, so each page reads its own snapshot.
struct Log {
    _dir: tempfile::TempDir,
    writer: Connection,
    reader: Reader,
    privacy: Privacy,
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

fn log() -> Log {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = TelemetryStore::open(dir.path(), Retention::default()).unwrap();
    let path = telemetry.store.path().to_path_buf();
    drop(telemetry);
    let privacy = Privacy::default();
    privacy.set(true, true);
    let reader = Reader {
        connection: Connection::open_with_flags(&path, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap(),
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
            .map(|&(at, client)| QueryRow {
                client: Some(client.parse().unwrap()),
                name: NAMES[usize::try_from(at.rem_euclid(5)).unwrap()].map(str::to_string),
                ..QueryRow::new(at, if at % 3 == 0 { 28 } else { 1 }, 0, Source::Forwarded)
            })
            .collect();
        write_batch(&self.writer, &rows, &self.privacy).unwrap();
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
/// position by `at` alone, as the paging by `to` did (gap D5).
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

/// A cursor past the largest `id` that the log ever gave, as from a log made again from nothing
/// or an older backup restored, starts again, so the rows of this log are not hidden behind it. A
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
    let far = Position {
        at: 25,
        id: i64::MAX,
        ceiling: 1000,
    };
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
        let start = Walk::Older(Position {
            at: 0,
            id: 0,
            ceiling: 0,
        });
        let range = Range { from: 0, to: 0 };
        let statements = [
            between(start, None, range, &filter).text,
            edge(start, range, &filter, 1).text,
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
        let deep = steps(Cursor::Before(Position {
            at: 5000,
            id: 5001,
            ceiling: 10_000,
        }));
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
    let at = |id| Position {
        at: 1,
        id,
        ceiling: 250,
    };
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

    // The one row of `B`, along `queries_by_client`, comes at once, and along time at the end.
    let client = Filter {
        client: Some(B.parse().unwrap()),
        ..Filter::default()
    };
    assert_eq!(ids(&page(&client, Cursor::Newest)), [1]);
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
/// index alone. Break: drop `NOT INDEXED`, and the newer read takes `queries_by_time` and sorts
/// the range by `id`.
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
    let older = Walk::Older(Position {
        at: 0,
        id: 0,
        ceiling: 0,
    });
    let newer = Walk::Newer { after: 0 };
    let client = Some(A.parse().unwrap());
    let zone = Name::from_text("example.com.").unwrap();
    let name = Some(NameFilter::exact(&zone));
    let subtree = NameFilter::subtree(&zone);
    let range = Range { from: 0, to: 0 };
    let edge_at = Some(Edge { at: 0, id: 0 });
    for (walk, filter, index) in [
        (
            older,
            Filter::default(),
            "INDEX queries_by_time (at>? AND at<?)",
        ),
        (
            older,
            Filter {
                client,
                ..Filter::default()
            },
            "INDEX queries_by_client (client=? AND at>? AND at<?)",
        ),
        (
            older,
            Filter {
                name: name.clone(),
                client,
                ..Filter::default()
            },
            "INDEX queries_by_name (name=? AND at>? AND at<?)",
        ),
        (
            older,
            Filter {
                name: subtree.clone(),
                ..Filter::default()
            },
            "INDEX queries_by_time (at>? AND at<?)",
        ),
        (
            older,
            Filter {
                name: subtree,
                client,
                ..Filter::default()
            },
            "INDEX queries_by_client (client=? AND at>? AND at<?)",
        ),
        (
            newer,
            Filter {
                name,
                client,
                ..Filter::default()
            },
            "INTEGER PRIMARY KEY (rowid>? AND rowid<?)",
        ),
    ] {
        let rows = plan(between(walk, edge_at, range, &filter).text);
        assert!(rows.contains(&format!("USING {index}")), "{rows}");
        assert!(!rows.contains("TEMP B-TREE"), "{rows}");
        let edge = plan(edge(walk, range, &filter, 4096).text);
        let alone = match walk {
            Walk::Older(_) => format!("USING COVERING {index}"),
            Walk::Newer { .. } => "USING INTEGER PRIMARY KEY (rowid>?)".to_string(),
        };
        assert!(edge.contains(&alone), "{edge}");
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
        let filter = Filter {
            name,
            client,
            qtype: Values::new(vec![28]).filter(|_| aaaa),
            ..Filter::default()
        };
        // Low, so that walks stop at the bound as well as at `limit`.
        let bound = Bound {
            first: 1,
            step: usize::try_from(random.below(3) + 1).unwrap(),
            most: usize::try_from(random.below(8) + 1).unwrap(),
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
