//! The count of the pages of the lists (`pages.rs`): each write of a list keeps it equal
//! to what `dbstat` reads, a rollback takes it back with the writes, and a measure sets it only
//! where it is not known.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeMap;

use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use rusqlite::{OptionalExtension, params};

use super::live::Live;
use super::live_tests::{HOUR, Log, asked, log, log_in};
use super::pages::{Count, Layout};
use super::recount::Recount;
use super::share::{Lists, hold_lists, measures};
use super::*;
use crate::QueryFacts;
use crate::fold::aggregate;
use crate::prune::buckets::prune_buckets_before;
use crate::testing as t;
use crate::writer::redaction::redact_column;

/// The bytes of the pages of the three lists and their keys, read by the test itself.
fn dbstat_bytes(connection: &Connection) -> u64 {
    connection
        .query_row(
            "SELECT COALESCE(SUM(pgsize), 0) FROM dbstat WHERE name IN
                 (SELECT name FROM sqlite_schema
                   WHERE tbl_name IN ('stats_domains', 'stats_clients', 'stats_blocked'))",
            [],
            |row| row.get::<_, i64>(0),
        )
        .map(|bytes| u64::try_from(bytes).unwrap())
        .unwrap()
}

fn pragma(connection: &Connection, name: &str) -> u64 {
    connection
        .query_row(&format!("PRAGMA {name}"), [], |row| row.get::<_, i64>(0))
        .map(|value| u64::try_from(value).unwrap())
        .unwrap()
}

/// The pages of the three lists, by `dbstat`.
fn dbstat_pages(connection: &Connection) -> i64 {
    i64::try_from(dbstat_bytes(connection) / pragma(connection, "page_size")).unwrap()
}

fn count(connection: &Connection) -> Count {
    Count::read(connection).unwrap()
}

/// Set the count to the pages that `dbstat` reads, as a measure does, for a test that starts from
/// a count that is known.
fn set_known(connection: &Connection) {
    connection
        .execute(
            "UPDATE stats_lists_pages SET pages = ?1, known = 1",
            params![dbstat_pages(connection)],
        )
        .unwrap();
}

fn epoch(connection: &Connection) -> i64 {
    connection
        .query_row("SELECT epoch FROM stats_lists_pages", [], |row| row.get(0))
        .unwrap()
}

/// A share so large that nothing is cut: the step only measures.
fn roomy() -> Retention {
    Retention {
        max_bytes: u64::MAX / 2,
        ..Retention::default()
    }
}

/// A query log in a file made first with `page_size` and, where `pointer_maps`, incremental
/// auto-vacuum. A file of the store keeps both once a table is in it.
fn store(page_size: u64, pointer_maps: bool) -> Log {
    let dir = tempfile::tempdir().unwrap();
    let made = Connection::open(dir.path().join(FILE)).unwrap();
    let vacuum = if pointer_maps { "INCREMENTAL" } else { "NONE" };
    made.execute_batch(&format!(
        "PRAGMA page_size = {page_size}; PRAGMA auto_vacuum = {vacuum};
         CREATE TABLE made (a); DROP TABLE made;"
    ))
    .unwrap();
    drop(made);
    log_in(dir, Live::default())
}

/// Rows of `many` blocked questions in `hour`, of names from `names`.
fn rows_in(hour: i64, many: usize, names: &[String], client: u8) -> Vec<QueryRow> {
    (0..many)
        .map(|at| {
            t::row(QueryFacts {
                name: Some(t::name(&names[at % names.len()].clone())),
                ..asked(
                    hour + 1 + i64::try_from(at).unwrap(),
                    client.wrapping_add(u8::try_from(at % 200).unwrap()),
                    1,
                    0,
                    if at % 3 == 0 {
                        Source::Blocked
                    } else {
                        Source::Forwarded
                    },
                )
            })
        })
        .collect()
}

/// Names of every length, the longest past what a page of 512 bytes holds in its key, so their
/// keys take overflow pages.
fn names(rng: &mut StdRng, many: usize) -> Vec<String> {
    (0..many)
        .map(|at| {
            let long = rng.random_range(1..200);
            format!("n{at}.{}.example.", "x".repeat(long))
        })
        .collect()
}

const HOURS: i64 = 48;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Step {
    Fold,
    LateRow,
    EmptyHour,
    PurgeNames,
    PurgeClients,
    Cut,
    PruneByAge,
    FreeRows,
    GiveBack,
    Checkpoint,
}

/// One random step through the writer's own functions.
fn step(log: &mut Log, rng: &mut StdRng, pool: &[String]) -> Step {
    let hour = HOUR - rng.random_range(0..HOURS) * HOUR_MS;
    let chosen = match rng.random_range(0..20) {
        0..=6 => Step::Fold,
        7 => Step::LateRow,
        8 | 9 => Step::EmptyHour,
        10 => Step::PurgeNames,
        11 => Step::PurgeClients,
        12 | 13 => Step::Cut,
        14 => Step::PruneByAge,
        15 | 16 => Step::FreeRows,
        17 | 18 => Step::GiveBack,
        _ => Step::Checkpoint,
    };
    let connection = &log.writer;
    match chosen {
        Step::Fold => {
            let start = rng.random_range(0..pool.len());
            let many = rng.random_range(1..300);
            log.write(&rows_in(hour, many, &pool[start..], rng.random()));
            log.fold();
        }
        Step::LateRow => {
            log.write(&rows_in(
                hour,
                1,
                &pool[rng.random_range(0..pool.len())..],
                9,
            ));
            log.fold();
        }
        Step::EmptyHour => {
            // The rows of the hour went, as the prune of the rows takes them, and an update of the
            // hour comes: its fold finds no question, and drops the lists of the hour.
            connection
                .execute(
                    "DELETE FROM queries WHERE at >= ?1 AND at < ?2",
                    params![hour, hour + HOUR_MS],
                )
                .unwrap();
            log.write(&[t::row(QueryFacts {
                kind: Kind::Update,
                ..asked(hour + 7, 1, 6, 0, Source::Local)
            })]);
            log.fold();
        }
        Step::PurgeNames | Step::PurgeClients => {
            // Rows that no fold has reached yet, so the purge of the clients folds them first, in
            // its transaction.
            log.write(&rows_in(hour, 20, pool, 3));
            let column = if chosen == Step::PurgeNames {
                Column::Name
            } else {
                Column::Client
            };
            redact_column(
                &mut log.writer,
                &log.path,
                column,
                true,
                "test",
                HOUR,
                &log.privacy,
            )
            .unwrap();
        }
        Step::Cut => {
            let share = dbstat_bytes(connection) * rng.random_range(40..100) / 100;
            hold_lists(
                connection,
                Retention {
                    max_bytes: share * 4,
                    ..Retention::default()
                },
                &log.path,
                &mut Recount::new(),
            )
            .unwrap();
        }
        Step::PruneByAge => {
            prune_buckets_before(connection, hour - 12 * HOUR_MS).unwrap();
        }
        Step::FreeRows => {
            // Free pages of the rows, which the next writes of the lists take from the free list.
            connection
                .execute(
                    "DELETE FROM queries WHERE id IN
                         (SELECT id FROM queries ORDER BY random() LIMIT ?1)",
                    params![rng.random_range(1..2000)],
                )
                .unwrap();
        }
        Step::GiveBack => {
            room::incremental_vacuum(connection, rng.random_range(1..400)).unwrap();
        }
        Step::Checkpoint => {
            connection
                .execute_batch("PRAGMA wal_checkpoint(TRUNCATE)")
                .unwrap();
        }
    }
    chosen
}

/// The count of the pages of the lists equals what `dbstat` reads after every step of 300 random
/// steps of every writer of the lists: the fold, a late row of an old hour, the fold of an hour
/// with no question, both purges with rows to fold first, the cut, the prune by age, and between
/// them free pages of the rows taken again, pages given back, and the log folded in. The count is
/// known before the first step, and no step measures it. Each writer changes the count in
/// some step, and the file crosses its pointer-map pages, so a step that skips the count or a
/// layout that misplaces them fails. Breaks: measure `write_blocked` into a change that is never
/// recorded; drop `structural` from `tree_pages`; drop the `record` of `purge_lists`.
fn the_count_follows_every_write(page_size: u64, pointer_maps: bool, seed: u64) {
    let mut log = store(page_size, pointer_maps);
    let mut rng = StdRng::seed_from_u64(seed);
    let pool = names(&mut rng, 1500);
    log.write(&rows_in(HOUR - HOUR_MS, 200, &pool, 1));
    log.fold();
    set_known(&log.writer);

    let mut changed: BTreeMap<Step, bool> = BTreeMap::new();
    let mut maps = 0;
    for round in 0..300 {
        let before = count(&log.writer);
        let done = step(&mut log, &mut rng, &pool);
        let after = count(&log.writer);
        assert!(after.known, "round {round}: {done:?} forgot the count");
        assert_eq!(
            after.pages,
            dbstat_pages(&log.writer),
            "round {round}: {done:?} left the count apart from dbstat"
        );
        *changed.entry(done).or_default() |= after.pages != before.pages;
        let layout = Layout::new(page_size, 0, pointer_maps);
        maps = maps.max(layout.structural(pragma(&log.writer, "page_count")));
    }
    for writer in [
        Step::Fold,
        Step::LateRow,
        Step::EmptyHour,
        Step::PurgeNames,
        Step::PurgeClients,
        Step::Cut,
        Step::PruneByAge,
    ] {
        assert_eq!(
            changed.get(&writer),
            Some(&true),
            "{writer:?} never changed the count"
        );
    }
    // At 512 bytes a map comes every 103 pages, and the file passes several. At 4096 it comes
    // every 820, past what these steps write.
    if pointer_maps && page_size == 512 {
        assert!(maps >= 3, "the file crossed {maps} pointer-map pages");
    }
}

#[test]
fn the_count_follows_every_write_with_small_pages() {
    the_count_follows_every_write(512, true, 323);
}

#[test]
fn the_count_follows_every_write_with_the_default_pages() {
    the_count_follows_every_write(4096, true, 324);
}

#[test]
fn the_count_follows_every_write_without_pointer_maps() {
    the_count_follows_every_write(512, false, 325);
}

/// The pages of a file that are in no tree and in no free list, worked by hand from the file
/// format: a pointer-map page at 2 and then one every `usable / 5 + 1` pages, and the lock-byte
/// page at 1 GiB. At 4096 bytes a map every 820 pages: 2, 822, 1642. The lock-byte page is
/// 262145, and at 1024 bytes it is 1048577 = 2 + 5115 x 205, so its map moves to 1048578.
/// Breaks: `usable / 5` without the `+ 1`; leave the lock-byte page out; use the page size and
/// not the usable size.
#[test]
fn the_structural_pages_of_a_file() {
    let default = Layout::new(4096, 0, true);
    for (pages, structural) in [
        (0, 0),
        (1, 0),
        (2, 1),
        (821, 1),
        (822, 2),
        (1641, 2),
        (1642, 3),
        (262_144, 320),
        (262_145, 321),
        (262_401, 321),
        (262_402, 322),
    ] {
        assert_eq!(default.structural(pages), structural, "4096 at {pages}");
    }
    let flat = Layout::new(4096, 0, false);
    for (pages, structural) in [(2, 0), (262_144, 0), (262_145, 1)] {
        assert_eq!(flat.structural(pages), structural, "no maps at {pages}");
    }
    let moved = Layout::new(1024, 0, true);
    for (pages, structural) in [(1_048_576, 5115), (1_048_577, 5116), (1_048_578, 5117)] {
        assert_eq!(moved.structural(pages), structural, "1024 at {pages}");
    }
    let small = Layout::new(512, 0, true);
    assert_eq!((small.structural(104), small.structural(105)), (1, 2));
    // 32 bytes reserved: a usable size of 480, and a map every 97 pages: 2, 99.
    let reserved = Layout::new(512, 32, true);
    assert_eq!((reserved.structural(98), reserved.structural(99)), (1, 2));
}

/// On real files, the pages of the file less its free pages less every page that `dbstat` finds
/// in a tree are the structural pages of [`Layout`] that [`Layout::read`] reads of the file. Break:
/// read no reserved space from the header, and the file of 32 reserved bytes is off.
#[test]
fn the_layout_of_a_file_places_its_structural_pages() {
    let filled = |log: &Log| {
        let mut rng = StdRng::seed_from_u64(7);
        let pool = names(&mut rng, 600);
        for back in 0..6 {
            log.write(&rows_in(HOUR - back * HOUR_MS, 300, &pool, 1));
        }
        log.fold();
        let connection = &log.writer;
        let pages = pragma(connection, "page_count");
        let trees: i64 = connection
            .query_row("SELECT COUNT(*) FROM dbstat", [], |row| row.get(0))
            .unwrap();
        let outside = pages - pragma(connection, "freelist_count") - u64::try_from(trees).unwrap();
        (Layout::read(connection).unwrap(), pages, outside)
    };
    // The least pages outside the trees that each file must show, so the check is not of a file
    // too small to hold a second map.
    for (log, least) in [
        (store(512, true), 2),
        (store(4096, true), 1),
        (store(512, false), 0),
        (reserved_store(), 2),
    ] {
        let (layout, pages, outside) = filled(&log);
        assert_eq!(layout.structural(pages), outside, "{layout:?} at {pages}");
        assert!(outside >= least, "{layout:?}: only {outside} maps");
    }
}

/// A file of 512-byte pages with 32 bytes of each page reserved, as an extension can make one. No
/// build of the store makes it so, and the store opens it. Its first page is written by hand from
/// the file format (sqlite.org/fileformat.html): the header of 100 bytes and an empty table leaf.
fn reserved_store() -> Log {
    let dir = tempfile::tempdir().unwrap();
    let mut page = vec![0u8; 512];
    page[..16].copy_from_slice(b"SQLite format 3\0");
    page[16..18].copy_from_slice(&512u16.to_be_bytes());
    page[18] = 1; // write version: rollback journal
    page[19] = 1; // read version
    page[20] = 32; // reserved bytes at the end of each page
    page[21] = 64; // maximum embedded payload fraction
    page[22] = 32; // minimum embedded payload fraction
    page[23] = 32; // leaf payload fraction
    page[24..28].copy_from_slice(&1u32.to_be_bytes()); // change counter
    page[28..32].copy_from_slice(&1u32.to_be_bytes()); // pages in the file
    page[44..48].copy_from_slice(&4u32.to_be_bytes()); // schema format
    page[52..56].copy_from_slice(&1u32.to_be_bytes()); // auto-vacuum: largest root page
    page[56..60].copy_from_slice(&1u32.to_be_bytes()); // UTF-8
    page[64..68].copy_from_slice(&1u32.to_be_bytes()); // incremental vacuum
    page[92..96].copy_from_slice(&1u32.to_be_bytes()); // version-valid-for = change counter
    page[96..100].copy_from_slice(&3_050_002u32.to_be_bytes());
    page[100] = 0x0d; // a table leaf, with no cell
    page[105..107].copy_from_slice(&480u16.to_be_bytes()); // cells start at the usable end
    std::fs::write(dir.path().join(FILE), &page).unwrap();
    let log = log_in(dir, Live::default());
    let check: String = log
        .writer
        .query_row("PRAGMA integrity_check", [], |row| row.get(0))
        .unwrap();
    assert_eq!(check, "ok");
    assert_eq!(
        pragma(&log.writer, "auto_vacuum"),
        2,
        "control: incremental"
    );
    log
}

/// The count follows the writes of a file whose pages reserve bytes: its pointer maps come every
/// 97 pages and not every 103. Break: read no reserved space, and the count is off by a page at
/// the first map that the two layouts place apart.
#[test]
fn the_count_follows_the_writes_of_a_file_that_reserves_bytes() {
    let log = reserved_store();
    let mut rng = StdRng::seed_from_u64(97);
    let pool = names(&mut rng, 900);
    set_known(&log.writer);
    for back in 0..12 {
        log.write(&rows_in(HOUR - back * HOUR_MS, 250, &pool, 1));
        log.fold();
        assert_eq!(
            count(&log.writer).pages,
            dbstat_pages(&log.writer),
            "{back}"
        );
    }
    assert!(
        pragma(&log.writer, "page_count") > 2 * 103,
        "control: past two maps"
    );
}

/// A pass whose count is known reads no page of the lists: the first measures them by `dbstat`,
/// and the passes after two folds do not. Break: answer the count as not known, and each pass
/// measures.
#[test]
fn a_known_count_measures_the_lists_once() {
    let log = log();
    let mut rng = StdRng::seed_from_u64(1);
    let pool = names(&mut rng, 100);
    log.write(&rows_in(HOUR - 2 * HOUR_MS, 100, &pool, 1));
    log.fold();
    let before = measures::taken();
    hold_lists(&log.writer, roomy(), &log.path, &mut Recount::new()).unwrap();
    assert_eq!(measures::taken(), before + 1, "control: the first measures");
    for back in [1, 0] {
        log.write(&rows_in(HOUR - back * HOUR_MS, 100, &pool, 2));
        log.fold();
        hold_lists(&log.writer, roomy(), &log.path, &mut Recount::new()).unwrap();
    }
    assert_eq!(measures::taken(), before + 1);
    assert_eq!(count(&log.writer).pages, dbstat_pages(&log.writer));
}

/// A log of migration 16 has lists and no count. Migration 17 adds the count, not known, and the
/// first pass measures the lists the old fold wrote, once, and cuts them where they pass the share.
/// Break: migration 17 says the count is known at 0, and the lists of the old fold are never cut.
#[test]
fn a_log_of_migration_16_measures_its_lists_once() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(FILE);
    {
        let old = open(&path, Durability::Relaxed, &MIGRATIONS[..16]).unwrap();
        let mut rng = StdRng::seed_from_u64(16);
        let pool = names(&mut rng, 300);
        // The rows as the build before wrote them: each address as its text. The writer of this
        // build writes the bytes, which a table of version 16 does not take.
        for back in 0..4 {
            for row in rows_in(HOUR - back * HOUR_MS, 300, &pool, 1) {
                old.execute(
                    "INSERT INTO queries (at, client, name, qtype, rcode, answers, elapsed_us,
                                          source)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                    params![
                        row.at(),
                        row.clients
                            .as_ref()
                            .and_then(|clients| clients.address)
                            .map(|client| client.to_string()),
                        row.names
                            .as_ref()
                            .and_then(|names| names.name.as_ref())
                            .map(ToString::to_string),
                        row.qtype.map_or(0, dns_proto::RecordType::value),
                        row.rcode.value(),
                        row.answers,
                        i64::try_from(row.elapsed.as_micros()).unwrap(),
                        row.source.label()
                    ],
                )
                .unwrap();
            }
        }
        // The lists as the build before wrote them, with no count, since there was none.
        let hours: Vec<i64> = (0..4).map(|back| HOUR - back * HOUR_MS).collect();
        for &hour in &hours {
            for (table, column) in [("stats_domains", "name"), ("stats_clients", "client")] {
                old.execute(
                    &format!(
                        "INSERT INTO {table} (hour, {column}, queries, blocked)
                         SELECT ?1, {column}, COUNT(*), 0 FROM queries
                          WHERE at >= ?1 AND at < ?1 + ?2 AND {column} IS NOT NULL
                          GROUP BY {column}"
                    ),
                    params![hour, HOUR_MS],
                )
                .unwrap();
            }
        }
    }
    let log = log_in(dir, Live::default());
    assert_eq!(
        count(&log.writer),
        Count {
            pages: 0,
            known: false,
            epoch: 0
        }
    );
    let bytes = dbstat_bytes(&log.writer);
    let before = measures::taken();
    let tight = Retention {
        max_bytes: 4 * (bytes / 2),
        ..Retention::default()
    };
    assert_eq!(
        hold_lists(&log.writer, tight, &log.path, &mut Recount::new()).unwrap(),
        Lists::Cut
    );
    assert_eq!(measures::taken(), before + 1);
    hold_lists(&log.writer, roomy(), &log.path, &mut Recount::new()).unwrap();
    assert_eq!(
        measures::taken(),
        before + 1,
        "a known count measured again"
    );
    assert!(dbstat_bytes(&log.writer) < bytes);
}

/// A count that was forgotten is measured by the next step, and set to what `dbstat` reads, though
/// the pages changed since by a delete that the count did not follow, as a `VACUUM` changes them.
/// Break: take the pages of a count that is not known, and the step reads the old pages.
#[test]
fn a_forgotten_count_is_measured_by_the_next_step() {
    let log = log();
    let mut rng = StdRng::seed_from_u64(4);
    let pool = names(&mut rng, 400);
    for back in 1..4 {
        log.write(&rows_in(HOUR - back * HOUR_MS, 400, &pool, 1));
    }
    log.fold();
    set_known(&log.writer);
    pages::forget(&log.writer).unwrap();
    log.writer
        .execute("DELETE FROM stats_domains WHERE rowid % 2 = 0", [])
        .unwrap();
    let before = measures::taken();
    hold_lists(&log.writer, roomy(), &log.path, &mut Recount::new()).unwrap();
    assert_eq!(measures::taken(), before + 1);
    let measured = count(&log.writer);
    assert!(measured.known);
    assert_eq!(measured.pages, dbstat_pages(&log.writer));
}

/// A `VACUUM` repacks the lists into fewer pages than their count says, so the prune forgets the
/// count before it and again after it. The lists are half empty first, by a delete
/// that the count measured. Break: no forget, and the count says more pages than `dbstat` reads.
#[test]
fn a_vacuum_forgets_the_count() {
    let log = store(4096, false);
    let mut rng = StdRng::seed_from_u64(5);
    let pool = names(&mut rng, 1000);
    for back in 0..10 {
        log.write(&rows_in(HOUR - back * HOUR_MS, 1000, &pool, 1));
    }
    log.fold();
    set_known(&log.writer);
    // Half of the rows of every list go, leaving their pages half full.
    let mut pages = pages::ListPages::begin(&log.writer).unwrap();
    for table in share::LISTS {
        pages
            .measure(&log.writer, || {
                log.writer
                    .execute(&format!("DELETE FROM {table} WHERE rowid % 2 = 0"), [])
                    .map(drop)
                    .map_err(|error| StoreError::failed("test", &error))
            })
            .unwrap();
    }
    pages.record(&log.writer).unwrap();
    let kept = count(&log.writer);
    let kept_epoch = epoch(&log.writer);
    assert_eq!(
        kept.pages,
        dbstat_pages(&log.writer),
        "control: the count holds"
    );
    log.writer.execute("DELETE FROM queries", []).unwrap();
    assert!(mostly_free(&log.writer), "control: the prune vacuums");

    prune(&log.writer, roomy(), &log.path);
    let forgotten = count(&log.writer);
    assert!(!forgotten.known);
    // Forgotten before the `VACUUM` and again after it.
    assert_eq!(epoch(&log.writer), kept_epoch + 2);
    assert!(
        dbstat_pages(&log.writer) < kept.pages,
        "control: the VACUUM repacked the lists"
    );
}

/// A known count that a write takes below zero lost a change, so it is forgotten. A true count through the same prune stays known (the control). Break: hold the count at
/// zero, and the lists are never cut again.
#[test]
fn a_count_below_zero_is_forgotten() {
    let filled = || {
        let log = log();
        let mut rng = StdRng::seed_from_u64(3);
        let pool = names(&mut rng, 400);
        for back in 1..6 {
            log.write(&rows_in(HOUR - back * HOUR_MS, 400, &pool, 1));
        }
        log.fold();
        set_known(&log.writer);
        log
    };
    let control = filled();
    prune_buckets_before(&control.writer, HOUR).unwrap();
    assert!(count(&control.writer).known, "control: a true count stays");

    let log = filled();
    let lost = epoch(&log.writer);
    log.writer
        .execute("UPDATE stats_lists_pages SET pages = 1", [])
        .unwrap();
    prune_buckets_before(&log.writer, HOUR).unwrap();
    assert!(!count(&log.writer).known);
    assert_eq!(epoch(&log.writer), lost + 1);
}

/// What a test reads to say that a write changed nothing: the lists, the count and the watermark.
fn state_of(connection: &Connection) -> (Vec<(i64, String)>, Count, Option<i64>) {
    let mut lists = Vec::new();
    for (table, column) in [
        ("stats_domains", "name"),
        ("stats_clients", "client"),
        ("stats_blocked", "name"),
    ] {
        let mut statement = connection
            .prepare(&format!(
                "SELECT hour, {column} FROM {table} ORDER BY hour, {column}"
            ))
            .unwrap();
        lists.extend(
            statement
                .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
                .unwrap()
                .map(Result::unwrap),
        );
    }
    let watermark = connection
        .query_row(
            "SELECT folded_rowid FROM stats_watermark WHERE id = 1",
            [],
            |row| row.get(0),
        )
        .optional()
        .unwrap();
    (lists, Count::read(connection).unwrap(), watermark)
}

/// A fold that fails after it added its pages to the count, at the write of the watermark, leaves
/// the lists, the count and the watermark as they were, and so does a purge that fails at the
/// record of the redaction. After a reopen too. Then each succeeds, and the count follows. Break:
/// `COMMIT` in place of `ROLLBACK` where the fold fails, and the lists and the count move.
#[test]
fn a_write_that_fails_after_its_count_keeps_the_old_count() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(FILE);
    let mut log = log_in(dir, Live::default());
    let mut rng = StdRng::seed_from_u64(11);
    let pool = names(&mut rng, 500);
    log.write(&rows_in(HOUR - 2 * HOUR_MS, 100, &pool, 1));
    log.fold();
    set_known(&log.writer);
    let old = state_of(&log.writer);

    log.writer
        .execute_batch(
            "CREATE TRIGGER fail_fold BEFORE UPDATE ON stats_watermark
             BEGIN SELECT RAISE(ABORT, 'injected'); END;
             CREATE TRIGGER fail_purge BEFORE INSERT ON redactions
             BEGIN SELECT RAISE(ABORT, 'injected'); END;",
        )
        .unwrap();
    log.write(&rows_in(HOUR - HOUR_MS, 400, &pool[100..], 2));
    aggregate(&log.writer, &log.privacy).unwrap_err();
    assert_eq!(state_of(&log.writer), old, "the fold");
    redact_column(
        &mut log.writer,
        &log.path,
        Column::Name,
        true,
        "test",
        HOUR,
        &log.privacy,
    )
    .unwrap_err();
    assert_eq!(state_of(&log.writer), old, "the purge");

    let reopened = Connection::open(&path).unwrap();
    assert_eq!(state_of(&reopened), old, "after a reopen");
    reopened
        .execute_batch("DROP TRIGGER fail_fold; DROP TRIGGER fail_purge;")
        .unwrap();
    drop(reopened);

    log.fold();
    let folded = count(&log.writer);
    assert_ne!(folded.pages, old.1.pages, "control: the fold took pages");
    assert_eq!(folded.pages, dbstat_pages(&log.writer));
    redact_column(
        &mut log.writer,
        &log.path,
        Column::Name,
        true,
        "test",
        HOUR,
        &log.privacy,
    )
    .unwrap();
    assert_eq!(count(&log.writer).pages, dbstat_pages(&log.writer));
}

/// Ten hours of the same lists, and a share between the pages of seven of them and of seven and a
/// half: the cut takes the three oldest hours, the first that bring the lists within it, and the
/// buckets stay. Breaks: read the change of the pages before the delete of the hour counts, and a
/// fourth hour goes; stop at the first hour, and two are left over the share.
#[test]
fn the_cut_stops_at_the_hour_that_brings_the_lists_within_their_share() {
    let log = log();
    let mut rng = StdRng::seed_from_u64(10);
    let pool = names(&mut rng, 300);
    let hours: Vec<i64> = (0..10).rev().map(|back| HOUR - back * HOUR_MS).collect();
    for &hour in &hours {
        log.write(&rows_in(hour, 300, &pool, 1));
    }
    log.fold();
    let bytes = dbstat_bytes(&log.writer);
    let share = bytes * 29 / 40;
    let tight = Retention {
        max_bytes: 4 * share,
        ..Retention::default()
    };
    assert_eq!(
        hold_lists(&log.writer, tight, &log.path, &mut Recount::new()).unwrap(),
        Lists::Cut
    );
    let left: Vec<i64> = log
        .writer
        .prepare("SELECT DISTINCT hour FROM stats_domains ORDER BY hour")
        .unwrap()
        .query_map([], |row| row.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    assert_eq!(left, hours[3..]);
    assert!(dbstat_bytes(&log.writer) <= share);
    let buckets: i64 = log
        .writer
        .query_row("SELECT COUNT(*) FROM stats_hourly", [], |row| row.get(0))
        .unwrap();
    assert_eq!(buckets, 10);
    assert_eq!(
        hold_lists(&log.writer, tight, &log.path, &mut Recount::new()).unwrap(),
        Lists::Within
    );
}

/// The budget of a cut counts the rows of the three lists together. Hours of clients alone, 1500
/// rows each, and a share that none fits: one pass takes 14 hours, the first whose rows pass
/// `PRUNE_ROWS`, so it passes the budget by part of one hour at most. Break: count the rows of the
/// last `DELETE` alone, which is the empty list of the blocked names, and every hour goes at once.
#[test]
fn a_cut_of_lists_of_clients_alone_stops_at_its_budget() {
    let log = log();
    log.writer.execute_batch("BEGIN").unwrap();
    for back in 0..30 {
        log.writer
            .execute(
                "WITH RECURSIVE n(i) AS (SELECT 0 UNION ALL SELECT i + 1 FROM n WHERE i < 1499)
                 INSERT INTO stats_clients (hour, client, queries, blocked)
                 SELECT ?1, '192.0.2.' || i, 1, 0 FROM n",
                params![HOUR - back * HOUR_MS],
            )
            .unwrap();
    }
    log.writer.execute_batch("COMMIT").unwrap();
    let none = Retention {
        max_bytes: 4,
        ..Retention::default()
    };
    let hours = |connection: &Connection| -> i64 {
        connection
            .query_row(
                "SELECT COUNT(DISTINCT hour) FROM stats_clients",
                [],
                |row| row.get(0),
            )
            .unwrap()
    };
    assert_eq!(
        hold_lists(&log.writer, none, &log.path, &mut Recount::new()).unwrap(),
        Lists::Cut
    );
    assert_eq!(hours(&log.writer), 30 - 14);
    assert_eq!(
        hold_lists(&log.writer, none, &log.path, &mut Recount::new()).unwrap(),
        Lists::Cut
    );
    assert_eq!(hours(&log.writer), 30 - 28);
}

/// Whether `migration` writes a list table without forgetting the count of their pages in the same
/// migration, which leaves the count apart from the pages (the comment on migration 17).
fn writes_lists_and_keeps_the_count(migration: &Migration) -> bool {
    let text = migration.statements;
    let writes = share::LISTS.iter().any(|table| {
        [
            "INSERT INTO",
            "DELETE FROM",
            "UPDATE",
            "DROP TABLE",
            "ALTER TABLE",
        ]
        .iter()
        .any(|verb| text.contains(&format!("{verb} {table}")))
    });
    writes && !text.contains("UPDATE stats_lists_pages SET known = 0")
}

/// Each migration after the one that adds the count, and that writes a list table, forgets the
/// count in the same migration. Two migrations written here are the control: one that deletes
/// from a list and forgets, and one that does not forget. Break: a migration that writes a list
/// with no forget, and the loop finds it.
#[test]
fn a_migration_that_writes_the_lists_forgets_their_count() {
    let kept = Migration {
        version: 99,
        statements: "DELETE FROM stats_domains WHERE hour < 0;",
    };
    let forgot = Migration {
        version: 99,
        statements: "DELETE FROM stats_domains WHERE hour < 0;
                     UPDATE stats_lists_pages SET known = 0, epoch = epoch + 1;",
    };
    assert!(writes_lists_and_keeps_the_count(&kept), "control");
    assert!(!writes_lists_and_keeps_the_count(&forgot), "control");
    assert_eq!(
        MIGRATIONS[16].version, 17,
        "control: the count is migration 17"
    );
    for migration in &MIGRATIONS[17..] {
        assert!(
            !writes_lists_and_keeps_the_count(migration),
            "migration {} writes a list and keeps the count",
            migration.version
        );
    }
}

/// The prune of a file without incremental auto-vacuum does not wait for a reader that holds a
/// snapshot, as a measure of the lists on its own thread does: the writer keeps the busy wait of
/// five seconds of every connection. It takes no `VACUUM` while the reader holds the log, because
/// the reader would keep every page that the rewrite moves, and takes it once the reader ends.
/// Break: the checkpoint that waits, and the prune takes the five seconds.
#[test]
fn the_vacuum_of_the_prune_does_not_wait_for_a_reader() {
    let log = store(4096, false);
    log.writer.busy_timeout(crate::open::BUSY_TIMEOUT).unwrap();
    let mut rng = StdRng::seed_from_u64(6);
    let pool = names(&mut rng, 1000);
    for back in 0..10 {
        log.write(&rows_in(HOUR - back * HOUR_MS, 1000, &pool, 1));
    }
    log.fold();
    set_known(&log.writer);
    let before = epoch(&log.writer);
    log.writer.execute("DELETE FROM queries", []).unwrap();
    assert!(mostly_free(&log.writer), "control: the prune vacuums");
    let reader = Connection::open(&log.path).unwrap();
    reader.execute_batch("BEGIN").unwrap();
    let _: i64 = reader
        .query_row("SELECT COUNT(*) FROM stats_domains", [], |row| row.get(0))
        .unwrap();

    let started = std::time::Instant::now();
    let swept = prune(&log.writer, roomy(), &log.path);
    let took = started.elapsed();
    reader.execute_batch("COMMIT").unwrap();
    assert!(
        took < crate::open::BUSY_TIMEOUT / 2,
        "the prune waited {took:?} for the reader"
    );
    assert!(!swept.vacuumed, "a held log took a VACUUM");
    let held = epoch(&log.writer);
    assert!(held <= before + 1, "the VACUUM ran between its two forgets");

    let started = std::time::Instant::now();
    assert!(
        prune(&log.writer, roomy(), &log.path).vacuumed,
        "control: the reader ended, and the prune vacuums"
    );
    assert!(started.elapsed() < crate::open::BUSY_TIMEOUT / 2);
    assert_eq!(
        epoch(&log.writer),
        held + 2,
        "control: the VACUUM ran, between its two forgets"
    );
}
