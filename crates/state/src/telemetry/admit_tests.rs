//! Every write of a store in memory within its room (task 16d of
//! `11-console-parity/04-logs-and-stats.md`, reviews LG-C-003, SR-P-001, SR-P-002, SR-P-003,
//! SR-P-006 and SR-P-009, Zeus decision 664). The mount is a temporary directory with a fake of its
//! kind and figures. Each wait has an outer limit that only a hung test meets.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::PathBuf;

use rand::{Rng as _, SeedableRng as _};

use super::admit::{self, Admission, Budget, Kind, Measure, hook};
use super::mount::{Figures, fake};
use super::tests::Tally as Counters;
use super::*;

const OUTER: Duration = Duration::from_secs(120);
const MIB: u64 = 1024 * 1024;
const TMPFS: u64 = 0x0102_1994;
const ID: StoreId = StoreId::from_bytes([7; 16]);

fn room(mib: u32) -> Room {
    Room::new(mib).unwrap()
}

/// The reserve is the smaller of 4 MiB and a sixteenth of the room, and the steps that give room
/// back fit it. Break: the reserve of 4 MiB at every room.
#[test]
fn the_reserve_and_the_steps_follow_the_room() {
    assert_eq!(admit::reserve(room(16)), MIB);
    assert_eq!(admit::reserve(room(32)), 2 * MIB);
    assert_eq!(admit::reserve(room(64)), 4 * MIB);
    assert_eq!(admit::reserve(room(4096)), 4 * MIB);
    for mib in [16, 64, 4096] {
        let budget = Budget::memory(room(mib));
        let reserve = admit::reserve(room(mib));
        assert!(budget.rows >= 1 && budget.pages >= 1);
        // A step and the fixed part of its transaction fit the reserve together (review
        // SR-A-012).
        let rows = u64::try_from(budget.rows).unwrap();
        assert!(
            rows * admit::delete_row() + admit::batch_bound() <= reserve,
            "{mib}"
        );
        assert!(
            budget.pages * 3 * 4120 + admit::batch_bound() <= reserve,
            "{mib}"
        );
    }
    assert_eq!(Budget::DISK.rows, PRUNE_ROWS);
}

/// A write that grows keeps one reserve free for the writes that give room back, and both need
/// their bound free on the mount. Break: no reserve kept for a write that grows.
#[test]
fn a_write_that_grows_keeps_one_reserve_free() {
    let room = room(16);
    let measure = |taken: u64, free: u64| Measure {
        taken,
        owed: 0,
        free,
    };
    let roomy = 64 * MIB;
    assert_eq!(
        admit::admit(measure(14 * MIB, roomy), MIB, Kind::Grows, room),
        Admission::Admitted
    );
    assert!(matches!(
        admit::admit(measure(14 * MIB + 1, roomy), MIB, Kind::Grows, room),
        Admission::Full(Full::Allowance { .. })
    ));
    assert_eq!(
        admit::admit(measure(15 * MIB, roomy), MIB, Kind::Frees, room),
        Admission::Admitted
    );
    assert!(matches!(
        admit::admit(measure(15 * MIB + 1, roomy), MIB, Kind::Frees, room),
        Admission::Full(Full::Allowance { .. })
    ));
    assert!(matches!(
        admit::admit(measure(0, 2 * MIB - 1), MIB, Kind::Grows, room),
        Admission::Full(Full::Mount { .. })
    ));
}

/// The mount must also hold the growth that the next checkpoint owes the main file, which the
/// files of the store do not take yet (review SR-A-004). Break: leave the owed growth out of the
/// check of the mount.
#[test]
fn the_mount_must_hold_what_a_checkpoint_owes() {
    let room = room(64);
    let owing = Measure {
        taken: 10 * MIB,
        owed: 3 * MIB,
        free: 6 * MIB,
    };
    assert!(matches!(
        admit::admit(owing, MIB, Kind::Grows, room),
        Admission::Full(Full::Mount { .. })
    ));
    assert!(matches!(
        admit::admit(
            Measure {
                free: 8 * MIB,
                ..owing
            },
            MIB,
            Kind::Grows,
            room
        ),
        Admission::Admitted
    ));
}

fn writer_at(path: &Path) -> Connection {
    open_committing_with(
        path,
        Durability::Relaxed,
        Freed::ZeroedInPlace,
        MIGRATIONS,
        &Steps {
            prepare: &|_, _| Ok(()),
            commit: &|commit| commit(),
        },
    )
    .unwrap()
}

fn everything() -> Privacy {
    let privacy = Privacy::default();
    privacy.set(true, true);
    privacy
}

fn text(rng: &mut rand::rngs::StdRng, most: usize) -> Option<String> {
    let length = match rng.random_range(0..4) {
        0 => 0,
        1 => most,
        _ => rng.random_range(0..=most),
    };
    (length > 0).then(|| {
        (0..length)
            .map(|_| char::from(b'a' + rng.random_range(0..26)))
            .collect()
    })
}

/// A row with random fields, each up to its limit.
fn random_row(rng: &mut rand::rngs::StdRng, at: i64) -> QueryRow {
    QueryRow {
        client: Some(IpAddr::from([10, rng.random(), rng.random(), rng.random()])),
        name: text(rng, MAX_NAME_TEXT).or_else(|| Some(String::from("a."))),
        upstream: text(rng, MAX_ROW_TEXT),
        dnssec: text(rng, MAX_ROW_TEXT),
        block_group: text(rng, MAX_ROW_TEXT),
        block_list: text(rng, MAX_ROW_TEXT),
        block_rule: text(rng, MAX_RULE_TEXT),
        block_name: text(rng, MAX_NAME_TEXT),
        client_name: text(rng, MAX_ROW_TEXT),
        client_group: text(rng, MAX_ROW_TEXT),
        chain: text(rng, MAX_CHAIN_TEXT),
        path: text(rng, MAX_PATH_TEXT),
        elapsed_us: rng.random_range(0..10_000_000),
        ..QueryRow::new(at, 1, 0, Source::Forwarded)
    }
}

fn size_of(path: &Path) -> u64 {
    std::fs::metadata(path).map_or(0, |metadata| metadata.len())
}

/// The property of the bounds (review SR-P-003): on a store of random rows, the write-ahead log
/// that a batch or a delete of the prune writes, and the growth that it leaves for the checkpoint,
/// never pass the bound that the writer computes for it. Break: count no page of overflow.
#[test]
fn the_bounds_of_a_batch_and_of_a_delete_hold_on_random_rows() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(FILE);
    let connection = writer_at(&path);
    let privacy = everything();
    let live = Live::default();
    let wal = dir.path().join("telemetry.sqlite-wal");
    let mut rng = rand::rngs::StdRng::seed_from_u64(0x16d);
    let mut at = 1_000;
    let mut batch = |rng: &mut rand::rngs::StdRng, rows: usize| -> Vec<QueryRow> {
        (0..rows)
            .map(|_| {
                at += 1;
                random_row(rng, at)
            })
            .collect()
    };
    for _ in 0..20 {
        let rows = batch(&mut rng, 100);
        write_batch(&connection, &rows, &privacy, &live).unwrap();
    }
    let budget = Budget::memory(room(16));
    for round in 0..120 {
        checkpoint(&connection);
        let main = size_of(&path);
        let wal_before = size_of(&wal);
        let (wrote, bound) = match round % 4 {
            3 => {
                let rows = budget.rows;
                connection
                    .execute(
                        "DELETE FROM queries WHERE id IN
                             (SELECT id FROM queries ORDER BY at LIMIT ?1)",
                        [rows],
                    )
                    .unwrap();
                (
                    "a delete",
                    u64::try_from(rows).unwrap() * 30 * 4120 + admit::batch_bound(),
                )
            }
            _ => {
                let count = rng.random_range(1..=24);
                let rows = batch(&mut rng, count);
                let bound = rows
                    .iter()
                    .map(admit::row_bound)
                    .sum::<u64>()
                    .saturating_add(admit::batch_bound());
                write_batch(&connection, &rows, &privacy, &live).unwrap();
                ("a batch", bound)
            }
        };
        let logical = pragma_number(&connection, "page_count") * 4096;
        let grown = size_of(&wal).saturating_sub(wal_before.max(32))
            + logical.saturating_sub(size_of(&path).max(main));
        assert!(
            grown <= bound,
            "{wrote} of round {round} grew {grown}, past {bound}"
        );
    }
}

/// A deterministic worst case (review SR-A-012): rows at the limits of every field, with keys in
/// an order that lands each in another leaf of every index, on a store deep with such rows. The
/// growth of each batch stays within its bound. Break: count one page a tree in place of five.
#[test]
fn the_bound_holds_for_rows_at_their_limits_in_scattered_order() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(FILE);
    let connection = writer_at(&path);
    let privacy = everything();
    let live = Live::default();
    let wal = dir.path().join("telemetry.sqlite-wal");
    let full_row = |at: i64, key: u64| QueryRow {
        client: Some(IpAddr::from([
            10,
            (key >> 16) as u8,
            (key >> 8) as u8,
            key as u8,
        ])),
        name: Some(format!("{key:08}{}", "n".repeat(MAX_NAME_TEXT - 8))),
        upstream: Some("u".repeat(MAX_ROW_TEXT)),
        dnssec: Some("d".repeat(MAX_ROW_TEXT)),
        block_group: Some("g".repeat(MAX_ROW_TEXT)),
        block_list: Some("l".repeat(MAX_ROW_TEXT)),
        block_rule: Some("r".repeat(MAX_RULE_TEXT)),
        block_name: Some("b".repeat(MAX_NAME_TEXT)),
        client_name: Some("c".repeat(MAX_ROW_TEXT)),
        client_group: Some("k".repeat(MAX_ROW_TEXT)),
        chain: Some("h".repeat(MAX_CHAIN_TEXT)),
        path: Some("p".repeat(MAX_PATH_TEXT)),
        elapsed_us: key * 7919 % 1_000_003,
        ..QueryRow::new(at, 1, 0, Source::Forwarded)
    };
    // Keys spread by a step prime to the count, so each new key falls between two old ones.
    let key = |n: u64| n * 7919 % 100_003;
    for chunk in 0..20u64 {
        let rows: Vec<QueryRow> = (0..50)
            .map(|n| full_row(i64::try_from(chunk * 50 + n).unwrap(), key(chunk * 50 + n)))
            .collect();
        write_batch(&connection, &rows, &privacy, &live).unwrap();
    }
    for round in 0..20u64 {
        checkpoint(&connection);
        let main = size_of(&path);
        let rows: Vec<QueryRow> = (0..5)
            .map(|n| {
                let at = 2_000 + round * 5 + n;
                full_row(i64::try_from(at).unwrap(), key(at) + 1)
            })
            .collect();
        let bound = rows.iter().map(admit::row_bound).sum::<u64>() + admit::batch_bound();
        write_batch(&connection, &rows, &privacy, &live).unwrap();
        let logical = pragma_number(&connection, "page_count") * 4096;
        let grown =
            size_of(&wal).saturating_sub(32) + logical.saturating_sub(size_of(&path).max(main));
        assert!(grown <= bound, "round {round} grew {grown}, past {bound}");
    }
}

struct Roots {
    _dir: tempfile::TempDir,
    state: PathBuf,
    runtime: PathBuf,
}

fn roots() -> Roots {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("state");
    let runtime = dir.path().join("run");
    std::fs::create_dir(&state).unwrap();
    std::fs::create_dir(&runtime).unwrap();
    std::fs::set_permissions(&runtime, std::fs::Permissions::from_mode(0o755)).unwrap();
    Roots {
        state: std::fs::canonicalize(state).unwrap(),
        runtime: std::fs::canonicalize(runtime).unwrap(),
        _dir: dir,
    }
}

fn retention(mib: u64) -> Retention {
    Retention {
        max_age: Duration::from_secs(30 * 86_400),
        max_bytes: mib * MIB,
        stats_max_age: Duration::from_secs(30 * 86_400),
    }
}

fn tmpfs(roots: &Roots) -> fake::Given {
    fake::give(
        &roots.runtime,
        Some(TMPFS),
        Some(Figures {
            blocks: 1 << 20,
            free: 512 * MIB,
        }),
        mount::AfterMake::Nothing,
    )
}

fn asked(roots: &Roots, mib: u32) -> Asked {
    Asked {
        storage: Storage::Memory,
        room: room(mib),
        id: IdFrom::Given(ID),
        retention: retention(30),
        state_root: roots.state.clone(),
        runtime_root: roots.runtime.clone(),
    }
}

fn directory(roots: &Roots) -> PathBuf {
    roots.runtime.join(ID.directory_name())
}

/// The allocated octets of the files of the store in memory.
fn taken(roots: &Roots) -> u64 {
    [
        "telemetry.sqlite",
        "telemetry.sqlite-wal",
        "telemetry.sqlite-shm",
    ]
    .iter()
    .map(|name| {
        std::fs::metadata(directory(roots).join(name)).map_or(0, |metadata| metadata.blocks() * 512)
    })
    .sum()
}

/// A row with a long alias chain, so a few hundred rows take megabytes.
fn long(at: i64) -> QueryRow {
    QueryRow {
        name: Some(format!("host-{at}.example.")),
        chain: Some("c".repeat(MAX_CHAIN_TEXT)),
        ..QueryRow::new(at, 1, 0, Source::Forwarded)
    }
}

/// A fold of the writer of `log`, with the outer limit for its send and its answer (review
/// SR-L-003): a writer that does not answer fails the test.
fn fold(log: &QueryLog) -> Result<Folded, StoreError> {
    log.fold_within(OUTER)
        .unwrap_or_else(|| panic!("no answer of a fold within {OUTER:?}"))
}

/// SR-L-003: a fold whose work the queue does not take, or whose answer does not come, gives up at
/// its deadline. Break: wait for the answer with no deadline.
#[test]
fn a_fold_with_no_answer_gives_up_at_its_deadline() {
    let deadline = Duration::from_millis(200);
    let (full, _held) = std::sync::mpsc::sync_channel::<Work>(0);
    let began = Instant::now();
    assert!(fold_by(&full, deadline).is_none());
    assert!(began.elapsed() < 5 * deadline, "{:?}", began.elapsed());

    let (rows, taken) = std::sync::mpsc::sync_channel::<Work>(1);
    let keeper = std::thread::spawn(move || {
        // The work is taken, and its answer is held back.
        let work = taken.recv_timeout(OUTER).unwrap();
        std::thread::sleep(Duration::from_secs(2));
        drop(work);
    });
    let began = Instant::now();
    assert!(fold_by(&rows, deadline).is_none());
    assert!(began.elapsed() < 5 * deadline, "{:?}", began.elapsed());
    keeper.join().unwrap();
}

fn wait_until(what: &str, mut done: impl FnMut() -> bool) {
    let began = Instant::now();
    while !done() {
        assert!(began.elapsed() < OUTER, "no {what} in {OUTER:?}");
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// LG-C-003, SR-P-001 and SR-P-002: a mount far larger than the room, with a reader that holds a
/// snapshot, made by a read. The writer stops at the room: the files never pass it, each of 200
/// rows past it is in the store or counted as lost exactly once (review SR-L-002), and a fold of
/// the writer is refused. Once the reader ends, the checkpoint gives the log back and the writer
/// writes again. Breaks: skip the measure, and the files pass the room; leave a refused row
/// uncounted, and the count of the 200 is short.
#[test]
fn a_pinned_snapshot_stops_the_writer_at_the_room_and_its_end_lets_it_go_on() {
    let roots = roots();
    let _fake = tmpfs(&roots);
    let mut telemetry = TelemetryStore::start_unplaced(retention(30));
    telemetry.store.reload(retention(30), true, true);
    telemetry.writer.place(asked(&roots, 16));
    assert_eq!(
        telemetry.store.stage.wait_while_opening(OUTER),
        Lifecycle::Ready
    );
    // Rows of now, so the prune by age, which runs at each pass near the bound, takes neither
    // them nor the record of their drops.
    let base = now_millis();
    telemetry.log.record(long(base));
    let reader = telemetry.store.reader().unwrap();
    wait_until("the first row", || reader.count().unwrap() == 1);
    reader.connection.execute_batch("BEGIN").unwrap();
    let pinned: i64 = reader
        .connection
        .query_row("SELECT count(*) FROM queries", [], |row| row.get(0))
        .unwrap();
    assert_eq!(pinned, 1);

    let mut at = base + 1;
    let began = Instant::now();
    while telemetry.store.full().is_none() {
        assert!(began.elapsed() < OUTER, "the store never turned full");
        for _ in 0..40 {
            telemetry.log.record(long(at));
            at += 1;
        }
        assert!(
            taken(&roots) <= room(16).bytes(),
            "the files passed the room"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(matches!(
        telemetry.store.full(),
        Some(Full::Allowance { .. } | Full::Mount { .. })
    ));
    // The work before settles first: a fold comes through the queue after the rows before it, and
    // the losses are read once they hold still. The pinned reader keeps the prune out until the
    // count of the next 200 rows is done, so no row of them goes by size (review SR-L-002).
    assert!(fold(&telemetry.log).is_err());
    let watcher = telemetry.store.reader().unwrap();
    let lost = || {
        let persisted: i64 = watcher
            .connection
            .query_row("SELECT COALESCE(SUM(lost), 0) FROM drops", [], |row| {
                row.get(0)
            })
            .unwrap();
        persisted.unsigned_abs() + telemetry.log.dropped()
    };
    let settled = || {
        let began = Instant::now();
        loop {
            assert!(
                began.elapsed() < OUTER,
                "the count of the losses never held still"
            );
            let first = lost();
            std::thread::sleep(Duration::from_millis(600));
            if lost() == first {
                return first;
            }
        }
    };
    let baseline = settled();
    let past = at;
    for _ in 0..200 {
        telemetry.log.record(long(at));
        at += 1;
        assert!(
            taken(&roots) <= room(16).bytes(),
            "the files passed the room"
        );
    }
    // A fold of the writer comes through the queue after those rows, so its answer says that the
    // writer has handled them; the store has no room for its publication either.
    assert!(fold(&telemetry.log).is_err());
    // Each of the 200 rows is in the store or counted as lost, once and once only: what went in,
    // what waits to be written down, and what was written down since the baseline. A piece
    // shorter than the one refused can still fit beside a store at its room, so a few go in.
    let kept = || -> u64 {
        watcher
            .connection
            .query_row(
                "SELECT count(*) FROM queries WHERE at >= ?1 AND at < ?2",
                params![past, past + 200],
                |row| row.get::<_, i64>(0),
            )
            .unwrap()
            .unsigned_abs()
    };
    let counted = settled() - baseline;
    assert_eq!(
        kept() + counted,
        200,
        "{} went in, {counted} counted as lost",
        kept()
    );
    assert!(kept() < 20, "{} of the rows past the room went in", kept());
    drop(watcher);

    reader.connection.execute_batch("COMMIT").unwrap();
    drop(reader);
    wait_until("the end of full", || telemetry.store.full().is_none());
    let reader = telemetry.store.reader().unwrap();
    let before = reader.count().unwrap();
    telemetry
        .log
        .record(QueryRow::new(at, 1, 0, Source::Forwarded));
    wait_until("a row after the reader ended", || {
        reader.count().unwrap() > before
    });
    assert!(taken(&roots) <= room(16).bytes());
}

/// A held directory of a store in memory, and a writer's connection to its file, with no writer
/// thread, so a test drives the sink on its own thread.
fn placed(roots: &Roots) -> (mount::Placed, Connection) {
    let placed = mount::settle(&asked(roots, 16)).unwrap();
    placed.file.held().unwrap().make_file().unwrap();
    let connection = writer_at(placed.file.path());
    // No free page left from the migrations, so a row needs new pages.
    room::incremental_vacuum(&connection, u64::MAX >> 1).unwrap();
    (placed, connection)
}

/// SR-P-009: `SQLITE_FULL` from SQLite itself, inside the transaction of a batch. The batch rolls
/// back: none of its rows is in the store, and they count as `store_full`, and the stall says
/// `Sqlite`. On the disk the same batch counts as `write_failed`, and no stall is kept. Break:
/// count it as `write_failed` in memory.
#[test]
fn sqlite_full_inside_a_batch_rolls_it_back_and_counts_store_full() {
    let roots = roots();
    let _fake = tmpfs(&roots);
    let (placed, connection) = placed(&roots);
    let file = placed.file.path().to_path_buf();
    let stage = Stage::new(Lifecycle::Ready);
    let (dropped, privacy, live) = (Arc::default(), everything(), Live::default());
    let sink = Sink {
        connection: &connection,
        dropped: &dropped,
        privacy: &privacy,
        live: &live,
        memory: placed.file.held(),
        stage: &stage,
        refused: std::cell::Cell::new(false),
    };
    let tally = Counters::default();
    hook::fill(&file);
    metrics::with_local_recorder(&tally, || {
        sink.write(&mut (1..=3).map(long).collect());
    });
    hook::unfill(&file);
    assert_eq!(tally.of("dns_querylog_dropped_total{reason=store_full}"), 3);
    assert_eq!(
        tally.of("dns_querylog_dropped_total{reason=write_failed}"),
        0
    );
    assert_eq!(
        *stage.stall.lock().unwrap(),
        Some(admit::Stall::Full(Full::Sqlite))
    );
    let rows: i64 = connection
        .query_row("SELECT count(*) FROM queries", [], |row| row.get(0))
        .unwrap();
    assert_eq!(rows, 0);
    assert_eq!(dropped.total(), 3);
    // The stall of the refused pass ends at the end of a pass whose writes all went.
    sink.end_pass();
    metrics::with_local_recorder(&tally, || sink.write(&mut vec![long(4)]));
    sink.end_pass();
    assert_eq!(*stage.stall.lock().unwrap(), None);

    let dir = tempfile::tempdir().unwrap();
    let disk = dir.path().join(FILE);
    let connection = writer_at(&disk);
    room::incremental_vacuum(&connection, u64::MAX >> 1).unwrap();
    let tally = Counters::default();
    let sink = Sink {
        connection: &connection,
        memory: None,
        ..sink
    };
    hook::fill(&disk);
    metrics::with_local_recorder(&tally, || sink.write(&mut vec![long(1)]));
    hook::unfill(&disk);
    assert_eq!(
        tally.of("dns_querylog_dropped_total{reason=write_failed}"),
        1
    );
    assert_eq!(tally.of("dns_querylog_dropped_total{reason=store_full}"), 0);
}

/// SR-P-006: a measure that fails is a result of its own, for each of its calls. No row is written,
/// they count as `store_unmeasured`, the stall names the call, and a measure that works again lets
/// the writer go on. Break: read a failed measure as room.
#[test]
fn a_measure_that_fails_writes_nothing_and_names_its_call() {
    let roots = roots();
    let _fake = tmpfs(&roots);
    let (placed, connection) = placed(&roots);
    let held = placed.file.held().unwrap();
    let stage = Stage::new(Lifecycle::Ready);
    let (dropped, privacy, live) = (Arc::default(), everything(), Live::default());
    let sink = Sink {
        connection: &connection,
        dropped: &dropped,
        privacy: &privacy,
        live: &live,
        memory: Some(held),
        stage: &stage,
        refused: std::cell::Cell::new(false),
    };
    let count = || -> i64 {
        connection
            .query_row("SELECT count(*) FROM queries", [], |row| row.get(0))
            .unwrap()
    };
    for call in ["statat", "page_count", "fstatvfs"] {
        let tally = Counters::default();
        hook::fail_call(held.path(), call);
        metrics::with_local_recorder(&tally, || sink.write(&mut vec![long(1)]));
        hook::clear(held.path());
        assert_eq!(
            tally.of("dns_querylog_dropped_total{reason=store_unmeasured}"),
            1,
            "{call}"
        );
        match &*stage.stall.lock().unwrap() {
            Some(admit::Stall::Unmeasured(unmeasured)) => assert_eq!(unmeasured.call, call),
            other => panic!("{call}: {other:?}"),
        }
        assert_eq!(count(), 0, "{call}");
    }
    sink.end_pass();
    sink.write(&mut vec![long(2)]);
    sink.end_pass();
    assert_eq!(*stage.stall.lock().unwrap(), None);
    assert_eq!(count(), 1);
}

/// A mount with less free room than a write needs, though the files fit the room: `Mount`, and
/// nothing is written. Break: read the room of the files alone.
#[test]
fn a_mount_with_too_little_free_room_writes_nothing() {
    let roots = roots();
    let _fake = tmpfs(&roots);
    let (placed, connection) = placed(&roots);
    let held = placed.file.held().unwrap();
    let stage = Stage::new(Lifecycle::Ready);
    let (dropped, privacy, live) = (Arc::default(), everything(), Live::default());
    let sink = Sink {
        connection: &connection,
        dropped: &dropped,
        privacy: &privacy,
        live: &live,
        memory: Some(held),
        stage: &stage,
        refused: std::cell::Cell::new(false),
    };
    hook::give_free(held.path(), MIB);
    sink.write(&mut vec![long(1)]);
    hook::clear(held.path());
    assert!(matches!(
        *stage.stall.lock().unwrap(),
        Some(admit::Stall::Full(Full::Mount { free })) if free == MIB
    ));
    let rows: i64 = connection
        .query_row("SELECT count(*) FROM queries", [], |row| row.get(0))
        .unwrap();
    assert_eq!(rows, 0);
}

/// For the check of a release, on a real tmpfs of 16 MiB that root mounts, named by
/// `TADORU_TEST_TMPFS` (review SR-P-002): a real read pins a snapshot, rows fill the store until
/// `full`, and the read ends. Recording goes on with no room added, and SQLite never finds the
/// mount full: the checkpoint after the read fits, because the measure counted what it owes.
#[test]
#[ignore = "needs TADORU_TEST_TMPFS, a writable directory on a tmpfs of 16 MiB that root mounts"]
fn on_a_real_tmpfs_of_16_mib_a_pinned_snapshot_ends_and_the_writer_goes_on() {
    let tmpfs = std::env::var_os("TADORU_TEST_TMPFS").expect("TADORU_TEST_TMPFS");
    let state = tempfile::tempdir().unwrap();
    let runtime = tempfile::tempdir_in(&tmpfs).unwrap();
    std::fs::set_permissions(runtime.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
    let mut telemetry = TelemetryStore::start_unplaced(retention(30));
    telemetry.store.reload(retention(30), true, true);
    telemetry.writer.place(Asked {
        storage: Storage::Memory,
        room: room(16),
        id: IdFrom::Given(ID),
        retention: retention(30),
        state_root: std::fs::canonicalize(state.path()).unwrap(),
        runtime_root: std::fs::canonicalize(runtime.path()).unwrap(),
    });
    assert_eq!(
        telemetry.store.stage.wait_while_opening(OUTER),
        Lifecycle::Ready,
        "{:?}",
        telemetry.store.off()
    );
    telemetry.log.record(long(1));
    let reader = telemetry.store.reader().unwrap();
    wait_until("the first row", || reader.count().unwrap() == 1);
    reader.connection.execute_batch("BEGIN").unwrap();
    let _: i64 = reader
        .connection
        .query_row("SELECT count(*) FROM queries", [], |row| row.get(0))
        .unwrap();
    let mut at = 2;
    let began = Instant::now();
    while telemetry.store.full().is_none() {
        // An outer limit, so a broken admission fails the check of a release rather than hanging
        // it (review SR-X-008).
        assert!(
            began.elapsed() < OUTER,
            "no full in {OUTER:?}, at {} rows, the files of the store taking {} octets, {:?}",
            at,
            taken_in(runtime.path()),
            telemetry.store.unmeasured()
        );
        for _ in 0..40 {
            telemetry.log.record(long(at));
            at += 1;
        }
        assert_ne!(telemetry.store.full(), Some(Full::Sqlite));
        std::thread::sleep(Duration::from_millis(20));
    }
    reader.connection.execute_batch("COMMIT").unwrap();
    drop(reader);
    wait_until("the end of full", || telemetry.store.full().is_none());
    let reader = telemetry.store.reader().unwrap();
    let before = reader.count().unwrap();
    telemetry
        .log
        .record(QueryRow::new(at, 1, 0, Source::Forwarded));
    wait_until("a row after the reader ended", || {
        reader.count().unwrap() > before
    });
    assert_ne!(telemetry.store.full(), Some(Full::Sqlite));
}

/// The allocated octets of the files of the store in memory under `runtime`, for a message.
fn taken_in(runtime: &Path) -> u64 {
    let directory = runtime.join(ID.directory_name());
    [
        "telemetry.sqlite",
        "telemetry.sqlite-wal",
        "telemetry.sqlite-shm",
    ]
    .iter()
    .map(|name| {
        std::fs::metadata(directory.join(name)).map_or(0, |metadata| metadata.blocks() * 512)
    })
    .sum()
}

fn count_rows(connection: &Connection) -> i64 {
    connection
        .query_row("SELECT count(*) FROM queries", [], |row| row.get(0))
        .unwrap()
}

/// SR-X-002: the drain of a stop sends the rows before a fold or a redaction through the checks of
/// the sink, and a fold through the check of its room. With no room, no row commits, and the fold
/// is answered with an error. Break: write the rows before a work with `write_and_clear`.
#[test]
fn the_drain_of_a_stop_admits_the_rows_before_each_work() {
    let roots = roots();
    let _fake = tmpfs(&roots);
    let (placed, connection) = placed(&roots);
    let held = placed.file.held().unwrap();
    let stage = Stage::new(Lifecycle::Ready);
    let (dropped, privacy, live) = (Arc::default(), everything(), Live::default());
    let sink = Sink {
        connection: &connection,
        dropped: &dropped,
        privacy: &privacy,
        live: &live,
        memory: Some(held),
        stage: &stage,
        refused: std::cell::Cell::new(false),
    };
    hook::give_taken(held.path(), 16 * MIB);
    let (rows, waiting) = std::sync::mpsc::sync_channel(16);
    let (folded, fold_answer) = std::sync::mpsc::channel();
    let (redacted, redact_answer) = std::sync::mpsc::channel();
    rows.send(Work::Row(long(1))).unwrap();
    rows.send(Work::Row(long(2))).unwrap();
    rows.send(Work::Fold { done: folded }).unwrap();
    rows.send(Work::Row(long(3))).unwrap();
    rows.send(Work::Redact {
        column: Column::Name,
        purge: false,
        who: String::from("a test"),
        at: 10,
        live: Arc::default(),
        done: redacted,
    })
    .unwrap();
    rows.send(Work::Row(long(4))).unwrap();
    drop(rows);
    let path = placed.file.path().to_path_buf();
    drain(
        &sink,
        &waiting,
        &mut scrub::Scrub::owed_at_start(),
        &mut folding::Folding::of(placed.file.clone(), Arc::new(Limits::new(retention(30)))),
        &path,
    );
    hook::untake(held.path());
    assert_eq!(count_rows(&connection), 0);
    // The fold has nothing to publish once the rows before it were lost; where it has, its room
    // decides.
    assert!(
        fold_answer
            .recv()
            .unwrap()
            .is_ok_and(|folded| folded.hours == 0)
    );
    let _ = redact_answer.recv();
    assert_eq!(dropped.total(), 4);
}

/// SR-K-003: a checkpoint that fails, as on a full mount, leaves the log in the measure. No page
/// moves on it, so the files never pass the room, the writer stops with `Full::Checkpoint`, and once
/// a checkpoint works again the store writes rows again. Breaks: move pages after a failed
/// checkpoint, and give no reason for it.
#[test]
fn a_checkpoint_that_fails_stops_the_writer_within_the_room_and_its_end_lets_it_go_on() {
    let roots = roots();
    let _fake = tmpfs(&roots);
    let mut telemetry = TelemetryStore::start_unplaced(retention(30));
    telemetry.store.reload(retention(30), true, true);
    telemetry.writer.place(asked(&roots, 16));
    assert_eq!(
        telemetry.store.stage.wait_while_opening(OUTER),
        Lifecycle::Ready
    );
    room::failing::fail(&directory(&roots));
    let mut at = now_millis();
    let began = Instant::now();
    while !matches!(telemetry.store.full(), Some(Full::Checkpoint { .. })) {
        assert!(
            began.elapsed() < OUTER,
            "no full by a checkpoint, at {:?}",
            telemetry.store.full()
        );
        for _ in 0..40 {
            telemetry.log.record(long(at));
            at += 1;
            assert!(
                taken(&roots) <= room(16).bytes(),
                "the files passed the room"
            );
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    room::failing::clear(&directory(&roots));
    wait_until("the end of full", || telemetry.store.full().is_none());
    let reader = telemetry.store.reader().unwrap();
    let before = reader.count().unwrap();
    telemetry
        .log
        .record(QueryRow::new(at, 1, 0, Source::Forwarded));
    wait_until("a row after the checkpoint worked", || {
        reader.count().unwrap() > before
    });
    assert!(taken(&roots) <= room(16).bytes());
}

/// SR-K-003, step by step: the give-back after a step moves no page where the checkpoint before it
/// failed, nor where a fresh measure has no room for the chunk, and moves them once both allow it.
/// Break: take a failed checkpoint for no reader, as `held_now` does.
#[test]
fn a_step_back_moves_no_page_after_a_failed_checkpoint_or_without_room() {
    let roots = roots();
    let _fake = tmpfs(&roots);
    let (placed, connection) = placed(&roots);
    let held = placed.file.held().unwrap();
    admit::steps::hold(placed.file.held_shared());
    admit::writer::set(held.room());
    connection
        .execute_batch(
            "CREATE TABLE ballast (b BLOB); INSERT INTO ballast VALUES (zeroblob(2097152)); \
             DROP TABLE ballast;",
        )
        .unwrap();
    let free = || pragma_number(&connection, "freelist_count");
    let before = free();
    assert!(before > 100, "{before}");
    room::failing::fail(&directory(&roots));
    step_back(&connection, placed.file.path());
    assert_eq!(free(), before, "pages moved after a failed checkpoint");
    room::failing::clear(&directory(&roots));
    // The log folded in first, so the measure of the step finds what this one does.
    room::checkpoint_now(&connection, placed.file.path());
    let taken = admit::measure(held, &connection).unwrap().taken;
    hook::give_taken(held.path(), room(16).bytes() - taken);
    step_back(&connection, placed.file.path());
    assert_eq!(free(), before, "pages moved with no room for the chunk");
    hook::untake(held.path());
    step_back(&connection, placed.file.path());
    assert!(free() < before, "no page moved once both allowed it");
    admit::steps::hold(None);
}

/// SR-K-002: a room cut from 64 MiB to 16 MiB, with an oldest hour of lists of about 6 MB, whose
/// delete in one step does not fit the room left. The hour goes in chunks of its rows, or the rows
/// give way by size meanwhile, so rows go on: the last ten turns lose no row, and the files stay
/// within the room. Break: answer `Cut` for a cut that could take no hour, as before.
#[test]
fn a_room_cut_below_the_cut_of_the_oldest_hour_lets_rows_go_on() {
    let roots = roots();
    let _fake = tmpfs(&roots);
    // The store as a room of 64 MiB left it: rows of now, and the lists of an hour before them.
    let dir = directory(&roots);
    std::fs::create_dir(&dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let now = now_millis();
    {
        let connection =
            crate::open::open(&dir.join(FILE), Durability::Relaxed, MIGRATIONS).unwrap();
        let rows: Vec<QueryRow> = (0..1_400).map(|n| long(now + n)).collect();
        write_batch(&connection, &rows, &everything(), &Live::default()).unwrap();
        let hour = (now / HOUR_MS - 2) * HOUR_MS;
        let mut insert = connection
            .prepare(
                "INSERT INTO stats_domains (hour, name, queries, blocked) VALUES (?1, ?2, 1, 0)",
            )
            .unwrap();
        for n in 0..1_000 {
            insert
                .execute(params![hour, format!("{n:04}{}", "d".repeat(1_000))])
                .unwrap();
        }
        drop(insert);
        connection
            .execute_batch("PRAGMA wal_checkpoint(TRUNCATE)")
            .unwrap();
    }
    assert!(
        taken(&roots) > 11 * MIB,
        "the store takes {}",
        taken(&roots)
    );
    // A bound of 8 MiB, so the files have the room of a fold at the bound, and a share of 2 MiB.
    let mut telemetry = TelemetryStore::start_unplaced(retention(8));
    telemetry.store.reload(retention(8), true, true);
    telemetry.writer.place(Asked {
        retention: retention(8),
        ..asked(&roots, 16)
    });
    assert_eq!(
        telemetry.store.stage.wait_while_opening(OUTER),
        Lifecycle::Ready,
        "{:?}",
        telemetry.store.off()
    );
    // Turns of 256 rows, each ended by a pass of the prune that ran. The last ten turns lose no row.
    let path = dir.join(FILE);
    let reader = telemetry.store.reader().unwrap();
    let mut at = now + 10_000;
    let mut kept_from = 0;
    for turn in 0..40 {
        if turn == 30 {
            kept_from = at;
        }
        for _ in 0..256 {
            at += 1;
            telemetry.log.record(QueryRow {
                name: Some(format!("{at:016x}{}.example.", "n".repeat(180))),
                ..QueryRow::new(at, 1, 0, Source::Forwarded)
            });
        }
        let _ = fold(&telemetry.log);
        folding_tests::prune_now::ask(&path, 0)
            .recv_timeout(OUTER)
            .unwrap_or_else(|_| panic!("turn {turn}: no pass of the prune ran"));
        assert!(
            taken(&roots) <= room(16).bytes(),
            "the files passed the room"
        );
    }
    let kept: i64 = reader
        .connection
        .query_row(
            "SELECT count(*) FROM queries WHERE at > ?1",
            [kept_from],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(kept, 10 * 256, "{:?}", telemetry.store.full());
}

/// SR-A-001: the prune by size keeps up in memory. A store at 16 MiB with a bound of 4 MiB, fed
/// 256 rows a turn far past its bound, reaches a steady state: no row is lost for want of room,
/// the store is never `full`, and its files stay within the room. Each turn ends with a pass of the
/// prune that ran, so no more than one turn of rows comes between two passes, and the test does not
/// hang on the order of the threads (review SR-K-004). In the steady state a turn removes about
/// its 256 rows in its few passes, far more than one chunk of `Budget::rows` a pass. Break: one
/// delete chunk a pass.
#[test]
fn the_prune_by_size_keeps_up_with_the_rows_in_memory() {
    let roots = roots();
    let _fake = tmpfs(&roots);
    let mut telemetry = TelemetryStore::start_unplaced(retention(4));
    telemetry.store.reload(retention(4), true, true);
    telemetry.writer.place(asked(&roots, 16));
    assert_eq!(
        telemetry.store.stage.wait_while_opening(OUTER),
        Lifecycle::Ready
    );
    let path = directory(&roots).join(FILE);
    let reader = telemetry.store.reader().unwrap();
    let mut rng = rand::rngs::StdRng::seed_from_u64(0xa001);
    // Rows of now, so the prune by age takes none of them, and the prune by size does the work.
    let mut at = now_millis();
    let mut most = 0;
    for turn in 0..80 {
        let before = reader.count().unwrap();
        for _ in 0..256 {
            at += 1;
            telemetry.log.record(QueryRow {
                name: Some(format!(
                    "{:016x}{}.example.",
                    rng.random::<u64>(),
                    "n".repeat(180)
                )),
                client: Some(IpAddr::from([10, 0, rng.random(), rng.random()])),
                ..QueryRow::new(at, 1, 0, Source::Forwarded)
            });
        }
        // The answer of a fold, published or refused for room, comes after the rows before it,
        // so the turn is written.
        let _ = fold(&telemetry.log);
        folding_tests::prune_now::ask(&path, 0)
            .recv_timeout(OUTER)
            .unwrap_or_else(|_| panic!("turn {turn}: no pass of the prune ran"));
        let removed = (before + 256).saturating_sub(reader.count().unwrap());
        most = most.max(removed);
        assert_eq!(telemetry.store.full(), None, "turn {turn}");
        assert!(taken(&roots) <= room(16).bytes(), "turn {turn}");
    }
    // A turn has a pass for its rows, one for the fold and one for the ask: three chunks at most
    // where a pass deletes one.
    let chunk = Budget::memory(room(16)).rows.unsigned_abs();
    assert!(
        most > 8 * chunk,
        "a turn removed {most} rows at most, chunks of {chunk}"
    );
    let lost: i64 = reader
        .connection
        .query_row("SELECT COALESCE(SUM(lost), 0) FROM drops", [], |row| {
            row.get(0)
        })
        .unwrap();
    assert_eq!(lost, 0);
    assert_eq!(telemetry.log.dropped(), 0);
}

/// The hours of the lists of names older than an hour before `now`, and their names.
fn old_lists(store: &TelemetryStore, now: i64) -> (i64, i64) {
    store
        .reader()
        .unwrap()
        .connection
        .query_row(
            "SELECT count(DISTINCT hour), count(*) FROM stats_domains WHERE hour < ?1",
            [now - HOUR_MS],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap()
}

/// SR-P-001, SR-X-003 and SR-A-003, the test of every path: a store near its room, with 40 hours
/// of folded buckets and long lists, a reader that pins a snapshot by a read, rows past the room,
/// a fold of the writer, a lower `stats_retention_days` that lets every hour go at once, the end of
/// the reader, the prune that follows, and a stop. The cut of the lists waits for the lower
/// retention (`prune::hold_the_cut`), so it runs with the prune of the buckets, under the sampler.
/// A sampler reads the files all along, and they never pass the room. Break: admit the whole prune at once, with one statement for the hourly
/// buckets.
#[test]
fn every_path_that_writes_stays_within_the_room() {
    let roots = roots();
    let _fake = tmpfs(&roots);
    let mut telemetry = TelemetryStore::start_unplaced(retention(6));
    telemetry.store.reload(retention(6), true, true);
    // The lists of the 40 hours are past their share, a quarter of 6 MiB. Until the lower
    // retention, the prune holds them as a measure that has not ended would: no pass cuts them,
    // and the rows wait to give way by size. So all of them are there when it comes, with the
    // store near its room.
    let path = directory(&roots).join(FILE);
    prune::hold_the_cut::hold(&path);
    telemetry.writer.place(asked(&roots, 16));
    assert_eq!(
        telemetry.store.stage.wait_while_opening(OUTER),
        Lifecycle::Ready
    );
    let now = now_millis();
    let mut rng = rand::rngs::StdRng::seed_from_u64(0x5a01);
    // Rows over 40 hours, each hour with 100 names of its own, about 630 octets each, folded into
    // buckets and long lists: some 5 MB of lists, which a delete of all of them at once writes to
    // the log.
    let rows: Vec<QueryRow> = (0..40)
        .flat_map(|hour| (0..100).map(move |n| (hour, n)))
        .map(|(hour, n)| QueryRow {
            name: Some(format!(
                "h{hour}-{n}-{:08x}-{}.example.",
                rng.random::<u32>(),
                "l".repeat(600)
            )),
            ..QueryRow::new(now - (41 - hour) * HOUR_MS + n, 1, 0, Source::Forwarded)
        })
        .collect();
    // In memory a piece of rows that the room refuses is lost and counted (`Sink::write_piece`),
    // and the guard of the memory can interrupt a fold under the load of the other tests. So each
    // hour records again the rows of its own that its list lacks, and folds again, until the list
    // holds every name.
    let listed = |store: &TelemetryStore| -> std::collections::HashSet<String> {
        let reader = store.reader().unwrap();
        let mut statement = reader
            .connection
            .prepare("SELECT name FROM stats_domains WHERE hour < ?1")
            .unwrap();
        statement
            .query_map([now - HOUR_MS], |row| row.get(0))
            .unwrap()
            .map(Result::unwrap)
            .collect()
    };
    for (done, hour) in (1..).zip(rows.chunks(100)) {
        let mut writes = hour.to_vec();
        for _ in 0..10 {
            for row in writes {
                telemetry.log.record(row);
            }
            let folded = fold(&telemetry.log).is_ok_and(|folded| !folded.more);
            let names = listed(&telemetry.store);
            writes = hour
                .iter()
                .filter(|row| !names.contains(row.name.as_deref().unwrap_or_default()))
                .cloned()
                .collect();
            if folded && writes.is_empty() && old_lists(&telemetry.store, now) == (done, done * 100)
            {
                break;
            }
        }
    }
    assert_eq!(
        old_lists(&telemetry.store, now),
        (40, 4_000),
        "the setup folded every hour and every name"
    );

    let sampling = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let most = Arc::new(AtomicU64::new(0));
    let sampler = {
        let (sampling, most, dir) = (Arc::clone(&sampling), Arc::clone(&most), directory(&roots));
        std::thread::spawn(move || {
            while sampling.load(Ordering::Relaxed) {
                let taken: u64 = [
                    "telemetry.sqlite",
                    "telemetry.sqlite-wal",
                    "telemetry.sqlite-shm",
                ]
                .iter()
                .map(|name| std::fs::metadata(dir.join(name)).map_or(0, |m| m.blocks() * 512))
                .sum();
                most.fetch_max(taken, Ordering::Relaxed);
                std::thread::sleep(Duration::from_millis(1));
            }
        })
    };

    // Long rows bring the files near the room.
    for n in 0..1_500 {
        telemetry.log.record(long(now + n));
    }
    let _ = fold(&telemetry.log);
    let reader = telemetry.store.reader().unwrap();
    reader.connection.execute_batch("BEGIN").unwrap();
    let _: i64 = reader
        .connection
        .query_row("SELECT count(*) FROM queries", [], |row| row.get(0))
        .unwrap();
    for n in 0..1_000 {
        telemetry.log.record(long(now + 2_000 + n));
    }
    let _ = fold(&telemetry.log);
    // Every hour of the buckets and the lists is past the new retention.
    let short = Retention {
        stats_max_age: Duration::from_secs(60),
        ..retention(6)
    };
    telemetry.store.reload(short, true, true);
    prune::hold_the_cut::release(&path);
    let _ = fold(&telemetry.log);
    reader.connection.execute_batch("COMMIT").unwrap();
    drop(reader);
    for round in 0..40 {
        telemetry.log.record(long(now + 4_000 + round));
        let _ = fold(&telemetry.log);
    }
    // The writer prunes at the end of its batch window, and the rounds can all fall in one: under
    // load the pass came only with the stop, after the count. So the test asks for the passes that
    // follow the end of the reader, rather than for a window that ends in time. A pass can stop
    // short, where the guard of the memory interrupts a statement, so it asks again, up to ten.
    let mut passes = 0;
    let mut left = old_lists(&telemetry.store, now).1;
    while left > 0 && passes < 10 {
        folding_tests::prune_now::ask(&path, 0)
            .recv_timeout(OUTER)
            .unwrap_or_else(|_| panic!("no pass of the prune ran after the end of the reader"));
        passes += 1;
        left = old_lists(&telemetry.store, now).1;
    }
    drop(telemetry);
    sampling.store(false, Ordering::Relaxed);
    sampler.join().unwrap();
    let most = most.load(Ordering::Relaxed);
    assert!(most <= room(16).bytes(), "the files took {most} octets");
    assert_eq!(
        left, 0,
        "the prune of the buckets left rows of the old hours after {passes} passes"
    );
}

/// SR-A-005: a store at the edge of its room that flips between a stall and none at each pass logs
/// each of the two lines once a minute at most. Break: log at each change.
#[test]
fn a_stall_that_flips_logs_once_a_minute() {
    let stage = Stage::new(Lifecycle::Ready);
    for _ in 0..10 {
        stage.stall(Some(admit::Stall::Full(Full::Sqlite)));
        stage.stall(None);
    }
    assert_eq!(stage.lines.load(Ordering::Relaxed), 2);
}
