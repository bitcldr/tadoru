//! Every write of a store in memory within its room. The mount is a temporary directory with a fake
//! of its kind and figures. Each wait has an outer limit that only a hung test meets.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::PathBuf;
use std::sync::atomic::AtomicU64;

use rand::{Rng as _, SeedableRng as _};
use rusqlite::params;
use tadoru_core::ClientName;

use super::admit::{self, Admission, Budget, Kind, Measure, hook};
use super::mount::{Figures, fake};
use super::tests::Tally as Counters;
use super::*;
use crate::QueryFacts;
use crate::handle::Window;
use crate::prune::buckets::step_back;
use crate::prune::rows::PRUNE_ROWS;
use crate::testing as t;
use crate::writer::opening::in_memory;
use crate::writer::{
    FoldTurnIn, Pass, PassState, Sink, Work, close_pass, do_work_within, drain, fold_by,
    write_batch,
};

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
        // A step and the fixed part of its transaction fit the reserve together.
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
/// files of the store do not take yet. Break: leave the owed growth out of the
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

fn everything() -> Switches {
    let privacy = Switches::default();
    privacy.set(crate::Privacy::STORE_ALL);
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
    t::row(QueryFacts {
        client: Some(IpAddr::from([10, rng.random(), rng.random(), rng.random()])),
        // A typed fact holds at most what its type holds: the longest name, the longest upstream,
        // the longest word of a state, and a client or group name of its most octets.
        name: Some(match rng.random_range(0..3) {
            0 => t::longest_name(rng.random()),
            _ => t::name(&format!("h{}.example.", rng.random::<u32>())),
        }),
        upstream: rng.random::<bool>().then(t::longest_upstream),
        dnssec: rng.random::<bool>().then(|| t::dnssec("indeterminate")),
        block_group: (text(rng, ClientName::MAX)).as_deref().map(t::group),
        block_list: text(rng, MAX_ROW_TEXT),
        block_rule: text(rng, MAX_RULE_TEXT),
        block_name: text(rng, MAX_NAME_TEXT),
        client_name: (text(rng, ClientName::MAX)).as_deref().map(t::client),
        client_group: (text(rng, ClientName::MAX)).as_deref().map(t::group),
        chain: text(rng, MAX_CHAIN_TEXT),
        path: text(rng, MAX_PATH_TEXT),
        elapsed: std::time::Duration::from_micros(rng.random_range(0..10_000_000)),
        ..t::facts(at, 1, 0, Source::Forwarded)
    })
}

fn size_of(path: &Path) -> u64 {
    std::fs::metadata(path).map_or(0, |metadata| metadata.len())
}

/// The property of the bounds: on a store of random rows, the write-ahead log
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

/// A deterministic worst case: rows at the limits of every field, with keys in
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
    let full_row = |at: i64, key: u64| {
        t::row(QueryFacts {
            client: Some(IpAddr::from([
                10,
                (key >> 16) as u8,
                (key >> 8) as u8,
                key as u8,
            ])),
            // Each typed fact at the most that its type holds, and each text at its bound.
            name: Some(t::longest_name(u32::try_from(key).unwrap())),
            upstream: Some(t::longest_upstream()),
            dnssec: Some(t::dnssec("indeterminate")),
            block_group: Some(t::group(&"g".repeat(ClientName::MAX))),
            block_list: Some("l".repeat(MAX_ROW_TEXT)),
            block_rule: Some("r".repeat(MAX_RULE_TEXT)),
            block_name: Some("b".repeat(MAX_NAME_TEXT)),
            client_name: Some(t::client(&"c".repeat(ClientName::MAX))),
            client_group: Some(t::group(&"k".repeat(ClientName::MAX))),
            chain: Some("h".repeat(MAX_CHAIN_TEXT)),
            path: Some("p".repeat(MAX_PATH_TEXT)),
            elapsed: std::time::Duration::from_micros(key * 7919 % 1_000_003),
            ..t::facts(at, 1, 0, Source::Forwarded)
        })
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

/// A retention of `mib` MiB, whose days of counts fit a quarter of it, as `config` asks of
/// `retention_mib`: 30 days, or fewer where `mib` is small. Counts that do not fit turn a store in
/// memory off at its next pass.
fn retention(mib: u64) -> Retention {
    let days = (mib * 4).clamp(1, 30);
    Retention {
        max_age: Duration::from_secs(30 * 86_400),
        max_bytes: mib * MIB,
        stats_max_age: Duration::from_secs(days * 86_400),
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
    t::row(QueryFacts {
        name: Some(t::name(&format!("host-{at}.example."))),
        chain: Some("c".repeat(MAX_CHAIN_TEXT)),
        ..t::facts(at, 1, 0, Source::Forwarded)
    })
}

/// A fold whose work the queue does not take, or whose answer does not come, gives up at its
/// deadline. Break: wait for the answer with no deadline.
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

/// A mount far larger than the room, with a reader that holds a snapshot, made by a read. The
/// writer stops at the room: the files never pass it, each of 200 rows past it is in the store or
/// counted as lost exactly once, and a fold of the writer is refused. Once the reader ends, the
/// checkpoint gives the log back and the writer writes again. The writer's turns run on the thread
/// of the test ([`Turns`]), so no guard of the memory of the process and no deadline decides it;
/// the pass of the fold on a snapshot is out of scope, as [`Turns`] says. Breaks: skip the measure,
/// and the files pass the room; leave a refused row uncounted, and the count of the 200 is short.
#[test]
fn a_pinned_snapshot_stops_the_writer_at_the_room_and_its_end_lets_it_go_on() {
    let roots = roots();
    let _fake = tmpfs(&roots);
    let store = Driven::new(&roots, 30);
    let mut turns = store.turns();
    // Rows of now, so the prune by age, which runs at each pass near the bound, takes neither
    // them nor the record of their drops.
    let mut at = now_millis();
    turns.rows(longs(&mut at, 1));
    let reader = read_only(store.path());
    reader.execute_batch("BEGIN").unwrap();
    let pinned: i64 = reader
        .query_row("SELECT count(*) FROM queries", [], |row| row.get(0))
        .unwrap();
    assert_eq!(pinned, 1);

    // Passes of 40 rows until the store is full. Each pass checks the files against the room.
    let mut passes = 0;
    while store.stall().is_none() {
        passes += 1;
        assert!(passes < 1_000, "the store never turned full");
        turns.rows(longs(&mut at, 40));
    }
    assert!(matches!(
        store.stall(),
        Some(admit::Stall::Full(
            Full::Allowance { .. } | Full::Mount { .. }
        ))
    ));
    // The pinned reader keeps the prune out until the count of the next 200 rows is done, so no
    // row of them goes by size.
    assert!(turns.fold(Vec::new()).is_err());
    let baseline = store.lost();
    let past = at;
    turns.rows(longs(&mut at, 200));
    // The store has no room for the publication of a fold either.
    assert!(turns.fold(Vec::new()).is_err());
    // Each of the 200 rows is in the store or counted as lost, once and once only: what went in,
    // what waits to be written down, and what was written down since the baseline. A piece
    // shorter than the one refused can still fit beside a store at its room, so a few go in.
    let kept = store.kept(past, past + 200);
    let counted = store.lost() - baseline;
    assert_eq!(
        kept + counted,
        200,
        "{kept} went in, {counted} counted as lost"
    );
    assert!(kept < 20, "{kept} of the rows past the room went in");

    reader.execute_batch("COMMIT").unwrap();
    drop(reader);
    // A pass with no reader cuts the log, and a pass whose writes all went ends the stall.
    for _ in 0..3 {
        if store.stall().is_none() {
            break;
        }
        turns.pass(&mut Vec::new());
    }
    assert_eq!(store.stall(), None, "the stall did not end");
    let before = count_rows(&store.connection.borrow());
    turns.rows(vec![t::row(t::facts(at, 1, 0, Source::Forwarded))]);
    assert_eq!(count_rows(&store.connection.borrow()), before + 1);
}

/// In memory a pass of the prune does not wait for a fold that reads, whatever the writer passes:
/// there the room comes first. The data is over its size by less than the margin of a fold, and
/// the pass removes rows. The writer of a store in memory never passes that a fold reads; this
/// shows the check of the pass itself. A test through the writer cannot show it: in memory a fold
/// that holds the log holds the whole prune, by the older rule. Break: no check of the memory, in
/// the writer and in the pass, and the pass waits.
#[test]
fn in_memory_a_pass_does_not_wait_for_a_fold() {
    let roots = roots();
    let _fake = tmpfs(&roots);
    let store = Driven::new(&roots, 30);
    let mut turns = store.turns();
    let mut at = now_millis();
    turns.rows(longs(&mut at, 400));
    room::checkpoint_now(&store.connection.borrow(), store.path());
    let before = count_rows(&store.connection.borrow());
    let data = data_bytes(&store.connection.borrow());
    let over = 16 * 1024;
    let lower = Retention {
        max_bytes: data - over,
        ..retention(30)
    };
    assert!(
        over < prune::fold_margin(lower.max_bytes),
        "control: within the margin"
    );
    store.limits.set(lower);

    let mut pruning = prune::Pruning::new();
    pruning.run_with(
        &store.connection.borrow(),
        store.limits.for_a_pass(),
        store.path(),
        None,
        true,
    );
    assert!(!pruning.deferred(), "the pass in memory waited for a fold");
    assert!(
        count_rows(&store.connection.borrow()) < before,
        "no row went"
    );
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

/// `SQLITE_FULL` from SQLite itself, inside the transaction of a batch. The batch rolls back: none
/// of its rows is in the store, and they count as `store_full`, and the stall says `Sqlite`. On the
/// disk the same batch counts as `write_failed`, and no stall is kept. Break: count it as
/// `write_failed` in memory.
#[test]
fn sqlite_full_inside_a_batch_rolls_it_back_and_counts_store_full() {
    let roots = roots();
    let _fake = tmpfs(&roots);
    let (placed, mut connection) = placed(&roots);
    let file = placed.file.path().to_path_buf();
    let stage = Stage::new(Lifecycle::Ready);
    let (dropped, privacy, live) = (Arc::default(), everything(), Live::default());
    let sink = Sink {
        connection: &mut connection,
        dropped: &dropped,
        privacy: &privacy,
        live: &live,
        memory: placed.file.held(),
        stage: &stage,
        refused: std::cell::Cell::new(false),
        counts: std::cell::RefCell::default(),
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
    let rows: i64 = sink
        .connection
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
    let mut connection = writer_at(&disk);
    room::incremental_vacuum(&connection, u64::MAX >> 1).unwrap();
    let tally = Counters::default();
    let sink = Sink {
        connection: &mut connection,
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

/// A measure that fails is a result of its own, for each of its calls. No row is written, they
/// count as `store_unmeasured`, the stall names the call, and a measure that works again lets the
/// writer go on. Break: read a failed measure as room.
#[test]
fn a_measure_that_fails_writes_nothing_and_names_its_call() {
    let roots = roots();
    let _fake = tmpfs(&roots);
    let (placed, mut connection) = placed(&roots);
    let held = placed.file.held().unwrap();
    let stage = Stage::new(Lifecycle::Ready);
    let (dropped, privacy, live) = (Arc::default(), everything(), Live::default());
    let sink = Sink {
        connection: &mut connection,
        dropped: &dropped,
        privacy: &privacy,
        live: &live,
        memory: Some(held),
        stage: &stage,
        refused: std::cell::Cell::new(false),
        counts: std::cell::RefCell::default(),
    };
    let count = || -> i64 {
        sink.connection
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
    let (placed, mut connection) = placed(&roots);
    let held = placed.file.held().unwrap();
    let stage = Stage::new(Lifecycle::Ready);
    let (dropped, privacy, live) = (Arc::default(), everything(), Live::default());
    let sink = Sink {
        connection: &mut connection,
        dropped: &dropped,
        privacy: &privacy,
        live: &live,
        memory: Some(held),
        stage: &stage,
        refused: std::cell::Cell::new(false),
        counts: std::cell::RefCell::default(),
    };
    hook::give_free(held.path(), MIB);
    sink.write(&mut vec![long(1)]);
    hook::clear(held.path());
    assert!(matches!(
        *stage.stall.lock().unwrap(),
        Some(admit::Stall::Full(Full::Mount { free })) if free == MIB
    ));
    let rows: i64 = sink
        .connection
        .query_row("SELECT count(*) FROM queries", [], |row| row.get(0))
        .unwrap();
    assert_eq!(rows, 0);
}

/// A flush of counts that a store in memory has no room for writes no counted row, holds its
/// counts back, and the health shows the stall. At the stop, the counts still held count lost as
/// `store_full` over the times of their hours. Break: write the flush whatever the room, and the
/// counted rows are there and nothing is lost.
#[test]
fn a_flush_with_no_room_counts_its_questions_lost() {
    let roots = roots();
    let _fake = tmpfs(&roots);
    let (placed, mut connection) = placed(&roots);
    let held = placed.file.held().unwrap();
    let stage = Stage::new(Lifecycle::Ready);
    let (dropped, privacy, live) = (Arc::<Dropped>::default(), everything(), Live::default());
    let sink = Sink {
        connection: &mut connection,
        dropped: &dropped,
        privacy: &privacy,
        live: &live,
        memory: Some(held),
        stage: &stage,
        refused: std::cell::Cell::new(false),
        counts: std::cell::RefCell::default(),
    };
    let hour = 400 * 24 * HOUR_MS;
    for at in [hour + 5, hour + 900] {
        let facts = QueryFacts {
            elapsed: std::time::Duration::from_micros(100),
            ..t::facts(at, 1, 0, Source::Forwarded)
        };
        sink.count(&QueryCount::new(&facts, Privacy::STORE_ALL));
    }
    let tally = Counters::default();
    hook::give_free(held.path(), MIB);
    metrics::with_local_recorder(&tally, || {
        sink.flush_counts(counted::When::Now);
        assert_eq!(dropped.total(), 0, "a held count was counted lost");
        sink.lose_held_back();
    });
    hook::clear(held.path());
    assert_eq!(tally.of("dns_querylog_dropped_total{reason=store_full}"), 2);
    let counted: i64 = sink
        .connection
        .query_row("SELECT count(*) FROM queries_counted", [], |row| row.get(0))
        .unwrap();
    assert_eq!(counted, 0);
    assert_eq!(
        dropped.take(),
        Some(Window {
            lost: 2,
            first_at: hour + 5,
            last_at: hour + 900,
        })
    );
    assert!(matches!(
        *stage.stall.lock().unwrap(),
        Some(admit::Stall::Full(Full::Mount { free })) if free == MIB
    ));
}

/// A flood of random types at one in N, in a store in memory with little room left: three windows
/// of 300 counts each, through the writer's own steps, a count and a flush when due. Each flush is
/// cut in pieces that fit the reserve, and the types past the cap of the hour go under -1 in the
/// map already, so nothing is lost and the hour holds every question. Break: admit the whole map
/// at once, with the bound of the disk, and the flush is refused.
#[test]
fn a_flood_of_types_in_memory_loses_no_count() {
    let roots = roots();
    let _fake = tmpfs(&roots);
    let (placed, mut connection) = placed(&roots);
    let held = placed.file.held().unwrap();
    let stage = Stage::new(Lifecycle::Ready);
    let (dropped, privacy, live) = (Arc::<Dropped>::default(), everything(), Live::default());
    let sink = Sink {
        connection: &mut connection,
        dropped: &dropped,
        privacy: &privacy,
        live: &live,
        memory: Some(held),
        stage: &stage,
        refused: std::cell::Cell::new(false),
        counts: std::cell::RefCell::default(),
    };
    let hour = 400 * 24 * HOUR_MS;
    let mut rng = rand::rngs::StdRng::seed_from_u64(0x19a);
    let tally = Counters::default();
    hook::give_free(held.path(), 4 * MIB);
    metrics::with_local_recorder(&tally, || {
        for window in 0..3 {
            for at in 0..300 {
                let facts = QueryFacts {
                    elapsed: std::time::Duration::from_micros(rng.random_range(1..5_000_000)),
                    ..t::facts(
                        hour + window * 1_000 + at,
                        rng.random_range(1..60_000),
                        0,
                        Source::Forwarded,
                    )
                };
                sink.count(&QueryCount::new(&facts, Privacy::STORE_ALL));
                sink.flush_counts(counted::When::Due);
            }
            // One flush a window, so the cap of the hour holds across flushes in memory too.
            sink.flush_counts(counted::When::Now);
        }
    });
    hook::clear(held.path());
    assert_eq!(tally.of("dns_querylog_dropped_total{reason=store_full}"), 0);
    let questions: i64 = sink
        .connection
        .query_row(
            "SELECT COALESCE(SUM(count), 0) FROM queries_counted WHERE facet = 0",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(questions, 900);
}

/// A flush cut in two pieces near the edge of full, the first refused and the second written:
/// the first goes back to the map, and once room comes back the next flush writes it. So the
/// facets of the hour agree: the questions of how they were answered equal those of their bands,
/// and the bucket has bands. Break: lose a refused piece at once, and the hour holds bands with
/// no question.
#[test]
fn the_pieces_of_a_flush_reach_the_file_together() {
    let roots = roots();
    let _fake = tmpfs(&roots);
    let (placed, mut connection) = placed(&roots);
    let held = placed.file.held().unwrap();
    let stage = Stage::new(Lifecycle::Ready);
    let (dropped, privacy, live) = (Arc::<Dropped>::default(), everything(), Live::default());
    let sink = Sink {
        connection: &mut connection,
        dropped: &dropped,
        privacy: &privacy,
        live: &live,
        memory: Some(held),
        stage: &stage,
        refused: std::cell::Cell::new(false),
        counts: std::cell::RefCell::default(),
    };
    let most = sink.piece_values();
    let hour = 400 * 24 * HOUR_MS;
    // How, code and transport take a value each, the types fill the first piece, and the bands
    // after them make a second piece of bands alone.
    let types = most - 3;
    let bands = 10;
    for n in 0..types.max(bands) {
        let facts = QueryFacts {
            transport: Some(Transport::Udp),
            elapsed: std::time::Duration::from_micros(bands::EDGES_US[n % bands] as u64),
            ..t::facts(
                hour + n as i64,
                1 + (n % types) as u16,
                0,
                Source::Forwarded,
            )
        };
        sink.count(&QueryCount::new(&facts, Privacy::STORE_ALL));
    }
    let reserve = admit::reserve(held.room());
    let second = types.max(bands) + 3 + bands - most;
    hook::give_free(held.path(), reserve + admit::flush_bound(second as u64));
    sink.flush_counts(counted::When::Now);
    hook::clear(held.path());
    sink.flush_counts(counted::When::Now);
    let sum = |facet: i64| -> i64 {
        sink.connection
            .query_row(
                "SELECT COALESCE(SUM(count), 0) FROM queries_counted WHERE facet = ?1",
                [facet],
                |row| row.get(0),
            )
            .unwrap()
    };
    assert_eq!(sum(0), sum(4), "how and bands disagree");
    assert_eq!(sum(0), types.max(bands) as i64);
    let bucket = bucket_of(sink.connection, hour, Privacy::STORE_ALL).unwrap();
    assert!(bucket.bands.is_some(), "the hour has no bands");
    assert_eq!(dropped.total(), 0);
}

/// A sink of a store in memory over `connection`, for the tests of the counts below.
fn memory_sink<'s>(
    connection: &'s mut Connection,
    held: &'s mount::Held,
    parts: &'s (Arc<Dropped>, Switches, Live, Stage),
) -> Sink<'s> {
    Sink {
        connection,
        dropped: &parts.0,
        privacy: &parts.1,
        live: &parts.2,
        memory: Some(held),
        stage: &parts.3,
        refused: std::cell::Cell::new(false),
        counts: std::cell::RefCell::default(),
    }
}

/// A piece of a flush that holds no value of how the questions were answered, refused and lost at
/// the stop, still counts the questions of its hour: one hour in two pieces, the second, of bands
/// alone, refused by a trigger, then lost. Break: count a lost piece by its values of how alone,
/// and nothing is counted.
#[test]
fn a_lost_piece_with_no_how_counts_the_questions_of_its_hour() {
    let roots = roots();
    let _fake = tmpfs(&roots);
    let (placed, mut connection) = placed(&roots);
    let held = placed.file.held().unwrap();
    let parts = (
        Arc::<Dropped>::default(),
        everything(),
        Live::default(),
        Stage::new(Lifecycle::Ready),
    );
    connection
        .execute_batch(
            "CREATE TRIGGER refuse BEFORE INSERT ON queries_counted WHEN NEW.facet = 4
             BEGIN SELECT RAISE(ABORT, 'a test refuses the bands'); END",
        )
        .unwrap();
    let sink = memory_sink(&mut connection, held, &parts);
    let most = sink.piece_values();
    let hour = 400 * 24 * HOUR_MS;
    let questions = most;
    for n in 0..questions {
        let facts = QueryFacts {
            transport: Some(Transport::Udp),
            elapsed: std::time::Duration::from_micros(bands::EDGES_US[n % 10] as u64),
            ..t::facts(hour + 10 + n as i64, 1 + n as u16, 0, Source::Forwarded)
        };
        sink.count(&QueryCount::new(&facts, Privacy::STORE_ALL));
    }
    sink.flush_counts(counted::When::Now);
    sink.lose_held_back();
    assert_eq!(
        parts.0.take(),
        Some(Window {
            lost: questions as u64,
            first_at: hour + 10,
            last_at: hour + 10 + questions as i64 - 1,
        })
    );
}

/// While counts are held back, only the time makes a flush due: a held map past its bound tries
/// no flush at each count, so the room is not measured again and the stall is not set again.
/// Break: let the size of the map make a flush due while counts are held back, and the next count
/// tries one.
#[test]
fn a_held_back_map_waits_the_time_of_a_flush() {
    let roots = roots();
    let _fake = tmpfs(&roots);
    let (placed, mut connection) = placed(&roots);
    let held = placed.file.held().unwrap();
    let parts = (
        Arc::<Dropped>::default(),
        everything(),
        Live::default(),
        Stage::new(Lifecycle::Ready),
    );
    let sink = memory_sink(&mut connection, held, &parts);
    let count = |hour: i64, qtype: u16| {
        let facts = QueryFacts {
            elapsed: std::time::Duration::from_micros(100),
            ..t::facts(hour, qtype, 0, Source::Forwarded)
        };
        QueryCount::new(&facts, Privacy::STORE_ALL)
    };
    // Past the bound of the map: 20 hours of 256 types.
    for at in 0..20 {
        for qtype in 1..=256 {
            sink.count(&count(400 * 24 * HOUR_MS + at * HOUR_MS, qtype));
        }
    }
    hook::give_free(held.path(), MIB);
    sink.flush_counts(counted::When::Now);
    assert!(
        parts.3.stall.lock().unwrap().is_some(),
        "the flush was not refused"
    );
    *parts.3.stall.lock().unwrap() = None;
    sink.count(&count(400 * 24 * HOUR_MS, 1));
    sink.flush_counts(counted::When::Due);
    hook::clear(held.path());
    assert_eq!(
        *parts.3.stall.lock().unwrap(),
        None,
        "a held map tried a flush at a count"
    );
    assert_eq!(parts.0.total(), 0);
}

/// A map past twice its bound loses its oldest whole hours first, each with every question of it
/// over its times, and keeps the newest: 40 hours of 256 types, about 10,360 values, at a flush
/// that the room refuses. Break: drop values one at a time in place of whole hours, and the
/// counts of the loss and of the map differ.
#[test]
fn a_map_past_twice_its_bound_loses_its_oldest_whole_hours() {
    let roots = roots();
    let _fake = tmpfs(&roots);
    let (placed, mut connection) = placed(&roots);
    let held = placed.file.held().unwrap();
    let parts = (
        Arc::<Dropped>::default(),
        everything(),
        Live::default(),
        Stage::new(Lifecycle::Ready),
    );
    let sink = memory_sink(&mut connection, held, &parts);
    let first = 400 * 24 * HOUR_MS;
    let hours: Vec<i64> = (0..40).map(|at| first + at * HOUR_MS).collect();
    for &hour in &hours {
        for qtype in 1..=256u16 {
            let facts = QueryFacts {
                elapsed: std::time::Duration::from_micros(100),
                ..t::facts(hour + i64::from(qtype), qtype, 0, Source::Forwarded)
            };
            sink.count(&QueryCount::new(&facts, Privacy::STORE_ALL));
        }
    }
    let values = sink.counts.borrow().values();
    // How, code, 256 types and a band in each hour.
    assert_eq!(values, 40 * 259);
    let dropped_hours = (values - 2 * counted::MOST_VALUES).div_ceil(259);
    let tally = Counters::default();
    hook::give_free(held.path(), MIB);
    metrics::with_local_recorder(&tally, || sink.flush_counts(counted::When::Now));
    hook::clear(held.path());
    assert_eq!(
        tally.of("dns_querylog_dropped_total{reason=store_full}"),
        256 * dropped_hours as u64
    );
    assert_eq!(
        parts.0.take(),
        Some(Window {
            lost: 256 * dropped_hours as u64,
            first_at: hours[0] + 1,
            last_at: hours[dropped_hours - 1] + 256,
        })
    );
    let counts = sink.counts.borrow();
    assert!(
        counts.values() <= 2 * counted::MOST_VALUES,
        "{} values",
        counts.values()
    );
    assert!(counts.holds(hours[39]), "the newest hour went");
    assert!(
        !counts.holds(hours[dropped_hours - 1]),
        "a dropped hour stayed"
    );
}

/// For the check of a release, on a real tmpfs of 16 MiB that root mounts, named by
/// `TADORU_TEST_TMPFS`: a real read pins a snapshot, rows fill the store until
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
    telemetry
        .store
        .reload(retention(30), crate::Privacy::STORE_ALL);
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
        // it.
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
        .record(t::row(t::facts(at, 1, 0, Source::Forwarded)));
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

/// The drain of a stop sends the rows before a fold or a redaction through the checks of the sink,
/// and a fold through the check of its room. With no room, no row commits, and the fold is answered
/// with an error. Break: write the rows before a work with `write_and_clear`.
#[test]
fn the_drain_of_a_stop_admits_the_rows_before_each_work() {
    let roots = roots();
    let _fake = tmpfs(&roots);
    let (placed, mut connection) = placed(&roots);
    let held = placed.file.held().unwrap();
    let stage = Stage::new(Lifecycle::Ready);
    let (dropped, privacy, live) = (Arc::default(), everything(), Live::default());
    let mut sink = Sink {
        connection: &mut connection,
        dropped: &dropped,
        privacy: &privacy,
        live: &live,
        memory: Some(held),
        stage: &stage,
        refused: std::cell::Cell::new(false),
        counts: std::cell::RefCell::default(),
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
        &mut sink,
        &waiting,
        &mut scrub::Scrub::owed_at_start(),
        &mut folding::Folding::of(placed.file.clone(), Arc::new(Limits::new(retention(30)))),
        &path,
    );
    hook::untake(held.path());
    assert_eq!(count_rows(sink.connection), 0);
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

/// A checkpoint that fails, as on a full mount, leaves the log in the measure. No page moves on it,
/// so the files never pass the room, the writer stops with `Full::Checkpoint`, and once a
/// checkpoint works again the store writes rows again. The writer's turns run on the thread of the
/// test ([`Turns`]); the pass of the fold on a snapshot is out of scope, as [`Turns`] says. Break:
/// give no reason for the stall. A move of pages after a failed checkpoint passes here, as it did
/// on the writer thread, and the test of a step holds it:
/// `a_step_back_moves_no_page_after_a_failed_checkpoint_or_without_room`.
#[test]
fn a_checkpoint_that_fails_stops_the_writer_within_the_room_and_its_end_lets_it_go_on() {
    let roots = roots();
    let _fake = tmpfs(&roots);
    let store = Driven::new(&roots, 30);
    let mut turns = store.turns();
    room::failing::fail(&directory(&roots));
    let mut at = now_millis();
    // Passes of 40 rows until the stall names the checkpoint. Each pass checks the files against
    // the room.
    let mut passes = 0;
    while !matches!(
        store.stall(),
        Some(admit::Stall::Full(Full::Checkpoint { .. }))
    ) {
        passes += 1;
        assert!(
            passes < 1_000,
            "no full by a checkpoint, at {:?}",
            store.stall()
        );
        turns.rows(longs(&mut at, 40));
    }
    room::failing::clear(&directory(&roots));
    // A pass with a checkpoint that works cuts the log, and a pass whose writes all went ends the
    // stall.
    for _ in 0..3 {
        if store.stall().is_none() {
            break;
        }
        turns.pass(&mut Vec::new());
    }
    assert_eq!(store.stall(), None, "the stall did not end");
    let before = count_rows(&store.connection.borrow());
    turns.rows(vec![t::row(t::facts(at, 1, 0, Source::Forwarded))]);
    assert_eq!(count_rows(&store.connection.borrow()), before + 1);
}

/// A checkpoint that fails, step by step: the give-back after a step moves no page where the
/// checkpoint before it failed, nor where a fresh measure has no room for the chunk, and moves them
/// once both allow it. Break: take a failed checkpoint for no reader, as `held_now` does.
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

/// A store in memory with no writer thread, for [`Turns`]: its held directory, the writer's
/// connection with the settings of a store in memory and no guard of memory, its limits and the
/// parts of its writer.
struct Driven {
    placed: mount::Placed,
    /// In a cell: [`Turns`] borrows it mutably for each of its calls, as the writer lends its
    /// connection to a redaction, and the test reads it between them.
    connection: std::cell::RefCell<Connection>,
    limits: Arc<Limits>,
    stage: Stage,
    dropped: Arc<Dropped>,
    privacy: Switches,
    live: Live,
}

impl Driven {
    /// A new empty store at the room of 16 MiB, with a `retention_mib` of `mib`.
    fn new(roots: &Roots, mib: u64) -> Self {
        let (placed, connection) = placed(roots);
        Self::of(placed, connection, mib)
    }

    /// The store at `placed`, through `connection`, with a `retention_mib` of `mib`.
    fn of(placed: mount::Placed, mut connection: Connection, mib: u64) -> Self {
        let room = placed.file.held().unwrap().room();
        in_memory(&mut connection, placed.file.path(), room, None).unwrap();
        admit::steps::hold(placed.file.held_shared());
        admit::writer::clear_data_aim();
        let limits = Arc::new(Limits::new(retention(mib)));
        limits.set(retention(mib));
        limits.bound(room);
        Self {
            placed,
            connection: std::cell::RefCell::new(connection),
            limits,
            stage: Stage::new(Lifecycle::Ready),
            dropped: Arc::default(),
            privacy: everything(),
            live: Live::default(),
        }
    }

    fn turns(&self) -> Turns<'_> {
        Turns::of(self)
    }

    fn path(&self) -> &Path {
        self.placed.file.path()
    }

    /// Why the writer writes no row now, as `TelemetryStore::full` reads it.
    fn stall(&self) -> Option<admit::Stall> {
        self.stage.stall.lock().unwrap().clone()
    }

    /// The rows lost so far: those written down in `drops`, and those that wait to be.
    fn lost(&self) -> u64 {
        let written: i64 = self
            .connection
            .borrow()
            .query_row("SELECT COALESCE(SUM(lost), 0) FROM drops", [], |row| {
                row.get(0)
            })
            .unwrap();
        written.unsigned_abs() + self.dropped.total()
    }

    /// The rows of the store whose moment is in `from..to`.
    fn kept(&self, from: i64, to: i64) -> u64 {
        self.connection
            .borrow()
            .query_row(
                "SELECT count(*) FROM queries WHERE at >= ?1 AND at < ?2",
                params![from, to],
                |row| row.get::<_, i64>(0),
            )
            .unwrap()
            .unsigned_abs()
    }
}

impl Drop for Driven {
    fn drop(&mut self) {
        admit::steps::hold(None);
    }
}

/// `count` long rows from `at` on, one millisecond apart, and `at` past them.
fn longs(at: &mut i64, count: usize) -> Vec<QueryRow> {
    (0..count)
        .map(|_| {
            *at += 1;
            long(*at - 1)
        })
        .collect()
}

/// A connection that only reads the store at `path`, as a route of the log does.
fn read_only(path: &Path) -> Connection {
    Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap()
}

/// The writer of a store in memory, driven on the thread of a test: what a pass of `write_rows`
/// does, with no thread of its own, no guard of memory and no pass of the fold on a snapshot. So no
/// scheduler, no deadline and no other test of the process decides what it writes. The minute of
/// the prune still counts, as in the writer: a slow run can only add a pass of the prune. The end
/// of each pass checks that the files stay within the room.
///
/// The pass of the fold on a snapshot of its own thread is out of scope here. The tests of
/// `folding_tests.rs` hold its bound on the disk: `on_the_disk_no_row_gives_way_to_the_log_of_a_fold`,
/// `a_prune_under_a_fold_snapshot_keeps_every_row` and `a_snapshot_past_its_time_is_cancelled`. The
/// allowance in memory has the tests `in_memory_the_allowance_*` of `stall_tests.rs`.
/// The end of each pass is `close_pass`, the function that `write_rows` calls too, so this helper
/// cannot drift from the order of the writer; only the turn of the fold is left out.
struct Turns<'a> {
    store: &'a Driven,
    /// Whether a write of this pass was refused, which the sink of each call carries on.
    refused: bool,
    limits: &'a Arc<Limits>,
    path: PathBuf,
    room: Room,
    runtime: PathBuf,
    pruning: prune::Pruning,
    folding: folding::Folding,
    scrub: scrub::Scrub,
    slow: upkeep::SlowTurns,
}

impl<'a> Turns<'a> {
    /// The turns of the writer of `store`, as `write_rows` starts them, with a scrub owed.
    fn of(store: &'a Driven) -> Self {
        let file = &store.placed.file;
        let held = file.held().unwrap();
        Self {
            store,
            refused: false,
            limits: &store.limits,
            path: file.path().to_path_buf(),
            room: held.room(),
            runtime: held.path().parent().unwrap().to_path_buf(),
            pruning: prune::Pruning::new().holding(file.clone()),
            folding: folding::Folding::of(file.clone(), Arc::clone(&store.limits)),
            scrub: scrub::Scrub::owed_at_start(),
            slow: upkeep::SlowTurns::default(),
        }
    }

    /// `rows` as the queue gives them to the writer: a pass for each batch of [`BATCH`] rows.
    fn rows(&mut self, rows: Vec<QueryRow>) {
        let mut rows = rows;
        while !rows.is_empty() {
            let rest = rows.split_off(rows.len().min(BATCH));
            self.pass(&mut rows);
            rows = rest;
        }
    }

    /// `rows`, then a fold of the writer behind them on the queue, and the pass goes on: each
    /// full batch ends a pass, and the rest is written before the fold, in the pass of the fold.
    /// A pass of the writer takes works until its wait is spent, so many can come in one pass.
    fn fold_in_pass(&mut self, rows: Vec<QueryRow>) -> Result<Folded, StoreError> {
        let mut rows = rows;
        let mut rest = rows.split_off(rows.len() / BATCH * BATCH);
        self.rows(rows);
        let (done, answer) = std::sync::mpsc::channel();
        {
            let mut connection = self.store.connection.borrow_mut();
            let mut sink = sink_of(self.store, &mut connection, self.refused);
            sink.write(&mut rest);
            do_work_within(
                &mut sink,
                Work::Fold { done },
                &mut self.scrub,
                &mut self.folding,
                &self.path,
            );
            self.refused = sink.refused.get();
        }
        self.pruning.lists_changed();
        answer.try_recv().unwrap()
    }

    /// [`Self::fold_in_pass`], and the end of the pass of the fold.
    fn fold(&mut self, rows: Vec<QueryRow>) -> Result<Folded, StoreError> {
        let folded = self.fold_in_pass(rows);
        self.pass(&mut Vec::new());
        folded
    }

    /// A pass of the writer: the batch, then [`close_pass`] (the record of drops, the prune, the
    /// scrub, the checkpoint of a stall and the rest). Then the files are within the room.
    fn pass(&mut self, batch: &mut Vec<QueryRow>) {
        let path = self.path.as_path();
        let mut connection = self.store.connection.borrow_mut();
        let sink = sink_of(self.store, &mut connection, self.refused);
        let mut timing = upkeep::Timing::begin(path, sink.dropped.lost_to_a_full_queue());
        let wrote = batch.len();
        timing.lap(upkeep::Part::Other);
        sink.write(batch);
        timing.lap(upkeep::Part::Write);
        let passed = close_pass(
            &sink,
            self.limits,
            path,
            &mut PassState {
                pruning: &mut self.pruning,
                folding: &mut self.folding,
                scrub: &mut self.scrub,
                slow: &mut self.slow,
            },
            &mut timing,
            wrote,
            FoldTurnIn::LeftOut,
        );
        self.refused = sink.refused.get();
        drop(connection);
        assert_eq!(passed, Pass::On, "the counts of these tests fit their room");
        let taken = taken_in(&self.runtime);
        assert!(
            taken <= self.room.bytes(),
            "the files took {taken} octets at the end of a pass"
        );
    }

    /// The stop: what the queue holds is drained through the checks of the sink.
    fn stop(mut self, waiting: &std::sync::mpsc::Receiver<Work>) {
        self.folding.stop();
        let mut connection = self.store.connection.borrow_mut();
        let mut sink = sink_of(self.store, &mut connection, self.refused);
        drain(
            &mut sink,
            waiting,
            &mut self.scrub,
            &mut self.folding,
            &self.path,
        );
    }
}

/// The sink of the writer of `store` for one call of [`Turns`], through `connection`, with the
/// refusal of the pass so far: a pass of these tests spans calls.
fn sink_of<'s>(store: &'s Driven, connection: &'s mut Connection, refused: bool) -> Sink<'s> {
    Sink {
        connection,
        dropped: &store.dropped,
        privacy: &store.privacy,
        live: &store.live,
        memory: store.placed.file.held(),
        stage: &store.stage,
        refused: std::cell::Cell::new(refused),
        counts: std::cell::RefCell::default(),
    }
}

/// The prune by size keeps up in memory. A store at 16 MiB with a bound of 4 MiB, fed 256 rows a
/// turn far past its bound, reaches a steady state: no row is lost for want of room, the store is
/// never `full`, and its files stay within the room. Each turn is two passes of the writer, driven
/// on the thread of the test ([`Turns`]): its 256 rows, then a fold of the writer behind them, each
/// pass with its prune, which is due in memory where the data passes its bound. In the steady state
/// a turn removes about its 256 rows, far more than the two chunks of `Budget::rows` that two
/// passes of one chunk would. The rows lie in one fixed hour, and nothing else reads the store. The
/// pass of the fold on a snapshot is out of scope, as [`Turns`] says. Each turn also flushes the
/// counts of a new hour older than every row, which the prune by size takes first. Breaks: one
/// delete chunk a pass; leave the counts out of the prune by size, and all 80 hours stay.
#[test]
fn the_prune_by_size_keeps_up_with_the_rows_in_memory() {
    let roots = roots();
    let _fake = tmpfs(&roots);
    let room = room(16);
    let store = Driven::new(&roots, 4);
    let mut turns = store.turns();
    let mut rng = rand::rngs::StdRng::seed_from_u64(0xa001);
    // One hour two hours back: the prune by age takes none of its rows, and the prune by size does
    // the work.
    let mut at = (now_millis() / HOUR_MS - 2) * HOUR_MS;
    let mut most = 0;
    for turn in 0..80 {
        let before = count_rows(&store.connection.borrow());
        let rows = (0..256)
            .map(|_| {
                at += 1;
                t::row(QueryFacts {
                    name: Some(t::name(&format!(
                        "{:016x}{}.example.",
                        rng.random::<u64>(),
                        "n".repeat(180)
                    ))),
                    client: Some(IpAddr::from([10, 0, rng.random(), rng.random()])),
                    ..t::facts(at, 1, 0, Source::Forwarded)
                })
            })
            .collect();
        // The counts of an hour older than every row, a new one each turn: the prune by size takes
        // them first, as the oldest data.
        let mut counts = counted::Counts::default();
        for value in 0..40u16 {
            let facts = QueryFacts {
                elapsed: std::time::Duration::from_micros(100),
                ..t::facts(at - (3 + turn) * HOUR_MS, 1 + value, 0, Source::Forwarded)
            };
            counts.add(
                &QueryCount::new(&facts, Privacy::STORE_ALL),
                Privacy::STORE_ALL,
            );
        }
        counted::flush(
            &store.connection.borrow(),
            &counts.take(),
            Privacy::STORE_ALL,
        )
        .unwrap();
        let folded = turns.fold(rows);
        assert!(folded.is_ok(), "turn {turn}: {folded:?}");
        let removed = (before + 256).saturating_sub(count_rows(&store.connection.borrow()));
        most = most.max(removed);
        assert_eq!(store.stall(), None, "turn {turn}");
        assert!(taken(&roots) <= room.bytes(), "turn {turn}");
    }
    let chunk = Budget::memory(room).rows;
    assert!(
        most > 8 * chunk,
        "a turn removed {most} rows at most, chunks of {chunk}"
    );
    assert_eq!(store.lost(), 0, "rows were lost");
    let hours: i64 = store
        .connection
        .borrow()
        .query_row(
            "SELECT COUNT(DISTINCT hour) FROM queries_counted",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert!(
        hours < 40,
        "the prune by size left the counts of {hours} hours of 80"
    );
}

/// The test of every path: a store near its room, with 40 hours of folded buckets and long lists, a
/// reader that pins a snapshot by a read, rows past the room, a fold of the writer, a lower
/// `stats_retention_days` that lets every hour go at once, the end of the reader, the prune that
/// follows, a stop and the close of the writer's connection. A sampler reads the files all along,
/// and they never pass the room.
///
/// The writer's turns run on the thread of the test ([`Turns`]), for two reasons that a measure
/// found. On the thread of the writer, the guard of memory measures the whole process, so it
/// stopped statements of the writer when another test, or the long rows in its own queue, grew the
/// process. And the files of the fake mount are on the disk, where each checkpoint waits for it: a
/// pass took 8 to 10 s at a load of 10 to 14 (3 s on a tmpfs for the whole test), and a fold behind
/// such a pass met its outer limit of 120 s in a run with no test lock. The pass of the fold on a
/// snapshot is out of scope, as [`Turns`] says. Break: admit the whole prune at once, with one
/// statement for the hourly buckets.
#[test]
fn every_path_that_writes_stays_within_the_room() {
    let roots = roots();
    let _fake = tmpfs(&roots);
    let room = room(16);
    let store = Driven::new(&roots, 6);
    let mut turns = store.turns();
    let now = now_millis();
    let mut rng = rand::rngs::StdRng::seed_from_u64(0x5a01);
    // Rows over 40 hours, each hour with 100 names of its own, about 630 octets each, folded into
    // buckets and long lists: some 5 MB of lists, which a delete of all of them at once writes to
    // the log. All in one pass, as a pass of the writer takes works until its wait is spent: a
    // prune between them cuts the lists to their share, and the delete at once then fits the room.
    for hour in 0..40 {
        let rows = (0..100)
            .map(|n| {
                t::row(QueryFacts {
                    // 155 octets, 623 characters of text.
                    name: Some(t::escaped_name(rng.random::<u32>(), 155)),
                    ..t::facts(now - (41 - hour) * HOUR_MS + n, 1, 0, Source::Forwarded)
                })
            })
            .collect();
        let folded = turns.fold_in_pass(rows);
        assert!(
            folded.as_ref().is_ok_and(|folded| folded.hours > 0),
            "hour {hour}: {folded:?}"
        );
    }
    while turns
        .fold_in_pass(Vec::new())
        .is_ok_and(|folded| folded.more)
    {}
    // The lists stand past their share, so the delete of all the hours at once is large.
    let lists = share::lists_bytes(&store.connection.borrow()).unwrap();
    let share = store.limits.get().share();
    assert!(
        lists > share,
        "the lists take {lists} octets, their share {share}"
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
    let _ = turns.fold((0..1_500).map(|n| long(now + n)).collect());
    let reader = read_only(store.path());
    reader.execute_batch("BEGIN").unwrap();
    let _: i64 = reader
        .query_row("SELECT count(*) FROM queries", [], |row| row.get(0))
        .unwrap();
    let _ = turns.fold((0..1_000).map(|n| long(now + 2_000 + n)).collect());
    // Every hour of the buckets and the lists is past the new retention.
    store.limits.set(Retention {
        stats_max_age: Duration::from_secs(60),
        ..retention(6)
    });
    let _ = turns.fold(Vec::new());
    reader.execute_batch("COMMIT").unwrap();
    drop(reader);
    for round in 0..39 {
        let _ = turns.fold(vec![long(now + 4_000 + round)]);
    }
    // The last round waits on the queue at the stop, which drains it.
    let (rows, waiting) = std::sync::mpsc::sync_channel(4);
    rows.send(Work::Row(long(now + 4_039))).unwrap();
    let (done, answer) = std::sync::mpsc::channel();
    rows.send(Work::Fold { done }).unwrap();
    drop(rows);
    turns.stop(&waiting);
    assert!(
        answer.try_recv().is_ok(),
        "the stop left its fold unanswered"
    );
    let left: i64 = store
        .connection
        .borrow()
        .query_row(
            "SELECT count(*) FROM stats_domains WHERE hour < ?1",
            [now - HOUR_MS],
            |row| row.get(0),
        )
        .unwrap();
    // The close of the writer's connection runs a checkpoint, which the sampler sees too.
    drop(store);
    sampling.store(false, Ordering::Relaxed);
    sampler.join().unwrap();
    let most = most.load(Ordering::Relaxed);
    assert!(most <= room.bytes(), "the files took {most} octets");
    assert_eq!(
        left, 0,
        "the prune of the buckets left rows of the old hours"
    );
}

/// A room cut from 64 MiB to 16 MiB, with an oldest hour of lists of about 6 MB, whose delete in
/// one step does not fit the room left. The hour goes in chunks of its rows, or the rows give way
/// by size meanwhile, so rows go on: the last ten turns lose no row, and the files stay within the
/// room. The writer's turns run on the thread of the test ([`Turns`]), so no guard of the memory of
/// the process stops a write of its long rows; the pass of the fold on a snapshot is out of scope,
/// as [`Turns`] says. Break: answer `Cut` for a cut that could take no hour, as before.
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
    let placed = mount::settle(&Asked {
        retention: retention(8),
        ..asked(&roots, 16)
    })
    .unwrap();
    let connection = writer_at(placed.file.path());
    // The open of the writer gives back the free pages before the store is ready.
    room::give_back(&connection, placed.file.path(), &|| false);
    let store = Driven::of(placed, connection, 8);
    let mut turns = store.turns();
    // Turns of 256 rows and a fold of the writer. The last ten turns lose no row.
    let mut at = now + 10_000;
    let mut kept_from = 0;
    for turn in 0..40 {
        if turn == 30 {
            kept_from = at + 1;
        }
        let rows = (0..256)
            .map(|_| {
                at += 1;
                t::row(QueryFacts {
                    name: Some(t::name(&format!("{at:016x}{}.example.", "n".repeat(180)))),
                    ..t::facts(at, 1, 0, Source::Forwarded)
                })
            })
            .collect();
        let _ = turns.fold(rows);
    }
    assert_eq!(
        store.kept(kept_from, at + 1),
        10 * 256,
        "{:?}",
        store.stall()
    );
}

/// A store at the edge of its room that flips between a stall and none at each pass logs each of
/// the two lines once a minute at most. Break: log at each change.
#[test]
fn a_stall_that_flips_logs_once_a_minute() {
    let stage = Stage::new(Lifecycle::Ready);
    for _ in 0..10 {
        stage.stall(Some(admit::Stall::Full(Full::Sqlite)));
        stage.stall(None);
    }
    assert_eq!(stage.lines.load(Ordering::Relaxed), 2);
}

/// The writer of a store in memory with its guard on, as its open leaves it, through the guard of a
/// room of 4 GiB, whose limit no growth of the process in a test reaches.
fn with_its_guard(connection: &mut Connection, placed: &mount::Placed) {
    let room = placed.file.held().unwrap().room();
    let watch = guard::Guard::of(crate::Room::new(4096).unwrap()).watch();
    in_memory(connection, placed.file.path(), room, Some(&watch)).unwrap();
}

/// A redaction of `name` on the queue, and what it answers.
fn redaction() -> (Work, std::sync::mpsc::Receiver<Result<usize, StoreError>>) {
    let (done, answer) = std::sync::mpsc::channel();
    let work = Work::Redact {
        column: Column::Name,
        purge: false,
        who: String::from("a test"),
        at: 10,
        live: Arc::default(),
        done,
    };
    (work, answer)
}

/// The guard of the writer of a store in memory that does not go back after the measure of a
/// redaction turns the log off, and the writer ends at once with `Ended::Off`: the stage is off
/// with that reason, the redaction answers its error, and a row sent after it is counted as lost,
/// as the thread counts the queue of a log that is off. The mount has no room, so the measure runs
/// its exact figure. Break: let the writer go on after the redaction, and it ends as told to stop.
#[test]
fn a_writer_whose_guard_does_not_go_back_ends_off() {
    let roots = roots();
    let _fake = tmpfs(&roots);
    let (placed, mut connection) = placed(&roots);
    with_its_guard(&mut connection, &placed);
    let held = placed.file.held().unwrap();
    let limits = Arc::new(Limits::new(retention(30)));
    limits.set(retention(30));
    limits.bound(held.room());
    let stage = Stage::new(Lifecycle::Ready);
    let (dropped, privacy, live) = (Arc::default(), Arc::new(everything()), Live::default());
    // Told to stop already, so a writer that goes on drains the queue and ends, rather than wait.
    let stopping = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let (rows, waiting) = std::sync::mpsc::sync_channel(16);
    let (work, answer) = redaction();
    rows.send(work).unwrap();
    hook::give_free(held.path(), 0);
    // The deadline does not go on, and nor does the guard after it.
    guard::failed_put::arm();
    guard::failed_put::arm();
    let ended = write_rows(
        connection,
        &waiting,
        &dropped,
        &limits,
        &privacy,
        &live,
        &placed.file,
        &stopping,
        &stage,
    );
    hook::clear(held.path());
    assert_eq!(ended, Ended::Off);
    assert_eq!(stage.now(), Lifecycle::Failed);
    match stage.off.get() {
        Some(Off::StoreFile { problem, .. }) => assert!(problem.contains("guard"), "{problem}"),
        other => panic!("{other:?}"),
    }
    assert!(answer.try_recv().unwrap().is_err());
    let before = dropped.total();
    rows.send(Work::Row(long(1))).unwrap();
    drop(rows);
    count_while_off(&waiting, &dropped, &stopping, &stage);
    assert_eq!(dropped.total(), before + 1);
}

/// The same in the drain of a stop: the drain ends at the redaction whose guard does not go back,
/// the stage is off, and a row queued after the redaction is not written. Break: let the drain go
/// on after the redaction, and it writes the row.
#[test]
fn a_drain_whose_guard_does_not_go_back_writes_no_more() {
    let roots = roots();
    let _fake = tmpfs(&roots);
    let store = Driven::new(&roots, 30);
    with_its_guard(&mut store.connection.borrow_mut(), &store.placed);
    let turns = store.turns();
    let (rows, waiting) = std::sync::mpsc::sync_channel(16);
    let (work, answer) = redaction();
    rows.send(work).unwrap();
    rows.send(Work::Row(long(1))).unwrap();
    drop(rows);
    let held = store.placed.file.held().unwrap();
    hook::give_free(held.path(), 0);
    guard::failed_put::arm();
    guard::failed_put::arm();
    turns.stop(&waiting);
    hook::clear(held.path());
    assert_eq!(store.stage.now(), Lifecycle::Failed);
    assert!(matches!(store.stage.off.get(), Some(Off::StoreFile { .. })));
    assert!(answer.try_recv().unwrap().is_err());
    assert_eq!(count_rows(&store.connection.borrow()), 0);
}
