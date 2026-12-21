//! The measures of the cost of the serial witness, for the benchmarks. Each is
//! ignored, and run by hand in a release build:
//!
//! ```text
//! CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS=true \
//!   cargo test --release -p config --lib -- --ignored --nocapture --test-threads=1 \
//!   witness::tests::cost
//! ```
//!
//! The update path without the sync of the witness turns the sync off on the connection of the
//! store, through `SerialWitness::lock_for_tests`. That seam is in a build with debug assertions
//! alone, so the measure of both ways runs in a release build with them on. A plain release build
//! measures the update path with the sync alone, which shows what the debug assertions cost.

use std::time::{Duration, Instant};
use tadoru_core::UnixSeconds;

use dns_proto::Serial;

use super::writers::example;
use super::*;
use crate::command::journal::updates::UpdateDone;
use crate::command::journal::updates::tests::add;
use state::WitnessWrite;

/// The updates of one run of the update path.
const UPDATES: usize = 500;

/// The runs of each way of the update path. The two ways take turns, so a change of the load of
/// the machine falls on both.
const RUNS: usize = 5;

/// The starts of each size of the store.
const STARTS: usize = 5;

/// The rows of the full store: the limit of the store.
const FULL: usize = state::witness::MAX_WITNESS_ROWS;

/// The 50th and the 99th percentile and the slowest of `times`, and the rate of `count` updates
/// over `total`, as one line.
fn line(times: &mut [Duration], total: Duration) -> String {
    times.sort_unstable();
    let at = |share: usize| times[(times.len() * share / 100).min(times.len() - 1)];
    #[allow(clippy::cast_precision_loss)]
    let rate = times.len() as f64 / total.as_secs_f64();
    format!(
        "p50 {:.2} ms, p99 {:.2} ms, slowest {:.2} ms, {rate:.0} updates a second",
        at(50).as_secs_f64() * 1000.0,
        at(99).as_secs_f64() * 1000.0,
        times[times.len() - 1].as_secs_f64() * 1000.0,
    )
}

/// Turn the sync of the witness of `manager` off, and check that it is off.
#[cfg(debug_assertions)]
fn without_sync(manager: &ConfigManager) {
    let held = manager.witness_lock();
    let connection = held.as_ref().unwrap().store.lock_for_tests();
    connection
        .pragma_update(None, "synchronous", "OFF")
        .unwrap();
    let set: i64 = connection
        .query_row("PRAGMA synchronous", [], |row| row.get(0))
        .unwrap();
    assert_eq!(set, 0, "the sync of the witness is off");
}

/// The setting of the sync of the witness of `manager`: 2 for `FULL`.
#[cfg(debug_assertions)]
fn sync_of(manager: &ConfigManager) -> i64 {
    let held = manager.witness_lock();
    let connection = held.as_ref().unwrap().store.lock_for_tests();
    connection
        .query_row("PRAGMA synchronous", [], |row| row.get(0))
        .unwrap()
}

/// One run of [`UPDATES`] updates of `example.test`, each adding a record, on a root of its own:
/// the time of each `submit_update`, and the time of the whole run. Each update writes its
/// journal transaction and moves the row of the witness, which the end checks.
fn run(synced: bool) -> (Vec<Duration>, Duration) {
    let (_dir, manager, _live) = example();
    #[cfg(debug_assertions)]
    {
        assert_eq!(sync_of(&manager), 2, "the witness syncs each write");
        if !synced {
            without_sync(&manager);
        }
    }
    #[cfg(not(debug_assertions))]
    assert!(
        synced,
        "a build without debug assertions has no seam to turn the sync off"
    );
    let mut times = Vec::with_capacity(UPDATES);
    let began = Instant::now();
    for index in 0..UPDATES {
        let command = command(
            &format!("cost-{index}"),
            add(&format!("h{index}"), u8::try_from(index % 250).unwrap()),
        );
        let now = NOW + 10 + i64::try_from(index).unwrap();
        let started = Instant::now();
        let done = manager
            .zones()
            .submit_update(command, UnixSeconds::new(now));
        times.push(started.elapsed());
        assert_eq!(done.unwrap(), UpdateDone::Applied);
    }
    let total = began.elapsed();
    let rows = super::generation::manager_rows(&manager);
    let serial = row(&rows, "example.test").map(|row| row.serial);
    assert_eq!(
        serial,
        Some(Serial::new(1 + u32::try_from(UPDATES).unwrap())),
        "each update moved the row of the witness"
    );
    (times, total)
}

/// The update path at the 50th and the 99th percentile and its rate, with the sync of the witness
/// and without it. Each run makes its root, starts it, and sends [`UPDATES`] updates one after
/// the other, as one client does. The ways take turns, [`RUNS`] runs each.
#[test]
#[ignore = "a measure for the benchmark page, run by hand in a release build"]
fn the_cost_of_the_sync_of_the_witness_on_the_update_path() {
    let ways: &[(&str, bool)] = match cfg!(debug_assertions) {
        true => &[("with the sync", true), ("without the sync", false)],
        false => &[("with the sync", true)],
    };
    let mut all: Vec<(Vec<Duration>, Duration)> = vec![(Vec::new(), Duration::ZERO); ways.len()];
    for round in 0..RUNS {
        for (way, (label, synced)) in ways.iter().enumerate() {
            let (mut times, total) = run(*synced);
            println!("run {round}, {label}: {}", line(&mut times, total));
            all[way].0.extend(times);
            all[way].1 += total;
        }
    }
    for ((label, _), (times, total)) in ways.iter().zip(all.iter_mut()) {
        println!(
            "all runs, {label}, {} updates: {}",
            times.len(),
            line(times, *total)
        );
    }
}

/// Fill the witness of `dir` to `rows` rows: the row of `example.test` and rows of apexes that no
/// zone holds, as a server keeps after its zones go. Written in batches, with the server stopped.
fn filled(dir: &tempfile::TempDir, rows: usize) {
    let store = state::testing::witness(&state_root(dir)).unwrap();
    let extra: Vec<WitnessWrite> = (1..rows)
        .map(|index| {
            WitnessWrite::Serve(WitnessRow {
                apex: wire(&format!("z{index}.cost.test.")),
                first: Serial::new(7),
                serial: Serial::new(7),
                digest: Some([3; 32]),
                digest_version: zone::ContentDigest::VERSION,
                state: WitnessState::Served,
                zone_id: None,
                served_at: UnixSeconds::new(NOW),
                max_expire: Some(604_800),
                spent_at: None,
            })
        })
        .collect();
    for batch in extra.chunks(10_000) {
        store.record(batch).unwrap();
    }
    assert_eq!(
        store.read_all().unwrap().rows.len(),
        rows,
        "the store is full"
    );
}

/// One start over `dir` in the order of [`started`], timed by part: the open of the manager, the
/// open of the witness, the recovery, and the replay with its publish.
fn timed_start(dir: &tempfile::TempDir, now: i64) -> [Duration; 5] {
    let began = Instant::now();
    let live = Arc::new(Live::starting());
    let manager = ConfigManager::open(&roots_of(dir))
        .unwrap()
        .with_live(Arc::clone(&live));
    let opened = began.elapsed();
    let witness = manager
        .witness()
        .open_witness(UnixSeconds::new(now))
        .unwrap();
    let witnessed = began.elapsed();
    manager.recover(UnixSeconds::new(now)).unwrap();
    let recovered = began.elapsed();
    replay(&manager, &live, true).unwrap();
    let replayed = began.elapsed();
    drop(witness);
    assert_eq!(
        stop_in(&live, "example-test"),
        Some(None),
        "the zone serves"
    );
    [
        opened,
        witnessed - opened,
        recovered - witnessed,
        replayed - recovered,
        replayed,
    ]
}

/// A start with a full store of [`FULL`] rows, against a store of one row, [`STARTS`] starts
/// each, and the open and read of the store alone. The parts of each start are printed as the
/// median and the slowest.
#[test]
#[ignore = "a measure for the benchmark page, run by hand in a release build"]
fn the_cost_of_a_start_with_a_full_witness() {
    const PARTS: [&str; 5] = ["open", "open_witness", "recover", "replay", "whole start"];
    for rows in [1, FULL] {
        let (dir, manager, _live) = example();
        drop(manager);
        let began = Instant::now();
        filled(&dir, rows);
        println!("{rows} rows: filled in {:?}", began.elapsed());
        let size = std::fs::metadata(state_root(&dir).join(state::STATE_FILE))
            .map(|metadata| metadata.len())
            .unwrap_or(0);
        println!("{rows} rows: state.sqlite holds {size} bytes");
        let mut parts: Vec<Vec<Duration>> = vec![Vec::new(); PARTS.len()];
        let mut reads = Vec::new();
        for start in 0..STARTS {
            let now = NOW + 100 + i64::try_from(start).unwrap();
            for (part, took) in timed_start(&dir, now).into_iter().enumerate() {
                parts[part].push(took);
            }
            let began = Instant::now();
            let store = state::testing::witness(&state_root(&dir)).unwrap();
            let read = store.read_all().unwrap();
            reads.push(began.elapsed());
            assert_eq!(read.rows.len(), rows);
        }
        for (label, mut times) in PARTS.iter().zip(parts) {
            times.sort_unstable();
            println!(
                "{rows} rows, {label}: median {:?}, slowest {:?}",
                times[times.len() / 2],
                times[times.len() - 1]
            );
        }
        reads.sort_unstable();
        println!(
            "{rows} rows, SerialWitness::open and read_all: median {:?}, slowest {:?}",
            reads[reads.len() / 2],
            reads[reads.len() - 1]
        );
    }
}
