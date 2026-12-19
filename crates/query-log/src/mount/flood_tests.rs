//! A flood of rows at the least room of memory mode: the log takes its half, 64 MiB, in segments
//! of 8 MiB, and the files of `log/` fill it within an hour but never pass it at any op of the
//! disk. The budget comes from the settle of the tree at 128 MiB.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::os::unix::fs::MetadataExt as _;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use rand::{Rng as _, SeedableRng as _};

use super::{PlacedTree, settle_tree};
use crate::flow::testing::{NOW, PATIENCE, Run, free};
use crate::mount_tests::{ID, MIB, memory, roots, tmpfs};
use crate::retention::Policy;
use crate::testing::facts;
use crate::{Privacy, QueryRow, Room, Source};

/// The bytes of the random path of each row, which zstd packs little.
const PATH_BYTES: usize = 4_000;

/// The rows of one batch, which the queue takes whole.
const BATCH: u64 = 400;

/// The rows past which the flood fails: far more than the half of the log holds packed.
const MOST_ROWS: u64 = 80_000;

/// The octets that the files of `log/` below `telemetry` take on the disk.
fn log_blocks(telemetry: &Path) -> u64 {
    let mut bytes = 0;
    let mut walk = vec![telemetry.join("log")];
    while let Some(folder) = walk.pop() {
        let Ok(entries) = std::fs::read_dir(&folder) else {
            continue;
        };
        for entry in entries.flatten() {
            let Ok(meta) = std::fs::symlink_metadata(entry.path()) else {
                continue;
            };
            if meta.is_dir() {
                walk.push(entry.path());
            } else if meta.is_file() {
                bytes += meta.blocks() * 512;
            }
        }
    }
    bytes
}

/// The random signs that the paths of the rows take their slices of: more than a frame
/// unpacks to, so no frame holds a slice twice and zstd packs the rows little.
const POOL_BYTES: usize = 6 << 20;

/// [`POOL_BYTES`] random signs of the 64 of base64url, of the seed 15: six bits of each byte.
fn random_signs() -> Vec<u8> {
    let mut pool = vec![0_u8; POOL_BYTES];
    rand::rngs::StdRng::seed_from_u64(15).fill(&mut pool[..]);
    let signs = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    for byte in &mut pool {
        *byte = signs[usize::from(*byte % 64)];
    }
    pool
}

/// The row `n` at `at`, whose path is the slice of [`PATH_BYTES`] signs of `pool` at the place
/// of `n`.
fn spread_row(pool: &[u8], at: i64, n: u64) -> QueryRow {
    let place = usize::try_from(n).unwrap() * PATH_BYTES % (pool.len() - PATH_BYTES);
    let path = std::str::from_utf8(&pool[place..place + PATH_BYTES]).unwrap();
    let mut facts = facts(at, 1, 0, Source::Forwarded);
    facts.name = Some(crate::testing::name(&format!("flood-{n}.example.")));
    facts.path = Some(path.to_owned());
    QueryRow::new(facts, Privacy::STORE_ALL)
}

/// The most seconds that the flood steps the clock: with the steps of the last flushes, it
/// stays within the hour of its rows, so no seal covers a segment.
const MOST_STEPS: u64 = 1_800;

/// Step the clock a second at a time while the writer is apart from the disk, which brings the
/// flush of what the intake took, until the intake took every item of the queue. Give the seconds
/// stepped.
fn stepped_until_taken(run: &Run) -> u64 {
    let shared = run.flow().shared();
    let taken = || {
        shared.queued.load(Ordering::Acquire) == 0
            && shared.handled.load(Ordering::Acquire) == shared.sent.load(Ordering::Acquire)
    };
    let (began, mut steps) = (Instant::now(), 0);
    while !taken() {
        assert!(
            began.elapsed() < PATIENCE,
            "the intake never took the queue"
        );
        if !shared.in_step.load(Ordering::Acquire) {
            run.step(Duration::from_secs(1));
            steps += 1;
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    steps
}

/// The budget of a tree in memory at the least room.
fn least_budget() -> super::Budget {
    let roots = roots();
    let _fake = tmpfs(&roots.runtime, 256 * MIB);
    let placed: PlacedTree = settle_tree(&memory(&roots, Room::LEAST_IN_MEMORY, ID)).unwrap();
    placed.budget
}

/// A flood of rows of random paths within one hour at the least room, so no seal covers a
/// segment and retention can delete none: the files of `log/` fill the half of the log to within
/// two segments of 64 MiB, never pass it at any op of the disk, and the log then says that it is
/// full and drops its input, not the queue. Break: the account takes twice its limit, or the log
/// takes 96 MiB.
#[test]
fn a_flood_fills_the_half_of_the_least_room_and_never_passes_it() {
    let budget = least_budget();
    assert_eq!(
        (budget.log_bytes, budget.size_bound),
        (64 << 20, 8 << 20),
        "the half of 128 MiB, in segments of 8 MiB"
    );
    let mut run = Run::new();
    run.size_bound = budget.size_bound;
    run.log_bytes = budget.log_bytes;
    run.policy = Some(Policy::of(budget.log_bytes, budget.size_bound));
    run.start(free());
    run.until_started();
    let telemetry = run.telemetry();
    let most = Arc::new(AtomicU64::new(0));
    {
        let (telemetry, most) = (telemetry.clone(), Arc::clone(&most));
        run.recorder.after_each(Some(Arc::new(move || {
            most.fetch_max(log_blocks(&telemetry), Ordering::AcqRel);
        })));
    }
    let feed = run.flow().feed();
    let shared = Arc::clone(run.flow().shared());
    let pool = random_signs();
    let (mut n, mut steps) = (0, 0);
    while shared.dropped.ever() == 0 {
        assert!(n < MOST_ROWS, "the log never filled: {n} rows");
        for one in n..n + BATCH {
            feed.record_stamped(spread_row(&pool, NOW + 1_000, one));
        }
        n += BATCH;
        steps += stepped_until_taken(&run);
        assert!(steps < MOST_STEPS, "the flood passed the hour of its rows");
    }
    run.flush_until("full", |flow| flow.health().full);
    run.recorder.after_each(None);
    let most = most.load(Ordering::Acquire);
    eprintln!("{n} rows in {steps} seconds: the log took {most} octets at most");
    assert!(most <= 64 << 20, "the log took {most} octets");
    assert!(
        most > (64 << 20) - 2 * (8 << 20),
        "the flood did not fill the half: {most} octets"
    );
    assert!(run.flow().health().full);
    assert_eq!(
        shared.dropped.lost_to_a_full_queue(),
        0,
        "the store dropped, not the queue"
    );
}
