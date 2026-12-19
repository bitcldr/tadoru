//! Retention through a redaction, at the least `retention_mib`. A segment that a redaction sealed,
//! and one that its step 4 wrote again, go by the age of their rows, not by the time of the job.
//! The blocks of the files of `log/` stay within the bound of the log through the job, and the
//! account charges each `.new` of step 4 while it stands beside its segment.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::os::unix::fs::MetadataExt as _;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rand::{Rng as _, SeedableRng as _};

use super::Outcome;
use super::fault_tests::{frames_under, synced};
use super::finish_tests::{open_gate, until_done};
use crate::flow::testing::{HOUR, NOW, PATIENCE, Run, free, send, switch, taken};
use crate::frame::{Body, Kind};
use crate::index::SegmentEntry;
use crate::segment::segment_bytes;
use crate::testing::facts;
use crate::{Column, Privacy, QueryRow, Source};

/// A day, in milliseconds.
const DAY: i64 = 24 * HOUR;

/// The least `retention_mib`, in bytes.
const LEAST: u64 = 64 << 20;

/// The size of a segment at [`LEAST`]: 8 MiB.
const SEGMENT: u64 = segment_bytes(64);

/// A started run at the least `retention_mib`, with `days` of retention.
fn least_run(days: u32) -> Run {
    least_run_out(days, free())
}

/// [`least_run`], with the hold of the backups `keep_out`.
fn least_run_out(days: u32, keep_out: Arc<dyn crate::keep_out::KeepBackupsOut>) -> Run {
    let mut run = Run::new();
    run.log_bytes = LEAST;
    run.size_bound = SEGMENT;
    run.retention_days = days;
    run.start(keep_out);
    run.until_started();
    run
}

/// The entry of the segment `number` in the catalog of the reads of `run`, where it holds one.
fn entry(run: &Run, number: u64) -> Option<SegmentEntry> {
    let (entries, _, _) = run.flow().flow_reads().catalog().entries();
    entries.into_iter().find(|entry| entry.number == number)
}

/// The next frame of rows of `run` goes into a segment of its own: the writer seals the open one
/// before it, by the rule of its size.
fn roll_next(run: &Run) {
    run.flow()
        .shared()
        .seal_before
        .lock()
        .unwrap()
        .push(Kind::Rows);
}

/// Step the clock of `run` by a flush, and wait until its writer ended each turn that the step
/// asked for: the flush, the close of the hours and the prune.
fn one_flush(run: &Run) {
    crate::testing::step_store(&run.clock, crate::flow::FLUSH_EVERY);
}

/// A redaction seals the open segment 2 and writes segments 1 and 2 again, at 21:00 of the day of
/// their rows, which came at 10:00. With one day of retention and no question after it, each
/// segment stays at 09:30 of the next day, and goes by the age of its rows at 14:00 of that day,
/// when the time of the job is still within the day. The catalog forgets each one, and its file
/// is gone. The log is far under its target all the while, so no prune by size takes them.
/// Breaks: the seal of a redaction leaves retention out, so segment 2 is not known and
/// never goes. The entry that step 4 writes again takes the time of the rewrite as the time of
/// its newest row, so neither segment goes at 14:00.
#[test]
fn a_segment_that_a_redaction_sealed_goes_by_age() {
    let run = least_run(1);
    send(&run, 0, 5, NOW);
    taken(&run);
    synced(&run);
    roll_next(&run);
    send(&run, 10, 5, NOW + 1);
    taken(&run);
    synced(&run);
    run.until("segment 2 is open", |flow| {
        flow.snapshot().segment() == Some(2)
    });
    // Three hours of both clocks, so the seals of the rollups cover the rows, then the wall
    // clock alone to 21:00 of the same day.
    run.step(Duration::from_millis(u64::try_from(3 * HOUR).unwrap()));
    run.clock.step_wall(8 * HOUR);
    one_flush(&run);
    let asked = run.clock.wall_ms();
    assert!(
        (NOW + 11 * HOUR..NOW + 12 * HOUR).contains(&asked),
        "{asked}"
    );
    let ticket = run
        .flow()
        .redact(Column::Name, true, "admin", asked, PATIENCE)
        .unwrap();
    open_gate(&run);
    until_done(&run, ticket);
    let done_at = run.clock.wall_ms();
    let mut paths = Vec::new();
    for number in [1, 2] {
        let found = entry(&run, number)
            .unwrap_or_else(|| panic!("the catalog does not know segment {number}"));
        assert_eq!(found.with_name, 0, "step 4 wrote it again: {found:?}");
        assert!(found.rows > 0, "{found:?}");
        let path = run.telemetry().join(found.place.path());
        assert!(path.exists(), "{}", path.display());
        paths.push(path);
    }
    // 09:30 of the next day: the rows are less than a day old.
    run.clock
        .step_wall(NOW + DAY - HOUR / 2 - run.clock.wall_ms());
    one_flush(&run);
    for (number, path) in [1, 2].into_iter().zip(&paths) {
        assert!(
            entry(&run, number).is_some(),
            "segment {number} went before its rows were a day old"
        );
        assert!(path.exists(), "{}", path.display());
    }
    // 14:00 of the next day: the rows are past the day, the job is not.
    run.clock
        .step_wall(NOW + DAY + 4 * HOUR - run.clock.wall_ms());
    let account = run.account.as_ref().unwrap();
    let (usage, policy) = (account.usage(), account.policy());
    assert!(usage.bytes <= policy.target, "{usage:?} {policy:?}");
    assert!(usage.segments < policy.max_segments, "{usage:?} {policy:?}");
    run.flush_until("the prune by age", |_| {
        entry(&run, 1).is_none() && entry(&run, 2).is_none()
    });
    assert!(
        run.clock.wall_ms() - DAY < done_at,
        "the time of the job is still within its day"
    );
    for path in &paths {
        assert!(!path.exists(), "{}", path.display());
    }
}

/// The bytes of the random path of each row of a flood, which zstd packs little.
const PATH_BYTES: usize = 4_000;

/// The rows of one batch, which the queue takes whole.
const BATCH: u64 = 400;

/// The random signs that the paths take their slices of: more than a frame unpacks to.
const POOL_BYTES: usize = 6 << 20;

/// [`POOL_BYTES`] random signs of the 64 of base64url, of the seed 7.
fn random_signs() -> Vec<u8> {
    let mut pool = vec![0_u8; POOL_BYTES];
    rand::rngs::StdRng::seed_from_u64(7).fill(&mut pool[..]);
    let signs = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    for byte in &mut pool {
        *byte = signs[usize::from(*byte % 64)];
    }
    pool
}

/// The row `n` at `at`, with a name, a client and the path of [`PATH_BYTES`] signs of `pool` at
/// the place of `n`. A purge of the clients keeps the path, so a segment written again takes
/// about the blocks of the old one.
fn path_row(pool: &[u8], at: i64, n: u64) -> QueryRow {
    let place = usize::try_from(n).unwrap() * PATH_BYTES % (pool.len() - PATH_BYTES);
    let path = std::str::from_utf8(&pool[place..place + PATH_BYTES]).unwrap();
    let mut facts = facts(at, 1, 0, Source::Forwarded);
    facts.name = Some(crate::testing::name(&format!("flood-{n}.example.")));
    let [_, _, high, low] = u32::try_from(n).unwrap().to_be_bytes();
    facts.client = Some(std::net::IpAddr::from([10, 9, high, low]));
    facts.path = Some(path.to_owned());
    QueryRow::new(facts, Privacy::STORE_ALL)
}

/// Step the clock of `run` a second at a time while the writer is apart from the disk, until the
/// intake took every item of the queue. The seconds stepped.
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

/// The octets that the files of `log/` below `telemetry` take on the disk, and each `.new` among
/// them: its path below `telemetry` and its octets.
fn log_blocks(telemetry: &Path) -> (u64, Vec<(String, u64)>) {
    let (mut all, mut new) = (0, Vec::new());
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
                let bytes = meta.blocks() * 512;
                all += bytes;
                if entry.file_name().to_string_lossy().ends_with(".new") {
                    let path = entry.path();
                    let below = path.strip_prefix(telemetry).unwrap();
                    new.push((below.to_string_lossy().into_owned(), bytes));
                }
            }
        }
    }
    (all, new)
}

/// What the test saw in step 4, after the `.new` of a segment took its blocks and before its
/// rename: the blocks of `log/`, what the account charged, and each `.new` with its blocks and
/// the charge of its entry in the account.
#[derive(Debug, Clone)]
struct Sample {
    blocks: u64,
    charged: u64,
    news: Vec<(String, u64, Option<u64>)>,
}

/// The rows that the log of `shared` dropped for want of room, apart from those of a full queue.
fn store_drops(shared: &crate::flow::shared::Shared) -> u64 {
    shared.dropped.ever() - shared.dropped.lost_to_a_full_queue()
}

/// A flood of rows fills the log at the least `retention_mib` to within two segments of its bound.
/// A purge needs room for a segment, so it is still admitted. The purge of the clients then writes
/// each segment again, each `.new` about as large as its segment, while the flood goes on through
/// the whole job, paced by the intake, so the queue loses no row. After the first rewrite a backup
/// holds the lock, so the job waits between two segments and no prune runs. Meanwhile the appends
/// take the room, and the log drops rows for want of room. Then the backup ends, and the job goes
/// on in a full log. At each op of the disk the files of `log/` take at most `retention_mib`. In
/// step 4, after each `.new` took its blocks and before its rename, they still do, the account
/// charges at least the blocks that they take, and the entry of each `.new` holds its blocks. The
/// job ends. Each segment up to the boundary was written again or went by the prune, and no row up
/// to the line keeps a client. Breaks: the account charges no `.new`, so its entry is gone. A lack
/// of room for a `.new` is a try, so the job stalls.
#[test]
fn the_log_stays_under_its_limit_through_a_redaction() {
    let backup = Arc::new(AtomicBool::new(false));
    let run = least_run_out(3650, switch(Arc::clone(&backup)));
    let telemetry = run.telemetry();
    let account = Arc::clone(run.account.as_ref().unwrap());
    assert_eq!(account.policy().limit, LEAST);
    let most = Arc::new(AtomicU64::new(0));
    {
        let (telemetry, most) = (telemetry.clone(), Arc::clone(&most));
        run.recorder.after_each(Some(Arc::new(move || {
            most.fetch_max(log_blocks(&telemetry).0, Ordering::AcqRel);
        })));
    }
    let feed = run.flow().feed();
    let shared = Arc::clone(run.flow().shared());
    let pool = random_signs();
    let mut n = 0;
    let mut flood = |run: &Run| {
        let at = run.clock.wall_ms();
        for one in n..n + BATCH {
            feed.record_stamped(path_row(&pool, at, one));
        }
        n += BATCH;
        stepped_until_taken(run);
    };
    let began = Instant::now();
    while account.usage().bytes < LEAST - 2 * SEGMENT {
        assert_eq!(shared.dropped.ever(), 0, "the log filled before the job");
        assert!(began.elapsed() < PATIENCE, "the flood never filled the log");
        // Within the hour of its rows, no seal covers a segment, so no prune takes one.
        assert!(
            run.clock.wall_ms() < NOW + HOUR,
            "the flood passed the hour of its rows"
        );
        flood(&run);
    }
    synced(&run);
    let before = account.usage();
    let samples = Arc::new(Mutex::new(Vec::new()));
    {
        let (telemetry, account, samples, backup) = (
            telemetry.clone(),
            Arc::clone(&account),
            Arc::clone(&samples),
            Arc::clone(&backup),
        );
        run.flow()
            .shared()
            .redaction_hooks
            .before_check
            .every(move || {
                let (blocks, news) = log_blocks(&telemetry);
                let news = news
                    .into_iter()
                    .map(|(path, bytes)| {
                        let charge = account.charge_of(&path);
                        (path, bytes, charge)
                    })
                    .collect();
                let mut samples = samples.lock().unwrap();
                samples.push(Sample {
                    blocks,
                    charged: account.usage().bytes,
                    news,
                });
                // The segment in work ends its turn. The next one waits for the backup.
                if samples.len() == 1 {
                    backup.store(true, Ordering::Release);
                }
            });
    }
    // The last segment and the line of the boundary of the job, from its job file.
    let boundary = Arc::new(Mutex::new(None));
    {
        let (boundary, file) = (Arc::clone(&boundary), telemetry.join(super::JOB_FILE));
        run.flow()
            .shared()
            .redaction_hooks
            .after_boundary
            .set(move || {
                if let Ok(bytes) = std::fs::read(&file)
                    && let super::Found::Job(job) = super::job_of(&bytes)
                    && let Some(at) = job.boundary
                {
                    *boundary.lock().unwrap() = Some((at.segment, at.line));
                }
            });
    }
    let ticket = run
        .flow()
        .redact(Column::Client, true, "admin", run.clock.wall_ms(), PATIENCE)
        .unwrap();
    open_gate(&run);
    // The flood goes on through the whole job, a batch and a flush at a time. The backup ends
    // once the log dropped rows for room while it held the lock.
    let (began, mut waits, mut held_drops) = (Instant::now(), Vec::new(), None);
    loop {
        match run.flow().wait_redaction(ticket, Duration::ZERO) {
            Outcome::Done(_) => break,
            Outcome::Unknown => panic!("{ticket:?} is unknown"),
            Outcome::Pending | Outcome::TimedOut => {}
        }
        let health = run.flow().health();
        if let Some(why) = health.redaction_waits.clone()
            && !waits.contains(&why)
        {
            waits.push(why);
        }
        assert!(
            began.elapsed() < PATIENCE,
            "the job did not end: backup held {}, {held_drops:?} dropped for room at the hold, \
             {} now, {} rows sent, samples {:?}, {health:?}",
            backup.load(Ordering::Acquire),
            store_drops(&shared),
            n,
            samples.lock().unwrap(),
        );
        if backup.load(Ordering::Acquire) {
            let at_hold = *held_drops.get_or_insert(store_drops(&shared));
            if store_drops(&shared) > at_hold && health.full {
                backup.store(false, Ordering::Release);
            }
        }
        flood(&run);
        // A flush after each batch, so the rows of the flood reach the log between the turns
        // of the job.
        one_flush(&run);
    }
    let done_drops = store_drops(&shared);
    run.flow().shared().redaction_hooks.before_check.clear();
    run.flow().shared().redaction_hooks.after_boundary.clear();
    run.recorder.after_each(None);
    let samples = samples.lock().unwrap().clone();
    let most = most.load(Ordering::Acquire);
    eprintln!(
        "{n} rows, {before:?} before the job, {held_drops:?} dropped for room at the hold, \
         {done_drops} at the end, {most} octets at most, waits {waits:?}, {samples:?}"
    );
    assert_eq!(
        shared.dropped.lost_to_a_full_queue(),
        0,
        "the queue lost rows"
    );
    assert!(!backup.load(Ordering::Acquire), "the backup never ended");
    assert!(
        done_drops > 0,
        "the log dropped no row for room in the job: {samples:?}"
    );
    assert!(!samples.is_empty(), "step 4 wrote no segment again");
    for sample in &samples {
        assert!(!sample.news.is_empty(), "no .new stood: {sample:?}");
        assert!(sample.blocks <= LEAST, "{sample:?}");
        assert!(
            sample.charged >= sample.blocks,
            "the account charges less than the blocks: {sample:?}"
        );
        for (path, bytes, charge) in &sample.news {
            assert!(
                charge.is_some_and(|charge| charge >= *bytes),
                "the entry of {path} does not hold its {bytes} octets: {sample:?}"
            );
        }
    }
    let largest = samples
        .iter()
        .flat_map(|sample| sample.news.iter().map(|(_, bytes, _)| *bytes))
        .max()
        .unwrap();
    assert!(
        largest > SEGMENT / 2,
        "each .new took few blocks: {largest}"
    );
    assert!(most <= LEAST, "the log took {most} octets");
    // Each segment up to the boundary was written again, or the prune took it.
    let (last, line) = boundary.lock().unwrap().expect("the job wrote no boundary");
    for number in 1..=last {
        if let Some(found) = entry(&run, number) {
            assert_eq!(found.with_client, 0, "{found:?}");
        }
    }
    let mut kept = 0;
    frames_under(&telemetry.join("log"), &mut |_, body| {
        if let Body::Rows(rows) = body {
            kept += rows
                .iter()
                .filter(|row| row.id <= line && crate::segment::holds(row, Column::Client))
                .count();
        }
    });
    assert_eq!(kept, 0, "rows up to the line keep a client");
}
