//! The tests of retention and room in the writer: the bound of the files of the log at every op,
//! the crash images of a prune, a flood within an hour, the age and the count of the segments, a
//! backup that holds the lock, a start that finds no room, a start that seals first, a prune in a
//! wait of the start, and a prune for a slot of the count within a close.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::durable::Tree;
use crate::durable::images::Image;
use crate::flow::clock::Clock;
use crate::flow::testing::{HOUR, NOW, PATIENCE, Run, all_frames, free, send, switch, taken};
use crate::flow::{FLUSH_EVERY, Flow};
use crate::retention::{self, Bound, Held, Policy};
use crate::rollup::bench::{Bench, in_the_seals};
use crate::rollup::{Found, HOUR_MS, OPEN_HOUR};
use crate::segment::{self, Known};
use crate::testing::facts;
use crate::{Privacy, QueryRow, Source, frame};

const DAY: i64 = 24 * HOUR;

const ONE_HOUR: Duration = Duration::from_secs(3600);

/// A row at `at` whose name holds 180 random letters, so zstd packs it little.
fn spread_row(at: i64, n: u64) -> QueryRow {
    let letters: String = (0..180)
        .map(|_| char::from(b'a' + rand::random::<u8>() % 26))
        .collect();
    let mut facts = facts(at, 1, 0, Source::Cache);
    facts.name = Some(crate::testing::name(&format!("n{n}.{letters}.example.")));
    QueryRow::new(facts, Privacy::STORE_ALL)
}

/// Send `count` spread rows at `at`, in batches that the queue holds, each taken by the intake.
fn send_spread(run: &Run, from: u64, count: u64, at: i64) {
    let feed = run.flow().feed();
    let mut n = from;
    while n < from + count {
        let end = (n + 1_000).min(from + count);
        for one in n..end {
            feed.record_stamped(spread_row(at, one));
        }
        taken(run);
        n = end;
    }
}

/// Step the clock by a flush until the log holds `count` questions of the hour `hour`, and every
/// row that the writer took is synced.
fn synced_hour(run: &Run, hour: i64, count: u64) {
    run.flush_until("the rows of the hour synced", |flow| {
        let logged = logged(&run.telemetry(), hour);
        let state = flow.shared().lock();
        logged >= count && state.chunks.is_empty() && state.in_flight.is_none()
    });
}

/// Step the clock by a flush until `holds`, for 40 flushes at most, and say the state of the
/// account, the health and the segments where it does not.
fn flushes_until(run: &Run, tree: &Tree, what: &str, holds: impl Fn(&Flow) -> bool) {
    for _ in 0..40 {
        let settle = Instant::now();
        while settle.elapsed() < Duration::from_millis(300) {
            if holds(run.flow()) {
                return;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        run.step(FLUSH_EVERY);
    }
    let usage = run.account.as_ref().map(|account| account.usage());
    panic!(
        "{what}: not within 40 flushes; {usage:?}; {:?}; {:?}",
        run.flow().health(),
        numbers(tree)
    );
}

/// Step the clock by a flush until every row that the intake took is synced. The first step lets
/// the intake publish the rows that it holds.
fn synced(run: &Run) {
    run.step(FLUSH_EVERY);
    run.flush_until("every row synced", |flow| {
        let state = flow.shared().lock();
        state.chunks.is_empty()
            && state.in_flight.is_none()
            && state.fresh_rows == 0
            && state.unnumbered.is_empty()
    });
}

/// The bytes of the blocks of each regular file under `log/` of `telemetry`, never through a link,
/// and the identity of each.
fn log_blocks(telemetry: &Path) -> (u64, BTreeSet<(u64, u64)>) {
    use std::os::unix::fs::MetadataExt;
    let (mut bytes, mut files) = (0, BTreeSet::new());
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
                files.insert((meta.dev(), meta.ino()));
            }
        }
    }
    (bytes, files)
}

/// The numbers of the segments of the log, in order, as the start reads them through `tree`.
fn numbers(tree: &Tree) -> Vec<u64> {
    let mut numbers: Vec<u64> = surveyed(tree)
        .iter()
        .filter_map(|known| known.number)
        .collect();
    numbers.sort_unstable();
    numbers
}

/// The count of the segment files of the log, read with no op of the durable layer.
fn files(telemetry: &Path) -> u64 {
    crate::rollup::bench::segment_paths(telemetry).len() as u64
}

/// The questions of the hour `hour` in the frames of rows of the log, read with no op of the
/// durable layer, so a delete of the writer meanwhile only takes a file out of the count.
fn logged(telemetry: &Path, hour: i64) -> u64 {
    let mut count = 0;
    for path in crate::rollup::bench::segment_paths(telemetry) {
        let Ok(bytes) = std::fs::read(telemetry.join(&path)) else {
            continue;
        };
        let (mut at, mut unpacked) = (0, Vec::new());
        while let Ok(frame::Read::Valid { header, body }) =
            frame::read(&bytes, at, frame::Before::default(), &mut unpacked)
        {
            if let frame::Body::Rows(rows) = &body {
                count += rows
                    .iter()
                    .filter(|row| row.at.div_euclid(HOUR) * HOUR == hour)
                    .count() as u64;
            }
            at += header.frame_len();
        }
    }
    count
}

/// The questions of the seals of each hour, from the month files, read with no op of the durable
/// layer.
fn sealed_by_hour(root: &Path) -> BTreeMap<i64, u64> {
    let mut sealed = BTreeMap::new();
    let Ok(entries) = std::fs::read_dir(root.join("telemetry/rollups")) else {
        return sealed;
    };
    for entry in entries.flatten() {
        let Ok(bytes) = std::fs::read(entry.path()) else {
            continue;
        };
        let (mut at, mut unpacked) = (0, Vec::new());
        while let Ok(frame::Read::Valid { header, body }) =
            frame::read(&bytes, at, frame::Before::default(), &mut unpacked)
        {
            if let frame::Body::Seal(seal) = &body {
                if seal.counters.queries > 0 {
                    *sealed.entry(seal.hour).or_default() += seal.counters.queries;
                }
                for correction in &seal.corrections {
                    *sealed.entry(correction.hour).or_default() += correction.counters.queries;
                }
            }
            at += header.frame_len();
        }
    }
    sealed
}

/// The questions of the seals of each hour of the store under `root`, through the reads of the
/// rollups, for a copy that nothing writes.
fn sealed_in(root: &Path) -> BTreeMap<i64, u64> {
    in_the_seals(root)
        .into_iter()
        .map(|(hour, counters)| (hour, counters.queries))
        .collect()
}

/// The hours that the daily lists of `day` miss, and the hours whose names they name, from the
/// month files, read with no op of the durable layer.
fn daily_of(root: &Path, day: i64) -> Option<(u32, u32)> {
    let entries = std::fs::read_dir(root.join("telemetry/rollups")).ok()?;
    for entry in entries.flatten() {
        let Ok(bytes) = std::fs::read(entry.path()) else {
            continue;
        };
        let (mut at, mut unpacked) = (0, Vec::new());
        while let Ok(frame::Read::Valid { header, body }) =
            frame::read(&bytes, at, frame::Before::default(), &mut unpacked)
        {
            if let frame::Body::DailyLists(lists) = &body
                && lists.day == day
            {
                return Some((lists.missing, lists.named[0]));
            }
            at += header.frame_len();
        }
    }
    None
}

/// The wall clock of `run`.
fn wall(run: &Run) -> i64 {
    Clock::Manual(Arc::clone(&run.clock)).wall_ms()
}

/// Wait until the writer waits with nothing due at the time of the clock, which stands still
/// meanwhile: each turn and each try of the start that the clock made due ended.
fn idle(run: &Run) {
    let (told, heard) = std::sync::mpsc::channel();
    run.flow().shared().idle.set(move || {
        let _ = told.send(());
    });
    heard
        .recv_timeout(PATIENCE)
        .expect("the writer waits with nothing due");
}

/// Hold the writer where it next waits with nothing due, step the clock by `by` in one step
/// meanwhile, and let it go: no turn of the writer reads the clock across the step.
fn jump_while_idle(run: &Run, by: Duration) {
    let (held, heard) = std::sync::mpsc::channel();
    let (go, waits) = std::sync::mpsc::channel::<()>();
    run.flow().shared().idle.set(move || {
        let _ = held.send(());
        let _ = waits.recv();
    });
    heard
        .recv_timeout(PATIENCE)
        .expect("the writer waits with nothing due");
    run.clock.step(by);
    go.send(()).unwrap();
}

/// The tree of the surveys of `run`, made before its writer starts, so that no make of a tree walks
/// the folders of the log while a prune of the writer removes them.
fn survey_tree(run: &Run) -> Tree {
    assert!(
        run.flow.is_none(),
        "the tree of the surveys comes before the writer"
    );
    Tree::make(run.root.path(), "telemetry", free()).unwrap()
}

/// The segments of the log as the start finds them, read through `tree` with no write. A survey
/// that races a delete of the writer can fail on the file that went, or leave it out where it went
/// between the list of a folder and its open: the survey goes again until two in a row find the
/// same files.
fn surveyed(tree: &Tree) -> Vec<Known> {
    let files = |found: &[Known]| -> Vec<_> {
        found
            .iter()
            .map(|known| (known.number, known.place))
            .collect()
    };
    let began = Instant::now();
    let mut last: Option<Vec<Known>> = None;
    loop {
        assert!(began.elapsed() < PATIENCE, "no two surveys in a row agree");
        if let Ok(found) = segment::survey(tree) {
            if last
                .as_deref()
                .is_some_and(|last| files(last) == files(&found))
            {
                return found;
            }
            last = Some(found);
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

fn open_reader(
    telemetry: &Path,
    path: &str,
) -> impl FnOnce() -> std::io::Result<Option<File>> + use<> {
    let path = telemetry.join(path);
    move || match File::open(path) {
        Ok(file) => Ok(Some(file)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

/// The bound of `L` at every op of the durable layer, before any prune can hide a pass: after each
/// op, the blocks of every file under `log/` and of each held descriptor of a deleted file stay
/// within the bound, and within what the account holds. The run rolls by size, closes hours,
/// holds four reads of segments that the prune then deletes, and deletes the oldest by size only
/// once the seals cover them.
#[test]
fn the_files_of_the_log_never_pass_their_bound_at_any_op() {
    let limit: u64 = 10 << 20;
    let mut run = Run::new();
    run.size_bound = 64 << 10;
    run.policy = Some(Policy {
        limit,
        target: limit - (3 << 19),
        max_segments: retention::MAX_SEGMENTS,
    });
    let tree = survey_tree(&run);
    run.start(free());
    run.until_started();
    let account = Arc::clone(run.account.as_ref().unwrap());
    let telemetry = run.telemetry();
    let holds: Arc<Mutex<Vec<Held<File>>>> = Arc::new(Mutex::new(Vec::new()));
    let (most, ops, under) = (
        Arc::new(AtomicU64::new(0)),
        Arc::new(AtomicU64::new(0)),
        Arc::new(AtomicBool::new(true)),
    );
    {
        let (telemetry, holds, account) =
            (telemetry.clone(), Arc::clone(&holds), Arc::clone(&account));
        let (most, ops, under) = (Arc::clone(&most), Arc::clone(&ops), Arc::clone(&under));
        run.recorder.after_each(Some(Arc::new(move || {
            let (mut bytes, files) = log_blocks(&telemetry);
            for held in holds.lock().unwrap().iter() {
                let stat = rustix::fs::fstat(held.file()).unwrap();
                if !files.contains(&retention::identity(&stat)) {
                    bytes += retention::blocks(&stat);
                }
            }
            most.fetch_max(bytes, Ordering::AcqRel);
            ops.fetch_add(1, Ordering::AcqRel);
            if bytes > account.usage().bytes {
                under.store(false, Ordering::Release);
            }
        })));
    }
    let mut sent: BTreeMap<i64, u64> = BTreeMap::new();
    let mut next = 0;
    let mut hours = 0;
    while account.usage().held < 4 || run.flow().health().retention.is_none() {
        assert!(
            hours < 30,
            "no delete by size in 30 hours: {:?}",
            account.usage()
        );
        let at = NOW + hours * HOUR + 1_000;
        send_spread(&run, next, 1_500, at);
        *sent.entry(at.div_euclid(HOUR) * HOUR).or_default() += 1_500;
        next += 1_500;
        synced(&run);
        // Hold four reads of the oldest segments, which the prune deletes later. The survey goes
        // first: its reads run the check after each op, which takes the lock of the holds.
        let found = surveyed(&tree);
        let mut held = holds.lock().unwrap();
        for known in found.iter().filter(|known| known.number.is_some()) {
            if held.len() >= 4 {
                break;
            }
            let path = known.place.path();
            if held
                .iter()
                .all(|one| account.generation(&path) != Some(one.generation()))
            {
                let read = account.open(&path, open_reader(&telemetry, &path)).unwrap();
                held.extend(read);
            }
        }
        drop(held);
        run.step(ONE_HOUR);
        hours += 1;
    }
    // The bound held through the rolls, the closes and the deletes: a charge that missed some
    // blocks fails here, before its excess makes the input drop and leaves the last hour unsealed.
    assert!(
        most.load(Ordering::Acquire) <= limit,
        "{} of {limit}",
        most.load(Ordering::Acquire)
    );
    assert!(under.load(Ordering::Acquire), "a measure past the account");
    run.step(3 * ONE_HOUR);
    run.flush_until("the last seals", |_| {
        sealed_by_hour(run.root.path()).keys().max() >= sent.keys().max()
    });
    run.recorder.after_each(None);
    let most = most.load(Ordering::Acquire);
    assert!(most <= limit, "{most} of {limit}");
    assert!(under.load(Ordering::Acquire), "a measure past the account");
    let ops = ops.load(Ordering::Acquire);
    assert!(ops > 100, "{ops} ops");
    let health = run.flow().health();
    assert_eq!(
        health.retention.map(|retained| retained.bound),
        Some(Bound::Size)
    );
    assert!(!health.full);
    assert_eq!(run.flow().shared().dropped.ever(), 0);
    // The deletes took the oldest: the numbers that stay are one run up to the open segment.
    let kept = numbers(&tree);
    assert!(kept[0] > 1, "{kept:?}");
    assert_eq!(
        kept.len() as u64,
        kept[kept.len() - 1] - kept[0] + 1,
        "{kept:?}"
    );
    // The deletes took rows, and the seals count every row that was sent, those of the deleted
    // segments too.
    assert!(
        sent.iter()
            .any(|(hour, count)| logged(&telemetry, *hour) < *count)
    );
    let sealed = sealed_by_hour(run.root.path());
    for (hour, count) in &sent {
        assert_eq!(sealed.get(hour), Some(count), "the hour {hour}");
    }
    let usage = account.usage();
    assert_eq!(usage.excesses, 0);
    holds.lock().unwrap().clear();
    assert_eq!(account.usage().held, 0);
}

/// What a run sent before a mark of the recorder, synced, and after it, not known to be synced.
struct History {
    synced: BTreeMap<i64, u64>,
    after: BTreeMap<i64, u64>,
}

/// On each crash image of the turns of the prune: each segment that is not in the image any more
/// went only where the durable seals of the image cover its input, and a start on the image counts
/// each hour within what the run sent. Each synced question counts. A complete frame of questions
/// that no sync covered counts where it survived the cut, once. The rest of what the run sent is
/// a classified loss: input that no sync covered at the cut.
#[test]
fn each_crash_image_of_a_prune_keeps_every_synced_question_counted() {
    let mut run = Run::new();
    run.size_bound = 8 << 10;
    run.policy = Some(Policy {
        limit: 64 << 20,
        target: 0,
        max_segments: retention::MAX_SEGMENTS,
    });
    let tree = survey_tree(&run);
    run.start(free());
    run.until_started();
    let mut history = History {
        synced: BTreeMap::new(),
        after: BTreeMap::new(),
    };
    let mut next = 0;
    let mut images = 0;
    let mut deletes_seen = 0;
    let mut files = Vec::new();
    for hours in 0..4 {
        let at = NOW + hours * HOUR + 1_000;
        let hour = at.div_euclid(HOUR) * HOUR;
        send_spread(&run, next, 80, at);
        next += 80;
        synced_hour(&run, hour, 80);
        for (hour, count) in std::mem::take(&mut history.after) {
            *history.synced.entry(hour).or_default() += count;
        }
        *history.synced.entry(hour).or_default() += 80;
        let before = surveyed(&tree);
        let from = run.recorder.mark();
        // Rows that the step syncs, or that a cut loses.
        send_spread(&run, next, 20, at + 60_000);
        next += 20;
        *history.after.entry(hour).or_default() += 20;
        run.step(ONE_HOUR);
        run.until("the close of the hour", |_| {
            sealed_by_hour(run.root.path()).contains_key(&hour)
        });
        let seen = history.synced[&hour] + history.after[&hour];
        synced_hour(&run, hour, seen);
        files.push(numbers(&tree));
        // The first deletes of input come at the close of the third hour.
        if hours != 2 {
            continue;
        }
        let now = Clock::Manual(Arc::clone(&run.clock)).wall_ms();
        let mut seen = BTreeSet::new();
        run.recorder.each_image(from, &mut |image: &Image| {
            let mut hasher = std::hash::DefaultHasher::new();
            for (path, entry) in image.tree() {
                let bytes = match entry {
                    crate::durable::images::Entry::File(bytes) => Some(bytes),
                    crate::durable::images::Entry::Folder => None,
                };
                std::hash::Hash::hash(&(path, bytes), &mut hasher);
            }
            if !seen.insert(std::hash::Hasher::finish(&hasher)) {
                return;
            }
            images += 1;
            // A start on an image is slow: one in four of the images after a delete takes one,
            // and one in 32 of the others. Each image after a delete checks its floor.
            let gone = before.iter().any(|known| {
                image
                    .file(&format!("telemetry/{}", known.place.path()))
                    .is_none()
            });
            let full = images % if gone { 4 } else { 32 } == 0;
            if gone || full {
                deletes_seen += check_image(image, &before, &history, now, full);
            }
        });
    }
    assert!(
        deletes_seen > 0,
        "no image after a delete of {images}: {files:?}"
    );
    assert!(images > 20, "{images} images");
}

/// The checks of one image, with a start on it where `full` or where a segment went in it. The
/// segments that went.
fn check_image(image: &Image, before: &[Known], history: &History, now: i64, full: bool) -> usize {
    let copy = tempfile::tempdir().unwrap();
    image.write_to(copy.path()).unwrap();
    let tree = Tree::make(copy.path(), "telemetry", free()).unwrap();
    // The deletes first, before a start changes the month files.
    let found = Found::read(&tree).unwrap();
    let ends = found.seal_ends();
    let open = ends.iter().map(|(end, _)| *end).max().unwrap();
    let floor = Found::floor_rule(ends, open);
    let mut gone = 0;
    for known in before {
        let path = format!("telemetry/{}", known.place.path());
        if image.file(&path).is_none() {
            gone += 1;
            assert!(
                known.covered(floor),
                "{} went with its input past the floor {floor:?}, in {}",
                known.place.path(),
                image.describe()
            );
        }
    }
    drop(tree);
    if !full {
        return gone;
    }
    let (mut bench, _) = Bench::start(copy.path(), now, OPEN_HOUR, 400);
    bench.flush(now + 3 * HOUR_MS);
    drop(bench);
    let counted = sealed_in(copy.path());
    let hours: BTreeSet<i64> = history
        .synced
        .keys()
        .chain(history.after.keys())
        .copied()
        .collect();
    for hour in hours {
        let synced = history.synced.get(&hour).copied().unwrap_or(0);
        let after = history.after.get(&hour).copied().unwrap_or(0);
        let count = counted.get(&hour).copied().unwrap_or(0);
        let lost = (synced + after).saturating_sub(count);
        assert!(
            count >= synced && count <= synced + after && lost <= after,
            "the hour {hour}: {count} counted, {synced} synced, {after} after the mark, {lost} lost, in {}; seals {counted:?}",
            image.describe(),
        );
    }
    gone
}

/// The flow of a run whose log holds `limit` bytes at most, with small segments.
fn bounded(limit: u64, target: u64) -> Run {
    let mut run = Run::new();
    run.size_bound = 64 << 10;
    run.policy = Some(Policy {
        limit,
        target,
        max_segments: retention::MAX_SEGMENTS,
    });
    run
}

/// A flood within one hour fills the log to its bound: the input of each flush that finds no room
/// drops and counts as `store_full`, the health says `full`, and the bound holds. A close of three
/// hours lets the prune delete the flood, and the log takes input again: `full` clears at the
/// first flush that takes its input, and `retention` names the bound.
#[test]
fn a_flood_within_an_hour_drops_its_input_and_the_log_takes_input_again_after_the_closes() {
    let limit: u64 = 9 << 20;
    let mut run = bounded(limit, (8 << 20) + (256 << 10));
    let tree = survey_tree(&run);
    run.start(free());
    run.until_started();
    let telemetry = run.telemetry();
    let dropped = || run.flow().shared().dropped.ever();
    let mut next = 0;
    while dropped() == 0 {
        assert!(next < 200_000, "no drop");
        send_spread(&run, next, 2_000, NOW + 1_000);
        next += 2_000;
        run.step(FLUSH_EVERY);
    }
    run.flush_until("full", |flow| flow.health().full);
    assert!(log_blocks(&telemetry).0 <= limit);
    // One close three hours later seals the hour of the flood and, apart, the empty hours after
    // it: by the rule of the start, the seals then cover the flood, and the prune deletes it.
    run.step(3 * ONE_HOUR);
    run.flush_until("a delete", |flow| flow.health().retention.is_some());
    send_spread(&run, next, 10, NOW + 3 * HOUR + 5_000);
    flushes_until(&run, &tree, "room again", |flow| !flow.health().full);
    let health = run.flow().health();
    assert_eq!(
        health.retention.map(|retained| retained.bound),
        Some(Bound::Size)
    );
    assert!(log_blocks(&telemetry).0 <= limit);
    let kept = numbers(&tree);
    assert!(kept[0] > 1, "{kept:?}");
}

/// Age at the writer: a segment goes once its newest row is a day past the days of retention, the
/// empty segments of the later days with it, and the open segment stays.
#[test]
fn a_segment_goes_by_age_at_the_writer_and_the_open_one_stays() {
    let mut run = bounded(1 << 30, 1 << 30);
    run.retention_days = 2;
    let tree = survey_tree(&run);
    run.start(free());
    run.until_started();
    send_spread(&run, 0, 20, NOW + 1_000);
    synced_hour(&run, NOW, 20);
    let first = numbers(&tree);
    // Up to an hour before two days past the rows, with the closes of every hour: none goes yet.
    run.step(47 * ONE_HOUR);
    run.step(FLUSH_EVERY);
    idle(&run);
    run.step(FLUSH_EVERY);
    idle(&run);
    assert!(run.flow().health().retention.is_none());
    assert_eq!(numbers(&tree)[0], first[0]);
    run.step(2 * ONE_HOUR);
    run.flush_until("the delete by age", |flow| {
        flow.health().retention.is_some()
    });
    assert_eq!(
        run.flow().health().retention.map(|retained| retained.bound),
        Some(Bound::Days)
    );
    let kept = numbers(&tree);
    assert!(kept[0] > first[0], "{kept:?} of {first:?}");
    assert!(!kept.is_empty());
}

/// A backup that holds the prune lock stops every delete of a turn, and the next turn after the
/// backup deletes.
#[test]
fn a_backup_that_holds_the_lock_stops_every_delete_until_it_ends() {
    let held = Arc::new(AtomicBool::new(false));
    let mut run = bounded(64 << 20, 0);
    let tree = survey_tree(&run);
    run.start(switch(Arc::clone(&held)));
    run.until_started();
    held.store(true, Ordering::Release);
    // Each batch syncs before the next, so each one lands in a frame of its own, past the 64 KiB
    // of a segment, and the next batch rolls: one flush can take a whole batch in one frame.
    for batch in 0..4 {
        send_spread(&run, batch * 1_500, 1_500, NOW + 1_000);
        synced_hour(&run, NOW, (batch + 1) * 1_500);
    }
    let first = numbers(&tree);
    assert!(first.len() > 2, "{first:?}");
    run.step(3 * ONE_HOUR);
    idle(&run);
    run.step(FLUSH_EVERY);
    idle(&run);
    assert!(run.flow().health().retention.is_none());
    assert_eq!(numbers(&tree)[0], first[0]);
    held.store(false, Ordering::Release);
    run.step(ONE_HOUR);
    run.flush_until("the delete", |flow| flow.health().retention.is_some());
    assert!(numbers(&tree)[0] > first[0]);
}

/// With a most of eight segment files and no segment that the seals cover, the rolls never make a
/// ninth file: the input that the open of a segment cannot take drops. Once the seals cover the
/// oldest, the open frees a slot by it.
#[test]
fn the_rolls_never_make_more_segment_files_than_the_most() {
    let mut run = Run::new();
    run.size_bound = 16 << 10;
    run.policy = Some(Policy {
        limit: 1 << 30,
        target: 1 << 30,
        max_segments: 8,
    });
    run.start(free());
    run.until_started();
    let telemetry = run.telemetry();
    let account = Arc::clone(run.account.as_ref().unwrap());
    let most = Arc::new(AtomicU64::new(0));
    {
        let (telemetry, most) = (telemetry.clone(), Arc::clone(&most));
        run.recorder.after_each(Some(Arc::new(move || {
            most.fetch_max(files(&telemetry), Ordering::AcqRel);
        })));
    }
    let mut next = 0;
    while run.flow().shared().dropped.ever() == 0 {
        assert!(next < 20_000, "no drop at the most");
        send_spread(&run, next, 100, NOW + 1_000);
        next += 100;
        run.step(FLUSH_EVERY);
    }
    assert!(most.load(Ordering::Acquire) <= 8);
    assert_eq!(account.usage().segments, 8);
    run.step(3 * ONE_HOUR);
    send_spread(&run, next, 100, NOW + 3 * HOUR + 1_000);
    run.flush_until("a delete by count", |flow| {
        flow.health().retention.is_some()
    });
    run.recorder.after_each(None);
    assert!(most.load(Ordering::Acquire) <= 8);
    assert_eq!(
        run.flow().health().retention.map(|retained| retained.bound),
        Some(Bound::Count)
    );
}

/// A start on a log at its bound with no segment that the seals cover: the start waits for room.
/// Meanwhile a query never waits, the items drop and count, the memory of the flow stays within
/// its bounds, the health says `starting` and `full`, and a stop returns within its limit.
#[test]
fn a_start_with_no_room_never_holds_a_query_and_stops_within_its_limit() {
    let mut run = bounded(64 << 20, 64 << 20);
    run.start(free());
    run.until_started();
    send_spread(&run, 0, 200, NOW + 1_000);
    synced(&run);
    assert!(run.stop());
    // The bound now is below what the log holds: no room for the start, and nothing covered.
    let (on_disk, _) = log_blocks(&run.telemetry());
    run.policy = Some(Policy {
        limit: on_disk,
        target: on_disk,
        max_segments: retention::MAX_SEGMENTS,
    });
    let mark = run.recorder.mark();
    run.start(free());
    for _ in 0..10 {
        if run.flow().health().full {
            break;
        }
        run.step(Duration::from_secs(1));
        std::thread::sleep(Duration::from_millis(200));
    }
    let health = run.flow().health();
    assert!(
        health.starting && health.full,
        "{health:?} {on_disk} {:#?}",
        run.recorder.lines(mark)
    );
    let feed = run.flow().feed();
    let began = Instant::now();
    for n in 0..20_000 {
        feed.record_stamped(spread_row(NOW + 2_000, n));
    }
    assert!(began.elapsed() < PATIENCE / 4);
    run.step(Duration::from_secs(5));
    let shared = Arc::clone(run.flow().shared());
    assert!(shared.peak.load(Ordering::Acquire) <= crate::flow::PENDING_BYTES + 16_384);
    assert!(shared.dropped.ever() > 0 || shared.queued.load(Ordering::Acquire) > 0);
    assert!(run.flow().health().starting);
    let flow: Flow = run.flow.take().unwrap();
    let limit = Duration::from_secs(2);
    let began = Instant::now();
    flow.stop(limit);
    assert!(
        began.elapsed() < limit + Duration::from_secs(3),
        "{:?}",
        began.elapsed()
    );
}

/// A step of room that fits the account alone, but leaves no room for the write of the frame that
/// asked for it, is not taken: the head of a new segment then allocates its own range, and the
/// segment opens. Taken, the step would refuse the head twice and stop the writes.
#[test]
fn a_step_of_room_that_leaves_no_room_for_its_frame_is_not_taken() {
    let root = tempfile::tempdir().unwrap();
    let tree = Tree::make(root.path(), "telemetry", free()).unwrap();
    let block = tree.block_size().unwrap();
    let probe = retention::Account::new(
        Policy {
            limit: u64::MAX,
            target: u64::MAX,
            max_segments: 8,
        },
        block,
    );
    let room = probe.allocation_charge(0, segment::ROOM_STEP);
    // The step fits alone, and the split of the write of the head after it does not.
    let limit = room + block;
    assert!(probe.write_charge(segment::ROOM_STEP, 0, 200) > block);
    let account = retention::bind(
        &tree,
        Policy {
            limit,
            target: limit,
            max_segments: 8,
        },
    )
    .unwrap();
    let place = segment::Place::of_day(NOW, 1).unwrap();
    tree.make_folders(&place.folder()).unwrap();
    let open = segment::OpenSegment::open(&tree, place, 1, [7; 16], NOW, segment::ROOM_STEP)
        .expect("the segment opens");
    drop(open);
    let (bytes, _) = log_blocks(tree.path());
    assert!(bytes < room, "{bytes} of the step {room}");
    assert!(account.usage().bytes <= limit, "{:?}", account.usage());
}

/// Segment 1 of the store of `run`, unsealed at the bound of its index, of frames that each
/// allocated its own blocks: the next start takes it up again, and it takes no start frame.
fn index_bound_segment(run: &Run) {
    let tree = Tree::make(run.root.path(), "telemetry", free()).unwrap();
    let _account = retention::bind(
        &tree,
        Policy {
            limit: 6 << 20,
            target: 6 << 20,
            max_segments: 8,
        },
    )
    .unwrap();
    let place = segment::Place::of_day(NOW, 1).unwrap();
    tree.make_folders(&place.folder()).unwrap();
    let mut open =
        segment::OpenSegment::open(&tree, place, 1, [7; 16], NOW, run.size_bound).unwrap();
    let largest = frame::Body::Start(frame::Begin {
        first_id: frame::MAX_ID - 1,
        at: NOW,
    });
    let mut id = 1;
    while open.seal_rule(&largest).is_none() {
        let body = frame::Body::Start(frame::Begin {
            first_id: id,
            at: NOW,
        });
        open.append(&body).unwrap();
        // A sync settles the reservations of the writes.
        if id % 16 == 0 {
            open.sync().unwrap();
        }
        id += 1;
    }
    assert_eq!(open.seal_rule(&largest), Some(segment::Rule::Index));
    open.sync().unwrap();
}

/// A start whose segment takes no start frame by the rule of its index, on a log at its bound: the
/// seal that the start makes first finds no room for its trailer, and the start waits with the
/// health `starting` and `full`, and no stop of the writes. With room for the trailer and no slot
/// of the count for the next head, the segment seals, and the start still waits. With more room
/// the start ends.
#[test]
fn a_start_whose_segment_seals_first_waits_for_room_for_its_seal_and_its_next_head() {
    let mut run = Run::new();
    index_bound_segment(&run);
    let (on_disk, _) = log_blocks(&run.telemetry());
    run.policy = Some(Policy {
        limit: on_disk,
        target: on_disk,
        max_segments: retention::MAX_SEGMENTS,
    });
    let tree = survey_tree(&run);
    run.start(free());
    let account = Arc::clone(run.account.as_ref().unwrap());
    run.step_until("a wait for room", Duration::from_secs(30), |flow| {
        flow.health().full
    });
    // Two more tries, and still a wait.
    run.step(2 * crate::flow::writer::CLOSE_AGAIN);
    idle(&run);
    let health = run.flow().health();
    assert!(
        health.starting && health.full && health.writes_stopped.is_none(),
        "{health:?}"
    );
    assert_eq!(numbers(&tree), vec![1]);
    let sealed = || {
        surveyed(&tree)
            .iter()
            .any(|known| known.number == Some(1) && known.shape == segment::Shape::Sealed)
    };
    assert!(!sealed());
    account.set_policy(Policy {
        limit: 1 << 30,
        target: 1 << 30,
        max_segments: 1,
    });
    run.step_until(
        "the seal of segment 1",
        3 * crate::flow::writer::CLOSE_AGAIN,
        |_| sealed(),
    );
    // One more try after the seal, and still a wait for the slot of the next head.
    run.step(crate::flow::writer::CLOSE_AGAIN);
    idle(&run);
    let health = run.flow().health();
    assert!(
        health.starting && health.full && health.writes_stopped.is_none(),
        "{health:?}"
    );
    assert!(sealed());
    assert_eq!(numbers(&tree), vec![1]);
    let room = Policy {
        limit: 1 << 30,
        target: 1 << 30,
        max_segments: retention::MAX_SEGMENTS,
    };
    account.set_policy(room);
    run.step_until("the start", 3 * crate::flow::writer::CLOSE_AGAIN, |flow| {
        !flow.health().starting
    });
    assert_eq!(run.flow().health().writes_stopped, None);
    assert_eq!(numbers(&tree), vec![1, 2]);
}

/// A start whose segment takes no start frame seals it and opens the next one in the same try. The
/// sealed segment is in retention before the open one: a bound of size takes it at a prune of the
/// run, and a restart then records no loss. The start takes no bound from the data, by the hook of
/// a read that fails, so the head of the segment of the start holds no bound. So the bound roll
/// seals it at the first flush, and the size takes it too.
#[test]
fn a_segment_that_the_start_seals_first_goes_by_retention_before_the_open_one() {
    let mut run = Run::new();
    index_bound_segment(&run);
    let room = Policy {
        limit: 1 << 30,
        target: 1 << 30,
        max_segments: retention::MAX_SEGMENTS,
    };
    run.policy = Some(room);
    let tree = survey_tree(&run);
    run.no_start_bound();
    run.start(free());
    run.until_started();
    let account = Arc::clone(run.account.as_ref().unwrap());
    assert_eq!(numbers(&tree), vec![1, 2]);
    run.flush_until("the bound roll", |_| numbers(&tree) == [1, 2, 3]);
    // A bound of size takes the sealed segments, and the open one stays.
    account.set_policy(Policy { target: 0, ..room });
    send(&run, 0, 10, NOW + 5_000);
    run.flush_until("the delete of the sealed segments", |flow| {
        flow.health().retention.is_some()
    });
    assert_eq!(
        run.flow().health().retention.map(|retained| retained.bound),
        Some(Bound::Size)
    );
    assert_eq!(numbers(&tree), vec![3]);
    assert!(run.stop());
    run.policy = Some(room);
    run.start(free());
    run.until_started();
    let lost = all_frames(&run)
        .into_iter()
        .filter(|seen| seen.gap == Some(frame::GapCause::Lost))
        .count();
    assert_eq!(lost, 0);
    assert_eq!(run.flow().health().writes_stopped, None);
}

/// A start that waits for room with its log in hand prunes that log in place: a delete by age in
/// the wait, of a whole day, leaves no segment in it that went. The delete gives the room, and the
/// start ends. A later turn still deletes by age, and the health names the least time of a row
/// that the log still holds, which the open segment holds.
#[test]
fn a_prune_in_a_wait_of_the_start_leaves_no_segment_that_went_in_its_log() {
    let mut run = Run::new();
    let tree = survey_tree(&run);
    run.start(free());
    run.until_started();
    // Segment 1 holds more than the reservation of the start frame, so its delete makes room.
    send_spread(&run, 0, 3_000, NOW + 1_000);
    synced(&run);
    // At 01:00 of the next day: the rows roll into segment 2, and three hours of closes cover
    // both segments.
    run.step(15 * ONE_HOUR);
    let next_day = wall(&run);
    send(&run, 100, 20, next_day);
    synced(&run);
    run.step(3 * ONE_HOUR);
    let root = run.root.path().to_path_buf();
    run.flush_until("the seals cover segment 2", |_| {
        sealed_by_hour(&root).contains_key(&(next_day.div_euclid(HOUR) * HOUR))
            && wall(&run) > next_day + 3 * HOUR
    });
    assert!(run.stop());
    assert_eq!(numbers(&tree), vec![1, 2]);
    // A bound under what the log holds: the start frame finds no room until segment 1 goes by
    // age, a day after its rows.
    let (on_disk, _) = log_blocks(&run.telemetry());
    run.retention_days = 1;
    run.policy = Some(Policy {
        limit: on_disk - 1,
        target: 1 << 40,
        max_segments: retention::MAX_SEGMENTS,
    });
    run.start(free());
    let account = Arc::clone(run.account.as_ref().unwrap());
    run.step_until("a wait for room", Duration::from_secs(30), |flow| {
        flow.health().full
    });
    assert!(run.flow().health().starting);
    run.step(Duration::from_millis(
        u64::try_from(NOW + DAY + 60_000 - wall(&run)).unwrap(),
    ));
    run.step_until("the start", 3 * crate::flow::writer::CLOSE_AGAIN, |flow| {
        !flow.health().starting
    });
    account.set_policy(Policy {
        limit: 1 << 30,
        target: 1 << 30,
        max_segments: retention::MAX_SEGMENTS,
    });
    assert_eq!(numbers(&tree), vec![2]);
    let health = run.flow().health();
    assert_eq!(health.writes_stopped, None);
    assert_eq!(
        health.retention.map(|retained| retained.bound),
        Some(Bound::Days)
    );
    // The day after: segment 2 rolls, and goes by age a day after its rows, while segment 3
    // stays open with the only rows of the log.
    run.step(Duration::from_millis(
        u64::try_from(next_day + DAY - wall(&run)).unwrap(),
    ));
    let last_day = wall(&run) + 1_000;
    send(&run, 200, 20, last_day);
    synced(&run);
    run.step(3 * ONE_HOUR);
    run.flush_until("the delete of segment 2", |flow| {
        flow.health()
            .retention
            .is_some_and(|retained| retained.oldest_at == Some(last_day))
    });
    assert_eq!(numbers(&tree), vec![3]);
}

/// A prune for a slot of the count while a close holds the rollups: the hourly lists of an hour
/// roll the open segment, and the open of the next one deletes the oldest. The rollups forget that
/// segment before the daily lists, so the daily lists of its day miss the hour whose lists it held.
#[test]
fn a_count_prune_within_a_close_leaves_the_hour_of_the_segment_that_went_missing() {
    let mut run = Run::new();
    run.policy = Some(Policy {
        limit: 1 << 30,
        target: 1 << 30,
        max_segments: 4,
    });
    let tree = survey_tree(&run);
    run.start(free());
    run.until_started();
    let root = run.root.path().to_path_buf();
    let day = NOW.div_euclid(DAY) * DAY;
    let hour = |h: i64| day + h * HOUR;
    let sealed = |h: i64| {
        let root = root.clone();
        move |_: &Flow| sealed_by_hour(&root).contains_key(&(day + h * HOUR))
    };
    let seal_before = |run: &Run| {
        run.flow()
            .shared()
            .seal_before
            .lock()
            .unwrap()
            .push(frame::Kind::HourlyLists);
    };
    // Rows in the hours 10, 11 and 12. The lists of 11:00 and of 12:00 each open a segment.
    send(&run, 0, 20, hour(10) + 1_000);
    synced(&run);
    run.step(ONE_HOUR);
    send(&run, 100, 20, hour(11) + 5_000);
    synced(&run);
    run.flush_until("the seal of 10:00", sealed(10));
    seal_before(&run);
    run.step(ONE_HOUR);
    send(&run, 200, 20, hour(12) + 5_000);
    synced(&run);
    run.flush_until("the seal of 11:00", sealed(11));
    seal_before(&run);
    run.step(ONE_HOUR);
    run.flush_until("the seal of 12:00", sealed(12));
    assert_eq!(numbers(&tree), vec![1, 2, 3]);
    // Rows at 23:00. After midnight the day rolls segment 3, and the lists of 23:00 roll segment 4
    // within the close: the open of segment 5 deletes segment 1, which holds the lists of 10:00.
    run.step(10 * ONE_HOUR);
    send(&run, 300, 20, hour(23) + 5_000);
    synced(&run);
    seal_before(&run);
    // Up to just before midnight, then past it in one step while the writer waits with nothing
    // due: its next flush rolls the day before its close, as no flush runs across midnight.
    run.step(Duration::from_millis(
        u64::try_from(day + DAY - 30_000 - wall(&run)).unwrap(),
    ));
    jump_while_idle(&run, Duration::from_secs(60));
    let lists_root = root.clone();
    run.flush_until("the daily lists of the day", move |_| {
        daily_of(&lists_root, day).is_some()
    });
    let (missing, named) = daily_of(&root, day).unwrap();
    assert_eq!(numbers(&tree), vec![2, 3, 4, 5]);
    assert_eq!(
        run.flow().health().retention.map(|retained| retained.bound),
        Some(Bound::Count)
    );
    assert_ne!(missing & (1 << 10), 0, "{missing:#026b}");
    assert_eq!(named & (1 << 10), 0, "{named:#026b}");
    for h in [11, 12, 23] {
        assert_eq!(missing & (1 << h), 0, "{h}: {missing:#026b}");
        assert_ne!(named & (1 << h), 0, "{h}: {named:#026b}");
    }
}

/// A step of one turn leaves its hook disarmed once it ran, so a wait of the writer after an idle
/// barrier waits again. A step that a step sets while it runs stays, with its flag.
#[test]
fn a_hook_of_one_turn_is_disarmed_once_it_ran_and_keeps_a_step_set_meanwhile() {
    let hook = crate::flow::shared::Hook::default();
    hook.set(|| {});
    assert!(hook.armed());
    hook.run();
    assert!(!hook.armed());
    let hook = Arc::new(crate::flow::shared::Hook::default());
    let again = Arc::clone(&hook);
    hook.set(move || again.set(|| {}));
    hook.run();
    assert!(hook.armed());
    hook.run();
    assert!(!hook.armed());
    // An idle barrier leaves the hook of the writer disarmed.
    let mut run = Run::new();
    run.start(free());
    run.until_started();
    idle(&run);
    assert!(!run.flow().shared().idle.armed());
}
