//! The peak of the memory of the store, by phase, each in a fresh child process: the start of the
//! log and of the rollups, the flow with the rows that wait beside a counting of an open hour and a
//! next hour filled past their bounds, the reads with their copies, their heaps and two merges, and
//! the read of the frames of a segment of the largest frames, a frame at a time.
//! Each phase sets up first, then resets the peak of the resident memory and reads its baseline,
//! runs, and reads the peak again. The parent checks the rise of each phase against its ceiling:
//! the sum of the rows of the table of memory that the phase presses, the pages of code that it
//! makes resident, and room for its stacks and the allocator. The figure is of the resident memory:
//! capacity that a phase allocates and never touches, such as the room of the heap of a page, is
//! not in it, and the counter of the heap of one thread measures that in `bounds_peak_tests`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::io::Read;
use std::net::{IpAddr, Ipv6Addr};
use std::process::{Command, Stdio};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant};

use super::bounds_peak_tests::{
    MOST_SEGMENTS, OPEN, OWED_DAY_BYTES, SEAL_BYTES, catalog_at_its_most, page_of_the_most,
    worst_days,
};
use super::bounds_tests::at_the_bound;
use crate::durable::Tree;
use crate::durable::hooks::Still;
use crate::flow::testing::{NOW, PATIENCE, Run, free};
use crate::frame::{Body, Client, Position, Row};
use crate::index::Catalog;
use crate::reads::Reads;
use crate::rollup::frames_tests::{a_small_read, bound, the_largest_read};
use crate::rollup::{Counting, HOUR_MS, OPEN_HOUR, Scan, frames_read};
use crate::segment::{AppendError, OpenSegment, Place, segment_bytes};
use crate::testing::facts;
use crate::{Kind, PolicyState, Privacy, QueryRow, Source};

/// The name of the cases of the children, less the name of the phase, for the arguments of the
/// parent.
const CHILD: &str = "mount::peak_tests::peak_child";

/// The bytes of a MiB.
const MIB: u64 = 1 << 20;

/// The room of a phase for the stacks of its threads and the allocator, beside the pages of code
/// that it makes resident.
const STACKS: u64 = 4 * MIB;

/// The ceiling of the rise of each phase, in bytes: the rows of the table of memory that it
/// presses and that resident memory can see, the pages of code that it makes resident, and
/// [`STACKS`]. The pages of code, by the rise of `RssFile` in each child: about 10 MiB in the
/// start, 14 MiB in the flow, and under 1 MiB in the reads and the read of frames, whose setups
/// run that code first.
const CEILINGS: [(&str, u64); 4] = [
    // One segment of 64 MiB read whole, 512 bytes for each of the 59,424 seals of the worst five
    // years, 4 KiB for each of the 401 days of the stats of the run that owe their daily lists,
    // from the day of the open hour, and one month file read whole, at most the reserve of 8 MiB:
    // 116.6 MiB.
    (
        "start",
        64 * MIB
            + 59_424 * SEAL_BYTES as u64
            + 401 * OWED_DAY_BYTES as u64
            + 8 * MIB
            + 10 * MIB
            + STACKS,
    ),
    // The queue, all that waits, the maps of the top lists of both hours, their devices and their
    // times, and the encoder: one frame of 5 MiB and its context. A key of a map counts twice its
    // bytes, for the copy that the lists of the seal of its hour take, and the map holds it once:
    // no seal runs in the phase, so the maps take half of their 64 MiB.
    (
        "flow",
        16 * MIB + 8 * MIB + 32 * MIB + 24 * MIB + 6 * MIB + 14 * MIB + STACKS,
    ),
    // Four copies of the catalog at its most, 6.25 MiB each, and two merges of 16 MiB. The heaps
    // of the four pages are left out: a page pushes no item into the room that it makes, so no
    // page of it is resident, and the counter of the heap of one thread measures it instead.
    ("reads", 25 * MIB + 32 * MIB + MIB + STACKS),
    // The bound of the read of the frames of a segment: two frames, their two bodies, a window,
    // one decoded body at the bound of its kind and its small parts, and 1 MiB for the context of
    // zstd, which is not on the heap of Rust, with the pages of code.
    ("frames", bound() as u64 + MIB + MIB + STACKS),
];

/// One field of `/proc/self/status`, in bytes, or why it cannot be read.
fn status_field(field: &str) -> Result<u64, String> {
    let status = std::fs::read_to_string("/proc/self/status")
        .map_err(|error| format!("/proc/self/status cannot be read: {error}"))?;
    let line = status
        .lines()
        .find(|line| line.starts_with(field))
        .ok_or_else(|| format!("/proc/self/status has no {field}"))?;
    let kib: u64 = line
        .split_whitespace()
        .nth(1)
        .and_then(|value| value.parse().ok())
        .ok_or_else(|| format!("{line:?} holds no number"))?;
    Ok(kib * 1024)
}

/// Reset the peak of the resident memory to what is resident now, and give that baseline, and
/// whether the reset was written. Where it was not, the peak stays that of the whole child, an
/// upper bound.
fn reset() -> (u64, bool) {
    let reset = std::env::var_os(NO_RESET).is_none()
        && std::fs::write("/proc/self/clear_refs", "5").is_ok();
    (status_field("VmRSS:").unwrap(), reset)
}

/// Run `phase` after its setup `setup`, and print its peak, its baseline and their difference.
/// Print also the parts of the rise: the most heap that every thread of the child held at once,
/// counted from the reset, the file pages that the phase made resident, and the anonymous pages
/// before it and after it.
fn measure<S>(name: &str, setup: impl FnOnce() -> S, phase: impl FnOnce(S)) {
    let held = setup();
    let (base, reset) = reset();
    let (anon, file) = (
        status_field("RssAnon:").unwrap(),
        status_field("RssFile:").unwrap(),
    );
    let began = Instant::now();
    let ((), heap) = crate::stats::peak_tests::most_of_all(|| phase(held));
    let peak = status_field("VmHWM:").unwrap();
    let (anon_after, file_after) = (
        status_field("RssAnon:").unwrap(),
        status_field("RssFile:").unwrap(),
    );
    if !reset {
        println!(
            "PEAK-SKIP {name}: /proc/self/clear_refs cannot be written, the peak is of the whole child"
        );
    }
    println!(
        "PARTS {name}: the heap of every thread {heap}, file pages {file} then {file_after}, \
         anonymous pages {anon} then {anon_after}, in {:?}",
        began.elapsed()
    );
    println!(
        "PEAK {name} {peak} {base} {} END",
        peak.saturating_sub(base)
    );
}

/// The variable of the environment that names the folder of the store of the start, which the
/// parent makes, so the child of the start allocates nothing to make it.
const STORE: &str = "TADORU_PEAK_STORE";

/// The child of the start: the start of the flow on the store that the parent made. It runs only
/// from the parent.
#[test]
#[ignore = "a child of the_peak_of_memory_stays_within_the_rows"]
fn peak_child_start() {
    let Some(made) = std::env::var_os(STORE) else {
        eprintln!("skipped: the parent names the store of the start");
        return;
    };
    let setup = || {
        let mut run = Run::new();
        run.size_bound = segment_bytes(4_096);
        let from = std::path::Path::new(&made).join(super::TREE);
        std::fs::rename(from, run.telemetry()).unwrap();
        run
    };
    measure("start", setup, start);
}

/// The child of the flow. It runs only from the parent.
#[test]
#[ignore = "a child of the_peak_of_memory_stays_within_the_rows"]
fn peak_child_flow() {
    measure("flow", || (), flow);
}

/// The child of the reads. It runs only from the parent.
#[test]
#[ignore = "a child of the_peak_of_memory_stays_within_the_rows"]
fn peak_child_reads() {
    measure("reads", reads_setup, reads);
}

/// The variable of the environment that names the folder of the segments of the read of frames,
/// which the parent makes beside the store of the start, so neither phase sees the files of the
/// other.
const FRAMES_STORE: &str = "TADORU_PEAK_FRAMES";

/// The variable of the environment that gives the child the count of the frames that the read of
/// the segment of the largest frames gives.
const FRAMES_COUNT: &str = "TADORU_PEAK_FRAMES_COUNT";

/// The variable of the environment that keeps the child from the reset of the peak, so the
/// peak is of the whole child.
const NO_RESET: &str = "TADORU_PEAK_NO_RESET";

/// The segment of the largest frames in the store of the read of frames.
const LARGEST: &str = "log/2026/12/12/001.seg";

/// The small segment of that store, whose read the setup runs first.
const SMALL: &str = "log/2026/12/12/002.seg";

/// The child of the read of frames: the read of the segment of the largest frames, after a read of
/// the small one that makes the pages of its code resident. It runs only from the parent.
#[test]
#[ignore = "a child of the_peak_of_memory_stays_within_the_rows"]
fn peak_child_frames() {
    let (Some(made), Some(count)) = (
        std::env::var_os(FRAMES_STORE),
        std::env::var(FRAMES_COUNT).ok(),
    ) else {
        eprintln!("skipped: the parent names the store of the read of frames");
        return;
    };
    let count: usize = count.parse().unwrap();
    let setup = || {
        let tree = Tree::make(std::path::Path::new(&made), super::TREE, free()).unwrap();
        let warm = frames_read(
            &tree,
            SMALL,
            &mut |_, _| std::ops::ControlFlow::Continue(()),
        );
        assert_eq!(warm.unwrap().map(|checked| checked.passed), Some(1));
        tree
    };
    measure("frames", setup, |tree| {
        let mut read = 0;
        let checked = frames_read(&tree, LARGEST, &mut |_, _| {
            read += 1;
            std::ops::ControlFlow::Continue(())
        });
        let checked = checked.unwrap().expect("the segment of the largest frames");
        assert_eq!(
            (checked.scan, checked.passed, checked.torn, read),
            (Scan::Whole, 1, false, count)
        );
    });
}

/// Make the store of the read of frames in `parent`: the segment of the largest frames and the
/// small one. The frames that the read of the first gives.
fn make_the_frames(parent: &std::path::Path) -> usize {
    let tree = Tree::make(parent, super::TREE, free()).unwrap();
    a_small_read(&tree, SMALL);
    the_largest_read(&tree, LARGEST, 64)
}

/// The parent: it runs each phase in a child of its own, so no memory that a phase or a setup
/// before it freed is still resident for the next to take, and checks the rise of each phase
/// against its ceiling. It makes the store of the start and that of the read of frames first. The
/// read of frames runs twice: with the reset of the peak, and without it, where the peak is of the
/// whole child. It skips where `/proc/self/status` cannot be read. Breaks: keep each seal in the
/// read of a start beside its summary, with no counters of types and codes, lift `TOP_BYTES` or
/// `MERGE_BYTES` to twice its figure, or read the segment of the read of frames whole.
#[test]
fn the_peak_of_memory_stays_within_the_rows() {
    if let Err(why) = status_field("VmHWM:") {
        eprintln!("skipped, because {why}");
        return;
    }
    let store = tempfile::tempdir().unwrap();
    make_the_start(store.path());
    let frames = tempfile::tempdir().unwrap();
    let count = make_the_frames(frames.path());
    let stores = Stores {
        start: store.path(),
        frames: frames.path(),
        count,
    };
    let mut failed = Vec::new();
    let runs = CEILINGS
        .iter()
        .map(|&(name, ceiling)| (name, ceiling, true))
        .chain([("frames", CEILINGS[3].1, false)]);
    for (name, ceiling, reset) in runs {
        let (success, stdout, stderr) = run_child(name, &stores, reset);
        assert!(success, "the child of {name} failed: {stdout}{stderr}");
        for line in stdout.lines().filter(|line| line.contains("PARTS")) {
            eprintln!("{line}");
        }
        let mark = format!("PEAK {name} ");
        let (_, after) = stdout
            .split_once(&mark)
            .unwrap_or_else(|| panic!("no peak of {name}: {stdout}"));
        let (numbers, _) = after.split_once(" END").unwrap();
        let [peak, base, rise]: [u64; 3] = numbers
            .split_whitespace()
            .map(|n| n.parse().unwrap())
            .collect::<Vec<_>>()
            .try_into()
            .unwrap();
        eprintln!("{name}: the peak {peak}, the baseline {base}, the rise {rise} of {ceiling}");
        if stdout.contains("PEAK-SKIP") {
            eprintln!("{name}: the peak is of the whole child, with no reset");
        }
        assert!(
            reset || stdout.contains("PEAK-SKIP"),
            "{name} ran with the reset"
        );
        if rise > ceiling {
            failed.push(format!("{name} rose {rise} bytes past {ceiling}"));
        }
    }
    assert!(failed.is_empty(), "{failed:?}");
}

/// The longest that a child may run before the parent kills it and fails.
const CHILD_DEADLINE: Duration = Duration::from_secs(3 * PATIENCE.as_secs());

/// The stores that the parent makes for its children: that of the start, and that of the read of
/// frames with the count of the frames of its read.
struct Stores<'s> {
    start: &'s std::path::Path,
    frames: &'s std::path::Path,
    count: usize,
}

/// Run the child of the phase `name`, with the stores of `stores`, and with the reset of the peak
/// where `reset`. Its output is read on threads of their own while the parent polls the child
/// against [`CHILD_DEADLINE`]. Past it, the parent kills the child, waits for it and fails with the
/// output so far. Whether the child succeeded, and its output and its errors.
fn run_child(name: &str, stores: &Stores<'_>, reset: bool) -> (bool, String, String) {
    let mut command = Command::new(std::env::current_exe().unwrap());
    if !reset {
        command.env(NO_RESET, "1");
    }
    let mut child = command
        .args([
            "--exact",
            &format!("{CHILD}_{name}"),
            "--ignored",
            "--test-threads=1",
            "--nocapture",
        ])
        .env("MALLOC_MMAP_THRESHOLD_", "131072")
        .env("MALLOC_TRIM_THRESHOLD_", "131072")
        .env(STORE, stores.start)
        .env(FRAMES_STORE, stores.frames)
        .env(FRAMES_COUNT, stores.count.to_string())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let drain = |mut from: Box<dyn Read + Send>| {
        let gathered = Arc::new(Mutex::new(Vec::new()));
        let into = Arc::clone(&gathered);
        let reader = std::thread::spawn(move || {
            let mut chunk = [0; 4_096];
            while let Ok(read @ 1..) = from.read(&mut chunk) {
                into.lock().unwrap().extend_from_slice(&chunk[..read]);
            }
        });
        (gathered, reader)
    };
    let (stdout, out_reader) = drain(Box::new(child.stdout.take().unwrap()));
    let (stderr, err_reader) = drain(Box::new(child.stderr.take().unwrap()));
    let text =
        |bytes: &Arc<Mutex<Vec<u8>>>| String::from_utf8_lossy(&bytes.lock().unwrap()).into_owned();
    let began = Instant::now();
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        if began.elapsed() > CHILD_DEADLINE {
            child.kill().unwrap();
            child.wait().unwrap();
            panic!(
                "the child of {name} ran past {CHILD_DEADLINE:?}: {}{}",
                text(&stdout),
                text(&stderr)
            );
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    out_reader.join().unwrap();
    err_reader.join().unwrap();
    (status.success(), text(&stdout), text(&stderr))
}

/// A generator of bytes that do not compress: xorshift.
struct Noise(u64);

impl Noise {
    /// `len` letters and digits that do not repeat.
    fn text(&mut self, len: usize) -> String {
        const LETTERS: &[u8; 64] =
            b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_";
        (0..len)
            .map(|_| {
                self.0 ^= self.0 << 13;
                self.0 ^= self.0 >> 7;
                self.0 ^= self.0 << 17;
                char::from(LETTERS[(self.0 & 63) as usize])
            })
            .collect()
    }
}

/// Write the segment 1 of `tree` open at `at`, of frames of rows whose paths do not compress, until
/// it seals by its size of 64 MiB, and leave it open: its trailer is not written, so a start reads
/// its frames whole. The position of its last frame.
fn open_segment_of_64_mib(tree: &Tree, at: i64) -> Position {
    let size_bound = segment_bytes(4_096);
    assert_eq!(size_bound, 64 * MIB, "a segment of the most retention");
    let place = Place::of_day(at, 1).unwrap();
    let mut open = OpenSegment::open(tree, place, 1, [7; 16], at, size_bound).unwrap();
    let mut noise = Noise(0x9e37_79b9_7f4a_7c15);
    let mut id = 1;
    let mut last = None;
    loop {
        let paths: Vec<String> = (0..256).map(|_| noise.text(4_096)).collect();
        let rows: Vec<Row<'_>> = paths
            .iter()
            .map(|path| {
                let mut row = crate::reads::testing::row(id, at + i64::try_from(id).unwrap(), 1);
                row.path = Some(path);
                id += 1;
                row
            })
            .collect();
        match open.append(&Body::Rows(rows)) {
            Ok(position) => last = Some(position),
            Err(AppendError::SealFirst(_)) => break,
            Err(error) => panic!("{error}"),
        }
        open.sync().unwrap();
    }
    last.expect("the segment holds frames")
}

/// Make the store of the start in `parent`: an open segment of 64 MiB whose trailer is not
/// written, and the month files of the worst five years of seals at the worst counters, 24 hourly
/// seals and 8 early seals a day over 1,856 days and the hours of the day of the open hour before
/// it, each covering the last frame of the segment, so the rollups count no frame again.
fn make_the_start(parent: &std::path::Path) {
    let tree = Tree::make(parent, super::TREE, free()).unwrap();
    let last = open_segment_of_64_mib(&tree, NOW - 90 * 60_000);
    let (written, _) = worst_days(
        &tree,
        NOW - HOUR_MS,
        1_856,
        crate::rollup::EARLY_SEALS_A_DAY,
        |_| Some(last),
    );
    assert!(written <= 59_424, "{written} seals");
    eprintln!("the store of the start holds {written} seals");
}

/// The start of the flow on that store: the rollups read the month files one at a time and keep
/// a summary of each seal, and the log then reads its open segment whole.
fn start(mut run: Run) {
    run.start(free());
    run.until_started();
    let health = run.flow().health();
    assert!(health.rollups_stopped.is_none(), "{health:?}");
    assert!(run.stop());
}

/// A row of `at` for the name `host-<n>.example.` whose path is `bytes` long.
fn long_row(at: i64, n: u64, bytes: usize) -> QueryRow {
    let mut facts = facts(at, 1, 0, Source::Forwarded);
    facts.name = Some(crate::testing::name(&format!("host-{n}.example.")));
    facts.path = Some("p".repeat(bytes));
    QueryRow::new(facts, Privacy::STORE_ALL)
}

/// A blocked question at `at` for `name`, from `client`.
fn question<'r>(at: i64, name: &'r str, client: Option<Client<'r>>) -> Row<'r> {
    Row {
        id: 1,
        at,
        elapsed_us: 1_000,
        qtype: 1,
        rcode: 0,
        answers: 1,
        source: Source::Blocked,
        dnssec: None,
        policy: PolicyState::Applied,
        block_origin: None,
        kind: Kind::Query,
        authoritative: None,
        extended_errors: None,
        transport: None,
        name: Some(name),
        client,
        via: None,
        upstream: None,
        block_list: None,
        block_rule: None,
        block_name: None,
        chain: None,
        path: None,
        block_group: None,
    }
}

/// Fill one hour at `at` past each bound of its memory: blocked names of 1,024 bytes of four times
/// the bytes of its maps, named devices of 1,024 bytes of twice their bytes, and more times than
/// it keeps.
fn fill_hour(hour: &mut crate::rollup::Hour, at: i64) {
    let mut name = String::with_capacity(1_024);
    let mut device = String::with_capacity(1_024);
    // A key of both maps costs 2,112 bytes, a named device 2,114: four times 32 MiB, and twice
    // 8 MiB.
    for n in 0..4 * (32 << 20) / 2_112 {
        let head = format!("{n:08}.");
        name.clear();
        name.push_str(&head);
        name.push_str(&"a".repeat(1_024 - head.len()));
        device.clear();
        device.push_str(&head);
        device.push_str(&"d".repeat(1_024 - head.len()));
        let client = Client {
            address: Some(IpAddr::V6(Ipv6Addr::from(
                0x2001_0db8_u128 << 96 | u128::try_from(n).unwrap(),
            ))),
            name: (n < 2 * (8 << 20) / 2_114).then_some(device.as_str()),
            group: None,
        };
        hour.count_row(&question(at, &name, Some(client)), 1);
    }
    for _ in 0..(1 << 20) {
        hour.count_row(&question(at, "a.example", None), 1);
    }
    let held = hour.held();
    assert!(held.top_bytes > 31 << 20, "{held:?}");
    assert!(held.device_bytes > 7 << 20, "{held:?}");
    assert_eq!(held.times, 1 << 20, "{held:?}");
}

/// The flow at all its bounds at once: the disk held still with all that waits at the bound of
/// the intake and the queue full of long rows to its bytes, beside a counting of an open hour and a
/// next hour, filled past the bounds of their maps, devices and times.
fn flow((): ()) {
    let (run, still) = at_the_bound();
    let feed = run.flow().feed();
    let shared = Arc::clone(run.flow().shared());
    // The queue drops by its bytes before its 4,096 items.
    for n in 0..crate::flow::QUEUE_DEPTH as u64 {
        if shared.dropped.total() > 0 {
            break;
        }
        feed.record(long_row(NOW + 1, 1_000_000 + n, 8_000));
    }
    assert!(shared.dropped.total() > 0, "the queue drops by its bytes");
    let queued = shared.queued_bytes.load(Ordering::Acquire);
    assert!(queued > 15 << 20, "the queue holds {queued} bytes");
    let mut counting = Counting::new(OPEN, OPEN_HOUR, 30);
    fill_hour(counting.open_mut(), OPEN);
    fill_hour(counting.next_mut(), OPEN + HOUR_MS);
    assert!(
        run.recorder.until_waiting(1, Duration::ZERO),
        "the writer is still held"
    );
    drop(counting);
    drop(still);
}

/// The store of the reads: a run whose disk is held still with all that waits at the bound of the
/// intake, for the snapshots of the reads, and the reads of a catalog at its most segments.
fn reads_setup() -> (Run, Still, Arc<Reads>, tempfile::TempDir) {
    let (run, still) = at_the_bound();
    let folder = tempfile::tempdir().unwrap();
    let tree = Arc::new(Tree::make(folder.path(), "telemetry", free()).unwrap());
    let reads = Arc::new(Reads::new(tree, Catalog::default()));
    catalog_at_its_most(reads.catalog(), OPEN);
    (run, still, reads, folder)
}

/// The reads at their bounds at once: four pages over the catalog at its most, each held with its
/// copy and its heap while it decodes, beside four snapshots of the flow at the bound of the
/// intake, and two merges of the top lists given names of 1,024 bytes past their bound. The four
/// snapshots are of one moment, so they share the rows that wait: they hold no more than one.
fn reads((run, still, reads, _folder): (Run, Still, Arc<Reads>, tempfile::TempDir)) {
    let threads = crate::reads::READ_THREADS;
    let snapshots: Vec<_> = (0..threads).map(|_| run.flow().snapshot()).collect();
    let mut releases = Vec::new();
    let mut pages = Vec::new();
    for _ in 0..threads {
        let (held, heaps) = mpsc::channel();
        let (release, released) = mpsc::channel();
        pages.push(page_of_the_most(&reads, OPEN, Some((held, released))));
        heaps
            .recv_timeout(PATIENCE)
            .expect("the page waits with its heap made");
        releases.push(release);
    }
    let merges = crate::stats::peak_tests::two_merges_past_their_bound();
    assert!(merges.over(), "the merges reach their bound");
    for release in releases {
        release.send(()).unwrap();
    }
    for page in pages {
        let (page, most) = page.recv_timeout(PATIENCE).expect("the page answers");
        assert!(page.unwrap().rows.is_empty());
        let segments = usize::try_from(MOST_SEGMENTS).unwrap();
        let copy = segments * size_of::<crate::index::SegmentEntry>();
        assert!(most > copy, "each page held its copy: {most}");
    }
    drop(merges);
    drop(snapshots);
    drop(still);
}
