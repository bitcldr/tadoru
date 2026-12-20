//! The cost of a try of a local root on a root of the size of the real one: the time of each step,
//! and the heap that the book and the slot hold.
//!
//! ```text
//! cargo bench -p tasks --bench local_root
//! ```
//!
//! The root is the one of `common/root.rs`: 1,450 TLDs and 24,869 records, signed by a key of
//! `test-signing`. A source on loopback serves it, and a server in a temporary directory holds a
//! local root of that source. The bench runs one try at a first serial, into an empty book, then
//! [`TRIES`] tries, each at the next serial, with the copy before in the book and in the slot. Each
//! try runs the steps of `common/tried.rs` and must load its copy. The bench prints the time of
//! each step of each try, then the median of the later tries.
//!
//! The steps are those of a try that transfers the whole zone. An IXFR with differences, and
//! `RootRecords::apply`, are not measured.
//!
//! The global allocator of the bench counts the heap that every thread holds, and the most that
//! they held at once. For each try the bench prints the heap after each step over the heap at the
//! start of the try, and the most at once during it. The heap after `records` is the copy that the
//! book takes, and the rise from `records` to `shape` is the index that the slot takes. The copy
//! before leaves the book with `load`, and its records are freed in `drop`. The index before leaves
//! the slot with `install`. Beside the heap, the bench prints `VmRSS` and `VmHWM` of the process
//! before the first try, after each try and at the end. They count the generated roots of the
//! bench too, and the allocator keeps pages that the heap freed.
//!
//! The settings, by environment variable:
//!
//! - `TADORU_BENCH_DIR`: the directory of the temporary server directory, which should be on the
//!   disk of a state root. The temporary directory of the system by default, which can be in
//!   memory, where a sync costs nothing.
//! - `TADORU_BENCH_TRIES`: the count of later tries, [`TRIES`] by default.
//! - `TADORU_BENCH_QUICK=1`: one later try, a check of the bench itself.

#![allow(
    clippy::expect_used,
    clippy::print_stdout,
    reason = "a bench fails on a wrong fixture and prints its record"
)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicI64, Ordering};
use std::time::{Duration, SystemTime};

#[path = "common/root.rs"]
mod root;
#[path = "common/tried.rs"]
mod tried;

use tried::{STEPS, Server, Source};

/// The later tries, each at its own serial.
const TRIES: usize = 5;

/// The serial of the first try.
const FIRST_SERIAL: u32 = 2_026_121_900;

/// The global allocator of the bench: [`System`], with the heap that every thread holds, and the
/// most that they held at once since [`reset_most`].
struct Counting;

static HELD: AtomicI64 = AtomicI64::new(0);
static MOST: AtomicI64 = AtomicI64::new(0);

fn count(bytes: i64) {
    let held = HELD.fetch_add(bytes, Ordering::Relaxed) + bytes;
    MOST.fetch_max(held, Ordering::Relaxed);
}

fn size(bytes: usize) -> i64 {
    i64::try_from(bytes).unwrap_or(i64::MAX)
}

// SAFETY: every call goes to `System` unchanged; the count only reads and writes atomics, which
// allocate nothing.
#[allow(unsafe_code)]
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: the caller holds the contract of `GlobalAlloc::alloc`.
        let block = unsafe { System.alloc(layout) };
        if !block.is_null() {
            count(size(layout.size()));
        }
        block
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        count(-size(layout.size()));
        // SAFETY: the caller holds the contract of `GlobalAlloc::dealloc`.
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        // SAFETY: the caller holds the contract of `GlobalAlloc::realloc`.
        let block = unsafe { System.realloc(ptr, layout, new_size) };
        // A failed realloc leaves the old block as it was.
        if !block.is_null() {
            count(size(new_size) - size(layout.size()));
        }
        block
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

fn held() -> i64 {
    HELD.load(Ordering::SeqCst)
}

/// Start the count of the most at once from the heap held now.
fn reset_most() {
    MOST.store(held(), Ordering::SeqCst);
}

fn mib(bytes: i64) -> String {
    #[allow(clippy::cast_precision_loss, reason = "a figure of a few MiB to print")]
    let mib = bytes as f64 / 1_048_576.0;
    format!("{mib:.2}")
}

fn ms(time: Duration) -> String {
    format!("{:.2}", time.as_secs_f64() * 1_000.0)
}

/// The kibibytes of the field `field` of `/proc/self/status`, where the system has it.
fn status(field: &str) -> Option<u64> {
    let text = std::fs::read_to_string("/proc/self/status").ok()?;
    let line = text.lines().find(|line| line.starts_with(field))?;
    line.split_whitespace().nth(1)?.parse().ok()
}

/// `VmRSS` and `VmHWM` of the process now, in MiB, or `none` where the system gives neither.
fn resident() -> String {
    let field = |name: &str| {
        status(name).map_or_else(
            || String::from("none"),
            |kib| mib(i64::try_from(kib * 1024).unwrap_or(i64::MAX)),
        )
    };
    format!(
        "VmRSS {} MiB, VmHWM {} MiB",
        field("VmRSS:"),
        field("VmHWM:")
    )
}

/// The count itself: a block of 8 MiB counts while it is held and not after.
fn check_the_count() {
    let before = held();
    let block = std::hint::black_box(vec![1u8; 8 << 20]);
    let with = held() - before;
    drop(block);
    let after = held() - before;
    assert!(
        (8 << 20..(8 << 20) + 4096).contains(&with) && after.abs() < 4096,
        "the count of the heap: {with} with the block, {after} after it"
    );
}

fn median(mut values: Vec<Duration>) -> Duration {
    values.sort();
    values[values.len() / 2]
}

fn median_of(mut values: Vec<i64>) -> i64 {
    values.sort_unstable();
    values[values.len() / 2]
}

/// The text of a zone file of `records`, one record a line, each name absolute.
fn zone_text(records: &[dns_proto::Record<'static>]) -> usize {
    records
        .iter()
        .map(|record| {
            format!(
                "{} {} IN {} {}\n",
                record.name,
                record.ttl.seconds(),
                record.record_type(),
                record.rdata
            )
            .len()
        })
        .sum()
}

fn main() {
    // Cargo passes `--bench`, which this harness does not read.
    check_the_count();
    let tries = match std::env::var("TADORU_BENCH_QUICK").as_deref() {
        Ok("1") => 1,
        _ => std::env::var("TADORU_BENCH_TRIES")
            .ok()
            .and_then(|tries| tries.parse().ok())
            .filter(|&tries| tries > 0)
            .unwrap_or(TRIES),
    };
    let generator = root::Generator::new(SystemTime::now());
    let roots: Vec<Vec<dns_proto::Record<'static>>> = (0..=tries)
        .map(|at| generator.root(FIRST_SERIAL + u32::try_from(at).expect("a few tries")))
        .collect();
    let first = &roots[0];
    let book =
        zone::copy::RootRecords::whole(tried::id(), first.clone()).expect("the records of a root");
    println!(
        "root: {} TLDs, {} records, {} octets as text, footprint of the copy {} MiB",
        root::TLDS,
        first.len(),
        zone_text(first),
        mib(i64::try_from(book.footprint()).unwrap_or(i64::MAX)),
    );
    drop(book);

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("the runtime");
    let source = runtime.block_on(Source::start());
    let client = resolver::UpstreamClient::new();
    let mut server = runtime.block_on(async { Server::new(source.address, generator.anchors()) });

    println!("before the first try: {}", resident());
    let mut times: Vec<Vec<Duration>> = vec![Vec::new(); STEPS.len()];
    let mut rises: Vec<Vec<i64>> = vec![Vec::new(); STEPS.len()];
    let (mut peaks, mut start_held) = (Vec::new(), 0);
    for (at, records) in roots.iter().enumerate() {
        let wire = source.serve(records);
        let start = held();
        reset_most();
        let mut after = [0i64; STEPS.len()];
        let tried = server.try_once(&runtime, &client, source.address, &mut |step| {
            after[step] = held() - start;
        });
        let peak = MOST.load(Ordering::SeqCst) - start;
        let which = if at == 0 { "first" } else { "later" };
        let line: Vec<String> = STEPS
            .iter()
            .zip(tried.times)
            .map(|(step, time)| format!("{step} {} ms", ms(time)))
            .collect();
        println!(
            "try {at} ({which}, {} messages, {} octets): {}; total {} ms",
            wire.messages,
            wire.octets,
            line.join(", "),
            ms(tried.times.iter().sum()),
        );
        let heap: Vec<String> = STEPS
            .iter()
            .zip(after)
            .map(|(step, rise)| format!("{step} {}", mib(rise)))
            .collect();
        println!(
            "try {at} heap over its start, MiB: {}; most at once {}; {}",
            heap.join(", "),
            mib(peak),
            resident()
        );
        if at > 0 {
            for (step, time) in tried.times.into_iter().enumerate() {
                times[step].push(time);
                rises[step].push(after[step]);
            }
            peaks.push(peak);
        } else {
            start_held = held() - start;
        }
    }
    let file = zone_store::secondary_copies::path(&server.state_root, &tried::id());
    let file = std::fs::metadata(file).expect("the file of the copy").len();
    println!(
        "first try: the book and the slot after it hold {} MiB",
        mib(start_held)
    );
    let medians: Vec<String> = STEPS
        .iter()
        .zip(&times)
        .map(|(step, times)| format!("{step} {} ms", ms(median(times.clone()))))
        .collect();
    let total = median(
        (0..times[0].len())
            .map(|at| times.iter().map(|step| step[at]).sum())
            .collect(),
    );
    println!(
        "median of {tries} later tries: {}; total {} ms",
        medians.join(", "),
        ms(total)
    );
    let book = median_of(rises[2].clone());
    let slot = median_of(rises[3].clone()) - book;
    println!(
        "median of {tries} later tries: the book takes {} MiB ({book} B), the slot {} MiB ({slot} B), most at once {} MiB; secondary.zone {file} octets",
        mib(book),
        mib(slot),
        mib(median_of(peaks)),
    );
    println!("at the end: {}", resident());
}
