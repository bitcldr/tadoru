//! The peak of the memory of a phase, in a fresh child process of the bench binary, so no memory
//! that a setup or an earlier phase freed is still resident for the phase to take.
//!
//! The parent runs the child with `TADORU_BENCH_PEAK` set to the phase, and kills a child that
//! passes its deadline. The child makes its setup, resets the peak of its resident memory, turns
//! the count of the heap on, and runs the phase. Then it prints the most heap that every thread
//! held at once over the baseline, the rise of `VmHWM`, and the rise of `RssFile`, the pages of
//! code and of files that the phase made resident. The reads of the checks of the driver, such
//! as the month files at the end of an hour, run [`apart`], so the heap of the phase leaves them
//! out.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::hint::black_box;
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::time::{Duration, Instant};

/// The global allocator of the bench: [`System`], with the heap that every thread holds, and the
/// most that they held at once, counted while the count is on.
pub struct Counting;

static ON: AtomicBool = AtomicBool::new(false);
static HELD: AtomicI64 = AtomicI64::new(0);
static MOST: AtomicI64 = AtomicI64::new(0);

thread_local! {
    /// Whether this thread runs a check of the bench, whose heap the count leaves out.
    static APART: Cell<bool> = const { Cell::new(false) };
}

fn count(bytes: i64) {
    if ON.load(Ordering::Relaxed) && !APART.try_with(Cell::get).unwrap_or(false) {
        let held = HELD.fetch_add(bytes, Ordering::Relaxed) + bytes;
        MOST.fetch_max(held, Ordering::Relaxed);
    }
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

/// Run `check`, a check of the bench, with the heap of this thread left out of the count. What it
/// gives back must hold no heap, as the count would see its free and not its allocation.
pub fn apart<T: Copy>(check: impl FnOnce() -> T) -> T {
    APART.with(|apart| apart.set(true));
    let out = check();
    APART.with(|apart| apart.set(false));
    out
}

/// Check the count itself: a failed allocation and a failed reallocation count nothing, and a
/// block counts until it is freed. Run it before any other thread allocates.
#[allow(unsafe_code)]
pub fn check_failures() {
    let huge = Layout::from_size_align(isize::MAX.unsigned_abs() / 2, 8).expect("a layout");
    let small = Layout::from_size_align(64, 8).expect("a layout");
    HELD.store(0, Ordering::SeqCst);
    ON.store(true, Ordering::SeqCst);
    // Each block goes through `black_box`, so the optimizer keeps each call and its result: it can
    // take an allocation whose block is never used for one that worked.
    // SAFETY: the layout has a size above zero.
    let none = black_box(unsafe { ALLOCATOR.alloc(black_box(huge)) });
    assert!(
        none.is_null(),
        "the system gave a block of {} bytes",
        huge.size()
    );
    let after_none = HELD.load(Ordering::SeqCst);
    // SAFETY: the layout has a size above zero.
    let block = black_box(unsafe { ALLOCATOR.alloc(black_box(small)) });
    assert!(!block.is_null(), "the system gave no block of 64 bytes");
    // SAFETY: `block` comes from this allocator with `small`, and the new size is above zero.
    let grown = black_box(unsafe { ALLOCATOR.realloc(block, small, black_box(huge.size())) });
    // Only a failed realloc leaves `block` to free with `small`.
    assert!(
        grown.is_null(),
        "the system grew a block to {} bytes",
        huge.size()
    );
    let after_grown = HELD.load(Ordering::SeqCst);
    // SAFETY: the failed realloc left `block` as it was, with `small`.
    unsafe { ALLOCATOR.dealloc(block, small) };
    ON.store(false, Ordering::SeqCst);
    let after_free = HELD.load(Ordering::SeqCst);
    assert_eq!(
        (after_none, after_grown, after_free),
        (0, 64, 0),
        "the count of a failed allocation, a failed reallocation and a free"
    );
    println!("peak: a failed allocation and a failed reallocation count nothing");
}

/// The phase that this process runs as a child, if it is one.
pub fn phase() -> Option<String> {
    std::env::var("TADORU_BENCH_PEAK").ok()
}

/// A field of `/proc/self/status` in bytes.
fn status(field: &str) -> u64 {
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    status
        .lines()
        .find_map(|line| line.strip_prefix(field))
        .and_then(|rest| rest.split_whitespace().next()?.parse::<u64>().ok())
        .map_or(0, |kib| kib * 1024)
}

/// In the child: make the setup, then run `phase` on it from a reset peak, and print the figures
/// of the phase `name` beside `table`, the sum of the bounds of the memory that it presses.
pub fn measure<S, T>(
    name: &str,
    table: &str,
    setup: impl FnOnce() -> S,
    phase: impl FnOnce(S) -> T,
) -> T {
    let held = setup();
    let reset = std::fs::write("/proc/self/clear_refs", "5").is_ok();
    let (base, file) = (status("VmRSS:"), status("RssFile:"));
    HELD.store(0, Ordering::SeqCst);
    MOST.store(0, Ordering::SeqCst);
    ON.store(true, Ordering::SeqCst);
    let began = Instant::now();
    let out = phase(held);
    ON.store(false, Ordering::SeqCst);
    let (peak, file_after) = (status("VmHWM:"), status("RssFile:"));
    let mib = |bytes: u64| bytes >> 20;
    let heap = u64::try_from(MOST.load(Ordering::SeqCst)).unwrap_or(0);
    if !reset {
        println!(
            "peak: {name}: /proc/self/clear_refs cannot be written, so the peak is of the whole child"
        );
    }
    println!(
        "peak: {name}: the heap of every thread rose {} MiB, VmHWM {} MiB, RssFile {} MiB, in {:.1} s; {table}",
        mib(heap),
        mib(peak.saturating_sub(base)),
        mib(file_after.saturating_sub(file)),
        began.elapsed().as_secs_f64()
    );
    out
}

/// In the parent: run the phase `phase` in a child of this binary, with the folder of its stores
/// `dir`, and fail where the child fails or passes `deadline`.
pub fn run(phase: &str, dir: &std::path::Path, deadline: Duration) {
    let exe = std::env::current_exe().expect("the path of the bench");
    let mut child = Command::new(exe)
        .env("TADORU_BENCH_PEAK", phase)
        .env("TADORU_BENCH_DIR", dir)
        .env_remove("TADORU_BENCH_KEEP")
        .spawn()
        .expect("the child of the peak");
    let began = Instant::now();
    let status = loop {
        if let Some(status) = child.try_wait().expect("the state of the child") {
            break status;
        }
        if began.elapsed() > deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("the peak of {phase}: the child ran past {deadline:?}");
        }
        std::thread::sleep(Duration::from_millis(100));
    };
    assert!(
        status.success(),
        "the peak of {phase}: the child ended with {status}"
    );
}
