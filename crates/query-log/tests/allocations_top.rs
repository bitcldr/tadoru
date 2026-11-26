//! The allocations of a read of a top list: the state of the range, which says what its rows were
//! kept as, costs no block. A top list over the same names allocates the same number of blocks
//! where the log kept every row as where it kept one in 10, over 24 hours and over 48.
//!
//! A counting allocator replaces the global one of this test binary, so the binary holds this one
//! test. It counts the blocks of the thread that reads, and not those of the writer thread of the
//! store. To read the counts, run `cargo test -p query-log --test allocations_top -- --nocapture`.

// A test panics where a program would answer.
#![allow(clippy::expect_used)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use dns_proto::{Name, Rcode, RecordType};
use query_log::{
    Kept, OneIn, Privacy, QueryCount, QueryFacts, QueryRow, Retention, Source, TelemetryStore, Top,
};
use tadoru_core::UnixMillis;

/// The global allocator, which counts each block that the thread that turned it on allocates.
struct Counting;

static BLOCKS: AtomicU64 = AtomicU64::new(0);

thread_local! {
    static ON: Cell<bool> = const { Cell::new(false) };
}

// SAFETY: every call goes to `System` unchanged; the count only reads a flag of the thread.
#[allow(unsafe_code)]
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if ON.with(Cell::get) {
            BLOCKS.fetch_add(1, Ordering::Relaxed);
        }
        // SAFETY: the caller holds the contract of `GlobalAlloc::alloc`.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: the caller holds the contract of `GlobalAlloc::dealloc`.
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        if ON.with(Cell::get) {
            BLOCKS.fetch_add(1, Ordering::Relaxed);
        }
        // SAFETY: the caller holds the contract of `GlobalAlloc::realloc`.
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

/// One hour, in milliseconds.
const HOUR_MS: i64 = 60 * 60 * 1000;

/// The first of the 48 hours of the test, long before now, so no hour of it is a clock hour.
const FIRST: i64 = 400 * 24 * HOUR_MS;

/// The blocks that one read of the top list of names takes, after a first read that fills the
/// caches of the connection, over the first 24 hours and over all 48 hours of 5 names each, kept
/// one in `n`, with the questions that each kept row stands for counted.
fn blocks_of_a_top_read(n: u32) -> ([u64; 2], Kept) {
    let dir = tempfile::tempdir().expect("a scratch directory");
    let telemetry =
        TelemetryStore::open(dir.path(), Retention::default()).expect("the store opens");
    telemetry
        .store
        .reload(Retention::default(), Privacy::STORE_ALL);
    let names: Vec<Name<'static>> = (0..5)
        .map(|at| Name::from_text(&format!("host{at}.example.")).expect("a name"))
        .collect();
    for hour in 0..48 {
        for (at, name) in names.iter().enumerate() {
            let facts = QueryFacts {
                name: Some(name.clone()),
                elapsed: Duration::from_micros(100),
                ..QueryFacts::new(
                    UnixMillis::new(
                        FIRST + hour * HOUR_MS + i64::try_from(at).expect("a small index"),
                    ),
                    Some(RecordType::A),
                    Rcode::NOERROR,
                    Source::Forwarded,
                )
            };
            // The questions that the kept row stands for and no row holds.
            for _ in 1..n {
                telemetry
                    .log
                    .count(QueryCount::new(&facts, Privacy::STORE_ALL));
            }
            telemetry
                .log
                .record(QueryRow::new(facts, Privacy::STORE_ALL).kept_one_in(OneIn::of(n)));
        }
    }
    // A fold goes through the queue of the writer, behind the rows, and returns once done.
    while telemetry
        .store
        .fold_now(&telemetry.log)
        .expect("the fold runs")
        .more
    {}
    let reader = telemetry.store.reader().expect("a reader");
    let mut blocks = [0; 2];
    let mut kept = Kept::Mixed;
    for (slot, hours) in [24, 48].into_iter().enumerate() {
        let last = FIRST + (hours - 1) * HOUR_MS;
        reader
            .top(Top::Domains, FIRST, last, 10)
            .expect("a first read");
        ON.with(|on| on.set(true));
        let before = BLOCKS.load(Ordering::Relaxed);
        let read = reader.top(Top::Domains, FIRST, last, 10);
        blocks[slot] = BLOCKS.load(Ordering::Relaxed) - before;
        ON.with(|on| on.set(false));
        let read = read.expect("the read");
        assert_eq!(read.ranked.len(), 5, "{read:?}");
        kept = read.kept;
    }
    (blocks, kept)
}

/// The blocks do not grow with the buckets of the range, nor with N. Break: gather the values of
/// the sampled hours into a list before the rule of the range reads them, and the read at one in
/// 10 takes more blocks than the read at one in 1. A second: push each hour of the range into a
/// list, and the read of 48 hours takes more than the read of 24.
#[test]
fn the_state_of_a_range_allocates_nothing() {
    let (every, every_kept) = blocks_of_a_top_read(1);
    let (sampled, sampled_kept) = blocks_of_a_top_read(10);
    println!(
        "a top read: {every:?} blocks over 24 and 48 hours at one in 1, {sampled:?} at one in 10"
    );
    assert_eq!(every_kept, Kept::All);
    assert_eq!(sampled_kept, Kept::OneIn(OneIn::of(10)));
    assert_eq!(every, sampled);
    assert_eq!(every[0], every[1], "the blocks grow with the buckets");
}
