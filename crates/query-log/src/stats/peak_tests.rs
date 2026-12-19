//! The most memory that one read takes: 744 hours, each with a seal and a correction that waits
//! in the view, every one with full counters. A read holds one sum of each hour, and no copy of
//! the corrections beside it.
//!
//! A counting allocator replaces the global one of the test binary of the crate. It counts only
//! on a thread that turned it on, so every other test allocates as before. A process that runs one
//! test alone can also count every thread at once, and a thread can count its blocks apart. To
//! read the counts, run `cargo test -p query-log --lib -- stats::peak_tests --nocapture`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};

use super::catalog_tests::{seal, sealed, store, write};
use super::hourly_tests::{DAY, tree as tree_of, view_of};
use super::{HOURLY_HOURS, Stats};
use crate::frame::{Body, Correction, Counters, MAX_RCODES, MAX_TYPES, Sampling};
use crate::rollup::{HOUR_MS, SealKey, month_of};

/// The global allocator: [`System`], with the bytes that the thread holds, and the most it held,
/// counted while the thread has it on.
struct Counting;

thread_local! {
    static ON: Cell<bool> = const { Cell::new(false) };
    static HELD: Cell<i64> = const { Cell::new(0) };
    static MOST: Cell<i64> = const { Cell::new(0) };
    /// Whether this thread counts the blocks that it allocates, into [`BLOCKS`].
    static COUNT_BLOCKS: Cell<bool> = const { Cell::new(false) };
    static BLOCKS: Cell<u64> = const { Cell::new(0) };
}

/// Whether every thread counts, into [`ALL_HELD`] and [`ALL_MOST`].
static ALL: AtomicBool = AtomicBool::new(false);
static ALL_HELD: AtomicI64 = AtomicI64::new(0);
static ALL_MOST: AtomicI64 = AtomicI64::new(0);

/// Count `bytes` more held on this thread, where it has the count on, and for every thread, where
/// that count is on.
fn count(bytes: i64) {
    if ALL.load(Ordering::Relaxed) {
        let held = ALL_HELD.fetch_add(bytes, Ordering::Relaxed) + bytes;
        ALL_MOST.fetch_max(held, Ordering::Relaxed);
    }
    if ON.with(Cell::get) {
        let held = HELD.with(|held| {
            held.set(held.get() + bytes);
            held.get()
        });
        MOST.with(|most| most.set(most.get().max(held)));
    }
}

/// Count one block more on this thread, an allocation or a move of one, where it counts them.
fn block() {
    if COUNT_BLOCKS.with(Cell::get) {
        BLOCKS.with(|blocks| blocks.set(blocks.get() + 1));
    }
}

/// The size of `layout` as a count.
fn size(layout: Layout) -> i64 {
    i64::try_from(layout.size()).unwrap_or(i64::MAX)
}

// SAFETY: every call goes to `System` unchanged; the count only reads and writes cells of the
// thread and atomics, which allocate nothing.
#[allow(unsafe_code)]
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        block();
        count(size(layout));
        // SAFETY: the caller holds the contract of `GlobalAlloc::alloc`.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        count(-size(layout));
        // SAFETY: the caller holds the contract of `GlobalAlloc::dealloc`.
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        block();
        count(i64::try_from(new_size).unwrap_or(i64::MAX) - size(layout));
        // SAFETY: the caller holds the contract of `GlobalAlloc::realloc`.
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

/// The most bytes that this thread held above what it held before, while `run` ran.
pub(crate) fn most_of<T>(run: impl FnOnce() -> T) -> (T, i64) {
    HELD.with(|held| held.set(0));
    MOST.with(|most| most.set(0));
    ON.with(|on| on.set(true));
    let out = run();
    ON.with(|on| on.set(false));
    (out, MOST.with(Cell::get))
}

/// The most bytes that every thread of the process held at once above what they held before,
/// while `run` ran. Only a process that runs one test alone, as a child of a test, gives a figure
/// of that test.
pub(crate) fn most_of_all<T>(run: impl FnOnce() -> T) -> (T, i64) {
    ALL_HELD.store(0, Ordering::Relaxed);
    ALL_MOST.store(0, Ordering::Relaxed);
    ALL.store(true, Ordering::SeqCst);
    let out = run();
    ALL.store(false, Ordering::SeqCst);
    (out, ALL_MOST.load(Ordering::Relaxed))
}

/// Count from zero the blocks that this thread allocates, until [`blocks_counted`].
pub(crate) fn count_blocks() {
    BLOCKS.with(|blocks| blocks.set(0));
    COUNT_BLOCKS.with(|on| on.set(true));
}

/// The blocks that this thread allocated since [`count_blocks`], each move of a block one more,
/// and the count stops.
pub(crate) fn blocks_counted() -> u64 {
    COUNT_BLOCKS.with(|on| on.set(false));
    BLOCKS.with(Cell::get)
}

/// The most bytes that this thread held while [`most_of`] counts, so far.
pub(super) fn most_now() -> usize {
    usize::try_from(MOST.with(Cell::get)).unwrap_or(0)
}

/// Two merges of the top lists, held at once.
pub(crate) struct Merges([super::merge::Merger; 2]);

impl Merges {
    /// A key went to `other` at the bound, in both merges.
    pub(crate) fn over(&self) -> bool {
        self.0.iter().all(super::merge::Merger::over)
    }
}

/// Two merges of the top lists at [`super::MERGE_BYTES`], each given names of 1,024 bytes of four
/// times its bound, one name at a time, so the names given are not held beside them.
pub(crate) fn two_merges_past_their_bound() -> Merges {
    let mut merges = [(); 2].map(|()| super::merge::Merger::new(super::MERGE_BYTES));
    let mut name = String::with_capacity(1_024);
    for (at, merger) in merges.iter_mut().enumerate() {
        for n in 0..4 * super::MERGE_BYTES / 1_024 {
            let head = format!("{at}-{n:08}.");
            name.clear();
            name.push_str(&head);
            name.extend(std::iter::repeat_n('a', 1_024 - head.len()));
            merger.list(
                super::top::ListKind::Names,
                std::iter::once((name.as_str(), 1, 0)),
                0,
                true,
            );
        }
    }
    Merges(merges)
}

/// Counters of `queries` questions with every type and every code that they can hold.
fn full(queries: u64) -> Counters {
    let mut counters = Counters {
        queries,
        ..Counters::default()
    };
    counters.types = (1..=MAX_TYPES as u16).map(|code| (code, 1)).collect();
    counters.rcodes = (0..MAX_RCODES as u16).map(|code| (code, 1)).collect();
    counters.bands[3] = queries;
    counters.band_sums[3] = queries * 1_000;
    counters
}

/// 744 hours, each with a seal and a correction that waits in the view, all with full counters:
/// `hourly` holds at most 1.5 times the bytes of 744 sums, and `latency` at most 16 sums. Break:
/// keep a copy of the corrections that wait beside the sums.
#[test]
fn a_read_holds_one_sum_of_each_hour() {
    let (root, tree) = store();
    let hours = usize::try_from(HOURLY_HOURS).unwrap();
    let first = DAY - HOURLY_HOURS * HOUR_MS;
    let mut by_month: Vec<((i32, u8), Vec<Body<'static>>)> = Vec::new();
    let mut last = None;
    for at in 0..HOURLY_HOURS {
        let hour = first + at * HOUR_MS;
        let mut one = seal(hour, u32::try_from(at).unwrap());
        one.counters = full(MAX_TYPES as u64);
        last = Some(SealKey::of(&one));
        let month = month_of(hour);
        match by_month.last_mut() {
            Some((last, bodies)) if *last == month => bodies.push(sealed(one)),
            _ => by_month.push((month, vec![sealed(one)])),
        }
    }
    for (month, bodies) in &by_month {
        write(&tree, *month, bodies);
    }
    let stats = Stats::new(tree_of(root.path()), 400);
    let mut view = view_of(DAY, 3, last, 0);
    view.corrections = (0..HOURLY_HOURS)
        .map(|at| Correction {
            hour: first + at * HOUR_MS,
            counters: full(MAX_TYPES as u64),
            sampling: Sampling::default(),
        })
        .collect();
    stats.publish(view);
    let (from, to, now) = (first, DAY - HOUR_MS, DAY + 10 * 60_000);
    // A first read builds the catalog, which charges its own bytes.
    assert_eq!(stats.hourly(from, to, now).unwrap().len(), hours);
    // A sum with its counters inline, as an hour of the read holds it.
    let (sum, one) = most_of(|| Box::new(full(MAX_TYPES as u64)));
    drop(sum);
    let (answer, hourly) = most_of(|| stats.hourly(from, to, now).unwrap());
    assert_eq!(answer.len(), hours);
    assert!(
        answer
            .iter()
            .all(|hour| hour.hourly.queries == 2 * MAX_TYPES as u64)
    );
    drop(answer);
    let (latency, timed) = most_of(|| stats.latency(from, to, now).unwrap());
    assert_eq!(latency.queries, 2 * MAX_TYPES as u64 * HOURLY_HOURS as u64);
    let sums = one * HOURLY_HOURS;
    eprintln!("a sum {one} bytes, hourly {hourly}, latency {timed}");
    assert!(
        hourly < sums + sums / 2,
        "hourly held {hourly} bytes, a sum {one}"
    );
    assert!(timed < 16 * one, "latency held {timed} bytes, a sum {one}");
}
