//! The allocations of a top list of a flow, counted on the thread of the reads where `Flow::top`
//! does its work: the read of the hours, the frames of their lists, the merge, the state of the
//! range by `RangeKept` and the answer. A top list of a range of hours and one of a whole day,
//! over the same names, each stay within a bound that the test names.
//!
//! The counting allocator of [`super::peak_tests`] counts the blocks of one thread. A hook of the
//! threads of the reads turns it on at the start of the job of the read, and reads it before the
//! thread is free again, so neither the caller nor the send of the answer counts. To read the
//! counts, run `cargo test -p query-log --lib -- stats::allocations_top_tests --nocapture`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use super::peak_tests::{blocks_counted, count_blocks};
use crate::durable::Tree;
use crate::flow::testing::{HOUR, Run, free, row, step_shown, taken};
use crate::flow::{Flow, PUBLISH_EVERY};
use crate::reads::ThreadPoint;
use crate::rollup::{DAY_MS, Months};
use crate::{OneIn, Top};

/// The first hour of the day of the test: the day after the start of the run, so that the run
/// knows each of its 24 hours.
const DAY: i64 = (crate::flow::testing::NOW / DAY_MS + 1) * DAY_MS;

/// The names of each hour.
const NAMES: u64 = 5;

/// The N under which the log keeps each row, so that the state of the range is one N.
const N: u32 = 10;

/// The most ranks that a read asks for.
const LIMIT: usize = 10;

/// The range of hours of the test: four hours inside the day.
const HOURS: (i64, i64) = (DAY + 6 * HOUR, DAY + 10 * HOUR - 1);

/// The most blocks that the top list of [`HOURS`] allocates on its thread. It allocates 299 on the
/// toolchain of the repository, and each run the same. One block more for each entry of the lists
/// that the merge takes is 20 more, past the bound.
const HOURS_BOUND: u64 = 310;

/// The most blocks that the top list of the day allocates on its thread. It allocates 450, so
/// about 7 blocks more for each hour past the four of [`HOURS`]: the read and the decode of the
/// frame of the lists of each hour. One block more for each hour is 24 more, past the bound.
const DAY_BOUND: u64 = 465;

/// Whether the month files of `run` hold the seal of `hour`, with its questions and its lists.
fn sealed(run: &Run, hour: i64) -> bool {
    let tree = Tree::make(run.root.path(), "telemetry", free()).unwrap();
    Months::read(&tree)
        .unwrap()
        .seals()
        .iter()
        .any(|seal| seal.hour == hour && seal.counters.queries == NAMES && seal.lists.is_some())
}

/// A run whose log holds the 24 hours of [`DAY`], each sealed with its lists of [`NAMES`] names,
/// one row of each kept one in [`N`].
fn a_day_of_lists() -> Run {
    let run = Run::started();
    for index in 0..24 {
        let hour = DAY + index * HOUR;
        run.clock.step_wall(hour - run.clock.wall_ms());
        let feed = run.flow().feed();
        for n in 0..NAMES {
            feed.record_stamped(row(hour + 5, n).kept_one_in(OneIn::of(N)));
        }
        taken(&run);
        step_shown(&run, PUBLISH_EVERY);
        run.clock.step_wall(hour + HOUR - run.clock.wall_ms());
        run.flush_until("the seal of the hour", |_| sealed(&run, hour));
    }
    run
}

/// The JSON of the top list of the names of `range` of `flow`.
fn top_json(flow: &Flow, (from, to): (i64, i64)) -> serde_json::Value {
    let mut body = flow.top(Top::Domains, from, to, LIMIT).unwrap();
    let mut bytes = Vec::new();
    while let Some(chunk) = body.next_chunk() {
        bytes.extend_from_slice(chunk.bytes());
    }
    serde_json::from_slice(&bytes).unwrap()
}

/// The blocks that the thread of the reads allocates for one top list of `range` of `flow`, after
/// a first read that fills the caches of the reads, with its JSON.
fn blocks_of_a_top(flow: &Flow, range: (i64, i64)) -> (u64, serde_json::Value) {
    let first = top_json(flow, range);
    let blocks = Arc::new(AtomicU64::new(u64::MAX));
    let counted = Arc::clone(&blocks);
    flow.flow_reads()
        .thread_hooks()
        .set(move |point| match point {
            ThreadPoint::Start => count_blocks(),
            ThreadPoint::BeforeFree => counted.store(blocks_counted(), Ordering::Release),
            ThreadPoint::BeforeAnswer => {}
        });
    let json = top_json(flow, range);
    flow.flow_reads().thread_hooks().clear();
    assert_eq!(json, first, "the second read gives the answer of the first");
    let blocks = blocks.load(Ordering::Acquire);
    assert_ne!(blocks, u64::MAX, "the hook counted the read");
    (blocks, json)
}

/// Check that the top list `json` of `hours` hours names each name once, each with its questions
/// at the weight of [`N`], and that it says its rows were kept one in [`N`].
fn checked(json: &serde_json::Value, hours: u64) {
    let ranked = json["ranks"].as_array().unwrap();
    assert_eq!(ranked.len(), usize::try_from(NAMES).unwrap(), "{json}");
    for one in ranked {
        assert_eq!(
            one["queries"].as_u64(),
            Some(hours * u64::from(N)),
            "{json}"
        );
    }
    assert_eq!(json["kept"], "one_in", "{json}");
    assert_eq!(json["one_in"], N, "{json}");
}

/// A top list of four hours and one of the whole day each stay within their bound of blocks, on
/// the thread where the read runs. The day merges 24 hourly lists of the same names, and the state
/// of its range adds 24 hours of one N with no block. Break: allocate a block for each entry in
/// the loop of the merge of a list, and both reads pass their bound. A second: allocate a block
/// for each hour that the state of the range adds, and the day passes its bound.
#[test]
fn a_top_list_of_hours_and_of_a_day_stays_within_its_blocks() {
    let run = a_day_of_lists();
    let flow = run.flow();
    let (hours, hours_json) = blocks_of_a_top(flow, HOURS);
    let (day, day_json) = blocks_of_a_top(flow, (DAY, DAY + DAY_MS - 1));
    println!("a top list: {hours} blocks over 4 hours, {day} over the day");
    checked(&hours_json, 4);
    checked(&day_json, 24);
    assert!(hours <= HOURS_BOUND, "{hours} blocks over 4 hours");
    assert!(day <= DAY_BOUND, "{day} blocks over the day");
}
