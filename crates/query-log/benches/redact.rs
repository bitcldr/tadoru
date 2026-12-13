//! The redaction of the client column of a stored day, in a fresh child process for each case.
//!
//! ```text
//! CARGO_PROFILE_BENCH_DEBUG_ASSERTIONS=true cargo bench -p query-log --features test-support,bench-internals --bench redact
//! ```
//!
//! The bench writes its stores with the driver of the manual clock, so it runs in a build with
//! debug assertions, as the life of a row does. A build without them says so and ends with success.
//!
//! For each rate the parent writes a day of the mix from 00:00 UTC of 2026-12-03, every question a
//! row, so the store holds 1,000,000 rows at the rate of 1 million a day and 5,000,000 at 5
//! million. The clock then runs to the end of the second day, so each hour is sealed and the day
//! has its daily lists. The parent walks the store with plain reads. Then each case runs on a copy
//! in a fresh child, with the pages of its files dropped first:
//!
//! 1. `plain`: the redaction of the clients with no purge: the rows lose their clients, and the
//!    lists keep theirs.
//! 2. `purge`: the same with a purge: the hourly lists of the segments and the daily lists of the
//!    month files lose their clients too.
//!
//! The child gives the time from the request to the end of its job, which is how long the routes
//! of the log answer 503, and the time to the ticket within it. It gives the time on the CPU of the
//! writer, `rchar` and `read_bytes`, the bytes that the block layer wrote, and the ops of the
//! durable layer: the writes with their bytes, the syncs, the renames, the creates and the
//! unlinks. A thread steps the manual clock during the job, so the timers of the writer run out;
//! the figure says how far it moved the clock. The checks fail the run: no row carries a client,
//! the ids and the names are as before, the lists of the names are as before, the lists of the
//! clients are as before or, with a purge, empty, and no job file stands.
//!
//! The settings, by environment variable:
//!
//! - `TADORU_BENCH_DIR`: the directory of the stores. A temporary directory by default.
//! - `TADORU_BENCH_RATE`: `1m` or `5m`, the questions of a day. Both by default.
//! - `TADORU_BENCH_KEEP=1`: keep the stores.
//! - `TADORU_BENCH_QUICK=1`: a check of the bench itself, on the three hours from 21:00 at the
//!   rate of 1 million a day.

#![allow(
    clippy::expect_used,
    clippy::print_stdout,
    reason = "a bench fails on a wrong store and prints its record"
)]

#[cfg(debug_assertions)]
#[allow(dead_code, reason = "the parts that only the other benches use")]
mod common;

#[cfg(not(debug_assertions))]
fn main() {
    println!(
        "redact: this bench needs the manual clock of a build with debug assertions. Run it as\n  \
         CARGO_PROFILE_BENCH_DEBUG_ASSERTIONS=true cargo bench -p query-log --features test-support,bench-internals --bench redact"
    );
}

#[cfg(debug_assertions)]
fn main() {
    use std::time::Duration;

    use common::{measure, peak, redact, tree::Base};

    if let Some(phase) = peak::phase() {
        redact::child(&phase);
        return;
    }
    let quick = std::env::var("TADORU_BENCH_QUICK").is_ok_and(|quick| quick == "1");
    let keep = std::env::var("TADORU_BENCH_KEEP").is_ok_and(|keep| keep == "1");
    let held = Base::from_env();
    println!(
        "redact: {} processors, load {}, in {}",
        measure::processors(),
        measure::load(),
        held.path().display()
    );
    peak::check_failures();
    let rates: Vec<u64> = match (quick, std::env::var("TADORU_BENCH_RATE").as_deref()) {
        (true, _) | (false, Ok("1m")) => vec![1_000_000],
        (false, Ok("5m")) => vec![5_000_000],
        _ => vec![1_000_000, 5_000_000],
    };
    let deadline = Duration::from_secs(if quick { 600 } else { 4 * 3_600 });
    for rate in rates {
        redact::cases(held.path(), redact::day(rate, quick), deadline, keep);
    }
    if quick {
        println!("redact: the quick run passed");
    }
    held.finish("redact");
}
