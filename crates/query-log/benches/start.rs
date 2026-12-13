//! The start of the segment log after a crash of the process, in a fresh child process for each
//! start.
//!
//! ```text
//! CARGO_PROFILE_BENCH_DEBUG_ASSERTIONS=true cargo bench -p query-log --features test-support,bench-internals --bench start
//! ```
//!
//! The bench writes its stores with the driver of the manual clock, so it runs in a build with
//! debug assertions, as the life of a row does. A build without them says so and ends with success.
//!
//! For each rate a child writes the first day from 00:00 UTC of 2026-12-03, every question a row,
//! to 23:59. Once the flush of 23:58 synced and the writer ended its turn, the parent kills it
//! with SIGKILL. A crash of the process keeps every write in the page cache, so this is no power
//! cut, and the torn tail is made by hand. Before any start the parent checks the image: its seals
//! end at 23:00, and past them its frames hold every row of the hour 23:00, the last row of the
//! day last. The cases, each started in a fresh child with the pages of its files dropped first:
//!
//! 1. `hour`: the killed image, so the start counts the frames of the hour 23:00 again.
//! 2. `torn`: the killed image with its last frame cut in its middle: the cut, its gap frame, and
//!    the rows of that frame lost.
//! 3. `day`: the store of case 1 run to its end and stopped, with its month files taken away, so
//!    the start counts each frame of the day again and writes its seals. This is the start of a
//!    run whose rollups were off.
//! 4. `clean`: the same store with its month files, a clean stop and a start, the reference.
//!
//! Each child gives the time from the start of the flow until its health stops saying `starting`,
//! the time on the CPU of the writer and of the intake, `rchar` and `read_bytes`, the ops of the
//! durable layer, and the peak of the memory of the start. Then the clock runs to the end of a
//! clean run, and the flow stops. The checks fail the run: each id of the day is in one frame of
//! rows, less the rows of the cut frame, and the questions of each hour, as the stats read them,
//! are those of the plan of the day, less those rows. A gap frame shows the cut, and no other.
//!
//! The settings, by environment variable:
//!
//! - `TADORU_BENCH_DIR`: the directory of the stores. A temporary directory by default.
//! - `TADORU_BENCH_RATE`: `1m` or `5m`, the questions of a day. Both by default.
//! - `TADORU_BENCH_KEEP=1`: keep the stores.
//! - `TADORU_BENCH_QUICK=1`: a check of the bench itself, on the hours from 21:00 at the rate of
//!   1 million a day.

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
        "start: this bench needs the manual clock of a build with debug assertions. Run it as\n  \
         CARGO_PROFILE_BENCH_DEBUG_ASSERTIONS=true cargo bench -p query-log --features test-support,bench-internals --bench start"
    );
}

#[cfg(debug_assertions)]
fn main() {
    use std::time::Duration;

    use common::{crash, measure, peak, tree::Base};

    if let Some(phase) = peak::phase() {
        crash::child(&phase);
        return;
    }
    let quick = std::env::var("TADORU_BENCH_QUICK").is_ok_and(|quick| quick == "1");
    let keep = std::env::var("TADORU_BENCH_KEEP").is_ok_and(|keep| keep == "1");
    let held = Base::from_env();
    println!(
        "start: {} processors, load {}, in {}",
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
        crash::cases(held.path(), crash::day(rate, quick), deadline, keep);
    }
    if quick {
        println!("start: the quick run passed");
    }
    held.finish("start");
}
