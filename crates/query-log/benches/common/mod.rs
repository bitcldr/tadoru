//! The parts that the benches of the segment log share: the questions of the study, the driver of
//! a day on the manual clock, the reads of the files of a store, what `/proc` says of the process,
//! the place of the stores, the peak of the memory of a phase in a child process, the reads of a
//! stored log as a start joins them, and the start after a crash.
//!
//! The driver and the start after a crash need the manual clock and the counts of the layer, which
//! only a build with debug assertions holds. Every other part builds without them, for the release
//! figures of the reads.

#[cfg(debug_assertions)]
#[allow(dead_code, reason = "the bench of the life of a row uses none of it")]
pub mod crash;
pub mod disk;
#[cfg(debug_assertions)]
pub mod drive;
pub mod measure;
pub mod peak;
#[allow(
    dead_code,
    reason = "the benches of the reads, of the peak and of the start use it, and the bench of the life does not"
)]
pub mod reads;
pub mod tree;
pub mod workload;
