//! The parts that the benches of the segment log share: the questions of the study, the driver of
//! a day on the manual clock, the reads of the files of a store, and what `/proc` says of the
//! process.

pub mod disk;
pub mod drive;
pub mod measure;
pub mod workload;
