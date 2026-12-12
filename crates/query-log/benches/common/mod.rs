//! The parts that the benches of the segment log share: the questions of the study, the driver of
//! a day on the manual clock, the reads of the files of a store, what `/proc` says of the process,
//! the place of the stores, and the peak of the memory of a phase in a child process.

pub mod disk;
pub mod drive;
pub mod measure;
pub mod peak;
pub mod tree;
pub mod workload;
