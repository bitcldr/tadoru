//! Fuzz the copy of a part: a database of a part and the text of its schema in, as a damaged or
//! crafted source, and a refusal or a copy out, never a panic.
//!
//! The backup, the restore and the salvage copy a part from a file that comes from outside, so an
//! attacker writes every byte of the source. What this holds the copy to:
//!
//! - It never panics.
//! - It never runs a text of the source: a view, a trigger or a generated column of the schema
//!   text that calls the marker function is never prepared by the copy.
//! - It refuses the source, and no table of the part stays in the new file, or it copies rows that
//!   equal the rows of the source, with their rowids.
//!
//! The checks are in `crates/state/src/part_copy/fuzzing_tests.rs`, so `cargo test -p state` runs the
//! seeds and the regressions through them too.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = state::part_copy::fuzzing::copy_for_fuzzing(data);
});
