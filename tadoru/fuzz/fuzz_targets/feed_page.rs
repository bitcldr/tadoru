//! Fuzz the reader of a page of the release feed: `release_check::body::page`, which the update
//! check runs on each body that GitHub answers with a 200 (`09-update-check.md`, task 10). It
//! never panics, and its answer holds the oracle of `src/release_check/body/oracle.rs`.

#![no_main]
// The reader is compiled whole, with the items that this target does not call.
#![allow(dead_code, unused_imports)]

use libfuzzer_sys::fuzz_target;

#[path = "../../src/release_check/answer.rs"]
mod answer;
#[path = "../../src/release_check/body.rs"]
mod body;
/// The oracle names its items through `super`: the imports below.
#[path = "../../src/release_check/body/oracle.rs"]
mod oracle;

use answer::Reason;
use body::{Page, page};

fuzz_target!(|data: &[u8]| {
    if let Err(error) = oracle::check(data) {
        panic!("{error}");
    }
});
