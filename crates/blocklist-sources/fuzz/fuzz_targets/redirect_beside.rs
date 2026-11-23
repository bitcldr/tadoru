//! Fuzz the resolver of the `Location` of a redirect: `Address::beside`, which turns the header of
//! an answer of 3xx into the URL that the fetch of a blocklist goes to next. The input is the
//! address that was asked, a line feed, and the value of the header. It never panics, and a
//! location that is no absolute URL never moves the fetch to another host or port. The checks are
//! in `src/fetch/redirect_fuzzing.rs`, so `cargo test` runs the seeds through them.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Err(failure) = blocklist_sources::redirect_for_fuzzing(data) {
        panic!("{failure}");
    }
});
