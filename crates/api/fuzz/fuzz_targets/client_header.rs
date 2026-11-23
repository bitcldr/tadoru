//! Fuzz the reader of the client header behind `api_trust`: `api::guard::named_client`, which
//! names the client of a request that a trusted proxy sent. The first octet picks the header and
//! whether a header of another name sits beside it, and the rest is the fields of the header, cut
//! at each line feed. It never panics, and its answer holds the oracle of
//! `tests/support/client_header.rs`: the last entry of the last field, one address alone, read
//! again by a second reader written there.

#![no_main]

use libfuzzer_sys::fuzz_target;

#[path = "../../tests/support/client_header.rs"]
mod client_header;

fuzz_target!(|data: &[u8]| {
    if let Err(error) = client_header::check(data) {
        panic!("{error}");
    }
});
