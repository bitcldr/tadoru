//! Fuzz the reader of the body of `PUT /api/node/pkcs12`, `api::node_pkcs12::body::read`. It never
//! panics, no answer holds a byte of the input that the route does not take, and each answer holds
//! the oracle of `tests/support/pkcs12_body.rs`: the password and the path equal the ones of a
//! second reader of `serde_json`.

#![no_main]

use libfuzzer_sys::fuzz_target;

#[path = "../../tests/support/pkcs12_body.rs"]
mod pkcs12_body;

fuzz_target!(|data: &[u8]| {
    if let Err(error) = pkcs12_body::check(data) {
        panic!("{error}");
    }
});
