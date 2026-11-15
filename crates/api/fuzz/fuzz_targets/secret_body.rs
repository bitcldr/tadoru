//! Fuzz the reader of the body of a write of a secret of the node:
//! `api::node_secrets::body::read`, which `PUT /api/node/secrets/{name}` runs. It never panics,
//! and its answer holds the oracle of `tests/support/secret_body.rs`.

#![no_main]

use libfuzzer_sys::fuzz_target;

#[path = "../../tests/support/secret_body.rs"]
mod secret_body;

fuzz_target!(|data: &[u8]| {
    if let Err(error) = secret_body::check(data) {
        panic!("{error}");
    }
});
