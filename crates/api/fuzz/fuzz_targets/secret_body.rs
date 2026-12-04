//! Fuzz the two readers of a body that holds a secret: `api::node_secrets::body::read`, which
//! `PUT /api/node/secrets/{name}` runs, and `api::tsig_keys::body::read`, which `POST
//! /api/tsig-keys` runs. Neither panics, and each answer holds the oracle of
//! `tests/support/secret_body.rs`.

#![no_main]

use libfuzzer_sys::fuzz_target;

#[path = "../../tests/support/secret_body.rs"]
mod secret_body;

fuzz_target!(|data: &[u8]| {
    if let Err(error) = secret_body::check(data) {
        panic!("{error}");
    }
});
