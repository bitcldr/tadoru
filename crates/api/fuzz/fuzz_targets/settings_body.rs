//! Fuzz the read of the JSON body of a `PATCH` of settings: `api::routes::settings_payload`,
//! which the routes of `server.toml`, `node.toml`, `blocking.toml`, `clients.toml` and a
//! `zone.toml` run. It never panics, and its
//! answer holds the rules of `tests/support/settings_body.rs`, which also says how an input reads.

#![no_main]

use libfuzzer_sys::fuzz_target;

#[path = "../../tests/support/settings_body.rs"]
mod settings_body;

fuzz_target!(|data: &[u8]| {
    if let Some(input) = settings_body::decode(data) {
        let _ = settings_body::check(&input);
    }
});
