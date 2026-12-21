//! Fuzz the read of the whole text of `clients.toml`, which `PUT /api/clients` takes from the
//! network: `settings::check_file` and `settings::check_set`. It never panics, and the two agree, as
//! `tests/support/clients_read.rs` says.

#![no_main]

use libfuzzer_sys::fuzz_target;

#[path = "../../tests/support/clients_read.rs"]
mod clients_read;

fuzz_target!(|data: &[u8]| {
    if let Some(text) = clients_read::decode(data) {
        let _ = clients_read::check(text);
    }
});
