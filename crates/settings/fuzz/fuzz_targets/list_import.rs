//! Fuzz the import of a file of names or patterns into `blocking.toml`, which
//! `POST /api/blocking/import` takes from the network: `settings::list_import::names_in`,
//! `rules_in`, `with_names` and `with_rules`. It never panics, and it holds the rules of
//! `tests/support/list_import.rs`.

#![no_main]

use libfuzzer_sys::fuzz_target;

#[path = "../../tests/support/list_import.rs"]
mod list_import;

fuzz_target!(|data: &[u8]| {
    if let Some(input) = list_import::decode(data) {
        let _ = list_import::check(&input);
    }
});
