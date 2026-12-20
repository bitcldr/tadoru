//! Fuzz the read of the whole text of `blocking.toml`, which `PUT /api/blocking` takes from the
//! network: `settings::check_file` and `settings::Blocking::from_text`. It never panics, and the
//! two agree, as `tests/support/blocking_read.rs` says.

#![no_main]

use libfuzzer_sys::fuzz_target;

#[path = "../../tests/support/blocking_read.rs"]
mod blocking_read;

fuzz_target!(|data: &[u8]| {
    if let Some(text) = blocking_read::decode(data) {
        let _ = blocking_read::check(text);
    }
});
