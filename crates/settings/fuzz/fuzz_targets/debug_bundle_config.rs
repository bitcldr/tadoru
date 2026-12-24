//! Fuzz the settings of a bug report, `settings::shareable`, on the text of one file. It never
//! panics, and no text of the file goes out, as `tests/support/debug_bundle_config.rs` says.

#![no_main]

use libfuzzer_sys::fuzz_target;

#[path = "../../tests/support/debug_bundle_config.rs"]
mod debug_bundle_config;

fuzz_target!(|data: &[u8]| {
    if let Some((file, text)) = debug_bundle_config::decode(data) {
        let _ = debug_bundle_config::check(file, text);
    }
});
