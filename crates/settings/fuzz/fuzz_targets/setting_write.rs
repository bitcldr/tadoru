//! Fuzz the edit of one setting in the text of a file: `settings::edit::edit_text`, which the write path
//! runs for a `Set` and an `Unset`. It never panics, and a text it gives holds the rules of
//! `tests/support/setting_write.rs`, which also says how an input reads.

#![no_main]

use libfuzzer_sys::fuzz_target;

#[path = "../../tests/support/setting_write.rs"]
mod setting_write;

fuzz_target!(|data: &[u8]| {
    if let Some(input) = setting_write::decode(data) {
        let _ = setting_write::check(&input);
    }
});
