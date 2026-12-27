//! Fuzz the reader of the code of a login: `tadoru_core::totp::LoginCode::parse`, which reads the
//! six digits of an app and a recovery code. It never panics, and its answer holds the oracle of
//! `tests/support/login_code_parse.rs`.

#![no_main]

use libfuzzer_sys::fuzz_target;

#[path = "../../tests/support/login_code_parse.rs"]
mod login_code_parse;

fuzz_target!(|data: &[u8]| {
    if let Err(error) = login_code_parse::check(data) {
        panic!("{error}");
    }
});
