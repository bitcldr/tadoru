//! Fuzz the import of a private key, on a whole file in PEM or DER. It never panics, and it holds
//! the rules of `tests/support/key_input.rs`.

#![no_main]
#![allow(dead_code)]

use libfuzzer_sys::fuzz_target;

#[path = "../../tests/support/key_input.rs"]
mod key_input;

fuzz_target!(|data: &[u8]| {
    let _ = key_input::pkcs8_import(data);
});
