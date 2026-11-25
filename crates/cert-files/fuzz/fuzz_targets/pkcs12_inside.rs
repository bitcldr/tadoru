//! Fuzz the reader of a PKCS #12 file, `cert_files::pkcs12::open`, behind a valid MAC: the first
//! byte of an input says how to seal the rest, and the sealer computes the MAC of the file, so a
//! change reaches the decryption, the bags and the chain. A fuzz build bounds each KDF to 16
//! iterations and a file to 64 iterations in all. It never panics, and it holds the rules of
//! `tests/support/pkcs12_inside.rs`.

#![no_main]

use libfuzzer_sys::fuzz_target;

#[path = "../../tests/support/pkcs12_read.rs"]
mod pkcs12_read;

#[path = "../../tests/support/pkcs12_seal.rs"]
mod pkcs12_seal;

#[path = "../../tests/support/pkcs12_inside.rs"]
mod pkcs12_inside;

fuzz_target!(|data: &[u8]| {
    let _ = pkcs12_inside::check(data);
});
