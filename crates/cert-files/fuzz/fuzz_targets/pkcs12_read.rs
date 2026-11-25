//! Fuzz the reader of a PKCS #12 file, `cert_files::pkcs12::open`, on the whole file, any bytes, as
//! `tls_pkcs12_file` will name it. A fuzz build bounds each KDF to 16 iterations and a file to 64
//! iterations in all. It never panics, and it holds the rules of `tests/support/pkcs12_read.rs`.

#![no_main]

use libfuzzer_sys::fuzz_target;

#[path = "../../tests/support/pkcs12_read.rs"]
mod pkcs12_read;

fuzz_target!(|data: &[u8]| {
    let _ = pkcs12_read::check(data);
});
