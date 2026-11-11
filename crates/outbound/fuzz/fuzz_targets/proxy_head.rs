//! Fuzz the reader of the head of the answer of an HTTP proxy to `CONNECT`: any bytes in, a head,
//! a call for more bytes or a refusal, and never a panic.
//!
//! The bytes come from the proxy, which the network carries, so this target feeds the reader
//! anything. What it holds the reader to:
//!
//! - A head that it reads ends with an empty line within the input and within 8 KiB. Its status is
//!   final, never an interim 1xx. The head alone reads the same.
//! - It asks for more only below 8 KiB.
//! - A refusal at a byte is what the bytes up to that byte give.
//! - Once it decides, more bytes change nothing: each cut that it checks is incomplete or reads the
//!   same.
//!
//! The properties are `outbound::http::oracle::holds`, which the unit tests and the replay of the
//! regressions hold too. cargo-fuzz sets `cfg(fuzzing)`, which builds that module.
//!
//! `docs/11-console-parity/08-outbound-proxy.md`, "HTTP", and decision 483 have the rules.

#![no_main]

use libfuzzer_sys::fuzz_target;
use outbound::http::oracle::holds;

fuzz_target!(|data: &[u8]| {
    if let Err(broken) = holds(data) {
        panic!("{broken}");
    }
});
