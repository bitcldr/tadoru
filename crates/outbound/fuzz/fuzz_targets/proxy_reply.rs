//! Fuzz the reader of the replies of a SOCKS5 proxy: any bytes in, a reply, a call for more bytes
//! or a refusal, and never a panic.
//!
//! The bytes come from the proxy, which the network carries. The first byte chooses which of the
//! four replies the reader reads (the method with no authentication, the method with a user, the
//! login, the reply of `CONNECT`), and the rest is the input. What it holds the reader to, each
//! property on its own:
//!
//! - It never panics, on the input or on any prefix of it.
//! - Fed one byte at a time, or in the counts that it asks for, it ends where it ends fed whole.
//! - It asks for at least one byte, and never for a byte past the end of the reply.
//! - The length that it takes is a length of a reply: more than 0, within the input, and the
//!   prefix of that length reads the same.
//!
//! The properties are `outbound::socks::properties::holds`, which the unit tests and the replay of
//! the regressions hold too. cargo-fuzz sets `cfg(fuzzing)`, which builds that module. The
//! property that a reader takes only its own length, and not the tunnel bytes after it, needs the
//! length that a generator wrote, so the unit tests of the oracle hold it.
//!
//! `docs/11-console-parity/08-outbound-proxy.md`, "The oracle of the tests", has the rules.

#![no_main]

use libfuzzer_sys::fuzz_target;
use outbound::socks::properties::holds;

fuzz_target!(|data: &[u8]| {
    if let Err(broken) = holds(data) {
        panic!("{broken}");
    }
});
