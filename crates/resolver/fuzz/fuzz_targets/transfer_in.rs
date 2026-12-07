//! Fuzz a transfer into a secondary, `resolver::UpstreamClient::transfer`, against a fake primary
//! on loopback: the framing of the messages over TCP, the ID of each, the reader, the retry with no
//! OPT record, EDNS EXPIRE and the count of the octets. A model of its own predicts the outcome and
//! the connections. The checks live in `crates/resolver/src/transfer/fuzzing.rs`, so that `cargo
//! test` runs the seeds through them.

#![no_main]

use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use tokio::runtime::Runtime;

/// One runtime for the whole run, with its sockets and its clock.
fn runtime() -> &'static Runtime {
    static RUNTIME: OnceLock<Runtime> = OnceLock::new();
    RUNTIME.get_or_init(|| {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("a current-thread runtime")
    })
}

fuzz_target!(|data: &[u8]| {
    if let Some(Err(failure)) = runtime().block_on(resolver::transfer_in_for_fuzzing(data)) {
        panic!("{failure}");
    }
});
