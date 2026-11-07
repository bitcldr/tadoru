//! The log reaches the `log` crate's records too. rustls, notify and mio write to `log`, and the
//! bridge into `tracing` is installed by `try_init` and not by `set_global_default`.
//!
//! This is the only test of the file on purpose. It installs the global subscriber, so it runs in
//! a process of its own, where it cannot disturb the log-capture tests of the unit-test binary.
//! The binary crate has no library to import `log_subscriber` from, so the test builds the
//! subscriber the way `start` does: the `fmt` builder with a filter and a writer, finished and
//! installed with `try_init`.

#![allow(clippy::expect_used)]

use std::sync::{Arc, Mutex};

use tracing_subscriber::util::SubscriberInitExt;

#[derive(Clone, Default)]
struct Captured(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Captured {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().expect("lock").extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[test]
fn a_record_of_the_log_crate_reaches_the_log() {
    let captured = Captured::default();
    let sink = captured.clone();
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::new("rustls=info,debug"))
        .with_writer(move || sink.clone())
        .json()
        .flatten_event(true)
        .finish()
        .try_init()
        .expect("installs once");
    log::warn!("a note from a library");
    // A cap of the quiet libraries (ADR-348) holds against a `log` record too: rustls writes
    // through `log`, and its record at `debug` is dropped where another target's is kept.
    log::debug!(target: "rustls::client::hs", "a rustls detail");
    log::debug!(target: "notify", "a notify detail");
    let written = String::from_utf8(captured.0.lock().expect("lock").clone()).expect("utf-8");
    assert!(written.contains("a note from a library"), "{written}");
    assert!(written.contains("a notify detail"), "{written}");
    assert!(!written.contains("a rustls detail"), "{written}");
}
