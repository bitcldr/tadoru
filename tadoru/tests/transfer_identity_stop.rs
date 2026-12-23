//! The stop of the built binary and the writes of the client identity of transfers: the stop waits
//! for a replace that runs, and an early stop for the open that a kept need began, each with
//! `owner.lock` held until the write ends.

// A test panics where a program would answer, and that is the point of `expect` here: the message
// says which step of the setup failed.
#![allow(clippy::expect_used)]
// Each test holds the binary at a hook that a build with debug assertions alone has.
#![cfg(debug_assertions)]

mod common;
mod witness;

#[path = "common/xot_secondary.rs"]
mod xot_secondary;

use std::time::Duration;

use dns_proto::KeyPin;
use xot_secondary::{Secondary, appears, secondary};

/// How long the first start of S may take to make the identity.
const LOAD: Duration = Duration::from_secs(45);

/// The lines of `log` that hold every one of `words`.
fn lines_with<'l>(log: &'l str, words: &[&str]) -> Vec<&'l str> {
    log.lines()
        .filter(|line| words.iter().all(|word| line.contains(word)))
        .collect()
}

/// The stop waits for a replace that runs: the test holds the lock of the store as a backup
/// does, sends `POST {"replace": true}`, waits for the mark of its admission, and sends SIGTERM. S
/// stays alive with `owner.lock` held past the 5 seconds that the stop of the runtime gives its
/// blocking threads. Once the test lets the store go, the audit line of the
/// replace is in the log, S ends well, and `owner.lock` is free. Break: `stop_serving` without
/// `stop_writes` (S ends while the replace waits).
#[cfg(debug_assertions)]
#[test]
fn the_stop_waits_for_a_replace_that_runs() {
    let mut s = Secondary::new();
    let mark = s.dir.path().join("admitted");
    s.start(&[("TADORU_TEST_MARK_IDENTITY_ADMITTED", mark.as_path())]);
    let (status, body) = s.request("POST", "/api/node/transfer-identity", "{}");
    assert!(matches!(status, 200 | 201), "{status}: {body}");
    std::fs::remove_file(&mark).expect("the mark of the first make");
    let backup = std::fs::File::open(s.store().join("lock")).expect("the lock");
    backup.lock_shared().expect("a backup holds the store");
    let socket = s.dir.path().join("run/api.sock");
    let replace = std::thread::spawn(move || {
        use std::io::{Read as _, Write as _};
        let Ok(mut stream) = std::os::unix::net::UnixStream::connect(socket) else {
            return;
        };
        let _ = stream.set_read_timeout(Some(xot_secondary::LIMIT));
        let body = "{\"replace\": true}";
        let _ = write!(
            stream,
            "POST /api/node/transfer-identity HTTP/1.0\r\nHost: localhost\r\n\
             content-type: application/json\r\ncontent-length: {}\r\n\r\n{body}",
            body.len()
        );
        let mut answer = Vec::new();
        let _ = stream.read_to_end(&mut answer);
    });
    appears(&mark, "the admission of the replace");
    s.signal();
    // Past the 5 seconds that the stop of the runtime gives its blocking threads, so a stop that
    // did not wait for the write would have ended by now.
    std::thread::sleep(Duration::from_secs(8));
    assert!(s.runs(), "S ended while a replace waited:\n{}", s.log());
    assert!(s.owner_held(), "owner.lock went while a replace waited");
    drop(backup);
    let status = s.ended();
    assert!(status.success(), "{status}:\n{}", s.log());
    let _ = replace.join();
    let log = s.log();
    assert!(
        lines_with(
            &log,
            &["a make of the client identity of transfers", "replace=true"]
        )
        .len()
            == 1,
        "{log}"
    );
    assert!(!s.owner_held(), "owner.lock is still held");
}

/// An early stop waits for the open that a kept need began: the start applies an edit of a
/// zone that keeps the key, over a store that the test holds, and the settle job is past the gate
/// and waits for the store. A signal at the hold of the start ends it early, and S stays alive with
/// `owner.lock` held until the test lets the store go, well inside the 30 seconds of the wait for
/// the store. Then S ends well. Break: `stopped_early` without `stop_writes`.
#[cfg(debug_assertions)]
#[test]
fn an_early_stop_waits_for_the_kept_open() {
    let mut s = Secondary::new();
    let closed = format!("tls://127.0.0.1:{}", common::port());
    let pins = format!(
        "primary_pins = [\"{}\"]\nprimary_client_certificate = true\n",
        KeyPin::new([3; 32])
    );
    s.zone(
        "corp",
        &secondary("corp.example", std::slice::from_ref(&closed), &pins),
    );
    s.start(&[]);
    s.eventually("the identity", LOAD, |s| s.store().join("current").exists());
    s.stop();
    s.zone(
        "corp",
        &secondary(
            "corp.example",
            &[closed],
            &format!("{pins}min_refresh = 600\n"),
        ),
    );
    let backup = std::fs::File::open(s.store().join("lock")).expect("the lock");
    backup.lock_shared().expect("a backup holds the store");
    let (hold, mark) = (s.dir.path().join("hold"), s.dir.path().join("admitted"));
    s.spawn(&[
        ("TADORU_TEST_HOLD_EARLY", hold.as_path()),
        ("TADORU_TEST_MARK_IDENTITY_ADMITTED", mark.as_path()),
    ]);
    appears(&hold, "the hold of the start");
    appears(&mark, "the admission of the settle job");
    s.signal();
    std::fs::remove_file(&hold).expect("the hold goes");
    // Past the 5 seconds that the stop of the runtime gives its blocking threads, so a stop that
    // did not wait for the write would have ended by now.
    std::thread::sleep(Duration::from_secs(8));
    assert!(s.runs(), "S ended while the job waited:\n{}", s.log());
    assert!(s.owner_held(), "owner.lock went while the job waited");
    drop(backup);
    let status = s.ended();
    assert!(status.success(), "{status}:\n{}", s.log());
    assert!(!s.owner_held(), "owner.lock is still held");
}
