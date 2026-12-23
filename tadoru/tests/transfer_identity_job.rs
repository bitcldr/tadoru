//! The settle job of the client identity of transfers through the built binary: a start that fails
//! or unwinds after its first revision ends the job, so the process ends with `owner.lock` free, and an
//! identity that does not read warns once for each revision.

// A test panics where a program would answer, and that is the point of `expect` here: the message
// says which step of the setup failed.
#![allow(clippy::expect_used)]

mod common;
mod witness;

#[path = "common/xot_secondary.rs"]
mod xot_secondary;

#[cfg(debug_assertions)]
use std::os::unix::fs::PermissionsExt as _;
use std::time::Duration;
#[cfg(debug_assertions)]
use std::time::Instant;

use dns_proto::KeyPin;
use xot_secondary::{Secondary, secondary};

/// How long the first start of S may take to make the identity.
const LOAD: Duration = Duration::from_secs(45);

/// The warning of a zone that shows an identity that does not read.
const UNREADABLE: &str = "zone corp shows the client identity of transfers, which does not read";

/// S with the zone `corp`, which shows the client identity, over a port of loopback that nothing
/// listens on, after a first start that made the identity.
fn made() -> Secondary {
    let mut s = Secondary::new();
    s.zone("corp", &corp(""));
    s.start(&[]);
    s.eventually("the identity", LOAD, |s| s.store().join("current").exists());
    s.stop();
    s
}

/// The `zone.toml` of `corp`, with `more`.
fn corp(more: &str) -> String {
    secondary(
        "corp.example",
        &[format!("tls://127.0.0.1:{}", common::port())],
        &format!(
            "primary_pins = [\"{}\"]\nprimary_client_certificate = true\n{more}",
            KeyPin::new([3; 32])
        ),
    )
}

/// A start that fails, or unwinds, after its first revision with the settle job admitted: S ends
/// with an error well inside 15 seconds, and `owner.lock` is free. The store of the identity is of
/// mode 0755, so the job tries it again and again. The test waits for the mark of an admission
/// of the job and for the hold before the failure, then lets the failure go.
#[cfg(debug_assertions)]
fn ends_after(failure: &str) {
    let mut s = made();
    std::fs::set_permissions(s.store(), std::fs::Permissions::from_mode(0o755)).expect("0755");
    let (hold, mark) = (s.dir.path().join("hold"), s.dir.path().join("admitted"));
    let one = std::path::Path::new("1");
    s.spawn(&[
        (failure, one),
        ("TADORU_TEST_HOLD_BEFORE_FAIL", hold.as_path()),
        ("TADORU_TEST_MARK_IDENTITY_ADMITTED", mark.as_path()),
    ]);
    xot_secondary::appears(&hold, "the hold before the failure");
    xot_secondary::appears(&mark, "the admission of the settle job");
    let began = Instant::now();
    std::fs::remove_file(&hold).expect("the hold goes");
    let status = s.ended();
    let took = began.elapsed();
    let log = s.log();
    assert!(!status.success(), "{failure}: {status}:\n{log}");
    assert!(log.contains("as a test asked"), "{failure}: {log}");
    assert!(
        took < Duration::from_secs(15),
        "{failure}: {took:?}:\n{log}"
    );
    assert!(!s.owner_held(), "{failure}: owner.lock is still held");
}

/// A start that fails after its first revision ends the settle job. Break: no guard of the writes
/// in the start (the drop of the runtime waits for the job for ever).
#[cfg(debug_assertions)]
#[test]
fn a_start_that_fails_after_its_first_revision_ends_the_settle_job() {
    ends_after("TADORU_TEST_FAIL_AFTER_SERVE");
}

/// A start that unwinds inside the serve, after `opened` with its runtime went into it, ends the
/// settle job too. Break: the guard of the writes is a local of the start (the drop of the runtime
/// in the serve waits for the job for ever).
#[cfg(debug_assertions)]
#[test]
fn a_start_that_unwinds_in_its_serve_ends_the_settle_job() {
    ends_after("TADORU_TEST_UNWIND_IN_SERVE");
}

/// An identity that does not read, here a chain of two certificates, warns once for each
/// revision: a revision while S runs, over the store that the start opened, adds one line. Break:
/// the job warns again over the store that the revision found open (two lines).
#[test]
fn an_identity_that_does_not_read_warns_once_for_each_revision() {
    let mut s = made();
    let serial = std::fs::read_to_string(s.store().join("current")).expect("current");
    let chain = s.store().join(serial.trim()).join("chain.pem");
    let text = std::fs::read_to_string(&chain).expect("the chain");
    std::fs::write(&chain, format!("{text}{text}")).expect("a chain of two");
    s.start(&[]);
    s.eventually("the warning of the start", LOAD, |s| {
        s.log().contains(UNREADABLE)
    });
    std::thread::sleep(Duration::from_secs(2));
    let before = s.log().matches(UNREADABLE).count();
    let (status, body) = s.request("PATCH", "/api/zones/corp", "{\"min_refresh\": 600}");
    assert_eq!(status, 200, "{body}");
    let revision: serde_json::Value = serde_json::from_str(&body).expect("JSON");
    let took = format!(
        "the running configuration took effect revision={}",
        revision["revision"]
    );
    s.eventually("the revision", LOAD, |s| s.log().contains(&took));
    // The job that the publication started ends within a round, which reads no file here.
    std::thread::sleep(Duration::from_secs(2));
    let after = s.log().matches(UNREADABLE).count();
    assert_eq!(after, before + 1, "{}", s.log());
    s.stop();
}

/// An early stop that unwinds before its drain ends the settle job: the start applies an edit of
/// a zone that keeps the key, whose publication starts the job over a store of mode 0755. A
/// signal at the hold of the start stops it early, and a test hook unwinds the early stop before
/// its drain. S ends with an error well inside 15 seconds, and `owner.lock` is free. Break: the
/// early stop takes the runtime out of `opened` (the drop of the runtime waits for the job for
/// ever).
#[cfg(debug_assertions)]
#[test]
fn an_early_stop_that_unwinds_ends_the_settle_job() {
    let mut s = made();
    std::fs::set_permissions(s.store(), std::fs::Permissions::from_mode(0o755)).expect("0755");
    s.zone("corp", &corp("min_refresh = 600\n"));
    let (hold, mark) = (s.dir.path().join("hold"), s.dir.path().join("admitted"));
    let one = std::path::Path::new("1");
    s.spawn(&[
        ("TADORU_TEST_UNWIND_IN_EARLY_STOP", one),
        ("TADORU_TEST_HOLD_EARLY", hold.as_path()),
        ("TADORU_TEST_MARK_IDENTITY_ADMITTED", mark.as_path()),
    ]);
    xot_secondary::appears(&hold, "the hold of the start");
    xot_secondary::appears(&mark, "the admission of the settle job");
    s.signal();
    let began = Instant::now();
    std::fs::remove_file(&hold).expect("the hold goes");
    let status = s.ended();
    let took = began.elapsed();
    let log = s.log();
    assert!(!status.success(), "{status}:\n{log}");
    assert!(log.contains("as a test asked"), "{log}");
    assert!(took < Duration::from_secs(15), "{took:?}:\n{log}");
    assert!(!s.owner_held(), "owner.lock is still held");
}
