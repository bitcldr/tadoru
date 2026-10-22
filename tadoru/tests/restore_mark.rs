//! A start of the binary over the mark of a restore that did not finish refuses, before it takes
//! the state root or opens a database. The stored answers of an archive's ledger answer through
//! the store until the restore moves the era (ADR-095 Decision 10), so a start in between must not
//! serve them. Review found the unit tests reading the mark and never starting the binary
//! (E4C-005).

#![allow(clippy::expect_used)]

use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const BINARY: &str = env!("CARGO_BIN_EXE_tadoru");

#[test]
fn a_start_over_the_mark_of_a_restore_refuses() {
    let dir = tempfile::tempdir().expect("a temporary directory");
    let runtime = dir.path().join("run");
    let state_root = dir.path().join("state");
    std::fs::create_dir_all(&runtime).expect("the runtime root can be made");
    std::fs::create_dir_all(&state_root).expect("the state root can be made");
    // A ledger with rows, as the files of an archive leave it, and the mark beside it.
    drop(state::ControlStore::open(&state_root).expect("the ledger opens"));
    let ledger = state_root.join(state::control::FILE);
    let before = std::fs::read(&ledger).expect("the ledger reads");
    std::fs::write(state::backup::unfinished_path(&state_root), b"a restore\n")
        .expect("the mark can be written");

    let mut process = Command::new(BINARY)
        .arg("--data-dir")
        .arg(dir.path())
        .arg("--runtime-dir")
        .arg(&runtime)
        .env_remove("TADORU_LOG")
        .env_remove("TADORU_LOG_FORMAT")
        .env_remove("RUST_LOG")
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("the binary runs");
    // A bound, so a start that serves fails this test rather than holding the run.
    let deadline = Instant::now() + Duration::from_secs(30);
    let status = loop {
        if let Some(status) = process.try_wait().expect("the process can be waited on") {
            break Some(status);
        }
        if Instant::now() > deadline {
            let _ = process.kill();
            let _ = process.wait();
            break None;
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    let mut stderr = String::new();
    if let Some(mut pipe) = process.stderr.take() {
        let _ = std::io::Read::read_to_string(&mut pipe, &mut stderr);
    }
    let status = status.expect("the start ends by itself");
    assert!(!status.success(), "{stderr}");
    assert!(
        stderr.contains("a restore of this state root started and did not finish"),
        "{stderr}"
    );
    // Nothing past the check of the mark ran: the ledger is as it was, and no database of the
    // start, or the lock of the state root, was made.
    assert_eq!(std::fs::read(&ledger).expect("the ledger reads"), before);
    for name in [
        "owner.sqlite",
        "prune.lock",
        "auth.sqlite",
        "telemetry.sqlite",
    ] {
        assert!(!state_root.join(name).exists(), "{name}");
    }
    assert!(state::backup::unfinished(&state_root));
}
