//! The start of the binary runs one batch of the prune of the ledger before the timer of the
//! ticks starts (task L2b2c of `09-authoritative-zones/10-dynamic-updates-later.md`, review
//! L2B-002). A second start finds a directory where it writes the setup token, so it stops after
//! the prunes of the start and before the timer, and the finished row that waited has its stamp.

#![allow(clippy::expect_used, clippy::unwrap_used)]
#![cfg_attr(not(debug_assertions), allow(dead_code, unused_imports))]

mod common;

use std::io::BufRead as _;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::Receiver;
use std::time::Duration;

const BINARY: &str = env!("CARGO_BIN_EXE_tadoru");

/// A server on `dir` that listens on `port` alone, and the steps of its start as it logs them.
fn started(dir: &Path, port: u16) -> (Child, Receiver<String>) {
    let config = dir.join("config");
    let runtime = dir.join("run");
    std::fs::create_dir_all(&config).unwrap();
    std::fs::create_dir_all(&runtime).unwrap();
    std::fs::write(
        config.join("node.toml"),
        format!("listen = [\"127.0.0.1:{port}\"]\nmetrics_listen = \"\"\nlog_format = \"json\"\n"),
    )
    .unwrap();
    let mut process = Command::new(BINARY)
        .arg("--data-dir")
        .arg(dir)
        .arg("--runtime-dir")
        .arg(&runtime)
        .env("TADORU_LOG", "warn,tadoru::start=debug")
        .env_remove("TADORU_LOG_FORMAT")
        .env_remove("RUST_LOG")
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("the server starts");
    let stdout = process.stdout.take().unwrap();
    let (sent, received) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for line in std::io::BufReader::new(stdout).lines() {
            let Ok(line) = line else {
                return;
            };
            let Ok(value) = serde_json::from_str::<serde_json::Value>(&line) else {
                continue;
            };
            if let Some(step) = value["step"].as_str()
                && sent.send(step.to_owned()).is_err()
            {
                return;
            }
        }
    });
    (process, received)
}

/// The steps that `steps` gives within a minute, until `last` or the end of the log.
fn steps_until(steps: &Receiver<String>, last: &str) -> Vec<String> {
    let mut seen = Vec::new();
    while let Ok(step) = steps.recv_timeout(Duration::from_secs(60)) {
        let done = step == last;
        seen.push(step);
        if done {
            break;
        }
    }
    seen
}

#[cfg(debug_assertions)]
#[test]
fn the_start_stamps_the_ledger_before_the_timer_of_the_ticks() {
    let dir = tempfile::tempdir().unwrap();
    let port = common::port();
    // A first start adopts the configuration and makes the state root.
    let (mut first, steps) = started(dir.path(), port);
    let seen = steps_until(&steps, "timer");
    let _ = first.kill();
    let _ = first.wait();
    assert_eq!(seen.last().map(String::as_str), Some("timer"), "{seen:?}");

    let state = dir.path().join("state");
    let row = |sql: &str| {
        let control = state::ControlStore::open(&state).unwrap();
        let connection = control.lock_for_tests();
        connection.execute_batch(sql).unwrap();
    };
    row(
        "INSERT INTO commands (id, origin, summary, state, received_at, finished_at)
         VALUES ('dynamic-update:waits', 'dynamic-update', 'an update', 'failed', 1, 1)",
    );
    let kept_from = || -> Option<i64> {
        let control = state::ControlStore::open(&state).unwrap();
        let connection = control.lock_for_tests();
        connection
            .query_row(
                "SELECT kept_from FROM commands WHERE id = 'dynamic-update:waits'",
                [],
                |row| row.get(0),
            )
            .unwrap()
    };
    assert_eq!(kept_from(), None);

    // Nobody can log in yet, so the start writes the setup token after its prunes and before the
    // updates and the timer, and a directory in its place stops the start there.
    let token = state.join("setup-token");
    std::fs::remove_file(&token).unwrap();
    std::fs::create_dir(&token).unwrap();
    let (mut second, steps) = started(dir.path(), port);
    let seen = steps_until(&steps, "timer");
    let mut waited = Duration::ZERO;
    let status = loop {
        if let Some(status) = second.try_wait().unwrap() {
            break Some(status);
        }
        if waited > Duration::from_secs(60) {
            let _ = second.kill();
            let _ = second.wait();
            break None;
        }
        std::thread::sleep(Duration::from_millis(100));
        waited += Duration::from_millis(100);
    };
    assert!(
        status.is_some_and(|status| !status.success()),
        "the second start stops: {status:?}"
    );
    assert!(seen.iter().any(|step| step == "pruned"), "{seen:?}");
    assert!(!seen.iter().any(|step| step == "timer"), "{seen:?}");
    assert!(
        kept_from().is_some(),
        "the batch of the start stamped the row"
    );
}
