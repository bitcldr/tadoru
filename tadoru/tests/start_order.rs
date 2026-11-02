//! The order of the steps of a start that task 9b of `09-authoritative-zones/07-zone-types.md`,
//! task L2c of `10-dynamic-updates-later.md` and task 12b of `12-zone-replication/01-serial-witness.md`
//! place: the recovery settles what the last run left, the pass over the config root follows, the
//! replay publishes the revision, the moves of the serial witness run, then the prunes run one batch of each arm, the ledger
//! among them, then the updates are answered, then the timer of the checkpoints starts. The start
//! names each step in a line at debug of target `tadoru::start`, and this test reads their order
//! from a real start of the binary (review F9-008).

#![allow(clippy::expect_used)]

mod common;

use std::io::BufRead as _;
use std::process::{Command, Stdio};

const BINARY: &str = env!("CARGO_BIN_EXE_tadoru");

/// The steps, in the order the start must reach them.
const STEPS: [&str; 8] = [
    "witness",
    "recovered",
    "reconciled",
    "published",
    "moved",
    "pruned",
    "updates",
    "timer",
];

#[test]
fn the_start_prunes_after_the_publish_and_before_the_updates_and_the_timer() {
    let dir = tempfile::tempdir().expect("a temporary directory");
    let config = dir.path().join("config");
    let runtime = dir.path().join("run");
    std::fs::create_dir_all(&config).expect("the config root can be made");
    std::fs::create_dir_all(&runtime).expect("the runtime root can be made");
    std::fs::write(
        config.join("node.toml"),
        format!(
            "listen = [\"127.0.0.1:{}\"]\nmetrics_listen = \"\"\nlog_format = \"json\"\n",
            common::port()
        ),
    )
    .expect("node.toml can be written");

    let mut process = Command::new(BINARY)
        .arg("--data-dir")
        .arg(dir.path())
        .arg("--runtime-dir")
        .arg(&runtime)
        .env("TADORU_LOG", "warn,tadoru::start=debug")
        .env_remove("TADORU_LOG_FORMAT")
        .env_remove("RUST_LOG")
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("the server starts");
    let stdout = process.stdout.take().expect("standard output is piped");
    // On a thread with a bound, so that a server that stops before its last step fails this test
    // rather than holding the run.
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
    let mut seen = Vec::new();
    while seen.len() < STEPS.len() {
        match received.recv_timeout(std::time::Duration::from_secs(60)) {
            Ok(step) => seen.push(step),
            Err(_) => break,
        }
    }
    let _ = process.kill();
    let _ = process.wait();
    assert_eq!(
        seen, STEPS,
        "the steps of the start, in the order of the log"
    );
}
