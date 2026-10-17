//! The first line of a start follows `log_format` in `node.toml`, with no variable set
//! (ADR-085). The unit tests hold `logging::on_disk` and `logging::build_from` apart. This test
//! holds the wiring in `start` that joins them, which is where the first version wrote its first
//! lines as text until the first revision.

#![allow(clippy::expect_used)]

mod common;

use std::io::BufRead as _;
use std::process::{Command, Stdio};

const BINARY: &str = env!("CARGO_BIN_EXE_tadoru");

#[test]
fn the_first_line_of_a_start_is_in_the_form_of_the_file() {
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
        .env_remove("TADORU_LOG")
        .env_remove("TADORU_LOG_FORMAT")
        .env_remove("RUST_LOG")
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("the server starts");
    let stdout = process.stdout.take().expect("standard output is piped");
    // On a thread with a bound, so that a server that stops before its first line, or writes
    // none, fails this test rather than holding the run.
    let (sent, received) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = sent.send(std::io::BufReader::new(stdout).lines().next());
    });
    let first = received
        .recv_timeout(std::time::Duration::from_secs(30))
        .ok()
        .flatten()
        .and_then(Result::ok);
    let _ = process.kill();
    let _ = process.wait();

    let first = first.expect("the server writes a first line");
    let line: serde_json::Value = serde_json::from_str(&first)
        .unwrap_or_else(|error| panic!("the first line is not JSON ({error}): {first}"));
    assert_eq!(line["message"], "storage roots", "{first}");
}
