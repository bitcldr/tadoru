//! A log line holds no value of the environment (task 8s of `11-console-parity/04-logs-and-stats.md`,
//! review LR-8S3-005). The built server starts with a `TADORU_LOG_FORMAT` and a `TADORU_LOG` that do
//! not read, each with a sentinel, in both forms of the log, and its warnings name the variable and
//! its rule alone.

#![allow(clippy::expect_used)]

mod common;

use std::io::BufRead as _;
use std::process::{Command, Stdio};

const BINARY: &str = env!("CARGO_BIN_EXE_tadoru");

/// The first lines of a start with `variable` set to `value` and `log_format` of `node.toml`, up to
/// the line that holds `until`, read within 30 seconds.
fn lines_of_a_start(format: &str, variable: &str, value: &str, until: &str) -> Vec<String> {
    let dir = tempfile::tempdir().expect("a temporary directory");
    let config = dir.path().join("config");
    let runtime = dir.path().join("run");
    std::fs::create_dir_all(&config).expect("the config root can be made");
    std::fs::create_dir_all(&runtime).expect("the runtime root can be made");
    std::fs::write(
        config.join("node.toml"),
        format!(
            "listen = [\"127.0.0.1:{}\"]\nmetrics_listen = \"\"\nlog_format = \"{format}\"\n",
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
        .env(variable, value)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("the server starts");
    let stdout = process.stdout.take().expect("standard output is piped");
    let until = until.to_owned();
    // On a thread with a bound, so that a server that never writes the line fails this test
    // rather than holding the run.
    let (sent, received) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut read = Vec::new();
        for line in std::io::BufReader::new(stdout)
            .lines()
            .map_while(Result::ok)
        {
            let found = line.contains(&until);
            read.push(line);
            if found || read.len() > 200 {
                break;
            }
        }
        let _ = sent.send(read);
    });
    let read = received
        .recv_timeout(std::time::Duration::from_secs(30))
        .unwrap_or_default();
    let _ = process.kill();
    let _ = process.wait();
    read
}

/// A `TADORU_LOG_FORMAT` and a `TADORU_LOG` that do not read are warned about by name, in the text
/// form and in the JSON form, and the warning quotes no value. The warning is there, so the capture
/// reads the start. Break: the value quoted in the warning, as it was.
#[test]
fn a_warning_of_the_environment_quotes_no_value() {
    for format in ["text", "json"] {
        for (variable, value, warned) in [
            (
                "TADORU_LOG_FORMAT",
                "hunter2-format",
                "TADORU_LOG_FORMAT is not a format",
            ),
            (
                "TADORU_LOG",
                "hunter2=loud",
                "TADORU_LOG does not read as a level or a list of directives",
            ),
        ] {
            let lines = lines_of_a_start(format, variable, value, warned);
            assert!(
                lines.iter().any(|line| line.contains(warned)),
                "{format} {variable}: {lines:?}"
            );
            assert!(
                lines.iter().all(|line| !line.contains("hunter2")),
                "{format} {variable}: {lines:?}"
            );
            if format == "json" {
                let line = lines
                    .iter()
                    .find(|line| line.contains(warned))
                    .expect("the warning");
                let parsed: serde_json::Value =
                    serde_json::from_str(line).expect("a line of the JSON form");
                assert!(parsed["message"].is_string(), "{line}");
            }
        }
    }
}
