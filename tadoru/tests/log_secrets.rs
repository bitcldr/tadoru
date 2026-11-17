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

/// The production code of the workspace before its first test module, from `dir` down.
fn production_sources(dir: &std::path::Path, found: &mut Vec<(std::path::PathBuf, String)>) {
    for entry in std::fs::read_dir(dir).expect("a directory of sources") {
        let path = entry.expect("an entry").path();
        let name = path.file_name().unwrap_or_default().to_string_lossy();
        if path.is_dir() {
            if !matches!(&*name, "tests" | "fuzz" | "benches" | "target") {
                production_sources(&path, found);
            }
            continue;
        }
        if !name.ends_with(".rs") || name == "tests.rs" || name.ends_with("_tests.rs") {
            continue;
        }
        let text = std::fs::read_to_string(&path).expect("a source file");
        let production = text
            .find("#[cfg(test)]\nmod tests")
            .or_else(|| text.find("#[cfg(test)]\npub(crate) mod tests"))
            .or_else(|| text.find("#[cfg(test)]\n#[allow"))
            .map_or(text.as_str(), |at| &text[..at]);
        found.push((path, production.to_owned()));
    }
}

/// The payload of a panic is read in one place of the production code alone, the panic hook,
/// which writes it to standard error (task 8s, kind K5, review LS3-A-005). Clippy refuses
/// `JoinError::into_panic` and `try_into_panic`. This holds the reads of a payload by type that
/// clippy cannot see: a `downcast` to `&str` or `String`, and `payload_as_str`. One exception
/// (decision 691): the guard of `resolver` `http3_cut.rs` compares a prefix of the `&'static str`
/// payload of an assert of `h3` 0.0.8, writes and keeps nothing of it, and resumes every other
/// panic, so no text of a payload reaches a log or an answer from there. Break: a read of a payload
/// anywhere else.
#[test]
fn a_panic_payload_is_read_by_the_panic_hook_alone() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let mut sources = Vec::new();
    production_sources(&root.join("tadoru/src"), &mut sources);
    for entry in std::fs::read_dir(root.join("crates")).expect("the crates") {
        let src = entry.expect("a crate").path().join("src");
        if src.is_dir() {
            production_sources(&src, &mut sources);
        }
    }
    assert!(
        sources.len() > 100,
        "the walk found {} files",
        sources.len()
    );
    let readers = [
        "downcast_ref::<&str>",
        "downcast_ref::<&'static str>",
        "downcast_ref::<String>",
        "downcast::<String>",
        "downcast::<&str>",
        "payload_as_str",
    ];
    let mut readings: Vec<String> = Vec::new();
    for (path, text) in &sources {
        for reader in readers {
            if text.contains(reader) {
                readings.push(format!(
                    "{}: {reader}",
                    path.strip_prefix(&root).unwrap_or(path).display()
                ));
            }
        }
    }
    assert_eq!(
        readings,
        [
            "tadoru/src/logging/errors.rs: payload_as_str",
            "crates/resolver/src/http3_cut.rs: downcast_ref::<&'static str>",
        ],
        "a payload of a panic is read outside the panic hook"
    );
}
