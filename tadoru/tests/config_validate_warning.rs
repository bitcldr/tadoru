//! `tadoru config validate` of a `node.toml` that holds a room under the least that a change takes:
//! the file is valid, and the command prints the warning that the start logs, in its text and in
//! the field `warning` of `--json`.
#![allow(clippy::expect_used)]

use std::path::Path;
use std::process::Command;

const BINARY: &str = env!("CARGO_BIN_EXE_tadoru");

/// The standard output and the success of `tadoru config validate --alone` of `file`, with the
/// roots under `dir`.
fn validate(dir: &Path, file: &Path, json: bool) -> (bool, String) {
    let mut command = Command::new(BINARY);
    command
        .args(["config", "validate"])
        .arg(file)
        .arg("--alone");
    if json {
        command.arg("--json");
    }
    let output = command
        .arg("--data-dir")
        .arg(dir.join("data"))
        .arg("--runtime-dir")
        .arg(dir.join("run"))
        .output()
        .expect("the command runs");
    (
        output.status.success(),
        String::from_utf8_lossy(&output.stdout).into_owned(),
    )
}

/// A room of 64 MiB is valid, and both forms of the answer carry the warning beside "valid". A
/// room of 128 MiB carries none. Break: leave the warning out of the call that reports a file read
/// alone.
#[test]
fn validate_prints_the_warning_of_a_small_room() {
    let dir = tempfile::tempdir().expect("a temporary directory");
    let file = dir.path().join("node.toml");
    std::fs::write(&file, "telemetry_memory_mib = 64\n").expect("node.toml can be written");
    let name = file.display().to_string();

    let (ok, text) = validate(dir.path(), &file, false);
    assert!(ok, "{text}");
    assert!(
        text.contains(&format!("{name}: valid. Read alone")),
        "{text}"
    );
    assert!(
        text.contains(&format!(
            "{name}: telemetry_memory_mib is 64 MiB, under the least of 128 MiB that a change takes"
        )),
        "{text}"
    );

    let (ok, json) = validate(dir.path(), &file, true);
    assert!(ok, "{json}");
    let answer: serde_json::Value = serde_json::from_str(json.trim()).expect("one JSON document");
    assert_eq!(answer["valid"], true, "{answer}");
    assert!(
        answer["warning"]
            .as_str()
            .is_some_and(|warning| warning.starts_with("telemetry_memory_mib is 64 MiB")),
        "{answer}"
    );

    std::fs::write(&file, "telemetry_memory_mib = 128\n").expect("node.toml can be written");
    let (ok, text) = validate(dir.path(), &file, false);
    assert!(ok, "{text}");
    assert!(!text.contains("under the least"), "{text}");
    let (ok, json) = validate(dir.path(), &file, true);
    assert!(ok, "{json}");
    let answer: serde_json::Value = serde_json::from_str(json.trim()).expect("one JSON document");
    assert!(answer.get("warning").is_none(), "{answer}");
}
