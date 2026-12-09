//! `tadoru config check` and `config apply` of a `server.toml` with a forwarder of the named form,
//! with the server stopped.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::Path;
use std::process::Command;

const BINARY: &str = env!("CARGO_BIN_EXE_tadoru");

/// Run one `tadoru` command against the roots of `dir`: whether it passed, and what it said on
/// standard output and on standard error.
fn run(dir: &Path, arguments: &[&str]) -> (bool, String, String) {
    let output = Command::new(BINARY)
        .args(arguments)
        .arg("--data-dir")
        .arg(dir.join("data"))
        .arg("--runtime-dir")
        .arg(dir.join("run"))
        .output()
        .expect("the command runs");
    (
        output.status.success(),
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

/// The check with no server to ask says, in its words and in its JSON, that the routes of the
/// forwarders were not checked and that the write checks them, and the write then refuses the
/// named forwarder, which the routes of the defaults do not take. With `--alone` it says nothing
/// of them. Break: drop the note from the output of `validate`, or from its JSON.
#[test]
fn a_stopped_check_says_that_the_write_checks_the_routes() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join("run")).unwrap();
    let file = dir.path().join("server.toml");
    std::fs::write(&file, "forwarders = [\"tls://dns.example\"]\n").unwrap();
    let path = file.to_str().unwrap();
    let words = "the routes of the forwarders through the outbound proxy were not checked";

    let (passed, said, error) = run(dir.path(), &["config", "validate", path]);
    assert!(passed, "{said}{error}");
    assert!(said.contains(": valid."), "{said}");
    assert!(said.contains(words), "{said}");

    let (passed, said, error) = run(dir.path(), &["config", "validate", "--json", path]);
    assert!(passed, "{said}{error}");
    let document: serde_json::Value = serde_json::from_str(said.trim()).expect("one JSON document");
    assert_eq!(document["valid"], serde_json::json!(true), "{said}");
    let deferred = document["deferred"].as_str().expect("the field deferred");
    assert!(deferred.contains(words), "{deferred}");

    let (passed, said, error) = run(dir.path(), &["config", "validate", "--alone", path]);
    assert!(passed, "{said}{error}");
    assert!(!said.contains(words), "{said}");

    // The write with the server stopped takes the lock and the state file of a state root that a
    // start made.
    std::fs::create_dir_all(dir.path().join("data/state")).unwrap();
    drop(state::Owner::take(&dir.path().join("data/state")).unwrap());
    state::testing::state_file(&dir.path().join("data/state")).unwrap();
    let (passed, said, error) = run(dir.path(), &["config", "apply", path]);
    assert!(!passed, "{said}{error}");
    assert!(error.contains("names no addresses"), "{said}{error}");
}
