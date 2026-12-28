//! The switch of the tests of signing in the binary of a debug build: `TADORU_TEST_SIGNING` opens
//! `[signing]`, and without it the binary refuses the table as every build of a release does.
//! `release_hooks.rs` holds the same start of a release binary, which ignores the variable.

#![cfg(debug_assertions)]
#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::process::{Command, Stdio};

#[path = "common/signed_zone.rs"]
mod signed_zone;

/// Break: the switch opens signing with no look at the value of the variable.
#[test]
fn only_the_variable_opens_signing_in_a_debug_binary() {
    let dir = tempfile::tempdir().unwrap();
    let zone = signed_zone::write(dir.path());
    for (value, opens) in [(None, false), (Some("0"), false), (Some("1"), true)] {
        let mut command = Command::new(env!("CARGO_BIN_EXE_tadoru"));
        command
            .arg("--data-dir")
            .arg(dir.path())
            .args(["config", "validate"])
            .arg(&zone)
            .env_remove("TADORU_TEST_SIGNING")
            .envs(value.map(|value| ("TADORU_TEST_SIGNING", value)))
            .stdin(Stdio::null());
        let output = command.output().expect("the binary runs");
        let said = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.success(), opens, "{value:?}: {said}");
        assert_eq!(
            said.contains(signed_zone::REFUSED),
            !opens,
            "{value:?}: {said}"
        );
    }
}

/// A build that cannot sign says so for both commands of a key before it reads `bootstrap.toml`, so a damaged
/// one gives no other reason. Where signing is open, the file is read.
/// Break: the roots come before the gate.
#[test]
fn a_closed_binary_refuses_a_key_before_it_reads_a_file() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join("config")).unwrap();
    std::fs::write(dir.path().join("config/bootstrap.toml"), "marker = [\n").unwrap();
    for args in [
        &["on", "a-test", "--new-key"][..],
        &["import", "a-test", "--key-file", "no-file.pem"][..],
    ] {
        for (value, is_open) in [(None, false), (Some("1"), true)] {
            let output = Command::new(env!("CARGO_BIN_EXE_tadoru"))
                .arg("--data-dir")
                .arg(dir.path())
                .args(["zone", "signing"])
                .args(args)
                .env_remove("TADORU_TEST_SIGNING")
                .envs(value.map(|value| ("TADORU_TEST_SIGNING", value)))
                .stdin(Stdio::null())
                .output()
                .expect("the binary runs");
            let said = String::from_utf8_lossy(&output.stderr);
            assert!(!output.status.success(), "{args:?}: {said}");
            assert_eq!(
                said.contains("cannot sign zones yet"),
                !is_open,
                "{args:?}: {said}"
            );
            assert_eq!(said.contains("bootstrap.toml"), is_open, "{args:?}: {said}");
        }
    }
}
