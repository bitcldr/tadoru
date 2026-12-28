//! A release binary ignores each hook of a test that a variable of the environment names, and
//! holds no real body of a hook. CI runs it as `cargo test --release -p tadoru --test
//! release_hooks`. That build has the feature `test-support` on through the dev-dependencies, so it
//! is the release build where a hook that lost its gate would show.

#![cfg(not(debug_assertions))]
#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::io::{BufRead as _, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

mod common;
#[path = "common/free_locks.rs"]
mod free_locks;
#[path = "common/signed_zone.rs"]
mod signed_zone;

const BINARY: &str = env!("CARGO_BIN_EXE_tadoru");

/// The outer limit of one command of the binary. Only a command that a live hook stopped meets it.
const LIMIT: Duration = Duration::from_secs(60);

/// A state root under `dir`, as a start leaves it: the lock of the root and the state file.
fn started(dir: &Path) -> PathBuf {
    let state = dir.join("state");
    std::fs::create_dir_all(&state).unwrap();
    std::fs::create_dir_all(dir.join("run")).unwrap();
    drop(state::Owner::take(&state).unwrap());
    drop(state::state_file::open_at_start(&state, &mut |_| {}).unwrap());
    free_locks::await_free_locks(&state);
    state
}

/// The binary on `dir` with `args` and the variables `env`, run to its end within [`LIMIT`]: past
/// it the command is killed and reaped, and the test fails with what the command wrote.
fn run(dir: &Path, args: &[&str], env: &[(&str, &str)]) -> Output {
    let mut command = Command::new(BINARY);
    command
        .arg("--data-dir")
        .arg(dir)
        .arg("--runtime-dir")
        .arg(dir.join("run"))
        .args(args)
        .env_remove("TADORU_LOG")
        .env_remove("RUST_LOG")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (name, value) in env {
        command.env(name, value);
    }
    let mut child = command.spawn().expect("the binary runs");
    let began = Instant::now();
    loop {
        if child.try_wait().expect("a status").is_some() {
            return child.wait_with_output().expect("the output");
        }
        if began.elapsed() >= LIMIT {
            let _ = child.kill();
            let output = child.wait_with_output().expect("the output");
            panic!(
                "{args:?} did not end within {LIMIT:?}: {}{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn said(output: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

/// `tadoru rewrite` with `TADORU_TEST_REWRITE_FAULT` naming the steps of a rewrite of the state
/// file runs whole: a release binary reads no fault of a test.
/// Break: the fallback `fails` of `state::rewrite` that reads the variable fails the rewrite.
#[test]
fn a_release_rewrite_ignores_the_fault_of_a_test() {
    let dir = tempfile::tempdir().unwrap();
    started(dir.path());
    for fault in ["SyncSource", "SyncOutput", "Rename", "SyncDirectory"] {
        let output = run(
            dir.path(),
            &["rewrite"],
            &[("TADORU_TEST_REWRITE_FAULT", fault)],
        );
        assert!(output.status.success(), "{fault}: {}", said(&output));
        assert!(
            said(&output).contains("rewrote state.sqlite: "),
            "{fault}: {}",
            said(&output)
        );
    }
}

/// `tadoru rewrite` with `TADORU_TEST_REWRITE_EUID` naming another user runs whole as the user of
/// the files: a release binary reads no user of a test.
/// Break: the fallback `euid` of `state::rewrite` that reads the variable refuses the rewrite.
#[test]
fn a_release_rewrite_ignores_the_user_of_a_test() {
    let dir = tempfile::tempdir().unwrap();
    started(dir.path());
    let other = rustix::process::geteuid()
        .as_raw()
        .wrapping_add(1)
        .to_string();
    let output = run(
        dir.path(),
        &["rewrite"],
        &[("TADORU_TEST_REWRITE_EUID", other.as_str())],
    );
    assert!(output.status.success(), "{}", said(&output));
    assert!(
        said(&output).contains("rewrote state.sqlite: "),
        "{}",
        said(&output)
    );
}

/// `tadoru config validate` with `TADORU_TEST_SIGNING` refuses a zone that turns signing on: a
/// release binary signs no zone, whatever a test asks. `signing_switch.rs` is the pair of this test
/// in a debug build, where the variable opens signing.
/// Break: the fallback `open` of the switch in `settings` that reads the variable takes the zone.
#[test]
fn a_release_binary_opens_no_signing() {
    let dir = tempfile::tempdir().unwrap();
    let zone = signed_zone::write(dir.path());
    let args = ["config", "validate", zone.to_str().unwrap()];
    let output = run(dir.path(), &args, &[("TADORU_TEST_SIGNING", "1")]);
    assert!(!output.status.success(), "{}", said(&output));
    assert!(
        said(&output).contains(signed_zone::REFUSED),
        "{}",
        said(&output)
    );
}

/// `tadoru accounts remove` with `TADORU_TEST_AUTH_STOP_BEFORE_CUT` naming a file removes the
/// account and cuts the log: a release binary never stops before a cut, and writes no such file.
/// Break: the fallback `stop_before_cut` of `state::auth` that reads the variable and waits makes
/// the command meet the limit.
#[test]
fn a_release_account_command_ignores_the_stop_before_a_cut() {
    let dir = tempfile::tempdir().unwrap();
    started(dir.path());
    let reached = dir.path().join("reached");
    let stop = reached.to_str().unwrap();
    for args in [
        ["accounts", "add", "admin", "--role", "admin"].as_slice(),
        ["accounts", "add", "viewer", "--role", "viewer"].as_slice(),
        ["accounts", "remove", "viewer"].as_slice(),
    ] {
        let output = run(
            dir.path(),
            args,
            &[("TADORU_TEST_AUTH_STOP_BEFORE_CUT", stop)],
        );
        assert!(output.status.success(), "{args:?}: {}", said(&output));
    }
    assert!(!reached.exists(), "a hook stopped before the cut");
    let listed = run(dir.path(), &["accounts", "list"], &[]);
    assert!(listed.status.success(), "{}", said(&listed));
    let list = said(&listed);
    assert!(list.contains("admin") && !list.contains("viewer"), "{list}");
}

/// A server with a text in `TADORU_TEST_WALK_ROUTES` that does not read starts and stops with
/// success: a release binary reads no route of a test. The same text ends the start of a debug
/// binary, in `whole_server`. No question goes to the server, so its walk asks nobody.
/// Break: a release build with the module `walk_routes` of `resolver`.
#[test]
fn a_release_server_ignores_the_routes_of_a_test() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join("config")).unwrap();
    std::fs::create_dir_all(dir.path().join("run")).unwrap();
    std::fs::write(
        dir.path().join("config/node.toml"),
        format!(
            "listen = [\"127.0.0.1:{}\"]\nmetrics_listen = \"\"\n",
            common::port()
        ),
    )
    .unwrap();
    let (output, input) = std::io::pipe().unwrap();
    let mut server = Command::new(BINARY)
        .arg("--data-dir")
        .arg(dir.path())
        .arg("--runtime-dir")
        .arg(dir.path().join("run"))
        .env("TADORU_TEST_WALK_ROUTES", "no route")
        .env("TADORU_LOG", "info")
        .env_remove("RUST_LOG")
        .stdin(Stdio::null())
        .stdout(input.try_clone().unwrap())
        .stderr(input)
        .spawn()
        .expect("the binary runs");
    let (seen, lines) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for line in BufReader::new(output).lines().map_while(Result::ok) {
            let _ = seen.send(line);
        }
    });
    let ready_by = Instant::now() + LIMIT;
    let mut log = Vec::new();
    let ready = loop {
        // Before each line, because a wait of zero still takes a line that is there.
        let left = ready_by.saturating_duration_since(Instant::now());
        if left.is_zero() {
            break false;
        }
        match lines.recv_timeout(left) {
            Ok(line) => log.push(line),
            Err(_) => break false,
        }
        if log[log.len() - 1].contains("the management API is listening") {
            break true;
        }
    };
    let pid = rustix::process::Pid::from_child(&server);
    if ready {
        rustix::process::kill_process(pid, rustix::process::Signal::TERM).unwrap();
        let stopped_by = Instant::now() + LIMIT;
        while server.try_wait().unwrap().is_none() && Instant::now() < stopped_by {
            std::thread::sleep(Duration::from_millis(20));
        }
    }
    let _ = server.kill();
    let status = server.wait().unwrap();
    assert!(ready && status.success(), "{status}: {}", log.join("\n"));
}

/// The texts that only a hook of a test holds: the variables that a hook reads, and the words of
/// a fault, a stop or a panic of a hook. A release binary holds none of them.
const HOOK_TEXTS: [&str; 62] = [
    // The switch that opens the signing of a zone.
    "TADORU_TEST_SIGNING",
    // The word that makes the waits of a rollover short.
    "TADORU_TEST_SIGNING_PACE",
    "TADORU_TEST_REWRITE_FAULT",
    // The routes of the walk.
    "TADORU_TEST_WALK_ROUTES",
    // The holds of a change of the PKCS #12 file and its password.
    "TADORU_TEST_HOLD_PAIR_STAGED",
    "TADORU_TEST_CRASH_PAIR_BEFORE_FLIP",
    "TADORU_TEST_HOLD_PAIR_SUBMITTED",
    "TADORU_TEST_HOLD_PROMOTE_RENAMED",
    "TADORU_TEST_REWRITE_EUID",
    "TADORU_TEST_AUTH_STOP_BEFORE_CUT",
    "a test failed the cut",
    "a test failed the checkpoint",
    "a test made it fail",
    "a test stopped the restore",
    "the test seam failed this",
    "a test stopped the make",
    "the test stops the publication here",
    "the test fails this sync",
    "the test fails this change of a mode",
    "a write that fails for a test",
    "a write that tears for a test",
    "a sync that fails for a test",
    "a write that fails, for a test",
    "a step that fails for a test",
    "a step failed in a test",
    "the process crashed in a test",
    " of the move aside failed in a test",
    " of the delete failed in a test",
    "lifting the guard of the ledger for a test",
    "setting the guard of the ledger again after a test",
    "the authorizer of a lost table",
    "a projection that fails, for a test",
    "the commands of the rows do not read, for a test",
    "the rename fails, for a test",
    "the deletion fails, for a test",
    "an entry that does not read, for a test",
    "(a failure of a test)",
    "a crash before the ",
    "a step that fails, for a test",
    "a failure after the record, for a test",
    "a test refuses this sync",
    "a test fails this read of the ledger",
    // The writers of the journal.
    "a test crashes the sweep",
    "the row fails, for a test",
    "the settle fails, for a test",
    "the journal refuses the frame, for a test",
    "the finish fails, for a test",
    "the place fails, for a test",
    "a read of the journals fails, for a test",
    "a settlement of the start fails, for a test",
    "a finish that fails, for a test",
    "a read of the record fails, for a test",
    "a cut that fails, for a test",
    "a crash of a test",
    "a panic of a test after ",
    "a fault of a test",
    "a test crashes the try after ",
    // The hooks of the serial witness of `config`.
    "the test stops the command at ",
    "the test makes the delete fail",
    "the test stops the start before the mark",
    "a test crashes the move",
    "a write of the tests",
];

/// Whether `bytes` holds `text`.
fn holds(bytes: &[u8], text: &str) -> bool {
    bytes
        .windows(text.len())
        .any(|window| window == text.as_bytes())
}

/// The release binary holds none of [`HOOK_TEXTS`], and it holds the words of a rewrite, so the
/// scan reads the binary.
/// Break: a fallback that holds the body of its hook, such as `fails` of `state::rewrite` with the
/// read of `TADORU_TEST_REWRITE_FAULT`, puts the text in the binary.
#[test]
fn a_release_binary_holds_no_text_of_a_hook() {
    let bytes = std::fs::read(BINARY).unwrap();
    assert!(holds(&bytes, "rewrote "), "the scan reads the binary");
    let found: Vec<&str> = HOOK_TEXTS
        .into_iter()
        .filter(|text| holds(&bytes, text))
        .collect();
    assert!(found.is_empty(), "the release binary holds {found:?}");
}
