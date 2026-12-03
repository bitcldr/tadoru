//! The lock of the state root, `owner.lock`, as the binary takes it. A state root that holds the
//! lock of an older build, `owner.sqlite`, free or held, is refused by the start, by a restore and
//! by every other command that takes the state root, and nothing in it changes. Only the start and
//! a restore make `owner.lock`: every other command refuses a state root with none, and makes none.

#![allow(clippy::expect_used)]

mod common;

use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const BINARY: &str = env!("CARGO_BIN_EXE_tadoru");

/// How a run of the binary ended.
#[derive(Debug)]
enum Ended {
    /// It stopped by itself, with its success and what it wrote to standard error.
    Stopped(bool, String),
    /// It ran for a minute, as a server that serves does, and the test stopped it.
    Ran,
}

/// Run the binary on the data directory `dir` with `args`, for a minute at most.
fn run(dir: &Path, args: &[&str]) -> Ended {
    let runtime = dir.join("run");
    std::fs::create_dir_all(&runtime).expect("the runtime root can be made");
    let mut process = Command::new(BINARY)
        .arg("--data-dir")
        .arg(dir)
        .arg("--runtime-dir")
        .arg(&runtime)
        .args(args)
        .env("TADORU_LOG", "warn")
        .env_remove("TADORU_LOG_FORMAT")
        .env_remove("RUST_LOG")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("the binary starts");
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        if let Some(status) = process.try_wait().expect("the status of the binary") {
            let mut stderr = String::new();
            std::io::Read::read_to_string(
                &mut process.stderr.take().expect("standard error is piped"),
                &mut stderr,
            )
            .expect("standard error reads");
            return Ended::Stopped(status.success(), stderr);
        }
        if Instant::now() > deadline {
            let _ = process.kill();
            let _ = process.wait();
            return Ended::Ran;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// The paths under `root`, each with its length, sorted.
fn listing(root: &Path) -> Vec<(PathBuf, u64)> {
    let mut out = Vec::new();
    let mut walk = vec![root.to_path_buf()];
    while let Some(directory) = walk.pop() {
        for entry in std::fs::read_dir(&directory).expect("the directory reads") {
            let path = entry.expect("an entry").path();
            let meta = std::fs::symlink_metadata(&path).expect("the entry reads");
            if meta.is_dir() {
                walk.push(path.clone());
            }
            out.push((path, meta.len()));
        }
    }
    out.sort();
    out
}

/// Each path under `dir`, `dir` itself included, with its mode and the bytes of a file, sorted: a
/// root that a command made or narrowed shows here. A directory that this user cannot read shows
/// its mode alone.
fn snapshot(dir: &Path) -> Vec<(PathBuf, u32, Option<Vec<u8>>)> {
    let mut out = Vec::new();
    let mut walk = vec![dir.to_path_buf()];
    while let Some(path) = walk.pop() {
        let meta = std::fs::symlink_metadata(&path).expect("the entry reads");
        let bytes = meta
            .is_file()
            .then(|| std::fs::read(&path).expect("the file reads"));
        if meta.is_dir()
            && let Ok(entries) = std::fs::read_dir(&path)
        {
            for entry in entries {
                walk.push(entry.expect("an entry").path());
            }
        }
        out.push((path, meta.permissions().mode(), bytes));
    }
    out.sort();
    out
}

/// A `node.toml` that listens on a leased port and serves no metrics.
fn node() -> String {
    format!(
        "listen = [\"127.0.0.1:{}\"]\nmetrics_listen = \"\"\n",
        common::port()
    )
}

/// The commands of this build that take the state root, beside the start: each with the words
/// that it says where no server took the state root yet.
const COMMANDS: [(&[&str], &str); 8] = [
    (
        &["backup", "--output", "OUT"],
        "no server took this state root yet",
    ),
    (
        &["config", "recover-pending"],
        "no server took this state root yet",
    ),
    (
        &["zone", "export", "home-arpa"],
        "no server took this state root yet",
    ),
    (
        &["zone", "checkpoint", "home-arpa"],
        "no server took this state root yet",
    ),
    (&["zone", "witness", "list"], "no server"),
    (&["rewrite"], "no server took this state root yet"),
    (
        &["secret", "clear", "tls_pkcs12_password"],
        "holds no owner.lock, so no server started here yet",
    ),
    (
        &["acme", "rotate-account-key"],
        "no server took this state root yet",
    ),
];

/// `args` with `OUT` as a path under `dir`, outside the state root.
fn with_output(dir: &Path, args: &[&str]) -> Vec<String> {
    let out = dir.join("out.tar.gz").display().to_string();
    args.iter()
        .map(|arg| match *arg {
            "OUT" => out.clone(),
            other => other.to_owned(),
        })
        .collect()
}

/// A data directory with a state root that holds `owner.sqlite` and no `owner.lock`, and a
/// `node.toml` that a start serves. Each root has mode 0755, which a make of the roots narrows.
fn older(dir: &Path) -> PathBuf {
    let state = dir.join("state");
    for root in ["state", "config", "run"] {
        std::fs::create_dir_all(dir.join(root)).expect("the root can be made");
        std::fs::set_permissions(dir.join(root), std::fs::Permissions::from_mode(0o755))
            .expect("the mode of the root");
    }
    std::fs::write(dir.join("config").join("node.toml"), node()).expect("node.toml");
    std::fs::write(state.join("owner.sqlite"), b"").expect("the lock of an older build");
    state
}

/// A state root with `owner.sqlite`, free or held by a write transaction of SQLite as an older
/// build holds it: the start, a restore and every other command refuse, say to stop the older
/// build and delete the file, and change nothing in the data directory: no file, no root and no
/// mode of a root. Break: a take that looks for `owner.lock` alone, a caller that words that
/// refusal as a missing lock file, or a make of the roots before the look.
#[test]
fn the_lock_of_an_older_build_refuses_every_command() {
    for held in [false, true] {
        let dir = tempfile::tempdir().expect("a temporary directory");
        let state = older(dir.path());
        let holder = held.then(|| {
            let connection =
                rusqlite::Connection::open(state.join("owner.sqlite")).expect("the older lock");
            connection
                .execute_batch("BEGIN EXCLUSIVE")
                .expect("the older build holds it");
            connection
        });
        let before = snapshot(dir.path());
        let archive = dir.path().join("missing.tar.gz").display().to_string();
        let mut runs: Vec<Vec<String>> =
            vec![Vec::new(), vec!["restore".into(), archive, "--yes".into()]];
        runs.extend(
            COMMANDS
                .iter()
                .map(|(args, _)| with_output(dir.path(), args)),
        );
        for args in runs {
            let args: Vec<&str> = args.iter().map(String::as_str).collect();
            match run(dir.path(), &args) {
                Ended::Stopped(false, stderr) => {
                    assert!(
                        stderr.contains(
                            "owner.sqlite: is the lock of the state root of an older build"
                        ) && stderr.contains("delete owner.sqlite with every process stopped"),
                        "held {held}, {args:?}: {stderr}"
                    );
                }
                other => panic!("held {held}, {args:?} was not refused: {other:?}"),
            }
            let after = snapshot(dir.path());
            let changed: Vec<_> = after
                .iter()
                .filter(|entry| !before.contains(entry))
                .chain(before.iter().filter(|entry| !after.contains(entry)))
                .map(|(path, mode, _)| format!("{} {mode:o}", path.display()))
                .collect();
            assert!(
                changed.is_empty(),
                "held {held}, {args:?} changed the data directory: {changed:?}"
            );
        }
        drop(holder);
    }
}

/// A command other than the start and a restore refuses a state root with no `owner.lock`, and
/// makes none, and nothing in the state root changes. A restore makes it, with mode 0644, also
/// where it refuses later. Break: a command that takes the state root with the make of the start.
#[test]
fn only_the_start_and_a_restore_make_the_lock_file() {
    let dir = tempfile::tempdir().expect("a temporary directory");
    let state = dir.path().join("state");
    std::fs::create_dir_all(&state).expect("the state root can be made");
    let before = listing(&state);
    for (args, words) in COMMANDS {
        let args = with_output(dir.path(), args);
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        match run(dir.path(), &args) {
            Ended::Stopped(false, stderr) => {
                assert!(stderr.contains(words), "{args:?}: {stderr}");
            }
            other => panic!("{args:?} was not refused: {other:?}"),
        }
        assert!(
            !state.join("owner.lock").exists(),
            "{args:?} made the lock file"
        );
        assert_eq!(listing(&state), before, "{args:?} changed the state root");
    }

    let archive = dir.path().join("missing.tar.gz").display().to_string();
    match run(dir.path(), &["restore", &archive, "--yes"]) {
        Ended::Stopped(false, _) => {}
        other => panic!("a restore of no archive: {other:?}"),
    }
    let mode = std::fs::symlink_metadata(state.join("owner.lock"))
        .expect("the restore made the lock file")
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o644);
}

/// A state root that this user cannot read, with mode 0300, that holds `owner.sqlite`: the start,
/// a restore and every other command refuse, and no root is made or narrowed. It runs as a user
/// other than root, whose reads ignore the mode. Break: a look by path that lets every failed open
/// through, so a make of the roots comes first.
#[test]
fn an_unreadable_state_root_changes_no_root() {
    if rustix::process::geteuid().is_root() {
        return;
    }
    let dir = tempfile::tempdir().expect("a temporary directory");
    let state = older(dir.path());
    std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o300))
        .expect("the mode of the state root");
    let before = snapshot(dir.path());
    let archive = dir.path().join("missing.tar.gz").display().to_string();
    let mut runs: Vec<Vec<String>> =
        vec![Vec::new(), vec!["restore".into(), archive, "--yes".into()]];
    runs.extend(
        COMMANDS
            .iter()
            .map(|(args, _)| with_output(dir.path(), args)),
    );
    let mut seen = Vec::new();
    for args in runs {
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        let ended = run(dir.path(), &args);
        let after = snapshot(dir.path());
        seen.push((format!("{args:?}"), ended, after == before));
    }
    std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700))
        .expect("the mode of the state root back");
    for (args, ended, same) in seen {
        assert!(
            matches!(ended, Ended::Stopped(false, _)),
            "{args}: {ended:?}"
        );
        assert!(same, "{args} changed a root");
    }
}
