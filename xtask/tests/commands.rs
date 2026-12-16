//! The commands of a developer, `cargo xtask build-all` and the rest, run by the helper binary
//! with a fake `mise` and a fake `cargo` first on `PATH`. Each fake logs the directory it runs
//! in, its call and the variables that matter, so each test reads the steps of a command in the
//! order they ran. No real build runs.

#![allow(clippy::expect_used, clippy::unwrap_used)]

#[path = "../src/runnable.rs"]
mod runnable;

use std::process::Command;

use std::path::Path;

use tempfile::TempDir;

const HELPER: &str = env!("CARGO_BIN_EXE_xtask");

/// The call that a fake logs: the directory in full, the program, its arguments, and a variable of the run when it is set.
const FAKE: &str = "#!/bin/sh\n\
    echo \"$PWD PROGRAM $*${RUSTFLAGS:+ RUSTFLAGS=[$RUSTFLAGS]}${MISE_LOCKFILE:+ MISE_LOCKFILE=[$MISE_LOCKFILE]}${MISE_LOCKED:+ MISE_LOCKED=[$MISE_LOCKED]}\" >> @ROOT@/log\n\
    [ \"$1\" = test ] && [ -e @ROOT@/kill ] && kill -9 $$\n\
    [ \"$1\" = test ] && [ -e @ROOT@/fail ] && exit 3\n\
    exit 0\n";

struct Setup {
    dir: TempDir,
}

fn setup() -> Setup {
    let dir = tempfile::tempdir().expect("temporary directory");
    let root = std::fs::canonicalize(dir.path()).unwrap();
    std::fs::create_dir(root.join("bin")).unwrap();
    for name in ["mise", "cargo"] {
        let script = FAKE
            .replace("PROGRAM", name)
            .replace("@ROOT@", root.to_str().unwrap());
        runnable::write_script(&root.join("bin").join(name), &script);
    }
    Setup { dir }
}

/// Runs the helper with `args` in the temporary directory, and gives its exit code, its text
/// and the log of the fakes.
fn run(setup: &Setup, args: &[&str]) -> (Option<i32>, String, String) {
    let root = std::fs::canonicalize(setup.dir.path()).unwrap();
    let done = Command::new(HELPER)
        .args(args)
        .current_dir(&root)
        .env_clear()
        .env(
            "PATH",
            format!("{}:/usr/bin:/bin", root.join("bin").display()),
        )
        .output()
        .expect("the helper starts");
    let text = String::from_utf8_lossy(&[done.stdout, done.stderr].concat()).into_owned();
    let log = std::fs::read_to_string(root.join("log")).unwrap_or_default();
    (done.status.code(), text, log)
}

/// The top of the repository, where each step runs.
fn top() -> String {
    let top = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    std::fs::canonicalize(top).unwrap().display().to_string()
}

/// A line of the expected log, whose directory is `.` for the top of the repository or
/// `console`, with that directory in full.
fn full(line: &str) -> String {
    let (dir, call) = line.split_once(' ').unwrap();
    match dir {
        "." => format!("{} {call}", top()),
        _ => format!("{}/{dir} {call}", top()),
    }
}

/// Runs `command` and checks the log of the fakes against `expected`, line by line.
fn steps(setup: &Setup, command: &str, expected: &[&str]) {
    let (passed, text, log) = run(setup, &[command]);
    assert_eq!(passed, Some(0), "{text}");
    let expected: Vec<String> = expected.iter().map(|line| full(line)).collect();
    assert_eq!(log.lines().collect::<Vec<_>>(), expected, "{command}");
}

const INSTALL: &str = "console mise exec -- pnpm install --frozen-lockfile";
const BUILD: &str = "console mise exec -- pnpm build";
const CARGO_CONSOLE: &str = ". cargo build --release -p tadoru --features console";
const TEST: &str = ". cargo test";
const CLIPPY: &str = ". cargo clippy --all-targets RUSTFLAGS=[-D warnings]";
const FORMAT: &str = ". cargo fmt --all -- --check";
const CONSOLE_CHECKS: [&str; 6] = [
    INSTALL,
    "console mise exec -- pnpm type-check",
    "console mise exec -- pnpm lint",
    "console mise exec -- pnpm format:check",
    "console mise exec -- pnpm test:run",
    BUILD,
];

#[test]
fn build_console_installs_the_packages_then_builds() {
    steps(&setup(), "build-console", &[INSTALL, BUILD]);
}

#[test]
fn build_server_builds_the_release_with_no_console() {
    steps(&setup(), "build-server", &[". cargo build --release"]);
}

#[test]
fn build_all_builds_the_console_then_the_server_that_embeds_it() {
    steps(&setup(), "build-all", &[INSTALL, BUILD, CARGO_CONSOLE]);
}

#[test]
fn check_console_runs_the_five_checks_and_the_build_in_order() {
    steps(&setup(), "check-console", &CONSOLE_CHECKS);
}

#[test]
fn check_server_runs_tests_clippy_with_warnings_as_errors_and_the_format() {
    steps(&setup(), "check-server", &[TEST, CLIPPY, FORMAT]);
}

#[test]
fn check_all_runs_the_server_checks_then_the_console_checks() {
    let mut all = vec![TEST, CLIPPY, FORMAT];
    all.extend(CONSOLE_CHECKS);
    steps(&setup(), "check-all", &all);
}

#[test]
fn release_build_installs_the_locked_tools_then_runs_the_release_build_through_mise() {
    let setup = setup();
    let (passed, text, log) = run(&setup, &["release-build", "plan.json", "payload"]);
    assert_eq!(passed, Some(0), "{text}");
    let root = std::fs::canonicalize(setup.dir.path()).unwrap();
    let root = root.display();
    assert_eq!(
        log,
        format!(
            "{top} mise install zig aqua:rust-cross/cargo-zigbuild MISE_LOCKFILE=[true] MISE_LOCKED=[true]\n\
             {top} mise exec -- cargo xtask release build --plan {root}/plan.json --out {root}/payload\n",
            top = top()
        )
    );
}

#[test]
fn a_step_that_fails_ends_the_run() {
    let setup = setup();
    std::fs::write(setup.dir.path().join("fail"), "").unwrap();
    let (passed, text, log) = run(&setup, &["check-all"]);
    assert_eq!(passed, Some(3), "the code of the failed step");
    assert!(text.contains("cargo test"), "{text}");
    assert_eq!(log, format!("{}\n", full(TEST)));
}

#[test]
fn a_step_that_a_signal_ends_gives_exit_code_1() {
    let setup = setup();
    std::fs::write(setup.dir.path().join("kill"), "").unwrap();
    let (passed, text, log) = run(&setup, &["check-all"]);
    assert_eq!(passed, Some(1), "{text}");
    assert_eq!(log, format!("{}\n", full(TEST)));
}

#[test]
fn a_dry_run_prints_the_steps_and_runs_none() {
    let setup = setup();
    let (passed, text, log) = run(&setup, &["check-server", "--dry-run"]);
    assert_eq!(passed, Some(0), "{text}");
    assert_eq!(
        text,
        "cargo test\nRUSTFLAGS=\"-D warnings\" cargo clippy --all-targets\n\
         cargo fmt --all -- --check\n"
    );
    assert_eq!(log, "");
    let (passed, text, log) = run(&setup, &["build-all", "--dry-run"]);
    assert_eq!(passed, Some(0), "{text}");
    assert_eq!(
        text,
        "cd console && mise exec -- pnpm install --frozen-lockfile\n\
         cd console && mise exec -- pnpm build\n\
         cargo build --release -p tadoru --features console\n"
    );
    assert_eq!(log, "");
}
