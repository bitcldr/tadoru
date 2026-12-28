//! The release tests of the fallbacks of the test hooks run in CI.
//!
//! A test of a crate builds the crate with `cfg(test)`, so it runs the real body of each hook and
//! never its fallback. The integration tests `release_paths` of each crate of the hooks, and
//! `release_hooks` of the binary, build the code with neither `cfg(test)` nor debug assertions,
//! so each fallback runs there. They run only where a command names them with `--release`. The
//! run of the three crates together has the feature `test-support` on in each: its flag turns it on
//! in `config`, and the dev-dependencies of `config` turn it on in `state` and `zone-store`. So each
//! crate also runs alone, with the feature off. `settings` runs alone twice, with the feature off and
//! on, because no dev-dependency of the joint run turns it on in a run of `settings` itself. This
//! test holds that the workflow of CI names each command, that each crate of the run together runs
//! alone too, and that each crate named has the test.

#![allow(clippy::expect_used)]

use std::path::Path;

/// The commands, as the step of `ci.yml` runs them: the release tests of the three crates together,
/// with the feature `test-support` on, then of each alone, with it off, then of the binary,
/// then of `settings` with the feature off and on. The tests of `config` run one after another, because
/// they share the one write queue of their process.
const COMMANDS: [&str; 7] = [
    "cargo test --release -p config -p state -p zone-store --features config/test-support \
     --test release_paths -- --test-threads=1",
    "cargo test --release -p config --test release_paths -- --test-threads=1",
    "cargo test --release -p state --test release_paths",
    "cargo test --release -p zone-store --test release_paths",
    "cargo test --release -p tadoru --test release_hooks",
    "cargo test --release -p settings --test release_paths",
    "cargo test --release -p settings --features test-support --test release_paths",
];

/// The crates that `command` names with `-p`.
fn crates_of(command: &str) -> Vec<&str> {
    let mut words = command.split_whitespace().peekable();
    let mut out = Vec::new();
    while let Some(word) = words.next() {
        if word == "-p"
            && let Some(name) = words.peek()
        {
            out.push(*name);
        }
    }
    out
}

/// Whether `workflow` runs `command` as a line of its own.
fn runs(workflow: &str, command: &str) -> bool {
    workflow.lines().any(|line| {
        let line = line.trim();
        let line = line.strip_prefix('-').map_or(line, str::trim_start);
        line.trim_start_matches("run:").trim() == command
    })
}

#[test]
fn ci_runs_the_release_tests_of_the_fallbacks() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let workflow = std::fs::read_to_string(root.join(".github/workflows/ci.yml")).expect("ci.yml");
    for command in COMMANDS {
        assert!(
            runs(&workflow, command),
            "ci.yml no longer runs `{command}`"
        );
    }
    for command in COMMANDS
        .iter()
        .filter(|command| command.contains("--test release_paths"))
    {
        for name in crates_of(command) {
            let test = root
                .join("crates")
                .join(name)
                .join("tests/release_paths.rs");
            assert!(test.is_file(), "{command} names no test {}", test.display());
        }
    }
    // The run together turns the feature `test-support` of `config` on, which no dev-dependency
    // turns on, so the fallbacks of `config` run with it on too.
    assert!(
        COMMANDS[0]
            .split_whitespace()
            .collect::<Vec<_>>()
            .windows(2)
            .any(|pair| pair == ["--features", "config/test-support"]),
        "the run together leaves the feature test-support of config off"
    );
    // Each crate of the run together runs alone too, with the feature `test-support` off.
    for name in crates_of(COMMANDS[0]) {
        let alone = format!("cargo test --release -p {name} --test release_paths");
        assert!(
            COMMANDS
                .iter()
                .any(|command| command.trim_end_matches(" -- --test-threads=1") == alone),
            "{name} has no release run of its own, so its fallbacks never run with the feature \
             test-support off"
        );
    }
    assert!(
        root.join("tadoru/tests/release_hooks.rs").is_file(),
        "{} names no test",
        COMMANDS[4]
    );
}

/// Break: a step that runs a command with another flag, or as part of another line, does not run
/// it.
#[test]
fn a_command_on_another_line_or_with_another_flag_is_not_run() {
    let command = COMMANDS[4];
    assert!(runs(&format!("      - run: {command}\n"), command));
    assert!(runs(
        &format!("        run: |\n          {command}\n"),
        command
    ));
    assert!(!runs(
        &format!("        run: {command} --exact x\n"),
        command
    ));
    assert!(!runs(
        "        run: cargo test -p tadoru --test release_hooks\n",
        command
    ));
    assert!(!runs(&format!("        # {command}\n"), command));
    // The run together with no flag leaves the feature of `config` off, so it runs no command of
    // the list.
    let together = COMMANDS[0];
    let bare = together.replace(" --features config/test-support", "");
    assert!(!runs(&format!("        run: {bare}\n"), together));
}
