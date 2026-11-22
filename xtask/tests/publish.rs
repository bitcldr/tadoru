//! `cargo xtask release publish` as the publish job runs it: the stop on purpose is decided before
//! anything else. A refusal of it copies no payload and starts no `gh` or `skopeo`: the fakes on
//! `PATH` write a mark where they run.

#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::path::Path;
use std::process::Command;

const HELPER: &str = env!("CARGO_BIN_EXE_xtask");

/// A fake program that marks that it ran.
fn fake(dir: &Path, name: &str) {
    let path = dir.join(name);
    let script = format!("#!/bin/sh\ntouch '{}/ran-{name}'\nexit 9\n", dir.display());
    std::fs::write(&path, script).unwrap();
    let mode = std::os::unix::fs::PermissionsExt::from_mode(0o755);
    std::fs::set_permissions(&path, mode).unwrap();
}

/// Runs `release publish` with `stage`, the flag of the stop on purpose, `event` and `attempt`,
/// against a payload directory that does not exist. Gives whether it passed, its stderr, whether a
/// fake ran, and whether anything was made in the temporary directory.
fn publish(stage: &str, event: &str, attempt: Option<&str>) -> (bool, String, bool, bool) {
    let dir = tempfile::tempdir().unwrap();
    let bin = dir.path().join("bin");
    let temp = dir.path().join("temp");
    std::fs::create_dir(&bin).unwrap();
    std::fs::create_dir(&temp).unwrap();
    fake(&bin, "gh");
    fake(&bin, "skopeo");
    let path = format!(
        "{}:{}",
        bin.display(),
        std::env::var("PATH").unwrap_or_default()
    );
    let mut command = Command::new(HELPER);
    command
        .args([
            "release",
            "publish",
            "--stage",
            stage,
            "--stop-after-upload",
        ])
        .args([
            "--plan",
            "/nonexistent/plan.json",
            "--payload",
            "/nonexistent/payload",
        ])
        .args(["--sums", &"0".repeat(64), "--image-digest", "sha256:x"])
        .env_clear()
        .env("PATH", path)
        .env("RUNNER_TEMP", &temp)
        .env("GITHUB_EVENT_NAME", event)
        .env("GITHUB_REPOSITORY", "bitcldr/tadoru");
    if let Some(attempt) = attempt {
        command.env("GITHUB_RUN_ATTEMPT", attempt);
    }
    let done = command.output().expect("the helper starts");
    let ran = std::fs::read_dir(&bin).unwrap().any(|entry| {
        entry
            .unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with("ran-")
    });
    let copied = std::fs::read_dir(&temp).unwrap().next().is_some();
    let stderr = String::from_utf8_lossy(&done.stderr).into_owned();
    (done.status.success(), stderr, ran, copied)
}

#[test]
fn a_refusal_of_the_stop_on_purpose_comes_before_any_copy_or_program() {
    let cases = [
        (
            "final",
            "workflow_dispatch",
            Some("1"),
            "belongs to the draft stage",
        ),
        (
            "draft",
            "workflow_run",
            Some("1"),
            "belongs to a run by hand",
        ),
        ("draft", "push", Some("1"), "belongs to a run by hand"),
        ("draft", "workflow_dispatch", None, "GITHUB_RUN_ATTEMPT"),
        (
            "draft",
            "workflow_dispatch",
            Some("0"),
            "GITHUB_RUN_ATTEMPT",
        ),
        (
            "draft",
            "workflow_dispatch",
            Some("x"),
            "GITHUB_RUN_ATTEMPT",
        ),
    ];
    for (stage, event, attempt, words) in cases {
        let (passed, stderr, ran, copied) = publish(stage, event, attempt);
        assert!(!passed, "{stage} {event} {attempt:?}");
        assert!(
            stderr.contains(words),
            "{stage} {event} {attempt:?}: {stderr}"
        );
        assert!(!ran && !copied, "{stage} {event} {attempt:?}: nothing ran");
    }
    // The control: the stop on purpose passes, and the missing payload is the next refusal, still
    // before any program.
    let (passed, stderr, ran, _) = publish("draft", "workflow_dispatch", Some("2"));
    assert!(!passed);
    assert!(stderr.contains("/nonexistent/payload"), "{stderr}");
    assert!(!ran);
}
