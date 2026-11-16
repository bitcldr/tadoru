//! `cargo xtask release plan` against real git: a bare origin in a temporary directory and a clone
//! of it. Nothing reaches the network. Each test runs the built command in the clone, as the plan
//! job does, so a gate that the command skips fails here.

#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::path::{Path, PathBuf};
use std::process::Command;

use tempfile::TempDir;

struct Repos {
    dir: TempDir,
    work: PathBuf,
}

/// Runs git without the configuration of this machine.
fn git(dir: &Path, args: &[&str]) -> String {
    let done = Command::new("git")
        .args(["-c", "user.name=t", "-c", "user.email=t@example.com"])
        .args(["-c", "commit.gpgsign=false", "-c", "tag.gpgsign=false"])
        .args(args)
        .current_dir(dir)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .output()
        .expect("git starts");
    assert!(
        done.status.success(),
        "git {args:?}: {}",
        String::from_utf8_lossy(&done.stderr)
    );
    String::from_utf8(done.stdout)
        .unwrap()
        .trim_end()
        .to_owned()
}

/// A bare origin whose main holds one commit, and a clone at that commit.
fn repos() -> Repos {
    let dir = tempfile::tempdir().expect("temporary directory");
    let origin = dir.path().join("origin.git");
    let work = dir.path().join("work");
    std::fs::create_dir_all(&work).unwrap();
    git(
        dir.path(),
        &[
            "init",
            "--quiet",
            "--bare",
            "--initial-branch=main",
            "origin.git",
        ],
    );
    git(&work, &["init", "--quiet", "--initial-branch=main"]);
    git(
        &work,
        &["remote", "add", "origin", origin.to_str().unwrap()],
    );
    commit(&work, "one");
    git(&work, &["push", "--quiet", "origin", "main"]);
    Repos { dir, work }
}

fn commit(work: &Path, message: &str) -> String {
    git(work, &["commit", "--quiet", "--allow-empty", "-m", message]);
    git(work, &["rev-parse", "HEAD"])
}

/// Runs the command in `dir` and returns whether it passed, and what it printed.
fn plan(dir: &Path, event: &str, git_ref: &str, sha: &str, json: &str) -> (bool, String) {
    let path = dir.parent().unwrap().join("event.json");
    std::fs::write(&path, json).unwrap();
    let done = Command::new(env!("CARGO_BIN_EXE_xtask"))
        .args(["release", "plan"])
        .current_dir(dir)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GITHUB_EVENT_NAME", event)
        .env("GITHUB_REF", git_ref)
        .env("GITHUB_SHA", sha)
        .env("GITHUB_REPOSITORY", "bitcldr/tadoru")
        .env("GITHUB_EVENT_PATH", &path)
        .output()
        .expect("xtask starts");
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&done.stdout),
        String::from_utf8_lossy(&done.stderr)
    );
    (done.status.success(), text)
}

fn tag_run(dir: &Path, sha: &str, deleted: bool) -> (bool, String) {
    let json = format!(r#"{{"ref":"refs/tags/v1.0.0","deleted":{deleted}}}"#);
    plan(dir, "push", "refs/tags/v1.0.0", sha, &json)
}

fn dispatch(dir: &Path, sha: &str) -> (bool, String) {
    plan(dir, "workflow_dispatch", "refs/heads/main", sha, "{}")
}

fn ci_run(dir: &Path, head_sha: &str) -> (bool, String) {
    let json = format!(
        r#"{{"workflow_run":{{"event":"push","head_branch":"main","conclusion":"success",
        "path":".github/workflows/ci.yml","head_sha":"{head_sha}",
        "head_repository":{{"full_name":"bitcldr/tadoru"}}}}}}"#
    );
    // GITHUB_SHA is the head of the default branch, which the command must not read.
    plan(
        dir,
        "workflow_run",
        "refs/heads/main",
        &"f".repeat(40),
        &json,
    )
}

#[test]
fn a_lightweight_or_annotated_tag_on_main_releases() {
    for annotated in [false, true] {
        let repos = repos();
        let sha = git(&repos.work, &["rev-parse", "HEAD"]);
        let tag: &[&str] = if annotated {
            &["tag", "-a", "-m", "v", "v1.0.0"]
        } else {
            &["tag", "v1.0.0"]
        };
        git(&repos.work, tag);
        git(&repos.work, &["push", "--quiet", "origin", "v1.0.0"]);
        let (passed, text) = tag_run(&repos.work, &sha, false);
        assert!(passed, "annotated {annotated}: {text}");
        assert!(
            text.contains(&format!("sha={sha}\nkind=tag\ntag=v1.0.0\n")),
            "{text}"
        );
    }
}

#[test]
fn a_tag_off_main_is_refused() {
    for annotated in [false, true] {
        let repos = repos();
        git(&repos.work, &["checkout", "--quiet", "-b", "side"]);
        let side = commit(&repos.work, "side");
        let tag: &[&str] = if annotated {
            &["tag", "-a", "-m", "v", "v1.0.0"]
        } else {
            &["tag", "v1.0.0"]
        };
        git(&repos.work, tag);
        git(&repos.work, &["push", "--quiet", "origin", "v1.0.0"]);
        let (passed, text) = tag_run(&repos.work, &side, false);
        assert!(
            !passed && text.contains("is not on main"),
            "annotated {annotated}: {text}"
        );
    }
}

#[test]
fn a_tag_that_moved_on_origin_is_refused() {
    let repos = repos();
    let first = git(&repos.work, &["rev-parse", "HEAD"]);
    let second = commit(&repos.work, "two");
    git(&repos.work, &["push", "--quiet", "origin", "main"]);
    git(&repos.work, &["tag", "v1.0.0", &second]);
    git(&repos.work, &["push", "--quiet", "origin", "v1.0.0"]);
    git(&repos.work, &["tag", "--force", "v1.0.0", &first]);
    git(&repos.work, &["checkout", "--quiet", &first]);
    let (passed, text) = tag_run(&repos.work, &first, false);
    assert!(
        !passed && text.contains(&format!("names {second} now")),
        "{text}"
    );
}

#[test]
fn a_tag_that_origin_does_not_hold_is_refused() {
    let repos = repos();
    let sha = git(&repos.work, &["rev-parse", "HEAD"]);
    // Never pushed: the clone holds it, origin does not.
    git(&repos.work, &["tag", "v1.0.0"]);
    let (passed, text) = tag_run(&repos.work, &sha, false);
    assert!(!passed && text.contains("cannot fetch"), "{text}");
    // Pushed, then deleted on origin.
    git(&repos.work, &["push", "--quiet", "origin", "v1.0.0"]);
    git(
        &repos.work,
        &["push", "--quiet", "origin", ":refs/tags/v1.0.0"],
    );
    let (passed, text) = tag_run(&repos.work, &sha, false);
    assert!(!passed && text.contains("cannot fetch"), "{text}");
}

#[test]
fn the_run_of_a_deletion_is_refused_when_the_tag_is_back() {
    let repos = repos();
    let sha = git(&repos.work, &["rev-parse", "HEAD"]);
    git(&repos.work, &["tag", "v1.0.0"]);
    git(&repos.work, &["push", "--quiet", "origin", "v1.0.0"]);
    assert!(tag_run(&repos.work, &sha, false).0, "the control passes");
    let (passed, text) = tag_run(&repos.work, &sha, true);
    assert!(!passed && text.contains("deleted"), "{text}");
}

#[test]
fn github_sha_that_names_a_tag_object_is_refused_as_such() {
    let repos = repos();
    git(&repos.work, &["tag", "-a", "-m", "v", "v1.0.0"]);
    git(&repos.work, &["push", "--quiet", "origin", "v1.0.0"]);
    let object = git(&repos.work, &["rev-parse", "refs/tags/v1.0.0"]);
    let (passed, text) = tag_run(&repos.work, &object, false);
    assert!(!passed && text.contains("names the tag object"), "{text}");
}

#[test]
fn a_checkout_of_another_commit_is_refused() {
    let repos = repos();
    let first = git(&repos.work, &["rev-parse", "HEAD"]);
    let second = commit(&repos.work, "two");
    git(&repos.work, &["push", "--quiet", "origin", "main"]);
    assert!(dispatch(&repos.work, &second).0, "the control passes");
    let (passed, text) = dispatch(&repos.work, &first);
    assert!(
        !passed && text.contains(&format!("the checkout is at {second}")),
        "{text}"
    );
}

#[test]
fn a_shallow_checkout_is_refused() {
    let repos = repos();
    let url = format!("file://{}", repos.dir.path().join("origin.git").display());
    git(
        repos.dir.path(),
        &["clone", "--quiet", "--depth", "1", &url, "shallow"],
    );
    let shallow = repos.dir.path().join("shallow");
    let sha = git(&shallow, &["rev-parse", "HEAD"]);
    let (passed, text) = dispatch(&shallow, &sha);
    assert!(!passed && text.contains("fetch-depth: 0"), "{text}");
}

#[test]
fn an_origin_that_cannot_be_fetched_is_refused() {
    let repos = repos();
    let sha = git(&repos.work, &["rev-parse", "HEAD"]);
    git(
        &repos.work,
        &["remote", "set-url", "origin", "/nowhere/origin.git"],
    );
    let (passed, text) = dispatch(&repos.work, &sha);
    assert!(!passed && text.contains("cannot fetch"), "{text}");
}

#[test]
fn a_ci_run_releases_a_commit_of_main_and_refuses_another() {
    let repos = repos();
    let first = git(&repos.work, &["rev-parse", "HEAD"]);
    commit(&repos.work, "two");
    git(&repos.work, &["push", "--quiet", "origin", "main"]);
    git(&repos.work, &["checkout", "--quiet", &first]);
    let (passed, text) = ci_run(&repos.work, &first);
    assert!(
        passed && text.contains(&format!("sha={first}\nkind=main\n")),
        "{text}"
    );
    // A commit that main does not hold, as after a rewrite of main.
    let gone = commit(&repos.work, "gone");
    let (passed, text) = ci_run(&repos.work, &gone);
    assert!(!passed && text.contains("is not on main"), "{text}");
}
