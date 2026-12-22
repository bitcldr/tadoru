//! `cargo xtask release plan` against real git: a bare origin in a temporary directory and a clone
//! of it. Nothing reaches the network: a fake `gh` prints an answer file per endpoint and `--jq`
//! filter, and fails on any other call. By default CI passed for the commit, and the repository
//! has no release and no tag. Each test runs the built command in the clone, as the plan job does,
//! so a gate that the command skips fails here.

#![allow(clippy::expect_used, clippy::unwrap_used)]

#[path = "../src/runnable.rs"]
mod runnable;

use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::Duration;

use tempfile::TempDir;

struct Repos {
    dir: TempDir,
    work: PathBuf,
}

/// The variables that point git at a repository. A run under `git rebase -x` has them set, and a git
/// command in a directory of its own must not follow them to the real repository.
const REPOSITORY_VARIABLES: [&str; 8] = [
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_INDEX_FILE",
    "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_COMMON_DIR",
    "GIT_NAMESPACE",
    "GIT_CEILING_DIRECTORIES",
];

/// Runs git without the configuration of this machine.
fn git(dir: &Path, args: &[&str]) -> String {
    let mut command = Command::new("git");
    for name in REPOSITORY_VARIABLES {
        command.env_remove(name);
    }
    let done = command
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

/// The fake `gh`. It takes `gh api --paginate <endpoint> --jq <filter>` alone, and prints the
/// answer file of the endpoint, whose first two lines are the endpoint and the filter it expects,
/// byte for byte. The name of the file alone can match another endpoint.
const FAKE_GH: &str = r#"#!/bin/sh
if [ "$#" -ne 5 ] || [ "$1" != api ] || [ "$2" != --paginate ] || [ "$4" != --jq ]; then
  echo "fake gh: unexpected arguments: $*" >&2; exit 2
fi
file="$FAKE_GH/$(printf %s "$3" | tr -c 'A-Za-z0-9' _)"
[ -f "$file" ] || { echo "fake gh: no answer for $3" >&2; exit 2; }
[ "$(sed -n 1p "$file")" = "$3" ] || { echo "fake gh: no answer for $3" >&2; exit 2; }
[ "$(sed -n 2p "$file")" = "$5" ] || { echo "fake gh: $3 with --jq $5" >&2; exit 2; }
tail -n +3 "$file"
"#;

const REPO: &str = "repos/bitcldr/tadoru";

/// Gives the fake `gh` the answer `lines` to `endpoint` with the filter `jq`. Where `replace` is
/// false, an answer already there stays.
fn answer(root: &Path, endpoint: &str, jq: &str, lines: &str, replace: bool) {
    let name: String = endpoint
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .collect();
    let file = root.join("gh").join(name);
    if replace || !file.exists() {
        std::fs::write(file, format!("{endpoint}\n{jq}\n{lines}")).unwrap();
    }
}

fn run_json(sha: &str) -> String {
    format!(
        r#"{{"id":7,"event":"push","path":".github/workflows/ci.yml","head_sha":"{sha}","conclusion":"success"}}"#
    ) + "\n"
}

fn runs_endpoint(sha: &str) -> String {
    format!("{REPO}/actions/workflows/ci.yml/runs?event=push&head_sha={sha}&per_page=100")
}

const JOBS: &str = "repos/bitcldr/tadoru/actions/runs/7/jobs?per_page=100";
const RELEASES: &str = "repos/bitcldr/tadoru/releases?per_page=100";
const TAGS: &str = "repos/bitcldr/tadoru/tags?per_page=100";

/// A bare origin whose main holds one commit of a package `tadoru` at version 1.0.0, a clone at
/// that commit, and the fake `gh`.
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
    let manifest = "[package]\nname = \"tadoru\"\nversion = \"1.0.0\"\nedition = \"2024\"\n";
    std::fs::write(work.join("Cargo.toml"), manifest).unwrap();
    std::fs::create_dir_all(work.join("src")).unwrap();
    std::fs::write(work.join("src/main.rs"), "fn main() {}\n").unwrap();
    git(&work, &["add", "."]);
    commit(&work, "one");
    git(&work, &["push", "--quiet", "origin", "main"]);
    let bin = dir.path().join("bin");
    std::fs::create_dir_all(&bin).unwrap();
    std::fs::create_dir_all(dir.path().join("gh")).unwrap();
    // Written under another name and closed before the rename, and run once, so no program
    // starts a file that is still open for writing, which Linux refuses as busy.
    runnable::write_script(&bin.join("gh"), FAKE_GH);
    Repos { dir, work }
}

fn commit(work: &Path, message: &str) -> String {
    git(work, &["commit", "--quiet", "--allow-empty", "-m", message]);
    git(work, &["rev-parse", "HEAD"])
}

/// The part of an event that says that the repository is public.
const PUBLIC: &str = r#"{"repository":{"private":false}}"#;

/// Runs the command in `dir` and returns whether it passed, and what it printed.
fn plan(dir: &Path, event: &str, git_ref: &str, sha: &str, json: &str) -> (bool, String) {
    let root = dir.parent().unwrap();
    let out = root.join("out/plan.json");
    plan_in(dir, root, &out, [event, git_ref, sha, json])
}

/// Runs the command in `dir`, with the fakes of `root`, and writes the plan to `out`. The event
/// is its name, GITHUB_REF, GITHUB_SHA and the JSON of the event file.
fn plan_in(dir: &Path, root: &Path, out: &Path, event: [&str; 4]) -> (bool, String) {
    plan_with(dir, root, out, event, "")
}

/// As `plan_in`, with the variable `MACOS_RELEASES` of the repository. A repository without the
/// variable gives the workflow an empty text.
fn plan_with(dir: &Path, root: &Path, out: &Path, event: [&str; 4], macos: &str) -> (bool, String) {
    let [event, git_ref, sha, json] = event;
    let path = root.join("event.json");
    let bin = root.join("bin");
    answer(
        root,
        &runs_endpoint(sha),
        ".workflow_runs[]",
        &run_json(sha),
        false,
    );
    let passed = "{\"name\":\"ci passed\",\"conclusion\":\"success\"}\n";
    answer(root, JOBS, ".jobs[]", passed, false);
    answer(root, RELEASES, ".[]", "", false);
    answer(root, TAGS, ".[]", "", false);
    let search = format!("{}:{}", bin.display(), std::env::var("PATH").unwrap());
    std::fs::write(&path, json).unwrap();
    let done = output(
        Command::new(HELPER)
            .args(["release", "plan", "--out"])
            .arg(out)
            .current_dir(dir)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GITHUB_EVENT_NAME", event)
            .env("GITHUB_REF", git_ref)
            .env("GITHUB_SHA", sha)
            .env("GITHUB_REPOSITORY", "bitcldr/tadoru")
            .env("GITHUB_EVENT_PATH", &path)
            .env("GITHUB_RUN_ID", "9000")
            .env("GITHUB_RUN_NUMBER", "42")
            .env("MACOS_RELEASES", macos)
            .env("PATH", search)
            .env("FAKE_GH", root.join("gh")),
    );
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&done.stdout),
        String::from_utf8_lossy(&done.stderr)
    );
    (done.status.success(), text)
}

fn tag_run(dir: &Path, sha: &str, deleted: bool) -> (bool, String) {
    tag_run_of(dir, "v1.0.0", sha, deleted)
}

fn tag_run_of(dir: &Path, tag: &str, sha: &str, deleted: bool) -> (bool, String) {
    let json = format!(
        r#"{{"ref":"refs/tags/{tag}","deleted":{deleted},"repository":{{"private":false}}}}"#
    );
    plan(dir, "push", &format!("refs/tags/{tag}"), sha, &json)
}

fn dispatch(dir: &Path, sha: &str) -> (bool, String) {
    plan(dir, "workflow_dispatch", "refs/heads/main", sha, PUBLIC)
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
            text.contains(&format!("sha={sha}\nkind=tag\ntag=v1.0.0\n"))
                && text.contains("version=1.0.0\nnotes_from=\n"),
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
fn a_dispatch_plans_a_test_build_of_the_cargo_version_of_a_commit_of_main() {
    let repos = repos();
    let first = git(&repos.work, &["rev-parse", "HEAD"]);
    commit(&repos.work, "two");
    git(&repos.work, &["push", "--quiet", "origin", "main"]);
    git(&repos.work, &["checkout", "--quiet", &first]);
    let (passed, text) = dispatch(&repos.work, &first);
    assert!(
        passed
            && text.contains(&format!("sha={first}\nkind=test\n"))
            && text.contains("version=1.0.0\n"),
        "{text}"
    );
    // A commit that main does not hold, as after a rewrite of main.
    let gone = commit(&repos.work, "gone");
    let (passed, text) = dispatch(&repos.work, &gone);
    assert!(!passed && text.contains("is not on main"), "{text}");
    // A CI run no longer starts a release.
    let (passed, text) = plan(&repos.work, "workflow_run", "refs/heads/main", &first, "{}");
    assert!(
        !passed && text.contains("came from the event workflow_run"),
        "{text}"
    );
}

/// Gives Cargo.toml of the clone the version `version`, and pushes that commit to main.
fn set_version(work: &Path, version: &str) -> String {
    let manifest =
        format!("[package]\nname = \"tadoru\"\nversion = \"{version}\"\nedition = \"2024\"\n");
    std::fs::write(work.join("Cargo.toml"), manifest).unwrap();
    git(work, &["add", "."]);
    let sha = commit(work, version);
    git(work, &["push", "--quiet", "origin", "main"]);
    sha
}

/// A clone at the commit of origin's main, and that commit.
fn at_main() -> (Repos, String) {
    let repos = repos();
    let sha = git(&repos.work, &["rev-parse", "HEAD"]);
    (repos, sha)
}

#[test]
fn a_ci_run_whose_job_ci_passed_failed_is_refused_by_the_command() {
    let (repos, sha) = at_main();
    assert!(dispatch(&repos.work, &sha).0, "the control passes");
    let failed = "{\"name\":\"ci passed\",\"conclusion\":\"failure\"}\n";
    answer(repos.dir.path(), JOBS, ".jobs[]", failed, true);
    let (passed, text) = dispatch(&repos.work, &sha);
    assert!(!passed && text.contains("ended with \"failure\""), "{text}");
}

#[test]
fn a_commit_with_no_ci_run_is_refused() {
    let (repos, sha) = at_main();
    git(&repos.work, &["tag", "v1.0.0"]);
    git(&repos.work, &["push", "--quiet", "origin", "v1.0.0"]);
    assert!(tag_run(&repos.work, &sha, false).0, "the control passes");
    answer(
        repos.dir.path(),
        &runs_endpoint(&sha),
        ".workflow_runs[]",
        "",
        true,
    );
    let (passed, text) = tag_run(&repos.work, &sha, false);
    assert!(
        !passed && text.contains("no push run of ci.yml exists"),
        "{text}"
    );
}

#[test]
fn a_version_that_is_not_alpha_beta_rc_or_final_is_refused() {
    for version in [
        "1.0.0-dev.5",
        "1.0.0-alpha",
        "1.0.0-alpha.0",
        "1.0.0-rc.1.2",
    ] {
        let (repos, _) = at_main();
        let sha = set_version(&repos.work, version);
        let tag = format!("v{version}");
        git(&repos.work, &["tag", &tag]);
        git(&repos.work, &["push", "--quiet", "origin", &tag]);
        let (passed, text) = tag_run_of(&repos.work, &tag, &sha, false);
        assert!(
            !passed && text.contains(&format!("{tag} is not a release tag")),
            "{version}: {text}"
        );
        assert!(text.contains("vX.Y.Z-alpha.N"), "{version}: {text}");
        let (passed, text) = dispatch(&repos.work, &sha);
        assert!(
            !passed && text.contains("is not a release tag"),
            "{version}: {text}"
        );
    }
    // The control: an alpha of the four forms.
    let (repos, _) = at_main();
    let sha = set_version(&repos.work, "1.0.0-alpha.1");
    git(&repos.work, &["tag", "v1.0.0-alpha.1"]);
    git(
        &repos.work,
        &["push", "--quiet", "origin", "v1.0.0-alpha.1"],
    );
    let (passed, text) = tag_run_of(&repos.work, "v1.0.0-alpha.1", &sha, false);
    assert!(
        passed && text.contains("kind=tag\ntag=v1.0.0-alpha.1\n"),
        "{text}"
    );
}

/// A published release of a build of main of before stops the plan, since GitHub can start the
/// notes there. A draft of one does not. Break: drop the gate, or let a draft count.
#[test]
fn a_retained_dev_release_stops_the_plan_until_it_is_deleted() {
    let (repos, sha) = at_main();
    let root = repos.dir.path();
    git(&repos.work, &["tag", "v1.0.0"]);
    git(&repos.work, &["push", "--quiet", "origin", "v1.0.0"]);
    let dev = |draft: bool| {
        format!(
            "{{\"tag_name\":\"v0.9.0\",\"draft\":false,\"prerelease\":false}}\n\
             {{\"tag_name\":\"v1.0.0-dev.126\",\"draft\":{draft},\"prerelease\":true}}\n"
        )
    };
    answer(root, RELEASES, ".[]", &dev(false), true);
    for (passed, text) in [
        tag_run(&repos.work, &sha, false),
        dispatch(&repos.work, &sha),
    ] {
        assert!(
            !passed
                && text.contains("not release tags: v1.0.0-dev.126")
                && text.contains("delete each such release"),
            "{text}"
        );
    }
    // The control: a draft of it does not count, and the notes start at v0.9.0.
    answer(root, RELEASES, ".[]", &dev(true), true);
    let (passed, text) = tag_run(&repos.work, &sha, false);
    assert!(passed && text.contains("notes_from=v0.9.0\n"), "{text}");
}

#[test]
fn a_test_build_below_a_release_tag_is_refused() {
    let (repos, sha) = at_main();
    let root = repos.dir.path();
    answer(root, TAGS, ".[]", r#"{"name":"v0.9.0"}"#, true);
    let stable = r#"{"tag_name":"v0.9.0","draft":false,"prerelease":false}"#;
    answer(root, RELEASES, ".[]", stable, true);
    let (passed, text) = dispatch(&repos.work, &sha);
    assert!(
        passed && text.contains("notes_from=v0.9.0\n"),
        "the control: {text}"
    );
    // Its own tag, and a tag of a build of main from before, do not count.
    answer(
        root,
        TAGS,
        ".[]",
        "{\"name\":\"v0.9.0\"}\n{\"name\":\"v1.0.0\"}\n{\"name\":\"v1.1.0-dev.7\"}\n",
        true,
    );
    let (passed, text) = dispatch(&repos.work, &sha);
    assert!(passed, "the control: {text}");
    answer(
        root,
        TAGS,
        ".[]",
        "{\"name\":\"v0.9.0\"}\n{\"name\":\"v1.0.1\"}\n",
        true,
    );
    let (passed, text) = dispatch(&repos.work, &sha);
    assert!(
        !passed && text.contains("Raise the version in Cargo.toml"),
        "{text}"
    );
}

#[test]
fn a_tag_that_is_not_the_cargo_version_is_refused() {
    let (repos, sha) = at_main();
    for tag in ["v1.0.0", "v1.0.1"] {
        git(&repos.work, &["tag", tag]);
        git(&repos.work, &["push", "--quiet", "origin", tag]);
    }
    assert!(
        tag_run_of(&repos.work, "v1.0.0", &sha, false).0,
        "the control passes"
    );
    let (passed, text) = tag_run_of(&repos.work, "v1.0.1", &sha, false);
    assert!(
        !passed && text.contains("the version 1.0.0 of Cargo.toml"),
        "{text}"
    );
}

#[test]
fn an_answer_of_gh_that_is_not_json_is_refused() {
    let (repos, sha) = at_main();
    assert!(dispatch(&repos.work, &sha).0, "the control passes");
    answer(repos.dir.path(), RELEASES, ".[]", "not json\n", true);
    let (passed, text) = dispatch(&repos.work, &sha);
    assert!(
        !passed && text.contains("did not give the expected JSON"),
        "{text}"
    );
}

#[test]
fn where_no_ci_run_passed_the_refusal_names_the_newest_run() {
    let (repos, sha) = at_main();
    let root = repos.dir.path();
    // The list is newest first: run 9 still runs, and run 7 failed.
    let runs = run_json(&sha)
        .replace("\"id\":7", "\"id\":9")
        .replace("\"success\"", "null")
        + &run_json(&sha).replace("\"success\"", "\"failure\"");
    answer(root, &runs_endpoint(&sha), ".workflow_runs[]", &runs, true);
    answer(
        root,
        &format!("{REPO}/actions/runs/9/jobs?per_page=100"),
        ".jobs[]",
        "",
        true,
    );
    let (passed, text) = dispatch(&repos.work, &sha);
    assert!(!passed && text.contains("CI run 9 has not ended"), "{text}");
}

#[test]
fn a_passing_run_after_a_failed_one_releases() {
    let (repos, sha) = at_main();
    let root = repos.dir.path();
    // The list is newest first: run 9 failed, and the older run 7 passed.
    let runs = run_json(&sha)
        .replace("\"id\":7", "\"id\":9")
        .replace("\"success\"", "\"failure\"")
        + &run_json(&sha);
    answer(root, &runs_endpoint(&sha), ".workflow_runs[]", &runs, true);
    let jobs = format!("{REPO}/actions/runs/9/jobs?per_page=100");
    answer(root, &jobs, ".jobs[]", "", true);
    let (passed, text) = dispatch(&repos.work, &sha);
    assert!(passed, "{text}");
}

const HELPER: &str = env!("CARGO_BIN_EXE_xtask");

/// Starts a program and waits for it. On Linux a program written a moment ago can be busy, while
/// a fork of another test thread still holds it open for writing, so that start is tried again.
fn output(command: &mut Command) -> Output {
    for _ in 0..20 {
        match command.output() {
            Err(error) if error.kind() == std::io::ErrorKind::ExecutableFileBusy => {
                std::thread::sleep(Duration::from_millis(50));
            }
            done => return done.expect("the program starts"),
        }
    }
    panic!("the program stays busy")
}

fn digest(path: &Path) -> String {
    let bytes = std::fs::read(path).unwrap();
    format!("{:x}", <sha2::Sha256 as sha2::Digest>::digest(bytes))
}

/// The plan.json that the command writes for run 9000, number 42, of the Cargo version `version`.
fn plan_text(sha: &str, kind: &str, version: &str, notes_from: &str) -> String {
    plan_text_with(sha, kind, version, notes_from, false)
}

/// As `plan_text`, of a release with a macOS archive where `macos` says so.
fn plan_text_with(sha: &str, kind: &str, version: &str, notes_from: &str, macos: bool) -> String {
    format!(
        "{{\n  \"sha\": \"{sha}\",\n  \"kind\": \"{kind}\",\n  \"tag\": \"v{version}\",\n  \
         \"version\": \"{version}\",\n  \"cargo_version\": \"{version}\",\n  \
         \"image\": \"ghcr.io/bitcldr/tadoru\",\n  \"notes_from\": {notes_from},\n  \
         \"run_id\": 9000,\n  \"run_number\": 42,\n  \"helper_sha256\": \"{}\",\n  \
         \"macos\": {macos}\n}}\n",
        digest(Path::new(HELPER))
    )
}

/// A clone at main, its plan of a dispatch, and the path of that plan.
fn planned() -> (Repos, String, PathBuf) {
    let (repos, sha) = at_main();
    let (passed, text) = dispatch(&repos.work, &sha);
    assert!(passed, "{text}");
    let path = repos.dir.path().join("out/plan.json");
    (repos, sha, path)
}

#[test]
fn the_plan_of_a_dispatch_is_written_byte_for_byte_with_its_helper() {
    let (repos, sha) = at_main();
    let (passed, text) = dispatch(&repos.work, &sha);
    assert!(passed, "{text}");
    let path = repos.dir.path().join("out/plan.json");
    let written = std::fs::read_to_string(&path).unwrap();
    assert_eq!(written, plan_text(&sha, "test", "1.0.0", "null"));
    let helper = text.lines().find_map(|line| line.strip_prefix("helper="));
    let helper = helper.unwrap_or_else(|| panic!("no helper line: {text}"));
    assert_eq!(digest(Path::new(helper)), digest(Path::new(HELPER)));
}

/// The variable of the repository turns the macOS archive on, for a public repository alone, and
/// the plan and its output say so.
#[test]
fn a_plan_names_a_macos_archive_where_the_variable_says_so() {
    let (repos, sha) = at_main();
    let root = repos.dir.path();
    let out = root.join("out/plan.json");
    let private = r#"{"repository":{"private":true}}"#;
    for (json, variable, macos) in [
        (PUBLIC, "true", true),
        (PUBLIC, "false", false),
        (private, "true", false),
    ] {
        let event = ["workflow_dispatch", "refs/heads/main", &sha, json];
        let (passed, text) = plan_with(&repos.work, root, &out, event, variable);
        assert!(
            passed && text.contains(&format!("\nmacos={macos}\n")),
            "{text}"
        );
        assert_eq!(
            std::fs::read_to_string(&out).unwrap(),
            plan_text_with(&sha, "test", "1.0.0", "null", macos)
        );
    }
}

#[test]
fn the_plan_of_a_tag_run_after_a_release_is_written_byte_for_byte() {
    let (repos, sha) = at_main();
    let root = repos.dir.path();
    git(&repos.work, &["tag", "v1.0.0"]);
    git(&repos.work, &["push", "--quiet", "origin", "v1.0.0"]);
    let stable = r#"{"tag_name":"v0.9.0","draft":false,"prerelease":false}"#;
    answer(root, RELEASES, ".[]", stable, true);
    answer(root, TAGS, ".[]", r#"{"name":"v0.9.0"}"#, true);
    let (passed, text) = tag_run(&repos.work, &sha, false);
    assert!(passed, "{text}");
    let written = std::fs::read_to_string(root.join("out/plan.json")).unwrap();
    assert_eq!(written, plan_text(&sha, "tag", "1.0.0", "\"v0.9.0\""));
}

#[test]
fn a_plan_inside_the_checkout_is_refused_from_a_subdirectory() {
    let (repos, sha) = at_main();
    let root = repos.dir.path();
    let src = repos.work.join("src");
    let event = ["workflow_dispatch", "refs/heads/main", &sha, PUBLIC];
    let (passed, text) = plan_in(&src, root, Path::new("../plan.json"), event);
    assert!(
        !passed && text.contains("lies inside the checkout"),
        "{text}"
    );
    assert!(!repos.work.join("plan.json").exists());
    let (passed, text) = plan_in(&src, root, Path::new("../../out/plan.json"), event);
    assert!(passed, "the control: {text}");
}

/// Runs `release check-plan --plan` of the binary `helper` with `args`, as run 9000, number 42,
/// of a dispatch on main of bitcldr/tadoru, with `env` over those.
fn check_plan(helper: &Path, env: &[(&str, &str)], args: &[&Path]) -> (bool, String) {
    let mut command = Command::new(helper);
    command.args(["release", "check-plan", "--plan"]).args(args);
    command.env("GITHUB_RUN_ID", "9000");
    command.env("GITHUB_RUN_NUMBER", "42");
    command.env("GITHUB_EVENT_NAME", "workflow_dispatch");
    command.env("GITHUB_REF", "refs/heads/main");
    command.env("GITHUB_REPOSITORY", "bitcldr/tadoru");
    command.env("GIT_CONFIG_GLOBAL", "/dev/null");
    command.env("GIT_CONFIG_NOSYSTEM", "1");
    command.envs(env.iter().copied());
    let done = output(&mut command);
    let text = String::from_utf8_lossy(&done.stderr).into_owned();
    (done.status.success(), text)
}

/// Replaces `from` with `to` in the file at `path`.
fn edit(path: &Path, from: &str, to: &str) {
    let text = std::fs::read_to_string(path).unwrap();
    assert!(text.contains(from), "{from} in {text}");
    std::fs::write(path, text.replace(from, to)).unwrap();
}

fn checkout(plan: &Path, work: &Path) -> (bool, String) {
    checkout_in(&[], plan, work)
}

/// Runs `release check-plan --checkout` with `env` over the variables of the run.
fn checkout_in(env: &[(&str, &str)], plan: &Path, work: &Path) -> (bool, String) {
    check_plan(
        Path::new(HELPER),
        env,
        &[plan, Path::new("--checkout"), work],
    )
}

#[test]
fn a_checkout_of_another_commit_is_refused_before_cargo_reads_it() {
    let (repos, sha, path) = planned();
    let (passed, text) = checkout(&path, &repos.work);
    assert!(passed, "the control: {text}");
    // Cargo cannot read this manifest, so only the commit can give the refusal.
    std::fs::write(repos.work.join("Cargo.toml"), "not a manifest [").unwrap();
    git(&repos.work, &["add", "."]);
    let other = commit(&repos.work, "two");
    let (passed, text) = checkout(&path, &repos.work);
    let expected = format!("names the commit {sha}, and the checkout is at {other}");
    assert!(!passed && text.contains(&expected), "{text}");
}

#[test]
fn a_checkout_of_another_cargo_version_is_refused() {
    let (repos, _, path) = planned();
    edit(&path, "1.0.0", "1.0.1");
    let (passed, text) = checkout(&path, &repos.work);
    assert!(
        !passed && text.contains("Cargo.toml of the checkout declares 1.0.0"),
        "{text}"
    );
}

#[test]
fn a_dirty_checkout_or_another_directory_is_refused() {
    let (repos, _, path) = planned();
    let work = repos.work.as_path();
    std::fs::write(work.join(".git/info/exclude"), "ignored.txt\n").unwrap();
    std::fs::write(work.join("ignored.txt"), "ignored").unwrap();
    assert!(checkout(&path, work).0, "an ignored file passes");
    std::fs::write(work.join("src/main.rs"), "fn main() { }\n").unwrap();
    let (passed, text) = checkout(&path, work);
    assert!(!passed && text.contains("M src/main.rs"), "{text}");
    git(work, &["checkout", "--", "src/main.rs"]);
    std::fs::write(work.join("build.rs"), "fn main() {}\n").unwrap();
    let (passed, text) = checkout(&path, work);
    assert!(!passed && text.contains("?? build.rs"), "{text}");
    std::fs::remove_file(work.join("build.rs")).unwrap();
    assert!(checkout(&path, work).0, "clean again");
    let (passed, text) = checkout(&path, &work.join("src"));
    assert!(!passed && text.contains("is not the top level"), "{text}");
    let (passed, text) = checkout(&path, &work.join("nowhere"));
    assert!(!passed && text.contains("is not a directory"), "{text}");
}

#[test]
fn a_change_in_an_ignored_submodule_is_refused() {
    let (repos, _) = at_main();
    let root = repos.dir.path();
    let library = root.join("library");
    std::fs::create_dir_all(&library).unwrap();
    git(&library, &["init", "--quiet", "--initial-branch=main"]);
    std::fs::write(library.join("lib.rs"), "// one\n").unwrap();
    git(&library, &["add", "."]);
    commit(&library, "one");
    let url = format!("file://{}", library.display());
    let add = [
        "-c",
        "protocol.file.allow=always",
        "submodule",
        "add",
        "--quiet",
    ];
    git(&repos.work, &[&add[..], &[url.as_str(), "lib"]].concat());
    git(
        &repos.work,
        &["config", "-f", ".gitmodules", "submodule.lib.ignore", "all"],
    );
    git(&repos.work, &["add", "."]);
    let sha = commit(&repos.work, "library");
    git(&repos.work, &["push", "--quiet", "origin", "main"]);
    let (passed, text) = dispatch(&repos.work, &sha);
    assert!(passed, "{text}");
    let path = root.join("out/plan.json");
    assert!(checkout(&path, &repos.work).0, "the control passes");
    std::fs::write(repos.work.join("lib/lib.rs"), "// two\n").unwrap();
    let (passed, text) = checkout(&path, &repos.work);
    assert!(!passed && text.contains("lib"), "{text}");
}

#[test]
fn an_inherited_git_dir_does_not_change_the_checkout() {
    let (repos, sha, path) = planned();
    let url = repos.dir.path().join("origin.git");
    let other = repos.dir.path().join("other");
    git(
        repos.dir.path(),
        &["clone", "--quiet", url.to_str().unwrap(), "other"],
    );
    let moved = commit(&other, "two");
    let git_dir = repos.work.join(".git");
    let args = [path.as_path(), Path::new("--checkout"), &other];
    let env = [("GIT_DIR", git_dir.to_str().unwrap())];
    let (passed, text) = check_plan(Path::new(HELPER), &env, &args);
    let expected = format!("names the commit {sha}, and the checkout is at {moved}");
    assert!(!passed && text.contains(&expected), "{text}");
}

#[test]
fn a_plan_of_another_run_is_refused() {
    let (repos, _, path) = planned();
    let run = |env: &[(&str, &str)]| checkout_in(env, &path, &repos.work);
    assert!(run(&[]).0, "the control passes");
    let (passed, text) = run(&[("GITHUB_RUN_ID", "9001")]);
    assert!(
        !passed && text.contains("this is the run 9001 (number 42)"),
        "{text}"
    );
    let (passed, text) = run(&[("GITHUB_RUN_NUMBER", "43")]);
    assert!(
        !passed && text.contains("this is the run 9000 (number 43)"),
        "{text}"
    );
    let (passed, text) = run(&[("GITHUB_RUN_NUMBER", "+42")]);
    assert!(!passed && text.contains("no leading 0"), "{text}");
}

#[test]
fn a_plan_whose_version_or_tag_alone_is_off_is_refused() {
    let (repos, _, path) = planned();
    let version = "\"version\": \"1.0.0\"";
    edit(&path, version, "\"version\": \"1.0.1\"");
    let (passed, text) = checkout(&path, &repos.work);
    let expected = "names the version 1.0.1, and its Cargo version gives 1.0.0";
    assert!(!passed && text.contains(expected), "{text}");
    edit(&path, "\"version\": \"1.0.1\"", version);
    assert!(checkout(&path, &repos.work).0, "the control passes");
    edit(&path, "\"tag\": \"v1.0.0\"", "\"tag\": \"v9.9.9\"");
    let (passed, text) = checkout(&path, &repos.work);
    let expected = "names the tag v9.9.9, and its version gives v1.0.0";
    assert!(!passed && text.contains(expected), "{text}");
}

#[test]
fn a_tag_plan_whose_version_is_off_is_refused() {
    let (repos, sha) = at_main();
    git(&repos.work, &["tag", "v1.0.0"]);
    git(&repos.work, &["push", "--quiet", "origin", "v1.0.0"]);
    assert!(tag_run(&repos.work, &sha, false).0, "the plan job passes");
    let path = repos.dir.path().join("out/plan.json");
    let env = [
        ("GITHUB_EVENT_NAME", "push"),
        ("GITHUB_REF", "refs/tags/v1.0.0"),
    ];
    let run = || checkout_in(&env, &path, &repos.work);
    assert!(run().0, "the control passes");
    let (passed, text) = checkout(&path, &repos.work);
    assert!(
        !passed && text.contains("came from the event workflow_dispatch"),
        "{text}"
    );
    let other = [
        ("GITHUB_EVENT_NAME", "push"),
        ("GITHUB_REF", "refs/tags/v2.0.0"),
    ];
    let (passed, text) = checkout_in(&other, &path, &repos.work);
    assert!(!passed && text.contains("of refs/tags/v2.0.0"), "{text}");
    edit(&path, "\"version\": \"1.0.0\"", "\"version\": \"1.0.1\"");
    edit(&path, "\"tag\": \"v1.0.0\"", "\"tag\": \"v1.0.1\"");
    let (passed, text) = run();
    let expected = "names the version 1.0.1, and its Cargo version gives 1.0.0";
    assert!(!passed && text.contains(expected), "{text}");
    edit(&path, "1.0.1", "1.0.0-dev.5");
    edit(
        &path,
        "\"cargo_version\": \"1.0.0\"",
        "\"cargo_version\": \"1.0.0-dev.5\"",
    );
    let (passed, text) = run();
    assert!(
        !passed && text.contains("v1.0.0-dev.5 is not a release tag"),
        "{text}"
    );
}

#[test]
fn a_plan_of_another_event_or_image_is_refused() {
    let (repos, _, path) = planned();
    let run = |env: &[(&str, &str)]| checkout_in(env, &path, &repos.work);
    assert!(run(&[]).0, "the control passes");
    let (passed, text) = run(&[("GITHUB_EVENT_NAME", "workflow_run")]);
    assert!(
        !passed && text.contains("came from the event workflow_run"),
        "{text}"
    );
    let push = [
        ("GITHUB_EVENT_NAME", "push"),
        ("GITHUB_REF", "refs/tags/v1.0.0"),
    ];
    let (passed, text) = run(&push);
    assert!(
        !passed && text.contains("came from the event push"),
        "{text}"
    );
    let (passed, text) = run(&[("GITHUB_REPOSITORY", "other/tadoru")]);
    assert!(
        !passed && text.contains("gives ghcr.io/other/tadoru"),
        "{text}"
    );
}

/// A payload that holds a copy of the plan at `path`.
fn payload(repos: &Repos, path: &Path) -> PathBuf {
    let payload = repos.dir.path().join("payload");
    std::fs::create_dir_all(&payload).unwrap();
    std::fs::copy(path, payload.join("plan.json")).unwrap();
    payload
}

#[test]
fn a_payload_copy_one_byte_off_or_the_plan_itself_is_refused() {
    let (repos, _, path) = planned();
    let payload = payload(&repos, &path);
    let copy = payload.join("plan.json");
    let args = [path.as_path(), Path::new("--payload"), &payload];
    assert!(
        check_plan(Path::new(HELPER), &[], &args).0,
        "the control passes"
    );
    // A space more before the end: the same JSON, other bytes.
    let mut bytes = std::fs::read(&path).unwrap();
    bytes.insert(bytes.len() - 1, b' ');
    std::fs::write(&copy, &bytes).unwrap();
    let (passed, text) = check_plan(Path::new(HELPER), &[], &args);
    assert!(!passed && text.contains("differs from the plan"), "{text}");
    std::fs::copy(&path, &copy).unwrap();
    let itself = [copy.as_path(), Path::new("--payload"), &payload];
    let (passed, text) = check_plan(Path::new(HELPER), &[], &itself);
    assert!(
        !passed && text.contains("is the plan file itself"),
        "{text}"
    );
}

#[test]
fn a_changed_helper_is_refused() {
    let (repos, _, path) = planned();
    let payload = payload(&repos, &path);
    let args = [path.as_path(), Path::new("--payload"), &payload];
    // A copy of the helper elsewhere has the same bytes, and passes. Each binary is a new file,
    // since macOS can kill a binary rewritten in place after it ran.
    let mut bytes = std::fs::read(HELPER).unwrap();
    let copy = |name: &str, bytes: &[u8]| {
        let helper = repos.dir.path().join("bin").join(name);
        std::fs::write(&helper, bytes).unwrap();
        let mode = std::os::unix::fs::PermissionsExt::from_mode(0o755);
        std::fs::set_permissions(&helper, mode).unwrap();
        helper
    };
    assert!(
        check_plan(&copy("same", &bytes), &[], &args).0,
        "the control passes"
    );
    bytes.push(0);
    let (passed, text) = check_plan(&copy("changed", &bytes), &[], &args);
    assert!(
        !passed && text.contains("the helper that runs has"),
        "{text}"
    );
}

#[test]
fn check_plan_takes_exactly_one_of_checkout_and_payload() {
    let (repos, _, path) = planned();
    let (passed, text) = check_plan(Path::new(HELPER), &[], &[&path]);
    assert!(
        !passed && text.contains("--checkout") && text.contains("--payload"),
        "{text}"
    );
    let both = [
        path.as_path(),
        Path::new("--checkout"),
        &repos.work,
        Path::new("--payload"),
        &repos.work,
    ];
    let (passed, text) = check_plan(Path::new(HELPER), &[], &both);
    assert!(!passed && text.contains("cannot be used with"), "{text}");
}
