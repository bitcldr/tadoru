//! The gate rules that need git, run in the checkout of the plan job after `event::source`:
//! G7 (the checkout is the source commit), the git part of G3 (the tag did not move), and, for
//! every trigger, that the source commit is on main of origin.
//!
//! The checkout keeps no credential. git reaches GitHub through the credential helper of `gh`,
//! set on the command line of the fetch alone, so `gh` reads `GH_TOKEN` and this crate reads no
//! token. Another origin, such as a local path in the tests, needs no credential.

use std::path::Path;

use crate::error::Error;
use crate::event::{Sha, Source, Trigger};
use crate::run;

/// What `gh auth setup-git` writes, for this one command: the empty helper drops any helper of
/// the machine, and the second asks `gh`.
const CREDENTIALS: [&str; 4] = [
    "-c",
    "credential.https://github.com.helper=",
    "-c",
    "credential.https://github.com.helper=!gh auth git-credential",
];

/// Refuses the source unless `dir` is a full checkout of it, its tag (if any) still names it, and
/// it is on main of origin. It fetches main, and the tag of a tag run, from origin first.
pub fn confirm(dir: &Path, source: &Source) -> Result<(), Error> {
    let shallow = run::output(dir, "git", &["rev-parse", "--is-shallow-repository"])?;
    if shallow.trim_end() != "false" {
        return Err(Error::Shallow);
    }
    let mut specs = vec!["+refs/heads/main:refs/remotes/origin/main".to_owned()];
    if let Trigger::Tag(tag) = &source.trigger {
        specs.push(tag_spec(tag));
    }
    fetch(dir, &specs)?;
    if let Trigger::Tag(tag) = &source.trigger {
        let object = rev_parse(dir, &format!("refs/tags/{tag}"))?;
        let commit = rev_parse(dir, &format!("refs/tags/{tag}^{{commit}}"))?;
        tag_held(tag, &source.sha, &object, &commit)?;
    }
    let head = head(dir)?;
    if head != source.sha.as_str() {
        return Err(Error::HeadNotSource {
            head,
            sha: source.sha.as_str().to_owned(),
        });
    }
    if on_main(dir, &source.sha)? {
        Ok(())
    } else {
        Err(Error::NotOnMain {
            sha: source.sha.as_str().to_owned(),
        })
    }
}

/// Whether `sha` is main of origin or an ancestor of it, as the last fetch left it.
fn on_main(dir: &Path, sha: &Sha) -> Result<bool, Error> {
    let args = [
        "merge-base",
        "--is-ancestor",
        sha.as_str(),
        "refs/remotes/origin/main",
    ];
    run::answer(dir, "git", &args)
}

/// G8, the git part: refuses a build of main from the commit of the tag `newest`, the newest dev
/// release, or from an ancestor of it. It fetches that tag from origin first. A rerun of the run
/// that made it, `own` at the same commit, goes on: publication completes it (C0).
pub fn not_older(dir: &Path, sha: &Sha, newest: &str, own: &str) -> Result<(), Error> {
    fetch(dir, &[tag_spec(newest)]).map_err(|error| match error {
        Error::Fetch { stderr } => Error::DevTagMissing {
            tag: newest.to_owned(),
            stderr,
        },
        other => other,
    })?;
    let commit = rev_parse(dir, &format!("refs/tags/{newest}^{{commit}}"))?;
    if newest == own && commit == sha.as_str() {
        return Ok(());
    }
    let args = ["merge-base", "--is-ancestor", sha.as_str(), &commit];
    if run::answer(dir, "git", &args)? {
        Err(Error::OldCommit {
            sha: sha.as_str().to_owned(),
            tag: newest.to_owned(),
            release: commit,
        })
    } else {
        Ok(())
    }
}

/// Fetches `specs` from origin, through the credential helper of `gh`.
fn fetch(dir: &Path, specs: &[String]) -> Result<(), Error> {
    let mut args = CREDENTIALS.to_vec();
    args.extend(["fetch", "--quiet", "--force", "--no-tags", "origin"]);
    args.extend(specs.iter().map(String::as_str));
    run::output(dir, "git", &args)
        .map(drop)
        .map_err(|error| match error {
            Error::Command { stderr, .. } => Error::Fetch { stderr },
            other => other,
        })
}

fn tag_spec(tag: &str) -> String {
    format!("+refs/tags/{tag}:refs/tags/{tag}")
}

/// The version that Cargo.toml of the checkout declares for the package `tadoru`. Run it after
/// `confirm`, so it reads the source commit (G7).
pub fn declared_version(dir: &Path) -> Result<String, Error> {
    #[derive(serde::Deserialize)]
    struct Metadata {
        packages: Vec<Package>,
    }
    #[derive(serde::Deserialize)]
    struct Package {
        name: String,
        version: String,
    }
    let args = ["metadata", "--no-deps", "--format-version", "1"];
    let text = run::output(dir, "cargo", &args)?;
    let metadata: Metadata = serde_json::from_str(&text).map_err(|error| Error::CargoMetadata {
        detail: error.to_string(),
    })?;
    metadata
        .packages
        .into_iter()
        .find(|package| package.name == "tadoru")
        .map(|package| package.version)
        .ok_or_else(|| Error::CargoMetadata {
            detail: "it lists no such package".to_owned(),
        })
}

/// The commit that `HEAD` of `dir` names.
pub fn head(dir: &Path) -> Result<String, Error> {
    rev_parse(dir, "HEAD^{commit}")
}

/// The top level of the work tree that holds `dir`, with every link resolved.
pub fn top_level(dir: &Path) -> Result<std::path::PathBuf, Error> {
    let found = run::output(dir, "git", &["rev-parse", "--show-toplevel"])?;
    let top = found.trim_end();
    std::fs::canonicalize(top).map_err(|source| Error::PlanFile {
        path: top.into(),
        source,
    })
}

/// Refuses a work tree with a change to a tracked file or a file that git does not ignore.
pub fn clean(dir: &Path) -> Result<(), Error> {
    // A submodule set to `ignore = all` still counts: its commit and its files are part of the
    // build.
    let args = [
        "status",
        "--porcelain",
        "--untracked-files=all",
        "--ignore-submodules=none",
    ];
    let changes = run::output(dir, "git", &args)?;
    if changes.is_empty() {
        Ok(())
    } else {
        Err(Error::CheckoutDirty {
            changes: changes.lines().take(5).collect::<Vec<_>>().join(", "),
        })
    }
}

fn rev_parse(dir: &Path, name: &str) -> Result<String, Error> {
    let found = run::output(dir, "git", &["rev-parse", "--verify", name])?;
    Ok(found.trim_end().to_owned())
}

/// G3, the pure part: `object` and `commit` are what the tag names after the fetch, before and
/// after it is peeled. They are the same for a lightweight tag.
fn tag_held(tag: &str, planned: &Sha, object: &str, commit: &str) -> Result<(), Error> {
    if commit == planned.as_str() {
        Ok(())
    } else if object == planned.as_str() {
        Err(Error::TagObject {
            tag: tag.to_owned(),
            sha: object.to_owned(),
        })
    } else {
        Err(Error::TagMoved {
            tag: tag.to_owned(),
            planned: planned.as_str().to_owned(),
            now: commit.to_owned(),
        })
    }
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;

    const SHA: &str = "0123456789abcdef0123456789abcdef01234567";
    const OTHER: &str = "fedcba9876543210fedcba9876543210fedcba98";
    const TAG_OBJECT: &str = "00112233445566778899aabbccddeeff00112233";

    fn planned() -> Sha {
        Sha::read("GITHUB_SHA", SHA).expect("sha")
    }

    #[test]
    fn a_tag_that_still_names_the_commit_holds() {
        assert!(tag_held("v1.0.0", &planned(), SHA, SHA).is_ok());
        assert!(tag_held("v1.0.0", &planned(), TAG_OBJECT, SHA).is_ok());
    }

    #[test]
    fn a_tag_that_moved_is_refused() {
        let moved = tag_held("v1.0.0", &planned(), OTHER, OTHER);
        assert!(matches!(moved, Err(Error::TagMoved { now, .. }) if now == OTHER));
    }

    #[test]
    fn a_github_sha_that_names_the_tag_object_is_refused_as_such() {
        let object = Sha::read("GITHUB_SHA", TAG_OBJECT).expect("sha");
        let found = tag_held("v1.0.0", &object, TAG_OBJECT, SHA);
        assert!(matches!(found, Err(Error::TagObject { sha, .. }) if sha == TAG_OBJECT));
    }

    #[test]
    fn a_main_build_at_or_below_the_newest_dev_release_is_refused() {
        let dir = tempfile::tempdir().expect("temporary directory");
        let git = |args: &[&str]| {
            let mut all = vec!["-c", "user.name=t", "-c", "user.email=t@example.com"];
            all.extend(["-c", "commit.gpgsign=false", "-c", "tag.gpgsign=false"]);
            all.extend(args);
            run::output(dir.path(), "git", &all).expect("git")
        };
        git(&["init", "--quiet"]);
        // The repository is its own origin, so the fetch of the tag finds it.
        git(&[
            "remote",
            "add",
            "origin",
            dir.path().to_str().expect("path"),
        ]);
        let commits: Vec<String> = ["one", "two", "three"]
            .iter()
            .map(|message| {
                git(&["commit", "--quiet", "--allow-empty", "-m", message]);
                git(&["rev-parse", "HEAD"]).trim_end().to_owned()
            })
            .collect();
        // The tag names the commit, whatever the release says. An annotated one is peeled.
        git(&["tag", "-a", "-m", "dev", "v0.1.0-dev.10", &commits[1]]);
        let build = |at: usize, own: &str| {
            let sha = Sha::read("sha", &commits[at]).expect("sha");
            not_older(dir.path(), &sha, "v0.1.0-dev.10", own)
        };
        let same = build(1, "v0.1.0-dev.11");
        assert!(matches!(same, Err(Error::OldCommit { tag, release, .. })
            if tag == "v0.1.0-dev.10" && release == commits[1]));
        assert!(
            matches!(build(0, "v0.1.0-dev.11"), Err(Error::OldCommit { .. })),
            "an ancestor"
        );
        assert!(build(2, "v0.1.0-dev.11").is_ok(), "a descendant");
        // A rerun of the run that made the release, at its commit, goes on. At another commit, not.
        assert!(build(1, "v0.1.0-dev.10").is_ok(), "a rerun");
        assert!(matches!(
            build(0, "v0.1.0-dev.10"),
            Err(Error::OldCommit { .. })
        ));
        let sha = Sha::read("sha", &commits[2]).expect("sha");
        let gone = not_older(dir.path(), &sha, "v0.1.0-dev.12", "v0.1.0-dev.13");
        assert!(matches!(gone, Err(Error::DevTagMissing { tag, .. }) if tag == "v0.1.0-dev.12"));
    }

    #[test]
    fn an_ancestry_check_that_git_cannot_answer_is_an_error() {
        // A commit that the repository does not hold: git ends with status 128, not 1.
        let dir = tempfile::tempdir().expect("temporary directory");
        run::output(dir.path(), "git", &["init", "--quiet"]).expect("git init");
        let found = on_main(dir.path(), &planned());
        assert!(matches!(found, Err(Error::Command { status, .. }) if status.contains("128")));
    }
}
