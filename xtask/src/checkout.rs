//! The gate rules that need git, run in the checkout of the plan job after `event::source`:
//! G7 (the checkout is the source commit) and, for every trigger, that the source commit is on
//! main of origin.
//!
//! The checkout keeps no credential. git reaches GitHub through the credential helper of `gh`,
//! set on the command line of the fetch alone, so `gh` reads `GH_TOKEN` and this crate reads no
//! token. Another origin, such as a local path in the tests, needs no credential.

use std::path::Path;

use crate::error::Error;
use crate::event::{Sha, Source};
use crate::run;

/// What `gh auth setup-git` writes, for this one command: the empty helper drops any helper of
/// the machine, and the second asks `gh`.
const CREDENTIALS: [&str; 4] = [
    "-c",
    "credential.https://github.com.helper=",
    "-c",
    "credential.https://github.com.helper=!gh auth git-credential",
];

/// Refuses the source unless `dir` is a full checkout of it and it is on main of origin. It
/// fetches main from origin first.
pub fn confirm(dir: &Path, source: &Source) -> Result<(), Error> {
    let shallow = run::output(dir, "git", &["rev-parse", "--is-shallow-repository"])?;
    if shallow.trim_end() != "false" {
        return Err(Error::Shallow);
    }
    let mut fetch = CREDENTIALS.to_vec();
    fetch.extend(["fetch", "--quiet", "--force", "--no-tags", "origin"]);
    fetch.push("+refs/heads/main:refs/remotes/origin/main");
    run::output(dir, "git", &fetch).map_err(|error| match error {
        Error::Command { stderr, .. } => Error::Fetch { stderr },
        other => other,
    })?;
    let head = rev_parse(dir, "HEAD^{commit}")?;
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

fn rev_parse(dir: &Path, name: &str) -> Result<String, Error> {
    let found = run::output(dir, "git", &["rev-parse", "--verify", name])?;
    Ok(found.trim_end().to_owned())
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;

    const SHA: &str = "0123456789abcdef0123456789abcdef01234567";

    fn planned() -> Sha {
        Sha::read("GITHUB_SHA", SHA).expect("sha")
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
