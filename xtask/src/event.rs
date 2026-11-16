//! Which commit a run releases, read from the event that started it: gate rules G1, G4 and G6 of
//! `docs/18-ops-polish/01-packaging-final.md`. A refusal fails the run before any build.

use crate::error::Error;

/// The values that GitHub Actions sets for every step.
#[derive(Debug, Clone)]
pub struct Env {
    /// `GITHUB_EVENT_NAME`.
    pub event_name: String,
    /// `GITHUB_REF`.
    pub git_ref: String,
    /// `GITHUB_SHA`.
    pub sha: String,
    /// `GITHUB_REPOSITORY`, as `owner/name`.
    pub repository: String,
}

/// A commit name: 40 lower-case hexadecimal digits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sha(String);

impl Sha {
    pub fn read(field: &'static str, value: &str) -> Result<Self, Error> {
        let digits = value.len() == 40
            && value
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
        if digits {
            Ok(Self(value.to_owned()))
        } else {
            Err(Error::BadSha {
                field,
                value: value.to_owned(),
            })
        }
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// What started the release.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Trigger {
    /// A dispatch on main. The version is a dev build.
    Main,
}

impl Trigger {
    /// The `kind` output of the plan.
    pub fn kind(&self) -> &'static str {
        match self {
            Self::Main => "main",
        }
    }
}

/// The commit to release, why, and the image it goes to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Source {
    pub sha: Sha,
    pub trigger: Trigger,
    /// `ghcr.io/<owner in lower case>/tadoru`.
    pub image: String,
}

/// Reads the source of a release from the environment.
pub fn source(env: &Env) -> Result<Source, Error> {
    let image = image(&env.repository)?;
    let (sha, trigger) = match env.event_name.as_str() {
        "workflow_dispatch" => {
            if env.git_ref != "refs/heads/main" {
                return Err(Error::DispatchNotMain {
                    git_ref: env.git_ref.clone(),
                });
            }
            (Sha::read("GITHUB_SHA", &env.sha)?, Trigger::Main)
        }
        other => {
            return Err(Error::UnknownEvent {
                name: other.to_owned(),
            });
        }
    };
    Ok(Source {
        sha,
        trigger,
        image,
    })
}

/// G6: the image name, from `owner/name`. A registry name is lower case, and an owner on GitHub is
/// letters, digits and hyphens.
fn image(repository: &str) -> Result<String, Error> {
    let refused = || Error::Repository {
        value: repository.to_owned(),
    };
    let (owner, name) = repository.split_once('/').ok_or_else(refused)?;
    let owner_ok = !owner.is_empty()
        && owner
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-');
    if !owner_ok || name.is_empty() || name.contains('/') {
        return Err(refused());
    }
    Ok(format!("ghcr.io/{}/tadoru", owner.to_ascii_lowercase()))
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;

    const SHA: &str = "0123456789abcdef0123456789abcdef01234567";

    fn env(event_name: &str, git_ref: &str) -> Env {
        Env {
            event_name: event_name.to_owned(),
            git_ref: git_ref.to_owned(),
            sha: SHA.to_owned(),
            repository: "bitcldr/tadoru".to_owned(),
        }
    }

    #[test]
    fn a_dispatch_on_main_releases_github_sha_as_main() {
        let found = source(&env("workflow_dispatch", "refs/heads/main")).expect("dispatch");
        assert_eq!(found.sha.as_str(), SHA);
        assert_eq!(found.trigger, Trigger::Main);
    }

    #[test]
    fn a_github_sha_that_is_not_a_commit_name_is_refused() {
        let mut dispatch = env("workflow_dispatch", "refs/heads/main");
        dispatch.sha = "HEAD".to_owned();
        let found = source(&dispatch);
        assert!(matches!(
            found,
            Err(Error::BadSha {
                field: "GITHUB_SHA",
                ..
            })
        ));
    }

    #[test]
    fn a_dispatch_on_another_branch_is_refused() {
        for git_ref in [
            "refs/heads/feature",
            "refs/tags/main",
            "refs/heads/main2",
            "refs/heads/x/main",
            "refs/pull/1/merge",
        ] {
            let found = source(&env("workflow_dispatch", git_ref));
            assert!(
                matches!(found, Err(Error::DispatchNotMain { git_ref: refused }) if refused == git_ref),
                "{git_ref} must be refused"
            );
        }
    }

    #[test]
    fn another_event_is_refused() {
        for name in ["pull_request", "pull_request_target", "schedule", ""] {
            let found = source(&env(name, "refs/heads/main"));
            assert!(
                matches!(found, Err(Error::UnknownEvent { name: refused }) if refused == name),
                "{name:?} must be refused"
            );
        }
    }

    #[test]
    fn an_owner_with_capitals_gives_a_lower_case_image() {
        let mut dispatch = env("workflow_dispatch", "refs/heads/main");
        dispatch.repository = "TadoruDNS/Tadoru".to_owned();
        let found = source(&dispatch).expect("dispatch");
        assert_eq!(found.image, "ghcr.io/tadorudns/tadoru");
    }

    #[test]
    fn a_repository_that_is_not_owner_and_name_is_refused() {
        for bad in [
            "tadoru",
            "/tadoru",
            "owner/",
            "a/b/c",
            "own_er/tadoru",
            "own.er/x",
        ] {
            let mut dispatch = env("workflow_dispatch", "refs/heads/main");
            dispatch.repository = bad.to_owned();
            let found = source(&dispatch);
            assert!(
                matches!(found, Err(Error::Repository { value }) if value == bad),
                "{bad:?} must be refused"
            );
        }
    }
}
