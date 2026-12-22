//! Which commit a run releases, read from the event that started it: the gate rules that need no
//! git. `checkout.rs` holds the rest. A refusal fails the run before any build.

use serde::Deserialize;

use crate::error::Error;

/// The workflow that must pass on a push to main for the commit of a release.
pub const CI_WORKFLOW: &str = ".github/workflows/ci.yml";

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
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Sha(String);

impl TryFrom<String> for Sha {
    type Error = Error;

    fn try_from(value: String) -> Result<Self, Error> {
        Self::read("sha", &value)
    }
}

impl From<Sha> for String {
    fn from(sha: Sha) -> Self {
        sha.0
    }
}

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
    /// A run by hand on main: a test build of the Cargo version, which never publishes.
    Test,
    /// A pushed tag, named here without `refs/tags/`, such as `v0.2.0`.
    Tag(String),
}

impl Trigger {
    /// The `kind` output of the plan.
    pub fn kind(&self) -> &'static str {
        match self {
            Self::Test => "test",
            Self::Tag(_) => "tag",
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

#[derive(Deserialize)]
struct PushEvent {
    #[serde(rename = "ref")]
    git_ref: String,
    deleted: bool,
}

/// The part of every event of the workflow that says whether the repository is public.
#[derive(Deserialize)]
struct RepositoryEvent {
    repository: RepositoryState,
}

#[derive(Deserialize)]
struct RepositoryState {
    private: bool,
}

/// Whether the repository of the event is public.
pub fn public(event: &'static str, event_json: &str) -> Result<bool, Error> {
    let found: RepositoryEvent =
        serde_json::from_str(event_json).map_err(|source| Error::EventJson { event, source })?;
    Ok(!found.repository.private)
}

/// Reads the source of a release from the environment and the JSON of the event file. Then
/// `checkout::confirm` must still check it with git.
pub fn source(env: &Env, event_json: &str) -> Result<Source, Error> {
    let image = image(&env.repository)?;
    let (sha, trigger) = match env.event_name.as_str() {
        "push" => {
            let tag = env
                .git_ref
                .strip_prefix("refs/tags/")
                .filter(|tag| tag.len() > 1 && tag.starts_with('v'))
                .ok_or_else(|| Error::TagRef {
                    git_ref: env.git_ref.clone(),
                })?;
            tag_push(env, event_json)?;
            (
                Sha::read("GITHUB_SHA", &env.sha)?,
                Trigger::Tag(tag.to_owned()),
            )
        }
        "workflow_dispatch" => {
            if env.git_ref != "refs/heads/main" {
                return Err(Error::DispatchNotMain {
                    git_ref: env.git_ref.clone(),
                });
            }
            (Sha::read("GITHUB_SHA", &env.sha)?, Trigger::Test)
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

/// The part of the tag check that is in the event: the push made the tag. A push that deleted it
/// starts a run too.
fn tag_push(env: &Env, event_json: &str) -> Result<(), Error> {
    let push: PushEvent = serde_json::from_str(event_json).map_err(|source| Error::EventJson {
        event: "push",
        source,
    })?;
    if push.deleted {
        return Err(Error::TagDeleted {
            git_ref: push.git_ref,
        });
    }
    if push.git_ref != env.git_ref {
        return Err(Error::EventRef {
            event_ref: push.git_ref,
            git_ref: env.git_ref.clone(),
        });
    }
    Ok(())
}

/// The image name, from `owner/name`. A registry name is lower case, and an owner on GitHub is
/// letters, digits and hyphens.
pub fn image(repository: &str) -> Result<String, Error> {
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
    use serde_json::json;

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
    fn a_tag_push_releases_github_sha_as_a_tag() {
        let found = source(
            &env("push", "refs/tags/v0.2.0"),
            &push("refs/tags/v0.2.0", false),
        )
        .expect("tag");
        assert_eq!(found.sha.as_str(), SHA);
        assert_eq!(found.trigger, Trigger::Tag("v0.2.0".to_owned()));
        assert_eq!(found.trigger.kind(), "tag");
    }

    #[test]
    fn a_dispatch_on_main_is_a_test_build_of_github_sha() {
        let found = source(&env("workflow_dispatch", "refs/heads/main"), "{}").expect("dispatch");
        assert_eq!(found.sha.as_str(), SHA);
        assert_eq!(found.trigger, Trigger::Test);
        assert_eq!(found.trigger.kind(), "test");
        assert_eq!(found.image, "ghcr.io/bitcldr/tadoru");
    }

    #[test]
    fn an_event_says_whether_its_repository_is_public() {
        let event = |private: bool| json!({ "repository": { "private": private } }).to_string();
        assert!(public("push", &event(false)).expect("public"));
        assert!(!public("push", &event(true)).expect("private"));
        for silent in ["{}", "{\"repository\": {}}"] {
            assert!(matches!(
                public("push", silent),
                Err(Error::EventJson { event: "push", .. })
            ));
        }
    }

    /// The fields of a `push` event that the rule reads.
    fn push(git_ref: &str, deleted: bool) -> String {
        json!({ "ref": git_ref, "deleted": deleted, "after": SHA }).to_string()
    }

    #[test]
    fn a_push_that_deleted_the_tag_is_refused() {
        // The tag can be pushed again at the same commit before the run reads it, so only the
        // event says that this push deleted it.
        let found = source(
            &env("push", "refs/tags/v0.2.0"),
            &push("refs/tags/v0.2.0", true),
        );
        assert!(
            matches!(found, Err(Error::TagDeleted { git_ref }) if git_ref == "refs/tags/v0.2.0")
        );
    }

    #[test]
    fn a_push_event_of_another_ref_is_refused() {
        let found = source(
            &env("push", "refs/tags/v0.2.0"),
            &push("refs/tags/v0.3.0", false),
        );
        assert!(
            matches!(found, Err(Error::EventRef { event_ref, .. }) if event_ref == "refs/tags/v0.3.0")
        );
        let empty = source(&env("push", "refs/tags/v0.2.0"), "{}");
        assert!(matches!(empty, Err(Error::EventJson { event: "push", .. })));
    }

    #[test]
    fn a_github_sha_that_is_not_40_lower_case_hex_digits_is_refused() {
        let upper = SHA.to_ascii_uppercase();
        let long = format!("{SHA}0");
        let not_hex = format!("{}g", &SHA[..39]);
        for bad in ["HEAD", upper.as_str(), &SHA[..39], &long, &not_hex, ""] {
            let mut tag = env("push", "refs/tags/v0.2.0");
            tag.sha = bad.to_owned();
            let found = source(&tag, &push("refs/tags/v0.2.0", false));
            assert!(
                matches!(
                    found,
                    Err(Error::BadSha { field: "GITHUB_SHA", value }) if value == bad
                ),
                "{bad:?} must be refused"
            );
        }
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
            let found = source(&env("workflow_dispatch", git_ref), "{}");
            assert!(
                matches!(found, Err(Error::DispatchNotMain { git_ref: refused }) if refused == git_ref),
                "{git_ref} must be refused"
            );
        }
    }

    #[test]
    fn a_push_that_is_not_a_v_tag_is_refused() {
        for git_ref in ["refs/heads/main", "refs/tags/0.2.0", "refs/tags/v"] {
            let found = source(&env("push", git_ref), "{}");
            assert!(
                matches!(found, Err(Error::TagRef { git_ref: refused }) if refused == git_ref),
                "{git_ref} must be refused"
            );
        }
    }

    #[test]
    fn another_event_is_refused() {
        for name in [
            "workflow_run",
            "pull_request",
            "pull_request_target",
            "schedule",
            "",
        ] {
            let found = source(&env(name, "refs/heads/main"), "{}");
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
        let found = source(&dispatch, "{}").expect("dispatch");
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
            let found = source(&dispatch, "{}");
            assert!(
                matches!(found, Err(Error::Repository { value }) if value == bad),
                "{bad:?} must be refused"
            );
        }
    }
}
