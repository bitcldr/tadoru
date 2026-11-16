//! Which commit a run releases, read from the event that started it: gate rules G1 to G4 and G6 of
//! `docs/18-ops-polish/01-packaging-final.md`, the parts that need no git. `checkout.rs` holds the
//! rest. A refusal fails the run before any build.

use serde::Deserialize;

use crate::error::Error;

/// The workflow whose passing run on main starts a release.
pub const CI_WORKFLOW: &str = ".github/workflows/ci.yml";

/// The values that GitHub Actions sets for every step.
#[derive(Debug, Clone)]
pub struct Env {
    /// `GITHUB_EVENT_NAME`.
    pub event_name: String,
    /// `GITHUB_REF`.
    pub git_ref: String,
    /// `GITHUB_SHA`. A `workflow_run` run never reads it: there it names the head of the default
    /// branch, not the commit that CI tested.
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
    /// A passing CI run of a push to main, or a dispatch on main. The version is a dev build.
    Main,
    /// A pushed tag, named here without `refs/tags/`, such as `v0.2.0`.
    Tag(String),
}

impl Trigger {
    /// The `kind` output of the plan.
    pub fn kind(&self) -> &'static str {
        match self {
            Self::Main => "main",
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
    /// The CI run of a `workflow_run` event, whose job `ci passed` G5 reads.
    pub ci_run: Option<u64>,
}

#[derive(Deserialize)]
struct RunEvent {
    workflow_run: Run,
}

#[derive(Deserialize)]
struct Run {
    id: u64,
    event: String,
    head_branch: Option<String>,
    conclusion: Option<String>,
    path: String,
    head_sha: String,
    head_repository: Option<Repository>,
}

#[derive(Deserialize)]
struct Repository {
    full_name: String,
}

#[derive(Deserialize)]
struct PushEvent {
    #[serde(rename = "ref")]
    git_ref: String,
    deleted: bool,
}

/// Reads the source of a release from the environment and the JSON of the event file. Then
/// `checkout::confirm` must still check it with git.
pub fn source(env: &Env, event_json: &str) -> Result<Source, Error> {
    let image = image(&env.repository)?;
    let mut ci_run_id = None;
    let (sha, trigger) = match env.event_name.as_str() {
        "workflow_run" => {
            let (id, sha) = ci_run(env, event_json)?;
            ci_run_id = Some(id);
            (sha, Trigger::Main)
        }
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
        ci_run: ci_run_id,
    })
}

/// G2: the run is a passing run of CI, for a push to main of this repository. Gives its ID and
/// its commit.
fn ci_run(env: &Env, event_json: &str) -> Result<(u64, Sha), Error> {
    let RunEvent { workflow_run: run } =
        serde_json::from_str(event_json).map_err(|source| Error::EventJson {
            event: "workflow_run",
            source,
        })?;
    if run.path != CI_WORKFLOW {
        return Err(Error::RunOtherWorkflow { path: run.path });
    }
    if run.event != "push" {
        return Err(Error::RunNotPush { event: run.event });
    }
    let head = run.head_repository.map(|repository| repository.full_name);
    if head.as_deref() != Some(env.repository.as_str()) {
        return Err(Error::RunFromFork {
            head: head.unwrap_or_default(),
            repository: env.repository.clone(),
        });
    }
    if run.head_branch.as_deref() != Some("main") {
        return Err(Error::RunNotMain {
            branch: run.head_branch.unwrap_or_default(),
        });
    }
    if run.conclusion.as_deref() != Some("success") {
        return Err(Error::RunNotPassed {
            conclusion: run.conclusion.unwrap_or_default(),
        });
    }
    Ok((run.id, Sha::read("workflow_run.head_sha", &run.head_sha)?))
}

/// G3, the part in the event: the push made the tag. A push that deleted it starts a run too.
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

/// G6: the image name, from `owner/name`. A registry name is lower case, and an owner on GitHub is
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
    use serde_json::{Value, json};

    use super::*;

    const SHA: &str = "0123456789abcdef0123456789abcdef01234567";
    const OTHER: &str = "fedcba9876543210fedcba9876543210fedcba98";

    fn env(event_name: &str, git_ref: &str) -> Env {
        Env {
            event_name: event_name.to_owned(),
            git_ref: git_ref.to_owned(),
            sha: SHA.to_owned(),
            repository: "bitcldr/tadoru".to_owned(),
        }
    }

    /// A `workflow_run` event of a passing CI run of a push to main, written out by hand, with
    /// one field of the run set to `value`.
    fn ci_run_with(field: &str, value: Value) -> Result<Source, Error> {
        let mut event = json!({
            "action": "completed",
            "workflow_run": {
                "id": 7,
                "name": "CI",
                "event": "push",
                "head_branch": "main",
                "conclusion": "success",
                "path": ".github/workflows/ci.yml",
                "head_sha": OTHER,
                "head_repository": { "full_name": "bitcldr/tadoru" },
                "repository": { "full_name": "bitcldr/tadoru" }
            }
        });
        event["workflow_run"][field] = value;
        source(&env("workflow_run", "refs/heads/main"), &event.to_string())
    }

    #[test]
    fn a_passing_ci_run_releases_its_head_sha_and_not_github_sha() {
        // P1: in a `workflow_run` run, GITHUB_SHA names the head of the default branch, which a
        // later push can have moved past the commit that CI tested.
        let found = ci_run_with("name", json!("CI")).expect("passing run");
        assert_eq!(found.sha.as_str(), OTHER);
        assert_eq!(found.trigger.kind(), "main");
        assert_eq!(found.image, "ghcr.io/bitcldr/tadoru");
        assert_eq!(found.ci_run, Some(7));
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
    fn a_dispatch_on_main_releases_github_sha_as_main() {
        let found = source(&env("workflow_dispatch", "refs/heads/main"), "{}").expect("dispatch");
        assert_eq!(found.sha.as_str(), SHA);
        assert_eq!(found.trigger, Trigger::Main);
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
    fn a_ci_run_of_a_pull_request_is_refused() {
        let found = ci_run_with("event", json!("pull_request"));
        assert!(matches!(found, Err(Error::RunNotPush { event }) if event == "pull_request"));
    }

    #[test]
    fn a_fork_with_a_branch_named_main_is_refused() {
        // F3: `branches: [main]` of the workflow matches this run, since it reads the branch
        // name and not the repository. The event is a push, in the fork.
        let fork = ci_run_with("head_repository", json!({ "full_name": "stranger/tadoru" }));
        assert!(matches!(fork, Err(Error::RunFromFork { head, .. }) if head == "stranger/tadoru"));
        // A fork that was deleted after its run leaves no head repository.
        let gone = ci_run_with("head_repository", Value::Null);
        assert!(matches!(gone, Err(Error::RunFromFork { head, .. }) if head.is_empty()));
    }

    #[test]
    fn a_ci_run_of_another_branch_is_refused() {
        let found = ci_run_with("head_branch", json!("feature"));
        assert!(matches!(found, Err(Error::RunNotMain { branch }) if branch == "feature"));
    }

    #[test]
    fn a_ci_run_that_did_not_pass_is_refused() {
        for conclusion in [json!("failure"), json!("cancelled"), Value::Null] {
            assert!(
                matches!(
                    ci_run_with("conclusion", conclusion.clone()),
                    Err(Error::RunNotPassed { .. })
                ),
                "{conclusion} must be refused"
            );
        }
    }

    #[test]
    fn a_run_of_another_workflow_is_refused() {
        let path = ".github/workflows/packaging.yml";
        let found = ci_run_with("path", json!(path));
        assert!(matches!(found, Err(Error::RunOtherWorkflow { path: p }) if p == path));
    }

    #[test]
    fn a_head_sha_that_is_not_40_lower_case_hex_digits_is_refused() {
        let upper = OTHER.to_ascii_uppercase();
        let long = format!("{OTHER}0");
        let not_hex = format!("{}g", &OTHER[..39]);
        for bad in [upper.as_str(), &OTHER[..39], &long, &not_hex, ""] {
            assert!(
                matches!(
                    ci_run_with("head_sha", json!(bad)),
                    Err(Error::BadSha { field: "workflow_run.head_sha", value }) if value == bad
                ),
                "{bad:?} must be refused"
            );
        }
    }

    #[test]
    fn a_github_sha_that_is_not_a_commit_name_is_refused() {
        let mut tag = env("push", "refs/tags/v0.2.0");
        tag.sha = "HEAD".to_owned();
        let found = source(&tag, &push("refs/tags/v0.2.0", false));
        assert!(matches!(
            found,
            Err(Error::BadSha {
                field: "GITHUB_SHA",
                ..
            })
        ));
    }

    #[test]
    fn a_workflow_run_event_without_a_run_is_refused() {
        let found = source(
            &env("workflow_run", "refs/heads/main"),
            r#"{"action":"completed"}"#,
        );
        assert!(matches!(found, Err(Error::EventJson { .. })));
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
        for name in ["pull_request", "pull_request_target", "schedule", ""] {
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
