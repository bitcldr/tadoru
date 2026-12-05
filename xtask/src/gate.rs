//! The gate rules that read GitHub: that CI passed for the commit, the version of a tag, the order
//! of tags and where the notes start. Each takes the parsed answers of `gh api`. The grammar and
//! the order of versions come from `tadoru_core`.

use serde::Deserialize;
use tadoru_core::{ReleaseTagProblem, Version, VersionProblem};

use crate::error::Error;
use crate::event::{CI_WORKFLOW, Sha};

/// The job of `ci.yml` that needs every other job. The gate reads no other job name.
pub const CI_JOB: &str = "ci passed";

/// A run of a workflow, as `actions/runs` gives it.
#[derive(Debug, Deserialize)]
pub struct CiRun {
    pub id: u64,
    pub event: String,
    pub path: String,
    pub head_sha: String,
    /// None while the run has not ended.
    pub conclusion: Option<String>,
}

/// A job of a run, as `actions/runs/{id}/jobs` gives it: the latest attempt of each.
#[derive(Debug, Deserialize)]
pub struct Job {
    pub name: String,
    pub conclusion: Option<String>,
}

/// A release, as `releases` gives it, drafts included.
#[derive(Debug, Deserialize)]
pub struct GhRelease {
    pub tag_name: String,
    pub draft: bool,
    pub prerelease: bool,
}

/// A git tag, as `tags` gives it.
#[derive(Debug, Deserialize)]
pub struct Tag {
    pub name: String,
}

impl AsRef<str> for Tag {
    fn as_ref(&self) -> &str {
        &self.name
    }
}

/// `run` is a passing push run of `ci.yml` for `sha`, and its one job `ci passed` succeeded.
pub fn ci_passed(sha: &Sha, run: &CiRun, jobs: &[Job]) -> Result<(), Error> {
    if run.path != CI_WORKFLOW {
        return Err(Error::RunOtherWorkflow {
            path: run.path.clone(),
        });
    }
    if run.event != "push" {
        return Err(Error::RunNotPush {
            event: run.event.clone(),
        });
    }
    if run.head_sha != sha.as_str() {
        return Err(Error::CiOtherCommit {
            run: run.id,
            head_sha: run.head_sha.clone(),
            sha: sha.as_str().to_owned(),
        });
    }
    match run.conclusion.as_deref() {
        Some("success") => {}
        None => return Err(Error::CiRunning { run: run.id }),
        Some(other) => {
            return Err(Error::CiRunNotPassed {
                run: run.id,
                conclusion: other.to_owned(),
            });
        }
    }
    let mut named = jobs.iter().filter(|job| job.name == CI_JOB);
    let job = named.next().ok_or(Error::CiJobMissing { run: run.id })?;
    if named.next().is_some() {
        return Err(Error::CiJobTwice { run: run.id });
    }
    match job.conclusion.as_deref() {
        Some("success") => Ok(()),
        other => Err(Error::CiJobNotPassed {
            run: run.id,
            conclusion: other.unwrap_or_default().to_owned(),
            advice: if other == Some("skipped") {
                "re-run all jobs of that run"
            } else {
                "re-run the failed jobs of that run"
            },
        }),
    }
}

/// The version of the release tag `v` and `declared`, the version of Cargo.toml. The tag is one of
/// the forms of `tadoru_core::RELEASE_TAG_FORMS`, with no build metadata.
pub fn release_version(declared: &str) -> Result<Version, Error> {
    let tag = format!("v{declared}");
    Version::parse_release_tag(&tag).map_err(|problem| Error::TagForm {
        tag: tag.clone(),
        detail: match problem {
            ReleaseTagProblem::Grammar(VersionProblem::BuildMetadata) => {
                "it holds build metadata after +".to_owned()
            }
            other => other.to_string(),
        },
    })
}

/// The version of a tag run. The tag is `v` and the Cargo version, byte for byte, and one of
/// the release forms.
pub fn tag_version(tag: &str, declared: &str) -> Result<Version, Error> {
    if tag.strip_prefix('v') != Some(declared) {
        return Err(Error::TagNotCargo {
            tag: tag.to_owned(),
            declared: declared.to_owned(),
        });
    }
    release_version(declared)
}

/// No published release has a tag outside the release forms, such as a build of main of before.
/// GitHub can start the notes of a release at any published release where it picks the start
/// itself, and such a release sorts among the release tags in ways that the order rule and the
/// update check do not read. A draft does not count: GitHub never starts notes at one.
pub fn only_release_tags(releases: &[GhRelease]) -> Result<(), Error> {
    let foreign: Vec<&str> = releases
        .iter()
        .filter(|release| !release.draft && release_tag(&release.tag_name).is_none())
        .map(|release| release.tag_name.as_str())
        .collect();
    if foreign.is_empty() {
        Ok(())
    } else {
        Err(Error::ForeignReleases {
            tags: foreign.join(", "),
        })
    }
}

/// The version of `name` where it is a release tag, and none for any other tag, such as a tag of
/// a build of main from before releases came from tags alone.
fn release_tag(name: &str) -> Option<Version> {
    release_version(name.strip_prefix('v')?).ok()
}

/// `version` ranks above every other release tag, with a release or without. A tag that is not a
/// release tag does not count.
pub fn order(version: &Version, tags: &[impl AsRef<str>]) -> Result<(), Error> {
    let own = format!("v{version}");
    for name in tags.iter().map(AsRef::as_ref).filter(|name| *name != own) {
        let Some(other) = release_tag(name) else {
            continue;
        };
        if other >= *version {
            return Err(Error::Order {
                version: version.to_string(),
                tag: name.to_owned(),
            });
        }
    }
    Ok(())
}

/// The tag of the newest published release below `version`, where the notes start. A stable version
/// counts stable releases alone, and a pre-release counts any. A release is a pre-release where its
/// flag or its version says so. A release whose tag is not a release tag does not count, and
/// `only_release_tags` keeps such a published release out of the repository before a plan. None
/// where no release of the channel is below: GitHub then picks the start itself among the published
/// releases, which are all of the release forms, and with none it takes the whole history.
pub fn notes_base<'a>(version: &Version, releases: &'a [GhRelease]) -> Option<&'a str> {
    releases
        .iter()
        .filter(|release| !release.draft)
        .filter_map(|release| Some((release_tag(&release.tag_name)?, release)))
        .filter(|(other, release)| {
            let pre = release.prerelease || other.prerelease();
            other < version && (version.prerelease() || !pre)
        })
        .max_by(|(one, _), (two, _)| one.cmp(two))
        .map(|(_, release)| release.tag_name.as_str())
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use serde_json::{Value, json};

    use super::*;

    const SHA: &str = "0123456789abcdef0123456789abcdef01234567";
    const OTHER: &str = "fedcba9876543210fedcba9876543210fedcba98";

    /// A passing push run 7 of CI for `SHA`, with `field` set to `value`, and its jobs: a job
    /// `test` and each of `ci_jobs`.
    fn ci(field: &str, value: Value, ci_jobs: &[Value]) -> Result<(), Error> {
        let mut run = json!({
            "id": 7, "event": "push", "path": ".github/workflows/ci.yml",
            "head_sha": SHA, "conclusion": "success", "head_branch": "main"
        });
        run[field] = value;
        let run: CiRun = serde_json::from_value(run).expect("run");
        let mut jobs = vec![json!({ "name": "test", "conclusion": "success" })];
        jobs.extend_from_slice(ci_jobs);
        let jobs: Vec<Job> = serde_json::from_value(Value::Array(jobs)).expect("jobs");
        ci_passed(&Sha::read("GITHUB_SHA", SHA).expect("sha"), &run, &jobs)
    }

    fn ci_job(conclusion: &str) -> Value {
        json!({ "name": "ci passed", "conclusion": conclusion })
    }

    fn passing(field: &str, value: Value) -> Result<(), Error> {
        ci(field, value, &[ci_job("success")])
    }

    #[test]
    fn a_ci_run_whose_job_ci_passed_passed_releases() {
        assert!(passing("id", json!(7)).is_ok());
    }

    #[test]
    fn a_ci_run_whose_job_ci_passed_failed_is_refused() {
        for (conclusion, advice) in [("failure", "failed jobs"), ("skipped", "all jobs")] {
            let found = ci("id", json!(7), &[ci_job(conclusion)]);
            assert!(
                matches!(&found, Err(Error::CiJobNotPassed { run: 7, conclusion: c, advice: a })
                    if c == conclusion && a.contains(advice)),
                "{conclusion}: {found:?}"
            );
        }
    }

    #[test]
    fn a_ci_run_without_the_job_ci_passed_or_with_two_is_refused() {
        let missing = ci("id", json!(7), &[]);
        assert!(matches!(missing, Err(Error::CiJobMissing { run: 7 })));
        let twice = ci("id", json!(7), &[ci_job("success"), ci_job("skipped")]);
        assert!(matches!(twice, Err(Error::CiJobTwice { run: 7 })));
    }

    #[test]
    fn a_ci_run_of_another_commit_is_refused() {
        let found = passing("head_sha", json!(OTHER));
        assert!(matches!(found, Err(Error::CiOtherCommit { head_sha, .. }) if head_sha == OTHER));
    }

    #[test]
    fn a_ci_run_of_another_workflow_or_event_is_refused() {
        let path = passing("path", json!(".github/workflows/other.yml"));
        assert!(matches!(path, Err(Error::RunOtherWorkflow { .. })));
        let event = passing("event", json!("pull_request"));
        assert!(matches!(event, Err(Error::RunNotPush { event }) if event == "pull_request"));
    }

    #[test]
    fn a_ci_run_that_did_not_pass_or_has_not_ended_is_refused() {
        let cancelled = passing("conclusion", json!("cancelled"));
        assert!(matches!(
            cancelled,
            Err(Error::CiRunNotPassed { run: 7, conclusion }) if conclusion == "cancelled"
        ));
        let running = passing("conclusion", Value::Null);
        assert!(matches!(running, Err(Error::CiRunning { run: 7 })));
    }

    #[test]
    fn a_release_tag_is_alpha_beta_rc_or_final_with_n_from_1() {
        for declared in [
            "0.1.0-alpha.1",
            "0.1.0-beta.2",
            "0.1.0-rc.10",
            "0.1.0",
            "1.20.3",
            "0.1.0-alpha.1234567890123456789",
        ] {
            let found = release_version(declared).expect(declared);
            assert_eq!(found.to_string(), declared);
        }
        for declared in [
            "0.1.0-dev.5",
            "0.1.0-foo",
            "0.1.0-foo.1",
            "0.1.0-alpha",
            "0.1.0-alpha.0",
            "0.1.0-alpha.01",
            "0.1.0-alpha.1.2",
            "0.1.0-alpha.1.dev.5",
            "0.1.0-alpha.",
            "0.1.0-alpha.x",
            "0.1.0-Alpha.1",
            "0.1.0-rc-1",
            "0.1.0-alpha.12345678901234567890",
            "0.1.0+build.1",
            "0.1.0-alpha.1+build.1",
            "01.1.0",
            "0.1",
            "",
        ] {
            let found = release_version(declared);
            assert!(
                matches!(&found, Err(Error::TagForm { tag, .. }) if *tag == format!("v{declared}")),
                "{declared:?}: {found:?}"
            );
            let text = found.expect_err("refused").to_string();
            assert!(text.contains(tadoru_core::RELEASE_TAG_FORMS), "{text}");
        }
    }

    #[test]
    fn a_tag_is_the_cargo_version_and_a_release_tag() {
        let rc = tag_version("v0.2.0-rc.1", "0.2.0-rc.1").expect("rc");
        assert_eq!(rc, version("0.2.0-rc.1"));
        let dev = tag_version("v0.2.0-dev.5", "0.2.0-dev.5");
        assert!(matches!(dev, Err(Error::TagForm { tag, .. }) if tag == "v0.2.0-dev.5"));
        let other = tag_version("v0.2.1", "0.2.0");
        assert!(matches!(other, Err(Error::TagNotCargo { tag, .. }) if tag == "v0.2.1"));
        // Byte for byte: the same version written otherwise is another tag.
        let metadata = tag_version("v0.2.0", "0.2.0+build.1");
        assert!(matches!(metadata, Err(Error::TagNotCargo { .. })));
    }

    fn version(text: &str) -> Version {
        Version::parse(text).expect("version")
    }

    fn tags(names: &[&str]) -> Vec<Tag> {
        let names = names.iter().map(|name| json!({ "name": name })).collect();
        serde_json::from_value(Value::Array(names)).expect("tags")
    }

    #[test]
    fn a_tag_below_an_earlier_release_tag_is_refused() {
        let tags = tags(&["v0.1.0", "v0.2.0-alpha.1", "v0.2.0-beta.1"]);
        assert!(order(&version("0.2.0-beta.2"), &tags).is_ok());
        assert!(order(&version("0.2.0"), &tags).is_ok());
        // Its own tag does not count.
        assert!(order(&version("0.2.0-beta.1"), &tags).is_ok());
        let found = order(&version("0.2.0-alpha.2"), &tags);
        assert!(matches!(found, Err(Error::Order { tag, .. }) if tag == "v0.2.0-beta.1"));
        let found = order(
            &version("0.1.0"),
            &[Tag {
                name: "v0.1.1".to_owned(),
            }],
        );
        assert!(matches!(found, Err(Error::Order { tag, .. }) if tag == "v0.1.1"));
    }

    #[test]
    fn a_tag_that_is_not_a_release_tag_does_not_count_for_the_order() {
        // By SemVer, 0.2.0-dev.60 comes after 0.2.0-beta.1, since dev sorts after beta. An old tag
        // of a build of main never blocks a release.
        let names = [
            "v0.1.0",
            "v0.2.0-dev.60",
            "v0.3.0-dev.1",
            "v9.0.0-foo.1",
            "nightly",
        ];
        assert!(order(&version("0.2.0-beta.1"), &tags(&names)).is_ok());
        assert!(order(&version("0.2.0-alpha.1"), &tags(&names)).is_ok());
    }

    fn releases(list: &[(&str, bool, bool)]) -> Vec<GhRelease> {
        let list = list
            .iter()
            .map(|(tag, draft, prerelease)| {
                json!({ "tag_name": tag, "draft": draft, "prerelease": prerelease })
            })
            .collect();
        serde_json::from_value(Value::Array(list)).expect("releases")
    }

    #[test]
    fn the_notes_start_at_the_newest_release_below_of_the_channel() {
        let list = releases(&[
            ("v0.1.0", false, false),
            ("v0.1.5", true, false),
            ("v0.1.7", false, true),
            ("v0.2.0-beta.1", false, true),
            ("v0.2.0-rc.1", true, true),
            ("v0.2.0-dev.5", false, true),
            ("v0.2.0", false, false),
            ("v0.3.0", false, false),
        ]);
        // v0.1.7 looks stable, and its flag marks it a pre-release. v0.2.0 is the version itself.
        assert_eq!(notes_base(&version("0.2.0"), &list), Some("v0.1.0"));
        assert_eq!(
            notes_base(&version("0.2.0-beta.2"), &list),
            Some("v0.2.0-beta.1")
        );
        // The draft of rc.1 does not count, and neither does the tag of a build of main.
        assert_eq!(
            notes_base(&version("0.2.0-rc.2"), &list),
            Some("v0.2.0-beta.1")
        );
        // The control: with its flag false, v0.1.7 is stable.
        let flag_off = releases(&[("v0.1.0", false, false), ("v0.1.7", false, false)]);
        assert_eq!(notes_base(&version("0.2.0"), &flag_off), Some("v0.1.7"));
    }

    #[test]
    fn a_published_release_of_another_form_stops_the_plan() {
        let list = releases(&[
            ("v0.1.0-dev.50", false, true),
            ("v0.1.0-alpha.1", false, true),
            ("v0.1.0-dev.51", true, true),
            ("v0.1.0-foo", false, true),
        ]);
        let found = only_release_tags(&list);
        assert!(
            matches!(&found, Err(Error::ForeignReleases { tags }) if tags == "v0.1.0-dev.50, v0.1.0-foo"),
            "{found:?}"
        );
        let text = found.expect_err("refused").to_string();
        assert!(text.contains("delete"), "{text}");
        // The control: a draft of another form, and releases of the forms, pass.
        assert!(only_release_tags(&list[1..3]).is_ok());
    }

    #[test]
    fn with_no_release_below_the_notes_take_the_whole_history() {
        assert_eq!(notes_base(&version("0.1.0"), &[]), None);
        let list = releases(&[("v0.1.0-dev.3", false, true)]);
        assert_eq!(notes_base(&version("0.1.0"), &list), None);
        assert_eq!(notes_base(&version("0.1.0-rc.1"), &list), None);
    }
}
