//! The gate rules that read GitHub: G5 (CI passed for the commit), the choice of G8 (the newest
//! dev release), V3 and V4 (the version of a tag), V5 (the order of tags) and V6 (where the notes
//! start), of `docs/18-ops-polish/01-packaging-final.md`. Each takes the parsed answers of
//! `gh api`, and `checkout.rs` holds the git part of G8. The version rules come from `tadoru_core`.

use serde::Deserialize;
use tadoru_core::Version;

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

/// G5: `run` is a passing push run of `ci.yml` for `sha`, and its one job `ci passed` succeeded.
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

/// P1: the N of a dev version tag, whose last two pre-release identifiers are `dev` and a number.
/// Any other tag gives none.
pub fn dev_number(tag: &str) -> Option<u64> {
    Version::parse_tag(tag).ok()?;
    // No number of `MAJOR.MINOR.PATCH` holds a `-`, so the first one starts the pre-release part.
    let (_, pre) = tag.split_once('-')?;
    let mut identifiers = pre.rsplit('.');
    let number = identifiers.next()?;
    if identifiers.next()? != "dev" {
        return None;
    }
    number.parse().ok()
}

/// V3 and V4: the version of a tag run. The tag is `v` and the Cargo version, byte for byte, and
/// is not a dev version.
pub fn tag_version(tag: &str, declared: &str) -> Result<Version, Error> {
    if tag.strip_prefix('v') != Some(declared) {
        return Err(Error::TagNotCargo {
            tag: tag.to_owned(),
            declared: declared.to_owned(),
        });
    }
    if dev_number(tag).is_some() {
        return Err(Error::DevTag {
            tag: tag.to_owned(),
        });
    }
    Ok(Version::parse_tag(tag)?)
}

/// G8, the choice: the tag of the published dev release with the highest N, of releases given as
/// their tag and whether they are drafts. A draft does not count.
pub fn newest_dev<'a>(releases: impl IntoIterator<Item = (&'a str, bool)>) -> Option<&'a str> {
    releases
        .into_iter()
        .filter(|(_, draft)| !draft)
        .filter_map(|(tag, _)| Some((dev_number(tag)?, tag)))
        .max_by_key(|(number, _)| *number)
        .map(|(_, tag)| tag)
}

/// The number of dev releases that pruning keeps (P2).
pub const KEPT_DEV_RELEASES: usize = 20;

/// P2, the floor: the lowest N of the 20 published dev releases with the highest N, of releases
/// given as their tag and whether they are drafts. With fewer than 20 there is none: nothing was
/// pruned yet.
pub fn floor<'a>(releases: impl IntoIterator<Item = (&'a str, bool)>) -> Option<u64> {
    let mut numbers: Vec<u64> = releases
        .into_iter()
        .filter(|(_, draft)| !draft)
        .filter_map(|(tag, _)| dev_number(tag))
        .collect();
    numbers.sort_unstable_by(|one, two| two.cmp(one));
    numbers.get(KEPT_DEV_RELEASES - 1).copied()
}

/// V5: `version` ranks above every other tag that is a version and not a dev version, with a
/// release or without. A dev tag does not count, so a build of main never blocks a tag.
pub fn order(version: &Version, tags: &[impl AsRef<str>]) -> Result<(), Error> {
    let own = format!("v{version}");
    for name in tags.iter().map(AsRef::as_ref).filter(|name| *name != own) {
        if dev_number(name).is_some() {
            continue;
        }
        let Ok(other) = Version::parse_tag(name) else {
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

/// V6: the tag of the newest published release below `version`, where the notes start. A stable
/// version counts stable releases alone, and a pre-release counts any. A release is a pre-release
/// where its flag or its version says so. None means the whole history.
pub fn notes_base<'a>(version: &Version, releases: &'a [GhRelease]) -> Option<&'a str> {
    releases
        .iter()
        .filter(|release| !release.draft)
        .filter_map(|release| Some((Version::parse_tag(&release.tag_name).ok()?, release)))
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
    use tadoru_core::dev_version;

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
    fn a_dev_tag_ends_in_the_identifiers_dev_and_a_number() {
        for (tag, number) in [
            ("v0.1.0-dev.42", Some(42)),
            ("v3.0.0-alpha.2.dev.42", Some(42)),
            ("v0.2.0-dev.5", Some(5)),
            ("v0.2.0-rc-dev.1", None),
            ("v0.1.0-predev.5", None),
            ("v0.1.0-dev.042", None),
            ("v0.1.0-dev.5.1", None),
            ("v0.1.0-dev", None),
            ("v0.1.0", None),
        ] {
            assert_eq!(dev_number(tag), number, "{tag}");
        }
    }

    #[test]
    fn a_tag_is_the_cargo_version_and_not_a_dev_version() {
        let rc = tag_version("v0.2.0-rc-dev.1", "0.2.0-rc-dev.1").expect("not a dev version");
        assert_eq!(rc, version("0.2.0-rc-dev.1"));
        let dev = tag_version("v0.2.0-dev.5", "0.2.0-dev.5");
        assert!(matches!(dev, Err(Error::DevTag { tag }) if tag == "v0.2.0-dev.5"));
        let other = tag_version("v0.2.1", "0.2.0");
        assert!(matches!(other, Err(Error::TagNotCargo { tag, .. }) if tag == "v0.2.1"));
    }

    fn version(text: &str) -> Version {
        Version::parse(text).expect("version")
    }

    fn tags(names: &[&str]) -> Vec<Tag> {
        let names = names.iter().map(|name| json!({ "name": name })).collect();
        serde_json::from_value(Value::Array(names)).expect("tags")
    }

    #[test]
    fn a_dev_build_after_its_stable_tag_is_refused() {
        let tags = tags(&["v0.1.0", "v0.2.0", "v0.2.0-dev.60"]);
        let dev = version(&dev_version("0.2.0", "61").expect("dev"));
        let found = order(&dev, &tags);
        assert!(matches!(found, Err(Error::Order { tag, .. }) if tag == "v0.2.0"));
        let raised = version(&dev_version("0.2.1", "62").expect("dev"));
        assert!(order(&raised, &tags).is_ok());
    }

    #[test]
    fn a_tag_after_many_dev_builds_releases() {
        let mut names: Vec<String> = (1..=60).map(|n| format!("v0.3.0-dev.{n}")).collect();
        names.extend(["v0.1.0", "v0.2.0-alpha.2", "v0.2.0-alpha.2.dev.42"].map(str::to_owned));
        let names: Vec<&str> = names.iter().map(String::as_str).collect();
        assert!(order(&version("0.2.0-alpha.2"), &tags(&names)).is_ok());
        assert!(order(&version("0.2.0"), &tags(&names)).is_ok());
        // An earlier tag of a higher version still blocks it.
        let found = order(&version("0.2.0"), &tags(&["v0.2.1"]));
        assert!(matches!(found, Err(Error::Order { tag, .. }) if tag == "v0.2.1"));
    }

    #[test]
    fn a_beta_after_dev_60_releases() {
        // By SemVer, 0.2.0-beta.1 comes before 0.2.0-dev.60, since beta sorts before dev.
        let tags = tags(&["v0.1.0", "v0.2.0-dev.60", "v0.2.0-beta.1"]);
        assert!(order(&version("0.2.0-beta.1"), &tags).is_ok());
        let dev = version(&dev_version("0.2.0-beta.1", "61").expect("dev"));
        assert!(order(&dev, &tags).is_ok());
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
    fn the_newest_dev_release_has_the_highest_n_and_is_published() {
        let list = releases(&[
            ("v0.1.0-dev.9", false, true),
            ("v3.0.0-alpha.2.dev.10", false, true),
            ("v0.1.0-dev.11", true, true),
            ("v0.2.0", false, false),
        ]);
        let pairs = |list: &[GhRelease]| -> Vec<(String, bool)> {
            list.iter().map(|r| (r.tag_name.clone(), r.draft)).collect()
        };
        let all = pairs(&list);
        let found = newest_dev(all.iter().map(|(tag, draft)| (tag.as_str(), *draft)));
        assert_eq!(found, Some("v3.0.0-alpha.2.dev.10"));
        let rest = pairs(&list[2..]);
        assert_eq!(
            newest_dev(rest.iter().map(|(tag, draft)| (tag.as_str(), *draft))),
            None
        );
    }

    #[test]
    fn the_floor_is_the_lowest_of_the_20_highest_published_dev_releases() {
        let dev = |n: u64| format!("v0.1.0-dev.{n}");
        // 19 published dev releases, out of order, among others that do not count.
        let mut tags: Vec<(String, bool)> = (31..=49).rev().map(|n| (dev(n), false)).collect();
        tags.extend([
            ("v0.1.0".to_owned(), false),
            ("v0.2.0-rc.1".to_owned(), false),
            ("v0.2.0-alpha.1".to_owned(), false),
            (dev(80), true),
            (dev(5), true),
        ]);
        let floor_of = |tags: &[(String, bool)]| floor(tags.iter().map(|(t, d)| (t.as_str(), *d)));
        assert_eq!(
            floor_of(&tags),
            None,
            "19 published, and drafts do not count"
        );
        tags.insert(7, (dev(12), false));
        assert_eq!(floor_of(&tags), Some(12), "20: the lowest of them");
        tags.insert(3, (dev(30), false));
        assert_eq!(floor_of(&tags), Some(30), "21: the lowest drops out");
        // Past 100 items, in no order: the 20 highest are 111 to 130.
        let many: Vec<(String, bool)> = (1..=130).map(|n| (dev((n * 47) % 131), false)).collect();
        assert_eq!(floor_of(&many), Some(111));
        // The run number decides, not SemVer: 0.2.0-beta.1.dev.61 sorts below 0.2.0-dev.41.
        let mut mixed: Vec<(String, bool)> = (41..=60)
            .map(|n| (format!("v0.2.0-dev.{n}"), false))
            .collect();
        mixed.push(("v0.2.0-beta.1.dev.61".to_owned(), false));
        assert_eq!(floor_of(&mixed), Some(42));
        let newest = newest_dev(mixed.iter().map(|(tag, draft)| (tag.as_str(), *draft)));
        assert_eq!(newest, Some("v0.2.0-beta.1.dev.61"));
    }

    #[test]
    fn the_notes_start_at_the_newest_release_below_of_the_channel() {
        let list = releases(&[
            ("v0.1.0", false, false),
            ("v0.1.5", true, false),
            ("v0.1.7", false, true),
            ("v0.2.0-beta.1", false, true),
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
        let dev = version(&dev_version("0.2.0", "6").expect("dev"));
        assert_eq!(notes_base(&dev, &list), Some("v0.2.0-dev.5"));
        // The control: with its flag false, v0.1.7 is stable.
        let flag_off = releases(&[("v0.1.0", false, false), ("v0.1.7", false, false)]);
        assert_eq!(notes_base(&version("0.2.0"), &flag_off), Some("v0.1.7"));
    }

    #[test]
    fn with_no_release_below_the_notes_take_the_whole_history() {
        assert_eq!(notes_base(&version("0.1.0"), &[]), None);
        let list = releases(&[("v0.1.0-dev.3", false, true)]);
        assert_eq!(notes_base(&version("0.1.0"), &list), None);
    }
}
