//! The deletions of pruning, P4 and P5 of "Pruning" in `docs/18-ops-polish/01-packaging-final.md`.
//! Per version: the release is read by its ID and must be the published release of the list;
//! then the image, the release and the tag go, in that order. Right before each deletion, its
//! object is read again by its ID. An object that reads as missing counts as done, with no write.
//! A deletion runs once: one that fails, or whose answer is lost, stops the run after a read that
//! says what GitHub holds, as a write of publication does.

use std::time::{Duration, Instant};

use serde::Deserialize;
use serde::de::DeserializeOwned;

use super::flow::Verified;
use super::write::{JSON_WRITE, Sent};
use super::{Budget, Miss, Reader};
use crate::error::Error;
use crate::event::Sha;
use crate::pruning::{Doomed, ImageVersion, PackageVersionId, choose};
use crate::publication::ReleaseId;

/// The words of GitHub that refuse to delete a public package version with more than 5000
/// downloads. That version stays, and pruning goes on with the next one.
pub const DOWNLOAD_LIMIT: &str = "more than 5000 downloads";

/// The image package on GitHub: the API path of a package of a user or of an organization.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Package {
    path: String,
}

/// How a version that pruning took on ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Fate {
    /// Its image, its release and its tag are gone.
    Pruned,
    Kept(Kept),
}

/// Why a version that pruning took on stays.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kept {
    /// Its release was gone before pruning read it: what is left of it stays.
    ReleaseGone,
    /// GitHub refuses to delete its image for its downloads: the whole version stays. No state
    /// keeps this between runs, so each run tries the image again, and such a version takes one
    /// place of the 50 in every run until GitHub support deletes it.
    DownloadLimit,
}

/// A git tag read by its name.
#[derive(Debug, Deserialize)]
struct TagRef {
    #[serde(rename = "ref")]
    name: String,
    object: TagObject,
}

#[derive(Debug, Deserialize)]
struct TagObject {
    sha: String,
    #[serde(rename = "type")]
    kind: String,
}

impl Reader<'_, '_> {
    /// P5: the image package of the plan, under `users/` or `orgs/` as the owner of the
    /// repository is, and linked to no other repository. A package that another repository is
    /// linked to is not this repository's to prune. The answer to the `GITHUB_TOKEN` of a run
    /// names no repository at all (task 23), and that token reads a private package only where the
    /// maintainer gave this repository access, so a missing link counts as this repository.
    pub fn package(&mut self) -> Result<Package, Error> {
        #[derive(Deserialize)]
        struct Owner {
            login: String,
            #[serde(rename = "type")]
            kind: String,
        }
        #[derive(Deserialize)]
        struct Linked {
            repository: Option<String>,
        }
        let refused = |detail: String| Error::PrunePackage { detail };
        let image = self.plan.image.as_str();
        let (owner, name) = image
            .strip_prefix("ghcr.io/")
            .and_then(|rest| rest.split_once('/'))
            .ok_or_else(|| refused(format!("the image {image} is not ghcr.io/<owner>/<name>")))?;
        let endpoint = format!("repos/{}", self.repository);
        let filter = "{login: .owner.login, type: .owner.type}";
        let args = super::gh_args(false, &endpoint, filter);
        let what = format!("the owner of {}", self.repository);
        let length = self.budget.first;
        let found: Owner =
            self.until(length, |reader, until| reader.gh_one(until, &what, &args))?;
        if found.login.to_ascii_lowercase() != owner {
            return Err(refused(format!(
                "the repository belongs to {}, and the image to {owner}",
                found.login
            )));
        }
        let kind = match found.kind.as_str() {
            "User" => "users",
            "Organization" => "orgs",
            other => return Err(refused(format!("the owner {owner} is of the type {other}"))),
        };
        let package = Package {
            path: format!("{kind}/{owner}/packages/container/{name}"),
        };
        let what = format!("the package {image}");
        let args = super::gh_args(false, &package.path, "{repository: .repository.full_name}");
        let linked: Linked =
            self.until(length, |reader, until| reader.gh_one(until, &what, &args))?;
        match linked.repository {
            Some(linked) if !linked.eq_ignore_ascii_case(self.repository) => Err(refused(format!(
                "the package {image} is linked to {linked}"
            ))),
            Some(_) | None => Ok(package),
        }
    }

    /// Every active version of the image package, with its tags.
    pub fn image_versions(&mut self, package: &Package) -> Result<Vec<ImageVersion>, Error> {
        let endpoint = format!("{}/versions?per_page=100&state=active", package.path);
        let filter = ".[] | {id, name, tags: .metadata.container.tags}";
        let args = super::gh_args(true, &endpoint, filter);
        let length = self.budget.first;
        self.until(length, |reader, until| {
            reader.gh(until, "the versions of the image", &args, super::LIST)
        })
    }

    /// Deletes the dev version `doomed`, below `floor`: its release is read by its ID first, and
    /// must be its published release. Then its image, its release and its tag go (P4).
    pub fn prune_version(
        &mut self,
        package: &Package,
        doomed: &Doomed,
        floor: u64,
    ) -> Result<Fate, Error> {
        let tag = doomed.tag.as_str();
        let below = crate::gate::dev_number(tag).is_some_and(|number| number < floor);
        if !below || tag == self.plan.tag {
            return Err(Error::Internal {
                detail: format!("pruning was asked to delete {tag}, below no floor of {floor}"),
            });
        }
        if self.published(doomed)?.is_none() {
            return Ok(Fate::Kept(Kept::ReleaseGone));
        }
        if let Some((id, digest)) = &doomed.image {
            let version = &tag[1..];
            let endpoint = format!("{}/versions/{id}", package.path);
            let step = format!("delete the image version {id} of {version}");
            if let Some(found) = self.image_version(package, *id)? {
                if found.name != *digest || found.tags != [version] {
                    return Err(Error::PruneStale {
                        tag: tag.to_owned(),
                        detail: format!(
                            "the image version {id} is now {} with the tags {:?}",
                            found.name, found.tags
                        ),
                    });
                }
                let sent = self.delete(endpoint.clone())?;
                if matches!(&sent, Sent::Failed(answer) if answer.contains(DOWNLOAD_LIMIT))
                    && self.image_version(package, *id)?.is_some()
                {
                    return Ok(Fate::Kept(Kept::DownloadLimit));
                }
                self.settle(&step, &endpoint, sent)?;
            }
        }
        // The release again, right before its deletion: gone now, it went by another hand.
        if self.published(doomed)?.is_none() {
            return Err(Error::PruneStale {
                tag: tag.to_owned(),
                detail: format!("the release {} went during pruning", doomed.release),
            });
        }
        {
            let endpoint = format!("repos/{}/releases/{}", self.repository, doomed.release);
            let step = format!("delete the release {} of {tag}", doomed.release);
            let sent = self.delete(endpoint.clone())?;
            self.settle(&step, &endpoint, sent)?;
        }
        if let Some(commit) = &doomed.commit {
            self.delete_tag(tag, commit, doomed.release)?;
        }
        Ok(Fate::Pruned)
    }

    /// The release of `doomed`, read by its ID, where it is still its published release. None
    /// where it is gone; any other release stops the run.
    fn published(&mut self, doomed: &Doomed) -> Result<Option<ReleaseId>, Error> {
        let id = doomed.release;
        let found = match self.release(id) {
            Ok(found) => found.release,
            Err(Error::GithubNotFound { .. }) => return Ok(None),
            Err(error) => return Err(error),
        };
        let stale = |detail: String| {
            Err(Error::PruneStale {
                tag: doomed.tag.clone(),
                detail,
            })
        };
        if found.id != id {
            return stale(format!("GitHub gave the release {} for {id}", found.id));
        }
        if found.tag_name != doomed.tag {
            return stale(format!("the release {id} is of the tag {}", found.tag_name));
        }
        if found.draft {
            return stale(format!("the release {id} is a draft"));
        }
        Ok(Some(id))
    }

    /// The image version `id`, or none where it is gone.
    fn image_version(
        &mut self,
        package: &Package,
        id: PackageVersionId,
    ) -> Result<Option<ImageVersion>, Error> {
        let endpoint = format!("{}/versions/{id}", package.path);
        let args = super::gh_args(
            false,
            &endpoint,
            "{id, name, tags: .metadata.container.tags}",
        );
        self.find(&format!("the image version {id}"), &args)
    }

    /// The tag `tag` goes where no published release holds it and it is the lightweight tag of
    /// `commit`. Publication makes lightweight tags alone, so an annotated one stops the run.
    fn delete_tag(&mut self, tag: &str, commit: &Sha, deleted: ReleaseId) -> Result<(), Error> {
        #[derive(Deserialize)]
        struct Found {
            id: ReleaseId,
        }
        let stale = |detail: String| {
            Err(Error::PruneStale {
                tag: tag.to_owned(),
                detail,
            })
        };
        // The read by tag may still give the release just deleted: it is read again while the
        // phase lasts. Another release stops the run at once.
        let endpoint = format!("repos/{}/releases/tags/{tag}", self.repository);
        let args = super::gh_args(false, &endpoint, "{id}");
        let what = format!("the release of the tag {tag}");
        let length = self.budget.settle;
        let seconds = length.as_secs();
        let held = self.until(length, |reader, until| {
            match reader.found::<Found>(until, &what, &args)? {
                None => Ok(None),
                Some(found) if found.id == deleted => Err(Miss::Again(Error::Unsettled {
                    reason: format!("the end of the release {deleted}"),
                    seconds,
                })),
                Some(found) => Ok(Some(found.id)),
            }
        });
        match held {
            Ok(None) => {}
            Ok(Some(id)) => return stale(format!("the published release {id} holds the tag")),
            Err(Error::Unsettled { .. }) => {
                return stale(format!(
                    "after {seconds} s the read by tag still gives the deleted release {deleted}"
                ));
            }
            Err(error) => return Err(error),
        }
        let endpoint = format!("repos/{}/git/ref/tags/{tag}", self.repository);
        let filter = "{ref, object: {sha: .object.sha, type: .object.type}}";
        let args = super::gh_args(false, &endpoint, filter);
        let Some(found) = self.find::<TagRef>(&format!("the tag {tag}"), &args)? else {
            return Ok(());
        };
        if found.name != format!("refs/tags/{tag}") {
            return stale(format!("GitHub gave the ref {}", found.name));
        }
        if found.object.kind != "commit" {
            return stale(format!(
                "it is an annotated tag ({}), and publication makes lightweight tags alone",
                found.object.kind
            ));
        }
        if found.object.sha != commit.as_str() {
            return stale(format!(
                "it is at {}, and the list of tags gave {}",
                found.object.sha,
                commit.as_str()
            ));
        }
        let step = format!("delete the tag {tag}");
        let sent = self.delete(format!("repos/{}/git/refs/tags/{tag}", self.repository))?;
        self.settle(&step, &endpoint, sent)
    }

    /// One value read from `args` while the phase of a read after a write lasts, or none where
    /// GitHub answers 404.
    fn find<T: DeserializeOwned>(
        &mut self,
        what: &str,
        args: &[String],
    ) -> Result<Option<T>, Error> {
        let length = self.budget.settle;
        self.until(length, |reader, until| reader.found(until, what, args))
    }

    fn found<T: DeserializeOwned>(
        &mut self,
        until: Instant,
        what: &str,
        args: &[String],
    ) -> Result<Option<T>, Miss> {
        match self.gh_one(until, what, args) {
            Ok(found) => Ok(Some(found)),
            Err(Miss::Stop(Error::GithubNotFound { .. })) => Ok(None),
            Err(miss) => Err(miss),
        }
    }

    /// After the deletion `step` of what `endpoint` reads: done where the read answers 404 within
    /// the phase. A deletion that failed, or gave no answer, stops the run after one such read.
    fn settle(&mut self, step: &str, endpoint: &str, sent: Sent) -> Result<(), Error> {
        let args = super::gh_args(false, endpoint, "{}");
        let length = self.budget.settle;
        let seconds = length.as_secs();
        let gone = self.until(length, |reader, until| {
            match reader.found::<serde::de::IgnoredAny>(until, step, &args)? {
                None => Ok(()),
                Some(_) => Err(Miss::Again(Error::Unsettled {
                    reason: format!("the end of {step}"),
                    seconds,
                })),
            }
        });
        let step = step.to_owned();
        match (sent, gone) {
            (Sent::Done, Ok(())) => Ok(()),
            (Sent::Done, Err(Error::Unsettled { seconds, .. })) => {
                Err(Error::WriteUnseen { step, seconds })
            }
            (Sent::Done, Err(error)) => Err(error),
            (Sent::Failed(answer), Ok(())) => Err(Error::WriteUnanswered { step, answer }),
            (Sent::Failed(answer), Err(Error::Unsettled { .. })) => Err(Error::WriteFailed {
                step,
                answer,
                hint: String::new(),
            }),
            (Sent::Failed(answer), Err(error)) => Err(Error::WriteUnknown {
                step,
                answer,
                read: error.to_string(),
            }),
        }
    }
}

/// What pruning did in one run: the versions it deleted, and those past its limit or its time.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Report {
    pub pruned: usize,
    pub remaining: usize,
}

impl Report {
    /// The lines of the counts, which come last.
    pub fn lines(&self) -> [String; 2] {
        [
            format!("pruned_count={}", self.pruned),
            format!("pruned_remaining={}", self.remaining),
        ]
    }
}

/// The most time that pruning one version may take: the read of its release by ID, then per
/// object a read right before its deletion, the wait before a write, the deletion and the read
/// after it, and for the tag one more read, of a published release of the tag.
pub fn version_time(budget: &Budget) -> Duration {
    budget.settle * 11 + JSON_WRITE * 3
}

/// P1 to P6 after the check after publication of `verified`: reads the image package and its
/// versions, chooses, and deletes the chosen versions lowest first while the time of
/// `Budget::prune` holds the worst case of one more version. With no floor it reads nothing.
/// Each line goes to `out` as soon as it is known: what stays below the floor before the first
/// deletion, and each version as it ends, so a run that fails later still names what it deleted.
pub fn prune(
    reader: &mut Reader<'_, '_>,
    verified: Verified,
    out: &mut dyn FnMut(String),
) -> Result<Report, Error> {
    if !verified.of(reader.plan, reader.repository) {
        return Err(Error::Internal {
            detail: "pruning got the proof of another release".to_owned(),
        });
    }
    let (releases, tags) = verified.into_lists();
    let published = releases.iter().map(|r| (r.tag_name.as_str(), r.draft));
    if crate::gate::floor(published).is_none() {
        return Ok(Report::default());
    }
    let package = reader.package()?;
    let images = reader.image_versions(&package)?;
    let choice = choose(reader.plan, &releases, &tags, &images)?;
    for tag in &choice.orphan_tags {
        out(format!("orphan_tag={tag}"));
    }
    for tag in &choice.orphan_images {
        out(format!("orphan_image={tag}"));
    }
    for (digest, tags) in &choice.shared_images {
        out(format!("shared_image={digest} tags={}", tags.join(",")));
    }
    let mut report = Report {
        pruned: 0,
        remaining: choice.remaining,
    };
    let Some(floor) = choice.floor else {
        return Ok(report);
    };
    let budget = reader.budget;
    let end = (reader.outside.now)() + budget.prune;
    for (at, doomed) in choice.doomed.iter().enumerate() {
        let left = end.saturating_duration_since((reader.outside.now)());
        if left < version_time(&budget) {
            report.remaining += choice.doomed.len() - at;
            break;
        }
        let tag = &doomed.tag;
        match reader.prune_version(&package, doomed, floor)? {
            Fate::Pruned => {
                report.pruned += 1;
                out(format!("pruned_version={tag}"));
            }
            Fate::Kept(Kept::ReleaseGone) => out(format!("kept_version={tag} reason=release-gone")),
            Fate::Kept(Kept::DownloadLimit) => {
                out(format!("kept_version={tag} reason=download-limit"));
            }
        }
    }
    Ok(report)
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::panic)]
mod tests {
    use serde_json::{Value, json};

    use super::*;
    use crate::plan::Plan;
    use crate::pruning::Choice;
    use crate::publication::{Release, TagAt};
    use crate::publish::tests::{Fault, Hub, REPO, SHA, plan, release, run_in, tag, words};

    const OTHER: &str = "fedcba9876543210fedcba9876543210fedcba98";
    const IMAGE_22: &str = "users/bitcldr/packages/container/tadoru/versions/10022";

    fn image(n: u64) -> Value {
        json!({ "id": 10_000 + n, "name": format!("sha256:{n:064x}"),
            "tags": [format!("0.1.0-dev.{n}")] })
    }

    /// Dev releases of the runs 22 to 42, with their tags and images: the floor is 23, and 22
    /// goes. 42 is the release of the plan.
    fn world() -> Hub {
        world_of(22..=42)
    }

    fn world_of(runs: std::ops::RangeInclusive<u64>) -> Hub {
        Hub {
            releases: runs
                .clone()
                .map(|n| release(n, &format!("v0.1.0-dev.{n}"), false))
                .collect(),
            tags: runs
                .clone()
                .map(|n| tag(&format!("v0.1.0-dev.{n}"), SHA))
                .collect(),
            image_versions: runs.map(image).collect(),
            ..Hub::default()
        }
    }

    /// The choice that the lists of `hub` give, as the check after publication hands them over.
    fn choice(hub: &Hub) -> Choice {
        let releases: Vec<Release> =
            serde_json::from_value(Value::Array(hub.releases.clone())).expect("releases");
        let tags: Vec<TagAt> =
            serde_json::from_value(Value::Array(hub.tags.clone())).expect("tags");
        let images: Vec<ImageVersion> =
            serde_json::from_value(Value::Array(hub.image_versions.clone())).expect("images");
        choose(&plan(), &releases, &tags, &images).expect("a choice")
    }

    /// Prunes what `choice` names against `hub`. None where the job died.
    fn prune(hub: Hub, choice: &Choice) -> (Option<Result<Vec<Fate>, Error>>, Hub) {
        prune_as(hub, &plan(), choice)
    }

    fn prune_as(hub: Hub, plan: &Plan, choice: &Choice) -> (Option<Result<Vec<Fate>, Error>>, Hub) {
        let floor = choice.floor.expect("a floor");
        let (found, hub, _) = run_in(hub, plan, |reader| {
            let package = reader.package()?;
            reader.image_versions(&package)?;
            choice
                .doomed
                .iter()
                .map(|doomed| reader.prune_version(&package, doomed, floor))
                .collect()
        });
        (found, hub)
    }

    fn deletions(hub: &Hub) -> Vec<String> {
        words(hub)
            .into_iter()
            .filter(|call| call.contains("-X DELETE"))
            .collect()
    }

    fn delete(endpoint: &str) -> String {
        format!("api --include -X DELETE {endpoint}")
    }

    const RELEASE_22: &str = "repos/bitcldr/tadoru/releases/22";
    const TAG_22: &str = "repos/bitcldr/tadoru/git/refs/tags/v0.1.0-dev.22";

    fn all_three() -> Vec<String> {
        vec![delete(IMAGE_22), delete(RELEASE_22), delete(TAG_22)]
    }

    /// Whether 22 is gone whole, and 23 to 42 are all there.
    fn pruned_22(hub: &Hub) -> bool {
        let names = |values: &[Value], key: &str| -> Vec<String> {
            values.iter().map(|v| v[key].to_string()).collect()
        };
        let releases = names(&hub.releases, "tag_name");
        let tags = names(&hub.tags, "name");
        let images = names(&hub.image_versions, "id");
        releases.len() == 20
            && tags.len() == 20
            && images.len() == 20
            && !releases.iter().any(|r| r.contains("dev.22\""))
            && !tags.iter().any(|t| t.contains("dev.22\""))
            && !images.contains(&"10022".to_owned())
    }

    #[test]
    fn a_version_goes_image_then_release_then_tag_after_reads_by_id() {
        let hub = world();
        let chosen = choice(&hub);
        let (found, hub) = prune(hub, &chosen);
        assert_eq!(found.expect("ran").expect("pruned"), [Fate::Pruned]);
        assert_eq!(deletions(&hub), all_three());
        assert!(pruned_22(&hub));
        // The release is read by its ID before the first deletion, and each object right before
        // its own.
        let all = words(&hub);
        let at = |text: &str| all.iter().position(|call| call.contains(text)).expect(text);
        // The release is read by its ID before the image goes, again between the image and its
        // own deletion, and once after it.
        let reads: Vec<usize> = all
            .iter()
            .enumerate()
            .filter(|(_, call)| call.starts_with("api --include repos/bitcldr/tadoru/releases/22 "))
            .map(|(at, _)| at)
            .collect();
        let image = at("-X DELETE users/");
        let release = at("-X DELETE repos/bitcldr/tadoru/releases/22");
        assert_eq!(reads.len(), 3, "{all:#?}");
        assert!(reads[0] < image && image < reads[1] && reads[1] < release && release < reads[2]);
        assert!(
            at("--include users/bitcldr/packages/container/tadoru/versions/10022 ")
                < at("-X DELETE users/")
        );
        assert!(at("git/ref/tags/v0.1.0-dev.22") < at("-X DELETE repos/bitcldr/tadoru/git"));
    }

    #[test]
    fn an_organization_deletes_under_orgs_and_another_owner_deletes_nothing() {
        let hub = Hub {
            owner_type: Some("Organization"),
            ..world()
        };
        let chosen = choice(&hub);
        let (found, hub) = prune(hub, &chosen);
        assert_eq!(found.expect("ran").expect("pruned"), [Fate::Pruned]);
        let orgs = "orgs/bitcldr/packages/container/tadoru/versions/10022";
        assert_eq!(deletions(&hub)[0], delete(orgs));
        for kind in ["Bot", "Enterprise"] {
            let hub = Hub {
                owner_type: Some(kind),
                ..world()
            };
            let (found, hub) = prune(hub, &chosen);
            assert!(
                matches!(&found, Some(Err(Error::PrunePackage { detail })) if detail.contains(kind)),
                "{found:?}"
            );
            assert!(deletions(&hub).is_empty());
        }
        let mut elsewhere = plan();
        elsewhere.image = "ghcr.io/someone/tadoru".to_owned();
        let (found, hub) = prune_as(world(), &elsewhere, &chosen);
        assert!(
            matches!(&found, Some(Err(Error::PrunePackage { .. }))),
            "{found:?}"
        );
        assert!(deletions(&hub).is_empty());
    }

    #[test]
    fn a_package_of_another_repository_deletes_nothing() {
        let chosen = choice(&world());
        let hub = Hub {
            package_repository: Some("bitcldr/other"),
            ..world()
        };
        let (found, hub) = prune(hub, &chosen);
        assert!(
            matches!(&found, Some(Err(Error::PrunePackage { detail })) if detail.contains("bitcldr/other")),
            "{found:?}"
        );
        assert!(deletions(&hub).is_empty());
        // The controls: a link in another case is this repository, and so is an answer with no
        // link at all, as GitHub gives it to the GITHUB_TOKEN of a run (task 23).
        for hub in [
            Hub {
                package_repository: Some("BitCldr/Tadoru"),
                ..world()
            },
            Hub {
                package_unlinked: true,
                ..world()
            },
        ] {
            let (found, hub) = prune(hub, &chosen);
            assert_eq!(found.expect("ran").expect("pruned"), [Fate::Pruned]);
            assert!(!deletions(&hub).is_empty());
        }
    }

    #[test]
    fn a_stop_after_each_deletion_is_finished_or_named_by_the_next_run() {
        for (key, at) in [("versions/10022", 1), ("releases/22", 2), ("refs/tags", 3)] {
            let hub = Hub {
                faults: [(key, Fault::Die)].into(),
                ..world()
            };
            let chosen = choice(&hub);
            let (found, hub) = prune(hub, &chosen);
            assert!(found.is_none(), "{key}: the job died");
            assert_eq!(deletions(&hub), all_three()[..at], "{key}");
            // The next run chooses from what GitHub now holds.
            let again = choice(&hub);
            let (found, hub) = prune(hub, &again);
            let fates = found.expect("ran").expect("pruned");
            match key {
                // The release holds the version: the rest goes, and the image is not deleted
                // twice.
                "versions/10022" => {
                    assert_eq!(fates, [Fate::Pruned]);
                    assert_eq!(deletions(&hub), all_three(), "{key}");
                    assert!(pruned_22(&hub));
                }
                // No release holds the tag: it stays, and the run names it.
                "releases/22" => {
                    assert!(fates.is_empty());
                    assert_eq!(again.orphan_tags, ["v0.1.0-dev.22"]);
                    assert_eq!(deletions(&hub), all_three()[..2], "{key}");
                }
                _ => {
                    assert!(fates.is_empty() && again.orphan_tags.is_empty());
                    assert!(pruned_22(&hub));
                }
            }
        }
    }

    #[test]
    fn a_deletion_refused_before_github_applies_it_stops_and_the_next_run_deletes_it() {
        for (key, at) in [("versions/10022", 0), ("releases/22", 1), ("refs/tags", 2)] {
            let hub = Hub {
                faults: [(key, Fault::Refuse)].into(),
                ..world()
            };
            let chosen = choice(&hub);
            let (found, hub) = prune(hub, &chosen);
            assert!(
                matches!(&found, Some(Err(Error::WriteFailed { .. }))),
                "{key}: {found:?}"
            );
            assert_eq!(deletions(&hub), all_three()[..=at], "{key}");
            let again = choice(&hub);
            let (found, hub) = prune(hub, &again);
            let fates = found.expect("ran").expect("pruned");
            if key == "refs/tags" {
                // Its release is gone: the tag stays for a deletion by hand.
                assert!(fates.is_empty());
                assert_eq!(again.orphan_tags, ["v0.1.0-dev.22"]);
                assert_eq!(deletions(&hub), all_three());
                continue;
            }
            assert_eq!(fates, [Fate::Pruned], "{key}");
            assert!(pruned_22(&hub), "{key}");
            // The refused deletion is sent again, and nothing else is deleted.
            let mut sent = all_three()[..=at].to_vec();
            sent.extend(all_three()[at..].iter().cloned());
            assert_eq!(deletions(&hub), sent, "{key}");
        }
    }

    #[test]
    fn a_deletion_whose_answer_is_lost_stops_and_is_not_sent_again() {
        for (key, at) in [("versions/10022", 0), ("releases/22", 1)] {
            let hub = Hub {
                faults: [(key, Fault::Lose)].into(),
                ..world()
            };
            let chosen = choice(&hub);
            let (found, hub) = prune(hub, &chosen);
            assert!(
                matches!(&found, Some(Err(Error::WriteUnanswered { .. }))),
                "{key}: {found:?}"
            );
            assert_eq!(deletions(&hub), all_three()[..=at], "{key}");
            let again = choice(&hub);
            let (found, hub) = prune(hub, &again);
            let fates = found.expect("ran").expect("pruned");
            if key == "releases/22" {
                // Its release is gone: the tag stays for a deletion by hand.
                assert!(fates.is_empty());
                assert_eq!(again.orphan_tags, ["v0.1.0-dev.22"]);
                assert_eq!(deletions(&hub), all_three()[..2]);
            } else {
                assert_eq!(fates, [Fate::Pruned]);
                assert_eq!(deletions(&hub), all_three());
            }
        }
    }

    #[test]
    fn objects_already_gone_are_done_without_a_write() {
        // The list still shows the image, and GitHub no longer holds it.
        let mut hub = world();
        let chosen = choice(&hub);
        hub.image_versions.retain(|found| found["id"] != 10_022);
        let (found, hub) = prune(hub, &chosen);
        assert_eq!(found.expect("ran").expect("pruned"), [Fate::Pruned]);
        assert_eq!(deletions(&hub), all_three()[1..]);
        // The tag too.
        let mut hub = world();
        let chosen = choice(&hub);
        hub.tags.retain(|found| found["name"] != "v0.1.0-dev.22");
        let (found, hub) = prune(hub, &chosen);
        assert_eq!(found.expect("ran").expect("pruned"), [Fate::Pruned]);
        assert_eq!(deletions(&hub), all_three()[..2]);
        // The release before pruning reads it: what is left of the version stays.
        let mut hub = world();
        let chosen = choice(&hub);
        hub.releases.retain(|found| found["id"] != 22);
        let (found, hub) = prune(hub, &chosen);
        assert_eq!(
            found.expect("ran").expect("pruned"),
            [Fate::Kept(Kept::ReleaseGone)]
        );
        assert!(deletions(&hub).is_empty());
    }

    #[test]
    fn a_release_turned_draft_or_an_image_with_a_new_tag_deletes_nothing() {
        let mut hub = world();
        let chosen = choice(&hub);
        hub.releases[0]["draft"] = json!(true);
        let (found, hub) = prune(hub, &chosen);
        assert!(
            matches!(&found, Some(Err(Error::PruneStale { detail, .. })) if detail.contains("draft")),
            "{found:?}"
        );
        assert!(deletions(&hub).is_empty());
        let mut hub = world();
        let chosen = choice(&hub);
        hub.releases[0]["tag_name"] = json!("v0.1.0-dev.122");
        let (found, hub) = prune(hub, &chosen);
        assert!(
            matches!(&found, Some(Err(Error::PruneStale { detail, .. })) if detail.contains("dev.122")),
            "{found:?}"
        );
        assert!(deletions(&hub).is_empty());
        let mut hub = world();
        let chosen = choice(&hub);
        hub.image_versions[0]["tags"] = json!(["0.1.0-dev.22", "keep"]);
        let (found, hub) = prune(hub, &chosen);
        assert!(
            matches!(&found, Some(Err(Error::PruneStale { .. }))),
            "{found:?}"
        );
        assert!(deletions(&hub).is_empty());
    }

    #[test]
    fn a_draft_that_the_list_misses_keeps_its_tag_and_image() {
        // A stopped publication of 12: a draft, its image and its tag. The list misses the draft.
        let mut hub = world();
        hub.tags.push(tag("v0.1.0-dev.12", SHA));
        hub.image_versions.push(image(12));
        let chosen = choice(&hub);
        hub.releases.push(release(12, "v0.1.0-dev.12", true));
        assert_eq!(chosen.orphan_tags, ["v0.1.0-dev.12"]);
        assert_eq!(chosen.orphan_images, ["0.1.0-dev.12"]);
        let (found, hub) = prune(hub, &chosen);
        assert_eq!(found.expect("ran").expect("pruned"), [Fate::Pruned]);
        assert_eq!(deletions(&hub), all_three(), "only 22 goes");
    }

    #[test]
    fn a_tag_that_is_annotated_or_moved_is_not_deleted() {
        for (case, change) in [("annotated", 0), ("at another commit", 1)] {
            let mut hub = world();
            let chosen = choice(&hub);
            if change == 0 {
                hub.annotated.push(("v0.1.0-dev.22".to_owned(), SHA));
            } else {
                hub.tags[0] = tag("v0.1.0-dev.22", OTHER);
            }
            let (found, hub) = prune(hub, &chosen);
            assert!(
                matches!(&found, Some(Err(Error::PruneStale { .. }))),
                "{case}: {found:?}"
            );
            assert_eq!(deletions(&hub), all_three()[..2], "{case}");
        }
    }

    #[test]
    fn a_published_release_that_the_list_missed_keeps_the_tag() {
        let mut hub = world();
        let chosen = choice(&hub);
        hub.releases.push(release(500, "v0.1.0-dev.22", false));
        let (found, hub) = prune(hub, &chosen);
        assert!(
            matches!(&found, Some(Err(Error::PruneStale { detail, .. })) if detail.contains("500")),
            "{found:?}"
        );
        assert_eq!(deletions(&hub), all_three()[..2]);
    }

    #[test]
    fn a_read_by_tag_that_still_gives_the_deleted_release_is_read_again() {
        let hub = Hub {
            by_tag_lag: 2,
            ..world()
        };
        let chosen = choice(&hub);
        let (found, hub) = prune(hub, &chosen);
        assert_eq!(found.expect("ran").expect("pruned"), [Fate::Pruned]);
        assert_eq!(deletions(&hub), all_three());
        let by_tag = words(&hub)
            .iter()
            .filter(|call| call.contains("releases/tags/v0.1.0-dev.22"))
            .count();
        assert_eq!(by_tag, 3);
        // The control: a read that gives it for the whole phase stops before the tag.
        let hub = Hub {
            by_tag_lag: 1000,
            ..world()
        };
        let (found, hub) = prune(hub, &chosen);
        assert!(
            matches!(&found, Some(Err(Error::PruneStale { detail, .. })) if detail.contains("still gives")),
            "{found:?}"
        );
        assert_eq!(deletions(&hub), all_three()[..2]);
    }

    #[test]
    fn a_rate_limit_on_a_deletion_stops_after_its_wait() {
        let hub = Hub {
            faults: [("releases/22", Fault::Limited(30))].into(),
            ..world()
        };
        let chosen = choice(&hub);
        let (found, hub) = prune(hub, &chosen);
        assert!(
            matches!(&found, Some(Err(Error::WriteFailed { .. }))),
            "{found:?}"
        );
        let all = words(&hub);
        let at = all
            .iter()
            .position(|call| call.contains("-X DELETE repos/bitcldr/tadoru/releases/22"))
            .expect("the deletion");
        let wait = std::time::Duration::from_secs(30);
        assert!(
            hub.starts[at + 1] >= hub.starts[at] + wait,
            "{:?}",
            hub.starts
        );
        assert_eq!(deletions(&hub), all_three()[..2]);
    }

    #[test]
    fn an_image_that_github_keeps_for_its_downloads_keeps_its_version() {
        let words_of_github =
            "Publicly visible package versions with more than 5000 downloads cannot be deleted";
        let hub = Hub {
            faults: [("versions/10021", Fault::RefuseWith(words_of_github))].into(),
            ..world_of(21..=42)
        };
        let chosen = choice(&hub);
        let (found, hub) = prune(hub, &chosen);
        assert_eq!(
            found.expect("ran").expect("pruned"),
            [Fate::Kept(Kept::DownloadLimit), Fate::Pruned]
        );
        let image_21 = "users/bitcldr/packages/container/tadoru/versions/10021";
        let mut sent = vec![delete(image_21)];
        sent.extend(all_three());
        assert_eq!(deletions(&hub), sent);
        // The control: another refusal of the image stops the run.
        let hub = Hub {
            faults: [(
                "versions/10021",
                Fault::RefuseWith("Must have admin rights"),
            )]
            .into(),
            ..world_of(21..=42)
        };
        let (found, hub) = prune(hub, &chosen);
        assert!(
            matches!(&found, Some(Err(Error::WriteFailed { .. }))),
            "{found:?}"
        );
        assert_eq!(deletions(&hub), [delete(image_21)]);
    }

    /// Prunes after the check of the plan, with the lists that `hub` holds: what it gave, every
    /// line it printed with the counts last where it ended well, the hub and the time it took.
    fn prune_after_check(
        hub: Hub,
    ) -> (Result<Report, Error>, Vec<String>, Hub, std::time::Duration) {
        let releases: Vec<Release> =
            serde_json::from_value(Value::Array(hub.releases.clone())).expect("releases");
        let tags: Vec<TagAt> =
            serde_json::from_value(Value::Array(hub.tags.clone())).expect("tags");
        let proof = Verified::of_lists(&plan(), REPO, releases, tags);
        let mut lines = Vec::new();
        let (found, hub, elapsed) = run_in(hub, &plan(), |reader| {
            super::prune(reader, proof, &mut |line| lines.push(line))
        });
        let found = found.expect("ran");
        if let Ok(report) = &found {
            lines.extend(report.lines());
        }
        (found, lines, hub, elapsed)
    }

    #[test]
    fn pruning_deletes_the_versions_below_the_floor_lowest_first() {
        let mut hub = world_of(19..=42);
        hub.tags.push(tag("v0.1.0-dev.5", SHA));
        hub.image_versions.push(image(6));
        hub.image_versions.push(
            json!({ "id": 7, "name": format!("sha256:{}", "a".repeat(64)),
            "tags": ["0.1.0-dev.7", "keep"] }),
        );
        let (found, lines, hub, _) = prune_after_check(hub);
        assert_eq!(
            found.expect("pruned"),
            Report {
                pruned: 4,
                remaining: 0
            }
        );
        assert_eq!(hub.releases.len(), 20);
        let images = deletions(&hub)
            .into_iter()
            .filter(|call| call.contains("users/"))
            .map(|call| call.rsplit('/').next().expect("an id").to_owned())
            .collect::<Vec<_>>();
        assert_eq!(images, ["10019", "10020", "10021", "10022"]);
        let shared = format!(
            "shared_image=sha256:{} tags=0.1.0-dev.7,keep",
            "a".repeat(64)
        );
        assert_eq!(
            lines,
            [
                "orphan_tag=v0.1.0-dev.5",
                "orphan_image=0.1.0-dev.6",
                shared.as_str(),
                "pruned_version=v0.1.0-dev.19",
                "pruned_version=v0.1.0-dev.20",
                "pruned_version=v0.1.0-dev.21",
                "pruned_version=v0.1.0-dev.22",
                "pruned_count=4",
                "pruned_remaining=0",
            ]
        );
    }

    #[test]
    fn a_failure_after_a_deletion_still_names_what_the_run_deleted() {
        let mut hub = Hub {
            faults: [("releases/20", Fault::Refuse)].into(),
            ..world_of(19..=42)
        };
        hub.tags.push(tag("v0.1.0-dev.5", SHA));
        let (found, lines, _, _) = prune_after_check(hub);
        assert!(matches!(found, Err(Error::WriteFailed { .. })), "{found:?}");
        assert_eq!(
            lines,
            ["orphan_tag=v0.1.0-dev.5", "pruned_version=v0.1.0-dev.19"]
        );
    }

    #[test]
    fn a_version_that_stays_is_named_with_its_reason() {
        let words_of_github =
            "Publicly visible package versions with more than 5000 downloads cannot be deleted";
        let mut hub = Hub {
            faults: [("versions/10021", Fault::RefuseWith(words_of_github))].into(),
            ..world_of(20..=42)
        };
        // 20 is gone before pruning reads it.
        let releases: Vec<Release> =
            serde_json::from_value(Value::Array(hub.releases.clone())).expect("releases");
        let tags: Vec<TagAt> =
            serde_json::from_value(Value::Array(hub.tags.clone())).expect("tags");
        hub.releases.retain(|found| found["id"] != 20);
        let proof = Verified::of_lists(&plan(), REPO, releases, tags);
        let mut lines = Vec::new();
        let (found, _, _) = run_in(hub, &plan(), |reader| {
            super::prune(reader, proof, &mut |line| lines.push(line))
        });
        let report = found.expect("ran").expect("pruned");
        assert_eq!(
            report,
            Report {
                pruned: 1,
                remaining: 0
            }
        );
        assert_eq!(
            lines,
            [
                "kept_version=v0.1.0-dev.20 reason=release-gone",
                "kept_version=v0.1.0-dev.21 reason=download-limit",
                "pruned_version=v0.1.0-dev.22",
            ]
        );
    }

    #[test]
    fn with_no_floor_pruning_reads_and_deletes_nothing() {
        let (found, lines, hub, _) = prune_after_check(world_of(24..=42));
        assert_eq!(found.expect("pruned"), Report::default());
        assert_eq!(lines, ["pruned_count=0", "pruned_remaining=0"]);
        assert!(
            !words(&hub).iter().any(|call| call.contains("users/")
                || call
                    == &format!(
                        "api --include repos/{REPO} --jq {{login: .owner.login, type: .owner.type}}"
                    )),
            "{:#?}",
            words(&hub)
        );
        // The control: 20 releases have a floor, and read the package.
        let (_, _, hub, _) = prune_after_check(world_of(23..=42));
        assert!(words(&hub).iter().any(|call| call.contains("users/")));
    }

    #[test]
    fn pruning_starts_a_version_only_where_its_worst_case_fits_in_its_time() {
        // Each call takes 60 s, the longest a command may: three reads before the box, then 11
        // calls a version. After the first version, 1140 s are left, below the 1500 s of the
        // worst case of one version.
        assert_eq!(version_time(&crate::publish::BUDGET).as_secs(), 1500);
        let hub = Hub {
            cost: std::time::Duration::from_secs(60),
            ..world_of(1..=42)
        };
        let (found, lines, _, elapsed) = prune_after_check(hub);
        assert_eq!(
            found.expect("pruned"),
            Report {
                pruned: 1,
                remaining: 21
            }
        );
        assert_eq!(elapsed.as_secs(), 3 * 60 + 11 * 60);
        assert_eq!(
            lines,
            [
                "pruned_version=v0.1.0-dev.1",
                "pruned_count=1",
                "pruned_remaining=21"
            ]
        );
        // The control: calls that take no time prune all 22 within the box.
        let (found, _, _, _) = prune_after_check(world_of(1..=42));
        assert_eq!(
            found.expect("pruned"),
            Report {
                pruned: 22,
                remaining: 0
            }
        );
    }

    #[test]
    fn a_proof_of_another_release_prunes_nothing() {
        let hub = world_of(1..=42);
        let releases: Vec<Release> =
            serde_json::from_value(Value::Array(hub.releases.clone())).expect("releases");
        let mut other = plan();
        other.tag = "v0.1.0-dev.41".to_owned();
        let proof = Verified::of_lists(&other, REPO, releases, Vec::new());
        let (found, hub, _) = run_in(hub, &plan(), |reader| {
            super::prune(reader, proof, &mut |_| {})
        });
        assert!(
            matches!(&found, Some(Err(Error::Internal { .. }))),
            "{found:?}"
        );
        assert!(hub.calls.is_empty());
    }
}
