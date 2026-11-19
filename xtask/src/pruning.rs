//! The choice of pruning, P1 to P3 and P6 of "Pruning" in
//! `docs/18-ops-polish/01-packaging-final.md`: which dev versions a publish run deletes, after
//! the check after publication. It is pure: the publish job reads the releases, the tags and the
//! image versions, and `choose` names the versions to delete, lowest first.
//!
//! A version goes only where its published release is in the list: the deletions start from it,
//! read again by its ID. A dev tag or an image version with no release stays, and the run names it
//! for a deletion by hand: the list may miss a draft, and a draft keeps its version whole.

use serde::Deserialize;

use crate::error::Error;
use crate::event::Sha;
use crate::gate;
use crate::plan::Plan;
use crate::publication::{Digest, Release, ReleaseId, TagAt, once_each};

/// The most versions that one run deletes (P6). The next run takes the rest.
pub const MOST_PER_RUN: usize = 50;

/// The ID of a version of the image package on GitHub.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(transparent)]
pub struct PackageVersionId(u64);

impl std::fmt::Display for PackageVersionId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}

/// A version of the image package: its ID, its digest, and its tags, which are versions without
/// their `v`.
#[derive(Debug, Clone, Deserialize)]
pub struct ImageVersion {
    pub id: PackageVersionId,
    pub name: Digest,
    pub tags: Vec<String>,
}

/// One dev version to delete, in the order of P4: its image, its release, its tag.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Doomed {
    /// The tag of the version, such as `v0.1.0-dev.12`.
    pub tag: String,
    pub number: u64,
    pub release: ReleaseId,
    /// The image version whose one tag is this version, or none.
    pub image: Option<(PackageVersionId, Digest)>,
    /// The commit that the list of tags gives for the tag, or none where it has no tag.
    pub commit: Option<Sha>,
}

/// What pruning deletes in this run, and what it leaves.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Choice {
    pub floor: Option<u64>,
    /// At most `MOST_PER_RUN` versions, lowest first.
    pub doomed: Vec<Doomed>,
    /// The versions past `MOST_PER_RUN`, for the next run.
    pub remaining: usize,
    /// Dev tags below the floor with no release: they stay, for a deletion by hand.
    pub orphan_tags: Vec<String>,
    /// Image tags of dev versions below the floor with no release, on an image version with no
    /// other tag: they stay too.
    pub orphan_images: Vec<String>,
    /// An image that holds another tag beside the dev tag of a doomed version, or of a version
    /// with no release below the floor (P5): it stays, with its tags.
    pub shared_images: Vec<(Digest, Vec<String>)>,
}

/// P1 to P3 and P6: the dev versions below the floor that a published release holds, without the
/// release of `plan`, and what stays below the floor without a release.
pub fn choose(
    plan: &Plan,
    releases: &[Release],
    tags: &[TagAt],
    images: &[ImageVersion],
) -> Result<Choice, Error> {
    // The lists are one picture of GitHub (the one writer, and the reads after the check). A
    // draft that the list misses beside a published release of the same old tag is outside that
    // picture; two releases of one tag that the list shows keep their version.
    once_each(releases)?;
    let refused = |detail: String| Err(Error::PruneList { detail });
    if let Some(tag) = repeated(tags.iter().map(|tag| tag.name.as_str())) {
        return refused(format!("the list of tags names {tag} twice"));
    }
    if let Some(id) = repeated(images.iter().map(|image| image.id)) {
        return refused(format!(
            "the list of image versions gives the id {id} twice"
        ));
    }
    let image_tags = images.iter().flat_map(|image| image.tags.iter());
    if let Some(tag) = repeated(image_tags.map(String::as_str)) {
        return refused(format!("two image versions hold the tag {tag}"));
    }
    let published = releases.iter().map(|r| (r.tag_name.as_str(), r.draft));
    let Some(floor) = gate::floor(published) else {
        return Ok(Choice {
            floor: None,
            doomed: Vec::new(),
            remaining: 0,
            orphan_tags: Vec::new(),
            orphan_images: Vec::new(),
            shared_images: Vec::new(),
        });
    };
    // P1: `gate::dev_number` reads the dev pattern, the one that C8 reads.
    let below = |tag: &str| gate::dev_number(tag).filter(|number| *number < floor);
    let held = |tag: &str| releases.iter().any(|release| release.tag_name == tag);
    let mut doomed = Vec::new();
    let mut shared_images = Vec::new();
    for release in releases.iter().filter(|release| !release.draft) {
        let tag = release.tag_name.as_str();
        let Some(number) = below(tag) else {
            continue;
        };
        if tag == plan.tag {
            return Err(Error::Internal {
                detail: format!("pruning chose {tag}, the release that this run published"),
            });
        }
        let named = releases
            .iter()
            .filter(|other| other.tag_name == tag)
            .count();
        if named > 1 {
            // A draft of the tag keeps the whole version (P2).
            continue;
        }
        let version = &tag[1..];
        let image = images
            .iter()
            .find(|image| image.tags.iter().any(|t| t == version));
        let image = match image {
            Some(image) if image.tags.len() == 1 => Some((image.id, image.name.clone())),
            Some(image) => {
                shared_images.push((image.name.clone(), image.tags.clone()));
                None
            }
            None => None,
        };
        let commit = tags
            .iter()
            .find(|found| found.name == tag)
            .map(|found| found.commit.sha.clone());
        doomed.push(Doomed {
            tag: tag.to_owned(),
            number,
            release: release.id,
            image,
            commit,
        });
    }
    doomed.sort_by(|one, two| (one.number, &one.tag).cmp(&(two.number, &two.tag)));
    let remaining = doomed.len().saturating_sub(MOST_PER_RUN);
    doomed.truncate(MOST_PER_RUN);
    let mut orphan_tags: Vec<String> = tags
        .iter()
        .map(|tag| tag.name.clone())
        .filter(|tag| below(tag).is_some() && !held(tag))
        .collect();
    orphan_tags.sort();
    // An image of a dev version below the floor with no release stays. With one tag it is an
    // orphan, for a deletion by hand. With another tag too, a deletion by hand would take that
    // tag with it, so it is listed as shared (P5).
    let mut orphan_images = Vec::new();
    for image in images {
        let orphan = |t: &&String| {
            let tag = format!("v{t}");
            below(&tag).is_some() && !held(&tag)
        };
        let Some(tag) = image.tags.iter().find(orphan) else {
            continue;
        };
        if image.tags.len() == 1 {
            orphan_images.push(tag.clone());
        } else if !shared_images.iter().any(|(name, _)| *name == image.name) {
            shared_images.push((image.name.clone(), image.tags.clone()));
        }
    }
    orphan_images.sort();
    Ok(Choice {
        floor: Some(floor),
        doomed,
        remaining,
        orphan_tags,
        orphan_images,
        shared_images,
    })
}

/// The first item that comes a second time.
fn repeated<T: PartialEq + Copy>(items: impl Iterator<Item = T>) -> Option<T> {
    let items: Vec<T> = items.collect();
    items
        .iter()
        .enumerate()
        .find(|(at, item)| items[..*at].contains(item))
        .map(|(_, item)| *item)
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::panic)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::plan::Kind;

    const SHA: &str = "0123456789abcdef0123456789abcdef01234567";

    fn plan_of(tag: &str, kind: Kind) -> Plan {
        Plan {
            sha: Sha::read("sha", SHA).expect("sha"),
            kind,
            tag: tag.to_owned(),
            version: tag[1..].to_owned(),
            cargo_version: "0.1.0".to_owned(),
            image: "ghcr.io/bitcldr/tadoru".to_owned(),
            notes_from: None,
            run_id: 9000,
            run_number: 99,
            helper_sha256: "0".repeat(64),
        }
    }

    /// The plan of the newest dev release, run 99.
    fn plan() -> Plan {
        plan_of("v0.1.0-dev.99", Kind::Main)
    }

    fn release(id: u64, tag: &str, draft: bool) -> Release {
        serde_json::from_value(json!({ "id": id, "tag_name": tag, "draft": draft,
            "prerelease": true, "target_commitish": SHA }))
        .expect("release")
    }

    /// A published release of `v0.1.0-dev.N` for each N, with the ID N.
    fn devs(runs: impl Iterator<Item = u64>) -> Vec<Release> {
        runs.map(|n| release(n, &format!("v0.1.0-dev.{n}"), false))
            .collect()
    }

    fn tag(name: &str) -> TagAt {
        serde_json::from_value(json!({ "name": name, "commit": { "sha": SHA } })).expect("tag")
    }

    fn tags_of(releases: &[Release]) -> Vec<TagAt> {
        releases.iter().map(|r| tag(&r.tag_name)).collect()
    }

    fn digest(n: u64) -> Digest {
        Digest::try_from(format!("sha256:{n:064x}")).expect("digest")
    }

    fn image(id: u64, tags: &[&str]) -> ImageVersion {
        serde_json::from_value(json!({ "id": id, "name": digest(id).to_string(), "tags": tags }))
            .expect("image")
    }

    /// An image version with the ID 10000 + N for each release, tagged with its version alone.
    fn images_of(releases: &[Release]) -> Vec<ImageVersion> {
        releases
            .iter()
            .filter_map(|r| {
                let n = gate::dev_number(&r.tag_name)?;
                Some(image(10_000 + n, &[&r.tag_name[1..]]))
            })
            .collect()
    }

    fn chosen(choice: &Choice) -> Vec<&str> {
        choice.doomed.iter().map(|d| d.tag.as_str()).collect()
    }

    fn choice(releases: &[Release], tags: &[TagAt], images: &[ImageVersion]) -> Choice {
        choose(&plan(), releases, tags, images).expect("a choice")
    }

    #[test]
    fn prerelease_tags_among_30_dev_releases_stay() {
        let mut releases = devs(70..=99);
        for (id, name) in [
            (1, "v0.1.0-alpha.1"),
            (2, "v0.1.0-beta.1"),
            (3, "v0.1.0-rc.1"),
        ] {
            releases.push(release(id, name, false));
        }
        releases.push(release(4, "v0.0.9", false));
        let tags = tags_of(&releases);
        let found = choice(&releases, &tags, &images_of(&releases));
        assert_eq!(found.floor, Some(80));
        let doomed: Vec<String> = (70..=79).map(|n| format!("v0.1.0-dev.{n}")).collect();
        assert_eq!(chosen(&found), doomed);
        let first = &found.doomed[0];
        assert_eq!(first.release, release(70, "x", false).id);
        assert_eq!(first.image, Some((image(10_070, &[]).id, digest(10_070))));
        assert_eq!(first.commit, Some(Sha::read("sha", SHA).expect("sha")));
        assert_eq!(found.remaining, 0);
        assert!(found.orphan_tags.is_empty() && found.orphan_images.is_empty());
    }

    #[test]
    fn twenty_dev_releases_keep_all_and_21_delete_the_lowest() {
        let twenty = devs(80..=99);
        let found = choice(&twenty, &tags_of(&twenty), &images_of(&twenty));
        assert_eq!(found.floor, Some(80));
        assert!(found.doomed.is_empty(), "{found:?}");
        let more = devs(79..=99);
        let found = choice(&more, &tags_of(&more), &images_of(&more));
        assert_eq!(chosen(&found), ["v0.1.0-dev.79"]);
        // 19 have no floor, and nothing goes, a tag of an old version included.
        let nineteen = devs(81..=99);
        let mut tags = tags_of(&nineteen);
        tags.push(tag("v0.1.0-dev.3"));
        let found = choice(&nineteen, &tags, &[]);
        assert_eq!(found.floor, None);
        assert!(found.doomed.is_empty() && found.orphan_tags.is_empty());
    }

    #[test]
    fn a_draft_does_not_count_and_keeps_its_version_whole() {
        // 20 published, 79 to 99 without 90, and a draft of 90: the floor is 79, and nothing
        // goes. With the draft counted, the floor would be 80 and 79 would go.
        let mut releases: Vec<Release> = devs((79..=99).filter(|n| *n != 90));
        releases.push(release(90, "v0.1.0-dev.90", true));
        let found = choice(&releases, &tags_of(&releases), &images_of(&releases));
        assert_eq!(found.floor, Some(79));
        assert!(found.doomed.is_empty(), "{found:?}");
        // A draft beside the published release of a tag below the floor keeps the version.
        let published = devs(78..=99);
        let mut releases = published.clone();
        releases.push(release(500, "v0.1.0-dev.78", true));
        let found = choice(&releases, &tags_of(&published), &images_of(&published));
        assert_eq!(found.floor, Some(80));
        assert_eq!(chosen(&found), ["v0.1.0-dev.79"]);
        // A draft alone below the floor: its tag and image are no orphans, and stay.
        let published = devs(80..=99);
        let mut releases = published.clone();
        releases.push(release(500, "v0.1.0-dev.12", true));
        let mut tags = tags_of(&published);
        tags.push(tag("v0.1.0-dev.12"));
        let images = vec![image(1, &["0.1.0-dev.12"])];
        let found = choice(&releases, &tags, &images);
        assert!(found.doomed.is_empty(), "{found:?}");
        assert!(found.orphan_tags.is_empty() && found.orphan_images.is_empty());
    }

    #[test]
    fn a_tag_or_image_without_a_release_stays_and_is_named_below_the_floor_only() {
        let releases = devs(80..=99);
        let mut tags = tags_of(&releases);
        tags.extend([tag("v0.1.0-dev.12"), tag("v0.1.0-dev.100")]);
        let images = vec![
            image(1, &["0.1.0-dev.13"]),
            image(2, &["0.1.0-dev.101"]),
            image(3, &[]),
        ];
        let found = choice(&releases, &tags, &images);
        assert!(found.doomed.is_empty(), "{found:?}");
        assert_eq!(found.orphan_tags, ["v0.1.0-dev.12"]);
        assert_eq!(found.orphan_images, ["0.1.0-dev.13"]);
        assert!(found.shared_images.is_empty());
        // An image with another tag beside the old dev tag is shared, never an orphan to delete
        // by hand: that would delete its other tag too.
        let mut images = images;
        images.push(image(4, &["0.1.0-dev.14", "keep"]));
        let found = choice(&releases, &tags, &images);
        assert_eq!(found.orphan_images, ["0.1.0-dev.13"]);
        let shared = vec!["0.1.0-dev.14".to_owned(), "keep".to_owned()];
        assert_eq!(found.shared_images, [(digest(4), shared)]);
    }

    #[test]
    fn a_doomed_version_without_its_tag_or_image_goes_with_what_it_has() {
        let releases = devs(79..=99);
        let tags = tags_of(&releases[1..]);
        let found = choice(&releases, &tags, &[]);
        assert_eq!(
            found.doomed,
            [Doomed {
                tag: "v0.1.0-dev.79".to_owned(),
                number: 79,
                release: releases[0].id,
                image: None,
                commit: None,
            }]
        );
    }

    #[test]
    fn an_image_with_one_more_tag_stays_and_its_release_and_tag_go() {
        let releases = devs(79..=99);
        let mut images = images_of(&releases[1..]);
        images.push(image(7, &["0.1.0-dev.79", "keep"]));
        let found = choice(&releases, &tags_of(&releases), &images);
        assert_eq!(chosen(&found), ["v0.1.0-dev.79"]);
        assert_eq!(found.doomed[0].image, None);
        assert!(found.doomed[0].commit.is_some());
        let tags = vec!["0.1.0-dev.79".to_owned(), "keep".to_owned()];
        assert_eq!(found.shared_images, [(digest(7), tags)]);
    }

    #[test]
    fn of_71_candidates_the_50_lowest_go_and_21_wait() {
        let releases = devs(1..=91);
        let found = choice(&releases, &tags_of(&releases), &images_of(&releases));
        assert_eq!(found.floor, Some(72));
        let doomed: Vec<String> = (1..=50).map(|n| format!("v0.1.0-dev.{n}")).collect();
        assert_eq!(chosen(&found), doomed);
        assert_eq!(found.remaining, 21);
        // In another order of the list, the same.
        let mut shuffled = releases.clone();
        shuffled.reverse();
        shuffled.rotate_left(17);
        let again = choice(&shuffled, &tags_of(&releases), &images_of(&releases));
        assert_eq!(chosen(&again), doomed);
    }

    #[test]
    fn the_20_highest_run_numbers_stay_whatever_semver_says() {
        // By SemVer 0.2.0-beta.1.dev.N comes before 0.2.0-dev.M, and 0.1.0 before both.
        let mut releases: Vec<Release> = (60..=78)
            .map(|n| release(n, &format!("v0.2.0-dev.{n}"), false))
            .collect();
        releases.push(release(79, "v0.2.0-beta.1.dev.79", false));
        releases.push(release(59, "v0.2.0-beta.1.dev.59", false));
        releases.push(release(58, "v0.3.0-dev.58", false));
        releases.push(release(80, "v0.1.0-dev.80", false));
        let found = choice(&releases, &tags_of(&releases), &images_of(&releases));
        assert_eq!(found.floor, Some(61));
        assert_eq!(
            chosen(&found),
            ["v0.3.0-dev.58", "v0.2.0-beta.1.dev.59", "v0.2.0-dev.60"]
        );
    }

    #[test]
    fn the_release_just_published_is_never_chosen() {
        let releases = devs(79..=99);
        let tags = tags_of(&releases);
        let found = choose(&plan_of("v0.1.0-dev.79", Kind::Main), &releases, &tags, &[]);
        assert!(
            matches!(&found, Err(Error::Internal { detail }) if detail.contains("v0.1.0-dev.79")),
            "{found:?}"
        );
        // A tag run prunes as a build of main does.
        let found = choose(&plan_of("v0.2.0", Kind::Tag), &releases, &tags, &[]);
        assert_eq!(chosen(&found.expect("a choice")), ["v0.1.0-dev.79"]);
    }

    #[test]
    fn a_name_out_of_the_dev_pattern_is_never_chosen() {
        let mut releases = devs(80..=99);
        for (id, name) in [
            (1, "v0.1.0-dev.042"),
            (2, "v0.2.0-rc-dev.1"),
            (3, "v0.1.0-dev.5.1"),
        ] {
            releases.push(release(id, name, false));
        }
        let found = choice(&releases, &tags_of(&releases), &[]);
        assert!(found.doomed.is_empty(), "{found:?}");
    }

    #[test]
    fn a_list_that_repeats_an_item_is_refused() {
        let releases = devs(79..=99);
        let tags = tags_of(&releases);
        let images = images_of(&releases);
        let mut twice = releases.clone();
        twice.push(releases[3].clone());
        let found = choose(&plan(), &twice, &tags, &images);
        assert!(
            matches!(found, Err(Error::ReleaseIdTwice { .. })),
            "{found:?}"
        );
        let mut twice = tags.clone();
        twice.push(tags[0].clone());
        let found = choose(&plan(), &releases, &twice, &images);
        assert!(matches!(found, Err(Error::PruneList { .. })), "{found:?}");
        let mut twice = images.clone();
        twice.push(images[0].clone());
        let found = choose(&plan(), &releases, &tags, &twice);
        assert!(matches!(found, Err(Error::PruneList { .. })), "{found:?}");
        let mut twice = images.clone();
        twice.push(image(1, &["0.1.0-dev.79"]));
        let found = choose(&plan(), &releases, &tags, &twice);
        assert!(matches!(found, Err(Error::PruneList { .. })), "{found:?}");
        // The control: the lists without a repeat.
        let found = choose(&plan(), &releases, &tags, &images);
        assert_eq!(chosen(&found.expect("a choice")), ["v0.1.0-dev.79"]);
    }
}
