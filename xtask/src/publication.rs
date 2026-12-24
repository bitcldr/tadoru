//! The decision of publication, with the order rule for tags checked again: what GitHub and the
//! registry hold for the planned release, and what is still to write. It is pure: the reader of the
//! publish job fills its inputs from `gh api` and `skopeo`, and calls it again after every write
//! that failed or whose answer was lost, so it never acts on an old observation. Only the plan of a
//! tag run is published.

use serde::Deserialize;
use tadoru_core::Version;

use crate::error::Error;
use crate::event::Sha;
use crate::gate;
use crate::plan::{Kind, Plan};

/// A digest as GitHub and the registry write it: `sha256:` and 64 lower-case hexadecimal digits.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(try_from = "String")]
pub struct Digest(String);

impl TryFrom<String> for Digest {
    type Error = Error;

    fn try_from(value: String) -> Result<Self, Error> {
        let hex = value.strip_prefix("sha256:").unwrap_or_default();
        let digits = hex.len() == 64
            && hex
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
        if digits {
            Ok(Self(value))
        } else {
            Err(Error::BadDigest { value })
        }
    }
}

impl std::fmt::Display for Digest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// The ID of a release on GitHub.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(transparent)]
pub struct ReleaseId(u64);

/// The ID of a release asset on GitHub.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(transparent)]
pub struct AssetId(u64);

impl std::fmt::Display for AssetId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}

impl std::fmt::Display for ReleaseId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}

/// A release, as the list of releases gives it, drafts included.
#[derive(Debug, Clone, Deserialize)]
pub struct Release {
    pub id: ReleaseId,
    pub tag_name: String,
    pub draft: bool,
    pub prerelease: bool,
}

/// An asset of a release. `state` is `uploaded` once its upload ended. `digest` may be null.
#[derive(Debug, Clone, Deserialize)]
pub struct Asset {
    pub id: AssetId,
    pub name: String,
    pub state: String,
    pub digest: Option<Digest>,
}

/// A git tag, as the list of tags gives it: `commit` is the commit, also for an annotated tag.
#[derive(Debug, Clone, Deserialize)]
pub struct TagAt {
    pub name: String,
    pub commit: TagCommit,
}

#[derive(Debug, Clone, Deserialize)]
pub struct TagCommit {
    pub sha: Sha,
}

impl AsRef<str> for TagAt {
    fn as_ref(&self) -> &str {
        &self.name
    }
}

/// What the registry holds at the image tag of the version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ImageTag {
    Missing,
    At(Digest),
}

/// The bytes of this run, from a payload that passed the full check. The assets are the archives,
/// the install script, the file of the image digest and `SHA256SUMS`: the image archive goes to the
/// registry, and `plan.json` stays in the run, so neither is uploaded.
#[derive(Debug, Clone)]
pub struct Expected {
    assets: Vec<ExpectedAsset>,
    image: Digest,
}

#[derive(Debug, Clone)]
pub struct ExpectedAsset {
    pub name: String,
    pub digest: Digest,
}

impl Expected {
    /// Refuses an empty set of assets and a name that comes twice.
    pub fn new(assets: Vec<ExpectedAsset>, image: Digest) -> Result<Self, Error> {
        let twice = assets
            .iter()
            .enumerate()
            .find(|(at, asset)| assets[..*at].iter().any(|seen| seen.name == asset.name));
        if let Some((_, asset)) = twice {
            return Err(Error::ExpectedAssets {
                detail: format!("{} comes twice", asset.name),
            });
        }
        if assets.is_empty() {
            return Err(Error::ExpectedAssets {
                detail: "there is none".to_owned(),
            });
        }
        Ok(Self { assets, image })
    }

    /// The same release with `asset` after the others.
    pub fn with(self, asset: ExpectedAsset) -> Result<Self, Error> {
        let mut assets = self.assets;
        assets.push(asset);
        Self::new(assets, self.image)
    }

    /// The assets, in the order of their upload.
    pub fn assets(&self) -> &[ExpectedAsset] {
        &self.assets
    }

    /// The digest of the image index.
    pub fn image(&self) -> &Digest {
        &self.image
    }
}

/// The release of the planned tag and its assets.
#[derive(Debug, Clone, Copy)]
pub struct Own<'a> {
    pub release: &'a Release,
    pub assets: &'a [Asset],
}

/// The mark of a release: a pre-release tag is a pre-release, and a stable tag is the latest
/// release.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Marks {
    Prerelease,
    Latest,
}

impl Marks {
    /// The `prerelease` field of GitHub.
    pub fn prerelease(self) -> bool {
        self == Self::Prerelease
    }
}

/// The release that a step writes to: the draft that `CreateDraft` makes, or one that exists.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum On {
    Created,
    Release(ReleaseId),
}

/// One write, in the order that publication makes them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Step {
    /// The draft targets the full planned commit.
    CreateDraft {
        marks: Marks,
    },
    DeleteAsset {
        release: ReleaseId,
        asset: AssetId,
        name: String,
    },
    UploadAsset {
        on: On,
        name: String,
    },
    PushImage,
    Publish {
        on: On,
        marks: Marks,
    },
}

/// The one release whose tag is the planned tag, or none. Two are refused: drafts can share a tag.
pub fn own_release<'a>(plan: &Plan, releases: &'a [Release]) -> Result<Option<&'a Release>, Error> {
    let own: Vec<&Release> = releases
        .iter()
        .filter(|release| release.tag_name == plan.tag)
        .collect();
    match own[..] {
        [] => Ok(None),
        [release] => Ok(Some(release)),
        _ => Err(Error::ReleaseTwice {
            tag: plan.tag.clone(),
            ids: own.iter().map(|release| release.id).collect(),
        }),
    }
}

/// The writes still missing for the release of `plan`, in their order, or the rule that refuses
/// it. An empty list means that the release is complete: only the check after publication runs.
pub fn decide(
    plan: &Plan,
    expected: &Expected,
    own: Option<Own<'_>>,
    tags: &[TagAt],
    image: &ImageTag,
) -> Result<Vec<Step>, Error> {
    if plan.kind != Kind::Tag {
        return Err(Error::PublishTest {
            version: plan.version.clone(),
        });
    }
    let sha = plan.sha.as_str();
    let marks = marks(plan)?;
    let mut named = tags.iter().filter(|tag| tag.name == plan.tag);
    let tag = named.next();
    if named.next().is_some() {
        return Err(Error::TagTwice {
            tag: plan.tag.clone(),
        });
    }
    // A tag never moves.
    if let Some(tag) = tag.filter(|tag| tag.commit.sha != plan.sha) {
        return Err(Error::TagElsewhere {
            tag: plan.tag.clone(),
            commit: tag.commit.sha.as_str().to_owned(),
            sha: sha.to_owned(),
        });
    }
    if let Some(own) = own.filter(|own| !own.release.draft) {
        if tag.is_none() {
            return Err(Error::PublishedNoTag {
                tag: plan.tag.clone(),
                id: own.release.id,
                sha: sha.to_owned(),
            });
        }
        published(plan, expected, own, marks)?;
        let image = image_step(plan, expected, image)?;
        return Ok(image.into_iter().collect());
    }
    if tag.is_none() {
        return Err(Error::TagGone {
            tag: plan.tag.clone(),
            sha: sha.to_owned(),
        });
    }
    let (on, mut steps, kept) = match own {
        None => (On::Created, vec![Step::CreateDraft { marks }], Vec::new()),
        Some(own) => {
            let (deletions, kept) = draft(plan, expected, own)?;
            (On::Release(own.release.id), deletions, kept)
        }
    };
    // The order rule again, in the group, for a release that is not yet published.
    gate::order(&Version::parse(&plan.version)?, tags)?;
    let missing = expected
        .assets
        .iter()
        .filter(|asset| !kept.contains(&asset.name.as_str()));
    steps.extend(missing.map(|asset| Step::UploadAsset {
        on,
        name: asset.name.clone(),
    }));
    steps.extend(image_step(plan, expected, image)?);
    steps.push(Step::Publish { on, marks });
    Ok(steps)
}

pub const UPLOADED: &str = "uploaded";

fn marks(plan: &Plan) -> Result<Marks, Error> {
    Ok(if Version::parse(&plan.version)?.prerelease() {
        Marks::Prerelease
    } else {
        Marks::Latest
    })
}

/// A published release has its mark, and exactly the assets of this run.
fn published(plan: &Plan, expected: &Expected, own: Own<'_>, marks: Marks) -> Result<(), Error> {
    let release = own.release;
    if release.prerelease != marks.prerelease() {
        return Err(Error::PublishedMarks {
            tag: plan.tag.clone(),
            id: release.id,
            found: release.prerelease,
            expected: marks.prerelease(),
        });
    }
    let differs = |asset: &str, found: String, wanted: String| Error::PublishedDiffers {
        tag: plan.tag.clone(),
        id: release.id,
        asset: asset.to_owned(),
        found,
        expected: wanted,
    };
    for asset in own.assets {
        let wanted = expected
            .assets
            .iter()
            .find(|wanted| wanted.name == asset.name);
        let Some(wanted) = wanted else {
            return Err(differs(
                &asset.name,
                found(asset),
                "no such asset".to_owned(),
            ));
        };
        if asset.state != UPLOADED || asset.digest.as_ref() != Some(&wanted.digest) {
            return Err(differs(
                &asset.name,
                found(asset),
                wanted.digest.to_string(),
            ));
        }
    }
    for wanted in &expected.assets {
        let found = match own
            .assets
            .iter()
            .filter(|asset| asset.name == wanted.name)
            .count()
        {
            1 => continue,
            0 => "missing",
            _ => "two assets",
        };
        return Err(differs(
            &wanted.name,
            found.to_owned(),
            wanted.digest.to_string(),
        ));
    }
    Ok(())
}

/// A draft whose uploaded assets are of this run. It gives the deletions of the assets whose upload
/// did not end, and the names of the assets it keeps. The tag exists, and GitHub publishes the
/// draft at the tag and ignores its target: so the draft is taken whatever it targets, after the
/// check that the tag is at the commit.
fn draft<'a>(
    plan: &Plan,
    expected: &Expected,
    own: Own<'a>,
) -> Result<(Vec<Step>, Vec<&'a str>), Error> {
    let release = own.release;
    let differs = |asset: &Asset, wanted: String| Error::DraftDiffers {
        tag: plan.tag.clone(),
        id: release.id,
        asset: asset.name.clone(),
        found: found(asset),
        expected: wanted,
    };
    let mut steps = Vec::new();
    let mut kept: Vec<&str> = Vec::new();
    for asset in own.assets {
        let wanted = expected
            .assets
            .iter()
            .find(|wanted| wanted.name == asset.name);
        let Some(wanted) = wanted else {
            return Err(differs(asset, "no such asset".to_owned()));
        };
        if asset.state != UPLOADED {
            steps.push(Step::DeleteAsset {
                release: release.id,
                asset: asset.id,
                name: asset.name.clone(),
            });
            continue;
        }
        if kept.contains(&asset.name.as_str()) || asset.digest.as_ref() != Some(&wanted.digest) {
            return Err(differs(asset, wanted.digest.to_string()));
        }
        kept.push(&asset.name);
    }
    Ok((steps, kept))
}

/// The image tag holds the image of this run, or nothing yet, which gives the push.
fn image_step(plan: &Plan, expected: &Expected, image: &ImageTag) -> Result<Option<Step>, Error> {
    match image {
        ImageTag::Missing => Ok(Some(Step::PushImage)),
        ImageTag::At(digest) if *digest == expected.image => Ok(None),
        ImageTag::At(digest) => Err(Error::ImageOther {
            image: plan.image.clone(),
            version: plan.version.clone(),
            found: digest.to_string(),
            expected: expected.image.to_string(),
        }),
    }
}

/// What an asset holds, for a refusal.
fn found(asset: &Asset) -> String {
    match (&asset.digest, asset.state.as_str()) {
        (_, state) if state != UPLOADED => format!("an upload in the state {state:?}"),
        (Some(digest), _) => digest.to_string(),
        (None, _) => "no digest".to_owned(),
    }
}

/// The check after publication: the release of `plan`, read again, is published, and `decide` finds
/// nothing left to write on it. So it holds every asset and digest, the image digest, its mark, and
/// its tag at the planned commit, by the same rules as the decision.
pub fn verify(
    plan: &Plan,
    expected: &Expected,
    own: Option<Own<'_>>,
    tags: &[TagAt],
    image: &ImageTag,
) -> Result<(), Error> {
    let incomplete = |steps: String| Error::PublishedIncomplete {
        tag: plan.tag.clone(),
        steps,
    };
    let Some(own) = own.filter(|own| !own.release.draft) else {
        return Err(Error::NotPublished {
            tag: plan.tag.clone(),
        });
    };
    let steps = decide(plan, expected, Some(own), tags, image)?;
    if steps.is_empty() {
        Ok(())
    } else {
        let steps: Vec<String> = steps.iter().map(Step::describe).collect();
        Err(incomplete(steps.join(", ")))
    }
}

impl Step {
    /// The step in words, for a message.
    pub fn describe(&self) -> String {
        match self {
            Self::CreateDraft { .. } => "create the draft".to_owned(),
            Self::DeleteAsset { name, .. } => format!("delete the asset {name}"),
            Self::UploadAsset { name, .. } => format!("upload {name}"),
            Self::PushImage => "push the image".to_owned(),
            Self::Publish { .. } => "publish the draft".to_owned(),
        }
    }
}

/// The IDs of releases, for a message.
pub fn ids(ids: &[ReleaseId]) -> String {
    let ids: Vec<String> = ids.iter().map(ToString::to_string).collect();
    ids.join(", ")
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::panic)]
mod tests {
    use serde_json::{Value, json};

    use super::*;

    const SHA: &str = "0123456789abcdef0123456789abcdef01234567";
    const OTHER: &str = "fedcba9876543210fedcba9876543210fedcba98";
    const ALPHA: &str = "0.1.0-alpha.1";
    const ON: On = On::Release(ReleaseId(5));

    /// `sha256:` and 64 times the hexadecimal digit `c`.
    fn digest(c: char) -> String {
        format!("sha256:{}", c.to_string().repeat(64))
    }

    fn plan(kind: Kind, version: &str) -> Plan {
        Plan {
            sha: Sha::read("sha", SHA).expect("sha"),
            kind,
            tag: format!("v{version}"),
            version: version.to_owned(),
            cargo_version: version.to_owned(),
            image: "ghcr.io/bitcldr/tadoru".to_owned(),
            notes_from: None,
            run_id: 9000,
            run_number: 42,
            helper_sha256: "0".repeat(64),
            macos: false,
        }
    }

    /// A tag run of a pre-release.
    fn alpha() -> Plan {
        plan(Kind::Tag, ALPHA)
    }

    /// The tag of `alpha`, at the planned commit.
    fn own_tag() -> Vec<TagAt> {
        tag_at(&format!("v{ALPHA}"), SHA)
    }

    fn stable() -> Plan {
        plan(Kind::Tag, "0.2.0")
    }

    /// An alpha tag, a stable tag and a release candidate tag, each with its `prerelease` mark.
    fn kinds() -> [(Plan, bool); 3] {
        [
            (alpha(), true),
            (stable(), false),
            (plan(Kind::Tag, "0.2.0-rc.1"), true),
        ]
    }

    /// The names of the assets of `version`, in the order of their upload: the two archives, the
    /// install script and `SHA256SUMS`.
    fn names(version: &str) -> [String; 4] {
        let archive = |arch| format!("tadoru-{version}-linux-{arch}.tar.gz");
        [
            archive("amd64"),
            archive("arm64"),
            "tadoru-install.sh".to_owned(),
            "SHA256SUMS".to_owned(),
        ]
    }

    /// The steps of a publication from nothing where the image is there: the draft, an upload of
    /// each asset, and the publication.
    fn fresh() -> usize {
        names(ALPHA).len() + 2
    }

    fn expected_of(version: &str) -> Expected {
        let assets = names(version)
            .into_iter()
            .zip(['a', 'b', 'd', 'c'])
            .map(|(name, c)| ExpectedAsset {
                name,
                digest: Digest::try_from(digest(c)).expect("digest"),
            })
            .collect();
        Expected::new(assets, Digest::try_from(digest('e')).expect("digest")).expect("expected")
    }

    fn release(draft: bool, prerelease: bool, target: &str) -> Release {
        release_of(&format!("v{ALPHA}"), draft, prerelease, target)
    }

    fn release_of(tag: &str, draft: bool, prerelease: bool, target: &str) -> Release {
        with_id(5, tag, draft, prerelease, target)
    }

    fn with_id(id: u64, tag: &str, draft: bool, prerelease: bool, target: &str) -> Release {
        let release = json!({ "id": id, "tag_name": tag, "draft": draft,
            "prerelease": prerelease, "target_commitish": target, "name": "x" });
        serde_json::from_value(release).expect("release")
    }

    /// An asset as GitHub lists it, with the digest digit `c`, or a null digest.
    fn asset(id: u64, name: &str, state: &str, c: Option<char>) -> Asset {
        let digest = c.map_or(Value::Null, |c| json!(digest(c)));
        let asset = json!({ "id": id, "name": name, "state": state, "digest": digest,
            "size": 10, "label": "" });
        serde_json::from_value(asset).expect("asset")
    }

    /// The assets of a complete release of `version`: the archives with the IDs 1 and 2,
    /// `SHA256SUMS` with 3, and the install script with 8.
    fn uploaded_of(version: &str) -> Vec<Asset> {
        let [amd, arm, script, sums] = names(version);
        vec![
            asset(1, &amd, "uploaded", Some('a')),
            asset(2, &arm, "uploaded", Some('b')),
            asset(3, &sums, "uploaded", Some('c')),
            asset(8, &script, "uploaded", Some('d')),
        ]
    }

    fn uploaded() -> Vec<Asset> {
        uploaded_of(ALPHA)
    }

    /// The tags `(name, commit)`, as the list of tags gives them.
    fn tags(list: &[(&str, &str)]) -> Vec<TagAt> {
        let list = list
            .iter()
            .map(|(name, sha)| {
                json!({ "name": name, "commit": { "sha": sha, "url": "u" },
                    "zipball_url": "z", "tarball_url": "t", "node_id": "n" })
            })
            .collect();
        serde_json::from_value(Value::Array(list)).expect("tags")
    }

    fn tag_at(name: &str, sha: &str) -> Vec<TagAt> {
        tags(&[(name, sha)])
    }

    fn image(c: Option<char>) -> ImageTag {
        c.map_or(ImageTag::Missing, |c| {
            ImageTag::At(Digest::try_from(digest(c)).expect("digest"))
        })
    }

    fn run(
        plan: &Plan,
        own: Option<(&Release, &[Asset])>,
        tags: &[TagAt],
        image: &ImageTag,
    ) -> Result<Vec<Step>, Error> {
        let own = own.map(|(release, assets)| Own { release, assets });
        decide(plan, &expected_of(&plan.version), own, tags, image)
    }

    fn up(on: On, name: &str) -> Step {
        Step::UploadAsset {
            on,
            name: name.to_owned(),
        }
    }

    fn steps(found: Result<Vec<Step>, Error>) -> Vec<Step> {
        found.unwrap_or_else(|error| panic!("refused: {error}"))
    }

    #[test]
    fn with_nothing_on_github_a_draft_is_made_with_every_write() {
        let [amd, arm, script, sums] = names(ALPHA);
        let mut all = vec![Step::CreateDraft {
            marks: Marks::Prerelease,
        }];
        all.extend([&amd, &arm, &script, &sums].map(|name| up(On::Created, name)));
        all.extend([
            Step::PushImage,
            Step::Publish {
                on: On::Created,
                marks: Marks::Prerelease,
            },
        ]);
        assert_eq!(steps(run(&alpha(), None, &own_tag(), &image(None))), all);
        // A stable tag is the latest release, and a pre-release tag is not.
        for (version, marks) in [("0.2.0", Marks::Latest), ("0.2.0-rc.1", Marks::Prerelease)] {
            let tagged = plan(Kind::Tag, version);
            let tags = tag_at(&tagged.tag, SHA);
            let found = steps(run(&tagged, None, &tags, &image(Some('e'))));
            assert_eq!(
                found.first(),
                Some(&Step::CreateDraft { marks }),
                "{version}"
            );
            let publish = Step::Publish {
                on: On::Created,
                marks,
            };
            assert_eq!(found.last(), Some(&publish), "{version}");
            assert_eq!(found.len(), 6, "{version}: the image is there");
        }
    }

    #[test]
    fn an_empty_draft_of_the_commit_resumes_with_every_upload() {
        let draft = release(true, true, SHA);
        let found = run(&alpha(), Some((&draft, &[])), &own_tag(), &image(None));
        let mut all: Vec<Step> = names(ALPHA).iter().map(|name| up(ON, name)).collect();
        all.extend([
            Step::PushImage,
            Step::Publish {
                on: ON,
                marks: Marks::Prerelease,
            },
        ]);
        assert_eq!(steps(found), all);
    }

    #[test]
    fn an_unfinished_asset_is_deleted_and_uploaded_again() {
        let [amd, arm, script, sums] = names(ALPHA);
        let draft = release(true, true, SHA);
        let delete = |asset: u64, name: &str| Step::DeleteAsset {
            release: ReleaseId(5),
            asset: AssetId(asset),
            name: name.to_owned(),
        };
        // A starter with no digest, an open upload, and a starter of the script that holds an
        // older digest.
        let assets = [
            asset(1, &amd, "uploaded", Some('a')),
            asset(2, &arm, "starter", None),
            asset(3, &sums, "open", Some('c')),
            asset(8, &script, "starter", Some('f')),
        ];
        let found = run(
            &alpha(),
            Some((&draft, &assets)),
            &own_tag(),
            &image(Some('e')),
        );
        let publish = Step::Publish {
            on: ON,
            marks: Marks::Prerelease,
        };
        let all = vec![
            delete(2, &arm),
            delete(3, &sums),
            delete(8, &script),
            up(ON, &arm),
            up(ON, &script),
            up(ON, &sums),
            publish,
        ];
        assert_eq!(steps(found), all);
        let obsolete = [asset(7, &amd, "starter", Some('f'))];
        let found = run(
            &alpha(),
            Some((&draft, &obsolete)),
            &own_tag(),
            &image(Some('e')),
        );
        assert_eq!(steps(found)[..2], [delete(7, &amd), up(ON, &amd)]);
    }

    #[test]
    fn a_deleted_asset_is_uploaded_again() {
        // The crash came after the deletion of the asset of arm64 and before its upload.
        let [amd, arm, script, sums] = names(ALPHA);
        let draft = release(true, true, SHA);
        let assets = [
            asset(1, &amd, "uploaded", Some('a')),
            asset(3, &sums, "uploaded", Some('c')),
            asset(8, &script, "uploaded", Some('d')),
        ];
        let found = run(
            &alpha(),
            Some((&draft, &assets)),
            &own_tag(),
            &image(Some('e')),
        );
        let publish = Step::Publish {
            on: ON,
            marks: Marks::Prerelease,
        };
        assert_eq!(steps(found), vec![up(ON, &arm), publish.clone()]);
        // The same after the deletion of the script.
        let assets = [
            asset(1, &amd, "uploaded", Some('a')),
            asset(2, &arm, "uploaded", Some('b')),
            asset(3, &sums, "uploaded", Some('c')),
        ];
        let found = run(
            &alpha(),
            Some((&draft, &assets)),
            &own_tag(),
            &image(Some('e')),
        );
        assert_eq!(steps(found), vec![up(ON, &script), publish]);
    }

    #[test]
    fn a_complete_draft_pushes_the_image_and_publishes() {
        let draft = release(true, true, SHA);
        let publish = Step::Publish {
            on: ON,
            marks: Marks::Prerelease,
        };
        let found = run(
            &alpha(),
            Some((&draft, &uploaded())),
            &own_tag(),
            &image(None),
        );
        assert_eq!(steps(found), vec![Step::PushImage, publish.clone()]);
        let found = run(
            &alpha(),
            Some((&draft, &uploaded())),
            &own_tag(),
            &image(Some('e')),
        );
        assert_eq!(steps(found), vec![publish]);
    }

    #[test]
    fn a_hand_made_draft_with_wrong_marks_is_corrected_at_publication() {
        let draft = release(true, false, SHA);
        let found = run(
            &alpha(),
            Some((&draft, &uploaded())),
            &own_tag(),
            &image(Some('e')),
        );
        let publish = Step::Publish {
            on: ON,
            marks: Marks::Prerelease,
        };
        assert_eq!(steps(found), vec![publish]);
    }

    #[test]
    fn a_tag_run_with_its_tag_and_no_release_goes_on() {
        let tags = tag_at("v0.2.0", SHA);
        let found = steps(run(&stable(), None, &tags, &image(Some('e'))));
        let create = Step::CreateDraft {
            marks: Marks::Latest,
        };
        assert_eq!(found.first(), Some(&create));
    }

    #[test]
    fn a_tag_run_takes_its_draft_whatever_its_target() {
        // GitHub publishes the draft at the existing tag, so the target does not decide. The
        // assets are held all the same.
        for (version, marks) in [("0.2.0", Marks::Latest), ("0.2.0-rc.1", Marks::Prerelease)] {
            let tagged = plan(Kind::Tag, version);
            let tags = tag_at(&tagged.tag, SHA);
            let [amd, arm, script, sums] = names(version);
            let assets = [
                asset(1, &amd, "uploaded", Some('a')),
                asset(2, &arm, "starter", None),
            ];
            for target in [SHA, "main", OTHER] {
                let draft = release_of(&tagged.tag, true, marks == Marks::Prerelease, target);
                let found = run(&tagged, Some((&draft, &assets)), &tags, &image(None));
                let all = vec![
                    Step::DeleteAsset {
                        release: ReleaseId(5),
                        asset: AssetId(2),
                        name: arm.clone(),
                    },
                    up(ON, &arm),
                    up(ON, &script),
                    up(ON, &sums),
                    Step::PushImage,
                    Step::Publish { on: ON, marks },
                ];
                assert_eq!(steps(found), all, "{version} {target}");
            }
            let changed = |replace: Asset| [asset(1, &amd, "uploaded", Some('a')), replace];
            for (case, assets, name) in [
                (
                    "other digest",
                    changed(asset(2, &arm, "uploaded", Some('f'))),
                    &arm,
                ),
                ("no digest", changed(asset(2, &arm, "uploaded", None)), &arm),
                (
                    "twice",
                    changed(asset(2, &amd, "uploaded", Some('a'))),
                    &amd,
                ),
                (
                    "unknown name",
                    changed(asset(2, "notes.txt", "uploaded", Some('d'))),
                    &"notes.txt".to_owned(),
                ),
            ] {
                let draft = release_of(&tagged.tag, true, marks == Marks::Prerelease, OTHER);
                let found = run(&tagged, Some((&draft, &assets)), &tags, &image(None));
                assert!(
                    matches!(&found, Err(Error::DraftDiffers { asset, .. }) if asset == name),
                    "{version} {case}: {found:?}"
                );
            }
        }
    }

    #[test]
    fn a_draft_asset_of_other_bytes_is_refused() {
        let [amd, ..] = names(ALPHA);
        let draft = release(true, true, SHA);
        let mut other = uploaded();
        other[0] = asset(1, &amd, "uploaded", Some('f'));
        let mut no_digest = uploaded();
        no_digest[0] = asset(1, &amd, "uploaded", None);
        let mut unknown = uploaded();
        unknown.push(asset(4, "notes.txt", "starter", None));
        let mut twice = uploaded();
        twice.push(asset(4, &amd, "uploaded", Some('a')));
        let [.., script, _] = names(ALPHA);
        let mut script_other = uploaded();
        script_other[3] = asset(8, &script, "uploaded", Some('f'));
        let mut script_twice = uploaded();
        script_twice.push(asset(9, &script, "uploaded", Some('d')));
        for (case, assets, name) in [
            ("a script of other bytes", script_other, script.as_str()),
            ("the script twice", script_twice, &script),
            ("other digest", other, &amd),
            ("no digest", no_digest, &amd),
            ("unknown name", unknown, "notes.txt"),
            ("twice", twice, &amd),
        ] {
            let found = run(
                &alpha(),
                Some((&draft, &assets)),
                &own_tag(),
                &image(Some('e')),
            );
            assert!(
                matches!(&found, Err(Error::DraftDiffers { asset, .. }) if asset == name),
                "{case}: {found:?}"
            );
        }
    }

    #[test]
    fn the_image_tag_with_another_digest_is_refused() {
        let draft = release(true, true, SHA);
        let published = release(false, true, SHA);
        let tags = own_tag();
        let mut created = vec![Step::CreateDraft {
            marks: Marks::Prerelease,
        }];
        created.extend(names(ALPHA).iter().map(|name| up(On::Created, name)));
        created.push(Step::Publish {
            on: On::Created,
            marks: Marks::Prerelease,
        });
        let publish = vec![Step::Publish {
            on: ON,
            marks: Marks::Prerelease,
        }];
        for (own, all) in [
            (None, created),
            (Some((&draft, &uploaded()[..])), publish),
            (Some((&published, &uploaded()[..])), vec![]),
        ] {
            let found = run(&alpha(), own, &tags, &image(Some('f')));
            assert!(
                matches!(&found, Err(Error::ImageOther { found, .. }) if *found == digest('f')),
                "{found:?}"
            );
            // The control: the image of this run adds no step.
            assert_eq!(steps(run(&alpha(), own, &tags, &image(Some('e')))), all);
        }
    }

    #[test]
    fn a_tag_at_another_commit_is_refused() {
        for (plan, prerelease) in kinds() {
            let tags = tag_at(&plan.tag, OTHER);
            let published = release_of(&plan.tag, false, prerelease, SHA);
            let draft = release_of(&plan.tag, true, prerelease, SHA);
            let assets = uploaded_of(&plan.version);
            for own in [
                None,
                Some((&draft, &assets[..])),
                Some((&published, &assets[..])),
            ] {
                let found = run(&plan, own, &tags, &image(Some('e')));
                assert!(
                    matches!(&found, Err(Error::TagElsewhere { commit, .. }) if commit == OTHER),
                    "{found:?}"
                );
            }
        }
    }

    #[test]
    fn a_tag_named_twice_is_refused_in_either_order() {
        let published = release(false, true, SHA);
        let own = Some((&published, &uploaded()[..]));
        let name = "v0.1.0-alpha.1";
        for list in [[(name, SHA), (name, OTHER)], [(name, OTHER), (name, SHA)]] {
            let found = run(&alpha(), own, &tags(&list), &image(Some('e')));
            assert!(matches!(found, Err(Error::TagTwice { .. })), "{found:?}");
        }
        let list = tags(&[(name, SHA), ("v0.1.0", OTHER)]);
        assert_eq!(steps(run(&alpha(), own, &list, &image(Some('e')))), vec![]);
    }

    #[test]
    fn two_releases_of_one_tag_are_refused() {
        let list = |tags: &[(u64, &str)]| -> Vec<Release> {
            let list = tags
                .iter()
                .map(|(id, tag)| {
                    json!({ "id": id, "tag_name": tag, "draft": true,
                    "prerelease": true, "target_commitish": SHA })
                })
                .collect();
            serde_json::from_value(Value::Array(list)).expect("releases")
        };
        let one = list(&[(9, "v0.1.0-alpha.2"), (5, "v0.1.0-alpha.1"), (3, "v0.1.0")]);
        let found = own_release(&alpha(), &one).expect("one");
        assert_eq!(found.map(|release| release.id), Some(ReleaseId(5)));
        assert!(matches!(own_release(&alpha(), &one[..1]), Ok(None)));
        let two = list(&[(5, "v0.1.0-alpha.1"), (3, "v0.1.0"), (8, "v0.1.0-alpha.1")]);
        let found = own_release(&alpha(), &two);
        assert!(
            matches!(&found, Err(Error::ReleaseTwice { ids, .. })
                if *ids == [ReleaseId(5), ReleaseId(8)]),
            "{found:?}"
        );
    }

    #[test]
    fn the_expected_assets_are_not_empty_and_named_once() {
        let image = || Digest::try_from(digest('e')).expect("digest");
        let asset = |name: &str| ExpectedAsset {
            name: name.to_owned(),
            digest: Digest::try_from(digest('a')).expect("digest"),
        };
        let found = Expected::new(vec![], image());
        assert!(matches!(found, Err(Error::ExpectedAssets { .. })), "empty");
        let found = Expected::new(vec![asset("a"), asset("b"), asset("a")], image());
        assert!(
            matches!(&found, Err(Error::ExpectedAssets { detail }) if detail.starts_with("a ")),
            "twice"
        );
        let found = Expected::new(vec![asset("a"), asset("b")], image()).expect("the control");
        assert_eq!(found.assets.len(), 2);
    }

    #[test]
    fn a_digest_is_sha256_and_64_lower_hex() {
        assert_eq!(
            Digest::try_from(digest('a')).expect("digest").to_string(),
            digest('a')
        );
        for bad in [
            format!("sha256:{}", "A".repeat(64)),
            format!("sha256:{}", "g".repeat(64)),
            format!("sha256:{}", "a".repeat(63)),
            format!("sha256:{}", "a".repeat(65)),
            format!("sha512:{}", "a".repeat(64)),
            "a".repeat(64),
            String::new(),
        ] {
            let found = Digest::try_from(bad.clone());
            assert!(
                matches!(found, Err(Error::BadDigest { value }) if value == bad),
                "{bad}"
            );
            let asset =
                json!({ "id": 1, "name": "SHA256SUMS", "state": "uploaded", "digest": bad });
            assert!(serde_json::from_value::<Asset>(asset).is_err(), "{bad}");
        }
        let null = json!({ "id": 1, "name": "SHA256SUMS", "state": "starter", "digest": null });
        let null: Asset = serde_json::from_value(null).expect("a null digest");
        assert_eq!(null.digest, None);
    }

    // The published path.

    #[test]
    fn a_published_release_with_the_same_bytes_needs_no_release_write() {
        for (plan, prerelease) in kinds() {
            // The target of a published release does not count: the tag holds the commit.
            let published = release_of(&plan.tag, false, prerelease, "main");
            let tags = tag_at(&plan.tag, SHA);
            let assets = uploaded_of(&plan.version);
            let own = Some((&published, &assets[..]));
            // A crash after publication, or a check that passed: only the check runs again.
            assert_eq!(steps(run(&plan, own, &tags, &image(Some('e')))), vec![]);
            // An image that went missing is pushed again, and nothing else.
            let found = run(&plan, own, &tags, &image(None));
            assert_eq!(steps(found), vec![Step::PushImage], "{}", plan.tag);
        }
    }

    #[test]
    fn a_published_release_with_wrong_marks_is_refused() {
        for (plan, prerelease) in kinds() {
            let tags = tag_at(&plan.tag, SHA);
            let assets = uploaded_of(&plan.version);
            let wrong = release_of(&plan.tag, false, !prerelease, SHA);
            let found = run(&plan, Some((&wrong, &assets)), &tags, &image(Some('e')));
            assert!(
                matches!(found, Err(Error::PublishedMarks { found, expected, .. })
                    if found != prerelease && expected == prerelease),
                "{}: {found:?}",
                plan.tag
            );
            let right = release_of(&plan.tag, false, prerelease, SHA);
            let found = run(&plan, Some((&right, &assets)), &tags, &image(Some('e')));
            assert_eq!(steps(found), vec![], "the control");
        }
    }

    #[test]
    fn a_published_release_whose_assets_differ_is_refused() {
        for (plan, prerelease) in kinds() {
            let [_, arm, script, sums] = names(&plan.version);
            let published = release_of(&plan.tag, false, prerelease, SHA);
            let tags = tag_at(&plan.tag, SHA);
            let changed = |replace: Asset| {
                let mut assets = uploaded_of(&plan.version);
                assets[1] = replace;
                assets
            };
            let added = |extra: Asset| {
                let mut assets = uploaded_of(&plan.version);
                assets.push(extra);
                assets
            };
            // A release of the archives and the sums alone, as every release before the script.
            let without_script = uploaded_of(&plan.version)[..3].to_vec();
            let without_sums: Vec<Asset> = uploaded_of(&plan.version)
                .into_iter()
                .filter(|asset| asset.name != sums)
                .collect();
            let script_changed = |replace: Asset| {
                let mut assets = uploaded_of(&plan.version);
                assets[3] = replace;
                assets
            };
            for (case, assets, name) in [
                (
                    "other digest",
                    changed(asset(2, &arm, "uploaded", Some('f'))),
                    arm.as_str(),
                ),
                ("no digest", changed(asset(2, &arm, "uploaded", None)), &arm),
                (
                    "not uploaded",
                    changed(asset(2, &arm, "starter", Some('b'))),
                    &arm,
                ),
                (
                    "extra",
                    added(asset(4, "notes.txt", "uploaded", Some('d'))),
                    "notes.txt",
                ),
                ("twice", added(asset(4, &arm, "uploaded", Some('b'))), &arm),
                ("missing", without_sums, &sums),
                ("no script", without_script, &script),
                (
                    "a script of other bytes",
                    script_changed(asset(8, &script, "uploaded", Some('f'))),
                    &script,
                ),
                (
                    "a script not uploaded",
                    script_changed(asset(8, &script, "starter", Some('d'))),
                    &script,
                ),
                (
                    "the script twice",
                    added(asset(9, &script, "uploaded", Some('d'))),
                    &script,
                ),
            ] {
                let found = run(&plan, Some((&published, &assets)), &tags, &image(Some('e')));
                assert!(
                    matches!(&found, Err(Error::PublishedDiffers { asset, .. }) if asset == name),
                    "{} {case}: {found:?}",
                    plan.tag
                );
            }
        }
    }

    #[test]
    fn a_published_release_without_its_tag_is_refused() {
        for (plan, prerelease) in kinds() {
            let published = release_of(&plan.tag, false, prerelease, SHA);
            let assets = uploaded_of(&plan.version);
            let own = Some((&published, &assets[..]));
            let other = tag_at("v0.0.9", SHA);
            for tags in [&[][..], &other[..]] {
                let found = run(&plan, own, tags, &image(Some('e')));
                assert!(
                    matches!(
                        found,
                        Err(Error::PublishedNoTag {
                            id: ReleaseId(5),
                            ..
                        })
                    ),
                    "{}: {found:?}",
                    plan.tag
                );
            }
        }
    }

    #[test]
    fn a_tag_run_whose_tag_is_gone_is_refused() {
        // The tag was deleted after the run started: publication must not make it again.
        let draft = release_of("v0.2.0", true, false, SHA);
        for own in [None, Some((&draft, &[][..]))] {
            let found = run(&stable(), own, &[], &image(Some('e')));
            assert!(
                matches!(&found, Err(Error::TagGone { tag, .. }) if tag == "v0.2.0"),
                "{found:?}"
            );
            let tags = tag_at("v0.2.0", SHA);
            let found = steps(run(&stable(), own, &tags, &image(Some('e'))));
            let publish = found.last().expect("the control publishes");
            assert!(matches!(
                publish,
                Step::Publish {
                    marks: Marks::Latest,
                    ..
                }
            ));
        }
        // A pre-release tag run the same.
        let found = run(&alpha(), None, &[], &image(Some('e')));
        assert!(
            matches!(&found, Err(Error::TagGone { tag, .. }) if *tag == format!("v{ALPHA}")),
            "{found:?}"
        );
        assert_eq!(
            steps(run(&alpha(), None, &own_tag(), &image(Some('e')))).len(),
            fresh()
        );
    }

    // The order rule again, and the plan of a test build.

    const THIRD: &str = "00112233445566778899aabbccddeeff00112233";

    #[test]
    fn a_lower_version_after_a_higher_one_is_refused() {
        let draft = release_of("v0.2.0", true, false, SHA);
        let higher = tags(&[("v0.2.0", SHA), ("v0.3.0", OTHER)]);
        for own in [None, Some((&draft, &[][..]))] {
            let found = run(&stable(), own, &higher, &image(Some('e')));
            assert!(
                matches!(&found, Err(Error::Order { tag, .. }) if tag == "v0.3.0"),
                "{found:?}"
            );
        }
        let own_name = format!("v{ALPHA}");
        let draft = release(true, true, SHA);
        for own in [None, Some((&draft, &uploaded()[..]))] {
            let newer = tags(&[(&own_name, SHA), ("v0.1.0-beta.1", OTHER)]);
            let found = run(&alpha(), own, &newer, &image(Some('e')));
            assert!(
                matches!(&found, Err(Error::Order { tag, .. }) if tag == "v0.1.0-beta.1"),
                "{found:?}"
            );
            // The control: an older release tag, and a tag that is not a release tag, such as one
            // of a build of main from before, do not block it.
            let older = tags(&[
                (&own_name, SHA),
                ("v0.0.9", OTHER),
                ("v0.1.0-dev.60", THIRD),
            ]);
            assert!(
                !steps(run(&alpha(), own, &older, &image(Some('e')))).is_empty(),
                "the control"
            );
        }
    }

    #[test]
    fn the_plan_of_a_test_build_is_never_published() {
        let test = plan(Kind::Test, ALPHA);
        let published = release(false, true, SHA);
        let draft = release(true, true, SHA);
        let assets = uploaded();
        for own in [
            None,
            Some((&draft, &assets[..])),
            Some((&published, &assets[..])),
        ] {
            let found = run(&test, own, &own_tag(), &image(None));
            assert!(
                matches!(&found, Err(Error::PublishTest { version }) if version == ALPHA),
                "{found:?}"
            );
        }
        let found = check(
            &test,
            Some((&published, &assets)),
            &own_tag(),
            &image(Some('e')),
        );
        assert!(matches!(found, Err(Error::PublishTest { .. })), "{found:?}");
    }

    // The check after publication.

    fn check(
        plan: &Plan,
        own: Option<(&Release, &[Asset])>,
        tags: &[TagAt],
        image: &ImageTag,
    ) -> Result<(), Error> {
        let own = own.map(|(release, assets)| Own { release, assets });
        verify(plan, &expected_of(&plan.version), own, tags, image)
    }

    #[test]
    fn the_check_passes_a_complete_published_release() {
        for (plan, prerelease) in kinds() {
            let published = release_of(&plan.tag, false, prerelease, SHA);
            let assets = uploaded_of(&plan.version);
            let tags = tag_at(&plan.tag, SHA);
            let found = check(&plan, Some((&published, &assets)), &tags, &image(Some('e')));
            assert!(matches!(found, Ok(())), "{}: {found:?}", plan.tag);
        }
    }

    #[test]
    fn the_check_fails_what_publication_did_not_finish() {
        let plan = alpha();
        let published = release(false, true, SHA);
        let draft = release(true, true, SHA);
        let assets = uploaded();
        let own = Some((&published, &assets[..]));
        let at = tag_at(&plan.tag, SHA);
        let e = image(Some('e'));
        // The tag at another commit, named twice, or gone.
        let elsewhere = check(&plan, own, &tag_at(&plan.tag, OTHER), &e);
        assert!(
            matches!(&elsewhere, Err(Error::TagElsewhere { commit, .. }) if commit == OTHER),
            "{elsewhere:?}"
        );
        let named_twice = tags(&[(plan.tag.as_str(), SHA), (plan.tag.as_str(), SHA)]);
        assert!(matches!(
            check(&plan, own, &named_twice, &e),
            Err(Error::TagTwice { .. })
        ));
        assert!(matches!(
            check(&plan, own, &[], &e),
            Err(Error::PublishedNoTag { .. })
        ));
        // A draft, or no release.
        for own in [Some((&draft, &assets[..])), None] {
            let found = check(&plan, own, &at, &e);
            assert!(
                matches!(found, Err(Error::NotPublished { .. })),
                "{found:?}"
            );
        }
        // The wrong mark.
        let marked = release(false, false, SHA);
        let found = check(&plan, Some((&marked, &assets)), &at, &e);
        assert!(
            matches!(found, Err(Error::PublishedMarks { .. })),
            "{found:?}"
        );
        // An asset missing, extra, named twice, with no digest or another digest.
        let [amd, ..] = names(ALPHA);
        let mut extra = uploaded();
        extra.push(asset(4, "notes.txt", "uploaded", Some('d')));
        let mut twice = uploaded();
        twice.push(asset(4, &amd, "uploaded", Some('a')));
        let mut no_digest = uploaded();
        no_digest[0] = asset(1, &amd, "uploaded", None);
        let mut other = uploaded();
        other[0] = asset(1, &amd, "uploaded", Some('f'));
        for (case, assets) in [
            ("missing", uploaded()[1..].to_vec()),
            ("extra", extra),
            ("twice", twice),
            ("no digest", no_digest),
            ("another digest", other),
        ] {
            let found = check(&plan, Some((&published, &assets)), &at, &e);
            assert!(
                matches!(found, Err(Error::PublishedDiffers { .. })),
                "{case}: {found:?}"
            );
        }
        // The image missing, or another image.
        let found = check(&plan, own, &at, &image(None));
        assert!(
            matches!(&found, Err(Error::PublishedIncomplete { steps, .. }) if steps == "push the image"),
            "{found:?}"
        );
        let found = check(&plan, own, &at, &image(Some('f')));
        assert!(matches!(found, Err(Error::ImageOther { .. })), "{found:?}");
    }
}
