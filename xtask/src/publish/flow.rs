//! The loop of `release publish`: observe, decide, write one step, observe until the write shows,
//! decide again. A write runs once. A write that fails, or whose answer is lost, stops the run
//! after one bounded read that says what GitHub holds. Right before a deletion, an upload or a
//! publication, the release is read again by its ID and must still be a draft. The check after
//! publication, on fresh reads, is the only success of the final stage.

use std::path::Path;

use super::{Observation, Outcome, Reader};
use crate::error::Error;
use crate::event::Sha;
use crate::plan::{Kind, Plan};
use crate::publication::{
    Ancestry, Decision, Expected, History, ImageTag, On, Release, Step, TagAt, UPLOADED, decide,
    verify,
};
use crate::publish::write::{self, Sent};

/// The two stages of `release publish`. Between them, once the repository is public, the
/// attestation steps of the workflow run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum Stage {
    /// The draft, its assets and the image. Never a publication.
    Draft,
    /// The publication alone, then the check.
    Final,
}

/// One publish run: the plan, the bytes it publishes, and where they are.
pub struct Job<'j> {
    pub plan: &'j Plan,
    pub expected: &'j Expected,
    pub repository: &'j str,
    /// The private copy of the payload that passed the full check.
    pub payload: &'j Path,
    /// A private directory for the request files of the writes.
    pub requests: &'j Path,
    pub stage: Stage,
    /// The draft stage stops on purpose once the uploads are complete.
    pub stop_after_upload: bool,
}

/// How a stage ended with success.
#[derive(Debug)]
pub enum Done {
    /// The draft stage wrote what it may. `next` is "publish" or "check".
    Drafted { next: &'static str },
    /// The final stage passed the check after publication.
    Verified(Verified),
}

/// The proof that the check after publication passed for the release of one plan in one
/// repository, with what it read. Only the check makes one, and pruning takes it.
#[derive(Debug)]
pub struct Verified {
    repository: String,
    tag: String,
    sha: Sha,
    releases: Vec<Release>,
    tags: Vec<TagAt>,
}

impl Verified {
    /// The tag of the release that the check passed.
    pub fn tag(&self) -> &str {
        &self.tag
    }

    /// The releases and the tags that the check read, which hold the release it passed.
    pub fn into_lists(self) -> (Vec<Release>, Vec<TagAt>) {
        (self.releases, self.tags)
    }

    /// A proof for the tests of pruning, which start after the check.
    #[cfg(test)]
    pub(super) fn of_lists(
        plan: &Plan,
        repository: &str,
        releases: Vec<Release>,
        tags: Vec<TagAt>,
    ) -> Self {
        Self {
            repository: repository.to_owned(),
            tag: plan.tag.clone(),
            sha: plan.sha.clone(),
            releases,
            tags,
        }
    }

    /// Whether this proof is of `plan` in `repository`.
    pub fn of(&self, plan: &Plan, repository: &str) -> bool {
        self.repository == repository && self.tag == plan.tag && self.sha == plan.sha
    }
}

/// Whether the draft stage stops on purpose after the uploads. Only a run by hand takes the flag,
/// only in the draft stage, and it stops on attempt 1 alone. A flag with an attempt that is missing
/// or not a number from 1 up is refused, so a broken variable never turns it off.
pub fn stop_after_upload(
    flag: bool,
    stage: Stage,
    event: &str,
    attempt: Option<&str>,
) -> Result<bool, Error> {
    if !flag {
        return Ok(false);
    }
    if stage == Stage::Final {
        return Err(Error::StopOnFinal);
    }
    if event != "workflow_dispatch" {
        return Err(Error::StopNotByHand {
            event: event.to_owned(),
        });
    }
    let name = "GITHUB_RUN_ATTEMPT";
    let value = attempt.ok_or(Error::MissingVariable { name })?;
    let number = value.parse::<u64>().ok().filter(|number| *number >= 1);
    let number = number.ok_or_else(|| Error::BadNumber {
        name,
        value: value.to_owned(),
    })?;
    Ok(number == 1)
}

/// Runs the stage of `job`.
pub fn publish(reader: &mut Reader<'_, '_>, job: &Job<'_>) -> Result<Done, Error> {
    let plan = job.plan;
    let mut observation = reader.observe(reader.budget.first, |_| Outcome::Accept)?;
    let mut ancestry: Option<Ancestry> = None;
    let mut written: Vec<Step> = Vec::new();
    loop {
        let own = observation.own(plan)?;
        let history = History {
            releases: &observation.releases,
            ancestry: ancestry.as_ref(),
        };
        let image = &observation.image;
        let steps = match decide(plan, job.expected, own, &observation.tags, image, history)? {
            Decision::Compare { base, head } => {
                if ancestry
                    .as_ref()
                    .is_some_and(|known| known.base == base && known.head == head)
                {
                    return Err(Error::Internal {
                        detail: "the decision asked twice for one comparison".to_owned(),
                    });
                }
                ancestry = Some(reader.relation(&base, &head)?);
                continue;
            }
            Decision::Write(steps) => steps,
        };
        let uploads_done = !steps.iter().any(|step| {
            matches!(
                step,
                Step::CreateDraft { .. } | Step::DeleteAsset { .. } | Step::UploadAsset { .. }
            )
        });
        if job.stage == Stage::Draft && uploads_done && job.stop_after_upload {
            return Err(Error::StoppedAfterUpload);
        }
        let Some(step) = steps.first() else {
            break;
        };
        match (job.stage, step) {
            (Stage::Draft, Step::Publish { .. }) => break,
            (Stage::Final, Step::Publish { .. }) | (Stage::Draft, _) => {}
            (Stage::Final, _) => {
                let steps: Vec<String> = steps.iter().map(Step::describe).collect();
                return Err(Error::StageIncomplete {
                    steps: steps.join(", "),
                });
            }
        }
        if written.contains(step) {
            return Err(Error::Internal {
                detail: format!("the run would {} a second time", step.describe()),
            });
        }
        write_step(reader, job, step)?;
        written.push(step.clone());
        let settle = reader.budget.settle;
        observation = reader
            .observe(settle, |found| witness(job, step, found))
            .map_err(|error| match error {
                Error::Unsettled { seconds, .. } => Error::WriteUnseen {
                    step: step.describe(),
                    seconds,
                },
                error => error,
            })?;
        // The publication is the last write: the check reads what follows, such as the tag.
        if matches!(step, Step::Publish { .. }) {
            break;
        }
    }
    match job.stage {
        Stage::Draft => {
            let next = if observation.own(plan)?.is_some_and(|own| !own.release.draft) {
                "check"
            } else {
                "publish"
            };
            Ok(Done::Drafted { next })
        }
        Stage::Final => {
            let settle = reader.budget.settle;
            let checked = reader.observe(settle, |found| check(job, found))?;
            Ok(Done::Verified(Verified {
                repository: job.repository.to_owned(),
                tag: plan.tag.clone(),
                sha: plan.sha.clone(),
                releases: checked.releases,
                tags: checked.tags,
            }))
        }
    }
}

/// Runs the write of `step` once, after its guard read. A write that did not answer done stops
/// the run after one bounded read that says what GitHub holds.
fn write_step(reader: &mut Reader<'_, '_>, job: &Job<'_>, step: &Step) -> Result<(), Error> {
    let plan = job.plan;
    let created = || Error::Internal {
        detail: format!("the step to {} names no release", step.describe()),
    };
    let sent = match step {
        Step::CreateDraft { marks } => {
            // A list may miss a release that exists. A published one is found by its tag.
            if let Some(id) = reader.release_by_tag(&plan.tag)? {
                return Err(Error::StaleList {
                    tag: plan.tag.clone(),
                    id,
                });
            }
            let notes = reader.notes(plan)?;
            reader.create_draft(plan, *marks, &notes, job.requests)?
        }
        Step::DeleteAsset { release, asset, .. } => {
            let found = guard(reader, job, *release)?;
            let unfinished = found
                .assets
                .iter()
                .any(|found| found.id == *asset && found.state != UPLOADED);
            if !unfinished {
                return Err(Error::StaleDraft {
                    id: *release,
                    detail: format!("its asset {asset} is no longer an unfinished upload"),
                });
            }
            reader.delete_asset(*asset)?
        }
        Step::UploadAsset { on, name } => {
            let On::Release(id) = on else {
                return Err(created());
            };
            let found = guard(reader, job, *id)?;
            if found.assets.iter().any(|asset| asset.name == *name) {
                return Err(Error::StaleDraft {
                    id: *id,
                    detail: format!("it already holds an asset {name}"),
                });
            }
            let url = write::upload_url(&found.upload_url, job.repository, *id, name)?;
            reader.upload_asset(&url, job.payload, name)?
        }
        Step::PushImage => reader.push_image(plan, job.payload)?,
        Step::Publish { on, marks } => {
            let On::Release(id) = on else {
                return Err(created());
            };
            let found = guard(reader, job, *id)?;
            complete(job, &found).map_err(|detail| Error::StaleDraft { id: *id, detail })?;
            reader.publish(*id, *marks, job.requests)?
        }
    };
    let Sent::Failed(answer) = sent else {
        return Ok(());
    };
    let settle = reader.budget.settle;
    let describe = step.describe();
    Err(
        match reader.observe(settle, |found| witness(job, step, found)) {
            Ok(_) => Error::WriteUnanswered {
                step: describe,
                answer,
            },
            Err(Error::Unsettled { .. }) => Error::WriteFailed {
                step: describe,
                hint: write::hint(&answer, &plan.tag),
                answer,
            },
            // What the read found, which refuses the run on its own.
            Err(refusal @ (Error::WriteConflict { .. } | Error::ReleaseTwice { .. })) => refusal,
            Err(error) => Error::WriteUnknown {
                step: describe,
                answer,
                read: error.to_string(),
            },
        },
    )
}

/// The release `id`, read again by its ID, is still the draft that the run decided on: a draft of
/// the planned tag, and for a build of main, of the planned commit. A tag run takes its draft
/// whatever it targets, as `decide` does. A list may lag behind a write, and this read does not.
fn guard(
    reader: &mut Reader<'_, '_>,
    job: &Job<'_>,
    id: crate::publication::ReleaseId,
) -> Result<super::ById, Error> {
    let plan = job.plan;
    let found = reader.release(id)?;
    let release = &found.release;
    let stale = |detail: String| Err(Error::StaleDraft { id, detail });
    if release.id != id {
        return stale(format!("GitHub gave the release {}", release.id));
    }
    if release.tag_name != plan.tag {
        return stale(format!("it is of the tag {}", release.tag_name));
    }
    if !release.draft {
        return stale("it is published".to_owned());
    }
    if plan.kind == Kind::Main && release.target_commitish != plan.sha.as_str() {
        return stale(format!("it targets {}", release.target_commitish));
    }
    Ok(found)
}

/// The draft, as read by its ID, holds exactly the assets of this run, each uploaded with its
/// digest, right before it is published.
fn complete(job: &Job<'_>, found: &super::ById) -> Result<(), String> {
    for asset in &found.assets {
        let wanted = job
            .expected
            .assets()
            .iter()
            .find(|wanted| wanted.name == asset.name);
        let Some(wanted) = wanted else {
            return Err(format!(
                "it holds {}, which this run did not make",
                asset.name
            ));
        };
        if asset.state != UPLOADED || asset.digest.as_ref() != Some(&wanted.digest) {
            return Err(format!(
                "its asset {} is not the one this run uploaded",
                asset.name
            ));
        }
    }
    for wanted in job.expected.assets() {
        match found
            .assets
            .iter()
            .filter(|asset| asset.name == wanted.name)
            .count()
        {
            1 => {}
            0 => return Err(format!("it lacks the asset {}", wanted.name)),
            _ => return Err(format!("it holds {} twice", wanted.name)),
        }
    }
    Ok(())
}

/// Whether `observation` shows the write of `step` done with its expected identity and digest,
/// another effect in its place, or not yet.
fn witness(job: &Job<'_>, step: &Step, observation: &Observation) -> Outcome {
    let plan = job.plan;
    let own = match observation.own(plan) {
        Ok(own) => own,
        Err(error) => return Outcome::Refuse(error),
    };
    let conflict = |found: String| {
        Outcome::Refuse(Error::WriteConflict {
            step: step.describe(),
            found,
        })
    };
    let published = own.is_some_and(|own| !own.release.draft);
    match step {
        Step::CreateDraft { .. } => match own {
            None => Outcome::Wait("the new draft".to_owned()),
            Some(_) if published => conflict("a published release".to_owned()),
            Some(own)
                if plan.kind == Kind::Main && own.release.target_commitish != plan.sha.as_str() =>
            {
                conflict(format!(
                    "a draft that targets {}",
                    own.release.target_commitish
                ))
            }
            Some(_) => Outcome::Accept,
        },
        Step::DeleteAsset { asset, .. } => {
            if published {
                conflict("a published release".to_owned())
            } else if observation.assets.iter().any(|found| found.id == *asset) {
                Outcome::Wait(format!("the deletion of the asset {asset}"))
            } else {
                Outcome::Accept
            }
        }
        Step::UploadAsset { name, .. } => {
            let wanted = job
                .expected
                .assets()
                .iter()
                .find(|asset| asset.name == *name);
            let found = observation.assets.iter().find(|asset| asset.name == *name);
            match (found, wanted) {
                (_, None) => conflict(format!("no asset {name} in this run")),
                (None, _) => Outcome::Wait(format!("the asset {name}")),
                (Some(asset), _) if asset.state != UPLOADED => {
                    Outcome::Wait(format!("the end of the upload of {name}"))
                }
                (Some(asset), Some(wanted)) if asset.digest.as_ref() == Some(&wanted.digest) => {
                    Outcome::Accept
                }
                (Some(asset), _) => conflict(format!(
                    "{name} with the digest {}",
                    asset
                        .digest
                        .as_ref()
                        .map_or("none".to_owned(), ToString::to_string)
                )),
            }
        }
        Step::PushImage => match &observation.image {
            ImageTag::Missing => Outcome::Wait("the image tag".to_owned()),
            ImageTag::At(digest) if digest == job.expected.image() => Outcome::Accept,
            ImageTag::At(digest) => conflict(format!("the image with the digest {digest}")),
        },
        Step::Publish { .. } => {
            let mut named = observation.tags.iter().filter(|tag| tag.name == plan.tag);
            match (published, named.next()) {
                (false, _) => Outcome::Wait("the publication".to_owned()),
                (true, None) => Outcome::Wait(format!("the tag {}", plan.tag)),
                (true, Some(tag)) if tag.commit.sha == plan.sha => Outcome::Accept,
                (true, Some(tag)) => conflict(format!(
                    "the tag {} at {}",
                    plan.tag,
                    tag.commit.sha.as_str()
                )),
            }
        }
    }
}

/// The check after publication as a judge: a release that is not yet complete is read again, and
/// any other refusal stops the run.
fn check(job: &Job<'_>, observation: &Observation) -> Outcome {
    let own = match observation.own(job.plan) {
        Ok(own) => own,
        Err(error) => return Outcome::Refuse(error),
    };
    let history = History {
        releases: &observation.releases,
        ancestry: None,
    };
    let checked = verify(
        job.plan,
        job.expected,
        own,
        &observation.tags,
        &observation.image,
        history,
    );
    match checked {
        Ok(()) => Outcome::Accept,
        Err(
            error @ (Error::NotPublished { .. }
            | Error::PublishedNoTag { .. }
            | Error::PublishedIncomplete { .. }),
        ) => Outcome::Wait(error.to_string()),
        Err(error) => Outcome::Refuse(error),
    }
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::panic)]
mod tests {
    use serde_json::Value;
    use sha2::{Digest as _, Sha256};

    use super::*;
    use crate::publication::{Digest, ExpectedAsset};
    use crate::publish::tests::{
        BASE, Fault, Hub, REPO, SHA, VERSION, plan, release, run_in, tag, words,
    };

    /// A payload copy in a new directory: the two archives, the install script, the sums, and the
    /// image archive, with bytes of their own, and the bytes that this run expects of them.
    fn payload(version: &str) -> (tempfile::TempDir, Expected) {
        let dir = tempfile::tempdir().expect("temporary directory");
        std::fs::create_dir(dir.path().join("requests")).expect("requests");
        let names = [
            format!("tadoru-{version}-linux-amd64.tar.gz"),
            format!("tadoru-{version}-linux-arm64.tar.gz"),
            "tadoru-install.sh".to_owned(),
            "SHA256SUMS".to_owned(),
        ];
        let digest = |bytes: &[u8]| {
            Digest::try_from(format!("sha256:{:x}", Sha256::digest(bytes))).expect("digest")
        };
        let mut assets = Vec::new();
        for name in names {
            let bytes = format!("the bytes of {name}").into_bytes();
            std::fs::write(dir.path().join(&name), &bytes).expect("file");
            assets.push(ExpectedAsset {
                name,
                digest: digest(&bytes),
            });
        }
        let image = b"{\"schemaVersion\":2,\"index\":true}".to_vec();
        let file = dir.path().join(crate::image::file(version));
        std::fs::write(file, &image).expect("image");
        let expected = Expected::new(assets, digest(&image)).expect("expected");
        (dir, expected)
    }

    /// Runs `stage` of `plan` against `hub`, with the payload in `dir`. None where the job died.
    fn stage(
        hub: Hub,
        plan: &Plan,
        dir: &tempfile::TempDir,
        expected: &Expected,
        stage: Stage,
        stop: bool,
    ) -> (Option<Result<Done, Error>>, Hub) {
        let requests = dir.path().join("requests");
        let job = Job {
            plan,
            expected,
            repository: REPO,
            payload: dir.path(),
            requests: &requests,
            stage,
            stop_after_upload: stop,
        };
        let (found, hub, _) = run_in(hub, plan, |reader| publish(reader, &job));
        (found, hub)
    }

    /// Both stages, the final one only where the draft stage succeeded.
    fn both(
        hub: Hub,
        plan: &Plan,
        dir: &tempfile::TempDir,
        expected: &Expected,
    ) -> (Option<Result<Done, Error>>, Hub) {
        let (drafted, hub) = stage(hub, plan, dir, expected, Stage::Draft, false);
        match drafted {
            Some(Ok(_)) => stage(hub, plan, dir, expected, Stage::Final, false),
            other => (other, hub),
        }
    }

    /// The writes that the hub saw, by their words.
    fn writes(hub: &Hub) -> Vec<String> {
        words(hub)
            .into_iter()
            .filter(|call| {
                (call.contains(" -X ") && !call.contains("generate-notes"))
                    || call.starts_with("copy ")
            })
            .collect()
    }

    /// How many writes of each kind: drafts, deletions, uploads, pushes, publications.
    fn counts(hub: &Hub) -> [usize; 5] {
        let all = writes(hub);
        let count = |test: &dyn Fn(&str) -> bool| all.iter().filter(|call| test(call)).count();
        [
            count(&|call| call.contains("-X POST repos/")),
            count(&|call| call.contains("-X DELETE")),
            count(&|call| call.contains("uploads.github.com")),
            count(&|call| call.starts_with("copy ")),
            count(&|call| call.contains("-X PATCH")),
        ]
    }

    fn verified(found: Option<Result<Done, Error>>) {
        match found {
            Some(Ok(Done::Verified(proof))) => {
                assert!(proof.of(&plan(), REPO), "{proof:?}");
                assert_eq!(proof.tag(), format!("v{VERSION}"));
            }
            other => panic!("not verified: {other:?}"),
        }
    }

    /// The tag of the newest dev release and its release, for the rule against an older build: an
    /// older commit, behind.
    fn history() -> Hub {
        Hub {
            releases: vec![release(4, "v0.1.0-dev.41", false)],
            tags: vec![tag("v0.1.0-dev.41", BASE)],
            relations: vec![(format!("{BASE}...{SHA}"), "ahead")],
            ..Hub::default()
        }
    }

    #[test]
    fn a_publication_runs_from_nothing_to_the_check() {
        let (dir, expected) = payload(VERSION);
        let hub = Hub {
            list_lag: 1,
            ..history()
        };
        let (found, hub) = stage(hub, &plan(), &dir, &expected, Stage::Draft, false);
        assert!(
            matches!(found, Some(Ok(Done::Drafted { next: "publish" }))),
            "{found:?}"
        );
        let (found, hub) = stage(hub, &plan(), &dir, &expected, Stage::Final, false);
        verified(found);
        let d = dir.path().display();
        let upload = |name: &str| {
            format!(
                "api --include -X POST -H Content-Type: application/octet-stream https://uploads.github.com/repos/bitcldr/tadoru/releases/1001/assets?name={name} --input {d}/{name} --jq {{name}}"
            )
        };
        assert_eq!(
            writes(&hub),
            [
                format!(
                    "api --include -X POST repos/bitcldr/tadoru/releases --input {d}/requests/create.json --jq {{id}}"
                ),
                upload("tadoru-0.1.0-dev.42-linux-amd64.tar.gz"),
                upload("tadoru-0.1.0-dev.42-linux-arm64.tar.gz"),
                upload("tadoru-install.sh"),
                upload("SHA256SUMS"),
                format!(
                    "copy --all --preserve-digests oci-archive:{d}/tadoru-0.1.0-dev.42-image.tar docker://ghcr.io/bitcldr/tadoru:0.1.0-dev.42"
                ),
                format!(
                    "api --include -X PATCH repos/bitcldr/tadoru/releases/1001 --input {d}/requests/publish.json --jq {{id}}"
                ),
            ]
        );
        let notes = words(&hub)
            .into_iter()
            .find(|call| call.contains("generate-notes"));
        assert_eq!(
            notes.as_deref(),
            Some(format!("api --include -X POST repos/bitcldr/tadoru/releases/generate-notes -f tag_name=v{VERSION} -f target_commitish={SHA} --jq {{body}}").as_str())
        );
        let create: Value = serde_json::from_slice(
            &std::fs::read(dir.path().join("requests/create.json")).expect("create"),
        )
        .expect("json");
        assert_eq!(
            create,
            serde_json::json!({ "tag_name": "v0.1.0-dev.42", "target_commitish": SHA,
                "name": "v0.1.0-dev.42", "body": "## What changed\n", "draft": true, "prerelease": true })
        );
        let publish: Value = serde_json::from_slice(
            &std::fs::read(dir.path().join("requests/publish.json")).expect("publish"),
        )
        .expect("json");
        assert_eq!(
            publish,
            serde_json::json!({ "draft": false, "prerelease": true, "make_latest": "false" })
        );
        // Before the draft, the release of the tag is read by its tag, and GitHub has none.
        let all = words(&hub);
        let by_tag = all
            .iter()
            .position(|call| call.contains("/releases/tags/v0.1.0-dev.42"));
        let create = all
            .iter()
            .position(|call| call.contains("releases --input"));
        assert!(by_tag.is_some() && by_tag < create, "{all:#?}");
    }

    /// The start of each write, with the time that each call takes.
    fn write_starts(hub: &Hub) -> Vec<std::time::Duration> {
        hub.calls
            .iter()
            .zip(&hub.starts)
            .filter(|((_, args, _), _)| {
                let call = args.join(" ");
                (call.contains(" -X ") && !call.contains("generate-notes"))
                    || call.starts_with("copy ")
            })
            .map(|(_, start)| *start)
            .collect()
    }

    #[test]
    fn each_write_starts_a_second_after_the_end_of_the_one_before_across_stages() {
        let (dir, expected) = payload(VERSION);
        // Writes take 400 ms, and reads no time, so the pace alone keeps the writes apart.
        let cost = std::time::Duration::from_millis(400);
        let hub = Hub {
            write_cost: cost,
            ..history()
        };
        let (found, hub) = both(hub, &plan(), &dir, &expected);
        verified(found);
        let starts = write_starts(&hub);
        assert_eq!(
            starts.len(),
            7,
            "the publication of the final stage included"
        );
        // The end of a write to the start of the next, and the publication, in a new run, too.
        let gaps: Vec<_> = starts.windows(2).map(|pair| pair[1] - pair[0]).collect();
        assert!(
            gaps.iter().all(|gap| *gap >= cost + write::PACE),
            "{gaps:?}"
        );
    }

    #[test]
    fn a_stop_after_each_write_resumes_to_the_end() {
        let keys = [
            "releases --input",
            "amd64",
            "arm64",
            "tadoru-install.sh --jq",
            "SHA256SUMS --jq",
            "copy",
            "-X PATCH",
        ];
        for key in keys {
            let (dir, expected) = payload(VERSION);
            let hub = Hub {
                faults: [(key, Fault::Die)].into(),
                ..history()
            };
            let (found, hub) = both(hub, &plan(), &dir, &expected);
            assert!(found.is_none(), "{key}: the job died");
            let (found, hub) = both(hub, &plan(), &dir, &expected);
            verified(found);
            assert_eq!(counts(&hub), [1, 0, 4, 1, 1], "{key}: {:#?}", writes(&hub));
        }
    }

    #[test]
    fn each_write_refused_before_github_takes_it_stops_and_a_rerun_finishes() {
        let keys = [
            "releases --input",
            "amd64",
            "arm64",
            "tadoru-install.sh --jq",
            "SHA256SUMS --jq",
            "copy",
            "-X PATCH",
        ];
        for (at, key) in keys.into_iter().enumerate() {
            let (dir, expected) = payload(VERSION);
            let hub = Hub {
                faults: [(key, Fault::Refuse)].into(),
                ..history()
            };
            let (found, hub) = both(hub, &plan(), &dir, &expected);
            assert!(
                matches!(&found, Some(Err(Error::WriteFailed { .. }))),
                "{key}: {found:?}"
            );
            assert_eq!(
                writes(&hub).len(),
                at + 1,
                "{key}: no write after the refused one"
            );
            let (found, hub) = both(hub, &plan(), &dir, &expected);
            verified(found);
            assert_eq!(
                writes(&hub).len(),
                at + 1 + 7 - at,
                "{key}: the rerun writes the rest"
            );
        }
    }

    #[test]
    fn each_write_whose_answer_is_lost_stops_and_a_rerun_does_not_repeat_it() {
        let keys = [
            "releases --input",
            "amd64",
            "arm64",
            "tadoru-install.sh --jq",
            "SHA256SUMS --jq",
            "copy",
            "-X PATCH",
        ];
        for key in keys {
            let (dir, expected) = payload(VERSION);
            let hub = Hub {
                faults: [(key, Fault::Lose)].into(),
                ..history()
            };
            let (found, hub) = both(hub, &plan(), &dir, &expected);
            assert!(
                matches!(&found, Some(Err(Error::WriteUnanswered { .. }))),
                "{key}: {found:?}"
            );
            let (found, hub) = both(hub, &plan(), &dir, &expected);
            verified(found);
            assert_eq!(counts(&hub), [1, 0, 4, 1, 1], "{key}: {:#?}", writes(&hub));
        }
        // An upload that stops in the middle leaves an unfinished asset: the rerun deletes it,
        // after it reads the draft again by its ID, and uploads it again.
        let (dir, expected) = payload(VERSION);
        let hub = Hub {
            faults: [("arm64", Fault::LoseStarter)].into(),
            ..history()
        };
        let (found, hub) = both(hub, &plan(), &dir, &expected);
        assert!(
            matches!(&found, Some(Err(Error::WriteFailed { .. }))),
            "{found:?}"
        );
        let (found, hub) = both(hub, &plan(), &dir, &expected);
        verified(found);
        assert_eq!(counts(&hub), [1, 1, 5, 1, 1], "{:#?}", writes(&hub));
    }

    #[test]
    fn an_image_that_reads_missing_after_its_push_is_read_again_and_never_pushed_twice() {
        let (dir, expected) = payload(VERSION);
        let hub = Hub {
            image_lag: 3,
            ..history()
        };
        let (found, hub) = both(hub, &plan(), &dir, &expected);
        verified(found);
        assert_eq!(counts(&hub), [1, 0, 4, 1, 1]);
        // Missing past the time to settle: the run stops and pushes nothing more.
        let hub = Hub {
            image_lag: 1000,
            ..history()
        };
        let (found, hub) = both(hub, &plan(), &dir, &expected);
        assert!(
            matches!(&found, Some(Err(Error::WriteUnseen { .. }))),
            "{found:?}"
        );
        assert_eq!(counts(&hub), [1, 0, 4, 1, 0]);
        // A rerun that still reads it missing pushes the same bytes again, which replace nothing.
        let hub = Hub {
            image_lag: 2,
            ..hub
        };
        let (found, hub) = both(hub, &plan(), &dir, &expected);
        verified(found);
        assert_eq!(counts(&hub), [1, 0, 4, 2, 1]);
    }

    #[test]
    fn a_stale_list_never_deletes_or_publishes_on_a_published_release() {
        let (dir, expected) = payload(VERSION);
        let (found, hub) = both(history(), &plan(), &dir, &expected);
        verified(found);
        // The lists still show the draft, with an unfinished upload: the read by ID shows the
        // release published, so neither the deletion nor a second publication runs.
        let mut draft = hub.releases.clone();
        draft[1]["draft"] = Value::Bool(true);
        let mut assets = hub.assets.clone();
        assets[0].1["state"] = Value::from("starter");
        let hidden = Some((format!("v{VERSION}"), 100));
        let hub = Hub {
            stale: Some((100, draft.clone(), assets)),
            hidden_tag: hidden.clone(),
            ..hub
        };
        let (found, hub) = stage(hub, &plan(), &dir, &expected, Stage::Draft, false);
        assert!(
            matches!(&found, Some(Err(Error::StaleDraft { .. }))),
            "{found:?}"
        );
        assert_eq!(counts(&hub), [1, 0, 4, 1, 1]);
        let hub = Hub {
            stale: Some((100, draft, hub.assets.clone())),
            hidden_tag: hidden,
            ..hub
        };
        let (found, hub) = stage(hub, &plan(), &dir, &expected, Stage::Final, false);
        assert!(
            matches!(&found, Some(Err(Error::StaleDraft { .. }))),
            "{found:?}"
        );
        assert_eq!(counts(&hub), [1, 0, 4, 1, 1]);
    }

    #[test]
    fn a_published_release_with_an_unfinished_asset_is_never_touched_from_a_stale_list() {
        let (dir, expected) = payload(VERSION);
        let (found, mut hub) = both(history(), &plan(), &dir, &expected);
        verified(found);
        hub.assets[0].1["state"] = Value::from("starter");
        let mut draft = hub.releases.clone();
        draft[1]["draft"] = Value::Bool(true);
        let hub = Hub {
            stale: Some((100, draft, hub.assets.clone())),
            hidden_tag: Some((format!("v{VERSION}"), 100)),
            ..hub
        };
        let (found, hub) = stage(hub, &plan(), &dir, &expected, Stage::Draft, false);
        assert!(
            matches!(&found, Some(Err(Error::StaleDraft { detail, .. })) if detail == "it is published"),
            "{found:?}"
        );
        assert_eq!(counts(&hub), [1, 0, 4, 1, 1]);
    }

    #[test]
    fn a_list_that_drops_a_written_asset_never_makes_the_run_write_it_again() {
        let (dir, expected) = payload(VERSION);
        // The lists show the first archive after its upload, then drop it once.
        let hub = Hub {
            flap: Some(("tadoru-0.1.0-dev.42-linux-amd64.tar.gz".to_owned(), 2, 1)),
            ..history()
        };
        let (found, hub) = stage(hub, &plan(), &dir, &expected, Stage::Draft, false);
        assert!(
            matches!(&found, Some(Err(Error::Internal { detail })) if detail.contains("a second time")),
            "{found:?}"
        );
        assert_eq!(counts(&hub), [1, 0, 2, 0, 0]);
    }

    /// A complete draft, made by the draft stage, and its hub.
    fn drafted(dir: &tempfile::TempDir, expected: &Expected) -> Hub {
        let (found, hub) = stage(history(), &plan(), dir, expected, Stage::Draft, false);
        assert!(matches!(found, Some(Ok(Done::Drafted { next: "publish" }))));
        hub
    }

    /// The lists of `hub` as they are, kept for many reads while GitHub changes.
    fn frozen(hub: &Hub) -> Option<crate::publish::tests::Stale> {
        Some((100, hub.releases.clone(), hub.assets.clone()))
    }

    /// A change of GitHub that the lists do not show.
    type Change = dyn Fn(&mut Hub);

    #[test]
    fn the_guard_read_refuses_a_draft_renamed_or_retargeted_or_incomplete() {
        let (dir, expected) = payload(VERSION);
        fn sums(hub: &Hub) -> usize {
            let at = hub
                .assets
                .iter()
                .position(|(_, asset)| asset["name"] == "SHA256SUMS");
            at.expect("the sums")
        }
        fn script(hub: &Hub) -> usize {
            let at = hub
                .assets
                .iter()
                .position(|(_, asset)| asset["name"] == "tadoru-install.sh");
            at.expect("the script")
        }
        let cases: [(&str, &Change); 10] = [
            ("of the tag v9.9.9", &|hub| {
                hub.releases[1]["tag_name"] = Value::from("v9.9.9")
            }),
            ("it targets main", &|hub| {
                hub.releases[1]["target_commitish"] = Value::from("main");
            }),
            ("it lacks the asset SHA256SUMS", &|hub| {
                hub.assets
                    .retain(|(_, asset)| asset["name"] != "SHA256SUMS");
            }),
            ("its asset SHA256SUMS is not the one", &|hub| {
                let at = sums(hub);
                hub.assets[at].1["digest"] = Value::from(format!("sha256:{}", "f".repeat(64)));
            }),
            ("its asset SHA256SUMS is not the one", &|hub| {
                let at = sums(hub);
                hub.assets[at].1["digest"] = Value::Null;
            }),
            ("its asset SHA256SUMS is not the one", &|hub| {
                let at = sums(hub);
                hub.assets[at].1["state"] = Value::from("starter");
            }),
            ("it lacks the asset tadoru-install.sh", &|hub| {
                hub.assets
                    .retain(|(_, asset)| asset["name"] != "tadoru-install.sh");
            }),
            ("its asset tadoru-install.sh is not the one", &|hub| {
                let at = script(hub);
                hub.assets[at].1["digest"] = Value::from(format!("sha256:{}", "f".repeat(64)));
            }),
            ("it holds extra.txt", &|hub| {
                let mut extra = hub.assets[0].clone();
                extra.1["id"] = Value::from(77);
                extra.1["name"] = Value::from("extra.txt");
                hub.assets.push(extra);
            }),
            ("it holds SHA256SUMS twice", &|hub| {
                let at = sums(hub);
                let mut again = hub.assets[at].clone();
                again.1["id"] = Value::from(78);
                hub.assets.push(again);
            }),
        ];
        for (words, change) in cases {
            let mut hub = drafted(&dir, &expected);
            hub.stale = frozen(&hub);
            change(&mut hub);
            let (found, hub) = stage(hub, &plan(), &dir, &expected, Stage::Final, false);
            assert!(
                matches!(&found, Some(Err(Error::StaleDraft { detail, .. })) if detail.contains(words)),
                "{words}: {found:?}"
            );
            assert_eq!(counts(&hub), [1, 0, 4, 1, 0], "{words}: no publication");
        }
    }

    #[test]
    fn the_guard_read_before_an_upload_or_a_deletion_refuses_a_stale_list() {
        let (dir, expected) = payload(VERSION);
        let tag = format!("v{VERSION}");
        // A published release that the lists show as a draft without one asset.
        let (found, mut hub) = both(history(), &plan(), &dir, &expected);
        verified(found);
        let mut draft = hub.releases.clone();
        draft[1]["draft"] = Value::Bool(true);
        let fewer: Vec<_> = hub.assets[1..].to_vec();
        hub.stale = Some((100, draft, fewer.clone()));
        hub.hidden_tag = Some((tag.clone(), 100));
        let (found, hub) = stage(hub, &plan(), &dir, &expected, Stage::Draft, false);
        assert!(
            matches!(&found, Some(Err(Error::StaleDraft { detail, .. })) if detail == "it is published"),
            "{found:?}"
        );
        assert_eq!(counts(&hub), [1, 0, 4, 1, 1]);
        // A draft whose list misses an asset that the read by its ID shows.
        let mut hub = drafted(&dir, &expected);
        hub.stale = Some((100, hub.releases.clone(), hub.assets[1..].to_vec()));
        let (found, hub) = stage(hub, &plan(), &dir, &expected, Stage::Draft, false);
        assert!(
            matches!(&found, Some(Err(Error::StaleDraft { detail, .. })) if detail.contains("already holds")),
            "{found:?}"
        );
        assert_eq!(counts(&hub), [1, 0, 4, 1, 0]);
        // A draft whose list shows an unfinished asset that the read by its ID shows uploaded.
        let mut hub = drafted(&dir, &expected);
        let mut assets = hub.assets.clone();
        assets[0].1["state"] = Value::from("starter");
        hub.stale = Some((100, hub.releases.clone(), assets));
        let (found, hub) = stage(hub, &plan(), &dir, &expected, Stage::Draft, false);
        assert!(
            matches!(&found, Some(Err(Error::StaleDraft { detail, .. })) if detail.contains("no longer an unfinished")),
            "{found:?}"
        );
        assert_eq!(counts(&hub), [1, 0, 4, 1, 0]);
    }

    #[test]
    fn a_published_release_that_the_list_misses_stops_the_draft() {
        let tag_plan = Plan {
            kind: Kind::Tag,
            tag: "v0.2.0".to_owned(),
            version: "0.2.0".to_owned(),
            cargo_version: "0.2.0".to_owned(),
            ..plan()
        };
        let (dir, expected) = payload("0.2.0");
        let hub = Hub {
            releases: vec![release(9, "v0.2.0", false)],
            tags: vec![tag("v0.2.0", SHA)],
            stale: Some((100, Vec::new(), Vec::new())),
            ..Hub::default()
        };
        let (found, hub) = stage(hub, &tag_plan, &dir, &expected, Stage::Draft, false);
        assert!(
            matches!(&found, Some(Err(Error::StaleList { .. }))),
            "{found:?}"
        );
        assert!(writes(&hub).is_empty());
    }

    #[test]
    fn a_write_whose_runner_fails_after_it_ran_is_reconciled() {
        let (dir, expected) = payload(VERSION);
        let hub = Hub {
            faults: [("arm64", Fault::BrokenPipe)].into(),
            ..history()
        };
        let (found, hub) = both(hub, &plan(), &dir, &expected);
        assert!(
            matches!(&found, Some(Err(Error::WriteUnanswered { answer, .. })) if answer.contains("Broken pipe")),
            "{found:?}"
        );
        let (found, hub) = both(hub, &plan(), &dir, &expected);
        verified(found);
        assert_eq!(counts(&hub), [1, 0, 4, 1, 1]);
    }

    #[test]
    fn a_write_refused_for_a_rate_limit_delays_the_read_after_it() {
        let (dir, expected) = payload(VERSION);
        let hub = Hub {
            faults: [("releases --input", Fault::Limited(30))].into(),
            ..history()
        };
        let (found, hub) = stage(hub, &plan(), &dir, &expected, Stage::Draft, false);
        assert!(
            matches!(&found, Some(Err(Error::WriteFailed { .. }))),
            "{found:?}"
        );
        let all = words(&hub);
        let create = all
            .iter()
            .position(|call| call.contains("releases --input"))
            .expect("create");
        let wait = std::time::Duration::from_secs(30);
        assert!(
            hub.starts[create + 1] >= hub.starts[create] + wait,
            "{:?}",
            hub.starts
        );
    }

    #[test]
    fn a_refusal_that_the_read_after_a_failed_write_finds_is_reported_as_it_is() {
        let (dir, expected) = payload(VERSION);
        // A draft of the tag that the first list misses: the new draft makes two.
        let mut other = release(7, &format!("v{VERSION}"), true);
        other["target_commitish"] = Value::from(SHA);
        let mut hub = history();
        let listed = hub.releases.clone();
        hub.releases.push(other);
        hub.stale = Some((1, listed, Vec::new()));
        hub.faults = [("releases --input", Fault::Lose)].into();
        let (found, _) = stage(hub, &plan(), &dir, &expected, Stage::Draft, false);
        assert!(
            matches!(&found, Some(Err(Error::ReleaseTwice { .. }))),
            "{found:?}"
        );
    }

    #[test]
    fn stop_after_upload_stops_attempt_one_at_the_end_of_the_uploads() {
        let (dir, expected) = payload(VERSION);
        // Attempt 1 from nothing: the draft and the uploads, then the stop before the push.
        let (found, hub) = stage(history(), &plan(), &dir, &expected, Stage::Draft, true);
        assert!(
            matches!(&found, Some(Err(Error::StoppedAfterUpload))),
            "{found:?}"
        );
        assert_eq!(counts(&hub), [1, 0, 4, 0, 0]);
        // The same stop where the next step is the publication, and where nothing is left.
        let (found, hub) = stage(hub, &plan(), &dir, &expected, Stage::Draft, false);
        assert!(
            matches!(found, Some(Ok(Done::Drafted { next: "publish" }))),
            "{found:?}"
        );
        let (found, hub) = stage(hub, &plan(), &dir, &expected, Stage::Draft, true);
        assert!(
            matches!(&found, Some(Err(Error::StoppedAfterUpload))),
            "{found:?}"
        );
        assert_eq!(counts(&hub), [1, 0, 4, 1, 0]);
        // Attempt 2, the same payload: the push already made, the publication and the check.
        let (found, hub) = both(hub, &plan(), &dir, &expected);
        verified(found);
        assert_eq!(counts(&hub), [1, 0, 4, 1, 1]);
        let (found, hub) = stage(hub, &plan(), &dir, &expected, Stage::Draft, true);
        assert!(
            matches!(&found, Some(Err(Error::StoppedAfterUpload))),
            "{found:?}"
        );
        assert_eq!(counts(&hub), [1, 0, 4, 1, 1]);
    }

    #[test]
    fn stop_after_upload_belongs_to_attempt_one_of_a_run_by_hand() {
        let dispatch = "workflow_dispatch";
        assert_eq!(
            stop_after_upload(false, Stage::Final, "push", None).ok(),
            Some(false)
        );
        assert_eq!(
            stop_after_upload(true, Stage::Draft, dispatch, Some("1")).ok(),
            Some(true)
        );
        assert_eq!(
            stop_after_upload(true, Stage::Draft, dispatch, Some("2")).ok(),
            Some(false)
        );
        let refused = |stage, event, attempt| stop_after_upload(true, stage, event, attempt);
        assert!(matches!(
            refused(Stage::Final, dispatch, Some("1")),
            Err(Error::StopOnFinal)
        ));
        for event in ["workflow_run", "push"] {
            let found = refused(Stage::Draft, event, Some("1"));
            assert!(
                matches!(found, Err(Error::StopNotByHand { .. })),
                "{event}: {found:?}"
            );
        }
        assert!(matches!(
            refused(Stage::Draft, dispatch, None),
            Err(Error::MissingVariable { .. })
        ));
        for attempt in ["0", "x", "", "-1", "1.0"] {
            let found = refused(Stage::Draft, dispatch, Some(attempt));
            assert!(
                matches!(found, Err(Error::BadNumber { .. })),
                "{attempt}: {found:?}"
            );
        }
    }

    /// The asset of the install script on GitHub, as the fake holds it.
    fn script_asset(hub: &mut Hub) -> &mut Value {
        let at = hub
            .assets
            .iter()
            .position(|(_, asset)| asset["name"] == "tadoru-install.sh")
            .expect("the script");
        &mut hub.assets[at].1
    }

    /// C3 for the script: its upload stops in the middle and leaves an unfinished asset. The
    /// rerun deletes that asset, after it reads the draft again by its ID, and uploads the script
    /// again, and the release is complete.
    #[test]
    fn an_unfinished_upload_of_the_script_is_deleted_and_uploaded_again() {
        let (dir, expected) = payload(VERSION);
        let hub = Hub {
            faults: [("tadoru-install.sh --jq", Fault::LoseStarter)].into(),
            ..history()
        };
        let (found, mut hub) = both(hub, &plan(), &dir, &expected);
        assert!(
            matches!(&found, Some(Err(Error::WriteFailed { .. }))),
            "{found:?}"
        );
        let id = script_asset(&mut hub)["id"].clone();
        let (found, hub) = both(hub, &plan(), &dir, &expected);
        verified(found);
        assert_eq!(counts(&hub), [1, 1, 5, 1, 1], "{:#?}", writes(&hub));
        let all = writes(&hub);
        let deleted = all
            .iter()
            .position(|call| call.contains("-X DELETE") && call.ends_with(&format!("assets/{id}")));
        let uploads: Vec<usize> = all
            .iter()
            .enumerate()
            .filter(|(_, call)| call.contains("assets?name=tadoru-install.sh "))
            .map(|(at, _)| at)
            .collect();
        assert!(
            matches!((deleted, uploads.as_slice()), (Some(deleted), [first, again]) if first < &deleted && deleted < *again),
            "{all:#?}"
        );
    }

    /// C2 for the script: a draft whose script holds other bytes stops the run, and nothing is
    /// deleted, uploaded or published.
    #[test]
    fn a_draft_whose_script_holds_other_bytes_stops_the_run() {
        let (dir, expected) = payload(VERSION);
        for stage_of in [Stage::Draft, Stage::Final] {
            let mut hub = drafted(&dir, &expected);
            script_asset(&mut hub)["digest"] = Value::from(format!("sha256:{}", "f".repeat(64)));
            let before = counts(&hub);
            let (found, after) = stage(hub, &plan(), &dir, &expected, stage_of, false);
            assert!(
                matches!(&found, Some(Err(Error::DraftDiffers { asset, .. })) if asset == "tadoru-install.sh"),
                "{found:?}"
            );
            assert_eq!(counts(&after), before, "{stage_of:?} wrote");
        }
    }

    /// C1 for the script: a published release without the script, as every release before it,
    /// or with a script of other bytes, stops a rerun of this payload, which writes nothing.
    #[test]
    fn a_published_release_without_the_script_or_with_another_stops_the_run() {
        let without: &Change = &|hub| {
            hub.assets
                .retain(|(_, asset)| asset["name"] != "tadoru-install.sh")
        };
        let other: &Change =
            &|hub| script_asset(hub)["digest"] = Value::from(format!("sha256:{}", "f".repeat(64)));
        for (case, change) in [("without", without), ("other", other)] {
            let (dir, expected) = payload(VERSION);
            let (found, mut hub) = both(history(), &plan(), &dir, &expected);
            verified(found);
            change(&mut hub);
            let before = counts(&hub);
            let (found, after) = both(hub, &plan(), &dir, &expected);
            assert!(
                matches!(&found, Some(Err(Error::PublishedDiffers { asset, .. })) if asset == "tadoru-install.sh"),
                "{case}: {found:?}"
            );
            assert_eq!(counts(&after), before, "{case}: a write");
        }
    }

    #[test]
    fn c0_and_an_image_only_rerun_reach_the_check_on_fresh_reads() {
        let (dir, expected) = payload(VERSION);
        let (found, hub) = both(history(), &plan(), &dir, &expected);
        verified(found);
        // A release that is already complete: no write, and the check reads again after the
        // decision.
        let reads = hub.calls.len();
        let (found, hub) = both(hub, &plan(), &dir, &expected);
        verified(found);
        assert_eq!(counts(&hub), [1, 0, 4, 1, 1]);
        let fresh: Vec<String> = words(&hub)[reads..].to_vec();
        // The draft stage reads once; the final stage reads, decides, and reads again to check.
        assert_eq!(fresh.len(), 14, "{fresh:#?}");
        // A tag that moves between the decision and the check fails the check.
        let mut moved = hub.tags.clone();
        moved[1]["commit"]["sha"] = Value::from(BASE);
        let hub = Hub {
            tags_after: Some((1, moved)),
            ..hub
        };
        let (found, _) = stage(hub, &plan(), &dir, &expected, Stage::Final, false);
        assert!(
            matches!(&found, Some(Err(Error::TagElsewhere { .. }))),
            "{found:?}"
        );
        // The image deleted by hand: the draft stage pushes it, and the final stage checks.
        let (dir, expected) = payload(VERSION);
        let (found, hub) = both(history(), &plan(), &dir, &expected);
        verified(found);
        let hub = Hub { image: None, ..hub };
        let (found, hub) = stage(hub, &plan(), &dir, &expected, Stage::Final, false);
        assert!(
            matches!(&found, Some(Err(Error::StageIncomplete { .. }))),
            "{found:?}"
        );
        let (found, hub) = both(hub, &plan(), &dir, &expected);
        verified(found);
        assert_eq!(counts(&hub), [1, 0, 4, 2, 1]);
    }

    #[test]
    fn the_check_reads_again_a_release_not_yet_complete_and_never_writes() {
        let (dir, expected) = payload(VERSION);
        let hub = Hub {
            tag_lag: 2,
            ..history()
        };
        let (found, hub) = both(hub, &plan(), &dir, &expected);
        verified(found);
        assert_eq!(counts(&hub), [1, 0, 4, 1, 1]);
        // A tag that never shows after the publication: its witness waits for it, and stops.
        let hub = Hub {
            tag_lag: 1000,
            ..history()
        };
        let (found, hub) = both(hub, &plan(), &dir, &expected);
        assert!(
            matches!(&found, Some(Err(Error::WriteUnseen { .. }))),
            "{found:?}"
        );
        assert_eq!(counts(&hub), [1, 0, 4, 1, 1]);
        // A tag that shows to the witness and then drops out of the lists: the check reads again,
        // and passes once it is back, or stops where it never comes back. No write follows.
        for (hide, passes) in [(2, true), (1000, false)] {
            let (found, hub) = stage(history(), &plan(), &dir, &expected, Stage::Draft, false);
            assert!(found.is_some_and(|found| found.is_ok()));
            let hub = Hub {
                tag_flap: Some((format!("v{VERSION}"), 2, hide)),
                ..hub
            };
            let (found, hub) = stage(hub, &plan(), &dir, &expected, Stage::Final, false);
            if passes {
                verified(found);
            } else {
                assert!(
                    matches!(&found, Some(Err(Error::Unsettled { reason, .. })) if reason.contains("no tag")),
                    "{found:?}"
                );
            }
            assert_eq!(counts(&hub), [1, 0, 4, 1, 1]);
        }
    }

    #[test]
    fn the_final_stage_publishes_alone_and_the_draft_stage_never_does() {
        let (dir, expected) = payload(VERSION);
        let (found, hub) = stage(history(), &plan(), &dir, &expected, Stage::Final, false);
        assert!(
            matches!(&found, Some(Err(Error::StageIncomplete { .. }))),
            "{found:?}"
        );
        assert!(writes(&hub).is_empty());
        let (found, hub) = stage(hub, &plan(), &dir, &expected, Stage::Draft, false);
        assert!(
            matches!(found, Some(Ok(Done::Drafted { next: "publish" }))),
            "{found:?}"
        );
        assert_eq!(counts(&hub)[4], 0);
    }

    #[test]
    fn a_draft_of_a_tag_run_resumes_whatever_target_github_gives() {
        let tag_plan = Plan {
            kind: Kind::Tag,
            tag: "v0.2.0".to_owned(),
            version: "0.2.0".to_owned(),
            cargo_version: "0.2.0".to_owned(),
            ..plan()
        };
        for target in [None, Some("main")] {
            let (dir, expected) = payload("0.2.0");
            let hub = Hub {
                tags: vec![tag("v0.2.0", SHA)],
                create_target: target.map(str::to_owned),
                faults: [("releases --input", Fault::Die)].into(),
                ..Hub::default()
            };
            let (found, hub) = both(hub, &tag_plan, &dir, &expected);
            assert!(found.is_none());
            let (found, hub) = both(hub, &tag_plan, &dir, &expected);
            assert!(
                matches!(found, Some(Ok(Done::Verified(_)))),
                "{target:?}: {found:?}"
            );
            assert_eq!(counts(&hub), [1, 0, 4, 1, 1]);
            let publish: Value = serde_json::from_slice(
                &std::fs::read(dir.path().join("requests/publish.json")).expect("publish"),
            )
            .expect("json");
            assert_eq!(publish["make_latest"], "true");
        }
        // A build of main whose draft names another target is a conflict, and no upload follows.
        let (dir, expected) = payload(VERSION);
        let hub = Hub {
            create_target: Some("main".to_owned()),
            ..history()
        };
        let (found, hub) = both(hub, &plan(), &dir, &expected);
        assert!(
            matches!(&found, Some(Err(Error::WriteConflict { .. }))),
            "{found:?}"
        );
        assert_eq!(counts(&hub), [1, 0, 0, 0, 0]);
    }

    #[test]
    fn g8_in_the_loop_reads_the_relation_once_and_refuses_an_older_commit() {
        let (dir, expected) = payload(VERSION);
        let (found, hub) = both(history(), &plan(), &dir, &expected);
        verified(found);
        let compares = words(&hub)
            .iter()
            .filter(|call| call.contains("/compare/"))
            .count();
        assert_eq!(compares, 2, "once in each stage");
        let hub = Hub {
            relations: vec![(format!("{BASE}...{SHA}"), "behind")],
            ..history()
        };
        let (found, hub) = both(hub, &plan(), &dir, &expected);
        assert!(
            matches!(&found, Some(Err(Error::OldCommit { .. }))),
            "{found:?}"
        );
        assert!(writes(&hub).is_empty());
    }

    #[test]
    fn a_failed_write_reports_what_github_holds() {
        let (dir, expected) = payload(VERSION);
        // A refusal that names the workflows permission carries its hint.
        let hub = Hub {
            faults: [(
                "releases --input",
                Fault::RefuseWith("refusing to allow a GitHub App to create or update workflow"),
            )]
            .into(),
            ..history()
        };
        let (found, _) = both(hub, &plan(), &dir, &expected);
        assert!(
            matches!(&found, Some(Err(Error::WriteFailed { hint, .. })) if hint.contains("workflows permission")),
            "{found:?}"
        );
        // A push that failed while the tag holds other bytes is a conflict, not a success.
        let hub = Hub {
            faults: [("copy", Fault::Refuse)].into(),
            image: None,
            ..history()
        };
        let (found, hub) = stage(hub, &plan(), &dir, &expected, Stage::Draft, false);
        assert!(
            matches!(&found, Some(Err(Error::WriteFailed { .. }))),
            "{found:?}"
        );
        let hub = Hub {
            faults: [("copy", Fault::Other(b"other bytes"))].into(),
            ..hub
        };
        let (found, _) = stage(hub, &plan(), &dir, &expected, Stage::Draft, false);
        assert!(
            matches!(&found, Some(Err(Error::WriteConflict { .. }))),
            "{found:?}"
        );
        // An upload that failed while GitHub holds other bytes of that name is a conflict too.
        let hub = Hub {
            faults: [("arm64", Fault::Other(b"other bytes"))].into(),
            ..history()
        };
        let (found, hub) = stage(hub, &plan(), &dir, &expected, Stage::Draft, false);
        assert!(
            matches!(&found, Some(Err(Error::WriteConflict { found, .. })) if found.contains("arm64")),
            "{found:?}"
        );
        assert_eq!(counts(&hub), [1, 0, 2, 0, 0]);
        // A read after a failed write that fails itself says that nothing is known.
        let hub = Hub {
            faults: [("releases --input", Fault::Refuse)].into(),
            break_reads_after_write: true,
            ..history()
        };
        let (found, hub) = stage(hub, &plan(), &dir, &expected, Stage::Draft, false);
        assert!(
            matches!(&found, Some(Err(Error::WriteUnknown { .. }))),
            "{found:?}"
        );
        assert_eq!(writes(&hub).len(), 1);
    }

    #[test]
    fn the_final_stage_hands_its_check_to_pruning_and_the_draft_stage_prunes_nothing() {
        // 21 published dev releases, 21 to 41, with their tags and images. After 42 the floor is
        // 23, so 21 and 22 go.
        let (dir, expected) = payload(VERSION);
        let image = |n: u64| {
            serde_json::json!({ "id": 10_000 + n, "name": format!("sha256:{n:064x}"),
                "tags": [format!("0.1.0-dev.{n}")] })
        };
        let hub = Hub {
            releases: (21..=41)
                .map(|n| release(n, &format!("v0.1.0-dev.{n}"), false))
                .collect(),
            tags: (21..=41)
                .map(|n| tag(&format!("v0.1.0-dev.{n}"), BASE))
                .collect(),
            image_versions: (21..=41).map(image).collect(),
            relations: vec![(format!("{BASE}...{SHA}"), "ahead")],
            ..Hub::default()
        };
        let (found, hub) = stage(hub, &plan(), &dir, &expected, Stage::Draft, false);
        assert!(matches!(found, Some(Ok(Done::Drafted { .. }))), "{found:?}");
        assert!(!words(&hub).iter().any(|call| call.contains("users/")));
        let requests = dir.path().join("requests");
        let job = Job {
            plan: &plan(),
            expected: &expected,
            repository: REPO,
            payload: dir.path(),
            requests: &requests,
            stage: Stage::Final,
            stop_after_upload: false,
        };
        let (found, hub, _) = run_in(hub, &plan(), |reader| match publish(reader, &job)? {
            Done::Verified(proof) => super::super::prune::prune(reader, proof, &mut |_| {}),
            other => panic!("not verified: {other:?}"),
        });
        let report = found.expect("ran").expect("pruned");
        assert_eq!((report.pruned, report.remaining), (2, 0));
        assert!(
            !hub.releases
                .iter()
                .any(|found| found["id"] == 21 || found["id"] == 22)
        );
        let all = writes(&hub);
        let publish_at = all
            .iter()
            .position(|call| call.contains("-X PATCH"))
            .expect("publish");
        let first_delete = all
            .iter()
            .position(|call| call.contains("-X DELETE"))
            .expect("a deletion");
        assert!(publish_at < first_delete, "{all:#?}");
        assert_eq!(hub.releases.len(), 20);
    }
}
