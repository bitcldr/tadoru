//! The loop of `release publish`: observe, decide, write one step, observe until the write shows,
//! decide again. A write runs once. A write that fails, or whose answer is lost, stops the run
//! after one bounded read that says what GitHub holds. Right before a deletion, an upload or a
//! publication, the release is read again by its ID and must still be a draft. The check after
//! publication, on fresh reads, is the only success of the final stage.

use std::path::Path;

use super::{Observation, Outcome, Reader};
use crate::error::Error;
use crate::plan::Plan;
use crate::publication::{Expected, ImageTag, On, Step, UPLOADED, decide, verify};
use crate::publish::write::{self, Sent};
use crate::statement::{self, Bundles};

/// The two stages of `release publish`. Between them, the attestation steps of the workflow make the
/// statements and upload them. The final stage reads the fields of the two bundles alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum Stage {
    /// The draft and its assets, which who can write to the repository sees, and the public list
    /// does not show. Never the image, never a publication.
    Draft,
    /// The image to the registry and the publication, then the check.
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
    /// The two bundles of the attestation steps, which the final stage needs.
    pub bundles: Option<Bundles<'j>>,
}

/// How a stage ended with success.
#[derive(Debug)]
pub enum Done {
    /// The draft stage wrote what it may. `next` is "publish" or "check".
    Drafted { next: &'static str },
    /// The final stage passed the check after publication of the release of `tag`.
    Verified { tag: String },
}

/// Runs the stage of `job`.
pub fn publish(reader: &mut Reader<'_, '_>, job: &Job<'_>) -> Result<Done, Error> {
    let plan = job.plan;
    // Before any request: the fields of the two bundles name what this stage makes public. The
    // steps before it made the statements and uploaded them.
    if job.stage == Stage::Final {
        let bundles = job.bundles.as_ref().ok_or(Error::StatementsMissing)?;
        statement::check_bundles(plan, job.expected, job.repository, bundles)?;
    }
    let mut observation = reader.observe(reader.budget.first, |_| Outcome::Accept)?;
    let mut written: Vec<Step> = Vec::new();
    loop {
        let own = observation.own(plan)?;
        let image = &observation.image;
        let steps = decide(plan, job.expected, own, &observation.tags, image)?;
        let Some(step) = steps.first() else {
            break;
        };
        // The image is public once it is in the registry, so it goes there in the final stage, after the
        // attestation steps of the workflow, beside the publication.
        match (job.stage, step) {
            (Stage::Draft, Step::PushImage | Step::Publish { .. }) => break,
            (Stage::Final, Step::PushImage | Step::Publish { .. }) | (Stage::Draft, _) => {}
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
            reader.observe(settle, |found| check(job, found))?;
            Ok(Done::Verified {
                tag: plan.tag.clone(),
            })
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
/// the planned tag. The run takes its draft whatever it targets, as `decide` does. A list may lag
/// behind a write, and this read does not.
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
    let checked = verify(
        job.plan,
        job.expected,
        own,
        &observation.tags,
        &observation.image,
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
    use crate::plan::Kind;
    use crate::publication::{Digest, ExpectedAsset};
    use crate::publish::tests::{
        BASE, Fault, Hub, REPO, SHA, VERSION, plan, release, run_in, tag, words,
    };

    /// The assets of `payload`.
    const ASSETS: usize = 5;

    /// A payload copy in a new directory: the archives, the install script, the image digest, the
    /// sums, and the image archive, with bytes of their own, and the bytes that this run expects of
    /// them.
    fn payload(version: &str) -> (tempfile::TempDir, Expected) {
        let dir = tempfile::tempdir().expect("temporary directory");
        std::fs::create_dir(dir.path().join("requests")).expect("requests");
        let names = [
            format!("tadoru-{version}-linux-amd64.tar.gz"),
            format!("tadoru-{version}-linux-arm64.tar.gz"),
            "tadoru-install.sh".to_owned(),
            "tadoru-image-digest.txt".to_owned(),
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
    ) -> (Option<Result<Done, Error>>, Hub) {
        let [files, image] = ["files.bundle", "image.bundle"].map(|name| dir.path().join(name));
        let wants = statement::wants(plan, expected, REPO).expect("the statements");
        for (path, want) in [&files, &image].into_iter().zip(&wants) {
            let bundle = statement::testing::bundle(&statement::testing::statement(want));
            std::fs::write(path, bundle).expect("a bundle");
        }
        let bundles = (stage == Stage::Final).then_some(Bundles {
            files: &files,
            image: &image,
        });
        stage_with(hub, plan, dir, expected, stage, bundles)
    }

    /// As `stage`, with the bundles that the caller gives.
    fn stage_with(
        hub: Hub,
        plan: &Plan,
        dir: &tempfile::TempDir,
        expected: &Expected,
        stage: Stage,
        bundles: Option<Bundles<'_>>,
    ) -> (Option<Result<Done, Error>>, Hub) {
        let requests = dir.path().join("requests");
        let job = Job {
            plan,
            expected,
            repository: REPO,
            payload: dir.path(),
            requests: &requests,
            stage,
            bundles,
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
        let (drafted, hub) = stage(hub, plan, dir, expected, Stage::Draft);
        match drafted {
            Some(Ok(_)) => stage(hub, plan, dir, expected, Stage::Final),
            other => (other, hub),
        }
    }

    /// The final stage makes no request where a bundle is missing, or names other bytes or another
    /// commit than the ones that it publishes.
    #[test]
    fn the_final_stage_asks_nothing_without_the_two_statements_of_its_bytes() {
        use crate::statement::testing::{bundle, statement as text};
        let (dir, expected) = payload(VERSION);
        let plan = plan();
        let (found, hub) = stage(tagged(), &plan, &dir, &expected, Stage::Draft);
        assert!(found.is_some_and(|found| found.is_ok()));
        let write = |name: &str, bytes: Vec<u8>| {
            let path = dir.path().join(name);
            std::fs::write(&path, bytes).expect("a bundle");
            path
        };
        let good = || statement::wants(&plan, &expected, REPO).expect("the statements");
        let [files, image] = good();
        let files_path = write("good-files", bundle(&text(&files)));
        let image_path = write("good-image", bundle(&text(&image)));
        let [mut files, mut image] = good();
        files.subjects[0].sha256 = "0".repeat(64);
        image.commit = "4444444444444444444444444444444444444444";
        let other_bytes = write("other-bytes", bundle(&text(&files)));
        let other_commit = write("other-commit", bundle(&text(&image)));
        let none = dir.path().join("none");
        let before = words(&hub).len();
        let mut hub = hub;
        for (case, bundles) in [
            ("no bundles", None),
            ("no bundle of the image", Some((&files_path, &none))),
            ("other bytes", Some((&other_bytes, &image_path))),
            ("another commit", Some((&files_path, &other_commit))),
            ("swapped", Some((&image_path, &files_path))),
        ] {
            let bundles = bundles.map(|(files, image)| Bundles { files, image });
            let (found, after) = stage_with(hub, &plan, &dir, &expected, Stage::Final, bundles);
            hub = after;
            assert!(
                matches!(
                    &found,
                    Some(Err(Error::StatementsMissing
                        | Error::Statement { .. }
                        | Error::StatementFile { .. }))
                ),
                "{case}: {found:?}"
            );
            assert_eq!(words(&hub).len(), before, "{case}: a request");
        }
        // The same draft with its two bundles is published.
        let bundles = Bundles {
            files: &files_path,
            image: &image_path,
        };
        let (found, _) = stage_with(hub, &plan, &dir, &expected, Stage::Final, Some(bundles));
        verified(found);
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
            Some(Ok(Done::Verified { tag })) => assert_eq!(tag, format!("v{VERSION}")),
            other => panic!("not verified: {other:?}"),
        }
    }

    /// What a tag run finds: an older release with its tag, and the tag of the plan at the
    /// planned commit.
    fn tagged() -> Hub {
        Hub {
            releases: vec![release(4, "v0.0.9", false)],
            tags: vec![tag("v0.0.9", BASE), tag(&format!("v{VERSION}"), SHA)],
            ..Hub::default()
        }
    }

    #[test]
    fn a_publication_runs_from_nothing_to_the_check() {
        let (dir, expected) = payload(VERSION);
        let hub = Hub {
            list_lag: 1,
            ..tagged()
        };
        let (found, hub) = stage(hub, &plan(), &dir, &expected, Stage::Draft);
        assert!(
            matches!(found, Some(Ok(Done::Drafted { next: "publish" }))),
            "{found:?}"
        );
        // The draft stage ends with the last upload: the image is public once it is in the
        // registry, so the final stage pushes it, after the attestations of the workflow.
        assert_eq!(counts(&hub), [1, 0, ASSETS, 0, 0]);
        assert!(hub.image.is_none());
        let (found, hub) = stage(hub, &plan(), &dir, &expected, Stage::Final);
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
                upload("tadoru-0.1.0-alpha.1-linux-amd64.tar.gz"),
                upload("tadoru-0.1.0-alpha.1-linux-arm64.tar.gz"),
                upload("tadoru-install.sh"),
                upload("tadoru-image-digest.txt"),
                upload("SHA256SUMS"),
                format!(
                    "copy --all --preserve-digests oci-archive:{d}/tadoru-0.1.0-alpha.1-image.tar docker://ghcr.io/bitcldr/tadoru:0.1.0-alpha.1"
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
            serde_json::json!({ "tag_name": "v0.1.0-alpha.1", "target_commitish": SHA,
                "name": "v0.1.0-alpha.1", "body": "## What changed\n", "draft": true, "prerelease": true })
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
            .position(|call| call.contains("/releases/tags/v0.1.0-alpha.1"));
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
            ..tagged()
        };
        let (found, hub) = both(hub, &plan(), &dir, &expected);
        verified(found);
        let starts = write_starts(&hub);
        assert_eq!(
            starts.len(),
            ASSETS + 3,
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
            "tadoru-image-digest.txt --jq",
            "SHA256SUMS --jq",
            "copy",
            "-X PATCH",
        ];
        for key in keys {
            let (dir, expected) = payload(VERSION);
            let hub = Hub {
                faults: [(key, Fault::Die)].into(),
                ..tagged()
            };
            let (found, hub) = both(hub, &plan(), &dir, &expected);
            assert!(found.is_none(), "{key}: the job died");
            let (found, hub) = both(hub, &plan(), &dir, &expected);
            verified(found);
            assert_eq!(
                counts(&hub),
                [1, 0, ASSETS, 1, 1],
                "{key}: {:#?}",
                writes(&hub)
            );
        }
    }

    #[test]
    fn each_write_refused_before_github_takes_it_stops_and_a_rerun_finishes() {
        let keys = [
            "releases --input",
            "amd64",
            "arm64",
            "tadoru-install.sh --jq",
            "tadoru-image-digest.txt --jq",
            "SHA256SUMS --jq",
            "copy",
            "-X PATCH",
        ];
        for (at, key) in keys.into_iter().enumerate() {
            let (dir, expected) = payload(VERSION);
            let hub = Hub {
                faults: [(key, Fault::Refuse)].into(),
                ..tagged()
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
                at + 1 + ASSETS + 3 - at,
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
            "tadoru-image-digest.txt --jq",
            "SHA256SUMS --jq",
            "copy",
            "-X PATCH",
        ];
        for key in keys {
            let (dir, expected) = payload(VERSION);
            let hub = Hub {
                faults: [(key, Fault::Lose)].into(),
                ..tagged()
            };
            let (found, hub) = both(hub, &plan(), &dir, &expected);
            assert!(
                matches!(&found, Some(Err(Error::WriteUnanswered { .. }))),
                "{key}: {found:?}"
            );
            let (found, hub) = both(hub, &plan(), &dir, &expected);
            verified(found);
            assert_eq!(
                counts(&hub),
                [1, 0, ASSETS, 1, 1],
                "{key}: {:#?}",
                writes(&hub)
            );
        }
        // An upload that stops in the middle leaves an unfinished asset: the rerun deletes it,
        // after it reads the draft again by its ID, and uploads it again.
        let (dir, expected) = payload(VERSION);
        let hub = Hub {
            faults: [("arm64", Fault::LoseStarter)].into(),
            ..tagged()
        };
        let (found, hub) = both(hub, &plan(), &dir, &expected);
        assert!(
            matches!(&found, Some(Err(Error::WriteFailed { .. }))),
            "{found:?}"
        );
        let (found, hub) = both(hub, &plan(), &dir, &expected);
        verified(found);
        assert_eq!(
            counts(&hub),
            [1, 1, ASSETS + 1, 1, 1],
            "{:#?}",
            writes(&hub)
        );
    }

    #[test]
    fn an_image_that_reads_missing_after_its_push_is_read_again_and_never_pushed_twice() {
        let (dir, expected) = payload(VERSION);
        let hub = Hub {
            image_lag: 3,
            ..tagged()
        };
        let (found, hub) = both(hub, &plan(), &dir, &expected);
        verified(found);
        assert_eq!(counts(&hub), [1, 0, ASSETS, 1, 1]);
        // Missing past the time to settle: the run stops and pushes nothing more.
        let hub = Hub {
            image_lag: 1000,
            ..tagged()
        };
        let (found, hub) = both(hub, &plan(), &dir, &expected);
        assert!(
            matches!(&found, Some(Err(Error::WriteUnseen { .. }))),
            "{found:?}"
        );
        assert_eq!(counts(&hub), [1, 0, ASSETS, 1, 0]);
        // A rerun that still reads it missing pushes the same bytes again, which replace nothing.
        let hub = Hub {
            image_lag: 2,
            ..hub
        };
        let (found, hub) = both(hub, &plan(), &dir, &expected);
        verified(found);
        assert_eq!(counts(&hub), [1, 0, ASSETS, 2, 1]);
    }

    #[test]
    fn a_stale_list_never_deletes_or_publishes_on_a_published_release() {
        let (dir, expected) = payload(VERSION);
        let (found, hub) = both(tagged(), &plan(), &dir, &expected);
        verified(found);
        // The lists still show the draft, with an unfinished upload: the read by ID shows the
        // release published, so neither the deletion nor a second publication runs.
        let mut draft = hub.releases.clone();
        draft[1]["draft"] = Value::Bool(true);
        let mut assets = hub.assets.clone();
        assets[0].1["state"] = Value::from("starter");
        let hub = Hub {
            stale: Some((100, draft.clone(), assets)),
            ..hub
        };
        let (found, hub) = stage(hub, &plan(), &dir, &expected, Stage::Draft);
        assert!(
            matches!(&found, Some(Err(Error::StaleDraft { .. }))),
            "{found:?}"
        );
        assert_eq!(counts(&hub), [1, 0, ASSETS, 1, 1]);
        let hub = Hub {
            stale: Some((100, draft, hub.assets.clone())),
            ..hub
        };
        let (found, hub) = stage(hub, &plan(), &dir, &expected, Stage::Final);
        assert!(
            matches!(&found, Some(Err(Error::StaleDraft { .. }))),
            "{found:?}"
        );
        assert_eq!(counts(&hub), [1, 0, ASSETS, 1, 1]);
    }

    #[test]
    fn a_published_release_with_an_unfinished_asset_is_never_touched_from_a_stale_list() {
        let (dir, expected) = payload(VERSION);
        let (found, mut hub) = both(tagged(), &plan(), &dir, &expected);
        verified(found);
        hub.assets[0].1["state"] = Value::from("starter");
        let mut draft = hub.releases.clone();
        draft[1]["draft"] = Value::Bool(true);
        let hub = Hub {
            stale: Some((100, draft, hub.assets.clone())),
            ..hub
        };
        let (found, hub) = stage(hub, &plan(), &dir, &expected, Stage::Draft);
        assert!(
            matches!(&found, Some(Err(Error::StaleDraft { detail, .. })) if detail == "it is published"),
            "{found:?}"
        );
        assert_eq!(counts(&hub), [1, 0, ASSETS, 1, 1]);
    }

    #[test]
    fn a_list_that_drops_a_written_asset_never_makes_the_run_write_it_again() {
        let (dir, expected) = payload(VERSION);
        // The lists show the first archive after its upload, then drop it once.
        let hub = Hub {
            flap: Some(("tadoru-0.1.0-alpha.1-linux-amd64.tar.gz".to_owned(), 2, 1)),
            ..tagged()
        };
        let (found, hub) = stage(hub, &plan(), &dir, &expected, Stage::Draft);
        assert!(
            matches!(&found, Some(Err(Error::Internal { detail })) if detail.contains("a second time")),
            "{found:?}"
        );
        assert_eq!(counts(&hub), [1, 0, 2, 0, 0]);
    }

    /// A complete draft, made by the draft stage, and its hub.
    fn drafted(dir: &tempfile::TempDir, expected: &Expected) -> Hub {
        let (found, hub) = stage(tagged(), &plan(), dir, expected, Stage::Draft);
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
    fn the_guard_read_refuses_a_draft_renamed_or_incomplete() {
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
        let cases: [(&str, &Change); 9] = [
            ("of the tag v9.9.9", &|hub| {
                hub.releases[1]["tag_name"] = Value::from("v9.9.9")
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
            let (found, hub) = stage(hub, &plan(), &dir, &expected, Stage::Final);
            assert!(
                matches!(&found, Some(Err(Error::StaleDraft { detail, .. })) if detail.contains(words)),
                "{words}: {found:?}"
            );
            assert_eq!(
                counts(&hub),
                [1, 0, ASSETS, 1, 0],
                "{words}: no publication"
            );
        }
    }

    #[test]
    fn the_guard_read_before_an_upload_or_a_deletion_refuses_a_stale_list() {
        let (dir, expected) = payload(VERSION);
        // A published release that the lists show as a draft without one asset.
        let (found, mut hub) = both(tagged(), &plan(), &dir, &expected);
        verified(found);
        let mut draft = hub.releases.clone();
        draft[1]["draft"] = Value::Bool(true);
        let fewer: Vec<_> = hub.assets[1..].to_vec();
        hub.stale = Some((100, draft, fewer.clone()));
        let (found, hub) = stage(hub, &plan(), &dir, &expected, Stage::Draft);
        assert!(
            matches!(&found, Some(Err(Error::StaleDraft { detail, .. })) if detail == "it is published"),
            "{found:?}"
        );
        assert_eq!(counts(&hub), [1, 0, ASSETS, 1, 1]);
        // A draft whose list misses an asset that the read by its ID shows.
        let mut hub = drafted(&dir, &expected);
        hub.stale = Some((100, hub.releases.clone(), hub.assets[1..].to_vec()));
        let (found, hub) = stage(hub, &plan(), &dir, &expected, Stage::Draft);
        assert!(
            matches!(&found, Some(Err(Error::StaleDraft { detail, .. })) if detail.contains("already holds")),
            "{found:?}"
        );
        assert_eq!(counts(&hub), [1, 0, ASSETS, 0, 0]);
        // A draft whose list shows an unfinished asset that the read by its ID shows uploaded.
        let mut hub = drafted(&dir, &expected);
        let mut assets = hub.assets.clone();
        assets[0].1["state"] = Value::from("starter");
        hub.stale = Some((100, hub.releases.clone(), assets));
        let (found, hub) = stage(hub, &plan(), &dir, &expected, Stage::Draft);
        assert!(
            matches!(&found, Some(Err(Error::StaleDraft { detail, .. })) if detail.contains("no longer an unfinished")),
            "{found:?}"
        );
        assert_eq!(counts(&hub), [1, 0, ASSETS, 0, 0]);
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
        let (found, hub) = stage(hub, &tag_plan, &dir, &expected, Stage::Draft);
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
            ..tagged()
        };
        let (found, hub) = both(hub, &plan(), &dir, &expected);
        assert!(
            matches!(&found, Some(Err(Error::WriteUnanswered { answer, .. })) if answer.contains("Broken pipe")),
            "{found:?}"
        );
        let (found, hub) = both(hub, &plan(), &dir, &expected);
        verified(found);
        assert_eq!(counts(&hub), [1, 0, ASSETS, 1, 1]);
    }

    #[test]
    fn a_write_refused_for_a_rate_limit_delays_the_read_after_it() {
        let (dir, expected) = payload(VERSION);
        let hub = Hub {
            faults: [("releases --input", Fault::Limited(30))].into(),
            ..tagged()
        };
        let (found, hub) = stage(hub, &plan(), &dir, &expected, Stage::Draft);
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
        let mut hub = tagged();
        let listed = hub.releases.clone();
        hub.releases.push(other);
        hub.stale = Some((1, listed, Vec::new()));
        hub.faults = [("releases --input", Fault::Lose)].into();
        let (found, _) = stage(hub, &plan(), &dir, &expected, Stage::Draft);
        assert!(
            matches!(&found, Some(Err(Error::ReleaseTwice { .. }))),
            "{found:?}"
        );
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
            ..tagged()
        };
        let (found, mut hub) = both(hub, &plan(), &dir, &expected);
        assert!(
            matches!(&found, Some(Err(Error::WriteFailed { .. }))),
            "{found:?}"
        );
        let id = script_asset(&mut hub)["id"].clone();
        let (found, hub) = both(hub, &plan(), &dir, &expected);
        verified(found);
        assert_eq!(
            counts(&hub),
            [1, 1, ASSETS + 1, 1, 1],
            "{:#?}",
            writes(&hub)
        );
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
            let (found, after) = stage(hub, &plan(), &dir, &expected, stage_of);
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
            let (found, mut hub) = both(tagged(), &plan(), &dir, &expected);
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
        let (found, hub) = both(tagged(), &plan(), &dir, &expected);
        verified(found);
        // A release that is already complete: no write, and the check reads again after the
        // decision.
        let reads = hub.calls.len();
        let (found, hub) = both(hub, &plan(), &dir, &expected);
        verified(found);
        assert_eq!(counts(&hub), [1, 0, ASSETS, 1, 1]);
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
        let (found, _) = stage(hub, &plan(), &dir, &expected, Stage::Final);
        assert!(
            matches!(&found, Some(Err(Error::TagElsewhere { .. }))),
            "{found:?}"
        );
        // The image deleted by hand: the draft stage writes nothing, and the final stage pushes it
        // again and checks.
        let (dir, expected) = payload(VERSION);
        let (found, hub) = both(tagged(), &plan(), &dir, &expected);
        verified(found);
        let hub = Hub { image: None, ..hub };
        let (found, hub) = stage(hub, &plan(), &dir, &expected, Stage::Draft);
        assert!(
            matches!(&found, Some(Ok(Done::Drafted { next: "check" }))),
            "{found:?}"
        );
        assert_eq!(counts(&hub), [1, 0, ASSETS, 1, 1]);
        let (found, hub) = stage(hub, &plan(), &dir, &expected, Stage::Final);
        verified(found);
        assert_eq!(counts(&hub), [1, 0, ASSETS, 2, 1]);
    }

    #[test]
    fn the_check_reads_again_a_release_not_yet_complete_and_never_writes() {
        let (dir, expected) = payload(VERSION);
        // A tag that drops out of the lists right after the publication: its witness waits for
        // it, and passes once it is back, or stops where it never comes back. The final stage
        // reads the tags before the push of the image and after it, so the flap skips two reads.
        for (hide, passes) in [(2, true), (1000, false)] {
            let (found, hub) = stage(tagged(), &plan(), &dir, &expected, Stage::Draft);
            assert!(found.is_some_and(|found| found.is_ok()));
            let hub = Hub {
                tag_flap: Some((format!("v{VERSION}"), 2, hide)),
                ..hub
            };
            let (found, hub) = stage(hub, &plan(), &dir, &expected, Stage::Final);
            if passes {
                verified(found);
            } else {
                assert!(
                    matches!(&found, Some(Err(Error::WriteUnseen { .. }))),
                    "{found:?}"
                );
            }
            assert_eq!(counts(&hub), [1, 0, ASSETS, 1, 1]);
        }
        // A tag that shows to the witness and then drops out of the lists: the check reads again,
        // and passes once it is back, or stops where it never comes back. No write follows.
        for (hide, passes) in [(2, true), (1000, false)] {
            let (found, hub) = stage(tagged(), &plan(), &dir, &expected, Stage::Draft);
            assert!(found.is_some_and(|found| found.is_ok()));
            let hub = Hub {
                tag_flap: Some((format!("v{VERSION}"), 3, hide)),
                ..hub
            };
            let (found, hub) = stage(hub, &plan(), &dir, &expected, Stage::Final);
            if passes {
                verified(found);
            } else {
                assert!(
                    matches!(&found, Some(Err(Error::Unsettled { reason, .. })) if reason.contains("no tag")),
                    "{found:?}"
                );
            }
            assert_eq!(counts(&hub), [1, 0, ASSETS, 1, 1]);
        }
    }

    #[test]
    fn the_final_stage_publishes_alone_and_the_draft_stage_never_does() {
        let (dir, expected) = payload(VERSION);
        let (found, hub) = stage(tagged(), &plan(), &dir, &expected, Stage::Final);
        assert!(
            matches!(&found, Some(Err(Error::StageIncomplete { .. }))),
            "{found:?}"
        );
        assert!(writes(&hub).is_empty());
        let (found, hub) = stage(hub, &plan(), &dir, &expected, Stage::Draft);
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
                matches!(found, Some(Ok(Done::Verified { .. }))),
                "{target:?}: {found:?}"
            );
            assert_eq!(counts(&hub), [1, 0, ASSETS, 1, 1]);
            let publish: Value = serde_json::from_slice(
                &std::fs::read(dir.path().join("requests/publish.json")).expect("publish"),
            )
            .expect("json");
            assert_eq!(publish["make_latest"], "true");
        }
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
            ..tagged()
        };
        let (found, _) = both(hub, &plan(), &dir, &expected);
        assert!(
            matches!(&found, Some(Err(Error::WriteFailed { hint, .. })) if hint.contains("workflows permission")),
            "{found:?}"
        );
        // A push that failed while the tag holds other bytes is a conflict, not a success. The
        // final stage pushes the image.
        let (found, hub) = stage(tagged(), &plan(), &dir, &expected, Stage::Draft);
        assert!(found.is_some_and(|found| found.is_ok()));
        let hub = Hub {
            faults: [("copy", Fault::Refuse)].into(),
            ..hub
        };
        let (found, hub) = stage(hub, &plan(), &dir, &expected, Stage::Final);
        assert!(
            matches!(&found, Some(Err(Error::WriteFailed { .. }))),
            "{found:?}"
        );
        assert_eq!(counts(&hub)[4], 0, "a failed push publishes nothing");
        let hub = Hub {
            faults: [("copy", Fault::Other(b"other bytes"))].into(),
            ..hub
        };
        let (found, _) = stage(hub, &plan(), &dir, &expected, Stage::Final);
        assert!(
            matches!(&found, Some(Err(Error::WriteConflict { .. }))),
            "{found:?}"
        );
        // An upload that failed while GitHub holds other bytes of that name is a conflict too.
        let hub = Hub {
            faults: [("arm64", Fault::Other(b"other bytes"))].into(),
            ..tagged()
        };
        let (found, hub) = stage(hub, &plan(), &dir, &expected, Stage::Draft);
        assert!(
            matches!(&found, Some(Err(Error::WriteConflict { found, .. })) if found.contains("arm64")),
            "{found:?}"
        );
        assert_eq!(counts(&hub), [1, 0, 2, 0, 0]);
        // A read after a failed write that fails itself says that nothing is known.
        let hub = Hub {
            faults: [("releases --input", Fault::Refuse)].into(),
            break_reads_after_write: true,
            ..tagged()
        };
        let (found, hub) = stage(hub, &plan(), &dir, &expected, Stage::Draft);
        assert!(
            matches!(&found, Some(Err(Error::WriteUnknown { .. }))),
            "{found:?}"
        );
        assert_eq!(writes(&hub).len(), 1);
    }
}
