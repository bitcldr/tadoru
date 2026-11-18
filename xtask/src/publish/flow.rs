//! The loop of `release publish`, "Publication" in `docs/18-ops-polish/01-packaging-final.md`:
//! observe, decide, write one step, observe until the write shows, decide again. A write runs
//! once. A write that fails, or whose answer is lost, stops the run after one bounded read that
//! says what GitHub holds. Right before a deletion, an upload or a publication, the release is
//! read again by its ID and must still be a draft. The check after publication, on fresh reads,
//! is the only success of the final stage.
#![cfg_attr(
    test,
    expect(
        dead_code,
        reason = "the tests of the next commit run the loop against a fake"
    )
)]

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
    /// W4 applies: the draft stage stops on purpose once the uploads are complete.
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
    #[cfg_attr(not(test), expect(dead_code, reason = "pruning of task 22 checks it"))]
    repository: String,
    tag: String,
    #[cfg_attr(not(test), expect(dead_code, reason = "pruning of task 22 checks it"))]
    sha: Sha,
    #[expect(dead_code, reason = "pruning of task 22 reads them")]
    releases: Vec<Release>,
    #[expect(dead_code, reason = "pruning of task 22 reads them")]
    tags: Vec<TagAt>,
}

impl Verified {
    /// The tag of the release that the check passed.
    pub fn tag(&self) -> &str {
        &self.tag
    }

    /// Whether this proof is of `plan` in `repository`.
    #[cfg_attr(not(test), expect(dead_code, reason = "pruning of task 22 checks it"))]
    pub fn of(&self, plan: &Plan, repository: &str) -> bool {
        self.repository == repository && self.tag == plan.tag && self.sha == plan.sha
    }
}

/// W4: whether the draft stage stops on purpose after the uploads. Only a run by hand takes the
/// flag, only in the draft stage, and it stops on attempt 1 alone. A flag with an attempt that
/// is missing or not a number from 1 up is refused, so a broken variable never turns it off.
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

/// U2: the release `id`, read again by its ID, is still the draft that the run decided on: a
/// draft of the planned tag, and for a build of main, of the planned commit. A tag run takes its
/// draft whatever it targets, as `decide` does. A list may lag behind a write, and this read does
/// not.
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

/// Y2: the draft, as read by its ID, holds exactly the assets of this run, each uploaded with its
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
mod tests {
    use super::*;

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
}
