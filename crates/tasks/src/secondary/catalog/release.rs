//! The release of a plan of a secondary catalog zone that waits for the operator.
//!
//! A release comes from the API through the task, so the task stays the only caller of the sync,
//! and the window of `NEW_APEXES` counts it. It waits in a queue of at most [`QUEUE`] entries, and
//! a release that finds the queue full answers `Busy` at once. The next round takes the first one
//! before its other plans:
//!
//! - a zone that is no secondary catalog zone of the task: `NotCatalog`
//! - a catalog zone whose plan does not wait: `NotHeld`
//! - a ring of `SYNC_DAY` that is full: `Paced` with the moment that it frees, as the bound of the
//!   day holds a release too. A pace that is not known: `Paced` with no moment
//! - else the submit, with the digest that the release names. It skips `SYNC_GAP` and the backoff
//!   of a failed sync, and counts in the window, the ring and the gap at once, before any other
//!   plan of the round. Its catalog zone takes what the release saw in the report of the round,
//!   applied, failed or not certain, in place of an ordinary plan, so the report shows it before
//!   the release answers.
//!
//! A guard answers each release once, on every path. One that drops before its submit began
//! answers `Failed`, and one that drops after answers `Unknown`, because its revision can run.

use std::collections::VecDeque;
use std::sync::Mutex;
use tadoru_core::UnixSeconds;

use config::{CatalogRelease, CatalogReleased};
use config::{CommandError, ConfigManager, PlanRead, SyncEnded, SyncTry, Synced};
use dns_proto::Serial;
use tokio::time::Instant;
use zone::ZoneId;
use zone::catalog::{CatalogPlan, LastSync, Planned, SyncOutcome};

use super::super::{Shared, Wall, seconds};
use super::pace::{Accounting, Gate, Pace};
use super::round::{Done, Seen, locked, submit, wall_of};

/// The releases that wait for a round.
pub(super) const QUEUE: usize = crate::learned::ASKS;

/// The repeats of a spent try of a release that one round takes.
const REPEATS: usize = 64;

/// A release that waits, which answers once on every path.
pub(in super::super) struct Pending {
    release: Option<CatalogRelease>,
    /// The submit of the release began, so its revision can run.
    began: bool,
}

impl std::fmt::Debug for Pending {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.debug_struct("Pending")
            .field("release", &self.release)
            .field("began", &self.began)
            .finish()
    }
}

impl Pending {
    fn new(release: CatalogRelease) -> Self {
        Self {
            release: Some(release),
            began: false,
        }
    }

    /// Answer the release with `answer`.
    pub(super) fn answer(mut self, answer: CatalogReleased) {
        if let Some(release) = self.release.take() {
            (release.reply)(answer);
        }
    }
}

impl Drop for Pending {
    fn drop(&mut self) {
        if let Some(release) = self.release.take() {
            let answer = match self.began {
                true => CatalogReleased::Unknown,
                false => CatalogReleased::Failed(String::from(
                    "the release was not done: the refresh task stopped, or its round ended \
                     before it",
                )),
            };
            (release.reply)(answer);
        }
    }
}

/// The queue of the releases.
#[derive(Default)]
pub(super) struct Queue(VecDeque<Pending>);

impl Queue {
    /// Queue `release`, or answer `Busy` where the queue is full.
    pub(super) fn push(&mut self, release: CatalogRelease) {
        if self.0.len() >= QUEUE {
            Pending::new(release).answer(CatalogReleased::Busy);
            return;
        }
        self.0.push_back(Pending::new(release));
    }

    pub(super) fn take(&mut self) -> Option<Pending> {
        self.0.pop_front()
    }

    pub(super) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

/// What a release that ran gives to the report: its catalog zone, and what it saw there.
type Ran = Option<(ZoneId, Seen)>;

/// Run the release `pending` in a round, as the module documentation says. Gives the release with
/// its answer, and the catalog zone whose submit began with what the release saw there, which
/// takes no ordinary plan in the round. Where its result is not certain, the pace is fenced:
/// `fenced` says so, and `shown` takes the count of the window before the charge, which the plans
/// of the report after it read.
pub(super) fn run(
    manager: &ConfigManager,
    shared: &Shared,
    pace: &Mutex<Pace>,
    (wall, accounting, ids): (Wall, Option<Accounting>, &[ZoneId]),
    mut pending: Pending,
    (fenced, shown): (&mut bool, &mut Option<usize>),
) -> (Pending, CatalogReleased, Ran) {
    let Some((catalog, digest, authority, acting)) = pending.release.as_ref().map(|release| {
        let (authority, acting) = (release.authority.clone(), release.acting.clone());
        (release.catalog.clone(), release.digest, authority, acting)
    }) else {
        return (pending, CatalogReleased::NotHeld, None);
    };
    if !ids.contains(&catalog) {
        return (pending, CatalogReleased::NotCatalog, None);
    }
    let now = (wall.now(), Instant::now());
    let count = locked(pace).count(now.1);
    let (serial, held) =
        match manager
            .zones()
            .catalog_plan(&catalog, count, UnixSeconds::new(seconds(now.0)))
        {
            Ok(PlanRead::Planned { serial, plan }) => match *plan {
                CatalogPlan::Held(planned, _) => (serial, planned),
                CatalogPlan::Ready(_) | CatalogPlan::Over(_) => {
                    return (pending, CatalogReleased::NotHeld, None);
                }
            },
            Ok(PlanRead::Unplanned(config::Unplanned::Gone)) => {
                return (pending, CatalogReleased::NotCatalog, None);
            }
            Ok(PlanRead::Unplanned(_)) => return (pending, CatalogReleased::NotHeld, None),
            Err(error) => return (pending, CatalogReleased::Failed(error.to_string()), None),
        };
    let seen = |done: Done| Some((catalog.clone(), planned_at(serial, done)));
    for _ in 0..REPEATS {
        let now = (wall.now(), Instant::now());
        let (attempt, count) = {
            let mut pace = locked(pace);
            match pace.release_gate(&catalog, now.1) {
                Gate::Day(frees) => {
                    let frees_at = Some(wall_of(frees, now));
                    return (pending, CatalogReleased::Paced { frees_at }, None);
                }
                Gate::Unknown => {
                    return (pending, CatalogReleased::Paced { frees_at: None }, None);
                }
                Gate::Open | Gate::Gap(_) | Gate::Backoff(_) => {}
            }
            (pace.attempt(&catalog), pace.count(now.1))
        };
        pending.began = true;
        let sync = SyncTry {
            catalog: catalog.clone(),
            release: Some(config::SyncRelease {
                digest,
                authority: authority.clone(),
                acting: acting.clone(),
            }),
            attempt,
        };
        let synced = submit(manager, shared, (wall, accounting), sync, count);
        let after = Instant::now();
        #[cfg(test)]
        shared.hooks.catalog.after_submit();
        let mut pace = locked(pace);
        match synced {
            Ok(Synced::Applied { applied, planned }) => {
                pace.applied(
                    &catalog,
                    applied.revision.value(),
                    planned.new_names(),
                    after,
                );
                let synced = LastSync {
                    at: wall.now(),
                    outcome: SyncOutcome::Applied,
                    revision: Some(applied.revision.value()),
                    added: planned.add().len(),
                    removed: planned.remove().len(),
                    changed: planned.change().len(),
                };
                let revision = applied.revision;
                let ran = seen(Done::Applied {
                    planned,
                    revision: revision.value(),
                });
                return (pending, CatalogReleased::Synced(synced), ran);
            }
            Ok(Synced::Ended(SyncEnded::CatalogMoved { .. })) => {
                drop(pace);
                let held = moved_to(manager, &catalog, count, wall);
                return (pending, CatalogReleased::Moved(held), None);
            }
            Ok(Synced::Ended(_)) => return (pending, CatalogReleased::NotHeld, None),
            Err(CommandError::Stopping) => {
                pending.began = false;
                let words = String::from("the server is stopping");
                return (pending, CatalogReleased::Failed(words), None);
            }
            // Refused before any row, so the try is not spent and the pace stays.
            Err(CommandError::NotAllowed { missing }) => {
                pending.began = false;
                return (pending, CatalogReleased::NotAllowed(missing), None);
            }
            Err(CommandError::TooLate) => {
                pending.began = false;
                return (pending, CatalogReleased::TooLate, None);
            }
            Err(error @ (CommandError::ZoneState(_) | CommandError::NotSettled { .. })) => {
                pace.failed(&catalog, after);
                let words = error.to_string();
                let ran = seen(failed(&held, words.clone()));
                return (pending, CatalogReleased::Failed(words), ran);
            }
            Err(CommandError::AlreadyFailed { .. }) => pace.spent(&catalog),
            Err(error) => {
                pace.uncertain(&catalog, count, after);
                *fenced = true;
                *shown = Some(count);
                let planned = held.clone();
                let ran = seen(Done::Unknown {
                    planned,
                    words: error.to_string(),
                });
                return (pending, CatalogReleased::Unknown, ran);
            }
        }
    }
    let words = format!("{REPEATS} tries of the release were spent already");
    let ran = seen(failed(&held, words.clone()));
    (pending, CatalogReleased::Failed(words), ran)
}

/// What a release saw of its catalog zone at `serial`, as a round sees a plan.
fn planned_at(serial: Serial, done: Done) -> Seen {
    let done = Box::new(done);
    Seen::Planned { serial, done }
}

/// A release of the plan `held` that failed for `words`.
fn failed(held: &Planned, words: String) -> Done {
    let planned = held.clone();
    Done::Failed { planned, words }
}

/// The plan of `catalog` that waits now, after a release named another digest.
fn moved_to(
    manager: &ConfigManager,
    catalog: &ZoneId,
    count: usize,
    wall: Wall,
) -> Option<zone::catalog::Held> {
    match manager
        .zones()
        .catalog_plan(catalog, count, UnixSeconds::new(seconds(wall.now())))
    {
        Ok(PlanRead::Planned { plan, .. }) => match *plan {
            CatalogPlan::Held(_, held) => Some(held),
            _ => None,
        },
        _ => None,
    }
}
