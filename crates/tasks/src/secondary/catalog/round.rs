//! One round of the sync of the secondary catalog zones, on a blocking thread through the
//! applier: the read of the ledger where the pace is not known, the release that waits, then the
//! plan of each catalog zone and its submit, one at a time.
//!
//! The round writes the pace as it goes, in its mutex, and never holds the mutex across a call of
//! the applier. It logs nothing: the join of the round writes the reports and the log lines on the
//! loop of the task.
//!
//! A submit ends in one of three classes:
//!
//! - **applied**: the window, the ring and the gap of the catalog zone count it at the moment the
//!   submit returned, which is after its revision ran
//! - **a certain failure**: `Stopping`, `ZoneState` and `AlreadyFailed` prove that no revision of
//!   the sync runs. `ZoneState` comes before the row, or marks the row `failed` before `staged`
//! - **not certain**: every other error, and `AlreadyApplied`. The revision can run, so it counts
//!   as applied with every name that it could add, the pace is fenced, and the round submits
//!   nothing more. The next round reads the ledger above what memory counted first

use std::sync::{Arc, Mutex, PoisonError};
use std::time::SystemTime;
use tadoru_core::Revision;
use tadoru_core::UnixSeconds;

use config::CatalogReleased;
use config::{CommandError, ConfigManager, PlanRead, SyncEnded, SyncTry, Synced, Unplanned};
use dns_proto::Serial;
use tokio::time::Instant;
use zone::ZoneId;
use zone::catalog::{CatalogPlan, Held, Over, Planned};

use super::super::{Shared, Wall, seconds};
use super::pace::{Accounting, DAY, Gate, Pace};

/// The repeats of a spent try that one round takes at once, after which the try waits as a
/// failure does.
const REPEATS: usize = 64;

/// What a round takes from the task.
pub(in super::super) struct RoundIn {
    /// The secondary catalog zones of the revision that the task follows, in the order of their
    /// ids.
    pub(super) ids: Vec<ZoneId>,
    pub(super) pace: Arc<Mutex<Pace>>,
    pub(super) wall: Wall,
    /// The clock of the accounts, from the first reading of the wall clock that the clock gate
    /// trusted, or `None` while it trusted none: the read of a start waits for it.
    pub(super) accounting: Option<Accounting>,
    /// The release that the round takes first.
    pub(super) release: Option<super::release::Pending>,
}

/// What a round saw of one catalog zone.
#[derive(Debug)]
pub(super) enum Seen {
    /// Inside its gap: not planned, until this moment.
    Deferred(Instant),
    /// The plan did not read: `ZoneState` where `zone_state`, which the next publish settles.
    PlanFailed {
        words: String,
        zone_state: bool,
    },
    Unplanned(Unplanned),
    Planned {
        serial: Serial,
        done: Box<Done>,
    },
}

/// What a round did with the plan of one catalog zone.
#[derive(Debug)]
pub(super) enum Done {
    /// The pace is not known since the start, as while the clock gate does not trust the wall
    /// clock: the plan waits, and its refusals say nothing, as every bound counts as spent.
    Unread,
    Over(Over),
    Held(Planned, Held),
    /// The plan changes nothing. It can still refuse names.
    Unchanged(Planned),
    /// A bound of the day holds the plan, until the moment, or the pace is not known (`None`).
    Paced(Planned, Option<Instant>),
    /// The backoff of a failed sync holds the plan until the moment.
    Waiting(Planned, Instant),
    /// A result that was not certain fenced the pace earlier in this round, so the plan waits.
    Withheld(Planned),
    Applied {
        planned: Planned,
        revision: u64,
    },
    /// The submit ended with nothing written.
    Ended(SyncEnded),
    Failed {
        planned: Planned,
        words: String,
    },
    /// The submit ended in a way that does not say whether its revision runs.
    Unknown {
        planned: Planned,
        words: String,
    },
}

/// What a round gives back.
#[derive(Debug, Default)]
pub(in super::super) struct RoundEnd {
    pub(super) seen: Vec<(ZoneId, Seen)>,
    /// The read of the ledger that failed, which holds every submit back.
    pub(super) unread: Option<String>,
    /// The stamp of the rows of the recovery that failed, so a later start counts them again.
    pub(super) unsettled: Option<String>,
    /// The applier is closed.
    pub(super) stopping: bool,
    /// The release that the round took, with its answer, which the join gives.
    pub(super) released: Option<(super::release::Pending, CatalogReleased)>,
}

/// The two clocks of now.
fn now(wall: Wall) -> (SystemTime, Instant) {
    (wall.now(), Instant::now())
}

/// Lock the pace. A panic of a round leaves the pace as it wrote it, which a fence covers.
pub(super) fn locked(pace: &Mutex<Pace>) -> std::sync::MutexGuard<'_, Pace> {
    pace.lock().unwrap_or_else(PoisonError::into_inner)
}

/// One round with `manager`, as the module documentation says.
pub(in super::super) fn round(
    manager: &ConfigManager,
    shared: &Shared,
    input: RoundIn,
) -> RoundEnd {
    let RoundIn {
        ids,
        pace,
        wall,
        accounting,
        release,
    } = input;
    let mut end = RoundEnd::default();
    #[cfg(test)]
    shared
        .hooks
        .catalog
        .rounds_started
        .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    #[cfg(not(test))]
    let _ = shared;
    match filled(manager, shared, &pace, accounting) {
        Ok(unsettled) => end.unsettled = unsettled,
        Err(why) => {
            end.released = release.map(|pending| {
                let words =
                    format!("the syncs of the catalog zones did not read from the ledger: {why}");
                (pending, CatalogReleased::Failed(words))
            });
            end.unread = Some(why);
            return end;
        }
    }
    let mut fenced = !locked(&pace).known();
    // The count before a charge of this round, for the plans of the report after it.
    let mut shown = None;
    let mut released = None;
    if let Some(pending) = release {
        let clocks = (wall, accounting, &ids[..]);
        let marks = (&mut fenced, &mut shown);
        let (pending, answer, synced) =
            super::release::run(manager, shared, &pace, clocks, pending, marks);
        released = synced;
        end.released = Some((pending, answer));
    }
    for id in ids {
        // The catalog zone of a release that ran takes what the release saw, and no other plan.
        if let Some((_, seen)) = released.take_if(|(catalog, _)| *catalog == id) {
            end.seen.push((id, seen));
            continue;
        }
        let (_, instant) = now(wall);
        if let Gate::Gap(gap) = locked(&pace).gate(&id, instant) {
            end.seen.push((id, Seen::Deferred(gap)));
            continue;
        }
        let count = shown.unwrap_or_else(|| locked(&pace).count(instant));
        #[cfg(test)]
        shared.hooks.catalog.before_plan(manager);
        let read = manager
            .zones()
            .catalog_plan(&id, count, UnixSeconds::new(seconds(wall.now())));
        #[cfg(test)]
        shared
            .hooks
            .catalog
            .plans
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let (serial, plan) = match read {
            Err(CommandError::Stopping) => {
                end.stopping = true;
                break;
            }
            Err(error @ CommandError::ZoneState(_)) => {
                let words = error.to_string();
                end.seen.push((
                    id,
                    Seen::PlanFailed {
                        words,
                        zone_state: true,
                    },
                ));
                continue;
            }
            Err(error) => {
                let words = error.to_string();
                end.seen.push((
                    id,
                    Seen::PlanFailed {
                        words,
                        zone_state: false,
                    },
                ));
                continue;
            }
            Ok(PlanRead::Unplanned(unplanned)) => {
                end.seen.push((id, Seen::Unplanned(unplanned)));
                continue;
            }
            Ok(PlanRead::Planned { serial, plan }) => (serial, *plan),
        };
        // No read of the ledger since the start: every bound counts as spent, so the plan says
        // nothing of what the window refuses.
        if locked(&pace).unread() {
            let done = Box::new(Done::Unread);
            end.seen.push((id, Seen::Planned { serial, done }));
            continue;
        }
        let planned = match plan {
            CatalogPlan::Over(over) => {
                end.seen.push((
                    id,
                    Seen::Planned {
                        serial,
                        done: Box::new(Done::Over(over)),
                    },
                ));
                continue;
            }
            CatalogPlan::Held(planned, held) => {
                let done = Done::Held(planned, held);
                end.seen.push((
                    id,
                    Seen::Planned {
                        serial,
                        done: Box::new(done),
                    },
                ));
                continue;
            }
            CatalogPlan::Ready(planned) if planned.is_empty() => {
                let done = Done::Unchanged(planned);
                end.seen.push((
                    id,
                    Seen::Planned {
                        serial,
                        done: Box::new(done),
                    },
                ));
                continue;
            }
            CatalogPlan::Ready(planned) => planned,
        };
        let done = match fenced {
            true => Done::Withheld(planned),
            false => match submitted(manager, shared, &pace, (wall, accounting), &id, planned) {
                Some(done) => done,
                None => {
                    end.stopping = true;
                    break;
                }
            },
        };
        if matches!(done, Done::Unknown { .. }) {
            fenced = true;
            shown = Some(count);
        }
        end.seen.push((
            id,
            Seen::Planned {
                serial,
                done: Box::new(done),
            },
        ));
    }
    #[cfg(test)]
    shared
        .hooks
        .catalog
        .rounds_ended
        .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    end
}

/// Fill the pace from the ledger where it is not known: at a start once the clock gate trusted the
/// wall clock, and after a fence. Both the query and the map of its rows read the earliest that the
/// clock of the accounts can read, so a wall clock that moves during the read moves no row, and a
/// pause around the reading of the gate ends no day early. After the read of a start, the rows of
/// the recovery take the latest that it can read, no earlier than the moment from which the pace
/// counts them. Gives why that stamp failed, or why the read failed.
fn filled(
    manager: &ConfigManager,
    shared: &Shared,
    pace: &Mutex<Pace>,
    accounting: Option<Accounting>,
) -> Result<Option<String>, String> {
    #[cfg(not(test))]
    let _ = shared;
    let (unread, counted, known) = {
        let pace = locked(pace);
        (pace.unread(), pace.counted(), pace.known())
    };
    let Some(accounting) = accounting.filter(|_| !known) else {
        return Ok(None);
    };
    let read = match unread {
        true => {
            #[cfg(test)]
            shared.hooks.catalog.before_read(manager);
            let wall = accounting.low_at(Instant::now());
            let since = seconds(wall) - i64::try_from(DAY.as_secs() + 1).unwrap_or(i64::MAX);
            manager.zones().catalog_syncs(UnixSeconds::new(since))
        }
        false => manager.zones().catalog_syncs_after(Revision::new(counted)),
    }
    .map_err(|error| error.to_string())?;
    #[cfg(test)]
    shared.hooks.catalog.after_read(manager);
    let instant = Instant::now();
    let wall = accounting.low_at(instant);
    match unread {
        true => locked(pace).start_from(&read, wall, instant),
        false => {
            locked(pace).fenced_from(&read, wall, instant);
            return Ok(None);
        }
    }
    // The stamp is no earlier than the moment that the pace began to count the rows a full day.
    let stamp = accounting.high_at(instant);
    let settled = manager
        .zones()
        .settle_catalog_syncs(UnixSeconds::new(seconds(stamp)));
    Ok(settled.err().map(|error| error.to_string()))
}

/// Submit the ordinary sync of `planned`, the plan of catalog zone `id`, where the pace lets it
/// pass now, as the module documentation says, or `None` where the applier is closed.
fn submitted(
    manager: &ConfigManager,
    shared: &Shared,
    pace: &Mutex<Pace>,
    (wall, accounting): (Wall, Option<Accounting>),
    id: &ZoneId,
    planned: Planned,
) -> Option<Done> {
    for _ in 0..REPEATS {
        let (_, instant) = now(wall);
        let (attempt, count) = {
            let mut pace = locked(pace);
            match pace.gate(id, instant) {
                Gate::Open => {}
                Gate::Unknown => return Some(Done::Paced(planned, None)),
                Gate::Day(frees) => return Some(Done::Paced(planned, Some(frees))),
                Gate::Backoff(until) | Gate::Gap(until) => {
                    return Some(Done::Waiting(planned, until));
                }
            }
            (pace.attempt(id), pace.count(instant))
        };
        #[cfg(test)]
        shared.hooks.catalog.between_plan_and_submit(manager);
        #[cfg(test)]
        shared.hooks.catalog.before_plan(manager);
        let sync = SyncTry {
            catalog: id.clone(),
            release: None,
            attempt,
        };
        let synced = submit(manager, shared, (wall, accounting), sync, count);
        let after = Instant::now();
        #[cfg(test)]
        shared.hooks.catalog.after_submit();
        let mut pace = locked(pace);
        match synced {
            Ok(Synced::Applied { applied, planned }) => {
                pace.applied(id, applied.revision.value(), planned.new_names(), after);
                return Some(Done::Applied {
                    planned,
                    revision: applied.revision.value(),
                });
            }
            Ok(Synced::Ended(ended)) => return Some(Done::Ended(ended)),
            Err(CommandError::Stopping) => return None,
            // Neither recorded anything, so the names of the plan do not count.
            Err(error @ (CommandError::ZoneState(_) | CommandError::NotSettled { .. })) => {
                pace.failed(id, after);
                return Some(Done::Failed {
                    planned,
                    words: error.to_string(),
                });
            }
            Err(CommandError::AlreadyFailed { .. }) => {
                #[cfg(test)]
                shared
                    .hooks
                    .catalog
                    .repeats
                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                pace.spent(id);
            }
            Err(error) => {
                pace.uncertain(id, count, after);
                return Some(Done::Unknown {
                    planned,
                    words: error.to_string(),
                });
            }
        }
    }
    let (_, instant) = now(wall);
    locked(pace).failed(id, instant);
    Some(Done::Failed {
        planned,
        words: format!("{REPEATS} tries of the sync were spent already, so it waits"),
    })
}

/// The submit of `sync` with `count` new names in the window, with the clock of the task, which
/// the applier reads under its lock and after the publish: the stamp of the clock of the accounts
/// where it stands, so a wall clock that stepped back makes no row early.
pub(super) fn submit(
    manager: &ConfigManager,
    shared: &Shared,
    (wall, accounting): (Wall, Option<Accounting>),
    sync: SyncTry,
    count: usize,
) -> Result<Synced, CommandError> {
    #[cfg(test)]
    shared
        .hooks
        .catalog
        .submits
        .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    #[cfg(not(test))]
    let _ = shared;
    let clock = move || {
        let now = wall.now();
        UnixSeconds::new(seconds(
            accounting.map_or(now, |accounting| accounting.stamp(now, Instant::now())),
        ))
    };
    manager
        .zones()
        .submit_catalog_sync_with_clock(sync, count, Arc::new(clock))
}

/// The moment `at` of the monotonic clock on the wall clock, from `wall` and `instant`, which are
/// one reading of now.
pub(super) fn wall_of(at: Instant, (wall, instant): (SystemTime, Instant)) -> SystemTime {
    match at.checked_duration_since(instant) {
        Some(ahead) => wall + ahead,
        None => wall
            .checked_sub(instant.saturating_duration_since(at))
            .unwrap_or(wall),
    }
}
