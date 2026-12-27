//! The end of the channel of RFC 2136 updates that this crate holds.
//!
//! The query path sends each update that the policy of its zone lets in. This end hands each one
//! to the command applier as a command of origin `DynamicUpdate`. The updates of one zone apply in the
//! order they came. An update of a zone that this server signs can wait long for its signatures, so
//! such a zone has a lane of its own, and the others go on beside it. All other updates go one at a
//! time. Each runs on a blocking thread, because the applier takes its lock, writes the ledger and
//! syncs the journal.
//!
//! The checkpoints of the zones run from a timer of their own ([`checkpoints`]), beside this loop,
//! one a minute at most. A checkpoint gives way to the updates that hold a place in the queue of
//! the query path, for a bounded time.
//!
//! The applier publishes the new zones to the live snapshot, and its zones hook puts them in force
//! on the query path (`Reload::commit_zones`). So a query that comes after the answer of an update
//! reads the zones with it.

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex, PoisonError};
use tadoru_core::UnixSeconds;

use config::{ConfigManager, UpdateDone, UpdateFailed};
use dns_proto::Rcode;
use pipeline::{
    DoubtOwner, Reply, UpdateAnswer, UpdateExtended, UpdateQueue, UpdateRequest, UpdateResult,
};
use tokio::sync::mpsc;
use tokio::task::JoinSet;
use zone::ZoneId;

/// The target of the log events of this module: its path in the crate `tadoru`.
const TARGET: &str = "tadoru::updates";

/// How many signed zones have an update at the applier at once. Each one can hold a blocking thread for
/// as long as the signatures of its zone take.
const LANES: usize = 8;

/// Apply each update until the query path's end of the channel is gone, and answer its code. It
/// returns once each lane is empty.
///
/// The updates of a zone reach the applier in the order of the channel. An update of a zone that is not
/// signed waits for each one of these before it. Where a zone turns signed between the look at it here
/// and the lock of the applier, its update goes this way too, and the updates of the others wait for one
/// run. That can happen once for each time that the signing of a zone begins. A request that nobody waits for any more is dropped
/// before it writes anything: its deadline passed and the query path answered SERVFAIL, or its query is
/// gone. The applier decides it once it holds its lock, again just before the row, and before a run of
/// the signer ([`config::ZonesHandle::submit_update_while`]). Past them it is answered even where its
/// deadline passes meanwhile, because the change happens, so a late SERVFAIL can still come for an
/// update that applies. A panic of the applier drops its request, which the query path answers
/// SERVFAIL, and the next request goes on.
pub async fn answer(manager: Arc<ConfigManager>, requests: mpsc::UnboundedReceiver<UpdateRequest>) {
    let zones = Arc::clone(&manager);
    answer_by(
        requests,
        move |zone| zones.zones().signs_updates(zone),
        move |request| {
            apply(&manager, request, crate::unix_time());
        },
    )
    .await;
}

/// [`answer`], with `has_lane` for whether an update of a zone goes into a lane, and `apply` for one
/// request.
async fn answer_by(
    mut requests: mpsc::UnboundedReceiver<UpdateRequest>,
    has_lane: impl Fn(&ZoneId) -> bool,
    apply: impl Fn(UpdateRequest) + Send + Sync + 'static,
) {
    let apply = Arc::new(apply);
    let lanes = Arc::new(Lanes::default());
    let mut running = JoinSet::new();
    while let Some(request) = requests.recv().await {
        while running.try_join_next().is_some() {}
        if request.is_abandoned() {
            continue;
        }
        let zone = request.zone.clone();
        match lanes.send(request, || has_lane(&zone)) {
            Sent::Queued => {}
            Sent::NoLane(request) => run(&apply, *request).await,
            Sent::Starts(first) => {
                let (lanes, apply) = (Arc::clone(&lanes), Arc::clone(&apply));
                running.spawn(async move {
                    let mut lane = zone;
                    run(&apply, *first).await;
                    while let Some(request) = lanes.next(&mut lane) {
                        run(&apply, request).await;
                    }
                });
            }
        }
    }
    while running.join_next().await.is_some() {}
}

/// Apply `request` on a blocking thread, and log a panic of it.
async fn run(apply: &Arc<impl Fn(UpdateRequest) + Send + Sync + 'static>, request: UpdateRequest) {
    let apply = Arc::clone(apply);
    let applied = tokio::task::spawn_blocking(move || apply(request)).await;
    if let Err(error) = applied {
        tracing::error!(target: TARGET, error = %crate::ended(&error), "the applier of an update stopped, and the update got no answer");
    }
}

/// The updates of the signed zones, each zone in the order of the channel.
#[derive(Default)]
struct Lanes(Mutex<Queues>);

#[derive(Default)]
struct Queues {
    /// Each zone with a lane, or with none yet because all of them run.
    zones: HashMap<ZoneId, VecDeque<UpdateRequest>>,
    /// The zones that wait for a lane, the oldest first.
    waits: VecDeque<ZoneId>,
    running: usize,
}

/// Where a request went.
enum Sent {
    /// Behind the other requests of its zone, or of a zone that waits for a lane.
    Queued,
    /// It is the first one of its zone, and a lane starts with it.
    Starts(Box<UpdateRequest>),
    /// Its zone has no lane and takes none.
    NoLane(Box<UpdateRequest>),
}

impl Lanes {
    /// Queue `request` where its zone has a lane, or takes one as `has_lane` says. A zone keeps its lane
    /// until it is empty, also where it is not signed any more, so no request passes an earlier one.
    fn send(&self, request: UpdateRequest, has_lane: impl FnOnce() -> bool) -> Sent {
        let mut queues = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(queue) = queues.zones.get_mut(&request.zone) {
            queue.push_back(request);
            return Sent::Queued;
        }
        if !has_lane() {
            return Sent::NoLane(Box::new(request));
        }
        let zone = request.zone.clone();
        if queues.running == LANES {
            queues.zones.insert(zone.clone(), VecDeque::from([request]));
            queues.waits.push_back(zone);
            return Sent::Queued;
        }
        queues.zones.insert(zone, VecDeque::new());
        queues.running += 1;
        Sent::Starts(Box::new(request))
    }

    /// The next request for the task that runs those of `zone`. After each request the task goes to the
    /// zone that waited longest, and a zone that has more of them waits behind the others. So a busy zone
    /// keeps no other one out. `None` ends the task.
    fn next(&self, zone: &mut ZoneId) -> Option<UpdateRequest> {
        let mut queues = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let has_more = queues.zones.get(zone).is_some_and(|own| !own.is_empty());
        if !has_more {
            queues.zones.remove(zone);
        }
        if let Some(waits) = queues.waits.pop_front() {
            let own = std::mem::replace(zone, waits);
            if has_more {
                queues.waits.push_back(own);
            }
        }
        let next = queues.zones.get_mut(zone).and_then(VecDeque::pop_front);
        if next.is_none() {
            queues.running -= 1;
        }
        next
    }
}

/// How often the timer of the checkpoints wakes.
const CHECKPOINT_TICK: std::time::Duration = std::time::Duration::from_secs(60);

/// Run the checkpoints that are due, at most one each [`CHECKPOINT_TICK`]
/// ([`config::ZonesHandle::run_one_due_checkpoint`]), and after it the prune of at most one journal
/// ([`config::ZonesHandle::run_one_due_prune`]), until `stop` says so. The first tick comes at once, for
/// the checkpoints that the start found due.
///
/// A checkpoint gives way while an update holds a place in `queue`: from before the query path
/// sends it until it is answered or dropped. It gives way until its zone has waited
/// [`config::command::CHECKPOINT_WAIT_SECONDS`]. An update that comes while a checkpoint runs
/// waits for the lock of the applier, and its deadline can pass: the query path then answers it
/// SERVFAIL, and the client can send it again safely. A checkpoint runs on a blocking thread of
/// its own, and a panic of it is logged.
pub async fn checkpoints(
    manager: Arc<ConfigManager>,
    queue: UpdateQueue,
    stop: tokio::sync::watch::Receiver<bool>,
    warnings: crate::record_prune::Warnings,
) {
    checkpoints_every(
        manager,
        move || !queue.is_empty(),
        stop,
        (CHECKPOINT_TICK, warnings),
    )
    .await;
}

/// [`checkpoints`], with `busy` for whether an update holds a place in the queue, and a tick of
/// `every`, which a test makes short.
///
/// After the checkpoint and the prune of a journal, and the moves of the serial witness that wait
/// ([`config::WitnessHandle::run_serial_moves`]), each tick runs the rounds of its prunes, of the record
/// changes and of the ledger ([`ConfigManager::prune_rounds`]), on a blocking thread of their own.
/// They read `busy` before every batch, and a batch reads the clock under the lock of the applier.
/// Their events go to the counters and the warning of [`crate::record_prune`]. A panic of the
/// rounds is logged, and the next tick tries again.
async fn checkpoints_every(
    manager: Arc<ConfigManager>,
    busy: impl Fn() -> bool + Send + Sync + 'static,
    mut stop: tokio::sync::watch::Receiver<bool>,
    (every, mut warnings): (std::time::Duration, crate::record_prune::Warnings),
) {
    let busy = Arc::new(busy);
    // The count of the ticks, which turns the order of the rounds, so each prune leads in its turn.
    let mut turn: usize = 0;
    let mut ticks = tokio::time::interval(every);
    ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            _ = ticks.tick() => {}
            changed = stop.changed() => {
                if changed.is_err() {
                    return;
                }
            }
        }
        if *stop.borrow() {
            return;
        }
        let busy_now = busy();
        let checkpointing = Arc::clone(&manager);
        let ran = tokio::task::spawn_blocking(move || {
            checkpointing.zones().run_one_due_checkpoint(
                tadoru_core::UnixSeconds::new(crate::unix_time()),
                std::time::Instant::now(),
                busy_now,
            );
            // The prune of a journal comes after the checkpoint of the tick, at most one, and logs
            // what it did.
            checkpointing
                .zones()
                .run_one_due_prune(std::time::Instant::now(), busy_now);
            // Then each move of the serial witness that waits: one that a generation let go, or
            // that the settle of an owed result woke. Each holds the lock of the applier for one
            // zone alone, and a waiting update does not hold it back, because the zone answers
            // SERVFAIL until it moves.
            checkpointing
                .witness()
                .run_serial_moves(UnixSeconds::new(crate::unix_time()));
        })
        .await;
        if let Err(error) = ran {
            tracing::error!(
                target: TARGET,
                error = %crate::ended(&error),
                "a checkpoint stopped, and its zone is due again at the next tick"
            );
        }
        let pruning = Arc::clone(&manager);
        let waits = Arc::clone(&busy);
        let this_turn = turn;
        turn = turn.wrapping_add(1);
        let pruned = tokio::task::spawn_blocking(move || {
            pruning.prune_rounds(
                &|| tadoru_core::UnixSeconds::new(crate::unix_time()),
                &|| waits(),
                &std::time::Instant::now,
                this_turn,
            )
        })
        .await;
        if let Some(stopped) = pruned_tick(pruned, &mut warnings) {
            tracing::error!(target: TARGET, "{stopped}");
        }
    }
}

/// The events of the rounds of one tick, to the counters and the warnings, or the line to log
/// where the rounds panicked.
fn pruned_tick(
    pruned: Result<config::command::Rounds, tokio::task::JoinError>,
    warnings: &mut crate::record_prune::Warnings,
) -> Option<String> {
    match pruned {
        Ok(rounds) => {
            warnings.log(&rounds, std::time::Instant::now());
            None
        }
        Err(error) => Some(format!(
            "the prunes of a tick stopped, and the next tick tries again: {}",
            crate::ended(&error)
        )),
    }
}

/// Whether a client still waits for the code of a request: its query holds `reply` open, and its
/// `deadline` has not passed. `UpdateRequest::is_abandoned`, on the parts of a request that `apply`
/// keeps once it moved the update out, for the applier to ask under its lock.
fn wanted(reply: &Reply, deadline: tokio::time::Instant) -> impl Fn() -> bool + '_ {
    move || !reply.is_closed() && tokio::time::Instant::now() < deadline
}

/// Apply `request` and answer it, and give the code that it answered, or `None` where nobody
/// waits for it any more and it is dropped unanswered. It looks at the deadline once more on the
/// blocking thread, and the applier asks again once it holds its lock
/// ([`config::ZonesHandle::submit_update_while`]), because the request can wait for both. The request
/// keeps its place in the queue of its zone until this returns.
fn apply(manager: &ConfigManager, request: UpdateRequest, now: i64) -> Option<UpdateAnswer> {
    if request.is_abandoned() {
        return None;
    }
    let UpdateRequest {
        zone,
        update,
        sender,
        transport,
        deadline,
        reply,
        ..
    } = request;
    let wanted = wanted(&reply, deadline);
    // The sender whole, its way and its key with it, so the second check reads what the first read.
    let command = config::command::update_command(zone.clone(), update, sender, transport);
    let id = command.id.clone();
    let commits = || {
        let doubt = reply.commit(deadline, DoubtOwner::Command(id.to_string()))?;
        Some(Box::new(doubt) as config::DoubtShare)
    };
    let done = manager.zones().submit_update_while(
        command,
        tadoru_core::UnixSeconds::new(now),
        config::Client {
            wanted: &wanted,
            commits: &commits,
            deadline: Some(deadline.into_std()),
        },
        &|| tadoru_core::UnixSeconds::new(crate::unix_time()),
    );
    // The check borrows the reply, which the answer takes.
    drop(wanted);
    let answer = answer_of(done, &zone, &id)?;
    reply.send(answer);
    Some(answer)
}

/// The answer to an update of `zone` that came to `done`, and its line in the log. `None` where
/// nobody waits for it any more, so it is dropped unanswered.
fn answer_of(
    done: Result<UpdateDone, UpdateFailed>,
    zone: &zone::ZoneId,
    id: &config::CommandId,
) -> Option<UpdateAnswer> {
    Some(match done {
        Err(UpdateFailed::Abandoned) => {
            tracing::debug!(target: TARGET, %zone, command = %id, "an update that nobody waits for was dropped");
            return None;
        }
        Ok(done) => {
            // A command applied before is the same answer again, and changes nothing now.
            let (label, result) = match done {
                UpdateDone::Applied => ("applied", UpdateResult::Applied),
                UpdateDone::Unchanged => ("unchanged", UpdateResult::Unchanged),
                UpdateDone::Repeated => ("repeated", UpdateResult::Unchanged),
            };
            tracing::debug!(target: TARGET, %zone, command = %id, done = label, "an update was answered NOERROR");
            UpdateAnswer {
                rcode: Rcode::NOERROR,
                result,
                extended: None,
            }
        }
        // A refusal is the answer the zone gives the update: a prerequisite that fails, the
        // policy, a rule of the zones. A DHCP server meets the first every day.
        // A freeze that came after the query path let the update in: REFUSED, with the code 18
        // that the query path gives an update of a frozen zone.
        Err(frozen @ UpdateFailed::Frozen { .. }) => {
            tracing::debug!(target: TARGET, %zone, command = %id, reason = %frozen, "an update of a frozen zone was refused");
            UpdateAnswer {
                rcode: frozen.rcode(),
                result: UpdateResult::Refused,
                extended: Some(UpdateExtended::Frozen),
            }
        }
        Err(refused @ UpdateFailed::Refused { .. }) => {
            let rcode = refused.rcode();
            tracing::debug!(target: TARGET, %zone, command = %id, %rcode, reason = %refused, "an update was refused");
            UpdateAnswer {
                rcode,
                result: UpdateResult::Refused,
                extended: None,
            }
        }
        // A stop closed the applier, and the update wrote nothing. Each update of a stop would
        // otherwise be a warning about nothing that went wrong.
        Err(stopping @ UpdateFailed::Command(config::CommandError::Stopping)) => {
            let rcode = stopping.rcode();
            tracing::debug!(target: TARGET, %zone, command = %id, %rcode, "an update came while the server stops");
            UpdateAnswer {
                rcode,
                result: UpdateResult::Failed,
                extended: None,
            }
        }
        // The update wrote nothing, and the client sends it again. Each update of that time would
        // otherwise be a warning about nothing that went wrong. It is SERVFAIL, so the applier gives
        // `NotKnown` and not this for an update of a signed zone whose earlier command is not
        // settled: the update can be that one again.
        Err(waits @ UpdateFailed::Command(config::CommandError::NotSettled { .. })) => {
            let rcode = waits.rcode();
            tracing::debug!(target: TARGET, %zone, command = %id, %rcode, reason = %waits, "an update came while a change of signed zones has not settled");
            UpdateAnswer {
                rcode,
                result: UpdateResult::Failed,
                extended: None,
            }
        }
        // The client gets no answer, because SERVFAIL says that nothing took effect.
        Err(UpdateFailed::NotKnown { reason }) => {
            tracing::warn!(target: TARGET, zone = zone.as_str(), command = id.as_str(), reason, "the result of an update is not known, so it gets no answer");
            UpdateAnswer::not_known()
        }
        Err(failed) => {
            let rcode = failed.rcode();
            tracing::warn!(target: TARGET, %zone, command = %id, %rcode, reason = %failed, "an update failed");
            UpdateAnswer {
                rcode,
                result: UpdateResult::Failed,
                extended: None,
            }
        }
    })
}

/// The queue of the query path, as the config manager asks it before a freeze
/// ([`config::UpdatesWaiting`]): its count per zone, its close and its open, and the longest wait,
/// which is until the latest deadline of an update of the zone in the queue, and `allowance` more
/// for the applier to answer it. A reload that moves the deadline does not move the deadline of an
/// update that came before it.
pub fn waiting_on(queue: UpdateQueue, allowance: std::time::Duration) -> QueueWaits {
    QueueWaits { queue, allowance }
}

/// The queue of the query path, with the time that the applier takes to answer an update in it.
pub struct QueueWaits {
    queue: UpdateQueue,
    allowance: std::time::Duration,
}

impl config::UpdatesWaiting for QueueWaits {
    fn waiting(&self, zone: &zone::ZoneId) -> usize {
        self.queue.waiting(zone)
    }

    fn longest(&self, zone: &zone::ZoneId) -> std::time::Duration {
        self.queue
            .latest_deadline(zone)
            .map_or(self.allowance, |deadline| {
                deadline.saturating_duration_since(tokio::time::Instant::now()) + self.allowance
            })
    }

    fn close(&self, zone: &zone::ZoneId) {
        self.queue.close(zone);
    }

    fn open(&self, zone: &zone::ZoneId) {
        self.queue.open(zone);
    }

    fn doubt(&self, zone: &zone::ZoneId) -> config::DoubtShare {
        Box::new(self.queue.doubt(zone, DoubtOwner::Start))
    }

    fn in_doubt(&self, zone: &zone::ZoneId) -> bool {
        self.queue.in_doubt(zone)
    }
}

#[cfg(test)]
mod answers;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
