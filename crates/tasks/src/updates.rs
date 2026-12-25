//! The end of the channel of RFC 2136 updates that this crate holds.
//!
//! The query path sends each update that the policy of its zone lets in. This end hands each one
//! to the command applier as a command of origin `DynamicUpdate`, one at a time and in the order
//! the query path sent them, so the updates of one zone apply in the order they came. Each runs on
//! a blocking thread, because the applier takes its lock, writes the ledger and syncs the journal.
//!
//! The checkpoints of the zones run from a timer of their own ([`checkpoints`]), beside this loop,
//! one a minute at most. A checkpoint gives way to the updates that hold a place in the queue of
//! the query path, for a bounded time.
//!
//! The applier publishes the new zones to the live snapshot, and its zones hook puts them in force
//! on the query path (`Reload::commit_zones`). So a query that comes after the answer of an update
//! reads the zones with it.

use std::sync::Arc;
use tadoru_core::UnixSeconds;

use config::{ConfigManager, UpdateDone, UpdateFailed};
use dns_proto::Rcode;
use pipeline::{Reply, UpdateAnswer, UpdateExtended, UpdateQueue, UpdateRequest, UpdateResult};
use tokio::sync::mpsc;

/// The target of the log events of this module: its path in the crate `tadoru`.
const TARGET: &str = "tadoru::updates";

/// Apply each update until the query path's end of the channel is gone, and answer its code.
///
/// The next request waits until the one before it is answered, so the applier sees the requests
/// in the order of the channel. A request that nobody waits for any more is dropped before it
/// writes anything: its deadline passed and the query path answered SERVFAIL, or its query is
/// gone. The applier decides it at two points: once it holds its lock, and again just before the
/// row ([`config::ZonesHandle::submit_update_while`]). Past them it is answered even where its deadline
/// passes meanwhile, because the change happens, so a late SERVFAIL can still come for an update
/// that applies. A panic of the applier drops its request, which the query path answers
/// SERVFAIL, and the next request goes on.
pub async fn answer(
    manager: Arc<ConfigManager>,
    mut requests: mpsc::UnboundedReceiver<UpdateRequest>,
) {
    while let Some(request) = requests.recv().await {
        if request.is_abandoned() {
            continue;
        }
        let manager = Arc::clone(&manager);
        let applied = tokio::task::spawn_blocking(move || {
            apply(&manager, request, crate::unix_time());
        })
        .await;
        if let Err(error) = applied {
            tracing::error!(target: TARGET, error = %crate::ended(&error), "the applier of an update stopped, and the update got no answer");
        }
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
    let answer = match manager.zones().submit_update_while(
        command,
        tadoru_core::UnixSeconds::new(now),
        &wanted,
        &|| tadoru_core::UnixSeconds::new(crate::unix_time()),
    ) {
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
        // otherwise be a warning about nothing that went wrong.
        Err(waits @ UpdateFailed::Command(config::CommandError::NotSettled { .. })) => {
            let rcode = waits.rcode();
            tracing::debug!(target: TARGET, %zone, command = %id, %rcode, reason = %waits, "an update came while a change of signed zones has not settled");
            UpdateAnswer {
                rcode,
                result: UpdateResult::Failed,
                extended: None,
            }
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
    };
    // The check borrows the reply, which the answer takes.
    drop(wanted);
    reply.send(answer);
    Some(answer)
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
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use config::{Decided, Roots, Source, UpdatesWaiting};
    use dns_proto::Update;
    use settings::Live;
    use tadoru_core::UnixSeconds;
    use tokio::sync::oneshot;

    const APEX: &[u8] = b"\x04home\x04arpa\x00";

    /// The prunes of a tick whose task panicked give the line that names the task by its id, and
    /// no part of the message of the panic, which holds a sentinel.
    /// The panic is real, from a task of tokio. Break: the `JoinError` in the line.
    #[tokio::test]
    async fn a_tick_whose_prunes_panicked_names_its_task_alone() {
        #[allow(clippy::panic)]
        let joined = tokio::spawn(async { panic!("hunter2 in the prunes") }).await;
        let error = joined
            .map(|()| unreachable!("the task panics"))
            .unwrap_err();
        let id = error.id().to_string();
        let line = pruned_tick(Err(error), &mut crate::record_prune::Warnings::default())
            .expect("a line for the panic");
        assert_eq!(
            line,
            format!(
                "the prunes of a tick stopped, and the next tick tries again: the task {id} \
                 panicked; its message is on standard error"
            )
        );
        assert!(!line.contains("hunter2"), "{line}");
    }

    /// A manager over a tempdir that serves `home.arpa`, whose policy lets 192.0.2.1 change the A
    /// records below it, with its live pointer, as a started server holds them. `hook` is the
    /// zones hook, where a test needs one.
    fn served(
        hook: Option<Box<dyn settings::live::ZonesCommitted>>,
    ) -> (tempfile::TempDir, Arc<ConfigManager>, Arc<Live>) {
        served_with(hook, None)
    }

    /// [`served`], with a preflight for each generation, where a test needs one.
    fn served_with(
        hook: Option<Box<dyn settings::live::ZonesCommitted>>,
        preflight: Option<Box<dyn config::command::Preflight>>,
    ) -> (tempfile::TempDir, Arc<ConfigManager>, Arc<Live>) {
        served_queued(hook, preflight, None)
    }

    /// [`served_with`], with the queue of the query path that a freeze waits for, as the binary
    /// hands it in.
    fn served_queued(
        hook: Option<Box<dyn settings::live::ZonesCommitted>>,
        preflight: Option<Box<dyn config::command::Preflight>>,
        queue: Option<UpdateQueue>,
    ) -> (tempfile::TempDir, Arc<ConfigManager>, Arc<Live>) {
        let dir = tempfile::tempdir().unwrap();
        let decided = |name: &str| Decided {
            path: dir.path().join(name),
            source: Source::Flag,
        };
        let roots = Roots {
            config: decided("config"),
            state: decided("state"),
            runtime: decided("run"),
        };
        config::prepare(&roots).unwrap();
        state::state_file::testing::state_file(&roots.state.path).unwrap();
        let live = Arc::new(Live::starting());
        let mut manager = ConfigManager::open(&roots)
            .unwrap()
            .with_live(Arc::clone(&live));
        if let Some(hook) = hook {
            manager = manager.with_zones_commit(hook);
        }
        if let Some(preflight) = preflight {
            manager = manager.with_preflight(preflight);
        }
        if let Some(queue) = queue {
            manager = manager.with_updates_waiting(Box::new(waiting_on(
                queue,
                std::time::Duration::from_millis(500),
            )));
        }
        manager.adopt(UnixSeconds::new(100)).unwrap();
        let files = |file: &str, content: &str| config::Payload::CreateFile {
            path: std::path::PathBuf::from(format!("zones/home-arpa/{file}")),
            content: content.into(),
        };
        let zone_toml = "name = \"home.arpa\"\nkind = \"primary\"\nquery_from = [\"0.0.0.0/0\", \"::/0\"]\n[[update.allow]]\n\
                         from = [\"192.0.2.1\"]\nnames = [\"*.home.arpa\"]\ntypes = [\"A\"]\n";
        let records = "$TTL 300\n@ IN SOA ns admin ( 1 3600 600 604800 300 )\n@ IN NS ns\n\
                       ns IN A 192.168.1.1\n";
        let add_zone = config::Command {
            id: config::CommandId::new("add-zone").unwrap(),
            origin: config::ChangeOrigin::Filesystem,
            authority: tadoru_core::rights::Authority::Server,
            revision: None,
            payload: config::Payload::Batch(vec![
                files("zone.toml", zone_toml),
                files("records.zone", records),
            ]),
        };
        manager.submit(add_zone, UnixSeconds::new(150)).unwrap();
        (dir, Arc::new(manager), live)
    }

    /// An update of `home.arpa` with these prerequisites and update records, each an owner label
    /// and the rest of the record from the type on.
    fn update(prerequisites: &[(&str, &[u8])], updates: &[(&str, &[u8])]) -> Update<'static> {
        let count = |records: &[(&str, &[u8])]| u16::try_from(records.len()).unwrap().to_be_bytes();
        let mut bytes = vec![0x12, 0x34, 0x28, 0x00, 0, 1];
        bytes.extend_from_slice(&count(prerequisites));
        bytes.extend_from_slice(&count(updates));
        bytes.extend_from_slice(&[0, 0]);
        bytes.extend_from_slice(APEX);
        bytes.extend_from_slice(&[0, 6, 0, 1]);
        for (label, rest) in prerequisites.iter().chain(updates) {
            bytes.push(u8::try_from(label.len()).unwrap());
            bytes.extend_from_slice(label.as_bytes());
            bytes.extend_from_slice(APEX);
            bytes.extend_from_slice(rest);
        }
        Update::parse(&bytes).unwrap().into_owned()
    }

    /// The A record 192.0.2.`last`, from its type on.
    fn address(last: u8) -> [u8; 14] {
        [0, 1, 0, 1, 0, 0, 1, 0x2c, 0, 4, 192, 0, 2, last]
    }

    /// The prerequisite "the name is in use" (RFC 2136 section 2.4.4).
    const IN_USE: &[u8] = &[0, 255, 0, 255, 0, 0, 0, 0, 0, 0];

    /// A request from 192.0.2.1 over TCP that its query waits for, with the receiver of its code.
    fn request(update: Update<'static>) -> (UpdateRequest, oneshot::Receiver<UpdateAnswer>) {
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(30);
        UpdateRequest::new(
            zone::ZoneId::new("home-arpa").unwrap(),
            update,
            zone::Sender::new("192.0.2.1".parse().unwrap(), zone::Transport::Stream),
            pipeline::Transport::Tcp,
            deadline,
        )
    }

    /// Send each request, start the answering end, and give each answer, `None` where nothing
    /// answered. The requests are all in the channel before the answering end reads the first.
    async fn answered(
        manager: &Arc<ConfigManager>,
        requests: Vec<(UpdateRequest, oneshot::Receiver<UpdateAnswer>)>,
    ) -> Vec<Option<UpdateAnswer>> {
        let (channel, receiver) = mpsc::unbounded_channel();
        let mut answers = Vec::new();
        for (request, answer) in requests {
            channel.send(request).unwrap();
            answers.push(answer);
        }
        drop(channel);
        tokio::spawn(answer(Arc::clone(manager), receiver))
            .await
            .unwrap();
        let mut codes = Vec::new();
        for answer in answers {
            codes.push(answer.await.ok());
        }
        codes
    }

    /// The answer of the applier with this code and this result.
    fn replied(rcode: Rcode, result: UpdateResult) -> UpdateAnswer {
        UpdateAnswer {
            rcode,
            result,
            extended: None,
        }
    }

    /// Whether the live snapshot serves a record at `label.home.arpa`.
    fn holds(live: &Live, label: &str) -> bool {
        let name = dns_proto::Name::from_text(&format!("{label}.home.arpa")).unwrap();
        live.load()
            .zones
            .iter()
            .any(|zone| zone.holds().any(|record| record.name == name))
    }

    /// The transactions in the journal of `home.arpa`.
    fn transactions(dir: &tempfile::TempDir) -> usize {
        let path = dir.path().join("state/zones/home-arpa/updates.jnl");
        let bytes = std::fs::read(path).unwrap();
        zone::journal::read(&bytes).unwrap().transactions.len()
    }

    /// The rows of updates in the ledger.
    #[cfg(debug_assertions)]
    fn update_rows(dir: &tempfile::TempDir) -> i64 {
        let control = state::state_file::testing::control(&dir.path().join("state")).unwrap();
        let connection = control.lock_for_tests();
        connection
            .query_row(
                "SELECT count(*) FROM commands WHERE origin = 'dynamic-update'",
                [],
                |row| row.get(0),
            )
            .unwrap()
    }

    /// An update applies, is answered NOERROR, and the live snapshot holds it.
    #[tokio::test]
    async fn an_update_applies_and_answers_noerror() {
        let (dir, manager, live) = served(None);
        let add = update(&[], &[("a", &address(1))]);
        let codes = answered(&manager, vec![request(add)]).await;
        assert_eq!(
            codes,
            [Some(replied(Rcode::NOERROR, UpdateResult::Applied))]
        );
        assert!(holds(&live, "a"));
        assert_eq!(transactions(&dir), 1);
    }

    /// An update that the query path let in waits in the queue, and its zone is frozen before the
    /// command applier takes it: the applier refuses it with REFUSED, counted as refused, and the
    /// answer carries the code 18 of a frozen zone, which the query path writes over a connection.
    /// Nothing is written to the journal of the zone after the freeze.
    #[tokio::test]
    async fn an_update_that_waits_while_its_zone_freezes_gets_code_18() {
        let (dir, manager, live) = served(None);
        let waiting = request(update(&[], &[("a", &address(1))]));
        let id = zone::ZoneId::new("home-arpa").unwrap();
        manager
            .zones()
            .freeze(
                &id,
                config::CommandId::new("freeze").unwrap(),
                (
                    config::ChangeOrigin::Filesystem,
                    tadoru_core::rights::Authority::Server,
                ),
                UnixSeconds::new(200),
            )
            .unwrap();
        let before = transactions(&dir);
        let codes = answered(&manager, vec![waiting]).await;
        assert_eq!(
            codes,
            [Some(UpdateAnswer {
                rcode: Rcode::REFUSED,
                result: UpdateResult::Refused,
                extended: Some(UpdateExtended::Frozen),
            })]
        );
        assert!(!holds(&live, "a"));
        assert_eq!(transactions(&dir), before);
    }

    /// The freeze waits for the queue until the latest deadline of an update in it, as its query
    /// took it, and the allowance of the applier: a reload that shortens the deadline after the
    /// update came does not cut the wait. With no update in the queue, the allowance alone. Review
    /// found the wait read from the live configuration.
    #[tokio::test]
    async fn a_freeze_waits_by_the_deadline_of_the_updates_in_the_queue() {
        let queue = UpdateQueue::default();
        let hook = waiting_on(queue.clone(), std::time::Duration::from_millis(500));
        let zone = zone::ZoneId::new("home-arpa").unwrap();
        assert_eq!(hook.longest(&zone), std::time::Duration::from_millis(500));
        let held = queue
            .request(
                zone.clone(),
                update(&[], &[("a", &address(1))]),
                zone::Sender::new("192.0.2.1".parse().unwrap(), zone::Transport::Stream),
                pipeline::Transport::Tcp,
                tokio::time::Instant::now() + std::time::Duration::from_secs(20),
            )
            .expect("a place in the queue");
        let longest = hook.longest(&zone);
        assert!(
            longest > std::time::Duration::from_secs(20)
                && longest <= std::time::Duration::from_millis(20_500),
            "{longest:?}"
        );
        assert_eq!(hook.waiting(&zone), 1);
        drop(held);
        assert_eq!(hook.waiting(&zone), 0);
    }

    /// With the queue of the query path as the binary hands it in, a freeze waits for an update
    /// that holds a place, outside the lock of the applier, so the update applies before the
    /// freeze: it answers NOERROR, and its transaction is in the journal before the freeze. Review
    /// found no test that the wait runs outside the lock.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_freeze_waits_for_an_update_in_the_queue_and_it_applies_first() {
        let queue = UpdateQueue::default();
        let (dir, manager, _live) = served_queued(None, None, Some(queue.clone()));
        let (waiting, answered) = queue
            .request(
                zone::ZoneId::new("home-arpa").unwrap(),
                update(&[], &[("a", &address(1))]),
                zone::Sender::new("192.0.2.1".parse().unwrap(), zone::Transport::Stream),
                pipeline::Transport::Tcp,
                tokio::time::Instant::now() + std::time::Duration::from_secs(30),
            )
            .expect("a place in the queue");
        let freezing = tokio::task::spawn_blocking({
            let manager = Arc::clone(&manager);
            move || {
                manager.zones().freeze(
                    &zone::ZoneId::new("home-arpa").unwrap(),
                    config::CommandId::new("freeze").unwrap(),
                    (
                        config::ChangeOrigin::Filesystem,
                        tadoru_core::rights::Authority::Server,
                    ),
                    UnixSeconds::new(300),
                )
            }
        });
        // The freeze waits on the queue now, and holds no lock: the applier takes the update.
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        assert!(!freezing.is_finished(), "the freeze waits for the queue");
        // The queue is closed while it waits: a later update of the zone takes no place, and the
        // query path refuses it as frozen, while the one before goes on.
        let later = || {
            queue.request(
                zone::ZoneId::new("home-arpa").unwrap(),
                update(&[], &[("b", &address(2))]),
                zone::Sender::new("192.0.2.1".parse().unwrap(), zone::Transport::Stream),
                pipeline::Transport::Tcp,
                tokio::time::Instant::now() + std::time::Duration::from_secs(30),
            )
        };
        assert!(later().is_none(), "the closed queue takes no update");
        assert_eq!(queue.waiting(&zone::ZoneId::new("home-arpa").unwrap()), 1);
        let (channel, receiver) = mpsc::unbounded_channel();
        channel.send(waiting).unwrap();
        drop(channel);
        tokio::spawn(answer(Arc::clone(&manager), receiver))
            .await
            .unwrap();
        assert_eq!(
            answered.await.ok(),
            Some(replied(Rcode::NOERROR, UpdateResult::Applied))
        );
        let frozen = freezing.await.unwrap().unwrap();
        assert!(matches!(frozen, config::Freeze::Made(_)), "{frozen:?}");
        // The freeze opened the queue again: the zone itself is frozen now, which the query path
        // reads before the queue.
        assert!(later().is_some(), "the queue is open after the freeze");
        let path = dir.path().join("state/zones/home-arpa/updates.jnl");
        let bytes = std::fs::read(path).unwrap();
        let kinds: Vec<zone::journal::Kind> = zone::journal::read(&bytes)
            .unwrap()
            .transactions
            .iter()
            .map(|(transaction, _)| transaction.kind)
            .collect();
        let change = kinds
            .iter()
            .position(|kind| *kind == zone::journal::Kind::Change)
            .expect("the change");
        let freeze = kinds
            .iter()
            .position(|kind| *kind == zone::journal::Kind::Freeze)
            .expect("the freeze");
        assert!(change < freeze, "{kinds:?}");
    }

    /// Two identical requests are two commands: the first applies and the second changes nothing.
    /// Both answer NOERROR, the journal holds one transaction, and the ledger two rows.
    #[cfg(debug_assertions)]
    #[tokio::test]
    async fn two_identical_requests_answer_applied_then_unchanged() {
        let (dir, manager, _live) = served(None);
        let add = update(&[], &[("a", &address(1))]);
        let codes = answered(&manager, vec![request(add.clone()), request(add)]).await;
        assert_eq!(
            codes,
            [
                Some(replied(Rcode::NOERROR, UpdateResult::Applied)),
                Some(replied(Rcode::NOERROR, UpdateResult::Unchanged)),
            ]
        );
        assert_eq!(transactions(&dir), 1);
        assert_eq!(update_rows(&dir), 2);
    }

    /// A prerequisite that fails answers its own code: a name not in use is NXDOMAIN (RFC 2136
    /// section 3.2.5), and nothing is written to the journal.
    #[tokio::test]
    async fn a_failed_prerequisite_answers_its_code() {
        let (dir, manager, live) = served(None);
        let conditional = update(&[("b", IN_USE)], &[("a", &address(1))]);
        let codes = answered(&manager, vec![request(conditional)]).await;
        assert_eq!(
            codes,
            [Some(replied(Rcode::NXDOMAIN, UpdateResult::Refused))]
        );
        assert!(!holds(&live, "a"));
        assert!(
            !dir.path()
                .join("state/zones/home-arpa/updates.jnl")
                .exists()
        );
    }

    /// A request that nobody waits for writes no row: one whose query is gone, and one whose
    /// deadline passed. The control: a request that its query waits for writes one.
    #[cfg(debug_assertions)]
    #[tokio::test]
    async fn an_abandoned_update_writes_no_row() {
        let (dir, manager, live) = served(None);
        let (gone, gone_answer) = request(update(&[], &[("a", &address(1))]));
        drop(gone_answer);
        let (mut late, _late_answer) = request(update(&[], &[("b", &address(2))]));
        late.deadline = tokio::time::Instant::now();
        let waited = request(update(&[], &[("c", &address(3))]));
        let (channel, receiver) = mpsc::unbounded_channel();
        channel.send(gone).unwrap();
        channel.send(late).unwrap();
        channel.send(waited.0).unwrap();
        drop(channel);
        tokio::spawn(answer(Arc::clone(&manager), receiver))
            .await
            .unwrap();
        assert_eq!(waited.1.await.unwrap().rcode, Rcode::NOERROR);
        assert_eq!(update_rows(&dir), 1);
        assert!(!holds(&live, "a") && !holds(&live, "b") && holds(&live, "c"));
    }

    /// The check that the applier asks under its lock reads the reply and the deadline of the
    /// request: an open reply before its deadline is wanted, and a closed reply or a deadline that
    /// passed is not.
    #[tokio::test]
    async fn the_check_of_a_request_reads_its_reply_and_its_deadline() {
        let later = tokio::time::Instant::now() + std::time::Duration::from_secs(30);
        let (open, _kept) = request(update(&[], &[("a", &address(1))]));
        assert!(wanted(&open.reply, later)());
        let (closed, gone) = request(update(&[], &[("a", &address(1))]));
        drop(gone);
        assert!(!wanted(&closed.reply, later)());
        let (late, _kept) = request(update(&[], &[("a", &address(1))]));
        assert!(!wanted(&late.reply, tokio::time::Instant::now())());
    }

    /// The second look at a request, on the blocking thread, drops one that nobody waits for any
    /// more: its query is gone, or its deadline is now. Neither writes a row.
    #[cfg(debug_assertions)]
    #[tokio::test]
    async fn the_second_look_drops_a_request_that_nobody_waits_for() {
        let (dir, manager, _live) = served(None);
        let (gone, answer) = request(update(&[], &[("a", &address(1))]));
        drop(answer);
        assert_eq!(apply(&manager, gone, crate::unix_time()), None);
        let (mut late, _answer) = request(update(&[], &[("b", &address(2))]));
        late.deadline = tokio::time::Instant::now();
        assert_eq!(apply(&manager, late, crate::unix_time()), None);
        assert_eq!(update_rows(&dir), 0);
    }

    /// The updates of a zone apply in the order the query path sent them. Each one after the
    /// first needs the name that the one before it adds, so a request taken out of turn fails its
    /// prerequisite with NXDOMAIN.
    #[tokio::test]
    async fn the_updates_of_a_zone_apply_in_order() {
        let (_dir, manager, live) = served(None);
        let requests = vec![
            request(update(&[], &[("o1", &address(1))])),
            request(update(&[("o1", IN_USE)], &[("o2", &address(2))])),
            request(update(&[("o2", IN_USE)], &[("o3", &address(3))])),
        ];
        let codes = answered(&manager, requests).await;
        assert_eq!(
            codes,
            [Some(replied(Rcode::NOERROR, UpdateResult::Applied)); 3]
        );
        assert!(holds(&live, "o3"));
    }

    /// A zone whose publish did not settle answers SERVFAIL. The zones hook panics once, so the
    /// first update stops its blocking thread and gets no answer, which the query path answers
    /// SERVFAIL. The answering end goes on, and the next update finds the zone unsettled.
    #[tokio::test]
    async fn an_unsettled_zone_answers_servfail() {
        let panicked = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let hook: Box<dyn settings::live::ZonesCommitted> = {
            let panicked = Arc::clone(&panicked);
            Box::new(move |_: &Arc<zone::Zones>| {
                if !panicked.swap(true, std::sync::atomic::Ordering::SeqCst) {
                    panic!("a zones hook that fails once");
                }
            })
        };
        let (_dir, manager, _live) = served(Some(hook));
        let requests = vec![
            request(update(&[], &[("a", &address(1))])),
            request(update(&[], &[("b", &address(2))])),
        ];
        let codes = answered(&manager, requests).await;
        assert_eq!(
            codes,
            [None, Some(replied(Rcode::SERVFAIL, UpdateResult::Failed))]
        );
    }

    /// An update while a change of signed zones is not at its end gets SERVFAIL and counts as
    /// failed. Its line is at debug, so a client that sends it again and again fills no log.
    /// Break: the line of a failed update.
    #[cfg(debug_assertions)]
    #[tokio::test]
    async fn an_update_that_waits_for_a_change_of_signed_zones_logs_at_debug() {
        let (_dir, manager, live) = served(None);
        let open = config::CommandId::new("signs").unwrap();
        config::open_change_for_tests(&manager, &open, true);
        for (level, lines) in [(tracing::Level::INFO, 0), (tracing::Level::DEBUG, 1)] {
            let kept = crate::aname::testing::Kept::default();
            let _log = tracing::subscriber::set_default(kept.subscriber(level));
            let (sent, _answer) = request(update(&[], &[("w", &address(1))]));
            assert_eq!(
                apply(&manager, sent, crate::unix_time()),
                Some(replied(Rcode::SERVFAIL, UpdateResult::Failed))
            );
            let text = kept.text();
            assert_eq!(
                text.matches("an update came while").count(),
                lines,
                "{text}"
            );
            assert!(!text.contains("an update failed"), "{text}");
        }
        assert!(!holds(&live, "w"));
    }

    /// The timer of the checkpoints gives way to the updates in the queue of the query path, a
    /// queued one, one being applied and an abandoned one included, and runs the due checkpoint
    /// once the queue is empty. Its preflight blocks until the test has every answer, so a timer
    /// that ran first would leave the updates waiting for the lock past the time of the test.
    #[cfg(debug_assertions)]
    #[tokio::test]
    async fn the_timer_gives_way_to_the_queue_of_the_query_path() {
        let home = || zone::ZoneId::new("home-arpa").unwrap();
        let armed = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (release, released) = std::sync::mpsc::channel::<()>();
        let released = std::sync::Mutex::new(released);
        let waiting = Arc::clone(&armed);
        let preflight: Box<dyn config::command::Preflight> =
            Box::new(move |_: &settings::Snapshot| {
                if waiting.swap(false, std::sync::atomic::Ordering::SeqCst) {
                    let _ = released.lock().unwrap().recv();
                }
                Ok(())
            });
        let (_dir, manager, live) = served_with(None, Some(preflight));
        let add = update(&[], &[("a", &address(1))]);
        assert_eq!(answered(&manager, vec![request(add)]).await.len(), 1);
        config::set_checkpoint_limits_for_tests(&manager, 0, u64::MAX);
        config::note_due_for_tests(&manager, &home());
        armed.store(true, std::sync::atomic::Ordering::SeqCst);
        let before = live.revision();

        let queue = UpdateQueue::default();
        let queued = |label: &str, last: u8, wait: std::time::Duration| {
            queue
                .request(
                    home(),
                    update(&[], &[(label, &address(last))]),
                    zone::Sender::new("192.0.2.1".parse().unwrap(), zone::Transport::Stream),
                    pipeline::Transport::Tcp,
                    tokio::time::Instant::now() + wait,
                )
                .unwrap()
        };
        let (first, first_answer) = queued("b", 2, std::time::Duration::from_secs(30));
        let (second, second_answer) = queued("c", 3, std::time::Duration::from_secs(30));
        let (abandoned, _) = queued("d", 4, std::time::Duration::ZERO);
        let (channel, receiver) = mpsc::unbounded_channel();
        for request in [first, second, abandoned] {
            channel.send(request).unwrap();
        }
        // The timer starts with the updates in the queue, and before the loop that answers them.
        let (stop, stopping) = tokio::sync::watch::channel(false);
        let tick = std::time::Duration::from_millis(10);
        let busy = {
            let queue = queue.clone();
            move || !queue.is_empty()
        };
        let timer = tokio::spawn(checkpoints_every(
            Arc::clone(&manager),
            busy,
            stopping,
            (tick, crate::record_prune::Warnings::default()),
        ));
        tokio::time::sleep(tick * 5).await;
        let answering = tokio::spawn(answer(Arc::clone(&manager), receiver));
        let within = |answer| tokio::time::timeout(std::time::Duration::from_secs(10), answer);
        let rcode = |answer: Result<Result<UpdateAnswer, _>, _>| answer.unwrap().unwrap().rcode;
        assert_eq!(rcode(within(first_answer).await), Rcode::NOERROR);
        assert_eq!(rcode(within(second_answer).await), Rcode::NOERROR);
        assert_eq!(live.revision(), before, "no checkpoint while updates wait");
        release.send(()).unwrap();
        let started = std::time::Instant::now();
        while live.revision() == before && started.elapsed() < std::time::Duration::from_secs(10) {
            tokio::time::sleep(tick).await;
        }
        assert!(queue.is_empty(), "every place is given back");
        assert_eq!(
            live.revision(),
            before.value() + 1,
            "the checkpoint once the queue is empty"
        );
        stop.send(true).unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(10), timer)
            .await
            .expect("the timer stops when it is told")
            .unwrap();
        drop(channel);
        answering.await.unwrap();
    }

    /// A start over `dir` that holds the serial witness, in the order of the binary up to its
    /// publish: the witness, the recovery, and the replay, published into the live snapshot that
    /// it gives. It runs no move of the serial witness, so a zone that must move waits for one.
    fn started_with_witness(dir: &tempfile::TempDir, now: i64) -> (Arc<ConfigManager>, Arc<Live>) {
        let decided = |name: &str| Decided {
            path: dir.path().join(name),
            source: Source::Flag,
        };
        let roots = Roots {
            config: decided("config"),
            state: decided("state"),
            runtime: decided("run"),
        };
        let live = Arc::new(Live::starting());
        let manager = ConfigManager::open(&roots)
            .unwrap()
            .with_live(Arc::clone(&live));
        manager
            .witness()
            .open_witness(UnixSeconds::new(now))
            .unwrap();
        manager.recover(UnixSeconds::new(now)).unwrap();
        let running = manager.verified_current().unwrap().unwrap();
        let snapshot = manager.snapshot_of(running).unwrap();
        manager
            .zones()
            .replay_and_publish(snapshot, |snapshot| {
                live.publish(snapshot);
                Ok::<(), config::CommandError>(())
            })
            .unwrap();
        (Arc::new(manager), live)
    }

    /// The serial that `home.arpa` serves, and whether it is stopped.
    fn home(live: &Live) -> (u32, bool) {
        let snapshot = live.load();
        let zone = snapshot
            .zones
            .iter()
            .find(|zone| zone.id().as_str() == "home-arpa")
            .unwrap();
        (zone.soa().serial.value(), zone.stopped().is_some())
    }

    /// Each tick of the checkpoints runs the moves of the serial witness that wait. `home.arpa`
    /// serves 1 and gets its row at a first start. Its row then moves to 6, as after a crash
    /// between the row of a writer and its append, so the next start publishes the zone stopped,
    /// waiting for its move. The control: nothing moves it for a while with no tick. Then the timer
    /// of the checkpoints moves it to 7, and it serves.
    #[tokio::test]
    async fn a_tick_runs_the_moves_that_wait() {
        let (dir, manager, live) = served(None);
        drop((manager, live));
        let (manager, live) = started_with_witness(&dir, 200);
        assert_eq!(home(&live), (1, false));
        drop((manager, live));
        let store = state::testing::witness(&dir.path().join("state")).unwrap();
        let mut ahead = store
            .read_all()
            .unwrap()
            .rows
            .into_iter()
            .find(|row| row.zone_id.as_deref() == Some("home-arpa"))
            .unwrap();
        ahead.serial = dns_proto::Serial::new(6);
        store.record(&[state::WitnessWrite::Import(ahead)]).unwrap();
        drop(store);
        let (manager, live) = started_with_witness(&dir, 300);
        assert_eq!(home(&live), (1, true), "the zone waits for its move");
        let tick = std::time::Duration::from_millis(10);
        tokio::time::sleep(tick * 5).await;
        assert_eq!(home(&live), (1, true), "nothing moves it with no tick");
        let (stop, stopping) = tokio::sync::watch::channel(false);
        let timer = tokio::spawn(checkpoints_every(
            Arc::clone(&manager),
            || false,
            stopping,
            (tick, crate::record_prune::Warnings::default()),
        ));
        let started = std::time::Instant::now();
        while home(&live) != (7, false) && started.elapsed() < std::time::Duration::from_secs(10) {
            tokio::time::sleep(tick).await;
        }
        assert_eq!(home(&live), (7, false), "the tick moved the zone");
        stop.send(true).unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(10), timer)
            .await
            .expect("the timer stops when it is told")
            .unwrap();
    }

    /// A panic of the rounds of a tick gives its own log line, and the next tick goes on.
    #[tokio::test]
    async fn a_panic_of_the_rounds_is_logged_and_the_next_tick_goes_on() {
        let pruned = tokio::task::spawn_blocking(|| -> config::command::Rounds {
            panic!("the rounds of a test")
        })
        .await;
        let mut warnings = crate::record_prune::Warnings::default();
        let line = pruned_tick(pruned, &mut warnings).unwrap();
        assert!(
            line.starts_with("the prunes of a tick stopped, and the next tick tries again: "),
            "{line}"
        );
        let done = config::command::Rounds {
            events: Vec::new(),
            end: config::command::RoundsEnd::Done,
        };
        assert_eq!(pruned_tick(Ok(done), &mut warnings), None);
    }

    /// A manager whose zone `home.arpa` took one update and is due for a checkpoint, with the
    /// revision before it. Its zones hook blocks the next update while `held` is set, until
    /// `release` gets a message, and says on `entered` that it blocks.
    #[cfg(debug_assertions)]
    async fn due_zone() -> (
        tempfile::TempDir,
        Arc<ConfigManager>,
        Arc<Live>,
        u64,
        Arc<std::sync::atomic::AtomicBool>,
        std::sync::mpsc::Sender<()>,
        std::sync::mpsc::Receiver<()>,
    ) {
        let held = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (release, released) = std::sync::mpsc::channel::<()>();
        let (enter, entered) = std::sync::mpsc::channel::<()>();
        let released = std::sync::Mutex::new(released);
        let holding = Arc::clone(&held);
        let hook: Box<dyn settings::live::ZonesCommitted> =
            Box::new(move |_: &Arc<zone::Zones>| {
                if holding.swap(false, std::sync::atomic::Ordering::SeqCst) {
                    let _ = enter.send(());
                    let _ = released.lock().unwrap().recv();
                }
            });
        let (dir, manager, live) = served(Some(hook));
        let add = update(&[], &[("a", &address(1))]);
        assert_eq!(answered(&manager, vec![request(add)]).await.len(), 1);
        config::set_checkpoint_limits_for_tests(&manager, 0, u64::MAX);
        config::note_due_for_tests(&manager, &zone::ZoneId::new("home-arpa").unwrap());
        let before = live.revision();
        (dir, manager, live, before.value(), held, release, entered)
    }

    /// The timer of `manager` with a short tick, and what its ticks saw of `queue`.
    #[cfg(debug_assertions)]
    fn timer_of(
        manager: &Arc<ConfigManager>,
        queue: &UpdateQueue,
    ) -> (
        tokio::task::JoinHandle<()>,
        tokio::sync::watch::Sender<bool>,
        Arc<std::sync::Mutex<Vec<bool>>>,
    ) {
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let saw = Arc::clone(&seen);
        let queue = queue.clone();
        let busy = move || {
            let busy = !queue.is_empty();
            saw.lock().unwrap().push(busy);
            busy
        };
        let (stop, stopping) = tokio::sync::watch::channel(false);
        let timer = tokio::spawn(checkpoints_every(
            Arc::clone(manager),
            busy,
            stopping,
            (
                std::time::Duration::from_millis(10),
                crate::record_prune::Warnings::default(),
            ),
        ));
        (timer, stop, seen)
    }

    /// Wait until `live` is past `before`, or ten seconds.
    #[cfg(debug_assertions)]
    async fn past(live: &Live, before: u64) {
        let started = std::time::Instant::now();
        while live.revision() == before && started.elapsed() < std::time::Duration::from_secs(10) {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    }

    /// A request of `home.arpa` in `queue`, with `wait` before its deadline.
    #[cfg(debug_assertions)]
    fn queued(
        queue: &UpdateQueue,
        wait: std::time::Duration,
    ) -> (UpdateRequest, oneshot::Receiver<UpdateAnswer>) {
        queue
            .request(
                zone::ZoneId::new("home-arpa").unwrap(),
                update(&[], &[("b", &address(2))]),
                zone::Sender::new("192.0.2.1".parse().unwrap(), zone::Transport::Stream),
                pipeline::Transport::Tcp,
                tokio::time::Instant::now() + wait,
            )
            .unwrap()
    }

    /// An update that the loop took out of the channel holds its place while it is applied: the
    /// tick in that time sees the queue busy, and no checkpoint runs. A later tick waits for the
    /// lock that the update holds, so the test sees one. The checkpoint runs once the update is
    /// answered.
    #[cfg(debug_assertions)]
    #[tokio::test]
    async fn an_update_being_applied_holds_the_timer_back() {
        let (_dir, manager, live, before, held, release, entered) = due_zone().await;
        let queue = UpdateQueue::default();
        held.store(true, std::sync::atomic::Ordering::SeqCst);
        let (request, answer_of) = queued(&queue, std::time::Duration::from_secs(30));
        let (channel, receiver) = mpsc::unbounded_channel();
        channel.send(request).unwrap();
        let answering = tokio::spawn(answer(Arc::clone(&manager), receiver));
        tokio::task::spawn_blocking(move || entered.recv().unwrap())
            .await
            .unwrap();
        let (timer, stop, seen) = timer_of(&manager, &queue);
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        let ticks = seen.lock().unwrap().clone();
        assert!(
            !ticks.is_empty() && ticks.iter().all(|busy| *busy),
            "{ticks:?}"
        );
        assert_eq!(
            live.revision(),
            before,
            "no checkpoint while the update is applied"
        );
        release.send(()).unwrap();
        assert_eq!(answer_of.await.unwrap().rcode, Rcode::NOERROR);
        past(&live, before).await;
        assert_eq!(live.revision(), before + 1);
        stop.send(true).unwrap();
        timer.await.unwrap();
        drop(channel);
        answering.await.unwrap();
    }

    /// An abandoned request holds its place while it waits in the channel: each tick before the
    /// loop starts sees the queue busy, and no checkpoint runs. The loop drops it, which gives the
    /// place back, and the checkpoint runs.
    #[cfg(debug_assertions)]
    #[tokio::test]
    async fn an_abandoned_request_holds_its_place_until_it_is_dropped() {
        let (_dir, manager, live, before, _held, _release, _entered) = due_zone().await;
        let queue = UpdateQueue::default();
        let (abandoned, _) = queued(&queue, std::time::Duration::ZERO);
        // The count of the zone that a freeze waits for, and none for another zone.
        let home = zone::ZoneId::new("home-arpa").unwrap();
        assert_eq!(queue.waiting(&home), 1);
        assert_eq!(queue.waiting(&zone::ZoneId::new("other").unwrap()), 0);
        let (channel, receiver) = mpsc::unbounded_channel();
        channel.send(abandoned).unwrap();
        let (timer, stop, seen) = timer_of(&manager, &queue);
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        let ticks = seen.lock().unwrap().clone();
        assert!(
            ticks.len() > 1 && ticks.iter().all(|busy| *busy),
            "{ticks:?}"
        );
        assert_eq!(live.revision(), before, "no checkpoint while it waits");
        let answering = tokio::spawn(answer(Arc::clone(&manager), receiver));
        past(&live, before).await;
        assert!(queue.is_empty());
        assert_eq!(queue.waiting(&home), 0);
        assert_eq!(live.revision(), before + 1);
        stop.send(true).unwrap();
        timer.await.unwrap();
        drop(channel);
        answering.await.unwrap();
    }
    /// `zone.toml` of `home.arpa` with `rules`, as a revision at `at`.
    fn rules(manager: &ConfigManager, name: &str, rules: &str, at: i64) {
        let command = config::Command {
            id: config::CommandId::new(name).unwrap(),
            origin: config::ChangeOrigin::Filesystem,
            authority: tadoru_core::rights::Authority::Server,
            revision: None,
            payload: config::Payload::ReplaceFile {
                path: std::path::PathBuf::from("zones/home-arpa/zone.toml"),
                content: format!(
                    "name = \"home.arpa\"\nkind = \"primary\"\nquery_from = [\"0.0.0.0/0\", \
                     \"::/0\"]\n{rules}"
                ),
            },
        };
        manager.submit(command, UnixSeconds::new(at)).unwrap();
    }

    /// A rule of the key `up.home.arpa` alone for the A records below the apex, with the default
    /// of `udp`.
    const OF_KEY: &str = "[[update.allow]]\nkey = [\"up.home.arpa\"]\nnames = [\"*.home.arpa\"]\n\
                          types = [\"A\"]\n";

    /// A request of `home.arpa` that adds `b`, from `sender` over `transport`.
    fn sent(
        sender: zone::Sender,
        transport: pipeline::Transport,
    ) -> (UpdateRequest, oneshot::Receiver<UpdateAnswer>) {
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(30);
        UpdateRequest::new(
            zone::ZoneId::new("home-arpa").unwrap(),
            update(&[], &[("b", &address(2))]),
            sender,
            transport,
            deadline,
        )
    }

    /// The sender at `address`, `way`, signed by `up.home.arpa`.
    fn of_the_key(address: [u8; 4], way: zone::Transport) -> zone::Sender {
        zone::Sender::new(address.into(), way)
            .with_key(dns_proto::Name::from_text("up.home.arpa.").unwrap())
    }

    /// A request signed by the key goes through `apply` to the real applier and applies under the
    /// rule of the key alone, over a stream and as a relayed datagram. Break: `apply` builds the
    /// sender again with no key.
    #[tokio::test]
    async fn a_request_of_a_key_applies_through_the_applier() {
        let (_dir, manager, live) = served(None);
        rules(&manager, "of-key", OF_KEY, 160);
        let stream = sent(
            of_the_key([192, 0, 2, 1], zone::Transport::Stream),
            pipeline::Transport::Tcp,
        );
        let relayed = sent(
            of_the_key([192, 0, 2, 9], zone::Transport::Relayed),
            pipeline::Transport::Udp,
        );
        for (answer, case) in answered(&manager, vec![stream])
            .await
            .into_iter()
            .zip(["stream"])
        {
            assert_eq!(
                answer,
                Some(replied(Rcode::NOERROR, UpdateResult::Applied)),
                "{case}"
            );
        }
        assert!(holds(&live, "b"));
        let answers = answered(&manager, vec![relayed]).await;
        assert_eq!(
            answers,
            [Some(replied(Rcode::NOERROR, UpdateResult::Unchanged))]
        );
    }

    /// A relayed request of the key waits while a revision puts in the place of the rule of the key
    /// a rule by address that holds the client that the header claims and takes UDP. Through
    /// `apply` and the real applier, it is REFUSED, the zone holds no new record, and the journal no
    /// new transaction. Break: `apply` builds the sender again as one over UDP, so the way is lost
    /// at this boundary and the rule by address takes it.
    #[tokio::test]
    async fn a_relayed_request_meets_no_rule_by_address_through_the_applier() {
        let (dir, manager, live) = served(None);
        rules(&manager, "of-key", OF_KEY, 160);
        let journal = dir.path().join("state/zones/home-arpa/updates.jnl");
        let count = || match journal.exists() {
            true => transactions(&dir),
            false => 0,
        };
        let before = count();
        let request = sent(
            of_the_key([192, 0, 2, 9], zone::Transport::Relayed),
            pipeline::Transport::Udp,
        );
        rules(
            &manager,
            "by-address",
            "[[update.allow]]\nfrom = [\"192.0.2.9\"]\nnames = [\"*.home.arpa\"]\ntypes = [\"A\"]\n\
             udp = true\n",
            170,
        );
        let answers = answered(&manager, vec![request]).await;
        let rcode = answers[0].as_ref().map(|answer| answer.rcode);
        assert_eq!(rcode, Some(Rcode::REFUSED));
        assert!(!holds(&live, "b"));
        assert_eq!(count(), before);
    }
}
