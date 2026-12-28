//! The task that looks at the servers of each signed zone and runs its waits.
//!
//! A look asks the parent of the zone and then each of its servers. It runs soon after the start,
//! each hour while a wait runs, and else once a day. At most four looks run at once, one for each
//! apex. No look holds a lock of the store while it asks the network. The reads and the writes run
//! on the blocking pool, and a node with no signed zone asks nothing and writes nothing.
//!
//! A look also runs the wait of a rollover of the ZSK. The task starts such a rollover when the ZSK is due,
//! and takes each step of it once a look shows that its wait is over. No other key changes by itself.
//!
//! The task publishes what its last look at each zone found, in memory alone.

mod debt;
mod held;
mod look;
mod report;
mod rollover;
mod rows;
mod stated;
mod steps;

use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwap;
use config::{
    ConfigManager, LookKeyFault, LookNotWritten, LookRead, LookUnread, LookWrite, NotRolled,
    OldMark, OverrideError, SignedZone, StepAsk,
};
use dns_proto::Name;
use pipeline::{DnsService, NoLook, ParentAsked};
use resolver::Family;
use resolver::look::{
    Delivery, LookBudget, NamedServer, ParentReply, ServerQuestion, ServerReply, ServersToAsk,
    ZoneAddresses,
};
use signer::{KeyFileId, ParentEvidence, pace};
use state::SigningWait;
use tadoru_core::SigningLooks;
use tokio::sync::{mpsc, watch};
use tokio::task::{Id, JoinSet};
use tokio::time::Instant;
use zone::ZoneId;
use zone_store::zone_clock::{SharedClock, WaitLook};

use debt::Debts;
use report::{Watch, say_step};
use rollover::{ByWait, Next};
use stated::OfStep;
use steps::{Steps, Work};

/// The target of the log events of this module: its path in the crate `tadoru`.
const TARGET: &str = "tadoru::signing_looks";

/// How long after the start the first look begins.
const SOON: Duration = Duration::from_secs(30);
/// How often the task reads which zones are signed. The read walks each signed zone once.
const TICK: Duration = Duration::from_secs(10 * 60);
/// How long after a look the next one comes where a wait runs.
const HOUR: Duration = Duration::from_secs(60 * 60);
/// How long after a look the next one comes where no wait runs.
const DAY: Duration = Duration::from_secs(24 * 60 * 60);
/// How long the stop waits for a write of a look that began.
const STOP_BOUND: Duration = Duration::from_secs(5);
/// The most looks that run at once.
const MOST_AT_ONCE: usize = 4;

/// What a look asks of the network.
trait Network: Send + Sync + 'static {
    /// The network as it is configured now, which one look uses from its start to its end.
    fn pin(self: &Arc<Self>) -> Arc<Self>;

    /// The families that a look sends to, as the walk in force has them.
    fn family(&self) -> Family;

    fn parent(
        &self,
        apex: Name<'static>,
        budget: LookBudget,
        deadline: std::time::Instant,
        replies: mpsc::Sender<ParentReply>,
    ) -> impl Future<Output = Result<ParentAsked, NoLook>> + Send;

    fn addresses(
        &self,
        names: Vec<NamedServer>,
        budget: LookBudget,
        deadline: std::time::Instant,
    ) -> impl Future<Output = Result<ZoneAddresses, NoLook>> + Send;

    /// Ask each of `servers` the questions of `question`. The replies come on the channel while
    /// the future runs.
    fn servers(
        &self,
        servers: Vec<SocketAddr>,
        question: ServerQuestion,
        budget: LookBudget,
        deadline: std::time::Instant,
    ) -> (
        mpsc::Receiver<ServerReply>,
        impl Future<Output = Result<Delivery, NoLook>> + Send,
    );
}

impl Network for DnsService {
    fn pin(self: &Arc<Self>) -> Arc<Self> {
        Arc::new(self.pinned_for_look())
    }

    fn family(&self) -> Family {
        self.look_family()
    }

    async fn parent(
        &self,
        apex: Name<'static>,
        budget: LookBudget,
        deadline: std::time::Instant,
        replies: mpsc::Sender<ParentReply>,
    ) -> Result<ParentAsked, NoLook> {
        self.look_at_parent(&apex, &budget, deadline, replies).await
    }

    async fn addresses(
        &self,
        names: Vec<NamedServer>,
        budget: LookBudget,
        deadline: std::time::Instant,
    ) -> Result<ZoneAddresses, NoLook> {
        self.addresses_of_servers(&names, &budget, deadline).await
    }

    fn servers(
        &self,
        servers: Vec<SocketAddr>,
        question: ServerQuestion,
        budget: LookBudget,
        deadline: std::time::Instant,
    ) -> (
        mpsc::Receiver<ServerReply>,
        impl Future<Output = Result<Delivery, NoLook>> + Send,
    ) {
        let (asked, replies) = ServersToAsk::new(servers);
        let service = self.clone();
        let asking = async move {
            service
                .look_at_servers(asked, &question, &budget, deadline)
                .await
        };
        (replies, asking)
    }
}

/// What the task reads and writes of the signed zones. Each call can wait, so it runs on the
/// blocking pool.
trait Store: Send + Sync + 'static {
    /// The mark that a look saw the old keys of a zone, which no step of a rollover passes.
    type Mark: Send + 'static;

    fn saw_old(&self, wait: &SigningWait) -> Self::Mark;
    fn old_written(&self, mark: &Self::Mark);
    fn old_marks(&self, apex: &[u8], waits: &[SigningWait]) -> Vec<Self::Mark>;
    fn is_about(mark: &Self::Mark, wait: &SigningWait) -> bool;
    fn old_coming(&self, wait: &SigningWait);
    /// A write that takes the last look of `wait` away begins.
    fn write_failed(&self, wait: &SigningWait);
    /// A write of the row of `wait` ended.
    fn write_ended(&self, wait: &SigningWait);
    /// End the hold of the name at `apex` where `seen`, what the look at its parent that began at
    /// `at` showed, admits that. `Ok(false)` where it admits no end.
    fn end_hold(
        &self,
        apex: &Name<'_>,
        seen: &ParentEvidence,
        at: WaitLook,
    ) -> Result<bool, OverrideError>;
    /// The zones that ask for a look now, each with the number of its ask.
    fn asked_looks(&self) -> Vec<(ZoneId, u64)>;
    /// A look that began while the ask of `zone` had `number` ended.
    fn look_ended(&self, zone: &ZoneId, number: u64);
    /// Drop each ask of a zone that is not in `signed`.
    fn keep_asked_looks(&self, signed: &HashSet<&ZoneId>);
    /// Read the signed zones, and call `told` with what was read before a write of a look can come.
    fn zones(&self, told: &dyn Fn(Option<&LookRead>)) -> Result<LookRead, LookUnread>;
    /// Write what a look saw, through the gate that asks `owes`.
    fn write(
        &self,
        seen: &SignedZone,
        write: LookWrite<'_>,
        owes: &dyn Fn() -> bool,
    ) -> Result<Option<u64>, LookNotWritten>;
    /// Start a rollover of the ZSK of `zone`, where it is due. It can sign the whole zone.
    fn start_zsk(&self, zone: &ZoneId) -> Result<KeyFileId, NotRolled>;
    /// Take the step of `ask`. It can sign the whole zone.
    fn take_step(&self, ask: &StepAsk<'_>) -> Result<KeyFileId, NotRolled>;
}

impl Store for ConfigManager {
    type Mark = OldMark;

    fn saw_old(&self, wait: &SigningWait) -> OldMark {
        self.zones().signing().saw_old(wait)
    }

    fn old_written(&self, mark: &OldMark) {
        self.zones().signing().old_written(mark);
    }

    fn old_marks(&self, apex: &[u8], waits: &[SigningWait]) -> Vec<OldMark> {
        self.zones().signing().old_marks(apex, waits)
    }

    fn is_about(mark: &OldMark, wait: &SigningWait) -> bool {
        mark.is_about(wait)
    }

    fn old_coming(&self, wait: &SigningWait) {
        self.zones().signing().old_coming(wait);
    }

    fn write_failed(&self, wait: &SigningWait) {
        self.zones().signing().write_failed(wait);
    }

    fn write_ended(&self, wait: &SigningWait) {
        self.zones().signing().write_ended(wait);
    }

    fn end_hold(
        &self,
        apex: &Name<'_>,
        seen: &ParentEvidence,
        at: WaitLook,
    ) -> Result<bool, OverrideError> {
        self.zones().signing().release_by_evidence(apex, seen, at)
    }

    fn asked_looks(&self) -> Vec<(ZoneId, u64)> {
        self.zones().signing().asked_looks()
    }

    fn look_ended(&self, zone: &ZoneId, number: u64) {
        self.zones().signing().look_ended(zone, number);
    }

    fn keep_asked_looks(&self, signed: &HashSet<&ZoneId>) {
        self.zones().signing().keep_asked_looks(signed);
    }

    fn zones(&self, told: &dyn Fn(Option<&LookRead>)) -> Result<LookRead, LookUnread> {
        self.zones().signing().zones_told_to(told)
    }

    fn write(
        &self,
        seen: &SignedZone,
        write: LookWrite<'_>,
        owes: &dyn Fn() -> bool,
    ) -> Result<Option<u64>, LookNotWritten> {
        self.zones().signing().write_look_unless(seen, write, owes)
    }

    fn start_zsk(&self, zone: &ZoneId) -> Result<KeyFileId, NotRolled> {
        self.zones().signing().start_zsk_rollover(zone)
    }

    fn take_step(&self, ask: &StepAsk<'_>) -> Result<KeyFileId, NotRolled> {
        self.zones().signing().take_rollover_step(ask)
    }
}

/// The task and its stop.
pub struct SigningLooking {
    stop: watch::Sender<bool>,
    task: tokio::task::JoinHandle<()>,
}

/// Start the task on the runtime of the caller. It publishes what it knows in `report`.
pub fn start(
    manager: Arc<ConfigManager>,
    clock: Arc<SharedClock>,
    service: DnsService,
    report: Arc<ArcSwap<SigningLooks>>,
) -> SigningLooking {
    started(Arc::new(service), manager, clock, report)
}

fn started<N: Network, S: Store>(
    network: Arc<N>,
    store: Arc<S>,
    clock: Arc<SharedClock>,
    report: Arc<ArcSwap<SigningLooks>>,
) -> SigningLooking {
    let (stop, stopped) = watch::channel(false);
    // Made before the spawn, so an abort before the first poll of the task still publishes its end.
    let mut watch = Watch::new(report);
    let task = tokio::spawn(async move {
        let writing = run(network, store, clock, stopped, &mut watch).await;
        watch.stop(writing);
    });
    SigningLooking { stop, task }
}

impl SigningLooking {
    /// Start no other look, drop the network part of those that run, and wait for each write that
    /// began, up to 5 seconds. The report says where one had not ended then. The caller stops the
    /// zone clock later.
    pub async fn stop(self) {
        let _ = self.stop.send(true);
        if let Err(error) = self.task.await {
            tracing::error!(
                target: TARGET,
                error = &crate::ended(&error) as &(dyn std::error::Error + 'static),
                "the task that looks at the servers of the signed zones ended"
            );
        }
    }
}

/// A held name with its zone, as the read gives it.
type Held = (ZoneId, Name<'static>);

/// What the task keeps from one read to the next.
#[derive(Default)]
struct Memory {
    /// When the next look at each zone comes. A zone whose key file is another one is due at once.
    due: HashMap<ZoneId, (KeyFileId, Instant)>,
    /// Each address that the last look of a zone asked and that confirmed.
    confirmed: HashMap<ZoneId, BTreeSet<SocketAddr>>,
    /// The same for each wait of a rollover.
    confirmed_waits: HashMap<ZoneId, ByWait>,
    /// What the looks at each zone showed of the step of its rollover.
    of_steps: HashMap<ZoneId, OfStep>,
    debts: Debts,
    /// When the next look at the parent of each held name comes.
    held: HashMap<ZoneId, Instant>,
    /// The fault of each zone that the last read said.
    faults: HashMap<ZoneId, LookKeyFault>,
    /// Whether the last read failed.
    unread: bool,
}

impl Memory {
    /// Take the held names that a read gave, and give those that are due now, those that waited
    /// longest first.
    fn held(&mut self, found: &[Held], busy: &HashSet<ZoneId>) -> VecDeque<Held> {
        self.held
            .retain(|zone, _| found.iter().any(|(one, _)| one == zone));
        let now = Instant::now();
        let is_due = |(zone, _): &&Held| {
            let next = self.held.get(zone);
            !busy.contains(zone) && next.is_none_or(|&next| next <= now)
        };
        let mut due: Vec<Held> = found.iter().filter(is_due).cloned().collect();
        // A name with no look yet is first: `None` is before each time.
        due.sort_by_key(|(zone, _)| self.held.get(zone).copied());
        due.into()
    }

    /// Take what a read gave, and give the zones that are due now, those that waited longest first.
    fn read(
        &mut self,
        found: Result<LookRead, LookUnread>,
        busy: &HashSet<ZoneId>,
        watch: &mut Watch,
    ) -> VecDeque<SignedZone> {
        let found = match found {
            Ok(found) => found,
            Err(error) => {
                if !std::mem::replace(&mut self.unread, true) {
                    tracing::warn!(
                        target: TARGET,
                        error = &error as &(dyn std::error::Error + 'static),
                        "the signed zones cannot be read, so no look at their servers begins"
                    );
                }
                return VecDeque::new();
            }
        };
        self.unread = false;
        for (zone, fault) in &found.faults {
            if self.faults.get(zone) != Some(fault) {
                tracing::warn!(
                    target: TARGET,
                    zone = zone.as_str(),
                    fault = fault as &(dyn std::error::Error + 'static),
                    "no look at the servers of a signed zone begins"
                );
            }
        }
        self.faults = found.faults.into_iter().collect();
        let signed: HashSet<&ZoneId> = found.zones.iter().map(|zone| &zone.zone).collect();
        self.due.retain(|zone, _| signed.contains(zone));
        self.confirmed.retain(|zone, _| signed.contains(zone));
        self.confirmed_waits.retain(|zone, _| signed.contains(zone));
        self.of_steps.retain(|zone, _| signed.contains(zone));
        watch.keep(&signed);
        let now = Instant::now();
        let is_due = |zone: &SignedZone| {
            let next = self.due.get(&zone.zone);
            !busy.contains(&zone.zone)
                && next.is_none_or(|&(file, next)| file != zone.file.identity() || next <= now)
        };
        let mut due: Vec<SignedZone> = found.zones.into_iter().filter(is_due).collect();
        // A zone with no look yet is first: `None` is before each time.
        due.sort_by_key(|zone| self.due.get(&zone.zone).map(|&(_, next)| next));
        due.into()
    }
}

/// Run the looks until the stop. Gives whether a write of a look had not ended at its bound.
async fn run<N: Network, S: Store>(
    network: Arc<N>,
    store: Arc<S>,
    clock: Arc<SharedClock>,
    mut stop: watch::Receiver<bool>,
    watch: &mut Watch,
) -> bool {
    let mut memory = Memory::default();
    let mut waiting: VecDeque<SignedZone> = VecDeque::new();
    let mut looks = JoinSet::new();
    let mut held_waiting: VecDeque<Held> = VecDeque::new();
    let mut held_looks = JoinSet::new();
    let mut held_looked: HashMap<Id, ZoneId> = HashMap::new();
    let mut steps = Steps::default();
    let mut looked: HashMap<Id, (ZoneId, KeyFileId)> = HashMap::new();
    // The apex of each look that runs, of a signed zone or of a held name: one look of a name at a
    // time, also where its hold ends during its look.
    let mut running: HashMap<Id, Name<'static>> = HashMap::new();
    // The number of the ask that each running look answers.
    let mut answers: HashMap<ZoneId, u64> = HashMap::new();
    let mut tick = Instant::now() + pace::of(SOON);
    let mut reading: Option<Reading> = None;
    // Each look holds a sender while a write of it can run.
    let (writes, mut written) = mpsc::channel::<()>(1);
    loop {
        steps.begin(&store, &writes);
        // A held name answers nothing, so its look comes first. One place stays for a signed zone
        // that waits, so held names do not stop the waits of the others.
        let most_held = MOST_AT_ONCE - usize::from(!waiting.is_empty());
        while held_looks.len() < most_held
            && looks.len() + held_looks.len() < MOST_AT_ONCE
            && let Some(one) = held_waiting.pop_front()
        {
            let (zone, apex) = (one.0.clone(), one.1.clone());
            if running.values().any(|one| *one == apex) {
                continue;
            }
            let look = held::look(
                Arc::clone(&network),
                Arc::clone(&store),
                Arc::clone(&clock),
                one,
                writes.clone(),
            );
            let id = held_looks.spawn(look).id();
            held_looked.insert(id, zone);
            running.insert(id, apex);
        }
        // A zone whose name has a look running stays queued, and starts once that look ends.
        while looks.len() + held_looks.len() < MOST_AT_ONCE
            && let Some(at) = waiting
                .iter()
                .position(|zone| !running.values().any(|one| *one == zone.apex))
            && let Some(zone) = waiting.remove(at)
        {
            let apex = zone.apex.clone();
            let of = (zone.zone.clone(), zone.file.identity());
            let asked = store.asked_looks();
            if let Some((_, number)) = asked.into_iter().find(|(one, _)| *one == zone.zone) {
                answers.insert(zone.zone.clone(), number);
            }
            steps.drop_waiting(&zone.zone);
            let (network, store, clock) =
                (Arc::clone(&network), Arc::clone(&store), Arc::clone(&clock));
            // A zone with no next look is new to this run, or it was out of the read. Its rows can
            // hold a last look from before, and that time does not count.
            if !memory.due.contains_key(&zone.zone) {
                memory.debts.cut(&zone.zone);
            }
            let kept = look::Kept {
                debts: memory.debts.clone(),
                began: memory.debts.last(),
                writes: writes.clone(),
                confirmed: memory.confirmed.remove(&zone.zone).unwrap_or_default(),
                confirmed_waits: memory
                    .confirmed_waits
                    .remove(&zone.zone)
                    .unwrap_or_default(),
                of_step: memory.of_steps.remove(&zone.zone).unwrap_or_default(),
            };
            let handle = looks.spawn(look::look(network, store, clock, zone, kept));
            looked.insert(handle.id(), of);
            running.insert(handle.id(), apex);
        }
        tokio::select! {
            biased;
            changed = stop.changed() => {
                if changed.is_err() || *stop.borrow() {
                    break;
                }
            }
            Some(ended) = looks.join_next_with_id() => {
                let (id, found) = match ended {
                    Ok((id, found)) => (id, Some(found)),
                    Err(error) => {
                        tracing::error!(
                            target: TARGET,
                            error = &crate::ended(&error) as &(dyn std::error::Error + 'static),
                            "a look at the servers of a signed zone panicked, and the next one \
                             comes in an hour"
                        );
                        (error.id(), None)
                    }
                };
                running.remove(&id);
                let Some((zone, file)) = looked.remove(&id) else {
                    continue;
                };
                if let Some(number) = answers.remove(&zone) {
                    store.look_ended(&zone, number);
                }
                let waits = found.as_ref().is_none_or(|found| found.waits_run);
                let next = Instant::now() + pace::of(if waits { HOUR } else { DAY });
                memory.due.insert(zone.clone(), (file, next));
                match found {
                    Some(found) => {
                        memory.confirmed.insert(zone.clone(), found.confirmed);
                        memory.confirmed_waits.insert(zone.clone(), found.confirmed_waits);
                        memory.of_steps.insert(zone.clone(), found.of_step);
                        // With no step to try, what the last one said is no cause any more.
                        let work = match found.next {
                            Next::Nothing => None,
                            Next::Start => Some(Work::Start(zone.clone(), file)),
                            Next::Step(ready) => Some(Work::Step(ready)),
                        };
                        let of_step =
                            (work.as_ref()).and_then(|work| steps.why(&zone, &work.tried()));
                        if let Some(work) = work {
                            steps.add(work);
                        }
                        let mut report = found.report;
                        say_step(&mut report, of_step);
                        watch.publish(zone, report);
                    }
                    // Nobody knows what it saw.
                    None => {
                        let _ = memory.debts.again(&zone);
                        memory.debts.cut(&zone);
                    }
                }
            }
            Some(ended) = held_looks.join_next_with_id() => {
                let (id, wait) = match ended {
                    Ok(ended) => ended,
                    Err(error) => {
                        tracing::error!(
                            target: TARGET,
                            error = &crate::ended(&error) as &(dyn std::error::Error + 'static),
                            "a look at the parent of a held name panicked, and the next one comes \
                             in an hour"
                        );
                        (error.id(), HOUR)
                    }
                };
                running.remove(&id);
                if let Some(zone) = held_looked.remove(&id) {
                    memory.held.insert(zone, Instant::now() + pace::of(wait));
                }
            }
            (zone, of, stepped) = steps.ended() => watch.stepped(&zone, &of, stepped),
            Some((ended, known)) = read_ended(&mut reading) => match ended {
                Ok(found) => {
                    let busy = looked.values().map(|(zone, _)| zone.clone()).collect();
                    if let Ok(found) = &found {
                        let signed = found.zones.iter().map(|zone| &zone.zone).collect();
                        store.keep_asked_looks(&signed);
                        let busy = held_looked.values().cloned().collect();
                        held_waiting = memory.held(&found.held, &busy);
                    }
                    waiting = memory.read(found, &busy, watch);
                    steps.keep(|zone| memory.due.contains_key(zone));
                }
                Err(error) => {
                    for zone in &known {
                        memory.debts.unread(zone);
                    }
                    tracing::error!(
                        target: TARGET,
                        error = &crate::ended(&error) as &(dyn std::error::Error + 'static),
                        "the read of the signed zones panicked"
                    );
                }
            },
            () = tokio::time::sleep_until(tick), if reading.is_none() => {
                tick = Instant::now() + pace::of(TICK);
                // The read that starts here gives each zone that asked as one that is due.
                let now = Instant::now();
                for (zone, _) in store.asked_looks() {
                    if let Some((_, next)) = memory.due.get_mut(&zone) {
                        *next = now;
                    }
                }
                // Each zone that a look runs or ran at, which the read can give or not.
                let busy = looked.values().map(|(zone, _)| zone);
                let queued = waiting.iter().map(|zone| &zone.zone);
                let known: HashSet<ZoneId> =
                    memory.due.keys().chain(busy).chain(queued).cloned().collect();
                reading = Some(start_read(Arc::clone(&store), memory.debts.clone(), known));
            }
        }
    }
    // The network part of each look is dropped at once. A write that began goes on, on its thread.
    // A read writes nothing, so the stop does not wait for it.
    let ended = async {
        looks.shutdown().await;
        held_looks.shutdown().await;
        drop(writes);
        written.recv().await
    };
    tokio::time::timeout(STOP_BOUND, ended).await.is_err()
}

/// A read of the zones that runs, with the zones that the task knew when it began.
type Reading = (
    tokio::task::JoinHandle<Result<LookRead, LookUnread>>,
    HashSet<ZoneId>,
);

/// Read the zones on the blocking pool. Before a write of a look can follow the read, each zone of
/// `known` that it did not give owes a cut.
fn start_read<S: Store>(store: Arc<S>, debts: Debts, known: HashSet<ZoneId>) -> Reading {
    let of_read = known.clone();
    let read = tokio::task::spawn_blocking(move || {
        store.zones(&|read| {
            for zone in &of_read {
                let is_given =
                    read.is_some_and(|read| read.zones.iter().any(|one| one.zone == *zone));
                if !is_given {
                    debts.unread(zone);
                }
            }
        })
    });
    (read, known)
}

/// What the read that runs gave, `None` where none runs.
async fn read_ended(
    reading: &mut Option<Reading>,
) -> Option<(
    Result<Result<LookRead, LookUnread>, tokio::task::JoinError>,
    HashSet<ZoneId>,
)> {
    let (read, _) = reading.as_mut()?;
    let ended = read.await;
    let (_, known) = reading.take()?;
    Some((ended, known))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
