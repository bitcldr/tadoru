//! The task that looks at the servers of each signed zone and runs its waits.
//!
//! A look asks the parent of the zone and then each of its servers. It runs soon after the start,
//! each hour while a wait runs, and else once a day. At most four looks run at once, one for each
//! apex. No look holds a lock of the store while it asks the network. The reads and the writes run
//! on the blocking pool, and a node with no signed zone asks nothing and writes nothing.
//!
//! The task publishes what its last look at each zone found, in memory alone.

mod look;
mod report;
mod rows;

use std::collections::{HashMap, HashSet, VecDeque};
use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwap;
use config::{
    ConfigManager, LookKeyFault, LookNotWritten, LookRead, LookUnread, LookWrite, SignedZone,
};
use dns_proto::Name;
use pipeline::{DnsService, NoLook, ParentAsked};
use resolver::look::{
    Delivery, LookBudget, NamedServer, ParentReply, ServerQuestion, ServerReply, ServersToAsk,
    ZoneAddresses,
};
use signer::KeyFileId;
use tadoru_core::SigningLooks;
use tokio::sync::{mpsc, watch};
use tokio::task::{Id, JoinSet};
use tokio::time::Instant;
use zone::ZoneId;
use zone_store::zone_clock::SharedClock;

use report::Watch;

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
/// The most looks that run at once.
const MOST_AT_ONCE: usize = 4;

/// What a look asks of the network.
trait Network: Send + Sync + 'static {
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
    fn zones(&self) -> Result<LookRead, LookUnread>;
    fn write(&self, seen: &SignedZone, write: LookWrite<'_>)
    -> Result<Option<u64>, LookNotWritten>;
}

impl Store for ConfigManager {
    fn zones(&self) -> Result<LookRead, LookUnread> {
        self.zones().signing().zones_to_look_at()
    }

    fn write(
        &self,
        seen: &SignedZone,
        write: LookWrite<'_>,
    ) -> Result<Option<u64>, LookNotWritten> {
        self.zones().signing().write_look(seen, write)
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
        run(network, store, clock, stopped, &mut watch).await;
        watch.stop();
    });
    SigningLooking { stop, task }
}

impl SigningLooking {
    /// Start no other look and drop those that run. A write that one of them began still ends. The
    /// caller stops the zone clock later.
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

/// What the task keeps from one read to the next.
#[derive(Default)]
struct Kept {
    /// When the next look at each zone comes. A zone whose key file is another one is due at once.
    due: HashMap<ZoneId, (KeyFileId, Instant)>,
    /// Each zone of which a write of the last look did not end.
    owes_cut: HashSet<ZoneId>,
    /// The fault of each zone that the last read said.
    faults: HashMap<ZoneId, LookKeyFault>,
    /// Whether the last read failed.
    unread: bool,
}

impl Kept {
    /// Take what a read gave, and give the zones that are due now.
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
        watch.keep(&signed);
        let now = Instant::now();
        let is_due = |zone: &SignedZone| {
            let next = self.due.get(&zone.zone);
            !busy.contains(&zone.zone)
                && next.is_none_or(|&(file, next)| file != zone.file.identity() || next <= now)
        };
        found.zones.into_iter().filter(is_due).collect()
    }
}

async fn run<N: Network, S: Store>(
    network: Arc<N>,
    store: Arc<S>,
    clock: Arc<SharedClock>,
    mut stop: watch::Receiver<bool>,
    watch: &mut Watch,
) {
    let mut kept = Kept::default();
    let mut waiting: VecDeque<SignedZone> = VecDeque::new();
    let mut looks = JoinSet::new();
    let mut looked: HashMap<Id, (ZoneId, KeyFileId)> = HashMap::new();
    let mut tick = Instant::now() + SOON;
    loop {
        while looks.len() < MOST_AT_ONCE
            && let Some(zone) = waiting.pop_front()
        {
            let of = (zone.zone.clone(), zone.file.identity());
            let (network, store, clock) =
                (Arc::clone(&network), Arc::clone(&store), Arc::clone(&clock));
            // A zone with no next look is new to this run, or it was out of the read, such as
            // while it was held, stopped or off. Its rows can hold a last look from before, and
            // that time does not count.
            let owes_cut = kept.owes_cut.contains(&zone.zone) || !kept.due.contains_key(&zone.zone);
            let handle = looks.spawn(look::look(network, store, clock, zone, owes_cut));
            looked.insert(handle.id(), of);
        }
        tokio::select! {
            biased;
            changed = stop.changed() => {
                if changed.is_err() || *stop.borrow() {
                    return;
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
                let Some((zone, file)) = looked.remove(&id) else {
                    continue;
                };
                let waits = found.as_ref().is_none_or(|found| found.waits_run);
                let next = Instant::now() + if waits { HOUR } else { DAY };
                kept.due.insert(zone.clone(), (file, next));
                // A look that panicked can have left a write out.
                match found.as_ref().is_some_and(|found| !found.owes_cut) {
                    true => kept.owes_cut.remove(&zone),
                    false => kept.owes_cut.insert(zone.clone()),
                };
                if let Some(found) = found {
                    watch.publish(zone, found.report);
                }
            }
            () = tokio::time::sleep_until(tick) => {
                tick = Instant::now() + TICK;
                let own = Arc::clone(&store);
                match tokio::task::spawn_blocking(move || own.zones()).await {
                    Ok(found) => {
                        let busy = looked.values().map(|(zone, _)| zone.clone()).collect();
                        waiting = kept.read(found, &busy, watch);
                    }
                    Err(error) => tracing::error!(
                        target: TARGET,
                        error = &crate::ended(&error) as &(dyn std::error::Error + 'static),
                        "the read of the signed zones panicked"
                    ),
                }
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
