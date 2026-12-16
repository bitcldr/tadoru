//! The task of NOTIFY: it reads the zones that send, runs the plan of [`Rounds`], sends each round
//! through [`UpstreamClient::exchange_notify`], and logs and counts how each one ends.
//!
//! It wakes on [`config::Live::zones_changed`], at the wake of the plan, and at the end of each
//! round. Each wake reads the zones that run, so a change that the signal skips is not lost. The
//! client is the one of the revision in force, so a NOTIFY goes out by the source rule and under
//! the socket budget of every other query of this server. The level of a log line follows the
//! state of its target, so a secondary that is down for a day writes one warning.

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use dns_proto::Serial;
use dns_proto::{Rcode, Record, RecordType};
use metrics::{counter, gauge};
use pipeline::telemetry::{
    NOTIFY_MESSAGES as MESSAGES, NOTIFY_ROUNDS as ROUNDS, NOTIFY_WAITING as WAITING,
};
use resolver::{NotifyExchange, NotifyOutcome, UpstreamClient};
use tadoru_core::tsig::ReplyFault;
use tadoru_core::{TsigKey, TsigKeys};
use tokio::sync::oneshot;
use tokio::task::{AbortHandle, JoinError, JoinHandle, JoinSet};
use tokio::time::Instant;
use zone::{Found, Origin};

use super::{Aim, End, Left, NOTIFY_JITTER, NOTIFY_WAITS, RoundId, Rounds, Sender};

/// The target of the log events of this module: its path in the crate `tadoru`.
const TARGET: &str = "tadoru::notify::task";

/// The zones of `snapshot` that send: an operator's zone that is on, not stopped, holds no ANAME,
/// and has a target. A stub zone is not in the zones of a snapshot, and a zone that this build
/// serves itself is not an operator's.
///
/// A catalog zone is an operator's zone too, so it sends at each change of its serial, which its
/// build moves where its members, their groups, a `coo` or an epoch change. It sends to its own
/// list, or to the list of `[zones]` where it names none, as a primary does. A member keeps its
/// own list, and the catalog adds nothing to it.
///
/// A secondary zone is an operator's zone too, so it sends at each load of a copy that moves its
/// serial: the load publishes the copy after its file and its witness row, so no NOTIFY names a
/// copy that a crash can take back. Its first copy sends a start round, as a zone that a revision
/// adds does. A check at the same serial publishes nothing, and sends nothing. A secondary with no
/// copy and an `expired` one are stopped, so they send nothing. One that serves again sends a
/// start round, which the number of [`config::Snapshot::serving`] gives also where the task did
/// not read the set in which it was stopped. It takes the list of `[zones]` where it names none,
/// as a primary does.
fn senders(snapshot: &config::Snapshot) -> Vec<Sender> {
    let defaults = snapshot.server.zone_defaults();
    snapshot
        .zones
        .iter()
        .filter(|zone| {
            zone.origin() == Origin::Operator
                && zone.enabled()
                && zone.stopped().is_none()
                && zone.anames().is_empty()
        })
        .filter_map(|zone| {
            // A secondary with no copy holds no SOA of its own, so it has no serial to send.
            let soa = zone.held_soa()?;
            let targets = config::notify::targets_of(zone, defaults).targets();
            (!targets.is_empty()).then(|| Sender {
                zone: zone.id().clone(),
                apex: zone.apex().clone(),
                serial: soa.serial,
                // A snapshot that no `Live` published has no number, and every zone of it serves
                // since the same moment.
                serving: snapshot.serving.since(zone.id()).unwrap_or(0),
                refresh: Duration::from_secs(u64::from(soa.refresh)),
                targets: targets.to_vec(),
            })
        })
        .collect()
}

/// The SOA that the NOTIFY of `aim` carries: the one of its zone in `snapshot`, where the
/// `query_from` of the zone takes the target in. `Notify::new` leaves it out where it does not fit
/// in 512 octets.
fn soa_for(snapshot: &config::Snapshot, aim: &Aim) -> Option<Record<'static>> {
    let zone = snapshot.zones.iter().find(|zone| *zone.id() == aim.zone)?;
    let query_from = zone
        .overrides()
        .query_from()
        .unwrap_or(snapshot.server.zone_defaults().query_from());
    if !query_from.iter().any(|net| net.contains(aim.target.ip())) {
        return None;
    }
    match zone.look_up(zone.apex(), RecordType::SOA) {
        Found::Data(records) => records.first().cloned(),
        _ => None,
    }
}

/// The name of the TSIG key that signs the NOTIFY of `aim`: the `notify_key` of its zone in
/// `snapshot`, or that of `[zones]`.
fn key_for(snapshot: &config::Snapshot, aim: &Aim) -> Option<dns_proto::Name<'static>> {
    let zone = snapshot.zones.iter().find(|zone| *zone.id() == aim.zone)?;
    config::notify::key_of(zone, snapshot.server.zone_defaults()).cloned()
}

/// How a round signs: with no key, with the key of its zone, or not at all, because its zone names
/// a key that the key set does not hold, or no key set is served. The key is fixed at the start
/// of the round, and a round keeps it to its end.
type Signing = Result<Option<Arc<TsigKey>>, dns_proto::Name<'static>>;

/// The [`Signing`] of a round whose zone names `name`, against the key set `keys` of its start.
fn signing(name: Option<dns_proto::Name<'static>>, keys: Option<&TsigKeys>) -> Signing {
    match name {
        None => Ok(None),
        Some(name) => match keys.and_then(|keys| keys.get(&name)) {
            Some(key) => Ok(Some(Arc::clone(key))),
            None => Err(name),
        },
    }
}

/// A random wait from 0 to [`NOTIFY_JITTER`]. Where the system gives no random octets, the round
/// waits nothing.
fn jitter() -> Duration {
    use ring::rand::SecureRandom as _;
    let mut octets = [0u8; 4];
    if ring::rand::SystemRandom::new().fill(&mut octets).is_err() {
        return Duration::ZERO;
    }
    NOTIFY_JITTER.mul_f64(f64::from(u32::from_be_bytes(octets)) / f64::from(u32::MAX))
}

/// How the work of one round ended.
#[derive(Debug)]
enum Ran {
    /// The sleep before the first send woke past the deadline, so nothing went out.
    Late,
    Sent(NotifyExchange),
    /// The zone names a TSIG key that the key set does not hold, so nothing went out: no unsigned
    /// NOTIFY goes in place of a signed one.
    NoKey(dns_proto::Name<'static>),
    /// The work stopped with no outcome, which a panic would be.
    Lost,
}

/// One round of the NOTIFY of `apex` to `target`: sleep until `send_at`, read the clock again,
/// and send nothing where the sleep woke past `deadline`. The sleep can wake late,
/// so `send_at` alone does not keep the first send inside the REFRESH of the wait. A round whose
/// `send_at` is its deadline, such as one of a REFRESH of 0, started at that deadline, and sends
/// at once with no read of the clock: the time that passed since the plan started it is no wait
/// of the round. Each datagram counts in [`MESSAGES`] as it goes out, so a round that a revision
/// cancels keeps the count of what it sent. A round whose zone names a key that the set does not
/// hold ends at once, and sends nothing.
async fn round(
    client: UpstreamClient,
    apex: dns_proto::Name<'static>,
    soa: Option<Record<'static>>,
    signing: Signing,
    target: SocketAddr,
    send_at: Instant,
    deadline: Instant,
) -> Ran {
    let key = match signing {
        Ok(key) => key,
        Err(name) => return Ran::NoKey(name),
    };
    if send_at < deadline {
        tokio::time::sleep_until(send_at).await;
        if Instant::now() > deadline {
            return Ran::Late;
        }
    }
    let sent = || counter!(MESSAGES).increment(1);
    Ran::Sent(
        client
            .exchange_notify(&apex, soa.as_ref(), key, target, &NOTIFY_WAITS, sent)
            .await,
    )
}

/// What a target said last, which decides the level of the next line about it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Heard {
    Answered,
    Refused,
    NoNotify,
    Failed,
    /// The round heard only replies that the check of their TSIG record dropped.
    BadSignature,
}

/// A round in flight.
#[derive(Debug)]
struct Flying {
    handle: AbortHandle,
    aim: Aim,
    serial: Serial,
    /// The name of the key that the round signs with, where its zone names one.
    key: Option<dns_proto::Name<'static>>,
    /// Why the plan let the round go, because its zone or its target left. The task aborts the
    /// work and keeps the round until its join, which decides what it was: work that ended first
    /// reports its own outcome, and work that the abort stopped is a cancel.
    gone: Option<Left>,
}

#[derive(Debug, Default)]
struct Task {
    rounds: Rounds,
    running: JoinSet<(RoundId, Ran)>,
    flying: HashMap<RoundId, Flying>,
    /// What each target said last. None after a start, so the first answer is an info line.
    heard: HashMap<SocketAddr, Heard>,
    /// The targets that the info line of NOTIMP named, which it names once.
    no_notify: HashSet<SocketAddr>,
}

impl Task {
    /// Read the zones of `snapshot` into the plan, cancel the rounds whose zone or target left,
    /// drop what waited past REFRESH, and start what is due with `client`, each signed by the key
    /// of its zone in `keys`, the key set of this moment. Gives the wake of the plan.
    fn turn(
        &mut self,
        snapshot: &config::Snapshot,
        keys: Option<&TsigKeys>,
        service: &pipeline::DnsService,
        client: &UpstreamClient,
    ) -> Option<Instant> {
        let now = Instant::now();
        let senders = senders(snapshot);
        let named: HashSet<&SocketAddr> = senders.iter().flat_map(|one| &one.targets).collect();
        self.heard.retain(|target, _| named.contains(target));
        self.no_notify.retain(|target| named.contains(target));
        for cancelled in self.rounds.observe(&senders, now) {
            if let Some(flying) = self.flying.get_mut(&cancelled.round) {
                // An abort of work that has ended already does nothing, so the join decides.
                flying.handle.abort();
                flying.gone = Some(cancelled.left);
            }
        }
        let due = self
            .rounds
            .due(now, |address| service.transfer_places(address));
        for dropped in &due.dropped {
            dropped_line(&dropped.aim, dropped.serial);
        }
        for start in due.starts {
            let soa = soa_for(snapshot, &start.aim);
            let key = key_for(snapshot, &start.aim);
            let work = round(
                client.clone(),
                start.aim.apex.clone(),
                soa,
                signing(key.clone(), keys),
                start.aim.target,
                start.send_at(now, jitter()),
                start.deadline,
            );
            let round = start.round;
            let handle = self.running.spawn(async move { (round, work.await) });
            let (aim, serial) = (start.aim, start.serial);
            self.flying.insert(
                round,
                Flying {
                    handle,
                    aim,
                    serial,
                    key,
                    gone: None,
                },
            );
        }
        #[allow(clippy::cast_precision_loss)]
        gauge!(WAITING).set(self.rounds.pending() as f64);
        due.wake
    }

    /// The end of the work of a round. Work that ended reports its outcome, also where the plan
    /// let the round go after that end. Work that an abort stopped is a cancel, with its line and
    /// its count.
    fn ended(&mut self, joined: Result<(tokio::task::Id, (RoundId, Ran)), JoinError>) {
        let (round, ran) = match joined {
            Ok((_, ended)) => ended,
            Err(error) => {
                let Some(round) = self
                    .flying
                    .iter()
                    .find(|(_, flying)| flying.handle.id() == error.id())
                    .map(|(round, _)| *round)
                else {
                    return;
                };
                if error.is_cancelled()
                    && let Some(flying) = self.flying.remove(&round)
                {
                    cancelled_line(&flying);
                    return;
                }
                (round, Ran::Lost)
            }
        };
        let Some(flying) = self.flying.remove(&round) else {
            return;
        };
        let end = match ran {
            Ran::Sent(NotifyExchange {
                outcome: NotifyOutcome::Replied(_),
                ..
            }) => End::Replied,
            _ => End::Other,
        };
        if self.rounds.end(round, end, Instant::now()) || flying.gone.is_some() {
            self.report(&flying, ran);
        }
    }

    /// The log line and the counts of the round `flying` that ended.
    fn report(&mut self, flying: &Flying, ran: Ran) {
        let (aim, serial) = (&flying.aim, flying.serial);
        let (sends, outcome, dropped) = match ran {
            Ran::Late => {
                dropped_line(aim, serial);
                return;
            }
            Ran::NoKey(key) => {
                // What the target said last stays, so the line of its next answer keeps its
                // level.
                counter!(ROUNDS, "outcome" => "failed").increment(1);
                tracing::debug!(target: TARGET, zone = %aim.zone, serial = serial.value(),
                    target = %aim.target, key = %config::transfer::shown_key(&key),
                    "sent no NOTIFY: the zone names a TSIG key that this server does not hold");
                return;
            }
            Ran::Sent(exchange) => (exchange.sends, Some(exchange.outcome), exchange.dropped),
            Ran::Lost => (0, None, None),
        };
        let (heard, label) = match (&outcome, &dropped) {
            (Some(NotifyOutcome::Unanswered), Some(_)) => (Heard::BadSignature, "unanswered"),
            _ => heard_of(outcome.as_ref()),
        };
        counter!(ROUNDS, "outcome" => label).increment(1);
        let first = match heard {
            Heard::NoNotify => self.no_notify.insert(aim.target),
            _ => self.heard.get(&aim.target) != Some(&heard),
        };
        self.heard.insert(aim.target, heard);
        let (zone, apex, target) = (&aim.zone, &aim.apex, aim.target);
        let serial = serial.value();
        if let (Heard::BadSignature, Some(fault)) = (heard, &dropped) {
            let key = flying.key.as_ref().map(config::transfer::shown_key);
            bad_signature_line(first, aim, serial, key.as_deref(), fault);
            return;
        }
        let rcode = match &outcome {
            Some(NotifyOutcome::Replied(code)) => code.to_string(),
            _ => String::new(),
        };
        match (heard, first) {
            // Its line went out above.
            (Heard::BadSignature, _) => {}
            (Heard::Answered, true) => {
                tracing::info!(target: TARGET, %zone, %apex, serial, %target, sends,
                "notified a secondary")
            }
            (Heard::Answered, false) => {
                tracing::debug!(target: TARGET, %zone, %apex, serial, %target, sends,
                "notified a secondary")
            }
            (Heard::NoNotify, true) => tracing::info!(target: TARGET, %zone, %target,
                "a secondary does not take NOTIFY"),
            (Heard::NoNotify, false) => tracing::debug!(target: TARGET, %zone, %target,
                "a secondary does not take NOTIFY"),
            (Heard::Refused, true) => tracing::warn!(target: TARGET, %zone, %apex, serial, %target,
                %rcode, "a secondary refused a NOTIFY"),
            (Heard::Refused, false) => {
                tracing::debug!(target: TARGET, %zone, %apex, serial, %target,
                %rcode, "a secondary refused a NOTIFY")
            }
            (Heard::Failed, true) => {
                tracing::warn!(target: TARGET, %zone, %apex, serial, %target, sends,
                outcome = label, error = failure(outcome.as_ref()).as_deref(),
                "a secondary did not answer a NOTIFY")
            }
            (Heard::Failed, false) => {
                tracing::debug!(target: TARGET, %zone, %apex, serial, %target, sends,
                outcome = label, error = failure(outcome.as_ref()).as_deref(),
                "a secondary did not answer a NOTIFY")
            }
        }
    }
}

/// What a target said, and the word of the round in [`ROUNDS`], by the outcome of its round.
fn heard_of(outcome: Option<&NotifyOutcome>) -> (Heard, &'static str) {
    match outcome {
        Some(NotifyOutcome::Replied(Rcode::NOERROR)) => (Heard::Answered, "answered"),
        Some(NotifyOutcome::Replied(Rcode::NOTIMP)) => (Heard::NoNotify, "notimp"),
        Some(NotifyOutcome::Replied(_)) => (Heard::Refused, "refused"),
        Some(NotifyOutcome::Unanswered) => (Heard::Failed, "unanswered"),
        Some(NotifyOutcome::Unreachable) => (Heard::Failed, "unreachable"),
        Some(NotifyOutcome::Failed(_) | NotifyOutcome::NotSigned(_)) | None => {
            (Heard::Failed, "failed")
        }
    }
}

/// The line of a signed round that heard only replies whose TSIG record failed its check, at warn
/// where the target said something else last, and at debug while it says the same (RFC 8945
/// section 5.4 asks a client to log them). `fault` is the first such reply, and a BADTIME of the
/// peer gives its time, unchecked.
fn bad_signature_line(first: bool, aim: &Aim, serial: u32, key: Option<&str>, fault: &ReplyFault) {
    let (zone, peer) = (&aim.zone, aim.target);
    let reason = fault.reason();
    let peer_time = match fault {
        ReplyFault::Refused { server_time, .. } => *server_time,
        _ => None,
    };
    match first {
        true => tracing::warn!(target: TARGET, %zone, serial, %peer, key, reason, error = %fault,
            peer_time, "a peer answered without a valid signature"),
        false => tracing::debug!(target: TARGET, %zone, serial, %peer, key, reason, error = %fault,
            peer_time, "a peer answered without a valid signature"),
    }
}

/// The error of a round that failed, for its log line.
fn failure(outcome: Option<&NotifyOutcome>) -> Option<String> {
    match outcome {
        Some(NotifyOutcome::Failed(error)) => Some(error.to_string()),
        Some(NotifyOutcome::NotSigned(error)) => {
            Some(format!("the TSIG key could not sign the NOTIFY: {error}"))
        }
        None => Some(String::from("the round stopped with no outcome")),
        Some(_) => None,
    }
}

/// The line and the count of a round whose work an abort stopped, because its zone or its target
/// left the plan. A round that the task aborted for no such reason cannot be, and counts as one
/// whose zone left.
fn cancelled_line(flying: &Flying) {
    let reason = match flying.gone {
        Some(Left::Target) => "the target left the list of the zone",
        Some(Left::Zone) | None => "the zone no longer sends",
    };
    let aim = &flying.aim;
    tracing::debug!(target: TARGET, zone = %aim.zone, serial = flying.serial.value(), target = %aim.target, reason,
        "cancelled a NOTIFY");
    counter!(ROUNDS, "outcome" => "cancelled").increment(1);
}

/// The line and the count of a serial that no round sends, because it waited past REFRESH.
fn dropped_line(aim: &Aim, serial: Serial) {
    tracing::debug!(target: TARGET, zone = %aim.zone, serial = serial.value(), target = %aim.target,
        "dropped a NOTIFY past the refresh time");
    counter!(ROUNDS, "outcome" => "dropped").increment(1);
}

/// The task of NOTIFY: the way to stop it, and the guard that joins it.
#[derive(Debug)]
pub struct Notifier {
    stop: oneshot::Sender<()>,
    ended: JoinHandle<()>,
}

impl Notifier {
    /// Stop the task, and wait until it and every round of it have ended, so no NOTIFY goes out
    /// after the return. A round in flight is cut, and the next start notifies again.
    pub async fn stop(self) {
        let _ = self.stop.send(());
        let _ = self.ended.await;
    }
}

/// Start the task of NOTIFY over the zones of `live`, as the binary does once the start can no
/// longer fail and zone transfers are open. `service` gives the places that
/// transfers hold, and `client_of` the client of each revision, which `clients` of the binary
/// makes. Dropping the [`Notifier`] stops the task too, without the wait of [`Notifier::stop`].
pub fn start(
    service: pipeline::DnsService,
    live: &Arc<config::Live>,
    client_of: impl Fn(&config::Snapshot) -> UpstreamClient + Send + 'static,
) -> Notifier {
    let (stop, stopped) = oneshot::channel();
    let task = spawned(Task::default(), service, live, client_of, Some(stopped));
    guarded(task, stop)
}

/// The guard of `task`: it joins the task, sets [`WAITING`] to 0 however the task ended, since no
/// round waits or runs after it, and logs a panic. A task that nobody joins can panic without a
/// word, and an operator must be able to find "no NOTIFY goes out" in the log.
fn guarded(task: JoinHandle<()>, stop: oneshot::Sender<()>) -> Notifier {
    let ended = tokio::spawn(async move {
        let joined = task.await;
        gauge!(WAITING).set(0.0);
        if let Err(error) = joined
            && error.is_panic()
        {
            tracing::error!(target: TARGET, error = %crate::ended(&error), "the task of NOTIFY stopped, and no NOTIFY goes out until a restart");
        }
    });
    Notifier { stop, ended }
}

/// The task of NOTIFY over the zones of `live`, with no stop: it ends where the `Live` goes.
///
/// The task holds `live` weakly, so the signal of the zones closes when the last owner drops it.
/// The task then ends, and the rounds in flight go with it, because the end drops their set.
#[cfg(test)]
pub(crate) fn watch(
    service: pipeline::DnsService,
    live: &Arc<config::Live>,
    client_of: impl Fn(&config::Snapshot) -> UpstreamClient + Send + 'static,
) -> JoinHandle<()> {
    spawned(Task::default(), service, live, client_of, None)
}

/// Whether `stop` is said: the stop came, or its sender went. `None` never stops.
fn said(stop: &mut Option<oneshot::Receiver<()>>) -> bool {
    stop.as_mut()
        .is_some_and(|stop| !matches!(stop.try_recv(), Err(oneshot::error::TryRecvError::Empty)))
}

/// The moment `stop` is said. `None` never stops.
async fn saying(stop: &mut Option<oneshot::Receiver<()>>) {
    match stop {
        Some(stop) => {
            let _ = stop.await;
        }
        None => std::future::pending().await,
    }
}

/// `task` over the zones of `live`, which ends at `stop` after every round of it has ended.
///
/// The stop wins over every other wake. Each turn looks at it first, so a turn, and the rounds that
/// it starts, never runs once the stop is said, and the select takes it before a wake of the plan,
/// the end of a round or a change of the zones that came with it.
fn spawned(
    mut task: Task,
    service: pipeline::DnsService,
    live: &Arc<config::Live>,
    client_of: impl Fn(&config::Snapshot) -> UpstreamClient + Send + 'static,
    mut stop: Option<oneshot::Receiver<()>>,
) -> JoinHandle<()> {
    let mut changes = live.zones_changed();
    let live = Arc::downgrade(live);
    tokio::spawn(async move {
        let mut client: Option<(u64, UpstreamClient)> = None;
        loop {
            if said(&mut stop) {
                break;
            }
            // Marked seen before the read, so a publish after the read wakes the select below.
            changes.borrow_and_update();
            // The key set of this moment, beside the snapshot: each round that the turn starts
            // keeps the key that it reads here to its end.
            let Some((snapshot, keys)) = live
                .upgrade()
                .map(|live| (live.snapshot(), live.tsig_keys()))
            else {
                tracing::info!(target: TARGET, "the task of NOTIFY stopped: the zones are gone");
                return;
            };
            let current = match client.take() {
                Some((revision, built)) if revision == snapshot.revision => built,
                _ => client_of(&snapshot),
            };
            let wake = task.turn(&snapshot, keys.as_deref(), &service, &current);
            client = Some((snapshot.revision, current));
            let sleep = async move {
                match wake {
                    Some(at) => tokio::time::sleep_until(at).await,
                    None => std::future::pending().await,
                }
            };
            tokio::select! {
                biased;
                () = saying(&mut stop) => break,
                () = sleep => {}
                Some(joined) = task.running.join_next_with_id(), if !task.running.is_empty() => {
                    task.ended(joined);
                }
                changed = changes.changed() => {
                    if changed.is_err() {
                        tracing::info!(target: TARGET, "the task of NOTIFY stopped: no change of the zones can follow");
                        return;
                    }
                }
            }
        }
        // Each round is aborted and awaited, so its socket is closed when the stop returns.
        task.running.shutdown().await;
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
