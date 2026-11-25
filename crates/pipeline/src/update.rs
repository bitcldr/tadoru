//! The branch of opcode 5: an RFC 2136 update, read and judged before it reaches the zone.
//!
//! `DnsService::handle` sends an update here before `Message::parse`, which refuses an A record
//! with no data, the record that every deletion of class ANY carries. This module reads the update,
//! finds the zone of its zone section, and checks the policy and the transport. A zone that is
//! stopped or frozen answers here too. The channel to
//! the command applier takes an update that passes every check, over the channel that the binary
//! sets with `DnsService::with_updates`. Without one, such an update is answered NOTIMP.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, PoisonError};

use dns_proto::{
    Class, ExtendedError, Flags, Header, InfoCode, IpNet, Message, MessageKind, Opcode, ProtoError,
    Question, Rcode, RecordType, Update,
};
use metrics::counter;
use tadoru_core::Transport;
use tokio::sync::{mpsc, oneshot};
use tokio::time::Instant;
use zone::{Origin, ZoneId, Zones};

/// How many updates of one zone wait at once, in the channel and in the command applier. An update
/// past them gets SERVFAIL at once, so a sender that floods one zone holds no more of the queue
/// than this. The command applier runs one command at a time for the whole server, so an update of
/// another zone still waits behind the ones that came first.
pub const UPDATES_PER_ZONE: usize = 64;

/// What the server did with an update, as `dns_updates_total` counts it.
///
/// The count says what the server did, and the row of the query log says what the client was
/// told. The two differ for an update that the applier applies after the deadline of its query:
/// the client got SERVFAIL, the row says SERVFAIL, and the count says `applied`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpdateResult {
    /// The update changed the zone, and its transaction is in the journal.
    Applied,
    /// The update changed nothing, or it was the same command again.
    Unchanged,
    /// The update was refused for what it asks: a prerequisite that fails, the policy, a rule of
    /// the zones.
    Refused,
    /// The update could not be applied: a stopped or unsettled zone, a journal that cannot be
    /// written, a full queue or a deadline.
    Failed,
}

impl UpdateResult {
    /// The value of the `result` label.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Applied => "applied",
            Self::Unchanged => "unchanged",
            Self::Refused => "refused",
            Self::Failed => "failed",
        }
    }
}

/// The answer of the command applier to an update: the code of the response, what it did, and the
/// Extended DNS Error that the response carries over a connection, where it carries one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UpdateAnswer {
    pub rcode: Rcode,
    pub result: UpdateResult,
    pub extended: Option<UpdateExtended>,
}

/// An Extended DNS Error that the command applier gives an update, as a case rather than the
/// option, so that the answer stays a value that copies. The writer of the response makes the
/// option of it, by the rule of every other code on this path: over a connection only, and only in
/// an OPT record ([`write`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpdateExtended {
    /// The zone was frozen when the applier took the update, after the query path let it in: code
    /// 18 with the text [`FROZEN`], as the refusal before the queue.
    Frozen,
}

impl UpdateAnswer {
    /// The SERVFAIL of an update that got no answer from the applier.
    const fn failed() -> Self {
        Self {
            rcode: Rcode::SERVFAIL,
            result: UpdateResult::Failed,
            extended: None,
        }
    }

    /// The REFUSED of an update of a zone whose freeze has begun: the queue of the zone takes no
    /// update from then on, so the update is refused as the applier refuses an update of a frozen
    /// zone, with code 18 and the text [`FROZEN`] over a connection.
    const fn frozen() -> Self {
        Self {
            rcode: Rcode::REFUSED,
            result: UpdateResult::Refused,
            extended: Some(UpdateExtended::Frozen),
        }
    }
}

/// One update that the policy let in, on its way to the command applier.
///
/// The query path waits for `reply` until `deadline`, and then answers SERVFAIL. So the applier
/// drops a request whose deadline passed, or whose `reply` is closed because the query is gone:
/// nobody reads its code, and the client can send the update again. The request holds its place in
/// the queue of its zone until it is dropped, wherever that happens.
#[derive(Debug)]
pub struct UpdateRequest {
    pub zone: ZoneId,
    pub update: Update<'static>,
    /// The client of the query, as the policy read it.
    pub sender: IpAddr,
    pub transport: Transport,
    pub deadline: Instant,
    /// Where the answer goes: its code, and what the applier did, for `dns_updates_total`.
    pub reply: Reply,
    /// The place of this request in the queue of its zone, given back when the request is dropped.
    /// `None` for a request made by [`UpdateRequest::new`], which no queue counts.
    place: Option<Place>,
}

impl UpdateRequest {
    /// A request outside any queue, with the receiver of its code: for a caller that is not the
    /// query path, such as a test of the other end of the channel.
    pub fn new(
        zone: ZoneId,
        update: Update<'static>,
        sender: IpAddr,
        transport: Transport,
        deadline: Instant,
    ) -> (Self, oneshot::Receiver<UpdateAnswer>) {
        let (reply, answer) = oneshot::channel();
        let request = Self {
            zone,
            update,
            sender,
            transport,
            deadline,
            reply: Reply {
                sender: Some(reply),
                pending: Arc::default(),
            },
            place: None,
        };
        (request, answer)
    }

    /// Whether nobody waits for the code any more: the deadline passed, or the query is gone.
    pub fn is_abandoned(&self) -> bool {
        self.reply.is_closed() || self.deadline <= Instant::now()
    }
}

/// The row of the query log and the count of `dns_updates_total` for an update in the queue, kept
/// for the case where its query goes away before the answer, and written once, by the side that
/// ends last.
///
/// A query can go while it waits: its TCP connection closes, and the transport drops the futures
/// of its queries; a DoH request is cancelled; a drain at shutdown ends the tasks of its
/// connections. The query path then writes no row, and the update can still apply. So
/// [`Waiting`], the query path's end, and [`Reply`], the applier's end, share the row. The two
/// decide under one lock, so exactly one of these writes the row and counts the update:
///
/// - the query path, at the end of its wait, with the answer it writes, as for every update;
/// - the query path, as its future drops, with the code that the applier sent, where one is there;
/// - the applier, where it answers a query that is gone, with the code it answered;
/// - the applier, where it drops the request unanswered and the query is gone, with SERVFAIL.
///
/// A query that goes before the applier reads its request is the last case: the applier finds the
/// reply closed and drops the request before it writes anything. A row of a query that went holds
/// the code that the update came to, no Extended DNS Error, and the time from the arrival to the
/// end. The client received none of it. The count is the result that the applier gave, and
/// `failed` where it gave none.
///
/// The row and the count part where the deadline passes with the request still at the applier.
/// The query path writes the row then, with the SERVFAIL that the client is told, and leaves the
/// count. The applier counts what it does with the update: [`Reply::send`] the result it sends,
/// and the drop of [`Reply`] `failed`.
#[derive(Debug)]
pub(crate) struct Pending {
    /// The query log and the row, where the server keeps a log. `None` once the row is written.
    row: Option<(query_log::QueryLog, query_log::QueryRow)>,
    /// Whether the update is still to be counted.
    count: bool,
    received_at: std::time::Instant,
}

impl Pending {
    /// What the row of `update` holds before its answer, from the query that sent it.
    pub(crate) fn new(
        log: Option<query_log::QueryLog>,
        update: &Update<'_>,
        ctx: &crate::QueryContext,
        settings: &crate::Settings,
    ) -> Self {
        Self {
            row: log.map(|log| (log, unanswered(Some(update), ctx, settings))),
            count: true,
            received_at: ctx.received_at(),
        }
    }

    /// Count the update, and write its row, with the answer that it came to: each where it is
    /// still to be done.
    fn record(self, answer: UpdateAnswer) {
        if self.count {
            counter!(crate::telemetry::UPDATES, "result" => answer.result.label()).increment(1);
        }
        if let Some((log, row)) = self.row {
            log.record(answered(row, self.received_at, answer.rcode, Vec::new()));
        }
    }
}

/// The row of an update, shared by its two ends. `None` once one end wrote it or took it to write
/// itself, and for a request outside the query path.
type Shared = Arc<Mutex<Option<Pending>>>;

fn lock(shared: &Shared) -> std::sync::MutexGuard<'_, Option<Pending>> {
    shared.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The command applier's end of one request: where the code of its answer goes.
///
/// It writes the row of the update and counts it where the query is gone ([`Pending`]): on
/// [`Reply::send`] with the answer it sends, and as it drops unanswered with a failed SERVFAIL.
pub struct Reply {
    /// `None` once [`Reply::send`] took it.
    sender: Option<oneshot::Sender<UpdateAnswer>>,
    pending: Shared,
}

impl std::fmt::Debug for Reply {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Reply")
            .field("closed", &self.is_closed())
            .finish_non_exhaustive()
    }
}

impl Reply {
    /// Whether nobody reads the code any more, because the query is gone or stopped waiting.
    pub fn is_closed(&self) -> bool {
        self.sender.as_ref().is_none_or(oneshot::Sender::is_closed)
    }

    /// Give the update `answer`. Where the query is gone, this writes the row of the update with
    /// that answer and counts it, because the change it reports happened all the same. Where the
    /// query stopped waiting at its deadline, its row is written, and this counts the update.
    pub fn send(mut self, answer: UpdateAnswer) {
        let Some(sender) = self.sender.take() else {
            return;
        };
        let mut pending = lock(&self.pending);
        if sender.send(answer).is_err()
            && let Some(row) = pending.take()
        {
            row.record(answer);
        }
    }
}

impl Drop for Reply {
    /// A request dropped unanswered: abandoned, or its applier panicked. Where the query is still
    /// there, it reads the drop as SERVFAIL, writes the row and counts the update itself. Where it
    /// is gone, the row is written here with SERVFAIL, and the update counts `failed`. Where it
    /// stopped waiting at its deadline, its row is written, and the update counts `failed` here.
    /// The sender goes under the lock, so the query sees either this end gone or its own close
    /// first.
    fn drop(&mut self) {
        let Some(sender) = self.sender.take() else {
            return;
        };
        let mut pending = lock(&self.pending);
        if sender.is_closed()
            && let Some(row) = pending.take()
        {
            row.record(UpdateAnswer::failed());
        }
        drop(sender);
        drop(pending);
    }
}

/// What [`Updates::ask`] came to: the answer for the client, and who counts the update.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Asked {
    pub(crate) answer: UpdateAnswer,
    /// Whether the applier counts the update, because the deadline passed while it held the
    /// request. The caller counts it otherwise.
    pub(crate) counted_later: bool,
}

impl Asked {
    /// An answer that the caller counts.
    const fn now(answer: UpdateAnswer) -> Self {
        Self {
            answer,
            counted_later: false,
        }
    }
}

/// The query path's end of one request, while it waits for the code.
struct Waiting {
    answer: oneshot::Receiver<UpdateAnswer>,
    pending: Shared,
    /// Set by [`Waiting::finish`], after which the drop leaves what is shared alone.
    finished: bool,
}

impl Waiting {
    /// The answer, where the wait ended: `got`, or one that came since. The query path writes the
    /// row and counts the update then, so the applier does neither. Where the applier still holds
    /// the request, the query path writes the row alone, and the applier counts the update
    /// ([`Pending`]). Nobody reads an answer that comes after this.
    fn finish(mut self, got: Option<UpdateAnswer>) -> Asked {
        let mut pending = lock(&self.pending);
        let late = match got {
            Some(answer) => Ok(answer),
            None => self.answer.try_recv(),
        };
        let asked = match late {
            Ok(answer) => {
                pending.take();
                Asked::now(answer)
            }
            // The applier dropped the request unanswered, or the channel gave it back.
            Err(oneshot::error::TryRecvError::Closed) => {
                pending.take();
                Asked::now(UpdateAnswer::failed())
            }
            Err(oneshot::error::TryRecvError::Empty) => {
                let counted_later = match pending.as_mut() {
                    Some(owed) => {
                        owed.row = None;
                        owed.count
                    }
                    None => false,
                };
                Asked {
                    answer: UpdateAnswer::failed(),
                    counted_later,
                }
            }
        };
        self.answer.close();
        self.finished = true;
        drop(pending);
        asked
    }
}

impl Drop for Waiting {
    /// The query went away while it waited. With a code there, the applier answered, and the row
    /// gets that code. With the applier's end dropped, the update was dropped unanswered, and the
    /// row gets SERVFAIL. With neither, the receiver closes under the lock, and the applier writes
    /// the row as it answers or drops the request.
    fn drop(&mut self) {
        let mut pending = lock(&self.pending);
        if self.finished || pending.is_none() {
            return;
        }
        let answer = match self.answer.try_recv() {
            Ok(answer) => Some(answer),
            Err(oneshot::error::TryRecvError::Closed) => Some(UpdateAnswer::failed()),
            Err(oneshot::error::TryRecvError::Empty) => None,
        };
        if let Some(answer) = answer
            && let Some(row) = pending.take()
        {
            row.record(answer);
        }
        self.answer.close();
        drop(pending);
    }
}

/// The query path's end of the channel, with the count of the updates of each zone that wait.
///
/// The channel has no bound of its own, because the places bound it: one zone holds at most
/// [`UPDATES_PER_ZONE`], and so a send never waits. A bound of the channel would let one zone fill
/// it and make the update of another zone wait to be sent. Review found that.
#[derive(Debug, Clone)]
pub(crate) struct Updates {
    channel: mpsc::UnboundedSender<UpdateRequest>,
    queues: Arc<Mutex<Queues>>,
}

/// The places of the updates of each zone, and the zones whose queue a freeze has closed, under one
/// lock: a freeze that closes a queue and then reads its count meets every update that took a place
/// before, and none that comes after.
#[derive(Debug, Default)]
struct Queues {
    waiting: HashMap<ZoneId, usize>,
    /// The latest deadline of an update of each zone that took a place since its count was last
    /// none: no update that still holds a place waits past it.
    latest: HashMap<ZoneId, Instant>,
    /// How many freezes of each zone have closed its queue and not opened it yet.
    closed: HashMap<ZoneId, usize>,
}

impl Updates {
    pub(crate) fn new(channel: mpsc::UnboundedSender<UpdateRequest>) -> Self {
        Self {
            channel,
            queues: Arc::default(),
        }
    }

    /// The queue that these updates take their places in.
    pub(crate) fn queue(&self) -> UpdateQueue {
        UpdateQueue {
            queues: Arc::clone(&self.queues),
        }
    }

    /// Send `update` to the command applier and wait for its answer until `deadline`. A failed
    /// SERVFAIL where the queue of the zone is full, where nothing receives the channel, and where
    /// the deadline passes first. An answer that is there when this wakes is the answer, even where
    /// the deadline passed meanwhile, because the change it reports happened.
    ///
    /// `pending` is the row and the count of the update. The caller writes the row once this
    /// returns, and counts the update unless the answer says that the applier does. Where the
    /// future of this call drops first, the end that ends last does both ([`Pending`]).
    pub(crate) async fn ask(
        &self,
        zone: ZoneId,
        update: Update<'static>,
        sender: IpAddr,
        transport: Transport,
        deadline: Instant,
        pending: Option<Pending>,
    ) -> Asked {
        if deadline <= Instant::now() {
            return Asked::now(UpdateAnswer::failed());
        }
        let place = match Place::take(&self.queues, &zone, deadline) {
            Ok(place) => place,
            Err(Shut::Full) => {
                tracing::debug!(%zone, "an update found the queue of its zone full");
                return Asked::now(UpdateAnswer::failed());
            }
            Err(Shut::Freezing) => {
                tracing::debug!(%zone, "an update came while the zone freezes");
                return Asked::now(UpdateAnswer::frozen());
            }
        };
        let (mut request, answer) = UpdateRequest::new(zone, update, sender, transport, deadline);
        request.place = Some(place);
        let pending = Arc::new(Mutex::new(pending));
        request.reply.pending = Arc::clone(&pending);
        let mut waiting = Waiting {
            answer,
            pending,
            finished: false,
        };
        // A request that the channel gives back drops with the query still waiting, so its
        // `Reply` writes no row, and `finish` reads the drop as SERVFAIL.
        if self.channel.send(request).is_err() {
            return waiting.finish(None);
        }
        // The one point where the future of this call can drop with the request in the queue.
        let got = match tokio::time::timeout_at(deadline, &mut waiting.answer).await {
            Ok(Ok(answer)) => Some(answer),
            _ => None,
        };
        waiting.finish(got)
    }
}

/// The places of the updates that wait for the command applier, across every zone: from before a
/// request is sent until it is answered or dropped. The timer of the checkpoints reads it, and
/// gives way to updates while it is not empty.
#[derive(Debug, Clone, Default)]
pub struct UpdateQueue {
    queues: Arc<Mutex<Queues>>,
}

impl UpdateQueue {
    /// Whether no update holds a place: none is sent, waits in the channel, or is being applied.
    pub fn is_empty(&self) -> bool {
        held_queues(&self.queues).waiting.is_empty()
    }

    /// How many updates of `zone` hold a place: sent, waiting in the channel, or being applied. A
    /// freeze of the zone waits until it is none.
    pub fn waiting(&self, zone: &ZoneId) -> usize {
        held_queues(&self.queues)
            .waiting
            .get(zone)
            .copied()
            .unwrap_or(0)
    }

    /// The latest deadline of an update of `zone` that holds a place, or `None` where none does.
    /// A freeze waits for the queue at most until then: the deadline that the query of each update
    /// took when it came, which a reload after it does not move. Review found the freeze waiting
    /// by the deadline of the live configuration instead.
    pub fn latest_deadline(&self, zone: &ZoneId) -> Option<Instant> {
        held_queues(&self.queues).latest.get(zone).copied()
    }

    /// Close the queue of `zone` for a freeze that begins: from now on an update of the zone takes
    /// no place, and the query path refuses it as an update of a frozen zone, with code 18 and the
    /// text [`FROZEN`] over a connection. The updates that hold a place already go on, and the
    /// freeze waits for them. Each close is ended by one [`UpdateQueue::open`], whatever the freeze
    /// came to.
    pub fn close(&self, zone: &ZoneId) {
        *held_queues(&self.queues)
            .closed
            .entry(zone.clone())
            .or_default() += 1;
    }

    /// End one [`UpdateQueue::close`] of `zone`. A freeze that landed published the zone frozen
    /// before this, so the query path refuses its updates from the zone itself.
    pub fn open(&self, zone: &ZoneId) {
        let mut queues = held_queues(&self.queues);
        if let Some(count) = queues.closed.get_mut(zone) {
            *count -= 1;
            if *count == 0 {
                queues.closed.remove(zone);
            }
        }
    }

    /// [`UpdateRequest::new`], with a place in this queue, or `None` where the queue of the zone
    /// is full: for a test of the other end of the channel that counts what waits.
    pub fn request(
        &self,
        zone: ZoneId,
        update: Update<'static>,
        sender: IpAddr,
        transport: Transport,
        deadline: Instant,
    ) -> Option<(UpdateRequest, oneshot::Receiver<UpdateAnswer>)> {
        let place = Place::take(&self.queues, &zone, deadline).ok()?;
        let (mut request, answer) = UpdateRequest::new(zone, update, sender, transport, deadline);
        request.place = Some(place);
        Some((request, answer))
    }
}

/// One place in the queue of a zone, given back when the request that holds it is dropped.
#[derive(Debug)]
struct Place {
    queues: Arc<Mutex<Queues>>,
    zone: ZoneId,
}

/// The queues, held, whatever a holder that panicked left in them: each count stays a count.
fn held_queues(queues: &Mutex<Queues>) -> std::sync::MutexGuard<'_, Queues> {
    queues.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Why an update of a zone takes no place.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Shut {
    /// The queue of the zone holds [`UPDATES_PER_ZONE`] updates.
    Full,
    /// A freeze of the zone has begun ([`UpdateQueue::close`]).
    Freezing,
}

impl Place {
    fn take(queues: &Arc<Mutex<Queues>>, zone: &ZoneId, deadline: Instant) -> Result<Self, Shut> {
        let mut held = held_queues(queues);
        if held.closed.contains_key(zone) {
            return Err(Shut::Freezing);
        }
        let count = held.waiting.entry(zone.clone()).or_default();
        if *count >= UPDATES_PER_ZONE {
            return Err(Shut::Full);
        }
        *count += 1;
        let latest = held.latest.entry(zone.clone()).or_insert(deadline);
        *latest = (*latest).max(deadline);
        Ok(Self {
            queues: Arc::clone(queues),
            zone: zone.clone(),
        })
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        let mut held = held_queues(&self.queues);
        if let Some(count) = held.waiting.get_mut(&self.zone) {
            *count -= 1;
            if *count == 0 {
                held.waiting.remove(&self.zone);
                held.latest.remove(&self.zone);
            }
        }
    }
}

/// The text of the code 18 that the REFUSED of an update of a frozen zone carries over a connection
/// (RFC 8914 section 2).
pub(crate) const FROZEN: &str = "zone frozen";

/// What the server does with an update, before the channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Verdict {
    /// The format is wrong (RFC 2136 section 3.1).
    FormErr,
    /// The answer of a name outside every zone, which tells the sender nothing.
    Refused,
    /// The zone section names no zone this server holds, to a sender that a rule of the covering
    /// zone names (RFC 2136 section 3.1.1).
    NotAuth,
    /// The zone is held and names the sender in a rule, and the policy or the transport refuses
    /// the update. Code 18 names the reason over a connection.
    Prohibited,
    /// The policy lets the update in, and the zone is stopped, so it takes no update in
    /// this process. The answer is SERVFAIL, the code that the command applier gives such an
    /// update, and the update never reaches the channel, so the applier writes no row for it.
    Stopped,
    /// The policy lets the update in, and the zone is frozen, so it takes no
    /// update until its thaw. The answer is REFUSED, with code 18 and the text [`FROZEN`] over a
    /// connection. The update never reaches the channel, so the applier writes no row for it.
    Frozen,
    /// The policy lets the update in, and no channel takes it. With a channel, an update of an OPT
    /// record of an unknown version stays here too, and its answer is BADVERS.
    Allowed,
    /// The command applier answered the update with this, or the queue of its zone, the channel
    /// or the deadline did with a failed SERVFAIL.
    Applied(UpdateAnswer),
}

impl Verdict {
    /// The code of the response.
    pub(crate) fn rcode(self) -> Rcode {
        match self {
            Self::FormErr => Rcode::FORMERR,
            Self::Refused | Self::Prohibited | Self::Frozen => Rcode::REFUSED,
            Self::NotAuth => Rcode::NOTAUTH,
            Self::Stopped => Rcode::SERVFAIL,
            // A server whose binary set no channel takes no update.
            Self::Allowed => Rcode::NOTIMP,
            Self::Applied(answer) => answer.rcode,
        }
    }
}

/// The verdict on the zone section alone (RFC 2136 section 3.1.1), or `Ok` where it names a zone
/// this server holds, with whether a rule of that zone names the sender. A sender learns that a zone exists only where a rule of the covering zone
/// names it: NOTAUTH below the apex, and code 18 at it. Every other sender gets the REFUSED of a
/// name outside every zone. Review found code 18 going to every sender at a held apex.
///
/// A sender outside `query_from` is a stranger whatever the rules say: it
/// may not ask the zone, so it learns nothing of it from an update either. Review found the update
/// path answering such a sender NOTAUTH, code 18 and the results of its prerequisites.
fn zone_verdict(
    zones: &Zones,
    query_from: &[IpNet],
    section: &Question<'_>,
    sender: IpAddr,
) -> Result<bool, Verdict> {
    if section.qclass != Class::IN {
        return Err(Verdict::Refused);
    }
    // A zone turned off at the name of the zone section is held and answers no name, so the update
    // is one of a name outside every zone. Before the zone above it, whose rule would otherwise
    // read the update as one below its apex. Review
    // found NOTAUTH there.
    if zones.turned_off_at(&section.name).is_some() {
        return Err(Verdict::Refused);
    }
    let Some(zone) = zones.covering_in(&section.name, Origin::Operator) else {
        return Err(Verdict::Refused);
    };
    let sender = sender.to_canonical();
    let named = in_query_from(zone, query_from, sender)
        && zone
            .policy()
            .is_some_and(|policy| policy.rules().iter().any(|rule| rule.covers_sender(sender)));
    match (zone.apex() == &section.name, named) {
        (true, named) => Ok(named),
        (false, true) => Err(Verdict::NotAuth),
        (false, false) => Err(Verdict::Refused),
    }
}

/// Whether `client` may ask `zone`, by `query_from`:
/// inside the list of the zone's own `zone.toml`, and else inside `query_from`, the list of
/// `[zones]`. The address is read canonical, as the access list and the table of clients read it,
/// so an IPv4 client that a dual-stack socket gives as `::ffff:192.0.2.1` is `192.0.2.1`. The
/// query path and the update path both ask this, so a sender that a zone refuses questions is no
/// named sender of an update either. Review found the query path reading the address as it came.
pub(crate) fn in_query_from(zone: &zone::Zone, query_from: &[IpNet], client: IpAddr) -> bool {
    let client = client.to_canonical();
    zone.overrides()
        .query_from()
        .unwrap_or(query_from)
        .iter()
        .any(|range| range.contains(client))
}

/// The verdict on an update that did not read. The count and the type of the zone section come
/// first, as FORMERR, and a class of ANY or NONE names no zone. Where the zone section reads and a
/// later record does not, the zone decides first, as RFC 2136 section 3.1.1 orders it: a stranger
/// gets the REFUSED of a name outside every zone, and FORMERR goes to a sender of a held zone
/// alone. Review found the format of a record answered ahead of the zone.
pub(crate) fn unread(
    zones: &Zones,
    query_from: &[IpNet],
    query: &[u8],
    error: &ProtoError,
    sender: IpAddr,
) -> Verdict {
    match error {
        ProtoError::UpdateZoneClass { .. } => return Verdict::Refused,
        ProtoError::UpdateZoneCount { .. } | ProtoError::UpdateZoneType { .. } => {
            return Verdict::FormErr;
        }
        _ => {}
    }
    let Ok((section, _)) = Question::parse(query, Header::LEN) else {
        return Verdict::FormErr;
    };
    if section.qtype != RecordType::SOA {
        return Verdict::FormErr;
    }
    match zone_verdict(zones, query_from, &section, sender) {
        Ok(true) => Verdict::FormErr,
        Ok(false) => Verdict::Refused,
        Err(verdict) => verdict,
    }
}

/// The verdict on an update from `sender` over `transport`, by the zones of the operator.
///
/// The zone section decides first ([`zone_verdict`]). At a held zone, a sender that a rule names
/// is held to the policy. An update over DNS over HTTPS is refused, because the address of its
/// sender can come from a header of a proxy, which is a claim rather than a handshake.
/// An update that the policy lets in gets SERVFAIL where the zone is stopped, and REFUSED where it
/// is frozen, in the order of the command applier. A stopped zone is never frozen
/// (`Zone::with_frozen`), so the order of the two only follows the applier.
///
/// The stop comes after the refusals and before the channel. A stopped zone holds no record, and a
/// deletion of a name is held to the types that the name holds, so the policy can let in more
/// there than in the zone served, and never less. A refusal stays the refusal it is for the zone
/// served, and over DNS over HTTPS no sender can tell a stopped zone from a served one. What the
/// policy let in by the missing records is answered here, so the command applier writes no row
/// for it. Review found the row, and then the stop answered ahead of the refusal of DNS over
/// HTTPS.
pub(crate) fn judge(
    zones: &Zones,
    query_from: &[IpNet],
    update: &Update<'_>,
    sender: IpAddr,
    transport: Transport,
) -> Verdict {
    match zone_verdict(zones, query_from, update.zone(), sender) {
        Err(verdict) => verdict,
        Ok(false) => Verdict::Refused,
        Ok(true) => {
            let Some(zone) = zones.covering_in(&update.zone().name, Origin::Operator) else {
                return Verdict::Prohibited;
            };
            let over_wire = if transport == Transport::Udp {
                zone::Transport::Udp
            } else {
                zone::Transport::Stream
            };
            if transport.is_http() || !zone.allows(update, sender, over_wire) {
                return Verdict::Prohibited;
            }
            match zone.stopped() {
                Some(reason) => {
                    tracing::debug!(
                        zone = %zone.id(),
                        reason,
                        "an update of a stopped zone is answered SERVFAIL"
                    );
                    Verdict::Stopped
                }
                None => match zone.frozen() {
                    Some(freeze) => {
                        tracing::debug!(
                            zone = %zone.id(),
                            serial = freeze.serial.value(),
                            "an update of a frozen zone is answered REFUSED"
                        );
                        Verdict::Frozen
                    }
                    None => Verdict::Allowed,
                },
            }
        }
    }
}

/// What `dns_updates_total` counts for an update with `verdict`, answered `rcode`: what the command
/// applier did where it answered, and otherwise what the code says. REFUSED, NOTAUTH, FORMERR and
/// BADVERS refuse the update for what it is, and so does the REFUSED of a frozen zone. SERVFAIL,
/// from a stopped zone, and NOTIMP, from a server that takes no update, are failures to apply it.
pub(crate) fn result_of(verdict: Verdict, rcode: Rcode) -> UpdateResult {
    match verdict {
        Verdict::Applied(answer) => answer.result,
        _ if matches!(
            rcode,
            Rcode::REFUSED | Rcode::NOTAUTH | Rcode::FORMERR | Rcode::BADVERS
        ) =>
        {
            UpdateResult::Refused
        }
        _ => UpdateResult::Failed,
    }
}

/// The row of the query log for an update, from the update as it read, or `None` for one that
/// did not, and `answer`, the response written to it.
///
/// The client, as the policy read it, by address and by the name the operator gave it, under
/// `store_clients`. The zone of the zone section in `name`, under `store_names`, and none for an
/// update that did not read. Type 6, SOA, which is the type of every zone section that reads, and
/// the code and the Extended DNS Errors of the answer. `source` is `local`, because this server
/// answered, and `policy` is `applied`, which means nothing for an update: blocking reads no
/// update. [`query_log::QueryRow::new`] applies the privacy settings, as for a question.
pub(crate) fn row(
    update: Option<&Update<'_>>,
    answer: &[u8],
    ctx: &crate::QueryContext,
    settings: &crate::Settings,
) -> query_log::QueryRow {
    // The answer this server wrote, read back for its code and its codes. A header alone reads
    // as a message with no question, and a header that does not read keeps the low bits.
    let (rcode, extended_errors) = match Message::parse(answer) {
        Ok(message) => (
            message.rcode(),
            message.edns.as_ref().map_or_else(Vec::new, |edns| {
                edns.extended_errors()
                    .filter_map(Result::ok)
                    .map(|error| error.code())
                    .collect()
            }),
        ),
        // Four bits are always a code, so the fallback never runs.
        Err(_) => (
            Rcode::new(answer.get(3).map_or(0, |byte| u16::from(byte & 0x0f)))
                .unwrap_or(Rcode::SERVFAIL),
            Vec::new(),
        ),
    };
    answered(
        unanswered(update, ctx, settings),
        ctx.received_at(),
        rcode,
        extended_errors,
    )
}

/// The row of an update with what its query says, and no time, code or Extended DNS Error yet.
fn unanswered(
    update: Option<&Update<'_>>,
    ctx: &crate::QueryContext,
    settings: &crate::Settings,
) -> query_log::QueryRow {
    // The lookup of the client runs only for a row that keeps it.
    let client = settings.privacy.store_clients.then(|| {
        let mut delegated = tadoru_core::Delegated::default();
        if let Some(address) = ctx.client_address() {
            delegated = delegated.with_client_address(address);
        }
        let identity =
            tadoru_core::Identity::from_observed(ctx.observed()).with_delegated(delegated);
        settings.clients.of_identity(&identity)
    });
    let facts = query_log::QueryFacts {
        client: Some(ctx.client_ip()),
        client_group: client.map(|client| settings.group_of(client).name.clone()),
        client_name: client.map(|client| {
            settings
                .clients
                .name(client)
                .cloned()
                .unwrap_or_else(tadoru_core::ClientName::fallback)
        }),
        via: ctx
            .client_address()
            .filter(|_| !matches!(ctx.relays(), crate::Relays::UnixSocket { .. }))
            .map(|_| ctx.client().ip()),
        // Borrowed: the constructor writes it out only for a row that keeps names.
        name: update.map(|update| update.zone().name.borrowed()),
        kind: query_log::Kind::Update,
        // The transport of the update, as for a question, and no AA bit: the answer to an
        // update carries none.
        transport: Some(ctx.transport()),
        authoritative: Some(false),
        ..query_log::QueryFacts::new(
            0,
            Some(RecordType::SOA),
            Rcode::NOERROR,
            query_log::Source::Local,
        )
    };
    query_log::QueryRow::new(facts, settings.privacy)
}

/// `row` with the time from `received_at` to now, and the code and the codes of its answer.
fn answered(
    row: query_log::QueryRow,
    received_at: std::time::Instant,
    rcode: Rcode,
    extended_errors: Vec<InfoCode>,
) -> query_log::QueryRow {
    let waited = received_at.elapsed();
    let arrived =
        crate::unix_millis().saturating_sub(i64::try_from(waited.as_millis()).unwrap_or(0));
    row.with_answer(arrived, rcode, waited, extended_errors)
}

/// Whether `query` is an update: a request whose header reads and carries opcode 5. A response
/// is no request, and the query path drops it.
pub(crate) fn is_update(query: &[u8]) -> bool {
    Header::parse(query)
        .is_ok_and(|header| !header.is_response() && header.flags.opcode() == Opcode::UPDATE)
}

/// The flags of every answer to an update: QR and opcode 5. The other bits of an update are the
/// Z field, which a server ignores and sends as zero (RFC 2136 section 2.2). Review found the RD
/// and CD bits of the update copied.
fn flags() -> Flags {
    Flags::query(Opcode::UPDATE).with_kind(MessageKind::Response)
}

/// Write the response to an update, and return its code.
///
/// The response holds the header and the zone section, with the code and nothing else. RFC 2136
/// section 3.8 also lets a server copy every section back, which this server never does, so an
/// answer never grows with the update. An update that did not read gets the header alone. A
/// response carries an OPT record where the update did, with code 18 for a refusal by the policy
/// over a connection. Over UDP the code goes without it, as the refusal of recursion does, because
/// the source of a datagram can be forged. For the same reason an answer over UDP is never longer
/// than the update: a zone section whose name points into the header reads longer than it was
/// written, and then the answer goes without the zone section, with its OPT record where it has
/// one. Review found an update of 18 bytes answered with 27. The REFUSED of a frozen zone carries
/// code 18 with the text [`FROZEN`] by the same rule, whether the query path or the command applier
/// refused it ([`UpdateExtended::Frozen`]). The answer goes through the writer of every
/// other answer, so it keeps the budget and the padding.
pub(crate) fn write(
    query: &[u8],
    update: Option<&Update<'_>>,
    verdict: Verdict,
    ctx: &crate::QueryContext,
    out: &mut Vec<u8>,
    meters: &crate::meters::Table,
) -> Rcode {
    out.clear();
    let Some(update) = update else {
        out.extend_from_slice(&header_only(query, verdict.rcode()));
        return verdict.rcode();
    };
    // The update as a query, for the budget and the padding, which read the zone section and the
    // OPT record alone.
    let mut asked = Message::query(update.id(), Opcode::UPDATE, update.zone().clone());
    asked.edns = update.edns().cloned();
    let mut response = Message::response_to(&asked, ctx.max_udp_payload());
    response.flags = flags();
    // An OPT record of a version this server does not speak is BADVERS, which `response_to` set
    // (RFC 6891 section 6.1.3), and the verdict says nothing then. Review found code 18 beside it.
    if response.rcode() != Rcode::BADVERS {
        response.set_rcode(verdict.rcode());
        let error = match verdict {
            Verdict::Prohibited => Some(ExtendedError::new(InfoCode::PROHIBITED)),
            Verdict::Frozen
            | Verdict::Applied(UpdateAnswer {
                extended: Some(UpdateExtended::Frozen),
                ..
            }) => Some(ExtendedError::new(InfoCode::PROHIBITED).with_text(FROZEN)),
            _ => None,
        };
        if let Some(error) = error.filter(|_| !ctx.transport().is_datagram()) {
            response.edns = response
                .edns
                .take()
                .map(|edns| edns.with_extended_errors(&[error]));
        }
    }
    let budget = match ctx.transport().is_datagram() {
        true => usize::from(asked.effective_payload_size(ctx.max_udp_payload())).min(query.len()),
        false => dns_proto::MAX_MESSAGE_LEN,
    };
    if crate::write_answer(&response, &asked, ctx.transport(), out, budget).is_err() {
        // Without the zone section, and with the OPT record, which holds the upper bits of
        // BADVERS. The update held both, so the two fit where it fit. Review found BADVERS sent
        // as NOERROR by a header alone.
        response.questions.clear();
        if crate::write_answer(&response, &asked, ctx.transport(), out, budget).is_err() {
            // Not reached: the header and the OPT record of the response fit where the update
            // fit. The header alone carries the code of the verdict, because it cannot carry
            // BADVERS.
            out.clear();
            out.extend_from_slice(&header_only(query, verdict.rcode()));
            return verdict.rcode();
        }
    }
    // One count per code that the answer carries, as the query path counts the codes it sends.
    // Review found the update path counting none.
    for code in sent_codes(out) {
        meters.count_extended(code);
    }
    response.rcode()
}

/// The codes of the Extended DNS Errors that the written answer `out` carries, as the client reads
/// them: none where it has no OPT record, as over UDP.
fn sent_codes(out: &[u8]) -> Vec<u16> {
    Message::parse(out)
        .ok()
        .and_then(|message| {
            message.edns.map(|edns| {
                edns.extended_errors()
                    .filter_map(|error| error.ok().map(|error| error.code().value()))
                    .collect()
            })
        })
        .unwrap_or_default()
}

/// A response with nothing in it but a header: the identifier of `query`, the flags of
/// [`flags`], the low four bits of `rcode`, and every count zero. Twelve bytes, never more than
/// the update, whose header holds twelve.
fn header_only(query: &[u8], rcode: Rcode) -> [u8; 12] {
    let mut header = [0u8; 12];
    if let [high, low, ..] = query {
        header[0] = *high;
        header[1] = *low;
    }
    // QR, and opcode 5 in the four bits below it: the flags of [`flags`], whose wire value
    // `dns-proto` keeps to itself.
    header[2] = 0x80 | (5 << 3);
    // The mask leaves four bits, which a byte holds. `try_from` is for the lint of a cast.
    header[3] = u8::try_from(rcode.value() & 0x0f).unwrap_or_default();
    header
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::sync::Arc;
    use std::time::Instant;

    use dns_proto::{Edns, Name, RData, Record, RecordType, Ttl};
    use zone::{NamePattern, UpdatePolicy, UpdateRule, UpdateTypes, Zone, ZoneId};

    use super::*;
    use crate::{DnsService, QueryContext, Relays, Response};

    /// `example.test` and `two.test`, whose policies let `192.0.2.1` change the A records below
    /// their apex over UDP, and `quiet.test`, which has no policy.
    fn zones() -> Arc<Zones> {
        let zone = |apex: &str| {
            let text = format!(
                "$TTL 300\n@ IN SOA ns.{apex}. admin.{apex}. ( 1 3600 600 604800 300 )\n\
                 @ IN NS ns.{apex}.\nns IN A 192.168.1.1\n"
            );
            let id = ZoneId::new(&apex.replace('.', "-")).unwrap();
            Zone::read(id, Name::from_text(apex).unwrap(), &text).unwrap()
        };
        let rule = UpdateRule::new(
            vec![dns_proto::IpNet::parse("192.0.2.1").unwrap()],
            vec![NamePattern::parse("*.example.test").unwrap()],
            UpdateTypes::Only(vec![RecordType::A]),
            true,
        )
        .unwrap();
        let policy = UpdatePolicy::new(vec![rule]);
        let held = zone("example.test").with_policy(policy.clone());
        let two = zone("two.test").with_policy(policy.and_then(|policy| {
            let rule = policy.rules()[0].clone();
            let names = vec![NamePattern::parse("*.two.test").unwrap()];
            let rule = UpdateRule::new(rule.networks().to_vec(), names, rule.types().clone(), true);
            UpdatePolicy::new(vec![rule.unwrap()])
        }));
        let zones = vec![held, two, zone("quiet.test")];
        Arc::new(Zones::new(zones, zone::Served::Upstream).unwrap())
    }

    /// An update of `zone`, with the type of its zone section and these records in its update
    /// section, and an OPT record where `edns` says so.
    fn update(zone: &str, qtype: RecordType, records: &[Record<'_>], edns: bool) -> Vec<u8> {
        let mut out = vec![0x12, 0x34, 0x28, 0x00, 0x00, 0x01, 0x00, 0x00];
        out.extend_from_slice(&u16::try_from(records.len()).unwrap().to_be_bytes());
        out.extend_from_slice(&u16::from(edns).to_be_bytes());
        Name::from_text(zone).unwrap().write(&mut out);
        out.extend_from_slice(&qtype.value().to_be_bytes());
        out.extend_from_slice(&[0x00, 0x01]);
        for record in records {
            record.write(&mut out).unwrap();
        }
        if edns {
            out.extend_from_slice(&[0x00, 0x00, 0x29, 0x04, 0xd0, 0, 0, 0, 0, 0, 0]);
        }
        out
    }

    fn add(owner: &str, rdata: RData<'static>) -> Record<'static> {
        let ttl = Ttl::new(300).unwrap();
        Record::new(Name::from_text(owner).unwrap(), Class::IN, ttl, rdata)
    }

    fn address() -> RData<'static> {
        RData::A("192.0.2.77".parse().unwrap())
    }

    fn context(client: &str, transport: Transport) -> QueryContext {
        QueryContext {
            client: crate::tests::peer(format!("{client}:53535").parse().unwrap()),
            arrived_on: "192.0.2.53:53".parse().unwrap(),
            transport,
            max_udp_payload: Edns::DEFAULT_PAYLOAD_SIZE,
            received_at: Instant::now(),
            client_address: None,
            relays: Relays::PLAIN,
            gate: None,
        }
    }

    /// The bytes of the response to `query` under `ctx`.
    async fn bytes(query: &[u8], ctx: QueryContext) -> Vec<u8> {
        let service = DnsService::new()
            .with_zones(zones())
            .open_to_every_address();
        let mut out = Vec::new();
        let response = service.handle(query, ctx, &mut out).await;
        assert_eq!(response, Response::Answered);
        out
    }

    /// The response to `query` under `ctx`, read back, with the codes of its Extended DNS Errors.
    async fn ask_with(query: &[u8], ctx: QueryContext) -> (Message<'static>, Vec<u16>) {
        let out = bytes(query, ctx).await;
        let message = Message::parse(&out).unwrap().into_owned();
        let codes = message.edns.as_ref().map_or_else(Vec::new, |edns| {
            edns.extended_errors()
                .map(|error| error.unwrap().code().value())
                .collect()
        });
        (message, codes)
    }

    /// The response to `query` from `client` over `transport`.
    async fn ask(query: &[u8], client: &str, transport: Transport) -> (Message<'static>, Vec<u16>) {
        ask_with(query, context(client, transport)).await
    }

    /// An update with one prerequisite that breaks its format: a lifetime that is not zero.
    fn broken(zone: &str) -> Vec<u8> {
        let mut query = update(zone, RecordType::SOA, &[], false);
        query[7] = 1;
        Name::from_text(&format!("x.{zone}"))
            .unwrap()
            .write(&mut query);
        query.extend_from_slice(&[0x00, 0x01, 0x00, 0x01, 0, 0, 0, 1, 0, 4, 192, 0, 2, 1]);
        query
    }

    /// An update that the policy covers passes every check. A service with no channel of updates
    /// answers it NOTIMP. The response is the header and the zone section, with QR and
    /// opcode 5 and no other flag, though the update set the reserved bits of RD and CD.
    #[tokio::test]
    async fn an_update_inside_the_policy_passes_the_branch() {
        let mut query = update(
            "example.test",
            RecordType::SOA,
            &[add("laptop.example.test", address())],
            false,
        );
        query[2] |= 0x01;
        query[3] |= 0x10;
        for transport in [Transport::Udp, Transport::Tcp] {
            let out = bytes(&query, context("192.0.2.1", transport)).await;
            assert_eq!(&out[2..4], &[0xa8, 0x04], "{transport:?}");
            let message = Message::parse(&out).unwrap();
            assert_eq!(message.rcode(), Rcode::NOTIMP, "{transport:?}");
            assert_eq!(message.id, 0x1234);
            assert_eq!(message.questions.len(), 1);
            assert_eq!(
                message.questions[0].name,
                Name::from_text("example.test").unwrap()
            );
            assert!(message.answers.is_empty() && message.authorities.is_empty());
            assert!(
                message.edns.is_none(),
                "no OPT record where the update had none"
            );
        }
    }

    /// The sender is the client that a trusted proxy named, where one did.
    #[tokio::test]
    async fn the_sender_is_the_client_of_the_query() {
        let query = update(
            "example.test",
            RecordType::SOA,
            &[add("laptop.example.test", address())],
            true,
        );
        let mut ctx = context("198.51.100.7", Transport::Tcp);
        ctx.client_address = Some("192.0.2.1".parse().unwrap());
        let (message, _) = ask_with(&query, ctx).await;
        assert_eq!(message.rcode(), Rcode::NOTIMP);
        assert!(
            message.edns.is_some(),
            "an OPT record where the update had one"
        );
    }

    /// A deletion of class ANY carries no data, which `Message::parse` refuses. The branch reads
    /// it before that parse, so it is answered.
    #[tokio::test]
    async fn a_deletion_of_class_any_is_answered() {
        let mut query = update("example.test", RecordType::SOA, &[], false);
        query[9] = 1;
        Name::from_text("laptop.example.test")
            .unwrap()
            .write(&mut query);
        query.extend_from_slice(&[0x00, 0x01, 0x00, 0xff, 0, 0, 0, 0, 0, 0]);
        let (message, _) = ask(&query, "192.0.2.1", Transport::Udp).await;
        assert_eq!(message.rcode(), Rcode::NOTIMP);
    }

    /// An update from a sender that a rule names, outside the policy, is REFUSED with code 18
    /// over a connection, and without it over UDP. An update over DNS over HTTPS is refused the
    /// same way.
    #[tokio::test]
    async fn a_refusal_by_the_policy_names_itself_over_a_connection() {
        let text = add(
            "laptop.example.test",
            RData::Txt(dns_proto::TxtData::new(b"\x01x").unwrap()),
        );
        let outside = update("example.test", RecordType::SOA, &[text], true);
        let (message, codes) = ask(&outside, "192.0.2.1", Transport::Tcp).await;
        assert_eq!((message.rcode(), codes), (Rcode::REFUSED, vec![18]));
        let (message, codes) = ask(&outside, "192.0.2.1", Transport::Udp).await;
        assert_eq!((message.rcode(), codes), (Rcode::REFUSED, vec![]));
        assert!(message.edns.is_some(), "the OPT record without the code");

        let inside = update(
            "example.test",
            RecordType::SOA,
            &[add("laptop.example.test", address())],
            true,
        );
        let (message, codes) = ask(&inside, "192.0.2.1", Transport::Https).await;
        assert_eq!(
            (message.rcode(), codes),
            (Rcode::REFUSED, vec![18]),
            "DNS over HTTPS"
        );
    }

    /// A sender that no rule of the zone names learns nothing: a held apex, a zone without a
    /// policy, a name below a held apex and a name of no zone all get REFUSED without a code.
    /// NOTAUTH goes to a sender that a rule of the covering zone names.
    #[tokio::test]
    async fn a_stranger_learns_no_zone() {
        let inside = update(
            "example.test",
            RecordType::SOA,
            &[add("laptop.example.test", address())],
            true,
        );
        let below = update("sub.example.test", RecordType::SOA, &[], true);
        let quiet = update("quiet.test", RecordType::SOA, &[], true);
        let elsewhere = update("other.test", RecordType::SOA, &[], true);
        for query in [&inside, &below, &quiet, &elsewhere] {
            let (message, codes) = ask(query, "198.51.100.7", Transport::Tcp).await;
            assert_eq!((message.rcode(), codes), (Rcode::REFUSED, vec![]));
            let (message, codes) = ask(query, "192.0.2.1", Transport::Tcp).await;
            let expected = match query {
                query if query == &inside => (Rcode::NOTIMP, vec![]),
                query if query == &below => (Rcode::NOTAUTH, vec![]),
                _ => (Rcode::REFUSED, vec![]),
            };
            assert_eq!((message.rcode(), codes), expected);
        }
    }

    /// A sender outside `query_from` is a stranger, whatever the rules of the zone say: REFUSED
    /// with no code at the apex and below it, for an update that the policy lets in, one that it
    /// refuses, and one that does not read. So it learns no NOTAUTH, no code 18 and no result of a
    /// prerequisite. The same sender inside the list gets each of the answers of a named sender.
    #[tokio::test]
    async fn a_sender_outside_query_from_is_a_stranger() {
        let inside = update(
            "example.test",
            RecordType::SOA,
            &[add("laptop.example.test", address())],
            true,
        );
        let text = add(
            "laptop.example.test",
            RData::Txt(dns_proto::TxtData::new(b"\x01x").unwrap()),
        );
        let outside_policy = update("example.test", RecordType::SOA, &[text], true);
        let below = update("sub.example.test", RecordType::SOA, &[], true);
        let unread = broken("example.test");
        for (list, named) in [("198.51.100.0/24", false), ("192.0.2.0/24", true)] {
            let service = DnsService::new()
                .with_zones(zones())
                .open_to_every_address();
            let settings = crate::Settings {
                zone_query_from: vec![dns_proto::IpNet::parse(list).unwrap()],
                ..service.inner.policy.load().settings.clone()
            };
            let service = service.built_with(settings);
            let mut answers = Vec::new();
            for query in [&inside, &outside_policy, &below, &unread] {
                let mut out = Vec::new();
                service
                    .handle(query, context("192.0.2.1", Transport::Tcp), &mut out)
                    .await;
                let message = Message::parse(&out).unwrap();
                let codes: Vec<u16> = message.edns.as_ref().map_or_else(Vec::new, |edns| {
                    edns.extended_errors()
                        .map(|error| error.unwrap().code().value())
                        .collect()
                });
                answers.push((message.rcode(), codes));
            }
            let expected = match named {
                false => vec![(Rcode::REFUSED, vec![]); 4],
                true => vec![
                    (Rcode::NOTIMP, vec![]),
                    (Rcode::REFUSED, vec![18]),
                    (Rcode::NOTAUTH, vec![]),
                    (Rcode::FORMERR, vec![]),
                ],
            };
            assert_eq!(answers, expected, "{list}");
        }
    }

    /// The default of `query_from` holds the private ranges alone, so the sender 192.0.2.1, which
    /// the rule of the zone names, is a stranger to a zone that writes no list: REFUSED. The same
    /// zone with its own list of every address takes the update, and so does a reload that writes
    /// every address in `[zones]`. Break: the world as the default.
    #[tokio::test]
    async fn the_default_of_query_from_refuses_a_public_sender_and_a_list_lets_it_in() {
        let inside = update(
            "example.test",
            RecordType::SOA,
            &[add("laptop.example.test", address())],
            true,
        );
        let world = vec![
            dns_proto::IpNet::parse("0.0.0.0/0").unwrap(),
            dns_proto::IpNet::parse("::/0").unwrap(),
        ];
        let ask = |service: &DnsService| {
            let service = service.clone();
            let inside = inside.clone();
            async move {
                let mut out = Vec::new();
                service
                    .handle(&inside, context("192.0.2.1", Transport::Tcp), &mut out)
                    .await;
                Message::parse(&out).unwrap().rcode()
            }
        };
        let service = DnsService::new().with_zones(zones());
        assert_eq!(ask(&service).await, Rcode::REFUSED, "the default");
        let own: Vec<Zone> = zones()
            .iter()
            .filter(|zone| zone.origin() == zone::Origin::Operator)
            .map(|zone| {
                zone.clone()
                    .with_overrides(zone::Overrides::new(None, None, Some(world.clone())))
            })
            .collect();
        let listed = DnsService::new()
            .with_zones(Arc::new(Zones::new(own, zone::Served::Upstream).unwrap()));
        assert_eq!(ask(&listed).await, Rcode::NOTIMP, "the list of the zone");
        let running = service.settings();
        service.reload(
            tadoru_core::Revision::new(2),
            crate::Settings {
                zone_query_from: world,
                ..running
            },
        );
        assert_eq!(ask(&service).await, Rcode::NOTIMP, "the list of [zones]");
    }

    /// A frozen zone answers a stranger as every other zone does: a sender outside `query_from`,
    /// and a sender inside it that no rule names, get REFUSED with no code for an update that the
    /// policy lets in, one that it refuses, a name below the apex and an update that does not
    /// read, so neither learns that the zone is frozen, or that it is there. The bytes are those
    /// that the same zone answers unfrozen, and at the apex those of a name of no zone. The named
    /// sender gets code 18 with the text `zone frozen` for the freeze, code 18 with no text for the
    /// policy, NOTAUTH and FORMERR. None of them reaches the applier: this service has no channel,
    /// which answers NOTIMP.
    #[tokio::test]
    async fn a_stranger_to_a_frozen_zone_gets_the_refused_of_a_stranger() {
        let inside = update(
            "example.test",
            RecordType::SOA,
            &[add("laptop.example.test", address())],
            true,
        );
        let text = add(
            "laptop.example.test",
            RData::Txt(dns_proto::TxtData::new(b"\x01x").unwrap()),
        );
        let outside_policy = update("example.test", RecordType::SOA, &[text], true);
        let below = update("sub.example.test", RecordType::SOA, &[], true);
        let unread = broken("example.test");
        // A name of no zone, of the same length as the apex, so the answers are byte for byte.
        let nowhere = update(
            "exampl.tests",
            RecordType::SOA,
            &[add("laptop.exampl.tests", address())],
            true,
        );
        let answer = |zones: Arc<Zones>,
                      list: &'static str,
                      sender: &'static str,
                      query: Vec<u8>| async move {
            let service = DnsService::new().with_zones(zones).open_to_every_address();
            let settings = crate::Settings {
                zone_query_from: vec![dns_proto::IpNet::parse(list).unwrap()],
                ..service.inner.policy.load().settings.clone()
            };
            let service = service.built_with(settings);
            let mut out = Vec::new();
            service
                .handle(&query, context(sender, Transport::Tcp), &mut out)
                .await;
            out
        };
        let read = |out: &[u8]| {
            let message = Message::parse(out).unwrap();
            let errors: Vec<(u16, String)> = message.edns.as_ref().map_or_else(Vec::new, |edns| {
                edns.extended_errors()
                    .map(|error| {
                        let error = error.unwrap();
                        (error.code().value(), error.text().to_owned())
                    })
                    .collect()
            });
            (message.rcode(), errors)
        };
        let queries = [&inside, &outside_policy, &below, &unread];
        let mut named = Vec::new();
        for query in queries {
            named.push(read(
                &answer(frozen(), "192.0.2.0/24", "192.0.2.1", query.clone()).await,
            ));
        }
        assert_eq!(
            named,
            [
                (Rcode::REFUSED, vec![(18, String::from("zone frozen"))]),
                (Rcode::REFUSED, vec![(18, String::new())]),
                (Rcode::NOTAUTH, vec![]),
                (Rcode::FORMERR, vec![]),
            ]
        );
        for (list, sender) in [
            ("192.0.2.0/24", "192.0.2.2"),
            ("198.51.100.0/24", "192.0.2.1"),
        ] {
            for query in queries {
                let held = answer(frozen(), list, sender, query.clone()).await;
                assert_eq!(read(&held), (Rcode::REFUSED, vec![]), "{list} {sender}");
                let thawed = answer(zones(), list, sender, query.clone()).await;
                assert_eq!(held, thawed, "{list} {sender}: the freeze shows");
            }
            let at_apex = answer(frozen(), list, sender, inside.clone()).await;
            let mut no_zone = answer(frozen(), list, sender, nowhere.clone()).await;
            // The same message for a name outside every zone, with the zone section of its own.
            let section = Header::LEN..Header::LEN + "example.test".len() + 2;
            no_zone[section.clone()].copy_from_slice(&at_apex[section]);
            assert_eq!(at_apex, no_zone, "{list} {sender}: the zone shows");
        }
    }

    /// A claimed client in the IPv4-mapped form is that IPv4 address to `query_from`, for a
    /// question and for an update alike: inside the list, it gets the answer and the answers of a
    /// named sender, and outside it the REFUSED of a stranger for both. Review found the question
    /// read with the address as it came, and the update with it canonical. The claim is written
    /// straight into the field, as a caller without the builder can, from a relay outside the list.
    /// A peer can no longer be in that form (`PeerAddress`).
    #[tokio::test]
    async fn a_mapped_address_is_read_as_its_ipv4_address_by_query_from() {
        let question = {
            let mut asked = Message::query(
                7,
                Opcode::QUERY,
                Question {
                    name: Name::from_text("ns.example.test").unwrap(),
                    qtype: RecordType::A,
                    qclass: Class::IN,
                },
            );
            asked.flags = asked.flags.with_recursion_desired(false);
            let mut out = Vec::new();
            asked.write(&mut out).unwrap();
            out
        };
        let below = update("sub.example.test", RecordType::SOA, &[], true);
        let service = DnsService::new()
            .with_zones(zones())
            .open_to_every_address();
        let settings = crate::Settings {
            zone_query_from: vec![dns_proto::IpNet::parse("192.0.2.0/24").unwrap()],
            ..service.inner.policy.load().settings.clone()
        };
        let service = service.built_with(settings);
        let context = |client: &str, transport| QueryContext {
            client_address: Some(client.parse().unwrap()),
            ..context("203.0.113.9", transport)
        };
        for (client, asked, updated) in [
            ("::ffff:192.0.2.1", Rcode::NOERROR, Rcode::NOTAUTH),
            ("::ffff:198.51.100.7", Rcode::REFUSED, Rcode::REFUSED),
        ] {
            let mut out = Vec::new();
            service
                .handle(&question, context(client, Transport::Tcp), &mut out)
                .await;
            let answered = Message::parse(&out).unwrap();
            assert_eq!(answered.rcode(), asked, "{client}: the question");
            assert_eq!(
                answered.answers.is_empty(),
                asked == Rcode::REFUSED,
                "{client}"
            );
            let mut out = Vec::new();
            service
                .handle(&below, context(client, Transport::Tcp), &mut out)
                .await;
            assert_eq!(
                Message::parse(&out).unwrap().rcode(),
                updated,
                "{client}: the update"
            );
        }
    }

    /// The list of the zone's `zone.toml` decides an update ahead of `[zones]`: a sender that the
    /// open table and a rule both name is a stranger to a zone whose own list leaves it out, and
    /// gets the answers of a named sender from a zone whose own list holds it.
    #[tokio::test]
    async fn the_list_of_a_zone_decides_an_update() {
        let inside = update(
            "example.test",
            RecordType::SOA,
            &[add("laptop.example.test", address())],
            true,
        );
        let below = update("sub.example.test", RecordType::SOA, &[], true);
        for (list, expected) in [
            ("198.51.100.0/24", [Rcode::REFUSED, Rcode::REFUSED]),
            ("192.0.2.0/24", [Rcode::NOTIMP, Rcode::NOTAUTH]),
        ] {
            let listed: Vec<Zone> = zones()
                .iter()
                .map(|zone| {
                    let zone = zone.clone();
                    match zone.apex() == &Name::from_text("example.test").unwrap() {
                        true => zone.with_overrides(zone::Overrides::new(
                            None,
                            None,
                            Some(vec![dns_proto::IpNet::parse(list).unwrap()]),
                        )),
                        false => zone,
                    }
                })
                .filter(|zone| zone.origin() == Origin::Operator)
                .collect();
            let service = DnsService::new().with_zones(Arc::new(
                Zones::new(listed, zone::Served::Upstream).unwrap(),
            ));
            for (query, rcode) in [&inside, &below].into_iter().zip(expected) {
                let mut out = Vec::new();
                service
                    .handle(query, context("192.0.2.1", Transport::Tcp), &mut out)
                    .await;
                let message = Message::parse(&out).unwrap();
                assert_eq!(message.rcode(), rcode, "{list}");
                assert!(
                    message
                        .edns
                        .as_ref()
                        .is_none_or(|edns| edns.extended_errors().next().is_none()),
                    "{list}: a code went with the answer"
                );
            }
        }
    }

    /// The zone decides before the format of a later record: a stranger gets the REFUSED of a
    /// name outside every zone, a sender named below a held apex NOTAUTH, and a sender named at
    /// it FORMERR (RFC 2136 section 3.1.1).
    #[tokio::test]
    async fn the_zone_decides_before_the_records() {
        let cases = [
            ("example.test", "192.0.2.1", Rcode::FORMERR),
            ("example.test", "198.51.100.7", Rcode::REFUSED),
            ("sub.example.test", "192.0.2.1", Rcode::NOTAUTH),
            ("other.test", "192.0.2.1", Rcode::REFUSED),
        ];
        for (zone, client, rcode) in cases {
            let out = bytes(&broken(zone), context(client, Transport::Udp)).await;
            assert_eq!(out.len(), 12, "the header alone, {zone} from {client}");
            assert_eq!(
                &out[..4],
                &[0x12, 0x34, 0xa8, u8::try_from(rcode.value()).unwrap()]
            );
        }
    }

    /// An OPT record of version 1 gets BADVERS, before the policy has a say, and without code 18.
    #[tokio::test]
    async fn an_unknown_edns_version_is_badvers() {
        let text = add(
            "laptop.example.test",
            RData::Txt(dns_proto::TxtData::new(b"\x01x").unwrap()),
        );
        let mut query = update("example.test", RecordType::SOA, &[text], true);
        let version = query.len() - 5;
        query[version] = 1;
        for transport in [Transport::Udp, Transport::Tcp] {
            let (message, codes) = ask(&query, "192.0.2.1", transport).await;
            assert_eq!((message.rcode(), codes), (Rcode::BADVERS, vec![]));
        }
    }

    /// A zone section of another type is FORMERR, and one of class ANY or NONE names no zone and
    /// is REFUSED. Both answer with the header alone and the identifier of the update. A zone
    /// section of class CH reads and names no zone of this server.
    #[tokio::test]
    async fn a_zone_section_that_does_not_read_gets_the_header_alone() {
        let typed = update("example.test", RecordType::A, &[], false);
        let out = bytes(&typed, context("192.0.2.1", Transport::Udp)).await;
        assert_eq!(out, [0x12, 0x34, 0xa8, 0x01, 0, 0, 0, 0, 0, 0, 0, 0]);

        for (class, rcode) in [
            ([0x00, 0xff], 0x05),
            ([0x00, 0xfe], 0x05),
            ([0x00, 0x03], 0x05),
        ] {
            let mut query = update("example.test", RecordType::SOA, &[], false);
            let at = query.len() - 2;
            query[at..].copy_from_slice(&class);
            let out = bytes(&query, context("192.0.2.1", Transport::Udp)).await;
            assert_eq!(&out[..4], &[0x12, 0x34, 0xa8, rcode], "{class:?}");
        }
    }

    /// A zone name that points into the header reads longer than it was written. Over UDP the
    /// answer is never longer than the update, so it goes without the zone section, and keeps the
    /// OPT record that carries BADVERS. Review found an update of 18 bytes answered with 27, and
    /// then BADVERS sent as NOERROR.
    #[tokio::test]
    async fn an_answer_over_udp_never_outgrows_the_update() {
        let mut query = vec![
            0x09, 0x41, 0x28, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xc0, 0x00,
            0x00, 0x06, 0x00, 0x01,
        ];
        assert!(
            Update::parse(&query).is_ok(),
            "a name that points into the header"
        );
        let out = bytes(&query, context("192.0.2.1", Transport::Udp)).await;
        assert!(
            out.len() <= query.len(),
            "{} bytes to {}",
            out.len(),
            query.len()
        );
        assert_eq!(&out[..4], &[0x09, 0x41, 0xa8, 0x05]);

        query[11] = 1;
        query.extend_from_slice(&[0x00, 0x00, 0x29, 0x04, 0xd0, 0x00, 0x01, 0, 0, 0, 0]);
        let out = bytes(&query, context("192.0.2.1", Transport::Udp)).await;
        assert!(
            out.len() <= query.len(),
            "{} bytes to {}",
            out.len(),
            query.len()
        );
        let message = Message::parse(&out).unwrap();
        assert_eq!(message.rcode(), Rcode::BADVERS);
        assert!(message.questions.is_empty());
    }

    /// The answer of an UPDATE over UDP offers `edns_answer_payload` in its OPT record, under the
    /// cap of the listener, as every answer does.
    #[tokio::test]
    async fn the_answer_of_an_update_offers_the_setting() {
        let service = DnsService::new()
            .with_zones(zones())
            .open_to_every_address();
        let running = service.settings();
        service.reload(
            tadoru_core::Revision::new(1),
            crate::Settings {
                edns_answer_payload: 1400,
                ..running
            },
        );
        let query = update("example.test", RecordType::SOA, &[], true);
        let ctx = QueryContext {
            max_udp_payload: 4096,
            ..context("192.0.2.1", Transport::Udp)
        };
        let mut out = Vec::new();
        assert_eq!(
            service.handle(&query, ctx, &mut out).await,
            Response::Answered
        );
        let message = Message::parse(&out).unwrap();
        assert_eq!(message.edns.map(|edns| edns.payload_size), Some(1400));
    }

    /// A response with opcode 5 is no request, and the query path drops it.
    #[tokio::test]
    async fn a_response_with_opcode_five_is_dropped() {
        let mut query = update("example.test", RecordType::SOA, &[], false);
        query[2] |= 0x80;
        assert!(!is_update(&query));
        let service = DnsService::new()
            .with_zones(zones())
            .open_to_every_address();
        let mut out = Vec::new();
        let ctx = context("192.0.2.1", Transport::Udp);
        assert_eq!(service.handle(&query, ctx, &mut out).await, Response::Drop);
    }

    /// The answer of an applier that applied the update, with `rcode`.
    fn reply_of(rcode: Rcode) -> UpdateAnswer {
        UpdateAnswer {
            rcode,
            result: UpdateResult::Applied,
            extended: None,
        }
    }

    /// A service of [`zones`] whose updates go to the returned receiver.
    fn served() -> (DnsService, mpsc::UnboundedReceiver<UpdateRequest>) {
        let (channel, requests) = mpsc::unbounded_channel();
        let service = DnsService::new()
            .with_zones(zones())
            .open_to_every_address()
            .with_updates(channel);
        (service, requests)
    }

    /// An add of an address below the apex of `zone`, which the policy lets `192.0.2.1` make.
    fn inside(zone: &str) -> Vec<u8> {
        let owner = format!("laptop.{zone}");
        update(zone, RecordType::SOA, &[add(&owner, address())], false)
    }

    /// The code of the answer to `query` from `192.0.2.1` over TCP, in a task of its own.
    fn spawn(service: &DnsService, query: Vec<u8>) -> tokio::task::JoinHandle<Rcode> {
        let service = service.clone();
        tokio::spawn(async move {
            let mut out = Vec::new();
            let ctx = context("192.0.2.1", Transport::Tcp);
            service.handle(&query, ctx, &mut out).await;
            Message::parse(&out).unwrap().rcode()
        })
    }

    /// An update of a zone turned off below a zone that answers, whose rule names the sender, is
    /// REFUSED, whether it reads or not, as the update of a name outside every zone. The zone above
    /// does not read it as a name below its own apex.
    #[tokio::test]
    async fn an_update_of_a_zone_turned_off_below_a_zone_that_answers_is_refused() {
        let rule = |names: &str| {
            UpdatePolicy::new(vec![
                UpdateRule::new(
                    vec![dns_proto::IpNet::parse("192.0.2.1").unwrap()],
                    vec![NamePattern::parse(names).unwrap()],
                    UpdateTypes::Only(vec![RecordType::A]),
                    true,
                )
                .unwrap(),
            ])
        };
        let zone = |id: &str, apex: &str| {
            let text = format!(
                "$TTL 300\n@ IN SOA ns.{apex}. admin.{apex}. ( 1 3600 600 604800 300 )\n\
                 @ IN NS ns.{apex}.\nns IN A 192.168.1.1\n"
            );
            Zone::read(
                ZoneId::new(id).unwrap(),
                Name::from_text(apex).unwrap(),
                &text,
            )
            .unwrap()
        };
        let parent = zone("example-test", "example.test").with_policy(rule("*.example.test"));
        let child = zone("lab-example-test", "lab.example.test")
            .with_policy(rule("*.lab.example.test"))
            .with_enabled(false);
        let zones = Arc::new(Zones::new(vec![parent, child], zone::Served::Upstream).unwrap());
        let (channel, mut requests) = mpsc::unbounded_channel();
        let service = DnsService::new()
            .with_zones(zones)
            .open_to_every_address()
            .with_updates(channel);
        for query in [inside("lab.example.test"), broken("lab.example.test")] {
            let mut out = Vec::new();
            let ctx = context("192.0.2.1", Transport::Tcp);
            service.handle(&query, ctx, &mut out).await;
            assert_eq!(out[3] & 0x0f, Rcode::REFUSED.value() as u8, "{out:?}");
        }
        assert!(requests.try_recv().is_err(), "nothing reached the channel");
    }

    /// An update of a zone turned off is the update of a name outside every zone: REFUSED, and it
    /// never reaches the channel, from a sender that the rule of the zone names.
    #[tokio::test]
    async fn an_update_of_a_zone_turned_off_is_refused() {
        let held: Vec<Zone> = zones()
            .iter()
            .filter(|zone| zone.origin() == Origin::Operator)
            .map(|zone| {
                let off = zone.id().as_str() == "example-test";
                zone.clone().with_enabled(!off)
            })
            .collect();
        let zones = Arc::new(Zones::new(held, zone::Served::Upstream).unwrap());
        let (channel, mut requests) = mpsc::unbounded_channel();
        let service = DnsService::new()
            .with_zones(zones)
            .open_to_every_address()
            .with_updates(channel);
        let mut out = Vec::new();
        let ctx = context("192.0.2.1", Transport::Tcp);
        service.handle(&inside("example.test"), ctx, &mut out).await;
        assert_eq!(Message::parse(&out).unwrap().rcode(), Rcode::REFUSED);
        assert!(requests.try_recv().is_err(), "nothing reached the channel");
    }

    /// An update that the policy lets in goes over the channel, and its answer carries the code
    /// that comes back. The request names the zone, the sender and the transport, and owns the
    /// update. A refusal and a BADVERS never reach the channel.
    #[tokio::test]
    async fn an_update_goes_over_the_channel_and_its_code_comes_back() {
        let (service, mut requests) = served();
        let task = spawn(&service, inside("example.test"));
        let request = requests.recv().await.unwrap();
        assert_eq!(request.zone, ZoneId::new("example-test").unwrap());
        assert_eq!(request.sender, "192.0.2.1".parse::<IpAddr>().unwrap());
        assert_eq!(request.transport, Transport::Tcp);
        assert_eq!(request.update.updates().len(), 1);
        assert!(!request.is_abandoned());
        request.reply.send(reply_of(Rcode::YXRRSET));
        assert_eq!(task.await.unwrap(), Rcode::YXRRSET);

        let mut out = Vec::new();
        let ctx = context("198.51.100.7", Transport::Tcp);
        service.handle(&inside("example.test"), ctx, &mut out).await;
        assert_eq!(Message::parse(&out).unwrap().rcode(), Rcode::REFUSED);
        let mut badvers = update(
            "example.test",
            RecordType::SOA,
            &[add("laptop.example.test", address())],
            true,
        );
        let version = badvers.len() - 5;
        badvers[version] = 1;
        let mut out = Vec::new();
        let ctx = context("192.0.2.1", Transport::Tcp);
        service.handle(&badvers, ctx, &mut out).await;
        assert_eq!(Message::parse(&out).unwrap().rcode(), Rcode::BADVERS);
        assert!(requests.try_recv().is_err(), "nothing reached the channel");
    }

    /// An update that nobody answers before the deadline of the query gets SERVFAIL, and its
    /// request then reads as abandoned. So does one whose channel has no receiver.
    #[tokio::test(start_paused = true)]
    async fn the_deadline_answers_servfail() {
        let (service, mut requests) = served();
        assert_eq!(
            spawn(&service, inside("example.test")).await.unwrap(),
            Rcode::SERVFAIL
        );
        let late = requests.recv().await.unwrap();
        assert!(late.is_abandoned());
        drop(requests);
        let started = tokio::time::Instant::now();
        assert_eq!(
            spawn(&service, inside("example.test")).await.unwrap(),
            Rcode::SERVFAIL
        );
        assert_eq!(
            started.elapsed(),
            std::time::Duration::ZERO,
            "no receiver, at once"
        );
    }

    /// The queue of a zone holds 64 updates, counted while their requests live: a query that is
    /// cancelled leaves its request in the queue. The next update of that zone gets SERVFAIL at
    /// once, an update of another zone still goes, and a place comes back when a request is
    /// dropped.
    #[tokio::test(start_paused = true)]
    async fn the_queue_of_a_zone_holds_sixty_four() {
        let (service, mut requests) = served();
        let waiting: Vec<_> = (0..UPDATES_PER_ZONE)
            .map(|_| spawn(&service, inside("example.test")))
            .collect();
        let mut held = Vec::new();
        for _ in 0..UPDATES_PER_ZONE {
            held.push(requests.recv().await.unwrap());
        }
        for task in &waiting {
            task.abort();
        }
        for task in waiting {
            let _ = task.await;
        }

        // The clock of tokio, which stands still here until every task waits.
        let started = tokio::time::Instant::now();
        let full = spawn(&service, inside("example.test")).await.unwrap();
        assert_eq!(full, Rcode::SERVFAIL);
        assert_eq!(started.elapsed(), std::time::Duration::ZERO, "at once");

        let other = spawn(&service, inside("two.test"));
        let request = requests.recv().await.unwrap();
        assert_eq!(request.zone, ZoneId::new("two-test").unwrap());
        request.reply.send(reply_of(Rcode::NOERROR));
        assert_eq!(
            other.await.unwrap(),
            Rcode::NOERROR,
            "another zone still goes"
        );

        drop(held.pop());
        let next = spawn(&service, inside("example.test"));
        let request = requests.recv().await.unwrap();
        request.reply.send(reply_of(Rcode::NOERROR));
        assert_eq!(next.await.unwrap(), Rcode::NOERROR, "the place came back");
    }

    /// `example.test`, where `192.0.2.1` may change the A records below the apex alone, over UDP
    /// where `udp` says so, and `laptop` holds an A record and a TXT record. Stopped where
    /// `stopped` says so, and checked to be.
    fn deleting(udp: bool, stopped: bool) -> Zones {
        let text = "$TTL 300\n@ IN SOA ns.example.test. admin.example.test. ( 1 3600 600 604800 300 )\n\
                    @ IN NS ns.example.test.\nns IN A 192.168.1.1\n\
                    laptop IN A 192.0.2.7\nlaptop IN TXT \"x\"\n";
        let id = ZoneId::new("example-test").unwrap();
        let rule = UpdateRule::new(
            vec![dns_proto::IpNet::parse("192.0.2.1").unwrap()],
            vec![NamePattern::parse("*.example.test").unwrap()],
            UpdateTypes::Only(vec![RecordType::A]),
            udp,
        )
        .unwrap();
        let zone = Zone::read(id.clone(), Name::from_text("example.test").unwrap(), text)
            .unwrap()
            .with_policy(UpdatePolicy::new(vec![rule]));
        let held = Zones::new(vec![zone], zone::Served::Upstream).unwrap();
        if !stopped {
            return held;
        }
        let held = held.with_stopped(&[(id, Arc::from("damaged"))]);
        let apex = Name::from_text("example.test").unwrap();
        assert!(
            held.covering_in(&apex, Origin::Operator)
                .is_some_and(|zone| zone.stopped().is_some()),
            "the stop took"
        );
        held
    }

    /// A deletion of `laptop.example.test`, with an OPT record where `edns` says so.
    fn deletion(edns: bool) -> Vec<u8> {
        let mut query = update("example.test", RecordType::SOA, &[], false);
        query[9] = 1;
        Name::from_text("laptop.example.test")
            .unwrap()
            .write(&mut query);
        query.extend_from_slice(&[0x00, 0xff, 0x00, 0xff, 0, 0, 0, 0, 0, 0]);
        if edns {
            query[11] = 1;
            query.extend_from_slice(&[0x00, 0x00, 0x29, 0x04, 0xd0, 0, 0, 0, 0, 0, 0]);
        }
        query
    }

    /// A deletion of a name by a sender that may change its A records alone. The zone served
    /// refuses it, because the deletion takes the TXT record there. The stopped zone holds no
    /// record, so the policy lets it in, and it gets SERVFAIL rather than reaching the channel. So
    /// the command applier writes no row for it. A refusal that reads no record stays a refusal on
    /// the stopped zone: a stranger, DNS over HTTPS with code 18, and a rule closed to UDP. None of
    /// them reaches the channel.
    #[tokio::test(start_paused = true)]
    async fn a_stopped_zone_answers_after_the_policy() {
        use Transport::{Http3, Https, Tcp, Udp};
        let named = "192.0.2.1";
        let cases = [
            (deleting(true, false), named, Udp, Rcode::REFUSED, vec![]),
            (deleting(true, false), named, Tcp, Rcode::REFUSED, vec![18]),
            (deleting(true, true), named, Udp, Rcode::SERVFAIL, vec![]),
            (deleting(true, true), named, Tcp, Rcode::SERVFAIL, vec![]),
            (
                deleting(true, true),
                "198.51.100.7",
                Tcp,
                Rcode::REFUSED,
                vec![],
            ),
            (deleting(true, true), named, Https, Rcode::REFUSED, vec![18]),
            (deleting(true, true), named, Http3, Rcode::REFUSED, vec![18]),
            (deleting(false, true), named, Udp, Rcode::REFUSED, vec![]),
            (deleting(false, true), named, Tcp, Rcode::SERVFAIL, vec![]),
        ];
        for (zones, client, transport, rcode, codes) in cases {
            let (channel, mut requests) = mpsc::unbounded_channel();
            let service = DnsService::new()
                .open_to_every_address()
                .with_zones(Arc::new(zones))
                .with_updates(channel);
            let mut out = Vec::new();
            service
                .handle(&deletion(true), context(client, transport), &mut out)
                .await;
            let message = Message::parse(&out).unwrap();
            let found: Vec<u16> = message.edns.as_ref().map_or_else(Vec::new, |edns| {
                edns.extended_errors()
                    .map(|error| error.unwrap().code().value())
                    .collect()
            });
            assert_eq!(
                (message.rcode(), found),
                (rcode, codes),
                "{client} over {transport:?}"
            );
            assert!(
                requests.try_recv().is_err(),
                "nothing reached the channel, {client} over {transport:?}"
            );
        }
    }

    /// [`zones`] with `example.test` frozen at serial 1, and checked to be.
    fn frozen() -> Arc<Zones> {
        let freeze = zone::journal::Frozen {
            sequence: 1,
            serial: dns_proto::Serial::new(1),
            since: 0,
        };
        let held = zones().with_frozen(&[(ZoneId::new("example-test").unwrap(), freeze)]);
        let apex = Name::from_text("example.test").unwrap();
        assert!(
            held.covering_in(&apex, Origin::Operator)
                .is_some_and(|zone| zone.frozen() == Some(freeze)),
            "the freeze took"
        );
        Arc::new(held)
    }

    /// The answer to `query` from `client` over `transport`, by a service of `zones` with a
    /// channel: its bytes, its code, the code and the text of each Extended DNS Error, or `None`
    /// with no OPT record, and whether a request reached the channel. Under a paused clock, a
    /// request that reaches it waits for its deadline and gets SERVFAIL.
    async fn answered_by(
        zones: Arc<Zones>,
        query: &[u8],
        client: &str,
        transport: Transport,
    ) -> (Vec<u8>, Rcode, Option<Vec<(u16, String)>>, bool) {
        let (channel, mut requests) = mpsc::unbounded_channel();
        let service = DnsService::new()
            .with_zones(zones)
            .open_to_every_address()
            .with_updates(channel);
        let mut out = Vec::new();
        service
            .handle(query, context(client, transport), &mut out)
            .await;
        let message = Message::parse(&out).unwrap();
        let errors = message.edns.as_ref().map(|edns| {
            edns.extended_errors()
                .map(|error| {
                    let error = error.unwrap();
                    (error.code().value(), error.text().to_owned())
                })
                .collect()
        });
        let rcode = message.rcode();
        (out, rcode, errors, requests.try_recv().is_ok())
    }

    /// An update of a frozen zone that the policy lets in is REFUSED with code 18 and the text
    /// `zone frozen` over a connection, and with no code over UDP or without an OPT record. It
    /// never reaches the channel, its row of the query log holds the code, and it counts as
    /// refused. After the thaw the same update reaches the channel.
    #[tokio::test(start_paused = true)]
    async fn a_frozen_zone_refuses_an_update_with_code_18() {
        let with_edns = update(
            "example.test",
            RecordType::SOA,
            &[add("laptop.example.test", address())],
            true,
        );
        let plain = inside("example.test");
        let text = || Some(vec![(18, String::from(FROZEN))]);
        let cases = [
            (&with_edns, Transport::Tcp, text()),
            (&with_edns, Transport::Tls, text()),
            (&with_edns, Transport::Quic, text()),
            (&with_edns, Transport::Udp, Some(vec![])),
            (&plain, Transport::Tcp, None),
            (&plain, Transport::Udp, None),
        ];
        for (query, transport, errors) in cases {
            let (out, rcode, found, reached) =
                answered_by(frozen(), query, "192.0.2.1", transport).await;
            assert_eq!((rcode, found), (Rcode::REFUSED, errors), "{transport:?}");
            assert!(!reached, "nothing reached the channel, {transport:?}");
            let read = Update::parse(query).unwrap();
            let ctx = context("192.0.2.1", transport);
            let logged = query_log::testing::stored(row(
                Some(&read),
                &out,
                &ctx,
                &crate::Settings::default(),
            ));
            let codes = match transport {
                Transport::Udp => vec![],
                _ if query == &plain => vec![],
                _ => vec![18],
            };
            assert_eq!(
                (logged.rcode, logged.extended_errors),
                (Rcode::REFUSED.value(), Some(codes)),
                "{transport:?}"
            );
        }
        assert_eq!(
            result_of(Verdict::Frozen, Rcode::REFUSED),
            UpdateResult::Refused
        );

        // The thaw publishes the set without the freeze.
        let (_, rcode, _, reached) =
            answered_by(zones(), &with_edns, "192.0.2.1", Transport::Tcp).await;
        assert!(reached, "the thawed zone takes the update again");
        assert_eq!(rcode, Rcode::SERVFAIL, "the deadline, with no applier");
    }

    /// An update that the query path lets in, and that the command applier then refuses because
    /// a freeze came first, carries code 18 and the text `zone frozen` over a connection, as the
    /// refusal before the queue does, and no code over UDP. Its row of the query log holds the
    /// code it was sent with.
    #[tokio::test]
    async fn an_update_that_the_applier_finds_frozen_gets_code_18() {
        let query = update(
            "example.test",
            RecordType::SOA,
            &[add("laptop.example.test", address())],
            true,
        );
        for (transport, errors, codes) in [
            (Transport::Tcp, vec![(18, String::from(FROZEN))], vec![18]),
            (Transport::Tls, vec![(18, String::from(FROZEN))], vec![18]),
            (Transport::Udp, vec![], vec![]),
        ] {
            let (channel, mut requests) = mpsc::unbounded_channel();
            let service = DnsService::new()
                .with_zones(zones())
                .open_to_every_address()
                .with_updates(channel);
            let asked = query.clone();
            let task = tokio::spawn(async move {
                let mut out = Vec::new();
                service
                    .handle(&asked, context("192.0.2.1", transport), &mut out)
                    .await;
                out
            });
            let request: UpdateRequest = requests.recv().await.expect("a request");
            request.reply.send(UpdateAnswer {
                rcode: Rcode::REFUSED,
                result: UpdateResult::Refused,
                extended: Some(UpdateExtended::Frozen),
            });
            let out = task.await.unwrap();
            let message = Message::parse(&out).unwrap();
            assert_eq!(message.rcode(), Rcode::REFUSED, "{transport:?}");
            let found: Vec<(u16, String)> = message
                .edns
                .as_ref()
                .expect("an OPT record")
                .extended_errors()
                .map(|error| {
                    let error = error.unwrap();
                    (error.code().value(), error.text().to_owned())
                })
                .collect();
            assert_eq!(found, errors, "{transport:?}");
            let read = Update::parse(&query).unwrap();
            let ctx = context("192.0.2.1", transport);
            let logged = query_log::testing::stored(row(
                Some(&read),
                &out,
                &ctx,
                &crate::Settings::default(),
            ));
            assert_eq!(logged.extended_errors, Some(codes), "{transport:?}");
        }
    }

    /// The queue of a zone that a freeze has closed takes no update: the query path refuses it as
    /// an update of a frozen zone, REFUSED and refused, with the code 18 of a frozen zone, and the
    /// count of the zone stays where it was. An update of another zone takes its place. Once the
    /// freeze opens the queue again, the zone takes a place too.
    #[tokio::test]
    async fn a_closed_queue_refuses_an_update_as_frozen() {
        let (channel, mut requests) = mpsc::unbounded_channel();
        let updates = Updates::new(channel);
        let queue = updates.queue();
        let zone = ZoneId::new("example-test").unwrap();
        let other = ZoneId::new("other-test").unwrap();
        let update = Update::parse(&inside("example.test")).unwrap().into_owned();
        let sender: IpAddr = "192.0.2.1".parse().unwrap();
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
        queue.close(&zone);
        let asked = updates
            .ask(
                zone.clone(),
                update.clone(),
                sender,
                Transport::Tcp,
                deadline,
                None,
            )
            .await;
        assert_eq!(asked, Asked::now(UpdateAnswer::frozen()));
        assert_eq!(queue.waiting(&zone), 0);
        assert!(requests.try_recv().is_err(), "nothing reached the channel");
        // Another zone takes its place while the first is closed.
        let asking = tokio::spawn({
            let updates = updates.clone();
            let update = update.clone();
            async move {
                updates
                    .ask(other, update, sender, Transport::Tcp, deadline, None)
                    .await
            }
        });
        let request = requests.recv().await.expect("a request of the other zone");
        request.reply.send(reply_of(Rcode::NOERROR));
        assert_eq!(asking.await.unwrap().answer.rcode, Rcode::NOERROR);
        queue.open(&zone);
        let asking = tokio::spawn(async move {
            updates
                .ask(zone, update, sender, Transport::Tcp, deadline, None)
                .await
        });
        let request = requests
            .recv()
            .await
            .expect("a request once the queue is open");
        assert_eq!(queue.waiting(&request.zone), 1);
        request.reply.send(reply_of(Rcode::NOERROR));
        assert_eq!(asking.await.unwrap().answer.rcode, Rcode::NOERROR);
    }

    /// The latest deadline of a zone is that of the update in its queue that came with the latest,
    /// whichever came first, and the zone has none once its queue is empty. Another zone keeps its
    /// own. Review found the freeze waiting by another deadline.
    #[test]
    fn the_queue_keeps_the_latest_deadline_of_a_zone() {
        let queue = UpdateQueue::default();
        let zone = ZoneId::new("example-test").unwrap();
        let other = ZoneId::new("other-test").unwrap();
        let update = Update::parse(&inside("example.test")).unwrap().into_owned();
        let sender: IpAddr = "192.0.2.1".parse().unwrap();
        let now = tokio::time::Instant::now();
        let later = now + std::time::Duration::from_secs(10);
        let sooner = now + std::time::Duration::from_secs(1);
        let ask = |zone: &ZoneId, deadline| {
            queue
                .request(
                    zone.clone(),
                    update.clone(),
                    sender,
                    Transport::Tcp,
                    deadline,
                )
                .unwrap()
        };
        let short = ask(&zone, sooner);
        let long = ask(&zone, later);
        let elsewhere = ask(&other, sooner);
        assert_eq!(queue.latest_deadline(&zone), Some(later));
        assert_eq!(queue.latest_deadline(&other), Some(sooner));
        drop(long);
        drop(short);
        assert_eq!(queue.latest_deadline(&zone), None);
        assert_eq!(queue.latest_deadline(&other), Some(sooner));
        drop(elsewhere);
        assert_eq!(queue.latest_deadline(&other), None);
    }

    /// The codes that the answer to an update carries are the ones counted: code 18 once over a
    /// connection, and none over UDP, where the answer has no Extended DNS Error.
    #[tokio::test]
    async fn the_codes_of_an_answer_to_an_update_are_the_ones_sent() {
        let query = update(
            "example.test",
            RecordType::SOA,
            &[add("laptop.example.test", address())],
            true,
        );
        for (transport, codes) in [(Transport::Tcp, vec![18]), (Transport::Udp, vec![])] {
            let (out, _, _, _) = answered_by(frozen(), &query, "192.0.2.1", transport).await;
            assert_eq!(sent_codes(&out), codes, "{transport:?}");
        }
    }

    /// The freeze answers after the zone section, the transport and the policy, in the order of
    /// the command applier, so each of their refusals stays as it is: a stranger gets REFUSED with
    /// no code, a name below the apex NOTAUTH, and an update outside the policy and DNS over HTTPS
    /// code 18 with no text. None of them reaches the channel.
    #[tokio::test(start_paused = true)]
    async fn a_frozen_zone_answers_after_the_policy() {
        let inside = update(
            "example.test",
            RecordType::SOA,
            &[add("laptop.example.test", address())],
            true,
        );
        let text = add(
            "laptop.example.test",
            RData::Txt(dns_proto::TxtData::new(b"\x01x").unwrap()),
        );
        let outside = update("example.test", RecordType::SOA, &[text], true);
        let below = update("sub.example.test", RecordType::SOA, &[], true);
        let bare = || Some(vec![(18, String::new())]);
        let cases = [
            (
                &inside,
                "198.51.100.7",
                Transport::Tcp,
                Rcode::REFUSED,
                Some(vec![]),
            ),
            (
                &below,
                "192.0.2.1",
                Transport::Tcp,
                Rcode::NOTAUTH,
                Some(vec![]),
            ),
            (
                &outside,
                "192.0.2.1",
                Transport::Tcp,
                Rcode::REFUSED,
                bare(),
            ),
            (
                &inside,
                "192.0.2.1",
                Transport::Https,
                Rcode::REFUSED,
                bare(),
            ),
        ];
        for (query, client, transport, rcode, errors) in cases {
            let (_, found_rcode, found, reached) =
                answered_by(frozen(), query, client, transport).await;
            assert_eq!(
                (found_rcode, found),
                (rcode, errors),
                "{client} over {transport:?}"
            );
            assert!(
                !reached,
                "nothing reached the channel, {client} over {transport:?}"
            );
        }
    }

    /// A freeze of `example.test` turns the verdict of an update that the served zone lets in into
    /// the refusal of a frozen zone, and leaves every other verdict, and each verdict of another
    /// zone, as it is. Every sender, transport, list of `query_from` and update of the table, at
    /// the apex, below it and in other zones.
    #[test]
    fn a_freeze_changes_only_an_allowed_update() {
        use Transport::{Http3, Https, Quic, Tcp, Tls, Udp};
        let served = zones();
        let frozen = frozen();
        let text = add(
            "laptop.example.test",
            RData::Txt(dns_proto::TxtData::new(b"\x01x").unwrap()),
        );
        let queries = [
            inside("example.test"),
            inside("two.test"),
            update("example.test", RecordType::SOA, &[text], true),
            update("sub.example.test", RecordType::SOA, &[], true),
            update("quiet.test", RecordType::SOA, &[], true),
            update("other.test", RecordType::SOA, &[], true),
        ];
        let lists = [
            vec![dns_proto::IpNet::parse("0.0.0.0/0").unwrap()],
            vec![dns_proto::IpNet::parse("198.51.100.0/24").unwrap()],
        ];
        let mut seen = std::collections::HashSet::new();
        let apex = Name::from_text("example.test").unwrap();
        for query in &queries {
            let read = Update::parse(query).unwrap();
            // The zone that the freeze holds, for an update of its apex or below it.
            let held = read.zone().name.is_subdomain_of(&apex);
            for list in &lists {
                for sender in ["192.0.2.1", "198.51.100.7"] {
                    let sender: IpAddr = sender.parse().unwrap();
                    for transport in [Udp, Tcp, Tls, Https, Quic, Http3] {
                        let before = judge(&served, list, &read, sender, transport);
                        let after = judge(&frozen, list, &read, sender, transport);
                        let expected = match before {
                            Verdict::Allowed if held => Verdict::Frozen,
                            other => other,
                        };
                        assert_ne!(before, Verdict::Frozen, "a served zone is not frozen");
                        assert_eq!(
                            after,
                            expected,
                            "{:?} from {sender} over {transport:?}",
                            read.zone().name
                        );
                        seen.insert(format!("{before:?}"));
                    }
                }
            }
        }
        for verdict in ["Allowed", "Refused", "NotAuth", "Prohibited"] {
            assert!(
                seen.contains(verdict),
                "the table reaches {verdict}: {seen:?}"
            );
        }
    }

    /// An update that the policy lets in over TCP, TLS and DoQ is refused over DoH on HTTP/2 and on
    /// HTTP/3 alike, because a proxy in front names its sender. Break: the
    /// refusal of `judge` that reads `== Transport::Https`, and HTTP/3 is let in.
    #[test]
    fn an_update_over_either_version_of_doh_is_prohibited() {
        let served = zones();
        let list = [dns_proto::IpNet::parse("0.0.0.0/0").unwrap()];
        let query = inside("example.test");
        let read = Update::parse(&query).unwrap();
        let sender: IpAddr = "192.0.2.1".parse().unwrap();
        for (transport, verdict) in [
            (Transport::Tcp, Verdict::Allowed),
            (Transport::Tls, Verdict::Allowed),
            (Transport::Quic, Verdict::Allowed),
            (Transport::Https, Verdict::Prohibited),
            (Transport::Http3, Verdict::Prohibited),
        ] {
            assert_eq!(
                judge(&served, &list, &read, sender, transport),
                verdict,
                "{transport:?}"
            );
        }
    }

    /// The rows of the query log that `service` wrote, newest first, once there are `want`.
    fn rows_of(store: &query_log::TelemetryStore, want: usize) -> Vec<query_log::StoredRow> {
        for _ in 0..40 {
            let rows = store
                .reader()
                .unwrap()
                .between(0, i64::MAX, None, 100)
                .unwrap()
                .rows;
            if rows.len() >= want {
                return rows;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        panic!("the query log never held {want} rows");
    }

    /// Each update is a row of the query log, of the kind `update`: the client, the zone, type
    /// SOA, the code and the Extended DNS Errors of the answer. An update that did not read has a
    /// row too, with no name. With `store_names` off the zone goes, and the rest stays. Each keeps
    /// the transport it came over, and AA 0.
    #[tokio::test]
    async fn each_update_is_a_row_of_the_query_log() {
        use query_log::{Kind, Retention, Source};
        for names in [true, false] {
            let dir = tempfile::tempdir().unwrap();
            let telemetry =
                query_log::TelemetryStore::open(dir.path(), Retention::default()).unwrap();
            telemetry
                .store
                .reload(Retention::default(), query_log::Privacy::STORE_ALL);
            let service = DnsService::new()
                .built_with(crate::Settings {
                    zones: zones(),
                    privacy: query_log::Privacy {
                        store_names: names,
                        ..query_log::Privacy::STORE_ALL
                    },
                    ..crate::Settings::default()
                })
                .open_to_every_address()
                .with_query_log(telemetry.log.clone());
            let text = add(
                "laptop.example.test",
                RData::Txt(dns_proto::TxtData::new(b"\x01x").unwrap()),
            );
            let outside = update("example.test", RecordType::SOA, &[text], true);
            for (query, transport) in [
                (inside("example.test"), Transport::Udp),
                (outside, Transport::Tcp),
                (broken("example.test"), Transport::Udp),
            ] {
                let mut out = Vec::new();
                service
                    .handle(&query, context("192.0.2.1", transport), &mut out)
                    .await;
            }
            let rows = rows_of(&telemetry.store, 3);
            let zone = names.then(|| String::from("example.test."));
            let seen: Vec<_> = rows
                .iter()
                .map(|row| {
                    (
                        row.kind,
                        row.qtype,
                        row.rcode,
                        row.name.clone(),
                        row.extended_errors.clone(),
                        row.source,
                    )
                })
                .collect();
            let update = |rcode: Rcode, name: Option<String>, codes: Vec<u16>| {
                (
                    Kind::Update,
                    6,
                    rcode.value(),
                    name,
                    Some(codes),
                    Source::Local,
                )
            };
            assert_eq!(
                seen,
                [
                    update(Rcode::FORMERR, None, vec![]),
                    update(Rcode::REFUSED, zone.clone(), vec![18]),
                    update(Rcode::NOTIMP, zone, vec![]),
                ],
                "names {names}"
            );
            assert!(
                rows.iter()
                    .all(|row| row.client == Some("192.0.2.1".parse().unwrap())),
                "{rows:?}"
            );
            // The transport each came over, newest first, and no AA bit, which no answer to an
            // update carries.
            let facts: Vec<_> = rows
                .iter()
                .map(|row| (row.transport, row.authoritative))
                .collect();
            assert_eq!(
                facts,
                [
                    (Some(Transport::Udp), Some(false)),
                    (Some(Transport::Tcp), Some(false)),
                    (Some(Transport::Udp), Some(false)),
                ],
                "names {names}"
            );
        }
    }

    /// A query log in `dir`, with both privacy switches on, and a service of `settings` that writes
    /// to it and sends its updates to the returned receiver.
    fn logged(
        dir: &std::path::Path,
        settings: crate::Settings,
    ) -> (
        query_log::Telemetry,
        DnsService,
        mpsc::UnboundedReceiver<UpdateRequest>,
    ) {
        let telemetry =
            query_log::TelemetryStore::open(dir, query_log::Retention::default()).unwrap();
        telemetry.store.reload(
            query_log::Retention::default(),
            query_log::Privacy::STORE_ALL,
        );
        let (channel, requests) = mpsc::unbounded_channel();
        let service = DnsService::new()
            .built_with(settings)
            .open_to_every_address()
            .with_query_log(telemetry.log.clone())
            .with_updates(channel);
        (telemetry, service, requests)
    }

    /// The row of an update names its client the way the row of a question does: the address
    /// that a trusted proxy claimed, the name that the client table gives it, and the proxy in
    /// `via`, and the group that client runs under. With `store_clients` off, the row holds none of the four. A BADVERS answer, whose
    /// upper bits are in the OPT record, is code 16 in the row.
    #[tokio::test]
    async fn an_update_names_the_group_of_its_client() {
        let mut clients = tadoru_core::Clients::default();
        let id = clients
            .add(
                tadoru_core::ClientName::new("laptop").unwrap(),
                tadoru_core::GroupId::at(1).unwrap(),
            )
            .unwrap();
        clients
            .claim_address("192.0.2.1".parse().unwrap(), id)
            .unwrap();
        // The proxy is a client of another group, so a lookup by its address names that group
        // and not the one of the client it relays.
        let relay = clients
            .add(
                tadoru_core::ClientName::new("relay").unwrap(),
                tadoru_core::GroupId::at(2).unwrap(),
            )
            .unwrap();
        clients
            .claim_address("192.0.2.200".parse().unwrap(), relay)
            .unwrap();
        let clients = Arc::new(clients);
        let named = |name: &str| crate::Group {
            name: tadoru_core::GroupName::new(name).unwrap(),
            ..crate::Group::default()
        };
        let groups = Arc::new(crate::Groups::new(
            crate::Group::default(),
            vec![named("kids"), named("other")],
        ));
        let proxy: IpAddr = "192.0.2.200".parse().unwrap();
        let claimed = || {
            QueryContext {
                client: crate::tests::peer(std::net::SocketAddr::new(proxy, 40000)),
                ..context("192.0.2.1", Transport::Tcp)
            }
            .with_client_address("192.0.2.1".parse().unwrap())
            .unwrap()
        };
        let owner = "laptop.example.test";
        let mut badvers = update(
            "example.test",
            RecordType::SOA,
            &[add(owner, address())],
            true,
        );
        let version = badvers.len() - 5;
        badvers[version] = 1;
        for stored in [true, false] {
            let dir = tempfile::tempdir().unwrap();
            let (telemetry, service, mut requests) = logged(
                dir.path(),
                crate::Settings {
                    zones: zones(),
                    clients: Arc::clone(&clients),
                    groups: Arc::clone(&groups),
                    privacy: query_log::Privacy {
                        store_clients: stored,
                        ..query_log::Privacy::STORE_ALL
                    },
                    ..crate::Settings::default()
                },
            );
            let mut out = Vec::new();
            service.handle(&badvers, claimed(), &mut out).await;
            assert_eq!(Message::parse(&out).unwrap().rcode(), Rcode::BADVERS);
            assert!(requests.try_recv().is_err(), "a BADVERS is never sent");
            let rows = rows_of(&telemetry.store, 1);
            let seen = (
                rows[0].rcode,
                rows[0].client,
                rows[0].client_name.as_deref(),
                rows[0].via,
            );
            let want = match stored {
                true => (
                    16,
                    Some("192.0.2.1".parse().unwrap()),
                    Some("laptop"),
                    Some(proxy),
                ),
                false => (16, None, None, None),
            };
            assert_eq!(seen, want, "store_clients {stored}");
            assert_eq!(
                rows[0].client_group.as_deref(),
                stored.then_some("kids"),
                "the group follows store_clients"
            );
        }
    }

    /// The code of the last update of a test, which no other update there gets.
    const SENTINEL: Rcode = Rcode::NOTZONE;

    /// The rows of `store` once the row of the [`SENTINEL`] is there, and their codes in order.
    /// The writer keeps the order of the rows it is given, so every row given before that one is
    /// there too.
    fn rows_to_sentinel(
        store: &query_log::TelemetryStore,
    ) -> (Vec<query_log::StoredRow>, Vec<u16>) {
        for _ in 0..40 {
            let rows = store
                .reader()
                .unwrap()
                .between(0, i64::MAX, None, 100)
                .unwrap()
                .rows;
            if rows.iter().any(|row| row.rcode == SENTINEL.value()) {
                let mut codes: Vec<u16> = rows.iter().map(|row| row.rcode).collect();
                codes.sort_unstable();
                return (rows, codes);
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        panic!("the query log never held the row of the sentinel");
    }

    /// An update that the applier answers with `rcode`, from start to end, for a row that comes
    /// after every row before it.
    async fn applied(
        service: &DnsService,
        requests: &mut mpsc::UnboundedReceiver<UpdateRequest>,
        rcode: Rcode,
    ) {
        let task = spawn(service, inside("example.test"));
        requests.recv().await.unwrap().reply.send(reply_of(rcode));
        assert_eq!(task.await.unwrap(), rcode);
    }

    /// An update whose query goes while it waits, as the futures of a TCP connection go when it
    /// closes. Where `sent` holds a code, the applier sends it first, and the query goes before
    /// it reads it. The request, for the applier to answer or to drop.
    async fn gone(
        service: &DnsService,
        requests: &mut mpsc::UnboundedReceiver<UpdateRequest>,
        sent: Option<Rcode>,
    ) -> Option<UpdateRequest> {
        let task = spawn(service, inside("example.test"));
        let request = requests.recv().await.unwrap();
        let request = match sent {
            Some(rcode) => {
                request.reply.send(reply_of(rcode));
                None
            }
            None => Some(request),
        };
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        if let Some(request) = &request {
            assert!(request.is_abandoned(), "the query is gone");
        }
        request
    }

    /// With a channel, an update that the applier answers is one row with its code, and one that
    /// times out is one row with SERVFAIL, the applier's later code read by nobody. The query path
    /// writes each, once.
    #[tokio::test(start_paused = true)]
    async fn an_applied_update_and_a_late_one_are_one_row_each() {
        let dir = tempfile::tempdir().unwrap();
        let (telemetry, service, mut requests) = logged(
            dir.path(),
            crate::Settings {
                zones: zones(),
                ..crate::Settings::default()
            },
        );
        applied(&service, &mut requests, Rcode::YXRRSET).await;
        let late = spawn(&service, inside("example.test"));
        let held = requests.recv().await.unwrap();
        assert_eq!(late.await.unwrap(), Rcode::SERVFAIL);
        // A code that no other update here gets, so a row that it wrote would show.
        held.reply.send(reply_of(Rcode::NXRRSET));
        // The last row, behind any that the late answer could write.
        applied(&service, &mut requests, SENTINEL).await;
        let (_, codes) = rows_to_sentinel(&telemetry.store);
        let want = [Rcode::SERVFAIL, Rcode::YXRRSET, SENTINEL].map(Rcode::value);
        assert_eq!(codes, want);
    }

    /// A query that goes while its update waits still leaves one row, written by the end that ends
    /// last: with the code that the applier sends after the query went, with SERVFAIL where the
    /// applier drops the request unanswered, and with the code that the applier sent before the
    /// query read it.
    #[tokio::test]
    async fn an_update_whose_query_goes_is_still_a_row() {
        let dir = tempfile::tempdir().unwrap();
        let (telemetry, service, mut requests) = logged(
            dir.path(),
            crate::Settings {
                zones: zones(),
                ..crate::Settings::default()
            },
        );
        let answered_after = gone(&service, &mut requests, None).await.unwrap();
        answered_after.reply.send(reply_of(Rcode::NXRRSET));
        drop(gone(&service, &mut requests, None).await);
        assert!(
            gone(&service, &mut requests, Some(Rcode::YXRRSET))
                .await
                .is_none()
        );
        // The last row, behind any that the three could write twice.
        applied(&service, &mut requests, SENTINEL).await;
        let (rows, codes) = rows_to_sentinel(&telemetry.store);
        let want = [Rcode::SERVFAIL, Rcode::YXRRSET, Rcode::NXRRSET, SENTINEL].map(Rcode::value);
        assert_eq!(codes, want);
        assert!(
            rows.iter().all(|row| row.kind == query_log::Kind::Update
                && row.name.as_deref() == Some("example.test.")
                && row.client == Some("192.0.2.1".parse().unwrap())
                && row.extended_errors == Some(Vec::new())),
            "{rows:?}"
        );
    }

    /// A request whose query is gone reads as abandoned before its deadline, and one whose
    /// deadline passed reads so while its query waits.
    #[tokio::test(start_paused = true)]
    async fn a_request_is_abandoned_by_its_query_or_its_deadline() {
        let update = Update::parse(&inside("example.test")).unwrap().into_owned();
        let zone = ZoneId::new("example-test").unwrap();
        let sender: IpAddr = "192.0.2.1".parse().unwrap();
        let later = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
        let (request, answer) =
            UpdateRequest::new(zone.clone(), update.clone(), sender, Transport::Tcp, later);
        assert!(!request.is_abandoned());
        drop(answer);
        assert!(request.is_abandoned(), "the query is gone");
        let (request, _answer) = UpdateRequest::new(
            zone,
            update,
            sender,
            Transport::Tcp,
            tokio::time::Instant::now(),
        );
        assert!(request.is_abandoned(), "the deadline passed");
    }

    /// An update whose deadline passed before it is sent gets SERVFAIL, takes no place, and never
    /// reaches the channel.
    #[tokio::test(start_paused = true)]
    async fn an_expired_update_is_never_sent() {
        let (channel, mut requests) = mpsc::unbounded_channel();
        let updates = Updates::new(channel);
        let update = Update::parse(&inside("example.test")).unwrap().into_owned();
        let zone = ZoneId::new("example-test").unwrap();
        let sender: IpAddr = "192.0.2.1".parse().unwrap();
        let rcode = updates
            .ask(
                zone,
                update,
                sender,
                Transport::Tcp,
                tokio::time::Instant::now(),
                None,
            )
            .await;
        assert_eq!(rcode, Asked::now(UpdateAnswer::failed()));
        assert!(requests.try_recv().is_err());
        assert!(updates.queue().is_empty(), "no place taken");
    }
}
