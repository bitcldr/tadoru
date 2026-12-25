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

pub(crate) mod book;
mod doubt;
pub(crate) mod forward;

pub use doubt::{Doubt, DoubtOwner};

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
    /// written, a full queue or a deadline. A forward that sent nothing counts here too.
    Failed,
    /// A secondary sent the update on to a primary, whatever came back.
    Forwarded,
    /// No answer went out, because the result of this update, or of one before it in its zone, is
    /// not known ([`DoubtOwner`]). An answer with this result is never sent.
    Unknown,
}

impl UpdateResult {
    /// The value of the `result` label.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Applied => "applied",
            Self::Unchanged => "unchanged",
            Self::Refused => "refused",
            Self::Failed => "failed",
            Self::Forwarded => "forwarded",
            Self::Unknown => "unknown",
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
    pub(crate) const fn failed() -> Self {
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
    /// The sender of the query as the policy read it: the client, the way it came, and the key
    /// that signed. The applier reads the same value again, whole.
    pub sender: zone::Sender,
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
        sender: zone::Sender,
        transport: Transport,
        deadline: Instant,
    ) -> (Self, oneshot::Receiver<UpdateAnswer>) {
        let shared = SharedRow::new(None, &Arc::default(), &zone);
        Self::sharing(shared, zone, update, sender, transport, deadline)
    }

    /// [`UpdateRequest::new`], whose reply shares `shared` with its query.
    fn sharing(
        shared: Shared,
        zone: ZoneId,
        update: Update<'static>,
        sender: zone::Sender,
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
                shared,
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
/// and the drop of [`Reply`] `failed`. Where the client is told nothing, the query path takes the
/// count too, as `unknown`.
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
        Self::of(log, update, ctx, settings, query_log::Source::Local)
    }

    fn of(
        log: Option<query_log::QueryLog>,
        update: &Update<'_>,
        ctx: &crate::QueryContext,
        settings: &crate::Settings,
        source: query_log::Source,
    ) -> Self {
        Self {
            // The row of the arrival, stamped now: an off of `store_clients` while the update
            // waits drops its client, and an off of `store_names` its zone, on every path that
            // writes it.
            row: log.map(|log| {
                let name = Some(update.zone().name.borrowed());
                let row = unanswered(
                    &log,
                    name,
                    (query_log::Kind::Update, Some(RecordType::SOA)),
                    (false, source),
                    ctx,
                    settings,
                );
                (log, row)
            }),
            count: true,
            received_at: ctx.received_at(),
        }
    }

    /// What the row of a forward of `update` holds before its answer: the row of
    /// [`Pending::new`] with the source `forwarded`.
    pub(crate) fn forwarded(
        log: Option<query_log::QueryLog>,
        update: &Update<'_>,
        ctx: &crate::QueryContext,
        settings: &crate::Settings,
    ) -> Self {
        Self::of(log, update, ctx, settings, query_log::Source::Forwarded)
    }

    /// Count the update, and write its row, with the answer that it came to: each where it is
    /// still to be done.
    pub(crate) fn record(self, answer: UpdateAnswer) {
        if self.count {
            counter!(crate::telemetry::UPDATES, "result" => answer.result.label()).increment(1);
        }
        if let Some((log, row)) = self.row {
            log.record(answered(row, self.received_at, answer.rcode, Vec::new()));
        }
    }

    /// The row of the arrival, where it is still to be written, for the query path to write.
    pub(crate) fn into_row(self) -> Option<query_log::QueryRow> {
        self.row.map(|(_, row)| row)
    }
}

/// What the two ends of an update share, under one lock.
#[derive(Debug)]
struct SharedRow {
    /// The row of the update. `None` once one end wrote it or took it to write itself, and for a
    /// request outside the query path.
    pending: Option<Pending>,
    /// Whether the applier committed the update ([`Reply::commit`]). From then on the query path
    /// says nothing of its own.
    committed: bool,
    zone: ZoneId,
    queues: Arc<Mutex<Queues>>,
}

type Shared = Arc<Mutex<SharedRow>>;

impl SharedRow {
    fn new(pending: Option<Pending>, queues: &Arc<Mutex<Queues>>, zone: &ZoneId) -> Shared {
        Arc::new(Mutex::new(Self {
            pending,
            committed: false,
            zone: zone.clone(),
            queues: Arc::clone(queues),
        }))
    }

    /// What the query path says now where the applier gave no answer: a failed SERVFAIL, or nothing
    /// where the update is committed or its zone is in doubt.
    fn unanswered(&self) -> UpdateAnswer {
        match self.committed {
            true => UpdateAnswer::not_known(),
            false => doubt::picked(&self.queues, &self.zone, UpdateAnswer::failed()),
        }
    }

    /// What the row and the count of an update say that the applier dropped, where its query is gone
    /// and nobody picks an answer.
    fn dropped(&self) -> UpdateAnswer {
        match self.committed {
            true => UpdateAnswer::not_known(),
            false => UpdateAnswer::failed(),
        }
    }
}

fn lock(shared: &Shared) -> std::sync::MutexGuard<'_, SharedRow> {
    shared.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The command applier's end of one request: where the code of its answer goes.
///
/// It writes the row of the update and counts it where the query is gone ([`Pending`]): on
/// [`Reply::send`] with the answer it sends, and as it drops unanswered with a failed SERVFAIL.
pub struct Reply {
    /// `None` once [`Reply::send`] took it.
    sender: Option<oneshot::Sender<UpdateAnswer>>,
    shared: Shared,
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

    /// Commit the update as `owner`: from now on it can take effect, so its client hears no SERVFAIL
    /// that the applier does not send, and its zone is in doubt until the [`Doubt`] drops. `None`
    /// where the query is gone or its `deadline` passed: it hears SERVFAIL, or did, so the applier
    /// writes nothing.
    ///
    /// This and the end of the wait of the query take one lock, so exactly one of them is first.
    ///
    /// The applier calls this for a signed zone alone. The query of any other zone hears SERVFAIL
    /// at its deadline, whatever the applier does since.
    pub fn commit(&self, deadline: Instant, owner: DoubtOwner) -> Option<Doubt> {
        let mut shared = lock(&self.shared);
        if self.is_closed() || deadline <= Instant::now() {
            return None;
        }
        #[cfg(test)]
        doubt::gate::run();
        shared.committed = true;
        Some(Doubt::begin(&shared.queues, shared.zone.clone(), owner))
    }

    /// Give the update `answer`. Where the query is gone, this writes the row of the update with
    /// that answer and counts it, because the change it reports happened all the same. Where the
    /// query stopped waiting at its deadline, its row is written, and this counts the update.
    ///
    /// The query sends `answer` as it is and asks no doubt. For a signed zone, a SERVFAIL here means
    /// that the applier knows that the update did not take effect. Where it does not know that, or an
    /// earlier command of the zone is not settled, it gives [`UpdateAnswer::not_known`]. An update of
    /// any other zone gets SERVFAIL in these cases too, as always, and can have applied.
    pub fn send(mut self, answer: UpdateAnswer) {
        let Some(sender) = self.sender.take() else {
            return;
        };
        let mut shared = lock(&self.shared);
        if sender.send(answer).is_err()
            && let Some(row) = shared.pending.take()
        {
            row.record(answer);
        }
    }
}

impl Drop for Reply {
    /// A request dropped unanswered: abandoned, or its applier panicked. Where the query is still
    /// there, it reads the drop as SERVFAIL, writes the row and counts the update itself. Where it
    /// is gone, the row is written here with SERVFAIL, and the update counts `failed`. Where it
    /// stopped waiting at its deadline with SERVFAIL, its row is written, and the update counts
    /// `failed` here. A committed update gets no answer and counts `unknown`, once.
    /// The sender goes under the lock, so the query sees either this end gone or its own close
    /// first.
    fn drop(&mut self) {
        let Some(sender) = self.sender.take() else {
            return;
        };
        let mut shared = lock(&self.shared);
        if sender.is_closed()
            && let Some(row) = shared.pending.take()
        {
            row.record(shared.dropped());
        }
        drop(sender);
        drop(shared);
    }
}

/// What [`Updates::ask`] came to: the answer for the client, who counts the update, and the row
/// of its arrival for the query path to write.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Asked {
    pub(crate) answer: UpdateAnswer,
    /// Whether the applier counts the update, because the deadline passed while it held the
    /// request. The caller counts it otherwise.
    pub(crate) counted_later: bool,
    /// The row that [`Pending::new`] made at the arrival, which the query path writes with the
    /// answer. `None` where the server keeps no log.
    pub(crate) row: Option<query_log::QueryRow>,
}

impl Asked {
    /// An answer that the caller counts.
    const fn now(answer: UpdateAnswer) -> Self {
        Self {
            answer,
            counted_later: false,
            row: None,
        }
    }

    /// This answer, with the row of the arrival of `pending`.
    fn with_row(self, pending: Option<Pending>) -> Self {
        Self {
            row: pending.and_then(Pending::into_row),
            ..self
        }
    }
}

/// The row of an update that the query path writes once it has its answer.
#[derive(Debug)]
#[allow(
    clippy::large_enum_variant,
    reason = "one value for each update, moved once from the ask to the write of its row"
)]
pub(crate) enum Logged {
    /// The update never entered [`Updates::ask`]: it did not read, or its verdict refused it.
    /// The query path builds its row now, with no wait since.
    NotAsked,
    /// The update entered [`Updates::ask`], which gave back the row of its arrival: the query
    /// path writes that row, and builds none. `None` where there is no row to write.
    Asked(Option<query_log::QueryRow>),
}

/// The query path's end of one request, while it waits for the code.
struct Waiting {
    answer: oneshot::Receiver<UpdateAnswer>,
    shared: Shared,
    /// Set by [`Waiting::finish`], after which the drop leaves what is shared alone.
    finished: bool,
}

impl Waiting {
    /// The answer, where the wait ended: `got`, or one that came since. The query path writes the
    /// row and counts the update then, so the applier does neither. Where the applier still holds
    /// the request, the query path writes the row alone, and the applier counts the update
    /// ([`Pending`]). Nobody reads an answer that comes after this.
    ///
    /// An answer of the applier goes out as it is, a SERVFAIL too: the applier knows that this very
    /// update did not take effect, whatever else puts the zone in doubt. Where there is none, the
    /// query path picks here between its own SERVFAIL and no answer. No answer counts here, once, as
    /// `unknown`, so what the applier does with the update after it counts nothing.
    fn finish(mut self, got: Option<UpdateAnswer>) -> Asked {
        let mut shared = lock(&self.shared);
        let late = match got {
            Some(answer) => Ok(answer),
            None => self.answer.try_recv(),
        };
        let asked = match late {
            Ok(answer) => Asked::now(answer).with_row(shared.pending.take()),
            // The applier dropped the request unanswered, or the channel gave it back.
            Err(oneshot::error::TryRecvError::Closed) => {
                Asked::now(shared.unanswered()).with_row(shared.pending.take())
            }
            Err(oneshot::error::TryRecvError::Empty) => {
                let answer = shared.unanswered();
                let counted_now = answer.result == UpdateResult::Unknown;
                let (counted_later, row) = match shared.pending.as_mut() {
                    Some(owed) => {
                        owed.count &= !counted_now;
                        (owed.count, owed.row.take().map(|(_, row)| row))
                    }
                    None => (false, None),
                };
                Asked {
                    answer,
                    counted_later,
                    row,
                }
            }
        };
        self.answer.close();
        self.finished = true;
        drop(shared);
        asked
    }
}

impl Drop for Waiting {
    /// The query went away while it waited. With a code there, the applier answered, and the row
    /// gets that code. With the applier's end dropped, the update was dropped unanswered, and the
    /// row gets SERVFAIL. With neither, the receiver closes under the lock, and the applier writes
    /// the row as it answers or drops the request.
    fn drop(&mut self) {
        let mut shared = lock(&self.shared);
        if self.finished || shared.pending.is_none() {
            return;
        }
        let answer = match self.answer.try_recv() {
            Ok(answer) => Some(answer),
            Err(oneshot::error::TryRecvError::Closed) => Some(shared.dropped()),
            Err(oneshot::error::TryRecvError::Empty) => None,
        };
        if let Some(answer) = answer
            && let Some(row) = shared.pending.take()
        {
            row.record(answer);
        }
        self.answer.close();
        drop(shared);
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
    /// The owners of the doubt of each zone, and no entry for a zone with none.
    doubts: HashMap<ZoneId, Vec<DoubtOwner>>,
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

    /// `verdict` on an update of `zone` that its policy let in, as the query path picks it now. A
    /// stopped or a frozen zone says that nothing took effect, so it says nothing where the zone is
    /// in doubt. No other verdict changes.
    pub(crate) fn picked(&self, zone: &ZoneId, verdict: Verdict) -> Verdict {
        let own = match verdict {
            Verdict::Stopped => UpdateAnswer::failed(),
            Verdict::Frozen => UpdateAnswer::frozen(),
            _ => return verdict,
        };
        let picked = doubt::picked(&self.queues, zone, own);
        match picked.result {
            UpdateResult::Unknown => Verdict::Applied(picked),
            _ => verdict,
        }
    }

    /// Send `update` to the command applier and wait for its answer until `deadline`. A failed
    /// SERVFAIL where the queue of the zone is full, where nothing receives the channel, and where
    /// the deadline passes first. An answer that is there when this wakes is the answer, even where
    /// the deadline passed meanwhile, because the change it reports happened. No answer in the place
    /// of each of these SERVFAIL, and of the REFUSED of a freeze, where the zone is in doubt.
    ///
    /// `pending` is the row and the count of the update. The caller writes the row once this
    /// returns, and counts the update unless the answer says that the applier does. Where the
    /// future of this call drops first, the end that ends last does both ([`Pending`]).
    pub(crate) async fn ask(
        &self,
        zone: ZoneId,
        update: Update<'static>,
        sender: zone::Sender,
        transport: Transport,
        deadline: Instant,
        pending: Option<Pending>,
    ) -> Asked {
        // Each early answer gives back the row of the arrival, as `finish` does.
        let early =
            |own, pending| Asked::now(doubt::picked(&self.queues, &zone, own)).with_row(pending);
        if deadline <= Instant::now() {
            return early(UpdateAnswer::failed(), pending);
        }
        let place = match Place::take(&self.queues, &zone, deadline) {
            Ok(place) => place,
            Err(Shut::Full) => {
                tracing::debug!(%zone, "an update found the queue of its zone full");
                return early(UpdateAnswer::failed(), pending);
            }
            Err(Shut::Freezing) => {
                tracing::debug!(%zone, "an update came while the zone freezes");
                return early(UpdateAnswer::frozen(), pending);
            }
        };
        let shared = SharedRow::new(pending, &self.queues, &zone);
        let (mut request, answer) = UpdateRequest::sharing(
            Arc::clone(&shared),
            zone,
            update,
            sender,
            transport,
            deadline,
        );
        request.place = Some(place);
        let mut waiting = Waiting {
            answer,
            shared,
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

    /// Put `zone` in doubt for `owner`, until the [`Doubt`] drops: for a command that no update of
    /// the channel brought, and for the start. An update takes its own by [`Reply::commit`].
    pub fn doubt(&self, zone: &ZoneId, owner: DoubtOwner) -> Doubt {
        Doubt::begin(&self.queues, zone.clone(), owner)
    }

    /// Whether the result of a command of `zone` is not known, so the query path tells no update of
    /// it that nothing took effect.
    pub fn in_doubt(&self, zone: &ZoneId) -> bool {
        doubt::holds(&self.queues, zone)
    }

    /// [`UpdateRequest::new`], with a place in this queue, or `None` where the queue of the zone
    /// is full: for a test of the other end of the channel that counts what waits.
    pub fn request(
        &self,
        zone: ZoneId,
        update: Update<'static>,
        sender: zone::Sender,
        transport: Transport,
        deadline: Instant,
    ) -> Option<(UpdateRequest, oneshot::Receiver<UpdateAnswer>)> {
        let place = Place::take(&self.queues, &zone, deadline).ok()?;
        let shared = SharedRow::new(None, &self.queues, &zone);
        let (mut request, answer) =
            UpdateRequest::sharing(shared, zone, update, sender, transport, deadline);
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

/// The text of the code 18 that the REFUSED of an update of a secondary zone carries over a
/// connection. A secondary takes its records from its primaries alone.
pub(crate) const SECONDARY: &str = "a secondary zone takes no update";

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
    /// The zone section names the apex of a secondary zone, to a sender that may ask the zone. A
    /// secondary takes its records from its primaries alone, so it takes no update, whatever its
    /// state. The answer is REFUSED, with code 18 and the text [`SECONDARY`] over a connection.
    Secondary,
    /// The policy lets the update in, and no channel takes it. With a channel, an update of an OPT
    /// record of an unknown version stays here too, and its answer is BADVERS.
    Allowed,
    /// The command applier answered the update with this, or the queue of its zone, the channel
    /// or the deadline did with a failed SERVFAIL. An answer whose result is
    /// [`UpdateResult::Unknown`] is not sent, and an update of a stopped or a frozen zone in doubt
    /// has this verdict too.
    Applied(UpdateAnswer),
}

impl Verdict {
    /// Whether the client gets no answer, because the result is not known.
    pub(crate) fn is_silent(self) -> bool {
        matches!(self, Self::Applied(answer) if answer.result == UpdateResult::Unknown)
    }

    /// The code of the response.
    pub(crate) fn rcode(self) -> Rcode {
        match self {
            Self::FormErr => Rcode::FORMERR,
            Self::Refused | Self::Prohibited | Self::Frozen | Self::Secondary => Rcode::REFUSED,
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
/// A secondary takes no update, and has no rules to name a sender. A sender that may ask it, by
/// `query_from`, so counts as named: it gets [`Verdict::Secondary`] at the apex and NOTAUTH below
/// it, whether the secondary holds a copy or not. Every other sender gets the REFUSED of a name
/// outside every zone. The verdict comes before the policy, the stop and the freeze, so no update
/// of a secondary reaches the channel.
///
/// A sender outside `query_from` is a stranger whatever the rules say: it
/// may not ask the zone, so it learns nothing of it from an update either. Review found the update
/// path answering such a sender NOTAUTH, code 18 and the results of its prerequisites.
fn zone_verdict(
    zones: &Zones,
    query_from: &[IpNet],
    section: &Question<'_>,
    from: &zone::Sender,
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
    let sender = from.address();
    if zone.overrides().notifiers().is_some() {
        return Err(
            match (
                zone.apex() == &section.name,
                in_query_from(zone, query_from, sender),
            ) {
                (true, true) => Verdict::Secondary,
                (false, true) => Verdict::NotAuth,
                (_, false) => Verdict::Refused,
            },
        );
    }
    let named = in_query_from(zone, query_from, sender)
        && zone
            .policy()
            .is_some_and(|policy| policy.names_sender(from));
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
    sender: &zone::Sender,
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

/// The verdict on an update from `sender` over `transport`, by the zones of the operator. The
/// sender carries its way and its key, which the rules read with its address.
///
/// The zone section decides first ([`zone_verdict`]). At a held zone, a sender that a rule names
/// is held to the policy. An update over DNS over HTTPS is refused, because the address of its
/// sender can come from a header of a proxy, which is a claim rather than a handshake.
/// An update that the policy lets in gets SERVFAIL where the zone is stopped at `clock`, and
/// REFUSED where it is frozen, in the order of the command applier. A stopped zone is never frozen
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
    sender: &zone::Sender,
    transport: Transport,
    clock: &crate::stop::Clock,
) -> Verdict {
    match zone_verdict(zones, query_from, update.zone(), sender) {
        Err(verdict) => verdict,
        Ok(false) => Verdict::Refused,
        Ok(true) => {
            let Some(zone) = zones.covering_in(&update.zone().name, Origin::Operator) else {
                return Verdict::Prohibited;
            };
            if transport.is_http() || !zone.allows(update, sender) {
                return Verdict::Prohibited;
            }
            match crate::stop::served(zone, clock) {
                crate::stop::Served::Stopped(reason) => {
                    tracing::debug!(
                        zone = %zone.id(),
                        reason,
                        "an update of a stopped zone is answered SERVFAIL"
                    );
                    Verdict::Stopped
                }
                crate::stop::Served::Serves { .. } => match zone.frozen() {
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
/// update. [`query_log::QueryLog::row_of`] applies the privacy settings, as for a question.
pub(crate) fn row(
    log: &query_log::QueryLog,
    update: Option<&Update<'_>>,
    answer: &[u8],
    ctx: &crate::QueryContext,
    settings: &crate::Settings,
) -> query_log::QueryRow {
    let name = update.map(|update| update.zone().name.borrowed());
    let soa = Some(RecordType::SOA);
    written_row(
        log,
        name,
        (query_log::Kind::Update, soa),
        false,
        answer,
        ctx,
        settings,
    )
}

/// The row of a message of `kind` at `name` that this server answered with `answer`, with the AA
/// bit `authoritative` that it sent: [`row`] for an update, the row of a NOTIFY, and the row of a
/// refusal of the TSIG step. `qtype` is the type of the question that the row names: SOA for the
/// zone section of an update and for a NOTIFY, and the type of the copied question, or none, for a
/// refusal. The log stamps the row, so a row that waits through an off of `store_clients` loses
/// its client, and one that waits through an off of `store_names` loses its name.
pub(crate) fn written_row(
    log: &query_log::QueryLog,
    name: Option<dns_proto::Name<'_>>,
    (kind, qtype): (query_log::Kind, Option<RecordType>),
    authoritative: bool,
    answer: &[u8],
    ctx: &crate::QueryContext,
    settings: &crate::Settings,
) -> query_log::QueryRow {
    with_answer_of(
        unanswered(
            log,
            name,
            (kind, qtype),
            (authoritative, query_log::Source::Local),
            ctx,
            settings,
        ),
        ctx,
        answer,
    )
}

/// `row`, made when its message arrived, with the time since, and the code and the codes of
/// `answer`, the response that this server wrote.
pub(crate) fn with_answer_of(
    row: query_log::QueryRow,
    ctx: &crate::QueryContext,
    answer: &[u8],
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
    answered(row, ctx.received_at(), rcode, extended_errors)
}

/// The row of an update with what its query says, and no time, code or Extended DNS Error yet.
///
/// `name` is the zone of the message, `kind` its kind, and `authoritative` the AA bit of the
/// answer: none for an update, whose answer carries no AA bit, and the bit that was sent for a
/// NOTIFY, whose row shares this one. `source` is `local`, and `forwarded` for an update that a
/// secondary sends on to a primary.
fn unanswered(
    log: &query_log::QueryLog,
    name: Option<dns_proto::Name<'_>>,
    (kind, qtype): (query_log::Kind, Option<RecordType>),
    (authoritative, source): (bool, query_log::Source),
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
        // Borrowed: the constructor copies its wire bytes only for a row that keeps names, and
        // the writer formats them.
        name,
        kind,
        // The transport of the message, as for a question.
        transport: Some(ctx.transport()),
        authoritative: Some(authoritative),
        ..query_log::QueryFacts::new(
            tadoru_core::UnixMillis::new(0),
            qtype,
            Rcode::NOERROR,
            source,
        )
    };
    log.row_of(facts, settings.privacy)
}

/// `row` with the time from `received_at` to now, and the code and the codes of its answer.
fn answered(
    row: query_log::QueryRow,
    received_at: std::time::Instant,
    rcode: Rcode,
    extended_errors: Vec<InfoCode>,
) -> query_log::QueryRow {
    let waited = received_at.elapsed();
    let arrived = crate::row::arrived_before(waited);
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
/// refused it ([`UpdateExtended::Frozen`]), and the REFUSED of a secondary zone carries code 18
/// with the text [`SECONDARY`]. The answer goes through the writer of every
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
            Verdict::Secondary => {
                Some(ExtendedError::new(InfoCode::PROHIBITED).with_text(SECONDARY))
            }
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
        // The room of a TSIG record comes off the payload size, never off the length of the
        // update: the signed answer goes only to an update that passed its MAC.
        true => usize::from(asked.effective_payload_size(ctx.max_udp_payload()))
            .saturating_sub(ctx.room())
            .min(query.len()),
        false => dns_proto::MAX_MESSAGE_LEN - ctx.room(),
    };
    if crate::reply::write_answer(&response, &asked, ctx, out, budget).is_err() {
        // Without the zone section, and with the OPT record, which holds the upper bits of
        // BADVERS. The update held both, so the two fit where it fit. Review found BADVERS sent
        // as NOERROR by a header alone.
        response.questions.clear();
        if crate::reply::write_answer(&response, &asked, ctx, out, budget).is_err() {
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
mod tests;
