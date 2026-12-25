//! The decision on a zone transfer, and the transfer that a stream transport writes.
//!
//! A transfer is not a question about a name. So [`DnsService::decide_transfer`] runs in the place
//! of the checks of `decide` that it shares, ahead of the recursion list, the blocking test and the
//! zone lookup. It reads the policy that admits the query once. A [`Transfer`] holds the
//! `Arc<Zone>` that answered at that moment and nothing of the policy, so a revision during the
//! stream neither cuts it nor changes what it sends.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use dns_proto::transfer::{Difference, Oversized, Pack};

use dns_proto::{
    Edns, ExtendedError, InfoCode, KeyPin, MAX_MESSAGE_LEN, Message, Name, Opcode, Padding,
    Question, Record, RecordType, Serial,
};
use metrics::counter;
use query_log::Source;

use crate::answer::Answer;
pub use crate::tsig::Seal;
use crate::{
    Alpn, Asker, ConnectionGate, DnsService, Entry, Outcome, Policy, QueryContext, Rcode,
    TlsVersion, Transport, row_for, telemetry, update,
};

#[cfg(any(test, fuzzing))]
pub(crate) mod fuzzing;

mod limits;
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;

#[cfg(any(test, fuzzing))]
pub(crate) use limits::TransferLimits;
pub(crate) use limits::{Held, Limit, Transfers};

/// How long one transfer may stream, from its admission.
const TRANSFER_TIME: Duration = Duration::from_secs(600);

/// Whether `request` asks for a zone transfer that the decision of this module judges: one
/// question of class IN, of type AXFR or IXFR, in a standard query. Any other shape goes to
/// `decide`, which answers it as before: FORMERR for a count of questions that is not one, NOTIMP
/// for another opcode or class.
pub(crate) fn asks_transfer(request: &Message<'_>) -> bool {
    request.flags.opcode() == Opcode::QUERY
        && matches!(request.questions.as_slice(), [question]
            if question.qclass == dns_proto::Class::IN
                && matches!(question.qtype, RecordType::AXFR | RecordType::IXFR))
}

/// What the decision gives a transfer query.
pub(crate) enum Decision<'a> {
    /// One message, written as any answer is: a refusal, a FORMERR, a SERVFAIL. Boxed, because an
    /// answer is several times the size of a transfer.
    Answer(Box<Answer<'a>>),
    /// The messages of a transfer, which the stream transport writes.
    Transfer(Transfer),
}

impl<'a> Decision<'a> {
    fn answer(answer: Answer<'a>) -> Self {
        Self::Answer(Box::new(answer))
    }
}

/// How this server answers an IXFR. [`crate::Settings::ixfr`] carries it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Ixfr {
    /// Every IXFR gets the answers of an AXFR: the whole zone, or one SOA over TCP, and REFUSED
    /// over UDP. No list of differences is read.
    #[default]
    Whole,
    /// The incremental answers: the differences from the serial of the client where the list of the
    /// zone holds them.
    Incremental,
}

/// What a transfer sends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransferKind {
    /// An AXFR query (RFC 5936).
    Axfr,
    /// An IXFR query answered with the whole zone in the form of AXFR (RFC 1995 section 4).
    IxfrWhole,
    /// An IXFR query answered with the differences from the serial of the client (RFC 1995
    /// section 4).
    IxfrIncremental,
}

impl TransferKind {
    /// The kind of the line `sent a zone transfer` and of `dns_ixfr_answers_total`.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Axfr => "axfr",
            Self::IxfrWhole => "ixfr-whole",
            Self::IxfrIncremental => "ixfr-incremental",
        }
    }

    /// The kind of `dns_transfers_total`, which keeps its two kinds, so its dashboards do not
    /// break: `axfr`, or `ixfr` for both kinds of IXFR.
    pub const fn family(self) -> &'static str {
        match self {
            Self::Axfr => "axfr",
            Self::IxfrWhole | Self::IxfrIncremental => "ixfr",
        }
    }
}

/// The form of an answer to an IXFR, for `dns_ixfr_answers_total`: what
/// the decision chose, counted once it is admitted. A refusal, a FORMERR and a SERVFAIL are no
/// form, and count nothing here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum IxfrAnswer {
    /// One SOA: the client holds the serial of the zone, or a newer one.
    Current,
    /// Over UDP, the SOA alone for a client behind, or TC with no record inside the whole-zone
    /// time, so the client asks over TCP.
    OverTcp(Option<WholeReason>),
    /// The whole zone, with its reason where the gate is open.
    Whole(Option<WholeReason>),
    /// The differences from the serial of the client.
    Incremental,
}

impl IxfrAnswer {
    const fn label(self) -> &'static str {
        match self {
            Self::Current => "ixfr-current",
            Self::OverTcp(_) => "ixfr-over-tcp",
            Self::Whole(_) => TransferKind::IxfrWhole.label(),
            Self::Incremental => TransferKind::IxfrIncremental.label(),
        }
    }

    /// Count the answer over the transport of `ctx`.
    fn count(self, ctx: &QueryContext) {
        let reason = match self {
            Self::OverTcp(reason) | Self::Whole(reason) => {
                reason.map_or("none", WholeReason::label)
            }
            Self::Current | Self::Incremental => "none",
        };
        counter!(telemetry::IXFR_ANSWERS, "transport" => ctx.transport().label(),
            "kind" => self.label(), "reason" => reason)
        .increment(1);
    }
}

/// Why an IXFR from behind the zone gets the whole zone under the gate `Incremental`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WholeReason {
    /// The serial of the client and that of the zone lie exactly 2^31 apart, so neither is ahead.
    Undefined,
    /// The zone has no list, or its list holds no difference.
    Empty,
    /// The list holds differences, and none starts at the serial of the client.
    NotHeld,
    /// The SOA of the list is not the SOA record of the zone in full.
    Stale,
    /// The apex is inside its whole-zone time, after a new history: its list started empty for it
    /// and holds no difference yet. A client at the serial of the zone gets the whole zone too.
    WholeZoneTime,
    /// A hosted zone at an owner of an NS or a DS record of the differences refuses the client.
    /// No client reaches it while the check of the descendants stands.
    Child,
    /// The footprint of the differences passes the room left in the retained budget.
    Budget,
}

impl WholeReason {
    /// The label of the reason, for the lines and the counter.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Undefined => "undefined",
            Self::Empty => "empty",
            Self::NotHeld => "not-held",
            Self::Stale => "stale",
            Self::WholeZoneTime => "whole-zone-time",
            Self::Child => "child",
            Self::Budget => "budget",
        }
    }
}

/// What the messages of a transfer carry.
#[derive(Debug)]
enum Body {
    /// The version of the zone that answered at the decision, in the order of
    /// [`zone::Zone::transfer_order`].
    Whole(Arc<zone::Zone>),
    /// The differences from the serial of the client, oldest first. It holds no version of the
    /// zone. Boxed, so a transfer stays as small as one of the whole zone.
    Incremental(Box<Run>),
}

/// The run of differences of an incremental transfer.
#[derive(Debug)]
struct Run {
    /// The SOA record of the zone, which opens and closes the answer and ends the run.
    soa: Record<'static>,
    run: Vec<Arc<Difference>>,
    /// The id, the apex and the serial of the zone, for the lines of the transfer.
    zone: zone::ZoneId,
    apex: Name<'static>,
    serial: Serial,
}

impl Body {
    fn zone(&self) -> &zone::ZoneId {
        match self {
            Self::Whole(zone) => zone.id(),
            Self::Incremental(run) => &run.zone,
        }
    }

    fn apex(&self) -> &Name<'static> {
        match self {
            Self::Whole(zone) => zone.apex(),
            Self::Incremental(run) => &run.apex,
        }
    }

    fn serial(&self) -> Serial {
        match self {
            Self::Whole(zone) => zone.served_soa().serial,
            Self::Incremental(run) => run.serial,
        }
    }
}

#[cfg(test)]
thread_local! {
    /// How many times this thread priced a run of differences, so a test holds that a client that
    /// finds every place taken costs no walk of a run.
    pub(crate) static FOOTPRINTS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// What a run of differences holds against the retained budget: each difference by
/// [`Difference::heap_bound`] and the block of its `Arc`, the slots of the vector, and the SOA
/// record. A difference that the live list shares counts whole, which over-counts and so fails
/// safe.
pub(crate) fn run_footprint(soa: &Record<'static>, run: &[Arc<Difference>]) -> usize {
    #[cfg(test)]
    FOOTPRINTS.with(|counted| counted.set(counted.get() + 1));
    let block = dns_proto::heap_block(2 * size_of::<usize>() + size_of::<Difference>());
    let each = run
        .iter()
        .map(|difference| difference.heap_bound().saturating_add(block));
    let slots = dns_proto::heap_block(run.len().saturating_mul(size_of::<Arc<Difference>>()));
    each.fold(
        slots.saturating_add(soa.heap_bound()),
        usize::saturating_add,
    )
}

/// One zone transfer that the decision admitted. It owns what the stream needs:
/// the version of the zone that answered at the decision, the ID, the question and the RD bit of
/// the query, the DO bit of its OPT record, the deadline and the gate of its connection.
#[derive(Debug)]
pub struct Transfer {
    body: Body,
    id: u16,
    /// The question as the query wrote it, which the first message copies.
    question: Question<'static>,
    recursion_desired: bool,
    /// The DO bit of the OPT record of the query, or `None` where it carried none.
    dnssec_ok: Option<bool>,
    /// The payload size of this server, which the OPT record of the first message gives.
    payload_size: u16,
    /// The seconds of EDNS EXPIRE of the zone, read at the admission, where the query asked for
    /// the option (RFC 7314 section 3). The OPT record of the first message carries them.
    expire: Option<u32>,
    kind: TransferKind,
    /// Why an IXFR of the kind `IxfrWhole` gets the whole zone, where the gate is open.
    reason: Option<WholeReason>,
    /// The serial of the client of an IXFR, for the line of its end.
    from: Option<Serial>,
    deadline: tokio::time::Instant,
    /// The places of the transfer and the version it holds, which go back when it drops.
    held: Held,
    /// When it was admitted, for the line of its end.
    started: std::time::Instant,
    /// The messages, records and octets that the stream gave, for the line of its end.
    sent: [AtomicU64; 3],
    /// [`Transfer::end`] ran, so the drop notes nothing more.
    ended: bool,
    /// The signer of each message, where the query was signed. The writer of the connection signs
    /// each message with it right before the write.
    seal: Option<Seal>,
    /// How it travels, boxed, so that `Streamed` and the decision stay within the bound of clippy
    /// on the size of a variant.
    carried: Box<Carried>,
}

/// How a transfer travels: the gate of its connection, its transport, the key of the client
/// certificate of its channel, and the padding of its messages.
#[derive(Debug)]
struct Carried {
    gate: Option<Arc<ConnectionGate>>,
    /// The transport of the query, for the counter and the lines of its end.
    transport: Transport,
    /// The pin of the key of the client certificate of its channel, for the line of its end.
    client_key: Option<KeyPin>,
    /// The padding of each message over TLS and QUIC, where the query carried an OPT record.
    padding: Option<Padding>,
}

/// Why the messages of a transfer stopped before the closing SOA. The transport then ends the
/// transfer with [`Transfer::terminator`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Stop {
    /// A record that no message holds, even alone.
    Oversized(Oversized),
    /// The next message would pass the octets of the hour of the client.
    Octets,
}

/// How a transfer ended, which the transport tells [`Transfer::end`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ended {
    /// The last message went out.
    Sent,
    /// It ended before its last message.
    Cut(CutReason),
}

/// Why a transfer ended before its last message, the label of its log line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CutReason {
    /// The peer closed or reset the connection, or a write failed.
    PeerClosed,
    /// The peer read nothing for the write timeout.
    PeerStoppedReading,
    /// The 10 minutes of the transfer ran out.
    TimeLimit,
    /// The gate of the connection drains.
    Drain,
    /// A record fits no message.
    Oversized,
    /// The octets of the hour of the client ran out.
    Octets,
}

impl CutReason {
    pub const fn label(self) -> &'static str {
        match self {
            Self::PeerClosed => "peer-closed",
            Self::PeerStoppedReading => "peer-stopped-reading",
            Self::TimeLimit => "time-limit",
            Self::Drain => "drain",
            Self::Oversized => "oversized",
            Self::Octets => "octets",
        }
    }
}

/// Count one transfer query over `transport` that ended as `outcome` in `dns_transfers_total`.
fn outcome(transport: Transport, kind: &'static str, outcome: &'static str) {
    counter!(telemetry::TRANSFERS, "kind" => kind, "outcome" => outcome,
        "transport" => transport.label())
    .increment(1);
}

impl Transfer {
    /// The whole zone `zone`, for an AXFR or an IXFR of the kind `kind`, with the reason of a
    /// whole IXFR where the gate is open, on the channel `channel`.
    fn whole(
        zone: &Arc<zone::Zone>,
        request: &Message<'_>,
        ctx: &QueryContext,
        kind: (TransferKind, Option<WholeReason>),
        held: Held,
        channel: zone::Channel,
    ) -> Self {
        let body = Body::Whole(Arc::clone(zone));
        Self::new(body, request, ctx, kind, held, channel)
    }

    /// The differences `run` of `zone` from the serial of the client, which end at `soa`, the SOA
    /// record of `zone`, on the channel `channel`.
    fn incremental(
        zone: &zone::Zone,
        (soa, run): (Record<'static>, Vec<Arc<Difference>>),
        request: &Message<'_>,
        ctx: &QueryContext,
        held: Held,
        channel: zone::Channel,
    ) -> Self {
        let body = Body::Incremental(Box::new(Run {
            soa,
            run,
            zone: zone.id().clone(),
            apex: zone.apex().clone(),
            serial: zone.served_soa().serial,
        }));
        Self::new(
            body,
            request,
            ctx,
            (TransferKind::IxfrIncremental, None),
            held,
            channel,
        )
    }

    /// The same transfer, whose first message carries `expire` as its EDNS EXPIRE.
    fn with_expire(mut self, expire: Option<u32>) -> Self {
        self.expire = expire;
        self
    }

    /// Over TLS and QUIC each message pads by the rule of an answer of its transport, which reads
    /// the OPT record of the query.
    fn new(
        body: Body,
        request: &Message<'_>,
        ctx: &QueryContext,
        (kind, reason): (TransferKind, Option<WholeReason>),
        held: Held,
        channel: zone::Channel,
    ) -> Self {
        let client_key = match channel {
            zone::Channel::Encrypted { client_key } => client_key,
            zone::Channel::Plain => None,
        };
        Self {
            body,
            id: request.id,
            question: request.questions[0].clone().into_owned(),
            recursion_desired: request.flags.recursion_desired(),
            dnssec_ok: request.edns.as_ref().map(|edns| edns.dnssec_ok),
            payload_size: ctx.max_udp_payload(),
            expire: None,
            kind,
            reason,
            from: match kind {
                TransferKind::Axfr => None,
                TransferKind::IxfrWhole | TransferKind::IxfrIncremental => client_serial(request),
            },
            deadline: tokio::time::Instant::now() + TRANSFER_TIME,
            held,
            started: std::time::Instant::now(),
            sent: [AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0)],
            ended: false,
            seal: None,
            carried: Box::new(Carried {
                gate: ctx.gate().cloned(),
                transport: ctx.transport(),
                client_key,
                padding: crate::reply::padding_for(request, ctx.transport()),
            }),
        }
    }

    /// The same transfer, each message of which `seal` signs at its write.
    pub(crate) fn with_seal(mut self, seal: Seal) -> Self {
        self.seal = Some(seal);
        self
    }

    /// The signer of the messages of a transfer of a signed query, which the writer of the
    /// connection calls on each message and on the terminator, in the order of its writes. `None`
    /// for an unsigned query.
    pub fn seal(&self) -> Option<&Seal> {
        self.seal.as_ref()
    }

    /// Each message of the transfer, whole and without the two-octet length of TCP, the first
    /// included: `Pack` over [`zone::Zone::transfer_order`] of the version that the decision took,
    /// or over the SOA of the zone, the records of each difference of its run in the order of RFC
    /// 1995 section 4, and the SOA again.
    ///
    /// A transfer with a seal keeps the room of its TSIG record on every message. Each message is
    /// charged to the octets of the hour of the client before it is given, with that room, so the
    /// limit is a bound, two transfers of one client together included. A message that
    /// does not fit gives [`Stop::Octets`] and is not charged. A record that fits no message gives
    /// [`Stop::Oversized`], and its warning names its owner and its type. A stop is the last item.
    pub fn messages(&self) -> impl Iterator<Item = Result<Vec<u8>, Stop>> + '_ {
        let edns = self.dnssec_ok.map(|dnssec_ok| {
            let mut edns = Edns::new(self.payload_size);
            edns.dnssec_ok = dnssec_ok;
            edns
        });
        let mut stopped = false;
        let trailer = self.seal.as_ref().map_or(0, Seal::trailer_len);
        let records: Box<dyn Iterator<Item = &Record<'static>> + Send + '_> = match &self.body {
            Body::Whole(zone) => Box::new(zone.transfer_order()),
            Body::Incremental(run) => Box::new(
                std::iter::once(&run.soa)
                    .chain(run.run.iter().flat_map(|difference| difference.records()))
                    .chain(std::iter::once(&run.soa)),
            ),
        };
        Pack::new(
            self.id,
            self.question.clone(),
            self.recursion_desired,
            edns.as_ref(),
            self.payload_size,
            trailer,
            records,
        )
        .with_expire(crate::expire::option(self.expire))
        .with_padding(self.carried.padding)
        .map_while(move |message| {
            if stopped {
                return None;
            }
            let given = match message {
                Ok(message) => match self
                    .held
                    .charge(message.len() + trailer, std::time::Instant::now())
                {
                    true => {
                        let records = message
                            .get(6..8)
                            .map_or(0, |count| u16::from_be_bytes([count[0], count[1]]));
                        let len = u64::try_from(message.len() + trailer).unwrap_or(u64::MAX);
                        for (sent, more) in self.sent.iter().zip([1, u64::from(records), len]) {
                            sent.fetch_add(more, Ordering::Relaxed);
                        }
                        counter!(telemetry::TRANSFER_BYTES).increment(len);
                        Ok(message)
                    }
                    false => Err(Stop::Octets),
                },
                Err(oversized) => {
                    tracing::warn!(zone = %self.body.zone(), owner = %oversized.owner,
                        rtype = %oversized.rtype, length = oversized.len,
                        "a record is too large for a zone transfer");
                    Err(Stop::Oversized(oversized))
                }
            };
            stopped = given.is_err();
            Some(given)
        })
    }

    /// The one message that ends the transfer early with `rcode`: the ID, QR set, the question, AA
    /// and RA clear, and an OPT record where the query carried one (RFC 5936 section 2.2). It is not
    /// charged to the octets, so every stream can end. Over TLS and QUIC it pads as each message of
    /// the transfer does, with the room of its TSIG record where the transfer has a seal.
    pub fn terminator(&self, rcode: Rcode) -> Vec<u8> {
        let trailer = self.seal.as_ref().map_or(0, Seal::trailer_len);
        self.padded_terminator(rcode, trailer)
    }

    /// [`Transfer::terminator`], with `trailer` octets kept for the TSIG record that follows it.
    /// The message alone ends on the block of the padding, or pads as far as the ceiling less the
    /// trailer, or goes unpadded where fewer than the 4 octets of the option header are left.
    fn padded_terminator(&self, rcode: Rcode, trailer: usize) -> Vec<u8> {
        let mut query = Message::query(self.id, Opcode::QUERY, self.question.clone());
        query.flags = query.flags.with_recursion_desired(self.recursion_desired);
        query.edns = self.dnssec_ok.map(|dnssec_ok| {
            let mut edns = Edns::new(self.payload_size);
            edns.dnssec_ok = dnssec_ok;
            edns
        });
        let mut message = Message::response_to(&query, self.payload_size);
        message.set_rcode(rcode);
        let mut out = Vec::new();
        let padding = self.carried.padding.and_then(|padding| {
            let block = std::num::NonZeroU16::new(padding.block())?;
            let room = u16::try_from(trailer).unwrap_or(u16::MAX);
            Some(Padding::new(block, padding.ceiling().saturating_sub(room)))
        });
        if let Some(padding) = padding
            && message
                .write_within_padded(&mut out, MAX_MESSAGE_LEN.saturating_sub(trailer), padding)
                .is_ok()
        {
            return out;
        }
        out.clear();
        // A header, one question and an OPT record with no option always write.
        let _ = message.write(&mut out);
        out
    }

    /// Note how the transfer ended: its line, and `dns_transfers_total`. A transfer dropped with no
    /// word ended as `peer-closed`, which is what a cancelled task of a connection is.
    pub fn end(mut self, ended: Ended) {
        self.note(ended);
        self.ended = true;
    }

    fn note(&self, ended: Ended) {
        let [messages, records, octets] = self
            .sent
            .each_ref()
            .map(|sent| sent.load(Ordering::Relaxed));
        let (zone, serial, client) = (self.body.zone(), self.body.serial().value(), self.client());
        let transport = self.carried.transport.label();
        match ended {
            Ended::Sent => {
                outcome(self.carried.transport, self.kind.family(), "sent");
                // `from` for an IXFR, `differences` for an incremental one, and `reason` for a
                // whole one where the gate is open: a field of `None` is not written.
                let differences = match &self.body {
                    Body::Incremental(run) => Some(run.run.len()),
                    Body::Whole(_) => None,
                };
                // `client_key` where the client showed a certificate.
                tracing::info!(%zone, apex = %self.body.apex(), serial, %client, transport,
                    client_key = self.carried.client_key.as_ref().map(tracing::field::display),
                    kind = self.kind.label(), from = self.from.map(Serial::value), differences,
                    reason = self.reason.map(WholeReason::label), records, messages, octets,
                    seconds = self.started.elapsed().as_secs_f64(), "sent a zone transfer");
            }
            Ended::Cut(reason) => {
                outcome(self.carried.transport, self.kind.family(), "cut");
                tracing::info!(%zone, serial, %client, transport, reason = reason.label(), records,
                    "cut a zone transfer");
            }
        }
    }

    /// The ID of the query, which every message carries.
    pub fn id(&self) -> u16 {
        self.id
    }

    pub fn kind(&self) -> TransferKind {
        self.kind
    }

    /// Why an IXFR gets the whole zone where the gate is open, or `None`.
    pub fn reason(&self) -> Option<WholeReason> {
        self.reason
    }

    /// The end of the time of the transfer, 10 minutes after its admission.
    pub fn deadline(&self) -> tokio::time::Instant {
        self.deadline
    }

    /// The gate of the connection, which a transfer reads before each message.
    pub fn gate(&self) -> Option<&Arc<ConnectionGate>> {
        self.carried.gate.as_ref()
    }

    /// The client the transfer is for: the address that `query_from` judged.
    pub fn client(&self) -> std::net::IpAddr {
        self.held.client()
    }

    /// The apex of the zone that the transfer sends.
    pub fn apex(&self) -> &Name<'static> {
        self.body.apex()
    }

    /// The version of the zone that a whole transfer sends, for a test. An incremental transfer
    /// holds none.
    #[cfg(test)]
    pub(crate) fn zone(&self) -> &Arc<zone::Zone> {
        match &self.body {
            Body::Whole(zone) => zone,
            Body::Incremental(_) => panic!("an incremental transfer holds no zone"),
        }
    }
}

impl Drop for Transfer {
    fn drop(&mut self) {
        if !self.ended {
            self.note(Ended::Cut(CutReason::PeerClosed));
        }
    }
}

impl Policy {
    /// Whether `requester` can transfer `zone`: a rule of the zone allows it, and its address is
    /// inside the `query_from` of the zone. The rules of the zone's `zone.toml`
    /// replace those of `[zones]` whole, and rules of its own with no rule close the zone.
    pub(crate) fn may_transfer(&self, zone: &zone::Zone, requester: &zone::Requester) -> bool {
        let rules = zone
            .overrides()
            .transfer()
            .unwrap_or(&self.settings.zone_transfer);
        rules.allows(requester)
            && update::in_query_from(zone, &self.settings.zone_query_from, requester.address())
    }
}

/// The places of the zone transfers that one client holds now: the transfers of its address, and
/// those of every address of its prefix, its own included.
///
/// Each limit allows 2. The plan of the NOTIFY rounds reads them, so a round does not lead a
/// secondary to a transfer that the places refuse. It is a reading of a moment: a transfer can
/// start or end right after it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TransferPlaces {
    pub address: usize,
    pub prefix: usize,
}

impl DnsService {
    /// The places of a transfer that `client` and its prefix hold now, which every clone and every
    /// revision share. The prefix is the one of [`crate::rate::prefix_of`], and an IPv4 address
    /// in its IPv6 form reads as IPv4, as each client of a transfer does.
    pub fn transfer_places(&self, client: std::net::IpAddr) -> TransferPlaces {
        self.inner.transfers.places_of(client.to_canonical())
    }

    /// The decision on a transfer query, in order: the transport, the shape of the query, then the
    /// zone and the client. A client learns that a zone exists only where the zone allows it, by
    /// the rule of the update path. The stop of the zone is read at `clock`.
    pub(crate) fn decide_transfer<'a>(
        &self,
        request: &Message<'a>,
        ctx: &QueryContext,
        policy: &Policy,
        entry: Entry,
        clock: &crate::stop::Clock,
    ) -> Decision<'a> {
        if let Some(refusal) = crate::edns_refusal(request) {
            return Decision::answer(refusal);
        }
        let question = &request.questions[0];
        let name = &question.name;
        // An IXFR over UDP behind the gate `Incremental` takes the checks of the shape, the zone,
        // the client, the state and the descendants of TCP, with the same codes, and gets the SOA
        // of the zone alone. `handle` over plain
        // TCP stays refused: a transfer over TCP goes through the stream entry alone, which the
        // listener of plain TCP calls.
        let datagram = entry == Entry::Single
            && ctx.transport() == Transport::Udp
            && question.qtype == RecordType::IXFR
            && policy.settings.ixfr == Ixfr::Incremental;
        let refused = |reason: &'static str, text: Option<&'static str>| {
            let coded = datagram || !ctx.transport().is_datagram();
            Decision::answer(refuse(ctx, name, reason, (coded, text)))
        };
        // 1. The transport and its session: plain TCP, TLS and QUIC through the stream entry alone,
        // and the IXFR over UDP above. Over UDP the refusal of the transport carries no code, so it
        // is no larger than the query of a source that can be forged. A refusal here comes before
        // the zone and before the start, so it tells nothing of the zones and spends no start.
        let channel = match channel_of(ctx, entry, datagram) {
            Ok(channel) => channel,
            Err((reason, text)) => return refused(reason, text),
        };
        // Every transfer query on a stream that passed step 1 is a start of its client, over TCP,
        // TLS and QUIC alike, signed or not, a FORMERR and a refusal of the transfer rules
        // included. A request that the TSIG check refuses never comes here, so it spends none. The limit of the starts is enforced after the
        // descendants, so a code decided before it wins, and a stranger never meets it. An IXFR
        // over UDP spends no start, since it takes no place and no octet of a transfer.
        let now = std::time::Instant::now();
        if !datagram {
            self.inner.transfers.start(ctx.client_ip(), now);
        }
        // 2. The shape. Neither query holds a record in its answer section, nor an additional
        // record but its OPT record, which the parse lifts out of the section. So a TSIG record is
        // FORMERR. The authority section of an AXFR query is empty, and that of an IXFR query holds
        // the SOA of the client's version alone (RFC 1995 section 3), whose serial is C.
        let client_serial = match question.qtype {
            RecordType::IXFR => client_serial(request),
            _ => request.authorities.is_empty().then_some(Serial::new(0)),
        };
        let Some(client_serial) =
            client_serial.filter(|_| request.answers.is_empty() && request.additionals.is_empty())
        else {
            return Decision::answer(Answer::code(Rcode::FORMERR));
        };
        // 3. The zone and the client, by the rule of the update path: a client learns that a zone
        // exists only where the zone allows it. The address is the one that `query_from` judges,
        // the key the one whose signature passed every check, which a rule of `key` reads, and the
        // channel the one of step 1, which `encrypted` and `client_certificate` read.
        let requester = match ctx.signed_by() {
            Some(key) => zone::Requester::new(ctx.client_ip()).with_key(key.clone()),
            None => zone::Requester::new(ctx.client_ip()),
        }
        .with_channel(channel);
        let settings = &policy.settings;
        let zones = &settings.zones;
        // A zone turned off answers no name, and a stub holds no record of its zone, so each
        // reads as a name outside every zone. The stubs come before `covering_in`, because a stub
        // sits at a cut of a primary, which `covering_in` finds. A stub at the name counts on or
        // off; one that covers it counts where it is on.
        let stubbed = settings.stubs.iter().any(|stub| stub.apex() == name)
            || settings.stubs.covering(name).is_some();
        if zones.turned_off_at(name).is_some() || stubbed {
            return refused("outside", None);
        }
        let Some(zone) = zones.at_apex(name) else {
            // A name below the apex of a zone: NOTAUTH to a client that the zone allows, and the
            // refusal of a name outside every zone to any other.
            return match zones
                .covering_in(name, zone::Origin::Operator)
                .filter(|zone| policy.may_transfer(zone, &requester))
            {
                Some(_) => {
                    counter!(telemetry::REFUSED, "reason" => telemetry::REFUSED_TRANSFER)
                        .increment(1);
                    tracing::debug!(%name, client = %requester.address(), reason = "below",
                        "refused a zone transfer");
                    Decision::answer(
                        Answer::code(Rcode::NOTAUTH).with_extended(InfoCode::NOT_AUTHORITATIVE),
                    )
                }
                None => refused("outside", None),
            };
        };
        if !policy.may_transfer(zone, &requester) {
            // The text goes to a client that the zone allows over TLS or QUIC alone. It chooses
            // the text and never the answer, and it comes before the state of the zone.
            return match allowed_if_encrypted(policy, zone, &requester) {
                true => refused("plain", Some(ENCRYPTED_ONLY)),
                false => refused("stranger", None),
            };
        }
        // 4. The state, for a client that the zone allows. A stopped zone answers SERVFAIL for
        // every name, a transfer included, for each reason that the witness stops one, and so does
        // a copy past its deadline. A zone with an ANAME stays refused: a secondary cannot read the
        // ANAME, and the set flattened from it changes with no new serial.
        //
        // EDNS EXPIRE comes from the same load of the cell. It is read here, after the checks of
        // the client, so a client that the zone does not allow never makes the server read the
        // deadline of a copy.
        let served = crate::stop::served(zone, clock);
        if let crate::stop::Served::Stopped(_) = served {
            if !datagram {
                outcome(ctx.transport(), kind_of(question.qtype), "failed");
            }
            return Decision::answer(Answer::code(Rcode::SERVFAIL));
        }
        let expire = expire_of(request, zone, served);
        if !zone.anames().is_empty() {
            return refused("aname", Some(ANAME));
        }
        // 5. The descendants: a transfer holds every record of the zone below the apex
        // of a hosted zone, which the query path answers from that zone under its `query_from`.
        if descendant_refuses(policy, zone, requester.address()) {
            return refused("descendant", Some(DESCENDANT));
        }
        // Over UDP, the SOA alone, whether the client holds the serial of the zone or is behind
        // it: a client behind asks again over TCP. The answer is no transfer. It calls no
        // `Zones::differences`, walks no difference, prices no run and keeps no `Arc` of one,
        // and it takes no place and spends no limit of a transfer.
        if datagram {
            // Inside the whole-zone time of its apex, a client at any serial must take the whole
            // zone, which never goes over UDP: TC with no record sends it to TCP. The check reads
            // whether the list is empty and why it started empty, and no difference.
            let behind = client_serial != zone.served_soa().serial
                && !client_serial.is_ahead_of(zone.served_soa().serial);
            return Decision::answer(match zones.in_whole_zone_time(zone) {
                true => {
                    // No SOA goes, so no line says that one did.
                    IxfrAnswer::OverTcp(Some(WholeReason::WholeZoneTime)).count(ctx);
                    over_tcp().with_expire(expire)
                }
                false => {
                    let answer = match behind {
                        true => IxfrAnswer::OverTcp(None),
                        false => IxfrAnswer::Current,
                    };
                    with_the_soa(zone, ctx, client_serial, answer).with_expire(expire)
                }
            });
        }
        // 6. The limits. The starts first, which an IXFR that is current spends too, and then the
        // places, the octets and the versions of a transfer, which such an IXFR takes none of.
        let busy = |limit: Limit| {
            outcome(ctx.transport(), kind_of(question.qtype), "busy");
            tracing::debug!(zone = %zone.id(), client = %requester.address(), limit = limit.label(),
                "refused a zone transfer at a limit");
            Decision::answer(Answer::code(Rcode::SERVFAIL))
        };
        if let Err(limit) = self.inner.transfers.starts_within(requester.address(), now) {
            return busy(limit);
        }
        // IXFR, as the maintainer chose on 2026-10-28. Where the serial C of the client equals
        // the serial Z of the zone, or is ahead of it, the answer is one message with the SOA of
        // the zone, which takes no place of a transfer. Every other case, a distance of exactly
        // 2^31 included, gets the whole zone in the form of AXFR, so a client never keeps a copy
        // that is not the one this server serves (RFC 1995 sections 2 and 4, RFC 1982).
        //
        // Behind the gate `Incremental`, a client behind the zone gets the differences from its
        // serial where the list of the zone holds them, and the whole zone with a reason where it
        // does not. Under the gate `Whole` no list is read. Inside the whole-zone time of its apex,
        // every IXFR gets the whole zone, a client at the serial of the zone or ahead of it too: a
        // new history can reuse the serial of an old content that the client still holds.
        let whole_zone_time = settings.ixfr == Ixfr::Incremental && zones.in_whole_zone_time(zone);
        let kind = match question.qtype {
            RecordType::IXFR => {
                let serial = zone.served_soa().serial;
                let held = client_serial == serial || client_serial.is_ahead_of(serial);
                if held && !whole_zone_time {
                    // `dns_transfers_total` counts the SOA answer over TCP as sent, as it did
                    // before.
                    outcome(ctx.transport(), TransferKind::IxfrWhole.family(), "sent");
                    return Decision::answer(
                        with_the_soa(zone, ctx, client_serial, IxfrAnswer::Current)
                            .with_expire(expire),
                    );
                }
                TransferKind::IxfrWhole
            }
            _ => TransferKind::Axfr,
        };
        // The place first, for every transfer, so a client that finds every place taken costs no
        // read of a list and no walk of a run. The place then holds the run or the version, each
        // under one hold of the lock of the counts.
        let place = match self.inner.transfers.place(requester.address(), now) {
            Ok(place) => place,
            Err(limit) => return busy(limit),
        };
        let (place, reason) = match (kind, settings.ixfr) {
            (TransferKind::IxfrWhole, Ixfr::Incremental) if whole_zone_time => {
                (place, Some(WholeReason::WholeZoneTime))
            }
            (TransferKind::IxfrWhole, Ixfr::Incremental) => {
                match run_of(zones, zone, client_serial) {
                    // The second guard: a cut that the differences add or remove can sit between
                    // C and Z alone.
                    Ok(run)
                        if child_refuses(
                            zones,
                            &settings.zone_query_from,
                            &run.1,
                            requester.address(),
                        ) =>
                    {
                        (place, Some(WholeReason::Child))
                    }
                    Ok(run) => {
                        let footprint = run_footprint(&run.0, &run.1);
                        match place.with_run(footprint) {
                            Ok(held) => {
                                IxfrAnswer::Incremental.count(ctx);
                                return Decision::Transfer(
                                    Transfer::incremental(zone, run, request, ctx, held, channel)
                                        .with_expire(expire),
                                );
                            }
                            // The whole zone then takes the place, through the admission of its
                            // version, which can refuse it in turn.
                            Err((place, Limit::Budget)) => (place, Some(WholeReason::Budget)),
                            Err((_, limit)) => return busy(limit),
                        }
                    }
                    Err(reason) => (place, Some(reason)),
                }
            }
            _ => (place, None),
        };
        match place.with_version(zone) {
            Ok(held) => {
                if kind == TransferKind::IxfrWhole {
                    IxfrAnswer::Whole(reason).count(ctx);
                }
                Decision::Transfer(
                    Transfer::whole(zone, request, ctx, (kind, reason), held, channel)
                        .with_expire(expire),
                )
            }
            Err(limit) => busy(limit),
        }
    }

    /// Note the start of an admitted transfer as any answer is noted: its row of the query log,
    /// with the code of its first message and no count of its records, which only the stream
    /// knows, and the counters of an answer. Answers the transfer.
    pub(crate) fn admitted(
        &self,
        transfer: Transfer,
        request: &Message<'_>,
        ctx: &QueryContext,
        policy: &Policy,
        asker: Asker<'_>,
    ) -> Transfer {
        let mut response = Message::response_to(request, ctx.max_udp_payload());
        response.flags = response.flags.with_authoritative(true);
        let waited = ctx.received_at().elapsed();
        {
            let meters = self.inner.meters.now();
            meters.count_response(ctx.transport(), response.rcode());
            meters.record_duration(ctx.transport(), waited);
        }
        if let Some(log) = &self.inner.queries {
            log.record(row_for(
                log,
                request,
                &response,
                ctx,
                &policy.settings,
                asker,
                Outcome {
                    source: Source::Local,
                    upstream: None,
                    path: None,
                    blocked: None,
                    policy: query_log::PolicyState::Applied,
                    validation: None,
                    extended_errors: Vec::new(),
                },
                waited,
            ));
        }
        transfer
    }
}

/// Step 1 of the decision: the channel of a transfer query from `ctx` through `entry`, or the
/// reason of its refusal and its text. An IXFR over UDP behind the gate (`datagram`) and plain TCP
/// through the stream entry are plain, whatever session a caller set. TLS and QUIC through the
/// stream entry are encrypted where their session says TLS 1.3 and the ALPN of the transport, with
/// the key of the client certificate of the session. Every other case is refused, a TLS or QUIC
/// context with no session included.
fn channel_of(
    ctx: &QueryContext,
    entry: Entry,
    datagram: bool,
) -> Result<zone::Channel, (&'static str, Option<&'static str>)> {
    if datagram {
        return Ok(zone::Channel::Plain);
    }
    let alpn = match (entry, ctx.transport()) {
        (Entry::Stream, Transport::Tcp) => return Ok(zone::Channel::Plain),
        (Entry::Stream, Transport::Tls) => Alpn::Dot,
        (Entry::Stream, Transport::Quic) => Alpn::Doq,
        _ => return Err(("transport", None)),
    };
    let Some(session) = ctx.session() else {
        return Err(("transport", None));
    };
    // The texts name TLS and `dot`, so a QUIC session that breaks the rule, which no QUIC
    // handshake of this server gives, gets the reason alone.
    let tls = alpn == Alpn::Dot;
    if session.version != TlsVersion::Tls13 {
        return Err(("tls-version", tls.then_some(NEEDS_TLS_13)));
    }
    if session.alpn != Some(alpn) {
        return Err(("tls-alpn", tls.then_some(NEEDS_DOT)));
    }
    Ok(zone::Channel::Encrypted {
        client_key: session.client_key,
    })
}

/// Whether `requester`, which the rules of `zone` refuse on a plain channel, is a client that the
/// rules and the `query_from` of `zone` allow over TLS or QUIC with no client certificate, and that
/// no zone below refuses. Such a client gets the text [`ENCRYPTED_ONLY`] with its REFUSED. A
/// client on an encrypted channel never does: no certificate allows less than one.
fn allowed_if_encrypted(policy: &Policy, zone: &zone::Zone, requester: &zone::Requester) -> bool {
    let encrypted = zone::Channel::Encrypted { client_key: None };
    requester.channel() == zone::Channel::Plain
        && policy.may_transfer(zone, &requester.clone().with_channel(encrypted))
        && !descendant_refuses(policy, zone, requester.address())
}

/// Whether a hosted zone below the apex of `zone` refuses `client` by its `query_from`, whose
/// default is the `query_from` of `[zones]`: a transfer would hold every record of that zone.
fn descendant_refuses(policy: &Policy, zone: &zone::Zone, client: std::net::IpAddr) -> bool {
    let settings = &policy.settings;
    settings
        .zones
        .descendants(zone)
        .any(|below| !update::in_query_from(below, &settings.zone_query_from, client))
}

/// The differences of `zone` from `client`, the serial of a client behind it, with the SOA record
/// that ends them, or the reason that it gets the whole zone. The list comes from the set that
/// holds `zone`, so it is the list of that very zone or none (`Zones::differences`). Its SOA must
/// be the SOA of the zone in full.
fn run_of(
    zones: &zone::Zones,
    zone: &zone::Zone,
    client: Serial,
) -> Result<(dns_proto::Record<'static>, Vec<Arc<Difference>>), WholeReason> {
    // C is neither Z nor ahead of it here, so where Z is not ahead of C either, the two lie
    // exactly 2^31 apart.
    if !zone.served_soa().serial.is_ahead_of(client) {
        return Err(WholeReason::Undefined);
    }
    let Some(list) = zones.differences(zone) else {
        return Err(WholeReason::Empty);
    };
    if !list.ends_at(zone) {
        return Err(WholeReason::Stale);
    }
    if list.is_empty() {
        return Err(WholeReason::Empty);
    }
    let run = list.since(client).ok_or(WholeReason::NotHeld)?;
    Ok((list.soa().clone(), run.to_vec()))
}

/// Whether a hosted zone at an owner below the apex of an NS or a DS record of `run` refuses
/// `client` by its `query_from`, whose default is `query_from`: then an IXFR gets the whole zone,
/// with the reason `child`. The descendants of the zone refused such a client already, so this
/// guard holds the owners of the differences should that check ever change.
fn child_refuses(
    zones: &zone::Zones,
    query_from: &[dns_proto::IpNet],
    run: &[Arc<Difference>],
    client: std::net::IpAddr,
) -> bool {
    run.iter()
        .flat_map(|difference| difference.cuts())
        .filter_map(|owner| zones.at_apex(owner))
        .any(|below| !update::in_query_from(below, query_from, client))
}

/// The kind of `dns_transfers_total` of a query of `qtype`: `axfr`, or `ixfr`.
fn kind_of(qtype: RecordType) -> &'static str {
    match qtype {
        RecordType::IXFR => TransferKind::IxfrWhole.family(),
        _ => TransferKind::Axfr.family(),
    }
}

/// Count `answer`, an answer of one SOA to an IXFR from `from`, and give it with its debug line,
/// which the writer logs once the written answer carries the SOA: an SOA too large for the client
/// over UDP goes as TC with no record, and says nothing.
fn with_the_soa<'a>(
    zone: &zone::Zone,
    ctx: &QueryContext,
    from: Serial,
    answer: IxfrAnswer,
) -> Answer<'a> {
    answer.count(ctx);
    let line = SoaLine {
        zone: zone.id().clone(),
        client: ctx.client_ip(),
        from,
        serial: zone.served_soa().serial,
        transport: ctx.transport().label(),
        kind: answer.label(),
    };
    Answer {
        soa_line: Some(Box::new(line)),
        ..current(zone)
    }
}

/// The debug line of an answer of one SOA to an IXFR: the poll of a secondary sends one per
/// refresh, so it is no line of `info`.
#[derive(Debug, Clone)]
pub(crate) struct SoaLine {
    zone: zone::ZoneId,
    client: std::net::IpAddr,
    from: Serial,
    serial: Serial,
    transport: &'static str,
    kind: &'static str,
}

impl SoaLine {
    /// Write the line, for an answer whose SOA went out.
    pub(crate) fn log(&self) {
        let Self {
            zone,
            client,
            from,
            serial,
            transport,
            kind,
        } = self;
        let (from, serial) = (from.value(), serial.value());
        tracing::debug!(%zone, %client, from, serial, transport, kind,
            "answered an IXFR with the SOA");
    }
}

/// The serial of the client in the authority section of an IXFR query: exactly one SOA record,
/// of class IN, at the name of the question, or `None`, which is FORMERR.
fn client_serial(request: &Message<'_>) -> Option<Serial> {
    match request.authorities.as_slice() {
        [record]
            if record.class == dns_proto::Class::IN && record.name == request.questions[0].name =>
        {
            match &record.rdata {
                dns_proto::RData::Soa(soa) => Some(soa.serial),
                _ => None,
            }
        }
        _ => None,
    }
}

/// The answer to an IXFR whose client holds the serial of the zone, or a newer one: one message
/// with the SOA record of the zone as the zone holds it, NOERROR and AA set (RFC 1995 section 2).
fn current<'a>(zone: &zone::Zone) -> Answer<'a> {
    Answer {
        records: zone.transfer_order().next().into_iter().cloned().collect(),
        authoritative: true,
        ..Answer::code(Rcode::NOERROR)
    }
}

/// The seconds of EDNS EXPIRE of `zone` that an answer to `request` carries, where the query asked
/// for the option, by `served`, what the zone answers at the clock of the query.
fn expire_of(
    request: &Message<'_>,
    zone: &zone::Zone,
    served: crate::stop::Served<'_>,
) -> Option<u32> {
    match crate::expire::asked(request) {
        true => crate::expire::seconds_of(zone, served),
        false => None,
    }
}

/// The answer that sends a client over UDP to TCP: NOERROR, AA and TC set, and no record.
fn over_tcp<'a>() -> Answer<'a> {
    Answer {
        authoritative: true,
        truncated: true,
        ..Answer::code(Rcode::NOERROR)
    }
}

/// The text of the refusal of a zone that holds an ANAME.
pub(crate) const ANAME: &str = "the zone holds an ANAME, which no transfer carries";

/// The text of the refusal of a zone below which a hosted zone refuses the client.
pub(crate) const DESCENDANT: &str = "a zone below this zone does not answer this client";

/// The text of the refusal of a client that the zone allows over TLS or QUIC alone, on a plain
/// channel.
pub(crate) const ENCRYPTED_ONLY: &str = "this zone transfers over TLS or QUIC alone";

/// The text of the refusal of a transfer over TLS 1.2.
pub(crate) const NEEDS_TLS_13: &str = "a zone transfer over TLS needs TLS 1.3";

/// The text of the refusal of a transfer over TLS with no ALPN `dot`.
pub(crate) const NEEDS_DOT: &str = "a zone transfer over TLS needs the ALPN dot";

/// [`prohibited`], counted under `dns_refused_total{reason="transfer"}` and noted at debug level:
/// a stranger can send one per packet, and the counter carries the volume.
fn refuse<'a>(
    ctx: &QueryContext,
    name: &dns_proto::Name<'_>,
    reason: &'static str,
    (coded, text): (bool, Option<&'static str>),
) -> Answer<'a> {
    counter!(telemetry::REFUSED, "reason" => telemetry::REFUSED_TRANSFER).increment(1);
    tracing::debug!(%name, client = %ctx.client_ip(), reason, "refused a zone transfer");
    prohibited(coded, text)
}

/// The refusal of a transfer: REFUSED, with Extended DNS Error 18 where `coded`. That is over a
/// connection, and for an IXFR over UDP past the check of the transport, which takes the codes of
/// TCP; the refusal of the transport over UDP carries none. `text` says why, where the client may
/// learn it. The code goes out only where the query carries an OPT record, as everywhere else.
fn prohibited<'a>(coded: bool, text: Option<&'static str>) -> Answer<'a> {
    let mut refused = Answer::code(Rcode::REFUSED);
    if coded {
        let error = ExtendedError::new(InfoCode::PROHIBITED);
        refused.extended.push(match text {
            Some(text) => error.with_text(text),
            None => error,
        });
    }
    refused
}

/// The first control byte from which an input of the target `pipeline` is over DoH on HTTP/3.
pub(crate) const HTTP3_FROM: u8 = 250;

/// What the first control byte of an input of the target `pipeline` picks: the transport, and the
/// quotient whose bits pick the rest. The fuzz target and the replay of its regressions
/// (`tests/regressions.rs`) read the byte through this one rule.
///
/// A byte below 250 is the transport of `byte % 5` (UDP, TCP, TLS, HTTPS, QUIC) and the quotient
/// `byte / 5`, as every saved input was written. A byte from 250 is DoH on HTTP/3, with the
/// quotient `byte - 250`: no saved seed or regression starts with such a byte, so each keeps its
/// meaning. In the target, an even quotient sends an update from the sender that the
/// rule of `home.arpa` names, and its second bit freezes the zone, so 250 is the named sender of a
/// served zone, 251 a stranger, 252 the named sender of a frozen zone and 253 a stranger of it.
#[doc(hidden)]
#[must_use]
pub fn fuzz_control(control: u8) -> (Transport, u8) {
    if control >= HTTP3_FROM {
        return (Transport::Http3, control - HTTP3_FROM);
    }
    let transport = match control % 5 {
        0 => Transport::Udp,
        1 => Transport::Tcp,
        2 => Transport::Tls,
        3 => Transport::Https,
        _ => Transport::Quic,
    };
    (transport, control / 5)
}
