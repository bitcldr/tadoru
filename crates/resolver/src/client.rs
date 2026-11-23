//! Send a query to an upstream resolver and bring back the answer.
//!
//! This is the first code in the server that trusts bytes from a machine we did not choose. The
//! parser assumes every packet is hostile; the job here is to decide which hostile packet is
//! pretending to be the answer we asked for.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, Ordering};
use std::time::Duration;

use dns_proto::{
    Class, Edns, MAX_MESSAGE_LEN, Message, Name, Padding, Question, Rcode, Record, RecordType,
};
use metrics::counter;
use tadoru_core::Destination;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::time::Instant;

use crate::alias_chain::ChainEnd;
use crate::allowance::{Allowance, BoundStep, Budget, Ceiling, Used};
pub use crate::budget::DEFAULT_MAX_SOCKETS;
use crate::budget::SocketBudget;
use crate::case::{CaseMarks, Read, randomise_case, read_reply};
use crate::connections::Outbound;
use crate::doh::{Doh, aged};
use crate::doq::Doq;
use crate::dot::Dot;
use crate::edns_marks::EdnsMarks;
use crate::error::UpstreamError;
use crate::offer::Offer;
use crate::payload_marks::PayloadMarks;
use crate::ports::{PortSet, TRIES};
use crate::proxy::{ProxyPassword, Way};
use crate::request::{Recursion, Request, Sending};
use crate::telemetry::{
    CASE_MISMATCHES, EDNS_FALLBACKS, EDNS_MARKS, PAYLOAD_FALLBACKS, PAYLOAD_MARKS, TCP_FALLBACKS,
    UNRANDOMISED_RETRIES, UPSTREAM_ANSWERS, UPSTREAM_FAILURES, UPSTREAM_MISMATCHES,
    UPSTREAM_QUERIES,
};
use crate::tls::TlsClients;
use crate::upstream::{Upstream, UpstreamAddress, UpstreamProtocol};

/// The largest reply we will read from a datagram.
///
/// A reply longer than this had its tail cut off by the kernel, which the
/// parser will reject. The EDNS payload size we advertise is smaller, so a
/// well-behaved upstream never reaches this.
pub(crate) const MAX_DATAGRAM: usize = 4096;

/// What one exchange with one address came back with.
///
/// The reply and the cost travel together, because a walk is bounded by what it spends and a
/// failure costs as much as an answer. One resolution has 64 queries, and the count here is what it
/// charges against them.
#[derive(Debug)]
pub struct Exchange {
    /// How many queries this exchange charges.
    ///
    /// Two where a truncated datagram sent the question again over a stream, or where a server
    /// refused the OPT record and the retry carried none. An attempt that failed before its bytes
    /// left the machine still charges one, because a walk has to be bounded by the work it does
    /// rather than by the packets that reached the network. A protocol this build cannot speak
    /// charges nothing, because nothing was attempted.
    pub queries: u32,
    /// The queries that left, by transport, which the caller takes from the allowance of the
    /// address and question (RFC 9520 section 3.1). An attempt that sent nothing is not here.
    pub used: Used,
    pub reply: Result<Message<'static>, UpstreamError>,
    /// Whether a DNS message from the server was read as the reply to a query of this exchange:
    /// an answer, a failure code, a reply in another case, a stream reply cut short, or a datagram
    /// with TC before the stream that followed it. The rest of an upstream reads it, because a
    /// server that replied is there, whatever the exchange ended in. A truncated datagram followed
    /// by a stream that timed out is such an exchange, and its last error alone said silence.
    pub replied: bool,
    /// Whether a datagram of this exchange with an OPT record that offered more than 1232 bytes
    /// got no reply until its deadline. The walk asks such an address once more at 1232 where no
    /// other address of the zone is left.
    pub lost_large: bool,
}

impl Exchange {
    /// The most one exchange charges. A datagram and the stream after it, then the two again
    /// without the OPT record where the server refused it, and one more stream in the caller's
    /// case where the stream without the record came back in another case. Two datagrams and three
    /// streams, inside the allowance of three per transport. The walk once reserved this much
    /// before each exchange, and its budget now holds at each query instead. The first version
    /// said four, and missed the last stream. Found while planning the allowance.
    pub const MOST_QUERIES: u32 = 5;

    /// `queries` and `reply`, with what left to be filled in by the exchange that owns them.
    fn new(queries: u32, reply: Result<Message<'static>, UpstreamError>) -> Self {
        Self {
            queries,
            used: Used::default(),
            reply,
            replied: false,
            lost_large: false,
        }
    }

    /// One query, with whatever it came back with.
    fn of(reply: Result<Message<'static>, UpstreamError>) -> Self {
        Self::new(1, reply)
    }

    /// What an encrypted exchange came back with, charged what `sends` counted since `before`.
    /// A connection can send a query twice, once more after a lost connection. An attempt that
    /// failed before its query left still charges one, as every attempt does: its permit stays
    /// counted, and gives back only the allowance. A first send the bound refused counted nothing,
    /// so it charges nothing. The count tells the two apart, and the error does not have to. Found
    /// by review.
    fn sent(reply: Result<Message<'static>, UpstreamError>, sends: &Sends, before: u32) -> Self {
        Self::new(sends.count().saturating_sub(before), reply)
    }

    /// A failure that cost nothing, because nothing was asked.
    fn refused(error: UpstreamError) -> Self {
        Self::new(0, Err(error))
    }

    /// `self`, the step before one the bound withheld, unless a bound of the caller withheld it:
    /// the budget of the whole resolution, or a bound of its own on the exchange. That bound ends
    /// the resolution, so the caller has to see it rather than the reply before it. A server that
    /// replied gets `replied` set.
    fn or_spent_bound(self, withheld: Self) -> Self {
        match withheld.reply {
            Err(UpstreamError::Bounded {
                address,
                ceiling: Ceiling::Resolution,
                ..
            }) => Self::new(
                self.queries,
                Err(UpstreamError::Bounded {
                    address,
                    replied: true,
                    ceiling: Ceiling::Resolution,
                }),
            ),
            _ => self,
        }
    }

    /// The same, with what `sends` counted as left, whether it heard a reply, and whether it lost
    /// a large datagram.
    fn counted(mut self, sends: &Sends) -> Self {
        self.used = sends.used();
        self.replied = sends.heard();
        self.lost_large = sends.lost_large.load(Ordering::Relaxed);
        self
    }
}

/// One question to one address, with what the caller decides about the exchange: the transport,
/// the time it may take, whether the query asks for recursion, and what to do where the server
/// replies in another case. The caller names each field, so no walk can send a query with the
/// setting of a forwarder by leaving one out.
///
/// What the caller owns for the queries, the allowance or the count of what was sent, is not here:
/// it is the other argument of [`UpstreamClient::exchange`] and [`UpstreamClient::exchange_counted`].
#[derive(Debug, Clone, Copy)]
pub struct Ask<'a> {
    pub request: &'a Request<'a>,
    pub protocol: UpstreamProtocol,
    pub address: &'a UpstreamAddress,
    pub deadline: Instant,
    pub recursion: Recursion,
    pub on_mismatch: OnMismatch,
}

/// What every leg of an exchange shares: the question, the address and the deadline. The sending
/// and the case differ from leg to leg (the retry without an OPT record, the steps of the case
/// sequence), so they stay arguments of their own.
#[derive(Clone, Copy)]
struct Leg<'a> {
    request: &'a Request<'a>,
    address: &'a UpstreamAddress,
    deadline: Instant,
}

/// What one attempt came back with, and whether the query whose reply it holds carried the OPT
/// record: the stream after a truncated datagram, or the first query. Read when the query was
/// built, so a mark another request writes while this one waits changes nothing of it.
struct Attempted {
    exchange: Exchange,
    carried: bool,
}

impl Attempted {
    /// A failure that sent nothing, so no query carried anything.
    fn unsent(error: UpstreamError) -> Self {
        Self {
            exchange: Exchange::refused(error),
            carried: false,
        }
    }
}

/// The queries an exchange sent so far, counted before each one leaves, and what it may still send.
///
/// A hedge drops the exchange that lost while it still waits, and a dropped exchange returns no
/// [`Exchange`] to read its cost from. The count here is what it sent up to the drop. The first
/// version charged such a loser [`Exchange::MOST_QUERIES`] whatever it sent. On a network where
/// IPv6 answers nothing, each unmeasured server then cost five queries rather than two, and a
/// cold `www.msn.com` reached the bound of 64.
///
/// Each query takes a [`SendPermit`] from the [`Allowance`] and from the [`Budget`] of the
/// resolution, where there is one, before anything is set up for it. A query that never left gives
/// the allowance back: a socket that could not be bound, a connection that turned out closed, a
/// frame that never left its queue. It keeps its place in the budget, as the work of its attempt,
/// unless the attempt was cancelled. So no step of the exchange can pass the bound of RFC 9520
/// section 3.1, a query that never went out spends nothing of it, and no exchange passes the
/// budget.
///
/// Atomic, because the future that holds it must be `Send`. Nothing reads it while it is written.
#[derive(Debug)]
pub struct Sends {
    /// Every query charged, an attempt that failed before its bytes left included.
    charged: AtomicU32,
    /// The queries taken, by transport. A query whose permit is still out counts here.
    used: [AtomicU8; crate::allowance::TRANSPORTS],
    /// The queries whose bytes began to leave, by transport. A query whose permit is still out and
    /// not yet sent, such as a stream whose connection is still opening, is not here.
    left: [AtomicU8; crate::allowance::TRANSPORTS],
    allowance: Allowance,
    budget: Option<Budget>,
    /// The step the first query of the exchange is counted under where the bound withholds it.
    opening: BoundStep,
    /// A reply of the server was read, which [`Exchange::replied`] reports.
    heard: AtomicBool,
    /// The size that the datagrams of the question offer. The exchange's own where the caller
    /// gives none, and a timeout ends an exchange, so that one changes nothing.
    offer: Offer,
    /// A datagram of the exchange with an OPT record that offered more than 1232 got no reply,
    /// which [`Exchange::lost_large`] reports.
    lost_large: AtomicBool,
    /// The deadline of the exchange is a whole timeout of the client from its send, so a datagram
    /// that waits until it heard nothing for that long. Only such a loss marks its server in the
    /// [`PayloadMarks`] of the client: a wait that the deadline of the question cut short says
    /// nothing about the path. False unless the caller that chose the deadline says
    /// so.
    uncut: bool,
    /// A race dropped this exchange at the win of another (`Race::settle`), so a connection that
    /// holds its written query keeps the entry apart from the abandoned ones until the timeout of
    /// the attempt.
    settled: AtomicBool,
    /// The budget counted the first query of the exchange already, when a group of the walk took
    /// it for each of its members ([`Budget::reserve`], [`Sends::holding`]). The first take that
    /// the allowance lets through uses it, and a `Sends` dropped before that gives it back.
    reserved: AtomicBool,
}

impl Drop for Sends {
    fn drop(&mut self) {
        if self.reserved.load(Ordering::Relaxed)
            && let Some(budget) = &self.budget
        {
            budget.give_back();
        }
    }
}

impl Default for Sends {
    fn default() -> Self {
        Self::within(Allowance::FULL)
    }
}

impl Sends {
    /// A count for an exchange that may send `allowance`.
    pub fn within(allowance: Allowance) -> Self {
        Self {
            charged: AtomicU32::new(0),
            used: Default::default(),
            left: Default::default(),
            allowance,
            budget: None,
            opening: BoundStep::Initial,
            heard: AtomicBool::new(false),
            offer: Offer::default(),
            lost_large: AtomicBool::new(false),
            uncut: false,
            settled: AtomicBool::new(false),
            reserved: AtomicBool::new(false),
        }
    }

    /// The same, spending from `budget` as well, the count of the whole resolution, and offering
    /// what its [`Offer`] says.
    #[must_use]
    pub fn spending(mut self, budget: &Budget) -> Self {
        self.offer = budget.offer().clone();
        self.budget = Some(budget.clone());
        self
    }

    /// The same, offering what `offer`, the state of the client question, says.
    #[must_use]
    pub fn offering(mut self, offer: &Offer) -> Self {
        self.offer = offer.clone();
        self
    }

    /// The same, where `uncut` says that the deadline the caller gives the exchange is a whole
    /// timeout of the client from now, which no deadline of the question cut short.
    #[must_use]
    pub fn uncut(mut self, uncut: bool) -> Self {
        self.uncut = uncut;
        self
    }

    /// The same, holding one query of `reserved` as its first query, where `reserved` has one
    /// left. `reserved` is a reservation of the budget that [`Sends::spending`] gave this
    /// `Sends`.
    #[must_use]
    pub(crate) fn holding(self, reserved: &mut crate::allowance::Reserved) -> Self {
        if reserved.take_one() {
            self.reserved.store(true, Ordering::Relaxed);
        }
        self
    }

    /// The same, counting a refusal of the first query under `step`. The question again without
    /// the client subnet option is such an exchange.
    #[must_use]
    pub fn opening(mut self, step: BoundStep) -> Self {
        self.opening = step;
        self
    }

    /// Take one query over `protocol` from the allowance and the budget, before anything is set up
    /// for it. Where the allowance has none left over `protocol`, the refusal is counted under
    /// `step`. A total the caller set and the budget of the resolution are bounds of their own and
    /// not the address bound, so a refusal of either is not counted there.
    pub(crate) fn take(
        &self,
        protocol: UpstreamProtocol,
        step: BoundStep,
    ) -> Result<SendPermit<'_>, Ceiling> {
        if self.charged.load(Ordering::Relaxed) >= self.allowance.total() {
            return Err(Ceiling::Resolution);
        }
        let room = self.allowance.left(protocol);
        let slot = &self.used[crate::allowance::slot_of(protocol)];
        if slot
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |used| {
                (used < room).then_some(used + 1)
            })
            .is_err()
        {
            step.refused();
            return Err(Ceiling::Address);
        }
        if let Some(budget) = &self.budget
            && !self.reserved.swap(false, Ordering::Relaxed)
            && !budget.take()
        {
            let _ = slot.try_update(Ordering::Relaxed, Ordering::Relaxed, |used| {
                used.checked_sub(1)
            });
            return Err(Ceiling::Resolution);
        }
        self.charged.fetch_add(1, Ordering::Relaxed);
        Ok(SendPermit {
            sends: self,
            protocol,
            sent: false,
        })
    }

    /// Take the second send of an encrypted query over `protocol`, after a lost connection to
    /// `target` that answered before. Where the allowance of the address has none left, the lost
    /// connection is the answer. Where the bound of the caller has none left, the caller has to
    /// see its bound, which ends a walk, rather than the lost connection, which only moves it on.
    /// Found by review.
    pub(crate) fn take_resend(
        &self,
        protocol: UpstreamProtocol,
        target: &Destination,
    ) -> Result<SendPermit<'_>, UpstreamError> {
        self.take(protocol, BoundStep::Resend)
            .map_err(|ceiling| match ceiling {
                Ceiling::Address => UpstreamError::ConnectionLost {
                    address: target.clone(),
                },
                Ceiling::Resolution => UpstreamError::Bounded {
                    address: target.clone(),
                    replied: false,
                    ceiling,
                },
            })
    }

    /// Give back one query taken over `protocol` that never left, for an exchange that was
    /// cancelled: the allowance, the budget and the count together.
    fn give_back(&self, protocol: UpstreamProtocol) {
        self.give_back_allowance(protocol);
        if let Some(budget) = &self.budget {
            budget.give_back();
        }
        let _ = self
            .charged
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |charged| {
                charged.checked_sub(1)
            });
    }

    /// Give back the allowance of one query taken over `protocol` that never left, for an attempt
    /// that ended. The count and the budget keep it, because a walk counts the attempt as work. A
    /// give back and a charge after it once left a moment where another exchange of the walk could
    /// take the place, and the charge then passed the bound. Found by review.
    fn give_back_allowance(&self, protocol: UpstreamProtocol) {
        let _ = self.used[crate::allowance::slot_of(protocol)].try_update(
            Ordering::Relaxed,
            Ordering::Relaxed,
            |used| used.checked_sub(1),
        );
    }

    /// The queries counted so far. Where the exchange finished, this is its [`Exchange::queries`].
    pub fn count(&self) -> u32 {
        self.charged.load(Ordering::Relaxed)
    }

    /// The queries whose bytes began to leave so far, by transport. Unlike [`Sends::used`], a
    /// query taken and still waiting to leave is not here, so what an exchange dropped in the middle
    /// sent is what this says.
    pub(crate) fn left(&self) -> Used {
        Used::from_counts(
            self.left
                .each_ref()
                .map(|left| left.load(Ordering::Relaxed)),
        )
    }

    /// The queries taken so far, by transport.
    pub fn used(&self) -> Used {
        Used::from_counts(
            self.used
                .each_ref()
                .map(|used| used.load(Ordering::Relaxed)),
        )
    }

    /// The step a refusal of the first query is counted under.
    fn opening_step(&self) -> BoundStep {
        self.opening
    }

    /// Note that `reply`, what one query of the exchange came back with, is a reply of the server.
    fn hear(&self, reply: &Result<Message<'static>, UpstreamError>) {
        if is_reply(reply) {
            self.heard.store(true, Ordering::Relaxed);
        }
    }

    /// Mark the exchange as settled: a race drops it now, at the win of another. Set before the
    /// drop, on the thread that drops it, so each query of it reads the mark as it leaves.
    pub(crate) fn settle(&self) {
        self.settled.store(true, Ordering::Relaxed);
    }

    /// Whether the exchange was settled ([`Sends::settle`]).
    pub(crate) fn settled(&self) -> bool {
        self.settled.load(Ordering::Relaxed)
    }

    /// Whether a query of the exchange got a reply of the server.
    pub fn heard(&self) -> bool {
        self.heard.load(Ordering::Relaxed)
    }
}

/// One query taken from a [`Sends`], before anything is set up for it.
///
/// [`SendPermit::mark_sent`] keeps it where the bytes begin to leave. [`SendPermit::done`] ends the
/// attempt that holds it: a query that never left gives back its allowance, and stays counted as
/// the work of the attempt, which a walk counts. A drop before either is a cancellation, and gives
/// back both. A query that is cancelled, or that fails before it is written, so spends nothing of
/// the bound of the address. The count of a failed attempt is never given back and taken again,
/// so no other exchange can take it in between. Found by review.
#[must_use]
pub(crate) struct SendPermit<'a> {
    sends: &'a Sends,
    protocol: UpstreamProtocol,
    /// The bytes of the query began to leave.
    sent: bool,
}

impl SendPermit<'_> {
    /// The bytes of the query begin to leave, so it stays counted.
    pub(crate) fn mark_sent(&mut self) {
        if !self.sent {
            let _ = self.sends.left[crate::allowance::slot_of(self.protocol)]
                .fetch_add(1, Ordering::Relaxed);
        }
        self.sent = true;
    }

    /// Whether the exchange of this query was settled, dropped by a race at the win of another
    /// ([`Sends::settle`]).
    #[must_use]
    pub(crate) fn settled(&self) -> bool {
        self.sends.settled()
    }

    /// Whether the bytes of the query began to leave.
    #[must_use]
    pub(crate) fn sent(&self) -> bool {
        self.sent
    }

    /// The attempt that holds the permit ended. A query that never left gives back its
    /// allowance, and stays counted as work.
    pub(crate) fn done(mut self) {
        if !self.sent {
            self.sends.give_back_allowance(self.protocol);
            // Settled, so the drop gives nothing back.
            self.sent = true;
        }
    }
}

impl Drop for SendPermit<'_> {
    fn drop(&mut self) {
        if !self.sent {
            self.sends.give_back(self.protocol);
        }
    }
}

/// The encrypted transports and their connections, which outlive a revision of the
/// configuration. The binary makes one value for the whole run and hands a clone to the client of
/// each revision, so a revision that keeps an upstream keeps its open connection.
///
/// A clone shares the connections.
#[derive(Clone)]
pub struct Encrypted {
    dot: Dot,
    doh: Doh,
    doq: Doq,
    http3: crate::http3::Http3,
    /// The QUIC endpoint of each address family, which every protocol over QUIC shares, with its
    /// socket of the budget.
    endpoints: crate::quic::Endpoints,
}

impl Encrypted {
    /// The transports on the TLS clients of `clients`. This starts the task that closes idle
    /// connections, so it needs a tokio runtime.
    pub fn new(clients: &TlsClients) -> Self {
        let endpoints = crate::quic::Endpoints::default();
        Self {
            dot: Dot::new(std::sync::Arc::clone(clients.dot())),
            doh: Doh::new(std::sync::Arc::clone(clients.doh())),
            doq: Doq::new(std::sync::Arc::clone(clients.quic()), endpoints.clone()),
            http3: crate::http3::Http3::new(
                std::sync::Arc::clone(clients.quic_http3()),
                endpoints.clone(),
            ),
            endpoints,
        }
    }

    /// Put the outbound rules of a revision in force for the next connect of every transport: the
    /// source ports that `exclude_ports` leaves, and the addresses of `outbound_addresses`.
    pub fn set_rules(&self, excluded: &[std::ops::RangeInclusive<u16>], sources: &[IpAddr]) {
        let rules = Outbound {
            ports: PortSet::excluding(excluded).map(std::sync::Arc::new),
            sources: sources.to_vec(),
        };
        self.dot.set_rules(rules.clone());
        self.doh.set_rules(rules.clone());
        // The pool of each protocol over QUIC takes the rules under the one lock of the endpoints,
        // so no endpoint is chosen with the rules of one revision and a pool of another.
        self.endpoints.set_rules(&rules, |rules| {
            self.doq.take_rules(rules.clone());
            self.http3.take_rules(rules.clone());
        });
    }

    /// Whether this value and `other` share their connections, as the clients of two revisions
    /// of one run do.
    pub fn shares_connections_with(&self, other: &Self) -> bool {
        self.dot.same_as(&other.dot)
            && self.doh.same_as(&other.doh)
            && self.doq.same_as(&other.doq)
            && self.http3.same_as(&other.http3)
    }

    /// The transport of DoQ, for a test that asks it alone.
    #[cfg(test)]
    pub(crate) fn doq_for_tests(&self) -> &Doq {
        &self.doq
    }

    /// The transport of HTTP/3, for a test that asks it alone.
    #[cfg(test)]
    pub(crate) fn http3_for_tests(&self) -> &crate::http3::Http3 {
        &self.http3
    }
}

impl std::fmt::Debug for Encrypted {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.debug_struct("Encrypted").finish_non_exhaustive()
    }
}

/// Sends queries and decides which replies are answers.
///
/// Concrete, not a trait: there is one implementation, and a trait waits for the second.
///
/// Cloning shares the socket budget, because the budget is about file
/// descriptors and a clone does not create any.
#[derive(Debug, Clone)]
pub struct UpstreamClient {
    timeout: Duration,
    /// What we tell an upstream we can receive. Ours, not the client's: the writer re-fits the
    /// answer to the client's budget.
    payload_size: u16,
    /// False on the one retry against an upstream that did not understand
    /// EDNS.
    edns: bool,
    /// Whether this server validates. DO and CD then go on every query, and no retry drops the OPT
    /// record.
    dnssec: bool,
    sockets: SocketBudget,
    /// The servers known not to copy the case of the question, where the case is randomised at
    /// all. `None` sends every name in the case the caller wrote. Shared by every clone, so the
    /// walk and the forwarding path learn one table.
    case: Option<std::sync::Arc<CaseMarks>>,
    /// The source ports a query socket may take, where an operator excluded some. `None` leaves
    /// the kernel to pick from its own range.
    ports: Option<std::sync::Arc<PortSet>>,
    /// The addresses a query goes out from, or empty for the kernel's choice.
    sources: std::sync::Arc<[IpAddr]>,
    /// The encrypted transports, or `None` where this client speaks plain DNS alone. A query to
    /// an encrypted upstream then fails with `no_transport`.
    encrypted: Option<Encrypted>,
    /// The connections to the `tcp://` upstreams, shared by the clones of this client. A builder
    /// that changes the outbound rules or the budget gives the client a new pool, so a connection
    /// never serves a client with other rules.
    tcp: crate::tcp::Tcp,
    /// The servers known to refuse the OPT record, by address and transport, or `None` where this
    /// client keeps no such memory. The pipeline gives the forwarding clients one table for the
    /// life of its service. The walk's client has none.
    edns_marks: Option<std::sync::Arc<EdnsMarks>>,
    /// The servers that lost a large datagram, by address and port, or `None` where this client
    /// keeps no such memory. The pipeline gives the forwarding clients and the walk's client one
    /// table for the life of its service.
    payload_marks: Option<std::sync::Arc<PayloadMarks>>,
    /// The password of the outbound proxy, which a connection through a proxy with a user sends.
    /// The binary gives the client of each revision a clone of one handle for the run.
    /// The default holds none.
    password: ProxyPassword,
    /// A gate for tests alone, which each stream after a truncated datagram waits at once it holds
    /// its permit and its socket, and before it connects.
    #[cfg(test)]
    stream_gate: Option<std::sync::Arc<StreamGate>>,
    /// Refusals of sockets for tests alone, at the point where the socket budget refuses one.
    #[cfg(test)]
    refusals: Option<std::sync::Arc<Refusals>>,
}

/// The refusals of [`UpstreamClient::with_refusals`]: sockets that a test makes the socket
/// budget refuse, at the moment the budget does, so a refusal comes when the test says.
#[cfg(test)]
#[derive(Debug)]
pub(crate) struct Refusals {
    /// Each target, and how many more of its datagram sockets to refuse.
    datagrams: std::sync::Mutex<Vec<(SocketAddr, usize)>>,
    /// Whether to refuse the socket of every stream.
    streams: AtomicBool,
    /// One permit for each refusal made.
    pub(crate) made: tokio::sync::Semaphore,
}

#[cfg(test)]
impl Refusals {
    pub(crate) fn new() -> Self {
        Self {
            datagrams: std::sync::Mutex::new(Vec::new()),
            streams: AtomicBool::new(false),
            made: tokio::sync::Semaphore::new(0),
        }
    }

    /// Refuse the next `times` datagram sockets to `target`.
    pub(crate) fn datagrams(self, target: SocketAddr, times: usize) -> Self {
        if let Ok(mut held) = self.datagrams.lock() {
            held.push((target, times));
        }
        self
    }

    /// Refuse the socket of every stream.
    pub(crate) fn streams(self) -> Self {
        self.streams.store(true, Ordering::Relaxed);
        self
    }

    fn refuses_datagram(&self, target: SocketAddr) -> bool {
        let Ok(mut held) = self.datagrams.lock() else {
            return false;
        };
        let refuses = held
            .iter_mut()
            .find(|(at, left)| *at == target && *left > 0)
            .map(|(_, left)| *left -= 1)
            .is_some();
        if refuses {
            self.made.add_permits(1);
        }
        refuses
    }

    fn refuses_stream(&self) -> bool {
        let refuses = self.streams.load(Ordering::Relaxed);
        if refuses {
            self.made.add_permits(1);
        }
        refuses
    }
}

/// The gate of [`UpstreamClient::with_stream_gate`]. A stream that reaches it adds one permit to
/// `reached`, and then waits for one permit of `release`.
#[cfg(test)]
#[derive(Debug)]
pub(crate) struct StreamGate {
    pub(crate) reached: tokio::sync::Semaphore,
    pub(crate) release: tokio::sync::Semaphore,
}

#[cfg(test)]
impl StreamGate {
    /// A gate that holds every stream until a test releases it.
    pub(crate) fn shut() -> Self {
        Self {
            reached: tokio::sync::Semaphore::new(0),
            release: tokio::sync::Semaphore::new(0),
        }
    }
}

/// What an exchange does when a server's reply comes back with the case of the question changed.
///
/// A mismatch over UDP proves nothing: an attacker who guessed everything but the case sends one
/// as easily as a server that rewrites it. The next step tells the two apart, and it costs
/// queries, so the caller says whether this server is the one to spend them on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OnMismatch {
    /// Ask the same question over TCP, where an off-path attacker cannot inject a reply. Where the
    /// case changes there too, the server rewrites it, so it is marked and asked once more in the
    /// case the caller wrote. Three queries at most. A zone's one server, the server a walk
    /// comes back to where no other answered, and every forwarder get this.
    Escalate,
    /// Give this server up for the question, and let the caller ask the next one.
    MoveOn,
}

impl Default for UpstreamClient {
    fn default() -> Self {
        Self::new()
    }
}

impl UpstreamClient {
    /// How long one attempt waits before giving up.
    ///
    /// The whole resolution gets 3 seconds inside the pipeline's 4,
    /// so one attempt
    /// gets less than that or a single dead upstream spends the budget.
    pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(2);

    pub fn new() -> Self {
        Self {
            timeout: Self::DEFAULT_TIMEOUT,
            payload_size: Edns::DEFAULT_PAYLOAD_SIZE,
            edns: true,
            dnssec: false,
            sockets: SocketBudget::default(),
            case: None,
            ports: None,
            sources: std::sync::Arc::from([]),
            encrypted: None,
            tcp: crate::tcp::Tcp::new(crate::connections::Outbound::default()),
            edns_marks: None,
            payload_marks: None,
            password: ProxyPassword::default(),
            #[cfg(test)]
            stream_gate: None,
            #[cfg(test)]
            refusals: None,
        }
    }

    /// The same, refusing the sockets that `refusals` names, as a full socket budget does.
    #[cfg(test)]
    #[must_use]
    pub(crate) fn with_refusals(mut self, refusals: std::sync::Arc<Refusals>) -> Self {
        self.refusals = Some(refusals);
        self
    }

    /// The same, holding each stream after a truncated datagram at `gate`, with its permit and its
    /// socket taken and before it connects.
    #[cfg(test)]
    #[must_use]
    pub(crate) fn with_stream_gate(mut self, gate: std::sync::Arc<StreamGate>) -> Self {
        self.stream_gate = Some(gate);
        self
    }

    /// Ask a server that refused the OPT record without one for five minutes, over the transport
    /// it refused it on, reading and writing `marks`.
    #[must_use]
    pub fn with_edns_marks(mut self, marks: std::sync::Arc<EdnsMarks>) -> Self {
        self.edns_marks = Some(marks);
        self
    }

    /// Offer at most 1232 bytes to a server that lost a datagram that offered more, for a minute
    /// after the loss, reading and writing `marks`. Only a datagram of plain DNS reads or writes
    /// them.
    #[must_use]
    pub fn with_payload_marks(mut self, marks: std::sync::Arc<PayloadMarks>) -> Self {
        self.payload_marks = Some(marks);
        self
    }

    /// `sending` over `protocol` to `target`, without the OPT record where `target` refused it over
    /// that transport and its mark lives, and the request may go without it.
    fn marked(
        &self,
        sending: Sending,
        request: &Request<'_>,
        protocol: UpstreamProtocol,
        target: &Destination,
    ) -> Sending {
        let plain = sending.edns
            && !self.edns_required(request, protocol)
            && self
                .edns_marks
                .as_ref()
                .is_some_and(|marks| marks.refuses(target, protocol, std::time::Instant::now()));
        match plain {
            true => Sending {
                edns: false,
                ..sending
            },
            false => sending,
        }
    }

    /// Send the queries for an encrypted upstream on the connections of `encrypted`.
    #[must_use]
    pub fn with_encrypted(mut self, encrypted: Encrypted) -> Self {
        self.encrypted = Some(encrypted);
        self
    }

    /// The same, setting DO and CD on every query where `on` says this server validates (RFC 4035
    /// section 4.1, RFC 6840 section 5.9). A server that refuses the OPT record is then a failed
    /// attempt, and the next one is asked: dropping the record drops the signatures with it.
    #[must_use]
    pub fn with_dnssec(mut self, on: bool) -> Self {
        self.dnssec = on;
        self
    }

    /// Whether this client sets DO and CD on every query.
    pub const fn dnssec(&self) -> bool {
        self.dnssec
    }

    /// Whether a query of `request` over `protocol` must keep its OPT record: this client
    /// validates, the request asks for DNSSEC, it carries a client subnet option, or the transport
    /// is encrypted and pads inside the record. RFC 6891 section 6.2.2: where DNSSEC or an option
    /// using EDNS is required, no fallback should be performed. One predicate gates the retry
    /// without the record and every read and write of what an address refused, so no path drops the
    /// record on its own. The client subnet option was the gap: a query that carried one was asked
    /// again without it.
    pub fn edns_required(&self, request: &Request<'_>, protocol: UpstreamProtocol) -> bool {
        self.dnssec
            || request.dnssec_ok
            || request.client_subnet.is_some()
            || protocol.is_encrypted()
    }

    /// Keep every query socket off the ports `excluded` names (RFC 5452 section 9.2). Where the
    /// list is empty, the kernel picks as before.
    pub fn with_excluded_ports(mut self, excluded: &[std::ops::RangeInclusive<u16>]) -> Self {
        self.ports = PortSet::excluding(excluded).map(std::sync::Arc::new);
        self.with_own_tcp()
    }

    /// Send every query from one of `sources`, chosen at random among those of the destination's
    /// family, which is what RFC 5452 section 9.2 recommends for a server with several. A family
    /// with none is left to the kernel.
    #[must_use]
    pub fn with_sources(mut self, sources: &[IpAddr]) -> Self {
        self.sources = std::sync::Arc::from(sources);
        self.with_own_tcp()
    }

    /// The same, with a new pool of `tcp://` connections under the rules of this client, so no
    /// clone made before shares a connection with it.
    fn with_own_tcp(mut self) -> Self {
        self.tcp = crate::tcp::Tcp::new(crate::connections::Outbound {
            ports: self.ports.clone(),
            sources: self.sources.to_vec(),
        });
        self
    }

    /// Where this client's sockets bind.
    pub(crate) fn local(&self) -> Local<'_> {
        Local {
            ports: self.ports.as_deref(),
            sources: &self.sources,
        }
    }

    /// Write the name of every query in a random mixture of case, and refuse a reply whose
    /// question comes back in another one (draft-vixie-dnsext-dns0x20). Off where `on` is false.
    ///
    /// A new table of marks, for a test. The server shares one table between its clients with
    /// [`Self::with_case_marks`], and a second builder that replaced it silently undid the sharing.
    /// Found by review.
    #[cfg(test)]
    pub(crate) fn with_case_randomisation(mut self, on: bool) -> Self {
        self.case = on.then(|| std::sync::Arc::new(CaseMarks::default()));
        self
    }

    /// The same, randomising the case and reading and writing `marks`, a table of servers that
    /// rewrite the case which another client can share.
    ///
    /// The server holds one table for the forwarding path and the walk together, and carries it
    /// across a reload. A new table each revision forgot every mark, and each client had its own.
    #[must_use]
    pub fn with_case_marks(mut self, marks: std::sync::Arc<CaseMarks>) -> Self {
        self.case = Some(marks);
        self
    }

    /// How many query sockets this client and its clones may hold at once.
    ///
    /// This creates a **new** budget, so it belongs at construction. Calling it
    /// on a clone gives that clone an allowance of its own, which is two
    /// budgets rather than a smaller one.
    pub fn with_max_sockets(mut self, max_sockets: usize) -> Self {
        self.sockets = SocketBudget::new(max_sockets);
        self.with_own_tcp()
    }

    /// Spend `budget`, which other clients can share. The client of each revision takes the
    /// budget of the run, so the connections that outlive a revision count against the one
    /// allowance.
    #[must_use]
    pub fn with_budget(mut self, budget: SocketBudget) -> Self {
        self.sockets = budget;
        self.with_own_tcp()
    }

    /// Send `password` on each new connection through a proxy with a user. A set of the handle
    /// reaches this client at its next connection, which opens a new tunnel.
    #[must_use]
    pub fn with_password(mut self, password: ProxyPassword) -> Self {
        self.password = password;
        self
    }

    /// The encrypted transports this client sends on, where it has them.
    pub fn encrypted(&self) -> Option<&Encrypted> {
        self.encrypted.as_ref()
    }

    /// The budget this client spends.
    pub fn budget(&self) -> &SocketBudget {
        &self.sockets
    }

    /// Whether the first address of `upstream` has an open pooled connection, so a query to it
    /// takes no new socket. A UDP upstream has none, and neither has a TCP address that opens a
    /// connection for each query: each of their queries binds a socket. A `tcp://` address needs
    /// no encrypted transport for its pool.
    /// An open pooled connection for the first address of the `tcp://` upstream `upstream`, for a
    /// test of a move to a connection that is open. The connection lives as long as the stream
    /// that this answers.
    #[cfg(test)]
    pub(crate) async fn hold_open_tcp(&self, upstream: &Upstream) -> tokio::io::DuplexStream {
        self.tcp.hold_open(&upstream.addresses()[0]).await
    }

    pub(crate) fn is_connected(&self, upstream: &Upstream) -> bool {
        let Some(address) = upstream.addresses().first() else {
            return false;
        };
        let encrypted = self.encrypted.as_ref();
        let way = Way::of(address, &self.password);
        match upstream.protocol() {
            UpstreamProtocol::Udp => false,
            UpstreamProtocol::Tcp => address.reused() && self.tcp.is_open(address, &way),
            UpstreamProtocol::Tls => {
                encrypted.is_some_and(|encrypted| encrypted.dot.is_open(address, &way))
            }
            UpstreamProtocol::Https => {
                encrypted.is_some_and(|encrypted| encrypted.doh.is_open(address, &way))
            }
            UpstreamProtocol::Quic => {
                encrypted.is_some_and(|encrypted| encrypted.doq.is_open(address))
            }
            UpstreamProtocol::Http3 => {
                encrypted.is_some_and(|encrypted| encrypted.http3.is_open(address))
            }
        }
    }

    /// What to advertise to an upstream. `Edns::DEFAULT_PAYLOAD_SIZE` by
    /// default, which is the size RFC 6891 and common practice settled on for
    /// avoiding fragmentation.
    ///
    /// Clamped to what a datagram read actually returns. Advertising more than
    /// [`MAX_DATAGRAM`] invites an answer whose tail the kernel discards, which
    /// arrives as a parse failure and then as a timeout, with no TC bit to
    /// trigger the stream fallback. The floor is the 512 bytes every resolver
    /// must accept (RFC 6891 section 6.2.5).
    pub fn with_payload_size(mut self, payload_size: u16) -> Self {
        let ceiling = u16::try_from(MAX_DATAGRAM).unwrap_or(u16::MAX);
        self.payload_size = payload_size.clamp(Edns::MIN_PAYLOAD_SIZE, ceiling);
        self
    }

    /// What this client offers in the OPT record of each query, before any fallback.
    pub const fn payload_size(&self) -> u16 {
        self.payload_size
    }

    /// Ask without an OPT record.
    ///
    /// Used for the single retry against an upstream that answered FORMERR or
    /// NOTIMP, and by `resolution` when an address has already answered that
    /// way once in this resolution.
    pub(crate) fn without_edns(mut self) -> Self {
        self.edns = false;
        self
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// How long one attempt waits. `resolution` reads it to give an attempt
    /// the smaller of this and what is left of the whole deadline.
    pub const fn timeout(&self) -> Duration {
        self.timeout
    }

    /// Ask one upstream one question, within this client's own timeout.
    ///
    /// The answer owns its bytes, because the read buffer dies when this
    /// returns.
    pub async fn resolve(
        &self,
        request: &Request<'_>,
        upstream: &Upstream,
    ) -> Result<Message<'static>, UpstreamError> {
        self.resolve_until(request, upstream, Instant::now() + self.timeout)
            .await
            .reply
    }

    /// Ask one upstream one question, finishing by `deadline`.
    ///
    /// The deadline covers the **whole** attempt, including a fallback from a
    /// truncated datagram to a stream. Giving each transport its own timeout
    /// would let one attempt take both of them: a truncated reply arriving late
    /// followed by a stalled stream is otherwise two timeouts long.
    pub async fn resolve_until(
        &self,
        request: &Request<'_>,
        upstream: &Upstream,
        deadline: Instant,
    ) -> Exchange {
        self.resolve_within(request, upstream, deadline, &Sends::default())
            .await
    }

    /// The same, sending no more than the allowance `sends` holds to the first address of
    /// `upstream`, and spending from its budget where it has one. A resolution keeps what each
    /// address has left, and hands it to the next attempt (RFC 9520 section 3.1).
    pub async fn resolve_within(
        &self,
        request: &Request<'_>,
        upstream: &Upstream,
        deadline: Instant,
        sends: &Sends,
    ) -> Exchange {
        let Some(address) = upstream.addresses().first() else {
            return Exchange::refused(UpstreamError::NoAddresses);
        };

        let protocol = upstream.protocol().label();
        let mut outcome = self
            .exchange_counted(
                Ask {
                    request,
                    protocol: upstream.protocol(),
                    address,
                    deadline,
                    recursion: Recursion::Desired,
                    on_mismatch: OnMismatch::Escalate,
                },
                sends,
            )
            .await;

        // A referral is what an authoritative server sends when it holds the
        // delegation but not the data. Following one is recursion, which this
        // path does not do, so an upstream that sends one is not the recursive
        // resolver it was configured as. Reporting the delegation as the answer
        // would tell the client the name has no records. The walk reads the same
        // reply through `exchange`, where a referral is the next step.
        if let Ok(reply) = &outcome.reply
            && is_referral(reply, &request.question)
        {
            outcome.reply = Err(UpstreamError::Referral {
                address: address.peer().clone(),
            });
        }

        // A reply whose alias chain cannot be walked is a failed reply from this upstream, and the
        // resolution asks another. Two links at one name, a name that is an alias and owns other
        // data, or a chain past sixteen links: a client would read one of two answers, or names no
        // rule of this server read, and the scrub, the cache and the blocking test would each mend
        // it a different way. So it is read here, on the reply as it arrived, before the validation,
        // the cache and every client see it.
        // A reply that carries a failure code is not read: its records are not an answer. Every
        // other code is, YXDOMAIN among them, because the pipeline validates and serves its
        // records as it does those of an answer. The first version read NOERROR and NXDOMAIN
        // alone. Found by review.
        if let Ok(reply) = &outcome.reply
            && !crate::is_failure_code(reply.rcode())
            && let Some(fault) = crate::AliasWalk::of(&reply.answers, &request.question).fault()
        {
            outcome.reply = Err(UpstreamError::Unwalkable {
                address: address.peer().clone(),
                fault,
            });
        }

        counter!(UPSTREAM_QUERIES, "protocol" => protocol).increment(1);
        match &outcome.reply {
            // The duration is recorded by `health`, which knows which upstream
            // this was. Recording it here as well put two label sets on one
            // metric name, and a graph of it then counted every query twice.
            Ok(_) => counter!(UPSTREAM_ANSWERS, "protocol" => protocol).increment(1),
            Err(error) => {
                counter!(UPSTREAM_FAILURES, "protocol" => protocol, "reason" => error.label())
                    .increment(1);
            }
        }
        outcome
    }

    /// One question to one address, answering with the message that arrived.
    ///
    /// The iterative walk needs the message rather than a verdict, because a referral is a reply
    /// with no answer records in it and [`resolve_until`] reads that as a failure. It also needs
    /// `recursion` clear, because a name server is not being asked to resolve. Everything else is
    /// the same for both callers: the socket budget, the second attempt over a stream after a
    /// truncated reply, and the retry for a server that refused an OPT record.
    ///
    /// No query leaves past `allowance`, which the caller keeps for the address and question.
    ///
    /// [`resolve_until`]: Self::resolve_until
    pub async fn exchange(&self, ask: Ask<'_>, allowance: Allowance) -> Exchange {
        let sends = Sends::within(allowance);
        self.exchange_counted(ask, &sends).await
    }

    /// The same, counting each query into `sends` before it leaves, and sending none past the
    /// allowance `sends` holds. For a caller that can drop the exchange before it finishes, which is
    /// the loser of a hedge.
    pub async fn exchange_counted(&self, ask: Ask<'_>, sends: &Sends) -> Exchange {
        self.exchange_steps(ask, sends).await.counted(sends)
    }

    async fn exchange_steps(&self, ask: Ask<'_>, sends: &Sends) -> Exchange {
        let Ask {
            request,
            protocol,
            address,
            deadline,
            recursion,
            on_mismatch,
        } = ask;
        let leg = Leg {
            request,
            address,
            deadline,
        };
        let target = address.peer();
        // The sending of the exchange, before any mark. Each leg reads the mark of its own
        // transport from it in `attempt`, so a server that refused the OPT record over one
        // transport in the last five minutes is asked without one there at once, and only there.
        let sending = Sending {
            payload_size: self.payload_size,
            edns: self.edns,
            dnssec: self.dnssec,
            recursion,
        };
        // An encrypted query carries the name in the case the caller wrote. The certificate
        // proved the peer, so the case adds nothing, and a mismatch would lead to plain TCP.
        let randomise = !protocol.is_encrypted()
            && self
                .case
                .as_ref()
                .is_some_and(|marks| marks.randomises(target, std::time::Instant::now()));
        let Attempted {
            exchange: spent,
            carried,
        } = self
            .attempt(
                leg,
                protocol,
                sending,
                randomise,
                sends,
                sends.opening_step(),
            )
            .await;

        // A reply in another case. A mismatch over a stream marks the server, because only the
        // server can have written that. Then either the next server gets the question, or this
        // one walks the sequence the draft allows: over TCP with a fresh case, and then in the
        // caller's case. The mark is what keeps a server that rewrites the case from costing three
        // queries every time.
        if let (Err(UpstreamError::CaseMismatch { stream, .. }), Some(marks)) =
            (&spent.reply, &self.case)
        {
            let stream = *stream;
            self.noticed(marks, request, target, stream);
            if on_mismatch == OnMismatch::MoveOn {
                return spent;
            }
            // The case sequence spent up to three, and the retry without an OPT record below would
            // pass the five one exchange may charge.
            let rest = self.settle(leg, sending, marks, stream, sends).await;
            return Exchange::new(
                spent.queries + rest.queries,
                refused_by(rest.reply, sending, target),
            );
        }

        // An upstream that does not understand EDNS answers FORMERR or NOTIMP
        // (RFC 6891 section 6.2.2). One retry without an OPT record tells the
        // two apart: a resolver that dislikes our question answers the same way
        // twice, and one that dislikes EDNS answers the second time.
        //
        // Never for a query that asked for DNSSEC. Dropping the OPT record
        // drops the DO bit with it, so the answer comes back unsigned and the
        // caller cannot tell. That is a silent downgrade of exactly the request
        // that asked not to be downgraded, and RFC 6891 section 6.2.2 says not
        // to fall back when DNSSEC is required.
        //
        // Where this server validates, the refusal is a failed attempt, and the caller asks the
        // next server or upstream. An answer without signatures ends Bogus in a signed zone, and
        // one forged FORMERR from off the path is enough to cause that.
        //
        // Never for an encrypted upstream either. A query without EDNS has no OPT record to hold
        // the padding of the encrypted transports, so the refusal is a failure of that upstream.
        //
        // Never for a query with a client subnet option, which the retry would drop with the
        // record. The refusal stands as it came, as it does for a query with DO.
        if sending.edns && refuses_edns(&spent.reply) && self.edns_required(request, protocol) {
            return Exchange::new(spent.queries, refused_by(spent.reply, sending, target));
        }
        // The transport the refusal came over: the stream where a truncated datagram led to one,
        // and the transport of the first query otherwise. A leg that a mark already sent without
        // the record refused nothing of it, so nothing falls back. Whether the leg carried the
        // record is what `attempt` sent, not the mark read again: another request can write the
        // mark while this one waits for its reply, and this one then skipped the retry its refusal
        // needs.
        let refused_over = match protocol {
            UpstreamProtocol::Udp if sends.used().on(UpstreamProtocol::Tcp) > 0 => {
                UpstreamProtocol::Tcp
            }
            protocol => protocol,
        };
        if carried && refuses_edns(&spent.reply) {
            counter!(EDNS_FALLBACKS, "protocol" => protocol.label()).increment(1);
            let plain = Sending {
                edns: false,
                ..sending
            };
            let mut retry = self
                .attempt(leg, protocol, plain, randomise, sends, BoundStep::Plain)
                .await
                .exchange;
            // The bound withheld the retry. The refusal is what the server said, and every caller
            // reads it as the upstream failing.
            if retry.queries == 0 {
                return spent.or_spent_bound(retry);
            }
            // A server that refuses the OPT record and rewrites the case. Its sequence runs without
            // the OPT record, which is up to three queries more, so the exchange charges five at
            // most. Without it such a server never reached TCP, so it was never marked, and it
            // failed every time. Found by review.
            if let (Err(UpstreamError::CaseMismatch { stream, .. }), Some(marks)) =
                (&retry.reply, &self.case)
            {
                let stream = *stream;
                self.noticed(marks, request, target, stream);
                if on_mismatch == OnMismatch::Escalate {
                    let rest = self.settle(leg, plain, marks, stream, sends).await;
                    retry = Exchange::new(retry.queries + rest.queries, rest.reply);
                }
            }
            // The server answered without the record what it refused with it, which is the proof
            // a mark needs. A plain query that failed too says the server dislikes the question.
            if let (Some(marks), Ok(reply)) = (&self.edns_marks, &retry.reply)
                && !crate::is_failure_code(reply.rcode())
                && marks.mark(target, refused_over, std::time::Instant::now())
            {
                counter!(EDNS_MARKS, "protocol" => refused_over.label()).increment(1);
                tracing::info!(
                    server = %target,
                    protocol = refused_over.label(),
                    "a server refused the OPT record and answered without it, so it is asked \
                     without one for five minutes"
                );
            }
            return Exchange::new(spent.queries + retry.queries, retry.reply);
        }
        spent
    }

    /// Ask `address` the rest of the case sequence, for a server that replied to a randomised
    /// query in another case and was moved on from.
    ///
    /// The walk moves on from a server of a zone with several, and comes back here where no other
    /// server answered. The datagram that mismatched is already spent, so this starts at TCP, and
    /// the address costs three queries in all. Found by review: the first version escalated on
    /// the last server listed, so a silent last server left the zone unresolvable. No query leaves
    /// past the allowance `sends` holds, which is what the first exchange left of the address and
    /// question.
    pub async fn exchange_after_mismatch(
        &self,
        request: &Request<'_>,
        address: &UpstreamAddress,
        deadline: Instant,
        recursion: Recursion,
        sends: &Sends,
    ) -> Exchange {
        let sending = Sending {
            payload_size: self.payload_size,
            edns: self.edns,
            dnssec: self.dnssec,
            recursion,
        };
        let leg = Leg {
            request,
            address,
            deadline,
        };
        let exchange = match &self.case {
            Some(marks) => self.settle(leg, sending, marks, false, sends).await,
            // Nothing is randomised, so nothing mismatched. One plain query is what is left.
            None => {
                self.attempt(
                    leg,
                    UpstreamProtocol::Tcp,
                    sending,
                    false,
                    sends,
                    BoundStep::Case,
                )
                .await
                .exchange
            }
        };
        exchange.counted(sends)
    }

    /// Count a reply in another case, and mark its server where the reply came over a stream.
    fn noticed(
        &self,
        marks: &CaseMarks,
        request: &Request<'_>,
        target: &Destination,
        stream: bool,
    ) {
        counter!(CASE_MISMATCHES).increment(1);
        tracing::warn!(
            target: crate::RESOLUTION_TARGET,
            server = %target,
            name = request
                .store_names
                .then_some(tracing::field::display(&request.question.name)),
            over_tcp = stream,
            "a server's reply changed the case of the question: an attack, or a server or \
             middlebox that rewrites it"
        );
        if stream {
            marks.mark(target, std::time::Instant::now());
        }
    }

    /// The steps of the case sequence after the first mismatch: randomised over TCP where the
    /// mismatch came over UDP, and then over TCP in the caller's case where the server rewrites
    /// it. `proven` says the first mismatch came over a stream, which marked the server already.
    ///
    /// A mismatch over UDP earns a strike only where the TCP query fails. A clean reply over TCP
    /// says the datagram was somebody else's, so it earns nothing. A server that answers no TCP
    /// at all cannot be checked, and that is what a strike is for.
    async fn settle(
        &self,
        leg: Leg<'_>,
        sending: Sending,
        marks: &CaseMarks,
        proven: bool,
        sends: &Sends,
    ) -> Exchange {
        let Leg {
            request, address, ..
        } = leg;
        let target = address.peer();
        // A server marked already is asked in the caller's case at once.
        let mut proven = proven || !marks.randomises(target, std::time::Instant::now());
        let mut spent = Exchange::new(
            0,
            Err(UpstreamError::CaseMismatch {
                address: target.clone(),
                stream: proven,
            }),
        );
        if !proven {
            let stream_try = self
                .attempt(
                    leg,
                    UpstreamProtocol::Tcp,
                    sending,
                    true,
                    sends,
                    BoundStep::Case,
                )
                .await
                .exchange;
            // The bound withheld it. The reply in another case is what this server sent, and
            // nothing more is learned, so the server earns no strike.
            if stream_try.queries == 0 {
                return spent.or_spent_bound(stream_try);
            }
            spent.queries += stream_try.queries;
            match &stream_try.reply {
                Err(UpstreamError::CaseMismatch { .. }) => {
                    self.noticed(marks, request, target, true);
                    proven = true;
                }
                Ok(_) => {}
                Err(_) => marks.strike(target, std::time::Instant::now()),
            }
            spent.reply = stream_try.reply;
        }
        if proven {
            let plain = self
                .attempt(
                    leg,
                    UpstreamProtocol::Tcp,
                    sending,
                    false,
                    sends,
                    BoundStep::Case,
                )
                .await
                .exchange;
            // Withheld by the bound, the reply in another case stands.
            if plain.queries == 0 {
                return spent.or_spent_bound(plain);
            }
            counter!(UNRANDOMISED_RETRIES).increment(1);
            spent.queries += plain.queries;
            spent.reply = plain.reply;
        }
        spent
    }

    /// One query, and the stream after it where the datagram came back truncated. Each is taken
    /// from `sends` before it leaves, so the count matches [`Exchange::queries`] of what this
    /// returns, and none leaves past the allowance. `step` names the first query, for the count of
    /// a refusal. A first query the allowance refuses sends nothing and charges nothing. Says
    /// whether the query whose reply it returns carried the OPT record.
    async fn attempt(
        &self,
        leg: Leg<'_>,
        protocol: UpstreamProtocol,
        sending: Sending,
        randomise: bool,
        sends: &Sends,
        step: BoundStep,
    ) -> Attempted {
        let Leg {
            request, address, ..
        } = leg;
        let bounded = |replied, ceiling| UpstreamError::Bounded {
            address: address.peer().clone(),
            replied,
            ceiling,
        };
        let carrying = |exchange, leg: Sending| Attempted {
            exchange,
            carried: leg.edns,
        };
        // A peer goes out only by a route that its transport takes. A name on a direct route, and a
        // route through a proxy for a transport that a proxy does not carry, fail here, before the
        // allowance, the budget, a socket or a pool slot is taken, so they charge nothing and the
        // next upstream is asked.
        if let Err(error) = routable(request, address, protocol) {
            return Attempted::unsent(error);
        }
        let way = Way::of(address, &self.password);
        match protocol {
            UpstreamProtocol::Udp => {
                // UDP goes direct alone, which `routable` checked.
                let at = match direct(address) {
                    Ok(at) => at,
                    Err(error) => return Attempted::unsent(error),
                };
                let mut permit = match sends.take(protocol, step) {
                    Ok(permit) => permit,
                    Err(ceiling) => return Attempted::unsent(bounded(false, ceiling)),
                };
                // The datagram offers what the question offers now: 1232 at most, once a datagram
                // of it that offered more was lost (RFC 6891 section 6.2.5), and 1232 at most to a
                // server that lost one in the last minute. The stream after a truncated
                // reply keeps the size of the client, because a stream is not fragmented.
                let target = address.peer();
                let marked = self.marked(sending, request, protocol, target);
                let size = match &self.payload_marks {
                    Some(marks) if marked.edns && marks.smaller(at, std::time::Instant::now()) => {
                        marked.payload_size.min(Offer::FALLBACK)
                    }
                    Some(_) | None => marked.payload_size,
                };
                let datagram = Sending {
                    payload_size: sends.offer.size_for(size),
                    ..marked
                };
                let reply = self.query_udp(leg, datagram, randomise, &mut permit).await;
                permit.done();
                // A reply longer than one packet of 1500 bytes carries came through the path in
                // fragments, so its server loses its mark: what arrived counts, not what its OPT
                // record says.
                let reply = reply.map(|(answer, length)| {
                    if PayloadMarks::proves_fragments(at, length)
                        && let Some(marks) = &self.payload_marks
                        && marks.forget(at)
                    {
                        tracing::debug!(
                            server = %target,
                            length,
                            "a server that lost a large datagram sent one in fragments, so it is \
                             offered the setting again"
                        );
                    }
                    answer
                });
                sends.hear(&reply);
                match reply {
                    Err(error) => {
                        // A datagram with an OPT record that offered more than 1232 and heard
                        // nothing until its deadline: its answer may be fragments that the path
                        // dropped. A datagram sent without the record offers 512, and an answer of
                        // that size is not fragmented. A socket error and a reply of any kind are
                        // not a loss.
                        let lost = matches!(error, UpstreamError::TimedOut { .. })
                            && datagram.edns
                            && datagram.payload_size > Offer::FALLBACK;
                        if lost {
                            sends.lost_large.store(true, Ordering::Relaxed);
                        }
                        if lost && sends.offer.lost(datagram.payload_size) {
                            counter!(PAYLOAD_FALLBACKS).increment(1);
                            tracing::debug!(
                                server = %target,
                                offered = datagram.payload_size,
                                "a query that offered more than 1232 bytes got no reply, so the \
                                 next queries of its question offer 1232"
                            );
                        }
                        // Each server whose own datagram was lost is marked, not only the one
                        // whose loss started the fallback of the question. Only where the wait ran
                        // the whole timeout that the caller chose.
                        if lost
                            && sends.uncut
                            && let Some(marks) = &self.payload_marks
                            && marks.mark(at, std::time::Instant::now(), self.payload_size)
                        {
                            counter!(PAYLOAD_MARKS).increment(1);
                            tracing::debug!(
                                server = %target,
                                offered = datagram.payload_size,
                                "a server lost a query that offered more than 1232 bytes, so it \
                                 is offered 1232 for a minute"
                            );
                        }
                        carrying(Exchange::of(Err(error)), datagram)
                    }
                    Ok(answer) if !answer.flags.truncated() => {
                        carrying(Exchange::of(Ok(answer)), datagram)
                    }
                    // The answer did not fit a datagram (RFC 1035 section 4.2.1).
                    // RFC 1123 section 6.1.3.2 says to ask again over TCP, and an
                    // answer we cannot read is no answer, so we treat that as a
                    // rule. The truncated reply is discarded rather than returned:
                    // it is an instruction to ask again, not a partial answer.
                    Ok(_truncated) => {
                        // The stream is a query of its own over another transport, and the
                        // allowance can have none left for it. The truncated reply is not an
                        // answer, so the attempt fails, as a reply this server cannot read.
                        let mut permit = match sends.take(UpstreamProtocol::Tcp, BoundStep::Stream)
                        {
                            Ok(permit) => permit,
                            Err(ceiling) => {
                                return carrying(
                                    Exchange::of(Err(bounded(true, ceiling))),
                                    datagram,
                                );
                            }
                        };
                        counter!(TCP_FALLBACKS).increment(1);
                        // The stream reads the mark of the stream from the sending of the
                        // exchange, not what the mark of the datagram made of it.
                        let stream =
                            self.marked(sending, request, UpstreamProtocol::Tcp, address.peer());
                        let reply = self.query_tcp(leg, stream, randomise, &mut permit).await;
                        permit.done();
                        sends.hear(&reply);
                        carrying(Exchange::new(2, reply), stream)
                    }
                }
            }
            // A `tcp://` upstream, on the connection of its pool. The case sequence of such an
            // upstream comes here too, and so does its retry without the OPT record.
            UpstreamProtocol::Tcp if address.reused() => {
                let before = sends.count();
                let stream = self.marked(sending, request, protocol, address.peer());
                let reply = self
                    .query_tcp_pooled(leg, &way, stream, randomise, sends, step)
                    .await;
                sends.hear(&reply);
                carrying(Exchange::sent(reply, sends, before), stream)
            }
            UpstreamProtocol::Tcp => {
                let mut permit = match sends.take(protocol, step) {
                    Ok(permit) => permit,
                    Err(ceiling) => return Attempted::unsent(bounded(false, ceiling)),
                };
                let stream = self.marked(sending, request, protocol, address.peer());
                let reply = self.query_tcp(leg, stream, randomise, &mut permit).await;
                permit.done();
                sends.hear(&reply);
                carrying(Exchange::of(reply), stream)
            }
            UpstreamProtocol::Tls => match &self.encrypted {
                Some(encrypted) => {
                    let before = sends.count();
                    let reply = self
                        .query_tls(&encrypted.dot, leg, &way, sending, randomise, sends)
                        .await;
                    sends.hear(&reply);
                    carrying(Exchange::sent(reply, sends, before), sending)
                }
                None => Attempted::unsent(UpstreamError::no_transport(protocol)),
            },
            UpstreamProtocol::Https => match &self.encrypted {
                Some(encrypted) => {
                    let before = sends.count();
                    let reply = self
                        .query_https(&encrypted.doh, leg, &way, sending, randomise, sends)
                        .await;
                    sends.hear(&reply);
                    carrying(Exchange::sent(reply, sends, before), sending)
                }
                None => Attempted::unsent(UpstreamError::no_transport(protocol)),
            },
            UpstreamProtocol::Quic => match &self.encrypted {
                Some(encrypted) => {
                    let before = sends.count();
                    let reply = self
                        .query_quic(&encrypted.doq, leg, sending, randomise, sends)
                        .await;
                    sends.hear(&reply);
                    carrying(Exchange::sent(reply, sends, before), sending)
                }
                None => Attempted::unsent(UpstreamError::no_transport(protocol)),
            },
            UpstreamProtocol::Http3 => match &self.encrypted {
                Some(encrypted) => {
                    let before = sends.count();
                    let reply = self
                        .query_http3(&encrypted.http3, leg, sending, randomise, sends)
                        .await;
                    sends.hear(&reply);
                    carrying(Exchange::sent(reply, sends, before), sending)
                }
                None => Attempted::unsent(UpstreamError::no_transport(protocol)),
            },
        }
    }

    async fn query_udp(
        &self,
        leg: Leg<'_>,
        sending: Sending,
        randomise: bool,
        permit: &mut SendPermit<'_>,
    ) -> Result<(Message<'static>, usize), UpstreamError> {
        let Leg {
            request,
            address,
            deadline,
        } = leg;
        let target = address.peer();
        let at = direct(address)?;
        #[cfg(test)]
        if self
            .refusals
            .as_ref()
            .is_some_and(|refusals| refusals.refuses_datagram(at))
        {
            return Err(UpstreamError::NoSocketsLeft {
                limit: self.sockets.limit(),
            });
        }
        let _place = self.sockets.acquire()?;
        let socket = bind_ephemeral(at, self.local()).await?;

        // Connecting a datagram socket makes the kernel drop anything that did
        // not come from this peer, before it reaches the matching below. That
        // is the reply source address check from RFC 5452 section 9.1, done by
        // the operating system.
        socket
            .connect(at)
            .await
            .map_err(|source| socket_error(target, source))?;

        let id = transaction_id();
        let outbound = outbound_name(request, randomise);
        let query = with_name(request, &outbound).to_query(id, sending);
        let mut wire = Vec::new();
        query
            .write(&mut wire)
            .map_err(|source| UpstreamError::Unparsable {
                address: target.clone(),
                source,
            })?;
        // The bytes leave here, so the query stays counted from now on, whatever the send does.
        permit.mark_sent();
        socket
            .send(&wire)
            .await
            .map_err(|source| socket_error(target, source))?;

        // A reply that does not match is discarded and the wait continues. It
        // is an attempt at spoofing, not an answer, so it must not end the
        // wait or the attacker only has to be fast rather than right. The
        // deadline does not restart, so a flood of mismatches costs the
        // attempt its budget and no more.
        let sleep = tokio::time::sleep_until(deadline);
        tokio::pin!(sleep);
        let mut buffer = vec![0u8; MAX_DATAGRAM];
        loop {
            tokio::select! {
                () = &mut sleep => return Err(UpstreamError::TimedOut { address: target.clone() }),
                read = socket.recv(&mut buffer) => {
                    let len = read.map_err(|source| socket_error(target, source))?;
                    match read_reply(&mut buffer[..len], id, &request.question, &outbound, randomise) {
                        Read::Reply(reply) => return Ok((reply, len)),
                        // Every attribute but the case, which ends this attempt rather than the
                        // wait for another datagram: the server is what has to change.
                        Read::CaseMismatch => {
                            return Err(UpstreamError::CaseMismatch { address: target.clone(), stream: false });
                        }
                        // Not a message, or not a reply to ours. Keep waiting for one.
                        Read::NotOurs | Read::Unparsable(_) => {
                            counter!(UPSTREAM_MISMATCHES).increment(1);
                        }
                    }
                }
            }
        }
    }
}

impl UpstreamClient {
    /// Ask over a stream, where the only size limit is what the length prefix
    /// can express.
    ///
    /// A connection per query, closed when it returns: the stream after a truncated datagram, the
    /// case sequence of a UDP upstream, and the TCP queries of the walk. RFC 7766 section 6.2.1
    /// says a client SHOULD reuse a connection, and a `tcp://` upstream does, through
    /// [`Self::query_tcp_pooled`]. Here TCP is the uncommon path of a datagram upstream.
    async fn query_tcp(
        &self,
        leg: Leg<'_>,
        sending: Sending,
        randomise: bool,
        permit: &mut SendPermit<'_>,
    ) -> Result<Message<'static>, UpstreamError> {
        let Leg {
            request,
            address,
            deadline,
        } = leg;
        let target = address.peer();
        let at = direct(address)?;
        #[cfg(test)]
        if self
            .refusals
            .as_ref()
            .is_some_and(|refusals| refusals.refuses_stream())
        {
            return Err(UpstreamError::NoSocketsLeft {
                limit: self.sockets.limit(),
            });
        }
        let _place = self.sockets.acquire()?;
        let id = transaction_id();
        let outbound = outbound_name(request, randomise);
        let query = with_name(request, &outbound).to_query(id, sending);
        let mut body = Vec::new();
        query
            .write(&mut body)
            .map_err(|source| UpstreamError::Unparsable {
                address: target.clone(),
                source,
            })?;
        let length = u16::try_from(body.len()).map_err(|_| UpstreamError::Unparsable {
            address: target.clone(),
            source: dns_proto::ProtoError::MessageTooLong { len: body.len() },
        })?;

        // The whole exchange shares one timeout. A stream can stall at the
        // connect, at the prefix, or halfway through the body, and a deadline
        // per step would let a slow peer hold us for the sum of them.
        let exchange = async {
            #[cfg(test)]
            if let Some(gate) = &self.stream_gate {
                gate.reached.add_permits(1);
                if let Ok(permit) = gate.release.acquire().await {
                    permit.forget();
                }
            }
            let mut stream = connect(at, self.local()).await?;

            // The prefix and the body in one write, so they land in one
            // segment (RFC 7766 section 8 recommends this).
            let mut framed = Vec::with_capacity(body.len() + 2);
            framed.extend_from_slice(&length.to_be_bytes());
            framed.extend_from_slice(&body);
            // The connection is up and the bytes leave here, so the query stays counted.
            permit.mark_sent();
            stream.write_all(&framed).await?;

            let mut prefix = [0u8; 2];
            stream.read_exact(&mut prefix).await?;
            let mut reply = vec![0u8; usize::from(u16::from_be_bytes(prefix))];
            stream.read_exact(&mut reply).await?;
            Ok::<_, std::io::Error>(reply)
        };

        let bytes = match tokio::time::timeout_at(deadline, exchange).await {
            Err(_) => {
                return Err(UpstreamError::TimedOut {
                    address: target.clone(),
                });
            }
            Ok(Err(source)) => return Err(socket_error(target, source)),
            Ok(Ok(bytes)) => bytes,
        };

        stream_reply(bytes, id, request, &outbound, randomise, target)
    }

    /// Ask a `tcp://` upstream over plain TCP, on the pooled connection of `address`. The
    /// connection writes its own ID, and the reply passes the checks of a reply over a stream: the
    /// ID, the question, the case of the name and no TC. The query carries no padding, because
    /// clear text hides nothing. The first query is taken under `step`.
    async fn query_tcp_pooled(
        &self,
        leg: Leg<'_>,
        way: &Way,
        sending: Sending,
        randomise: bool,
        sends: &Sends,
        step: BoundStep,
    ) -> Result<Message<'static>, UpstreamError> {
        let Leg {
            request,
            address,
            deadline,
        } = leg;
        let target = address.peer();
        let outbound = outbound_name(request, randomise);
        let mut body = Vec::new();
        with_name(request, &outbound)
            .to_query(0, sending)
            .write(&mut body)
            .map_err(|source| UpstreamError::Unparsable {
                address: target.clone(),
                source,
            })?;
        let answer = self
            .tcp
            .ask(
                address,
                way,
                &body,
                deadline,
                self.timeout,
                &self.sockets,
                sends,
                step,
            )
            .await?;
        stream_reply(
            answer.bytes,
            answer.id,
            request,
            &outbound,
            randomise,
            target,
        )
    }

    /// Ask over DNS over TLS, on the pooled connection of `address`. The connection writes its
    /// own ID. `randomise` is false for every encrypted query, which `exchange_counted` decides.
    async fn query_tls(
        &self,
        dot: &Dot,
        leg: Leg<'_>,
        way: &Way,
        sending: Sending,
        randomise: bool,
        sends: &Sends,
    ) -> Result<Message<'static>, UpstreamError> {
        let Leg {
            request,
            address,
            deadline,
        } = leg;
        let target = address.peer();
        let outbound = outbound_name(request, randomise);
        let body = padded_query(&with_name(request, &outbound).to_query(0, sending), target)?;
        let answer = dot
            .ask(
                address,
                way,
                &body,
                deadline,
                self.timeout,
                &self.sockets,
                sends,
            )
            .await?;
        stream_reply(
            answer.bytes,
            answer.id,
            request,
            &outbound,
            randomise,
            target,
        )
    }
}

impl UpstreamClient {
    /// Ask over DNS over HTTPS, on the pooled connection of `address`. The query carries ID 0
    /// (RFC 8484 section 4.1), and the answer loses the value of its `Age` header from each
    /// lifetime. `randomise` is false for every encrypted query, which `exchange_counted` decides.
    async fn query_https(
        &self,
        doh: &Doh,
        leg: Leg<'_>,
        way: &Way,
        sending: Sending,
        randomise: bool,
        sends: &Sends,
    ) -> Result<Message<'static>, UpstreamError> {
        let Leg {
            request,
            address,
            deadline,
        } = leg;
        let target = address.peer();
        let outbound = outbound_name(request, randomise);
        let body = padded_query(&with_name(request, &outbound).to_query(0, sending), target)?;
        let answer = doh
            .ask(address, way, &body, deadline, &self.sockets, sends)
            .await?;
        let mut reply = stream_reply(answer.bytes, 0, request, &outbound, randomise, target)?;
        aged(&mut reply, answer.age);
        Ok(reply)
    }
}

impl UpstreamClient {
    /// Ask over DNS over HTTPS on HTTP/3, on a request stream of the pooled connection of
    /// `address`. The query carries ID 0 (RFC 8484 section 4.1), and the answer loses the value of
    /// its `Age` header from each lifetime, as over HTTP/2. `randomise` is false for every
    /// encrypted query, which `exchange_counted` decides.
    async fn query_http3(
        &self,
        http3: &crate::http3::Http3,
        leg: Leg<'_>,
        sending: Sending,
        randomise: bool,
        sends: &Sends,
    ) -> Result<Message<'static>, UpstreamError> {
        let Leg {
            request,
            address,
            deadline,
        } = leg;
        let target = address.peer();
        let outbound = outbound_name(request, randomise);
        let body = padded_query(&with_name(request, &outbound).to_query(0, sending), target)?;
        let answer = http3
            .ask(address, &body, deadline, &self.sockets, sends)
            .await?;
        let mut reply = stream_reply(answer.bytes, 0, request, &outbound, randomise, target)?;
        aged(&mut reply, answer.age);
        Ok(reply)
    }
}

impl UpstreamClient {
    /// Ask over DNS over QUIC, on a stream of the pooled connection of `address`. The query
    /// carries ID 0 (RFC 9250 section 4.2.1). `randomise` is false for every encrypted query,
    /// which `exchange_counted` decides.
    async fn query_quic(
        &self,
        doq: &Doq,
        leg: Leg<'_>,
        sending: Sending,
        randomise: bool,
        sends: &Sends,
    ) -> Result<Message<'static>, UpstreamError> {
        let Leg {
            request,
            address,
            deadline,
        } = leg;
        let target = address.peer();
        let outbound = outbound_name(request, randomise);
        let body = padded_query(&with_name(request, &outbound).to_query(0, sending), target)?;
        let answer = doq
            .ask(address, &body, deadline, &self.sockets, sends)
            .await?;
        stream_reply(answer, 0, request, &outbound, randomise, target)
    }
}

/// Read the reply that came over a stream to query `id`: TCP, or a connection of an encrypted
/// transport. A DoH answer carries ID 0, as its query did.
///
/// A stream carries one reply from one peer, so a mismatch here is a broken or hostile upstream
/// rather than an injected packet. There is nothing to keep waiting for, so it is an error rather
/// than a discard. The same three-step read as a datagram gets, so a transport without the case
/// check is not the one an attacker picks.
fn stream_reply(
    mut bytes: Vec<u8>,
    id: u16,
    request: &Request<'_>,
    outbound: &Name<'_>,
    randomise: bool,
    target: &Destination,
) -> Result<Message<'static>, UpstreamError> {
    let len = bytes.len();
    let reply = match read_reply(&mut bytes, id, &request.question, outbound, randomise) {
        Read::Reply(reply) => reply,
        Read::CaseMismatch => {
            return Err(UpstreamError::CaseMismatch {
                address: target.clone(),
                stream: true,
            });
        }
        Read::Unparsable(source) => {
            return Err(UpstreamError::Unparsable {
                address: target.clone(),
                source,
            });
        }
        Read::NotOurs => {
            return Err(UpstreamError::Unparsable {
                address: target.clone(),
                source: dns_proto::ProtoError::TrailingBytes { offset: 0, len },
            });
        }
    };

    // TC over a stream has no next step. RFC 7766 section 8 says a stream
    // response does not need the bit, because 65535 bytes is the frame
    // limit, so an upstream that sets it has cut the answer and asking
    // again over the same transport returns the same cut answer. Failing
    // the attempt sends the question to somebody else, which is better than
    // handing a client part of an answer with no sign that part is missing.
    if reply.flags.truncated() {
        return Err(UpstreamError::TruncatedOverStream {
            address: target.clone(),
        });
    }

    Ok(reply)
}

/// Bind a socket for one query, on a port the kernel chooses.
///
/// A socket per query rather than one per upstream, because one socket has one
/// port and RFC 5452 section 9.2 asks for queries to be spread over many. It
/// also means a late reply to a finished query arrives at a closed port instead
/// of at the matching logic.
/// Where an outbound socket binds: the ports it may use and the addresses it may send from.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Local<'a> {
    pub(crate) ports: Option<&'a PortSet>,
    pub(crate) sources: &'a [IpAddr],
}

/// A datagram socket for `target`, on a port of `local` where an operator excluded some, and from
/// one of its source addresses where it names one of the target's family.
pub(crate) async fn bind_ephemeral(
    target: SocketAddr,
    local: Local<'_>,
) -> Result<UdpSocket, UpstreamError> {
    let peer = Destination::Address(target);
    #[cfg(test)]
    dialed::note(target);
    let source = pick_source(target, local.sources);
    let Some(ports) = local.ports else {
        return match UdpSocket::bind(SocketAddr::new(source, 0)).await {
            Ok(socket) => Ok(socket),
            Err(error) if fallen_back(source, &error) => UdpSocket::bind(unspecified(target, 0))
                .await
                .map_err(|source| socket_error(&peer, source)),
            Err(error) => Err(socket_error(&peer, error)),
        };
    };
    // A port already in use answers with an error, and then another is picked, up to eight times.
    // A source that went away spends no try, because it is not the port's fault, and it happens
    // once: the unspecified address never falls back. Found by review.
    let mut last = std::io::Error::from(std::io::ErrorKind::AddrInUse);
    let mut source = source;
    let mut tries = 0;
    while tries < TRIES {
        let Some(port) = ports.pick(&mut rand::rng()) else {
            break;
        };
        match UdpSocket::bind(SocketAddr::new(source, port)).await {
            Ok(socket) => return Ok(socket),
            Err(error) if error.kind() == std::io::ErrorKind::AddrInUse => {
                last = error;
                tries += 1;
            }
            Err(error) if fallen_back(source, &error) => source = unspecified(target, 0).ip(),
            Err(error) => return Err(socket_error(&peer, error)),
        }
    }
    Err(socket_error(&peer, last))
}

/// A datagram socket for `target` by the source rule of a NOTIFY, a sibling of [`bind_ephemeral`]
/// with no fall back.
///
/// Where `local` names no source, the system picks the address, as for every query. Else the source
/// is the first of `local` in the family of `target`. A list with none of that family is
/// `NoSource`, and an address that this machine no longer holds is the error of its bind. A
/// secondary checks the source of a NOTIFY against its primaries, so a datagram from another
/// address is refused, and this server would not hear why. The ports are those of `local`, as
/// [`bind_ephemeral`] takes them.
pub(crate) async fn bind_exact(
    target: SocketAddr,
    local: Local<'_>,
) -> Result<UdpSocket, UpstreamError> {
    let peer = Destination::Address(target);
    let source = match local.sources {
        [] => unspecified(target, 0).ip(),
        sources => sources
            .iter()
            .copied()
            .find(|source| source.is_ipv4() == target.is_ipv4())
            .ok_or_else(|| UpstreamError::NoSource {
                address: peer.clone(),
            })?,
    };
    let Some(ports) = local.ports else {
        return UdpSocket::bind(SocketAddr::new(source, 0))
            .await
            .map_err(|error| socket_error(&peer, error));
    };
    // A port already in use is picked again, up to eight times, as in `bind_ephemeral`.
    let mut last = std::io::Error::from(std::io::ErrorKind::AddrInUse);
    for _ in 0..TRIES {
        let Some(port) = ports.pick(&mut rand::rng()) else {
            break;
        };
        match UdpSocket::bind(SocketAddr::new(source, port)).await {
            Ok(socket) => return Ok(socket),
            Err(error) if error.kind() == std::io::ErrorKind::AddrInUse => last = error,
            Err(error) => return Err(socket_error(&peer, error)),
        }
    }
    Err(socket_error(&peer, last))
}

/// A stream to `target`, bound the way [`bind_ephemeral`] binds a datagram socket.
pub(crate) async fn connect(target: SocketAddr, local: Local<'_>) -> std::io::Result<TcpStream> {
    #[cfg(test)]
    dialed::note(target);
    let mut source = pick_source(target, local.sources);
    if local.ports.is_none() && source.is_unspecified() {
        return TcpStream::connect(target).await;
    }
    // The tries are counted as `bind_ephemeral` counts them.
    let mut last = std::io::Error::from(std::io::ErrorKind::AddrInUse);
    let mut tries = 0;
    while tries < TRIES {
        let port = match local.ports {
            Some(ports) => match ports.pick(&mut rand::rng()) {
                Some(port) => port,
                None => break,
            },
            None => 0,
        };
        let socket = match target {
            SocketAddr::V4(_) => tokio::net::TcpSocket::new_v4()?,
            SocketAddr::V6(_) => tokio::net::TcpSocket::new_v6()?,
        };
        match socket.bind(SocketAddr::new(source, port)) {
            Ok(()) => return socket.connect(target).await,
            Err(error) if error.kind() == std::io::ErrorKind::AddrInUse => {
                last = error;
                tries += 1;
            }
            Err(error) if fallen_back(source, &error) => source = unspecified(target, 0).ip(),
            Err(error) => return Err(error),
        }
    }
    Err(last)
}

/// One of `sources` of `target`'s family, at random, or the unspecified address where there is
/// none, which leaves the choice to the kernel (RFC 5452 section 9.2, RFC 6724).
fn pick_source(target: SocketAddr, sources: &[IpAddr]) -> IpAddr {
    let family: Vec<IpAddr> = sources
        .iter()
        .copied()
        .filter(|source| source.is_ipv4() == target.is_ipv4())
        .collect();
    match family.len() {
        0 => unspecified(target, 0).ip(),
        count => family[rand::Rng::random_range(&mut rand::rng(), 0..count)],
    }
}

/// Whether a bind to `source` failed because this machine no longer holds it, which is an
/// interface that went down while the server ran. The query then goes out from the kernel's
/// choice, and a line says so. A server that answers from the wrong address beats one that
/// answers nothing, and the line is what tells an operator which of the two they have.
fn fallen_back(source: IpAddr, error: &std::io::Error) -> bool {
    let gone = !source.is_unspecified() && error.kind() == std::io::ErrorKind::AddrNotAvailable;
    if gone {
        tracing::warn!(
            %source,
            %error,
            "a query could not go out from its source address, so it went from the address the \
             system chose"
        );
    }
    gone
}

/// The unspecified address of `target`'s family, with `port`.
fn unspecified(target: SocketAddr, port: u16) -> SocketAddr {
    match target {
        SocketAddr::V4(_) => (Ipv4Addr::UNSPECIFIED, port).into(),
        SocketAddr::V6(_) => (Ipv6Addr::UNSPECIFIED, port).into(),
    }
}

/// A transaction identifier that an off-path attacker cannot guess.
///
/// RFC 5452 section 9.2 requires this to be unpredictable. A counter, or a
/// generator seeded once at startup, hands an attacker the one value they need.
///
/// `rand::rng` is a ChaCha stream cipher seeded from the operating system and
/// reseeded periodically. That is a cryptographically strong generator, and it
/// is the right one here rather than reading the operating system on every
/// query: `OsRng` costs a system call per identifier, and its API is fallible,
/// so using it would put a panic on the path that answers queries. The strength
/// is the same; the cost and the failure mode are not.
pub(crate) fn transaction_id() -> u16 {
    rand::Rng::random(&mut rand::rng())
}

/// The name a query carries: the caller's, with the case of each letter chosen at random where
/// `randomise` is set.
fn outbound_name(request: &Request<'_>, randomise: bool) -> Name<'static> {
    match randomise {
        true => randomise_case(&request.question.name, &mut rand::rng()),
        false => request.question.name.clone().into_owned(),
    }
}

/// The same request, carrying `name` in its question.
fn with_name<'r>(request: &Request<'_>, name: &Name<'r>) -> Request<'r> {
    Request {
        question: Question {
            name: name.clone(),
            qtype: request.question.qtype,
            qclass: request.question.qclass,
        },
        dnssec_ok: request.dnssec_ok,
        checking_disabled: request.checking_disabled,
        client_subnet: request.client_subnet,
        store_names: request.store_names,
    }
}

/// The bytes of `query` for an encrypted upstream, padded to a block of 128 octets (RFC 8467
/// section 4.1). A query on DoT, DoH or DoQ always carries an OPT record, because an encrypted
/// exchange never falls back without one, so the padding option always has a record to go in.
fn padded_query(query: &Message<'_>, target: &Destination) -> Result<Vec<u8>, UpstreamError> {
    let mut body = Vec::new();
    query
        .write_within_padded(&mut body, MAX_MESSAGE_LEN, Padding::query())
        .map_err(|source| UpstreamError::Unparsable {
            address: target.clone(),
            source,
        })?;
    Ok(body)
}

/// Whether a reply is a delegation rather than an answer.
///
/// The shape is RFC 1034 section 4.3.2: NOERROR, no answer, and NS records naming the servers for
/// a zone below the question.
///
/// The answer is a record of the type asked for at the name the alias chain ends at (step 3a), and
/// [`ChainEnd`] says which name that is. RFC 2308 section 2.1 shows a referral after an alias: the
/// alias is answered, the target lives in another zone, and the authority section delegates to it.
/// A DNAME makes the same shape, with the DNAME and the CNAME it implies in the answer section
/// (RFC 6672 section 3.2). The first version asked for a record of the type anywhere in the
/// section. So a question for a DNAME below a DNAME took the DNAME above the name as its answer,
/// a question for a signature took the signature over it, and a record of the type at a name off
/// the chain answered any question. Found by review. A chain that loops, or cannot be read at a
/// name with two aliases, answers nothing, whatever the order of its records. Only records of the
/// question's class count, so a record of another class neither answers nor diverts the chain.
///
/// A chain past [`ChainEnd`]'s bound of aliases is no referral. It can be a long chain that ends
/// in the answer, and the bound is this server's, not the upstream's. So the reply goes on as an
/// answer, as it did before the chain was read. The pipeline holds it to its own bound where its
/// blocking check runs. Review found the first version reading it as a loop.
///
/// A NODATA reply also has no answer. The SOA is what separates the two (RFC 2308 section 2.2), so
/// a reply carrying one is an answer whatever else it holds.
///
/// The SOA and the NS records count only in the question's class, as the records of the answer
/// section do. An SOA of another class let a referral pass as an answer, and an NS set of another
/// class made a referral of a reply that held no delegation. Both rules were older than the
/// chain. Found by review.
///
/// A question for every type is answered by any record at the end of the chain (RFC 8482 section 4
/// describes those answers). ANY alone reads it so. MAILA and MAILB are query types too, and no
/// record has either type, so they take the ordinary rule. Review found that the first version
/// gave them the rule of ANY.
fn is_referral(reply: &Message<'_>, question: &Question<'_>) -> bool {
    let in_class =
        |record: &Record<'_>| question.qclass == Class::ANY || record.class == question.qclass;
    reply.rcode() == Rcode::NOERROR
        && match ChainEnd::of(&reply.answers, question) {
            ChainEnd::TooLong { .. } => false,
            end => !end.is_answered_in(&reply.answers, question),
        }
        && !reply
            .authorities
            .iter()
            .any(|record| in_class(record) && record.record_type() == RecordType::SOA)
        && reply
            .authorities
            .iter()
            .any(|record| in_class(record) && record.record_type() == RecordType::NS)
}

/// A refusal of EDNS as the failed attempt it is where this server validates, and any other
/// outcome as it came.
fn refused_by(
    outcome: Result<Message<'static>, UpstreamError>,
    sending: Sending,
    target: &Destination,
) -> Result<Message<'static>, UpstreamError> {
    match sending.edns && sending.dnssec && refuses_edns(&outcome) {
        true => Err(UpstreamError::EdnsRefused {
            address: target.clone(),
        }),
        false => outcome,
    }
}

/// Did the upstream reject the query in the way an EDNS-blind resolver does?
///
/// FORMERR means it could not read what we sent, and NOTIMP means it does not
/// implement it. Both are the documented answers from a resolver that predates
/// EDNS (RFC 6891 section 6.2.2). Anything else is about the question rather
/// than about the OPT record.
fn refuses_edns(outcome: &Result<Message<'static>, UpstreamError>) -> bool {
    // The OPT record has to be absent. A FORMERR that carries one comes from a
    // resolver that read our OPT record and disliked something else, so asking
    // again without it only wastes a round trip.
    matches!(
        outcome,
        Ok(reply)
            if reply.edns.is_none()
                && matches!(reply.rcode(), Rcode::FORMERR | Rcode::NOTIMP)
    )
}

/// Whether what one query came back with is a reply of its server: an answer, a failure code, a
/// truncated datagram, a reply in another case, or a stream reply that set TC. Each passed the
/// match of RFC 5452 section 9.1 but the case, so it came from the server or from somebody who
/// guessed as much as a forged answer needs.
fn is_reply(reply: &Result<Message<'static>, UpstreamError>) -> bool {
    matches!(
        reply,
        Ok(_) | Err(UpstreamError::CaseMismatch { .. } | UpstreamError::TruncatedOverStream { .. })
    )
}

pub(crate) fn socket_error(address: &Destination, source: std::io::Error) -> UpstreamError {
    UpstreamError::Socket {
        address: address.clone(),
        source,
    }
}

/// The socket address to connect to directly, or [`UpstreamError::Unrouted`] for a peer that is
/// a name, which only a SOCKS5 proxy reaches, and for an address whose route is a proxy. The one
/// place that reads a socket out of a peer for a direct connect, so no transport opens a socket to
/// a name or looks one up, and none goes direct where its route says a proxy: UDP, the TCP of one
/// query, DoQ and HTTP/3 read their socket here.
pub(crate) fn direct(address: &UpstreamAddress) -> Result<SocketAddr, UpstreamError> {
    match (address.route(), address.peer()) {
        (tadoru_core::Route::Direct, Destination::Address(socket)) => Ok(*socket),
        (tadoru_core::Route::Direct, Destination::Name { .. })
        | (tadoru_core::Route::Proxy { .. }, _) => Err(UpstreamError::Unrouted {
            address: address.peer().clone(),
        }),
    }
}

/// Every target that a socket of this process was opened for, by [`connect`] and
/// [`bind_ephemeral`], for the tests that a route through a proxy opens no direct socket. Each test
/// reads the count of its own targets.
#[cfg(test)]
pub(crate) mod dialed {
    use std::net::SocketAddr;
    use std::sync::{Mutex, MutexGuard};

    static TARGETS: Mutex<Vec<SocketAddr>> = Mutex::new(Vec::new());

    fn targets() -> MutexGuard<'static, Vec<SocketAddr>> {
        TARGETS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub(crate) fn note(target: SocketAddr) {
        targets().push(target);
    }

    /// How many sockets were opened for `target`.
    pub(crate) fn count(target: SocketAddr) -> usize {
        targets().iter().filter(|seen| **seen == target).count()
    }
}

/// Whether an attempt over `protocol` can take the route of `address`, checked before anything is
/// taken. A direct route needs an address. A route through a proxy carries TCP alone: DoT, DoH and
/// the pooled TCP of a `tcp://` upstream, to an address or to a name that the proxy resolves.
/// Every other protocol on such a route fails with [`UpstreamError::Unrouted`], and so does the
/// TCP of one query, which `Upstream::routed` never makes for a proxy.
///
/// A name on a route through an HTTP proxy fails too: only a SOCKS5 proxy takes a name.
///
/// A request with a client subnet fails on such a route too. The walk alone sends the option, and
/// every address of the walk is direct, so no caller meets this today. The option names the network
/// of the clients, which a route through a proxy, such as Tor, is there to hide.
fn routable(
    request: &Request<'_>,
    address: &UpstreamAddress,
    protocol: UpstreamProtocol,
) -> Result<(), UpstreamError> {
    let unrouted = || UpstreamError::Unrouted {
        address: address.peer().clone(),
    };
    match address.route() {
        tadoru_core::Route::Direct => direct(address).map(drop),
        tadoru_core::Route::Proxy { .. } if request.client_subnet.is_some() => Err(unrouted()),
        // A name goes through SOCKS5 alone, which `Upstream::routed` holds already. An HTTP proxy
        // resolves a name itself, and for a name under `onion` it can ask the public DNS.
        tadoru_core::Route::Proxy { proxy, .. }
            if matches!(address.peer(), Destination::Name { .. })
                && proxy.kind() != tadoru_core::ProxyKind::Socks5 =>
        {
            Err(unrouted())
        }
        tadoru_core::Route::Proxy { .. } => match protocol {
            UpstreamProtocol::Tls | UpstreamProtocol::Https => Ok(()),
            UpstreamProtocol::Tcp if address.reused() => Ok(()),
            UpstreamProtocol::Udp
            | UpstreamProtocol::Tcp
            | UpstreamProtocol::Quic
            | UpstreamProtocol::Http3 => Err(unrouted()),
        },
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod fallback;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod memory;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod proxied;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    /// Two clients built on one table read one another's marks, which is how the forwarding path
    /// and the walk share them, and how a reload keeps them.
    #[test]
    fn clients_on_one_table_share_its_marks() {
        let marks = std::sync::Arc::new(CaseMarks::default());
        let forwarding = UpstreamClient::new().with_case_marks(std::sync::Arc::clone(&marks));
        let walking = UpstreamClient::new().with_case_marks(std::sync::Arc::clone(&marks));
        let server = SocketAddr::from((Ipv4Addr::new(192, 0, 2, 1), 53));
        let now = std::time::Instant::now();
        forwarding
            .case
            .as_ref()
            .unwrap()
            .mark(&Destination::Address(server), now);
        assert!(
            !walking
                .case
                .as_ref()
                .unwrap()
                .randomises(&Destination::Address(server), now)
        );
    }
    use dns_proto::{Class, Name, Opcode, RData, Rcode, Record, RecordType, Ttl};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// A resolver we control, in the test process.
    ///
    /// Faster than a real one, independent of the network, and able to send the
    /// mismatched and malformed replies a real resolver never will. Those
    /// replies are the point: every rule in `answers` exists to reject one.
    struct FakeUpstream {
        socket: Arc<UdpSocket>,
        address: SocketAddr,
    }

    impl FakeUpstream {
        async fn bind() -> Self {
            let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let address = socket.local_addr().unwrap();
            Self {
                socket: Arc::new(socket),
                address,
            }
        }

        fn upstream(&self) -> Upstream {
            Upstream::udp([self.address])
        }

        /// Read one query and reply with whatever `reply` builds from it.
        fn answer_once<F>(&self, reply: F)
        where
            F: FnOnce(Message<'_>) -> Option<Vec<u8>> + Send + 'static,
        {
            let socket = Arc::clone(&self.socket);
            tokio::spawn(async move {
                let mut buffer = vec![0u8; MAX_DATAGRAM];
                let (len, from) = socket.recv_from(&mut buffer).await.unwrap();
                let query = Message::parse(&buffer[..len]).unwrap();
                if let Some(bytes) = reply(query) {
                    socket.send_to(&bytes, from).await.unwrap();
                }
            });
        }

        /// Send `count` replies to the first query, in order. Used to prove a
        /// bad reply does not end the wait for a good one.
        fn answer_many<F>(&self, count: usize, reply: F)
        where
            F: Fn(Message<'_>, usize) -> Vec<u8> + Send + 'static,
        {
            let socket = Arc::clone(&self.socket);
            tokio::spawn(async move {
                let mut buffer = vec![0u8; MAX_DATAGRAM];
                let (len, from) = socket.recv_from(&mut buffer).await.unwrap();
                let query = Message::parse(&buffer[..len]).unwrap().into_owned();
                for n in 0..count {
                    let bytes = reply(query.clone(), n);
                    socket.send_to(&bytes, from).await.unwrap();
                }
            });
        }
    }

    fn question() -> Question<'static> {
        Question {
            name: Name::parse(b"\x07example\x03com\x00", 0)
                .unwrap()
                .0
                .into_owned(),
            qtype: RecordType::A,
            qclass: Class::IN,
        }
    }

    /// The address a real upstream returns.
    const REAL: [u8; 4] = [93, 184, 216, 34];
    /// The address an attacker would rather we cached. Every forged reply below
    /// carries this, so accepting one is visible in the assertion rather than
    /// hidden behind an identical answer.
    const POISON: [u8; 4] = [6, 6, 6, 6];

    fn answer_with(query: &Message<'_>, address: [u8; 4]) -> Message<'static> {
        let mut response = Message::response_to(query, 1232).into_owned();
        response.set_rcode(Rcode::NOERROR);
        response.answers.push(Record::new(
            query.questions[0].name.clone().into_owned(),
            Class::IN,
            Ttl::new(300).unwrap(),
            RData::A(address.into()),
        ));
        response
    }

    /// A delegation record, for the authority section.
    fn ns_record() -> Record<'static> {
        Record::new(
            name(b"\x03com\x00"),
            Class::IN,
            Ttl::new(172800).unwrap(),
            RData::Ns(name(b"\x01a\x0cgtld-servers\x03net\x00")),
        )
    }

    /// The record that makes an empty answer a denial rather than a referral.
    fn soa_record() -> Record<'static> {
        Record::new(
            name(b"\x07example\x03com\x00"),
            Class::IN,
            Ttl::new(3600).unwrap(),
            RData::Soa(dns_proto::Soa {
                mname: name(b"\x03ns1\x07example\x03com\x00"),
                rname: name(b"\x04root\x07example\x03com\x00"),
                serial: dns_proto::Serial::new(1),
                refresh: 7200,
                retry: 3600,
                expire: 604800,
                minimum: 3600,
            }),
        )
    }

    /// An owned name from its wire form. `Name` has no way to be built from
    /// text yet, so tests spell names as the wire spells them.
    fn name(wire: &[u8]) -> Name<'static> {
        Name::parse(wire, 0).unwrap().0.into_owned()
    }

    fn encode(message: &Message<'_>) -> Vec<u8> {
        let mut out = Vec::new();
        message.write(&mut out).unwrap();
        out
    }

    /// A well-formed answer to `query`, with the real address in it.
    fn good_answer(query: &Message<'_>) -> Vec<u8> {
        encode(&answer_with(query, REAL))
    }

    #[tokio::test]
    async fn a_matching_reply_is_the_answer() {
        let upstream = FakeUpstream::bind().await;
        upstream.answer_once(|query| Some(good_answer(&query)));

        let answer = UpstreamClient::new()
            .resolve(&Request::new(question()), &upstream.upstream())
            .await
            .expect("the fake upstream answered");

        assert_eq!(answer.answers.len(), 1);
        assert_eq!(answer.rcode(), Rcode::NOERROR);
        assert_eq!(answer.questions[0].name.to_string(), "example.com.");
    }

    /// The answer must survive the read buffer, or it cannot reach the cache.
    #[tokio::test]
    async fn the_answer_owns_its_bytes() {
        let upstream = FakeUpstream::bind().await;
        upstream.answer_once(|query| Some(good_answer(&query)));

        let answer: Message<'static> = UpstreamClient::new()
            .resolve(&Request::new(question()), &upstream.upstream())
            .await
            .unwrap();

        // The `'static` above is the assertion. This only proves it is usable.
        assert_eq!(answer.answers[0].ttl, Ttl::new(300).unwrap());
    }

    /// Builds one forged reply from the query that provoked it.
    type Forge = fn(&Message<'_>) -> Vec<u8>;

    /// Every one of these is a reply an attacker can send. Each must be
    /// discarded, and none of them may end the wait: the client keeps waiting
    /// for the real answer until its timeout.
    #[tokio::test]
    async fn a_mismatched_reply_is_discarded_and_the_wait_continues() {
        let cases: Vec<(&str, Forge)> = vec![
            ("wrong identifier", |query| {
                let mut reply = answer_with(query, POISON);
                reply.id = query.id.wrapping_add(1);
                encode(&reply)
            }),
            ("a query, not a response", |query| {
                let mut reply = answer_with(query, POISON);
                reply.flags =
                    Message::query(reply.id, Opcode::QUERY, query.questions[0].clone()).flags;
                encode(&reply)
            }),
            ("wrong opcode", |query| {
                let mut reply = answer_with(query, POISON);
                reply.flags = reply.flags.with_opcode(Opcode::IQUERY);
                encode(&reply)
            }),
            ("wrong question name", |query| {
                let mut reply = answer_with(query, POISON);
                reply.questions[0].name = Name::parse(b"\x05other\x03com\x00", 0)
                    .unwrap()
                    .0
                    .into_owned();
                encode(&reply)
            }),
            ("wrong question type", |query| {
                let mut reply = answer_with(query, POISON);
                reply.questions[0].qtype = RecordType::AAAA;
                encode(&reply)
            }),
            ("wrong question class", |query| {
                let mut reply = answer_with(query, POISON);
                reply.questions[0].qclass = Class::new(3);
                encode(&reply)
            }),
            ("no question at all", |query| {
                let mut reply = answer_with(query, POISON);
                reply.questions.clear();
                encode(&reply)
            }),
            ("not a DNS message at all", |_| b"garbage".to_vec()),
        ];

        for (label, bad) in cases {
            let upstream = FakeUpstream::bind().await;
            // The bad reply first, then the good one. If the bad reply ended
            // the wait, the client would fail or return the wrong answer.
            upstream.answer_many(2, move |query, n| {
                if n == 0 {
                    bad(&query)
                } else {
                    good_answer(&query)
                }
            });

            let answer = UpstreamClient::new()
                .resolve(&Request::new(question()), &upstream.upstream())
                .await
                .unwrap_or_else(|error| panic!("{label}: {error}"));

            assert_eq!(answer.answers.len(), 1, "{label}");
            assert_eq!(
                answer.answers[0].rdata,
                RData::A(REAL.into()),
                "{label}: the forged reply was accepted"
            );
        }
    }

    /// A stream upstream in the test process, framing replies the way
    /// RFC 1035 section 4.2.2 says.
    struct FakeStreamUpstream {
        address: SocketAddr,
    }

    impl FakeStreamUpstream {
        /// Serve one connection, replying with the address given.
        async fn bind(address: [u8; 4]) -> Self {
            let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
                .await
                .unwrap();
            Self::serve(listener, address)
        }

        /// A datagram socket, and a stream upstream on the same port number that serves one
        /// connection.
        async fn paired(address: [u8; 4]) -> (UdpSocket, Self) {
            let (datagram, listener) = crate::scripted::one_port().await;
            (datagram, Self::serve(listener, address))
        }

        /// Serve one connection on the listener given.
        fn serve(listener: tokio::net::TcpListener, address: [u8; 4]) -> Self {
            let local = listener.local_addr().unwrap();
            tokio::spawn(async move {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut prefix = [0u8; 2];
                stream.read_exact(&mut prefix).await.unwrap();
                let mut body = vec![0u8; usize::from(u16::from_be_bytes(prefix))];
                stream.read_exact(&mut body).await.unwrap();

                let query = Message::parse(&body).unwrap();
                let reply = encode(&answer_with(&query, address));
                let length = u16::try_from(reply.len()).unwrap();
                stream.write_all(&length.to_be_bytes()).await.unwrap();
                stream.write_all(&reply).await.unwrap();
            });
            Self { address: local }
        }

        fn upstream(&self) -> Upstream {
            Upstream::tcp_per_query([self.address])
        }
    }

    #[tokio::test]
    async fn a_tcp_upstream_answers() {
        let upstream = FakeStreamUpstream::bind(REAL).await;

        let answer = UpstreamClient::new()
            .resolve(&Request::new(question()), &upstream.upstream())
            .await
            .expect("the fake stream upstream answered");

        assert_eq!(answer.answers.len(), 1);
        assert_eq!(answer.answers[0].rdata, RData::A(REAL.into()));
    }

    /// A truncated UDP answer is an instruction to ask again, not a partial
    /// answer. The client must discard it and use the stream reply instead.
    ///
    /// The two fake upstreams share one port. UDP and TCP port numbers are
    /// separate namespaces, so one address names both, which is what a real
    /// resolver looks like.
    #[tokio::test]
    async fn a_truncated_udp_answer_is_asked_again_over_tcp() {
        // A UDP port, and the listener on the same number.
        let (datagram, stream) = FakeStreamUpstream::paired(REAL).await;
        let shared = stream.address;

        // The datagram side answers TC, carrying the poison address so that
        // returning it rather than asking again would be visible.
        tokio::spawn(async move {
            let mut buffer = vec![0u8; MAX_DATAGRAM];
            let (len, from) = datagram.recv_from(&mut buffer).await.unwrap();
            let query = Message::parse(&buffer[..len]).unwrap();
            let mut reply = answer_with(&query, POISON);
            reply.flags = reply.flags.with_truncated(true);
            datagram.send_to(&encode(&reply), from).await.unwrap();
        });

        let answer = UpstreamClient::new()
            .resolve(&Request::new(question()), &Upstream::udp([shared]))
            .await
            .expect("the stream reply answers it");

        assert!(!answer.flags.truncated(), "the TC reply was returned as-is");
        assert_eq!(
            answer.answers[0].rdata,
            RData::A(REAL.into()),
            "the truncated datagram was accepted instead of asking again"
        );
    }

    /// A stream carries one reply from one peer, so a mismatch is a broken or
    /// hostile upstream rather than an injected packet. There is nothing to
    /// keep waiting for, so it is an error rather than a discard, and it must
    /// never be returned as an answer.
    #[tokio::test]
    async fn a_mismatched_tcp_reply_is_refused() {
        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut prefix = [0u8; 2];
            stream.read_exact(&mut prefix).await.unwrap();
            let mut body = vec![0u8; usize::from(u16::from_be_bytes(prefix))];
            stream.read_exact(&mut body).await.unwrap();

            // An answer to a question nobody asked, carrying the poison
            // address. Everything else about it is well formed.
            let query = Message::parse(&body).unwrap();
            let mut reply = answer_with(&query, POISON);
            reply.questions[0].name = Name::parse(b"\x05other\x03com\x00", 0)
                .unwrap()
                .0
                .into_owned();
            let bytes = encode(&reply);
            let length = u16::try_from(bytes.len()).unwrap();
            stream.write_all(&length.to_be_bytes()).await.unwrap();
            stream.write_all(&bytes).await.unwrap();
        });

        let upstream = Upstream::tcp_per_query([address]);
        let error = UpstreamClient::new()
            .resolve(&Request::new(question()), &upstream)
            .await
            .expect_err("an answer to another question is not our answer");
        assert_eq!(error.label(), "unparsable", "got {error}");
    }

    /// Ask a TCP server that writes the question back in lower case, with `store_names` as given,
    /// and return its log at `warn`. The name has 26 letters, so a random case that comes out all
    /// lower case is one chance in 2^36.
    async fn log_of_a_reply_in_another_case(store_names: bool) -> String {
        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move {
            // The client asks again over a new connection, so the server answers each one.
            while let Ok((mut stream, _)) = listener.accept().await {
                let mut prefix = [0u8; 2];
                stream.read_exact(&mut prefix).await.unwrap();
                let mut body = vec![0u8; usize::from(u16::from_be_bytes(prefix))];
                stream.read_exact(&mut body).await.unwrap();
                let query = Message::parse(&body).unwrap();
                let mut bytes = encode(&answer_with(&query, POISON));
                let span = dns_proto::Header::LEN
                    ..dns_proto::Header::LEN + query.questions[0].name.wire_len();
                bytes[span].make_ascii_lowercase();
                let length = u16::try_from(bytes.len()).unwrap();
                stream.write_all(&length.to_be_bytes()).await.unwrap();
                let _ = stream.write_all(&bytes).await;
            }
        });
        let asked = Question {
            name: Name::parse(b"\x1aabcdefghijklmnopqrstuvwxyz\x07example\x03com\x00", 0)
                .unwrap()
                .0
                .into_owned(),
            qtype: RecordType::A,
            qclass: Class::IN,
        };
        let request = Request {
            store_names,
            ..Request::new(asked)
        };
        crate::scripted::logged(tracing::Level::DEBUG, async {
            // The server lower-cases the question, so the retry in the caller's case may pass or
            // not. Only the log of the first reply matters here.
            let _ = UpstreamClient::new()
                .with_case_randomisation(true)
                .resolve(&request, &Upstream::tcp_per_query([address]))
                .await;
        })
        .await
    }

    /// With `store_names` off, the line of a reply in another case is there and names no question.
    /// Break: log the name whatever the request says.
    #[tokio::test]
    async fn a_reply_in_another_case_names_no_question_with_store_names_off() {
        let log = log_of_a_reply_in_another_case(false).await;
        assert!(log.contains("changed the case of the question"), "{log}");
        assert!(
            !log.to_ascii_lowercase()
                .contains("abcdefghijklmnopqrstuvwxyz"),
            "{log}"
        );
        assert!(!log.contains("example"), "{log}");
        // The target is `resolution`, in place of the path of this module.
        assert!(log.contains(" resolution: "), "{log}");
    }

    /// With `store_names` on, the line names the question, as it did before the switch.
    #[tokio::test]
    async fn a_reply_in_another_case_names_the_question_with_store_names_on() {
        let log = log_of_a_reply_in_another_case(true).await;
        assert!(log.contains("changed the case of the question"), "{log}");
        assert!(
            log.to_ascii_lowercase()
                .contains("abcdefghijklmnopqrstuvwxyz.example.com"),
            "{log}"
        );
        assert!(log.contains(" resolution: "), "{log}");
    }

    /// A stream reply with TC set is a cut answer with nowhere left to ask.
    /// Returning it would hand the client part of an answer with no sign that
    /// part is missing, because the response this server composes carries its
    /// own flags.
    #[tokio::test]
    async fn a_truncated_stream_reply_is_refused() {
        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut prefix = [0u8; 2];
            stream.read_exact(&mut prefix).await.unwrap();
            let mut body = vec![0u8; usize::from(u16::from_be_bytes(prefix))];
            stream.read_exact(&mut body).await.unwrap();

            let query = Message::parse(&body).unwrap();
            let mut reply = answer_with(&query, POISON);
            reply.flags = reply.flags.with_truncated(true);
            let bytes = encode(&reply);
            let length = u16::try_from(bytes.len()).unwrap();
            stream.write_all(&length.to_be_bytes()).await.unwrap();
            stream.write_all(&bytes).await.unwrap();
        });

        let upstream = Upstream::tcp_per_query([address]);
        let error = UpstreamClient::new()
            .resolve(&Request::new(question()), &upstream)
            .await
            .expect_err("a cut answer is not an answer");
        assert_eq!(error.label(), "truncated_over_stream", "got {error}");
    }

    /// A delegation is not an answer. An upstream that sends one is not the
    /// recursive resolver it was configured as, and passing the empty answer
    /// section on would tell the client the name has no records of this type.
    #[tokio::test]
    async fn a_referral_is_refused() {
        let upstream = FakeUpstream::bind().await;
        upstream.answer_once(|query| {
            let mut reply = Message::response_to(&query, 1232).into_owned();
            reply.set_rcode(Rcode::NOERROR);
            reply.authorities.push(ns_record());
            Some(encode(&reply))
        });

        let error = UpstreamClient::new()
            .resolve(&Request::new(question()), &upstream.upstream())
            .await
            .expect_err("a referral is not an answer");
        assert_eq!(error.label(), "referral", "got {error}");
    }

    /// No record has type ANY, so comparing the answer's types against the
    /// question's would call every answered ANY query a referral. A minimal ANY
    /// answer (RFC 8482 section 4) carries one record of some other type.
    #[tokio::test]
    async fn an_any_answer_is_not_mistaken_for_a_referral() {
        let upstream = FakeUpstream::bind().await;
        upstream.answer_once(|query| {
            let mut reply = Message::response_to(&query, 1232).into_owned();
            reply.set_rcode(Rcode::NOERROR);
            reply.answers.push(Record::new(
                query.questions[0].name.clone().into_owned(),
                Class::IN,
                Ttl::new(300).unwrap(),
                RData::A(REAL.into()),
            ));
            reply.authorities.push(ns_record());
            Some(encode(&reply))
        });

        let mut asking_for_any = question();
        asking_for_any.qtype = RecordType::ANY;
        let answer = UpstreamClient::new()
            .resolve(&Request::new(asking_for_any), &upstream.upstream())
            .await
            .expect("an ANY answer is an answer");
        assert_eq!(answer.answers.len(), 1);
    }

    /// NODATA has no record of the type asked for, exactly like a referral, and
    /// is a real answer. The SOA is what separates them (RFC 2308 section 2.2).
    ///
    /// The authority section here carries an NS record as well as the SOA, so
    /// the test fails if the SOA stops being what decides. A resolver that
    /// rejected both shapes would fail every AAAA lookup of a name that has
    /// only an address.
    #[tokio::test]
    async fn a_nodata_answer_is_not_mistaken_for_a_referral() {
        let upstream = FakeUpstream::bind().await;
        upstream.answer_once(|query| {
            let mut reply = Message::response_to(&query, 1232).into_owned();
            reply.set_rcode(Rcode::NOERROR);
            reply.authorities.push(soa_record());
            reply.authorities.push(ns_record());
            Some(encode(&reply))
        });

        let answer = UpstreamClient::new()
            .resolve(&Request::new(question()), &upstream.upstream())
            .await
            .expect("NODATA is an answer");
        assert!(answer.answers.is_empty());
        assert_eq!(answer.rcode(), Rcode::NOERROR);
    }

    /// The other referral shape from RFC 2308 section 2.1: the alias is
    /// answered, its target lives in another zone, and the authority section
    /// delegates to that zone. The answer section is not empty, and nothing in
    /// it answers the question, so this is still a delegation.
    #[tokio::test]
    async fn a_referral_after_an_alias_is_refused() {
        let upstream = FakeUpstream::bind().await;
        upstream.answer_once(|query| {
            let mut reply = Message::response_to(&query, 1232).into_owned();
            reply.set_rcode(Rcode::NOERROR);
            reply.answers.push(Record::new(
                query.questions[0].name.clone().into_owned(),
                Class::IN,
                Ttl::new(300).unwrap(),
                RData::Cname(name(b"\x03www\x05other\x03com\x00")),
            ));
            reply.authorities.push(ns_record());
            Some(encode(&reply))
        });

        let error = UpstreamClient::new()
            .resolve(&Request::new(question()), &upstream.upstream())
            .await
            .expect_err("a delegation after an alias is not an answer");
        assert_eq!(error.label(), "referral", "got {error}");
    }

    /// An alias chain that reaches the address is a complete answer, whatever
    /// else the reply carries. Rejecting it would break every name behind a
    /// content network.
    #[tokio::test]
    async fn a_finished_alias_chain_is_an_answer() {
        let upstream = FakeUpstream::bind().await;
        upstream.answer_once(|query| {
            let mut reply = Message::response_to(&query, 1232).into_owned();
            reply.set_rcode(Rcode::NOERROR);
            let target = name(b"\x03www\x05other\x03com\x00");
            reply.answers.push(Record::new(
                query.questions[0].name.clone().into_owned(),
                Class::IN,
                Ttl::new(300).unwrap(),
                RData::Cname(target.clone()),
            ));
            reply.answers.push(Record::new(
                target,
                Class::IN,
                Ttl::new(300).unwrap(),
                RData::A(REAL.into()),
            ));
            reply.authorities.push(ns_record());
            Some(encode(&reply))
        });

        let answer = UpstreamClient::new()
            .resolve(&Request::new(question()), &upstream.upstream())
            .await
            .expect("the chain reached an address");
        assert_eq!(answer.answers.len(), 2);
    }

    /// Ask one address the way the walk will, through `exchange` rather than through `resolve`.
    /// Every exchange asked here also holds its [`Sends`] to the cost it returns, which is what a
    /// hedge reads for a loser it drops.
    async fn exchanged(upstream: &Upstream, recursion: Recursion) -> Exchange {
        let client = UpstreamClient::new();
        let address = upstream.addresses().first().expect("the fake bound one");
        let sends = Sends::default();
        let exchange = client
            .exchange_counted(
                Ask {
                    request: &Request::new(question()),
                    protocol: upstream.protocol(),
                    address,
                    deadline: Instant::now() + Duration::from_secs(2),
                    recursion,
                    on_mismatch: OnMismatch::Escalate,
                },
                &sends,
            )
            .await;
        assert_eq!(
            sends.count(),
            exchange.queries,
            "the count and the cost differ"
        );
        exchange
    }

    /// An exchange dropped while it waits for a reply counted the one datagram it sent. A hedge
    /// charges that count for its loser, rather than the most an exchange can cost.
    #[tokio::test]
    async fn a_dropped_exchange_counted_what_it_sent() {
        let upstream = FakeUpstream::bind().await;
        let address = UpstreamAddress::plain(upstream.address);
        let client = UpstreamClient::new();
        let sends = Sends::default();
        let waited = tokio::time::timeout(
            Duration::from_millis(100),
            client.exchange_counted(
                Ask {
                    request: &Request::new(question()),
                    protocol: UpstreamProtocol::Udp,
                    address: &address,
                    deadline: Instant::now() + Duration::from_secs(2),
                    recursion: Recursion::Clear,
                    on_mismatch: OnMismatch::Escalate,
                },
                &sends,
            ),
        )
        .await;
        assert!(waited.is_err(), "the fake never answers");
        assert_eq!(sends.count(), 1);
    }

    /// A query to an encrypted upstream is padded to a block of 128 octets, with the padding option
    /// last in its OPT record.
    #[tokio::test]
    async fn a_query_to_an_encrypted_upstream_is_padded() {
        use crate::dot::tests::{NAME, peer, read_frame, write_frame};

        let mut peer = peer(NAME).await;
        let client = UpstreamClient::new().with_encrypted(Encrypted::new(
            &TlsClients::new(peer.roots.clone()).unwrap(),
        ));
        let upstream = Upstream::tls(
            peer.address.server_name().cloned().unwrap(),
            [peer.address.socket()],
        );
        let heard = async {
            let mut stream = peer.streams.recv().await.unwrap();
            let frame = read_frame(&mut stream).await.unwrap();
            let query = Message::parse(&frame).unwrap();
            let mut out = Vec::new();
            Message::response_to(&query, 1232).write(&mut out).unwrap();
            write_frame(&mut stream, &out).await;
            frame
        };
        let request = Request::new(question());
        let (answer, frame) = tokio::join!(client.resolve(&request, &upstream), heard);
        answer.expect("the peer answered");
        assert_eq!(frame.len(), 128, "a short query fills one block");
        let query = Message::parse(&frame).unwrap();
        let codes: Vec<u16> = query
            .edns
            .iter()
            .flat_map(|edns| edns.options())
            .map(|(code, _)| code)
            .collect();
        assert_eq!(codes.last(), Some(&dns_proto::PADDING));
    }

    /// An encrypted exchange dropped while it waits for its answer counted the query it sent, as a
    /// datagram exchange does, so a hedge charges its loser for it.
    #[tokio::test]
    async fn a_dropped_encrypted_exchange_counted_what_it_sent() {
        use crate::dot::tests::{NAME, peer, read_frame};

        let mut peer = peer(NAME).await;
        let client = UpstreamClient::new().with_encrypted(Encrypted::new(
            &TlsClients::new(peer.roots.clone()).unwrap(),
        ));
        let sends = Sends::default();
        let request = Request::new(question());
        let exchange = client.exchange_counted(
            Ask {
                request: &request,
                protocol: UpstreamProtocol::Tls,
                address: &peer.address,
                deadline: Instant::now() + Duration::from_secs(5),
                recursion: Recursion::Desired,
                on_mismatch: OnMismatch::Escalate,
            },
            &sends,
        );
        let heard = async {
            let mut stream = peer.streams.recv().await.unwrap();
            read_frame(&mut stream).await.unwrap();
            stream
        };
        // The server reads the query and never answers, and the exchange drops after that.
        tokio::select! {
            _ = exchange => panic!("the server never answers"),
            _stream = heard => {}
        }
        assert_eq!(sends.count(), 1);
    }

    /// A name server is asked what it holds, so the query carries RD clear.
    ///
    /// Asking an authoritative server to recurse is a question it cannot answer, and some refuse it.
    #[tokio::test]
    async fn a_name_server_is_asked_with_recursion_clear() {
        let upstream = FakeUpstream::bind().await;
        let asked: Arc<std::sync::Mutex<Vec<bool>>> = Arc::default();
        let recorder = Arc::clone(&asked);
        let socket = Arc::clone(&upstream.socket);
        tokio::spawn(async move {
            let mut buffer = vec![0u8; MAX_DATAGRAM];
            let (len, from) = socket.recv_from(&mut buffer).await.unwrap();
            let query = Message::parse(&buffer[..len]).unwrap();
            recorder
                .lock()
                .unwrap()
                .push(query.flags.recursion_desired());
            let _ = socket.send_to(&good_answer(&query), from).await;
        });

        let exchange = exchanged(&upstream.upstream(), Recursion::Clear).await;

        assert!(exchange.reply.is_ok(), "the fake name server answered");
        assert_eq!(exchange.queries, 1, "one question, one query");
        assert_eq!(
            *asked.lock().unwrap(),
            vec![false],
            "the name server was asked to recurse"
        );
    }

    /// Every leg of an exchange with recursion clear leaves with the bit clear: the datagram, the
    /// stream after a truncated reply, and the two queries asked again without the OPT record where
    /// the server refused it. Break: build the sending of the retry from `Recursion::Desired`, or
    /// let `exchange_steps` hand the later legs another value, and one of the four queries has RD
    /// set.
    #[tokio::test]
    async fn every_leg_of_an_exchange_keeps_recursion_clear() {
        let (datagram, listener) = crate::scripted::one_port().await;
        let shared = datagram.local_addr().unwrap();
        // Each query as `(over a stream, has an OPT record, RD set)`, in the order they arrived.
        let seen: Arc<std::sync::Mutex<Vec<(bool, bool, bool)>>> = Arc::default();
        let udp_seen = Arc::clone(&seen);
        tokio::spawn(async move {
            let mut buffer = vec![0u8; MAX_DATAGRAM];
            while let Ok((len, from)) = datagram.recv_from(&mut buffer).await {
                let query = Message::parse(&buffer[..len]).unwrap();
                udp_seen.lock().unwrap().push((
                    false,
                    query.edns.is_some(),
                    query.flags.recursion_desired(),
                ));
                let mut reply = Message::response_to(&query, 512).into_owned();
                reply.flags = reply.flags.with_truncated(true);
                let _ = datagram.send_to(&encode(&reply), from).await;
            }
        });
        let tcp_seen = Arc::clone(&seen);
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let seen = Arc::clone(&tcp_seen);
                tokio::spawn(async move {
                    let mut prefix = [0u8; 2];
                    if stream.read_exact(&mut prefix).await.is_err() {
                        return;
                    }
                    let mut body = vec![0u8; usize::from(u16::from_be_bytes(prefix))];
                    stream.read_exact(&mut body).await.unwrap();
                    let query = Message::parse(&body).unwrap();
                    seen.lock().unwrap().push((
                        true,
                        query.edns.is_some(),
                        query.flags.recursion_desired(),
                    ));
                    let mut reply = match query.edns.is_some() {
                        true => {
                            let mut reply = Message::response_to(&query, 512).into_owned();
                            reply.set_rcode(Rcode::FORMERR);
                            reply
                        }
                        false => answer_with(&query, REAL),
                    };
                    reply.edns = None;
                    let bytes = encode(&reply);
                    let mut framed = u16::try_from(bytes.len()).unwrap().to_be_bytes().to_vec();
                    framed.extend_from_slice(&bytes);
                    let _ = stream.write_all(&framed).await;
                });
            }
        });

        let exchange = exchanged(&Upstream::udp([shared]), Recursion::Clear).await;

        assert!(exchange.reply.is_ok(), "the plain stream answered");
        assert_eq!(
            *seen.lock().unwrap(),
            [
                (false, true, false),
                (true, true, false),
                (false, false, false),
                (true, false, false)
            ],
            "the datagram and the stream with the record, then both again without it"
        );
    }

    /// A referral comes back as the message that arrived.
    ///
    /// The walk follows it, so it needs the delegation. `resolve` reads the same reply as a failure,
    /// because a forwarder asked a resolver to do the work and got a delegation instead.
    #[tokio::test]
    async fn an_exchange_answers_with_a_referral() {
        let upstream = FakeUpstream::bind().await;
        upstream.answer_once(|query| {
            let mut reply = Message::response_to(&query, 1232).into_owned();
            reply.set_rcode(Rcode::NOERROR);
            reply.authorities.push(ns_record());
            Some(encode(&reply))
        });

        let exchange = exchanged(&upstream.upstream(), Recursion::Clear).await;

        let reply = exchange
            .reply
            .expect("a referral is a reply, not a failure");
        assert!(reply.answers.is_empty());
        assert_eq!(
            reply.authorities.len(),
            1,
            "the delegation did not come back"
        );
    }

    /// A truncated datagram and the stream that follows it are two queries.
    ///
    /// A walk that charged one for the pair sends twice the queries its own bound allows.
    #[tokio::test]
    async fn an_exchange_charges_two_queries_for_a_stream_after_a_truncated_reply() {
        let (datagram, stream) = FakeStreamUpstream::paired(REAL).await;
        let shared = stream.address;
        tokio::spawn(async move {
            let mut buffer = vec![0u8; MAX_DATAGRAM];
            let (len, from) = datagram.recv_from(&mut buffer).await.unwrap();
            let query = Message::parse(&buffer[..len]).unwrap();
            let mut reply = answer_with(&query, POISON);
            reply.flags = reply.flags.with_truncated(true);
            datagram.send_to(&encode(&reply), from).await.unwrap();
        });

        let exchange = exchanged(&Upstream::udp([shared]), Recursion::Clear).await;

        let reply = exchange.reply.expect("the stream reply answers it");
        assert_eq!(reply.answers[0].rdata, RData::A(REAL.into()));
        assert_eq!(exchange.queries, 2, "the pair charged as one query");
    }

    /// One exchange with `upstream`, cut at 300 milliseconds, as the resolution sends it.
    async fn heard_within(upstream: &Upstream) -> Exchange {
        let address = upstream.addresses().first().expect("the fake bound one");
        UpstreamClient::new()
            .exchange_counted(
                Ask {
                    request: &Request::new(question()),
                    protocol: upstream.protocol(),
                    address,
                    deadline: Instant::now() + Duration::from_millis(300),
                    recursion: Recursion::Desired,
                    on_mismatch: OnMismatch::Escalate,
                },
                &Sends::default(),
            )
            .await
    }

    /// A datagram with TC and then a stream that never answers is an exchange whose server
    /// replied, though its last error is a timeout. The rest of an upstream reads silence from an
    /// exchange that heard nothing, and that last error alone would have rested a server that
    /// answers every small question.
    ///
    /// The control is a server that answers nothing at all: the same timeout, and no reply. Break:
    /// drop `sends.hear` after the datagram, and the first assertion fails.
    #[tokio::test]
    async fn a_truncated_datagram_is_a_reply_whatever_the_stream_after_it_did() {
        // A stream that is taken and never answered.
        let (datagram, listener) = crate::scripted::one_port().await;
        let shared = datagram.local_addr().unwrap();
        tokio::spawn(async move {
            let Ok((held, _)) = listener.accept().await else {
                return;
            };
            tokio::time::sleep(Duration::from_secs(5)).await;
            drop(held);
        });
        tokio::spawn(async move {
            let mut buffer = vec![0u8; MAX_DATAGRAM];
            let (len, from) = datagram.recv_from(&mut buffer).await.unwrap();
            let query = Message::parse(&buffer[..len]).unwrap();
            let mut reply = answer_with(&query, POISON);
            reply.flags = reply.flags.with_truncated(true);
            datagram.send_to(&encode(&reply), from).await.unwrap();
        });

        let cut = heard_within(&Upstream::udp([shared])).await;
        assert!(
            matches!(cut.reply, Err(UpstreamError::TimedOut { .. })),
            "got {:?}",
            cut.reply
        );
        assert!(cut.replied, "the datagram was a reply of the server");

        let silent = FakeUpstream::bind().await;
        let nothing = heard_within(&silent.upstream()).await;
        assert!(matches!(nothing.reply, Err(UpstreamError::TimedOut { .. })));
        assert!(!nothing.replied, "nothing came back");
    }

    /// A reply with a failure code is a reply of the server too: the server is there and said no.
    /// Break: count only `Ok` replies that are not failure codes, and this fails.
    #[tokio::test]
    async fn a_failure_code_is_a_reply() {
        let upstream = FakeUpstream::bind().await;
        upstream.answer_once(|query| {
            let mut reply = Message::response_to(&query, 1232).into_owned();
            reply.set_rcode(Rcode::SERVFAIL);
            Some(encode(&reply))
        });

        let exchange = heard_within(&upstream.upstream()).await;
        let reply = exchange.reply.expect("a reply came");
        assert_eq!(reply.rcode(), Rcode::SERVFAIL);
        assert!(exchange.replied);
    }

    /// The retry without an OPT record is a second query as well.
    #[tokio::test]
    async fn an_exchange_charges_two_queries_for_the_edns_retry() {
        let upstream = FakeUpstream::bind().await;
        let socket = Arc::clone(&upstream.socket);
        tokio::spawn(async move {
            let mut buffer = vec![0u8; MAX_DATAGRAM];
            loop {
                let Ok((len, from)) = socket.recv_from(&mut buffer).await else {
                    return;
                };
                let query = Message::parse(&buffer[..len]).unwrap();
                let bytes = match query.edns.is_some() {
                    true => {
                        let mut reply = Message::response_to(&query, 512).into_owned();
                        reply.edns = None;
                        reply.set_rcode(Rcode::FORMERR);
                        encode(&reply)
                    }
                    false => encode(&answer_with(&query, REAL)),
                };
                let _ = socket.send_to(&bytes, from).await;
            }
        });

        let exchange = exchanged(&upstream.upstream(), Recursion::Clear).await;

        let reply = exchange.reply.expect("the retry answered");
        assert_eq!(reply.answers[0].rdata, RData::A(REAL.into()));
        assert_eq!(exchange.queries, 2, "the retry charged nothing");
    }

    /// An upstream that predates EDNS answers FORMERR or NOTIMP. One retry
    /// without an OPT record tells that apart from a resolver that simply
    /// dislikes the question.
    #[tokio::test]
    async fn a_formerr_is_asked_again_without_edns() {
        for rejection in [Rcode::FORMERR, Rcode::NOTIMP] {
            let upstream = FakeUpstream::bind().await;
            let seen: Arc<std::sync::Mutex<Vec<bool>>> = Arc::default();
            let recorder = Arc::clone(&seen);
            let socket = Arc::clone(&upstream.socket);
            tokio::spawn(async move {
                let mut buffer = vec![0u8; MAX_DATAGRAM];
                loop {
                    let Ok((len, from)) = socket.recv_from(&mut buffer).await else {
                        return;
                    };
                    let query = Message::parse(&buffer[..len]).unwrap();
                    let had_edns = query.edns.is_some();
                    recorder.lock().unwrap().push(had_edns);

                    let bytes = if had_edns {
                        // Pretend not to understand the OPT record.
                        let mut reply = Message::response_to(&query, 512).into_owned();
                        reply.edns = None;
                        reply.set_rcode(rejection);
                        encode(&reply)
                    } else {
                        encode(&answer_with(&query, REAL))
                    };
                    let _ = socket.send_to(&bytes, from).await;
                }
            });

            let answer = UpstreamClient::new()
                .resolve(&Request::new(question()), &upstream.upstream())
                .await
                .unwrap_or_else(|error| panic!("{rejection:?}: {error}"));

            assert_eq!(answer.answers[0].rdata, RData::A(REAL.into()));
            assert_eq!(
                *seen.lock().unwrap(),
                vec![true, false],
                "{rejection:?}: the retry must drop the OPT record"
            );
        }
    }

    /// A rejection that is not about EDNS is not retried. Asking twice for
    /// every REFUSED would double the traffic to an upstream that is already
    /// saying no.
    #[tokio::test]
    async fn a_refused_answer_is_not_asked_again() {
        let upstream = FakeUpstream::bind().await;
        let asked = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&asked);
        let socket = Arc::clone(&upstream.socket);
        tokio::spawn(async move {
            let mut buffer = vec![0u8; MAX_DATAGRAM];
            while let Ok((len, from)) = socket.recv_from(&mut buffer).await {
                counter.fetch_add(1, Ordering::Relaxed);
                let query = Message::parse(&buffer[..len]).unwrap();
                let mut reply = Message::response_to(&query, 1232).into_owned();
                reply.set_rcode(Rcode::REFUSED);
                let _ = socket.send_to(&encode(&reply), from).await;
            }
        });

        let answer = UpstreamClient::new()
            .resolve(&Request::new(question()), &upstream.upstream())
            .await
            .expect("REFUSED is an answer, even if not a useful one");

        assert_eq!(answer.rcode(), Rcode::REFUSED);
        assert_eq!(asked.load(Ordering::Relaxed), 1, "REFUSED was retried");
    }

    /// Dropping the OPT record drops the DO bit with it, so a query that asked
    /// for DNSSEC would come back unsigned and the caller could not tell. That
    /// is a silent downgrade of the one request that asked not to be
    /// downgraded.
    #[tokio::test]
    async fn a_dnssec_query_is_never_downgraded_by_the_edns_fallback() {
        let upstream = FakeUpstream::bind().await;
        let asked = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&asked);
        let socket = Arc::clone(&upstream.socket);
        tokio::spawn(async move {
            let mut buffer = vec![0u8; MAX_DATAGRAM];
            while let Ok((len, from)) = socket.recv_from(&mut buffer).await {
                counter.fetch_add(1, Ordering::Relaxed);
                let query = Message::parse(&buffer[..len]).unwrap();
                let mut reply = Message::response_to(&query, 512).into_owned();
                reply.edns = None;
                reply.set_rcode(Rcode::FORMERR);
                let _ = socket.send_to(&encode(&reply), from).await;
            }
        });

        let request = Request {
            question: question(),
            dnssec_ok: true,
            checking_disabled: false,
            client_subnet: None,
            store_names: false,
        };
        let answer = UpstreamClient::new()
            .resolve(&request, &upstream.upstream())
            .await
            .expect("FORMERR is an answer");

        assert_eq!(answer.rcode(), Rcode::FORMERR, "the rejection stands");
        assert_eq!(
            asked.load(Ordering::Relaxed),
            1,
            "a DNSSEC query was retried without its DO bit"
        );
    }

    /// A request that needs its OPT record keeps it: one with DO, one with a client subnet option,
    /// and any request of a validating client. The server refuses the record, and the refusal
    /// stands, with one query asked. The control, a plain request, is asked again without the
    /// record and answered. Break: leave the client subnet option out of `edns_required`, and its
    /// request is asked again without the option.
    #[tokio::test]
    async fn a_request_that_needs_its_opt_record_keeps_it() {
        let upstream = FakeUpstream::bind().await;
        let seen: Arc<std::sync::Mutex<Vec<bool>>> = Arc::default();
        let recorder = Arc::clone(&seen);
        let socket = Arc::clone(&upstream.socket);
        tokio::spawn(async move {
            let mut buffer = vec![0u8; MAX_DATAGRAM];
            while let Ok((len, from)) = socket.recv_from(&mut buffer).await {
                let query = Message::parse(&buffer[..len]).unwrap();
                recorder.lock().unwrap().push(query.edns.is_some());
                let bytes = match query.edns.is_some() {
                    true => {
                        let mut reply = Message::response_to(&query, 512).into_owned();
                        reply.edns = None;
                        reply.set_rcode(Rcode::FORMERR);
                        encode(&reply)
                    }
                    false => encode(&answer_with(&query, REAL)),
                };
                let _ = socket.send_to(&bytes, from).await;
            }
        });
        let subnet = dns_proto::ClientSubnet::new("192.0.2.0".parse().unwrap(), 24);
        let cases = [
            (
                "dnssec ok",
                Request {
                    dnssec_ok: true,
                    ..Request::new(question())
                },
                false,
            ),
            (
                "client subnet",
                Request {
                    client_subnet: Some(subnet),
                    ..Request::new(question())
                },
                false,
            ),
            ("validating", Request::new(question()), true),
        ];
        for (case, request, validating) in cases {
            seen.lock().unwrap().clear();
            let outcome = UpstreamClient::new()
                .with_dnssec(validating)
                .resolve(&request, &upstream.upstream())
                .await;
            match outcome {
                Ok(reply) => assert_eq!(reply.rcode(), Rcode::FORMERR, "{case}"),
                Err(error) => assert_eq!(error.label(), "edns_refused", "{case}"),
            }
            assert_eq!(*seen.lock().unwrap(), [true], "{case}");
        }

        seen.lock().unwrap().clear();
        let answer = UpstreamClient::new()
            .resolve(&Request::new(question()), &upstream.upstream())
            .await
            .expect("the plain retry answers");
        assert_eq!(answer.rcode(), Rcode::NOERROR);
        assert_eq!(
            *seen.lock().unwrap(),
            [true, false],
            "the control falls back"
        );
    }

    /// A datagram server that refuses the OPT record with FORMERR and no record of its own. A query
    /// without the record gets an answer, or `plain_code` where that is not NOERROR. It notes
    /// whether each query carried the record.
    async fn refusing_opt(plain_code: Rcode) -> (FakeUpstream, Arc<std::sync::Mutex<Vec<bool>>>) {
        let upstream = FakeUpstream::bind().await;
        let seen: Arc<std::sync::Mutex<Vec<bool>>> = Arc::default();
        let recorder = Arc::clone(&seen);
        let socket = Arc::clone(&upstream.socket);
        tokio::spawn(async move {
            let mut buffer = vec![0u8; MAX_DATAGRAM];
            while let Ok((len, from)) = socket.recv_from(&mut buffer).await {
                let query = Message::parse(&buffer[..len]).unwrap();
                recorder.lock().unwrap().push(query.edns.is_some());
                let mut reply = match query.edns.is_some() {
                    true => {
                        let mut reply = Message::response_to(&query, 512).into_owned();
                        reply.set_rcode(Rcode::FORMERR);
                        reply
                    }
                    false => answer_with(&query, REAL),
                };
                if query.edns.is_none() && plain_code != Rcode::NOERROR {
                    reply.answers.clear();
                    reply.set_rcode(plain_code);
                }
                reply.edns = None;
                let _ = socket.send_to(&encode(&reply), from).await;
            }
        });
        (upstream, seen)
    }

    /// The second question to a server that refused the OPT record and answered without it goes
    /// without the record at once: one round trip, not two. The control, a client with no table,
    /// pays both again. Break: let `marked` return what it was given, and the second question
    /// carries the record.
    #[tokio::test]
    async fn a_server_that_refused_the_opt_record_is_asked_plainly_the_next_time() {
        let (upstream, seen) = refusing_opt(Rcode::NOERROR).await;
        let marks = Arc::new(EdnsMarks::default());
        let client = UpstreamClient::new().with_edns_marks(Arc::clone(&marks));
        for _ in 0..2 {
            client
                .resolve(&Request::new(question()), &upstream.upstream())
                .await
                .expect("the plain query answers");
        }
        assert_eq!(*seen.lock().unwrap(), [true, false, false]);
        assert!(marks.refuses(
            &Destination::Address(upstream.address),
            UpstreamProtocol::Udp,
            std::time::Instant::now()
        ));

        seen.lock().unwrap().clear();
        let forgetful = UpstreamClient::new();
        forgetful
            .resolve(&Request::new(question()), &upstream.upstream())
            .await
            .unwrap();
        assert_eq!(
            *seen.lock().unwrap(),
            [true, false],
            "no table, both round trips"
        );
    }

    /// A mark never takes the OPT record from a request that needs it: one with DO, one with a
    /// client subnet option, or any of a validating client. The control, a plain request, goes
    /// without it. Break: drop the `edns_required` test from `marked`, and the DO query goes plain.
    #[tokio::test]
    async fn a_mark_never_takes_the_record_from_a_request_that_needs_it() {
        let (upstream, seen) = refusing_opt(Rcode::NOERROR).await;
        let marks = Arc::new(EdnsMarks::default());
        marks.mark(
            &Destination::Address(upstream.address),
            UpstreamProtocol::Udp,
            std::time::Instant::now(),
        );
        let client = UpstreamClient::new().with_edns_marks(Arc::clone(&marks));
        let subnet = dns_proto::ClientSubnet::new("192.0.2.0".parse().unwrap(), 24);
        let needing = [
            (
                Request {
                    dnssec_ok: true,
                    ..Request::new(question())
                },
                false,
            ),
            (
                Request {
                    client_subnet: Some(subnet),
                    ..Request::new(question())
                },
                false,
            ),
            (Request::new(question()), true),
        ];
        for (request, validating) in needing {
            seen.lock().unwrap().clear();
            let _ = client
                .clone()
                .with_dnssec(validating)
                .resolve(&request, &upstream.upstream())
                .await;
            assert_eq!(*seen.lock().unwrap(), [true], "{request:?} kept its record");
        }
        seen.lock().unwrap().clear();
        client
            .resolve(&Request::new(question()), &upstream.upstream())
            .await
            .unwrap();
        assert_eq!(*seen.lock().unwrap(), [false], "the control goes plain");
    }

    /// No mark without its proof: a validating client never falls back, so it marks nothing, and a
    /// server that refuses the plain query too dislikes the question rather than the record.
    /// Break: mark whatever the plain query got back, and the second case marks the server.
    #[tokio::test]
    async fn a_mark_needs_an_answer_without_the_record() {
        let (answering, _) = refusing_opt(Rcode::NOERROR).await;
        let marks = Arc::new(EdnsMarks::default());
        let validating = UpstreamClient::new()
            .with_dnssec(true)
            .with_edns_marks(Arc::clone(&marks));
        let refused = validating
            .resolve(&Request::new(question()), &answering.upstream())
            .await
            .expect_err("a refusal of EDNS is a failed attempt here");
        assert_eq!(refused.label(), "edns_refused");
        let now = std::time::Instant::now;
        assert!(!marks.refuses(
            &Destination::Address(answering.address),
            UpstreamProtocol::Udp,
            now()
        ));

        let (failing, seen) = refusing_opt(Rcode::FORMERR).await;
        let client = UpstreamClient::new().with_edns_marks(Arc::clone(&marks));
        let _ = client
            .resolve(&Request::new(question()), &failing.upstream())
            .await;
        assert_eq!(*seen.lock().unwrap(), [true, false]);
        assert!(!marks.refuses(
            &Destination::Address(failing.address),
            UpstreamProtocol::Udp,
            now()
        ));
    }

    /// A query that a mark sent without the OPT record refused nothing of it, so its FORMERR gets
    /// no retry: one query, not two. Break: say the datagram carried what the sending of the
    /// exchange carried, before the mark, and the plain question goes twice.
    #[tokio::test]
    async fn a_refusal_of_a_query_without_the_record_gets_no_retry() {
        let (failing, seen) = refusing_opt(Rcode::FORMERR).await;
        let marks = Arc::new(EdnsMarks::default());
        marks.mark(
            &Destination::Address(failing.address),
            UpstreamProtocol::Udp,
            std::time::Instant::now(),
        );
        let client = UpstreamClient::new().with_edns_marks(Arc::clone(&marks));
        let refused = client
            .resolve(&Request::new(question()), &failing.upstream())
            .await
            .expect("the refusal is the reply");
        assert_eq!(refused.rcode(), Rcode::FORMERR);
        assert_eq!(*seen.lock().unwrap(), [false]);
    }

    /// Two requests to one server that refuses the OPT record, in a fixed order. The first goes
    /// with the record, and its refusal waits. The second gets its refusal, answers without the
    /// record and marks the server, and only then does the refusal of the first come back. The
    /// first still sends its retry without the record and gets the answer, because its own query
    /// carried one. Reading the mark again after the reply said it had not. Break: read whether the
    /// leg carried the record from the mark after the reply, as the first version did, and the
    /// first request ends with FORMERR.
    #[tokio::test]
    async fn a_mark_written_while_a_request_waits_leaves_it_its_retry() {
        let upstream = FakeUpstream::bind().await;
        let socket = Arc::clone(&upstream.socket);
        let seen: Arc<std::sync::Mutex<Vec<(String, bool)>>> = Arc::default();
        let recorder = Arc::clone(&seen);
        let held = Arc::new(tokio::sync::Notify::new());
        let holding = Arc::clone(&held);
        let (release, mut released) = tokio::sync::oneshot::channel::<()>();
        tokio::spawn(async move {
            let mut buffer = vec![0u8; MAX_DATAGRAM];
            let mut waiting: Option<(Vec<u8>, SocketAddr)> = None;
            loop {
                tokio::select! {
                    _ = &mut released, if waiting.is_some() => {
                        let (bytes, from) = waiting.take().unwrap();
                        let _ = socket.send_to(&bytes, from).await;
                    }
                    read = socket.recv_from(&mut buffer) => {
                        let Ok((len, from)) = read else { return };
                        let query = Message::parse(&buffer[..len]).unwrap();
                        let name = query.questions[0].name.to_string();
                        let carried = query.edns.is_some();
                        recorder.lock().unwrap().push((name.clone(), carried));
                        let mut reply = match carried {
                            true => {
                                let mut reply = Message::response_to(&query, 512).into_owned();
                                reply.set_rcode(Rcode::FORMERR);
                                reply
                            }
                            false => answer_with(&query, REAL),
                        };
                        reply.edns = None;
                        let bytes = encode(&reply);
                        match carried && name.starts_with("first") {
                            true => {
                                waiting = Some((bytes, from));
                                holding.notify_one();
                            }
                            false => {
                                let _ = socket.send_to(&bytes, from).await;
                            }
                        }
                    }
                }
            }
        });

        let marks = Arc::new(EdnsMarks::default());
        let client = UpstreamClient::new().with_edns_marks(Arc::clone(&marks));
        let named = |name: &str| {
            Request::new(Question {
                name: Name::from_text(name).unwrap(),
                qtype: RecordType::A,
                qclass: Class::IN,
            })
        };
        let (first, second) = (named("first.example"), named("second.example"));
        let target = upstream.upstream();
        let (waited, ()) = tokio::join!(client.resolve(&first, &target), async {
            held.notified().await;
            client
                .resolve(&second, &target)
                .await
                .expect("the second answers without the record");
            assert!(
                marks.refuses(
                    &Destination::Address(upstream.address),
                    UpstreamProtocol::Udp,
                    std::time::Instant::now()
                ),
                "the second marked the server"
            );
            release.send(()).unwrap();
        });
        let answer = waited.expect("the first answers");
        assert_eq!(answer.rcode(), Rcode::NOERROR, "the first sent its retry");
        let seen = seen.lock().unwrap().clone();
        let seen: Vec<(&str, bool)> = seen
            .iter()
            .map(|(name, carried)| (name.as_str(), *carried))
            .collect();
        assert_eq!(
            seen,
            [
                ("first.example.", true),
                ("second.example.", true),
                ("second.example.", false),
                ("first.example.", false),
            ]
        );
    }

    /// A server that refused the record over the stream after a truncated datagram is marked over
    /// TCP alone. The next datagram still carries the record, and only the stream after it goes
    /// without. Break: mark the transport of the first query, and the next datagram goes plain.
    #[tokio::test]
    async fn a_mark_of_the_stream_leaves_the_datagram_its_record() {
        let (datagram, listener) = crate::scripted::one_port().await;
        let shared = datagram.local_addr().unwrap();
        let over_udp: Arc<std::sync::Mutex<Vec<bool>>> = Arc::default();
        let over_tcp: Arc<std::sync::Mutex<Vec<bool>>> = Arc::default();
        let udp_seen = Arc::clone(&over_udp);
        tokio::spawn(async move {
            let mut buffer = vec![0u8; MAX_DATAGRAM];
            while let Ok((len, from)) = datagram.recv_from(&mut buffer).await {
                let query = Message::parse(&buffer[..len]).unwrap();
                udp_seen.lock().unwrap().push(query.edns.is_some());
                let mut reply = Message::response_to(&query, 512).into_owned();
                reply.flags = reply.flags.with_truncated(true);
                let _ = datagram.send_to(&encode(&reply), from).await;
            }
        });
        let tcp_seen = Arc::clone(&over_tcp);
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let seen = Arc::clone(&tcp_seen);
                tokio::spawn(async move {
                    let mut prefix = [0u8; 2];
                    if stream.read_exact(&mut prefix).await.is_err() {
                        return;
                    }
                    let mut body = vec![0u8; usize::from(u16::from_be_bytes(prefix))];
                    stream.read_exact(&mut body).await.unwrap();
                    let query = Message::parse(&body).unwrap();
                    seen.lock().unwrap().push(query.edns.is_some());
                    let mut reply = match query.edns.is_some() {
                        true => {
                            let mut reply = Message::response_to(&query, 512).into_owned();
                            reply.set_rcode(Rcode::FORMERR);
                            reply
                        }
                        false => answer_with(&query, REAL),
                    };
                    reply.edns = None;
                    let bytes = encode(&reply);
                    let mut framed = u16::try_from(bytes.len()).unwrap().to_be_bytes().to_vec();
                    framed.extend_from_slice(&bytes);
                    let _ = stream.write_all(&framed).await;
                });
            }
        });

        let marks = Arc::new(EdnsMarks::default());
        let client = UpstreamClient::new().with_edns_marks(Arc::clone(&marks));
        for _ in 0..2 {
            client
                .resolve(&Request::new(question()), &Upstream::udp([shared]))
                .await
                .expect("the plain stream answers");
        }
        assert_eq!(*over_udp.lock().unwrap(), [true, false, true], "datagrams");
        assert_eq!(*over_tcp.lock().unwrap(), [true, false, false], "streams");
        let now = std::time::Instant::now();
        assert!(marks.refuses(&Destination::Address(shared), UpstreamProtocol::Tcp, now));
        assert!(!marks.refuses(&Destination::Address(shared), UpstreamProtocol::Udp, now));
    }

    /// A pooled `tcp://` upstream that a mark says refuses the OPT record gets its first query
    /// without one, as a datagram upstream does. Break: hand `query_tcp_pooled` the sending that
    /// the exchange started with, and not what `marked` made of it, and the query carries the
    /// record, which the server refuses.
    #[tokio::test]
    async fn a_pooled_stream_upstream_marked_as_refusing_opt_gets_no_record() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let seen: Arc<std::sync::Mutex<Vec<bool>>> = Arc::default();
        let recorder = Arc::clone(&seen);
        tokio::spawn(async move {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            loop {
                let mut prefix = [0u8; 2];
                if stream.read_exact(&mut prefix).await.is_err() {
                    return;
                }
                let mut body = vec![0u8; usize::from(u16::from_be_bytes(prefix))];
                stream.read_exact(&mut body).await.unwrap();
                let query = Message::parse(&body).unwrap();
                recorder.lock().unwrap().push(query.edns.is_some());
                let mut reply = answer_with(&query, REAL);
                reply.edns = None;
                let bytes = encode(&reply);
                let mut framed = u16::try_from(bytes.len()).unwrap().to_be_bytes().to_vec();
                framed.extend_from_slice(&bytes);
                let _ = stream.write_all(&framed).await;
            }
        });

        let marks = Arc::new(EdnsMarks::default());
        marks.mark(
            &Destination::Address(address),
            UpstreamProtocol::Tcp,
            std::time::Instant::now(),
        );
        let client = UpstreamClient::new().with_edns_marks(Arc::clone(&marks));
        client
            .resolve(&Request::new(question()), &Upstream::tcp([address]))
            .await
            .expect("the server answers a query without the record");

        assert_eq!(
            *seen.lock().unwrap(),
            [false],
            "the first query had a record"
        );
    }

    /// A mark of the datagram leaves the stream after it its record: the datagram goes without the
    /// OPT record, comes back truncated, and the stream carries one. Break: mark the stream from
    /// what the mark of the datagram made of the sending, as the first version did, and the stream
    /// goes without it too.
    #[tokio::test]
    async fn a_mark_of_the_datagram_leaves_the_stream_its_record() {
        let (datagram, listener) = crate::scripted::one_port().await;
        let shared = datagram.local_addr().unwrap();
        let over_udp: Arc<std::sync::Mutex<Vec<bool>>> = Arc::default();
        let over_tcp: Arc<std::sync::Mutex<Vec<bool>>> = Arc::default();
        let udp_seen = Arc::clone(&over_udp);
        tokio::spawn(async move {
            let mut buffer = vec![0u8; MAX_DATAGRAM];
            while let Ok((len, from)) = datagram.recv_from(&mut buffer).await {
                let query = Message::parse(&buffer[..len]).unwrap();
                udp_seen.lock().unwrap().push(query.edns.is_some());
                let mut reply = Message::response_to(&query, 512).into_owned();
                reply.flags = reply.flags.with_truncated(true);
                let _ = datagram.send_to(&encode(&reply), from).await;
            }
        });
        let tcp_seen = Arc::clone(&over_tcp);
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let seen = Arc::clone(&tcp_seen);
                tokio::spawn(async move {
                    let mut prefix = [0u8; 2];
                    if stream.read_exact(&mut prefix).await.is_err() {
                        return;
                    }
                    let mut body = vec![0u8; usize::from(u16::from_be_bytes(prefix))];
                    stream.read_exact(&mut body).await.unwrap();
                    let query = Message::parse(&body).unwrap();
                    seen.lock().unwrap().push(query.edns.is_some());
                    let bytes = encode(&answer_with(&query, REAL));
                    let mut framed = u16::try_from(bytes.len()).unwrap().to_be_bytes().to_vec();
                    framed.extend_from_slice(&bytes);
                    let _ = stream.write_all(&framed).await;
                });
            }
        });

        let marks = Arc::new(EdnsMarks::default());
        marks.mark(
            &Destination::Address(shared),
            UpstreamProtocol::Udp,
            std::time::Instant::now(),
        );
        UpstreamClient::new()
            .with_edns_marks(marks)
            .resolve(&Request::new(question()), &Upstream::udp([shared]))
            .await
            .expect("the stream answers");
        assert_eq!(*over_udp.lock().unwrap(), [false], "the datagram is marked");
        assert_eq!(*over_tcp.lock().unwrap(), [true], "the stream is not");
    }

    /// A validating client never drops the OPT record either, whatever the request says. The
    /// refusal is a failed attempt, so the caller asks the next server, and the query that went
    /// out carried DO and CD.
    #[tokio::test]
    async fn a_validating_client_reads_a_refusal_of_edns_as_a_failure() {
        let upstream = FakeUpstream::bind().await;
        let asked = Arc::new(AtomicUsize::new(0));
        let flags = Arc::new(std::sync::Mutex::new(None));
        let (counter, seen) = (Arc::clone(&asked), Arc::clone(&flags));
        let socket = Arc::clone(&upstream.socket);
        tokio::spawn(async move {
            let mut buffer = vec![0u8; MAX_DATAGRAM];
            while let Ok((len, from)) = socket.recv_from(&mut buffer).await {
                counter.fetch_add(1, Ordering::Relaxed);
                let query = Message::parse(&buffer[..len]).unwrap();
                let dnssec_ok = query.edns.as_ref().is_some_and(|edns| edns.dnssec_ok);
                *seen.lock().unwrap() = Some((dnssec_ok, query.flags.checking_disabled()));
                let mut reply = Message::response_to(&query, 512).into_owned();
                reply.edns = None;
                reply.set_rcode(Rcode::FORMERR);
                let _ = socket.send_to(&encode(&reply), from).await;
            }
        });

        let outcome = UpstreamClient::new()
            .with_dnssec(true)
            .resolve(&Request::new(question()), &upstream.upstream())
            .await;
        assert!(matches!(outcome, Err(UpstreamError::EdnsRefused { .. })));
        assert_eq!(
            asked.load(Ordering::Relaxed),
            1,
            "no retry without the OPT record"
        );
        assert_eq!(
            *flags.lock().unwrap(),
            Some((true, true)),
            "DO and CD went out"
        );
    }

    /// A FORMERR carrying an OPT record comes from a resolver that read our
    /// OPT record and disliked something else. Asking again without it only
    /// wastes a round trip.
    #[tokio::test]
    async fn a_formerr_carrying_opt_is_not_asked_again() {
        let upstream = FakeUpstream::bind().await;
        let asked = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&asked);
        let socket = Arc::clone(&upstream.socket);
        tokio::spawn(async move {
            let mut buffer = vec![0u8; MAX_DATAGRAM];
            while let Ok((len, from)) = socket.recv_from(&mut buffer).await {
                counter.fetch_add(1, Ordering::Relaxed);
                let query = Message::parse(&buffer[..len]).unwrap();
                // `response_to` keeps an OPT record, which is the difference.
                let mut reply = Message::response_to(&query, 1232).into_owned();
                reply.set_rcode(Rcode::FORMERR);
                assert!(reply.edns.is_some());
                let _ = socket.send_to(&encode(&reply), from).await;
            }
        });

        let answer = UpstreamClient::new()
            .resolve(&Request::new(question()), &upstream.upstream())
            .await
            .expect("FORMERR is an answer");

        assert_eq!(answer.rcode(), Rcode::FORMERR);
        assert_eq!(
            asked.load(Ordering::Relaxed),
            1,
            "an EDNS-aware FORMERR was retried"
        );
    }

    /// Advertising more than a datagram read returns invites an answer whose
    /// tail the kernel discards. That arrives as a parse failure and then as a
    /// timeout, with no TC bit to trigger the stream fallback.
    #[test]
    fn the_advertised_payload_never_exceeds_what_we_read() {
        let ceiling = u16::try_from(MAX_DATAGRAM).unwrap();
        for asked in [0u16, 128, 512, 1232, 4096, 8192, u16::MAX] {
            let client = UpstreamClient::new().with_payload_size(asked);
            let advertised = client.payload_size();
            assert!(
                advertised <= ceiling,
                "advertised {advertised} but only read {ceiling}"
            );
            assert!(
                advertised >= Edns::MIN_PAYLOAD_SIZE,
                "advertised {advertised}, below the 512 floor"
            );
        }
        // And an ordinary value is left alone.
        assert_eq!(
            UpstreamClient::new().with_payload_size(1232).payload_size(),
            1232
        );
    }

    /// Sockets are a bounded resource, so a query past the ceiling is refused
    /// rather than queued. A queue here is memory a client chooses the size of.
    #[tokio::test]
    async fn the_socket_budget_refuses_rather_than_queues() {
        let upstream = FakeUpstream::bind().await;
        // Nothing answers, so the first query holds its socket for its timeout.
        let client = UpstreamClient::new()
            .with_max_sockets(1)
            .with_timeout(Duration::from_millis(300));

        let held = tokio::spawn({
            let client = client.clone();
            let upstream = upstream.upstream();
            // A clone shares the budget, which is the property under test.
            async move { client.resolve(&Request::new(question()), &upstream).await }
        });
        // Give the first query time to take the only permit.
        tokio::time::sleep(Duration::from_millis(50)).await;

        let refused = client
            .resolve(&Request::new(question()), &upstream.upstream())
            .await
            .expect_err("the budget is spent");
        assert_eq!(refused.label(), "no_sockets_left", "got {refused}");

        // And the permit comes back when the first query gives up.
        let _ = held.await;
        let after = client
            .with_timeout(Duration::from_millis(50))
            .resolve(&Request::new(question()), &upstream.upstream())
            .await
            .expect_err("still nobody answering");
        assert_eq!(after.label(), "timeout", "the permit leaked: {after}");
    }

    /// An upstream that never answers must not hold the query forever.
    #[tokio::test]
    async fn silence_ends_at_the_timeout() {
        let upstream = FakeUpstream::bind().await;
        // Nothing spawned: the socket exists and never replies.

        let client = UpstreamClient::new().with_timeout(Duration::from_millis(50));
        let error = client
            .resolve(&Request::new(question()), &upstream.upstream())
            .await
            .expect_err("silence is not an answer");

        assert_eq!(error.label(), "timeout", "got {error}");
    }

    /// A client built without the encrypted transports refuses an encrypted upstream at once,
    /// rather than waiting for a timeout.
    #[tokio::test]
    async fn a_client_without_transports_refuses_an_encrypted_upstream() {
        for protocol in [
            UpstreamProtocol::Tls,
            UpstreamProtocol::Https,
            UpstreamProtocol::Quic,
            UpstreamProtocol::Http3,
        ] {
            let name = rustls::pki_types::ServerName::try_from("one.one.one.one").unwrap();
            let address: std::net::SocketAddr = "1.1.1.1:853".parse().unwrap();
            let path = || tadoru_core::UrlPath::parse("/dns-query").unwrap();
            let upstream = match protocol {
                UpstreamProtocol::Tls => Upstream::tls(name, [address]),
                UpstreamProtocol::Https => Upstream::https(name, path(), [address]),
                UpstreamProtocol::Http3 => Upstream::http3(name, path(), [address]),
                _ => Upstream::quic(name, [address]),
            };
            let error = UpstreamClient::new()
                .resolve(&Request::new(question()), &upstream)
                .await
                .expect_err("this client has no encrypted transports");
            assert_eq!(error.label(), "no_transport");
        }
    }

    #[tokio::test]
    async fn an_upstream_with_no_addresses_is_refused() {
        let upstream = Upstream::udp([]);
        let error = UpstreamClient::new()
            .resolve(&Request::new(question()), &upstream)
            .await
            .expect_err("nowhere to send it");
        assert_eq!(error.label(), "no_addresses");
    }

    /// Two clients must not produce the same identifier sequence. This does not
    /// prove unpredictability, which no test can: the guarantee comes from
    /// naming the operating system's generator as the source.
    #[test]
    fn identifiers_differ_between_queries() {
        let ids: std::collections::HashSet<u16> = (0..64).map(|_| transaction_id()).collect();
        assert!(
            ids.len() > 40,
            "only {} distinct identifiers in 64",
            ids.len()
        );
    }

    /// A port already in use is retried, and the bind lands on the one left.
    #[tokio::test]
    async fn a_port_in_use_is_retried() {
        let held = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
        let taken = held.local_addr().unwrap().port();
        let other = if taken == u16::MAX {
            taken - 1
        } else {
            taken + 1
        };
        let (low, high) = (taken.min(other), taken.max(other));
        let mut excluded = Vec::new();
        if low > 1024 {
            excluded.push(1024..=low - 1);
        }
        if high < u16::MAX {
            excluded.push(high + 1..=u16::MAX);
        }
        let ports = PortSet::excluding(&excluded).unwrap();
        let target: SocketAddr = "192.0.2.53:53".parse().unwrap();
        for _ in 0..20 {
            // `other` can be in use by something else on this machine, which is the error path.
            if let Ok(socket) = bind_ephemeral(
                target,
                Local {
                    ports: Some(&ports),
                    sources: &[],
                },
            )
            .await
            {
                assert_eq!(socket.local_addr().unwrap().port(), other);
            }
        }
    }

    /// The source addresses of the outbound network.
    mod sources {
        use super::*;

        /// A loopback address the kernel does not choose by itself where the machine holds one,
        /// which Linux does for the whole of 127.0.0.0/8. Elsewhere 127.0.0.1, and the test then
        /// proves less.
        fn second_loopback() -> IpAddr {
            let second = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2));
            match std::net::UdpSocket::bind((second, 0)) {
                Ok(_) => second,
                Err(_) => IpAddr::V4(Ipv4Addr::LOCALHOST),
            }
        }

        /// A datagram server on `at` that answers every query and reports where each came from.
        async fn recording(
            at: IpAddr,
        ) -> (SocketAddr, tokio::sync::mpsc::UnboundedReceiver<IpAddr>) {
            let socket = UdpSocket::bind((at, 0)).await.unwrap();
            let address = socket.local_addr().unwrap();
            let (seen, heard) = tokio::sync::mpsc::unbounded_channel();
            tokio::spawn(async move {
                let mut buffer = vec![0u8; MAX_DATAGRAM];
                while let Ok((len, from)) = socket.recv_from(&mut buffer).await {
                    let query = Message::parse(&buffer[..len]).unwrap();
                    let _ = seen.send(from.ip());
                    let _ = socket
                        .send_to(&encode(&answer_with(&query, REAL)), from)
                        .await;
                }
            });
            (address, heard)
        }

        async fn asked(client: &UpstreamClient, target: SocketAddr) -> Exchange {
            client
                .exchange(
                    Ask {
                        request: &Request::new(question()),
                        protocol: UpstreamProtocol::Udp,
                        address: &UpstreamAddress::plain(target),
                        deadline: Instant::now() + Duration::from_secs(2),
                        recursion: Recursion::Clear,
                        on_mismatch: OnMismatch::Escalate,
                    },
                    Allowance::FULL,
                )
                .await
        }

        #[tokio::test]
        async fn a_named_address_is_used() {
            let source = second_loopback();
            let (target, mut heard) = recording(IpAddr::V4(Ipv4Addr::LOCALHOST)).await;
            let client = UpstreamClient::new().with_sources(&[source]);
            assert!(asked(&client, target).await.reply.is_ok());
            assert_eq!(heard.recv().await, Some(source));
        }

        /// One address of each family: each destination is reached from the address of its own.
        #[tokio::test]
        async fn both_families_are_bound() {
            let four = second_loopback();
            let six = IpAddr::V6(Ipv6Addr::LOCALHOST);
            let client = UpstreamClient::new().with_sources(&[four, six]);
            let (target, mut heard) = recording(IpAddr::V4(Ipv4Addr::LOCALHOST)).await;
            assert!(asked(&client, target).await.reply.is_ok());
            assert_eq!(heard.recv().await, Some(four));
            let (target, mut heard) = recording(six).await;
            assert!(asked(&client, target).await.reply.is_ok());
            assert_eq!(heard.recv().await, Some(six));
        }

        /// A list of IPv4 alone says nothing about IPv6, so an IPv6 server is still reached.
        #[tokio::test]
        async fn a_family_with_no_entry_is_left_to_the_kernel() {
            let client = UpstreamClient::new().with_sources(&[second_loopback()]);
            let (target, mut heard) = recording(IpAddr::V6(Ipv6Addr::LOCALHOST)).await;
            assert!(asked(&client, target).await.reply.is_ok());
            assert_eq!(heard.recv().await, Some(IpAddr::V6(Ipv6Addr::LOCALHOST)));
        }

        /// An address the machine does not hold, which is an interface gone down while the server
        /// ran, falls back to the kernel's choice rather than failing the query. 192.0.2.1 is a
        /// documentation address, which no machine holds.
        #[tokio::test]
        async fn a_bind_that_fails_at_send_time_falls_back() {
            let gone = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
            let (target, mut heard) = recording(IpAddr::V4(Ipv4Addr::LOCALHOST)).await;
            for client in [
                UpstreamClient::new().with_sources(&[gone]),
                UpstreamClient::new()
                    .with_sources(&[gone])
                    .with_excluded_ports(std::slice::from_ref(&(1..=1023))),
            ] {
                assert!(asked(&client, target).await.reply.is_ok());
                assert_eq!(heard.recv().await, Some(IpAddr::V4(Ipv4Addr::LOCALHOST)));
            }
        }

        /// A truncated reply sends the query again over TCP, and the connection binds the same
        /// address.
        #[tokio::test]
        async fn tcp_binds_too() {
            let source = second_loopback();
            let (datagram, listener) = crate::scripted::one_port().await;
            let shared = datagram.local_addr().unwrap();
            tokio::spawn(async move {
                let mut buffer = vec![0u8; MAX_DATAGRAM];
                let (len, from) = datagram.recv_from(&mut buffer).await.unwrap();
                let query = Message::parse(&buffer[..len]).unwrap();
                let mut reply = answer_with(&query, POISON);
                reply.flags = reply.flags.with_truncated(true);
                datagram.send_to(&encode(&reply), from).await.unwrap();
            });
            let connected = tokio::spawn(async move {
                let (mut stream, peer) = listener.accept().await.unwrap();
                let mut prefix = [0u8; 2];
                stream.read_exact(&mut prefix).await.unwrap();
                let mut body = vec![0u8; usize::from(u16::from_be_bytes(prefix))];
                stream.read_exact(&mut body).await.unwrap();
                let query = Message::parse(&body).unwrap();
                let reply = encode(&answer_with(&query, REAL));
                let length = u16::try_from(reply.len()).unwrap();
                stream.write_all(&length.to_be_bytes()).await.unwrap();
                stream.write_all(&reply).await.unwrap();
                peer.ip()
            });
            let client = UpstreamClient::new().with_sources(&[source]);
            let exchange = asked(&client, shared).await;
            assert_eq!(
                exchange.reply.expect("the stream answers").answers[0].rdata,
                RData::A(REAL.into())
            );
            assert_eq!(connected.await.unwrap(), source);
        }

        /// Two addresses over two hundred picks, each between a third and two thirds. That is a
        /// spread rather than a proof of randomness, and it catches a picker that returns the
        /// first.
        #[test]
        fn every_named_address_of_a_family_is_used() {
            let one = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10));
            let two = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 11));
            let six = IpAddr::V6(Ipv6Addr::LOCALHOST);
            let target = SocketAddr::from((Ipv4Addr::new(198, 51, 100, 1), 53));
            let picks = (0..200)
                .filter(|_| pick_source(target, &[one, six, two]) == one)
                .count();
            assert!((67..=133).contains(&picks), "{picks} of 200 from the first");
            let v6 = SocketAddr::from((Ipv6Addr::LOCALHOST, 53));
            assert_eq!(
                pick_source(v6, &[one, two]),
                IpAddr::V6(Ipv6Addr::UNSPECIFIED)
            );
        }
    }

    /// An encrypted query carries the name in the case the caller wrote, though the client
    /// randomizes the case. An answer in another case is no mismatch, and nothing goes to the
    /// plain TCP port: the peer accepts one connection, the TLS one.
    #[tokio::test]
    async fn an_encrypted_query_keeps_its_case_and_never_reaches_plain_tcp() {
        use crate::dot::tests::{NAME, peer, read_frame, write_frame};

        let mut peer = peer(NAME).await;
        let client = UpstreamClient::new()
            .with_case_randomisation(true)
            .with_encrypted(Encrypted::new(
                &TlsClients::new(peer.roots.clone()).unwrap(),
            ));
        let upstream = Upstream::tls(
            peer.address.server_name().cloned().unwrap(),
            [peer.address.socket()],
        );
        // 26 letters, so a random case that comes out all lower case is one chance in 2^26.
        let asked = Question {
            name: Name::parse(b"\x1aabcdefghijklmnopqrstuvwxyz\x07example\x03com\x00", 0)
                .unwrap()
                .0
                .into_owned(),
            qtype: RecordType::A,
            qclass: Class::IN,
        };
        let serving = async {
            let mut stream = peer.streams.recv().await.unwrap();
            let frame = read_frame(&mut stream).await.unwrap();
            let query = Message::parse(&frame).unwrap().into_owned();
            let exact = query.questions[0].name.eq_exact(&asked.name);
            let mut reply = Vec::new();
            answer_with(&query, REAL).write(&mut reply).unwrap();
            // The server writes the question back in upper case.
            let span = dns_proto::Header::LEN..dns_proto::Header::LEN + asked.name.wire_len();
            reply[span.clone()].make_ascii_uppercase();
            write_frame(&mut stream, &reply).await;
            (stream, exact)
        };
        let request = Request::new(asked.clone());
        let (answer, (_stream, exact)) = tokio::join!(client.resolve(&request, &upstream), serving);
        assert_eq!(
            peer.accepted.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "a query reached the plain TCP port"
        );
        assert!(exact, "the name went out in another case");
        assert_eq!(answer.unwrap().answers[0].rdata, RData::A(REAL.into()));
    }

    /// A query to a DoH upstream goes out with ID 0 and gets its answer, with the `Age` of the
    /// HTTP answer taken off each lifetime.
    #[tokio::test]
    async fn a_doh_answer_loses_its_age() {
        use crate::doh::tests::{Close, Reply, Seen, server};

        let aged: Reply = std::sync::Arc::new(|seen: &Seen| {
            let query = Message::parse(&seen.body).unwrap();
            assert_eq!(query.id, 0, "the ID went out other than 0");
            let mut reply = Vec::new();
            answer_with(&query, REAL).write(&mut reply).unwrap();
            http::Response::builder()
                .header(http::header::CONTENT_TYPE, "application/dns-message")
                .header(http::header::AGE, "100")
                .body(http_body_util::Full::new(bytes::Bytes::from(reply)))
                .unwrap()
        });
        let server = server(&[b"h2"], aged, Close::Never).await;
        let client = UpstreamClient::new().with_encrypted(Encrypted::new(
            &TlsClients::new(server.roots.clone()).unwrap(),
        ));
        let upstream = Upstream::https(
            server.address.server_name().cloned().unwrap(),
            tadoru_core::UrlPath::parse(server.address.path().unwrap()).unwrap(),
            [server.address.socket()],
        );
        let answer = client
            .resolve(&Request::new(question()), &upstream)
            .await
            .unwrap();
        assert_eq!(answer.answers[0].rdata, RData::A(REAL.into()));
        assert_eq!(answer.answers[0].ttl.seconds(), 200);
    }

    /// A query to a DoQ upstream goes out with ID 0 on a stream and gets its answer. Its
    /// connection opens on the endpoint that `Encrypted` owns, which every protocol over QUIC
    /// shares. Break: give `Doq` endpoints of its own in `Encrypted::new`.
    #[tokio::test]
    async fn a_doq_query_gets_its_answer() {
        use crate::doq::tests::{NAME, framed, serve_with, server};

        let mut server = server(None).await;
        let encrypted = Encrypted::new(&TlsClients::new(server.roots.clone()).unwrap());
        assert_eq!(encrypted.endpoints.v4(), None);
        let client = UpstreamClient::new().with_encrypted(encrypted.clone());
        let upstream = Upstream::quic(
            rustls::pki_types::ServerName::try_from(NAME).unwrap(),
            [server.socket],
        );
        let serving = async {
            let connection = server.connections.recv().await.unwrap();
            serve_with(&connection, |query| {
                let query = Message::parse(query).unwrap();
                let mut reply = Vec::new();
                answer_with(&query, REAL).write(&mut reply).unwrap();
                framed(&reply)
            })
            .await
        };
        let request = Request::new(question());
        let (answer, seen) = tokio::join!(client.resolve(&request, &upstream), serving);
        assert_eq!(seen[..2], [0, 0], "the ID went out other than 0");
        assert_eq!(answer.unwrap().answers[0].rdata, RData::A(REAL.into()));
        assert!(
            encrypted.endpoints.v4().is_some(),
            "the connection did not open on the endpoint of Encrypted"
        );
    }

    /// The roots that trust both test servers.
    fn both(one: &crate::dot::tests::Peer, two: &crate::dot::tests::Peer) -> rustls::RootCertStore {
        let mut roots = one.roots.clone();
        roots.roots.extend(two.roots.roots.iter().cloned());
        roots
    }

    /// With a budget of one, an open DoT connection holds the place: a query on it takes none,
    /// and a connect to a second upstream is refused.
    #[tokio::test]
    async fn an_open_connection_holds_its_place_in_the_budget() {
        let (first, to_first) = crate::dot::tests::answering().await;
        let (second, to_second) = crate::dot::tests::answering().await;
        let client = UpstreamClient::new()
            .with_max_sockets(1)
            .with_encrypted(Encrypted::new(
                &TlsClients::new(both(&first, &second)).unwrap(),
            ));
        let request = Request::new(question());
        for _ in 0..2 {
            assert!(client.resolve(&request, &to_first).await.is_ok());
        }
        let refused = client.resolve(&request, &to_second).await.unwrap_err();
        assert_eq!(refused.label(), "no_sockets_left", "{refused}");
        assert_eq!(first.accepted.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(second.accepted.load(std::sync::atomic::Ordering::SeqCst), 0);
    }

    /// The budget is one value for the run. A connection opened by the client of one revision
    /// stays open for the client of the next, which reuses it, and its place still counts.
    #[tokio::test]
    async fn the_budget_and_the_connections_outlive_a_revision() {
        let (first, to_first) = crate::dot::tests::answering().await;
        let (second, to_second) = crate::dot::tests::answering().await;
        let encrypted = Encrypted::new(&TlsClients::new(both(&first, &second)).unwrap());
        let budget = crate::SocketBudget::new(1);
        let request = Request::new(question());
        let before = UpstreamClient::new()
            .with_budget(budget.clone())
            .with_encrypted(encrypted.clone());
        assert!(before.resolve(&request, &to_first).await.is_ok());
        drop(before);

        let after = UpstreamClient::new()
            .with_budget(budget)
            .with_encrypted(encrypted);
        assert!(after.resolve(&request, &to_first).await.is_ok());
        let refused = after.resolve(&request, &to_second).await.unwrap_err();
        assert_eq!(refused.label(), "no_sockets_left", "{refused}");
        assert_eq!(first.accepted.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    /// A DoQ endpoint holds one place in the budget, so with a budget of one a plain query waits
    /// for no socket and fails with `NoSocketsLeft`.
    #[tokio::test]
    async fn a_doq_endpoint_holds_its_place_in_the_budget() {
        use crate::doq::tests::{NAME, framed, serve_with, server};

        let mut server = server(None).await;
        let client = UpstreamClient::new()
            .with_max_sockets(1)
            .with_encrypted(Encrypted::new(
                &TlsClients::new(server.roots.clone()).unwrap(),
            ));
        let upstream = Upstream::quic(
            rustls::pki_types::ServerName::try_from(NAME).unwrap(),
            [server.socket],
        );
        let serving = async {
            let connection = server.connections.recv().await.unwrap();
            serve_with(&connection, |query| {
                let query = Message::parse(query).unwrap();
                let mut reply = Vec::new();
                answer_with(&query, REAL).write(&mut reply).unwrap();
                framed(&reply)
            })
            .await;
            connection
        };
        let request = Request::new(question());
        let (answer, _connection) = tokio::join!(client.resolve(&request, &upstream), serving);
        assert!(answer.is_ok());
        let plain = Upstream::udp(["127.0.0.1:9".parse().unwrap()]);
        let refused = client.resolve(&request, &plain).await.unwrap_err();
        assert_eq!(refused.label(), "no_sockets_left", "{refused}");
    }

    /// The DNAME shape of a referral from an upstream: the DNAME above the name, the CNAME it
    /// implies, and a delegation of the target. It is no answer to a question for a DNAME, and the
    /// attempt fails as a referral.
    #[tokio::test]
    async fn a_dname_referral_from_an_upstream_is_refused() {
        let upstream = FakeUpstream::bind().await;
        upstream.answer_once(|query| {
            let mut reply = Message::response_to(&query, 1232).into_owned();
            reply.set_rcode(Rcode::NOERROR);
            let ttl = Ttl::new(300).unwrap();
            reply.answers.push(Record::new(
                name(b"\x03com\x00"),
                Class::IN,
                ttl,
                RData::Dname(name(b"\x05other\x00")),
            ));
            reply.answers.push(Record::new(
                query.questions[0].name.clone().into_owned(),
                Class::IN,
                ttl,
                RData::Cname(name(b"\x07example\x05other\x00")),
            ));
            reply.authorities.push(Record::new(
                name(b"\x05other\x00"),
                Class::IN,
                ttl,
                RData::Ns(name(b"\x03ns1\x05other\x00")),
            ));
            Some(encode(&reply))
        });

        let mut asking_for_dname = question();
        asking_for_dname.qtype = RecordType::DNAME;
        let error = UpstreamClient::new()
            .resolve(&Request::new(asking_for_dname), &upstream.upstream())
            .await
            .expect_err("a delegation of the target is not an answer");
        assert_eq!(error.label(), "referral", "got {error}");
    }

    /// `is_referral` on hand-written replies: which record answers a question, by the end of its
    /// alias chain.
    mod referrals {
        use super::super::is_referral;
        use dns_proto::{
            Class, Message, Name, Opcode, Question, RData, Rcode, Record, RecordType, Ttl,
        };

        fn named(text: &str) -> Name<'static> {
            Name::from_text(text).unwrap()
        }

        fn rr(owner: &str, rdata: RData<'static>) -> Record<'static> {
            Record::new(named(owner), Class::IN, Ttl::new(300).unwrap(), rdata)
        }

        fn cname(owner: &str, target: &str) -> Record<'static> {
            rr(owner, RData::Cname(named(target)))
        }

        fn dname(owner: &str, target: &str) -> Record<'static> {
            rr(owner, RData::Dname(named(target)))
        }

        fn a(owner: &str) -> Record<'static> {
            rr(owner, RData::A([192, 0, 2, 1].into()))
        }

        fn ns(owner: &str) -> Record<'static> {
            rr(owner, RData::Ns(named("ns1.example.org")))
        }

        fn soa(owner: &str) -> Record<'static> {
            rr(
                owner,
                RData::Soa(dns_proto::Soa {
                    mname: named("ns1.example.org"),
                    rname: named("hostmaster.example.org"),
                    serial: dns_proto::Serial::new(1),
                    refresh: 7200,
                    retry: 3600,
                    expire: 604_800,
                    minimum: 3600,
                }),
            )
        }

        fn rrsig(owner: &str, covered: RecordType) -> Record<'static> {
            rr(
                owner,
                RData::Rrsig(dns_proto::Rrsig::new(
                    covered,
                    dns_proto::Algorithm::ECDSAP256SHA256,
                    3,
                    300,
                    2,
                    1,
                    7,
                    named("example.com"),
                    vec![0x5A; 64],
                )),
            )
        }

        /// A record of `qtype` at `owner`, or an address for a type no record has.
        fn of_type(owner: &str, qtype: RecordType) -> Record<'static> {
            match qtype {
                RecordType::DNAME => dname(owner, "decoy.example"),
                RecordType::RRSIG => rrsig(owner, RecordType::A),
                RecordType::CNAME => cname(owner, "decoy.example"),
                RecordType::AAAA => rr(owner, RData::Aaaa(std::net::Ipv6Addr::LOCALHOST)),
                _ => a(owner),
            }
        }

        fn reply(
            qname: &str,
            qtype: RecordType,
            rcode: Rcode,
            answers: Vec<Record<'static>>,
            authorities: Vec<Record<'static>>,
        ) -> Message<'static> {
            let query = Message::query(
                1,
                Opcode::QUERY,
                Question {
                    name: named(qname),
                    qtype,
                    qclass: Class::IN,
                },
            );
            let mut reply = Message::response_to(&query, 1232).into_owned();
            reply.set_rcode(rcode);
            reply.answers = answers;
            reply.authorities = authorities;
            reply
        }

        fn referral(qname: &str, qtype: RecordType, answers: Vec<Record<'static>>) -> bool {
            let reply = reply(
                qname,
                qtype,
                Rcode::NOERROR,
                answers,
                vec![ns("sub.example.net")],
            );
            is_referral(&reply, &reply.questions[0])
        }

        /// The DNAME above the name is a link of the chain, not the answer to a question for a
        /// DNAME, and the target is delegated (RFC 6672 section 3.2). The first version found a
        /// record of type DNAME in the section and called it an answer. Its control has a DNAME
        /// at the end of the chain.
        #[test]
        fn a_dname_question_below_a_dname_with_a_delegation_is_a_referral() {
            let chain = vec![
                dname("old.example.com", "sub.example.net"),
                cname("www.old.example.com", "www.sub.example.net"),
            ];
            assert!(referral(
                "www.old.example.com",
                RecordType::DNAME,
                chain.clone()
            ));

            let mut answered = chain;
            answered.push(dname("www.sub.example.net", "elsewhere.example.org"));
            assert!(!referral(
                "www.old.example.com",
                RecordType::DNAME,
                answered
            ));
        }

        /// A question for a DNAME at its owner is answered by it: a DNAME never rewrites its owner
        /// (RFC 6672 section 2.3).
        #[test]
        fn a_dname_question_at_the_owner_is_an_answer() {
            let answers = vec![dname("old.example.com", "sub.example.net")];
            assert!(!referral("old.example.com", RecordType::DNAME, answers));
        }

        /// The signature over the DNAME above the name answers no question for signatures.
        #[test]
        fn an_rrsig_question_below_a_signed_dname_with_a_delegation_is_a_referral() {
            let answers = vec![
                dname("old.example.com", "sub.example.net"),
                rrsig("old.example.com", RecordType::DNAME),
                cname("www.old.example.com", "www.sub.example.net"),
            ];
            assert!(referral("www.old.example.com", RecordType::RRSIG, answers));
        }

        /// A record of the type asked for at a name the chain never reaches answers nothing. The
        /// first version took it, and the delegation of the target passed as the answer.
        #[test]
        fn a_record_of_the_type_off_the_chain_answers_nothing() {
            let answers = vec![
                cname("www.example.com", "www.sub.example.net"),
                a("x.example.com"),
            ];
            assert!(referral("www.example.com", RecordType::A, answers.clone()));

            let mut reached = answers;
            reached.push(a("www.sub.example.net"));
            assert!(!referral("www.example.com", RecordType::A, reached));
        }

        /// A question for a CNAME is answered by the alias at its own name, whether a DNAME made
        /// it or not, and by no alias at another name.
        #[test]
        fn a_cname_question_is_answered_by_the_alias_at_its_name() {
            let ordinary = vec![cname("www.example.com", "www.sub.example.net")];
            assert!(!referral("www.example.com", RecordType::CNAME, ordinary));
            let implied = vec![
                dname("old.example.com", "sub.example.net"),
                cname("www.old.example.com", "www.sub.example.net"),
            ];
            assert!(!referral("www.old.example.com", RecordType::CNAME, implied));
            let elsewhere = vec![cname("x.example.com", "www.sub.example.net")];
            assert!(referral("www.example.com", RecordType::CNAME, elsewhere));
        }

        /// An ANY question below a DNAME goes on to the target, because the CNAME the DNAME implies
        /// is not what it asks for (RFC 6672 section 3.2). The target is delegated, so the reply is
        /// a referral. An ordinary CNAME at the name answers the same question.
        #[test]
        fn an_any_question_below_a_dname_with_a_delegation_is_a_referral() {
            let implied = vec![
                dname("old.example.com", "sub.example.net"),
                cname("www.old.example.com", "www.sub.example.net"),
            ];
            assert!(referral("www.old.example.com", RecordType::ANY, implied));
            let ordinary = vec![cname("www.old.example.com", "www.sub.example.net")];
            assert!(!referral("www.old.example.com", RecordType::ANY, ordinary));
        }

        /// MAILA takes the ordinary rule, so an address at the name is no answer to it. ANY is the
        /// only type that any record answers.
        #[test]
        fn a_maila_question_takes_the_ordinary_rule() {
            for qtype in [RecordType::new(253), RecordType::new(254)] {
                assert!(
                    referral("www.example.com", qtype, vec![a("www.example.com")]),
                    "{qtype}"
                );
            }
            assert!(!referral(
                "www.example.com",
                RecordType::ANY,
                vec![a("www.example.com")]
            ));
        }

        /// Two aliases of one name with two targets are a referral beside a delegation, in both
        /// orders, although one target holds the answer. The first reader of the chain followed the
        /// first alias in the section.
        #[test]
        fn two_aliases_of_one_name_with_a_delegation_are_a_referral_in_both_orders() {
            let one = cname("www.example.com", "a.example.com");
            let other = cname("www.example.com", "b.example.com");
            for (first, second) in [(&one, &other), (&other, &one)] {
                let answers = vec![first.clone(), second.clone(), a("a.example.com")];
                assert!(referral("www.example.com", RecordType::A, answers));
            }
        }

        /// A DNAME with no CNAME beside it is a link on its own (RFC 6672 section 5.3.1), so an
        /// answer at its target is an answer, and none there is a referral. The first version
        /// ended the chain at the asked name, and refused the answer. Found by review.
        #[test]
        fn a_dname_without_its_cname_leads_to_the_answer() {
            let bare = vec![dname("old.example.com", "sub.example.net")];
            assert!(referral("www.old.example.com", RecordType::A, bare.clone()));
            let mut answered = bare;
            answered.push(a("www.sub.example.net"));
            assert!(!referral("www.old.example.com", RecordType::A, answered));
        }

        /// Only records of the question's class count. A CNAME of another class does not divert
        /// the chain from the answer, and a record of another class at the end does not answer.
        /// The first version read every class. Found by review.
        #[test]
        fn only_the_class_of_the_question_counts() {
            let chaos = |owner: &str, rdata| {
                Record::new(named(owner), Class::CH, Ttl::new(300).unwrap(), rdata)
            };
            let answered = vec![
                a("www.example.com"),
                chaos(
                    "www.example.com",
                    RData::Cname(named("www.sub.example.net")),
                ),
            ];
            assert!(!referral("www.example.com", RecordType::A, answered));
            let other = vec![
                cname("www.example.com", "www.sub.example.net"),
                chaos("www.sub.example.net", RData::A([192, 0, 2, 1].into())),
            ];
            assert!(referral("www.example.com", RecordType::A, other));
        }

        /// The SOA and the NS set of the authority section count only in the question's class. A
        /// forged SOA of another class does not make a referral an answer, and an NS set of another
        /// class does not make a referral of a reply with no delegation. Found by review.
        #[test]
        fn the_authority_section_counts_only_in_the_class_of_the_question() {
            let chaos = |record: Record<'static>| {
                Record::new(record.name, Class::CH, record.ttl, record.rdata)
            };
            let unanswered = || vec![dname("old.example.com", "sub.example.net")];
            let read = |authorities: Vec<Record<'static>>| {
                let reply = reply(
                    "www.old.example.com",
                    RecordType::A,
                    Rcode::NOERROR,
                    unanswered(),
                    authorities,
                );
                is_referral(&reply, &reply.questions[0])
            };
            assert!(read(vec![ns("sub.example.net"), chaos(soa("example.net"))]));
            assert!(!read(vec![ns("sub.example.net"), soa("example.net")]));
            assert!(!read(vec![chaos(ns("sub.example.net"))]));
            assert!(read(vec![ns("sub.example.net")]));
        }

        /// A chain past the bound of aliases proves nothing, so it is no referral, with the answer
        /// at its end or without it. The first version read it as a loop. Found by review.
        #[test]
        fn a_chain_past_the_bound_is_no_referral() {
            let chain: Vec<Record<'static>> = (0..17)
                .map(|hop| {
                    cname(
                        &format!("h{hop}.example.com"),
                        &format!("h{}.example.com", hop + 1),
                    )
                })
                .collect();
            assert!(!referral("h0.example.com", RecordType::A, chain.clone()));
            let mut answered = chain;
            answered.push(a("h17.example.com"));
            assert!(!referral("h0.example.com", RecordType::A, answered));
            let looped = vec![
                cname("h0.example.com", "h1.example.com"),
                cname("h1.example.com", "h0.example.com"),
            ];
            assert!(referral("h0.example.com", RecordType::A, looped));
        }

        /// Every chain shape, every type, every authority section and both response codes.
        ///
        /// The end of each chain is written by hand from RFC 1034 section 4.3.2 step 3a and RFC
        /// 6672 section 3.2, not read from `ChainEnd`. Three properties hold:
        ///
        /// - A reply with an SOA, without an NS set, or with NXDOMAIN is never a referral.
        /// - A record of the type at a name other than the end changes nothing.
        /// - A record of the type at the end answers, and changes every referral into an answer.
        #[test]
        fn every_chain_and_type_reads_by_the_end_of_its_chain() {
            const Q: &str = "www.old.example.com";
            const PLAIN: &str = "t1.example.net";
            const IMPLIED: &str = "www.sub.example.net";
            const SECOND: &str = "t2.example.org";
            // The links: `true` for a CNAME a DNAME explains, `false` for an ordinary one. A
            // second link is always ordinary.
            let shapes: [&[bool]; 5] = [&[], &[false], &[true], &[false, false], &[true, false]];
            let types = [
                RecordType::A,
                RecordType::AAAA,
                RecordType::DNAME,
                RecordType::RRSIG,
                RecordType::CNAME,
                RecordType::ANY,
                RecordType::new(251),
                RecordType::new(252),
                RecordType::new(253),
                RecordType::new(254),
            ];
            let only_query = |qtype: RecordType| qtype.is_query_only() && qtype != RecordType::ANY;
            let mut changed = 0;
            for shape in shapes {
                let mut chain = Vec::new();
                let mut walked = vec![Q];
                for (hop, &implied) in shape.iter().enumerate() {
                    let target = match (hop, implied) {
                        (0, true) => IMPLIED,
                        (0, false) => PLAIN,
                        _ => SECOND,
                    };
                    if implied {
                        chain.push(dname("old.example.com", "sub.example.net"));
                    }
                    chain.push(cname(walked[hop], target));
                    walked.push(target);
                }
                for qtype in types {
                    // Where the chain ends, and whether the chain alone already answers.
                    let (end, answered) = match qtype {
                        RecordType::CNAME => (Q, !shape.is_empty()),
                        RecordType::ANY => match shape {
                            [] => (Q, false),
                            [false, ..] => (Q, true),
                            [true] => (IMPLIED, false),
                            _ => (IMPLIED, true),
                        },
                        _ => (walked[walked.len() - 1], false),
                    };
                    let decoy = match qtype {
                        RecordType::ANY | RecordType::CNAME => RecordType::A,
                        other => other,
                    };
                    let answer = match qtype {
                        RecordType::ANY => RecordType::A,
                        other => other,
                    };
                    let read =
                        |answers: &[Record<'static>], authorities: Vec<Record<'static>>, rcode| {
                            let reply = reply(Q, qtype, rcode, answers.to_vec(), authorities);
                            is_referral(&reply, &reply.questions[0])
                        };
                    let delegated = || vec![ns("sub.example.net")];
                    let case = format!("{qtype} after {shape:?}");

                    for (authorities, rcode) in [
                        (vec![], Rcode::NOERROR),
                        (
                            vec![ns("sub.example.net"), soa("example.net")],
                            Rcode::NOERROR,
                        ),
                        (delegated(), Rcode::NXDOMAIN),
                    ] {
                        assert!(!read(&chain, authorities, rcode), "{case}");
                    }

                    let base = read(&chain, delegated(), Rcode::NOERROR);
                    assert_eq!(base, !answered, "{case}");
                    let decoys = ["old.example.com", "x.example.com"]
                        .into_iter()
                        .chain(walked.iter().copied().filter(|walked| *walked != end));
                    for at in decoys {
                        let mut with = chain.clone();
                        with.push(of_type(at, decoy));
                        assert_eq!(
                            read(&with, delegated(), Rcode::NOERROR),
                            base,
                            "{case}, decoy at {at}"
                        );
                    }

                    let mut with = chain.clone();
                    with.push(of_type(end, answer));
                    let reached = read(&with, delegated(), Rcode::NOERROR);
                    assert_eq!(reached, only_query(qtype), "{case}, answer at {end}");
                    if base && !reached {
                        changed += 1;
                    }
                }
            }
            assert!(changed > 20, "{changed}");
        }
    }

    /// A peer that is a name fails each protocol with `Unrouted` naming it, before anything is
    /// taken: no query of the allowance, none of the budget of the resolution, no socket and no
    /// pool slot. The socket budget holds no place at all, so a socket or a pool connect taken
    /// before the check would fail with `no_sockets_left` instead. The budget of the resolution has
    /// one query left, which a loopback upstream asked after it still takes. Breaks: take the
    /// allowance before `direct` in `attempt` (the count is 1, the budget spent 1); check after the
    /// socket budget (the label is `no_sockets_left`).
    #[tokio::test]
    async fn a_named_peer_fails_closed_before_anything_is_taken() {
        let peer = crate::dot::tests::peer(crate::dot::tests::NAME).await;
        let client = UpstreamClient::new()
            .with_max_sockets(0)
            .with_timeout(Duration::from_millis(300))
            .with_encrypted(Encrypted::new(
                &TlsClients::new(peer.roots.clone()).unwrap(),
            ));
        let budget = Budget::new(1);
        let request = Request::new(question());
        for (protocol, per_query) in [
            (UpstreamProtocol::Udp, false),
            (UpstreamProtocol::Tcp, false),
            (UpstreamProtocol::Tcp, true),
            (UpstreamProtocol::Tls, false),
            (UpstreamProtocol::Https, false),
            (UpstreamProtocol::Quic, false),
            (UpstreamProtocol::Http3, false),
        ] {
            let mut upstream = Upstream::named(protocol, "dns.invalid", 853);
            if per_query {
                upstream = upstream.per_query();
            }
            let sends = Sends::within(Allowance::FULL).spending(&budget);
            let exchange = client
                .resolve_within(
                    &request,
                    &upstream,
                    Instant::now() + client.timeout(),
                    &sends,
                )
                .await;
            let case = format!("{protocol:?}, per query {per_query}");
            match &exchange.reply {
                Err(UpstreamError::Unrouted { address }) => {
                    assert_eq!(address.to_string(), "dns.invalid:853", "{case}");
                }
                other => panic!("{case}: {other:?}"),
            }
            assert_eq!(exchange.queries, 0, "{case}");
            assert_eq!(exchange.used.total(), 0, "{case}");
            assert_eq!(sends.count(), 0, "{case}");
            assert_eq!(budget.spent(), 0, "{case}");
        }
        let upstream = FakeUpstream::bind().await;
        upstream.answer_once(|query| Some(good_answer(&query)));
        let open = UpstreamClient::new().with_timeout(Duration::from_secs(2));
        let sends = Sends::within(Allowance::FULL).spending(&budget);
        let exchange = open
            .resolve_within(
                &request,
                &Upstream::udp([upstream.address]),
                Instant::now() + open.timeout(),
                &sends,
            )
            .await;
        assert!(exchange.reply.is_ok(), "{:?}", exchange.reply);
        assert_eq!(budget.spent(), 1);
    }

    /// The checks of a reply and of a send name a peer that is a name as it is, so a named peer
    /// that reaches a transport in a later task fails with its own name and not an address made
    /// up for it: an unparsable reply, one that is not ours, a case mismatch and a truncation over
    /// a stream, a refusal of EDNS, both bounds of a resend, and a query too long to pad. Break:
    /// build the error of any of them from a socket address, and it no longer names
    /// `dns.invalid:853`.
    #[test]
    fn the_checks_of_a_reply_name_a_named_peer() {
        let peer = crate::upstream::named("dns.invalid", 853);
        let request = Request::new(question());
        let outbound = request.question.name.clone();
        let plain = Sending {
            payload_size: 1232,
            edns: false,
            dnssec: false,
            recursion: Recursion::Desired,
        };
        let query = with_name(&request, &outbound).to_query(7, plain);
        let mut wire = Vec::new();
        answer_with(&query, REAL).write(&mut wire).unwrap();
        let mut truncated = answer_with(&query, REAL);
        truncated.flags = truncated.flags.with_truncated(true);
        let mut cut = Vec::new();
        truncated.write(&mut cut).unwrap();
        let mut other = wire.clone();
        other[0] ^= 0xff;
        let names = |error: UpstreamError| {
            let shown = error.to_string();
            assert!(shown.contains("dns.invalid:853"), "{shown}");
            error.label()
        };
        let read = |bytes: Vec<u8>| stream_reply(bytes, 7, &request, &outbound, false, &peer);
        assert_eq!(names(read(vec![0; 3]).unwrap_err()), "unparsable");
        assert_eq!(names(read(other).unwrap_err()), "unparsable");
        assert_eq!(names(read(cut).unwrap_err()), "truncated_over_stream");
        let mut upper = Vec::new();
        let shouted = Name::from_text("EXAMPLE.com.").unwrap();
        answer_with(&with_name(&request, &shouted).to_query(7, plain), REAL)
            .write(&mut upper)
            .unwrap();
        let mismatch = stream_reply(upper, 7, &request, &outbound, true, &peer);
        assert_eq!(names(mismatch.unwrap_err()), "case_mismatch");
        let mut formerr = Message::response_to(&query, 1232).into_owned();
        formerr.set_rcode(Rcode::FORMERR);
        let validating = Sending {
            edns: true,
            dnssec: true,
            ..plain
        };
        let refused = refused_by(Ok(formerr), validating, &peer);
        assert_eq!(names(refused.unwrap_err()), "edns_refused");
        let spent = Allowance::FULL.after(
            Used::one(UpstreamProtocol::Tls)
                .and(Used::one(UpstreamProtocol::Tls))
                .and(Used::one(UpstreamProtocol::Tls)),
        );
        let address = Sends::within(spent);
        let lost = address.take_resend(UpstreamProtocol::Tls, &peer);
        assert_eq!(names(lost.err().unwrap()), "connection_lost");
        let none = Budget::new(0);
        let resolution = Sends::within(Allowance::FULL).spending(&none);
        let bounded = resolution.take_resend(UpstreamProtocol::Tls, &peer);
        assert_eq!(names(bounded.err().unwrap()), "bounded");
        // A query whose questions alone pass the 65,535 octets of a message cannot be padded.
        let mut huge = query.clone();
        huge.questions = (0..1200)
            .map(|n| Question {
                name: Name::from_text(&format!("{n:0>63}.example.com.")).unwrap(),
                qtype: RecordType::A,
                qclass: Class::IN,
            })
            .collect();
        match padded_query(&huge, &peer) {
            Err(error @ UpstreamError::Unparsable { .. }) => {
                let UpstreamError::Unparsable { address, .. } = &error else {
                    unreachable!("matched above");
                };
                assert_eq!(*address, peer);
                assert_eq!(names(error), "unparsable");
            }
            other => panic!("{:?}", other.map(|body| body.len())),
        }
    }
}

/// The reservation of the first query of each member of a group of the walk.
#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod reservation {
    use super::*;

    /// A reservation takes what the bound has room for, up to what is wanted, at once, and its
    /// drop gives back each query that nothing took. Breaks: take `wanted` whatever is left (the
    /// budget passes its bound). Take none where fewer than `wanted` are left. Give nothing back
    /// at the drop.
    #[test]
    fn a_reservation_takes_what_the_budget_holds() {
        let budget = Budget::new(5);
        budget.add(2);
        let all = budget.reserve(5);
        assert_eq!(all.count(), 3);
        assert_eq!(budget.left(), 0);
        let none = budget.reserve(1);
        assert_eq!(none.count(), 0);
        drop(none);
        assert_eq!(budget.left(), 0);
        drop(all);
        assert_eq!(budget.left(), 3);
    }

    /// A guard of three, of which one `Sends` holds one: the drop of the guard gives back two, and
    /// the drop of the `Sends` with its query unused the third. Breaks: give back the whole count
    /// at the drop of the guard. Take no query from the guard for the `Sends`.
    #[test]
    fn a_guard_gives_back_what_no_sends_took() {
        let budget = Budget::new(10);
        let mut reserved = budget.reserve(3);
        let held = Sends::within(Allowance::FULL)
            .spending(&budget)
            .holding(&mut reserved);
        assert_eq!(reserved.count(), 2);
        assert_eq!(budget.left(), 7);
        drop(reserved);
        assert_eq!(budget.left(), 9);
        drop(held);
        assert_eq!(budget.left(), 10);
    }

    /// The first query of a `Sends` that holds a reserved query takes no more of the budget. A
    /// `Sends` with no reservation is refused where the reservation took the last room. A `Sends`
    /// dropped with its reserved query unused gives it back, and a reserved query taken and
    /// cancelled before it left goes back too. A later query takes from the budget as before.
    /// Breaks: take from the budget for the first query whatever it holds (it is refused). Give
    /// nothing back at the drop of a `Sends` (the budget stays spent).
    #[test]
    fn a_reserved_query_is_the_first_query_and_goes_back_unused() {
        let budget = Budget::new(3);
        let mut reserved = budget.reserve(2);
        let used = Sends::within(Allowance::FULL)
            .spending(&budget)
            .holding(&mut reserved);
        let unused = Sends::within(Allowance::FULL)
            .spending(&budget)
            .holding(&mut reserved);
        drop(reserved);
        let mut first = used
            .take(UpstreamProtocol::Udp, BoundStep::Initial)
            .unwrap();
        first.mark_sent();
        first.done();
        assert_eq!(budget.left(), 1);
        // The query after the first takes the last room, and the next one is refused.
        let second = used.take(UpstreamProtocol::Tcp, BoundStep::Stream).unwrap();
        let plain = Sends::within(Allowance::FULL).spending(&budget);
        assert!(matches!(
            plain.take(UpstreamProtocol::Udp, BoundStep::Initial),
            Err(Ceiling::Resolution)
        ));
        drop(second);
        assert_eq!(budget.left(), 1, "a stream taken and not sent goes back");
        drop(unused);
        assert_eq!(
            budget.left(),
            2,
            "a reservation that nothing used goes back"
        );
        let mut reserved = budget.reserve(1);
        let cancelled = Sends::within(Allowance::FULL)
            .spending(&budget)
            .holding(&mut reserved);
        let permit = cancelled
            .take(UpstreamProtocol::Udp, BoundStep::Initial)
            .unwrap();
        assert_eq!(budget.left(), 1);
        drop(permit);
        drop(cancelled);
        drop(reserved);
        assert_eq!(
            budget.left(),
            2,
            "a reserved query cancelled before it left goes back once"
        );
    }

    /// A `Sends` that holds a reserved query, whose first take the allowance refuses, keeps its
    /// reserved query: the budget does not move at the refusal, and the drop gives back exactly
    /// one. Break: use the reserved query before the check of the allowance (it is lost, and the
    /// drop gives back nothing).
    #[test]
    fn a_refused_first_take_keeps_its_reserved_query() {
        let budget = Budget::new(5);
        let mut reserved = budget.reserve(1);
        // An address with no datagram left for the question.
        let mut spent = Allowance::FULL;
        while spent.left(UpstreamProtocol::Udp) > 0 {
            spent = spent.after(Used::one(UpstreamProtocol::Udp));
        }
        let refused = Sends::within(spent)
            .spending(&budget)
            .holding(&mut reserved);
        drop(reserved);
        assert_eq!(budget.left(), 4);
        assert!(matches!(
            refused.take(UpstreamProtocol::Udp, BoundStep::Initial),
            Err(Ceiling::Address)
        ));
        assert_eq!(budget.left(), 4);
        drop(refused);
        assert_eq!(budget.left(), 5);
    }
}
