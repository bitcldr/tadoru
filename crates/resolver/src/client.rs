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
    /// A datagram came that was dropped, as it did not parse or did not fit the question, which
    /// [`Sends::dropped`] reports.
    dropped: AtomicBool,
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
            dropped: AtomicBool::new(false),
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

    /// Whether a datagram came to a query of the exchange and was dropped. It is no reply, and
    /// [`Exchange::replied`] does not say it.
    pub(crate) fn dropped(&self) -> bool {
        self.dropped.load(Ordering::Relaxed)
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
    /// A datagram came to this query and was dropped.
    fn mark_dropped(&mut self) {
        self.sends.dropped.store(true, Ordering::Relaxed);
    }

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
                            permit.mark_dropped();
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

/// The seconds since 1970 of the wall clock, which TSIG reads: it has no other clock.
pub(crate) fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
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
mod tests;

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
