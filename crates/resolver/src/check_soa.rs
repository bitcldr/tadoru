//! The SOA check of a secondary: one question for the SOA of the apex of a zone to one primary,
//! with the checks that make its answer a serial that the secondary can trust as far as a query
//! over plain DNS allows.
//!
//! The check is a method of its own, not a kind of `exchange`, as the NOTIFY round is. It needs
//! the source rule of a NOTIFY, with no fall back, because a primary can allow a secondary by its
//! address. It needs EDNS EXPIRE on its query (RFC 7314 section 4), which no other query sends.
//! And it needs the answer of the primary itself: NOERROR with AA set, never a referral or a cached
//! answer. It shares the rule of the ports and the socket budget of every query.
//!
//! The query goes over UDP, with RD clear, on a connected socket with a random port and a random
//! ID, so the system drops each datagram from another address or port (RFC 5452 section 9.1).
//! A datagram that is not the reply to the query, or that does not read, is dropped and the wait
//! goes on. A query with no reply is sent again, on a new socket with a new ID, three times at
//! most. An error that the socket reports while it waits, such as one that ICMP brought, ends
//! neither the check nor the send: a forger who knows the port can send one too, and the true reply
//! can still come. A reply with TC set asks again over TCP, through
//! [`connect_exact`]. A FORMERR or a NOTIMP to the query with an OPT record asks once more with
//! none (RFC 6891 section 6.2.2).
//!
//! A secondary that names a TSIG key for its primaries signs each query with it, and takes only a
//! reply whose record checks (RFC 8945 section 5.4). A reply that does not is dropped, as a forged
//! one is, and the check keeps the first fault for its failure.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use dns_proto::tsig::TsigFault;
use dns_proto::{
    Class, Edns, Expire, Header, Message, Name, ProtoError, Question, RData, Rcode, RecordType,
    Serial, Soa,
};
use tadoru_core::tsig::{Asked as TsigAsked, ReplyFault};
use tadoru_core::{Destination, TsigKey};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::time::Instant;

use crate::case::{Read, matches, read_reply};
use crate::client::{
    MAX_DATAGRAM, UpstreamClient, bind_exact, socket_error, transaction_id, unix_now,
};
use crate::connect_exact::connect_exact;
use crate::error::UpstreamError;
use crate::gate::{Gate, Gated};
use crate::request::{Recursion, Request, Sending};
use crate::telemetry;

/// How long one send waits for its reply, as one question of the refresh of a learned stub.
pub(crate) const CHECK_WAIT: Duration = Duration::from_secs(2);

/// How many times one query goes out where it gets no reply: the first send and two more.
const CHECK_TRIES: usize = 3;

/// How many errors one send reads from its socket and waits on. One more ends the send, so an error
/// of this machine that comes again at each read cannot spin the wait.
const MOST_ERRORS: usize = 8;

/// The answer of a primary to the SOA check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Checked {
    soa: Soa<'static>,
    expire: Option<u32>,
    edns: bool,
}

impl Checked {
    /// The SOA of the apex, as the answer section holds it.
    pub fn soa(&self) -> &Soa<'static> {
        &self.soa
    }

    /// The serial of [`Self::soa`].
    pub fn serial(&self) -> Serial {
        self.soa.serial
    }

    /// The seconds of EDNS EXPIRE, where the answer carried the option with four octets. The RFC
    /// defines no other length, and this server reads one as no option, so the timer follows the
    /// SOA.
    pub fn expire(&self) -> Option<u32> {
        self.expire
    }

    /// Whether the query that got this answer carried an OPT record. False after a FORMERR or a
    /// NOTIMP to one, so a transfer of the same try sends none either.
    pub fn edns(&self) -> bool {
        self.edns
    }
}

/// Why an SOA check found no serial of the primary.
#[derive(Debug, thiserror::Error)]
pub enum CheckFailed {
    /// The query did not go out, or its stream failed: no source address of the family of the
    /// primary, no socket left in the budget, a socket that failed or was refused, or a
    /// connection or an answer over TCP that did not come in time.
    #[error(transparent)]
    Socket(UpstreamError),
    /// No reply over UDP to any send before the deadline. `unreachable` counts the errors that the
    /// sockets reported, such as an ICMP error that says the primary cannot be reached. `dropped`
    /// counts the datagrams that came back and were not the reply, such as a forged one or one
    /// that did not read.
    #[error(
        "{primary} gave no answer to the SOA query, sent {sends} times. Errors that the system \
         reported, such as an unreachable primary: {unreachable}. Datagrams that came back and \
         were not the answer: {dropped}"
    )]
    Unanswered {
        primary: SocketAddr,
        sends: usize,
        unreachable: usize,
        dropped: usize,
    },
    /// An answer with a code other than NOERROR. A FORMERR or a NOTIMP to the query with an OPT
    /// record is this too, where the query with none then got no answer.
    #[error("{primary} answered the SOA query with {rcode}")]
    Code { primary: SocketAddr, rcode: Rcode },
    /// An answer with AA clear: the primary does not serve the zone.
    #[error("{primary} answered the SOA query without authority for the zone")]
    NotAuthoritative { primary: SocketAddr },
    /// An answer whose answer section does not hold exactly one SOA record of the apex in class
    /// IN.
    #[error("{primary} answered the SOA query with {count} SOA records of the apex, not one")]
    SoaCount { primary: SocketAddr, count: usize },
    /// A message over TCP that is not the answer to the query: another ID or another question.
    #[error("{primary} sent a message over TCP that does not answer the SOA query")]
    StreamMismatch { primary: SocketAddr },
    /// The answer over TCP to the query, which does not read.
    #[error("{primary} sent an answer over TCP that does not read: {source}")]
    StreamUnreadable {
        primary: SocketAddr,
        source: dns_proto::ProtoError,
    },
    /// An answer over TCP with TC set, which a stream has no reason to set (RFC 7766 section 8).
    #[error("{primary} set TC in its answer over TCP")]
    TruncatedOverStream { primary: SocketAddr },
    /// No reply whose TSIG record checked against its query, where the check has a key. `fault`
    /// is the first reply that the check dropped: one with no record, of another key, with a MAC
    /// that does not match or a time out of its Fudge, or a TSIG error of the primary.
    #[error("{primary} answered the SOA query without a valid TSIG signature: {fault}")]
    Tsig {
        primary: SocketAddr,
        fault: ReplyFault,
    },
    /// The gate of the check failed right before a TCP connect or at a poll of a socket, so
    /// nothing more went to `primary` ([`crate::gate`]).
    #[error("{primary}: {}", crate::gate::Withdrawn)]
    Withdrawn { primary: SocketAddr },
}

/// What one query, over UDP and over TCP after TC, came back with: an answer to judge, or the
/// end of the check.
type Asked = Result<Message<'static>, CheckFailed>;

/// The TSIG side of one check: the key that signs each query, the clock of TSIG, and the first
/// reply that the check of its record dropped. A check with no key signs nothing and checks
/// nothing.
struct Signing<'k> {
    key: Option<&'k Arc<TsigKey>>,
    clock: fn() -> u64,
    first: FirstFault,
    /// The gate of each send and each read of the check.
    gate: Gate<'k>,
}

/// The first fault of a reply that the check of its record dropped, shared by each transport of a
/// check: the reads of a send over UDP and its probe over TCP keep the fault in the same cell as
/// they meet it. So the fault that came first counts, and a probe that its send drops at its
/// deadline still leaves its fault.
#[derive(Clone, Default)]
struct FirstFault(Arc<std::sync::Mutex<Option<ReplyFault>>>);

impl FirstFault {
    fn held(&self) -> std::sync::MutexGuard<'_, Option<ReplyFault>> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Keep `fault` where no fault came before it.
    fn keep(&self, fault: ReplyFault) {
        self.held().get_or_insert(fault);
    }

    fn take(&self) -> Option<ReplyFault> {
        self.held().take()
    }

    fn is_none(&self) -> bool {
        self.held().is_none()
    }
}

impl Signing<'_> {
    /// Sign the query `wire` to `primary` where the check has a key. Each query has an ID of its
    /// own, so each has a signature of its own. A query that the key cannot sign ends the check
    /// with nothing sent, as a query that does not write does.
    fn sign(
        &self,
        wire: &mut Vec<u8>,
        primary: SocketAddr,
    ) -> Result<Option<TsigAsked>, CheckFailed> {
        let Some(key) = self.key else {
            return Ok(None);
        };
        TsigAsked::sign(wire, Arc::clone(key), (self.clock)())
            .map(Some)
            .map_err(|source| unwritten(primary, source))
    }

    /// The reply `bytes` to the query of `asked`, without its TSIG record, where the record checks.
    /// A fault counts, and the check keeps the first.
    fn check(&mut self, asked: &TsigAsked, bytes: &[u8]) -> Option<Vec<u8>> {
        match asked.check_reply(bytes, (self.clock)()) {
            Ok(octets) => {
                telemetry::count_tsig_reply(None);
                Some(octets)
            }
            Err(fault) => {
                telemetry::count_tsig_reply(Some(&fault));
                self.first.keep(fault);
                None
            }
        }
    }

    /// The failure of a check that took no reply: the first fault of a reply that the check of its
    /// record dropped, where there is one, so a forger who answers first, a close, a wait that ends
    /// and a stream that does not match do not hide it. A query that was not written or not signed
    /// stays what it is: this server failed there.
    fn failed(&mut self, primary: SocketAddr, failed: CheckFailed) -> CheckFailed {
        match (self.first.take(), failed) {
            (_, failed @ CheckFailed::Socket(UpstreamError::Unparsable { .. })) => failed,
            (_, failed @ CheckFailed::Withdrawn { .. }) => failed,
            (Some(fault), _) => CheckFailed::Tsig { primary, fault },
            (None, failed) => failed,
        }
    }
}

/// A query that did not write, or that its key could not sign.
fn unwritten(primary: SocketAddr, source: dns_proto::ProtoError) -> CheckFailed {
    CheckFailed::Socket(UpstreamError::Unparsable {
        address: Destination::Address(primary),
        source,
    })
}

/// Whether `bytes`, the reply to a query, was cut inside a record: TC is set, and the walk of its
/// records ended inside one. Its TSIG record cannot be read, so nothing checks it.
fn cut(bytes: &[u8], fault: &ReplyFault) -> bool {
    matches!(
        fault,
        ReplyFault::Malformed(TsigFault::Malformed(ProtoError::UnexpectedEnd { .. }))
    ) && Header::parse(bytes).is_ok_and(|header| header.flags.truncated())
}

impl UpstreamClient {
    /// The SOA of `apex` at `primary`, over UDP with RD clear and EDNS EXPIRE, and over TCP after
    /// an answer with TC set, each query signed by `key` where there is one.
    ///
    /// The source follows the source rule of a NOTIFY: the system picks it where this client names
    /// no source, else the first source of the family of `primary`, and a client with none of that
    /// family sends nothing. The check needs NOERROR, AA set, the question of the query, and one
    /// SOA record of the apex in the answer section. Each send waits two seconds at most, and the
    /// whole check never waits past `until`.
    ///
    /// With a key, a reply must carry a TSIG record that checks against its query (RFC 8945 section
    /// 5.4). A reply that does not is dropped, and the wait goes on, so a forged reply cannot end
    /// the check. A check that takes no reply fails with the first such fault.
    pub async fn check_soa(
        &self,
        primary: SocketAddr,
        apex: &Name<'_>,
        key: Option<&Arc<TsigKey>>,
        until: Instant,
    ) -> Result<Checked, CheckFailed> {
        self.check_soa_while(primary, apex, key, until, crate::gate::OPEN)
            .await
    }

    /// [`Self::check_soa`], where `gate` is asked at each poll of each socket of the check, before
    /// anything goes out or comes in, and right before each TCP connect. A gate that fails ends the
    /// check with [`CheckFailed::Withdrawn`]: the first datagram, each send again, the connect and
    /// the query over TCP after TC or a reply cut inside a record, and the query with no OPT record
    /// each pass it.
    pub async fn check_soa_while(
        &self,
        primary: SocketAddr,
        apex: &Name<'_>,
        key: Option<&Arc<TsigKey>>,
        until: Instant,
        gate: Gate<'_>,
    ) -> Result<Checked, CheckFailed> {
        self.check_soa_gated(primary, apex, key, until, (CHECK_WAIT, unix_now), gate)
            .await
    }

    /// [`Self::check_soa`] with no key, where each send and the answer over TCP wait `wait`.
    #[cfg(test)]
    pub(crate) async fn check_soa_waiting(
        &self,
        primary: SocketAddr,
        apex: &Name<'_>,
        until: Instant,
        wait: Duration,
    ) -> Result<Checked, CheckFailed> {
        self.check_soa_at(primary, apex, None, until, wait, unix_now)
            .await
    }

    /// [`Self::check_soa_waiting`] with `gate`.
    #[cfg(test)]
    pub(crate) async fn check_soa_gated_waiting(
        &self,
        primary: SocketAddr,
        apex: &Name<'_>,
        until: Instant,
        wait: Duration,
        gate: Gate<'_>,
    ) -> Result<Checked, CheckFailed> {
        self.check_soa_gated(primary, apex, None, until, (wait, unix_now), gate)
            .await
    }

    /// [`Self::check_soa`], where each send and the answer over TCP wait `wait`, and `clock` is the
    /// wall clock of TSIG in seconds since 1970.
    #[cfg(test)]
    pub(crate) async fn check_soa_at(
        &self,
        primary: SocketAddr,
        apex: &Name<'_>,
        key: Option<&Arc<TsigKey>>,
        until: Instant,
        wait: Duration,
        clock: fn() -> u64,
    ) -> Result<Checked, CheckFailed> {
        self.check_soa_gated(primary, apex, key, until, (wait, clock), crate::gate::OPEN)
            .await
    }

    /// [`Self::check_soa_while`], where `(wait, clock)` are the wait of each send and the
    /// wall clock of TSIG.
    async fn check_soa_gated(
        &self,
        primary: SocketAddr,
        apex: &Name<'_>,
        key: Option<&Arc<TsigKey>>,
        until: Instant,
        (wait, clock): (Duration, fn() -> u64),
        gate: Gate<'_>,
    ) -> Result<Checked, CheckFailed> {
        let request = Request::new(Question {
            name: apex.clone().into_owned(),
            qtype: RecordType::SOA,
            qclass: Class::IN,
        });
        let mut signing = Signing {
            key,
            clock,
            first: FirstFault::default(),
            gate,
        };
        let mut edns = true;
        // The code of the answer to the query with an OPT record, once the query with none goes
        // out. Where that query gets no answer, the code is all that the primary said.
        let mut refused = None;
        loop {
            let asked = self
                .ask_soa(primary, &request, edns, until, wait, &mut signing)
                .await;
            let reply = match (asked, refused) {
                (Ok(reply), _) => reply,
                (Err(CheckFailed::Unanswered { .. }), Some(rcode)) if signing.first.is_none() => {
                    return Err(CheckFailed::Code { primary, rcode });
                }
                (Err(failed), _) => return Err(signing.failed(primary, failed)),
            };
            if edns && matches!(reply.rcode(), Rcode::FORMERR | Rcode::NOTIMP) {
                refused = Some(reply.rcode());
                edns = false;
                continue;
            }
            return judged(&reply, primary, &request.question.name, edns);
        }
    }

    /// One query over UDP, sent again where no reply comes, and over TCP where the reply set TC.
    async fn ask_soa(
        &self,
        primary: SocketAddr,
        request: &Request<'_>,
        edns: bool,
        until: Instant,
        wait: Duration,
        signing: &mut Signing<'_>,
    ) -> Asked {
        let mut sends = 0;
        let mut unreachable = 0;
        let mut dropped = 0;
        while sends < CHECK_TRIES && Instant::now() < until {
            let id = query_id(primary);
            let mut wire = query(request, id, edns, self.payload_size(), primary)?;
            let asked = signing.sign(&mut wire, primary)?;
            sends += 1;
            let send = OneSend {
                id,
                wire: &wire,
                asked: asked.as_ref(),
                deadline: until.min(Instant::now() + wait),
                edns,
                wait,
            };
            match self.send_datagram(primary, request, send, signing).await? {
                Datagram::Reply(reply) if reply.flags.truncated() => {
                    return self
                        .ask_over_tcp(primary, request, edns, until, wait, signing)
                        .await;
                }
                Datagram::Reply(reply) => return Ok(reply),
                Datagram::Truncated => {
                    return self
                        .ask_over_tcp(primary, request, edns, until, wait, signing)
                        .await;
                }
                Datagram::None {
                    dropped: more,
                    errors,
                }
                | Datagram::Unreachable {
                    dropped: more,
                    errors,
                } => {
                    unreachable += errors;
                    dropped += more;
                }
            }
        }
        Err(CheckFailed::Unanswered {
            primary,
            sends,
            unreachable,
            dropped,
        })
    }

    /// One datagram to `primary` on a socket of its own, and the wait for its reply until the
    /// deadline of `send`.
    ///
    /// With a key, a datagram that matches the query by its header and its question goes to the
    /// check of its TSIG record on the octets as they came, before [`read_reply`] puts the case
    /// of the question back. A reply cut inside a record cannot be checked, so it asks over TCP
    /// within the deadline of this send. A forger can send one too, so where that answer fails,
    /// the socket waits on to its deadline for the true reply.
    async fn send_datagram(
        &self,
        primary: SocketAddr,
        request: &Request<'_>,
        send: OneSend<'_>,
        signing: &mut Signing<'_>,
    ) -> Result<Datagram, CheckFailed> {
        let peer = Destination::Address(primary);
        let failed = |error| CheckFailed::Socket(socket_error(&peer, error));
        let _place = self.budget().acquire().map_err(CheckFailed::Socket)?;
        let socket = bind_exact(primary, self.local())
            .await
            .map_err(CheckFailed::Socket)?;
        socket.connect(primary).await.map_err(failed)?;
        match send_datagram_on(&socket, send.wire, primary, signing.gate).await {
            Ok(_) => {}
            Err(error) if crate::gate::is_withdrawn(&error) => {
                return Err(CheckFailed::Withdrawn { primary });
            }
            Err(error) if unreachable(&error) => {
                return Ok(Datagram::Unreachable {
                    dropped: 0,
                    errors: 1,
                });
            }
            Err(error) => return Err(failed(error)),
        }
        let sleep = tokio::time::sleep_until(send.deadline);
        tokio::pin!(sleep);
        let mut buffer = vec![0u8; MAX_DATAGRAM];
        let mut dropped = 0;
        let mut errors = 0;
        let name = &request.question.name;
        // The one probe over TCP of a send, after a reply cut inside a record, which runs beside
        // the reads of the socket. Its check shares the cell of the first fault of the check.
        let mut probe: Option<Probe<'_>> = None;
        let mut probed = false;
        loop {
            tokio::select! {
                () = &mut sleep => return Ok(Datagram::None { dropped, errors }),
                ended = async {
                    match probe.as_mut() {
                        Some(probe) => probe.await,
                        None => std::future::pending().await,
                    }
                }, if probe.is_some() => {
                    probe = None;
                    match ended {
                        Ok(reply) => return Ok(Datagram::Reply(reply)),
                        Err(failed @ CheckFailed::Socket(UpstreamError::Unparsable { .. })) => {
                            return Err(failed);
                        }
                        // A gate that failed ends the check: a later datagram of the socket must
                        // not end it with a reply.
                        Err(failed @ CheckFailed::Withdrawn { .. }) => return Err(failed),
                        // The socket of the send waits on for the true reply.
                        Err(_) => {}
                    }
                }
                read = read_datagram(&socket, &mut buffer, primary) => {
                    // An error of the socket ends neither the check nor this send. The system
                    // reports each ICMP error that reaches a connected socket, and anybody who
                    // knows the port can forge one, of any type. Linux clears the error once it is
                    // read, so a true reply that already came is read next.
                    let Ok(len) = read else {
                        errors += 1;
                        if errors > MOST_ERRORS {
                            return Ok(Datagram::Unreachable { dropped, errors });
                        }
                        continue;
                    };
                    let Some(asked) = send.asked else {
                        match read_reply(&mut buffer[..len], send.id, &request.question, name, false) {
                            Read::Reply(reply) => return Ok(Datagram::Reply(reply)),
                            // The reply to the query, cut where it did not fit and so cut inside a
                            // record. Its header says TC, and the stream holds the whole answer.
                            Read::Unparsable(_) if truncated(&buffer[..len]) => {
                                return Ok(Datagram::Truncated);
                            }
                            // Not the reply to this query, or one that does not read. A forger has
                            // to be right, not only fast, so the wait goes on to its deadline.
                            Read::NotOurs | Read::Unparsable(_) | Read::CaseMismatch => dropped += 1,
                        }
                        continue;
                    };
                    let bytes = &buffer[..len];
                    if !matches(bytes, send.id, &request.question, name) {
                        dropped += 1;
                        continue;
                    }
                    let fault = match asked.check_reply(bytes, (signing.clock)()) {
                        Ok(mut octets) => {
                            telemetry::count_tsig_reply(None);
                            match read_reply(&mut octets, send.id, &request.question, name, false) {
                                Read::Reply(reply) => return Ok(Datagram::Reply(reply)),
                                Read::Unparsable(_) if truncated(&octets) => {
                                    return Ok(Datagram::Truncated);
                                }
                                Read::NotOurs | Read::Unparsable(_) | Read::CaseMismatch => {
                                    dropped += 1;
                                }
                            }
                            continue;
                        }
                        Err(fault) => fault,
                    };
                    if !cut(bytes, &fault) {
                        telemetry::count_tsig_reply(Some(&fault));
                        signing.first.keep(fault);
                        dropped += 1;
                        continue;
                    }
                    // One probe for each send, within its deadline, its connect included. A second cut
                    // reply, which a forger can send at once, starts none.
                    dropped += 1;
                    if probed {
                        continue;
                    }
                    probed = true;
                    // The probe keeps its faults in the cell of the check, as it meets them.
                    let mut own = Signing {
                        key: signing.key,
                        clock: signing.clock,
                        first: signing.first.clone(),
                        gate: signing.gate,
                    };
                    let (edns, deadline, wait) = (send.edns, send.deadline, send.wait);
                    probe = Some(Box::pin(async move {
                        self.ask_over_tcp(primary, request, edns, deadline, wait, &mut own)
                            .await
                    }));
                }
            }
        }
    }

    /// The query again over TCP, from the same source by the rule of [`connect_exact`], with a
    /// new ID. The one message that comes back is the answer: a stream carries one reply from one
    /// peer, so a message that does not match fails the check rather than waits for another.
    ///
    /// With a key, a message whose TSIG record does not check is dropped, and the stream is read
    /// on to the end of the wait for a message that checks. A close or the end of the wait then
    /// fails the check, and the check keeps the fault.
    async fn ask_over_tcp(
        &self,
        primary: SocketAddr,
        request: &Request<'_>,
        edns: bool,
        until: Instant,
        wait: Duration,
        signing: &mut Signing<'_>,
    ) -> Asked {
        let peer = Destination::Address(primary);
        let failed = |error: std::io::Error| match crate::gate::is_withdrawn(&error) {
            true => CheckFailed::Withdrawn { primary },
            false => CheckFailed::Socket(socket_error(&peer, error)),
        };
        let id = query_id(primary);
        let mut body = query(request, id, edns, self.payload_size(), primary)?;
        let asked = signing.sign(&mut body, primary)?;
        let Ok(length) = u16::try_from(body.len()) else {
            return Err(unwritten(
                primary,
                dns_proto::ProtoError::MessageTooLong { len: body.len() },
            ));
        };
        let _place = self.budget().acquire().map_err(CheckFailed::Socket)?;
        // The gate right before the connect, so a check whose gate failed during its part over
        // UDP makes no TCP connect: the retry after TC and the probe of a cut reply both come here.
        if !(signing.gate)() {
            return Err(CheckFailed::Withdrawn { primary });
        }
        let stream = connect_exact(primary, self.local(), until)
            .await
            .map_err(CheckFailed::Socket)?;
        // Each poll of the stream asks the gate, from the first octet of the query on.
        let mut stream = Gated::new(stream, signing.gate);
        let deadline = until.min(Instant::now() + wait);
        let timed_out = || {
            CheckFailed::Socket(UpstreamError::TimedOut {
                address: peer.clone(),
            })
        };
        let mut framed = Vec::with_capacity(body.len() + 2);
        framed.extend_from_slice(&length.to_be_bytes());
        framed.extend_from_slice(&body);
        match tokio::time::timeout_at(deadline, stream.write_all(&framed)).await {
            Ok(Ok(())) => {}
            Ok(Err(error)) => return Err(failed(error)),
            Err(_) => return Err(timed_out()),
        }
        let name = &request.question.name;
        loop {
            let mut bytes = match tokio::time::timeout_at(deadline, next_frame(&mut stream)).await {
                Ok(Ok(bytes)) => bytes,
                Ok(Err(error)) => return Err(failed(error)),
                Err(_) => return Err(timed_out()),
            };
            if let Some(asked) = &asked {
                if !matches(&bytes, id, &request.question, name) {
                    return Err(CheckFailed::StreamMismatch { primary });
                }
                let Some(octets) = signing.check(asked, &bytes) else {
                    continue;
                };
                bytes = octets;
            }
            let reply = match read_reply(&mut bytes, id, &request.question, name, false) {
                Read::Reply(reply) => reply,
                Read::Unparsable(source) => {
                    return Err(CheckFailed::StreamUnreadable { primary, source });
                }
                Read::NotOurs | Read::CaseMismatch => {
                    return Err(CheckFailed::StreamMismatch { primary });
                }
            };
            if reply.flags.truncated() {
                return Err(CheckFailed::TruncatedOverStream { primary });
            }
            return Ok(reply);
        }
    }
}

/// One send of a query over UDP: its ID, its octets, its signature where it has one, the end of
/// its wait, and what a query over TCP after it needs.
struct OneSend<'a> {
    id: u16,
    wire: &'a [u8],
    asked: Option<&'a TsigAsked>,
    deadline: Instant,
    edns: bool,
    wait: Duration,
}

/// The probe over TCP of one send: what the query over TCP came back with. It keeps each fault of
/// a frame that its check dropped in the cell of the check ([`FirstFault`]).
type Probe<'a> = std::pin::Pin<Box<dyn std::future::Future<Output = Asked> + Send + 'a>>;

/// Whether the header of `bytes` sets TC.
fn truncated(bytes: &[u8]) -> bool {
    Header::parse(bytes).is_ok_and(|header| header.flags.truncated())
}

/// The next message of `stream`, after its length of two octets.
async fn next_frame<S: AsyncRead + Unpin>(stream: &mut S) -> std::io::Result<Vec<u8>> {
    let mut prefix = [0u8; 2];
    stream.read_exact(&mut prefix).await?;
    let mut message = vec![0u8; usize::from(u16::from_be_bytes(prefix))];
    stream.read_exact(&mut message).await?;
    Ok(message)
}

/// The ID of the next query to `primary`: random, or the next of the IDs that a test set.
fn query_id(primary: SocketAddr) -> u16 {
    #[cfg(test)]
    if let Some(id) = hooks::next_id(primary) {
        return id;
    }
    #[cfg(not(test))]
    let _ = primary;
    transaction_id()
}

/// What one datagram socket heard before its deadline.
enum Datagram {
    /// The reply to the query.
    Reply(Message<'static>),
    /// The reply to the query, with TC set, that does not read because it was cut.
    Truncated,
    /// No reply by the deadline. `dropped` datagrams came that were not the reply, and the socket
    /// reported `errors` errors.
    None { dropped: usize, errors: usize },
    /// The send ended before its deadline: the send failed with an error that says the primary
    /// cannot be reached, or the socket reported more than [`MOST_ERRORS`] errors.
    Unreachable { dropped: usize, errors: usize },
}

/// The send of `wire` on `socket`, with `gate` asked at each poll, or the error that it reports.
async fn send_datagram_on(
    socket: &tokio::net::UdpSocket,
    wire: &[u8],
    primary: SocketAddr,
    gate: Gate<'_>,
) -> std::io::Result<usize> {
    let sent = crate::gate::send(socket, wire, gate).await;
    #[cfg(test)]
    if let Some(error) = hooks::send_error(primary) {
        return Err(error);
    }
    #[cfg(not(test))]
    let _ = primary;
    sent
}

/// The next datagram of `socket`, or the error that it reports. A read sends nothing, so it asks no
/// gate: the next send asks it.
async fn read_datagram(
    socket: &tokio::net::UdpSocket,
    buffer: &mut [u8],
    primary: SocketAddr,
) -> std::io::Result<usize> {
    #[cfg(test)]
    if let Some(error) = hooks::read_error(primary) {
        return Err(error);
    }
    #[cfg(not(test))]
    let _ = primary;
    socket.recv(buffer).await
}

/// Whether a send failed with an error that says the primary cannot be reached, so the send ends
/// and the next goes out. On Linux, a connected socket reports each hard error of ICMP that came
/// for an earlier datagram. Besides port, host and network unreachable and a filter that refused
/// the datagram, these are the errors that the standard library leaves without a kind: a parameter
/// problem (`EPROTO`), a fragment that was needed (`EMSGSIZE`), a protocol that the host lacks
/// (`ENOPROTOOPT`), a host that is down (`EHOSTDOWN`) and a host on no network (`ENONET`).
///
/// The NOTIFY round ends at the four errors that have a kind, where this check never ends at one.
/// A NOTIFY that ends early costs a secondary one notice, which its refresh makes up for. A check
/// that ends early fails, and a run of failed checks expires the copy, so a forged error must cost
/// a check no more than one send.
fn unreachable(error: &std::io::Error) -> bool {
    use std::io::ErrorKind;
    #[cfg(target_os = "linux")]
    const UNKINDED: [i32; 5] = [71, 90, 92, 112, 64];
    #[cfg(not(target_os = "linux"))]
    const UNKINDED: [i32; 0] = [];
    matches!(
        error.kind(),
        ErrorKind::ConnectionRefused
            | ErrorKind::HostUnreachable
            | ErrorKind::NetworkUnreachable
            | ErrorKind::PermissionDenied
    ) || error
        .raw_os_error()
        .is_some_and(|code| UNKINDED.contains(&code))
}

/// Errors that a test makes the sends and the reads of a check fail with, for the primary that the
/// test names. Keyed by the primary, so a test that runs beside it takes none. A new set for an
/// address replaces the set before it, so a port that the system gives again finds no set of an
/// earlier test.
#[cfg(test)]
pub(crate) mod hooks {
    use std::collections::{HashMap, VecDeque};
    use std::net::SocketAddr;
    use std::sync::Mutex;

    /// The errors that are left for each primary.
    type Errors = Mutex<Option<HashMap<SocketAddr, VecDeque<i32>>>>;

    static READS: Errors = Mutex::new(None);
    static SENDS: Errors = Mutex::new(None);
    static IDS: Errors = Mutex::new(None);

    /// Make the next queries of a check of `primary` carry the IDs `ids`, in order, in place of
    /// random ones.
    pub(crate) fn set_ids(primary: SocketAddr, ids: &[u16]) {
        let codes: Vec<i32> = ids.iter().map(|&id| i32::from(id)).collect();
        set(&IDS, primary, &codes);
    }

    /// The next ID that a test set for a query of a check of `primary`.
    pub(crate) fn next_id(primary: SocketAddr) -> Option<u16> {
        let mut ids = IDS.lock().ok()?;
        let left = ids.as_mut()?.get_mut(&primary)?;
        left.pop_front().and_then(|id| u16::try_from(id).ok())
    }

    /// Make the next reads of a check of `primary` fail with the errors of the system `codes`, one
    /// read each, in order, before the read of the socket.
    pub(crate) fn fail_reads(primary: SocketAddr, codes: &[i32]) {
        set(&READS, primary, codes);
    }

    /// Make the next sends of a check of `primary` fail with the errors of the system `codes`, one
    /// send each, in order. The datagram still goes out, and the error comes after it, as the
    /// system reports an error that ICMP brought for an earlier datagram.
    pub(crate) fn fail_sends(primary: SocketAddr, codes: &[i32]) {
        set(&SENDS, primary, codes);
    }

    /// The next error that a test set for a read of a check of `primary`.
    pub(crate) fn read_error(primary: SocketAddr) -> Option<std::io::Error> {
        next(&READS, primary)
    }

    /// The next error that a test set for a send of a check of `primary`.
    pub(crate) fn send_error(primary: SocketAddr) -> Option<std::io::Error> {
        next(&SENDS, primary)
    }

    fn set(errors: &Errors, primary: SocketAddr, codes: &[i32]) {
        if let Ok(mut errors) = errors.lock() {
            errors
                .get_or_insert_with(HashMap::new)
                .insert(primary, codes.iter().copied().collect());
        }
    }

    fn next(errors: &Errors, primary: SocketAddr) -> Option<std::io::Error> {
        let mut errors = errors.lock().ok()?;
        let codes = errors.as_mut()?.get_mut(&primary)?;
        codes.pop_front().map(std::io::Error::from_raw_os_error)
    }
}

/// The octets of the query: the question with RD clear and CD clear, and where `edns` is set an
/// OPT record of `payload_size` with DO clear and EDNS EXPIRE with no data.
fn query(
    request: &Request<'_>,
    id: u16,
    edns: bool,
    payload_size: u16,
    primary: SocketAddr,
) -> Result<Vec<u8>, CheckFailed> {
    let mut query = request.to_query(
        id,
        Sending {
            payload_size,
            edns,
            dnssec: false,
            recursion: Recursion::Clear,
        },
    );
    query.edns = query
        .edns
        .map(|record: Edns<'_>| record.with_expire(Some(Expire::Asked)));
    let mut wire = Vec::new();
    query
        .write(&mut wire)
        .map_err(|source| unwritten(primary, source))?;
    Ok(wire)
}

/// The answer of `primary` as a [`Checked`], or why it is none.
pub(crate) fn judged(
    reply: &Message<'_>,
    primary: SocketAddr,
    apex: &Name<'_>,
    edns: bool,
) -> Result<Checked, CheckFailed> {
    if reply.rcode() != Rcode::NOERROR {
        return Err(CheckFailed::Code {
            primary,
            rcode: reply.rcode(),
        });
    }
    if !reply.flags.authoritative() {
        return Err(CheckFailed::NotAuthoritative { primary });
    }
    let soas: Vec<&Soa<'_>> = reply
        .answers
        .iter()
        .filter_map(|record| match &record.rdata {
            RData::Soa(soa) if record.class == Class::IN && record.name == *apex => Some(soa),
            _ => None,
        })
        .collect();
    let [soa] = soas.as_slice() else {
        return Err(CheckFailed::SoaCount {
            primary,
            count: soas.len(),
        });
    };
    // RFC 7314 section 4 reads the option of an answer to a query that asked for it. A query with
    // no OPT record asked for nothing, so an option in its answer counts for nothing.
    let expire = match reply.edns.as_ref().and_then(Edns::expire) {
        Some(Expire::Seconds(seconds)) if edns => Some(seconds),
        _ => None,
    };
    Ok(Checked {
        soa: (*soa).clone().into_owned(),
        expire,
        edns,
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
