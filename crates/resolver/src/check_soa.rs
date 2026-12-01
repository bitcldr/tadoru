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

use std::net::SocketAddr;
use std::time::Duration;

use dns_proto::{
    Class, Edns, Expire, Header, Message, Name, Question, RData, Rcode, RecordType, Serial, Soa,
};
use tadoru_core::Destination;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::Instant;

use crate::case::{Read, read_reply};
use crate::client::{MAX_DATAGRAM, UpstreamClient, bind_exact, socket_error, transaction_id};
use crate::connect_exact::connect_exact;
use crate::error::UpstreamError;
use crate::request::{Recursion, Request, Sending};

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
}

/// What one query, over UDP and over TCP after TC, came back with: an answer to judge, or the
/// end of the check.
type Asked = Result<Message<'static>, CheckFailed>;

impl UpstreamClient {
    /// The SOA of `apex` at `primary`, over UDP with RD clear and EDNS EXPIRE, and over TCP after
    /// an answer with TC set.
    ///
    /// The source follows the source rule of a NOTIFY: the system picks it where this client names
    /// no source, else the first source of the family of `primary`, and a client with none of that
    /// family sends nothing. The check needs NOERROR, AA set, the question of the query, and one
    /// SOA record of the apex in the answer section. Each send waits two seconds at most, and the
    /// whole check never waits past `until`.
    pub async fn check_soa(
        &self,
        primary: SocketAddr,
        apex: &Name<'_>,
        until: Instant,
    ) -> Result<Checked, CheckFailed> {
        self.check_soa_waiting(primary, apex, until, CHECK_WAIT)
            .await
    }

    /// [`Self::check_soa`], where each send and the answer over TCP wait `wait`.
    pub(crate) async fn check_soa_waiting(
        &self,
        primary: SocketAddr,
        apex: &Name<'_>,
        until: Instant,
        wait: Duration,
    ) -> Result<Checked, CheckFailed> {
        let request = Request::new(Question {
            name: apex.clone().into_owned(),
            qtype: RecordType::SOA,
            qclass: Class::IN,
        });
        let mut edns = true;
        // The code of the answer to the query with an OPT record, once the query with none goes
        // out. Where that query gets no answer, the code is all that the primary said.
        let mut refused = None;
        loop {
            let reply = match (
                self.ask_soa(primary, &request, edns, until, wait).await,
                refused,
            ) {
                (Ok(reply), _) => reply,
                (Err(CheckFailed::Unanswered { .. }), Some(rcode)) => {
                    return Err(CheckFailed::Code { primary, rcode });
                }
                (Err(failed), _) => return Err(failed),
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
    ) -> Asked {
        let mut sends = 0;
        let mut unreachable = 0;
        let mut dropped = 0;
        while sends < CHECK_TRIES && Instant::now() < until {
            let id = transaction_id();
            let wire = query(request, id, edns, self.payload_size(), primary)?;
            sends += 1;
            match self
                .send_datagram(
                    primary,
                    request,
                    id,
                    &wire,
                    until.min(Instant::now() + wait),
                )
                .await?
            {
                Datagram::Reply(reply) if reply.flags.truncated() => {
                    return self.ask_over_tcp(primary, request, edns, until, wait).await;
                }
                Datagram::Reply(reply) => return Ok(reply),
                Datagram::Truncated => {
                    return self.ask_over_tcp(primary, request, edns, until, wait).await;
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

    /// One datagram to `primary` on a socket of its own, and the wait for its reply until
    /// `deadline`.
    async fn send_datagram(
        &self,
        primary: SocketAddr,
        request: &Request<'_>,
        id: u16,
        wire: &[u8],
        deadline: Instant,
    ) -> Result<Datagram, CheckFailed> {
        let peer = Destination::Address(primary);
        let failed = |error| CheckFailed::Socket(socket_error(&peer, error));
        let _place = self.budget().acquire().map_err(CheckFailed::Socket)?;
        let socket = bind_exact(primary, self.local())
            .await
            .map_err(CheckFailed::Socket)?;
        socket.connect(primary).await.map_err(failed)?;
        match send_datagram_on(&socket, wire, primary).await {
            Ok(_) => {}
            Err(error) if unreachable(&error) => {
                return Ok(Datagram::Unreachable {
                    dropped: 0,
                    errors: 1,
                });
            }
            Err(error) => return Err(failed(error)),
        }
        let sleep = tokio::time::sleep_until(deadline);
        tokio::pin!(sleep);
        let mut buffer = vec![0u8; MAX_DATAGRAM];
        let mut dropped = 0;
        let mut errors = 0;
        loop {
            tokio::select! {
                () = &mut sleep => return Ok(Datagram::None { dropped, errors }),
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
                    let bytes = &mut buffer[..len];
                    let name = &request.question.name;
                    match read_reply(bytes, id, &request.question, name, false) {
                        Read::Reply(reply) => return Ok(Datagram::Reply(reply)),
                        // The reply to the query, cut where it did not fit and so cut inside a
                        // record. Its header says TC, and the stream holds the whole answer.
                        Read::Unparsable(_)
                            if Header::parse(bytes).is_ok_and(|header| header.flags.truncated()) =>
                        {
                            return Ok(Datagram::Truncated);
                        }
                        // Not the reply to this query, or one that does not read. A forger has
                        // to be right, not only fast, so the wait goes on to its deadline.
                        Read::NotOurs | Read::Unparsable(_) | Read::CaseMismatch => dropped += 1,
                    }
                }
            }
        }
    }

    /// The query again over TCP, from the same source by the rule of [`connect_exact`], with a
    /// new ID. The one message that comes back is the answer: a stream carries one reply from one
    /// peer, so a message that does not match fails the check rather than waits for another.
    async fn ask_over_tcp(
        &self,
        primary: SocketAddr,
        request: &Request<'_>,
        edns: bool,
        until: Instant,
        wait: Duration,
    ) -> Asked {
        let peer = Destination::Address(primary);
        let failed = |error| CheckFailed::Socket(socket_error(&peer, error));
        let id = transaction_id();
        let body = query(request, id, edns, self.payload_size(), primary)?;
        let Ok(length) = u16::try_from(body.len()) else {
            return Err(CheckFailed::Socket(UpstreamError::Unparsable {
                address: peer.clone(),
                source: dns_proto::ProtoError::MessageTooLong { len: body.len() },
            }));
        };
        let _place = self.budget().acquire().map_err(CheckFailed::Socket)?;
        let mut stream = connect_exact(primary, self.local(), until)
            .await
            .map_err(CheckFailed::Socket)?;
        let exchange = async {
            let mut framed = Vec::with_capacity(body.len() + 2);
            framed.extend_from_slice(&length.to_be_bytes());
            framed.extend_from_slice(&body);
            stream.write_all(&framed).await?;
            let mut prefix = [0u8; 2];
            stream.read_exact(&mut prefix).await?;
            let mut reply = vec![0u8; usize::from(u16::from_be_bytes(prefix))];
            stream.read_exact(&mut reply).await?;
            Ok::<_, std::io::Error>(reply)
        };
        let mut bytes =
            match tokio::time::timeout_at(until.min(Instant::now() + wait), exchange).await {
                Ok(Ok(bytes)) => bytes,
                Ok(Err(error)) => return Err(failed(error)),
                Err(_) => {
                    return Err(CheckFailed::Socket(UpstreamError::TimedOut {
                        address: peer.clone(),
                    }));
                }
            };
        let name = &request.question.name;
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
        Ok(reply)
    }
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

/// The send of `wire` on `socket`, or the error that it reports.
async fn send_datagram_on(
    socket: &tokio::net::UdpSocket,
    wire: &[u8],
    primary: SocketAddr,
) -> std::io::Result<usize> {
    let sent = socket.send(wire).await;
    #[cfg(test)]
    if let Some(error) = hooks::send_error(primary) {
        return Err(error);
    }
    #[cfg(not(test))]
    let _ = primary;
    sent
}

/// The next datagram of `socket`, or the error that it reports.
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
    query.write(&mut wire).map_err(|source| {
        CheckFailed::Socket(UpstreamError::Unparsable {
            address: Destination::Address(primary),
            source,
        })
    })?;
    Ok(wire)
}

/// The answer of `primary` as a [`Checked`], or why it is none.
fn judged(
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
