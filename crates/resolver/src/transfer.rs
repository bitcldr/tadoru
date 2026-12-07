//! The transfer of a zone into a secondary: one query for AXFR, or for IXFR from the SOA of the
//! copy, to one primary, and every message of its answer through [`Reader`].
//!
//! A transfer in is the largest input that this server takes from the network, so each part of it
//! is bounded. The reader stops at the limits of records, messages and octets that the caller
//! passes. A primary that pauses longer than [`MESSAGE_WAIT`] before a message ends the transfer,
//! and so does the end of [`TRANSFER_TIME`], or the deadline of the caller where that comes first.
//!
//! The transfer runs over TCP alone (RFC 5936 section 4.2), on a connection of its own, from the
//! source of [`connect_exact`], with no fall back: a primary allows a transfer by the address of
//! its secondary. Each message comes after its length of two octets (RFC 1035 section 4.2.2). The
//! connection closes at the end of the answer, and at the first error.
//!
//! The query asks for EDNS EXPIRE (RFC 7314 section 4), and the option of the first message of the
//! answer gives its value: a server that speaks EDNS puts an OPT record in the first message of a
//! transfer (RFC 5936 section 2.2.5). A FORMERR or a NOTIMP in the first message to a query with an
//! OPT record asks once more, on a new connection, with none (RFC 6891 section 6.2.2).

use std::net::SocketAddr;
use std::time::Duration;

use dns_proto::transfer::{Limits, Mode, Reader, Step, TransferError, Transferred};
use dns_proto::{
    Class, Edns, Expire, Message, Name, Question, RData, Rcode, Record, RecordType, Soa, Ttl,
};
use tadoru_core::Destination;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::Instant;

use crate::client::{UpstreamClient, socket_error, transaction_id};
use crate::connect_exact::connect_exact;
use crate::error::UpstreamError;
use crate::request::{Recursion, Request, Sending};

/// The longest pause before one message of a transfer: from the query to the first message, and
/// from each message to the next. A message has to arrive whole within it.
pub const MESSAGE_WAIT: Duration = Duration::from_secs(30);

/// The longest time of one transfer, from its start to its last message, as for a transfer out of
/// this server. Both tries count where the first got a FORMERR or a NOTIMP for its OPT record.
pub const TRANSFER_TIME: Duration = Duration::from_secs(10 * 60);

/// The most octets that a secondary takes in one transfer: some six times the largest zone of
/// 100,000 records.
pub const TRANSFER_IN_OCTETS: usize = 64 * 1024 * 1024;

/// The most messages that a secondary takes in one transfer: far more than such a zone needs at
/// 16,000 octets a message.
pub const TRANSFER_IN_MESSAGES: usize = 65_536;

/// What a transfer asks for: the whole zone, or the changes since the SOA of the copy, and whether
/// the query carries an OPT record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TransferAsk<'a> {
    copy: Option<&'a Soa<'a>>,
    edns: bool,
}

impl<'a> TransferAsk<'a> {
    /// AXFR: the whole zone, with an OPT record.
    pub const fn axfr() -> Self {
        Self {
            copy: None,
            edns: true,
        }
    }

    /// IXFR from `copy`, the SOA of the copy that the secondary holds, with an OPT record. The
    /// query carries it in its authority section (RFC 1995 section 3), and its serial is the one
    /// that the answer starts from.
    pub const fn ixfr(copy: &'a Soa<'a>) -> Self {
        Self {
            copy: Some(copy),
            edns: true,
        }
    }

    /// The same ask, with an OPT record or with none. A transfer sends none where the SOA check of
    /// the same try needed none.
    pub const fn with_edns(self, edns: bool) -> Self {
        Self { edns, ..self }
    }

    /// Whether the query carries an OPT record.
    pub const fn edns(self) -> bool {
        self.edns
    }
}

/// A whole answer to a transfer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Received {
    transferred: Transferred,
    expire: Option<u32>,
    edns: bool,
}

impl Received {
    /// The answer, as the reader gave it.
    pub fn transferred(&self) -> &Transferred {
        &self.transferred
    }

    /// The answer, as a value of its own.
    pub fn into_transferred(self) -> Transferred {
        self.transferred
    }

    /// The seconds of EDNS EXPIRE, where the first message carried the option with four octets to
    /// a query that asked for it. The RFC defines no other length, and this server reads one as no
    /// option, so the timer follows the SOA.
    pub fn expire(&self) -> Option<u32> {
        self.expire
    }

    /// Whether the query that got this answer carried an OPT record. False after a FORMERR or a
    /// NOTIMP to one, and where the ask had none.
    pub fn edns(&self) -> bool {
        self.edns
    }
}

/// Why a transfer gave no whole answer.
#[derive(Debug, thiserror::Error)]
pub enum TransferFailed {
    /// The query did not go out, or the connection failed: no source address of the family of the
    /// primary, no socket left in the budget, a bind, a connect, a write or a read that failed, or
    /// a connect that did not end in time.
    #[error(transparent)]
    Socket(UpstreamError),
    /// A message that the reader refused, or a stream that ended before the answer was whole. A
    /// FORMERR or a NOTIMP to the query with an OPT record is this too, where the query with none
    /// then got no message before the deadline, or its connect did not end in time.
    #[error("{primary} sent a transfer that this server refused: {source}")]
    Stream {
        primary: SocketAddr,
        source: TransferError,
    },
    /// No whole message came within [`MESSAGE_WAIT`].
    #[error(
        "{primary} sent no message of the transfer for {} seconds",
        MESSAGE_WAIT.as_secs()
    )]
    Paused { primary: SocketAddr },
    /// The answer was not whole at the end of [`TRANSFER_TIME`], or at the deadline of the caller.
    #[error("the transfer from {primary} did not end before its deadline")]
    Overran { primary: SocketAddr },
}

/// The end of one transfer that failed, and how many messages it read before, the one that failed
/// included.
struct Ended {
    failed: TransferFailed,
    messages: usize,
}

impl UpstreamClient {
    /// A whole answer to AXFR, or to IXFR from the SOA of the copy, read through
    /// `dns_proto::transfer::Reader` under `limits`.
    ///
    /// The source follows the source rule of a NOTIFY, as for [`Self::check_soa`]. The query
    /// carries RD clear, and EDNS EXPIRE where `ask` carries an OPT record. Each message waits
    /// [`MESSAGE_WAIT`] at most, and the whole transfer never waits past [`TRANSFER_TIME`] or
    /// `until`.
    pub async fn transfer(
        &self,
        primary: SocketAddr,
        apex: &Name<'_>,
        ask: TransferAsk<'_>,
        limits: Limits,
        until: Instant,
    ) -> Result<Received, TransferFailed> {
        let until = until.min(Instant::now() + TRANSFER_TIME);
        let rcode = match self.transfer_once(primary, apex, ask, limits, until).await {
            Err(Ended {
                failed:
                    TransferFailed::Stream {
                        source: TransferError::Rcode(rcode @ (Rcode::FORMERR | Rcode::NOTIMP)),
                        ..
                    },
                messages: 1,
            }) if ask.edns => rcode,
            other => return other.map_err(|ended| ended.failed),
        };
        match self
            .transfer_once(primary, apex, ask.with_edns(false), limits, until)
            .await
        {
            // The code is all that the primary said: the transfer with no OPT record got no
            // message before its deadline, or its connect did not end in time.
            Err(Ended {
                failed:
                    TransferFailed::Paused { .. }
                    | TransferFailed::Overran { .. }
                    | TransferFailed::Socket(UpstreamError::TimedOut { .. }),
                messages: 0,
            }) => Err(TransferFailed::Stream {
                primary,
                source: TransferError::Rcode(rcode),
            }),
            other => other.map_err(|ended| ended.failed),
        }
    }

    /// One transfer on a connection of its own.
    async fn transfer_once(
        &self,
        primary: SocketAddr,
        apex: &Name<'_>,
        ask: TransferAsk<'_>,
        limits: Limits,
        until: Instant,
    ) -> Result<Received, Ended> {
        let before = |failed| Ended {
            failed,
            messages: 0,
        };
        let peer = Destination::Address(primary);
        let id = transaction_id();
        let framed = query(apex, ask, id, self.payload_size(), primary).map_err(before)?;
        let _place = self
            .budget()
            .acquire()
            .map_err(|error| before(TransferFailed::Socket(error)))?;
        let mut stream = connect_exact(primary, self.local(), until)
            .await
            .map_err(|error| before(TransferFailed::Socket(error)))?;
        let mode = match ask.copy {
            None => Mode::Axfr,
            Some(copy) => Mode::Ixfr {
                serial: copy.serial,
                datagram: false,
            },
        };
        let mut reader = Reader::new(id, apex.clone().into_owned(), mode, limits);
        let mut wait = Wait::from_now(until);
        match tokio::time::timeout_at(wait.at, stream.write_all(&framed)).await {
            Ok(Ok(())) => {}
            Ok(Err(error)) => {
                return Err(before(TransferFailed::Socket(socket_error(&peer, error))));
            }
            Err(_) => return Err(before(wait.passed(primary))),
        }
        let mut messages = 0;
        let mut expire = None;
        loop {
            let ended = |failed| Ended { failed, messages };
            let message = match tokio::time::timeout_at(wait.at, next_message(&mut stream)).await {
                Ok(Ok(Some(message))) => message,
                Ok(Ok(None)) => {
                    return Err(ended(TransferFailed::Stream {
                        primary,
                        source: reader.finish(),
                    }));
                }
                Ok(Err(error)) => {
                    return Err(ended(TransferFailed::Socket(socket_error(&peer, error))));
                }
                Err(_) => return Err(ended(wait.passed(primary))),
            };
            messages += 1;
            // Each message that came in counts, also one that the reader refuses below.
            metrics::counter!(crate::telemetry::SECONDARY_TRANSFER_OCTETS)
                .increment(message.len() as u64);
            let step = reader.read(&message).map_err(|source| Ended {
                failed: TransferFailed::Stream { primary, source },
                messages,
            })?;
            if messages == 1 && ask.edns {
                expire = expire_of(&message);
            }
            match step {
                Step::More(next) => reader = next,
                Step::Done(transferred) => {
                    return Ok(Received {
                        transferred,
                        expire,
                        edns: ask.edns,
                    });
                }
            }
            wait = Wait::from_now(until);
        }
    }
}

/// The end of the wait for the next message: [`MESSAGE_WAIT`] from now, or the deadline of the
/// transfer where that comes first.
#[derive(Debug, Clone, Copy)]
struct Wait {
    at: Instant,
    /// Whether [`MESSAGE_WAIT`] ends the wait, rather than the deadline of the transfer.
    paused: bool,
}

impl Wait {
    fn from_now(until: Instant) -> Self {
        let paused = Instant::now() + MESSAGE_WAIT;
        if paused < until {
            Self {
                at: paused,
                paused: true,
            }
        } else {
            Self {
                at: until,
                paused: false,
            }
        }
    }

    /// The failure of a wait that reached its end.
    fn passed(self, primary: SocketAddr) -> TransferFailed {
        if self.paused {
            TransferFailed::Paused { primary }
        } else {
            TransferFailed::Overran { primary }
        }
    }
}

/// The next message of `stream`, after its length of two octets, or none where the stream ended,
/// at a message or inside one.
async fn next_message(stream: &mut TcpStream) -> std::io::Result<Option<Vec<u8>>> {
    let mut prefix = [0u8; 2];
    if !read_whole(stream, &mut prefix).await? {
        return Ok(None);
    }
    let mut message = vec![0u8; usize::from(u16::from_be_bytes(prefix))];
    if !read_whole(stream, &mut message).await? {
        return Ok(None);
    }
    Ok(Some(message))
}

/// Fill `buffer` from `stream`: true where it filled, false where the stream ended first.
async fn read_whole(stream: &mut TcpStream, buffer: &mut [u8]) -> std::io::Result<bool> {
    match stream.read_exact(buffer).await {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => Ok(false),
        Err(error) => Err(error),
    }
}

/// The seconds of EDNS EXPIRE in `message`, where its OPT record carries the option with four
/// octets.
fn expire_of(message: &[u8]) -> Option<u32> {
    match Message::parse(message)
        .ok()?
        .edns
        .as_ref()
        .and_then(Edns::expire)
    {
        Some(Expire::Seconds(seconds)) => Some(seconds),
        _ => None,
    }
}

/// The octets of the query, after its length of two octets: the question of the apex, AXFR or
/// IXFR, class IN, with RD clear and CD clear. An IXFR carries the SOA of the copy in its authority
/// section, with a lifetime of 0, which RFC 1995 gives no meaning. Where the ask carries an OPT
/// record, it holds the payload size of the client, DO clear, and EDNS EXPIRE with no data.
fn query(
    apex: &Name<'_>,
    ask: TransferAsk<'_>,
    id: u16,
    payload_size: u16,
    primary: SocketAddr,
) -> Result<Vec<u8>, TransferFailed> {
    let apex = apex.clone().into_owned();
    let qtype = match ask.copy {
        None => RecordType::AXFR,
        Some(_) => RecordType::IXFR,
    };
    let request = Request::new(Question {
        name: apex.clone(),
        qtype,
        qclass: Class::IN,
    });
    let mut query = request.to_query(
        id,
        Sending {
            payload_size,
            edns: ask.edns,
            dnssec: false,
            recursion: Recursion::Clear,
        },
    );
    query.edns = query
        .edns
        .map(|record: Edns<'_>| record.with_expire(Some(Expire::Asked)));
    if let Some(copy) = ask.copy {
        query.authorities.push(Record::new(
            apex,
            Class::IN,
            Ttl::ZERO,
            RData::Soa(copy.clone().into_owned()),
        ));
    }
    let unwritable = |source| {
        TransferFailed::Socket(UpstreamError::Unparsable {
            address: Destination::Address(primary),
            source,
        })
    };
    let mut body = Vec::new();
    query.write(&mut body).map_err(unwritable)?;
    let length = u16::try_from(body.len())
        .map_err(|_| unwritable(dns_proto::ProtoError::MessageTooLong { len: body.len() }))?;
    let mut framed = Vec::with_capacity(body.len() + 2);
    framed.extend_from_slice(&length.to_be_bytes());
    framed.extend_from_slice(&body);
    Ok(framed)
}

#[cfg(any(test, fuzzing))]
pub(crate) mod fuzzing;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
