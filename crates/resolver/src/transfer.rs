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
//!
//! With a TSIG key, the query of each connection is signed, and each message goes through the check
//! of the stream before the reader (RFC 8945 section 5.3.1). The bound of the octets then counts
//! each message as it came, its record included, since the reader sees it without.

use std::borrow::Cow;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use dns_proto::transfer::{Bound, Limits, Mode, Reader, Step, TransferError, Transferred};
use dns_proto::{
    Class, Edns, Expire, Message, Name, Question, RData, Rcode, Record, RecordType, Soa, Ttl,
};
use tadoru_core::tsig::{Asked as TsigAsked, ReplyFault, StreamCheck};
use tadoru_core::{Destination, TsigKey};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::time::Instant;

use crate::client::{UpstreamClient, socket_error, transaction_id, unix_now};
use crate::connect_exact::connect_exact;
use crate::error::UpstreamError;
use crate::gate::{Gate, Gated};
use crate::request::{Recursion, Request, Sending};
use crate::telemetry;

/// The longest pause before one message of a transfer: from the query to the first message, and
/// from each message to the next. A message has to arrive whole within it.
pub const MESSAGE_WAIT: Duration = Duration::from_secs(30);

#[cfg(test)]
tokio::task_local! {
    /// Called between the two transfers of a retry with no OPT record, in a test that sets it.
    pub(crate) static BEFORE_RETRY: Arc<dyn Fn() + Send + Sync>;
}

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
    /// The answer that `transferred` holds, with the EDNS EXPIRE of its first message, to a query
    /// that carried an OPT record where `edns` says so.
    pub(crate) fn new(transferred: Transferred, expire: Option<u32>, edns: bool) -> Self {
        Self {
            transferred,
            expire,
            edns,
        }
    }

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
    /// A message of the answer to a signed query whose TSIG record did not check, or a stream
    /// whose last message carried no record. The connection closed there.
    #[error("{primary} sent a transfer without a valid TSIG signature: {fault}")]
    Tsig {
        primary: SocketAddr,
        fault: ReplyFault,
    },
    /// The gate of the transfer failed right before a connect or at a poll of its stream, so
    /// nothing more went to `primary` and nothing more of its answer was read ([`crate::gate`]).
    #[error("{primary}: {}", crate::gate::Withdrawn)]
    Withdrawn { primary: SocketAddr },
}

/// The end of one transfer that failed, and how many messages it read before, the one that failed
/// included.
struct Ended {
    failed: TransferFailed,
    messages: usize,
}

impl UpstreamClient {
    /// A whole answer to AXFR, or to IXFR from the SOA of the copy, read through
    /// `dns_proto::transfer::Reader` under `limits`, with the query signed by `key` where there is
    /// one.
    ///
    /// The source follows the source rule of a NOTIFY, as for [`Self::check_soa`]. The query
    /// carries RD clear, and EDNS EXPIRE where `ask` carries an OPT record. Each message waits
    /// [`MESSAGE_WAIT`] at most, and the whole transfer never waits past [`TRANSFER_TIME`] or
    /// `until`.
    ///
    /// With a key, each message goes through the check of the stream before the reader, and the
    /// end of the stream through its `finish` before the reader decides (RFC 8945 section 5.3.1).
    /// A message with no record is checked only by the next signed one, so nothing of the answer
    /// is taken before `finish` passes: no whole answer, and no code of the primary.
    pub async fn transfer(
        &self,
        primary: SocketAddr,
        apex: &Name<'_>,
        ask: TransferAsk<'_>,
        key: Option<&Arc<TsigKey>>,
        limits: Limits,
        until: Instant,
    ) -> Result<Received, TransferFailed> {
        self.transfer_while(primary, apex, ask, key, limits, until, crate::gate::OPEN)
            .await
    }

    /// [`Self::transfer`], where `gate` is asked right before each connect and at each poll of the
    /// stream, before anything goes out or comes in: the connect and the write of the query, each
    /// read of a message, and the transfer again with no OPT record. A gate that fails ends the
    /// transfer with [`TransferFailed::Withdrawn`].
    #[allow(clippy::too_many_arguments)]
    pub async fn transfer_while(
        &self,
        primary: SocketAddr,
        apex: &Name<'_>,
        ask: TransferAsk<'_>,
        key: Option<&Arc<TsigKey>>,
        limits: Limits,
        until: Instant,
        gate: Gate<'_>,
    ) -> Result<Received, TransferFailed> {
        let signing = Signing {
            key,
            clock: unix_now,
            gate,
        };
        self.transfer_signed(primary, apex, ask, limits, until, signing)
            .await
    }

    /// [`Self::transfer`], with `clock` as the wall clock of TSIG in seconds since 1970.
    #[cfg(any(all(test, debug_assertions), fuzzing))]
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn transfer_at(
        &self,
        primary: SocketAddr,
        apex: &Name<'_>,
        ask: TransferAsk<'_>,
        key: Option<&Arc<TsigKey>>,
        limits: Limits,
        until: Instant,
        clock: fn() -> u64,
    ) -> Result<Received, TransferFailed> {
        let signing = Signing {
            key,
            clock,
            gate: crate::gate::OPEN,
        };
        self.transfer_signed(primary, apex, ask, limits, until, signing)
            .await
    }

    /// One transfer, and once more with no OPT record after FORMERR or NOTIMP, with the key, the
    /// clock and the gate of `signing`.
    async fn transfer_signed(
        &self,
        primary: SocketAddr,
        apex: &Name<'_>,
        ask: TransferAsk<'_>,
        limits: Limits,
        until: Instant,
        signing: Signing<'_>,
    ) -> Result<Received, TransferFailed> {
        let until = until.min(Instant::now() + TRANSFER_TIME);
        let rcode = match self
            .transfer_once(primary, apex, ask, limits, until, signing)
            .await
        {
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
        #[cfg(test)]
        let _ = BEFORE_RETRY.try_with(|hook| hook());
        match self
            .transfer_once(primary, apex, ask.with_edns(false), limits, until, signing)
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
        signing: Signing<'_>,
    ) -> Result<Received, Ended> {
        let before = |failed| Ended {
            failed,
            messages: 0,
        };
        let peer = Destination::Address(primary);
        let id = transaction_id();
        let mut body = query(apex, ask, id, self.payload_size(), primary).map_err(before)?;
        // Signed before its length is measured and written, so the frame holds the record.
        let asked = match signing.key {
            None => None,
            Some(key) => Some(
                TsigAsked::sign(&mut body, Arc::clone(key), (signing.clock)())
                    .map_err(|source| before(unwritable(primary, source)))?,
            ),
        };
        let framed = framed(body, primary).map_err(before)?;
        let _place = self
            .budget()
            .acquire()
            .map_err(|error| before(TransferFailed::Socket(error)))?;
        // The gate right before the connect, for the first try and for the retry with no OPT
        // record, so a transfer whose gate failed makes no TCP connect.
        if !(signing.gate)() {
            return Err(before(TransferFailed::Withdrawn { primary }));
        }
        let stream = connect_exact(primary, self.local(), until)
            .await
            .map_err(|error| before(TransferFailed::Socket(error)))?;
        // Each poll of the stream asks the gate, from the first octet of the query on.
        let mut stream = Gated::new(stream, signing.gate);
        let io_failed = |error: std::io::Error| match crate::gate::is_withdrawn(&error) {
            true => TransferFailed::Withdrawn { primary },
            false => TransferFailed::Socket(socket_error(&peer, error)),
        };
        let mode = match ask.copy {
            None => Mode::Axfr,
            Some(copy) => Mode::Ixfr {
                serial: copy.serial,
                datagram: false,
            },
        };
        let mut reader = Reader::new(id, apex.clone().into_owned(), mode, limits);
        let mut check = Check::new(asked.as_ref(), signing.clock);
        let mut wait = Wait::from_now(until);
        match tokio::time::timeout_at(wait.at, stream.write_all(&framed)).await {
            Ok(Ok(())) => {}
            Ok(Err(error)) => return Err(before(io_failed(error))),
            Err(_) => return Err(before(wait.passed(primary))),
        }
        let mut messages = 0;
        let mut octets = 0usize;
        let mut expire = None;
        loop {
            let ended = move |failed| Ended { failed, messages };
            let message = match tokio::time::timeout_at(wait.at, next_message(&mut stream)).await {
                Ok(Ok(Some(message))) => message,
                // A stream cut short. Its last message vouches for the stream before the reader
                // says that the answer is not whole. A connection with no whole message has none.
                Ok(Ok(None)) => {
                    let cut = match messages {
                        0 => None,
                        _ => check.finish_cut(primary),
                    };
                    let failed = cut.unwrap_or_else(|| TransferFailed::Stream {
                        primary,
                        source: reader.finish(),
                    });
                    return Err(ended(failed));
                }
                Ok(Err(error)) => return Err(ended(io_failed(error))),
                Err(_) => return Err(ended(wait.passed(primary))),
            };
            messages += 1;
            let ended = move |failed| Ended { failed, messages };
            // Each message that came in counts, also one that the reader refuses below.
            metrics::counter!(crate::telemetry::SECONDARY_TRANSFER_OCTETS)
                .increment(message.len() as u64);
            // The octets as they came, TSIG records included, which the reader no longer sees.
            // Unsigned, the reader sees each message whole and holds the bound itself.
            octets = octets.saturating_add(message.len());
            if check.signs() && octets > limits.octets {
                return Err(ended(TransferFailed::Stream {
                    primary,
                    source: TransferError::TooLarge(Bound::Octets),
                }));
            }
            let read = match check.next(&message, primary) {
                Ok(read) => read,
                Err(failed) => return Err(ended(failed)),
            };
            let step = match reader.read(&read) {
                Ok(step) => step,
                Err(source) => {
                    // The message that the reader refused may be one that no record covers, so
                    // the stream vouches for it first.
                    let failed = check
                        .finish(primary)
                        .err()
                        .unwrap_or(TransferFailed::Stream { primary, source });
                    return Err(ended(failed));
                }
            };
            if messages == 1 && ask.edns {
                expire = expire_of(&read);
            }
            match step {
                Step::More(next) => reader = next,
                Step::Done(transferred) => {
                    check.finish(primary).map_err(ended)?;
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

/// The TSIG side of a transfer: the key that signs the query of each connection, and the clock of
/// TSIG.
#[derive(Clone, Copy)]
struct Signing<'k> {
    key: Option<&'k Arc<TsigKey>>,
    clock: fn() -> u64,
    /// The gate of each poll of the stream of each connection.
    gate: Gate<'k>,
}

/// The check of the messages of one connection, where its query was signed.
///
/// A connection counts once at most in `dns_tsig_replies_total`: the fault of a message, or the
/// verdict of `finish` where the answer is whole or the reader refused a message. A stream cut
/// short and a connection with no whole message count nothing, and nothing counts `valid` before
/// `finish` passed.
pub(crate) struct Check {
    stream: Option<StreamCheck>,
    /// Whether the query was signed, which stays after the stream check ended.
    signed: bool,
    clock: fn() -> u64,
}

impl Check {
    pub(crate) fn new(asked: Option<&TsigAsked>, clock: fn() -> u64) -> Self {
        Self {
            stream: asked.map(TsigAsked::stream),
            signed: asked.is_some(),
            clock,
        }
    }

    /// Whether the query of the connection was signed.
    pub(crate) fn signs(&self) -> bool {
        self.signed
    }

    /// `message` without its TSIG record, where it has one that checks, or as it is where it has
    /// none, which a later signed message checks.
    pub(crate) fn next<'m>(
        &mut self,
        message: &'m [u8],
        primary: SocketAddr,
    ) -> Result<Cow<'m, [u8]>, TransferFailed> {
        let Some(stream) = self.stream.as_mut() else {
            return Ok(Cow::Borrowed(message));
        };
        stream.next(message, (self.clock)()).map_err(|fault| {
            self.stream = None;
            telemetry::count_tsig_reply(Some(&fault));
            TransferFailed::Tsig { primary, fault }
        })
    }

    /// Whether the stream checked to its last message, which carried a record. It counts.
    pub(crate) fn finish(&mut self, primary: SocketAddr) -> Result<(), TransferFailed> {
        let Some(stream) = self.stream.take() else {
            return Ok(());
        };
        let finished = stream.finish();
        telemetry::count_tsig_reply(finished.as_ref().err());
        finished.map_err(|fault| TransferFailed::Tsig { primary, fault })
    }

    /// The fault of a stream cut short, where its last message carried no record, with no count.
    pub(crate) fn finish_cut(&mut self, primary: SocketAddr) -> Option<TransferFailed> {
        let fault = self.stream.take()?.finish().err()?;
        Some(TransferFailed::Tsig { primary, fault })
    }
}

/// The end of the wait for the next message: [`MESSAGE_WAIT`] from now, or the deadline of the
/// transfer where that comes first.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Wait {
    pub(crate) at: Instant,
    /// Whether [`MESSAGE_WAIT`] ends the wait, rather than the deadline of the transfer.
    paused: bool,
}

impl Wait {
    pub(crate) fn from_now(until: Instant) -> Self {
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
    pub(crate) fn passed(self, primary: SocketAddr) -> TransferFailed {
        if self.paused {
            TransferFailed::Paused { primary }
        } else {
            TransferFailed::Overran { primary }
        }
    }
}

/// The next message of `stream`, after its length of two octets, or none where the stream ended,
/// at a message or inside one.
async fn next_message<S: AsyncRead + Unpin>(stream: &mut S) -> std::io::Result<Option<Vec<u8>>> {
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
async fn read_whole<S: AsyncRead + Unpin>(
    stream: &mut S,
    buffer: &mut [u8],
) -> std::io::Result<bool> {
    match stream.read_exact(buffer).await {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => Ok(false),
        Err(error) => Err(error),
    }
}

/// The seconds of EDNS EXPIRE in `message`, where its OPT record carries the option with four
/// octets.
pub(crate) fn expire_of(message: &[u8]) -> Option<u32> {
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

/// The octets of the query: the question of the apex, AXFR or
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
    let mut body = Vec::new();
    query
        .write(&mut body)
        .map_err(|source| unwritable(primary, source))?;
    Ok(body)
}

/// `body` after its length of two octets.
fn framed(body: Vec<u8>, primary: SocketAddr) -> Result<Vec<u8>, TransferFailed> {
    let length = u16::try_from(body.len()).map_err(|_| {
        unwritable(
            primary,
            dns_proto::ProtoError::MessageTooLong { len: body.len() },
        )
    })?;
    let mut framed = Vec::with_capacity(body.len() + 2);
    framed.extend_from_slice(&length.to_be_bytes());
    framed.extend_from_slice(&body);
    Ok(framed)
}

/// A query that did not write, or that its key could not sign.
fn unwritable(primary: SocketAddr, source: dns_proto::ProtoError) -> TransferFailed {
    TransferFailed::Socket(UpstreamError::Unparsable {
        address: Destination::Address(primary),
        source,
    })
}

// The signed mode of the harness reads the fixture of `tadoru-core`, which a release build lacks.
#[cfg(any(all(test, debug_assertions), fuzzing))]
pub(crate) mod fuzzing;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
