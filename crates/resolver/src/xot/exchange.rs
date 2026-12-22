//! The exchanges of a link: the SOA query, then the IXFR or the AXFR, one after another on the one
//! connection of a try (RFC 9103 sections 6.3.1 and 7.10.2), with no pipelining (section 6).
//!
//! Each query carries an OPT record of 65,535 octets with EDNS EXPIRE (RFC 7314 section 4), RD
//! clear, a random ID that no earlier query of the link took, and a padding to a block of 128
//! octets (RFC 8467 section 4.1). Under a key, the padding keeps the room of the TSIG record, so the
//! whole signed message ends on the block. No query of a link goes without its OPT record, so a
//! FORMERR never asks again without one.
//!
//! A link is open between two exchanges, and busy in one. Only a clean end opens it again: a whole
//! answer, or a refusal that allows the next query on the link. A refusal allows it where it is the
//! whole first frame of the answer, with the ID, the opcode and the question of the query, its
//! TSIG record checked under a key: REFUSED to the SOA query, so the IXFR goes next, or FORMERR,
//! NOTIMP or REFUSED to the IXFR, so the AXFR goes next. Any other end leaves the link busy, which a
//! later call reads as broken. So does a future that a caller drops in the middle.
//!
//! A frame boundary on a stream of TLS does not prove that no frame follows. So each exchange reads
//! each frame for the ID of its own query first, and a frame of another ID breaks the link: a late
//! frame of an earlier query never passes as an answer.
//!
//! The exchange asks the gate of the try before each frame and before it gives its result. rustls
//! can hold the plaintext of several frames of one record, which it hands over with no poll of the
//! gated stream under it.

use std::future::Future;
use std::sync::Arc;

use dns_proto::transfer::{Bound, Limits, Mode, Reader, Step, TransferError};
use dns_proto::{
    Class, Expire, Header, MAX_MESSAGE_LEN, Message, Name, Padding, ProtoError, Question, RData,
    Rcode, Record, RecordType, Soa, Ttl,
};
use tadoru_core::tsig::Asked as TsigAsked;
use tadoru_core::{Destination, TsigKey};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::time::Instant;

use super::extended::Extended;
use super::link::Carrier;
use super::link::within;
use super::quic::GatedStream;
use super::{Link, LinkFailed};
use crate::case::{Read, matches, read_reply};
use crate::check_soa::{CHECK_WAIT, CheckFailed, Checked, judged};
use crate::client::{transaction_id, unix_now};
use crate::error::UpstreamError;
use crate::request::{Recursion, Request, Sending};
use crate::transfer::{Check, Received, TRANSFER_TIME, TransferFailed, Wait, expire_of};

/// The payload size that each query of a link advertises: the message limit, so a primary of this
/// server pads each message of its answer (RFC 9250 section 4.6 for DoQ).
const PAYLOAD: u16 = u16::MAX;

/// What a transfer of a link asks for. Its own type, with no switch of the OPT record, so no
/// caller can send a query without one.
#[derive(Debug, Clone, Copy)]
pub enum XotAsk<'a> {
    /// The whole zone.
    Axfr,
    /// The changes since the SOA of the copy.
    Ixfr(&'a Soa<'a>),
}

/// Why an SOA query of a link found no serial.
#[derive(Debug, thiserror::Error)]
pub enum XotCheckFailed {
    /// The link failed, or it was broken before the query.
    #[error(transparent)]
    Link(LinkFailed),
    /// REFUSED in one whole frame that answers the query: the link stays open, and the IXFR can
    /// go next on it.
    #[error("{primary} {}", refused_soa(extended.as_ref()))]
    Refused {
        primary: std::net::SocketAddr,
        extended: Option<Extended>,
    },
    /// The answer did not check, with the Extended DNS Error of a refusal where it held one.
    #[error("{failed}{}", with(extended.as_ref()))]
    Check {
        failed: Box<CheckFailed>,
        extended: Option<Extended>,
    },
}

/// Why a transfer of a link gave no whole answer.
#[derive(Debug, thiserror::Error)]
pub enum XotTransferFailed {
    /// The link failed, or it was broken before the query.
    #[error(transparent)]
    Link(LinkFailed),
    /// FORMERR, NOTIMP or REFUSED to the IXFR in one whole first frame that answers the query:
    /// the link stays open, and the AXFR can go next on it (RFC 9103 section 7.10.2).
    #[error("{primary} {}", refused_ixfr(*rcode, extended.as_ref()))]
    Refused {
        primary: std::net::SocketAddr,
        rcode: Rcode,
        extended: Option<Extended>,
    },
    /// The transfer failed, with the Extended DNS Error of a refusal where it held one.
    #[error("{failed}{}", with(extended.as_ref()))]
    Transfer {
        failed: Box<TransferFailed>,
        extended: Option<Extended>,
    },
}

impl XotCheckFailed {
    /// The words of a refusal without the primary, with its Extended DNS Error escaped and cut,
    /// where the SOA query was refused. `None` for the other failures.
    pub fn refusal(&self) -> Option<String> {
        match self {
            Self::Refused { extended, .. } => Some(refused_soa(extended.as_ref())),
            Self::Link(_) | Self::Check { .. } => None,
        }
    }

    /// The failure of the check, where the link did not end it.
    pub fn check(&self) -> Option<&CheckFailed> {
        match self {
            Self::Check { failed, .. } => Some(failed),
            Self::Link(_) | Self::Refused { .. } => None,
        }
    }
}

impl XotTransferFailed {
    /// The words of a refusal without the primary, with its code and its Extended DNS Error
    /// escaped and cut, where the IXFR was refused. `None` for the other failures.
    pub fn refusal(&self) -> Option<String> {
        match self {
            Self::Refused {
                rcode, extended, ..
            } => Some(refused_ixfr(*rcode, extended.as_ref())),
            Self::Link(_) | Self::Transfer { .. } => None,
        }
    }

    /// The failure of the transfer, where the link did not end it.
    pub fn transfer(&self) -> Option<&TransferFailed> {
        match self {
            Self::Transfer { failed, .. } => Some(failed),
            Self::Link(_) | Self::Refused { .. } => None,
        }
    }
}

/// The words of a refused SOA query, without the primary.
fn refused_soa(extended: Option<&Extended>) -> String {
    format!("refused the SOA query over the link{}", with(extended))
}

/// The words of an IXFR answered with `rcode`, without the primary.
fn refused_ixfr(rcode: Rcode, extended: Option<&Extended>) -> String {
    format!("answered the IXFR with {rcode}{}", with(extended))
}

/// `, with` the Extended DNS Error, or nothing.
fn with(extended: Option<&Extended>) -> String {
    extended.map_or_else(String::new, |extended| format!(", with {extended}"))
}

/// The next frame of a stream: a message, the end of the stream at a frame boundary, or an end
/// inside a frame.
#[derive(Debug)]
pub(crate) enum Frame {
    Message(Vec<u8>),
    End,
    Cut,
}

/// The next frame of `stream`, after its length of two octets.
pub(crate) async fn next_frame<S: AsyncRead + Unpin>(stream: &mut S) -> std::io::Result<Frame> {
    let mut prefix = [0u8; 2];
    let mut got = 0;
    while got < prefix.len() {
        match stream.read(&mut prefix[got..]).await? {
            0 if got == 0 => return Ok(Frame::End),
            0 => return Ok(Frame::Cut),
            read => got += read,
        }
    }
    let mut message = vec![0u8; usize::from(u16::from_be_bytes(prefix))];
    match stream.read_exact(&mut message).await {
        Ok(_) => Ok(Frame::Message(message)),
        Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => Ok(Frame::Cut),
        Err(error) => Err(error),
    }
}

/// Write all of `framed` to `writer`, reading the wait `at` before each write: `false` where it
/// passed, and nothing more is written.
async fn write_within<W: AsyncWrite + Unpin>(
    writer: &mut W,
    framed: &[u8],
    at: Instant,
) -> std::io::Result<bool> {
    let mut rest = framed;
    while !rest.is_empty() {
        if Instant::now() >= at {
            return Ok(false);
        }
        match writer.write(rest).await? {
            0 => return Err(std::io::ErrorKind::WriteZero.into()),
            written => rest = rest.get(written..).unwrap_or_default(),
        }
    }
    Ok(Instant::now() < at)
}

/// The ID of `message`, where its header reads.
fn id_of(message: &[u8]) -> Option<u16> {
    Header::parse(message).ok().map(|header| header.id)
}

/// A query that did not write, or that its key could not sign.
fn unwritten(primary: std::net::SocketAddr, source: ProtoError) -> UpstreamError {
    UpstreamError::Unparsable {
        address: Destination::Address(primary),
        source,
    }
}

/// A query of a link: its ID, its frame, and the signature where a key signed it.
struct Query {
    id: u16,
    framed: Vec<u8>,
    asked: Option<TsigAsked>,
}

/// The stream of the answer of one query: the stream of TLS of the link, or a stream of its own
/// over QUIC, which resets where it drops before its answer ended.
enum Asking<'g> {
    Tls,
    Quic(super::quic::Query<'g>),
}

impl<'g> Link<'g> {
    /// Mark the link busy before the first await of an exchange, or refuse a link that an earlier
    /// exchange left busy.
    fn begin(&mut self) -> Result<(), LinkFailed> {
        if !self.open {
            return Err(LinkFailed::Broken {
                primary: self.primary,
            });
        }
        self.open = false;
        Ok(())
    }

    /// An ID that no earlier query of the link took. Over QUIC each query has the ID 0 (RFC 9250
    /// section 4.2.1), on a stream of its own.
    fn next_id(&mut self) -> u16 {
        if matches!(self.carrier, Carrier::Quic(_)) {
            return 0;
        }
        loop {
            let id = self.draw();
            if !self.used.contains(&id) {
                self.used.push(id);
                return id;
            }
        }
    }

    fn draw(&mut self) -> u16 {
        if let Some(id) = super::hooks::drawn_id(&mut self.drawn) {
            return id;
        }
        transaction_id()
    }

    /// The query of `question`, with `authority` in its authority section, padded and signed.
    fn query(
        &mut self,
        question: &Question<'_>,
        authority: Option<Record<'static>>,
        key: Option<&Arc<TsigKey>>,
    ) -> Result<Query, UpstreamError> {
        let primary = self.primary;
        let id = self.next_id();
        let request = Request::new(question.clone().into_owned());
        let mut message = request.to_query(
            id,
            Sending {
                payload_size: PAYLOAD,
                edns: true,
                dnssec: false,
                recursion: Recursion::Clear,
            },
        );
        message.edns = message
            .edns
            .map(|edns| edns.with_expire(Some(Expire::Asked)));
        message.authorities.extend(authority);
        let room = key.map_or(0, |key| TsigAsked::room(key, &question.name));
        let padding = Padding::query().with_room(u16::try_from(room).unwrap_or(u16::MAX));
        let mut body = Vec::new();
        message
            .write_within_padded(&mut body, MAX_MESSAGE_LEN, padding)
            .map_err(|source| unwritten(primary, source))?;
        let asked = match key {
            None => None,
            Some(key) => Some(
                TsigAsked::sign(&mut body, Arc::clone(key), unix_now())
                    .map_err(|source| unwritten(primary, source))?,
            ),
        };
        let length = u16::try_from(body.len())
            .map_err(|_| unwritten(primary, ProtoError::MessageTooLong { len: body.len() }))?;
        let mut framed = Vec::with_capacity(body.len() + 2);
        framed.extend_from_slice(&length.to_be_bytes());
        framed.extend_from_slice(&body);
        Ok(Query { id, framed, asked })
    }

    /// Send `framed` within `at`. Over TLS, write it and flush it, so rustls holds no octet of it
    /// after. Over QUIC, open a stream of its own, asking the gate at each poll of the open, write
    /// it, and end the stream with a FIN, before anything is read. The wait is read at each poll
    /// of the open, the writes and the flush, before the stream is polled, and again before each
    /// write, before the flush and before the FIN within one poll. tokio polls a write that is
    /// ready before its timer, so a write that comes ready past the wait would still go on.
    async fn send(&mut self, framed: &[u8], at: Instant) -> Result<Asking<'g>, Sent> {
        let primary = self.primary;
        let gate = self.gate;
        if Instant::now() >= at {
            return Err(Sent::Late);
        }
        match &mut self.carrier {
            Carrier::Tls { stream, .. } => {
                match within(at, async {
                    if !write_within(stream, framed, at).await? {
                        return Ok(false);
                    }
                    stream.flush().await.map(|()| true)
                })
                .await
                {
                    Ok(Ok(true)) => Ok(Asking::Tls),
                    Ok(Ok(false)) | Err(_) => Err(Sent::Late),
                    Ok(Err(error)) => Err(Sent::Link(LinkFailed::of_tls(primary, error, false))),
                }
            }
            Carrier::Quic(quic) => {
                let withdrawn = || Sent::Link(LinkFailed::Withdrawn { primary });
                if !gate() {
                    return Err(withdrawn());
                }
                // A stream waits here for the credit of the primary, so the open asks the gate at
                // each poll, and a revision in the wait reads as one.
                let mut opening = std::pin::pin!(quic.connection.open_bi());
                let opened = std::future::poll_fn(|cx| match gate() {
                    true => opening.as_mut().poll(cx).map(Some),
                    false => std::task::Poll::Ready(None),
                });
                let (send, recv) = match within(at, opened).await {
                    Ok(Some(Ok(halves))) => halves,
                    Ok(Some(Err(error))) => {
                        return Err(Sent::Link(LinkFailed::of_quic(primary, &error, false)));
                    }
                    Ok(None) => return Err(withdrawn()),
                    Err(_) => return Err(Sent::Late),
                };
                // The guard comes first, so a query that the wait ends from here resets its stream
                // with `DOQ_REQUEST_CANCELLED` as it drops.
                let mut query = super::quic::Query {
                    send: GatedStream::new(send, &**gate),
                    recv: GatedStream::new(recv, &**gate),
                    done: false,
                };
                super::hooks::after_open();
                match within(at, write_within(&mut query.send, framed, at)).await {
                    Ok(Ok(true)) => {}
                    Ok(Ok(false)) | Err(_) => return Err(Sent::Late),
                    Ok(Err(error)) => {
                        return Err(Sent::Link(LinkFailed::of_quic_io(
                            primary,
                            error,
                            &quic.connection,
                        )));
                    }
                }
                if !gate() {
                    return Err(withdrawn());
                }
                super::hooks::before_finish();
                if Instant::now() >= at {
                    return Err(Sent::Late);
                }
                query
                    .send
                    .inner
                    .finish()
                    .map_err(|_| Sent::Link(LinkFailed::of_closed(primary, &quic.connection)))?;
                Ok(Asking::Quic(query))
            }
        }
    }

    /// The next frame of the answer of `asking`, after the gate, within `at`. A frame that reads
    /// after `at` is late: tokio polls a read that is ready before its timer, so a frame that waited
    /// in a buffer past the wait would pass.
    async fn frame(&mut self, asking: &mut Asking<'g>, at: Instant) -> Result<Frame, Sent> {
        let primary = self.primary;
        if !(self.gate)() {
            return Err(Sent::Link(LinkFailed::Withdrawn { primary }));
        }
        super::hooks::before_frame();
        match (&mut self.carrier, asking) {
            (Carrier::Tls { stream, .. }, Asking::Tls) => {
                match within(at, next_frame(stream)).await {
                    Ok(Ok(_)) if Instant::now() >= at => Err(Sent::Late),
                    Ok(Ok(frame)) => Ok(frame),
                    Ok(Err(error)) => Err(Sent::Link(LinkFailed::of_tls(primary, error, false))),
                    Err(_) => Err(Sent::Late),
                }
            }
            (Carrier::Quic(quic), Asking::Quic(query)) => {
                match within(at, next_frame(&mut query.recv)).await {
                    Ok(Ok(_)) if Instant::now() >= at => Err(Sent::Late),
                    Ok(Ok(frame)) => Ok(frame),
                    Ok(Err(error)) => Err(Sent::Link(LinkFailed::of_quic_io(
                        primary,
                        error,
                        &quic.connection,
                    ))),
                    Err(_) => Err(Sent::Late),
                }
            }
            _ => Err(Sent::Link(LinkFailed::Broken { primary })),
        }
    }

    /// The check of a frame of the answer to the query `id`, before its TSIG record and the
    /// reader. Over TLS the frame has the ID of the query, else it answers no query of the link.
    /// Over QUIC it keeps the rules of RFC 9250 section 4.3.3, else the connection closes with
    /// `DOQ_PROTOCOL_ERROR`.
    fn judge(&self, message: &[u8], id: u16) -> Result<(), LinkFailed> {
        let primary = self.primary;
        match &self.carrier {
            Carrier::Tls { .. } if id_of(message) != Some(id) => Err(LinkFailed::Stray { primary }),
            Carrier::Tls { .. } => Ok(()),
            Carrier::Quic(quic) => {
                super::doq::check(message).map_err(|reason| quic.broken(primary, reason))
            }
        }
    }

    /// The failure of a stream that ended where a frame was due: over QUIC a frame cut by the
    /// end of its stream breaks the protocol, and `None` leaves the rest to the reader.
    fn ended(&self, frame: &Frame) -> Option<LinkFailed> {
        match (&self.carrier, frame) {
            (Carrier::Quic(quic), Frame::Cut) => {
                Some(quic.broken(self.primary, "a frame cut by the end of its stream"))
            }
            _ => None,
        }
    }

    /// The end of a whole answer: over QUIC, the FIN of its stream within `at`, and nothing after
    /// it (RFC 9250 section 4.2). One octet is read, so octets after the answer break the protocol
    /// at once, also a part of a frame that would wait for the rest. A query stream that the
    /// primary stopped may not have carried the whole query or its FIN, so its answer is not taken.
    async fn finish(&mut self, asking: Asking<'g>, at: Instant) -> Result<(), Sent> {
        let Asking::Quic(mut query) = asking else {
            return Ok(());
        };
        let primary = self.primary;
        let Carrier::Quic(quic) = &self.carrier else {
            return Err(Sent::Link(LinkFailed::Broken { primary }));
        };
        if !(self.gate)() {
            return Err(Sent::Link(LinkFailed::Withdrawn { primary }));
        }
        super::hooks::before_frame();
        let mut octet = [0u8; 1];
        match within(at, query.recv.read(&mut octet)).await {
            Ok(Ok(_)) if Instant::now() >= at => return Err(Sent::Late),
            Ok(Ok(0)) => {}
            Ok(Ok(_)) => {
                return Err(Sent::Link(quic.broken(primary, "octets after the answer")));
            }
            Ok(Err(error)) => {
                return Err(Sent::Link(LinkFailed::of_quic_io(
                    primary,
                    error,
                    &quic.connection,
                )));
            }
            Err(_) => return Err(Sent::Late),
        }
        if let Some(code) = super::quic::stopped(&query.send.inner) {
            return Err(Sent::Link(LinkFailed::of_stopped(primary, code)));
        }
        query.done = true;
        Ok(())
    }

    /// Whether the wait `at` of the last read still holds as an exchange gives its result or opens
    /// the link again: the work after the read can outlast it.
    fn in_time(at: Instant) -> bool {
        super::hooks::before_result();
        Instant::now() < at
    }

    /// Whether the gate still holds as an exchange gives its result.
    fn holds(&self) -> Result<(), LinkFailed> {
        match (self.gate)() {
            true => Ok(()),
            false => Err(LinkFailed::Withdrawn {
                primary: self.primary,
            }),
        }
    }

    /// The SOA of `apex` at the primary of the link, by the checks of the SOA check over a stream,
    /// within the wait of an SOA check and never past `until`.
    ///
    /// # Errors
    ///
    /// [`XotCheckFailed::Refused`] where the primary refused the query in one whole frame that
    /// answers it, which leaves the link open. Any other failure leaves it broken.
    pub async fn check_soa(
        &mut self,
        apex: &Name<'_>,
        key: Option<&Arc<TsigKey>>,
        until: Instant,
    ) -> Result<Checked, XotCheckFailed> {
        self.begin().map_err(XotCheckFailed::Link)?;
        let primary = self.primary;
        let failed = |failed| XotCheckFailed::Check {
            failed: Box::new(failed),
            extended: None,
        };
        let question = Question {
            name: apex.clone().into_owned(),
            qtype: RecordType::SOA,
            qclass: Class::IN,
        };
        let query = self
            .query(&question, None, key)
            .map_err(|error| failed(CheckFailed::Socket(error)))?;
        let at = until.min(Instant::now() + CHECK_WAIT);
        let timed_out = || {
            failed(CheckFailed::Socket(UpstreamError::TimedOut {
                address: Destination::Address(primary),
            }))
        };
        let mut asking = self
            .send(&query.framed, at)
            .await
            .map_err(|sent| sent.checked(timed_out))?;
        let bytes = match self
            .frame(&mut asking, at)
            .await
            .map_err(|sent| sent.checked(timed_out))?
        {
            Frame::Message(bytes) => bytes,
            ended @ (Frame::End | Frame::Cut) => {
                if let Carrier::Quic(quic) = &self.carrier {
                    let _ = ended;
                    return Err(XotCheckFailed::Link(
                        quic.broken(primary, "the stream ended before the whole answer"),
                    ));
                }
                return Err(failed(CheckFailed::Socket(UpstreamError::ConnectionLost {
                    address: Destination::Address(primary),
                })));
            }
        };
        self.judge(&bytes, query.id).map_err(XotCheckFailed::Link)?;
        let mut octets = match &query.asked {
            None => bytes,
            Some(asked) => asked.check_reply(&bytes, unix_now()).map_err(|fault| {
                crate::telemetry::count_tsig_reply(Some(&fault));
                failed(CheckFailed::Tsig { primary, fault })
            })?,
        };
        if query.asked.is_some() {
            crate::telemetry::count_tsig_reply(None);
        }
        let reply = match read_reply(&mut octets, query.id, &question, &question.name, false) {
            Read::Reply(reply) => reply,
            Read::Unparsable(source) => {
                return Err(failed(CheckFailed::StreamUnreadable { primary, source }));
            }
            Read::NotOurs | Read::CaseMismatch => {
                return Err(failed(CheckFailed::StreamMismatch { primary }));
            }
        };
        if reply.flags.truncated() {
            return Err(failed(CheckFailed::TruncatedOverStream { primary }));
        }
        let extended = Extended::of(&reply);
        let judged = judged(&reply, primary, apex, true);
        if matches!(
            judged,
            Ok(_)
                | Err(CheckFailed::Code {
                    rcode: Rcode::REFUSED,
                    ..
                })
        ) {
            self.finish(asking, at)
                .await
                .map_err(|sent| sent.checked(timed_out))?;
        }
        if !Self::in_time(at) {
            return Err(timed_out());
        }
        self.holds().map_err(XotCheckFailed::Link)?;
        match judged {
            Ok(checked) => {
                self.open = true;
                Ok(checked)
            }
            Err(CheckFailed::Code {
                rcode: Rcode::REFUSED,
                ..
            }) => {
                self.open = true;
                Err(XotCheckFailed::Refused { primary, extended })
            }
            Err(failed) => Err(XotCheckFailed::Check {
                failed: Box::new(failed),
                extended,
            }),
        }
    }

    /// A whole answer to the AXFR or the IXFR of `ask`, read through a padded `Reader` under
    /// `limits`, signed by `key` where there is one, as the transfer over TCP reads it: each message
    /// within [`crate::transfer::MESSAGE_WAIT`], the whole within
    /// [`crate::transfer::TRANSFER_TIME`] and never past `until`.
    ///
    /// # Errors
    ///
    /// [`XotTransferFailed::Refused`] where the IXFR got FORMERR, NOTIMP or REFUSED in one whole
    /// first frame that answers it, which leaves the link open for the AXFR. Any other failure
    /// leaves it broken.
    pub async fn transfer(
        &mut self,
        apex: &Name<'_>,
        ask: XotAsk<'_>,
        key: Option<&Arc<TsigKey>>,
        limits: Limits,
        until: Instant,
    ) -> Result<Received, XotTransferFailed> {
        self.begin().map_err(XotTransferFailed::Link)?;
        let primary = self.primary;
        let failed = |failed| XotTransferFailed::Transfer {
            failed: Box::new(failed),
            extended: None,
        };
        let until = until.min(Instant::now() + TRANSFER_TIME);
        let (qtype, authority, mode) = match ask {
            XotAsk::Axfr => (RecordType::AXFR, None, Mode::Axfr),
            XotAsk::Ixfr(copy) => (
                RecordType::IXFR,
                Some(Record::new(
                    apex.clone().into_owned(),
                    Class::IN,
                    Ttl::ZERO,
                    RData::Soa(copy.clone().into_owned()),
                )),
                Mode::Ixfr {
                    serial: copy.serial,
                    datagram: false,
                },
            ),
        };
        let question = Question {
            name: apex.clone().into_owned(),
            qtype,
            qclass: Class::IN,
        };
        let query = self
            .query(&question, authority, key)
            .map_err(|error| failed(TransferFailed::Socket(error)))?;
        let mut reader = Reader::new(query.id, apex.clone().into_owned(), mode, limits).padded();
        let mut check = Check::new(query.asked.as_ref(), unix_now);
        let mut wait = Wait::from_now(until);
        let mut asking = self
            .send(&query.framed, wait.at)
            .await
            .map_err(|sent| sent.transferred(|| wait.passed(primary)))?;
        let mut messages = 0usize;
        let mut octets = 0usize;
        let mut expire = None;
        loop {
            let message = match self
                .frame(&mut asking, wait.at)
                .await
                .map_err(|sent| sent.transferred(|| wait.passed(primary)))?
            {
                Frame::Message(message) => message,
                ended @ (Frame::End | Frame::Cut) => {
                    if let Some(failed) = self.ended(&ended) {
                        return Err(XotTransferFailed::Link(failed));
                    }
                    let cut = match messages {
                        0 => None,
                        _ => check.finish_cut(primary),
                    };
                    return Err(failed(cut.unwrap_or_else(|| TransferFailed::Stream {
                        primary,
                        source: reader.finish(),
                    })));
                }
            };
            self.judge(&message, query.id)
                .map_err(XotTransferFailed::Link)?;
            messages += 1;
            metrics::counter!(crate::telemetry::SECONDARY_TRANSFER_OCTETS)
                .increment(message.len() as u64);
            octets = octets.saturating_add(message.len());
            if check.signs() && octets > limits.octets {
                return Err(failed(TransferFailed::Stream {
                    primary,
                    source: TransferError::TooLarge(Bound::Octets),
                }));
            }
            let read = check.next(&message, primary).map_err(failed)?;
            let step = match reader.read(&read) {
                Ok(step) => step,
                Err(source) => {
                    let extended = Message::parse(&read)
                        .ok()
                        .and_then(|reply| Extended::of(&reply));
                    let fallback = matches!(
                        (messages, &source, ask),
                        (
                            1,
                            TransferError::Rcode(Rcode::FORMERR | Rcode::NOTIMP | Rcode::REFUSED),
                            XotAsk::Ixfr(_)
                        )
                    ) && matches(&read, query.id, &question, &question.name);
                    let checked = check.finish(primary);
                    if let (true, Ok(()), TransferError::Rcode(rcode)) =
                        (fallback, &checked, &source)
                    {
                        self.finish(asking, wait.at)
                            .await
                            .map_err(|sent| sent.transferred(|| wait.passed(primary)))?;
                        if !Self::in_time(wait.at) {
                            return Err(failed(wait.passed(primary)));
                        }
                        self.holds().map_err(XotTransferFailed::Link)?;
                        self.open = true;
                        return Err(XotTransferFailed::Refused {
                            primary,
                            rcode: *rcode,
                            extended,
                        });
                    }
                    let failed = checked
                        .err()
                        .unwrap_or(TransferFailed::Stream { primary, source });
                    return Err(XotTransferFailed::Transfer {
                        failed: Box::new(failed),
                        extended,
                    });
                }
            };
            if messages == 1 {
                expire = expire_of(&read);
            }
            match step {
                Step::More(next) => reader = next,
                Step::Done(transferred) => {
                    check.finish(primary).map_err(failed)?;
                    self.finish(asking, wait.at)
                        .await
                        .map_err(|sent| sent.transferred(|| wait.passed(primary)))?;
                    if !Self::in_time(wait.at) {
                        return Err(failed(wait.passed(primary)));
                    }
                    self.holds().map_err(XotTransferFailed::Link)?;
                    self.open = true;
                    return Ok(Received::new(transferred, expire, true));
                }
            }
            wait = Wait::from_now(until);
        }
    }
}

/// The failure of a send or a read of a frame: of the link, or of the wait.
enum Sent {
    Link(LinkFailed),
    Late,
}

impl Sent {
    fn checked(self, late: impl FnOnce() -> XotCheckFailed) -> XotCheckFailed {
        match self {
            Self::Link(failed) => XotCheckFailed::Link(failed),
            Self::Late => late(),
        }
    }

    fn transferred(self, late: impl FnOnce() -> TransferFailed) -> XotTransferFailed {
        match self {
            Self::Link(failed) => XotTransferFailed::Link(failed),
            Self::Late => XotTransferFailed::Transfer {
                failed: Box::new(late()),
                extended: None,
            },
        }
    }
}
