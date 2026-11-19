//! The body of a request of HTTP/3, which streams from its stream, and the fate of that body,
//! which the task of the request reads while the router owns the body (review H3-P-005).

use std::pin::Pin;
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::task::{Context, Poll, ready};

use h3::error::Code;
use hyper::body::{Bytes, Frame};
use tokio::sync::Notify;

/// The receive half of a request stream.
pub(super) type Recv = h3::server::RequestStream<http3_quic::RecvStream, Bytes>;

/// What a step of the body is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Event {
    /// A part of the data of this many octets.
    Part(usize),
    /// The true end of the data, after its trailers.
    End,
    /// The stream broke off: a reset of the peer, a breach of the glue, or a lost connection.
    Broken,
}

/// How a body ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Outcome {
    /// The data ended, as long as its `Content-Length` said where it said one.
    Ended,
    /// The data passed its `Content-Length`, or ended short of it (RFC 9114 section 4.1.2).
    Malformed,
    /// The stream broke off.
    Cancelled,
}

impl Outcome {
    /// The code that the stream resets with, for an outcome that is a failure.
    pub(super) const fn code(self) -> Option<Code> {
        match self {
            Self::Ended => None,
            Self::Malformed => Some(Code::H3_MESSAGE_ERROR),
            Self::Cancelled => Some(Code::H3_REQUEST_CANCELLED),
        }
    }
}

/// The length of a body held to its `Content-Length`: a pure machine of its events.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Length {
    declared: Option<u64>,
    received: u64,
    settled: Option<Outcome>,
}

impl Length {
    /// The length of a body whose head declared `declared` octets, or none.
    pub(super) const fn new(declared: Option<u64>) -> Self {
        Self {
            declared,
            received: 0,
            settled: None,
        }
    }

    /// Take `event`, and say how the body ended, or `None` while it goes on. Once it ended, every
    /// later event gives the same outcome.
    pub(super) fn step(&mut self, event: Event) -> Option<Outcome> {
        if self.settled.is_some() {
            return self.settled;
        }
        let outcome = match event {
            Event::Part(octets) => {
                self.received = self
                    .received
                    .saturating_add(u64::try_from(octets).unwrap_or(u64::MAX));
                match self.declared {
                    Some(declared) if self.received > declared => Some(Outcome::Malformed),
                    _ => None,
                }
            }
            Event::End => match self.declared {
                Some(declared) if self.received != declared => Some(Outcome::Malformed),
                _ => Some(Outcome::Ended),
            },
            Event::Broken => Some(Outcome::Cancelled),
        };
        self.settled = outcome;
        outcome
    }
}

/// The receive half of a request that its body gave back when it dropped, with its reader.
struct Returned {
    stream: Recv,
    data: http3_quic::DataReader,
    /// The data reached its end, so no reset can come any more.
    ended: bool,
}

/// The fate of the body of one request, which the body writes once and the task of the request
/// reads, and the receive half that the body gives back when it drops.
#[derive(Default)]
pub(super) struct Fate {
    /// Written once, by the body.
    outcome: OnceLock<Outcome>,
    /// Told when the outcome is written. `notify_one` keeps a permit where nobody waits yet, so
    /// an outcome written between a read and the wait still wakes it.
    told: Notify,
    returned: Mutex<Option<Returned>>,
    /// Told when the body gives its receive half back, with the same permit.
    gave_back: Notify,
}

impl Fate {
    /// Write `outcome`, unless one is written already.
    fn settle(&self, outcome: Outcome) {
        if self.outcome.set(outcome).is_ok() {
            self.told.notify_one();
        }
    }

    /// The code of the reset of a body that failed, or `None` for one that goes on or ended.
    fn failed(&self) -> Option<Code> {
        self.outcome.get().copied().and_then(Outcome::code)
    }

    /// Resolves with the code of the reset once the body fails, and never for one that ends.
    pub(super) async fn failure(&self) -> Code {
        loop {
            let told = self.told.notified();
            if let Some(code) = self.failed() {
                return code;
            }
            told.await;
        }
    }

    /// Resolves with `H3_REQUEST_CANCELLED` once the client resets the receive half that the body
    /// gave back, and never while the body is alive or after its data ended (review H3-X-201).
    ///
    /// It reads that half and drops what it reads, as h2 does with a body that its handler
    /// dropped, so the client can send to its end, and a reset shows at once. A reset with
    /// `H3_NO_ERROR` is a client that stops sending a body that the answer does not need: no
    /// cancel (RFC 9114 section 4.1).
    pub(super) async fn reset(&self) -> Code {
        loop {
            let told = self.gave_back.notified();
            if self.returned().is_some() {
                break;
            }
            told.await;
        }
        std::future::poll_fn(|cx| {
            let mut returned = self.returned();
            let Some(back) = returned.as_mut().filter(|back| !back.ended) else {
                return Poll::Pending;
            };
            loop {
                match ready!(back.data.poll_next(&mut back.stream, cx)) {
                    Ok(Some(_)) => {}
                    Ok(None) => {
                        back.ended = true;
                        return Poll::Pending;
                    }
                    Err(h3::error::StreamError::RemoteTerminate { code, .. })
                        if code == Code::H3_NO_ERROR =>
                    {
                        back.ended = true;
                        return Poll::Pending;
                    }
                    Err(_) => return Poll::Ready(Code::H3_REQUEST_CANCELLED),
                }
            }
        })
        .await
    }

    /// The receive half that the body gave back, if it dropped.
    pub(super) fn take_returned(&self) -> Option<Recv> {
        self.returned().take().map(|back| back.stream)
    }

    fn returned(&self) -> std::sync::MutexGuard<'_, Option<Returned>> {
        self.returned.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Why a body broke off. The guard of the body answers it with 400, which the task of the request
/// never sends: it reads the [`Fate`] first and resets the stream.
#[derive(Debug, thiserror::Error)]
pub(super) enum Broken {
    #[error("the body does not hold the length that its head declared")]
    Malformed,
    #[error("the stream of the body broke off")]
    Cancelled,
}

/// The body of a request, read from its stream as the router asks for it.
///
/// It holds the data to its `Content-Length`, and writes its [`Fate`]. When it drops, it gives its
/// receive half back to the task of the request, so a body that the router never read to its end
/// stops only after the answer went out whole, with `H3_NO_ERROR` (RFC 9114 section 4.1). Dropped
/// with the body, the glue would stop it with `H3_REQUEST_CANCELLED`, before a 413 went out.
pub(super) struct Body {
    stream: Option<(Recv, http3_quic::DataReader)>,
    length: Length,
    fate: Arc<Fate>,
    done: bool,
}

impl Body {
    pub(super) fn new(
        stream: Recv,
        data: http3_quic::DataReader,
        declared: Option<u64>,
        fate: Arc<Fate>,
    ) -> Self {
        Self {
            stream: Some((stream, data)),
            length: Length::new(declared),
            fate,
            done: false,
        }
    }
}

impl hyper::body::Body for Body {
    type Data = Bytes;
    type Error = Broken;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Broken>>> {
        let this = self.get_mut();
        if this.done {
            return Poll::Ready(None);
        }
        let Some((stream, data)) = this.stream.as_mut() else {
            return Poll::Ready(None);
        };
        let (event, part) = match ready!(data.poll_next(stream, cx)) {
            Ok(Some(part)) => (Event::Part(part.len()), Some(part)),
            Ok(None) => (Event::End, None),
            Err(_) => (Event::Broken, None),
        };
        let Some(outcome) = this.length.step(event) else {
            return Poll::Ready(part.map(|part| Ok(Frame::data(part))));
        };
        this.done = true;
        // Written before the error goes to the router, so the task reads it before any answer.
        this.fate.settle(outcome);
        Poll::Ready(match outcome {
            Outcome::Ended => None,
            Outcome::Malformed => Some(Err(Broken::Malformed)),
            Outcome::Cancelled => Some(Err(Broken::Cancelled)),
        })
    }

    fn is_end_stream(&self) -> bool {
        self.done
    }
}

impl Drop for Body {
    fn drop(&mut self) {
        if let Some((stream, data)) = self.stream.take() {
            *self.fate.returned() = Some(Returned {
                stream,
                data,
                ended: self.done,
            });
            self.fate.gave_back.notify_one();
        }
    }
}
