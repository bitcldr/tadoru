//! DNS over HTTPS on HTTP/3 to an upstream (RFC 9114, RFC 8484): one QUIC connection per key, on
//! the endpoint that DoQ shares, and one request stream per query.
//!
//! The rules of an answer are those of DoH on HTTP/2 (`doh.rs`), word for word: a POST with ID 0,
//! a 2xx status of the media type `application/dns-message`, a body of at most 65535 octets, and
//! the `Age` off the lifetimes. Two rules are new: the header section of a response and of its
//! trailers is at most 16 KiB, decoded, and a query that its resolution drops resets its request
//! stream (`http3_quic.rs`). The client offers `h3` alone and never falls back to HTTP/2 or to plain
//! DNS (`11-console-parity/05-resolver-and-forwarders.md`, "DoH over HTTP/3").
//!
//! A GOAWAY ends new requests on its connection. `h3` 0.0.8 does not give a client the ID of a
//! GOAWAY, so a request at or above it fails where the server resets it, as RFC 9114 section 5.2
//! asks, or where the connection closes, and otherwise at its deadline (decision 660). A request
//! that waits for the credit of a stream when the GOAWAY comes opens none and moves to a new
//! connection.

use std::net::SocketAddr;
use std::pin::pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use bytes::{Buf, Bytes};
use dns_proto::ProtoError;
use h3::ConnectionState;
use h3::error::{Code, ConnectionError, LocalError, StreamError};
use h3::quic::ConnectionErrorIncoming;
use http::header::{ACCEPT, CONTENT_TYPE};
use metrics::counter;
use quinn::crypto::rustls::QuicClientConfig;
use rustls::pki_types::ServerName;
use tadoru_core::Destination;
use tokio::sync::watch;
use tokio::time::Instant;

use crate::UpstreamError;
use crate::allowance::BoundStep;
use crate::budget::SocketBudget;
use crate::client::{SendPermit, Sends};
use crate::connections::{Key, OpenConnection, Outbound, Pool, SWEEP_EVERY};
use crate::doh::{Answer, MEDIA_TYPE, MOST_BODY, authority, head};
use crate::http3_cut::{self, CutFrame};
use crate::http3_quic::{self, Opened};
use crate::proxy::Way;
use crate::quic::Endpoints;
use crate::telemetry::UPSTREAM_HANDSHAKES;
use crate::upstream::{UpstreamAddress, UpstreamProtocol};

/// The protocol in the words of an error.
const PROTOCOL: &str = "HTTP/3";

/// DNS over HTTPS on HTTP/3 to every upstream: the QUIC client of HTTP/3, the endpoint of each
/// address family that DoQ shares, and the pool of the connections.
#[derive(Clone)]
pub(crate) struct Http3 {
    client: quinn::ClientConfig,
    endpoints: Endpoints,
    pool: Pool<H3Connection>,
}

impl Http3 {
    /// DNS over HTTPS on HTTP/3 on `crypto`, the client of `TlsClients` with the ALPN `h3`, from
    /// `endpoints`, which every protocol over QUIC shares. This starts the task that closes idle
    /// connections, so it needs a tokio runtime.
    pub(crate) fn new(crypto: Arc<QuicClientConfig>, endpoints: Endpoints) -> Self {
        let pool = Pool::default();
        pool.sweep_every(SWEEP_EVERY);
        Self {
            client: http3_quic::client_config(crypto),
            endpoints,
            pool,
        }
    }

    /// Give the pool the outbound rules of a revision. The caller holds the lock of the endpoints
    /// (`Endpoints::set_rules`). The pool forgets a connection that breaks the rules, and the
    /// connection closes once the last query on it drops its handle.
    pub(crate) fn take_rules(&self, rules: Outbound) {
        drop(self.pool.set_rules(rules));
    }

    /// Whether this and `other` share one pool of connections.
    pub(crate) fn same_as(&self, other: &Self) -> bool {
        self.pool.same_as(&other.pool)
    }

    /// Whether `address` has an open connection, so a query to it takes no new socket.
    pub(crate) fn is_open(&self, address: &UpstreamAddress) -> bool {
        self.pool.is_open(&Key::of(
            UpstreamProtocol::Http3,
            address,
            &Way::unstamped(address),
        ))
    }

    /// Send `query`, a whole DNS message with ID 0, to `address`, and wait for its answer until
    /// `deadline`.
    ///
    /// The resend rules of DoH hold, with the rule of a rejected request (decision 659, Q3): a query
    /// that finds its connection closed or going away sent nothing and moves to a new connection
    /// once, and a query that loses a connection which answered before goes again once on a new
    /// connection. A query that its server reset or refused, or whose connection was going away,
    /// fails with no resend.
    pub(crate) async fn ask(
        &self,
        address: &UpstreamAddress,
        query: &[u8],
        deadline: Instant,
        budget: &SocketBudget,
        sends: &Sends,
    ) -> Result<Answer, UpstreamError> {
        let target = address.peer();
        let (Some(name), Some(path)) = (address.server_name(), address.path()) else {
            // `Upstream::http3` takes a name and a path, so no address of HTTP/3 lacks one.
            return Err(UpstreamError::no_transport(UpstreamProtocol::Http3));
        };
        // QUIC never goes through a proxy, so a name fails here, before anything is taken.
        let at = crate::client::direct(address)?;
        if query.len() > MOST_BODY {
            return Err(UpstreamError::Unparsable {
                address: target.clone(),
                source: ProtoError::MessageTooLong { len: query.len() },
            });
        }
        let key = Key::of(UpstreamProtocol::Http3, address, &Way::unstamped(address));
        let uri = format!(
            "https://{}{path}",
            authority(name, crate::upstream::port_of(target))
        );
        let body = Bytes::copy_from_slice(query);
        // Taken before anything is set up, as for DoH and DoQ.
        let mut first = sends
            .take(UpstreamProtocol::Http3, BoundStep::Initial)
            .map_err(|ceiling| UpstreamError::Bounded {
                address: target.clone(),
                replied: false,
                ceiling,
            })?;
        let mut again: Option<SendPermit<'_>> = None;
        let asking = async {
            let mut resent = false;
            let mut moved = false;
            loop {
                let pooled = self
                    .pool
                    .get(&key, deadline, |_| {
                        self.clone().open(at, name.clone(), budget.clone())
                    })
                    .await
                    .map_err(|error| error.upstream(target))?;
                let permit = match again.as_mut() {
                    Some(permit) => permit,
                    None => &mut first,
                };
                let asked = pooled
                    .connection
                    .ask(&uri, body.clone(), target, permit)
                    .await;
                if asked.is_err() && !pooled.connection.is_open() {
                    self.pool.lost(&key, pooled.generation);
                }
                match asked {
                    Ok(answer) => return Ok(answer),
                    Err(Refusal::Failed(error)) => return Err(error),
                    Err(Refusal::Closed) => {
                        self.pool.lost(&key, pooled.generation);
                        if !moved {
                            moved = true;
                            continue;
                        }
                        return Err(UpstreamError::ConnectionLost {
                            address: target.clone(),
                        });
                    }
                    Err(Refusal::Lost { served }) => {
                        self.pool.lost(&key, pooled.generation);
                        if served && !resent {
                            resent = true;
                            if first.sent() {
                                again = Some(sends.take_resend(UpstreamProtocol::Http3, target)?);
                            }
                            continue;
                        }
                        return Err(UpstreamError::ConnectionLost {
                            address: target.clone(),
                        });
                    }
                }
            }
        };
        let asked = tokio::time::timeout_at(deadline, asking)
            .await
            .unwrap_or(Err(UpstreamError::TimedOut {
                address: target.clone(),
            }));
        first.done();
        if let Some(again) = again {
            again.done();
        }
        asked
    }

    /// Connect to `target` for `name` from the endpoint of its family, check that the server chose
    /// `h3`, and start HTTP/3 with its driver. The pool checks the local address of the endpoint
    /// again once this ends.
    async fn open(
        self,
        target: SocketAddr,
        name: ServerName<'static>,
        budget: SocketBudget,
    ) -> Result<(H3Connection, SocketAddr), UpstreamError> {
        let (connection, local) = self
            .endpoints
            .connect(&self.client, target, &name, &budget, &self.pool)
            .await?;
        // rustls refuses a server that chooses another protocol or none in a handshake of QUIC
        // (RFC 9001 section 8.1). The check stays, before an octet of HTTP/3 goes out, as DoH
        // checks `h2`, so a change of the TLS stack cannot start HTTP/3 on another protocol.
        let chosen = connection
            .handshake_data()
            .and_then(|data| data.downcast::<quinn::crypto::rustls::HandshakeData>().ok())
            .and_then(|data| data.protocol);
        if chosen.as_deref() != Some(b"h3".as_slice()) {
            connection.close(quinn::VarInt::from_u32(0), b"");
            let why = "the server did not choose HTTP/3 (h3) in the TLS handshake";
            return Err(UpstreamError::Handshake {
                address: Destination::Address(target),
                category: String::from(why),
                source: crate::error::Withheld(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    why,
                )),
            });
        }
        // quinn does not say whether the handshake resumed a session, so the label says so.
        counter!(
            UPSTREAM_HANDSHAKES,
            "protocol" => UpstreamProtocol::Http3.label(),
            "resumed" => "unknown",
        )
        .increment(1);
        let (mut driver, sender) = http3_quic::builder()
            .build::<_, _, Bytes>(http3_quic::Connection::new(connection.clone()))
            .await
            .map_err(|error| {
                UpstreamError::handshake(Destination::Address(target), std::io::Error::other(error))
            })?;
        let (driven, state) = watch::channel(Driven::Open);
        // The driver reads the control stream and the QPACK streams. It ends once the connection
        // closes: the server closed it, it broke, or the last handle of the connection dropped,
        // which `h3` answers with `H3_NO_ERROR`. It holds no handle of its own.
        tokio::spawn(async move {
            std::future::poll_fn(|cx| {
                let ended = driver.poll_close(cx).is_ready();
                if ended {
                    driven.send_replace(Driven::Ended);
                    return std::task::Poll::Ready(());
                }
                if driver.is_closing() {
                    driven.send_if_modified(|now| {
                        let was = *now;
                        *now = Driven::Closing;
                        was == Driven::Open
                    });
                }
                std::task::Poll::Pending
            })
            .await;
        });
        Ok((
            H3Connection {
                sender,
                quic: connection,
                state,
                served: Arc::new(AtomicBool::new(false)),
                broke: Arc::new(AtomicBool::new(false)),
                _open: Arc::new(OpenConnection::new(UpstreamProtocol::Http3)),
            },
            local,
        ))
    }

    /// The open connection of `address`, for a test that watches it.
    #[cfg(test)]
    pub(crate) fn pooled(&self, address: &UpstreamAddress) -> Option<H3Connection> {
        self.pool.open_of(&Key::of(
            UpstreamProtocol::Http3,
            address,
            &Way::unstamped(address),
        ))
    }
}

/// What the driver of a connection saw last.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Driven {
    /// No GOAWAY yet.
    Open,
    /// A GOAWAY came, and no new request starts here.
    Closing,
    /// The connection ended, and the driver with it.
    Ended,
}

/// Why a query on an open connection got no answer.
#[derive(Debug)]
enum Refusal {
    /// Nothing left: the connection was closed or going away before the stream opened.
    Closed,
    /// The connection failed before the answer. `served` says whether it answered a query before
    /// this one, which makes a send on a new connection worth its cost.
    Lost { served: bool },
    /// The attempt fails, with no resend.
    Failed(UpstreamError),
}

/// One connection of HTTP/3 to one upstream, shared by every query for its key. Each query takes
/// a request stream of its own, and a query past the stream limit of the server waits for one. A
/// clone is another handle. The connection closes once the last handle drops.
#[derive(Clone)]
pub(crate) struct H3Connection {
    sender: h3::client::SendRequest<http3_quic::Opener, Bytes>,
    quic: quinn::Connection,
    state: watch::Receiver<Driven>,
    /// The connection delivered an answer. As with DoH, a peer that sends a bad answer wins one
    /// more send of a query at most.
    served: Arc<AtomicBool>,
    /// This client closed the connection for a fault of the server that `h3` does not record: a
    /// DATA frame cut by the end of its stream. Set before the close, so every other request on
    /// the connection fails with no resend, whether or not the driver saw the close yet (review
    /// HP-X-001).
    broke: Arc<AtomicBool>,
    _open: Arc<OpenConnection>,
}

impl H3Connection {
    /// Whether a new request can start here: no close and no GOAWAY.
    fn is_open(&self) -> bool {
        self.quic.close_reason().is_none() && !self.going_away()
    }

    /// Whether a GOAWAY came or the connection ended: by the watch of the driver, or by the flag of
    /// `h3`, which it sets in the poll of the driver before the watch changes (review H3C-A-002).
    fn going_away(&self) -> bool {
        *self.state.borrow() != Driven::Open || self.sender.is_closing()
    }

    /// What the driver saw last, for a test that waits on it.
    #[cfg(test)]
    pub(crate) fn driven(&self) -> watch::Receiver<Driven> {
        self.state.clone()
    }

    /// POST `body` to `uri` on a request stream of this connection, and read the answer of
    /// `target`. The phases and their outcomes are those of the table of "The outcome of each
    /// phase" in the design.
    async fn ask(
        &self,
        uri: &str,
        body: Bytes,
        target: &Destination,
        permit: &mut SendPermit<'_>,
    ) -> Result<Answer, Refusal> {
        if !self.is_open() {
            return Err(Refusal::Closed);
        }
        let served = self.served.load(Ordering::Relaxed);
        let request = http::Request::post(uri)
            .header(CONTENT_TYPE, MEDIA_TYPE)
            .header(ACCEPT, MEDIA_TYPE)
            .body(())
            // A name and a path that the configuration checked always make a URI.
            .map_err(|_| Refusal::Failed(UpstreamError::no_transport(UpstreamProtocol::Http3)))?;
        // The query counts as sent once its stream opens, on any way out of this function, a
        // cancel included.
        let opened = Opened::default();
        let mut marks = Marks {
            permit,
            opened: opened.clone(),
        };
        let mut sender = self.sender.clone();
        let mut state = self.state.clone();
        let mut open = pin!(opened.scope(sender.send_request(request)));
        // Each poll of the start, while its stream is not open, reads the flag of `h3` first: `h3`
        // sets it when it reads a GOAWAY, before the driver tells the watch, and a credit that
        // wakes the start then opens nothing (review H3C-K-001).
        let mut start = pin!(std::future::poll_fn(|cx| {
            if !opened.is_set() && self.going_away() {
                return std::task::Poll::Ready(None);
            }
            open.as_mut().poll(cx).map(Some)
        }));
        let started = loop {
            tokio::select! {
                biased;
                // A GOAWAY, or the end of the connection, while the request waits for the credit
                // of a stream: it drops its open, so no HEADERS leave after the GOAWAY. First, so
                // a credit that comes with the GOAWAY opens nothing (review H3C-X-001).
                _ = state.wait_for(|driven| *driven != Driven::Open), if !opened.is_set() => {
                    if !opened.is_set() {
                        return Err(Refusal::Closed);
                    }
                }
                started = &mut start => match started {
                    Some(started) => break started,
                    None => return Err(Refusal::Closed),
                },
            }
        };
        marks.settle();
        let mut stream = match started {
            Ok(stream) => stream,
            // Nothing left before the stream opened, whatever the error: a GOAWAY that `h3` saw
            // first, or a connection that ended in the wait for credit. The request moves once
            // (reviews H3C-X-002, H3C-A-002).
            Err(_) if !opened.is_set() => return Err(Refusal::Closed),
            Err(error) => return Err(self.refused(error, served, target)),
        };
        stream
            .send_data(body)
            .await
            .map_err(|error| self.refused(error, served, target))?;
        stream
            .finish()
            .await
            .map_err(|error| self.refused(error, served, target))?;
        let response = stream
            .recv_response()
            .await
            .map_err(|error| self.refused(error, served, target))?;
        let age = head(response.status(), response.headers(), target).map_err(Refusal::Failed)?;
        // `h3` 0.0.8 panics in `recv_trailers` where it reads the end of the stream only after it
        // handed out the last octets of a DATA frame that is cut short, so the reads of the body
        // and the trailers run under the guard (decision 685, `http3_cut.rs`).
        let read = http3_cut::guard(async {
            let mut answer = Body::default();
            while let Some(mut chunk) = stream
                .recv_data()
                .await
                .map_err(|error| self.refused(error, false, target))?
            {
                // The client stops reading past the bound, and the drop of the stream stops it.
                answer
                    .take(&chunk.copy_to_bytes(chunk.remaining()))
                    .map_err(|TooLong| {
                        Refusal::Failed(UpstreamError::Unparsable {
                            address: target.clone(),
                            source: ProtoError::MessageTooLong { len: MOST_BODY + 1 },
                        })
                    })?;
                #[cfg(test)]
                tests::took(answer.0.len());
            }
            // `None` ends the body, at the end of the stream or at trailers. The trailers pass the
            // bound of a header section, and the stream must end after them (review H3C-P-004).
            stream
                .recv_trailers()
                .await
                .map_err(|error| self.refused(error, false, target))?;
            Ok(answer)
        });
        let answer = read.await.map_err(|CutFrame| {
            // A frame cut by the clean end of its stream is a connection error of type
            // `H3_FRAME_ERROR` (RFC 9114 section 7.1), as `h3` closes it where it read the end
            // before it took the octets. The mark comes first, so the other requests on the
            // connection fail with no resend. The pool then forgets the connection.
            self.broke.store(true, Ordering::SeqCst);
            let frame_error = quinn::VarInt::from_u64(Code::H3_FRAME_ERROR.value());
            self.quic
                .close(frame_error.unwrap_or(quinn::VarInt::MAX), b"");
            Refusal::Failed(UpstreamError::Protocol {
                address: target.clone(),
                protocol: PROTOCOL,
                reason: CutFrame::REASON,
            })
        })??;
        self.served.store(true, Ordering::Relaxed);
        Ok(Answer {
            bytes: answer.into_bytes(),
            age,
        })
    }

    /// The refusal of a request that `h3` failed with `error`. `served` says whether a resend is
    /// worth its cost where the connection broke. A reset by the server, a local error of `h3` for a
    /// fault of the server, and a break of a connection that was going away fail with no resend.
    fn refused(&self, error: StreamError, served: bool, target: &Destination) -> Refusal {
        let broke = |reason| {
            Refusal::Failed(UpstreamError::Protocol {
                address: target.clone(),
                protocol: PROTOCOL,
                reason,
            })
        };
        // The close of a cut DATA frame reaches the other requests as a local close of quinn,
        // which `h3` does not record as a fault (review HP-X-001).
        if self.broke.load(Ordering::SeqCst) {
            return broke("a connection that broke HTTP/3");
        }
        match error {
            StreamError::HeaderTooBig { .. } => broke("a header section over 16 KiB"),
            StreamError::StreamError { .. } => broke("a request stream that broke HTTP/3"),
            StreamError::ConnectionError(ConnectionError::Local {
                error: LocalError::Application { code, .. },
            }) if code != Code::H3_NO_ERROR => broke("a connection that broke HTTP/3"),
            // Only the glue raises an internal error: a stream past its bound of octets, which
            // closes the connection (review H3C-A-001).
            StreamError::ConnectionError(ConnectionError::Remote(
                ConnectionErrorIncoming::InternalError(_),
            )) => broke("a stream past its bound of octets"),
            // `h3` refuses a request after a GOAWAY before it opens anything.
            StreamError::RemoteClosing => Refusal::Closed,
            StreamError::RemoteTerminate { .. } => Refusal::Failed(UpstreamError::ConnectionLost {
                address: target.clone(),
            }),
            _ if self.going_away() => Refusal::Failed(UpstreamError::ConnectionLost {
                address: target.clone(),
            }),
            _ => Refusal::Lost { served },
        }
    }
}

/// The permit of a query, marked sent at its drop where the stream of the query opened, so a
/// cancel after the open keeps the query counted, as the rule of DoQ.
struct Marks<'a, 'b> {
    permit: &'a mut SendPermit<'b>,
    opened: Opened,
}

impl Marks<'_, '_> {
    /// Mark the permit now, where the stream opened.
    fn settle(&mut self) {
        if self.opened.is_set() {
            self.permit.mark_sent();
        }
    }
}

impl Drop for Marks<'_, '_> {
    fn drop(&mut self) {
        self.settle();
    }
}

/// The body of an answer, at most [`MOST_BODY`] octets.
#[derive(Debug, Default)]
pub(crate) struct Body(Vec<u8>);

/// A body past [`MOST_BODY`] octets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct TooLong;

impl Body {
    /// Take `chunk`, or refuse it where the body would pass [`MOST_BODY`] octets.
    pub(crate) fn take(&mut self, chunk: &[u8]) -> Result<(), TooLong> {
        if self.0.len() + chunk.len() > MOST_BODY {
            return Err(TooLong);
        }
        self.0.extend_from_slice(chunk);
        Ok(())
    }

    /// The octets taken, in order.
    pub(crate) fn into_bytes(self) -> Vec<u8> {
        self.0
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
