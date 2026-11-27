//! DNS over QUIC to an upstream (RFC 9250): one QUIC connection per key, and one stream per query.
//!
//! The QUIC endpoint of each address family (`quic.rs`) serves every DoQ upstream, and each DoQ
//! connection opens on it with the client config of DoQ. A query opens a
//! bidirectional stream, writes the length and the message with ID 0, and ends the stream with
//! FIN. The answer is the whole stream: one length-prefixed message and then FIN, with nothing
//! after it. Anything else is a protocol error, which closes the connection with
//! `DOQ_PROTOCOL_ERROR` (RFC 9250 section 4.3.3). A query that stops waiting cancels its stream
//! with `DOQ_REQUEST_CANCELLED` (section 4.3.1).
//!
//! This module works on the bytes of a message. The caller writes the query and reads the answer,
//! with the same checks that a TCP answer passes.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use dns_proto::ProtoError;
use metrics::counter;
use quinn::crypto::rustls::QuicClientConfig;
use quinn::{
    ClientConfig, Connection, ReadToEndError, RecvStream, SendStream, TransportConfig, VarInt,
};
use rustls::pki_types::ServerName;
use tokio::time::Instant;

use crate::UpstreamError;
use crate::allowance::BoundStep;
use crate::budget::SocketBudget;
use crate::client::{SendPermit, Sends};
use crate::connections::{IDLE_LIMIT, Key, OpenConnection, Outbound, Pool, SWEEP_EVERY};
use crate::proxy::Way;
use crate::quic::Endpoints;
use crate::telemetry::UPSTREAM_HANDSHAKES;
use crate::upstream::{UpstreamAddress, UpstreamProtocol};

/// The code that closes a connection whose peer broke the protocol (RFC 9250 section 4.3).
const DOQ_PROTOCOL_ERROR: VarInt = VarInt::from_u32(0x2);

/// The code that cancels the stream of a query that stopped waiting (RFC 9250 section 4.3).
const DOQ_REQUEST_CANCELLED: VarInt = VarInt::from_u32(0x3);

/// The largest stream an answer can be: the length field and the largest DNS message.
const MOST_STREAM: usize = 2 + 65535;

/// DNS over QUIC to every upstream: the QUIC client, the endpoint of each address family, and the
/// pool of the connections.
#[derive(Clone)]
pub(crate) struct Doq {
    client: ClientConfig,
    endpoints: Endpoints,
    pool: Pool<DoqConnection>,
}

impl Doq {
    /// DNS over QUIC on `crypto`, the DoQ client of `TlsClients` in the form quinn takes, from
    /// `endpoints`, which every protocol over QUIC shares. This starts the task that closes idle
    /// connections, so it needs a tokio runtime.
    ///
    /// The client allows the server to open no stream, of either kind. The idle timeout is the
    /// one of the pool, and the client sends no keep-alive.
    pub(crate) fn new(crypto: Arc<QuicClientConfig>, endpoints: Endpoints) -> Self {
        let mut transport = TransportConfig::default();
        let idle = u32::try_from(IDLE_LIMIT.as_millis()).unwrap_or(u32::MAX);
        transport
            .max_concurrent_bidi_streams(VarInt::from_u32(0))
            .max_concurrent_uni_streams(VarInt::from_u32(0))
            .max_idle_timeout(Some(quinn::IdleTimeout::from(VarInt::from_u32(idle))))
            .keep_alive_interval(None);
        let mut client = ClientConfig::new(crypto);
        client.transport_config(Arc::new(transport));
        let pool = Pool::default();
        pool.sweep_every(SWEEP_EVERY);
        Self {
            client,
            endpoints,
            pool,
        }
    }

    /// Put the outbound rules of a revision in force for the next connect, with the endpoints
    /// alone. `Encrypted::set_rules` gives the rules to the pool of each protocol over QUIC under
    /// one lock of the endpoints, through [`Doq::take_rules`].
    #[cfg(test)]
    pub(crate) fn set_rules(&self, rules: Outbound) {
        self.endpoints
            .set_rules(&rules, |rules| self.take_rules(rules.clone()));
    }

    /// Give the pool the outbound rules of a revision. The caller holds the lock of the endpoints
    /// ([`Endpoints::set_rules`]).
    ///
    /// The pool forgets a connection that breaks the rules, and quinn closes it once the last
    /// query on it drops its handle. An endpoint that breaks them retires: it keeps its
    /// connections until they end, and the next connect of its family binds a new one.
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
            UpstreamProtocol::Quic,
            address,
            &Way::unstamped(address),
        ))
    }

    /// Send `query`, a whole DNS message with ID 0, to `address`, and wait for its answer until
    /// `deadline`. The answer comes without its length field.
    ///
    /// The resend rules of DoT hold. A query that finds its connection closed sent nothing, and
    /// it moves to a new connection once. A query that loses a connection which answered before,
    /// with no answer of its own, goes again once on a new connection.
    pub(crate) async fn ask(
        &self,
        address: &UpstreamAddress,
        query: &[u8],
        deadline: Instant,
        budget: &SocketBudget,
        sends: &Sends,
    ) -> Result<Vec<u8>, UpstreamError> {
        let target = address.peer();
        let Some(name) = address.server_name() else {
            // `Upstream::quic` takes a name, so no QUIC address lacks one.
            return Err(UpstreamError::no_transport(UpstreamProtocol::Quic));
        };
        // QUIC never goes through a proxy, so a name fails here, before anything is taken.
        let at = crate::client::direct(address)?;
        let Ok(length) = u16::try_from(query.len()) else {
            return Err(UpstreamError::Unparsable {
                address: target.clone(),
                source: ProtoError::MessageTooLong { len: query.len() },
            });
        };
        let mut frame = Vec::with_capacity(query.len() + 2);
        frame.extend_from_slice(&length.to_be_bytes());
        frame.extend_from_slice(query);
        let key = Key::of(UpstreamProtocol::Quic, address, &Way::unstamped(address));
        // Taken before anything is set up, so a connection that fails holds the query until the
        // attempt ends, and an exchange dropped while it waits, such as the loser of a hedge, gives
        // it back. The allowance of the address can have none left, and then nothing is asked
        // (RFC 9520 section 3.1).
        let mut first = sends
            .take(UpstreamProtocol::Quic, BoundStep::Initial)
            .map_err(|ceiling| UpstreamError::Bounded {
                address: target.clone(),
                replied: false,
                ceiling,
            })?;
        // The resend, where there is one, outlives the wait like the first, so a resend that a
        // new connection or the deadline stopped before it left still counts as work, and a
        // cancel alone gives it back. Found by review.
        let mut again: Option<SendPermit<'_>> = None;
        let asking = async {
            let mut resent = false;
            let mut moved = false;
            loop {
                let pooled = self
                    .pool
                    // `open` reads the rules of the pool once it runs, in its own task. The pool
                    // calls this function under its lock, so a read here would wait on itself.
                    .get(&key, deadline, |_| {
                        self.clone().open(at, name.clone(), budget.clone())
                    })
                    .await
                    .map_err(|error| error.upstream(target))?;
                // The connection keeps the permit only where the bytes begin to leave.
                let permit = match again.as_mut() {
                    Some(permit) => permit,
                    None => &mut first,
                };
                match pooled.connection.ask(&frame, permit).await {
                    Ok(answer) => return Ok(answer),
                    Err(Refusal::Broken(reason)) => {
                        self.pool.lost(&key, pooled.generation);
                        return Err(UpstreamError::Protocol {
                            address: target.clone(),
                            protocol: "DNS over QUIC",
                            reason,
                        });
                    }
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
                        // Once, where the connection answered before. The allowance of the
                        // address holds the resend. A query that never left goes again on its own
                        // permit, and one that left takes a second.
                        if served && !resent {
                            resent = true;
                            if first.sent() {
                                again = Some(sends.take_resend(UpstreamProtocol::Quic, target)?);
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

    /// Connect to `target` for `name` from the endpoint of its family, which the first connection
    /// of the family binds under the outbound rules of the pool. The pool checks the local
    /// address of the endpoint again once this ends.
    async fn open(
        self,
        target: SocketAddr,
        name: ServerName<'static>,
        budget: SocketBudget,
    ) -> Result<(DoqConnection, SocketAddr), UpstreamError> {
        let (connection, local) = self
            .endpoints
            .connect(&self.client, target, &name, &budget, &self.pool)
            .await?;
        // quinn does not say whether the handshake resumed a session, so the label says so.
        counter!(
            UPSTREAM_HANDSHAKES,
            "protocol" => UpstreamProtocol::Quic.label(),
            "resumed" => "unknown",
        )
        .increment(1);
        Ok((
            DoqConnection {
                connection,
                served: Arc::new(AtomicBool::new(false)),
                _open: Arc::new(OpenConnection::new(UpstreamProtocol::Quic)),
            },
            local,
        ))
    }
}

/// Why a query on an open connection got no answer.
#[derive(Debug)]
enum Refusal {
    /// The connection closed before the query went out.
    Closed,
    /// The connection failed before the answer. `served` says whether it answered a query before
    /// this one, which makes a send on a new connection worth its cost.
    Lost { served: bool },
    /// The server broke the protocol on the stream of the query, and the connection closed.
    Broken(&'static str),
}

/// One QUIC connection to one upstream, shared by every query for its key. A clone is another
/// handle. The connection closes once the last handle drops.
#[derive(Clone)]
pub(crate) struct DoqConnection {
    connection: Connection,
    /// The connection delivered an answer. As with DoT, a peer that sends a bad answer wins one
    /// more send of a query at most.
    served: Arc<AtomicBool>,
    _open: Arc<OpenConnection>,
}

impl DoqConnection {
    /// Send `frame` on a stream of its own and read its answer. A query past the stream limit of
    /// the server waits for a stream, under the deadline of the caller.
    async fn ask(&self, frame: &[u8], permit: &mut SendPermit<'_>) -> Result<Vec<u8>, Refusal> {
        if self.connection.close_reason().is_some() {
            return Err(Refusal::Closed);
        }
        let served = self.served.load(Ordering::Relaxed);
        let (send, recv) = self
            .connection
            .open_bi()
            .await
            .map_err(|_| Refusal::Lost { served })?;
        let mut stream = Stream {
            send,
            recv,
            done: false,
        };
        // The stream is open and the bytes of the query leave next, so it stays counted. A wait
        // for the stream that ended in a failure leaves the permit unsent, and a cancel gives it
        // back. Found by review.
        permit.mark_sent();
        let lost = Refusal::Lost { served };
        stream.send.write_all(frame).await.map_err(|_| lost)?;
        // The stream ends once the query is out, which is the FIN of RFC 9250 section 4.2.
        stream.send.finish().map_err(|_| Refusal::Lost { served })?;
        let read = stream.recv.read_to_end(MOST_STREAM).await;
        // The stream ended, one way or another, so a drop now cancels nothing.
        stream.done = true;
        let bytes = match read {
            Ok(bytes) => bytes,
            Err(ReadToEndError::TooLong) => return Err(self.broken("octets after the answer")),
            Err(ReadToEndError::Read(_)) => return Err(Refusal::Lost { served }),
        };
        let answer = match bytes.split_first_chunk::<2>() {
            Some((length, rest)) => match usize::from(u16::from_be_bytes(*length)) {
                length if rest.len() < length => {
                    return Err(self.broken("the stream ended before the whole answer"));
                }
                length if rest.len() > length => {
                    return Err(self.broken("octets after the answer"));
                }
                _ => rest,
            },
            None => return Err(self.broken("the stream ended before the whole answer")),
        };
        // The ID must be 0 (RFC 9250 section 4.2.1), so an answer too short to hold one breaks
        // the rule as well.
        match answer.first_chunk::<2>() {
            Some([0, 0]) => {}
            Some(_) => return Err(self.broken("an answer with an ID other than 0")),
            None => return Err(self.broken("an answer too short for its ID")),
        }
        self.served.store(true, Ordering::Relaxed);
        Ok(answer.to_vec())
    }

    /// Close the connection with `DOQ_PROTOCOL_ERROR`, and answer why.
    fn broken(&self, reason: &'static str) -> Refusal {
        self.connection.close(DOQ_PROTOCOL_ERROR, reason.as_bytes());
        Refusal::Broken(reason)
    }
}

/// The two halves of the stream of one query. A query that stops waiting before the stream ended
/// drops this, and the drop cancels both halves with `DOQ_REQUEST_CANCELLED`: STOP_SENDING for the
/// answer, and RESET_STREAM for the query.
///
/// The reset matters after `finish` too. Until the peer acknowledges the FIN, the octets of the
/// query can still wait or go again, and the reset stops them. After the acknowledgment, quinn
/// has no send half to reset and answers `ClosedStream`, which the drop ignores. The signals come
/// from this drop, so the drop of the quinn streams after it changes nothing.
struct Stream {
    send: SendStream,
    recv: RecvStream,
    done: bool,
}

impl Drop for Stream {
    fn drop(&mut self) {
        if self.done {
            return;
        }
        let _ = self.recv.stop(DOQ_REQUEST_CANCELLED);
        let _ = self.send.reset(DOQ_REQUEST_CANCELLED);
    }
}

#[cfg(test)]
pub(crate) mod tests;
