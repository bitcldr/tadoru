//! One connection of a try to one encrypted primary, and its admission: the checks that run before
//! anything goes out.

use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;
use std::task::Poll;
use std::time::Duration;

use rustls::pki_types::ServerName;
use tadoru_core::{EncryptedPrimary, PeerName, PrimaryProtocol};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::Instant;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;

use super::{ALPN_DOT, LinkFailed, PrimaryPolicy, SharedGate, XotClients, ZoneTls};
use crate::budget::Permit;
use crate::client::UpstreamClient;
use crate::connect_exact::{CONNECT_WAIT, connect_exact};
use crate::gate::Gated;

/// The longest wait of a close: the close-notify of this side, and the read of the close-notify
/// of the primary, which carries the tickets of TLS 1.3 that came after the handshake.
pub(crate) const CLOSE_WAIT: Duration = Duration::from_secs(1);

/// The most octets that a close reads while it waits for the close-notify of the primary.
const CLOSE_READ: usize = 64 * 1024;

/// The wait of an I/O of a link passed.
#[derive(Debug)]
pub(super) struct Passed;

/// `future` within `at`, with the wait read at each poll before the future is polled. tokio's
/// `timeout_at` polls the future first, so an I/O that is pending and comes ready only after its
/// wait would still go on there, and send what it holds.
pub(super) async fn within<F: Future>(at: Instant, future: F) -> Result<F::Output, Passed> {
    let mut future = std::pin::pin!(future);
    let mut timer = std::pin::pin!(tokio::time::sleep_until(at));
    std::future::poll_fn(|cx| {
        if Instant::now() >= at {
            return Poll::Ready(Err(Passed));
        }
        if let Poll::Ready(output) = future.as_mut().poll(cx) {
            return Poll::Ready(Ok(output));
        }
        timer.as_mut().poll(cx).map(|()| Err(Passed))
    })
    .await
}

/// The stream under TLS of a link: the TCP stream, and in a test the stream that the test can hold.
type Io = super::hooks::Io;

/// A connection of a try to one encrypted primary, its handshake done and its ALPN checked. It
/// holds a place of the budget of the sockets, and asks the gate of its try at each poll and
/// before each frame.
///
/// A link is open between two exchanges. An exchange marks it busy before its first await, and
/// only a clean end opens it again, so a link that a failure or a dropped future left busy is
/// broken for good.
pub struct Link<'g> {
    pub(super) primary: SocketAddr,
    pub(super) carrier: Carrier<'g>,
    pub(super) gate: &'g SharedGate,
    /// Whether the link takes the next exchange.
    pub(super) open: bool,
    /// The IDs of the queries of the link, so no later query takes one again.
    pub(super) used: Vec<u16>,
    /// The IDs that the next draws give, before the random ones, for a test.
    pub(super) drawn: super::hooks::Drawn,
}

/// How a link carries its queries.
pub(super) enum Carrier<'g> {
    /// One stream of TLS, with the place of the budget of its socket. Boxed, since the stream of
    /// rustls is large and a link over QUIC is small.
    Tls {
        stream: Box<TlsStream<Gated<'g, Io>>>,
        _place: Permit,
    },
    /// A connection over QUIC, whose socket holds the place, and a stream for each query.
    Quic(super::quic::QuicLink),
}

impl std::fmt::Debug for Link<'_> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Link")
            .field("primary", &self.primary)
            .finish_non_exhaustive()
    }
}

impl UpstreamClient {
    /// A connection to `primary`, an entry of `policy`, the policy that the try holds, over the
    /// TLS of `zone`.
    ///
    /// Before anything goes out, in this order: the gate, the entry, the policy, the identity, the
    /// place of the budget of the sockets, and the gate again right before the dial.
    /// Where other clients built `zone`, or it holds another policy, or the zone shows a
    /// certificate and the identity of `clients` moved since its build, `zone` is built again with
    /// empty stores of sessions. So a session of other roots, other pins, other entries or another
    /// key never resumes. Then the connect from the source of the source rule, and the handshake,
    /// within one wait of a connect and never past `until`: a wait that passed fails before the
    /// dial and before the link is given. The stream under TLS asks `gate` at each poll, from the
    /// first octet on.
    ///
    /// `until` is the deadline of the try, and the link keeps it. Over QUIC alone, the socket of
    /// the link asks `gate` at each send, and a send that asks at or after `until` sends nothing:
    /// no frame that a driver of quinn builds then, no octet of a query, and no close. So an
    /// exchange or a close of the link with a later wait sends nothing that asks past `until`. The
    /// window of one send stays: a send whose clock read came before `until` can still reach
    /// `sendto`, and a datagram that the kernel queued before it can leave later. A link over TLS
    /// is bounded by the waits of its exchanges and its close.
    ///
    /// # Errors
    ///
    /// [`LinkFailed`], one variant for each reason of a try.
    pub async fn link<'g>(
        &self,
        clients: &XotClients,
        zone: &mut ZoneTls,
        policy: &PrimaryPolicy,
        primary: &EncryptedPrimary,
        until: Instant,
        gate: &'g SharedGate,
    ) -> Result<Link<'g>, LinkFailed> {
        let address = *primary.address();
        if !gate() {
            return Err(LinkFailed::Withdrawn { primary: address });
        }
        if !policy.holds(primary) {
            return Err(LinkFailed::NotOfZone { primary: address });
        }
        if !zone.fits(clients, policy) {
            *zone =
                ZoneTls::new(clients, policy.clone()).map_err(|source| LinkFailed::Unbuilt {
                    primary: address,
                    source,
                })?;
        }
        if zone.no_identity {
            return Err(LinkFailed::NoIdentity { primary: address });
        }
        let place = self.budget().acquire().map_err(LinkFailed::Socket)?;
        let deadline = until.min(Instant::now() + CONNECT_WAIT);
        // tokio polls a future that is ready before its timer, so a wait that passed is read here,
        // before the dial, and again before the link is given.
        if Instant::now() >= deadline {
            return Err(LinkFailed::Connect { primary: address });
        }
        // The gate again, as the last step before the dial: a revision in the steps above makes
        // no TCP connect and binds no socket. No await runs from here to the dial.
        if !gate() {
            return Err(LinkFailed::Withdrawn { primary: address });
        }
        let carrier = match primary.protocol() {
            PrimaryProtocol::Tls => self.over_tls(zone, primary, deadline, gate, place).await?,
            PrimaryProtocol::Quic => Carrier::Quic(
                super::quic::connect(self, clients, zone, primary, deadline, until, gate, place)
                    .await?,
            ),
        };
        super::hooks::before_given();
        if Instant::now() >= deadline {
            return Err(LinkFailed::Connect { primary: address });
        }
        Ok(Link {
            primary: address,
            carrier,
            gate,
            open: true,
            used: Vec::new(),
            drawn: Default::default(),
        })
    }

    /// The stream of TLS of a link to `primary`, from the source of the source rule, with its
    /// handshake within `deadline` and the ALPN `dot`.
    async fn over_tls<'g>(
        &self,
        zone: &ZoneTls,
        primary: &EncryptedPrimary,
        deadline: Instant,
        gate: &'g SharedGate,
        place: Permit,
    ) -> Result<Carrier<'g>, LinkFailed> {
        let address = *primary.address();
        let name = server_name(address, primary.name())?;
        let tcp = connect_exact(address, self.local(), deadline)
            .await
            .map_err(|error| LinkFailed::of_connect(address, error))?;
        let tcp = super::hooks::wrapped(tcp);
        let gated = Gated::new(tcp, &**gate);
        let built = zone.dot();
        built.clear();
        let connector = TlsConnector::from(Arc::clone(&built.config));
        let handshake = within(deadline, connector.connect(name, gated)).await;
        let refusal = built.refusal();
        let stream = match handshake {
            Err(_) => return Err(LinkFailed::Connect { primary: address }),
            Ok(Err(error)) if crate::gate::is_withdrawn(&error) => {
                return Err(LinkFailed::Withdrawn { primary: address });
            }
            Ok(Err(error)) => {
                return Err(match refusal {
                    Some(refusal) => LinkFailed::of_refusal(address, refusal),
                    None => LinkFailed::of_tls(address, error, true),
                });
            }
            Ok(Ok(stream)) => stream,
        };
        // A transfer over TLS needs the ALPN `dot` (RFC 9103 section 7.1). The stream drops here
        // with no octet of a query sent.
        if stream.get_ref().1.alpn_protocol() != Some(ALPN_DOT) {
            return Err(LinkFailed::Alpn {
                primary: address,
                alpn: "dot",
            });
        }
        Ok(Carrier::Tls {
            stream: Box::new(stream),
            _place: place,
        })
    }
}

/// The name that the handshake sends and checks: a host name, or an address, which sends no server
/// name (RFC 8310 section 8.1).
fn server_name(primary: SocketAddr, name: &PeerName) -> Result<ServerName<'static>, LinkFailed> {
    match name {
        PeerName::Host(host) => {
            ServerName::try_from(host.as_str().to_owned()).map_err(|_| LinkFailed::Handshake {
                primary,
                category: String::from("the name of the certificate is not one that TLS takes"),
            })
        }
        PeerName::Address(address) => Ok(ServerName::IpAddress((*address).into())),
    }
}

impl Link<'_> {
    /// Give the next draws of the IDs of the link `ids` first, for a test.
    #[cfg(test)]
    pub(crate) fn draw_ids_for_tests(&mut self, ids: &[u16]) {
        self.drawn.extend(ids);
    }

    /// The primary of the link.
    pub fn primary(&self) -> SocketAddr {
        self.primary
    }

    /// Whether the link takes the next exchange: no exchange left it busy.
    pub fn is_open(&self) -> bool {
        self.open
    }

    /// End the link. An open link sends its close-notify, then reads the stream up to the
    /// close-notify of the primary, so the client takes the tickets that came after the
    /// handshake, both within [`CLOSE_WAIT`] and never past `until`. The wait is read before each
    /// poll, so a close whose write comes ready only after its wait writes nothing more. A broken
    /// link drops its connection with no close-notify. The gate of the try still holds for each
    /// write.
    ///
    /// Over QUIC, an open link closes its connection with `DOQ_NO_ERROR` and waits, within the same
    /// bound, for the endpoint to be idle, so the close goes out. A broken link closes with the code
    /// of its failure, which the call that found it set. From the `until` that the link was given
    /// on, the socket sends no close.
    pub async fn close(mut self, until: Instant) {
        if !self.open {
            return;
        }
        let deadline = until.min(Instant::now() + CLOSE_WAIT);
        match &mut self.carrier {
            Carrier::Tls { stream, .. } => {
                let _ = within(deadline, async {
                    if stream.shutdown().await.is_err() {
                        return;
                    }
                    let mut scratch = [0u8; 4096];
                    let mut read = 0usize;
                    while read < CLOSE_READ {
                        match stream.read(&mut scratch).await {
                            Ok(0) | Err(_) => break,
                            Ok(octets) => read += octets,
                        }
                    }
                })
                .await;
            }
            Carrier::Quic(quic) => {
                quic.connection.close(super::quic::DOQ_NO_ERROR, b"");
                let _ = tokio::time::timeout_at(deadline, quic.endpoint.wait_idle()).await;
            }
        }
    }
}
