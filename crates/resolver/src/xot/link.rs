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
use tokio::net::TcpStream;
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
const CLOSE_WAIT: Duration = Duration::from_secs(1);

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

/// A connection of a try to one encrypted primary, its handshake done and its ALPN checked. It
/// holds a place of the budget of the sockets, and asks the gate of its try at each poll.
pub struct Link<'g> {
    primary: SocketAddr,
    stream: TlsStream<Gated<'g, TcpStream>>,
    _place: Permit,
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
    /// Before anything goes out, in this order: the gate, the entry, the policy and the identity.
    /// Where other clients built `zone`, or it holds another policy, or the zone shows a
    /// certificate and the identity of `clients` moved since its build, `zone` is built again with
    /// empty stores of sessions. So a session of other roots, other pins, other entries or another
    /// key never resumes. Then the connect from the source of the source rule, and the handshake,
    /// within one wait of a connect and never past `until`: a wait that passed fails before the
    /// dial and before the link is given. The stream under TLS asks `gate` at each poll, from the
    /// first octet on.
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
        match primary.protocol() {
            PrimaryProtocol::Tls => {}
            PrimaryProtocol::Quic => return Err(LinkFailed::Unserved { primary: address }),
        }
        let name = server_name(address, primary.name())?;
        let place = self.budget().acquire().map_err(LinkFailed::Socket)?;
        let deadline = until.min(Instant::now() + CONNECT_WAIT);
        // tokio polls a future that is ready before its timer, so a wait that passed is read here,
        // before the dial, and again before the link is given.
        if Instant::now() >= deadline {
            return Err(LinkFailed::Connect { primary: address });
        }
        let tcp = connect_exact(address, self.local(), deadline)
            .await
            .map_err(|error| LinkFailed::of_connect(address, error))?;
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
                    None => LinkFailed::of_tls(address, error),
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
        if Instant::now() >= deadline {
            return Err(LinkFailed::Connect { primary: address });
        }
        Ok(Link {
            primary: address,
            stream,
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
    /// The primary of the link.
    pub fn primary(&self) -> SocketAddr {
        self.primary
    }

    /// End the link: the close-notify of this side, then the read of the stream up to the
    /// close-notify of the primary, so the client takes the tickets that came after the
    /// handshake. Both within [`CLOSE_WAIT`], and never past `until`. The gate of the try still
    /// holds for each write.
    pub async fn close(mut self, until: Instant) {
        let deadline = until.min(Instant::now() + CLOSE_WAIT);
        let _ = tokio::time::timeout_at(deadline, async {
            if self.stream.shutdown().await.is_err() {
                return;
            }
            let mut scratch = [0u8; 4096];
            let mut read = 0usize;
            while read < CLOSE_READ {
                match self.stream.read(&mut scratch).await {
                    Ok(0) | Err(_) => break,
                    Ok(octets) => read += octets,
                }
            }
        })
        .await;
    }
}
