//! The plain HTTP listener of an address of `http_listen`, of `acme_http_listen`, or of both.
//!
//! One socket serves the address in each of three modes, which the table of the revision gives
//! ([`super::Http::with_modes`]). The accept reads the mode and the trust of the peer from one
//! load of that table, in the accept loop, and the connection keeps what it read. So a revision
//! moves an address between the modes with no new bind.

use std::net::SocketAddr;
use std::sync::Arc;

use pipeline::DnsService;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tracing::debug;

use super::challenge::{self, Bounds, Other};
use super::{Http, LiveHttp, Peer};
use crate::tcp::{Admitted, Bound};

/// What one plain HTTP address serves.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// DNS over HTTPS from a proxy of `http_trust` alone: the address is in `http_listen` alone.
    Doh,
    /// The HTTP-01 challenge of ACME alone: the address is in `acme_http_listen` alone.
    Challenge,
    /// Both: DoH from a proxy of `http_trust`, and the challenge from anybody.
    Shared,
}

/// Which of the two lists of plain HTTP addresses hold one address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Lists {
    /// `http_listen` holds the address.
    pub http_listen: bool,
    /// `acme_http_listen` holds the address, so the HTTP-01 responder answers on it.
    pub acme_http_listen: bool,
}

impl Mode {
    /// The mode of an address that the lists hold. `None` for an address that neither holds.
    #[must_use]
    pub const fn of(lists: Lists) -> Option<Self> {
        match (lists.http_listen, lists.acme_http_listen) {
            (true, false) => Some(Self::Doh),
            (false, true) => Some(Self::Challenge),
            (true, true) => Some(Self::Shared),
            (false, false) => None,
        }
    }

    /// Whether the address answers DNS over HTTPS.
    #[must_use]
    pub const fn serves_doh(self) -> bool {
        matches!(self, Self::Doh | Self::Shared)
    }

    /// Whether the address answers the challenge.
    #[must_use]
    pub const fn serves_challenge(self) -> bool {
        matches!(self, Self::Challenge | Self::Shared)
    }
}

/// How a connection of a plain HTTP address is served.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Way {
    /// As a proxy of `http_trust`: HTTP/1.1 and HTTP/2, with no client cap.
    Proxy,
    /// The fixed 403, before a byte is read.
    Forbid,
    /// The bounds of the responder, with `Other` for a path outside the challenge.
    Responder(Other),
}

/// What the accept decides for one connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Intake {
    /// The way of the connection, from the peer.
    Now(Way),
    /// The peer is a load balancer of `proxy_protocol_from`: the way comes from the sender that
    /// its PROXY header names ([`after_header`]).
    AfterHeader(Mode),
}

/// What the settings say about the peer of a connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Standing {
    /// A load balancer of `proxy_protocol_from`, whatever `http_trust` says of it.
    Listed,
    /// A proxy of `http_trust` that is not in `proxy_protocol_from`.
    Trusted,
    /// Neither.
    Stranger,
}

/// The intake of a connection to an address of `mode`, from a peer of this `standing`. `None` where the address
/// serves nothing, which closes the connection.
///
/// The responder of an address of `acme_http_listen` alone reads no PROXY header, as before the
/// shared mode, so a PROXY header there is a malformed request, and never makes a sender trusted.
#[must_use]
pub fn at_accept(mode: Option<Mode>, standing: Standing) -> Option<Intake> {
    Some(match (mode?, standing) {
        (Mode::Challenge, _) => Intake::Now(Way::Responder(Other::NotFound)),
        (mode, Standing::Listed) => Intake::AfterHeader(mode),
        (_, Standing::Trusted) => Intake::Now(Way::Proxy),
        (Mode::Doh, Standing::Stranger) => Intake::Now(Way::Forbid),
        (Mode::Shared, Standing::Stranger) => Intake::Now(Way::Responder(Other::Forbidden)),
    })
}

/// The way of a connection whose PROXY header named a sender that is `trusted` in `http_trust`,
/// on an address of `mode`.
#[must_use]
pub fn after_header(mode: Mode, trusted: bool) -> Way {
    match (trusted, mode) {
        (true, _) => Way::Proxy,
        (false, Mode::Shared) => Way::Responder(Other::Forbidden),
        (false, Mode::Doh | Mode::Challenge) => Way::Forbid,
    }
}

/// What one request of a proxy on a plain HTTP address asks for, by the mode that the revision
/// that answers it gives the address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Asked {
    /// The challenge path, on an address that answers it.
    Challenge,
    /// Anything else, on an address that answers DoH.
    Doh,
    /// Anything else, on an address that no longer answers DoH: the connection shuts down.
    Close,
}

/// What a request for `path` asks for, on an address that serves `mode` now.
#[must_use]
pub fn asked(mode: Option<Mode>, path: &str) -> Asked {
    match mode {
        Some(mode) if mode.serves_challenge() && challenge::is_challenge(path) => Asked::Challenge,
        Some(mode) if mode.serves_doh() => Asked::Doh,
        _ => Asked::Close,
    }
}

/// How many connections of a shared address wait at once for their PROXY header. A load
/// balancer of `proxy_protocol_from` sends its header at once, so a place is held for a moment.
/// The places are apart from those of the responder, so strangers that hold the responder never
/// close the header of a load balancer that relays a proxy.
pub(crate) const HEADERS: usize = 64;

/// The places of the responder of one address, the places of the connections that wait for
/// their PROXY header, and the bounds of the responder.
pub(crate) struct Responder {
    pub(crate) slots: Arc<Semaphore>,
    pub(crate) headers: Arc<Semaphore>,
    pub(crate) bounds: Bounds,
    /// A test holds a connection here, after its accept and before its task does anything.
    #[cfg(test)]
    pub(crate) hold: Option<Arc<Hold>>,
}

impl Responder {
    fn new(bounds: Bounds) -> Self {
        Self {
            slots: Arc::new(Semaphore::new(challenge::CONNECTIONS)),
            headers: Arc::new(Semaphore::new(HEADERS)),
            bounds,
            #[cfg(test)]
            hold: None,
        }
    }
}

/// Where a test holds a connection: its task adds a permit to `reached`, then waits for one of
/// `go`.
#[cfg(test)]
pub(crate) struct Hold {
    pub(crate) reached: Semaphore,
    pub(crate) go: Semaphore,
}

#[cfg(test)]
impl Default for Hold {
    fn default() -> Self {
        Self {
            reached: Semaphore::new(0),
            go: Semaphore::new(0),
        }
    }
}

/// What the accept took for one connection, which its task serves by.
struct Taken {
    intake: Intake,
    /// The table that the accept read, which a PROXY header is judged by.
    snapshot: Arc<Http>,
    /// The place of the connection among the connections of the responder, or, while it waits
    /// for its PROXY header on a shared address, among those that wait.
    slot: Option<OwnedSemaphorePermit>,
}

/// Accept plain HTTP on the address `address` of `http_listen` or `acme_http_listen`, until the
/// task is cancelled. `address` is the key of the address in the table of the revision.
///
/// - A proxy of `http_trust` is served as `http_listen` serves it: HTTP/1.1 and HTTP/2 with
///   prior knowledge, with no client cap. Each request reads the mode and the trust of the
///   revision that answers it.
/// - On an address of `http_listen` alone, any other sender gets 403 the moment it connects, and
///   nothing it sends is read. Review found the first version letting hyper read the request
///   before the check.
/// - On an address that answers the challenge, any other sender gets the bounds of the responder
///   ([`challenge::serve`]), among 64 connections of the address. On a shared address, a load
///   balancer's connection waits for its PROXY header among 64 places of its own, and takes a place
///   of the responder only where the header names a stranger.
pub async fn serve_plain_bound(
    bound: Bound,
    address: SocketAddr,
    http: LiveHttp,
    service: DnsService,
    max_udp_payload: u16,
) -> std::io::Result<()> {
    serve_plain_within(
        bound,
        address,
        http,
        service,
        max_udp_payload,
        Responder::new(Bounds::RESPONDER),
    )
    .await
}

/// [`serve_plain_bound`], with the places and the bounds of the responder of a test.
pub(crate) async fn serve_plain_within(
    bound: Bound,
    address: SocketAddr,
    http: LiveHttp,
    service: DnsService,
    max_udp_payload: u16,
    responder: Responder,
) -> std::io::Result<()> {
    let admitting = service.clone();
    let reading = Arc::clone(&http);
    let slots = Arc::clone(&responder.slots);
    let headers = Arc::clone(&responder.headers);
    let responders = Arc::clone(&responder.slots);
    let bounds = responder.bounds;
    #[cfg(test)]
    let hold = responder.hold.clone();
    crate::tcp::accept_with(
        bound,
        "https",
        move |client| {
            // One load of the table, in the accept loop, so a revision after this accept changes
            // nothing of this connection.
            let snapshot = reading.load_full();
            let standing = if admitting.expects_proxy_header(client.ip()) {
                Standing::Listed
            } else if snapshot.trusts(client.ip()) {
                Standing::Trusted
            } else {
                Standing::Stranger
            };
            let Some(intake) = at_accept(snapshot.mode(address), standing) else {
                debug!(%client, %address, "closed a connection: the address serves nothing in this revision");
                return None;
            };
            // The responder of the challenge alone counts no client, as before the shared mode,
            // so an authority whose address spent its DNS budget still reaches a pending token.
            // Its 64 places bound it.
            let (permit, exempt) = match intake {
                Intake::Now(Way::Responder(Other::NotFound)) | Intake::AfterHeader(_) => {
                    (pipeline::rate::Permit::uncounted_connection(), false)
                }
                Intake::Now(Way::Proxy) => (pipeline::rate::Permit::uncounted_connection(), true),
                Intake::Now(Way::Forbid | Way::Responder(Other::Forbidden)) => {
                    let Some(permit) = admitting.admit_connection(client.ip()) else {
                        debug!(%client, "refused a connection: the client is at its limit");
                        return None;
                    };
                    (permit, false)
                }
            };
            // A connection of the responder takes a place among its 64 before a byte is read. One
            // whose PROXY header may name a stranger of the shared mode waits for its header in
            // a place of its own.
            let pool = match intake {
                Intake::Now(Way::Responder(_)) => Some((&slots, "the responder")),
                Intake::AfterHeader(Mode::Shared) => Some((&headers, "the PROXY headers")),
                Intake::Now(Way::Proxy | Way::Forbid) | Intake::AfterHeader(_) => None,
            };
            let slot = match pool {
                Some((pool, what)) => {
                    let Ok(slot) = Arc::clone(pool).try_acquire_owned() else {
                        debug!(%client, %address, "refused a connection: {what} of the address are at their connection limit");
                        return None;
                    };
                    Some(slot)
                }
                None => None,
            };
            Some(Admitted {
                permit,
                exempt,
                with: Taken {
                    intake,
                    snapshot,
                    slot,
                },
            })
        },
        move |mut stream, mut admission, client, arrived_on, taken| {
            let service = service.clone();
            let http = Arc::clone(&http);
            let responders = Arc::clone(&responders);
            #[cfg(test)]
            let hold = hold.clone();
            async move {
                #[cfg(test)]
                if let Some(hold) = hold {
                    hold.reached.add_permits(1);
                    let _ = hold.go.acquire().await.map(tokio::sync::SemaphorePermit::forget);
                }
                let Taken {
                    intake,
                    snapshot,
                    slot,
                } = taken;
                let (way, relay, slot) = match intake {
                    Intake::Now(way) => (way, None, slot),
                    Intake::AfterHeader(mode) => {
                        let deadline =
                            tokio::time::Instant::now() + crate::tcp::PROXY_HEADER_TIMEOUT;
                        let Some(relay) = super::relay_judged(
                            &mut stream,
                            &mut admission,
                            &service,
                            |sender| snapshot.trusts(sender),
                            client,
                            deadline,
                        )
                        .await
                        else {
                            return;
                        };
                        let way = after_header(mode, snapshot.trusts(relay.sender));
                        // The header is read, so its place goes back. A stranger takes a place of
                        // the responder now, and none free closes the connection.
                        drop(slot);
                        let slot = match way {
                            Way::Responder(_) => {
                                let Ok(slot) = Arc::clone(&responders).try_acquire_owned() else {
                                    debug!(%client, sender = %relay.sender, "refused a relayed connection: the responder is at its connection limit");
                                    return;
                                };
                                Some(slot)
                            }
                            Way::Proxy | Way::Forbid => None,
                        };
                        (way, Some(relay), slot)
                    }
                };
                match way {
                    Way::Proxy => {
                        drop(slot);
                        let peer = Peer {
                            client,
                            arrived_on,
                            proxy_only: true,
                            on_socket: false,
                            relay,
                            exempt: false,
                            plain: Some(address),
                        };
                        super::serve_http(stream, admission, peer, http, service, max_udp_payload)
                            .await;
                    }
                    Way::Forbid => {
                        debug!(%client, "refused a peer on a proxy listener: http_trust does not allow it, by no entry or by a deny entry");
                        super::forbid(stream).await;
                    }
                    Way::Responder(other) => {
                        // Every intake that gives the responder took a place.
                        let Some(slot) = slot else {
                            return;
                        };
                        challenge::serve(
                            stream,
                            admission,
                            slot,
                            snapshot.tokens().cloned(),
                            other,
                            bounds,
                        )
                        .await;
                    }
                }
            }
        },
    )
    .await
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
