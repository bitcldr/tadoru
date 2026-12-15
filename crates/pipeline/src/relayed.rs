//! The claims of the relay that a query came through: whether the running policy still trusts
//! them, and the update that no claim over UDP can send.
//!
//! A PROXY header in front of a datagram names a client with nothing to prove it. Anybody who can
//! forge the source address of the load balancer chooses that client with one datagram, and needs
//! no answer. So an unsigned update that comes over UDP behind a PROXY header is refused, whatever
//! the header names, and a header that names no client is refused too. A signed one meets the rules
//! with `key` alone, because the signature proves the sender, and the claim is its address. Over a
//! stream, the handshake with the load balancer proves its address, so a claim there stays the
//! sender of an update.

use dns_proto::{IpNet, ProtoError, Update};
use metrics::counter;
use zone::Zones;

use crate::{PeerAddress, QueryContext, Settings, Transport, telemetry, update};

/// The claims a transport acted on, so that `handle` can check them against its own policy.
///
/// A revision can change `proxy_protocol_from`, `http_trust` or `http_client_header` while a
/// connection is open. The transport decided under the policy it read, and `handle` reads the
/// policy that admits the query. Where the two disagree, the query is refused with
/// [`Response::Close`], so no rule ever reads a claim that the running policy does not trust.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Relays {
    /// A peer on an IP socket of a TCP or UDP listener, which can send a PROXY header.
    Ip {
        /// The transport read a PROXY header from the peer.
        proxy_header: bool,
        /// The HTTP sender and what the transport did with its header. `None` for plain DNS.
        http: Option<HttpClaim>,
    },
    /// A peer of a QUIC listener. A header in front of a QUIC packet breaks QUIC, so this peer
    /// never sends one, and `proxy_protocol_from` is not read for it.
    Quic {
        /// The HTTP sender of a request over HTTP/3. `None` for DNS over QUIC.
        http: Option<HttpClaim>,
    },
    /// A peer on `doh.sock`. The file mode trusts it, and it never sends a PROXY header.
    UnixSocket {
        /// The name of the HTTP header that named the client.
        header: Box<str>,
    },
}

impl Relays {
    /// A peer that sent no PROXY header and spoke plain DNS.
    pub const PLAIN: Self = Self::Ip {
        proxy_header: false,
        http: None,
    };
}

/// The HTTP sender of a DoH request on an IP socket, with the header decision of the transport.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpClaim {
    /// The machine that spoke HTTP: the peer, or the source that a PROXY header named.
    pub sender: std::net::IpAddr,
    /// The name of the header that named the client. `None` where the transport did not trust the
    /// sender and so read no header.
    pub header: Option<Box<str>>,
}

impl Relays {
    /// Whether `settings` still trusts every claim the transport acted on for a query from `peer`.
    ///
    /// The PROXY header: the peer must be in `proxy_protocol_from` exactly where the transport read
    /// a header. The HTTP header: the sender must be in `http_trust` exactly where the transport
    /// read the header, and the header the transport read must be `http_client_header`, compared
    /// without case as HTTP does. So a revision that removes a trusted sender refuses a claim
    /// made under the old policy, and a revision that adds one refuses a request that the
    /// transport answered as the sender's own.
    pub(crate) fn trusted_by(&self, peer: PeerAddress, settings: &Settings) -> bool {
        let header_matches =
            |header: &str| header.eq_ignore_ascii_case(&settings.http_client_header);
        let http_matches = |claim: &HttpClaim| {
            // `allows` reads the sender in its canonical form, so a claim in the IPv4-mapped
            // form meets the deny entries of its IPv4 address.
            let trusted = settings.http_trust.allows(claim.sender);
            match &claim.header {
                Some(header) => trusted && header_matches(header),
                None => !trusted,
            }
        };
        match self {
            Self::Ip { proxy_header, http } => {
                // A peer is never in the mapped form, so the list reads it as it is.
                let peer = peer.ip();
                let listed = settings
                    .proxy_protocol_from
                    .iter()
                    .any(|range| range.contains(peer));
                listed == *proxy_header && http.as_ref().is_none_or(http_matches)
            }
            Self::Quic { http } => http.as_ref().is_none_or(http_matches),
            Self::UnixSocket { header } => header_matches(header),
        }
    }
}

/// Admit one request of `ctx` under `settings`, and give its deadline. `None` where the request
/// gets [`Response::Close`](crate::Response::Close).
///
/// First the claims the transport acted on, against the policy that admits this request, before
/// anything reads a claim. A revision between the
/// transport's read of the lists and this one would otherwise let a revoked claim pass under the
/// new policy. The connection stops admitting, and the queries it admitted before finish under the
/// policy they started with.
///
/// Then the deadline, from the same policy. A connection admits the request through its gate,
/// which keeps the latest deadline it gave, so the drain of the connection knows when the last
/// admitted query can still answer. A gate that drains admits nothing.
pub(crate) fn admit_under(ctx: &QueryContext, settings: &Settings) -> Option<tokio::time::Instant> {
    if !ctx.relays().trusted_by(ctx.client(), settings) {
        if let Some(gate) = ctx.gate() {
            gate.close();
        }
        tracing::debug!(
            client = %ctx.client(),
            "refused a request: its transport acted on a claim the policy no longer trusts"
        );
        return None;
    }
    match ctx.gate() {
        Some(gate) => gate.admit(settings.deadline),
        None => Some(tokio::time::Instant::now() + settings.deadline),
    }
}

impl QueryContext {
    /// Whether this query is a datagram that came through a relay: a UDP datagram that carried a
    /// PROXY header, whether the header named a client or not. A UDP datagram with a claimed
    /// client counts too. Only a header gives a datagram one, so this half holds for a caller
    /// that names a client with no header, and fails closed.
    pub(crate) fn relayed_datagram(&self) -> bool {
        self.transport() == Transport::Udp
            && (matches!(
                self.relays(),
                Relays::Ip {
                    proxy_header: true,
                    ..
                }
            ) || self.client_address().is_some())
    }
}

/// The sender of the update of `ctx`, as the rules read it: the client, the way, and the key whose
/// signature passed the TSIG step. A datagram that came through a relay is [`zone::Transport::Relayed`],
/// which only a rule with `key` takes. The one place that builds it, so the applier gets the value
/// that the policy read.
pub(crate) fn sender_of(ctx: &QueryContext) -> zone::Sender {
    let way = match (ctx.relayed_datagram(), ctx.transport()) {
        (true, _) => zone::Transport::Relayed,
        (false, Transport::Udp) => zone::Transport::Udp,
        (false, _) => zone::Transport::Stream,
    };
    let sender = zone::Sender::new(ctx.client_ip(), way);
    match ctx.signed_by() {
        Some(key) => sender.with_key(key.clone()),
        None => sender,
    }
}

/// The verdict on an update that read from `sender`, the sender of `ctx`: REFUSED for an unsigned
/// datagram that came through a relay, ahead of every rule, and else [`update::judge`], at `clock`.
pub(crate) fn judged(
    zones: &Zones,
    query_from: &[IpNet],
    read: &Update<'_>,
    (ctx, sender): (&QueryContext, &zone::Sender),
    clock: &crate::stop::Clock,
) -> update::Verdict {
    if refused(ctx) {
        return update::Verdict::Refused;
    }
    update::judge(zones, query_from, read, sender, ctx.transport(), clock)
}

/// The verdict on an update that did not read: REFUSED for an unsigned datagram that came through a
/// relay, ahead of the format and the zone, and else [`update::unread`] on the sender of `ctx`.
pub(crate) fn unread(
    zones: &Zones,
    query_from: &[IpNet],
    query: &[u8],
    error: &ProtoError,
    ctx: &QueryContext,
) -> update::Verdict {
    if refused(ctx) {
        return update::Verdict::Refused;
    }
    update::unread(zones, query_from, query, error, &sender_of(ctx))
}

/// Whether the update of `ctx` is refused for its relay: an unsigned datagram that came through
/// one. A refusal logs at `debug`, because a forged datagram can come at any rate, and counts in
/// `dns_refused_total`.
fn refused(ctx: &QueryContext) -> bool {
    if !ctx.relayed_datagram() || ctx.signed_by().is_some() {
        return false;
    }
    tracing::debug!(
        client = %ctx.client(),
        claimed = ?ctx.client_address(),
        "refused an update that came over UDP behind a PROXY header"
    );
    counter!(telemetry::REFUSED, "reason" => telemetry::REFUSED_PROXY_DATAGRAM).increment(1);
    true
}
