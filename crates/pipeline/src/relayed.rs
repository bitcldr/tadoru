//! The claims of the relay that a query came through: whether the running policy still trusts
//! them, and the update that no claim over UDP can send.
//!
//! A PROXY header in front of a datagram names a client with nothing to prove it. Anybody who can
//! forge the source address of the load balancer chooses that client with one datagram, and needs
//! no answer. So an update that comes over UDP behind a PROXY header is refused, whatever the
//! header names, and a header that names no client is refused too. Over a stream, the handshake
//! with the load balancer proves its address, so a claim there stays the sender of an update.

use dns_proto::{IpNet, ProtoError, Update};
use metrics::counter;
use zone::Zones;

use crate::{QueryContext, Relays, Settings, Transport, telemetry, update};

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

/// The verdict on an update that read: REFUSED for a datagram that came through a relay, ahead of
/// every rule, and else [`update::judge`] on the client of `ctx`, at `clock`.
pub(crate) fn judged(
    zones: &Zones,
    query_from: &[IpNet],
    read: &Update<'_>,
    ctx: &QueryContext,
    clock: &crate::stop::Clock,
) -> update::Verdict {
    if refused(ctx) {
        return update::Verdict::Refused;
    }
    let (sender, transport) = (ctx.client_ip(), ctx.transport());
    update::judge(zones, query_from, read, sender, transport, clock)
}

/// The verdict on an update that did not read: REFUSED for a datagram that came through a relay,
/// ahead of the format and the zone, and else [`update::unread`] on the client of `ctx`.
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
    update::unread(zones, query_from, query, error, ctx.client_ip())
}

/// Whether the update of `ctx` is refused for its relay. A refusal logs at `debug`, because a
/// forged datagram can come at any rate, and counts in `dns_refused_total`.
fn refused(ctx: &QueryContext) -> bool {
    if !ctx.relayed_datagram() {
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
