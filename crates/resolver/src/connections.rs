//! The pool of connections to the encrypted upstreams and to the `tcp://` ones: one per key,
//! shared by every query.
//!
//! A key is the protocol, the peer, the name, for HTTPS the path, and the route of the connection
//! with, through a proxy with a user, the stamp of its password. The peer is the socket
//! address of the upstream as it was built, or the name and port of one that a proxy reaches by its
//! name, so the slot, the quiet of a refused certificate (`warned`) and the drain of a replaced
//! stream (`dot::Releasing`) are each the peer's own. A query looks up the key of its own route,
//! so it never takes a connection of another route or of an old password
//! (`11-console-parity/08-outbound-proxy.md`, "The pools keep each route apart"). A slot is a
//! handshake that every query for the key waits on, an open connection, or a key that is down for
//! a while after a failed connect. The pool holds a `std::sync::Mutex` around a map, and no lock is
//! held across an `await` (`08-encrypted-transports/04-encrypted-forwarders.md`).
//!
//! The pool does not know the transports. A query hands it the function that connects, and the
//! connection type is the transport's own. So DoT, DoH, DoQ and `tcp://` share these rules.

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard};
use std::task::{Context, Poll};
use std::time::Duration;

use rustls::pki_types::ServerName;
use tadoru_core::{Destination, Route};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::watch;
use tokio::time::Instant;

use metrics::gauge;

use crate::UpstreamError;
use crate::budget::Permit;
use crate::client::Local;
use crate::ports::PortSet;
use crate::proxy::{Stamp, Way};
use crate::telemetry::UPSTREAM_CONNECTIONS_OPEN;
use crate::upstream::{UpstreamAddress, UpstreamProtocol};

/// How long a direct connect can take: the TCP connect, the TLS handshake and the setup of HTTP/2
/// or QUIC.
pub(crate) const CONNECT_LIMIT: Duration = Duration::from_secs(5);

/// How long a connect through a proxy can take: the connect to the proxy, its handshake, the tunnel,
/// TLS and HTTP/2. A connection to an onion service through Tor fetches a descriptor and meets the
/// service through a rendezvous first, which often takes past 5 seconds (decision 338).
pub(crate) const PROXIED_CONNECT_LIMIT: Duration = Duration::from_secs(30);

/// The TLS client of one transport, DoT or DoH, as two connectors: one with the store of sessions
/// of the run, for a direct connection, and one with resumption off, for a connection through a
/// proxy. A ticket or a PSK identity goes in clear in the hello of TLS, so a tunnel that resumed a
/// session of a direct connection, of another route or of another password would let the server,
/// or anyone who watches it, link the tunnel to the address of the house, and the circuits of two
/// credentials to each other (review PR-A-001). Each connection through a proxy is a full handshake,
/// as each attempt of the DNS client is (decision 516).
#[derive(Clone)]
pub(crate) struct Connectors {
    direct: tokio_rustls::TlsConnector,
    proxied: tokio_rustls::TlsConnector,
}

impl Connectors {
    /// The connectors of `client`: itself, and a copy whose resumption is off. The copy keeps
    /// the verifier, the roots, the versions and the ALPN of `client`.
    pub(crate) fn new(client: Arc<rustls::ClientConfig>) -> Self {
        let mut isolated = rustls::ClientConfig::clone(&client);
        isolated.resumption = rustls::client::Resumption::disabled();
        Self {
            direct: tokio_rustls::TlsConnector::from(client),
            proxied: tokio_rustls::TlsConnector::from(Arc::new(isolated)),
        }
    }

    /// The connector of a connection that goes by `way`.
    pub(crate) fn of(&self, way: &Way) -> &tokio_rustls::TlsConnector {
        match way.route() {
            Route::Direct => &self.direct,
            Route::Proxy { .. } => &self.proxied,
        }
    }
}

/// How long a key stays down after a failed connect. A query for it fails at once in that time,
/// so a dead upstream costs no handshake per query.
pub(crate) const DOWN_FOR: Duration = Duration::from_secs(5);

/// How long an open connection can sit with no query before it closes, the idle timeout of the
/// listeners of feature 01.
pub(crate) const IDLE_LIMIT: Duration = Duration::from_secs(30);

/// How often the task of [`Pool::sweep_every`] looks for idle connections. A connection then
/// closes between 30 and 35 seconds after its last query.
pub(crate) const SWEEP_EVERY: Duration = Duration::from_secs(5);

/// What a connection is for: the protocol, the peer, the name its certificate holds, for HTTPS the
/// path, and how it goes.
///
/// The `Debug` of a route prints no user, and the stamp holds no password.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct Key {
    pub(crate) protocol: UpstreamProtocol,
    pub(crate) peer: Destination,
    pub(crate) name: Option<ServerName<'static>>,
    pub(crate) path: Option<String>,
    /// The route that the address carries, as its entry chose it.
    pub(crate) route: Route,
    /// The handle and the count of the password, where the route sends a user.
    pub(crate) stamp: Option<Stamp>,
}

impl Key {
    /// The key of `address` under `protocol`, going by `way`. Every transport makes its key here,
    /// so a query and a check for an open connection name the same slot. The route and the stamp
    /// come from the way, which the connect of the slot reads too, so the key and the socket never
    /// name two routes (review PR-A-007). The way is the address's own: no code builds a route
    /// again from the peer.
    pub(crate) fn of(protocol: UpstreamProtocol, address: &UpstreamAddress, way: &Way) -> Self {
        debug_assert_eq!(way.route(), address.route(), "a way of another address");
        Self {
            protocol,
            peer: address.peer().clone(),
            name: address.server_name().cloned(),
            path: address.path().map(str::to_owned),
            route: way.route().clone(),
            stamp: way.stamp(),
        }
    }

    /// How long the setup of a connection of this key can take: 30 seconds through a proxy, else 5.
    pub(crate) fn limit(&self) -> Duration {
        match self.route {
            Route::Direct => CONNECT_LIMIT,
            Route::Proxy { .. } => PROXIED_CONNECT_LIMIT,
        }
    }
}

/// The outbound rules a connection's local socket must fit: the ports `exclude_ports` leaves, and
/// the source addresses of `outbound_addresses`. A revision writes them under the lock of the pool.
#[derive(Debug, Clone, Default)]
pub(crate) struct Outbound {
    pub(crate) ports: Option<Arc<PortSet>>,
    pub(crate) sources: Vec<IpAddr>,
}

impl Outbound {
    /// Whether a socket bound at `local` fits the rules. A family that names no source address
    /// fits any address of it, because the kernel picked.
    pub(crate) fn allows(&self, local: SocketAddr) -> bool {
        let port = self
            .ports
            .as_ref()
            .is_none_or(|ports| ports.contains(local.port()));
        let mut family = self
            .sources
            .iter()
            .filter(|source| source.is_ipv4() == local.is_ipv4())
            .peekable();
        let source = family.peek().is_none() || family.any(|source| *source == local.ip());
        port && source
    }

    /// Where a new socket binds under these rules.
    pub(crate) fn local(&self) -> Local<'_> {
        Local {
            ports: self.ports.as_deref(),
            sources: &self.sources,
        }
    }
}

/// Why a query got no connection from the pool.
///
/// A failure is shared, because every query that waits on one handshake gets the same one, and
/// [`UpstreamError`] holds I/O errors that do not clone.
#[derive(Debug, Clone)]
pub(crate) enum PoolError {
    /// The key is down after a failed connect, until it ends.
    Down(Arc<UpstreamError>),
    /// The connect failed for this query.
    Failed(Arc<UpstreamError>),
    /// The connect finished on a socket the outbound rules no longer allow, so it closed.
    ConnectionLost,
    /// The deadline of the query passed while it waited for the handshake.
    Timeout,
}

impl PoolError {
    /// The error of a query to `address` that got no connection from the pool.
    pub(crate) fn upstream(self, address: &Destination) -> UpstreamError {
        let address = address.clone();
        match self {
            Self::Down(reason) => UpstreamError::Down { address, reason },
            Self::Failed(reason) => UpstreamError::unshared(reason),
            Self::ConnectionLost => UpstreamError::ConnectionLost { address },
            Self::Timeout => UpstreamError::TimedOut { address },
        }
    }
}

/// The error of a failed handshake: `Certificate` where rustls refused the certificate, and
/// `Handshake` for the rest.
pub(crate) fn handshake_error(address: Destination, error: std::io::Error) -> UpstreamError {
    let certificate = error
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<rustls::Error>())
        .and_then(|inner| match inner {
            rustls::Error::InvalidCertificate(_) => Some(inner.clone()),
            _ => None,
        });
    match certificate {
        Some(source) => UpstreamError::certificate(address, source),
        None => UpstreamError::handshake(address, error),
    }
}

/// One open connection in the gauge `dns_upstream_connections_open`, counted from its handshake
/// until the last handle of the connection drops.
#[derive(Debug)]
pub(crate) struct OpenConnection(&'static str);

impl OpenConnection {
    pub(crate) fn new(protocol: UpstreamProtocol) -> Self {
        let label = protocol.label();
        gauge!(UPSTREAM_CONNECTIONS_OPEN, "protocol" => label).increment(1.0);
        Self(label)
    }
}

impl Drop for OpenConnection {
    fn drop(&mut self) {
        gauge!(UPSTREAM_CONNECTIONS_OPEN, "protocol" => self.0).decrement(1.0);
    }
}

/// A stream that holds a place in the socket budget for as long as it lives. The stream drops
/// before the permit, so the place comes back once the socket closed.
pub(crate) struct Budgeted<S> {
    stream: S,
    _permit: Permit,
}

impl<S> Budgeted<S> {
    pub(crate) fn new(stream: S, permit: Permit) -> Self {
        Self {
            stream,
            _permit: permit,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Budgeted<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(context, buffer)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Budgeted<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(context, bytes)
    }

    fn poll_flush(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(context)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(context)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffers: &[std::io::IoSlice<'_>],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write_vectored(context, buffers)
    }

    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }
}

/// A connection from the pool, with the number of the handshake that made it. A query that finds
/// the connection broken hands the number back to [`Pool::lost`], so a stale report cannot forget
/// a newer connection.
#[derive(Debug, Clone)]
pub(crate) struct Pooled<C> {
    pub(crate) connection: C,
    pub(crate) generation: u64,
}

/// The result a handshake hands to every query that waits on it.
type Outcome<C> = Option<Result<Pooled<C>, PoolError>>;

/// One key's state.
enum Slot<C> {
    /// A handshake in progress. `id` tells this one apart from a later one for the same key.
    Connecting {
        id: u64,
        done: watch::Receiver<Outcome<C>>,
    },
    /// An open connection, the number of its handshake, when a query last took it, and the local
    /// address of its socket, which a revision checks against its outbound rules.
    Open {
        connection: C,
        generation: u64,
        used: Instant,
        local: SocketAddr,
    },
    /// The last connect failed. A query fails at once until `until`.
    Down {
        until: Instant,
        reason: Arc<UpstreamError>,
    },
}

struct Slots<C> {
    slots: HashMap<Key, Slot<C>>,
    rules: Outbound,
    next: u64,
    /// The keys whose certificate failure already logged a warning, since their last connect
    /// that succeeded. A broken upstream then writes one warning, and not one per query. The set
    /// holds [`WARNED_MOST`] keys at most: past that it empties, and a broken key warns again
    /// once. A new route or a new password makes new keys, so without a bound the set grew for the
    /// run (review PR-A-010).
    warned: HashSet<Key>,
    /// The keys whose refusal by the proxy already logged a warning, by the same rule, apart from
    /// `warned`, so neither kind of warning silences the other (review PR-A-010).
    unreached: HashSet<Key>,
}

/// The pool of connections, one per key.
pub(crate) struct Pool<C> {
    inner: Arc<Mutex<Slots<C>>>,
}

impl<C> Clone for Pool<C> {
    fn clone(&self) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
        }
    }
}

impl<C> Default for Pool<C> {
    fn default() -> Self {
        Self {
            inner: Arc::new(Mutex::new(Slots {
                slots: HashMap::new(),
                rules: Outbound::default(),
                next: 0,
                warned: HashSet::new(),
                unreached: HashSet::new(),
            })),
        }
    }
}

impl<C: Clone + Send + Sync + 'static> Pool<C> {
    fn lock(&self) -> MutexGuard<'_, Slots<C>> {
        match self.inner.lock() {
            Ok(slots) => slots,
            Err(poisoned) => poisoned.into_inner(),
        }
    }

    /// Put new outbound rules in force, and answer the open connections that break them. The pool
    /// forgets those, so the next query for their key opens a new connection from an allowed
    /// address and port. The caller drains each. A handshake that ends after this is checked
    /// against the new rules.
    pub(crate) fn set_rules(&self, rules: Outbound) -> Vec<C> {
        let mut slots = self.lock();
        let mut broken = Vec::new();
        slots.slots.retain(|_, slot| match slot {
            Slot::Open {
                connection, local, ..
            } if !rules.allows(*local) => {
                broken.push(connection.clone());
                false
            }
            _ => true,
        });
        slots.rules = rules;
        broken
    }

    /// Whether this and `other` are handles of one pool.
    pub(crate) fn same_as(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.inner, &other.inner)
    }

    /// The outbound rules in force, for a connect that is about to bind its socket.
    pub(crate) fn rules(&self) -> Outbound {
        self.lock().rules.clone()
    }

    /// Start a task that calls [`Self::sweep`] once each `period`. The task holds no handle of the
    /// pool between two sweeps, so it ends once the last handle drops. It needs a tokio runtime.
    pub(crate) fn sweep_every(&self, period: Duration) {
        let pool = Arc::downgrade(&self.inner);
        tokio::spawn(async move {
            let mut ticks = tokio::time::interval_at(Instant::now() + period, period);
            ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                ticks.tick().await;
                let Some(inner) = pool.upgrade() else {
                    return;
                };
                Self { inner }.sweep();
            }
        });
    }

    /// The open connection for `key`, or the one a handshake makes, under `deadline`.
    ///
    /// The first query for a key starts `connect` in a task of its own, under the limit of the key
    /// ([`Key::limit`]). The pool takes the deadline of the setup once, before it calls `connect`,
    /// hands it to `connect`, and runs the task under it. A setup that ends at or after it opens
    /// no slot, whichever step was ready last, and fails with the timeout (plan review PR-P-002).
    /// Every query
    /// for the key waits on that one handshake, each under its own deadline. A handshake that ends
    /// after the first deadline still serves the next query. `connect` answers the connection with
    /// the local address of its socket, which the pool checks against the outbound rules before the
    /// slot opens.
    pub(crate) async fn get<F, Fut>(
        &self,
        key: &Key,
        deadline: Instant,
        connect: F,
    ) -> Result<Pooled<C>, PoolError>
    where
        F: FnOnce(Instant) -> Fut,
        Fut: Future<Output = Result<(C, SocketAddr), UpstreamError>> + Send + 'static,
    {
        let mut done = {
            let mut slots = self.lock();
            let now = Instant::now();
            match slots.slots.get_mut(key) {
                Some(Slot::Open {
                    connection,
                    generation,
                    used,
                    ..
                }) => {
                    *used = now;
                    return Ok(Pooled {
                        connection: connection.clone(),
                        generation: *generation,
                    });
                }
                Some(Slot::Down { until, reason }) if *until > now => {
                    return Err(PoolError::Down(Arc::clone(reason)));
                }
                Some(Slot::Connecting { done, .. }) => done.clone(),
                _ => {
                    let (sender, done) = watch::channel(None);
                    let id = slots.next;
                    slots.next += 1;
                    slots.slots.insert(
                        key.clone(),
                        Slot::Connecting {
                            id,
                            done: done.clone(),
                        },
                    );
                    let pool = self.clone();
                    let key = key.clone();
                    // One absolute deadline for the whole setup, taken here, before the setup
                    // waits for the release of an old socket, so no step starts it again.
                    let until = now + key.limit();
                    let running = connect(until);
                    tokio::spawn(async move {
                        let result = tokio::time::timeout_at(until, running).await;
                        let outcome = pool.settle(&key, id, until, result);
                        let _ = sender.send(Some(outcome));
                    });
                    done
                }
            }
        };
        let waited = tokio::time::timeout_at(deadline, async {
            loop {
                if let Some(outcome) = done.borrow_and_update().clone() {
                    return outcome;
                }
                if done.changed().await.is_err() {
                    // The connect task ended without a word, which a cancelled runtime does.
                    return Err(PoolError::ConnectionLost);
                }
            }
        })
        .await;
        waited.unwrap_or(Err(PoolError::Timeout))
    }

    /// Put the result of handshake `id` in the slot of `key`, and answer what its waiters get. A
    /// setup that ends at or after `until` counts as one that ran out of time. Tokio polls the
    /// setup before its timer, so a setup can be ready at the deadline and still come here as done.
    fn settle(
        &self,
        key: &Key,
        id: u64,
        until: Instant,
        result: Result<Result<(C, SocketAddr), UpstreamError>, tokio::time::error::Elapsed>,
    ) -> Result<Pooled<C>, PoolError> {
        // Taken before the lock, so the wait for the lock never makes a setup late. A setup that
        // ends at or after its deadline ran out of time, whatever it ended with: a connection, which
        // drops here and closes, so its socket gives its permit back, or an error, which counts as
        // the timeout (plan review PR-X-002).
        let late = Instant::now() >= until;
        let result = match result {
            Ok(_) if late => Err(()),
            Ok(done) => Ok(done),
            Err(_elapsed) => Err(()),
        };
        let mut slots = self.lock();
        // A slot that moved on, such as one the pool forgot, keeps its new state. The connection,
        // if any, drops here and closes.
        let current =
            matches!(slots.slots.get(key), Some(Slot::Connecting { id: now, .. }) if *now == id);
        let now = Instant::now();
        match result {
            Ok(Ok((connection, local))) => {
                // The certificate passed, which ends the quiet of the key, so its next
                // certificate failure warns again. Before the rules check, which judges the
                // socket and not the peer.
                slots.warned.remove(key);
                slots.unreached.remove(key);
                // Under the lock, so a revision that wrote new rules a moment ago is seen.
                if !slots.rules.allows(local) {
                    if current {
                        slots.slots.remove(key);
                    }
                    return Err(PoolError::ConnectionLost);
                }
                if current {
                    slots.slots.insert(
                        key.clone(),
                        Slot::Open {
                            connection: connection.clone(),
                            generation: id,
                            used: now,
                            local,
                        },
                    );
                }
                Ok(Pooled {
                    connection,
                    generation: id,
                })
            }
            // A shortage of sockets on this machine says nothing about the peer, so the key is not
            // marked down, and the next query tries again.
            Ok(Err(error @ UpstreamError::NoSocketsLeft { .. })) => {
                if current {
                    slots.slots.remove(key);
                }
                Err(PoolError::Failed(Arc::new(error)))
            }
            Ok(Err(error)) => {
                // The category that the error stored when it was made: a QUIC refusal holds only the
                // alert in its source, so the source alone would read as another failure (review
                // LS3-F-001).
                if let UpstreamError::Certificate { category, .. } = &error {
                    refused(&mut slots.warned, key, category);
                }
                if let UpstreamError::Proxy { refusal, .. } = &error {
                    unreachable_through(&mut slots.unreached, key, refusal);
                }
                Err(down(&mut slots, key, current, now, error))
            }
            Err(()) => {
                let error = UpstreamError::TimedOut {
                    address: key.peer.clone(),
                };
                Err(down(&mut slots, key, current, now, error))
            }
        }
    }

    /// The local address of the open connection of `key`, for a test.
    #[cfg(test)]
    pub(crate) fn local_of(&self, key: &Key) -> Option<SocketAddr> {
        match self.lock().slots.get(key) {
            Some(Slot::Open { local, .. }) => Some(*local),
            _ => None,
        }
    }

    /// The open connection of `key`, for a test.
    #[cfg(test)]
    pub(crate) fn open_of(&self, key: &Key) -> Option<C> {
        match self.lock().slots.get(key) {
            Some(Slot::Open { connection, .. }) => Some(connection.clone()),
            _ => None,
        }
    }

    /// Whether `key` has an open connection, so a query for it takes no new socket.
    pub(crate) fn is_open(&self, key: &Key) -> bool {
        matches!(self.lock().slots.get(key), Some(Slot::Open { .. }))
    }

    /// Forget the open connection of `key` made by handshake `generation`, which its transport
    /// found closed or broken. The next query connects again. A connection that a newer handshake
    /// replaced stays, so a late report about the old one forgets nothing.
    pub(crate) fn lost(&self, key: &Key, generation: u64) {
        let mut slots = self.lock();
        let open = matches!(
            slots.slots.get(key),
            Some(Slot::Open { generation: now, .. }) if *now == generation
        );
        if open {
            slots.slots.remove(key);
        }
    }

    /// Close every connection idle for [`IDLE_LIMIT`] or longer, and drop each `Down` that ended.
    /// A connection closes when the pool drops its last handle.
    pub(crate) fn sweep(&self) {
        let now = Instant::now();
        self.lock().slots.retain(|_, slot| match slot {
            Slot::Open { used, .. } => now.saturating_duration_since(*used) < IDLE_LIMIT,
            Slot::Down { until, .. } => *until > now,
            Slot::Connecting { .. } => true,
        });
    }
}

/// Why rustls refused a certificate, in this crate's own words. The `Display` of a `rustls` error
/// can hold the names that the certificate of the peer presents, so a log line names the kind of
/// the failure and no part of the certificate (task 8s, kind K10).
pub(crate) fn certificate_category(reason: &rustls::Error) -> &'static str {
    use rustls::CertificateError;
    match reason {
        rustls::Error::InvalidCertificate(
            CertificateError::NotValidForName | CertificateError::NotValidForNameContext { .. },
        ) => "the name does not match",
        rustls::Error::InvalidCertificate(
            CertificateError::Expired | CertificateError::ExpiredContext { .. },
        ) => "expired",
        rustls::Error::InvalidCertificate(
            CertificateError::NotValidYet | CertificateError::NotValidYetContext { .. },
        ) => "not valid yet",
        rustls::Error::InvalidCertificate(CertificateError::UnknownIssuer) => {
            "an unknown authority"
        }
        _ => "another certificate failure",
    }
}

/// Why a TLS handshake failed for a reason other than the certificate, in this crate's own words.
/// The `Display` of a `rustls` error or of a QUIC connection error can hold text that the peer sent,
/// such as the reason phrase of its close, so an error and a log line name the kind of the failure
/// and its code alone (task 8s, kind K10).
pub(crate) fn handshake_category(error: &std::io::Error) -> String {
    let inner = error.get_ref();
    if let Some(tls) = inner.and_then(|inner| inner.downcast_ref::<rustls::Error>()) {
        return String::from(match tls {
            rustls::Error::InvalidCertificate(_) => certificate_category(tls),
            rustls::Error::AlertReceived(alert) => {
                return format!(
                    "the peer ended the handshake with the alert {}",
                    u8::from(*alert)
                );
            }
            rustls::Error::NoApplicationProtocol => {
                "the peer and this server share no application protocol (ALPN)"
            }
            rustls::Error::PeerIncompatible(_) => "the peer offers nothing that this server takes",
            rustls::Error::PeerMisbehaved(_) | rustls::Error::InvalidMessage(_) => {
                "the peer broke the protocol"
            }
            _ => "another failure of TLS",
        });
    }
    if let Some(quic) = inner.and_then(|inner| inner.downcast_ref::<quinn::ConnectionError>()) {
        return match quic {
            quinn::ConnectionError::VersionMismatch => String::from("no QUIC version in common"),
            // The code by its name, never the reason that came with it.
            quinn::ConnectionError::TransportError(transport) => {
                format!("a QUIC transport error ({})", transport.code)
            }
            quinn::ConnectionError::ConnectionClosed(close) => format!(
                "the peer closed the connection (code {})",
                u64::from(close.error_code)
            ),
            quinn::ConnectionError::ApplicationClosed(close) => format!(
                "the peer closed the connection (application code {})",
                close.error_code
            ),
            quinn::ConnectionError::Reset => String::from("the peer reset the connection"),
            quinn::ConnectionError::TimedOut => String::from("the handshake timed out"),
            quinn::ConnectionError::LocallyClosed => String::from("this server closed it"),
            quinn::ConnectionError::CidsExhausted => String::from("no connection ID is left"),
        };
    }
    if inner.is_some_and(|inner| inner.is::<quinn::ConnectError>()) {
        return String::from("the connection could not be started");
    }
    match error.kind() {
        std::io::ErrorKind::UnexpectedEof => String::from("the connection closed"),
        kind => format!("the connection failed ({kind:?})"),
    }
}

/// Why a QUIC upstream refused a handshake for its certificate, from the alert of TLS that this
/// client sent (RFC 8446 section 6.2), which is all that a QUIC close carries of it. The alert
/// names fewer kinds than the error of rustls does, so a name that does not match reads as a bad
/// certificate (task 8s, review LS3-A-003).
pub(crate) fn alert_category(alert: u8) -> &'static str {
    match alert {
        42 => "a bad certificate, such as one for another name",
        43 => "a certificate of a kind that this server does not take",
        44 => "revoked",
        45 => "expired or not valid yet",
        48 => "an unknown authority",
        _ => "another certificate failure",
    }
}

/// How many keys a set of the warnings that were written holds at most.
pub(crate) const WARNED_MOST: usize = 1024;

/// Whether `key` warns now: the first time since its last connect that succeeded. A set at its
/// bound empties first.
fn first_warning(warned: &mut HashSet<Key>, key: &Key) -> bool {
    if warned.len() >= WARNED_MOST && !warned.contains(key) {
        warned.clear();
    }
    warned.insert(key.clone())
}

/// Log a refused certificate of `key`: a warning for the first since the last connect that
/// succeeded, and a debug line for the rest. The warning names the entry and the category of the
/// refusal that the error stored, never the text of rustls (task 8s, kind K10).
fn refused(warned: &mut HashSet<Key>, key: &Key, reason: &str) {
    let name = key
        .name
        .as_ref()
        .map(|name| name.to_str().into_owned())
        .unwrap_or_default();
    if first_warning(warned, key) {
        tracing::warn!(
            protocol = key.protocol.label(),
            address = %key.peer,
            %name,
            %reason,
            "the certificate of an encrypted upstream was refused"
        );
    } else {
        tracing::debug!(
            protocol = key.protocol.label(),
            address = %key.peer,
            %name,
            %reason,
            "the certificate of an encrypted upstream was refused again"
        );
    }
}

/// Log a refusal of the proxy for `key`: a warning for the first since the last connect that
/// succeeded, and a debug line for the rest, as for a refused certificate. The refusal names the
/// proxy, the destination and the reason, and nothing of the user or the password (task 6 of
/// `11-console-parity/08-outbound-proxy.md`).
fn unreachable_through(unreached: &mut HashSet<Key>, key: &Key, refusal: &outbound::Refusal) {
    if first_warning(unreached, key) {
        tracing::warn!(
            protocol = key.protocol.label(),
            address = %key.peer,
            %refusal,
            "an upstream could not be reached through the proxy"
        );
    } else {
        tracing::debug!(
            protocol = key.protocol.label(),
            address = %key.peer,
            %refusal,
            "an upstream could not be reached through the proxy again"
        );
    }
}

/// A stream to `peer` by `way`, before `until`: direct, or through the proxy of the route, on a
/// socket that the rules of `rules` bind, as every socket of a query binds
/// (`client::connect`). DoT, DoH and `tcp://` open their stream here, and the caller holds the
/// permit of the budget for the life of the stream.
///
/// A direct failure keeps the error of today: the kind and the code of the system as
/// [`UpstreamError::Socket`], whose text is the same for an error of the system. A setup past its
/// deadline is [`UpstreamError::TimedOut`] at every stage, as the deadline of the pool is (plan
/// review PR-P-007). Every other refusal through a proxy is [`UpstreamError::Proxy`]. Nothing goes
/// direct where the route says a proxy: `outbound::connect` opens the one socket, to the proxy.
pub(crate) async fn open_stream(
    way: &Way,
    peer: &Destination,
    rules: &Outbound,
    until: Instant,
) -> Result<outbound::Stream, UpstreamError> {
    let local = rules.local();
    outbound::connect(
        peer,
        way.route(),
        way.credential(),
        |at| crate::client::connect(at, local),
        until,
    )
    .await
    .map_err(|refusal| stream_error(way.route(), peer, refusal))
}

/// The error of a stream that `outbound::connect` refused, by [`open_stream`]'s rules.
fn stream_error(route: &Route, peer: &Destination, refusal: outbound::Refusal) -> UpstreamError {
    let address = peer.clone();
    match (route, refusal.problem()) {
        (_, outbound::Problem::Deadline { .. }) => UpstreamError::TimedOut { address },
        (Route::Direct, outbound::Problem::Io { fact, .. }) => UpstreamError::Socket {
            address,
            source: rebuilt(*fact),
        },
        // A socket of this machine that could not bind is no fault of the proxy: no port left of
        // `exclude_ports`, or a source that went away (review PR-A-003). It is the error of a
        // socket, as on a direct route.
        (
            Route::Proxy { .. },
            outbound::Problem::Io {
                stage: outbound::Stage::Open,
                fact,
            },
        ) if matches!(
            fact.kind(),
            std::io::ErrorKind::AddrInUse | std::io::ErrorKind::AddrNotAvailable
        ) =>
        {
            UpstreamError::Socket {
                address,
                source: rebuilt(*fact),
            }
        }
        (Route::Direct, outbound::Problem::NameDirect) => UpstreamError::Unrouted { address },
        (Route::Direct | Route::Proxy { .. }, _) => UpstreamError::Proxy {
            address,
            refusal: Box::new(refusal),
        },
    }
}

/// An error of the socket from what `outbound` kept of it: the code of the system, whose text is
/// the text of the system, or the kind alone.
fn rebuilt(fact: outbound::IoFact) -> std::io::Error {
    match fact.code() {
        Some(code) => std::io::Error::from_raw_os_error(code),
        None => std::io::Error::from(fact.kind()),
    }
}

/// Mark `key` down for [`DOWN_FOR`] where its slot is still this handshake's, and answer the failure
/// its waiters get.
fn down<C>(
    slots: &mut Slots<C>,
    key: &Key,
    current: bool,
    now: Instant,
    error: UpstreamError,
) -> PoolError {
    let reason = Arc::new(error);
    if current {
        slots.slots.insert(
            key.clone(),
            Slot::Down {
                until: now + DOWN_FOR,
                reason: Arc::clone(&reason),
            },
        );
    }
    PoolError::Failed(reason)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod route_tests;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    use super::*;

    /// A writer of log lines that keeps what it is given, for a test that reads a line.
    #[derive(Clone, Default)]
    struct Kept(Arc<std::sync::Mutex<Vec<u8>>>);

    impl Kept {
        fn text(&self) -> String {
            String::from_utf8(self.0.lock().unwrap().clone()).unwrap()
        }
    }

    impl std::io::Write for Kept {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// A connection that says when its last handle dropped, which is when its socket closes.
    #[derive(Debug)]
    struct Probe(Arc<AtomicBool>);

    impl Drop for Probe {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }

    type Fake = Arc<Probe>;

    /// A connect of the tests: what [`Pool::get`] takes.
    type Connect =
        std::pin::Pin<Box<dyn Future<Output = Result<(Fake, SocketAddr), UpstreamError>> + Send>>;

    fn key() -> Key {
        Key {
            protocol: UpstreamProtocol::Tls,
            peer: tadoru_core::Destination::Address("192.0.2.1:853".parse().unwrap()),
            name: Some(ServerName::try_from("dns.example.test").unwrap()),
            path: None,
            route: Route::Direct,
            stamp: None,
        }
    }

    const LOCAL: &str = "127.0.0.1:40000";

    /// A connect that takes `after`, counts itself, and hands out a probe whose close sets `closed`.
    fn connecting(
        after: Duration,
        count: &Arc<AtomicUsize>,
        closed: &Arc<AtomicBool>,
    ) -> impl FnOnce(Instant) -> Connect {
        let count = Arc::clone(count);
        let closed = Arc::clone(closed);
        move |_| {
            count.fetch_add(1, Ordering::SeqCst);
            Box::pin(async move {
                tokio::time::sleep(after).await;
                Ok((Arc::new(Probe(closed)), LOCAL.parse().unwrap()))
            })
        }
    }

    /// A connect that fails with `error` at once, and counts itself.
    fn failing(
        error: fn() -> UpstreamError,
        count: &Arc<AtomicUsize>,
    ) -> impl FnOnce(Instant) -> Connect {
        let count = Arc::clone(count);
        move |_| {
            count.fetch_add(1, Ordering::SeqCst);
            Box::pin(async move { Err(error()) })
        }
    }

    fn in_secs(seconds: u64) -> Instant {
        Instant::now() + Duration::from_secs(seconds)
    }

    /// Two queries for one key at once share one handshake and one connection.
    #[tokio::test(start_paused = true)]
    async fn queries_share_one_connect() {
        let pool: Pool<Fake> = Pool::default();
        let count = Arc::new(AtomicUsize::new(0));
        let closed = Arc::new(AtomicBool::new(false));
        let key = key();
        let (one, two) = tokio::join!(
            pool.get(
                &key,
                in_secs(2),
                connecting(Duration::from_secs(1), &count, &closed)
            ),
            pool.get(
                &key,
                in_secs(2),
                connecting(Duration::from_secs(1), &count, &closed)
            ),
        );
        assert!(Arc::ptr_eq(
            &one.unwrap().connection,
            &two.unwrap().connection
        ));
        assert_eq!(count.load(Ordering::SeqCst), 1);
    }

    /// A handshake that ends after the first query's deadline costs that query alone. The next
    /// query takes the connection it made, with no handshake of its own.
    #[tokio::test(start_paused = true)]
    async fn a_slow_handshake_serves_the_next_query() {
        let pool: Pool<Fake> = Pool::default();
        let count = Arc::new(AtomicUsize::new(0));
        let closed = Arc::new(AtomicBool::new(false));
        let first = pool
            .get(
                &key(),
                in_secs(2),
                connecting(Duration::from_secs(3), &count, &closed),
            )
            .await;
        assert!(matches!(first, Err(PoolError::Timeout)), "{first:?}");
        tokio::time::sleep(Duration::from_secs(2)).await;
        let second = pool
            .get(
                &key(),
                in_secs(2),
                connecting(Duration::from_secs(3), &count, &closed),
            )
            .await;
        assert!(second.is_ok(), "{second:?}");
        assert_eq!(count.load(Ordering::SeqCst), 1);
    }

    /// A handshake past the connect limit fails, and the key is down for five seconds: a query
    /// in that time fails at once and starts no handshake. After it, a query connects again.
    #[tokio::test(start_paused = true)]
    async fn a_failed_connect_marks_the_key_down_for_five_seconds() {
        let pool: Pool<Fake> = Pool::default();
        let count = Arc::new(AtomicUsize::new(0));
        let closed = Arc::new(AtomicBool::new(false));
        let stalled = pool
            .get(
                &key(),
                in_secs(30),
                connecting(Duration::from_secs(60), &count, &closed),
            )
            .await;
        assert!(
            matches!(&stalled, Err(PoolError::Failed(error)) if matches!(**error, UpstreamError::TimedOut { .. })),
            "{stalled:?}"
        );
        let refused = pool
            .get(
                &key(),
                in_secs(2),
                connecting(Duration::ZERO, &count, &closed),
            )
            .await;
        assert!(
            matches!(&refused, Err(PoolError::Down(reason)) if matches!(**reason, UpstreamError::TimedOut { .. })),
            "{refused:?}"
        );
        assert_eq!(
            count.load(Ordering::SeqCst),
            1,
            "a query on a down key connected"
        );
        tokio::time::sleep(DOWN_FOR).await;
        let again = pool
            .get(
                &key(),
                in_secs(2),
                connecting(Duration::ZERO, &count, &closed),
            )
            .await;
        assert!(again.is_ok(), "{again:?}");
        assert_eq!(count.load(Ordering::SeqCst), 2);

        // A peer that fails the connect marks the key down the same way.
        let other = Key {
            peer: tadoru_core::Destination::Address("192.0.2.2:853".parse().unwrap()),
            ..key()
        };
        let failed = pool
            .get(
                &other,
                in_secs(2),
                failing(
                    || UpstreamError::Referral {
                        address: tadoru_core::Destination::Address(
                            "192.0.2.2:853".parse().unwrap(),
                        ),
                    },
                    &count,
                ),
            )
            .await;
        assert!(matches!(failed, Err(PoolError::Failed(_))), "{failed:?}");
        let down = pool
            .get(
                &other,
                in_secs(2),
                connecting(Duration::ZERO, &count, &closed),
            )
            .await;
        assert!(matches!(down, Err(PoolError::Down(_))), "{down:?}");
    }

    /// `NoSocketsLeft` is a shortage on this machine, so it never marks the key down. The next
    /// query connects again at once.
    #[tokio::test(start_paused = true)]
    async fn no_sockets_left_never_marks_a_key_down() {
        let pool: Pool<Fake> = Pool::default();
        let count = Arc::new(AtomicUsize::new(0));
        let closed = Arc::new(AtomicBool::new(false));
        let short = pool
            .get(
                &key(),
                in_secs(2),
                failing(|| UpstreamError::NoSocketsLeft { limit: 1 }, &count),
            )
            .await;
        assert!(
            matches!(&short, Err(PoolError::Failed(error)) if matches!(**error, UpstreamError::NoSocketsLeft { .. })),
            "{short:?}"
        );
        let next = pool
            .get(
                &key(),
                in_secs(2),
                connecting(Duration::ZERO, &count, &closed),
            )
            .await;
        assert!(next.is_ok(), "{next:?}");
        assert_eq!(count.load(Ordering::SeqCst), 2);
    }

    /// A handshake that ends after a revision changed the outbound rules is checked against the
    /// new ones. A socket that does not fit closes, its query gets `ConnectionLost`, and the slot
    /// is empty rather than down, so the next query connects at once.
    #[tokio::test(start_paused = true)]
    async fn a_handshake_that_ends_under_new_rules_closes_its_socket() {
        let pool: Pool<Fake> = Pool::default();
        let count = Arc::new(AtomicUsize::new(0));
        let closed = Arc::new(AtomicBool::new(false));
        let (release, wait) = tokio::sync::oneshot::channel::<()>();
        let probe = Arc::clone(&closed);
        let counted = Arc::clone(&count);
        let key = key();
        let query = pool.get(&key, in_secs(4), move |_| {
            counted.fetch_add(1, Ordering::SeqCst);
            async move {
                let _ = wait.await;
                Ok((Arc::new(Probe(probe)), LOCAL.parse().unwrap()))
            }
        });
        let rules = async {
            tokio::time::sleep(Duration::from_millis(100)).await;
            pool.set_rules(Outbound {
                ports: PortSet::excluding(std::slice::from_ref(&(40000..=40000))).map(Arc::new),
                sources: Vec::new(),
            });
            let _ = release.send(());
        };
        let (lost, ()) = tokio::join!(query, rules);
        assert!(matches!(lost, Err(PoolError::ConnectionLost)), "{lost:?}");
        assert!(closed.load(Ordering::SeqCst), "the socket stayed open");
        let fresh = Arc::new(AtomicBool::new(false));
        let next = pool
            .get(&key, in_secs(2), connecting(Duration::ZERO, &count, &fresh))
            .await;
        // The new connect still binds the excluded port in this fake, so it is refused too, but it
        // was tried: the slot was empty rather than down.
        assert!(matches!(next, Err(PoolError::ConnectionLost)), "{next:?}");
        assert_eq!(count.load(Ordering::SeqCst), 2);
    }

    /// A connection idle for 30 seconds closes at the next sweep, and one used in that time stays.
    #[tokio::test(start_paused = true)]
    async fn an_idle_connection_closes_after_thirty_seconds() {
        let pool: Pool<Fake> = Pool::default();
        let count = Arc::new(AtomicUsize::new(0));
        let closed = Arc::new(AtomicBool::new(false));
        drop(
            pool.get(
                &key(),
                in_secs(2),
                connecting(Duration::ZERO, &count, &closed),
            )
            .await
            .unwrap(),
        );
        tokio::time::sleep(IDLE_LIMIT - Duration::from_secs(1)).await;
        pool.sweep();
        assert!(
            !closed.load(Ordering::SeqCst),
            "closed before its idle limit"
        );
        tokio::time::sleep(Duration::from_secs(1)).await;
        pool.sweep();
        assert!(
            closed.load(Ordering::SeqCst),
            "an idle connection stayed open"
        );
        assert_eq!(count.load(Ordering::SeqCst), 1);
    }

    /// The task of `sweep_every` closes an idle connection with no other call, and it holds no
    /// handle that keeps the pool alive.
    #[tokio::test(start_paused = true)]
    async fn the_sweep_task_closes_an_idle_connection() {
        let pool: Pool<Fake> = Pool::default();
        pool.sweep_every(SWEEP_EVERY);
        let count = Arc::new(AtomicUsize::new(0));
        let closed = Arc::new(AtomicBool::new(false));
        drop(
            pool.get(
                &key(),
                in_secs(2),
                connecting(Duration::ZERO, &count, &closed),
            )
            .await
            .unwrap(),
        );
        tokio::time::sleep(IDLE_LIMIT + SWEEP_EVERY).await;
        assert!(
            closed.load(Ordering::SeqCst),
            "an idle connection stayed open"
        );
        assert_eq!(
            Arc::strong_count(&pool.inner),
            1,
            "the sweep task holds the pool between two sweeps"
        );
    }

    /// A budgeted stream holds its place until it drops, and the place comes back then.
    #[tokio::test]
    async fn a_budgeted_stream_gives_its_place_back_on_drop() {
        let budget = crate::SocketBudget::new(1);
        let (stream, _peer) = tokio::io::duplex(64);
        let budgeted = Budgeted::new(stream, budget.acquire().unwrap());
        assert!(budget.acquire().is_err(), "the stream took no place");
        drop(budgeted);
        assert!(budget.acquire().is_ok(), "the place did not come back");
    }

    /// A refused certificate warns once for a key, logs the next failures at debug, and warns
    /// again after a connect of the key succeeded.
    #[tokio::test(start_paused = true)]
    async fn a_refused_certificate_warns_once_until_a_connect_succeeds() {
        let pool: Pool<Fake> = Pool::default();
        let count = Arc::new(AtomicUsize::new(0));
        let closed = Arc::new(AtomicBool::new(false));
        let asked = key();
        let certificate = || {
            UpstreamError::certificate(
                tadoru_core::Destination::Address("192.0.2.1:853".parse().unwrap()),
                rustls::Error::InvalidCertificate(rustls::CertificateError::NotValidForName),
            )
        };
        let warned = |pool: &Pool<Fake>| pool.lock().warned.contains(&key());

        let _ = pool
            .get(&asked, in_secs(2), failing(certificate, &count))
            .await;
        assert!(warned(&pool), "the first failure did not warn");
        // The key stays quiet: a second failure after its `Down` ended logs at debug.
        tokio::time::sleep(DOWN_FOR).await;
        let _ = pool
            .get(&asked, in_secs(2), failing(certificate, &count))
            .await;
        assert!(warned(&pool));
        assert_eq!(count.load(Ordering::SeqCst), 2);

        tokio::time::sleep(DOWN_FOR).await;
        drop(
            pool.get(
                &asked,
                in_secs(2),
                connecting(Duration::ZERO, &count, &closed),
            )
            .await
            .unwrap(),
        );
        assert!(!warned(&pool), "a success left the key quiet");
    }

    /// The outbound rules: a port the exclusions leave, and a source of the family where the rules
    /// name one.
    #[test]
    fn the_outbound_rules_judge_the_local_socket() {
        let open = Outbound::default();
        assert!(open.allows("192.0.2.9:1234".parse().unwrap()));
        let rules = Outbound {
            ports: PortSet::excluding(std::slice::from_ref(&(5000..=5999))).map(Arc::new),
            sources: vec!["192.0.2.9".parse().unwrap()],
        };
        assert!(rules.allows("192.0.2.9:4000".parse().unwrap()));
        assert!(
            !rules.allows("192.0.2.9:5500".parse().unwrap()),
            "an excluded port"
        );
        assert!(
            !rules.allows("192.0.2.10:4000".parse().unwrap()),
            "another source"
        );
        // No IPv6 source is named, so any IPv6 address fits.
        assert!(rules.allows("[2001:db8::9]:4000".parse().unwrap()));
    }

    /// A connection its transport found broken is forgotten, and the next query connects again.
    #[tokio::test(start_paused = true)]
    async fn a_lost_connection_is_replaced_by_the_next_query() {
        let pool: Pool<Fake> = Pool::default();
        let count = Arc::new(AtomicUsize::new(0));
        let closed = Arc::new(AtomicBool::new(false));
        let first = pool
            .get(
                &key(),
                in_secs(2),
                connecting(Duration::ZERO, &count, &closed),
            )
            .await
            .unwrap();
        pool.lost(&key(), first.generation);
        drop(first);
        assert!(
            closed.load(Ordering::SeqCst),
            "the pool kept the lost connection"
        );
        let fresh = Arc::new(AtomicBool::new(false));
        assert!(
            pool.get(
                &key(),
                in_secs(2),
                connecting(Duration::ZERO, &count, &fresh)
            )
            .await
            .is_ok()
        );
        assert_eq!(count.load(Ordering::SeqCst), 2);
    }

    /// A late report about a connection that a newer handshake replaced forgets nothing: the newer
    /// connection stays open and serves the next query.
    #[tokio::test(start_paused = true)]
    async fn a_stale_report_keeps_the_newer_connection() {
        let pool: Pool<Fake> = Pool::default();
        let count = Arc::new(AtomicUsize::new(0));
        let spare = Arc::new(AtomicBool::new(false));
        let old = pool
            .get(
                &key(),
                in_secs(2),
                connecting(Duration::ZERO, &count, &spare),
            )
            .await
            .unwrap();
        pool.lost(&key(), old.generation);
        let newer_closed = Arc::new(AtomicBool::new(false));
        let newer = pool
            .get(
                &key(),
                in_secs(2),
                connecting(Duration::ZERO, &count, &newer_closed),
            )
            .await
            .unwrap();
        // A second query that held the old connection reports it again.
        pool.lost(&key(), old.generation);
        drop(newer);
        assert!(
            !newer_closed.load(Ordering::SeqCst),
            "the stale report closed the newer one"
        );
        let again = pool
            .get(
                &key(),
                in_secs(2),
                connecting(Duration::ZERO, &count, &spare),
            )
            .await;
        assert!(again.is_ok());
        assert_eq!(count.load(Ordering::SeqCst), 2);
    }

    /// The line of a refused certificate names its category and no name that the certificate
    /// presents, in the text form and the JSON form, though the error of rustls names it (task 8s,
    /// kind K10). The line is there, so the capture reads it. Break: the error of rustls logged.
    #[test]
    fn a_refused_certificate_is_logged_by_its_category() {
        let reason =
            rustls::Error::InvalidCertificate(rustls::CertificateError::NotValidForNameContext {
                expected: ServerName::try_from("dns.example.test").unwrap(),
                presented: vec![String::from("hunter2.example")],
            });
        assert!(reason.to_string().contains("hunter2"), "{reason}");
        for json in [false, true] {
            crate::scripted::registered_beside();
            let kept = Kept::default();
            let writer = {
                let kept = kept.clone();
                move || kept.clone()
            };
            let builder = tracing_subscriber::fmt()
                .with_writer(writer)
                .with_ansi(false)
                .with_max_level(tracing::Level::WARN);
            let run = || {
                refused(&mut HashSet::new(), &key(), certificate_category(&reason));
            };
            match json {
                true => tracing::subscriber::with_default(builder.json().finish(), run),
                false => tracing::subscriber::with_default(builder.finish(), run),
            }
            let said = kept.text();
            assert!(
                said.contains("the certificate of an encrypted upstream was refused"),
                "{said}"
            );
            assert!(said.contains("the name does not match"), "{said}");
            assert!(!said.contains("hunter2"), "{json}: {said}");
        }
    }

    /// A refused certificate and a failed handshake of an upstream read as a category in the text
    /// of `UpstreamError`, which `forwarding failed` and the walk log, and no text that the peer
    /// sent shows: the names that its certificate presents, nor the reason of its close of a QUIC
    /// connection (task 8s, kind K10). The sources stay. Breaks: the source printed in the text.
    #[test]
    fn an_upstream_error_shows_no_text_of_the_peer() {
        let address: SocketAddr = "192.0.2.1:853".parse().unwrap();
        let certificate = UpstreamError::certificate(
            tadoru_core::Destination::Address(address),
            rustls::Error::InvalidCertificate(rustls::CertificateError::NotValidForNameContext {
                expected: ServerName::try_from("dns.example.test").unwrap(),
                presented: vec![String::from("hunter2.example")],
            }),
        );
        assert_eq!(
            certificate.to_string(),
            "the certificate of 192.0.2.1:853 was refused: the name does not match"
        );
        let closed = quinn::ConnectionError::ApplicationClosed(quinn::ApplicationClose {
            error_code: quinn::VarInt::from_u32(2),
            reason: bytes::Bytes::from_static(b"hunter2 in the reason"),
        });
        assert!(closed.to_string().contains("hunter2"), "{closed}");
        let handshake = UpstreamError::handshake(
            tadoru_core::Destination::Address(address),
            std::io::Error::other(closed),
        );
        assert_eq!(
            handshake.to_string(),
            "the TLS handshake with 192.0.2.1:853 failed: the peer closed the connection \
             (application code 2)"
        );
        let alert = UpstreamError::handshake(
            tadoru_core::Destination::Address(address),
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                rustls::Error::AlertReceived(rustls::AlertDescription::HandshakeFailure),
            ),
        );
        assert!(
            alert
                .to_string()
                .ends_with("the peer ended the handshake with the alert 40"),
            "{alert}"
        );
        let alpn = UpstreamError::handshake(
            tadoru_core::Destination::Address(address),
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                rustls::Error::NoApplicationProtocol,
            ),
        );
        assert!(alpn.to_string().ends_with("(ALPN)"), "{alpn}");
        // A copy, which the pool keeps and hands to each waiter, says the same, and no form of
        // either holds the text of the peer (review LS3-002, LS3-A-008).
        for error in [&certificate, &handshake] {
            // The failure as the pool hands it to a waiter while it keeps it for the slot that is
            // down, which copies it (`PoolError::upstream`).
            let kept = Arc::new(match error {
                UpstreamError::Certificate { source, .. } => UpstreamError::certificate(
                    tadoru_core::Destination::Address(address),
                    source.0.clone(),
                ),
                _ => UpstreamError::handshake(
                    tadoru_core::Destination::Address(address),
                    std::io::Error::other(quinn::ConnectionError::ApplicationClosed(
                        quinn::ApplicationClose {
                            error_code: quinn::VarInt::from_u32(2),
                            reason: bytes::Bytes::from_static(b"hunter2 in the reason"),
                        },
                    )),
                ),
            });
            let slot = Arc::clone(&kept);
            let copy =
                PoolError::Failed(kept).upstream(&tadoru_core::Destination::Address(address));
            drop(slot);
            assert_eq!(copy.to_string(), error.to_string());
            for shown in [error.to_string(), format!("{error:?}"), format!("{copy:?}")] {
                assert!(!shown.contains("hunter2"), "{shown}");
            }
            assert!(std::error::Error::source(error).is_some_and(|source| {
                std::error::Error::source(source).is_none()
                    && !source.to_string().contains("hunter2")
            }));
        }
        // A QUIC close by an alert of this client names the kind of the refusal.
        let expired = UpstreamError::certificate_alert(
            tadoru_core::Destination::Address(address),
            45,
            rustls::Error::InvalidCertificate(rustls::CertificateError::Expired),
        );
        assert_eq!(
            expired.to_string(),
            "the certificate of 192.0.2.1:853 was refused: expired or not valid yet"
        );
    }

    /// A real DoQ upstream whose certificate this client refuses gives the category of the alert
    /// that the client sent, and no name that the certificate presents (review LS3-A-003): a
    /// certificate for another name, and one from an authority that the client does not trust.
    /// The warning of the pool names the same category, in the text and the JSON form (review
    /// LS3-F-001). Break: every QUIC refusal read as another certificate failure, or the warning
    /// read from the source in place of the stored category.
    #[tokio::test]
    async fn a_refused_certificate_of_doq_names_its_category() {
        use crate::testing::Peer;
        let peer = Peer::over_quic(|query| query.to_vec()).await;
        let mut query = vec![0, 0, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        query.extend_from_slice(b"\x07example\x03com\x00\x00\x01\x00\x01");
        let budget = crate::SocketBudget::default();
        let sends = crate::client::Sends::default();
        let ask = |roots: rustls::RootCertStore, name: &'static str| {
            let address =
                crate::upstream::Upstream::quic(ServerName::try_from(name).unwrap(), [peer.socket])
                    .addresses()[0]
                    .clone();
            let doq = crate::doq::Doq::new(
                Arc::clone(crate::TlsClients::new(roots).unwrap().quic()),
                crate::quic::Endpoints::default(),
            );
            let (query, budget, sends) = (query.clone(), &budget, &sends);
            async move {
                let deadline = Instant::now() + Duration::from_secs(10);
                doq.ask(&address, &query, deadline, budget, sends).await
            }
        };
        for (roots, name, said) in [
            (
                peer.roots.clone(),
                "hunter2.example",
                "a bad certificate, such as one for another name",
            ),
            (
                rustls::RootCertStore::empty(),
                Peer::NAME,
                "an unknown authority",
            ),
        ] {
            for json in [false, true] {
                crate::scripted::registered_beside();
                let kept = Kept::default();
                let writer = {
                    let kept = kept.clone();
                    move || kept.clone()
                };
                let builder = tracing_subscriber::fmt()
                    .with_writer(writer)
                    .with_ansi(false)
                    .with_max_level(tracing::Level::WARN);
                let _guard = match json {
                    true => tracing::subscriber::set_default(builder.json().finish()),
                    false => tracing::subscriber::set_default(builder.finish()),
                };
                let error = tokio::time::timeout(Duration::from_secs(20), ask(roots.clone(), name))
                    .await
                    .expect("the handshake ends")
                    .unwrap_err();
                assert_eq!(error.label(), "certificate", "{error}");
                let shown = error.to_string();
                assert!(shown.ends_with(said), "{shown}");
                assert!(!shown.contains(Peer::NAME.trim_end_matches('.')), "{shown}");
                let logged = kept.text();
                assert!(
                    logged.contains("the certificate of an encrypted upstream was refused"),
                    "{json}: {logged}"
                );
                assert!(logged.contains(said), "{json}: {logged}");
                assert!(
                    !logged.contains("another certificate failure"),
                    "{json}: {logged}"
                );
            }
        }
    }

    /// A key is one peer. With the protocol, the name of the certificate and the path the same,
    /// one name at two ports, and a name beside an address, are three keys from `Key::of`, and an
    /// open slot of one is seen by its key alone. A second name is a fourth key. The quiet of a
    /// refused certificate is the peer's own too. Break: leave the peer out of `Key::of`, and the
    /// keys of `a.invalid` at two ports and of the address are one.
    #[tokio::test]
    async fn each_peer_is_a_key_of_its_own() {
        use crate::upstream::Upstream;
        let name = ServerName::try_from("a.invalid").unwrap();
        let upstreams = [
            Upstream::named(UpstreamProtocol::Tls, "a.invalid", 853),
            Upstream::named(UpstreamProtocol::Tls, "a.invalid", 443),
            Upstream::tls(name, ["192.0.2.1:853".parse().unwrap()]),
            Upstream::named(UpstreamProtocol::Tls, "b.invalid", 853),
        ];
        let keys: Vec<Key> = upstreams
            .iter()
            .map(|upstream| {
                Key::of(
                    UpstreamProtocol::Tls,
                    &upstream.addresses()[0],
                    Way::direct(),
                )
            })
            .collect();
        for key in &keys[..3] {
            assert_eq!((&key.name, &key.path), (&keys[0].name, &keys[0].path));
        }
        for (n, one) in keys.iter().enumerate() {
            for other in &keys[n + 1..] {
                assert_ne!(one, other);
            }
        }
        let pool = Pool::<Fake>::default();
        let (count, closed) = (Arc::default(), Arc::default());
        pool.get(
            &keys[0],
            in_secs(2),
            connecting(Duration::ZERO, &count, &closed),
        )
        .await
        .expect("it opens");
        assert!(pool.is_open(&keys[0]));
        for other in &keys[1..] {
            assert!(!pool.is_open(other), "{:?}", other.peer);
        }
        refused(&mut pool.lock().warned, &keys[0], "a test");
        assert!(pool.lock().warned.contains(&keys[0]));
        assert!(!pool.lock().warned.contains(&keys[1]));
    }
}
