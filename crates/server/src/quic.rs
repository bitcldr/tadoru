//! The QUIC endpoint of DNS over QUIC and DNS over HTTP/3.
//!
//! QUIC runs over UDP and carries TLS 1.3 inside its own handshake. One endpoint is one UDP
//! socket, and it serves one protocol: `doq` or `h3`, by the ALPN token its TLS configuration
//! offers. The two protocols share the rest of the configuration, which [`Tuning`] holds.
//!
//! This module builds that configuration and installs a new one on a running endpoint. A change
//! of certificate rebuilds it, as it rebuilds the configurations of DoT and DoH. See
//! `docs/08-encrypted-transports/03-doq.md`.

use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use metrics::{counter, gauge};
use pipeline::{DnsService, telemetry};
use quinn::crypto::rustls::{NoInitialCipherSuite, QuicServerConfig};
use rustls::sign::CertifiedKey;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tracing::debug;

/// The protocol an endpoint serves.
///
/// An enum rather than a trait, because the two differ in two values of one configuration and in
/// the function that serves a connection (ADR-006).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Protocol {
    /// DNS over QUIC, RFC 9250.
    Doq,
    /// DNS over HTTPS on HTTP/3, RFC 9114.
    Http3,
}

impl Protocol {
    /// The ALPN token of the protocol: `doq` by RFC 9250 section 4.1, `h3` by RFC 9114 section
    /// 3.1.
    pub fn alpn(self) -> &'static [u8] {
        match self {
            Self::Doq => b"doq",
            Self::Http3 => b"h3",
        }
    }

    /// The code that closes a connection because of load: `DOQ_EXCESSIVE_LOAD` (RFC 9250 section
    /// 4.3) or `H3_EXCESSIVE_LOAD` (RFC 9114 section 8.1).
    pub fn excessive_load(self) -> quinn::VarInt {
        match self {
            Self::Doq => quinn::VarInt::from_u32(0x4),
            Self::Http3 => quinn::VarInt::from_u32(0x0107),
        }
    }

    /// The code that closes a connection normally: `DOQ_NO_ERROR` (RFC 9250 section 4.3) or
    /// `H3_NO_ERROR` (RFC 9114 section 8.1).
    pub fn no_error(self) -> quinn::VarInt {
        match self {
            Self::Doq => quinn::VarInt::from_u32(0x0),
            Self::Http3 => quinn::VarInt::from_u32(0x0100),
        }
    }

    /// Whether quinn pads each datagram of a connection to the current maximum UDP payload. DoQ
    /// does: an answer to a query with no OPT record cannot carry the padding option of EDNS, and
    /// RFC 9250 section 5.4 asks for every DoQ answer to be padded. HTTP/3 does not: RFC 8484 does
    /// not ask for padding of every answer, so DoH pads with the EDNS option alone, on both HTTP
    /// versions (`08-encrypted-transports/05-padding.md`).
    pub fn pads_datagrams(self) -> bool {
        match self {
            Self::Doq => true,
            Self::Http3 => false,
        }
    }

    /// The transport of a query on this protocol: DoQ is `quic`, and DoH on HTTP/3 is `h3`, apart
    /// from `https` (decision 678).
    pub fn transport(self) -> pipeline::Transport {
        match self {
            Self::Doq => pipeline::Transport::Quic,
            Self::Http3 => pipeline::Transport::Http3,
        }
    }

    /// The name of the protocol in a log line.
    pub fn label(self) -> &'static str {
        match self {
            Self::Doq => "doq",
            Self::Http3 => "h3",
        }
    }

    /// How many unidirectional streams a client can open. DoQ allows none, so QUIC itself closes
    /// a connection that opens one (RFC 9250 section 4.3.3). HTTP/3 needs three, the control
    /// stream and the two of QPACK, and 8 leaves room for the reserved types of RFC 9114 section
    /// 6.2.3.
    fn unidirectional_streams(self) -> u32 {
        match self {
            Self::Doq => 0,
            Self::Http3 => 8,
        }
    }
}

/// The three numbers of `node.toml` that every QUIC endpoint reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Tuning {
    /// The idle timeout the endpoint announces. The shorter of the two sides applies.
    pub idle_timeout: Duration,
    /// The streams one connection can have open at once, which QUIC flow control enforces.
    pub max_streams: u32,
    /// The connection attempts that wait for the accept loop. Past it, quinn refuses an attempt.
    pub backlog: u32,
}

/// Why a QUIC configuration could not be built from a certificate.
#[derive(Debug)]
pub enum ConfigError {
    /// rustls refused the configuration, such as a ticketer it cannot make.
    Tls(rustls::Error),
    /// The provider has no cipher suite for the QUIC initial packets.
    NoInitialSuite(NoInitialCipherSuite),
}

impl std::fmt::Display for ConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Tls(error) => write!(f, "{error}"),
            Self::NoInitialSuite(error) => write!(f, "{error}"),
        }
    }
}

impl std::error::Error for ConfigError {}

/// The ticket keys of the QUIC endpoints of one certificate. DoQ and DoH3 share them, so one
/// certificate holds two generations of keys in all, and a new certificate makes new ones
/// (ADR-305).
#[derive(Clone, Debug)]
pub struct TicketKeys(Arc<crate::tickets::Tickets>);

impl TicketKeys {
    /// Keys with no generation yet. The first ticket that either endpoint seals makes the first.
    #[must_use]
    pub fn new() -> Self {
        Self(crate::tickets::Tickets::new())
    }
}

impl TicketKeys {
    /// The ticketer, for a test that moves its clocks or counts its generations.
    #[cfg(test)]
    pub(crate) fn tickets(&self) -> &Arc<crate::tickets::Tickets> {
        &self.0
    }
}

impl Default for TicketKeys {
    fn default() -> Self {
        Self::new()
    }
}

/// The TLS configuration of a QUIC endpoint. It differs from the one of DoT in three values:
///
/// - TLS 1.3 alone, by RFC 9001 section 4.2.
/// - The ALPN token of `protocol`, and no other. A client that offers no token or another one
///   fails the handshake, by RFC 9001 section 8.1.
/// - Early data off. It is the rustls default, and quinn accepts 0-RTT only where rustls allows
///   early data. 0-RTT data arrives from an address that nothing proved, which is the reflection
///   that `encrypted_allow_recursion` relies on the handshake to prevent.
///
/// Tickets stay, so a resumed handshake still skips the certificate. It still proves the address.
/// Each ticket key of `keys` opens tickets for 12 hours after it was made, by either clock
/// (ADR-305).
pub fn tls_config_with(
    certified: CertifiedKey,
    protocol: Protocol,
    keys: &TicketKeys,
) -> Result<rustls::ServerConfig, rustls::Error> {
    let config = crate::tls::config_of_versions(
        certified,
        vec![protocol.alpn().to_vec()],
        &[&rustls::version::TLS13],
        Arc::clone(&keys.0) as Arc<dyn rustls::server::ProducesTickets>,
    )?;
    debug_assert_eq!(config.max_early_data_size, 0, "early data stays off");
    Ok(config)
}

/// [`tls_config_with`] keys of its own, for an endpoint that shares them with none.
pub fn tls_config(
    certified: CertifiedKey,
    protocol: Protocol,
) -> Result<rustls::ServerConfig, rustls::Error> {
    tls_config_with(certified, protocol, &TicketKeys::new())
}

/// The TLS configuration of [`tls_config_with`] in the form quinn takes. The conversion checks
/// that the provider has the cipher suite of the QUIC initial packets.
pub fn crypto_with(
    certified: CertifiedKey,
    protocol: Protocol,
    keys: &TicketKeys,
) -> Result<Arc<QuicServerConfig>, ConfigError> {
    let tls = tls_config_with(certified, protocol, keys).map_err(ConfigError::Tls)?;
    QuicServerConfig::try_from(Arc::new(tls))
        .map(Arc::new)
        .map_err(ConfigError::NoInitialSuite)
}

/// [`crypto_with`] keys of its own, for an endpoint that shares them with none.
pub fn crypto(
    certified: CertifiedKey,
    protocol: Protocol,
) -> Result<Arc<QuicServerConfig>, ConfigError> {
    crypto_with(certified, protocol, &TicketKeys::new())
}

/// The quinn configuration of an endpoint: the TLS of `crypto`, and the limits of `tuning` and of
/// `protocol`.
///
/// Connection migration is off. With it on, quinn moved a connection to the address of any packet
/// that decrypts, and a stream that started on the old path ended on the new one with the context
/// of the old, so a path in the IPv4-mapped form got its answer (review RM-002). With it off, quinn
/// drops a packet of a connection from another address. A client whose address changes, such as a
/// phone that leaves a network, opens a new connection, which DoQ and HTTP/3 cost one handshake.
pub fn server_config(
    crypto: Arc<QuicServerConfig>,
    tuning: Tuning,
    protocol: Protocol,
) -> quinn::ServerConfig {
    let mut transport = quinn::TransportConfig::default();
    // The range of `quic_idle_timeout_seconds` ends at 300 seconds, far below the limit of a QUIC
    // variable-length integer, so the milliseconds always fit.
    let millis = u32::try_from(tuning.idle_timeout.as_millis()).unwrap_or(u32::MAX);
    transport
        .max_idle_timeout(Some(quinn::IdleTimeout::from(quinn::VarInt::from_u32(
            millis,
        ))))
        .max_concurrent_bidi_streams(quinn::VarInt::from_u32(tuning.max_streams))
        .max_concurrent_uni_streams(quinn::VarInt::from_u32(protocol.unidirectional_streams()))
        .pad_to_mtu(protocol.pads_datagrams());
    let mut config = quinn::ServerConfig::with_crypto(crypto);
    config
        .transport_config(Arc::new(transport))
        .max_incoming(usize::try_from(tuning.backlog).unwrap_or(usize::MAX))
        .migration(false);
    config
}

/// `config`, with connection migration off whatever it said, for every place a configuration of a
/// caller reaches an endpoint ([`server_config`] says why).
fn fixed(mut config: quinn::ServerConfig) -> quinn::ServerConfig {
    config.migration(false);
    config
}

/// An endpoint on a socket that [`bind`] opened, IPv6 only where it is IPv6, so a peer of it in the
/// IPv4-mapped form is forged. [`Bound::endpoint`] makes one, and [`accept`] takes nothing else,
/// so an endpoint on a socket of both families, whose IPv4 clients arrive in that form, cannot
/// reach the accept loop that refuses them (`04-blocking-and-first-deploy/05-client-identity.md`).
///
/// It never gives the `quinn::Endpoint` out. A caller with the endpoint could `rebind` it to a
/// socket of both families, or `set_server_config` it to a configuration that allows migration,
/// and still hand the same `Listening` to [`accept`] (review RMC-001). So it answers its address
/// and closes, and nothing else, and the configuration stays with [`Live`]. A caller outside this
/// crate can read the address and close:
///
/// ```no_run
/// fn stop(listening: &server::quic::Listening) -> std::io::Result<std::net::SocketAddr> {
///     listening.close(quinn::VarInt::from_u32(0), b"");
///     listening.local_addr()
/// }
/// ```
///
/// It cannot make one from a `quinn::Endpoint`:
///
/// ```compile_fail
/// fn wrap(endpoint: quinn::Endpoint) -> server::quic::Listening {
///     server::quic::Listening(endpoint)
/// }
/// ```
///
/// It cannot take the endpoint out of one:
///
/// ```compile_fail
/// fn take(listening: &server::quic::Listening) -> quinn::Endpoint {
///     listening.0.clone()
/// }
/// ```
///
/// And it cannot reach the endpoint under a running one:
///
/// ```compile_fail
/// fn reach(live: &server::quic::Live) -> &quinn::Endpoint {
///     live.endpoint()
/// }
/// ```
#[derive(Debug, Clone)]
pub struct Listening(quinn::Endpoint);

impl Listening {
    /// The address the endpoint is on.
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.0.local_addr()
    }

    /// Close every connection of the endpoint with `code` and `reason`, and accept no more.
    pub fn close(&self, code: quinn::VarInt, reason: &[u8]) {
        self.0.close(code, reason);
    }
}

/// One running endpoint, with the configuration it started on.
///
/// A change of certificate builds a new TLS configuration, and [`Live::install`] puts it on the
/// endpoint. quinn holds the configuration inside the endpoint, so this is the QUIC form of the
/// pointer swap that `tls::Live` does for DoT and DoH.
#[derive(Clone)]
pub struct Live {
    endpoint: Listening,
    protocol: Protocol,
    tuning: Tuning,
    /// The configuration of [`server_config`] that the endpoint runs on. An install replaces its
    /// TLS part alone, so the limits stay and so does the key of the address token of a Retry.
    /// A new key voids every token a client holds, and that client then proves its address again.
    /// `None` until the first certificate, while ACME has not finished its first order.
    config: Option<quinn::ServerConfig>,
}

impl Live {
    /// The endpoint, the protocol it serves, the tuning it was built with, and the configuration
    /// it started on, with connection migration off whatever that said.
    pub fn new(
        endpoint: Listening,
        protocol: Protocol,
        tuning: Tuning,
        config: Option<quinn::ServerConfig>,
    ) -> Self {
        // An install keeps this configuration, so migration stays off in it too.
        let config = config.map(fixed);
        Self {
            endpoint,
            protocol,
            tuning,
            config,
        }
    }

    /// Start an endpoint of `protocol` on `bound`, with `crypto` and `tuning`. It must run inside
    /// the runtime, because quinn starts the task that drives the socket. With no `crypto`, the
    /// endpoint refuses every new connection until a certificate is installed: quinn answers its
    /// first packet with a stateless reset.
    pub fn start(
        bound: Bound,
        protocol: Protocol,
        tuning: Tuning,
        crypto: Option<Arc<QuicServerConfig>>,
    ) -> io::Result<Self> {
        let config = crypto.map(|crypto| server_config(crypto, tuning, protocol));
        let endpoint = bound.endpoint(config.clone())?;
        Ok(Self::new(endpoint, protocol, tuning, config))
    }

    /// The endpoint, for [`accept`], for its address and for its close.
    pub fn accepting(&self) -> Listening {
        self.endpoint.clone()
    }

    /// The protocol the endpoint serves, which picks the TLS configuration to install.
    pub fn protocol(&self) -> Protocol {
        self.protocol
    }

    /// The tuning the endpoint runs on.
    pub fn tuning(&self) -> Tuning {
        self.tuning
    }

    /// Serve `crypto` on every handshake that starts after this returns, or refuse every new
    /// connection where it is `None`. A connection that is open keeps the certificate it has.
    /// `set_server_config` does not wait, by the quinn 0.11 source, so the caller can hold a lock
    /// across this. An install keeps the limits and the key of the address token where a
    /// configuration was served before.
    pub fn install(&mut self, crypto: Option<Arc<QuicServerConfig>>) {
        let Some(crypto) = crypto else {
            self.endpoint.0.set_server_config(None);
            return;
        };
        let config = match self.config.take() {
            Some(mut config) => {
                config.crypto = crypto;
                config
            }
            None => server_config(crypto, self.tuning, self.protocol),
        };
        self.endpoint.0.set_server_config(Some(config.clone()));
        self.config = Some(config);
    }

    /// Run on `tuning` from the next handshake on, with `crypto`, or with no certificate where it
    /// is `None`. The configuration is new, and so is the key of the address token, which a change
    /// of tuning makes rare.
    pub fn retune(&mut self, tuning: Tuning, crypto: Option<Arc<QuicServerConfig>>) {
        self.tuning = tuning;
        self.config = crypto.map(|crypto| server_config(crypto, tuning, self.protocol));
        self.endpoint.0.set_server_config(self.config.clone());
    }
}

/// How many handshakes run at once before an attempt from an address nothing proved gets a Retry.
/// Each forged attempt holds a slot for the handshake deadline at most, so this bounds what forged
/// attempts cost.
const HANDSHAKES: usize = 64;

/// How long a handshake can take, the deadline of the DoT handshake.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// The numbers the accept loop holds an endpoint to. A test makes them small.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Limits {
    /// Connections open at once, the budget of a TCP listener.
    pub(crate) connections: usize,
    /// Handshakes at once before an unproven address gets a Retry.
    pub(crate) handshakes: usize,
    /// The deadline of one handshake.
    pub(crate) handshake_timeout: Duration,
}

impl Limits {
    /// The numbers of a running server.
    pub(crate) const SERVED: Self = Self {
        connections: crate::tcp::MAX_CONNECTIONS,
        handshakes: HANDSHAKES,
        handshake_timeout: HANDSHAKE_TIMEOUT,
    };
}

/// A UDP socket bound for a QUIC endpoint, and no endpoint yet.
///
/// The bind runs in the preflight of a configuration change, outside the runtime. quinn needs the
/// runtime to start an endpoint, so [`Bound::endpoint`] runs at the commit, as a TCP listener
/// starts to accept there (`03-config-store-and-api/07-hot-reload.md`).
#[derive(Debug)]
pub struct Bound {
    address: SocketAddr,
    socket: std::net::UdpSocket,
    /// The handle on the socket, which the accept task of the endpoint holds while it serves.
    handle: crate::handle::Udp,
    /// What the bind set on the buffers, which the commit that serves the socket reports.
    applied: crate::handle::Applied,
}

impl Bound {
    /// The address the socket is on.
    pub fn address(&self) -> SocketAddr {
        self.address
    }

    /// The handle on the socket, which keeps the buffers of its bind as its defaults
    /// (`11-console-parity/06-transport-settings.md`).
    pub fn handle(&self) -> &crate::handle::Udp {
        &self.handle
    }

    /// What the bind set on the buffers, for the warning lines of the commit that serves it.
    pub fn applied(&self) -> &crate::handle::Applied {
        &self.applied
    }

    /// Start the endpoint on the socket, serving `config` with connection migration off whatever it
    /// said. It must run inside the runtime.
    pub fn endpoint(self, config: Option<quinn::ServerConfig>) -> io::Result<Listening> {
        let runtime = quinn::default_runtime()
            .ok_or_else(|| io::Error::other("no async runtime for the QUIC endpoint"))?;
        quinn::Endpoint::new(
            quinn::EndpointConfig::default(),
            config.map(fixed),
            self.socket,
            runtime,
        )
        .map(Listening)
    }
}

#[cfg(test)]
impl Bound {
    /// A socket of both families on `::`, which the server never opens, for a test that needs a
    /// peer in the mapped form.
    #[allow(clippy::expect_used)]
    pub(crate) fn dual_stack() -> Self {
        let socket = crate::testing::dual_stack(socket2::Type::DGRAM);
        let handle = crate::handle::Udp::of(&socket).expect("a handle");
        let socket = std::net::UdpSocket::from(socket);
        let address = socket.local_addr().expect("a bound socket");
        Self {
            address,
            socket,
            handle,
            applied: [None, None],
        }
    }
}

/// Bind the UDP socket of a QUIC endpoint, and serve nothing yet.
pub fn bind(address: SocketAddr) -> io::Result<Bound> {
    bind_with(&address.into(), crate::handle::Buffers::KERNEL)
}

/// [`bind`] for `entry`, bound to its device where it names one, with the buffers of `buffers` set
/// on the socket after its handle has read the defaults and before its bind. What each set gave
/// stays in the [`Bound`] for the commit that serves it
/// (`11-console-parity/06-transport-settings.md`).
pub fn bind_with(
    entry: &tadoru_core::ListenEntry,
    buffers: crate::handle::Buffers,
) -> io::Result<Bound> {
    let socket = crate::listening_socket(entry, socket2::Type::DGRAM, socket2::Protocol::UDP)?;
    // Before any option of a buffer, so the handle keeps the buffers that the kernel gave.
    let handle = crate::handle::Udp::of(&socket)?;
    let applied = crate::udp::set_buffers(&handle, buffers);
    crate::device::bind(&socket, entry)?;
    let socket = std::net::UdpSocket::from(socket);
    let address = socket.local_addr()?;
    Ok(Bound {
        address,
        socket,
        handle,
        applied,
    })
}

/// One connection's place in the budget of its endpoint, in its client's cap, and in the gauge of
/// open connections. All three come back when it drops, which is when the task of the connection
/// ends or is cancelled. A decrement written after an await would be skipped by a cancel.
pub struct Admission {
    _slot: OwnedSemaphorePermit,
    _client: pipeline::rate::Permit,
    _open: Open,
}

/// One connection in `dns_quic_connections_open`, under the label of its protocol.
struct Open(Protocol);

impl Open {
    fn new(protocol: Protocol) -> Self {
        gauge!(telemetry::QUIC_CONNECTIONS, "protocol" => protocol.label()).increment(1.0);
        Self(protocol)
    }
}

impl Drop for Open {
    fn drop(&mut self) {
        gauge!(telemetry::QUIC_CONNECTIONS, "protocol" => self.0.label()).decrement(1.0);
    }
}

/// One handshake in progress. The count goes down when it drops, however the handshake ends.
struct Handshaking(Arc<AtomicUsize>);

impl Handshaking {
    fn new(count: &Arc<AtomicUsize>) -> Self {
        count.fetch_add(1, Ordering::SeqCst);
        Self(Arc::clone(count))
    }
}

impl Drop for Handshaking {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Accept connection attempts until the endpoint closes, and serve each one with `serve`, under the
/// limits of a running server. `serve` gets the connection after its handshake, with the places it
/// holds. See [`accept_loop`] for the order of the checks.
pub async fn accept<F, Fut>(endpoint: Listening, protocol: Protocol, service: DnsService, serve: F)
where
    F: Fn(quinn::Connection, Admission) -> Fut + Clone + Send + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    accept_loop(endpoint, protocol, service, Limits::SERVED, serve).await;
}

/// Accept connection attempts until the endpoint closes, and serve each one with `serve`.
///
/// A QUIC attempt arrives before anything proves its source address, unlike a TCP accept. So the
/// checks run in this order (`08-encrypted-transports/03-doq.md`):
///
/// 0. A peer in the IPv4-mapped form is ignored and counted, before anything else reads it.
/// 1. A full budget refuses the attempt.
/// 2. An unproven address gets a Retry where the endpoint is busy with handshakes or the client
///    is at its cap. A Retry costs this server no state.
/// 3. A proven address at its cap is refused, so it costs no handshake.
/// 4. The attempt takes a budget slot, and its handshake runs under a deadline.
/// 5. After the handshake, the connection takes the client's permit. A refusal closes it with the
///    code of excessive load.
///
/// The permit comes after the handshake, unlike on TCP, so a forged source address cannot spend
/// the cap of the address it names.
pub(crate) async fn accept_loop<F, Fut>(
    Listening(endpoint): Listening,
    protocol: Protocol,
    service: DnsService,
    limits: Limits,
    serve: F,
) where
    F: Fn(quinn::Connection, Admission) -> Fut + Clone + Send + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    let budget = Arc::new(Semaphore::new(limits.connections));
    let handshaking = Arc::new(AtomicUsize::new(0));
    // The connections belong to this endpoint, as on TCP. A listener a reload retires takes its
    // connections and its handshakes with it.
    let mut serving = tokio::task::JoinSet::new();
    let transport = protocol.label();
    debug!(address = ?endpoint.local_addr().ok(), transport, "listener started");

    while let Some(incoming) = endpoint.accept().await {
        while serving.try_join_next().is_some() {}
        // A peer in the mapped form is a forged IPv6 source on this IPv6 only socket. It is ignored
        // before anything counts it or answers it, so it costs no state and gets no Retry
        // (`04-blocking-and-first-deploy/05-client-identity.md`).
        let Some(client) = crate::peer_of(incoming.remote_address(), protocol.transport().label())
        else {
            incoming.ignore();
            continue;
        };
        let proven = incoming.remote_address_validated();

        // Step 1 looks for a free place and takes none. This loop is the one task that takes a
        // place, so the place is still free at step 4.
        if budget.available_permits() == 0 {
            counter!(telemetry::QUIC_REFUSED, "reason" => "budget").increment(1);
            debug!(%client, transport, "refused a connection: at the connection limit");
            incoming.refuse();
            continue;
        }
        let admits = service.admits_connection(client.ip());
        if !proven && (!admits || handshaking.load(Ordering::SeqCst) >= limits.handshakes) {
            counter!(telemetry::QUIC_RETRIES).increment(1);
            // A Retry fails only for an address already proven, which this one is not.
            if let Err(failed) = incoming.retry() {
                failed.into_incoming().refuse();
            }
            continue;
        }
        if !admits {
            counter!(telemetry::QUIC_REFUSED, "reason" => "client").increment(1);
            debug!(%client, transport, "refused a connection: the client is at its limit");
            incoming.refuse();
            continue;
        }

        let Ok(slot) = Arc::clone(&budget).try_acquire_owned() else {
            counter!(telemetry::QUIC_REFUSED, "reason" => "budget").increment(1);
            incoming.refuse();
            continue;
        };
        let started = Handshaking::new(&handshaking);
        let service = service.clone();
        let serve = serve.clone();
        // The handshake runs in the task of the connection, so a slow one holds up no other
        // attempt.
        serving.spawn(async move {
            let connection = match handshake(incoming, limits.handshake_timeout).await {
                Ok(connection) => connection,
                Err(failure) => {
                    debug!(%client, transport, reason = failure.label(), "a QUIC handshake failed");
                    counter!(telemetry::QUIC_HANDSHAKE_FAILURES, "reason" => failure.label())
                        .increment(1);
                    return;
                }
            };
            drop(started);
            let Some(permit) = service.admit_connection(client.ip()) else {
                debug!(%client, transport, "closed a connection: the client is at its limit");
                connection.close(protocol.excessive_load(), b"");
                return;
            };
            let admission = Admission {
                _slot: slot,
                _client: permit,
                _open: Open::new(protocol),
            };
            serve(connection, admission).await;
        });
    }
}

/// Why a handshake did not finish.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Failure {
    /// It ran past its deadline.
    Timeout,
    /// QUIC or TLS ended it, such as a client that offers no protocol this endpoint serves.
    Protocol,
}

impl Failure {
    /// The `reason` label of the metric.
    fn label(self) -> &'static str {
        match self {
            Self::Timeout => "timeout",
            Self::Protocol => "protocol",
        }
    }
}

/// Run the handshake of `incoming` under `deadline`. A handshake past it is dropped, which closes
/// the connection.
async fn handshake(
    incoming: quinn::Incoming,
    deadline: Duration,
) -> Result<quinn::Connection, Failure> {
    let connecting = incoming.accept().map_err(|_| Failure::Protocol)?;
    match tokio::time::timeout(deadline, connecting).await {
        Err(_) => Err(Failure::Timeout),
        Ok(Err(_)) => Err(Failure::Protocol),
        Ok(Ok(connection)) => Ok(connection),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::testing;

    const TUNING: Tuning = Tuning {
        idle_timeout: Duration::from_secs(30),
        max_streams: 100,
        backlog: 256,
    };

    /// TLS 1.3 alone, the one token of the protocol, and early data off, for both protocols.
    #[test]
    fn the_tls_configuration_has_the_three_values_of_quic() {
        for protocol in [Protocol::Doq, Protocol::Http3] {
            let (certified, root) = testing::another_certified();
            let config = Arc::new(tls_config(certified, protocol).unwrap());
            let alpn = [protocol.alpn()];
            let speaking = |version| testing::client_of_versions(root.clone(), &alpn, &[version]);
            // A client that trusts the certificate and offers the token finishes on TLS 1.3, and
            // the same client on TLS 1.2 alone fails. So the refusal is the version.
            assert!(handshake(config.clone(), speaking(&rustls::version::TLS13)).is_ok());
            assert!(handshake(config.clone(), speaking(&rustls::version::TLS12)).is_err());
            assert_eq!(config.alpn_protocols, vec![protocol.alpn().to_vec()]);
            assert_eq!(config.max_early_data_size, 0);
        }
    }

    /// Run a TLS handshake in memory between the two configurations.
    fn handshake(
        server: Arc<rustls::ServerConfig>,
        client: Arc<rustls::ClientConfig>,
    ) -> Result<(), rustls::Error> {
        let mut server = rustls::ServerConnection::new(server)?;
        let mut client = rustls::ClientConnection::new(client, testing::server_name())?;
        let mut buffer = Vec::new();
        for _ in 0..10 {
            buffer.clear();
            client.write_tls(&mut buffer).unwrap();
            server.read_tls(&mut buffer.as_slice()).unwrap();
            server.process_new_packets()?;
            buffer.clear();
            server.write_tls(&mut buffer).unwrap();
            client.read_tls(&mut buffer.as_slice()).unwrap();
            client.process_new_packets()?;
            if !client.is_handshaking() && !server.is_handshaking() {
                return Ok(());
            }
        }
        panic!("the handshake neither finished nor failed");
    }

    /// A client of `protocol` that trusts `root` alone.
    fn client(
        root: rustls::pki_types::CertificateDer<'static>,
        protocol: Protocol,
    ) -> quinn::Endpoint {
        client_on("127.0.0.1:0", root, protocol)
    }

    /// [`client`], on the address `local`.
    fn client_on(
        local: &str,
        root: rustls::pki_types::CertificateDer<'static>,
        protocol: Protocol,
    ) -> quinn::Endpoint {
        let tls = testing::client_trusting(root, &[protocol.alpn()]);
        let quic = quinn::crypto::rustls::QuicClientConfig::try_from(tls).unwrap();
        let mut endpoint = quinn::Endpoint::client(local.parse().unwrap()).unwrap();
        endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(quic)));
        endpoint
    }

    /// Whether a client that trusts `root` finishes a handshake with the endpoint at `server`.
    async fn connects(
        root: rustls::pki_types::CertificateDer<'static>,
        server: std::net::SocketAddr,
    ) -> bool {
        let client = client(root, Protocol::Doq);
        let connecting = client.connect(server, "example.test").unwrap();
        let connected = tokio::time::timeout(Duration::from_secs(5), connecting)
            .await
            .expect("the handshake ends one way or the other");
        client.close(quinn::VarInt::from_u32(0), b"");
        connected.is_ok()
    }

    /// A new certificate serves the next handshake, and the old one serves no new handshake.
    #[tokio::test]
    async fn an_installed_certificate_serves_the_next_handshake() {
        let (first, first_root) = testing::another_certified();
        let (second, second_root) = testing::another_certified();
        let config = server_config(crypto(first, Protocol::Doq).unwrap(), TUNING, Protocol::Doq);
        let bound = bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let address = bound.address();
        let listening = bound.endpoint(Some(config.clone())).unwrap();
        // The server accepts each attempt, so a handshake runs.
        tokio::spawn(accept_loop(
            listening.clone(),
            Protocol::Doq,
            DnsService::new(),
            Limits::SERVED,
            |connection: quinn::Connection, admission| async move {
                connection.closed().await;
                drop(admission);
            },
        ));

        assert!(connects(first_root.clone(), address).await);
        assert!(!connects(second_root.clone(), address).await);

        let mut live = Live::new(listening, Protocol::Doq, TUNING, Some(config));
        live.install(Some(crypto(second, live.protocol()).unwrap()));

        assert!(connects(second_root, address).await);
        assert!(!connects(first_root, address).await);
        live.accepting().close(quinn::VarInt::from_u32(0), b"");
    }

    /// A configuration that asks for connection migration is kept with migration off, so an install
    /// on a running endpoint cannot turn it back on.
    #[tokio::test]
    async fn a_running_endpoint_keeps_migration_off() {
        let (certified, _) = testing::another_certified();
        let mut config = server_config(
            crypto(certified, Protocol::Doq).unwrap(),
            TUNING,
            Protocol::Doq,
        );
        config.migration(true);
        assert!(
            format!("{config:?}").contains("migration: true"),
            "the control"
        );
        let listening = bind("127.0.0.1:0".parse().unwrap())
            .unwrap()
            .endpoint(None)
            .unwrap();
        let live = Live::new(listening, Protocol::Doq, TUNING, Some(config));
        let kept = format!("{:?}", live.config.expect("a configuration"));
        assert!(kept.contains("migration: false"), "{kept}");
    }

    /// The limits of the tuning and of the protocol reach the configuration that quinn reads.
    #[test]
    fn the_tuning_reaches_the_transport() {
        let tuning = Tuning {
            idle_timeout: Duration::from_secs(5),
            max_streams: 7,
            backlog: 16,
        };
        let config = server_config(
            crypto(testing::certified(), Protocol::Doq).unwrap(),
            tuning,
            Protocol::Doq,
        );
        let text = format!("{config:?}");
        assert!(text.contains("max_concurrent_bidi_streams: 7"), "{text}");
        assert!(text.contains("max_concurrent_uni_streams: 0"), "{text}");
        assert!(text.contains("max_idle_timeout: Some(5000)"), "{text}");
        assert!(text.contains("max_incoming: 16"), "{text}");

        let http3 = server_config(
            crypto(testing::certified(), Protocol::Http3).unwrap(),
            tuning,
            Protocol::Http3,
        );
        assert!(format!("{http3:?}").contains("max_concurrent_uni_streams: 8"));
    }

    /// An endpoint of DoQ on a certificate of its own, served by the accept loop under `limits`.
    /// Each connection is held until the client closes it. Returns the address and the root a
    /// client trusts.
    fn serving(
        limits: Limits,
        service: DnsService,
    ) -> (SocketAddr, rustls::pki_types::CertificateDer<'static>) {
        let (certified, root) = testing::another_certified();
        let config = server_config(
            crypto(certified, Protocol::Doq).unwrap(),
            TUNING,
            Protocol::Doq,
        );
        serving_on(
            bind("127.0.0.1:0".parse().unwrap()).unwrap(),
            limits,
            service,
            config,
            root,
        )
    }

    /// [`serving`], on `bound`, with `config` and the `root` that signed it.
    fn serving_on(
        bound: Bound,
        limits: Limits,
        service: DnsService,
        config: quinn::ServerConfig,
        root: rustls::pki_types::CertificateDer<'static>,
    ) -> (SocketAddr, rustls::pki_types::CertificateDer<'static>) {
        let address = bound.address();
        let endpoint = bound.endpoint(Some(config)).unwrap();
        tokio::spawn(accept_loop(
            endpoint,
            Protocol::Doq,
            service,
            limits,
            |connection: quinn::Connection, admission| async move {
                connection.closed().await;
                drop(admission);
            },
        ));
        (address, root)
    }

    /// Connect a new client, and answer the connection or why it failed.
    async fn connect(
        root: &rustls::pki_types::CertificateDer<'static>,
        address: SocketAddr,
    ) -> Result<quinn::Connection, quinn::ConnectionError> {
        let client = client(root.clone(), Protocol::Doq);
        let connecting = client.connect(address, "example.test").unwrap();
        tokio::time::timeout(Duration::from_secs(5), connecting)
            .await
            .expect("the attempt ends one way or the other")
    }

    /// Whether the error is the CONNECTION_REFUSED that `Incoming::refuse` sends.
    fn refused(error: &quinn::ConnectionError) -> bool {
        matches!(
            error,
            quinn::ConnectionError::ConnectionClosed(close)
                if close.error_code == quinn::TransportErrorCode::CONNECTION_REFUSED
        )
    }

    /// Run `test` on a runtime of this thread, with `tally` recording what it counts.
    fn counted<F: Future<Output = ()>>(tally: &testing::Tally, test: F) {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        metrics::with_local_recorder(tally, || runtime.block_on(test));
    }

    /// A full budget refuses the next attempt, and a closed connection gives its place back.
    #[test]
    fn a_full_budget_refuses() {
        let tally = testing::Tally::default();
        counted(&tally, async {
            let limits = Limits {
                connections: 1,
                ..Limits::SERVED
            };
            let (address, root) = serving(limits, DnsService::new());
            let first = connect(&root, address).await.unwrap();
            let second = connect(&root, address).await.unwrap_err();
            assert!(refused(&second), "{second:?}");
            first.close(quinn::VarInt::from_u32(0), b"");
            // The place comes back once the task of the first connection ends.
            let mut third = connect(&root, address).await;
            for _ in 0..50 {
                if third.is_ok() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
                third = connect(&root, address).await;
            }
            assert!(third.is_ok(), "{third:?}");
        });
        assert_eq!(tally.of(telemetry::QUIC_REFUSED, "reason", "budget"), 1);
    }

    /// An endpoint at its count of handshakes sends a Retry to an address nothing proved. The
    /// client comes back with the proof and is served.
    #[test]
    fn a_busy_endpoint_sends_a_retry_to_an_unproven_address() {
        let tally = testing::Tally::default();
        counted(&tally, async {
            let limits = Limits {
                handshakes: 0,
                ..Limits::SERVED
            };
            let (address, root) = serving(limits, DnsService::new());
            assert!(connect(&root, address).await.is_ok());
        });
        assert_eq!(tally.unlabelled(telemetry::QUIC_RETRIES), 1);
        assert_eq!(tally.of(telemetry::QUIC_REFUSED, "reason", "budget"), 0);
    }

    /// An attempt from a peer in the mapped form is ignored at the accept and counted, before the
    /// cap and the Retry. The endpoint sends a Retry to every unproven address, with 0 handshakes
    /// at once, and the cap of one connection is full for that peer, so a drop after either one
    /// would count nothing, or send a Retry. The endpoint is on a test socket of both families, so
    /// 127.0.0.1 reaches it as `::ffff:127.0.0.1`. An attempt from `::1`, which gets its Retry and
    /// connects, is the control.
    #[test]
    fn a_peer_in_the_mapped_form_is_ignored_before_the_cap_and_the_retry() {
        if !testing::ipv6_loopback() {
            return;
        }
        let tally = testing::Tally::default();
        counted(&tally, async {
            let service = DnsService::new();
            service.reload(
                1,
                pipeline::Settings {
                    rates: tadoru_core::RateLimits::off().with_connections(1),
                    ..pipeline::Settings::default()
                },
            );
            let _held = service.admit_connection("::ffff:127.0.0.1".parse().unwrap());
            let (certified, root) = testing::another_certified();
            let config = server_config(
                crypto(certified, Protocol::Doq).unwrap(),
                TUNING,
                Protocol::Doq,
            );
            let limits = Limits {
                handshakes: 0,
                ..Limits::SERVED
            };
            let (address, root) = serving_on(Bound::dual_stack(), limits, service, config, root);
            let mapped = client_on("127.0.0.1:0", root.clone(), Protocol::Doq);
            let attempt = mapped.connect(
                SocketAddr::from(([127, 0, 0, 1], address.port())),
                "example.test",
            );
            let attempt = tokio::time::timeout(Duration::from_secs(1), attempt.unwrap()).await;
            assert!(attempt.is_err(), "the mapped peer connected");
            assert_eq!(
                tally.unlabelled(telemetry::QUIC_RETRIES),
                0,
                "a Retry went to it"
            );
            let native = client_on("[::1]:0", root, Protocol::Doq);
            let attempt = native.connect(
                SocketAddr::from(([0, 0, 0, 0, 0, 0, 0, 1], address.port())),
                "example.test",
            );
            let connected = tokio::time::timeout(Duration::from_secs(5), attempt.unwrap()).await;
            assert!(connected.expect("the control ends").is_ok(), "the control");
        });
        assert!(tally.of(telemetry::FORGED_PEERS, "transport", "quic") >= 1);
        assert_eq!(tally.unlabelled(telemetry::QUIC_RETRIES), 1);
    }

    /// A client at its cap gets a Retry while its address is unproven, and a refusal once it
    /// proves it. Neither costs a handshake, and the open connection keeps its permit.
    #[test]
    fn a_client_at_its_cap_proves_its_address_and_is_refused() {
        let tally = testing::Tally::default();
        counted(&tally, async {
            let service = DnsService::new();
            service.reload(
                1,
                pipeline::Settings {
                    rates: tadoru_core::RateLimits::off().with_connections(1),
                    ..pipeline::Settings::default()
                },
            );
            let (address, root) = serving(Limits::SERVED, service);
            let _first = connect(&root, address).await.unwrap();
            let second = connect(&root, address).await.unwrap_err();
            assert!(refused(&second), "{second:?}");
        });
        assert_eq!(tally.unlabelled(telemetry::QUIC_RETRIES), 1);
        assert_eq!(tally.of(telemetry::QUIC_REFUSED, "reason", "client"), 1);
        assert_eq!(
            tally.of(telemetry::QUIC_HANDSHAKE_FAILURES, "reason", "timeout"),
            0
        );
    }

    /// A handshake that stalls ends at its deadline, and the endpoint serves the next client.
    ///
    /// A relay stands in for the client: it passes the first packet of a real client to the
    /// endpoint, and nothing after it in either direction. The endpoint then has an Initial and
    /// no client that answers.
    #[test]
    fn a_handshake_that_stalls_closes_at_its_deadline() {
        let tally = testing::Tally::default();
        counted(&tally, async {
            let limits = Limits {
                handshake_timeout: Duration::from_millis(300),
                ..Limits::SERVED
            };
            let (address, root) = serving(limits, DnsService::new());
            let relay = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let stalled = client(root.clone(), Protocol::Doq);
            let _attempt = stalled
                .connect(relay.local_addr().unwrap(), "example.test")
                .unwrap();
            let mut first = vec![0; 2048];
            let (length, _) = relay.recv_from(&mut first).await.unwrap();
            relay.send_to(&first[..length], address).await.unwrap();

            tokio::time::sleep(Duration::from_millis(600)).await;
            assert!(connect(&root, address).await.is_ok());
        });
        assert_eq!(
            tally.of(telemetry::QUIC_HANDSHAKE_FAILURES, "reason", "timeout"),
            1
        );
    }

    /// A client that offers `alpn` and trusts `root`, connecting to `address`.
    async fn connect_offering(
        root: &rustls::pki_types::CertificateDer<'static>,
        address: SocketAddr,
        alpn: &[&[u8]],
    ) -> Result<quinn::Connection, quinn::ConnectionError> {
        let tls = testing::client_trusting(root.clone(), alpn);
        let quic = quinn::crypto::rustls::QuicClientConfig::try_from(tls).unwrap();
        let mut client = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        client.set_default_client_config(quinn::ClientConfig::new(Arc::new(quic)));
        let connecting = client.connect(address, "example.test").unwrap();
        tokio::time::timeout(Duration::from_secs(5), connecting)
            .await
            .expect("the attempt ends one way or the other")
    }

    /// A client that offers no ALPN, or only `h3`, fails the handshake of a DoQ endpoint, by RFC
    /// 9001 section 8.1. DoT serves a client without ALPN, and QUIC does not.
    #[test]
    fn a_client_without_the_token_of_the_endpoint_fails_the_handshake() {
        let tally = testing::Tally::default();
        counted(&tally, async {
            let (address, root) = serving(Limits::SERVED, DnsService::new());
            for alpn in [&[][..], &[b"h3".as_slice()][..]] {
                let failed = connect_offering(&root, address, alpn).await.unwrap_err();
                // 0x0178 is the TLS alert no_application_protocol, 120, as a QUIC crypto error.
                assert!(
                    matches!(
                        &failed,
                        quinn::ConnectionError::ConnectionClosed(close)
                            if u64::from(close.error_code) == 0x0178
                    ),
                    "{alpn:?}: {failed:?}"
                );
            }
            // The token of the endpoint, among others, is served.
            let offered: &[&[u8]] = &[b"h3", b"doq"];
            assert!(connect_offering(&root, address, offered).await.is_ok());
        });
        assert_eq!(
            tally.of(telemetry::QUIC_HANDSHAKE_FAILURES, "reason", "protocol"),
            2
        );
    }

    /// A connection counts in `dns_quic_connections_open` from its handshake to its end.
    #[test]
    fn an_open_connection_counts_in_the_gauge() {
        let tally = testing::Tally::default();
        counted(&tally, async {
            let (address, root) = serving(Limits::SERVED, DnsService::new());
            let open = |tally: &testing::Tally| {
                tally.gauge(telemetry::QUIC_CONNECTIONS, "protocol", "doq")
            };
            let connection = connect(&root, address).await.unwrap();
            for _ in 0..50 {
                if open(&tally) == 1.0 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            assert_eq!(open(&tally), 1.0);
            connection.close(quinn::VarInt::from_u32(0), b"");
            for _ in 0..50 {
                if open(&tally) == 0.0 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            assert_eq!(open(&tally), 0.0);
        });
    }
}
