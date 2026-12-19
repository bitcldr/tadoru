//! The QUIC endpoint of DNS over QUIC and DNS over HTTP/3.
//!
//! QUIC runs over UDP and carries TLS 1.3 inside its own handshake. One endpoint is one UDP
//! socket, and it serves one protocol: `doq` or `h3`, by the ALPN token its TLS configuration
//! offers. The two protocols share the rest of the configuration, which [`Tuning`] holds.
//!
//! This module builds that configuration and installs a new one on a running endpoint. A change
//! of certificate rebuilds it, as it rebuilds the configurations of DoT and DoH. It also runs the
//! accept loop, whose places last until quinn drops each connection: an endpoint runs on the
//! runtime of [`http3_quic::tracking`], which ties the places of a connection to its driver.

use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
#[cfg(test)]
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use http3_quic::tracking::{Accepted, Drivers, Tracking};
use metrics::{counter, gauge};
use pipeline::{DnsService, telemetry};
use quinn::crypto::rustls::{NoInitialCipherSuite, QuicServerConfig};
use rustls::sign::CertifiedKey;
use tracing::debug;

use crate::tls::ClientOffer;

use crate::telemetry::QUIC_CONNECTIONS_HELD;

/// The protocol an endpoint serves.
///
/// An enum rather than a trait, because the two differ in two values of one configuration and in
/// the function that serves a connection.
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
    /// versions.
    pub fn pads_datagrams(self) -> bool {
        match self {
            Self::Doq => true,
            Self::Http3 => false,
        }
    }

    /// The offer of a client certificate that an endpoint of this protocol makes where the
    /// listeners make `offer`: DoQ makes it, and DoH3 never asks, because it carries no zone
    /// transfer.
    pub fn offer(self, offer: ClientOffer) -> ClientOffer {
        match self {
            Self::Doq => offer,
            Self::Http3 => ClientOffer::Off,
        }
    }

    /// The transport of a query on this protocol: DoQ is `quic`, and DoH on HTTP/3 is `h3`, apart
    /// from `https`.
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

/// The ticket keys of the QUIC endpoints of one certificate, a ticketer for each offer of a client
/// certificate. A new certificate makes new ones.
///
/// DoQ and DoH3 share them. An endpoint that asks for no certificate seals with the ticketer
/// `anonymous`, and one that asks with `certified`, so a ticket of one never opens on the other.
/// rustls checks the cipher suite and the server name of a ticket, not its ALPN or its offer. With
/// one ticketer, a ticket of DoH3, which holds no client chain, would resume on a DoQ that asks
/// and skip its CertificateRequest, and a ticket of that DoQ would bring its chain onto DoH3. So
/// the DoQ and DoH3 of a listener that asks for no certificate share one ticketer, and two
/// generations of keys in all, and a DoQ that asks has two of its own.
#[derive(Clone, Debug)]
pub struct TicketKeys {
    anonymous: Arc<crate::tickets::Tickets>,
    certified: Arc<crate::tickets::Tickets>,
}

impl TicketKeys {
    /// Keys with no generation yet. The first ticket that an endpoint seals makes the first of its
    /// ticketer.
    #[must_use]
    pub fn new() -> Self {
        Self {
            anonymous: crate::tickets::Tickets::new(),
            certified: crate::tickets::Tickets::new(),
        }
    }

    /// The ticketer of the endpoints whose offer is `offer`.
    fn of(&self, offer: ClientOffer) -> &Arc<crate::tickets::Tickets> {
        match offer {
            ClientOffer::Off => &self.anonymous,
            ClientOffer::On => &self.certified,
        }
    }
}

impl TicketKeys {
    /// The ticketer of the endpoints that ask for no certificate, for a test that moves its clocks
    /// or counts its generations.
    #[cfg(test)]
    pub(crate) fn tickets(&self) -> &Arc<crate::tickets::Tickets> {
        &self.anonymous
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
/// This is the template that [`Crypto`] copies for each connection. Its own ticketer seals and opens
/// no ticket, so a handshake on the template alone never resumes. The copy of each connection gets a
/// view of the ticket keys, so a resumed handshake still skips the certificate, and it still proves
/// the address.
///
/// It asks for a client certificate where [`Protocol::offer`] of `offer` says so: DoQ as `offer`
/// says, and DoH3 never.
pub fn tls_config(
    certified: CertifiedKey,
    protocol: Protocol,
    offer: ClientOffer,
) -> Result<rustls::ServerConfig, rustls::Error> {
    let config = crate::tls::config_of_versions(
        certified,
        vec![protocol.alpn().to_vec()],
        &[&rustls::version::TLS13],
        Arc::new(crate::tickets::Unbound),
        protocol.offer(offer),
    )?;
    debug_assert_eq!(config.max_early_data_size, 0, "early data stays off");
    Ok(config)
}

/// The TLS of an endpoint of DoQ or DoH3, in the form quinn takes, which starts each connection on
/// a configuration of its own.
///
/// A chain of resumptions ends 12 hours after its full handshake, by the later of the two clocks,
/// on DoQ and DoH3 as on DoT and DoH. A ticket carries the start of its chain inside its seal, and
/// rustls hands each ticket to the ticketer of its configuration alone. So each connection gets a
/// copy of the template of [`tls_config`] whose ticketer is a view of the shared keys of its own
/// (`tickets::Handshake`). quinn calls [`start_session`](quinn::crypto::ServerConfig::start_session)
/// once for each connection, on the configuration that the accept loop gave its attempt: the one
/// that the endpoint serves at the accept, so an install while an attempt waits in the queue of
/// quinn moves it to the new certificate, its offer and its ticket keys.
pub struct Crypto {
    /// The template of each connection, whose ticketer seals and opens nothing.
    template: Arc<rustls::ServerConfig>,
    /// The ticket keys that each view seals and opens with.
    tickets: Arc<crate::tickets::Tickets>,
    /// The offer of a client certificate of the template, which picks the ticketer of a set of
    /// [`TicketKeys`] in [`Crypto::with_keys`].
    offer: ClientOffer,
    /// The template in the form quinn takes, for the keys of the initial packets and the tag of a
    /// Retry, which no ticket reaches, and for a session whose own configuration cannot be built.
    quic: Arc<QuicServerConfig>,
    /// The sessions this started, for a test.
    #[cfg(test)]
    started: AtomicUsize,
}

impl std::fmt::Debug for Crypto {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Crypto").finish_non_exhaustive()
    }
}

impl Crypto {
    /// The QUIC configuration of `template`, a template of a test that asks for no client
    /// certificate, whose connections seal and open with the ticketer `anonymous` of `keys`.
    /// [`crypto_with`] builds the template and chooses the ticketer from one offer.
    #[cfg(test)]
    pub(crate) fn new(
        template: rustls::ServerConfig,
        keys: &TicketKeys,
    ) -> Result<Arc<Self>, ConfigError> {
        Self::sealing(template, keys, ClientOffer::Off)
    }

    /// The QUIC configuration of `template`, which asks for a client certificate where `offer`
    /// says so, and whose connections seal and open with the ticketer of `offer` in `keys`. It
    /// checks that the provider has the cipher suite of the QUIC initial packets.
    fn sealing(
        template: rustls::ServerConfig,
        keys: &TicketKeys,
        offer: ClientOffer,
    ) -> Result<Arc<Self>, ConfigError> {
        let template = Arc::new(template);
        let quic = QuicServerConfig::try_from(Arc::clone(&template))
            .map_err(ConfigError::NoInitialSuite)?;
        Ok(Arc::new(Self {
            template,
            tickets: Arc::clone(keys.of(offer)),
            offer,
            quic: Arc::new(quic),
            #[cfg(test)]
            started: AtomicUsize::new(0),
        }))
    }

    /// This configuration with the ticketer of its offer in `keys`. The template and the form that
    /// quinn takes are the ones that this built, so nothing here can fail. A change of the offer
    /// of the listeners takes a configuration of each offer that a build of the certificate made,
    /// and gives it new keys, so no ticket of before opens after the change.
    #[must_use]
    pub fn with_keys(&self, keys: &TicketKeys) -> Arc<Self> {
        Arc::new(Self {
            template: Arc::clone(&self.template),
            tickets: Arc::clone(keys.of(self.offer)),
            offer: self.offer,
            quic: Arc::clone(&self.quic),
            #[cfg(test)]
            started: AtomicUsize::new(0),
        })
    }

    /// The TLS configuration of one connection: a copy of the template with a view of the keys of
    /// its own. The copy shares every `Arc` of the template, so it costs the view and a list of one
    /// ALPN token. rustls drops the copy and the view when the handshake ends, because no state
    /// after the client's Finished holds the configuration.
    pub(crate) fn connection(&self) -> Arc<rustls::ServerConfig> {
        let mut config = (*self.template).clone();
        config.ticketer = Arc::new(crate::tickets::Handshake::new(Arc::clone(&self.tickets)));
        Arc::new(config)
    }

    /// The template, for a test.
    #[cfg(test)]
    pub(crate) fn template(&self) -> &Arc<rustls::ServerConfig> {
        &self.template
    }

    /// How many sessions this started, for a test.
    #[cfg(test)]
    pub(crate) fn started(&self) -> usize {
        self.started.load(Ordering::SeqCst)
    }
}

impl quinn::crypto::ServerConfig for Crypto {
    fn initial_keys(
        &self,
        version: u32,
        dst_cid: &quinn::ConnectionId,
    ) -> Result<quinn::crypto::Keys, quinn::crypto::UnsupportedVersion> {
        self.quic.initial_keys(version, dst_cid)
    }

    fn retry_tag(
        &self,
        version: u32,
        orig_dst_cid: &quinn::ConnectionId,
        packet: &[u8],
    ) -> [u8; 16] {
        self.quic.retry_tag(version, orig_dst_cid, packet)
    }

    fn start_session(
        self: Arc<Self>,
        version: u32,
        params: &quinn_proto::transport_parameters::TransportParameters,
    ) -> Box<dyn quinn::crypto::Session> {
        #[cfg(test)]
        self.started.fetch_add(1, Ordering::SeqCst);
        // The template passed this conversion with the same provider, so it does not fail. Where it
        // fails all the same, the session starts on the template, which seals and opens no ticket,
        // so no ticket skips the bound of its chain.
        let session = QuicServerConfig::try_from(self.connection())
            .map_or_else(|_| Arc::clone(&self.quic), Arc::new);
        session.start_session(version, params)
    }
}

/// The QUIC configuration of an endpoint of `protocol` with `certified`, whose connections seal and
/// open with `keys`, and which asks for a client certificate where `offer` says so.
///
/// DoH3 ignores `offer` and never asks. The one offer that [`Protocol::offer`] gives chooses both
/// the verifier of the template and the ticketer of `keys`, so a ticket of an endpoint that asks
/// for no certificate never opens on one that asks, or the reverse.
pub fn crypto_with(
    certified: CertifiedKey,
    protocol: Protocol,
    keys: &TicketKeys,
    offer: ClientOffer,
) -> Result<Arc<Crypto>, ConfigError> {
    let offer = protocol.offer(offer);
    let tls = tls_config(certified, protocol, offer).map_err(ConfigError::Tls)?;
    Crypto::sealing(tls, keys, offer)
}

/// The pin of the leaf that the client of `connection` showed, where it showed one: the leaf it
/// proved that it holds on a full handshake, or the leaf of the ticket that it resumed, which
/// this server sealed. `None` where it showed none.
pub(crate) fn client_key(connection: &quinn::Connection) -> Option<dns_proto::KeyPin> {
    let chain = connection
        .peer_identity()?
        .downcast::<Vec<rustls::pki_types::CertificateDer<'static>>>()
        .ok()?;
    crate::tls::leaf_key(Some(&chain))
}

/// [`crypto_with`] keys of its own and no offer of a client certificate, for an endpoint that
/// shares them with none.
pub fn crypto(certified: CertifiedKey, protocol: Protocol) -> Result<Arc<Crypto>, ConfigError> {
    crypto_with(certified, protocol, &TicketKeys::new(), ClientOffer::Off)
}

/// The quinn configuration of an endpoint: the TLS of `crypto`, and the limits of `tuning` and of
/// `protocol`.
///
/// Connection migration is off. With it on, quinn moved a connection to the address of any packet
/// that decrypts, and a stream that started on the old path ended on the new one with the context
/// of the old, so a path in the IPv4-mapped form got its answer. With it off, quinn drops a packet
/// of a connection from another address. A client whose address changes, such as a phone that
/// leaves a network, opens a new connection, which DoQ and HTTP/3 cost one handshake.
pub fn server_config(
    crypto: Arc<Crypto>,
    tuning: Tuning,
    protocol: Protocol,
) -> quinn::ServerConfig {
    config_of(crypto, tuning, protocol)
}

/// [`server_config`] on any TLS of quinn, for a test whose TLS skips the view of [`Crypto`].
pub(crate) fn config_of(
    crypto: Arc<dyn quinn::crypto::ServerConfig>,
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
/// reach the accept loop that refuses them.
///
/// It never gives the `quinn::Endpoint` out. A caller with the endpoint could `rebind` it to a
/// socket of both families, or `set_server_config` it to a configuration that allows migration, and
/// still hand the same `Listening` to [`accept`]. So it answers its address and closes, and nothing
/// else, and the configuration stays with [`Live`]. A caller outside this crate can read the
/// address and close:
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
///     server::quic::Listening { endpoint, tracking: todo!() }
/// }
/// ```
///
/// It cannot take the endpoint out of one:
///
/// ```compile_fail
/// fn take(listening: &server::quic::Listening) -> quinn::Endpoint {
///     listening.endpoint.clone()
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
///
/// The endpoint runs on its [`Tracking`], which ties the places of each connection to the driver
/// that quinn spawns for it, so a place returns only when quinn drops the connection.
#[derive(Debug, Clone)]
pub struct Listening {
    endpoint: quinn::Endpoint,
    tracking: Arc<Tracking<Arc<Kept>>>,
    /// The configuration that the endpoint serves, which each store into quinn writes too. quinn
    /// keeps the configuration of the first packet of an attempt that waits in its queue, so the
    /// accept loop gives each attempt this one at its accept instead.
    current: Arc<Current>,
}

/// The configuration that an endpoint serves, as [`Listening`] shares it with its accept loop:
/// `None` while the endpoint serves no certificate. A store holds `turn` across the store into
/// quinn, and so does the check before a Retry, so no Retry goes out after a clear.
#[derive(Debug)]
struct Current {
    config: arc_swap::ArcSwapOption<quinn::ServerConfig>,
    turn: Mutex<()>,
}

impl Current {
    fn new(config: Option<quinn::ServerConfig>) -> Self {
        Self {
            config: arc_swap::ArcSwapOption::new(config.map(Arc::new)),
            turn: Mutex::new(()),
        }
    }

    /// The configuration that the next attempt starts on, or `None` where none serves.
    fn load(&self) -> Option<Arc<quinn::ServerConfig>> {
        self.config.load_full()
    }

    /// Send a Retry to `incoming` where a configuration serves, or refuse it where none does.
    /// A clear that comes during the check waits for the send. `true` where a Retry went out.
    fn retry(&self, incoming: quinn::Incoming) -> bool {
        let _turn = lock(&self.turn);
        if self.config.load().is_none() {
            incoming.refuse();
            return false;
        }
        // A Retry fails only for an address already proven, which this one is not.
        if let Err(failed) = incoming.retry() {
            failed.into_incoming().refuse();
        }
        true
    }
}

impl Listening {
    /// Serve `config` on every attempt that the accept loop takes after this, and give quinn the
    /// same one for the attempts that arrive.
    fn serve(&self, config: Option<quinn::ServerConfig>) {
        let _turn = lock(&self.current.turn);
        self.current.config.store(config.clone().map(Arc::new));
        self.endpoint.set_server_config(config);
    }
}

impl Listening {
    /// The address the endpoint is on.
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.endpoint.local_addr()
    }

    /// Close every connection of the endpoint with `code` and `reason`, and accept no more.
    pub fn close(&self, code: quinn::VarInt, reason: &[u8]) {
        self.endpoint.close(code, reason);
    }

    /// Whether the accept loop gives the next attempt a configuration, for a test. A build without
    /// debug assertions holds no such hook, whatever its features.
    #[doc(hidden)]
    #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
    #[must_use]
    pub fn serves(&self) -> bool {
        self.current.load().is_some()
    }

    /// A build without debug assertions holds no hook above. A twin of its name makes such a
    /// build fail to compile where the gate is lost.
    #[cfg(all(not(test), not(debug_assertions), feature = "test-support"))]
    #[allow(dead_code)]
    fn serves(&self) {}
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
        // An install keeps this configuration, so migration stays off in it too. quinn and the
        // accept loop both take it from now on.
        let config = config.map(fixed);
        endpoint.serve(config.clone());
        Self {
            endpoint,
            protocol,
            tuning,
            config,
        }
    }

    /// The endpoint, the protocol it serves and the tuning it was built with, on the
    /// configuration that the endpoint serves already.
    fn serving(endpoint: Listening, protocol: Protocol, tuning: Tuning) -> Self {
        let config = endpoint.current.load().map(|config| (*config).clone());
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
        crypto: Option<Arc<Crypto>>,
    ) -> io::Result<Self> {
        let config = crypto.map(|crypto| server_config(crypto, tuning, protocol));
        let endpoint = bound.endpoint(config)?;
        Ok(Self::serving(endpoint, protocol, tuning))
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
    pub fn install(&mut self, crypto: Option<Arc<Crypto>>) {
        let Some(crypto) = crypto else {
            self.endpoint.serve(None);
            return;
        };
        let config = match self.config.take() {
            Some(mut config) => {
                config.crypto = crypto;
                config
            }
            None => server_config(crypto, self.tuning, self.protocol),
        };
        self.endpoint.serve(Some(config.clone()));
        self.config = Some(config);
    }

    /// Run on `tuning` from the next handshake on, with `crypto`, or with no certificate where it
    /// is `None`. The configuration is new, and so is the key of the address token, which a change
    /// of tuning makes rare.
    pub fn retune(&mut self, tuning: Tuning, crypto: Option<Arc<Crypto>>) {
        self.tuning = tuning;
        self.config = crypto.map(|crypto| server_config(crypto, tuning, self.protocol));
        self.endpoint.serve(self.config.clone());
    }
}

/// How many attempts weigh on the threshold of a Retry before an attempt from an address that
/// nothing proved gets one: the handshakes in progress, and the attempts from such an address that
/// took no seat of their client, until quinn drops them. So forged sources whose handshakes fail,
/// or that are closed after one, hold at most this many places.
const HANDSHAKES: usize = 64;

/// How long a handshake can take, the deadline of the DoT handshake.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// The numbers the accept loop holds an endpoint to. A test makes them small.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Limits {
    /// Connections that hold a place at once, the budget of a TCP listener: open, in their
    /// handshake, and closed until quinn drops them.
    pub(crate) connections: usize,
    /// The attempts that weigh on the threshold of a Retry, past which an unproven address gets
    /// one ([`HANDSHAKES`]).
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

    /// The places of the budget that the attempts of strangers can hold: three quarters, as on a
    /// TCP listener. The rest stays free for the clients of `encrypted_allow_recursion`.
    pub(crate) const fn strangers(self) -> usize {
        self.connections - self.connections / 4
    }
}

/// A UDP socket bound for a QUIC endpoint, and no endpoint yet.
///
/// The bind runs in the preflight of a configuration change, outside the runtime. quinn needs the
/// runtime to start an endpoint, so [`Bound::endpoint`] runs at the commit, as a TCP listener
/// starts to accept there.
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

    /// The handle on the socket, which keeps the buffers of its bind as its defaults.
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
        self.endpoint_counted(config, &Drivers::default())
    }

    /// [`Bound::endpoint`], with the drivers of quinn that hold places counted in `drivers`, which
    /// a test shares between endpoints, so it reads them all at one instant.
    pub(crate) fn endpoint_counted(
        self,
        config: Option<quinn::ServerConfig>,
        drivers: &Drivers,
    ) -> io::Result<Listening> {
        let runtime = quinn::default_runtime()
            .ok_or_else(|| io::Error::other("no async runtime for the QUIC endpoint"))?;
        let tracking = Arc::new(Tracking::new(runtime, drivers));
        // Fixed once, so the copy of the accept loop and the one of quinn are the same.
        let config = config.map(fixed);
        let current = Arc::new(Current::new(config.clone()));
        let endpoint = quinn::Endpoint::new(
            quinn::EndpointConfig::default(),
            config,
            self.socket,
            Arc::clone(&tracking) as Arc<dyn quinn::Runtime>,
        )?;
        Ok(Listening {
            endpoint,
            tracking,
            current,
        })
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
/// stays in the [`Bound`] for the commit that serves it.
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

/// The places that every DoQ and DoH3 listener of the process shares: the budget of connections,
/// the attempts that weigh on the threshold of a Retry, and the latch that refuses every new
/// attempt once quinn started a connection whose driver took no places. One value for the life of
/// the process, so a listener that a reload retires still holds the places of its connections
/// while a new one serves. A place counts from the admission of an attempt until
/// quinn dropped its connection and every task of the server that holds the connection ended.
#[derive(Debug, Clone)]
pub struct Places {
    /// The connections that hold a place, with the gauge of [`QUIC_CONNECTIONS_HELD`] set under
    /// the same lock.
    held: Arc<Mutex<usize>>,
    /// The places among them that strangers hold: attempts from addresses outside
    /// `encrypted_allow_recursion`, to [`Limits::strangers`].
    strangers: Arc<Mutex<usize>>,
    /// The attempts that weigh on the threshold of a Retry: the handshakes in progress, and the
    /// attempts from an address that nothing proved that took no seat of their client yet.
    pressing: Arc<Mutex<usize>>,
    /// Set once an accept started a connection whose driver took no places.
    untracked: Arc<AtomicBool>,
    /// The tasks that hold a connection now, for a test.
    #[cfg(test)]
    holders: Arc<std::sync::atomic::AtomicUsize>,
    /// The Retries sent and the `ERROR` lines of the latch, for a test on a runtime of several
    /// threads, where no recorder and no subscriber of the test sees them.
    #[cfg(test)]
    retries: Arc<std::sync::atomic::AtomicUsize>,
    #[cfg(test)]
    errors: Arc<std::sync::atomic::AtomicUsize>,
    /// The accepts that started a connection whose driver took no places, for the same test.
    #[cfg(test)]
    untracked_accepts: Arc<std::sync::atomic::AtomicUsize>,
    /// Where each loop waits for the others, for a test of loops that reach one check together.
    #[cfg(test)]
    meet: Arc<Mutex<Meeting>>,
    /// Set by a test so that the loop cancels the next task of a connection before its first poll.
    #[cfg(test)]
    abort_next: Arc<AtomicBool>,
    /// Where the next attempt that reaches a point waits, for a test.
    #[cfg(test)]
    hold: Arc<Mutex<Option<(Point, Hold)>>>,
    limits: Limits,
}

/// A hold of one attempt, for a test: the loop says that it arrived, and waits for the word to go,
/// or for 5 seconds at most.
#[cfg(test)]
#[derive(Debug)]
struct Hold {
    reached: std::sync::mpsc::Sender<()>,
    go: std::sync::mpsc::Receiver<()>,
}

/// The meeting that a test set, and the check where loops meet.
#[cfg(test)]
type Meeting = Option<(Point, Arc<Meet>)>;

/// A check of [`admit`] where loops can meet, for a test.
#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Point {
    /// After a read of the latch that found it clear, and before the last load of the
    /// configuration and the accept.
    Accept,
    /// Before the take of the threshold of a Retry, for an address that nothing proved.
    Threshold,
    /// Before the first check of an empty configuration and the permit of the client, for an
    /// address that a Retry proved.
    Proven,
    /// Where the threshold sent an address that nothing proved to a Retry, before the last check
    /// of an empty configuration.
    Retry,
}

/// A meeting of `parties` loops, for a test: each waits until all arrived, or for a second at most.
#[cfg(test)]
#[derive(Debug)]
pub(crate) struct Meet {
    arrived: Mutex<usize>,
    all: std::sync::Condvar,
    parties: usize,
}

#[cfg(test)]
impl Meet {
    // A test of a hook that debug assertions gate meets here, so a release build of the tests may
    // hold no caller.
    #[cfg_attr(not(debug_assertions), allow(dead_code))]
    pub(crate) fn of(parties: usize) -> Arc<Self> {
        Arc::new(Self {
            arrived: Mutex::new(0),
            all: std::sync::Condvar::new(),
            parties,
        })
    }

    fn wait(&self) {
        let mut arrived = lock(&self.arrived);
        *arrived += 1;
        self.all.notify_all();
        let deadline = std::time::Instant::now() + Duration::from_secs(1);
        while *arrived < self.parties {
            let left = deadline.saturating_duration_since(std::time::Instant::now());
            if left.is_zero() {
                return;
            }
            arrived = match self.all.wait_timeout(arrived, left) {
                Ok((arrived, _)) => arrived,
                Err(poisoned) => poisoned.into_inner().0,
            };
        }
    }
}

/// `mutex`, locked, also where a thread panicked while it held it.
fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

impl Places {
    /// The places of `limits`, all free.
    pub(crate) fn new(limits: Limits) -> Self {
        Self {
            held: Arc::default(),
            strangers: Arc::default(),
            pressing: Arc::default(),
            untracked: Arc::default(),
            #[cfg(test)]
            holders: Arc::default(),
            #[cfg(test)]
            retries: Arc::default(),
            #[cfg(test)]
            errors: Arc::default(),
            #[cfg(test)]
            untracked_accepts: Arc::default(),
            #[cfg(test)]
            meet: Arc::default(),
            #[cfg(test)]
            abort_next: Arc::default(),
            #[cfg(test)]
            hold: Arc::default(),
            limits,
        }
    }

    /// The places of a running server with a budget of `connections`, which a test of a caller
    /// makes small. A build without debug assertions holds no such hook, whatever its features.
    #[doc(hidden)]
    #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
    #[must_use]
    pub fn with_budget(connections: usize) -> Self {
        Self::new(Limits {
            connections,
            ..Limits::SERVED
        })
    }

    /// The connections that hold a place now, for a test: open, in their handshake, closed until
    /// quinn drops them, or held by a task of the server.
    #[doc(hidden)]
    #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
    #[must_use]
    pub fn held_now(&self) -> usize {
        *lock(&self.held)
    }

    /// A build without debug assertions holds neither hook above. Twins of their names make such a
    /// build fail to compile where the gate is lost.
    #[cfg(all(not(test), not(debug_assertions), feature = "test-support"))]
    #[allow(dead_code)]
    fn with_budget() {}

    #[cfg(all(not(test), not(debug_assertions), feature = "test-support"))]
    #[allow(dead_code)]
    fn held_now(&self) {}

    /// The attempts that weigh on the threshold of a Retry now, for a test.
    #[cfg(test)]
    pub(crate) fn pressing_now(&self) -> usize {
        *lock(&self.pressing)
    }

    /// The tasks of streams and requests that hold a connection now, for a test.
    #[cfg(test)]
    pub(crate) fn holders_now(&self) -> usize {
        self.holders.load(Ordering::SeqCst)
    }

    /// The Retries sent, for a test.
    #[cfg(test)]
    pub(crate) fn retries_now(&self) -> usize {
        self.retries.load(Ordering::SeqCst)
    }

    /// The `ERROR` lines of the latch, for a test of a hook that debug assertions gate.
    #[cfg(test)]
    #[cfg_attr(not(debug_assertions), allow(dead_code))]
    pub(crate) fn errors_now(&self) -> usize {
        self.errors.load(Ordering::SeqCst)
    }

    /// The accepts whose driver took no places, for the same test.
    #[cfg(test)]
    #[cfg_attr(not(debug_assertions), allow(dead_code))]
    pub(crate) fn untracked_accepts_now(&self) -> usize {
        self.untracked_accepts.load(Ordering::SeqCst)
    }

    /// Make the loop cancel the next task of a connection before its first poll, for a test.
    #[cfg(test)]
    pub(crate) fn abort_next(&self) {
        self.abort_next.store(true, Ordering::SeqCst);
    }

    /// Make each loop wait at `meet` when it reaches `point`, for a test.
    #[cfg(test)]
    #[cfg_attr(not(debug_assertions), allow(dead_code))]
    pub(crate) fn meet_at(&self, point: Point, meet: Arc<Meet>) {
        *lock(&self.meet) = Some((point, meet));
    }

    /// Hold the next attempt that reaches `point`, for a test. The first channel says that it
    /// arrived, and a send on the second lets it go.
    #[cfg(test)]
    pub(crate) fn hold_at(
        &self,
        point: Point,
    ) -> (std::sync::mpsc::Receiver<()>, std::sync::mpsc::Sender<()>) {
        let (reached, arrived) = std::sync::mpsc::channel();
        let (go, wait) = std::sync::mpsc::channel();
        *lock(&self.hold) = Some((point, Hold { reached, go: wait }));
        (arrived, go)
    }

    /// Wait at the hold of `point`, where a test set one, once.
    #[cfg(test)]
    fn held(&self, point: Point) {
        let hold = {
            let mut slot = lock(&self.hold);
            match slot.take() {
                Some((at, hold)) if at == point => Some(hold),
                other => {
                    *slot = other;
                    None
                }
            }
        };
        if let Some(hold) = hold {
            let _ = hold.reached.send(());
            let _ = hold.go.recv_timeout(Duration::from_secs(5));
        }
    }

    /// Wait at the meeting of `point`, where a test set one. The lock of the meeting is let go
    /// first, so each loop reaches the meeting.
    #[cfg(test)]
    fn met(&self, point: Point) {
        let meet = lock(&self.meet).clone();
        if let Some((at, meet)) = meet
            && at == point
        {
            meet.wait();
        }
    }
}

impl Default for Places {
    /// The places of a running server.
    fn default() -> Self {
        Self::new(Limits::SERVED)
    }
}

/// One unit of a count of [`Places`], with the gauge of the count where it has one. Both go down
/// when it drops. Each change sets the gauge under the lock of the count, so two that move at once
/// cannot leave a stale value.
struct Counted {
    count: Arc<Mutex<usize>>,
    gauge: Option<&'static str>,
}

impl Counted {
    /// One more in `count`, where it holds fewer than `most`. The look and the take are one, under
    /// the lock of the count, so two loops that admit at once cannot both pass `most`.
    fn take(count: &Arc<Mutex<usize>>, most: usize, gauge: Option<&'static str>) -> Option<Self> {
        let mut now = lock(count);
        if *now >= most {
            return None;
        }
        *now += 1;
        show(gauge, *now);
        drop(now);
        Some(Self {
            count: Arc::clone(count),
            gauge,
        })
    }

    /// One more in `count`, which has no bound.
    fn new(count: &Arc<Mutex<usize>>, gauge: Option<&'static str>) -> Self {
        let mut now = lock(count);
        *now = now.saturating_add(1);
        show(gauge, *now);
        drop(now);
        Self {
            count: Arc::clone(count),
            gauge,
        }
    }
}

impl Drop for Counted {
    fn drop(&mut self) {
        let mut now = lock(&self.count);
        // A unit given back twice would hide here, so a test build stops on it.
        #[cfg(test)]
        assert!(*now > 0, "a unit of a count of places was given back twice");
        *now = now.saturating_sub(1);
        show(self.gauge, *now);
    }
}

/// Set `gauge` to `now`, where there is one.
fn show(gauge: Option<&'static str>, now: usize) {
    if let Some(gauge) = gauge {
        gauge!(gauge).set(f64::from(u32::try_from(now).unwrap_or(u32::MAX)));
    }
}

/// What a connection holds until quinn dropped it and every task that holds it ended: its place of
/// the budget, the permit of its client, and, for an attempt from an address that nothing proved,
/// its unit of the threshold of a Retry until it takes its permit. quinn's driver of the
/// connection holds one handle, the task of the connection another, and each task of a stream or
/// a request one more ([`Admission::holding`]). Each part comes back when the last handle drops.
struct Kept {
    _place: Counted,
    /// The place among those of strangers, for a client outside the recursion list.
    _stranger: Option<Counted>,
    seat: Mutex<Option<pipeline::rate::Permit>>,
    pressing: Mutex<Option<Counted>>,
    #[cfg(test)]
    holders: Arc<std::sync::atomic::AtomicUsize>,
}

/// One connection's places, which [`Kept`] holds until quinn drops it, and its place in the gauge
/// of open connections, which comes back when the task of the connection ends or is cancelled.
pub struct Admission {
    kept: Arc<Kept>,
    _open: Open,
}

impl Admission {
    /// `work`, which holds the places of this connection until it drops. A task of a stream or a
    /// request holds quinn streams, so the state of the connection, and the cancel of a `JoinSet`
    /// only runs later, so each such task runs in this.
    pub fn holding<F: Future>(&self, work: F) -> Holding<F> {
        Holding {
            work: Box::pin(work),
            _held: Held::of(&self.kept),
        }
    }
}

/// The serving of a connection, or a task of one of its streams or requests, and the places of the
/// connection. The fields drop in their order: the work first, with every handle of the connection
/// that it owns, then the places, so they come back only after it.
pub struct Holding<F> {
    work: Pin<Box<F>>,
    _held: Held,
}

impl<F: Future> Future for Holding<F> {
    type Output = F::Output;

    fn poll(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<F::Output> {
        self.work.as_mut().poll(context)
    }
}

/// The handle of a task on the places of its connection.
struct Held {
    _kept: Arc<Kept>,
}

impl Held {
    /// A handle on `kept`, counted among its holders in a test.
    fn of(kept: &Arc<Kept>) -> Self {
        #[cfg(test)]
        kept.holders.fetch_add(1, Ordering::SeqCst);
        Self {
            _kept: Arc::clone(kept),
        }
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        #[cfg(test)]
        self._kept.holders.fetch_sub(1, Ordering::SeqCst);
    }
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

/// Accept connection attempts until the endpoint closes, and serve each one with `serve`, with the
/// places `places`, which every DoQ and DoH3 listener of the process shares. `serve` gets the
/// connection after its handshake, with the places it holds. See [`accept_loop`] for the order of
/// the checks.
pub async fn accept<F, Fut>(
    endpoint: Listening,
    protocol: Protocol,
    service: DnsService,
    places: Places,
    serve: F,
) where
    F: Fn(quinn::Connection, Admission) -> Fut + Clone + Send + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    accept_loop(endpoint, protocol, service, places, serve).await;
}

/// Accept connection attempts until the endpoint closes, and serve each one with `serve`.
///
/// A QUIC attempt arrives before anything proves its source address, unlike a TCP accept. So the
/// checks run in this order, in the loop, each before any state is spent:
///
/// 0. A peer in the IPv4-mapped form is ignored and counted, before anything else reads it.
/// 1. Once an accept started a connection whose driver took no places, every new attempt is
///    refused.
/// 2. A full budget refuses the attempt. Otherwise it takes its place here.
/// 3. An unproven address gets a Retry where its client is at its cap, or where the attempts that
///    weigh on the threshold reach it. A Retry costs this server no state, and the attempt takes no
///    permit of its client, so a forged source cannot spend the cap of the address it names.
/// 4. A proven address takes the permit of its client now, or is refused, so it costs no handshake,
///    and one client cannot fill the budget with handshakes.
/// 5. quinn accepts the attempt, in the loop, with its places tied to the driver of the connection.
///    The handshake runs in the task of the connection, under a deadline.
/// 6. After its handshake, an unproven address takes the permit of its client. A refusal closes it
///    with the code of excessive load, and it stays among the attempts that weigh on the threshold
///    until quinn drops it.
pub(crate) async fn accept_loop<F, Fut>(
    Listening {
        endpoint,
        tracking,
        current,
    }: Listening,
    protocol: Protocol,
    service: DnsService,
    places: Places,
    serve: F,
) where
    F: Fn(quinn::Connection, Admission) -> Fut + Clone + Send + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    // The tasks of the connections belong to this endpoint, as on TCP. A listener a reload retires
    // aborts them, and its connections keep their places through quinn's drivers until quinn
    // drops them.
    let mut serving = tokio::task::JoinSet::new();
    let transport = protocol.label();
    debug!(address = ?endpoint.local_addr().ok(), transport, "listener started");

    while let Some(incoming) = endpoint.accept().await {
        while serving.try_join_next().is_some() {}
        let Some(admitted) = admit(incoming, protocol, &service, &places, &tracking, &current)
        else {
            continue;
        };
        let service = service.clone();
        let serve = serve.clone();
        let timeout = places.limits.handshake_timeout;
        // The handshake runs in the task of the connection, so a slow one holds up no other
        // attempt.
        let task = serving.spawn(connected(admitted, protocol, service, timeout, serve));
        // A test cancels the task here, before the runtime polls it once.
        #[cfg(test)]
        if places.abort_next.swap(false, Ordering::SeqCst) {
            task.abort();
        }
        #[cfg(not(test))]
        drop(task);
    }
}

/// An attempt that passed the checks before its handshake and that quinn accepted, with the places
/// that it took.
struct Admitted {
    connecting: quinn::Connecting,
    client: pipeline::PeerAddress,
    proven: bool,
    kept: Arc<Kept>,
}

/// The checks of an attempt before its handshake, in the order of [`accept_loop`], and its accept:
/// `None` where the attempt was ignored, sent a Retry or refused.
///
/// The attempt starts on `current`, the configuration that the endpoint serves at its accept, not
/// on the one that quinn kept at its first packet. The last load of `current`, right before the
/// accept, is the bound: an attempt that loads it after a change of the certificate or of the
/// offer of a client certificate meets the new one. An endpoint that serves none refuses the
/// attempt, as quinn refuses a new one then, and sends no Retry: the check before a Retry and its
/// send hold the lock that a clear takes.
fn admit(
    incoming: quinn::Incoming,
    protocol: Protocol,
    service: &DnsService,
    places: &Places,
    tracking: &Tracking<Arc<Kept>>,
    current: &Current,
) -> Option<Admitted> {
    let transport = protocol.label();
    // A peer in the mapped form is a forged IPv6 source on this IPv6 only socket. It is ignored
    // before anything counts it or answers it, so it costs no state and gets no Retry.
    let Some(client) = crate::peer_of(incoming.remote_address(), protocol.transport().label())
    else {
        incoming.ignore();
        return None;
    };
    // An attempt that read the latch before another loop set it runs its accept, and is closed
    // there where its driver takes no places either.
    if places.untracked.load(Ordering::SeqCst) {
        counter!(telemetry::QUIC_REFUSED, "reason" => "untracked").increment(1);
        incoming.refuse();
        return None;
    }
    let held = Some(QUIC_CONNECTIONS_HELD);
    let Some(place) = Counted::take(&places.held, places.limits.connections, held) else {
        counter!(telemetry::QUIC_REFUSED, "reason" => "budget").increment(1);
        debug!(%client, transport, "refused a connection: at the connection limit");
        incoming.refuse();
        return None;
    };
    let ip = client.ip();
    // A quarter of the budget stays free for the clients of the recursion list, read once here.
    // An address that nothing proved can name one of them, and then holds a place of the reserve
    // for its handshake alone: the threshold of a Retry bounds such attempts.
    let stranger = match service.takes_reserve(ip, protocol.transport()) {
        true => None,
        false => {
            let Some(unit) = Counted::take(&places.strangers, places.limits.strangers(), None)
            else {
                counter!(telemetry::QUIC_REFUSED, "reason" => "strangers").increment(1);
                debug!(%client, transport, "refused a connection: strangers hold their part of the connection limit");
                incoming.refuse();
                return None;
            };
            Some(unit)
        }
    };
    let proven = incoming.remote_address_validated();
    #[cfg(test)]
    if !proven {
        places.met(Point::Threshold);
        places.held(Point::Threshold);
    }
    #[cfg(test)]
    if proven {
        places.held(Point::Proven);
    }
    // An attempt that waited in the queue while every slot emptied spends no permit of its client
    // and gets no certificate that the endpoint no longer serves. The Retry and the accept check
    // again, as the slots can empty after this.
    if current.load().is_none() {
        debug!(%client, transport, "refused a connection: the endpoint serves no certificate");
        incoming.refuse();
        return None;
    }
    let pressing = match proven {
        // A proven address skips the threshold, but weighs on it for its handshake.
        true => Some(Counted::new(&places.pressing, None)),
        false => match service.admits_connection(ip) {
            true => Counted::take(&places.pressing, places.limits.handshakes, None),
            false => None,
        },
    };
    let Some(pressing) = pressing else {
        #[cfg(test)]
        places.held(Point::Retry);
        if !current.retry(incoming) {
            debug!(%client, transport, "refused a connection: the endpoint serves no certificate");
            return None;
        }
        counter!(telemetry::QUIC_RETRIES).increment(1);
        #[cfg(test)]
        places.retries.fetch_add(1, Ordering::SeqCst);
        return None;
    };
    // A proven address takes the permit of its client now, so its handshakes count in its cap.
    let seat = match proven {
        true => match service.admit_connection(ip) {
            Some(permit) => Some(permit),
            None => {
                counter!(telemetry::QUIC_REFUSED, "reason" => "client").increment(1);
                debug!(%client, transport, "refused a connection: the client is at its limit");
                incoming.refuse();
                return None;
            }
        },
        false => None,
    };
    let kept = Arc::new(Kept {
        _place: place,
        _stranger: stranger,
        seat: Mutex::new(seat),
        pressing: Mutex::new(Some(pressing)),
        #[cfg(test)]
        holders: Arc::clone(&places.holders),
    });
    #[cfg(test)]
    places.met(Point::Accept);
    #[cfg(test)]
    places.held(Point::Accept);
    let Some(config) = current.load() else {
        debug!(%client, transport, "refused a connection: the endpoint serves no certificate");
        incoming.refuse();
        return None;
    };
    let connecting = match tracking.accept_with(incoming, config, Arc::clone(&kept)) {
        Accepted::Tracked(connecting) => connecting,
        Accepted::Untracked(connecting) => {
            #[cfg(test)]
            places.untracked_accepts.fetch_add(1, Ordering::SeqCst);
            // Nothing would hold its places through its drain, so it closes now, and every new
            // attempt is refused before its accept. The swap logs once, whatever loops race.
            if !places.untracked.swap(true, Ordering::SeqCst) {
                #[cfg(test)]
                places.errors.fetch_add(1, Ordering::SeqCst);
                tracing::error!(
                    "the QUIC listeners cannot see when quinn drops a connection, so they refuse every new attempt"
                );
            }
            counter!(telemetry::QUIC_REFUSED, "reason" => "untracked").increment(1);
            drop(connecting);
            return None;
        }
        Accepted::Failed(error) => {
            debug!(%client, transport, %error, "quinn refused to accept a QUIC attempt");
            counter!(telemetry::QUIC_HANDSHAKE_FAILURES, "reason" => Failure::Protocol.label())
                .increment(1);
            return None;
        }
    };
    Some(Admitted {
        connecting,
        client,
        proven,
        kept,
    })
}

/// The handshake of an admitted attempt under `timeout`, the permit of an unproven client, and
/// `serve`. The places come back once this ended, or was aborted, every task that `serve` started
/// with [`Admission::holding`] ended, and quinn dropped the connection.
async fn connected<F, Fut>(
    admitted: Admitted,
    protocol: Protocol,
    service: DnsService,
    timeout: Duration,
    serve: F,
) where
    F: Fn(quinn::Connection, Admission) -> Fut,
    Fut: Future<Output = ()>,
{
    let Admitted {
        connecting,
        client,
        proven,
        kept,
    } = admitted;
    let transport = protocol.label();
    let handshake = handshake(connecting, timeout).await;
    // A proven address leaves the threshold with its handshake. One that nothing proved stays in
    // it until it takes its permit, or until quinn drops its connection.
    if proven {
        lock(&kept.pressing).take();
    }
    let connection = match handshake {
        Ok(connection) => connection,
        Err(failure) => {
            debug!(%client, transport, reason = failure.label(), "a QUIC handshake failed");
            counter!(telemetry::QUIC_HANDSHAKE_FAILURES, "reason" => failure.label()).increment(1);
            return;
        }
    };
    let seated = {
        let mut seat = lock(&kept.seat);
        if seat.is_none() {
            *seat = service.admit_connection(client.ip());
        }
        seat.is_some()
    };
    if !seated {
        debug!(%client, transport, "closed a connection: the client is at its limit");
        connection.close(protocol.excessive_load(), b"");
        return;
    }
    lock(&kept.pressing).take();
    let held = Held::of(&kept);
    let admission = Admission {
        kept,
        _open: Open::new(protocol),
    };
    // The future of `serve` owns the connection, its streams and all that the handler keeps, and
    // a handler can give its admission back before them. So the places come back only after the
    // whole future, at its end or at its cancel.
    Holding {
        work: Box::pin(serve(connection, admission)),
        _held: held,
    }
    .await;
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

/// Run the handshake of `connecting` under `deadline`. A handshake past it is dropped, which closes
/// the connection.
async fn handshake(
    connecting: quinn::Connecting,
    deadline: Duration,
) -> Result<quinn::Connection, Failure> {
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

    mod chains;
    mod churn;
    mod client_keys;
    mod reserve;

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
            let config =
                Arc::new(tls_config(certified, protocol, crate::tls::ClientOffer::Off).unwrap());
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
            Places::default(),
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
            Places::new(limits),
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

    /// A full budget refuses the next attempt, and a closed connection gives its place back once
    /// quinn dropped it, so an attempt in between is refused too.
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
            // The place comes back once quinn drops the first connection, a few milliseconds on
            // loopback.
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
        assert!(tally.of(telemetry::QUIC_REFUSED, "reason", "budget") >= 1);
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
                tadoru_core::Revision::new(1),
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
                tadoru_core::Revision::new(1),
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
