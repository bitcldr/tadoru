//! The DNS over TLS transport (DoT).
//!
//! A DoT connection is a TCP connection with a TLS session under it (RFC 7858). This module
//! accepts the connection, runs the handshake, and hands the stream to the connection loop of
//! `tcp.rs`. That loop serves it unchanged, so no DNS logic and no framing lives here.
//!
//! This module reads no file. The binary loads the two files that `node.toml` names, builds the
//! configuration with [`server_config`], and hands this module a pointer it reads per handshake.
//! So a certificate that a reload replaces needs no new listener.

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use arc_swap::{ArcSwap, ArcSwapOption};
use metrics::counter;
use pipeline::telemetry;
use pipeline::{DnsService, Transport};
use rustls::ServerConfig;
use rustls::sign::CertifiedKey;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio_rustls::LazyConfigAcceptor;
use tokio_rustls::server::TlsStream;
use tracing::debug;

use crate::sessions::{Handshake, Sessions};
use crate::tcp::{Admission, Bound, Profile, Transfers};

mod client_keys;

pub(crate) use client_keys::ClientKeys;

/// Whether a listener asks each client for a certificate.
///
/// `On` asks, and takes a client that shows none too, so a client with no certificate goes on as
/// with `Off`. A client that shows one must prove that it holds its key, and the session then
/// carries the pin of that key, which a rule of zone transfers can name. The listeners of DoT and
/// DoQ take the offer. DoH, DoH3, the doors of the API and the TLS-ALPN-01 challenge never ask,
/// because they carry no zone transfer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ClientOffer {
    /// No CertificateRequest. The listeners make no offer until a revision asks for one.
    #[default]
    Off,
    /// A CertificateRequest that names no authority, for a certificate that the client can leave
    /// out.
    On,
}

/// How long one handshake has, from the accept to the finished handshake.
///
/// A client that opens the connection and then sends nothing holds a slot for this long at most,
/// and so does a plain client that sends half a message.
pub(crate) const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// How long an encrypted connection can sit between queries before it closes.
///
/// Three times the default idle wait of plain TCP, 10 seconds. A phone keeps one connection and
/// asks again a few seconds later, and at 10 seconds nearly every query pays for a new handshake.
/// RFC 7858 section 3.4 sets no value and asks for a longer one while the server is quiet. It stays
/// apart from `tcp_idle_timeout_seconds`; DoT takes the read and the write waits of the node.
const IDLE_TIMEOUT: Duration = Duration::from_secs(30);

/// The waits of a DNS over TLS connection: its own idle wait of 30 seconds, and the read and the
/// write wait of `waits`, the node's.
fn dot_waits(waits: crate::tcp::Waits) -> crate::tcp::Waits {
    crate::tcp::Waits {
        idle: IDLE_TIMEOUT,
        ..waits
    }
}

/// How long the close waits for the client to close its own side.
const CLOSE_TIMEOUT: Duration = Duration::from_secs(1);

/// The application the server offers in the handshake (ALPN, RFC 7301).
///
/// A client that offers no protocol is served. A client that offers only other protocols fails
/// the handshake, which RFC 7301 section 3.2 requires of the server.
const ALPN: &[u8] = b"dot";

/// Whether the DoT listener that the binary runs streams the zone transfers that the pipeline
/// admits. Off until the primary side of zone transfers over TLS opens: every transfer over DoT
/// then goes through `DnsService::handle`, which refuses it.
const TRANSFERS: Transfers = Transfers::Refused;

/// The certificate a listener serves, which a reload replaces without a new listener.
///
/// One pointer, read per handshake. It holds nothing while the certificate comes from ACME and the
/// first order has not finished. A listener has to run then, because the TLS-ALPN-01 challenge
/// needs it. A ClientHello that arrives while it holds nothing gets no handshake.
pub type Live = Arc<ArcSwapOption<Config>>;

/// The TLS configuration of a DoT or DoH listener, with its store of sessions.
///
/// rustls calls a store with a key and a value alone, so the store cannot tell one handshake
/// from another. So no handshake runs on this configuration as it is: [`Config::handshake`]
/// gives each one a copy whose store is a view of [`Sessions`] for that handshake alone.
/// The copy shares the certificate, the provider and every other choice.
#[derive(Debug)]
pub struct Config {
    /// Every choice of the listener, with a store that keeps nothing, so a handshake that ran on
    /// it by mistake would resume nothing rather than skip the view.
    template: ServerConfig,
    sessions: Arc<Sessions>,
}

impl Config {
    /// The configuration of one handshake: this one, with a view of the store of its own, and
    /// the view. The caller marks the connection with [`Handshake::mark`] once the ClientHello is
    /// read and calls [`Handshake::finish`] once the handshake is done.
    /// The sessions it stores count against `holder`, the address that runs the handshake.
    pub(crate) fn handshake(&self, holder: IpAddr) -> (Arc<ServerConfig>, Arc<Handshake>) {
        let view = Arc::new(Handshake::new(Arc::clone(&self.sessions), holder));
        let mut config = self.template.clone();
        config.session_storage = Arc::clone(&view) as Arc<dyn rustls::server::StoresServerSessions>;
        (Arc::new(config), view)
    }

    /// Make this configuration the one that serves its listener for the gauge of stored sessions,
    /// and show its counts. The binary calls it when it puts the configuration in its
    /// slot, and again once the recorder of metrics runs.
    pub fn serve(&self) {
        self.sessions.serve();
    }

    /// This configuration with a new empty store of sessions, for the same listener and with the
    /// same bound of a session. The template is the one that this built, so nothing here can fail.
    /// A change of the offer of the listeners takes a configuration of each offer that a build of
    /// the certificate made, and gives it a new store, so no session of before resumes after the
    /// change.
    #[must_use]
    pub fn fresh(&self) -> Self {
        Self {
            template: self.template.clone(),
            sessions: Arc::new(self.sessions.empty_like()),
        }
    }

    /// The application protocols the listener offers, in its order.
    #[must_use]
    pub fn alpn_protocols(&self) -> &[Vec<u8>] {
        &self.template.alpn_protocols
    }

    /// The template, for a test that changes one choice of it.
    #[cfg(test)]
    pub(crate) fn template_mut(&mut self) -> &mut ServerConfig {
        &mut self.template
    }

    /// The store of sessions, for a test that reads it.
    #[cfg(test)]
    pub(crate) fn sessions(&self) -> &Arc<Sessions> {
        &self.sessions
    }
}

/// The application protocol of the TLS-ALPN-01 challenge (RFC 8737 section 6.2).
pub const ACME_TLS_ALPN: &[u8] = b"acme-tls/1";

/// The TLS-ALPN-01 challenge configurations of the pending ACME orders, by server name: an entry
/// of `acme_names`, in lower case and without a final dot. The ACME task writes it, and the accept
/// loops of DoT and DoH read it per ClientHello.
pub type Challenges = Arc<ArcSwap<std::collections::HashMap<String, Arc<ServerConfig>>>>;

/// The configuration that answers a TLS-ALPN-01 challenge with `certificate`, the self-signed
/// certificate of the challenge, and its `key` (RFC 8737 section 3).
///
/// It offers `acme-tls/1` alone. It issues no ticket and stores no session, so no client resumes
/// the challenge identity after the order takes its entry out of the table.
///
/// The key is loaded with no check against the certificate. `CertifiedKey::from_der` makes that
/// check through webpki, which refuses the critical `acmeIdentifier` extension that this
/// certificate must carry. Both come from `acme::der`, which made them as a pair.
pub fn challenge_config(
    certificate: rustls::pki_types::CertificateDer<'static>,
    key: rustls::pki_types::PrivateKeyDer<'static>,
) -> Result<ServerConfig, rustls::Error> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let signing = provider.key_provider.load_private_key(key)?;
    let certified = CertifiedKey::new(vec![certificate], signing);
    let mut config = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(rustls::DEFAULT_VERSIONS)?
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(rustls::sign::SingleCertAndKey::from(certified)));
    config.alpn_protocols = vec![ACME_TLS_ALPN.to_vec()];
    config.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
    config.send_tls13_tickets = 0;
    Ok(config)
}

/// Show no stored session of DoT and DoH, where no configuration serves them any longer: the
/// gauges go to 0, and no store sets them until one serves.
pub fn clear_sessions() {
    crate::sessions::clear("tls");
    crate::sessions::clear("https");
}

/// Build the TLS configuration of a DoT listener from a certificate and its key.
///
/// Every setting here is a choice of this transport rather than of the operator, which is why the
/// binary passes a certificate and reads nothing else:
///
/// - TLS 1.2 and 1.3, the two versions rustls has. Android 9 was the first with Private DNS and
///   speaks TLS 1.2 alone, so both stay (RFC 9325 section 3.1.1 refuses the older two).
/// - The cipher suites of the `ring` provider, which are AEAD suites with forward secrecy, and
///   no compression.
/// - `dot` as the one application protocol.
/// - Resumption from a store of its own, [`Sessions`], which keeps each session until 12 hours
///   after the full handshake that began its chain, by the wall clock or the monotonic clock,
///   whichever says 12 hours first (RFC 7858 section 3.4 asks for resumption, RFC 9325 section 3.4
///   for a bound). No ticket holds its own secret, so a TLS 1.2 client resumes by session ID, and a
///   TLS 1.3 ticket is an ID in the store that serves once. One ticket per handshake, so a TLS 1.3
///   client that resumes takes one and gets one, and holds one entry of the store. The sessions
///   live in memory alone, so a restart costs every client one full handshake.
/// - No early data, the rustls default. A replayed query costs a lookup and tells an observer that
///   a name was asked again, and a connection a phone holds for 30 seconds saves little from it.
/// - A client certificate where `offer` is [`ClientOffer::On`], checked by [`ClientKeys`], and none
///   where it is `Off`. The store of sessions takes the larger values that a client chain makes
///   only under `On`.
///
/// The certificate arrives as a [`CertifiedKey`], which the caller already built and judged.
/// `with_single_cert` would parse the key a second time and fail a second time for the same
/// reason. It builds the same resolver this does.
pub fn server_config(certified: CertifiedKey, offer: ClientOffer) -> Result<Config, rustls::Error> {
    config_offering(certified, vec![ALPN.to_vec()], "tls", offer)
}

/// The TLS configuration of an encrypted TCP listener, offering `alpn` in its order. Every other
/// choice is the one [`server_config`] describes, so DoT and DoH differ in the application
/// protocol alone. `transport` labels the evictions of its
/// store of sessions, and `offer` says whether it asks for a client certificate.
pub(crate) fn config_offering(
    certified: CertifiedKey,
    alpn: Vec<Vec<u8>>,
    transport: &'static str,
    offer: ClientOffer,
) -> Result<Config, rustls::Error> {
    let mut config = base_config(certified, alpn, rustls::DEFAULT_VERSIONS, offer)?;
    // The builder leaves the ticketer that issues no ticket, so rustls keeps every session in the
    // store, TLS 1.3 tickets included. The store of the template keeps nothing: each handshake
    // gets a view of the real one (`Config::handshake`).
    config.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
    config.send_tls13_tickets = 1;
    debug_assert!(!config.ticketer.enabled(), "no ticket holds its own secret");
    // With tickets in the store, rustls would take early data on a resumed session where this
    // allowed it. It stays 0.
    debug_assert_eq!(config.max_early_data_size, 0, "early data stays off");
    Ok(Config {
        template: config,
        sessions: Arc::new(Sessions::new(transport, offer)),
    })
}

/// The TLS configuration of a QUIC endpoint, limited to `versions`, with tickets from `ticketer`,
/// whose keys each seal for 6 hours and open for 12 after they were made, by either clock
/// (`crate::tickets`). rustls takes early data only from its store of sessions, so these tickets
/// keep 0-RTT off a second time. `offer` says whether it asks for a client certificate.
pub(crate) fn config_of_versions(
    certified: CertifiedKey,
    alpn: Vec<Vec<u8>>,
    versions: &[&'static rustls::SupportedProtocolVersion],
    ticketer: Arc<dyn rustls::server::ProducesTickets>,
    offer: ClientOffer,
) -> Result<ServerConfig, rustls::Error> {
    let mut config = base_config(certified, alpn, versions, offer)?;
    config.ticketer = ticketer;
    debug_assert!(config.ticketer.enabled(), "a ticket holds its own secret");
    Ok(config)
}

/// The choices that every encrypted listener shares: the provider, `versions`, the client
/// certificate of `offer`, the one certificate, and `alpn`.
fn base_config(
    certified: CertifiedKey,
    alpn: Vec<Vec<u8>>,
    versions: &[&'static rustls::SupportedProtocolVersion],
    offer: ClientOffer,
) -> Result<ServerConfig, rustls::Error> {
    // Named rather than taken from the process, because a provider another crate installed need not
    // be ring.
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let algorithms = provider.signature_verification_algorithms;
    let versioned =
        ServerConfig::builder_with_provider(provider).with_protocol_versions(versions)?;
    let clients = match offer {
        ClientOffer::Off => versioned.with_no_client_auth(),
        ClientOffer::On => {
            versioned.with_client_cert_verifier(Arc::new(ClientKeys::new(algorithms)))
        }
    };
    let mut config =
        clients.with_cert_resolver(Arc::new(rustls::sign::SingleCertAndKey::from(certified)));
    config.alpn_protocols = alpn;
    Ok(config)
}

/// Bind a TLS listener, and accept nothing yet.
///
/// A DoT listener is a TCP socket, so this is the bind of `tcp.rs` under the name of this
/// transport. The pair of this and [`serve_bound`] is what lets a configuration change bind
/// before it publishes anything.
pub fn bind(address: SocketAddr) -> io::Result<Bound> {
    crate::tcp::bind(address)
}

/// Run the TLS listener until the task is cancelled.
pub async fn serve(
    address: SocketAddr,
    certificate: Live,
    challenges: Challenges,
    service: DnsService,
    max_udp_payload: u16,
) -> io::Result<()> {
    serve_bound(
        bind(address)?,
        certificate,
        challenges,
        service,
        max_udp_payload,
        Arc::new(arc_swap::ArcSwap::from_pointee(crate::tcp::Waits::DEFAULT)),
    )
    .await
}

/// Accept on a listener that is already bound. Each connection reads the read and the write wait
/// of `waits` once, at its accept.
pub async fn serve_bound(
    bound: Bound,
    certificate: Live,
    challenges: Challenges,
    service: DnsService,
    max_udp_payload: u16,
    waits: crate::tcp::LiveWaits,
) -> io::Result<()> {
    serve_bound_with(
        bound,
        (certificate, challenges),
        service,
        max_udp_payload,
        waits,
        TRANSFERS,
    )
    .await
}

/// [`serve_bound`], whose connections stream the zone transfers that the pipeline admits where
/// `transfers` says so. The binary passes [`TRANSFERS`], and a test of a transfer over TLS
/// passes [`Transfers::Streamed`].
pub(crate) async fn serve_bound_with(
    bound: Bound,
    (certificate, challenges): (Live, Challenges),
    service: DnsService,
    max_udp_payload: u16,
    waits: crate::tcp::LiveWaits,
    transfers: Transfers,
) -> io::Result<()> {
    let admitting = service.clone();
    crate::tcp::accept_loop(
        bound,
        pipeline::Transport::Tls,
        admitting,
        |_| false,
        true,
        move |stream, admission, client, arrived_on, listed| {
            let service = service.clone();
            let certificate = Arc::clone(&certificate);
            let challenges = Arc::clone(&challenges);
            let waits = **waits.load();
            async move {
                serve_handshake(
                    stream,
                    admission,
                    (client, arrived_on, listed),
                    service,
                    (max_udp_payload, waits, transfers),
                    (certificate, challenges),
                )
                .await;
            }
        },
    )
    .await
}

/// Run the handshake of one accepted connection, then serve it.
///
/// The connection holds its admission from before the handshake, so a client the limits refuse
/// costs no handshake. A handshake that fails closes the connection, and nothing plain is ever
/// read from it: a TLS stream returns no octet until the handshake is done, which is the rule of
/// RFC 7858 section 3.1.
///
/// A source in `proxy_protocol_from` sends its PROXY header before the handshake, because a load
/// balancer that relays TLS does not open it. The header and the handshake share one deadline, so
/// a load balancer that sends nothing holds a slot for 10 seconds at most.
pub(crate) async fn serve_handshake<S>(
    mut stream: S,
    mut admission: Admission,
    (client, arrived_on, listed): (pipeline::PeerAddress, SocketAddr, bool),
    service: DnsService,
    (max_udp_payload, waits, transfers): (u16, crate::tcp::Waits, Transfers),
    (certificate, challenges): (Live, Challenges),
) where
    S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    let deadline = tokio::time::Instant::now() + HANDSHAKE_TIMEOUT;
    let relayed = match listed {
        false => crate::tcp::Relayed::default(),
        true => {
            let Some(relayed) =
                crate::tcp::relay(&mut stream, &mut admission, &service, client, deadline).await
            else {
                return;
            };
            relayed
        }
    };
    // The sessions of a relayed connection count against the client the header named, so the
    // clients behind one load balancer do not share the quota of its address.
    let holder = relayed
        .client_address
        .map_or(client.ip(), |source| source.ip());
    let Some(handshaken) =
        accept_tls(stream, &certificate, &challenges, client, holder, deadline).await
    else {
        return;
    };

    serve_handshaken(
        handshaken,
        admission,
        client,
        arrived_on,
        service,
        (max_udp_payload, waits, transfers),
        relayed,
    )
    .await;
}

/// Run the handshake of one connection, and count and log it where it fails.
///
/// The one handshake of every encrypted TCP listener, DoT and DoH alike, so both count a failure
/// under the same metric and the same reasons.
///
/// A handshake that answered a TLS-ALPN-01 challenge sends close-notify and closes, and returns
/// `None`, so no DNS message is ever read from it. RFC 8737 section 4 has the authority close
/// first, and this close only stops a peer that does not.
///
/// The sessions the handshake stores count against `holder`: the client a PROXY header named,
/// or the peer of the socket.
pub(crate) async fn accept_tls<S>(
    stream: S,
    certificate: &Live,
    challenges: &Challenges,
    client: pipeline::PeerAddress,
    holder: IpAddr,
    deadline: tokio::time::Instant,
) -> Option<TlsStream<S>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    match handshake(stream, certificate, challenges, holder, deadline).await {
        Ok(handshaken) if handshaken.get_ref().1.alpn_protocol() == Some(ACME_TLS_ALPN) => {
            debug!(%client, "answered a TLS-ALPN-01 challenge");
            close_in_order(handshaken).await;
            None
        }
        Ok(handshaken) => Some(handshaken),
        Err(failure) => {
            debug!(%client, reason = failure.label(), "a TLS handshake failed");
            counter!(telemetry::TLS_HANDSHAKE_FAILURES, "reason" => failure.label()).increment(1);
            None
        }
    }
}

/// Why a handshake did not finish, the `reason` label of `dns_tls_handshake_failures_total`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Failure {
    /// The deadline passed first. A client that connects and sends nothing ends here.
    Timeout,
    /// The client sent something TLS refuses: a plain DNS message, an ALPN list without `dot`,
    /// or a version this server does not speak.
    Protocol,
    /// The client closed or reset the connection before the handshake was done.
    Eof,
    /// No certificate serves yet, because the first ACME order has not finished.
    NoCertificate,
}

impl Failure {
    fn label(self) -> &'static str {
        match self {
            Self::Timeout => "timeout",
            Self::Protocol => "protocol",
            Self::Eof => "eof",
            Self::NoCertificate => "no_certificate",
        }
    }

    /// The reason an error of the handshake stands for. rustls reports what it refuses as
    /// `InvalidData`, and a connection that ends reads as one of the four kinds below.
    fn of(error: &io::Error) -> Self {
        match error.kind() {
            io::ErrorKind::UnexpectedEof
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::BrokenPipe => Self::Eof,
            _ => Self::Protocol,
        }
    }
}

/// Run the handshake on `stream` with the certificate served when the ClientHello arrives.
async fn handshake<S>(
    stream: S,
    certificate: &Live,
    challenges: &Challenges,
    holder: IpAddr,
    deadline: tokio::time::Instant,
) -> Result<TlsStream<S>, Failure>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    // One deadline for both halves, so a client that sends its ClientHello slowly does not get
    // the rest of the handshake for free. The caller fixed it before a PROXY header, where there
    // is one, so the header spends the same 10 seconds.
    let acceptor = LazyConfigAcceptor::new(rustls::server::Acceptor::default(), stream);
    tokio::pin!(acceptor);
    let started = match tokio::time::timeout_at(deadline, acceptor.as_mut()).await {
        Ok(Ok(started)) => started,
        Ok(Err(error)) => return Err(Failure::of(&error)),
        Err(_) => return Err(Failure::Timeout),
    };

    // The certificate is read here rather than at the accept, so every handshake that starts
    // after a change meets the new one. A `TlsAcceptor` holds one configuration from the accept
    // on, and a client that connects before a change and sends its ClientHello after it would
    // then resume on the old certificate.
    //
    // A ClientHello that offers `acme-tls/1` is a TLS-ALPN-01 check. It gets the challenge
    // configuration of its server name, where it offers that protocol alone and the table holds
    // one. Any other offer of it closes the connection: a client that sends no server name, an IP
    // address or a name rustls refuses finds nothing in the table.
    //
    // An empty slot closes the connection after the ClientHello, with no handshake.
    //
    // A handshake of the slot reaches the store of sessions through a view of its own. The view
    // marks the connection once rustls has read the ClientHello, and learns at the end which
    // ticket, if any, rustls resumed (`sessions.rs`).
    let (configuration, view) = match challenge_for(&started.client_hello(), challenges) {
        Challenge::Not => {
            let (configuration, view) = certificate
                .load_full()
                .ok_or(Failure::NoCertificate)?
                .handshake(holder);
            (configuration, Some(view))
        }
        Challenge::Answer(configuration) => (configuration, None),
        Challenge::Refused => return Err(Failure::Protocol),
    };
    let accept = started.into_stream_with(configuration, |connection| {
        if let Some(view) = &view {
            view.mark(connection);
        }
    });
    match tokio::time::timeout_at(deadline, accept).await {
        Ok(Ok(handshaken)) => {
            if let Some(view) = &view {
                view.finish(handshaken.get_ref().1);
            }
            Ok(handshaken)
        }
        // A client that offers only other application protocols lands here, and so does one that
        // speaks a version this server refuses.
        Ok(Err(error)) => Err(Failure::of(&error)),
        Err(_) => Err(Failure::Timeout),
    }
}

/// What a ClientHello asks of the TLS-ALPN-01 table.
enum Challenge {
    /// It does not offer `acme-tls/1`, so it gets the slot.
    Not,
    /// It is a challenge this server answers.
    Answer(Arc<ServerConfig>),
    /// It offers `acme-tls/1` in a way this server does not answer.
    Refused,
}

/// Read the ALPN offer and the server name of `hello` against `challenges`.
fn challenge_for(hello: &rustls::server::ClientHello<'_>, challenges: &Challenges) -> Challenge {
    let offered: Vec<&[u8]> = hello.alpn().map(Iterator::collect).unwrap_or_default();
    if !offered.contains(&ACME_TLS_ALPN) {
        return Challenge::Not;
    }
    if offered.len() != 1 {
        return Challenge::Refused;
    }
    let Some(name) = hello.server_name() else {
        return Challenge::Refused;
    };
    let name = name.strip_suffix('.').unwrap_or(name).to_ascii_lowercase();
    match challenges.load().get(&name) {
        Some(configuration) => Challenge::Answer(Arc::clone(configuration)),
        None => Challenge::Refused,
    }
}

/// The facts of the TLS session of a DoT connection whose handshake is done, or `None` for a
/// version that is neither TLS 1.2 nor TLS 1.3, which this listener never agrees.
///
/// The facts come from the handshake that this server ran, never from what the peer or a relay
/// claims. The client key is the pin of the leaf that the client proved that it holds, on a full
/// handshake, or that the session it resumed holds: rustls restores the chain of a stored session,
/// which this server wrote and the client never sees. A listener that asks for no certificate
/// gives no key.
pub(crate) fn session_of(connection: &rustls::ServerConnection) -> Option<pipeline::Session> {
    let version = match connection.protocol_version()? {
        rustls::ProtocolVersion::TLSv1_3 => pipeline::TlsVersion::Tls13,
        rustls::ProtocolVersion::TLSv1_2 => pipeline::TlsVersion::Tls12,
        _ => return None,
    };
    // The listener offers `dot` alone, and a handshake of `acme-tls/1` closed before it got here,
    // so any other value is no ALPN at all.
    let alpn = (connection.alpn_protocol() == Some(ALPN)).then_some(pipeline::Alpn::Dot);
    Some(pipeline::Session {
        version,
        alpn,
        client_key: leaf_key(connection.peer_certificates()),
    })
}

/// The pin of the leaf of `chain`, the chain that a client showed: its first certificate. `None`
/// where there is none.
pub(crate) fn leaf_key(
    chain: Option<&[rustls::pki_types::CertificateDer<'static>]>,
) -> Option<dns_proto::KeyPin> {
    client_key_of(chain?.first()?)
}

/// The pin of the key of `leaf`: the SHA-256 digest of its SubjectPublicKeyInfo, with the outer
/// SEQUENCE, as RFC 7469 takes it. webpki reads the certificate, the parse that rustls makes of
/// every certificate. `None` where it does not read, which no leaf that [`ClientKeys`] passed does.
pub(crate) fn client_key_of(
    leaf: &rustls::pki_types::CertificateDer<'_>,
) -> Option<dns_proto::KeyPin> {
    use sha2::Digest;
    let parsed = rustls::server::ParsedCertificate::try_from(leaf).ok()?;
    let digest = sha2::Sha256::digest(parsed.subject_public_key_info().as_ref());
    Some(dns_proto::KeyPin::new(digest.into()))
}

/// Serve a connection whose handshake is done.
///
/// The connection loop of `tcp.rs` with the four differences of this transport: the transport
/// every label names, the longer idle timeout, the close that waits for the client, and the facts
/// of the TLS session, read once here, which each query of the connection takes. The read and the
/// write wait are those of `waits`. A transfer streams where `transfers` says so.
pub(crate) async fn serve_handshaken<S>(
    stream: TlsStream<S>,
    admission: Admission,
    client: pipeline::PeerAddress,
    arrived_on: SocketAddr,
    service: DnsService,
    (max_udp_payload, waits, transfers): (u16, crate::tcp::Waits, Transfers),
    relayed: crate::tcp::Relayed,
) where
    S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    let session = session_of(stream.get_ref().1).map(Arc::new);
    crate::tcp::serve_admitted(
        stream,
        admission,
        (client, arrived_on),
        service,
        max_udp_payload,
        Profile {
            transport: Transport::Tls,
            waits: dot_waits(waits),
            close: close_in_order::<S>,
            // The listener of the binary takes `Refused` until the primary side of zone transfers
            // over TLS opens, so DNS over TLS calls `handle`. The tests of zone transfers over TLS
            // take `Streamed`. The gate chooses the entry point alone: the loop, its drain at a
            // half-close included, is the same for both.
            transfers,
            session,
        },
        relayed,
    )
    .await;
}

/// Close a connection that ended in order: close-notify, then the wait for the client.
///
/// RFC 7858 section 3.4 asks for the close-notify alert, and it asks the client to close first so
/// that the client keeps the TIME-WAIT state. `tokio_rustls::server::TlsStream::poll_shutdown`
/// cannot do that. It sends the alert and shuts the write side of the socket at once, so the
/// server sends the first FIN and keeps the state.
///
/// So this sends the alert by hand and then waits. A TLS end of stream says only that the client
/// sent its own alert, not that it sent its FIN, so the wait reads the socket itself until it
/// returns no octet. Both waits share one second. A client that sends neither inside the second
/// gets an abort, and the server keeps the TIME-WAIT state. That is the cost of a slot a silent
/// client cannot hold.
async fn close_in_order<S>(stream: TlsStream<S>)
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let _ = tokio::time::timeout(CLOSE_TIMEOUT, async {
        let mut stream = stream;
        // The alert is queued on the session, and the flush is what writes it. A flush that
        // fails is a peer that is gone, and the drop below is the whole close then.
        stream.get_mut().1.send_close_notify();
        if stream.flush().await.is_err() {
            return;
        }

        let (mut socket, _) = stream.into_inner();
        // Whatever the client sends now is read and dropped. What this waits for is the end of
        // the stream, which is the FIN.
        let mut unread = [0u8; 1024];
        while matches!(socket.read(&mut unread).await, Ok(1..)) {}
    })
    .await;
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::tcp::{read_message, write_message};
    use crate::testing::{certified, client_config, server_name, zones};
    use dns_proto::{Class, Message, RecordType};
    use tokio::net::TcpStream;
    use tokio::sync::Semaphore;

    /// The configuration a listener serves in a test, through the public builder.
    fn served() -> Live {
        Arc::new(ArcSwapOption::from_pointee(
            server_config(certified(), ClientOffer::Off).unwrap(),
        ))
    }

    fn query_bytes(id: u16, name: &[u8]) -> Vec<u8> {
        let mut bytes = id.to_be_bytes().to_vec();
        bytes.extend_from_slice(&[0x01, 0x00]);
        bytes.extend_from_slice(&1u16.to_be_bytes());
        bytes.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
        bytes.extend_from_slice(name);
        bytes.extend_from_slice(&RecordType::A.value().to_be_bytes());
        bytes.extend_from_slice(&Class::IN.value().to_be_bytes());
        bytes
    }

    /// A listener on a port the operating system chose, with the test zone behind it.
    fn listening(service: DnsService) -> (SocketAddr, tokio::task::JoinHandle<()>) {
        listening_on(service, served())
    }

    /// The same, serving `certificate`, so a test can read its store of sessions.
    fn listening_on(
        service: DnsService,
        certificate: Live,
    ) -> (SocketAddr, tokio::task::JoinHandle<()>) {
        let bound = bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let address = bound.address();
        let task = tokio::spawn(async move {
            let _ = serve_bound(
                bound,
                certificate,
                Challenges::default(),
                service,
                1232,
                crate::testing::live_waits(crate::tcp::Waits::DEFAULT),
            )
            .await;
        });
        (address, task)
    }

    /// The challenge configuration of `dns.example.test` and the certificate it presents: a
    /// self-signed certificate with the critical `acmeIdentifier` extension of RFC 8737.
    fn challenge() -> (
        Arc<ServerConfig>,
        rustls::pki_types::CertificateDer<'static>,
    ) {
        let key = rcgen::KeyPair::generate().unwrap();
        let mut params =
            rcgen::CertificateParams::new(vec!["dns.example.test".to_owned()]).unwrap();
        params.distinguished_name = rcgen::DistinguishedName::new();
        params.custom_extensions = vec![rcgen::CustomExtension::new_acme_identifier(&[7; 32])];
        let certificate = params.self_signed(&key).unwrap();
        let der = certificate.der().clone();
        let key = rustls::pki_types::PrivateKeyDer::Pkcs8(key.serialize_der().into());
        (Arc::new(challenge_config(der.clone(), key).unwrap()), der)
    }

    /// A listener on the fixture certificate, with `challenge` in its table for
    /// `dns.example.test`.
    fn listening_with_challenge(
        challenge: Arc<ServerConfig>,
    ) -> (SocketAddr, tokio::task::JoinHandle<()>) {
        listening_with_challenge_on(challenge, served())
    }

    /// [`listening_with_challenge`], with `slot` as the certificate of the listener.
    fn listening_with_challenge_on(
        challenge: Arc<ServerConfig>,
        slot: Live,
    ) -> (SocketAddr, tokio::task::JoinHandle<()>) {
        let table: Challenges = Arc::default();
        table.store(Arc::new(
            [("dns.example.test".to_owned(), challenge)]
                .into_iter()
                .collect(),
        ));
        let bound = bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let address = bound.address();
        let service = DnsService::new().with_zones(zones());
        let task = tokio::spawn(async move {
            let _ = serve_bound(
                bound,
                slot,
                table,
                service,
                1232,
                crate::testing::live_waits(crate::tcp::Waits::DEFAULT),
            )
            .await;
        });
        (address, task)
    }

    /// A verifier that accepts any certificate and any signature, as an ACME authority reads the
    /// certificate of a challenge rather than trusting it. The signature checks of rustls parse
    /// the certificate through webpki, which refuses the critical `acmeIdentifier` extension.
    #[derive(Debug)]
    struct AnyCertificate(rustls::crypto::WebPkiSupportedAlgorithms);

    impl rustls::client::danger::ServerCertVerifier for AnyCertificate {
        fn verify_server_cert(
            &self,
            _: &rustls::pki_types::CertificateDer<'_>,
            _: &[rustls::pki_types::CertificateDer<'_>],
            _: &rustls::pki_types::ServerName<'_>,
            _: &[u8],
            _: rustls::pki_types::UnixTime,
        ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
            Ok(rustls::client::danger::ServerCertVerified::assertion())
        }

        fn verify_tls12_signature(
            &self,
            _: &[u8],
            _: &rustls::pki_types::CertificateDer<'_>,
            _: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
        }

        fn verify_tls13_signature(
            &self,
            _: &[u8],
            _: &rustls::pki_types::CertificateDer<'_>,
            _: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
        }

        fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
            self.0.supported_schemes()
        }
    }

    /// A client that verifies nothing and offers `alpn`. It keeps sessions, so a second handshake
    /// resumes where the server allows it.
    fn authority(alpn: &[&[u8]], sni: bool) -> Arc<rustls::ClientConfig> {
        let provider = rustls::crypto::ring::default_provider();
        let algorithms = provider.signature_verification_algorithms;
        let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
            .with_safe_default_protocol_versions()
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AnyCertificate(algorithms)))
            .with_no_client_auth();
        config.alpn_protocols = alpn.iter().map(|name| name.to_vec()).collect();
        config.enable_sni = sni;
        Arc::new(config)
    }

    /// A handshake to `address` as `name`, which ends with the connection or the error.
    async fn handshake_as(
        address: SocketAddr,
        config: &Arc<rustls::ClientConfig>,
        name: rustls::pki_types::ServerName<'static>,
    ) -> io::Result<tokio_rustls::client::TlsStream<TcpStream>> {
        let socket = TcpStream::connect(address).await?;
        tokio_rustls::TlsConnector::from(Arc::clone(config))
            .connect(name, socket)
            .await
    }

    /// A ClientHello that offers `acme-tls/1` alone and names `dns.example.test`, in any case,
    /// gets the challenge certificate with its critical `acmeIdentifier` extension. The server then
    /// closes, and answers no DNS message on that connection (RFC 8737 section 4).
    #[tokio::test]
    async fn a_tls_alpn_challenge_gets_its_certificate_and_a_close() {
        let (configuration, certificate) = challenge();
        let (address, listener) = listening_with_challenge(configuration);
        let config = authority(&[ACME_TLS_ALPN], true);
        let name = rustls::pki_types::ServerName::try_from("DNS.Example.Test").unwrap();
        let mut stream = handshake_as(address, &config, name).await.unwrap();
        assert_eq!(stream.get_ref().1.alpn_protocol(), Some(ACME_TLS_ALPN));
        let presented = stream.get_ref().1.peer_certificates().unwrap()[0].clone();
        assert_eq!(presented, certificate);
        // 1.3.6.1.5.5.7.1.31, then the critical flag.
        let oid: &[u8] = &[
            0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x01, 0x1f, 0x01, 0x01, 0xff,
        ];
        assert!(
            presented.windows(oid.len()).any(|part| part == oid),
            "no critical acmeIdentifier"
        );

        let _ = write_message(
            &mut stream,
            &query_bytes(0x4242, b"\x07example\x04test\x00"),
        )
        .await;
        let answered = tokio::time::timeout(Duration::from_secs(5), read_message(&mut stream))
            .await
            .expect("the server closed the connection");
        assert!(
            answered.is_err() || answered.is_ok_and(|bytes| bytes.is_empty()),
            "a DNS answer"
        );

        // A client of DoT still gets the certificate of the slot.
        let socket = TcpStream::connect(address).await.unwrap();
        let dot = tokio_rustls::TlsConnector::from(client_config(&[b"dot"]))
            .connect(server_name(), socket)
            .await
            .unwrap();
        assert_eq!(dot.get_ref().1.alpn_protocol(), Some(ALPN));
        listener.abort();
    }

    /// A challenge works while the slot is still empty, which is the first order of a server: the
    /// listener runs before any certificate exists. A client of DoT is refused meanwhile.
    #[tokio::test]
    async fn a_tls_alpn_challenge_works_on_an_empty_slot() {
        let (configuration, certificate) = challenge();
        let (address, listener) = listening_with_challenge_on(configuration, Live::default());
        let config = authority(&[ACME_TLS_ALPN], true);
        let name = rustls::pki_types::ServerName::try_from("dns.example.test").unwrap();
        let stream = handshake_as(address, &config, name).await.unwrap();
        assert_eq!(
            stream.get_ref().1.peer_certificates().unwrap()[0],
            certificate
        );
        let socket = TcpStream::connect(address).await.unwrap();
        let dot = tokio_rustls::TlsConnector::from(client_config(&[b"dot"]))
            .connect(server_name(), socket)
            .await;
        assert!(dot.is_err(), "an empty slot served DoT");
        listener.abort();
    }

    /// The challenge identity cannot be resumed: the challenge handshake issues no ticket and
    /// stores no session, so the next handshake of the same client is a full one.
    #[tokio::test]
    async fn a_tls_alpn_challenge_is_never_resumed() {
        let (configuration, _) = challenge();
        let (address, listener) = listening_with_challenge(configuration);
        let config = authority(&[ACME_TLS_ALPN], true);
        let name = || rustls::pki_types::ServerName::try_from("dns.example.test").unwrap();
        for attempt in 0..3 {
            let stream = handshake_as(address, &config, name()).await.unwrap();
            assert_eq!(
                stream.get_ref().1.handshake_kind(),
                Some(rustls::HandshakeKind::Full),
                "attempt {attempt} resumed the challenge identity"
            );
            drop(stream);
        }
        listener.abort();
    }

    /// Every other offer of `acme-tls/1` is refused: no server name, an IP address as the name, a
    /// name the table does not hold, and `acme-tls/1` beside another protocol.
    #[tokio::test]
    async fn every_other_tls_alpn_offer_is_refused() {
        let (configuration, _) = challenge();
        let (address, listener) = listening_with_challenge(configuration);
        let named = |text: &str| rustls::pki_types::ServerName::try_from(text.to_owned()).unwrap();
        let cases = [
            (
                "no server name",
                authority(&[ACME_TLS_ALPN], false),
                named("dns.example.test"),
            ),
            (
                "an IP address",
                authority(&[ACME_TLS_ALPN], true),
                named("127.0.0.1"),
            ),
            (
                "another name",
                authority(&[ACME_TLS_ALPN], true),
                named("other.example.test"),
            ),
            (
                "two protocols",
                authority(&[ACME_TLS_ALPN, b"dot"], true),
                named("dns.example.test"),
            ),
        ];
        for (case, config, name) in cases {
            assert!(
                handshake_as(address, &config, name).await.is_err(),
                "{case} got a handshake"
            );
        }
        listener.abort();
    }

    /// A load balancer that relays TLS unopened sends its version 2 header before the handshake.
    /// The handshake runs after it, and the query on the session is answered.
    #[tokio::test]
    async fn a_header_before_the_handshake_is_read() {
        let service = DnsService::new().with_zones(zones());
        let running = service.settings();
        service.reload(
            tadoru_core::Revision::new(1),
            pipeline::Settings {
                proxy_protocol_from: vec![dns_proto::IpNet::parse("127.0.0.1").unwrap()],
                ..running
            },
        );
        let (address, listener) = listening(service);
        let mut socket = TcpStream::connect(address).await.unwrap();
        let header = crate::testing::proxy_v2(
            crate::proxy::Header::Proxied {
                source: "198.51.100.7:4000".parse().unwrap(),
                destination: "203.0.113.1:853".parse().unwrap(),
            },
            crate::proxy::Carrier::Stream,
            b"",
        );
        tokio::io::AsyncWriteExt::write_all(&mut socket, &header)
            .await
            .unwrap();
        let connector = tokio_rustls::TlsConnector::from(client_config(&[b"dot"]));
        let mut stream = connector.connect(server_name(), socket).await.unwrap();
        write_message(
            &mut stream,
            &query_bytes(0x4242, b"\x07example\x04test\x00"),
        )
        .await
        .unwrap();
        let answer = tokio::time::timeout(Duration::from_secs(5), read_message(&mut stream))
            .await
            .expect("the TLS connection was answered")
            .unwrap();
        assert_eq!(Message::parse(&answer).unwrap().id, 0x4242);
        listener.abort();
    }

    /// The sessions of a connection behind a load balancer count against the client its PROXY
    /// header names, not against the load balancer. Thirty-three clients of one named address
    /// leave 32 sessions of it and count one eviction under `address`. The session of the load
    /// balancer itself, behind a `LOCAL` header, stays.
    #[tokio::test]
    async fn a_relayed_client_holds_the_sessions_of_its_own_address() {
        let tally = Arc::new(crate::testing::Tally::default());
        let _recorder = metrics::set_default_local_recorder(&*tally);
        let service = DnsService::new().with_zones(zones());
        let running = service.settings();
        service.reload(
            tadoru_core::Revision::new(1),
            pipeline::Settings {
                proxy_protocol_from: vec![dns_proto::IpNet::parse("127.0.0.1").unwrap()],
                ..running
            },
        );
        let certificate = served();
        let sessions = Arc::clone(certificate.load_full().unwrap().sessions());
        let (address, listener) = listening_on(service, certificate);
        let named = crate::proxy::Header::Proxied {
            source: "198.51.100.7:4000".parse().unwrap(),
            destination: "203.0.113.1:853".parse().unwrap(),
        };
        let mut headers = vec![crate::proxy::Header::Local];
        headers.extend(std::iter::repeat_n(named, 33));
        for header in headers {
            let mut socket = TcpStream::connect(address).await.unwrap();
            let header = crate::testing::proxy_v2(header, crate::proxy::Carrier::Stream, b"");
            tokio::io::AsyncWriteExt::write_all(&mut socket, &header)
                .await
                .unwrap();
            // A client of its own each time, so no handshake resumes.
            let connector = tokio_rustls::TlsConnector::from(client_config(&[b"dot"]));
            let mut stream = connector.connect(server_name(), socket).await.unwrap();
            write_message(
                &mut stream,
                &query_bytes(0x4242, b"\x07example\x04test\x00"),
            )
            .await
            .unwrap();
            tokio::time::timeout(Duration::from_secs(5), read_message(&mut stream))
                .await
                .expect("answered")
                .unwrap();
        }
        assert_eq!(sessions.held_by("198.51.100.7".parse().unwrap()), 32);
        assert_eq!(sessions.held_by("127.0.0.1".parse().unwrap()), 1);
        assert_eq!(
            tally.of(telemetry::TLS_SESSIONS_EVICTED, "reason", "address"),
            1
        );
        listener.abort();
    }

    /// A query over TLS gets the answer a query over TCP gets, through a real handshake.
    #[tokio::test]
    async fn answers_a_query_over_tls() {
        let (address, listener) = listening(DnsService::new().with_zones(zones()));
        let connector = tokio_rustls::TlsConnector::from(client_config(&[b"dot"]));
        let socket = TcpStream::connect(address).await.unwrap();
        let mut stream = connector.connect(server_name(), socket).await.unwrap();

        write_message(
            &mut stream,
            &query_bytes(0x4242, b"\x07example\x04test\x00"),
        )
        .await
        .unwrap();
        let answer = tokio::time::timeout(Duration::from_secs(5), read_message(&mut stream))
            .await
            .expect("the TLS connection was answered")
            .unwrap();
        let answer = Message::parse(&answer).unwrap();
        assert_eq!(answer.id, 0x4242);
        assert_eq!(answer.answers.len(), 1, "the zone answered");
        assert_eq!(
            stream.get_ref().1.alpn_protocol(),
            Some(ALPN),
            "the server offered another protocol"
        );
        listener.abort();
    }

    /// An answer over DoT to a query with an OPT record is padded to a block of 468 octets, with
    /// the padding option last in its OPT record.
    #[tokio::test]
    async fn an_answer_over_tls_is_padded() {
        let (address, listener) = listening(DnsService::new().with_zones(zones()));
        let connector = tokio_rustls::TlsConnector::from(client_config(&[b"dot"]));
        let socket = TcpStream::connect(address).await.unwrap();
        let mut stream = connector.connect(server_name(), socket).await.unwrap();

        let mut query = query_bytes(0x4242, b"\x07example\x04test\x00");
        query[10..12].copy_from_slice(&1u16.to_be_bytes());
        query.extend_from_slice(&[0, 0, 41, 0x04, 0xd0, 0, 0, 0, 0, 0, 0]);
        write_message(&mut stream, &query).await.unwrap();
        let answer = tokio::time::timeout(Duration::from_secs(5), read_message(&mut stream))
            .await
            .expect("the TLS connection was answered")
            .unwrap();
        assert_eq!(answer.len(), 468);
        let answer = Message::parse(&answer).unwrap();
        assert_eq!(answer.answers.len(), 1, "the zone answered");
        let codes: Vec<u16> = answer
            .edns
            .iter()
            .flat_map(|edns| edns.options())
            .map(|(code, _)| code)
            .collect();
        assert_eq!(codes, [dns_proto::PADDING]);
        listener.abort();
    }

    /// Each reason of `dns_tls_handshake_failures_total` comes from the failure it names: a
    /// client that sends nothing is `timeout`, a plain DNS message is `protocol`, and a client
    /// that closes after half a ClientHello is `eof`.
    #[tokio::test(start_paused = true)]
    async fn a_failed_handshake_names_its_reason() {
        let (client, server) = tokio::io::duplex(64 * 1024);
        let silent = handshake(
            server,
            &served(),
            &Challenges::default(),
            "192.0.2.1".parse().unwrap(),
            tokio::time::Instant::now() + HANDSHAKE_TIMEOUT,
        )
        .await
        .map(drop);
        drop(client);
        assert_eq!(silent, Err(Failure::Timeout));

        let (mut client, server) = tokio::io::duplex(64 * 1024);
        let mut plain = 29u16.to_be_bytes().to_vec();
        plain.extend_from_slice(&query_bytes(0x4242, b"\x07example\x04test\x00"));
        client.write_all(&plain).await.unwrap();
        assert_eq!(
            handshake(
                server,
                &served(),
                &Challenges::default(),
                "192.0.2.1".parse().unwrap(),
                tokio::time::Instant::now() + HANDSHAKE_TIMEOUT
            )
            .await
            .map(drop),
            Err(Failure::Protocol)
        );

        // The first octets of a TLS record that announces a handshake, and then the end.
        let (mut client, server) = tokio::io::duplex(64 * 1024);
        client
            .write_all(&[0x16, 0x03, 0x01, 0x00, 0x40])
            .await
            .unwrap();
        drop(client);
        assert_eq!(
            handshake(
                server,
                &served(),
                &Challenges::default(),
                "192.0.2.1".parse().unwrap(),
                tokio::time::Instant::now() + HANDSHAKE_TIMEOUT
            )
            .await
            .map(drop),
            Err(Failure::Eof)
        );
    }

    /// DNS over TLS keeps its idle wait of 30 seconds whatever `tcp_idle_timeout_seconds` says,
    /// and takes the read and the write wait of the node.
    #[test]
    fn dot_keeps_its_idle_wait_and_takes_the_read_and_write_waits() {
        let node = crate::tcp::Waits {
            idle: Duration::from_secs(2),
            read: Duration::from_secs(3),
            write: Duration::from_secs(4),
        };
        assert_eq!(
            dot_waits(node),
            crate::tcp::Waits {
                idle: Duration::from_secs(30),
                read: Duration::from_secs(3),
                write: Duration::from_secs(4),
            }
        );
    }

    /// A client that opens the TCP connection and sends nothing is closed at the deadline. A slot
    /// it holds for longer is a slot anybody can take with a bare connect. The handshake keeps
    /// its own wait under waits of the node that are shorter than it.
    #[tokio::test(start_paused = true)]
    async fn a_client_that_sends_nothing_is_closed_at_the_handshake_deadline() {
        let short = crate::tcp::Waits {
            idle: Duration::from_secs(1),
            read: Duration::from_secs(1),
            write: Duration::from_secs(1),
        };
        for waits in [crate::tcp::Waits::DEFAULT, short] {
            closed_at_the_handshake_deadline(waits).await;
        }
    }

    /// The test above, under `waits`.
    async fn closed_at_the_handshake_deadline(waits: crate::tcp::Waits) {
        let service = DnsService::new().with_zones(zones());
        let client_address = crate::testing::peer("192.0.2.1:53535");
        let slots = Arc::new(Semaphore::new(1));
        let admission = Admission::new(
            service.admit_connection(client_address.ip()).unwrap(),
            Arc::clone(&slots).try_acquire_owned().unwrap(),
            "tls",
        );
        // In memory rather than a socket, so the paused clock decides the whole test.
        let (mut client, server) = tokio::io::duplex(64 * 1024);
        let start = tokio::time::Instant::now();
        let task = tokio::spawn(serve_handshake(
            server,
            admission,
            (client_address, "192.0.2.53:853".parse().unwrap(), false),
            service,
            (1232, waits, Transfers::Refused),
            (served(), Challenges::default()),
        ));

        let mut nothing = Vec::new();
        tokio::time::timeout(
            Duration::from_secs(60),
            tokio::io::AsyncReadExt::read_to_end(&mut client, &mut nothing),
        )
        .await
        .expect("the server closed the connection")
        .unwrap();
        assert!(nothing.is_empty(), "the server sent something unasked");
        assert_eq!(
            start.elapsed(),
            HANDSHAKE_TIMEOUT,
            "a silent client held its slot for another time"
        );
        task.await.unwrap();
        assert_eq!(slots.available_permits(), 1, "the slot came back");
    }

    /// A plain DNS message on the TLS port gets no DNS answer, whatever else it gets. RFC 7858
    /// section 3.1 forbids the answer, including after a failed handshake.
    #[tokio::test]
    async fn a_plain_query_on_the_tls_port_is_not_answered() {
        let (address, listener) = listening(DnsService::new().with_zones(zones()));
        let mut socket = TcpStream::connect(address).await.unwrap();
        write_message(
            &mut socket,
            &query_bytes(0x4321, b"\x07example\x04test\x00"),
        )
        .await
        .unwrap();

        let mut sent = Vec::new();
        tokio::time::timeout(
            Duration::from_secs(5),
            tokio::io::AsyncReadExt::read_to_end(&mut socket, &mut sent),
        )
        .await
        .expect("the server closed the connection")
        .unwrap();
        assert!(
            !sent.windows(2).any(|pair| pair == 0x4321u16.to_be_bytes()),
            "a plain query on the TLS port was answered"
        );
        // A TLS alert record, which is what a client that sent no ClientHello is owed.
        assert!(
            sent.is_empty() || sent[0] == 0x15,
            "the server sent something that is not a TLS alert"
        );
        listener.abort();
    }

    /// One TLS connection takes one client permit and one listener slot, and both come back when
    /// it ends. The handshake runs after they are taken, so a refused client costs none.
    #[tokio::test]
    async fn one_tls_connection_holds_one_permit_and_one_slot() {
        let service = DnsService::new();
        service.reload(
            tadoru_core::Revision::new(1),
            pipeline::Settings {
                zones: zones(),
                rates: tadoru_core::RateLimits::off().with_connections(1),
                ..pipeline::Settings::default()
            },
        );
        let client_address = crate::testing::peer("192.0.2.1:53535");
        let slots = Arc::new(Semaphore::new(2));
        let admission = Admission::new(
            service.admit_connection(client_address.ip()).unwrap(),
            Arc::clone(&slots).try_acquire_owned().unwrap(),
            "tls",
        );

        let (client, server) = tokio::io::duplex(64 * 1024);
        let task = tokio::spawn(serve_handshake(
            server,
            admission,
            (client_address, "192.0.2.53:853".parse().unwrap(), false),
            service.clone(),
            (1232, crate::tcp::Waits::DEFAULT, Transfers::Refused),
            (served(), Challenges::default()),
        ));
        let connector = tokio_rustls::TlsConnector::from(client_config(&[]));
        let mut stream = connector.connect(server_name(), client).await.unwrap();

        write_message(
            &mut stream,
            &query_bytes(0x5151, b"\x07example\x04test\x00"),
        )
        .await
        .unwrap();
        let answer = tokio::time::timeout(Duration::from_secs(5), read_message(&mut stream))
            .await
            .expect("the admitted connection was served")
            .unwrap();
        assert_eq!(Message::parse(&answer).unwrap().id, 0x5151);
        assert_eq!(slots.available_permits(), 1, "one slot is held");
        assert!(
            service.admit_connection(client_address.ip()).is_none(),
            "the client's one place is held"
        );

        drop(stream);
        tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .expect("the connection ended")
            .unwrap();
        assert_eq!(slots.available_permits(), 2, "the slot came back");
        assert!(
            service.admit_connection(client_address.ip()).is_some(),
            "the client's place came back"
        );
    }

    /// A client that offers another application protocol alone fails the handshake, and a client
    /// that offers none is served (RFC 7301 section 3.2).
    #[tokio::test]
    async fn a_client_that_offers_another_protocol_alone_is_refused() {
        let (address, listener) = listening(DnsService::new().with_zones(zones()));
        let connector = tokio_rustls::TlsConnector::from(client_config(&[b"h2"]));
        let socket = TcpStream::connect(address).await.unwrap();
        connector
            .connect(server_name(), socket)
            .await
            .expect_err("a client that speaks only HTTP/2 was served");

        let connector = tokio_rustls::TlsConnector::from(client_config(&[]));
        let socket = TcpStream::connect(address).await.unwrap();
        let mut stream = connector.connect(server_name(), socket).await.unwrap();
        write_message(
            &mut stream,
            &query_bytes(0x6161, b"\x07example\x04test\x00"),
        )
        .await
        .unwrap();
        let answer = tokio::time::timeout(Duration::from_secs(5), read_message(&mut stream))
            .await
            .expect("a client with no protocol list was served")
            .unwrap();
        assert_eq!(Message::parse(&answer).unwrap().id, 0x6161);
        assert_eq!(
            stream.get_ref().1.alpn_protocol(),
            None,
            "the server named a protocol the client did not offer"
        );
        listener.abort();
    }

    /// A second connection resumes the session of the first, which is what the store of sessions
    /// is for.
    /// Without it every query of a phone pays for a full handshake.
    #[tokio::test]
    async fn a_second_connection_resumes_the_session_of_the_first() {
        let (address, listener) = listening(DnsService::new().with_zones(zones()));
        // One configuration for both connections, because the client stores its ticket there.
        let connector = tokio_rustls::TlsConnector::from(client_config(&[b"dot"]));

        let socket = TcpStream::connect(address).await.unwrap();
        let mut first = connector.connect(server_name(), socket).await.unwrap();
        assert_eq!(
            first.get_ref().1.handshake_kind(),
            Some(rustls::HandshakeKind::Full),
            "the first connection resumed something"
        );
        // The ticket arrives with the first answer rather than with the handshake, so the client
        // has to read before it has one to send.
        write_message(&mut first, &query_bytes(0x7171, b"\x07example\x04test\x00"))
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(5), read_message(&mut first))
            .await
            .expect("the first connection was answered")
            .unwrap();
        drop(first);

        let socket = TcpStream::connect(address).await.unwrap();
        let second = connector.connect(server_name(), socket).await.unwrap();
        assert_eq!(
            second.get_ref().1.handshake_kind(),
            Some(rustls::HandshakeKind::Resumed),
            "the second connection paid for a full handshake"
        );
        listener.abort();
    }

    /// A resumption through the listener, which runs the callback and the step after the
    /// handshake, leaves one entry in the store, in the resumed part, and its ticket keeps the
    /// chain of the full handshake.
    #[tokio::test]
    async fn a_resumption_through_the_listener_keeps_the_chain_of_the_full_handshake() {
        let certificate = served();
        let sessions = Arc::clone(certificate.load_full().unwrap().sessions());
        let bound = bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let address = bound.address();
        let service = DnsService::new().with_zones(zones());
        let listener = tokio::spawn(async move {
            let _ = serve_bound(
                bound,
                certificate,
                Challenges::default(),
                service,
                1232,
                crate::testing::live_waits(crate::tcp::Waits::DEFAULT),
            )
            .await;
        });
        let connector = tokio_rustls::TlsConnector::from(client_config(&[b"dot"]));
        let mut kinds = Vec::new();
        let mut first = Vec::new();
        for _ in 0..2 {
            let socket = TcpStream::connect(address).await.unwrap();
            let mut stream = connector.connect(server_name(), socket).await.unwrap();
            kinds.push(stream.get_ref().1.handshake_kind());
            // The ticket arrives with the first answer, after the server stored it.
            write_message(
                &mut stream,
                &query_bytes(0x7171, b"\x07example\x04test\x00"),
            )
            .await
            .unwrap();
            tokio::time::timeout(Duration::from_secs(5), read_message(&mut stream))
                .await
                .expect("answered")
                .unwrap();
            if first.is_empty() {
                first = sessions.chains();
            }
        }
        assert_eq!(
            kinds,
            [
                Some(rustls::HandshakeKind::Full),
                Some(rustls::HandshakeKind::Resumed)
            ]
        );
        assert_eq!(first.len(), 1);
        assert_eq!(
            sessions.chains(),
            first,
            "the ticket of the resumption left its chain"
        );
        assert_eq!(
            sessions.resumed(),
            [true],
            "the ticket of the resumption is not resumed"
        );
        listener.abort();
    }

    /// The close sends close-notify and waits, rather than sending the FIN first. A client that
    /// closes first keeps the TIME-WAIT state, which RFC 7858 section 3.4 asks for.
    #[tokio::test]
    async fn the_close_waits_for_the_client_before_the_fin() {
        let (address, listener) = listening(DnsService::new().with_zones(zones()));
        let connector = tokio_rustls::TlsConnector::from(client_config(&[b"dot"]));
        let socket = TcpStream::connect(address).await.unwrap();
        let mut stream = connector.connect(server_name(), socket).await.unwrap();
        write_message(
            &mut stream,
            &query_bytes(0x8181, b"\x07example\x04test\x00"),
        )
        .await
        .unwrap();
        tokio::time::timeout(Duration::from_secs(5), read_message(&mut stream))
            .await
            .expect("the connection was answered")
            .unwrap();

        // close-notify without a FIN, which is what ends the server's read in order. The client
        // keeps its socket open, so the server has somebody to wait for.
        stream.get_mut().1.send_close_notify();
        stream.flush().await.unwrap();
        let mut after = [0u8; 16];
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(5), stream.read(&mut after))
                .await
                .expect("the server answered the close")
                .unwrap(),
            0,
            "the server sent data rather than close-notify"
        );

        let (mut socket, _) = stream.into_inner();
        let mut nothing = [0u8; 16];
        tokio::time::timeout(Duration::from_millis(200), socket.read(&mut nothing))
            .await
            .expect_err("the server sent its FIN before the client closed");

        // The client's FIN ends the wait, rather than the timer ending it. Review asked for the
        // upper bound: a test that holds the lower one alone passes with any timeout above it.
        let start = std::time::Instant::now();
        socket.shutdown().await.unwrap();
        let read = tokio::time::timeout(Duration::from_secs(5), socket.read(&mut nothing))
            .await
            .expect("the server closed after the client did")
            .unwrap();
        assert_eq!(read, 0, "the server sent data after its close-notify");
        assert!(
            start.elapsed() < CLOSE_TIMEOUT,
            "the server waited for the timer rather than for the client"
        );
        listener.abort();
    }

    /// A client that sends no FIN of its own is dropped when the second is over, and its slot
    /// comes back then. The slot is what the wait costs, so the wait has to end.
    ///
    /// A paused clock and a stream in memory, so the test holds the second rather than the
    /// machine's scheduling. An in-memory stream has no FIN to send, which is the client this
    /// case is about.
    #[tokio::test(start_paused = true)]
    async fn a_client_that_never_closes_is_dropped_after_a_second() {
        let service = DnsService::new().with_zones(zones());
        let client_address = crate::testing::peer("192.0.2.1:53535");
        let slots = Arc::new(Semaphore::new(1));
        let admission = Admission::new(
            service.admit_connection(client_address.ip()).unwrap(),
            Arc::clone(&slots).try_acquire_owned().unwrap(),
            "tls",
        );
        let (client, server) = tokio::io::duplex(64 * 1024);
        let task = tokio::spawn(serve_handshake(
            server,
            admission,
            (client_address, "192.0.2.53:853".parse().unwrap(), false),
            service,
            (1232, crate::tcp::Waits::DEFAULT, Transfers::Refused),
            (served(), Challenges::default()),
        ));
        let connector = tokio_rustls::TlsConnector::from(client_config(&[b"dot"]));
        let mut stream = connector.connect(server_name(), client).await.unwrap();

        // close-notify ends the server's read in order, so the close runs. The client then reads
        // nothing more and closes nothing, which is what the wait is for.
        stream.get_mut().1.send_close_notify();
        stream.flush().await.unwrap();
        let start = tokio::time::Instant::now();
        tokio::time::timeout(Duration::from_secs(60), task)
            .await
            .expect("the server dropped the connection")
            .unwrap();
        assert_eq!(
            start.elapsed(),
            CLOSE_TIMEOUT,
            "the close waited for another time"
        );
        assert_eq!(slots.available_permits(), 1, "the slot came back");
    }

    /// An answer reaches the client without a query behind it, even when the socket was full while
    /// it was written.
    ///
    /// A TLS stream takes the whole answer into its own buffer and writes what the socket accepts.
    /// Review found that the rest then waited for the next write, so the client saw its answer 30
    /// seconds later, at the close. The flush of the writer is what sends it.
    #[tokio::test]
    async fn an_answer_leaves_a_full_socket_without_a_second_query() {
        let service = DnsService::new().with_zones(zones());
        let client_address = crate::testing::peer("192.0.2.1:53535");
        let slots = Arc::new(Semaphore::new(1));
        let admission = Admission::new(
            service.admit_connection(client_address.ip()).unwrap(),
            Arc::clone(&slots).try_acquire_owned().unwrap(),
            "tls",
        );
        // Room for a handshake record and no more, so the answer does not fit in one write.
        let (client, server) = tokio::io::duplex(64);
        let task = tokio::spawn(serve_handshake(
            server,
            admission,
            (client_address, "192.0.2.53:853".parse().unwrap(), false),
            service,
            (1232, crate::tcp::Waits::DEFAULT, Transfers::Refused),
            (served(), Challenges::default()),
        ));
        let connector = tokio_rustls::TlsConnector::from(client_config(&[b"dot"]));
        let mut stream = connector.connect(server_name(), client).await.unwrap();

        write_message(
            &mut stream,
            &query_bytes(0x9191, b"\x07example\x04test\x00"),
        )
        .await
        .unwrap();
        let answer = tokio::time::timeout(Duration::from_secs(5), read_message(&mut stream))
            .await
            .expect("the answer waited for another write")
            .unwrap();
        assert_eq!(Message::parse(&answer).unwrap().id, 0x9191);
        task.abort();
    }
}
