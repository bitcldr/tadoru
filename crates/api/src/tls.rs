//! The TLS of the doors (`10-web-console/01-console-listener.md`, "TLS on the doors").
//!
//! The two TCP doors share one configuration, which the certificate of the node fills: TLS 1.3
//! alone with the `ring` provider (ADR-001, ADR-100), ALPN `h2` then `http/1.1`, tickets of their
//! own and no cache of sessions, no early data and no client certificate. A door reads the configuration
//! after the ClientHello arrives, so every handshake that starts after a change of certificate
//! meets the new one.
//!
//! This is the handshake of `server::tls` without the table of TLS-ALPN-01 challenges. `api` does
//! not depend on `server`, because `server` depends on `pipeline` and the API must never hold the
//! query path (`01-architecture.md`). The doors answer no challenge: a ClientHello that offers
//! `acme-tls/1` fails the handshake.

use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwapOption;
use rustls::ServerConfig;
use rustls::sign::CertifiedKey;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_rustls::LazyConfigAcceptor;
use tokio_rustls::server::TlsStream;

/// The application protocols of a door, in the order the server prefers them. A browser loads
/// many files of the console at once, and one HTTP/2 connection carries them all.
pub const ALPN: [&[u8]; 2] = [b"h2", b"http/1.1"];

/// The protocol of a TLS-ALPN-01 check (RFC 8737), which no door answers.
const ACME_TLS_ALPN: &[u8] = b"acme-tls/1";

/// How long the whole handshake may take, the ClientHello included, as on DoT.
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// The configuration that the doors serve, or nothing while the node has no certificate yet,
/// such as before ACME finished its first order. The binary fills it.
pub type Live = Arc<ArcSwapOption<ServerConfig>>;

/// The TLS configuration of the doors for `certified`.
///
/// TLS 1.3 alone (ADR-100). rustls ages no TLS 1.2 session and no TLS 1.2 ticket: its ticket key
/// turns only when a ticket is used, and a renewed ticket keeps the master secret, so a TLS 1.2
/// client could resume a session of any age, against RFC 9325 section 3.4. A TLS 1.3 ticket carries
/// its age, and a resumed connection derives new secrets. Found by review, twice.
///
/// Its ticketer is its own, so no ticket of a DNS listener resumes on a door, and no ticket of a
/// door resumes on a DNS listener. It keeps no cache of sessions, which TLS 1.3 with tickets does
/// not use.
/// The server name of the handshake is not read, because one certificate serves every name.
pub fn server_config(certified: CertifiedKey) -> Result<ServerConfig, rustls::Error> {
    // Named rather than taken from the process, because a provider another crate installed is not
    // the one ADR-001 names.
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut config = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(rustls::sign::SingleCertAndKey::from(certified)));
    config.alpn_protocols = ALPN.iter().map(|name| name.to_vec()).collect();
    config.ticketer = rustls::crypto::ring::Ticketer::new()?;
    config.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
    Ok(config)
}

/// The application protocol of a UDP door of the console (RFC 9114 section 3.1).
pub const QUIC_ALPN: &[u8] = b"h3";

/// Why the QUIC configuration of the UDP doors could not be built.
#[derive(Debug, thiserror::Error)]
pub enum QuicConfigError {
    /// rustls refused the configuration.
    #[error("{0}")]
    Tls(#[from] rustls::Error),
    /// The provider has no cipher suite for the initial packets of QUIC.
    #[error("{0}")]
    NoInitialSuite(#[from] quinn::crypto::rustls::NoInitialCipherSuite),
}

/// The TLS configuration of the UDP doors of `console_listen` for `certified`, in the form quinn
/// takes (`11-console-parity/07-web-service.md`, "HTTP/3 for the console", ADR-345 point 3).
///
/// TLS 1.3 alone, which QUIC always is, ALPN `h3` alone, and no client certificate. Its ticketer
/// is its own, made with each build, and every UDP door of the build shares it. So a ticket of
/// DoQ, of DoH3 or of a TCP door opens nothing here, and a new certificate voids every ticket of
/// the old one (decision 348). No store of sessions and no early data: rustls takes 0-RTT only
/// for a session that it stored, and only with `max_early_data_size` above 0, so both hold it off.
/// A request in 0-RTT data could run twice (RFC 9001 section 4.6).
pub fn quic_config(
    certified: CertifiedKey,
) -> Result<Arc<quinn::crypto::rustls::QuicServerConfig>, QuicConfigError> {
    let config = quic_tls(certified)?;
    Ok(Arc::new(quinn::crypto::rustls::QuicServerConfig::try_from(
        Arc::new(config),
    )?))
}

/// The rustls half of [`quic_config`], which a test reads.
pub(crate) fn quic_tls(certified: CertifiedKey) -> Result<ServerConfig, rustls::Error> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut config = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(rustls::sign::SingleCertAndKey::from(certified)));
    config.alpn_protocols = vec![QUIC_ALPN.to_vec()];
    config.ticketer = rustls::crypto::ring::Ticketer::new()?;
    config.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
    config.max_early_data_size = 0;
    Ok(config)
}

/// Why a handshake of a door did not finish, as the label of its count.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Failure {
    /// The handshake ran past [`HANDSHAKE_TIMEOUT`].
    Timeout,
    /// The slot was empty, so the connection closed after its ClientHello.
    NoCertificate,
    /// The ClientHello offered `acme-tls/1`, a check that no door answers.
    Challenge,
    /// The client went away before the handshake finished.
    Eof,
    /// Anything else of TLS, such as a client that offers only other application protocols.
    Protocol,
}

impl Failure {
    /// The label of the reason, for the count of failed handshakes.
    pub fn reason(self) -> &'static str {
        match self {
            Self::Timeout => "timeout",
            Self::NoCertificate => "no_certificate",
            Self::Challenge => "challenge",
            Self::Eof => "eof",
            Self::Protocol => "protocol",
        }
    }

    fn of(error: &std::io::Error) -> Self {
        match error.kind() {
            std::io::ErrorKind::UnexpectedEof
            | std::io::ErrorKind::ConnectionReset
            | std::io::ErrorKind::ConnectionAborted
            | std::io::ErrorKind::BrokenPipe => Self::Eof,
            _ => Self::Protocol,
        }
    }
}

/// Run the handshake of a door on `stream`, with the configuration that `live` holds when the
/// ClientHello arrives, by `deadline`.
///
/// One deadline for both halves, so a client that sends its ClientHello slowly does not get the
/// rest of the handshake for free. A client that offers no application protocol is served with
/// none named, and the HTTP layer of the door chooses. One that offers only others fails the
/// handshake (RFC 7301 section 3.2).
pub async fn handshake<S>(
    stream: S,
    live: &Live,
    deadline: tokio::time::Instant,
) -> Result<TlsStream<S>, Failure>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let acceptor = LazyConfigAcceptor::new(rustls::server::Acceptor::default(), stream);
    tokio::pin!(acceptor);
    let started = match tokio::time::timeout_at(deadline, acceptor.as_mut()).await {
        Ok(Ok(started)) => started,
        Ok(Err(error)) => return Err(Failure::of(&error)),
        Err(_) => return Err(Failure::Timeout),
    };
    let offers_challenge = started
        .client_hello()
        .alpn()
        .is_some_and(|mut offered| offered.any(|name| name == ACME_TLS_ALPN));
    if offers_challenge {
        return Err(Failure::Challenge);
    }
    // An empty slot closes the connection after the ClientHello, with no handshake.
    let configuration = live.load_full().ok_or(Failure::NoCertificate)?;
    match tokio::time::timeout_at(deadline, started.into_stream(configuration)).await {
        Ok(Ok(handshaken)) => Ok(handshaken),
        Ok(Err(error)) => Err(Failure::of(&error)),
        Err(_) => Err(Failure::Timeout),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};

    /// A self-signed certificate for `console.example.test`, as the slot and as the root a client
    /// trusts.
    fn certificate() -> (CertifiedKey, CertificateDer<'static>) {
        let key = rcgen::KeyPair::generate().unwrap();
        let params =
            rcgen::CertificateParams::new(vec!["console.example.test".to_owned()]).unwrap();
        let certificate = params.self_signed(&key).unwrap();
        let der = certificate.der().clone();
        let provider = rustls::crypto::ring::default_provider();
        let signing = provider
            .key_provider
            .load_private_key(PrivateKeyDer::Pkcs8(key.serialize_der().into()))
            .unwrap();
        (CertifiedKey::new(vec![der.clone()], signing), der)
    }

    fn live(certified: CertifiedKey) -> Live {
        Arc::new(ArcSwapOption::from_pointee(
            server_config(certified).unwrap(),
        ))
    }

    /// The handshake of a client that offers `alpn`, and what the server negotiated.
    async fn shake(
        live: &Live,
        root: &CertificateDer<'static>,
        alpn: &[&[u8]],
    ) -> (Result<Option<Vec<u8>>, Failure>, bool) {
        let mut roots = rustls::RootCertStore::empty();
        roots.add(root.clone()).unwrap();
        let mut client = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_protocol_versions(rustls::DEFAULT_VERSIONS)
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
        client.alpn_protocols = alpn.iter().map(|name| name.to_vec()).collect();
        let connector = tokio_rustls::TlsConnector::from(Arc::new(client));
        let (near, far) = tokio::io::duplex(1 << 16);
        let name = ServerName::try_from("console.example.test").unwrap();
        let deadline = tokio::time::Instant::now() + HANDSHAKE_TIMEOUT;
        let (served, connected) = tokio::join!(
            handshake(far, live, deadline),
            connector.connect(name, near)
        );
        let served = served.map(|stream| stream.get_ref().1.alpn_protocol().map(<[u8]>::to_vec));
        (served, connected.is_ok())
    }

    /// A client that offers `h2` gets HTTP/2, one that offers no protocol negotiates none, and the
    /// HTTP layer of the door serves it HTTP/1.1, and one that offers `http/1.1` alone gets that.
    #[tokio::test]
    async fn the_alpn_picks_http2_and_falls_back_to_http1() {
        let (certified, root) = certificate();
        let live = live(certified);
        assert_eq!(
            shake(&live, &root, &[b"h2", b"http/1.1"]).await,
            (Ok(Some(b"h2".to_vec())), true)
        );
        assert_eq!(shake(&live, &root, &[]).await, (Ok(None), true));
        assert_eq!(
            shake(&live, &root, &[b"http/1.1"]).await,
            (Ok(Some(b"http/1.1".to_vec())), true)
        );
    }

    /// A client that offers only `dot` fails the handshake, and so does one that offers
    /// `acme-tls/1`, alone or beside `h2`: no door answers a TLS-ALPN-01 check.
    #[tokio::test]
    async fn other_protocols_and_the_challenge_fail_the_handshake() {
        let (certified, root) = certificate();
        let live = live(certified);
        let (served, connected) = shake(&live, &root, &[b"dot"]).await;
        assert_eq!(served, Err(Failure::Protocol));
        assert!(!connected);
        for offer in [&[b"acme-tls/1".as_slice()][..], &[b"h2", b"acme-tls/1"]] {
            let (served, connected) = shake(&live, &root, offer).await;
            assert_eq!(served, Err(Failure::Challenge), "{offer:?}");
            assert!(!connected);
        }
    }

    /// An empty slot closes the connection after the ClientHello, and a certificate stored in the
    /// slot serves the next handshake.
    #[tokio::test]
    async fn an_empty_slot_refuses_and_a_filled_one_serves_the_next_handshake() {
        let (certified, root) = certificate();
        let live: Live = Arc::default();
        let (served, connected) = shake(&live, &root, &[b"h2"]).await;
        assert_eq!(served, Err(Failure::NoCertificate));
        assert!(!connected);
        live.store(Some(Arc::new(server_config(certified).unwrap())));
        assert_eq!(
            shake(&live, &root, &[b"h2"]).await,
            (Ok(Some(b"h2".to_vec())), true)
        );
    }

    /// A ClientHello that never comes ends at the deadline.
    #[tokio::test(start_paused = true)]
    async fn a_silent_client_times_out() {
        let (certified, _) = certificate();
        let live = live(certified);
        let (_near, far) = tokio::io::duplex(1 << 16);
        let start = tokio::time::Instant::now();
        assert_eq!(
            handshake(far, &live, start + HANDSHAKE_TIMEOUT).await.err(),
            Some(Failure::Timeout)
        );
        assert_eq!(start.elapsed(), HANDSHAKE_TIMEOUT);
    }

    /// A client that resumes, with its own store of tickets: a full handshake, then the ticket
    /// that the server sent read off the stream.
    fn client(root: &CertificateDer<'static>) -> Arc<rustls::ClientConfig> {
        let mut roots = rustls::RootCertStore::empty();
        roots.add(root.clone()).unwrap();
        Arc::new(
            rustls::ClientConfig::builder_with_provider(Arc::new(
                rustls::crypto::ring::default_provider(),
            ))
            .with_protocol_versions(rustls::DEFAULT_VERSIONS)
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth(),
        )
    }

    /// Connect `client` to `live`, let the server send its tickets, read them, and say what kind
    /// of handshake the server made.
    async fn connect(live: &Live, client: &Arc<rustls::ClientConfig>) -> rustls::HandshakeKind {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let connector = tokio_rustls::TlsConnector::from(Arc::clone(client));
        let (near, far) = tokio::io::duplex(1 << 16);
        let name = ServerName::try_from("console.example.test").unwrap();
        let deadline = tokio::time::Instant::now() + HANDSHAKE_TIMEOUT;
        let (served, connected) = tokio::join!(
            handshake(far, live, deadline),
            connector.connect(name, near)
        );
        let mut served = served.unwrap();
        let mut connected = connected.unwrap();
        let kind = served.get_ref().1.handshake_kind().unwrap();
        served.write_all(b"x").await.unwrap();
        served.shutdown().await.unwrap();
        let mut read = Vec::new();
        let _ = connected.read_to_end(&mut read).await;
        kind
    }

    /// A ticket resumes on the configuration that issued it, and on no other: two doors, or a door
    /// and a DNS listener, never share the keys of their tickets.
    #[tokio::test]
    async fn a_ticket_resumes_on_its_own_configuration_alone() {
        let (certified, root) = certificate();
        let one = live(certified.clone());
        let other = live(certified);
        let client = client(&root);
        assert_eq!(connect(&one, &client).await, rustls::HandshakeKind::Full);
        assert_eq!(
            connect(&one, &client).await,
            rustls::HandshakeKind::Resumed,
            "the control: the issuer resumes its own ticket"
        );
        assert_eq!(
            connect(&other, &client).await,
            rustls::HandshakeKind::Full,
            "a ticket of one configuration resumed on another"
        );
    }

    /// A client that speaks TLS 1.2 alone fails the handshake (ADR-100).
    #[tokio::test]
    async fn a_client_of_tls12_alone_fails_the_handshake() {
        let (certified, root) = certificate();
        let live = live(certified);
        let mut roots = rustls::RootCertStore::empty();
        roots.add(root).unwrap();
        let client = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS12])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
        let connector = tokio_rustls::TlsConnector::from(Arc::new(client));
        let (near, far) = tokio::io::duplex(1 << 16);
        let name = ServerName::try_from("console.example.test").unwrap();
        let deadline = tokio::time::Instant::now() + HANDSHAKE_TIMEOUT;
        let (served, connected) = tokio::join!(
            handshake(far, &live, deadline),
            connector.connect(name, near)
        );
        assert_eq!(served.err(), Some(Failure::Protocol));
        assert!(connected.is_err());
    }

    /// No early data, and no cache of sessions to resume by id.
    #[test]
    fn a_door_takes_no_early_data_and_keeps_no_sessions() {
        let (certified, _) = certificate();
        let config = server_config(certified).unwrap();
        assert_eq!(config.max_early_data_size, 0);
        assert!(!config.session_storage.can_cache());
    }

    /// The configuration of the UDP doors keeps both protections of 0-RTT: no early data, and no
    /// store of sessions, for which alone rustls takes early data. TLS 1.3 alone and `h3` alone.
    /// Break: `max_early_data_size = u32::MAX`, or a store that caches, each fails this alone
    /// (review HD-P-006).
    #[test]
    fn a_udp_door_takes_no_early_data_and_keeps_no_sessions() {
        let (certified, _) = certificate();
        let config = quic_tls(certified.clone()).unwrap();
        assert_eq!(config.max_early_data_size, 0);
        assert!(!config.session_storage.can_cache());
        assert!(config.ticketer.enabled());
        assert_eq!(config.alpn_protocols, vec![b"h3".to_vec()]);
        assert!(quic_config(certified).is_ok());
    }

    /// A ClientHello that arrives, and then nothing, ends at the one deadline of the handshake,
    /// not at a second one that its arrival started.
    #[tokio::test(start_paused = true)]
    async fn the_two_halves_share_one_deadline() {
        use tokio::io::AsyncWriteExt;
        let (certified, root) = certificate();
        let live = live(certified);
        let (mut near, far) = tokio::io::duplex(1 << 16);
        let mut hello = rustls::ClientConnection::new(
            client(&root),
            ServerName::try_from("console.example.test").unwrap(),
        )
        .unwrap();
        let mut bytes = Vec::new();
        hello.write_tls(&mut bytes).unwrap();
        let start = tokio::time::Instant::now();
        let deadline = start + HANDSHAKE_TIMEOUT;
        let serving = handshake(far, &live, deadline);
        tokio::pin!(serving);
        // Half the time passes before the ClientHello arrives.
        tokio::select! {
            _ = &mut serving => panic!("the handshake ended before the ClientHello"),
            () = tokio::time::sleep(HANDSHAKE_TIMEOUT / 2) => {}
        }
        near.write_all(&bytes).await.unwrap();
        assert_eq!(serving.await.err(), Some(Failure::Timeout));
        assert_eq!(start.elapsed(), HANDSHAKE_TIMEOUT);
    }

    /// A client that goes away halfway through its ClientHello is counted as gone, not as a
    /// failure of TLS.
    #[tokio::test]
    async fn a_client_that_goes_away_is_eof() {
        use tokio::io::AsyncWriteExt;
        let (certified, _) = certificate();
        let live = live(certified);
        let (mut near, far) = tokio::io::duplex(1 << 16);
        near.write_all(&[0x16, 0x03, 0x01, 0x00, 0x40])
            .await
            .unwrap();
        drop(near);
        let deadline = tokio::time::Instant::now() + HANDSHAKE_TIMEOUT;
        assert_eq!(
            handshake(far, &live, deadline).await.err(),
            Some(Failure::Eof)
        );
    }
}
