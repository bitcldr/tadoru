//! The QUIC endpoint of DNS over QUIC and DNS over HTTP/3.
//!
//! QUIC runs over UDP and carries TLS 1.3 inside its own handshake. One endpoint is one UDP
//! socket, and it serves one protocol: `doq` or `h3`, by the ALPN token its TLS configuration
//! offers. The two protocols share the rest of the configuration, which [`Tuning`] holds.
//!
//! This module builds that configuration and installs a new one on a running endpoint. A change
//! of certificate rebuilds it, as it rebuilds the configurations of DoT and DoH. See
//! `docs/08-encrypted-transports/03-doq.md`.

use std::sync::Arc;
use std::time::Duration;

use quinn::crypto::rustls::{NoInitialCipherSuite, QuicServerConfig};
use rustls::sign::CertifiedKey;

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
pub fn tls_config(
    certified: CertifiedKey,
    protocol: Protocol,
) -> Result<rustls::ServerConfig, rustls::Error> {
    let config = crate::tls::config_of_versions(
        certified,
        vec![protocol.alpn().to_vec()],
        &[&rustls::version::TLS13],
    )?;
    debug_assert_eq!(config.max_early_data_size, 0, "early data stays off");
    Ok(config)
}

/// The TLS configuration of [`tls_config`] in the form quinn takes. The conversion checks that
/// the provider has the cipher suite of the QUIC initial packets.
pub fn crypto(
    certified: CertifiedKey,
    protocol: Protocol,
) -> Result<Arc<QuicServerConfig>, ConfigError> {
    let tls = tls_config(certified, protocol).map_err(ConfigError::Tls)?;
    QuicServerConfig::try_from(Arc::new(tls))
        .map(Arc::new)
        .map_err(ConfigError::NoInitialSuite)
}

/// The quinn configuration of an endpoint: the TLS of `crypto`, and the limits of `tuning` and of
/// `protocol`.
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
        .max_concurrent_uni_streams(quinn::VarInt::from_u32(protocol.unidirectional_streams()));
    let mut config = quinn::ServerConfig::with_crypto(crypto);
    config
        .transport_config(Arc::new(transport))
        .max_incoming(usize::try_from(tuning.backlog).unwrap_or(usize::MAX));
    config
}

/// One running endpoint, with the configuration it started on.
///
/// A change of certificate builds a new TLS configuration, and [`Live::install`] puts it on the
/// endpoint. quinn holds the configuration inside the endpoint, so this is the QUIC form of the
/// pointer swap that `tls::Live` does for DoT and DoH.
#[derive(Clone)]
pub struct Live {
    endpoint: quinn::Endpoint,
    protocol: Protocol,
    /// The configuration of [`server_config`] that the endpoint started on. An install replaces
    /// its TLS part alone, so the limits stay and so does the key of the address token of a Retry.
    /// A new key voids every token a client holds, and that client then proves its address again.
    config: quinn::ServerConfig,
}

impl Live {
    /// The endpoint, the protocol it serves, and the configuration it started on.
    pub fn new(endpoint: quinn::Endpoint, protocol: Protocol, config: quinn::ServerConfig) -> Self {
        Self {
            endpoint,
            protocol,
            config,
        }
    }

    /// The protocol the endpoint serves, which picks the TLS configuration to install.
    pub fn protocol(&self) -> Protocol {
        self.protocol
    }

    /// Serve `crypto` on every handshake that starts after this returns. A connection that is
    /// open keeps the certificate it has. `set_server_config` does not wait, by the quinn 0.11
    /// source, so the caller can hold a lock across this.
    pub fn install(&self, crypto: Arc<QuicServerConfig>) {
        let mut config = self.config.clone();
        config.crypto = crypto;
        self.endpoint.set_server_config(Some(config));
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
        let tls = testing::client_trusting(root, &[protocol.alpn()]);
        let quic = quinn::crypto::rustls::QuicClientConfig::try_from(tls).unwrap();
        let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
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
        let endpoint =
            quinn::Endpoint::server(config.clone(), "127.0.0.1:0".parse().unwrap()).unwrap();
        let address = endpoint.local_addr().unwrap();
        // The server accepts each attempt, so a handshake runs.
        let accepting = endpoint.clone();
        tokio::spawn(async move {
            while let Some(incoming) = accepting.accept().await {
                tokio::spawn(async move {
                    if let Ok(connection) = incoming.await {
                        connection.closed().await;
                    }
                });
            }
        });

        assert!(connects(first_root.clone(), address).await);
        assert!(!connects(second_root.clone(), address).await);

        let live = Live::new(endpoint.clone(), Protocol::Doq, config);
        live.install(crypto(second, live.protocol()).unwrap());

        assert!(connects(second_root, address).await);
        assert!(!connects(first_root, address).await);
        endpoint.close(quinn::VarInt::from_u32(0), b"");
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
}
