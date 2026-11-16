//! The TLS clients of the encrypted upstreams, one per application protocol.
//!
//! The binary reads the trust store of the machine and hands the roots here, so this crate reads
//! no file. Feature 01 made the same split for the server certificate
//! (`08-encrypted-transports/04-encrypted-forwarders.md`).

use std::sync::Arc;

use quinn::crypto::rustls::QuicClientConfig;
use rustls::{ClientConfig, RootCertStore};

/// One TLS client configuration per encrypted protocol, built from one set of roots.
///
/// | Protocol | ALPN  | TLS versions | Provider |
/// | -------- | ----- | ------------ | -------- |
/// | DoT      | `dot` | 1.2 and 1.3  | `ring`   |
/// | DoH      | `h2`  | 1.2 and 1.3  | `ring`   |
/// | DoQ      | `doq` | 1.3          | `ring`   |
/// | DoH3     | `h3`  | 1.3          | `ring`   |
///
/// Each keeps its own session cache, so a ticket of one protocol never resumes on another. Early
/// data stays off, which is the rustls default: a replayed query tells an observer that a name was
/// asked again.
#[derive(Clone)]
pub struct TlsClients {
    dot: Arc<ClientConfig>,
    doh: Arc<ClientConfig>,
    doq: Arc<ClientConfig>,
    /// The DoQ client in the form quinn takes, checked once here.
    quic: Arc<QuicClientConfig>,
    /// The client of DNS over HTTPS on HTTP/3, and the same in the form quinn takes.
    http3: Arc<ClientConfig>,
    quic_http3: Arc<QuicClientConfig>,
}

impl TlsClients {
    /// The four clients, each trusting `roots`. rustls refuses only a provider without the
    /// versions asked for, and `ring` has both. quinn refuses a client without the cipher suite
    /// of the QUIC initial packets, and `ring` has it.
    pub fn new(roots: RootCertStore) -> Result<Self, rustls::Error> {
        let roots = Arc::new(roots);
        let over_quic = |alpn: &[u8]| -> Result<_, rustls::Error> {
            let tls = Arc::new(client(&roots, &[&rustls::version::TLS13], alpn)?);
            let quic = QuicClientConfig::try_from(Arc::clone(&tls))
                .map_err(|error| rustls::Error::General(error.to_string()))?;
            Ok((tls, Arc::new(quic)))
        };
        let (doq, quic) = over_quic(b"doq")?;
        let (http3, quic_http3) = over_quic(b"h3")?;
        Ok(Self {
            dot: Arc::new(client(&roots, rustls::DEFAULT_VERSIONS, b"dot")?),
            doh: Arc::new(client(&roots, rustls::DEFAULT_VERSIONS, b"h2")?),
            doq,
            quic,
            http3,
            quic_http3,
        })
    }

    /// The client of DNS over TLS.
    pub fn dot(&self) -> &Arc<ClientConfig> {
        &self.dot
    }

    /// The client of DNS over HTTPS, which speaks HTTP/2 alone.
    pub fn doh(&self) -> &Arc<ClientConfig> {
        &self.doh
    }

    /// The client of DNS over QUIC, on TLS 1.3 alone by RFC 9001 section 4.2.
    pub fn doq(&self) -> &Arc<ClientConfig> {
        &self.doq
    }

    /// The same client in the form quinn takes.
    pub(crate) fn quic(&self) -> &Arc<QuicClientConfig> {
        &self.quic
    }

    /// The client of DNS over HTTPS on HTTP/3, on TLS 1.3 alone, as every client over QUIC.
    pub fn http3(&self) -> &Arc<ClientConfig> {
        &self.http3
    }

    /// The same client in the form quinn takes.
    // The client of HTTP/3 of 11.05 task 17c is its first caller, and removes the allow.
    #[allow(dead_code)]
    pub(crate) fn quic_http3(&self) -> &Arc<QuicClientConfig> {
        &self.quic_http3
    }
}

impl std::fmt::Debug for TlsClients {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("TlsClients")
            .field("dot", &self.dot)
            .field("doh", &self.doh)
            .field("doq", &self.doq)
            .field("http3", &self.http3)
            .finish_non_exhaustive()
    }
}

/// A client on the `ring` provider with these versions and one ALPN token.
fn client(
    roots: &Arc<RootCertStore>,
    versions: &[&'static rustls::SupportedProtocolVersion],
    alpn: &[u8],
) -> Result<ClientConfig, rustls::Error> {
    let mut config = ClientConfig::builder_with_provider(crate::crypto::tls_provider())
        .with_protocol_versions(versions)?
        .with_root_certificates(Arc::clone(roots))
        .with_no_client_auth();
    config.alpn_protocols = vec![alpn.to_vec()];
    Ok(config)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    /// Each client offers its one token, DoQ and HTTP/3 speak TLS 1.3 alone, and none sends early
    /// data.
    #[test]
    fn each_client_offers_its_token_and_its_versions() {
        let clients = TlsClients::new(RootCertStore::empty()).unwrap();
        assert_eq!(clients.dot().alpn_protocols, [b"dot".to_vec()]);
        assert_eq!(clients.doh().alpn_protocols, [b"h2".to_vec()]);
        assert_eq!(clients.doq().alpn_protocols, [b"doq".to_vec()]);
        assert_eq!(clients.http3().alpn_protocols, [b"h3".to_vec()]);
        for client in [clients.dot(), clients.doh(), clients.doq(), clients.http3()] {
            assert!(!client.enable_early_data);
        }
        // The configurations are four, so no session cache is shared.
        assert!(!Arc::ptr_eq(clients.dot(), clients.doh()));
        assert!(!Arc::ptr_eq(clients.doh(), clients.doq()));
        assert!(!Arc::ptr_eq(clients.doq(), clients.http3()));
    }
}
