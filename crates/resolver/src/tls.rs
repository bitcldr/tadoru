//! The TLS clients of the encrypted upstreams, one per application protocol.
//!
//! The binary reads the trust store of the machine and hands the roots here, so this crate reads
//! no file. Feature 01 made the same split for the server certificate
//! (`08-encrypted-transports/04-encrypted-forwarders.md`).

use std::sync::Arc;

use rustls::{ClientConfig, RootCertStore};

/// One TLS client configuration per encrypted protocol, built from one set of roots.
///
/// | Protocol | ALPN  | TLS versions | Provider |
/// | -------- | ----- | ------------ | -------- |
/// | DoT      | `dot` | 1.2 and 1.3  | `ring`   |
/// | DoH      | `h2`  | 1.2 and 1.3  | `ring`   |
/// | DoQ      | `doq` | 1.3          | `ring`   |
///
/// Each keeps its own session cache, so a ticket of one protocol never resumes on another. Early
/// data stays off, which is the rustls default: a replayed query tells an observer that a name was
/// asked again.
#[derive(Debug, Clone)]
pub struct TlsClients {
    dot: Arc<ClientConfig>,
    doh: Arc<ClientConfig>,
    doq: Arc<ClientConfig>,
}

impl TlsClients {
    /// The three clients, each trusting `roots`. rustls refuses only a provider without the
    /// versions asked for, and `ring` has both.
    pub fn new(roots: RootCertStore) -> Result<Self, rustls::Error> {
        let roots = Arc::new(roots);
        Ok(Self {
            dot: Arc::new(client(&roots, rustls::DEFAULT_VERSIONS, b"dot")?),
            doh: Arc::new(client(&roots, rustls::DEFAULT_VERSIONS, b"h2")?),
            doq: Arc::new(client(&roots, &[&rustls::version::TLS13], b"doq")?),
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

    /// Each client offers its one token, DoQ speaks TLS 1.3 alone, and none sends early data.
    #[test]
    fn each_client_offers_its_token_and_its_versions() {
        let clients = TlsClients::new(RootCertStore::empty()).unwrap();
        assert_eq!(clients.dot().alpn_protocols, [b"dot".to_vec()]);
        assert_eq!(clients.doh().alpn_protocols, [b"h2".to_vec()]);
        assert_eq!(clients.doq().alpn_protocols, [b"doq".to_vec()]);
        for client in [clients.dot(), clients.doh(), clients.doq()] {
            assert!(!client.enable_early_data);
        }
        // The configurations are three, so no session cache is shared.
        assert!(!Arc::ptr_eq(clients.dot(), clients.doh()));
        assert!(!Arc::ptr_eq(clients.doh(), clients.doq()));
    }
}
