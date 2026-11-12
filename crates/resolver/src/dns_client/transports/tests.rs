//! The tests of the transports of the DNS client.

use std::sync::Arc;

use rustls::{ClientConfig, RootCertStore};

use super::*;

/// The DoQ client of the TLS clients of the forwarders is the client of quinn of the DNS client.
#[test]
fn the_tls_clients_give_a_quic_client() {
    let clients = TlsClients::new(RootCertStore::empty()).unwrap();
    let transports = Transports::new(SocketBudget::new(1)).with_tls(&clients);
    assert!(matches!(transports.doq(), Some(Ok(_))));
    assert!(Transports::new(SocketBudget::new(1)).doq().is_none());
}

/// A TLS client that quinn cannot take keeps the reason of quinn, so an attempt says it rather than
/// that the machine has no trust store (review DQ9-A-007). Here the provider lacks the cipher suite
/// of the Initial packets.
#[test]
fn a_tls_client_that_quinn_cannot_take_keeps_its_reason() {
    let mut provider = rustls::crypto::CryptoProvider::clone(&crate::crypto::tls_provider());
    provider
        .cipher_suites
        .retain(|suite| suite.suite() != rustls::CipherSuite::TLS13_AES_128_GCM_SHA256);
    let tls = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(RootCertStore::empty())
        .with_no_client_auth();
    let reason = quic_client(tls).err().unwrap();
    assert!(
        reason.starts_with("quinn cannot take the TLS client of DoQ: "),
        "{reason}"
    );
}
