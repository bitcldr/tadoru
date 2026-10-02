//! What the transport tests answer with.
//!
//! A transport test needs one name that answers without a socket to anywhere else. This server
//! holds no name until a zone gives it one, so the zone is here rather than in the pipeline
//! (`04-blocking-and-first-deploy/10-local-zone-lite.md`). The tests ask for `example.test`,
//! which is reserved for exactly this by RFC 6761.

#![allow(clippy::expect_used)]

use std::sync::{Arc, OnceLock};

use rustls::sign::CertifiedKey;

/// The one zone the transport tests ask for, compiled the way a generation compiles it.
pub(crate) fn zones() -> Arc<zone::Zones> {
    let read = zone::Zone::read(
        zone::ZoneId::new("example-test").expect("an id this fixture wrote"),
        dns_proto::Name::from_text("example.test.").expect("an apex this fixture wrote"),
        "$TTL 300\n\
         @  IN SOA ns.example.test. admin.example.test. ( 1 3600 600 604800 300 )\n\
         @  IN NS  ns.example.test.\n\
         @  IN A   127.0.0.1\n\
         ns IN A   127.0.0.1\n",
    )
    .expect("a zone this fixture wrote");
    // Upstream, so the set holds the one zone and the built-in served ones stay out of a
    // transport test. A transport test is about the socket rather than about which names exist.
    Arc::new(zone::Zones::new(vec![read], zone::Served::Upstream).expect("one zone is one name"))
}

/// One certificate for every test of an encrypted transport, made at test time.
///
/// rcgen rather than a file, because a private key in the repository trips a secret scanner,
/// and a transport test wants a real handshake rather than a real file. The certificate of
/// `ariadne/tests/fixtures/tls` holds the file rules instead.
struct Fixture {
    chain: Vec<rustls::pki_types::CertificateDer<'static>>,
    key: rustls::pki_types::PrivateKeyDer<'static>,
}

fn fixture() -> &'static Fixture {
    static MADE: OnceLock<Fixture> = OnceLock::new();
    MADE.get_or_init(|| {
        let key = rcgen::KeyPair::generate().expect("a key");
        let mut params = rcgen::CertificateParams::new(vec![String::from("example.test")])
            .expect("a name this fixture wrote");
        params.distinguished_name = rcgen::DistinguishedName::new();
        let certificate = params.self_signed(&key).expect("a certificate");
        Fixture {
            chain: vec![certificate.der().clone()],
            key: rustls::pki_types::PrivateKeyDer::Pkcs8(key.serialize_der().into()),
        }
    })
}

/// The fixture certificate and its key, as the binary hands them to a listener.
pub(crate) fn certified() -> CertifiedKey {
    let made = fixture();
    CertifiedKey::from_der(
        made.chain.clone(),
        made.key.clone_key(),
        &rustls::crypto::ring::default_provider(),
    )
    .expect("the fixture's key matches its certificate")
}

/// A client that trusts the fixture certificate and offers what the argument says.
///
/// The certificate is self-signed, so the leaf is the trust anchor as well.
pub(crate) fn client_config(alpn: &[&[u8]]) -> Arc<rustls::ClientConfig> {
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(fixture().chain[0].clone())
        .expect("the fixture certificate is a root");
    let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .expect("the default versions")
    .with_root_certificates(roots)
    .with_no_client_auth();
    config.alpn_protocols = alpn.iter().map(|name| name.to_vec()).collect();
    Arc::new(config)
}

/// The name the fixture certificate carries.
pub(crate) fn server_name() -> rustls::pki_types::ServerName<'static> {
    rustls::pki_types::ServerName::try_from("example.test").expect("a name")
}
