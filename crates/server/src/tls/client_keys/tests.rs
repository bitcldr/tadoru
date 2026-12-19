//! The tests of the verifier of client certificates and of the pin of a session, in memory: a DoT
//! handshake through [`Config::handshake`] as the listener runs it, and a DoQ handshake through
//! the configuration of a connection of [`crate::quic::Crypto`], with the real ticket keys.

use std::sync::Arc;

use base64::Engine as _;
use rustls::pki_types::CertificateDer;
use rustls::{ClientConfig, ConnectionCommon, HandshakeKind, ServerConnection, SignatureScheme};

use super::*;
use crate::quic::{Protocol, TicketKeys};
use crate::testing::{Identity, Showing, Tickets, another_certified, client_showing, server_name};
use crate::tls::{ClientOffer, Config, server_config, session_of};

const TLS12: &[&rustls::SupportedProtocolVersion] = &[&rustls::version::TLS12];
const TLS13: &[&rustls::SupportedProtocolVersion] = &[&rustls::version::TLS13];

/// A certificate made once with `openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256`,
/// in base64 of its DER. A certificate is public, and no key goes with it.
const FIXED: &str = concat!(
    "MIIBfjCCASWgAwIBAgIUOYjXFxQEzW3Y6yBRONHAFvx9OaAwCgYIKoZIzj0EAwIwFTETMBEGA1UEAwwKcGluIHZl",
    "Y3RvcjAeFw0yNjEyMTkwMjE1MDJaFw0zNjEyMTYwMjE1MDJaMBUxEzARBgNVBAMMCnBpbiB2ZWN0b3IwWTATBgcq",
    "hkjOPQIBBggqhkjOPQMBBwNCAASQfGuAPFZxmJpYfVSCHrAX8rmzD4Bkv4YwuZmwnY+nprbLbSMHo7WKE8xuBe3e",
    "k1J4c4eCthZOxqaHleDL0eQ1o1MwUTAdBgNVHQ4EFgQUpfowVrZC/3slBs6N9o/cVs2JR7IwHwYDVR0jBBgwFoAU",
    "pfowVrZC/3slBs6N9o/cVs2JR7IwDwYDVR0TAQH/BAUwAwEB/zAKBggqhkjOPQQDAgNHADBEAiAGDO2Eg3chdY8V",
    "frK9K/27apoPGgosUDqUVYYUd6vkKQIgOrJhEvEg8dYtMNrngnZLxMg8gg2ayv5Qw8rXyosJJT8=",
);

/// The pin of [`FIXED`], from `openssl x509 -pubkey -noout | openssl pkey -pubin -outform der |
/// openssl dgst -sha256 -binary | base64`.
const FIXED_PIN: &str = "F7zER45wdhj8o1o9eTAbUyzqyMfS4QXZKF3QiOSpNPY=";

/// Move what `from` has to send into `to`, where `to` has not failed yet, and keep the first error
/// of `to`. Whether anything moved.
fn carry<A, B>(
    from: &mut ConnectionCommon<A>,
    to: &mut ConnectionCommon<B>,
    failed: &mut Option<rustls::Error>,
) -> bool {
    let mut wire = Vec::new();
    while from.wants_write() {
        from.write_tls(&mut wire).unwrap();
    }
    let mut rest = &wire[..];
    while failed.is_none() && !rest.is_empty() {
        to.read_tls(&mut rest).unwrap();
        if let Err(error) = to.process_new_packets() {
            *failed = Some(error);
        }
    }
    !wire.is_empty()
}

/// One DoT handshake in memory, as the listener runs it.
struct Dot {
    server: ServerConnection,
    /// The error of the server, where it refused the handshake.
    server_failed: Option<rustls::Error>,
    /// The error of the client: the alert of the server, where it refused.
    client_failed: Option<rustls::Error>,
}

impl Dot {
    /// The handshake of `client` with `served`, run until neither side has more to send, so a TLS
    /// 1.3 ticket reaches the client.
    fn run(served: &Config, client: &Arc<ClientConfig>) -> Self {
        let (config, view) = served.handshake("192.0.2.1".parse().unwrap());
        let mut server = ServerConnection::new(config).unwrap();
        view.mark(&mut server);
        let mut client = rustls::ClientConnection::new(Arc::clone(client), server_name()).unwrap();
        let (mut server_failed, mut client_failed) = (None, None);
        while carry(&mut client, &mut server, &mut server_failed)
            | carry(&mut server, &mut client, &mut client_failed)
        {}
        if server_failed.is_none() {
            assert!(!server.is_handshaking(), "the handshake did not end");
            view.finish(&server);
        }
        Self {
            server,
            server_failed,
            client_failed,
        }
    }

    /// The pin of the session, which must have ended its handshake.
    fn pin(&self) -> Option<dns_proto::KeyPin> {
        assert_eq!(self.server_failed, None);
        session_of(&self.server).unwrap().client_key
    }
}

/// One QUIC handshake in memory, on the configuration of one connection of `crypto`.
struct Quic {
    server: rustls::quic::ServerConnection,
    server_failed: Option<rustls::Error>,
}

impl Quic {
    fn run(crypto: &crate::quic::Crypto, client: &Arc<ClientConfig>) -> Self {
        use rustls::quic::{Connection, Version};
        let client = rustls::quic::ClientConnection::new(
            Arc::clone(client),
            Version::V1,
            server_name(),
            b"client parameters".to_vec(),
        )
        .unwrap();
        let server = rustls::quic::ServerConnection::new(
            crypto.connection(),
            Version::V1,
            b"server parameters".to_vec(),
        )
        .unwrap();
        let mut ends = [Connection::Client(client), Connection::Server(server)];
        let mut server_failed = None;
        loop {
            let [client, server] = &mut ends;
            let up = flight(client, server, &mut server_failed);
            let mut ignored = None;
            let down = server_failed.is_none() && flight(server, client, &mut ignored);
            if !(up || down) {
                break;
            }
        }
        let [_, Connection::Server(server)] = ends else {
            unreachable!("the second end is the server")
        };
        Self {
            server,
            server_failed,
        }
    }

    fn pin(&self) -> Option<dns_proto::KeyPin> {
        assert_eq!(self.server_failed, None);
        assert!(!self.server.is_handshaking(), "the handshake did not end");
        crate::tls::leaf_key(self.server.peer_certificates())
    }

    fn kind(&self) -> Option<HandshakeKind> {
        self.server.handshake_kind()
    }
}

/// Move what `from` has to send into `to`, each piece as quinn sends it, and keep the first
/// error of `to`. Whether anything moved.
fn flight(
    from: &mut rustls::quic::Connection,
    to: &mut rustls::quic::Connection,
    failed: &mut Option<rustls::Error>,
) -> bool {
    let mut moved = false;
    loop {
        let mut piece = Vec::new();
        let changed = from.write_hs(&mut piece);
        if piece.is_empty() && changed.is_none() {
            return moved;
        }
        moved |= !piece.is_empty();
        if failed.is_none()
            && !piece.is_empty()
            && let Err(error) = to.read_hs(&piece)
        {
            *failed = Some(error);
        }
    }
}

/// A DoT configuration of `offer` and the root that its clients trust.
fn dot(offer: ClientOffer) -> (Config, CertificateDer<'static>) {
    let (certified, root) = another_certified();
    (server_config(certified, offer).unwrap(), root)
}

/// A DoQ configuration of `offer` with keys of its own, and the root that its clients trust.
fn doq(offer: ClientOffer) -> (Arc<crate::quic::Crypto>, CertificateDer<'static>) {
    let (certified, root) = another_certified();
    let crypto =
        crate::quic::crypto_with(certified, Protocol::Doq, &TicketKeys::new(), offer).unwrap();
    (crypto, root)
}

/// A client of `root` that shows `shown`, with a resolver and a store of its own.
fn showing(
    root: &CertificateDer<'static>,
    alpn: &[u8],
    versions: &[&'static rustls::SupportedProtocolVersion],
    shown: Option<&Identity>,
) -> (Arc<ClientConfig>, Arc<Showing>, Arc<Tickets>) {
    let resolver = Showing::new(shown.map(Identity::certified));
    let kept = Tickets::new();
    let client = client_showing(root.clone(), &[alpn], versions, &resolver, &kept);
    (client, resolver, kept)
}

/// The schemes of the ring provider that a verifier checks, in its order, written by hand.
const RING_SCHEMES: [SignatureScheme; 9] = [
    SignatureScheme::ECDSA_NISTP384_SHA384,
    SignatureScheme::ECDSA_NISTP256_SHA256,
    SignatureScheme::ED25519,
    SignatureScheme::RSA_PSS_SHA512,
    SignatureScheme::RSA_PSS_SHA384,
    SignatureScheme::RSA_PSS_SHA256,
    SignatureScheme::RSA_PKCS1_SHA512,
    SignatureScheme::RSA_PKCS1_SHA384,
    SignatureScheme::RSA_PKCS1_SHA256,
];

/// The schemes of [`RING_SCHEMES`] that TLS 1.3 takes for a CertificateVerify, as the client of a
/// TLS 1.3 handshake sees them: PKCS#1 v1.5 is for certificates alone there (RFC 8446 section
/// 4.2.3).
const RING_SCHEMES_TLS13: [SignatureScheme; 6] = [
    SignatureScheme::ECDSA_NISTP384_SHA384,
    SignatureScheme::ECDSA_NISTP256_SHA256,
    SignatureScheme::ED25519,
    SignatureScheme::RSA_PSS_SHA512,
    SignatureScheme::RSA_PSS_SHA384,
    SignatureScheme::RSA_PSS_SHA256,
];

/// A client of DoT that shows a certificate gets the pin of its leaf in its session: the SHA-256
/// of the SubjectPublicKeyInfo that `rcgen` wrote for the key. A client with no certificate on the
/// same configuration ends its handshake too, with no pin.
///
/// Breaks: the session keeps no key; the offer `On` builds no verifier; a client certificate is
/// mandatory; the pin over the whole certificate.
#[test]
fn a_client_with_a_certificate_gets_the_pin_of_its_leaf() {
    let (served, root) = dot(ClientOffer::On);
    let identity = Identity::new();
    for versions in [TLS13, TLS12] {
        let (client, _, _) = showing(&root, b"dot", versions, Some(&identity));
        let run = Dot::run(&served, &client);
        assert_eq!(run.pin(), Some(identity.pin()), "{versions:?}");
        let (client, resolver, _) = showing(&root, b"dot", versions, None);
        let run = Dot::run(&served, &client);
        assert_eq!(run.client_failed, None, "{versions:?}");
        assert_eq!(run.pin(), None, "{versions:?}");
        assert_eq!(resolver.asks().len(), 1, "{versions:?}: never asked");
    }
    let version = Dot::run(&served, &showing(&root, b"dot", TLS12, Some(&identity)).0);
    assert_eq!(
        session_of(&version.server).unwrap().version,
        pipeline::TlsVersion::Tls12
    );
}

/// A listener with the offer `Off` asks for no certificate, on DoT and on DoQ, so a client that
/// holds one shows none and its session has no pin. With `On`, each asks once, names no
/// authority, and lists the schemes of TLS 1.3 of the ring provider. The verifier lists them all.
///
/// Breaks: `Off` builds the verifier; `On` builds none; the hints name the subject of the server
/// certificate; `tls_config` passes `Off` for DoQ.
#[test]
fn a_listener_with_the_offer_off_asks_for_no_certificate() {
    let identity = Identity::new();
    for offer in [ClientOffer::Off, ClientOffer::On] {
        let (served, root) = dot(offer);
        let (client, resolver, _) = showing(&root, b"dot", TLS13, Some(&identity));
        let run = Dot::run(&served, &client);
        let (crypto, root) = doq(offer);
        let (quic_client, quic_resolver, _) = showing(&root, b"doq", TLS13, Some(&identity));
        let quic = Quic::run(&crypto, &quic_client);
        match offer {
            ClientOffer::Off => {
                assert_eq!(resolver.asks(), [], "DoT Off asked");
                assert_eq!(run.pin(), None, "DoT Off");
                assert_eq!(quic_resolver.asks(), [], "DoQ Off asked");
                assert_eq!(quic.pin(), None, "DoQ Off");
            }
            ClientOffer::On => {
                for (name, asks) in [
                    ("DoT On", resolver.asks()),
                    ("DoQ On", quic_resolver.asks()),
                ] {
                    assert_eq!(asks.len(), 1, "{name}");
                    assert_eq!(asks[0].authorities, Vec::<Vec<u8>>::new(), "{name}");
                    assert_eq!(asks[0].schemes, RING_SCHEMES_TLS13, "{name}");
                }
                assert_eq!(run.pin(), Some(identity.pin()), "DoT On");
                assert_eq!(quic.pin(), Some(identity.pin()), "DoQ On");
            }
        }
    }
    let algorithms = rustls::crypto::ring::default_provider().signature_verification_algorithms;
    assert_eq!(
        ClientKeys::new(algorithms).supported_verify_schemes(),
        RING_SCHEMES
    );
    assert!(ClientKeys::new(algorithms).root_hint_subjects().is_empty());
}

/// DoH never asks for a certificate, and neither does DoH3, whatever the offer: through
/// `tls_config` and through `crypto_with` alike. The control is the DoQ of `On` of the test above.
///
/// Breaks: DoH takes `On`; `tls_config` drops the override of DoH3; `crypto_with` builds DoH3 with
/// the offer as given.
#[test]
fn doh_and_doh3_never_ask_for_a_certificate() {
    let identity = Identity::new();
    let (certified, root) = another_certified();
    let doh = crate::https::server_config(certified.clone()).unwrap();
    let (client, resolver, _) = showing(&root, b"h2", TLS13, Some(&identity));
    let run = Dot::run(&doh, &client);
    assert_eq!(resolver.asks(), [], "DoH asked");
    assert_eq!(run.pin(), None);

    let template =
        crate::quic::tls_config(certified.clone(), Protocol::Http3, ClientOffer::On).unwrap();
    let keys = TicketKeys::new();
    let direct = crate::quic::Crypto::new(template, &keys).unwrap();
    let built =
        crate::quic::crypto_with(certified, Protocol::Http3, &keys, ClientOffer::On).unwrap();
    for (name, crypto) in [("tls_config", &direct), ("crypto_with", &built)] {
        let (client, resolver, _) = showing(&root, b"h3", TLS13, Some(&identity));
        let run = Quic::run(crypto, &client);
        assert_eq!(resolver.asks(), [], "DoH3 of {name} asked");
        assert_eq!(run.pin(), None, "{name}");
    }
}

/// A client that shows a certificate whose key it does not hold fails the handshake: the server
/// refuses the signature of its CertificateVerify, on DoT over TLS 1.3 and TLS 1.2 and on DoQ, and
/// the client of DoT reads the alert `decrypt_error`. Both pairs are ECDSA P-256 with SHA-256, so
/// the key alone differs. The control shows its own key and passes.
///
/// Breaks: the TLS 1.3 check of the signature passes all; the TLS 1.2 one does.
#[test]
fn a_certificate_whose_key_the_client_does_not_hold_fails_the_handshake() {
    let (served, root) = dot(ClientOffer::On);
    let (crypto, quic_root) = doq(ClientOffer::On);
    let own = Identity::new();
    let forged = Identity::new().with_key_of(&own);
    let refused = Some(rustls::Error::InvalidCertificate(
        rustls::CertificateError::BadSignature,
    ));
    for versions in [TLS13, TLS12] {
        let run = Dot::run(&served, &showing(&root, b"dot", versions, Some(&forged)).0);
        assert_eq!(run.server_failed, refused, "{versions:?}");
        assert_eq!(
            run.client_failed,
            Some(rustls::Error::AlertReceived(
                rustls::AlertDescription::DecryptError
            )),
            "{versions:?}"
        );
        let control = Dot::run(&served, &showing(&root, b"dot", versions, Some(&own)).0);
        assert_eq!(control.pin(), Some(own.pin()), "{versions:?}");
    }
    let run = Quic::run(
        &crypto,
        &showing(&quic_root, b"doq", TLS13, Some(&forged)).0,
    );
    assert_eq!(run.server_failed, refused, "DoQ");
    let control = Quic::run(&crypto, &showing(&quic_root, b"doq", TLS13, Some(&own)).0);
    assert_eq!(control.pin(), Some(own.pin()), "DoQ");
}

/// The verifier takes a leaf that webpki reads, with any certificate above it, and refuses a leaf
/// that does not read: octets that are no certificate, and a leaf with a critical extension that
/// webpki does not know.
///
/// Break: the verifier skips the parse of the leaf.
#[test]
fn a_leaf_that_does_not_read_is_refused() {
    let verifier =
        ClientKeys::new(rustls::crypto::ring::default_provider().signature_verification_algorithms);
    let now = rustls::pki_types::UnixTime::now();
    let leaf = Identity::new().chain.remove(0);
    let garbage = CertificateDer::from(vec![0x30, 0x03, 0x02, 0x01, 0x01]);
    assert!(
        verifier
            .verify_client_cert(&leaf, std::slice::from_ref(&garbage), now)
            .is_ok()
    );
    let critical = Identity::made(|params| {
        let mut extension = rcgen::CustomExtension::from_oid_content(
            &[1, 3, 6, 1, 4, 1, 32473, 1],
            vec![0x05, 0x00],
        );
        extension.set_criticality(true);
        params.custom_extensions = vec![extension];
    })
    .chain
    .remove(0);
    for (name, bad) in [("garbage", &garbage), ("critical", &critical)] {
        assert!(
            matches!(
                verifier.verify_client_cert(bad, &[], now),
                Err(rustls::Error::InvalidCertificate(_))
            ),
            "{name}"
        );
    }
}

/// The pin is the key of the leaf, never of a certificate that the client sends above it.
///
/// Break: the pin of the last certificate of the chain.
#[test]
fn the_pin_is_the_key_of_the_leaf_and_not_of_the_chain() {
    let (served, root) = dot(ClientOffer::On);
    let above = Identity::new();
    let leaf = Identity::new().with_above(above.chain.clone());
    let run = Dot::run(&served, &showing(&root, b"dot", TLS13, Some(&leaf)).0);
    assert_eq!(run.pin(), Some(leaf.pin()));
    assert_ne!(run.pin(), Some(above.pin()));
}

/// A leaf of about the size of the client identity of this server, which `acme` writes with its
/// names and extensions: the leaf of [`Identity::new`] and a non-critical extension of 500 octets.
fn identity_sized() -> Identity {
    Identity::made(|params| {
        params.custom_extensions = vec![rcgen::CustomExtension::from_oid_content(
            &[1, 3, 6, 1, 4, 1, 32473, 3],
            vec![0x04; 500],
        )];
    })
}

/// A TLS 1.3 resumption on DoT keeps the pin. The client receives its ticket first, and the second
/// handshake resumes it: the server says `Resumed`, and sends no CertificateRequest. The session in
/// the store holds the chain of the client, a leaf of about the size of the client identity of
/// this server, so it is longer than the 512 octets of a store that asks for none.
///
/// Breaks: the bound of `On` stays 512; DoT issues no ticket; the session keeps no key.
#[test]
fn a_resumption_on_dot_keeps_the_pin() {
    let (served, root) = dot(ClientOffer::On);
    let identity = identity_sized();
    let (client, resolver, kept) = showing(&root, b"dot", TLS13, Some(&identity));
    let first = Dot::run(&served, &client);
    assert_eq!(first.server.handshake_kind(), Some(HandshakeKind::Full));
    assert_eq!(first.pin(), Some(identity.pin()));
    assert_eq!(kept.received(), 1, "no ticket");
    let lengths = served.sessions().value_lengths();
    assert_eq!(lengths.len(), 1);
    assert!(
        (513..=2560).contains(&lengths[0]),
        "a session of {} octets",
        lengths[0]
    );
    let second = Dot::run(&served, &client);
    assert_eq!(kept.taken(), 1, "the ticket was not offered");
    assert_eq!(second.server.handshake_kind(), Some(HandshakeKind::Resumed));
    assert_eq!(resolver.asks().len(), 1, "the resumption asked again");
    assert_eq!(second.pin(), Some(identity.pin()));
}

/// A TLS 1.3 resumption on a DoQ of `On` keeps the pin, from the chain sealed in the ticket.
///
/// Breaks: DoQ seals no ticket; `tls_config` passes `Off` for DoQ.
#[test]
fn a_resumption_on_doq_keeps_the_pin() {
    let (crypto, root) = doq(ClientOffer::On);
    let identity = Identity::new();
    let (client, resolver, kept) = showing(&root, b"doq", TLS13, Some(&identity));
    let first = Quic::run(&crypto, &client);
    assert_eq!(first.kind(), Some(HandshakeKind::Full));
    assert_eq!(first.pin(), Some(identity.pin()));
    assert!(kept.received() > 0, "no ticket");
    let second = Quic::run(&crypto, &client);
    assert_eq!(kept.taken(), 1, "the ticket was not offered");
    assert_eq!(second.kind(), Some(HandshakeKind::Resumed));
    assert_eq!(resolver.asks().len(), 1, "the resumption asked again");
    assert_eq!(second.pin(), Some(identity.pin()));
}

/// The pin of a fixed certificate is the one that `openssl` gives for it.
///
/// Break: the pin over the whole certificate in place of its SubjectPublicKeyInfo.
#[test]
fn the_pin_of_a_fixed_certificate_is_the_vector_of_openssl() {
    let der = base64::engine::general_purpose::STANDARD
        .decode(FIXED)
        .unwrap();
    assert_eq!(
        crate::tls::client_key_of(&CertificateDer::from(der)),
        dns_proto::KeyPin::from_text(FIXED_PIN)
    );
    assert!(dns_proto::KeyPin::from_text(FIXED_PIN).is_some());
}

/// A leaf of a non-critical extension of 2,600 octets makes a session over the bound of 2,560: the
/// store keeps nothing, the client gets no ticket, and the next connection makes a full handshake,
/// which asks again and gives the same pin. The control is the leaf of the usual size of
/// [`a_resumption_on_dot_keeps_the_pin`].
///
/// Break: no bound for `On`.
#[test]
fn a_session_over_the_bound_is_not_stored_and_the_client_handshakes_again() {
    let (served, root) = dot(ClientOffer::On);
    let large = Identity::made(|params| {
        params.custom_extensions = vec![rcgen::CustomExtension::from_oid_content(
            &[1, 3, 6, 1, 4, 1, 32473, 2],
            vec![0x04; 2600],
        )];
    });
    let (client, resolver, kept) = showing(&root, b"dot", TLS13, Some(&large));
    for round in 1..=2 {
        let run = Dot::run(&served, &client);
        assert_eq!(run.pin(), Some(large.pin()), "{round}");
        assert_eq!(
            run.server.handshake_kind(),
            Some(HandshakeKind::Full),
            "{round}"
        );
        assert_eq!(
            served.sessions().value_lengths(),
            Vec::<usize>::new(),
            "{round}"
        );
        assert_eq!(kept.received(), 0, "{round}: a ticket came");
    }
    assert_eq!(resolver.asks().len(), 2);
}

/// The outcome of a DoT handshake of `On` for the leaf of `leaf` with `above` after it.
fn chain_run(leaf: &Identity, above: Vec<CertificateDer<'static>>) -> (Dot, Identity) {
    let (served, root) = dot(ClientOffer::On);
    let identity = Identity {
        chain: leaf.chain.clone(),
        key: leaf.key.clone_key(),
        spki: leaf.spki.clone(),
    }
    .with_above(above);
    let run = Dot::run(&served, &showing(&root, b"dot", TLS13, Some(&identity)).0);
    (run, identity)
}

/// Whether the server refused the chain for its length.
fn refused_as_long(run: &Dot) -> bool {
    matches!(
        &run.server_failed,
        Some(rustls::Error::InvalidCertificate(rustls::CertificateError::Other(other)))
            if other.to_string()
                == "a client certificate chain of more than 4 certificates or 7168 octets"
    )
}

/// A client chain holds 7,168 octets at most, each certificate with its 3 octets of length, and 4
/// certificates at most. The octets are split over the leaf and one intermediate that is no
/// certificate: 7,168 in all pass with the pin of the leaf, and 7,169 fail. The leaf alone passes.
/// 4 small certificates pass and 5 fail.
///
/// Breaks: no bound of octets; `>=` for the octets; no bound of the count; `>=` for the count;
/// the octets without their 3 of length.
#[test]
fn a_chain_over_its_bound_fails_the_handshake() {
    let made = Identity::new();
    let leaf = made.chain[0].len();
    for (rest, passes) in [
        (7_168 - 3 - leaf - 3, true),
        (7_168 - 3 - leaf - 3 + 1, false),
    ] {
        assert_eq!(3 + leaf + 3 + rest, if passes { 7_168 } else { 7_169 });
        let (run, identity) = chain_run(&made, vec![CertificateDer::from(vec![0x30; rest])]);
        if passes {
            assert_eq!(run.pin(), Some(identity.pin()), "{rest}");
        } else {
            assert!(refused_as_long(&run), "{rest}: {:?}", run.server_failed);
        }
    }
    let (alone, identity) = chain_run(&made, Vec::new());
    assert_eq!(alone.pin(), Some(identity.pin()));
    for (count, passes) in [(4, true), (5, false)] {
        let above = (1..count)
            .map(|_| CertificateDer::from(vec![0x30; 10]))
            .collect();
        let (run, identity) = chain_run(&made, above);
        if passes {
            assert_eq!(run.pin(), Some(identity.pin()), "{count}");
        } else {
            assert!(refused_as_long(&run), "{count}: {:?}", run.server_failed);
        }
    }
}

/// A chain at its bound still gets a ticket on DoQ, and resumes with its pin: the ticket holds it.
///
/// Break: DoQ seals no ticket.
#[test]
fn a_chain_at_its_bound_resumes_on_doq() {
    let (crypto, root) = doq(ClientOffer::On);
    let made = Identity::new();
    let leaf = made.chain[0].len();
    let identity = made.with_above(vec![CertificateDer::from(vec![0x30; 7_168 - 6 - leaf])]);
    let (client, _, kept) = showing(&root, b"doq", TLS13, Some(&identity));
    let first = Quic::run(&crypto, &client);
    assert_eq!(first.pin(), Some(identity.pin()));
    assert!(kept.received() > 0, "no ticket");
    let second = Quic::run(&crypto, &client);
    assert_eq!(second.kind(), Some(HandshakeKind::Resumed));
    assert_eq!(second.pin(), Some(identity.pin()));
}

/// The QUIC tickets of one certificate, with the keys shared as `front` builds them, never move
/// between an offer and the other. DoH3 is built with the offer `On`, as the listeners build it,
/// and makes it `Off` itself. A ticket of DoH3 offered to the DoQ of `On` gives a full handshake
/// that asks for the certificate and gets the pin. A ticket of that DoQ, which holds a chain,
/// offered to DoH3 gives a full handshake with no chain. The control: the DoQ of `Off` and DoH3
/// share their tickets. Each direction runs with a fresh store of the client, so the destination
/// resumes from the ticket of the source alone.
///
/// Breaks: one ticketer for both offers; `crypto_with` takes the keys of the offer as given.
#[test]
fn tickets_of_one_offer_never_open_under_the_other() {
    let (certified, root) = another_certified();
    let keys = TicketKeys::new();
    let build = |protocol, offer| {
        crate::quic::crypto_with(certified.clone(), protocol, &keys, offer).unwrap()
    };
    let asking = build(Protocol::Doq, ClientOffer::On);
    let anonymous = build(Protocol::Doq, ClientOffer::Off);
    let h3 = build(Protocol::Http3, ClientOffer::On);
    let identity = Identity::new();
    let client = || {
        let resolver = Showing::new(Some(identity.certified()));
        let kept = Tickets::new();
        let mut config =
            (*client_showing(root.clone(), &[b"doq"], TLS13, &resolver, &kept)).clone();
        config.alpn_protocols = vec![b"doq".to_vec(), b"h3".to_vec()];
        (Arc::new(config), resolver, kept)
    };

    let (config, resolver, kept) = client();
    assert_eq!(Quic::run(&h3, &config).kind(), Some(HandshakeKind::Full));
    assert!(kept.received() > 0, "DoH3 sent no ticket");
    let crossed = Quic::run(&asking, &config);
    assert_eq!(kept.taken(), 1, "the ticket of DoH3 was not offered");
    assert_eq!(crossed.kind(), Some(HandshakeKind::Full), "DoH3 to DoQ On");
    assert_eq!(resolver.asks().len(), 1, "DoQ On did not ask");
    assert_eq!(crossed.pin(), Some(identity.pin()));

    let (config, _, kept) = client();
    assert_eq!(Quic::run(&asking, &config).pin(), Some(identity.pin()));
    assert!(kept.received() > 0, "DoQ On sent no ticket");
    let crossed = Quic::run(&h3, &config);
    assert_eq!(kept.taken(), 1, "the ticket of DoQ On was not offered");
    assert_eq!(crossed.kind(), Some(HandshakeKind::Full), "DoQ On to DoH3");
    assert_eq!(crossed.server.peer_certificates(), None);

    for (name, source, destination) in [
        ("DoH3 to DoQ Off", &h3, &anonymous),
        ("DoQ Off to DoH3", &anonymous, &h3),
    ] {
        let (config, _, kept) = client();
        assert_eq!(
            Quic::run(source, &config).kind(),
            Some(HandshakeKind::Full),
            "{name}"
        );
        assert!(kept.received() > 0, "{name}: the source sent no ticket");
        let shared = Quic::run(destination, &config);
        assert_eq!(
            kept.taken(),
            1,
            "{name}: the ticket of the source was not offered"
        );
        assert_eq!(shared.kind(), Some(HandshakeKind::Resumed), "{name}");
    }
}

/// A verifier of a client of a test that takes any server certificate and checks its signatures,
/// so a client can name a server that the certificate does not name.
#[derive(Debug)]
struct AnyName(rustls::crypto::WebPkiSupportedAlgorithms);

impl rustls::client::danger::ServerCertVerifier for AnyName {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &rustls::pki_types::ServerName<'_>,
        _: &[u8],
        _: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signed: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, certificate, signed, &self.0)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signed: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, certificate, signed, &self.0)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.supported_schemes()
    }
}

/// The two TLS 1.3 tickets that a DoQ of `On` sends after a full handshake, with a client chain at
/// its bound of 7,168 octets and a server name of 253 octets, the longest that DNS has, take
/// 16,384 octets of CRYPTO data at most: the default of quinn for the data that a peer takes out
/// of order. So a later field of rustls, or a longer seal, cannot pass that budget unseen. The
/// count is of the CRYPTO data of the server after the client's Finished, which is the two
/// NewSessionTicket messages.
///
/// Break: the seal of a ticket grows by 1,200 octets.
#[test]
fn two_tickets_of_a_chain_at_its_bound_fit_in_16_kib() {
    use rustls::quic::{Connection, Version};
    let (crypto, _) = doq(ClientOffer::On);
    let made = Identity::new();
    let leaf = made.chain[0].len();
    let identity = made.with_above(vec![CertificateDer::from(vec![0x30; 7_168 - 6 - leaf])]);
    let algorithms = rustls::crypto::ring::default_provider().signature_verification_algorithms;
    let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(TLS13)
    .unwrap()
    .dangerous()
    .with_custom_certificate_verifier(Arc::new(AnyName(algorithms)))
    .with_client_cert_resolver(Showing::new(Some(identity.certified())));
    config.alpn_protocols = vec![b"doq".to_vec()];
    let label = |length| "a".repeat(length);
    let name = format!("{}.{}.{}.{}", label(63), label(63), label(63), label(61));
    assert_eq!(name.len(), 253);
    let client = rustls::quic::ClientConnection::new(
        Arc::new(config),
        Version::V1,
        rustls::pki_types::ServerName::try_from(name).unwrap(),
        b"client parameters".to_vec(),
    )
    .unwrap();
    let server = rustls::quic::ServerConnection::new(
        crypto.connection(),
        Version::V1,
        b"server parameters".to_vec(),
    )
    .unwrap();
    let mut ends = [Connection::Client(client), Connection::Server(server)];
    let mut tickets = 0;
    loop {
        let [client, server] = &mut ends;
        let up = flight(client, server, &mut None);
        let done = !server.is_handshaking();
        let mut down = false;
        loop {
            let mut piece = Vec::new();
            let changed = server.write_hs(&mut piece);
            if piece.is_empty() && changed.is_none() {
                break;
            }
            down = true;
            if done {
                tickets += piece.len();
            }
            client.read_hs(&piece).unwrap();
        }
        if !(up || down) {
            break;
        }
    }
    let [_, Connection::Server(server)] = &ends else {
        unreachable!("the second end is the server")
    };
    assert_eq!(
        crate::tls::leaf_key(server.peer_certificates()),
        Some(identity.pin())
    );
    assert!(tickets > 2 * 7_168, "the two tickets took {tickets} octets");
    assert!(tickets <= 16_384, "the two tickets took {tickets} octets");
    println!("two tickets: {tickets} octets of CRYPTO data");
}
