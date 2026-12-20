//! How a link authenticates a primary: by its name or its address and the chain to the roots, or
//! by a pin, and always by the proof of the key. And the checks of the handshake: the version,
//! the ALPN, the connect and its wait, and the source.

use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use rustls::RootCertStore;
use rustls::pki_types::CertificateDer;
use tokio::time::Instant;

use super::fake::{Authority, Fake, Setup, self_signed};
use super::{NAME, UNTIL, by_address, by_name, link, open, zone_policy};
use crate::UpstreamClient;
use crate::connect_exact::CONNECT_WAIT;
use crate::xot::{LinkFailed, XotClients, ZoneTls, pin_of};

/// The clients over `roots`, and a zone of `policy`.
fn zone_over(
    roots: Arc<RootCertStore>,
    policy: &crate::xot::PrimaryPolicy,
) -> (XotClients, ZoneTls) {
    let clients = XotClients::new(roots);
    let zone = ZoneTls::new(&clients, policy.clone()).expect("a zone");
    (clients, zone)
}

/// The certificate of the primary names it, and passes. Another name of the entry fails.
///
/// Break: the verifier of pins in place of the chain, for a zone with no pin.
#[tokio::test]
async fn a_primary_whose_certificate_names_it_passes_and_one_that_names_another_fails_with_tls_certificate()
 {
    let authority = Authority::new();
    let fake = Fake::start(Setup::dot(authority.issue(&[NAME]).certified())).await;
    let gate = open();

    let entry = by_name(NAME, &fake);
    let policy = zone_policy(&entry, &[], false);
    let (clients, mut zone) = zone_over(authority.roots(), &policy);
    let passed = link(&clients, &mut zone, &policy, &entry, &gate).await;
    assert!(passed.is_ok(), "{passed:?}");

    let other = by_name("ns2.lab.test", &fake);
    let policy = policy_of(&other);
    let (clients, mut zone) = zone_over(authority.roots(), &policy);
    match link(&clients, &mut zone, &policy, &other, &gate).await {
        Err(LinkFailed::Certificate { category, .. }) => {
            assert_eq!(category, "the name does not match");
        }
        other => panic!("{other:?}"),
    }
}

/// A `ZoneTls` holds the roots and the key of the clients that built it, so a link of other
/// clients builds it again over their own roots, both ways.
///
/// Break: a `ZoneTls` that fits the clients of another build.
#[tokio::test]
async fn a_zone_tls_of_other_clients_is_built_again_over_the_roots_of_these() {
    let authority = Authority::new();
    let fake = Fake::start(Setup::dot(authority.issue(&[NAME]).certified())).await;
    let gate = open();
    let entry = by_name(NAME, &fake);
    let policy = zone_policy(&entry, &[], false);
    let (trusting, mut zone) = zone_over(authority.roots(), &policy);
    let other = XotClients::new(Arc::new(RootCertStore::empty()));
    let failed = link(&other, &mut zone, &policy, &entry, &gate).await;
    assert!(
        matches!(failed, Err(LinkFailed::Certificate { .. })),
        "{failed:?}"
    );
    let passed = link(&trusting, &mut zone, &policy, &entry, &gate).await;
    assert!(passed.is_ok(), "{passed:?}");
}

fn policy_of(entry: &tadoru_core::EncryptedPrimary) -> crate::xot::PrimaryPolicy {
    zone_policy(entry, &[], false)
}

/// An entry by address needs the address in the certificate, and sends no server name.
///
/// Break: the address sent as a server name.
#[tokio::test]
async fn an_address_entry_needs_the_address_in_the_certificate_and_sends_no_server_name() {
    let authority = Authority::new();
    let fake = Fake::start(Setup::dot(authority.issue(&["127.0.0.1"]).certified())).await;
    let gate = open();
    let entry = by_address(&fake);
    let policy = policy_of(&entry);
    let (clients, mut zone) = zone_over(authority.roots(), &policy);
    let passed = link(&clients, &mut zone, &policy, &entry, &gate)
        .await
        .expect("a link");
    passed.close(Instant::now() + UNTIL).await;
    let seen = fake.seen(1).await;
    assert_eq!(seen[0].server_name, None);

    let named = Fake::start(Setup::dot(authority.issue(&[NAME]).certified())).await;
    let entry = by_address(&named);
    let policy = policy_of(&entry);
    let (clients, mut zone) = zone_over(authority.roots(), &policy);
    assert!(matches!(
        link(&clients, &mut zone, &policy, &entry, &gate).await,
        Err(LinkFailed::Certificate { .. })
    ));
}

/// A certificate with the right name from an authority that the roots do not hold fails.
///
/// Break: `Pins` for a zone with no pins.
#[tokio::test]
async fn a_certificate_with_the_right_name_from_an_authority_outside_the_store_fails_with_tls_certificate()
 {
    let (outside, inside) = (Authority::new(), Authority::new());
    let fake = Fake::start(Setup::dot(outside.issue(&[NAME]).certified())).await;
    let gate = open();
    let entry = by_name(NAME, &fake);
    let policy = policy_of(&entry);
    let (clients, mut zone) = zone_over(inside.roots(), &policy);
    match link(&clients, &mut zone, &policy, &entry, &gate).await {
        Err(LinkFailed::Certificate { category, .. }) => {
            assert_eq!(category, "an unknown authority")
        }
        other => panic!("{other:?}"),
    }
    let (clients, mut zone) = zone_over(outside.roots(), &policy);
    assert!(
        link(&clients, &mut zone, &policy, &entry, &gate)
            .await
            .is_ok()
    );
}

/// A pin of the leaf passes with no chain checked, beside a backup pin. Pins of other keys fail.
///
/// Break: `Pins` that passes where no pin matches, or the chain in place of the pins.
#[tokio::test]
async fn a_pin_that_matches_passes_with_no_chain_and_a_pin_that_does_not_fails_with_tls_pin() {
    let leaf = self_signed(&[NAME]);
    let other = self_signed(&[NAME]);
    let fake = Fake::start(Setup::dot(leaf.certified())).await;
    let gate = open();
    let entry = by_name(NAME, &fake);
    let empty = Arc::new(RootCertStore::empty());

    for pins in [vec![leaf.pin()], vec![other.pin(), leaf.pin()]] {
        let policy = zone_policy(&entry, &pins, false);
        let (clients, mut zone) = zone_over(Arc::clone(&empty), &policy);
        let passed = link(&clients, &mut zone, &policy, &entry, &gate).await;
        assert!(passed.is_ok(), "{pins:?}: {passed:?}");
    }
    let policy = zone_policy(&entry, &[other.pin()], false);
    let (clients, mut zone) = zone_over(empty, &policy);
    let failed = link(&clients, &mut zone, &policy, &entry, &gate).await;
    assert!(matches!(failed, Err(LinkFailed::Pin { .. })), "{failed:?}");
}

/// A pin of the key of the authority above the leaf never matches.
///
/// Break: the pin over any certificate of the chain.
#[tokio::test]
async fn a_pin_of_a_key_above_the_leaf_never_matches() {
    let authority = Authority::new();
    let fake = Fake::start(Setup::dot(authority.issue(&[NAME]).certified())).await;
    let gate = open();
    let entry = by_name(NAME, &fake);
    let policy = zone_policy(&entry, &[authority.pin()], false);
    let (clients, mut zone) = zone_over(authority.roots(), &policy);
    let failed = link(&clients, &mut zone, &policy, &entry, &gate).await;
    assert!(matches!(failed, Err(LinkFailed::Pin { .. })), "{failed:?}");
}

/// The words of a handshake that the key of the certificate did not sign.
const NOT_PROVED: &str = "the handshake was not signed by the key of the certificate";

/// A pinned certificate that the primary shows with another key fails the proof of the key. The
/// fake pairs the leaf with a key that is not its own, which `CertifiedKey::new` takes.
///
/// Break: `Pins` passes the signature check, or the failure of the proof not kept in the cell.
#[tokio::test]
async fn a_pinned_certificate_shown_with_another_key_fails_with_tls_handshake() {
    let (leaf, other) = (self_signed(&[NAME]), self_signed(&[NAME]));
    let gate = open();
    let forged = Fake::start(Setup::dot(leaf.with_key_of(&other))).await;
    let entry = by_name(NAME, &forged);
    let policy = zone_policy(&entry, &[leaf.pin()], false);
    let (clients, mut zone) = zone_over(Arc::new(RootCertStore::empty()), &policy);
    match link(&clients, &mut zone, &policy, &entry, &gate).await {
        Err(LinkFailed::Handshake { category, .. }) => assert_eq!(category, NOT_PROVED),
        other => panic!("{other:?}"),
    }

    let honest = Fake::start(Setup::dot(leaf.certified())).await;
    let entry = by_name(NAME, &honest);
    let policy = zone_policy(&entry, &[leaf.pin()], false);
    let (clients, mut zone) = zone_over(Arc::new(RootCertStore::empty()), &policy);
    assert!(
        link(&clients, &mut zone, &policy, &entry, &gate)
            .await
            .is_ok()
    );
}

/// The same over the chain: a certificate of the store, shown with another key, fails the proof of
/// the key and never reads as a bad chain.
///
/// Break: the failure of the proof not kept in the cell, so it reads as `BadSignature`.
#[tokio::test]
async fn a_certificate_of_the_store_shown_with_another_key_fails_with_tls_handshake() {
    let authority = Authority::new();
    let (leaf, other) = (authority.issue(&[NAME]), self_signed(&[NAME]));
    let fake = Fake::start(Setup::dot(leaf.with_key_of(&other))).await;
    let gate = open();
    let entry = by_name(NAME, &fake);
    let policy = policy_of(&entry);
    let (clients, mut zone) = zone_over(authority.roots(), &policy);
    match link(&clients, &mut zone, &policy, &entry, &gate).await {
        Err(LinkFailed::Handshake { category, .. }) => assert_eq!(category, NOT_PROVED),
        other => panic!("{other:?}"),
    }
}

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

/// The pin of a fixed certificate is the one that `openssl` gives for it, as on the server side.
///
/// Break: the pin over the whole certificate in place of its SubjectPublicKeyInfo.
#[test]
fn the_pin_of_the_fixed_certificate_is_the_vector_of_openssl() {
    let der = CertificateDer::from(crate::crypto::testing::base64(FIXED));
    let expected = dns_proto::KeyPin::from_text(FIXED_PIN);
    assert!(expected.is_some());
    assert_eq!(pin_of(&der), expected);
}

/// An entry by name with pins still sends its name in the handshake.
///
/// Break: no server name where the zone has pins.
#[tokio::test]
async fn a_name_entry_with_pins_still_sends_its_name() {
    let leaf = self_signed(&[NAME]);
    let fake = Fake::start(Setup::dot(leaf.certified())).await;
    let gate = open();
    let entry = by_name(NAME, &fake);
    let policy = zone_policy(&entry, &[leaf.pin()], false);
    let (clients, mut zone) = zone_over(Arc::new(RootCertStore::empty()), &policy);
    let passed = link(&clients, &mut zone, &policy, &entry, &gate)
        .await
        .expect("a link");
    passed.close(Instant::now() + UNTIL).await;
    assert_eq!(fake.seen(1).await[0].server_name.as_deref(), Some(NAME));
}

/// A primary with TLS 1.2 alone fails the handshake. TLS 1.3 passes.
///
/// Break: TLS 1.2 in the versions of the client.
#[tokio::test]
async fn a_primary_with_tls_12_alone_fails_with_tls_handshake() {
    let leaf = self_signed(&[NAME]);
    let gate = open();
    let mut setup = Setup::dot(leaf.certified());
    setup.versions = super::fake::TLS12;
    let old = Fake::start(setup).await;
    let entry = by_name(NAME, &old);
    let policy = zone_policy(&entry, &[leaf.pin()], false);
    let (clients, mut zone) = zone_over(Arc::new(RootCertStore::empty()), &policy);
    let failed = link(&clients, &mut zone, &policy, &entry, &gate).await;
    assert!(
        matches!(failed, Err(LinkFailed::Handshake { .. })),
        "{failed:?}"
    );

    let new = Fake::start(Setup::dot(leaf.certified())).await;
    let entry = by_name(NAME, &new);
    let policy = zone_policy(&entry, &[leaf.pin()], false);
    let (clients, mut zone) = zone_over(Arc::new(RootCertStore::empty()), &policy);
    assert!(
        link(&clients, &mut zone, &policy, &entry, &gate)
            .await
            .is_ok()
    );
}

/// A primary that agrees no ALPN fails with `tls-alpn`, and reads no octet of plaintext.
///
/// Break: no check of the ALPN after the handshake.
#[tokio::test]
async fn a_primary_that_agrees_no_alpn_fails_with_tls_alpn_and_reads_no_octet() {
    let leaf = self_signed(&[NAME]);
    let gate = open();
    let mut setup = Setup::dot(leaf.certified());
    setup.alpn = None;
    let fake = Fake::start(setup).await;
    let entry = by_name(NAME, &fake);
    let policy = zone_policy(&entry, &[leaf.pin()], false);
    let (clients, mut zone) = zone_over(Arc::new(RootCertStore::empty()), &policy);
    let failed = link(&clients, &mut zone, &policy, &entry, &gate).await;
    assert!(
        matches!(failed, Err(LinkFailed::Alpn { alpn: "dot", .. })),
        "{failed:?}"
    );
    drop(failed);
    assert_eq!(fake.seen(1).await[0].plaintext, 0);
}

/// An ALPN that the client did not offer keeps its kind over TLS. A fake of rustls cannot choose
/// one, so this is a test of the map alone.
///
/// Break: the unoffered ALPN mapped to a failure of the handshake.
#[test]
fn an_unoffered_alpn_over_tls_reads_as_tls_alpn() {
    let primary = std::net::SocketAddr::from((Ipv4Addr::LOCALHOST, 853));
    let error = std::io::Error::new(
        std::io::ErrorKind::InvalidData,
        rustls::Error::PeerMisbehaved(rustls::PeerMisbehaved::SelectedUnofferedApplicationProtocol),
    );
    let failed = LinkFailed::of_tls(primary, error, true);
    assert!(matches!(failed, LinkFailed::Alpn { .. }), "{failed:?}");
    assert_eq!(failed.reason(), Some("tls-alpn"));
}

/// A closed port fails as a refusal, which a try reports as `tls-handshake`.
///
/// Break: a refused connect mapped to a fault of a socket.
#[tokio::test]
async fn a_refused_connect_fails_with_tls_handshake() {
    let port = {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        listener.local_addr().unwrap().port()
    };
    let entry = tadoru_core::EncryptedPrimary::parse(&format!("tls://127.0.0.1:{port}")).unwrap();
    let leaf = self_signed(&[NAME]);
    let policy = zone_policy(&entry, &[leaf.pin()], false);
    let (clients, mut zone) = zone_over(Arc::new(RootCertStore::empty()), &policy);
    let gate = open();
    let failed = link(&clients, &mut zone, &policy, &entry, &gate).await;
    assert!(
        matches!(failed, Err(LinkFailed::Refused { .. })),
        "{failed:?}"
    );
    assert_eq!(failed.unwrap_err().reason(), Some("tls-handshake"));
}

/// An entry that is not one of the zone is refused before anything goes out.
///
/// Break: no check of the entry at admission.
#[tokio::test]
async fn an_entry_of_another_zone_is_refused_before_anything_goes_out() {
    let leaf = self_signed(&[NAME]);
    let fake = Fake::start(Setup::dot(leaf.certified())).await;
    let theirs = by_name(NAME, &fake);
    let ours = by_name("ns2.lab.test", &fake);
    let policy = zone_policy(&ours, &[leaf.pin()], false);
    let (clients, mut zone) = zone_over(Arc::new(RootCertStore::empty()), &policy);
    let gate = open();
    let failed = link(&clients, &mut zone, &policy, &theirs, &gate).await;
    assert!(
        matches!(failed, Err(LinkFailed::NotOfZone { .. })),
        "{failed:?}"
    );
    fake.none_accepted().await;
}

/// The connect and the handshake share the one wait of a connect: a primary that takes the
/// connection and never answers the ClientHello fails at exactly that wait.
///
/// Break: the wait on the connect alone.
#[tokio::test(start_paused = true)]
async fn the_connect_and_the_handshake_share_connect_wait() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let mute = tokio::spawn(async move {
        let kept = listener.accept().await;
        std::future::pending::<()>().await;
        drop(kept);
    });
    let entry = tadoru_core::EncryptedPrimary::parse(&format!("tls://127.0.0.1:{port}")).unwrap();
    let leaf = self_signed(&[NAME]);
    let policy = zone_policy(&entry, &[leaf.pin()], false);
    let (clients, mut zone) = zone_over(Arc::new(RootCertStore::empty()), &policy);
    let gate = open();
    let start = Instant::now();
    let failed = link(&clients, &mut zone, &policy, &entry, &gate).await;
    assert!(
        matches!(failed, Err(LinkFailed::Connect { .. })),
        "{failed:?}"
    );
    assert_eq!(start.elapsed(), CONNECT_WAIT);
    mute.abort();
}

/// A link connects from the first source of the family of the primary, by the source rule.
///
/// Break: a source of the system in place of the rule.
#[tokio::test]
async fn a_link_connects_from_the_source_of_the_source_rule() {
    let leaf = self_signed(&[NAME]);
    let fake = Fake::start(Setup::dot(leaf.certified())).await;
    let entry = by_name(NAME, &fake);
    let policy = zone_policy(&entry, &[leaf.pin()], false);
    let (clients, mut zone) = zone_over(Arc::new(RootCertStore::empty()), &policy);
    let gate = open();
    let sources = [
        IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)),
        IpAddr::V4(Ipv4Addr::new(127, 0, 0, 3)),
    ];
    let client = UpstreamClient::new().with_sources(&sources);
    let passed = client
        .link(
            &clients,
            &mut zone,
            &policy,
            &entry,
            Instant::now() + UNTIL,
            &gate,
        )
        .await
        .expect("a link");
    passed.close(Instant::now() + UNTIL).await;
    let seen = fake.seen(1).await;
    assert_eq!(seen[0].source.map(|source| source.ip()), Some(sources[0]));
}

/// The configurations send no early data, so no query of a transfer can be replayed.
///
/// Break: early data on in a configuration.
#[test]
fn the_configurations_send_no_early_data() {
    let entry = tadoru_core::EncryptedPrimary::parse("tls://127.0.0.1:8853").unwrap();
    let policy = zone_policy(&entry, &[self_signed(&[NAME]).pin()], false);
    let (_, zone) = zone_over(Arc::new(RootCertStore::empty()), &policy);
    let [dot, doq] = zone.configs_for_tests();
    assert!(!dot.enable_early_data);
    assert!(!doq.enable_early_data);
    assert_eq!(dot.alpn_protocols, [b"dot".to_vec()]);
    assert_eq!(doq.alpn_protocols, [b"doq".to_vec()]);
}
