//! What the encrypted listeners and the doors send as their chain: each handshake gives the client
//! every certificate of the file, so a file whose chain holds another thing never serves.

use rustls::pki_types::CertificateDer;

use super::*;

/// The bound of a handshake.
const BOUND: std::time::Duration = std::time::Duration::from_secs(5);

/// A new private key in PKCS #8, and the same bytes as a section with the label of a certificate.
fn mislabeled_key() -> (Vec<u8>, String) {
    let key = rcgen::KeyPair::generate().unwrap();
    let section = key.serialize_pem().replace("PRIVATE KEY", "CERTIFICATE");
    (key.serialize_der(), section)
}

fn trusting(alpn: &[u8]) -> rustls::ClientConfig {
    let mut roots = rustls::RootCertStore::empty();
    for which in 0..2 {
        roots.add(made(which).leaf.clone()).unwrap();
    }
    let mut tls = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    tls.alpn_protocols = vec![alpn.to_vec()];
    tls
}

/// The whole chain that the listener at `address` sends over TCP.
async fn chain_over_tcp(address: SocketAddr, alpn: &[u8]) -> Vec<CertificateDer<'static>> {
    let connector = tokio_rustls::TlsConnector::from(Arc::new(trusting(alpn)));
    let name = rustls::pki_types::ServerName::try_from("dns.example.test").unwrap();
    let stream = tokio::time::timeout(BOUND, async {
        let socket = tokio::net::TcpStream::connect(address).await.unwrap();
        connector.connect(name, socket).await.unwrap()
    })
    .await
    .unwrap();
    stream.get_ref().1.peer_certificates().unwrap().to_vec()
}

/// The whole chain that the endpoint at `address` sends over QUIC.
async fn chain_over_quic(address: SocketAddr, alpn: &[u8]) -> Vec<CertificateDer<'static>> {
    let quic = quinn::crypto::rustls::QuicClientConfig::try_from(trusting(alpn)).unwrap();
    let mut client = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    client.set_default_client_config(quinn::ClientConfig::new(Arc::new(quic)));
    let connecting = client.connect(address, "dns.example.test").unwrap();
    let connection = tokio::time::timeout(BOUND, connecting)
        .await
        .unwrap()
        .unwrap();
    let chain = connection.peer_identity().unwrap();
    client.close(quinn::VarInt::from_u32(0), b"");
    *chain.downcast::<Vec<CertificateDer<'static>>>().unwrap()
}

/// A chain file changes to one with a private key under the label of a certificate, after its leaf.
/// The reload refuses it, and each listener and each door still sends the old chain, so no client
/// gets a byte of the key. A change that names the file is refused too. Then a chain with one more real certificate serves whole. Break: the check
/// of the certificates after the leaf left out of `judge`.
#[tokio::test]
async fn no_handshake_sends_a_key_labeled_as_a_certificate() {
    let (listeners, _stopping) = Listeners::new(
        1232,
        tokio::runtime::Handle::current(),
        std::env::temp_dir(),
        crate::secrets::SecretBook::unset(),
    );
    let service = DnsService::new();
    let dir = tempfile::tempdir().unwrap();
    let (chain, key) = placed_pair(dir.path(), 0);
    let encrypted = Encrypted::free();
    let (api, console) = (free_address(), free_address());
    let source = format!(
        "api_listen = [\"{api}\"]\nconsole_listen = [\"{console}\"]\nconsole_http3 = true\n{}",
        files(&chain, &key)
    );
    let snapshot = serving_all(1, free_address(), &encrypted, &source);
    listeners.bind_for(&snapshot, loaded(&snapshot)).unwrap();
    listeners.commit(&snapshot, &service);
    let (_state_dir, state) = api_state();
    listeners.serve_doors(state);
    let live = settings::Live::new(snapshot);
    let sent = async || {
        [
            ("DoT", chain_over_tcp(encrypted.tls, b"dot").await),
            ("DoH", chain_over_tcp(encrypted.https, b"h2").await),
            ("DoQ", chain_over_quic(encrypted.quic, b"doq").await),
            ("DoH3", chain_over_quic(encrypted.http3, b"h3").await),
            ("the API", chain_over_tcp(api, b"http/1.1").await),
            ("the console", chain_over_tcp(console, b"http/1.1").await),
            (
                "the console over HTTP/3",
                chain_over_quic(console, b"h3").await,
            ),
        ]
    };
    let place = |text: String| {
        certificates::testing::placed(dir.path(), "0.crt", text.as_bytes(), 0o644);
        listeners.watch_certificate(&live, watch::Look::Content)
    };

    let leaf = || made(0).leaf.clone();
    let (secret, section) = mislabeled_key();
    let read = place(format!("{}{section}", made(0).chain));
    let chains = sent().await;
    let leaked: Vec<_> = chains
        .iter()
        .filter(|(_, chain)| chain.iter().any(|sent| sent.as_ref() == secret))
        .map(|(listener, _)| *listener)
        .collect();
    assert!(leaked.is_empty(), "these sent the private key: {leaked:?}");
    for (listener, chain) in chains {
        assert_eq!(chain, [leaf()], "{listener}");
    }
    let watch::Watched::Refused { refusal, .. } = read else {
        panic!("the reload took the file: {read:?}");
    };
    // A change that names the file is refused with the same words, which the API answers.
    let change = listeners.certificate_for(&live.snapshot()).err().unwrap();
    assert_eq!(change.setting(), "tls_certificate_file");
    assert_eq!(change.words(), refusal);

    let read = place(format!("{}{}", made(0).chain, made(1).chain));
    assert_eq!(read, watch::Watched::Served);
    for (listener, chain) in sent().await {
        assert_eq!(chain, [leaf(), made(1).leaf.clone()], "{listener}");
    }
}

/// A certificate whose version is no number: its other fields read, so only a reader of the whole
/// certificate refuses it.
fn without_version() -> String {
    let key = rcgen::KeyPair::generate().unwrap();
    let params = rcgen::CertificateParams::new(vec!["issuer.test".to_owned()]).unwrap();
    let mut der = params.self_signed(&key).unwrap().der().to_vec();
    let version = b"\xa0\x03\x02\x01\x02";
    let at = der
        .windows(version.len())
        .position(|octets| octets == version)
        .unwrap();
    der[at + 2] = 0x04;
    String::from_utf8(crate::certificates::tests::as_certificate(&der)).unwrap()
}

/// The store and the listeners judge a stored chain of ACME by one rule. A chain with a good leaf and a
/// second certificate that is damaged, or a key under that label, serves nowhere, and the store gives
/// no certificate either, so the renewal task orders a new one. Break: the rule left out of the store.
#[tokio::test]
async fn a_stored_acme_chain_with_a_bad_section_neither_serves_nor_reads() {
    let (listeners, _stopping) = Listeners::new(
        1232,
        tokio::runtime::Handle::current(),
        std::env::temp_dir(),
        crate::secrets::SecretBook::unset(),
    );
    let encrypted = Encrypted::free();
    let snapshot = serving_all(1, free_address(), &encrypted, ACME);
    listeners.bind_for(&snapshot, None).unwrap();
    listeners.commit(&snapshot, &DnsService::new());
    let directory = snapshot.node.acme().unwrap().directory().to_owned();
    let dir = tempfile::tempdir().unwrap();
    let store = acme::store::Store::new(dir.path());
    stored(&store, 1, &["dns.example.test"], &directory);
    let serial = store.current().unwrap().unwrap().serial;
    let file = dir
        .path()
        .join("pki/acme/certificates")
        .join(serial)
        .join("chain.pem");
    let good = std::fs::read_to_string(&file).unwrap();
    for section in [without_version(), mislabeled_key().1] {
        let bad = format!("{good}{section}");
        std::fs::write(&file, &bad).unwrap();
        assert!(certificates::issued(bad.as_bytes(), &key_der(1)).is_err());
        assert!(store.current().is_err());
        assert!(!listeners.serve_stored(&snapshot.node, &store));
        assert!(listeners.acme_waiting());
        assert_eq!(encrypted.served().await, [false; 4]);
    }

    std::fs::write(&file, good).unwrap();
    assert!(listeners.serve_stored(&snapshot.node, &store));
}
