//! The stop of a UDP door at its deadline: each connection closes with `H3_NO_ERROR`, by the one
//! deadline of the stop, and no abort or panic lets quinn close it with code 0 (task 20a, review
//! HD-Y-104, DB-P-002, DB-P-003).

use super::*;

/// A client that gives the server no unidirectional stream, so the setup of HTTP/3 waits on the
/// connection up to its deadline, and its endpoint, which must outlive it.
async fn stalled_setup(
    address: SocketAddr,
    root: &CertificateDer<'static>,
) -> (quinn::Endpoint, quinn::Connection) {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(root.clone()).unwrap();
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls).unwrap();
    let mut transport = quinn::TransportConfig::default();
    transport.max_concurrent_uni_streams(quinn::VarInt::from_u32(0));
    let mut config = quinn::ClientConfig::new(Arc::new(crypto));
    config.transport_config(Arc::new(transport));
    let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    endpoint.set_default_client_config(config);
    let connection = endpoint.connect(address, NAME).unwrap().await.unwrap();
    (endpoint, connection)
}

/// A door whose task is aborted while a connection waits in the setup of HTTP/3 closes it with
/// `H3_NO_ERROR`. Once its setup ended, `h3` closes with `H3_NO_ERROR` when it drops, but before
/// that only the handle that the task holds does, before the last one drops. Break: no `Closer`,
/// and quinn closes it with code 0 (reviews HD-Y-104, DB-P-003).
#[tokio::test]
async fn an_aborted_door_closes_its_connections_with_no_error() {
    let (certified, root) = certificate();
    let places = Places::default();
    let served = door(
        Probe::default().router(),
        &places,
        crate::tls::quic_config(certified).unwrap(),
    );
    let (_endpoint, connection) = stalled_setup(served.address, &root).await;
    // The attempt leaves the threshold once it took its seat, after its `Closer`; its setup then
    // waits for a stream for 10 seconds.
    assert!(crate::testing::within(AT_MOST, || places.pressing_now() == 0).await);
    assert!(connection.close_reason().is_none(), "the setup ended");
    served.task.abort();
    assert_eq!(closed_with(&connection).await, NO_ERROR);
}

/// A stop with a request that never ends closes the connection with `H3_NO_ERROR` by the one
/// deadline of the stop, and the door never reaches its abort. The client sees the close within
/// the drain of 300 ms and a tolerance for a loaded machine. Break: the drain of the connection
/// after its GOAWAY, on its own clock, and the door aborts at the deadline (review DB-P-002).
#[tokio::test]
async fn a_stop_closes_by_its_deadline_without_an_abort() {
    let (certified, root) = certificate();
    let probe = Probe::default();
    let places = Places::new(Limits {
        drain: Duration::from_millis(300),
        ..Limits::default()
    });
    let mut served = door(
        probe.router(),
        &places,
        crate::tls::quic_config(certified).unwrap(),
    );
    let client = Client::of(&root);
    let connection = client.connect(served.address).await.unwrap();
    let asking = connection.clone();
    let _held = tokio::spawn(async move { ask(&asking, "POST", "/gated").await });
    assert!(crate::testing::within(AT_MOST, || probe.entered() == 1).await);
    let stopped = std::time::Instant::now();
    let _ = served.stop.take().unwrap().send(());
    assert_eq!(closed_with(&connection).await, NO_ERROR);
    let took = stopped.elapsed();
    assert!(
        took < Duration::from_millis(300) + OVERRUN,
        "the close came past the deadline: {took:?}"
    );
    tokio::time::timeout(AT_MOST, &mut served.task)
        .await
        .expect("the door ended within its deadline")
        .unwrap();
    assert_eq!(
        places.forced.load(Ordering::SeqCst),
        0,
        "the door aborted a connection"
    );
}
