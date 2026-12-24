//! The UDP doors of `console_http3` in the listener set: the bind and the serve with a revision,
//! the stop with one, the certificate of a revision, the tickets apart from DoH3, and `api_listen`
//! with no QUIC.

use std::time::Duration;
use tadoru_core::Revision;

use super::*;

mod alt_svc;

/// How long a test waits for what must come.
const AT_MOST: Duration = Duration::from_secs(10);

/// A snapshot with one plain address, these doors of the API and of the console, `console_http3`
/// as `http3` says, the DoH3 listeners `doh3`, and the two certificate files.
fn doors_over_http3(
    revision: u64,
    plain: SocketAddr,
    (api, console): (&[SocketAddr], &[SocketAddr]),
    http3: bool,
    doh3: &[SocketAddr],
    (certificate, key): (&std::path::Path, &std::path::Path),
) -> Snapshot {
    let list = |addresses: &[SocketAddr]| {
        addresses
            .iter()
            .map(|address| format!("\"{address}\""))
            .collect::<Vec<_>>()
            .join(", ")
    };
    let raw: settings::raw::Node = toml::from_str(&format!(
        "listen = [\"{plain}\"]\nudp_workers = 1\nmetrics_listen = \"\"\n\
         api_listen = [{}]\nconsole_listen = [{}]\nconsole_http3 = {http3}\n\
         http3_listen = [{}]\n\
         tls_certificate_file = {:?}\ntls_private_key_file = {:?}\n",
        list(api),
        list(console),
        list(doh3),
        certificate.display().to_string(),
        key.display().to_string(),
    ))
    .unwrap();
    let node = Node::validate(raw, std::path::Path::new("node.toml")).unwrap();
    Snapshot::new(
        Revision::new(revision),
        node,
        Server::default(),
        settings::Blocking::default(),
        settings::clients::Checked::default(),
        std::collections::BTreeMap::new(),
        std::sync::Arc::default(),
    )
}

/// Bind and commit `snapshot`.
fn apply(listeners: &Listeners, snapshot: &Snapshot, service: &DnsService) {
    listeners.bind_for(snapshot, loaded(snapshot)).unwrap();
    listeners.commit(snapshot, service);
}

/// Whether a UDP socket can be bound on `address` now: nothing holds its port.
fn udp_free(address: SocketAddr) -> bool {
    std::net::UdpSocket::bind(address).is_ok()
}

/// Whether the UDP port of `address` comes free within [`AT_MOST`].
async fn udp_frees(address: SocketAddr) -> bool {
    let start = std::time::Instant::now();
    while !udp_free(address) {
        if start.elapsed() > AT_MOST {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    true
}

/// A client of QUIC with ALPN `h3` that trusts both certificates of [`made`].
fn h3_client() -> quinn::Endpoint {
    let mut roots = rustls::RootCertStore::empty();
    for which in 0..2 {
        roots.add(made(which).leaf.clone()).unwrap();
    }
    let mut tls = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let quic = quinn::crypto::rustls::QuicClientConfig::try_from(tls).unwrap();
    let mut transport = quinn::TransportConfig::default();
    transport.max_concurrent_uni_streams(quinn::VarInt::from_u32(3));
    let mut config = quinn::ClientConfig::new(Arc::new(quic));
    config.transport_config(Arc::new(transport));
    let mut client = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    client.set_default_client_config(config);
    client
}

/// A varint of QUIC.
fn varint(value: usize) -> Vec<u8> {
    match u64::try_from(value).unwrap() {
        small @ 0..=63 => vec![u8::try_from(small).unwrap()],
        middle @ 64..=16_383 => (0x4000 | u16::try_from(middle).unwrap())
            .to_be_bytes()
            .to_vec(),
        large => (0x8000_0000 | u32::try_from(large).unwrap())
            .to_be_bytes()
            .to_vec(),
    }
}

/// An integer of QPACK with a `bits`-bit prefix after the flags of `first`.
fn prefixed(out: &mut Vec<u8>, first: u8, bits: u32, value: usize) {
    let most = (1_usize << bits) - 1;
    if value < most {
        out.push(first | u8::try_from(value).unwrap());
        return;
    }
    out.push(first | u8::try_from(most).unwrap());
    let mut rest = value - most;
    while rest >= 128 {
        out.push(u8::try_from(rest % 128).unwrap() | 0x80);
        rest /= 128;
    }
    out.push(u8::try_from(rest).unwrap());
}

/// The HEADERS frame of `method path` with `token`, each field a literal with a literal name in
/// QPACK, with no dynamic table.
fn head_of(method: &str, path: &str, token: Option<&str>) -> Vec<u8> {
    let bearer = token.map(|token| format!("Bearer {token}"));
    let mut section = vec![0x00, 0x00];
    for (name, value) in [
        (":method", method),
        (":scheme", "https"),
        (":authority", "dns.example.test"),
        (":path", path),
    ]
    .into_iter()
    .chain(bearer.as_deref().map(|bearer| ("authorization", bearer)))
    {
        prefixed(&mut section, 0x20, 3, name.len());
        section.extend_from_slice(name.as_bytes());
        prefixed(&mut section, 0x00, 7, value.len());
        section.extend_from_slice(value.as_bytes());
    }
    let mut frame = vec![0x01];
    frame.extend(varint(section.len()));
    frame.extend(section);
    frame
}

/// The status of `GET path` with [`TOKEN`] over HTTP/3 at `address`, and the leaf that the
/// handshake met. `None` where no door answers.
async fn read_over_http3(
    address: SocketAddr,
    path: &str,
) -> Option<(u16, rustls::pki_types::CertificateDer<'static>)> {
    read_over_http3_as(&h3_client(), address, path).await
}

/// [`read_over_http3`] with a connection of `client`.
async fn read_over_http3_as(
    client: &quinn::Endpoint,
    address: SocketAddr,
    path: &str,
) -> Option<(u16, rustls::pki_types::CertificateDer<'static>)> {
    ask_over_http3(client, address, "GET", path, Some(TOKEN)).await
}

/// What [`read_over_http3_as`] gives for `method`, with `token` or with no credential.
async fn ask_over_http3(
    client: &quinn::Endpoint,
    address: SocketAddr,
    method: &str,
    path: &str,
    token: Option<&str>,
) -> Option<(u16, rustls::pki_types::CertificateDer<'static>)> {
    let asked = async {
        let connection = client
            .connect(address, "dns.example.test")
            .ok()?
            .await
            .ok()?;
        let leaf = connection
            .peer_identity()?
            .downcast::<Vec<rustls::pki_types::CertificateDer<'static>>>()
            .ok()?[0]
            .clone();
        let (mut send, mut recv) = connection.open_bi().await.ok()?;
        send.write_all(&head_of(method, path, token)).await.ok()?;
        send.finish().ok()?;
        let answer = recv.read_to_end(1 << 22).await.ok()?;
        connection.close(quinn::VarInt::from_u32(0), b"");
        Some((status_of(&answer)?, leaf))
    };
    tokio::time::timeout(Duration::from_secs(5), asked)
        .await
        .ok()
        .flatten()
}

/// The `:status` of the HEADERS frame at the start of `answer`: 200 or 404 where its first field line
/// is the entry of that status in the static table of QPACK (RFC 9204 appendix A, index 25 and 27),
/// which is how the server writes it, and 0 for any other.
fn status_of(answer: &[u8]) -> Option<u16> {
    let (&kind, rest) = answer.split_first()?;
    if kind != 0x01 {
        return None;
    }
    // The length of the frame, then the two octets of the prefix of the field section.
    let size = 1_usize << (rest.first()? >> 6);
    let field = *rest.get(size + 2)?;
    const OK: u8 = 0xc0 | 25;
    const NOT_FOUND: u8 = 0xc0 | 27;
    Some(match field {
        OK => 200,
        NOT_FOUND => 404,
        _ => 0,
    })
}

/// No door of the network has the debug report, which the API socket alone serves: `api_listen`,
/// `console_listen` over TCP and `console_listen` over HTTP/3 answer 404 for it, with a token that
/// reads another route there, and with none, by `GET` and by `HEAD`, and with a slash after the path.
/// Break: the route on a door of the network.
#[tokio::test]
async fn no_door_of_the_network_has_the_debug_report() {
    let (listeners, _stopping) = Listeners::new(
        1232,
        tokio::runtime::Handle::current(),
        std::env::temp_dir(),
        crate::secrets::SecretBook::unset(),
    );
    let service = DnsService::new();
    let dir = tempfile::tempdir().unwrap();
    let (chain, key) = placed_pair(dir.path(), 0);
    let (plain, door, api_door) = (free_address(), free_address(), free_address());
    let (_state_dir, state) = api_state();
    listeners.serve_doors(state);
    let on = doors_over_http3(1, plain, (&[api_door], &[door]), true, &[], (&chain, &key));
    apply(&listeners, &on, &service);
    let over_http3 = async |method, path, token| {
        let got = ask_over_http3(&h3_client(), door, method, path, token).await;
        got.map(|(status, _)| status)
    };
    let over_tcp = async |door, method: &str, path, token| {
        let answer = read_with(door, method.parse().unwrap(), path, token).await;
        answer.map(|(answer, _)| answer.status().as_u16())
    };
    for method in ["GET", "HEAD"] {
        let known = "/api/server";
        let held = Some(TOKEN);
        assert_eq!(over_http3(method, known, held).await, Some(200), "{method}");
        for door in [door, api_door] {
            let got = over_tcp(door, method, known, held).await;
            assert_eq!(got, Some(200), "{method} {door}");
        }
        for (path, token) in [
            ("/api/debug-report", Some(TOKEN)),
            ("/api/debug-report", None),
            ("/api/debug-report/", Some(TOKEN)),
            ("/api/debug-report/", None),
        ] {
            let got = over_http3(method, path, token).await;
            assert_eq!(got, Some(404), "HTTP/3: {method} {path}");
            for door in [door, api_door] {
                let got = over_tcp(door, method, path, token).await;
                assert_eq!(got, Some(404), "{door}: {method} {path}");
            }
        }
    }
}

/// With `console_http3` on, a door of `console_listen` answers over HTTP/3 beside its TCP door,
/// with the same token and the same certificate. A revision that turns it off stops the UDP door
/// alone and frees its port, also with a closed connection that still drains, and the TCP door
/// keeps serving. `api_listen` binds no UDP socket. Break: no bind of the UDP door, a `gone`
/// filter that keeps it, a bind on `api_listen`, or no move of the socket at the stop.
#[tokio::test]
async fn a_door_of_the_console_answers_over_http3_with_its_setting() {
    let (listeners, _stopping) = Listeners::new(
        1232,
        tokio::runtime::Handle::current(),
        std::env::temp_dir(),
        crate::secrets::SecretBook::unset(),
    );
    let service = DnsService::new();
    let dir = tempfile::tempdir().unwrap();
    let (chain, key) = placed_pair(dir.path(), 0);
    let plain = free_address();
    let door = free_address();
    let api_door = free_address();
    let (_state_dir, state) = api_state();
    listeners.serve_doors(state);

    let off = doors_over_http3(1, plain, (&[api_door], &[door]), false, &[], (&chain, &key));
    apply(&listeners, &off, &service);
    assert!(udp_free(door), "a door bound UDP with console_http3 off");
    // A client that tried before the door was bound keeps sending its first packet, and its
    // handshake fails once the door is there. Its closed connection drains for many probe timeouts,
    // and the port must still come free at the stop of the door.
    assert!(read_over_http3(door, "/api/server").await.is_none());

    for revision in [2, 3] {
        let on = doors_over_http3(
            revision,
            plain,
            (&[api_door], &[door]),
            true,
            &[],
            (&chain, &key),
        );
        apply(&listeners, &on, &service);
        assert!(
            !udp_free(door),
            "revision {revision}: the UDP door is not bound"
        );
        let (status, leaf) = read_over_http3(door, "/api/server").await.unwrap();
        assert_eq!(status, 200, "revision {revision}");
        assert_eq!(leaf, made(0).leaf);
        assert_eq!(
            read_server(door).await.map(|(status, _)| status),
            Some(http::StatusCode::OK)
        );
        // `api_listen` takes no HTTP/3: nothing holds its UDP port.
        assert!(udp_free(api_door), "api_listen bound a UDP socket");
    }

    let again = doors_over_http3(4, plain, (&[api_door], &[door]), false, &[], (&chain, &key));
    apply(&listeners, &again, &service);
    assert!(udp_frees(door).await, "the UDP door outlived its setting");
    assert_eq!(
        read_server(door).await.map(|(status, _)| status),
        Some(http::StatusCode::OK),
        "the TCP door stopped with the UDP door"
    );
}

/// A revision that takes the address out of `console_listen` stops both doors, and the UDP port
/// comes free once the door drained.
#[tokio::test]
async fn a_dropped_address_stops_its_udp_door() {
    let (listeners, _stopping) = Listeners::new(
        1232,
        tokio::runtime::Handle::current(),
        std::env::temp_dir(),
        crate::secrets::SecretBook::unset(),
    );
    let service = DnsService::new();
    let dir = tempfile::tempdir().unwrap();
    let (chain, key) = placed_pair(dir.path(), 0);
    let plain = free_address();
    let door = free_address();
    let (_state_dir, state) = api_state();
    listeners.serve_doors(state);
    let on = doors_over_http3(1, plain, (&[], &[door]), true, &[], (&chain, &key));
    apply(&listeners, &on, &service);
    assert_eq!(
        read_over_http3(door, "/api/server")
            .await
            .map(|(status, _)| status),
        Some(200)
    );
    let dropped = doors_over_http3(2, plain, (&[], &[]), true, &[], (&chain, &key));
    apply(&listeners, &dropped, &service);
    assert_eq!(listeners.addresses(), vec![plain]);
    assert!(udp_frees(door).await, "the dropped UDP door kept its port");
    assert!(read_over_http3(door, "/api/server").await.is_none());
}

/// A revision with a new certificate serves it on the next handshake of the UDP door, as on the
/// TCP door. The door still issues no ticket after it, and each connection of one client makes a
/// full handshake. Break: a door left out of `install_quic`, or tickets in the configuration of
/// the UDP doors that a reload installs.
#[tokio::test]
async fn a_new_certificate_serves_the_next_handshake_of_the_udp_door() {
    let (listeners, _stopping) = Listeners::new(
        1232,
        tokio::runtime::Handle::current(),
        std::env::temp_dir(),
        crate::secrets::SecretBook::unset(),
    );
    let service = DnsService::new();
    let dir = tempfile::tempdir().unwrap();
    let first_pair = placed_pair(dir.path(), 0);
    let second_pair = placed_pair(dir.path(), 1);
    let plain = free_address();
    let door = free_address();
    let (_state_dir, state) = api_state();
    listeners.serve_doors(state);
    let first = doors_over_http3(
        1,
        plain,
        (&[], &[door]),
        true,
        &[],
        (&first_pair.0, &first_pair.1),
    );
    apply(&listeners, &first, &service);
    assert_eq!(
        read_over_http3(door, "/api/server").await.unwrap().1,
        made(0).leaf
    );
    let other = doors_over_http3(
        2,
        plain,
        (&[], &[door]),
        true,
        &[],
        (&second_pair.0, &second_pair.1),
    );
    apply(&listeners, &other, &service);
    assert_eq!(
        read_over_http3(door, "/api/server").await.unwrap().1,
        made(1).leaf
    );

    let client = offer::Client::new(b"h3");
    let endpoint = client.endpoint();
    for connections in 1..=2 {
        let read = read_over_http3_as(&endpoint, door, "/api/server").await;
        assert_eq!(read, Some((200, made(1).leaf.clone())));
        assert_eq!(client.checked(), connections, "a connection resumed");
        assert_eq!(client.inserted(), 0, "the UDP door issued a ticket");
    }
}

/// New certificate files at the same paths serve on the next handshake of the UDP door and of the
/// TCP door after one look of the watch, with no new revision. Break: a watch that gives the new
/// certificate to the TCP door alone.
#[tokio::test]
async fn new_certificate_files_serve_the_udp_door_after_one_look_of_the_watch() {
    let (listeners, _stopping) = Listeners::new(
        1232,
        tokio::runtime::Handle::current(),
        std::env::temp_dir(),
        crate::secrets::SecretBook::unset(),
    );
    let service = DnsService::new();
    let dir = tempfile::tempdir().unwrap();
    let (chain, key) = placed_pair(dir.path(), 0);
    let (new_chain, new_key) = placed_pair(dir.path(), 1);
    let door = free_address();
    let (_state_dir, state) = api_state();
    listeners.serve_doors(state);
    let snapshot = doors_over_http3(1, free_address(), (&[], &[door]), true, &[], (&chain, &key));
    apply(&listeners, &snapshot, &service);
    let live = settings::Live::new(snapshot);
    let leaves = async || {
        let (status, udp) = read_over_http3(door, "/api/server").await.unwrap();
        assert_eq!(status, 200);
        (udp, read_server(door).await.unwrap().1)
    };
    assert_eq!(leaves().await, (made(0).leaf.clone(), made(0).leaf.clone()));

    std::fs::rename(new_key, key).unwrap();
    std::fs::rename(new_chain, chain).unwrap();
    assert_eq!(
        listeners.watch_certificate(&live, watch::Look::Metadata),
        watch::Watched::Served
    );
    assert_eq!(leaves().await, (made(1).leaf.clone(), made(1).leaf.clone()));
}

/// A ticket of DoH3 opens nothing on a UDP door of the same certificate, though both speak `h3`
/// with the same name: a door resumes nothing. The control: the ticket resumes on DoH3. One store
/// and one verifier serve both clients, because rustls offers a ticket only to a client of the
/// verifier that stored it. Break: the doors built with the keys of DoQ and DoH3.
#[tokio::test]
async fn a_ticket_of_doh3_does_not_open_on_a_udp_door() {
    let dir = tempfile::tempdir().unwrap();
    let (chain, key) = placed_pair(dir.path(), 0);
    let snapshot = serving_tls(1, free_address(), &[free_address()], &chain, &key);
    let built = Configurations::of(
        loaded(&snapshot).unwrap().key,
        server::tls::ClientOffer::Off,
    )
    .unwrap();
    let doh3 = quic_on(built.quic.of(server::quic::Protocol::Http3));
    let door = quic_on(Arc::clone(&built.quic.doors));

    let store = Arc::new(Tickets::default());
    let mut roots = rustls::RootCertStore::empty();
    roots.add(made(0).leaf.clone()).unwrap();
    let checking = Arc::new(Checking {
        inner: rustls::client::WebPkiServerVerifier::builder_with_provider(
            Arc::new(roots),
            Arc::new(rustls::crypto::ring::default_provider()),
        )
        .build()
        .unwrap(),
        checked: std::sync::atomic::AtomicUsize::new(0),
        at: None,
    });
    let mut tls = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .dangerous()
    .with_custom_certificate_verifier(Arc::clone(&checking) as _)
    .with_no_client_auth();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    tls.resumption = rustls::client::Resumption::store(Arc::clone(&store) as _);
    let quic = quinn::crypto::rustls::QuicClientConfig::try_from(tls).unwrap();
    let mut client = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    client.set_default_client_config(quinn::ClientConfig::new(Arc::new(quic)));
    let inserted = || store.inserted.load(std::sync::atomic::Ordering::SeqCst);

    // Each connection to DoH3 leaves a ticket in the store, which the next connection offers.
    let mut tickets = 0;
    for (endpoint, checked, issues) in [(&doh3, 1, true), (&doh3, 1, true), (&door, 2, false)] {
        let connection = client
            .connect(endpoint.local_addr().unwrap(), "dns.example.test")
            .unwrap()
            .await
            .unwrap();
        let start = std::time::Instant::now();
        while issues && inserted() <= tickets {
            assert!(start.elapsed() < AT_MOST, "no ticket arrived");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        tickets = inserted();
        connection.close(quinn::VarInt::from_u32(0), b"");
        assert_eq!(checking.checked(), checked, "{:?}", endpoint.local_addr());
    }
    assert!(
        store.offered.load(std::sync::atomic::Ordering::SeqCst) >= 2,
        "the client offered no ticket, so the test proves nothing"
    );
    for endpoint in [doh3, door] {
        endpoint.close(quinn::VarInt::from_u32(0), b"");
    }
}

/// A connection over HTTP/3 to `address` whose handshake is confirmed by one request, so a close
/// of the application reaches it as such: before that, QUIC sends it as a close of the transport
/// (RFC 9000 section 10.2.3). The endpoint of the client goes with it.
async fn confirmed(address: SocketAddr) -> (quinn::Endpoint, quinn::Connection) {
    let client = h3_client();
    let connection = client
        .connect(address, "dns.example.test")
        .unwrap()
        .await
        .unwrap();
    let (mut send, mut recv) = connection.open_bi().await.unwrap();
    send.write_all(&head_of("GET", "/api/server", Some(TOKEN)))
        .await
        .unwrap();
    send.finish().unwrap();
    assert_eq!(
        status_of(&recv.read_to_end(1 << 22).await.unwrap()),
        Some(200)
    );
    (client, connection)
}

/// The code of the close of the application that ends `connection`, within [`AT_MOST`].
async fn closed_with(connection: &quinn::Connection) -> u64 {
    match tokio::time::timeout(AT_MOST, connection.closed())
        .await
        .unwrap()
    {
        quinn::ConnectionError::ApplicationClosed(close) => close.error_code.into_inner(),
        other => panic!("no close of the application: {other:?}"),
    }
}

/// The close of the UDP doors at the stop of the process reaches a client at once: its connection
/// ends with `H3_NO_ERROR`, not at its idle timeout. It also reaches a door that a revision removed
/// and that still drains a request whose head never came, which would else hold it for 10 seconds.
/// Break: no close of the doors, or a close of the doors that serve alone.
#[tokio::test]
async fn the_stop_of_the_process_closes_the_udp_doors() {
    let (listeners, _stopping) = Listeners::new(
        1232,
        tokio::runtime::Handle::current(),
        std::env::temp_dir(),
        crate::secrets::SecretBook::unset(),
    );
    let service = DnsService::new();
    let dir = tempfile::tempdir().unwrap();
    let (chain, key) = placed_pair(dir.path(), 0);
    let plain = free_address();
    let door = free_address();
    let removed = free_address();
    let (_state_dir, state) = api_state();
    listeners.serve_doors(state);
    let both = doors_over_http3(1, plain, (&[], &[door, removed]), true, &[], (&chain, &key));
    apply(&listeners, &both, &service);
    let (_client, connection) = confirmed(door).await;
    let (_other, draining) = confirmed(removed).await;
    // Half a head, so the request waits for the rest and the drain of its door waits for it.
    let (mut send, _recv) = draining.open_bi().await.unwrap();
    send.write_all(&[0x01, 0x20]).await.unwrap();
    // The door takes the stream before the revision, so its drain waits for it.
    tokio::time::sleep(Duration::from_millis(200)).await;
    let one = doors_over_http3(2, plain, (&[], &[door]), true, &[], (&chain, &key));
    apply(&listeners, &one, &service);
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(
        draining.close_reason().is_none(),
        "the removed door did not drain"
    );

    let closing = std::time::Instant::now();
    listeners.close_doors(CLOSE_FLUSH).await;
    assert_eq!(closed_with(&connection).await, 0x100);
    assert_eq!(closed_with(&draining).await, 0x100);
    assert!(
        closing.elapsed() < Duration::from_secs(5),
        "the close waited for the drain: {:?}",
        closing.elapsed()
    );
}
