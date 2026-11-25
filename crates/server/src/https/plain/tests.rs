//! The tests of the three modes of a plain HTTP address. Each runs real sockets on loopback, and
//! each wait has a deadline.

use std::collections::{BTreeMap, HashMap};
use std::sync::Mutex;
use std::time::Duration;

use arc_swap::ArcSwap;
use base64::Engine as _;
use dns_proto::RecordType;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::task::JoinHandle;

use super::*;
use crate::https::challenge::Tokens;
use crate::https::{FORBIDDEN, bind};
use crate::proxy::Header;
use crate::testing::{proxy_v1, proxy_v2, zones};

/// How long any one wait of these tests may take before the test fails.
const PATIENCE: Duration = Duration::from_secs(5);

/// The path of the token that the tests keep pending.
const TOKEN_PATH: &str = "/.well-known/acme-challenge/tok_1";

/// A query for `example.test A`, as the `dns` variable of a GET.
fn dns_variable() -> String {
    let mut bytes = vec![0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    bytes.extend_from_slice(b"\x07example\x04test\x00");
    bytes.extend_from_slice(&RecordType::A.value().to_be_bytes());
    bytes.extend_from_slice(&1u16.to_be_bytes());
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

/// A GET of DoH, naming the client in `X-Forwarded-For`, with `extra` header lines.
fn doh_get(extra: &str) -> Vec<u8> {
    format!(
        "GET /dns-query?dns={} HTTP/1.1\r\nHost: dns\r\nX-Forwarded-For: 198.51.100.7\r\n{extra}\r\n",
        dns_variable()
    )
    .into_bytes()
}

/// A GET of `path`.
fn get(path: &str) -> Vec<u8> {
    format!("GET {path} HTTP/1.1\r\nHost: dns.example.test\r\n\r\n").into_bytes()
}

/// What a test runs: one plain listener, its settings, the places of its responder, the tokens,
/// and the service.
struct Running {
    address: SocketAddr,
    http: LiveHttp,
    slots: Arc<Semaphore>,
    headers: Arc<Semaphore>,
    hold: Arc<Hold>,
    tokens: Arc<Mutex<HashMap<String, String>>>,
    service: DnsService,
    task: JoinHandle<std::io::Result<()>>,
}

impl Drop for Running {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// How a test starts its listener.
struct Setup<'a> {
    mode: Option<Mode>,
    trust: &'a [&'a str],
    /// The load balancer of `proxy_protocol_from`, if any.
    listed: Option<&'a str>,
    connections: u16,
    bounds: Bounds,
    held: bool,
}

impl Default for Setup<'_> {
    fn default() -> Self {
        Self {
            mode: Some(Mode::Shared),
            trust: &["10.0.0.0/8"],
            listed: None,
            connections: 1000,
            bounds: Bounds::RESPONDER,
            held: false,
        }
    }
}

/// The settings of the listener at `address` in `mode`, trusting `trust`.
fn http_of(address: SocketAddr, mode: Option<Mode>, trust: &[&str], tokens: &Tokens) -> Http {
    let modes: BTreeMap<SocketAddr, Mode> = mode.into_iter().map(|mode| (address, mode)).collect();
    Http::new(
        String::from("/dns-query"),
        "X-Forwarded-For",
        crate::testing::access_list(trust),
    )
    .unwrap()
    .with_modes(modes, tokens.clone())
}

fn start(setup: Setup<'_>) -> Running {
    let bound = bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let address = bound.address();
    let table: Arc<Mutex<HashMap<String, String>>> = Arc::default();
    table
        .lock()
        .unwrap()
        .insert(String::from("tok_1"), String::from("tok_1.thumbprint"));
    let tokens = {
        let table = Arc::clone(&table);
        Tokens::new(move |token| table.lock().unwrap().get(token).cloned())
    };
    let http = Arc::new(ArcSwap::from_pointee(http_of(
        address,
        setup.mode,
        setup.trust,
        &tokens,
    )));
    let service = DnsService::new();
    service.reload(
        tadoru_core::Revision::new(1),
        pipeline::Settings {
            zones: zones(),
            rates: tadoru_core::RateLimits::off().with_connections(setup.connections),
            http_trust: crate::testing::access_list(setup.trust),
            proxy_protocol_from: setup
                .listed
                .map(|peer| dns_proto::IpNet::parse(peer).unwrap())
                .into_iter()
                .collect(),
            ..pipeline::Settings::default()
        },
    );
    let hold = Arc::new(Hold::default());
    let responder = Responder {
        slots: Arc::new(Semaphore::new(challenge::CONNECTIONS)),
        headers: Arc::new(Semaphore::new(HEADERS)),
        bounds: setup.bounds,
        hold: setup.held.then(|| Arc::clone(&hold)),
    };
    let slots = Arc::clone(&responder.slots);
    let headers = Arc::clone(&responder.headers);
    let task = tokio::spawn(serve_plain_within(
        bound,
        address,
        Arc::clone(&http),
        service.clone(),
        1232,
        responder,
    ));
    Running {
        address,
        http,
        slots,
        headers,
        hold,
        tokens: table,
        service,
        task,
    }
}

impl Running {
    /// A revision of the listener settings: `mode` for the address, trusting `trust`.
    fn revise(&self, mode: Option<Mode>, trust: &[&str]) {
        let tokens = {
            let table = Arc::clone(&self.tokens);
            Tokens::new(move |token| table.lock().unwrap().get(token).cloned())
        };
        self.http
            .store(Arc::new(http_of(self.address, mode, trust, &tokens)));
    }

    /// Wait until `free` places of the responder are free.
    async fn free(&self, free: usize) {
        free_in(&self.slots, free).await;
    }

    /// Wait until `free` places of the PROXY headers are free.
    async fn free_headers(&self, free: usize) {
        free_in(&self.headers, free).await;
    }

    /// Wait for the task of the next held connection, inside [`PATIENCE`].
    async fn reached(&self) {
        tokio::time::timeout(PATIENCE, self.hold.reached.acquire())
            .await
            .expect("the accept")
            .unwrap()
            .forget();
    }
}

/// Wait until `free` places of `pool` are free, inside [`PATIENCE`].
async fn free_in(pool: &Arc<Semaphore>, free: usize) {
    let waited = Arc::clone(pool);
    tokio::time::timeout(PATIENCE, async move {
        while waited.available_permits() != free {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("{} places free, not {free}", pool.available_permits()));
}

/// A connection to `address` from `from`, inside [`PATIENCE`].
async fn connect_from(address: SocketAddr, from: &str) -> TcpStream {
    let socket = tokio::net::TcpSocket::new_v4().unwrap();
    socket.bind(format!("{from}:0").parse().unwrap()).unwrap();
    tokio::time::timeout(PATIENCE, socket.connect(address))
        .await
        .expect("the connect")
        .unwrap()
}

/// Send `request` on a new connection to `address`, and read until the server closes it. The
/// connect, the write and the read each have [`PATIENCE`].
async fn exchange(address: SocketAddr, request: &[u8]) -> Vec<u8> {
    let mut stream = tokio::time::timeout(PATIENCE, TcpStream::connect(address))
        .await
        .expect("the connect")
        .unwrap();
    rest(&mut stream, request).await
}

/// Send `request` on `stream`, and read until the server closes it. The write and the read each
/// have [`PATIENCE`].
async fn rest(stream: &mut TcpStream, request: &[u8]) -> Vec<u8> {
    // A failed write is a server that closed already, which the read shows.
    let _ = tokio::time::timeout(PATIENCE, stream.write_all(request))
        .await
        .expect("the write");
    read_out(stream).await
}

/// Read until the server closes `stream`, inside [`PATIENCE`]. A reset ends the read too.
async fn read_out(stream: &mut TcpStream) -> Vec<u8> {
    let mut reply = Vec::new();
    tokio::time::timeout(PATIENCE, async {
        let mut buffer = [0u8; 4096];
        while let Ok(read @ 1..) = stream.read(&mut buffer).await {
            reply.extend_from_slice(&buffer[..read]);
        }
    })
    .await
    .expect("the server closed the connection");
    reply
}

/// The status of an HTTP/1.1 reply, and its body.
fn status(reply: &[u8]) -> Option<(u16, Vec<u8>)> {
    let end = reply.windows(4).position(|window| window == b"\r\n\r\n")?;
    let head = std::str::from_utf8(&reply[..end]).ok()?;
    let code = head.strip_prefix("HTTP/1.1 ")?.get(..3)?.parse().ok()?;
    Some((code, reply[end + 4..].to_vec()))
}

/// The status of a reply, or 0 for none.
fn code(reply: &[u8]) -> u16 {
    status(reply).map_or(0, |(code, _)| code)
}

/// A pending token is answered from any address, and DoH from a stranger gets 403 after its
/// head, with its body withheld, and the connection closes. On an address of the challenge alone
/// the same request gets 404, and on an address of DoH alone the 403 comes before any octet.
#[tokio::test]
async fn a_challenge_from_any_address_is_answered_and_doh_from_it_is_forbidden() {
    let shared = start(Setup::default());
    let found = exchange(shared.address, &get(TOKEN_PATH)).await;
    assert_eq!(
        status(&found),
        Some((200, b"tok_1.thumbprint".to_vec())),
        "{}",
        String::from_utf8_lossy(&found)
    );
    let lower = String::from_utf8_lossy(&found).to_ascii_lowercase();
    assert!(
        lower.contains("content-type: application/octet-stream"),
        "{lower}"
    );
    for path in [
        "/.well-known/acme-challenge/other",
        "/.well-known/acme-challenge/",
        "/.well-known/acme-challenge/tok_1/",
        "/.well-known/acme-challenge/tok%5F1",
        "/.well-known/acme-challenge/../tok_1",
    ] {
        assert_eq!(
            code(&exchange(shared.address, &get(path)).await),
            404,
            "{path}"
        );
    }
    let post = format!("POST {TOKEN_PATH} HTTP/1.1\r\nHost: a\r\nContent-Length: 0\r\n\r\n");
    assert_eq!(code(&exchange(shared.address, post.as_bytes()).await), 404);

    // DoH with its body withheld: the 403 comes after the head, and the connection closes.
    let doh = String::from(
        "POST /dns-query HTTP/1.1\r\nHost: dns\r\nContent-Type: application/dns-message\r\nContent-Length: 100\r\n\r\n",
    );
    let forbidden = exchange(shared.address, doh.as_bytes()).await;
    assert_eq!(
        code(&forbidden),
        403,
        "{}",
        String::from_utf8_lossy(&forbidden)
    );
    assert_eq!(code(&exchange(shared.address, &doh_get("")).await), 403);

    let alone = start(Setup {
        mode: Some(Mode::Challenge),
        ..Setup::default()
    });
    assert_eq!(code(&exchange(alone.address, doh.as_bytes()).await), 404);
    assert_eq!(code(&exchange(alone.address, &get(TOKEN_PATH)).await), 200);

    let doh_alone = start(Setup {
        mode: Some(Mode::Doh),
        ..Setup::default()
    });
    let mut stream = TcpStream::connect(doh_alone.address).await.unwrap();
    assert_eq!(
        read_out(&mut stream).await,
        FORBIDDEN,
        "before a byte is sent"
    );
}

/// A proxy of `http_trust` is served over HTTP/1.1 and HTTP/2 with prior knowledge, and no client
/// cap counts it. Its GET of a pending token is answered too. The control: with the cap of one
/// connection, a stranger's second connection is closed at the accept.
#[tokio::test]
async fn a_trusted_sender_is_served_and_exempt_from_the_client_cap() {
    let shared = start(Setup {
        trust: &["127.0.0.1"],
        connections: 1,
        ..Setup::default()
    });
    let mut first = TcpStream::connect(shared.address).await.unwrap();
    let mut second = TcpStream::connect(shared.address).await.unwrap();
    for stream in [&mut first, &mut second] {
        let mut request = doh_get("");
        request.extend_from_slice(&get(TOKEN_PATH));
        // Two requests on one kept-alive connection: DoH, then the token.
        stream.write_all(&request).await.unwrap();
        let mut reply = Vec::new();
        tokio::time::timeout(PATIENCE, async {
            let mut buffer = [0u8; 4096];
            while !String::from_utf8_lossy(&reply).contains("tok_1.thumbprint") {
                let read = stream.read(&mut buffer).await.unwrap();
                assert_ne!(read, 0, "closed: {}", String::from_utf8_lossy(&reply));
                reply.extend_from_slice(&buffer[..read]);
            }
        })
        .await
        .expect("both answers");
        let text = String::from_utf8_lossy(&reply);
        assert!(text.starts_with("HTTP/1.1 200"), "{text}");
        assert!(text.contains("application/dns-message"), "{text}");
    }

    // HTTP/2 with prior knowledge.
    let socket = TcpStream::connect(shared.address).await.unwrap();
    let (mut sender, connection) = hyper::client::conn::http2::handshake(
        hyper_util::rt::TokioExecutor::new(),
        hyper_util::rt::TokioIo::new(socket),
    )
    .await
    .unwrap();
    tokio::spawn(connection);
    let request = http::Request::get(format!("http://dns/dns-query?dns={}", dns_variable()))
        .header("x-forwarded-for", "198.51.100.7")
        .body(http_body_util::Empty::<bytes::Bytes>::new())
        .unwrap();
    let answered = tokio::time::timeout(PATIENCE, sender.send_request(request))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(answered.status(), http::StatusCode::OK);

    // The control: a stranger holds its one connection, and its second closes at once.
    let strangers = start(Setup {
        connections: 1,
        ..Setup::default()
    });
    let _held = TcpStream::connect(strangers.address).await.unwrap();
    strangers.free(63).await;
    assert_eq!(exchange(strangers.address, &get(TOKEN_PATH)).await, b"");
}

/// A load balancer in `proxy_protocol_from` and not in `http_trust`: the source that its header
/// names is the sender, so a stranger behind it is not trusted, and neither is the load balancer
/// after `LOCAL`. The control: a source in `http_trust` is served. On an address of DoH alone the
/// stranger gets the fixed 403.
#[tokio::test]
async fn a_load_balancer_makes_no_relayed_client_trusted() {
    let shared = start(Setup {
        trust: &["198.51.100.9"],
        listed: Some("127.0.0.1"),
        ..Setup::default()
    });
    let naming = |source: &str| {
        proxy_v2(
            Header::Proxied {
                source: SocketAddr::new(source.parse().unwrap(), 40000),
                destination: "203.0.113.1:80".parse().unwrap(),
            },
            crate::proxy::Carrier::Stream,
            b"",
        )
    };
    let through = |header: Vec<u8>, request: Vec<u8>| {
        let address = shared.address;
        async move {
            let mut both = header;
            both.extend_from_slice(&request);
            exchange(address, &both).await
        }
    };
    assert_eq!(
        code(&through(naming("198.51.100.7"), doh_get("Connection: close\r\n")).await),
        403
    );
    assert_eq!(
        code(&through(naming("198.51.100.7"), get(TOKEN_PATH)).await),
        200
    );
    assert_eq!(
        code(&through(naming("198.51.100.9"), doh_get("Connection: close\r\n")).await),
        200
    );
    assert_eq!(
        code(&through(proxy_v1(Header::Local), doh_get("Connection: close\r\n")).await),
        403
    );

    let doh_alone = start(Setup {
        mode: Some(Mode::Doh),
        trust: &["198.51.100.9"],
        listed: Some("127.0.0.1"),
        ..Setup::default()
    });
    let mut both = naming("198.51.100.7");
    both.extend_from_slice(&doh_get(""));
    assert_eq!(exchange(doh_alone.address, &both).await, FORBIDDEN);
}

/// The 65th connection of the responder is closed with nothing written, once 64 hold their
/// places, and a place that comes back serves the next one. The client cap is far above 65, so
/// only the places refuse.
#[tokio::test]
async fn the_65th_connection_of_the_responder_is_refused() {
    let shared = start(Setup {
        bounds: Bounds {
            read: Duration::from_secs(60),
            ..Bounds::RESPONDER
        },
        ..Setup::default()
    });
    let mut held = Vec::new();
    for _ in 0..64 {
        held.push(TcpStream::connect(shared.address).await.unwrap());
    }
    shared.free(0).await;
    assert_eq!(
        exchange(shared.address, &get(TOKEN_PATH)).await,
        b"",
        "the 65th"
    );
    assert_eq!(shared.slots.available_permits(), 0);

    let mut first = held.remove(0);
    assert_eq!(
        code(&rest(&mut first, &get(TOKEN_PATH)).await),
        200,
        "a held one"
    );
    drop(first);
    shared.free(1).await;
    assert_eq!(
        code(&exchange(shared.address, &get(TOKEN_PATH)).await),
        200,
        "after a place came back"
    );
}

/// A load balancer whose PROXY headers stall holds places of its own on a shared address, apart
/// from those of the responder, so 64 of them refuse the 65th and leave the responder free. A
/// header that names a proxy of `http_trust` gives its place back while its connection stays. On
/// an address of DoH alone, a header takes no place.
#[tokio::test]
async fn a_stalled_proxy_header_holds_a_place_of_its_own() {
    let shared = start(Setup {
        trust: &["198.51.100.9"],
        listed: Some("127.0.0.1"),
        ..Setup::default()
    });
    let mut stalled = Vec::new();
    for _ in 0..64 {
        stalled.push(TcpStream::connect(shared.address).await.unwrap());
    }
    shared.free_headers(0).await;
    assert_eq!(shared.slots.available_permits(), 64, "the responder");
    assert_eq!(
        exchange(shared.address, &get(TOKEN_PATH)).await,
        b"",
        "the 65th"
    );

    drop(stalled.pop());
    shared.free_headers(1).await;
    let mut proxy = TcpStream::connect(shared.address).await.unwrap();
    shared.free_headers(0).await;
    proxy
        .write_all(&proxy_v2(
            Header::Proxied {
                source: "198.51.100.9:40000".parse().unwrap(),
                destination: "203.0.113.1:80".parse().unwrap(),
            },
            crate::proxy::Carrier::Stream,
            b"",
        ))
        .await
        .unwrap();
    shared.free_headers(1).await;
    assert_eq!(
        shared.slots.available_permits(),
        64,
        "a proxy takes no place"
    );
    let reply = rest(&mut proxy, &doh_get("Connection: close\r\n")).await;
    assert_eq!(code(&reply), 200, "the proxy kept its connection");

    let doh_alone = start(Setup {
        mode: Some(Mode::Doh),
        listed: Some("127.0.0.1"),
        held: true,
        ..Setup::default()
    });
    let _stalled = TcpStream::connect(doh_alone.address).await.unwrap();
    doh_alone.reached().await;
    assert_eq!(doh_alone.headers.available_permits(), 64);
    assert_eq!(doh_alone.slots.available_permits(), 64);
    doh_alone.hold.go.add_permits(1);
}

/// Strangers that hold all 64 places of the responder close no load balancer that relays a
/// proxy: its header waits in a place of its own, and the DoH of the proxy gets 200. A header
/// that names a stranger then finds no place of the responder and is closed, until a place comes
/// back.
#[tokio::test]
async fn strangers_that_hold_the_responder_close_no_relayed_proxy() {
    let shared = start(Setup {
        trust: &["198.51.100.9"],
        listed: Some("127.0.0.2"),
        bounds: Bounds {
            read: Duration::from_secs(60),
            ..Bounds::RESPONDER
        },
        ..Setup::default()
    });
    let mut held = Vec::new();
    for _ in 0..64 {
        held.push(connect_from(shared.address, "127.0.0.1").await);
    }
    shared.free(0).await;
    let relayed = |source: &str, request: Vec<u8>| {
        let address = shared.address;
        let mut both = proxy_v2(
            Header::Proxied {
                source: SocketAddr::new(source.parse().unwrap(), 40000),
                destination: "203.0.113.1:80".parse().unwrap(),
            },
            crate::proxy::Carrier::Stream,
            b"",
        );
        both.extend_from_slice(&request);
        async move {
            let mut stream = connect_from(address, "127.0.0.2").await;
            rest(&mut stream, &both).await
        }
    };
    let proxied = relayed("198.51.100.9", doh_get("Connection: close\r\n")).await;
    assert_eq!(code(&proxied), 200, "{}", String::from_utf8_lossy(&proxied));
    assert_eq!(
        relayed("198.51.100.7", get(TOKEN_PATH)).await,
        b"",
        "no place"
    );

    drop(held.pop());
    shared.free(1).await;
    assert_eq!(
        code(&relayed("198.51.100.7", get(TOKEN_PATH)).await),
        200,
        "a place came back"
    );
}

/// A head that does not arrive inside the read bound closes the connection with no answer, and
/// the same head sent at once is answered. A body past the bound gets 413, and one that stalls
/// past the read bound gets 408.
#[tokio::test]
async fn a_slow_head_a_long_body_and_a_stalled_body_are_refused() {
    let shared = start(Setup {
        bounds: Bounds {
            read: Duration::from_millis(300),
            ..Bounds::RESPONDER
        },
        ..Setup::default()
    });
    let mut slow = TcpStream::connect(shared.address).await.unwrap();
    slow.write_all(b"GET /.well-known/acme-challenge/tok_1 HTTP/1.1\r\n")
        .await
        .unwrap();
    let reply = read_out(&mut slow).await;
    assert_ne!(code(&reply), 200, "{}", String::from_utf8_lossy(&reply));
    assert_eq!(
        code(&exchange(shared.address, &get(TOKEN_PATH)).await),
        200,
        "the control"
    );

    let with_body = |length: usize| {
        let mut request =
            format!("GET {TOKEN_PATH} HTTP/1.1\r\nHost: a\r\nContent-Length: {length}\r\n\r\n")
                .into_bytes();
        request.resize(request.len() + length, b'x');
        request
    };
    assert_eq!(code(&exchange(shared.address, &with_body(1024)).await), 200);
    assert_eq!(code(&exchange(shared.address, &with_body(1025)).await), 413);
    let stalled =
        format!("GET {TOKEN_PATH} HTTP/1.1\r\nHost: a\r\nContent-Length: 100\r\n\r\nshort");
    assert_eq!(
        code(&exchange(shared.address, stalled.as_bytes()).await),
        408
    );
}

/// HTTP/1.0 gets 505 before a lookup. A head past 16 KiB is no answer. Two requests in one
/// write get one answer, because the responder serves one request on a connection. HTTP/2 with
/// prior knowledge from a stranger gets no answer of HTTP/2.
#[tokio::test]
async fn the_responder_serves_one_request_of_http_1_1() {
    let shared = start(Setup::default());
    let old = format!("GET {TOKEN_PATH} HTTP/1.0\r\nHost: a\r\n\r\n");
    let reply = exchange(shared.address, old.as_bytes()).await;
    assert!(
        String::from_utf8_lossy(&reply).contains(" 505 "),
        "{}",
        String::from_utf8_lossy(&reply)
    );

    let big = format!(
        "GET {TOKEN_PATH} HTTP/1.1\r\nHost: a\r\nX-Big: {}\r\n\r\n",
        "x".repeat(20 * 1024)
    );
    assert_ne!(code(&exchange(shared.address, big.as_bytes()).await), 200);
    let small = format!(
        "GET {TOKEN_PATH} HTTP/1.1\r\nHost: a\r\nX-Big: {}\r\n\r\n",
        "x".repeat(4 * 1024)
    );
    assert_eq!(
        code(&exchange(shared.address, small.as_bytes()).await),
        200,
        "the control"
    );

    let mut two = get(TOKEN_PATH);
    two.extend_from_slice(&get(TOKEN_PATH));
    let reply = exchange(shared.address, &two).await;
    assert_eq!(
        String::from_utf8_lossy(&reply).matches("HTTP/1.1 ").count(),
        1,
        "{}",
        String::from_utf8_lossy(&reply)
    );

    let reply = exchange(shared.address, b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n").await;
    // The first frame of an HTTP/2 server is its SETTINGS, of type 4 in its fourth octet.
    assert!(
        reply.is_empty() || reply.starts_with(b"HTTP/1.1 "),
        "{reply:?}"
    );
}

/// The responder of an address of `acme_http_listen` alone reads no PROXY header, so a load
/// balancer that sends one makes a malformed request and gets no token, while a request with no
/// header from the same peer gets it.
#[tokio::test]
async fn a_proxy_header_on_the_responder_alone_is_no_request() {
    let alone = start(Setup {
        mode: Some(Mode::Challenge),
        trust: &["198.51.100.9"],
        listed: Some("127.0.0.1"),
        ..Setup::default()
    });
    assert_eq!(code(&exchange(alone.address, &get(TOKEN_PATH)).await), 200);
    let mut prefixed = proxy_v1(Header::Proxied {
        source: "198.51.100.9:40000".parse().unwrap(),
        destination: "203.0.113.1:80".parse().unwrap(),
    });
    prefixed.extend_from_slice(&get(TOKEN_PATH));
    let reply = exchange(alone.address, &prefixed).await;
    assert_ne!(code(&reply), 200, "{}", String::from_utf8_lossy(&reply));
    prefixed = proxy_v1(Header::Proxied {
        source: "198.51.100.9:40000".parse().unwrap(),
        destination: "203.0.113.1:80".parse().unwrap(),
    });
    prefixed.extend_from_slice(&doh_get(""));
    let reply = exchange(alone.address, &prefixed).await;
    assert_ne!(code(&reply), 200, "{}", String::from_utf8_lossy(&reply));
}

/// Each request of a proxy reads the mode of the revision that answers it. From the shared mode to
/// the challenge alone: the token is still answered, and the next DoH request gets no answer and
/// ends the connection. From DoH alone to the shared mode: the path of the challenge goes from 404
/// to 200 on the same connection.
#[tokio::test]
async fn each_request_of_a_proxy_reads_the_mode_of_its_revision() {
    let shared = start(Setup {
        trust: &["127.0.0.1"],
        ..Setup::default()
    });
    let mut proxy = TcpStream::connect(shared.address).await.unwrap();
    assert_eq!(code(&one(&mut proxy, &doh_get("")).await), 200);
    shared.revise(Some(Mode::Challenge), &["127.0.0.1"]);
    assert_eq!(code(&one(&mut proxy, &get(TOKEN_PATH)).await), 200);
    assert_eq!(
        rest(&mut proxy, &doh_get("")).await,
        b"",
        "DoH after the address left http_listen"
    );

    let doh_alone = start(Setup {
        mode: Some(Mode::Doh),
        trust: &["127.0.0.1"],
        ..Setup::default()
    });
    let mut proxy = TcpStream::connect(doh_alone.address).await.unwrap();
    assert_eq!(code(&one(&mut proxy, &get(TOKEN_PATH)).await), 404);
    doh_alone.revise(Some(Mode::Shared), &["127.0.0.1"]);
    assert_eq!(code(&one(&mut proxy, &get(TOKEN_PATH)).await), 200);
}

/// One answer on a kept-alive connection: send `request`, and read one response with its body.
async fn one(stream: &mut TcpStream, request: &[u8]) -> Vec<u8> {
    stream.write_all(request).await.unwrap();
    let mut reply = Vec::new();
    tokio::time::timeout(PATIENCE, async {
        let mut buffer = [0u8; 4096];
        loop {
            if let Some((head, body)) = String::from_utf8_lossy(&reply).split_once("\r\n\r\n") {
                let length = head
                    .lines()
                    .find_map(|line| {
                        let (name, value) = line.split_once(':')?;
                        name.eq_ignore_ascii_case("content-length")
                            .then(|| value.trim().parse::<usize>().ok())?
                    })
                    .unwrap_or(0);
                if body.len() >= length {
                    return;
                }
            }
            let read = stream.read(&mut buffer).await.unwrap();
            assert_ne!(read, 0, "closed: {}", String::from_utf8_lossy(&reply));
            reply.extend_from_slice(&buffer[..read]);
        }
    })
    .await
    .expect("one answer");
    reply
}

/// A connection keeps what its accept read: a revision between its accept and the first run of
/// its task does not change its way. A stranger accepted in the shared mode gets the token after a
/// revision to DoH alone, and a new connection then gets the fixed 403. A connection of the
/// responder that is open across a revision keeps its bounds too.
#[tokio::test]
async fn a_connection_keeps_the_intake_of_its_accept() {
    let shared = start(Setup {
        held: true,
        ..Setup::default()
    });
    let mut stranger = TcpStream::connect(shared.address).await.unwrap();
    tokio::time::timeout(PATIENCE, shared.hold.reached.acquire())
        .await
        .expect("the accept")
        .unwrap()
        .forget();
    shared.revise(Some(Mode::Doh), &["10.0.0.0/8"]);
    shared.hold.go.add_permits(1);
    assert_eq!(code(&rest(&mut stranger, &get(TOKEN_PATH)).await), 200);
    // A new connection reads the revision: the fixed 403, before a byte.
    shared.hold.go.add_permits(1);
    let mut next = TcpStream::connect(shared.address).await.unwrap();
    assert_eq!(read_out(&mut next).await, FORBIDDEN);

    // Open across a revision, after its task started: the responder of the challenge alone.
    let alone = start(Setup {
        mode: Some(Mode::Challenge),
        held: true,
        ..Setup::default()
    });
    let mut open = TcpStream::connect(alone.address).await.unwrap();
    alone.hold.go.add_permits(1);
    tokio::time::timeout(PATIENCE, alone.hold.reached.acquire())
        .await
        .expect("the accept")
        .unwrap()
        .forget();
    open.write_all(b"GET /.well-known/acme-challenge/tok_1 HTTP/1.1\r\n")
        .await
        .unwrap();
    alone.revise(Some(Mode::Doh), &["10.0.0.0/8"]);
    assert_eq!(code(&rest(&mut open, b"Host: a\r\n\r\n").await), 200);
}

/// An address that the table of the revision does not hold serves nothing: the connection closes
/// with nothing written. With no table at all, an address serves DoH alone, as before the modes.
#[tokio::test]
async fn an_address_that_the_table_does_not_hold_serves_nothing() {
    let absent = start(Setup {
        mode: None,
        ..Setup::default()
    });
    assert_eq!(exchange(absent.address, &get(TOKEN_PATH)).await, b"");

    let bound = bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let address = bound.address();
    let legacy = Arc::new(ArcSwap::from_pointee(
        Http::new(
            String::from("/dns-query"),
            "X-Forwarded-For",
            crate::testing::access_list(&["10.0.0.0/8"]),
        )
        .unwrap(),
    ));
    let task = tokio::spawn(serve_plain_bound(
        bound,
        address,
        legacy,
        absent.service.clone(),
        1232,
    ));
    let mut stream = TcpStream::connect(address).await.unwrap();
    assert_eq!(read_out(&mut stream).await, FORBIDDEN);
    task.abort();
}

/// The lookup is exact: a token taken away gets 404, and the token of another order that is still
/// pending keeps its answer. A token out of form gets no lookup.
#[test]
fn a_token_that_leaves_keeps_the_others() {
    let table: Arc<Mutex<HashMap<String, String>>> = Arc::default();
    let looked: Arc<Mutex<Vec<String>>> = Arc::default();
    let tokens = {
        let table = Arc::clone(&table);
        let looked = Arc::clone(&looked);
        Tokens::new(move |token| {
            looked.lock().unwrap().push(token.to_owned());
            table.lock().unwrap().get(token).cloned()
        })
    };
    for token in ["tok_1", "tok-2"] {
        table
            .lock()
            .unwrap()
            .insert(token.to_owned(), format!("{token}.thumbprint"));
    }
    let answer = |path: &str| {
        let response = challenge::answer(&http::Method::GET, path, Some(&tokens));
        response.status().as_u16()
    };
    assert_eq!(answer("/.well-known/acme-challenge/tok_1"), 200);
    table.lock().unwrap().remove("tok_1");
    assert_eq!(answer("/.well-known/acme-challenge/tok_1"), 404);
    assert_eq!(answer("/.well-known/acme-challenge/tok-2"), 200);
    looked.lock().unwrap().clear();
    assert_eq!(answer("/.well-known/acme-challenge/tok.2"), 404);
    assert_eq!(answer("/.well-known/acme-challenge/"), 404);
    assert!(
        looked.lock().unwrap().is_empty(),
        "a token out of form was looked up"
    );
    assert_eq!(
        challenge::answer(
            &http::Method::GET,
            "/.well-known/acme-challenge/tok-2",
            None
        )
        .status()
        .as_u16(),
        404,
        "no lookup"
    );
}

/// The server binds the responder of an address IPv6 only, as it binds every listener: a bind of
/// an IPv4 address in the mapped form is refused, and `::1` binds. The control is a plain IPv6
/// socket that binds the mapped address on the same machine. Moved from `acme`.
#[test]
fn the_responder_is_ipv6_only() {
    if !crate::testing::ipv6_loopback() {
        return;
    }
    let mapped: SocketAddr = "[::ffff:127.0.0.1]:0".parse().unwrap();
    let plain = socket2::Socket::new(socket2::Domain::IPV6, socket2::Type::STREAM, None).unwrap();
    plain.set_only_v6(false).unwrap();
    assert!(
        plain.bind(&mapped.into()).is_ok(),
        "the control did not bind"
    );
    assert!(bind(mapped).is_err(), "the listener bound a mapped address");
    assert!(
        bind("[::1]:0".parse().unwrap()).is_ok(),
        "the listener did not bind ::1"
    );
}

/// A peer in the mapped form is closed with no answer. The listener runs on a test socket of both
/// families, which the server never opens, so 127.0.0.1 reaches it as `::ffff:127.0.0.1`. A
/// request from `::1` to the same socket is the control. Moved from `acme`.
#[tokio::test]
async fn a_peer_in_the_mapped_form_gets_no_answer() {
    if !crate::testing::ipv6_loopback() {
        return;
    }
    let bound = Bound::dual_stack();
    let port = bound.address().port();
    let key = bound.address();
    let tokens = Tokens::new(|token| (token == "tok_1").then(|| String::from("tok_1.thumbprint")));
    let http = Arc::new(ArcSwap::from_pointee(http_of(
        key,
        Some(Mode::Challenge),
        &[],
        &tokens,
    )));
    let task = tokio::spawn(serve_plain_bound(bound, key, http, DnsService::new(), 1232));
    let native = exchange(
        SocketAddr::from(([0, 0, 0, 0, 0, 0, 0, 1], port)),
        &get(TOKEN_PATH),
    )
    .await;
    assert_eq!(code(&native), 200, "the control");
    let mapped = exchange(SocketAddr::from(([127, 0, 0, 1], port)), &get(TOKEN_PATH)).await;
    assert_eq!(mapped, b"", "the mapped peer got an answer");
    task.abort();
}

/// The responder of the challenge alone counts no client, so a sender whose DNS budget is spent
/// still reaches a pending token, under the places of the responder. The control: on a shared
/// address a stranger's second connection is closed at the accept.
#[tokio::test]
async fn the_responder_alone_counts_no_client() {
    let alone = start(Setup {
        mode: Some(Mode::Challenge),
        connections: 1,
        ..Setup::default()
    });
    let spent = alone.service.admit_connection("127.0.0.1".parse().unwrap());
    assert!(spent.is_some(), "the budget of one connection");
    assert!(
        alone
            .service
            .admit_connection("127.0.0.1".parse().unwrap())
            .is_none(),
        "the budget is spent"
    );
    assert_eq!(code(&exchange(alone.address, &get(TOKEN_PATH)).await), 200);

    let shared = start(Setup {
        connections: 1,
        ..Setup::default()
    });
    let _spent = shared
        .service
        .admit_connection("127.0.0.1".parse().unwrap());
    assert_eq!(exchange(shared.address, &get(TOKEN_PATH)).await, b"");
}

#[test]
fn the_lists_that_hold_an_address_give_its_mode() {
    let of = |http_listen, acme_http_listen| {
        Mode::of(Lists {
            http_listen,
            acme_http_listen,
        })
    };
    assert_eq!(of(true, false), Some(Mode::Doh));
    assert_eq!(of(false, true), Some(Mode::Challenge));
    assert_eq!(of(true, true), Some(Mode::Shared));
    assert_eq!(of(false, false), None);
}

#[test]
fn the_standing_of_a_peer_gives_the_intake_of_its_connection() {
    let forbidden = Intake::Now(Way::Responder(Other::Forbidden));
    let not_found = Intake::Now(Way::Responder(Other::NotFound));
    let cases = [
        (None, Standing::Listed, None),
        (None, Standing::Trusted, None),
        (None, Standing::Stranger, None),
        (Some(Mode::Challenge), Standing::Listed, Some(not_found)),
        (Some(Mode::Challenge), Standing::Trusted, Some(not_found)),
        (Some(Mode::Challenge), Standing::Stranger, Some(not_found)),
        (
            Some(Mode::Doh),
            Standing::Listed,
            Some(Intake::AfterHeader(Mode::Doh)),
        ),
        (
            Some(Mode::Doh),
            Standing::Trusted,
            Some(Intake::Now(Way::Proxy)),
        ),
        (
            Some(Mode::Doh),
            Standing::Stranger,
            Some(Intake::Now(Way::Forbid)),
        ),
        (
            Some(Mode::Shared),
            Standing::Listed,
            Some(Intake::AfterHeader(Mode::Shared)),
        ),
        (
            Some(Mode::Shared),
            Standing::Trusted,
            Some(Intake::Now(Way::Proxy)),
        ),
        (Some(Mode::Shared), Standing::Stranger, Some(forbidden)),
    ];
    for (mode, standing, wanted) in cases {
        assert_eq!(at_accept(mode, standing), wanted, "{mode:?} {standing:?}");
    }
}
