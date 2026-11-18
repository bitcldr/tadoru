#![allow(clippy::unwrap_used, clippy::expect_used)]

//! The connector against fake proxies on loopback. Each proxied destination is a name under
//! `.invalid`, so a lookup of it would fail: the name reaches the proxy as bytes alone.

use std::sync::Mutex;
use std::time::Duration;

use tadoru_core::{PeerName, Proxy};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;

use super::*;
use crate::socks::{Method, ReplyCode};

const USER: &str = "MARKERUSER";
const PASSWORD: &str = "MARKERPASS";
/// The base64 of `MARKERUSER:MARKERPASS` and of `MARKERUSER:`, worked out with a second tool.
const ENCODED: [&str; 2] = ["TUFSS0VSVVNFUjpNQVJLRVJQQVNT", "TUFSS0VSVVNFUjo="];

/// The offer of no authentication, and of the user and the password.
const OFFER_NONE: [u8; 3] = [0x05, 0x01, 0x00];
const OFFER_LOGIN: [u8; 3] = [0x05, 0x01, 0x02];
/// `CONNECT` to `dns.invalid:853`: VER, CMD, RSV, ATYP 3, length 11, the name, port 0x0355.
const CONNECT_NAME: [u8; 18] = [
    0x05, 0x01, 0x00, 0x03, 0x0b, b'd', b'n', b's', b'.', b'i', b'n', b'v', b'a', b'l', b'i', b'd',
    0x03, 0x55,
];
/// The login of RFC 1929: VER 1, ULEN 10, `MARKERUSER`, PLEN 10, `MARKERPASS`.
const LOGIN: [u8; 23] = [
    0x01, 0x0a, b'M', b'A', b'R', b'K', b'E', b'R', b'U', b'S', b'E', b'R', 0x0a, b'M', b'A', b'R',
    b'K', b'E', b'R', b'P', b'A', b'S', b'S',
];
/// A reply of `CONNECT` that succeeded, bound to 192.0.2.7:1080.
const BOUND_V4: [u8; 10] = [0x05, 0x00, 0x00, 0x01, 192, 0, 2, 7, 0x04, 0x38];

fn name() -> Destination {
    Destination::of(&PeerName::parse("dns.invalid").unwrap(), 853)
}

fn socks5(address: SocketAddr, user: Option<&str>) -> Route {
    Route::Proxy {
        proxy: Proxy::new(ProxyKind::Socks5, address).unwrap(),
        user: user.map(str::to_owned),
    }
}

fn password() -> Credential {
    Credential::Password(Secret::new(PASSWORD))
}

fn soon() -> Instant {
    Instant::now() + Duration::from_secs(20)
}

/// A deadline short enough for a test of the open alone, and far below the 30 seconds that a
/// stalled fake waits.
fn shortly() -> Instant {
    Instant::now() + Duration::from_millis(300)
}

/// A deadline for a stall test, with time for the steps of a handshake before the stall on a busy
/// machine (review OC-A-005).
fn later() -> Instant {
    Instant::now() + Duration::from_millis(2500)
}

/// The longest wait of a test for a fake, so that a broken connector fails the test and does not
/// hang it (review OC-002).
const BOUND: Duration = Duration::from_secs(10);

/// What a fake task gave, within [`BOUND`].
async fn within_bound<Out>(task: JoinHandle<Out>) -> Out {
    tokio::time::timeout(BOUND, task)
        .await
        .expect("the fake did not end")
        .unwrap()
}

/// `connect` with an `open` that records each address that it gets.
async fn attempt(
    destination: &Destination,
    route: &Route,
    credential: Option<&Credential>,
    deadline: Instant,
) -> (Result<Stream, Refusal>, Vec<SocketAddr>) {
    let calls = Mutex::new(Vec::new());
    let open = |address| {
        calls.lock().unwrap().push(address);
        TcpStream::connect(address)
    };
    let result = connect(destination, route, credential, open, deadline).await;
    (result, calls.into_inner().unwrap())
}

/// A fake proxy that accepts one connection and runs `script` on it.
async fn fake<Script, Run, Out>(script: Script) -> (SocketAddr, JoinHandle<Out>)
where
    Script: FnOnce(TcpStream) -> Run + Send + 'static,
    Run: Future<Output = Out> + Send + 'static,
    Out: Send + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let accepted = tokio::time::timeout(BOUND, listener.accept()).await;
        let (socket, _) = accepted.expect("no connection came").unwrap();
        script(socket).await
    });
    (address, task)
}

/// Exactly `count` bytes, in at most 10 seconds, so a lost byte fails the test and does not hang it.
async fn take(socket: &mut (impl AsyncRead + Unpin), count: usize) -> Vec<u8> {
    let mut bytes = vec![0; count];
    let read = tokio::time::timeout(BOUND, socket.read_exact(&mut bytes));
    read.await.expect("the bytes did not come").unwrap();
    bytes
}

/// The method exchange of a proxy that takes the offer of no authentication.
async fn accept_none(socket: &mut TcpStream) {
    assert_eq!(take(socket, 3).await, OFFER_NONE);
    socket.write_all(&[0x05, 0x00]).await.unwrap();
}

/// The problem of a refusal, and the check that its text names the proxy and the destination.
fn problem_of(result: Result<Stream, Refusal>, proxy: SocketAddr) -> Problem {
    let refusal = result.unwrap_err();
    let text = refusal.to_string();
    let named = format!("dns.invalid:853 through the proxy socks5://{proxy}: ");
    assert!(text.starts_with(&named), "{text}");
    assert_eq!(refusal.proxy().map(Proxy::address), Some(proxy));
    assert_eq!(refusal.destination(), &name());
    refusal.problem().clone()
}

/// No output of `refusal` holds the user, the password, or the base64 of either.
fn assert_clean(refusal: &Refusal) {
    let outputs = [
        refusal.to_string(),
        format!("{refusal:?}"),
        format!("{refusal:#?}"),
        refusal.problem().to_string(),
    ];
    for output in outputs {
        for marker in [USER, PASSWORD, ENCODED[0], ENCODED[1]] {
            assert!(!output.contains(marker), "{marker} in {output}");
        }
    }
}

async fn both_ways(stream: &mut (impl AsyncRead + AsyncWrite + Unpin)) {
    stream.write_all(b"ping").await.unwrap();
    assert_eq!(take(stream, 4).await, b"pong");
}

async fn answer_ping(socket: &mut TcpStream) {
    assert_eq!(take(socket, 4).await, b"ping");
    socket.write_all(b"pong").await.unwrap();
}

#[tokio::test]
async fn a_tunnel_with_no_user_sends_the_name_and_loses_no_byte_of_the_reply_write() {
    let (proxy, seen) = fake(|mut socket| async move {
        accept_none(&mut socket).await;
        assert_eq!(take(&mut socket, CONNECT_NAME.len()).await, CONNECT_NAME);
        // The reply and the first bytes of the target in one write.
        let mut write = BOUND_V4.to_vec();
        write.extend(b"hello");
        socket.write_all(&write).await.unwrap();
        answer_ping(&mut socket).await;
    })
    .await;
    let (result, calls) = attempt(&name(), &socks5(proxy, None), None, soon()).await;
    let mut stream = result.unwrap();
    assert_eq!(take(&mut stream, 5).await, b"hello");
    both_ways(&mut stream).await;
    seen.await.unwrap();
    assert_eq!(calls, [proxy]);
}

#[tokio::test]
async fn a_tunnel_with_a_user_sends_the_login_and_each_bound_address_type_leaves_the_tunnel_whole()
{
    // Bound to [2001:db8::7]:1080, and to the domain `b.example`:1080.
    let mut bound_v6 = vec![0x05, 0x00, 0x00, 0x04];
    bound_v6.extend([
        0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x07,
    ]);
    bound_v6.extend([0x04, 0x38]);
    let mut bound_name = vec![0x05, 0x00, 0x00, 0x03, 0x09];
    bound_name.extend(b"b.example");
    bound_name.extend([0x04, 0x38]);
    for bound in [BOUND_V4.to_vec(), bound_v6, bound_name] {
        let (proxy, seen) = fake(move |mut socket| async move {
            assert_eq!(take(&mut socket, 3).await, OFFER_LOGIN);
            socket.write_all(&[0x05, 0x02]).await.unwrap();
            assert_eq!(take(&mut socket, LOGIN.len()).await, LOGIN);
            socket.write_all(&[0x01, 0x00]).await.unwrap();
            // `CONNECT` to 192.0.2.1:853.
            let connect = [0x05, 0x01, 0x00, 0x01, 192, 0, 2, 1, 0x03, 0x55];
            assert_eq!(take(&mut socket, connect.len()).await, connect);
            let mut write = bound;
            write.push(b'!');
            socket.write_all(&write).await.unwrap();
            answer_ping(&mut socket).await;
        })
        .await;
        let destination = Destination::Address("192.0.2.1:853".parse().unwrap());
        let route = socks5(proxy, Some(USER));
        let (result, _) = attempt(&destination, &route, Some(&password()), soon()).await;
        let mut stream = result.unwrap();
        assert_eq!(take(&mut stream, 1).await, b"!");
        both_ways(&mut stream).await;
        seen.await.unwrap();
    }
}

/// Each code from 1 to 255 comes as two bytes and the end of the stream. The connector hands the
/// codec the bytes that came before the end, so the refusal names the code.
#[tokio::test]
async fn each_reply_code_sent_before_a_close_refuses_with_its_code() {
    for code in 1..=255u8 {
        let (proxy, _) = fake(move |mut socket| async move {
            accept_none(&mut socket).await;
            take(&mut socket, CONNECT_NAME.len()).await;
            socket.write_all(&[0x05, code]).await.unwrap();
        })
        .await;
        let (result, _) = attempt(&name(), &socks5(proxy, None), None, soon()).await;
        let problem = problem_of(result, proxy);
        assert_eq!(problem, Problem::Refused(ReplyCode::new(code).unwrap()));
    }
    let (proxy, _) = fake(|mut socket| async move {
        accept_none(&mut socket).await;
        take(&mut socket, CONNECT_NAME.len()).await;
        socket.write_all(&[0x05, 0x04]).await.unwrap();
    })
    .await;
    let (result, _) = attempt(&name(), &socks5(proxy, None), None, soon()).await;
    assert!(
        result
            .unwrap_err()
            .to_string()
            .ends_with("the proxy refused the connection: host unreachable")
    );
}

/// A reply cut at each length before its end: the refusal says how many bytes came.
#[tokio::test]
async fn a_reply_cut_at_each_length_is_closed_after_the_bytes_that_came() {
    for cut in 0..2 {
        let (proxy, _) = fake(move |mut socket| async move {
            take(&mut socket, 3).await;
            socket.write_all(&[0x05, 0x00][..cut]).await.unwrap();
        })
        .await;
        let (result, _) = attempt(&name(), &socks5(proxy, None), None, soon()).await;
        let read = cut;
        let stage = Stage::Method;
        assert_eq!(problem_of(result, proxy), Problem::Closed { stage, read });
    }
    for cut in 0..2 {
        let (proxy, _) = fake(move |mut socket| async move {
            take(&mut socket, 3).await;
            socket.write_all(&[0x05, 0x02]).await.unwrap();
            take(&mut socket, LOGIN.len()).await;
            socket.write_all(&[0x01, 0x00][..cut]).await.unwrap();
        })
        .await;
        let route = socks5(proxy, Some(USER));
        let (result, _) = attempt(&name(), &route, Some(&password()), soon()).await;
        let refusal = result.unwrap_err();
        assert_clean(&refusal);
        let (read, stage) = (cut, Stage::Login);
        assert_eq!(refusal.problem(), &Problem::Closed { stage, read });
    }
    for cut in 0..BOUND_V4.len() {
        let (proxy, _) = fake(move |mut socket| async move {
            accept_none(&mut socket).await;
            take(&mut socket, CONNECT_NAME.len()).await;
            socket.write_all(&BOUND_V4[..cut]).await.unwrap();
        })
        .await;
        let (result, _) = attempt(&name(), &socks5(proxy, None), None, soon()).await;
        let (read, stage) = (cut, Stage::Connect);
        assert_eq!(problem_of(result, proxy), Problem::Closed { stage, read });
    }
}

/// Review OB-001: with a user and no password, the client never falls back to X'00'. A proxy that
/// would accept X'00' is never reached, so it never sees `CONNECT`. The control, with the password,
/// reaches the same kind of proxy.
#[tokio::test]
async fn a_user_with_no_readable_password_is_refused_before_any_socket_opens() {
    let cases = [
        (None, Problem::PasswordMissing),
        (Some(Credential::Unreadable), Problem::PasswordUnreadable),
    ];
    for (credential, expected) in cases {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy = listener.local_addr().unwrap();
        let route = socks5(proxy, Some(USER));
        let (result, calls) = attempt(&name(), &route, credential.as_ref(), soon()).await;
        let refusal = result.unwrap_err();
        assert_clean(&refusal);
        assert_eq!(refusal.problem(), &expected);
        assert_eq!(calls, []);
        let reached = tokio::time::timeout(Duration::from_millis(200), listener.accept()).await;
        assert!(reached.is_err(), "the proxy was reached");
    }
    let (proxy, seen) = fake(|mut socket| async move {
        assert_eq!(take(&mut socket, 3).await, OFFER_LOGIN);
        socket.write_all(&[0x05, 0x02]).await.unwrap();
        take(&mut socket, LOGIN.len()).await;
        socket.write_all(&[0x01, 0x00]).await.unwrap();
        let connect = take(&mut socket, CONNECT_NAME.len()).await;
        socket.write_all(&BOUND_V4).await.unwrap();
        connect
    })
    .await;
    let route = socks5(proxy, Some(USER));
    let (result, _) = attempt(&name(), &route, Some(&password()), soon()).await;
    result.unwrap();
    assert_eq!(seen.await.unwrap(), CONNECT_NAME);
}

#[tokio::test]
async fn with_no_user_an_unreadable_credential_is_never_read() {
    // With no user, an unreadable credential is never read: the offer is X'00'.
    let (proxy, seen) = fake(|mut socket| async move {
        accept_none(&mut socket).await;
        take(&mut socket, CONNECT_NAME.len()).await;
        socket.write_all(&BOUND_V4).await.unwrap();
    })
    .await;
    let unreadable = Credential::Unreadable;
    let (result, _) = attempt(&name(), &socks5(proxy, None), Some(&unreadable), soon()).await;
    result.unwrap();
    seen.await.unwrap();
}

#[tokio::test]
async fn a_refused_offer_and_a_method_not_offered_are_refused() {
    let cases = [
        (
            0xFF,
            Problem::NoAcceptableMethod {
                offered: Method::NoAuthentication,
            },
        ),
        (0x02, Problem::MethodNotOffered { method: 0x02 }),
    ];
    for (method, expected) in cases {
        let (proxy, _) = fake(move |mut socket| async move {
            take(&mut socket, 3).await;
            socket.write_all(&[0x05, method]).await.unwrap();
        })
        .await;
        let (result, _) = attempt(&name(), &socks5(proxy, None), None, soon()).await;
        assert_eq!(problem_of(result, proxy), expected);
    }
    // X'FF' to the offer of the user and the password.
    let (proxy, _) = fake(|mut socket| async move {
        assert_eq!(take(&mut socket, 3).await, OFFER_LOGIN);
        socket.write_all(&[0x05, 0xFF]).await.unwrap();
    })
    .await;
    let route = socks5(proxy, Some(USER));
    let (result, _) = attempt(&name(), &route, Some(&password()), soon()).await;
    let refusal = result.unwrap_err();
    assert_clean(&refusal);
    let offered = Method::UsernamePassword;
    assert_eq!(refusal.problem(), &Problem::NoAcceptableMethod { offered });
}

/// A proxy that reads the login and refuses it: the refusal names the status and nothing of the
/// login (review OC-A-003).
#[tokio::test]
async fn a_refused_login_names_its_status_and_nothing_of_the_login() {
    let (proxy, seen) = fake(|mut socket| async move {
        assert_eq!(take(&mut socket, 3).await, OFFER_LOGIN);
        socket.write_all(&[0x05, 0x02]).await.unwrap();
        let login = take(&mut socket, LOGIN.len()).await;
        socket.write_all(&[0x01, 0x01]).await.unwrap();
        login
    })
    .await;
    let route = socks5(proxy, Some(USER));
    let (result, _) = attempt(&name(), &route, Some(&password()), soon()).await;
    let refusal = result.unwrap_err();
    assert_clean(&refusal);
    assert_eq!(refusal.problem(), &Problem::LoginRefused { status: 1 });
    // The control: the login with both markers went to the proxy.
    assert_eq!(within_bound(seen).await, LOGIN);
}

/// The text of a cut reply counts its bytes in words (review OC-A-004).
#[test]
fn a_cut_reply_counts_its_bytes_in_words() {
    let cases = [
        (0, "before any byte of the reply to the request of CONNECT"),
        (1, "after 1 byte of the reply to the request of CONNECT"),
        (7, "after 7 bytes of the reply to the request of CONNECT"),
    ];
    for (read, words) in cases {
        let problem = Problem::Closed {
            stage: Stage::Connect,
            read,
        };
        assert_eq!(
            problem.to_string(),
            format!("the proxy closed the stream {words}")
        );
    }
}

/// A proxy that stops at each step: the deadline ends the step, long before the proxy would go on.
#[tokio::test]
async fn a_proxy_that_stops_answering_runs_out_of_the_deadline_at_its_step() {
    for stage in [Stage::Method, Stage::Login, Stage::Connect] {
        let (proxy, _) = fake(move |mut socket| async move {
            take(&mut socket, 3).await;
            if stage != Stage::Method {
                socket.write_all(&[0x05, 0x02]).await.unwrap();
                take(&mut socket, LOGIN.len()).await;
            }
            if stage == Stage::Connect {
                socket.write_all(&[0x01, 0x00]).await.unwrap();
                take(&mut socket, CONNECT_NAME.len()).await;
                // Part of a reply, then nothing.
                socket.write_all(&[0x05, 0x00, 0x00]).await.unwrap();
            }
            tokio::time::sleep(Duration::from_secs(30)).await;
            socket
        })
        .await;
        let started = Instant::now();
        let route = socks5(proxy, Some(USER));
        let (result, _) = attempt(&name(), &route, Some(&password()), later()).await;
        let refusal = result.unwrap_err();
        assert_clean(&refusal);
        assert_eq!(refusal.problem(), &Problem::Deadline { stage });
        assert!(started.elapsed() < BOUND);
    }
}

#[tokio::test]
async fn a_direct_route_takes_an_address_and_refuses_a_name_with_no_lookup() {
    let (result, calls) = attempt(&name(), &Route::Direct, None, soon()).await;
    let refusal = result.unwrap_err();
    assert_eq!(refusal.problem(), &Problem::NameDirect);
    assert_eq!(refusal.proxy(), None);
    assert!(refusal.to_string().starts_with("dns.invalid:853, direct: "));
    assert_eq!(calls, []);

    let (target, seen) = fake(|mut socket| async move { answer_ping(&mut socket).await }).await;
    let destination = Destination::Address(target);
    let (result, calls) = attempt(&destination, &Route::Direct, None, soon()).await;
    both_ways(&mut result.unwrap()).await;
    seen.await.unwrap();
    assert_eq!(calls, [target]);
}

fn http_proxy(address: SocketAddr, user: Option<&str>) -> Route {
    Route::Proxy {
        proxy: Proxy::new(ProxyKind::Http, address).unwrap(),
        user: user.map(str::to_owned),
    }
}

/// The request of `CONNECT` to `dns.invalid:853`, with the header of Basic where `basic` holds
/// the base64.
fn connect_head(basic: Option<&str>) -> Vec<u8> {
    let mut head = b"CONNECT dns.invalid:853 HTTP/1.1\r\nHost: dns.invalid:853\r\n".to_vec();
    if let Some(basic) = basic {
        head.extend(format!("Proxy-Authorization: Basic {basic}\r\n").as_bytes());
    }
    head.extend(b"\r\n");
    head
}

/// The head of a request, up to its empty line, read one byte at a time so that no byte after it
/// is taken.
async fn take_head(socket: &mut TcpStream) -> Vec<u8> {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        head.extend(take(socket, 1).await);
    }
    head
}

/// The problem of a refusal of an HTTP proxy, with the check that its text names the proxy and
/// the destination, and that no output holds the credential.
fn http_problem_of(result: Result<Stream, Refusal>, proxy: SocketAddr) -> Problem {
    let refusal = result.unwrap_err();
    let named = format!("dns.invalid:853 through the proxy http://{proxy}: ");
    assert!(refusal.to_string().starts_with(&named), "{refusal}");
    assert_clean(&refusal);
    refusal.problem().clone()
}

/// A tunnel through an HTTP proxy: the request holds `CONNECT`, `Host` and nothing else. The
/// answer and the first bytes of the target come in one write, and no byte is lost.
#[tokio::test]
async fn an_http_tunnel_sends_connect_and_host_alone_and_loses_no_byte() {
    let (proxy, seen) = fake(|mut socket| async move {
        let head = take_head(&mut socket).await;
        socket
            .write_all(b"HTTP/1.1 200 Connection established\r\n\r\nhello")
            .await
            .unwrap();
        answer_ping(&mut socket).await;
        head
    })
    .await;
    let (result, calls) = attempt(&name(), &http_proxy(proxy, None), None, soon()).await;
    let mut stream = result.unwrap();
    assert_eq!(take(&mut stream, 5).await, b"hello");
    both_ways(&mut stream).await;
    assert_eq!(within_bound(seen).await, connect_head(None));
    assert_eq!(calls, [proxy]);
}

/// A 204 opens the tunnel too, after an interim 100, and the authority of an address has no
/// scope, with IPv6 in brackets and a mapped address in its IPv4 form.
#[tokio::test]
async fn a_204_after_an_interim_answer_opens_the_tunnel_to_an_address() {
    let cases = [
        ("[fe80::1%2]:853", "[fe80::1]:853"),
        ("[::ffff:192.0.2.1]:853", "192.0.2.1:853"),
        ("192.0.2.1:853", "192.0.2.1:853"),
    ];
    for (address, authority) in cases {
        let (proxy, seen) = fake(|mut socket| async move {
            let head = take_head(&mut socket).await;
            let answer = b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.0 204\r\n\r\n!";
            socket.write_all(answer).await.unwrap();
            head
        })
        .await;
        let destination = Destination::Address(address.parse().unwrap());
        let (result, _) = attempt(&destination, &http_proxy(proxy, None), None, soon()).await;
        assert_eq!(take(&mut result.unwrap(), 1).await, b"!");
        let head = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n");
        assert_eq!(within_bound(seen).await, head.as_bytes(), "{address}");
    }
}

/// The bytes after a head of a 2xx, past the bound of the head, all reach the stream in order:
/// those that the read of the head took, then the rest of the socket.
#[tokio::test]
async fn the_tunnel_bytes_past_the_bound_of_the_head_reach_the_stream_in_order() {
    let tunnel: Vec<u8> = (0..20_000u32).map(|n| (n % 251) as u8).collect();
    let sent = tunnel.clone();
    let (proxy, _) = fake(|mut socket| async move {
        take_head(&mut socket).await;
        let mut write = b"HTTP/1.1 200 OK\r\n\r\n".to_vec();
        write.extend(&sent);
        socket.write_all(&write).await.unwrap();
        socket
    })
    .await;
    let (result, _) = attempt(&name(), &http_proxy(proxy, None), None, soon()).await;
    let mut stream = result.unwrap();
    // In pieces of 7 bytes, so that each read of the early bytes is a small one.
    let mut got = Vec::new();
    while got.len() < tunnel.len() {
        let piece = 7.min(tunnel.len() - got.len());
        got.extend(take(&mut stream, piece).await);
    }
    assert_eq!(got, tunnel);
}

/// Basic: the user and the password, and the user with an empty password where none is stored.
/// The control of the markers: the proxy sees the base64.
#[tokio::test]
async fn basic_sends_the_user_and_the_password_or_an_empty_one() {
    let cases = [(Some(password()), ENCODED[0]), (None, ENCODED[1])];
    for (credential, encoded) in cases {
        let (proxy, seen) = fake(|mut socket| async move {
            let head = take_head(&mut socket).await;
            socket.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.unwrap();
            head
        })
        .await;
        let route = http_proxy(proxy, Some(USER));
        let (result, _) = attempt(&name(), &route, credential.as_ref(), soon()).await;
        result.unwrap();
        assert_eq!(within_bound(seen).await, connect_head(Some(encoded)));
    }
}

/// Each final status that opens no tunnel refuses by its code alone. The proxy writes a marker
/// and the credential in its reason phrase and its body, and no output holds either.
#[tokio::test]
async fn each_status_that_opens_no_tunnel_refuses_by_its_code_alone() {
    let cases = [
        (101, Some(USER), Problem::Switching),
        (407, None, Problem::AuthenticationAsked),
        (407, Some(USER), Problem::UserRefused),
        (403, Some(USER), Problem::PortRefused),
        (502, Some(USER), Problem::TunnelRefused { code: 502 }),
        (300, None, Problem::TunnelRefused { code: 300 }),
    ];
    for (code, user, expected) in cases {
        let (proxy, _) = fake(move |mut socket| async move {
            take_head(&mut socket).await;
            let answer = format!(
                "HTTP/1.1 {code} MARKERREASON {USER} {}\r\nContent-Length: 30\r\n\r\n{PASSWORD} {}",
                ENCODED[0], ENCODED[0]
            );
            socket.write_all(answer.as_bytes()).await.unwrap();
            socket
        })
        .await;
        let route = http_proxy(proxy, user);
        let (result, _) = attempt(&name(), &route, Some(&password()), soon()).await;
        let refusal = result.as_ref().unwrap_err().to_string();
        assert!(!refusal.contains("MARKERREASON"), "{refusal}");
        assert_eq!(http_problem_of(result, proxy), expected, "{code}");
    }
    let refused = Problem::TunnelRefused { code: 502 }.to_string();
    assert_eq!(refused, "the proxy refused the tunnel with status 502");
}

/// A head past 8 KiB is refused, and a head cut short is closed after the bytes that came.
#[tokio::test]
async fn a_head_past_8_kib_is_refused_and_a_cut_head_is_closed() {
    let (proxy, _) = fake(|mut socket| async move {
        take_head(&mut socket).await;
        let mut answer = b"HTTP/1.1 200 OK\r\nX: ".to_vec();
        answer.resize(9000, b'a');
        answer.extend(b"\r\n\r\n");
        // The client stops reading at the bound and closes, so the write can fail.
        socket.write_all(&answer).await.ok();
        socket
    })
    .await;
    let (result, _) = attempt(&name(), &http_proxy(proxy, None), None, soon()).await;
    assert_eq!(http_problem_of(result, proxy), Problem::HeadTooLarge);

    let (proxy, _) = fake(|mut socket| async move {
        take_head(&mut socket).await;
        socket.write_all(b"HTTP/1.1 200 OK\r\n").await.unwrap();
    })
    .await;
    let (result, _) = attempt(&name(), &http_proxy(proxy, None), None, soon()).await;
    let stage = Stage::Connect;
    assert_eq!(
        http_problem_of(result, proxy),
        Problem::Closed { stage, read: 17 }
    );
}

/// A user and a password that Basic cannot carry, and an unreadable password, are refused before
/// any socket opens. An unreadable one is never tried empty.
#[tokio::test]
async fn a_credential_that_basic_cannot_carry_is_refused_before_any_socket_opens() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy = listener.local_addr().unwrap();
    let control = Credential::Password(Secret::new("MARKER\u{7}PASS"));
    let cases = [
        ("MARKER:USER", Some(password()), Problem::BasicUser),
        ("MARKER\u{1b}USER", Some(password()), Problem::BasicUser),
        (USER, Some(control), Problem::BasicPassword),
        (
            USER,
            Some(Credential::Unreadable),
            Problem::PasswordUnreadable,
        ),
    ];
    for (user, credential, expected) in cases {
        let route = http_proxy(proxy, Some(user));
        let (result, calls) = attempt(&name(), &route, credential.as_ref(), soon()).await;
        let refusal = result.unwrap_err();
        assert_clean(&refusal);
        // The values of these cases hold "MARKER" with other bytes around it (review OT-A-007).
        let outputs = [
            refusal.to_string(),
            format!("{refusal:?}"),
            format!("{refusal:#?}"),
        ];
        for output in outputs {
            assert!(!output.contains("MARKER"), "{output}");
        }
        assert_eq!(refusal.problem(), &expected);
        assert_eq!(calls, []);
    }
    let reached = tokio::time::timeout(Duration::from_millis(200), listener.accept()).await;
    assert!(reached.is_err(), "the proxy was reached");
}

/// With no user, the credential is never read: an unreadable one, and a password that Basic
/// could not carry, each open the tunnel and send no `Proxy-Authorization` (review OT-A-006).
#[tokio::test]
async fn with_no_user_an_http_proxy_never_reads_the_credential() {
    let cases = [
        Credential::Unreadable,
        Credential::Password(Secret::new("MARKER\u{7}PASS")),
    ];
    for credential in cases {
        let (proxy, seen) = fake(|mut socket| async move {
            let head = take_head(&mut socket).await;
            socket.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.unwrap();
            head
        })
        .await;
        let route = http_proxy(proxy, None);
        let (result, _) = attempt(&name(), &route, Some(&credential), soon()).await;
        result.unwrap();
        assert_eq!(within_bound(seen).await, connect_head(None));
    }
}

/// A head that comes in pieces, with a pause between them, opens the tunnel: the reader reads
/// every byte that came, not the last read alone (review OT-A-004). The same for an interim head
/// in one write and the final 204 in the next.
#[tokio::test]
async fn a_head_that_comes_in_pieces_opens_the_tunnel() {
    let cases: [&[&[u8]]; 2] = [
        &[b"HTTP/1.1 2", b"00 OK\r\n", b"\r\nhello"],
        &[
            b"HTTP/1.1 100 Continue\r\n\r\n",
            b"HTTP/1.1 204\r\n\r\nhello",
        ],
    ];
    for pieces in cases {
        let pieces: Vec<Vec<u8>> = pieces.iter().map(|piece| piece.to_vec()).collect();
        let (proxy, _) = fake(|mut socket| async move {
            socket.set_nodelay(true).unwrap();
            take_head(&mut socket).await;
            for piece in pieces {
                socket.write_all(&piece).await.unwrap();
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            socket
        })
        .await;
        let (result, _) = attempt(&name(), &http_proxy(proxy, None), None, soon()).await;
        assert_eq!(take(&mut result.unwrap(), 5).await, b"hello");
    }
}

/// The bound of the connector: a head that ends at byte 8192, with tunnel bytes in the same write,
/// opens the tunnel with those bytes in order. A head that ends at byte 8193 is too large (review
/// OT-A-005).
#[tokio::test]
async fn a_head_of_8192_bytes_opens_the_tunnel_and_one_of_8193_does_not() {
    for (length, opens) in [(8192, true), (8193, false)] {
        let mut answer = b"HTTP/1.1 200 OK\r\nX: ".to_vec();
        answer.resize(length - 4, b'a');
        answer.extend(b"\r\n\r\n");
        answer.extend(b"the first bytes of the target");
        let (proxy, _) = fake(|mut socket| async move {
            take_head(&mut socket).await;
            // The client can stop at the bound and close, so the write can fail.
            socket.write_all(&answer).await.ok();
            socket
        })
        .await;
        let (result, _) = attempt(&name(), &http_proxy(proxy, None), None, soon()).await;
        match opens {
            true => {
                let mut stream = result.unwrap();
                assert_eq!(
                    take(&mut stream, 29).await,
                    b"the first bytes of the target"
                );
            }
            false => assert_eq!(http_problem_of(result, proxy), Problem::HeadTooLarge),
        }
    }
}

/// An HTTP proxy that stops in the middle of its head: the deadline holds.
#[tokio::test]
async fn an_http_proxy_that_stops_answering_runs_out_of_the_deadline() {
    let (proxy, _) = fake(|mut socket| async move {
        take_head(&mut socket).await;
        socket.write_all(b"HTTP/1.1 200").await.unwrap();
        tokio::time::sleep(Duration::from_secs(30)).await;
        socket
    })
    .await;
    let started = Instant::now();
    let route = http_proxy(proxy, Some(USER));
    let (result, _) = attempt(&name(), &route, Some(&password()), later()).await;
    let stage = Stage::Connect;
    assert_eq!(http_problem_of(result, proxy), Problem::Deadline { stage });
    assert!(started.elapsed() < BOUND);
}

/// The `Debug` of a request prints its authority and whether a login is set, never the
/// credential.
#[test]
fn the_debug_of_an_http_request_prints_no_credential() {
    let password = Secret::new(PASSWORD);
    let login = http::Login {
        user: USER,
        password: &password,
    };
    let request = http::Request::new(&name(), Some(login)).unwrap();
    let printed = format!("{request:?} {login:?}");
    for marker in [USER, PASSWORD, ENCODED[0]] {
        assert!(!printed.contains(marker), "{printed}");
    }
    assert!(
        printed.starts_with("Request { authority: \"dns.invalid:853\", login: Some(\"set\") }")
    );
    // The control: the bytes hold the credential.
    let bytes = String::from_utf8(request.expose().to_vec()).unwrap();
    assert!(bytes.contains(ENCODED[0]));
}

#[tokio::test]
async fn a_proxy_that_refuses_the_socket_is_named_with_the_kind_of_the_error() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy = listener.local_addr().unwrap();
    drop(listener);
    let (result, calls) = attempt(&name(), &socks5(proxy, None), None, soon()).await;
    let Problem::Io { stage, fact } = problem_of(result, proxy) else {
        panic!("not an error of the socket");
    };
    assert_eq!(
        (stage, fact.kind()),
        (Stage::Open, io::ErrorKind::ConnectionRefused)
    );
    assert!(fact.code().is_some());
    assert_eq!(calls, [proxy]);
}

/// Review OC-P-001: the error of the caller's `open` can hold any text. The refusal keeps its kind
/// and its code alone.
#[tokio::test]
async fn an_error_of_open_leaves_none_of_its_text_in_the_refusal() {
    /// An error whose text holds `0`, and whose source holds `1`.
    #[derive(Debug)]
    struct Inner(String, Leaf);
    #[derive(Debug)]
    struct Leaf(String);
    impl std::fmt::Display for Inner {
        fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            out.write_str(&self.0)
        }
    }
    impl std::fmt::Display for Leaf {
        fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            out.write_str(&self.0)
        }
    }
    impl std::error::Error for Leaf {}
    impl std::error::Error for Inner {
        fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
            Some(&self.1)
        }
    }

    let text = format!(
        "{USER} {PASSWORD} {} {} \u{7}\u{1b}[31m https://u:secretpw@lists.example/path?token=tok",
        ENCODED[0], ENCODED[1]
    );
    let error = || io::Error::other(Inner(text.clone(), Leaf(text.clone())));
    // The control: the error that `open` gives holds the markers in its text and in its source.
    let control = error();
    let inner = control.get_ref().unwrap();
    let source = std::error::Error::source(inner).unwrap();
    assert!(inner.to_string().contains(PASSWORD) && source.to_string().contains(PASSWORD));
    let open = |_| {
        let error = error();
        async move { Err::<TcpStream, _>(error) }
    };
    let proxy: SocketAddr = "127.0.0.1:9".parse().unwrap();
    let route = socks5(proxy, Some(USER));
    let refusal = connect(&name(), &route, Some(&password()), open, soon())
        .await
        .unwrap_err();
    assert_clean(&refusal);
    let outputs = [
        refusal.to_string(),
        format!("{refusal:?}"),
        format!("{refusal:#?}"),
    ];
    for output in outputs {
        for part in [
            "\u{7}",
            "\u{1b}",
            "secretpw",
            "/path",
            "token",
            "lists.example",
        ] {
            assert!(!output.contains(part), "{part:?} in {output}");
        }
    }
    assert!(std::error::Error::source(&refusal).is_none());
    let fact = IoFact::of(&io::Error::other("x"));
    let expected = Problem::Io {
        stage: Stage::Open,
        fact,
    };
    assert_eq!(refusal.problem(), &expected);
    assert_eq!(
        refusal.to_string(),
        "dns.invalid:853 through the proxy socks5://127.0.0.1:9: other error, during the opening of \
         the connection"
    );
}

/// Review OC-P-005: a deadline that has passed at the call wins over every other refusal, and
/// opens nothing. A deadline still ahead lets the refusal of the credential through.
#[tokio::test]
async fn a_deadline_passed_at_the_call_wins_and_opens_nothing() {
    let proxy: SocketAddr = "127.0.0.1:9".parse().unwrap();
    let route = socks5(proxy, Some(USER));
    let past = Instant::now() - Duration::from_millis(1);
    let (result, calls) = attempt(&name(), &route, None, past).await;
    let stage = Stage::Open;
    assert_eq!(result.unwrap_err().problem(), &Problem::Deadline { stage });
    assert_eq!(calls, []);
    let (result, calls) = attempt(&name(), &route, None, soon()).await;
    assert_eq!(result.unwrap_err().problem(), &Problem::PasswordMissing);
    assert_eq!(calls, []);
}

#[tokio::test]
async fn an_open_that_stays_pending_runs_out_of_the_deadline() {
    let open = |_| async {
        tokio::time::sleep(Duration::from_secs(30)).await;
        Err::<TcpStream, _>(io::Error::other("late"))
    };
    let started = Instant::now();
    let proxy: SocketAddr = "127.0.0.1:9".parse().unwrap();
    let refusal = connect(&name(), &socks5(proxy, None), None, open, shortly())
        .await
        .unwrap_err();
    let stage = Stage::Open;
    assert_eq!(refusal.problem(), &Problem::Deadline { stage });
    assert!(started.elapsed() < Duration::from_secs(10));
}

/// tokio polls a step before its timer. An open that is ready only after the deadline still ends
/// in the deadline, and the offer is never written.
#[tokio::test]
async fn an_open_ready_after_the_deadline_writes_no_byte() {
    let (proxy, seen) = fake(|mut socket| async move {
        let mut bytes = Vec::new();
        let read = tokio::time::timeout(BOUND, socket.read_to_end(&mut bytes)).await;
        read.expect("the socket stayed open").unwrap();
        bytes
    })
    .await;
    let deadline = shortly();
    let open = |address| async move {
        let socket = TcpStream::connect(address).await;
        // Block the thread past the deadline, then be ready.
        std::thread::sleep(
            deadline.saturating_duration_since(Instant::now()) + Duration::from_millis(50),
        );
        socket
    };
    let refusal = connect(&name(), &socks5(proxy, None), None, open, deadline)
        .await
        .unwrap_err();
    let stage = Stage::Open;
    assert_eq!(refusal.problem(), &Problem::Deadline { stage });
    assert_eq!(within_bound(seen).await, b"");
}

/// A dropped `connect` closes its socket: the proxy reads the end of the stream at once. The
/// proxy says that it has the offer before the cancel, and the end must come within the bound
/// (review OC-002).
#[tokio::test]
async fn a_cancelled_connect_closes_its_socket_to_the_proxy() {
    let (offered, has_offer) = tokio::sync::oneshot::channel();
    let (proxy, seen) = fake(|mut socket| async move {
        let offer = take(&mut socket, 3).await;
        offered.send(()).unwrap();
        let mut rest = Vec::new();
        let read = tokio::time::timeout(BOUND, socket.read_to_end(&mut rest)).await;
        read.expect("the socket stayed open after the cancel")
            .unwrap();
        (offer, rest)
    })
    .await;
    let (destination, route) = (name(), socks5(proxy, None));
    let attempt = connect(&destination, &route, None, TcpStream::connect, soon());
    tokio::select! {
        result = attempt => panic!("the connect ended before the cancel: {result:?}"),
        sent = tokio::time::timeout(BOUND, has_offer) => sent.unwrap().unwrap(),
    }
    let (offer, rest) = within_bound(seen).await;
    assert_eq!(offer, OFFER_NONE);
    assert_eq!(rest, b"");
}

/// Review OC-001: the clock is checked before `open` is called, not only before its future is
/// polled. An `open` reached after the deadline is never called.
#[tokio::test]
async fn an_open_reached_after_the_deadline_is_never_called() {
    let called = std::cell::Cell::new(false);
    let open = |_| {
        called.set(true);
        async { Err::<TcpStream, _>(io::Error::other("called")) }
    };
    let past = Instant::now() - Duration::from_millis(1);
    let address: SocketAddr = "127.0.0.1:9".parse().unwrap();
    let problem = open_within(past, open, address).await.unwrap_err();
    assert_eq!(problem, Problem::Deadline { stage: Stage::Open });
    assert!(!called.get());
}

#[test]
fn the_debug_of_a_credential_prints_no_password() {
    let printed = format!("{:?}", password());
    assert!(!printed.contains(PASSWORD), "{printed}");
    assert_eq!(printed, "Password(<redacted>)");
}

mod hook;
