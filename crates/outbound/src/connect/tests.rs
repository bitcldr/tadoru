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

#[tokio::test]
async fn a_route_through_an_http_proxy_is_refused_before_any_socket_opens() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let route = Route::Proxy {
        proxy: Proxy::new(ProxyKind::Http, listener.local_addr().unwrap()).unwrap(),
        user: None,
    };
    let (result, calls) = attempt(&name(), &route, None, soon()).await;
    assert_eq!(result.unwrap_err().problem(), &Problem::HttpNotBuilt);
    assert_eq!(calls, []);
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
