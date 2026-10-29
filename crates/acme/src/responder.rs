//! The HTTP-01 responder: it answers the check of an ACME authority on port 80 (RFC 8555 section
//! 8.3).
//!
//! It answers one path. A GET of `/.well-known/acme-challenge/<token>` with a pending token gets 200
//! and the key authorization as the body. Every other request gets 404, and nothing else is
//! served. The order task writes a token into [`Http01Tokens`] before it asks the authority to
//! check, and takes it away when the order ends.
//!
//! The listener is bound for the life of the revision, through the preflight of the binary, as
//! every other listener is. A port that another program holds is then a refused revision at once,
//! rather than a failed renewal two months later (`08-encrypted-transports/06-acme.md`).

use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwap;
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Bytes;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::{TokioIo, TokioTimer};

/// The path every challenge lives under (RFC 8555 section 8.3).
const PREFIX: &str = "/.well-known/acme-challenge/";

/// How many connections the responder holds at once. The authority sends one small request per
/// check, from a few networks.
const CONNECTIONS: usize = 64;

/// How long a client has to send its request.
const READ_TIMEOUT: Duration = Duration::from_secs(10);

/// The largest body the responder reads, and throws away. A GET carries none.
const MAX_BODY: usize = 1024;

/// The tokens of the challenges that are pending, each with its key authorization.
///
/// Cheap to clone: the clones share one table. The order task writes it, and every connection of
/// the responder reads it.
#[derive(Debug, Clone, Default)]
pub struct Http01Tokens {
    table: Arc<ArcSwap<HashMap<String, String>>>,
}

impl Http01Tokens {
    /// Answer `token` with `key_authorization` from now on.
    pub fn insert(&self, token: &str, key_authorization: &str) {
        self.table.rcu(|table| {
            let mut table = HashMap::clone(table);
            table.insert(token.to_owned(), key_authorization.to_owned());
            table
        });
    }

    /// Answer `token` with 404 from now on.
    pub fn remove(&self, token: &str) {
        self.table.rcu(|table| {
            let mut table = HashMap::clone(table);
            table.remove(token);
            table
        });
    }

    /// The key authorization of `token`, where it is pending.
    pub fn get(&self, token: &str) -> Option<String> {
        self.table.load().get(token).cloned()
    }
}

/// The answer to one request: 200 and the key authorization for a GET of a pending token, and 404
/// for anything else.
pub fn answer(method: &Method, path: &str, tokens: &Http01Tokens) -> (StatusCode, String) {
    let token = path.strip_prefix(PREFIX).filter(|token| {
        // A token holds base64url characters alone (RFC 8555 section 8.3), so any other path is
        // not a challenge, and it gets no lookup.
        !token.is_empty()
            && token
                .bytes()
                .all(|octet| octet.is_ascii_alphanumeric() || octet == b'-' || octet == b'_')
    });
    match (method, token.and_then(|token| tokens.get(token))) {
        (&Method::GET, Some(key_authorization)) => (StatusCode::OK, key_authorization),
        _ => (StatusCode::NOT_FOUND, String::new()),
    }
}

/// A listening socket of the responder, bound in the preflight and served after the commit.
#[derive(Debug)]
pub struct Bound {
    address: SocketAddr,
    listener: std::net::TcpListener,
}

impl Bound {
    /// The address bound, with the port the system chose where the request named port zero.
    pub fn address(&self) -> SocketAddr {
        self.address
    }
}

/// Bind `address` for the responder, and serve nothing yet. A synchronous bind, because the
/// preflight runs outside the async runtime.
pub fn bind(address: SocketAddr) -> io::Result<Bound> {
    // What `std::net::TcpListener::bind` does on Unix, with the IPv6 only option before the bind,
    // so an IPv6 socket takes no IPv4 client in the form `::ffff:192.0.2.1`. The listeners of DNS
    // do the same in `server::listening_socket`. This crate cannot depend on `server`, and the
    // few lines do not earn a crate of their own (`04-blocking-and-first-deploy/05-client-identity.md`).
    let socket = socket2::Socket::new(
        socket2::Domain::for_address(address),
        socket2::Type::STREAM,
        Some(socket2::Protocol::TCP),
    )?;
    if address.is_ipv6() {
        socket.set_only_v6(true)?;
    }
    socket.set_reuse_address(true)?;
    socket.bind(&address.into())?;
    socket.listen(128)?;
    let listener = std::net::TcpListener::from(socket);
    // Tokio requires this of a listener it adopts.
    listener.set_nonblocking(true)?;
    let address = listener.local_addr()?;
    Ok(Bound { address, listener })
}

/// The longest pause after a failed accept. The pause doubles from 10 milliseconds up to it.
const MAX_ACCEPT_PAUSE: Duration = Duration::from_secs(1);

/// Serve the responder on `bound` until the task is aborted. Each connection answers one request
/// and closes: no keep-alive.
///
/// A failed accept never ends the listener. A machine out of descriptors fails every accept until
/// something closes, and the end of this task ends the server, so the loop pauses and tries again,
/// as the DNS listeners do.
pub async fn serve(bound: Bound, tokens: Http01Tokens) -> io::Result<()> {
    serve_within(bound, tokens, READ_TIMEOUT).await
}

/// [`serve`], with `read_timeout` as the deadline to read a request. A test makes it short.
async fn serve_within(
    bound: Bound,
    tokens: Http01Tokens,
    read_timeout: Duration,
) -> io::Result<()> {
    let listener = tokio::net::TcpListener::from_std(bound.listener)?;
    let slots = Arc::new(tokio::sync::Semaphore::new(CONNECTIONS));
    let mut pause = Duration::from_millis(10);
    loop {
        let stream = match listener.accept().await {
            // A peer in the IPv4-mapped form is a forged IPv6 source on this IPv6 only socket. It
            // is closed with nothing read, as every listener closes one
            // (`04-blocking-and-first-deploy/05-client-identity.md`). Nothing counts it: a token
            // here is public, and the responder keeps no metric.
            Ok((stream, peer)) if tadoru_core::PeerAddress::new(peer).is_some() => {
                pause = Duration::from_millis(10);
                stream
            }
            Ok(_) => continue,
            Err(_) => {
                tokio::time::sleep(pause).await;
                pause = (pause * 2).min(MAX_ACCEPT_PAUSE);
                continue;
            }
        };
        // A full responder drops the connection at once rather than queue it.
        let Ok(slot) = Arc::clone(&slots).try_acquire_owned() else {
            continue;
        };
        let tokens = tokens.clone();
        tokio::spawn(async move {
            let service =
                hyper::service::service_fn(move |request: Request<hyper::body::Incoming>| {
                    let tokens = tokens.clone();
                    async move {
                        let (head, body) = request.into_parts();
                        // The body is read and thrown away, up to the bound and inside the read
                        // deadline, so a client that sends one still gets its answer, and a
                        // client that stalls after its headers gives its slot back.
                        let _ = tokio::time::timeout(
                            read_timeout,
                            Limited::new(body, MAX_BODY).collect(),
                        )
                        .await;
                        let (status, body) = answer(&head.method, head.uri.path(), &tokens);
                        Response::builder()
                            .status(status)
                            .header(hyper::header::CONTENT_TYPE, "application/octet-stream")
                            .header(hyper::header::CONNECTION, "close")
                            .body(Full::new(Bytes::from(body)))
                    }
                });
            let _ = hyper::server::conn::http1::Builder::new()
                .timer(TokioTimer::new())
                .header_read_timeout(read_timeout)
                .keep_alive(false)
                .serve_connection(TokioIo::new(stream), service)
                .await;
            drop(slot);
        });
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// Whether this machine has IPv6 loopback. A test that needs it says so and passes where it
    /// has none, such as an IPv4-only container, and runs everywhere else.
    fn ipv6_loopback() -> bool {
        let up = std::net::UdpSocket::bind("[::1]:0").is_ok();
        if !up {
            eprintln!("skipped: this machine has no IPv6 loopback");
        }
        up
    }

    /// The responder is IPv6 only: it refuses a bind to an IPv4 address in the
    /// mapped form and binds `::1`. The control is a plain IPv6 socket that binds the mapped
    /// address on the same machine.
    #[test]
    fn the_responder_is_ipv6_only() {
        if !ipv6_loopback() {
            return;
        }
        let mapped: SocketAddr = "[::ffff:127.0.0.1]:0".parse().unwrap();
        let plain =
            socket2::Socket::new(socket2::Domain::IPV6, socket2::Type::STREAM, None).unwrap();
        plain.set_only_v6(false).unwrap();
        assert!(
            plain.bind(&mapped.into()).is_ok(),
            "the control did not bind"
        );
        assert!(
            bind(mapped).is_err(),
            "the responder bound a mapped address"
        );
        assert!(
            bind("[::1]:0".parse().unwrap()).is_ok(),
            "the responder did not bind ::1"
        );
    }

    /// A GET of a pending token gets its key authorization, and every other request gets 404.
    #[test]
    fn the_responder_answers_a_pending_token_alone() {
        let tokens = Http01Tokens::default();
        tokens.insert("tok_1-A", "tok_1-A.thumbprint");
        let get = |path: &str| answer(&Method::GET, path, &tokens);
        assert_eq!(
            get("/.well-known/acme-challenge/tok_1-A"),
            (StatusCode::OK, String::from("tok_1-A.thumbprint"))
        );
        for path in [
            "/.well-known/acme-challenge/other",
            "/.well-known/acme-challenge/",
            "/.well-known/acme-challenge/tok_1-A/",
            "/.well-known/acme-challenge/tok%5F1-A",
            "/.well-known/acme-challenge/../tok_1-A",
            "/",
            "/dns-query",
        ] {
            assert_eq!(get(path).0, StatusCode::NOT_FOUND, "{path}");
        }
        assert_eq!(
            answer(
                &Method::POST,
                "/.well-known/acme-challenge/tok_1-A",
                &tokens
            )
            .0,
            StatusCode::NOT_FOUND
        );
        tokens.remove("tok_1-A");
        assert_eq!(
            get("/.well-known/acme-challenge/tok_1-A").0,
            StatusCode::NOT_FOUND
        );
    }

    /// A client that sends its headers and then stalls in its body still gets an answer after the
    /// read deadline, so it gives its slot back.
    #[tokio::test]
    async fn a_stalled_body_ends_at_the_deadline() {
        let tokens = Http01Tokens::default();
        tokens.insert("tok_1", "tok_1.thumbprint");
        let bound = bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let address = bound.address();
        let deadline = Duration::from_millis(300);
        let serving = tokio::spawn(serve_within(bound, tokens, deadline));
        let mut stream = tokio::net::TcpStream::connect(address).await.unwrap();
        stream
            .write_all(
                b"GET /.well-known/acme-challenge/tok_1 HTTP/1.1\r\nHost: a\r\n\
                  Content-Length: 100\r\n\r\nshort",
            )
            .await
            .unwrap();
        let mut text = String::new();
        let read = tokio::time::timeout(deadline * 10, stream.read_to_string(&mut text)).await;
        assert!(read.is_ok(), "the stalled connection is still open");
        assert!(text.starts_with("HTTP/1.1 200"), "{text}");
        serving.abort();
    }

    /// The same over a real socket: one request, one answer, and the connection closes.
    #[tokio::test]
    async fn the_responder_serves_over_http() {
        let tokens = Http01Tokens::default();
        tokens.insert("tok_1", "tok_1.thumbprint");
        let bound = bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let address = bound.address();
        let serving = tokio::spawn(serve(bound, tokens.clone()));
        let ask = |path: &'static str| async move {
            let mut stream = tokio::net::TcpStream::connect(address).await.unwrap();
            stream
                .write_all(
                    format!("GET {path} HTTP/1.1\r\nHost: dns.example.net\r\n\r\n").as_bytes(),
                )
                .await
                .unwrap();
            let mut text = String::new();
            tokio::time::timeout(Duration::from_secs(5), stream.read_to_string(&mut text))
                .await
                .expect("the responder closes the connection")
                .unwrap();
            text
        };
        let found = ask("/.well-known/acme-challenge/tok_1").await;
        assert!(found.starts_with("HTTP/1.1 200"), "{found}");
        assert!(found.ends_with("\r\n\r\ntok_1.thumbprint"), "{found}");
        assert!(
            found
                .to_ascii_lowercase()
                .contains("content-type: application/octet-stream")
        );
        let missing = ask("/.well-known/acme-challenge/nope").await;
        assert!(missing.starts_with("HTTP/1.1 404"), "{missing}");
        serving.abort();
    }

    /// A peer in the mapped form is closed with no answer. The responder runs on a test socket of
    /// both families, which the server never opens, so 127.0.0.1 reaches it as `::ffff:127.0.0.1`.
    /// A request from `::1` to the same socket is the control.
    #[tokio::test]
    async fn a_peer_in_the_mapped_form_gets_no_answer() {
        if !ipv6_loopback() {
            return;
        }
        let socket =
            socket2::Socket::new(socket2::Domain::IPV6, socket2::Type::STREAM, None).unwrap();
        socket.set_only_v6(false).unwrap();
        socket
            .bind(&"[::]:0".parse::<SocketAddr>().unwrap().into())
            .unwrap();
        socket.listen(8).unwrap();
        let listener = std::net::TcpListener::from(socket);
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();
        let bound = Bound {
            address: listener.local_addr().unwrap(),
            listener,
        };
        let serving = tokio::spawn(serve(bound, Http01Tokens::default()));
        let ask = |to: SocketAddr| async move {
            let mut stream = tokio::net::TcpStream::connect(to).await.unwrap();
            let _ = stream
                .write_all(b"GET / HTTP/1.1\r\nHost: a.example\r\n\r\n")
                .await;
            let mut text = String::new();
            let _ = tokio::time::timeout(Duration::from_secs(5), stream.read_to_string(&mut text))
                .await
                .expect("the responder closes the connection");
            text
        };
        let native = ask(SocketAddr::from(([0, 0, 0, 0, 0, 0, 0, 1], port))).await;
        assert!(native.starts_with("HTTP/1.1 404"), "the control: {native}");
        let mapped = ask(SocketAddr::from(([127, 0, 0, 1], port))).await;
        assert_eq!(mapped, "", "the mapped peer got an answer");
        serving.abort();
    }
}
