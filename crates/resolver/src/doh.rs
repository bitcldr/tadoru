//! DNS over HTTPS to an upstream (RFC 8484): one HTTP/2 connection per key, and one stream per
//! query.
//!
//! The query goes as a POST with ID 0, and the body of a 2xx answer of type
//! `application/dns-message` is the answer. HTTP/2 matches the answer to its query, so the ID
//! matches nothing. The client offers `h2` alone and refuses any other result of the negotiation
//! before it sends an HTTP octet (`08-encrypted-transports/04-encrypted-forwarders.md`).
//!
//! This module works on the bytes of a message. The caller writes the query and reads the answer,
//! with the same checks that a TCP answer passes, and then takes the `Age` off its lifetimes.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use bytes::Bytes;
use dns_proto::{Message, ProtoError, Ttl};
use http::header::{ACCEPT, AGE, CONTENT_TYPE};
use http::{Method, Request};
use http_body_util::{BodyExt, Full, Limited};
use hyper::client::conn::http2::SendRequest;
use hyper_util::rt::{TokioExecutor, TokioIo};
use metrics::counter;
use rustls::ClientConfig;
use rustls::pki_types::ServerName;
use tadoru_core::Destination;
use tokio::time::Instant;
use tokio_rustls::TlsConnector;

use crate::UpstreamError;
use crate::allowance::BoundStep;
use crate::budget::SocketBudget;
use crate::client::{SendPermit, Sends};
use crate::client::{connect, socket_error};
use crate::connections::{
    Budgeted, Key, OpenConnection, Outbound, Pool, SWEEP_EVERY, handshake_error,
};
use crate::proxy::Way;
use crate::telemetry::UPSTREAM_HANDSHAKES;
use crate::upstream::{UpstreamAddress, UpstreamProtocol};

/// The media type of a DNS message over HTTP (RFC 8484 section 6).
pub(crate) const MEDIA_TYPE: &str = "application/dns-message";

/// The largest body an answer can have: the largest DNS message.
pub(crate) const MOST_BODY: usize = 65535;

/// An answer, with the value of its `Age` header, or 0 where it has none.
#[derive(Debug)]
pub(crate) struct Answer {
    pub(crate) bytes: Vec<u8>,
    pub(crate) age: u32,
}

/// DNS over HTTPS to every upstream: the TLS client, and the pool of its connections.
#[derive(Clone)]
pub(crate) struct Doh {
    tls: TlsConnector,
    pool: Pool<DohConnection>,
}

impl Doh {
    /// DNS over HTTPS on `client`, the DoH client of `TlsClients`. This starts the task that
    /// closes idle connections, so it needs a tokio runtime.
    pub(crate) fn new(client: Arc<ClientConfig>) -> Self {
        let pool = Pool::default();
        pool.sweep_every(SWEEP_EVERY);
        Self {
            tls: TlsConnector::from(client),
            pool,
        }
    }

    /// Put the outbound rules of a revision in force for the next connect.
    ///
    /// The pool forgets a connection that breaks the rules. The queries on it keep their handles
    /// until they end, and hyper closes the connection with a GOAWAY when the last one drops.
    pub(crate) fn set_rules(&self, rules: Outbound) {
        drop(self.pool.set_rules(rules));
    }

    /// Whether this and `other` share one pool of connections.
    pub(crate) fn same_as(&self, other: &Self) -> bool {
        self.pool.same_as(&other.pool)
    }

    /// Whether `address` has an open connection, so a query to it takes no new socket.
    pub(crate) fn is_open(&self, address: &UpstreamAddress, way: &Way) -> bool {
        self.pool
            .is_open(&Key::of(UpstreamProtocol::Https, address, way))
    }

    /// Send `query`, a whole DNS message with ID 0, to `address`, and wait for its answer until
    /// `deadline`.
    ///
    /// A query that finds its connection closed sent nothing, and it moves to a new connection
    /// once. A query that loses a connection which answered before, with no answer of its own,
    /// goes again once on a new connection. So a server that closes an idle connection costs no
    /// failed query, as with DoT.
    pub(crate) async fn ask(
        &self,
        address: &UpstreamAddress,
        way: &Way,
        query: &[u8],
        deadline: Instant,
        budget: &SocketBudget,
        sends: &Sends,
    ) -> Result<Answer, UpstreamError> {
        let target = address.peer();
        let (Some(name), Some(path)) = (address.server_name(), address.path()) else {
            // `Upstream::https` takes a name and a path, so no HTTPS address lacks one.
            return Err(UpstreamError::no_transport(UpstreamProtocol::Https));
        };
        let at = crate::client::direct(address)?;
        if query.len() > MOST_BODY {
            return Err(UpstreamError::Unparsable {
                address: target.clone(),
                source: ProtoError::MessageTooLong { len: query.len() },
            });
        }
        let key = Key::of(UpstreamProtocol::Https, address, way);
        let uri = format!(
            "https://{}{path}",
            authority(name, crate::upstream::port_of(target))
        );
        let body = Bytes::copy_from_slice(query);
        // Taken before anything is set up, so a connection that fails holds the query until the
        // attempt ends, and an exchange dropped while it waits, such as the loser of a hedge, gives
        // it back. The allowance of the address can have none left, and then nothing is asked
        // (RFC 9520 section 3.1).
        let mut first = sends
            .take(UpstreamProtocol::Https, BoundStep::Initial)
            .map_err(|ceiling| UpstreamError::Bounded {
                address: target.clone(),
                replied: false,
                ceiling,
            })?;
        // The resend, where there is one, outlives the wait like the first, so a resend that a
        // new connection or the deadline stopped before it left still counts as work, and a
        // cancel alone gives it back. Found by review.
        let mut again: Option<SendPermit<'_>> = None;
        let asking = async {
            let mut resent = false;
            let mut moved = false;
            loop {
                let pooled = self
                    .pool
                    // `open` reads the rules of the pool once it runs, in its own task. The pool
                    // calls this function under its lock, so a read here would wait on itself.
                    .get(&key, deadline, |until| {
                        open(
                            self.tls.clone(),
                            (at, target.clone()),
                            name.clone(),
                            self.pool.clone(),
                            budget.clone(),
                            until,
                        )
                    })
                    .await
                    .map_err(|error| error.upstream(target))?;
                // The connection keeps the permit only where the bytes begin to leave.
                let permit = match again.as_mut() {
                    Some(permit) => permit,
                    None => &mut first,
                };
                match pooled
                    .connection
                    .ask(&uri, body.clone(), target, permit)
                    .await
                {
                    Ok(answer) => return Ok(answer),
                    Err(Refusal::Failed(error)) => return Err(error),
                    Err(Refusal::Closed) => {
                        self.pool.lost(&key, pooled.generation);
                        if !moved {
                            moved = true;
                            continue;
                        }
                        return Err(UpstreamError::ConnectionLost {
                            address: target.clone(),
                        });
                    }
                    Err(Refusal::Lost { served }) => {
                        self.pool.lost(&key, pooled.generation);
                        // Once, where the connection answered before. The allowance of the
                        // address holds the resend. A query that never left goes again on its own
                        // permit, and one that left takes a second.
                        if served && !resent {
                            resent = true;
                            if first.sent() {
                                again = Some(sends.take_resend(UpstreamProtocol::Https, target)?);
                            }
                            continue;
                        }
                        return Err(UpstreamError::ConnectionLost {
                            address: target.clone(),
                        });
                    }
                }
            }
        };
        let asked = tokio::time::timeout_at(deadline, asking)
            .await
            .unwrap_or(Err(UpstreamError::TimedOut {
                address: target.clone(),
            }));
        first.done();
        if let Some(again) = again {
            again.done();
        }
        asked
    }
}

/// The head of an answer over HTTP, of any version: the status is 2xx (RFC 8484 section 4.2.1),
/// and the media type is `application/dns-message`, with or without a parameter. Answers the
/// value of the `Age` header, or 0 where it has none or it does not read, and `Http` with the
/// status for a head that breaks a rule. DoH on HTTP/2 and DoH on HTTP/3 share it, so their rules
/// are one.
pub(crate) fn head(
    status: http::StatusCode,
    headers: &http::HeaderMap,
    target: &Destination,
) -> Result<u32, UpstreamError> {
    let typed = headers
        .get(CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .is_some_and(|value| value.trim().eq_ignore_ascii_case(MEDIA_TYPE));
    if !status.is_success() || !typed {
        return Err(UpstreamError::Http {
            address: target.clone(),
            status: status.as_u16(),
        });
    }
    Ok(headers
        .get(AGE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.trim().parse::<u32>().ok())
        .unwrap_or(0))
}

/// The authority of the URL: the name, in brackets where it is an IPv6 address, and the port
/// where it is not 443.
pub(crate) fn authority(name: &ServerName<'_>, port: u16) -> String {
    let host = match name {
        ServerName::IpAddress(rustls::pki_types::IpAddr::V6(_)) => format!("[{}]", name.to_str()),
        _ => name.to_str().into_owned(),
    };
    match port {
        443 => host,
        port => format!("{host}:{port}"),
    }
}

/// Connect to the socket of `target`, make the TLS handshake for `name`, check that the server
/// chose `h2`, and start HTTP/2 on the stream. Its errors name the peer of `target`. The socket binds under the outbound rules of `pool`, which the
/// pool checks again once this ends.
async fn open(
    tls: TlsConnector,
    (at, target): (SocketAddr, Destination),
    name: ServerName<'static>,
    pool: Pool<DohConnection>,
    budget: SocketBudget,
    _until: Instant,
) -> Result<(DohConnection, SocketAddr), UpstreamError> {
    // The connection holds this place in the budget for as long as its socket lives.
    let permit = budget.acquire()?;
    let rules = pool.rules();
    let stream = connect(at, rules.local())
        .await
        .map_err(|error| socket_error(&target, error))?;
    let local = stream
        .local_addr()
        .map_err(|error| socket_error(&target, error))?;
    let _ = stream.set_nodelay(true);
    let stream = tls
        .connect(name, stream)
        .await
        .map_err(|error| handshake_error(target.clone(), error))?;
    let (_, session) = stream.get_ref();
    // rustls accepts a server that chose no protocol, and hyper starts HTTP/2 on any stream. So
    // the check is here, and the stream closes before an HTTP octet goes out.
    if session.alpn_protocol() != Some(b"h2") {
        // A category of its own, which the error of a library cannot give (review LS3-003).
        return Err(UpstreamError::Handshake {
            address: target.clone(),
            category: String::from("the server did not choose HTTP/2 (h2) in the TLS handshake"),
            source: crate::error::Withheld(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "the server did not choose HTTP/2 (h2) in the TLS handshake",
            )),
        });
    }
    let resumed = session.handshake_kind() == Some(rustls::HandshakeKind::Resumed);
    counter!(
        UPSTREAM_HANDSHAKES,
        "protocol" => UpstreamProtocol::Https.label(),
        "resumed" => if resumed { "true" } else { "false" },
    )
    .increment(1);
    let (sender, driver) = hyper::client::conn::http2::handshake(
        TokioExecutor::new(),
        TokioIo::new(Budgeted::new(stream, permit)),
    )
    .await
    .map_err(|error| UpstreamError::handshake(target.clone(), std::io::Error::other(error)))?;
    // The driver ends once every handle of the connection dropped, with a GOAWAY, or once the
    // server closed it.
    tokio::spawn(driver);
    Ok((
        DohConnection {
            sender,
            served: Arc::new(AtomicBool::new(false)),
            _open: Arc::new(OpenConnection::new(UpstreamProtocol::Https)),
        },
        local,
    ))
}

/// Why a query on an open connection got no answer.
#[derive(Debug)]
enum Refusal {
    /// The connection closed before the query went out.
    Closed,
    /// The connection failed before the answer. `served` says whether it answered a query before
    /// this one, which makes a send on a new connection worth its cost.
    Lost { served: bool },
    /// The server answered, and the answer is no DNS message for this query.
    Failed(UpstreamError),
}

/// One HTTP/2 connection to one upstream, shared by every query for its key. Each query takes a
/// stream of its own, and a query past the stream limit of the server waits for one. A clone is
/// another handle. The connection closes once the last handle drops.
#[derive(Clone)]
pub(crate) struct DohConnection {
    sender: SendRequest<Full<Bytes>>,
    /// The connection delivered an answer. As with DoT, a peer that sends a bad answer wins one
    /// more send of a query at most.
    served: Arc<AtomicBool>,
    _open: Arc<OpenConnection>,
}

impl DohConnection {
    /// POST `body` to `uri` on this connection and read the answer of `target`.
    async fn ask(
        &self,
        uri: &str,
        body: Bytes,
        target: &Destination,
        permit: &mut SendPermit<'_>,
    ) -> Result<Answer, Refusal> {
        if self.sender.is_closed() {
            return Err(Refusal::Closed);
        }
        let served = self.served.load(Ordering::Relaxed);
        let request = Request::builder()
            .method(Method::POST)
            .uri(uri)
            .header(CONTENT_TYPE, MEDIA_TYPE)
            .header(ACCEPT, MEDIA_TYPE)
            .body(Full::new(body))
            // A name and a path that the configuration checked always make a URI.
            .map_err(|_| Refusal::Failed(UpstreamError::no_transport(UpstreamProtocol::Https)))?;
        let mut sender = self.sender.clone();
        // The request goes to the connection here, so the query stays counted. A closed
        // connection found before it leaves the permit unsent.
        permit.mark_sent();
        let response = match sender.send_request(request).await {
            Ok(response) => response,
            Err(_) => return Err(Refusal::Lost { served }),
        };
        let age = head(response.status(), response.headers(), target).map_err(Refusal::Failed)?;
        let bytes = match Limited::new(response.into_body(), MOST_BODY)
            .collect()
            .await
        {
            Ok(collected) => collected.to_bytes(),
            Err(error) if error.is::<http_body_util::LengthLimitError>() => {
                return Err(Refusal::Failed(UpstreamError::Unparsable {
                    address: target.clone(),
                    source: ProtoError::MessageTooLong { len: MOST_BODY + 1 },
                }));
            }
            // Part of the answer arrived, so a second send would not be the first one again.
            Err(_) => return Err(Refusal::Lost { served: false }),
        };
        self.served.store(true, Ordering::Relaxed);
        Ok(Answer {
            bytes: bytes.to_vec(),
            age,
        })
    }
}

/// Take `age` seconds off the lifetime of every record in `reply`, down to 0. A cache that
/// answered over HTTP held the answer that long, and RFC 8484 section 5.1 asks the client to count
/// it. The OPT record is not among the records, so its fields stay.
pub(crate) fn aged(reply: &mut Message<'_>, age: u32) {
    if age == 0 {
        return;
    }
    for record in reply
        .answers
        .iter_mut()
        .chain(reply.authorities.iter_mut())
        .chain(reply.additionals.iter_mut())
    {
        record.ttl = Ttl::new(record.ttl.seconds().saturating_sub(age)).unwrap_or(Ttl::ZERO);
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
pub(crate) mod tests {
    use std::sync::atomic::AtomicUsize;
    use std::time::Duration;

    use http::{Response, StatusCode};
    use hyper::body::Incoming;
    use hyper::service::service_fn;
    use rustls::RootCertStore;
    use tokio::io::AsyncReadExt;
    use tokio::net::TcpListener;
    use tokio::sync::{Notify, mpsc};
    use tokio_rustls::TlsAcceptor;

    use super::*;

    /// A count of its own for each query of a test, so no test spends from another's allowance.
    /// Leaked, because a query can outlive the statement that asked it, and a test is short.
    fn sent() -> &'static crate::client::Sends {
        Box::leak(Box::new(crate::client::Sends::default()))
    }
    use crate::TlsClients;
    use crate::upstream::Upstream;

    pub(crate) const NAME: &str = "doh.example.test";
    const PATH: &str = "/dns-query";

    /// What the server saw of one request.
    #[derive(Debug)]
    pub(crate) struct Seen {
        pub(crate) method: Method,
        pub(crate) uri: http::Uri,
        pub(crate) headers: http::HeaderMap,
        pub(crate) body: Bytes,
    }

    /// How the server answers a request.
    pub(crate) type Reply = Arc<dyn Fn(&Seen) -> Response<Full<Bytes>> + Send + Sync>;

    /// A 200 of type `application/dns-message` that echoes the query.
    pub(crate) fn echo() -> Reply {
        Arc::new(|seen: &Seen| {
            Response::builder()
                .header(CONTENT_TYPE, MEDIA_TYPE)
                .body(Full::new(seen.body.clone()))
                .unwrap()
        })
    }

    /// A DoH server on loopback. Each request it serves arrives on `requests`.
    pub(crate) struct Server {
        pub(crate) address: UpstreamAddress,
        pub(crate) roots: RootCertStore,
        pub(crate) requests: mpsc::UnboundedReceiver<Seen>,
        /// Every TCP connection it accepted.
        pub(crate) accepted: Arc<AtomicUsize>,
        /// The plain octets that a connection without HTTP/2 received after its handshake.
        pub(crate) octets: mpsc::UnboundedReceiver<usize>,
    }

    /// The certificate of [`NAME`], and a store of roots that trusts it.
    fn certificate() -> (
        rustls::pki_types::CertificateDer<'static>,
        rustls::pki_types::PrivateKeyDer<'static>,
        RootCertStore,
    ) {
        let key = rcgen::KeyPair::generate().unwrap();
        let mut params = rcgen::CertificateParams::new(vec![NAME.to_owned()]).unwrap();
        params.distinguished_name = rcgen::DistinguishedName::new();
        let certificate = params.self_signed(&key).unwrap();
        let mut roots = RootCertStore::empty();
        roots.add(certificate.der().clone()).unwrap();
        (
            certificate.der().clone(),
            rustls::pki_types::PrivateKeyDer::Pkcs8(key.serialize_der().into()),
            roots,
        )
    }

    /// When a connection of the test server closes.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(crate) enum Close {
        /// When the client closes it.
        Never,
        /// After its first answer, with a GOAWAY.
        AfterAnswer,
        /// When its second request arrives, with no GOAWAY and no answer.
        AtSecondRequest,
    }

    /// A server that offers `alpn` and answers each request with `reply`. Where it chose `h2`, it
    /// serves HTTP/2, and each connection closes as `close` says. Where it did not, it counts the
    /// octets it receives.
    pub(crate) async fn server(alpn: &[&[u8]], reply: Reply, close: Close) -> Server {
        let (chain, key, roots) = certificate();
        let mut config = rustls::ServerConfig::builder_with_provider(crate::crypto::tls_provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![chain], key)
            .unwrap();
        config.alpn_protocols = alpn.iter().map(|token| token.to_vec()).collect();
        let acceptor = TlsAcceptor::from(Arc::new(config));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let socket = listener.local_addr().unwrap();
        let (seen, requests) = mpsc::unbounded_channel();
        let (counted, octets) = mpsc::unbounded_channel();
        let accepted = Arc::new(AtomicUsize::new(0));
        let counting = Arc::clone(&accepted);
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                counting.fetch_add(1, Ordering::SeqCst);
                let Ok(mut stream) = acceptor.accept(stream).await else {
                    continue;
                };
                if stream.get_ref().1.alpn_protocol() != Some(b"h2") {
                    let counted = counted.clone();
                    tokio::spawn(async move {
                        // The client closes the stream once it refuses the protocol, so the
                        // read ends there. The limit only keeps a broken test from hanging.
                        let mut received = Vec::new();
                        let _ = tokio::time::timeout(
                            Duration::from_secs(5),
                            stream.read_to_end(&mut received),
                        )
                        .await;
                        let _ = counted.send(received.len());
                    });
                    continue;
                }
                let (reply, seen) = (Arc::clone(&reply), seen.clone());
                let answered = Arc::new(Notify::new());
                let notify = Arc::clone(&answered);
                let requests = Arc::new(AtomicUsize::new(0));
                let service = service_fn(move |request: http::Request<Incoming>| {
                    let (reply, seen, notify) =
                        (Arc::clone(&reply), seen.clone(), Arc::clone(&notify));
                    let earlier = requests.fetch_add(1, Ordering::SeqCst);
                    async move {
                        if close == Close::AtSecondRequest && earlier > 0 {
                            notify.notify_one();
                            std::future::pending::<()>().await;
                        }
                        let (parts, body) = request.into_parts();
                        let body = body.collect().await.unwrap().to_bytes();
                        let request = Seen {
                            method: parts.method,
                            uri: parts.uri,
                            headers: parts.headers,
                            body,
                        };
                        let response = reply(&request);
                        let _ = seen.send(request);
                        notify.notify_one();
                        Ok::<_, std::convert::Infallible>(response)
                    }
                });
                tokio::spawn(async move {
                    let connection = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                        .serve_connection(TokioIo::new(stream), service);
                    tokio::pin!(connection);
                    match close {
                        Close::Never => {}
                        // The shutdown first, so the connection takes no request after the
                        // first answer.
                        Close::AfterAnswer => tokio::select! {
                            biased;
                            () = answered.notified() => connection.as_mut().graceful_shutdown(),
                            _ = connection.as_mut() => return,
                        },
                        // Wait for the first answer, then drop the connection at the second
                        // request.
                        Close::AtSecondRequest => {
                            tokio::select! {
                                biased;
                                () = answered.notified() => {}
                                _ = connection.as_mut() => return,
                            }
                            tokio::select! {
                                biased;
                                () = answered.notified() => return,
                                _ = connection.as_mut() => return,
                            }
                        }
                    }
                    let _ = connection.await;
                });
            }
        });
        let name = ServerName::try_from(NAME).unwrap();
        let upstream = Upstream::https(name, tadoru_core::UrlPath::parse(PATH).unwrap(), [socket]);
        Server {
            address: upstream.addresses()[0].clone(),
            roots,
            requests,
            accepted,
            octets,
        }
    }

    fn doh(roots: RootCertStore) -> Doh {
        Doh::new(Arc::clone(TlsClients::new(roots).unwrap().doh()))
    }

    /// A budget that no test here fills, shared by the tests of the module.
    static PLENTY: std::sync::LazyLock<crate::SocketBudget> =
        std::sync::LazyLock::new(crate::SocketBudget::default);

    fn soon() -> Instant {
        Instant::now() + Duration::from_secs(5)
    }

    /// A query for `example.com. A` with ID 0.
    fn query() -> Vec<u8> {
        let mut bytes = vec![0, 0, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        bytes.extend_from_slice(b"\x07example\x03com\x00\x00\x01\x00\x01");
        bytes
    }

    /// The head of an answer, which DoH on HTTP/2 and on HTTP/3 share: any 2xx with the media
    /// type, with or without a parameter, is taken, with its `Age`. Another status or type is
    /// `Http` with the status. Break: take 200 alone, and the 204 is refused.
    #[test]
    fn the_head_of_an_answer_takes_any_2xx_of_the_media_type() {
        let target: SocketAddr = "192.0.2.1:443".parse().unwrap();
        let headers = |pairs: &[(http::header::HeaderName, &str)]| {
            let mut map = http::HeaderMap::new();
            for (name, value) in pairs {
                map.insert(name.clone(), http::HeaderValue::from_str(value).unwrap());
            }
            map
        };
        let typed = headers(&[(CONTENT_TYPE, MEDIA_TYPE), (AGE, " 40 ")]);
        for status in [200, 204, 299] {
            let status = http::StatusCode::from_u16(status).unwrap();
            assert_eq!(
                head(status, &typed, &tadoru_core::Destination::Address(target)).unwrap(),
                40,
                "{status}"
            );
        }
        let parameter = headers(&[(CONTENT_TYPE, "Application/DNS-Message; charset=x")]);
        assert_eq!(
            head(
                http::StatusCode::OK,
                &parameter,
                &tadoru_core::Destination::Address(target)
            )
            .unwrap(),
            0
        );
        let unread_age = headers(&[(CONTENT_TYPE, MEDIA_TYPE), (AGE, "soon")]);
        assert_eq!(
            head(
                http::StatusCode::OK,
                &unread_age,
                &tadoru_core::Destination::Address(target)
            )
            .unwrap(),
            0
        );
        for (status, map) in [
            (http::StatusCode::NOT_FOUND, typed.clone()),
            (http::StatusCode::MULTIPLE_CHOICES, typed.clone()),
            (
                http::StatusCode::OK,
                headers(&[(CONTENT_TYPE, "text/plain")]),
            ),
            (http::StatusCode::OK, headers(&[])),
        ] {
            assert!(
                matches!(
                    head(status, &map, &tadoru_core::Destination::Address(target)),
                    Err(UpstreamError::Http { status: got, .. }) if got == status.as_u16()
                ),
                "{status} {map:?}"
            );
        }
    }

    /// A refused head of an answer from a peer that is a name names that peer: the variant, its
    /// field and its text. Break: build the error from a socket address, and it names none.
    #[test]
    fn a_refused_head_names_a_named_peer() {
        let peer = crate::upstream::named("dns.invalid", 443);
        let mut typed = http::HeaderMap::new();
        typed.insert(CONTENT_TYPE, http::HeaderValue::from_static(MEDIA_TYPE));
        let error = head(http::StatusCode::NOT_FOUND, &typed, &peer).unwrap_err();
        assert!(
            matches!(&error, UpstreamError::Http { address, status: 404 } if *address == peer),
            "{error:?}"
        );
        assert_eq!(
            error.to_string(),
            "dns.invalid:443 answered over HTTPS with status 404 and no DNS message"
        );
    }

    /// The query goes as a POST to the path, with the name as the authority, the media type in
    /// `content-type` and `accept`, and ID 0. The answer comes back with an age of 0.
    #[tokio::test]
    async fn a_query_goes_as_a_post_and_its_answer_comes_back() {
        let mut server = server(&[b"h2"], echo(), Close::Never).await;
        let answer = doh(server.roots.clone())
            .ask(
                &server.address,
                Way::direct(),
                &query(),
                soon(),
                &PLENTY,
                sent(),
            )
            .await
            .unwrap();
        assert_eq!(answer.bytes, query());
        assert_eq!(answer.age, 0);
        let seen = server.requests.recv().await.unwrap();
        assert_eq!(seen.method, Method::POST);
        assert_eq!(seen.uri.path(), PATH);
        let port = server.address.socket().port();
        assert_eq!(
            seen.uri.authority().unwrap().as_str(),
            format!("{NAME}:{port}")
        );
        assert_eq!(seen.headers[CONTENT_TYPE], MEDIA_TYPE);
        assert_eq!(seen.headers[ACCEPT], MEDIA_TYPE);
        assert_eq!(seen.body[..2], [0, 0], "the ID went out other than 0");
    }

    /// A status other than 2xx fails with `Http` and that status.
    #[tokio::test]
    async fn a_500_fails_with_http() {
        let failing: Reply = Arc::new(|_: &Seen| {
            Response::builder()
                .status(StatusCode::INTERNAL_SERVER_ERROR)
                .header(CONTENT_TYPE, MEDIA_TYPE)
                .body(Full::new(Bytes::new()))
                .unwrap()
        });
        let server = server(&[b"h2"], failing, Close::Never).await;
        let error = doh(server.roots.clone())
            .ask(
                &server.address,
                Way::direct(),
                &query(),
                soon(),
                &PLENTY,
                sent(),
            )
            .await
            .unwrap_err();
        assert!(
            matches!(error, UpstreamError::Http { status: 500, .. }),
            "{error}"
        );
    }

    /// A 200 of another media type is no DNS message, and fails with `Http`.
    #[tokio::test]
    async fn an_answer_of_another_type_fails_with_http() {
        let html: Reply = Arc::new(|seen: &Seen| {
            Response::builder()
                .header(CONTENT_TYPE, "text/html")
                .body(Full::new(seen.body.clone()))
                .unwrap()
        });
        let server = server(&[b"h2"], html, Close::Never).await;
        let error = doh(server.roots.clone())
            .ask(
                &server.address,
                Way::direct(),
                &query(),
                soon(),
                &PLENTY,
                sent(),
            )
            .await
            .unwrap_err();
        assert!(
            matches!(error, UpstreamError::Http { status: 200, .. }),
            "{error}"
        );
    }

    /// The `Age` header comes back with the answer, and a media type with a parameter still
    /// counts.
    #[tokio::test]
    async fn the_age_comes_back_with_the_answer() {
        let aged: Reply = Arc::new(|seen: &Seen| {
            Response::builder()
                .header(CONTENT_TYPE, "application/dns-message; charset=binary")
                .header(AGE, "100")
                .body(Full::new(seen.body.clone()))
                .unwrap()
        });
        let server = server(&[b"h2"], aged, Close::Never).await;
        let answer = doh(server.roots.clone())
            .ask(
                &server.address,
                Way::direct(),
                &query(),
                soon(),
                &PLENTY,
                sent(),
            )
            .await
            .unwrap();
        assert_eq!(answer.age, 100);
    }

    /// A body longer than the largest DNS message fails with `Unparsable`.
    #[tokio::test]
    async fn a_body_past_the_limit_fails() {
        let long: Reply = Arc::new(|_: &Seen| {
            Response::builder()
                .header(CONTENT_TYPE, MEDIA_TYPE)
                .body(Full::new(Bytes::from(vec![0u8; MOST_BODY + 1])))
                .unwrap()
        });
        let server = server(&[b"h2"], long, Close::Never).await;
        let error = doh(server.roots.clone())
            .ask(
                &server.address,
                Way::direct(),
                &query(),
                soon(),
                &PLENTY,
                sent(),
            )
            .await
            .unwrap_err();
        assert_eq!(error.label(), "unparsable", "{error}");
    }

    /// A server that chooses no protocol, and one that chooses HTTP/1.1, fail with `Handshake`.
    /// Neither receives an HTTP octet.
    #[tokio::test]
    async fn a_server_without_http2_fails_the_handshake() {
        for (alpn, offered) in [
            (&[][..], vec![b"h2".to_vec()]),
            (
                &[&b"http/1.1"[..]][..],
                vec![b"http/1.1".to_vec(), b"h2".to_vec()],
            ),
        ] {
            let mut server = server(alpn, echo(), Close::Never).await;
            // The client of the second case offers HTTP/1.1 as well, so a server can choose it.
            let mut client = (**TlsClients::new(server.roots.clone()).unwrap().doh()).clone();
            client.alpn_protocols = offered;
            let error = Doh::new(Arc::new(client))
                .ask(
                    &server.address,
                    Way::direct(),
                    &query(),
                    soon(),
                    &PLENTY,
                    sent(),
                )
                .await
                .unwrap_err();
            assert_eq!(error.label(), "handshake", "{alpn:?}: {error}");
            // A category of its own, rather than the kind of an io error (review LS3-003).
            assert!(
                error
                    .to_string()
                    .ends_with("the server did not choose HTTP/2 (h2) in the TLS handshake"),
                "{alpn:?}: {error}"
            );
            assert_eq!(server.octets.recv().await, Some(0), "{alpn:?}");
        }
    }

    /// A server that closes its connection after an answer costs the next query nothing: the
    /// query goes on a new connection.
    #[tokio::test]
    async fn a_server_that_closes_its_connection_costs_no_query() {
        let server = server(&[b"h2"], echo(), Close::AfterAnswer).await;
        let doh = doh(server.roots.clone());
        for _ in 0..2 {
            let answer = doh
                .ask(
                    &server.address,
                    Way::direct(),
                    &query(),
                    soon(),
                    &PLENTY,
                    sent(),
                )
                .await
                .unwrap();
            assert_eq!(answer.bytes, query());
        }
        assert_eq!(server.accepted.load(Ordering::SeqCst), 2);
    }

    /// A connection that answered and then drops at the next request, with no GOAWAY, costs that
    /// request nothing: it goes again once, on a new connection.
    #[tokio::test]
    async fn a_connection_lost_after_an_answer_sends_the_query_again() {
        let server = server(&[b"h2"], echo(), Close::AtSecondRequest).await;
        let doh = doh(server.roots.clone());
        for _ in 0..2 {
            let answer = doh
                .ask(
                    &server.address,
                    Way::direct(),
                    &query(),
                    soon(),
                    &PLENTY,
                    sent(),
                )
                .await
                .unwrap();
            assert_eq!(answer.bytes, query());
        }
        assert_eq!(server.accepted.load(Ordering::SeqCst), 2);
    }

    /// The age comes off each lifetime, down to 0.
    #[test]
    fn the_age_comes_off_each_lifetime() {
        use dns_proto::{Class, Name, RData, Record};
        let name = Name::parse(b"\x07example\x03com\x00", 0).unwrap().0;
        let record = |ttl| {
            Record::new(
                name.clone(),
                Class::IN,
                Ttl::new(ttl).unwrap(),
                RData::A([192, 0, 2, 1].into()),
            )
        };
        let bytes = query();
        let mut reply = Message::parse(&bytes).unwrap();
        reply.answers.push(record(300));
        reply.authorities.push(record(50));
        reply.additionals.push(record(100));
        aged(&mut reply, 100);
        let lifetimes: Vec<u32> = reply
            .answers
            .iter()
            .chain(&reply.authorities)
            .chain(&reply.additionals)
            .map(|record| record.ttl.seconds())
            .collect();
        assert_eq!(lifetimes, [200, 0, 0]);
    }
}
