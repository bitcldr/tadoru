//! The HTTPS client of the ACME task: it sends one request of the order machine and reads one
//! answer (RFC 8555 section 6).
//!
//! Every request goes over HTTPS, and every request carries a `User-Agent` (section 6.1). A POST
//! carries its JWS as `application/jose+json` (section 6.2). The answer gives the machine its
//! status, its body, and three header fields: `Replay-Nonce`, `Location` and `Retry-After`. The
//! nonce and the `badNonce` retry live in the machine, because the machine signs.
//!
//! The authority's certificate is checked against the roots the binary hands over, which are the
//! trust store of the machine. This crate reads no file. A private address is allowed, because a
//! homelab can run its own authority, such as step-ca.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Bytes;
use tokio_rustls::TlsConnector;
use tokio_rustls::rustls::RootCertStore;
use tokio_rustls::rustls::pki_types::ServerName;

use crate::order::{Answer, Method, Request};

/// How long one request can take, from the connect to the last octet of the answer.
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// The largest answer the client reads. A chain of three certificates is a few kilobytes, and
/// every other answer is smaller.
const MAX_ANSWER: usize = 1024 * 1024;

/// Why a request got no answer.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ClientError {
    /// A URL that is not `https://`, or that does not read.
    #[error("{0} is not an https URL this client can ask")]
    Url(String),
    /// The name did not resolve, or no address took the connection.
    #[error("could not connect to {host}: {detail}")]
    Connect { host: String, detail: String },
    /// The TLS handshake failed, for example on a certificate the trust store does not hold.
    #[error("the TLS handshake with {host} failed: {detail}")]
    Tls { host: String, detail: String },
    /// The HTTP exchange failed.
    #[error("{host} answered nothing that could be read: {detail}")]
    Http { host: String, detail: String },
    /// The answer is larger than any ACME answer is.
    #[error("{host} sent an answer larger than {MAX_ANSWER} octets")]
    TooLarge { host: String },
    /// The request took longer than [`REQUEST_TIMEOUT`].
    #[error("{host} did not answer within {} seconds", REQUEST_TIMEOUT.as_secs())]
    TimedOut { host: String },
}

/// The client: a TLS configuration and the `User-Agent` it sends.
#[derive(Clone)]
pub struct Client {
    tls: TlsConnector,
    agent: String,
}

impl std::fmt::Debug for Client {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Client")
            .field("agent", &self.agent)
            .finish()
    }
}

/// The parts of an https URL the client needs.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Target {
    host: String,
    port: u16,
    /// The path and the query, which go in the request line.
    path: String,
}

impl Target {
    fn of(url: &str) -> Result<Self, ClientError> {
        let refused = || ClientError::Url(url.to_owned());
        let rest = url
            .strip_prefix("https://")
            .filter(|rest| !rest.is_empty())
            .ok_or_else(refused)?;
        let (authority, path) = match rest.find(['/', '?']) {
            Some(at) if rest.as_bytes()[at] == b'/' => (&rest[..at], rest[at..].to_owned()),
            Some(at) => (&rest[..at], format!("/{}", &rest[at..])),
            None => (rest, String::from("/")),
        };
        if authority.contains('@') || authority.is_empty() {
            return Err(refused());
        }
        let (host, port) = match authority.strip_prefix('[') {
            // An IPv6 literal: `[address]` and an optional `:port`.
            Some(inner) => {
                let (host, after) = inner.split_once(']').ok_or_else(refused)?;
                let port = match after {
                    "" => 443,
                    _ => after
                        .strip_prefix(':')
                        .and_then(|port| port.parse().ok())
                        .ok_or_else(refused)?,
                };
                (host.to_owned(), port)
            }
            None => match authority.rsplit_once(':') {
                Some((host, port)) => (host.to_owned(), port.parse().map_err(|_| refused())?),
                None => (authority.to_owned(), 443),
            },
        };
        if host.is_empty() || port == 0 {
            return Err(refused());
        }
        Ok(Self { host, port, path })
    }

    /// The value of the `Host` header field.
    fn authority(&self) -> String {
        let host = match self.host.contains(':') {
            true => format!("[{}]", self.host),
            false => self.host.clone(),
        };
        match self.port {
            443 => host,
            port => format!("{host}:{port}"),
        }
    }
}

impl Client {
    /// A client that trusts `roots`, and names itself `tadoru/<version>`.
    pub fn new(roots: RootCertStore, version: &str) -> Self {
        let provider = Arc::new(tokio_rustls::rustls::crypto::ring::default_provider());
        let config = tokio_rustls::rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap_or_else(|_| {
                // The ring provider supports both versions this asks for, so this cannot happen.
                tokio_rustls::rustls::ClientConfig::builder()
            })
            .with_root_certificates(roots)
            .with_no_client_auth();
        Self {
            tls: TlsConnector::from(Arc::new(config)),
            agent: format!("tadoru/{version} (ACME)"),
        }
    }

    /// Send `request` and read its answer, inside [`REQUEST_TIMEOUT`].
    pub async fn send(&self, request: &Request) -> Result<Answer, ClientError> {
        let target = Target::of(&request.url)?;
        match tokio::time::timeout(REQUEST_TIMEOUT, self.exchange(&target, request)).await {
            Ok(answer) => answer,
            Err(_) => Err(ClientError::TimedOut { host: target.host }),
        }
    }

    async fn exchange(&self, target: &Target, request: &Request) -> Result<Answer, ClientError> {
        let host = target.host.clone();
        let stream = connect(target).await?;
        let _ = stream.set_nodelay(true);
        let name = ServerName::try_from(target.host.clone()).map_err(|error| ClientError::Tls {
            host: host.clone(),
            detail: error.to_string(),
        })?;
        let stream = self
            .tls
            .connect(name, stream)
            .await
            .map_err(|error| ClientError::Tls {
                host: host.clone(),
                detail: error.to_string(),
            })?;
        let http = |error: hyper::Error| ClientError::Http {
            host: host.clone(),
            detail: error.to_string(),
        };
        let (mut sender, connection) =
            hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(stream))
                .await
                .map_err(http)?;
        let driving = tokio::spawn(async move {
            let _ = connection.await;
        });

        let method = match request.method {
            Method::Get => hyper::Method::GET,
            Method::Head => hyper::Method::HEAD,
            Method::Post => hyper::Method::POST,
        };
        let mut builder = hyper::Request::builder()
            .method(method)
            .uri(&target.path)
            .header(hyper::header::HOST, target.authority())
            .header(hyper::header::USER_AGENT, &self.agent)
            .header(hyper::header::ACCEPT, "*/*");
        if request.body.is_some() {
            builder = builder.header(hyper::header::CONTENT_TYPE, "application/jose+json");
        }
        let body = Full::new(Bytes::from(request.body.clone().unwrap_or_default()));
        let outbound = builder.body(body).map_err(|error| ClientError::Http {
            host: host.clone(),
            detail: error.to_string(),
        })?;
        let answer = sender.send_request(outbound).await;
        let answer = match answer {
            Ok(answer) => answer,
            Err(error) => {
                driving.abort();
                return Err(http(error));
            }
        };

        let text = |name: &str| {
            answer
                .headers()
                .get(name)
                .and_then(|value| value.to_str().ok())
                .map(str::to_owned)
        };
        let status = answer.status().as_u16();
        let nonce = text("replay-nonce");
        let location = text("location");
        let retry_after =
            text("retry-after").and_then(|value| retry_after(&value, SystemTime::now()));
        let body = Limited::new(answer.into_body(), MAX_ANSWER)
            .collect()
            .await
            .map_err(
                |error| match error.downcast::<http_body_util::LengthLimitError>() {
                    Ok(_) => ClientError::TooLarge { host: host.clone() },
                    Err(error) => ClientError::Http {
                        host: host.clone(),
                        detail: error.to_string(),
                    },
                },
            );
        driving.abort();
        Ok(Answer {
            status,
            nonce,
            location,
            retry_after,
            body: body?.to_bytes().to_vec(),
        })
    }
}

/// A connection to the first address of `target` that takes one.
async fn connect(target: &Target) -> Result<tokio::net::TcpStream, ClientError> {
    let failed = |detail: String| ClientError::Connect {
        host: target.host.clone(),
        detail,
    };
    let found: Vec<SocketAddr> = tokio::net::lookup_host((target.host.as_str(), target.port))
        .await
        .map_err(|error| failed(format!("the name did not resolve: {error}")))?
        .collect();
    let mut last = String::from("the name resolved to no address");
    for at in found {
        match tokio::net::TcpStream::connect(at).await {
            Ok(stream) => return Ok(stream),
            Err(error) => last = format!("{at} did not accept a connection: {error}"),
        }
    }
    Err(failed(last))
}

/// The wait that a `Retry-After` value asks for at `now`: a number of seconds, or an HTTP date
/// (RFC 9110 section 10.2.3). A date in the past is no wait. A value that does not read is none.
fn retry_after(value: &str, now: SystemTime) -> Option<Duration> {
    let value = value.trim();
    if let Ok(seconds) = value.parse::<u64>() {
        return Some(Duration::from_secs(seconds));
    }
    let at = http_date(value)?;
    let now = now.duration_since(SystemTime::UNIX_EPOCH).ok()?.as_secs();
    Some(Duration::from_secs(at.saturating_sub(now)))
}

/// An IMF-fixdate, such as `Sun, 06 Nov 1994 08:49:37 GMT`, in seconds since 1970 (RFC 9110
/// section 5.6.7). The two obsolete forms are not read, and a `Retry-After` in one is none.
fn http_date(value: &str) -> Option<u64> {
    let parts: Vec<&str> = value.split(' ').collect();
    let [_, day, month, year, clock, "GMT"] = parts.as_slice() else {
        return None;
    };
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let month = MONTHS.iter().position(|name| name == month)? as i64 + 1;
    let day: i64 = day.parse().ok()?;
    let year: i64 = year.parse().ok()?;
    let mut clock = clock.split(':').map(|part| part.parse::<i64>().ok());
    let (hour, minute, second) = (clock.next()??, clock.next()??, clock.next()??);
    if clock.next().is_some()
        || !(1..=31).contains(&day)
        || hour > 23
        || minute > 59
        || second > 60
        || !(1970..=9999).contains(&year)
    {
        return None;
    }
    let seconds =
        crate::der::days_from_civil(year, month, day) * 86_400 + hour * 3600 + minute * 60 + second;
    u64::try_from(seconds).ok()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use crate::der::CertificateKey;
    use crate::jws::AccountKey;
    use crate::order::{ChallengeKind, Order, Plan, Step};
    use serde_json::json;

    /// A canned answer for one request.
    #[derive(Clone)]
    struct Canned {
        status: u16,
        headers: Vec<(&'static str, String)>,
        body: Vec<u8>,
    }

    fn canned(status: u16, body: serde_json::Value) -> Canned {
        Canned {
            status,
            headers: vec![("replay-nonce", format!("nonce-{status}"))],
            body: body.to_string().into_bytes(),
        }
    }

    impl Canned {
        fn with(mut self, name: &'static str, value: &str) -> Self {
            self.headers.push((name, value.to_owned()));
            self
        }
    }

    /// What one request carried.
    #[derive(Debug, Clone)]
    struct Seen {
        method: String,
        path: String,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
    }

    /// A TLS authority on loopback that answers from a list, in order, and records each request.
    /// Its certificate is made for this run, and the client trusts it alone, so the handshake is
    /// a real one.
    struct Authority {
        port: u16,
        roots: RootCertStore,
        seen: Arc<std::sync::Mutex<Vec<Seen>>>,
        /// The answers still to give, which a test can fill after the start.
        answers: Arc<std::sync::Mutex<Vec<Canned>>>,
    }

    impl Authority {
        async fn start(answers: Vec<Canned>) -> Self {
            let key = rcgen::KeyPair::generate().unwrap();
            let certificate = rcgen::CertificateParams::new(vec!["localhost".to_owned()])
                .unwrap()
                .self_signed(&key)
                .unwrap();
            let mut roots = RootCertStore::empty();
            roots.add(certificate.der().clone()).unwrap();
            let config = tokio_rustls::rustls::ServerConfig::builder_with_provider(Arc::new(
                tokio_rustls::rustls::crypto::ring::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![certificate.der().clone()],
                tokio_rustls::rustls::pki_types::PrivateKeyDer::Pkcs8(key.serialize_der().into()),
            )
            .unwrap();
            let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
            let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
                .await
                .unwrap();
            let port = listener.local_addr().unwrap().port();
            let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
            let answers = Arc::new(std::sync::Mutex::new(answers));
            let kept = Arc::clone(&answers);
            let recorded = Arc::clone(&seen);
            tokio::spawn(async move {
                while let Ok((stream, _)) = listener.accept().await {
                    let (acceptor, answers, recorded) = (
                        acceptor.clone(),
                        Arc::clone(&answers),
                        Arc::clone(&recorded),
                    );
                    tokio::spawn(async move {
                        let Ok(stream) = acceptor.accept(stream).await else {
                            return;
                        };
                        let service = hyper::service::service_fn(
                            move |request: hyper::Request<hyper::body::Incoming>| {
                                let (answers, recorded) =
                                    (Arc::clone(&answers), Arc::clone(&recorded));
                                async move {
                                    let method = request.method().to_string();
                                    let path = request.uri().to_string();
                                    let headers = request
                                        .headers()
                                        .iter()
                                        .map(|(name, value)| {
                                            (
                                                name.to_string(),
                                                String::from_utf8_lossy(value.as_bytes())
                                                    .into_owned(),
                                            )
                                        })
                                        .collect();
                                    let body = request
                                        .into_body()
                                        .collect()
                                        .await
                                        .unwrap()
                                        .to_bytes()
                                        .to_vec();
                                    recorded.lock().unwrap().push(Seen {
                                        method,
                                        path,
                                        headers,
                                        body,
                                    });
                                    let next = {
                                        let mut left = answers.lock().unwrap();
                                        (!left.is_empty()).then(|| left.remove(0))
                                    };
                                    let next = next.unwrap_or_else(|| canned(500, json!({})));
                                    let mut answer = hyper::Response::builder().status(next.status);
                                    for (name, value) in &next.headers {
                                        answer = answer.header(*name, value);
                                    }
                                    answer.body(Full::new(Bytes::from(next.body)))
                                }
                            },
                        );
                        let _ = hyper::server::conn::http1::Builder::new()
                            .serve_connection(hyper_util::rt::TokioIo::new(stream), service)
                            .await;
                    });
                }
            });
            Self {
                port,
                roots,
                seen,
                answers: kept,
            }
        }

        fn url(&self, path: &str) -> String {
            format!("https://localhost:{}{path}", self.port)
        }

        fn client(&self) -> Client {
            Client::new(self.roots.clone(), "test")
        }

        fn seen(&self) -> Vec<Seen> {
            self.seen.lock().unwrap().clone()
        }
    }

    fn header<'a>(seen: &'a Seen, name: &str) -> Option<&'a str> {
        seen.headers
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.as_str())
    }

    /// A GET carries the `User-Agent` and no body, and the answer gives its status, body and the
    /// three header fields the machine reads.
    #[tokio::test]
    async fn a_request_carries_the_user_agent_and_reads_the_headers() {
        let authority = Authority::start(vec![
            canned(201, json!({ "status": "pending" }))
                .with("location", "https://ca.test/order/1")
                .with("retry-after", "7"),
        ])
        .await;
        let answer = authority
            .client()
            .send(&Request {
                method: Method::Post,
                url: authority.url("/new-order?x=1"),
                body: Some("{\"protected\":\"a\"}".to_owned()),
            })
            .await
            .unwrap();
        assert_eq!(answer.status, 201);
        assert_eq!(answer.nonce.as_deref(), Some("nonce-201"));
        assert_eq!(answer.location.as_deref(), Some("https://ca.test/order/1"));
        assert_eq!(answer.retry_after, Some(Duration::from_secs(7)));
        assert_eq!(answer.body, br#"{"status":"pending"}"#);

        let seen = authority.seen();
        assert_eq!(seen.len(), 1);
        assert_eq!(
            (seen[0].method.as_str(), seen[0].path.as_str()),
            ("POST", "/new-order?x=1")
        );
        assert_eq!(header(&seen[0], "user-agent"), Some("tadoru/test (ACME)"));
        assert_eq!(
            header(&seen[0], "content-type"),
            Some("application/jose+json")
        );
        assert_eq!(seen[0].body, b"{\"protected\":\"a\"}");
    }

    /// The client refuses a URL that is not https, and an answer larger than any ACME answer.
    #[tokio::test]
    async fn what_the_client_refuses() {
        for url in [
            "http://ca.test/dir",
            "https://",
            "https://user@ca.test/",
            "https://ca.test:0/",
        ] {
            let refused = Client::new(RootCertStore::empty(), "test")
                .send(&Request {
                    method: Method::Get,
                    url: url.to_owned(),
                    body: None,
                })
                .await;
            assert_eq!(refused, Err(ClientError::Url(url.to_owned())), "{url}");
        }
        let large = Canned {
            status: 200,
            headers: Vec::new(),
            body: vec![b'a'; MAX_ANSWER + 1],
        };
        let authority = Authority::start(vec![large]).await;
        let refused = authority
            .client()
            .send(&Request {
                method: Method::Get,
                url: authority.url("/dir"),
                body: None,
            })
            .await;
        assert_eq!(
            refused,
            Err(ClientError::TooLarge {
                host: "localhost".to_owned()
            })
        );

        // A client that does not trust the authority fails the handshake.
        let authority = Authority::start(vec![canned(200, json!({}))]).await;
        let refused = Client::new(RootCertStore::empty(), "test")
            .send(&Request {
                method: Method::Get,
                url: authority.url("/dir"),
                body: None,
            })
            .await;
        assert!(
            matches!(refused, Err(ClientError::Tls { .. })),
            "{refused:?}"
        );
    }

    /// The URL forms the client reads.
    #[test]
    fn the_url_forms_read() {
        let read = |url: &str| Target::of(url).unwrap();
        assert_eq!(read("https://ca.test").path, "/");
        assert_eq!(read("https://ca.test?x").path, "/?x");
        let ipv6 = read("https://[2001:db8::1]:14000/dir");
        assert_eq!(
            (ipv6.host.as_str(), ipv6.port, ipv6.authority()),
            ("2001:db8::1", 14000, "[2001:db8::1]:14000".to_owned())
        );
        assert_eq!(read("https://ca.test:443/x").authority(), "ca.test");
    }

    /// `Retry-After` as seconds and as an HTTP date. A date in the past is no wait.
    #[test]
    fn retry_after_reads_both_forms() {
        let now = SystemTime::UNIX_EPOCH + Duration::from_secs(784_111_777);
        assert_eq!(retry_after("120", now), Some(Duration::from_secs(120)));
        // 784_111_777 is Sun, 06 Nov 1994 08:49:37 GMT.
        assert_eq!(
            retry_after("Sun, 06 Nov 1994 08:50:37 GMT", now),
            Some(Duration::from_secs(60))
        );
        assert_eq!(
            retry_after("Sun, 06 Nov 1994 08:48:37 GMT", now),
            Some(Duration::ZERO)
        );
        assert_eq!(retry_after("Sunday, 06-Nov-94 08:49:37 GMT", now), None);
        assert_eq!(retry_after("soon", now), None);
    }

    /// The machine and the client together walk a whole order against a canned authority: the
    /// directory, a nonce, the account, a `badNonce` that is sent again, the order, the
    /// authorization and its challenge, finalize, and the download.
    #[tokio::test]
    async fn an_order_runs_against_a_canned_authority() {
        // The authority's URLs name its own port, which is known only once it listens, so the
        // answers are written after the start and pushed into the list.
        let authority = Authority::start(Vec::new()).await;
        let url = |path: &str| authority.url(path);
        let order_object = |status: &str| {
            json!({
                "status": status,
                "authorizations": [url("/authz/1")],
                "finalize": url("/order/1/finalize"),
                "certificate": url("/cert/1"),
            })
        };
        let authorization = |status: &str| {
            json!({
                "status": status,
                "identifier": { "type": "dns", "value": "dns.example.net" },
                "challenges": [{ "type": "http-01", "url": url("/chall/1"), "token": "tok_1" }],
            })
        };
        let mut directory = canned(
            200,
            json!({
                "newNonce": url("/nonce"),
                "newAccount": url("/account"),
                "newOrder": url("/order"),
            }),
        );
        directory.headers.clear();
        let chain = Canned {
            status: 200,
            headers: vec![("replay-nonce", "n-cert".to_owned())],
            body: b"-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n".to_vec(),
        };
        let answers = vec![
            directory,
            canned(200, json!(null)),
            canned(200, json!(null)).with("location", &url("/acct/1")),
            canned(
                400,
                json!({ "type": "urn:ietf:params:acme:error:badNonce" }),
            ),
            canned(201, order_object("pending")).with("location", &url("/order/1")),
            canned(200, authorization("pending")),
            canned(200, json!({ "status": "processing" })).with("retry-after", "0"),
            canned(200, authorization("valid")),
            canned(200, order_object("ready")),
            canned(200, order_object("valid")),
            chain,
        ];
        *authority.answers.lock().unwrap() = answers;

        let (account_key, _) = AccountKey::generate().unwrap();
        let (certificate_key, _) = CertificateKey::generate().unwrap();
        let plan = Plan {
            directory: url("/dir"),
            names: vec!["dns.example.net".to_owned()],
            contact: Vec::new(),
            challenge: ChallengeKind::Http01,
            replaces: None,
        };
        let client = authority.client();
        let mut order = Order::new(plan, &account_key, &certificate_key);
        let mut step = order.start();
        let mut served = Vec::new();
        let issued = loop {
            let request = match step {
                Step::Send(request) => request,
                Step::Wait { until, then } => {
                    assert_eq!(until, Duration::ZERO, "the Retry-After of 0");
                    then
                }
                Step::Respond { challenge, then } => {
                    served.push(challenge);
                    then
                }
                Step::Issued(issued) => break issued,
                Step::Failed(problem) => panic!("the order failed: {problem:?}"),
            };
            let answer = client.send(&request).await.unwrap();
            step = order.step(&answer);
        };
        assert_eq!(issued.order, url("/order/1"));
        assert_eq!(served.len(), 1);
        assert_eq!(served[0].token, "tok_1");

        let seen = authority.seen();
        let walk: Vec<(&str, &str)> = seen
            .iter()
            .map(|seen| (seen.method.as_str(), seen.path.as_str()))
            .collect();
        assert_eq!(
            walk,
            [
                ("GET", "/dir"),
                ("HEAD", "/nonce"),
                ("POST", "/account"),
                ("POST", "/order"),
                ("POST", "/order"),
                ("POST", "/authz/1"),
                ("POST", "/chall/1"),
                ("POST", "/authz/1"),
                ("POST", "/order/1"),
                ("POST", "/order/1/finalize"),
                ("POST", "/cert/1"),
            ]
        );
        assert_ne!(
            seen[3].body, seen[4].body,
            "the resend carries the nonce of the error"
        );
        for seen in &seen[2..] {
            assert_eq!(header(seen, "content-type"), Some("application/jose+json"));
        }
    }
}
