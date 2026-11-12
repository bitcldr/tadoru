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
use tadoru_core::retry::retry_after;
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
    /// A URL that is not `https://`, or that does not read, by its scheme and its host alone: an
    /// endpoint of the authority can hold a path and a query of its own (decision 478).
    #[error("{0} is not an https URL this client can ask")]
    Url(String),
    /// The name did not resolve, or no address took the connection. Each `host` of this type is
    /// the place of the URL as [`config::url::shown`] gives it.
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

impl ClientError {
    /// Whether the request surely never left this server: its URL did not read, no connection
    /// opened, or the TLS handshake failed, all before the request was written. Any other error
    /// can come after the authority read the request.
    pub fn never_sent(&self) -> bool {
        matches!(self, Self::Url(_) | Self::Connect { .. } | Self::Tls { .. })
    }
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
        let refused = || ClientError::Url(config::url::shown(url));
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

    /// This target by its scheme and its host alone, as an error shows it (decision 478).
    fn shown(&self) -> String {
        config::url::shown(&format!("https://{}", self.authority()))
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
            Err(_) => Err(ClientError::TimedOut {
                host: target.shown(),
            }),
        }
    }

    async fn exchange(&self, target: &Target, request: &Request) -> Result<Answer, ClientError> {
        let host = target.shown();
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
                detail: tls_failure(&error),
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

/// The category of a failed TLS handshake, in this crate's own words. The `Display` of a `rustls`
/// error can hold the names of the certificate of the peer, so the error names the kind of the
/// failure and no part of the certificate (task 8s, kind K10).
fn tls_failure(error: &std::io::Error) -> String {
    use tokio_rustls::rustls::{CertificateError, Error};
    let Some(tls) = error
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<Error>())
    else {
        return match error.kind() {
            std::io::ErrorKind::UnexpectedEof => String::from("the connection closed"),
            kind => format!("the connection failed ({kind:?})"),
        };
    };
    String::from(match tls {
        Error::InvalidCertificate(
            CertificateError::NotValidForName | CertificateError::NotValidForNameContext { .. },
        ) => "the certificate does not name the host",
        Error::InvalidCertificate(
            CertificateError::Expired | CertificateError::ExpiredContext { .. },
        ) => "the certificate expired",
        Error::InvalidCertificate(
            CertificateError::NotValidYet | CertificateError::NotValidYetContext { .. },
        ) => "the certificate is not valid yet",
        Error::InvalidCertificate(CertificateError::UnknownIssuer) => {
            "the certificate comes from an authority this server does not trust"
        }
        Error::InvalidCertificate(_) => "another failure of the certificate",
        Error::AlertReceived(_) => "the server ended the handshake with an alert",
        _ => "another failure of TLS",
    })
}

/// A connection to the first address of `target` that takes one.
async fn connect(target: &Target) -> Result<tokio::net::TcpStream, ClientError> {
    let failed = |detail: String| ClientError::Connect {
        host: target.shown(),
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

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use crate::der::CertificateKey;
    use crate::jws::AccountKey;
    use crate::order::{ChallengeKind, Order, Plan, Step};
    use crate::testing::{Authority, Canned, canned, header};
    use serde_json::json;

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
            "http://user:hunter2@ca.test/hunter2?t=hunter2",
        ] {
            let refused = Client::new(RootCertStore::empty(), "test")
                .send(&Request {
                    method: Method::Get,
                    url: url.to_owned(),
                    body: None,
                })
                .await;
            assert_eq!(
                refused,
                Err(ClientError::Url(config::url::shown(url))),
                "{url}"
            );
            // A URL shows its scheme and its host alone (decision 478, task 8s).
            let said = refused.unwrap_err().to_string();
            assert!(
                !said.contains("hunter2") && !said.contains("user"),
                "{said}"
            );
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
                host: config::url::shown(&authority.url("/"))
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
        // The failure by its category, with no name of the certificate (task 8s, kind K10).
        let Err(ClientError::Tls { detail, .. }) = &refused else {
            panic!("{refused:?}");
        };
        assert_eq!(
            detail,
            "the certificate comes from an authority this server does not trust"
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
        // The two obsolete forms of RFC 9110 section 5.6.7 read too.
        for text in ["Sunday, 06-Nov-94 08:50:37 GMT", "Sun Nov  6 08:50:37 1994"] {
            assert_eq!(retry_after(text, now), Some(Duration::from_secs(60)));
        }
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
                "identifiers": [{ "type": "dns", "value": "dns.example.net" }],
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
            dns01_skip: Vec::new(),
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
                Step::Publish { .. } => panic!("an HTTP-01 order publishes no record"),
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
