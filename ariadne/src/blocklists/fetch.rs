//! One fetch of one source, over HTTPS, bounded.
//!
//! This is the only place in the server that makes an outbound HTTP request. It lives in the
//! binary crate on purpose: `blocklist` is pure and `pipeline` depends on it, so the socket
//! stays out of the request path's dependencies
//! (`04-blocking-and-first-deploy/01-blocklist-engine.md`).
//!
//! The rules it keeps, each because of what happens without it:
//!
//! - `https` only, and a redirect to `http` ends the fetch. A blocklist over plain HTTP is a
//!   list anybody on the path can edit, and what they edit is which names this server
//!   refuses to answer.
//! - At most three redirects. A loop of two hosts pointing at each other is otherwise a
//!   fetch that never ends.
//! - The byte limit applies to the **decoded** stream, and the decoder is fed in small
//!   pieces so a body that expands does not arrive in one allocation. A 2 megabyte gzip
//!   stream can hold a gigabyte of names.
//! - One byte past the limit is read, so a body exactly at the limit is accepted and one over
//!   it is refused with the difference known.
//! - One timeout over the whole thing: the connection, the handshake, the request and the
//!   body. A host that accepts a connection and then says nothing is the case a per-read
//!   timeout misses.
//!
//! The trust roots are the platform's own store. A homelab often has a proxy with a private
//! root, and a server carrying its own root list cannot see it.
//!
//! Resolving the host uses the operating system's resolver, which on a machine running this
//! server can be this server. That works: the query arrives, and it is forwarded like any
//! other. With no forwarder configured it does not, and the record says the host could not be
//! resolved. That is the honest answer, and `02-atomic-list-compilation.md` keeps the last
//! content until it changes.

use std::io::Write as _;
use std::sync::Arc;
use std::time::Duration;

use http_body_util::BodyExt as _;
use hyper::body::Incoming;
use tokio_rustls::TlsConnector;
use tokio_rustls::rustls::pki_types::ServerName;

/// How many redirects one fetch follows.
pub const MAX_REDIRECTS: usize = 3;

/// How much of the compressed body is fed to the decoder at a time.
///
/// The decoder can turn one piece into a thousand times its size before anything counts the
/// result, so the piece is small and the count is checked after each one. Gzip allows about
/// 1032 to 1, so a kilobyte of input is about a megabyte of output: the limit can be passed
/// by that much before the read stops. That is the memory this bound really is, and stating
/// it is better than implying the limit is exact. Found by review.
const PIECE: usize = 1024;

/// What to ask an origin for.
#[derive(Debug, Clone)]
pub struct Asking {
    /// The URL, which `config::blocking` has already checked is `https` with a host.
    pub url: String,
    /// The entity tag of the body this server already has, for a conditional request.
    pub etag: Option<String>,
    /// The `Last-Modified` of that body. The origin's own value, never a local time: a local
    /// time asks a question about somebody else's clock.
    pub modified: Option<String>,
    /// The most decoded bytes to accept.
    pub limit: u64,
    /// How long the whole fetch may take.
    pub timeout: Duration,
}

/// What came back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Fetched {
    /// A body, with the validators to send next time.
    ///
    /// The validators belong to this body. A refused body's validators are never stored as
    /// the artifact's own (`02-atomic-list-compilation.md`).
    Body {
        bytes: Vec<u8>,
        etag: Option<String>,
        modified: Option<String>,
        /// The URL that answered, which is the last hop rather than the one that was asked
        /// for. A validator belongs to a resource, so whoever stores it has to store which
        /// URL it came from and send it back to that one. Found by review.
        from: String,
    },
    /// The origin says the body this server has is current.
    NotModified,
}

/// Why a fetch produced nothing.
///
/// Two answers, because the pass does two different things with them. A body past the limit
/// is a gate refusal with numbers an operator reads. Everything else is a source that could
/// not be reached, which keeps the content it had (`02-atomic-list-compilation.md`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Problem {
    /// The decoded body passed the limit while it was being read.
    TooLarge { bytes: u64, limit: u64 },
    /// A name that did not resolve, a connection that failed, a handshake that failed, a
    /// status that is not an answer, a redirect this does not follow, or a timeout.
    Unreachable(String),
}

impl std::fmt::Display for Problem {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TooLarge { bytes, limit } => write!(
                out,
                "the body is more than {limit} bytes decoded, and this read {bytes} of it"
            ),
            Self::Unreachable(said) => write!(out, "{said}"),
        }
    }
}

/// A client with its trust roots and its crypto, made once and used for every fetch.
///
/// Making one per fetch reads the platform's certificate store per fetch, which is a file
/// read and a parse of a few hundred certificates.
#[derive(Clone)]
pub struct Fetcher {
    tls: TlsConnector,
    /// What this server calls itself to an origin. A publisher reading their logs can tell
    /// what asked, and a broken client can be blocked by whoever serves the list.
    agent: String,
}

impl Fetcher {
    /// A fetcher trusting the platform's own certificate store.
    pub fn new(version: &str) -> Result<Self, String> {
        let mut roots = tokio_rustls::rustls::RootCertStore::empty();
        let found = rustls_native_certs::load_native_certs();
        for certificate in found.certs {
            // A store with one certificate this build cannot parse is still a store. The
            // count below is what says whether anything is trusted at all.
            let _ = roots.add(certificate);
        }
        if roots.is_empty() {
            let why: Vec<String> = found.errors.iter().map(ToString::to_string).collect();
            return Err(format!(
                "this machine's certificate store gave no certificates this build can use, \
                 so no blocklist can be fetched over https: {}",
                why.join("; ")
            ));
        }
        Ok(Self::with_roots(roots, version))
    }

    /// A fetcher trusting exactly these roots, which is what a test gives it.
    ///
    /// The provider is named rather than taken from whatever is installed for the process.
    /// `ClientConfig::builder` panics where no provider is installed and more than one is
    /// compiled in, and a panic at the first fetch is a way to find that out that nobody
    /// wants. ADR-001 names ring for crypto primitives, so ring is what this asks for.
    pub fn with_roots(roots: tokio_rustls::rustls::RootCertStore, version: &str) -> Self {
        let provider = Arc::new(tokio_rustls::rustls::crypto::ring::default_provider());
        let config = tokio_rustls::rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap_or_else(|_| {
                // The ring provider supports both versions this asks for, so this cannot
                // happen. Building with no versions at all would be a client that connects to
                // nothing, so the fallback is the same call without the choice.
                tokio_rustls::rustls::ClientConfig::builder()
            })
            .with_root_certificates(roots)
            .with_no_client_auth();
        Self {
            tls: TlsConnector::from(Arc::new(config)),
            agent: format!("ariadne/{version}"),
        }
    }

    /// Fetch one source, following redirects, inside one timeout.
    pub async fn fetch(&self, asking: &Asking) -> Result<Fetched, Problem> {
        match tokio::time::timeout(asking.timeout, self.following(asking)).await {
            Ok(answer) => answer,
            Err(_) => Err(Problem::Unreachable(format!(
                "the fetch took longer than {} seconds",
                asking.timeout.as_secs()
            ))),
        }
    }

    /// The redirect loop. Every hop is checked the same way the first URL was.
    async fn following(&self, asking: &Asking) -> Result<Fetched, Problem> {
        let mut url = asking.url.clone();
        for hop in 0..=MAX_REDIRECTS {
            let address = Address::of(&url)?;
            // The validators go to the resource that gave them and to nothing else. A
            // redirect target answering 304 to somebody else's entity tag would say "what you
            // have is current" about a body it has never seen. Found by review.
            let asking = match hop {
                0 => asking.clone(),
                _ => Asking {
                    etag: None,
                    modified: None,
                    ..asking.clone()
                },
            };
            match self.once(&address, &asking, &url).await? {
                Answer::Done(fetched) => return Ok(fetched),
                Answer::Elsewhere(next) => {
                    if hop == MAX_REDIRECTS {
                        return Err(Problem::Unreachable(format!(
                            "the fetch was redirected more than {MAX_REDIRECTS} times, \
                             and the last one named {next}"
                        )));
                    }
                    url = address.beside(&next)?;
                }
            }
        }
        Err(Problem::Unreachable(String::from(
            "the fetch was redirected past its own limit",
        )))
    }

    /// One request, and what its status means.
    async fn once(&self, address: &Address, asking: &Asking, url: &str) -> Result<Answer, Problem> {
        let stream = tokio::net::TcpStream::connect((address.host.as_str(), address.port))
            .await
            .map_err(|error| {
                Problem::Unreachable(format!(
                    "{}:{} did not accept a connection: {error}",
                    address.host, address.port
                ))
            })?;
        // Nagle off. A request is one small write, and waiting to coalesce it with nothing
        // adds a round trip to every fetch.
        let _ = stream.set_nodelay(true);

        let name = ServerName::try_from(address.host.clone()).map_err(|error| {
            Problem::Unreachable(format!(
                "{} is not a name TLS can verify: {error}",
                address.host
            ))
        })?;
        let stream =
            self.tls.connect(name, stream).await.map_err(|error| {
                Problem::Unreachable(format!("the TLS handshake failed: {error}"))
            })?;

        let (mut sender, connection) =
            hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(stream))
                .await
                .map_err(|error| {
                    Problem::Unreachable(format!("the HTTP connection failed: {error}"))
                })?;
        // The connection drives itself while the request is in flight, and it ends when the
        // sender goes. Nothing here outlives the fetch, so nothing is left behind.
        let driving = tokio::spawn(async move {
            let _ = connection.await;
        });

        let request = self.request(address, asking)?;
        let answer = sender.send_request(request).await;
        let answer = match answer {
            Ok(answer) => answer,
            Err(error) => {
                driving.abort();
                return Err(Problem::Unreachable(format!(
                    "{} answered nothing that could be read: {error}",
                    address.host
                )));
            }
        };

        let outcome = self.read(answer, asking, url).await;
        driving.abort();
        outcome
    }

    /// The request for one hop.
    fn request(
        &self,
        address: &Address,
        asking: &Asking,
    ) -> Result<hyper::Request<http_body_util::Empty<hyper::body::Bytes>>, Problem> {
        let mut request = hyper::Request::builder()
            .method(hyper::Method::GET)
            .uri(&address.target)
            .header(hyper::header::HOST, address.authority())
            .header(hyper::header::USER_AGENT, &self.agent)
            // The limit below applies to what comes out of the decoder, so asking for gzip
            // costs nothing and saves the publisher most of the bytes.
            .header(hyper::header::ACCEPT_ENCODING, "gzip")
            .header(hyper::header::ACCEPT, "text/plain, */*");
        if let Some(etag) = &asking.etag {
            request = request.header(hyper::header::IF_NONE_MATCH, etag);
        }
        if let Some(modified) = &asking.modified {
            request = request.header(hyper::header::IF_MODIFIED_SINCE, modified);
        }
        request.body(http_body_util::Empty::new()).map_err(|error| {
            Problem::Unreachable(format!("the request could not be built: {error}"))
        })
    }

    /// The answer's status, and its body where it has one.
    async fn read(
        &self,
        answer: hyper::Response<Incoming>,
        asking: &Asking,
        url: &str,
    ) -> Result<Answer, Problem> {
        let status = answer.status();
        if status == hyper::StatusCode::NOT_MODIFIED {
            // A 304 answers a question. Where the request asked none, there is nothing this
            // can mean, and treating it as "what you have is current" left a source with no
            // body at all looking up to date. Found by review.
            if asking.etag.is_none() && asking.modified.is_none() {
                return Err(Problem::Unreachable(String::from(
                    "the answer was 304, and this request carried no entity tag to answer",
                )));
            }
            return Ok(Answer::Done(Fetched::NotModified));
        }
        if status.is_redirection() {
            let Some(location) = answer
                .headers()
                .get(hyper::header::LOCATION)
                .and_then(|value| value.to_str().ok())
            else {
                return Err(Problem::Unreachable(format!(
                    "the answer was {status} and named no location to go to"
                )));
            };
            return Ok(Answer::Elsewhere(String::from(location)));
        }
        if !status.is_success() {
            return Err(Problem::Unreachable(format!("the answer was {status}")));
        }

        let gzip = answer
            .headers()
            .get(hyper::header::CONTENT_ENCODING)
            .and_then(|value| value.to_str().ok())
            .map(str::trim)
            .map(str::to_ascii_lowercase);
        let gzip = match gzip.as_deref() {
            None | Some("") | Some("identity") => false,
            Some("gzip" | "x-gzip") => true,
            Some(other) => {
                return Err(Problem::Unreachable(format!(
                    "the body is {other} encoded, and this reads gzip or nothing"
                )));
            }
        };

        // The validators before the body, because reading the body takes the response apart.
        let etag = header(answer.headers(), hyper::header::ETAG);
        let modified = header(answer.headers(), hyper::header::LAST_MODIFIED);
        let bytes = read_bounded(answer.into_body(), gzip, asking.limit).await?;
        Ok(Answer::Done(Fetched::Body {
            bytes,
            etag,
            modified,
            from: String::from(url),
        }))
    }
}

/// What one request answered.
enum Answer {
    Done(Fetched),
    /// A redirect, with whatever the `location` header said.
    Elsewhere(String),
}

/// The parts of a URL this needs to make a request.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Address {
    host: String,
    port: u16,
    /// The path and query, which is what goes on the request line.
    target: String,
}

impl Address {
    /// The port an https URL uses when it names none.
    const HTTPS: u16 = 443;

    /// Split one URL, and refuse anything that is not https.
    fn of(url: &str) -> Result<Self, Problem> {
        let text = url.trim();
        let (scheme, rest) = text
            .split_once("://")
            .ok_or_else(|| Problem::Unreachable(format!("{text} is not a url")))?;
        // A scheme is case-insensitive (RFC 3986 section 3.1).
        if !scheme.eq_ignore_ascii_case("https") {
            return Err(Problem::Unreachable(format!(
                "{text} is {scheme}, and a blocklist is fetched over https only: a list \
                 anybody on the path can edit decides what this server refuses to answer"
            )));
        }
        let (authority, target) = match rest.find(['/', '?', '#']) {
            Some(at) => rest.split_at(at),
            None => (rest, "/"),
        };
        if authority.contains('@') {
            return Err(Problem::Unreachable(format!(
                "{text} carries a user or a password, and a blocklist url holds no credential"
            )));
        }

        // An IPv6 literal keeps its brackets in the header and loses them for the connection
        // (RFC 3986 section 3.2.2).
        let (host, port) = match authority.strip_prefix('[') {
            Some(inside) => match inside.split_once(']') {
                // After the bracket comes a port or nothing. Anything else made
                // `https://[::1]elsewhere.example/l` a request to `::1`, which is a redirect
                // reaching past the checks the configuration made. Found by review.
                Some((address, "")) => (address, None),
                Some((address, after)) => match after.strip_prefix(':') {
                    Some(port) => (address, Some(port)),
                    None => {
                        return Err(Problem::Unreachable(format!(
                            "{authority} has {after} after the address, and a host ends at its \
                             bracket"
                        )));
                    }
                },
                None => return Err(Problem::Unreachable(format!("{authority} is not a host"))),
            },
            None => match authority.split_once(':') {
                Some((host, port)) if !port.contains(':') => (host, Some(port)),
                Some(_) => return Err(Problem::Unreachable(format!("{authority} is not a host"))),
                None => (authority, None),
            },
        };
        if host.is_empty() {
            return Err(Problem::Unreachable(format!("{text} names no host")));
        }
        let port = match port {
            None => Self::HTTPS,
            Some(port) => port
                .parse()
                .map_err(|_| Problem::Unreachable(format!("{port} is not a port")))?,
        };

        Ok(Self {
            host: String::from(host),
            port,
            target: String::from(if target.is_empty() { "/" } else { target }),
        })
    }

    /// What the `host` header says, which keeps a port that is not the default.
    fn authority(&self) -> String {
        let host = match self.host.contains(':') {
            true => format!("[{}]", self.host),
            false => self.host.clone(),
        };
        match self.port {
            Self::HTTPS => host,
            port => format!("{host}:{port}"),
        }
    }

    /// One `location` header, as an absolute URL.
    ///
    /// A relative location is resolved against this address, which is what a redirect inside
    /// one site looks like. It stays https either way, because this only ever holds an https
    /// address to begin with.
    fn beside(&self, location: &str) -> Result<String, Problem> {
        let location = location.trim();
        // A scheme, if there is one, is what comes before the first colon and holds only the
        // bytes a scheme holds (RFC 3986 section 3.1). Looking for `://` anywhere read
        // `?next=https://elsewhere` as an absolute URL. Found by review.
        if has_a_scheme(location) {
            return Ok(String::from(location));
        }
        if location.starts_with("//") {
            return Ok(format!("https:{location}"));
        }
        if location.starts_with('/') {
            return Ok(format!("https://{}{location}", self.authority()));
        }
        // The path this address asked for, without its own query or fragment, because a
        // relative location replaces both (RFC 3986 section 5.3).
        let path = self.target.split(['?', '#']).next().unwrap_or(&self.target);
        // A location that is only a query keeps the whole path. Joining it to the directory
        // instead turned `?v=2` into a request for the directory. Found by review.
        if location.starts_with('?') {
            return Ok(format!("https://{}{path}{location}", self.authority()));
        }
        // A fragment names the same resource, and a fragment is not part of a request. So the
        // target is unchanged, query and all. Dropping the query was the first fix's mistake.
        if location.starts_with('#') {
            return Ok(format!("https://{}{}", self.authority(), self.target));
        }
        let base = match path.rfind('/') {
            Some(at) => &path[..=at],
            None => "/",
        };
        Ok(format!("https://{}{base}{location}", self.authority()))
    }
}

/// Whether this reference starts with a scheme of its own.
///
/// A scheme is a letter and then letters, digits, `+`, `-` or `.`, ending at a colon before any
/// `/`, `?` or `#` (RFC 3986 section 3.1).
fn has_a_scheme(reference: &str) -> bool {
    let mut bytes = reference.bytes();
    if !bytes.next().is_some_and(|byte| byte.is_ascii_alphabetic()) {
        return false;
    }
    for byte in bytes {
        match byte {
            b':' => return true,
            b'/' | b'?' | b'#' => return false,
            b'+' | b'-' | b'.' => {}
            byte if byte.is_ascii_alphanumeric() => {}
            _ => return false,
        }
    }
    false
}

/// One header, as a string, where it is one.
fn header(headers: &hyper::HeaderMap, name: hyper::header::HeaderName) -> Option<String> {
    headers
        .get(name)
        .and_then(|value| value.to_str().ok())
        .map(String::from)
}

/// Read a body, decoding gzip where it is gzipped, and stop one byte past the limit.
async fn read_bounded(mut body: Incoming, gzip: bool, limit: u64) -> Result<Vec<u8>, Problem> {
    // `MultiGzDecoder`, not `GzDecoder`. A gzip body can be several members joined end to
    // end, and the single-member decoder stops after the first one. That truncates a list
    // without saying so, which is the failure this whole feature exists to prevent.
    let mut decoder = match gzip {
        true => Some(flate2::write::MultiGzDecoder::new(Vec::new())),
        false => None,
    };
    let mut plain: Vec<u8> = Vec::new();

    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(|error| {
            Problem::Unreachable(format!("the body stopped part way through: {error}"))
        })?;
        let Ok(chunk) = frame.into_data() else {
            // A trailer, which a body of names has no use for.
            continue;
        };

        match &mut decoder {
            None => {
                if plain.len() as u64 + chunk.len() as u64 > limit + 1 {
                    let room = (limit + 1) as usize - plain.len();
                    plain.extend_from_slice(&chunk[..room.min(chunk.len())]);
                    return Err(too_large(plain.len() as u64, limit));
                }
                plain.extend_from_slice(&chunk);
            }
            Some(decoder) => {
                // Fed in small pieces, so a body that expands is noticed inside one chunk
                // rather than after it.
                for piece in chunk.chunks(PIECE) {
                    decoder.write_all(piece).map_err(|error| {
                        Problem::Unreachable(format!("the gzip body could not be read: {error}"))
                    })?;
                    if decoder.get_ref().len() as u64 > limit {
                        return Err(too_large(decoder.get_ref().len() as u64, limit));
                    }
                }
            }
        }
    }

    let bytes = match decoder {
        None => plain,
        Some(decoder) => decoder.finish().map_err(|error| {
            Problem::Unreachable(format!("the gzip body ended part way through: {error}"))
        })?,
    };
    if bytes.len() as u64 > limit {
        return Err(too_large(bytes.len() as u64, limit));
    }
    Ok(bytes)
}

fn too_large(bytes: u64, limit: u64) -> Problem {
    Problem::TooLarge { bytes, limit }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    /// A canned answer for one request.
    struct Canned {
        status: u16,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
    }

    impl Canned {
        fn ok(body: &[u8]) -> Self {
            Self {
                status: 200,
                headers: Vec::new(),
                body: body.to_vec(),
            }
        }

        fn status(status: u16) -> Self {
            Self {
                status,
                headers: Vec::new(),
                body: Vec::new(),
            }
        }

        fn with(mut self, name: &str, value: &str) -> Self {
            self.headers.push((String::from(name), String::from(value)));
            self
        }
    }

    /// What one request carried, so a test can assert the headers that were sent.
    #[derive(Debug, Clone, Default)]
    struct Seen {
        headers: Vec<(String, String)>,
        target: String,
    }

    /// A TLS server on the loopback address, answering from a list of canned answers.
    ///
    /// The certificate is generated for this run and trusted by the fetcher the test builds,
    /// so the handshake is a real one. Mocking the transport instead would test everything
    /// except the part that matters.
    struct Origin {
        port: u16,
        certificate: Vec<u8>,
        seen: Arc<std::sync::Mutex<Vec<Seen>>>,
    }

    impl Origin {
        async fn start(answers: Vec<Canned>) -> Self {
            let key = rcgen::KeyPair::generate().unwrap();
            let mut params =
                rcgen::CertificateParams::new(vec![String::from("localhost")]).unwrap();
            params.distinguished_name = rcgen::DistinguishedName::new();
            let certificate = params.self_signed(&key).unwrap();
            let der = certificate.der().to_vec();

            let config = tokio_rustls::rustls::ServerConfig::builder()
                .with_no_client_auth()
                .with_single_cert(
                    vec![certificate.der().clone()],
                    tokio_rustls::rustls::pki_types::PrivateKeyDer::Pkcs8(
                        key.serialize_der().into(),
                    ),
                )
                .unwrap();
            let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));

            let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
                .await
                .unwrap();
            let port = listener.local_addr().unwrap().port();
            let seen: Arc<std::sync::Mutex<Vec<Seen>>> =
                Arc::new(std::sync::Mutex::new(Vec::new()));

            let answers = Arc::new(std::sync::Mutex::new(
                answers.into_iter().collect::<Vec<_>>(),
            ));
            let recorded = Arc::clone(&seen);
            tokio::spawn(async move {
                loop {
                    let Ok((stream, _)) = listener.accept().await else {
                        return;
                    };
                    let acceptor = acceptor.clone();
                    let answers = Arc::clone(&answers);
                    let recorded = Arc::clone(&recorded);
                    tokio::spawn(async move {
                        let Ok(stream) = acceptor.accept(stream).await else {
                            return;
                        };
                        let served = hyper::server::conn::http1::Builder::new()
                            .serve_connection(
                                hyper_util::rt::TokioIo::new(stream),
                                hyper::service::service_fn(move |request| {
                                    let answers = Arc::clone(&answers);
                                    let recorded = Arc::clone(&recorded);
                                    async move {
                                        let mut headers = Vec::new();
                                        for (name, value) in request.headers() {
                                            headers.push((
                                                name.as_str().to_string(),
                                                String::from_utf8_lossy(value.as_bytes())
                                                    .into_owned(),
                                            ));
                                        }
                                        if let Ok(mut seen) = recorded.lock() {
                                            seen.push(Seen {
                                                headers,
                                                target: request.uri().to_string(),
                                            });
                                        }

                                        let canned = answers.lock().ok().and_then(|mut left| {
                                            match left.is_empty() {
                                                true => None,
                                                false => Some(left.remove(0)),
                                            }
                                        });
                                        let canned = canned.unwrap_or_else(|| Canned::status(500));
                                        let mut answer =
                                            hyper::Response::builder().status(canned.status);
                                        for (name, value) in &canned.headers {
                                            answer = answer.header(name, value);
                                        }
                                        answer.body(http_body_util::Full::new(
                                            hyper::body::Bytes::from(canned.body),
                                        ))
                                    }
                                }),
                            )
                            .await;
                        let _ = served;
                    });
                }
            });

            Self {
                port,
                certificate: der,
                seen,
            }
        }

        /// A fetcher that trusts this origin and nothing else.
        fn fetcher(&self) -> Fetcher {
            let mut roots = tokio_rustls::rustls::RootCertStore::empty();
            roots
                .add(tokio_rustls::rustls::pki_types::CertificateDer::from(
                    self.certificate.clone(),
                ))
                .unwrap();
            Fetcher::with_roots(roots, "test")
        }

        fn url(&self, path: &str) -> String {
            format!("https://localhost:{}{path}", self.port)
        }

        fn asking(&self, path: &str) -> Asking {
            Asking {
                url: self.url(path),
                etag: None,
                modified: None,
                limit: 1024 * 1024,
                timeout: Duration::from_secs(5),
            }
        }

        fn requests(&self) -> Vec<Seen> {
            self.seen
                .lock()
                .map(|seen| seen.clone())
                .unwrap_or_default()
        }
    }

    /// One gzip stream of these bytes.
    fn gzipped(bytes: &[u8]) -> Vec<u8> {
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        encoder.write_all(bytes).unwrap();
        encoder.finish().unwrap()
    }

    /// A body arrives, over a handshake this fetcher had to verify.
    #[tokio::test]
    async fn a_body_arrives_over_tls() {
        let origin = Origin::start(vec![
            Canned::ok(b"ads.example.com\n")
                .with("etag", "\"abc\"")
                .with("last-modified", "Sun, 14 Sep 2026 08:15:00 GMT"),
        ])
        .await;

        let fetched = origin
            .fetcher()
            .fetch(&origin.asking("/list.txt"))
            .await
            .expect("a body");
        let Fetched::Body {
            bytes,
            etag,
            modified,
            from,
        } = fetched
        else {
            panic!("{fetched:?}");
        };
        assert_eq!(bytes, b"ads.example.com\n");
        assert_eq!(etag.as_deref(), Some("\"abc\""));
        assert_eq!(modified.as_deref(), Some("Sun, 14 Sep 2026 08:15:00 GMT"));
        assert_eq!(
            from,
            origin.url("/list.txt"),
            "the answer names the url that gave those validators"
        );

        // The request carried what it has to: the host, the encoding it accepts, and a name
        // for itself.
        let seen = origin.requests();
        assert_eq!(seen.len(), 1);
        let headers: std::collections::HashMap<String, String> =
            seen[0].headers.iter().cloned().collect();
        assert_eq!(
            headers.get("host").map(String::as_str),
            Some(format!("localhost:{}", origin.port).as_str())
        );
        assert_eq!(
            headers.get("accept-encoding").map(String::as_str),
            Some("gzip")
        );
        assert!(
            headers
                .get("user-agent")
                .is_some_and(|agent| agent.starts_with("ariadne/")),
            "{headers:?}"
        );
        assert_eq!(seen[0].target, "/list.txt");
    }

    /// A gzipped body is decoded, and the limit is about what comes out.
    #[tokio::test]
    async fn a_gzipped_body_is_decoded() {
        let names = "ads.example.com\ntracker.example.net\n".repeat(1000);
        let origin = Origin::start(vec![
            Canned::ok(&gzipped(names.as_bytes())).with("content-encoding", "gzip"),
        ])
        .await;

        let fetched = origin
            .fetcher()
            .fetch(&origin.asking("/l.gz"))
            .await
            .expect("a body");
        let Fetched::Body { bytes, .. } = fetched else {
            panic!("{fetched:?}");
        };
        assert_eq!(bytes, names.as_bytes());
    }

    /// A gzip body can be several members joined end to end, and all of them are one body. The
    /// single-member decoder read the first and stopped, which truncates a list without saying
    /// so. Found by review of a test that used one member and proved nothing.
    #[tokio::test]
    async fn a_gzip_body_of_two_members_is_read_whole() {
        let mut both = gzipped(b"ads.example.com\n");
        both.extend_from_slice(&gzipped(b"tracker.example.net\n"));
        let origin = Origin::start(vec![Canned::ok(&both).with("content-encoding", "gzip")]).await;

        let fetched = origin
            .fetcher()
            .fetch(&origin.asking("/l.gz"))
            .await
            .expect("a body");
        let Fetched::Body { bytes, .. } = fetched else {
            panic!("{fetched:?}");
        };
        assert_eq!(bytes, b"ads.example.com\ntracker.example.net\n");
    }

    /// A 304 answers a question, and a request with no validators asked none.
    #[tokio::test]
    async fn a_304_to_no_question_is_not_an_answer() {
        let origin = Origin::start(vec![Canned::status(304)]).await;
        let problem = origin
            .fetcher()
            .fetch(&origin.asking("/l"))
            .await
            .expect_err("304 answers nothing here");
        assert!(problem.to_string().contains("304"), "{problem}");
    }

    /// The validators this server holds are sent, and a 304 is an answer rather than a body.
    #[tokio::test]
    async fn a_conditional_request_can_answer_not_modified() {
        let origin = Origin::start(vec![Canned::status(304)]).await;
        let mut asking = origin.asking("/l");
        asking.etag = Some(String::from("\"abc\""));
        asking.modified = Some(String::from("Sun, 14 Sep 2026 08:15:00 GMT"));

        let fetched = origin.fetcher().fetch(&asking).await.expect("an answer");
        assert_eq!(fetched, Fetched::NotModified);

        let seen = origin.requests();
        let headers: std::collections::HashMap<String, String> =
            seen[0].headers.iter().cloned().collect();
        assert_eq!(
            headers.get("if-none-match").map(String::as_str),
            Some("\"abc\"")
        );
        assert_eq!(
            headers.get("if-modified-since").map(String::as_str),
            Some("Sun, 14 Sep 2026 08:15:00 GMT")
        );
    }

    /// A redirect target is not sent the validators of the resource that redirected. One
    /// answering 304 to somebody else's entity tag would say the wrong body is current.
    #[tokio::test]
    async fn a_redirect_target_gets_no_validators() {
        let origin = Origin::start(vec![
            Canned::status(302).with("location", "/moved.txt"),
            Canned::ok(b"ads.example.com\n"),
        ])
        .await;
        let mut asking = origin.asking("/l.txt");
        asking.etag = Some(String::from("\"abc\""));
        asking.modified = Some(String::from("Sun, 14 Sep 2026 08:15:00 GMT"));

        let fetched = origin.fetcher().fetch(&asking).await.expect("a body");
        let Fetched::Body { from, .. } = &fetched else {
            panic!("{fetched:?}");
        };
        assert_eq!(
            from,
            &origin.url("/moved.txt"),
            "the answer names the hop that answered, not the one that was asked"
        );
        let seen = origin.requests();
        assert_eq!(seen.len(), 2);
        let first: std::collections::HashMap<String, String> =
            seen[0].headers.iter().cloned().collect();
        let second: std::collections::HashMap<String, String> =
            seen[1].headers.iter().cloned().collect();
        assert!(first.contains_key("if-none-match"), "{first:?}");
        assert!(
            !second.contains_key("if-none-match") && !second.contains_key("if-modified-since"),
            "the second hop was sent the first one's validators: {second:?}"
        );
    }

    /// A redirect is followed, and the location can be relative.
    #[tokio::test]
    async fn a_redirect_is_followed() {
        let origin = Origin::start(vec![
            Canned::status(302).with("location", "/moved.txt"),
            Canned::ok(b"ads.example.com\n"),
        ])
        .await;

        let fetched = origin
            .fetcher()
            .fetch(&origin.asking("/l.txt"))
            .await
            .expect("a body");
        assert!(matches!(fetched, Fetched::Body { .. }));
        let seen = origin.requests();
        assert_eq!(seen.len(), 2);
        assert_eq!(seen[1].target, "/moved.txt");
    }

    /// A loop of redirects ends, and the message says how many were followed.
    #[tokio::test]
    async fn a_loop_of_redirects_ends() {
        let answers = (0..MAX_REDIRECTS + 2)
            .map(|_| Canned::status(302).with("location", "/again"))
            .collect();
        let origin = Origin::start(answers).await;

        let problem = origin
            .fetcher()
            .fetch(&origin.asking("/l"))
            .await
            .expect_err("a loop is not a body");
        let said = problem.to_string();
        assert!(said.contains(&MAX_REDIRECTS.to_string()), "{said}");
        assert_eq!(
            origin.requests().len(),
            MAX_REDIRECTS + 1,
            "it followed more hops than it says it does"
        );
    }

    /// A redirect to plain HTTP ends the fetch.
    #[tokio::test]
    async fn a_redirect_to_http_ends_the_fetch() {
        let origin = Origin::start(vec![
            Canned::status(301).with("location", "http://example.com/l"),
        ])
        .await;

        let problem = origin
            .fetcher()
            .fetch(&origin.asking("/l"))
            .await
            .expect_err("http is not followed");
        let said = problem.to_string();
        assert!(said.contains("https only"), "{said}");
    }

    /// A body past the limit is refused with the numbers, and the bytes are not kept.
    #[tokio::test]
    async fn a_body_past_the_limit_is_refused() {
        let big = vec![b'a'; 4096];
        let origin = Origin::start(vec![Canned::ok(&big)]).await;
        let mut asking = origin.asking("/l");
        asking.limit = 1024;

        let problem = origin
            .fetcher()
            .fetch(&asking)
            .await
            .expect_err("past the limit");
        assert!(
            matches!(problem, Problem::TooLarge { limit: 1024, .. }),
            "{problem:?}"
        );
    }

    /// A gzip body that expands past the limit is refused while it is read, rather than after
    /// it has all arrived.
    #[tokio::test]
    async fn a_gzip_body_that_expands_past_the_limit_is_refused() {
        // A megabyte of one byte compresses to about a kilobyte.
        let bomb = gzipped(&vec![b'a'; 1024 * 1024]);
        assert!(bomb.len() < 8 * 1024, "the fixture is not compressible");
        let origin = Origin::start(vec![Canned::ok(&bomb).with("content-encoding", "gzip")]).await;
        let mut asking = origin.asking("/l.gz");
        asking.limit = 64 * 1024;

        let problem = origin
            .fetcher()
            .fetch(&asking)
            .await
            .expect_err("past the limit");
        assert!(matches!(problem, Problem::TooLarge { .. }), "{problem:?}");
    }

    /// A body exactly at the limit is accepted, because the limit is what fits rather than
    /// what is refused.
    #[tokio::test]
    async fn a_body_at_the_limit_is_accepted() {
        let exact = vec![b'a'; 1024];
        let origin = Origin::start(vec![Canned::ok(&exact)]).await;
        let mut asking = origin.asking("/l");
        asking.limit = 1024;

        let fetched = origin.fetcher().fetch(&asking).await.expect("a body");
        let Fetched::Body { bytes, .. } = fetched else {
            panic!("{fetched:?}");
        };
        assert_eq!(bytes.len(), 1024);
    }

    /// A status that is not an answer says which one it was.
    #[tokio::test]
    async fn a_status_that_is_not_an_answer_is_reported() {
        let origin = Origin::start(vec![Canned::status(404)]).await;
        let problem = origin
            .fetcher()
            .fetch(&origin.asking("/gone"))
            .await
            .expect_err("404 is not a list");
        assert!(problem.to_string().contains("404"), "{problem}");
    }

    /// An encoding this does not read is refused rather than stored as names.
    #[tokio::test]
    async fn an_encoding_this_does_not_read_is_refused() {
        let origin =
            Origin::start(vec![Canned::ok(b"whatever").with("content-encoding", "br")]).await;
        let problem = origin
            .fetcher()
            .fetch(&origin.asking("/l"))
            .await
            .expect_err("brotli is not read");
        assert!(problem.to_string().contains("br"), "{problem}");
    }

    /// A certificate this fetcher does not trust ends the fetch. The origin above is trusted
    /// because the test adds its certificate, and this one uses the platform's store instead.
    #[tokio::test]
    async fn a_certificate_nobody_trusts_ends_the_fetch() {
        let origin = Origin::start(vec![Canned::ok(b"ads.example.com\n")]).await;
        let Ok(fetcher) = Fetcher::new("test") else {
            // A machine with no certificate store cannot run this case, and the fetcher says
            // so at startup instead.
            return;
        };
        let problem = fetcher
            .fetch(&origin.asking("/l"))
            .await
            .expect_err("a self-signed certificate is not trusted");
        assert!(problem.to_string().contains("handshake"), "{problem}");
    }

    /// The real thing, against the list this feature is built for.
    ///
    /// Ignored by default: it needs the internet, and a test that fails because a publisher is
    /// down is a test people learn to ignore. Run it by hand:
    /// `cargo test -p ariadne a_real_list -- --ignored --nocapture`.
    #[tokio::test]
    #[ignore = "reaches the internet"]
    async fn a_real_list_arrives_and_reads() {
        let fetcher = Fetcher::new(env!("CARGO_PKG_VERSION")).expect("a certificate store");
        let asking = Asking {
            url: String::from(
                "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/wildcard/pro-onlydomains.txt",
            ),
            etag: None,
            modified: None,
            limit: 64 * 1024 * 1024,
            timeout: Duration::from_secs(60),
        };

        let fetched = fetcher.fetch(&asking).await.expect("the list");
        let Fetched::Body { bytes, etag, .. } = fetched else {
            panic!("a first fetch is not a 304");
        };
        println!("{} bytes, etag {etag:?}", bytes.len());

        let mut compiler = blocklist::Compiler::new(blocklist::Reading::default());
        compiler.read_body(&bytes).expect("room for it");
        let (rules, counts) = compiler.finish();
        println!("{counts:?}");
        assert!(counts.rules > 200_000, "{counts:?}");
        assert_eq!(counts.invalid, 0, "{counts:?}");

        // The publisher's own promise, against a name taken out of the body they published.
        // Naming a domain here instead was a guess about somebody else's list: this list
        // blocks `ad.ae.doubleclick.net` and not the bare `doubleclick.net`, so the guess
        // failed and taught nothing.
        let key = |text: &str| {
            blocklist::Key::from(&blocklist::Name::new(text.as_bytes()).expect("a name"))
        };
        let text = String::from_utf8_lossy(&bytes);
        let listed = text
            .lines()
            .filter(|line| !line.starts_with('#') && !line.is_empty())
            .nth(1000)
            .expect("a name in the middle of the list");
        assert!(
            matches!(rules.decide(&key(listed)), blocklist::Decision::Blocked(_)),
            "{listed} is in the body and not in the set"
        );
        assert!(
            matches!(
                rules.decide(&key(&format!("img.{listed}"))),
                blocklist::Decision::Blocked(_)
            ),
            "a name under {listed} is not blocked, and this list is a wildcard list"
        );
        assert_eq!(
            rules.decide(&key("nobody-lists-this.example")),
            blocklist::Decision::Unlisted
        );

        // And the conditional request the next pass makes.
        let mut again = asking.clone();
        again.etag = etag;
        assert_eq!(
            fetcher.fetch(&again).await.expect("an answer"),
            Fetched::NotModified,
            "the origin did not honor the entity tag it gave"
        );
    }

    /// A host that says nothing ends at the timeout rather than hanging.
    #[tokio::test]
    async fn a_host_that_says_nothing_times_out() {
        // A listener that accepts and never speaks, so the handshake never finishes.
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((stream, _)) = listener.accept().await {
                held.push(stream);
            }
        });

        let mut roots = tokio_rustls::rustls::RootCertStore::empty();
        let _ = roots.add(tokio_rustls::rustls::pki_types::CertificateDer::from(
            vec![0u8; 4],
        ));
        let asking = Asking {
            url: format!("https://localhost:{port}/l"),
            etag: None,
            modified: None,
            limit: 1024,
            timeout: Duration::from_millis(300),
        };
        let problem = Fetcher::with_roots(roots, "test")
            .fetch(&asking)
            .await
            .expect_err("nothing was said");
        assert!(problem.to_string().contains("longer than"), "{problem}");
    }

    #[test]
    fn a_url_splits_into_a_host_a_port_and_a_target() {
        let address = Address::of("https://example.com/lists/pro.txt").unwrap();
        assert_eq!(address.host, "example.com");
        assert_eq!(address.port, 443);
        assert_eq!(address.target, "/lists/pro.txt");
        assert_eq!(address.authority(), "example.com");

        let address = Address::of("https://example.com:8443/l?v=2").unwrap();
        assert_eq!(address.port, 8443);
        assert_eq!(address.target, "/l?v=2");
        assert_eq!(address.authority(), "example.com:8443");

        let address = Address::of("https://example.com").unwrap();
        assert_eq!(address.target, "/", "a url with no path asks for the root");
    }

    /// An IPv6 literal keeps its brackets in the header and loses them for the connection.
    #[test]
    fn an_ipv6_address_is_read() {
        let address = Address::of("https://[2001:db8::1]:8443/l").unwrap();
        assert_eq!(address.host, "2001:db8::1");
        assert_eq!(address.port, 8443);
        assert_eq!(address.authority(), "[2001:db8::1]:8443");
    }

    #[test]
    fn what_is_not_a_url_to_fetch() {
        for url in [
            "http://example.com/l",
            "HTTP://example.com/l",
            "ftp://example.com/l",
            "example.com/l",
            "https://",
            "https://user:pass@example.com/l",
        ] {
            assert!(Address::of(url).is_err(), "{url} was accepted");
        }
    }

    /// A location is followed as written, or against the address it came from.
    #[test]
    fn a_location_becomes_an_absolute_url() {
        let address = Address::of("https://example.com/lists/pro.txt").unwrap();
        assert_eq!(
            address.beside("https://elsewhere.example/l").unwrap(),
            "https://elsewhere.example/l"
        );
        assert_eq!(
            address.beside("//elsewhere.example/l").unwrap(),
            "https://elsewhere.example/l"
        );
        assert_eq!(
            address.beside("/other.txt").unwrap(),
            "https://example.com/other.txt"
        );
        assert_eq!(
            address.beside("next.txt").unwrap(),
            "https://example.com/lists/next.txt"
        );
    }

    /// A redirect to plain HTTP ends the fetch, wherever it appears.
    #[test]
    fn a_redirect_to_http_is_refused() {
        let address = Address::of("https://example.com/l").unwrap();
        let next = address.beside("http://example.com/l").unwrap();
        assert!(
            Address::of(&next).is_err(),
            "a hop to http was going to be followed"
        );
    }

    /// A host ends at its bracket. Anything after it was a way to reach an address the
    /// configuration never named.
    #[test]
    fn text_after_an_ipv6_bracket_is_not_a_host() {
        for url in [
            "https://[::1]elsewhere.example/l",
            "https://[::1]:80x/l",
            "https://[::1/l",
        ] {
            assert!(Address::of(url).is_err(), "{url} was accepted");
        }
        assert!(Address::of("https://[::1]/l").is_ok());
        assert!(Address::of("https://[::1]:8443/l").is_ok());
    }

    /// A relative location replaces the query rather than joining to it.
    #[test]
    fn a_location_that_is_only_a_query_keeps_the_path() {
        let address = Address::of("https://example.com/lists/pro.txt?v=1").unwrap();
        assert_eq!(
            address.beside("?v=2").unwrap(),
            "https://example.com/lists/pro.txt?v=2"
        );
        assert_eq!(
            address.beside("next.txt").unwrap(),
            "https://example.com/lists/next.txt",
            "a relative path is joined to the directory and not to the query"
        );
        // A fragment names the same resource, query and all. The first version of this test
        // asserted that the query was dropped, which review was right to call out: the test
        // was holding the code to a bug.
        assert_eq!(
            address.beside("#part").unwrap(),
            "https://example.com/lists/pro.txt?v=1"
        );

        // A query that holds a scheme is still a query. Looking for `://` anywhere made this
        // an absolute URL to somewhere else.
        assert_eq!(
            address.beside("?next=https://elsewhere.example/l").unwrap(),
            "https://example.com/lists/pro.txt?next=https://elsewhere.example/l"
        );
        assert!(has_a_scheme("https://example.com/l"));
        assert!(has_a_scheme("HTTPS://example.com/l"));
        assert!(!has_a_scheme("?next=https://example.com/l"));
        assert!(!has_a_scheme("/lists/pro.txt"));
        assert!(!has_a_scheme("next.txt"));
    }

    #[test]
    fn a_problem_says_the_numbers() {
        let said = Problem::TooLarge {
            bytes: 100,
            limit: 64,
        }
        .to_string();
        assert!(said.contains("100"), "{said}");
        assert!(said.contains("64"), "{said}");
    }
}
