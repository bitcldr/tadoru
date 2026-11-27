#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::*;

pub(crate) mod fakes;
mod hops;
mod proxied;

/// A canned answer for one request.
pub(crate) struct Canned {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
    /// A permit the answer waits for, so a test can hold a fetch in the middle.
    held: Option<Arc<tokio::sync::Semaphore>>,
}

impl Canned {
    pub(crate) fn ok(body: &[u8]) -> Self {
        Self {
            status: 200,
            headers: Vec::new(),
            body: body.to_vec(),
            held: None,
        }
    }

    pub(crate) fn status(status: u16) -> Self {
        Self {
            status,
            headers: Vec::new(),
            body: Vec::new(),
            held: None,
        }
    }

    /// The answer waits for a permit of `gate` before it goes.
    pub(crate) fn after(mut self, gate: &Arc<tokio::sync::Semaphore>) -> Self {
        self.held = Some(Arc::clone(gate));
        self
    }

    pub(crate) fn with(mut self, name: &str, value: &str) -> Self {
        self.headers.push((String::from(name), String::from(value)));
        self
    }
}

/// What one request carried, so a test can assert the headers that were sent.
#[derive(Debug, Clone, Default)]
pub(crate) struct Seen {
    headers: Vec<(String, String)>,
    pub(crate) target: String,
}

/// A TLS server on the loopback address, answering from a list of canned answers.
///
/// The certificate is generated for this run and trusted by the fetcher the test builds,
/// so the handshake is a real one. Mocking the transport instead would test everything
/// except the part that matters.
pub(crate) struct Origin {
    port: u16,
    certificate: Vec<u8>,
    seen: Arc<std::sync::Mutex<Vec<Seen>>>,
    /// How many requests arrived, so a test can wait for one rather than guess.
    arrived: tokio::sync::watch::Sender<usize>,
    /// The answers not given yet, in order.
    answers: Arc<std::sync::Mutex<Vec<Canned>>>,
}

impl Origin {
    pub(crate) async fn start(answers: Vec<Canned>) -> Self {
        Self::start_named("localhost", answers).await
    }

    /// An origin whose certificate names `name` alone, for a test of a certificate for
    /// another name.
    pub(crate) async fn start_named(name: &str, answers: Vec<Canned>) -> Self {
        Self::start_for(&[name], answers).await
    }

    /// An origin whose certificate names each of `names`, for a fetch that reaches it by
    /// several hosts.
    pub(crate) async fn start_for(names: &[&str], answers: Vec<Canned>) -> Self {
        let key = rcgen::KeyPair::generate().unwrap();
        let names: Vec<String> = names.iter().map(|name| String::from(*name)).collect();
        let mut params = rcgen::CertificateParams::new(names).unwrap();
        params.distinguished_name = rcgen::DistinguishedName::new();
        let certificate = params.self_signed(&key).unwrap();
        let der = certificate.der().to_vec();

        let config = tokio_rustls::rustls::ServerConfig::builder()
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
        let seen: Arc<std::sync::Mutex<Vec<Seen>>> = Arc::new(std::sync::Mutex::new(Vec::new()));

        let answers = Arc::new(std::sync::Mutex::new(
            answers.into_iter().collect::<Vec<_>>(),
        ));
        let queued = Arc::clone(&answers);
        let recorded = Arc::clone(&seen);
        let arrived = tokio::sync::watch::Sender::new(0);
        let arriving = arrived.clone();
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    return;
                };
                let acceptor = acceptor.clone();
                let answers = Arc::clone(&answers);
                let recorded = Arc::clone(&recorded);
                let arriving = arriving.clone();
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
                                let arriving = arriving.clone();
                                async move {
                                    let mut headers = Vec::new();
                                    for (name, value) in request.headers() {
                                        headers.push((
                                            name.as_str().to_string(),
                                            String::from_utf8_lossy(value.as_bytes()).into_owned(),
                                        ));
                                    }
                                    if let Ok(mut seen) = recorded.lock() {
                                        seen.push(Seen {
                                            headers,
                                            target: request.uri().to_string(),
                                        });
                                    }

                                    let canned =
                                        answers.lock().ok().and_then(|mut left| {
                                            match left.is_empty() {
                                                true => None,
                                                false => Some(left.remove(0)),
                                            }
                                        });
                                    let canned = canned.unwrap_or_else(|| Canned::status(500));
                                    arriving.send_modify(|count| *count += 1);
                                    if let Some(gate) = &canned.held
                                        && let Ok(permit) = gate.acquire().await
                                    {
                                        permit.forget();
                                    }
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
            arrived,
            answers: queued,
        }
    }

    /// Add `canned` after the answers queued so far, such as a redirect that names the port of
    /// this origin.
    pub(crate) fn then(&self, canned: Canned) {
        self.answers.lock().unwrap().push(canned);
    }

    /// Wait until `count` requests have arrived.
    pub(crate) async fn arrivals(&self, count: usize) {
        let mut arrived = self.arrived.subscribe();
        let _ = arrived.wait_for(|seen| *seen >= count).await;
    }

    /// A fetcher that trusts this origin and nothing else.
    ///
    /// It follows a redirect to any address, because this origin is on loopback and the
    /// rule a real fetcher follows would refuse every redirect in these tests.
    /// `a_redirect_into_this_network_is_refused` is the test of that rule.
    pub(crate) fn fetcher(&self) -> Fetcher {
        Fetcher::to_anywhere(self.roots(), "test")
    }

    /// A fetcher with the rule every caller outside a test gets.
    pub(crate) fn strict(&self) -> Fetcher {
        Fetcher::with_roots(self.roots(), "test")
    }

    /// A trust store holding this origin's certificate and nothing else.
    fn roots(&self) -> tokio_rustls::rustls::RootCertStore {
        let mut roots = tokio_rustls::rustls::RootCertStore::empty();
        roots
            .add(tokio_rustls::rustls::pki_types::CertificateDer::from(
                self.certificate.clone(),
            ))
            .unwrap();
        roots
    }

    pub(crate) fn url(&self, path: &str) -> String {
        format!("https://localhost:{}{path}", self.port)
    }

    /// The URL of `path` on this origin by the name `host`.
    pub(crate) fn url_at(&self, host: &str, path: &str) -> String {
        format!("https://{host}:{}{path}", self.port)
    }

    /// The address the origin listens on.
    pub(crate) fn address(&self) -> std::net::SocketAddr {
        std::net::SocketAddr::from(([127, 0, 0, 1], self.port))
    }

    /// The port the origin listens on.
    pub(crate) fn port(&self) -> u16 {
        self.port
    }

    /// What to ask the origin, as a `private` source asks it: the origin listens on
    /// loopback, which every hop reaches only on the host of a `private` source.
    fn asking(&self, path: &str) -> Asking {
        Asking {
            url: self.url(path),
            etag: None,
            modified: None,
            limit: 1024 * 1024,
            timeout: Duration::from_secs(5),
            private: true,
        }
    }

    pub(crate) fn requests(&self) -> Vec<Seen> {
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
        .fetch(&origin.asking("/list.txt"), &Way::direct())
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
            .is_some_and(|agent| agent.starts_with("tadoru/")),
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
        .fetch(&origin.asking("/l.gz"), &Way::direct())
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
        .fetch(&origin.asking("/l.gz"), &Way::direct())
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
        .fetch(&origin.asking("/l"), &Way::direct())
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

    let fetched = origin
        .fetcher()
        .fetch(&asking, &Way::direct())
        .await
        .expect("an answer");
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

    let fetched = origin
        .fetcher()
        .fetch(&asking, &Way::direct())
        .await
        .expect("a body");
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
        .fetch(&origin.asking("/l.txt"), &Way::direct())
        .await
        .expect("a body");
    assert!(matches!(fetched, Fetched::Body { .. }));
    let seen = origin.requests();
    assert_eq!(seen.len(), 2);
    assert_eq!(seen[1].target, "/moved.txt");
}

/// A list URL with a query and no path asks for `/?v=1`, and a redirect to such a URL does too.
/// Break: let `Address::of` keep `?v=1` as the whole target, and the request cannot be built.
#[tokio::test]
async fn a_url_with_a_query_and_no_path_is_fetched() {
    let origin = Origin::start(vec![
        Canned::ok(b"ads.example.com\n"),
        Canned::status(302).with("location", "/moved?v=2"),
        Canned::status(302).with("location", "?v=3"),
        Canned::ok(b"ads.example.com\n"),
    ])
    .await;

    let fetcher = origin.fetcher();
    let direct = fetcher
        .fetch(&origin.asking("?v=1"), &Way::direct())
        .await
        .expect("a body");
    assert!(matches!(direct, Fetched::Body { .. }));
    let after_redirect = fetcher
        .fetch(&origin.asking("?v=1"), &Way::direct())
        .await
        .expect("a body");
    assert!(matches!(after_redirect, Fetched::Body { .. }));
    let targets: Vec<String> = origin
        .requests()
        .into_iter()
        .map(|seen| seen.target)
        .collect();
    assert_eq!(targets, ["/?v=1", "/?v=1", "/moved?v=2", "/moved?v=3"]);
}

/// A redirect to another host in this network ends the fetch.
///
/// The first URL is the operator's own, so a list on a machine in the house is fetched. A
/// redirect to a different host is the publisher's choice, and following one into the house
/// makes this server a scanner somebody else drives. The strict fetcher is the one every
/// caller outside a test gets.
#[tokio::test]
async fn a_redirect_to_another_host_in_this_network_is_refused() {
    let origin = Origin::start(vec![
        Canned::status(302).with("location", "https://127.0.0.1:1/elsewhere.txt"),
        Canned::ok(b"ads.example.com\n"),
    ])
    .await;

    let problem = origin
        .strict()
        .fetch(&origin.asking("/l.txt"), &Way::direct())
        .await
        .expect_err("a redirect to another host on loopback is refused");
    let said = problem.to_string();
    assert!(said.contains("127.0.0.1"), "{said}");
    assert!(said.contains("reaches a public address alone"), "{said}");

    // The redirect was asked for and the target was not, so the refusal happened before the
    // second request rather than after reading it.
    assert_eq!(
        origin.requests().len(),
        1,
        "the target was asked for anyway"
    );

    // And the first URL is not held to the rule, because the operator chose it. The same
    // origin, on the same loopback address, answers a body when nothing redirects.
    let plain = Origin::start(vec![Canned::ok(b"ads.example.com\n")]).await;
    plain
        .strict()
        .fetch(&plain.asking("/l.txt"), &Way::direct())
        .await
        .expect("the address the operator named is fetched");
}

/// A redirect that stays on the operator's own host is followed, wherever that host is.
///
/// A list at `/list` answering `location: /list/` is one server tidying its own paths. The
/// operator named that host, so the redirect grants nothing new, and refusing it would break
/// a list on a machine in the house. Found by review.
#[tokio::test]
async fn a_redirect_on_the_same_host_is_followed() {
    let origin = Origin::start(vec![
        Canned::status(302).with("location", "/moved.txt"),
        Canned::ok(b"ads.example.com\n"),
    ])
    .await;

    let fetched = origin
        .strict()
        .fetch(&origin.asking("/l.txt"), &Way::direct())
        .await
        .expect("a redirect on the same host is followed");
    assert!(matches!(fetched, Fetched::Body { .. }));
    assert_eq!(origin.requests().len(), 2);
}

/// Which addresses count as public, over the ranges that matter.
///
/// Literals rather than the function's own constants, and both families. A rule of this
/// kind is wrong in one direction or the other, and only a table shows which.
#[test]
fn the_address_rule_names_this_network() {
    for text in [
        "127.0.0.1",
        "127.13.7.9",
        "10.0.0.5",
        "172.16.4.4",
        "172.31.255.255",
        "192.168.1.1",
        "169.254.1.1",
        "0.0.0.0",
        "255.255.255.255",
        "100.64.0.1",
        "100.127.255.254",
        "224.0.0.1",
        // Multicast runs to 239, so the last one in that range is refused too.
        "239.255.255.255",
        "240.0.0.1",
        "192.0.2.1",
        "::1",
        "::",
        "fc00::1",
        "fd12:3456::1",
        "fe80::1",
        "ff02::1",
        "::ffff:192.168.1.1",
        "::ffff:127.0.0.1",
        // An IPv4 address in the older spelling reaches the same machine.
        "::192.168.1.1",
        // Ranges nobody assigned, which an allow list refuses without being told.
        "fbff::1",
        "fe00::1",
        // Inside global unicast and still not a route between networks.
        "2001:db8::1",
        "2001::1",
        "2002:c0a8:0101::1",
        // What a NAT64 gateway turns back into a private IPv4 address.
        "64:ff9b::c0a8:101",
        "64:ff9b:1::c0a8:101",
    ] {
        let address: std::net::IpAddr = text.parse().expect(text);
        assert_ne!(
            reach::class(address, &tadoru_core::Rebinding::default()),
            reach::Class::Public,
            "{text} is not on the public internet"
        );
    }

    for text in [
        "1.1.1.1",
        "8.8.8.8",
        "104.20.23.154",
        "172.15.0.1",
        "172.32.0.1",
        "100.63.255.255",
        "100.128.0.1",
        "223.255.255.255",
        "2606:4700::1111",
        "2001:4860:4860::8888",
        "2400:cb00::1",
        "::ffff:1.1.1.1",
    ] {
        let address: std::net::IpAddr = text.parse().expect(text);
        assert_eq!(
            reach::class(address, &tadoru_core::Rebinding::default()),
            reach::Class::Public,
            "{text} is on the public internet"
        );
    }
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
        .fetch(&origin.asking("/l"), &Way::direct())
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
        .fetch(&origin.asking("/l"), &Way::direct())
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
        .fetch(&asking, &Way::direct())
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
        .fetch(&asking, &Way::direct())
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

    let fetched = origin
        .fetcher()
        .fetch(&asking, &Way::direct())
        .await
        .expect("a body");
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
        .fetch(&origin.asking("/gone"), &Way::direct())
        .await
        .expect_err("404 is not a list");
    assert!(problem.to_string().contains("404"), "{problem}");
}

/// An encoding this does not read is refused rather than stored as names.
#[tokio::test]
async fn an_encoding_this_does_not_read_is_refused() {
    let origin = Origin::start(vec![Canned::ok(b"whatever").with("content-encoding", "br")]).await;
    let problem = origin
        .fetcher()
        .fetch(&origin.asking("/l"), &Way::direct())
        .await
        .expect_err("brotli is not read");
    assert!(
        problem.to_string().contains("an encoding other than gzip"),
        "{problem}"
    );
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
        .fetch(&origin.asking("/l"), &Way::direct())
        .await
        .expect_err("a self-signed certificate is not trusted");
    assert!(problem.to_string().contains("handshake"), "{problem}");
    assert!(
        problem
            .to_string()
            .contains("an authority this server does not trust"),
        "{problem}"
    );
}

/// A certificate for another name ends the fetch with the category of the failure, and no name
/// that the certificate presents, though the error of `rustls` names it. Break: the error of
/// `rustls` quoted.
#[tokio::test]
async fn a_certificate_for_another_name_is_named_by_its_category() {
    let origin = Origin::start_named(
        "hunter2-presented.example",
        vec![Canned::ok(b"x.example\n")],
    )
    .await;
    let problem = origin
        .fetcher()
        .fetch(&origin.asking("/l"), &Way::direct())
        .await
        .expect_err("a certificate for another name is refused");
    let said = problem.to_string();
    assert!(
        said.contains("the certificate does not name the host"),
        "{said}"
    );
    assert!(!said.contains("hunter2"), "{said}");
}

/// Each refusal of a URL, from the configuration or from a redirect, shows its scheme and its
/// host alone. Break: the URL quoted whole.
#[test]
fn a_refused_url_shows_its_scheme_and_host_alone() {
    for (url, said) in [
        (
            "ftp://user:hunter2@example.test/hunter2",
            "ftp://example.test is not https",
        ),
        (
            "https://user:hunter2@example.test/x",
            "https://example.test carries a user",
        ),
        (
            "https://[::1]hunter2/x",
            "a URL that does not read has more after the address",
        ),
        (
            "https://example.test:hunter2/x",
            "names a port that does not read",
        ),
        ("https://exa%6Dple.test:1:2/hunter2", "names no host"),
        ("hunter2", "the url does not read"),
    ] {
        let refused = Address::of(url).unwrap_err().to_string();
        assert!(refused.contains(said), "{url}: {refused}");
        assert!(!refused.contains("hunter2"), "{url}: {refused}");
    }
}

/// The real thing, against a real list of a publisher.
///
/// Ignored by default: it needs the internet, and a test that fails because a publisher is
/// down is a test people learn to ignore. Run it by hand:
/// `cargo test -p blocklist-sources a_real_list -- --ignored --nocapture`.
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
        private: false,
    };

    let fetched = fetcher
        .fetch(&asking, &Way::direct())
        .await
        .expect("the list");
    let Fetched::Body { bytes, etag, .. } = fetched else {
        panic!("a first fetch is not a 304");
    };
    println!("{} bytes, etag {etag:?}", bytes.len());

    let mut compiler = blocklist::Compiler::new(blocklist::Reading::default());
    compiler.read_body(&bytes).expect("room for it");
    let (rules, counts) = compiler.finish();
    // The id the lookups below report, which is what a log row carries for a published
    // list. A `Rules` has no identity of its own, so the caller says what a hit is called.
    let id = blocklist::SourceId::new("hagezi-pro").expect("an id");
    println!("{counts:?}");
    assert!(counts.rules > 200_000, "{counts:?}");
    assert_eq!(counts.invalid, 0, "{counts:?}");

    // The publisher's own promise, against a name taken out of the body they published.
    // Naming a domain here instead was a guess about somebody else's list: this list
    // blocks `ad.ae.doubleclick.net` and not the bare `doubleclick.net`, so the guess
    // failed and taught nothing.
    let key =
        |text: &str| blocklist::Key::from(&blocklist::Name::new(text.as_bytes()).expect("a name"));
    let text = String::from_utf8_lossy(&bytes);
    let listed = text
        .lines()
        .filter(|line| !line.starts_with('#') && !line.is_empty())
        .nth(1000)
        .expect("a name in the middle of the list");
    assert!(
        matches!(
            rules.decide(blocklist::Origin::Source(&id), &key(listed)),
            blocklist::Decision::Blocked(_)
        ),
        "{listed} is in the body and not in the set"
    );
    assert!(
        matches!(
            rules.decide(
                blocklist::Origin::Source(&id),
                &key(&format!("img.{listed}"))
            ),
            blocklist::Decision::Blocked(_)
        ),
        "a name under {listed} is not blocked, and this list is a wildcard list"
    );
    assert_eq!(
        rules.decide(
            blocklist::Origin::Source(&id),
            &key("nobody-lists-this.example")
        ),
        blocklist::Decision::Unlisted
    );

    // And the conditional request the next pass makes.
    let mut again = asking.clone();
    again.etag = etag;
    assert_eq!(
        fetcher
            .fetch(&again, &Way::direct())
            .await
            .expect("an answer"),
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
        // The host is on loopback, which a `private` source reaches.
        private: true,
    };
    let problem = Fetcher::with_roots(roots, "test")
        .fetch(&asking, &Way::direct())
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

/// A target holds no byte that the request line refuses: each is written as `%XX`, and an
/// escape that was there stays. Every byte alone builds a request target. Break: return the
/// target as it is, and the space below stays a space.
#[test]
fn a_target_is_written_so_that_the_request_line_takes_it() {
    assert_eq!(Address::of("https://h/a b").unwrap().target, "/a%20b");
    assert_eq!(
        Address::of("https://h/a%20b?q=<1>").unwrap().target,
        "/a%20b?q=%3C1%3E"
    );
    assert_eq!(Address::of("https://h/\u{e9}").unwrap().target, "/%C3%A9");
    assert_eq!(Address::of("https://h?a b").unwrap().target, "/?a%20b");
    for byte in 0u8..=255 {
        let text = format!("https://h/x{}y", char::from(byte));
        if let Ok(address) = Address::of(&text) {
            let built = hyper::Request::builder().uri(&address.target).body(());
            assert!(built.is_ok(), "{byte:#04x}: {:?}", address.target);
        }
    }
}

/// A redirect to `/a b` is fetched, with the space written as `%20` on the request line.
/// Break: drop the encoding, and the fetch ends with the kind `Defect`.
#[tokio::test]
async fn a_redirect_to_a_path_with_a_space_is_fetched() {
    let origin = Origin::start(vec![
        Canned::status(302).with("location", "/a b?c=d e"),
        Canned::ok(b"ads.example.com\n"),
    ])
    .await;
    let fetched = origin
        .fetcher()
        .fetch(&origin.asking("/l.txt"), &Way::direct())
        .await
        .expect("a body");
    assert!(matches!(fetched, Fetched::Body { .. }));
    let targets: Vec<String> = origin
        .requests()
        .into_iter()
        .map(|seen| seen.target)
        .collect();
    assert_eq!(targets, ["/l.txt", "/a%20b?c=d%20e"]);
}

/// A bracket holds an IPv6 address alone. The fuzz target found `https://[[]/p`, whose host
/// `[` was written back without brackets by `authority`, so a redirect beside it gave a URL
/// that did not read. Break: drop the check, and the first loop below accepts them.
#[test]
fn brackets_hold_an_ipv6_address_alone() {
    for url in [
        "https://[[]/p",
        "https://[name]/p",
        "https://[]/p",
        "https://[1.2.3.4]/p",
        "https://[a:b]/p",
        "https://[evil.example:8080]/p",
        "https://[::1%lo]/p",
    ] {
        assert!(Address::of(url).is_err(), "{url} was accepted");
    }
    for url in ["https://[::1]/p", "https://[2001:db8::1]:8443/p"] {
        let address = Address::of(url).unwrap();
        assert_eq!(
            Address::of(&address.beside("q").unwrap()).unwrap().host,
            address.host
        );
    }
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
    // A fragment alone keeps the path and the query, and it is the fragment of the result
    // (RFC 3986 section 5.4.1), the one of the base left behind.
    assert_eq!(
        address.beside("#part").unwrap(),
        "https://example.com/lists/pro.txt?v=1#part"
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
