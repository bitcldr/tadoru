//! A canned ACME authority for the tests of this crate: a TLS server on loopback that answers from
//! a list, in order, and records each request. Its certificate is made for the run, and a client of
//! [`Authority::client`] trusts it alone, so every handshake is a real one.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;

use http_body_util::{BodyExt, Full};
use hyper::body::Bytes;
use serde_json::json;
use tokio_rustls::rustls::RootCertStore;

use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use serde_json::Value;

use crate::client::Client;

pub(crate) mod proxy;

use crate::order::{ChallengeKind, Plan};
use crate::responder::Http01Tokens;
use crate::run::{Issuance, Sinks};
pub(crate) use proxy::{FakeProxy, Lookups, Silent, proxied_way};

/// A canned answer for one request.
#[derive(Clone)]
pub(crate) struct Canned {
    pub(crate) status: u16,
    pub(crate) headers: Vec<(&'static str, String)>,
    pub(crate) body: Vec<u8>,
}

pub(crate) fn canned(status: u16, body: serde_json::Value) -> Canned {
    Canned {
        status,
        headers: vec![("replay-nonce", format!("nonce-{status}"))],
        body: body.to_string().into_bytes(),
    }
}

impl Canned {
    pub(crate) fn with(mut self, name: &'static str, value: &str) -> Self {
        self.headers.push((name, value.to_owned()));
        self
    }
}

/// What one request carried.
#[derive(Debug, Clone)]
pub(crate) struct Seen {
    pub(crate) method: String,
    pub(crate) path: String,
    pub(crate) headers: Vec<(String, String)>,
    pub(crate) body: Vec<u8>,
}

/// A TLS authority on loopback that answers from a list, in order, and records each request.
/// Its certificate is made for this run, and the client trusts it alone, so the handshake is
/// a real one.
pub(crate) struct Authority {
    /// The host of [`Authority::url`]: `localhost`, or a name of [`NAMES`] that a fake proxy or the
    /// lookup fixture maps to loopback.
    host: &'static str,
    port: u16,
    roots: RootCertStore,
    seen: Arc<std::sync::Mutex<Vec<Seen>>>,
    /// The answers still to give, which a test can fill after the start.
    pub(crate) answers: Arc<std::sync::Mutex<Vec<Canned>>>,
    /// Called with each request before it is answered, so a test can act at a step.
    pub(crate) on_request: Arc<std::sync::Mutex<Option<Hook>>>,
}

/// What a test does when the authority receives a request.
pub(crate) type Hook = Box<dyn Fn(&Seen) + Send>;

/// The names that the certificate of every test authority holds besides `localhost`: the hosts
/// that the tests of the routes send through a fake proxy, under `.invalid`, which cannot resolve
/// here, and one host of a bypass list, which the lookup fixture resolves.
pub(crate) const NAMES: [&str; 8] = [
    "ca.invalid",
    "cert.invalid",
    "acct.invalid",
    "nonce.invalid",
    "key.invalid",
    "chall.invalid",
    "other.invalid",
    "ca.lan",
];

impl Authority {
    pub(crate) async fn start(answers: Vec<Canned>) -> Self {
        Self::named("localhost", answers).await
    }

    /// An authority whose URLs name `host`, which is `localhost` or one of [`NAMES`].
    pub(crate) async fn named(host: &'static str, answers: Vec<Canned>) -> Self {
        let key = rcgen::KeyPair::generate().unwrap();
        let mut names = vec!["localhost".to_owned()];
        names.extend(NAMES.iter().map(|name| (*name).to_owned()));
        let certificate = rcgen::CertificateParams::new(names)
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
        let on_request: Arc<std::sync::Mutex<Option<Hook>>> = Arc::default();
        let hooked = Arc::clone(&on_request);
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let (acceptor, answers, recorded, hooked) = (
                    acceptor.clone(),
                    Arc::clone(&answers),
                    Arc::clone(&recorded),
                    Arc::clone(&hooked),
                );
                tokio::spawn(async move {
                    let Ok(stream) = acceptor.accept(stream).await else {
                        return;
                    };
                    let service = hyper::service::service_fn(
                        move |request: hyper::Request<hyper::body::Incoming>| {
                            let (answers, recorded, hooked) = (
                                Arc::clone(&answers),
                                Arc::clone(&recorded),
                                Arc::clone(&hooked),
                            );
                            async move {
                                let method = request.method().to_string();
                                let path = request.uri().to_string();
                                let headers = request
                                    .headers()
                                    .iter()
                                    .map(|(name, value)| {
                                        (
                                            name.to_string(),
                                            String::from_utf8_lossy(value.as_bytes()).into_owned(),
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
                                let seen = Seen {
                                    method,
                                    path,
                                    headers,
                                    body,
                                };
                                if let Some(hook) = hooked.lock().unwrap().as_ref() {
                                    hook(&seen);
                                }
                                recorded.lock().unwrap().push(seen);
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
            host,
            port,
            roots,
            seen,
            answers: kept,
            on_request,
        }
    }

    pub(crate) fn url(&self, path: &str) -> String {
        self.url_on(self.host, path)
    }

    /// A URL of this authority on `host`, which a fake proxy or the lookup fixture maps to it.
    pub(crate) fn url_on(&self, host: &str, path: &str) -> String {
        format!("https://{host}:{}{path}", self.port)
    }

    /// The port that the authority listens on, on loopback.
    pub(crate) fn port(&self) -> u16 {
        self.port
    }

    pub(crate) fn client(&self) -> Client {
        Client::new(self.roots.clone(), "test", crate::client::Way::direct())
    }

    /// A client that trusts this authority, sends by `way`, and takes its lookups and its sockets
    /// from `lookups`.
    pub(crate) fn client_through(&self, way: crate::client::Way, lookups: &Arc<Lookups>) -> Client {
        Client::new(self.roots.clone(), "test", way).with_lookups(lookups)
    }

    pub(crate) fn seen(&self) -> Vec<Seen> {
        self.seen.lock().unwrap().clone()
    }
}

pub(crate) fn header<'a>(seen: &'a Seen, name: &str) -> Option<&'a str> {
    seen.headers
        .iter()
        .find(|(key, _)| key == name)
        .map(|(_, value)| value.as_str())
}

/// A certificate whose names, dates and key read and whose version is no number, in PEM: the tag of
/// the version is that of an OCTET STRING. So the reader of the leaf takes it, and the rule for each
/// certificate of a chain does not.
pub(crate) fn without_version() -> String {
    let key = rcgen::KeyPair::generate().unwrap();
    let params = rcgen::CertificateParams::new(vec!["issuer.test".to_owned()]).unwrap();
    let mut der = params.self_signed(&key).unwrap().der().to_vec();
    let version = b"\xa0\x03\x02\x01\x02";
    let at = der
        .windows(version.len())
        .position(|octets| octets == version)
        .unwrap();
    der[at + 2] = 0x04;
    assert!(crate::der::read_leaf(&der).is_ok());
    crate::store::pem_encode(&der, "CERTIFICATE")
}

/// The P-256 point a CSR carries, as rcgen takes a key it does not hold.
pub(crate) struct Point(pub(crate) Vec<u8>);

impl rcgen::PublicKeyData for Point {
    fn der_bytes(&self) -> &[u8] {
        &self.0
    }

    fn algorithm(&self) -> &'static rcgen::SignatureAlgorithm {
        &rcgen::PKCS_ECDSA_P256_SHA256
    }
}

pub(crate) fn decode(text: &str) -> Vec<u8> {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let (mut bits, mut count, mut out) = (0u32, 0, Vec::new());
    for byte in text.bytes() {
        bits = (bits << 6) | ALPHABET.iter().position(|letter| *letter == byte).unwrap() as u32;
        count += 6;
        if count >= 8 {
            count -= 8;
            out.push((bits >> count) as u8);
        }
    }
    out
}

/// The chain a test authority issues for the CSR of a finalize request: a leaf for the key of
/// the CSR and `names`, signed by a test issuer.
pub(crate) fn issue(finalize: &Seen, names: &[&str]) -> Vec<u8> {
    let body: Value = serde_json::from_slice(&finalize.body).unwrap();
    let payload: Value =
        serde_json::from_slice(&decode(body["payload"].as_str().unwrap())).unwrap();
    let csr = decode(payload["csr"].as_str().unwrap());
    // The BIT STRING of the key: 03 42 00, then the uncompressed point.
    let at = csr
        .windows(4)
        .position(|part| part == [0x03, 0x42, 0x00, 0x04])
        .unwrap();
    let point = Point(csr[at + 3..at + 3 + 65].to_vec());
    let issuer_key = rcgen::KeyPair::generate().unwrap();
    let issuer_params = rcgen::CertificateParams::new(vec!["issuer.test".to_owned()]).unwrap();
    let issuer = rcgen::Issuer::new(issuer_params, issuer_key);
    let params = rcgen::CertificateParams::new(
        names
            .iter()
            .map(|name| (*name).to_owned())
            .collect::<Vec<_>>(),
    )
    .unwrap();
    params
        .signed_by(&point, &issuer)
        .unwrap()
        .pem()
        .into_bytes()
}

/// The answers of a whole order of one name, `dns.example.net`, with `kind` as its challenge.
pub(crate) fn answers(authority: &Authority, kind: &str) -> Vec<Canned> {
    let url = |path: &str| authority.url(path);
    let order = |status: &str| {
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
            "challenges": [{ "type": kind, "url": url("/chall/1"), "token": "tok_1" }],
        })
    };
    let mut directory = canned(
        200,
        json!({ "newNonce": url("/nonce"), "newAccount": url("/account"), "newOrder": url("/order") }),
    );
    directory.headers.clear();
    vec![
        directory,
        canned(200, json!(null)),
        canned(200, json!(null)).with("location", &url("/acct/1")),
        canned(201, order("pending")).with("location", &url("/order/1")),
        canned(200, authorization("pending")),
        canned(200, json!({ "status": "processing" })).with("retry-after", "0"),
        canned(200, authorization("valid")),
        canned(200, order("ready")),
        canned(200, order("valid")),
        // The chain, which the hook writes when the finalize request arrives.
        canned(200, json!(null)),
    ]
}

/// The sinks of a test: a log of TLS-ALPN-01 calls, a source generation, and a publisher that
/// serves only under the generation the order started with, as the binary does.
pub(crate) struct Fixture {
    pub(crate) sinks: Sinks,
    pub(crate) generation: Arc<AtomicU64>,
    pub(crate) tls_alpn01: Arc<Mutex<Vec<(String, bool)>>>,
    pub(crate) published: Arc<Mutex<Vec<Issuance>>>,
    /// The events a renewal task reported.
    pub(crate) events: Arc<Mutex<Vec<crate::task::Event>>>,
}

pub(crate) fn fixture() -> Fixture {
    let generation = Arc::new(AtomicU64::new(1));
    let tls_alpn01: Arc<Mutex<Vec<(String, bool)>>> = Arc::default();
    let published: Arc<Mutex<Vec<Issuance>>> = Arc::default();
    let (inserts, removes, served, current) = (
        Arc::clone(&tls_alpn01),
        Arc::clone(&tls_alpn01),
        Arc::clone(&published),
        Arc::clone(&generation),
    );
    let sinks = Sinks {
        http01: Http01Tokens::default(),
        insert_tls_alpn01: Arc::new(move |name: &str, _certificate, _key| {
            inserts.lock().unwrap().push((name.to_owned(), true));
            Ok(())
        }),
        remove_tls_alpn01: Arc::new(move |name: &str| {
            removes.lock().unwrap().push((name.to_owned(), false));
        }),
        place_dns01: Arc::new(|_name: &str, _value: &str| {
            Err(crate::run::Dns01PlaceError::NotHeld {
                zone: String::from("example-net"),
            })
        }),
        name_servers_dns01: Arc::new(|_zone: &str| {
            Box::pin(async {
                Err(crate::run::Dns01NameServersError::NotHeld {
                    zone: String::from("example-net"),
                })
            })
        }),
        probe_dns01: Arc::new(|_address, _expect| {
            Box::pin(async { crate::run::Probed::NoAnswer(String::from("a test serves no zone")) })
        }),
        submit_dns01: Arc::new(|_request: crate::run::Dns01Request| {
            Box::pin(async {
                tadoru_core::acme::AcmeOutcome::RefusedFinal(String::from("a test serves no zone"))
            })
        }),
        publish: Arc::new(
            move |started: u64,
                  issuance: &Issuance,
                  write: &mut dyn FnMut() -> Result<(), crate::store::StoreError>|
                  -> Result<bool, crate::run::PublishError> {
                if started != current.load(Ordering::SeqCst) {
                    return Ok(false);
                }
                write()?;
                served.lock().unwrap().push(issuance.clone());
                Ok(true)
            },
        ),
    };
    Fixture {
        sinks,
        generation,
        tls_alpn01,
        published,
        events: Arc::default(),
    }
}

/// An applier of DNS-01 records in memory, for the tests of the five steps. It places a name at
/// `_acme-challenge` and its base in `example-net`, keeps the records that stand, gives the
/// outcomes of `script` first, and records each request with whether `challenges.toml` held its
/// line when it came.
#[derive(Default)]
pub(crate) struct Dns01Fake {
    /// The records that stand: the owner and the value.
    pub(crate) records: Vec<(String, String)>,
    /// Each request, and whether its line held its id when it came.
    pub(crate) requests: Vec<(crate::run::Dns01Request, bool)>,
    /// The outcomes to give, the first first. With none left, the applier works.
    pub(crate) script: std::collections::VecDeque<tadoru_core::acme::AcmeOutcome>,
    /// How long each request takes, the first first, before its outcome. With none left, none.
    pub(crate) delays: std::collections::VecDeque<std::time::Duration>,
    /// The request at which `challenges.toml` becomes a directory, so the store fails after.
    pub(crate) break_lines_at: Option<usize>,
    /// The request at which the clock of the test stops, so the rest of the test runs on paused
    /// time, with no exchange of the authority left to wait for. The test runs on one thread.
    pub(crate) pause_at: Option<usize>,
    /// The alias that each placement names, where there is one.
    pub(crate) alias: Option<crate::run::Dns01Alias>,
    /// The negative lifetime of the zone of each placement. Zero where a test sets none.
    pub(crate) negative_ttl: std::time::Duration,
    /// The name servers of each zone. A zone not named here has one, `ns.example.net` at
    /// 192.0.2.53.
    pub(crate) servers: std::collections::HashMap<String, Vec<crate::run::NameServer>>,
    /// How long the name servers of a zone take to come. None where a test sets none.
    pub(crate) servers_delay: Option<std::time::Duration>,
    /// How long each probe of an address takes. None where a test sets none.
    pub(crate) probe_delays: std::collections::HashMap<std::net::IpAddr, std::time::Duration>,
    /// Each probe, as it came.
    pub(crate) probes: Vec<(std::net::IpAddr, crate::run::Expect)>,
    /// The answers of each address to its probes, the first first. With none left, it passes.
    pub(crate) answers:
        std::collections::HashMap<std::net::IpAddr, std::collections::VecDeque<crate::run::Probed>>,
}

/// [`fixture`] with the applier of [`Dns01Fake`], which reads the lines under `root`.
pub(crate) fn dns01_fixture(root: &std::path::Path) -> (Fixture, Arc<Mutex<Dns01Fake>>) {
    use crate::run::{Dns01Change, Dns01Placement};
    use tadoru_core::acme::AcmeOutcome;
    let mut fixture = fixture();
    let fake: Arc<Mutex<Dns01Fake>> = Arc::default();
    let placing = Arc::clone(&fake);
    fixture.sinks.place_dns01 = Arc::new(move |name: &str, _value: &str| {
        let base = name.strip_prefix("*.").unwrap_or(name);
        let (alias, negative_ttl) = {
            let fake = placing.lock().unwrap();
            (fake.alias.clone(), fake.negative_ttl)
        };
        Ok(match alias {
            Some(alias) => Dns01Placement {
                zone: String::from("example-net"),
                owner: alias.target.clone(),
                alias: Some(alias),
                negative_ttl,
            },
            None => Dns01Placement {
                zone: String::from("example-net"),
                owner: format!("_acme-challenge.{base}."),
                alias: None,
                negative_ttl,
            },
        })
    });
    let serving = Arc::clone(&fake);
    fixture.sinks.name_servers_dns01 = Arc::new(move |zone: &str| {
        let (servers, delay) = {
            let fake = serving.lock().unwrap();
            (fake.servers.get(zone).cloned(), fake.servers_delay)
        };
        let servers = servers.unwrap_or_else(|| {
            vec![crate::run::NameServer {
                name: String::from("ns.example.net."),
                addresses: vec![std::net::IpAddr::from([192, 0, 2, 53])],
            }]
        });
        Box::pin(async move {
            if let Some(delay) = delay {
                tokio::time::sleep(delay).await;
            }
            Ok(servers)
        })
    });
    let probing = Arc::clone(&fake);
    fixture.sinks.probe_dns01 = Arc::new(move |address, expect| {
        let mut fake = probing.lock().unwrap();
        fake.probes.push((address, expect));
        let probed = fake
            .answers
            .get_mut(&address)
            .and_then(std::collections::VecDeque::pop_front)
            .unwrap_or(crate::run::Probed::Passed);
        let delay = fake.probe_delays.get(&address).copied();
        Box::pin(async move {
            if let Some(delay) = delay {
                tokio::time::sleep(delay).await;
            }
            probed
        })
    });
    let (applier, store) = (Arc::clone(&fake), crate::store::Store::new(root));
    let lines_at = root.join("pki/acme/challenges.toml");
    fixture.sinks.submit_dns01 = Arc::new(move |request: crate::run::Dns01Request| {
        let lines = store.challenges().unwrap_or_default();
        let lined = lines.iter().any(|line| match &request.change {
            Dns01Change::Add { .. } => line.add == request.id.as_str(),
            Dns01Change::Remove { add, .. } => {
                line.add == add.as_str() && line.removal.as_deref() == Some(request.id.as_str())
            }
        });
        let delay = {
            let mut fake = applier.lock().unwrap();
            fake.requests.push((request.clone(), lined));
            if fake.break_lines_at == Some(fake.requests.len() - 1) {
                std::fs::remove_file(&lines_at).unwrap();
                std::fs::create_dir(&lines_at).unwrap();
            }
            if fake.pause_at == Some(fake.requests.len() - 1) {
                tokio::time::pause();
            }
            fake.delays.pop_front()
        };
        let applier = Arc::clone(&applier);
        Box::pin(async move {
            if let Some(delay) = delay {
                tokio::time::sleep(delay).await;
            }
            let mut fake = applier.lock().unwrap();
            fake.script
                .pop_front()
                .unwrap_or_else(|| match &request.change {
                    Dns01Change::Add { owner, value, .. } => {
                        fake.records.push((owner.clone(), value.clone()));
                        AcmeOutcome::Applied
                    }
                    Dns01Change::Remove { owner, value, .. } => {
                        let before = fake.records.len();
                        fake.records
                            .retain(|record| record != &(owner.clone(), value.clone()));
                        match fake.records.len() < before {
                            true => AcmeOutcome::Applied,
                            false => AcmeOutcome::Gone,
                        }
                    }
                })
        })
    });
    (fixture, fake)
}

/// The answers of a whole DNS-01 order of `example.net` and `*.example.net`, two authorizations
/// that are pending, each with its own challenge.
pub(crate) fn dns01_answers(authority: &Authority) -> Vec<Canned> {
    let url = |path: &str| authority.url(path);
    let order = |status: &str| {
        json!({
            "status": status,
            "identifiers": [
                { "type": "dns", "value": "example.net" },
                { "type": "dns", "value": "*.example.net" },
            ],
            "authorizations": [url("/authz/1"), url("/authz/2")],
            "finalize": url("/order/1/finalize"),
            "certificate": url("/cert/1"),
        })
    };
    let authorization = |status: &str, at: u8| {
        json!({
            "status": status,
            "identifier": { "type": "dns", "value": "example.net" },
            "wildcard": at == 2,
            "challenges": [{
                "type": "dns-01",
                "url": url(&format!("/chall/{at}")),
                "token": format!("tok_{at}"),
            }],
        })
    };
    let mut directory = canned(
        200,
        json!({ "newNonce": url("/nonce"), "newAccount": url("/account"), "newOrder": url("/order") }),
    );
    directory.headers.clear();
    vec![
        directory,
        canned(200, json!(null)),
        canned(200, json!(null)).with("location", &url("/acct/1")),
        canned(201, order("pending")).with("location", &url("/order/1")),
        canned(200, authorization("pending", 1)),
        canned(200, authorization("pending", 2)),
        canned(200, json!({ "status": "pending" })).with("retry-after", "0"),
        canned(200, json!({ "status": "processing" })).with("retry-after", "0"),
        canned(200, authorization("valid", 1)),
        canned(200, authorization("valid", 2)),
        canned(200, order("ready")),
        canned(200, order("valid")),
        // The chain, which the hook writes when the finalize request arrives.
        canned(200, json!(null)),
    ]
}

/// The log of this thread from here on, at the info level and above, kept in memory, until the
/// guard drops. A test on the runtime of one thread sees the log of every task it spawns.
pub(crate) fn captured() -> (tracing::subscriber::DefaultGuard, Arc<Mutex<Vec<u8>>>) {
    captured_as(false)
}

/// [`captured`] in the text form or the JSON form of the log.
pub(crate) fn captured_as(json: bool) -> (tracing::subscriber::DefaultGuard, Arc<Mutex<Vec<u8>>>) {
    #[derive(Clone, Default)]
    struct Kept(Arc<Mutex<Vec<u8>>>);
    impl std::io::Write for Kept {
        fn write(&mut self, buffer: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buffer);
            Ok(buffer.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Kept {
        type Writer = Self;
        fn make_writer(&'a self) -> Self::Writer {
            self.clone()
        }
    }
    // A second dispatcher for the whole binary, so a callsite that another thread met first still
    // reads as wanted here.
    static SECOND: std::sync::LazyLock<tracing::Dispatch> = std::sync::LazyLock::new(|| {
        tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default())
    });
    std::sync::LazyLock::force(&SECOND);
    let kept = Kept::default();
    let builder = tracing_subscriber::fmt()
        .with_writer(kept.clone())
        .with_ansi(false)
        .with_max_level(tracing::Level::INFO);
    let guard = match json {
        true => tracing::subscriber::set_default(builder.json().finish()),
        false => tracing::subscriber::set_default(builder.finish()),
    };
    (guard, kept.0)
}

/// The generation of the fixture, read as the renewal task reads it with the source.
pub(crate) fn started(fixture: &Fixture) -> u64 {
    fixture.generation.load(Ordering::SeqCst)
}

pub(crate) fn plan(authority: &Authority, challenge: ChallengeKind) -> Plan {
    Plan {
        directory: authority.url("/dir"),
        names: vec!["dns.example.net".to_owned()],
        contact: Vec::new(),
        challenge,
        replaces: None,
        dns01_skip: Vec::new(),
    }
}

/// The hook of a test: it issues the chain at the finalize request, and runs `also` on every
/// request.
pub(crate) fn hook(authority: &Authority, also: impl Fn(&Seen) + Send + 'static) {
    let answers = Arc::clone(&authority.answers);
    *authority.on_request.lock().unwrap() = Some(Box::new(move |seen: &Seen| {
        also(seen);
        if seen.path.ends_with("/finalize") {
            let chain = issue(seen, &["dns.example.net"]);
            if let Some(last) = answers.lock().unwrap().last_mut() {
                last.body = chain;
            }
        }
    }));
}
