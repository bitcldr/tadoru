//! A canned ACME authority for the tests of this crate: a TLS server on loopback that answers from
//! a list, in order, and records each request. Its certificate is made for the run, and a client of
//! [`Authority::client`] trusts it alone, so every handshake is a real one.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;

use http_body_util::{BodyExt, Full};
use hyper::body::Bytes;
use serde_json::json;
use tokio_rustls::rustls::RootCertStore;

use crate::client::Client;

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

impl Authority {
    pub(crate) async fn start(answers: Vec<Canned>) -> Self {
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
            port,
            roots,
            seen,
            answers: kept,
            on_request,
        }
    }

    pub(crate) fn url(&self, path: &str) -> String {
        format!("https://localhost:{}{path}", self.port)
    }

    pub(crate) fn client(&self) -> Client {
        Client::new(self.roots.clone(), "test")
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
