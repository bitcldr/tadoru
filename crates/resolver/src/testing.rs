//! What the tests of other crates borrow from this one: the signed tree of the chase, a resolver on
//! loopback that answers over DNS over TLS, DNS over HTTPS on HTTP/2 or HTTP/3, or DNS over QUIC,
//! the fake proxies of the outbound proxy, and the fake primaries of a transfer over TLS and QUIC.
//! The `test-signing` feature lends them. Nothing here is on a production path, and no production
//! code calls it.
//!
//! The servers of the tests of `dot.rs`, `doh.rs` and `doq.rs` stay there, because each test of a
//! transport serves its connections by hand. A server here answers each query with what a function
//! of the test gives, so a test elsewhere can put a whole zone behind an encrypted upstream.

#![allow(clippy::expect_used)]

use std::net::SocketAddr;
use std::sync::Arc;

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper_util::rt::{TokioExecutor, TokioIo};
use quinn::crypto::rustls::QuicServerConfig;
use rustls::RootCertStore;
use rustls::pki_types::PrivateKeyDer;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;

pub use crate::chase::testing::{NOW, Signed};
/// A fake SOCKS5 proxy and a fake HTTP proxy on loopback, which tunnel every destination to one
/// origin and record what they were asked.
pub use crate::proxy::fake as proxy;

pub mod xot;
pub mod xot_quic;

/// The answer to each query: the bytes of the query in, the bytes of the reply out.
type Answer = Arc<dyn Fn(&[u8]) -> Vec<u8> + Send + Sync>;

/// A resolver on 127.0.0.1 that answers over an encrypted transport, with a certificate made for
/// the test. A client reaches it by [`Peer::NAME`] at [`Peer::socket`] and trusts
/// [`Peer::roots`]. It takes no new connection once it is dropped.
pub struct Peer {
    /// Where it listens.
    pub socket: SocketAddr,
    /// The root that its certificate needs, and nothing else.
    pub roots: RootCertStore,
    accepting: JoinHandle<()>,
}

impl Peer {
    /// The name that the certificate holds.
    pub const NAME: &str = "dns.example.test";

    /// The other name that the certificate holds: a name under `.invalid`, which this machine
    /// cannot resolve, for a test whose upstream a SOCKS5 proxy reaches by its name.
    pub const PROXIED_NAME: &str = "dns.proxied.invalid";

    /// The path of the URL that [`Peer::over_https`] and [`Peer::over_http3`] answer at.
    pub const PATH: &str = "/dns-query";

    /// A server of DNS over TLS (RFC 7858). Each query arrives with its length field, as on TCP,
    /// and goes back the same way with the reply that `answer` gives.
    pub async fn over_tls(answer: impl Fn(&[u8]) -> Vec<u8> + Send + Sync + 'static) -> Self {
        let answer: Answer = Arc::new(answer);
        let (config, roots) = server_config(b"dot", rustls::DEFAULT_VERSIONS);
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("a port on loopback");
        let socket = listener.local_addr().expect("the address of the port");
        let accepting = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let (acceptor, answer) = (acceptor.clone(), Arc::clone(&answer));
                tokio::spawn(async move {
                    // A refused handshake ends this connection, and the next is served.
                    let Ok(mut stream) = acceptor.accept(stream).await else {
                        return;
                    };
                    loop {
                        let mut length = [0u8; 2];
                        if stream.read_exact(&mut length).await.is_err() {
                            break;
                        }
                        let mut query = vec![0u8; usize::from(u16::from_be_bytes(length))];
                        if stream.read_exact(&mut query).await.is_err() {
                            break;
                        }
                        if stream.write_all(&framed(&answer(&query))).await.is_err()
                            || stream.flush().await.is_err()
                        {
                            break;
                        }
                    }
                });
            }
        });
        Self {
            socket,
            roots,
            accepting,
        }
    }

    /// A server of DNS over HTTPS on HTTP/2 (RFC 8484). A POST to [`Peer::PATH`] carries a query
    /// as its body, and the reply that `answer` gives is the body of the response. Any other
    /// request gets 404.
    pub async fn over_https(answer: impl Fn(&[u8]) -> Vec<u8> + Send + Sync + 'static) -> Self {
        let answer: Answer = Arc::new(answer);
        let (config, roots) = server_config(b"h2", rustls::DEFAULT_VERSIONS);
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("a port on loopback");
        let socket = listener.local_addr().expect("the address of the port");
        let accepting = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let (acceptor, answer) = (acceptor.clone(), Arc::clone(&answer));
                tokio::spawn(async move {
                    let Ok(stream) = acceptor.accept(stream).await else {
                        return;
                    };
                    let service = hyper::service::service_fn(move |request| {
                        let answer = Arc::clone(&answer);
                        async move {
                            let response = respond(request, &answer).await;
                            Ok::<_, std::convert::Infallible>(response)
                        }
                    });
                    let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                        .serve_connection(TokioIo::new(stream), service)
                        .await;
                });
            }
        });
        Self {
            socket,
            roots,
            accepting,
        }
    }

    /// A server of DNS over QUIC (RFC 9250). Each query comes on a stream of its own with its
    /// length field, and the reply that `answer` gives goes back on that stream, the same way.
    pub async fn over_quic(answer: impl Fn(&[u8]) -> Vec<u8> + Send + Sync + 'static) -> Self {
        let answer: Answer = Arc::new(answer);
        // QUIC carries TLS 1.3 alone (RFC 9001 section 4.2).
        let (tls, roots) = server_config(b"doq", &[&rustls::version::TLS13]);
        let crypto = QuicServerConfig::try_from(Arc::new(tls)).expect("a QUIC server config");
        let config = quinn::ServerConfig::with_crypto(Arc::new(crypto));
        let endpoint = quinn::Endpoint::server(config, SocketAddr::from(([127, 0, 0, 1], 0)))
            .expect("a port on loopback");
        let socket = endpoint.local_addr().expect("the address of the port");
        let accepting = tokio::spawn(async move {
            while let Some(incoming) = endpoint.accept().await {
                let answer = Arc::clone(&answer);
                tokio::spawn(async move {
                    let Ok(connection) = incoming.await else {
                        return;
                    };
                    while let Ok((mut send, mut recv)) = connection.accept_bi().await {
                        let answer = Arc::clone(&answer);
                        tokio::spawn(async move {
                            let Ok(bytes) = recv.read_to_end(2 + 65_535).await else {
                                return;
                            };
                            // The length field names the whole query (RFC 9250 section 4.2).
                            let Some(query) = bytes.get(2..) else {
                                return;
                            };
                            if usize::from(u16::from_be_bytes([bytes[0], bytes[1]])) != query.len()
                            {
                                return;
                            }
                            let _ = send.write_all(&framed(&answer(query))).await;
                            let _ = send.finish();
                            // Wait until the client read it all, so a drop does not reset it.
                            let _ = send.stopped().await;
                        });
                    }
                });
            }
        });
        Self {
            socket,
            roots,
            accepting,
        }
    }
}

impl Peer {
    /// A server of DNS over HTTPS on HTTP/3 (RFC 8484, RFC 9114). A POST to [`Peer::PATH`] carries
    /// a query as its body, and the reply that `answer` gives is the body of the response, as for
    /// [`Peer::over_https`]. It runs `h3` on the glue of this crate.
    pub async fn over_http3(answer: impl Fn(&[u8]) -> Vec<u8> + Send + Sync + 'static) -> Self {
        use bytes::Buf;
        let answer: Answer = Arc::new(answer);
        let (tls, roots) = server_config(b"h3", &[&rustls::version::TLS13]);
        let crypto = QuicServerConfig::try_from(Arc::new(tls)).expect("a QUIC server config");
        let config = quinn::ServerConfig::with_crypto(Arc::new(crypto));
        let endpoint = quinn::Endpoint::server(config, SocketAddr::from(([127, 0, 0, 1], 0)))
            .expect("a port on loopback");
        let socket = endpoint.local_addr().expect("the address of the port");
        let accepting = tokio::spawn(async move {
            while let Some(incoming) = endpoint.accept().await {
                let answer = Arc::clone(&answer);
                tokio::spawn(async move {
                    let Ok(connection) = incoming.await else {
                        return;
                    };
                    let Ok(mut h3) = h3::server::builder()
                        .build::<_, Bytes>(crate::http3_quic::Connection::new(connection))
                        .await
                    else {
                        return;
                    };
                    while let Ok(Some(resolver)) = h3.accept().await {
                        let answer = Arc::clone(&answer);
                        tokio::spawn(async move {
                            let Ok((request, mut stream)) = resolver.resolve_request().await else {
                                return;
                            };
                            let mut query = Vec::new();
                            while let Ok(Some(mut chunk)) = stream.recv_data().await {
                                query.extend_from_slice(&chunk.copy_to_bytes(chunk.remaining()));
                            }
                            let asked = request.method() == http::Method::POST
                                && request.uri().path() == Peer::PATH;
                            let (status, body) = match asked {
                                true => (http::StatusCode::OK, answer(&query)),
                                false => (http::StatusCode::NOT_FOUND, Vec::new()),
                            };
                            let head = http::Response::builder()
                                .status(status)
                                .header(http::header::CONTENT_TYPE, "application/dns-message")
                                .body(())
                                .expect("a response of the test");
                            if stream.send_response(head).await.is_ok()
                                && stream.send_data(Bytes::from(body)).await.is_ok()
                            {
                                let _ = stream.finish().await;
                            }
                        });
                    }
                });
            }
        });
        Self {
            socket,
            roots,
            accepting,
        }
    }
}

impl Drop for Peer {
    fn drop(&mut self) {
        self.accepting.abort();
    }
}

/// The response of [`Peer::over_https`] to one request.
async fn respond(
    request: http::Request<hyper::body::Incoming>,
    answer: &Answer,
) -> http::Response<Full<Bytes>> {
    let asked = request.method() == http::Method::POST && request.uri().path() == Peer::PATH;
    let body = match asked {
        true => request.into_body().collect().await.ok(),
        false => None,
    };
    let response = match body {
        Some(body) => http::Response::builder()
            .header(http::header::CONTENT_TYPE, "application/dns-message")
            .body(Full::new(Bytes::from(answer(&body.to_bytes())))),
        None => http::Response::builder()
            .status(http::StatusCode::NOT_FOUND)
            .body(Full::new(Bytes::new())),
    };
    response.expect("a response of the test")
}

/// The TLS side of a server that offers `alpn` over `versions`, with a self-signed certificate for
/// [`Peer::NAME`], and the root store that trusts it. The certificate is made in the test rather
/// than read from a file, because a key in the repository trips a secret scanner.
fn server_config(
    alpn: &[u8],
    versions: &[&'static rustls::SupportedProtocolVersion],
) -> (rustls::ServerConfig, RootCertStore) {
    let key = rcgen::KeyPair::generate().expect("a key");
    let mut params =
        rcgen::CertificateParams::new(vec![Peer::NAME.to_owned(), Peer::PROXIED_NAME.to_owned()])
            .expect("names a test wrote");
    params.distinguished_name = rcgen::DistinguishedName::new();
    let certificate = params.self_signed(&key).expect("a certificate");
    let mut roots = RootCertStore::empty();
    roots
        .add(certificate.der().clone())
        .expect("a root the store takes");
    let mut config = rustls::ServerConfig::builder_with_provider(crate::crypto::tls_provider())
        .with_protocol_versions(versions)
        .expect("versions the provider has")
        .with_no_client_auth()
        .with_single_cert(
            vec![certificate.der().clone()],
            PrivateKeyDer::Pkcs8(key.serialize_der().into()),
        )
        .expect("the certificate of the test");
    config.alpn_protocols = vec![alpn.to_vec()];
    (config, roots)
}

/// `message` with the length field in front that TCP, TLS and QUIC carry.
fn framed(message: &[u8]) -> Vec<u8> {
    let length = u16::try_from(message.len()).expect("a reply that fits a length field");
    let mut bytes = length.to_be_bytes().to_vec();
    bytes.extend_from_slice(message);
    bytes
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::time::Duration;

    use dns_proto::{Class, Message, Name, Question, RData, Record, RecordType, Ttl};
    use rustls::pki_types::ServerName;

    use super::*;
    use crate::{
        Encrypted, Request, Resolution, RetryPolicy, TlsClients, Upstream, UpstreamClient,
        UpstreamHealth,
    };

    /// An answer of `192.0.2.7` to any question, as the bytes of a reply.
    fn answering(query: &[u8]) -> Vec<u8> {
        let query = Message::parse(query).unwrap();
        let mut reply = Message::response_to(&query, 1232).into_owned();
        reply.answers.push(Record::new(
            query.questions[0].name.clone().into_owned(),
            Class::IN,
            Ttl::new(300).unwrap(),
            RData::A([192, 0, 2, 7].into()),
        ));
        let mut out = Vec::new();
        reply.write(&mut out).unwrap();
        out
    }

    /// Each server answers the client of this crate over its own protocol, with what its function
    /// gives, by the name and the root that it hands out.
    #[tokio::test]
    async fn each_peer_answers_the_client_over_its_protocol() {
        let name = || ServerName::try_from(Peer::NAME).unwrap();
        let tls = Peer::over_tls(answering).await;
        let https = Peer::over_https(answering).await;
        let quic = Peer::over_quic(answering).await;
        let path = tadoru_core::UrlPath::parse(Peer::PATH).unwrap();
        let cases = [
            ("tls", Upstream::tls(name(), [tls.socket]), &tls.roots),
            (
                "https",
                Upstream::https(name(), path, [https.socket]),
                &https.roots,
            ),
            ("quic", Upstream::quic(name(), [quic.socket]), &quic.roots),
        ];
        for (label, upstream, roots) in cases {
            let resolution = Resolution::new(
                UpstreamClient::new()
                    .with_timeout(Duration::from_secs(5))
                    .with_encrypted(Encrypted::new(&TlsClients::new(roots.clone()).unwrap())),
                RetryPolicy {
                    deadline: Duration::from_secs(10),
                    max_retries: 0,
                    backoff: Duration::ZERO,
                },
            );
            let request = Request::new(Question {
                name: Name::from_text("www.example").unwrap(),
                qtype: RecordType::A,
                qclass: Class::IN,
            });
            let reply = resolution
                .resolve(&request, &[upstream], &UpstreamHealth::new(&[]))
                .await
                .unwrap_or_else(|error| panic!("over {label}: {error}"));
            let answers: Vec<&RData<'_>> =
                reply.answers.iter().map(|record| &record.rdata).collect();
            assert_eq!(answers, [&RData::A([192, 0, 2, 7].into())], "over {label}");
        }
    }
}
