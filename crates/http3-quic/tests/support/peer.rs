//! The server of the tests of the glue, and the raw peers of quinn that write each octet by hand.
//! Each test file gives the server its handler of a request.

#![allow(dead_code)]

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use http3_quic::{BidiStream, Connection, Limits, Streams};
use quinn::VarInt;
use tokio::sync::mpsc;
use tokio::time::timeout;

/// The longest any wait of these tests takes.
pub const DEADLINE: Duration = Duration::from_secs(10);

/// What the server of the tests saw.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// A head did not resolve, or failed.
    NoHead,
    /// A handler started, with the path of its request.
    Entered(String),
    /// The body of a request failed to read.
    BodyFailed,
    /// The body of a request did not come within the wait of its handler.
    BodyLate,
    /// An answer after a failed body: whether it went out.
    Answered(bool),
    /// A write that waited for credit: whether it failed.
    WriteFailed(bool),
    /// The send side of a request was stopped, as `Stop` writes it.
    Stopped(String),
}

/// The request stream of a handler.
pub type Stream = h3::server::RequestStream<BidiStream<Bytes>, Bytes>;

/// What a handler gets: the request, its stream, the handle of its connection, and the events.
pub struct Asked {
    pub request: http::Request<()>,
    pub stream: Stream,
    pub streams: Streams,
    pub events: mpsc::UnboundedSender<Event>,
}

pub struct Served {
    pub address: SocketAddr,
    pub root: rustls::pki_types::CertificateDer<'static>,
    pub streams: Arc<Mutex<Vec<Streams>>>,
    pub events: mpsc::UnboundedReceiver<Event>,
}

impl Served {
    pub async fn event(&mut self) -> Event {
        timeout(DEADLINE, self.events.recv())
            .await
            .expect("an event in time")
            .expect("the server is there")
    }

    /// The handle of the connection that opened `nth`, from 0.
    pub async fn streams(&self, nth: usize) -> Streams {
        timeout(DEADLINE, async {
            loop {
                if let Some(streams) = self.streams.lock().unwrap().get(nth).cloned() {
                    return streams;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap()
    }
}

/// Wait until `holds` does, within the deadline.
pub async fn until(mut holds: impl FnMut() -> bool) {
    timeout(DEADLINE, async {
        while !holds() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("the state in time");
}

/// A server of `h3` on the glue, with `limits`, which drops a head that has not resolved within
/// `head` of its accept, and hands each request that resolved to `handle`.
pub fn serve<F, Fut>(limits: Limits, head: Duration, handle: F) -> Served
where
    F: Fn(Asked) -> Fut + Clone + Send + Sync + 'static,
    Fut: std::future::Future<Output = ()> + Send + 'static,
{
    let key = rcgen::KeyPair::generate().unwrap();
    let mut params = rcgen::CertificateParams::new(vec![String::from("example.test")]).unwrap();
    params.distinguished_name = rcgen::DistinguishedName::new();
    let certificate = params.self_signed(&key).unwrap();
    let root = certificate.der().clone();
    let mut tls = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
        vec![root.clone()],
        rustls::pki_types::PrivateKeyDer::Pkcs8(key.serialize_der().into()),
    )
    .unwrap();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(tls).unwrap();
    let mut config = quinn::ServerConfig::with_crypto(Arc::new(crypto));
    let mut transport = quinn::TransportConfig::default();
    transport
        .max_concurrent_bidi_streams(VarInt::from_u32(100))
        .max_concurrent_uni_streams(VarInt::from_u32(8))
        .stream_receive_window(VarInt::from_u32(64 * 1024))
        .receive_window(VarInt::from_u32(256 * 1024));
    config.transport_config(Arc::new(transport));
    config.migration(false);
    let endpoint = quinn::Endpoint::server(config, "127.0.0.1:0".parse().unwrap()).unwrap();
    let address = endpoint.local_addr().unwrap();
    let streams = Arc::new(Mutex::new(Vec::new()));
    let (sender, events) = mpsc::unbounded_channel();
    let kept = Arc::clone(&streams);
    tokio::spawn(async move {
        while let Some(incoming) = endpoint.accept().await {
            let Ok(connection) = incoming.await else {
                continue;
            };
            let glue = Connection::new(connection, limits);
            let handle_of = glue.streams();
            kept.lock().unwrap().push(handle_of.clone());
            let sender = sender.clone();
            let handle = handle.clone();
            tokio::spawn(async move {
                let Ok(mut server) = http3_quic::builder().build::<_, Bytes>(glue).await else {
                    return;
                };
                while let Ok(Some(resolver)) = server.accept().await {
                    let deadline = tokio::time::Instant::now() + head;
                    let (streams, events, handle) =
                        (handle_of.clone(), sender.clone(), handle.clone());
                    tokio::spawn(async move {
                        let resolved =
                            tokio::time::timeout_at(deadline, resolver.resolve_request()).await;
                        let Ok(Ok((request, stream))) = resolved else {
                            let _ = events.send(Event::NoHead);
                            return;
                        };
                        let _ = events.send(Event::Entered(request.uri().path().to_owned()));
                        handle(Asked {
                            request,
                            stream,
                            streams,
                            events,
                        })
                        .await;
                    });
                }
            });
        }
    });
    Served {
        address,
        root,
        streams,
        events,
    }
}

/// Answer `status` with `body` on `stream`, and end it.
pub async fn reply(
    stream: &mut Stream,
    status: u16,
    body: &[u8],
) -> Result<(), h3::error::StreamError> {
    let response = http::Response::builder().status(status).body(()).unwrap();
    stream.send_response(response).await?;
    if !body.is_empty() {
        stream.send_data(Bytes::copy_from_slice(body)).await?;
    }
    stream.finish().await
}

/// A control stream with SETTINGS first.
pub async fn control(connection: &quinn::Connection) -> quinn::SendStream {
    let mut send = connection.open_uni().await.unwrap();
    send.write_all(&[0x00, 0x04, 0x00]).await.unwrap();
    send
}

/// Write `pattern` on `send` again and again, as a peer that never pauses, until the stream
/// fails or the task is aborted.
pub fn flood(mut send: quinn::SendStream, pattern: &[u8]) -> tokio::task::JoinHandle<()> {
    let chunk = pattern.repeat(16 * 1024 / pattern.len().max(1));
    tokio::spawn(async move { while send.write_all(&chunk).await.is_ok() {} })
}

/// A raw peer: a connection of quinn with the ALPN of HTTP/3, and no HTTP/3 of its own.
pub async fn raw(served: &Served) -> quinn::Connection {
    raw_with(served, quinn::TransportConfig::default()).await
}

/// [`raw`], with `transport`.
pub async fn raw_with(served: &Served, transport: quinn::TransportConfig) -> quinn::Connection {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(served.root.clone()).unwrap();
    let mut tls = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls).unwrap();
    let mut config = quinn::ClientConfig::new(Arc::new(crypto));
    config.transport_config(Arc::new(transport));
    let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    endpoint.set_default_client_config(config);
    let connection = endpoint
        .connect(served.address, "example.test")
        .unwrap()
        .await
        .unwrap();
    // The endpoint lives as long as its connection.
    tokio::spawn({
        let connection = connection.clone();
        async move {
            connection.closed().await;
            drop(endpoint);
        }
    });
    connection
}

/// A QUIC varint, in its shortest form (RFC 9000 section 16).
pub fn varint(value: u64) -> Vec<u8> {
    match value {
        0..64 => vec![u8::try_from(value).unwrap()],
        64..16_384 => (0x4000 | u16::try_from(value).unwrap())
            .to_be_bytes()
            .to_vec(),
        16_384..1_073_741_824 => (0x8000_0000 | u32::try_from(value).unwrap())
            .to_be_bytes()
            .to_vec(),
        _ => (0xc000_0000_0000_0000 | value).to_be_bytes().to_vec(),
    }
}

/// A frame of `kind` with `payload`.
pub fn frame(kind: u64, payload: &[u8]) -> Vec<u8> {
    [
        varint(kind),
        varint(u64::try_from(payload.len()).unwrap()),
        payload.to_vec(),
    ]
    .concat()
}

/// A QPACK integer with a prefix of `bits` bits under `flags` (RFC 9204 section 4.1.1).
pub fn qpack_int(flags: u8, bits: u32, value: usize) -> Vec<u8> {
    let most = (1_usize << bits) - 1;
    if value < most {
        return vec![flags | u8::try_from(value).unwrap()];
    }
    let mut out = vec![flags | u8::try_from(most).unwrap()];
    let mut rest = value - most;
    while rest >= 128 {
        out.push(u8::try_from(rest % 128).unwrap() | 0x80);
        rest /= 128;
    }
    out.push(u8::try_from(rest).unwrap());
    out
}

/// The HEADERS frame of a request of `method` (17 is GET, 20 is POST in the static table) to
/// `path`, with a field `user-agent` of `padding` octets where it is not 0.
pub fn head(method: usize, path: &str, padding: usize) -> Vec<u8> {
    let mut section = vec![0x00, 0x00];
    section.extend(qpack_int(0xc0, 6, method));
    section.extend(qpack_int(0xc0, 6, 23)); // :scheme https
    section.extend(qpack_int(0x50, 4, 1)); // :path, a literal
    section.extend(qpack_int(0x00, 7, path.len()));
    section.extend(path.as_bytes());
    section.extend(qpack_int(0x50, 4, 0)); // :authority, a literal
    section.extend(qpack_int(0x00, 7, 12));
    section.extend(b"example.test");
    if padding > 0 {
        section.extend(qpack_int(0x50, 4, 95)); // user-agent, a literal
        section.extend(qpack_int(0x00, 7, padding));
        section.extend(vec![b'a'; padding]);
    }
    frame(0x01, &section)
}

pub const GET: usize = 17;
pub const POST: usize = 20;

/// Everything of the answer of `recv`, to its end.
pub async fn answer_of(recv: &mut quinn::RecvStream) -> Result<Vec<u8>, quinn::ReadError> {
    let mut out = Vec::new();
    let mut part = vec![0; 16 * 1024];
    loop {
        match timeout(DEADLINE, recv.read(&mut part))
            .await
            .expect("an answer in time")?
        {
            Some(read) => out.extend_from_slice(&part[..read]),
            None => return Ok(out),
        }
    }
}

/// Ask `path` on a new stream of `connection` with no body, and give the answer: a HEADERS frame
/// first, then the DATA of its body.
pub async fn ask(connection: &quinn::Connection, path: &str) -> Vec<u8> {
    let (mut send, mut recv) = connection.open_bi().await.unwrap();
    send.write_all(&head(GET, path, 0)).await.unwrap();
    send.finish().unwrap();
    let answer = answer_of(&mut recv).await.unwrap();
    assert_eq!(
        answer.first(),
        Some(&0x01),
        "an answer begins with HEADERS: {answer:02x?}"
    );
    answer
}

/// The code of the reset of `recv`.
pub async fn reset_of(recv: &mut quinn::RecvStream) -> u64 {
    match answer_of(recv).await {
        Err(quinn::ReadError::Reset(code)) => code.into_inner(),
        other => panic!("no reset: {other:?}"),
    }
}

/// The code that the server closed `connection` with.
pub async fn closed_with(connection: &quinn::Connection) -> u64 {
    match timeout(DEADLINE, connection.closed())
        .await
        .expect("a close in time")
    {
        quinn::ConnectionError::ApplicationClosed(close) => close.error_code.into_inner(),
        other => panic!("no close of the application: {other:?}"),
    }
}

pub fn limits() -> Limits {
    Limits::for_streams(100)
}
