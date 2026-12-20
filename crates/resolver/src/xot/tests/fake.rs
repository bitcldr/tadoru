//! A fake encrypted primary on loopback, over tokio-rustls, and the certificates of the tests.
//!
//! A test sets the versions of TLS, the ALPN, the certified key that the fake shows, which can
//! pair a leaf with a key that is not its own, and whether it asks for a client certificate. The
//! fake records, for each connection, the source, the server name, the kind of the handshake, the
//! pin of the client leaf and the plaintext octets that it read.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use dns_proto::KeyPin;
use rustls::client::danger::HandshakeSignatureValid;
use rustls::crypto::WebPkiSupportedAlgorithms;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls::{
    DigitallySignedStruct, DistinguishedName, HandshakeKind, RootCertStore, SignatureScheme,
    SupportedProtocolVersion,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;

use crate::xot::pin_of;

/// A leaf and its key, in DER.
pub(crate) struct Cert {
    pub(crate) chain: Vec<CertificateDer<'static>>,
    pub(crate) key: PrivateKeyDer<'static>,
}

impl Cert {
    /// The pin of the leaf.
    pub(crate) fn pin(&self) -> KeyPin {
        pin_of(&self.chain[0]).expect("a leaf that reads")
    }

    /// The certified key of the leaf with its own key.
    pub(crate) fn certified(&self) -> Arc<CertifiedKey> {
        self.with_key_of(self)
    }

    /// The certified key of this chain with the key of `other`, which rustls does not check, so the
    /// fake signs the handshake with a key that is not the one of its leaf.
    pub(crate) fn with_key_of(&self, other: &Cert) -> Arc<CertifiedKey> {
        let key = crate::crypto::tls_provider()
            .key_provider
            .load_private_key(other.key.clone_key())
            .expect("a key that loads");
        Arc::new(CertifiedKey::new(self.chain.clone(), key))
    }
}

/// A leaf that signs itself, for `names`: host names or IP addresses.
pub(crate) fn self_signed(names: &[&str]) -> Cert {
    let key = rcgen::KeyPair::generate().expect("a key");
    let params = rcgen::CertificateParams::new(owned(names)).expect("names of a test");
    let certificate = params.self_signed(&key).expect("a certificate");
    Cert {
        chain: vec![certificate.der().clone()],
        key: PrivateKeyDer::Pkcs8(key.serialize_der().into()),
    }
}

fn owned(names: &[&str]) -> Vec<String> {
    names.iter().map(|name| (*name).to_owned()).collect()
}

/// An authority of the tests, which issues leaves under it.
pub(crate) struct Authority {
    params: rcgen::CertificateParams,
    key: rcgen::KeyPair,
    der: CertificateDer<'static>,
}

impl Authority {
    pub(crate) fn new() -> Self {
        let key = rcgen::KeyPair::generate().expect("a key");
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).expect("no names");
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let mut name = rcgen::DistinguishedName::new();
        // Each authority has a name of its own, so a chain never finds another one as its issuer.
        static MADE: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let made = MADE.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        name.push(
            rcgen::DnType::CommonName,
            format!("authority {made} of a test"),
        );
        params.distinguished_name = name;
        let der = params
            .self_signed(&key)
            .expect("an authority")
            .der()
            .clone();
        Self { params, key, der }
    }

    /// A leaf for `names`, with the authority after it in its chain.
    pub(crate) fn issue(&self, names: &[&str]) -> Cert {
        let key = rcgen::KeyPair::generate().expect("a key");
        let params = rcgen::CertificateParams::new(owned(names)).expect("names of a test");
        let issuer = rcgen::Issuer::from_params(&self.params, &self.key);
        let leaf = params.signed_by(&key, &issuer).expect("a leaf");
        Cert {
            chain: vec![leaf.der().clone(), self.der.clone()],
            key: PrivateKeyDer::Pkcs8(key.serialize_der().into()),
        }
    }

    /// The pin of the key of the authority.
    pub(crate) fn pin(&self) -> KeyPin {
        pin_of(&self.der).expect("an authority that reads")
    }

    /// A store of roots that holds this authority alone.
    pub(crate) fn roots(&self) -> Arc<RootCertStore> {
        let mut roots = RootCertStore::empty();
        roots.add(self.der.clone()).expect("a root");
        Arc::new(roots)
    }
}

/// Whether the fake asks for a client certificate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Clients {
    /// It asks for none.
    Off,
    /// It asks, and takes a client with none.
    Asked,
    /// It asks, and refuses a client with none.
    Required,
}

/// TLS 1.3 alone.
pub(crate) const TLS13: &[&SupportedProtocolVersion] = &[&rustls::version::TLS13];

/// TLS 1.2 alone.
pub(crate) const TLS12: &[&SupportedProtocolVersion] = &[&rustls::version::TLS12];

/// What the fake sends for one query: its frames, each with its length, and how.
#[derive(Debug, Clone, Default)]
pub(crate) struct Reply {
    /// The messages, each sent after its length of two octets.
    pub(crate) frames: Vec<Vec<u8>>,
    /// Octets after the frames, as they are, such as a frame cut short.
    pub(crate) raw: Vec<u8>,
    /// Whether every frame goes in one write, so the frames share one record of TLS.
    pub(crate) together: bool,
    /// Whether the fake closes the connection after the reply.
    pub(crate) close: bool,
    /// Whether that close is of TCP alone, with no close-notify.
    pub(crate) abrupt: bool,
}

impl Reply {
    /// `frames`, one write each.
    pub(crate) fn of(frames: Vec<Vec<u8>>) -> Self {
        Self {
            frames,
            ..Self::default()
        }
    }
}

/// The answer of the fake to the query of index `n` on its connection, as it came.
pub(crate) type Answers = Arc<dyn Fn(usize, &[u8]) -> Reply + Send + Sync>;

/// The setup of a fake primary.
pub(crate) struct Setup {
    pub(crate) versions: &'static [&'static SupportedProtocolVersion],
    pub(crate) alpn: Option<&'static [u8]>,
    pub(crate) shows: Arc<CertifiedKey>,
    pub(crate) clients: Clients,
    /// The answers to the queries. With none, the fake reads to the end and answers nothing.
    pub(crate) answers: Option<Answers>,
}

impl Setup {
    /// TLS 1.3, the ALPN `dot`, `shows`, and no client certificate asked.
    pub(crate) fn dot(shows: Arc<CertifiedKey>) -> Self {
        Self {
            versions: TLS13,
            alpn: Some(b"dot"),
            shows,
            clients: Clients::Off,
            answers: None,
        }
    }
}

/// What the fake saw of one connection, at its end.
#[derive(Debug, Clone, Default)]
pub(crate) struct Seen {
    pub(crate) source: Option<SocketAddr>,
    pub(crate) server_name: Option<String>,
    /// The kind of the handshake, or none where the handshake failed.
    pub(crate) kind: Option<HandshakeKind>,
    pub(crate) client_pin: Option<KeyPin>,
    pub(crate) plaintext: usize,
    /// Each query, as it came.
    pub(crate) queries: Vec<Vec<u8>>,
    /// Whether the client ended with a close-notify.
    pub(crate) clean_close: bool,
}

/// A fake primary on 127.0.0.1. It takes no connection once it drops.
pub(crate) struct Fake {
    pub(crate) address: SocketAddr,
    accepted: Arc<Mutex<usize>>,
    seen: Arc<Mutex<Vec<Seen>>>,
    accepting: JoinHandle<()>,
}

impl Drop for Fake {
    fn drop(&mut self) {
        self.accepting.abort();
    }
}

impl Fake {
    pub(crate) async fn start(setup: Setup) -> Self {
        let config = Arc::new(server_config(&setup, &Arc::new(AtomicUsize::new(0))));
        let answers = setup.answers.clone();
        let acceptor = tokio_rustls::TlsAcceptor::from(config);
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("a port");
        let address = listener.local_addr().expect("its address");
        let accepted = Arc::new(Mutex::new(0usize));
        let seen = Arc::new(Mutex::new(Vec::new()));
        let (counted, kept) = (Arc::clone(&accepted), Arc::clone(&seen));
        let accepting = tokio::spawn(async move {
            while let Ok((stream, source)) = listener.accept().await {
                *counted.lock().unwrap() += 1;
                let (acceptor, kept, answers) =
                    (acceptor.clone(), Arc::clone(&kept), answers.clone());
                tokio::spawn(async move {
                    let mut seen = Seen {
                        source: Some(source),
                        ..Seen::default()
                    };
                    if let Ok(mut stream) = acceptor.accept(stream).await {
                        let connection = stream.get_ref().1;
                        seen.server_name = connection.server_name().map(str::to_owned);
                        seen.kind = connection.handshake_kind();
                        seen.client_pin = connection
                            .peer_certificates()
                            .and_then(|chain| chain.first())
                            .and_then(pin_of);
                        let notify = match answers {
                            None => {
                                read_to_end(&mut stream, &mut seen).await;
                                true
                            }
                            Some(answers) => serve(&mut stream, &answers, &mut seen).await,
                        };
                        if notify {
                            let _ = stream.shutdown().await;
                        }
                    }
                    kept.lock().unwrap().push(seen);
                });
            }
        });
        Self {
            address,
            accepted,
            seen,
            accepting,
        }
    }

    /// The connections that the fake accepted so far.
    pub(crate) fn accepted(&self) -> usize {
        *self.accepted.lock().unwrap()
    }

    /// Assert that no connection comes within a short wait. A connect that the client made before
    /// it returned waits in the queue of the listener, and the loop of the fake takes it at once,
    /// so the wait only has to outlast that loop.
    pub(crate) async fn none_accepted(&self) {
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(self.accepted(), 0, "the fake took a connection");
    }

    /// What the fake saw of its first `count` connections, once each ended, within 10 seconds.
    pub(crate) async fn seen(&self, count: usize) -> Vec<Seen> {
        let waited = tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                if self.seen.lock().unwrap().len() >= count {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await;
        assert!(
            waited.is_ok(),
            "the fake saw fewer than {count} connections end"
        );
        self.seen.lock().unwrap().clone()
    }
}

type Stream = tokio_rustls::server::TlsStream<tokio::net::TcpStream>;

/// Read to the end of the stream, and count the octets.
async fn read_to_end(stream: &mut Stream, seen: &mut Seen) {
    let mut buffer = [0u8; 4096];
    loop {
        match stream.read(&mut buffer).await {
            Ok(0) => {
                seen.clean_close = true;
                return;
            }
            Ok(read) => seen.plaintext += read,
            Err(_) => return,
        }
    }
}

/// Read each query and send the reply of `answers`, to the end of the stream. `false` where the
/// connection ends with no close-notify.
async fn serve(stream: &mut Stream, answers: &Answers, seen: &mut Seen) -> bool {
    for index in 0.. {
        let mut prefix = [0u8; 2];
        match stream.read(&mut prefix[..1]).await {
            Ok(0) => {
                seen.clean_close = true;
                return true;
            }
            Ok(_) => {}
            Err(_) => return true,
        }
        if stream.read_exact(&mut prefix[1..]).await.is_err() {
            return true;
        }
        let mut query = vec![0u8; usize::from(u16::from_be_bytes(prefix))];
        if stream.read_exact(&mut query).await.is_err() {
            return true;
        }
        seen.plaintext += 2 + query.len();
        seen.queries.push(query.clone());
        let reply = answers(index, &query);
        let mut octets = Vec::new();
        for frame in &reply.frames {
            let length = u16::try_from(frame.len()).expect("a frame that fits");
            let mut framed = length.to_be_bytes().to_vec();
            framed.extend_from_slice(frame);
            match reply.together {
                true => octets.extend(framed),
                false => {
                    if stream.write_all(&framed).await.is_err() || stream.flush().await.is_err() {
                        return true;
                    }
                }
            }
        }
        octets.extend(&reply.raw);
        if stream.write_all(&octets).await.is_err() || stream.flush().await.is_err() {
            return true;
        }
        if reply.close {
            return !reply.abrupt;
        }
    }
    true
}

pub(crate) fn server_config(setup: &Setup, full: &Arc<AtomicUsize>) -> rustls::ServerConfig {
    let provider = crate::crypto::tls_provider();
    let algorithms = provider.signature_verification_algorithms;
    let builder = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(setup.versions)
        .expect("versions of ring");
    let builder = match setup.clients {
        Clients::Off => builder.with_no_client_auth(),
        Clients::Asked | Clients::Required => {
            builder.with_client_cert_verifier(Arc::new(AnyClient {
                required: setup.clients == Clients::Required,
                algorithms,
            }))
        }
    };
    let mut config = builder.with_cert_resolver(Arc::new(Shows {
        key: Arc::clone(&setup.shows),
        full: Arc::clone(full),
    }));
    config.alpn_protocols = setup
        .alpn
        .map(|alpn| vec![alpn.to_vec()])
        .unwrap_or_default();
    config
}

/// The certified key that the fake shows, whatever the client asks, and the count of the full
/// handshakes, which alone ask for it.
#[derive(Debug)]
struct Shows {
    key: Arc<CertifiedKey>,
    full: Arc<AtomicUsize>,
}

impl ResolvesServerCert for Shows {
    fn resolve(&self, _hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        self.full.fetch_add(1, Ordering::SeqCst);
        Some(Arc::clone(&self.key))
    }
}

/// A verifier of client certificates that takes any leaf whose key signed the handshake.
#[derive(Debug)]
struct AnyClient {
    required: bool,
    algorithms: WebPkiSupportedAlgorithms,
}

impl ClientCertVerifier for AnyClient {
    fn offer_client_auth(&self) -> bool {
        true
    }

    fn client_auth_mandatory(&self) -> bool {
        self.required
    }

    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        Ok(ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signed: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, certificate, signed, &self.algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signed: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, certificate, signed, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}
