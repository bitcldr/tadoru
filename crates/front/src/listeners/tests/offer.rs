//! The offer of a client certificate of the listeners: the offer of a revision, the turn of the
//! offer on each path of a commit, the tickets and the sessions across a turn, the log, and a
//! build of the templates that fails.

use super::*;
use server::tls::ClientOffer;
use tadoru_core::Revision;

/// A pin of a client key, in the form of `client_certificate`.
const PIN: &str = "47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=";

/// The bound of every wait of these tests.
const BOUND: std::time::Duration = std::time::Duration::from_secs(5);

/// A `server.toml` of `text`.
fn server_of(text: &str) -> Server {
    let raw: settings::raw::Server = toml::from_str(text).unwrap();
    Server::validate(raw, std::path::Path::new("server.toml")).unwrap()
}

/// `snapshot` with a rule of `[zones]` that names a pin, so its offer is on.
pub(in crate::listeners) fn pinned(mut snapshot: Snapshot) -> Snapshot {
    snapshot.server = server_of(&format!(
        "[[zones.transfer.allow]]\nclient_certificate = [\"{PIN}\"]\n"
    ));
    snapshot
}

/// The offer and the turns of what the slots serve.
pub(in crate::listeners) fn served_offer(
    listeners: &Listeners,
) -> Option<(ClientOffer, usize, usize)> {
    let slots = listeners.slots();
    let served = slots.served.as_ref()?;
    Some((served.built.as_ref()?.offer, served.changes, served.turns))
}

/// A client of DoT, DoQ or DoH3 that trusts both certificates of [`made`], shows a certificate
/// where a server asks, keeps its tickets, and counts the certificates of the servers that it
/// checks. A check is a full handshake, and a resumption checks none.
pub(in crate::listeners) struct Client {
    asking: Arc<Asking>,
    checking: Arc<Checking>,
    tickets: Arc<Tickets>,
    tls: Arc<rustls::ClientConfig>,
    name: rustls::pki_types::ServerName<'static>,
}

impl Client {
    pub(in crate::listeners) fn new(alpn: &[u8]) -> Self {
        let leaves: Vec<_> = (0..2).map(|which| made(which).leaf.clone()).collect();
        Self::trusting(alpn, &leaves, "dns.example.test")
    }

    /// A client that trusts `roots` alone, and asks for the server name `name`.
    pub(in crate::listeners) fn trusting(
        alpn: &[u8],
        roots: &[rustls::pki_types::CertificateDer<'static>],
        name: &str,
    ) -> Self {
        Self::trusting_at(alpn, roots, name, None)
    }

    /// [`Client::trusting`], which checks the certificate of a server at `at`, where given, in
    /// place of now.
    pub(in crate::listeners) fn trusting_at(
        alpn: &[u8],
        roots: &[rustls::pki_types::CertificateDer<'static>],
        name: &str,
        at: Option<std::time::SystemTime>,
    ) -> Self {
        let client_key = rcgen::KeyPair::generate().unwrap();
        let client_leaf = rcgen::CertificateParams::new(Vec::new())
            .unwrap()
            .self_signed(&client_key)
            .unwrap();
        let asking = Arc::new(Asking {
            shown: Arc::new(
                rustls::sign::CertifiedKey::from_der(
                    vec![client_leaf.der().clone()],
                    rustls::pki_types::PrivateKeyDer::Pkcs8(client_key.serialize_der().into()),
                    &rustls::crypto::ring::default_provider(),
                )
                .unwrap(),
            ),
            asked: std::sync::atomic::AtomicUsize::new(0),
        });
        let roots = {
            let mut store = rustls::RootCertStore::empty();
            for root in roots {
                store.add(root.clone()).unwrap();
            }
            store
        };
        let checking = Arc::new(Checking {
            inner: rustls::client::WebPkiServerVerifier::builder_with_provider(
                Arc::new(roots),
                Arc::new(rustls::crypto::ring::default_provider()),
            )
            .build()
            .unwrap(),
            checked: std::sync::atomic::AtomicUsize::new(0),
            at: at.map(|at| {
                rustls::pki_types::UnixTime::since_unix_epoch(
                    at.duration_since(std::time::UNIX_EPOCH).unwrap(),
                )
            }),
        });
        let tickets = Arc::new(Tickets::default());
        let mut tls = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::clone(&checking) as _)
        .with_client_cert_resolver(Arc::clone(&asking) as _);
        tls.alpn_protocols = vec![alpn.to_vec()];
        tls.resumption = rustls::client::Resumption::store(Arc::clone(&tickets) as _);
        Self {
            asking,
            checking,
            tickets,
            tls: Arc::new(tls),
            name: rustls::pki_types::ServerName::try_from(name.to_owned()).unwrap(),
        }
    }

    /// A client of `alpn` that shares the certificate, the verifier and the store of tickets of
    /// this one, so rustls offers it the tickets that this one took.
    fn with_alpn(&self, alpn: &[u8]) -> Self {
        let mut tls = (*self.tls).clone();
        tls.alpn_protocols = vec![alpn.to_vec()];
        Self {
            asking: Arc::clone(&self.asking),
            checking: Arc::clone(&self.checking),
            tickets: Arc::clone(&self.tickets),
            tls: Arc::new(tls),
            name: self.name.clone(),
        }
    }

    /// The requests for a certificate that the servers sent.
    pub(in crate::listeners) fn asked(&self) -> usize {
        self.asking.asked.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// The full handshakes.
    pub(in crate::listeners) fn checked(&self) -> usize {
        self.checking.checked()
    }

    /// The tickets that the client offered.
    pub(in crate::listeners) fn offered(&self) -> usize {
        self.tickets
            .offered
            .load(std::sync::atomic::Ordering::SeqCst)
    }

    /// The tickets that the client took.
    pub(in crate::listeners) fn inserted(&self) -> usize {
        self.tickets
            .inserted
            .load(std::sync::atomic::Ordering::SeqCst)
    }

    /// The leaf of a DoT connection to `address` whose DNS query was answered, which also reads
    /// the ticket of the server, or `None` where the query was not answered.
    pub(in crate::listeners) async fn dot(
        &self,
        address: SocketAddr,
    ) -> Option<rustls::pki_types::CertificateDer<'static>> {
        let connector = tokio_rustls::TlsConnector::from(Arc::clone(&self.tls));
        let name = self.name.clone();
        let asked = async {
            let socket = tokio::net::TcpStream::connect(address).await.ok()?;
            let mut stream = connector.connect(name, socket).await.ok()?;
            let mut query = vec![0x33, 0x44, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
            query.extend_from_slice(b"\x07example\x04test\x00\x00\x01\x00\x01");
            server::tcp::write_message(&mut stream, &query).await.ok()?;
            let answer = server::tcp::read_message(&mut stream).await.ok()?;
            if answer.get(..2) != Some(&[0x33, 0x44][..]) {
                return None;
            }
            let leaf = stream.get_ref().1.peer_certificates()?.first()?;
            Some(leaf.clone().into_owned())
        };
        tokio::time::timeout(BOUND, asked).await.ok().flatten()
    }

    /// The leaf of a door at `address` that answered a GET of `/api/health` with 200. It reads to
    /// the end of the connection, so it takes each ticket that the door sent.
    pub(in crate::listeners) async fn door(
        &self,
        address: SocketAddr,
    ) -> Option<rustls::pki_types::CertificateDer<'static>> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let connector = tokio_rustls::TlsConnector::from(Arc::clone(&self.tls));
        let name = self.name.clone();
        let asked = async {
            let socket = tokio::net::TcpStream::connect(address).await.ok()?;
            let mut stream = connector.connect(name, socket).await.ok()?;
            stream
                .write_all(
                    b"GET /api/health HTTP/1.1\r\nhost: dns.example.test\r\n\
                      connection: close\r\n\r\n",
                )
                .await
                .ok()?;
            let mut answer = Vec::new();
            stream.read_to_end(&mut answer).await.ok()?;
            if !answer.starts_with(b"HTTP/1.1 200 ") {
                return None;
            }
            let leaf = stream.get_ref().1.peer_certificates()?.first()?;
            Some(leaf.clone().into_owned())
        };
        tokio::time::timeout(BOUND, asked).await.ok().flatten()
    }

    /// An endpoint of QUIC whose connections share the verifier and the tickets of this client.
    pub(in crate::listeners) fn endpoint(&self) -> quinn::Endpoint {
        let quic =
            quinn::crypto::rustls::QuicClientConfig::try_from(Arc::clone(&self.tls)).unwrap();
        let mut client = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        client.set_default_client_config(quinn::ClientConfig::new(Arc::new(quic)));
        client
    }

    /// The leaf of a QUIC connection to `address`, once the client took a ticket of it, or `None`
    /// where the handshake fails.
    pub(in crate::listeners) async fn quic(
        &self,
        address: SocketAddr,
    ) -> Option<rustls::pki_types::CertificateDer<'static>> {
        let before = self.inserted();
        let client = self.endpoint();
        let name = self.name.to_str();
        let connecting = client.connect(address, &name).unwrap();
        let connection = tokio::time::timeout(BOUND, connecting).await.ok()?.ok()?;
        let _ = tokio::time::timeout(BOUND, async {
            while self.inserted() == before {
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        })
        .await;
        let leaf = connection
            .peer_identity()?
            .downcast::<Vec<rustls::pki_types::CertificateDer<'static>>>()
            .ok()?
            .first()
            .cloned();
        connection.close(quinn::VarInt::from_u32(0), b"");
        client.close(quinn::VarInt::from_u32(0), b"");
        leaf
    }
}

/// A set of listeners of every encrypted transport, with the service of its commits.
struct Node {
    listeners: Arc<Listeners>,
    _stopping: tokio::sync::mpsc::UnboundedReceiver<String>,
    service: DnsService,
    plain: SocketAddr,
    encrypted: Encrypted,
}

impl Node {
    fn new() -> Self {
        let (listeners, stopping) = Listeners::new(
            1232,
            tokio::runtime::Handle::current(),
            std::env::temp_dir(),
            crate::secrets::SecretBook::unset(),
        );
        Self {
            listeners,
            _stopping: stopping,
            service: DnsService::new(),
            plain: free_address(),
            encrypted: Encrypted::free(),
        }
    }

    /// The revision `revision` of every encrypted transport on `source`.
    fn on(&self, revision: u64, source: &str) -> Snapshot {
        serving_all(revision, self.plain, &self.encrypted, source)
    }

    /// The preflight and the commit of `snapshot`.
    fn revise(&self, snapshot: &Snapshot) {
        self.listeners.bind_for(snapshot, loaded(snapshot)).unwrap();
        self.listeners.commit(snapshot, &self.service);
    }
}

/// The certificate of pair `which`, loaded as an ACME publish takes it.
fn issued(which: usize) -> (tempfile::TempDir, certificates::Loaded) {
    let dir = tempfile::tempdir().unwrap();
    let (chain, key) = placed_pair(dir.path(), which);
    let loaded = loaded(&serving_tls(9, free_address(), &[], &chain, &key)).unwrap();
    (dir, loaded)
}

/// A revision that turns the offer on, on the same PEM files, makes DoT and DoQ ask for a
/// certificate. A revision with a rule of `encrypted` and no pin asks for none, and a revision
/// that turns the offer off stops the asks.
///
/// Breaks: `publish` skips `reoffer`. The PEM exit skips `reoffer`. `offer::of` counts a rule of
/// `encrypted` alone.
#[tokio::test]
async fn a_turn_on_the_same_files_asks_and_a_turn_off_stops() {
    let node = Node::new();
    let dir = tempfile::tempdir().unwrap();
    let (chain, key) = placed_pair(dir.path(), 0);
    let source = files(&chain, &key);
    let dot = Client::new(b"dot");
    let doq = Client::new(b"doq");

    let mut unproven = node.on(1, &source);
    unproven.server =
        server_of("[[zones.transfer.allow]]\nencrypted = true\nfrom = [\"192.0.2.0/24\"]\n");
    node.revise(&unproven);
    assert!(dot.dot(node.encrypted.tls).await.is_some());
    assert!(doq.quic(node.encrypted.quic).await.is_some());
    assert_eq!(
        (dot.asked(), doq.asked()),
        (0, 0),
        "a rule with no pin asked"
    );

    node.revise(&pinned(node.on(2, &source)));
    assert!(dot.dot(node.encrypted.tls).await.is_some());
    assert!(doq.quic(node.encrypted.quic).await.is_some());
    assert_eq!(
        (dot.asked(), doq.asked()),
        (1, 1),
        "the turn on asked nothing"
    );
    assert_eq!(served_offer(&node.listeners), Some((ClientOffer::On, 0, 1)));

    node.revise(&node.on(3, &source));
    assert!(dot.dot(node.encrypted.tls).await.is_some());
    assert!(doq.quic(node.encrypted.quic).await.is_some());
    assert_eq!(
        (dot.asked(), doq.asked()),
        (1, 1),
        "the turn off still asks"
    );
}

/// A revision that adds a pin while the same ACME entries keep what serves makes DoT and DoQ ask.
///
/// Break: the ACME arm of the same entries skips `reoffer`.
#[tokio::test]
async fn a_turn_on_the_same_acme_entries_asks() {
    let node = Node::new();
    node.revise(&node.on(1, ACME));
    let (_dir, loaded) = issued(0);
    node.listeners.store_issued(loaded);
    node.revise(&pinned(node.on(2, ACME)));
    let dot = Client::new(b"dot");
    let doq = Client::new(b"doq");
    assert_eq!(
        dot.dot(node.encrypted.tls).await,
        Some(made(0).leaf.clone())
    );
    assert_eq!(
        doq.quic(node.encrypted.quic).await,
        Some(made(0).leaf.clone())
    );
    assert_eq!((dot.asked(), doq.asked()), (1, 1));
}

/// A revision that changes the ACME entries and turns the offer on empties every slot: no
/// handshake succeeds, and the old certificate never comes back. The next publish serves with
/// the offer on.
///
/// Break: `Served::clear` keeps `built`, so `reoffer` serves the old certificate again.
#[tokio::test]
async fn new_acme_entries_and_a_turn_serve_nothing_until_the_publish() {
    let node = Node::new();
    node.revise(&node.on(1, ACME));
    let (_dir, loaded) = issued(0);
    node.listeners.store_issued(loaded);
    let other = "acme_names = [\"doh.example.test\"]\nacme_terms_agreed = true\n\
                 acme_challenge = \"tls-alpn-01\"\n";
    node.revise(&pinned(node.on(2, other)));
    let dot = Client::new(b"dot");
    let doq = Client::new(b"doq");
    assert_eq!(
        dot.dot(node.encrypted.tls).await,
        None,
        "the old certificate served"
    );
    assert_eq!(
        doq.quic(node.encrypted.quic).await,
        None,
        "the old certificate served"
    );
    assert_eq!(served_offer(&node.listeners), None);

    let (_dir, loaded) = issued(1);
    node.listeners.store_issued(loaded);
    assert_eq!(
        dot.dot(node.encrypted.tls).await,
        Some(made(1).leaf.clone())
    );
    assert_eq!(
        doq.quic(node.encrypted.quic).await,
        Some(made(1).leaf.clone())
    );
    assert_eq!((dot.asked(), doq.asked()), (1, 1));
    assert_eq!(served_offer(&node.listeners), Some((ClientOffer::On, 0, 0)));
}

/// An ACME order that read the source generation before a revision turned the offer on still
/// publishes after it, with the offer on: the turn does not move the source generation.
///
/// Break: the turn adds 1 to the source generation.
#[tokio::test]
async fn an_acme_order_across_a_turn_publishes_with_the_offer() {
    let node = Node::new();
    node.revise(&node.on(1, ACME));
    let generation = node.listeners.source_generation();
    node.revise(&pinned(node.on(2, ACME)));
    let (_dir, loaded) = issued(0);
    let published = node
        .listeners
        .publish_issued(generation, loaded, ACME_CURRENT.into(), || Ok(()));
    assert_eq!(
        published,
        Ok(true),
        "the order of before the turn was dropped"
    );
    let dot = Client::new(b"dot");
    let doq = Client::new(b"doq");
    assert_eq!(
        dot.dot(node.encrypted.tls).await,
        Some(made(0).leaf.clone())
    );
    assert_eq!(
        doq.quic(node.encrypted.quic).await,
        Some(made(0).leaf.clone())
    );
    assert_eq!((dot.asked(), doq.asked()), (1, 1));
    assert_eq!(served_offer(&node.listeners), Some((ClientOffer::On, 0, 0)));
}

/// A revision that removes the source of the certificate clears the slots before it drops them,
/// so each QUIC endpoint of before gives no configuration to an attempt that waits in its queue
/// until it closes.
///
/// Break: the removal of the source drops the slots with no clear.
#[cfg(debug_assertions)]
#[tokio::test]
async fn a_removed_source_leaves_no_configuration_on_the_endpoints() {
    let node = Node::new();
    let dir = tempfile::tempdir().unwrap();
    let (chain, key) = placed_pair(dir.path(), 0);
    node.revise(&node.on(1, &files(&chain, &key)));
    let endpoints = node
        .listeners
        .slots()
        .served
        .as_ref()
        .unwrap()
        .endpoints
        .clone();
    assert_eq!(endpoints.len(), 2, "DoQ and DoH3");
    assert!(endpoints.iter().all(|live| live.accepting().serves()));
    node.revise(&listening_on(2, &[node.plain]));
    assert!(
        endpoints.iter().all(|live| !live.accepting().serves()),
        "an endpoint of the removed source still serves its certificate"
    );
}

/// DoQ and DoH3 of one certificate share their ticket keys while DoQ asks for no client
/// certificate, and keep them apart once a turn made DoQ ask. The control, before the turn: a
/// ticket of DoQ resumes on DoH3. After the turn to `On`, a ticket of DoQ makes a full handshake
/// on DoH3, and a ticket of DoH3 makes one on DoQ.
///
/// Break: `Crypto::with_keys` takes the ticketer of `Off` whatever its offer.
#[tokio::test]
async fn a_doq_that_asks_shares_no_ticket_with_doh3() {
    let node = Node::new();
    let dir = tempfile::tempdir().unwrap();
    let (chain, key) = placed_pair(dir.path(), 0);
    let source = files(&chain, &key);
    node.revise(&node.on(1, &source));
    let (doq, http3) = (node.encrypted.quic, node.encrypted.http3);
    let shared = Client::new(b"doq");
    assert!(shared.quic(doq).await.is_some());
    let other = shared.with_alpn(b"h3");
    assert!(other.quic(http3).await.is_some());
    assert_eq!(
        shared.offered(),
        1,
        "the client offered no ticket, so the control proves nothing"
    );
    assert_eq!(
        shared.checked(),
        1,
        "the control: a ticket of DoQ did not resume on DoH3"
    );

    node.revise(&pinned(node.on(2, &source)));
    for (first, then, alpns) in [
        (doq, http3, (&b"doq"[..], &b"h3"[..])),
        (http3, doq, (&b"h3"[..], &b"doq"[..])),
    ] {
        let client = Client::new(alpns.0);
        assert!(client.quic(first).await.is_some());
        let other = client.with_alpn(alpns.1);
        assert!(other.quic(then).await.is_some());
        assert_eq!(client.offered(), 1, "{first}: the client offered no ticket");
        assert_eq!(
            client.checked(),
            2,
            "{first}: a ticket resumed across DoQ that asks and DoH3"
        );
    }
}

/// A commit with no preflight of its own revision (`Certificate::Unread`) on the same ACME entries
/// keeps the certificate of ACME, turns its offer, and leaves the slot to a later publish.
///
/// Break: an unread commit of ACME falls into the removal of the source.
#[tokio::test]
async fn a_commit_with_no_preflight_keeps_the_acme_certificate() {
    let node = Node::new();
    node.revise(&node.on(1, ACME));
    let (_dir, loaded) = issued(0);
    node.listeners.store_issued(loaded);
    node.listeners
        .commit(&pinned(node.on(2, ACME)), &node.service);
    let dot = Client::new(b"dot");
    assert_eq!(
        dot.dot(node.encrypted.tls).await,
        Some(made(0).leaf.clone())
    );
    assert_eq!(dot.asked(), 1);
    let (_dir, loaded) = issued(1);
    node.listeners.store_issued(loaded);
    let doq = Client::new(b"doq");
    assert_eq!(
        doq.quic(node.encrypted.quic).await,
        Some(made(1).leaf.clone())
    );
    assert_eq!(doq.asked(), 1);
}

/// A commit with no preflight of its own revision that changes the source serves nothing of the
/// old source. From files to ACME, and from one set of ACME entries to another, the slots wait for
/// an order of the new entries, and its publish serves. A commit with no preflight of a revision
/// with no source clears the endpoints of DoQ and DoH3.
///
/// Breaks: an unread commit keeps what serves for any named source. An unread commit of new
/// ACME entries skips the step of ACME. An unread commit of no source keeps the slots.
#[cfg(debug_assertions)]
#[tokio::test]
async fn a_commit_with_no_preflight_of_a_new_source_serves_nothing_stale() {
    let dir = tempfile::tempdir().unwrap();
    let (chain, key) = placed_pair(dir.path(), 0);
    let source = files(&chain, &key);
    let other = "acme_names = [\"doh.example.test\"]\nacme_terms_agreed = true\n\
                 acme_challenge = \"tls-alpn-01\"\n";
    for from_files in [true, false] {
        let node = Node::new();
        match from_files {
            true => node.revise(&node.on(1, &source)),
            false => {
                node.revise(&node.on(1, ACME));
                let (_dir, loaded) = issued(0);
                node.listeners.store_issued(loaded);
            }
        }
        let to = match from_files {
            true => ACME,
            false => other,
        };
        node.listeners
            .commit(&pinned(node.on(2, to)), &node.service);
        assert_eq!(
            node.encrypted.served().await,
            [false; 4],
            "{from_files}: the old certificate served after the change of source"
        );
        let (_dir, loaded) = issued(1);
        node.listeners.store_issued(loaded);
        let doq = Client::new(b"doq");
        assert_eq!(
            doq.quic(node.encrypted.quic).await,
            Some(made(1).leaf.clone())
        );
        assert_eq!(doq.asked(), 1, "{from_files}");
    }

    let node = Node::new();
    node.revise(&node.on(1, &source));
    let endpoints = node
        .listeners
        .slots()
        .served
        .as_ref()
        .unwrap()
        .endpoints
        .clone();
    node.listeners
        .commit(&listening_on(2, &[node.plain]), &node.service);
    assert!(node.listeners.slots().served.is_none());
    assert!(endpoints.iter().all(|live| !live.accepting().serves()));
}

/// A revision that turns the offer on and also moves DoQ to a new address, or changes the tuning
/// of QUIC, serves the offer on the endpoint that it starts or retunes: both take the configuration
/// that the turn put in the slots.
///
/// Break: the turn installs on the endpoints and skips the write of `served.quic`.
#[tokio::test]
async fn an_endpoint_that_a_turn_starts_or_retunes_asks() {
    let dir = tempfile::tempdir().unwrap();
    let (chain, key) = placed_pair(dir.path(), 0);
    let source = files(&chain, &key);
    let node = Node::new();
    node.revise(&node.on(1, &source));
    let moved = Encrypted {
        tls: node.encrypted.tls,
        https: node.encrypted.https,
        quic: free_address(),
        http3: node.encrypted.http3,
    };
    node.revise(&pinned(serving_all(2, node.plain, &moved, &source)));
    let started = Client::new(b"doq");
    assert!(started.quic(moved.quic).await.is_some());
    assert_eq!(
        started.asked(),
        1,
        "the endpoint that the turn started asked nothing"
    );

    let other = Node::new();
    other.revise(&other.on(1, &source));
    other.revise(&pinned(
        other.on(2, &format!("{source}quic_idle_timeout_seconds = 20\n")),
    ));
    let retuned = Client::new(b"doq");
    assert!(retuned.quic(other.encrypted.quic).await.is_some());
    assert_eq!(
        retuned.asked(),
        1,
        "the endpoint that the turn retuned asked nothing"
    );
}

/// A commit with no preflight of its own revision (`Certificate::Unread`) still turns the offer
/// of what serves.
///
/// Break: `publish` skips `reoffer`.
#[tokio::test]
async fn a_commit_with_no_preflight_turns_the_offer() {
    let node = Node::new();
    let dir = tempfile::tempdir().unwrap();
    let (chain, key) = placed_pair(dir.path(), 0);
    let source = files(&chain, &key);
    node.revise(&node.on(1, &source));
    node.listeners
        .commit(&pinned(node.on(2, &source)), &node.service);
    let dot = Client::new(b"dot");
    assert!(dot.dot(node.encrypted.tls).await.is_some());
    assert_eq!(dot.asked(), 1);
}

/// A session of DoT and a ticket of DoQ from before a turn on do not resume after it: the client
/// offers its ticket, makes a full handshake, and shows its certificate. A ticket of `Off` kept
/// across `Off`, `On` and `Off` does not resume either, on the same running endpoints. A ticket of
/// DoH3 from before a turn makes a full handshake after it. The control: a revision that keeps the
/// offer on keeps the store and the keys, and the client resumes with no new ask.
///
/// Breaks: `Templates::serve` keeps the `TicketKeys` of before. It keeps the DoH3 of before.
/// `tls::Config::fresh` keeps the store of sessions. `install_offered` skips `install_quic`.
/// `reoffer` serves the templates at each commit. The DoT or the DoQ of `serve` takes `Off`.
#[tokio::test]
async fn no_session_or_ticket_of_before_a_turn_resumes_after_it() {
    let node = Node::new();
    let dir = tempfile::tempdir().unwrap();
    let (chain, key) = placed_pair(dir.path(), 0);
    let source = files(&chain, &key);
    node.revise(&node.on(1, &source));

    // Each client takes a session or a ticket under `Off`.
    let dot = Client::new(b"dot");
    let doq = Client::new(b"doq");
    let doh3 = Client::new(b"h3");
    let kept_dot = Client::new(b"dot");
    let kept_doq = Client::new(b"doq");
    for (client, quic) in [
        (&dot, false),
        (&doq, true),
        (&kept_dot, false),
        (&kept_doq, true),
    ] {
        let leaf = match quic {
            true => client.quic(node.encrypted.quic).await,
            false => client.dot(node.encrypted.tls).await,
        };
        assert!(leaf.is_some());
    }
    assert!(doh3.quic(node.encrypted.http3).await.is_some());

    node.revise(&pinned(node.on(2, &source)));
    assert!(dot.dot(node.encrypted.tls).await.is_some());
    assert!(doq.quic(node.encrypted.quic).await.is_some());
    assert!(doh3.quic(node.encrypted.http3).await.is_some());
    for (client, name) in [(&dot, "DoT"), (&doq, "DoQ"), (&doh3, "DoH3")] {
        assert_eq!(
            client.offered(),
            1,
            "{name}: the client offered no ticket, so the test proves nothing"
        );
        assert_eq!(
            client.checked(),
            2,
            "{name}: a ticket of before resumed after the turn"
        );
    }
    assert_eq!((dot.asked(), doq.asked(), doh3.asked()), (1, 1, 0));

    // The control: a revision that keeps the offer on. Both resume, and nothing asks again.
    let backlog = format!("{source}tcp_backlog = 64\n");
    node.revise(&pinned(node.on(3, &backlog)));
    assert!(dot.dot(node.encrypted.tls).await.is_some());
    assert!(doq.quic(node.encrypted.quic).await.is_some());
    assert_eq!((dot.offered(), doq.offered()), (2, 2));
    assert_eq!(
        (dot.checked(), doq.checked(), dot.asked(), doq.asked()),
        (2, 2, 1, 1),
        "a revision that kept the offer gave new keys or a new store"
    );

    // A ticket of `Off` across `Off`, `On` and `Off`.
    node.revise(&node.on(4, &backlog));
    assert!(kept_dot.dot(node.encrypted.tls).await.is_some());
    assert!(kept_doq.quic(node.encrypted.quic).await.is_some());
    for (client, name) in [(&kept_dot, "DoT"), (&kept_doq, "DoQ")] {
        assert_eq!(client.offered(), 1, "{name}: the client offered no ticket");
        assert_eq!(
            client.checked(),
            2,
            "{name}: a ticket of the first `Off` resumed"
        );
        assert_eq!(client.asked(), 0, "{name}");
    }
}

/// The gauge of stored sessions of DoT shows the new store after a turn: a count put by hand into
/// the gauges of the old store goes to the 0 of the new one. Other tests serve stores of their own
/// at the same time, so the count is put by hand, as in `a_revision_without_files_shows_no_stored_session`.
///
/// Break: `install_offered` skips `serve()`.
#[tokio::test]
async fn a_turn_shows_the_sessions_of_the_new_store() {
    let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
    let handle = recorder.handle();
    let stored = || -> Option<f64> {
        handle
            .render()
            .lines()
            .find(|line| {
                line.starts_with(&format!("{}{{", server::telemetry::TLS_SESSIONS_STORED))
                    && line.contains("transport=\"tls\"")
                    && line.contains("part=\"new\"")
            })
            .and_then(|line| line.rsplit(' ').next()?.parse().ok())
    };
    let node = Node::new();
    let dir = tempfile::tempdir().unwrap();
    let (chain, key) = placed_pair(dir.path(), 0);
    let source = files(&chain, &key);
    let first = node.on(1, &source);
    let second = pinned(node.on(2, &source));
    node.listeners.bind_for(&first, loaded(&first)).unwrap();
    metrics::with_local_recorder(&recorder, || {
        node.listeners.commit(&first, &node.service);
        metrics::gauge!(
            server::telemetry::TLS_SESSIONS_STORED,
            "transport" => "tls",
            "part" => "new"
        )
        .set(3.0);
    });
    assert_eq!(stored(), Some(3.0));
    node.listeners.bind_for(&second, loaded(&second)).unwrap();
    metrics::with_local_recorder(&recorder, || node.listeners.commit(&second, &node.service));
    assert_eq!(
        stored(),
        Some(0.0),
        "the gauge kept the store of before the turn"
    );
}

/// The lines of the offer, at the level info, in the order of the log.
pub(in crate::listeners) fn lines_of(logged: &Logged) -> Vec<String> {
    logged
        .text()
        .lines()
        .filter(|line| line.contains("tadoru::listeners::offer"))
        .map(|line| {
            line.split("tadoru::listeners::offer: ")
                .nth(1)
                .unwrap_or(line)
                .to_owned()
        })
        .collect()
}

pub(in crate::listeners) const NOW: &str =
    "the configurations of DoT and DoQ now ask for client certificates";
const NO_LONGER: &str = "the configurations of DoT and DoQ no longer ask for client certificates";
pub(in crate::listeners) const PENDING: &str =
    "the configurations of DoT and DoQ ask for client certificates once a certificate serves";
const PENDING_OFF: &str = "the configurations of DoT and DoQ stop asking for client certificates once a certificate serves";

/// The log says that the configurations of DoT and DoQ ask once a certificate serves with the
/// offer on, and once only. While no certificate serves, it says that the next one asks, or no
/// longer asks. A revision with a pin and no source of a certificate logs the pending line alone.
/// A revision that serves DoH alone gets the line that names the configurations, which no listener
/// of it reads.
///
/// Breaks: `announce` falls back to `slots.offer` where nothing serves. `announce` skips
/// `publish_issued`. The branch of a pending offer logs at each revision.
#[tokio::test]
async fn the_log_says_what_serves() {
    let logged = Logged::at(tracing::Level::INFO);
    let node = Node::new();
    let dir = tempfile::tempdir().unwrap();
    let (chain, key) = placed_pair(dir.path(), 0);
    let source = files(&chain, &key);
    node.revise(&node.on(1, &source));
    assert_eq!(lines_of(&logged), Vec::<String>::new());
    node.revise(&pinned(node.on(2, &source)));
    node.revise(&pinned(node.on(3, &source)));
    assert_eq!(lines_of(&logged), [NOW]);
    node.revise(&node.on(4, &source));
    assert_eq!(lines_of(&logged), [NOW, NO_LONGER]);

    let other = Node::new();
    other.revise(&other.on(1, ACME));
    let (_dir, loaded) = issued(0);
    other.listeners.store_issued(loaded);
    let elsewhere = "acme_names = [\"doh.example.test\"]\nacme_terms_agreed = true\n\
                     acme_challenge = \"tls-alpn-01\"\n";
    other.revise(&pinned(other.on(2, elsewhere)));
    assert_eq!(lines_of(&logged), [NOW, NO_LONGER, PENDING]);
    other.revise(&pinned(other.on(3, elsewhere)));
    assert_eq!(
        lines_of(&logged),
        [NOW, NO_LONGER, PENDING],
        "a second revision that waits for the same offer said it again"
    );
    let (_dir, loaded) = issued(1);
    other.listeners.store_issued(loaded);
    assert_eq!(lines_of(&logged), [NOW, NO_LONGER, PENDING, NOW]);

    let none = Node::new();
    let bare = pinned(listening_on(1, &[none.plain]));
    none.revise(&bare);
    assert_eq!(lines_of(&logged), [NOW, NO_LONGER, PENDING, NOW, PENDING]);

    let waiting = Node::new();
    waiting.revise(&pinned(waiting.on(1, ACME)));
    waiting.revise(&waiting.on(2, ACME));
    assert_eq!(
        lines_of(&logged),
        [NOW, NO_LONGER, PENDING, NOW, PENDING, PENDING, PENDING_OFF]
    );

    let doh = Node::new();
    let alone = pinned(serving_doh(
        1,
        doh.plain,
        &[doh.encrypted.https],
        &[],
        false,
        &chain,
        &key,
    ));
    doh.revise(&alone);
    assert_eq!(
        lines_of(&logged),
        [
            NOW,
            NO_LONGER,
            PENDING,
            NOW,
            PENDING,
            PENDING,
            PENDING_OFF,
            NOW
        ]
    );
}

/// A build of the templates whose template of `On` fails, while the offer is off: a revision with
/// new files is refused with the setting of the files, and what served keeps serving. An ACME
/// publish is refused before its write.
///
/// Break: `Templates::of` skips the template of `On`.
#[tokio::test]
async fn a_template_that_fails_refuses_its_certificate() {
    let node = Node::new();
    let dir = tempfile::tempdir().unwrap();
    let (chain, key) = placed_pair(dir.path(), 0);
    node.revise(&node.on(1, &files(&chain, &key)));
    let (other_chain, other_key) = placed_pair(dir.path(), 1);
    let second = node.on(2, &files(&other_chain, &other_key));
    crate::listeners::offer::tests::fail_next_on();
    let refused = node
        .listeners
        .bind_for(&second, loaded(&second))
        .expect_err("a failed template passed the preflight");
    assert_eq!(refused.setting(), "tls_certificate_file");
    let dot = Client::new(b"dot");
    assert_eq!(
        dot.dot(node.encrypted.tls).await,
        Some(made(0).leaf.clone())
    );

    let acme = Node::new();
    acme.revise(&acme.on(1, ACME));
    let (_dir, loaded) = issued(1);
    let mut wrote = false;
    crate::listeners::offer::tests::fail_next_on();
    let published = acme.listeners.publish_issued(
        acme.listeners.source_generation(),
        loaded,
        ACME_CURRENT.into(),
        || {
            wrote = true;
            Ok(())
        },
    );
    assert!(
        matches!(published, Err(acme::run::PublishError::Unservable(_))),
        "{published:?}"
    );
    assert!(!wrote, "the write of current ran before a template failed");
}

/// The offer of a revision that `config::load` reads from a root of `server` and `zones`, each a
/// directory name with the text of its `zone.toml`.
fn offer_of_root(server: &str, zones: &[(&str, String)]) -> ClientOffer {
    let dir = tempfile::tempdir().unwrap();
    let decided = |name: &str| config::Decided {
        path: dir.path().join(name),
        source: config::Source::Flag,
    };
    let roots = config::Roots {
        config: decided("config"),
        state: decided("state"),
        runtime: decided("run"),
    };
    std::fs::create_dir_all(&roots.config.path).unwrap();
    std::fs::write(roots.config.path.join("server.toml"), server).unwrap();
    config::prepare(&roots).unwrap();
    for (id, text) in zones {
        let directory = roots.config.path.join("zones").join(id);
        std::fs::create_dir_all(&directory).unwrap();
        std::fs::write(directory.join("zone.toml"), text).unwrap();
        if !text.contains("kind = ") {
            std::fs::write(
                directory.join("records.zone"),
                "$TTL 300\n@ IN SOA ns admin ( 1 3600 600 604800 300 )\n@ IN NS ns\n\
                 ns IN A 192.168.1.5\n",
            )
            .unwrap();
        }
    }
    let config = config::load(&roots).unwrap();
    let snapshot = Snapshot::new(
        Revision::new(1),
        config.node,
        config.server,
        config.blocking,
        config.clients,
        config.patterns,
        config.zones,
    );
    crate::listeners::offer::of(&snapshot)
}

/// The offer of a revision is on where a rule of `[zones]` names a pin, also where every zone has
/// rules of its own, and where a rule of a zone names one: a zone that is on, a zone that is off,
/// and a member of a secondary catalog with a pin of its own. A rule of `encrypted` alone and no
/// rule leave it off.
///
/// Breaks: `offer::of` ignores `[zones]`. It ignores the zones. It counts `encrypted` alone.
#[test]
fn the_offer_of_a_revision_counts_every_pin() {
    let pin = format!("[[transfer.allow]]\nclient_certificate = [\"{PIN}\"]\n");
    let open = String::from("[[transfer.allow]]\nfrom = [\"192.0.2.0/24\"]\n");
    let plain =
        |id: &str, rules: &str| (id.to_owned(), format!("name = \"{id}.example\"\n{rules}"));
    let run = |server: &str, zones: Vec<(String, String)>| {
        let zones: Vec<(&str, String)> = zones
            .iter()
            .map(|(id, text)| (id.as_str(), text.clone()))
            .collect();
        offer_of_root(server, &zones)
    };
    let defaults = format!("[[zones.transfer.allow]]\nclient_certificate = [\"{PIN}\"]\n");
    assert_eq!(run("", Vec::new()), ClientOffer::Off, "no rule");
    assert_eq!(run(&defaults, Vec::new()), ClientOffer::On, "[zones]");
    assert_eq!(
        run(&defaults, vec![plain("own", &open)]),
        ClientOffer::On,
        "[zones] that every zone overrides"
    );
    assert_eq!(run("", vec![plain("own", &pin)]), ClientOffer::On, "a zone");
    assert_eq!(
        run("", vec![plain("off", &format!("enabled = false\n{pin}"))]),
        ClientOffer::On,
        "a zone that is off"
    );
    assert_eq!(
        run(
            "",
            vec![plain(
                "unproven",
                "[[transfer.allow]]\nencrypted = true\nfrom = [\"192.0.2.0/24\"]\n"
            )]
        ),
        ClientOffer::Off,
        "a rule of `encrypted` alone"
    );
    let catalog = String::from(
        "name = \"catalog.partner.example\"\nkind = \"secondary_catalog\"\n\
         primaries = [\"192.0.2.53\"]\nmember_names = [\"partner.example\"]\n",
    );
    let member = format!(
        "name = \"shop.partner.example\"\nkind = \"secondary\"\nmember_of = \"catalog\"\n\
         member_label = \"aaaaaaaa\"\n{pin}"
    );
    assert_eq!(
        run(
            "",
            vec![
                (String::from("catalog"), catalog),
                (String::from("shop"), member)
            ]
        ),
        ClientOffer::On,
        "a member with a pin of its own"
    );
}
