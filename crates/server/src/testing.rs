//! What the transport tests answer with.
//!
//! A transport test needs one name that answers without a socket to anywhere else. This server
//! holds no name until a zone gives it one, so the zone is here rather than in the pipeline.
//! The tests ask for `example.test`,
//! which is reserved for exactly this by RFC 6761.

#![allow(clippy::expect_used)]

use std::sync::{Arc, OnceLock};

use rustls::sign::CertifiedKey;

pub(crate) mod transfer;

/// The one zone the transport tests ask for, compiled the way a generation compiles it.
pub(crate) fn zones() -> Arc<zone::Zones> {
    let read = zone::Zone::read(
        zone::ZoneId::new("example-test").expect("an id this fixture wrote"),
        dns_proto::Name::from_text("example.test.").expect("an apex this fixture wrote"),
        "$TTL 300\n\
         @  IN SOA ns.example.test. admin.example.test. ( 1 3600 600 604800 300 )\n\
         @  IN NS  ns.example.test.\n\
         @  IN A   127.0.0.1\n\
         ns IN A   127.0.0.1\n",
    )
    .expect("a zone this fixture wrote")
    .with_overrides(every_address());
    // Upstream, so the set holds the one zone and the built-in served ones stay out of a
    // transport test. A transport test is about the socket rather than about which names exist.
    Arc::new(zone::Zones::new(vec![read], zone::Served::Upstream).expect("one zone is one name"))
}

/// Every address, for the `query_from` of a test zone: the clients of the transport tests are
/// documentation addresses (RFC 5737), which the default of `query_from` leaves out.
pub(crate) fn every_address() -> zone::Overrides {
    zone::Overrides::new(
        None,
        None,
        Some(
            ["0.0.0.0/0", "::/0"]
                .iter()
                .filter_map(|net| dns_proto::IpNet::parse(net))
                .collect(),
        ),
    )
}

/// One certificate for every test of an encrypted transport, made at test time.
///
/// rcgen rather than a file, because a private key in the repository trips a secret scanner,
/// and a transport test wants a real handshake rather than a real file. The certificate of
/// `tadoru/tests/fixtures/tls` holds the file rules instead.
struct Fixture {
    chain: Vec<rustls::pki_types::CertificateDer<'static>>,
    key: rustls::pki_types::PrivateKeyDer<'static>,
}

impl Fixture {
    /// A new key and a self-signed certificate for `example.test` and `other.test`. The second name
    /// lets a test offer a session of one name under the other.
    fn make() -> Self {
        let key = rcgen::KeyPair::generate().expect("a key");
        let mut params = rcgen::CertificateParams::new(vec![
            String::from("example.test"),
            String::from("other.test"),
        ])
        .expect("a name this fixture wrote");
        params.distinguished_name = rcgen::DistinguishedName::new();
        let certificate = params.self_signed(&key).expect("a certificate");
        Self {
            chain: vec![certificate.der().clone()],
            key: rustls::pki_types::PrivateKeyDer::Pkcs8(key.serialize_der().into()),
        }
    }

    /// The certificate and its key, as the binary hands them to a listener.
    fn certified(&self) -> CertifiedKey {
        CertifiedKey::from_der(
            self.chain.clone(),
            self.key.clone_key(),
            &rustls::crypto::ring::default_provider(),
        )
        .expect("the fixture's key matches its certificate")
    }
}

fn fixture() -> &'static Fixture {
    static MADE: OnceLock<Fixture> = OnceLock::new();
    MADE.get_or_init(Fixture::make)
}

/// The fixture certificate and its key, as the binary hands them to a listener.
pub(crate) fn certified() -> CertifiedKey {
    fixture().certified()
}

/// A certificate of its own for the same name, for a test that changes the certificate a listener
/// serves. It returns the certificate as a client trusts it, too.
pub(crate) fn another_certified() -> (CertifiedKey, rustls::pki_types::CertificateDer<'static>) {
    let made = Fixture::make();
    (made.certified(), made.chain[0].clone())
}

/// A client that trusts the fixture certificate and offers what the argument says.
///
/// The certificate is self-signed, so the leaf is the trust anchor as well.
pub(crate) fn client_config(alpn: &[&[u8]]) -> Arc<rustls::ClientConfig> {
    client_trusting(fixture().chain[0].clone(), alpn)
}

/// A client that trusts `root` alone and offers what `alpn` says.
pub(crate) fn client_trusting(
    root: rustls::pki_types::CertificateDer<'static>,
    alpn: &[&[u8]],
) -> Arc<rustls::ClientConfig> {
    client_of_versions(root, alpn, rustls::DEFAULT_VERSIONS)
}

/// A client that trusts `root` alone, offers `alpn`, and speaks `versions` of TLS alone.
pub(crate) fn client_of_versions(
    root: rustls::pki_types::CertificateDer<'static>,
    alpn: &[&[u8]],
    versions: &[&'static rustls::SupportedProtocolVersion],
) -> Arc<rustls::ClientConfig> {
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(root)
        .expect("a self-signed certificate is a root");
    let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(versions)
    .expect("versions the provider has")
    .with_root_certificates(roots)
    .with_no_client_auth();
    config.alpn_protocols = alpn.iter().map(|name| name.to_vec()).collect();
    Arc::new(config)
}

/// The name the fixture certificate carries.
pub(crate) fn server_name() -> rustls::pki_types::ServerName<'static> {
    rustls::pki_types::ServerName::try_from("example.test").expect("a name")
}

/// A recorder that keeps counters and gauges, by name and labels, for a test that reads a metric.
///
/// Installed with `metrics::with_local_recorder`, so it sees what the code calls on the test's own
/// thread and nothing else.
#[derive(Default)]
pub(crate) struct Tally {
    counts: std::sync::Mutex<std::collections::HashMap<String, Arc<std::sync::atomic::AtomicU64>>>,
    gauges: std::sync::Mutex<std::collections::HashMap<String, Arc<std::sync::atomic::AtomicU64>>>,
}

impl Tally {
    /// The count of `name` over every series that carries the label `key=value`, whatever its
    /// other labels.
    pub(crate) fn of(&self, name: &str, key: &str, value: &str) -> u64 {
        let label = format!("{key}={value}");
        self.sum(name, |labels| labels.split(',').any(|one| one == label))
    }

    /// How many series `name` has, one for each set of labels, whether or not any is above 0.
    /// Only the Linux tests of the socket drops read it.
    #[cfg(target_os = "linux")]
    pub(crate) fn series(&self, name: &str) -> usize {
        let counts = match self.counts.lock() {
            Ok(counts) => counts,
            Err(poisoned) => poisoned.into_inner(),
        };
        let prefix = format!("{name}{{");
        counts.keys().filter(|key| key.starts_with(&prefix)).count()
    }

    /// The count of `name` over every set of labels.
    pub(crate) fn total(&self, name: &str) -> u64 {
        self.sum(name, |_| true)
    }

    /// The count of `name` with no label.
    pub(crate) fn unlabelled(&self, name: &str) -> u64 {
        self.sum(name, str::is_empty)
    }

    /// The value of the gauge `name` with the label `key=value`.
    pub(crate) fn gauge(&self, name: &str, key: &str, value: &str) -> f64 {
        let gauges = match self.gauges.lock() {
            Ok(gauges) => gauges,
            Err(poisoned) => poisoned.into_inner(),
        };
        gauges
            .get(&format!("{name}{{{key}={value}}}"))
            .map_or(0.0, |gauge| {
                f64::from_bits(gauge.load(std::sync::atomic::Ordering::Relaxed))
            })
    }

    /// The value of the gauge `name` with exactly the labels `labels`, in their order.
    pub(crate) fn gauge_of(&self, name: &str, labels: &[(&str, &str)]) -> f64 {
        let gauges = match self.gauges.lock() {
            Ok(gauges) => gauges,
            Err(poisoned) => poisoned.into_inner(),
        };
        let labels: Vec<String> = labels
            .iter()
            .map(|(key, value)| format!("{key}={value}"))
            .collect();
        gauges
            .get(&format!("{name}{{{}}}", labels.join(",")))
            .map_or(0.0, |gauge| {
                f64::from_bits(gauge.load(std::sync::atomic::Ordering::Relaxed))
            })
    }

    /// The value of the gauge `name`, which has no label.
    pub(crate) fn unlabelled_gauge(&self, name: &str) -> f64 {
        let gauges = match self.gauges.lock() {
            Ok(gauges) => gauges,
            Err(poisoned) => poisoned.into_inner(),
        };
        gauges.get(&format!("{name}{{}}")).map_or(0.0, |gauge| {
            f64::from_bits(gauge.load(std::sync::atomic::Ordering::Relaxed))
        })
    }

    /// The counts of `name` whose labels `keep` takes, added up.
    fn sum(&self, name: &str, keep: impl Fn(&str) -> bool) -> u64 {
        let counts = match self.counts.lock() {
            Ok(counts) => counts,
            Err(poisoned) => poisoned.into_inner(),
        };
        let prefix = format!("{name}{{");
        counts
            .iter()
            .filter_map(|(key, count)| {
                let labels = key.strip_prefix(&prefix)?.strip_suffix('}')?;
                keep(labels).then(|| count.load(std::sync::atomic::Ordering::Relaxed))
            })
            .sum()
    }

    /// The key of a series: its name, then its labels in braces.
    fn key(key: &metrics::Key) -> String {
        let labels: Vec<String> = key
            .labels()
            .map(|label| format!("{}={}", label.key(), label.value()))
            .collect();
        format!("{}{{{}}}", key.name(), labels.join(","))
    }
}

impl metrics::Recorder for Tally {
    fn describe_counter(
        &self,
        _: metrics::KeyName,
        _: Option<metrics::Unit>,
        _: metrics::SharedString,
    ) {
    }

    fn describe_gauge(
        &self,
        _: metrics::KeyName,
        _: Option<metrics::Unit>,
        _: metrics::SharedString,
    ) {
    }

    fn describe_histogram(
        &self,
        _: metrics::KeyName,
        _: Option<metrics::Unit>,
        _: metrics::SharedString,
    ) {
    }

    fn register_counter(&self, key: &metrics::Key, _: &metrics::Metadata<'_>) -> metrics::Counter {
        let mut counts = match self.counts.lock() {
            Ok(counts) => counts,
            Err(poisoned) => poisoned.into_inner(),
        };
        metrics::Counter::from_arc(Arc::clone(counts.entry(Self::key(key)).or_default())
            as Arc<dyn metrics::CounterFn + Send + Sync>)
    }

    fn register_gauge(&self, key: &metrics::Key, _: &metrics::Metadata<'_>) -> metrics::Gauge {
        let mut gauges = match self.gauges.lock() {
            Ok(gauges) => gauges,
            Err(poisoned) => poisoned.into_inner(),
        };
        metrics::Gauge::from_arc(Arc::clone(gauges.entry(Self::key(key)).or_default())
            as Arc<dyn metrics::GaugeFn + Send + Sync>)
    }

    fn register_histogram(
        &self,
        _: &metrics::Key,
        _: &metrics::Metadata<'_>,
    ) -> metrics::Histogram {
        metrics::Histogram::noop()
    }
}

/// A PROXY header of version 1, the text form, as a load balancer writes it (section 2.1 of the
/// text of HAProxy). `Header::Local` is the `UNKNOWN` line. Both addresses of a `Header::Proxied`
/// must be of one family, because the line names one protocol for both.
pub(crate) fn proxy_v1(header: crate::proxy::Header) -> Vec<u8> {
    match header {
        crate::proxy::Header::Local => b"PROXY UNKNOWN\r\n".to_vec(),
        crate::proxy::Header::Proxied {
            source,
            destination,
        } => {
            let protocol = match (source, destination) {
                (std::net::SocketAddr::V4(_), std::net::SocketAddr::V4(_)) => "TCP4",
                (std::net::SocketAddr::V6(_), std::net::SocketAddr::V6(_)) => "TCP6",
                _ => panic!("a version 1 header names one family for both addresses"),
            };
            format!(
                "PROXY {protocol} {} {} {} {}\r\n",
                source.ip(),
                destination.ip(),
                source.port(),
                destination.port()
            )
            .into_bytes()
        }
    }
}

/// A PROXY header of version 2, the binary form, as a load balancer writes it (section 2.2).
/// `Header::Local` is the `LOCAL` command with no address block. `tlvs` goes after the address
/// block as it is, so a test can write entries of either shape, good or broken.
pub(crate) fn proxy_v2(
    header: crate::proxy::Header,
    carrier: crate::proxy::Carrier,
    tlvs: &[u8],
) -> Vec<u8> {
    let mut out = vec![
        0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A,
    ];
    let mut body = Vec::new();
    match header {
        crate::proxy::Header::Local => {
            out.extend([0x20, 0x00]);
        }
        crate::proxy::Header::Proxied {
            source,
            destination,
        } => {
            let transport = match carrier {
                crate::proxy::Carrier::Stream => 1,
                crate::proxy::Carrier::Datagram => 2,
            };
            let family = match (source.ip(), destination.ip()) {
                (std::net::IpAddr::V4(from), std::net::IpAddr::V4(to)) => {
                    body.extend(from.octets());
                    body.extend(to.octets());
                    1
                }
                (std::net::IpAddr::V6(from), std::net::IpAddr::V6(to)) => {
                    body.extend(from.octets());
                    body.extend(to.octets());
                    2
                }
                _ => panic!("a version 2 header names one family for both addresses"),
            };
            body.extend(source.port().to_be_bytes());
            body.extend(destination.port().to_be_bytes());
            out.extend([0x21, family << 4 | transport]);
        }
    }
    body.extend(tlvs);
    out.extend(
        u16::try_from(body.len())
            .expect("a test header fits its length field")
            .to_be_bytes(),
    );
    out.extend(body);
    out
}

/// An upstream on loopback that answers each question with `192.0.2.80`, `delay` after it was
/// asked, so a query waits in the pipeline for that long. Returns its address.
pub(crate) async fn slow_upstream(delay: std::time::Duration) -> std::net::SocketAddr {
    let socket = Arc::new(
        tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("a loopback socket"),
    );
    let address = socket.local_addr().expect("a bound socket");
    tokio::spawn(async move {
        let mut buffer = vec![0u8; 4096];
        while let Ok((length, from)) = socket.recv_from(&mut buffer).await {
            let asked = buffer[..length].to_vec();
            let socket = Arc::clone(&socket);
            tokio::spawn(async move {
                tokio::time::sleep(delay).await;
                let Ok(query) = dns_proto::Message::parse(&asked) else {
                    return;
                };
                let mut reply = dns_proto::Message::response_to(&query, 1232).into_owned();
                if let Some(question) = query.questions.first() {
                    reply.answers.push(dns_proto::Record::new(
                        question.name.clone().into_owned(),
                        dns_proto::Class::IN,
                        dns_proto::Ttl::new(60).expect("a TTL"),
                        dns_proto::RData::A(std::net::Ipv4Addr::new(192, 0, 2, 80)),
                    ));
                }
                let mut out = Vec::new();
                if reply.write(&mut out).is_ok() {
                    let _ = socket.send_to(&out, from).await;
                }
            });
        }
    });
    address
}

/// A service that forwards to `upstream`, resolves for every client, and gives a query
/// `deadline`.
pub(crate) fn forwarding(
    upstream: std::net::SocketAddr,
    deadline: std::time::Duration,
) -> pipeline::DnsService {
    let service =
        pipeline::DnsService::new().with_upstreams(vec![pipeline::Upstream::udp([upstream])]);
    let running = service.settings();
    service.reload(
        tadoru_core::Revision::new(1),
        pipeline::Settings {
            deadline,
            zones: zones(),
            recursion: everybody(),
            encrypted_recursion: everybody(),
            ..running
        },
    );
    service
}

/// A recursion access list that holds every client, of either family.
pub(crate) fn everybody() -> tadoru_core::Recursion {
    allowing(&["0.0.0.0/0", "::/0"])
}

/// A recursion access list of the allow entries `ranges`, which the test holds to be one that
/// [`tadoru_core::AccessList::new`] reads. An empty `ranges` resolves for nobody.
pub(crate) fn allowing(ranges: &[&str]) -> tadoru_core::Recursion {
    let entries = ranges
        .iter()
        .map(|text| {
            tadoru_core::AccessEntry::allow(dns_proto::IpNet::parse(text).expect("a range"))
        })
        .collect();
    tadoru_core::Recursion::of(tadoru_core::AccessList::new(entries).expect("a list"))
}

/// The live waits of a TCP or TLS listener, holding `waits` until a test stores others.
pub(crate) fn live_waits(waits: crate::tcp::Waits) -> crate::tcp::LiveWaits {
    std::sync::Arc::new(arc_swap::ArcSwap::from_pointee(waits))
}

/// An access list of the entries `texts`, each of which can start with `!`, as `http_trust`
/// holds them. The test holds it to be one that [`tadoru_core::AccessList::new`] reads.
pub(crate) fn access_list(texts: &[&str]) -> tadoru_core::AccessList {
    let entries = texts
        .iter()
        .map(|text| tadoru_core::AccessEntry::parse(text).expect("an entry"))
        .collect();
    tadoru_core::AccessList::new(entries).expect("a list")
}

/// Whether this machine has IPv6 loopback. A test that needs it says so and passes where it
/// has none, such as an IPv4-only container, and runs everywhere else.
pub(crate) fn ipv6_loopback() -> bool {
    let up = std::net::UdpSocket::bind("[::1]:0").is_ok();
    if !up {
        eprintln!("skipped: this machine has no IPv6 loopback");
    }
    up
}

/// The peer at `text`, which a test writes in a form that is not mapped.
pub(crate) fn peer(text: &str) -> pipeline::PeerAddress {
    pipeline::PeerAddress::new(text.parse().expect("an address")).expect("not mapped")
}

/// A socket on every address of both families, which the server never opens: a query from
/// 127.0.0.1 reaches it with the peer `::ffff:127.0.0.1`. It stands in for a forged source in the
/// mapped form, which an IPv6 only socket of the server gets from nowhere else.
pub(crate) fn dual_stack(kind: socket2::Type) -> socket2::Socket {
    let socket = socket2::Socket::new(socket2::Domain::IPV6, kind, None).expect("an IPv6 socket");
    socket.set_only_v6(false).expect("both families");
    socket.set_nonblocking(true).expect("nonblocking");
    let any: std::net::SocketAddr = "[::]:0".parse().expect("an address");
    socket.bind(&any.into()).expect("a free port");
    socket
}

/// A UDP relay on 127.0.0.1 in front of a QUIC endpoint of both families on `port`. It carries the
/// packets of its client over `::1` until the flag it answers is set, and over 127.0.0.1 after, so
/// the endpoint sees the connection move to `::ffff:127.0.0.1`. Every packet of the endpoint goes
/// back to the client. Answers the address a client connects to.
pub(crate) async fn moving_relay(
    port: u16,
) -> (std::net::SocketAddr, Arc<std::sync::atomic::AtomicBool>) {
    let bind = |text: &'static str| async move {
        tokio::net::UdpSocket::bind(text).await.expect("a socket")
    };
    let (front, six, four) = (
        bind("127.0.0.1:0").await,
        bind("[::1]:0").await,
        bind("127.0.0.1:0").await,
    );
    six.connect(("::1", port)).await.expect("a route");
    four.connect(("127.0.0.1", port)).await.expect("a route");
    let relay = front.local_addr().expect("an address");
    let moved = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let moving = Arc::clone(&moved);
    tokio::spawn(async move {
        let mut client = None;
        let mut up = vec![0u8; 65536];
        let (mut down_six, mut down_four) = (vec![0u8; 65536], vec![0u8; 65536]);
        loop {
            let down = tokio::select! {
                Ok((len, from)) = front.recv_from(&mut up) => {
                    client = Some(from);
                    let back = match moving.load(std::sync::atomic::Ordering::SeqCst) {
                        true => &four,
                        false => &six,
                    };
                    let _ = back.send(&up[..len]).await;
                    continue;
                }
                Ok(len) = six.recv(&mut down_six) => &down_six[..len],
                Ok(len) = four.recv(&mut down_four) => &down_four[..len],
            };
            if let Some(client) = client {
                let _ = front.send_to(down, client).await;
            }
        }
    });
    (relay, moved)
}

/// What the code logs at the level of `info` and above on this thread, from [`logged`] until it
/// drops. A test on a runtime of one thread sees the lines of every task of it.
pub(crate) struct Logged {
    kept: Kept,
    _default: tracing::subscriber::DefaultGuard,
}

/// Somewhere to keep what was logged, so the test can read it.
#[derive(Clone, Default)]
struct Kept(Arc<std::sync::Mutex<Vec<u8>>>);

impl std::io::Write for Kept {
    fn write(&mut self, buffer: &[u8]) -> std::io::Result<usize> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .extend_from_slice(buffer);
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

/// Keep what this thread logs until the value drops.
pub(crate) fn logged() -> Logged {
    // A second dispatcher alive for the whole test binary. With one dispatcher registered,
    // `tracing` reads the interest of a callsite that it meets for the first time from the
    // default of the thread that meets it, so another test thread with no subscriber could
    // make a callsite of this test read as never wanted. With two, every dispatcher alive
    // counts (`crates/settings/src/zones.rs` does the same).
    static SECOND: std::sync::LazyLock<tracing::Dispatch> = std::sync::LazyLock::new(|| {
        tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default())
    });
    std::sync::LazyLock::force(&SECOND);
    let kept = Kept::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(kept.clone())
        .with_ansi(false)
        .with_max_level(tracing::Level::INFO)
        .finish();
    Logged {
        kept,
        _default: tracing::subscriber::set_default(subscriber),
    }
}

impl Logged {
    /// The reason of each `cut a zone transfer` line so far, in order.
    pub(crate) fn cuts(&self) -> Vec<String> {
        self.lines("cut a zone transfer")
            .iter()
            .filter_map(|line| {
                let reason = line.split("reason=").nth(1)?;
                let reason = reason.split_whitespace().next()?;
                Some(reason.trim_matches('"').to_owned())
            })
            .collect()
    }

    /// The `records` of each `cut a zone transfer` line so far, in order: the records that the
    /// transfer gave to its connection before the cut.
    pub(crate) fn cut_records(&self) -> Vec<u64> {
        self.lines("cut a zone transfer")
            .iter()
            .filter_map(|line| {
                let records = line.split("records=").nth(1)?;
                records.split_whitespace().next()?.parse().ok()
            })
            .collect()
    }

    /// How many `sent a zone transfer` lines were logged so far.
    pub(crate) fn sent(&self) -> usize {
        self.lines("sent a zone transfer").len()
    }

    /// How many lines that hold `message` were logged so far, for the test of a hook that debug
    /// assertions gate.
    #[cfg(debug_assertions)]
    pub(crate) fn count(&self, message: &str) -> usize {
        self.lines(message).len()
    }

    fn lines(&self, message: &str) -> Vec<String> {
        let kept = self
            .kept
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        String::from_utf8_lossy(&kept)
            .lines()
            .filter(|line| line.contains(message))
            .map(str::to_owned)
            .collect()
    }
}

/// The certificate that a client of a test shows, with the key that signs its handshake and the
/// SubjectPublicKeyInfo of its own key, as `rcgen` writes it: a second encoder beside the parse of
/// webpki.
pub(crate) struct Identity {
    /// The leaf first, then what the client sends above it.
    pub(crate) chain: Vec<rustls::pki_types::CertificateDer<'static>>,
    /// The key of the leaf, or of another pair where the test says so.
    pub(crate) key: rustls::pki_types::PrivateKeyDer<'static>,
    /// The SubjectPublicKeyInfo of the key of the leaf.
    pub(crate) spki: Vec<u8>,
}

impl Identity {
    /// A self-signed leaf of ECDSA P-256 with SHA-256 and no name, as the client identity of this
    /// server is, which `edit` can change first.
    pub(crate) fn made(edit: impl FnOnce(&mut rcgen::CertificateParams)) -> Self {
        use rcgen::PublicKeyData;
        let key = rcgen::KeyPair::generate().expect("a key");
        let mut params = rcgen::CertificateParams::new(Vec::new()).expect("no name");
        params.distinguished_name = rcgen::DistinguishedName::new();
        edit(&mut params);
        let certificate = params.self_signed(&key).expect("a certificate");
        Self {
            chain: vec![certificate.der().clone()],
            spki: key.subject_public_key_info(),
            key: rustls::pki_types::PrivateKeyDer::Pkcs8(key.serialize_der().into()),
        }
    }

    /// A leaf of the usual size.
    pub(crate) fn new() -> Self {
        Self::made(|_| {})
    }

    /// The same leaf, signed in the handshake by the key of `other`, a pair that does not match.
    pub(crate) fn with_key_of(self, other: &Identity) -> Self {
        Self {
            key: other.key.clone_key(),
            ..self
        }
    }

    /// The same leaf with `above` after it in the chain that the client sends.
    pub(crate) fn with_above(
        mut self,
        above: Vec<rustls::pki_types::CertificateDer<'static>>,
    ) -> Self {
        self.chain.extend(above);
        self
    }

    /// The pin that the leaf must give, from the encoder of `rcgen`.
    pub(crate) fn pin(&self) -> dns_proto::KeyPin {
        use sha2::Digest;
        dns_proto::KeyPin::new(sha2::Sha256::digest(&self.spki).into())
    }

    /// The pair as a client shows it, with no check that the key matches the leaf.
    pub(crate) fn certified(&self) -> CertifiedKey {
        let signing = rustls::crypto::ring::default_provider()
            .key_provider
            .load_private_key(self.key.clone_key())
            .expect("a key of ring");
        CertifiedKey::new(self.chain.clone(), signing)
    }
}

/// One CertificateRequest as the client saw it: the names of authorities and the schemes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Asked {
    pub(crate) authorities: Vec<Vec<u8>>,
    pub(crate) schemes: Vec<rustls::SignatureScheme>,
}

/// A resolver of client certificates that shows one, or none, and records each request.
#[derive(Debug)]
pub(crate) struct Showing {
    shown: Option<Arc<CertifiedKey>>,
    asks: std::sync::Mutex<Vec<Asked>>,
}

impl Showing {
    pub(crate) fn new(shown: Option<CertifiedKey>) -> Arc<Self> {
        Arc::new(Self {
            shown: shown.map(Arc::new),
            asks: std::sync::Mutex::default(),
        })
    }

    /// Each request the server sent, in order.
    pub(crate) fn asks(&self) -> Vec<Asked> {
        self.asks.lock().expect("no panic holds it").clone()
    }
}

impl rustls::client::ResolvesClientCert for Showing {
    fn resolve(
        &self,
        root_hint_subjects: &[&[u8]],
        sigschemes: &[rustls::SignatureScheme],
    ) -> Option<Arc<CertifiedKey>> {
        self.asks.lock().expect("no panic holds it").push(Asked {
            authorities: root_hint_subjects
                .iter()
                .map(|name| name.to_vec())
                .collect(),
            schemes: sigschemes.to_vec(),
        });
        self.shown.clone()
    }

    fn has_certs(&self) -> bool {
        true
    }
}

/// The sessions of a client, with a count of the TLS 1.3 tickets it received and took.
#[derive(Debug)]
pub(crate) struct Tickets {
    inner: rustls::client::ClientSessionMemoryCache,
    received: std::sync::atomic::AtomicUsize,
    taken: std::sync::atomic::AtomicUsize,
}

impl Tickets {
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Self {
            inner: rustls::client::ClientSessionMemoryCache::new(16),
            received: std::sync::atomic::AtomicUsize::new(0),
            taken: std::sync::atomic::AtomicUsize::new(0),
        })
    }

    pub(crate) fn received(&self) -> usize {
        self.received.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// The tickets that the client took to offer.
    pub(crate) fn taken(&self) -> usize {
        self.taken.load(std::sync::atomic::Ordering::SeqCst)
    }
}

impl rustls::client::ClientSessionStore for Tickets {
    fn set_kx_hint(&self, name: rustls::pki_types::ServerName<'static>, group: rustls::NamedGroup) {
        self.inner.set_kx_hint(name, group);
    }
    fn kx_hint(&self, name: &rustls::pki_types::ServerName<'_>) -> Option<rustls::NamedGroup> {
        self.inner.kx_hint(name)
    }
    fn set_tls12_session(
        &self,
        name: rustls::pki_types::ServerName<'static>,
        value: rustls::client::Tls12ClientSessionValue,
    ) {
        self.received
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.inner.set_tls12_session(name, value);
    }
    fn tls12_session(
        &self,
        name: &rustls::pki_types::ServerName<'_>,
    ) -> Option<rustls::client::Tls12ClientSessionValue> {
        self.inner.tls12_session(name)
    }
    fn remove_tls12_session(&self, name: &rustls::pki_types::ServerName<'static>) {
        self.inner.remove_tls12_session(name);
    }
    fn insert_tls13_ticket(
        &self,
        name: rustls::pki_types::ServerName<'static>,
        value: rustls::client::Tls13ClientSessionValue,
    ) {
        self.received
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.inner.insert_tls13_ticket(name, value);
    }
    fn take_tls13_ticket(
        &self,
        name: &rustls::pki_types::ServerName<'static>,
    ) -> Option<rustls::client::Tls13ClientSessionValue> {
        let taken = self.inner.take_tls13_ticket(name);
        if taken.is_some() {
            self.taken.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
        taken
    }
}

/// A client that trusts `root`, offers `alpn`, speaks `versions`, keeps its sessions in `kept`, and
/// shows what `showing` shows.
pub(crate) fn client_showing(
    root: rustls::pki_types::CertificateDer<'static>,
    alpn: &[&[u8]],
    versions: &[&'static rustls::SupportedProtocolVersion],
    showing: &Arc<Showing>,
    kept: &Arc<Tickets>,
) -> Arc<rustls::ClientConfig> {
    let mut config = (*client_of_versions(root, alpn, versions)).clone();
    config.client_auth_cert_resolver = Arc::clone(showing) as _;
    config.resumption = rustls::client::Resumption::store(Arc::clone(kept) as _);
    Arc::new(config)
}
