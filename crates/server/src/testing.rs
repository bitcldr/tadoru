//! What the transport tests answer with.
//!
//! A transport test needs one name that answers without a socket to anywhere else. This server
//! holds no name until a zone gives it one, so the zone is here rather than in the pipeline
//! (`04-blocking-and-first-deploy/10-local-zone-lite.md`). The tests ask for `example.test`,
//! which is reserved for exactly this by RFC 6761.

#![allow(clippy::expect_used)]

use std::sync::{Arc, OnceLock};

use rustls::sign::CertifiedKey;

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
    .expect("a zone this fixture wrote");
    // Upstream, so the set holds the one zone and the built-in served ones stay out of a
    // transport test. A transport test is about the socket rather than about which names exist.
    Arc::new(zone::Zones::new(vec![read], zone::Served::Upstream).expect("one zone is one name"))
}

/// One certificate for every test of an encrypted transport, made at test time.
///
/// rcgen rather than a file, because a private key in the repository trips a secret scanner,
/// and a transport test wants a real handshake rather than a real file. The certificate of
/// `ariadne/tests/fixtures/tls` holds the file rules instead.
struct Fixture {
    chain: Vec<rustls::pki_types::CertificateDer<'static>>,
    key: rustls::pki_types::PrivateKeyDer<'static>,
}

impl Fixture {
    /// A new key and a self-signed certificate for `example.test`.
    fn make() -> Self {
        let key = rcgen::KeyPair::generate().expect("a key");
        let mut params = rcgen::CertificateParams::new(vec![String::from("example.test")])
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
        metrics::Counter::from_arc(Arc::clone(counts.entry(Self::key(key)).or_default()))
    }

    fn register_gauge(&self, key: &metrics::Key, _: &metrics::Metadata<'_>) -> metrics::Gauge {
        let mut gauges = match self.gauges.lock() {
            Ok(gauges) => gauges,
            Err(poisoned) => poisoned.into_inner(),
        };
        metrics::Gauge::from_arc(Arc::clone(gauges.entry(Self::key(key)).or_default()))
    }

    fn register_histogram(
        &self,
        _: &metrics::Key,
        _: &metrics::Metadata<'_>,
    ) -> metrics::Histogram {
        metrics::Histogram::noop()
    }
}
