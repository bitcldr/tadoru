#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::*;
use config::{Node, Server, Snapshot};
use tadoru_core::UnixSeconds;

mod console_http3;
mod free_port;

#[cfg(target_os = "linux")]
pub(crate) use super::device::tests::devices_bind;

impl Listeners {
    /// The two parts of the preflight that this set runs, in the order of `Reload::bind_for`:
    /// the certificate of `loaded`, then the bind. The metadata of the read is that of the
    /// paths now.
    pub(crate) fn bind_for(
        &self,
        snapshot: &Snapshot,
        loaded: Option<certificates::Loaded>,
    ) -> Result<(), String> {
        let seen = loaded.map(|loaded| certificates::Seen {
            observed: certificates::Source::of(&snapshot.node)
                .map(certificates::Observed::of_source)
                .unwrap_or_default(),
            loaded: Ok(loaded),
            password_generation: None,
            attempt: self
                .attempts
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed),
        });
        let certificate = self.certificate_seen(snapshot, seen)?;
        self.bind_checked(snapshot, certificate)
    }
}

/// A snapshot that listens on these addresses and nothing else.
///
/// Built through the validating path, so the addresses go through the same
/// checks a file's would.
pub(crate) fn listening_on(revision: u64, addresses: &[SocketAddr]) -> Snapshot {
    listening_with(revision, addresses, 1)
}

/// The same, with `workers` UDP workers for each address.
fn listening_with(revision: u64, addresses: &[SocketAddr], workers: u32) -> Snapshot {
    let listen = addresses
        .iter()
        .map(|address| format!("\"{address}\""))
        .collect::<Vec<_>>()
        .join(", ");
    let raw: config::raw::Node = toml::from_str(&format!(
        "listen = [{listen}]\nudp_workers = {workers}\nmetrics_listen = \"\"\n"
    ))
    .unwrap();
    let node = Node::validate(raw, std::path::Path::new("node.toml")).unwrap();
    Snapshot::new(
        revision,
        node,
        Server::default(),
        config::Blocking::default(),
        config::clients::Checked::default(),
        std::collections::BTreeMap::new(),
        std::sync::Arc::default(),
    )
}

pub(crate) use free_port::free_address;

/// The whole cycle: bind for a snapshot, serve it, then serve one that does
/// not want it.
///
/// The addresses are asked a real question at each step, because the map this
/// keeps is bookkeeping and the socket is the thing that matters. Found by
/// review: the first version asserted the bookkeeping alone.
#[tokio::test]
async fn an_address_that_leaves_the_list_stops_being_served() {
    let (listeners, _stopping) = Listeners::new(
        1232,
        tokio::runtime::Handle::current(),
        std::env::temp_dir(),
        crate::secrets::SecretBook::unset(),
    );
    let service = DnsService::new();
    let first = free_address();
    let second = free_address();

    let both = listening_on(1, &[first, second]);
    listeners.bind_for(&both, None).unwrap();
    listeners.commit(&both, &service);
    assert_eq!(listeners.addresses(), sorted(&[first, second]));
    assert!(answers(first).await, "the first address does not answer");
    assert!(answers(second).await, "the second address does not answer");

    // A generation that keeps one and drops the other.
    let one = listening_on(2, &[first]);
    listeners.bind_for(&one, None).unwrap();
    listeners.commit(&one, &service);
    assert_eq!(listeners.addresses(), vec![first]);
    assert_eq!(listeners.serving(), 1);
    assert!(answers(first).await, "the address that stayed stopped");
    assert!(
        !answers(second).await,
        "the address that left the list is still answering"
    );
}

/// Whether a DNS query to this address is answered.
///
/// One datagram and a short wait. Nothing else is listening on a port the
/// operating system just handed out, so silence means this server is not.
async fn answers(address: SocketAddr) -> bool {
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    // A minimal query for `example.test`, which the pipeline answers from its
    // own data and without an upstream.
    let mut query = vec![0x33, 0x44, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
    query.extend_from_slice(b"\x07example\x04test\x00\x00\x01\x00\x01");
    if socket.send_to(&query, address).await.is_err() {
        return false;
    }
    let mut answer = vec![0u8; 512];
    tokio::time::timeout(
        std::time::Duration::from_millis(500),
        socket.recv_from(&mut answer),
    )
    .await
    .is_ok_and(|received| received.is_ok())
}

/// An address that is already served is not bound again, and it keeps
/// serving across a generation that still asks for it.
#[tokio::test]
async fn an_address_that_stays_is_not_rebound() {
    let (listeners, _stopping) = Listeners::new(
        1232,
        tokio::runtime::Handle::current(),
        std::env::temp_dir(),
        crate::secrets::SecretBook::unset(),
    );
    let service = DnsService::new();
    let address = free_address();

    let first = listening_on(1, &[address]);
    listeners.bind_for(&first, None).unwrap();
    listeners.commit(&first, &service);
    let before = listeners.addresses();

    let second = listening_on(2, &[address]);
    listeners.bind_for(&second, None).unwrap();
    listeners.commit(&second, &service);

    assert_eq!(listeners.addresses(), before);
    assert_eq!(listeners.serving(), 1);
}

/// An address that is served keeps the worker count of its bind, and an address that a
/// revision adds takes the count of that revision. So `Serving` reads the binds.
#[tokio::test]
async fn an_address_keeps_the_workers_of_its_bind() {
    let (listeners, _stopping) = Listeners::new(
        1232,
        tokio::runtime::Handle::current(),
        std::env::temp_dir(),
        crate::secrets::SecretBook::unset(),
    );
    let service = DnsService::new();
    let (kept, added) = (free_address(), free_address());

    let first = listening_with(1, &[kept], 1);
    listeners.bind_for(&first, None).unwrap();
    listeners.commit(&first, &service);
    assert_eq!(listeners.udp_workers(), [(kept, 1)].into());

    let second = listening_with(2, &[kept, added], 2);
    listeners.bind_for(&second, None).unwrap();
    listeners.commit(&second, &service);
    assert_eq!(listeners.udp_workers(), [(kept, 1), (added, 2)].into());

    let third = listening_with(3, &[added], 2);
    listeners.bind_for(&third, None).unwrap();
    listeners.commit(&third, &service);
    assert_eq!(
        listeners.udp_workers(),
        [(added, 2)].into(),
        "a dropped address"
    );
}

/// A port something else holds is refused by the preflight, and nothing is
/// served because of it.
#[tokio::test]
async fn a_port_that_is_held_is_refused_by_the_preflight() {
    let (listeners, _stopping) = Listeners::new(
        1232,
        tokio::runtime::Handle::current(),
        std::env::temp_dir(),
        crate::secrets::SecretBook::unset(),
    );
    let held = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let address = held.local_addr().unwrap();

    let wanted = listening_on(1, &[address]);
    let problem = listeners
        .bind_for(&wanted, None)
        .expect_err("the address is held by this test");
    assert!(problem.contains(&address.to_string()), "{problem}");
    assert_eq!(listeners.serving(), 0);
}

/// Sockets bound for a change that was refused are given back at the next
/// commit, rather than held for the life of the process.
#[tokio::test]
async fn sockets_bound_for_a_refused_change_are_given_back() {
    let (listeners, _stopping) = Listeners::new(
        1232,
        tokio::runtime::Handle::current(),
        std::env::temp_dir(),
        crate::secrets::SecretBook::unset(),
    );
    let service = DnsService::new();
    let running = free_address();
    let abandoned = free_address();

    // Revision 1 serves one address.
    let first = listening_on(1, &[running]);
    listeners.bind_for(&first, None).unwrap();
    listeners.commit(&first, &service);

    // Revision 2 binds another and is then refused, so nothing commits it.
    listeners
        .bind_for(&listening_on(2, &[running, abandoned]), None)
        .unwrap();

    // Revision 3 does not want it. Committing 3 drops what 2 bound, so the
    // port is free again.
    let third = listening_on(3, &[running]);
    listeners.bind_for(&third, None).unwrap();
    listeners.commit(&third, &service);
    assert_eq!(listeners.addresses(), vec![running]);

    std::net::UdpSocket::bind(abandoned)
        .expect("the socket bound for the refused change was not given back");
}

/// A snapshot with one plain address, these TLS addresses, and the two certificate files.
pub(crate) fn serving_tls(
    revision: u64,
    plain: SocketAddr,
    tls: &[SocketAddr],
    certificate: &std::path::Path,
    key: &std::path::Path,
) -> Snapshot {
    let tls = tls
        .iter()
        .map(|address| format!("\"{address}\""))
        .collect::<Vec<_>>()
        .join(", ");
    let raw: config::raw::Node = toml::from_str(&format!(
        "listen = [\"{plain}\"]\nudp_workers = 1\nmetrics_listen = \"\"\n\
         tls_listen = [{tls}]\ntls_certificate_file = {:?}\ntls_private_key_file = {:?}\n",
        certificate.display().to_string(),
        key.display().to_string(),
    ))
    .unwrap();
    let node = Node::validate(raw, std::path::Path::new("node.toml")).unwrap();
    Snapshot::new(
        revision,
        node,
        Server::default(),
        config::Blocking::default(),
        config::clients::Checked::default(),
        std::collections::BTreeMap::new(),
        std::sync::Arc::default(),
    )
}

/// The certificate files of `snapshot`, loaded and judged the way the preflight does it.
fn loaded(snapshot: &Snapshot) -> Option<certificates::Loaded> {
    snapshot
        .node
        .tls_files()
        .map(|files| certificates::load(files).unwrap())
}

/// A self-signed certificate for `dns.example.test` and its key, made in memory.
pub(crate) struct Made {
    pub(crate) chain: String,
    pub(crate) key: String,
    pub(crate) leaf: rustls::pki_types::CertificateDer<'static>,
}

/// Two certificates, so a test can swap one for the other.
///
/// rcgen rather than the `make.sh` of `certificates.rs`. A process that a test spawns keeps a
/// copy of a socket that a parallel test binds at that moment. The other test then finds
/// the port it gave back still held until the process ends. Found by the tests of this
/// file, which failed nearly every run beside a test that ran `make.sh`.
pub(crate) fn made(which: usize) -> &'static Made {
    static MADE: std::sync::OnceLock<Vec<Made>> = std::sync::OnceLock::new();
    let all = MADE.get_or_init(|| {
        (0..2)
            .map(|_| {
                let key = rcgen::KeyPair::generate().unwrap();
                let params =
                    rcgen::CertificateParams::new(vec![String::from("dns.example.test")]).unwrap();
                let certificate = params.self_signed(&key).unwrap();
                Made {
                    chain: certificate.pem(),
                    key: key.serialize_pem(),
                    leaf: certificate.der().clone(),
                }
            })
            .collect()
    });
    &all[which]
}

/// A certificate that holds `127.0.0.1` beside `dns.example.test`, for a client that found the
/// server by its address and checks the address rather than a name (RFC 9462 section 4.2).
/// Apart from [`made`], because the ACME store refuses a certificate whose names are not
/// those of its order.
fn made_for_address() -> &'static Made {
    static MADE: std::sync::OnceLock<Made> = std::sync::OnceLock::new();
    MADE.get_or_init(|| {
        let key = rcgen::KeyPair::generate().unwrap();
        let params = rcgen::CertificateParams::new(vec![
            String::from("dns.example.test"),
            String::from("127.0.0.1"),
        ])
        .unwrap();
        let certificate = params.self_signed(&key).unwrap();
        Made {
            chain: certificate.pem(),
            key: key.serialize_pem(),
            leaf: certificate.der().clone(),
        }
    })
}

/// Place certificate `which` and its key at the modes certbot leaves.
pub(crate) fn placed_pair(
    dir: &std::path::Path,
    which: usize,
) -> (std::path::PathBuf, std::path::PathBuf) {
    let made = made(which);
    (
        certificates::tests::placed(dir, &format!("{which}.crt"), made.chain.as_bytes(), 0o644),
        certificates::tests::placed(dir, &format!("{which}.key"), made.key.as_bytes(), 0o600),
    )
}

/// Whether a DNS query over TLS to this address is answered, by a client that trusts both
/// certificates of [`made`].
async fn answers_over_tls(address: SocketAddr) -> bool {
    leaf_over_tls(address).await.is_some()
}

/// The leaf certificate of a TLS connection whose DNS query was answered, or `None` where
/// the query was not.
pub(crate) async fn leaf_over_tls(
    address: SocketAddr,
) -> Option<rustls::pki_types::CertificateDer<'static>> {
    leaf_over_tls_trusting(address, &[]).await
}

/// [`leaf_over_tls`], by a client that also trusts `more`, such as the test CA of `make.sh`.
pub(crate) async fn leaf_over_tls_trusting(
    address: SocketAddr,
    more: &[rustls::pki_types::CertificateDer<'static>],
) -> Option<rustls::pki_types::CertificateDer<'static>> {
    let mut roots = rustls::RootCertStore::empty();
    for which in 0..2 {
        roots.add(made(which).leaf.clone()).unwrap();
    }
    for root in more {
        roots.add(root.clone()).unwrap();
    }
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
    let name = rustls::pki_types::ServerName::try_from("dns.example.test").unwrap();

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
    tokio::time::timeout(std::time::Duration::from_secs(5), asked)
        .await
        .ok()
        .flatten()
}

/// The discovery report takes its certificate parts from the certificate that serves: none
/// before a certificate serves, and the parts of the served leaf after the commit.
#[tokio::test]
async fn the_discovery_report_reads_the_certificate_that_serves() {
    let (listeners, _stopping) = Listeners::new(
        1232,
        tokio::runtime::Handle::current(),
        std::env::temp_dir(),
        crate::secrets::SecretBook::unset(),
    );
    let service = DnsService::new();
    let plain = free_address();
    let report = tadoru_core::DiscoveryReport {
        name: Some(String::from("dns.example.test")),
        plain: vec![plain.ip()],
        sets: vec![plain.ip()],
        opportunistic: vec![plain.ip()],
        ..tadoru_core::DiscoveryReport::default()
    };
    listeners.publish_discovery(report.clone());
    assert_eq!(listeners.discovery_report().load().certificate, None);

    let dir = tempfile::tempdir().unwrap();
    let (chain, key) = placed_pair(dir.path(), 0);
    let snapshot = serving_tls(1, plain, &[free_address()], &chain, &key);
    listeners.bind_for(&snapshot, loaded(&snapshot)).unwrap();
    listeners.commit(&snapshot, &service);
    listeners.publish_discovery(report);
    let fitted = listeners
        .discovery_report()
        .load()
        .certificate
        .clone()
        .expect("a certificate serves");
    assert!(fitted.for_name);
    assert_eq!(
        fitted.upgrades,
        [(plain.ip(), tadoru_core::Upgrade::Opportunistic)]
    );
}

/// An address in `tls_listen` answers DNS over TLS after the commit, with the certificate
/// the files name, and stops when a revision drops it. The plain address beside it keeps
/// answering throughout.
#[tokio::test]
async fn an_address_in_tls_listen_answers_over_tls() {
    let (listeners, _stopping) = Listeners::new(
        1232,
        tokio::runtime::Handle::current(),
        std::env::temp_dir(),
        crate::secrets::SecretBook::unset(),
    );
    let service = DnsService::new();
    let dir = tempfile::tempdir().unwrap();
    let (chain, key) = placed_pair(dir.path(), 0);
    let plain = free_address();
    let encrypted = free_address();

    let first = serving_tls(1, plain, &[encrypted], &chain, &key);
    listeners.bind_for(&first, loaded(&first)).unwrap();
    listeners.commit(&first, &service);
    assert_eq!(listeners.serving(), 2);
    assert!(
        answers_over_tls(encrypted).await,
        "the TLS address does not answer"
    );
    assert!(answers(plain).await, "the plain address does not answer");

    let second = serving_tls(2, plain, &[], &chain, &key);
    listeners.bind_for(&second, loaded(&second)).unwrap();
    listeners.commit(&second, &service);
    assert_eq!(listeners.addresses(), vec![plain]);
    assert!(
        !answers_over_tls(encrypted).await,
        "the TLS address that left the list is still answering"
    );
    assert!(answers(plain).await, "the plain address stopped");
}

/// A revision that leaves the files alone keeps the TLS configuration, and with it the
/// sessions and ticket keys, so no client pays a full handshake for it. A revision with other files
/// replaces it, and the listener that runs serves the new one without a restart.
#[tokio::test]
async fn the_configuration_changes_only_with_the_files() {
    let (listeners, _stopping) = Listeners::new(
        1232,
        tokio::runtime::Handle::current(),
        std::env::temp_dir(),
        crate::secrets::SecretBook::unset(),
    );
    let service = DnsService::new();
    let dir = tempfile::tempdir().unwrap();
    let (first_chain, first_key) = placed_pair(dir.path(), 0);
    let (second_chain, second_key) = placed_pair(dir.path(), 1);
    let plain = free_address();
    let encrypted = free_address();

    let first = serving_tls(1, plain, &[encrypted], &first_chain, &first_key);
    listeners.bind_for(&first, loaded(&first)).unwrap();
    listeners.commit(&first, &service);
    let before = listeners.served_configuration().unwrap();

    let same = serving_tls(2, plain, &[encrypted], &first_chain, &first_key);
    listeners.bind_for(&same, loaded(&same)).unwrap();
    listeners.commit(&same, &service);
    assert!(
        Arc::ptr_eq(&before, &listeners.served_configuration().unwrap()),
        "the same files built a new configuration"
    );

    let other = serving_tls(3, plain, &[encrypted], &second_chain, &second_key);
    listeners.bind_for(&other, loaded(&other)).unwrap();
    listeners.commit(&other, &service);
    assert!(
        !Arc::ptr_eq(&before, &listeners.served_configuration().unwrap()),
        "other files kept the old configuration"
    );
    // The client trusts both, so an answer alone does not tell them apart.
    assert_eq!(
        leaf_over_tls(encrypted).await,
        Some(made(1).leaf.clone()),
        "the listener that runs does not serve the new certificate"
    );
}

/// A revision that drops the files and the TLS addresses forgets the certificate, so a later
/// revision with the same files builds it again rather than reading a pointer nobody serves.
#[tokio::test]
async fn a_revision_without_files_forgets_the_certificate() {
    let (listeners, _stopping) = Listeners::new(
        1232,
        tokio::runtime::Handle::current(),
        std::env::temp_dir(),
        crate::secrets::SecretBook::unset(),
    );
    let service = DnsService::new();
    let dir = tempfile::tempdir().unwrap();
    let (chain, key) = placed_pair(dir.path(), 0);
    let plain = free_address();
    let encrypted = free_address();

    let first = serving_tls(1, plain, &[encrypted], &chain, &key);
    listeners.bind_for(&first, loaded(&first)).unwrap();
    listeners.commit(&first, &service);
    assert!(listeners.served_configuration().is_some());

    assert_eq!(listeners.certificate_report().load().len(), 1);

    let none = listening_on(2, &[plain]);
    listeners.bind_for(&none, None).unwrap();
    listeners.commit(&none, &service);
    assert!(listeners.served_configuration().is_none());
    assert!(
        listeners.certificate_report().load().is_empty(),
        "the health report names a certificate nothing serves"
    );
    assert_eq!(listeners.addresses(), vec![plain]);
}

/// A revision that drops the files and the TLS addresses shows no stored session: the gauges
/// of DoT and DoH go to 0, as after a clear. Other tests of this binary serve stores of their
/// own at the same time and can take the place of this one, so the test puts a count in its
/// gauges by hand, as a stored session would, rather than through a handshake.
#[tokio::test]
async fn a_revision_without_files_shows_no_stored_session() {
    let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
    let handle = recorder.handle();
    let stored = |transport: &str, part: &str| -> Option<f64> {
        let series = [
            format!("transport=\"{transport}\""),
            format!("part=\"{part}\""),
        ];
        handle
            .render()
            .lines()
            .find(|line| {
                line.starts_with(&format!("{}{{", server::telemetry::TLS_SESSIONS_STORED))
                    && series.iter().all(|label| line.contains(label.as_str()))
            })
            .and_then(|line| line.rsplit(' ').next()?.parse().ok())
    };
    let (listeners, _stopping) = Listeners::new(
        1232,
        tokio::runtime::Handle::current(),
        std::env::temp_dir(),
        crate::secrets::SecretBook::unset(),
    );
    let service = DnsService::new();
    let dir = tempfile::tempdir().unwrap();
    let (chain, key) = placed_pair(dir.path(), 0);
    let plain = free_address();
    let encrypted = free_address();

    let first = serving_tls(1, plain, &[encrypted], &chain, &key);
    listeners.bind_for(&first, loaded(&first)).unwrap();
    metrics::with_local_recorder(&recorder, || {
        listeners.commit(&first, &service);
        for transport in ["tls", "https"] {
            metrics::gauge!(
                server::telemetry::TLS_SESSIONS_STORED,
                "transport" => transport,
                "part" => "new"
            )
            .set(3.0);
        }
    });
    assert_eq!(stored("tls", "new"), Some(3.0));
    assert_eq!(stored("https", "new"), Some(3.0));

    let none = listening_on(2, &[plain]);
    listeners.bind_for(&none, None).unwrap();
    metrics::with_local_recorder(&recorder, || listeners.commit(&none, &service));
    assert!(listeners.served_configuration().is_none());
    for transport in ["tls", "https"] {
        for part in ["new", "resumed"] {
            assert_eq!(
                stored(transport, part),
                Some(0.0),
                "{transport} {part} after the files left"
            );
        }
    }
}

/// A read of the content, as the hourly one, serves a changed file from the next handshake. A
/// broken file is refused, and the certificate before it keeps serving.
#[tokio::test]
async fn a_reload_serves_changed_files_and_keeps_the_old_for_broken_ones() {
    let (listeners, _stopping) = Listeners::new(
        1232,
        tokio::runtime::Handle::current(),
        std::env::temp_dir(),
        crate::secrets::SecretBook::unset(),
    );
    let service = DnsService::new();
    let dir = tempfile::tempdir().unwrap();
    let place = |chain: &[u8], key: &[u8]| {
        (
            certificates::tests::placed(dir.path(), "chain.pem", chain, 0o644),
            certificates::tests::placed(dir.path(), "key.pem", key, 0o600),
        )
    };
    let (chain, key) = place(made(0).chain.as_bytes(), made(0).key.as_bytes());
    let plain = free_address();
    let encrypted = free_address();
    let first = serving_tls(1, plain, &[encrypted], &chain, &key);
    listeners.bind_for(&first, loaded(&first)).unwrap();
    listeners.commit(&first, &service);
    let live = config::Live::new(first);

    assert_eq!(
        listeners.watch_certificate(&live, watch::Look::Content),
        watch::Watched::Same,
        "nothing changed"
    );

    place(made(1).chain.as_bytes(), made(1).key.as_bytes());
    assert_eq!(
        listeners.watch_certificate(&live, watch::Look::Content),
        watch::Watched::Served
    );
    assert_eq!(
        leaf_over_tls(encrypted).await,
        Some(made(1).leaf.clone()),
        "the next handshake does not meet the renewed certificate"
    );

    place(b"not a certificate", made(1).key.as_bytes());
    let watch::Watched::Refused { refusal, .. } =
        listeners.watch_certificate(&live, watch::Look::Content)
    else {
        panic!("a broken file is refused");
    };
    assert!(refusal.contains("tls_certificate_file"), "{refusal}");
    assert_eq!(
        leaf_over_tls(encrypted).await,
        Some(made(1).leaf.clone()),
        "a broken file replaced the certificate"
    );

    // The health report names the refusal, and the next read that works clears it.
    let report = listeners.certificate_report().load_full();
    assert_eq!(report.len(), 1);
    assert_eq!(report[0].file, chain);
    assert_eq!(report[0].problem.as_deref(), Some(refusal.as_str()));
    place(made(1).chain.as_bytes(), made(1).key.as_bytes());
    assert_eq!(
        listeners.watch_certificate(&live, watch::Look::Content),
        watch::Watched::Same
    );
    assert_eq!(listeners.certificate_report().load()[0].problem, None);
}

/// A reload that read the files of a revision that stopped running before the store stores
/// nothing. The revision that replaced it read its own files at its preflight.
#[tokio::test]
async fn a_reload_from_a_revision_that_left_stores_nothing() {
    let (listeners, _stopping) = Listeners::new(
        1232,
        tokio::runtime::Handle::current(),
        std::env::temp_dir(),
        crate::secrets::SecretBook::unset(),
    );
    let service = DnsService::new();
    let dir = tempfile::tempdir().unwrap();
    let (first_chain, first_key) = placed_pair(dir.path(), 0);
    let (second_chain, second_key) = placed_pair(dir.path(), 1);
    let plain = free_address();
    let encrypted = free_address();
    let first = serving_tls(1, plain, &[encrypted], &first_chain, &first_key);
    listeners.bind_for(&first, loaded(&first)).unwrap();
    listeners.commit(&first, &service);
    let before = listeners.served_configuration().unwrap();

    // The reload reads revision 1, whose files now hold certificate 1. Revision 2 is published
    // between the read and the store, so the store finds another revision running.
    let live = config::Live::new(serving_tls(
        1,
        plain,
        &[encrypted],
        &second_chain,
        &second_key,
    ));
    let read = listeners
        .read_certificate(&live, watch::Look::Content)
        .unwrap()
        .unwrap();
    live.publish(serving_tls(
        2,
        plain,
        &[encrypted],
        &first_chain,
        &first_key,
    ));

    assert_eq!(
        listeners.store_certificate(&live, read),
        watch::Watched::Stale
    );
    assert!(
        Arc::ptr_eq(&before, &listeners.served_configuration().unwrap()),
        "a reload of a revision that left replaced the certificate"
    );
}

/// A reload that read the files before a revision changed the source to ACME stores nothing.
/// Where an ACME certificate serves, every transport keeps it. Where none does yet, every
/// transport still refuses the handshake, because the reload never fills a slot that waits
/// for ACME.
#[tokio::test]
async fn a_reload_from_before_a_change_to_acme_stores_nothing() {
    for issued in [true, false] {
        let (listeners, _stopping) = Listeners::new(
            1232,
            tokio::runtime::Handle::current(),
            std::env::temp_dir(),
            crate::secrets::SecretBook::unset(),
        );
        let service = DnsService::new();
        let dir = tempfile::tempdir().unwrap();
        let (file_chain, file_key) = placed_pair(dir.path(), 0);
        let (acme_chain, acme_key) = placed_pair(dir.path(), 1);
        let encrypted = Encrypted::free();
        let plain = free_address();
        let from_files = serving_all(1, plain, &encrypted, &files(&file_chain, &file_key));
        listeners
            .bind_for(&from_files, loaded(&from_files))
            .unwrap();
        listeners.commit(&from_files, &service);

        // The reload reads the files and builds what it read. The revision that changes the
        // source to ACME lands before the store.
        let live = config::Live::new(serving_all(
            1,
            plain,
            &encrypted,
            &files(&file_chain, &file_key),
        ));
        let read = listeners
            .read_certificate(&live, watch::Look::Content)
            .unwrap()
            .unwrap();
        let to_acme = serving_all(2, plain, &encrypted, ACME);
        listeners.bind_for(&to_acme, None).unwrap();
        listeners.commit(&to_acme, &service);
        if issued {
            listeners.store_issued(
                loaded(&serving_tls(9, free_address(), &[], &acme_chain, &acme_key)).unwrap(),
            );
        }

        assert_eq!(
            listeners.store_certificate(&live, read),
            watch::Watched::Stale
        );
        if issued {
            assert_eq!(
                leaf_over_tls(encrypted.tls).await,
                Some(made(1).leaf.clone())
            );
            assert_eq!(
                leaf_over_quic_offering(encrypted.quic, b"doq").await,
                Some(made(1).leaf.clone())
            );
            assert_eq!(encrypted.served().await, [true; 4]);
        } else {
            assert_eq!(
                encrypted.served().await,
                [false; 4],
                "the reload filled a slot"
            );
        }
    }
}

/// A client that found the server by its address uses the address as the host of its DoH
/// request and sends no server name (RFC 9462 section 6.3). It expands the template of the DoH
/// record of the designation and gets an answer, for each path.
///
/// Expansion fills `{?dns}` as RFC 6570 section 3.2.1 does. A path of unreserved segments is
/// one that resolution and normalization by RFC 3986 sections 5.2 and 6.2.2 leave as it is,
/// which `doh_template` holds, so the client asks for exactly the path the listener serves.
#[tokio::test]
async fn a_client_that_found_the_server_by_its_address_gets_an_answer() {
    let dir = tempfile::tempdir().unwrap();
    let made = made_for_address();
    let chain = certificates::tests::placed(dir.path(), "a.crt", made.chain.as_bytes(), 0o644);
    let key = certificates::tests::placed(dir.path(), "a.key", made.key.as_bytes(), 0o600);
    for (revision, path) in (1..).zip(["/dns-query", "/resolve", "/v1/dns", "/a~b_c.d"]) {
        let (listeners, _stopping) = Listeners::new(
            1232,
            tokio::runtime::Handle::current(),
            std::env::temp_dir(),
            crate::secrets::SecretBook::unset(),
        );
        let service = DnsService::new();
        let https = free_address();
        let raw: config::raw::Node = toml::from_str(&format!(
            "listen = [\"{}\"]\nudp_workers = 1\nmetrics_listen = \"\"\n\
             https_listen = [\"{https}\"]\nhttp_path = {path:?}\n\
             tls_server_name = \"dns.example.test\"\n\
             tls_certificate_file = {:?}\ntls_private_key_file = {:?}\n",
            free_address(),
            chain.display().to_string(),
            key.display().to_string(),
        ))
        .unwrap();
        let node = Node::validate(raw, std::path::Path::new("node.toml")).unwrap();
        let snapshot = Snapshot::new(
            revision,
            node,
            Server::default(),
            config::Blocking::default(),
            config::clients::Checked::default(),
            std::collections::BTreeMap::new(),
            std::sync::Arc::default(),
        );
        listeners.bind_for(&snapshot, loaded(&snapshot)).unwrap();
        listeners.commit(&snapshot, &service);

        let template = pipeline::designation::doh_template(path).expect("a template");
        let target = template.replace("{?dns}", "?dns=M0QBAAABAAAAAAAAB2V4YW1wbGUEdGVzdAAAAQAB");
        assert_eq!(
            target.split('?').next(),
            Some(path),
            "the client asks for the path"
        );
        assert_eq!(
            by_address(https, &target).await,
            Some(http::StatusCode::OK),
            "{path}"
        );
    }
}

/// The status of a DoH GET for `target` over HTTPS, with the address as the host and no server
/// name, by a client that checks the address in the certificate.
async fn by_address(address: SocketAddr, target: &str) -> Option<http::StatusCode> {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(made_for_address().leaf.clone()).unwrap();
    let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
    // An address as the server name: rustls checks the address and sends no SNI.
    let name = rustls::pki_types::ServerName::IpAddress(address.ip().into());
    let request = http::Request::get(target)
        .header("host", address.to_string())
        .body(http_body_util::Empty::<bytes::Bytes>::new())
        .unwrap();
    let asked = async {
        let socket = tokio::net::TcpStream::connect(address).await.ok()?;
        let stream = connector.connect(name, socket).await.ok()?;
        let (mut sender, connection) =
            hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(stream))
                .await
                .ok()?;
        tokio::spawn(connection);
        let response = sender.send_request(request).await.ok()?;
        Some(response.status())
    };
    tokio::time::timeout(std::time::Duration::from_secs(5), asked)
        .await
        .ok()
        .flatten()
}

/// A snapshot with one plain address and the three HTTP listeners: `https`, `http` from a
/// proxy at 127.0.0.1, and `doh.sock` where `socket` says, with the certificate files.
fn serving_doh(
    revision: u64,
    plain: SocketAddr,
    https: &[SocketAddr],
    http: &[SocketAddr],
    socket: bool,
    certificate: &std::path::Path,
    key: &std::path::Path,
) -> Snapshot {
    let list = |addresses: &[SocketAddr]| {
        addresses
            .iter()
            .map(|address| format!("\"{address}\""))
            .collect::<Vec<_>>()
            .join(", ")
    };
    let raw: config::raw::Node = toml::from_str(&format!(
        "listen = [\"{plain}\"]\nudp_workers = 1\nmetrics_listen = \"\"\n\
         https_listen = [{}]\nhttp_listen = [{}]\nhttp_socket = {socket}\n\
         http_trust = [\"127.0.0.1\"]\n\
         tls_certificate_file = {:?}\ntls_private_key_file = {:?}\n",
        list(https),
        list(http),
        certificate.display().to_string(),
        key.display().to_string(),
    ))
    .unwrap();
    let node = Node::validate(raw, std::path::Path::new("node.toml")).unwrap();
    Snapshot::new(
        revision,
        node,
        Server::default(),
        config::Blocking::default(),
        config::clients::Checked::default(),
        std::collections::BTreeMap::new(),
        std::sync::Arc::default(),
    )
}

/// The test query by GET, as a proxy forwards it for 198.51.100.7.
fn doh_get() -> http::Request<http_body_util::Empty<bytes::Bytes>> {
    // `example.test A`, written as base64url by hand: twelve octets of header and the question.
    http::Request::get("/dns-query?dns=M0QBAAABAAAAAAAAB2V4YW1wbGUEdGVzdAAAAQAB")
        .header("host", "dns.example.test")
        .header("x-forwarded-for", "198.51.100.7")
        .body(http_body_util::Empty::new())
        .unwrap()
}

/// The status of one GET over a connection already open.
async fn status_over<S>(stream: S) -> Option<http::StatusCode>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + Unpin + 'static,
{
    head_over(stream).await.map(|head| head.status)
}

/// The status and headers of one DoH GET over `stream`.
async fn head_over<S>(stream: S) -> Option<http::response::Parts>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + Unpin + 'static,
{
    let (mut sender, connection) =
        hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(stream))
            .await
            .ok()?;
    tokio::spawn(connection);
    let response = sender.send_request(doh_get()).await.ok()?;
    Some(response.into_parts().0)
}

/// The status of a GET over HTTPS to `address`, trusting both test certificates.
async fn over_https(address: SocketAddr) -> Option<http::StatusCode> {
    head_over_https(address).await.map(|head| head.status)
}

/// The status and headers of one DoH GET over HTTPS to `address`.
async fn head_over_https(address: SocketAddr) -> Option<http::response::Parts> {
    let mut roots = rustls::RootCertStore::empty();
    for which in 0..2 {
        roots.add(made(which).leaf.clone()).unwrap();
    }
    let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
    let name = rustls::pki_types::ServerName::try_from("dns.example.test").unwrap();
    let asked = async {
        let socket = tokio::net::TcpStream::connect(address).await.ok()?;
        let stream = connector.connect(name, socket).await.ok()?;
        head_over(stream).await
    };
    tokio::time::timeout(std::time::Duration::from_secs(5), asked)
        .await
        .ok()
        .flatten()
}

async fn over_http(address: SocketAddr) -> Option<http::StatusCode> {
    let asked = async {
        let socket = tokio::net::TcpStream::connect(address).await.ok()?;
        status_over(socket).await
    };
    tokio::time::timeout(std::time::Duration::from_secs(5), asked)
        .await
        .ok()
        .flatten()
}

async fn over_socket(path: &std::path::Path) -> Option<http::StatusCode> {
    let asked = async {
        let socket = tokio::net::UnixStream::connect(path).await.ok()?;
        status_over(socket).await
    };
    tokio::time::timeout(std::time::Duration::from_secs(5), asked)
        .await
        .ok()
        .flatten()
}

/// Put the HTTP trust of `snapshot` in the policy of `service`, as the binary builds both from
/// one revision. `handle` checks the claim of each request against it.
fn trust_as(service: &DnsService, snapshot: &Snapshot) {
    let running = service.settings();
    service.reload(
        tadoru_core::Revision::new(1),
        pipeline::Settings {
            http_trust: snapshot.node.http_trust().clone(),
            http_client_header: Box::from(snapshot.node.http_client_header()),
            ..running
        },
    );
}

/// The three HTTP listeners answer DNS over HTTPS after the commit, and stop when a revision
/// drops them. The plain address beside them keeps answering throughout.
#[tokio::test]
async fn the_http_listeners_answer_and_stop_with_the_revision() {
    // A short directory, because macOS caps the path of a socket near 104 octets.
    let runtime_dir = tempfile::Builder::new()
        .prefix("rt")
        .tempdir_in("/tmp")
        .unwrap();
    let (listeners, _stopping) = Listeners::new(
        1232,
        tokio::runtime::Handle::current(),
        runtime_dir.path().to_path_buf(),
        crate::secrets::SecretBook::unset(),
    );
    let service = DnsService::new();
    let dir = tempfile::tempdir().unwrap();
    let (chain, key) = placed_pair(dir.path(), 0);
    let plain = free_address();
    let https = free_address();
    let http = free_address();
    let socket = runtime_dir.path().join(server::https::SOCKET);

    let first = serving_doh(1, plain, &[https], &[http], true, &chain, &key);
    trust_as(&service, &first);
    listeners.bind_for(&first, loaded(&first)).unwrap();
    listeners.commit(&first, &service);
    assert_eq!(listeners.serving(), 4, "plain, HTTPS, HTTP and the socket");
    assert_eq!(over_https(https).await, Some(http::StatusCode::OK));
    assert_eq!(over_http(http).await, Some(http::StatusCode::OK));
    assert_eq!(over_socket(&socket).await, Some(http::StatusCode::OK));

    let second = serving_doh(2, plain, &[], &[], false, &chain, &key);
    listeners.bind_for(&second, loaded(&second)).unwrap();
    listeners.commit(&second, &service);
    assert_eq!(listeners.addresses(), vec![plain]);
    assert_eq!(over_https(https).await, None, "HTTPS still answers");
    assert_eq!(over_http(http).await, None, "HTTP still answers");
    assert_eq!(over_socket(&socket).await, None, "the socket still answers");
    assert!(answers(plain).await, "the plain address stopped");
}

/// A revision with other certificate files reaches the HTTPS listener without a restart, as it
/// reaches DoT, and the two listeners hold configurations of their own.
#[tokio::test]
async fn a_new_certificate_reaches_the_https_listener() {
    let (listeners, _stopping) = Listeners::new(
        1232,
        tokio::runtime::Handle::current(),
        std::env::temp_dir(),
        crate::secrets::SecretBook::unset(),
    );
    let service = DnsService::new();
    let dir = tempfile::tempdir().unwrap();
    let (first_chain, first_key) = placed_pair(dir.path(), 0);
    let (second_chain, second_key) = placed_pair(dir.path(), 1);
    let plain = free_address();
    let https = free_address();

    let first = serving_doh(1, plain, &[https], &[], false, &first_chain, &first_key);
    trust_as(&service, &first);
    listeners.bind_for(&first, loaded(&first)).unwrap();
    listeners.commit(&first, &service);
    let lives = listeners.slots().served.as_ref().unwrap().lives.clone();
    assert!(
        !Arc::ptr_eq(
            &lives.dot.load_full().unwrap(),
            &lives.doh.load_full().unwrap()
        ),
        "DoT and DoH share one configuration"
    );
    assert_eq!(
        lives.doh.load_full().unwrap().alpn_protocols(),
        [b"h2".to_vec(), b"http/1.1".to_vec()]
    );
    let before = lives.doh.load_full().unwrap();

    let other = serving_doh(2, plain, &[https], &[], false, &second_chain, &second_key);
    listeners.bind_for(&other, loaded(&other)).unwrap();
    listeners.commit(&other, &service);
    assert!(
        !Arc::ptr_eq(&before, &lives.doh.load_full().unwrap()),
        "the HTTPS configuration stayed"
    );
    assert_eq!(over_https(https).await, Some(http::StatusCode::OK));
}

/// A new certificate is installed on every QUIC endpoint that runs, so the next QUIC handshake
/// meets it. quinn reads no pointer, so this is the one path a QUIC endpoint has to it.
#[tokio::test]
async fn a_new_certificate_reaches_a_quic_endpoint() {
    let (listeners, _stopping) = Listeners::new(
        1232,
        tokio::runtime::Handle::current(),
        std::env::temp_dir(),
        crate::secrets::SecretBook::unset(),
    );
    let service = DnsService::new();
    let dir = tempfile::tempdir().unwrap();
    let (first_chain, first_key) = placed_pair(dir.path(), 0);
    let (second_chain, second_key) = placed_pair(dir.path(), 1);
    let plain = free_address();
    let https = free_address();

    let first = serving_doh(1, plain, &[https], &[], false, &first_chain, &first_key);
    trust_as(&service, &first);
    listeners.bind_for(&first, loaded(&first)).unwrap();
    listeners.commit(&first, &service);

    // An endpoint of DoQ on the configuration served now, as the listener set registers one.
    let protocol = server::quic::Protocol::Doq;
    let tuning = server::quic::Tuning {
        idle_timeout: std::time::Duration::from_secs(30),
        max_streams: 100,
        backlog: 256,
    };
    let endpoint = {
        let mut slots = listeners.slots();
        let served = slots.served.as_mut().unwrap();
        let crypto = served.quic.as_ref().unwrap().of(protocol);
        let config = server::quic::server_config(crypto, tuning, protocol);
        let bound = server::quic::bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let listening = bound.endpoint(Some(config.clone())).unwrap();
        served.endpoints.push(server::quic::Live::new(
            listening.clone(),
            protocol,
            tuning,
            Some(config),
        ));
        listening
    };
    // The accept loop of the server, which holds each connection until the client closes it.
    tokio::spawn(server::quic::accept(
        endpoint.clone(),
        protocol,
        service.clone(),
        server::quic::Places::default(),
        |connection, admission| async move {
            connection.closed().await;
            drop(admission);
        },
    ));
    let address = endpoint.local_addr().unwrap();
    assert_eq!(leaf_over_quic(address).await, Some(made(0).leaf.clone()));

    let other = serving_doh(2, plain, &[https], &[], false, &second_chain, &second_key);
    listeners.bind_for(&other, loaded(&other)).unwrap();
    listeners.commit(&other, &service);
    assert_eq!(leaf_over_quic(address).await, Some(made(1).leaf.clone()));
    endpoint.close(quinn::VarInt::from_u32(0), b"");
}

/// DoQ and DoH3 of one certificate share their ticket keys as `Configurations::of` builds
/// them: a ticket that the DoQ endpoint issued resumes on the DoH3 endpoint. The
/// client counts the certificates it checks, and a resumed handshake sends none. The control
/// serves DoH3 from a second build of the same key, whose keys are its own, so the same
/// ticket, offered there, ends in a full handshake.
#[tokio::test]
async fn doq_and_doh3_of_one_certificate_share_their_ticket_keys() {
    let dir = tempfile::tempdir().unwrap();
    let (chain, key) = placed_pair(dir.path(), 0);
    let snapshot = serving_tls(1, free_address(), &[free_address()], &chain, &key);
    for shared in [true, false] {
        let built = Configurations::of(loaded(&snapshot).unwrap().key).unwrap();
        let apart = Configurations::of(loaded(&snapshot).unwrap().key).unwrap();
        let doh3 = if shared { &built } else { &apart };
        let doq = quic_on(built.quic.of(server::quic::Protocol::Doq));
        let http3 = quic_on(doh3.quic.of(server::quic::Protocol::Http3));

        let store = Arc::new(Tickets::default());
        let mut roots = rustls::RootCertStore::empty();
        roots.add(made(0).leaf.clone()).unwrap();
        let checking = Arc::new(Checking {
            inner: rustls::client::WebPkiServerVerifier::builder_with_provider(
                Arc::new(roots),
                Arc::new(rustls::crypto::ring::default_provider()),
            )
            .build()
            .unwrap(),
            checked: std::sync::atomic::AtomicUsize::new(0),
        });
        // rustls offers a ticket only to a client of the verifier and the client certificates
        // that stored it, so the two clients share both.
        let mut resolver = None;
        let mut client_of = |alpn: &[u8]| {
            let mut tls = rustls::ClientConfig::builder_with_provider(Arc::new(
                rustls::crypto::ring::default_provider(),
            ))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::clone(&checking) as _)
            .with_no_client_auth();
            tls.client_auth_cert_resolver = Arc::clone(
                resolver.get_or_insert_with(|| Arc::clone(&tls.client_auth_cert_resolver)),
            );
            tls.alpn_protocols = vec![alpn.to_vec()];
            tls.resumption = rustls::client::Resumption::store(Arc::clone(&store) as _);
            let quic = quinn::crypto::rustls::QuicClientConfig::try_from(tls).unwrap();
            let mut client = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
            client.set_default_client_config(quinn::ClientConfig::new(Arc::new(quic)));
            client
        };
        let doq_client = client_of(b"doq");
        let http3_client = client_of(b"h3");

        let first = doq_client
            .connect(doq.local_addr().unwrap(), "dns.example.test")
            .unwrap()
            .await
            .unwrap();
        for _ in 0..200 {
            if store.inserted.load(std::sync::atomic::Ordering::SeqCst) > 0 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        first.close(quinn::VarInt::from_u32(0), b"");
        assert_eq!(checking.checked(), 1);
        let second = http3_client
            .connect(http3.local_addr().unwrap(), "dns.example.test")
            .unwrap()
            .await
            .expect("the DoH3 handshake failed");
        assert_eq!(
            store.offered.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "the client offered no ticket, so the test proves nothing"
        );
        assert_eq!(checking.checked() == 1, shared, "shared {shared}");
        second.close(quinn::VarInt::from_u32(0), b"");
        for endpoint in [doq, http3] {
            endpoint.close(quinn::VarInt::from_u32(0), b"");
        }
    }
}

/// A QUIC endpoint on loopback that serves `crypto` and holds each connection until its
/// client closes it.
fn quic_on(crypto: Arc<quinn::crypto::rustls::QuicServerConfig>) -> quinn::Endpoint {
    let config = quinn::ServerConfig::with_crypto(crypto);
    let endpoint = quinn::Endpoint::server(config, "127.0.0.1:0".parse().unwrap()).unwrap();
    let accepting = endpoint.clone();
    tokio::spawn(async move {
        while let Some(incoming) = accepting.accept().await {
            tokio::spawn(async move {
                if let Ok(connection) = incoming.await {
                    connection.closed().await;
                }
            });
        }
    });
    endpoint
}

/// A verifier of the client that counts the certificates it checks.
#[derive(Debug)]
struct Checking {
    inner: Arc<rustls::client::WebPkiServerVerifier>,
    checked: std::sync::atomic::AtomicUsize,
}

impl Checking {
    fn checked(&self) -> usize {
        self.checked.load(std::sync::atomic::Ordering::SeqCst)
    }
}

impl rustls::client::danger::ServerCertVerifier for Checking {
    fn verify_server_cert(
        &self,
        end_entity: &rustls::pki_types::CertificateDer<'_>,
        intermediates: &[rustls::pki_types::CertificateDer<'_>],
        server_name: &rustls::pki_types::ServerName<'_>,
        ocsp_response: &[u8],
        now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        self.checked
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.inner
            .verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

/// The session store of a client, with a count of the tickets it stored and of the ones it
/// gave to a handshake to offer.
#[derive(Debug)]
struct Tickets {
    inner: rustls::client::ClientSessionMemoryCache,
    inserted: std::sync::atomic::AtomicUsize,
    offered: std::sync::atomic::AtomicUsize,
}

impl Default for Tickets {
    fn default() -> Self {
        Self {
            inner: rustls::client::ClientSessionMemoryCache::new(16),
            inserted: std::sync::atomic::AtomicUsize::new(0),
            offered: std::sync::atomic::AtomicUsize::new(0),
        }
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
        self.inserted
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.inner.insert_tls13_ticket(name, value);
    }
    fn take_tls13_ticket(
        &self,
        name: &rustls::pki_types::ServerName<'static>,
    ) -> Option<rustls::client::Tls13ClientSessionValue> {
        let ticket = self.inner.take_tls13_ticket(name);
        if ticket.is_some() {
            self.offered
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
        ticket
    }
}

/// The leaf a DoQ endpoint at this address presents, to a client that trusts both
/// certificates of [`made`].
async fn leaf_over_quic(address: SocketAddr) -> Option<rustls::pki_types::CertificateDer<'static>> {
    leaf_over_quic_offering(address, b"doq").await
}

/// The leaf a QUIC endpoint at this address presents to a client that offers `alpn`, or
/// `None` where the handshake fails.
async fn leaf_over_quic_offering(
    address: SocketAddr,
    alpn: &[u8],
) -> Option<rustls::pki_types::CertificateDer<'static>> {
    let mut roots = rustls::RootCertStore::empty();
    for which in 0..2 {
        roots.add(made(which).leaf.clone()).unwrap();
    }
    let mut tls = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    tls.alpn_protocols = vec![alpn.to_vec()];
    let quic = quinn::crypto::rustls::QuicClientConfig::try_from(tls).unwrap();
    let mut client = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    client.set_default_client_config(quinn::ClientConfig::new(Arc::new(quic)));
    let connecting = client.connect(address, "dns.example.test").unwrap();
    let connection = tokio::time::timeout(std::time::Duration::from_secs(5), connecting)
        .await
        .ok()?
        .ok()?;
    let leaf = connection
        .peer_identity()?
        .downcast::<Vec<rustls::pki_types::CertificateDer<'static>>>()
        .ok()?
        .first()
        .cloned();
    client.close(quinn::VarInt::from_u32(0), b"");
    leaf
}

/// A snapshot that serves plain DNS on `plain` and one address of each encrypted transport,
/// with the certificate that `source` names in TOML.
fn serving_all(revision: u64, plain: SocketAddr, encrypted: &Encrypted, source: &str) -> Snapshot {
    let raw: config::raw::Node = toml::from_str(&format!(
        "listen = [\"{plain}\"]\nudp_workers = 1\nmetrics_listen = \"\"\n\
         tls_listen = [\"{}\"]\nhttps_listen = [\"{}\"]\n\
         quic_listen = [\"{}\"]\nhttp3_listen = [\"{}\"]\n{source}",
        encrypted.tls, encrypted.https, encrypted.quic, encrypted.http3,
    ))
    .unwrap();
    let node = Node::validate(raw, std::path::Path::new("node.toml")).unwrap();
    Snapshot::new(
        revision,
        node,
        Server::default(),
        config::Blocking::default(),
        config::clients::Checked::default(),
        std::collections::BTreeMap::new(),
        std::sync::Arc::default(),
    )
}

/// One address of each encrypted transport.
struct Encrypted {
    tls: SocketAddr,
    https: SocketAddr,
    quic: SocketAddr,
    http3: SocketAddr,
}

impl Encrypted {
    fn free() -> Self {
        Self {
            tls: free_address(),
            https: free_address(),
            quic: free_address(),
            http3: free_address(),
        }
    }

    /// Which of DoT, DoH, DoQ and DoH3 finish a handshake and present a certificate of
    /// [`made`].
    async fn served(&self) -> [bool; 4] {
        [
            answers_over_tls(self.tls).await,
            over_https(self.https).await.is_some(),
            leaf_over_quic_offering(self.quic, b"doq").await.is_some(),
            leaf_over_quic_offering(self.http3, b"h3").await.is_some(),
        ]
    }
}

/// The ACME entries of a node that takes its certificate from an authority.
const ACME: &str = "acme_names = [\"dns.example.test\"]\nacme_terms_agreed = true\n\
                    acme_challenge = \"tls-alpn-01\"\n";

/// The files of `which` as the source, in TOML.
fn files(chain: &std::path::Path, key: &std::path::Path) -> String {
    format!(
        "tls_certificate_file = {:?}\ntls_private_key_file = {:?}\n",
        chain.display().to_string(),
        key.display().to_string()
    )
}

/// With ACME as the source and no order finished, all four transports listen and refuse every
/// handshake. After a store, the next handshake on each one succeeds.
#[tokio::test]
async fn an_empty_slot_refuses_until_a_certificate_is_stored() {
    let (listeners, _stopping) = Listeners::new(
        1232,
        tokio::runtime::Handle::current(),
        std::env::temp_dir(),
        crate::secrets::SecretBook::unset(),
    );
    let service = DnsService::new();
    let encrypted = Encrypted::free();
    let waiting = serving_all(1, free_address(), &encrypted, ACME);
    listeners.bind_for(&waiting, None).unwrap();
    listeners.commit(&waiting, &service);
    assert_eq!(encrypted.served().await, [false; 4], "an empty slot served");

    let dir = tempfile::tempdir().unwrap();
    let (chain, key) = placed_pair(dir.path(), 0);
    let issued = loaded(&serving_tls(9, free_address(), &[], &chain, &key)).unwrap();
    listeners.store_issued(issued);
    assert_eq!(
        encrypted.served().await,
        [true; 4],
        "the stored certificate"
    );

    // A revision with the same entries keeps what serves.
    let again = serving_all(2, free_address(), &encrypted, ACME);
    listeners.bind_for(&again, None).unwrap();
    listeners.commit(&again, &service);
    assert_eq!(
        encrypted.served().await,
        [true; 4],
        "a revision emptied the slot"
    );
}

/// Each running listener of DNS keeps one handle on each of its sockets, on its own address,
/// and the others keep none. A listener that stops drops its handles, so its ports come back.
#[tokio::test]
async fn each_listener_of_dns_keeps_a_handle_on_each_socket() {
    let (listeners, _stopping) = Listeners::new(
        1232,
        tokio::runtime::Handle::current(),
        std::env::temp_dir(),
        crate::secrets::SecretBook::unset(),
    );
    let service = DnsService::new();
    let (plain, http, door) = (free_address(), free_address(), free_address());
    let encrypted = Encrypted::free();
    // Two workers, the HTTP of a proxy and a door of the API, beside one address of each
    // encrypted transport.
    let raw: config::raw::Node = toml::from_str(&format!(
        "listen = [\"{plain}\"]\nudp_workers = 2\nmetrics_listen = \"\"\n\
         tls_listen = [\"{}\"]\nhttps_listen = [\"{}\"]\nhttp_listen = [\"{http}\"]\n\
         quic_listen = [\"{}\"]\nhttp3_listen = [\"{}\"]\napi_listen = [\"{door}\"]\n{ACME}",
        encrypted.tls, encrypted.https, encrypted.quic, encrypted.http3,
    ))
    .unwrap();
    let all = Snapshot::new(
        1,
        Node::validate(raw, std::path::Path::new("node.toml")).unwrap(),
        Server::default(),
        config::Blocking::default(),
        config::clients::Checked::default(),
        std::collections::BTreeMap::new(),
        std::sync::Arc::default(),
    );
    listeners.bind_for(&all, None).unwrap();
    listeners.commit(&all, &service);
    // The tasks run first, so a handle that a task let go when it started no longer upgrades.
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    assert!(answers(plain).await, "the plain address does not answer");

    let expected: std::collections::BTreeMap<_, _> = [
        ((Kind::Plain, plain), (vec![plain, plain], Some(plain))),
        ((Kind::Tls, encrypted.tls), (vec![], Some(encrypted.tls))),
        (
            (Kind::Https, encrypted.https),
            (vec![], Some(encrypted.https)),
        ),
        ((Kind::Http, http), (vec![], Some(http))),
        ((Kind::Quic, encrypted.quic), (vec![encrypted.quic], None)),
        (
            (Kind::Http3, encrypted.http3),
            (vec![encrypted.http3], None),
        ),
        ((Kind::Api, door), (vec![], None)),
    ]
    .into();
    assert_eq!(listeners.handle_addresses(), expected);

    // A revision that serves another plain address alone, with one worker.
    let other = free_address();
    let one = listening_on(2, &[other]);
    listeners.bind_for(&one, None).unwrap();
    listeners.commit(&one, &service);
    assert_eq!(
        listeners.handle_addresses(),
        [((Kind::Plain, other), (vec![other], Some(other)))].into()
    );
    // The tasks end after their abort, and a handle that outlived them would hold the port. A
    // worker that shares its address would also take a share of the datagrams of a later bind.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    for (name, address, tcp) in [
        ("UDP", plain, false),
        ("TCP", plain, true),
        ("TLS", encrypted.tls, true),
        ("HTTPS", encrypted.https, true),
        ("HTTP", http, true),
        ("QUIC", encrypted.quic, false),
        ("HTTP/3", encrypted.http3, false),
    ] {
        let free = || match tcp {
            true => std::net::TcpListener::bind(address).is_ok(),
            false => std::net::UdpSocket::bind(address).is_ok(),
        };
        while !free() {
            assert!(
                std::time::Instant::now() < deadline,
                "the {name} port is still held"
            );
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    }
}

/// A snapshot that serves plain DNS on `plain` with two workers, DoQ, HTTP/3 and DoT at the
/// three addresses of `encrypted`, with ACME as the source of the certificate, and `options` of
/// `node.toml` on top.
fn serving_udp(
    revision: u64,
    plain: &[SocketAddr],
    encrypted: (SocketAddr, SocketAddr, SocketAddr),
    options: &str,
) -> Snapshot {
    let listen = plain
        .iter()
        .map(|address| format!("\"{address}\""))
        .collect::<Vec<_>>()
        .join(", ");
    let raw: config::raw::Node = toml::from_str(&format!(
        "listen = [{listen}]\nudp_workers = 2\nmetrics_listen = \"\"\n\
         quic_listen = [\"{}\"]\nhttp3_listen = [\"{}\"]\ntls_listen = [\"{}\"]\n{ACME}{options}",
        encrypted.0, encrypted.1, encrypted.2,
    ))
    .unwrap();
    Snapshot::new(
        revision,
        Node::validate(raw, std::path::Path::new("node.toml")).unwrap(),
        Server::default(),
        config::Blocking::default(),
        config::clients::Checked::default(),
        std::collections::BTreeMap::new(),
        std::sync::Arc::default(),
    )
}

/// The buffers of a fresh UDP socket of a listener on the loopback, which no setting touched, in
/// the terms of the settings: the default of the kernel.
fn kernel_buffers() -> (usize, usize) {
    use server::handle::Direction;
    let bound = server::udp::bind_all("127.0.0.1:0".parse().unwrap(), 1).unwrap();
    let handle = &bound.handles()[0];
    (
        handle.buffer(Direction::Receive).unwrap(),
        handle.buffer(Direction::Send).unwrap(),
    )
}

/// Two sizes of a buffer in KiB, unlike the default of the kernel and under the caps of this
/// host, or `None` where the caps leave none.
fn asked_kib() -> Option<(u32, u32)> {
    let cap = |name: &str| -> usize {
        std::fs::read_to_string(format!("/proc/sys/net/core/{name}"))
            .ok()
            .and_then(|text| text.trim().parse().ok())
            .unwrap_or(usize::MAX)
    };
    let (receive, send) = kernel_buffers();
    let pick = |default: usize, cap: usize| {
        [64_u32, 96, 128].into_iter().find(|kib| {
            let bytes = *kib as usize * 1024;
            bytes != default && bytes <= cap
        })
    };
    let asked = pick(receive, cap("rmem_max")).zip(pick(send, cap("wmem_max")));
    if asked.is_none() {
        eprintln!("skipped: the caps of this host leave no buffer to ask for");
    }
    asked
}

/// The buffers that a reset gives back on this host, in the terms of the settings. A reset asks
/// for the default, and the cap of now cuts it, so a host whose default is above its cap gets
/// the cap. In these terms an odd raw default comes back alike.
fn reset_buffers() -> (usize, usize) {
    use server::handle::{Direction, cap};
    let (receive, send) = kernel_buffers();
    let at_most = |size: usize, direction| cap(direction).map_or(size, |cap| size.min(cap));
    (
        at_most(receive, Direction::Receive),
        at_most(send, Direction::Send),
    )
}

/// The value of the gauge of `address` and `direction` that `rendered` shows, if any.
fn buffer_gauge(
    rendered: &metrics_exporter_prometheus::PrometheusHandle,
    address: SocketAddr,
    direction: &str,
) -> Option<f64> {
    rendered
        .render()
        .lines()
        .find(|line| {
            line.starts_with(&format!("{}{{", server::telemetry::UDP_SOCKET_BUFFER))
                && line.contains(&format!("address=\"{address}\""))
                && line.contains(&format!("direction=\"{direction}\""))
        })
        .and_then(|line| line.rsplit(' ').next()?.parse().ok())
}

/// The UDP sockets of the plain workers, DoQ and HTTP/3 take the buffers of a revision while
/// they serve, and give back the default of the kernel when a revision removes them, where the
/// cap of the host lets them. The gauge of each address follows, from the first commit on.
/// Nothing is bound again: the handles of the sockets are the ones of the first bind.
#[tokio::test]
async fn a_revision_sets_the_buffers_of_the_sockets_that_serve_and_takes_them_back() {
    let Some((receive_kib, send_kib)) = asked_kib() else {
        return;
    };
    let (receive, send) = (receive_kib as usize * 1024, send_kib as usize * 1024);
    let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
    let rendered = recorder.handle();
    let gauge = |address, direction| buffer_gauge(&rendered, address, direction);
    let (listeners, _stopping) = Listeners::new(
        1232,
        tokio::runtime::Handle::current(),
        std::env::temp_dir(),
        crate::secrets::SecretBook::unset(),
    );
    let service = DnsService::new();
    let plain = free_address();
    let quic = (free_address(), free_address(), free_address());
    let kernel = kernel_buffers();
    let reset = reset_buffers();
    let every = |listeners: &Listeners, sizes: (usize, usize), when: &str| {
        let buffers = listeners.buffers();
        assert_eq!(buffers.len(), 3, "{when}: {buffers:?}");
        for (key, sockets) in buffers {
            let count = if key.0 == Kind::Plain { 2 } else { 1 };
            assert_eq!(sockets, vec![sizes; count], "{when}: {key:?}");
        }
    };

    let none = serving_udp(1, &[plain], quic, "");
    listeners.bind_for(&none, None).unwrap();
    metrics::with_local_recorder(&recorder, || listeners.commit(&none, &service));
    let handles = listeners.handle_addresses();
    every(&listeners, kernel, "revision 1");
    #[allow(clippy::cast_precision_loss)]
    for address in [plain, quic.0, quic.1] {
        assert_eq!(
            gauge(address, "receive"),
            Some(kernel.0 as f64),
            "{address} at first"
        );
    }

    let some = serving_udp(
        2,
        &[plain],
        quic,
        &format!(
            "tcp_backlog = 64\nudp_receive_buffer_kib = {receive_kib}\nudp_send_buffer_kib = {send_kib}\n"
        ),
    );
    listeners.bind_for(&some, None).unwrap();
    metrics::with_local_recorder(&recorder, || listeners.commit(&some, &service));
    every(&listeners, (receive, send), "revision 2");
    assert_eq!(
        listeners.handle_addresses(),
        handles,
        "a socket was bound again"
    );
    #[allow(clippy::cast_precision_loss)]
    for address in [plain, quic.0, quic.1] {
        assert_eq!(gauge(address, "receive"), Some(receive as f64), "{address}");
        assert_eq!(gauge(address, "send"), Some(send as f64), "{address}");
    }

    let again = serving_udp(3, &[plain], quic, "");
    listeners.bind_for(&again, None).unwrap();
    metrics::with_local_recorder(&recorder, || listeners.commit(&again, &service));
    every(&listeners, reset, "revision 3");
    #[allow(clippy::cast_precision_loss)]
    for address in [plain, quic.0, quic.1] {
        assert_eq!(gauge(address, "receive"), Some(reset.0 as f64), "{address}");
        assert_eq!(gauge(address, "send"), Some(reset.1 as f64), "{address}");
    }
}

/// The plain workers, DoQ and HTTP/3 take the buffers of a revision at their bind. A socket
/// bound while a buffer is set gives back the default of the kernel when a revision removes the
/// setting, not the size of its bind. An address that a revision adds takes
/// the buffers of that revision at once, beside one that served before it.
#[tokio::test]
async fn a_socket_bound_with_a_buffer_goes_back_to_the_kernel_default() {
    let Some((receive_kib, send_kib)) = asked_kib() else {
        return;
    };
    let asked = (receive_kib as usize * 1024, send_kib as usize * 1024);
    let options =
        format!("udp_receive_buffer_kib = {receive_kib}\nudp_send_buffer_kib = {send_kib}\n");
    let (listeners, _stopping) = Listeners::new(
        1232,
        tokio::runtime::Handle::current(),
        std::env::temp_dir(),
        crate::secrets::SecretBook::unset(),
    );
    let service = DnsService::new();
    let (first, added) = (free_address(), free_address());
    let quic = (free_address(), free_address(), free_address());
    let reset = reset_buffers();
    let of = |listeners: &Listeners, address| listeners.buffers()[&(Kind::Plain, address)].clone();

    let bound = serving_udp(1, &[first], quic, &options);
    listeners.bind_for(&bound, None).unwrap();
    listeners.commit(&bound, &service);
    assert_eq!(of(&listeners, first), vec![asked; 2], "at the bind");
    for key in [(Kind::Quic, quic.0), (Kind::Http3, quic.1)] {
        assert_eq!(
            listeners.buffers()[&key],
            vec![asked],
            "{key:?} at the bind"
        );
    }

    let removed = serving_udp(2, &[first], quic, "");
    listeners.bind_for(&removed, None).unwrap();
    listeners.commit(&removed, &service);
    assert_eq!(of(&listeners, first), vec![reset; 2], "after the removal");

    let added_with = serving_udp(3, &[first, added], quic, &options);
    listeners.bind_for(&added_with, None).unwrap();
    listeners.commit(&added_with, &service);
    assert_eq!(of(&listeners, added), vec![asked; 2], "the new address");
    assert_eq!(
        of(&listeners, first),
        vec![asked; 2],
        "the address that served"
    );
}

/// The start commits its first revision before the recorder of metrics runs, so the gauge of
/// a buffer shows only once `publish_buffers` sets it again, as the binary does when it
/// installs the recorder.
#[tokio::test]
async fn the_buffers_show_once_the_recorder_runs() {
    let (listeners, _stopping) = Listeners::new(
        1232,
        tokio::runtime::Handle::current(),
        std::env::temp_dir(),
        crate::secrets::SecretBook::unset(),
    );
    let service = DnsService::new();
    let plain = free_address();
    let quic = (free_address(), free_address(), free_address());
    let serving = serving_udp(1, &[plain], quic, "");
    listeners.bind_for(&serving, None).unwrap();
    listeners.commit(&serving, &service);

    let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
    let rendered = recorder.handle();
    assert_eq!(buffer_gauge(&rendered, plain, "receive"), None);
    metrics::with_local_recorder(&recorder, || listeners.publish_buffers());
    let kernel = kernel_buffers();
    #[allow(clippy::cast_precision_loss)]
    for address in [plain, quic.0, quic.1] {
        assert_eq!(
            buffer_gauge(&rendered, address, "receive"),
            Some(kernel.0 as f64),
            "{address}"
        );
        assert_eq!(
            buffer_gauge(&rendered, address, "send"),
            Some(kernel.1 as f64),
            "{address}"
        );
    }
}

/// What this thread logs while it lives.
struct Logged {
    kept: Arc<std::sync::Mutex<Vec<u8>>>,
    _default: tracing::subscriber::DefaultGuard,
}

impl Logged {
    fn start() -> Self {
        // A second dispatcher alive for the whole binary, so the interest of a callsite is
        // never cached from a thread with no subscriber (`server/src/testing.rs` does the
        // same).
        static SECOND: std::sync::LazyLock<tracing::Dispatch> = std::sync::LazyLock::new(|| {
            tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default())
        });
        std::sync::LazyLock::force(&SECOND);
        let kept = Arc::new(std::sync::Mutex::new(Vec::new()));
        let writer = Arc::clone(&kept);
        let subscriber = tracing_subscriber::fmt()
            .with_writer(move || Kept(Arc::clone(&writer)))
            .with_ansi(false)
            .with_max_level(tracing::Level::WARN)
            .finish();
        Self {
            kept,
            _default: tracing::subscriber::set_default(subscriber),
        }
    }

    fn text(&self) -> String {
        String::from_utf8_lossy(&self.kept.lock().unwrap()).into_owned()
    }
}

struct Kept(Arc<std::sync::Mutex<Vec<u8>>>);

impl std::io::Write for Kept {
    fn write(&mut self, buffer: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buffer);
        Ok(buffer.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// A bind writes neither the gauge nor the lines of its buffers, so a candidate that never
/// commits leaves no series and no warning. Its commit writes both. The
/// buffer asked, 64 MiB, is above the cap of a host with the sysctls of the kernel, so its
/// commit warns.
#[tokio::test]
async fn a_candidate_that_never_commits_says_nothing_of_its_buffers() {
    let (listeners, _stopping) = Listeners::new(
        1232,
        tokio::runtime::Handle::current(),
        std::env::temp_dir(),
        crate::secrets::SecretBook::unset(),
    );
    let service = DnsService::new();
    let plain = free_address();
    let quic = (free_address(), free_address(), free_address());
    let options = "udp_receive_buffer_kib = 65536\n";
    let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
    let rendered = recorder.handle();
    let logged = Logged::start();

    let dropped = serving_udp(1, &[plain], quic, options);
    metrics::with_local_recorder(&recorder, || {
        listeners.bind_for(&dropped, None).unwrap();
        listeners.forget_prepared();
    });
    assert_eq!(buffer_gauge(&rendered, plain, "receive"), None);
    assert!(
        !logged.text().contains("buffer of the UDP sockets"),
        "{}",
        logged.text()
    );

    let committed = serving_udp(2, &[plain], quic, options);
    metrics::with_local_recorder(&recorder, || {
        listeners.bind_for(&committed, None).unwrap();
        listeners.commit(&committed, &service);
    });
    assert!(buffer_gauge(&rendered, plain, "receive").is_some());
    let capped = server::handle::cap(server::handle::Direction::Receive)
        .is_some_and(|cap| cap < 64 * 1024 * 1024);
    assert_eq!(
        logged.text().contains("buffer of the UDP sockets"),
        capped,
        "{}",
        logged.text()
    );
}

/// The backlog of a revision reaches each TCP listener of DNS: plain TCP, DoT, DoH and
/// `http_listen`, at its bind and at each revision that changes it, and the default of 128
/// comes back when a revision removes it. The kernel cannot give the backlog back, so the test
/// reads what each handle asked last.
#[tokio::test]
async fn a_revision_sets_the_backlog_of_each_tcp_listener() {
    let (listeners, _stopping) = Listeners::new(
        1232,
        tokio::runtime::Handle::current(),
        std::env::temp_dir(),
        crate::secrets::SecretBook::unset(),
    );
    let service = DnsService::new();
    let (plain, tls, https, http) = (
        free_address(),
        free_address(),
        free_address(),
        free_address(),
    );
    let revision = |number: u64, options: &str| {
        let raw: config::raw::Node = toml::from_str(&format!(
            "listen = [\"{plain}\"]\nudp_workers = 1\nmetrics_listen = \"\"\n\
             tls_listen = [\"{tls}\"]\nhttps_listen = [\"{https}\"]\n\
             http_listen = [\"{http}\"]\n{ACME}{options}"
        ))
        .unwrap();
        Snapshot::new(
            number,
            Node::validate(raw, std::path::Path::new("node.toml")).unwrap(),
            Server::default(),
            config::Blocking::default(),
            config::clients::Checked::default(),
            std::collections::BTreeMap::new(),
            std::sync::Arc::default(),
        )
    };
    let every = |backlog: u32| -> std::collections::BTreeMap<_, _> {
        [
            ((Kind::Plain, plain), backlog),
            ((Kind::Tls, tls), backlog),
            ((Kind::Https, https), backlog),
            ((Kind::Http, http), backlog),
        ]
        .into()
    };
    for (number, options, backlog) in [
        (1, "tcp_backlog = 64\n", 64),
        (2, "tcp_backlog = 200\n", 200),
        (3, "", 128),
    ] {
        let snapshot = revision(number, options);
        listeners.bind_for(&snapshot, None).unwrap();
        listeners.commit(&snapshot, &service);
        assert_eq!(listeners.backlogs(), every(backlog), "revision {number}");
    }
}

/// The line of `net.core.somaxconn` comes at the first commit and at a commit that changes the
/// backlog, where the backlog is above the cap, and not at a commit that keeps it.
#[test]
fn the_somaxconn_line_comes_where_the_backlog_is_new() {
    let options = |backlog| SocketOptions {
        backlog,
        buffers: server::handle::Buffers::KERNEL,
    };
    let line = |before, now, cap| backlog_line(before, options(now), cap).is_some();
    assert!(line(None, 4096, Some(128)), "the first commit");
    assert!(line(Some(options(128)), 4096, Some(128)), "a change");
    assert!(
        !line(Some(options(4096)), 4096, Some(128)),
        "the same backlog"
    );
    assert!(!line(None, 128, Some(128)), "at the cap");
    assert!(!line(None, 4096, None), "no cap that reads");
}

/// The tasks that serve hold the handles, and the listener set holds weak ones. So when the
/// runtime stops, as at the stop of the server, the sockets close while the listener set lives
/// on. A strong handle in the set would hold each port.
#[test]
fn a_stopped_runtime_gives_back_the_ports_while_the_listeners_live() {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .unwrap();
    let (listeners, _stopping) = Listeners::new(
        1232,
        runtime.handle().clone(),
        std::env::temp_dir(),
        crate::secrets::SecretBook::unset(),
    );
    let service = DnsService::new();
    let address = free_address();
    let serving = listening_with(1, &[address], 2);
    listeners.bind_for(&serving, None).unwrap();
    listeners.commit(&serving, &service);
    assert_eq!(
        listeners.handle_addresses(),
        [((Kind::Plain, address), (vec![address; 2], Some(address)))].into()
    );

    runtime.shutdown_timeout(std::time::Duration::from_secs(5));
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while std::net::UdpSocket::bind(address).is_err()
        || std::net::TcpListener::bind(address).is_err()
    {
        assert!(
            std::time::Instant::now() < deadline,
            "the ports of {address} are still held"
        );
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    assert_eq!(
        listeners.serving(),
        1,
        "the listener set let go of its entry"
    );
    assert_eq!(
        listeners.handle_addresses(),
        [((Kind::Plain, address), (vec![], None))].into(),
        "a weak handle upgraded after its socket closed"
    );
}

/// The descriptors of one plain address of three workers, counted in a child process where no
/// other test opens a file. Its preflight and its commit cost two for each of its four sockets,
/// the socket and its handle: 8. A revision that replaces it with another address holds both
/// sets between its preflight and its commit, 16, and the old set closes after the commit.
/// `tadoru/tests/packaging.rs` counts the limit of the unit at these costs.
#[cfg(target_os = "linux")]
#[test]
fn a_listener_costs_two_descriptors_a_socket_and_a_replacement_holds_both() {
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "listeners::tests::a_child_that_counts_its_descriptors",
            "--ignored",
            "--test-threads=1",
            "--nocapture",
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        String::from_utf8_lossy(&output.stdout).contains("1 passed"),
        "the child ran no test"
    );
}

/// The child of `a_listener_costs_two_descriptors_a_socket_and_a_replacement_holds_both`.
#[cfg(target_os = "linux")]
#[test]
#[ignore = "a_listener_costs_two_descriptors_a_socket_and_a_replacement_holds_both runs it in \
            a child process"]
fn a_child_that_counts_its_descriptors() {
    // The fewest open descriptors over a few reads. The sampler of the drops of the kernel
    // opens the tables of `/proc` for a moment on a thread of its own, and a read can see it.
    fn open() -> usize {
        (0..10)
            .map(|_| {
                std::thread::sleep(std::time::Duration::from_millis(20));
                std::fs::read_dir("/proc/self/fd").unwrap().count()
            })
            .min()
            .unwrap()
    }
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .unwrap();
    let (listeners, _stopping) = Listeners::new(
        1232,
        runtime.handle().clone(),
        std::env::temp_dir(),
        crate::secrets::SecretBook::unset(),
    );
    let service = DnsService::new();
    let (first, second) = (free_address(), free_address());
    let before = open();

    let one = listening_with(1, &[first], 3);
    listeners.bind_for(&one, None).unwrap();
    assert_eq!(open(), before + 8, "after the preflight");
    listeners.commit(&one, &service);
    assert_eq!(open(), before + 8, "after the commit");

    let two = listening_with(2, &[second], 3);
    listeners.bind_for(&two, None).unwrap();
    assert_eq!(open(), before + 16, "between the preflight and the commit");
    listeners.commit(&two, &service);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while open() != before + 8 {
        assert!(
            std::time::Instant::now() < deadline,
            "{} open after the commit of the replacement, not {}",
            open(),
            before + 8
        );
    }
    runtime.shutdown_timeout(std::time::Duration::from_secs(5));
}

/// The status and the body of one HTTP GET of `path` at `address`, or `None` where nothing
/// answers.
async fn http01_get(address: SocketAddr, path: &str) -> Option<(u16, String)> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut stream = tokio::net::TcpStream::connect(address).await.ok()?;
    stream
        .write_all(format!("GET {path} HTTP/1.1\r\nHost: dns.example.test\r\n\r\n").as_bytes())
        .await
        .ok()?;
    let mut text = String::new();
    tokio::time::timeout(
        std::time::Duration::from_secs(5),
        stream.read_to_string(&mut text),
    )
    .await
    .ok()?
    .ok()?;
    let status = text.get(9..12)?.parse().ok()?;
    let body = text.split_once("\r\n\r\n")?.1.to_owned();
    Some((status, body))
}

/// The preflight binds the HTTP-01 responder of `acme_http_listen`, the commit serves it, and a
/// revision without ACME stops it. A port that is held refuses the revision.
#[tokio::test]
async fn the_http01_responder_follows_the_revision() {
    let (listeners, _stopping) = Listeners::new(
        1232,
        tokio::runtime::Handle::current(),
        std::env::temp_dir(),
        crate::secrets::SecretBook::unset(),
    );
    let service = DnsService::new();
    let encrypted = Encrypted::free();
    let plain = free_address();
    let responder = free_address();
    let http01 = format!(
        "acme_names = [\"dns.example.test\"]\nacme_terms_agreed = true\n\
         acme_http_listen = [\"{responder}\"]\n"
    );
    let waiting = serving_all(1, plain, &encrypted, &http01);
    listeners.bind_for(&waiting, None).unwrap();
    listeners.commit(&waiting, &service);

    let path = "/.well-known/acme-challenge/tok_1";
    assert_eq!(
        http01_get(responder, path).await,
        Some((404, String::new()))
    );
    listeners.http01.insert("tok_1", "tok_1.thumbprint");
    assert_eq!(
        http01_get(responder, path).await,
        Some((200, String::from("tok_1.thumbprint")))
    );

    let dir = tempfile::tempdir().unwrap();
    let (chain, key) = placed_pair(dir.path(), 0);
    let from_files = serving_all(2, plain, &encrypted, &files(&chain, &key));
    listeners
        .bind_for(&from_files, loaded(&from_files))
        .unwrap();
    listeners.commit(&from_files, &service);
    assert_eq!(
        http01_get(responder, path).await,
        None,
        "the responder still answers"
    );

    // A port another program holds refuses the revision at its preflight.
    let held = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let taken = held.local_addr().unwrap();
    let blocked = serving_all(
        3,
        plain,
        &encrypted,
        &format!(
            "acme_names = [\"dns.example.test\"]\nacme_terms_agreed = true\n\
             acme_http_listen = [\"{taken}\"]\n"
        ),
    );
    let refused = listeners.bind_for(&blocked, None).unwrap_err();
    assert!(refused.contains("http-01"), "{refused}");
    assert!(refused.contains(&taken.to_string()), "{refused}");
}

/// The three modes of one plain HTTP address, in TOML, with a proxy of `http_trust` on
/// 127.0.0.2. `Doh` takes its certificate by TLS-ALPN-01, so no responder of HTTP-01 runs.
fn plain_mode(address: SocketAddr, mode: server::https::plain::Mode) -> String {
    use server::https::plain::Mode;
    let names = "acme_names = [\"dns.example.test\"]\nacme_terms_agreed = true\n\
                 http_trust = [\"127.0.0.2\"]\n";
    match mode {
        Mode::Doh => {
            format!("{names}acme_challenge = \"tls-alpn-01\"\nhttp_listen = [\"{address}\"]\n")
        }
        Mode::Challenge => format!("{names}acme_http_listen = [\"{address}\"]\n"),
        Mode::Shared => {
            format!("{names}http_listen = [\"{address}\"]\nacme_http_listen = [\"{address}\"]\n")
        }
    }
}

/// Send `request` to `address` from `from`, and read until the server closes the connection,
/// inside five seconds.
async fn plain_exchange(address: SocketAddr, from: &str, request: &[u8]) -> Vec<u8> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let socket = tokio::net::TcpSocket::new_v4().unwrap();
    socket.bind(format!("{from}:0").parse().unwrap()).unwrap();
    let mut reply = Vec::new();
    // The connect, the write and the read share one deadline.
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        let mut stream = socket.connect(address).await.unwrap();
        if !request.is_empty() {
            stream.write_all(request).await.unwrap();
        }
        let _ = stream.read_to_end(&mut reply).await;
    })
    .await
    .expect("the server closed the connection");
    reply
}

/// The status of an HTTP/1.1 reply, or 0 for none.
fn plain_status(reply: &[u8]) -> u16 {
    reply
        .strip_prefix(b"HTTP/1.1 ")
        .and_then(|rest| std::str::from_utf8(rest.get(..3)?).ok())
        .and_then(|code| code.parse().ok())
        .unwrap_or(0)
}

/// A GET of DoH from a proxy that names its client, and asks to close after the answer.
fn plain_doh() -> Vec<u8> {
    // A query for `example.test A` with ID 0, in base64url.
    b"GET /dns-query?dns=AAABAAABAAAAAAAAB2V4YW1wbGUEdGVzdAAAAQAB HTTP/1.1\r\nHost: dns\r\n\
      X-Forwarded-For: 198.51.100.7\r\nConnection: close\r\n\r\n"
        .to_vec()
}

/// What the address answers in `mode`, checked from a stranger on 127.0.0.1 and from the
/// proxy on 127.0.0.2.
async fn answers_in(address: SocketAddr, mode: server::https::plain::Mode) {
    use server::https::plain::Mode;
    let token = b"GET /.well-known/acme-challenge/tok_1 HTTP/1.1\r\nHost: a\r\n\r\n";
    let stranger_token = plain_status(&plain_exchange(address, "127.0.0.1", token).await);
    let stranger_doh = plain_exchange(address, "127.0.0.1", &plain_doh()).await;
    let proxy_doh = plain_status(&plain_exchange(address, "127.0.0.2", &plain_doh()).await);
    match mode {
        Mode::Doh => {
            // The fixed 403, written before the stranger sends a byte.
            let before = plain_exchange(address, "127.0.0.1", b"").await;
            assert!(before.starts_with(b"HTTP/1.1 403"), "{before:?}");
            assert_eq!(stranger_token, 403, "{mode:?}");
            assert_eq!(proxy_doh, 200, "{mode:?}");
        }
        Mode::Challenge => {
            assert_eq!(stranger_token, 200, "{mode:?}");
            assert_eq!(plain_status(&stranger_doh), 404, "{mode:?}");
            assert_eq!(proxy_doh, 404, "{mode:?}");
        }
        Mode::Shared => {
            assert_eq!(stranger_token, 200, "{mode:?}");
            assert_eq!(plain_status(&stranger_doh), 403, "{mode:?}");
            assert_eq!(proxy_doh, 200, "{mode:?}");
        }
    }
}

/// A revision between each two of the three modes, on one served address on a fixed port.
/// Each revision is accepted, which a new bind on the port that the first socket holds would
/// refuse, and the socket of the first bind serves throughout. The first revision binds the
/// shared address once, from absent.
#[tokio::test]
async fn a_revision_moves_a_served_address_between_the_three_modes_with_no_new_bind() {
    use server::https::plain::Mode;
    let (listeners, _stopping) = Listeners::new(
        1232,
        tokio::runtime::Handle::current(),
        std::env::temp_dir(),
        crate::secrets::SecretBook::unset(),
    );
    let service = DnsService::new();
    let encrypted = Encrypted::free();
    let plain = free_address();
    let address = free_address();
    listeners.http01.insert("tok_1", "tok_1.thumbprint");
    let mut first = None;
    let moves = [
        Mode::Shared,
        Mode::Doh,
        Mode::Challenge,
        Mode::Shared,
        Mode::Doh,
        Mode::Shared,
        Mode::Challenge,
        Mode::Doh,
    ];
    for (revision, mode) in (1..).zip(moves) {
        let snapshot = serving_all(revision, plain, &encrypted, &plain_mode(address, mode));
        trust_as(&service, &snapshot);
        listeners
            .bind_for(&snapshot, None)
            .unwrap_or_else(|error| panic!("{mode:?}: {error}"));
        listeners.commit(&snapshot, &service);
        let handles = listeners.handle_addresses();
        let keys: Vec<_> = handles
            .keys()
            .filter(|(_, served)| *served == address)
            .collect();
        assert_eq!(keys, [&(Kind::Http, address)], "{mode:?}");
        let weak = {
            let running = listeners.running.lock().unwrap();
            running[&(Kind::Http, address)].handles.tcp.clone().unwrap()
        };
        let first = first.get_or_insert(weak.clone());
        assert!(
            first.upgrade().is_some(),
            "the first socket closed at {mode:?}"
        );
        answers_in(address, mode).await;
    }
}

/// A revision that removes the proxy from `http_trust` on a shared address: the next request
/// on its open connection gets no answer and the connection ends, and the DoH of its next
/// connection gets 403 before its body, as a stranger's.
#[tokio::test]
async fn a_proxy_removed_from_a_shared_address_is_refused() {
    use server::https::plain::Mode;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let (listeners, _stopping) = Listeners::new(
        1232,
        tokio::runtime::Handle::current(),
        std::env::temp_dir(),
        crate::secrets::SecretBook::unset(),
    );
    let service = DnsService::new();
    let encrypted = Encrypted::free();
    let plain = free_address();
    let address = free_address();
    let shared = serving_all(1, plain, &encrypted, &plain_mode(address, Mode::Shared));
    trust_as(&service, &shared);
    listeners.bind_for(&shared, None).unwrap();
    listeners.commit(&shared, &service);

    let socket = tokio::net::TcpSocket::new_v4().unwrap();
    socket.bind("127.0.0.2:0".parse().unwrap()).unwrap();
    let mut proxy = socket.connect(address).await.unwrap();
    let kept = b"GET /dns-query?dns=AAABAAABAAAAAAAAB2V4YW1wbGUEdGVzdAAAAQAB HTTP/1.1\r\n\
                 Host: dns\r\nX-Forwarded-For: 198.51.100.7\r\n\r\n";
    proxy.write_all(kept).await.unwrap();
    let mut first = [0u8; 12];
    tokio::time::timeout(
        std::time::Duration::from_secs(5),
        proxy.read_exact(&mut first),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(&first, b"HTTP/1.1 200");

    let removed = serving_all(
        2,
        plain,
        &encrypted,
        &plain_mode(address, Mode::Shared).replace("127.0.0.2", "10.0.0.1"),
    );
    trust_as(&service, &removed);
    listeners.bind_for(&removed, None).unwrap();
    listeners.commit(&removed, &service);
    // What is left of the first answer, then nothing for the second request: the end.
    let _ = proxy.write_all(kept).await;
    let mut rest = Vec::new();
    tokio::time::timeout(
        std::time::Duration::from_secs(5),
        proxy.read_to_end(&mut rest),
    )
    .await
    .expect("the connection ended")
    .ok();
    let rest = String::from_utf8_lossy(&rest);
    assert_eq!(
        rest.matches("HTTP/1.1 ").count(),
        0,
        "a second answer: {rest}"
    );

    let next = plain_exchange(
        address,
        "127.0.0.2",
        b"POST /dns-query HTTP/1.1\r\nHost: dns\r\nContent-Type: application/dns-message\r\n\
          Content-Length: 100\r\n\r\n",
    )
    .await;
    assert_eq!(plain_status(&next), 403, "{next:?}");
}

/// An order that started under ACME and finishes after a revision changed the source to files
/// is stale. It writes nothing to `pki/acme/` and publishes nothing, so every transport keeps
/// the file certificate. An order of the new ACME source after that publishes.
#[tokio::test]
async fn an_order_that_outlives_its_source_publishes_nothing() {
    let (listeners, _stopping) = Listeners::new(
        1232,
        tokio::runtime::Handle::current(),
        std::env::temp_dir(),
        crate::secrets::SecretBook::unset(),
    );
    let service = DnsService::new();
    let dir = tempfile::tempdir().unwrap();
    let (file_chain, file_key) = placed_pair(dir.path(), 0);
    let (acme_chain, acme_key) = placed_pair(dir.path(), 1);
    let issued = || loaded(&serving_tls(9, free_address(), &[], &acme_chain, &acme_key)).unwrap();
    let encrypted = Encrypted::free();
    let plain = free_address();

    let waiting = serving_all(1, plain, &encrypted, ACME);
    listeners.bind_for(&waiting, None).unwrap();
    listeners.commit(&waiting, &service);
    // The order starts, and reads the generation.
    let started = listeners.source_generation();

    let from_files = serving_all(2, plain, &encrypted, &files(&file_chain, &file_key));
    listeners
        .bind_for(&from_files, loaded(&from_files))
        .unwrap();
    listeners.commit(&from_files, &service);

    // The order finishes.
    let mut wrote = false;
    let stored = listeners.publish_issued(started, issued(), "current".into(), || {
        wrote = true;
        Ok(())
    });
    assert_eq!(stored, Ok(false), "a stale order published");
    assert!(!wrote, "a stale order wrote current");
    assert_eq!(
        leaf_over_tls(encrypted.tls).await,
        Some(made(0).leaf.clone())
    );
    assert_eq!(
        over_https(encrypted.https).await,
        Some(http::StatusCode::OK)
    );
    for (address, alpn) in [(encrypted.quic, &b"doq"[..]), (encrypted.http3, b"h3")] {
        assert_eq!(
            leaf_over_quic_offering(address, alpn).await,
            Some(made(0).leaf.clone()),
            "{alpn:?}"
        );
    }

    // A new ACME source, and an order that starts under it, publishes.
    let again = serving_all(3, plain, &encrypted, ACME);
    listeners.bind_for(&again, None).unwrap();
    listeners.commit(&again, &service);
    let started = listeners.source_generation();

    // A write of `current` that fails stores nothing, so the slots stay empty.
    let full = || acme::store::StoreError::Io {
        path: std::path::PathBuf::from("current"),
        detail: String::from("the disk is full"),
    };
    let refused = listeners.publish_issued(started, issued(), "current".into(), || Err(full()));
    assert_eq!(refused, Err(acme::run::PublishError::Store(full())));
    assert_eq!(
        encrypted.served().await,
        [false; 4],
        "a failed write stored"
    );

    let stored = listeners.publish_issued(started, issued(), "current".into(), || Ok(()));
    assert_eq!(stored, Ok(true));
    assert_eq!(
        leaf_over_tls(encrypted.tls).await,
        Some(made(1).leaf.clone())
    );
    assert_eq!(
        leaf_over_quic_offering(encrypted.http3, b"h3").await,
        Some(made(1).leaf.clone())
    );
}

/// A change back from ACME to files leaves ACME mode, even where the files hold the octets
/// that ACME stored. The watch reads the files again from then on.
#[tokio::test]
async fn a_change_back_to_files_leaves_acme_mode() {
    let (listeners, _stopping) = Listeners::new(
        1232,
        tokio::runtime::Handle::current(),
        std::env::temp_dir(),
        crate::secrets::SecretBook::unset(),
    );
    let service = DnsService::new();
    let dir = tempfile::tempdir().unwrap();
    let (chain, key) = placed_pair(dir.path(), 0);
    let encrypted = Encrypted::free();
    let plain = free_address();
    let waiting = serving_all(1, plain, &encrypted, ACME);
    listeners.bind_for(&waiting, None).unwrap();
    listeners.commit(&waiting, &service);
    let from_files = serving_all(2, plain, &encrypted, &files(&chain, &key));
    listeners.store_issued(loaded(&from_files).unwrap());

    listeners
        .bind_for(&from_files, loaded(&from_files))
        .unwrap();
    listeners.commit(&from_files, &service);
    let acme = listeners
        .slots()
        .served
        .as_ref()
        .map(|served| served.acme.clone());
    assert_eq!(acme, Some(None), "the slot stayed in ACME mode");
    assert_eq!(encrypted.served().await, [true; 4]);
}

/// A change of the source from files to ACME leaves no transport serving the file certificate,
/// from the commit on.
#[tokio::test]
async fn a_change_to_acme_stops_the_file_certificate() {
    let (listeners, _stopping) = Listeners::new(
        1232,
        tokio::runtime::Handle::current(),
        std::env::temp_dir(),
        crate::secrets::SecretBook::unset(),
    );
    let service = DnsService::new();
    let dir = tempfile::tempdir().unwrap();
    let (chain, key) = placed_pair(dir.path(), 0);
    let encrypted = Encrypted::free();
    let plain = free_address();
    let from_files = serving_all(1, plain, &encrypted, &files(&chain, &key));
    listeners
        .bind_for(&from_files, loaded(&from_files))
        .unwrap();
    listeners.commit(&from_files, &service);
    assert_eq!(encrypted.served().await, [true; 4], "the file certificate");
    let lives = listeners.slots().served.as_ref().unwrap().lives.clone();
    assert!(lives.management.load().is_some(), "the doors have no slot");

    let to_acme = serving_all(2, plain, &encrypted, ACME);
    listeners.bind_for(&to_acme, None).unwrap();
    listeners.commit(&to_acme, &service);
    assert_eq!(
        encrypted.served().await,
        [false; 4],
        "the file certificate still served"
    );
    assert!(
        lives.management.load().is_none(),
        "the doors still serve the file certificate"
    );
}

/// The publish writes DoT and DoH, then each QUIC endpoint, and returns after the last one. A
/// test gate holds it before the first QUIC endpoint: it has not returned then. Once the gate
/// opens and the publish returns, a full handshake succeeds on all four transports.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_publish_returns_after_the_last_transport() {
    let (listeners, _stopping) = Listeners::new(
        1232,
        tokio::runtime::Handle::current(),
        std::env::temp_dir(),
        crate::secrets::SecretBook::unset(),
    );
    let service = DnsService::new();
    let encrypted = Encrypted::free();
    let waiting = serving_all(1, free_address(), &encrypted, ACME);
    listeners.bind_for(&waiting, None).unwrap();
    listeners.commit(&waiting, &service);

    let (open, gate) = std::sync::mpsc::channel();
    listeners.slots().served.as_mut().unwrap().gate = Some(gate);
    let dir = tempfile::tempdir().unwrap();
    let (chain, key) = placed_pair(dir.path(), 0);
    let issued = loaded(&serving_tls(9, free_address(), &[], &chain, &key)).unwrap();
    let publishing = Arc::clone(&listeners);
    let publish = std::thread::spawn(move || publishing.store_issued(issued));
    std::thread::sleep(std::time::Duration::from_millis(200));
    assert!(
        !publish.is_finished(),
        "the publish returned before the QUIC endpoints"
    );

    open.send(()).unwrap();
    publish.join().unwrap();
    assert_eq!(
        encrypted.served().await,
        [true; 4],
        "a transport missed the publish"
    );
}

/// A snapshot that serves plain DNS on `plain`, DoQ on `quic` and DoH3 on `http3`.
fn serving_quic(
    revision: u64,
    plain: SocketAddr,
    quic: &[SocketAddr],
    http3: &[SocketAddr],
    certificate: &std::path::Path,
    key: &std::path::Path,
) -> Snapshot {
    let list = |addresses: &[SocketAddr]| {
        addresses
            .iter()
            .map(|address| format!("\"{address}\""))
            .collect::<Vec<_>>()
            .join(", ")
    };
    let raw: config::raw::Node = toml::from_str(&format!(
        "listen = [\"{plain}\"]\nudp_workers = 1\nmetrics_listen = \"\"\n\
         quic_listen = [{}]\nhttp3_listen = [{}]\n\
         tls_certificate_file = {:?}\ntls_private_key_file = {:?}\n",
        list(quic),
        list(http3),
        certificate.display().to_string(),
        key.display().to_string(),
    ))
    .unwrap();
    let node = Node::validate(raw, std::path::Path::new("node.toml")).unwrap();
    Snapshot::new(
        revision,
        node,
        Server::default(),
        config::Blocking::default(),
        config::clients::Checked::default(),
        std::collections::BTreeMap::new(),
        std::sync::Arc::default(),
    )
}

/// A QUIC connection to `address` that offers `alpn`, from a client that trusts both
/// certificates of [`made`].
async fn quic_connection(address: SocketAddr, alpn: &[u8]) -> quinn::Connection {
    let mut roots = rustls::RootCertStore::empty();
    for which in 0..2 {
        roots.add(made(which).leaf.clone()).unwrap();
    }
    let mut tls = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    tls.alpn_protocols = vec![alpn.to_vec()];
    let quic = quinn::crypto::rustls::QuicClientConfig::try_from(tls).unwrap();
    let mut client = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    client.set_default_client_config(quinn::ClientConfig::new(Arc::new(quic)));
    tokio::time::timeout(
        std::time::Duration::from_secs(5),
        client.connect(address, "dns.example.test").unwrap(),
    )
    .await
    .unwrap()
    .unwrap()
}

/// The DoQ and DoH3 listeners of every revision share one budget, which outlives a revision
/// that serves no QUIC. Two attempts whose handshakes stall,
/// one on each protocol, fill a budget of two. A revision with no QUIC listener retires both,
/// and the next one serves DoQ and DoH3 on new addresses: a client of the new DoH3 listener is
/// refused while the two stalled attempts drain, and served once their places came back.
/// Break: places that `spawn_quic` or `commit` makes anew: the new listener admits at once.
// The small budget is a hook that a build with debug assertions alone holds.
#[cfg(debug_assertions)]
#[tokio::test]
async fn the_listeners_keep_one_budget_across_revisions() {
    let (listeners, _stopping) = Listeners::new(
        1232,
        tokio::runtime::Handle::current(),
        std::env::temp_dir(),
        crate::secrets::SecretBook::unset(),
    );
    let places = server::quic::Places::with_budget(2);
    let listeners = with_quic_places(listeners, places.clone());
    let service = DnsService::new();
    let dir = tempfile::tempdir().unwrap();
    let (chain, key) = placed_pair(dir.path(), 0);
    let plain = free_address();
    let (doq, doh3) = (free_address(), free_address());
    let first = serving_quic(1, plain, &[doq], &[doh3], &chain, &key);
    listeners.bind_for(&first, loaded(&first)).unwrap();
    listeners.commit(&first, &service);
    // A client whose first packets reach the listener and to which nothing comes back, so
    // its handshake stalls with its place taken.
    let mut stalled = Vec::new();
    for (address, alpn) in [(doq, &b"doq"[..]), (doh3, &b"h3"[..])] {
        let relay = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client = quic_client(alpn);
        let connecting = client.connect(relay.local_addr().unwrap(), "dns.example.test");
        let relaying = tokio::spawn(async move {
            let mut buffer = vec![0_u8; 65_536];
            while let Ok((length, _)) = relay.recv_from(&mut buffer).await {
                let _ = relay.send_to(&buffer[..length], address).await;
            }
        });
        stalled.push((client, connecting.unwrap(), relaying));
    }
    let held = |count| {
        let places = places.clone();
        async move {
            let start = std::time::Instant::now();
            while places.held_now() != count {
                if start.elapsed() > std::time::Duration::from_secs(20) {
                    return false;
                }
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
            true
        }
    };
    assert!(
        held(2).await,
        "the stalled attempts hold no places of the listeners"
    );
    let none = serving_quic(2, plain, &[], &[], &chain, &key);
    listeners.bind_for(&none, loaded(&none)).unwrap();
    listeners.commit(&none, &service);
    let (doq, doh3) = (free_address(), free_address());
    let third = serving_quic(3, plain, &[doq], &[doh3], &chain, &key);
    listeners.bind_for(&third, loaded(&third)).unwrap();
    listeners.commit(&third, &service);
    let client = quic_client(b"h3");
    let refused = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        client.connect(doh3, "dns.example.test").unwrap(),
    )
    .await
    .expect("the refusal comes within its deadline");
    assert!(
        matches!(&refused, Err(quinn::ConnectionError::ConnectionClosed(close))
            if close.error_code == quinn::TransportErrorCode::CONNECTION_REFUSED),
        "{refused:?}"
    );
    assert_eq!(places.held_now(), 2, "a place came back before the refusal");
    assert!(
        held(0).await,
        "the places of the retired listeners never came back"
    );
    let served = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        client.connect(doh3, "dns.example.test").unwrap(),
    )
    .await
    .expect("the attempt ends within its deadline");
    assert!(served.is_ok(), "{served:?}");
    drop(stalled);
}

/// `listeners` with the places of its QUIC listeners replaced by `places`, for a test that
/// makes their budget small. It runs before anything else holds `listeners`.
#[cfg(debug_assertions)]
fn with_quic_places(mut listeners: Arc<Listeners>, places: server::quic::Places) -> Arc<Listeners> {
    let only = Arc::get_mut(&mut listeners).expect("no other handle on the listeners yet");
    only.quic_places = places;
    listeners
}

/// A QUIC client that offers `alpn` and trusts both certificates of [`made`].
#[cfg(debug_assertions)]
fn quic_client(alpn: &[u8]) -> quinn::Endpoint {
    let mut roots = rustls::RootCertStore::empty();
    for which in 0..2 {
        roots.add(made(which).leaf.clone()).unwrap();
    }
    let mut tls = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    tls.alpn_protocols = vec![alpn.to_vec()];
    let quic = quinn::crypto::rustls::QuicClientConfig::try_from(tls).unwrap();
    let mut client = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    client.set_default_client_config(quinn::ClientConfig::new(Arc::new(quic)));
    client
}

/// Both QUIC lists are bound in the preflight and served after the commit: a DoQ query gets
/// its answer. A revision that drops them closes each endpoint with the no-error code of its
/// protocol, so an open connection learns of it at once rather than at its idle timeout.
#[tokio::test]
async fn the_quic_listeners_answer_and_close_with_the_revision() {
    let (listeners, _stopping) = Listeners::new(
        1232,
        tokio::runtime::Handle::current(),
        std::env::temp_dir(),
        crate::secrets::SecretBook::unset(),
    );
    let service = DnsService::new();
    let dir = tempfile::tempdir().unwrap();
    let (chain, key) = placed_pair(dir.path(), 0);
    let plain = free_address();
    let quic = free_address();
    let http3 = free_address();

    let first = serving_quic(1, plain, &[quic], &[http3], &chain, &key);
    listeners.bind_for(&first, loaded(&first)).unwrap();
    listeners.commit(&first, &service);
    assert_eq!(listeners.serving(), 3, "plain, DoQ and DoH3");

    let doq = quic_connection(quic, b"doq").await;
    let (mut send, mut recv) = doq.open_bi().await.unwrap();
    let mut query = vec![0, 30, 0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    query.extend_from_slice(b"\x07example\x04test\x00\x00\x01\x00\x01");
    send.write_all(&query).await.unwrap();
    send.finish().unwrap();
    let answer = recv.read_to_end(65_537).await.unwrap();
    assert_eq!(&answer[2..4], &[0, 0], "the answer carries the ID 0");
    let h3 = quic_connection(http3, b"h3").await;
    // The client is connected before the server confirms the handshake. A close before the
    // confirmation goes out as a transport APPLICATION_ERROR with no code, by RFC 9000 section
    // 10.2.3. The DoQ connection has its answer, which the server sends after it has the
    // client's last handshake packet. The DoH3 connection gets the same proof: a stream of an
    // unknown type, which HTTP/3 says to ignore, is finished, and the server acknowledges or
    // stops it only once it has read that 1-RTT data. The wait runs under a deadline.
    let mut unknown = h3.open_uni().await.unwrap();
    unknown.write_all(&[0x40, 0x21]).await.unwrap();
    unknown.finish().unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(5), unknown.stopped())
        .await
        .expect("the server reads the stream within its deadline")
        .expect("the connection stays open");

    let second = serving_quic(2, plain, &[], &[], &chain, &key);
    listeners.bind_for(&second, loaded(&second)).unwrap();
    listeners.commit(&second, &service);
    assert_eq!(listeners.addresses(), vec![plain]);
    for (connection, code) in [(&doq, 0x0), (&h3, 0x0100)] {
        let closed = tokio::time::timeout(std::time::Duration::from_secs(1), connection.closed())
            .await
            .expect("the close reaches the client at once");
        assert!(
            matches!(
                &closed,
                quinn::ConnectionError::ApplicationClosed(close)
                    if close.error_code == quinn::VarInt::from_u32(code)
            ),
            "{code:#x}: {closed:?}"
        );
    }
    assert!(answers(plain).await, "the plain address stopped");
}

/// An HTTPS response names the HTTP/3 listener of its own IP address in Alt-Svc, from the
/// `http3_listen` of the revision. A revision that drops it stops the header.
#[tokio::test]
async fn an_https_response_advertises_the_http3_listener_of_the_revision() {
    let (listeners, _stopping) = Listeners::new(
        1232,
        tokio::runtime::Handle::current(),
        std::env::temp_dir(),
        crate::secrets::SecretBook::unset(),
    );
    let service = DnsService::new();
    let dir = tempfile::tempdir().unwrap();
    let (chain, key) = placed_pair(dir.path(), 0);
    let plain = free_address();
    let https = free_address();
    let http3 = free_address();
    let snapshot = |revision: u64, http3: &[SocketAddr]| {
        let list = http3
            .iter()
            .map(|address| format!("\"{address}\""))
            .collect::<Vec<_>>()
            .join(", ");
        let raw: config::raw::Node = toml::from_str(&format!(
            "listen = [\"{plain}\"]\nudp_workers = 1\nmetrics_listen = \"\"\n\
             https_listen = [\"{https}\"]\nhttp3_listen = [{list}]\n\
             tls_certificate_file = {:?}\ntls_private_key_file = {:?}\n",
            chain.display().to_string(),
            key.display().to_string(),
        ))
        .unwrap();
        Snapshot::new(
            revision,
            Node::validate(raw, std::path::Path::new("node.toml")).unwrap(),
            Server::default(),
            config::Blocking::default(),
            config::clients::Checked::default(),
            std::collections::BTreeMap::new(),
            std::sync::Arc::default(),
        )
    };

    let first = snapshot(1, &[http3]);
    listeners.bind_for(&first, loaded(&first)).unwrap();
    listeners.commit(&first, &service);
    let head = head_over_https(https).await.unwrap();
    assert_eq!(
        head.headers.get(http::header::ALT_SVC).unwrap(),
        &format!("h3=\":{}\"; ma=86400", http3.port())
    );

    let second = snapshot(2, &[]);
    listeners.bind_for(&second, loaded(&second)).unwrap();
    listeners.commit(&second, &service);
    let head = head_over_https(https).await.unwrap();
    assert!(head.headers.get(http::header::ALT_SVC).is_none());
}

/// Each commit puts the TCP waits of its `node.toml` on the live value that the TCP and TLS
/// listeners read at each accept: the three settings where the file names them, and 10
/// seconds each where it names none, and a listener kept across a revision serves its next
/// connection with them.
#[tokio::test]
async fn a_commit_puts_the_tcp_waits_of_its_revision_on_the_listeners() {
    let (listeners, _stopping) = Listeners::new(
        1232,
        tokio::runtime::Handle::current(),
        std::env::temp_dir(),
        crate::secrets::SecretBook::unset(),
    );
    let service = DnsService::new();
    let plain = free_address();
    let snapshot = |revision: u64, waits: &str| {
        let raw: config::raw::Node = toml::from_str(&format!(
            "listen = [\"{plain}\"]\nudp_workers = 1\nmetrics_listen = \"\"\n{waits}"
        ))
        .unwrap();
        Snapshot::new(
            revision,
            Node::validate(raw, std::path::Path::new("node.toml")).unwrap(),
            Server::default(),
            config::Blocking::default(),
            config::clients::Checked::default(),
            std::collections::BTreeMap::new(),
            std::sync::Arc::default(),
        )
    };
    let first = snapshot(
        1,
        "tcp_idle_timeout_seconds = 20\ntcp_read_timeout_seconds = 60\n\
         tcp_write_timeout_seconds = 15\n",
    );
    listeners.bind_for(&first, None).unwrap();
    listeners.commit(&first, &service);
    assert_eq!(
        **listeners.waits.load(),
        server::tcp::Waits {
            idle: std::time::Duration::from_secs(20),
            read: std::time::Duration::from_secs(60),
            write: std::time::Duration::from_secs(15),
        }
    );
    let second = snapshot(2, "");
    listeners.bind_for(&second, None).unwrap();
    listeners.commit(&second, &service);
    assert_eq!(**listeners.waits.load(), server::tcp::Waits::DEFAULT);

    // The TCP listener of `listen` stays across the next revision, and its next connection
    // takes the new idle wait of 1 second: a client that sends nothing is closed within it,
    // where the default would hold it for 10.
    let third = snapshot(3, "tcp_idle_timeout_seconds = 1\n");
    listeners.bind_for(&third, None).unwrap();
    listeners.commit(&third, &service);
    let start = std::time::Instant::now();
    let mut silent = tokio::net::TcpStream::connect(plain).await.unwrap();
    let mut rest = Vec::new();
    tokio::time::timeout(
        std::time::Duration::from_secs(5),
        tokio::io::AsyncReadExt::read_to_end(&mut silent, &mut rest),
    )
    .await
    .expect("the kept listener closed the silent client within its new idle wait")
    .ok();
    let waited = start.elapsed();
    assert!(
        rest.is_empty(),
        "the server sent {} octets unasked",
        rest.len()
    );
    assert!(
        waited >= std::time::Duration::from_millis(700)
            && waited < std::time::Duration::from_secs(3),
        "{waited:?}"
    );
}

/// A revision that changes the tuning puts it on the QUIC endpoints that stay.
#[tokio::test]
async fn a_new_tuning_reaches_the_endpoints_that_stay() {
    let (listeners, _stopping) = Listeners::new(
        1232,
        tokio::runtime::Handle::current(),
        std::env::temp_dir(),
        crate::secrets::SecretBook::unset(),
    );
    let service = DnsService::new();
    let dir = tempfile::tempdir().unwrap();
    let (chain, key) = placed_pair(dir.path(), 0);
    let plain = free_address();
    let quic = free_address();
    let first = serving_quic(1, plain, &[quic], &[], &chain, &key);
    listeners.bind_for(&first, loaded(&first)).unwrap();
    listeners.commit(&first, &service);

    let raw: config::raw::Node = toml::from_str(&format!(
        "listen = [\"{plain}\"]\nudp_workers = 1\nmetrics_listen = \"\"\n\
         quic_listen = [\"{quic}\"]\nquic_max_streams = 7\n\
         tls_certificate_file = {:?}\ntls_private_key_file = {:?}\n",
        chain.display().to_string(),
        key.display().to_string(),
    ))
    .unwrap();
    let second = Snapshot::new(
        2,
        Node::validate(raw, std::path::Path::new("node.toml")).unwrap(),
        Server::default(),
        config::Blocking::default(),
        config::clients::Checked::default(),
        std::collections::BTreeMap::new(),
        std::sync::Arc::default(),
    );
    listeners.bind_for(&second, loaded(&second)).unwrap();
    listeners.commit(&second, &service);
    let tunings: Vec<u32> = listeners
        .slots()
        .served
        .as_ref()
        .unwrap()
        .endpoints
        .iter()
        .map(|live| live.tuning().max_streams)
        .collect();
    assert_eq!(tunings, vec![7]);
}

/// An address that moves from `listen` to `tls_listen` in one revision is refused, because
/// the plain listener holds the port until the commit. In two revisions it moves, and then it
/// answers over TLS alone. The way back is the same two steps, and its first step only
/// removes, so it binds nothing that can fail.
#[tokio::test]
async fn an_address_moves_between_the_lists_in_two_revisions() {
    let (listeners, _stopping) = Listeners::new(
        1232,
        tokio::runtime::Handle::current(),
        std::env::temp_dir(),
        crate::secrets::SecretBook::unset(),
    );
    let service = DnsService::new();
    let dir = tempfile::tempdir().unwrap();
    let (chain, key) = placed_pair(dir.path(), 0);
    let kept = free_address();
    let moved = free_address();

    let first = listening_on(1, &[kept, moved]);
    listeners.bind_for(&first, None).unwrap();
    listeners.commit(&first, &service);

    let at_once = serving_tls(2, kept, &[moved], &chain, &key);
    let refusal = listeners
        .bind_for(&at_once, loaded(&at_once))
        .expect_err("the plain listener holds the port");
    assert!(refusal.contains("over TLS"), "{refusal}");
    assert!(
        answers(moved).await,
        "the refused revision stopped the address"
    );

    let removed = listening_on(3, &[kept]);
    listeners.bind_for(&removed, None).unwrap();
    listeners.commit(&removed, &service);
    let added = serving_tls(4, kept, &[moved], &chain, &key);
    bind_when_free(&listeners, &added, loaded(&added)).await;
    listeners.commit(&added, &service);
    assert!(
        answers_over_tls(moved).await,
        "the moved address does not answer"
    );
    assert!(
        !answers(moved).await,
        "the moved address still answers plain UDP"
    );

    let back = listening_on(5, &[kept]);
    listeners.bind_for(&back, None).unwrap();
    listeners.commit(&back, &service);
    let plain_again = listening_on(6, &[kept, moved]);
    bind_when_free(&listeners, &plain_again, None).await;
    listeners.commit(&plain_again, &service);
    assert!(answers(moved).await, "the address did not move back");
}

/// The preflight of `snapshot`, tried until a port that a commit just gave up is free.
///
/// A commit aborts the old listener, and the task drops its socket at its next poll, a moment
/// later. An operator applies the next revision seconds after the first, so the wait here is
/// the test standing in for that person. Two seconds and no more, so a port that stays held
/// fails the test.
async fn bind_when_free(
    listeners: &Listeners,
    snapshot: &Snapshot,
    certificate: Option<certificates::Loaded>,
) {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
    let mut certificate = certificate;
    loop {
        // The certificate is moved into the preflight, so a retry loads it again.
        let attempt = certificate.take().or_else(|| loaded(snapshot));
        match listeners.bind_for(snapshot, attempt) {
            Ok(()) => return,
            Err(problem) if std::time::Instant::now() > deadline => panic!("{problem}"),
            Err(_) => tokio::time::sleep(std::time::Duration::from_millis(20)).await,
        }
    }
}

fn sorted(addresses: &[SocketAddr]) -> Vec<SocketAddr> {
    let mut sorted = addresses.to_vec();
    sorted.sort_unstable();
    sorted
}

/// The PKCS #8 DER of the key of certificate `which`, as an ACME order holds it.
fn key_der(which: usize) -> Vec<u8> {
    use rustls::pki_types::pem::PemObject;
    rustls::pki_types::PrivatePkcs8KeyDer::from_pem_slice(made(which).key.as_bytes())
        .unwrap()
        .secret_pkcs8_der()
        .to_vec()
}

/// Write certificate `which` into `store` as an ACME order of `names` and `directory`, and make
/// it current.
fn stored(store: &acme::store::Store, which: usize, names: &[&str], directory: &str) {
    let order = acme::store::OrderRecord {
        names: names.iter().map(|name| (*name).to_owned()).collect(),
        directory: directory.to_owned(),
        order: String::from("https://ca.test/order/1"),
        renewal: None,
    };
    let serial = store
        .write_certificate(made(which).chain.as_bytes(), &key_der(which), &order)
        .unwrap();
    store.make_current(&serial).unwrap();
}

/// The certificate that `pki/acme/` holds serves at once on every transport, where every slot
/// waits for ACME and the certificate is for the names and the directory of the revision. A
/// certificate of another directory does not serve. The store refuses a certificate for other
/// names than its order, which its own test holds.
#[tokio::test]
async fn the_stored_acme_certificate_serves_at_once() {
    let (listeners, _stopping) = Listeners::new(
        1232,
        tokio::runtime::Handle::current(),
        std::env::temp_dir(),
        crate::secrets::SecretBook::unset(),
    );
    let service = DnsService::new();
    let encrypted = Encrypted::free();
    let to_acme = serving_all(1, free_address(), &encrypted, ACME);
    listeners.bind_for(&to_acme, None).unwrap();
    listeners.commit(&to_acme, &service);
    let directory = to_acme.node.acme().unwrap().directory().to_owned();

    let dir = tempfile::tempdir().unwrap();
    let store = acme::store::Store::new(dir.path());
    assert!(
        !listeners.serve_stored(&to_acme.node, &store),
        "an empty store served"
    );
    stored(
        &store,
        1,
        &["dns.example.test"],
        "https://other.test/directory",
    );
    assert!(
        !listeners.serve_stored(&to_acme.node, &store),
        "a certificate of another directory served"
    );
    assert_eq!(encrypted.served().await, [false; 4]);

    stored(&store, 1, &["dns.example.test"], &directory);
    assert!(listeners.serve_stored(&to_acme.node, &store));
    assert_eq!(
        leaf_over_tls(encrypted.tls).await,
        Some(made(1).leaf.clone())
    );
    assert_eq!(encrypted.served().await, [true; 4]);
    assert!(
        !listeners.serve_stored(&to_acme.node, &store),
        "a slot that serves was served again"
    );
}

/// The publish of the renewal task, end to end. An order that started under ACME and finished
/// after a revision changed the source to files serves nothing and writes nothing to
/// `pki/acme/`: DoT and DoQ keep the file certificate, and all four transports answer.
/// Without the revision, the order serves, and `current` names its certificate.
#[tokio::test]
async fn an_issued_certificate_serves_only_under_its_source() {
    for changed in [true, false] {
        let (listeners, _stopping) = Listeners::new(
            1232,
            tokio::runtime::Handle::current(),
            std::env::temp_dir(),
            crate::secrets::SecretBook::unset(),
        );
        let service = DnsService::new();
        let dir = tempfile::tempdir().unwrap();
        let (file_chain, file_key) = placed_pair(dir.path(), 0);
        let encrypted = Encrypted::free();
        let plain = free_address();
        let to_acme = serving_all(1, plain, &encrypted, ACME);
        listeners.bind_for(&to_acme, None).unwrap();
        listeners.commit(&to_acme, &service);
        let sinks = listeners.acme_sinks(no_zones());
        let generation = listeners.acme_generation(&to_acme.node).unwrap();
        if changed {
            let from_files = serving_all(2, plain, &encrypted, &files(&file_chain, &file_key));
            listeners
                .bind_for(&from_files, loaded(&from_files))
                .unwrap();
            listeners.commit(&from_files, &service);
            assert_eq!(listeners.acme_generation(&from_files.node), None);
        }

        let issuance = acme::run::Issuance {
            chain: made(1).chain.clone().into_bytes(),
            key: key_der(1),
        };
        // The write of the run: the certificate directory, then `current`.
        let store = acme::store::Store::new(dir.path());
        let order = acme::store::OrderRecord {
            names: vec![String::from("dns.example.test")],
            directory: to_acme.node.acme().unwrap().directory().to_owned(),
            order: String::from("https://ca.test/order/1"),
            renewal: None,
        };
        let mut write = || {
            let serial = store.write_certificate(&issuance.chain, &issuance.key, &order)?;
            store.make_current(&serial)
        };
        let served = sinks.publish.publish(generation, &issuance, &mut write);
        assert_eq!(served, Ok(!changed));
        assert_eq!(
            store.current().unwrap().is_some(),
            !changed,
            "the write ran under the wrong source"
        );
        assert_eq!(
            dir.path().join("pki/acme/certificates").exists(),
            !changed,
            "a stale order wrote its certificate"
        );
        let expected = made(usize::from(!changed)).leaf.clone();
        assert_eq!(leaf_over_tls(encrypted.tls).await, Some(expected.clone()));
        assert_eq!(
            leaf_over_quic_offering(encrypted.quic, b"doq").await,
            Some(expected)
        );
        assert_eq!(encrypted.served().await, [true; 4]);
    }
}

/// A channel of DNS-01 records that places none and refuses each, for the tests that write no
/// zone.
fn no_zones() -> Dns01Hooks {
    (
        Arc::new(|_name: &str, _value: &str| {
            Err(acme::run::Dns01PlaceError::NotHeld {
                zone: String::from("example-test"),
            })
        }),
        Arc::new(|_request: acme::run::Dns01Request| {
            Box::pin(async {
                tadoru_core::acme::AcmeOutcome::RefusedFinal(String::from(
                    "this test serves no zone",
                ))
            })
        }),
        Arc::new(|_zone: &str| {
            Box::pin(async {
                Err(acme::run::Dns01NameServersError::NotHeld {
                    zone: String::from("example-test"),
                })
            })
        }),
        Arc::new(|_address, _expect| {
            Box::pin(async {
                acme::run::Probed::NoAnswer(String::from("this test serves no zone"))
            })
        }),
    )
}

/// The TLS-ALPN-01 sinks put the challenge configuration of a name into the table that the
/// accept loops read, and take it out.
#[tokio::test]
async fn the_tls_alpn01_sinks_fill_and_empty_the_table() {
    let (listeners, _stopping) = Listeners::new(
        1232,
        tokio::runtime::Handle::current(),
        std::env::temp_dir(),
        crate::secrets::SecretBook::unset(),
    );
    let sinks = listeners.acme_sinks(no_zones());
    let (certificate, key) =
        acme::der::challenge_certificate("dns.example.test", "tok_1.thumbprint", 1_767_225_600)
            .unwrap();
    sinks
        .insert_tls_alpn01
        .insert("dns.example.test", certificate, key)
        .unwrap();
    assert!(listeners.challenges.load().contains_key("dns.example.test"));
    sinks.remove_tls_alpn01.remove("dns.example.test");
    assert!(listeners.challenges.load().is_empty());
    let refused = sinks
        .insert_tls_alpn01
        .insert("dns.example.test", vec![1, 2], vec![3]);
    let Err(error @ acme::run::TlsAlpnInsertError::Config(_)) = refused else {
        panic!("a key that does not read went in: {refused:?}");
    };
    assert_eq!(
        error.to_string(),
        "unexpected error: failed to parse private key as RSA, ECDSA, or EdDSA"
    );
    assert!(listeners.challenges.load().is_empty());
}

/// The publish of the sinks refuses a chain that does not load with the words of the loader,
/// before it writes anything. Break: call the write before the chain loads.
#[tokio::test]
async fn the_publish_refuses_an_unservable_chain_before_the_write() {
    let (listeners, _stopping) = Listeners::new(
        1232,
        tokio::runtime::Handle::current(),
        std::env::temp_dir(),
        crate::secrets::SecretBook::unset(),
    );
    let sinks = listeners.acme_sinks(no_zones());
    let issuance = acme::run::Issuance {
        chain: b"no chain".to_vec(),
        key: key_der(1),
    };
    let mut wrote = false;
    let mut write = || {
        wrote = true;
        Ok(())
    };
    let published = sinks
        .publish
        .publish(listeners.source_generation(), &issuance, &mut write);
    assert_eq!(
        published,
        Err(acme::run::PublishError::Unservable(String::from(
            "the issued chain holds no certificate"
        )))
    );
    assert!(!wrote, "the write ran for a chain that does not load");
}

/// An issued pair loads from its bytes, and a key that is not the key of the leaf, or a chain
/// with no certificate, is refused.
#[test]
fn an_issued_pair_loads_from_its_bytes() {
    let chain = made(1).chain.as_bytes();
    assert!(certificates::issued(chain, &key_der(1)).is_ok());
    assert!(certificates::issued(chain, &key_der(0)).is_err());
    assert!(certificates::issued(b"no chain", &key_der(1)).is_err());
}

/// The health report of an ACME source: waiting before the first certificate, failing after
/// a failed order, and in order once a certificate serves. New entries clear the problem.
#[tokio::test]
async fn the_health_report_follows_the_acme_source() {
    let (listeners, _stopping) = Listeners::new(
        1232,
        tokio::runtime::Handle::current(),
        std::env::temp_dir(),
        crate::secrets::SecretBook::unset(),
    );
    let service = DnsService::new();
    let encrypted = Encrypted::free();
    let plain = free_address();
    let to_acme = serving_all(1, plain, &encrypted, ACME);
    listeners.bind_for(&to_acme, None).unwrap();
    listeners.commit(&to_acme, &service);
    let state = || {
        let report = listeners.certificate_report().load_full();
        assert_eq!(report.len(), 1, "{report:?}");
        assert_eq!(report[0].origin, tadoru_core::CertificateOrigin::Acme);
        report[0].state(std::time::SystemTime::now())
    };
    assert_eq!(state(), tadoru_core::CertificateState::WaitingForAcme);

    let generation = listeners.acme_generation(&to_acme.node).unwrap();
    listeners.set_acme_problem(
        Some(generation + 1),
        Some(String::from("an order of another source")),
    );
    assert_eq!(state(), tadoru_core::CertificateState::WaitingForAcme);
    listeners.set_acme_problem(
        Some(generation),
        Some(String::from("the newOrder step failed with rateLimited: x")),
    );
    assert_eq!(state(), tadoru_core::CertificateState::RenewalFailing);
    listeners.set_acme_problem(None, None);
    assert_eq!(state(), tadoru_core::CertificateState::WaitingForAcme);
    listeners.set_acme_problem(Some(generation), Some(String::from("x")));

    let loaded = certificates::issued(made(1).chain.as_bytes(), &key_der(1)).unwrap();
    assert_eq!(
        listeners.publish_issued(generation, loaded, ACME_CURRENT.into(), || Ok(())),
        Ok(true)
    );
    assert_eq!(state(), tadoru_core::CertificateState::Ok);

    listeners.set_acme_problem(
        Some(generation),
        Some(String::from("the finalize step failed")),
    );
    let other = serving_all(
        2,
        plain,
        &encrypted,
        "acme_names = [\"doh.example.test\"]\nacme_terms_agreed = true\n\
         acme_challenge = \"tls-alpn-01\"\n",
    );
    listeners.bind_for(&other, None).unwrap();
    listeners.commit(&other, &service);
    assert_eq!(state(), tadoru_core::CertificateState::WaitingForAcme);
}

/// A token of the account that [`api_state`] makes.
const TOKEN: &str = "testtoken.00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";

/// The state of an API whose one account holds [`TOKEN`], as the start builds it with nothing
/// behind the optional parts.
fn api_state() -> (tempfile::TempDir, api::ApiState) {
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
    config::prepare(&roots).unwrap();
    let live = Arc::new(config::Live::starting());
    let manager = Arc::new(
        config::ConfigManager::open(&roots)
            .unwrap()
            .with_live(Arc::clone(&live)),
    );
    manager.adopt(100).unwrap();
    let auth = state::AuthStore::open(&roots.state.path).unwrap();
    let by = state::Actor::nobody("test");
    let account = auth
        .create_account(
            "tester",
            tadoru_core::Role::Viewer,
            None,
            None,
            &by,
            UnixSeconds::new(100),
        )
        .unwrap();
    let presented = tadoru_core::Presented::parse(TOKEN).unwrap();
    let token = state::Token {
        id: presented.id,
        verifier: tadoru_core::hash_token(&presented.secret),
        kind: state::TokenKind::Api,
        label: None,
        account: Some(account.id),
        created_at: UnixSeconds::new(100),
        expires_at: None,
        spent_at: None,
    };
    auth.put_token(&token, None, UnixSeconds::new(100)).unwrap();
    let state = api::ApiState {
        config: manager,
        live,
        auth: Arc::new(auth),
        attempts: Arc::default(),
        auth_reads: Arc::default(),
        writing: Arc::new(tokio::sync::Semaphore::new(api::WRITING_AT_ONCE)),
        checking: Arc::new(tokio::sync::Semaphore::new(api::CHECKING_AT_ONCE)),
        looking: Arc::new(tokio::sync::Semaphore::new(api::LOOKING_AT_ONCE)),
        hashing: Arc::new(tokio::sync::Semaphore::new(api::HASHING_AT_ONCE)),
        comparing: Arc::new(tokio::sync::Semaphore::new(
            api::difference::COMPARING_AT_ONCE,
        )),
        scanning: Arc::new(tokio::sync::Semaphore::new(api::SCANNING_AT_ONCE)),
        bodies: Arc::default(),
        queries: None,
        query_log: None,
        blocking: None,
        switch: Arc::new(ArcSwap::from_pointee(tadoru_core::Switch::On)),
        cache: None,
        search: None,
        dns_client: None,
        signatures: None,
        clock: None,
        zone_clock: None,
        expiry: None,
        lifted: Arc::default(),
        anchors: None,
        certificates: None,
        discovery: None,
        secrets: None,
        listener_devices: None,
        node_secrets: None,
        stubs_in_force: api::Published::default(),
        stub_refresh: None,
        anames: api::Published::default(),
        info: None,
        serving: None,
        logs: None,
    };
    (dir, state)
}

/// A snapshot with one plain address, these doors of the API and of the console, and the two
/// certificate files.
fn serving_doors(
    revision: u64,
    plain: SocketAddr,
    api: &[SocketAddr],
    console: &[SocketAddr],
    (certificate, key): (&std::path::Path, &std::path::Path),
) -> Snapshot {
    let list = |addresses: &[SocketAddr]| {
        addresses
            .iter()
            .map(|address| format!("\"{address}\""))
            .collect::<Vec<_>>()
            .join(", ")
    };
    let raw: config::raw::Node = toml::from_str(&format!(
        "listen = [\"{plain}\"]\nudp_workers = 1\nmetrics_listen = \"\"\n\
         api_listen = [{}]\nconsole_listen = [{}]\n\
         tls_certificate_file = {:?}\ntls_private_key_file = {:?}\n",
        list(api),
        list(console),
        certificate.display().to_string(),
        key.display().to_string(),
    ))
    .unwrap();
    let node = Node::validate(raw, std::path::Path::new("node.toml")).unwrap();
    Snapshot::new(
        revision,
        node,
        Server::default(),
        config::Blocking::default(),
        config::clients::Checked::default(),
        std::collections::BTreeMap::new(),
        std::sync::Arc::default(),
    )
}

/// A TLS connection to a door at `address`, over HTTP/1.1, by a client that trusts both
/// certificates of [`made`]. `None` where the door is not there or the handshake failed.
async fn door_connection(
    address: SocketAddr,
) -> Option<tokio_rustls::client::TlsStream<tokio::net::TcpStream>> {
    let mut roots = rustls::RootCertStore::empty();
    for which in 0..2 {
        roots.add(made(which).leaf.clone()).unwrap();
    }
    let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
    let name = rustls::pki_types::ServerName::try_from("dns.example.test").unwrap();
    let connected = async {
        let socket = tokio::net::TcpStream::connect(address).await.ok()?;
        connector.connect(name, socket).await.ok()
    };
    tokio::time::timeout(std::time::Duration::from_secs(5), connected)
        .await
        .ok()
        .flatten()
}

/// The status of `GET /api/server` with [`TOKEN`] through the door at `address`, and the leaf
/// that the handshake met.
async fn read_server(
    address: SocketAddr,
) -> Option<(http::StatusCode, rustls::pki_types::CertificateDer<'static>)> {
    read_path(address, "/api/server")
        .await
        .map(|(answer, leaf)| (answer.status(), leaf))
}

/// The head of the answer of a door at `address` to a GET of `path` with a token, and the
/// leaf that the door showed.
async fn read_path(
    address: SocketAddr,
    path: &str,
) -> Option<(
    http::Response<hyper::body::Incoming>,
    rustls::pki_types::CertificateDer<'static>,
)> {
    let stream = door_connection(address).await?;
    let leaf = stream.get_ref().1.peer_certificates()?.first()?.clone();
    let request = http::Request::get(path)
        .header("host", "dns.example.test")
        .header("authorization", format!("Bearer {TOKEN}"))
        .body(http_body_util::Empty::<bytes::Bytes>::new())
        .unwrap();
    let asked = async {
        let (mut sender, connection) =
            hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(stream))
                .await
                .ok()?;
        tokio::spawn(connection);
        sender.send_request(request).await.ok()
    };
    let answer = tokio::time::timeout(std::time::Duration::from_secs(5), asked)
        .await
        .ok()
        .flatten()?;
    Some((answer, leaf))
}

/// Whether the DNS listener at `address` answers a query for `example.test` within a second,
/// asked from this thread, so the runtime under test does no part of the asking.
#[cfg(debug_assertions)]
fn answers_from_here(address: SocketAddr) -> bool {
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    socket
        .set_read_timeout(Some(std::time::Duration::from_secs(1)))
        .unwrap();
    let mut query = vec![0x55, 0x66, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
    query.extend_from_slice(b"\x07example\x04test\x00\x00\x01\x00\x01");
    socket.send_to(&query, address).unwrap();
    let mut answer = [0u8; 512];
    socket
        .recv_from(&mut answer)
        .is_ok_and(|(length, _)| length >= 2 && answer[..2] == [0x55, 0x66])
}

/// A held store of the accounts leaves DNS answering. One runtime of 2 workers
/// serves DNS and a door of the API. With the lock of the store held, eight requests with a
/// token wait in the reads of their proofs, and a DNS query still gets its answer within a
/// second. Break: the read of `api::auth::Reads` runs as a task on a worker, so the eight
/// requests hold both workers.
#[cfg(debug_assertions)]
#[test]
fn a_held_accounts_store_leaves_dns_answering() {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let _entered = runtime.enter();
    let (listeners, _stopping) = Listeners::new(
        1232,
        runtime.handle().clone(),
        std::env::temp_dir(),
        crate::secrets::SecretBook::unset(),
    );
    let service = DnsService::new();
    let dir = tempfile::tempdir().unwrap();
    let (chain, key) = placed_pair(dir.path(), 0);
    let plain = free_address();
    let door = free_address();
    let serving = serving_doors(1, plain, &[door], &[], (&chain, &key));
    listeners.bind_for(&serving, loaded(&serving)).unwrap();
    listeners.commit(&serving, &service);
    let (_state_dir, state) = api_state();
    let store = Arc::clone(&state.auth);
    let reads = Arc::clone(&state.auth_reads);
    listeners.serve_doors(state);
    assert!(answers_from_here(plain), "DNS does not answer at all");

    let held = state::auth::testing::hold(&store);
    let waiting: Vec<_> = (0..8).map(|_| runtime.spawn(read_server(door))).collect();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
    while reads.in_flight() < 8 && std::time::Instant::now() < deadline {
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    let answered = answers_from_here(plain);
    let in_flight = reads.in_flight();
    drop(held);
    assert!(answered, "DNS gave no answer while the accounts were held");
    assert_eq!(in_flight, 8);
    for request in waiting {
        assert!(runtime.block_on(request).unwrap().is_some());
    }
}

/// The stop of the runtime does not wait for a read of the accounts that a held store keeps on
/// its thread. A child process serves a door, holds the store, sends a request with a
/// token whose proof waits in its read, and stops with `stop_runtime`. It ends before the
/// watchdog of 30 seconds. Break: `drop(runtime)` in `stop_runtime`, which waits for the
/// blocking thread, and the thread waits for the store that the stopping thread holds.
#[cfg(debug_assertions)]
#[test]
fn a_held_read_of_the_accounts_does_not_hold_the_stop() {
    let mut child = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "listeners::tests::a_child_that_stops_with_a_held_read",
            "--ignored",
            "--test-threads=1",
        ])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let began = std::time::Instant::now();
    let ended = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break Some(status);
        }
        if began.elapsed() > std::time::Duration::from_secs(30) {
            child.kill().unwrap();
            child.wait().unwrap();
            break None;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    };
    let status = ended.expect("the stop waited for the held read");
    assert!(status.success(), "{status}");
}

/// The child of `a_held_read_of_the_accounts_does_not_hold_the_stop`.
#[cfg(debug_assertions)]
#[test]
#[ignore = "a_held_read_of_the_accounts_does_not_hold_the_stop runs it in a child process"]
fn a_child_that_stops_with_a_held_read() {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let entered = runtime.enter();
    let (listeners, _stopping) = Listeners::new(
        1232,
        runtime.handle().clone(),
        std::env::temp_dir(),
        crate::secrets::SecretBook::unset(),
    );
    let service = DnsService::new();
    let dir = tempfile::tempdir().unwrap();
    let (chain, key) = placed_pair(dir.path(), 0);
    let door = free_address();
    let serving = serving_doors(1, free_address(), &[door], &[], (&chain, &key));
    listeners.bind_for(&serving, loaded(&serving)).unwrap();
    listeners.commit(&serving, &service);
    let (_state_dir, state) = api_state();
    let store = Arc::clone(&state.auth);
    let reads = Arc::clone(&state.auth_reads);
    listeners.serve_doors(state);

    let held = state::auth::testing::hold(&store);
    let _request = runtime.spawn(read_server(door));
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while reads.in_flight() == 0 && std::time::Instant::now() < deadline {
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    assert_eq!(reads.in_flight(), 1, "the read never waited for the store");
    drop(entered);
    crate::stop_runtime(runtime);
    drop(held);
}

/// A door of `api_listen` that a commit bound before the API existed serves once it does: a
/// client on loopback that connected while the door waited reads `/api/server` with a token.
/// A door that a revision drops while it waits ends without a word on the channel of stopped
/// listeners.
#[tokio::test]
async fn a_door_of_the_api_answers_a_token() {
    let (listeners, mut stopping) = Listeners::new(
        1232,
        tokio::runtime::Handle::current(),
        std::env::temp_dir(),
        crate::secrets::SecretBook::unset(),
    );
    let service = DnsService::new();
    let dir = tempfile::tempdir().unwrap();
    let (chain, key) = placed_pair(dir.path(), 0);
    let plain = free_address();
    let door = free_address();
    let dropped = free_address();

    let first = serving_doors(1, plain, &[door, dropped], &[], (&chain, &key));
    listeners.bind_for(&first, loaded(&first)).unwrap();
    listeners.commit(&first, &service);
    assert_eq!(listeners.serving(), 3, "plain and the two doors");
    let client = tokio::spawn(read_server(door));
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    assert!(!client.is_finished(), "the door served with no state");

    let second = serving_doors(2, plain, &[door], &[], (&chain, &key));
    listeners.bind_for(&second, loaded(&second)).unwrap();
    listeners.commit(&second, &service);
    let (_state_dir, state) = api_state();
    listeners.serve_doors(state);
    let (status, leaf) = client.await.unwrap().expect("the door answers");
    assert_eq!(status, http::StatusCode::OK);
    assert_eq!(leaf, made(0).leaf);
    assert!(
        stopping.try_recv().is_err(),
        "a dropped door said it stopped"
    );
}

/// A door that waits for the state of the API stays waiting where the stop forgets the state
/// before the door takes it, and serves nothing. The state is given and forgotten with no
/// await between, as the stop can do it before the door runs. A revision that drops the door
/// then ends it, and its client gets no answer. Breaks: a door that takes the first value of
/// the channel of any kind, and it ends at once; a `forget_doors` that keeps the state, and the
/// door serves it.
#[tokio::test]
async fn a_waiting_door_serves_nothing_after_the_state_is_forgotten() {
    let (listeners, mut stopping) = Listeners::new(
        1232,
        tokio::runtime::Handle::current(),
        std::env::temp_dir(),
        crate::secrets::SecretBook::unset(),
    );
    let service = DnsService::new();
    let dir = tempfile::tempdir().unwrap();
    let (chain, key) = placed_pair(dir.path(), 0);
    let plain = free_address();
    let door = free_address();

    let first = serving_doors(1, plain, &[door], &[], (&chain, &key));
    listeners.bind_for(&first, loaded(&first)).unwrap();
    listeners.commit(&first, &service);
    let client = tokio::spawn(read_server(door));
    let (_state_dir, state) = api_state();
    listeners.serve_doors(state);
    listeners.forget_doors();
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    assert!(
        !client.is_finished(),
        "the door ended or served at the forget"
    );

    let second = serving_doors(2, plain, &[], &[], (&chain, &key));
    listeners.bind_for(&second, loaded(&second)).unwrap();
    listeners.commit(&second, &service);
    let answer = tokio::time::timeout(std::time::Duration::from_secs(10), client)
        .await
        .expect("the client ends once the door goes")
        .unwrap();
    assert!(answer.is_none(), "the door served after the forget");
    assert!(
        stopping.try_recv().is_err(),
        "a dropped door said it stopped"
    );
}

/// A revision that drops a door still delivers the answer to the request in flight on it: the
/// door closes its listening socket and drains its connections rather than dying with them.
#[tokio::test]
async fn a_dropped_door_finishes_the_request_in_flight() {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    let (listeners, _stopping) = Listeners::new(
        1232,
        tokio::runtime::Handle::current(),
        std::env::temp_dir(),
        crate::secrets::SecretBook::unset(),
    );
    let service = DnsService::new();
    let dir = tempfile::tempdir().unwrap();
    let (chain, key) = placed_pair(dir.path(), 0);
    let plain = free_address();
    let door = free_address();
    let (_state_dir, state) = api_state();
    listeners.serve_doors(state);

    let first = serving_doors(1, plain, &[door], &[], (&chain, &key));
    listeners.bind_for(&first, loaded(&first)).unwrap();
    listeners.commit(&first, &service);

    // A login whose body has not arrived. hyper answers `100 Continue` when the handler starts
    // to read the body, so the request is in the router when the revision lands.
    let mut stream = door_connection(door).await.expect("the door answers");
    stream
        .write_all(
            b"POST /api/session HTTP/1.1\r\nhost: dns.example.test\r\n\
              content-type: application/json\r\ncontent-length: 2\r\n\
              expect: 100-continue\r\n\r\n",
        )
        .await
        .unwrap();
    let mut read = vec![0u8; 4096];
    let continued = tokio::time::timeout(std::time::Duration::from_secs(5), stream.read(&mut read))
        .await
        .unwrap()
        .unwrap();
    assert!(
        read[..continued].starts_with(b"HTTP/1.1 100"),
        "{:?}",
        String::from_utf8_lossy(&read[..continued])
    );

    let second = serving_doors(2, plain, &[], &[], (&chain, &key));
    listeners.bind_for(&second, loaded(&second)).unwrap();
    listeners.commit(&second, &service);
    assert_eq!(listeners.addresses(), vec![plain]);

    stream.write_all(b"{}").await.unwrap();
    // Read until the head and the body of its `content-length` are in. A cut before that
    // fails here, and only after it may the close lack the TLS alert.
    let mut answer = Vec::new();
    let length = loop {
        if let Some(length) = whole_answer(&answer) {
            break length;
        }
        let mut chunk = [0u8; 4096];
        let read = tokio::time::timeout(std::time::Duration::from_secs(5), stream.read(&mut chunk))
            .await
            .expect("the answer arrives");
        match read {
            Ok(0) | Err(_) => panic!(
                "the door cut the answer: {:?}",
                String::from_utf8_lossy(&answer)
            ),
            Ok(read) => answer.extend_from_slice(&chunk[..read]),
        }
    };
    assert_eq!(answer.len(), length, "more than one answer");
    // A login with no name: the body was read whole, and the route refused what it holds.
    let text = String::from_utf8_lossy(&answer);
    assert!(text.starts_with("HTTP/1.1 422 "), "{text:?}");
    assert!(
        text.contains(r#""type":"/problems/unreadable-body""#),
        "{text:?}"
    );
    let mut rest = [0u8; 16];
    let closed = tokio::time::timeout(std::time::Duration::from_secs(5), stream.read(&mut rest))
        .await
        .expect("the connection closes after its answer");
    assert!(matches!(closed, Ok(0) | Err(_)), "{closed:?}");

    // The listening socket closed before the drain, so no new client waits on it.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
    while tokio::net::TcpStream::connect(door).await.is_ok() {
        assert!(
            std::time::Instant::now() < deadline,
            "the dropped door still accepts"
        );
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
}

/// A revision with other certificate files reaches a door without a new listener: the next
/// handshake meets the new leaf, and the slot of the doors is a configuration of its own.
#[tokio::test]
async fn a_new_certificate_reaches_a_door() {
    let (listeners, _stopping) = Listeners::new(
        1232,
        tokio::runtime::Handle::current(),
        std::env::temp_dir(),
        crate::secrets::SecretBook::unset(),
    );
    let service = DnsService::new();
    let dir = tempfile::tempdir().unwrap();
    let first_pair = placed_pair(dir.path(), 0);
    let second_pair = placed_pair(dir.path(), 1);
    let plain = free_address();
    let door = free_address();
    let (_state_dir, state) = api_state();
    listeners.serve_doors(state);

    let first = serving_doors(1, plain, &[door], &[], (&first_pair.0, &first_pair.1));
    listeners.bind_for(&first, loaded(&first)).unwrap();
    listeners.commit(&first, &service);
    assert_eq!(read_server(door).await.unwrap().1, made(0).leaf);

    let other = serving_doors(2, plain, &[door], &[], (&second_pair.0, &second_pair.1));
    listeners.bind_for(&other, loaded(&other)).unwrap();
    listeners.commit(&other, &service);
    let (status, leaf) = read_server(door).await.expect("the door answers");
    assert_eq!(status, http::StatusCode::OK);
    assert_eq!(leaf, made(1).leaf);
}

/// A door of `console_listen` serves the API with a token, keeps serving across a revision that
/// keeps it, and stops when a revision drops it from the list. In a build with the feature
/// `console`, it serves the console files on the other paths.
#[tokio::test]
async fn a_door_of_the_console_serves_and_stops_with_its_list() {
    let (listeners, _stopping) = Listeners::new(
        1232,
        tokio::runtime::Handle::current(),
        std::env::temp_dir(),
        crate::secrets::SecretBook::unset(),
    );
    let service = DnsService::new();
    let dir = tempfile::tempdir().unwrap();
    let (chain, key) = placed_pair(dir.path(), 0);
    let plain = free_address();
    let door = free_address();
    let (_state_dir, state) = api_state();
    listeners.serve_doors(state);

    for revision in [1, 2] {
        let kept = serving_doors(revision, plain, &[], &[door], (&chain, &key));
        listeners.bind_for(&kept, loaded(&kept)).unwrap();
        listeners.commit(&kept, &service);
        assert_eq!(listeners.addresses(), sorted(&[plain, door]));
        assert_eq!(
            read_server(door).await.map(|(status, _)| status),
            Some(http::StatusCode::OK),
            "revision {revision}"
        );
    }
    // A path outside `/api` is a console file in a build with the feature, which goes out with
    // the policy of the console, and the 404 of the API in a build without it.
    let (answer, _) = read_path(door, "/").await.unwrap();
    #[cfg(feature = "console")]
    {
        assert_eq!(answer.status(), http::StatusCode::OK);
        assert_eq!(
            answer.headers()["content-security-policy"],
            api::console::Files::embedded().policy()
        );
    }
    #[cfg(not(feature = "console"))]
    assert_eq!(answer.status(), http::StatusCode::NOT_FOUND);

    let dropped = serving_doors(3, plain, &[], &[], (&chain, &key));
    listeners.bind_for(&dropped, loaded(&dropped)).unwrap();
    listeners.commit(&dropped, &service);
    assert_eq!(listeners.addresses(), vec![plain]);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
    while tokio::net::TcpStream::connect(door).await.is_ok() {
        assert!(
            std::time::Instant::now() < deadline,
            "the dropped console door still accepts"
        );
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
}

/// The length of the whole HTTP/1.1 answer at the start of `read`, its head and the body of its
/// `content-length`, or `None` while part of it has still to arrive.
fn whole_answer(read: &[u8]) -> Option<usize> {
    let head = read.windows(4).position(|window| window == b"\r\n\r\n")? + 4;
    let text = String::from_utf8_lossy(&read[..head]).to_ascii_lowercase();
    let body: usize = text
        .lines()
        .find_map(|line| line.strip_prefix("content-length:"))
        .map_or(0, |length| length.trim().parse().unwrap());
    (read.len() >= head + body).then_some(head + body)
}

/// An address that moves from `api_listen` to `console_listen` in one revision is refused,
/// because the door of the API holds the port until the commit, and that door keeps serving.
#[tokio::test]
async fn a_door_moved_to_the_console_in_one_revision_is_refused() {
    let (listeners, _stopping) = Listeners::new(
        1232,
        tokio::runtime::Handle::current(),
        std::env::temp_dir(),
        crate::secrets::SecretBook::unset(),
    );
    let service = DnsService::new();
    let dir = tempfile::tempdir().unwrap();
    let (chain, key) = placed_pair(dir.path(), 0);
    let plain = free_address();
    let door = free_address();
    let (_state_dir, state) = api_state();
    listeners.serve_doors(state);

    let first = serving_doors(1, plain, &[door], &[], (&chain, &key));
    listeners.bind_for(&first, loaded(&first)).unwrap();
    listeners.commit(&first, &service);

    let moved = serving_doors(2, plain, &[], &[door], (&chain, &key));
    let refusal = listeners
        .bind_for(&moved, loaded(&moved))
        .expect_err("the door of the API holds the port");
    assert!(refusal.contains(&door.to_string()), "{refusal}");
    assert!(refusal.contains("for the console"), "{refusal}");
    assert!(refusal.contains("in use"), "{refusal}");
    assert_eq!(
        read_server(door).await.map(|(status, _)| status),
        Some(http::StatusCode::OK),
        "the refused revision stopped the door"
    );
}
