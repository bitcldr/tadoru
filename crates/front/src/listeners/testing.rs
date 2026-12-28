//! The fixtures that tests of the binary outside the listeners take too: a loopback address that no
//! other test run takes, the snapshots and the certificates that a test serves, the preflight that
//! `Reload` runs, the doors of the API with an account that holds a token, and the probe of a device.

#![allow(clippy::unwrap_used, clippy::expect_used)]

#[cfg(target_os = "linux")]
use std::io::Write as _;
use tadoru_core::Revision;

use super::*;
use settings::{Node, Server, Snapshot};
use tadoru_core::UnixSeconds;

pub(crate) mod free_port;

pub use free_port::free_address;

impl Listeners {
    /// The two parts of the preflight that this set runs, in the order of `Reload::bind_for`:
    /// the certificate of `loaded`, then the bind. The metadata of the read is that of the
    /// paths now.
    pub fn bind_for(
        &self,
        snapshot: &Snapshot,
        loaded: Option<certificates::Loaded>,
    ) -> Result<(), SettingRefusal> {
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
pub fn listening_on(revision: u64, addresses: &[SocketAddr]) -> Snapshot {
    listening_with(revision, addresses, 1)
}

/// The same, with `workers` UDP workers for each address.
pub fn listening_with(revision: u64, addresses: &[SocketAddr], workers: u32) -> Snapshot {
    let listen = addresses
        .iter()
        .map(|address| format!("\"{address}\""))
        .collect::<Vec<_>>()
        .join(", ");
    let raw: settings::raw::Node = toml::from_str(&format!(
        "listen = [{listen}]\nudp_workers = {workers}\nmetrics_listen = \"\"\n"
    ))
    .unwrap();
    let node = Node::validate(raw, std::path::Path::new("node.toml")).unwrap();
    Snapshot::new(
        Revision::new(revision),
        node,
        Server::default(),
        settings::Blocking::default(),
        settings::clients::Checked::default(),
        std::collections::BTreeMap::new(),
        std::sync::Arc::default(),
    )
}

/// The certificate files of `snapshot`, loaded and judged the way the preflight does it.
pub fn loaded(snapshot: &Snapshot) -> Option<certificates::Loaded> {
    snapshot
        .node
        .tls_files()
        .map(|files| certificates::load(files).unwrap())
}

/// A self-signed certificate for `dns.example.test` and its key, made in memory.
pub struct Made {
    pub chain: String,
    pub key: String,
    pub leaf: rustls::pki_types::CertificateDer<'static>,
}

/// Two certificates, so a test can swap one for the other.
///
/// rcgen rather than the `make.sh` of `certificates.rs`. A process that a test spawns keeps a
/// copy of a socket that a parallel test binds at that moment. The other test then finds
/// the port it gave back still held until the process ends. Found by the tests of the
/// listeners, which failed nearly every run beside a test that ran `make.sh`.
pub fn made(which: usize) -> &'static Made {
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

/// Place certificate `which` and its key at the modes certbot leaves.
pub fn placed_pair(
    dir: &std::path::Path,
    which: usize,
) -> (std::path::PathBuf, std::path::PathBuf) {
    let made = made(which);
    (
        certificates::testing::placed(dir, &format!("{which}.crt"), made.chain.as_bytes(), 0o644),
        certificates::testing::placed(dir, &format!("{which}.key"), made.key.as_bytes(), 0o600),
    )
}

/// A token of the account that [`api_state`] makes.
pub const TOKEN: &str =
    "testtoken.00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";

/// The state of an API whose one account holds [`TOKEN`], as the start builds it with nothing
/// behind the optional parts.
pub fn api_state() -> (tempfile::TempDir, api::ApiState) {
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
    // The state file that a start makes first. This module builds with the feature of the tests
    // of the binary too, which does not turn on the fixtures of `state`.
    drop(state::state_file::open_at_start(&roots.state.path, &mut |_| {}).unwrap());
    let live = Arc::new(settings::Live::starting());
    let manager = Arc::new(
        config::ConfigManager::open(&roots)
            .unwrap()
            .with_live(Arc::clone(&live)),
    );
    manager.adopt(UnixSeconds::new(100)).unwrap();
    let auth = state::state_file::open_at_start(&roots.state.path, &mut |_| {})
        .and_then(|mut opened| Ok(opened.auth()?))
        .unwrap();
    let by = tadoru_core::Acting::cli("test", "test");
    let account = auth
        .create_account(
            "tester",
            tadoru_core::Role::Viewer,
            None,
            None,
            state::Vouch::Host,
            &by,
            UnixSeconds::new(100),
        )
        .unwrap()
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
    auth.put_token(
        &token,
        &tadoru_core::Acting::cli("test", "test"),
        UnixSeconds::new(100),
    )
    .unwrap();
    let state = api::ApiState {
        config: manager,
        live,
        auth: Arc::new(auth),
        seal_key: None,
        attempts: Arc::default(),
        auth_reads: Arc::default(),
        waits: api::Waits::SERVER,
        writing: Arc::new(tokio::sync::Semaphore::new(api::WRITING_AT_ONCE)),
        checking: Arc::new(tokio::sync::Semaphore::new(api::CHECKING_AT_ONCE)),
        looking: Arc::new(tokio::sync::Semaphore::new(api::LOOKING_AT_ONCE)),
        signing_reads: Arc::new(tokio::sync::Semaphore::new(api::SIGNING_READS_AT_ONCE)),
        hashing: Arc::new(tokio::sync::Semaphore::new(api::HASHING_AT_ONCE)),
        debug_report: None,
        comparing: api::difference::places(),
        narrowing: api::difference::places(),
        scanning: Arc::new(tokio::sync::Semaphore::new(api::SCANNING_AT_ONCE)),
        bodies: Arc::default(),
        queries: None,
        blocking: None,
        switch: Arc::new(ArcSwap::from_pointee(tadoru_core::Switch::On)),
        cache: None,
        upstreams: None,
        search: None,
        dns_client: None,
        signatures: None,
        clock: None,
        zone_clock: None,
        expiry: None,
        signing: None,
        signing_looks: None,
        lifted: Arc::default(),
        anchors: None,
        certificates: None,
        discovery: None,
        secrets: None,
        tsig_keys: None,
        sign_in: None,
        listener_devices: None,
        node_secrets: None,
        transfer_identity: None,
        tsig_control: None,
        stubs_in_force: api::Published::default(),
        stub_refresh: None,
        secondary_refresh: None,
        anames: api::Published::default(),
        info: None,
        serving: None,
        logs: None,
    };
    (dir, state)
}

/// A snapshot with one plain address, these doors of the API and of the console, and the two
/// certificate files.
pub fn serving_doors(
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
    let raw: settings::raw::Node = toml::from_str(&format!(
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
        Revision::new(revision),
        node,
        Server::default(),
        settings::Blocking::default(),
        settings::clients::Checked::default(),
        std::collections::BTreeMap::new(),
        std::sync::Arc::default(),
    )
}

/// A TLS connection to a door at `address`, over HTTP/1.1, by a client that trusts both
/// certificates of [`made`]. `None` where the door is not there or the handshake failed.
pub async fn door_connection(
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
pub async fn read_server(
    address: SocketAddr,
) -> Option<(http::StatusCode, rustls::pki_types::CertificateDer<'static>)> {
    read_path(address, "/api/server")
        .await
        .map(|(answer, leaf)| (answer.status(), leaf))
}

/// The head of the answer of a door at `address` to a GET of `path` with [`TOKEN`], and the
/// leaf that the door showed.
pub async fn read_path(
    address: SocketAddr,
    path: &str,
) -> Option<(
    http::Response<hyper::body::Incoming>,
    rustls::pki_types::CertificateDer<'static>,
)> {
    read_with(address, http::Method::GET, path, Some(TOKEN)).await
}

/// What [`read_path`] gives, with `token` or with no credential.
pub async fn read_with(
    address: SocketAddr,
    method: http::Method,
    path: &str,
    token: Option<&str>,
) -> Option<(
    http::Response<hyper::body::Incoming>,
    rustls::pki_types::CertificateDer<'static>,
)> {
    let stream = door_connection(address).await?;
    let leaf = stream.get_ref().1.peer_certificates()?.first()?.clone();
    let mut request = http::Request::builder()
        .method(method)
        .uri(path)
        .header("host", "dns.example.test");
    if let Some(token) = token {
        request = request.header("authorization", format!("Bearer {token}"));
    }
    let request = request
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

#[cfg(target_os = "linux")]
/// Set to `1` where the tests of a device must run, as in CI: a skip then fails.
pub const REQUIRE: &str = "TADORU_REQUIRE_DEVICE_TESTS";

#[cfg(target_os = "linux")]
/// Skip a test with `why`, or fail it where [`REQUIRE`] is set.
pub fn skip(test: &str, why: &str) {
    assert!(
        std::env::var_os(REQUIRE).is_none(),
        "{test} cannot run: {why}, and {REQUIRE} is set"
    );
    // Past the capture of the test harness, which takes `eprintln!` alone, so a run that skips
    // says so.
    let _ = writeln!(std::io::stderr(), "{test} skipped: {why}");
}

#[cfg(target_os = "linux")]
/// Whether this kernel gives a socket the device `lo` for a process with no capability. Where it
/// refuses, as Linux 5.6 does, the test skips, and fails where [`REQUIRE`] is set.
pub fn devices_bind(test: &str) -> bool {
    let probe = tadoru_core::ListenEntry::new(
        SocketAddr::from(([127, 0, 0, 1], 0)),
        Some(tadoru_core::Device::new("lo").unwrap()),
    );
    match server::device::probe_udp(&probe) {
        Ok(_) => true,
        Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => {
            skip(test, &error.to_string());
            false
        }
        Err(error) => panic!("{test}: a probe of lo failed: {error}"),
    }
}
