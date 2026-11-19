//! The certificate that the server makes, through the preflight, the commit, the renewal task and
//! the health, with real handshakes that verify it as their root.
//!
//! The floor of the gates is 30 days before the start of the run, so a certificate from the floor
//! is valid at the time of the handshake, whenever the tests run (review SR-X-105). A process that
//! another test forks holds every open file of this one until its exec, the lock of a store among
//! them, so the try of a commit can find the flock held for that moment: a revision that a test
//! expects to serve at its commit is followed by a run of the task where its generation waits
//! (review SR-A-106). A test that checks that a commit does not wait sets the bound of a wait past
//! [`AT_MOST`], so a commit that waited would miss its deadline (review SR-A-105).

use std::net::SocketAddr;
use std::sync::mpsc;
use std::time::UNIX_EPOCH;

use sha2::{Digest as _, Sha256};

use super::*;
use crate::listeners::tests::free_address;
use crate::self_signed::Step;
use crate::self_signed::tests::{Fault, listing, listing_of, pointer_text};
use pipeline::DnsService;

/// How long a test waits for another thread or a handshake at most.
const AT_MOST: Duration = Duration::from_secs(10);
const DAY: u64 = 24 * 60 * 60;

/// The floor of the gates of these tests: 30 days before the start of the run, in whole seconds.
fn floor() -> SystemTime {
    static FLOOR: OnceLock<SystemTime> = OnceLock::new();
    *FLOOR.get_or_init(|| {
        let now = make::seconds(SystemTime::now());
        let floor = u64::try_from(now).unwrap() - 30 * DAY;
        UNIX_EPOCH + Duration::from_secs(floor)
    })
}

/// Set the bound of a wait for the flock past [`AT_MOST`].
fn long_bound(node: &Node) {
    *node.listeners.self_signed.bound.lock().unwrap() = 6 * AT_MOST;
}

/// A gate of a long window that does not trust the clock, and one that a time client set.
fn untrusted() -> Arc<tadoru_core::ClockGate> {
    Arc::new(tadoru_core::ClockGate::new(
        floor(),
        Instant::now(),
        Duration::from_secs(DAY),
    ))
}

fn trusted() -> Arc<tadoru_core::ClockGate> {
    let gate = untrusted();
    gate.witness();
    gate
}

struct Node {
    listeners: Arc<Listeners>,
    service: DnsService,
    _stopping: tokio::sync::mpsc::UnboundedReceiver<String>,
}

fn node(root: &std::path::Path, gate: &Arc<tadoru_core::ClockGate>) -> Node {
    let (listeners, stopping) = Listeners::new(
        1232,
        tokio::runtime::Handle::current(),
        std::env::temp_dir(),
        crate::secrets::SecretBook::unset(),
    );
    listeners.serve_self_signed(root, Arc::clone(gate));
    *listeners.self_signed.bound.lock().unwrap() = Duration::from_millis(300);
    Node {
        listeners,
        service: DnsService::new(),
        _stopping: stopping,
    }
}

/// A revision with a plain address, these TLS addresses and the source on, and `more`. No file
/// turns the source on before task 18.6, so the node names two PEM files that nothing reads, and
/// the hook of `config` makes the certificate that the server makes its one source.
fn signed(revision: u64, plain: SocketAddr, tls: &[SocketAddr], more: &str) -> config::Snapshot {
    let tls = tls
        .iter()
        .map(|address| format!("\"{address}\""))
        .collect::<Vec<_>>()
        .join(", ");
    let text = format!(
        "listen = [\"{plain}\"]\ntls_listen = [{tls}]\n\
         tls_certificate_file = \"/nowhere/chain.pem\"\n\
         tls_private_key_file = \"/nowhere/key.pem\"\n{more}"
    );
    snapshot_of(revision, node_of(&text).self_signed_for_tests())
}

fn node_of(text: &str) -> config::Node {
    let raw: config::raw::Node =
        toml::from_str(&format!("udp_workers = 1\nmetrics_listen = \"\"\n{text}")).unwrap();
    config::Node::validate(raw, std::path::Path::new("node.toml")).unwrap()
}

fn snapshot(revision: u64, text: &str) -> config::Snapshot {
    snapshot_of(revision, node_of(text))
}

fn snapshot_of(revision: u64, node: config::Node) -> config::Snapshot {
    config::Snapshot::new(
        revision,
        node,
        config::Server::default(),
        config::Blocking::default(),
        config::clients::Checked::default(),
        std::collections::BTreeMap::new(),
        Arc::default(),
    )
}

impl Node {
    /// The two halves of the preflight.
    fn prepare(&self, snapshot: &config::Snapshot) -> Result<(), String> {
        let built = self.listeners.certificate_for(snapshot)?;
        self.listeners.bind_checked(snapshot, built)
    }

    /// The preflight and the commit of `snapshot`, and a run of the task where the try of the
    /// commit met the flock held by a forked process of another test.
    fn revision(&self, snapshot: &config::Snapshot) -> Result<(), String> {
        self.prepare(snapshot)?;
        self.listeners.commit(snapshot, &self.service);
        if self.listeners.slots().deferred.is_some() {
            let live = config::Live::new(snapshot.clone());
            self.renew(&live, SystemTime::now());
        }
        Ok(())
    }

    fn store(&self) -> Store {
        self.listeners.self_signed.store().unwrap()
    }

    fn serving(&self) -> Arc<Generation> {
        self.store().serving().unwrap()
    }

    fn report(&self) -> tadoru_core::CertificateReport {
        let report = self.listeners.certificate_report().load_full();
        assert_eq!(report.len(), 1, "{report:?}");
        report[0].clone()
    }

    fn renew(&self, live: &config::Live, wall: SystemTime) {
        self.listeners.renew_self_signed(live, wall, Instant::now());
    }
}

/// The leaf that a DNS query over TLS to `address` meets, from a client that verifies it against
/// `root` alone, for the server name `name`: a DNS name or an address. `None` where the handshake
/// or the query fails, as for another certificate or a name that it does not hold.
async fn leaf_at(
    address: SocketAddr,
    root: &rustls::pki_types::CertificateDer<'static>,
    name: &str,
) -> Option<rustls::pki_types::CertificateDer<'static>> {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(root.clone()).unwrap();
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
    let name = rustls::pki_types::ServerName::try_from(name.to_owned()).unwrap();
    let asked = async {
        let socket = tokio::net::TcpStream::connect(address).await.ok()?;
        let mut stream = connector.connect(name, socket).await.ok()?;
        let mut query = vec![0x33, 0x44, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        query.extend_from_slice(b"\x07example\x04test\x00\x00\x01\x00\x01");
        server::tcp::write_message(&mut stream, &query).await.ok()?;
        let answer = server::tcp::read_message(&mut stream).await.ok()?;
        (answer.get(..2) == Some(&[0x33, 0x44][..])).then_some(())?;
        Some(
            stream
                .get_ref()
                .1
                .peer_certificates()?
                .first()?
                .clone()
                .into_owned(),
        )
    };
    tokio::time::timeout(AT_MOST, asked).await.ok().flatten()
}

/// The leaf that serves at `address` by the name `localhost`, verified against `generation`.
async fn serves(address: SocketAddr, generation: &Generation) -> bool {
    let leaf = generation.loaded.leaf();
    leaf_at(address, &leaf, "localhost").await == Some(leaf)
}

fn parsed(generation: &Generation) -> (i64, i64, Vec<u8>, bool) {
    let der = generation.loaded.leaf();
    let (_, leaf) = x509_parser::parse_x509_certificate(&der).unwrap();
    let floor_mark = leaf
        .subject()
        .iter_organizational_unit()
        .any(|unit| unit.as_str() == Ok(acme::der::FLOOR_MARK));
    (
        leaf.validity().not_before.timestamp(),
        leaf.validity().not_after.timestamp(),
        leaf.public_key().raw.to_vec(),
        floor_mark,
    )
}

fn seconds_of(time: SystemTime) -> i64 {
    make::seconds(time)
}

/// Run `work` on its own thread, and give its result within [`AT_MOST`].
fn within<T: Send + 'static>(work: impl FnOnce() -> T + Send + 'static) -> T {
    let (sent, got) = mpsc::channel();
    std::thread::spawn(move || {
        let _ = sent.send(work());
    });
    got.recv_timeout(AT_MOST)
        .expect("the work ends within its deadline")
}

/// A shared hold of the lock of the store, as a backup takes it. A process that another test
/// forks holds every open file of this one until its exec, so a try can meet a lock that the store
/// already gave back, and the hold tries again within its deadline.
fn backup_hold(root: &std::path::Path) -> std::fs::File {
    let file = std::fs::File::open(root.join("pki/self-signed/lock")).unwrap();
    let deadline = Instant::now() + AT_MOST;
    while let Err(error) =
        rustix::fs::flock(&file, rustix::fs::FlockOperation::NonBlockingLockShared)
    {
        assert!(Instant::now() < deadline, "no shared hold: {error}");
        std::thread::sleep(Duration::from_millis(5));
    }
    file
}

/// The leaf that the slots serve, which every TLS listener reads at its next handshake. For a
/// leaf whose dates start after the clock of the run, which no client takes now.
fn served_leaf(node: &Node) -> Option<rustls::pki_types::CertificateDer<'static>> {
    let slots = node.listeners.slots();
    Some(slots.served.as_ref()?.current.as_ref()?.leaf.clone())
}

/// Pause the next renewal of the task after its write: the first receiver hears it, and a send
/// lets it go on.
fn pause_after_write(node: &Node) -> (mpsc::Receiver<()>, mpsc::Sender<()>) {
    let (reached, told) = mpsc::channel();
    let (release, held) = mpsc::channel::<()>();
    *node.listeners.self_signed.after_write.lock().unwrap() = Some(Box::new(move || {
        let _ = reached.send(());
        let _ = held.recv_timeout(AT_MOST);
    }));
    (told, release)
}

fn first_line(root: &std::path::Path) -> String {
    pointer_text(root)
        .unwrap()
        .lines()
        .next()
        .unwrap()
        .to_owned()
}

/// A first start with a clock that the gate does not trust serves a certificate from the floor,
/// with its mark, and its fingerprints are those of the leaf of the handshake and of its key. Once
/// the gate trusts the clock, a run of the task makes it again with the dates of the clock, the
/// same key and no mark, and a later run makes no other (ADR-344 point 3, review SR-P-003). Break:
/// the wall clock in `Dates::at`, no `Clock` reason, or a reason that comes back.
#[tokio::test]
async fn a_first_start_serves_the_floor_and_then_the_clock() {
    let root = tempfile::tempdir().unwrap();
    let gate = untrusted();
    let node = node(root.path(), &gate);
    let (plain, tls) = (free_address(), free_address());
    let first = signed(1, plain, &[tls], "");
    node.revision(&first).unwrap();
    let live = config::Live::new(first);
    let floor_generation = node.serving();
    let (not_before, _, key, marked) = parsed(&floor_generation);
    assert_eq!(not_before, seconds_of(floor()));
    assert!(
        marked,
        "the subject says that the dates are those of the floor"
    );
    assert!(serves(tls, &floor_generation).await);
    let report = node.report();
    let fingerprints = report.fingerprints.unwrap();
    let leaf = floor_generation.loaded.leaf();
    let (_, parsed_leaf) = x509_parser::parse_x509_certificate(&leaf).unwrap();
    assert_eq!(
        fingerprints.certificate,
        <[u8; 32]>::from(Sha256::digest(&leaf))
    );
    assert_eq!(
        fingerprints.public_key,
        <[u8; 32]>::from(Sha256::digest(parsed_leaf.public_key().raw))
    );
    assert_eq!(report.origin, tadoru_core::CertificateOrigin::SelfSigned);
    assert_eq!(report.problem, None);

    let wall = floor() + Duration::from_secs(10 * DAY);
    node.renew(&live, wall);
    assert_eq!(
        node.serving().serial,
        floor_generation.serial,
        "the clock is not trusted yet"
    );
    gate.witness();
    node.renew(&live, wall);
    let clock_generation = node.serving();
    assert_ne!(clock_generation.serial, floor_generation.serial);
    let (not_before, not_after, clock_key, marked) = parsed(&clock_generation);
    assert_eq!(not_before, seconds_of(wall));
    assert_eq!(not_after - not_before, i64::try_from(397 * DAY).unwrap());
    assert_eq!(clock_key, key, "the key stays");
    assert!(!marked);
    assert_eq!(
        pointer_text(root.path()).unwrap(),
        format!("{}\n{}\n", clock_generation.serial, floor_generation.serial)
    );
    assert!(serves(tls, &clock_generation).await);
    node.renew(&live, wall);
    node.renew(&live, wall + Duration::from_secs(DAY));
    assert_eq!(
        node.serving().serial,
        clock_generation.serial,
        "the reason does not come back"
    );
}

/// A revision with new names serves a new certificate at its commit, before any run of the task,
/// with the same key. A client verifies it by its DNS name, by `127.0.0.1` and by `::1`, and
/// refuses it for a name that it does not hold (review SR-P-009). Break: `Keep` whatever the
/// names, or the addresses left out of the certificate.
#[tokio::test]
async fn a_revision_with_new_names_serves_them_at_its_commit() {
    let root = tempfile::tempdir().unwrap();
    let node = node(root.path(), &trusted());
    let (plain, tls) = (free_address(), free_address());
    node.revision(&signed(1, plain, &[tls], "")).unwrap();
    let before = node.serving();
    let six = SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, free_address().port()));
    node.revision(&signed(
        2,
        plain,
        &[tls, six],
        "tls_server_name = \"dns.example.net\"\n",
    ))
    .unwrap();
    let after = node.serving();
    assert_ne!(after.serial, before.serial);
    assert_eq!(parsed(&after).2, parsed(&before).2, "the key stays");
    let leaf = after.loaded.leaf();
    for (address, name) in [
        (tls, "dns.example.net"),
        (tls, "localhost"),
        (tls, "127.0.0.1"),
        (six, "::1"),
    ] {
        assert_eq!(
            leaf_at(address, &leaf, name).await,
            Some(leaf.clone()),
            "{name}"
        );
    }
    assert_eq!(leaf_at(tls, &leaf, "wrong.example").await, None);
}

/// A restart serves the same certificate, and the same fingerprints. Break: a new certificate
/// where `current` exists.
#[tokio::test]
async fn a_restart_serves_the_same_certificate() {
    let root = tempfile::tempdir().unwrap();
    let (plain, tls) = (free_address(), free_address());
    let (serial, fingerprints) = {
        let node = node(root.path(), &trusted());
        node.revision(&signed(1, plain, &[tls], "")).unwrap();
        (node.serving().serial.clone(), node.report().fingerprints)
    };
    let node = node(root.path(), &trusted());
    let (plain, tls) = (free_address(), free_address());
    node.revision(&signed(1, plain, &[tls], "")).unwrap();
    assert_eq!(node.serving().serial, serial);
    assert_eq!(node.report().fingerprints, fingerprints);
    assert!(serves(tls, &node.serving()).await);
}

/// A renewal comes 30 days before the end and not 31, and keeps the public key. Break: a new key
/// in `make`, or the margin off by a day.
#[tokio::test]
async fn a_renewal_30_days_before_the_end_keeps_the_key() {
    let root = tempfile::tempdir().unwrap();
    let node = node(root.path(), &trusted());
    let (plain, tls) = (free_address(), free_address());
    let first = signed(1, plain, &[tls], "");
    node.revision(&first).unwrap();
    let live = config::Live::new(first);
    let old = node.serving();
    let (_, not_after, key, _) = parsed(&old);
    let end = UNIX_EPOCH + Duration::from_secs(u64::try_from(not_after).unwrap());
    node.renew(&live, end - Duration::from_secs(31 * DAY));
    assert_eq!(node.serving().serial, old.serial);
    node.renew(&live, end - Duration::from_secs(29 * DAY));
    let new = node.serving();
    assert_ne!(new.serial, old.serial);
    assert_eq!(parsed(&new).2, key);
    assert_eq!(served_leaf(&node), Some(new.loaded.leaf()));
}

/// With a clock that the gate does not trust, a certificate from the floor near its end is not
/// made again with the same dates, at any run: the health says why, and reads `expired` once it
/// ended (review SR-P-004). Break: `End` with no check that the end moves.
#[tokio::test]
async fn a_renewal_that_cannot_end_later_waits_for_the_clock() {
    let root = tempfile::tempdir().unwrap();
    let node = node(root.path(), &untrusted());
    let (plain, tls) = (free_address(), free_address());
    let first = signed(1, plain, &[tls], "");
    node.revision(&first).unwrap();
    let live = config::Live::new(first);
    let serial = node.serving().serial.clone();
    let late = floor() + Duration::from_secs(380 * DAY);
    for _ in 0..3 {
        node.renew(&live, late);
        assert_eq!(node.serving().serial, serial);
    }
    let report = node.report();
    assert!(
        report
            .problem
            .as_deref()
            .unwrap()
            .contains("until the clock is trusted"),
        "{report:?}"
    );
    assert_eq!(
        report.state(late),
        tadoru_core::CertificateState::RenewalFailing
    );
    let ended = floor() + Duration::from_secs(400 * DAY);
    node.renew(&live, ended);
    assert_eq!(node.serving().serial, serial);
    assert_eq!(
        node.report().state(ended),
        tadoru_core::CertificateState::Expired
    );
    assert_eq!(
        listing(root.path())
            .iter()
            .filter(|entry| entry.ends_with('/'))
            .count(),
        1
    );
}

/// The rename of `current` in the commit of a revision runs under the slots of the listeners
/// (review SS-P-007). Where the try of a commit met the flock that a forked process of another
/// test held for a moment, its generation waits and it writes no `current`: the next revision,
/// with other names, tries again, up to five times. Break: a commit of the store outside
/// `publish`.
#[tokio::test]
async fn the_commit_renames_current_under_the_slots() {
    let root = tempfile::tempdir().unwrap();
    let node = Arc::new(node(root.path(), &trusted()));
    let (plain, tls) = (free_address(), free_address());
    node.revision(&signed(1, plain, &[tls], "")).unwrap();
    for revision in 2..7 {
        let name = format!("tls_server_name = \"n{revision}.example.net\"\n");
        let next = signed(revision, plain, &[tls], &name);
        node.prepare(&next).unwrap();
        let (reached, release) = node.store().faults().pause(Step::StagePointer);
        let committed = {
            let node = Arc::clone(&node);
            std::thread::spawn(move || node.listeners.commit(&next, &node.service))
        };
        let deadline = Instant::now() + AT_MOST;
        loop {
            if reached.try_recv().is_ok() {
                assert!(
                    matches!(
                        node.listeners.certificate.try_lock(),
                        Err(std::sync::TryLockError::WouldBlock)
                    ),
                    "the slots are held across the rename"
                );
                release.send(()).unwrap();
                within(move || committed.join().unwrap());
                assert!(serves(tls, &node.serving()).await);
                return;
            }
            if committed.is_finished() {
                committed.join().unwrap();
                assert!(
                    node.listeners.slots().deferred.is_some(),
                    "a commit that wrote no current left its generation waiting"
                );
                break;
            }
            assert!(
                Instant::now() < deadline,
                "the commit ends within its deadline"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
    }
    panic!("no commit of five took the flock");
}

/// A renewal of the task made under the names of revision 1 waits after its write, holding the
/// flock. Revision 2, whose bind half wrote first, commits meanwhile: its try finds the flock held,
/// so its generation waits, and the source generation moves. The renewal goes on, and the slots
/// refuse it. The next run commits the generation of revision 2 (review SR-P-005). Break: no
/// check of the source generation in the task, or a commit that waits for the flock.
#[tokio::test]
async fn a_renewal_of_old_names_loses_to_a_revision_that_waited() {
    let root = tempfile::tempdir().unwrap();
    let node = Arc::new(node(root.path(), &trusted()));
    let (plain, tls) = (free_address(), free_address());
    let first = signed(1, plain, &[tls], "");
    node.revision(&first).unwrap();
    let live = Arc::new(config::Live::new(first));
    let old = node.serving();
    let second = signed(2, plain, &[tls], "tls_server_name = \"dns.example.net\"\n");
    node.prepare(&second).unwrap();
    let (reached, release) = pause_after_write(&node);
    let end = UNIX_EPOCH + Duration::from_secs(u64::try_from(parsed(&old).1).unwrap());
    let renewal = {
        let (node, live) = (Arc::clone(&node), Arc::clone(&live));
        std::thread::spawn(move || node.renew(&live, end - Duration::from_secs(DAY)))
    };
    reached.recv_timeout(AT_MOST).expect("the renewal writes");
    long_bound(&node);
    within({
        let node = Arc::clone(&node);
        let second = second.clone();
        move || node.listeners.commit(&second, &node.service)
    });
    live.publish(second);
    assert!(
        node.listeners.slots().deferred.is_some(),
        "the generation of revision 2 waits"
    );
    assert!(node.report().problem.unwrap().contains("busy"));
    assert!(
        serves(tls, &old).await,
        "the old certificate serves meanwhile"
    );
    release.send(()).unwrap();
    within(move || renewal.join().unwrap());
    assert_eq!(
        first_line(root.path()),
        old.serial.as_str(),
        "the renewal was refused"
    );
    node.renew(&live, SystemTime::now());
    let new = node.serving();
    assert_ne!(new.serial, old.serial);
    assert_eq!(first_line(root.path()), new.serial.as_str());
    assert!(node.listeners.slots().deferred.is_none());
    assert_eq!(node.report().problem, None);
    let leaf = new.loaded.leaf();
    assert_eq!(leaf_at(tls, &leaf, "dns.example.net").await, Some(leaf));
}

/// A renewal waits after its write while the source goes off and comes back with the same names:
/// no newer stamp hides it, and the source generation alone refuses it (review SR-P-005). Break:
/// no check of the source generation in the task.
#[tokio::test]
async fn a_source_that_goes_and_returns_refuses_an_old_renewal() {
    let root = tempfile::tempdir().unwrap();
    let node = Arc::new(node(root.path(), &trusted()));
    let (plain, tls) = (free_address(), free_address());
    let first = signed(1, plain, &[tls], "");
    node.revision(&first).unwrap();
    let live = Arc::new(config::Live::new(first));
    let old = node.serving();
    let (reached, release) = pause_after_write(&node);
    let end = UNIX_EPOCH + Duration::from_secs(u64::try_from(parsed(&old).1).unwrap());
    let renewal = {
        let (node, live) = (Arc::clone(&node), Arc::clone(&live));
        std::thread::spawn(move || node.renew(&live, end - Duration::from_secs(DAY)))
    };
    reached.recv_timeout(AT_MOST).expect("the renewal writes");
    node.revision(&snapshot(2, &format!("listen = [\"{plain}\"]\n")))
        .unwrap();
    // Another port of the same address, whose names are the same, because the port that revision
    // 2 stopped can still be held for a moment.
    let again = free_address();
    node.revision(&signed(3, plain, &[again], "")).unwrap();
    release.send(()).unwrap();
    within(move || renewal.join().unwrap());
    assert_eq!(node.serving().serial, old.serial);
    assert_eq!(first_line(root.path()), old.serial.as_str());
    assert!(serves(again, &old).await);
}

/// A preflight that keeps the generation that serves, then a renewal of the task between that
/// preflight and its commit: the commit serves the renewed one, which `current` names, and never
/// the older one that it read (review SR-P-001). Break: install the prepared `Keep` with no check
/// against the store.
#[tokio::test]
async fn a_kept_certificate_never_rolls_back_a_renewal() {
    let root = tempfile::tempdir().unwrap();
    let node = node(root.path(), &trusted());
    let (plain, tls) = (free_address(), free_address());
    let first = signed(1, plain, &[tls], "");
    node.revision(&first).unwrap();
    let live = config::Live::new(first);
    let old = node.serving();
    let second = signed(2, plain, &[tls], "");
    node.prepare(&second).unwrap();
    let end = UNIX_EPOCH + Duration::from_secs(u64::try_from(parsed(&old).1).unwrap());
    node.renew(&live, end - Duration::from_secs(DAY));
    let renewed = node.serving();
    assert_ne!(renewed.serial, old.serial);
    node.listeners.commit(&second, &node.service);
    assert_eq!(served_leaf(&node), Some(renewed.loaded.leaf()));
    assert_eq!(first_line(root.path()), renewed.serial.as_str());
}

/// With the lock held shared, as a backup holds it: the bind half of a revision with new names
/// waits within its bound and is refused, and the slots stay free meanwhile; a commit whose
/// generation was written before the hold returns at once and the old certificate serves; a
/// dropped candidate returns at once. After the hold, a run of the task commits what waits and
/// sweeps the rest (reviews BL-P-003 and BL-A-001). Break: a blocking flock in the commit, or
/// work on the tree in the drop of a pending generation.
#[tokio::test]
async fn a_backup_hold_holds_no_lock_of_the_listeners() {
    let root = tempfile::tempdir().unwrap();
    let node = Arc::new(node(root.path(), &trusted()));
    let (plain, tls) = (free_address(), free_address());
    let first = signed(1, plain, &[tls], "");
    node.revision(&first).unwrap();
    let live = config::Live::new(first);
    let old = node.serving();

    let hold = backup_hold(root.path());
    let locked = node.store().faults().tell_locked();
    let waiting = {
        let node = Arc::clone(&node);
        std::thread::spawn(move || {
            node.prepare(&signed(
                2,
                plain,
                &[tls],
                "tls_server_name = \"a.example.net\"\n",
            ))
        })
    };
    locked
        .recv_timeout(AT_MOST)
        .expect("the bind half finds the flock held");
    let generation = within({
        let node = Arc::clone(&node);
        move || node.listeners.source_generation()
    });
    assert!(generation > 0, "the slots answer while the bind half waits");
    let refused = within(move || waiting.join().unwrap()).unwrap_err();
    assert!(refused.contains("busy"), "{refused}");
    drop(hold);

    let third = signed(3, plain, &[tls], "tls_server_name = \"b.example.net\"\n");
    node.prepare(&third).unwrap();
    let hold = backup_hold(root.path());
    long_bound(&node);
    within({
        let node = Arc::clone(&node);
        move || node.listeners.commit(&third, &node.service)
    });
    assert!(serves(tls, &old).await);
    let report = node.report();
    assert_eq!(
        report.state(SystemTime::now()),
        tadoru_core::CertificateState::RenewalFailing
    );
    drop(hold);

    let fourth = signed(4, plain, &[tls], "tls_server_name = \"c.example.net\"\n");
    node.prepare(&fourth).unwrap();
    let directories = |root: &std::path::Path| {
        listing(root)
            .into_iter()
            .filter(|entry| entry.ends_with('/'))
            .count()
    };
    assert_eq!(
        directories(root.path()),
        3,
        "the old one, and those of revisions 3 and 4"
    );
    let hold = backup_hold(root.path());
    within({
        let node = Arc::clone(&node);
        move || node.listeners.forget_prepared()
    });
    assert_eq!(directories(root.path()), 3, "the drop removes nothing");
    drop(hold);

    live.publish(signed(
        3,
        plain,
        &[tls],
        "tls_server_name = \"b.example.net\"\n",
    ));
    node.renew(&live, SystemTime::now());
    let new = node.serving();
    assert_ne!(new.serial, old.serial);
    assert_eq!(
        directories(root.path()),
        2,
        "the generation of revision 4 went at the sweep"
    );
    let leaf = new.loaded.leaf();
    assert_eq!(leaf_at(tls, &leaf, "b.example.net").await, Some(leaf));
    assert_eq!(node.report().problem, None);
}

/// A second revision that waits takes the place of the first, and a revision of another source
/// drops what waits (review SR-P-008). Break: keep the first, or keep a generation that waits
/// past a change of source.
#[tokio::test]
async fn a_newer_revision_or_another_source_drops_what_waits() {
    let root = tempfile::tempdir().unwrap();
    let node = node(root.path(), &trusted());
    let (plain, tls) = (free_address(), free_address());
    let first = signed(1, plain, &[tls], "");
    node.revision(&first).unwrap();
    let live = config::Live::new(first);
    let waits = |revision: u64, name: &str| {
        let snapshot = signed(
            revision,
            plain,
            &[tls],
            &format!("tls_server_name = \"{name}\"\n"),
        );
        node.prepare(&snapshot).unwrap();
        let hold = backup_hold(root.path());
        node.listeners.commit(&snapshot, &node.service);
        drop(hold);
        let serial = node
            .listeners
            .slots()
            .deferred
            .as_ref()
            .unwrap()
            .prepared
            .serial
            .clone();
        (snapshot, serial)
    };
    let (_, second) = waits(2, "a.example.net");
    let (third_snapshot, third) = waits(3, "b.example.net");
    assert_ne!(second, third);
    live.publish(third_snapshot);
    node.renew(&live, SystemTime::now());
    assert_eq!(node.serving().serial, third);
    let (_, fourth) = waits(4, "c.example.net");
    node.revision(&snapshot(5, &format!("listen = [\"{plain}\"]\n")))
        .unwrap();
    assert!(node.listeners.slots().deferred.is_none());
    assert_ne!(node.serving().serial, fourth);
}

/// A rename of `current` that fails keeps the old certificate serving, and the task commits the
/// new one once it works. A commit whose old `current` cannot be put back either is unresolved:
/// the certificate of the durable `current` keeps serving, the next revision that needs a new
/// generation is refused, and once the faults end a run of the task puts `current` back and
/// commits what waits. Break: install the new pair before the store answers.
#[tokio::test]
async fn a_failed_rename_keeps_the_old_certificate_serving() {
    let root = tempfile::tempdir().unwrap();
    let node = node(root.path(), &trusted());
    let (plain, tls) = (free_address(), free_address());
    node.revision(&signed(1, plain, &[tls], "")).unwrap();
    let old = node.serving();
    let second = signed(2, plain, &[tls], "tls_server_name = \"a.example.net\"\n");
    node.prepare(&second).unwrap();
    let faults = || node.store();
    faults().faults().strike(Step::Rename, Fault::Fail, Some(1));
    node.listeners.commit(&second, &node.service);
    assert_eq!(node.serving().serial, old.serial);
    assert!(serves(tls, &old).await);
    assert!(
        node.report()
            .problem
            .unwrap()
            .contains("did not become current")
    );
    let live = config::Live::new(second);
    node.renew(&live, SystemTime::now());
    let new = node.serving();
    assert_ne!(new.serial, old.serial);
    assert!(serves(tls, &new).await);

    let third = signed(3, plain, &[tls], "tls_server_name = \"b.example.net\"\n");
    node.prepare(&third).unwrap();
    faults()
        .faults()
        .strike(Step::Rename, Fault::FailAfter, Some(1));
    faults().faults().strike(Step::Look, Fault::Fail, None);
    faults()
        .faults()
        .strike(Step::SyncRename, Fault::Fail, None);
    node.listeners.commit(&third, &node.service);
    assert_eq!(node.serving().serial, new.serial);
    assert!(serves(tls, &new).await);
    assert!(
        node.report()
            .problem
            .unwrap()
            .contains("cannot put the old current back"),
        "unresolved"
    );
    let fourth = signed(4, plain, &[tls], "tls_server_name = \"c.example.net\"\n");
    assert!(
        node.prepare(&fourth)
            .unwrap_err()
            .contains("cannot be stored")
    );
    faults().faults().clear();
    live.publish(third);
    node.renew(&live, SystemTime::now());
    let last = node.serving();
    assert_ne!(last.serial, new.serial);
    assert_eq!(first_line(root.path()), last.serial.as_str());
    assert!(serves(tls, &last).await);
}

/// The check half, which a dry run runs alone, opens no store and writes nothing: on a fresh
/// state root, and beside a store that serves, for a revision with new names. Break: make or
/// write the generation in the check half.
#[tokio::test]
async fn a_dry_run_leaves_the_store_as_it_was() {
    let root = tempfile::tempdir().unwrap();
    let node = node(root.path(), &trusted());
    let (plain, tls) = (free_address(), free_address());
    node.listeners
        .certificate_for(&signed(1, plain, &[tls], ""))
        .unwrap();
    assert!(!root.path().join("pki").exists());
    assert!(node.listeners.self_signed.store().is_none());
    node.revision(&signed(1, plain, &[tls], "")).unwrap();
    let before = listing_of(root.path());
    node.listeners
        .certificate_for(&signed(
            2,
            plain,
            &[tls],
            "tls_server_name = \"a.example.net\"\n",
        ))
        .unwrap();
    assert_eq!(listing_of(root.path()), before);
}

/// The commit of a revision that leaves its generation waiting wakes the task before the snapshot
/// of the revision is in place. A run at that moment, with `live` still at the revision before,
/// decides by the slots, which the commit moved: it commits what waits (review SR-X-101). The test
/// makes that moment by publishing nothing, with no thread and no timing. Break: decide by the
/// source of the snapshot of `live`, which then drops what waits for a source that looks over.
#[tokio::test]
async fn a_run_before_the_swap_commits_what_waits() {
    let root = tempfile::tempdir().unwrap();
    let node = node(root.path(), &trusted());
    let (plain, tls) = (free_address(), free_address());
    let first = signed(1, plain, &[tls], "");
    node.revision(&first).unwrap();
    let live = config::Live::new(first);
    let old = node.serving();
    let second = signed(2, plain, &[tls], "tls_server_name = \"dns.example.net\"\n");
    node.prepare(&second).unwrap();
    let hold = backup_hold(root.path());
    node.listeners.commit(&second, &node.service);
    drop(hold);
    let waiting = node
        .listeners
        .slots()
        .deferred
        .as_ref()
        .expect("it waits")
        .prepared
        .serial
        .clone();
    assert_eq!(
        live.revision(),
        1,
        "the snapshot of revision 2 is not in place"
    );
    node.renew(&live, SystemTime::now());
    let new = node.serving();
    assert_ne!(new.serial, old.serial);
    assert_eq!(new.serial, waiting, "what waited serves, not a new one");
    assert_eq!(served_leaf(&node), Some(new.loaded.leaf()));
    assert!(node.listeners.slots().deferred.is_none());
    assert_eq!(node.report().problem, None);
}

/// A run of the task whose commit stalls on the disk holds the slots, as ADR-344 point 4 chose:
/// a revision published through `publish_after` with the commit of the listeners waits for the
/// slots, and commits once the write of the task ends. Meanwhile and after, what serves is what
/// the store names (decision 823, review SR-Z-001). Break: a commit of the task that leaves the
/// slots before its write ends, which the check of the slots at the pause catches.
#[tokio::test]
async fn a_stalled_commit_of_the_task_delays_a_revision_until_its_write_ends() {
    let root = tempfile::tempdir().unwrap();
    let node = Arc::new(node(root.path(), &trusted()));
    let (plain, tls) = (free_address(), free_address());
    let first = signed(1, plain, &[tls], "");
    node.revision(&first).unwrap();
    let live = Arc::new(config::Live::new(first));
    let name = "tls_server_name = \"dns.example.net\"\n";
    let second = signed(2, plain, &[tls], name);
    node.prepare(&second).unwrap();
    let hold = backup_hold(root.path());
    node.listeners.commit(&second, &node.service);
    drop(hold);
    live.publish(second);
    let third = signed(3, plain, &[tls], name);
    node.prepare(&third).unwrap();
    let (reached, release) = node.store().faults().pause(Step::StagePointer);
    let run = {
        let (node, live) = (Arc::clone(&node), Arc::clone(&live));
        std::thread::spawn(move || node.renew(&live, SystemTime::now()))
    };
    reached
        .recv_timeout(AT_MOST)
        .expect("the commit of the task writes the next current");
    let published = {
        let (node, live) = (Arc::clone(&node), Arc::clone(&live));
        std::thread::spawn(move || {
            live.publish_after(third, |snapshot| {
                node.listeners.commit(snapshot, &node.service);
            });
        })
    };
    assert!(
        matches!(
            node.listeners.certificate.try_lock(),
            Err(std::sync::TryLockError::WouldBlock)
        ),
        "the write of the task holds the slots"
    );
    assert_eq!(live.revision(), 2, "the revision waits for the slots");
    assert!(!published.is_finished());
    release.send(()).unwrap();
    within(move || run.join().unwrap());
    within(move || published.join().unwrap());
    assert_eq!(
        live.revision(),
        3,
        "the revision commits once the write ends"
    );
    // The commit of revision 3 tried the flock as the task gave it back, so its generation
    // serves now or waits for the next run.
    node.renew(&live, SystemTime::now());
    assert!(node.listeners.slots().deferred.is_none());
    assert_eq!(served_leaf(&node), Some(node.serving().loaded.leaf()));
    assert_eq!(node.report().problem, None);
}

/// The open of the store and the hold of its write share one deadline: an open that waits most
/// of the bound for a backup leaves the write the rest, so the bind half refuses within about one
/// bound in all, never two (review SR-Z-002). The hooks hold the flock across the open and again
/// before the write. Break: a fresh bound for the write, which then waits about two bounds.
#[tokio::test]
async fn the_open_and_the_write_share_one_deadline() {
    let root = tempfile::tempdir().unwrap();
    let (plain, tls) = (free_address(), free_address());
    {
        let first = node(root.path(), &trusted());
        first.revision(&signed(1, plain, &[tls], "")).unwrap();
    }
    let node = Arc::new(node(root.path(), &trusted()));
    let bound = Duration::from_millis(1000);
    *node.listeners.self_signed.bound.lock().unwrap() = bound;
    let faults = crate::self_signed::tests::Faults::default();
    let locked = faults.tell_locked();
    *node.listeners.self_signed.open_faults.lock().unwrap() = Some(faults);
    let held = Arc::new(Mutex::new(Some(backup_hold(root.path()))));
    *node.listeners.self_signed.after_open.lock().unwrap() = Some(Box::new({
        let (held, root) = (Arc::clone(&held), root.path().to_path_buf());
        move || *held.lock().unwrap() = Some(backup_hold(&root))
    }));
    let (plain, tls) = (free_address(), free_address());
    let started = Instant::now();
    let prepared = {
        let node = Arc::clone(&node);
        std::thread::spawn(move || {
            node.prepare(&signed(
                2,
                plain,
                &[tls],
                "tls_server_name = \"a.example.net\"\n",
            ))
        })
    };
    locked
        .recv_timeout(AT_MOST)
        .expect("the open finds the flock held");
    // The open waits 700 ms of its 1000, then takes the store.
    std::thread::sleep(Duration::from_millis(700));
    held.lock().unwrap().take();
    let refused = within(move || prepared.join().unwrap()).unwrap_err();
    let took = started.elapsed();
    assert!(refused.contains("is busy"), "{refused}");
    assert!(took >= Duration::from_millis(700), "{took:?}");
    assert!(
        took < Duration::from_millis(1400),
        "the write waited a bound of its own: {took:?}"
    );
}

/// After a revision moves the source to the PEM files, a run of the task that finds the store
/// busy notes nothing, so the health keeps the report of the files (review SR-Y-002). Break: note
/// the problem of the lock for any source.
#[tokio::test]
async fn a_busy_store_after_a_switch_to_files_leaves_the_report_of_the_files() {
    let root = tempfile::tempdir().unwrap();
    let node = node(root.path(), &trusted());
    let (plain, tls) = (free_address(), free_address());
    node.revision(&signed(1, plain, &[tls], "")).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let (chain, key) = crate::listeners::tests::placed_pair(dir.path(), 0);
    let files = crate::listeners::tests::serving_tls(2, plain, &[tls], &chain, &key);
    node.revision(&files).unwrap();
    let live = config::Live::new(files);
    let hold = backup_hold(root.path());
    node.renew(&live, SystemTime::now());
    drop(hold);
    let report = node.report();
    assert_eq!(
        report.origin,
        tadoru_core::CertificateOrigin::Files,
        "{report:?}"
    );
    assert_eq!(report.problem, None);
    assert_eq!(report.fingerprints, None);
}

/// A call that fails for a moment at the open of the store refuses the revision with the words
/// of a retry, keeps every file of the store, and the next revision opens it and serves (review
/// SR-Y-005). Break: the words of a store that does not read for a failed call.
#[tokio::test]
async fn a_failed_call_at_the_open_keeps_the_store_and_a_retry_serves() {
    let root = tempfile::tempdir().unwrap();
    let (plain, tls) = (free_address(), free_address());
    let serial = {
        let first = node(root.path(), &trusted());
        first.revision(&signed(1, plain, &[tls], "")).unwrap();
        first.serving().serial.clone()
    };
    let before = listing_of(root.path());
    let node = node(root.path(), &trusted());
    let faults = crate::self_signed::tests::Faults::default();
    faults.strike(Step::Read, Fault::Fail, Some(1));
    *node.listeners.self_signed.open_faults.lock().unwrap() = Some(faults);
    let (plain, tls) = (free_address(), free_address());
    let refused = node.prepare(&signed(1, plain, &[tls], "")).unwrap_err();
    assert!(refused.starts_with("tls_self_signed: "), "{refused}");
    assert!(refused.contains("could not be read"), "{refused}");
    assert!(refused.contains("Apply the revision again"), "{refused}");
    assert!(!refused.contains("start again"), "{refused}");
    assert_eq!(
        listing_of(root.path()),
        before,
        "the store keeps every file"
    );
    node.revision(&signed(1, plain, &[tls], "")).unwrap();
    assert_eq!(node.serving().serial, serial);
    assert!(serves(tls, &node.serving()).await);
}

/// Names A serve, a revision with names B waits, and a revision with names A again keeps what
/// serves: what waits goes, and so does its problem (review SR-X-102). Break: keep what waits, or
/// its problem, at a `Keep`.
#[tokio::test]
async fn a_revision_back_to_the_names_that_serve_drops_what_waits() {
    let root = tempfile::tempdir().unwrap();
    let node = node(root.path(), &trusted());
    let (plain, tls) = (free_address(), free_address());
    node.revision(&signed(1, plain, &[tls], "")).unwrap();
    let old = node.serving();
    let second = signed(2, plain, &[tls], "tls_server_name = \"b.example.net\"\n");
    node.prepare(&second).unwrap();
    let hold = backup_hold(root.path());
    node.listeners.commit(&second, &node.service);
    drop(hold);
    assert!(node.listeners.slots().deferred.is_some());
    assert!(node.report().problem.is_some());
    let third = signed(3, plain, &[tls], "");
    node.prepare(&third).unwrap();
    node.listeners.commit(&third, &node.service);
    assert!(node.listeners.slots().deferred.is_none());
    assert_eq!(node.report().problem, None);
    assert_eq!(node.serving().serial, old.serial);
    let live = config::Live::new(third);
    node.renew(&live, SystemTime::now());
    assert_eq!(node.serving().serial, old.serial);
    assert!(serves(tls, &old).await);
}

/// A store that a backup holds at its first open refuses the revision as busy, with no advice to
/// remove the store, and the revision applies once the hold ends (review SR-A-103). Break: the
/// words of a store that does not read for every error of the open.
#[tokio::test]
async fn a_busy_store_at_its_open_is_busy_and_not_damaged() {
    let root = tempfile::tempdir().unwrap();
    let (plain, tls) = (free_address(), free_address());
    {
        let first = node(root.path(), &trusted());
        first.revision(&signed(1, plain, &[tls], "")).unwrap();
    }
    let node = node(root.path(), &trusted());
    let (plain, tls) = (free_address(), free_address());
    let hold = backup_hold(root.path());
    let refused = node.prepare(&signed(1, plain, &[tls], "")).unwrap_err();
    assert!(refused.starts_with("tls_self_signed: "), "{refused}");
    assert!(refused.contains("is busy"), "{refused}");
    assert!(!refused.contains("start again"), "{refused}");
    drop(hold);
    node.revision(&signed(1, plain, &[tls], "")).unwrap();
    assert!(serves(tls, &node.serving()).await);
}
