#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use pipeline::DnsService;
use rustls::pki_types::CertificateDer;

use super::*;
use crate::certificates::tests::{fixture, on_open, placed};
use crate::listeners::tests::{free_address, leaf_over_tls, made, serving_tls};

/// A point of [`Listeners::store_certificate`] where a test can hold a store.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Hold {
    /// After the checks of the revision, the source and the slot, before the lock of the book.
    BeforeBook,
    /// At the first write of a store, which runs under the read lock of the book for a PKCS #12
    /// file, once the generation of its password passed.
    InStore,
}

/// What a test runs at a point of a store.
type HoldHook = Box<dyn FnMut(Hold)>;

thread_local! {
    /// The hook of this thread.
    static HELD: std::cell::RefCell<Option<HoldHook>> = const { std::cell::RefCell::new(None) };
}

/// Run the hook of this thread at `at`, which a store on this thread calls.
pub(super) fn held(at: Hold) {
    HELD.with(|hook| {
        if let Some(hook) = hook.borrow_mut().as_mut() {
            hook(at);
        }
    });
}

/// The hook of [`on_hold`], which ends when this drops.
struct OnHold;

impl Drop for OnHold {
    fn drop(&mut self) {
        HELD.with(|hook| hook.borrow_mut().take());
    }
}

/// Run `hook` at each point of a store on this thread, until the guard drops.
fn on_hold(hook: impl FnMut(Hold) + 'static) -> OnHold {
    HELD.with(|slot| *slot.borrow_mut() = Some(Box::new(hook)));
    OnHold
}

/// A set of listeners that serves the files `chain` and `key` over TLS, committed as revision 1.
struct Serving {
    listeners: Arc<Listeners>,
    _stopping: tokio::sync::mpsc::UnboundedReceiver<String>,
    live: Arc<config::Live>,
    service: DnsService,
    plain: SocketAddr,
    tls: SocketAddr,
    chain: PathBuf,
    key: PathBuf,
}

impl Serving {
    fn start(chain: &Path, key: &Path) -> Self {
        let (listeners, stopping) = Listeners::new(
            1232,
            tokio::runtime::Handle::current(),
            std::env::temp_dir(),
            crate::secrets::SecretBook::unset(),
        );
        let plain = free_address();
        let tls = free_address();
        let first = serving_tls(1, plain, &[tls], chain, key);
        preflight(&listeners, &first);
        let service = DnsService::new();
        listeners.commit(&first, &service);
        Self {
            listeners,
            _stopping: stopping,
            live: Arc::new(config::Live::new(first)),
            service,
            plain,
            tls,
            chain: chain.to_owned(),
            key: key.to_owned(),
        }
    }

    /// The same files under revision `revision`.
    fn revision(&self, revision: u64) -> config::Snapshot {
        serving_tls(revision, self.plain, &[self.tls], &self.chain, &self.key)
    }

    /// Put `snapshot` in force, the way the write path does: its commit under the publishing lock.
    fn commit(&self, snapshot: config::Snapshot) {
        self.live.publish_after(snapshot, |snapshot| {
            self.listeners.commit(snapshot, &self.service)
        });
    }

    /// One period of the watch, which a test drives.
    fn period(&self) -> Watched {
        self.listeners.watch_certificate(&self.live, Look::Metadata)
    }

    /// The leaf that the slots hold, which a handshake gets.
    fn leaf(&self) -> Option<CertificateDer<'static>> {
        let slots = self.listeners.slots();
        Some(slots.served.as_ref()?.current.as_ref()?.leaf.clone())
    }
}

/// The preflight of `snapshot`, as `Reload::bind_for` runs it: the read of the files, then the bind.
fn preflight(listeners: &Listeners, snapshot: &config::Snapshot) {
    let built = listeners.certificate_for(snapshot).unwrap();
    listeners.bind_checked(snapshot, built).unwrap();
}

/// Certificates 0 and 1 of [`made`] as `0.crt`, `0.key`, `1.crt` and `1.key` under `dir`, and
/// the links `chain.pem` and `key.pem` to pair 0, as certbot keeps `live/` and `archive/`.
fn linked(dir: &Path) -> (PathBuf, PathBuf) {
    std::fs::create_dir_all(dir).unwrap();
    for which in 0..2 {
        let made = made(which);
        placed(dir, &format!("{which}.crt"), made.chain.as_bytes(), 0o644);
        placed(dir, &format!("{which}.key"), made.key.as_bytes(), 0o600);
    }
    let (chain, key) = (dir.join("chain.pem"), dir.join("key.pem"));
    point(&chain, "0.crt");
    point(&key, "0.key");
    (chain, key)
}

/// Make the link `link` lead to `target`, in one rename, as certbot moves its links.
fn point(link: &Path, target: &str) {
    let moved = link.with_extension("moving");
    std::os::unix::fs::symlink(target, &moved).unwrap();
    std::fs::rename(&moved, link).unwrap();
}

/// Put a new file with `text` at `path`, in one rename. The old file keeps a name, so no new file
/// of the test takes its inode.
fn replace(path: &Path, text: &[u8], mode: u32) {
    let kept = (0..)
        .map(|n| path.with_extension(format!("old{n}")))
        .find(|kept| !kept.exists())
        .unwrap();
    std::fs::hard_link(path, kept).unwrap();
    let name = format!("{}.new", path.file_name().unwrap().to_string_lossy());
    let new = placed(path.parent().unwrap(), &name, text, mode);
    std::fs::rename(new, path).unwrap();
}

/// Wait until `done`, with the clock of the runtime held where it is. Each round yields to the
/// tasks of the runtime and then sleeps on the thread, so a paused clock never runs ahead.
async fn until(mut done: impl FnMut() -> bool) {
    for _ in 0..3000 {
        if done() {
            return;
        }
        tokio::task::yield_now().await;
        std::thread::sleep(Duration::from_millis(10));
    }
    panic!("the watch did not serve within 30 seconds");
}

/// A new file at the path serves at the end of the first period of the task, and not before it.
#[tokio::test(start_paused = true)]
async fn a_new_file_at_the_path_serves_within_one_period() {
    let dir = tempfile::tempdir().unwrap();
    let chain = placed(dir.path(), "chain.pem", made(0).chain.as_bytes(), 0o644);
    let key = placed(dir.path(), "key.pem", made(0).key.as_bytes(), 0o600);
    let serving = Serving::start(&chain, &key);
    let start = tokio::time::Instant::now();
    let task = watch_certificates(
        &tokio::runtime::Handle::current(),
        Arc::clone(&serving.listeners),
        Arc::clone(&serving.live),
    );
    replace(&key, made(1).key.as_bytes(), 0o600);
    replace(&chain, made(1).chain.as_bytes(), 0o644);

    tokio::time::sleep(PERIOD - Duration::from_secs(1)).await;
    for _ in 0..20 {
        tokio::task::yield_now().await;
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(
        serving.leaf(),
        Some(made(0).leaf.clone()),
        "the watch read the files before its period"
    );

    tokio::time::sleep(Duration::from_secs(1)).await;
    until(|| serving.leaf() == Some(made(1).leaf.clone())).await;
    assert!(
        start.elapsed() < PERIOD * 2,
        "the clock ran past the first period"
    );
    task.abort();
}

/// A link moved to a new target is seen at the next period. A link moved during the read leaves
/// the read with the file it opened, and the period after it reads the new target.
#[tokio::test]
async fn a_moved_link_is_seen_and_a_move_during_the_read_is_the_file_that_it_took() {
    let dir = tempfile::tempdir().unwrap();
    let (chain, key) = linked(dir.path());
    let serving = Serving::start(&chain, &key);
    assert_eq!(serving.period(), Watched::Quiet, "nothing moved");

    point(&chain, "1.crt");
    point(&key, "1.key");
    // Once the key of pair 1 opened, certbot moves both links back to pair 0.
    let mut once = Some((chain.clone(), key.clone()));
    let hook = on_open(move |setting| {
        if setting == "tls_private_key_file"
            && let Some((chain, key)) = once.take()
        {
            point(&chain, "0.crt");
            point(&key, "0.key");
        }
    });
    let watched = serving.period();
    drop(hook);
    assert_eq!(watched, Watched::Served, "the moved links were not seen");
    assert_eq!(
        leaf_over_tls(serving.tls).await,
        Some(made(1).leaf.clone()),
        "the read did not serve the files it opened"
    );

    assert_eq!(
        serving.period(),
        Watched::Served,
        "the move during the read was missed"
    );
    assert_eq!(leaf_over_tls(serving.tls).await, Some(made(0).leaf.clone()));
    assert_eq!(serving.period(), Watched::Quiet);
}

/// certbot replaces the key, then the certificate. The period between the two reads a pair that
/// does not match, and warns once. The next period with nothing new warns no more, and the pair
/// serves at the period after the certificate moved.
#[tokio::test]
async fn a_key_and_a_certificate_replaced_one_after_the_other_warn_once() {
    let dir = tempfile::tempdir().unwrap();
    let (chain, key) = linked(dir.path());
    let serving = Serving::start(&chain, &key);

    point(&key, "1.key");
    let Watched::Refused {
        refusal,
        first: true,
    } = serving.period()
    else {
        panic!("a key of another certificate was not refused with a warning");
    };
    assert!(
        refusal.contains("is not the key of the first certificate"),
        "{refusal}"
    );
    assert_eq!(
        serving.period(),
        Watched::Refused {
            refusal: refusal.clone(),
            first: false
        },
        "the same files warned twice, or were not read again"
    );
    let report = serving.listeners.certificate_report().load_full();
    assert_eq!(report[0].problem.as_deref(), Some(refusal.as_str()));
    assert_eq!(leaf_over_tls(serving.tls).await, Some(made(0).leaf.clone()));

    point(&chain, "1.crt");
    assert_eq!(serving.period(), Watched::Served);
    assert_eq!(leaf_over_tls(serving.tls).await, Some(made(1).leaf.clone()));
    assert_eq!(
        serving.listeners.certificate_report().load()[0].problem,
        None
    );
    assert_eq!(serving.period(), Watched::Quiet, "a read stayed pending");
}

/// A revision whose preflight read pair 1, while certbot put pair 0 back before its commit, serves
/// pair 1 at the commit and pair 0 at the next period.
#[tokio::test]
async fn a_revision_whose_preflight_read_old_files_serves_the_new_ones_at_the_next_period() {
    let dir = tempfile::tempdir().unwrap();
    let (chain, key) = linked(dir.path());
    let serving = Serving::start(&chain, &key);

    point(&chain, "1.crt");
    point(&key, "1.key");
    let second = serving.revision(2);
    preflight(&serving.listeners, &second);
    point(&chain, "0.crt");
    point(&key, "0.key");
    assert_eq!(
        serving.period(),
        Watched::Quiet,
        "the files hold what serves"
    );

    serving.commit(second);
    assert_eq!(
        leaf_over_tls(serving.tls).await,
        Some(made(1).leaf.clone()),
        "the commit did not store what its preflight read"
    );
    assert_eq!(
        serving.period(),
        Watched::Served,
        "the commit left no read pending"
    );
    assert_eq!(leaf_over_tls(serving.tls).await, Some(made(0).leaf.clone()));
    assert_eq!(serving.period(), Watched::Quiet);
}

/// A revision whose preflight read what serves keeps what serves at its commit. Where a period
/// stored pair 1 between the preflight and the commit, and the links went back to pair 0, the
/// commit leaves a read pending, and pair 0 serves at the next period.
#[tokio::test]
async fn a_revision_that_kept_newer_files_than_its_preflight_read_reads_them_again() {
    let dir = tempfile::tempdir().unwrap();
    let (chain, key) = linked(dir.path());
    let serving = Serving::start(&chain, &key);

    let second = serving.revision(2);
    preflight(&serving.listeners, &second);
    point(&chain, "1.crt");
    point(&key, "1.key");
    assert_eq!(serving.period(), Watched::Served);
    point(&chain, "0.crt");
    point(&key, "0.key");

    serving.commit(second);
    assert_eq!(serving.leaf(), Some(made(1).leaf.clone()));
    assert_eq!(
        serving.period(),
        Watched::Served,
        "the commit left no read pending"
    );
    assert_eq!(leaf_over_tls(serving.tls).await, Some(made(0).leaf.clone()));
}

/// A new file with the content that serves builds no configuration, so no client pays a full
/// handshake for it. A new content builds one.
#[tokio::test]
async fn a_file_with_the_same_content_builds_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let chain = placed(dir.path(), "chain.pem", made(0).chain.as_bytes(), 0o644);
    let key = placed(dir.path(), "key.pem", made(0).key.as_bytes(), 0o600);
    let serving = Serving::start(&chain, &key);
    let before = serving.listeners.served_configuration().unwrap();

    replace(&chain, made(0).chain.as_bytes(), 0o644);
    replace(&key, made(0).key.as_bytes(), 0o600);
    assert_eq!(serving.period(), Watched::Same);
    assert!(
        Arc::ptr_eq(&before, &serving.listeners.served_configuration().unwrap()),
        "the same content built a new configuration"
    );
    assert_eq!(serving.period(), Watched::Quiet);

    replace(&chain, made(1).chain.as_bytes(), 0o644);
    replace(&key, made(1).key.as_bytes(), 0o600);
    assert_eq!(serving.period(), Watched::Served);
    assert!(!Arc::ptr_eq(
        &before,
        &serving.listeners.served_configuration().unwrap()
    ));
}

/// On a file system that does not move the metadata, the period reads nothing, and the hourly
/// look reads the content and serves it.
#[tokio::test]
async fn the_hourly_look_reads_files_whose_metadata_did_not_move() {
    let dir = tempfile::tempdir().unwrap();
    let chain = placed(dir.path(), "chain.pem", made(0).chain.as_bytes(), 0o644);
    let key = placed(dir.path(), "key.pem", made(0).key.as_bytes(), 0o600);
    let serving = Serving::start(&chain, &key);

    replace(&chain, made(1).chain.as_bytes(), 0o644);
    replace(&key, made(1).key.as_bytes(), 0o600);
    // What such a file system shows: the metadata that the last read saw.
    let files = serving.live.snapshot().node.tls_files().unwrap().clone();
    {
        let mut slots = serving.listeners.slots();
        let current = slots
            .served
            .as_mut()
            .and_then(|served| served.current.as_mut())
            .unwrap();
        current.watch.observed = certificates::Observed::of(&files);
    }

    assert_eq!(serving.period(), Watched::Quiet);
    assert_eq!(
        serving
            .listeners
            .watch_certificate(&serving.live, Look::Content),
        Watched::Served
    );
    assert_eq!(leaf_over_tls(serving.tls).await, Some(made(1).leaf.clone()));
}

/// A revision that names other files with the content that serves builds their certificate. A
/// period that stored what the old files hold between its preflight and its commit does not stay
/// serving under the new files (review CW-C-001).
#[tokio::test]
async fn a_revision_that_names_other_files_serves_what_its_preflight_read_from_them() {
    let dir = tempfile::tempdir().unwrap();
    let (old_chain, old_key) = linked(&dir.path().join("a"));
    let (new_chain, new_key) = linked(&dir.path().join("b"));
    let serving = Serving::start(&old_chain, &old_key);

    let second = serving_tls(2, serving.plain, &[serving.tls], &new_chain, &new_key);
    preflight(&serving.listeners, &second);
    point(&old_chain, "1.crt");
    point(&old_key, "1.key");
    assert_eq!(serving.period(), Watched::Served, "the old files moved");

    serving.commit(second);
    assert_eq!(
        leaf_over_tls(serving.tls).await,
        Some(made(0).leaf.clone()),
        "the new files serve what the old ones held"
    );
    let report = serving.listeners.certificate_report().load_full();
    assert_eq!(report[0].file, new_chain);
    assert_eq!(serving.period(), Watched::Quiet);
}

/// The task reads the content at the first period an hour after the last read of it, and the
/// metadata alone at the periods between.
#[test]
fn the_task_reads_the_content_once_an_hour() {
    let start = Instant::now();
    let at = |seconds| start + Duration::from_secs(seconds);
    assert_eq!(look_at(at(30), start), (Look::Metadata, start));
    assert_eq!(look_at(at(3599), start), (Look::Metadata, start));
    let (look, read_at) = look_at(at(3600), start);
    assert_eq!((look, read_at), (Look::Content, at(3600)));
    assert_eq!(look_at(at(3630), read_at), (Look::Metadata, at(3600)));
    assert_eq!(look_at(at(7200), read_at), (Look::Content, at(7200)));
}

/// The schedule of the loop: an hourly look that the gate turned away stays due, and the time of
/// the content read does not move until a content read ran (PS-P-009).
/// Break: move the time of the content read at the turned-away look.
#[test]
fn a_look_that_the_gate_turned_away_stays_due() {
    let start = Instant::now();
    let at = |seconds| start + Duration::from_secs(seconds);
    let mut schedule = Schedule::new(start);
    assert_eq!(schedule.period(at(3600)), Look::Content);
    schedule.after(Look::Content, at(3600), &Watched::Busy);
    assert_eq!(schedule.due, Some(Look::Content));
    assert_eq!(
        schedule.asked(),
        Look::Content,
        "the release reads the content"
    );
    assert_eq!(schedule.period(at(3630)), Look::Content);
    schedule.after(Look::Content, at(3631), &Watched::Same);
    assert_eq!(schedule.due, None);
    assert_eq!(schedule.period(at(3660)), Look::Metadata);
    assert_eq!(schedule.period(at(3631 + 3600)), Look::Content);
}

/// A revision whose preflight read files that a newer read of the watch replaced before its
/// commit keeps what the newer read stored: the commit does not roll it back.
/// Break: install what the preflight read whatever its attempt number.
#[tokio::test]
async fn a_commit_does_not_roll_back_a_newer_read() {
    let dir = tempfile::tempdir().unwrap();
    let chain = placed(dir.path(), "chain.pem", made(0).chain.as_bytes(), 0o644);
    let key = placed(dir.path(), "key.pem", made(0).key.as_bytes(), 0o600);
    let serving = Serving::start(&chain, &key);
    replace(&chain, made(1).chain.as_bytes(), 0o644);
    replace(&key, made(1).key.as_bytes(), 0o600);
    let second = serving.revision(2);
    preflight(&serving.listeners, &second);
    replace(&chain, &fixture("p256.crt"), 0o644);
    replace(&key, &fixture("p256.key"), 0o600);
    assert_eq!(serving.period(), Watched::Served);
    serving.commit(second);
    assert_eq!(serving.leaf(), Some(fixture_leaf("p256.crt")));
    assert_eq!(serving.period(), Watched::Quiet);
}

/// R10 for the PEM files: A serves, the watch reads B and pauses, the files go back to A, the
/// preflight reads A, the watch publishes B, and the commit puts A back. A revision that changes
/// nothing then keeps the configuration that serves, and its sessions (the control).
/// Break: keep what serves at the commit wherever the preflight read the content that served
/// when it read.
#[tokio::test]
async fn a_preflight_newer_than_what_serves_puts_the_files_back() {
    let dir = tempfile::tempdir().unwrap();
    let chain = placed(dir.path(), "chain.pem", made(0).chain.as_bytes(), 0o644);
    let key = placed(dir.path(), "key.pem", made(0).key.as_bytes(), 0o600);
    let serving = Serving::start(&chain, &key);
    replace(&chain, made(1).chain.as_bytes(), 0o644);
    replace(&key, made(1).key.as_bytes(), 0o600);
    let b = serving
        .listeners
        .read_certificate(&serving.live, Look::Content)
        .unwrap()
        .unwrap();
    replace(&chain, made(0).chain.as_bytes(), 0o644);
    replace(&key, made(0).key.as_bytes(), 0o600);
    let second = serving.revision(2);
    preflight(&serving.listeners, &second);
    assert_eq!(
        serving.listeners.store_certificate(&serving.live, b),
        Watched::Served
    );
    assert_eq!(serving.leaf(), Some(made(1).leaf.clone()));
    serving.commit(second);
    assert_eq!(serving.leaf(), Some(made(0).leaf.clone()));
    assert_eq!(leaf_over_tls(serving.tls).await, Some(made(0).leaf.clone()));
    assert_eq!(
        serving.period(),
        Watched::Quiet,
        "the observation is not the preflight's"
    );

    let before = serving.listeners.served_configuration().unwrap();
    let third = serving.revision(3);
    preflight(&serving.listeners, &third);
    serving.commit(third);
    let after = serving.listeners.served_configuration().unwrap();
    assert!(
        Arc::ptr_eq(&before, &after),
        "the same files built a new configuration"
    );
}

/// The first certificate of a PEM chain of `make.sh`.
fn fixture_leaf(chain: &str) -> CertificateDer<'static> {
    use rustls::pki_types::pem::PemObject;
    CertificateDer::pem_slice_iter(&fixture(chain))
        .next()
        .unwrap()
        .unwrap()
}

/// The PKCS #12 files of `make.sh` (`tests/fixtures/tls`) serve the leaf of `p256.crt`, which the
/// test CA signed.
mod pkcs12 {
    use std::sync::mpsc;
    use std::time::Duration;

    use tadoru_core::{NodeSecret, Secret, SecretFault};

    use super::*;
    use crate::listeners::PASSWORD_MOVED;
    use crate::listeners::tests::leaf_over_tls_trusting;
    use crate::secrets::{Held, SecretBook};

    /// How long a test waits for another thread at most.
    const DEADLINE: Duration = Duration::from_secs(30);

    /// The first certificate of a PEM chain of `make.sh`.
    fn first_of(chain: &str) -> CertificateDer<'static> {
        use rustls::pki_types::pem::PemObject;
        CertificateDer::pem_slice_iter(&fixture(chain))
            .next()
            .unwrap()
            .unwrap()
    }

    /// The leaf that the PKCS #12 files of `make.sh` hold.
    fn p256_leaf() -> CertificateDer<'static> {
        first_of("p256.crt")
    }

    /// Put `held` in place for the password, as a commit of the secret task does, and answer its
    /// generation.
    fn set(book: &SecretBook, held: Held) -> u64 {
        book.publish(NodeSecret::TlsPkcs12Password, held).0
    }

    fn password(text: &str) -> Held {
        Held::Set {
            value: Secret::new(text),
            changed_at: None,
        }
    }

    /// A snapshot with one plain address, a TLS address, and a PKCS #12 file.
    fn serving_pkcs12(
        revision: u64,
        plain: SocketAddr,
        tls: SocketAddr,
        file: &Path,
    ) -> config::Snapshot {
        snapshot(
            revision,
            &format!(
                "listen = [\"{plain}\"]\ntls_listen = [\"{tls}\"]\ntls_pkcs12_file = {:?}\n",
                file.display().to_string(),
            ),
        )
    }

    /// A snapshot of `node`, a part of `node.toml`, with one UDP worker and no metrics.
    fn snapshot(revision: u64, node: &str) -> config::Snapshot {
        let raw: config::raw::Node =
            toml::from_str(&format!("udp_workers = 1\nmetrics_listen = \"\"\n{node}")).unwrap();
        config::Snapshot::new(
            revision,
            config::Node::validate(raw, Path::new("node.toml")).unwrap(),
            config::Server::default(),
            config::Blocking::default(),
            config::clients::Checked::default(),
            std::collections::BTreeMap::new(),
            Arc::default(),
        )
    }

    /// A set of listeners that serves a PKCS #12 file over TLS, committed as revision 1, with the
    /// password `secret` in its book.
    struct Served12 {
        listeners: Arc<Listeners>,
        _stopping: tokio::sync::mpsc::UnboundedReceiver<String>,
        live: Arc<config::Live>,
        service: DnsService,
        book: Arc<SecretBook>,
        plain: SocketAddr,
        tls: SocketAddr,
        file: PathBuf,
        _dir: tempfile::TempDir,
    }

    impl Served12 {
        fn start() -> Self {
            Self::start_from(|plain, tls, file| serving_pkcs12(1, plain, tls, file))
        }

        /// The listeners, committed with the revision that `first` makes of the plain address,
        /// the TLS address and the PKCS #12 file, which later revisions can name.
        fn start_from(
            first: impl FnOnce(SocketAddr, SocketAddr, &Path) -> config::Snapshot,
        ) -> Self {
            let dir = tempfile::tempdir().unwrap();
            let file = placed(dir.path(), "cert.p12", &fixture("p256.p12"), 0o600);
            let book = SecretBook::unset();
            set(&book, password("secret"));
            let (listeners, stopping) = Listeners::new(
                1232,
                tokio::runtime::Handle::current(),
                std::env::temp_dir(),
                Arc::clone(&book),
            );
            let (plain, tls) = (free_address(), free_address());
            let first = first(plain, tls, &file);
            preflight(&listeners, &first);
            let service = DnsService::new();
            listeners.commit(&first, &service);
            Self {
                listeners,
                _stopping: stopping,
                live: Arc::new(config::Live::new(first)),
                service,
                book,
                plain,
                tls,
                file,
                _dir: dir,
            }
        }

        fn leaf(&self) -> Option<CertificateDer<'static>> {
            let slots = self.listeners.slots();
            Some(slots.served.as_ref()?.current.as_ref()?.leaf.clone())
        }

        /// The digest of what serves, and whether a read is pending.
        fn content(&self) -> Option<([u8; 32], bool)> {
            let slots = self.listeners.slots();
            let current = slots.served.as_ref()?.current.as_ref()?;
            Some((current.content, current.watch.pending))
        }

        /// The revision that names the PKCS #12 file, numbered `revision`.
        fn named(&self, revision: u64) -> config::Snapshot {
            serving_pkcs12(revision, self.plain, self.tls, &self.file)
        }

        /// Put `snapshot` in force as the write path does: its commit under the publishing lock.
        fn commit(&self, snapshot: config::Snapshot) {
            self.live.publish_after(snapshot, |snapshot| {
                self.listeners.commit(snapshot, &self.service)
            });
        }

        fn period(&self) -> Watched {
            self.listeners.watch_certificate(&self.live, Look::Metadata)
        }

        fn problem(&self) -> Option<String> {
            let report = self.listeners.certificate_report().load_full();
            report.first().and_then(|report| report.problem.clone())
        }

        /// The file is replaced by `fixture`, and a read of the hourly look takes the password of
        /// now. Nothing is stored yet.
        fn replaced_and_read(&self, fixture_name: &str) -> Reading {
            replace(&self.file, &fixture(fixture_name), 0o600);
            self.listeners
                .read_certificate(&self.live, Look::Content)
                .expect("the gate is free")
                .expect("the hourly look reads the file")
        }
    }

    /// A DoT handshake serves the leaf of the PKCS #12 file, and the health names the file.
    /// Break: read the file with the empty text in place of the password of the book.
    #[tokio::test]
    async fn a_dot_handshake_serves_the_certificate_of_the_file() {
        let served = Served12::start();
        assert_eq!(
            leaf_over_tls_trusting(served.tls, &[fixture_ca()]).await,
            Some(p256_leaf())
        );
        let report = served.listeners.certificate_report().load_full();
        assert_eq!(report[0].file, served.file);
        assert_eq!(report[0].problem, None);
        let _ = (&served.plain, &served.service);
    }

    fn fixture_ca() -> CertificateDer<'static> {
        first_of("ca.crt")
    }

    /// A revision whose password is unreadable is refused, with the word of the fault, and no
    /// file is opened, so no empty password is tried in its place.
    /// Break: read an unreadable password as no password.
    #[tokio::test]
    async fn an_unreadable_password_refuses_the_revision_and_opens_no_file() {
        let served = Served12::start();
        set(&served.book, Held::Unreadable(SecretFault::WrongMode));
        let opens = std::rc::Rc::new(std::cell::Cell::new(0));
        let counted = std::rc::Rc::clone(&opens);
        let hook = on_open(move |_| counted.set(counted.get() + 1));
        let refused = served
            .listeners
            .certificate_for(&serving_pkcs12(2, served.plain, served.tls, &served.file))
            .err()
            .expect("an unreadable password refuses the revision");
        drop(hook);
        assert!(
            refused.contains(
                "its password secrets/node/tls_pkcs12_password is unreadable: the mode of the \
                 file is not 0600"
            ),
            "{refused}"
        );
        assert_eq!(opens.get(), 0, "the file was opened");
    }

    /// R1: the hourly read takes the old password, and a write of the secret commits before its
    /// store. The read stores nothing: not its refusal, and not the health.
    /// Break: drop the check of the generation of the password from the store.
    #[tokio::test]
    async fn an_hourly_read_with_the_old_password_does_not_publish() {
        let served = Served12::start();
        // The file is replaced by one that the judge refuses, and a write of the secret commits
        // before the store of the read.
        let reading = served.replaced_and_read("mismatch.p12");
        set(&served.book, password("secret"));
        assert_eq!(
            served.listeners.store_certificate(&served.live, reading),
            Watched::Stale
        );
        assert_eq!(served.problem(), None, "a stale refusal wrote the health");
        assert_eq!(served.leaf(), Some(p256_leaf()));
    }

    /// R2: a store passed its checks of the revision, the source and the slot, and is held there
    /// while a write of the secret commits. The write needs no lock that the store holds, so it
    /// ends, and the store then finds the generation moved and writes nothing.
    /// Break: check the generation before the hold, outside the lock of the book.
    #[tokio::test]
    async fn a_store_held_before_its_check_of_the_password_does_not_publish() {
        let served = Served12::start();
        let reading = served.replaced_and_read("mismatch.p12");
        let book = Arc::clone(&served.book);
        let hook = on_hold(move |at| {
            if at != Hold::BeforeBook {
                return;
            }
            let (done, ended) = mpsc::channel();
            let writing = Arc::clone(&book);
            std::thread::spawn(move || {
                let _ = done.send(set(&writing, password("secret")));
            });
            ended
                .recv_timeout(DEADLINE)
                .expect("the write of the secret waited for the store");
        });
        let watched = served.listeners.store_certificate(&served.live, reading);
        drop(hook);
        assert_eq!(watched, Watched::Stale);
        assert_eq!(served.problem(), None);
    }

    /// R2b: once the generation passed, the store writes under the read lock of the book, so no
    /// write of the secret commits between the check and the store. A write that asks there ends
    /// after the store.
    /// Break: run the store after `while_current` returns, outside the lock.
    #[tokio::test]
    async fn the_store_runs_under_the_lock_of_the_book() {
        let served = Served12::start();
        let reading = served.replaced_and_read("p256-keybag.p12");
        let book = Arc::clone(&served.book);
        let writer: Arc<std::sync::Mutex<Option<mpsc::Receiver<u64>>>> = Arc::default();
        let kept = Arc::clone(&writer);
        let locked = std::rc::Rc::new(std::cell::Cell::new(None));
        let seen = std::rc::Rc::clone(&locked);
        let hook = on_hold(move |at| {
            if at != Hold::InStore {
                return;
            }
            seen.set(Some(!book.writable()));
            let (done, ended) = mpsc::channel();
            let writing = Arc::clone(&book);
            std::thread::spawn(move || {
                let _ = done.send(set(&writing, password("secret")));
            });
            *kept.lock().unwrap() = Some(ended);
        });
        let watched = served.listeners.store_certificate(&served.live, reading);
        drop(hook);
        assert_eq!(
            locked.get(),
            Some(true),
            "the store ran with the book unlocked"
        );
        assert_eq!(
            watched,
            Watched::Served,
            "the store of the current password"
        );
        let ended = writer.lock().unwrap().take().unwrap();
        assert_eq!(
            ended.recv_timeout(DEADLINE).unwrap(),
            2,
            "the write after it"
        );
    }

    /// The watch reads the metadata of the one file: a new file at the path serves at the next
    /// period, and a revision that keeps the file and its bytes keeps the configuration that
    /// serves. Another path is another source.
    /// Break: stamp the PKCS #12 file as the key of the PEM pair, so no move is seen.
    #[tokio::test]
    async fn the_watch_and_a_revision_read_the_one_file() {
        let served = Served12::start();
        assert_eq!(
            served
                .listeners
                .watch_certificate(&served.live, Look::Metadata),
            Watched::Quiet
        );
        replace(&served.file, &fixture("p256-keybag.p12"), 0o600);
        assert_eq!(
            served
                .listeners
                .watch_certificate(&served.live, Look::Metadata),
            Watched::Served
        );

        let before = served.listeners.served_configuration().unwrap();
        let generation = served.listeners.source_generation();
        let second = serving_pkcs12(2, served.plain, served.tls, &served.file);
        preflight(&served.listeners, &second);
        served.live.publish_after(second, |snapshot| {
            served.listeners.commit(snapshot, &served.service)
        });
        let after = served.listeners.served_configuration().unwrap();
        assert!(
            Arc::ptr_eq(&before, &after),
            "the same bytes built a new configuration"
        );
        assert_eq!(served.listeners.source_generation(), generation);

        let other = served.file.with_file_name("other.p12");
        placed(
            other.parent().unwrap(),
            "other.p12",
            &fixture("p256.p12"),
            0o600,
        );
        let third = serving_pkcs12(3, served.plain, served.tls, &other);
        preflight(&served.listeners, &third);
        served.live.publish_after(third, |snapshot| {
            served.listeners.commit(snapshot, &served.service)
        });
        assert_eq!(served.listeners.source_generation(), generation + 1);
        assert_eq!(
            leaf_over_tls_trusting(served.tls, &[fixture_ca()]).await,
            Some(p256_leaf())
        );
    }

    /// The digest that a read of the PKCS #12 fixture `name` gives.
    fn digest_of(name: &str) -> [u8; 32] {
        use sha2::Digest;
        sha2::Sha256::new()
            .chain_update(b"pkcs12\0")
            .chain_update(fixture(name))
            .finalize()
            .into()
    }

    /// R5b, the same source: a revision read the file with password g, and a write of the
    /// password committed g + 1 before its commit. The commit does not publish what its preflight
    /// read. What serves stays, a read is pending, the health says why, and the read of the watch
    /// with g + 1 serves.
    /// Break: drop step 1 of the commit, so it installs what its preflight read.
    #[tokio::test]
    async fn a_commit_after_a_write_of_the_password_publishes_nothing_stale() {
        let served = Served12::start();
        replace(&served.file, &fixture("p256-keybag.p12"), 0o600);
        let second = served.named(2);
        preflight(&served.listeners, &second);
        set(&served.book, password("secret"));
        served.commit(second);
        assert_eq!(served.content(), Some((digest_of("p256.p12"), true)));
        assert_eq!(served.problem().as_deref(), Some(PASSWORD_MOVED));
        assert_eq!(served.period(), Watched::Served);
        assert_eq!(
            served.content(),
            Some((digest_of("p256-keybag.p12"), false))
        );
        assert_eq!(served.problem(), None);
    }

    /// R5b, a switch from the PEM files: the certificate of the PEM files keeps serving, and the
    /// read of the watch serves the PKCS #12 file with the password of now.
    /// Break: drop step 1 of the commit.
    #[tokio::test]
    async fn a_switch_from_pem_files_after_a_write_of_the_password_keeps_what_serves() {
        let dir = tempfile::tempdir().unwrap();
        let chain = placed(dir.path(), "chain.pem", made(0).chain.as_bytes(), 0o644);
        let key = placed(dir.path(), "key.pem", made(0).key.as_bytes(), 0o600);
        let served =
            Served12::start_from(|plain, tls, _| serving_tls(1, plain, &[tls], &chain, &key));
        assert_eq!(served.leaf(), Some(made(0).leaf.clone()));
        let second = served.named(2);
        preflight(&served.listeners, &second);
        set(&served.book, password("secret"));
        served.commit(second);
        assert_eq!(
            served.leaf(),
            Some(made(0).leaf.clone()),
            "a stale read was published"
        );
        assert_eq!(served.problem().as_deref(), Some(PASSWORD_MOVED));
        assert_eq!(served.period(), Watched::Served);
        assert_eq!(served.leaf(), Some(p256_leaf()));
        assert_eq!(
            leaf_over_tls_trusting(served.tls, &[fixture_ca()]).await,
            Some(p256_leaf())
        );
    }

    /// R5b, a switch from a source that served nothing: the slot waits for its first read, which
    /// the watch takes at once with the password of now.
    /// Break: drop step 1 of the commit, or let the watch skip a slot that waits.
    #[tokio::test]
    async fn a_first_pkcs12_file_after_a_write_of_the_password_waits_for_its_read() {
        let served =
            Served12::start_from(|plain, _, _| snapshot(1, &format!("listen = [\"{plain}\"]\n")));
        let second = served.named(2);
        preflight(&served.listeners, &second);
        set(&served.book, password("secret"));
        served.commit(second);
        assert_eq!(served.leaf(), None, "a stale read was published");
        assert_eq!(served.period(), Watched::Served);
        assert_eq!(served.leaf(), Some(p256_leaf()));
        assert_eq!(served.problem(), None);
    }

    /// R5b, a switch from ACME: the certificate of ACME keeps serving out of ACME mode, so the
    /// watch takes the slot and serves the PKCS #12 file.
    /// Break: keep the slot in ACME mode at step 1, so the watch never reads it.
    #[tokio::test]
    async fn a_switch_from_acme_after_a_write_of_the_password_keeps_what_serves() {
        let served = Served12::start_from(|plain, tls, _| {
            snapshot(
                1,
                &format!(
                    "listen = [\"{plain}\"]\ntls_listen = [\"{tls}\"]\n\
                     acme_names = [\"dns.example.test\"]\nacme_terms_agreed = true\n\
                     acme_challenge = \"tls-alpn-01\"\n"
                ),
            )
        });
        let dir = tempfile::tempdir().unwrap();
        let chain = placed(dir.path(), "chain.pem", made(1).chain.as_bytes(), 0o644);
        let key = placed(dir.path(), "key.pem", made(1).key.as_bytes(), 0o600);
        served.listeners.store_issued(
            certificates::load(
                &crate::certificates::tests::node_with(&chain, &key)
                    .tls_files()
                    .unwrap()
                    .clone(),
            )
            .unwrap(),
        );
        assert_eq!(served.leaf(), Some(made(1).leaf.clone()));
        let second = served.named(2);
        preflight(&served.listeners, &second);
        set(&served.book, password("secret"));
        served.commit(second);
        assert_eq!(
            served.leaf(),
            Some(made(1).leaf.clone()),
            "a stale read was published"
        );
        assert_eq!(served.problem().as_deref(), Some(PASSWORD_MOVED));
        assert_eq!(served.period(), Watched::Served);
        assert_eq!(served.leaf(), Some(p256_leaf()));
    }

    /// R8: an older read, a success or a refusal, held while a newer read publishes, writes
    /// nothing after it: not the certificate and not the health.
    /// Break: drop the check of the attempt number from the store.
    #[tokio::test]
    async fn an_older_read_never_writes_over_a_newer_one() {
        let served = Served12::start();
        // An old success, then a newer refusal that publishes first.
        let old = served.replaced_and_read("p256-keybag.p12");
        let new = served.replaced_and_read("mismatch.p12");
        let Watched::Refused { .. } = served.listeners.store_certificate(&served.live, new) else {
            panic!("the newer read is refused");
        };
        assert_eq!(
            served.listeners.store_certificate(&served.live, old),
            Watched::Superseded
        );
        assert_eq!(served.content(), Some((digest_of("p256.p12"), true)));
        assert!(
            served.problem().is_some(),
            "the old success cleared the health"
        );

        // An old refusal, then a newer success that publishes first.
        let old = served.replaced_and_read("mismatch.p12");
        let new = served.replaced_and_read("p256-keybag.p12");
        assert_eq!(
            served.listeners.store_certificate(&served.live, new),
            Watched::Served
        );
        assert_eq!(
            served.listeners.store_certificate(&served.live, old),
            Watched::Superseded
        );
        assert_eq!(
            served.content(),
            Some((digest_of("p256-keybag.p12"), false))
        );
        assert_eq!(served.problem(), None, "the old refusal wrote the health");
    }

    /// R10 for a PKCS #12 file: A serves, the watch reads B and pauses, the file goes back to A,
    /// the preflight reads A, the watch publishes B, and the commit puts A back, with the
    /// observation of the preflight and a clean health (PS-Q-001).
    /// Break: keep what serves at the commit wherever the preflight read the content that served
    /// when it read.
    #[tokio::test]
    async fn a_preflight_newer_than_what_serves_puts_its_content_back() {
        let served = Served12::start();
        let b = served.replaced_and_read("p256-keybag.p12");
        replace(&served.file, &fixture("p256.p12"), 0o600);
        let second = served.named(2);
        preflight(&served.listeners, &second);
        assert_eq!(
            served.listeners.store_certificate(&served.live, b),
            Watched::Served
        );
        served.commit(second);
        assert_eq!(served.content(), Some((digest_of("p256.p12"), false)));
        assert_eq!(served.problem(), None);
        assert_eq!(
            served.period(),
            Watched::Quiet,
            "the observation is not the preflight's"
        );
    }

    /// R7, the loop: the hourly read is due while a read holds the gate, so the watch is turned
    /// away and its look stays due. The release wakes it, and it reads the content although the
    /// metadata did not move.
    /// Break: move the time of the content read at a look that the gate turned away.
    #[tokio::test(start_paused = true)]
    async fn an_hourly_read_that_the_gate_turned_away_runs_at_the_release() {
        let served = Served12::start();
        let task = watch_certificates(
            &tokio::runtime::Handle::current(),
            Arc::clone(&served.listeners),
            Arc::clone(&served.live),
        );
        let reads = || {
            served
                .listeners
                .pkcs12_reads
                .load(std::sync::atomic::Ordering::Relaxed)
        };
        let before = reads();
        let held = served.listeners.pkcs12.enter();
        tokio::time::sleep(CONTENT_EVERY + PERIOD).await;
        until(|| served.listeners.pkcs12.is_due()).await;
        assert_eq!(reads(), before, "the watch read through a held gate");
        drop(held);
        until(|| reads() == before + 1).await;
        task.abort();
    }
}
