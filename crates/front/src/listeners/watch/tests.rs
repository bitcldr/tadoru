#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use pipeline::DnsService;
use rustls::pki_types::CertificateDer;

use super::*;
use crate::certificates::testing::{fixture, placed};
use crate::certificates::tests::on_open;
use crate::listeners::testing::{free_address, made};
use crate::listeners::tests::{leaf_over_tls, serving_tls};

/// A point of [`Listeners::store_certificate`] where a test can hold a store.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::listeners) enum Hold {
    /// After the checks of the revision, the source and the slot, before the lock of the book.
    BeforeBook,
    /// At the first write of a store, which runs under the read lock of the book for a PKCS #12
    /// file, once the generation of its password passed.
    InStore,
    /// In the commit of a revision that read a PKCS #12 file, once the generation of its password
    /// passed, before the install, under the read lock of the book.
    InCommit,
}

/// What a test runs at a point of a store.
type HoldHook = Box<dyn FnMut(Hold)>;

thread_local! {
    /// The hook of this thread.
    static HELD: std::cell::RefCell<Option<HoldHook>> = const { std::cell::RefCell::new(None) };
}

/// Run the hook of this thread at `at`, which a store on this thread calls.
pub(in crate::listeners) fn held(at: Hold) {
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
    live: Arc<settings::Live>,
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
            live: Arc::new(settings::Live::new(first)),
            service,
            plain,
            tls,
            chain: chain.to_owned(),
            key: key.to_owned(),
        }
    }

    /// The same files under revision `revision`.
    fn revision(&self, revision: u64) -> settings::Snapshot {
        serving_tls(revision, self.plain, &[self.tls], &self.chain, &self.key)
    }

    /// Put `snapshot` in force, the way the write path does: its commit under the publishing lock.
    fn commit(&self, snapshot: settings::Snapshot) {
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
fn preflight(listeners: &Listeners, snapshot: &settings::Snapshot) {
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

/// Give each look at a key on this thread the answer `answer` where the open key is the file
/// `file`, by its device and inode, and let each other key pass. The count is of the looks.
#[cfg(debug_assertions)]
fn key_looks(
    file: &Path,
    answer: impl Fn(&Path) -> Result<state::KeyLook, state::StoreError> + 'static,
) -> std::rc::Rc<std::cell::Cell<usize>> {
    use std::os::unix::fs::MetadataExt as _;
    let of = |found: std::fs::Metadata| (found.dev(), found.ino());
    let judged = of(std::fs::metadata(file).unwrap());
    let looks = std::rc::Rc::new(std::cell::Cell::new(0));
    let seen = std::rc::Rc::clone(&looks);
    state::set_key_look_for_tests(Some(Box::new(move |root, key| {
        seen.set(seen.get() + 1);
        let open = std::fs::File::from(key.try_clone_to_owned().unwrap());
        match of(open.metadata().unwrap()) == judged {
            true => answer(root),
            false => Ok(state::KeyLook::Passes),
        }
    })));
    looks
}

/// The refusal of a look at a key in the state root `root`.
#[cfg(debug_assertions)]
fn opened_key(root: &Path) -> Result<state::KeyLook, state::StoreError> {
    Err(state::StoreError::Unopenable {
        path: root.to_path_buf(),
        problem: String::from("has a list of a test"),
    })
}

/// Listeners that serve the pair 0 of `cache/tls/` of the state root `root`.
#[cfg(debug_assertions)]
fn serving_in_the_state_root(root: &Path) -> Serving {
    let folder = root.join("cache/tls");
    std::fs::create_dir_all(&folder).unwrap();
    let chain = placed(&folder, "chain.pem", made(0).chain.as_bytes(), 0o644);
    let key = placed(&folder, "key.pem", made(0).key.as_bytes(), 0o600);
    let serving = Serving::start(&chain, &key);
    let gate = tadoru_core::ClockGate::new(
        std::time::UNIX_EPOCH + Duration::from_secs(1_791_374_400),
        std::time::Instant::now(),
        Duration::from_secs(60),
    );
    serving.listeners.serve_self_signed(root, Arc::new(gate));
    serving
}

/// A key of TLS in the state root, here under `cache/`, refuses its revision where an access
/// control list opens it, and names its setting. The look gets the state root of the start. It loads
/// after the repair. A watch asks again: a list that comes later is the problem of the certificate
/// that keeps serving. Breaks: no look; another path than the state root of the start.
#[cfg(debug_assertions)]
#[tokio::test]
async fn a_key_in_the_state_root_that_a_list_opens_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let serving = serving_in_the_state_root(dir.path());
    let certificate = |serving: &Serving| {
        let found = serving.listeners.certificate_for(&serving.revision(2));
        found.map(drop).err()
    };
    key_looks(&serving.key, opened_key);
    let found = format!("{:?}", certificate(&serving).expect("refused"));
    let named = format!("{}: has a list of a test", dir.path().display());
    assert!(
        found.contains("tls_private_key_file") && found.contains(&named),
        "{found}"
    );
    let watched = serving
        .listeners
        .watch_certificate(&serving.live, Look::Content);
    assert!(
        matches!(&watched, Watched::Refused { refusal, .. } if refusal.contains(&named)),
        "{watched:?}"
    );
    assert_eq!(serving.leaf(), Some(made(0).leaf.clone()));

    state::set_key_look_for_tests(None);
    let found = certificate(&serving);
    assert!(found.is_none(), "{found:?}");
}

/// The look is at the file that the read opened and reads. A clean key that takes the name between
/// the open and the look hides no open list, and the read takes no byte of an open key that takes
/// the name there. A file that a look finds replaced is opened again, seven times at most. Breaks:
/// the look at the path; no second open; no bound of the opens.
#[cfg(debug_assertions)]
#[tokio::test]
async fn the_look_at_a_key_is_at_the_file_that_is_read() {
    let dir = tempfile::tempdir().unwrap();
    let serving = serving_in_the_state_root(dir.path());
    let read = || {
        let found = serving.listeners.certificate_for(&serving.revision(2));
        found.map(drop).err().map(|refused| format!("{refused:?}"))
    };
    // Put a new key at the name each time that a read opens the key.
    let replacing = |text: &'static str| {
        let key = serving.key.clone();
        on_open(move |setting| {
            if setting == "tls_private_key_file" {
                replace(&key, text.as_bytes(), 0o600);
            }
        })
    };

    key_looks(&serving.key, opened_key);
    let hook = replacing(&made(0).key);
    let found = read().expect("the open key was read");
    assert!(found.contains("has a list of a test"), "{found}");
    drop(hook);

    // The key of another pair takes the name after the open: the read has the bytes of the first.
    let hook = replacing(&made(1).key);
    state::set_key_look_for_tests(None);
    assert_eq!(read(), None);
    drop(hook);
    replace(&serving.key, made(0).key.as_bytes(), 0o600);

    // The first file is replaced at its look, and the second one passes.
    let looks = key_looks(&serving.key, |_| Ok(state::KeyLook::Replaced));
    let once = std::cell::Cell::new(Some((serving.key.clone(), made(0).key.clone())));
    let hook = on_open(move |setting| {
        if setting == "tls_private_key_file"
            && let Some((key, text)) = once.take()
        {
            replace(&key, text.as_bytes(), 0o600);
        }
    });
    assert_eq!(read(), None);
    assert_eq!(looks.get(), 2);
    drop(hook);

    let looks = key_looks(&serving.key, |_| Ok(state::KeyLook::Replaced));
    let found = read().expect("no look ever passed");
    let both = "no path that leads to the open file: another file took its name, or its volume \
                gives no path";
    assert!(found.contains(both), "{found}");
    assert_eq!(looks.get(), 7);
}

/// A key path that names no regular file is refused by its metadata, before an open and before a
/// look at a list: a pipe that nobody can open is told by its kind, and a device too. Breaks: a look
/// that opens the path; the open before the metadata.
#[cfg(debug_assertions)]
#[tokio::test]
async fn a_key_that_is_no_regular_file_is_refused_before_an_open() {
    let dir = tempfile::tempdir().unwrap();
    let serving = serving_in_the_state_root(dir.path());
    let looks = key_looks(&serving.key, opened_key);
    // rustix has no `mknodat` on macOS, so the pipe is a case elsewhere alone.
    #[cfg(not(target_os = "macos"))]
    let pipe = dir.path().join("cache/tls/pipe");
    #[cfg(not(target_os = "macos"))]
    rustix::fs::mknodat(
        rustix::fs::CWD,
        &pipe,
        rustix::fs::FileType::Fifo,
        rustix::fs::Mode::empty(),
        0,
    )
    .unwrap();
    let opened = std::rc::Rc::new(std::cell::Cell::new(false));
    let seen = std::rc::Rc::clone(&opened);
    let _hook = on_open(move |setting| {
        if setting == "tls_private_key_file" {
            seen.set(true);
        }
    });
    let targets = [
        #[cfg(not(target_os = "macos"))]
        pipe.as_path(),
        Path::new("/dev/null"),
    ];
    for target in targets {
        std::fs::remove_file(&serving.key).unwrap();
        std::os::unix::fs::symlink(target, &serving.key).unwrap();
        let refused = serving.listeners.certificate_for(&serving.revision(2));
        let refused = format!("{:?}", refused.map(drop).err());
        assert!(refused.contains("which is not a regular file"), "{refused}");
    }
    assert!(!opened.get());
    assert_eq!(looks.get(), 0);
}

/// The key file changes to one that does not read, or the certificate file to one with a key under the
/// label of a certificate. The warning of the reload says why in fixed words, with no byte of the file
/// in any form: a line of the file can hold the key. So does the health report. Breaks: the words of
/// the PEM parser in `Named::not_pem`, the bytes of the section in the refusal of the chain.
#[test]
fn the_warning_of_a_damaged_file_holds_no_byte_of_it() {
    let body = crate::certificates::tests::BODY.as_bytes();
    let section = crate::certificates::tests::as_certificate(body);
    let chain = made(0).chain.clone() + &String::from_utf8(section).unwrap();
    let keys = crate::certificates::tests::damaged();
    let keys = keys.map(|(text, words)| {
        let words = format!("which is not PEM: {words}");
        ("tls_private_key_file", "key.pem", 0o600, text, words)
    });
    let chain = (
        "tls_certificate_file",
        "chain.pem",
        0o644,
        chain,
        String::from(
            "whose certificate 2 does not read as an X.509 certificate. The server sends each \
             certificate of the chain to every client, so nothing else can be there",
        ),
    );
    for (setting, name, mode, damaged, words) in keys.into_iter().chain([chain]) {
        let mut said = None;
        let log = crate::outbound_ways::tests::logged(|| {
            crate::outbound_ways::tests::inheriting().block_on(async {
                tokio::time::pause();
                let dir = tempfile::tempdir().unwrap();
                let chain = placed(dir.path(), "chain.pem", made(0).chain.as_bytes(), 0o644);
                let key = placed(dir.path(), "key.pem", made(0).key.as_bytes(), 0o600);
                let serving = Serving::start(&chain, &key);
                let task = watch_certificates(
                    &tokio::runtime::Handle::current(),
                    Arc::clone(&serving.listeners),
                    Arc::clone(&serving.live),
                );
                let file = dir.path().join(name);
                replace(&file, damaged.as_bytes(), mode);
                serving.listeners.read_now.notify_one();
                let report = || {
                    serving.listeners.certificate_report().load()[0]
                        .problem
                        .clone()
                };
                until(|| report().is_some()).await;
                let refusal = format!("node.toml: {setting} names {}, {words}", file.display());
                said = Some((report().unwrap(), refusal));
                // The task logs a refusal before it reads again, so the line is there once the next
                // pair serves.
                replace(&key, made(1).key.as_bytes(), 0o600);
                replace(&chain, made(1).chain.as_bytes(), 0o644);
                serving.listeners.read_now.notify_one();
                until(|| serving.leaf() == Some(made(1).leaf.clone())).await;
                task.abort();
            });
        });
        let warned: Vec<&str> = log
            .lines()
            .filter(|line| line.contains("WARN") && line.contains("did not reload"))
            .collect();
        let (problem, refusal) = said.unwrap();
        assert_eq!(problem, refusal);
        assert!(
            warned.len() == 1 && warned[0].ends_with(&format!(" refusal={refusal}")),
            "{log}"
        );
        assert_eq!(crate::certificates::tests::body_in(&log), None, "{log}");
    }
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
/// serving under the new files.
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
/// the content read does not move until a content read ran.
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

/// For the PEM files: A serves, the watch reads B and pauses, the files go back to A, the preflight
/// reads A, the watch publishes B, and the commit puts A back. A revision that changes nothing then
/// keeps the configuration that serves, and its sessions (the control). Break: keep what serves at
/// the commit wherever the preflight read the content that served when it read.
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
    use tadoru_core::Revision;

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
    ) -> settings::Snapshot {
        snapshot(
            revision,
            &format!(
                "listen = [\"{plain}\"]\ntls_listen = [\"{tls}\"]\ntls_pkcs12_file = {:?}\n",
                file.display().to_string(),
            ),
        )
    }

    /// A snapshot of `node`, a part of `node.toml`, with one UDP worker and no metrics.
    fn snapshot(revision: u64, node: &str) -> settings::Snapshot {
        let raw: settings::raw::Node =
            toml::from_str(&format!("udp_workers = 1\nmetrics_listen = \"\"\n{node}")).unwrap();
        settings::Snapshot::new(
            Revision::new(revision),
            settings::Node::validate(raw, Path::new("node.toml")).unwrap(),
            settings::Server::default(),
            settings::Blocking::default(),
            settings::clients::Checked::default(),
            std::collections::BTreeMap::new(),
            Arc::default(),
        )
    }

    /// A set of listeners that serves a PKCS #12 file over TLS, committed as revision 1, with the
    /// password `secret` in its book.
    struct Served12 {
        listeners: Arc<Listeners>,
        _stopping: tokio::sync::mpsc::UnboundedReceiver<String>,
        live: Arc<settings::Live>,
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
            first: impl FnOnce(SocketAddr, SocketAddr, &Path) -> settings::Snapshot,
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
                live: Arc::new(settings::Live::new(first)),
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
        fn named(&self, revision: u64) -> settings::Snapshot {
            serving_pkcs12(revision, self.plain, self.tls, &self.file)
        }

        /// Put `snapshot` in force as the write path does: its commit under the publishing lock.
        fn commit(&self, snapshot: settings::Snapshot) {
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
            refused.words().contains(
                "its password secrets/node/tls_pkcs12_password is unreadable: the mode of the \
                 file is not 0600"
            ),
            "{refused}"
        );
        assert_eq!(refused.setting(), "tls_pkcs12_file", "{refused}");
        assert_eq!(opens.get(), 0, "the file was opened");
    }

    /// The hourly read takes the old password, and a write of the secret commits before its store.
    /// The read stores nothing: not its refusal, and not the health. Break: drop the check of the
    /// generation of the password from the store.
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

    /// A store passed its checks of the revision, the source and the slot, and is held there while
    /// a write of the secret commits. The write needs no lock that the store holds, so it ends, and
    /// the store then finds the generation moved and writes nothing. Break: check the generation
    /// before the hold, outside the lock of the book.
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

    /// Once the generation passed, the store writes under the read lock of the book, so no write of
    /// the secret commits between the check and the store. A write that asks there ends after the
    /// store. Break: run the store after `while_current` returns, outside the lock.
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

    /// The same source: a revision read the file with password g, and a write of the password
    /// committed g + 1 before its commit. The commit does not publish what its preflight read. What
    /// serves stays, a read is pending, the health says why, and the read of the watch with g + 1
    /// serves. Break: drop the check of the password in the commit, so it installs what its
    /// preflight read.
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

    /// A switch from the PEM files: the certificate of the PEM files keeps serving, and the read of
    /// the watch serves the PKCS #12 file with the password of now. Break: drop the check of the
    /// password in the commit.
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

    /// A switch from a source that served nothing: the slot waits for its first read, which the
    /// watch takes at once with the password of now. While it waits, the health reads
    /// `waiting_for_files`, not a state of ACME. Break: drop the check of the password in the
    /// commit, or let the watch skip a slot that waits, or give a slot of files that waits the
    /// states of ACME.
    #[tokio::test]
    async fn a_first_pkcs12_file_after_a_write_of_the_password_waits_for_its_read() {
        let served =
            Served12::start_from(|plain, _, _| snapshot(1, &format!("listen = [\"{plain}\"]\n")));
        let second = served.named(2);
        preflight(&served.listeners, &second);
        set(&served.book, password("secret"));
        served.commit(second);
        assert_eq!(served.leaf(), None, "a stale read was published");
        assert_eq!(
            state_of(&served.listeners),
            Some(tadoru_core::CertificateState::WaitingForFiles)
        );
        assert_eq!(served.period(), Watched::Served);
        assert_eq!(served.leaf(), Some(p256_leaf()));
        assert_eq!(served.problem(), None);
    }

    /// A switch from ACME: the certificate of ACME keeps serving out of ACME mode, so the watch
    /// takes the slot and serves the PKCS #12 file. Break: keep the slot in ACME mode at step 1, so
    /// the watch never reads it.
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
        assert_eq!(
            health(&served.listeners).map(|(file, _)| file),
            Some(PathBuf::from(crate::listeners::ACME_CURRENT))
        );
        assert_eq!(served.period(), Watched::Served);
        assert_eq!(served.leaf(), Some(p256_leaf()));
        assert_eq!(health(&served.listeners), Some((served.file.clone(), None)));
    }

    /// An older read, a success or a refusal, held while a newer read publishes, writes nothing
    /// after it: not the certificate and not the health. Break: drop the check of the attempt
    /// number from the store.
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

    /// For a PKCS #12 file: A serves, the watch reads B and pauses, the file goes back to A, the
    /// preflight reads A, the watch publishes B, and the commit puts A back, with the observation
    /// of the preflight and a clean health. Break: keep what serves at the commit wherever the
    /// preflight read the content that served when it read.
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

    /// The loop: the hourly read is due while a read holds the gate, so the watch is turned away
    /// and its look stays due. The release wakes it, and it reads the content although the metadata
    /// did not move. Break: move the time of the content read at a look that the gate turned away.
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

    /// The parts of a set of listeners that serves a PKCS #12 file, which a hook of the secret
    /// task reaches.
    #[derive(Clone)]
    struct Parts {
        listeners: Arc<Listeners>,
        live: Arc<settings::Live>,
        service: DnsService,
        plain: SocketAddr,
        tls: SocketAddr,
        file: PathBuf,
    }

    impl Parts {
        /// Preflight and commit `snapshot` as the write path does.
        fn land(&self, snapshot: settings::Snapshot) {
            preflight(&self.listeners, &snapshot);
            self.live.publish_after(snapshot, |snapshot| {
                self.listeners.commit(snapshot, &self.service)
            });
        }

        fn named(&self, revision: u64) -> settings::Snapshot {
            serving_pkcs12(revision, self.plain, self.tls, &self.file)
        }

        fn content(&self) -> Option<([u8; 32], bool)> {
            let slots = self.listeners.slots();
            let current = slots.served.as_ref()?.current.as_ref()?;
            Some((current.content, current.watch.pending))
        }

        fn problem(&self) -> Option<String> {
            let report = self.listeners.certificate_report().load_full();
            report.first().and_then(|report| report.problem.clone())
        }

        fn period(&self) -> Watched {
            self.listeners.watch_certificate(&self.live, Look::Metadata)
        }
    }

    /// A secret task over a temporary state root whose password is `secret`, with listeners that
    /// serve `p256.p12` as revision 1, and the hooks that `hooks` makes of the parts.
    struct Task12 {
        parts: Parts,
        secrets: crate::secrets::Secrets,
        files: crate::secrets::Files,
        _stopper: crate::secrets::Stopper,
        _dirs: (tempfile::TempDir, tempfile::TempDir),
    }

    fn task12(hooks: impl FnOnce(&Parts) -> crate::secrets::Hooks) -> Task12 {
        let state = tempfile::tempdir().unwrap();
        let files = crate::secrets::Files::new(state.path().to_owned());
        assert!(matches!(
            files.write(NodeSecret::TlsPkcs12Password, &Secret::new("secret")),
            crate::secrets::Outcome::Committed { .. }
        ));
        let book = Arc::new(SecretBook::new(crate::secrets::open(&files)));
        let dir = tempfile::tempdir().unwrap();
        let file = placed(dir.path(), "cert.p12", &fixture("p256.p12"), 0o600);
        let (listeners, stopping) = Listeners::new(
            1232,
            tokio::runtime::Handle::current(),
            std::env::temp_dir(),
            Arc::clone(&book),
        );
        std::mem::forget(stopping);
        let (plain, tls) = (free_address(), free_address());
        let first = serving_pkcs12(1, plain, tls, &file);
        preflight(&listeners, &first);
        let service = DnsService::new();
        listeners.commit(&first, &service);
        let parts = Parts {
            listeners: Arc::clone(&listeners),
            live: Arc::new(settings::Live::new(first)),
            service,
            plain,
            tls,
            file,
        };
        let (secrets, stopper, _) = crate::secrets::spawn_hooked(
            &tokio::runtime::Handle::current(),
            files.clone(),
            book,
            crate::secrets::Certificate {
                listeners,
                live: Arc::clone(&parts.live),
            },
            hooks(&parts),
        );
        Task12 {
            parts,
            secrets,
            files,
            _stopper: stopper,
            _dirs: (state, dir),
        }
    }

    fn no_hooks(_: &Parts) -> crate::secrets::Hooks {
        crate::secrets::Hooks::default()
    }

    fn after_try(hook: impl Fn() + Send + Sync + 'static) -> crate::secrets::Hooks {
        crate::secrets::Hooks {
            before_rename: None,
            after_try: Some(Arc::new(hook)),
            after_commit: None,
        }
    }

    /// A new password reloads the certificate of the file: the file is replaced by one that the
    /// new password opens, and the write answers `served`.
    /// Break: answer `none` for the reload of a certificate.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_new_password_reloads_the_certificate() {
        let task = task12(no_hooks);
        replace(&task.parts.file, &fixture("p256-keybag.p12"), 0o600);
        let done = task
            .secrets
            .write(NodeSecret::TlsPkcs12Password, Secret::new("secret"))
            .await;
        assert_eq!(
            done,
            Ok(crate::secrets::Done::Committed {
                reload: tadoru_core::Reload::Served
            })
        );
        assert_eq!(
            task.parts.content(),
            Some((digest_of("p256-keybag.p12"), false))
        );
        assert_eq!(
            leaf_over_tls_trusting(task.parts.tls, &[fixture_ca()]).await,
            Some(p256_leaf())
        );
    }

    /// A wrong password is refused before anything is written: the file of the secret, its
    /// generation and what serves stay.
    /// Break: let the try pass whatever the file says.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_wrong_password_is_refused_and_nothing_changes() {
        let task = task12(no_hooks);
        let refused = task
            .secrets
            .write(NodeSecret::TlsPkcs12Password, Secret::new("wrong"))
            .await;
        assert_eq!(
            refused,
            Err(crate::secrets::Failure::Refused(
                tadoru_core::Refusal::DoesNotOpen
            ))
        );
        let book = task.secrets.book().load();
        assert_eq!(book.entry(NodeSecret::TlsPkcs12Password).generation, 0);
        let Held::Set { value, .. } = task.files.read(NodeSecret::TlsPkcs12Password) else {
            panic!("the secret is no longer set");
        };
        assert_eq!(value.expose(), "secret");
        assert_eq!(task.parts.content(), Some((digest_of("p256.p12"), false)));
        // A clear tries the empty password, which the file refuses too.
        assert_eq!(
            task.secrets.clear(NodeSecret::TlsPkcs12Password).await,
            Err(crate::secrets::Failure::Refused(
                tadoru_core::Refusal::DoesNotOpen
            ))
        );
    }

    /// A file that the password opens and that the judge refuses is a refusal of its own word,
    /// not that of a wrong password.
    /// Break: map every refusal of the try to `DoesNotOpen`.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_file_that_cannot_serve_refuses_the_password_as_such() {
        let task = task12(no_hooks);
        replace(&task.parts.file, &fixture("mismatch.p12"), 0o600);
        assert_eq!(
            task.secrets
                .write(NodeSecret::TlsPkcs12Password, Secret::new("secret"))
                .await,
            Err(crate::secrets::Failure::Refused(
                tadoru_core::Refusal::CannotServe
            ))
        );
    }

    /// The file is replaced between the try and the write: the value was tried on another file, so
    /// the write is refused, and nothing changes. The old certificate serves. Break: write with no
    /// check that the path still names the file that the try read.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_file_replaced_after_the_try_refuses_the_write() {
        for replacement in ["p256-empty.p12", "mismatch.p12"] {
            let task = task12(|parts| {
                let file = parts.file.clone();
                after_try(move || replace(&file, &fixture(replacement), 0o600))
            });
            let done = task
                .secrets
                .write(NodeSecret::TlsPkcs12Password, Secret::new("secret"))
                .await;
            assert_eq!(
                done,
                Err(crate::secrets::Failure::Unwritten(crate::secrets::Failed {
                    step: crate::secrets::Step::FileMoved,
                    cause: crate::secrets::Cause::System(None),
                })),
                "{replacement}"
            );
            assert_eq!(task.parts.content(), Some((digest_of("p256.p12"), false)));
        }
    }

    /// A revision lands between the try and the publish. The reload answers `moved`, a read is
    /// pending, the health names it, and the next period serves with the new password. Break:
    /// answer `moved` and write nothing in the moved branch.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_revision_after_the_try_moves_the_reload() {
        let task = task12(|parts| {
            let parts = parts.clone();
            after_try(move || parts.land(parts.named(2)))
        });
        let done = task
            .secrets
            .write(NodeSecret::TlsPkcs12Password, Secret::new("secret"))
            .await;
        assert_eq!(
            done,
            Ok(crate::secrets::Done::Committed {
                reload: tadoru_core::Reload::Failed(tadoru_core::ReloadFailure::Moved)
            })
        );
        assert_eq!(task.parts.problem().as_deref(), Some(PASSWORD_MOVED));
        assert!(matches!(
            task.parts.period(),
            Watched::Same | Watched::Served
        ));
        assert_eq!(task.parts.problem(), None);
    }

    /// A read with the new password serves before the moved branch, which writes nothing and
    /// answers `served`, because that is true. Break: write the moved notice whatever the last read
    /// took.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_read_that_took_the_new_password_first_is_kept() {
        let task = task12(|parts| {
            let landed = parts.clone();
            let read = parts.clone();
            crate::secrets::Hooks {
                before_rename: None,
                after_try: Some(Arc::new(move || landed.land(landed.named(2)))),
                after_commit: Some(Arc::new(move || {
                    replace(&read.file, &fixture("p256-keybag.p12"), 0o600);
                    assert_eq!(read.period(), Watched::Served);
                })),
            }
        });
        let done = task
            .secrets
            .write(NodeSecret::TlsPkcs12Password, Secret::new("secret"))
            .await;
        assert_eq!(
            done,
            Ok(crate::secrets::Done::Committed {
                reload: tadoru_core::Reload::Served
            })
        );
        assert_eq!(task.parts.problem(), None);
        assert_eq!(
            task.parts.content(),
            Some((digest_of("p256-keybag.p12"), false))
        );
    }

    /// The source switches to PEM files between the try and the publish. The moved branch writes
    /// nothing to the certificate of the PEM files. Break: write the moved notice where the source
    /// is no PKCS #12 file.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_switch_to_pem_files_after_the_try_writes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let chain = placed(dir.path(), "chain.pem", made(0).chain.as_bytes(), 0o644);
        let key = placed(dir.path(), "key.pem", made(0).key.as_bytes(), 0o600);
        let task = task12(|parts| {
            let parts = parts.clone();
            after_try(move || parts.land(serving_tls(2, parts.plain, &[parts.tls], &chain, &key)))
        });
        let done = task
            .secrets
            .write(NodeSecret::TlsPkcs12Password, Secret::new("secret"))
            .await;
        assert_eq!(
            done,
            Ok(crate::secrets::Done::Committed {
                reload: tadoru_core::Reload::Failed(tadoru_core::ReloadFailure::Moved)
            })
        );
        assert_eq!(task.parts.problem(), None);
        assert_eq!(
            task.parts.content().map(|(_, pending)| pending),
            Some(false)
        );
    }

    /// A revision read the file with the old password, and the write of the new one committed and
    /// served before the commit of the revision. The commit keeps what the reload served, with a
    /// clean health. Break: keep the moved notice at the commit whatever served since.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_commit_after_a_served_write_keeps_what_it_served() {
        let task = task12(no_hooks);
        let second = task.parts.named(2);
        preflight(&task.parts.listeners, &second);
        replace(&task.parts.file, &fixture("p256-keybag.p12"), 0o600);
        assert_eq!(
            task.secrets
                .write(NodeSecret::TlsPkcs12Password, Secret::new("secret"))
                .await,
            Ok(crate::secrets::Done::Committed {
                reload: tadoru_core::Reload::Served
            })
        );
        task.parts.live.publish_after(second, |snapshot| {
            task.parts.listeners.commit(snapshot, &task.parts.service)
        });
        assert_eq!(
            task.parts.content(),
            Some((digest_of("p256-keybag.p12"), false))
        );
        assert_eq!(task.parts.problem(), None);
    }

    /// A revision that names the PKCS #12 file lands after a try that saw PEM files. The reload
    /// answers `moved`, and a read is pending. Break: answer `none` where the try saw no PKCS #12
    /// file, whatever runs now.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_pkcs12_file_named_after_the_try_moves_the_reload() {
        let dir = tempfile::tempdir().unwrap();
        let chain = placed(dir.path(), "chain.pem", made(0).chain.as_bytes(), 0o644);
        let key = placed(dir.path(), "key.pem", made(0).key.as_bytes(), 0o600);
        let task = task12(|parts| {
            let parts = parts.clone();
            after_try(move || parts.land(parts.named(3)))
        });
        task.parts.land(serving_tls(
            2,
            task.parts.plain,
            &[task.parts.tls],
            &chain,
            &key,
        ));
        let done = task
            .secrets
            .write(NodeSecret::TlsPkcs12Password, Secret::new("secret"))
            .await;
        assert_eq!(
            done,
            Ok(crate::secrets::Done::Committed {
                reload: tadoru_core::Reload::Failed(tadoru_core::ReloadFailure::Moved)
            })
        );
        assert_eq!(task.parts.content().map(|(_, pending)| pending), Some(true));
        assert_eq!(task.parts.problem().as_deref(), Some(PASSWORD_MOVED));
    }

    /// The control: while PEM files serve, a write tries nothing and reloads nothing.
    /// Break: try the value on a revision that reads no PKCS #12 file.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_write_while_pem_files_serve_reloads_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let chain = placed(dir.path(), "chain.pem", made(0).chain.as_bytes(), 0o644);
        let key = placed(dir.path(), "key.pem", made(0).key.as_bytes(), 0o600);
        let task = task12(no_hooks);
        task.parts.land(serving_tls(
            2,
            task.parts.plain,
            &[task.parts.tls],
            &chain,
            &key,
        ));
        assert_eq!(
            task.secrets
                .write(NodeSecret::TlsPkcs12Password, Secret::new("wrong"))
                .await,
            Ok(crate::secrets::Done::Committed {
                reload: tadoru_core::Reload::None
            })
        );
    }

    /// How a reader of the gate test starts, on a thread of its own.
    type Start = Box<dyn FnOnce(Parts) + Send>;

    /// The preflight, the watch, the try and the reload each read the file inside the gate, one at
    /// a time. The watch reads first and is held at the read of the file until the three others
    /// wait inside `Gate::enter`. Then each is freed on its own. A path that skipped the gate would
    /// never wait there, or would raise the peak. Break: remove one call of the gate, in turn from
    /// each of the four.
    #[tokio::test(flavor = "multi_thread")]
    async fn the_four_readers_of_the_file_read_one_at_a_time() {
        let task = task12(no_hooks);
        let parts = task.parts.clone();
        let (probe, entered, free) = crate::certificates::tests::probe(&parts.file);
        let (done, ended) = mpsc::channel::<&'static str>();

        // The watch first, alone, so that it finds the gate free and reads.
        let watch = {
            let (parts, done) = (parts.clone(), done.clone());
            std::thread::spawn(move || {
                let watched = parts
                    .listeners
                    .watch_certificate(&parts.live, Look::Content);
                let _ = done.send("watch");
                watched
            })
        };
        entered.recv_timeout(DEADLINE).expect("the watch read");
        let starts: [(&'static str, Start); 3] = [
            (
                "preflight",
                Box::new(|parts: Parts| {
                    let _ = parts.listeners.certificate_for(&parts.named(2));
                }),
            ),
            (
                "try",
                Box::new(|parts: Parts| {
                    let _ = parts
                        .listeners
                        .try_password(&parts.live, Some(&Secret::new("secret")));
                }),
            ),
            (
                "reload",
                Box::new(|parts: Parts| {
                    let under = parts.listeners.under(&parts.live);
                    let _ = parts.listeners.reload_password(&parts.live, under, 0);
                }),
            ),
        ];
        for (name, start) in starts {
            let (parts, done) = (parts.clone(), done.clone());
            std::thread::spawn(move || {
                start(parts);
                let _ = done.send(name);
            });
        }
        // Each contender is inside `Gate::enter` before the watch frees the file, so a path that
        // skipped the gate would read beside the watch, or never wait here.
        let began = std::time::Instant::now();
        while parts.listeners.pkcs12.waiting() < 3 {
            assert!(
                began.elapsed() < DEADLINE,
                "the contenders did not reach the gate"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
        let mut names = Vec::new();
        for _ in 0..4 {
            free.send(()).unwrap();
            names.push(ended.recv_timeout(DEADLINE).expect("a reader ended"));
            if names.len() < 4 {
                entered
                    .recv_timeout(DEADLINE)
                    .expect("the next reader read");
            }
        }
        assert!(watch.join().is_ok());
        assert_eq!(probe.peak.load(std::sync::atomic::Ordering::SeqCst), 1);
        names.sort_unstable();
        assert_eq!(names, ["preflight", "reload", "try", "watch"]);
    }

    /// The health of the certificate: its file and its problem.
    fn health(listeners: &Listeners) -> Option<(PathBuf, Option<String>)> {
        let report = listeners.certificate_report().load_full();
        report
            .first()
            .map(|report| (report.file.clone(), report.problem.clone()))
    }

    /// The state of the certificate that the health report reads now.
    fn state_of(listeners: &Listeners) -> Option<tadoru_core::CertificateState> {
        let report = listeners.certificate_report().load_full();
        report
            .first()
            .map(|report| report.state(std::time::SystemTime::now()))
    }

    /// The commit of a revision that read the PKCS #12 file decides and installs under the read
    /// lock of the book, so no write of the password commits between the check of its generation
    /// and the install.
    /// Break: load the generation of the book outside its lock, and install after.
    #[tokio::test]
    async fn the_commit_installs_under_the_lock_of_the_book() {
        let served = Served12::start();
        replace(&served.file, &fixture("p256-keybag.p12"), 0o600);
        let second = served.named(2);
        preflight(&served.listeners, &second);
        let book = Arc::clone(&served.book);
        let locked = std::rc::Rc::new(std::cell::Cell::new(None));
        let seen = std::rc::Rc::clone(&locked);
        let hook = on_hold(move |at| {
            if at == Hold::InCommit {
                seen.set(Some(!book.writable()));
            }
        });
        served.commit(second);
        drop(hook);
        assert_eq!(
            locked.get(),
            Some(true),
            "the commit installed with the book unlocked"
        );
        assert_eq!(
            served.content(),
            Some((digest_of("p256-keybag.p12"), false))
        );
    }

    /// The same case with a real write: a revision read the file with the old password, and the
    /// write of the new one commits the book before the commit of the revision. The commit keeps
    /// what served, the reload answers `moved` with a read pending, and the next read serves with
    /// the new one. Break: check the generation of the commit against the book of now, so it
    /// installs what its preflight read with the old password.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_revision_committed_after_a_write_of_the_password_publishes_nothing_stale() {
        let task = task12(|parts| {
            let parts = parts.clone();
            crate::secrets::Hooks {
                before_rename: None,
                after_try: None,
                after_commit: Some(Arc::new(move || {
                    let second = parts.named(2);
                    parts.live.publish_after(second, |snapshot| {
                        parts.listeners.commit(snapshot, &parts.service)
                    });
                })),
            }
        });
        replace(&task.parts.file, &fixture("p256-keybag.p12"), 0o600);
        preflight(&task.parts.listeners, &task.parts.named(2));
        let done = task
            .secrets
            .write(NodeSecret::TlsPkcs12Password, Secret::new("secret"))
            .await;
        assert_eq!(
            done,
            Ok(crate::secrets::Done::Committed {
                reload: tadoru_core::Reload::Failed(tadoru_core::ReloadFailure::Moved)
            })
        );
        assert_eq!(task.parts.content(), Some((digest_of("p256.p12"), true)));
        assert_eq!(task.parts.problem().as_deref(), Some(PASSWORD_MOVED));
        assert_eq!(task.parts.period(), Watched::Served);
        assert_eq!(
            task.parts.content(),
            Some((digest_of("p256-keybag.p12"), false))
        );
    }

    /// A revision that lands after the check of the reload: its commit decided with the old
    /// password before the write, and the reload reads with the new one and then finds the revision
    /// moved. The moved branch sets a read pending and the notice, rather than a bare `moved` that
    /// leaves nothing to read. Break: answer a late `Stale` with `failed: moved` and no moved
    /// branch.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_revision_that_lands_after_the_check_of_the_reload_leaves_a_read_pending() {
        let (release, released) = std::sync::mpsc::channel::<()>();
        let released = Arc::new(std::sync::Mutex::new(released));
        let task = task12(|parts| {
            let parts = parts.clone();
            let released = Arc::clone(&released);
            after_try(move || {
                let second = parts.named(2);
                preflight(&parts.listeners, &second);
                let (committed, decided) = std::sync::mpsc::channel();
                let landing = parts.clone();
                let released = Arc::clone(&released);
                std::thread::spawn(move || {
                    landing.live.publish_after(second, |snapshot| {
                        landing.listeners.commit(snapshot, &landing.service);
                        let _ = committed.send(());
                        let _ = released.lock().unwrap().recv_timeout(DEADLINE);
                    });
                });
                decided
                    .recv_timeout(DEADLINE)
                    .expect("the revision committed");
            })
        });
        *task.parts.listeners.after_read.lock().unwrap() = Some(Box::new(move || {
            let _ = release.send(());
        }));
        let done = task
            .secrets
            .write(NodeSecret::TlsPkcs12Password, Secret::new("secret"))
            .await;
        assert_eq!(
            done,
            Ok(crate::secrets::Done::Committed {
                reload: tadoru_core::Reload::Failed(tadoru_core::ReloadFailure::Moved)
            })
        );
        assert_eq!(task.parts.content().map(|(_, pending)| pending), Some(true));
        assert_eq!(task.parts.problem().as_deref(), Some(PASSWORD_MOVED));
    }

    /// A newer read that took the new password stores before the reload: the reload is superseded,
    /// and answers `served`, because the new password serves. Break: answer a late `Superseded`
    /// with `failed: moved`.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_reload_that_a_newer_read_superseded_answers_served() {
        let task = task12(no_hooks);
        replace(&task.parts.file, &fixture("p256-keybag.p12"), 0o600);
        let parts = task.parts.clone();
        *task.parts.listeners.after_read.lock().unwrap() = Some(Box::new(move || {
            assert_eq!(
                parts
                    .listeners
                    .watch_certificate(&parts.live, Look::Content),
                Watched::Served
            );
        }));
        let done = task
            .secrets
            .write(NodeSecret::TlsPkcs12Password, Secret::new("secret"))
            .await;
        assert_eq!(
            done,
            Ok(crate::secrets::Done::Committed {
                reload: tadoru_core::Reload::Served
            })
        );
        assert_eq!(task.parts.problem(), None);
    }

    /// A slot that waits for its first read keeps the order of its reads and its refusal: a newer
    /// refusal supersedes an older success, the health names the file and the refusal, and the
    /// refusal of the same file is not new at the next read.
    /// Break: drop the check of the read number of a slot that waits.
    #[tokio::test]
    async fn a_slot_that_waits_keeps_its_newer_refusal() {
        let served =
            Served12::start_from(|plain, _, _| snapshot(1, &format!("listen = [\"{plain}\"]\n")));
        let second = served.named(2);
        preflight(&served.listeners, &second);
        set(&served.book, password("secret"));
        served.commit(second);
        let old = served
            .listeners
            .read_certificate(&served.live, Look::Content)
            .unwrap()
            .unwrap();
        let new = served.replaced_and_read("mismatch.p12");
        let Watched::Unserved { first: true, .. } =
            served.listeners.store_certificate(&served.live, new)
        else {
            panic!("the newer read is refused, with no certificate");
        };
        assert_eq!(
            served.listeners.store_certificate(&served.live, old),
            Watched::Superseded
        );
        assert_eq!(served.leaf(), None);
        let (file, problem) = health(&served.listeners).expect("an entry while it waits");
        assert_eq!(file, served.file);
        assert!(problem.is_some_and(|problem| problem.contains("not the key of its leaf")));
        assert_eq!(
            state_of(&served.listeners),
            Some(tadoru_core::CertificateState::ReloadFailed),
            "a refused first read reads as a refusal of the files"
        );
        let Watched::Unserved { first: false, .. } = served.period() else {
            panic!("the same refusal is new again");
        };
    }

    /// The commit of a revision whose preflight read is older than the refusal of a slot that
    /// waits keeps that refusal: no certificate serves, the health names the refusal, and the next
    /// read knows that refusal, so it is not new again.
    /// Break: let the commit install its read where no certificate serves yet.
    #[tokio::test]
    async fn a_commit_with_an_older_read_keeps_the_newer_refusal_of_a_slot_that_waits() {
        let served =
            Served12::start_from(|plain, _, _| snapshot(1, &format!("listen = [\"{plain}\"]\n")));
        let second = served.named(2);
        preflight(&served.listeners, &second);
        set(&served.book, password("secret"));
        served.commit(second);
        let third = served.named(3);
        preflight(&served.listeners, &third);
        let new = served.replaced_and_read("mismatch.p12");
        let Watched::Unserved { first: true, .. } =
            served.listeners.store_certificate(&served.live, new)
        else {
            panic!("the newer read is refused, with no certificate");
        };
        served.commit(third);
        assert_eq!(served.leaf(), None, "the older read of the commit serves");
        let (file, problem) = health(&served.listeners).expect("an entry while it waits");
        assert_eq!(file, served.file);
        assert!(problem.is_some_and(|problem| problem.contains("not the key of its leaf")));
        let Watched::Unserved { first: false, .. } = served.period() else {
            panic!("the same refusal is new again");
        };
    }

    /// After a switch from PEM files with a moved password, the health names the PEM chain while
    /// it serves, and the PKCS #12 file once that serves.
    /// Break: leave the file of the report as it was when a read serves.
    #[tokio::test]
    async fn the_health_names_the_file_that_serves_after_a_switch() {
        let dir = tempfile::tempdir().unwrap();
        let chain = placed(dir.path(), "chain.pem", made(0).chain.as_bytes(), 0o644);
        let key = placed(dir.path(), "key.pem", made(0).key.as_bytes(), 0o600);
        let served =
            Served12::start_from(|plain, tls, _| serving_tls(1, plain, &[tls], &chain, &key));
        let second = served.named(2);
        preflight(&served.listeners, &second);
        set(&served.book, password("secret"));
        served.commit(second);
        assert_eq!(
            health(&served.listeners).map(|(file, _)| file),
            Some(chain.clone())
        );
        assert_eq!(served.period(), Watched::Served);
        assert_eq!(health(&served.listeners), Some((served.file.clone(), None)));
    }

    /// A watch that does not read the PKCS #12 file at an asked look is due no more, so no reader
    /// waits for it after the next release.
    /// Break: keep `due` where the watch does not read.
    #[tokio::test]
    async fn a_watch_that_does_not_read_is_due_no_more() {
        let served = Served12::start();
        let held = served.listeners.pkcs12.enter();
        assert_eq!(
            served
                .listeners
                .watch_certificate(&served.live, Look::Content),
            Watched::Busy
        );
        assert!(served.listeners.pkcs12.is_due());
        drop(held);
        assert_eq!(served.period(), Watched::Quiet);
        assert!(!served.listeners.pkcs12.is_due());
    }

    /// The read at once of a commit that kept what serves reads the revision that asked. The commit
    /// asks inside its activation, before the new revision is in force. The loop of the watch wakes
    /// there, waits for that revision, and serves the first PKCS #12 file with it, long before its
    /// first period. Break: drop the wait of the loop, so it reads the revision of now.
    #[tokio::test(flavor = "multi_thread")]
    async fn the_read_at_once_reads_the_revision_that_asked() {
        let served =
            Served12::start_from(|plain, _, _| snapshot(1, &format!("listen = [\"{plain}\"]\n")));
        let start = std::time::Instant::now();
        let task = watch_certificates(
            &tokio::runtime::Handle::current(),
            Arc::clone(&served.listeners),
            Arc::clone(&served.live),
        );
        let second = served.named(2);
        preflight(&served.listeners, &second);
        set(&served.book, password("secret"));
        let (waits, waiting) = std::sync::mpsc::channel();
        *served.listeners.before_wait.lock().unwrap() = Some(Box::new(move || {
            let _ = waits.send(());
        }));
        let (release, released) = std::sync::mpsc::channel::<()>();
        let listeners = Arc::clone(&served.listeners);
        let live = Arc::clone(&served.live);
        let service = served.service.clone();
        let landing = std::thread::spawn(move || {
            live.publish_after(second, |snapshot| {
                listeners.commit(snapshot, &service);
                let _ = released.recv_timeout(DEADLINE);
            });
        });
        // The commit holds revision 2 back until the release, so the reader reached the wait
        // while revision 1 was in force.
        tokio::task::spawn_blocking(move || waiting.recv_timeout(DEADLINE))
            .await
            .unwrap()
            .expect("the read at once waits for the revision that asked");
        assert_eq!(served.leaf(), None, "a read served before revision 2");
        release.send(()).unwrap();
        tokio::task::spawn_blocking(move || landing.join().unwrap())
            .await
            .unwrap();
        while served.leaf().is_none() && start.elapsed() < PERIOD {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(served.leaf(), Some(p256_leaf()));
        assert!(
            start.elapsed() < PERIOD,
            "the first period served it, not the read at once"
        );
        task.abort();
    }

    /// A slot that waits for its first PKCS #12 read, while a revision turned the offer of a
    /// client certificate on, serves the read with the offer, built with the offer in force. The
    /// log gives the pending line at the commit, and the line of `On` at the read that serves.
    ///
    /// Breaks: `first_read` builds with `Off`. The store of the watch skips `announce`.
    #[tokio::test]
    async fn a_first_read_serves_the_offer_in_force() {
        use crate::listeners::tests::Logged;
        use crate::listeners::tests::offer::{NOW, PENDING, lines_of, pinned, served_offer};
        let logged = Logged::at(tracing::Level::INFO);
        let served =
            Served12::start_from(|plain, _, _| snapshot(1, &format!("listen = [\"{plain}\"]\n")));
        let second = pinned(served.named(2));
        preflight(&served.listeners, &second);
        set(&served.book, password("secret"));
        served.commit(second);
        assert_eq!(served.leaf(), None, "a stale read was published");
        assert_eq!(lines_of(&logged), [PENDING]);
        assert_eq!(served.period(), Watched::Served);
        assert_eq!(served.leaf(), Some(p256_leaf()));
        assert_eq!(
            served_offer(&served.listeners),
            Some((server::tls::ClientOffer::On, 0, 0)),
            "the first read built with another offer than the one in force"
        );
        assert_eq!(lines_of(&logged), [PENDING, NOW]);
    }

    /// A revision that turns the offer on, whose preflight read the PKCS #12 file with a password
    /// that moved before its commit, keeps what serves and turns its offer.
    ///
    /// Break: `publish` skips `reoffer`.
    #[tokio::test]
    async fn a_kept_pkcs12_certificate_takes_the_turn_of_the_offer() {
        use crate::listeners::tests::offer::{pinned, served_offer};
        let served = Served12::start();
        let second = pinned(served.named(2));
        preflight(&served.listeners, &second);
        set(&served.book, password("secret"));
        served.commit(second);
        assert_eq!(served.leaf(), Some(p256_leaf()));
        assert_eq!(served.problem().as_deref(), Some(PASSWORD_MOVED));
        assert_eq!(
            served_offer(&served.listeners),
            Some((server::tls::ClientOffer::On, 0, 1))
        );
    }
}

/// With the offer of a client certificate on, a reload of the watched files with new content
/// serves the new leaf with the offer, built with the offer in force.
///
/// Break: the watch reload builds with `Off`.
#[tokio::test]
async fn a_reload_serves_the_offer_in_force() {
    use crate::listeners::tests::offer::{Client, pinned, served_offer};
    let dir = tempfile::tempdir().unwrap();
    let (chain, key) = linked(dir.path());
    let serving = Serving::start(&chain, &key);
    let second = pinned(serving.revision(2));
    preflight(&serving.listeners, &second);
    serving.commit(second);
    point(&chain, "1.crt");
    point(&key, "1.key");
    assert_eq!(serving.period(), Watched::Served);
    let client = Client::new(b"dot");
    assert_eq!(client.dot(serving.tls).await, Some(made(1).leaf.clone()));
    assert_eq!(client.asked(), 1);
    assert_eq!(
        served_offer(&serving.listeners),
        Some((server::tls::ClientOffer::On, 0, 1)),
        "the reload built with another offer than the one in force"
    );
}

/// A read of the watch that stores new files between the preflight and the commit of a revision
/// that turns the offer on: the commit keeps the newer read and turns its offer, so the new leaf
/// serves with the offer.
///
/// Break: `publish` skips `reoffer`.
#[tokio::test]
async fn a_read_between_the_preflight_and_the_commit_of_a_turn_takes_the_offer() {
    use crate::listeners::tests::offer::{Client, pinned, served_offer};
    let dir = tempfile::tempdir().unwrap();
    let (chain, key) = linked(dir.path());
    let serving = Serving::start(&chain, &key);
    let second = pinned(serving.revision(2));
    preflight(&serving.listeners, &second);
    point(&chain, "1.crt");
    point(&key, "1.key");
    assert_eq!(serving.period(), Watched::Served);
    serving.commit(second);
    let client = Client::new(b"dot");
    assert_eq!(client.dot(serving.tls).await, Some(made(1).leaf.clone()));
    assert_eq!(
        client.asked(),
        1,
        "the newer read kept the offer of before the turn"
    );
    assert_eq!(
        served_offer(&serving.listeners),
        Some((server::tls::ClientOffer::On, 0, 1))
    );
}

/// A commit with no preflight of its own revision that names other files serves nothing of the
/// files before: the slots wait for the first read of the new ones, and the watch serves them at
/// once.
///
/// Break: an unread commit keeps what serves for any named source.
#[tokio::test]
async fn a_commit_with_no_preflight_of_other_files_waits_for_their_read() {
    let dir = tempfile::tempdir().unwrap();
    let (chain, key) = linked(dir.path());
    let serving = Serving::start(&chain, &key);
    let other = serving_tls(
        2,
        serving.plain,
        &[serving.tls],
        &dir.path().join("1.crt"),
        &dir.path().join("1.key"),
    );
    serving.commit(other);
    assert_eq!(serving.leaf(), None, "the files before still serve");
    assert_eq!(leaf_over_tls(serving.tls).await, None);
    assert_eq!(serving.period(), Watched::Served);
    assert_eq!(leaf_over_tls(serving.tls).await, Some(made(1).leaf.clone()));
}
