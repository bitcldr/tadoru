#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::testing::{fixture, placed};
use super::*;
use std::os::unix::fs::PermissionsExt;

/// What a test runs each time a read opens a file of a source, with the setting that names it.
type Hook = Box<dyn FnMut(&'static str)>;

thread_local! {
    /// The hook of this thread.
    static ON_OPEN: std::cell::RefCell<Option<Hook>> = const { std::cell::RefCell::new(None) };
}

/// Run the hook of this thread for the file of `setting`, which [`Named::open`] calls once the
/// file opened and before its checks and its read.
pub(crate) fn opened(setting: &'static str) {
    ON_OPEN.with(|hook| {
        if let Some(hook) = hook.borrow_mut().as_mut() {
            hook(setting);
        }
    });
}

/// What a test runs between the two opens of [`regular_open`], with the path.
type HandleHook = Box<dyn FnMut(&Path)>;

thread_local! {
    /// What this thread runs after [`regular_open`] judged its handle.
    static ON_HANDLE: std::cell::RefCell<Option<HandleHook>> =
        const { std::cell::RefCell::new(None) };
}

/// Run the hook of this thread for `path`, which [`regular_open`] calls between its two opens.
pub(crate) fn handled(path: &Path) {
    ON_HANDLE.with(|hook| {
        if let Some(hook) = hook.borrow_mut().as_mut() {
            hook(path);
        }
    });
}

thread_local! {
    /// Set by a test to read as if `/proc` were not mounted on this thread.
    static NO_PROC: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// The path of the pinned reopen, or one that is not there where a test of this thread asks.
pub(crate) fn proc_of(through: PathBuf) -> PathBuf {
    match NO_PROC.with(std::cell::Cell::get) {
        true => PathBuf::from("/proc-is-not-mounted-for-this-test/self/fd/0"),
        false => through,
    }
}

/// Each path that [`Pinned::make_durable`] synced, the file and its directory.
static SYNCED: std::sync::Mutex<Vec<PathBuf>> = std::sync::Mutex::new(Vec::new());

/// Note that `path` synced.
pub(crate) fn synced(path: &Path) {
    SYNCED.lock().unwrap().push(path.to_owned());
}

/// Whether `path` synced since the start of the run.
pub(crate) fn was_synced(path: &Path) -> bool {
    SYNCED.lock().unwrap().iter().any(|synced| synced == path)
}

/// The hook of [`on_open`], which ends when this drops.
pub(crate) struct OnOpen;

impl Drop for OnOpen {
    fn drop(&mut self) {
        ON_OPEN.with(|hook| hook.borrow_mut().take());
    }
}

/// Run `hook` on this thread each time a read opens a file of a source, with the setting that
/// names it, until the guard drops. A test moves a file during a read this way.
pub(crate) fn on_open(hook: impl FnMut(&'static str) + 'static) -> OnOpen {
    ON_OPEN.with(|slot| *slot.borrow_mut() = Some(Box::new(hook)));
    OnOpen
}

thread_local! {
    /// What each [`FileBuffer`] dropped on this thread held after its wipe: its length, and
    /// whether every byte was 0.
    static WIPED: std::cell::RefCell<Vec<(usize, bool)>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

/// Note what a [`FileBuffer`] holds after its wipe, which its drop calls.
pub(crate) fn wiped(bytes: &[u8]) {
    WIPED.with(|wiped| {
        wiped
            .borrow_mut()
            .push((bytes.len(), bytes.iter().all(|byte| *byte == 0)));
    });
}

/// What a test sees of the reads of one PKCS #12 file: how many read at once, at most, and a
/// hold that keeps each read inside until the test frees it.
pub(crate) struct Probe {
    inside: std::sync::atomic::AtomicUsize,
    pub(crate) peak: std::sync::atomic::AtomicUsize,
    entered: std::sync::Mutex<std::sync::mpsc::Sender<()>>,
    freed: std::sync::Mutex<std::sync::mpsc::Receiver<()>>,
}

/// The probes by path. A read of another file meets none, so tests that run at once do not
/// see each other.
static PROBES: std::sync::Mutex<Vec<(PathBuf, std::sync::Arc<Probe>)>> =
    std::sync::Mutex::new(Vec::new());

/// Watch the reads of `path`: the answer says when a read entered, and takes one message to
/// free each read.
pub(crate) fn probe(
    path: &Path,
) -> (
    std::sync::Arc<Probe>,
    std::sync::mpsc::Receiver<()>,
    std::sync::mpsc::Sender<()>,
) {
    let (said, entered) = std::sync::mpsc::channel();
    let (free, freed) = std::sync::mpsc::channel();
    let probe = std::sync::Arc::new(Probe {
        inside: std::sync::atomic::AtomicUsize::new(0),
        peak: std::sync::atomic::AtomicUsize::new(0),
        entered: std::sync::Mutex::new(said),
        freed: std::sync::Mutex::new(freed),
    });
    PROBES
        .lock()
        .unwrap()
        .push((path.to_owned(), std::sync::Arc::clone(&probe)));
    (probe, entered, free)
}

/// One read inside a probe, which leaves when it drops.
pub(crate) struct Reading(std::sync::Arc<Probe>);

impl Drop for Reading {
    fn drop(&mut self) {
        self.0
            .inside
            .fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
    }
}

/// The read of a PKCS #12 file at `path` enters its probe, where a test made one: it counts,
/// says so, and waits to be freed, 30 seconds at most.
pub(crate) fn reading(path: &Path) -> Option<Reading> {
    let probe = PROBES
        .lock()
        .unwrap()
        .iter()
        .find(|(probed, _)| probed == path)
        .map(|(_, probe)| std::sync::Arc::clone(probe))?;
    let inside = probe
        .inside
        .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
        + 1;
    probe
        .peak
        .fetch_max(inside, std::sync::atomic::Ordering::SeqCst);
    let _ = probe.entered.lock().unwrap().send(());
    let _ = probe
        .freed
        .lock()
        .unwrap()
        .recv_timeout(std::time::Duration::from_secs(30));
    Some(Reading(probe))
}

/// What the buffers dropped on this thread since the last call held after their wipe.
fn take_wiped() -> Vec<(usize, bool)> {
    WIPED.with(|wiped| std::mem::take(&mut *wiped.borrow_mut()))
}

/// A checked node that names the two files, because only validation builds a `TlsFiles`.
pub(crate) fn node_with(certificate: &Path, key: &Path) -> settings::Node {
    let text = format!(
        "tls_certificate_file = {:?}\ntls_private_key_file = {:?}\n",
        certificate.display().to_string(),
        key.display().to_string()
    );
    let raw: settings::raw::Node = toml::from_str(&text).unwrap();
    settings::Node::validate(raw, Path::new("node.toml")).unwrap()
}

fn files(certificate: &Path, key: &Path) -> TlsFiles {
    node_with(certificate, key).tls_files().unwrap().clone()
}

/// Place a chain at 0644 and a key at 0600, the modes certbot leaves, and load them.
fn loaded(chain: &[u8], key: &[u8]) -> Result<CertifiedKey, Refusal> {
    let dir = tempfile::tempdir().unwrap();
    let chain = placed(dir.path(), "chain.pem", chain, 0o644);
    let key = placed(dir.path(), "key.pem", key, 0o600);
    load(&files(&chain, &key)).map(|loaded| loaded.key)
}

#[test]
fn each_kind_of_key_the_server_takes_is_read() {
    for (chain, key) in [
        ("p256.crt", "p256.key"),
        ("rsa-2048.crt", "rsa-2048.key"),
        ("rsa-2048.crt", "rsa-2048-pkcs1.key"),
    ] {
        let certified = loaded(&fixture(chain), &fixture(key))
            .unwrap_or_else(|refused| panic!("{chain} and {key}: {refused}"));
        assert_eq!(certified.cert.len(), 2, "{chain} is the leaf and the CA");
    }
}

/// The expiry date is read from the leaf. `make.sh` signs for 3650 days, so the leaf expires
/// about ten years from now.
#[test]
fn the_expiry_of_the_leaf_is_read() {
    let dir = tempfile::tempdir().unwrap();
    let chain = placed(dir.path(), "chain.pem", &fixture("p256.crt"), 0o644);
    let key = placed(dir.path(), "key.pem", &fixture("p256.key"), 0o600);
    let expires = load(&files(&chain, &key)).unwrap().validity.expires;
    let left = expires
        .duration_since(std::time::SystemTime::now())
        .expect("the leaf expires in the future");
    let days = left.as_secs() / 86_400;
    assert!((3648..=3650).contains(&days), "{days} days");
}

/// Refusal 1: a file that does not open or does not parse.
#[test]
fn a_file_that_does_not_open_or_parse_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let key = placed(dir.path(), "key.pem", &fixture("p256.key"), 0o600);

    let missing = dir.path().join("missing.pem");
    assert!(matches!(
        load(&files(&missing, &key)),
        Err(Refusal::Unopened {
            setting: "tls_certificate_file",
            ..
        })
    ));
    assert!(matches!(
        load(&files(dir.path(), &key)),
        Err(Refusal::NotAFile {
            setting: "tls_certificate_file",
            ..
        })
    ));
    // A named pipe would block an open that waits for a writer. The preflight must not
    // hang on one.
    let pipe = dir.path().join("pipe");
    let made = std::process::Command::new("mkfifo")
        .arg(&pipe)
        .status()
        .unwrap();
    assert!(made.success());
    assert!(matches!(
        load(&files(&pipe, &key)),
        Err(Refusal::NotAFile {
            setting: "tls_certificate_file",
            ..
        })
    ));

    // Base64 that decodes, to bytes that are not a certificate.
    let garbage = b"-----BEGIN CERTIFICATE-----\nAAECAwQF\n-----END CERTIFICATE-----\n";
    assert!(matches!(
        loaded(garbage, &fixture("p256.key")),
        Err(Refusal::BadLeaf { .. })
    ));
    let broken = b"-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----\n";
    assert!(matches!(
        loaded(broken, &fixture("p256.key")),
        Err(Refusal::NotPem {
            setting: "tls_certificate_file",
            ..
        })
    ));
    let large = vec![b'#'; usize::try_from(LARGEST).unwrap() + 1];
    assert!(matches!(
        loaded(&large, &fixture("p256.key")),
        Err(Refusal::TooLarge {
            setting: "tls_certificate_file",
            ..
        })
    ));
}

/// Refusal 2: a chain with no certificate, or a key file with no key or with two keys.
#[test]
fn a_file_without_its_one_item_is_refused() {
    let key = fixture("p256.key");
    let chain = fixture("p256.crt");
    assert!(matches!(
        loaded(&key, &key),
        Err(Refusal::NoCertificate { .. })
    ));
    assert!(matches!(loaded(&chain, &chain), Err(Refusal::NoKey { .. })));
    let two = [key.as_slice(), fixture("rsa-2048.key").as_slice()].concat();
    assert!(matches!(
        loaded(&chain, &two),
        Err(Refusal::ManyKeys { count: 2, .. })
    ));
}

/// Refusal 3: a key that is not the key of the leaf, which is the first certificate.
#[test]
fn a_key_that_is_not_the_leaf_key_is_refused() {
    assert!(matches!(
        loaded(&fixture("rsa-2048.crt"), &fixture("p256.key")),
        Err(Refusal::Mismatch { .. })
    ));
    // The CA first: the leaf is in the file, but not where a client looks for it.
    let leaf_last = [fixture("ca.crt"), fixture("p256.crt")].concat();
    assert!(matches!(
        loaded(&leaf_last, &fixture("p256.key")),
        Err(Refusal::Mismatch { .. })
    ));
}

/// `der` as a section with the label of a certificate.
pub(crate) fn as_certificate(der: &[u8]) -> Vec<u8> {
    use base64::Engine as _;
    let body = base64::engine::general_purpose::STANDARD.encode(der);
    format!("-----BEGIN CERTIFICATE-----\n{body}\n-----END CERTIFICATE-----\n").into_bytes()
}

/// Each certificate of the file goes to every client, so a file with a good leaf and its key is
/// refused where another section with that label is no certificate: a private key, a certificate that
/// was cut, or one with more bytes behind it. The refusal gives the place of the section and no word
/// of the parser. An issuance of ACME, whose chain the store of the self-signed certificate reads the
/// same way, is refused with the same place. Breaks: a look at the first two certificates alone, the
/// bytes behind a certificate taken, the words of the parser in the refusal.
#[test]
fn a_chain_with_a_section_that_is_no_certificate_is_refused() {
    let (leaf, ca) = (fixture("p256.crt"), fixture("ca.crt"));
    let leaf = leaf.strip_suffix(ca.as_slice()).unwrap();
    let ca_der = CertificateDer::from_pem_slice(&ca).unwrap();
    let key = PrivateKeyDer::from_pem_slice(&fixture("p256.key")).unwrap();
    let more = [ca_der.as_ref(), b"\0"].concat();
    let dir = tempfile::tempdir().unwrap();
    let key_file = placed(dir.path(), "key.pem", &fixture("p256.key"), 0o600);
    for section in [
        as_certificate(key.secret_der()),
        as_certificate(&ca_der[..ca_der.len() - 1]),
        as_certificate(&more),
        as_certificate(b""),
    ] {
        for (chain, place) in [
            ([leaf, &section, &ca].concat(), 2),
            ([leaf, &ca, &section].concat(), 3),
        ] {
            let file = placed(dir.path(), "chain.pem", &chain, 0o644);
            let words = "does not read as an X.509 certificate. The server sends each certificate of \
                         the chain to every client, so nothing else can be there";
            let refused = load(&files(&file, &key_file)).unwrap_err();
            assert_eq!(refused.setting(), "tls_certificate_file");
            assert_eq!(
                refused.to_string(),
                format!(
                    "node.toml: tls_certificate_file names {}, whose certificate {place} {words}",
                    file.display()
                )
            );
            assert_eq!(
                issued(&chain, key.secret_der()).unwrap_err(),
                format!("certificate {place} of the issued chain {words}")
            );
        }
    }
    // The key in the place of the leaf is a leaf that does not parse, as before.
    let first = [&as_certificate(key.secret_der()), leaf].concat();
    assert!(matches!(
        loaded(&first, &fixture("p256.key")),
        Err(Refusal::BadLeaf { .. })
    ));
    // The same sections with nothing between them but certificates serve, in their order.
    let whole = [leaf, &ca, &fixture("rsa-2048.crt")].concat();
    let certified = loaded(&whole, &fixture("p256.key")).unwrap();
    assert_eq!(certified.cert.len(), 4);
    assert_eq!(certified.cert[1], ca_der);
}

/// No start of a certificate is a certificate, whatever its length. Break: a certificate judged by its
/// first bytes.
#[test]
fn no_part_of_a_certificate_is_a_certificate() {
    use acme::der::is_certificate;
    let whole = CertificateDer::from_pem_slice(&fixture("ca.crt")).unwrap();
    assert!(is_certificate(&whole));
    for length in 0..whole.len() {
        assert!(!is_certificate(&whole[..length]), "{length} bytes");
    }
}

/// The mode rule, with group read of the key allowed.
#[test]
fn a_file_with_a_loose_mode_is_refused() {
    let modes = |chain: u32, key: u32| {
        let dir = tempfile::tempdir().unwrap();
        let chain = placed(dir.path(), "chain.pem", &fixture("p256.crt"), chain);
        let key = placed(dir.path(), "key.pem", &fixture("p256.key"), key);
        load(&files(&chain, &key))
    };
    assert!(modes(0o644, 0o640).is_ok(), "a group can read the key");
    assert!(modes(0o444, 0o400).is_ok());
    for (key, forbidden) in [(0o644, 0o004), (0o660, 0o020), (0o601, 0o001)] {
        match modes(0o644, key) {
            Err(Refusal::Mode {
                setting: "tls_private_key_file",
                mode,
                forbidden: named,
                ..
            }) => assert_eq!((mode, named), (key, forbidden)),
            other => panic!("key mode {key:o}: {other:?}"),
        }
    }
    for (chain, forbidden) in [(0o664, 0o020), (0o646, 0o002)] {
        match modes(chain, 0o600) {
            Err(Refusal::Mode {
                setting: "tls_certificate_file",
                forbidden: named,
                ..
            }) => assert_eq!(named, forbidden),
            other => panic!("chain mode {chain:o}: {other:?}"),
        }
    }
    let message = modes(0o644, 0o644).unwrap_err().to_string();
    assert!(message.contains("mode 0644"), "{message}");
}

/// Refusal 4, the owner half. No test process can make a file that another uid owns, so
/// this asks the rule directly.
#[test]
fn a_file_that_another_account_owns_is_refused() {
    let named = Named::new("tls_private_key_file", Path::new("/k.pem"));
    assert!(
        matches!(named.permit(0, 0o600, KEY_MODE, 501), Ok(())),
        "root"
    );
    assert!(
        matches!(named.permit(501, 0o600, KEY_MODE, 501), Ok(())),
        "the service"
    );
    assert!(matches!(
        named.permit(1000, 0o600, KEY_MODE, 501),
        Err(Refusal::Owner {
            owner: 1000,
            service: 501,
            ..
        })
    ));
}

/// Each refusal names the setting of its file, so the refusal of a revision names it beside its
/// words. A file of another owner names the setting that named it, `tls_pkcs12_file` for a PKCS #12
/// file, and a refusal of what a file holds names the file that holds it. Break: give `Owner` the
/// setting `tls_certificate_file` in `Refusal::setting`.
#[test]
fn each_refusal_names_the_setting_of_its_file() {
    let owned = |setting: &'static str| {
        Named::new(setting, Path::new("/f"))
            .permit(1000, 0o600, KEY_MODE, 501)
            .unwrap_err()
    };
    assert_eq!(owned(PKCS12_SETTING).setting(), "tls_pkcs12_file");
    assert_eq!(
        owned("tls_private_key_file").setting(),
        "tls_private_key_file"
    );
    let path = || PathBuf::from("/f");
    for (refusal, setting) in [
        (
            Refusal::NoCertificate { path: path() },
            "tls_certificate_file",
        ),
        (
            Refusal::BadLeaf {
                path: path(),
                reason: String::new(),
            },
            "tls_certificate_file",
        ),
        (
            Refusal::NotACertificate {
                path: path(),
                place: 2,
            },
            "tls_certificate_file",
        ),
        (
            Refusal::Mismatch {
                key: path(),
                certificate: path(),
            },
            "tls_certificate_file",
        ),
        (Refusal::NoKey { path: path() }, "tls_private_key_file"),
        (
            Refusal::ManyKeys {
                path: path(),
                count: 2,
            },
            "tls_private_key_file",
        ),
        (
            Refusal::Unsupported { path: path() },
            "tls_private_key_file",
        ),
        (
            Refusal::ShortRsa {
                path: path(),
                bits: 1024,
            },
            "tls_private_key_file",
        ),
        (Refusal::Pkcs12TooLarge { path: path() }, "tls_pkcs12_file"),
        (
            Refusal::Pkcs12Unopened {
                path: path(),
                unopened: Unopened::Refused,
            },
            "tls_pkcs12_file",
        ),
        (
            Refusal::Pkcs12Judged {
                path: path(),
                leaf: 1,
                judgment: Judgment::Mismatch,
            },
            "tls_pkcs12_file",
        ),
    ] {
        assert_eq!(refusal.setting(), setting, "{refusal}");
    }
}

/// Refusal 5: a key ring refuses, and the RSA floor at the bit.
#[test]
fn a_key_ring_refuses_or_a_short_rsa_key_is_refused() {
    assert!(matches!(
        loaded(&fixture("p521.crt"), &fixture("p521.key")),
        Err(Refusal::Unsupported { .. })
    ));
    assert!(matches!(
        loaded(&fixture("rsa-2047.crt"), &fixture("rsa-2047.key")),
        Err(Refusal::ShortRsa { bits: 2047, .. })
    ));
    let key = |name| PrivateKeyDer::from_pem_slice(&fixture(name)).unwrap();
    assert_eq!(rsa_bits(&key("rsa-2048.key")), Some(2048));
    assert_eq!(rsa_bits(&key("rsa-2048-pkcs1.key")), Some(2048));
    assert_eq!(rsa_bits(&key("rsa-2047.key")), Some(2047));
    assert_eq!(rsa_bits(&key("p256.key")), None);
}

/// A self-signed leaf for `names`, each a DNS name or an IP address, with its key as PEM.
fn leaf_for(names: &[&str]) -> (rcgen::Certificate, rcgen::KeyPair) {
    let key = rcgen::KeyPair::generate().unwrap();
    let params = rcgen::CertificateParams::new(
        names
            .iter()
            .map(|name| (*name).to_owned())
            .collect::<Vec<_>>(),
    )
    .unwrap();
    (params.self_signed(&key).unwrap(), key)
}

/// The discovery report of a node named `dns.home.arpa`, with plain listeners on 127.0.0.1
/// and 127.0.0.2, an encrypted listener on 127.0.0.1 alone, and a local answer of 127.0.0.1,
/// whose set the answer names.
fn discovery() -> tadoru_core::DiscoveryReport {
    let one: std::net::IpAddr = "127.0.0.1".parse().unwrap();
    let two: std::net::IpAddr = "127.0.0.2".parse().unwrap();
    tadoru_core::DiscoveryReport {
        name: Some(String::from("dns.home.arpa")),
        local_answer: vec![one],
        sets: vec![one],
        plain: vec![one, two],
        candidates: vec![one],
        opportunistic: vec![one],
        ..tadoru_core::DiscoveryReport::default()
    }
}

/// A leaf that holds 127.0.0.1 gives `verified` there. A leaf that does not gives
/// `opportunistic` where the answer names a set. An address whose set the answer does not
/// name is `none`, even where the leaf holds it, because a client that asks there gets no
/// record.
#[test]
fn the_address_in_the_certificate_decides_the_upgrade() {
    let one: std::net::IpAddr = "127.0.0.1".parse().unwrap();
    let two: std::net::IpAddr = "127.0.0.2".parse().unwrap();
    let (with, _) = leaf_for(&["dns.home.arpa", "127.0.0.1", "127.0.0.2"]);
    let fitted = fit(with.der(), &discovery()).expect("a report");
    assert!(fitted.for_name);
    assert_eq!(
        fitted.upgrades,
        [
            (one, tadoru_core::Upgrade::Verified),
            (two, tadoru_core::Upgrade::None)
        ]
    );
    assert_eq!(fitted.answered, [(one, true)]);

    let (without, _) = leaf_for(&["dns.home.arpa"]);
    let fitted = fit(without.der(), &discovery()).expect("a report");
    assert!(fitted.for_name);
    assert_eq!(
        fitted.upgrades,
        [
            (one, tadoru_core::Upgrade::Opportunistic),
            (two, tadoru_core::Upgrade::None)
        ]
    );
}

/// A trusted certificate that holds 127.0.0.1 and no DNS name is accepted by the load, and its
/// report says that it is not valid for `tls_server_name`. A client that found the server by
/// its address checks the address alone (RFC 9462 section 4.2).
#[test]
fn a_certificate_of_the_address_alone_is_accepted() {
    let (certificate, key) = leaf_for(&["127.0.0.1"]);
    let dir = tempfile::tempdir().unwrap();
    let chain = placed(dir.path(), "a.crt", certificate.pem().as_bytes(), 0o644);
    let key = placed(dir.path(), "a.key", key.serialize_pem().as_bytes(), 0o600);
    let loaded = load(&files(&chain, &key)).expect("a certificate of an address loads");
    let fitted = fit(&loaded.leaf(), &discovery()).expect("a report");
    assert!(!fitted.for_name, "the certificate holds no name");
    assert_eq!(fitted.upgrades[0].1, tadoru_core::Upgrade::Verified);
}

/// Each candidate set says whether the local answer gives the name its address.
#[test]
fn each_candidate_says_whether_the_name_answers_it() {
    let one: std::net::IpAddr = "127.0.0.1".parse().unwrap();
    let two: std::net::IpAddr = "127.0.0.2".parse().unwrap();
    let report = tadoru_core::DiscoveryReport {
        candidates: vec![one, two],
        ..discovery()
    };
    let (leaf, _) = leaf_for(&["dns.home.arpa"]);
    let fitted = fit(leaf.der(), &report).expect("a report");
    assert_eq!(fitted.answered, [(one, true), (two, false)]);
}

/// An address with an encrypted listener and a matching certificate is still `none` where the
/// answer names no set, such as where the local zones give the name no address.
#[test]
fn an_address_the_answer_does_not_name_is_none() {
    let one: std::net::IpAddr = "127.0.0.1".parse().unwrap();
    let report = tadoru_core::DiscoveryReport {
        local_answer: Vec::new(),
        sets: Vec::new(),
        ..discovery()
    };
    let (leaf, _) = leaf_for(&["dns.home.arpa", "127.0.0.1"]);
    let fitted = fit(leaf.der(), &report).expect("a report");
    assert_eq!(fitted.upgrades[0], (one, tadoru_core::Upgrade::None));
}

/// A set of DoH records alone, whose address the certificate does not hold, is `none`: the
/// opportunistic profile covers DoT and DoQ. The same set reads `verified` where the
/// certificate holds the address.
#[test]
fn a_doh_set_is_opportunistic_for_nobody() {
    let one: std::net::IpAddr = "127.0.0.1".parse().unwrap();
    let report = tadoru_core::DiscoveryReport {
        opportunistic: Vec::new(),
        ..discovery()
    };
    let (named, _) = leaf_for(&["dns.home.arpa"]);
    let fitted = fit(named.der(), &report).expect("a report");
    assert_eq!(fitted.upgrades[0], (one, tadoru_core::Upgrade::None));
    let (address, _) = leaf_for(&["dns.home.arpa", "127.0.0.1"]);
    let fitted = fit(address.der(), &report).expect("a report");
    assert_eq!(fitted.upgrades[0], (one, tadoru_core::Upgrade::Verified));
}

/// A report that names no host has no certificate part.
#[test]
fn no_name_gives_no_certificate_part() {
    let (leaf, _) = leaf_for(&["dns.home.arpa"]);
    assert!(fit(leaf.der(), &tadoru_core::DiscoveryReport::default()).is_none());
}

/// A `chmod` moves the stamp of a file, as a new content does, because a mode decides whether
/// the file serves. The stamp of a file that does not stat is `None`.
#[test]
fn a_change_of_mode_moves_the_stamp() {
    let dir = tempfile::tempdir().unwrap();
    let chain = placed(dir.path(), "chain.pem", &fixture("p256.crt"), 0o644);
    let key = placed(dir.path(), "key.pem", &fixture("p256.key"), 0o600);
    let named = files(&chain, &key);
    let before = Observed::of(&named);
    assert_eq!(before, Observed::of(&named), "nothing changed");
    // The time of a change counts in ticks of the file system, so the mode changes until the
    // raw time moves, within a bound.
    let raw = || {
        let metadata = std::fs::metadata(&key).unwrap();
        (
            (metadata.ctime(), metadata.ctime_nsec()),
            (metadata.mtime(), metadata.mtime_nsec()),
        )
    };
    let (changed, written) = raw();
    let moved = (0..500).any(|turn| {
        let mode = if turn % 2 == 0 { 0o640 } else { 0o600 };
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(mode)).unwrap();
        if raw().0 != changed {
            return true;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
        false
    });
    assert!(
        moved,
        "the file system did not move the ctime of a chmod in 5 seconds"
    );
    assert_eq!(raw().1, written, "a chmod moved the mtime");
    let after = Observed::of(&named);
    assert_eq!(after.certificate, before.certificate);
    assert_ne!(after.key, before.key, "a chmod left the stamp of the key");

    std::fs::remove_file(&key).unwrap();
    assert_eq!(Observed::of(&named).key, None);
}

/// The stamps of a read are those of the descriptors it opened. A link that moves once the key
/// opened leaves the read with the old target, and the stamp says so, while the path now
/// leads to the new one.
#[test]
fn a_read_notes_the_file_that_it_opened() {
    let dir = tempfile::tempdir().unwrap();
    let chain = placed(dir.path(), "chain.pem", &fixture("p256.crt"), 0o644);
    let old = placed(dir.path(), "old.key", &fixture("p256.key"), 0o600);
    let new = placed(dir.path(), "new.key", &fixture("rsa-2048.key"), 0o600);
    let key = dir.path().join("key.pem");
    std::os::unix::fs::symlink(&old, &key).unwrap();
    let named = files(&chain, &key);
    let of_old = Observed::of(&named);

    let link = key.clone();
    let target = new.clone();
    let hook = on_open(move |setting| {
        if setting == "tls_private_key_file" {
            let moved = link.with_extension("moved");
            std::os::unix::fs::symlink(&target, &moved).unwrap();
            std::fs::rename(&moved, &link).unwrap();
        }
    });
    let seen = see(&named, None);
    drop(hook);

    let took = seen
        .loaded
        .expect("the read took the old key, which matches");
    let old_pair = load(&files(&chain, &old)).unwrap();
    assert_eq!(took.content, old_pair.content);
    assert_eq!(seen.observed, of_old);
    assert_ne!(Observed::of(&named), of_old, "the link did not move");
}

/// The password of every PKCS #12 fixture but `p256-empty.p12`.
fn secret() -> Secret {
    Secret::new("secret")
}

/// Place a PKCS #12 fixture at 0600 and read it with `password`.
fn opened_p12(name: &str, password: Password<'_>) -> Result<Loaded, Refusal> {
    let dir = tempfile::tempdir().unwrap();
    let path = placed(dir.path(), "cert.p12", &fixture(name), 0o600);
    see_pkcs12(&path, password).loaded
}

/// The DER of the first certificate of a PEM chain of `make.sh`: the leaf.
fn leaf_of(chain: &str) -> CertificateDer<'static> {
    CertificateDer::pem_slice_iter(&fixture(chain))
        .next()
        .unwrap()
        .unwrap()
}

/// A PKCS #12 file serves its chain, the leaf first, and its key: with the key shrouded, in a
/// clear key bag, and under the empty password where no password is set.
/// Break: read a set password as the empty text.
#[test]
fn a_pkcs12_file_gives_its_chain_and_its_key() {
    let password = secret();
    for name in ["p256.p12", "p256-keybag.p12"] {
        let loaded = opened_p12(name, Password::Set(&password))
            .unwrap_or_else(|refused| panic!("{name}: {refused}"));
        assert_eq!(loaded.key.cert.len(), 2, "{name}: the leaf and the CA");
        assert_eq!(loaded.leaf(), leaf_of("p256.crt"), "{name}");
    }
    let empty = opened_p12("p256-empty.p12", Password::Unset).expect("the empty password");
    assert_eq!(empty.leaf(), leaf_of("p256.crt"));
    let days = empty
        .validity
        .expires
        .duration_since(std::time::SystemTime::now())
        .unwrap()
        .as_secs()
        / 86_400;
    assert!((3648..=3650).contains(&days), "{days} days");
}

/// The digest of a PKCS #12 file is over its bytes with a tag, so it differs from that of the
/// PEM files of the same pair, and two passwords of one file cannot give two digests.
/// Break: drop the tag.
#[test]
fn the_digest_of_a_pkcs12_file_is_its_own() {
    let password = secret();
    let loaded = opened_p12("p256.p12", Password::Set(&password)).unwrap();
    let expected: [u8; 32] = Sha256::new()
        .chain_update(b"pkcs12\0")
        .chain_update(fixture("p256.p12"))
        .finalize()
        .into();
    assert_eq!(loaded.content, expected);
    let pem = loaded_files("p256.crt", "p256.key");
    assert_ne!(loaded.content, pem.content);
}

/// Place a PEM pair of `make.sh` and load it.
fn loaded_files(chain: &str, key: &str) -> Loaded {
    let dir = tempfile::tempdir().unwrap();
    let chain = placed(dir.path(), "chain.pem", &fixture(chain), 0o644);
    let key = placed(dir.path(), "key.pem", &fixture(key), 0o600);
    load(&files(&chain, &key)).unwrap()
}

/// The judge of the PEM files judges the pair of a PKCS #12 file. RSA of 1024 bits is a kind
/// ring refuses, before the floor. RSA of 2047 bits reaches the floor. A key
/// that is not the key of the leaf names the place of the leaf in the file. In `mismatch.p12`
/// the CA is certificate 1 and the leaf certificate 2, so the file order is not the order of
/// the chain.
/// Break: delete the floor (`bits < RSA_BITS`), or the check of `keys_match`, or hand the
/// judge the chain in file order: the CA, whose key is the key of the file, then comes first.
#[test]
fn the_judge_refuses_a_pkcs12_pair_as_it_refuses_pem() {
    let password = secret();
    let judged = |name| match opened_p12(name, Password::Set(&password)) {
        Err(Refusal::Pkcs12Judged { leaf, judgment, .. }) => (leaf, judgment),
        other => panic!("{name}: {other:?}"),
    };
    assert_eq!(judged("rsa-1024.p12").1, Judgment::Unsupported);
    assert_eq!(judged("rsa-2047.p12").1, Judgment::ShortRsa { bits: 2047 });
    assert_eq!(judged("mismatch.p12"), (2, Judgment::Mismatch));
    let message = opened_p12("mismatch.p12", Password::Set(&password))
        .unwrap_err()
        .to_string();
    assert!(
        message.starts_with("node.toml: tls_pkcs12_file names "),
        "{message}"
    );
    assert!(
        message
            .ends_with("cert.p12, whose key is not the key of its leaf, certificate 2 of the file"),
        "{message}"
    );
}

/// The reader of PKCS #12 looks at the two names of a certificate alone, so a CA certificate with a
/// damaged date reaches the judge, which refuses it. `bad-ca.p12` holds it as certificate 1 and the
/// leaf as certificate 2, and the refusal counts along the file. Break: the place along the chain.
#[test]
fn a_pkcs12_chain_with_a_damaged_certificate_is_refused_by_its_place_in_the_file() {
    let refused = opened_p12("bad-ca.p12", Password::Set(&secret())).unwrap_err();
    assert!(
        matches!(
            refused,
            Refusal::Pkcs12Judged {
                leaf: 2,
                judgment: Judgment::NotACertificate { place: 1 },
                ..
            }
        ),
        "{refused:?}"
    );
    assert_eq!(refused.setting(), "tls_pkcs12_file");
    assert!(!refused.by_password());
    let message = refused.to_string();
    assert!(
        message.contains("cert.p12, whose certificate 1 does not read as an X.509 certificate."),
        "{message}"
    );
}

/// An issuance of ACME goes through the same judge, so it now takes the floor of RSA too. The
/// ACME account makes keys of P-256, which pass.
/// Break: route `issued` around the judge.
#[test]
fn an_issued_pair_takes_the_floor_of_rsa() {
    let der = |name| match PrivateKeyDer::from_pem_slice(&fixture(name)).unwrap() {
        PrivateKeyDer::Pkcs8(key) => key.secret_pkcs8_der().to_vec(),
        other => panic!("{name} is not PKCS #8: {other:?}"),
    };
    let refused = issued(&fixture("rsa-2047.crt"), &der("rsa-2047.key")).unwrap_err();
    assert_eq!(
        refused,
        "the issued key is RSA of 2047 bits, and RSA must have at least 2048"
    );
    for (chain, key) in [("p256.crt", "p256.key"), ("rsa-2048.crt", "rsa-2048.key")] {
        let loaded = issued(&fixture(chain), &der(key))
            .unwrap_or_else(|refused| panic!("{chain}: {refused}"));
        assert_eq!(loaded.leaf(), leaf_of(chain), "{chain}");
    }
}

/// An unreadable password refuses before the file opens, so no empty password is tried in its
/// place. A password that is not set is the empty one, which a file under `secret` refuses.
/// Break: read an unreadable password as `Unset`.
#[test]
fn an_unreadable_password_opens_no_file() {
    let opens = std::rc::Rc::new(std::cell::Cell::new(0));
    let counted = std::rc::Rc::clone(&opens);
    let hook = on_open(move |_| counted.set(counted.get() + 1));
    let refused = opened_p12("p256.p12", Password::Unreadable(SecretFault::WrongMode));
    let opened_before = opens.get();
    let unset = opened_p12("p256.p12", Password::Unset);
    drop(hook);
    match refused {
        Err(Refusal::SecretUnreadable {
            fault: SecretFault::WrongMode,
            ..
        }) => {}
        other => panic!("{other:?}"),
    }
    assert_eq!(opened_before, 0, "an unreadable password opened the file");
    assert_eq!(opens.get(), 1);
    assert!(matches!(
        unset,
        Err(Refusal::Pkcs12Unopened {
            unopened: Unopened::Refused,
            ..
        })
    ));
    let message = opened_p12("p256.p12", Password::Unreadable(SecretFault::WrongMode))
        .unwrap_err()
        .to_string();
    assert!(
        message.contains("secrets/node/tls_pkcs12_password is unreadable"),
        "{message}"
    );
}

/// A refusal that the password causes ends with the way to set it, also at a start, when no
/// API runs. A refusal of the file itself does not.
/// Break: give the hint to every refusal of the reader, or to none.
#[test]
fn a_refusal_of_the_password_says_how_to_set_it() {
    let hint = "Set the password with tadoru secret set tls_pkcs12_password, which asks the \
                server while it runs and writes the file with it stopped";
    let unset = opened_p12("p256.p12", Password::Unset)
        .unwrap_err()
        .to_string();
    assert!(unset.ends_with(hint), "{unset}");
    let unreadable = opened_p12("p256.p12", Password::Unreadable(SecretFault::WrongMode))
        .unwrap_err()
        .to_string();
    assert!(unreadable.ends_with(hint), "{unreadable}");
    let password = secret();
    let mismatch = opened_p12("mismatch.p12", Password::Set(&password))
        .unwrap_err()
        .to_string();
    assert!(!mismatch.contains("Set the password"), "{mismatch}");
    let dir = tempfile::tempdir().unwrap();
    let large = placed(dir.path(), "large.p12", &[0x30, 0x80, 0, 0], 0o600);
    let ber = see_pkcs12(&large, Password::Set(&password))
        .loaded
        .unwrap_err()
        .to_string();
    assert!(!ber.contains("Set the password"), "{ber}");
    // The MAC passes with `other`, and a safe is under `secret`: another password fails the MAC,
    // so the hint would send the operator the wrong way.
    let two = std::fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../cert-files/testdata/pkcs12/two-passwords.p12"
    ))
    .unwrap();
    let placed_two = placed(dir.path(), "two.p12", &two, 0o600);
    let other = Secret::new("other");
    let undecrypted = see_pkcs12(&placed_two, Password::Set(&other))
        .loaded
        .unwrap_err();
    assert!(
        matches!(
            undecrypted,
            Refusal::Pkcs12Unopened {
                unopened: Unopened::Undecrypted,
                ..
            }
        ),
        "{undecrypted}"
    );
    assert!(
        !undecrypted.to_string().contains("Set the password"),
        "{undecrypted}"
    );
}

/// No refusal and no `Debug` of a read holds a byte of the password.
/// Break: put the password in the text of `Refusal::Pkcs12Unopened`.
#[test]
fn a_refusal_holds_no_password() {
    let marker = Secret::new("marker-zq7-password");
    let refused = opened_p12("p256.p12", Password::Set(&marker)).unwrap_err();
    assert!(matches!(
        refused,
        Refusal::Pkcs12Unopened {
            unopened: Unopened::Refused,
            ..
        }
    ));
    for text in [refused.to_string(), format!("{refused:?}")] {
        assert!(!text.contains("marker-zq7"), "{text}");
    }
    let seen = format!("{:?}", Password::Set(&marker));
    assert!(!seen.contains("marker-zq7"), "{seen}");
}

/// A PKCS #12 file holds the key, so it takes the checks of a key file, through its
/// descriptor: a group can read it, other users cannot, and it is a regular file that does not
/// block the open.
/// Break: judge the file with `CERTIFICATE_MODE`, or open it without `NONBLOCK`: the open of
/// the pipe then waits for a writer, and the test fails at its deadline of 30 seconds.
#[test]
fn a_pkcs12_file_takes_the_checks_of_a_key_file() {
    let password = secret();
    let with_mode = |mode| {
        let dir = tempfile::tempdir().unwrap();
        let path = placed(dir.path(), "cert.p12", &fixture("p256.p12"), mode);
        see_pkcs12(&path, Password::Set(&password)).loaded
    };
    let readable = with_mode(0o640).expect("a group can read the file");
    assert_eq!(readable.leaf(), leaf_of("p256.crt"));
    for (mode, forbidden) in [(0o604, 0o004), (0o620, 0o020)] {
        match with_mode(mode) {
            Err(Refusal::Mode {
                setting: "tls_pkcs12_file",
                forbidden: named,
                ..
            }) => assert_eq!(named, forbidden),
            other => panic!("mode {mode:o}: {other:?}"),
        }
    }
    let dir = tempfile::tempdir().unwrap();
    assert!(matches!(
        see_pkcs12(dir.path(), Password::Set(&password)).loaded,
        Err(Refusal::NotAFile {
            setting: "tls_pkcs12_file",
            ..
        })
    ));
    // A named pipe would block an open that waits for a writer. The read runs on a thread of
    // its own, so a read that blocks fails this test after 30 seconds rather than hangs it.
    let pipe = dir.path().join("pipe");
    assert!(
        std::process::Command::new("mkfifo")
            .arg(&pipe)
            .status()
            .unwrap()
            .success()
    );
    let (done, read) = std::sync::mpsc::channel();
    let reading = pipe.clone();
    std::thread::spawn(move || {
        let password = secret();
        let refused = matches!(
            see_pkcs12(&reading, Password::Set(&password)).loaded,
            Err(Refusal::NotAFile {
                setting: "tls_pkcs12_file",
                ..
            })
        );
        let _ = done.send(refused);
    });
    let refused = read
        .recv_timeout(std::time::Duration::from_secs(30))
        .expect("the read of a named pipe did not end in 30 seconds");
    assert!(refused, "a named pipe is not a file");
    assert!(matches!(
        see_pkcs12(&dir.path().join("missing.p12"), Password::Set(&password)).loaded,
        Err(Refusal::Unopened {
            setting: "tls_pkcs12_file",
            ..
        })
    ));
}

/// A file larger than `MAX_FILE` by its metadata is refused before any read of its bytes.
/// Break: drop the check of the size of the metadata, and read into the buffer.
#[test]
fn a_pkcs12_file_past_the_bound_is_refused_by_its_size() {
    let password = secret();
    let dir = tempfile::tempdir().unwrap();
    let path = placed(dir.path(), "large.p12", &vec![0x30; MAX_FILE + 1], 0o600);
    take_wiped();
    assert!(matches!(
        see_pkcs12(&path, Password::Set(&password)).loaded,
        Err(Refusal::Pkcs12TooLarge { .. })
    ));
    assert!(
        take_wiped().is_empty(),
        "a buffer was made for a file past the bound"
    );
}

/// The stamp of a read is that of the descriptor that it opened. A link whose target moves
/// once the file opened leaves the read with the old target, which serves, while the path now
/// leads to a file that the judge refuses.
/// Break: open the path again for the read, or stamp the path.
#[test]
fn a_pkcs12_read_takes_the_file_that_it_opened() {
    let password = secret();
    let dir = tempfile::tempdir().unwrap();
    let old = placed(dir.path(), "old.p12", &fixture("p256.p12"), 0o600);
    let new = placed(dir.path(), "new.p12", &fixture("rsa-2047.p12"), 0o600);
    let path = dir.path().join("cert.p12");
    std::os::unix::fs::symlink(&old, &path).unwrap();
    let of_old = Stamp::of(&std::fs::metadata(&old).unwrap());

    let link = path.clone();
    let hook = on_open(move |setting| {
        if setting == "tls_pkcs12_file" {
            let moved = link.with_extension("moved");
            std::os::unix::fs::symlink(&new, &moved).unwrap();
            std::fs::rename(&moved, &link).unwrap();
        }
    });
    let seen = see_pkcs12(&path, Password::Set(&password));
    drop(hook);

    let took = seen
        .loaded
        .expect("the read took the old file, which serves");
    assert_eq!(took.leaf(), leaf_of("p256.crt"));
    assert_eq!(seen.observed.certificate, Some(of_old));
    assert_eq!(seen.observed.key, None);
    assert!(see_pkcs12(&path, Password::Set(&password)).loaded.is_err());
}

/// A source that gives `left` bytes of `0x42`, one at each read, after one read that is
/// interrupted, unless `interrupted` says it came already.
struct Trickle {
    left: usize,
    interrupted: bool,
}

impl Read for Trickle {
    fn read(&mut self, into: &mut [u8]) -> std::io::Result<usize> {
        if !self.interrupted {
            self.interrupted = true;
            return Err(std::io::ErrorKind::Interrupted.into());
        }
        match (self.left, into.first_mut()) {
            (0, _) | (_, None) => Ok(0),
            (_, Some(first)) => {
                *first = 0x42;
                self.left -= 1;
                Ok(1)
            }
        }
    }
}

/// The buffer has its full size, `MAX_FILE` + 1 bytes, before the first read, and the same
/// allocation after it, through short and interrupted reads. A file of `MAX_FILE` bytes reads
/// whole. One byte more, or a source that never ends, fills the buffer and reads as too large.
/// Break: read with `read_to_end` into a `Vec`, or stop at an interrupted read.
#[test]
fn the_buffer_has_its_full_size_and_never_grows() {
    let mut buffer = FileBuffer::new();
    assert_eq!(buffer.bytes.len(), MAX_FILE + 1);
    let before = buffer.bytes.as_ptr();
    buffer
        .fill(Trickle {
            left: 300,
            interrupted: false,
        })
        .unwrap();
    assert_eq!(buffer.bytes.as_ptr(), before);
    assert_eq!(buffer.bytes.len(), MAX_FILE + 1);
    assert_eq!(buffer.content().map(<[u8]>::len), Some(300));

    let mut whole = FileBuffer::new();
    whole.fill(&vec![7; MAX_FILE][..]).unwrap();
    assert_eq!(whole.content().map(<[u8]>::len), Some(MAX_FILE));

    let mut over = FileBuffer::new();
    let before = over.bytes.as_ptr();
    over.fill(&vec![7; MAX_FILE + 1][..]).unwrap();
    assert_eq!(over.content(), None);

    let mut endless = FileBuffer::new();
    endless.fill(std::io::repeat(7)).unwrap();
    assert_eq!(endless.content(), None);
    assert_eq!(over.bytes.as_ptr(), before);
}

/// The buffer is wiped when it drops, whole, on each path that holds a clear key: a file whose
/// key the judge refuses, and a read that fails after the bytes of a key came in.
/// Break: drop the `zeroize` of the drop.
#[test]
fn the_buffer_is_wiped_whole_with_a_clear_key_in_it() {
    let password = secret();
    let file = fixture("mismatch-keybag.p12");
    let key = match PrivateKeyDer::from_pem_slice(&fixture("ca.key")).unwrap() {
        PrivateKeyDer::Pkcs8(key) => key.secret_pkcs8_der().to_vec(),
        other => panic!("ca.key is not PKCS #8: {other:?}"),
    };
    let at = file
        .windows(key.len())
        .position(|window| window == key.as_slice())
        .expect("the file holds the key in the clear");

    take_wiped();
    assert!(matches!(
        opened_p12("mismatch-keybag.p12", Password::Set(&password)),
        Err(Refusal::Pkcs12Judged {
            judgment: Judgment::Mismatch,
            ..
        })
    ));
    assert_eq!(take_wiped(), [(MAX_FILE + 1, true)]);

    /// The bytes of a file up to the end of its key, then an error.
    struct Broken<'a>(&'a [u8]);
    impl Read for Broken<'_> {
        fn read(&mut self, into: &mut [u8]) -> std::io::Result<usize> {
            if self.0.is_empty() {
                return Err(std::io::Error::other("the disk went away"));
            }
            let count = self.0.len().min(into.len());
            into[..count].copy_from_slice(&self.0[..count]);
            self.0 = &self.0[count..];
            Ok(count)
        }
    }
    let mut buffer = FileBuffer::new();
    assert!(buffer.fill(Broken(&file[..at + key.len()])).is_err());
    assert!(
        buffer.bytes[at..at + key.len()] == key[..],
        "the key came in"
    );
    drop(buffer);
    assert_eq!(take_wiped(), [(MAX_FILE + 1, true)]);
}

/// A FIFO at the path of a PKCS #12 file is refused by its metadata before any open, so no I/O
/// reaches it, as none must reach a device whose driver can block in an open. Break: leave the
/// check of the metadata before the open out of `Named::opened`.
// rustix has no `mknodat` on macOS.
#[cfg(not(target_os = "macos"))]
#[test]
fn a_path_that_is_no_regular_file_is_refused_before_its_open() {
    let dir = tempfile::tempdir().unwrap();
    let fifo = dir.path().join("fifo.p12");
    rustix::fs::mknodat(
        rustix::fs::CWD,
        &fifo,
        rustix::fs::FileType::Fifo,
        rustix::fs::Mode::from_raw_mode(0o600),
        0,
    )
    .unwrap();
    let opens = std::rc::Rc::new(std::cell::Cell::new(0));
    let counted = std::rc::Rc::clone(&opens);
    let _hook = on_open(move |_| counted.set(counted.get() + 1));
    let seen = see_pkcs12(&fifo, Password::Unset);
    assert!(
        matches!(seen.loaded, Err(Refusal::NotAFile { .. })),
        "{:?}",
        seen.loaded.err()
    );
    assert_eq!(opens.get(), 0, "the FIFO was opened");
}

/// The path of a PKCS #12 file swapped for a FIFO with no writer between the two opens of
/// [`regular_open`]: the read opens the object that the first open judged, through its handle, so
/// it reads the file, and nothing opens the FIFO. Break: open the path again for the read.
#[cfg(target_os = "linux")]
#[test]
fn a_swap_between_the_two_opens_reaches_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let file = placed(dir.path(), "server.p12", &fixture("p256.p12"), 0o600);
    let swapped = file.clone();
    ON_HANDLE.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(move |path: &Path| {
            if path == swapped {
                std::fs::remove_file(path).unwrap();
                rustix::fs::mknodat(
                    rustix::fs::CWD,
                    path,
                    rustix::fs::FileType::Fifo,
                    rustix::fs::Mode::from_raw_mode(0o600),
                    0,
                )
                .unwrap();
            }
        }));
    });
    let opened = regular_open(&file, Follow::Links, Pinning::Required);
    ON_HANDLE.with(|hook| hook.borrow_mut().take());
    let (mut read, metadata) = opened.unwrap();
    assert!(metadata.is_file());
    let mut bytes = Vec::new();
    std::io::Read::read_to_end(&mut read, &mut bytes).unwrap();
    assert_eq!(bytes, fixture("p256.p12"));
}

/// With no pinned reopen, as where `/proc` is not mounted, a PKCS #12 file is not opened, and the
/// words say that it needs Linux with `/proc`. A PEM file is still read by its path. Break: fall
/// back to the open by the path for a PKCS #12 file.
#[cfg(target_os = "linux")]
#[test]
fn a_pkcs12_file_with_no_pinned_reopen_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let file = placed(dir.path(), "server.p12", &fixture("p256.p12"), 0o600);
    let pem = placed(dir.path(), "server.crt", &fixture("p256.crt"), 0o600);
    NO_PROC.with(|off| off.set(true));
    let seen = see_pkcs12(&file, Password::Set(&Secret::new("secret")));
    let by_path = regular_open(&pem, Follow::Links, Pinning::ByPathToo);
    NO_PROC.with(|off| off.set(false));
    let Err(refused) = seen.loaded else {
        panic!("it opened");
    };
    assert!(
        refused.to_string().contains("needs Linux with /proc"),
        "{refused}"
    );
    assert!(by_path.is_ok());
}

/// A body of base64 that is no key, for the files of [`damaged`]. It holds no digit: [`body_in`] looks
/// for any four bytes in a row, and the time of a log line can hold any four digits.
pub(crate) const BODY: &str = "MIIEvQSyntheticBodyOfNoKeyAtAllZYXWVUTSRQabcdefghijklmnopqrstuvw";

/// Three files of a key that do not read as PEM, each with [`BODY`] or a label of the test in the part
/// that the parser names, and the fixed words of the fault.
pub(crate) fn damaged() -> [(String, &'static str); 3] {
    [
        (
            format!("-----BEGIN PRIVATE KEY-----{BODY}\n-----END PRIVATE KEY-----\n"),
            "a BEGIN line is not five dashes, a label and five dashes",
        ),
        (
            format!("-----BEGIN {BODY}-----\n{BODY}\n"),
            "a section has no END line",
        ),
        (
            format!("-----BEGIN PRIVATE KEY-----\n{BODY}!!\n-----END PRIVATE KEY-----\n"),
            "a section is not base64",
        ),
    ]
}

/// The form of a part of [`BODY`] that `said` holds, or `None`: four bytes in a row as text, or as
/// decimal or hexadecimal numbers with anything between them, or eight characters of the base64 of the
/// body. For captured output, where a test cannot compare the whole text.
pub(crate) fn body_in(said: &str) -> Option<String> {
    use base64::Engine as _;
    // Without what stands between two numbers.
    let joined: String = said
        .replace("\\x", "")
        .replace("0x", "")
        .to_ascii_lowercase()
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .collect();
    let body = BODY.as_bytes();
    let numbers = body.windows(4).flat_map(|four| {
        [
            four.iter().map(u8::to_string).collect::<String>(),
            four.iter().map(|byte| format!("{byte:02x}")).collect(),
        ]
    });
    let text = body.windows(4).map(String::from_utf8_lossy);
    // The body can start at any of the three places of a group of base64.
    let base64: Vec<String> = (0..3)
        .map(|at| base64::engine::general_purpose::STANDARD_NO_PAD.encode(&body[at..]))
        .collect();
    let base64 = base64
        .iter()
        .flat_map(|text| text.as_bytes().windows(8).map(String::from_utf8_lossy));
    numbers
        .filter(|form| joined.contains(form))
        .chain(
            text.chain(base64)
                .filter(|form| said.contains(&**form))
                .map(std::borrow::Cow::into_owned),
        )
        .next()
}

/// [`body_in`] sees each form of a part of the body, and nothing in a line without one. Break: a form
/// left out.
#[test]
fn each_form_of_the_body_is_seen() {
    let part = &BODY.as_bytes()[7..15];
    let hexadecimal: Vec<String> = part.iter().map(|byte| format!("{byte:02x}")).collect();
    let engine = &base64::engine::general_purpose::STANDARD;
    for said in [
        BODY[7..15].to_owned(),
        format!("{part:?}"),
        format!("{part:#?}"),
        format!("{part:02X?}"),
        hexadecimal.concat(),
        hexadecimal.join(":").to_ascii_uppercase(),
        format!("\\x{}", hexadecimal.join("\\x")),
        format!("0x{}", hexadecimal.join(", 0x")),
        base64::Engine::encode(engine, part),
        base64::Engine::encode(engine, format!("-{}", &BODY[7..15])),
        base64::Engine::encode(engine, format!("--{}", &BODY[7..15])),
    ] {
        assert!(body_in(&said).is_some(), "{said}");
    }
    let line =
        "2026-12-24T13:16:21.081465Z  WARN tadoru::listeners::watch: the TLS certificate did not";
    assert_eq!(body_in(line), None);
    // The time of a line can hold any digits, and the port of a listener too.
    let timed =
        "2026-12-24T22:25:23.967895Z  INFO tadoru::listeners: listening address=127.0.0.1:12345";
    assert_eq!(body_in(timed), None);
}

/// A leaf that `x509-parser` does not read gives fixed words, and the refusal of the files holds these
/// alone. Break: the words of the parser in `validity`.
#[test]
fn a_leaf_whose_fields_do_not_read_gives_fixed_words() {
    let key = PrivateKeyDer::from_pem_slice(&fixture("p256.key")).unwrap();
    let signing = rustls::crypto::ring::sign::any_supported_type(&key).unwrap();
    let leaf = CertificateDer::from(BODY.as_bytes().to_vec());
    let read = validity(&CertifiedKey::new(vec![leaf], signing));
    assert_eq!(read.unwrap_err(), "a field of it does not read");
}
