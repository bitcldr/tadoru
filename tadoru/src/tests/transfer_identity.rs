//! The client identity of transfers in the preflight of a revision that names
//! `primary_client_certificate`: the check half makes nothing, the bind half makes it after the
//! binds, a new need over a store that a backup holds or that cannot be written refuses the
//! revision and gives its sockets back, and a need that the revision in force keeps never waits
//! under the lock: it warns, and the identity is made beside the revision.

use std::os::unix::fs::PermissionsExt as _;
use std::time::Instant;

use front::transfer_identity::{IdentityState, TransferIdentity};

use super::*;

/// The encrypted secondary `corp` of one primary over TLS, with `lines` after it.
fn encrypted(lines: &str) -> settings::zones::EncryptedSecondaries {
    let text = format!(
        "name = \"corp.example\"\nkind = \"secondary\"\nprimaries = [\"tls://192.0.2.53\"]\n\
         primary_pins = [\"{}\"]\n{lines}",
        dns_proto::KeyPin::new([1; 32])
    );
    let raw: settings::raw::Zone = toml::from_str(&text).unwrap();
    let meta = settings::zones::validate_meta(&raw, std::path::Path::new("zone.toml")).unwrap();
    let settings::zones::ZoneKind::Secondary(secondary) = meta.kind() else {
        panic!("a secondary");
    };
    let primaries = secondary.channel().encrypted().unwrap().clone();
    [(zone::ZoneId::new("corp").unwrap(), primaries)]
        .into_iter()
        .collect()
}

/// The snapshot of revision 2 that listens on `listen`, with the encrypted secondaries `copies`.
fn snapshot(
    listen: SocketAddr,
    copies: settings::zones::EncryptedSecondaries,
) -> settings::Snapshot {
    let node: settings::raw::Node = toml::from_str(&format!("listen = [\"{listen}\"]\n")).unwrap();
    settings::Snapshot::new(
        Revision::new(2),
        settings::Node::validate(node, std::path::Path::new("node.toml")).unwrap(),
        settings::Server::default(),
        settings::Blocking::default(),
        settings::clients::Checked::default(),
        std::collections::BTreeMap::new(),
        Arc::default(),
    )
    .with_encrypted_secondaries(Arc::new(copies))
}

/// A runtime and a `Reload` over the state root `dir`, whose identity is `identity` where given.
fn reload_over(
    dir: &tempfile::TempDir,
    identity: Option<TransferIdentity>,
) -> (tokio::runtime::Runtime, Reload) {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();
    let base = test_reload(&runtime, dir.path());
    let reload = match identity {
        Some(identity) => Reload {
            client_identity: client_identity::ClientIdentity::with_handle(
                identity,
                dir.path(),
                runtime.handle().clone(),
            ),
            ..base
        },
        None => base,
    };
    (runtime, reload)
}

/// The store of the client identity under `root`, empty but for its `lock`, as a server left it,
/// with the modes that the store asks for. The path of the lock.
fn empty_store(root: &std::path::Path) -> std::path::PathBuf {
    let store = root.join("pki").join("transfer-client");
    std::fs::create_dir_all(&store).unwrap();
    for directory in [root.join("pki"), store.clone()] {
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let lock = store.join("lock");
    std::fs::write(&lock, b"").unwrap();
    std::fs::set_permissions(&lock, std::fs::Permissions::from_mode(0o600)).unwrap();
    lock
}

/// The revision in force of the generations under `root`: revision 1, with `corp` naming the key
/// where `shows`.
fn in_force(root: &std::path::Path, shows: bool) {
    let zone = root
        .join("generations")
        .join("1")
        .join("zones")
        .join("corp");
    std::fs::create_dir_all(&zone).unwrap();
    let key = match shows {
        true => "primary_client_certificate = true\n",
        false => "",
    };
    std::fs::write(
        zone.join("zone.toml"),
        format!(
            "name = \"corp.example\"\nkind = \"secondary\"\nprimaries = [\"tls://192.0.2.53\"]\n{key}"
        ),
    )
    .unwrap();
    std::fs::write(root.join("generations").join("current"), "1\n").unwrap();
}

/// The pin of the identity of `reload`, where it is ready.
fn pin_of(reload: &Reload) -> Option<[u8; 32]> {
    match reload.client_identity.handle().state() {
        IdentityState::Ready(identity) => Some(identity.fingerprints.public_key),
        _ => None,
    }
}

/// A dry run of a revision that names the key leaves `pki/transfer-client/` as it is, and the
/// revision itself makes the identity, whose pin a second revision keeps. The control: an
/// encrypted zone with `primary_client_certificate = false` makes nothing. Breaks: the check half
/// calls `ensure`; the bind half skips it.
#[test]
fn a_dry_run_makes_nothing_and_the_revision_makes_the_identity() {
    let dir = tempfile::tempdir().unwrap();
    let (_runtime, reload) = reload_over(&dir, None);
    let store = dir.path().join("pki").join("transfer-client");
    let without = snapshot(
        listeners::testing::free_address(),
        encrypted("primary_client_certificate = false\n"),
    );
    reload.bind_for(&without).unwrap();
    assert!(!store.exists(), "a zone without the key made the identity");
    let with = snapshot(
        listeners::testing::free_address(),
        encrypted("primary_client_certificate = true\n"),
    );
    reload.check_for(&with).map(drop).unwrap();
    assert!(!store.exists(), "the dry run made the identity");
    reload.bind_for(&with).unwrap();
    let pin = pin_of(&reload).expect("the revision made the identity");
    assert!(store.join("current").exists());
    let again = snapshot(
        listeners::testing::free_address(),
        encrypted("primary_client_certificate = true\n"),
    );
    reload.bind_for(&again).unwrap();
    assert_eq!(pin_of(&reload), Some(pin));
}

/// A revision whose bind fails makes no identity: the make comes after every bind. Break: the make
/// before the binds.
#[test]
fn a_refused_bind_makes_no_identity() {
    let dir = tempfile::tempdir().unwrap();
    let (_runtime, reload) = reload_over(&dir, None);
    let held = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let with = snapshot(
        held.local_addr().unwrap(),
        encrypted("primary_client_certificate = true\n"),
    );
    match reload.bind_for(&with) {
        Err(config::MachineRefusal::Bind(_)) => {}
        other => panic!("not a refused bind: {:?}", other.map(drop)),
    }
    assert!(!dir.path().join("pki").join("transfer-client").exists());
}

/// An identity that does not read warns, with the zone in the line, and refuses no revision: for a
/// new need, on a handle that opened the store and on one that no need opened yet, and for one
/// that the revision in force keeps. Break: an identity that does not read refuses the revision.
#[test]
fn an_identity_that_does_not_read_warns_and_refuses_nothing() {
    for (kept, open) in [(false, false), (false, true), (true, true)] {
        let dir = tempfile::tempdir().unwrap();
        empty_store(dir.path());
        std::fs::write(
            dir.path()
                .join("pki")
                .join("transfer-client")
                .join("current"),
            "0123456789abcdef\n",
        )
        .unwrap();
        in_force(dir.path(), kept);
        let gate = clock::gate(std::time::Duration::ZERO);
        let identity = open.then(|| TransferIdentity::open(dir.path(), &gate));
        let (_runtime, reload) = reload_over(&dir, identity);
        let state = reload.client_identity.handle().state();
        match open {
            true => assert!(matches!(state, IdentityState::Unreadable(_)), "{kept}"),
            false => assert!(matches!(state, IdentityState::Unasked), "{kept}"),
        }
        let with = snapshot(
            listeners::testing::free_address(),
            encrypted("primary_client_certificate = true\n"),
        );
        let lines = aname::testing::Kept::default();
        let bound =
            tracing::subscriber::with_default(lines.subscriber(tracing::Level::WARN), || {
                reload.bind_for(&with)
            });
        bound.unwrap();
        let text = lines.text();
        assert!(
            text.contains("zone corp shows the client identity of transfers, which does not read"),
            "{kept} {open}: {text}"
        );
    }
}

/// A new need over a store that a backup holds is refused within the bound of the handle, with the
/// words of the store, and the port that the revision bound is free again after it. The control:
/// with the lock let go, the same revision makes the identity, and its port stays bound for the
/// commit. Breaks: a busy store warns; the sockets stay after the refusal.
#[test]
fn a_new_need_over_a_held_store_is_refused_and_gives_its_sockets_back() {
    let dir = tempfile::tempdir().unwrap();
    let lock = empty_store(dir.path());
    let gate = clock::gate(std::time::Duration::ZERO);
    let identity = TransferIdentity::open_bounded(dir.path(), &gate, Duration::from_secs(1));
    assert!(matches!(identity.state(), IdentityState::Absent));
    let (_runtime, reload) = reload_over(&dir, Some(identity));
    let held = std::fs::File::open(&lock).unwrap();
    held.lock().unwrap();
    let listen = listeners::testing::free_address();
    let with = snapshot(listen, encrypted("primary_client_certificate = true\n"));
    match reload.bind_for(&with) {
        Err(config::MachineRefusal::Node(words)) => {
            assert!(
                words.starts_with("zones/corp/zone.toml: primary_client_certificate is true, and "),
                "{words}"
            );
            assert!(words.contains("transfer-client/lock"), "{words}");
        }
        other => panic!("not a refusal of the node: {:?}", other.map(drop)),
    }
    // The refusal gave the sockets of its preflight back.
    drop(std::net::TcpListener::bind(listen).expect("the port of the refused revision is free"));
    held.unlock().unwrap();
    reload.bind_for(&with).unwrap();
    assert!(pin_of(&reload).is_some());
    assert!(
        std::net::TcpListener::bind(listen).is_err(),
        "the candidate of the control holds its port"
    );
}

/// The first need of a handle that opened no store, over a store that a backup holds, opens the
/// store once: the open, the wait for its flock and the make share the one deadline of the need,
/// which the tests of the handle read. The refusal comes after the bound, 3 seconds here, and the
/// time alone only catches a hang. Break: the first need opens the store with a deadline of its
/// own, then opens it again in the make.
#[test]
fn a_first_new_need_over_a_held_store_waits_one_bound() {
    let dir = tempfile::tempdir().unwrap();
    let lock = empty_store(dir.path());
    let gate = clock::gate(std::time::Duration::ZERO);
    let bound = Duration::from_secs(3);
    let identity = TransferIdentity::unopened_bounded(dir.path(), &gate, bound);
    assert!(!identity.store_opened());
    let (_runtime, reload) = reload_over(&dir, Some(identity.clone()));
    let held = std::fs::File::open(&lock).unwrap();
    held.lock().unwrap();
    let with = snapshot(
        listeners::testing::free_address(),
        encrypted("primary_client_certificate = true\n"),
    );
    let started = Instant::now();
    let refused = reload.bind_for(&with);
    let waited = started.elapsed();
    match refused {
        Err(config::MachineRefusal::Node(words)) => {
            assert!(words.contains("transfer-client/lock"), "{words}");
        }
        other => panic!("not a refusal of the node: {:?}", other.map(drop)),
    }
    assert_eq!(identity.opens(), 1, "the need opened the store twice");
    assert!(
        waited >= bound,
        "the need did not wait for the store: {waited:?}"
    );
    assert!(
        waited < bound + Duration::from_secs(30),
        "the need hung: {waited:?}"
    );
}

/// A new need over a store that does not open, here `pki/transfer-client/` of mode 0755, is
/// refused with fixed words and no reason, and the port that the revision bound is free again
/// after it. No identity of such a store serves. The control: with the mode right, the same
/// revision makes the identity. Break: a store that did not open warns as an identity that does
/// not read.
#[test]
fn a_new_need_over_a_store_that_does_not_open_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    empty_store(dir.path());
    let store = dir.path().join("pki").join("transfer-client");
    std::fs::set_permissions(&store, std::fs::Permissions::from_mode(0o755)).unwrap();
    let (_runtime, reload) = reload_over(&dir, None);
    let listen = listeners::testing::free_address();
    let with = snapshot(listen, encrypted("primary_client_certificate = true\n"));
    match reload.bind_for(&with) {
        Err(config::MachineRefusal::Node(words)) => assert_eq!(
            words,
            "zones/corp/zone.toml: primary_client_certificate is true, and the store of the \
             client identity of transfers did not open"
        ),
        other => panic!("not a refusal of the node: {:?}", other.map(drop)),
    }
    drop(std::net::TcpListener::bind(listen).expect("the port of the refused revision is free"));
    std::fs::set_permissions(&store, std::fs::Permissions::from_mode(0o700)).unwrap();
    reload.bind_for(&with).unwrap();
    assert!(pin_of(&reload).is_some());
}

/// A store whose open failed, here for a directory of a wrong mode, leaves the identity unreadable
/// with no store open. Once the mode is right again, a need that the revision in force keeps opens
/// the store beside the revision and makes the identity. Break: a kept need only warns where the
/// open of the store failed.
#[test]
fn a_kept_need_opens_again_a_store_whose_open_failed() {
    let dir = tempfile::tempdir().unwrap();
    empty_store(dir.path());
    in_force(dir.path(), true);
    let store = dir.path().join("pki").join("transfer-client");
    std::fs::set_permissions(&store, std::fs::Permissions::from_mode(0o755)).unwrap();
    let gate = clock::gate(std::time::Duration::ZERO);
    let identity = TransferIdentity::open(dir.path(), &gate);
    assert!(
        matches!(identity.state(), IdentityState::Unreadable(_)),
        "{:?}",
        identity.state().word()
    );
    assert!(!identity.store_opened());
    let (_runtime, reload) = reload_over(&dir, Some(identity));
    std::fs::set_permissions(&store, std::fs::Permissions::from_mode(0o700)).unwrap();
    let with = snapshot(
        listeners::testing::free_address(),
        encrypted("primary_client_certificate = true\n"),
    );
    // The publication of the revision in force says that a zone needs the identity.
    reload.client_identity.published(&with);
    reload.bind_for(&with).unwrap();
    let until = Instant::now() + Duration::from_secs(30);
    while pin_of(&reload).is_none() {
        assert!(
            Instant::now() < until,
            "the make beside the revision did not end: {:?}",
            reload.client_identity.handle().state().word()
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(store.join("current").exists());
}

/// A need that the revision in force keeps never waits for the store under the lock: over a store
/// that a backup holds, on a handle that would wait 60 seconds, the preflight ends within 2
/// seconds with a warning, and starts one make beside the revision, which makes the identity once
/// the lock goes. A second preflight while it waits starts no second make. Breaks: a kept need
/// calls `ensure` under the lock; a kept need starts no make; the make starts twice.
#[test]
fn a_kept_need_over_a_held_store_waits_for_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let lock = empty_store(dir.path());
    in_force(dir.path(), true);
    let gate = clock::gate(std::time::Duration::ZERO);
    let identity = TransferIdentity::open_bounded(dir.path(), &gate, Duration::from_secs(60));
    let (_runtime, reload) = reload_over(&dir, Some(identity));
    let held = std::fs::File::open(&lock).unwrap();
    held.lock().unwrap();
    // The publication of the revision in force says that a zone needs the identity, and starts
    // the make beside it.
    reload.client_identity.published(&snapshot(
        listeners::testing::free_address(),
        encrypted("primary_client_certificate = true\n"),
    ));
    let lines = aname::testing::Kept::default();
    let started = Instant::now();
    tracing::subscriber::with_default(lines.subscriber(tracing::Level::WARN), || {
        for _ in 0..2 {
            let with = snapshot(
                listeners::testing::free_address(),
                encrypted("primary_client_certificate = true\n"),
            );
            reload.bind_for(&with).unwrap();
        }
    });
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "{:?}",
        started.elapsed()
    );
    assert!(
        lines
            .text()
            .contains("the client identity of transfers is not made yet"),
        "{}",
        lines.text()
    );
    assert_eq!(
        reload
            .client_identity
            .hooks()
            .started
            .load(std::sync::atomic::Ordering::SeqCst),
        1
    );
    assert!(pin_of(&reload).is_none());
    held.unlock().unwrap();
    let until = Instant::now() + Duration::from_secs(30);
    while pin_of(&reload).is_none() {
        assert!(
            Instant::now() < until,
            "the make beside the revision did not end"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// The variable that tells the child of [`a_new_need_over_a_store_that_cannot_be_written_is_refused`]
/// its state root.
const CHILD_ROOT: &str = "TADORU_TEST_IDENTITY_ROOT";

/// The line that the child prints once its checks passed.
const CHILD_DONE: &str = "the child refused the unwritten identity";

/// A new need over a store that the files cannot grow in is refused with the words of
/// `MakeError::Unwritten`, which name `key.pem` and `EFBIG`. The child runs under `ulimit -f 0`,
/// which holds root too, with `SIGXFSZ` ignored, so the write of the key fails after a valid open.
/// The parent makes every file first, and reads the end of the child from its pipe. Break: an
/// unwritten identity warns.
#[test]
fn a_new_need_over_a_store_that_cannot_be_written_is_refused() {
    if let Some(root) = std::env::var_os(CHILD_ROOT) {
        let root = std::path::PathBuf::from(root);
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap();
        let reload = test_reload(&runtime, &root);
        let with = snapshot(
            listeners::testing::free_address(),
            encrypted("primary_client_certificate = true\n"),
        );
        match reload.bind_for(&with) {
            Err(config::MachineRefusal::Node(words)) => {
                assert!(
                    words.starts_with(
                        "zones/corp/zone.toml: primary_client_certificate is true, and the client \
                         identity of transfers could not be written: "
                    ),
                    "{words}"
                );
                assert!(words.contains("key.pem"), "{words}");
                assert!(words.contains("File too large"), "{words}");
            }
            other => panic!("not a refusal of the node: {:?}", other.map(drop)),
        }
        println!("{CHILD_DONE}");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    empty_store(dir.path());
    let output = std::process::Command::new("sh")
        .arg("-c")
        .arg("trap '' XFSZ; ulimit -f 0 && exec \"$0\" --exact \"$1\" --test-threads 1 --nocapture")
        .arg(std::env::current_exe().unwrap())
        .arg("tests::transfer_identity::a_new_need_over_a_store_that_cannot_be_written_is_refused")
        .env(CHILD_ROOT, dir.path())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{stdout}\n{stderr}");
    assert!(stdout.contains(CHILD_DONE), "{stdout}\n{stderr}");
}
