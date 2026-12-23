//! The settle job and the write gate of the client identity: the job settles a store by itself
//! while a zone that is on in the revision in force needs the identity, only a publication and a
//! kept need say whether one does, its pause holds its deadline, a failed open is named only where
//! a zone needs the identity, and the stop drains the writes and refuses new ones. The tests of
//! the key that the clients show build on the fixtures here.

use std::sync::atomic::Ordering;
use std::time::Instant;

use api::transfer_identity::{IdentityAsk, TransferIdentityLook, TransferIdentityRefusal};
use dns_proto::KeyPin;
use front::transfer_identity::{IdentityState, TransferIdentity};

use super::*;

/// The bound of each wait of these tests. None passes by waiting it out.
pub(super) const WAIT: Duration = Duration::from_secs(30);

/// The first pause of the settle job in these tests.
pub(super) const PAUSE: Duration = Duration::from_millis(100);

/// A deadline that no test reaches.
pub(super) fn far() -> Instant {
    Instant::now() + WAIT
}

/// A step of a test inside a call on another thread: the call says that it arrived, then waits to
/// go on, each wait within [`WAIT`]. Where the test ends first, the call goes on at once.
pub(super) struct Step {
    arrived: std::sync::mpsc::Receiver<()>,
    go: std::sync::mpsc::Sender<()>,
}

/// A step and the hook that the call runs.
pub(super) fn step() -> (Step, Box<dyn FnOnce() + Send>) {
    let (arrive, arrived) = std::sync::mpsc::channel();
    let (go, gone) = std::sync::mpsc::channel::<()>();
    let hook = Box::new(move || {
        let _ = arrive.send(());
        let _ = gone.recv_timeout(WAIT);
    });
    (Step { arrived, go }, hook)
}

impl Step {
    /// Wait until the call arrived, within [`WAIT`].
    pub(super) fn arrived(&self, what: &str) {
        assert!(
            self.arrived.recv_timeout(WAIT).is_ok(),
            "{what} did not arrive"
        );
    }

    /// Let the call go on.
    pub(super) fn release(self) {
        let _ = self.go.send(());
    }
}

/// Wait until `check` holds, within [`WAIT`], or fail with `what`.
pub(super) fn until(what: &str, check: impl Fn() -> bool) {
    let end = Instant::now() + WAIT;
    while !check() {
        assert!(Instant::now() < end, "{what}");
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// The store of the client identity under `root`, empty but for its `lock`, with the modes that
/// the store asks for. The path of the lock.
pub(super) fn empty_store(root: &std::path::Path) -> std::path::PathBuf {
    use std::os::unix::fs::PermissionsExt as _;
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

/// The mode of `pki/transfer-client/` under `root`.
pub(super) fn store_mode(root: &std::path::Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt as _;
    let store = root.join("pki").join("transfer-client");
    std::fs::set_permissions(store, std::fs::Permissions::from_mode(mode)).unwrap();
}

/// The `zone.toml` of the secondary `corp` of one primary over TLS, with the flag where `shows`
/// and `enabled = false` where not `on`.
pub(super) fn zone_text(shows: bool, on: bool) -> String {
    format!(
        "name = \"corp.example\"\nkind = \"secondary\"\nprimaries = [\"tls://192.0.2.53\"]\n\
         primary_pins = [\"{}\"]\nprimary_client_certificate = {shows}\n{}",
        KeyPin::new([1; 32]),
        match on {
            true => "",
            false => "enabled = false\n",
        }
    )
}

/// The revision 1 in force of the generations under `root`, whose zone `corp` is as
/// [`zone_text`] says.
pub(super) fn in_force(root: &std::path::Path, shows: bool, on: bool) {
    let zone = root
        .join("generations")
        .join("1")
        .join("zones")
        .join("corp");
    std::fs::create_dir_all(&zone).unwrap();
    std::fs::write(zone.join("zone.toml"), zone_text(shows, on)).unwrap();
    std::fs::write(root.join("generations").join("current"), "1\n").unwrap();
}

/// The snapshot of revision 1 whose zone `corp` is as [`zone_text`] says. A zone that is off is in
/// the set of the snapshot, turned off; a zone that is on is not in it, as a secondary that holds
/// no copy yet.
pub(super) fn snapshot(shows: bool, on: bool) -> settings::Snapshot {
    let raw: settings::raw::Zone = toml::from_str(&zone_text(shows, on)).unwrap();
    let meta = settings::zones::validate_meta(&raw, std::path::Path::new("zone.toml")).unwrap();
    let settings::zones::ZoneKind::Secondary(secondary) = meta.kind() else {
        panic!("a secondary");
    };
    let primaries = secondary.channel().encrypted().unwrap().clone();
    let id = zone::ZoneId::new("corp").unwrap();
    let copies: settings::zones::EncryptedSecondaries =
        [(id.clone(), primaries)].into_iter().collect();
    let zones = match on {
        true => Arc::default(),
        false => {
            let text = "$TTL 300\n@ IN SOA ns1 hostmaster 1 3600 900 604800 300\n@ IN NS ns1\n\
                        ns1 IN A 192.0.2.1\n";
            let apex = dns_proto::Name::from_text("corp.example.").unwrap();
            let zone = zone::Zone::read(id, apex, text)
                .unwrap()
                .with_enabled(false);
            Arc::new(zone::Zones::new(vec![zone], zone::Served::Upstream).unwrap())
        }
    };
    let node: settings::raw::Node = toml::from_str("").unwrap();
    settings::Snapshot::new(
        Revision::new(1),
        settings::Node::validate(node, std::path::Path::new("node.toml")).unwrap(),
        settings::Server::default(),
        settings::Blocking::default(),
        settings::clients::Checked::default(),
        std::collections::BTreeMap::new(),
        zones,
    )
    .with_encrypted_secondaries(Arc::new(copies))
}

/// A runtime, a state root, and a client identity over the handle that `handle` makes there,
/// whose settle job pauses [`PAUSE`] first. Its drop stops the writes, so no job outlives the test
/// in a pause, which the drop of the runtime would wait for.
pub(super) struct Rig {
    pub(super) runtime: tokio::runtime::Runtime,
    pub(super) _dir: tempfile::TempDir,
    pub(super) identity: client_identity::ClientIdentity,
    pub(super) handle: TransferIdentity,
}

impl Rig {
    pub(super) fn new(
        before: impl FnOnce(&std::path::Path),
        handle: impl FnOnce(&std::path::Path) -> TransferIdentity,
    ) -> Self {
        Self::with_live(before, handle, None)
    }

    pub(super) fn with_live(
        before: impl FnOnce(&std::path::Path),
        handle: impl FnOnce(&std::path::Path) -> TransferIdentity,
        live: Option<Arc<settings::Live>>,
    ) -> Self {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap();
        let dir = tempfile::tempdir().unwrap();
        before(dir.path());
        let handle = handle(dir.path());
        let identity = client_identity::ClientIdentity::with_handle(
            handle.clone(),
            dir.path(),
            runtime.handle().clone(),
        );
        let identity = match live {
            Some(live) => identity.with_live(live),
            None => identity,
        };
        *identity.hooks().first_pause.lock().unwrap() = Some(PAUSE);
        Self {
            runtime,
            _dir: dir,
            identity,
            handle,
        }
    }

    /// A rig over a store that the handle opened, with no identity in it.
    pub(super) fn opened() -> Self {
        Self::new(
            |_| {},
            |root| TransferIdentity::open(root, &clock::gate(Duration::ZERO)),
        )
    }

    /// The pin of the identity in force, where one reads.
    pub(super) fn pin(&self) -> Option<KeyPin> {
        match self.handle.state() {
            IdentityState::Ready(identity) => Some(KeyPin::new(identity.fingerprints.public_key)),
            _ => None,
        }
    }

    pub(super) fn settled(&self) -> usize {
        self.identity.hooks().settled.load(Ordering::SeqCst)
    }

    pub(super) fn rounds(&self) -> usize {
        self.identity.hooks().rounds.load(Ordering::SeqCst)
    }

    pub(super) fn started(&self) -> usize {
        self.identity.hooks().started.load(Ordering::SeqCst)
    }
}

impl Drop for Rig {
    fn drop(&mut self) {
        self.identity.stop_writes(&self.runtime);
    }
}

/// The stop drains the writes and refuses new ones: a replace through the door, held right
/// after its commit, keeps `stop_writes` waiting until the test lets it go. After the stop, a make
/// and an open of the door answer busy. Break: `stop_writes` closes the gate and waits for
/// nothing (it returns while the replace runs).
#[test]
fn the_stop_drains_the_writes_and_refuses_new_ones() {
    let rig = Rig::opened();
    rig.handle.ensure(None).unwrap();
    let (inside, hook) = step();
    rig.handle.run_after_the_commit(hook);
    let door = rig.identity.door();
    let replacing = Arc::clone(&door);
    let replace = std::thread::spawn(move || replacing.make(IdentityAsk::Replace, far()).map(drop));
    inside.arrived("the commit of the replace");
    assert_eq!(rig.identity.admitted(), 1);
    std::thread::scope(|scope| {
        let stop = scope.spawn(|| rig.identity.stop_writes(&rig.runtime));
        std::thread::sleep(Duration::from_millis(300));
        let waited = !stop.is_finished();
        inside.release();
        stop.join().unwrap();
        assert!(waited, "the stop did not wait for the replace");
    });
    replace.join().unwrap().unwrap();
    assert_eq!(rig.identity.admitted(), 0);
    for answer in [
        door.make(IdentityAsk::Replace, far()).map(drop),
        door.opened(far()).map(drop),
    ] {
        assert!(
            matches!(&answer, Err(TransferIdentityRefusal::Busy(words)) if words.contains("stopping")),
            "{answer:?}"
        );
    }
}

/// A store whose open failed is named only where a zone that is on in the revision in force
/// needs the identity: `Unasked` with no publication of a need, `Unopened` after one. Break:
/// the door's `known` passes `Unopened` with no need.
#[test]
fn a_failed_open_is_named_only_where_a_zone_that_is_on_needs_the_identity() {
    let lock = std::sync::OnceLock::new();
    let rig = Rig::new(
        |root| {
            let _ = lock.set(empty_store(root));
        },
        |root| {
            TransferIdentity::unopened_bounded(
                root,
                &clock::gate(Duration::ZERO),
                Duration::from_millis(200),
            )
        },
    );
    *rig.identity.hooks().first_pause.lock().unwrap() = Some(WAIT);
    let held = std::fs::File::open(lock.get().unwrap()).unwrap();
    held.lock_shared().unwrap();
    let door = rig.identity.door();
    assert!(door.opened(far()).is_err());
    assert_eq!(door.known(), TransferIdentityLook::Unasked);
    rig.identity.published(&snapshot(true, false));
    assert_eq!(
        door.known(),
        TransferIdentityLook::Unasked,
        "a zone that is off"
    );
    rig.identity.published(&snapshot(true, true));
    assert!(
        matches!(door.known(), TransferIdentityLook::Unopened(_)),
        "{:?}",
        door.known()
    );
}

/// An identity that does not read, in a store that opened, ends the job at once: one round and
/// one open. Break: the job tries again over an identity that does not read (more rounds).
#[test]
fn an_identity_that_does_not_read_ends_the_job_at_once() {
    let rig = Rig::new(
        |root| {
            empty_store(root);
            std::fs::write(
                root.join("pki").join("transfer-client").join("current"),
                "0123456789abcdef\n",
            )
            .unwrap();
        },
        |root| TransferIdentity::unopened(root, &clock::gate(Duration::ZERO)),
    );
    rig.identity.published(&snapshot(true, true));
    until("the job ended", || rig.settled() == 1);
    std::thread::sleep(PAUSE * 4);
    assert_eq!((rig.rounds(), rig.handle.opens()), (1, 1));
    assert!(matches!(rig.handle.state(), IdentityState::Unreadable(_)));
}

/// A revision in force whose only zone with the flag is off starts no job and opens no store,
/// and a failed open of the door, over a store of a wrong mode, is not named and opens nothing
/// again: `known` gives `Unasked`, which the health names as nothing, and the opens stay at 1 for
/// three pauses. Break: `needs_identity` counts the zones that are off (the job opens the
/// store).
#[test]
fn a_zone_that_is_off_alone_starts_no_job_and_names_no_failed_open() {
    let off = snapshot(true, false);
    let live = Arc::new(settings::Live::new(off.clone()));
    let rig = Rig::with_live(
        |root| {
            in_force(root, true, false);
            empty_store(root);
            store_mode(root, 0o755);
        },
        |root| TransferIdentity::unopened(root, &clock::gate(Duration::ZERO)),
        Some(live),
    );
    let identity = &rig.identity;
    identity.published(&off);
    identity.prepare(&off, || {}).unwrap();
    assert_eq!(rig.handle.opens(), 0, "the revision opened the store");
    let door = identity.door();
    assert!(door.opened(far()).is_err());
    assert_eq!(rig.handle.opens(), 1);
    std::thread::sleep(PAUSE * 3);
    assert_eq!(rig.handle.opens(), 1, "a job opened the store again");
    assert_eq!(identity.hooks().started.load(Ordering::SeqCst), 0);
    assert_eq!(door.known(), TransferIdentityLook::Unasked);
}

/// A request that comes while the job ends its last round gives one more round, and a
/// publication that needs nothing ends the job at its next pause. Break: the end of the job
/// takes no request that came during its round (one round).
#[test]
fn a_request_at_the_end_of_the_job_runs_one_more_round() {
    let rig = Rig::opened();
    rig.handle.ensure(None).unwrap();
    let showing = snapshot(true, true);
    let identity = &rig.identity;
    let (at_end, hook) = step();
    *identity.hooks().at_end.lock().unwrap() = Some(hook);
    identity.published(&showing);
    at_end.arrived("the end of the round");
    identity.published(&showing);
    at_end.release();
    until("the job ended", || rig.settled() == 1);
    assert_eq!(rig.rounds(), 2, "the request at the end ran no round");
    assert_eq!(rig.started(), 1);
}

/// A publication that needs nothing ends a job that fails at its next pause.
#[test]
fn a_publication_with_no_need_ends_the_job_at_its_pause() {
    let lock = std::sync::OnceLock::new();
    let rig = Rig::new(
        |root| {
            let _ = lock.set(empty_store(root));
        },
        |root| {
            TransferIdentity::unopened_bounded(
                root,
                &clock::gate(Duration::ZERO),
                Duration::from_millis(100),
            )
        },
    );
    let held = std::fs::File::open(lock.get().unwrap()).unwrap();
    held.lock().unwrap();
    rig.identity.published(&snapshot(true, true));
    until("a round failed", || rig.rounds() >= 1);
    rig.identity.published(&snapshot(false, true));
    until("the job ended", || !rig.identity.running());
    let rounds = rig.rounds();
    std::thread::sleep(PAUSE * 4);
    assert_eq!(rig.rounds(), rounds, "the job went on");
    assert_eq!(rig.settled(), 0);
}

/// The pause of the job holds its deadline past other wakes of its condvar: the drops of
/// admissions of the door during a pause of 1 second do not end it before that second. A close of
/// the gate ends a pause at once. Break: the pause ends at the first wake of the condvar.
#[test]
fn the_pause_holds_its_deadline_past_other_wakes() {
    let lock = std::sync::OnceLock::new();
    let bound = Duration::from_millis(100);
    let rig = Rig::new(
        |root| {
            let _ = lock.set(empty_store(root));
        },
        |root| TransferIdentity::unopened_bounded(root, &clock::gate(Duration::ZERO), bound),
    );
    let pause = Duration::from_secs(1);
    *rig.identity.hooks().first_pause.lock().unwrap() = Some(pause);
    let held = std::fs::File::open(lock.get().unwrap()).unwrap();
    held.lock().unwrap();
    let door = rig.identity.door();
    rig.identity.published(&snapshot(true, true));
    until("the first round", || rig.rounds() == 1);
    let first = Instant::now();
    while rig.rounds() == 1 {
        assert!(first.elapsed() < WAIT, "no second round");
        let _ = door.opened(far());
    }
    assert!(
        first.elapsed() >= pause + bound - Duration::from_millis(50),
        "the pause ended early: {:?}",
        first.elapsed()
    );
    // The third round fails too, and its pause is 2 seconds: the close ends it at once.
    until("the third round", || rig.rounds() == 3);
    let closing = Instant::now();
    rig.identity.stop_writes(&rig.runtime);
    until("the job ended", || !rig.identity.running());
    assert!(
        closing.elapsed() < Duration::from_secs(2),
        "the close waited for the pause: {:?}",
        closing.elapsed()
    );
    assert!(rig.rounds() <= 4);
}

/// A kept need of a start waits for the first publication: its preflight starts no job, since no
/// publication said yet that a zone needs the identity. The publication starts the job, which
/// fails its rounds on a held store and keeps going, and settles it once the store frees. Break:
/// the job reads `live` to stop (with nothing published to `live`, it stops after its first
/// round).
#[test]
fn the_first_publication_requests_the_job() {
    let lock = std::sync::OnceLock::new();
    let rig = Rig::new(
        |root| {
            in_force(root, true, true);
            let _ = lock.set(empty_store(root));
        },
        |root| {
            TransferIdentity::unopened_bounded(
                root,
                &clock::gate(Duration::ZERO),
                Duration::from_millis(100),
            )
        },
    );
    let held = std::fs::File::open(lock.get().unwrap()).unwrap();
    held.lock().unwrap();
    let showing = snapshot(true, true);
    rig.identity.prepare(&showing, || {}).unwrap();
    std::thread::sleep(PAUSE * 3);
    assert_eq!(rig.started(), 0, "a preflight started the job");
    rig.identity.published(&showing);
    until("two rounds", || rig.rounds() >= 2);
    held.unlock().unwrap();
    until("the job settled the store", || rig.settled() == 1);
    assert!(rig.pin().is_some());
    assert_eq!(rig.started(), 1);
}

/// A revision whose preflight keeps the need of the revision in force, and turns on a zone that
/// shows the identity, raises no demand where it is refused after its preflight: the revision in
/// force has that zone off alone. So no job starts, and a failed open is not named, as for a node
/// where no zone that is on needs the identity. Control: the publication of the revision with the
/// zone on names the failed open. Break: the preflight of a kept need sets the demand from its
/// snapshot (the job starts and the failed open is named).
#[test]
fn a_refused_revision_raises_no_demand() {
    let rig = Rig::new(
        |root| {
            in_force(root, true, false);
            empty_store(root);
            store_mode(root, 0o755);
        },
        |root| TransferIdentity::unopened(root, &clock::gate(Duration::ZERO)),
    );
    rig.identity.published(&snapshot(true, false));
    rig.identity.prepare(&snapshot(true, true), || {}).unwrap();
    let door = rig.identity.door();
    assert!(door.opened(far()).is_err());
    std::thread::sleep(PAUSE * 3);
    assert_eq!((rig.started(), rig.rounds()), (0, 0), "a job started");
    assert_eq!(door.known(), TransferIdentityLook::Unasked);
    rig.identity.published(&snapshot(true, true));
    assert!(
        matches!(door.known(), TransferIdentityLook::Unopened(_)),
        "{:?}",
        door.known()
    );
}

/// An identity that does not read warns once for each revision, also where its preflight saw no
/// store open and a read of the API opened it before the job: then the job warns, since the
/// revision did not. A second revision over the open store warns in its preflight, and the job
/// does not warn again. Break: the job warns only where its round opened the store (the first
/// revision warns nothing).
#[test]
fn an_identity_that_does_not_read_warns_once_for_each_revision_in_memory() {
    let rig = Rig::new(
        |root| {
            in_force(root, true, true);
            empty_store(root);
            std::fs::write(
                root.join("pki").join("transfer-client").join("current"),
                "0123456789abcdef\n",
            )
            .unwrap();
        },
        |root| TransferIdentity::unopened(root, &clock::gate(Duration::ZERO)),
    );
    let warnings = || {
        rig.identity
            .hooks()
            .unreadable_warnings
            .load(Ordering::SeqCst)
    };
    let showing = snapshot(true, true);
    rig.identity.prepare(&showing, || {}).unwrap();
    assert_eq!(warnings(), 0, "the preflight saw no store open");
    let door = rig.identity.door();
    assert!(matches!(
        door.opened(far()),
        Ok(TransferIdentityLook::Unreadable(_))
    ));
    rig.identity.published(&showing);
    until("the job ended", || rig.settled() == 1);
    assert_eq!(warnings(), 1, "the first revision");
    let second = settings::Snapshot {
        revision: Revision::new(2),
        ..snapshot(true, true)
    };
    rig.identity.prepare(&second, || {}).unwrap();
    rig.identity.published(&second);
    until("the second job ended", || rig.settled() == 2);
    assert_eq!(warnings(), 2, "the second revision");
}

/// A job of an older revision that comes after the preflight of a newer one warned does not warn
/// again: the warning is claimed by its revision, and the newer one holds it. The job of revision
/// 1 is held before its round, the preflight of revision 2 warns, then the job goes on. Break: the
/// job claims its warning whatever the newer revision said (two lines).
#[test]
fn a_job_of_an_older_revision_does_not_warn_after_a_newer_one() {
    let rig = Rig::new(
        |root| {
            in_force(root, true, true);
            empty_store(root);
            std::fs::write(
                root.join("pki").join("transfer-client").join("current"),
                "0123456789abcdef\n",
            )
            .unwrap();
        },
        |root| TransferIdentity::open(root, &clock::gate(Duration::ZERO)),
    );
    let warnings = || {
        rig.identity
            .hooks()
            .unreadable_warnings
            .load(Ordering::SeqCst)
    };
    let (hold, hook) = step();
    *rig.identity.hooks().hold.lock().unwrap() = Some(hook);
    rig.identity.published(&snapshot(true, true));
    hold.arrived("the round of revision 1");
    let second = settings::Snapshot {
        revision: Revision::new(2),
        ..snapshot(true, true)
    };
    rig.identity.prepare(&second, || {}).unwrap();
    assert_eq!(warnings(), 1, "the preflight of revision 2");
    hold.release();
    until("the job ended", || rig.settled() == 1);
    assert_eq!(warnings(), 1, "the job of revision 1 warned again");
}

/// The `zone.toml` of a secondary catalog zone that is on, over pinned TLS, whose `[member]` shows
/// the client identity where `shows`. No member stands.
fn catalog_text(shows: bool) -> String {
    format!(
        "name = \"catalog.partner.example\"\nkind = \"secondary_catalog\"\n\
         primaries = [\"tls://192.0.2.53\"]\nprimary_pins = [\"{pin}\"]\n\
         member_names = [\"partner.example\"]\n[member]\nprimaries = [\"tls://192.0.2.60\"]\n\
         primary_pins = [\"{pin}\"]\nprimary_client_certificate = {shows}\n",
        pin = KeyPin::new([2; 32])
    )
}

/// The revision 1 in force under `root`, with the catalog of [`catalog_text`] alone.
fn catalog_in_force(root: &std::path::Path, shows: bool) {
    let zone = root
        .join("generations")
        .join("1")
        .join("zones")
        .join("catalog");
    std::fs::create_dir_all(&zone).unwrap();
    std::fs::write(zone.join("zone.toml"), catalog_text(shows)).unwrap();
    std::fs::write(root.join("generations").join("current"), "1\n").unwrap();
}

/// The snapshot of revision 1 with the catalog of [`catalog_text`], which holds no copy yet, and
/// the encrypted secondaries that the reader of a set gives it.
fn catalog_snapshot(shows: bool) -> settings::Snapshot {
    let text = catalog_text(shows);
    let parts = [(
        zone::ZoneId::new("catalog").unwrap(),
        settings::zones::Parts {
            meta: Some(std::borrow::Cow::Borrowed(text.as_str())),
            ..settings::zones::Parts::default()
        },
    )]
    .into_iter()
    .collect();
    let found =
        settings::zones::encrypted_secondaries_in(std::path::Path::new(""), &parts).unwrap();
    let node: settings::raw::Node = toml::from_str("").unwrap();
    settings::Snapshot::new(
        Revision::new(1),
        settings::Node::validate(node, std::path::Path::new("node.toml")).unwrap(),
        settings::Server::default(),
        settings::Blocking::default(),
        settings::clients::Checked::default(),
        std::collections::BTreeMap::new(),
        Arc::default(),
    )
    .with_encrypted_secondaries(Arc::new(found))
}

/// A start with a catalog that is on, whose `[member]` shows the identity and makes no member yet,
/// over an empty store, and over no store at all, as a restore of a backup that leaves the
/// identity out gives: the settle job makes the identity after the start. The control: the same
/// catalog with no flag starts no job. Break: `needing_identity` that skips the tables.
#[test]
fn a_flagged_table_with_no_member_makes_the_identity_at_the_start() {
    for store in [true, false] {
        let rig = Rig::new(
            |root| {
                catalog_in_force(root, true);
                if store {
                    empty_store(root);
                }
            },
            |root| TransferIdentity::unopened(root, &clock::gate(Duration::ZERO)),
        );
        let showing = catalog_snapshot(true);
        rig.identity.prepare(&showing, || {}).unwrap();
        rig.identity.published(&showing);
        until("the job settled the store", || rig.settled() == 1);
        assert!(rig.pin().is_some(), "store {store}");
    }
    let rig = Rig::new(
        |root| {
            catalog_in_force(root, false);
            empty_store(root);
        },
        |root| TransferIdentity::unopened(root, &clock::gate(Duration::ZERO)),
    );
    let plain = catalog_snapshot(false);
    rig.identity.prepare(&plain, || {}).unwrap();
    rig.identity.published(&plain);
    std::thread::sleep(PAUSE * 3);
    assert_eq!(rig.started(), 0, "a catalog with no flag started the job");
    assert!(rig.pin().is_none());
}
