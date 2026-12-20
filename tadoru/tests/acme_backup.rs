//! A backup beside the writer of the ACME store, `acme::Store`: a renewal between the listing of
//! `pki/acme/` and the read of `current` leaves an archive whose restore serves the new
//! certificate, and `tadoru backup` says where the archive holds a copy of `current` at no
//! certificate that the copy holds.

// A test panics where a program would answer, and that is the point of `expect` here: the message
// says which step of the setup failed.
#![allow(clippy::expect_used)]

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};
use tadoru_core::Revision;

mod common;

use acme::store::{OrderRecord, Store};

/// The outer limit of each wait of these tests. It only stops a test that hangs.
const LIMIT: Duration = Duration::from_secs(120);

/// The passphrase of the backups of these tests.
const PASSPHRASE: &str = "a long enough passphrase";

/// A certificate for `dns.example.net`, issued by a new issuer for a new key, written and made
/// the one that serves. The answer is its serial, the name of its directory.
fn serve(store: &Store, order: &str) -> String {
    let (_, key) = acme::der::CertificateKey::generate().expect("a certificate key");
    let issuer = rcgen::Issuer::new(
        rcgen::CertificateParams::new(vec![String::from("issuer.test")]).expect("issuer params"),
        rcgen::KeyPair::generate().expect("an issuer key"),
    );
    let params =
        rcgen::CertificateParams::new(vec![String::from("dns.example.net")]).expect("leaf params");
    let leaf = rcgen::KeyPair::try_from(key.as_slice()).expect("the leaf key");
    let chain = params.signed_by(&leaf, &issuer).expect("a leaf").pem();
    let record = OrderRecord {
        names: vec![String::from("dns.example.net")],
        directory: String::from("https://ca.test/directory"),
        order: String::from(order),
        renewal: None,
    };
    let serial = store
        .write_certificate(chain.as_bytes(), &key, &record)
        .expect("the certificate is written");
    store.make_current(&serial).expect("it serves");
    serial
}

/// What a backup beside a running server copies, with its running revision 1 of one file, which a
/// backup carries before its rename.
fn what(root: &Path) -> state::backup::What {
    state::prune_lock::PruneLock::make(root).expect("the lock of the prune");
    std::fs::create_dir_all(root.join("generations/1")).expect("a generation");
    std::fs::write(root.join("generations/1/server.toml"), "max_retries = 4\n")
        .expect("a file of the generation");
    state::backup::What {
        state_root: root.to_path_buf(),
        carry: state::backup::Carry::These(vec![state::backup::Wanted {
            revision: Revision::new(1),
            files: vec![std::path::PathBuf::from("server.toml")],
        }]),
        telemetry: false,
        passphrase: Some(tadoru_core::Secret::new(PASSPHRASE)),
        revision: Revision::new(1),
        version: String::from("0.1.0"),
        witness: false,
    }
}

/// A new state root with `archive` restored into it.
fn restored(archive: &Path) -> tempfile::TempDir {
    let target = tempfile::tempdir().expect("a target");
    let secret = tadoru_core::Secret::new(PASSPHRASE);
    let staged = state::backup::stage(archive, "0.1.0", Some(&secret)).expect("it stages");
    let pinned = state::backup::PinnedRoot::open(target.path()).expect("the target opens");
    state::backup::put_in_place(&staged, &pinned).expect("it restores");
    target
}

/// The test with the writer of the server: certificate B serving. Between the listing and the read
/// of `current`, a renewal writes C, makes it serve, and prunes all but C and B, as the renewal
/// task does, which removes nothing here. The archive holds C whole, so a restore of it serves C,
/// with B as the one before. Break: keep a try whose `current` was renamed over after its open (the
/// checks of a file in `state::backup::acme`); the restore then serves B.
#[cfg(debug_assertions)]
#[test]
fn a_renewal_during_a_backup_keeps_the_certificate_that_serves() {
    use state::backup::acme::hooks::{Point, pause, run_at};
    let root = tempfile::tempdir().expect("a state root");
    let store = Store::new(root.path());
    let b = serve(&store, "https://ca.test/order/b");
    let mut renewal = Some((store.clone(), b.clone()));
    let served = std::sync::Arc::new(std::sync::Mutex::new(None));
    let new = std::sync::Arc::clone(&served);
    pause(false);
    run_at(Some(Box::new(move |point: Point<'_>| {
        if point == Point::Reading(1, Path::new("pki/acme/current"))
            && let Some((store, b)) = renewal.take()
        {
            let c = serve(&store, "https://ca.test/order/c");
            store.prune(&c, Some(&b)).expect("the prune");
            *new.lock().expect("one writer") = Some(c);
        }
    })));
    let archives = tempfile::tempdir().expect("a directory for the archive");
    let archive = archives.path().join("archive.tar.gz");
    let backed = state::backup::write(&what(root.path()), &archive);
    run_at(None);
    pause(true);
    let backed = backed.expect("the backup holds on its second try");
    assert_eq!(backed.acme_unserved, None);
    let c = served
        .lock()
        .expect("one writer")
        .clone()
        .expect("the renewal ran");
    assert_eq!(
        Store::new(root.path())
            .current()
            .expect("it reads")
            .expect("C serves")
            .serial,
        c
    );
    let target = restored(&archive);
    let serving = Store::new(target.path())
        .current()
        .expect("the restored store reads")
        .expect("a certificate serves");
    assert_eq!(serving.serial, c);
    assert_eq!(serving.order.order, "https://ca.test/order/c");
    assert!(
        target
            .path()
            .join("pki/acme/certificates")
            .join(&b)
            .is_dir(),
        "B stays as the one before"
    );
}

/// A `current` with two newlines at its end serves through `acme::Store`, so a backup takes it as a
/// `current` at a whole certificate, with no report, and a restore serves it.
/// Break: take one newline off alone in the check of `current`; the backup then reports a
/// `current` at nothing.
#[test]
fn a_current_with_two_newlines_goes_in_as_one_that_serves() {
    let root = tempfile::tempdir().expect("a state root");
    let store = Store::new(root.path());
    let b = serve(&store, "https://ca.test/order/b");
    std::fs::write(root.path().join("pki/acme/current"), format!("{b}\n\n")).expect("current");
    assert_eq!(
        store.current().expect("it reads").expect("B serves").serial,
        b
    );
    let archives = tempfile::tempdir().expect("a directory for the archive");
    let archive = archives.path().join("archive.tar.gz");
    let backed = state::backup::write(&what(root.path()), &archive).expect("the backup");
    assert_eq!(backed.acme_unserved, None);
    let target = restored(&archive);
    let serving = Store::new(target.path())
        .current()
        .expect("the restored store reads")
        .expect("a certificate serves");
    assert_eq!(serving.serial, b);
}

/// `tadoru` with `args`, on the data root `dir`.
fn tadoru(dir: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_tadoru"));
    command
        .arg("--data-dir")
        .arg(dir)
        .arg("--runtime-dir")
        .arg(dir.join("run"));
    command
}

/// Start the server on `dir` once, so it adopts its default files, and stop it.
fn started_once(dir: &Path) {
    let listen = format!("127.0.0.1:{}", common::port());
    std::fs::create_dir_all(dir.join("config")).expect("the config root");
    std::fs::create_dir_all(dir.join("run")).expect("the runtime root");
    std::fs::write(
        dir.join("config/node.toml"),
        format!("listen = [\"{listen}\"]\nmetrics_listen = \"\"\nclock_grace_minutes = 0\n"),
    )
    .expect("node.toml");
    let log = std::fs::File::create(dir.join("server.log")).expect("the log");
    let mut server = tadoru(dir)
        .stdout(Stdio::from(log.try_clone().expect("the log twice")))
        .stderr(log)
        .spawn()
        .expect("the server starts");
    let began = Instant::now();
    while std::os::unix::net::UnixStream::connect(dir.join("run/api.sock")).is_err() {
        let ended = server.try_wait().expect("a status");
        assert!(
            ended.is_none() && began.elapsed() < LIMIT,
            "no socket: {}",
            std::fs::read_to_string(dir.join("server.log")).unwrap_or_default()
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    server.kill().expect("the server stops");
    server.wait().expect("it is reaped");
}

/// `tadoru backup` with the server stopped, of a store whose `current` names a certificate that is
/// not there: the backup writes the archive and says that the copy in it has `current` at nothing.
/// Break: print no line for it.
#[test]
fn a_backup_says_where_current_names_no_certificate() {
    let dir = tempfile::tempdir().expect("a data root");
    started_once(dir.path());
    let passphrase = dir.path().join("passphrase");
    std::fs::write(&passphrase, PASSPHRASE).expect("the passphrase");
    let store: PathBuf = dir.path().join("state/pki/acme");
    std::fs::create_dir_all(&store).expect("the store");
    std::fs::write(store.join("current"), "0c-01\n").expect("a current at nothing");
    let archive = dir.path().join("archive.tar.gz");
    let mut backup = tadoru(dir.path())
        .arg("backup")
        .arg("--output")
        .arg(&archive)
        .arg("--passphrase-file")
        .arg(&passphrase)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("the backup starts");
    let began = Instant::now();
    while backup.try_wait().expect("a status").is_none() {
        if began.elapsed() > LIMIT {
            let _ = backup.kill();
            let _ = backup.wait();
            panic!("the backup did not end in {LIMIT:?}");
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let backed = backup.wait_with_output().expect("its output");
    assert!(backed.status.success(), "{backed:?}");
    let said = String::from_utf8(backed.stdout).expect("the report is text");
    let line = format!(
        "the archive holds a copy of {} that names no ACME certificate whose files the copy \
         holds, as the store stood when the backup read it",
        store.join("current").display()
    );
    assert!(said.contains(&line), "{said}");
    assert!(archive.exists());
}
