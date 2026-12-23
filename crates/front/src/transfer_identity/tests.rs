//! The client identity of transfers on a real directory: what a make writes, what a start reads
//! back, what a stopped process and a failed call leave, and what no value prints.

use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};

use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject as _;
use sha2::{Digest as _, Sha256};

use super::*;
use crate::self_signed::Step;
use crate::self_signed::tests::{Fault, Faults};

mod backup;
mod door;
mod moved;
mod opens;
mod seam;
mod standing;
mod stopped;
mod swaps;
mod umask;

/// How far a read of [`TransferIdentity::seen`] came first: it found the slot held before it
/// blocked on it, or it read the state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Probe {
    Contended,
    Sampled,
}

/// The floor of the clock gate of these tests.
const FLOOR: i64 = 1_788_000_000;

/// A bound short enough for a test of a wait, and long enough that one deadline and two differ
/// by a second, so a machine under load still tells them apart.
const SHORT: Duration = Duration::from_secs(1);

fn open(root: &Path) -> TransferIdentity {
    TransferIdentity::open_for_tests(root, FLOOR, LOCK_BOUND, None)
}

fn open_with(root: &Path, faults: Faults) -> TransferIdentity {
    TransferIdentity::open_for_tests(root, FLOOR, LOCK_BOUND, Some(faults))
}

pub(super) fn store_of(root: &Path) -> PathBuf {
    root.join("pki").join("transfer-client")
}

/// The identity in force, or a failed test.
pub(super) fn ready(identity: &TransferIdentity) -> Arc<Identity> {
    match identity.state() {
        IdentityState::Ready(identity) => identity,
        other => panic!("an identity in force, not {other:?}"),
    }
}

fn unreadable(identity: &TransferIdentity) -> String {
    match identity.state() {
        IdentityState::Unreadable(reason) => reason,
        other => panic!("an identity that does not read, not {other:?}"),
    }
}

pub(super) fn pin(identity: &Identity) -> [u8; 32] {
    identity.fingerprints.public_key
}

fn mode(path: &Path) -> u32 {
    std::fs::symlink_metadata(path)
        .unwrap()
        .permissions()
        .mode()
        & 0o7777
}

/// The directories of generations in the store, sorted.
pub(super) fn generations(root: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(store_of(root))
        .unwrap()
        .map(|entry| entry.unwrap())
        .filter(|entry| entry.file_type().unwrap().is_dir())
        .map(|entry| entry.file_name().into_string().unwrap())
        .collect();
    names.sort();
    names
}

/// Every entry under `root`, with its mode and, for a file, its bytes, sorted: a picture of the
/// tree to compare byte for byte.
fn picture(root: &Path) -> Vec<(String, u32, Option<Vec<u8>>)> {
    fn walk(root: &Path, at: &Path, out: &mut Vec<(String, u32, Option<Vec<u8>>)>) {
        let Ok(entries) = std::fs::read_dir(at) else {
            return;
        };
        for entry in entries {
            let path = entry.unwrap().path();
            let shown = path.strip_prefix(root).unwrap().display().to_string();
            let kind = std::fs::symlink_metadata(&path).unwrap().file_type();
            if kind.is_dir() {
                out.push((shown, mode(&path), None));
                walk(root, &path, out);
            } else if kind.is_symlink() {
                out.push((
                    shown,
                    0,
                    Some(
                        std::fs::read_link(&path)
                            .unwrap()
                            .into_os_string()
                            .into_encoded_bytes(),
                    ),
                ));
            } else {
                out.push((shown, mode(&path), Some(std::fs::read(&path).unwrap())));
            }
        }
    }
    let mut out = Vec::new();
    walk(root, root, &mut out);
    out.sort();
    out
}

fn put(path: &Path, bytes: &[u8]) {
    std::fs::write(path, bytes).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
}

fn leaf_of(identity: &Identity) -> Vec<u8> {
    CertificateDer::from_pem_slice(identity.certificate.as_bytes())
        .unwrap()
        .to_vec()
}

/// A made identity is a certificate for a client alone, valid for ten years from the floor, with
/// the common name of the node where it fits, and the key and the leaf of the files. Break: the
/// `serverAuth` of the certificate of the node, the dates of the wall clock, or no bound on the
/// whole common name.
#[test]
fn a_made_identity_is_a_client_certificate_of_ten_years() {
    let root = tempfile::tempdir().unwrap();
    let identity = open(root.path());
    let made = identity.ensure(Some("lab")).unwrap();
    let der = leaf_of(&made);
    let (_, parsed) = x509_parser::parse_x509_certificate(&der).unwrap();
    let usage = parsed.extended_key_usage().unwrap().unwrap().value;
    assert!(usage.client_auth && !usage.server_auth);
    assert_eq!(parsed.validity().not_before.timestamp(), FLOOR);
    assert_eq!(
        parsed.validity().not_after.timestamp(),
        FLOOR + 3650 * 24 * 60 * 60
    );
    assert_eq!(
        (made.not_before, made.not_after),
        (FLOOR, FLOOR + 3650 * 86_400)
    );
    assert_eq!(parsed.subject().to_string(), "CN=lab transfer client");
    assert_eq!(made.key.cert[0].as_ref(), der.as_slice());
    assert_eq!(made.serial, generations(root.path())[0]);
    assert_eq!(common_name(None), "Tadoru transfer client");
    let fits = "a".repeat(48);
    assert_eq!(common_name(Some(&fits)), format!("{fits} transfer client"));
    assert_eq!(common_name(Some(&"a".repeat(49))), "Tadoru transfer client");
    assert_eq!(common_name(Some("")), "Tadoru transfer client");
}

/// Every directory of the store is 0700, and every file 0600, the lock too. Break: no `fchmod`
/// of the lock that the identity makes.
#[test]
fn the_files_have_their_modes() {
    let root = tempfile::tempdir().unwrap();
    let made = open(root.path()).ensure(None).unwrap();
    let store = store_of(root.path());
    for directory in [
        root.path().join("pki"),
        store.clone(),
        store.join(&made.serial),
    ] {
        assert_eq!(mode(&directory), 0o700, "{}", directory.display());
    }
    for file in [
        store.join("current"),
        store.join("lock"),
        store.join(&made.serial).join("key.pem"),
        store.join(&made.serial).join("chain.pem"),
    ] {
        assert_eq!(mode(&file), 0o600, "{}", file.display());
    }
    assert_eq!(
        std::fs::read_to_string(store.join("current")).unwrap(),
        format!("{}\n", made.serial),
        "current names one generation"
    );
}

/// A second start reads the identity that the first made, and the next need makes none. Break: a
/// start that makes a new key.
#[test]
fn a_second_start_keeps_the_pin() {
    let root = tempfile::tempdir().unwrap();
    let made = open(root.path()).ensure(None).unwrap();
    let again = open(root.path());
    let read = ready(&again);
    assert_eq!(pin(&read), pin(&made));
    assert_eq!(read.certificate, made.certificate);
    assert_eq!(pin(&again.ensure(None).unwrap()), pin(&made));
    assert_eq!(generations(root.path()).len(), 1);
}

/// The pin is SHA-256 over the DER of the `SubjectPublicKeyInfo` of the leaf, by `x509-parser` and
/// by the parse of rustls that the verifiers of transfers read.
#[test]
fn the_pin_is_the_digest_of_the_spki_by_both_parsers() {
    let root = tempfile::tempdir().unwrap();
    let made = open(root.path()).ensure(None).unwrap();
    let der = CertificateDer::from(leaf_of(&made));
    let parsed = rustls::server::ParsedCertificate::try_from(&der).unwrap();
    let by_rustls: [u8; 32] = Sha256::digest(parsed.subject_public_key_info().as_ref()).into();
    let (_, x509) = x509_parser::parse_x509_certificate(der.as_ref()).unwrap();
    let by_x509: [u8; 32] = Sha256::digest(x509.tbs_certificate.subject_pki.raw).into();
    assert_eq!(pin(&made), by_rustls);
    assert_eq!(pin(&made), by_x509);
    assert_eq!(
        made.fingerprints.certificate,
        <[u8; 32]>::from(Sha256::digest(der.as_ref()))
    );
}

/// The steps of a make, in their order, and whether a process that stops before the step leaves
/// the new `current` in place.
const STEPS: [(Step, bool); 11] = [
    (Step::MakeDirectory, false),
    (Step::Lock, false),
    (Step::MakeGeneration, false),
    (Step::WriteKey, false),
    (Step::WriteChain, false),
    (Step::SyncGeneration, false),
    (Step::SyncStore, false),
    (Step::StagePointer, false),
    (Step::Rename, false),
    // The rename took, and a stopped process leaves it.
    (Step::SyncRename, true),
    // The listing of the prune, after the durable rename.
    (Step::List, true),
];

/// The answer of a make that stopped before `step`: a failure before the rename, an outcome that is
/// not known at the rename and its sync, because no put-back of `current` runs in a stopped
/// process, and the new identity after them, because the removal of the old one is best effort.
fn answered(step: Step, answer: Result<(), MakeError>) {
    match step {
        Step::List => assert!(answer.is_ok(), "{step:?}: {answer:?}"),
        Step::Rename | Step::SyncRename => assert!(
            matches!(answer, Err(MakeError::Uncertain(_))),
            "{step:?}: {answer:?}"
        ),
        _ => assert!(
            matches!(answer, Err(MakeError::Unwritten(_))),
            "{step:?}: {answer:?}"
        ),
    }
}

/// A process that stops before each step of a first make leaves no identity, or the whole new one
/// after the rename. The next start removes what nothing names, and the next need makes one where
/// none stands. Break: a rename before the sync of the generation, or a start that serves a
/// generation that `current` does not name.
#[test]
fn a_stopped_process_at_each_step_of_a_first_make_leaves_one_identity_or_none() {
    // A first make also makes the lock file, and sets its mode before its link.
    for (step, renamed) in STEPS.into_iter().chain([(Step::LockMode, false)]) {
        let root = tempfile::tempdir().unwrap();
        let faults = Faults::default();
        faults.strike(step, Fault::Crash, None);
        let stopped = open_with(root.path(), faults);
        answered(step, stopped.ensure(None).map(|_| ()));
        drop(stopped);
        let again = open(root.path());
        let store = store_of(root.path());
        assert!(!store.join(".current.tmp").exists(), "{step:?}");
        match renamed {
            false => {
                assert!(matches!(again.state(), IdentityState::Absent), "{step:?}");
                if store.exists() {
                    assert!(generations(root.path()).is_empty(), "{step:?}");
                }
                again.ensure(None).unwrap();
            }
            true => {
                let read = ready(&again);
                assert_eq!(
                    generations(root.path()),
                    vec![read.serial.clone()],
                    "{step:?}"
                );
            }
        }
        assert_eq!(generations(root.path()).len(), 1, "{step:?}");
    }
}

/// The same for a replace: before the rename, the identity of before stands, whole, after a
/// restart. After it, the new one does, and the old directory goes at the start.
#[test]
fn a_stopped_process_at_each_step_of_a_replace_leaves_one_whole_identity() {
    for (step, renamed) in STEPS {
        let root = tempfile::tempdir().unwrap();
        let first = open(root.path()).ensure(None).unwrap();
        let faults = Faults::default();
        // The start of the open runs some of the steps, so the strike waits for them.
        let stopped = open_with(root.path(), faults);
        stopped
            .store()
            .unwrap()
            .faults()
            .strike(step, Fault::Crash, None);
        answered(step, stopped.make(None, true).map(|_| ()));
        drop(stopped);
        let again = open(root.path());
        let read = ready(&again);
        match renamed {
            false => assert_eq!(pin(&read), pin(&first), "{step:?}"),
            true => assert_ne!(pin(&read), pin(&first), "{step:?}"),
        }
        assert_eq!(
            generations(root.path()),
            vec![read.serial.clone()],
            "{step:?}"
        );
    }
}

/// A replace over an identity in force whose sync of the rename fails once puts the old `current`
/// back. The old directory stays, the new one goes, and a restart serves the old pin. Break: a
/// prune before the sync of the rename, which removes the old directory that the rollback names.
#[test]
fn a_replace_whose_sync_of_the_rename_fails_keeps_the_old_identity() {
    let root = tempfile::tempdir().unwrap();
    let identity = open(root.path());
    let first = identity.ensure(None).unwrap();
    identity
        .store()
        .unwrap()
        .faults()
        .strike(Step::SyncRename, Fault::Fail, Some(1));
    assert!(matches!(
        identity.make(None, true),
        Err(MakeError::Unwritten(_))
    ));
    assert_eq!(generations(root.path()), vec![first.serial.clone()]);
    assert_eq!(pin(&identity.ensure(None).unwrap()), pin(&first));
    drop(identity);
    let again = open(root.path());
    assert_eq!(pin(&ready(&again)), pin(&first));
    assert_eq!(generations(root.path()), vec![first.serial.clone()]);
}

/// Two identities in two roots, and the key of the second put beside the certificate of the
/// first: a pair that does not match, with the path of its directory.
fn mismatched(root: &Path) -> Arc<Identity> {
    let other = tempfile::tempdir().unwrap();
    let first = open(root).ensure(None).unwrap();
    let second = open(other.path()).ensure(None).unwrap();
    let key = std::fs::read(store_of(other.path()).join(&second.serial).join("key.pem")).unwrap();
    put(&store_of(root).join(&first.serial).join("key.pem"), &key);
    first
}

/// A key of one generation beside the certificate of another reads as unreadable. The start goes
/// on and removes nothing, the next need and a make without a replace make nothing, and only a
/// replace makes a new pin, after which the broken directory goes. Break: stop the start, or let
/// the next need make an identity in its place.
#[test]
fn a_key_beside_the_certificate_of_another_reads_as_unreadable() {
    let root = tempfile::tempdir().unwrap();
    let first = mismatched(root.path());
    let before = picture(root.path());
    let identity = open(root.path());
    let reason = unreadable(&identity);
    assert!(reason.contains("is not the key of the leaf"), "{reason}");
    assert_eq!(picture(root.path()), before, "the start changed nothing");
    assert!(matches!(
        identity.ensure(None),
        Err(MakeError::Unreadable(_))
    ));
    assert!(matches!(
        identity.make(None, false),
        Err(MakeError::Unreadable(_))
    ));
    assert_eq!(picture(root.path()), before, "no need wrote anything");
    let made = identity.make(None, true).unwrap();
    assert_ne!(pin(&made.identity), pin(&first));
    assert_eq!(
        made.replaced,
        Replaced::Unreadable,
        "a pin that did not read was never in force"
    );
    assert_eq!(generations(root.path()), vec![made.identity.serial.clone()]);
    assert_eq!(pin(&ready(&open(root.path()))), pin(&made.identity));
}

/// Each other way that the identity in force does not read stops no start and keeps every
/// directory, beside a control that reads: a `current` out of its grammar, one that names two
/// generations, a missing certificate, a key of another mode, and a link at `current`. Break: the
/// start of the self-signed store, which stops.
#[test]
fn each_unreadable_identity_keeps_every_directory() {
    type Break = fn(&Path, &str);
    let breaks: [(&str, Break); 5] = [
        ("grammar", |store, _| put(&store.join("current"), b"zz\n")),
        ("two lines", |store, serial| {
            put(
                &store.join("current"),
                format!("{serial}\n0a01\n").as_bytes(),
            )
        }),
        ("no chain", |store, serial| {
            std::fs::remove_file(store.join(serial).join("chain.pem")).unwrap()
        }),
        ("mode", |store, serial| {
            std::fs::set_permissions(
                store.join(serial).join("key.pem"),
                std::fs::Permissions::from_mode(0o644),
            )
            .unwrap()
        }),
        ("link", |store, serial| {
            let aside = store.join("aside");
            put(&aside, format!("{serial}\n").as_bytes());
            std::fs::remove_file(store.join("current")).unwrap();
            std::os::unix::fs::symlink(&aside, store.join("current")).unwrap();
        }),
    ];
    for (name, broken) in breaks {
        let root = tempfile::tempdir().unwrap();
        let made = open(root.path()).ensure(None).unwrap();
        assert_eq!(
            pin(&ready(&open(root.path()))),
            pin(&made),
            "the control of {name}"
        );
        let store = store_of(root.path());
        // A directory that nothing names, which a start of a store that reads removes.
        std::fs::create_dir(store.join("0c01")).unwrap();
        std::fs::set_permissions(store.join("0c01"), std::fs::Permissions::from_mode(0o700))
            .unwrap();
        broken(&store, &made.serial);
        put(&store.join(".current.tmp"), b"0c01\n");
        let identity = open(root.path());
        unreadable(&identity);
        assert!(!store.join(".current.tmp").exists(), "{name}");
        assert!(
            store.join("0c01").exists(),
            "{name}: the start kept every directory"
        );
        assert!(store.join(&made.serial).exists(), "{name}");
        assert!(
            matches!(identity.ensure(None), Err(MakeError::Unreadable(_))),
            "{name}"
        );
    }
}

/// The faults under which a replace over a `current` that does not read cannot settle, whether
/// the disk then holds the new `current`, and whether the new generation stays: it goes where the
/// rollback settled, because nothing names it, and stays where the store cannot be sure.
fn unsettled(faults: &Faults, case: &str) -> (bool, bool) {
    match case {
        // The rename may have taken, and the look after its error proves nothing.
        "uncertain rename" => {
            faults.strike(Step::Rename, Fault::FailAfter, Some(1));
            faults.strike(Step::Look, Fault::Fail, Some(1));
            (false, false)
        }
        // The rename took, and the sync of the store failed once.
        "failed sync" => {
            faults.strike(Step::SyncRename, Fault::Fail, Some(1));
            (false, false)
        }
        // The rename took, and no sync works, so the mark that the rollback renames into place is
        // never synced either.
        "failed rollback" => {
            faults.strike(Step::SyncRename, Fault::Fail, None);
            (false, true)
        }
        // The rename took, its sync failed, and the rollback could not stage the mark: the disk
        // names the new generation.
        "failed rollback after the rename" => {
            faults.strike(Step::SyncRename, Fault::Fail, Some(1));
            faults.strike_after(Step::StagePointer, Fault::Fail, 1, None);
            (true, true)
        }
        other => panic!("{other}"),
    }
}

/// A replace over a `current` that does not read, which fails where the store cannot be sure of
/// the rename, answers no pin and logs none. The identity stays unreadable in the process and
/// after a restart, every old directory stays, the new one goes where the rollback settled, and
/// the next need makes nothing: the store never takes
/// itself for one with no identity. Only where the rollback failed after a rename that took does
/// the restart read the new identity, as after a power loss in the rename, and never a third one.
/// A case that leaves the store owing the put-back is `Uncertain`, and one that settled is
/// `Unwritten`. An ensure while the store owes is `Uncertain` too, so no revision goes on with a
/// warning beside a disk that may name another identity, and the store still owes after it.
/// Breaks: a rollback that removes `current`, which a restart reads as no identity; `Unwritten`
/// for an `Unresolved` commit; an ensure that answers the `Unreadable` of the state while the store
/// owes, from the state or under the flock.
#[test]
fn a_replace_that_cannot_settle_over_an_unreadable_identity_leaves_it_unreadable() {
    for case in [
        "uncertain rename",
        "failed sync",
        "failed rollback",
        "failed rollback after the rename",
    ] {
        let root = tempfile::tempdir().unwrap();
        open(root.path()).ensure(None).unwrap();
        put(&store_of(root.path()).join("current"), b"zz\n");
        let identity = open(root.path());
        unreadable(&identity);
        let (renamed, kept) = unsettled(identity.store().unwrap().faults(), case);
        let before = generations(root.path());
        let logged = crate::outbound_ways::tests::logged(|| {
            let answer = identity.make(None, true);
            match kept {
                true => assert!(matches!(answer, Err(MakeError::Uncertain(_))), "{case}"),
                false => assert!(matches!(answer, Err(MakeError::Unwritten(_))), "{case}"),
            }
            assert_eq!(identity.store().unwrap().owes(), kept, "{case}");
            let ensured = identity.ensure(None);
            match kept {
                true => assert!(matches!(ensured, Err(MakeError::Uncertain(_))), "{case}"),
                false => assert!(matches!(ensured, Err(MakeError::Unreadable(_))), "{case}"),
            }
            assert_eq!(identity.store().unwrap().owes(), kept, "{case}");
        });
        assert!(
            !logged.contains("made the client identity"),
            "{case}: {logged}"
        );
        unreadable(&identity);
        let after = generations(root.path());
        assert_eq!(after.len(), before.len() + usize::from(kept), "{case}");
        assert!(
            before.iter().all(|serial| after.contains(serial)),
            "{case}: no old directory went"
        );
        identity.store().unwrap().faults().clear();
        drop(identity);
        let again = open(root.path());
        match renamed {
            false => {
                let reason = unreadable(&again);
                assert_eq!(
                    generations(root.path()),
                    after,
                    "{case}: the start removed nothing"
                );
                assert!(
                    matches!(again.ensure(None), Err(MakeError::Unreadable(_))),
                    "{case}"
                );
                assert!(reason.contains("mark of a replace"), "{case}: {reason}");
            }
            true => {
                let read = ready(&again);
                assert!(after.contains(&read.serial), "{case}");
                assert_eq!(pin(&again.ensure(None).unwrap()), pin(&read), "{case}");
            }
        }
    }
}

/// A make without a replace where an identity is in force makes nothing. A replace makes a new pin,
/// logs it beside the old one, and removes the old directory. No line holds the key. Break: log the
/// pair, or keep the old directory.
#[test]
fn a_replace_logs_both_pins_and_never_the_key() {
    use base64::Engine as _;
    let root = tempfile::tempdir().unwrap();
    let identity = open(root.path());
    let first = identity.ensure(None).unwrap();
    assert_eq!(identity.make(None, false).unwrap_err(), MakeError::Exists);
    let mut made = None;
    let logged =
        crate::outbound_ways::tests::logged(|| made = Some(identity.make(None, true).unwrap()));
    let made = made.unwrap();
    let text = |octets: &[u8]| base64::engine::general_purpose::STANDARD.encode(octets);
    assert_eq!(made.replaced, Replaced::Readable(pin(&first)));
    assert!(
        logged.contains("made the client identity of transfers"),
        "{logged}"
    );
    assert!(
        logged.contains(&format!("public_key_sha256={}", text(&pin(&made.identity)))),
        "{logged}"
    );
    assert!(
        logged.contains(&format!("replaced={}", text(&pin(&first)))),
        "{logged}"
    );
    assert!(logged.contains("tadoru::transfer_identity"), "{logged}");
    let key = std::fs::read(
        store_of(root.path())
            .join(&made.identity.serial)
            .join("key.pem"),
    )
    .unwrap();
    let der = rustls::pki_types::PrivatePkcs8KeyDer::from_pem_slice(&key).unwrap();
    assert!(!logged.contains("PRIVATE KEY"));
    assert!(!logged.contains(&text(der.secret_pkcs8_der())[..40]));
    assert_eq!(generations(root.path()), vec![made.identity.serial.clone()]);
}

/// The forms of the key that a value could print: the lines of its PEM, and in decimal and in
/// hexadecimal both the octets of the DER that hold the private scalar and a run of the octets of
/// the PEM, as `Debug` prints a byte vector.
fn key_forms(key_pem: &[u8]) -> Vec<String> {
    let der = rustls::pki_types::PrivatePkcs8KeyDer::from_pem_slice(key_pem).unwrap();
    let mut forms: Vec<String> = String::from_utf8_lossy(key_pem)
        .lines()
        .filter(|line| !line.starts_with("-----"))
        .map(String::from)
        .collect();
    for octets in [&der.secret_pkcs8_der()[36..52], &key_pem[108..124]] {
        forms.push(
            octets
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(","),
        );
        forms.push(octets.iter().map(|octet| format!("{octet:02x}")).collect());
        forms.push(
            octets
                .iter()
                .map(|octet| format!("{octet:#04x}"))
                .collect::<Vec<_>>()
                .join(","),
        );
    }
    forms
}

/// Neither a generation nor any value that holds one prints its key, in either form of `Debug`:
/// the store, what its start found, the generation in force, the identity and its state. The
/// `Debug` of `Generation` is the one of both kinds of store. Break: a `Debug` of `Generation`
/// that prints the bytes of its key.
#[test]
fn no_value_prints_the_key() {
    let root = tempfile::tempdir().unwrap();
    let identity = open(root.path());
    let made = identity.ensure(None).unwrap();
    let key = std::fs::read(store_of(root.path()).join(&made.serial).join("key.pem")).unwrap();
    let (store, opened) = Store::open_kind(Kind::TransferClient, root.path(), LOCK_BOUND).unwrap();
    let shown = [
        format!("{store:?}"),
        format!("{store:#?}"),
        format!("{opened:?}"),
        format!("{opened:#?}"),
        format!("{:?}", opened.serving.as_ref().unwrap()),
        format!("{made:?}"),
        format!("{:#?}", identity.state()),
    ];
    let forms = key_forms(&key);
    for text in &shown {
        let flat: String = text.chars().filter(|c| !c.is_whitespace()).collect();
        for form in &forms {
            assert!(!flat.contains(form.as_str()), "{form} in {text}");
        }
    }
    // A control: the forms catch the key where a value prints its PEM or its DER as octets, as a
    // `Debug` of the bytes of the field would.
    let der = rustls::pki_types::PrivatePkcs8KeyDer::from_pem_slice(&key).unwrap();
    for printed in [
        format!("{:?}", key.as_slice()),
        format!("{:#?}", der.secret_pkcs8_der()),
    ] {
        let flat: String = printed.chars().filter(|c| !c.is_whitespace()).collect();
        assert!(
            forms.iter().any(|form| flat.contains(form.as_str())),
            "{printed}"
        );
    }
}

/// The words of the two kinds: the self-signed ones that the troubleshooting page quotes stay as
/// they were, and both kinds log under the target of the module of the store, with words that name
/// the kind.
#[test]
fn each_kind_keeps_its_words_under_the_target_of_the_store() {
    let inner = Box::new(StoreError::Busy {
        path: PathBuf::from("x"),
        owed: false,
    });
    assert!(
        StoreError::Unresolved(Kind::SelfSigned, inner.clone())
            .to_string()
            .starts_with("the store of the self-signed certificate cannot put current back: ")
    );
    assert!(
        StoreError::Unresolved(Kind::TransferClient, inner)
            .to_string()
            .starts_with("the store of the client identity of transfers cannot put current back: ")
    );
    assert_eq!(
        StoreError::Exhausted(Kind::SelfSigned).to_string(),
        "the store of the self-signed certificate has no ticket left"
    );
    let root = tempfile::tempdir().unwrap();
    open(root.path()).ensure(None).unwrap();
    std::fs::write(store_of(root.path()).join("stray"), "").unwrap();
    let signed = root.path().join("pki/self-signed");
    std::fs::create_dir(&signed).unwrap();
    std::fs::set_permissions(&signed, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::write(signed.join("stray"), "").unwrap();
    let logged = crate::outbound_ways::tests::logged(|| {
        drop(open(root.path()));
        drop(Store::open(root.path()).unwrap());
    });
    assert!(logged.contains("tadoru::self_signed: left an entry that the store of the client identity of transfers does not make"), "{logged}");
    assert!(logged.contains("tadoru::self_signed: left an entry that the store of the self-signed certificate does not make"), "{logged}");
}

/// A start names the store of an entry that it does not make, and leaves out the name of the
/// entry, which is anybody's text and could hold a secret, a name of the shape of a serial too:
/// no line holds such a name or the state root. Break: log the path of the entry with its name,
/// as it is on the disk.
#[test]
fn a_start_logs_no_name_that_the_store_does_not_make() {
    const NAME: &str = "tadoru-sentinel-name";
    let root = tempfile::tempdir().unwrap();
    open(root.path()).ensure(None).unwrap();
    let store = store_of(root.path());
    put(&store.join(NAME), b"");
    std::fs::create_dir(store.join("0e01")).unwrap();
    std::fs::set_permissions(store.join("0e01"), std::fs::Permissions::from_mode(0o755)).unwrap();
    let logged = crate::outbound_ways::tests::logged(|| drop(open(root.path())));
    assert!(
        logged.contains("does not make, its name left out"),
        "{logged}"
    );
    assert!(logged.contains("pki/transfer-client"), "{logged}");
    assert!(!logged.contains(NAME), "{logged}");
    assert!(!logged.contains("0e01"), "{logged}");
    let shown = root.path().display().to_string();
    assert!(!logged.contains(&shown), "{logged}");
}

/// The start of the store, which an open runs, is its own work and not the check of a revision: it
/// makes nothing where the store is missing, and where it is there it removes `.current.tmp` and
/// what `current` does not name, and makes `lock` where it is missing. The state reads no file.
/// Break: an open that makes the store.
#[test]
fn the_start_makes_nothing_where_no_store_is_and_cleans_one_that_is() {
    let root = tempfile::tempdir().unwrap();
    let identity = open(root.path());
    assert!(matches!(identity.state(), IdentityState::Absent));
    assert!(!root.path().join("pki").exists(), "an open made the store");
    let made = identity.ensure(None).unwrap();
    let store = store_of(root.path());
    std::fs::remove_file(store.join("lock")).unwrap();
    put(&store.join(".current.tmp"), b"0c01\n");
    std::fs::create_dir(store.join("0c01")).unwrap();
    std::fs::set_permissions(store.join("0c01"), std::fs::Permissions::from_mode(0o700)).unwrap();
    let again = open(root.path());
    assert_eq!(pin(&ready(&again)), pin(&made));
    assert_eq!(generations(root.path()), vec![made.serial.clone()]);
    assert!(!store.join(".current.tmp").exists());
    assert!(store.join("lock").exists());
    std::fs::remove_dir_all(root.path().join("pki")).unwrap();
    assert_eq!(pin(&ready(&again)), pin(&made), "the state reads no file");
}

/// Two needs at once make one identity: the flock orders them, and the second reads what the
/// first made. Break: check the state before the flock alone.
#[test]
fn two_needs_at_once_make_one_identity() {
    let root = tempfile::tempdir().unwrap();
    let identity = open(root.path());
    let barrier = Arc::new(std::sync::Barrier::new(2));
    let threads: Vec<_> = (0..2)
        .map(|_| {
            let (identity, barrier) = (identity.clone(), Arc::clone(&barrier));
            std::thread::spawn(move || {
                barrier.wait();
                pin(&identity.ensure(None).unwrap())
            })
        })
        .collect();
    let pins: Vec<[u8; 32]> = threads
        .into_iter()
        .map(|thread| thread.join().unwrap())
        .collect();
    assert_eq!(pins[0], pins[1]);
    assert_eq!(generations(root.path()).len(), 1);
}

/// A store of the self-signed certificate whose `current` holds the line `unsettled` refuses with
/// the words of a `current` out of its grammar, as it always did, and not with the words of the
/// mark, which only the store of the client identity writes. Break: read the mark in every store.
#[test]
fn the_mark_is_a_word_of_the_client_identity_alone() {
    let root = tempfile::tempdir().unwrap();
    let signed = root.path().join("pki/self-signed");
    for directory in [root.path().join("pki"), signed.clone()] {
        std::fs::create_dir(&directory).unwrap();
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    put(&signed.join("current"), b"unsettled\n");
    match Store::open(root.path()) {
        Err(StoreError::Damaged { reason, .. }) => {
            assert_eq!(reason, "names no serial number on its first line");
        }
        other => panic!(
            "a damaged current, not {:?}",
            other.map(|(_, opened)| opened)
        ),
    }
}

/// A directory at `current` makes every replace fail, and each failed replace removes the new
/// generation that it wrote, with its key, because nothing can name it. The words of the state say
/// what to remove, by its path from the state root, and never the state root itself. Once it is
/// gone, a replace makes the identity. Breaks: leave the directory of a commit that changed
/// nothing; words that start from the state root.
#[test]
fn a_replace_that_cannot_rename_leaves_no_new_key() {
    let root = tempfile::tempdir().unwrap();
    let first = open(root.path()).ensure(None).unwrap();
    let store = store_of(root.path());
    std::fs::remove_file(store.join("current")).unwrap();
    std::fs::create_dir(store.join("current")).unwrap();
    let identity = open(root.path());
    let reason = unreadable(&identity);
    assert!(
        reason.contains("remove a directory at pki/transfer-client/current by hand first"),
        "{reason}"
    );
    let shown = root.path().display().to_string();
    assert!(!reason.contains(&shown), "{reason}");
    // The directory at `current` lists among the directories of the store.
    let mut before = vec![first.serial.clone(), String::from("current")];
    before.sort();
    for _ in 0..2 {
        assert!(matches!(
            identity.make(None, true),
            Err(MakeError::Unwritten(_))
        ));
        assert_eq!(generations(root.path()), before, "no new key stays");
    }
    std::fs::remove_dir(store.join("current")).unwrap();
    let made = identity.make(None, true).unwrap();
    assert_eq!(generations(root.path()), vec![made.identity.serial.clone()]);
}
