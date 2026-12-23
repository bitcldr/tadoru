//! What the door of the API needs of the store: fixed words where a parser fails, one certificate
//! to a generation, one read of the state and the store, a typed `replaced`, a deadline of
//! admission, and a typed uncertain outcome while the store owes a put-back of `current`.

use std::sync::Mutex;
use std::sync::mpsc;

use rustix::fs::FlockOperation;

use super::*;

/// A deadline short enough for the tests that wait for it.
const BRIEF: Duration = Duration::from_millis(200);

/// How long a test waits for another thread at most, so a test that fails cannot hang.
const HANG: Duration = Duration::from_secs(10);

/// The text that a test plants in a file and looks for in every reason and log line.
const SENTINEL: &str = "tadoru-sentinel-pem";

/// The result of `handle` once its thread ends, within [`HANG`], or a failed test.
fn joined<T>(handle: std::thread::JoinHandle<T>) -> T {
    let deadline = Instant::now() + HANG;
    while !handle.is_finished() {
        assert!(
            Instant::now() < deadline,
            "the thread ends within its bound"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
    handle.join().unwrap()
}

/// The forms of `text` that a value could print: the text, and the octets as `Debug` prints a byte
/// vector.
fn forms_of(text: &str) -> [String; 2] {
    let octets = text
        .bytes()
        .map(|octet| octet.to_string())
        .collect::<Vec<_>>()
        .join(", ");
    [text.to_owned(), octets]
}

fn chain_of(root: &Path, serial: &str) -> PathBuf {
    store_of(root).join(serial).join("chain.pem")
}

/// The chain of a generation, then `tail`, written in its place with its mode.
fn append(root: &Path, serial: &str, tail: &[u8]) {
    let mut chain = std::fs::read(chain_of(root, serial)).unwrap();
    chain.extend_from_slice(tail);
    put(&chain_of(root, serial), &chain);
}

/// No fault of the PEM parser and no fault of the parse of a leaf puts a byte of the file into the
/// reason of the state or into the warning of the start, as text or as the `Debug` of its octets.
/// Each reason names the kind of the fault in fixed words, and the warning names no fault, because
/// an operator reads the recent lines of the log. Control: one good certificate reads.
/// Breaks: the words of the error of the PEM parser in `issued`; the words of rustls for a leaf
/// that does not parse.
#[test]
fn no_parser_text_reaches_a_reason() {
    use base64::Engine as _;
    let der = base64::engine::general_purpose::STANDARD.encode(SENTINEL.as_bytes());
    let faults: [(&str, String, &str); 4] = [
        (
            "a BEGIN line of four dashes",
            format!("-----BEGIN {SENTINEL}----\n"),
            "a BEGIN line is not five dashes, a label and five dashes",
        ),
        (
            "no END line",
            format!("-----BEGIN {SENTINEL}-----\nAAAA\n"),
            "a section has no END line",
        ),
        (
            "a body that is not base64",
            format!("-----BEGIN CERTIFICATE-----\n{SENTINEL}\n-----END CERTIFICATE-----\n"),
            "a section is not base64",
        ),
        (
            "a leaf whose DER does not parse",
            format!("-----BEGIN CERTIFICATE-----\n{der}\n-----END CERTIFICATE-----\n"),
            "the leaf does not parse as a certificate",
        ),
    ];
    for (name, tail, words) in faults {
        let root = tempfile::tempdir().unwrap();
        let made = open(root.path()).ensure(None).unwrap();
        assert_eq!(
            pin(&ready(&open(root.path()))),
            pin(&made),
            "the control of {name}"
        );
        match name {
            // The leaf goes, so the fault is the leaf.
            "a leaf whose DER does not parse" => {
                put(&chain_of(root.path(), &made.serial), tail.as_bytes())
            }
            _ => append(root.path(), &made.serial, tail.as_bytes()),
        }
        let mut identity = None;
        let logged = crate::outbound_ways::tests::logged(|| identity = Some(open(root.path())));
        let identity = identity.unwrap();
        let reason = unreadable(&identity);
        assert!(reason.contains(words), "{name}: {reason}");
        let state = format!("{:?}", identity.state());
        for form in forms_of(SENTINEL).iter().chain(forms_of("sentinel").iter()) {
            for (place, text) in [("reason", &reason), ("state", &state), ("log", &logged)] {
                assert!(
                    !text.contains(form.as_str()),
                    "{name}: {form} in the {place}: {text}"
                );
            }
        }
        assert!(
            logged.contains("the client identity of transfers does not read, so the start keeps")
                && !logged.contains(words),
            "{name}: the warning names no fault: {logged}"
        );
    }
}

/// A second certificate that reads, of another key.
fn second_certificate() -> String {
    let key = rcgen::KeyPair::generate().unwrap();
    rcgen::CertificateParams::new(vec![String::from("other.test")])
        .unwrap()
        .self_signed(&key)
        .unwrap()
        .pem()
}

/// A generation in force whose chain holds two certificates does not read, at the start, so the
/// start keeps every directory and removes only `.current.tmp`. The words give the repair by hand
/// and name no route, and the repair keeps the pin. A key section beside the leaf reads, and the
/// certificate of the identity is the leaf alone. No state or log holds the key. Control: one
/// certificate reads. Breaks: check the count after the clean-up of the start (the directory that
/// nothing names goes); write `certificate` from every certificate of the chain.
#[test]
fn a_chain_of_two_keeps_every_directory() {
    let root = tempfile::tempdir().unwrap();
    let made = open(root.path()).ensure(None).unwrap();
    let store = store_of(root.path());
    let key = std::fs::read(store.join(&made.serial).join("key.pem")).unwrap();
    let alone = std::fs::read(chain_of(root.path(), &made.serial)).unwrap();
    assert_eq!(pin(&ready(&open(root.path()))), pin(&made), "the control");
    std::fs::create_dir(store.join("0c01")).unwrap();
    std::fs::set_permissions(store.join("0c01"), std::fs::Permissions::from_mode(0o700)).unwrap();
    put(&store.join(".current.tmp"), b"0c01\n");
    append(root.path(), &made.serial, second_certificate().as_bytes());
    let mut identity = None;
    let logged = crate::outbound_ways::tests::logged(|| identity = Some(open(root.path())));
    let identity = identity.unwrap();
    let reason = unreadable(&identity);
    assert!(
        reason.contains(
            "holds 2 certificates, and the client identity of transfers holds one. To keep the \
             pin, keep the first CERTIFICATE block of chain.pem alone and restart"
        ),
        "{reason}"
    );
    assert!(
        !reason.contains("POST") && !reason.contains("/api"),
        "{reason}"
    );
    let mut both = vec![made.serial.clone(), String::from("0c01")];
    both.sort();
    assert_eq!(generations(root.path()), both);
    assert!(!store.join(".current.tmp").exists());
    let state = format!("{:?}", identity.state());
    for form in key_forms(&key) {
        assert!(!state.contains(&form) && !logged.contains(&form), "{form}");
    }
    // The repair by hand: the first block alone, and a restart.
    put(&chain_of(root.path(), &made.serial), &alone);
    assert_eq!(pin(&ready(&open(root.path()))), pin(&made));
    // A key section beside the leaf is no certificate, and the identity shows the leaf alone.
    append(root.path(), &made.serial, &key);
    let read = ready(&open(root.path()));
    assert_eq!(read.certificate.as_bytes(), alone.as_slice());
    assert!(!read.certificate.contains("PRIVATE KEY"));
}

/// One read of the state and of the store never pairs the `Unreadable` of an open that failed
/// with a store that a later open put in the slot: a read that comes between the two writes of
/// the open waits on the slot, and then reads both. The test waits for the probe of the contended
/// take of the slot itself. Breaks: read the state and then whether the store opened with no slot
/// held; take the slot after the read of the state.
#[test]
fn seen_never_pairs_an_old_failure_with_an_open_store() {
    let root = tempfile::tempdir().unwrap();
    let made = open(root.path()).ensure(None).unwrap();
    std::fs::set_permissions(
        store_of(root.path()),
        std::fs::Permissions::from_mode(0o755),
    )
    .unwrap();
    let identity = open(root.path());
    let first = identity.seen();
    assert!(matches!(first.state, IdentityState::Unreadable(_)) && !first.store_opened);
    std::fs::set_permissions(
        store_of(root.path()),
        std::fs::Permissions::from_mode(0o700),
    )
    .unwrap();
    let probes = identity.probe_the_next_seen();
    let reader: Arc<Mutex<Option<std::thread::JoinHandle<Seen>>>> = Arc::default();
    let (other, kept) = (identity.clone(), Arc::clone(&reader));
    identity.run_between_the_writes(Box::new(move || {
        *kept.lock().unwrap() = Some(std::thread::spawn(move || other.seen()));
        let probe = probes.recv_timeout(HANG).expect("the reader sends a probe");
        assert_eq!(probe, Probe::Contended, "the reader waits on the slot");
    }));
    assert!(matches!(identity.open_store(), IdentityState::Ready(_)));
    let seen = joined(reader.lock().unwrap().take().expect("the hook ran"));
    assert!(seen.store_opened);
    match seen.state {
        IdentityState::Ready(read) => assert_eq!(pin(&read), pin(&made)),
        other => panic!("the identity in force, not {other:?}"),
    }
}

/// A make and an ensure on one handle make one identity, whichever waits for the flock while the
/// other makes one: the store decides under its flock. Break: decide from the state of the handle
/// before the flock.
#[test]
fn a_make_and_an_ensure_on_one_handle_make_one_identity() {
    for ensure_first in [false, true] {
        let root = tempfile::tempdir().unwrap();
        let identity = open(root.path());
        let inner = identity.clone();
        let made: Arc<Mutex<Option<[u8; 32]>>> = Arc::default();
        let kept = Arc::clone(&made);
        identity.run_before_the_lock(Box::new(move || {
            let pin = match ensure_first {
                true => pin(&inner.make(None, false).unwrap().identity),
                false => pin(&inner.ensure(None).unwrap()),
            };
            *kept.lock().unwrap() = Some(pin);
        }));
        let first = match ensure_first {
            true => identity.ensure(None).map(|identity| pin(&identity)),
            false => identity.make(None, false).map(|made| pin(&made.identity)),
        };
        let other = made.lock().unwrap().take().expect("the hook ran");
        match ensure_first {
            true => assert_eq!(first, Ok(other)),
            false => assert_eq!(first, Err(MakeError::Exists)),
        }
        assert_eq!(generations(root.path()).len(), 1, "{ensure_first}");
    }
}

/// A make whose store is held past its deadline is `Busy` at the deadline and writes nothing, and
/// no make follows once the store is free. A make that reaches the store past its deadline, with
/// the store free, is `Busy` too, and the tree is as it was. Breaks: wait until the bound of the
/// call and not the deadline; drop the gate of the lock.
#[test]
fn a_make_past_its_deadline_writes_nothing() {
    let root = tempfile::tempdir().unwrap();
    let identity = open(root.path());
    let first = identity.ensure(None).unwrap();
    let backup = std::fs::File::open(store_of(root.path()).join("lock")).unwrap();
    rustix::fs::flock(&backup, FlockOperation::LockShared).unwrap();
    let started = Instant::now();
    let answer = identity.make_until(None, true, started + BRIEF);
    let waited = started.elapsed();
    assert!(matches!(answer, Err(MakeError::Busy(_))), "{answer:?}");
    assert!(waited >= BRIEF && waited < HANG, "{waited:?}");
    drop(backup);
    assert_eq!(generations(root.path()), vec![first.serial.clone()]);
    assert_eq!(pin(&ready(&identity)), pin(&first));
    let before = picture(root.path());
    let deadline = Instant::now() + Duration::from_millis(50);
    identity.run_before_the_lock(Box::new(move || {
        std::thread::sleep(
            deadline.saturating_duration_since(Instant::now()) + Duration::from_millis(10),
        );
    }));
    let answer = identity.make_until(None, true, deadline);
    assert!(matches!(answer, Err(MakeError::Busy(_))), "{answer:?}");
    assert_eq!(picture(root.path()), before, "no directory, no file");
    assert!(!identity.store().unwrap().owes());
}

/// `replaced` says what the make took the place of, as the store held it under its flock:
/// nothing, an identity that read with its pin, or one that did not read. Where a second replace
/// on the same handle makes an identity while the first waits, the first names that one. Breaks:
/// `Nothing` for an identity that did not read; `replaced` from the state of the handle before
/// the flock.
#[test]
fn replaced_says_what_the_make_replaced() {
    let root = tempfile::tempdir().unwrap();
    let identity = open(root.path());
    let first = identity.make(None, false).unwrap();
    assert_eq!(first.replaced, Replaced::Nothing);
    let second = identity.make(None, true).unwrap();
    assert_eq!(second.replaced, Replaced::Readable(pin(&first.identity)));
    let broken = tempfile::tempdir().unwrap();
    open(broken.path()).ensure(None).unwrap();
    put(&store_of(broken.path()).join("current"), b"zz\n");
    assert_eq!(
        open(broken.path()).make(None, true).unwrap().replaced,
        Replaced::Unreadable
    );
    let inner = identity.clone();
    let between: Arc<Mutex<Option<Made>>> = Arc::default();
    let kept = Arc::clone(&between);
    identity.run_before_the_lock(Box::new(move || {
        let made = inner
            .make_until(None, true, Instant::now() + LOCK_BOUND)
            .unwrap();
        *kept.lock().unwrap() = Some(made);
    }));
    let last = identity.make(None, true).unwrap();
    let between = between.lock().unwrap().take().expect("the hook ran");
    assert_eq!(between.replaced, Replaced::Readable(pin(&second.identity)));
    assert_eq!(last.replaced, Replaced::Readable(pin(&between.identity)));
}

/// A replace over a readable identity that leaves the store owing a put-back of `current`: the
/// rename and the rollback both took, and no sync of them works.
pub(super) fn owing(root: &Path) -> (TransferIdentity, Arc<Identity>) {
    let identity = open(root);
    let first = identity.ensure(None).unwrap();
    identity
        .store()
        .unwrap()
        .faults()
        .strike(Step::SyncRename, Fault::Fail, None);
    let answer = identity.make(None, true);
    assert!(matches!(answer, Err(MakeError::Uncertain(_))), "{answer:?}");
    assert!(identity.store().unwrap().owes());
    (identity, first)
}

/// Each failure of a change while the store owes a put-back is `Uncertain`, a `{}` and an ensure
/// too, and the store still owes after each: a second replace whose put-back fails again, one
/// whose setup of the lock fails, one that finds the flock held past its deadline, a make without
/// a replace and an ensure over the identity in force. The generation of the failed replace stays
/// while the store owes. Once the faults go, a make without a replace puts the old `current` back,
/// removes that generation and gives `Exists`, an ensure gives the old pin, and a replace then
/// makes a new one. Breaks: map a failure while the store owes to its own kind; answer a make
/// without a replace before the put-back; put `current` back with no prune after it; an ensure
/// that answers the identity of the state, or of the store under the flock, while the store owes.
#[test]
fn a_change_while_the_store_owes_is_uncertain() {
    let root = tempfile::tempdir().unwrap();
    let (identity, first) = owing(root.path());
    let failed = generations(root.path());
    assert_eq!(failed.len(), 2);
    let uncertain = |answer: Result<Made, MakeError>, case: &str| {
        assert!(
            matches!(answer, Err(MakeError::Uncertain(_))),
            "{case}: {answer:?}"
        );
        assert!(identity.store().unwrap().owes(), "{case}");
        assert_eq!(generations(root.path()), failed, "{case}");
    };
    uncertain(identity.make(None, true), "the put-back fails again");
    let faults = || identity.store().unwrap();
    faults().faults().strike(Step::Lock, Fault::Fail, Some(1));
    uncertain(identity.make(None, true), "the setup of the lock fails");
    let backup = std::fs::File::open(store_of(root.path()).join("lock")).unwrap();
    rustix::fs::flock(&backup, FlockOperation::LockShared).unwrap();
    uncertain(
        identity.make_until(None, true, Instant::now() + BRIEF),
        "the flock is held past the deadline",
    );
    drop(backup);
    uncertain(identity.make(None, false), "a make without a replace");
    uncertain(
        identity.ensure(None).map(|identity| Made {
            identity,
            replaced: Replaced::Nothing,
        }),
        "an ensure",
    );
    faults().faults().clear();
    assert_eq!(identity.make(None, false).unwrap_err(), MakeError::Exists);
    assert!(!identity.store().unwrap().owes());
    assert_eq!(pin(&identity.ensure(None).unwrap()), pin(&first));
    assert_eq!(
        generations(root.path()),
        vec![first.serial.clone()],
        "the failed generation went"
    );
    let made = identity.make(None, true).unwrap();
    assert_eq!(made.replaced, Replaced::Readable(pin(&first)));
    assert_eq!(generations(root.path()), vec![made.identity.serial.clone()]);
}

/// A make without a replace and an ensure over an identity in force that does not read, while the
/// store owes a put-back, are `Uncertain` and not `Unreadable`. Once the faults go, an ensure puts
/// the mark back and gives `Unreadable`, the store owes nothing, and a make without a replace
/// gives `Unreadable` too. The generation of the failed replace stays, because nothing tells which
/// directory a `current` that does not read names. Breaks: answer the make before the put-back;
/// an ensure with no put-back under the flock.
#[test]
fn a_make_over_an_unreadable_identity_while_the_store_owes_is_uncertain() {
    let root = tempfile::tempdir().unwrap();
    open(root.path()).ensure(None).unwrap();
    put(&store_of(root.path()).join("current"), b"zz\n");
    let identity = open(root.path());
    unreadable(&identity);
    let store = identity.store().unwrap();
    store.faults().strike(Step::SyncRename, Fault::Fail, None);
    let answer = identity.make(None, true);
    assert!(matches!(answer, Err(MakeError::Uncertain(_))), "{answer:?}");
    let failed = generations(root.path());
    let answer = identity.make(None, false);
    assert!(matches!(answer, Err(MakeError::Uncertain(_))), "{answer:?}");
    let ensured = identity.ensure(None);
    assert!(
        matches!(ensured, Err(MakeError::Uncertain(_))),
        "{ensured:?}"
    );
    assert!(store.owes());
    assert_eq!(generations(root.path()), failed);
    store.faults().clear();
    let ensured = identity.ensure(None);
    assert!(
        matches!(ensured, Err(MakeError::Unreadable(_))),
        "{ensured:?}"
    );
    assert!(!store.owes(), "the ensure put the mark back");
    let answer = identity.make(None, false);
    assert!(
        matches!(answer, Err(MakeError::Unreadable(_))),
        "{answer:?}"
    );
    assert!(!store.owes());
    assert_eq!(generations(root.path()), failed);
}

/// A change that fails before the flock reads the debt of the store with no wait for a writer:
/// while another replace of the handle holds the flock and the mutex of the store in its put-back
/// of `current`, a replace that finds the flock held past its deadline answers `Uncertain` at
/// once, from the debt as it stood, and not `Busy` after the put-back cleared it. The writer then
/// goes on and makes its identity. Break: read the debt under the mutex of the store.
#[test]
fn a_failure_before_the_flock_reads_the_debt_with_no_wait() {
    let root = tempfile::tempdir().unwrap();
    let (identity, first) = owing(root.path());
    let store = identity.store().unwrap();
    store.faults().clear();
    let (reached, release) = store.faults().pause(Step::StagePointer);
    let writer = {
        let identity = identity.clone();
        std::thread::spawn(move || identity.make(None, true))
    };
    reached
        .recv_timeout(HANG)
        .expect("the put-back of the writer stages its pointer");
    let (sender, answers) = mpsc::channel();
    let late = {
        let identity = identity.clone();
        std::thread::spawn(move || {
            let _ = sender.send(identity.make_until(None, true, Instant::now() + BRIEF));
        })
    };
    let answer = answers
        .recv_timeout(HANG)
        .expect("the late call answers while the put-back waits");
    assert!(matches!(answer, Err(MakeError::Uncertain(_))), "{answer:?}");
    release.send(()).unwrap();
    joined(late);
    let made = joined(writer).unwrap();
    assert!(!store.owes());
    assert_eq!(made.replaced, Replaced::Readable(pin(&first)));
    assert_eq!(generations(root.path()), vec![made.identity.serial.clone()]);
}

/// An ensure while a replace moves `current` does not answer from the state: the replace says
/// that it runs in the slot before it touches `current`, so the ensure waits for the flock. Here
/// the replace is held right after its rename, before its sync fails and before the store notes
/// the debt. Once it goes on, it leaves the store owing, and the ensure is `Uncertain`. Break: the
/// change says that it runs only once it noted the debt, so the ensure answers the old pin from
/// the state.
#[test]
fn an_ensure_while_current_moves_waits_for_the_flock() {
    let root = tempfile::tempdir().unwrap();
    let identity = open(root.path());
    identity.ensure(None).unwrap();
    let store = identity.store().unwrap();
    store.faults().strike(Step::SyncRename, Fault::Fail, None);
    let (reached, release) = store.faults().pause(Step::Rename);
    let writer = {
        let identity = identity.clone();
        std::thread::spawn(move || identity.make(None, true))
    };
    reached
        .recv_timeout(HANG)
        .expect("the replace renames current");
    let locked = store.faults().tell_locked();
    let (sender, answers) = mpsc::channel();
    let reader = {
        let identity = identity.clone();
        std::thread::spawn(move || {
            let _ = sender.send(identity.ensure(None));
        })
    };
    // Either the ensure meets the flock, or it answered at once.
    let deadline = Instant::now() + HANG;
    let early = loop {
        if locked.try_recv().is_ok() {
            break None;
        }
        if let Ok(answer) = answers.try_recv() {
            break Some(answer);
        }
        assert!(
            Instant::now() < deadline,
            "the ensure neither waits nor answers"
        );
        std::thread::sleep(Duration::from_millis(5));
    };
    assert!(
        early.is_none(),
        "the ensure answered from the state: {early:?}"
    );
    release.send(()).unwrap();
    let made = joined(writer);
    assert!(matches!(made, Err(MakeError::Uncertain(_))), "{made:?}");
    let answer = answers.recv_timeout(HANG).expect("the ensure answers");
    assert!(matches!(answer, Err(MakeError::Uncertain(_))), "{answer:?}");
    joined(reader);
    assert!(store.owes());
}

/// A change whose wait for the flock passes its deadline learns the debt of the store as it stood
/// at that moment: a put-back that clears the debt before the change reads its failure does not
/// turn `Uncertain` into `Busy`. Break: read the debt when the failure is mapped.
#[test]
fn a_refused_lock_says_the_debt_at_its_deadline() {
    let root = tempfile::tempdir().unwrap();
    let (identity, first) = owing(root.path());
    let backup = std::fs::File::open(store_of(root.path()).join("lock")).unwrap();
    rustix::fs::flock(&backup, FlockOperation::LockShared).unwrap();
    let inner = identity.clone();
    let store = identity.store().unwrap();
    store.faults().run_after_a_failed_lock(Box::new(move || {
        drop(backup);
        inner.store().unwrap().faults().clear();
        assert_eq!(inner.make(None, false).unwrap_err(), MakeError::Exists);
        assert!(
            !inner.store().unwrap().owes(),
            "the put-back cleared the debt"
        );
    }));
    let answer = identity.make_until(None, true, Instant::now() + BRIEF);
    assert!(matches!(answer, Err(MakeError::Uncertain(_))), "{answer:?}");
    assert_eq!(pin(&identity.ensure(None).unwrap()), pin(&first));
}

/// A call whose wait for the turn to open the store passes its deadline says the debt of a store
/// that the call with the turn put in the slot meanwhile. Call C opens the store and holds its
/// turn. Call B checks the slot while it is empty, and waits for the turn. C puts the store in the
/// slot, and before C gives the turn back, a replace leaves that store owing. B then passes its
/// deadline, and is `Uncertain`, not `Busy`. Break: a wait for the turn that passes its deadline
/// says no debt.
#[test]
fn a_turn_past_its_deadline_says_the_debt_of_the_store_in_the_slot() {
    let root = tempfile::tempdir().unwrap();
    open(root.path()).ensure(None).unwrap();
    let identity = TransferIdentity::shell(root.path(), FLOOR, LOCK_BOUND, None);
    let faults = Faults::default();
    let (listed, list_goes) = faults.pause(Step::List);
    identity.fault_the_next_open(faults);
    let opener = {
        let identity = identity.clone();
        std::thread::spawn(move || identity.open_store())
    };
    listed
        .recv_timeout(HANG)
        .expect("the open of C lists the store");
    let (at_the_turn, waits) = mpsc::channel();
    let (go, gone) = mpsc::channel::<()>();
    identity.run_before_the_turn(Box::new(move || {
        at_the_turn.send(()).unwrap();
        gone.recv_timeout(HANG).unwrap();
    }));
    let (sender, answers) = mpsc::channel();
    let waiter = {
        let identity = identity.clone();
        std::thread::spawn(move || {
            let _ = sender.send(identity.make_until(None, false, Instant::now() + BRIEF));
        })
    };
    waits.recv_timeout(HANG).expect("B checked the slot");
    let inner = identity.clone();
    let (told, answered) = mpsc::channel();
    identity.run_after_the_install(Box::new(move || {
        let store = inner.store().unwrap();
        store.faults().strike(Step::SyncRename, Fault::Fail, None);
        let made = inner.make(None, true);
        assert!(matches!(made, Err(MakeError::Uncertain(_))), "{made:?}");
        assert!(store.owes());
        go.send(()).unwrap();
        let answer = answers
            .recv_timeout(HANG)
            .expect("B answers at its deadline");
        told.send(answer).unwrap();
    }));
    list_goes.send(()).unwrap();
    let answer = answered.recv_timeout(HANG).expect("the hook ran");
    assert!(matches!(answer, Err(MakeError::Uncertain(_))), "{answer:?}");
    joined(waiter);
    joined(opener);
}

/// The result of `handle` once its thread ends within [`HANG`], `Err` where it panicked.
fn ended<T>(handle: std::thread::JoinHandle<T>) -> std::thread::Result<T> {
    let deadline = Instant::now() + HANG;
    while !handle.is_finished() {
        assert!(
            Instant::now() < deadline,
            "the thread ends within its bound"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
    handle.join()
}

/// The serial that `current` of the store names on the disk.
fn named(root: &Path) -> String {
    std::fs::read_to_string(store_of(root).join("current"))
        .unwrap()
        .trim()
        .to_owned()
}

/// A replace that panics right after its rename of `current` leaves the store owing the put-back
/// of the old `current`: the next ensure goes to the flock, puts the old `current` back, removes
/// the new generation and gives the old pin, which a restart reads too. Break: the commit owes the
/// put-back only once its rename failed, so the ensure gives the old pin while the disk names the
/// new generation.
#[test]
fn a_panic_after_the_rename_leaves_a_debt_that_the_next_ask_settles() {
    let root = tempfile::tempdir().unwrap();
    let identity = open(root.path());
    let first = identity.ensure(None).unwrap();
    identity.store().unwrap().faults().panic_after(Step::Rename);
    let replace = {
        let identity = identity.clone();
        std::thread::spawn(move || identity.make(None, true))
    };
    assert!(ended(replace).is_err(), "the replace panicked");
    assert_ne!(named(root.path()), first.serial, "the rename took");
    assert!(identity.store().unwrap().owes());
    let ensured = identity.ensure(None).unwrap();
    assert_eq!(pin(&ensured), pin(&first));
    assert_eq!(named(root.path()), first.serial, "the put-back ran");
    assert!(!identity.store().unwrap().owes());
    assert_eq!(generations(root.path()), vec![first.serial.clone()]);
    drop(identity);
    assert_eq!(pin(&ready(&open(root.path()))), pin(&first));
}

/// A replace that panics after its commit worked, before it wrote the state, leaves the word that
/// a change runs in the slot: the next ensure goes to the flock and gives the identity that the
/// store committed, not the old one of the state, and writes the state. Break: the word goes when
/// the change unwinds, so the ensure answers the old pin from the state.
#[test]
fn a_panic_after_the_commit_sends_the_next_ensure_to_the_flock() {
    let root = tempfile::tempdir().unwrap();
    let identity = open(root.path());
    let first = identity.ensure(None).unwrap();
    identity.run_after_the_commit(Box::new(|| panic!("a planted panic after the commit")));
    let replace = {
        let identity = identity.clone();
        std::thread::spawn(move || identity.make(None, true))
    };
    assert!(ended(replace).is_err(), "the replace panicked");
    let committed = named(root.path());
    assert_ne!(committed, first.serial, "the commit took");
    assert_eq!(
        pin(&ready(&identity)),
        pin(&first),
        "the state is still the old one"
    );
    let ensured = identity.ensure(None).unwrap();
    assert_eq!(ensured.serial, committed);
    assert_eq!(pin(&ready(&identity)), pin(&ensured));
    assert_eq!(pin(&identity.ensure(None).unwrap()), pin(&ensured));
}

/// A change whose lock fails, not by its deadline, learns the debt of the store as it stood at the
/// failure: before the flock, where the setup of the lock fails, and with the flock held, where
/// the check of the lock file after it fails. A put-back that takes the flock after the failure
/// let go of it, and clears the debt before the change reads the failure, does not turn
/// `Uncertain` into `Unwritten`. Break: read the debt once the lock let go of the flock.
#[test]
fn a_failed_lock_says_the_debt_at_its_failure() {
    for fault in [Fault::Fail, Fault::FailAfter] {
        let root = tempfile::tempdir().unwrap();
        let (identity, first) = owing(root.path());
        let store = identity.store().unwrap();
        store.faults().strike(Step::Lock, fault, Some(1));
        let flocks = store.faults().flocks();
        let before = flocks.load(std::sync::atomic::Ordering::SeqCst);
        let inner = identity.clone();
        store.faults().run_after_a_failed_lock(Box::new(move || {
            let taken = flocks.load(std::sync::atomic::Ordering::SeqCst) - before;
            assert_eq!(taken, usize::from(fault == Fault::FailAfter), "{fault:?}");
            inner.store().unwrap().faults().clear();
            assert_eq!(inner.make(None, false).unwrap_err(), MakeError::Exists);
            assert!(
                !inner.store().unwrap().owes(),
                "the put-back cleared the debt"
            );
        }));
        let answer = identity.make(None, true);
        assert!(
            matches!(answer, Err(MakeError::Uncertain(_))),
            "{fault:?}: {answer:?}"
        );
        assert_eq!(pin(&identity.ensure(None).unwrap()), pin(&first));
    }
}

/// A change that finds the flock held by a healthy commit of the same store, one that stages the
/// next `current` and has moved nothing, is `Busy` at its deadline, not `Uncertain`: the commit
/// notes its put-back before `current` moves, but owes it to no caller until its rename fails or
/// it stops. Break: the commit says the debt as soon as it notes the put-back.
#[test]
fn a_busy_lock_beside_a_commit_that_stages_current_is_busy() {
    let root = tempfile::tempdir().unwrap();
    let identity = open(root.path());
    let first = identity.ensure(None).unwrap();
    let (staged, stage_goes) = identity.store().unwrap().faults().pause(Step::StagePointer);
    let replace = {
        let identity = identity.clone();
        std::thread::spawn(move || identity.make(None, true))
    };
    staged
        .recv_timeout(HANG)
        .expect("the replace stages current");
    let answer = identity.make_until(None, true, Instant::now() + BRIEF);
    assert!(matches!(answer, Err(MakeError::Busy(_))), "{answer:?}");
    stage_goes.send(()).unwrap();
    let made = joined(replace).unwrap();
    assert_ne!(pin(&made.identity), pin(&first));
    assert!(!identity.store().unwrap().owes());
}

/// The usual case of an ensure reads the state and the slot in one read, so it never answers the
/// `Unreadable` of an open that failed beside a store that a later open put in the slot: an ensure
/// that comes between the two writes of that open waits on the slot, then gives the identity in
/// force. The test waits for the probe of the contended take of the slot itself. Break: the usual
/// case reads the state, then the slot, as two reads.
#[test]
fn an_ensure_never_pairs_an_old_failure_with_an_open_store() {
    let root = tempfile::tempdir().unwrap();
    let made = open(root.path()).ensure(None).unwrap();
    let mode = |mode| {
        std::fs::set_permissions(store_of(root.path()), std::fs::Permissions::from_mode(mode))
            .unwrap()
    };
    mode(0o755);
    let identity = open(root.path());
    assert!(matches!(identity.state(), IdentityState::Unreadable(_)));
    assert!(!identity.store_opened());
    mode(0o700);
    let probes = identity.probe_the_next_seen();
    type Ensured = std::thread::JoinHandle<Result<Arc<Identity>, MakeError>>;
    let reader: Arc<Mutex<Option<Ensured>>> = Arc::default();
    let (other, kept) = (identity.clone(), Arc::clone(&reader));
    identity.run_between_the_writes(Box::new(move || {
        *kept.lock().unwrap() = Some(std::thread::spawn(move || other.ensure(None)));
        let probe = probes.recv_timeout(HANG).expect("the ensure sends a probe");
        assert_eq!(probe, Probe::Contended, "the ensure waits on the slot");
    }));
    assert!(matches!(identity.open_store(), IdentityState::Ready(_)));
    let ensured = joined(reader.lock().unwrap().take().expect("the hook ran"));
    assert_eq!(pin(&ensured.unwrap()), pin(&made));
}

/// The certificate of an identity is the leaf alone, written from the DER that the load parsed,
/// whatever else the chain holds: a generation that reads with a chain of two gives one
/// CERTIFICATE block, the leaf of the store. The count rule of the store refuses such a chain
/// first, so the generation is built here as the load of a store of the listeners builds it.
/// Break: write `certificate` from every certificate of the chain.
#[test]
fn the_certificate_of_an_identity_is_the_leaf_alone() {
    use rustls::pki_types::PrivatePkcs8KeyDer;
    use rustls::pki_types::pem::PemObject as _;
    let root = tempfile::tempdir().unwrap();
    let identity = open(root.path());
    identity.ensure(None).unwrap();
    let generation = identity.store().unwrap().serving().unwrap();
    let mut chain = generation.chain.clone();
    chain.extend_from_slice(second_certificate().as_bytes());
    let key = PrivatePkcs8KeyDer::from_pem_slice(&generation.key).unwrap();
    let loaded = crate::certificates::issued(&chain, key.secret_pkcs8_der()).unwrap();
    assert_eq!(loaded.key.cert.len(), 2, "the load keeps both certificates");
    let two = Generation {
        serial: generation.serial.clone(),
        key: generation.key.clone(),
        chain,
        loaded,
    };
    let read = Identity::of(&two).unwrap();
    assert_eq!(
        read.certificate
            .matches("-----BEGIN CERTIFICATE-----")
            .count(),
        1
    );
    assert_eq!(read.certificate.as_bytes(), generation.chain.as_slice());
}

/// The control of the probes: a read that meets no held slot says first that it read the state.
#[test]
fn a_read_that_meets_no_held_slot_says_sampled() {
    let root = tempfile::tempdir().unwrap();
    let identity = open(root.path());
    let probes: mpsc::Receiver<Probe> = identity.probe_the_next_seen();
    let seen = identity.seen();
    assert!(matches!(seen.state, IdentityState::Absent) && seen.store_opened);
    assert_eq!(
        probes.try_recv(),
        Ok(Probe::Sampled),
        "a read that met no held slot"
    );
}
