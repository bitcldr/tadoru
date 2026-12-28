//! The ask for the key that seals a second factor, from the end of the API to the file and back.

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use api::node_secrets::{SecretAsk, SecretControl};
use tadoru_core::totp::TotpSeed;
use tokio::sync::{Semaphore, mpsc, oneshot};

use super::super::super::files::Step;
use super::super::super::files::hooks::When;
use super::super::super::tests::{dropping, started};
use super::super::spawn;
use super::super::tests::traced;
use super::*;

/// An end of the caller that comes after each wait of the control.
fn later() -> tokio::time::Instant {
    tokio::time::Instant::now() + std::time::Duration::from_secs(3_600)
}

/// The bound of every wait of these tests.
const DEADLINE: Duration = Duration::from_secs(10);

fn file(root: &Path) -> PathBuf {
    root.join("secrets/accounts/seal.key")
}

/// The octets of a key, in each form that a program prints.
fn forms(octets: &[u8]) -> Vec<Vec<u8>> {
    let hex: String = octets.iter().map(|octet| format!("{octet:02x}")).collect();
    let list = format!("{octets:?}");
    vec![
        octets.to_vec(),
        hex.to_uppercase().into_bytes(),
        hex.into_bytes(),
        list.trim_matches(['[', ']']).as_bytes().to_vec(),
    ]
}

type Reply = oneshot::Receiver<Result<state::SealingKey, NoSealingKey>>;

/// An ask that takes one of `places`, and its answer.
fn ask(places: &Arc<Semaphore>) -> (SealingAsk, Reply) {
    let (reply, answer) = oneshot::channel();
    let permit = Arc::clone(places).try_acquire_owned().unwrap();
    (SealingAsk { reply, permit }, answer)
}

/// The first ask makes the file, each later one gives the same key, and what it seals opens with the key that the
/// server reads at a login. No line of the log at `trace` and no `Debug` text holds the key.
/// Break: a line prints the octets, or the answer comes before the file.
#[test]
fn the_key_comes_from_the_file_and_shows_nothing() {
    let mut key = Vec::new();
    let kept = &mut key;
    let text = traced(false, |_| async move {
        let root = tempfile::tempdir().unwrap();
        let running = started(root.path());
        let (control, asks) = SecretControl::channel();
        let runtime = tokio::runtime::Handle::current();
        let forwarder = spawn(&runtime, running.secrets.clone(), asks);
        assert!(!file(root.path()).exists(), "a start made it");
        assert!(running.secrets.seal_key().is_none());
        let seed = TotpSeed::new([9; TotpSeed::LEN]);
        for turn in 0..2 {
            let sealing = control.sealing_key(later()).await.unwrap();
            tracing::info!("turn {turn}: {sealing:?} {control:?}");
            let id = state::FactorId::new([turn; 16]);
            let sealed = sealing.seal(&seed, "a", &id).unwrap();
            let opening = running.secrets.seal_key().expect("the key of a login");
            let opened = opening.open(&sealed, "a", &id).unwrap();
            assert_eq!(opened.expose(), seed.expose());
            let octets = std::fs::read(file(root.path())).unwrap();
            assert!(kept.is_empty() || *kept == octets, "another key");
            *kept = octets;
        }
        forwarder.stop().await;
        running.stopper.stop().await;
        let closed = control.sealing_key(later()).await;
        assert_eq!(closed.unwrap_err(), NoSealingKey::Stopping);
    });
    assert!(text.contains("turn 1: "), "{text}");
    assert_eq!(key.len(), 32);
    for (form, wanted) in forms(&key).iter().enumerate() {
        let mut windows = text.as_bytes().windows(wanted.len());
        assert!(!windows.any(|window| window == wanted), "form {form}");
    }
}

/// A file that gives no key stays as it is. The log says why, and the answer names neither the reason nor the file.
/// Break: the reason goes into the answer, or a new key takes the place of the file.
#[test]
fn a_refusal_says_its_reason_to_the_log_alone() {
    let text = traced(false, |_| async move {
        let root = tempfile::tempdir().unwrap();
        let path = file(root.path());
        let accounts = path.parent().unwrap();
        std::fs::create_dir_all(accounts).unwrap();
        for directory in [&root.path().join("secrets"), accounts] {
            std::fs::set_permissions(directory, PermissionsExt::from_mode(0o700)).unwrap();
        }
        std::fs::write(&path, "short-MARKER-5e41").unwrap();
        std::fs::set_permissions(&path, PermissionsExt::from_mode(0o600)).unwrap();
        let running = started(root.path());
        let (control, asks) = SecretControl::channel();
        let runtime = tokio::runtime::Handle::current();
        let forwarder = spawn(&runtime, running.secrets.clone(), asks);
        let refused = control.sealing_key(later()).await.unwrap_err();
        assert_eq!(refused, NoSealingKey::Refused);
        assert_eq!(
            format!("{refused} {refused:?}"),
            "the server has no key to seal a second factor with Refused"
        );
        assert_eq!(std::fs::read(&path).unwrap(), b"short-MARKER-5e41");
        forwarder.stop().await;
        running.stopper.stop().await;
    });
    let line = text
        .lines()
        .find(|line| line.contains("there is no key to seal a second factor with"))
        .expect("a line of the refusal");
    assert!(line.contains("the file has not exactly 32 bytes"), "{line}");
    assert!(!text.contains("MARKER-5e41"), "{text}");
}

/// No key comes before its file is on the disk. The sync fails, and the file and the key of a login are there already,
/// so only the sync can hold the key back. The next ask with no fault gives that same key.
/// Break: the answer comes before the sync.
#[tokio::test]
async fn no_key_comes_before_its_file_is_on_the_disk() {
    let root = tempfile::tempdir().unwrap();
    let running = started(root.path());
    let (control, asks) = SecretControl::channel();
    let runtime = tokio::runtime::Handle::current();
    let forwarder = spawn(&runtime, running.secrets.clone(), asks);
    running.files.faults.fail(Step::SyncSeal, When::Before);
    for _ in 0..2 {
        let refused = control.sealing_key(later()).await;
        assert_eq!(refused.unwrap_err(), NoSealingKey::Refused);
    }
    let octets = std::fs::read(file(root.path())).unwrap();
    let opening = running.secrets.seal_key().expect("the key of a login");

    running.files.faults.clear();
    let sealing = control.sealing_key(later()).await.unwrap();
    let (seed, id) = (
        TotpSeed::new([9; TotpSeed::LEN]),
        state::FactorId::new([7; 16]),
    );
    let sealed = sealing.seal(&seed, "a", &id).unwrap();
    assert_eq!(
        opening.open(&sealed, "a", &id).unwrap().expose(),
        seed.expose()
    );
    assert_eq!(std::fs::read(file(root.path())).unwrap(), octets);
    forwarder.stop().await;
    running.stopper.stop().await;
}

/// The file goes while the server runs. The server still opens a seed, but it gives no key to an ask and makes no other
/// file, so nobody turns a second factor on. With the old file back, the next ask gets the key.
/// Break: an ask gets the key of the memory with no look at the file.
#[tokio::test]
async fn a_file_that_goes_gives_no_key_until_it_is_back() {
    let root = tempfile::tempdir().unwrap();
    let running = started(root.path());
    let (control, asks) = SecretControl::channel();
    let runtime = tokio::runtime::Handle::current();
    let forwarder = spawn(&runtime, running.secrets.clone(), asks);
    control.sealing_key(later()).await.unwrap();
    let (path, aside) = (file(root.path()), root.path().join("aside"));
    std::fs::rename(&path, &aside).unwrap();
    for _ in 0..2 {
        let refused = control.sealing_key(later()).await;
        assert_eq!(refused.unwrap_err(), NoSealingKey::Refused);
        assert!(!path.exists(), "another key");
        assert!(running.secrets.seal_key().is_some());
    }
    std::fs::rename(&aside, &path).unwrap();
    control.sealing_key(later()).await.unwrap();
    forwarder.stop().await;
    running.stopper.stop().await;
}

/// A caller that goes away stops no making of the key, and the place stays taken until the end of it. The stop waits
/// for the ask that runs.
/// Break: the stop drops the ask that runs, or the place is free before the answer.
#[tokio::test]
async fn the_stop_waits_for_the_making_of_the_key() {
    let root = tempfile::tempdir().unwrap();
    let running = started(root.path());
    let (asks, waiting) = mpsc::channel(4);
    let runtime = tokio::runtime::Handle::current();
    let forwarder = spawn(&runtime, running.secrets.clone(), waiting);
    let places = Arc::new(Semaphore::new(1));
    let (reached, release) = running.files.faults.hold(Step::SyncSeal);
    let (first, gone) = ask(&places);
    asks.send(SecretAsk::Sealing(first)).await.unwrap();
    let held = tokio::time::timeout(DEADLINE, reached).await;
    held.expect("the making began").unwrap();
    drop(gone);
    assert_eq!(places.available_permits(), 0);

    let stopping = tokio::spawn(forwarder.stop());
    let closed = tokio::time::timeout(DEADLINE, asks.closed()).await;
    closed.expect("the stop closes the channel");
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(!stopping.is_finished(), "the stop left the ask that runs");
    release.send(()).unwrap();
    let stopped = tokio::time::timeout(DEADLINE, stopping).await;
    stopped.expect("the end of the stop").unwrap();
    assert_eq!(places.available_permits(), 1);
    assert!(running.secrets.seal_key().is_some());
    assert_eq!(std::fs::read(file(root.path())).unwrap().len(), 32);
    running.stopper.stop().await;
}

/// An ask that waits in the channel at the stop gets the stop as its answer, and so does one after the end of the
/// secret task. A reply that the secret task drops is no refusal, because it can have no line in the log.
/// Break: the stop drops the ask, or the stop or a lost reply is a refusal.
#[tokio::test]
async fn an_ask_at_the_stop_and_a_lost_one_give_no_key() {
    let (secrets, reader) = dropping();
    let places = Arc::new(Semaphore::new(1));
    let (lost, reply) = ask(&places);
    answer(secrets.clone(), lost).await;
    assert_eq!(reply.await.unwrap().unwrap_err(), NoSealingKey::NoAnswer);

    // The stop is there before the task reads the channel, because this runtime has one thread.
    let (asks, waiting) = mpsc::channel(4);
    let (waits, reply) = ask(&places);
    asks.send(SecretAsk::Sealing(waits)).await.unwrap();
    let forwarder = spawn(&tokio::runtime::Handle::current(), secrets.clone(), waiting);
    forwarder.stop().await;
    assert_eq!(reply.await.unwrap().unwrap_err(), NoSealingKey::Stopping);
    assert_eq!(places.available_permits(), 1);

    // The secret task ended, so nothing takes an ask that comes now.
    reader.abort();
    assert!(reader.await.unwrap_err().is_cancelled());
    let (late, reply) = ask(&places);
    answer(secrets, late).await;
    assert_eq!(reply.await.unwrap().unwrap_err(), NoSealingKey::Stopping);
}
