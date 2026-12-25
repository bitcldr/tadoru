//! A secondary catalog zone that gains a `primary_key`: the copy that it held unsigned plans
//! nothing, with the reason that waits for the proof alone, and the whole transfer signed by the key
//! with the same records, which ends `Current`, changes no look and publishes no zone, asks for the
//! next round itself, also while a round runs.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::Duration;

use arc_swap::ArcSwap;
use tadoru_core::tsig::TsigAlgorithm;
use tadoru_core::{TsigKey, TsigKeys};
use zone::catalog::CatalogState;
use zone::copy::CopyOutcome;
use zone::{RefreshAsk, RefreshAsked};

use super::super::primary::{Primary, Served, Tsig};
use super::super::{Running, zone_id};
use super::fixture::{Synced, catalog_meta, catalog_records, content, nowhere, syncing_keyed};
use config::Payload;

/// The catalog zone of the tests, and the one that waits beside it.
const X: &str = "catalog.test";
const Y: &str = "y.test";

/// The key that X names.
const KEY: &str = "xfr.catalog.test";

/// The bounds of the retries of X: a failed try comes again after an hour alone, so no retry of the
/// timers comes inside a test, and each try after the first is one that the test asks for.
const SLOW: &str = "min_retry = 3600\nmax_retry = 3600\n";

/// The words of the reason of a copy that waits for its proof.
const WAITS: &str = "waits for a whole transfer signed by its primary_key";

/// The key set of [`KEY`] with the secret of `octet`.
fn keys_of(octet: u8) -> TsigKeys {
    let mut keys = TsigKeys::new();
    let name = dns_proto::Name::from_text(KEY).unwrap();
    keys.add(TsigKey::new(&name, TsigAlgorithm::HmacSha256, &[octet; 32]).unwrap())
        .unwrap();
    keys
}

/// The key set of the server.
fn key_set() -> Arc<ArcSwap<TsigKeys>> {
    Arc::new(ArcSwap::from_pointee(keys_of(9)))
}

/// A primary of X at serial 10 with no member, which holds the key and signs a signed query, and
/// answers an unsigned one unsigned. A test gives it another secret, so a signed query fails.
async fn primary() -> Primary {
    let primary = Primary::new(&[(
        X,
        Served {
            content: Some(content(catalog_records(X, &[], (0, 0)), 10)),
            ..Served::at(10)
        },
    )])
    .await;
    primary.keyed(Tsig {
        keys: keys_of(9),
        ..Tsig::default()
    });
    primary
}

/// A whole try of `apex` that the API asks now.
async fn ask(running: &Running, apex: &str) {
    let (answer, answered) = tokio::sync::oneshot::channel();
    let reply = Box::new(move |asked: RefreshAsked| answer.send(asked).is_ok());
    running
        .asks
        .try_send(RefreshAsk {
            zone: zone_id(apex),
            full: true,
            root: None,
            apex: None,
            reply,
        })
        .expect("the queue of asks takes the ask");
    let asked = tokio::time::timeout(Duration::from_secs(5), answered)
        .await
        .expect("the task answers within the wait")
        .expect("the task replies");
    assert!(matches!(asked, RefreshAsked::Started { .. }), "{asked:?}");
}

/// The revisions that the task followed.
fn follows(server: &Synced) -> usize {
    let hooks = &server.running.shared.hooks;
    hooks.follows.load(Ordering::SeqCst)
}

/// The state and the reason of the report of `apex`.
fn state(server: &Synced, apex: &str) -> Option<(CatalogState, Option<String>)> {
    server
        .report(apex)
        .map(|report| (report.state, report.reason))
}

/// The server, after its unsigned copy of X planned `valid`, then the revision that gives X the
/// key, while the primary holds another secret, so the signed rekey fails: the report of X waits for the
/// proof, in its own words and no words of the old success. The task follows the revision, and the
/// try of the revision ended, so an ask past its floor starts a try.
async fn waiting(zones: &[(&str, String)]) -> (Primary, Synced) {
    let primary = primary().await;
    let mut all = vec![(X, catalog_meta(X, primary.address, SLOW))];
    all.extend(zones.iter().cloned());
    let server = syncing_keyed(&all, true, Some(key_set()));
    server
        .until("the unsigned copy", Duration::from_secs(120), |server| {
            state(server, X).is_some_and(|(state, _)| state == CatalogState::Valid)
        })
        .await;
    primary.set_tsig(|tsig| tsig.keys = keys_of(7));
    server.running.revise(
        "key",
        Payload::ReplaceFile {
            path: super::super::meta_path(X),
            content: catalog_meta(
                X,
                primary.address,
                &format!("{SLOW}primary_key = \"{KEY}\"\n"),
            ),
        },
    );
    // A round that was due before the revision plans X from the revision in force, also while the
    // task still reads that revision. So the state of X shows neither the follow nor the try. The
    // copy of X loaded, and only the follow starts another try of it, which fails.
    server
        .until(
            "the try of the followed revision",
            Duration::from_secs(120),
            |server| {
                server
                    .running
                    .report(X)
                    .and_then(|tried| tried.last_try)
                    .is_some_and(|last| last.outcome() != CopyOutcome::Loaded)
            },
        )
        .await;
    // Past the gap of the sync of the unsigned copy.
    tokio::time::advance(crate::secondary::catalog::SYNC_GAP + Duration::from_secs(1)).await;
    server
        .until(
            "the wait for the proof",
            Duration::from_secs(120),
            |server| state(server, X).is_some_and(|(state, _)| state == CatalogState::Unloaded),
        )
        .await;
    let (_, reason) = state(&server, X).unwrap();
    let reason = reason.unwrap_or_default();
    assert!(reason.contains(WAITS), "{reason}");
    assert!(!reason.contains("last try"), "{reason}");
    server.settle().await;
    (primary, server)
}

/// The proof with no round running: the whole transfer signed by the key with the same records
/// ends `Current` at the same serial, and the next round plans `valid` with no look that changed. Break: no call of `want` after a proved try.
#[tokio::test(start_paused = true)]
async fn a_proof_with_the_same_records_plans_again() {
    let (primary, server) = waiting(&[]).await;
    let looks = server.hooks().looks_changed.load(Ordering::SeqCst);
    primary.set_tsig(|tsig| tsig.keys = keys_of(9));
    // Past the floor of an ask since the try of the revision.
    tokio::time::advance(Duration::from_secs(61)).await;
    ask(&server.running, X).await;
    server
        .until(
            "the plan after the proof",
            Duration::from_secs(120),
            |server| state(server, X).is_some_and(|(state, _)| state == CatalogState::Valid),
        )
        .await;
    assert_eq!(server.running.last(X).0, CopyOutcome::Current);
    // The serial and the cell of the deadline stay, so no look of the catalog changed.
    assert_eq!(server.running.served(X).0, Some(10));
    assert_eq!(server.hooks().looks_changed.load(Ordering::SeqCst), looks);
}

/// The proof while a round runs: the round reads X unproven, then waits before the plan of Y while
/// the signed transfer of X ends `Current`. The round ends with X `unloaded`, and a second round
/// plans X `valid` with no other trigger. Break: a `want` that goes through `due`, which the end of
/// the round overwrites.
#[tokio::test(start_paused = true)]
async fn a_proof_during_a_round_plans_again() {
    let (primary, server) = waiting(&[(Y, catalog_meta(Y, nowhere(), ""))]).await;
    // Past the floor of an ask since the try of the revision. The clock runs from here: a round
    // that waits holds a blocking thread, and a paused clock would then move to the deadline of the
    // try at once.
    tokio::time::advance(Duration::from_secs(61)).await;
    tokio::time::resume();
    let paused = Arc::new(AtomicBool::new(false));
    let (go, wait) = mpsc::channel::<()>();
    let wait = Mutex::new(wait);
    // The next round plans X, then Y: it waits before the plan of Y, the second plan of it.
    let hooks = Arc::clone(&server.running.shared);
    let next_round = server.hooks().rounds_started.load(Ordering::SeqCst) + 1;
    let first_plan = server.hooks().plans.load(Ordering::SeqCst);
    let hook_paused = Arc::clone(&paused);
    *server.hooks().each_plan.lock().unwrap() = Some(Arc::new(move |_| {
        let catalog = &hooks.hooks.catalog;
        let round = catalog.rounds_started.load(Ordering::SeqCst);
        let plans = catalog.plans.load(Ordering::SeqCst);
        if round == next_round
            && plans == first_plan + 1
            && !hook_paused.swap(true, Ordering::SeqCst)
        {
            let _ = wait.lock().unwrap().recv_timeout(Duration::from_secs(30));
        }
    }));
    let followed = follows(&server);
    server.running.revise(
        "y",
        Payload::ReplaceFile {
            path: super::super::meta_path(Y),
            content: catalog_meta(Y, nowhere(), "max_members = 49\n"),
        },
    );
    server
        .until("the round that waits", Duration::from_secs(120), |_| {
            paused.load(Ordering::SeqCst)
        })
        .await;
    // The round can start before the task follows its revision.
    server
        .until("the follow of Y", Duration::from_secs(120), |server| {
            follows(server) > followed
        })
        .await;
    primary.set_tsig(|tsig| tsig.keys = keys_of(9));
    ask(&server.running, X).await;
    server
        .until(
            "the proof during the round",
            Duration::from_secs(120),
            |server| {
                server
                    .running
                    .report(X)
                    .and_then(|tried| tried.last_try)
                    .is_some_and(|last| last.outcome() == CopyOutcome::Current)
            },
        )
        .await;
    assert_eq!(
        server.hooks().rounds_ended.load(Ordering::SeqCst),
        next_round - 1,
        "the round still waits"
    );
    go.send(()).unwrap();
    server
        .until("the second round", Duration::from_secs(120), |server| {
            state(server, X).is_some_and(|(state, _)| state == CatalogState::Valid)
        })
        .await;
    assert!(
        server.hooks().rounds_started.load(Ordering::SeqCst) > next_round,
        "the valid plan came in the round that waited"
    );
}
