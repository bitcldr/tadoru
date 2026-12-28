//! The stop of the task, as the binary stops it before the applier closes: no call of the applier
//! starts after the stop begins, the stop waits for each one that runs on its blocking thread, and
//! no try starts after it.

use super::super::{Stop, Watching, on_manager, spawned};
use super::*;
use tadoru_core::UnixSeconds;

/// A start over a new directory whose first revision holds the secondaries `zones`, as
/// [`started_with`] makes it, with the refresh task started as [`super::super::watch`] starts it, so
/// the test holds its stop.
fn watching(
    zones: &[(&str, String)],
) -> (tempfile::TempDir, Arc<ConfigManager>, Arc<Live>, Watching) {
    watching_over(zones, None)
}

/// [`watching`], where the task asks encrypted primaries with `xot` where there are some.
pub(super) fn watching_over(
    zones: &[(&str, String)],
    xot: Option<resolver::xot::XotClients>,
) -> (tempfile::TempDir, Arc<ConfigManager>, Arc<Live>, Watching) {
    let dir = tempfile::tempdir().unwrap();
    let roots = roots(&dir);
    config::prepare(&roots).unwrap();
    state::testing::state_file(&roots.state.path).unwrap();
    let writer = ConfigManager::open(&roots).unwrap();
    let files = zones
        .iter()
        .map(|(apex, text)| Payload::CreateFile {
            path: meta_path(apex),
            content: text.clone(),
        })
        .collect();
    writer
        .submit(
            command("secondaries", Payload::Batch(files)),
            UnixSeconds::new(NOW),
        )
        .unwrap();
    drop(writer);
    let live = Arc::new(Live::starting());
    let manager = ConfigManager::open(&roots)
        .unwrap()
        .with_live(Arc::clone(&live));
    manager
        .witness()
        .open_witness(UnixSeconds::new(NOW + 10))
        .unwrap();
    manager.recover(UnixSeconds::new(NOW + 10)).unwrap();
    let running = manager.verified_current().unwrap().unwrap();
    let snapshot = manager.snapshot_of(running).unwrap();
    manager
        .zones()
        .replay_and_publish(snapshot, |snapshot| {
            live.publish(snapshot);
            Ok::<(), config::CommandError>(())
        })
        .unwrap();
    let manager = Arc::new(manager);
    let shared = Arc::new(Shared {
        parents: None,
        manager: Arc::downgrade(&manager),
        state_root: dir.path().join("state"),
        places: Places::default(),
        wall: Wall {
            paused: Some((wall_start(), tokio::time::Instant::now())),
        },
        incarnations: std::sync::Mutex::default(),
        stop: Stop::default(),
        hooks: Hooks::default(),
    });
    let tries = Arc::<arc_swap::ArcSwap<CopyTries>>::default();
    let (_asks, asking) = tokio::sync::mpsc::channel(crate::learned::ASKS);
    let asks = Asks::new(asking, tries, zone::REFRESH_FLOOR);
    let asks = match xot.clone() {
        Some(clients) => asks.with_xot(clients),
        None => asks,
    };
    let (ended, task) = spawned(&live, Arc::clone(&shared), asks, |_| {
        resolver::UpstreamClient::new()
    });
    let watching = Watching {
        ended,
        shared,
        task,
        xot,
    };
    (dir, manager, live, watching)
}

/// Run the runtime and the blocking threads for `real` of real time, with the clock stopped.
async fn for_a_while(real: Duration) {
    let end = std::time::Instant::now() + real;
    while std::time::Instant::now() < end {
        tokio::task::yield_now().await;
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// The stop waits for a load that runs on its blocking thread: while the hook holds the load
/// before the lock of the applier, the stop does not return, and once the load goes on it returns,
/// with no thread of the task holding the manager. After it the clock runs past the refresh of the
/// copy, the primary hears no other query, and the loop turns no more. Breaks: a stop that does
/// not wait for the work inside returns while the load is held; a loop that the stop does not end
/// turns again at the refresh of the copy.
#[tokio::test(start_paused = true)]
// The test holds the lock of the hook across its waits on purpose: the load waits on it on its
// blocking thread, not on this one.
#[allow(clippy::await_holding_lock)]
async fn the_stop_waits_for_the_load_that_runs_and_no_try_follows() {
    let primary = Primary::new(&[(
        "copy.test",
        primary::Served {
            timers: (60, 30, 86_400),
            ..primary::Served::at(10)
        },
    )])
    .await;
    let (_dir, manager, _live, watching) =
        watching(&[("copy.test", meta("copy.test", &[primary.address], ""))]);
    let shared = Arc::clone(&watching.shared);
    let held = shared.hooks.before_load.lock().unwrap();
    until_stopped("the load before the lock", || {
        shared.hooks.loads.load(Ordering::SeqCst) == 1
    })
    .await;
    let stop = tokio::spawn(watching.stop());
    for_a_while(Duration::from_millis(300)).await;
    assert!(!stop.is_finished(), "the stop returned while a load runs");
    drop(held);
    until_stopped("the stop", || stop.is_finished()).await;
    stop.await.unwrap();
    assert_eq!(
        Arc::strong_count(&manager),
        1,
        "no work of the task holds the manager after the stop"
    );
    let asked = primary.queries();
    let turns = shared.hooks.turns.load(Ordering::SeqCst);
    tokio::time::sleep(Duration::from_secs(3_600)).await;
    for_a_while(Duration::from_millis(100)).await;
    assert_eq!(primary.queries(), asked, "a try after the stop");
    assert_eq!(
        shared.hooks.turns.load(Ordering::SeqCst),
        turns,
        "a turn of the loop after the stop"
    );
}

/// No call of the applier enters once the stop began: its work never runs, and it gives the words
/// of a stopping server. The control: before the stop the same call runs. Break: a call that does
/// not ask the gate runs its work after the stop.
#[tokio::test(start_paused = true)]
async fn no_call_of_the_applier_starts_after_the_stop() {
    // A primary that nothing answers at: its tries fail, and the test counts its own work alone.
    let silent: SocketAddr = "127.0.0.1:9".parse().unwrap();
    let (_dir, _manager, _live, watching) =
        watching(&[("copy.test", meta("copy.test", &[silent], ""))]);
    let shared = Arc::clone(&watching.shared);
    let ran = Arc::new(AtomicUsize::new(0));
    let count = || {
        let ran = Arc::clone(&ran);
        move |_: &ConfigManager, _: &Shared| {
            ran.fetch_add(1, Ordering::SeqCst);
        }
    };
    on_manager(&shared, count()).await.unwrap();
    assert_eq!(ran.load(Ordering::SeqCst), 1);
    watching.stop().await;
    let refused = on_manager(&shared, count()).await.unwrap_err();
    assert_eq!(ran.load(Ordering::SeqCst), 1, "the work ran after the stop");
    assert!(
        refused.to_string().contains("the server is stopping"),
        "{refused}"
    );
}

/// The gate counts each call inside it, and its drain waits for the last one to leave, whichever
/// order the leave and the wait take. Break: a leave that wakes no waiter keeps the drain waiting.
#[tokio::test]
async fn the_drain_waits_for_the_last_call_inside() {
    let stop = Arc::new(Stop::default());
    assert!(stop.enter() && stop.enter());
    stop.close();
    assert!(!stop.enter(), "the gate is closed");
    let waiting = {
        let stop = Arc::clone(&stop);
        tokio::spawn(async move { stop.drained().await })
    };
    tokio::task::yield_now().await;
    stop.leave();
    tokio::task::yield_now().await;
    assert!(!waiting.is_finished(), "one call is still inside");
    stop.leave();
    tokio::time::timeout(Duration::from_secs(5), waiting)
        .await
        .expect("the drain ends")
        .unwrap();
    stop.drained().await;
}

/// On a runtime of several threads, the stop cancels a try that waits on its primary outside every
/// call of the applier, and returns only once the try is gone with the socket of its query: no
/// try lives at its return, though the drop of each try is slow, and the primary hears no query
/// after it. Break: a stop that ends the loop and drops its jobs, which asks them to stop and
/// waits for none, returns while the try still drops.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_stop_waits_for_a_try_that_waits_on_its_primary() {
    let primary = Primary::new(&[(
        "copy.test",
        primary::Served {
            silent: true,
            ..primary::Served::at(10)
        },
    )])
    .await;
    let (_dir, _manager, _live, watching) =
        watching(&[("copy.test", meta("copy.test", &[primary.address], ""))]);
    let shared = Arc::clone(&watching.shared);
    *shared.hooks.slow_drop.lock().unwrap() = Duration::from_millis(300);
    until_stopped("the SOA query of the try", || primary.queries() >= 1).await;
    assert_eq!(
        shared.hooks.alive.load(Ordering::SeqCst),
        1,
        "the try waits on its primary"
    );
    watching.stop().await;
    assert_eq!(
        shared.hooks.alive.load(Ordering::SeqCst),
        0,
        "a try lives after the stop"
    );
    let asked = primary.queries();
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert_eq!(primary.queries(), asked, "a query after the stop");
}
