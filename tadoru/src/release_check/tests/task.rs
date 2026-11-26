//! The tests of `ReleaseCheck` and its task: the epoch, the cancel points, the schedule on a paused
//! clock, the kept set and the log lines.
//!
//! A test with a script does no IO and runs on a paused clock from its start. It waits for the task
//! through `yield_now` alone, so the clock moves only where the test advances it, and only after the
//! probe holds the deadline that the task armed. A test with the real feed resumes the clock before
//! it waits for the network, and each of its waits is bounded on the real clock.

use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;

use api::info::Update;
use serde_json::{Value, json};
use tadoru_core::{Prereleases, Version};
use tokio::time::Instant;

use super::fakes::{
    Act, BOUND, Pause, Point, Probe, Proxy, Script, Step, answer, fails, flagged, found,
    json as ok, yielding,
};
use super::*;
use crate::release_check::{Draws, Parts, Reason, ReleaseCheck, Source, Wall};
use tasks::aname::testing::Kept;

const RUNNING: &str = "0.1.0";
const MINUTE: Duration = Duration::from_secs(60);
const HOUR: Duration = Duration::from_secs(3600);
const DAY: Duration = Duration::from_secs(24 * 3600);

/// A check of a test, with what the test reads of it.
struct Rig {
    check: Arc<ReleaseCheck>,
    source: Arc<Source>,
    probe: Arc<Probe>,
    wall: Arc<AtomicU64>,
}

impl Rig {
    fn new(source: Source, way: Way, pause: Option<Arc<Pause>>, running: &str) -> Self {
        let source = Arc::new(source);
        let probe = Arc::new(Probe::default());
        let wall = Arc::new(AtomicU64::new(WALL));
        let parts = Parts {
            source: Arc::clone(&source),
            way,
            wall: Wall::Set(Arc::clone(&wall)),
            draws: Draws::Fixed(0),
            probe: Some(Arc::clone(&probe)),
            pause,
        };
        let check = ReleaseCheck::with(tokio::runtime::Handle::current(), parts, running);
        Self {
            check: Arc::new(check),
            source,
            probe,
            wall,
        }
    }

    fn scripted(steps: Vec<Step>) -> (Self, Arc<Script>) {
        Self::scripted_as(steps, None, RUNNING)
    }

    fn scripted_as(
        steps: Vec<Step>,
        pause: Option<Arc<Pause>>,
        running: &str,
    ) -> (Self, Arc<Script>) {
        let script = Script::new(steps);
        let direct = Way::new(Routes::direct(), None);
        let rig = Self::new(Source::Script(Arc::clone(&script)), direct, pause, running);
        (rig, script)
    }

    /// The report with the check on, as JSON.
    fn report(&self) -> Value {
        serde_json::to_value(self.check.slot().update(true)).unwrap()
    }

    /// The holders of the source: this rig, the check, and one for each task that is alive.
    fn holders(&self) -> usize {
        Arc::strong_count(&self.source)
    }

    fn set_wall(&self, seconds: u64) {
        self.wall.store(seconds, Ordering::SeqCst);
    }

    /// Advance the paused clock to the deadline `at` of the probe, and wait until the task armed
    /// its next one, so the check of `at` ended.
    async fn run_to(&self, at: usize) {
        let deadline = self.probe.deadlines()[at];
        tokio::time::advance(deadline.saturating_duration_since(Instant::now())).await;
        self.probe.wait(at + 2).await;
    }
}

/// Yield a while, so each task that is ready runs.
async fn settle() {
    for _ in 0..100 {
        tokio::task::yield_now().await;
    }
}

/// Wait on the real clock, within [`BOUND`], until `done`.
async fn real_wait(done: impl Fn() -> bool, what: &str) {
    let waited = tokio::time::timeout(BOUND, async {
        while !done() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await;
    assert!(waited.is_ok(), "{what} did not happen");
}

/// Join `other` once it ended, yielding to the runtime until then, within [`BOUND`] of the real
/// clock. A count of yields is no bound of time on a loaded machine.
async fn joined(other: thread::JoinHandle<()>) {
    let end = std::time::Instant::now() + BOUND;
    while !other.is_finished() {
        assert!(std::time::Instant::now() < end, "the thread did not end");
        tokio::task::yield_now().await;
    }
    other.join().unwrap();
}

/// The lines of `kept` at `level` that hold `message`.
fn lines(kept: &Kept, level: &str, message: &str) -> usize {
    kept.text()
        .lines()
        .filter(|line| line.contains(level) && line.contains(message))
        .count()
}

/// A race: the task stops in a pause after its check and before its publish takes the lock, on the
/// thread of the runtime, so the abort cannot cut it. A thread outside the runtime turns the check
/// off and on, and both calls return. The task then runs on to its publish, which the epoch
/// refuses, and it ends. Nothing of the old epoch shows, up to the first check of the new task.
/// Break: drop the compare of the epoch in `UpdateSlot::publish`, and `9.9.9` shows.
#[tokio::test(start_paused = true)]
async fn a_task_past_its_last_yield_cannot_publish_after_a_stop() {
    let pause = Pause::at(Point::Publish);
    let (rig, script) =
        Rig::scripted_as(vec![found(&["v9.9.9"])], Some(Arc::clone(&pause)), RUNNING);
    rig.check.apply(Some(Prereleases::Skip));
    rig.probe.wait(1).await;
    let other = {
        let (check, pause) = (Arc::clone(&rig.check), Arc::clone(&pause));
        thread::spawn(move || {
            pause.reached();
            check.apply(None);
            check.apply(Some(Prereleases::Skip));
            pause.release();
        })
    };
    tokio::time::advance(MINUTE).await;
    joined(other).await;
    rig.probe.wait(2).await;
    settle().await;
    assert_eq!(script.checks(), 1);
    assert_eq!(rig.report(), json!({"state": "waiting"}));
    // The old task ended at its refused publish: the rig, the check and the new task hold the
    // source.
    assert_eq!(rig.holders(), 3);
    tokio::time::advance(MINUTE - Duration::from_secs(1)).await;
    settle().await;
    assert_eq!(rig.report(), json!({"state": "waiting"}));
    assert_eq!(script.checks(), 1);
}

/// A drop of the check while its task waits before its publish: the drop moves the epoch before it
/// aborts, so the publish is refused, and a holder of the slot sees nothing of it.
/// Break: abort without the stop, and `9.9.9` shows.
#[tokio::test(start_paused = true)]
async fn a_drop_refuses_the_publish_of_its_task() {
    let pause = Pause::at(Point::Publish);
    let (rig, _script) =
        Rig::scripted_as(vec![found(&["v9.9.9"])], Some(Arc::clone(&pause)), RUNNING);
    rig.check.apply(Some(Prereleases::Skip));
    rig.probe.wait(1).await;
    let slot = rig.check.slot();
    let Rig {
        check,
        source,
        probe,
        ..
    } = rig;
    let other = {
        let pause = Arc::clone(&pause);
        thread::spawn(move || {
            pause.reached();
            drop(check);
            pause.release();
        })
    };
    tokio::time::advance(MINUTE).await;
    joined(other).await;
    yielding(|| Arc::strong_count(&source) == 1, "the end of the task").await;
    assert_eq!(slot.update(true), Some(Update::waiting()));
    assert_eq!(probe.deadlines().len(), 1);
}

/// Off then on, back to back: the off drops what the check found, and aborts the old task, whose
/// check of 24 hours later never comes. One check at 60 seconds after the new start, and its own
/// check 24 hours after that.
#[tokio::test(start_paused = true)]
async fn off_then_on_in_a_row_are_both_seen() {
    let (rig, script) = Rig::scripted(vec![
        found(&["v0.2.0"]),
        found(&["v0.2.0"]),
        found(&["v0.2.0"]),
    ]);
    let start = Instant::now();
    rig.check.apply(Some(Prereleases::Skip));
    rig.probe.wait(1).await;
    rig.run_to(0).await;
    assert_eq!(rig.report()["state"], "ok");

    rig.check.apply(None);
    rig.check.apply(Some(Prereleases::Skip));
    assert_eq!(rig.report(), json!({"state": "waiting"}));
    rig.probe.wait(3).await;
    yielding(|| rig.holders() == 3, "the end of the old task").await;
    let deadlines = rig.probe.deadlines();
    assert_eq!(deadlines[1], start + MINUTE + DAY);
    assert_eq!(deadlines[2], start + MINUTE + MINUTE);

    rig.run_to(2).await;
    assert_eq!(script.checks(), 2);
    // Past the deadline of the old task: no check.
    tokio::time::advance(DAY - MINUTE + Duration::from_secs(1)).await;
    settle().await;
    assert_eq!(script.checks(), 2);
    tokio::time::advance(MINUTE).await;
    rig.probe.wait(5).await;
    assert_eq!(script.checks(), 3);
}

/// A jump of the wall clock moves `checked_at` and no deadline: each deadline is the one before it
/// plus 24 hours, whether the wall clock jumps 30 days ahead or 60 days back. Break: read a deadline
/// from the wall clock, and it moves with it.
#[tokio::test(start_paused = true)]
async fn a_jump_of_the_wall_clock_moves_checked_at_and_no_deadline() {
    let (rig, _script) = Rig::scripted(vec![found(&[]), found(&[]), found(&[])]);
    let start = Instant::now();
    rig.check.apply(Some(Prereleases::Skip));
    rig.probe.wait(1).await;
    assert_eq!(rig.probe.deadlines()[0], start + MINUTE);
    rig.run_to(0).await;
    assert_eq!(rig.report()["checked_at"], WALL);

    let ahead = WALL + 30 * 86_400;
    rig.set_wall(ahead);
    rig.run_to(1).await;
    assert_eq!(rig.report()["checked_at"], ahead);
    let back = WALL - 60 * 86_400;
    rig.set_wall(back);
    rig.run_to(2).await;
    assert_eq!(rig.report()["checked_at"], back);
    let deadlines = rig.probe.deadlines();
    assert_eq!(
        deadlines[1..],
        [
            start + MINUTE + DAY,
            start + MINUTE + DAY * 2,
            start + MINUTE + DAY * 3
        ]
    );
}

/// A change of `update_prereleases` picks again from the last good check, with no request and with
/// the same task. A stable tag that the feed marks `prerelease: true` is a pre-release.
#[tokio::test(start_paused = true)]
async fn a_new_choice_picks_again_from_the_kept_set_with_no_request() {
    let (rig, script) = Rig::scripted(vec![flagged(&[
        ("v0.2.0", false),
        ("v0.3.0-rc.1", false),
        ("v0.4.0", true),
    ])]);
    rig.check.apply(Some(Prereleases::Skip));
    rig.probe.wait(1).await;
    rig.run_to(0).await;
    assert_eq!(rig.report()["latest"], "0.2.0");
    assert_eq!(rig.report()["prerelease"], false);
    rig.check.apply(Some(Prereleases::Count));
    assert_eq!(rig.report()["latest"], "0.4.0");
    // A stable tag that the feed flags is a pre-release.
    assert_eq!(rig.report()["prerelease"], true);
    assert_eq!(
        rig.report()["url"],
        "https://github.com/bitcldr/tadoru/releases/tag/v0.4.0"
    );
    rig.check.apply(Some(Prereleases::Skip));
    assert_eq!(rig.report()["latest"], "0.2.0");
    assert_eq!(rig.report()["prerelease"], false);
    settle().await;
    assert_eq!(script.checks(), 1);
    assert_eq!(rig.probe.deadlines().len(), 2);
    assert_eq!(rig.holders(), 3);
}

/// A node that runs a pre-release counts pre-releases with `update_prereleases` off. Break: make
/// the picks against a stable running version, and the pick is `0.1.9`.
#[tokio::test(start_paused = true)]
async fn a_running_prerelease_counts_prereleases() {
    let (rig, _script) =
        Rig::scripted_as(vec![found(&["v0.2.0-rc.2", "v0.1.9"])], None, "0.2.0-rc.1");
    rig.check.apply(Some(Prereleases::Skip));
    rig.probe.wait(1).await;
    rig.run_to(0).await;
    assert_eq!(rig.report()["latest"], "0.2.0-rc.2");
    assert_eq!(rig.report()["newer"], true);
}

/// A failure keeps the last good result, and the back-off follows: 1 hour, then 2, then the 5
/// hours that a `limit` names over the 4 of the back-off, then 24 hours after a good check.
#[tokio::test(start_paused = true)]
async fn failures_keep_the_good_result_and_back_off() {
    let limit = Reason::Limit {
        named: Some(HOUR * 5),
    };
    let (rig, _script) = Rig::scripted(vec![
        found(&["v0.2.0"]),
        fails(Reason::Connect),
        fails(Reason::Connect),
        fails(limit),
        found(&["v0.2.0"]),
    ]);
    rig.check.apply(Some(Prereleases::Skip));
    rig.probe.wait(1).await;
    rig.run_to(0).await;
    rig.set_wall(WALL + 10);
    rig.run_to(1).await;
    rig.run_to(2).await;
    assert_eq!(
        rig.report(),
        json!({"state": "failed", "checked_at": WALL + 10, "reason": "connect",
               "latest": "0.2.0", "url": "https://github.com/bitcldr/tadoru/releases/tag/v0.2.0",
               "prerelease": false, "newer": true, "good_at": WALL})
    );
    rig.run_to(3).await;
    assert_eq!(rig.report()["reason"], "limit");
    rig.run_to(4).await;
    assert_eq!(rig.report()["state"], "ok");
    let deadlines = rig.probe.deadlines();
    let waits: Vec<Duration> = deadlines.windows(2).map(|two| two[1] - two[0]).collect();
    assert_eq!(waits, [DAY, HOUR, HOUR * 2, HOUR * 5, DAY]);
}

/// A warning for each kind of failure in a row, and an info line for each newer version, once
/// until another one is named: A, A, B, A names A, B and A.
#[tokio::test(start_paused = true)]
async fn the_log_names_each_kind_of_failure_and_each_new_version_once() {
    let kept = Kept::default();
    let _log = tracing::subscriber::set_default(kept.subscriber(tracing::Level::INFO));
    let (rig, _script) = Rig::scripted(vec![
        fails(Reason::Connect),
        fails(Reason::Connect),
        fails(Reason::Tls),
        found(&["v0.2.0"]),
        fails(Reason::Connect),
        found(&["v0.2.0"]),
        found(&["v0.3.0"]),
        found(&["v0.2.0"]),
    ]);
    rig.check.apply(Some(Prereleases::Skip));
    rig.probe.wait(1).await;
    let mut seen = Vec::new();
    for at in 0..8 {
        rig.run_to(at).await;
        seen.push((
            lines(&kept, "WARN", "the update check failed"),
            lines(&kept, "INFO", "a newer release of Tadoru is out"),
        ));
    }
    assert_eq!(
        seen,
        [
            (1, 0),
            (1, 0),
            (2, 0),
            (2, 1),
            (3, 1),
            (3, 1),
            (3, 2),
            (3, 3)
        ]
    );
    assert!(kept.text().contains("version=0.3.0"), "{}", kept.text());
}

/// The commit of the first revision runs outside the runtime: `apply` there spawns through the
/// handle, with no panic, and the task runs.
#[tokio::test(start_paused = true)]
async fn apply_runs_on_a_thread_outside_the_runtime() {
    let (rig, script) = Rig::scripted(vec![found(&[])]);
    let check = Arc::clone(&rig.check);
    let (done, returned) = std::sync::mpsc::channel();
    let other = thread::spawn(move || {
        check.apply(Some(Prereleases::Skip));
        let _ = done.send(());
    });
    // A bound on the real clock: an `apply` that waited for its task would wait here for good,
    // because the task runs on this thread.
    returned.recv_timeout(BOUND).expect("apply did not return");
    other.join().unwrap();
    rig.probe.wait(1).await;
    rig.run_to(0).await;
    assert_eq!(script.checks(), 1);
}

/// The same choice twice is one task and no new epoch. Off clears the report, and off twice is
/// nothing.
#[tokio::test(start_paused = true)]
async fn the_same_choice_twice_is_no_work() {
    let (rig, _script) = Rig::scripted(vec![found(&["v0.2.0"])]);
    rig.check.apply(Some(Prereleases::Skip));
    rig.check.apply(Some(Prereleases::Skip));
    rig.probe.wait(1).await;
    settle().await;
    assert_eq!(rig.probe.deadlines().len(), 1);
    assert_eq!(rig.holders(), 3);
    rig.run_to(0).await;
    assert_eq!(rig.report()["state"], "ok");
    rig.check.apply(None);
    // The off cleared what the check found.
    assert_eq!(rig.report(), json!({"state": "waiting"}));
    rig.check.apply(None);
    yielding(|| rig.holders() == 2, "the end of the task").await;
}

/// A task that panicked, already ended when the next revision looks, is started again with a new
/// epoch, and the report keeps the last good result under the new choice.
/// Break: start it again with `UpdateSlot::start`, and the report is `waiting`.
#[tokio::test(start_paused = true)]
async fn a_task_that_panicked_starts_again_and_keeps_the_report() {
    let (rig, script) = Rig::scripted(vec![
        found(&["v0.2.0", "v0.3.0-rc.1"]),
        Step::Panics,
        found(&["v0.2.0"]),
    ]);
    rig.check.apply(Some(Prereleases::Skip));
    rig.probe.wait(1).await;
    rig.run_to(0).await;
    tokio::time::advance(DAY).await;
    yielding(|| rig.check.ended(), "the end of the task").await;
    assert_eq!(script.checks(), 2);
    assert_eq!(rig.report()["latest"], "0.2.0");

    let restarted = Instant::now();
    rig.check.apply(Some(Prereleases::Count));
    assert_eq!(
        rig.report(),
        json!({"state": "ok", "checked_at": WALL, "latest": "0.3.0-rc.1",
               "url": "https://github.com/bitcldr/tadoru/releases/tag/v0.3.0-rc.1",
               "prerelease": true, "newer": true})
    );
    rig.probe.wait(3).await;
    assert_eq!(rig.probe.deadlines()[2], restarted + MINUTE);
    rig.run_to(2).await;
    assert_eq!(script.checks(), 3);
    assert_eq!(rig.report()["latest"], "0.2.0");
}

/// A running version that does not read starts no task: the report says `version`, at the wall
/// time of the start. Off clears it.
#[tokio::test(start_paused = true)]
async fn a_version_that_does_not_read_runs_no_check() {
    let (rig, script) = Rig::scripted_as(vec![found(&["v0.2.0"])], None, "not a version");
    rig.check.apply(Some(Prereleases::Skip));
    assert_eq!(
        rig.report(),
        json!({"state": "failed", "checked_at": WALL, "reason": "version"})
    );
    rig.check.apply(Some(Prereleases::Count));
    settle().await;
    assert_eq!(rig.holders(), 2);
    assert!(rig.probe.deadlines().is_empty());
    assert_eq!(script.checks(), 0);
    rig.check.apply(None);
    assert_eq!(rig.report(), json!({"state": "waiting"}));
}

/// The version that this build names reads, so the start, which passes it, never meets the report
/// of `version`.
#[test]
fn the_version_of_this_build_reads() {
    assert!(Version::parse(crate::RELEASE_VERSION).is_ok());
}

/// A check of the real feed, whose first check starts once the clock passed its first wait. The
/// clock runs again before the check, so no deadline of a page passes early.
async fn started(feed: Feed, way: Way) -> Rig {
    let rig = Rig::new(Source::Feed(feed), way, None, RUNNING);
    rig.check.apply(Some(Prereleases::Skip));
    rig.probe.wait(1).await;
    tokio::time::pause();
    tokio::time::advance(MINUTE + Duration::from_secs(1)).await;
    tokio::time::resume();
    rig
}

/// What a cancel leaves: the task is gone, so its socket with it. Nothing was published before the
/// cancel, so the report says nothing more here: the publish after a stop is the
/// test of the race and of the drop.
async fn assert_stopped(rig: &Rig) {
    real_wait(|| rig.holders() == 2, "the end of the task").await;
}

/// A cancel during the handshake with a proxy of each kind closes the socket to the proxy at once.
/// Break: move the epoch and do not abort, and the proxy sees no close within its bound.
#[tokio::test]
async fn a_cancel_in_the_tunnel_closes_it() {
    let authority = Authority::new();
    let fake = FakeFeed::start(&authority, NAME, |_: &Asked| Reply::Bytes(ok("[]"))).await;
    for kind in [ProxyKind::Socks5, ProxyKind::Http] {
        let map = [(NAME, fake.address())];
        let proxy = match kind {
            ProxyKind::Socks5 => Proxy::socks5(&map, Act::Stall).await,
            ProxyKind::Http => Proxy::http(&map, Act::Stall).await,
        };
        let lookups = Lookups::new(&[]);
        let way = Way::new(through(kind, proxy.address(), None), None);
        let rig = started(feed_of(&authority, &fake, &lookups), way).await;
        proxy.stalled().await;
        rig.check.apply(None);
        proxy.closed().await;
        assert_stopped(&rig).await;
    }
    assert_eq!(fake.accepted(), 0);
}

/// A cancel during TLS closes the socket to the feed.
#[tokio::test]
async fn a_cancel_in_tls_closes_the_socket() {
    let authority = Authority::new();
    let silent = FakeFeed::silent().await;
    let lookups = Lookups::new(&[(NAME, loopback())]);
    let rig = started(
        feed_of(&authority, &silent, &lookups),
        Way::new(Routes::direct(), None),
    )
    .await;
    silent.arrived().await;
    rig.check.apply(None);
    silent.closed().await;
    assert_stopped(&rig).await;
}

/// A cancel during the body closes the connection that hyper drives in the same task.
#[tokio::test]
async fn a_cancel_in_the_body_closes_the_connection() {
    let authority = Authority::new();
    let part = answer("200 OK", &[("content-type", "application/json")], b"");
    let part = String::from_utf8(part)
        .unwrap()
        .replace("content-length: 0", "content-length: 1000");
    let part = [part.into_bytes(), b"[{\"tag_name\":".to_vec()].concat();
    let fake = FakeFeed::start(&authority, NAME, move |_: &Asked| {
        Reply::StallAfter(part.clone())
    })
    .await;
    let lookups = Lookups::new(&[(NAME, loopback())]);
    let rig = started(
        feed_of(&authority, &fake, &lookups),
        Way::new(Routes::direct(), None),
    )
    .await;
    fake.arrived().await;
    rig.check.apply(None);
    fake.closed().await;
    assert_stopped(&rig).await;
}

/// A cancel during the lookup: the lookup runs on to its end on the blocking pool, nothing reads
/// its result, and no socket opens. Break: move the epoch and do not abort, and the result is read.
#[tokio::test]
async fn a_cancel_in_the_lookup_reads_nothing_of_it() {
    let authority = Authority::new();
    let fake = FakeFeed::start(&authority, NAME, |_: &Asked| Reply::Bytes(ok("[]"))).await;
    let lookups = Lookups::held(&[(NAME, loopback())]);
    let rig = started(
        feed_of(&authority, &fake, &lookups),
        Way::new(Routes::direct(), None),
    )
    .await;
    lookups.started().await;
    rig.check.apply(None);
    assert_stopped(&rig).await;
    lookups.open_gate();
    real_wait(|| lookups.ends().0, "the end of the lookup").await;
    settle().await;
    assert_eq!(lookups.ends(), (true, false));
    assert!(lookups.opened().is_empty());
    assert_eq!(fake.accepted(), 0);
}

/// Once `apply(None)` returns, no request goes to hyper. The task
/// stops in a pause after TLS and before the hand-off. A thread outside the runtime turns the check
/// off, and then releases the pause. The feed reads no request. Break: take the gate off the
/// hand-off, and the feed reads one.
#[tokio::test]
async fn no_request_goes_to_hyper_once_the_check_is_off() {
    let authority = Authority::new();
    let fake = FakeFeed::start(&authority, NAME, |_: &Asked| Reply::Bytes(ok("[]"))).await;
    let lookups = Lookups::new(&[(NAME, loopback())]);
    let pause = Pause::at(Point::Request);
    let feed = feed_of(&authority, &fake, &lookups).paused(Arc::clone(&pause));
    let rig = Rig::new(
        Source::Feed(feed),
        Way::new(Routes::direct(), None),
        None,
        RUNNING,
    );
    let other = {
        let (check, pause) = (Arc::clone(&rig.check), Arc::clone(&pause));
        thread::spawn(move || {
            pause.reached();
            check.apply(None);
            pause.release();
        })
    };
    rig.check.apply(Some(Prereleases::Skip));
    rig.probe.wait(1).await;
    tokio::time::pause();
    tokio::time::advance(MINUTE + Duration::from_secs(1)).await;
    tokio::time::resume();
    real_wait(|| other.is_finished(), "the thread").await;
    other.join().unwrap();
    assert_stopped(&rig).await;
    fake.ended().await;
    assert_eq!(fake.accepted(), 1);
    assert!(fake.asked().is_empty(), "{:?}", fake.pages());
}

/// A stop before the first tunnel write leaves a proxy of either kind with no byte of the tunnel.
/// The task stops in a pause after the socket to the proxy opens, and before
/// the tunnel request. A thread outside the runtime turns the check off, and then releases the
/// pause. The proxy reads no byte, and the control shows that the socket did open. The bytes of
/// each kind are gathered before the assert, so a failure names each kind that leaked. Break: take
/// the gate off the writes of the tunnel, and the proxy reads the greeting of SOCKS5 and the
/// `CONNECT` of HTTP.
#[tokio::test]
async fn a_stop_before_the_first_tunnel_write_leaves_the_proxy_with_no_tunnel_byte() {
    let authority = Authority::new();
    let fake = FakeFeed::start(&authority, NAME, |_: &Asked| Reply::Bytes(ok("[]"))).await;
    let mut leaked = Vec::new();
    for kind in [ProxyKind::Socks5, ProxyKind::Http] {
        let map = [(NAME, fake.address())];
        let proxy = match kind {
            ProxyKind::Socks5 => Proxy::socks5(&map, Act::Tunnel).await,
            ProxyKind::Http => Proxy::http(&map, Act::Tunnel).await,
        };
        let pause = Pause::at(Point::Opened);
        let lookups = Lookups::paused(Arc::clone(&pause));
        let rig = Rig::new(
            Source::Feed(feed_of(&authority, &fake, &lookups)),
            Way::new(through(kind, proxy.address(), None), None),
            None,
            RUNNING,
        );
        let other = {
            let (check, pause) = (Arc::clone(&rig.check), Arc::clone(&pause));
            thread::spawn(move || {
                pause.reached();
                check.apply(None);
                pause.release();
            })
        };
        rig.check.apply(Some(Prereleases::Skip));
        rig.probe.wait(1).await;
        tokio::time::pause();
        tokio::time::advance(MINUTE + Duration::from_secs(1)).await;
        tokio::time::resume();
        joined(other).await;
        assert_stopped(&rig).await;
        proxy.ended().await;
        let sent = proxy.sent();
        assert_eq!(sent.accepted, 1, "{kind:?}");
        assert_eq!(lookups.opened(), [proxy.address()], "{kind:?}");
        if !sent.raw.is_empty() {
            leaked.push(format!("{kind:?}: {:02X?}", sent.raw));
        }
    }
    assert!(leaked.is_empty(), "{leaked:?}");
    assert_eq!(fake.accepted(), 0);
}

/// A `Retry-After` date of a 429 reads against the wall clock of the task, and then lives on the
/// monotonic clock: a jump of the wall clock after it moves no deadline. Break:
/// give the feed the clock of the system, and the date is in the past, so the wait is the back-off
/// of 1 hour.
#[tokio::test]
async fn a_date_of_retry_after_reads_the_wall_clock_of_the_task() {
    let authority = Authority::new();
    // 2023-11-15 03:13:20 UTC: 5 hours after the wall clock of the test.
    let limited = answer(
        "429 Too Many Requests",
        &[("retry-after", "Wed, 15 Nov 2023 03:13:20 GMT")],
        b"",
    );
    let fake = FakeFeed::start(&authority, NAME, move |_: &Asked| {
        Reply::Bytes(limited.clone())
    })
    .await;
    let lookups = Lookups::new(&[(NAME, loopback())]);
    let rig = started(
        feed_of(&authority, &fake, &lookups),
        Way::new(Routes::direct(), None),
    )
    .await;
    real_wait(|| rig.probe.deadlines().len() == 2, "the end of the check").await;
    assert_eq!(rig.report()["reason"], "limit");
    let deadlines = rig.probe.deadlines();
    let wait = deadlines[1] - deadlines[0];
    assert!(wait >= HOUR * 5 && wait < HOUR * 5 + BOUND, "{wait:?}");

    rig.set_wall(WALL + 30 * 86_400);
    tokio::time::pause();
    tokio::time::advance(
        deadlines[1].saturating_duration_since(Instant::now()) - Duration::from_secs(1),
    )
    .await;
    settle().await;
    assert_eq!(fake.pages(), [1]);
    tokio::time::advance(Duration::from_secs(2)).await;
    tokio::time::resume();
    real_wait(|| fake.pages().len() == 2, "the second check").await;
    real_wait(|| rig.probe.deadlines().len() == 3, "the end of the check").await;
    assert_eq!(rig.report()["checked_at"], WALL + 30 * 86_400);
}

/// The check of the project, as the start builds it: the routes that it was given. Turned on and
/// dropped before its first check, which waits at least a minute, it does not panic.
#[tokio::test]
async fn the_check_of_the_project_starts_off() {
    let way = Way::new(Routes::direct(), None);
    let feed = Feed::github(tokio_rustls::rustls::RootCertStore::empty());
    let check = ReleaseCheck::new(tokio::runtime::Handle::current(), feed, way, RUNNING);
    assert_eq!(*check.way().routes(), Routes::direct());
    check.apply(Some(Prereleases::Skip));
    drop(check);
}

/// The stop closes the check for good. A good check first, so the close has a
/// report to drop. After the close, a revision that a writer commits while the stop waits for it
/// starts no task, arms no wait and asks nothing, past a day. Break: take the latch out of `close`,
/// and the commit starts the check again; or take the stop of the slot out of it, and `9.9.9`
/// stays.
#[tokio::test(start_paused = true)]
async fn a_closed_check_never_starts_again() {
    let (rig, script) = Rig::scripted(vec![found(&["v9.9.9"]), found(&["v9.9.9"])]);
    rig.check.apply(Some(Prereleases::Skip));
    rig.probe.wait(1).await;
    rig.run_to(0).await;
    assert_eq!(rig.report()["latest"], "9.9.9");
    rig.check.close();
    assert!(!rig.check.on());
    assert_eq!(rig.report(), json!({"state": "waiting"}));
    rig.check.apply(Some(Prereleases::Count));
    assert!(!rig.check.on());
    tokio::time::advance(25 * HOUR).await;
    settle().await;
    assert_eq!(script.checks(), 1);
    assert_eq!(rig.probe.deadlines().len(), 2);
    assert_eq!(rig.report(), json!({"state": "waiting"}));
    assert_eq!(rig.holders(), 2);
}

/// A close while the task waits before its publish, past its last yield, where the abort cannot
/// cut it: the close moves the epoch, so the publish is refused and nothing of it shows. Break:
/// take the stop of the slot out of `close`, and `9.9.9` shows.
#[tokio::test(start_paused = true)]
async fn a_close_refuses_the_publish_of_its_task() {
    let pause = Pause::at(Point::Publish);
    let (rig, script) =
        Rig::scripted_as(vec![found(&["v9.9.9"])], Some(Arc::clone(&pause)), RUNNING);
    rig.check.apply(Some(Prereleases::Skip));
    rig.probe.wait(1).await;
    let other = {
        let (check, pause) = (Arc::clone(&rig.check), Arc::clone(&pause));
        thread::spawn(move || {
            pause.reached();
            check.close();
            pause.release();
        })
    };
    tokio::time::advance(MINUTE).await;
    joined(other).await;
    yielding(|| rig.holders() == 2, "the end of the task").await;
    assert_eq!(script.checks(), 1);
    assert_eq!(rig.report(), json!({"state": "waiting"}));
    assert!(!rig.check.on());
}

/// A close during the body of a page cuts it: the feed sees the connection close, and nothing of
/// the check shows. Break: latch the state with no abort, and the connection stays open.
#[tokio::test]
async fn a_close_during_a_page_cuts_it() {
    let authority = Authority::new();
    let part = answer("200 OK", &[("content-type", "application/json")], b"");
    let part = String::from_utf8(part)
        .unwrap()
        .replace("content-length: 0", "content-length: 1000");
    let part = [part.into_bytes(), b"[{\"tag_name\":".to_vec()].concat();
    let fake = FakeFeed::start(&authority, NAME, move |_: &Asked| {
        Reply::StallAfter(part.clone())
    })
    .await;
    let lookups = Lookups::new(&[(NAME, loopback())]);
    let rig = started(
        feed_of(&authority, &fake, &lookups),
        Way::new(Routes::direct(), None),
    )
    .await;
    fake.arrived().await;
    rig.check.close();
    fake.closed().await;
    assert_stopped(&rig).await;
    assert_eq!(rig.report(), json!({"state": "waiting"}));
}

/// A close during the lookup: the lookup runs on to its end on the blocking pool, after the close,
/// and nothing reads its answer: no socket opens and the feed is never reached. Break: latch the
/// state with no abort, and the answer is read and a socket opens.
#[tokio::test]
async fn a_lookup_that_ends_after_the_close_is_not_read() {
    let authority = Authority::new();
    let fake = FakeFeed::start(&authority, NAME, |_: &Asked| Reply::Bytes(ok("[]"))).await;
    let lookups = Lookups::held(&[(NAME, loopback())]);
    let rig = started(
        feed_of(&authority, &fake, &lookups),
        Way::new(Routes::direct(), None),
    )
    .await;
    lookups.started().await;
    rig.check.close();
    assert_stopped(&rig).await;
    lookups.open_gate();
    real_wait(|| lookups.ends().0, "the end of the lookup").await;
    settle().await;
    assert_eq!(lookups.ends(), (true, false));
    assert!(lookups.opened().is_empty());
    assert_eq!(fake.accepted(), 0);
}
