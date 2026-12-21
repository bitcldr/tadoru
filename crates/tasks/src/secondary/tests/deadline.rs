//! The deadline of a copy, which the task follows through the zones that are published now: a
//! load or a check whose end the task never reads, a commit that brings a deadline earlier with no
//! publish, a read of a revision that waits, the start, a publish that merges with another, a
//! worker of an expiry that waits, a late answer of an expiry, a cell that moves back, and the
//! gate of an expiry. Each expiry is seen through a `pipeline::DnsService` over the zones in force:
//! NOERROR with AA set before the deadline, SERVFAIL after it.

// The tests hold the locks of the hooks across their waits on purpose: the workers of the task wait
// on them on their blocking threads, not on this one.
#![allow(clippy::await_holding_lock)]

use std::net::SocketAddr;
use tadoru_core::UnixSeconds;

use dns_proto::{Class, Message, Opcode, Question, Rcode};
use pipeline::{PeerAddress, QueryContext, Relays, Response};
use tadoru_core::Transport;
use zone::copy::{CopyBounds, CopyDeadline, CopyMark};

use super::super::{
    BOOK_WAIT, Flight, Job, LONGEST_SLEEP, Now, REMOVAL_RETRY, Task, Watching, seconds, spawned,
};
use super::notified::{from_host, service_over};
use super::*;

const APEX: &str = "copy.test";

/// A quarter of a second, the step of the clock that the tests move by hand.
const QUARTER: Duration = Duration::from_millis(250);

fn copy_id() -> ZoneId {
    zone_id(APEX)
}

/// What the primary serves for the zone at serial 10, with the refresh of an hour, the retry of
/// ten minutes and the expire of two hours, and the EDNS EXPIRE `expire`.
fn lasting(expire: Option<u32>) -> Served {
    Served {
        timers: (3600, 600, 7200),
        expire,
        ..Served::at(10)
    }
}

/// The zone from a primary that serves `served`, with `more` in its `zone.toml`, after its first
/// try loaded serial 10. The wall of the task starts at the real clock, which the query path reads
/// to judge the cell of a copy, so a cell ahead of the wall of the task is ahead of the query path
/// too.
async fn serving(served: Served, more: &str) -> (Primary, Running) {
    let primary = Primary::new(&[(APEX, served)]).await;
    let dir = made(&[(APEX, meta(APEX, &[primary.address], more))]);
    let (running, _watching) = watched(dir, NOW + 10, SystemTime::now(), |_, _| {});
    running.tries_end(1, Duration::from_secs(60)).await;
    assert_eq!(running.served(APEX), (Some(10), None));
    (primary, running)
}

/// The wall clock of the task.
fn wall(running: &Running) -> SystemTime {
    running.shared.wall.now()
}

/// Whether the zone is stopped for its deadline in the zones in force.
fn expired(running: &Running) -> bool {
    running.served(APEX).1.as_deref() == Some(config::STOP_EXPIRED)
}

/// Wait for `done`, with the clock moved by hand by `step` at each turn, at most 20 seconds of real
/// time and `most` of the clock. A worker that a hook holds stops the clock of tokio, so the
/// tests that hold one move it by hand.
async fn by_hand(
    running: &Running,
    what: &str,
    (step, most): (Duration, Duration),
    done: impl Fn(&Running) -> bool,
) {
    let real = std::time::Instant::now() + Duration::from_secs(20);
    let end = tokio::time::Instant::now() + most;
    while !done(running) {
        assert!(
            std::time::Instant::now() < real && tokio::time::Instant::now() < end,
            "waited for {what}: {:?}",
            running.tries.load()
        );
        tokio::time::advance(step).await;
        tokio::task::yield_now().await;
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// Run the runtime and the blocking threads for `real` of real time, with the clock stopped, so
/// the task takes each wake that waits.
async fn settle(real: Duration) {
    let end = std::time::Instant::now() + real;
    while std::time::Instant::now() < end {
        tokio::task::yield_now().await;
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// The code and the AA bit of the answer to a query of the SOA of the zone, through a service
/// over the zones in force.
async fn answer(running: &Running) -> (Rcode, bool) {
    let notifies = running
        .notifies
        .lock()
        .unwrap()
        .clone()
        .expect("the test holds the slots");
    let snapshot = running.live.snapshot();
    let service = service_over(
        &notifies,
        Arc::clone(&snapshot.zones),
        snapshot.revision.value(),
    );
    let question = Question {
        name: primary::name(APEX),
        qtype: RecordType::SOA,
        qclass: Class::IN,
    };
    let mut query = Vec::new();
    Message::query(0x5a5a, Opcode::QUERY, question)
        .write(&mut query)
        .unwrap();
    let ctx = QueryContext::new(
        PeerAddress::new(SocketAddr::from(([192, 0, 2, 1], 40_000))).unwrap(),
        SocketAddr::from(([127, 0, 0, 1], 53)),
        Transport::Udp,
        1232,
        Relays::PLAIN,
    );
    let mut out = Vec::new();
    let response = service.handle(&query, ctx, &mut out).await;
    assert!(matches!(response, Response::Answered), "an answer");
    let reply = Message::parse(&out).unwrap();
    (reply.rcode(), reply.flags.authoritative())
}

/// The zone answers its SOA with NOERROR and AA set.
async fn answers(running: &Running) {
    assert_eq!(answer(running).await, (Rcode::NOERROR, true));
}

/// The zone answers SERVFAIL.
async fn fails(running: &Running) {
    assert_eq!(answer(running).await.0, Rcode::SERVFAIL);
}

/// The zone answers before `deadline`, and is stopped `expired` within a second past it, with the
/// clock moved by hand. Then it answers SERVFAIL.
async fn stops_at(running: &Running, deadline: SystemTime) {
    assert!(wall(running) < deadline, "the deadline is ahead");
    assert!(
        SystemTime::now() < deadline,
        "the deadline {deadline:?} is behind the real clock, which the query path reads, so the \
         zone answers SERVFAIL before the task stops it: start the wall of the task at the real \
         clock"
    );
    answers(running).await;
    let left = deadline.duration_since(wall(running)).unwrap();
    by_hand(
        running,
        "the stop of the zone",
        (QUARTER, left + Duration::from_secs(2)),
        expired,
    )
    .await;
    assert!(
        wall(running) <= deadline + Duration::from_secs(1),
        "stopped {:?} past the deadline",
        wall(running).duration_since(deadline)
    );
    fails(running).await;
}

/// An ask of the API for the zone, as the route sends it, with `full`, and its answer. The answer
/// is awaited through the yields of the runtime, as a worker that a hook holds stops the clock.
async fn asked(running: &Running, full: bool) -> zone::RefreshAsked {
    let (answer, mut answered) = tokio::sync::oneshot::channel();
    let reply = Box::new(move |asked: zone::RefreshAsked| answer.send(asked).is_ok());
    running
        .asks
        .try_send(zone::RefreshAsk {
            zone: copy_id(),
            full,
            root: None,
            reply,
        })
        .expect("the queue of asks takes the ask");
    let end = std::time::Instant::now() + Duration::from_secs(20);
    loop {
        if let Ok(asked) = answered.try_recv() {
            return asked;
        }
        assert!(std::time::Instant::now() < end, "the task answers the ask");
        tokio::task::yield_now().await;
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// The copy of the zone at `serial`, with the expire of two hours.
fn copy_at(serial: u32) -> zone::copy::Copy {
    let text = format!(
        ";tadoru secondary copy, form 1\n;serial={serial}\n;from=127.0.0.1:53\n\
         ;transferred=2026-11-29T10:00:00Z\n;expires=2026-12-06T10:00:00Z\n\
         copy.test. 300 IN SOA ns.copy.test. admin.copy.test. {serial} 3600 600 7200 300\n\
         copy.test. 300 IN NS ns.copy.test.\nns.copy.test. 300 IN A 192.0.2.5\n"
    );
    zone::copy::Copy::read(copy_id(), primary::name(APEX), &text)
        .unwrap()
        .1
}

/// The whole load of the copy at `serial` from `from`, now, with the deadline `expires`, for a zone
/// whose `zonemd` is `off`, as a test loads it by hand.
fn load_of(
    running: &Running,
    from: SocketAddr,
    serial: u32,
    expires: SystemTime,
) -> config::CopyLoad {
    let copy = copy_at(serial);
    let transferred = wall(running);
    let staged = zone_store::secondary_copies::stage(
        &running.shared.state_root,
        &copy_id(),
        &copy,
        from,
        transferred,
        expires,
        CopyMark::Off,
    )
    .unwrap();
    config::CopyLoad {
        id: copy_id(),
        copy,
        staged,
        from,
        transferred,
        expires,
        transfer: config::CopyTransfer::Whole,
        deadline: std::time::Instant::now() + Duration::from_secs(600),
        zonemd: settings::zones::ZonemdPolicy::Off,
    }
}

/// A start over `dir` at `now`, as [`boot`] makes it, whose task reads the wall `wall` at its
/// start, with the task as [`super::super::watch`] starts it, so the test holds its stop.
fn watched(
    dir: tempfile::TempDir,
    now: i64,
    wall: SystemTime,
    before: impl FnOnce(&Hooks, &std::path::Path),
) -> (Running, Watching) {
    let roots = roots(&dir);
    let live = Arc::new(Live::starting());
    let manager = ConfigManager::open(&roots)
        .unwrap()
        .with_live(Arc::clone(&live));
    manager
        .witness()
        .open_witness(UnixSeconds::new(now))
        .unwrap();
    manager.recover(UnixSeconds::new(now)).unwrap();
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
    let shared = Shared {
        manager: Arc::downgrade(&manager),
        state_root: dir.path().join("state"),
        places: Places::default(),
        wall: Wall {
            paused: Some((wall, tokio::time::Instant::now())),
        },
        incarnations: std::sync::Mutex::default(),
        stop: Stop::default(),
        hooks: Hooks::default(),
    };
    before(&shared.hooks, &shared.state_root);
    let shared = Arc::new(shared);
    let tries = Arc::<arc_swap::ArcSwap<CopyTries>>::default();
    let (asks, asking) = tokio::sync::mpsc::channel(crate::learned::ASKS);
    let (notifies, wake) = pipeline::Notifies::new();
    let (ended, task) = spawned(
        &live,
        Arc::clone(&shared),
        Asks::new(asking, Arc::clone(&tries)).with_notifies(wake),
        |_| resolver::UpstreamClient::new(),
    );
    let watching = Watching {
        ended: Arc::clone(&ended),
        shared: Arc::clone(&shared),
        task,
        xot: None,
    };
    let running = Running {
        _dir: dir,
        manager,
        live,
        tries,
        ended,
        shared,
        asks,
        notifies: std::sync::Mutex::new(Some(notifies)),
        clock: AtomicUsize::new(usize::try_from(now - NOW + 90).unwrap()),
    };
    (running, watching)
}

/// A new directory whose first revision holds the secondaries `zones`, as [`started_with`] makes
/// it, with no start yet.
fn made(zones: &[(&str, String)]) -> tempfile::TempDir {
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
    dir
}

/// The server of `running` stopped, with the directory that it ran over. The blocking threads of
/// the task let the manager go once their work ends.
async fn stopped(running: Running) -> tempfile::TempDir {
    let Running {
        _dir: dir,
        manager,
        live,
        shared,
        ..
    } = running;
    let weak = Arc::downgrade(&manager);
    drop((manager, live, shared));
    let end = std::time::Instant::now() + Duration::from_secs(20);
    while weak.strong_count() > 0 {
        assert!(
            std::time::Instant::now() < end,
            "the manager outlives the stop"
        );
        tokio::task::yield_now().await;
        std::thread::sleep(Duration::from_millis(1));
    }
    dir
}

/// Test 14. A load that the applier took, with a deadline shorter than [`BOOK_WAIT`], stops the
/// zone at that deadline, while the read at the end of the try is held. Copy 10 serves with two
/// hours left, and copy 11 loads with EDNS EXPIRE 30. The try that committed ends with the read
/// still held, as it reads no book, with the clock stopped, so before [`BOOK_WAIT`] passes. The
/// control: the zone answers until the deadline. Break: take the cell only from the read of the
/// book at the end of the try. Break: read the book at the end of every try, and the try does not
/// end while the read is held.
#[tokio::test(start_paused = true)]
async fn a_load_shorter_than_the_book_wait_stops_at_its_deadline() {
    assert!(BOOK_WAIT > Duration::from_secs(30), "the precondition");
    let (primary, running) = serving(lasting(None), "").await;
    let hooks = &running.shared.hooks;
    let held = hooks.hold_end_read.lock().unwrap();
    primary.set(APEX, |served| {
        served.serial = 11;
        served.expire = Some(30);
    });
    assert!(running.notify(APEX, from_host(&primary), None).await);
    // With the clock stopped, so the deadline is 30 seconds from the wall of now.
    until_stopped("copy 11", || running.served(APEX).0 == Some(11)).await;
    let committed = tokio::time::Instant::now();
    until_stopped("the end of the try that committed", || running.ended() == 2).await;
    assert!(
        committed.elapsed() < BOOK_WAIT,
        "the try ended before the wait of a read of the book"
    );
    let deadline = running.deadline(APEX);
    about(deadline, wall(&running), 30);
    stops_at(&running, deadline).await;
    drop(held);
}

/// Test 15. As test 14, where the worker of the load panics after the applier took it, so the try
/// knows nothing of its commit and waits in its read of the book past the deadline. The publish of
/// the load wakes the task, which stops the zone at the deadline of copy 11. Break: drop the wake
/// of `zones_changed`: the task wakes at the end of its longest sleep, and the zone answers past
/// its deadline.
#[tokio::test(start_paused = true)]
async fn a_load_whose_worker_panics_after_its_commit_stops_at_its_deadline() {
    let (primary, running) = serving(lasting(None), "").await;
    let hooks = &running.shared.hooks;
    let held = hooks.hold_end_read.lock().unwrap();
    hooks.panic_after_commit.store(true, Ordering::SeqCst);
    primary.set(APEX, |served| {
        served.serial = 11;
        served.expire = Some(30);
    });
    assert!(running.notify(APEX, from_host(&primary), None).await);
    // With the clock stopped, so the deadline is 30 seconds from the wall of now.
    until_stopped("copy 11", || running.served(APEX).0 == Some(11)).await;
    // The commit publishes copy 11 before the worker reaches its panic, so the test waits for it.
    until_stopped("the panic of the worker after its commit", || {
        !hooks.panic_after_commit.load(Ordering::SeqCst)
    })
    .await;
    let deadline = running.deadline(APEX);
    about(deadline, wall(&running), 30);
    stops_at(&running, deadline).await;
    assert_eq!(running.ended(), 1, "the try still waits in its read");
    drop(held);
}

/// Test 16. A whole transfer of the content that the zone serves, with EDNS EXPIRE 30, brings the
/// deadline from two hours to 30 seconds with no publish: the load is `Current`. Its worker panics
/// after the commit, and the read and the end of the try are held, so no end of the try wakes the
/// task. The last wake came at the ask, whose next fallback is the longest sleep after it. The
/// zone stops within a second past its new deadline. The control: the set in force is the one
/// before the load. Break: no wake in the keep of a copy that brings its deadline earlier.
#[tokio::test(start_paused = true)]
async fn a_current_load_that_brings_the_deadline_earlier_wakes_the_task() {
    let (primary, running) = serving(lasting(None), "").await;
    tokio::time::sleep(zone::REFRESH_FLOOR).await;
    let hooks = &running.shared.hooks;
    let held = hooks.hold_end_read.lock().unwrap();
    let ending = hooks.hold_try_end.lock().await;
    hooks.panic_after_commit.store(true, Ordering::SeqCst);
    primary.set(APEX, |served| served.expire = Some(30));
    let before = running.deadline(APEX);
    let zones = Arc::clone(&running.live.snapshot().zones);
    assert!(matches!(
        asked(&running, true).await,
        zone::RefreshAsked::Started { .. }
    ));
    until_stopped("the load of the same copy", || {
        running.deadline(APEX) < before
    })
    .await;
    assert!(
        Arc::ptr_eq(&zones, &running.live.snapshot().zones),
        "the load publishes nothing"
    );
    let deadline = running.deadline(APEX);
    about(deadline, wall(&running), 30);
    assert!(Duration::from_secs(30) < LONGEST_SLEEP, "the precondition");
    stops_at(&running, deadline).await;
    assert_eq!(running.ended(), 1, "the try is still held");
    drop((held, ending));
}

/// Test 17. A check after a revision that lowered the bounds brings the deadline earlier with no
/// publish. The SOA of the copy holds its timers below the lowest bounds, so under `min_refresh`
/// 3,600 and `min_retry` 600, E is 4,200 seconds. A revision lowers both to the lowest bounds, so E
/// becomes their sum, shorter than the longest sleep. A NOTIFY starts a try, whose check brings
/// the deadline to now plus E, and whose end is held, so no end of a try wakes the task. The zone
/// stops within a second past the new deadline. Break: no wake in the write of a check that brings
/// the deadline earlier: the zone answers until the fallback wake.
#[tokio::test(start_paused = true)]
async fn a_check_that_brings_the_deadline_earlier_wakes_the_task() {
    let low = CopyBounds::LOWEST_REFRESH + CopyBounds::LOWEST_RETRY;
    assert!(low < LONGEST_SLEEP, "the precondition");
    let served = Served {
        timers: (30, 5, 20),
        ..Served::at(10)
    };
    let (primary, running) = serving(served, "min_refresh = 3600\nmin_retry = 600\n").await;
    let loaded = running.last(APEX).3;
    about(running.deadline(APEX), loaded, 4200);
    let ending = running.shared.hooks.hold_try_end.lock().await;
    running.revise(
        "bounds",
        Payload::ReplaceFile {
            path: meta_path(APEX),
            content: meta(
                APEX,
                &[primary.address],
                &format!(
                    "min_refresh = {}\nmin_retry = {}\n",
                    CopyBounds::LOWEST_REFRESH.as_secs(),
                    CopyBounds::LOWEST_RETRY.as_secs()
                ),
            ),
        },
    );
    until_stopped("the follow of the bounds", || {
        running.shared.hooks.follows.load(Ordering::SeqCst) >= 2
    })
    .await;
    let before = running.deadline(APEX);
    assert!(running.notify(APEX, from_host(&primary), None).await);
    until_stopped("the check", || running.deadline(APEX) < before).await;
    let deadline = running.deadline(APEX);
    about(deadline, wall(&running), low.as_secs());
    stops_at(&running, deadline).await;
    assert_eq!(running.ended(), 1, "the try of the check is still held");
    drop(ending);
}

/// Test 18. A read of a revision that waits holds no expiry back. Copy 10 serves with 30 seconds
/// left, and the read of a new revision waits at its hook past the deadline, with the lock of the
/// applier free. The zone stops at its deadline while the read waits, and the task follows the
/// revision once the read goes. Break: await the read in the loop of the task.
#[tokio::test(start_paused = true)]
async fn a_read_that_waits_holds_no_expiry_back() {
    let (primary, running) = serving(lasting(Some(30)), "").await;
    let deadline = running.deadline(APEX);
    let hooks = &running.shared.hooks;
    let reads = hooks.reads.load(Ordering::SeqCst);
    let held = hooks.before_read.lock().unwrap();
    running.revise(
        "retry",
        Payload::ReplaceFile {
            path: meta_path(APEX),
            content: meta(APEX, &[primary.address], "min_retry = 20\n"),
        },
    );
    by_hand(
        &running,
        "the read",
        (QUARTER, Duration::from_secs(5)),
        |running| running.shared.hooks.reads.load(Ordering::SeqCst) > reads,
    )
    .await;
    stops_at(&running, deadline).await;
    assert_eq!(
        hooks.follows.load(Ordering::SeqCst),
        1,
        "the read still waits"
    );
    drop(held);
    by_hand(
        &running,
        "the follow of the revision",
        (QUARTER, Duration::from_secs(5)),
        |running| running.shared.hooks.follows.load(Ordering::SeqCst) == 2,
    )
    .await;
}

/// Test 19. At a start, the copy on the disk has 30 seconds left, and the first read of the task
/// fails, so the task follows no zone. The zone stops at its deadline before any follow. Then the
/// read works at its retry, and the task follows the zone. Break: run the expiry over the followed
/// zones alone.
#[tokio::test(start_paused = true)]
async fn a_copy_of_the_start_expires_before_the_first_follow() {
    let (primary, running) = serving(lasting(None), "zonemd = \"off\"\n").await;
    let copy = Arc::clone(
        running
            .manager
            .zones()
            .held_copy(&copy_id())
            .unwrap()
            .copy(),
    );
    let state_root = running.shared.state_root.clone();
    let dir = stopped(running).await;
    // The start judges the deadline by the clock of the system, so the task reads it too.
    let now = SystemTime::now();
    let deadline = now + Duration::from_secs(30);
    zone_store::secondary_copies::stage(
        &state_root,
        &copy_id(),
        &copy,
        primary.address,
        now,
        deadline,
        CopyMark::Off,
    )
    .unwrap()
    .install()
    .unwrap();
    let (running, watching) = watched(dir, NOW + 100_000, now, |hooks, _| {
        hooks.fail_reads_from.store(1, Ordering::SeqCst);
    });
    assert_eq!(running.served(APEX), (Some(10), None));
    let deadline = running.deadline(APEX);
    let hooks = &running.shared.hooks;
    by_hand(
        &running,
        "the first read",
        (QUARTER, Duration::from_secs(5)),
        |running| running.shared.hooks.reads.load(Ordering::SeqCst) >= 1,
    )
    .await;
    stops_at(&running, deadline).await;
    assert_eq!(hooks.follows.load(Ordering::SeqCst), 0, "no follow yet");
    hooks.fail_reads_from.store(0, Ordering::SeqCst);
    by_hand(
        &running,
        "the follow after the retry of the read",
        (QUARTER, REMOVAL_RETRY + Duration::from_secs(5)),
        |running| running.shared.hooks.follows.load(Ordering::SeqCst) == 1,
    )
    .await;
    watching.stop().await;
}

/// Test 20. Two publishes of the zones with no turn of the task between them, and no revision. The
/// test loads copy 11, with two hours left, then copy 12, with 20 seconds left, each with a cell
/// of its own. The task wakes once, reads the newest set, and stops the zone at the deadline of
/// copy 12. Break: take the published cell only at the follow of a revision: the task keeps the
/// cell of copy 10, and copy 12 serves on.
#[tokio::test(start_paused = true)]
async fn a_publish_that_merges_with_another_gives_the_newest_cell() {
    let (primary, running) = serving(lasting(None), "zonemd = \"off\"\n").await;
    settle(Duration::from_millis(50)).await;
    let hooks = &running.shared.hooks;
    let (turns, follows) = (
        hooks.turns.load(Ordering::SeqCst),
        hooks.follows.load(Ordering::SeqCst),
    );
    let now = wall(&running);
    let far = load_of(
        &running,
        primary.address,
        11,
        now + Duration::from_secs(7200),
    );
    let near = load_of(&running, primary.address, 12, now + Duration::from_secs(20));
    let zones = running.manager.zones();
    assert!(matches!(
        zones.load_copy(far, UnixSeconds::new(seconds(now))),
        Ok(config::CopyLoaded::Served { .. })
    ));
    assert!(matches!(
        zones.load_copy(near, UnixSeconds::new(seconds(now))),
        Ok(config::CopyLoaded::Served { .. })
    ));
    settle(Duration::from_millis(50)).await;
    assert_eq!(hooks.turns.load(Ordering::SeqCst), turns + 1, "one wake");
    assert_eq!(running.served(APEX), (Some(12), None));
    let deadline = running.deadline(APEX);
    stops_at(&running, deadline).await;
    assert_eq!(hooks.follows.load(Ordering::SeqCst), follows, "no revision");
}

/// Test 21. A worker of an expiry that the applier does not answer holds one worker. Copy 10 has
/// 30 seconds left, and the call of the expiry waits at its hook. Over ten longest sleeps, the task
/// starts one job and makes one call. Once the hook lets it go, the zone stops, and the stop of the
/// task returns within a second of real time. Break: no check of an expiry in flight, and a
/// second job starts.
#[tokio::test(start_paused = true)]
async fn a_worker_of_an_expiry_that_waits_starts_no_second() {
    let primary = Primary::new(&[(APEX, lasting(Some(30)))]).await;
    let dir = made(&[(APEX, meta(APEX, &[primary.address], ""))]);
    let (running, watching) = watched(dir, NOW + 10, SystemTime::now(), |_, _| {});
    running.tries_end(1, Duration::from_secs(60)).await;
    let deadline = running.deadline(APEX);
    let hooks = &running.shared.hooks;
    let held = hooks.hold_expiry.lock().unwrap();
    let left = deadline.duration_since(wall(&running)).unwrap();
    by_hand(
        &running,
        "the call of the expiry",
        (QUARTER, left + Duration::from_secs(2)),
        |running| running.shared.hooks.expiries.load(Ordering::SeqCst) == 1,
    )
    .await;
    let end = tokio::time::Instant::now() + LONGEST_SLEEP * 10;
    while tokio::time::Instant::now() < end {
        assert_eq!(hooks.expiries.load(Ordering::SeqCst), 1, "one call");
        tokio::time::advance(Duration::from_secs(1)).await;
        tokio::task::yield_now().await;
    }
    settle(Duration::from_millis(20)).await;
    assert_eq!(hooks.expiries.load(Ordering::SeqCst), 1, "one call");
    assert_eq!(running.served(APEX), (Some(10), None));
    drop(held);
    by_hand(
        &running,
        "the stop of the zone",
        (QUARTER, Duration::from_secs(5)),
        expired,
    )
    .await;
    fails(&running).await;
    let real = std::time::Instant::now();
    // The stop runs on its own task, and a watchdog of real time bounds it, as the clock is paused.
    let stopping = tokio::spawn(watching.stop());
    while !stopping.is_finished() {
        assert!(
            real.elapsed() < Duration::from_secs(5),
            "the stop of the task did not return"
        );
        tokio::task::yield_now().await;
        std::thread::sleep(Duration::from_millis(1));
    }
    stopping.await.unwrap();
    assert!(
        real.elapsed() < Duration::from_secs(1),
        "{:?}",
        real.elapsed()
    );
}

/// Test 22. A late answer of an expiry moves no cell. Copy 10 has 60 seconds left, and at its
/// deadline its expiry waits at its hook. A NOTIFY brings copy 11, with two hours left. The hook
/// lets the call go, the applier answers `Moved` for the deadline of copy 10, and the answer waits.
/// A second NOTIFY brings copy 12, with EDNS EXPIRE 20. The answer then goes back, and the zone
/// stops at the deadline of copy 12. Break: after `Moved`, take the copy of the book as the copy
/// that the expiry follows, read at the answer: the task follows copy 11, and copy 12 serves on.
#[tokio::test(start_paused = true)]
async fn a_late_answer_of_an_expiry_moves_no_cell() {
    let (primary, running) = serving(lasting(Some(60)), "").await;
    let first = running.deadline(APEX);
    let hooks = &running.shared.hooks;
    let held = hooks.hold_expiry.lock().unwrap();
    let answer = hooks.hold_expiry_answer.lock().unwrap();
    let left = first.duration_since(wall(&running)).unwrap();
    by_hand(
        &running,
        "the call of the expiry",
        (QUARTER, left + Duration::from_secs(2)),
        |running| running.shared.hooks.expiries.load(Ordering::SeqCst) == 1,
    )
    .await;
    primary.set(APEX, |served| {
        served.serial = 11;
        served.expire = None;
    });
    assert!(running.notify(APEX, from_host(&primary), None).await);
    until_stopped("copy 11", || running.served(APEX).0 == Some(11)).await;
    drop(held);
    until_stopped("the answer of the expiry", || {
        hooks.expiry_answers.load(Ordering::SeqCst) == 1
    })
    .await;
    primary.set(APEX, |served| {
        served.serial = 12;
        served.expire = Some(20);
    });
    until_stopped("the end of the try of copy 11", || running.ended() == 2).await;
    assert!(running.notify(APEX, from_host(&primary), None).await);
    until_stopped("copy 12", || running.served(APEX).0 == Some(12)).await;
    until_stopped("the end of the try of copy 12", || running.ended() == 3).await;
    let deadline = running.deadline(APEX);
    about(deadline, wall(&running), 20);
    drop(answer);
    stops_at(&running, deadline).await;
}

/// Test 23. The gate of an expiry: the task asks for the expiry of an id whose published cell
/// passed and that has no expiry in flight. An id behind a gate waits while the count of the zones
/// holds the value of the gate and [`REMOVAL_RETRY`] has not passed, and is due once either
/// changes. The gate of an id whose cell did not pass goes. Break: no compare of the value of the
/// gate: a commit that moves the cell back leaves the id out until the retry ends.
#[tokio::test(start_paused = true)]
async fn the_gate_of_an_expiry_opens_on_another_count_or_after_its_retry() {
    let wall = wall_start();
    let now = || Now {
        wall,
        instant: tokio::time::Instant::now(),
    };
    let due = |task: &mut Task| -> Vec<ZoneId> {
        task.due_expiries(now())
            .into_iter()
            .map(|(id, _)| id)
            .collect()
    };
    let (passed, ahead) = (zone_id("a.test"), zone_id("b.test"));
    let mut task = Task {
        version: 5,
        ..Task::default()
    };
    let cell = CopyDeadline::new(wall - Duration::from_secs(10));
    task.published.insert(passed.clone(), cell.clone());
    task.published.insert(
        ahead.clone(),
        CopyDeadline::new(wall + Duration::from_secs(3600)),
    );
    assert_eq!(
        task.due_expiries(now()),
        vec![(passed.clone(), cell.at())],
        "the cell that passed alone"
    );
    task.gate(passed.clone(), 5);
    assert!(due(&mut task).is_empty(), "behind its gate");
    task.version = 6;
    assert_eq!(due(&mut task), vec![passed.clone()], "another count");
    task.version = 5;
    assert!(due(&mut task).is_empty(), "the count of the gate again");
    tokio::time::advance(REMOVAL_RETRY).await;
    assert_eq!(due(&mut task), vec![passed.clone()], "after the retry");

    task.gate(ahead.clone(), 5);
    due(&mut task);
    assert!(
        !task.expiry_gates.contains_key(&ahead),
        "the gate of an id that is not due goes"
    );
    let handle = task.jobs.spawn(std::future::pending::<Job>());
    task.flights
        .insert(handle.id(), Flight::Expiry(passed.clone(), 5));
    assert!(due(&mut task).is_empty(), "an expiry in flight");
}

/// Test 25. A cell that moves later, then back to the second that an expiry asked for. Copy 10 has
/// its deadline D at 60 seconds. At D its expiry waits at its hook. A NOTIFY starts a try, whose
/// check moves the cell later. The hook lets the call go, and the applier answers `Moved` for D,
/// and the answer waits. A revision that changes `zonemd` starts a whole transfer at once, of the
/// same content with EDNS EXPIRE 0, so the load is `Current` and sets the cell back to D. The
/// clock stands in the second of D for all of it. The answer then goes back, a new expiry runs,
/// and the zone stops. Break: a mark of the cell and its deadline after `Moved`, so the id is never
/// due again at D.
#[tokio::test(start_paused = true)]
async fn a_cell_that_moves_back_to_its_deadline_expires() {
    let (primary, running) = serving(lasting(Some(60)), "").await;
    let deadline = running.deadline(APEX);
    let hooks = &running.shared.hooks;
    let held = hooks.hold_expiry.lock().unwrap();
    let answer = hooks.hold_expiry_answer.lock().unwrap();
    let left = deadline.duration_since(wall(&running)).unwrap();
    by_hand(
        &running,
        "the call of the expiry",
        (QUARTER, left + Duration::from_secs(2)),
        |running| running.shared.hooks.expiries.load(Ordering::SeqCst) == 1,
    )
    .await;
    let second = seconds(wall(&running));
    assert_eq!(second, seconds(deadline), "the second of D");
    primary.set(APEX, |served| served.expire = None);
    assert!(running.notify(APEX, from_host(&primary), None).await);
    until_stopped("the check", || running.deadline(APEX) > deadline).await;
    drop(held);
    until_stopped("the answer of the expiry", || {
        hooks.expiry_answers.load(Ordering::SeqCst) == 1
    })
    .await;
    until_stopped("the end of the try of the check", || running.ended() == 2).await;
    primary.set(APEX, |served| served.expire = Some(0));
    running.revise(
        "zonemd",
        Payload::ReplaceFile {
            path: meta_path(APEX),
            content: meta(APEX, &[primary.address], "zonemd = \"off\"\n"),
        },
    );
    until_stopped("the whole transfer", || running.ended() == 3).await;
    assert_eq!(running.last(APEX).0, CopyOutcome::Current);
    assert_eq!(seconds(wall(&running)), second, "the clock stands");
    assert_eq!(running.deadline(APEX), deadline, "the cell is back at D");
    assert_eq!(running.served(APEX), (Some(10), None));
    drop(answer);
    until_stopped("the stop of the zone", || expired(&running)).await;
    assert_eq!(hooks.expiries.load(Ordering::SeqCst), 2);
    fails(&running).await;
}

/// Test 26. A publish between the snapshot of a turn and the start of its expiry. Copy 10 (cell
/// C1) has a deadline D1. At the turn of D1, right after its snapshot, the test loads copy 11 (cell
/// C2), whose deadline D2 passed too, so the count of the zones moves. The turn starts the expiry
/// of C1 at D1 with the count from before its snapshot, the applier answers `Moved`, and the gate
/// takes that older count. The next turn finds another count, and stops the zone within a second,
/// well before [`REMOVAL_RETRY`]. Break: take the count when the job starts, after the hook: the
/// gate takes the newer count, and the zone answers until the retry ends.
#[tokio::test(start_paused = true)]
async fn a_publish_after_the_snapshot_opens_the_gate() {
    let (primary, running) = serving(lasting(Some(30)), "zonemd = \"off\"\n").await;
    settle(Duration::from_millis(50)).await;
    let first = running.deadline(APEX);
    let now = wall(&running);
    let near = load_of(&running, primary.address, 11, now + Duration::from_secs(20));
    let manager = Arc::clone(&running.manager);
    let loaded = Arc::new(std::sync::Mutex::new(None));
    let kept = Arc::clone(&loaded);
    *running.shared.hooks.after_snapshot.0.lock().unwrap() = Some(Box::new(move || {
        *kept.lock().unwrap() = Some(
            manager
                .zones()
                .load_copy(near, UnixSeconds::new(seconds(now))),
        );
    }));
    answers(&running).await;
    let left = first.duration_since(wall(&running)).unwrap();
    by_hand(
        &running,
        "the load after the snapshot",
        (QUARTER, left + Duration::from_secs(2)),
        |_| loaded.lock().unwrap().is_some(),
    )
    .await;
    assert!(
        matches!(
            loaded.lock().unwrap().as_ref(),
            Some(Ok(config::CopyLoaded::Served { .. }))
        ),
        "{loaded:?}"
    );
    assert!(wall(&running) >= first, "the turn of D1");
    by_hand(
        &running,
        "the stop of the zone",
        (QUARTER, Duration::from_secs(1)),
        expired,
    )
    .await;
    assert_eq!(
        running.served(APEX),
        (Some(11), Some(String::from("expired")))
    );
    assert_eq!(running.shared.hooks.expiries.load(Ordering::SeqCst), 2);
    fails(&running).await;
}

/// Test 27. No hot loop while a read waits. One place of a try is free, the zone is due, and the
/// read of a new revision waits at its hook. Over 600 seconds, moved by hand, the loop turns at
/// most ten times, and no try starts. Once the read goes, the zone starts its try. Break: keep the
/// time of a due try in the sleep while a read runs: the sleep is zero, and the turns pass the
/// bound.
#[tokio::test(start_paused = true)]
async fn a_read_that_waits_makes_no_hot_loop() {
    let served = Served {
        timers: (300, 60, 7200),
        ..Served::at(10)
    };
    let (primary, running) = serving(served, "min_refresh = 60\nmin_retry = 10\n").await;
    let hooks = &running.shared.hooks;
    let reads = hooks.reads.load(Ordering::SeqCst);
    let held = hooks.before_read.lock().unwrap();
    running.revise(
        "retry",
        Payload::ReplaceFile {
            path: meta_path(APEX),
            content: meta(
                APEX,
                &[primary.address],
                "min_refresh = 60\nmin_retry = 20\n",
            ),
        },
    );
    by_hand(
        &running,
        "the read",
        (QUARTER, Duration::from_secs(5)),
        |running| running.shared.hooks.reads.load(Ordering::SeqCst) > reads,
    )
    .await;
    let (turns, queries) = (hooks.turns.load(Ordering::SeqCst), primary.queries());
    let end = tokio::time::Instant::now() + Duration::from_secs(600);
    while tokio::time::Instant::now() < end {
        tokio::time::advance(Duration::from_secs(1)).await;
        tokio::task::yield_now().await;
        assert!(
            hooks.turns.load(Ordering::SeqCst) <= turns + 10,
            "a hot loop: {} turns",
            hooks.turns.load(Ordering::SeqCst) - turns
        );
    }
    assert_eq!(primary.queries(), queries, "no try");
    assert_eq!(running.ended(), 1);
    assert_eq!(running.state(APEX), CopyState::Due);
    drop(held);
    by_hand(
        &running,
        "the try after the read",
        (QUARTER, Duration::from_secs(10)),
        |running| running.ended() == 2,
    )
    .await;
}
