//! The asks of the API: the floor of a minute from the start of the last try, whatever started
//! it, an ask during a try, an ask that waits for a free place and the order of such asks, the
//! asks that start nothing, and an ask with `full`, which asks for AXFR with no check of the
//! serial first. The serial witness under the lock judges each copy that a full ask brings.

use std::net::Ipv4Addr;

use config::Payload;
use dns_proto::{RData, Rcode};

use super::super::{AT_ONCE, Definition, Failed, Flight, Followed, Job, Now, Started, Task};
use super::*;

/// The serial that `www` of a primary takes its address from, other than the serial of its zone.
const OTHER: u32 = 99;

impl Running {
    /// Send an ask for `apex` as the route sends it, and wait for its answer.
    async fn ask(&self, apex: &str, full: bool) -> zone::RefreshAsked {
        let (answer, answered) = tokio::sync::oneshot::channel();
        let reply = Box::new(move |asked: zone::RefreshAsked| answer.send(asked).is_ok());
        self.asks
            .try_send(zone::RefreshAsk {
                zone: zone_id(apex),
                full,
                root: None,
                apex: None,
                reply,
            })
            .expect("the queue of asks takes the ask");
        tokio::time::timeout(Duration::from_secs(5), answered)
            .await
            .expect("the task answers within the wait")
            .expect("the task replies")
    }

    /// The address of `www` in the copy of `apex` that the applier holds.
    fn www_of(&self, apex: &str) -> Ipv4Addr {
        let copy = self
            .manager
            .zones()
            .held_copy(&zone_id(apex))
            .expect("the applier holds a copy");
        let www = super::primary::name(&format!("www.{apex}"));
        copy.copy()
            .received()
            .find_map(|record| match (&record.rdata, record.name == www) {
                (RData::A(address), true) => Some(*address),
                _ => None,
            })
            .expect("the copy holds www")
    }

    /// The bytes of `secondary.zone` and the text of `secondary.checked` of `apex`.
    fn files_of(&self, apex: &str) -> (Vec<u8>, Option<String>) {
        let checked =
            zone_store::secondary_copies::checked_path(&self.shared.state_root, &zone_id(apex));
        (
            std::fs::read(self.copy_file(apex)).expect("the copy is on the disk"),
            std::fs::read_to_string(checked).ok(),
        )
    }

    fn builds(&self) -> usize {
        self.shared.hooks.builds.load(Ordering::SeqCst)
    }

    fn loads(&self) -> usize {
        self.shared.hooks.loads.load(Ordering::SeqCst)
    }

    /// The time of the start of the last try of `apex`, as the report gives it.
    fn started_at(&self, apex: &str) -> SystemTime {
        self.tried(apex).started.expect("a try started")
    }
}

/// A primary that serves `copy.test` at `serial` with `timers`, and a server whose secondary of it
/// loaded that serial by its first try.
async fn loaded(serial: u32, timers: (u32, u32, u32)) -> (Primary, Running) {
    let primary = Primary::new(&[(
        "copy.test",
        Served {
            timers,
            ..Served::at(serial)
        },
    )])
    .await;
    let running = started(&[("copy.test", meta("copy.test", &[primary.address], ""))]);
    running.tries_end(1, Duration::from_secs(60)).await;
    assert_eq!(running.last("copy.test").0, CopyOutcome::Loaded);
    (primary, running)
}

/// Let the virtual clock pass the floor of the last start.
async fn past_the_floor() {
    tokio::time::sleep(zone::REFRESH_FLOOR + Duration::from_secs(1)).await;
}

/// The queries for `apex` from the `from`-th on.
fn asked_since(primary: &Primary, apex: &str, from: usize) -> Vec<(&'static str, RecordType)> {
    primary.asked_of(apex).split_off(from)
}

/// The floor that the server passes is a minute. Break: another number of seconds.
#[test]
fn the_floor_of_the_server_is_a_minute() {
    assert_eq!(zone::REFRESH_FLOOR, Duration::from_secs(60));
}

/// An ask meets the floor of each kind of start. The first try of the start, an ask, and a
/// revision that changes the primaries each set it: an ask inside it gives `InsideFloor` with the
/// start plus a minute, ahead of now, and starts nothing. Past it, an ask starts a try now, which
/// checks the serial. Break: a floor that counts from the start of an ask alone, so the first ask
/// after the start, and the ask after the revision, start a try.
#[tokio::test(start_paused = true)]
async fn an_ask_meets_the_floor_of_each_start() {
    let (primary, running) = loaded(10, (3600, 600, 7200)).await;
    let inside = |asked: zone::RefreshAsked, started: SystemTime, now: SystemTime| match asked {
        zone::RefreshAsked::InsideFloor { next_refresh_at } => {
            assert_eq!(next_refresh_at, started + zone::REFRESH_FLOOR);
            assert!(next_refresh_at > now, "{next_refresh_at:?} {now:?}");
        }
        other => panic!("inside the floor: {other:?}"),
    };
    let first = running.started_at("copy.test");
    let queries = primary.queries();
    inside(
        running.ask("copy.test", false).await,
        first,
        running.shared.wall.now(),
    );

    past_the_floor().await;
    let now = running.shared.wall.now();
    match running.ask("copy.test", false).await {
        zone::RefreshAsked::Started { next_refresh_at } => {
            assert_eq!(next_refresh_at, now + zone::REFRESH_FLOOR);
        }
        other => panic!("past the floor: {other:?}"),
    }
    running.tries_end(2, Duration::from_secs(60)).await;
    assert_eq!(
        running.last("copy.test").0,
        CopyOutcome::Current,
        "the ask checks the serial"
    );
    assert_eq!(
        primary.queries(),
        queries + 1,
        "one SOA query and no transfer"
    );
    let asked = running.started_at("copy.test");
    assert_eq!(asked, now);
    inside(
        running.ask("copy.test", false).await,
        asked,
        running.shared.wall.now(),
    );

    past_the_floor().await;
    let second = Primary::new(&[("copy.test", Served::at(10))]).await;
    running.revise(
        "primaries",
        Payload::ReplaceFile {
            path: meta_path("copy.test"),
            content: meta("copy.test", &[second.address, primary.address], ""),
        },
    );
    running.tries_end(3, Duration::from_secs(60)).await;
    let revised = running.started_at("copy.test");
    assert!(revised > asked);
    inside(
        running.ask("copy.test", false).await,
        revised,
        running.shared.wall.now(),
    );
    assert_eq!(running.ended(), 3);
}

/// An ask during a try starts nothing and marks nothing: it gives `Running`, also with `full`. The
/// try of the ask meets a silent primary and fails. The next try waits for the retry, and no AXFR
/// comes before it. Break: an ask during a try that marks one more try after it.
#[tokio::test(start_paused = true)]
async fn an_ask_during_a_try_starts_nothing() {
    let (primary, running) = loaded(10, (3600, 600, 7200)).await;
    past_the_floor().await;
    primary.set("copy.test", |served| served.silent = true);
    assert!(matches!(
        running.ask("copy.test", false).await,
        zone::RefreshAsked::Started { .. }
    ));
    let started = running.started_at("copy.test");
    match running.ask("copy.test", true).await {
        zone::RefreshAsked::Running { next_refresh_at } => {
            assert_eq!(next_refresh_at, started + zone::REFRESH_FLOOR);
        }
        other => panic!("during the try: {other:?}"),
    }
    assert!(running.tried("copy.test").running);
    running.tries_end(2, Duration::from_secs(120)).await;
    assert_eq!(running.last("copy.test").0, CopyOutcome::Failed);
    primary.set("copy.test", |served| served.silent = false);
    let after = primary.asked_of("copy.test").len();
    tokio::time::sleep(Duration::from_secs(300)).await;
    assert_eq!(running.ended(), 2, "no try before the retry");
    assert!(asked_since(&primary, "copy.test", after).is_empty());
    assert_eq!(running.state("copy.test"), CopyState::Retrying);
}

/// An ask that finds every place taken waits: `Waiting`, and the zone is marked. Four zones whose
/// primary is silent hold the four places, and `copy.test` holds a fresh copy with a refresh of an
/// hour. When a place frees, the marked zone starts, before its refresh, with the `full` of its
/// ask: AXFR with no SOA query. An ask after it meets the floor of that start. Breaks: `Waiting`
/// with no mark, so the zone waits for its refresh and the wait runs out; a mark that drops
/// `full`, so the primary hears an SOA query.
#[tokio::test(start_paused = true)]
async fn an_ask_that_waits_takes_the_next_free_place() {
    let (primary, running) = loaded(10, (3600, 600, 7200)).await;
    let holding: Vec<String> = (0..AT_ONCE).map(|at| format!("h{at}.test")).collect();
    let quiet = Primary::new(
        &holding
            .iter()
            .map(|apex| {
                (
                    apex.as_str(),
                    Served {
                        silent: true,
                        ..Served::at(1)
                    },
                )
            })
            .collect::<Vec<_>>(),
    )
    .await;
    past_the_floor().await;
    let files = holding
        .iter()
        .map(|apex| Payload::CreateFile {
            path: meta_path(apex),
            content: meta(apex, &[quiet.address], ""),
        })
        .collect();
    running.revise("holding", Payload::Batch(files));
    running
        .until(
            "the tries of the four zones",
            Duration::from_secs(10),
            |running| {
                holding
                    .iter()
                    .all(|apex| running.report(apex).is_some_and(|tried| tried.running))
            },
        )
        .await;
    let (after, asked_at) = (
        primary.asked_of("copy.test").len(),
        running.shared.wall.now(),
    );
    assert_eq!(
        running.ask("copy.test", true).await,
        zone::RefreshAsked::Waiting
    );
    running
        .until(
            "the mark in the report",
            Duration::from_secs(1),
            |running| running.state("copy.test") == CopyState::Due,
        )
        .await;
    running
        .until(
            "the try of the marked zone",
            Duration::from_secs(300),
            |running| {
                let tried = running.tried("copy.test");
                !tried.running && tried.last_try.is_some_and(|last| last.at() > asked_at)
            },
        )
        .await;
    assert_eq!(
        running.last("copy.test").1,
        CopyTransferKind::Axfr,
        "the try of the mark is whole"
    );
    assert_eq!(
        asked_since(&primary, "copy.test", after),
        vec![("tcp", RecordType::AXFR)]
    );
    assert_eq!(running.last("copy.test").0, CopyOutcome::Current);
    let started = running.started_at("copy.test");
    match running.ask("copy.test", false).await {
        zone::RefreshAsked::InsideFloor { next_refresh_at } => {
            assert_eq!(next_refresh_at, started + zone::REFRESH_FLOOR);
        }
        other => panic!("inside the floor of the marked start: {other:?}"),
    }
}

/// The definition of the zone `apex`.test from one primary, with the bounds by default.
fn definition(apex: &str) -> Definition {
    Definition {
        apex: super::primary::name(&format!("{apex}.test")),
        primaries: vec![SocketAddr::from(([127, 0, 0, 1], 53))],
        bounds: zone::copy::CopyBounds::DEFAULT,
        zonemd: settings::zones::ZonemdPolicy::Off,
        catalog: false,
        key: None,
        channel: settings::zones::PrimaryChannel::Plain,
    }
}

/// A task in memory at revision 1 with a client, which follows the zones `ids` and the zones
/// `due`. A zone of `ids` failed at `now`, so it waits for its retry. A zone of `due` holds no
/// copy, so it is due now.
fn task_of(ids: &[&str], due: &[&str], now: SystemTime) -> Task {
    let mut task = Task {
        client: Some((1, resolver::UpstreamClient::new())),
        revision: Some(1),
        floor: zone::REFRESH_FLOOR,
        ..Task::default()
    };
    for (count, apex) in ids.iter().chain(due).enumerate() {
        let incarnation = u64::try_from(count).unwrap() + 1;
        let mut followed = Followed::first(incarnation, definition(apex), None, None, (now, false));
        followed.again = false;
        if ids.contains(apex) {
            followed.failed = Some(Failed {
                at: now,
                wait: Duration::from_secs(3600),
            });
        }
        task.followed.insert(id(apex), followed);
    }
    task
}

/// A try that never ends, of the zone `apex`, in a place of `task`.
fn hold(task: &mut Task, apex: &str) -> tokio::task::Id {
    let handle = task.jobs.spawn(std::future::pending::<Job>());
    task.flights.insert(handle.id(), Flight::Try(id(apex), 0));
    handle.id()
}

/// The end of the held try `held`, as its join takes it out.
fn free(task: &mut Task, held: tokio::task::Id) {
    task.flights.remove(&held);
}

/// What the tries in memory share: no manager, so a try that starts ends at once with no answer.
fn shared() -> Arc<Shared> {
    Arc::new(Shared {
        parents: None,
        manager: std::sync::Weak::new(),
        state_root: PathBuf::new(),
        places: Places::default(),
        wall: Wall::default(),
        incarnations: std::sync::Mutex::default(),
        stop: super::super::Stop::default(),
        hooks: Hooks::default(),
    })
}

/// Ask `task` about `apex` at `now`, with the revision `revision` in force and a reply that
/// takes the answer.
fn asked(
    task: &mut Task,
    shared: &Arc<Shared>,
    apex: &str,
    full: bool,
    at: (Now, u64),
) -> zone::RefreshAsked {
    asked_for(task, shared, (apex, None), full, at)
}

/// [`asked`] by an asker that was judged for the zone `judged`.
fn asked_for(
    task: &mut Task,
    shared: &Arc<Shared>,
    (apex, judged): (&str, Option<&str>),
    full: bool,
    (now, revision): (Now, u64),
) -> zone::RefreshAsked {
    let answer = Arc::new(std::sync::Mutex::new(None));
    let kept = Arc::clone(&answer);
    let reply = Box::new(move |asked: zone::RefreshAsked| {
        *kept.lock().unwrap() = Some(asked);
        true
    });
    let ask = zone::RefreshAsk {
        zone: id(apex),
        full,
        root: None,
        apex: judged.map(|judged| dns_proto::Name::from_text(judged).unwrap()),
        reply,
    };
    task.ask(shared, ask, now, revision);
    let answer = *answer.lock().unwrap();
    answer.expect("the task replied")
}

/// An asker that was judged for another name than the zone has now starts and marks nothing, with every
/// place taken too. Break: go by the id alone.
#[tokio::test(start_paused = true)]
async fn an_ask_for_another_apex_starts_and_marks_nothing() {
    let wall = SystemTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000);
    let mut task = task_of(&["a"], &[], wall);
    let shared = shared();
    let at = (
        Now {
            wall,
            instant: tokio::time::Instant::now(),
        },
        1,
    );
    for places in [0, AT_ONCE] {
        for place in 0..places {
            hold(&mut task, &format!("h{place}"));
        }
        let answer = asked_for(&mut task, &shared, ("a", Some("b.test")), true, at);
        assert_eq!(answer, zone::RefreshAsked::NotFollowed);
        assert!(task.followed.values().all(|zone| zone.asked.is_none()));
    }
    let answer = asked_for(&mut task, &shared, ("a", Some("A.test")), true, at);
    assert_eq!(answer, zone::RefreshAsked::Waiting);
}

/// The marks of the asks that wait keep the order of their first ask, and a later ask cannot
/// pass one. With every place taken, `z` is marked first, then `a`, then `a` again with `full`,
/// then `b`, then `c`, then `b` again. The zone `d` is due by its timer. The first free place goes
/// to `z`, the next to `a`, whose mark kept its order and took `full`, and the next to `b`, whose
/// mark kept its place before `c`. Breaks: the marked zones in the order of their ids, so `a`
/// passes `z`; a repeated ask that takes a new place in the order, so `c` passes `b`; a zone due
/// by its timer before a mark.
#[tokio::test(start_paused = true)]
async fn the_oldest_mark_takes_the_next_free_place() {
    let wall = SystemTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000);
    let mut task = task_of(&["a", "b", "c", "z"], &["d"], wall);
    let shared = shared();
    let held: Vec<tokio::task::Id> = (0..AT_ONCE)
        .map(|at| hold(&mut task, &format!("h{at}")))
        .collect();
    let now = Now {
        wall,
        instant: tokio::time::Instant::now(),
    };
    let asks = [
        ("z", false),
        ("a", false),
        ("a", true),
        ("b", false),
        ("c", false),
        ("b", false),
    ];
    for (apex, full) in asks {
        assert_eq!(
            asked(&mut task, &shared, apex, full, (now, 1)),
            zone::RefreshAsked::Waiting,
            "{apex}"
        );
    }
    let mark = |task: &Task, apex: &str| task.followed[&id(apex)].asked;
    assert_eq!(
        mark(&task, "a"),
        Some(super::super::Marked {
            order: 2,
            full: true
        })
    );
    let runs = |task: &Task, apex: &str| task.runs(&id(apex));
    free(&mut task, held[0]);
    task.start_due(&shared, now);
    assert!(runs(&task, "z") && !runs(&task, "a") && !runs(&task, "d"));
    free(&mut task, held[1]);
    task.start_due(&shared, now);
    assert!(runs(&task, "a") && !runs(&task, "b"));
    assert_eq!(mark(&task, "a"), None, "the start takes the mark");
    free(&mut task, held[2]);
    task.start_due(&shared, now);
    assert!(runs(&task, "b") && !runs(&task, "c") && !runs(&task, "d"));
    free(&mut task, held[3]);
    task.start_due(&shared, now);
    assert!(runs(&task, "c") && !runs(&task, "d"));
}

/// The task judges an ask by the start of the last try on its monotonic clock, and gives the time
/// of the next start on the wall clock now. Its start was 20 seconds ago, and the wall clock moved
/// back an hour since: `InsideFloor` with the wall clock now plus the 40 seconds left. A try that
/// runs gives `Running` with the same time. An ask of a revision that the task has not followed,
/// or while the secondaries of the revision in force did not read, or for a zone whose files are
/// to be deleted, or with no client, starts nothing. Breaks: a floor judged by the wall clock; an
/// ask judged against a revision that the task did not follow.
#[tokio::test(start_paused = true)]
async fn the_floor_follows_the_monotonic_clock() {
    let wall = SystemTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000);
    let shared = shared();
    let mut task = task_of(&["z"], &[], wall);
    task.followed.get_mut(&id("z")).unwrap().started = Some(Started {
        at: tokio::time::Instant::now(),
        wall: wall + Duration::from_secs(3600),
    });
    tokio::time::advance(Duration::from_secs(20)).await;
    let now = Now {
        wall,
        instant: tokio::time::Instant::now(),
    };
    let left = wall + Duration::from_secs(40);
    assert_eq!(
        asked(&mut task, &shared, "z", true, (now, 1)),
        zone::RefreshAsked::InsideFloor {
            next_refresh_at: left
        }
    );
    let held = hold(&mut task, "z");
    assert_eq!(
        asked(&mut task, &shared, "z", false, (now, 1)),
        zone::RefreshAsked::Running {
            next_refresh_at: left
        }
    );
    free(&mut task, held);
    let later = Now {
        wall,
        instant: now.instant + Duration::from_secs(41),
    };
    assert_eq!(
        asked(&mut task, &shared, "z", false, (later, 2)),
        zone::RefreshAsked::NotFollowed,
        "a revision that the task has not followed"
    );
    task.unread = true;
    assert_eq!(
        asked(&mut task, &shared, "z", false, (later, 1)),
        zone::RefreshAsked::NotFollowed,
        "a revision that did not read"
    );
    task.unread = false;
    task.removals.insert(id("z"));
    assert_eq!(
        asked(&mut task, &shared, "z", false, (later, 1)),
        zone::RefreshAsked::NotFollowed,
        "a zone whose files are to be deleted"
    );
    task.removals.clear();
    let client = task.client.take();
    assert_eq!(
        asked(&mut task, &shared, "z", false, (later, 1)),
        zone::RefreshAsked::NotFollowed,
        "no client"
    );
    task.client = client;
    assert!(matches!(
        asked(&mut task, &shared, "z", false, (later, 1)),
        zone::RefreshAsked::Started { .. }
    ));
    assert!(task.runs(&id("z")));
}

/// An ask for a zone that the task does not follow starts nothing: an id that is no zone, a zone
/// that is off, and every zone while the secondaries of the revision in force did not read. Once
/// a read works again, an ask starts a try. Breaks: follow a zone that is off; judge an ask while
/// the revision did not read.
#[tokio::test(start_paused = true)]
async fn an_ask_for_a_zone_that_is_not_followed_starts_nothing() {
    let primary =
        Primary::new(&[("copy.test", Served::at(10)), ("off.test", Served::at(10))]).await;
    let running = started(&[
        ("copy.test", meta("copy.test", &[primary.address], "")),
        (
            "off.test",
            meta("off.test", &[primary.address], "enabled = false\n"),
        ),
    ]);
    running.tries_end(1, Duration::from_secs(60)).await;
    past_the_floor().await;
    for apex in ["none.test", "off.test"] {
        assert_eq!(
            running.ask(apex, false).await,
            zone::RefreshAsked::NotFollowed,
            "{apex}"
        );
    }
    let hooks = &running.shared.hooks;
    let reads = hooks.reads.load(Ordering::SeqCst);
    hooks.fail_reads_from.store(reads + 1, Ordering::SeqCst);
    let follows = hooks.follows.load(Ordering::SeqCst);
    running.revise(
        "more",
        Payload::CreateFile {
            path: meta_path("more.test"),
            content: meta("more.test", &[primary.address], ""),
        },
    );
    until_stopped("the read that fails", || {
        hooks.reads.load(Ordering::SeqCst) > reads
    })
    .await;
    assert_eq!(
        running.ask("copy.test", false).await,
        zone::RefreshAsked::NotFollowed,
        "the revision did not read"
    );
    assert_eq!(running.ended(), 1);
    hooks.fail_reads_from.store(0, Ordering::SeqCst);
    running
        .until("the read again", Duration::from_secs(120), |running| {
            running.shared.hooks.follows.load(Ordering::SeqCst) > follows
        })
        .await;
    assert!(matches!(
        running.ask("copy.test", false).await,
        zone::RefreshAsked::Started { .. }
    ));
}

/// An ask that the route gave up starts nothing and marks nothing. The read of a revision holds
/// the task, so the ask waits in the queue. The clock stops while the read waits on its blocking
/// thread, so the test closes the receiver of the answer, as the route does at the end of its wait
/// of two seconds. Then the read goes on, and the task takes the ask: the reply gives `false`.
/// The revision adds `more.test`, whose first try is the work of the revision. `copy.test` hears no
/// query and keeps its state, and an ask after it starts a try. Break: act before the reply.
#[tokio::test(start_paused = true)]
// The test holds the lock of the hook across its waits on purpose: the read waits on it on its
// blocking thread, not on this one.
#[allow(clippy::await_holding_lock)]
async fn an_ask_that_the_route_gave_up_starts_nothing() {
    let primary = Primary::new(&[
        (
            "copy.test",
            Served {
                timers: (3600, 600, 7200),
                ..Served::at(10)
            },
        ),
        ("more.test", Served::at(10)),
    ])
    .await;
    let running = started(&[("copy.test", meta("copy.test", &[primary.address], ""))]);
    running.tries_end(1, Duration::from_secs(60)).await;
    past_the_floor().await;
    let hooks = &running.shared.hooks;
    let reads = hooks.reads.load(Ordering::SeqCst);
    let reading = hooks.before_read.lock().unwrap();
    running.revise(
        "more",
        Payload::CreateFile {
            path: meta_path("more.test"),
            content: meta("more.test", &[primary.address], ""),
        },
    );
    until_stopped("the read of the revision", || {
        hooks.reads.load(Ordering::SeqCst) > reads
    })
    .await;
    let after = primary.asked_of("copy.test").len();
    let (answer, mut answered) = tokio::sync::oneshot::channel();
    let reply = Box::new(move |asked: zone::RefreshAsked| answer.send(asked).is_ok());
    running
        .asks
        .try_send(zone::RefreshAsk {
            zone: zone_id("copy.test"),
            full: true,
            root: None,
            apex: None,
            reply,
        })
        .unwrap();
    answered.close();
    drop(reading);
    running.tries_end(2, Duration::from_secs(60)).await;
    assert_eq!(running.last("more.test").0, CopyOutcome::Loaded);
    tokio::time::sleep(Duration::from_secs(120)).await;
    assert!(answered.try_recv().is_err(), "nobody took an answer");
    assert_eq!(running.ended(), 2);
    assert!(asked_since(&primary, "copy.test", after).is_empty());
    assert_eq!(running.state("copy.test"), CopyState::Fresh, "no mark");
    assert!(matches!(
        running.ask("copy.test", true).await,
        zone::RefreshAsked::Started { .. }
    ));
}

/// A full ask at the serial of the copy, with the same records, skips the check and asks for
/// AXFR. The witness judges the copy the one that serves: the try ends `current` by AXFR, the
/// deadline and `secondary.checked` move to it, and the next try comes after the refresh. A full
/// ask at a newer serial loads it by AXFR, not by IXFR. Breaks: a full ask that checks first, so
/// the primary hears an SOA query and the transfer is `none`; a full ask that asks as usual, with
/// IXFR.
#[tokio::test(start_paused = true)]
async fn a_full_ask_loads_the_same_serial_as_current_and_a_newer_one_by_axfr() {
    let (primary, running) = loaded(10, (3600, 600, 7200)).await;
    let (deadline, (_, checked)) = (running.deadline("copy.test"), running.files_of("copy.test"));
    past_the_floor().await;
    let (after, builds) = (primary.asked_of("copy.test").len(), running.builds());
    assert!(matches!(
        running.ask("copy.test", true).await,
        zone::RefreshAsked::Started { .. }
    ));
    running.tries_end(2, Duration::from_secs(60)).await;
    let (outcome, transfer, detail, at) = running.last("copy.test");
    assert_eq!(
        (outcome, transfer),
        (CopyOutcome::Current, CopyTransferKind::Axfr),
        "{detail}"
    );
    assert!(
        detail.ends_with("holds serial 10, so the copy is current"),
        "{detail}"
    );
    assert_eq!(
        asked_since(&primary, "copy.test", after),
        vec![("tcp", RecordType::AXFR)]
    );
    assert_eq!(running.builds(), builds + 1);
    assert!(running.deadline("copy.test") > deadline);
    about(running.deadline("copy.test"), at, 7200);
    assert_ne!(running.files_of("copy.test").1, checked);
    assert_eq!(running.served("copy.test"), (Some(10), None));
    assert_eq!(running.state("copy.test"), CopyState::Fresh);
    assert_eq!(
        running.tried("copy.test").next_check_at,
        Some(at + Duration::from_secs(3600))
    );

    past_the_floor().await;
    primary.set("copy.test", |served| {
        served.serial = 11;
        served.ixfr = Ixfr::Differences(vec![(10, 11)]);
    });
    let after = primary.asked_of("copy.test").len();
    assert!(matches!(
        running.ask("copy.test", true).await,
        zone::RefreshAsked::Started { .. }
    ));
    running.tries_end(3, Duration::from_secs(60)).await;
    let (outcome, transfer, detail, _) = running.last("copy.test");
    assert_eq!(
        (outcome, transfer),
        (CopyOutcome::Loaded, CopyTransferKind::Axfr),
        "{detail}"
    );
    assert_eq!(
        asked_since(&primary, "copy.test", after),
        vec![("tcp", RecordType::AXFR)]
    );
    assert_eq!(running.served("copy.test"), (Some(11), None));
}

/// A full ask whose primary changed its zone and kept its serial meets the witness, which refuses
/// the copy: the try fails with the words of a kept serial, and nothing changes. The zone serves
/// the records before, and the disk, `secondary.checked` and the deadline stay. The zone is
/// `retrying`, and the next try after the retry checks the serial and finds it current. Breaks: a
/// copy of the same serial and other records that loads; a full ask that ends at the check.
#[tokio::test(start_paused = true)]
async fn a_full_ask_with_another_digest_meets_the_witness() {
    let (primary, running) = loaded(10, (3600, 600, 7200)).await;
    let www = running.www_of("copy.test");
    let (deadline, files) = (running.deadline("copy.test"), running.files_of("copy.test"));
    past_the_floor().await;
    primary.set("copy.test", |served| served.www = Some(OTHER));
    assert!(matches!(
        running.ask("copy.test", true).await,
        zone::RefreshAsked::Started { .. }
    ));
    running.tries_end(2, Duration::from_secs(60)).await;
    let (outcome, transfer, detail, _) = running.last("copy.test");
    assert_eq!(
        (outcome, transfer),
        (CopyOutcome::Failed, CopyTransferKind::Axfr),
        "{detail}"
    );
    assert!(
        detail.ends_with("kept serial 10 with other records than this server served"),
        "{detail}"
    );
    assert_eq!(running.www_of("copy.test"), www);
    assert_eq!(running.served("copy.test"), (Some(10), None));
    assert_eq!(running.files_of("copy.test"), files);
    assert_eq!(running.deadline("copy.test"), deadline);
    assert_eq!(running.state("copy.test"), CopyState::Retrying);

    running.tries_end(3, Duration::from_secs(700)).await;
    assert_eq!(
        running.last("copy.test").0,
        CopyOutcome::Current,
        "the check after the retry"
    );
    assert_eq!(running.www_of("copy.test"), www);
}

/// A whole zone behind the copy fails its primary with the reason `behind` before its build, so
/// nothing is built, written or loaded. This holds for the AXFR of a full ask, and for the AXFR
/// after an IXFR that the primary refused. Break: no check of the serial of a whole zone before
/// its build, so the build runs and the witness refuses the copy under the lock.
#[tokio::test(start_paused = true)]
async fn a_whole_zone_behind_the_copy_fails_before_its_build() {
    let (primary, running) = loaded(10, (300, 60, 7200)).await;
    past_the_floor().await;
    primary.set("copy.test", |served| served.serial = 9);
    let (builds, loads) = (running.builds(), running.loads());
    assert!(matches!(
        running.ask("copy.test", true).await,
        zone::RefreshAsked::Started { .. }
    ));
    running.tries_end(2, Duration::from_secs(60)).await;
    let (outcome, transfer, detail, _) = running.last("copy.test");
    assert_eq!(
        (outcome, transfer),
        (CopyOutcome::Failed, CopyTransferKind::Axfr)
    );
    assert!(detail.ends_with("behind 9 < 10"), "{detail}");
    assert_eq!((running.builds(), running.loads()), (builds, loads));

    // The SOA says 11, IXFR is refused, and the AXFR after it gives 9.
    primary.set("copy.test", |served| {
        served.answers = Some(11);
        served.ixfr_code = Some(Rcode::REFUSED);
    });
    let after = primary.asked_of("copy.test").len();
    running.tries_end(3, Duration::from_secs(120)).await;
    let (outcome, transfer, detail, _) = running.last("copy.test");
    assert_eq!(
        (outcome, transfer),
        (CopyOutcome::Failed, CopyTransferKind::Axfr)
    );
    assert!(detail.ends_with("behind 9 < 10"), "{detail}");
    assert_eq!(
        asked_since(&primary, "copy.test", after),
        vec![
            ("udp", RecordType::SOA),
            ("tcp", RecordType::IXFR),
            ("tcp", RecordType::AXFR)
        ]
    );
    assert_eq!((running.builds(), running.loads()), (builds, loads));
    assert_eq!(running.served("copy.test"), (Some(10), None));
}

/// The check of a whole zone before its build counts round the circle of serials. From a copy at
/// 2^32 - 6, a full ask at 5 is ahead and loads. At 5 + 2^31, the serial has no order with 5,
/// and it fails `behind` before its build, as does 2^32 - 6, behind 5 round the circle. Breaks:
/// an order of plain numbers, so 5 reads behind 2^32 - 6; a check that lets the half of the circle
/// pass.
#[tokio::test(start_paused = true)]
async fn the_check_of_a_whole_zone_counts_round_the_circle() {
    let (primary, running) = loaded(u32::MAX - 5, (3600, 600, 7200)).await;
    let mut count = 1;
    let mut full = |serial: u32| {
        primary.set("copy.test", |served| served.serial = serial);
        count += 1;
        let ended = count;
        let running = &running;
        async move {
            past_the_floor().await;
            assert!(matches!(
                running.ask("copy.test", true).await,
                zone::RefreshAsked::Started { .. }
            ));
            running.tries_end(ended, Duration::from_secs(60)).await;
            running.last("copy.test")
        }
    };
    let builds = running.builds();
    let (outcome, _, detail, _) = full(5).await;
    assert_eq!(outcome, CopyOutcome::Loaded, "{detail}");
    assert_eq!(running.served("copy.test"), (Some(5), None));
    assert_eq!(running.builds(), builds + 1);
    let half = 5 + (1 << 31);
    for serial in [half, u32::MAX - 5] {
        let (outcome, _, detail, _) = full(serial).await;
        assert_eq!(outcome, CopyOutcome::Failed, "{serial}: {detail}");
        assert!(
            detail.ends_with(&format!("behind {serial} < 5")),
            "{serial}: {detail}"
        );
        assert_eq!(running.builds(), builds + 1, "{serial}");
    }
    assert_eq!(running.served("copy.test"), (Some(5), None));
}

/// A full ask that fails keeps the deadline of the copy and `secondary.checked` as they were, so a
/// primary that no longer serves the zone cannot keep the copy alive through asks. Each minute a
/// full ask fails, and the zone still stops at its deadline. Break: a failed try that moves the
/// deadline.
#[tokio::test(start_paused = true)]
async fn a_failed_full_ask_keeps_the_deadline() {
    let (primary, running) = loaded(10, (300, 60, 600)).await;
    let at_load = running.last("copy.test").3;
    let (deadline, files) = (running.deadline("copy.test"), running.files_of("copy.test"));
    primary.set("copy.test", |served| served.refused = true);
    let mut started = 0;
    while running.state("copy.test") != CopyState::Expired {
        past_the_floor().await;
        assert!(
            running.shared.wall.now() < at_load + Duration::from_secs(700),
            "the copy outlives its deadline"
        );
        // An ask can meet a try of the timer, or the floor of one.
        if matches!(
            running.ask("copy.test", true).await,
            zone::RefreshAsked::Started { .. }
        ) {
            started += 1;
        }
        assert_eq!(running.deadline("copy.test"), deadline);
        assert_eq!(running.files_of("copy.test"), files);
    }
    assert!(running.shared.wall.now() >= deadline);
    assert_eq!(
        running.served("copy.test").1.as_deref(),
        Some(config::STOP_EXPIRED)
    );
    running
        .until(
            "the end of the last try",
            Duration::from_secs(60),
            |running| !running.tried("copy.test").running,
        )
        .await;
    let axfrs = primary
        .asked_of("copy.test")
        .iter()
        .filter(|(over, qtype)| *over == "tcp" && *qtype == RecordType::AXFR)
        .count();
    assert!(started > 0, "no full ask started a try");
    assert_eq!(axfrs, 1 + started, "each full ask asked for AXFR");
}
