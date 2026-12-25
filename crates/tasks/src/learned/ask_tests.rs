//! The refresh on demand: what an ask gets, what it starts, and the report of the tries.
//!
//! The tests of the task as a whole wait for an event of the report or of an answer, each with a
//! deadline. The tests of one decision call the task with both clocks given by hand, so no test
//! waits out the floor of a minute.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::testing::{corp, learned_at, name, revision};
use super::tests::{asking, client, primary, until_done};
use super::*;
use dns_proto::{Message, RData, Rcode, Record, RecordType, Ttl};

/// Ask the task behind `sender` to refresh `zone`, and wait five seconds at most for its answer.
async fn ask(
    sender: &tokio::sync::mpsc::Sender<zone::RefreshAsk>,
    zone: zone::ZoneId,
) -> zone::RefreshAsked {
    let (answer, answered) = tokio::sync::oneshot::channel();
    let reply = Box::new(move |asked: zone::RefreshAsked| answer.send(asked).is_ok());
    sender
        .send(zone::RefreshAsk {
            zone,
            full: false,
            root: None,
            apex: None,
            reply,
        })
        .await
        .expect("the task takes asks");
    tokio::time::timeout(Duration::from_secs(5), answered)
        .await
        .expect("an answer within five seconds")
        .expect("the task answered")
}

/// What the report holds for `corp`.
fn tried(tries: &super::tests::Tries) -> Option<zone::StubTry> {
    tries.load().stubs.get(&corp()).cloned()
}

/// The reply of a primary of `corp.example` that holds `dc1.corp.example` at 10.0.0.53, or that
/// refuses every question.
fn answer_of(packet: &[u8], refuse: bool) -> Vec<u8> {
    let query = Message::parse(packet).unwrap();
    let question = query.questions[0].clone().into_owned();
    let mut reply = Message::response_to(&query, 1232).into_owned();
    reply.flags = reply.flags.with_authoritative(true);
    let ttl = Ttl::new(300).unwrap();
    let record =
        |data: RData<'static>| Record::new(question.name.clone(), dns_proto::Class::IN, ttl, data);
    match (refuse, question.name.to_string().as_str(), question.qtype) {
        (true, ..) => reply.set_rcode(Rcode::REFUSED),
        (false, "corp.example.", RecordType::SOA) => {
            reply.answers.push(record(RData::Soa(testing::soa())));
        }
        (false, "corp.example.", RecordType::NS) => {
            reply
                .answers
                .push(record(RData::Ns(name("dc1.corp.example"))));
        }
        (false, "dc1.corp.example.", RecordType::A) => {
            reply.answers.push(record(RData::A([10, 0, 0, 53].into())));
        }
        (false, ..) => {}
    }
    let mut out = Vec::new();
    reply.write(&mut out).unwrap();
    out
}

/// A primary on loopback that holds each question until `release` is notified, then answers it
/// and each later one at once, or that refuses each question at once. Gives its address and the
/// count of the questions that came.
async fn held_primary(refuse: bool) -> (SocketAddr, Arc<AtomicUsize>, Arc<tokio::sync::Notify>) {
    let socket = tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
    let address = socket.local_addr().unwrap();
    let (asked, release) = (
        Arc::new(AtomicUsize::new(0)),
        Arc::new(tokio::sync::Notify::new()),
    );
    let (counted, released) = (Arc::clone(&asked), Arc::clone(&release));
    tokio::spawn(async move {
        let mut buffer = vec![0u8; 4096];
        let mut held: Vec<(Vec<u8>, SocketAddr)> = Vec::new();
        let mut open = refuse;
        loop {
            tokio::select! {
                () = released.notified(), if !open => {
                    open = true;
                    for (packet, sender) in held.drain(..) {
                        let _ = socket.send_to(&answer_of(&packet, refuse), sender).await;
                    }
                }
                received = socket.recv_from(&mut buffer) => {
                    let Ok((len, sender)) = received else { return };
                    counted.fetch_add(1, Ordering::SeqCst);
                    let packet = buffer[..len].to_vec();
                    match open {
                        true => {
                            let _ = socket.send_to(&answer_of(&packet, refuse), sender).await;
                        }
                        false => held.push((packet, sender)),
                    }
                }
            }
        }
    });
    (address, asked, release)
}

/// A task over one followed stub per id of `ids`, each asking the silent primary at `quiet`, at
/// revision 1 with a client, and nothing under way.
fn task_of(ids: &[&str], quiet: SocketAddr) -> Task {
    let mut task = Task {
        client: Some((1, client())),
        revision: Some(1),
        ..Task::default()
    };
    for id in ids {
        let followed = Followed {
            identity: Identity {
                apex: name(&format!("{id}.example")),
                primaries: vec![quiet],
            },
            failed_at: None,
            asked: true,
            started: None,
            marked: false,
            last_try: None,
        };
        task.followed
            .insert(zone::ZoneId::new(id).unwrap(), followed);
    }
    task
}

/// Ask `task` about `id` at `now`, with the revision 1 in force and a reply that takes the answer.
fn asked(task: &mut Task, id: &str, now: Now) -> zone::RefreshAsked {
    asked_in(task, id, now, 1)
}

/// The same, with the revision `revision` in force.
fn asked_in(task: &mut Task, id: &str, now: Now, revision: u64) -> zone::RefreshAsked {
    asked_for(task, id, now, (revision, None))
}

/// [`asked_in`] by an asker that was judged for the zone `apex`.
fn asked_for(
    task: &mut Task,
    id: &str,
    now: Now,
    (revision, apex): (u64, Option<&str>),
) -> zone::RefreshAsked {
    let answer = Arc::new(Mutex::new(None));
    let kept = Arc::clone(&answer);
    let reply = Box::new(move |asked: zone::RefreshAsked| {
        *kept.lock().unwrap() = Some(asked);
        true
    });
    let zone = zone::ZoneId::new(id).unwrap();
    task.ask(
        zone::RefreshAsk {
            zone,
            full: false,
            root: None,
            apex: apex.map(name),
            reply,
        },
        now,
        revision,
    );
    let answer = *answer.lock().unwrap();
    answer.expect("the task replied")
}

/// An asker that was judged for another name than the stub has now starts and marks nothing. Break:
/// go by the id alone.
#[tokio::test]
async fn an_ask_for_another_apex_starts_nothing() {
    let mut task = task_of(&["a"], "192.0.2.1:53".parse().unwrap());
    let now = Now {
        wall: SystemTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000),
        instant: tokio::time::Instant::now(),
    };
    let answer = asked_for(&mut task, "a", now, (1, Some("b.example")));
    assert_eq!(answer, zone::RefreshAsked::NotFollowed);
    assert!(!running(&task, "a") && !task.followed.values().any(|stub| stub.marked));
    let answer = asked_for(&mut task, "a", now, (1, Some("A.example")));
    assert!(
        matches!(answer, zone::RefreshAsked::Started { .. }),
        "{answer:?}"
    );
}

/// `now` moved on by `seconds` on both clocks.
fn after(now: Now, seconds: u64) -> Now {
    let by = Duration::from_secs(seconds);
    Now {
        wall: now.wall + by,
        instant: now.instant + by,
    }
}

/// Whether a try of `id` is under way.
fn running(task: &Task, id: &str) -> bool {
    task.runs(&zone::ZoneId::new(id).unwrap())
}

/// A try of `id` that never ends, for `identity`, in a place of `task`.
fn hold(task: &mut Task, id: &str, identity: Identity) -> tokio::task::AbortHandle {
    let handle = task.running.spawn(std::future::pending::<Refreshed>());
    let zone = zone::ZoneId::new(id).unwrap();
    task.in_flight.insert(handle.id(), (zone, identity));
    handle
}

/// What made the servers of a stub at `id.example`, asking `primary`, its own.
fn identity_of(id: &str, primary: SocketAddr) -> Identity {
    Identity {
        apex: name(&format!("{id}.example")),
        primaries: vec![primary],
    }
}

/// Take every try out of `task`, as their ends do.
fn end_all(task: &mut Task) {
    task.running.abort_all();
    task.in_flight.clear();
}

/// An ask inside the floor of the first try, which a revision started, starts nothing and gives
/// a time ahead of the clock. Past the floor, an ask starts a try long before its timer, which the
/// primary hears, and the report holds its end. Nothing wakes the task between the ask inside the
/// floor and the move of the clock, so an ask judged by the clock of the last turn would still be
/// inside the floor. Break: judge the ask by the reading of the turn, and the second ask gets
/// `InsideFloor`.
#[tokio::test]
async fn an_ask_starts_a_refresh_before_its_timer() {
    let answering = primary(false).await;
    let dir = tempfile::tempdir().unwrap();
    let live = Arc::new(settings::Live::starting());
    live.publish(revision(
        1,
        &[("corp", "corp.example", &[answering.socket], true)],
    ));
    let (_held, _ended, sender, tries) =
        asking(pipeline::DnsService::new(), dir.path(), &live, |_| client());
    let first = || tried(&tries).and_then(|tried| tried.last_try);
    until_done(|| first().is_some()).await;
    let first = first().expect("the first try ended");
    assert_eq!(first.outcome(), zone::TryOutcome::Succeeded);
    let questions = answering.asked.load(Ordering::SeqCst);

    match ask(&sender, corp()).await {
        zone::RefreshAsked::InsideFloor { next_refresh_at } => {
            assert!(next_refresh_at > SystemTime::now(), "{next_refresh_at:?}");
        }
        other => panic!("inside the floor of the first try: {other:?}"),
    }
    assert_eq!(answering.asked.load(Ordering::SeqCst), questions);

    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(61)).await;
    tokio::time::resume();
    let before = SystemTime::now();
    match ask(&sender, corp()).await {
        zone::RefreshAsked::Started { next_refresh_at } => {
            assert!(
                next_refresh_at >= before + Duration::from_secs(60),
                "{next_refresh_at:?}"
            );
        }
        other => panic!("past the floor: {other:?}"),
    }
    let second = || {
        tried(&tries)
            .and_then(|tried| tried.last_try)
            .filter(|last| last.at() > first.at())
    };
    until_done(|| second().is_some()).await;
    let second = second().expect("the asked try ended");
    assert!(answering.asked.load(Ordering::SeqCst) > questions);
    assert_eq!(second.outcome(), zone::TryOutcome::Succeeded);
    assert_eq!(
        second.detail(),
        format!(
            "{} answered with 1 server: dc1.corp.example.",
            answering.socket
        )
    );
    let now = tried(&tries).expect("the report holds corp");
    assert!(!now.running);
    assert!(now.started.is_some_and(|started| started >= before));
}

/// An ask while a try runs starts nothing, and the primary hears the questions of one try alone.
/// The primary holds the first question until the test lets it go, and the client waits 30
/// seconds for a reply, so the try runs at the ask whatever the speed of the machine. Break: drop
/// the look at the tries under way, and the ask gets `InsideFloor`.
#[tokio::test]
async fn an_ask_during_a_try_starts_nothing() {
    let (address, asked, release) = held_primary(false).await;
    let dir = tempfile::tempdir().unwrap();
    let live = Arc::new(settings::Live::starting());
    live.publish(revision(1, &[("corp", "corp.example", &[address], true)]));
    let (_held, _ended, sender, tries) =
        asking(pipeline::DnsService::new(), dir.path(), &live, |_| {
            resolver::UpstreamClient::new().with_timeout(Duration::from_secs(30))
        });
    until_done(|| tried(&tries).is_some_and(|tried| tried.running)).await;
    assert!(
        tried(&tries).is_some_and(|tried| tried.running),
        "no try ran"
    );
    match ask(&sender, corp()).await {
        zone::RefreshAsked::Running { next_refresh_at } => {
            assert!(next_refresh_at > SystemTime::now(), "{next_refresh_at:?}");
        }
        other => panic!("during a try: {other:?}"),
    }
    release.notify_one();
    until_done(|| tried(&tries).is_some_and(|tried| tried.last_try.is_some())).await;
    let ended = tried(&tries).expect("the report holds corp");
    assert!(ended.last_try.is_some(), "the try did not end");
    assert!(!ended.running);
    // The SOA, the NS set, and A and AAAA of dc1: one try.
    assert_eq!(asked.load(Ordering::SeqCst), 4);
}

/// A try that the timers start holds an ask too: while it runs the ask gets `Running`, and after
/// it ends an ask inside its floor gets `InsideFloor` with the end of the floor, and one past it
/// starts a try. Control: a stub that is not due by its timers does not start. Break: count the
/// floor from the tries of an ask alone, and the ask after the end starts a try.
#[tokio::test]
async fn a_try_of_the_timer_holds_an_ask() {
    let quiet = primary(true).await;
    let mut task = task_of(&["corp", "lab"], quiet.socket);
    let held = pipeline::LearnedStubs::default();
    let now = Now::read();
    held.put(
        corp(),
        learned_at(now.wall - Duration::from_secs(7200), &[quiet.socket]),
    );
    held.put(
        zone::ZoneId::new("lab").unwrap(),
        learned_at(now.wall, &[quiet.socket]),
    );
    task.start_due(&held, now);
    assert!(running(&task, "corp"), "the timer of corp is due");
    assert!(!running(&task, "lab"), "the timer of lab is not due");
    let later = after(now, 10);
    assert_eq!(
        asked(&mut task, "corp", later),
        zone::RefreshAsked::Running {
            next_refresh_at: now.wall + Duration::from_secs(60)
        }
    );
    end_all(&mut task);
    assert_eq!(
        asked(&mut task, "corp", later),
        zone::RefreshAsked::InsideFloor {
            next_refresh_at: now.wall + Duration::from_secs(60)
        }
    );
    assert!(!running(&task, "corp"));
    let past = after(now, 61);
    assert_eq!(
        asked(&mut task, "corp", past),
        zone::RefreshAsked::Started {
            next_refresh_at: past.wall + Duration::from_secs(60)
        }
    );
    assert!(running(&task, "corp"));
}

/// A try of a stub that a revision changed while it ran has no start of the stub as it is now, so
/// an ask gets `Running` with the time of the ask.
#[tokio::test]
async fn an_ask_during_the_try_of_a_changed_stub_gives_now() {
    let quiet = primary(true).await;
    let mut task = task_of(&["corp"], quiet.socket);
    // The try started for the primaries of the stub before a revision changed them.
    let before: SocketAddr = "192.0.2.99:53".parse().unwrap();
    hold(&mut task, "corp", identity_of("corp", before));
    let now = Now::read();
    assert_eq!(
        asked(&mut task, "corp", now),
        zone::RefreshAsked::Running {
            next_refresh_at: now.wall
        }
    );
}

/// A refresh of the test that panics.
fn panics() -> Refreshed {
    panic!("a refresh of the test panics")
}

/// A try that panics fails as any failure does: the stub has tried, its retry holds it back, and
/// the next turn does not start it again. A panic of a try that started before a revision changed
/// the stub leaves the new stub as it is. Break: note the panic on the last try alone, and the
/// stub starts again at the next turn.
#[tokio::test]
async fn a_try_that_panics_waits_for_its_retry() {
    let quiet = primary(true).await;
    let held = pipeline::LearnedStubs::default();
    let mut task = task_of(&["corp"], quiet.socket);
    // Due at once, as a stub that the task has not asked about yet.
    task.followed.get_mut(&corp()).unwrap().asked = false;
    let identity = task.followed[&corp()].identity.clone();
    let handle = task.running.spawn(async { panics() });
    task.in_flight.insert(handle.id(), (corp(), identity));
    let joined = task
        .running
        .join_next_with_id()
        .await
        .expect("the try ended");
    assert!(joined.is_err(), "the try panicked");
    task.joined(joined, |_, _, _| Ok(true));
    let followed = &task.followed[&corp()];
    assert!(followed.failed_at.is_some(), "no retry after the panic");
    assert!(followed.asked);
    let last = followed.last_try.as_ref().expect("the last try");
    assert_eq!(last.outcome(), zone::TryOutcome::Failed);
    assert_eq!(last.detail(), "the refresh stopped without an answer");
    task.start_due(&held, Now::read());
    assert!(!running(&task, "corp"), "the stub started again at once");

    let mut changed = task_of(&["corp"], quiet.socket);
    let before: SocketAddr = "192.0.2.99:53".parse().unwrap();
    let handle = changed.running.spawn(async { panics() });
    changed
        .in_flight
        .insert(handle.id(), (corp(), identity_of("corp", before)));
    let joined = changed
        .running
        .join_next_with_id()
        .await
        .expect("the try ended");
    changed.joined(joined, |_, _, _| Ok(true));
    let followed = &changed.followed[&corp()];
    assert!(followed.failed_at.is_none(), "the new stub took the panic");
    assert!(followed.last_try.is_none(), "the new stub took the panic");
    assert!(changed.in_flight.is_empty());
}

/// An ask while every place runs answers that it waits, starts nothing, and marks the stub. The
/// next free place starts it before a stub that sorts first and is due, and the floor counts from
/// that start. Control: with no ask, the free place goes to the stub that sorts first. Break: drop
/// the order of the marked stubs, and `aaa` takes the place.
#[tokio::test]
async fn an_ask_while_every_place_runs_waits_for_the_next() {
    let quiet = primary(true).await;
    for asking in [true, false] {
        let mut task = task_of(&["aaa", "corp", "s0", "s1", "s2", "s3"], quiet.socket);
        task.followed
            .get_mut(&zone::ZoneId::new("aaa").unwrap())
            .unwrap()
            .asked = false;
        let held = pipeline::LearnedStubs::default();
        let now = Now::read();
        held.put(corp(), learned_at(now.wall, &[quiet.socket]));
        let mut handles = Vec::new();
        for at in 0..AT_ONCE {
            let id = format!("s{at}");
            handles.push(hold(&mut task, &id, identity_of(&id, quiet.socket)));
        }
        if asking {
            assert_eq!(asked(&mut task, "corp", now), zone::RefreshAsked::Waiting);
            assert!(!running(&task, "corp"), "a waiting ask started");
            assert_eq!(task.in_flight.len(), AT_ONCE);
        }
        let freed = handles.remove(0);
        freed.abort();
        task.in_flight.remove(&freed.id());
        task.start_due(&held, now);
        assert_eq!(task.in_flight.len(), AT_ONCE);
        assert_eq!(running(&task, "corp"), asking, "asked {asking}");
        assert_eq!(running(&task, "aaa"), !asking, "asked {asking}");
        if asking {
            assert!(matches!(
                asked(&mut task, "corp", now),
                zone::RefreshAsked::Running { .. }
            ));
            end_all(&mut task);
            let later = after(now, 10);
            assert_eq!(
                asked(&mut task, "corp", later),
                zone::RefreshAsked::InsideFloor {
                    next_refresh_at: now.wall + Duration::from_secs(60)
                }
            );
        }
    }
}

/// A stub that waits to be forgotten, one that the task does not follow, one that is off, and an
/// ask judged against a revision that the task has not followed yet are not followed, and start
/// and mark nothing. Control: the same stub, followed at the revision in force, starts a try.
/// Break: drop the look at the revision, and the lagging ask starts a try.
#[tokio::test]
async fn a_stub_that_waits_to_be_forgotten_or_is_not_followed_is_pending() {
    let quiet = primary(true).await;
    let now = Now::read();
    let mut task = task_of(&["corp"], quiet.socket);
    task.removals.insert(corp());
    assert_eq!(
        asked(&mut task, "corp", now),
        zone::RefreshAsked::NotFollowed
    );
    task.removals.clear();
    assert_eq!(
        asked(&mut task, "lab", now),
        zone::RefreshAsked::NotFollowed
    );
    assert_eq!(
        asked_in(&mut task, "corp", now, 2),
        zone::RefreshAsked::NotFollowed
    );
    assert!(task.in_flight.is_empty());
    assert!(task.followed.values().all(|followed| !followed.marked));
    let mut off = Task {
        client: Some((1, client())),
        ..Task::default()
    };
    off.follow(&revision(
        1,
        &[("corp", "corp.example", &[quiet.socket], false)],
    ));
    assert_eq!(
        asked(&mut off, "corp", now),
        zone::RefreshAsked::NotFollowed
    );
    assert!(off.in_flight.is_empty());
    assert!(matches!(
        asked(&mut task, "corp", now),
        zone::RefreshAsked::Started { .. }
    ));
    assert!(running(&task, "corp"));
}

/// An ask whose asker gave up starts nothing, and marks nothing where every place runs. A second
/// ask of the same stub then starts a try, so the first one started none. Break: act before the
/// reply.
#[tokio::test]
async fn an_ask_whose_reply_is_closed_starts_nothing() {
    let quiet = primary(true).await;
    let now = Now::read();
    let gave_up = |task: &mut Task, id: &str| {
        let zone = zone::ZoneId::new(id).unwrap();
        let reply = Box::new(|_: zone::RefreshAsked| false);
        task.ask(
            zone::RefreshAsk {
                zone,
                full: false,
                root: None,
                apex: None,
                reply,
            },
            now,
            1,
        );
    };
    let mut task = task_of(&["corp"], quiet.socket);
    gave_up(&mut task, "corp");
    assert!(task.in_flight.is_empty(), "a closed reply started a try");
    assert!(matches!(
        asked(&mut task, "corp", now),
        zone::RefreshAsked::Started { .. }
    ));

    let mut full = task_of(&["corp", "s0", "s1", "s2", "s3"], quiet.socket);
    for at in 0..AT_ONCE {
        let id = format!("s{at}");
        hold(&mut full, &id, identity_of(&id, quiet.socket));
    }
    gave_up(&mut full, "corp");
    assert!(
        !full.followed[&corp()].marked,
        "a closed reply marked the stub"
    );
    assert_eq!(asked(&mut full, "corp", now), zone::RefreshAsked::Waiting);
    assert!(full.followed[&corp()].marked);
}

/// The floor judges by the monotonic clock, whichever way the wall clock jumps. After the wall
/// clock moves back an hour, an ask ten seconds after the start still meets the floor, and its time
/// is ahead of the wall clock of the ask, while the report reads the time asked about. An ask 70
/// seconds after the start starts a try, though the wall clock reads before the start. After the
/// wall clock jumps an hour ahead, an ask ten seconds after the start still meets the floor. Break:
/// judge the floor by the wall clock, and the two later asks answer the other way.
#[tokio::test]
async fn the_floor_judges_by_the_instant_when_the_clock_jumps() {
    let quiet = primary(true).await;
    let start = Now::read();
    let started = |task: &mut Task| {
        task.followed.get_mut(&corp()).unwrap().started = Some(Started {
            at: start.instant,
            wall: start.wall,
        });
    };
    let hour = Duration::from_secs(3600);
    let mut task = task_of(&["corp"], quiet.socket);
    started(&mut task);
    let back = Now {
        wall: start.wall - hour,
        instant: start.instant + Duration::from_secs(10),
    };
    assert_eq!(
        asked(&mut task, "corp", back),
        zone::RefreshAsked::InsideFloor {
            next_refresh_at: back.wall + Duration::from_secs(50)
        }
    );
    assert!(task.in_flight.is_empty());
    assert_eq!(
        task.report().stubs[&corp()].next_refresh_at(back.wall),
        Some(back.wall)
    );
    let back_past = Now {
        wall: start.wall - hour,
        instant: start.instant + Duration::from_secs(70),
    };
    assert_eq!(
        asked(&mut task, "corp", back_past),
        zone::RefreshAsked::Started {
            next_refresh_at: back_past.wall + Duration::from_secs(60)
        }
    );

    let mut task = task_of(&["corp"], quiet.socket);
    started(&mut task);
    let ahead = Now {
        wall: start.wall + hour,
        instant: start.instant + Duration::from_secs(10),
    };
    assert_eq!(
        asked(&mut task, "corp", ahead),
        zone::RefreshAsked::InsideFloor {
            next_refresh_at: ahead.wall + Duration::from_secs(50)
        }
    );
    assert!(task.in_flight.is_empty());
}

/// A primary that refuses ends the try as failed, and its words name the primary and the refusal.
/// The test waits on the report itself.
#[tokio::test]
async fn a_primary_that_refuses_fails_with_its_words() {
    let (address, _, _) = held_primary(true).await;
    let dir = tempfile::tempdir().unwrap();
    let live = Arc::new(settings::Live::starting());
    live.publish(revision(1, &[("corp", "corp.example", &[address], true)]));
    let (_held, _ended, _sender, tries) =
        asking(pipeline::DnsService::new(), dir.path(), &live, |_| client());
    let last = || tried(&tries).and_then(|tried| tried.last_try);
    until_done(|| last().is_some()).await;
    let last = last().expect("the try ended");
    assert_eq!(last.outcome(), zone::TryOutcome::Failed);
    assert!(
        last.detail().contains(&address.to_string()),
        "{}",
        last.detail()
    );
    assert!(last.detail().contains("REFUSED"), "{}", last.detail());
}

/// The report forgets a stub that leaves the revision.
#[tokio::test]
async fn the_report_forgets_a_stub_that_leaves() {
    let answering = primary(false).await;
    let dir = tempfile::tempdir().unwrap();
    let live = Arc::new(settings::Live::starting());
    live.publish(revision(
        1,
        &[("corp", "corp.example", &[answering.socket], true)],
    ));
    let (_held, _ended, _sender, tries) =
        asking(pipeline::DnsService::new(), dir.path(), &live, |_| client());
    until_done(|| tried(&tries).is_some()).await;
    assert!(tried(&tries).is_some(), "the report never held corp");
    live.publish(revision(2, &[]));
    until_done(|| tries.load().stubs.is_empty()).await;
    assert!(tries.load().stubs.is_empty(), "the report kept corp");
}

/// The refresh of a learned stub never reads `full`: an ask with it gets the answer of an ask
/// without it, and starts the same try. Break: a task of the stubs that refuses or marks a full
/// ask.
#[tokio::test]
async fn a_learned_stub_takes_a_full_ask_as_any_ask() {
    let quiet = primary(true).await;
    let now = Now::read();
    for full in [false, true] {
        let mut task = task_of(&["corp"], quiet.socket);
        let answer = Arc::new(Mutex::new(None));
        let kept = Arc::clone(&answer);
        let reply = Box::new(move |asked: zone::RefreshAsked| {
            *kept.lock().unwrap() = Some(asked);
            true
        });
        let zone = corp();
        task.ask(
            zone::RefreshAsk {
                zone,
                full,
                root: None,
                apex: None,
                reply,
            },
            now,
            1,
        );
        let answer = *answer.lock().unwrap();
        assert!(
            matches!(answer, Some(zone::RefreshAsked::Started { .. })),
            "{full}: {answer:?}"
        );
        assert!(running(&task, "corp"), "{full}");
        assert!(!task.followed[&corp()].marked, "{full}");
    }
}
