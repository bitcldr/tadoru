use std::time::Duration;

use super::super::doubt::gate;
use super::*;
use crate::UpdateRequest;

type Requests = mpsc::UnboundedReceiver<UpdateRequest>;

const NAMED: &str = "192.0.2.1";

fn id(zone: &str) -> ZoneId {
    ZoneId::new(zone).unwrap()
}

fn command(name: &str) -> DoubtOwner {
    DoubtOwner::Command(name.to_owned())
}

/// A service of `zones` whose updates go to the returned receiver, and its queue.
fn service_of(zones: Arc<Zones>) -> (DnsService, UpdateQueue, Requests) {
    let (channel, requests) = mpsc::unbounded_channel();
    let service = DnsService::new()
        .with_zones(zones)
        .open_to_every_address()
        .with_updates(channel);
    let queue = service.update_queue().unwrap();
    (service, queue, requests)
}

/// The octets that `client` hears to `query` over `transport`, and `None` where it hears nothing.
async fn heard_by(
    service: &DnsService,
    query: &[u8],
    client: &str,
    transport: Transport,
) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    match service
        .handle(query, context(client, transport), &mut out)
        .await
    {
        Response::Drop => {
            assert!(out.is_empty(), "no octet stands where nothing is sent");
            None
        }
        _ => Some(out),
    }
}

async fn heard(service: &DnsService, query: &[u8]) -> Option<Vec<u8>> {
    heard_by(service, query, NAMED, Transport::Tcp).await
}

/// [`heard`] in a task of its own, for an update that waits.
fn asking(service: &DnsService) -> tokio::task::JoinHandle<Option<Vec<u8>>> {
    let service = service.clone();
    tokio::spawn(async move { heard(&service, &inside("example.test")).await })
}

/// The answer to `query`, an update with no OPT record, as its octets: the ID, opcode 5 as a
/// response, the code, and the zone section alone. Written out by hand, so a change of the writer
/// shows here.
fn octets(query: &[u8], rcode: Rcode) -> Vec<u8> {
    let mut want = vec![
        query[0],
        query[1],
        0xa8,
        u8::try_from(rcode.value()).unwrap(),
    ];
    want.extend_from_slice(&[0, 1, 0, 0, 0, 0, 0, 0]);
    let mut apex = Vec::new();
    Name::from_text("example.test").unwrap().write(&mut apex);
    want.extend_from_slice(&query[12..12 + apex.len() + 4]);
    want
}

/// The moments at which the query path answers an update by itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Own {
    Stopped,
    Frozen,
    Full,
    Closed,
    NoReceiver,
    Deadline,
    DroppedByTheApplier,
}

impl Own {
    const ALL: [Self; 7] = [
        Self::Stopped,
        Self::Frozen,
        Self::Full,
        Self::Closed,
        Self::NoReceiver,
        Self::Deadline,
        Self::DroppedByTheApplier,
    ];

    const fn rcode(self) -> Rcode {
        match self {
            Self::Frozen | Self::Closed => Rcode::REFUSED,
            _ => Rcode::SERVFAIL,
        }
    }
}

/// What `client` hears at the moment `own` over `transport`, with an owner of the doubt of each
/// zone of `doubts`, and the update that it sent.
async fn heard_at(
    own: Own,
    doubts: &[(&str, DoubtOwner)],
    client: &str,
    transport: Transport,
) -> (Vec<u8>, Option<Vec<u8>>) {
    let (service, queue, mut requests) = service_of(match own {
        Own::Stopped => Arc::new(deleting(true, true)),
        Own::Frozen => frozen(),
        _ => zones(),
    });
    let query = match own {
        Own::Stopped => deletion(false),
        _ => inside("example.test"),
    };
    let _doubts: Vec<_> = doubts
        .iter()
        .map(|(zone, owner)| queue.doubt(&id(zone), owner.clone()))
        .collect();
    let mut held = Vec::new();
    match own {
        Own::Full => {
            let update = Update::parse(&query).unwrap().into_owned();
            let later = tokio::time::Instant::now() + Duration::from_secs(60);
            for _ in 0..UPDATES_PER_ZONE {
                let sender = stream(NAMED.parse().unwrap());
                let (zone, update) = (id("example-test"), update.clone());
                held.push(queue.request(zone, update, sender, Transport::Tcp, later));
            }
        }
        Own::Closed => queue.close(&id("example-test")),
        Own::NoReceiver => {
            let (_, none) = mpsc::unbounded_channel();
            drop(std::mem::replace(&mut requests, none));
        }
        Own::DroppedByTheApplier => {
            tokio::spawn(async move { while requests.recv().await.is_some() {} });
        }
        Own::Stopped | Own::Frozen | Own::Deadline => {}
    }
    let heard = heard_by(&service, &query, client, transport).await;
    (query, heard)
}

/// Each moment at which the query path answers an update by itself: with no doubt the client hears
/// the octets of always, also while another zone is in doubt. With its zone in doubt, for a command
/// or for the start, it hears nothing. Breaks: one of the seven does not look, or looks at another
/// zone.
#[tokio::test(start_paused = true)]
async fn the_query_path_says_nothing_by_itself_about_a_zone_in_doubt() {
    for own in Own::ALL {
        for transport in [Transport::Tcp, Transport::Udp] {
            let elsewhere = [
                ("two-test", command("a")),
                ("quiet-test", DoubtOwner::Start),
            ];
            for doubts in [&[][..], &elsewhere[..]] {
                let (query, heard) = heard_at(own, doubts, NAMED, transport).await;
                assert_eq!(
                    heard,
                    Some(octets(&query, own.rcode())),
                    "{own:?} over {transport:?}, {doubts:?}"
                );
            }
            for owner in [command("a"), DoubtOwner::Start] {
                let doubts = [("example-test", owner)];
                let (_, heard) = heard_at(own, &doubts, NAMED, transport).await;
                assert_eq!(heard, None, "{own:?} over {transport:?}, {doubts:?}");
            }
        }
    }
}

/// A deadline that passed before the update is sent.
#[tokio::test(start_paused = true)]
async fn an_expired_update_of_a_zone_in_doubt_gets_no_answer() {
    let (channel, mut requests) = mpsc::unbounded_channel();
    let updates = Updates::new(channel);
    let doubt = updates
        .queue()
        .doubt(&id("example-test"), DoubtOwner::Start);
    let now = tokio::time::Instant::now();
    let ask = || {
        let update = Update::parse(&inside("example.test")).unwrap().into_owned();
        let sender = stream(NAMED.parse().unwrap());
        updates.ask(
            id("example-test"),
            update,
            sender,
            Transport::Tcp,
            now,
            None,
        )
    };
    assert_eq!(ask().await, Asked::now(UpdateAnswer::not_known()));
    drop(doubt);
    assert_eq!(ask().await, Asked::now(UpdateAnswer::failed()));
    assert!(requests.try_recv().is_err());
}

/// A sender that the policy keeps out hears the same octets, whether its zone is in doubt or not:
/// a stranger, and a named sender whose update the policy or the transport refuses. So does an
/// update whose OPT record has an unknown version, which no zone reads. Breaks: the doubt is read
/// before the policy.
#[tokio::test(start_paused = true)]
async fn a_sender_outside_the_policy_learns_no_doubt() {
    let text = add(
        "laptop.example.test",
        RData::Txt(dns_proto::TxtData::new(b"\x01x").unwrap()),
    );
    let outside = update("example.test", RecordType::SOA, &[text], true);
    let mut version = update("example.test", RecordType::SOA, &[], true);
    let at = version.len() - 5;
    version[at] = 1;
    let cases = [
        (inside("example.test"), "198.51.100.7", Transport::Udp),
        (inside("example.test"), "198.51.100.7", Transport::Tcp),
        (outside, NAMED, Transport::Tcp),
        (inside("example.test"), NAMED, Transport::Https),
        (inside("below.example.test"), NAMED, Transport::Tcp),
        (inside("quiet.test"), NAMED, Transport::Tcp),
        (version, NAMED, Transport::Tcp),
        (broken("example.test"), NAMED, Transport::Tcp),
    ];
    for zones in [zones(), frozen(), Arc::new(deleting(true, true))] {
        for (query, client, transport) in &cases {
            let (service, queue, _requests) = service_of(Arc::clone(&zones));
            let before = heard_by(&service, query, client, *transport).await;
            assert!(before.is_some());
            let _doubts =
                ["example-test", "quiet-test"].map(|zone| queue.doubt(&id(zone), command("a")));
            let after = heard_by(&service, query, client, *transport).await;
            assert_eq!(before, after, "{client} over {transport:?}");
        }
    }
}

/// An answer of the applier goes out as it is while the zone is in doubt for another command, a
/// SERVFAIL and the REFUSED of a freeze too, because the applier knows that this very update did
/// not take effect. An answer that says that the result is not known never goes out, with no doubt
/// too. Breaks: the query path looks at the owners for an answer that came.
#[tokio::test(start_paused = true)]
async fn an_answer_of_the_applier_goes_out_whoever_owns_a_doubt() {
    let (service, queue, mut requests) = service_of(zones());
    let query = inside("example.test");
    let refused = [Rcode::NOERROR, Rcode::NXRRSET, Rcode::REFUSED].map(reply_of);
    let certain = [
        refused.as_slice(),
        &[UpdateAnswer::failed(), UpdateAnswer::frozen()],
    ]
    .concat();
    for doubted in [false, true] {
        let _doubt = doubted.then(|| queue.doubt(&id("example-test"), command("other")));
        for answer in &certain {
            let task = asking(&service);
            requests.recv().await.unwrap().reply.send(*answer);
            assert_eq!(
                task.await.unwrap(),
                Some(octets(&query, answer.rcode)),
                "{answer:?}, {doubted}"
            );
        }
        let task = asking(&service);
        let request = requests.recv().await.unwrap();
        request.reply.send(UpdateAnswer::not_known());
        assert_eq!(task.await.unwrap(), None, "{doubted}");
    }
}

/// The proof that an update is absent reaches its client, though another command took the doubt
/// before the client read the answer.
#[tokio::test(start_paused = true)]
async fn a_proven_absence_is_heard_after_the_next_command_committed() {
    let (service, queue, mut requests) = service_of(zones());
    let task = asking(&service);
    let request = requests.recv().await.unwrap();
    let doubt = request.reply.commit(request.deadline, command("a"));
    drop(doubt.expect("the client waits"));
    request.reply.send(UpdateAnswer::failed());
    let _next = queue.doubt(&id("example-test"), command("b"));
    assert_eq!(
        task.await.unwrap(),
        Some(octets(&inside("example.test"), Rcode::SERVFAIL))
    );
}

/// The commit and the deadline: the one that comes first decides. A commit before the deadline
/// puts the zone in doubt, and the client hears nothing at its deadline, also where the doubt ended
/// a moment before. An answer in time still goes out. At the deadline and after it there is no
/// commit, no doubt, and SERVFAIL. Breaks: two looks with no lock, the query path reads the owners
/// and not the commit.
#[tokio::test(start_paused = true)]
async fn the_commit_or_the_deadline_comes_first() {
    let zone = id("example-test");
    let query = inside("example.test");
    for ends_before in [false, true] {
        let (service, queue, mut requests) = service_of(zones());
        let task = asking(&service);
        let request = requests.recv().await.unwrap();
        tokio::time::sleep_until(request.deadline - Duration::from_millis(1)).await;
        let doubt = request.reply.commit(request.deadline, command("a"));
        assert!(doubt.is_some() && queue.in_doubt(&zone));
        let doubt = doubt.filter(|_| !ends_before);
        assert_eq!(queue.in_doubt(&zone), !ends_before);
        assert_eq!(task.await.unwrap(), None, "{ends_before}");
        // The client left. The applier still ends its command.
        request.reply.send(reply_of(Rcode::NOERROR));
        drop(doubt);
        assert!(!queue.in_doubt(&zone));
    }

    let (service, queue, mut requests) = service_of(zones());
    let task = asking(&service);
    let request = requests.recv().await.unwrap();
    let doubt = request.reply.commit(request.deadline, command("a"));
    drop(doubt.expect("the client waits"));
    request.reply.send(reply_of(Rcode::NOERROR));
    assert_eq!(task.await.unwrap(), Some(octets(&query, Rcode::NOERROR)));

    let task = asking(&service);
    let request = requests.recv().await.unwrap();
    // The clock stands at the deadline before the query woke.
    tokio::time::advance(request.deadline - tokio::time::Instant::now()).await;
    assert!(
        request
            .reply
            .commit(request.deadline, command("a"))
            .is_none()
    );
    assert_eq!(task.await.unwrap(), Some(octets(&query, Rcode::SERVFAIL)));
    assert!(!queue.in_doubt(&zone));

    let task = asking(&service);
    let request = requests.recv().await.unwrap();
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
    let later = request.deadline;
    assert!(
        request.reply.commit(later, command("a")).is_none(),
        "the query is gone"
    );
}

/// The wait of the query ends while a commit runs, after the commit looked at the deadline. The query
/// waits for the commit, and then says nothing. Break: the commit gives up the lock in between, so
/// the query says SERVFAIL for an update that can land.
#[test]
fn the_end_of_the_wait_never_splits_a_commit() {
    let queue = UpdateQueue::default();
    let update = Update::parse(&inside("example.test")).unwrap().into_owned();
    let later = tokio::time::Instant::now() + Duration::from_secs(60);
    let (request, answer) = queue
        .request(
            id("example-test"),
            update,
            stream(NAMED.parse().unwrap()),
            Transport::Tcp,
            later,
        )
        .unwrap();
    let waiting = Waiting {
        answer,
        shared: Arc::clone(&request.reply.shared),
        finished: false,
    };
    let (open, opened) = std::sync::mpsc::channel();
    let (end, ended) = std::sync::mpsc::channel();
    let query = std::thread::spawn(move || {
        opened.recv().unwrap();
        let asked = waiting.finish(None);
        let _ = end.send(());
        asked
    });
    // The query cannot end here, so the wait for it runs out. With the break it ends at once.
    gate::set(move || {
        open.send(()).unwrap();
        let split = ended.recv_timeout(Duration::from_millis(500));
        assert!(split.is_err(), "the query ended in the middle of a commit");
    });
    let doubt = request.reply.commit(later, command("a"));
    assert!(doubt.is_some());
    assert_eq!(query.join().unwrap().answer, UpdateAnswer::not_known());
}

/// A committed update that the applier drops, as a panic of it does, gets no answer.
#[tokio::test(start_paused = true)]
async fn a_committed_update_that_is_dropped_gets_no_answer() {
    let (service, queue, mut requests) = service_of(zones());
    let task = asking(&service);
    let request = requests.recv().await.unwrap();
    drop(request.reply.commit(request.deadline, command("a")));
    assert!(!queue.in_doubt(&id("example-test")));
    drop(request);
    assert_eq!(task.await.unwrap(), None);
}

/// The choice goes with the answer. An update whose own answer was picked in the doubt is not sent
/// once the doubt ended, and one that was picked before the doubt began goes out. Break:
/// `update_written` asks for the doubt again.
#[tokio::test(start_paused = true)]
async fn the_choice_is_made_at_the_pick() {
    let (service, queue, _requests) = service_of(zones());
    let query = inside("example.test");
    let zone = id("example-test");
    let ctx = context(NAMED, Transport::Tcp);
    let policy = service.inner.policy.load_full();
    let updates = service.inner.updates.as_ref().unwrap();
    let write = |verdict| {
        let read = Some(Update::parse(&query).unwrap());
        let mut out = Vec::new();
        let done = (verdict, false, Logged::NotAsked, false);
        let _ = service.update_written(&query, &read, done, &ctx, &policy, &mut out);
        out
    };
    let doubt = queue.doubt(&zone, command("a"));
    let in_doubt = updates.picked(&zone, Verdict::Stopped);
    drop(doubt);
    let before = updates.picked(&zone, Verdict::Stopped);
    let _doubt = queue.doubt(&zone, command("b"));
    assert!(write(in_doubt).is_empty(), "the doubt ended since");
    assert_eq!(write(before), octets(&query, Rcode::SERVFAIL));
}

/// A zone stays in doubt until its last owner leaves, whatever the order, and one command that owns
/// it twice leaves twice. Another zone is not in doubt. Break: one flag for each zone.
#[test]
fn a_doubt_ends_with_its_last_owner() {
    let queue = UpdateQueue::default();
    let zone = id("example-test");
    let start = queue.doubt(&zone, DoubtOwner::Start);
    let first = queue.doubt(&zone, command("a"));
    let again = queue.doubt(&zone, command("a"));
    assert!(!queue.in_doubt(&id("two-test")));
    for owner in [first, start] {
        drop(owner);
        assert!(queue.in_doubt(&zone));
    }
    drop(again);
    assert!(!queue.in_doubt(&zone));
    assert!(
        held_queues(&queue.queues).doubts.is_empty(),
        "no entry stays"
    );
}

/// An update with no answer is one row with SERVFAIL, and counts once as `unknown`, at each moment. A
/// committed update counts as its query picks silence, while the applier still holds it, and what the
/// applier gives it after that counts nothing and writes no row. Breaks: the count stays with the
/// applier, or both count.
#[test]
fn an_update_with_no_answer_is_a_row_and_counts_once() {
    let tally = crate::tests::browsing::Tally::default();
    let counts = || {
        ["unknown", "applied", "failed", "refused"]
            .map(|result| tally.of(crate::telemetry::UPDATES, Some(("result", result))))
    };
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .unwrap();
    let dir = tempfile::tempdir().unwrap();
    metrics::with_local_recorder(&tally, || {
        runtime.block_on(async {
            let mut unknown = 0;
            for own in Own::ALL {
                let doubts = [("example-test", DoubtOwner::Start)];
                let _ = heard_at(own, &doubts, NAMED, Transport::Tcp).await;
                unknown += 1;
                assert_eq!(counts(), [unknown, 0, 0, 0], "{own:?}");
            }
            let settings = crate::Settings {
                zones: zones(),
                ..crate::Settings::default()
            };
            let (telemetry, service, mut requests) = logged(dir.path(), settings);
            // Past its deadline: one that lands, one that is proven absent, and one that is dropped.
            for late in [
                Some(reply_of(Rcode::NOERROR)),
                Some(UpdateAnswer::failed()),
                None,
            ] {
                let task = asking(&service);
                let request = requests.recv().await.unwrap();
                let doubt = request.reply.commit(request.deadline, command("a"));
                assert_eq!(task.await.unwrap(), None);
                unknown += 1;
                assert_eq!(counts(), [unknown, 0, 0, 0], "before {late:?}");
                match late {
                    Some(answer) => request.reply.send(answer),
                    None => drop(request),
                }
                drop(doubt);
                assert_eq!(counts(), [unknown, 0, 0, 0], "after {late:?}");
            }
            // The query goes, and then the applier drops the committed update.
            let task = asking(&service);
            let request = requests.recv().await.unwrap();
            let doubt = request.reply.commit(request.deadline, command("a"));
            task.abort();
            assert!(task.await.unwrap_err().is_cancelled());
            drop(request);
            drop(doubt);
            unknown += 1;
            assert_eq!(counts(), [unknown, 0, 0, 0]);
            applied(&service, &mut requests, SENTINEL).await;
            assert_eq!(counts(), [unknown, 1, 0, 0]);
            let (_, codes) = rows_to_sentinel(&telemetry.store);
            let mut want = vec![Rcode::SERVFAIL.value(); 4];
            want.push(SENTINEL.value());
            assert_eq!(codes, want);
        });
    });
}
