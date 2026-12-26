//! NOTIFY in the refresh task: one more try for a NOTIFY during a try, however many come, the
//! sender first, a slot with no check, a slot that waits for a read, the drain before each start,
//! the merge of the sender, the bucket and its window, the sleep, the order of the zones that
//! wait, the drops, the end of the wake, and a stale end of a try.
//!
//! The tests through the task send each NOTIFY through a `pipeline::DnsService` over the revision
//! in force, as a primary sends it over UDP, so the pipeline makes each slot. The tests in memory
//! do the same over zones that they build.

use std::net::{Ipv4Addr, SocketAddr};

use config::Payload;
use dns_proto::{IpNet, Message, Rcode, RecordType};
use pipeline::{DnsService, Notifies, PeerAddress, QueryContext, Relays, Response};
use tadoru_core::{RateLimits, Revision, Transport};
use zone::copy::CopyTransferKind;

use super::super::attempt::Tried;
use super::super::notified::{Bucket, Held, Noted, WINDOW, sender_first};
use super::super::{AT_ONCE, Definition, Failed, Flight, Followed, Job, NOTIFY_CHECKS, Now, Task};
use super::*;

/// The settings of a service over `zones` that answers every client, with no rate limit.
pub(super) fn settings_of(zones: Arc<zone::Zones>) -> pipeline::Settings {
    pipeline::Settings {
        zones,
        zone_query_from: vec![
            IpNet::parse("0.0.0.0/0").unwrap(),
            IpNet::parse("::/0").unwrap(),
        ],
        rates: RateLimits::off(),
        ..pipeline::Settings::default()
    }
}

/// A service of the policy of `revision` over `zones`, which commits each NOTIFY into
/// `notifies`.
pub(super) fn service_over(
    notifies: &Notifies,
    zones: Arc<zone::Zones>,
    revision: u64,
) -> DnsService {
    let service = DnsService::new().with_notifies(notifies.clone());
    service.reload(Revision::new(revision), settings_of(zones));
    service
}

/// A NOTIFY of `apex` from `from` over UDP through `service`, with the SOA of `hint` where it has
/// one. Whether it got NOERROR.
async fn notify_through(
    service: &DnsService,
    apex: &str,
    from: SocketAddr,
    hint: Option<u32>,
) -> bool {
    let name = primary::name(apex);
    let soa = hint.map(|serial| primary::soa(&name, serial, (3600, 600, 7200)));
    let request = dns_proto::notify::Notify::new(0x4e51, &name, soa.as_ref(), 0);
    let ctx = QueryContext::new(
        PeerAddress::new(from).unwrap(),
        SocketAddr::from(([127, 0, 0, 1], 53)),
        Transport::Udp,
        1232,
        Relays::PLAIN,
    );
    let mut out = Vec::new();
    let response = service.handle(request.wire(), ctx, &mut out).await;
    matches!(response, Response::Answered)
        && Message::parse(&out).is_ok_and(|reply| reply.rcode() == Rcode::NOERROR)
}

/// The host of `primary`, from another port, as a primary sends a NOTIFY.
pub(super) fn from_host(primary: &Primary) -> SocketAddr {
    SocketAddr::new(primary.address.ip(), 40_000)
}

impl Running {
    /// A service over the revision in force, whose NOTIFY go to the slots of the task.
    fn service(&self) -> DnsService {
        let notifies = self
            .notifies
            .lock()
            .unwrap()
            .clone()
            .expect("the test holds the slots");
        let snapshot = self.live.snapshot();
        service_over(
            &notifies,
            Arc::clone(&snapshot.zones),
            snapshot.revision.value(),
        )
    }

    /// A NOTIFY of `apex` from `from` with `hint`, through the revision in force. Whether it got
    /// NOERROR.
    pub(super) async fn notify(&self, apex: &str, from: SocketAddr, hint: Option<u32>) -> bool {
        notify_through(&self.service(), apex, from, hint).await
    }
}

/// A zone of `copy.test` from one primary whose first AXFR waits at its gate, with a refresh of
/// an hour. Gives the gate, which lets the transfer go when it drops.
async fn held_first_try() -> (Primary, Running, tokio::sync::OwnedSemaphorePermit) {
    let primary = Primary::new(&[(
        "copy.test",
        Served {
            timers: (3600, 600, 7200),
            ..Served::at(10)
        },
    )])
    .await;
    let gate = Arc::clone(&primary.gate)
        .acquire_many_owned(primary::GATE)
        .await
        .unwrap();
    let running = started(&[("copy.test", meta("copy.test", &[primary.address], ""))]);
    running
        .until("the first transfer", Duration::from_secs(10), |_| {
            primary.open.load(Ordering::SeqCst) == 1
        })
        .await;
    (primary, running, gate)
}

/// A NOTIFY during a try leads to one more try after it. The first AXFR waits at the gate, and a
/// NOTIFY with no hint comes. When the load ends, a check follows at once, long before the refresh
/// of an hour, and no third try comes. Break: a slot of a zone whose try runs is dropped, so the
/// second try waits for the refresh.
#[tokio::test(start_paused = true)]
async fn a_notify_during_a_try_leads_to_one_more_try() {
    let (primary, running, gate) = held_first_try().await;
    assert!(running.notify("copy.test", from_host(&primary), None).await);
    assert!(running.tried("copy.test").running);
    drop(gate);
    running.tries_end(2, Duration::from_secs(60)).await;
    let (outcome, transfer, _, _) = running.last("copy.test");
    assert_eq!(
        (outcome, transfer),
        (CopyOutcome::Current, CopyTransferKind::None)
    );
    tokio::time::sleep(Duration::from_secs(1800)).await;
    assert_eq!(running.ended(), 2, "one more try, and no third");
    assert_eq!(
        primary.asked_of("copy.test"),
        vec![
            ("udp", RecordType::SOA),
            ("tcp", RecordType::AXFR),
            ("udp", RecordType::SOA)
        ]
    );
}

/// 1,000 NOTIFY while a try runs lead to one more try. Half of them carry a hint that differs
/// from what the zone holds, and every one gets NOERROR. When the load ends, one check follows,
/// and the primary hears one SOA query after its AXFR. Break: the start of a try leaves the check
/// of the NOTIFY in place, so the tries go on.
#[tokio::test(start_paused = true)]
async fn a_thousand_notify_during_a_try_lead_to_one_more_try() {
    let (primary, running, gate) = held_first_try().await;
    let service = running.service();
    for at in 0..1000u32 {
        let hint = (at % 2 == 0).then_some(11 + at);
        assert!(
            notify_through(&service, "copy.test", from_host(&primary), hint).await,
            "NOTIFY {at}"
        );
    }
    drop(gate);
    running.tries_end(2, Duration::from_secs(60)).await;
    tokio::time::sleep(Duration::from_secs(1800)).await;
    assert_eq!(running.ended(), 2, "one more try for the 1,000");
    assert_eq!(
        primary.asked_of("copy.test"),
        vec![
            ("udp", RecordType::SOA),
            ("tcp", RecordType::AXFR),
            ("udp", RecordType::SOA)
        ]
    );
}

/// The sender goes first. Primary A is on 127.0.0.1 and B on 127.0.0.2, in that order, and both
/// serve serial 10. The copy loads from A. A NOTIFY from B starts a try that asks B for the SOA,
/// and A hears nothing. Control: a NOTIFY from 127.0.0.3, inside `notify_from` and no primary,
/// asks A first. Break: the try ignores the sender, so A goes first.
#[tokio::test(start_paused = true)]
async fn the_sender_goes_first() {
    let served = || Served {
        timers: (3600, 600, 7200),
        ..Served::at(10)
    };
    let first = Primary::new(&[("copy.test", served())]).await;
    let second = Primary::at(Ipv4Addr::new(127, 0, 0, 2), &[("copy.test", served())]).await;
    let text = meta(
        "copy.test",
        &[first.address, second.address],
        "notify_from = [\"127.0.0.3\"]\n",
    );
    let running = started(&[("copy.test", text)]);
    running.tries_end(1, Duration::from_secs(60)).await;
    let soa_and_axfr = vec![("udp", RecordType::SOA), ("tcp", RecordType::AXFR)];
    assert_eq!(first.asked_of("copy.test"), soa_and_axfr);
    assert!(second.asked_of("copy.test").is_empty());

    assert!(running.notify("copy.test", from_host(&second), None).await);
    running.tries_end(2, Duration::from_secs(60)).await;
    let (outcome, _, detail, _) = running.last("copy.test");
    assert_eq!(outcome, CopyOutcome::Current);
    assert!(detail.starts_with(&second.address.to_string()), "{detail}");
    assert_eq!(second.asked_of("copy.test"), vec![("udp", RecordType::SOA)]);
    assert_eq!(first.asked_of("copy.test").len(), 2, "A hears nothing");

    let inside = SocketAddr::from(([127, 0, 0, 3], 40_000));
    assert!(running.notify("copy.test", inside, None).await);
    running.tries_end(3, Duration::from_secs(60)).await;
    assert!(
        running
            .last("copy.test")
            .2
            .starts_with(&first.address.to_string())
    );
    assert_eq!(first.asked_of("copy.test").len(), 3);
    assert_eq!(second.asked_of("copy.test").len(), 1);
}

/// A NOTIFY that sets no check starts nothing. Its hint is the serial that the zone holds, so it
/// gets NOERROR and wakes the task, and no try starts before the refresh. Control: a hint that
/// differs starts a try at once. Break: the task starts a try of each zone at each wake.
#[tokio::test(start_paused = true)]
async fn a_notify_that_sets_no_check_starts_nothing() {
    let (primary, running) = one((3600, 600, 7200)).await;
    running.tries_end(1, Duration::from_secs(60)).await;
    assert!(
        running
            .notify("copy.test", from_host(&primary), Some(10))
            .await
    );
    tokio::time::sleep(Duration::from_secs(600)).await;
    assert_eq!(running.ended(), 1, "an equal hint starts nothing");
    assert!(
        running
            .notify("copy.test", from_host(&primary), Some(11))
            .await
    );
    running.tries_end(2, Duration::from_secs(60)).await;
}

/// A NOTIFY that the task cannot judge waits for the read. A start finds a fresh copy on the disk
/// while the reads of the revision fail, and an accepted NOTIFY comes. When the reads work, a try
/// starts at once, long before the refresh. Then a later revision of the same generation, which
/// changes the bounds alone, does not read, and a NOTIFY of it comes. When the read works, a try
/// starts again. Break: a slot that the task cannot judge is dropped, so neither try comes before
/// the refresh.
#[tokio::test(start_paused = true)]
async fn a_notify_while_the_reads_fail_waits_for_the_read() {
    // The start judges the deadline of a copy by the clock of the system, so the copy lasts about
    // 31 years and still serves after the restart.
    let primary = Primary::new(&[(
        "copy.test",
        Served {
            timers: (3600, 600, 1_000_000_000),
            ..Served::at(10)
        },
    )])
    .await;
    let text = meta("copy.test", &[primary.address], "zonemd = \"off\"\n");
    let running = started(&[("copy.test", text)]);
    running.tries_end(1, Duration::from_secs(60)).await;
    let running = running
        .restarted_with(|hooks, _| hooks.fail_reads_from.store(1, Ordering::SeqCst))
        .await;
    running
        .until("a read that fails", Duration::from_secs(10), |running| {
            running.shared.hooks.reads.load(Ordering::SeqCst) >= 1
        })
        .await;
    assert_eq!(running.served("copy.test"), (Some(10), None));
    assert!(running.notify("copy.test", from_host(&primary), None).await);
    running
        .shared
        .hooks
        .fail_reads_from
        .store(0, Ordering::SeqCst);
    running.tries_end(1, Duration::from_secs(120)).await;
    assert_eq!(running.last("copy.test").0, CopyOutcome::Current);

    let reads = running.shared.hooks.reads.load(Ordering::SeqCst);
    running
        .shared
        .hooks
        .fail_reads_from
        .store(reads + 1, Ordering::SeqCst);
    running.revise(
        "bounds",
        Payload::ReplaceFile {
            path: meta_path("copy.test"),
            content: meta(
                "copy.test",
                &[primary.address],
                "zonemd = \"off\"\nmax_refresh = 7200\n",
            ),
        },
    );
    running
        .until(
            "a read of the revision that fails",
            Duration::from_secs(10),
            |running| running.shared.hooks.reads.load(Ordering::SeqCst) > reads,
        )
        .await;
    assert!(running.notify("copy.test", from_host(&primary), None).await);
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(running.ended(), 1, "nothing starts before the read");
    running
        .shared
        .hooks
        .fail_reads_from
        .store(0, Ordering::SeqCst);
    running.tries_end(2, Duration::from_secs(120)).await;
    assert_eq!(running.last("copy.test").0, CopyOutcome::Current);
}

/// The task runs on after every sender of the wake is gone: it does not spin, and an ask still
/// starts a try. Breaks: the arm of the wake stays after its end, so the loop turns without a
/// pause; the task ends at the end of the wake, so the ask gets no answer.
#[tokio::test(start_paused = true)]
async fn the_task_runs_on_after_the_wake_is_gone() {
    let (_primary, running) = one((3600, 600, 7200)).await;
    running.tries_end(1, Duration::from_secs(60)).await;
    // Past the floor of an ask, before the end of the wake: a loop that spins holds the paused
    // clock, so no sleep ends after it.
    tokio::time::sleep(Duration::from_secs(61)).await;
    drop(running.notifies.lock().unwrap().take());
    let turns = running.shared.hooks.turns.load(Ordering::SeqCst);
    for _ in 0..200 {
        tokio::task::yield_now().await;
        std::thread::sleep(Duration::from_millis(1));
    }
    let more = running.shared.hooks.turns.load(Ordering::SeqCst) - turns;
    assert!(more < 10, "{more} turns with nothing to do");
    let (reply, answer) = tokio::sync::oneshot::channel();
    let reply = std::sync::Mutex::new(Some(reply));
    running
        .asks
        .send(zone::RefreshAsk {
            zone: zone_id("copy.test"),
            full: false,
            root: None,
            apex: None,
            reply: Box::new(move |asked| {
                reply
                    .lock()
                    .unwrap()
                    .take()
                    .is_some_and(|reply| reply.send(asked).is_ok())
            }),
        })
        .await
        .unwrap();
    assert!(matches!(
        answer.await.expect("the task answers"),
        zone::RefreshAsked::Started { .. }
    ));
    running.tries_end(2, Duration::from_secs(60)).await;
}

// The tests in memory.

/// The primary `last` of 192.0.2.0/24, port 53.
fn host(last: u8) -> SocketAddr {
    SocketAddr::from(([192, 0, 2, last], 53))
}

/// The NOTIFY of a primary comes from another port.
fn sent_from(primary: SocketAddr) -> SocketAddr {
    SocketAddr::new(primary.ip(), 40_000)
}

/// A task in memory that follows secondaries, and a service over them whose NOTIFY go to its
/// slots.
struct Memory {
    task: Task,
    shared: Arc<Shared>,
    notifies: Notifies,
    zones: Arc<zone::Zones>,
    revision: u64,
    wall: SystemTime,
    start: tokio::time::Instant,
}

/// The zone `apex` from `primaries`, as the pipeline holds a secondary with no copy.
fn secondary_zone(apex: &str, primaries: &[SocketAddr]) -> zone::Zone {
    let notifiers = zone::Notifiers::new(primaries.to_vec(), None).unwrap();
    zone::Zone::unloaded(zone_id(apex), primary::name(apex))
        .with_overrides(zone::Overrides::default().with_notifiers(Some(notifiers)))
}

/// The definition of `apex` from `primaries`.
pub(super) fn definition_of(apex: &str, primaries: &[SocketAddr]) -> Definition {
    Definition {
        apex: primary::name(apex),
        primaries: primaries.to_vec(),
        bounds: zone::copy::CopyBounds::DEFAULT,
        zonemd: settings::zones::ZonemdPolicy::Off,
        catalog: false,
        key: None,
        channel: settings::zones::PrimaryChannel::Plain,
    }
}

/// A task in memory at revision 1 with a client, which follows each of `apexes` from `primaries`,
/// each of generation 1, which failed now and waits an hour for its retry.
fn memory(apexes: &[&str], primaries: &[SocketAddr]) -> Memory {
    let wall = SystemTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000);
    let (notifies, wake) = Notifies::new();
    let mut task = Task {
        client: Some((1, resolver::UpstreamClient::new())),
        revision: Some(1),
        wake: Some(wake),
        ..Task::default()
    };
    for (count, apex) in apexes.iter().enumerate() {
        let incarnation = u64::try_from(count).unwrap() + 1;
        let definition = definition_of(apex, primaries);
        let mut followed = Followed::first(incarnation, definition, None, None, (wall, false));
        followed.again = false;
        followed.generation = 1;
        followed.failed = Some(Failed {
            at: wall,
            wait: Duration::from_secs(3600),
        });
        task.followed.insert(zone_id(apex), followed);
    }
    let zones = apexes
        .iter()
        .map(|apex| secondary_zone(apex, primaries))
        .collect();
    Memory {
        task,
        shared: Arc::new(Shared {
            parents: None,
            manager: std::sync::Weak::new(),
            state_root: PathBuf::new(),
            places: Places::default(),
            wall: Wall::default(),
            incarnations: std::sync::Mutex::default(),
            stop: super::super::Stop::default(),
            hooks: Hooks::default(),
        }),
        notifies,
        zones: Arc::new(zone::Zones::new(zones, zone::Served::Upstream).unwrap()),
        revision: 1,
        wall,
        start: tokio::time::Instant::now(),
    }
}

impl Memory {
    fn now(&self) -> Now {
        let instant = tokio::time::Instant::now();
        Now {
            wall: self.wall + (instant - self.start),
            instant,
        }
    }

    /// A NOTIFY of `apex` from the host of `primary`, with no hint, through the policy of this
    /// revision. It waits in the slots until a drain.
    async fn notify(&self, apex: &str, primary: SocketAddr) {
        let service = service_over(&self.notifies, Arc::clone(&self.zones), self.revision);
        assert!(notify_through(&service, apex, sent_from(primary), None).await);
    }

    /// A revision `revision` that gives each zone the primaries `primaries`, in the pipeline and
    /// in the task, within the same generation.
    fn revise(&mut self, revision: u64, primaries: &[SocketAddr]) {
        self.pipeline_at(revision, primaries);
        self.follow(revision, primaries);
    }

    /// The pipeline at the revision `revision`, where each zone has the primaries `primaries`,
    /// while the task follows the revision before.
    fn pipeline_at(&mut self, revision: u64, primaries: &[SocketAddr]) {
        let zones = self
            .task
            .followed
            .values()
            .map(|followed| {
                let apex = followed.definition.apex.to_string();
                secondary_zone(apex.trim_end_matches('.'), primaries)
            })
            .collect();
        self.zones = Arc::new(zone::Zones::new(zones, zone::Served::Upstream).unwrap());
        self.revision = revision;
    }

    /// The task follows the revision `revision`, where each zone has the primaries `primaries`,
    /// as a read of it that works.
    fn follow(&mut self, revision: u64, primaries: &[SocketAddr]) {
        for followed in self.task.followed.values_mut() {
            followed.definition.primaries = primaries.to_vec();
        }
        self.task.revision = Some(revision);
    }

    /// A turn: the drain, then the starts.
    fn turn(&mut self) {
        let now = self.now();
        self.task.starts(&self.shared, now);
    }

    /// The end of every try in flight, as their joins take them out.
    fn free_all(&mut self) {
        self.task
            .flights
            .retain(|_, flight| !matches!(flight, Flight::Try(..)));
    }

    /// The zones and first primaries of the tries that started, from `from` on.
    fn firsts_since(&self, from: usize) -> Vec<(ZoneId, Option<SocketAddr>)> {
        self.task.firsts[from..].to_vec()
    }

    fn notified(&self, apex: &str) -> Option<super::super::notified::Notify> {
        self.task.followed[&zone_id(apex)].notified
    }

    /// Wake no zone by its timer: each waits for a retry of an hour from now.
    fn not_due(&mut self, apex: &str) {
        let wall = self.now().wall;
        let followed = self.task.followed.get_mut(&zone_id(apex)).unwrap();
        followed.failed = Some(Failed {
            at: wall,
            wait: Duration::from_secs(3600),
        });
    }

    /// Make `apex` due by its timer now: it holds no copy and has not failed.
    fn due_now(&mut self, apex: &str) {
        self.task.followed.get_mut(&zone_id(apex)).unwrap().failed = None;
    }
}

/// A try that never ends, of the zone `apex` at `incarnation`, in a place of `task`.
fn hold(task: &mut Task, apex: &str, incarnation: u64) -> tokio::task::Id {
    let handle = task.jobs.spawn(std::future::pending::<Job>());
    task.flights
        .insert(handle.id(), Flight::Try(zone_id(apex), incarnation));
    handle.id()
}

/// A slot of `apex` with a check from `sender` at `revision`.
fn noted(apex: &str, revision: u64, sender: Option<SocketAddr>) -> Noted {
    Noted {
        zone: zone_id(apex),
        apex: primary::name(apex),
        revision,
        check: true,
        senders: sender.into_iter().collect(),
    }
}

/// A slot with no check starts nothing, and one with a check starts a try. The pipeline makes no
/// such slot today, so the test hands it to the task as the task reads each slot. Break: a slot
/// that counts whatever its check.
#[tokio::test(start_paused = true)]
async fn a_slot_with_no_check_starts_nothing() {
    let mut memory = memory(&["a.test"], &[host(1)]);
    memory.task.noted(Noted {
        check: false,
        ..noted("a.test", 1, Some(host(1)))
    });
    assert_eq!(memory.notified("a.test"), None);
    memory.turn();
    assert!(memory.task.firsts.is_empty());
    memory.task.noted(noted("a.test", 1, Some(host(1))));
    memory.turn();
    assert_eq!(memory.task.firsts, vec![(zone_id("a.test"), Some(host(1)))]);
}

/// A wake that loses the `select!` to an ask loses nothing: the arm of the ask takes the slots
/// first. A slot from B waits, and an ask comes. The try of the ask asks B first, and no other try
/// is due after it. Break: the arm of the ask takes no slot, so A goes first, and one more try is
/// due.
#[tokio::test(start_paused = true)]
async fn a_pending_wake_that_loses_to_an_ask_rides_its_try() {
    let (a, b) = (host(1), host(2));
    let mut memory = memory(&["a.test"], &[a, b]);
    memory.notify("a.test", b).await;
    let answer = Arc::new(std::sync::Mutex::new(None));
    let kept = Arc::clone(&answer);
    let ask = zone::RefreshAsk {
        zone: zone_id("a.test"),
        full: false,
        root: None,
        apex: None,
        reply: Box::new(move |asked| {
            *kept.lock().unwrap() = Some(asked);
            true
        }),
    };
    let now = memory.now();
    memory.task.ask(&memory.shared, ask, now, 1);
    assert!(matches!(
        *answer.lock().unwrap(),
        Some(zone::RefreshAsked::Started { .. })
    ));
    assert_eq!(memory.task.firsts, vec![(zone_id("a.test"), Some(b))]);
    assert_eq!(memory.notified("a.test"), None);
    memory.free_all();
    memory.turn();
    assert_eq!(memory.task.firsts.len(), 1, "no try is due after it");
}

/// A wake that loses the `select!` to a timer, or to the end of a job, loses nothing: the turn
/// takes the slots first. A zone that its timer makes due, with a slot from B, starts once with B
/// first. A zone whose try runs, with a slot from B, starts after the end of that try, with B
/// first. Break: only the arm of the wake takes the slots, so A goes first.
#[tokio::test(start_paused = true)]
async fn a_pending_wake_that_loses_to_a_timer_or_a_job_end_rides_its_try() {
    let (a, b) = (host(1), host(2));
    let mut memory = memory(&["a.test", "b.test"], &[a, b]);
    memory.due_now("a.test");
    memory.notify("a.test", b).await;
    memory.turn();
    assert_eq!(memory.task.firsts, vec![(zone_id("a.test"), Some(b))]);
    assert_eq!(memory.notified("a.test"), None);

    let held = hold(&mut memory.task, "b.test", 2);
    memory.notify("b.test", b).await;
    memory.turn();
    assert_eq!(memory.task.firsts.len(), 1, "b.test runs");
    memory.task.flights.remove(&held);
    memory.turn();
    assert_eq!(memory.firsts_since(1), vec![(zone_id("b.test"), Some(b))]);
}

/// The take is the cutoff. A NOTIFY from A waits. The turn takes it, and a NOTIFY from B commits
/// between that take and the start. The try asks A first, and the NOTIFY from B waits in the slots
/// for the next try, which asks B first. No third try comes. Break: the start takes the slots
/// again, so the NOTIFY from B rides the first try, and no try follows it.
#[tokio::test(start_paused = true)]
async fn a_slot_after_the_take_leads_to_the_next_try() {
    let (a, b) = (host(1), host(2));
    let mut memory = memory(&["a.test"], &[a, b]);
    memory.notify("a.test", a).await;
    let service = service_over(&memory.notifies, Arc::clone(&memory.zones), memory.revision);
    memory.task.between = Some(Box::new(move || {
        let sent = std::pin::pin!(notify_through(&service, "a.test", sent_from(b), None));
        let mut context = std::task::Context::from_waker(std::task::Waker::noop());
        assert!(
            matches!(sent.poll(&mut context), std::task::Poll::Ready(true)),
            "the NOTIFY commits at once"
        );
    }));
    memory.turn();
    assert!(memory.task.between.is_none(), "the NOTIFY came between");
    assert_eq!(memory.task.firsts, vec![(zone_id("a.test"), Some(a))]);
    assert_eq!(memory.notified("a.test"), None, "B waits in the slots");
    memory.free_all();
    memory.turn();
    assert_eq!(memory.firsts_since(1), vec![(zone_id("a.test"), Some(b))]);
    memory.free_all();
    memory.turn();
    assert_eq!(memory.task.firsts.len(), 2, "and one alone");
}

/// A sender that waits in `Held` and leaves the primaries gives way to a later one. The task
/// follows revision 1 while the reads of later revisions fail. A slot of revision 2 from A waits.
/// Revision 3 sets the primaries to [C, B], and a slot of it from B waits too. When the read of
/// revision 3 works, the try asks B first, not C. The same holds across a leave and a return at
/// the same apex, where revision 3 is a new generation. Break: the entry keeps its first sender
/// alone, so the filter drops A and C goes first.
#[tokio::test(start_paused = true)]
async fn a_held_sender_that_left_the_primaries_gives_way() {
    let (a, b, c) = (host(1), host(2), host(3));
    for generation in [1, 3] {
        let mut memory = memory(&["a.test"], &[a, b]);
        memory.pipeline_at(2, &[a, b]);
        memory.notify("a.test", a).await;
        memory.turn();
        memory.pipeline_at(3, &[c, b]);
        memory.notify("a.test", b).await;
        memory.turn();
        assert!(memory.task.firsts.is_empty(), "both wait for the read");
        assert_eq!(
            memory
                .task
                .held
                .entry(&zone_id("a.test"))
                .map(|(_, _, senders)| senders),
            Some(vec![a, b])
        );
        memory.follow(3, &[c, b]);
        memory
            .task
            .followed
            .get_mut(&zone_id("a.test"))
            .unwrap()
            .generation = generation;
        memory.turn();
        assert_eq!(
            memory.task.firsts,
            vec![(zone_id("a.test"), Some(b))],
            "generation {generation}"
        );
    }
}

/// A slot that waited goes before a fresh one. A slot of revision 2 from A waits for the read.
/// Before the read works, a slot of revision 2 from B commits. Both are primaries. The turn after
/// the read applies the slot that waited first, so the try asks A first. Break: the fresh slots
/// first, so B goes first.
#[tokio::test(start_paused = true)]
async fn a_held_slot_goes_before_a_fresh_one() {
    let (a, b) = (host(1), host(2));
    let mut memory = memory(&["a.test"], &[a, b]);
    memory.pipeline_at(2, &[a, b]);
    memory.notify("a.test", a).await;
    memory.turn();
    assert!(memory.task.firsts.is_empty());
    memory.notify("a.test", b).await;
    memory.follow(2, &[a, b]);
    memory.turn();
    assert_eq!(memory.task.firsts, vec![(zone_id("a.test"), Some(a))]);
}

/// The slots that wait apply in the order they came, not in the order of their zones. `z.test` is
/// held in one turn and `a.test` in a later turn, both of revision 2 while the task follows 1.
/// When the task follows 2, `z.test` takes the lower order, and with one place left in the
/// bucket, it starts and `a.test` waits. Break: no sort of the slots that wait, so `a.test` goes
/// first by its id.
#[tokio::test(start_paused = true)]
async fn the_held_slots_apply_in_the_order_they_came() {
    let mut memory = memory(&["a.test", "z.test"], &[host(1)]);
    memory.pipeline_at(2, &[host(1)]);
    memory.notify("z.test", host(1)).await;
    memory.turn();
    memory.notify("a.test", host(1)).await;
    memory.turn();
    assert!(memory.task.firsts.is_empty(), "both wait for the read");
    memory.follow(2, &[host(1)]);
    memory.task.drain();
    let order = |memory: &Memory, apex: &str| memory.notified(apex).map(|notify| notify.order);
    let (z, a) = (
        order(&memory, "z.test").unwrap(),
        order(&memory, "a.test").unwrap(),
    );
    assert!(z < a, "z.test {z}, a.test {a}");
    let now = tokio::time::Instant::now();
    for _ in 1..NOTIFY_CHECKS {
        assert!(memory.task.bucket.take(now));
    }
    memory.turn();
    assert_eq!(memory.task.firsts, vec![(zone_id("z.test"), Some(host(1)))]);
}

/// `Held` alone. Two slots of one zone and apex keep the newer revision and each sender once, in
/// the order they came, at most as many as a zone has primaries. A slot of another apex and a
/// newer revision replaces the entry, and one of another apex and an older revision goes. With
/// `MAX_SLOTS` zones waiting, a newer slot takes the place of the zone of the oldest revision, and
/// a slot older than every one goes. Breaks: no bound, so `MAX_SLOTS` plus one wait; the test of
/// the oldest inverted, so the newer slot goes.
#[test]
fn the_held_slots_merge_and_keep_their_bound() {
    let (a, b, c) = (host(1), host(2), host(3));
    let mut held = Held::default();
    let at = |apex: &str, revision: u64, senders: &[SocketAddr]| Noted {
        senders: senders.to_vec(),
        ..noted(apex, revision, None)
    };
    held.keep(at("a.test", 3, &[a]));
    held.keep(at("a.test", 2, &[b]));
    held.keep(at("a.test", 4, &[a]));
    let id = zone_id("a.test");
    assert_eq!(
        held.entry(&id),
        Some((String::from("a.test."), 4, vec![a, b]))
    );
    let many: Vec<SocketAddr> = (10..30).map(host).collect();
    held.keep(at("a.test", 4, &many));
    let kept = held.entry(&id).unwrap().2;
    assert_eq!(kept.len(), settings::Server::MAX_DESTINATIONS);
    assert_eq!(kept[..2], [a, b]);
    held.keep(Noted {
        apex: primary::name("other.test"),
        ..at("a.test", 5, &[c])
    });
    assert_eq!(
        held.entry(&id),
        Some((String::from("other.test."), 5, vec![c]))
    );
    held.keep(at("a.test", 4, &[b]));
    assert_eq!(
        held.entry(&id),
        Some((String::from("other.test."), 5, vec![c]))
    );

    let mut held = Held::default();
    for count in 0..pipeline::MAX_SLOTS {
        let revision = 10 + u64::try_from(count).unwrap();
        held.keep(at(&format!("z{count}.test"), revision, &[a]));
    }
    assert_eq!(held.len(), pipeline::MAX_SLOTS);
    held.keep(at("new.test", 100_000, &[a]));
    assert_eq!(held.len(), pipeline::MAX_SLOTS);
    assert!(held.entry(&zone_id("z0.test")).is_none(), "the oldest goes");
    assert!(held.entry(&zone_id("new.test")).is_some());
    held.keep(at("old.test", 1, &[a]));
    assert_eq!(held.len(), pipeline::MAX_SLOTS);
    assert!(
        held.entry(&zone_id("old.test")).is_none(),
        "the older slot goes"
    );
    assert!(held.entry(&zone_id("z1.test")).is_some());
}

/// The kept sender meets the primaries in force before each merge. The zone waits for a place
/// with A kept. A revision sets the primaries to [C, B], and a slot comes from B. The try asks B
/// first. Break: the merge keeps A, which the start then drops, so C goes first.
#[tokio::test(start_paused = true)]
async fn the_kept_sender_meets_the_primaries_in_force() {
    let (a, b, c) = (host(1), host(2), host(3));
    let mut memory = memory(&["a.test"], &[a, b]);
    let held: Vec<tokio::task::Id> = (0..AT_ONCE)
        .map(|at| hold(&mut memory.task, &format!("h{at}.test"), 0))
        .collect();
    memory.notify("a.test", a).await;
    memory.turn();
    assert_eq!(
        memory.notified("a.test").map(|notify| notify.sender),
        Some(Some(a))
    );
    memory.revise(2, &[c, b]);
    memory.notify("a.test", b).await;
    memory.turn();
    memory.task.flights.remove(&held[0]);
    memory.turn();
    assert_eq!(memory.task.firsts, vec![(zone_id("a.test"), Some(b))]);
}

/// The bucket holds the tries that a NOTIFY alone starts to 20 a second. 25 zones are due by
/// NOTIFY alone: 20 start, and 5 wait. A zone that its timer makes due starts while the bucket is
/// full, and takes no place. A second later, the 5 start. Breaks: no bucket, so 25 start; each try
/// takes a place, so the zone of the timer waits.
#[tokio::test(start_paused = true)]
async fn the_bucket_holds_twenty_a_second() {
    let apexes: Vec<String> = (0..26).map(|at| format!("z{at:02}.test")).collect();
    let names: Vec<&str> = apexes.iter().map(String::as_str).collect();
    let mut memory = memory(&names, &[host(1)]);
    for apex in &names[..25] {
        memory.notify(apex, host(1)).await;
    }
    for _ in 0..10 {
        memory.turn();
        memory.free_all();
    }
    assert_eq!(memory.task.firsts.len(), NOTIFY_CHECKS);
    memory.due_now(names[25]);
    memory.turn();
    memory.free_all();
    memory.not_due(names[25]);
    assert_eq!(
        memory.firsts_since(NOTIFY_CHECKS),
        vec![(zone_id(names[25]), Some(host(1)))]
    );
    tokio::time::advance(WINDOW).await;
    for _ in 0..10 {
        memory.turn();
        memory.free_all();
    }
    assert_eq!(memory.task.firsts.len(), 26);
}

/// The window of the bucket rolls: an entry expires at an age of one second. 10 starts at 0 ms
/// and 10 at 500 ms fill it. At 1,000 ms the first 10 expire, so 10 more can go, and no more until
/// 1,500 ms. Break: a window of whole seconds, which frees every place at once, so 20 go at
/// 1,000 ms.
#[tokio::test(start_paused = true)]
async fn the_window_rolls() {
    let mut bucket = Bucket::default();
    let takes = |bucket: &mut Bucket, count: usize| {
        let now = tokio::time::Instant::now();
        (0..count).filter(|_| bucket.take(now)).count()
    };
    assert_eq!(takes(&mut bucket, 10), 10);
    tokio::time::advance(Duration::from_millis(500)).await;
    assert_eq!(takes(&mut bucket, 11), 10);
    tokio::time::advance(Duration::from_millis(500)).await;
    assert_eq!(takes(&mut bucket, 20), 10);
    tokio::time::advance(Duration::from_millis(499)).await;
    assert_eq!(takes(&mut bucket, 1), 0);
    let now = tokio::time::Instant::now();
    assert_eq!(bucket.free_at(now), now + Duration::from_millis(1));
    tokio::time::advance(Duration::from_millis(1)).await;
    assert_eq!(takes(&mut bucket, 20), 10);
}

/// A timer that falls before the bucket frees starts its try at its time. The bucket frees in a
/// second. A zone that waits on its NOTIFY has its retry in 200 ms. The task sleeps 200 ms, and
/// the try starts then, while the bucket is still full. Break: the sleep of such a zone is the
/// moment that the bucket frees alone.
#[tokio::test(start_paused = true)]
async fn a_timer_before_the_bucket_frees_starts_on_time() {
    let mut memory = memory(&["a.test"], &[host(1)]);
    let now = tokio::time::Instant::now();
    for _ in 0..NOTIFY_CHECKS {
        assert!(memory.task.bucket.take(now));
    }
    memory.notify("a.test", host(1)).await;
    memory.turn();
    assert!(memory.task.firsts.is_empty(), "the bucket is full");
    let retry = zone::copy::CopyBounds::DEFAULT.min_retry();
    let wall = memory.now().wall;
    memory
        .task
        .followed
        .get_mut(&zone_id("a.test"))
        .unwrap()
        .failed = Some(Failed {
        at: wall - (retry - Duration::from_millis(200)),
        wait: retry,
    });
    assert_eq!(memory.task.sleep(wall), Duration::from_millis(200));
    tokio::time::advance(Duration::from_millis(200)).await;
    memory.turn();
    assert_eq!(memory.task.firsts, vec![(zone_id("a.test"), Some(host(1)))]);
}

/// The task sleeps until the bucket frees: a zone that waits on its NOTIFY alone, with the bucket
/// full, gives the time to the free moment, not zero. With every place of `AT_ONCE` taken and the
/// bucket free, it gives no zero either: the end of a try wakes the task. Break: the sleep counts
/// such a zone due now.
#[tokio::test(start_paused = true)]
async fn the_task_sleeps_until_the_bucket_frees() {
    let mut memory = memory(&["a.test"], &[host(1)]);
    let now = tokio::time::Instant::now();
    for _ in 0..NOTIFY_CHECKS {
        assert!(memory.task.bucket.take(now));
    }
    tokio::time::advance(Duration::from_millis(300)).await;
    memory.notify("a.test", host(1)).await;
    memory.turn();
    let wall = memory.now().wall;
    assert_eq!(memory.task.sleep(wall), Duration::from_millis(700));

    let mut memory = self::memory(&["a.test"], &[host(1)]);
    for at in 0..AT_ONCE {
        hold(&mut memory.task, &format!("h{at}.test"), 0);
    }
    memory.notify("a.test", host(1)).await;
    memory.turn();
    assert!(memory.task.firsts.is_empty());
    let wall = memory.now().wall;
    assert!(memory.task.sleep(wall) > Duration::from_secs(60));
}

/// The oldest NOTIFY goes first. A zone of a high id is notified while the bucket is full, and a
/// turn takes its slot. Then 30 zones of low ids are notified, each again after each of its starts,
/// for 10 seconds. The zone of the high id starts first, when the bucket frees. One take gives its
/// slots in the order of their ids, so the order of the task begins at the take. Break: the zones
/// that wait on a NOTIFY go by their ids, so the zone of the high id never starts.
#[tokio::test(start_paused = true)]
async fn the_oldest_notify_goes_first() {
    let mut apexes: Vec<String> = (0..30).map(|at| format!("a{at:02}.test")).collect();
    apexes.push(String::from("zz.test"));
    let names: Vec<&str> = apexes.iter().map(String::as_str).collect();
    let mut memory = memory(&names, &[host(1)]);
    let now = tokio::time::Instant::now();
    for _ in 0..NOTIFY_CHECKS {
        assert!(memory.task.bucket.take(now));
    }
    memory.notify("zz.test", host(1)).await;
    memory.turn();
    assert!(memory.task.firsts.is_empty(), "the bucket is full");
    for apex in &names[..30] {
        memory.notify(apex, host(1)).await;
    }
    let mut seen = 0;
    for _ in 0..200 {
        for _ in 0..10 {
            memory.turn();
            memory.free_all();
        }
        let started: Vec<ZoneId> = memory
            .firsts_since(seen)
            .into_iter()
            .map(|(id, _)| id)
            .collect();
        seen = memory.task.firsts.len();
        for id in started {
            let apex = format!("{}.test", id.as_str().trim_end_matches("-test"));
            if apex != "zz.test" {
                memory.notify(&apex, host(1)).await;
            }
        }
        tokio::time::advance(Duration::from_millis(50)).await;
    }
    let first = memory
        .task
        .firsts
        .iter()
        .position(|(id, _)| *id == zone_id("zz.test"));
    assert_eq!(first, Some(0), "zz.test goes first");
}

/// The drops of a slot, and the sender. A slot of another apex, or of a revision before the
/// generation of its zone, or of a zone that the task does not follow, does nothing. One of an
/// older revision of the same generation counts. One of a revision that the task has not followed
/// waits until it has. A sender that is no longer a primary is not asked first. Breaks: no check
/// of the apex; no check of the generation; no filter of the sender.
#[tokio::test(start_paused = true)]
async fn the_drops_of_a_slot_and_the_filter_of_its_sender() {
    let (a, b, x) = (host(1), host(2), host(9));
    assert_eq!(sender_first(&[a, b, x], Some(x)), vec![x, a, b]);
    assert_eq!(sender_first(&[a, b], Some(x)), vec![a, b]);
    assert_eq!(sender_first(&[a, b], None), vec![a, b]);

    let mut memory = memory(&["a.test"], &[a, b]);
    memory.task.revision = Some(7);
    memory
        .task
        .followed
        .get_mut(&zone_id("a.test"))
        .unwrap()
        .generation = 5;
    memory.task.noted(Noted {
        apex: primary::name("other.test"),
        ..noted("a.test", 6, Some(a))
    });
    assert_eq!(memory.notified("a.test"), None, "another apex");
    memory.task.noted(noted("a.test", 4, Some(a)));
    assert_eq!(memory.notified("a.test"), None, "before the generation");
    memory.task.noted(noted("gone.test", 6, Some(a)));
    assert!(
        memory.task.held.is_empty(),
        "a zone that the task does not follow"
    );
    memory.task.noted(noted("a.test", 5, Some(x)));
    assert_eq!(
        memory.notified("a.test").map(|notify| notify.sender),
        Some(None),
        "an older revision of the same generation counts, and a stranger is no sender"
    );
    memory
        .task
        .followed
        .get_mut(&zone_id("a.test"))
        .unwrap()
        .notified = None;
    memory.task.noted(noted("a.test", 8, Some(b)));
    assert_eq!(
        memory.notified("a.test"),
        None,
        "a revision not followed waits"
    );
    memory.task.revision = Some(8);
    memory.task.drain();
    assert_eq!(
        memory.notified("a.test").map(|notify| notify.sender),
        Some(Some(b))
    );
}

/// A stale end of a try leaves the new generation alone. A try of the zone at incarnation 1 runs,
/// and the task follows the zone anew as incarnation 2, with a NOTIFY that waits. The old try
/// ends: the NOTIFY stays, and a try of incarnation 2 starts after the end. Break: the end of a
/// try takes the NOTIFY before it checks the incarnation.
#[tokio::test(start_paused = true)]
async fn a_stale_end_leaves_the_new_generation_alone() {
    let mut memory = memory(&["a.test"], &[host(1)]);
    let held = hold(&mut memory.task, "a.test", 1);
    let wall = memory.now().wall;
    let mut anew = Followed::first(
        2,
        definition_of("a.test", &[host(1)]),
        None,
        None,
        (wall, false),
    );
    anew.again = false;
    anew.generation = 2;
    memory.task.followed.insert(zone_id("a.test"), anew);
    memory.not_due("a.test");
    memory.task.revision = Some(2);
    memory.task.noted(noted("a.test", 2, Some(host(1))));
    memory.turn();
    assert!(memory.task.firsts.is_empty(), "the old try runs");
    let tried = Tried::stopped("the old try");
    assert!(memory.task.joined(
        Ok((
            held,
            Job::Tried(zone_id("a.test"), 1, Box::new(tried), Default::default())
        )),
        wall
    ));
    assert!(memory.notified("a.test").is_some());
    memory.turn();
    assert_eq!(memory.task.firsts, vec![(zone_id("a.test"), Some(host(1)))]);
    assert_eq!(memory.task.followed[&zone_id("a.test")].incarnation, 2);
}

/// A NOTIFY of B waits while a try runs, and a revision then moves B to another port of its host,
/// with no NOTIFY after it. The next try still asks B first, at its new port: the start takes the
/// primary at the host of the sender. Break: the sender matched whole at the start (A first).
#[tokio::test(start_paused = true)]
async fn a_sender_that_waits_is_asked_first_at_its_new_port() {
    let (a, b) = (host(1), host(2));
    let mut memory = memory(&["a.test"], &[a, b]);
    hold(&mut memory.task, "a.test", 1);
    memory.task.noted(noted("a.test", 1, Some(b)));
    assert_eq!(
        memory.notified("a.test").map(|notify| notify.sender),
        Some(Some(b))
    );
    let moved = SocketAddr::new(b.ip(), b.port() + 1);
    memory.follow(2, &[a, moved]);
    memory.free_all();
    let from = memory.task.firsts.len();
    memory.turn();
    assert_eq!(
        memory.firsts_since(from),
        vec![(zone_id("a.test"), Some(moved))]
    );
}
