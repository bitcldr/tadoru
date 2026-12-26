//! Flushes and probes, the flights of a chase, and the path and the upstream of a row.

use super::*;

/// The path of a validating forward holds the question, then each chain question that its
/// chase asked, marked `chain`, in the order the upstream heard them, all at that upstream. A
/// second forward finds the links in the chain store, so its chase sends nothing and records
/// nothing. Break: absorb the child of a chain question as `answer`, or do not absorb it.
#[tokio::test]
async fn a_forwarded_answer_carries_its_question_and_its_chain_questions() {
    use resolver::path::Purpose::{Answer as Asked, Chain};
    let request = Request::new(Question {
        name: Name::from_text("www.example").unwrap(),
        qtype: RecordType::A,
        qclass: Class::IN,
    });
    let (service, asked) =
        signed_forwarding(|example| example.sign(vec![a_record("www.example")])).await;
    let policy = service.inner.policy.load_full();
    let forwarder = policy.forwarder.clone().unwrap();
    let answer = forwarder.forward(&request, &policy, None, None, true).await;
    assert_eq!(answer.validation(), tadoru_core::Validation::Secure);
    let heard: Vec<(String, RecordType, resolver::path::Purpose)> = asked
        .lock()
        .unwrap()
        .iter()
        .enumerate()
        .map(|(at, (name, qtype))| (name.clone(), *qtype, if at == 0 { Asked } else { Chain }))
        .collect();
    assert_eq!(heard.len(), 4, "{heard:?}");
    assert_eq!(path_of(&answer), heard);
    let path = answer.path.as_deref().unwrap();
    let server = socket_of(&path.steps()[0]);
    assert!(path.steps().iter().all(|step| socket_of(step) == server));
    assert_eq!(path.answered().map(|step| step.qtype), Some(RecordType::A));

    let again = forwarder.forward(&request, &policy, None, None, true).await;
    assert_eq!(
        path_of(&again),
        vec![("www.example.".to_string(), RecordType::A, Asked)]
    );
}

/// Two chases at once of one answer share the chain questions through the flight of the chain
/// store: whichever leads a question records it, and a waiter records nothing. So the chain
/// steps of the two paths together are the chain questions that the upstream heard, each
/// once. Break: record a step for a waiter.
#[tokio::test]
async fn a_chain_question_is_a_step_of_the_chase_that_asked_it() {
    use resolver::path::Purpose::Chain;
    let request = Request::new(Question {
        name: Name::from_text("www.example").unwrap(),
        qtype: RecordType::A,
        qclass: Class::IN,
    });
    let (service, asked) =
        signed_forwarding(|example| example.sign(vec![a_record("www.example")])).await;
    let policy = service.inner.policy.load_full();
    let forwarder = policy.forwarder.clone().unwrap();
    let (first, second) = tokio::join!(
        forwarder.forward(&request, &policy, None, None, true),
        forwarder.forward(&request, &policy, None, None, true),
    );
    let mut chained: Vec<(String, RecordType)> = [&first, &second]
        .into_iter()
        .flat_map(path_of)
        .filter(|(_, _, purpose)| *purpose == Chain)
        .map(|(name, qtype, _)| (name, qtype))
        .collect();
    let mut heard: Vec<(String, RecordType)> = asked
        .lock()
        .unwrap()
        .iter()
        .filter(|(name, qtype)| !(name == "www.example." && *qtype == RecordType::A))
        .cloned()
        .collect();
    chained.sort();
    heard.sort();
    assert_eq!(
        heard.len(),
        3,
        "each chain question went out once: {heard:?}"
    );
    assert_eq!(chained, heard);
}

/// Hold the first chase that is about to join the flight of `question`, `until` the other
/// chase does what it says.
fn hold_at(question: Question<'static>, until: Until) {
    HOLDS.with(|holds| {
        holds.borrow_mut().push(Hold {
            question,
            until,
            held: false,
            release: Arc::new(tokio::sync::Notify::new()),
            released: false,
            joined: Arc::new(tokio::sync::Notify::new()),
        });
    });
}

/// Whether a chase was held at the join of `question`.
fn was_held(question: &Question<'_>) -> bool {
    HOLDS.with(|holds| {
        holds
            .borrow()
            .iter()
            .any(|hold| hold.held && hold.question == *question)
    })
}

/// Hold every later step of a chase that validates with `chain`, on its blocking thread, until
/// the guard that this answers drops.
fn hold_steps(chain: &resolver::Chain) -> StepsHeld {
    let hold: StepHold = Arc::default();
    let key = std::ptr::from_ref(chain) as usize;
    STEPS.lock().unwrap().push((key, Arc::clone(&hold)));
    StepsHeld { key, hold }
}

/// Have the chase that answers `question` do `then` right after.
fn after_answer(question: Question<'static>, then: After) {
    AFTER.with(|after| after.borrow_mut().push((question, then)));
}

/// Let the chase held `Until::Released` at the join of `question` go.
fn let_go(question: &Question<'_>) {
    HOLDS.with(|holds| {
        for hold in holds.borrow().iter() {
            if hold.held && hold.until == Until::Released && hold.question == *question {
                hold.release.notify_one();
            }
        }
    });
}

/// What a test awaits to learn that a chase joined the flight of `question` as a waiter.
fn on_wait(question: Question<'static>) -> Arc<tokio::sync::Notify> {
    let joined = Arc::new(tokio::sync::Notify::new());
    WAITS.with(|waits| waits.borrow_mut().push((question, Arc::clone(&joined))));
    joined
}

/// A signed root, a signed `example` whose DS set the root signs for other keys than its
/// own, the A set of `www.example` and the SOA set of `example`, behind an upstream whose
/// first `times` replies to `example. DS` wait. The service forwards there and validates.
/// Answers the root, the zone, the table and the upstream, with what `held_upstream` gives.
async fn flushed_forwarding(
    times: usize,
) -> (
    DnsService,
    resolver::testing::Signed,
    resolver::testing::Signed,
    Table,
    Arc<Mutex<Vec<(String, RecordType)>>>,
    Arc<tokio::sync::Notify>,
    Arc<tokio::sync::Notify>,
) {
    let root = resolver::testing::Signed::around_now(".");
    let example = resolver::testing::Signed::around_now("example");
    let other = resolver::testing::Signed::around_now("example");
    let mut table = std::collections::HashMap::new();
    table.insert((".".to_string(), RecordType::DNSKEY), root.key_set());
    table.insert(
        ("example.".to_string(), RecordType::DS),
        root.sign(vec![other.ds()]),
    );
    table.insert(
        ("example.".to_string(), RecordType::DNSKEY),
        example.key_set(),
    );
    table.insert(
        ("www.example.".to_string(), RecordType::A),
        example.sign(vec![a_record("www.example")]),
    );
    table.insert(
        ("example.".to_string(), RecordType::SOA),
        example.sign(vec![probe_soa()]),
    );
    let table: Table = Arc::new(Mutex::new(table));
    let (upstream, asked, came, release) = held_upstream(
        Arc::clone(&table),
        ("example.".to_string(), RecordType::DS),
        times,
    )
    .await;
    let service = DnsService::new().built_with(Settings {
        forwarding: Forwarding::to(vec![upstream]),
        dnssec: Some(validating(root.anchor())),
        ..settings()
    });
    (service, root, example, table, asked, came, release)
}

/// The SOA record of `example`.
fn probe_soa() -> Record<'static> {
    Record::new(
        Name::from_text("example").unwrap(),
        Class::IN,
        Ttl::new(300).unwrap(),
        RData::Soa(dns_proto::Soa {
            mname: Name::from_text("ns.example").unwrap(),
            rname: Name::from_text("admin.example").unwrap(),
            serial: dns_proto::Serial::new(1),
            refresh: 1,
            retry: 1,
            expire: 1,
            minimum: 300,
        }),
    )
}

/// The link of `example` in the store of the ordinary route.
fn example_link(service: &DnsService) -> Option<resolver::Link> {
    let policy = service.inner.policy.load_full();
    let chain = &policy.settings.dnssec.as_ref().unwrap().chain;
    chain
        .get(&Name::from_text("example").unwrap(), Instant::now())
        .map(|proved| proved.link().clone())
}

/// Have the next flush on this thread run `then` at `at`, once.
fn at_flush(at: InFlush, then: impl FnOnce() + 'static) {
    IN_FLUSH.with(|hooks| hooks.borrow_mut().push((at, Box::new(then))));
}

/// A flush begins before its first removal: there, a count read before the flush no longer
/// holds, and nor does one read then. Break: begin the flush
/// after the removal of the cache, and both still hold at the hook.
#[tokio::test]
async fn a_flush_begins_before_its_first_removal() {
    let service = DnsService::new().built_with(settings());
    let before = service.flushes().seen();
    let held = Arc::new(Mutex::new(None));
    {
        let (service, held) = (service.clone(), Arc::clone(&held));
        at_flush(InFlush::BeforeRemovals, move || {
            let flushes = service.flushes();
            *held.lock().unwrap() = Some((flushes.since(before), flushes.since(flushes.seen())));
        });
    }
    service.flush(&tadoru_core::cached::Flush::All);
    assert_eq!(*held.lock().unwrap(), Some((true, true)));
    assert!(service.flushes().since(before));
    assert!(!service.flushes().since(service.flushes().seen()));
}

/// A count of the server's flushes read while a flush runs, after it passed the chain stores
/// and before its end, does not hold. A link written from it into the chain
/// store that the flush passed is refused there, as a resolution that starts during the flush
/// and reads the cuts of the walk before their removal writes it, and the store holds no link
/// after the flush. A count read after the flush stores. Breaks: a count read under a mark
/// holds, as before the task, or the flush ends before the hook; either way the link is stored.
#[tokio::test]
async fn a_link_from_a_count_read_during_a_flush_is_not_stored() {
    let validator = validating(resolver::testing::Signed::around_now(".").anchor());
    let service = DnsService::new().built_with(Settings {
        dnssec: Some(Arc::clone(&validator)),
        ..settings()
    });
    let zone = Name::from_text("example").unwrap();
    let write = {
        let (service, chain, zone) = (service.clone(), Arc::clone(&validator.chain), zone.clone());
        move || {
            let grounds = resolver::chain::Grounds {
                fence: &resolver::chain::Fence::EMPTY,
                seen: Some((service.flushes().seen(), service.flushes())),
                decider: None,
            };
            let link = resolver::Link::Insecure(tadoru_core::Unsigned::Proved);
            let lives = Duration::from_secs(3600);
            let now = Instant::now();
            chain.insert(
                zone.clone(),
                link,
                lives,
                resolver::Above::Anchor,
                grounds,
                now,
            )
        }
    };
    let during = Arc::new(Mutex::new(None));
    {
        let (during, write) = (Arc::clone(&during), write.clone());
        at_flush(InFlush::AfterRemovals, move || {
            *during.lock().unwrap() = Some(write());
        });
    }
    service.flush(&tadoru_core::cached::Flush::All);
    assert_eq!(
        *during.lock().unwrap(),
        Some(false),
        "a write during the flush"
    );
    assert!(validator.chain.get(&zone, Instant::now()).is_none());
    assert!(write(), "a write after the flush");
    assert!(validator.chain.get(&zone, Instant::now()).is_some());
}

/// A flush between two chases of one question. Chase A starts and
/// asks `example. DS`, whose reply names keys that `example` does not have. While A waits, the
/// operator flushes, and the upstream comes to give the right DS set. Chase B starts after the
/// flush and waits on A's flight. A's reply is from a leader of before the flush, so B does not
/// use it: B asks alone, gets the right set, and reads Secure. A reads Bogus and stores nothing,
/// because its resolution saw the flush. The store holds the link that B proved. Break: let
/// B use any reply (`ChainReply::for_chase` always gives the message), and B reads Bogus.
#[tokio::test]
async fn a_chase_after_a_flush_does_not_use_a_reply_of_before_it() {
    let (service, root, example, table, asked, came, release) = flushed_forwarding(1).await;
    let request = Request::new(Question {
        name: Name::from_text("www.example").unwrap(),
        qtype: RecordType::A,
        qclass: Class::IN,
    });
    let policy = service.inner.policy.load_full();
    let forwarder = policy.forwarder.clone().unwrap();
    let ds = Question {
        name: Name::from_text("example").unwrap(),
        qtype: RecordType::DS,
        qclass: Class::IN,
    };
    let joined = on_wait(ds);
    let first = forwarder.forward(
        &request,
        &policy,
        Some((service.inner.flushes.seen(), &service.inner.flushes)),
        None,
        true,
    );
    let after = async {
        came.notified().await;
        service.flush(&cached::Flush::All);
        table.lock().unwrap().insert(
            ("example.".to_string(), RecordType::DS),
            root.sign(vec![example.ds()]),
        );
        let second = forwarder.forward(
            &request,
            &policy,
            Some((service.inner.flushes.seen(), &service.inner.flushes)),
            None,
            true,
        );
        let free = async {
            joined.notified().await;
            release.notify_one();
        };
        tokio::join!(second, free).0
    };
    let (first, second) = tokio::join!(first, after);
    assert!(
        matches!(first.validation(), tadoru_core::Validation::Bogus(_)),
        "{:?}",
        first.validation()
    );
    assert_eq!(second.validation(), tadoru_core::Validation::Secure);
    let ds_asked = asked
        .lock()
        .unwrap()
        .iter()
        .filter(|(name, qtype)| name == "example." && *qtype == RecordType::DS)
        .count();
    assert_eq!(ds_asked, 2, "B asked again");
    assert!(
        matches!(example_link(&service), Some(resolver::Link::Secure { .. })),
        "{:?}",
        example_link(&service)
    );
}

/// The probe of a negative trust anchor fences the chain replies of before its flush. Chase A
/// starts and asks `example. DS`, whose reply is wrong; while it waits, the probe of `example`
/// starts, flushes the links below `example`, and the upstream comes to give the right set. The
/// probe waits on A's flight, does not use A's reply, asks alone, and finds the chain Fixed. A
/// reads Bogus and stores nothing, because the flush moved the epoch of the store after A began
/// to ask. The store holds the link the probe proved. Break: let `Chain::flush` leave the
/// epoch, and A stores its Bogus link, which the probe then reads: Broken.
///
/// The reply to the probe's own `example. DS` waits until A ended. A stores the root keys,
/// which it asked after the flush, so without that wait the probe can skip the root question,
/// lead `example. DNSKEY` and store the link of `example` before A judges `example`. A then
/// reads that link from the store, and reads Secure.
#[tokio::test]
async fn a_probe_fences_the_chain_replies_of_before_its_flush() {
    let (service, root, example, table, asked, came, release) = flushed_forwarding(2).await;
    let request = Request::new(Question {
        name: Name::from_text("www.example").unwrap(),
        qtype: RecordType::A,
        qclass: Class::IN,
    });
    let policy = service.inner.policy.load_full();
    let forwarder = policy.forwarder.clone().unwrap();
    let ds = Question {
        name: Name::from_text("example").unwrap(),
        qtype: RecordType::DS,
        qclass: Class::IN,
    };
    let joined = on_wait(ds);
    let ended = tokio::sync::Notify::new();
    let first = async {
        let first = forwarder
            .forward(
                &request,
                &policy,
                Some((service.inner.flushes.seen(), &service.inner.flushes)),
                None,
                true,
            )
            .await;
        ended.notify_one();
        first
    };
    let probing = async {
        came.notified().await;
        table.lock().unwrap().insert(
            ("example.".to_string(), RecordType::DS),
            root.sign(vec![example.ds()]),
        );
        let suffix = Name::from_text("example").unwrap();
        let probe = service.probe(&suffix);
        // A's reply goes once the probe waits on A's flight, and the reply to the probe's own
        // question once A ended. A probe that used A's reply asks `example. DS` no more, so this
        // never ends, and the probe's outcome ends the select.
        let free = async {
            joined.notified().await;
            release.notify_one();
            came.notified().await;
            ended.notified().await;
            release.notify_one();
            std::future::pending::<Probed>().await
        };
        tokio::select! {
            probed = probe => probed,
            probed = free => probed,
        }
    };
    let (first, probed) = tokio::join!(first, probing);
    assert!(
        matches!(first.validation(), tadoru_core::Validation::Bogus(_)),
        "{:?}",
        first.validation()
    );
    assert_eq!(probed, Probed::Fixed);
    let ds_asked = asked
        .lock()
        .unwrap()
        .iter()
        .filter(|(name, qtype)| name == "example." && *qtype == RecordType::DS)
        .count();
    // A's question and the probe's own. A retransmit of the held one, past the timeout of the
    // upstream, can add a third.
    assert!(ds_asked >= 2, "the probe asked alone: {ds_asked}");
    assert!(
        matches!(example_link(&service), Some(resolver::Link::Secure { .. })),
        "{:?}",
        example_link(&service)
    );
}

/// The probe of a negative trust anchor fences the chain stores alone, so a chase hold written
/// before it still stands after it, and the count of flushes of the server does not move.
/// Control: a flush of the cache then ends the hold. Break: move the process-wide count of
/// flushes around the probe's flush, and the hold ends at the probe.
#[tokio::test]
async fn a_probe_leaves_the_chase_holds() {
    let (service, _, _, _, _, _, _) = flushed_forwarding(1).await;
    let now = Instant::now();
    let before = service.inner.flushes.seen();
    let generation = Generation::new(1);
    let key = (
        tadoru_core::Partition::from(generation),
        Name::from_text("held.example").unwrap(),
        RecordType::A,
        Class::IN,
        None,
    );
    let hold = ChaseHold {
        until: now + Duration::from_secs(60),
        seen: before,
        epochs: Vec::new(),
        generation,
        bogus: None,
    };
    assert!(service.inner.holds.hold(key.clone(), hold, now, |_| true));
    let suffix = Name::from_text("example").unwrap();
    let _ = service.probe(&suffix).await;
    assert!(
        !service.inner.flushes.since(before),
        "the count of flushes stood"
    );
    let read = || {
        service
            .inner
            .holds
            .read(&key, Vec::new, &service.inner.flushes, Instant::now())
    };
    assert!(read().is_some(), "the hold of before the probe stands");
    service.flush(&cached::Flush::Name(
        Name::from_text("other.example").unwrap(),
    ));
    assert!(read().is_none(), "control: a flush of the cache ends it");
}

/// The case of the DS set that a read of the store cannot close. Chase B is held before its
/// join of `example. DS`. Chase A leads it, answers, keeps it open, and waits until B joined.
/// The link of `example` is not stored yet, because A stores it only after the DNSKEY set, so
/// the second read of the store finds nothing. B joins as a waiter, reads the open flight, and
/// the upstream hears each chain question once. Every kept byte goes back when both chases end.
/// Break: finish the flight in place of keeping it open, and B leads the DS question again.
#[tokio::test]
async fn a_chase_that_joins_late_reads_the_open_flight() {
    let world = OpenWorld::new(("none.", RecordType::A), false, None).await;
    let ds = chain_question("example", RecordType::DS);
    hold_at(ds.clone(), Until::Answered);
    let waited = on_wait(ds.clone());
    let (first, second) = tokio::join!(world.forward(false), world.forward(false));
    assert!(was_held(&ds));
    for answer in [&first, &second] {
        assert_eq!(answer.validation(), tadoru_core::Validation::Secure);
    }
    assert!(
        tokio::time::timeout(Duration::ZERO, waited.notified())
            .await
            .is_ok(),
        "the held chase joined as a waiter"
    );
    for (name, qtype) in [
        (".", RecordType::DNSKEY),
        ("example.", RecordType::DS),
        ("example.", RecordType::DNSKEY),
    ] {
        assert_eq!(world.heard(name, qtype), 1, "{name} {qtype}");
    }
    drop((first, second));
    assert_eq!(world.kept.used(), 0, "every charge went back");
}

/// A flush while a flight is open. Chase A leads `example. DS`,
/// whose reply names other keys, keeps the flight open, and is held before its next join. The
/// operator flushes, and the upstream comes to give the right set. Chase B starts after the
/// flush, waits on A's open flight, does not use its reply, asks alone, and reads Secure. The
/// store holds the link B proved. Break: let B use any reply, and B reads Bogus.
#[tokio::test]
async fn a_chase_after_a_flush_does_not_use_an_open_flight_of_before_it() {
    let world = OpenWorld::new(("none.", RecordType::A), true, None).await;
    let dnskey = chain_question(".", RecordType::DNSKEY);
    hold_at(dnskey.clone(), Until::Ended);
    let waited = on_wait(chain_question("example", RecordType::DS));
    let after = async {
        while !was_held(&dnskey) {
            tokio::task::yield_now().await;
        }
        world.service.flush(&cached::Flush::All);
        world.table.lock().unwrap().insert(
            ("example.".to_string(), RecordType::DS),
            world.root.sign(vec![world.example.ds()]),
        );
        world.forward(true).await
    };
    let (_, second) = tokio::join!(world.forward(true), after);
    assert_eq!(second.validation(), tadoru_core::Validation::Secure);
    assert!(
        tokio::time::timeout(Duration::ZERO, waited.notified())
            .await
            .is_ok(),
        "B waited on the open flight"
    );
    assert_eq!(world.heard("example.", RecordType::DS), 2, "B asked again");
    assert!(
        matches!(
            example_link(&world.service),
            Some(resolver::Link::Secure { .. })
        ),
        "{:?}",
        example_link(&world.service)
    );
}

/// A chase cancelled while a flight it answered is open and another it leads still asks. A
/// waiter that read the open reply keeps it, and its charge stays counted until it lets it go;
/// a waiter of the flight that was still asking reads nothing; both questions are free again,
/// and every byte goes back.
#[tokio::test]
async fn a_cancelled_chase_lets_its_flights_go() {
    let world = OpenWorld::new((".", RecordType::DNSKEY), false, None).await;
    let store = &world.validator.chain;
    let ds = chain_question("example", RecordType::DS);
    let dnskey = chain_question(".", RecordType::DNSKEY);
    let mut first = Box::pin(world.forward(false));
    tokio::select! {
        _ = &mut first => panic!("the chase ended before its DNSKEY question"),
        () = world.came.notified() => {}
    }
    let held = world.kept.used();
    assert!(held > 0, "the DS reply is kept");
    let resolver::Joined::Waiter(mut early) = store.ask(&ds) else {
        panic!("the DS flight is open");
    };
    let reply = early.recv().await.expect("a reply").expect("the DS reply");
    let resolver::Joined::Waiter(mut late) = store.ask(&dnskey) else {
        panic!("the DNSKEY flight asks");
    };
    drop(first);
    assert!(
        late.recv().await.is_none(),
        "the question that was asking gives nothing"
    );
    assert!(matches!(store.ask(&ds), resolver::Joined::Leader(_)));
    assert!(matches!(store.ask(&dnskey), resolver::Joined::Leader(_)));
    assert_eq!(
        world.kept.used(),
        held,
        "the waiter still holds the DS reply"
    );
    drop((reply, early, late));
    assert_eq!(world.kept.used(), 0);
}

/// A chase that unwinds with a flight open, as a panic in its blocking step does when the
/// step comes back to the task. The question is free again and every
/// byte goes back.
#[tokio::test]
async fn a_chase_that_unwinds_lets_its_flights_go() {
    let world = OpenWorld::new(("none.", RecordType::A), false, None).await;
    let ds = chain_question("example", RecordType::DS);
    after_answer(ds.clone(), After::Panic);
    let unwound = {
        // Boxed: the future of the chase is over the size that the lint of large futures allows.
        let forward = std::panic::AssertUnwindSafe(Box::pin(world.forward(false)));
        panicked(forward).await
    };
    assert!(unwound, "the chase unwound");
    assert!(matches!(
        world.validator.chain.ask(&ds),
        resolver::Joined::Leader(_)
    ));
    assert_eq!(world.kept.used(), 0);
}

/// A chase that reaches its deadline with a flight open while a blocking step of it still runs.
/// After the DS question, every later step of the chase
/// is held on its blocking thread. The chase ends at its deadline, and while the step is still
/// held, the question is free again and every byte is back: the job holds the chase, not its
/// flights. Break: keep the open flights in the job's chase, and the DS flight is still open.
#[tokio::test]
async fn a_chase_at_its_deadline_lets_its_flights_go_before_its_step_ends() {
    let resolution = Resolution::new(
        resolver::UpstreamClient::new().with_timeout(Duration::from_millis(300)),
        resolver::RetryPolicy {
            deadline: Duration::from_millis(400),
            max_retries: 0,
            backoff: Duration::from_millis(1),
        },
    );
    let world = OpenWorld::new(("none.", RecordType::A), false, Some(resolution)).await;
    let ds = chain_question("example", RecordType::DS);
    let held: std::rc::Rc<std::cell::RefCell<Option<StepsHeld>>> = std::rc::Rc::default();
    let (slot, validator) = (std::rc::Rc::clone(&held), Arc::clone(&world.validator));
    after_answer(
        ds.clone(),
        After::Run(Box::new(move || {
            *slot.borrow_mut() = Some(hold_steps(&validator.chain));
        })),
    );
    let answer = world.forward(false).await;
    // Held until the end of the test, or until an assertion unwinds it.
    let _hold = held.borrow_mut().take().expect("the steps were held");
    assert_ne!(answer.validation(), tadoru_core::Validation::Secure);
    assert!(matches!(
        world.validator.chain.ask(&ds),
        resolver::Joined::Leader(_)
    ));
    assert_eq!(world.kept.used(), 0, "while the step is still held");
}

/// A leader that heard nothing finishes its flight at once, while its chase still runs. The
/// waiter that joined while it asked reads the empty answer. Right after the finish, with the
/// chase held there, another caller leads the question. Break: keep an empty flight open, and
/// that caller waits.
#[tokio::test]
async fn a_leader_that_heard_nothing_lets_its_flight_go_at_once() {
    let resolution = Resolution::new(
        resolver::UpstreamClient::new().with_timeout(Duration::from_millis(200)),
        resolver::RetryPolicy {
            deadline: Duration::from_millis(1500),
            max_retries: 0,
            backoff: Duration::from_millis(1),
        },
    );
    let world = OpenWorld::new(("example.", RecordType::DS), false, Some(resolution)).await;
    let ds = chain_question("example", RecordType::DS);
    let checked = std::rc::Rc::new(std::cell::Cell::new(false));
    let (seen, validator, question) = (
        std::rc::Rc::clone(&checked),
        Arc::clone(&world.validator),
        ds.clone(),
    );
    after_answer(
        ds.clone(),
        After::Run(Box::new(move || {
            assert!(
                matches!(validator.chain.ask(&question), resolver::Joined::Leader(_)),
                "the empty flight is gone while its chase runs"
            );
            seen.set(true);
        })),
    );
    let store = &world.validator.chain;
    let mut first = Box::pin(world.forward(false));
    tokio::select! {
        _ = &mut first => panic!("the chase ended before its DS question"),
        () = world.came.notified() => {}
    }
    let resolver::Joined::Waiter(mut waiting) = store.ask(&ds) else {
        panic!("the DS flight asks");
    };
    let (_, heard) = tokio::join!(first, waiting.recv());
    assert!(matches!(heard, Some(None)), "the empty answer");
    assert!(checked.get(), "the check ran");
    assert_eq!(world.kept.used(), 0);
}

/// A reply that no other chase may use is not kept open. The DS set
/// of `example` has a TTL of 0. Right after its leader hands it on, with its chase held there,
/// the question is free again and no byte is kept. Break: keep a flight open for any charged
/// reply, and the question waits behind a reply nobody can use.
#[tokio::test]
async fn a_reply_of_ttl_0_does_not_keep_its_flight() {
    let world = OpenWorld::new(("none.", RecordType::A), false, None).await;
    if let Some(records) = world
        .table
        .lock()
        .unwrap()
        .get_mut(&("example.".to_string(), RecordType::DS))
    {
        for record in records.iter_mut() {
            record.ttl = Ttl::new(0).unwrap();
        }
    }
    let ds = chain_question("example", RecordType::DS);
    let checked = std::rc::Rc::new(std::cell::Cell::new(false));
    let (seen, validator, kept, question) = (
        std::rc::Rc::clone(&checked),
        Arc::clone(&world.validator),
        Arc::clone(&world.kept),
        ds.clone(),
    );
    after_answer(
        ds,
        After::Run(Box::new(move || {
            assert!(
                matches!(validator.chain.ask(&question), resolver::Joined::Leader(_)),
                "the flight of a reply of TTL 0 is gone"
            );
            assert_eq!(kept.used(), 0, "and nothing is kept");
            seen.set(true);
        })),
    );
    let answer = world.forward(false).await;
    assert!(checked.get(), "the check ran");
    assert_eq!(answer.validation(), tadoru_core::Validation::Secure);
}

/// A reload while a flight is open. Chase A keeps its DS flight open, held before its next join
/// until the test lets it go. With the chain store kept, chase B of the new policy waits on
/// that flight and asks nothing. With a new store, chase C of the newer policy, while A's
/// flight is still open, leads the DS question itself. The two stores share one budget, and
/// every byte goes back when every chase has ended.
#[tokio::test]
async fn a_reload_keeps_or_leaves_the_open_flights_with_the_store() {
    let world = OpenWorld::new(("none.", RecordType::A), false, None).await;
    let dnskey = chain_question(".", RecordType::DNSKEY);
    hold_at(dnskey.clone(), Until::Released);
    let waited = on_wait(chain_question("example", RecordType::DS));
    let after = async {
        while !was_held(&dnskey) {
            tokio::task::yield_now().await;
        }
        world
            .service
            .reload(Revision::new(1), world.settings.clone());
        let kept = world.forward(false).await;
        assert!(
            tokio::time::timeout(Duration::ZERO, waited.notified())
                .await
                .is_ok(),
            "the kept store's flight was joined"
        );
        assert_eq!(world.heard("example.", RecordType::DS), 1);
        world.service.reload(
            Revision::new(2),
            Settings {
                dnssec: Some(OpenWorld::validator(&world.root, &world.kept)),
                ..world.settings.clone()
            },
        );
        let fresh = world.forward(false).await;
        assert!(
            tokio::time::timeout(Duration::ZERO, waited.notified())
                .await
                .is_err(),
            "the new store's chase did not wait"
        );
        assert_eq!(
            world.heard("example.", RecordType::DS),
            2,
            "it led the question"
        );
        assert!(was_held(&dnskey), "A was held all the while");
        let_go(&dnskey);
        (kept, fresh)
    };
    let (first, (kept, fresh)) = tokio::join!(world.forward(false), after);
    for answer in [&first, &kept, &fresh] {
        assert_eq!(answer.validation(), tadoru_core::Validation::Secure);
    }
    drop((first, kept, fresh));
    assert_eq!(world.kept.used(), 0, "the shared budget is whole again");
}

/// A race between two chases. Chase B's step read the store before chase A stored the root
/// keys, and B joins the flight of `. DNSKEY` only after A's whole chase ended. Every flight of
/// A is gone then, so B leads again. It reads the store first, finds the link, and asks
/// nothing. The upstream hears each chain question once, and the chain steps of the two paths
/// are those questions. The two chases meet at the join of `example. DS`, so they share it
/// whatever the load. Break: drop the second read of the store, and `. DNSKEY` goes out twice.
#[tokio::test]
async fn a_chase_held_before_its_join_asks_nothing_the_other_chase_stored() {
    use resolver::path::Purpose::Chain;
    let request = Request::new(Question {
        name: Name::from_text("www.example").unwrap(),
        qtype: RecordType::A,
        qclass: Class::IN,
    });
    let (service, asked) =
        signed_forwarding(|example| example.sign(vec![a_record("www.example")])).await;
    let policy = service.inner.policy.load_full();
    let forwarder = policy.forwarder.clone().unwrap();
    let question = |name: &str, qtype| Question {
        name: Name::from_text(name).unwrap(),
        qtype,
        qclass: Class::IN,
    };
    // The two chases share the flight of the DS set, so the test holds the one race it is
    // about: the root keys.
    hold_at(question("example", RecordType::DS), Until::Arrives);
    hold_at(question(".", RecordType::DNSKEY), Until::Ended);
    let (first, second) = tokio::join!(
        forwarder.forward(&request, &policy, None, None, true),
        forwarder.forward(&request, &policy, None, None, true),
    );
    assert!(
        was_held(&question(".", RecordType::DNSKEY)),
        "a chase was held before its join"
    );
    for answer in [&first, &second] {
        assert_eq!(answer.validation(), tadoru_core::Validation::Secure);
    }
    let mut heard: Vec<(String, RecordType)> = asked
        .lock()
        .unwrap()
        .iter()
        .filter(|(name, qtype)| !(name == "www.example." && *qtype == RecordType::A))
        .cloned()
        .collect();
    heard.sort();
    assert_eq!(
        heard,
        [
            (".".to_string(), RecordType::DNSKEY),
            ("example.".to_string(), RecordType::DS),
            ("example.".to_string(), RecordType::DNSKEY),
        ],
        "each chain question went out once"
    );
    let mut chained: Vec<(String, RecordType)> = [&first, &second]
        .into_iter()
        .flat_map(path_of)
        .filter(|(_, _, purpose)| *purpose == Chain)
        .map(|(name, qtype, _)| (name, qtype))
        .collect();
    chained.sort();
    assert_eq!(chained, heard);
}

/// A forward that every upstream failed carries the steps of its failure: a refusing upstream
/// is one step with its code, and the answer is SERVFAIL with that path. Break: give the path
/// only to an answer that succeeded.
#[tokio::test]
async fn a_failed_forward_carries_the_steps_of_its_failure() {
    let socket = tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
    let at = socket.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buffer = vec![0u8; 4096];
        while let Ok((len, from)) = socket.recv_from(&mut buffer).await {
            if crate::not_a_query(&buffer[..len]) {
                continue;
            }
            let Ok(query) = Message::parse(&buffer[..len]) else {
                continue;
            };
            let mut reply = Message::response_to(&query, 1232).into_owned();
            reply.set_rcode(Rcode::REFUSED);
            let mut out = Vec::new();
            reply.write(&mut out).unwrap();
            let _ = socket.send_to(&out, from).await;
        }
    });
    let settings = Settings {
        forwarding: Forwarding::to(vec![Upstream::udp([at])]),
        ..settings()
    };
    let service = DnsService::new().built_with(settings);
    let policy = service.inner.policy.load_full();
    let forwarder = policy.forwarder.clone().unwrap();
    let request = Request::new(Question {
        name: Name::from_text("www.example").unwrap(),
        qtype: RecordType::A,
        qclass: Class::IN,
    });
    let answer = forwarder.forward(&request, &policy, None, None, true).await;
    assert_eq!(answer.rcode, Rcode::REFUSED);
    let path = answer.path.as_deref().expect("the failure has its path");
    assert!(!path.steps().is_empty());
    assert!(path.steps().iter().all(|step| socket_of(step) == at
        && step.outcome == resolver::path::Outcome::Code(Rcode::REFUSED)));
}

/// A chain question whose one attempt the deadline of the chase cuts keeps that attempt as a
/// step: the chase of a validating forward, with an upstream silent on the DS question and a
/// deadline shorter than the timeout of an attempt, ends in a `chain` step with a timeout. The
/// control is the same upstream answering the DS question, whose path has no timeout. Break:
/// cut the resolution of the chain question from outside, and its step is lost.
#[tokio::test]
async fn a_chain_question_that_the_deadline_cuts_keeps_its_step() {
    use resolver::path::{Outcome, Purpose};
    for silent_on_ds in [true, false] {
        let root = resolver::testing::Signed::around_now(".");
        let example = resolver::testing::Signed::around_now("example");
        let mut table = std::collections::HashMap::new();
        table.insert((".".to_string(), RecordType::DNSKEY), root.key_set());
        table.insert(
            ("example.".to_string(), RecordType::DS),
            root.sign(vec![example.ds()]),
        );
        table.insert(
            ("example.".to_string(), RecordType::DNSKEY),
            example.key_set(),
        );
        table.insert(
            ("www.example.".to_string(), RecordType::A),
            example.sign(vec![a_record("www.example")]),
        );
        let socket = tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
        let at = socket.local_addr().unwrap();
        let asked: Arc<Mutex<Vec<(String, RecordType)>>> = Arc::default();
        let log = Arc::clone(&asked);
        tokio::spawn(async move {
            let mut buffer = vec![0u8; 4096];
            while let Ok((len, from)) = socket.recv_from(&mut buffer).await {
                if crate::not_a_query(&buffer[..len]) {
                    continue;
                }
                let Ok(query) = Message::parse(&buffer[..len]) else {
                    continue;
                };
                if silent_on_ds && query.questions[0].qtype == RecordType::DS {
                    continue;
                }
                let Some(out) = scripted_reply(&table, &[], &log, &buffer[..len]) else {
                    continue;
                };
                let _ = socket.send_to(&out, from).await;
            }
        });
        let settings = Settings {
            forwarding: Forwarding {
                resolution: resolver::Resolution::new(
                    resolver::UpstreamClient::new().with_timeout(Duration::from_secs(2)),
                    resolver::RetryPolicy {
                        deadline: Duration::from_millis(400),
                        max_retries: 0,
                        backoff: Duration::from_millis(1),
                    },
                ),
                ..Forwarding::to(vec![Upstream::udp([at])])
            },
            dnssec: Some(validating(root.anchor())),
            ..settings()
        };
        let service = DnsService::new().built_with(settings);
        let policy = service.inner.policy.load_full();
        let forwarder = policy.forwarder.clone().unwrap();
        let request = Request::new(Question {
            name: Name::from_text("www.example").unwrap(),
            qtype: RecordType::A,
            qclass: Class::IN,
        });
        let answer = forwarder.forward(&request, &policy, None, None, true).await;
        let path = answer.path.as_deref().expect("a path");
        let timed_out: Vec<_> = path
            .steps()
            .iter()
            .filter(|step| step.outcome == Outcome::Timeout)
            .map(|step| (step.name.to_string(), step.qtype, step.purpose))
            .collect();
        match silent_on_ds {
            true => assert_eq!(
                timed_out,
                vec![("example.".to_string(), RecordType::DS, Purpose::Chain)]
            ),
            false => assert!(timed_out.is_empty(), "{timed_out:?}"),
        }
    }
}

/// A later half of a chase across routes resolves until the deadline of its question, and
/// records its steps as the first half does. Break: give the later half a path that is off.
#[tokio::test]
async fn a_later_half_records_its_steps() {
    let (upstream, _) = answering_upstream(vec![a_record("www.example")]).await;
    let at = socket_at(&upstream.addresses()[0]);
    let service = DnsService::new().built_with(Settings {
        forwarding: Forwarding::to(vec![upstream]),
        ..settings()
    });
    let policy = service.inner.policy.load_full();
    let forwarder = policy.forwarder.clone().unwrap();
    let spend = Spend::until(tokio::time::Instant::now() + Duration::from_secs(2));
    spend.follow();
    let request = Request::new(Question {
        name: Name::from_text("www.example").unwrap(),
        qtype: RecordType::A,
        qclass: Class::IN,
    });
    let answer = forwarder
        .forward(&request, &policy, None, Some(&spend), true)
        .await;
    assert_eq!(answer.rcode, Rcode::NOERROR);
    let servers: Vec<_> = answer
        .path
        .as_deref()
        .map(|path| path.steps().iter().map(socket_of).collect())
        .unwrap_or_default();
    assert_eq!(servers, vec![at]);
}

/// The answer of a forward with validation off, which holds an alias into a zone of this
/// server, keeps the step of the upstream through the checks of the answer. Break: drop the
/// path where `forward` returns.
#[tokio::test]
async fn an_alias_into_a_local_zone_keeps_the_step_of_the_upstream() {
    let (upstream, _) =
        answering_upstream(vec![alias("evil.example.com", "nas.example.test")]).await;
    let at = socket_at(&upstream.addresses()[0]);
    let service = housed(
        tadoru_core::Rebinding::new(false, Vec::new(), Vec::new(), Vec::new()),
        upstream,
    );
    let answer = answer_inside(
        &service,
        &query_for(&wire_of("evil.example.com"), RecordType::A),
    )
    .await;
    assert_eq!(answer.rcode, Rcode::NOERROR);
    let servers: Vec<_> = answer
        .path
        .as_deref()
        .map(|path| path.steps().iter().map(socket_of).collect())
        .unwrap_or_default();
    assert_eq!(servers, vec![at]);
}

/// The row of a forwarded answer names the upstream that answered, and not the one that failed
/// before it, and its path holds both attempts in order: a `SERVFAIL` step, then an `answer`
/// step. With `store_names` off the row has neither. The writer filters both too, so this holds
/// the two together, and `row_for_writes_the_path_under_store_names` holds `row_for` alone.
/// Breaks: drop the upstream of `forward`, and the first row has none. Leave the path out of
/// the `Outcome`, and the first row has no path.
#[tokio::test]
async fn a_forwarded_row_names_the_upstream_that_answered() {
    let failing = coded_upstream(Rcode::SERVFAIL).await;
    let (good, _) = answering_upstream(vec![a_record("www.example")]).await;
    let good_at = socket_at(&good.addresses()[0]);
    let dir = tempfile::tempdir().unwrap();
    let telemetry = query_log(dir.path());
    let settings = Settings {
        forwarding: Forwarding::to(vec![Upstream::udp([failing]), good]),
        ..settings()
    };
    let service = DnsService::new()
        .built_with(settings)
        .with_query_log(telemetry.log.clone());
    let www = query_for(b"\x03www\x07example\x00", RecordType::A);
    let answer = answer_from(&service, &www).await;
    assert_eq!(answer.rcode(), Rcode::NOERROR);
    let rows = wait_for_rows(&telemetry.store, 1);
    assert_eq!(rows[0].upstream, Some(good_at.to_string()));
    let path: serde_json::Value =
        serde_json::from_str(rows[0].path.as_deref().expect("a path")).unwrap();
    let steps: Vec<_> = path["steps"]
        .as_array()
        .unwrap()
        .iter()
        .map(|step| {
            (
                step["server"].as_str().unwrap().to_owned(),
                step["answer"].as_str().unwrap().to_owned(),
                step["for"].as_str().unwrap().to_owned(),
            )
        })
        .collect();
    let step = |at: std::net::SocketAddr, answer: &str| {
        (at.to_string(), answer.to_owned(), String::from("answer"))
    };
    assert_eq!(
        steps,
        [step(failing, "SERVFAIL"), step(good_at, "answer")],
        "{path}"
    );
    assert_eq!(path["left_out"], 0);

    // Names off in the settings of the query, while the store still writes names: the row
    // that `row_for` hands over carries no upstream.
    service.reload(
        Revision::new(2),
        Settings {
            privacy: query_log::Privacy {
                store_names: false,
                ..query_log::Privacy::STORE_ALL
            },
            ..settings_of(&service)
        },
    );
    let mail = query_for(b"\x04mail\x07example\x00", RecordType::A);
    answer_from(&service, &mail).await;
    let rows = wait_for_rows(&telemetry.store, 2);
    let names_off = rows
        .iter()
        .find(|row| row.name.is_none())
        .expect("the row with names off");
    assert_eq!(names_off.upstream, None);
    assert_eq!(names_off.path, None);
}

/// Every waiter of a coalesced forward gets the path of the one resolution that answered it,
/// because that is the work that answered it. One query reaches the upstream, and both rows
/// hold the same path of one step. Break: give a waiter no path, and its row has none.
#[tokio::test]
async fn the_waiters_of_one_resolution_share_its_path() {
    let (upstream, asked, gate) = gated_upstream(vec![a_record("www.example")]).await;
    let at = socket_at(&upstream.addresses()[0]);
    let dir = tempfile::tempdir().unwrap();
    let telemetry = query_log(dir.path());
    let service = DnsService::new()
        .built_with(Settings {
            forwarding: Forwarding::to(vec![upstream]),
            ..settings()
        })
        .with_query_log(telemetry.log.clone());
    let www = query_for(b"\x03www\x07example\x00", RecordType::A);
    let ask = || {
        let (service, www) = (service.clone(), www.clone());
        tokio::spawn(async move { answer_from(&service, &www).await })
    };
    let (first, second) = (ask(), ask());
    asked_reaches(&asked, 1).await;
    settle().await;
    gate.notify_one();
    for answer in joined([first, second]).await {
        assert_eq!(answer.rcode(), Rcode::NOERROR);
    }
    assert_eq!(asked.load(Ordering::Relaxed), 1, "the two did not coalesce");

    let rows = wait_for_rows(&telemetry.store, 2);
    let paths: Vec<_> = rows.iter().map(|row| row.path.clone()).collect();
    let path = paths[0].as_deref().expect("a path");
    assert!(path.contains(&format!(r#""server":"{at}""#)), "{path}");
    assert_eq!(paths[0], paths[1]);
}

/// `row_for` leaves the upstream out where the settings of the query have `store_names` off,
/// before the row reaches the writer, and keeps it with names on, the control. The row goes
/// through a writer with both switches on, so what is missing was left out by the row. Break:
/// build the group of the names in `QueryRow::new` whatever the switch says.
#[test]
fn row_for_leaves_out_the_upstream_with_names_off() {
    let request = Message::parse(&query_for(b"\x03www\x07example\x00", RecordType::A))
        .unwrap()
        .into_owned();
    let response = Message::response_to(&request, 512).into_owned();
    let group = Group::default();
    let asker = Asker {
        client: tadoru_core::ClientId::FALLBACK,
        group: &group,
    };
    let outcome = || Outcome {
        source: Source::Forwarded,
        validation: None,
        upstream: Some(tadoru_core::Destination::Address(
            "192.0.2.53:53".parse().unwrap(),
        )),
        path: None,
        blocked: None,
        policy: query_log::PolicyState::default(),
        extended_errors: Vec::new(),
    };
    for (store_names, upstream) in [(true, Some("192.0.2.53:53")), (false, None)] {
        let settings = Settings {
            privacy: query_log::Privacy {
                store_names,
                ..query_log::Privacy::STORE_ALL
            },
            ..settings()
        };
        // Through the writer with both switches on, so what is missing was left out here.
        let row = query_log::testing::stored_of(|log| {
            row_for(
                log,
                &request,
                &response,
                &context(Transport::Udp),
                &settings,
                asker,
                outcome(),
                Duration::ZERO,
            )
        });
        assert_eq!(row.upstream.as_deref(), upstream, "names {store_names}");
    }
}

/// `row_for` writes the path of the answer as its text where the settings of the query have
/// `store_names` on, and leaves it out with names off, before the row reaches the writer.
/// Breaks: build the group of the names in `QueryRow::new` whatever the switch says, and the
/// second row has a path. Leave the path out of the facts, and the first has none.
#[test]
fn row_for_writes_the_path_under_store_names() {
    let request = Message::parse(&query_for(b"\x03www\x07example\x00", RecordType::A))
        .unwrap()
        .into_owned();
    let response = Message::response_to(&request, 512).into_owned();
    let group = Group::default();
    let asker = Asker {
        client: tadoru_core::ClientId::FALLBACK,
        group: &group,
    };
    let mut path = resolver::Path::new();
    path.record(|| resolver::path::Step {
        server: tadoru_core::Destination::Address("192.0.2.53:53".parse().unwrap()),
        protocol: resolver::UpstreamProtocol::Udp,
        zone: None,
        name: name_of("www.example"),
        qtype: RecordType::A,
        outcome: resolver::path::Outcome::Answer,
        queries: 1,
        elapsed: Duration::from_micros(250),
        purpose: resolver::path::Purpose::Answer,
    });
    let path = Arc::new(path);
    let text = path_text::path_json(&path).unwrap();
    assert!(text.contains(r#""server":"192.0.2.53:53""#), "{text}");
    for (store_names, expected) in [(true, Some(text.as_str())), (false, None)] {
        let row = query_log::testing::stored_of(|log| {
            row_for(
                log,
                &request,
                &response,
                &context(Transport::Udp),
                &Settings {
                    privacy: query_log::Privacy {
                        store_names,
                        ..query_log::Privacy::STORE_ALL
                    },
                    ..settings()
                },
                asker,
                Outcome {
                    source: Source::Forwarded,
                    validation: None,
                    upstream: None,
                    path: Some(Arc::clone(&path)),
                    blocked: None,
                    policy: query_log::PolicyState::default(),
                    extended_errors: Vec::new(),
                },
                Duration::ZERO,
            )
        });
        assert_eq!(row.path.as_deref(), expected, "names {store_names}");
    }
}

/// A SERVFAIL that this server wrote names no upstream, though its path holds the steps: a
/// validating forward whose upstream refuses the DNSKEY question of the chase cannot build the
/// chain, and answers SERVFAIL of its own. The control is the same route with the DNSKEY
/// answered, whose answer stays the upstream's and names it. Break: take the upstream of the
/// path whatever the source.
#[tokio::test]
async fn a_failure_this_server_wrote_names_no_upstream() {
    for refuses_dnskey in [true, false] {
        let root = resolver::testing::Signed::around_now(".");
        let example = resolver::testing::Signed::around_now("example");
        let mut table = std::collections::HashMap::new();
        table.insert((".".to_string(), RecordType::DNSKEY), root.key_set());
        table.insert(
            ("example.".to_string(), RecordType::DS),
            root.sign(vec![example.ds()]),
        );
        table.insert(
            ("example.".to_string(), RecordType::DNSKEY),
            example.key_set(),
        );
        table.insert(
            ("www.example.".to_string(), RecordType::A),
            example.sign(vec![a_record("www.example")]),
        );
        let socket = tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
        let at = socket.local_addr().unwrap();
        let log: Arc<Mutex<Vec<(String, RecordType)>>> = Arc::default();
        tokio::spawn(async move {
            let mut buffer = vec![0u8; 4096];
            while let Ok((len, from)) = socket.recv_from(&mut buffer).await {
                if crate::not_a_query(&buffer[..len]) {
                    continue;
                }
                let Ok(query) = Message::parse(&buffer[..len]) else {
                    continue;
                };
                let out = match refuses_dnskey && query.questions[0].qtype == RecordType::DNSKEY {
                    true => {
                        let mut reply = Message::response_to(&query, 1232).into_owned();
                        reply.set_rcode(Rcode::REFUSED);
                        let mut out = Vec::new();
                        reply.write(&mut out).unwrap();
                        out
                    }
                    false => match scripted_reply(&table, &[], &log, &buffer[..len]) {
                        Some(out) => out,
                        None => continue,
                    },
                };
                let _ = socket.send_to(&out, from).await;
            }
        });
        let service = DnsService::new().built_with(Settings {
            forwarding: Forwarding::to(vec![Upstream::udp([at])]),
            dnssec: Some(validating(root.anchor())),
            ..settings()
        });
        let policy = service.inner.policy.load_full();
        let forwarder = policy.forwarder.clone().unwrap();
        let request = Request::new(Question {
            name: Name::from_text("www.example").unwrap(),
            qtype: RecordType::A,
            qclass: Class::IN,
        });
        let answer = forwarder.forward(&request, &policy, None, None, true).await;
        assert!(answer.path.is_some(), "refuses {refuses_dnskey}");
        match refuses_dnskey {
            true => {
                assert_eq!(answer.source, Source::Local);
                assert_eq!(answer.rcode, Rcode::SERVFAIL);
                assert_eq!(answer.upstream, None);
            }
            false => {
                assert_eq!(answer.source, Source::Forwarded);
                assert_eq!(answer.upstream, Some(tadoru_core::Destination::Address(at)));
            }
        }
    }
}

/// The upstream of a chase across two routes is the one its joined path names: where the
/// later half came from the cache, or no server replied to it, the server of the first route
/// that replied. Where the later half replied, its server. Break: keep the later half's
/// upstream.
#[test]
fn the_upstream_of_a_joined_chain_is_the_one_its_path_names() {
    let single = |step: resolver::path::Step| {
        let mut path = resolver::Path::new();
        path.record(|| step);
        Some(Arc::new(path))
    };
    let prefix = || Answer {
        path: single(step_to(1)),
        upstream: Some(tadoru_core::Destination::Address(
            "192.0.2.1:53".parse().unwrap(),
        )),
        ..Answer::code(Rcode::NOERROR)
    };
    let cached = Answer::code(Rcode::NOERROR);
    assert_eq!(
        joined_chain(prefix(), cached)
            .upstream
            .as_ref()
            .map(ToString::to_string)
            .as_deref(),
        Some("192.0.2.1:53")
    );
    let silent = Answer {
        path: single(resolver::path::Step {
            outcome: resolver::path::Outcome::Timeout,
            ..step_to(2)
        }),
        ..Answer::code(Rcode::SERVFAIL)
    };
    assert_eq!(
        joined_chain(prefix(), silent)
            .upstream
            .as_ref()
            .map(ToString::to_string)
            .as_deref(),
        Some("192.0.2.1:53")
    );
    let answered = Answer {
        path: single(step_to(3)),
        upstream: Some(tadoru_core::Destination::Address(
            "192.0.2.3:53".parse().unwrap(),
        )),
        ..Answer::code(Rcode::NOERROR)
    };
    assert_eq!(
        joined_chain(prefix(), answered)
            .upstream
            .as_ref()
            .map(ToString::to_string)
            .as_deref(),
        Some("192.0.2.3:53")
    );
}

/// The upstream of a forward is the attempt whose reply the client got: where every upstream
/// failed, the last failure code, and not the silent upstream after it. A forward that no
/// server replied to names none. Break: take the server of the last step.
#[tokio::test]
async fn the_upstream_of_a_failed_forward_is_the_one_whose_code_came_back() {
    let refusing = coded_upstream(Rcode::REFUSED).await;
    let silent = tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
    let silent_at = silent.local_addr().unwrap();
    let request = Request::new(Question {
        name: Name::from_text("www.example").unwrap(),
        qtype: RecordType::A,
        qclass: Class::IN,
    });
    let fast = |upstreams: Vec<Upstream>| Settings {
        forwarding: Forwarding {
            resolution: resolver::Resolution::new(
                resolver::UpstreamClient::new().with_timeout(Duration::from_millis(60)),
                resolver::RetryPolicy {
                    deadline: Duration::from_millis(500),
                    max_retries: 0,
                    backoff: Duration::from_millis(1),
                },
            ),
            ..Forwarding::to(upstreams)
        },
        ..settings()
    };
    let service = DnsService::new().built_with(fast(vec![
        Upstream::udp([refusing]),
        Upstream::udp([silent_at]),
    ]));
    let policy = service.inner.policy.load_full();
    let forwarder = policy.forwarder.clone().unwrap();
    let answer = forwarder.forward(&request, &policy, None, None, true).await;
    assert_eq!(answer.rcode, Rcode::REFUSED);
    assert_eq!(
        answer.upstream,
        Some(tadoru_core::Destination::Address(refusing))
    );
    let last = socket_of(answer.path.as_deref().unwrap().steps().last().unwrap());
    assert_eq!(last, silent_at, "the silent upstream was asked after");

    let service = DnsService::new().built_with(fast(vec![Upstream::udp([silent_at])]));
    let policy = service.inner.policy.load_full();
    let forwarder = policy.forwarder.clone().unwrap();
    let answer = forwarder.forward(&request, &policy, None, None, true).await;
    assert_eq!(answer.upstream, None);
    drop(silent);
}

/// A later half that a server replied to, and that ended in a failure of this server, names
/// no upstream, and the joined chain names none: a walk referred, then its servers stayed
/// silent, and the SERVFAIL is local. The path keeps the referral. Break: read the upstream
/// from the joined path, and it names the server of the referral.
#[test]
fn a_joined_chain_that_failed_here_names_no_upstream() {
    let prefix = Answer {
        upstream: None,
        ..Answer::code(Rcode::NOERROR)
    };
    let mut walked = resolver::Path::new();
    walked.record(|| resolver::path::Step {
        outcome: resolver::path::Outcome::Referral,
        ..step_to(4)
    });
    walked.record(|| resolver::path::Step {
        outcome: resolver::path::Outcome::Timeout,
        ..step_to(5)
    });
    let failed = Answer {
        path: Some(Arc::new(walked)),
        ..Answer::code(Rcode::SERVFAIL)
    };
    assert_eq!(failed.source, Source::Local);
    let joined = joined_chain(prefix, failed);
    assert_eq!(joined.rcode, Rcode::SERVFAIL);
    assert_eq!(
        joined.path.as_deref().map(|path| path.steps().len()),
        Some(2)
    );
    assert_eq!(joined.upstream, None);
}

/// The answer of a zone of this server at the end of a chase names the upstream that the
/// chase before it named, and no server that its path names: a walk that filled its path, so
/// that its end was left out, named none. Break: read the upstream from the joined path, and
/// it names the server of a referral.
#[test]
fn a_chase_into_a_zone_keeps_the_upstream_before_it() {
    let mut full = resolver::Path::new();
    for _ in 0..resolver::path::MAX_STEPS {
        full.record(|| resolver::path::Step {
            outcome: resolver::path::Outcome::Referral,
            ..step_to(1)
        });
    }
    full.record(|| step_to(2));
    assert_eq!(full.left_out(), 1);
    let zone = Answer {
        records: vec![a_record("www.example")],
        ..Answer::code(Rcode::NOERROR)
    };
    let ended = ended_in_zone(zone, Some(&full), None, true, Source::Recursed);
    assert_eq!(ended.upstream, None);
    assert_eq!(
        ended.path.as_deref().map(|path| path.steps().len()),
        Some(resolver::path::MAX_STEPS)
    );
    assert!(ended.authoritative);
    assert_eq!(ended.source, Source::Recursed);
    let zone = Answer::code(Rcode::NOERROR);
    let named = ended_in_zone(
        zone,
        None,
        Some(tadoru_core::Destination::Address(
            "192.0.2.9:53".parse().unwrap(),
        )),
        true,
        Source::Forwarded,
    );
    assert_eq!(
        named.upstream.as_ref().map(ToString::to_string).as_deref(),
        Some("192.0.2.9:53")
    );
}

/// A walk that filled its path names no upstream: the step that ended it fell past
/// `MAX_STEPS`, and the last answer step kept is a server that only referred the walk on. The
/// control is the same walk with room for its end, which names the server of that end.
/// Break: drop the check of `left_out`, and the full walk names the referral's server.
#[test]
fn a_walk_whose_end_fell_out_of_its_path_names_no_upstream() {
    let walk = |referrals: usize| {
        let mut path = resolver::Path::new();
        for _ in 0..referrals {
            path.record(|| resolver::path::Step {
                outcome: resolver::path::Outcome::Referral,
                ..step_to(1)
            });
        }
        path.record(|| step_to(2));
        path
    };
    let roomy = walk(resolver::path::MAX_STEPS - 1);
    assert_eq!(roomy.left_out(), 0);
    assert_eq!(
        upstream_of_walk(&roomy)
            .as_ref()
            .map(ToString::to_string)
            .as_deref(),
        Some("192.0.2.2:53")
    );
    let full = walk(resolver::path::MAX_STEPS);
    assert_eq!(full.left_out(), 1);
    assert_eq!(
        upstream_of(Some(&full))
            .as_ref()
            .map(ToString::to_string)
            .as_deref(),
        Some("192.0.2.1:53"),
        "the path alone names the referral"
    );
    assert_eq!(upstream_of_walk(&full), None);
}

/// The upstream of a forwarded answer whose answering step went to an upstream that a proxy
/// reaches by its name is that name and its port, as the column `upstream` keeps it, and an
/// address keeps its form. Break: write the upstream from anything but the `Display` of the
/// peer, such as its host alone, and the first check fails.
#[test]
fn a_named_upstream_is_its_name_and_port() {
    let host = match tadoru_core::PeerName::parse("dns.example") {
        Some(tadoru_core::PeerName::Host(host)) => host,
        _ => panic!("a host name"),
    };
    let mut path = resolver::Path::new();
    path.record(|| step_to(1));
    path.record(|| resolver::path::Step {
        server: tadoru_core::Destination::Name { host, port: 853 },
        ..step_to(2)
    });
    assert_eq!(
        upstream_of(Some(&path))
            .as_ref()
            .map(ToString::to_string)
            .as_deref(),
        Some("dns.example:853")
    );
    let text = path_text::path_json(&path).unwrap();
    assert!(text.contains(r#""server":"dns.example:853""#), "{text}");
    let mut v6 = resolver::Path::new();
    v6.record(|| resolver::path::Step {
        server: tadoru_core::Destination::Address("[2001:db8::1]:853".parse().unwrap()),
        ..step_to(1)
    });
    assert_eq!(
        upstream_of(Some(&v6))
            .as_ref()
            .map(ToString::to_string)
            .as_deref(),
        Some("[2001:db8::1]:853")
    );
}

/// A step to `192.0.2.<last>` for the question, for the tests of a joined path.
fn step_to(last: u8) -> resolver::path::Step {
    resolver::path::Step {
        server: tadoru_core::Destination::Address(std::net::SocketAddr::from((
            [192, 0, 2, last],
            53,
        ))),
        protocol: resolver::UpstreamProtocol::Udp,
        zone: None,
        name: Name::from_text("www.example").unwrap(),
        qtype: RecordType::A,
        outcome: resolver::path::Outcome::Answer,
        queries: 1,
        elapsed: Duration::from_millis(1),
        purpose: resolver::path::Purpose::Answer,
    }
}

/// The answer of a chase across two routes carries both paths, the first route first, in one
/// path of 64 steps at most, and each half's own path stays as it was. One half without a path
/// gives the other's. Break: keep `..chased` alone for the path.
#[test]
fn a_chase_across_two_routes_joins_both_paths() {
    let path = |first: u8, count: u8| {
        let mut path = resolver::Path::new();
        for last in first..first + count {
            path.record(|| step_to(last));
        }
        Arc::new(path)
    };
    let prefix = Answer {
        path: Some(path(1, 40)),
        ..Answer::code(Rcode::NOERROR)
    };
    let chased = Answer {
        path: Some(path(101, 30)),
        ..Answer::code(Rcode::NOERROR)
    };
    let joined = joined_chain(prefix.clone(), chased.clone());
    let joined = joined.path.as_deref().unwrap();
    let servers: Vec<u8> = joined
        .steps()
        .iter()
        .map(|step| match socket_of(step).ip() {
            std::net::IpAddr::V4(address) => address.octets()[3],
            std::net::IpAddr::V6(_) => unreachable!("the tests use IPv4"),
        })
        .collect();
    let expected: Vec<u8> = (1..=40).chain(101..=124).collect();
    assert_eq!(servers, expected);
    assert_eq!(joined.left_out(), 6);
    assert_eq!(prefix.path.as_deref().unwrap().steps().len(), 40);
    assert_eq!(chased.path.as_deref().unwrap().steps().len(), 30);

    let alone = joined_chain(Answer::code(Rcode::NOERROR), chased.clone());
    assert_eq!(alone.path.as_deref().unwrap().steps().len(), 30);
    let none = joined_chain(Answer::code(Rcode::NOERROR), Answer::code(Rcode::NOERROR));
    assert!(none.path.is_none());
}

/// A resolution that asked nobody gives an answer with no path, and one that asked gives its
/// path. Break: give every answer its path.
#[test]
fn an_answer_that_asked_nobody_has_no_path() {
    let empty = Answer::code(Rcode::SERVFAIL).with_path(resolver::Path::new());
    assert!(empty.path.is_none());
    let mut path = resolver::Path::new();
    path.record(|| step_to(1));
    let asked = Answer::code(Rcode::SERVFAIL).with_path(path);
    assert_eq!(
        asked.path.as_deref().map(|path| path.steps().len()),
        Some(1)
    );
}
