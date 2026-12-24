//! The time of a chase, the race of candidates, and the judge of a forwarded answer.

use super::*;

/// A lookup of the server whose forward answers at once, while every chain question of the
/// chase of its reply stays silent, answers SERVFAIL with `timed_out` once the chase runs out of
/// the resolution deadline. The control, a reply that the
/// chase finds Bogus at once, says nothing of time. Break: answer the deadline of the chase
/// with `Unjudged::Unknown`.
#[tokio::test]
async fn a_chase_that_runs_out_of_time_says_so() {
    let root = resolver::testing::Signed::around_now(".");
    let example = resolver::testing::Signed::around_now("example");
    let mut table = std::collections::HashMap::new();
    table.insert(
        ("www.example.".to_string(), RecordType::A),
        example.sign(vec![a_record("www.example")]),
    );
    let table = Arc::new(table);
    let socket = Arc::new(tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap());
    let local = socket.local_addr().unwrap();
    let asked: Arc<Mutex<Vec<(String, RecordType)>>> = Arc::default();
    let log = Arc::clone(&asked);
    tokio::spawn(async move {
        let mut buffer = vec![0u8; 4096];
        while let Ok((len, from)) = socket.recv_from(&mut buffer).await {
            let chain = Message::parse(&buffer[..len]).ok().and_then(|query| {
                let question = query.questions.first()?;
                matches!(question.qtype, RecordType::DS | RecordType::DNSKEY)
                    .then(|| (question.name.to_string(), question.qtype))
            });
            if let Some(chain) = chain {
                log.lock().unwrap().push(chain);
                continue;
            }
            if let Some(out) = scripted_reply(&table, &[], &log, &buffer[..len]) {
                let _ = socket.send_to(&out, from).await;
            }
        }
    });
    let resolution = resolver::Resolution::new(
        resolver::UpstreamClient::new().with_timeout(Duration::from_secs(10)),
        resolver::RetryPolicy {
            deadline: Duration::from_millis(400),
            max_retries: 0,
            backoff: Duration::from_millis(1),
        },
    );
    let service = DnsService::new().built_with(Settings {
        forwarding: Forwarding {
            resolution,
            ..Forwarding::to(vec![Upstream::udp([local])])
        },
        dnssec: Some(validating(root.anchor())),
        deadline: Duration::from_secs(10),
        ..settings()
    });
    let looked = tokio::time::timeout(
        Duration::from_secs(5),
        service.flatten_lookup(&name_of("www.example"), RecordType::A),
    )
    .await
    .expect("the chase ends by its deadline");
    assert!(
        matches!(
            looked,
            Lookup::Answered {
                rcode: Rcode::SERVFAIL,
                timed_out: true,
                ..
            }
        ),
        "{looked:?}"
    );
    assert!(
        asked
            .lock()
            .unwrap()
            .iter()
            .any(|(_, qtype)| matches!(*qtype, RecordType::DS | RecordType::DNSKEY)),
        "the chase asked a chain question"
    );
    let (bogus, _) = signed_forwarding(|_| vec![a_record("www.example")]).await;
    let looked = tokio::time::timeout(
        Duration::from_secs(5),
        bogus.flatten_lookup(&name_of("www.example"), RecordType::A),
    )
    .await
    .expect("the chase ends at once");
    assert!(
        matches!(
            looked,
            Lookup::Answered {
                rcode: Rcode::SERVFAIL,
                timed_out: false,
                ..
            }
        ),
        "a Bogus reply: {looked:?}"
    );
}

/// The reply of an upstream of [`chain_upstream`] to the bytes of `query`, or `None` for no
/// reply. A DS or DNSKEY question that `table` does not hold goes to `chain`.
fn chain_reply(
    table: &std::collections::HashMap<(String, RecordType), Vec<Record<'static>>>,
    unheld: Unheld,
    chain: &Mutex<Vec<(String, RecordType)>>,
    query: &[u8],
) -> Option<Vec<u8>> {
    if crate::not_a_query(query) {
        return None;
    }
    let parsed = Message::parse(query).ok()?;
    let question = parsed.questions.first()?;
    let key = (question.name.to_string().to_lowercase(), question.qtype);
    if table.contains_key(&key) || !matches!(key.1, RecordType::DS | RecordType::DNSKEY) {
        return scripted_reply(table, &[], &Mutex::new(Vec::new()), query);
    }
    chain.lock().unwrap().push(key);
    match unheld {
        Unheld::Silent => None,
        Unheld::Failed => {
            let mut reply = Message::response_to(&parsed, 1232).into_owned();
            reply.set_rcode(Rcode::SERVFAIL);
            let mut out = Vec::new();
            reply.write(&mut out).unwrap();
            Some(out)
        }
        Unheld::Garbage => Some(vec![query[0], query[1], 0xff, 0xff, 0xff]),
    }
}

/// An upstream on loopback that answers each question from `table`, as [`scripted_reply`]
/// does, and each DS or DNSKEY question that `table` does not hold as `unheld` says. It logs
/// each such chain question. It serves UDP, or TCP for [`Unheld::Garbage`], each message of a
/// connection in turn.
async fn chain_upstream(
    table: std::collections::HashMap<(String, RecordType), Vec<Record<'static>>>,
    unheld: Unheld,
) -> (std::net::SocketAddr, Arc<Mutex<Vec<(String, RecordType)>>>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let chain: Arc<Mutex<Vec<(String, RecordType)>>> = Arc::default();
    let log = Arc::clone(&chain);
    let table = Arc::new(table);
    if unheld == Unheld::Garbage {
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let local = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let (table, log) = (Arc::clone(&table), Arc::clone(&log));
                tokio::spawn(async move {
                    let mut length = [0u8; 2];
                    while stream.read_exact(&mut length).await.is_ok() {
                        let mut query = vec![0u8; usize::from(u16::from_be_bytes(length))];
                        if stream.read_exact(&mut query).await.is_err() {
                            return;
                        }
                        let Some(out) = chain_reply(&table, unheld, &log, &query) else {
                            continue;
                        };
                        let mut framed = u16::try_from(out.len()).unwrap().to_be_bytes().to_vec();
                        framed.extend_from_slice(&out);
                        if stream.write_all(&framed).await.is_err() {
                            return;
                        }
                    }
                });
            }
        });
        return (local, chain);
    }
    let socket = tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
    let local = socket.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buffer = vec![0u8; 4096];
        while let Ok((len, from)) = socket.recv_from(&mut buffer).await {
            if let Some(out) = chain_reply(&table, unheld, &log, &buffer[..len]) {
                let _ = socket.send_to(&out, from).await;
            }
        }
    });
    (local, chain)
}

/// A lookup of the server whose forward answers a signed reply at once, while a chain question
/// of its chase times out on its own attempt of 200 ms, with no retry and a resolution deadline
/// of 5 s, answers SERVFAIL with `timed_out`, long before that deadline. First every chain
/// question goes to the upstream of the answer. Then the answer comes from a `[[forward]]` for
/// `example`, which answers the keys of `example` too, and the questions that time out are the
/// DS of `example` and the keys of the root, which go through the ordinary forward. The
/// controls, attempts of 2 s whose chain questions are answered at once with SERVFAIL or, over
/// TCP, with bytes that do not parse, give no verdict either and say nothing of time. Breaks:
/// map a timeout of the upstreams to `Unjudged::Unknown` in `ask_unjudged`; end an unresolvable
/// chase `Unjudged::Unknown` whatever its chain questions heard; map every failure of the
/// upstreams to `Unjudged::Late`.
#[tokio::test]
async fn a_chain_question_that_times_out_on_its_own_says_so() {
    let root = resolver::testing::Signed::around_now(".");
    let example = resolver::testing::Signed::around_now("example");
    let www = ("www.example.".to_string(), RecordType::A);
    let lookup = |service: DnsService| async move {
        let started = tokio::time::Instant::now();
        let looked = tokio::time::timeout(
            Duration::from_secs(10),
            service.flatten_lookup(&name_of("www.example"), RecordType::A),
        )
        .await
        .expect("the chase ends by its deadline");
        (looked, started.elapsed())
    };
    for unheld in [Unheld::Silent, Unheld::Failed, Unheld::Garbage] {
        let timed_out = unheld == Unheld::Silent;
        let resolution = resolver::Resolution::new(
            resolver::UpstreamClient::new().with_timeout(unheld.attempt()),
            resolver::RetryPolicy {
                deadline: Duration::from_secs(5),
                max_retries: 0,
                backoff: Duration::from_millis(1),
            },
        );
        // The chain questions at the upstream of the answer.
        let table = std::collections::HashMap::from([(
            www.clone(),
            example.sign(vec![a_record("www.example")]),
        )]);
        let (alone, chain) = chain_upstream(table, unheld).await;
        let service = DnsService::new().built_with(Settings {
            forwarding: Forwarding {
                resolution: resolution.clone(),
                ..Forwarding::to(vec![unheld.upstream(alone)])
            },
            dnssec: Some(validating(root.anchor())),
            deadline: Duration::from_secs(10),
            ..settings()
        });
        let (looked, took) = lookup(service).await;
        assert!(
            matches!(
                looked,
                Lookup::Answered { rcode: Rcode::SERVFAIL, timed_out: t, .. } if t == timed_out
            ),
            "{unheld:?}: {looked:?}"
        );
        assert!(took < Duration::from_secs(3), "{unheld:?}: took {took:?}");
        assert!(
            !chain.lock().unwrap().is_empty(),
            "{unheld:?}: no chain question"
        );

        // The chain questions through another forward.
        let table = std::collections::HashMap::from([
            (www.clone(), example.sign(vec![a_record("www.example")])),
            (
                ("example.".to_string(), RecordType::DNSKEY),
                example.key_set(),
            ),
        ]);
        let (forward, kept) = chain_upstream(table, Unheld::Silent).await;
        let (ordinary, chain) = chain_upstream(std::collections::HashMap::new(), unheld).await;
        let service = DnsService::new().built_with(Settings {
            forwarding: Forwarding {
                resolution,
                ..Forwarding::to(vec![unheld.upstream(ordinary)])
            },
            forwards: tadoru_core::Forwards::of(vec![forward_to("example", forward)]),
            dnssec: Some(validating(root.anchor())),
            deadline: Duration::from_secs(10),
            ..settings()
        });
        let (looked, took) = lookup(service).await;
        assert!(
            matches!(
                looked,
                Lookup::Answered { rcode: Rcode::SERVFAIL, timed_out: t, .. } if t == timed_out
            ),
            "{unheld:?} through another forward: {looked:?}"
        );
        assert!(took < Duration::from_secs(3), "{unheld:?}: took {took:?}");
        assert!(
            kept.lock().unwrap().is_empty(),
            "the forward held every chain question it was asked: {:?}",
            kept.lock().unwrap()
        );
        assert!(
            !chain.lock().unwrap().is_empty(),
            "{unheld:?}: no chain question through the ordinary forward"
        );
    }
}

/// The forwarding driver judges a forwarded answer: the root's keys by the anchor, the DS set
/// of `example` by them, and the keys of `example` by it. A record the signature does not
/// cover is Bogus.
#[tokio::test]
async fn a_forwarded_answer_is_judged() {
    let request = Request::new(Question {
        name: Name::from_text("www.example").unwrap(),
        qtype: RecordType::A,
        qclass: Class::IN,
    });
    let (service, asked) =
        signed_forwarding(|example| example.sign(vec![a_record("www.example")])).await;
    let policy = service.inner.policy.load_full();
    let forwarder = policy.forwarder.clone().unwrap();
    let before = Instant::now();
    let answer = forwarder.forward(&request, &policy, None, None, true).await;
    assert_eq!(answer.validation(), tadoru_core::Validation::Secure);
    // Taken when the reply came, before the chase asked its three questions.
    assert!(answer.arrived.is_some_and(|arrived| arrived >= before));
    let chain: Vec<(String, RecordType)> = asked.lock().unwrap().clone();
    assert_eq!(
        chain.len(),
        4,
        "the answer and three chain questions: {chain:?}"
    );

    let (service, _) = signed_forwarding(|example| {
        let mut signed = example.sign(vec![a_record("www.example")]);
        signed[0] = Record {
            rdata: RData::A([192, 0, 2, 99].into()),
            ..signed[0].clone()
        };
        signed
    })
    .await;
    let policy = service.inner.policy.load_full();
    let forwarder = policy.forwarder.clone().unwrap();
    let answer = forwarder.forward(&request, &policy, None, None, true).await;
    assert_eq!(
        answer.validation(),
        tadoru_core::Validation::Bogus(tadoru_core::Fault::Signature)
    );
}

/// The line of an answer that failed validation keeps the target `pipeline`, with the name and
/// without it, and so does the trace line of a routed question. Breaks: drop `target: "pipeline"`
/// from either arm in `judged_state`, or from the trace line in `message_refusal`, and the line
/// reads `pipeline::steps`.
#[tokio::test]
async fn the_lines_of_a_bogus_answer_and_of_a_routed_question_have_the_target_pipeline() {
    let (service, _) = signed_forwarding(|example| {
        let mut signed = example.sign(vec![a_record("www.example")]);
        signed[0] = Record {
            rdata: RData::A([192, 0, 2, 99].into()),
            ..signed[0].clone()
        };
        signed
    })
    .await;
    let query = query_for(b"\x03www\x07example\x00", RecordType::A);
    for store_names in [true, false] {
        service.reload(
            Revision::new(2),
            Settings {
                privacy: query_log::Privacy {
                    store_names,
                    ..query_log::Privacy::STORE_ALL
                },
                ..service.settings()
            },
        );
        let (kept, guard) = crate::capture::logging(tracing::Level::TRACE);
        let answer = answer_from(&service, &query).await;
        drop(guard);
        assert_eq!(answer.rcode(), Rcode::SERVFAIL, "store_names {store_names}");
        let log = kept.text();
        let bogus = log
            .lines()
            .find(|line| line.contains("an answer failed DNSSEC validation"))
            .unwrap_or_else(|| panic!("no line of the bogus answer: {log}"));
        assert!(
            bogus.contains("DEBUG pipeline: an answer failed DNSSEC validation"),
            "{bogus}"
        );
        assert_eq!(
            bogus.contains("www.example"),
            store_names,
            "the name only where names stay: {bogus}"
        );
        assert!(log.contains("TRACE pipeline: routing"), "{log}");
    }
}

/// The rank of the reply where no candidate of a race passed, against literals: each rank beats
/// every rank after it in either order, two of one rank go to the earlier, a failure code goes
/// to the route, and two SERVFAIL answers of different causes, `Spent` and `Unjudged`, rank
/// apart. Breaks: swap two ranks of `Failure::rank`; take the later of a tie (`max` in place of
/// `min`); rank a failure code with the candidates.
#[test]
fn the_reply_where_no_candidate_passed_follows_its_rank() {
    use RaceFailure::{Bogus, Code, Refused, Spent, Unjudged as Kind};
    let unknown = Kind(Unjudged::Unknown);
    let expired = Kind(Unjudged::StubExpired);
    // The order of the rank, written by hand, the best first.
    let order = [Spent, Bogus, unknown, Refused];
    for (better, first) in order.iter().enumerate() {
        for second in &order[better + 1..] {
            assert_eq!(
                fallback(&[*first, *second]),
                Some(0),
                "{first:?} before {second:?}"
            );
            assert_eq!(
                fallback(&[*second, *first]),
                Some(1),
                "{first:?} after {second:?}"
            );
        }
    }
    let cases: [(&[Failure], Option<usize>); 9] = [
        (&[], None),
        (&[Code], None),
        (&[Code, Refused], Some(1)),
        (&[unknown, expired], Some(0)),
        (&[expired, unknown], Some(0)),
        (&[Bogus, Bogus], Some(0)),
        (&[Refused, Code, Bogus], Some(2)),
        (&[unknown, Spent], Some(1)),
        (&[Refused, unknown, Refused, Spent, Bogus], Some(3)),
    ];
    for (failed, expected) in cases {
        assert_eq!(fallback(failed), expected, "{failed:?}");
    }
}

/// [`scripted_upstream`], whose every reply leaves `delay` after its query came, and the
/// replies of two queries do not wait for each other. `code` replaces the code of each reply
/// where it is given.
async fn scripted_after(
    table: std::collections::HashMap<(String, RecordType), Vec<Record<'static>>>,
    delay: Duration,
    code: Option<Rcode>,
) -> (Upstream, Arc<Mutex<Vec<(String, RecordType)>>>) {
    let socket = Arc::new(tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap());
    let local = socket.local_addr().unwrap();
    let asked: Arc<Mutex<Vec<(String, RecordType)>>> = Arc::default();
    let log = Arc::clone(&asked);
    let table = Arc::new(table);
    tokio::spawn(async move {
        let mut buffer = vec![0u8; 4096];
        while let Ok((len, from)) = socket.recv_from(&mut buffer).await {
            if crate::not_a_query(&buffer[..len]) {
                continue;
            }
            let Some(mut out) = scripted_reply(&table, &[], &log, &buffer[..len]) else {
                continue;
            };
            if let Some(code) = code {
                let mut reply = Message::parse(&out).unwrap().into_owned();
                reply.set_rcode(code);
                reply.answers.clear();
                out.clear();
                reply.write(&mut out).unwrap();
            }
            let socket = Arc::clone(&socket);
            tokio::spawn(async move {
                tokio::time::sleep(delay).await;
                let _ = socket.send_to(&out, from).await;
            });
        }
    });
    (Upstream::udp([local]), asked)
}

/// The count of `dns_forward_races_total` with `outcome` that `tally` holds.
fn races(tally: &browsing::Tally, outcome: &str) -> u64 {
    tally.of(telemetry::FORWARD_RACES, Some(("outcome", outcome)))
}

/// A race takes the first usable reply: a fast SERVFAIL and a slow answer
/// give the slow answer. The SERVFAIL is no candidate, because the schedule keeps a failure
/// code back, so the slow answer is the first candidate, and the race counts `first`. A fast
/// answer and a slow one give the fast one, and the slow server was asked too, `first` again.
/// With one at a time, the first upstream alone is asked, and nothing counts. A candidate that
/// reaches its judgement and fails it is the test of a Bogus candidate below. Break: never race
/// (the second server hears nothing).
#[tokio::test]
async fn a_race_gives_the_first_reply_that_passes() {
    let tally = browsing::Tally::default();
    let _recorder = metrics::set_default_local_recorder(&tally);
    let table = || {
        std::collections::HashMap::from([(
            ("www.example.".to_string(), RecordType::A),
            vec![a_record("www.example")],
        )])
    };
    let wire = b"\x03www\x07example\x00";

    let (failing, failed) = scripted_after(table(), Duration::ZERO, Some(Rcode::SERVFAIL)).await;
    let (slow, slow_asked) = scripted_after(table(), Duration::from_millis(80), None).await;
    let service = racing(vec![failing, slow], Concurrency::Two, None);
    let reply = answer_from(&service, &query_for(wire, RecordType::A)).await;
    assert_eq!(reply.rcode(), Rcode::NOERROR);
    assert_eq!(reply.answers.len(), 1);
    assert_eq!(
        (
            failed.lock().unwrap().len(),
            slow_asked.lock().unwrap().len()
        ),
        (1, 1)
    );
    assert_eq!(races(&tally, "first"), 1);

    let (fast, fast_asked) = scripted_after(table(), Duration::from_millis(10), None).await;
    let (slow, slow_asked) = scripted_after(table(), Duration::from_millis(80), None).await;
    let service = racing(vec![fast, slow], Concurrency::Two, None);
    let reply = answer_from(&service, &query_for(wire, RecordType::A)).await;
    assert_eq!(reply.rcode(), Rcode::NOERROR);
    assert_eq!(
        (
            fast_asked.lock().unwrap().len(),
            slow_asked.lock().unwrap().len()
        ),
        (1, 1)
    );
    assert_eq!(races(&tally, "first"), 2);

    let (fast, fast_asked) = scripted_after(table(), Duration::from_millis(10), None).await;
    let (slow, slow_asked) = scripted_after(table(), Duration::from_millis(80), None).await;
    let service = racing(vec![fast, slow], Concurrency::One, None);
    let reply = answer_from(&service, &query_for(wire, RecordType::A)).await;
    assert_eq!(reply.rcode(), Rcode::NOERROR);
    assert_eq!(
        (
            fast_asked.lock().unwrap().len(),
            slow_asked.lock().unwrap().len()
        ),
        (1, 0)
    );
    assert_eq!(races(&tally, "first"), 2, "one at a time is no race");
}

/// A fast Bogus answer and a slow Secure one: the Secure one wins, counted as `later`, and
/// nothing of the Bogus one is in the cache, as the next question, answered from the cache
/// with no question upstream, shows. Where every candidate is Bogus and the other server
/// fails, the Bogus data goes out to a client with CD, and the race counts `none`. Breaks:
/// let a Bogus candidate win; write the failure of a candidate that did not go out.
#[tokio::test]
async fn a_bogus_candidate_loses_to_a_secure_one() {
    let tally = browsing::Tally::default();
    let _recorder = metrics::set_default_local_recorder(&tally);
    let root = resolver::testing::Signed::around_now(".");
    let example = resolver::testing::Signed::around_now("example");
    let table = |bogus: bool| {
        let mut www = example.sign(vec![a_record("www.example")]);
        if bogus {
            www[0] = Record {
                rdata: RData::A([192, 0, 2, 99].into()),
                ..www[0].clone()
            };
        }
        std::collections::HashMap::from([
            ((".".to_string(), RecordType::DNSKEY), root.key_set()),
            (
                ("example.".to_string(), RecordType::DS),
                root.sign(vec![example.ds()]),
            ),
            (
                ("example.".to_string(), RecordType::DNSKEY),
                example.key_set(),
            ),
            (("www.example.".to_string(), RecordType::A), www),
        ])
    };
    let wire = b"\x03www\x07example\x00";

    let (bogus, _) = scripted_after(table(true), Duration::ZERO, None).await;
    let (secure, secure_asked) =
        scripted_after(table(false), Duration::from_millis(150), None).await;
    let service = racing(
        vec![bogus, secure],
        Concurrency::Two,
        Some(validating(root.anchor())),
    );
    let reply = answer_from(&service, &query_with_dnssec_ok(wire, RecordType::A)).await;
    assert_eq!(reply.rcode(), Rcode::NOERROR);
    assert!(
        reply
            .answers
            .iter()
            .any(|record| matches!(record.rdata, RData::A(_)))
    );
    assert_eq!(races(&tally, "later"), 1);
    let asked = secure_asked.lock().unwrap().len();
    let again = answer_from(&service, &query_with_dnssec_ok(wire, RecordType::A)).await;
    assert_eq!(
        again.rcode(),
        Rcode::NOERROR,
        "the Secure answer from the cache"
    );
    assert_eq!(
        secure_asked.lock().unwrap().len(),
        asked,
        "nothing asked again"
    );

    let (bogus, _) = scripted_after(table(true), Duration::ZERO, None).await;
    let (failing, _) = scripted_after(
        table(false),
        Duration::from_millis(50),
        Some(Rcode::SERVFAIL),
    )
    .await;
    let service = racing(
        vec![bogus, failing],
        Concurrency::Two,
        Some(validating(root.anchor())),
    );
    let mut cd = query_for(wire, RecordType::A);
    cd[3] |= 0x10;
    let reply = answer_from(&service, &cd).await;
    assert_eq!(
        reply.rcode(),
        Rcode::NOERROR,
        "a client with CD gets the Bogus data"
    );
    assert_eq!(races(&tally, "none"), 1);
}

/// Background work runs one at a time, whatever the route asks: a prefetch of a
/// route with `Two` asks one upstream, and a question that a client waits for asks both.
/// Break: race every trigger.
#[tokio::test]
async fn a_prefetch_never_races() {
    let table = || {
        std::collections::HashMap::from([(
            ("www.example.".to_string(), RecordType::A),
            vec![a_record("www.example")],
        )])
    };
    let request = Request::new(Question {
        name: Name::from_text("www.example").unwrap(),
        qtype: RecordType::A,
        qclass: Class::IN,
    });
    let client = std::net::IpAddr::from([192, 0, 2, 1]);
    for (trigger, heard) in [
        (Trigger::Prefetch { client }, (1, 0)),
        (Trigger::Query { client }, (1, 1)),
    ] {
        let (fast, fast_asked) = scripted_after(table(), Duration::from_millis(10), None).await;
        let (slow, slow_asked) = scripted_after(table(), Duration::from_millis(80), None).await;
        let service = racing(vec![fast, slow], Concurrency::Two, None);
        let policy = service.inner.policy.load_full();
        let forwarder = policy.forwarder.clone().unwrap();
        let answer = service
            .fetch(
                &forwarder,
                &request,
                false,
                Arc::clone(&policy),
                trigger,
                None,
                &crate::stop::Clock::new(),
            )
            .await;
        assert_eq!(answer.rcode, Rcode::NOERROR);
        tokio::time::sleep(Duration::from_millis(150)).await;
        let counts = (
            fast_asked.lock().unwrap().len(),
            slow_asked.lock().unwrap().len(),
        );
        assert_eq!(counts, heard, "{trigger:?}");
    }
}

/// Give the upstream at `n` of `service` a slow sample, so the chase of a candidate asks the
/// others first whatever the load of the machine does to their samples.
fn slowed(service: DnsService, upstreams: &[Upstream], n: usize) -> DnsService {
    let policy = service.inner.policy.load_full();
    let forwarder = policy.forwarder.clone().unwrap();
    let socket = socket_at(&upstreams[n].addresses()[0]);
    for _ in 0..8 {
        forwarder.health.record(
            n,
            0,
            &tadoru_core::Destination::Address(socket),
            "udp",
            Duration::from_secs(2),
        );
    }
    service
}

/// A scripted upstream over `table`, which the test can change and silence while it serves.
/// Each reply leaves `delay` after its query, from the table as it is when the query came, with
/// `code` in place of its own where given, and none goes out while `silent` holds.
async fn staged(
    table: Table,
    delay: Duration,
    code: Option<Rcode>,
) -> (
    Upstream,
    Arc<Mutex<Vec<(String, RecordType)>>>,
    Arc<std::sync::atomic::AtomicBool>,
) {
    let socket = Arc::new(tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap());
    let local = socket.local_addr().unwrap();
    let asked: Arc<Mutex<Vec<(String, RecordType)>>> = Arc::default();
    let silent = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let (log, quiet) = (Arc::clone(&asked), Arc::clone(&silent));
    tokio::spawn(async move {
        let mut buffer = vec![0u8; 4096];
        while let Ok((len, from)) = socket.recv_from(&mut buffer).await {
            if crate::not_a_query(&buffer[..len]) {
                continue;
            }
            let served = table.lock().unwrap().clone();
            let Some(mut out) = scripted_reply(&served, &[], &log, &buffer[..len]) else {
                continue;
            };
            if quiet.load(std::sync::atomic::Ordering::SeqCst) {
                continue;
            }
            if let Some(code) = code {
                let mut reply = Message::parse(&out).unwrap().into_owned();
                reply.set_rcode(code);
                reply.answers.clear();
                out.clear();
                reply.write(&mut out).unwrap();
            }
            let socket = Arc::clone(&socket);
            tokio::spawn(async move {
                tokio::time::sleep(delay).await;
                let _ = socket.send_to(&out, from).await;
            });
        }
    });
    (Upstream::udp([local]), asked, silent)
}

/// The chain of `www.example` under `root` and `example`, with `www` as the answer of
/// `www.example. A`.
fn chain_table(
    root: &resolver::testing::Signed,
    example: &resolver::testing::Signed,
    www: Vec<Record<'static>>,
) -> std::collections::HashMap<(String, RecordType), Vec<Record<'static>>> {
    std::collections::HashMap::from([
        ((".".to_string(), RecordType::DNSKEY), root.key_set()),
        (
            ("example.".to_string(), RecordType::DS),
            root.sign(vec![example.ds()]),
        ),
        (
            ("example.".to_string(), RecordType::DNSKEY),
            example.key_set(),
        ),
        (("www.example.".to_string(), RecordType::A), www),
    ])
}

/// The question of `www.example A`, as `fetch` takes it.
fn www_request() -> Request<'static> {
    Request::new(Question {
        name: Name::from_text("www.example").unwrap(),
        qtype: RecordType::A,
        qclass: Class::IN,
    })
}

/// One budget for the question across the candidates of a race. A fast reply spends 15 of the
/// 16 failed crypto calls on bad signatures and ends Bogus. The slow Secure reply needs two
/// failed calls before its true signature, gets only what is left, runs out, and fails alone:
/// SERVFAIL, spent and not failed, so no failure entry holds the name and no prefix of the
/// client is held off. The next question of the same client, with the fast server silent, gets
/// the Secure answer on a whole budget. It holds for a plain query and for one with DNSSEC OK,
/// which this validating route caches as any other (the bypass and the recheck entry are the
/// two tests below); through `fetch` with no Spend of the caller, with a fresh one, and with
/// the Spend of a later half whose share is reduced, where the spent answer names no upstream.
/// Breaks: `alone` from `judging.inherited` alone (the slow reply ends Bogus, its failure entry
/// answers the next question SERVFAIL); a race that makes no Spend of its own (each candidate
/// gets a whole budget, and the slow one wins).
#[tokio::test]
async fn a_candidate_after_another_gets_what_the_first_left_of_the_budget() {
    let root = resolver::testing::Signed::around_now(".");
    let example = resolver::testing::Signed::around_now("example");
    let mut fast_www = signed_behind(
        &example,
        "www.example",
        300,
        RData::Cname(name_of("two.example")),
        7,
        true,
    );
    fast_www.extend(signed_behind(
        &example,
        "two.example",
        300,
        RData::A([192, 0, 2, 8].into()),
        8,
        false,
    ));
    let slow_www = signed_behind(
        &example,
        "www.example",
        300,
        RData::A([192, 0, 2, 7].into()),
        2,
        true,
    );
    let wire = b"\x03www\x07example\x00";
    let serve = || async {
        let table: Table = Arc::new(Mutex::new(chain_table(&root, &example, fast_www.clone())));
        let (fast, _, silent) = staged(table, Duration::ZERO, None).await;
        let (slow, slow_asked) = scripted_after(
            chain_table(&root, &example, slow_www.clone()),
            Duration::from_millis(100),
            None,
        )
        .await;
        let service = racing(
            vec![fast, slow],
            Concurrency::Two,
            Some(validating(root.anchor())),
        );
        (service, silent, slow_asked)
    };
    for (how, query) in [
        ("plain", query_for(wire, RecordType::A)),
        ("dnssec ok", query_with_dnssec_ok(wire, RecordType::A)),
    ] {
        let (service, silent, slow_asked) = serve().await;
        let first = answer_from(&service, &query).await;
        assert_eq!(first.rcode(), Rcode::SERVFAIL, "{how}");
        silent.store(true, std::sync::atomic::Ordering::SeqCst);
        let again = answer_from(&service, &query).await;
        assert_eq!(
            again.rcode(),
            Rcode::NOERROR,
            "{how}: nothing held the name"
        );
        assert_eq!(
            heard(&slow_asked, "www.example.", RecordType::A),
            2,
            "{how}"
        );
    }

    let client = std::net::IpAddr::from([192, 0, 2, 1]);
    let later = || {
        let spend = Spend::until(tokio::time::Instant::now() + Duration::from_secs(3));
        spend.follow();
        spend.give_share(resolver::Share {
            asked: 1,
            ..resolver::Share::default()
        });
        spend
    };
    for (how, spend) in [
        ("no spend", None),
        (
            "a fresh spend",
            Some(Spend::until(
                tokio::time::Instant::now() + Duration::from_secs(3),
            )),
        ),
        ("a later half", Some(later())),
    ] {
        let (service, _, _) = serve().await;
        let dir = tempfile::tempdir().unwrap();
        let telemetry = query_log(dir.path());
        let service = service.with_query_log(telemetry.log.clone());
        let policy = service.inner.policy.load_full();
        let forwarder = policy.forwarder.clone().unwrap();
        let answer = service
            .fetch(
                &forwarder,
                &www_request(),
                false,
                Arc::clone(&policy),
                Trigger::Query { client },
                spend.as_ref(),
                &crate::stop::Clock::new(),
            )
            .await;
        assert_eq!(answer.rcode, Rcode::SERVFAIL, "{how}");
        assert_eq!((answer.spent, answer.failed), (true, false), "{how}");
        assert_eq!(
            answer.upstream, None,
            "{how}: a spent answer is no upstream's"
        );
    }
}

/// A candidate that waits while another is judged keeps its own moment of arrival, and the race
/// goes on to its end while a judgement runs. The DS question of the first candidate's chase is
/// held until 2.5 seconds after the second server sent its reply, a Secure one with a lifetime
/// of three seconds, so the second waits in the queue and the race has no more to give while
/// the first is judged. The first ends Bogus, and the second goes out with exactly one second
/// left: it was aged from its arrival. The race counts `later`. Where the first is Secure, the
/// hold ends 200 ms after the second sent its reply, and the first wins after the second
/// completed: the answer names the first upstream, the second's step is lost, and its time is
/// the time to its reply, not to the end of the race, so it completed and was not dropped. The
/// race counts `first`. Break: judge a candidate with `Instant::now()` as its arrival (the
/// answer keeps three seconds).
#[tokio::test]
async fn a_queued_candidate_ages_from_its_arrival_while_another_is_judged() {
    let tally = browsing::Tally::default();
    let _recorder = metrics::set_default_local_recorder(&tally);
    let root = resolver::testing::Signed::around_now(".");
    let example = resolver::testing::Signed::around_now("example");
    let good = |ttl| {
        signed_behind(
            &example,
            "www.example",
            ttl,
            RData::A([192, 0, 2, 7].into()),
            0,
            true,
        )
    };
    let mut forged = good(3);
    forged[0].rdata = RData::A([192, 0, 2, 99].into());
    let wire = b"\x03www\x07example\x00";
    let ds = ("example.".to_string(), RecordType::DS);

    let held: Table = Arc::new(Mutex::new(chain_table(&root, &example, forged)));
    let (first, first_asked, came, release) = held_upstream(held, ds.clone(), 1).await;
    let (second, sent) = noted_after(
        chain_table(&root, &example, good(3)),
        Duration::from_millis(100),
    )
    .await;
    let upstreams = vec![first, second];
    let service = racing_with(
        &upstreams,
        &[true, true],
        Settings {
            forwarding: patient(
                upstreams.clone(),
                Duration::from_secs(5),
                Duration::from_secs(8),
                2,
            ),
            dnssec: Some(validating(root.anchor())),
            ..settings()
        },
    );
    let service = slowed(service, &upstreams, 1);
    let releasing = async {
        let asked = tokio::time::timeout(Duration::from_secs(5), came.notified()).await;
        assert!(
            asked.is_ok(),
            "the chase asked the held upstream for the DS set: {:?}",
            first_asked.lock().unwrap()
        );
        let replied = tokio::time::timeout(Duration::from_secs(5), sent.notified()).await;
        assert!(replied.is_ok(), "the second server replied");
        tokio::time::sleep(Duration::from_millis(2_500)).await;
        release.notify_one();
    };
    let query = query_with_dnssec_ok(wire, RecordType::A);
    let (reply, ()) = tokio::join!(answer_from(&service, &query), releasing);
    assert_eq!(reply.rcode(), Rcode::NOERROR);
    let address = reply
        .answers
        .iter()
        .find(|record| matches!(record.rdata, RData::A(_)))
        .expect("the address of the second");
    assert_eq!(address.rdata, RData::A([192, 0, 2, 7].into()));
    assert_eq!(address.ttl.seconds(), 1, "aged from its arrival");
    assert_eq!(races(&tally, "later"), 1);

    let held: Table = Arc::new(Mutex::new(chain_table(&root, &example, good(300))));
    let (first, _, came, release) = held_upstream(held, ds, 1).await;
    let first_at = socket_at(&first.addresses()[0]);
    let (second, sent) = noted_after(
        chain_table(&root, &example, good(300)),
        Duration::from_millis(100),
    )
    .await;
    let second_at = socket_at(&second.addresses()[0]);
    let upstreams = vec![first, second];
    let dir = tempfile::tempdir().unwrap();
    let telemetry = query_log(dir.path());
    let service = racing_with(
        &upstreams,
        &[true, true],
        Settings {
            forwarding: patient(
                upstreams.clone(),
                Duration::from_secs(5),
                Duration::from_secs(8),
                2,
            ),
            dnssec: Some(validating(root.anchor())),
            privacy: query_log::Privacy {
                store_names: true,
                ..query_log::Privacy::STORE_ALL
            },
            ..settings()
        },
    )
    .with_query_log(telemetry.log.clone());
    let service = slowed(service, &upstreams, 1);
    let policy = service.inner.policy.load_full();
    let forwarder = policy.forwarder.clone().unwrap();
    let releasing = async {
        let asked = tokio::time::timeout(Duration::from_secs(5), came.notified()).await;
        assert!(
            asked.is_ok(),
            "the chase asked the held upstream for the DS set"
        );
        let replied = tokio::time::timeout(Duration::from_secs(5), sent.notified()).await;
        assert!(replied.is_ok(), "the second server replied");
        tokio::time::sleep(Duration::from_millis(200)).await;
        release.notify_one();
    };
    let (request, clock) = (www_request(), crate::stop::Clock::new());
    let (answer, ()) = tokio::join!(
        service.fetch(
            &forwarder,
            &request,
            false,
            Arc::clone(&policy),
            Trigger::Query {
                client: std::net::IpAddr::from([192, 0, 2, 1]),
            },
            None,
            &clock
        ),
        releasing
    );
    assert_eq!(answer.rcode, Rcode::NOERROR);
    assert_eq!(
        answer.upstream,
        Some(tadoru_core::Destination::Address(first_at))
    );
    let path = answer.path.as_deref().expect("a path");
    let lost: Vec<_> = path
        .steps()
        .iter()
        .filter(|step| socket_of(step) == second_at && step.qtype == RecordType::A)
        .map(|step| (step.outcome, step.elapsed < Duration::from_millis(250)))
        .collect();
    assert_eq!(
        lost,
        [(resolver::path::Outcome::Lost, true)],
        "a reply that completed and lost: {path:?}"
    );
    assert_eq!(races(&tally, "first"), 1);
}

/// Rebinding protection reads each candidate on its own. A fast private address and a slow
/// public one: the public one goes out, and `dns_refused_total` counts no refusal, because none
/// went out. Two private addresses: SERVFAIL with the source, the upstream and the verdict of
/// the first, counted once. A fast alias into a zone of this server and a slow clean answer:
/// the clean one. A fast private address that `rebind_allow` covers: it goes out, and stays out
/// of the cache, so the next question asks again. Break: read every candidate as
/// `Rebound::Ordinary` (the private address goes out).
#[tokio::test]
async fn rebinding_protection_reads_each_candidate() {
    let tally = browsing::Tally::default();
    let _recorder = metrics::set_default_local_recorder(&tally);
    let refused = || {
        tally.of(
            telemetry::REFUSED,
            Some(("reason", telemetry::REFUSED_REBINDING)),
        )
    };
    let www = "www.example.com.";
    let table = |records: Vec<Record<'static>>| {
        std::collections::HashMap::from([((www.to_string(), RecordType::A), records)])
    };
    let address = |last: [u8; 4]| Record {
        name: name_of(www),
        class: Class::IN,
        ttl: Ttl::new(300).unwrap(),
        rdata: RData::A(last.into()),
    };
    let private = || address([192, 168, 1, 10]);
    let public = || address([203, 0, 113, 1]);
    let alias = || Record {
        name: name_of(www),
        class: Class::IN,
        ttl: Ttl::new(300).unwrap(),
        rdata: RData::Cname(name_of("nas.example.test")),
    };
    let race = |fast: Vec<Record<'static>>,
                slow: Vec<Record<'static>>,
                allowed: Vec<Name<'static>>| {
        let (fast, slow) = (table(fast), table(slow));
        async move {
            let (fast, fast_asked) = scripted_after(fast, Duration::ZERO, None).await;
            let (slow, _) = scripted_after(slow, Duration::from_millis(80), None).await;
            let fast_at = socket_at(&fast.addresses()[0]);
            let upstreams = vec![fast, slow];
            let service = racing_with(
                &upstreams,
                &[true, true],
                Settings {
                    forwarding: Forwarding {
                        concurrency: Concurrency::Two,
                        ..Forwarding::to(upstreams.clone())
                    },
                    rebinding: tadoru_core::Rebinding::new(true, allowed, Vec::new(), Vec::new()),
                    zones: zoned(),
                    privacy: query_log::Privacy {
                        store_names: true,
                        ..query_log::Privacy::STORE_ALL
                    },
                    ..settings()
                },
            );
            (service, fast_at, fast_asked)
        }
    };
    let query = query_for(&wire_of(www), RecordType::A);
    let data = |reply: &Message<'_>| -> Vec<RData<'static>> {
        reply
            .answers
            .iter()
            .map(|record| record.rdata.clone().into_owned())
            .collect()
    };

    let (service, ..) = race(vec![private()], vec![public()], Vec::new()).await;
    let reply = answer_from(&service, &query).await;
    assert_eq!(data(&reply), [public().rdata]);
    assert_eq!(refused(), 0, "a refused candidate that did not go out");

    let (service, fast_at, _) = race(vec![private()], vec![private()], Vec::new()).await;
    let dir = tempfile::tempdir().unwrap();
    let telemetry = query_log(dir.path());
    let service = service.with_query_log(telemetry.log.clone());
    let policy = service.inner.policy.load_full();
    let forwarder = policy.forwarder.clone().unwrap();
    let request = Request::new(Question {
        name: name_of(www),
        qtype: RecordType::A,
        qclass: Class::IN,
    });
    let answer = service
        .fetch(
            &forwarder,
            &request,
            false,
            Arc::clone(&policy),
            Trigger::Query {
                client: std::net::IpAddr::from([192, 0, 2, 1]),
            },
            None,
            &crate::stop::Clock::new(),
        )
        .await;
    assert_eq!(answer.rcode, Rcode::SERVFAIL);
    assert_eq!(answer.source, Source::Forwarded);
    assert_eq!(
        answer.upstream,
        Some(tadoru_core::Destination::Address(fast_at))
    );
    assert!(answer.verdict.is_none());
    assert_eq!(refused(), 1, "the refusal that went out");

    let (service, ..) = race(vec![alias()], vec![public()], Vec::new()).await;
    let reply = answer_from(&service, &query).await;
    assert_eq!(data(&reply), [public().rdata]);

    let (service, _, fast_asked) = race(vec![private()], vec![public()], vec![name_of(www)]).await;
    let reply = answer_from(&service, &query).await;
    assert_eq!(data(&reply), [private().rdata], "the allowed answer");
    answer_from(&service, &query).await;
    assert_eq!(
        heard(&fast_asked, www, RecordType::A),
        2,
        "an allowed answer is not cached"
    );
}

/// What goes out where no candidate passes, and what it names. A candidate whose chase gets
/// no reply to its DS question, beside a slow SERVFAIL: the SERVFAIL of the unjudged answer,
/// which names no upstream and keeps the steps of its chase. Two failure codes, which are no
/// candidates: the failure reply of the route, which names the upstream whose code it carries,
/// counted `none`. Two silent upstreams: the error answer, failed, naming nobody, counted
/// `none`. A later half whose deadline passed: no race starts, the answer is spent, and nobody
/// is asked.
#[tokio::test]
async fn a_race_where_nothing_passes_names_what_it_can() {
    let tally = browsing::Tally::default();
    let _recorder = metrics::set_default_local_recorder(&tally);
    let root = resolver::testing::Signed::around_now(".");
    let example = resolver::testing::Signed::around_now("example");
    let www = || {
        signed_behind(
            &example,
            "www.example",
            300,
            RData::A([192, 0, 2, 7].into()),
            0,
            true,
        )
    };
    let client = std::net::IpAddr::from([192, 0, 2, 1]);
    let fetched = |upstreams: Vec<Upstream>,
                   dnssec: Option<Arc<resolver::Validator>>,
                   spend: Option<Spend>| async move {
        let dir = tempfile::tempdir().unwrap();
        let telemetry = query_log(dir.path());
        let service = racing_with(
            &upstreams,
            &[true, true],
            Settings {
                forwarding: patient(
                    upstreams.clone(),
                    Duration::from_millis(300),
                    Duration::from_secs(2),
                    0,
                ),
                dnssec,
                privacy: query_log::Privacy {
                    store_names: true,
                    ..query_log::Privacy::STORE_ALL
                },
                ..settings()
            },
        )
        .with_query_log(telemetry.log.clone());
        let policy = service.inner.policy.load_full();
        let forwarder = policy.forwarder.clone().unwrap();
        service
            .fetch(
                &forwarder,
                &www_request(),
                false,
                Arc::clone(&policy),
                Trigger::Query { client },
                spend.as_ref(),
                &crate::stop::Clock::new(),
            )
            .await
    };

    let held: Table = Arc::new(Mutex::new(chain_table(&root, &example, www())));
    let (unjudged, ..) = held_upstream(held, ("example.".to_string(), RecordType::DS), 1).await;
    let (failing, _) = scripted_after(
        chain_table(&root, &example, www()),
        Duration::from_millis(50),
        Some(Rcode::SERVFAIL),
    )
    .await;
    let answer = fetched(
        vec![unjudged, failing],
        Some(validating(root.anchor())),
        None,
    )
    .await;
    assert_eq!(answer.rcode, Rcode::SERVFAIL);
    assert_eq!(answer.upstream, None, "this server's failure");
    let path = answer.path.as_deref().expect("a path");
    assert!(
        path.steps().iter().any(|step| step.qtype == RecordType::DS),
        "the steps of its chase: {path:?}"
    );

    let none = races(&tally, "none");
    let table = || chain_table(&root, &example, www());
    let (servfail, _) = scripted_after(table(), Duration::ZERO, Some(Rcode::SERVFAIL)).await;
    let (refused, _) =
        scripted_after(table(), Duration::from_millis(50), Some(Rcode::REFUSED)).await;
    let (servfail_at, refused_at) = (
        socket_at(&servfail.addresses()[0]),
        socket_at(&refused.addresses()[0]),
    );
    let answer = fetched(vec![servfail, refused], None, None).await;
    let carrier = match answer.rcode {
        Rcode::SERVFAIL => servfail_at,
        _ => refused_at,
    };
    assert_eq!(
        answer.upstream,
        Some(tadoru_core::Destination::Address(carrier)),
        "{:?}",
        answer.rcode
    );
    assert_eq!(races(&tally, "none"), none + 1);

    let silent_table = || Arc::new(Mutex::new(table()));
    let (one, _, quiet_one) = staged(silent_table(), Duration::ZERO, None).await;
    let (two, _, quiet_two) = staged(silent_table(), Duration::ZERO, None).await;
    quiet_one.store(true, std::sync::atomic::Ordering::SeqCst);
    quiet_two.store(true, std::sync::atomic::Ordering::SeqCst);
    let answer = fetched(vec![one, two], None, None).await;
    assert_eq!(answer.rcode, Rcode::SERVFAIL);
    assert!(answer.failed);
    assert_eq!(answer.upstream, None);
    assert_eq!(races(&tally, "none"), none + 2);

    let (one, one_asked) = scripted_after(table(), Duration::ZERO, None).await;
    let (two, two_asked) = scripted_after(table(), Duration::ZERO, None).await;
    let spend = Spend::until(tokio::time::Instant::now());
    spend.follow();
    let answer = fetched(vec![one, two], None, Some(spend)).await;
    assert_eq!(answer.rcode, Rcode::SERVFAIL);
    assert!(answer.spent, "a race that cannot start");
    assert_eq!(
        (
            one_asked.lock().unwrap().len(),
            two_asked.lock().unwrap().len()
        ),
        (0, 0)
    );
}

/// `dns_forward_races_total` counts a question where two exchanges went out, and no other (the
/// choice of the maintainer). With no sample, the first turn goes alone, and where it answers,
/// nothing counts. Where the upstream with no sample fails, the pair of the other two races,
/// and counts once. Break: count every race, whether two went out or not.
#[tokio::test]
async fn a_turn_alone_is_no_race() {
    let tally = browsing::Tally::default();
    let _recorder = metrics::set_default_local_recorder(&tally);
    let table = || {
        std::collections::HashMap::from([(
            ("www.example.".to_string(), RecordType::A),
            vec![a_record("www.example")],
        )])
    };
    let all = |tally: &browsing::Tally| {
        ["first", "later", "none"]
            .into_iter()
            .map(|outcome| races(tally, outcome))
            .sum::<u64>()
    };
    let wire = b"\x03www\x07example\x00";
    let settings_of = |upstreams: &[Upstream]| Settings {
        forwarding: Forwarding {
            concurrency: Concurrency::Two,
            ..Forwarding::to(upstreams.to_vec())
        },
        ..settings()
    };

    let (one, _) = scripted_after(table(), Duration::from_millis(10), None).await;
    let (two, _) = scripted_after(table(), Duration::from_millis(10), None).await;
    let upstreams = vec![one, two];
    let service = racing_with(&upstreams, &[false, false], settings_of(&upstreams));
    let reply = answer_from(&service, &query_for(wire, RecordType::A)).await;
    assert_eq!(reply.rcode(), Rcode::NOERROR);
    assert_eq!(all(&tally), 0, "a sampled turn that answers");

    let (failing, failed) = scripted_after(table(), Duration::ZERO, Some(Rcode::SERVFAIL)).await;
    let (one, _) = scripted_after(table(), Duration::from_millis(10), None).await;
    let (two, _) = scripted_after(table(), Duration::from_millis(40), None).await;
    let upstreams = vec![failing, one, two];
    let service = racing_with(&upstreams, &[false, true, true], settings_of(&upstreams));
    let reply = answer_from(&service, &query_for(wire, RecordType::A)).await;
    assert_eq!(reply.rcode(), Rcode::NOERROR);
    assert_eq!(failed.lock().unwrap().len(), 1, "the turn alone");
    assert_eq!(all(&tally), 1, "the pair after it");
}

/// The reply that goes out where no candidate passes is aged for its wait after its judgement.
/// A Bogus candidate with a lifetime of three seconds is judged at once, and the other exchange
/// fails after 2.1 seconds. A client with CD gets the Bogus data with exactly one second left.
/// Break: send the reply of `fallback` as it was judged (three seconds).
#[tokio::test]
async fn a_fallback_reply_is_aged_for_its_wait() {
    let root = resolver::testing::Signed::around_now(".");
    let example = resolver::testing::Signed::around_now("example");
    let mut forged = signed_behind(
        &example,
        "www.example",
        3,
        RData::A([192, 0, 2, 7].into()),
        0,
        true,
    );
    forged[0].rdata = RData::A([192, 0, 2, 99].into());
    let (bogus, _) =
        scripted_after(chain_table(&root, &example, forged), Duration::ZERO, None).await;
    let (failing, _) = scripted_after(
        chain_table(&root, &example, Vec::new()),
        Duration::from_millis(2_100),
        Some(Rcode::SERVFAIL),
    )
    .await;
    let upstreams = vec![bogus, failing];
    let service = racing_with(
        &upstreams,
        &[true, true],
        Settings {
            forwarding: patient(
                upstreams.clone(),
                Duration::from_secs(5),
                Duration::from_secs(8),
                2,
            ),
            dnssec: Some(validating(root.anchor())),
            ..settings()
        },
    );
    let mut cd = query_for(b"\x03www\x07example\x00", RecordType::A);
    cd[3] |= 0x10;
    let reply = answer_from(&service, &cd).await;
    assert_eq!(
        reply.rcode(),
        Rcode::NOERROR,
        "a client with CD gets the data"
    );
    let address = reply
        .answers
        .iter()
        .find(|record| matches!(record.rdata, RData::A(_)))
        .expect("the Bogus address");
    assert_eq!(address.ttl.seconds(), 1, "aged for its wait");
}

/// [`scripted_after`], which notifies `sent` after each reply goes out, so a test can wait for
/// the reply rather than for a timer.
async fn noted_after(
    table: std::collections::HashMap<(String, RecordType), Vec<Record<'static>>>,
    delay: Duration,
) -> (Upstream, Arc<tokio::sync::Notify>) {
    let socket = Arc::new(tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap());
    let local = socket.local_addr().unwrap();
    let asked: Arc<Mutex<Vec<(String, RecordType)>>> = Arc::default();
    let sent = Arc::new(tokio::sync::Notify::new());
    let noted = Arc::clone(&sent);
    let table = Arc::new(table);
    tokio::spawn(async move {
        let mut buffer = vec![0u8; 4096];
        while let Ok((len, from)) = socket.recv_from(&mut buffer).await {
            if crate::not_a_query(&buffer[..len]) {
                continue;
            }
            let Some(out) = scripted_reply(&table, &[], &asked, &buffer[..len]) else {
                continue;
            };
            let (socket, noted) = (Arc::clone(&socket), Arc::clone(&noted));
            tokio::spawn(async move {
                tokio::time::sleep(delay).await;
                let _ = socket.send_to(&out, from).await;
                noted.notify_one();
            });
        }
    });
    (Upstream::udp([local]), sent)
}

/// Whether the cache of `service` holds a failure entry of `request` on the ordinary route,
/// which is what a recheck entry is.
fn holds_failure(service: &DnsService, request: &Request<'_>) -> bool {
    let policy = service.inner.policy.load_full();
    let forwarder = policy.forwarder.clone().unwrap();
    service
        .look(request, &policy, &forwarder, None)
        .is_some_and(|found| found.negative() == Some("failed"))
}

/// The reply that goes out where no candidate passes is aged to the moment it goes out: the
/// whole seconds since its arrival, less the seconds its judgement took off already. With the
/// moments set by hand: a lifetime of one second judged at 0.6 s and sent at 1.2 s leaves with
/// none; one of five judged at 1.7 s (one second off) and sent at 2.2 s leaves with three;
/// judged at 1.4 s and sent at 1.9 s it keeps four; a lifetime of zero stays zero; an authority
/// record of ten sent at 3.5 s has seven; and an answer of this server, with no moment of
/// arrival, stays as it is. Breaks: subtract the wait since the judgement alone (the first case
/// keeps one second); subtract the whole time since the arrival again (the second leaves with
/// two).
#[test]
fn a_fallback_reply_ages_by_whole_seconds_since_its_arrival() {
    let arrived = Instant::now();
    let after = |millis: u64| arrived + Duration::from_millis(millis);
    let record = |ttl: u32| Record {
        ttl: Ttl::new(ttl).unwrap(),
        ..a_record("www.example")
    };
    let answer = |records: Vec<Record<'static>>, authorities: Vec<Record<'static>>| Answer {
        arrived: Some(arrived),
        records,
        authorities,
        ..Answer::code(Rcode::NOERROR)
    };
    let ttls = |answer: &Answer<'_>| -> (Vec<u32>, Vec<u32>) {
        (
            answer.records.iter().map(|r| r.ttl.seconds()).collect(),
            answer.authorities.iter().map(|r| r.ttl.seconds()).collect(),
        )
    };
    let cases = [
        (1, 0, 1_200, 0),
        (5, 1, 2_200, 3),
        (5, 1, 1_900, 4),
        (0, 0, 2_500, 0),
    ];
    for (ttl, judged_off, sent, left) in cases {
        // The judgement took its seconds off already.
        let judged = answer(vec![record(ttl - judged_off)], Vec::new());
        let aged = aged_to(judged, judged_off, after(sent));
        assert_eq!(
            ttls(&aged),
            (vec![left], Vec::new()),
            "{ttl} {judged_off} {sent}"
        );
    }
    let aged = aged_to(answer(Vec::new(), vec![record(10)]), 0, after(3_500));
    assert_eq!(ttls(&aged), (Vec::new(), vec![7]), "the authority section");
    let ours = Answer {
        arrived: None,
        records: vec![record(5)],
        ..Answer::code(Rcode::NOERROR)
    };
    assert_eq!(ttls(&aged_to(ours, 0, after(9_000))), (vec![5], Vec::new()));
}

/// Behind stale data, a race whose second candidate ran out of the share that the first left
/// writes no recheck entry: its answer is spent, a failure of this question and not of the
/// name, so the stale answer stays and nothing holds the name. A seed question puts a Secure
/// answer of one second in the cache, which is stale a moment later, and then the fast server
/// spends 15 of the 16 failed crypto calls. Break: write the recheck entry for a spent answer
/// behind stale data.
#[tokio::test]
async fn a_spent_race_writes_no_recheck_entry_behind_stale_data() {
    let root = resolver::testing::Signed::around_now(".");
    let example = resolver::testing::Signed::around_now("example");
    let mut fast_www = signed_behind(
        &example,
        "www.example",
        300,
        RData::Cname(name_of("two.example")),
        7,
        true,
    );
    fast_www.extend(signed_behind(
        &example,
        "two.example",
        300,
        RData::A([192, 0, 2, 8].into()),
        8,
        false,
    ));
    let short = signed_behind(
        &example,
        "www.example",
        1,
        RData::A([192, 0, 2, 7].into()),
        0,
        true,
    );
    let fast_table: Table = Arc::new(Mutex::new(chain_table(&root, &example, fast_www)));
    let slow_table: Table = Arc::new(Mutex::new(chain_table(&root, &example, short)));
    let (fast, _, quiet) = staged(fast_table, Duration::ZERO, None).await;
    quiet.store(true, std::sync::atomic::Ordering::SeqCst);
    let (slow, ..) = staged(Arc::clone(&slow_table), Duration::from_millis(100), None).await;
    let service = racing(
        vec![fast, slow],
        Concurrency::Two,
        Some(validating(root.anchor())),
    );
    let stale =
        cache::StaleLimits::new(Ttl::new(60).unwrap(), Ttl::new(30).unwrap()).expect("limits");
    service
        .inner
        .cache
        .reload(TtlLimits::default(), stale, Cache::DEFAULT_BYTES);
    let policy = service.inner.policy.load_full();
    let forwarder = policy.forwarder.clone().unwrap();
    let client = std::net::IpAddr::from([192, 0, 2, 1]);
    let (request, clock) = (www_request(), crate::stop::Clock::new());
    let fetch = || {
        service.fetch(
            &forwarder,
            &request,
            false,
            Arc::clone(&policy),
            Trigger::Query { client },
            None,
            &clock,
        )
    };
    assert_eq!(fetch().await.rcode, Rcode::NOERROR, "the seed");
    tokio::time::sleep(Duration::from_millis(1_200)).await;
    *slow_table.lock().unwrap() = chain_table(
        &root,
        &example,
        signed_behind(
            &example,
            "www.example",
            300,
            RData::A([192, 0, 2, 7].into()),
            2,
            true,
        ),
    );
    quiet.store(false, std::sync::atomic::Ordering::SeqCst);
    let answer = fetch().await;
    assert_eq!((answer.rcode, answer.spent), (Rcode::SERVFAIL, true));
    assert!(
        service.stale(&www_request(), &policy, &forwarder).is_some(),
        "the stale answer stands"
    );
    assert!(!holds_failure(&service, &www_request()), "no recheck entry");
}

/// Where the route does not validate, a race takes the two paths of today after it ends. Behind
/// stale data, every member silent writes the recheck entry of RFC 8767 section 5. A query with
/// DNSSEC OK bypasses the cache on such a route: every member silent writes no entry, the
/// failure is costly for the question, and the next question of the same client is held off, so
/// nobody hears it; a later half past its deadline is spent and costly for the machine, which
/// holds nobody off. Breaks: no recheck entry where the refresh failed; no cost of the question
/// on the bypass path.
#[tokio::test]
async fn a_race_on_a_route_that_does_not_validate_keeps_the_cache_rules() {
    let short = Record {
        ttl: Ttl::new(1).unwrap(),
        ..a_record("www.example")
    };
    let table = || {
        Arc::new(Mutex::new(std::collections::HashMap::from([(
            ("www.example.".to_string(), RecordType::A),
            vec![short.clone()],
        )])))
    };
    let pair = || async {
        let (one, one_asked, one_quiet) = staged(table(), Duration::ZERO, None).await;
        let (two, two_asked, two_quiet) = staged(table(), Duration::from_millis(20), None).await;
        let upstreams = vec![one, two];
        let service = racing_with(
            &upstreams,
            &[true, true],
            Settings {
                forwarding: patient(
                    upstreams.clone(),
                    Duration::from_millis(300),
                    Duration::from_secs(1),
                    0,
                ),
                ..settings()
            },
        );
        let silence = move || {
            one_quiet.store(true, std::sync::atomic::Ordering::SeqCst);
            two_quiet.store(true, std::sync::atomic::Ordering::SeqCst);
        };
        let heard = move || one_asked.lock().unwrap().len() + two_asked.lock().unwrap().len();
        (service, silence, heard)
    };
    let client = std::net::IpAddr::from([192, 0, 2, 1]);
    let dnssec_ok = Request {
        dnssec_ok: true,
        ..www_request()
    };

    let (service, silence, _) = pair().await;
    let stale =
        cache::StaleLimits::new(Ttl::new(60).unwrap(), Ttl::new(30).unwrap()).expect("limits");
    service
        .inner
        .cache
        .reload(TtlLimits::default(), stale, Cache::DEFAULT_BYTES);
    let policy = service.inner.policy.load_full();
    let forwarder = policy.forwarder.clone().unwrap();
    let fetch = |request: Request<'static>, bypass: bool, spend: Option<Spend>| {
        let (service, policy, forwarder) =
            (service.clone(), Arc::clone(&policy), Arc::clone(&forwarder));
        async move {
            service
                .fetch(
                    &forwarder,
                    &request,
                    bypass,
                    policy,
                    Trigger::Query { client },
                    spend.as_ref(),
                    &crate::stop::Clock::new(),
                )
                .await
        }
    };
    assert_eq!(
        fetch(www_request(), false, None).await.rcode,
        Rcode::NOERROR
    );
    tokio::time::sleep(Duration::from_millis(1_200)).await;
    silence();
    let failed = fetch(www_request(), false, None).await;
    assert!(failed.failed);
    assert!(holds_failure(&service, &www_request()), "the recheck entry");

    let (service, silence, _) = pair().await;
    silence();
    let policy = service.inner.policy.load_full();
    let forwarder = policy.forwarder.clone().unwrap();
    let bypassed = service
        .fetch(
            &forwarder,
            &dnssec_ok,
            true,
            Arc::clone(&policy),
            Trigger::Query { client },
            None,
            &crate::stop::Clock::new(),
        )
        .await;
    assert_eq!(
        (bypassed.failed, bypassed.costly),
        (true, Some(Cost::Question))
    );
    assert!(
        !holds_failure(&service, &www_request()),
        "the bypass writes nothing"
    );
    let late = Spend::until(tokio::time::Instant::now());
    late.follow();
    let spent = service
        .fetch(
            &forwarder,
            &dnssec_ok,
            true,
            Arc::clone(&policy),
            Trigger::Query { client },
            Some(&late),
            &crate::stop::Clock::new(),
        )
        .await;
    assert_eq!((spent.spent, spent.costly), (true, Some(Cost::Machine)));

    let (service, silence, heard_now) = pair().await;
    silence();
    let query = query_with_dnssec_ok(b"\x03www\x07example\x00", RecordType::A);
    assert_eq!(answer_from(&service, &query).await.rcode(), Rcode::SERVFAIL);
    let asked = heard_now();
    assert_eq!(answer_from(&service, &query).await.rcode(), Rcode::SERVFAIL);
    assert_eq!(heard_now(), asked, "the prefix of the client is held off");
}

/// The reply of the upstream of `service` to `request`, as the resolution of its forwarder
/// takes it, before any judgement.
async fn upstream_reply(service: &DnsService, request: &Request<'_>) -> Message<'static> {
    let policy = service.inner.policy.load_full();
    let forwarder = policy.forwarder.clone().unwrap();
    forwarder
        .resolution
        .resolve(request, &forwarder.upstreams, &forwarder.health)
        .await
        .unwrap()
}

/// `Forwarder::judge` types each way a reply fails, and ages a reply from when it arrived. On a
/// validating forward:
///
/// - a Secure reply passes, and a reply that arrived 30 s before its judgement has its TTL of
///   300 aged to 270 or 269, against 299 or 300 for one judged at once, and each answer keeps
///   the arrival it was given;
/// - a reply with a changed record is `Bogus`, and one with SERVFAIL is `Code`;
/// - a chase with its deadline spent gives no verdict, `Unjudged(Late)`, whose answer says that
///   nothing answered in time, and the same with `alone` is `Spent`, which says so too;
/// - a chase whose share of the budget is spent is Bogus by the budget, `Bogus`, and the same
///   with `alone` is `Spent`, with the answer of `spent()`.
///
/// Breaks: age from the moment of the judgement (the waited one keeps 300); give the answer
/// the moment of the judgement as its arrival; type a failure code as `None`; ignore `alone`
/// (no `Spent`).
#[tokio::test]
async fn a_judged_reply_says_why_it_fails() {
    let request = Request::new(Question {
        name: Name::from_text("www.example").unwrap(),
        qtype: RecordType::A,
        qclass: Class::IN,
    });
    let (service, _) =
        signed_forwarding(|example| example.sign(vec![a_record("www.example")])).await;
    let policy = service.inner.policy.load_full();
    let forwarder = policy.forwarder.clone().unwrap();
    let judge = |reply: Message<'static>,
                 arrived: Instant,
                 judging: Judging,
                 alone: bool,
                 spend: Option<Arc<Spend>>| {
        let (forwarder, policy, request) = (&forwarder, &policy, &request);
        async move {
            forwarder
                .judge(
                    reply,
                    arrived,
                    &judging,
                    alone,
                    request,
                    (policy, &crate::stop::Clock::new()),
                    None,
                    spend.as_deref(),
                    &mut resolver::Path::off(),
                )
                .await
        }
    };
    let ttl = |judged: &ForwardJudged| judged.answer.records[0].ttl.seconds();
    let reply = upstream_reply(&service, &request).await;

    // Bounds rather than one value, because a second of the clock can pass during a judgement,
    // and the arrival as given.
    let at = Instant::now();
    let now = judge(
        reply.clone(),
        at,
        forwarder.judging(None, true),
        false,
        None,
    )
    .await;
    assert_eq!(now.failure, None);
    assert!(ttl(&now) >= 299, "aged {}", ttl(&now));
    assert_eq!(now.answer.arrived, Some(at));
    let earlier = Instant::now().checked_sub(Duration::from_secs(30)).unwrap();
    let waited = judge(
        reply.clone(),
        earlier,
        forwarder.judging(None, true),
        false,
        None,
    )
    .await;
    assert_eq!(waited.failure, None);
    assert!((269..=270).contains(&ttl(&waited)), "aged {}", ttl(&waited));
    assert_eq!(waited.answer.arrived, Some(earlier));

    let mut failing = reply.clone();
    failing.set_rcode(Rcode::SERVFAIL);
    let coded = judge(
        failing,
        Instant::now(),
        forwarder.judging(None, true),
        false,
        None,
    )
    .await;
    assert_eq!(coded.failure, Some(Failure::Code));

    let late = || Judging {
        deadline: tokio::time::Instant::now(),
        ..forwarder.judging(None, true)
    };
    let unknown = judge(reply.clone(), Instant::now(), late(), false, None).await;
    assert_eq!(unknown.failure, Some(Failure::Unjudged(Unjudged::Late)));
    assert!(unknown.answer.timed_out);
    let spent_late = judge(reply.clone(), Instant::now(), late(), true, None).await;
    assert_eq!(spent_late.failure, Some(Failure::Spent));
    assert!(spent_late.answer.spent);
    assert!(spent_late.answer.timed_out);

    let spent_share = || {
        let spend = Arc::new(Spend::until(
            tokio::time::Instant::now() + Duration::from_secs(10),
        ));
        spend.give_share(Spend::spent());
        spend
    };
    let budget = judge(
        reply.clone(),
        Instant::now(),
        forwarder.judging(None, true),
        false,
        Some(spent_share()),
    )
    .await;
    assert_eq!(budget.failure, Some(Failure::Bogus));
    let alone = judge(
        reply,
        Instant::now(),
        forwarder.judging(None, true),
        true,
        Some(spent_share()),
    )
    .await;
    assert_eq!(alone.failure, Some(Failure::Spent));
    assert!(alone.answer.spent);
    assert!(
        !alone.answer.timed_out,
        "a budget that ran out is no timeout"
    );

    let (service, _) = signed_forwarding(|example| {
        let mut signed = example.sign(vec![a_record("www.example")]);
        signed[0] = Record {
            rdata: RData::A([192, 0, 2, 99].into()),
            ..signed[0].clone()
        };
        signed
    })
    .await;
    let policy = service.inner.policy.load_full();
    let forwarder = policy.forwarder.clone().unwrap();
    let reply = upstream_reply(&service, &request).await;
    let bogus = forwarder
        .judge(
            reply,
            Instant::now(),
            &forwarder.judging(None, true),
            false,
            &request,
            (&policy, &crate::stop::Clock::new()),
            None,
            None,
            &mut resolver::Path::off(),
        )
        .await;
    assert_eq!(bogus.failure, Some(Failure::Bogus));
}

/// An answer that fails validation fails a lookup of the flattening task, as it is SERVFAIL to
/// a client, so its addresses never enter a flattened set. The same answer signed as it was
/// answers.
#[tokio::test]
async fn a_bogus_answer_fails_a_lookup_of_the_flattening_task() {
    let (service, _) = signed_forwarding(|example| {
        let mut signed = example.sign(vec![a_record("www.example")]);
        signed[0] = Record {
            rdata: RData::A([192, 0, 2, 99].into()),
            ..signed[0].clone()
        };
        signed
    })
    .await;
    let looked = service
        .flatten_lookup(&name_of("www.example"), RecordType::A)
        .await;
    let Lookup::Answered { rcode, answers, .. } = &looked else {
        panic!("{looked:?}");
    };
    assert_eq!((*rcode, answers.len()), (Rcode::SERVFAIL, 0), "{looked:?}");

    let (service, _) =
        signed_forwarding(|example| example.sign(vec![a_record("www.example")])).await;
    let looked = service
        .flatten_lookup(&name_of("www.example"), RecordType::A)
        .await;
    assert!(
        matches!(
            looked,
            Lookup::Answered {
                rcode: Rcode::NOERROR,
                ..
            }
        ),
        "{looked:?}"
    );
}

/// The answer of `www.example A` through `fetch`, as a client that waits asks it, with `spend`
/// as the budget of the caller.
async fn fetch_www(service: &DnsService, spend: Option<&Spend>) -> Answer<'static> {
    let policy = service.inner.policy.load_full();
    let forwarder = policy.forwarder.clone().unwrap();
    service
        .fetch(
            &forwarder,
            &www_request(),
            false,
            policy,
            Trigger::Query {
                client: std::net::IpAddr::from([192, 0, 2, 1]),
            },
            spend,
            &crate::stop::Clock::new(),
        )
        .await
}

/// The settings of a race over `upstreams` that keeps the path of each question.
fn traced_race(upstreams: &[Upstream], dnssec: Option<Arc<resolver::Validator>>) -> Settings {
    Settings {
        forwarding: patient(
            upstreams.to_vec(),
            Duration::from_secs(5),
            Duration::from_secs(8),
            0,
        ),
        dnssec,
        privacy: query_log::Privacy {
            store_names: true,
            ..query_log::Privacy::STORE_ALL
        },
        ..settings()
    }
}

/// A race that cannot start is no race. Both upstreams rest, and the rest of neither is over, so
/// the schedule gives the error before anything goes out: the answer is SERVFAIL, nobody is
/// asked, and `dns_forward_races_total` counts nothing under any outcome. Break: count `none`
/// where the race did not start.
#[tokio::test]
async fn a_race_that_cannot_start_counts_nothing() {
    let tally = browsing::Tally::default();
    let _recorder = metrics::set_default_local_recorder(&tally);
    let table = || {
        std::collections::HashMap::from([(
            ("www.example.".to_string(), RecordType::A),
            vec![a_record("www.example")],
        )])
    };
    let (one, one_asked) = scripted_after(table(), Duration::ZERO, None).await;
    let (two, two_asked) = scripted_after(table(), Duration::ZERO, None).await;
    let upstreams = vec![one, two];
    let service = racing(upstreams.clone(), Concurrency::Two, None);
    let forwarder = service.inner.policy.load().forwarder.clone().unwrap();
    let now = tokio::time::Instant::now();
    for (n, upstream) in upstreams.iter().enumerate() {
        let peer = tadoru_core::Destination::Address(socket_at(&upstream.addresses()[0]));
        let silent = |probe| {
            let heard = resolver::health::Heard::Silence(probe);
            forwarder.health.heard(n, &peer, "udp", heard, now);
        };
        for _ in 0..3 {
            silent(None);
        }
        let probe = forwarder.health.claim(n, now, Duration::from_secs(1));
        silent(Some(probe.expect("a suspect upstream is probed")));
        assert!(forwarder.health.resting(n, now));
    }

    let answer = fetch_www(&service, None).await;
    assert_eq!(answer.rcode, Rcode::SERVFAIL);
    assert_eq!(
        (
            one_asked.lock().unwrap().len(),
            two_asked.lock().unwrap().len()
        ),
        (0, 0),
        "a route at rest asks nobody"
    );
    assert_eq!(tally.total(telemetry::FORWARD_RACES), 0);
}

/// The first candidate of a race never fails alone for a share that somebody reduced, where the
/// question is not a later half: only a candidate after another does. The caller's share has one
/// question of the 24 gone. The first reply has 17 bad signatures, one more than the budget
/// allows, so its chase runs out, and that is a failure of the name: a Bogus answer, not a spent
/// one. The second server fails, so the first is the only candidate. Break: compute `alone` from
/// the share for the first candidate too (the answer is spent).
#[tokio::test]
async fn the_first_candidate_of_a_race_does_not_fail_alone() {
    let root = resolver::testing::Signed::around_now(".");
    let example = resolver::testing::Signed::around_now("example");
    let address = RData::A([192, 0, 2, 7].into());
    let table = || {
        let www = signed_behind(&example, "www.example", 300, address.clone(), 17, true);
        chain_table(&root, &example, www)
    };
    let (first, _) = scripted_after(table(), Duration::ZERO, None).await;
    let failure = Some(Rcode::SERVFAIL);
    let (second, _) = scripted_after(table(), Duration::from_millis(50), failure).await;
    let upstreams = vec![first, second];
    let service = racing(upstreams, Concurrency::Two, Some(validating(root.anchor())));
    let spend = Spend::until(tokio::time::Instant::now() + Duration::from_secs(3));
    spend.give_share(resolver::Share {
        asked: 1,
        ..resolver::Share::default()
    });
    let answer = fetch_www(&service, Some(&spend)).await;
    assert!(!answer.spent, "{answer:?}");
    assert!(crate::bogus(answer.verdict.as_ref()), "{answer:?}");
}

/// Rebinding protection logs each candidate that it refuses once. Two private addresses: two
/// lines, and none more for the one that goes out in the end. A private address and a public one:
/// one line. Two public ones: no line. Breaks: read the candidate that goes out a second time
/// (three lines for two private addresses); read no candidate while the race runs (one line).
#[tokio::test]
async fn a_race_logs_each_refused_candidate_once() {
    let private = [192, 168, 1, 10];
    let public = [203, 0, 113, 1];
    for (fast, slow, lines, rcode) in [
        (private, private, 2, Rcode::SERVFAIL),
        (private, public, 1, Rcode::NOERROR),
        (public, public, 0, Rcode::NOERROR),
    ] {
        let table = |address: [u8; 4]| {
            std::collections::HashMap::from([(
                ("www.example.".to_string(), RecordType::A),
                vec![Record {
                    rdata: RData::A(address.into()),
                    ..a_record("www.example")
                }],
            )])
        };
        let (fast, _) = scripted_after(table(fast), Duration::ZERO, None).await;
        let (slow, _) = scripted_after(table(slow), Duration::from_millis(80), None).await;
        let upstreams = vec![fast, slow];
        let service = racing_with(
            &upstreams,
            &[true, true],
            Settings {
                rebinding: tadoru_core::Rebinding::new(true, Vec::new(), Vec::new(), Vec::new()),
                ..traced_race(&upstreams, None)
            },
        );
        let (kept, _logging) = crate::capture::logging(tracing::Level::WARN);
        let answer = fetch_www(&service, None).await;
        assert_eq!(answer.rcode, rcode);
        let text = kept.text();
        assert_eq!(
            text.matches("refused an answer that points at a private address")
                .count(),
            lines,
            "{text}"
        );
    }
}

/// Rebinding protection reads no candidate whose judgement failed, until one goes out. The first
/// reply is a Bogus private address. Where the second is a Secure public one, no line is logged for
/// the first. Where the second is Bogus too, the first goes out, and its one line is of that read.
/// Break: read each candidate for rebinding as its judgement ends (one line and three lines).
#[tokio::test]
async fn a_race_reads_no_failed_judgement_for_rebinding() {
    let root = resolver::testing::Signed::around_now(".");
    let example = resolver::testing::Signed::around_now("example");
    let public = || RData::A([203, 0, 113, 1].into());
    let private = || RData::A([192, 168, 1, 10].into());
    let bogus = || {
        let mut www = signed_behind(&example, "www.example", 300, public(), 0, true);
        www[0].rdata = private();
        www
    };
    let secure = signed_behind(&example, "www.example", 300, public(), 0, true);
    for (second, lines, bogus_out) in [(secure, 0, false), (bogus(), 1, true)] {
        let table = |www| chain_table(&root, &example, www);
        let (fast, _) = scripted_after(table(bogus()), Duration::ZERO, None).await;
        let (slow, _) = scripted_after(table(second), Duration::from_millis(150), None).await;
        let upstreams = vec![fast, slow];
        let service = racing_with(
            &upstreams,
            &[true, true],
            Settings {
                rebinding: tadoru_core::Rebinding::new(true, Vec::new(), Vec::new(), Vec::new()),
                ..traced_race(&upstreams, Some(validating(root.anchor())))
            },
        );
        let service = slowed(service, &upstreams, 1);
        let (kept, _logging) = crate::capture::logging(tracing::Level::WARN);
        let answer = fetch_www(&service, None).await;
        let text = kept.text();
        assert_eq!(answer.rcode == Rcode::SERVFAIL, bogus_out, "{answer:?}");
        assert_eq!(
            text.matches("refused an answer that points at a private address")
                .count(),
            lines,
            "{text}"
        );
    }
}

/// The steps of a race in the path of the question. The reply of a candidate that did not go out
/// comes first, as a lost step, then the steps of its chase, then the reply that goes out and the
/// steps of its chase. The first candidate is Bogus and asks for the keys of `example`. The second
/// is an alias into `other`, so its own chase asks for the keys of that zone. Where the second is
/// Secure, it goes out and is last. Where it is Bogus too, the first goes out and is last. The five
/// questions of the two chases are in the share of the caller afterwards. Breaks: keep the path of
/// a judgement under the entrant of the other candidate; select no entrant.
#[tokio::test]
async fn the_path_of_a_race_ends_with_the_reply_that_goes_out() {
    use resolver::path::{Outcome, Purpose};
    let root = resolver::testing::Signed::around_now(".");
    let example = resolver::testing::Signed::around_now("example");
    let other = resolver::testing::Signed::around_now("other");
    let table = |www: Vec<Record<'static>>| {
        let mut table = chain_table(&root, &example, www);
        let ds = root.sign(vec![other.ds()]);
        table.insert(("other.".to_string(), RecordType::DS), ds);
        table.insert(("other.".to_string(), RecordType::DNSKEY), other.key_set());
        table
    };
    let forged = || RData::A([192, 0, 2, 99].into());
    let bogus = || {
        let mut www = example.sign(vec![a_record("www.example")]);
        www[0].rdata = forged();
        www
    };
    let aliased = |bogus: bool| {
        let mut target = other.sign(vec![a_record("www.other")]);
        if bogus {
            target[0].rdata = forged();
        }
        let mut www = example.sign(vec![alias("www.example", "www.other")]);
        www.extend(target);
        www
    };
    let chain = |name: &str, qtype| (0, name.to_string(), qtype, Outcome::Answer, Purpose::Chain);
    let of_first = [
        chain("example.", RecordType::DS),
        chain(".", RecordType::DNSKEY),
        chain("example.", RecordType::DNSKEY),
    ];
    let of_second = [
        chain("other.", RecordType::DS),
        chain("other.", RecordType::DNSKEY),
    ];
    let reply = |server: usize, outcome| {
        let name = "www.example.".to_string();
        (server, name, RecordType::A, outcome, Purpose::Answer)
    };
    let mut won = vec![reply(0, Outcome::Lost)];
    won.extend(of_first.clone());
    won.push(reply(1, Outcome::Answer));
    won.extend(of_second.clone());
    let mut fell_back = vec![reply(1, Outcome::Lost)];
    fell_back.extend(of_second);
    fell_back.push(reply(0, Outcome::Answer));
    fell_back.extend(of_first);

    for (second_bogus, goes_out, expected) in [(false, 1, won), (true, 0, fell_back)] {
        let (first, _) = scripted_after(table(bogus()), Duration::ZERO, None).await;
        let (second, _) = scripted_after(
            table(aliased(second_bogus)),
            Duration::from_millis(150),
            None,
        )
        .await;
        let upstreams = vec![first, second];
        let sockets: Vec<_> = upstreams
            .iter()
            .map(|upstream| socket_at(&upstream.addresses()[0]))
            .collect();
        let dir = tempfile::tempdir().unwrap();
        let telemetry = query_log(dir.path());
        let service = racing_with(
            &upstreams,
            &[true, true],
            traced_race(&upstreams, Some(validating(root.anchor()))),
        )
        .with_query_log(telemetry.log.clone());
        let service = slowed(service, &upstreams, 1);
        let spend = Spend::until(tokio::time::Instant::now() + Duration::from_secs(8));
        let answer = fetch_www(&service, Some(&spend)).await;
        assert_eq!(
            answer.upstream,
            Some(tadoru_core::Destination::Address(sockets[goes_out]))
        );
        let steps: Vec<_> = answer
            .path
            .as_deref()
            .expect("a path")
            .steps()
            .iter()
            .map(|step| {
                let server = sockets
                    .iter()
                    .position(|socket| *socket == socket_of(step))
                    .expect("an upstream of the race");
                (
                    server,
                    step.name.to_string(),
                    step.qtype,
                    step.outcome,
                    step.purpose,
                )
            })
            .collect();
        assert_eq!(steps, expected);
        assert_eq!(spend.take().asked, 5, "the questions of the two chases");
    }
}

/// A race that is dropped while it judges a candidate settles nothing. The first server holds the
/// DS question of the chase, and the second never replies, so the drop finds a judgement and an
/// exchange out. No race is counted, the exchange that was out counts for no upstream, and the
/// share that the judgement held is lost: the budget of the question reads as spent. Breaks:
/// `settle` as the first candidate arrives (the second upstream counts one choice); a judgement
/// that puts the share back where it is dropped.
#[tokio::test]
async fn a_race_dropped_while_it_judges_settles_nothing() {
    let root = resolver::testing::Signed::around_now(".");
    let example = resolver::testing::Signed::around_now("example");
    let table = || chain_table(&root, &example, example.sign(vec![a_record("www.example")]));
    let ds = ("example.".to_string(), RecordType::DS);
    let (first, _, came, _release) = held_upstream(Arc::new(Mutex::new(table())), ds, 1).await;
    let (second, second_asked, silent) =
        staged(Arc::new(Mutex::new(table())), Duration::ZERO, None).await;
    silent.store(true, std::sync::atomic::Ordering::SeqCst);
    let second_at = socket_at(&second.addresses()[0]).to_string();
    let upstreams = vec![first, second];
    let service = racing_with(
        &upstreams,
        &[true, true],
        traced_race(&upstreams, Some(validating(root.anchor()))),
    );
    let service = slowed(service, &upstreams, 1);
    // After the samples above, which count as choices too.
    let tally = browsing::Tally::default();
    let _recorder = metrics::set_default_local_recorder(&tally);

    let spend = Spend::until(tokio::time::Instant::now() + Duration::from_secs(8));
    tokio::select! {
        _ = fetch_www(&service, Some(&spend)) => panic!("the chase waits for its DS set"),
        held = tokio::time::timeout(Duration::from_secs(5), came.notified()) => {
            assert!(held.is_ok(), "the chase asked for the DS set");
        }
    }
    assert_eq!(heard(&second_asked, "www.example.", RecordType::A), 1);
    assert_eq!(tally.total(telemetry::FORWARD_RACES), 0);
    assert_eq!(
        tally.labelled(
            "dns_upstream_chosen_total",
            &[("upstream", &second_at), ("protocol", "udp")]
        ),
        0,
        "the exchange that was out"
    );
    // The reply of the first server to the question of the client.
    assert_eq!(tally.total("dns_upstream_queries_total"), 1);
    assert_eq!(spend.take().asked, 24, "a share that was lost is spent");
}
