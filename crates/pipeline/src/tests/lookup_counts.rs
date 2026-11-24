//! What a client's read of the cache counts and marks: the counters of a hit, a miss and a due
//! entry, the count of the name for admission, the claim and the mark of the prefetch, and the
//! late counter, which reads the mark.
//!
//! The entries are stored with a moment in the past, so a test makes an entry due or expired
//! without waiting out its time to live. The upstream holds its reply where a test reads the cache
//! between a refresh and its write. Each wait has a bound.

use super::*;
use tadoru_core::{CacheKey, Kept, Prefetch, Undecided, Validation};

/// What the upstream holds back.
#[derive(Clone, Copy)]
enum Hold {
    /// The reply to this name, lower case and with no final dot, until `release` is notified.
    Name(&'static str),
    /// Every reply, for as long as the test runs, so no answer replaces an entry of the cache.
    Every,
}

/// A server on loopback that answers each name of `answers` with its records, and every other
/// name with NXDOMAIN.
struct Held {
    upstream: Upstream,
    /// Notified when a held question arrives.
    came: Arc<tokio::sync::Notify>,
    /// Lets the held reply go.
    release: Arc<tokio::sync::Notify>,
}

async fn serve(answers: Vec<Record<'static>>, hold: Hold) -> Held {
    let socket = Arc::new(tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap());
    let local = socket.local_addr().unwrap();
    let came = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Notify::new());
    let (arrived, freed) = (Arc::clone(&came), Arc::clone(&release));
    tokio::spawn(async move {
        let mut buffer = vec![0u8; 4096];
        while let Ok((len, from)) = socket.recv_from(&mut buffer).await {
            if crate::not_a_query(&buffer[..len]) {
                continue;
            }
            let Ok(query) = Message::parse(&buffer[..len]) else {
                continue;
            };
            let question = query.questions[0].clone();
            let owner = question.name.to_string().to_lowercase();
            let owner = owner.trim_end_matches('.').to_owned();
            let mut reply = Message::response_to(&query, 1232).into_owned();
            reply.answers = answers
                .iter()
                .filter(|record| record.name == question.name)
                .cloned()
                .collect();
            if reply.answers.is_empty() {
                reply.set_rcode(Rcode::NXDOMAIN);
            }
            let mut out = Vec::new();
            reply.write(&mut out).unwrap();
            match hold {
                Hold::Every => arrived.notify_one(),
                Hold::Name(held) if held == owner => {
                    arrived.notify_one();
                    let (socket, freed) = (Arc::clone(&socket), Arc::clone(&freed));
                    tokio::spawn(async move {
                        freed.notified().await;
                        let _ = socket.send_to(&out, from).await;
                    });
                }
                Hold::Name(_) => {
                    let _ = socket.send_to(&out, from).await;
                }
            }
        }
    });
    Held {
        upstream: Upstream::udp([local]),
        came,
        release,
    }
}

/// An address of `owner`, for `ttl` seconds.
fn address(owner: &str, ttl: u32) -> Record<'static> {
    Record::new(
        name_of(owner),
        Class::IN,
        Ttl::new(ttl).unwrap(),
        RData::A([192, 0, 2, 9].into()),
    )
}

/// One attempt with a long deadline, so no question ends in a failure while a test runs.
fn patient() -> Resolution {
    Resolution::new(
        resolver::UpstreamClient::new().with_timeout(Duration::from_secs(20)),
        resolver::RetryPolicy {
            deadline: Duration::from_secs(20),
            max_retries: 0,
            ..resolver::RetryPolicy::default()
        },
    )
}

/// The wire form of `text`.
fn wire(text: &str) -> Vec<u8> {
    let mut out = Vec::new();
    name_of(text).write(&mut out);
    out
}

/// What the cache of `service` holds under A at `owner`, in the part of the route of the server.
fn peek(service: &DnsService, owner: &str) -> cache::Peek {
    let policy = service.inner.policy.load_full();
    let forwarder = policy.forwarder.clone().unwrap();
    let partition = forwarder.partition(policy.cache_generation);
    let owner = name_of(owner);
    let key = CacheKey::borrowing(&owner, Class::IN, &partition);
    service
        .inner
        .cache
        .peek(&key, RecordType::A, Instant::now())
        .expect("the cache holds the name")
}

/// How often the admission policy of the cache of `service` saw `owner` asked.
fn times_asked(service: &DnsService, owner: &str) -> u8 {
    let policy = service.inner.policy.load_full();
    let forwarder = policy.forwarder.clone().unwrap();
    let partition = forwarder.partition(policy.cache_generation);
    let owner = name_of(owner);
    service
        .inner
        .cache
        .times_asked(&CacheKey::borrowing(&owner, Class::IN, &partition))
}

/// Store `set` in the part of the route of the server, as it arrived at `at`.
fn store(service: &DnsService, set: RecordSet, kept: Kept, at: Instant) {
    let policy = service.inner.policy.load_full();
    let forwarder = policy.forwarder.clone().unwrap();
    assert!(service.inner.cache.insert(
        forwarder.partition(policy.cache_generation),
        set,
        kept,
        at
    ));
}

/// Wait up to five seconds for `done`, looking every ten milliseconds.
async fn until(what: &str, done: impl Fn() -> bool) {
    let until = Instant::now() + Duration::from_secs(5);
    while !done() {
        assert!(Instant::now() < until, "waited five seconds for {what}");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// A fresh hit, a hit of a denial, a miss and a due hit, each with the counters it moves, the
/// count of its name for admission, and the claim and the mark of its entry. The refresh of the
/// due hit is held upstream while the test reads the old entry, and then it lands.
/// Break: drop the mark of the read, count the name twice in the read, or claim nothing.
#[test]
fn a_hit_a_miss_and_a_due_entry_count_hand_values() {
    let tally = super::browsing::Tally::default();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime");
    metrics::with_local_recorder(&tally, || {
        runtime.block_on(async {
            let held = serve(
                vec![address("new.example", 300), address("due.example", 300)],
                Hold::Name("due.example"),
            )
            .await;
            let service = DnsService::new().built_with(Settings {
                forwarding: Forwarding {
                    resolution: patient(),
                    ..Forwarding::to(vec![held.upstream.clone()])
                },
                prefetch: Prefetch::new(50, Ttl::new(1).unwrap()),
                ..settings()
            });
            let now = Instant::now();
            let set = |owner: &str, ttl: u32| RecordSet::new(vec![address(owner, ttl)]).unwrap();
            store(&service, set("www.example", 300), Kept::UNCHECKED, now);
            // 4 of 10 seconds left, inside the last half.
            let due_since = now - Duration::from_secs(6);
            store(&service, set("due.example", 10), Kept::UNCHECKED, due_since);
            let policy = service.inner.policy.load_full();
            let forwarder = policy.forwarder.clone().unwrap();
            assert!(service.inner.cache.deny(
                forwarder.partition(policy.cache_generation),
                &tadoru_core::NegativeAnswer {
                    name: name_of("nx.example"),
                    class: Class::IN,
                    rtype: None,
                    denial: tadoru_core::Denial::new(Record::new(
                        name_of("example"),
                        Class::IN,
                        Ttl::new(300).unwrap(),
                        RData::Soa(dns_proto::Soa {
                            mname: name_of("ns.example"),
                            rname: name_of("admin.example"),
                            serial: dns_proto::Serial::new(1),
                            refresh: 1,
                            retry: 1,
                            expire: 1,
                            minimum: 300,
                        }),
                    )),
                    ttl: Ttl::new(300).unwrap(),
                },
                Kept::UNCHECKED,
                now,
            ));
            let ask = |text: &str| {
                let query = query_for(&wire(text), RecordType::A);
                let service = &service;
                async move { answer_from(service, &query).await.rcode() }
            };
            let hits = || tally.of(cache::telemetry::HITS, None);
            let misses = || tally.of(cache::telemetry::MISSES, None);

            assert_eq!(ask("www.example").await, Rcode::NOERROR);
            assert_eq!((hits(), misses()), (1, 0), "a fresh hit");
            let www = peek(&service, "www.example");
            assert!(www.asked && !www.claimed, "{www:?}");
            assert_eq!(times_asked(&service, "www.example"), 1);

            assert_eq!(ask("nx.example").await, Rcode::NXDOMAIN);
            assert_eq!((hits(), misses()), (2, 0), "a hit of a denial");
            let nx = tally.of(cache::telemetry::NEGATIVE_HITS, Some(("kind", "nxdomain")));
            assert_eq!(nx, 1);

            assert_eq!(ask("new.example").await, Rcode::NOERROR);
            assert_eq!((hits(), misses()), (2, 1), "a miss");
            assert_eq!(times_asked(&service, "new.example"), 1);

            let old = peek(&service, "due.example");
            assert!(!old.claimed && !old.asked);
            assert_eq!(ask("due.example").await, Rcode::NOERROR);
            assert_eq!((hits(), misses()), (3, 1), "a due hit is a hit");
            tokio::time::timeout(Duration::from_secs(5), held.came.notified())
                .await
                .expect("the refresh asked upstream");
            // The reply is held, so this is the entry that the hit read.
            let read = peek(&service, "due.example");
            assert_eq!(read.expires_at, old.expires_at, "the old entry");
            assert!(read.claimed && read.asked, "{read:?}");
            assert_eq!(times_asked(&service, "due.example"), 1);
            held.release.notify_one();
            let refreshed = || {
                tally.labelled(
                    cache::telemetry::REFRESHES,
                    &[("trigger", "prefetch"), ("outcome", "refreshed")],
                )
            };
            until("the refresh", || refreshed() == 1).await;
            let new = peek(&service, "due.example");
            assert!(
                new.expires_at > old.expires_at,
                "the refresh replaced the entry"
            );
            assert!(!new.claimed && !new.asked, "a new write starts clear");

            assert_eq!(tally.total(cache::telemetry::REFRESHES), 1);
            assert_eq!(tally.total(cache::telemetry::STALE_SERVED), 0);
            assert_eq!(tally.total(cache::telemetry::PREFETCH_SKIPPED), 0);
            assert_eq!(tally.total(cache::telemetry::PREFETCH_LATE), 0);
            assert_eq!((hits(), misses()), (3, 1));
        });
    });
}

/// An entry that the clock gate made is a miss once the gate trusts the clock, so a client's read
/// of it marks nothing, and the misses of the name after its end count no late prefetch. While the
/// gate holds the clock, the same entry is a hit and it is marked, and each miss after its end
/// counts one, which is why a wrong mark costs a count for every miss. Nothing replaces the entry,
/// because the upstream holds every reply.
///
/// The query reads the entry with 30 of its 30 seconds left, far from its end and from its due
/// window, so the time the test takes changes nothing. The late counter reads `resolver::due_at`
/// at the moment of a miss, and counts where the chain is asked and expired. The test reads it at a
/// moment of its own choice past the end of the entry, three times, as three misses would.
/// Break: mark the answer of the read without the test of the state that the reader drops.
#[test]
fn an_entry_the_clock_gate_drops_is_not_marked_and_counts_no_late_miss() {
    for trusted in [true, false] {
        let tally = super::browsing::Tally::default();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("a runtime");
        metrics::with_local_recorder(&tally, || {
            runtime.block_on(async {
                let held = serve(Vec::new(), Hold::Every).await;
                // Trusted: a window that ended and a witness. Held: a window of ten minutes and no
                // witness, so the gate gives grace and keeps the entries it made.
                let window = Duration::from_secs(if trusted { 0 } else { 600 });
                let clock =
                    tadoru_core::ClockGate::new(std::time::UNIX_EPOCH, Instant::now(), window);
                if trusted {
                    clock.witness();
                }
                let validator = Arc::new(resolver::Validator {
                    clock: Arc::new(clock),
                    ..resolver::Validator::clone(&validating(resolver::TrustAnchors::built_in(
                        std::time::SystemTime::now(),
                    )))
                });
                let service = DnsService::new().built_with(Settings {
                    forwarding: Forwarding {
                        resolution: patient(),
                        ..Forwarding::to(vec![held.upstream.clone()])
                    },
                    dnssec: Some(validator),
                    // Due in the last hundredth of a life, so the read does not claim.
                    prefetch: Prefetch::new(1, Ttl::new(1).unwrap()),
                    ..settings()
                });
                let gate = Validation::Indeterminate(Undecided::Clock);
                // 30 seconds stored, all of them left.
                let set = RecordSet::new(vec![address("www.example", 30)]).unwrap();
                let stored = Instant::now();
                store(&service, set, gate.kept().unwrap(), stored);
                let misses = || tally.of(cache::telemetry::MISSES, None);
                let query = query_for(&wire("www.example"), RecordType::A);
                let asking = {
                    let (service, query) = (service.clone(), query.clone());
                    tokio::spawn(async move {
                        let mut out = Vec::new();
                        service
                            .handle(&query, context(Transport::Udp), &mut out)
                            .await;
                    })
                };
                if trusted {
                    // The upstream holds the question of the miss for as long as the test runs.
                    until("the miss of the dropped entry", || misses() == 1).await;
                } else {
                    tokio::time::timeout(Duration::from_secs(5), asking)
                        .await
                        .expect("a hit answers at once")
                        .unwrap();
                    assert_eq!(misses(), 0, "the gate keeps its entry");
                }
                let read = peek(&service, "www.example");
                assert!(read.live && !read.claimed, "{read:?}");
                assert_eq!(read.asked, !trusted, "{read:?}");
                assert_eq!(tally.of(cache::telemetry::PREFETCH_LATE, None), 0);

                // Three misses past the end of the entry, which nothing replaced.
                let policy = service.inner.policy.load_full();
                let forwarder = policy.forwarder.clone().unwrap();
                let rule = policy.settings.prefetch.unwrap();
                let question = Message::parse(&query).unwrap().questions[0].clone();
                let past = stored + Duration::from_secs(31);
                let late: Vec<bool> = (0..3)
                    .map(|_| {
                        resolver::due_at(
                            &service.inner.cache,
                            &question,
                            forwarder.partition(policy.cache_generation),
                            rule,
                            past,
                        )
                        .is_some_and(|due| due.asked && due.expired)
                    })
                    .collect();
                assert_eq!(late, [!trusted; 3], "trusted {trusted}");
            });
        });
    }
}
