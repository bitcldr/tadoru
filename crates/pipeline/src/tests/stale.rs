use super::*;
use std::sync::atomic::{AtomicBool, AtomicU8};

/// What the upstream does with the next query.
const ANSWER: u8 = 0;
const SILENT: u8 = 1;
const FAIL: u8 = 2;

/// An upstream that answers an address with a lifetime of one second, stays silent, or
/// answers SERVFAIL, as `mode` says, and counts every query it receives.
async fn switchable(address: [u8; 4]) -> (Upstream, Arc<AtomicU8>, Arc<AtomicUsize>) {
    let socket = tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
    let local = socket.local_addr().unwrap();
    let mode = Arc::new(AtomicU8::new(ANSWER));
    let asked = Arc::new(AtomicUsize::new(0));
    let (reading, counting) = (Arc::clone(&mode), Arc::clone(&asked));
    let answered = Arc::new(std::sync::Mutex::new(address));
    tokio::spawn(async move {
        let mut buffer = vec![0u8; 4096];
        while let Ok((len, from)) = socket.recv_from(&mut buffer).await {
            if crate::not_a_query(&buffer[..len]) {
                continue;
            }
            counting.fetch_add(1, Ordering::SeqCst);
            let Ok(query) = Message::parse(&buffer[..len]) else {
                continue;
            };
            let mut reply = Message::response_to(&query, 1232).into_owned();
            match reading.load(Ordering::SeqCst) {
                SILENT => continue,
                FAIL => reply.set_rcode(Rcode::SERVFAIL),
                _ => reply.answers.push(Record {
                    name: query.questions[0].name.clone().into_owned(),
                    class: Class::IN,
                    ttl: Ttl::new(1).unwrap(),
                    rdata: RData::A((*answered.lock().unwrap()).into()),
                }),
            }
            let mut out = Vec::new();
            reply.write(&mut out).unwrap();
            let _ = socket.send_to(&out, from).await;
        }
    });
    (Upstream::udp([local]), mode, asked)
}

/// A service forwarding to `upstream`, with serve-stale on where `on` says and a wait of 200
/// milliseconds. The forwarder makes one attempt of 100 milliseconds, so a failed refresh
/// ends inside the wait rather than retrying past it.
pub(super) fn serving_stale(upstream: Upstream, on: bool) -> DnsService {
    serving_stale_within(upstream, on, Duration::from_millis(100))
}

/// The same, with one attempt of `attempt`. A second or longer outlasts the wait, so the
/// wait ends first.
fn serving_stale_within(upstream: Upstream, on: bool, attempt: Duration) -> DnsService {
    let resolution = Resolution::new(
        resolver::UpstreamClient::new().with_timeout(attempt),
        resolver::RetryPolicy {
            deadline: attempt + Duration::from_millis(50),
            max_retries: 0,
            ..resolver::RetryPolicy::default()
        },
    );
    let service = DnsService::new().built_with(Settings {
        forwarding: Forwarding {
            resolution,
            ..Forwarding::to(vec![upstream])
        },
        stale_wait: Duration::from_millis(200),
        ..settings()
    });
    let stale = match on {
        true => cache::StaleLimits::new(Ttl::new(60).unwrap(), Ttl::new(30).unwrap()).unwrap(),
        false => cache::StaleLimits::OFF,
    };
    service
        .inner
        .cache
        .reload(TtlLimits::default(), stale, Cache::DEFAULT_BYTES);
    service
}

async fn ask(service: &DnsService) -> Message<'static> {
    let mut out = Vec::new();
    service
        .handle(
            &query_for(b"\x03www\x07example\x03com\x00", RecordType::A),
            context(Transport::Udp),
            &mut out,
        )
        .await;
    Message::parse(&out).unwrap().into_owned()
}

fn address_in(reply: &Message<'_>) -> Option<(std::net::Ipv4Addr, u32)> {
    reply.answers.iter().find_map(|record| match record.rdata {
        RData::A(address) => Some((address, record.ttl.seconds())),
        _ => None,
    })
}

/// An upstream that answers an address with a lifetime of one second, at once while
/// `holding` is false, and only after `release` is notified while it is true. It counts
/// every query it receives.
async fn held_back(
    address: [u8; 4],
) -> (
    Upstream,
    Arc<AtomicBool>,
    Arc<tokio::sync::Notify>,
    Arc<AtomicUsize>,
) {
    let socket = Arc::new(tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap());
    let local = socket.local_addr().unwrap();
    let holding = Arc::new(AtomicBool::new(false));
    let release = Arc::new(tokio::sync::Notify::new());
    let asked = Arc::new(AtomicUsize::new(0));
    let (held, released, counting) = (
        Arc::clone(&holding),
        Arc::clone(&release),
        Arc::clone(&asked),
    );
    tokio::spawn(async move {
        let mut buffer = vec![0u8; 4096];
        while let Ok((len, from)) = socket.recv_from(&mut buffer).await {
            if crate::not_a_query(&buffer[..len]) {
                continue;
            }
            let Ok(query) = Message::parse(&buffer[..len]).map(Message::into_owned) else {
                continue;
            };
            let hold = held.load(Ordering::SeqCst);
            let (socket, released) = (Arc::clone(&socket), Arc::clone(&released));
            counting.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                if hold {
                    released.notified().await;
                }
                let mut reply = Message::response_to(&query, 1232).into_owned();
                reply.answers.push(Record {
                    name: query.questions[0].name.clone().into_owned(),
                    class: Class::IN,
                    ttl: Ttl::new(1).unwrap(),
                    rdata: RData::A(address.into()),
                });
                let mut out = Vec::new();
                reply.write(&mut out).unwrap();
                let _ = socket.send_to(&out, from).await;
            });
        }
    });
    (Upstream::udp([local]), holding, release, asked)
}

/// A flush while a stale name is refreshed drops the refresh's write. The reply is held
/// until the flush is done, so the write comes after it, and the client meanwhile gets the
/// stale answer, which shows the refresh was a stale one.
#[tokio::test]
async fn a_flush_during_a_refresh_drops_its_write() {
    let (upstream, holding, release, asked) = held_back([192, 0, 2, 7]).await;
    let service = serving_stale_within(upstream, true, Duration::from_secs(2));
    assert_eq!(ask(&service).await.rcode(), Rcode::NOERROR);
    tokio::time::sleep(Duration::from_millis(1_100)).await;
    holding.store(true, Ordering::SeqCst);

    let asking = {
        let service = service.clone();
        tokio::spawn(async move { ask(&service).await })
    };
    while asked.load(Ordering::SeqCst) < 2 {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let name = Name::from_text("www.example.com").unwrap();
    service.flush(&cached::Flush::Name(name));
    let reply = asking.await.unwrap();
    assert_eq!(
        address_in(&reply),
        Some(([192, 0, 2, 7].into(), 30)),
        "the stale answer after the wait"
    );
    assert!(
        service.inner.cache.is_empty(),
        "the flush left the stale entry"
    );

    release.notify_one();
    // The refresh answers now, after the flush, and must store nothing.
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(
        service.inner.cache.is_empty(),
        "the refresh stored after the flush"
    );
}

/// A prefetch claim does not stop a stale read or a stale refresh. The entry was claimed, it
/// expired, and the upstream went silent: the next query gets the stale answer, and the
/// upstream saw the refresh.
#[tokio::test]
async fn a_claim_does_not_stop_a_stale_refresh() {
    let (upstream, mode, asked) = switchable([192, 0, 2, 7]).await;
    let service = serving_stale(upstream, true);
    assert_eq!(ask(&service).await.rcode(), Rcode::NOERROR);
    let key = tadoru_core::CacheKey::new(
        Name::from_text("www.example.com").unwrap(),
        Class::IN,
        service.cache_generation(),
    );
    let now = Instant::now();
    let peeked = service
        .inner
        .cache
        .peek(&key, RecordType::A, now)
        .expect("the entry");
    assert!(
        service
            .inner
            .cache
            .claim(&key, RecordType::A, peeked.expires_at, now)
    );
    // The claim's prefetch failed: nothing refreshed the entry, and it expired.
    tokio::time::sleep(Duration::from_millis(1_100)).await;
    mode.store(SILENT, Ordering::SeqCst);

    let before = asked.load(Ordering::SeqCst);
    let reply = ask(&service).await;
    assert_eq!(
        address_in(&reply),
        Some(([192, 0, 2, 7].into(), 30)),
        "the stale answer"
    );
    assert_eq!(
        asked.load(Ordering::SeqCst),
        before + 1,
        "the stale entry was refreshed"
    );
}

/// An upstream outage: the answer expired, the upstream went silent, and the client gets
/// the old address with the stale answer lifetime once the wait ends.
#[tokio::test]
async fn an_outage_is_answered_stale_after_the_wait() {
    let (upstream, mode, _) = switchable([192, 0, 2, 7]).await;
    let service = serving_stale_within(upstream, true, Duration::from_secs(2));
    assert_eq!(ask(&service).await.rcode(), Rcode::NOERROR);
    tokio::time::sleep(Duration::from_millis(1_100)).await;
    mode.store(SILENT, Ordering::SeqCst);

    let started = Instant::now();
    let reply = ask(&service).await;
    assert_eq!(reply.rcode(), Rcode::NOERROR);
    assert_eq!(address_in(&reply), Some(([192, 0, 2, 7].into(), 30)));
    // The wait of 200 milliseconds ran out, and the attempt of two seconds did not.
    let took = started.elapsed();
    assert!(
        took >= Duration::from_millis(200) && took < Duration::from_secs(1),
        "{took:?}"
    );
}

/// The row of a stale answer holds a path only where the refresh of this query failed: it
/// is the work that the answer stands for. Where the wait ran out while the refresh still
/// ran, the row has none, because the refresh had not ended. Break: give the stale answer of
/// the ended wait the path of the refresh in flight, and the first row holds one. The control
/// is a refresh that fails inside the wait, whose row holds its `SERVFAIL` step.
#[tokio::test]
async fn a_stale_row_holds_the_path_of_a_failed_refresh_alone() {
    for (mode, attempt, holds) in [
        (SILENT, Duration::from_secs(2), false),
        (FAIL, Duration::from_millis(100), true),
    ] {
        let (upstream, switch, _) = switchable([192, 0, 2, 7]).await;
        let dir = tempfile::tempdir().unwrap();
        let telemetry = query_log(dir.path());
        let service =
            serving_stale_within(upstream, true, attempt).with_query_log(telemetry.log.clone());
        assert_eq!(ask(&service).await.rcode(), Rcode::NOERROR);
        tokio::time::sleep(Duration::from_millis(1_100)).await;
        switch.store(mode, Ordering::SeqCst);
        let reply = ask(&service).await;
        assert_eq!(address_in(&reply), Some(([192, 0, 2, 7].into(), 30)));

        let rows = wait_for_rows(&telemetry.store, 2);
        let stale = rows
            .iter()
            .find(|row| row.source == query_log::Source::Stale)
            .expect("a stale row");
        match holds {
            true => {
                let path = stale.path.as_deref().expect("the path of the refresh");
                assert!(path.contains(r#""answer":"SERVFAIL""#), "{path}");
            }
            false => assert_eq!(stale.path, None, "the wait ran out"),
        }
    }
}

/// A refresh that fails inside the wait sends the stale answer at once, and writes the
/// recheck entry, so the next query is answered stale with no query upstream.
#[tokio::test]
async fn a_failed_refresh_is_answered_stale_and_held() {
    let (upstream, mode, asked) = switchable([192, 0, 2, 7]).await;
    let service = serving_stale(upstream, true);
    assert_eq!(ask(&service).await.rcode(), Rcode::NOERROR);
    tokio::time::sleep(Duration::from_millis(1_100)).await;
    mode.store(FAIL, Ordering::SeqCst);

    let started = Instant::now();
    let reply = ask(&service).await;
    assert_eq!(address_in(&reply), Some(([192, 0, 2, 7].into(), 30)));
    // The SERVFAIL ended the wait early rather than the 200 milliseconds running out.
    assert!(
        started.elapsed() < Duration::from_millis(200),
        "{:?}",
        started.elapsed()
    );
    let after_refresh = asked.load(Ordering::SeqCst);
    let held = ask(&service).await;
    assert_eq!(address_in(&held), Some(([192, 0, 2, 7].into(), 30)));
    assert_eq!(
        asked.load(Ordering::SeqCst),
        after_refresh,
        "the recheck entry held the question"
    );
}

/// A refresh that answers inside the wait answers the client, fresh.
#[tokio::test]
async fn a_refresh_inside_the_wait_answers_fresh() {
    let (upstream, _, asked) = switchable([192, 0, 2, 7]).await;
    let service = serving_stale(upstream, true);
    assert_eq!(ask(&service).await.rcode(), Rcode::NOERROR);
    tokio::time::sleep(Duration::from_millis(1_100)).await;

    let reply = ask(&service).await;
    assert_eq!(address_in(&reply), Some(([192, 0, 2, 7].into(), 1)));
    assert_eq!(asked.load(Ordering::SeqCst), 2);
}

/// A query with DNSSEC OK goes past the cache in both directions, so it never gets a stale
/// answer. Found by review.
#[tokio::test]
async fn a_query_with_dnssec_ok_never_gets_a_stale_answer() {
    let (upstream, mode, _) = switchable([192, 0, 2, 7]).await;
    let service = serving_stale(upstream, true);
    assert_eq!(ask(&service).await.rcode(), Rcode::NOERROR);
    tokio::time::sleep(Duration::from_millis(1_100)).await;
    mode.store(FAIL, Ordering::SeqCst);
    let mut out = Vec::new();
    service
        .handle(
            &query_with_dnssec(b"\x03www\x07example\x03com\x00", RecordType::A),
            context(Transport::Udp),
            &mut out,
        )
        .await;
    assert_eq!(Message::parse(&out).unwrap().rcode(), Rcode::SERVFAIL);
}

/// The longest wait with a short resolution deadline: the refresh ends at its own deadline
/// and fails, so the stale answer goes out before the query's own deadline, which is the
/// resolution deadline plus the allowance of `tadoru/src/main.rs`. The stale answer leans
/// on that allowance, and this holds it. Found by review.
#[tokio::test]
async fn the_longest_wait_ends_at_the_resolution_deadline() {
    let (upstream, mode, _) = switchable([192, 0, 2, 7]).await;
    let resolution = Resolution::new(
        resolver::UpstreamClient::new().with_timeout(Duration::from_millis(100)),
        resolver::RetryPolicy {
            deadline: Duration::from_millis(100),
            ..resolver::RetryPolicy::default()
        },
    );
    let service = DnsService::new().built_with(Settings {
        forwarding: Forwarding {
            resolution,
            ..Forwarding::to(vec![upstream])
        },
        // The resolution deadline plus 500 milliseconds, as the server builds it.
        deadline: Duration::from_millis(600),
        stale_wait: Duration::from_millis(1_800),
        ..settings()
    });
    let on = cache::StaleLimits::new(Ttl::new(60).unwrap(), Ttl::new(30).unwrap()).unwrap();
    service
        .inner
        .cache
        .reload(TtlLimits::default(), on, Cache::DEFAULT_BYTES);
    assert_eq!(ask(&service).await.rcode(), Rcode::NOERROR);
    tokio::time::sleep(Duration::from_millis(1_100)).await;
    mode.store(SILENT, Ordering::SeqCst);

    let started = Instant::now();
    let reply = ask(&service).await;
    assert_eq!(address_in(&reply), Some(([192, 0, 2, 7].into(), 30)));
    assert!(
        started.elapsed() < Duration::from_millis(600),
        "{:?}",
        started.elapsed()
    );
}

/// A route whose one upstream rests answers SERVFAIL at once and asks nothing, and a
/// question with stale data behind it gets the stale answer. The failure is the rest's
/// alone: once the upstream answers again, the question that met the rest resolves, while
/// one that timed out keeps its failure entry for `failure_ttl`.
///
/// Break: answer `resting` as any other failure, with `failed` set, and the question that
/// met the rest stays SERVFAIL after the upstream is back.
#[tokio::test]
async fn a_route_at_rest_fails_at_once_and_stale_data_still_answers() {
    let (upstream, mode, asked) = switchable([192, 0, 2, 7]).await;
    let service = serving_stale(upstream, true);
    let ask_for = |label: &'static str| {
        let service = &service;
        async move {
            let mut wire = vec![u8::try_from(label.len()).unwrap()];
            wire.extend_from_slice(label.as_bytes());
            wire.extend_from_slice(b"\x07example\x03com\x00");
            let mut out = Vec::new();
            service
                .handle(
                    &query_for(&wire, RecordType::A),
                    context(Transport::Udp),
                    &mut out,
                )
                .await;
            Message::parse(&out).unwrap().into_owned()
        }
    };
    assert_eq!(ask(&service).await.rcode(), Rcode::NOERROR);
    tokio::time::sleep(Duration::from_millis(1_100)).await;

    mode.store(SILENT, Ordering::SeqCst);
    for label in ["n1", "n2", "n3"] {
        assert_eq!(ask_for(label).await.rcode(), Rcode::SERVFAIL);
    }
    // Three silences make the upstream suspect. The next question sends the server's own
    // probe first, which hears nothing too, so the route rests.
    assert_eq!(ask_for("n4").await.rcode(), Rcode::SERVFAIL, "the probe");
    let before = asked.load(Ordering::SeqCst);
    assert_eq!(
        ask_for("n5").await.rcode(),
        Rcode::SERVFAIL,
        "the route rests"
    );
    let stale = ask(&service).await;
    assert_eq!(address_in(&stale), Some(([192, 0, 2, 7].into(), 30)));
    assert_eq!(asked.load(Ordering::SeqCst), before, "nothing was asked");

    // The probe at the end of the rest answers, here by hand.
    let forwarder = Arc::clone(service.inner.policy.load().forwarder.as_ref().unwrap());
    let socket = socket_at(&forwarder.upstreams[0].addresses()[0]);
    forwarder.health.heard(
        0,
        &tadoru_core::Destination::Address(socket),
        "udp",
        resolver::health::Heard::Reply,
        tokio::time::Instant::now(),
    );
    mode.store(ANSWER, Ordering::SeqCst);
    assert_eq!(
        ask_for("n5").await.rcode(),
        Rcode::NOERROR,
        "no failure was kept"
    );
    assert_eq!(
        ask_for("n3").await.rcode(),
        Rcode::SERVFAIL,
        "its failure entry"
    );
}

/// The table of servers that refuse the OPT record lives as long as the service. A reload
/// that changes the latency settings starts the health of the route again, and the second
/// question still goes without the record at once. Break: give each policy a table of its
/// own in `marking`, and the second question pays both round trips again.
#[tokio::test]
async fn a_reload_keeps_the_servers_that_refuse_the_opt_record() {
    let socket = tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
    let local = socket.local_addr().unwrap();
    let seen: Arc<std::sync::Mutex<Vec<bool>>> = Arc::default();
    let recorder = Arc::clone(&seen);
    tokio::spawn(async move {
        let mut buffer = vec![0u8; 4096];
        while let Ok((len, from)) = socket.recv_from(&mut buffer).await {
            if crate::not_a_query(&buffer[..len]) {
                continue;
            }
            let Ok(query) = Message::parse(&buffer[..len]) else {
                continue;
            };
            recorder.lock().unwrap().push(query.edns.is_some());
            let mut reply = Message::response_to(&query, 512).into_owned();
            match query.edns.is_some() {
                true => reply.set_rcode(Rcode::FORMERR),
                false => reply.answers.push(Record {
                    name: query.questions[0].name.clone().into_owned(),
                    class: Class::IN,
                    ttl: Ttl::new(1).unwrap(),
                    rdata: RData::A([192, 0, 2, 7].into()),
                }),
            }
            reply.edns = None;
            let mut out = Vec::new();
            reply.write(&mut out).unwrap();
            let _ = socket.send_to(&out, from).await;
        }
    });
    let service = serving_stale(Upstream::udp([local]), false);
    let ask_for = |wire: &'static [u8]| {
        let service = &service;
        async move {
            let mut out = Vec::new();
            service
                .handle(
                    &query_for(wire, RecordType::A),
                    context(Transport::Udp),
                    &mut out,
                )
                .await;
            Message::parse(&out).unwrap().into_owned()
        }
    };
    assert_eq!(
        ask_for(b"\x02n1\x07example\x03com\x00").await.rcode(),
        Rcode::NOERROR
    );
    let running = settings_of(&service);
    let alpha = running.forwarding.latency_alpha + 1;
    service.reload(
        Revision::new(2),
        Settings {
            forwarding: Forwarding {
                latency_alpha: alpha,
                ..running.forwarding.clone()
            },
            ..running
        },
    );
    assert_eq!(
        ask_for(b"\x02n2\x07example\x03com\x00").await.rcode(),
        Rcode::NOERROR
    );
    assert_eq!(*seen.lock().unwrap(), [true, false, false]);
}

/// With serve-stale off, an outage is SERVFAIL, as it was.
#[tokio::test]
async fn with_serve_stale_off_an_outage_is_servfail() {
    let (upstream, mode, _) = switchable([192, 0, 2, 7]).await;
    let service = serving_stale(upstream, false);
    assert_eq!(ask(&service).await.rcode(), Rcode::NOERROR);
    tokio::time::sleep(Duration::from_millis(1_100)).await;
    mode.store(FAIL, Ordering::SeqCst);
    assert_eq!(ask(&service).await.rcode(), Rcode::SERVFAIL);
}

/// A server at its cap answers stale and starts no refresh.
#[tokio::test]
async fn at_the_cap_the_answer_is_stale_and_nothing_is_asked() {
    let (upstream, _, asked) = switchable([192, 0, 2, 7]).await;
    let service = serving_stale(upstream, true);
    assert_eq!(ask(&service).await.rcode(), Rcode::NOERROR);
    tokio::time::sleep(Duration::from_millis(1_100)).await;
    let settings = Settings {
        max_resolutions: 0,
        ..settings_of(&service)
    };
    service.reload(Revision::new(2), settings);
    let before = asked.load(Ordering::SeqCst);

    let reply = ask(&service).await;
    assert_eq!(address_in(&reply), Some(([192, 0, 2, 7].into(), 30)));
    assert_eq!(asked.load(Ordering::SeqCst), before, "no refresh started");
}
