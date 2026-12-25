use super::*;

/// The test zone, with every client allowed to recurse and held to `limit` queries a
/// minute.
fn limited(limit: u32) -> DnsService {
    DnsService::new().built_with(Settings {
        rates: tadoru_core::RateLimits::new(limit, Vec::new()),
        ..zoned_settings()
    })
}

fn nas() -> Vec<u8> {
    query_for(b"\x03nas\x07example\x04test\x00", RecordType::A)
}

async fn ask(service: &DnsService, query: &[u8], transport: Transport) -> (Response, Vec<u8>) {
    let mut out = Vec::new();
    let response = service.handle(query, context(transport), &mut out).await;
    (response, out)
}

/// A client under its limit is answered, and the next query past it gets silence over
/// UDP.
#[tokio::test]
async fn a_query_past_the_limit_gets_silence_over_udp() {
    let service = limited(3);
    for _ in 0..3 {
        let (response, _) = ask(&service, &nas(), Transport::Udp).await;
        assert_eq!(response, Response::Answered);
    }
    let (response, out) = ask(&service, &nas(), Transport::Udp).await;
    assert_eq!(response, Response::Drop);
    assert!(out.is_empty());
}

/// Over TCP the answer is a bare REFUSED, and the connection is to close after it.
#[tokio::test]
async fn a_query_past_the_limit_gets_refused_over_tcp() {
    let service = limited(1);
    ask(&service, &nas(), Transport::Tcp).await;
    let (response, out) = ask(&service, &nas(), Transport::Tcp).await;
    assert_eq!(response, Response::AnsweredThenClose);
    let reply = Message::parse(&out).expect("a header parses");
    assert_eq!(reply.rcode(), Rcode::REFUSED);
    assert_eq!(reply.id, 0x1234, "the query's identifier");
    assert!(reply.flags.recursion_desired(), "RD as the query had it");
    assert!(reply.questions.is_empty());
}

/// A UDP bar of 1 and a bar of 3 on one count: the second query over UDP is dropped, the
/// next two over TCP are answered, and the third over TCP is refused and closes. So
/// `handle` hands the transport of the query to the table. Break: `limited` passes
/// `Transport::Tcp` in place of `ctx.transport`.
#[tokio::test]
async fn each_transport_meets_its_own_bar_on_one_count() {
    let service = DnsService::new().built_with(Settings {
        rates: tadoru_core::RateLimits::new(3, Vec::new()).with_udp_queries(1),
        ..zoned_settings()
    });
    assert_eq!(
        ask(&service, &nas(), Transport::Udp).await.0,
        Response::Answered
    );
    let (response, out) = ask(&service, &nas(), Transport::Udp).await;
    assert_eq!(response, Response::Drop);
    assert!(out.is_empty());
    for _ in 0..2 {
        assert_eq!(
            ask(&service, &nas(), Transport::Tcp).await.0,
            Response::Answered
        );
    }
    let (response, out) = ask(&service, &nas(), Transport::Tcp).await;
    assert_eq!(response, Response::AnsweredThenClose);
    assert_eq!(out, refused_header(&nas()));
}

/// With the bar of UDP absent, which gives it the other bar, a client that spends its one
/// count over UDP and TCP sees what it saw before the setting: a drop over UDP, the bare
/// REFUSED over TCP, one warning line for the window with `limit="queries"`,
/// `scope="address"`, its address and `length=32`, and one step of
/// `dns_rate_limited_total` with the same labels per refusal. Breaks: a
/// label or a warning bit of its own for the bar of UDP.
#[test]
fn with_the_bar_of_udp_absent_a_refusal_reads_as_before() {
    let tally = browsing::Tally::default();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime");
    let (kept, guard) = crate::capture::logging(tracing::Level::WARN);
    metrics::with_local_recorder(&tally, || {
        runtime.block_on(async {
            let service = limited(2);
            assert_eq!(
                ask(&service, &nas(), Transport::Udp).await.0,
                Response::Answered
            );
            assert_eq!(
                ask(&service, &nas(), Transport::Tcp).await.0,
                Response::Answered
            );
            for transport in [Transport::Udp, Transport::Tcp, Transport::Udp] {
                let (response, out) = ask(&service, &nas(), transport).await;
                match transport {
                    Transport::Udp => {
                        assert_eq!(response, Response::Drop);
                        assert!(out.is_empty());
                    }
                    _ => {
                        assert_eq!(response, Response::AnsweredThenClose);
                        assert_eq!(out, refused_header(&nas()));
                    }
                }
            }
        });
    });
    drop(guard);
    let log = kept.text();
    let line = "a client reached a rate limit";
    assert_eq!(log.matches(line).count(), 1, "{log}");
    for field in [
        "key=192.0.2.1",
        "length=32",
        "scope=\"address\"",
        "limit=\"queries\"",
    ] {
        assert!(log.contains(field), "{field} in {log}");
    }
    let labels = [("limit", "queries"), ("scope", "address")];
    assert_eq!(tally.labelled(telemetry::RATE_LIMITED, &labels), 3);
    assert_eq!(tally.total(telemetry::RATE_LIMITED), 3);
}

/// `limited`, with every client allowed to recurse over the encrypted transports too, so
/// the limit counts a query over DoT.
fn limited_everywhere(limit: u32) -> DnsService {
    DnsService::new().built_with(Settings {
        rates: tadoru_core::RateLimits::new(limit, Vec::new()),
        encrypted_recursion: everybody(),
        ..zoned_settings()
    })
}

/// Over DoT a query past the limit gets a REFUSED with its question and an OPT record,
/// padded to 468, where the query carried an OPT record. Over plain TCP the same query gets
/// the bare header. A query that does not parse, and a query of 8160 questions, get the bare
/// header over DoT too.
#[tokio::test]
async fn a_query_past_the_limit_gets_a_padded_refused_over_dot() {
    let query = query_with_edns(b"\x03nas\x07example\x04test\x00", RecordType::A, 1232);
    let service = limited_everywhere(1);
    ask(&service, &query, Transport::Tls).await;
    let (response, out) = ask(&service, &query, Transport::Tls).await;
    assert_eq!(response, Response::AnsweredThenClose);
    assert_eq!(out.len(), 468);
    let reply = Message::parse(&out).expect("the refusal parses");
    assert_eq!(reply.rcode(), Rcode::REFUSED);
    assert_eq!(reply.id, 0x1234);
    assert_eq!(reply.questions, Message::parse(&query).unwrap().questions);
    assert_eq!(options_of(&out).len(), 1);

    let service = limited_everywhere(1);
    ask(&service, &query, Transport::Tcp).await;
    let (response, out) = ask(&service, &query, Transport::Tcp).await;
    assert_eq!(response, Response::AnsweredThenClose);
    assert_eq!(out, refused_header(&query));

    let mut many = query_for(b"\x00", RecordType::A);
    many[4..6].copy_from_slice(&8160u16.to_be_bytes());
    for _ in 1..8160 {
        many.extend_from_slice(&[0, 0, 1, 0, 1]);
    }
    assert_eq!(Message::parse(&many).unwrap().questions.len(), 8160);
    let rubbish = vec![0x12, 0x34, 0x01, 0x00, 0xff];
    for bytes in [many, rubbish] {
        let service = limited_everywhere(1);
        ask(&service, &bytes, Transport::Tls).await;
        let (response, out) = ask(&service, &bytes, Transport::Tls).await;
        assert_eq!(response, Response::AnsweredThenClose);
        assert_eq!(out, refused_header(&bytes));
    }
}

/// A malformed datagram spends the budget before it is parsed, so a flood of rubbish costs
/// what a flood of queries costs.
#[tokio::test]
async fn a_malformed_datagram_spends_the_budget() {
    let service = limited(3);
    for _ in 0..3 {
        let (response, _) = ask(&service, b"rubbish", Transport::Udp).await;
        assert_eq!(response, Response::Drop);
    }
    let (response, _) = ask(&service, &nas(), Transport::Udp).await;
    assert_eq!(response, Response::Drop, "the budget went on rubbish");
}

/// A client outside the access list gets REFUSED rather than silence, whatever its rate.
#[tokio::test]
async fn a_client_outside_the_list_is_refused_rather_than_dropped() {
    let service = DnsService::new().built_with(Settings {
        rates: tadoru_core::RateLimits::new(1, Vec::new()),
        recursion: allowing(Vec::new()),
        ..zoned_settings()
    });
    let away = query_for(b"\x03www\x07example\x03com\x00", RecordType::A);
    for _ in 0..5 {
        let (response, out) = ask(&service, &away, Transport::Udp).await;
        assert_eq!(response, Response::Answered);
        assert_eq!(Message::parse(&out).unwrap().rcode(), Rcode::REFUSED);
    }
}

/// A bypassed client is never dropped, at ten times its limit.
#[tokio::test]
async fn a_bypassed_client_is_never_dropped() {
    let service = DnsService::new().built_with(Settings {
        rates: tadoru_core::RateLimits::new(
            2,
            vec![dns_proto::IpNet::parse("192.0.2.0/24").expect("a range")],
        ),
        ..zoned_settings()
    });
    for _ in 0..20 {
        let (response, _) = ask(&service, &nas(), Transport::Udp).await;
        assert_eq!(response, Response::Answered);
    }
}

/// A service forwarding to `upstream`, held to `rates`.
fn forwarding(upstream: Upstream, rates: tadoru_core::RateLimits) -> DnsService {
    let service = service().with_upstreams(vec![upstream]);
    let running = settings_of(&service);
    service.built_with(Settings { rates, ..running })
}

/// No query limit, and these resolution limits.
fn resolutions(per_minute: u32, in_flight: u16) -> tadoru_core::RateLimits {
    tadoru_core::RateLimits::new(0, Vec::new()).with_resolutions(per_minute, in_flight)
}

fn named(text: &str) -> Vec<u8> {
    let mut wire = Vec::new();
    Name::from_text(text).expect("a name").write(&mut wire);
    query_for(&wire, RecordType::A)
}

fn from(client: &str) -> QueryContext {
    context(Transport::Udp).with_client(crate::tests::peer(SocketAddr::new(
        client.parse().expect("an address"),
        53535,
    )))
}

/// Cached answers spend no resolution budget. With a budget of one, the one miss warms
/// the cache, and two hundred answers from it follow.
#[tokio::test]
async fn cached_answers_spend_no_resolution_budget() {
    let (upstream, asked) = counting_upstream([203, 0, 113, 5]).await;
    let service = forwarding(upstream, resolutions(1, 10));
    for _ in 0..200 {
        let (response, out) = ask(&service, &named("www.example.com"), Transport::Udp).await;
        assert_eq!(response, Response::Answered);
        assert_eq!(Message::parse(&out).unwrap().rcode(), Rcode::NOERROR);
    }
    assert_eq!(asked.load(Ordering::SeqCst), 1);
}

/// A waiter spends no resolution budget. Fifty queries for one cold name at once make one
/// leader, and a budget of one answers all of them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_waiter_spends_no_resolution_budget() {
    let (upstream, asked) = slow_upstream(Duration::from_millis(100), [203, 0, 113, 5]).await;
    let service = forwarding(upstream, resolutions(1, 10));
    let mut asking = tokio::task::JoinSet::new();
    for _ in 0..50 {
        let service = service.clone();
        asking
            .spawn(async move { ask(&service, &named("cold.example.com"), Transport::Udp).await });
    }
    while let Some(done) = asking.join_next().await {
        assert_eq!(done.unwrap().0, Response::Answered);
    }
    assert_eq!(asked.load(Ordering::SeqCst), 1);
}

/// Misses spend the resolution budget, and the next miss is dropped although the query
/// limit is off. A name already in the cache is still answered.
#[tokio::test]
async fn a_client_past_its_resolution_budget_still_reads_the_cache() {
    let (upstream, asked) = counting_upstream([203, 0, 113, 5]).await;
    let service = forwarding(upstream, resolutions(3, 10));
    for name in ["a.example.com", "b.example.com", "c.example.com"] {
        let (response, _) = ask(&service, &named(name), Transport::Udp).await;
        assert_eq!(response, Response::Answered);
    }
    let (response, out) = ask(&service, &named("d.example.com"), Transport::Udp).await;
    assert_eq!(response, Response::Drop);
    assert!(out.is_empty());
    let (response, _) = ask(&service, &named("a.example.com"), Transport::Udp).await;
    assert_eq!(response, Response::Answered, "the cache still answers");
    assert_eq!(asked.load(Ordering::SeqCst), 3);
}

/// A resolution that the resolution budget refused gets a padded REFUSED over DoT, with the
/// question, where the query carried an OPT record. Over plain TCP it gets the bare header.
#[tokio::test]
async fn a_refused_resolution_gets_a_padded_refused_over_dot() {
    let edns = |text: &str| {
        let mut wire = Vec::new();
        Name::from_text(text).expect("a name").write(&mut wire);
        query_with_edns(&wire, RecordType::A, 1232)
    };
    for (transport, padded) in [(Transport::Tls, true), (Transport::Tcp, false)] {
        let (upstream, _) = counting_upstream([203, 0, 113, 5]).await;
        let service = service().with_upstreams(vec![upstream]);
        let running = settings_of(&service);
        let service = service.built_with(Settings {
            rates: resolutions(1, 10),
            encrypted_recursion: everybody(),
            ..running
        });
        let (first, _) = ask(&service, &edns("a.example.com"), transport).await;
        assert_eq!(first, Response::Answered, "{transport:?}");
        let query = edns("b.example.com");
        let (response, out) = ask(&service, &query, transport).await;
        assert_eq!(response, Response::AnsweredThenClose, "{transport:?}");
        match padded {
            true => {
                assert_eq!(out.len(), 468);
                let reply = Message::parse(&out).expect("the refusal parses");
                assert_eq!(reply.rcode(), Rcode::REFUSED);
                assert_eq!(reply.questions, Message::parse(&query).unwrap().questions);
            }
            false => assert_eq!(out, refused_header(&query)),
        }
    }
}

/// Three resolutions at once, with room for two, is two. The third is dropped although the
/// rate has room, which is the burst the window misses.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn resolutions_past_the_in_flight_limit_are_dropped() {
    let (upstream, _) = slow_upstream(Duration::from_millis(300), [203, 0, 113, 5]).await;
    let service = forwarding(upstream, resolutions(100, 2));
    let mut asking = tokio::task::JoinSet::new();
    for name in ["a.example.com", "b.example.com", "c.example.com"] {
        let service = service.clone();
        asking.spawn(async move { ask(&service, &named(name), Transport::Udp).await.0 });
    }
    let mut dropped = 0;
    while let Some(done) = asking.join_next().await {
        if done.unwrap() == Response::Drop {
            dropped += 1;
        }
    }
    assert_eq!(dropped, 1);
    // Both slots came back when their resolutions ended.
    let (response, _) = ask(&service, &named("d.example.com"), Transport::Udp).await;
    assert_eq!(response, Response::Answered);
}

/// A leader the limit refuses opens no slot. A second client asking the same name then
/// leads its own resolution rather than waiting on one that never asks.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_denied_leader_collects_no_waiters() {
    let (upstream, _) = slow_upstream(Duration::from_millis(300), [203, 0, 113, 5]).await;
    let service = forwarding(upstream, resolutions(100, 1));
    let busy = service.clone();
    let running = tokio::spawn(async move {
        let mut out = Vec::new();
        busy.handle(&named("slow.example.com"), from("192.0.2.1"), &mut out)
            .await
    });
    tokio::time::sleep(Duration::from_millis(50)).await;

    let mut out = Vec::new();
    let denied = service
        .handle(&named("shared.example.com"), from("192.0.2.1"), &mut out)
        .await;
    assert_eq!(denied, Response::Drop, "the first client is at its cap");
    let mut out = Vec::new();
    let other = service
        .handle(&named("shared.example.com"), from("198.51.100.2"), &mut out)
        .await;
    assert_eq!(other, Response::Answered);
    assert_eq!(Message::parse(&out).unwrap().rcode(), Rcode::NOERROR);
    assert_eq!(running.await.unwrap(), Response::Answered);
}

/// A service forwarding to `upstream` with this cap on resolutions at once, and no
/// per-client limit.
fn capped(upstream: Upstream, cap: usize) -> DnsService {
    let service = service().with_upstreams(vec![upstream]);
    let running = settings_of(&service);
    service.built_with(Settings {
        max_resolutions: cap,
        ..running
    })
}

/// The cap is exact. With one place, a second name at once is SERVFAIL, a cached answer
/// and a waiter are served past the cap, and the place comes back when the first ends.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_server_cap_is_exact_and_given_back() {
    let (upstream, _) = slow_upstream(Duration::from_millis(300), [203, 0, 113, 5]).await;
    let service = capped(upstream, 1);
    let (warm, _) = ask(&service, &named("warm.example.com"), Transport::Udp).await;
    assert_eq!(warm, Response::Answered);
    assert_eq!(service.inner.capacity.running(), 0);

    let first = service.clone();
    let running =
        tokio::spawn(async move { ask(&first, &named("slow.example.com"), Transport::Udp).await });
    let waiter = service.clone();
    let waiting = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(50)).await;
        ask(&waiter, &named("slow.example.com"), Transport::Udp).await
    });
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(
        service.inner.capacity.running(),
        1,
        "the gauge's count while it runs"
    );

    let (_, out) = ask(&service, &named("other.example.com"), Transport::Udp).await;
    assert_eq!(Message::parse(&out).unwrap().rcode(), Rcode::SERVFAIL);
    let (_, out) = ask(&service, &named("warm.example.com"), Transport::Udp).await;
    assert_eq!(
        Message::parse(&out).unwrap().rcode(),
        Rcode::NOERROR,
        "a cached answer starts no resolution"
    );

    let (_, out) = running.await.unwrap();
    assert_eq!(Message::parse(&out).unwrap().rcode(), Rcode::NOERROR);
    let (_, out) = waiting.await.unwrap();
    assert_eq!(
        Message::parse(&out).unwrap().rcode(),
        Rcode::NOERROR,
        "a waiter starts none either"
    );
    assert_eq!(service.inner.capacity.running(), 0);
    let (_, out) = ask(&service, &named("next.example.com"), Transport::Udp).await;
    assert_eq!(Message::parse(&out).unwrap().rcode(), Rcode::NOERROR);
}

/// The places of a lookup are free when its answer goes out, the one under the cap and the one of
/// its client. The hook runs on the task of the leader, after the send and before it ends.
#[cfg(debug_assertions)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_place_is_free_before_the_answer_goes_out() {
    let (upstream, _) = slow_upstream(Duration::from_millis(10), [203, 0, 113, 5]).await;
    let service = capped(upstream, 1);
    let rates = tadoru_core::RateLimits::new(1000, Vec::new()).with_resolutions(1000, 1);
    let running = settings_of(&service);
    let service = service.built_with(Settings {
        rates: rates.clone(),
        ..running
    });
    let flights = Arc::clone(&service.inner.policy.load().asking);
    let (capacity, table) = (
        Arc::clone(&service.inner.capacity),
        Arc::clone(&service.inner.rates),
    );
    let (sent, seen) = tokio::sync::oneshot::channel();
    flights.after_send(move || {
        let client = "192.0.2.1".parse().unwrap();
        let free = table
            .start_resolution(client, &rates, Instant::now())
            .is_ok();
        let _ = sent.send((capacity.running(), free));
    });
    let (response, _) = ask(&service, &named("warm.example.com"), Transport::Udp).await;
    assert_eq!(response, Response::Answered);
    let (running, free) = tokio::time::timeout(Duration::from_secs(5), seen)
        .await
        .expect("the flight finished within 5 s")
        .expect("the hook ran");
    assert_eq!(running, 0, "the place under the cap");
    assert!(free, "the place of the client");
}

/// A client that goes away mid-resolution leaves the count where it was, because the
/// leader's task holds the place until the resolution ends.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_cancelled_query_gives_its_place_back() {
    let (upstream, _) = slow_upstream(Duration::from_millis(200), [203, 0, 113, 5]).await;
    let service = capped(upstream, 4);
    let asking = service.clone();
    let query =
        tokio::spawn(async move { ask(&asking, &named("slow.example.com"), Transport::Udp).await });
    tokio::time::sleep(Duration::from_millis(50)).await;
    query.abort();
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert_eq!(service.inner.capacity.running(), 0);
}

/// A reload keeps the count. A client over its limit stays over under a new generation.
#[tokio::test]
async fn a_reload_keeps_the_count() {
    let service = limited(2);
    for _ in 0..2 {
        ask(&service, &nas(), Transport::Udp).await;
    }
    let running = settings_of(&service);
    service.reload(Revision::new(7), running);
    let (response, _) = ask(&service, &nas(), Transport::Udp).await;
    assert_eq!(response, Response::Drop);
}
