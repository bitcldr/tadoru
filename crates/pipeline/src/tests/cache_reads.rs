//! The forward and the cache: the failure cache, reloads, the single flight and clones of a service.

use super::*;

/// The same, with an EDNS version number the caller chooses. The OPT
/// record's TTL field carries the extended response code, then the
/// version, then the flags.
fn query_with_edns_version(name: &[u8], qtype: RecordType, version: u8) -> Vec<u8> {
    let mut bytes = query_with_edns(name, qtype, 1232);
    let ttl = bytes.len() - 6;
    bytes[ttl + 1] = version;
    bytes
}

/// An upstream that answers every query with an alias and the address at
/// its target, and counts what it was asked.
async fn aliasing_upstream(target: &[u8], address: [u8; 4]) -> (Upstream, Arc<AtomicUsize>) {
    let socket = tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
    let local = socket.local_addr().unwrap();
    let asked = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&asked);
    let target = Name::parse(target, 0).unwrap().0.into_owned();
    tokio::spawn(async move {
        let mut buffer = vec![0u8; 4096];
        while let Ok((len, from)) = socket.recv_from(&mut buffer).await {
            if crate::not_a_query(&buffer[..len]) {
                continue;
            }
            counter.fetch_add(1, Ordering::Relaxed);
            let Ok(query) = Message::parse(&buffer[..len]) else {
                continue;
            };
            let asked_for = query.questions[0].name.clone().into_owned();
            let mut reply = Message::response_to(&query, 1232).into_owned();
            reply.answers.push(Record {
                name: asked_for,
                class: Class::IN,
                ttl: Ttl::new(300).unwrap(),
                rdata: RData::Cname(target.clone()),
            });
            reply.answers.push(Record {
                name: target.clone(),
                class: Class::IN,
                ttl: Ttl::new(300).unwrap(),
                rdata: RData::A(address.into()),
            });
            let mut out = Vec::new();
            reply.write(&mut out).unwrap();
            let _ = socket.send_to(&out, from).await;
        }
    });
    (Upstream::udp([local]), asked)
}

/// Answer twice through one service, so the second query meets the cache.
///
/// Holding the test zone, because the tests here divide into names this server owns and
/// names it forwards, and a helper without the zone can only test the second kind.
async fn answer_twice(query: &[u8], upstreams: Vec<Upstream>) -> (Vec<u8>, Vec<u8>) {
    let service = serving(zoned(), upstreams);
    let mut first = Vec::new();
    service
        .handle(query, context(Transport::Udp), &mut first)
        .await;
    let mut second = Vec::new();
    service
        .handle(query, context(Transport::Udp), &mut second)
        .await;
    (first, second)
}

/// One answer from a server that holds the test zone and forwards the rest.
async fn answer_forwarding(query: &[u8], upstreams: Vec<Upstream>) -> (Response, Vec<u8>) {
    let mut out = Vec::new();
    let response = serving(zoned(), upstreams)
        .handle(query, context(Transport::Udp), &mut out)
        .await;
    (response, out)
}

/// The phase goal: a name this server does not hold is answered by asking
/// somebody who does.
#[tokio::test]
async fn a_name_we_do_not_hold_is_forwarded() {
    let upstream = fake_upstream([203, 0, 113, 7]).await;
    let query = query_for(b"\x07example\x03com\x00", RecordType::A);

    let (response, out) = answer_forwarding(&query, vec![upstream]).await;

    assert_eq!(response, Response::Answered);
    let message = Message::parse(&out).unwrap();
    assert_eq!(
        message.id, 0x1234,
        "the client's identifier, not the upstream's"
    );
    assert_eq!(message.rcode(), Rcode::NOERROR);
    assert_eq!(message.answers.len(), 1);
    assert_eq!(
        message.answers[0].rdata,
        RData::A([203, 0, 113, 7].into()),
        "the upstream's answer reached the client"
    );
    assert!(
        !message.flags.authoritative(),
        "repeating somebody else's answer is not authority"
    );
    assert!(
        message.flags.recursion_available(),
        "a forwarding server offers recursion and must say so"
    );
}

/// Without an upstream list there is nothing to forward to, so the server
/// must not claim recursion it cannot provide.
#[tokio::test]
async fn without_upstreams_nothing_is_forwarded() {
    let query = query_for(b"\x07example\x03com\x00", RecordType::A);
    let (_, out) = answer(&query, Transport::Udp).await;

    let message = Message::parse(&out).unwrap();
    assert_eq!(message.rcode(), Rcode::NXDOMAIN);
    assert!(!message.flags.recursion_available());
}

/// A name this server does hold is answered from its own data, not
/// forwarded, even when a forwarder is configured.
#[tokio::test]
async fn a_local_name_is_not_forwarded() {
    let upstream = fake_upstream([203, 0, 113, 7]).await;
    let query = query_for(b"\x07example\x04test\x00", RecordType::A);

    let (_, out) = answer_forwarding(&query, vec![upstream]).await;

    let message = Message::parse(&out).unwrap();
    assert!(message.flags.authoritative(), "this one is ours");
    assert_eq!(message.answers[0].rdata, RData::A([192, 168, 1, 1].into()));
}

/// RD clear asks for an answer from our own data only. Forwarding anyway
/// would recurse on behalf of a client that asked us not to.
#[tokio::test]
async fn a_query_that_forbids_recursion_is_refused_rather_than_forwarded() {
    let upstream = fake_upstream([203, 0, 113, 7]).await;
    let mut query = query_for(b"\x07example\x03com\x00", RecordType::A);
    query[2] &= !0x01; // clear RD

    let (_, out) = answer_forwarding(&query, vec![upstream]).await;

    let message = Message::parse(&out).unwrap();
    assert_eq!(message.rcode(), Rcode::REFUSED);
    assert!(message.answers.is_empty());
}

/// An upstream that never answers becomes SERVFAIL, not silence. Silence
/// would make the client wait out its own timeout for nothing.
#[tokio::test]
async fn a_dead_upstream_becomes_servfail() {
    // A bound socket that never replies.
    let socket = tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
    let dead = Upstream::udp([socket.local_addr().unwrap()]);
    let query = query_for(b"\x07example\x03com\x00", RecordType::A);

    let mut out = Vec::new();
    let service = service()
        .with_upstreams(vec![dead])
        .with_deadline(Duration::from_millis(300));
    let response = service
        .handle(&query, context(Transport::Udp), &mut out)
        .await;

    assert_eq!(response, Response::Answered);
    assert_eq!(Message::parse(&out).unwrap().rcode(), Rcode::SERVFAIL);
}

/// RFC 6891 section 6.1.3: an EDNS version this server does not implement
/// is answered with BADVERS. Forwarding it instead would ask an upstream a
/// question whose answer has no agreed way back to the client.
#[tokio::test]
async fn an_unsupported_edns_version_is_badvers_and_is_not_forwarded() {
    let upstream = fake_upstream([203, 0, 113, 9]).await;
    let query = query_with_edns_version(b"\x07example\x03com\x00", RecordType::A, 1);

    let (outcome, bytes) = answer_forwarding(&query, vec![upstream]).await;

    assert_eq!(outcome, Response::Answered);
    let reply = Message::parse(&bytes).unwrap();
    assert_eq!(reply.rcode(), Rcode::BADVERS);
    assert!(
        reply.answers.is_empty(),
        "the query was forwarded and the upstream's answer came back"
    );
    // The response says which version this server does implement.
    assert_eq!(reply.edns.as_ref().map(|edns| edns.version), Some(0));
}

/// A response this server cannot serialize becomes SERVFAIL, and that
/// SERVFAIL carries the same flags as any other answer.
///
/// The path is reached by a client that did not ask for EDNS and an
/// upstream that answered with an extended response code. The code needs an
/// OPT record to carry its upper bits, the response to this client has
/// none, so the write fails. The replacement has no such code and fits.
#[tokio::test]
async fn a_response_that_will_not_serialize_becomes_servfail() {
    let upstream = fake_upstream_with_code(Rcode::BADVERS).await;
    // No OPT record in the query, so there is none in the response either.
    let query = query_for(b"\x07example\x03com\x00", RecordType::A);

    let (outcome, out) = answer_forwarding(&query, vec![upstream]).await;

    assert_eq!(outcome, Response::Answered);
    let reply = Message::parse(&out).unwrap();
    assert_eq!(
        reply.rcode(),
        Rcode::SERVFAIL,
        "an extended code reached a client that cannot read one"
    );
    assert!(
        reply.flags.recursion_available(),
        "the failure reply dropped RA"
    );
}

/// The warning of a response that does not serialize keeps the target `pipeline`, which a
/// filter of the log and an operator read, wherever in the crate the write lives. Break: drop
/// `target: "pipeline"` from the warning in `finalized`, and the line reads `pipeline::steps`.
#[tokio::test]
async fn the_warning_of_a_response_that_does_not_serialize_has_the_target_pipeline() {
    let upstream = fake_upstream_with_code(Rcode::BADVERS).await;
    let query = query_for(b"\x07example\x03com\x00", RecordType::A);
    let (kept, guard) = crate::capture::logging(tracing::Level::WARN);
    let (outcome, _) = answer_forwarding(&query, vec![upstream]).await;
    drop(guard);
    assert_eq!(outcome, Response::Answered);
    let log = kept.text();
    assert!(
        log.contains("WARN pipeline: could not serialize a response"),
        "{log}"
    );
}

/// The point of the cache: the same question is not asked upstream twice.
#[tokio::test]
async fn a_second_query_is_answered_from_the_cache() {
    let (upstream, asked) = counting_upstream([203, 0, 113, 20]).await;
    let query = query_for(b"\x07example\x03com\x00", RecordType::A);

    let (first, second) = answer_twice(&query, vec![upstream]).await;

    for bytes in [&first, &second] {
        let reply = Message::parse(bytes).unwrap();
        assert_eq!(reply.rcode(), Rcode::NOERROR);
        assert_eq!(reply.answers.len(), 1);
        assert_eq!(reply.answers[0].rdata, RData::A([203, 0, 113, 20].into()));
    }
    assert_eq!(
        asked.load(Ordering::Relaxed),
        1,
        "the upstream was asked twice"
    );
}

/// A name whose answer is an alias must be answered from the cache too.
/// Both halves are stored under their own names, so a lookup that asked
/// only for the type at the queried name would miss every aliased name,
/// which is most of the popular internet.
#[tokio::test]
async fn an_aliased_name_is_answered_from_the_cache() {
    let (upstream, asked) =
        aliasing_upstream(b"\x03cdn\x05other\x03com\x00", [203, 0, 113, 40]).await;
    let query = query_for(b"\x03www\x07example\x03com\x00", RecordType::A);

    let (first, second) = answer_twice(&query, vec![upstream]).await;

    for bytes in [&first, &second] {
        let reply = Message::parse(bytes).unwrap();
        assert_eq!(reply.answers.len(), 2, "the chain lost a link");
        assert_eq!(reply.answers[0].record_type(), RecordType::CNAME);
        assert_eq!(reply.answers[1].rdata, RData::A([203, 0, 113, 40].into()));
    }
    assert_eq!(
        asked.load(Ordering::Relaxed),
        1,
        "an aliased name was fetched twice"
    );
}

/// A name that does not exist is an answer, and asking again must not go
/// back out on the wire. A network generates a surprising amount of traffic
/// for names that do not exist.
#[tokio::test]
async fn an_nxdomain_is_answered_from_the_cache() {
    let (upstream, asked) = denying_upstream(Rcode::NXDOMAIN).await;
    let query = query_for(b"\x07missing\x03com\x00", RecordType::A);

    let (first, second) = answer_twice(&query, vec![upstream]).await;

    for bytes in [&first, &second] {
        let reply = Message::parse(bytes).unwrap();
        assert_eq!(reply.rcode(), Rcode::NXDOMAIN);
        assert_eq!(
            reply.authorities.len(),
            1,
            "RFC 2308 section 6 wants the SOA with a cached denial"
        );
    }
    assert_eq!(asked.load(Ordering::Relaxed), 1, "the denial was not kept");
}

/// An NXDOMAIN denies every type at the name, so a question about another
/// type is answered from the same entry.
#[tokio::test]
async fn a_cached_nxdomain_answers_another_type() {
    let (upstream, asked) = denying_upstream(Rcode::NXDOMAIN).await;
    let service = service().with_upstreams(vec![upstream]);
    let mut out = Vec::new();

    let addresses = query_for(b"\x07missing\x03com\x00", RecordType::A);
    service
        .handle(&addresses, context(Transport::Udp), &mut out)
        .await;
    out.clear();
    let mail = query_for(b"\x07missing\x03com\x00", RecordType::MX);
    service
        .handle(&mail, context(Transport::Udp), &mut out)
        .await;

    let reply = Message::parse(&out).unwrap();
    assert_eq!(reply.rcode(), Rcode::NXDOMAIN);
    assert_eq!(asked.load(Ordering::Relaxed), 1, "one denial, every type");
}

/// A NODATA denies one type and says nothing about the others, so a
/// question about another type still goes upstream.
#[tokio::test]
async fn a_cached_nodata_denies_one_type_only() {
    let (upstream, asked) = denying_upstream(Rcode::NOERROR).await;
    let service = service().with_upstreams(vec![upstream]);
    let mut out = Vec::new();

    let six = query_for(b"\x07example\x03com\x00", RecordType::AAAA);
    service
        .handle(&six, context(Transport::Udp), &mut out)
        .await;
    out.clear();
    service
        .handle(&six, context(Transport::Udp), &mut out)
        .await;
    let reply = Message::parse(&out).unwrap();
    assert_eq!(reply.rcode(), Rcode::NOERROR);
    assert!(reply.answers.is_empty());
    assert_eq!(asked.load(Ordering::Relaxed), 1, "the NODATA was not kept");

    out.clear();
    let four = query_for(b"\x07example\x03com\x00", RecordType::A);
    service
        .handle(&four, context(Transport::Udp), &mut out)
        .await;
    assert_eq!(
        asked.load(Ordering::Relaxed),
        2,
        "a NODATA for one type answered a question about another"
    );
}

/// RFC 9520 section 3.2: a resolver must cache a resolution failure and
/// suppress the queries that would repeat it. Without that, an upstream
/// outage is a flood this server aims at itself: every client retries,
/// every retry is an upstream query with its own timeout, and the queue
/// grows until the sockets run out.
#[tokio::test]
async fn a_resolution_failure_is_remembered() {
    // An upstream that refuses everything. No answer is obtained, which is
    // a resolution failure whether it arrives as a response code or as
    // silence, and this arrives quickly.
    let (upstream, asked) = denying_upstream(Rcode::SERVFAIL).await;
    let query = query_for(b"\x07example\x03com\x00", RecordType::A);

    let (first, second) = answer_twice(&query, vec![upstream]).await;

    for bytes in [&first, &second] {
        assert_eq!(Message::parse(bytes).unwrap().rcode(), Rcode::SERVFAIL);
    }
    // Three attempts for the first query, which is the retry policy, and
    // none at all for the second.
    assert!(
        asked.load(Ordering::Relaxed) <= 3,
        "the failure was asked again: {} attempts",
        asked.load(Ordering::Relaxed)
    );
}

/// The retry policy that came with the forwarding is the one spent.
///
/// Counted against an upstream that refuses everything, so the number of
/// attempts is the policy made visible. Reading the field back would pass
/// if `with_forwarding` threw the policy away and used the default.
#[tokio::test]
async fn the_configured_retry_policy_is_the_one_spent() {
    use resolver::{RetryPolicy, UpstreamClient};

    let attempts = |max_retries| async move {
        let (upstream, asked) = denying_upstream(Rcode::SERVFAIL).await;
        let service = service().with_forwarding(Forwarding {
            upstreams: vec![upstream],
            resolution: Resolution::new(
                UpstreamClient::new(),
                RetryPolicy {
                    max_retries,
                    ..RetryPolicy::default()
                },
            ),
            latency_alpha: 20,
            concurrency: Concurrency::One,
            routes: tadoru_core::Routes::direct(),
        });
        let query = query_for(b"\x07example\x03com\x00", RecordType::A);
        let mut out = Vec::new();
        service
            .handle(&query, context(Transport::Udp), &mut out)
            .await;
        asked.load(Ordering::Relaxed)
    };

    // No retries is one attempt. The default policy allows two more.
    assert_eq!(attempts(0).await, 1, "a retry was spent that was refused");
    assert!(
        attempts(2).await > 1,
        "the configured retries were not spent"
    );
}

/// The configured lifetime is the lifetime a remembered failure gets.
///
/// One second, then a wait past it, then the upstream is asked again. The
/// default is sixty seconds, so this fails if the constant is still in use.
/// It costs a real second, which is why there is one of these and not one
/// per setting.
#[tokio::test]
async fn the_configured_failure_lifetime_is_the_one_used() {
    let (upstream, asked) = denying_upstream(Rcode::SERVFAIL).await;
    let query = query_for(b"\x07example\x03com\x00", RecordType::A);

    let one_second = Ttl::new(1).expect("1 is a TTL");
    let service = service()
        .with_upstreams(vec![upstream])
        .with_failure_ttl(one_second);

    let mut out = Vec::new();
    service
        .handle(&query, context(Transport::Udp), &mut out)
        .await;
    let after_first = asked.load(Ordering::Relaxed);

    // Inside the lifetime: remembered, so nothing is asked.
    let mut out = Vec::new();
    service
        .handle(&query, context(Transport::Udp), &mut out)
        .await;
    assert_eq!(
        asked.load(Ordering::Relaxed),
        after_first,
        "the failure was not remembered at all"
    );

    // Past it: forgotten, so the upstream is asked again. Sixty seconds,
    // the default, would leave this equal.
    tokio::time::sleep(Duration::from_millis(1100)).await;
    let mut out = Vec::new();
    service
        .handle(&query, context(Transport::Udp), &mut out)
        .await;
    assert!(
        asked.load(Ordering::Relaxed) > after_first,
        "the failure outlived the one second it was given"
    );
}

/// The cache the service answers from is the one it was given, so the
/// binary can report the size of the cache that is actually serving.
#[test]
fn the_cache_given_is_the_cache_used() {
    let mine = Arc::new(Cache::new(
        TtlLimits::default(),
        cache::StaleLimits::OFF,
        1 << 20,
    ));
    let service = service().with_cache(mine.clone());
    assert!(
        Arc::ptr_eq(service.cache(), &mine),
        "the service built its own cache instead"
    );
}

/// A generation that changed the upstream list changes where the next query
/// goes, without a restart.
#[tokio::test]
async fn a_reload_changes_where_the_next_query_goes() {
    let (first, asked_first) = counting_upstream([192, 0, 2, 1]).await;
    let (second, asked_second) = counting_upstream([192, 0, 2, 2]).await;

    let service = service().with_upstreams(vec![first]);
    let mut out = Vec::new();
    service
        .handle(
            &query_for(b"\x03one\x07example\x03com\x00", RecordType::A),
            context(Transport::Udp),
            &mut out,
        )
        .await;
    assert_eq!(asked_first.load(Ordering::Relaxed), 1);

    service.reload(
        Revision::new(2),
        Settings {
            forwarding: Forwarding::to(vec![second]),
            ..settings()
        },
    );

    // A different name, so the cache cannot answer it and the question has
    // to go somewhere.
    let mut out = Vec::new();
    service
        .handle(
            &query_for(b"\x03two\x07example\x03com\x00", RecordType::A),
            context(Transport::Udp),
            &mut out,
        )
        .await;

    assert_eq!(asked_second.load(Ordering::Relaxed), 1, "the new upstream");
    assert_eq!(
        asked_first.load(Ordering::Relaxed),
        1,
        "the old upstream was asked after it was replaced"
    );
    assert_eq!(service.revision(), 2);
}

/// The cache survives a reload, which is the whole point of hot reload.
#[tokio::test]
async fn the_cache_survives_a_reload() {
    let (upstream, asked) = counting_upstream([192, 0, 2, 1]).await;
    let service = service().with_upstreams(vec![upstream]);
    let question = query_for(b"\x04kept\x07example\x03com\x00", RecordType::A);

    let mut out = Vec::new();
    service
        .handle(&question, context(Transport::Udp), &mut out)
        .await;
    assert_eq!(asked.load(Ordering::Relaxed), 1);

    // A new generation that changes a setting the answer does not depend on.
    let mut settings = service.settings();
    settings.deadline = Duration::from_secs(3);
    service.reload(Revision::new(2), settings);

    let mut again = Vec::new();
    service
        .handle(&question, context(Transport::Udp), &mut again)
        .await;
    assert_eq!(
        asked.load(Ordering::Relaxed),
        1,
        "the reload emptied the cache, so the question went upstream again"
    );

    // The same answer, from the cache. Not the same bytes: a cached answer
    // is served with the time it has left rather than the time it arrived
    // with (RFC 2181 section 8), so the TTL is one second shorter or less.
    let first = Message::parse(&out).unwrap();
    let second = Message::parse(&again).unwrap();
    assert_eq!(second.answers[0].rdata, first.answers[0].rdata);
    assert!(second.answers[0].ttl <= first.answers[0].ttl);
}

/// A reload that leaves the upstreams alone keeps what has been measured
/// about them.
///
/// Latency is measured, not configured. Rebuilding it because a retry count
/// changed would send the next queries to whichever upstream comes first in
/// the list instead of to the one answering fastest.
///
/// The upstream **timeout** is the exception, and it is why this test
/// changes two things separately. A sample of an upstream that did not answer
/// is the timeout itself, so averages taken under one timeout say something
/// different from averages taken under another. Found by review.
#[tokio::test]
async fn a_reload_keeps_the_latency_history_unless_it_stops_being_comparable() {
    let (upstream, _) = counting_upstream([192, 0, 2, 1]).await;
    let service = service().with_upstreams(vec![upstream.clone()]);

    // A real sample, so what is kept or dropped is a measurement rather than
    // an empty table.
    let mut out = Vec::new();
    service
        .handle(
            &query_for(b"\x07sampled\x03com\x00", RecordType::A),
            context(Transport::Udp),
            &mut out,
        )
        .await;
    let before = service
        .inner
        .policy
        .load()
        .forwarder
        .clone()
        .expect("forwarding");
    let measured = before
        .health
        .smoothed(0)
        .expect("a sample was taken, or this test proves nothing");

    // A retry count is not what latency was measured against.
    let mut settings = service.settings();
    settings.forwarding.resolution = Resolution::new(
        resolver::UpstreamClient::new().with_timeout(before.resolution.upstream_timeout()),
        resolver::RetryPolicy {
            max_retries: 7,
            ..resolver::RetryPolicy::default()
        },
    );
    service.reload(Revision::new(2), settings);
    let kept = service
        .inner
        .policy
        .load()
        .forwarder
        .clone()
        .expect("forwarding");
    assert!(
        Arc::ptr_eq(&before.health, &kept.health),
        "a changed retry count threw away what had been measured"
    );
    assert_eq!(kept.health.smoothed(0), Some(measured));

    // The deadline is: a suspicion and a rest count only the attempts that had their whole
    // timeout, which the deadline decides. Break: leave it out of the check, and the health
    // is kept.
    let mut settings = service.settings();
    settings.forwarding.resolution = Resolution::new(
        resolver::UpstreamClient::new().with_timeout(before.resolution.upstream_timeout()),
        resolver::RetryPolicy {
            deadline: Duration::from_secs(4),
            ..resolver::RetryPolicy::default()
        },
    );
    service.reload(Revision::new(2), settings);
    let other = service
        .inner
        .policy
        .load()
        .forwarder
        .clone()
        .expect("forwarding");
    assert!(
        !Arc::ptr_eq(&kept.health, &other.health),
        "rests learned under another deadline were kept"
    );
    let kept = other;

    // The timeout is. A sample of a silent upstream is the timeout, so the
    // old averages stop being comparable with the new ones.
    let mut settings = service.settings();
    settings.forwarding.resolution = Resolution::new(
        resolver::UpstreamClient::new().with_timeout(Duration::from_secs(5)),
        resolver::RetryPolicy::default(),
    );
    service.reload(Revision::new(3), settings);
    let fresh = service
        .inner
        .policy
        .load()
        .forwarder
        .clone()
        .expect("forwarding");
    assert!(
        !Arc::ptr_eq(&kept.health, &fresh.health),
        "measurements taken against another timeout were kept"
    );

    // A changed list is a different set of upstreams, so what was measured
    // about the old ones says nothing about the new ones.
    let (other, _) = counting_upstream([192, 0, 2, 2]).await;
    let mut settings = service.settings();
    settings.forwarding = Forwarding::to(vec![upstream, other]);
    service.reload(Revision::new(4), settings);
    let changed = service
        .inner
        .policy
        .load()
        .forwarder
        .clone()
        .expect("forwarding");
    assert!(
        !Arc::ptr_eq(&fresh.health, &changed.health),
        "a new upstream inherited a history that was not about it"
    );
}

/// A query already in flight finishes under the configuration it started
/// with, whatever is published while it waits.
#[tokio::test]
async fn a_query_in_flight_finishes_on_the_settings_it_started_with() {
    let (slow, asked_slow) = slow_upstream(Duration::from_millis(300), [192, 0, 2, 1]).await;
    let (fast, asked_fast) = counting_upstream([192, 0, 2, 2]).await;

    let service = service().with_upstreams(vec![slow]);
    let question = query_for(b"\x08inflight\x07example\x03com\x00", RecordType::A);

    let answering = {
        let service = service.clone();
        tokio::spawn(async move {
            let mut out = Vec::new();
            service
                .handle(&question, context(Transport::Udp), &mut out)
                .await;
            out
        })
    };

    // Long enough for the query to have reached the slow upstream, and well
    // short of its answer.
    tokio::time::sleep(Duration::from_millis(50)).await;
    service.reload(
        Revision::new(2),
        Settings {
            forwarding: Forwarding::to(vec![fast]),
            ..settings()
        },
    );

    let out = answering.await.unwrap();
    let answer = Message::parse(&out).unwrap();
    assert_eq!(answer.rcode(), Rcode::NOERROR);
    assert_eq!(
        asked_slow.load(Ordering::Relaxed),
        1,
        "the query did not reach the upstream it started against"
    );
    assert_eq!(
        asked_fast.load(Ordering::Relaxed),
        0,
        "a query in flight was moved onto the new upstream"
    );
}

/// Queries and reloads at the same time. Every answer is a whole answer.
///
/// What this is looking for is a torn read: a query that took the deadline
/// from one generation and the forwarder from another. The policy is one
/// pointer for exactly that reason, and a test that only reloaded between
/// queries could not tell the difference.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn queries_and_reloads_at_once_answer_completely() {
    let (upstream, _) = counting_upstream([192, 0, 2, 1]).await;
    let service = service().with_upstreams(vec![upstream.clone()]);

    // Both sides wait here, so the reloads certainly overlap the queries.
    // Without it the queries can all finish before the first reload, and the
    // test then proves that reloading an idle server is safe.
    let start = Arc::new(tokio::sync::Barrier::new(41));

    let reloading = {
        let service = service.clone();
        let upstream = upstream.clone();
        let start = Arc::clone(&start);
        tokio::spawn(async move {
            start.wait().await;
            for revision in 2..60 {
                let mut settings = service.settings();
                // Alternate between two lists, so the forwarder is rebuilt
                // half the time and kept the other half.
                settings.forwarding = if revision % 2 == 0 {
                    Forwarding::to(vec![upstream.clone()])
                } else {
                    Forwarding::to(Vec::new())
                };
                settings.deadline = Duration::from_millis(500 + revision);
                service.reload(Revision::new(revision), settings);
                tokio::task::yield_now().await;
            }
        })
    };

    let mut asking = tokio::task::JoinSet::new();
    for n in 0..40u8 {
        let service = service.clone();
        let start = Arc::clone(&start);
        asking.spawn(async move {
            start.wait().await;
            // Built as wire bytes: one length byte per label. A distinct
            // name per task, so no two of them share a cache entry.
            let label = format!("load{n:03}");
            let mut wire = vec![u8::try_from(label.len()).unwrap()];
            wire.extend_from_slice(label.as_bytes());
            wire.extend_from_slice(b"\x07example\x03com\x00");
            let mut out = Vec::new();
            let response = service
                .handle(
                    &query_for(&wire, RecordType::A),
                    context(Transport::Udp),
                    &mut out,
                )
                .await;
            (response, out)
        });
    }

    reloading.await.unwrap();
    while let Some(answered) = asking.join_next().await {
        let (response, out) = answered.unwrap();
        assert_eq!(response, Response::Answered, "a query was refused");
        let message = Message::parse(&out).expect("every answer is a whole message");
        assert_eq!(message.questions.len(), 1);
    }
}

/// An empty list is no forwarding, whatever policy came with it.
#[test]
fn forwarding_to_nowhere_is_not_forwarding() {
    let empty = Forwarding::to(Vec::new());
    let service = service().with_forwarding(empty);
    assert!(service.inner.policy.load().forwarder.is_none());
}

/// The other way a resolution fails: the resolver itself reports an error
/// rather than an upstream answering. An unsupported protocol gets there
/// without waiting for a timeout.
#[tokio::test]
async fn a_resolver_error_is_remembered_too() {
    let unreachable = Upstream::tls(
        rustls::pki_types::ServerName::try_from("dns.example.test").unwrap(),
        ["127.0.0.1:853".parse().unwrap()],
    );
    let query = query_for(b"\x07example\x03com\x00", RecordType::A);
    let service = service().with_upstreams(vec![unreachable]);

    let mut out = Vec::new();
    service
        .handle(&query, context(Transport::Udp), &mut out)
        .await;
    assert_eq!(Message::parse(&out).unwrap().rcode(), Rcode::SERVFAIL);

    // The failure is remembered, so the second query is answered from the
    // cache. With no upstream that works there is no observable difference
    // in the reply, so the cache is asked directly.
    let key = tadoru_core::CacheKey::new(
        Name::parse(b"\x07example\x03com\x00", 0)
            .unwrap()
            .0
            .into_owned(),
        Class::IN,
        service.cache_generation(),
    );
    assert!(
        service
            .cache()
            .get(&key, RecordType::A, Instant::now())
            .is_some(),
        "a resolver error was not remembered"
    );
}

/// A failure is remembered for the question that failed, not for the name.
/// Another type at that name is a different question, and nothing has been
/// learned about it.
#[tokio::test]
async fn a_remembered_failure_covers_one_question_only() {
    let (upstream, asked) = denying_upstream(Rcode::SERVFAIL).await;
    let service = service().with_upstreams(vec![upstream]);

    let mut out = Vec::new();
    let addresses = query_for(b"\x07example\x03com\x00", RecordType::A);
    service
        .handle(&addresses, context(Transport::Udp), &mut out)
        .await;
    let after_first = asked.load(Ordering::Relaxed);

    out.clear();
    let mail = query_for(b"\x07example\x03com\x00", RecordType::MX);
    service
        .handle(&mail, context(Transport::Udp), &mut out)
        .await;

    assert!(
        asked.load(Ordering::Relaxed) > after_first,
        "a failure for one type answered a question about another"
    );
}

/// A remembered failure answers until it expires, and a new upstream list
/// is not "until it expires".
///
/// The suppression RFC 9520 asks for is about asking the same upstreams the
/// same question again. An operator who changes the upstream list has
/// changed what the question is asked of, so the failure recorded against
/// the old list says nothing about the new one. It is left where it is and
/// stops being found, because the list is part of the cache key.
///
/// The first version of this test asserted the opposite, from a phase where
/// the list could not change while the server ran. Review found that a
/// failure cached against a dead upstream then suppressed every query after
/// a working one replaced it.
#[tokio::test]
async fn a_new_upstream_list_is_not_covered_by_the_old_ones_failure() {
    let (refusing, _) = denying_upstream(Rcode::SERVFAIL).await;
    let query = query_for(b"\x07example\x03com\x00", RecordType::A);

    let service = service().with_upstreams(vec![refusing]);
    let mut out = Vec::new();
    service
        .handle(&query, context(Transport::Udp), &mut out)
        .await;
    assert_eq!(Message::parse(&out).unwrap().rcode(), Rcode::SERVFAIL);

    // The same cache, now with an upstream that answers.
    let (working, asked) = counting_upstream([203, 0, 113, 50]).await;
    let mut settings = service.settings();
    settings.forwarding = Forwarding::to(vec![working]);
    service.reload(Revision::new(2), settings);
    out.clear();
    service
        .handle(&query, context(Transport::Udp), &mut out)
        .await;

    assert_eq!(
        Message::parse(&out).unwrap().rcode(),
        Rcode::NOERROR,
        "the failure of the upstreams that were replaced was still served"
    );
    assert_eq!(
        asked.load(Ordering::Relaxed),
        1,
        "the new upstream was not asked"
    );
}

/// The saving that coalescing exists for. Fifty clients asking one question in
/// one moment produce fifty cache misses, and without coalescing that is
/// fifty upstream queries.
#[tokio::test]
async fn identical_questions_at_once_cost_one_upstream_query() {
    let (upstream, asked) = slow_upstream(Duration::from_millis(80), [203, 0, 113, 60]).await;
    let service = Arc::new(service().with_upstreams(vec![upstream]));
    let query = query_for(b"\x07example\x03com\x00", RecordType::A);

    let mut clients = tokio::task::JoinSet::new();
    for _ in 0..50 {
        let service = Arc::clone(&service);
        let query = query.clone();
        clients.spawn(async move {
            let mut out = Vec::new();
            service
                .handle(&query, context(Transport::Udp), &mut out)
                .await;
            out
        });
    }

    let mut answered = 0;
    while let Some(out) = clients.join_next().await {
        let out = out.unwrap();
        let reply = Message::parse(&out).unwrap();
        assert_eq!(reply.rcode(), Rcode::NOERROR);
        assert_eq!(reply.answers[0].rdata, RData::A([203, 0, 113, 60].into()));
        answered += 1;
    }

    assert_eq!(answered, 50, "every client must get an answer");
    assert_eq!(
        asked.load(Ordering::Relaxed),
        1,
        "fifty clients cost {} upstream queries",
        asked.load(Ordering::Relaxed)
    );
}

/// Fifty **different** questions are fifty queries. Without this, a bug
/// that coalesces everything into one answer passes the test above.
#[tokio::test]
async fn different_questions_do_not_coalesce() {
    let (upstream, asked) = slow_upstream(Duration::from_millis(20), [203, 0, 113, 61]).await;
    let service = Arc::new(service().with_upstreams(vec![upstream]));

    let mut clients = tokio::task::JoinSet::new();
    for n in 0..50u8 {
        let service = Arc::clone(&service);
        clients.spawn(async move {
            let label = format!("host{n}");
            let mut wire = vec![u8::try_from(label.len()).unwrap()];
            wire.extend_from_slice(label.as_bytes());
            wire.extend_from_slice(b"\x03com\x00");
            let mut out = Vec::new();
            service
                .handle(
                    &query_for(&wire, RecordType::A),
                    context(Transport::Udp),
                    &mut out,
                )
                .await;
            out
        });
    }
    while clients.join_next().await.is_some() {}

    assert_eq!(
        asked.load(Ordering::Relaxed),
        50,
        "fifty different questions became fewer queries"
    );
}

/// A failure is shared like an answer. The alternative is the herd retrying
/// together the moment the leader gives up.
#[tokio::test]
async fn a_failure_is_shared_with_every_waiter() {
    let (upstream, asked) = denying_upstream(Rcode::SERVFAIL).await;
    let service = Arc::new(service().with_upstreams(vec![upstream]));
    let query = query_for(b"\x07example\x03com\x00", RecordType::A);

    let mut clients = tokio::task::JoinSet::new();
    for _ in 0..20 {
        let service = Arc::clone(&service);
        let query = query.clone();
        clients.spawn(async move {
            let mut out = Vec::new();
            service
                .handle(&query, context(Transport::Udp), &mut out)
                .await;
            out
        });
    }

    let mut refused = 0;
    while let Some(out) = clients.join_next().await {
        let out = out.unwrap();
        assert_eq!(Message::parse(&out).unwrap().rcode(), Rcode::SERVFAIL);
        refused += 1;
    }
    assert_eq!(refused, 20);
    // Three attempts is the retry policy for one resolution. Twenty clients
    // retrying together would be sixty.
    assert!(
        asked.load(Ordering::Relaxed) <= 3,
        "the herd retried together: {} attempts",
        asked.load(Ordering::Relaxed)
    );
}

/// A client that goes away does not cancel the query. The answer is worth
/// having for the cache even when the client that asked has gone.
#[tokio::test]
async fn a_client_leaving_does_not_cancel_the_query() {
    let (upstream, asked) = slow_upstream(Duration::from_millis(60), [203, 0, 113, 62]).await;
    let service = Arc::new(service().with_upstreams(vec![upstream]));
    let query = query_for(b"\x07example\x03com\x00", RecordType::A);

    // One client asks and then gives up before the answer arrives.
    let leaving = {
        let service = Arc::clone(&service);
        let query = query.clone();
        tokio::spawn(async move {
            let mut out = Vec::new();
            service
                .handle(&query, context(Transport::Udp), &mut out)
                .await;
        })
    };
    tokio::time::sleep(Duration::from_millis(20)).await;
    leaving.abort();

    // The answer still reaches the cache, so a later client pays nothing.
    tokio::time::sleep(Duration::from_millis(120)).await;
    let mut out = Vec::new();
    service
        .handle(&query, context(Transport::Udp), &mut out)
        .await;
    let reply = Message::parse(&out).unwrap();
    assert_eq!(reply.answers[0].rdata, RData::A([203, 0, 113, 62].into()));
    assert_eq!(
        asked.load(Ordering::Relaxed),
        1,
        "the abandoned query was asked again"
    );
}

/// A cached answer is served even while a query for the same question is
/// in flight. Joining the query instead would make a client wait for an
/// upstream although the answer was already to hand.
#[tokio::test]
async fn a_cached_answer_beats_a_query_in_flight() {
    let (upstream, _) = slow_upstream(Duration::from_secs(2), [203, 0, 113, 63]).await;
    let service = Arc::new(service().with_upstreams(vec![upstream]));
    let query = query_for(b"\x07example\x03com\x00", RecordType::A);

    // One client asks, and its query is in flight for two seconds.
    let leading = {
        let service = Arc::clone(&service);
        let query = query.clone();
        tokio::spawn(async move {
            let mut out = Vec::new();
            service
                .handle(&query, context(Transport::Udp), &mut out)
                .await;
        })
    };
    tokio::time::sleep(Duration::from_millis(50)).await;

    // The answer arrives in the cache by another route, which is what the
    // leader itself does just before it sends.
    let owner = Name::parse(b"\x07example\x03com\x00", 0)
        .unwrap()
        .0
        .into_owned();
    let set = tadoru_core::RecordSet::new(vec![Record {
        name: owner,
        class: Class::IN,
        ttl: Ttl::new(300).unwrap(),
        rdata: RData::A([198, 51, 100, 7].into()),
    }])
    .unwrap();
    service.cache().insert(
        service.cache_generation(),
        set,
        tadoru_core::Kept::UNCHECKED,
        Instant::now(),
    );

    // A second client joins the question in flight and must not wait.
    let started = Instant::now();
    let mut out = Vec::new();
    service
        .handle(&query, context(Transport::Udp), &mut out)
        .await;

    assert!(
        started.elapsed() < Duration::from_millis(500),
        "the waiter waited {:?} for a query whose answer was cached",
        started.elapsed()
    );
    let reply = Message::parse(&out).unwrap();
    assert_eq!(reply.answers[0].rdata, RData::A([198, 51, 100, 7].into()));
    leading.abort();
}

/// A query that goes past the cache is still coalesced. What separates it
/// is what it may store, not who may share it: two clients asking the same
/// question with the same DNSSEC bits want the same answer.
#[tokio::test]
async fn queries_that_bypass_the_cache_are_still_coalesced() {
    let (upstream, asked) = slow_upstream(Duration::from_millis(80), [203, 0, 113, 64]).await;
    let service = Arc::new(service().with_upstreams(vec![upstream]));
    let query = query_with_dnssec(b"\x07example\x03com\x00", RecordType::A);

    let mut clients = tokio::task::JoinSet::new();
    for _ in 0..20 {
        let service = Arc::clone(&service);
        let query = query.clone();
        clients.spawn(async move {
            let mut out = Vec::new();
            service
                .handle(&query, context(Transport::Udp), &mut out)
                .await;
            out
        });
    }
    let mut answered = 0;
    while let Some(out) = clients.join_next().await {
        let out = out.unwrap();
        assert_eq!(Message::parse(&out).unwrap().rcode(), Rcode::NOERROR);
        answered += 1;
    }

    assert_eq!(answered, 20);
    assert_eq!(
        asked.load(Ordering::Relaxed),
        1,
        "twenty DNSSEC queries cost {} upstream queries",
        asked.load(Ordering::Relaxed)
    );
}

/// And such an answer is still not remembered. Sharing it with the clients
/// who asked the same way is not the same as storing it for the clients who
/// did not.
#[tokio::test]
async fn a_coalesced_bypass_answer_is_not_stored() {
    let (upstream, asked) = counting_upstream([203, 0, 113, 65]).await;
    let service = service().with_upstreams(vec![upstream]);
    let mut out = Vec::new();

    let signed = query_with_dnssec(b"\x07example\x03com\x00", RecordType::A);
    service
        .handle(&signed, context(Transport::Udp), &mut out)
        .await;

    out.clear();
    let plain = query_for(b"\x07example\x03com\x00", RecordType::A);
    service
        .handle(&plain, context(Transport::Udp), &mut out)
        .await;

    assert_eq!(
        asked.load(Ordering::Relaxed),
        2,
        "an answer fetched for a DNSSEC query was served to a plain one"
    );
}

/// Ask `query` twice. The first leads, and the second arrives at the moment its leader has
/// sent the answer and not yet left, which the hook of `resolver::InFlight` holds open: the
/// leader's task waits in it, on a thread of its own, until the second query has its answer.
/// It returns once the leader has left, so a query the caller asks next leads a new flight.
#[cfg(debug_assertions)]
async fn ask_at_the_send(
    service: &Arc<DnsService>,
    query: &[u8],
) -> (Message<'static>, Message<'static>) {
    let flights = Arc::clone(&service.inner.policy.load().asking);
    let (sent, at_the_send) = tokio::sync::oneshot::channel();
    let (release, held) = std::sync::mpsc::channel::<()>();
    flights.after_send(move || {
        let _ = sent.send(());
        // Off the worker, so the runtime still drives its timers and sockets while the leader
        // waits. A test that panics drops `release`, which lets this go as well.
        tokio::task::block_in_place(|| {
            let _ = held.recv();
        });
    });
    let mut leading = {
        let service = Arc::clone(service);
        let query = query.to_vec();
        tokio::spawn(async move {
            let mut out = Vec::new();
            service
                .handle(&query, context(Transport::Udp), &mut out)
                .await;
            out
        })
    };
    // The send, or the end of the first query. A first query that ends or panics before its
    // leader sends fails here at once, rather than waiting for a hook that never runs. The
    // first query also ends once it reads the answer from the channel that the leader filled,
    // in two orders. Most often the hook says it sent, `block_in_place` hands the first query
    // to another thread, that query ends, and both are ready when this looks: an unbiased
    // select took the end half of the time, and `biased` takes the send first. More rarely the
    // first query ends before the hook runs. Its flight is still in the map then, because the
    // leader leaves after the hook. So an end with the flight there waits on for the send, and
    // an end with no flight left fails.
    let mut at_the_send = at_the_send;
    let mut ended_first = None;
    let sent = tokio::time::timeout(Duration::from_secs(5), async {
        tokio::select! {
            biased;
            sent = &mut at_the_send => return sent.is_ok(),
            ended = &mut leading => ended_first = Some(ended),
        }
        loop {
            tokio::select! {
                biased;
                sent = &mut at_the_send => return sent.is_ok(),
                () = tokio::task::yield_now() => {
                    if flights.is_empty() {
                        panic!(
                            "the first query ended before its leader sent: {:?}",
                            ended_first.as_ref().map(|ended| ended
                                .as_ref()
                                .map(|out| Message::parse(out).map(|reply| reply.rcode())))
                        );
                    }
                }
            }
        }
    })
    .await;
    assert_eq!(
        sent,
        Ok(true),
        "the leader sent nothing within five seconds"
    );
    // A second inside the deadline of the pipeline, so a waiter that never hears fails here
    // and not on the SERVFAIL of that deadline.
    let mut late = Vec::new();
    let joined = tokio::time::timeout(
        Duration::from_secs(1),
        service.handle(query, context(Transport::Udp), &mut late),
    )
    .await;
    let _ = release.send(());
    assert!(
        joined.is_ok(),
        "the second query waited for an answer already sent"
    );
    let first = match ended_first {
        Some(ended) => ended.unwrap(),
        None => leading.await.unwrap(),
    };
    // The first client has its answer, and the leader may not have left yet: it leaves after
    // the hook returns, on its own task. A query asked now could still join the flight and
    // read the answer it kept, which is the very thing the caller means to rule out. So wait
    // for the flight to empty, and yield rather than sleep so the leader's task can run.
    tokio::time::timeout(Duration::from_secs(5), async {
        while !flights.is_empty() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the leader did not leave within five seconds");
    (
        Message::parse(&first).unwrap().into_owned(),
        Message::parse(&late).unwrap().into_owned(),
    )
}

/// The helper above fails at once where the first query ends before its leader sends. A panic
/// in the leader's task does that, and so does an answer that never reaches the flight. The
/// helper otherwise waited for a hook that never runs.
#[cfg(debug_assertions)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[should_panic(expected = "the first query ended before its leader sent")]
async fn a_first_query_that_ends_before_its_send_fails_at_once() {
    let (upstream, _) = counting_upstream([203, 0, 113, 68]).await;
    let service = Arc::new(service().with_upstreams(vec![upstream]));
    // EDNS version 1 is answered BADVERS before any resolution starts.
    let query = query_with_edns_version(b"\x07example\x03com\x00", RecordType::A, 1);
    let _ = ask_at_the_send(&service, &query).await;
}

/// A query with DO and no validator reads no cache, so the flight is the one thing that can
/// answer it. One that joins after the leader sent its answer and before the leader left gets
/// that answer. It got SERVFAIL while the flight sent on a broadcast channel, which a waiter
/// that subscribed after the send never heard.
#[cfg(debug_assertions)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_dnssec_query_that_joins_after_the_send_gets_the_answer() {
    let (upstream, asked) = counting_upstream([203, 0, 113, 66]).await;
    let service = Arc::new(service().with_upstreams(vec![upstream]));
    let query = query_with_dnssec(b"\x07example\x03com\x00", RecordType::A);

    let (first, late) = ask_at_the_send(&service, &query).await;

    for reply in [&first, &late] {
        assert_eq!(reply.rcode(), Rcode::NOERROR);
        assert_eq!(reply.answers[0].rdata, RData::A([203, 0, 113, 66].into()));
    }
    assert_eq!(
        asked.load(Ordering::Relaxed),
        1,
        "the late query asked again"
    );
    // Nothing was stored for it, so the cache could not have answered the late one.
    answer_from(&service, &query).await;
    assert_eq!(
        asked.load(Ordering::Relaxed),
        2,
        "a DNSSEC query read the cache"
    );
}

/// A plain query whose answer the leader did not store, here for a lifetime of zero. Its
/// second look in the cache finds nothing, and the flight answers it.
#[cfg(debug_assertions)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_plain_query_that_joins_after_an_unstored_send_gets_the_answer() {
    let owner = Name::parse(b"\x07example\x03com\x00", 0)
        .unwrap()
        .0
        .into_owned();
    let (upstream, asked) = answering_upstream(vec![Record {
        name: owner,
        class: Class::IN,
        ttl: Ttl::ZERO,
        rdata: RData::A([203, 0, 113, 67].into()),
    }])
    .await;
    let service = Arc::new(service().with_upstreams(vec![upstream]));
    let query = query_for(b"\x07example\x03com\x00", RecordType::A);

    let (first, late) = ask_at_the_send(&service, &query).await;

    for reply in [&first, &late] {
        assert_eq!(reply.rcode(), Rcode::NOERROR);
        assert_eq!(reply.answers[0].rdata, RData::A([203, 0, 113, 67].into()));
    }
    assert_eq!(
        asked.load(Ordering::Relaxed),
        1,
        "the late query asked again"
    );
    answer_from(&service, &query).await;
    assert_eq!(
        asked.load(Ordering::Relaxed),
        2,
        "an answer of lifetime zero was stored"
    );
}

/// A cached answer is never authoritative and always offers recursion. It
/// is somebody else's answer, repeated.
#[tokio::test]
async fn a_cached_answer_carries_the_right_flags() {
    let (upstream, _) = counting_upstream([203, 0, 113, 21]).await;
    let query = query_for(b"\x07example\x03com\x00", RecordType::A);

    let (_, second) = answer_twice(&query, vec![upstream]).await;

    let reply = Message::parse(&second).unwrap();
    assert!(
        !reply.flags.authoritative(),
        "a repeated answer claimed the zone"
    );
    assert!(reply.flags.recursion_available());
}

/// A cache is per service and not per query, so two services do not share
/// one. This is the test that fails if the cache is built inside `handle`.
#[tokio::test]
async fn each_service_has_its_own_cache() {
    let (upstream, asked) = counting_upstream([203, 0, 113, 22]).await;
    let query = query_for(b"\x07example\x03com\x00", RecordType::A);

    let mut out = Vec::new();
    service()
        .with_upstreams(vec![upstream.clone()])
        .handle(&query, context(Transport::Udp), &mut out)
        .await;
    service()
        .with_upstreams(vec![upstream])
        .handle(&query, context(Transport::Udp), &mut out)
        .await;

    assert_eq!(asked.load(Ordering::Relaxed), 2);
}

/// Clones share one cache, because every transport worker holds a clone and
/// a cache per worker would divide the hit ratio by the number of workers.
#[tokio::test]
async fn clones_of_one_service_share_a_cache() {
    let (upstream, asked) = counting_upstream([203, 0, 113, 23]).await;
    let query = query_for(b"\x07example\x03com\x00", RecordType::A);
    let service = service().with_upstreams(vec![upstream]);

    let mut out = Vec::new();
    service
        .clone()
        .handle(&query, context(Transport::Udp), &mut out)
        .await;
    service
        .clone()
        .handle(&query, context(Transport::Udp), &mut out)
        .await;

    assert_eq!(
        asked.load(Ordering::Relaxed),
        1,
        "the clones cached separately"
    );
}

/// A clone of the service is one count of the value that the clones share, and no store of it
/// counts one more holder.
#[test]
fn a_clone_of_the_service_is_one_count() {
    let service = service();
    let stores = |service: &DnsService| {
        (
            Arc::strong_count(&service.inner.cache),
            Arc::strong_count(&service.inner.rates),
            Arc::strong_count(&service.inner.policy),
            Arc::strong_count(&service.inner.scoped),
        )
    };
    let before = stores(&service);
    assert_eq!(Arc::strong_count(&service.inner), 1);
    let clone = service.clone();
    assert_eq!(Arc::strong_count(&service.inner), 2);
    assert!(Arc::ptr_eq(&service.inner, &clone.inner));
    assert_eq!(stores(&service), before, "a store counted the clone");
    drop(clone);
    assert_eq!(Arc::strong_count(&service.inner), 1);
}

/// A reload through any clone reaches every clone: a clone made before it, and a clone of that
/// clone, read the revision, the settings and the zones it put in force.
#[tokio::test]
async fn a_reload_is_seen_by_every_clone() {
    let first = service();
    let second = first.clone();
    let third = second.clone();
    let nas = query_for(b"\x03nas\x07example\x04test\x00", RecordType::A);
    let mut out = Vec::new();
    first.handle(&nas, context(Transport::Udp), &mut out).await;
    let before = Message::parse(&out).unwrap().into_owned();
    assert!(before.answers.is_empty(), "no zone yet");

    third.reload(
        Revision::new(7),
        Settings {
            deadline: Duration::from_millis(1_234),
            ..zoned_settings()
        },
    );
    for (clone, which) in [(&first, "first"), (&second, "second"), (&third, "third")] {
        assert_eq!(clone.revision(), 7, "{which}");
        assert_eq!(
            clone.settings().deadline,
            Duration::from_millis(1_234),
            "{which}"
        );
    }
    out.clear();
    first.handle(&nas, context(Transport::Udp), &mut out).await;
    let after = Message::parse(&out).unwrap().into_owned();
    assert_eq!(after.rcode(), Rcode::NOERROR);
    assert_eq!(after.answers.len(), 1, "the zone of the reload answered");
}

/// Two clones share the cache and the rate table: what one cached, the other reads, and what
/// one client asked through either counts against one limit.
#[tokio::test]
async fn two_clones_share_the_cache_and_the_rate_table() {
    let (upstream, asked) = counting_upstream([203, 0, 113, 42]).await;
    let service = DnsService::new()
        .built_with(Settings {
            rates: tadoru_core::RateLimits::new(3, Vec::new()),
            ..settings()
        })
        .with_upstreams(vec![upstream]);
    let (one, other) = (service.clone(), service.clone());
    let query = query_for(b"\x07example\x03com\x00", RecordType::A);
    let mut out = Vec::new();
    let answered = |response: Response| response == Response::Answered;
    assert!(answered(
        one.handle(&query, context(Transport::Udp), &mut out).await
    ));
    assert!(answered(
        other
            .handle(&query, context(Transport::Udp), &mut out)
            .await
    ));
    assert_eq!(
        asked.load(Ordering::Relaxed),
        1,
        "the second clone read the cache"
    );
    assert!(answered(
        other
            .handle(&query, context(Transport::Udp), &mut out)
            .await
    ));
    assert_eq!(
        one.handle(&query, context(Transport::Udp), &mut out).await,
        Response::Drop,
        "the fourth query of one client, across two clones, is past the limit"
    );
}

/// A builder on a clone changes the service it returns and leaves the one it was cloned from as
/// it was: its settings, the reach of its reloads, and the counts of its rate table.
#[tokio::test]
async fn a_builder_on_a_clone_leaves_the_original_alone() {
    let original = DnsService::new().built_with(Settings {
        rates: tadoru_core::RateLimits::new(1, Vec::new()),
        ..zoned_settings()
    });
    let deadline = original.settings().deadline;
    let built = original.clone().with_deadline(Duration::from_millis(777));
    assert_eq!(built.settings().deadline, Duration::from_millis(777));
    assert_eq!(original.settings().deadline, deadline, "the original moved");
    assert!(!Arc::ptr_eq(&original.inner, &built.inner));

    original.reload(Revision::new(9), settings_of(&original));
    assert_eq!(original.revision(), 9);
    assert_ne!(
        built.revision(),
        9,
        "a reload of the original reached the built one"
    );

    let nas = query_for(b"\x03nas\x07example\x04test\x00", RecordType::A);
    let mut out = Vec::new();
    assert_eq!(
        original
            .handle(&nas, context(Transport::Udp), &mut out)
            .await,
        Response::Answered
    );
    assert_eq!(
        original
            .handle(&nas, context(Transport::Udp), &mut out)
            .await,
        Response::Drop,
        "the original is past its limit"
    );
    assert_eq!(
        built.handle(&nas, context(Transport::Udp), &mut out).await,
        Response::Answered,
        "the built one counts on a table of its own"
    );
}

/// An ANY query is forwarded every time, and nothing from its response is
/// stored: not the response, and not the records inside it. A cached ANY
/// answer cannot say whether it held every type at the name, and an ANY
/// response is not a statement that the absent types are absent.
#[tokio::test]
async fn an_any_query_is_never_answered_from_the_cache() {
    let (upstream, asked) = counting_upstream([203, 0, 113, 24]).await;
    let any = query_for(b"\x07example\x03com\x00", RecordType::ANY);

    let _ = answer_twice(&any, vec![upstream.clone()]).await;
    assert_eq!(asked.load(Ordering::Relaxed), 2, "an ANY answer was reused");

    // And the records inside it are not filed under their own types. The
    // fake upstream answers every question with an address, so an ANY
    // response holds an A record; a later A query must still be forwarded.
    let service = service().with_upstreams(vec![upstream]);
    let mut out = Vec::new();
    service
        .handle(&any, context(Transport::Udp), &mut out)
        .await;
    let addresses = query_for(b"\x07example\x03com\x00", RecordType::A);
    service
        .handle(&addresses, context(Transport::Udp), &mut out)
        .await;

    assert_eq!(
        asked.load(Ordering::Relaxed),
        4,
        "the records inside an ANY response were filed under their own type"
    );
}

/// A name this server holds itself is answered from its own data, so the
/// cache never sees it and the answer stays authoritative.
#[tokio::test]
async fn a_local_name_does_not_go_through_the_cache() {
    let (upstream, asked) = counting_upstream([203, 0, 113, 25]).await;
    let query = query_for(b"\x07example\x04test\x00", RecordType::A);

    let (_, second) = answer_twice(&query, vec![upstream]).await;

    let reply = Message::parse(&second).unwrap();
    assert!(reply.flags.authoritative());
    assert_eq!(asked.load(Ordering::Relaxed), 0);
}

/// A query with checking disabled asks the upstream for data it would
/// otherwise refuse, so its answer must not become everybody's answer, and
/// it must not be answered from a cache that cannot say what was hidden.
#[tokio::test]
async fn a_checking_disabled_query_goes_past_the_cache() {
    let (upstream, asked) = counting_upstream([203, 0, 113, 30]).await;
    let mut query = query_for(b"\x07example\x03com\x00", RecordType::A);
    // The CD bit, in the second flags byte.
    query[3] |= 0b0001_0000;

    let _ = answer_twice(&query, vec![upstream.clone()]).await;
    assert_eq!(asked.load(Ordering::Relaxed), 2, "a CD answer was reused");

    // And the other direction: what a CD query fetched is not served to an
    // ordinary one.
    let plain = query_for(b"\x07example\x03com\x00", RecordType::A);
    let service = service().with_upstreams(vec![upstream]);
    let mut out = Vec::new();
    service
        .handle(&query, context(Transport::Udp), &mut out)
        .await;
    service
        .handle(&plain, context(Transport::Udp), &mut out)
        .await;
    assert_eq!(
        asked.load(Ordering::Relaxed),
        4,
        "an ordinary query was answered with what a CD query fetched"
    );
}

/// A query that wants DNSSEC records wants the signatures, and nothing here
/// stores them. A cached answer would be an unsigned copy of a signed name,
/// which a validating client has to treat as an attack.
#[tokio::test]
async fn a_dnssec_query_goes_past_the_cache() {
    let (upstream, asked) = counting_upstream([203, 0, 113, 31]).await;
    let query = query_with_dnssec(b"\x07example\x03com\x00", RecordType::A);

    let _ = answer_twice(&query, vec![upstream]).await;

    assert_eq!(asked.load(Ordering::Relaxed), 2, "a DO answer was reused");
}
