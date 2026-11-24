use super::*;

/// An upstream that answers its first `answers` questions with an address of a two second
/// lifetime, or NXDOMAIN for `gone.example.com`, and SERVFAIL after them. It counts what it
/// is asked.
pub(super) async fn counting(answers: usize) -> (Upstream, Arc<AtomicUsize>) {
    let socket = tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
    let local = socket.local_addr().unwrap();
    let asked = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&asked);
    tokio::spawn(async move {
        let mut buffer = vec![0u8; 4096];
        while let Ok((len, from)) = socket.recv_from(&mut buffer).await {
            if crate::not_a_query(&buffer[..len]) {
                continue;
            }
            let number = counted.fetch_add(1, Ordering::SeqCst);
            let Ok(query) = Message::parse(&buffer[..len]) else {
                continue;
            };
            let mut reply = Message::response_to(&query, 1232).into_owned();
            let name = query.questions[0].name.clone().into_owned();
            if number >= answers {
                reply.set_rcode(Rcode::SERVFAIL);
            } else if name.to_string().starts_with("gone.") {
                reply.set_rcode(Rcode::NXDOMAIN);
                reply.authorities.push(Record {
                    name: Name::from_text("example.com").unwrap(),
                    class: Class::IN,
                    ttl: Ttl::new(2).unwrap(),
                    rdata: RData::Soa(dns_proto::Soa {
                        mname: Name::from_text("ns.example.com").unwrap(),
                        rname: Name::from_text("root.example.com").unwrap(),
                        serial: dns_proto::Serial::new(1),
                        refresh: 7200,
                        retry: 3600,
                        expire: 604_800,
                        minimum: 2,
                    }),
                });
            } else {
                reply.answers.push(Record {
                    name,
                    class: Class::IN,
                    ttl: Ttl::new(2).unwrap(),
                    rdata: RData::A([192, 0, 2, 9].into()),
                });
            }
            let mut out = Vec::new();
            reply.write(&mut out).unwrap();
            let _ = socket.send_to(&out, from).await;
        }
    });
    (Upstream::udp([local]), asked)
}

/// Due in the last half of a two second life, and serve-stale off so an expiry is plain.
fn prefetching(upstream: Upstream, on: bool, rates: tadoru_core::RateLimits) -> DnsService {
    // One attempt, so a SERVFAIL ends a refresh rather than retrying it.
    let resolution = Resolution::new(
        resolver::UpstreamClient::new().with_timeout(Duration::from_millis(200)),
        resolver::RetryPolicy {
            deadline: Duration::from_millis(250),
            max_retries: 0,
            ..resolver::RetryPolicy::default()
        },
    );
    DnsService::new().built_with(Settings {
        forwarding: Forwarding {
            resolution,
            ..Forwarding::to(vec![upstream])
        },
        prefetch: on
            .then(|| tadoru_core::Prefetch::new(50, Ttl::new(1).unwrap()))
            .flatten(),
        rates,
        ..settings()
    })
}

async fn ask(service: &DnsService, wire: &[u8]) -> Message<'static> {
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

const WWW: &[u8] = b"\x03www\x07example\x03com\x00";

/// Wait up to a second for the upstream to have heard `count` questions.
async fn heard(asked: &AtomicUsize, count: usize) -> usize {
    let until = Instant::now() + Duration::from_secs(1);
    while asked.load(Ordering::SeqCst) < count && Instant::now() < until {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    asked.load(Ordering::SeqCst)
}

/// Wait a moment for any refresh a hit started, and answer the count it settled on.
async fn settled(asked: &AtomicUsize) -> usize {
    tokio::time::sleep(Duration::from_millis(200)).await;
    asked.load(Ordering::SeqCst)
}

/// A hit in the due window answers from the cache and refreshes behind it. The refreshed
/// entry then answers past the old one's end.
#[tokio::test]
async fn a_due_hit_refreshes_behind_a_cached_answer() {
    let (upstream, asked) = counting(usize::MAX).await;
    let service = prefetching(upstream, true, tadoru_core::RateLimits::off());
    assert_eq!(ask(&service, WWW).await.rcode(), Rcode::NOERROR);
    tokio::time::sleep(Duration::from_millis(1_200)).await;

    assert_eq!(ask(&service, WWW).await.rcode(), Rcode::NOERROR);
    assert_eq!(heard(&asked, 2).await, 2, "the due hit refreshed");
    // Past the end of the first answer, and inside the refreshed one's first half.
    tokio::time::sleep(Duration::from_millis(900)).await;
    assert_eq!(ask(&service, WWW).await.rcode(), Rcode::NOERROR);
    assert_eq!(settled(&asked).await, 2, "the refreshed entry answered");
}

/// A lookup of the flattening task that hits a due entry claims no prefetch. The claim
/// stays for the next client, whose hit refreshes behind the answer.
#[tokio::test]
async fn a_lookup_of_the_flattening_task_leaves_the_prefetch_to_a_client() {
    let (upstream, asked) = counting(usize::MAX).await;
    let service = prefetching(upstream, true, tadoru_core::RateLimits::off());
    assert_eq!(ask(&service, WWW).await.rcode(), Rcode::NOERROR);
    tokio::time::sleep(Duration::from_millis(1_200)).await;

    let looked = service
        .flatten_lookup(&name_of("www.example.com"), RecordType::A)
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
    assert_eq!(settled(&asked).await, 1, "the lookup refreshed nothing");
    assert_eq!(ask(&service, WWW).await.rcode(), Rcode::NOERROR);
    assert_eq!(heard(&asked, 2).await, 2, "the client's due hit refreshed");
}

/// One prefetch per life. The refresh fails, so the same entry stays live and claimed, and
/// a second due hit starts nothing. The entry it reads is the one the claim is on, not one a
/// refresh replaced. Found by review.
#[tokio::test]
async fn a_second_due_hit_in_one_life_starts_nothing() {
    let (upstream, asked) = counting(1).await;
    let service = prefetching(upstream, true, tadoru_core::RateLimits::off());
    assert_eq!(ask(&service, WWW).await.rcode(), Rcode::NOERROR);
    tokio::time::sleep(Duration::from_millis(1_100)).await;

    assert_eq!(ask(&service, WWW).await.rcode(), Rcode::NOERROR);
    assert_eq!(
        settled(&asked).await,
        2,
        "the due hit refreshed, and it failed"
    );
    let again = ask(&service, WWW).await;
    assert_eq!(
        again.rcode(),
        Rcode::NOERROR,
        "the live entry still answers"
    );
    assert_eq!(settled(&asked).await, 2, "the claim held");
}

/// With prefetch off, a hit in the same window asks nothing.
#[tokio::test]
async fn with_prefetch_off_a_hit_asks_nothing() {
    let (upstream, asked) = counting(usize::MAX).await;
    let service = prefetching(upstream, false, tadoru_core::RateLimits::off());
    assert_eq!(ask(&service, WWW).await.rcode(), Rcode::NOERROR);
    tokio::time::sleep(Duration::from_millis(1_200)).await;
    assert_eq!(ask(&service, WWW).await.rcode(), Rcode::NOERROR);
    assert_eq!(settled(&asked).await, 1);
}

/// A denial is never refreshed early.
#[tokio::test]
async fn a_denial_is_not_prefetched() {
    let (upstream, asked) = counting(usize::MAX).await;
    let service = prefetching(upstream, true, tadoru_core::RateLimits::off());
    let gone = b"\x04gone\x07example\x03com\x00";
    assert_eq!(ask(&service, gone).await.rcode(), Rcode::NXDOMAIN);
    tokio::time::sleep(Duration::from_millis(1_200)).await;
    assert_eq!(ask(&service, gone).await.rcode(), Rcode::NXDOMAIN);
    assert_eq!(settled(&asked).await, 1);
}

/// A client that spent half its resolutions a minute gets its hit, and no prefetch starts.
#[tokio::test]
async fn a_client_past_half_its_budget_starts_no_prefetch() {
    let (upstream, asked) = counting(usize::MAX).await;
    let rates = tadoru_core::RateLimits::new(1_000, Vec::new()).with_resolutions(2, 10);
    let service = prefetching(upstream, true, rates);
    assert_eq!(ask(&service, WWW).await.rcode(), Rcode::NOERROR);
    tokio::time::sleep(Duration::from_millis(1_200)).await;
    assert_eq!(ask(&service, WWW).await.rcode(), Rcode::NOERROR);
    assert_eq!(settled(&asked).await, 1, "one of two spent is half");
}
