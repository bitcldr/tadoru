//! A bare denial, a denial with no SOA, kept for the time an operator sets (task 13 of
//! `11-console-parity/05-resolver-and-forwarders.md`, ADR-341 point 5).
//!
//! The limit lives in the cache, and the binary sets it at the apply of a revision with
//! `Cache::reload`. These tests set it the same way. Each upstream here answers from a script and
//! notes what it heard, so a count of the questions says whether the cache answered.

use super::*;
use std::sync::atomic::AtomicBool;
use tadoru_core::Value;

/// What a scripted server answers a query with, given the query, its name in lower case with no
/// final dot, and its type.
type Script = dyn Fn(&Message<'_>, &str, RecordType) -> Message<'static> + Send + Sync;

/// A server on loopback that answers by `script`.
struct Served {
    socket: SocketAddr,
    /// Each question it heard, in order.
    heard: Arc<Mutex<Vec<(String, RecordType)>>>,
    /// Notified when the held question arrives.
    came: Arc<tokio::sync::Notify>,
    /// Lets the reply to the held question go.
    release: Arc<tokio::sync::Notify>,
}

impl Served {
    fn upstream(&self) -> Upstream {
        Upstream::udp([self.socket])
    }

    /// How often it heard `owner` of `rtype`.
    fn count(&self, owner: &str, rtype: RecordType) -> usize {
        self.heard
            .lock()
            .unwrap()
            .iter()
            .filter(|(name, heard)| name == owner && *heard == rtype)
            .count()
    }

    /// Wait, with a bound, until the held question arrives.
    async fn held(&self) {
        tokio::time::timeout(Duration::from_secs(5), self.came.notified())
            .await
            .expect("the held question arrived");
    }
}

/// A server that answers by `script`. Its reply to `held`, the question of that name and type
/// that comes that many times, the first being 1, waits until `release` is notified.
async fn serve(script: Arc<Script>, held: Option<(&str, RecordType, usize)>) -> Served {
    let socket = Arc::new(tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap());
    let local = socket.local_addr().unwrap();
    let heard: Arc<Mutex<Vec<(String, RecordType)>>> = Arc::default();
    let came = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Notify::new());
    let mut holding = held.map(|(owner, rtype, nth)| (owner.to_owned(), rtype, nth));
    let (log, arrived, freed) = (Arc::clone(&heard), Arc::clone(&came), Arc::clone(&release));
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
            log.lock().unwrap().push((owner.clone(), question.qtype));
            let mut out = Vec::new();
            script(&query, &owner, question.qtype)
                .write(&mut out)
                .unwrap();
            let at = log
                .lock()
                .unwrap()
                .iter()
                .filter(|(name, rtype)| *name == owner && *rtype == question.qtype)
                .count();
            if holding.as_ref() == Some(&(owner, question.qtype, at)) {
                holding = None;
                arrived.notify_one();
                let (socket, freed) = (Arc::clone(&socket), Arc::clone(&freed));
                tokio::spawn(async move {
                    freed.notified().await;
                    let _ = socket.send_to(&out, from).await;
                });
            } else {
                let _ = socket.send_to(&out, from).await;
            }
        }
    });
    Served {
        socket: local,
        heard,
        came,
        release,
    }
}

/// A reply to `query` with `rcode`, `answers` and `authorities`, and AA as given.
fn replying(
    query: &Message<'_>,
    rcode: Rcode,
    answers: Vec<Record<'static>>,
    authorities: Vec<Record<'static>>,
    aa: bool,
) -> Message<'static> {
    let mut reply = Message::response_to(query, 1232).into_owned();
    reply.set_rcode(rcode);
    reply.flags = reply.flags.with_authoritative(aa);
    reply.answers = answers;
    reply.authorities = authorities;
    reply
}

/// An NXDOMAIN with nothing in it.
fn bare_nxdomain(query: &Message<'_>) -> Message<'static> {
    replying(query, Rcode::NXDOMAIN, Vec::new(), Vec::new(), true)
}

/// A NOERROR with nothing in it.
fn bare_nodata(query: &Message<'_>) -> Message<'static> {
    replying(query, Rcode::NOERROR, Vec::new(), Vec::new(), true)
}

fn address(owner: &str, ttl: u32) -> Record<'static> {
    Record::new(
        name_of(owner),
        Class::IN,
        Ttl::new(ttl).unwrap(),
        RData::A([192, 0, 2, 9].into()),
    )
}

fn soa_of_zone(apex: &str) -> Record<'static> {
    Record::new(
        name_of(apex),
        Class::IN,
        Ttl::new(300).unwrap(),
        RData::Soa(dns_proto::Soa {
            mname: name_of(&format!("ns.{apex}")),
            rname: name_of(&format!("admin.{apex}")),
            serial: 1,
            refresh: 1,
            retry: 1,
            expire: 1,
            minimum: 300,
        }),
    )
}

/// The limits of the cache, as the binary sets them at the apply of a revision: a bare denial
/// lives `bare` seconds at most, and every entry `maximum`.
fn limit(service: &DnsService, bare: u32, maximum: u32) {
    service.cache.reload(
        TtlLimits {
            minimum: Ttl::ZERO,
            maximum: Ttl::new(maximum).unwrap(),
            denial_without_soa: Ttl::new(bare).unwrap(),
        },
        cache::StaleLimits::OFF,
        Cache::DEFAULT_BYTES,
    );
}

/// A service that forwards to `upstream`, with a short wait, a deadline of two seconds and no
/// retry, so a question that the upstream never answers ends soon.
fn forwarding(upstream: Upstream, dnssec: Option<Arc<resolver::Validator>>) -> DnsService {
    let resolution = Resolution::new(
        resolver::UpstreamClient::new().with_timeout(Duration::from_millis(1_000)),
        resolver::RetryPolicy {
            deadline: Duration::from_millis(2_000),
            max_retries: 0,
            ..resolver::RetryPolicy::default()
        },
    );
    DnsService::new().built_with(Settings {
        forwarding: Forwarding {
            resolution,
            ..Forwarding::to(vec![upstream])
        },
        dnssec,
        ..settings()
    })
}

/// What the cache holds at `owner` for a question of `rtype`.
fn held_at(service: &DnsService, owner: &str, rtype: RecordType) -> Option<cache::Hit> {
    let key = tadoru_core::CacheKey::new(name_of(owner), Class::IN, service.cache_generation());
    service.cache.get(&key, rtype, Instant::now())
}

/// The bare denial that the cache holds at `owner` for a question of `rtype`: an NXDOMAIN, or a
/// NODATA of that type, with no SOA.
fn bare_at(service: &DnsService, owner: &str, rtype: RecordType) -> Option<cache::Hit> {
    held_at(service, owner, rtype).filter(|hit| match &hit.value {
        Value::NameDoesNotExist(denial) | Value::NoRecordsOfThisType(denial) => {
            denial.soa.is_none()
        }
        _ => false,
    })
}

/// Ask `owner` of `rtype` and give the reply.
async fn ask(service: &DnsService, owner: &str, rtype: RecordType) -> Message<'static> {
    answer_from(service, &query_for(&wire_of(owner), rtype)).await
}

/// Wait, with a bound, until no question is in flight, so the leader of each has written the
/// cache and left.
async fn settled(service: &DnsService) {
    tokio::time::timeout(Duration::from_secs(5), async {
        while !service.policy.load().asking.is_empty() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("each flight ended within five seconds");
}

/// A server that denies every name with no SOA, and answers NOERROR with nothing for `nodata`.
fn denying(nodata: &'static str) -> Arc<Script> {
    Arc::new(move |query, owner, _| match owner == nodata {
        true => bare_nodata(query),
        false => bare_nxdomain(query),
    })
}

/// An NXDOMAIN with no SOA is kept for the limit: a second question of any type at the name goes
/// nowhere, and the entry lives the limit. At 0 nothing is kept, and `maximum_ttl` below the limit
/// caps it. Break: send a bare denial to `Cache::deny`, which refuses it (one question too many).
#[tokio::test]
async fn a_bare_nxdomain_is_kept_for_the_setting_and_not_at_0() {
    let served = serve(denying(""), None).await;
    let service = forwarding(served.upstream(), None);
    limit(&service, 300, 86_400);
    for _ in 0..2 {
        let reply = ask(&service, "gone.example", RecordType::A).await;
        assert_eq!(reply.rcode(), Rcode::NXDOMAIN);
        assert!(reply.authorities.is_empty(), "no SOA in the answer");
    }
    assert_eq!(
        ask(&service, "gone.example", RecordType::MX).await.rcode(),
        Rcode::NXDOMAIN
    );
    assert_eq!(served.count("gone.example", RecordType::A), 1);
    assert_eq!(
        served.count("gone.example", RecordType::MX),
        0,
        "NXDOMAIN denies each type"
    );
    let hit = bare_at(&service, "gone.example", RecordType::A).expect("a bare denial");
    assert_eq!(hit.stored.seconds(), 300);

    let served = serve(denying(""), None).await;
    let service = forwarding(served.upstream(), None);
    limit(&service, 0, 86_400);
    for _ in 0..2 {
        assert_eq!(
            ask(&service, "gone.example", RecordType::A).await.rcode(),
            Rcode::NXDOMAIN
        );
    }
    assert_eq!(served.count("gone.example", RecordType::A), 2, "kept at 0");

    let served = serve(denying(""), None).await;
    let service = forwarding(served.upstream(), None);
    limit(&service, 300, 60);
    ask(&service, "gone.example", RecordType::A).await;
    let hit = bare_at(&service, "gone.example", RecordType::A).expect("a bare denial");
    assert_eq!(hit.stored.seconds(), 60, "maximum_ttl caps it");
}

/// A NOERROR with no answer and no SOA is a bare NODATA: kept for its type alone, so another type
/// at the name still goes upstream. At 0 it is not kept. Break: store it as a denial of the name.
#[tokio::test]
async fn a_bare_nodata_is_kept_for_its_type_alone() {
    let served = serve(denying("empty.example"), None).await;
    let service = forwarding(served.upstream(), None);
    limit(&service, 300, 86_400);
    for _ in 0..2 {
        let reply = ask(&service, "empty.example", RecordType::AAAA).await;
        assert_eq!(reply.rcode(), Rcode::NOERROR);
        assert!(reply.answers.is_empty());
    }
    assert_eq!(served.count("empty.example", RecordType::AAAA), 1);
    ask(&service, "empty.example", RecordType::A).await;
    assert_eq!(
        served.count("empty.example", RecordType::A),
        1,
        "another type"
    );
    assert!(bare_at(&service, "empty.example", RecordType::AAAA).is_some());

    let served = serve(denying("empty.example"), None).await;
    let service = forwarding(served.upstream(), None);
    limit(&service, 0, 86_400);
    for _ in 0..2 {
        ask(&service, "empty.example", RecordType::AAAA).await;
    }
    assert_eq!(served.count("empty.example", RecordType::AAAA), 2);
}

/// An alias with nothing at its end, NOERROR or NXDOMAIN, and no SOA, denies nothing. The alias is
/// kept, and neither its owner nor its target holds a denial, so a question for the target goes
/// upstream. (Across routes on a route with validation, ADR-179 chases the target on its own route,
/// which `a_denial_of_the_ordinary_route_at_a_name_of_a_forward_is_chased` holds.) Break: drop the
/// check of the empty answer section of `resolver::cacheable::is_bare`.
#[tokio::test]
async fn an_alias_with_nothing_at_its_end_is_no_denial() {
    for rcode in [Rcode::NOERROR, Rcode::NXDOMAIN] {
        let script: Arc<Script> = Arc::new(move |query, owner, _| match owner {
            "www.example" => replying(
                query,
                rcode,
                vec![Record::new(
                    name_of("www.example"),
                    Class::IN,
                    Ttl::new(300).unwrap(),
                    RData::Cname(name_of("cdn.example")),
                )],
                Vec::new(),
                true,
            ),
            _ => bare_nxdomain(query),
        });
        let served = serve(script, None).await;
        let service = forwarding(served.upstream(), None);
        limit(&service, 300, 86_400);
        let reply = ask(&service, "www.example", RecordType::A).await;
        assert_eq!(reply.rcode(), rcode);
        assert!(
            matches!(
                held_at(&service, "www.example", RecordType::CNAME).map(|hit| hit.value),
                Some(Value::Positive(_))
            ),
            "{rcode:?}: the alias is kept"
        );
        assert!(
            bare_at(&service, "www.example", RecordType::A).is_none(),
            "{rcode:?}"
        );
        assert!(
            bare_at(&service, "cdn.example", RecordType::A).is_none(),
            "{rcode:?}"
        );
        let before = served.count("cdn.example", RecordType::A);
        ask(&service, "cdn.example", RecordType::A).await;
        assert_eq!(
            served.count("cdn.example", RecordType::A),
            before + 1,
            "{rcode:?}"
        );
    }
}

/// A referral from a forwarder, NOERROR with an NS set and no answer, is no denial: the forward
/// holds it as a failure, as it did before this task, and no bare NODATA. An NXDOMAIN with the NS
/// set of its zone is the answer of type 4 of RFC 2308 section 2.1, and it is kept. Breaks: drop
/// the check of NS records (a bare NODATA is kept), or refuse each NS record (the type 4 answer
/// goes upstream twice).
#[tokio::test]
async fn a_referral_is_no_denial_and_a_type_4_answer_is() {
    let servers = || {
        vec![Record::new(
            name_of("example"),
            Class::IN,
            Ttl::new(300).unwrap(),
            RData::Ns(name_of("ns.example")),
        )]
    };
    let script: Arc<Script> = Arc::new(move |query, owner, _| match owner {
        "www.example" => replying(query, Rcode::NOERROR, Vec::new(), servers(), false),
        _ => replying(query, Rcode::NXDOMAIN, Vec::new(), servers(), true),
    });
    let served = serve(script, None).await;
    let service = forwarding(served.upstream(), None);
    limit(&service, 300, 86_400);
    for _ in 0..2 {
        ask(&service, "www.example", RecordType::A).await;
        ask(&service, "gone.example", RecordType::A).await;
    }
    let held = held_at(&service, "www.example", RecordType::A).map(|hit| hit.value);
    assert!(matches!(held, Some(Value::Failed)), "a referral: {held:?}");
    assert!(bare_at(&service, "gone.example", RecordType::A).is_some());
    assert_eq!(
        served.count("gone.example", RecordType::A),
        1,
        "a type 4 answer"
    );
}

/// A reply to another question is read by nothing that keeps it: the client of a forward checks
/// the question that came back, and `resolver::cacheable` does not. So the bare NXDOMAIN of
/// another name keeps nothing, and the client gets no answer from it. Break: read a reply with
/// another question in the client of a forward.
#[tokio::test]
async fn a_reply_to_another_question_keeps_nothing() {
    let script: Arc<Script> = Arc::new(|query, _, _| {
        let mut other = query.clone().into_owned();
        other.questions[0].name = name_of("other.example");
        bare_nxdomain(&other)
    });
    let served = serve(script, None).await;
    let service = forwarding(served.upstream(), None);
    limit(&service, 300, 86_400);
    let reply = ask(&service, "gone.example", RecordType::A).await;
    assert_eq!(reply.rcode(), Rcode::SERVFAIL);
    assert!(bare_at(&service, "gone.example", RecordType::A).is_none());
    assert!(bare_at(&service, "other.example", RecordType::A).is_none());
}

/// A signed root and a signed `example`, behind one forwarder: the root's keys, the DS set of
/// `example` and its keys. `denial` answers every other question.
fn signed_forwarder(
    root: &resolver::testing::Signed,
    example: resolver::testing::Signed,
    denial: Arc<Script>,
) -> Arc<Script> {
    let root_keys = root.key_set();
    let ds = root.sign(vec![example.ds()]);
    let keys = example.key_set();
    Arc::new(move |query, owner, rtype| match (owner, rtype) {
        ("", RecordType::DNSKEY) => {
            replying(query, Rcode::NOERROR, root_keys.clone(), Vec::new(), false)
        }
        ("example", RecordType::DS) => {
            replying(query, Rcode::NOERROR, ds.clone(), Vec::new(), false)
        }
        ("example", RecordType::DNSKEY) => {
            replying(query, Rcode::NOERROR, keys.clone(), Vec::new(), false)
        }
        _ => denial(query, owner, rtype),
    })
}

/// The NSEC of the apex of `example`, signed, with a lifetime of `ttl`. Its next name is
/// `www.example`, so it covers `nx.example` and the wildcard `*.example`.
fn apex_nsec(example: &resolver::testing::Signed, ttl: u32) -> Vec<Record<'static>> {
    example.sign(vec![Record::new(
        name_of("example"),
        Class::IN,
        Ttl::new(ttl).unwrap(),
        RData::Nsec(dns_proto::Nsec {
            next_domain_name: name_of("www.example"),
            type_bit_maps: dns_proto::TypeBitmap::from_types(&[
                RecordType::SOA,
                RecordType::NS,
                RecordType::DNSKEY,
                RecordType::NSEC,
                RecordType::RRSIG,
            ]),
        }),
    )])
}

/// A Secure bare NXDOMAIN whose proof lives 30 seconds is kept for 30, with the limit at 300, and a
/// client with DO gets the proof from the cache. Break: write the denial with no lifetime of its
/// proof in `Answer::kept` (it lives 300).
#[tokio::test]
async fn a_secure_proof_shorter_than_the_setting_caps_it() {
    let root = resolver::testing::Signed::around_now(".");
    let example = resolver::testing::Signed::around_now("example");
    let proof = apex_nsec(&example, 30);
    let denial: Arc<Script> = Arc::new(move |query, _, _| {
        replying(query, Rcode::NXDOMAIN, Vec::new(), proof.clone(), false)
    });
    let served = serve(signed_forwarder(&root, example, denial), None).await;
    let service = forwarding(served.upstream(), Some(validating(root.anchor())));
    limit(&service, 300, 86_400);
    let reply = answer_from(
        &service,
        &query_with_dnssec(&wire_of("nx.example"), RecordType::A),
    )
    .await;
    assert_eq!(reply.rcode(), Rcode::NXDOMAIN);
    assert!(reply.flags.authentic_data(), "Secure");
    let hit = bare_at(&service, "nx.example", RecordType::A).expect("a bare denial");
    assert_eq!(hit.validation, tadoru_core::Validation::Secure);
    assert!(
        (29..=30).contains(&hit.stored.seconds()),
        "{}",
        hit.stored.seconds()
    );
    let Value::NameDoesNotExist(denial) = &hit.value else {
        panic!("an NXDOMAIN");
    };
    assert_eq!(denial.evidence().sets().len(), 1, "the proof is kept");
    let before = served.count("nx.example", RecordType::A);
    let again = answer_from(
        &service,
        &query_with_dnssec(&wire_of("nx.example"), RecordType::A),
    )
    .await;
    assert_eq!(
        served.count("nx.example", RecordType::A),
        before,
        "from the cache"
    );
    let types: Vec<RecordType> = again.authorities.iter().map(Record::record_type).collect();
    assert!(types.contains(&RecordType::NSEC), "{types:?}");
}

/// The hash of `example` with no salt and no iterations. `resolver` holds the test that it is.
const EXAMPLE_HASH: &str = "3msev9usmd4br9s97v51r2tdvmr9iqo1";

/// A forwarded NXDOMAIN of the name that spells the hash of the one NSEC3 of `example`, with that
/// NSEC3 at the name, signed, a life of 30 seconds, and no SOA. The NSEC3 says nothing of a name
/// that exists (RFC 5155 section 7.2.8), so the denial is bare: Secure, and kept for the life of
/// its proof (review BT-C-001). Break: read the NSEC3 at the name as a record that says the name
/// exists (nothing is kept).
#[tokio::test]
async fn a_bare_denial_with_an_nsec3_at_its_name_is_kept() {
    let root = resolver::testing::Signed::around_now(".");
    let example = resolver::testing::Signed::around_now("example");
    let owner = format!("{EXAMPLE_HASH}.example");
    let proof = example.sign(vec![Record::new(
        name_of(&owner),
        Class::IN,
        Ttl::new(30).unwrap(),
        RData::Nsec3(
            dns_proto::Nsec3::new(
                dns_proto::Nsec3Hash::SHA1,
                0,
                0,
                Vec::new(),
                dns_proto::Nsec3::hash_from_base32hex(EXAMPLE_HASH.as_bytes()).unwrap(),
                dns_proto::TypeBitmap::from_types(&[
                    RecordType::SOA,
                    RecordType::NS,
                    RecordType::DNSKEY,
                    RecordType::NSEC3PARAM,
                    RecordType::RRSIG,
                ]),
            )
            .unwrap(),
        ),
    )]);
    let denial: Arc<Script> = Arc::new(move |query, _, _| {
        replying(query, Rcode::NXDOMAIN, Vec::new(), proof.clone(), false)
    });
    let served = serve(signed_forwarder(&root, example, denial), None).await;
    let service = forwarding(served.upstream(), Some(validating(root.anchor())));
    limit(&service, 300, 86_400);
    let reply = answer_from(
        &service,
        &query_with_dnssec(&wire_of(&owner), RecordType::A),
    )
    .await;
    assert_eq!(reply.rcode(), Rcode::NXDOMAIN);
    assert!(reply.flags.authentic_data(), "Secure");
    let hit = bare_at(&service, &owner, RecordType::A).expect("a bare denial");
    assert_eq!(hit.validation, tadoru_core::Validation::Secure);
    assert!(
        (29..=30).contains(&hit.stored.seconds()),
        "{}",
        hit.stored.seconds()
    );
}

/// A bare NXDOMAIN of a signed zone with no proof is Bogus: the client gets SERVFAIL, the cache
/// holds the failure for `failure_ttl` and no bare denial, and the next question asks nobody. The
/// question for the SOA of the name names the zone, so the chase knows the zone is signed. Break:
/// write the denial of a Bogus answer as Unchecked.
#[tokio::test]
async fn a_bogus_bare_denial_is_a_failure_for_failure_ttl() {
    let root = resolver::testing::Signed::around_now(".");
    let example = resolver::testing::Signed::around_now("example");
    let soa = example.sign(vec![soa_of_zone("example")]);
    let denial: Arc<Script> = Arc::new(move |query, _, rtype| match rtype {
        RecordType::SOA => replying(query, Rcode::NXDOMAIN, Vec::new(), soa.clone(), false),
        _ => bare_nxdomain(query),
    });
    let served = serve(signed_forwarder(&root, example, denial), None).await;
    let service = forwarding(served.upstream(), Some(validating(root.anchor())));
    service.reload(
        2,
        Settings {
            failure_ttl: Ttl::new(45).unwrap(),
            ..service.policy.load().settings.clone()
        },
    );
    limit(&service, 300, 86_400);
    assert_eq!(
        ask(&service, "nx.example", RecordType::A).await.rcode(),
        Rcode::SERVFAIL
    );
    let hit = held_at(&service, "nx.example", RecordType::A).expect("a failure entry");
    assert!(matches!(hit.value, Value::Bogus(_)), "{:?}", hit.value);
    assert_eq!(hit.stored.seconds(), 45, "failure_ttl");
    // The failure of the question stands before a denial of the name in a read of its type, so
    // another type says whether a bare denial was written beside it.
    assert!(
        bare_at(&service, "nx.example", RecordType::MX).is_none(),
        "no bare denial"
    );
    let before = served.count("nx.example", RecordType::A);
    assert_eq!(
        ask(&service, "nx.example", RecordType::A).await.rcode(),
        Rcode::SERVFAIL
    );
    assert_eq!(served.count("nx.example", RecordType::A), before);
}

/// Where the chase cannot find the zone of an unproved bare denial, because the forwarder answers
/// the question for its SOA bare too, the answer is SERVFAIL, as before this task: no bare denial
/// and no Bogus failure entry (decision 589 Q3, finding F-1). Break: none in this code; it holds
/// the behavior that the manual states.
#[tokio::test]
async fn an_unproved_bare_denial_whose_zone_cannot_be_found_fails_as_before() {
    let root = resolver::testing::Signed::around_now(".");
    let example = resolver::testing::Signed::around_now("example");
    let denial: Arc<Script> = Arc::new(|query, _, _| bare_nxdomain(query));
    let served = serve(signed_forwarder(&root, example, denial), None).await;
    let service = forwarding(served.upstream(), Some(validating(root.anchor())));
    limit(&service, 300, 86_400);
    assert_eq!(
        ask(&service, "nx.example", RecordType::A).await.rcode(),
        Rcode::SERVFAIL
    );
    assert!(
        served.count("nx.example", RecordType::SOA) > 0,
        "the chase asked for the zone"
    );
    let held = held_at(&service, "nx.example", RecordType::A).map(|hit| hit.value);
    assert!(
        !matches!(
            held,
            Some(Value::Bogus(_) | Value::NameDoesNotExist(_) | Value::NoRecordsOfThisType(_))
        ),
        "{held:?}"
    );
}

/// A clock that the gate does not trust leaves a signed proof undecided for a grace name. Such a
/// bare denial is kept 30 seconds at most, whatever the limit (`kept_ttl`). Break: give an
/// Indeterminate denial the limit alone.
#[tokio::test]
async fn an_indeterminate_bare_denial_lives_30_seconds_at_most() {
    let root = resolver::testing::Signed::around_now(".");
    let example = resolver::testing::Signed::around_now("example");
    let proof = apex_nsec(&example, 300);
    let denial: Arc<Script> = Arc::new(move |query, _, _| {
        replying(query, Rcode::NXDOMAIN, Vec::new(), proof.clone(), false)
    });
    let served = serve(signed_forwarder(&root, example, denial), None).await;
    let clock = tadoru_core::ClockGate::new(
        std::time::UNIX_EPOCH,
        Instant::now(),
        Duration::from_secs(3_600),
    );
    let validator = Arc::new(resolver::Validator {
        clock: Arc::new(clock),
        grace_names: vec![name_of("nx.example")],
        ..resolver::Validator::clone(&validating(root.anchor()))
    });
    let service = forwarding(served.upstream(), Some(validator));
    limit(&service, 300, 86_400);
    assert_eq!(
        ask(&service, "nx.example", RecordType::A).await.rcode(),
        Rcode::NXDOMAIN
    );
    let hit = bare_at(&service, "nx.example", RecordType::A).expect("a bare denial");
    assert!(
        matches!(hit.validation, tadoru_core::Validation::Indeterminate(_)),
        "{:?}",
        hit.validation
    );
    assert!(hit.stored.seconds() <= 30, "{}", hit.stored.seconds());
}

/// A revision from 300 to 0 drops each bare denial, and none is kept after it. Break: skip the drop
/// in `Cache::reload` (the third question is answered from the cache).
#[tokio::test]
async fn a_revision_from_300_to_0_serves_no_bare_denial_after_it() {
    let served = serve(denying(""), None).await;
    let service = forwarding(served.upstream(), None);
    limit(&service, 300, 86_400);
    ask(&service, "gone.example", RecordType::A).await;
    ask(&service, "gone.example", RecordType::A).await;
    assert_eq!(served.count("gone.example", RecordType::A), 1);
    limit(&service, 0, 86_400);
    assert!(bare_at(&service, "gone.example", RecordType::A).is_none());
    ask(&service, "gone.example", RecordType::A).await;
    ask(&service, "gone.example", RecordType::A).await;
    assert_eq!(served.count("gone.example", RecordType::A), 3);
}

/// A resolution that started at 300 and ends after a revision to 0 stores nothing: the limit is
/// read under the lock of the shard when the reply comes, not when the question went out. The
/// reply waits at the upstream until the revision applied. The race of the read and the lock
/// itself is the cache's own test (`a_store_paused_before_its_lock`). Break: read the limit when
/// the question goes out and pass it to the write.
#[tokio::test]
async fn a_revision_to_0_while_a_resolution_runs_stores_nothing() {
    let served = serve(denying(""), Some(("gone.example", RecordType::A, 1))).await;
    let service = Arc::new(forwarding(served.upstream(), None));
    limit(&service, 300, 86_400);
    let asking = Arc::clone(&service);
    let query = tokio::spawn(async move { ask(&asking, "gone.example", RecordType::A).await });
    served.held().await;
    limit(&service, 0, 86_400);
    served.release.notify_one();
    let reply = tokio::time::timeout(Duration::from_secs(5), query)
        .await
        .expect("the answer came")
        .unwrap();
    assert_eq!(reply.rcode(), Rcode::NXDOMAIN);
    settled(&service).await;
    assert!(held_at(&service, "gone.example", RecordType::A).is_none());
    ask(&service, "gone.example", RecordType::A).await;
    assert_eq!(served.count("gone.example", RecordType::A), 2);
}

/// A refresh behind the cache, a prefetch, whose reply is a bare NXDOMAIN, stores it at 300. One
/// that started at 300 and ends after a revision to 0 stores nothing, so work that was under way
/// cannot undo the revision. The reply waits at the upstream until the revision applied, and the
/// test waits until the flight ended before it reads the cache. Break: read the limit when the
/// prefetch starts.
#[tokio::test]
async fn a_refresh_across_a_revision_to_0_stores_nothing() {
    for (after, kept) in [(300, true), (0, false)] {
        let gone = Arc::new(AtomicBool::new(false));
        let now_gone = Arc::clone(&gone);
        let script: Arc<Script> =
            Arc::new(
                move |query, owner, _| match now_gone.load(Ordering::SeqCst) {
                    true => bare_nxdomain(query),
                    false => replying(
                        query,
                        Rcode::NOERROR,
                        vec![address(owner, 8)],
                        Vec::new(),
                        false,
                    ),
                },
            );
        // The second question is the refresh's.
        let served = serve(script, Some(("www.example", RecordType::A, 2))).await;
        let service = DnsService::new().built_with(Settings {
            forwarding: Forwarding::to(vec![served.upstream()]),
            prefetch: tadoru_core::Prefetch::new(50, Ttl::new(1).unwrap()),
            ..settings()
        });
        limit(&service, 300, 86_400);
        ask(&service, "www.example", RecordType::A).await;
        gone.store(true, Ordering::SeqCst);
        // The second half of a life of eight seconds, where a hit is due, with nearly four
        // seconds left before the entry ends (review BT-A-006).
        tokio::time::sleep(Duration::from_millis(4_200)).await;
        let hit = ask(&service, "www.example", RecordType::A).await;
        assert_eq!(
            hit.rcode(),
            Rcode::NOERROR,
            "the hit is answered from the cache"
        );
        served.held().await;
        limit(&service, after, 86_400);
        served.release.notify_one();
        settled(&service).await;
        assert_eq!(
            bare_at(&service, "www.example", RecordType::A).is_some(),
            kept,
            "after a revision to {after}"
        );
    }
}

/// The walk from the root, through a root that refers each name to `example` with AA set and no
/// SOA, and a server of `example` that answers by `zone`. The walk does not validate.
#[cfg(debug_assertions)]
mod walked {
    use super::*;

    const ROOT: std::net::Ipv4Addr = std::net::Ipv4Addr::new(192, 0, 2, 1);
    const ZONE: std::net::Ipv4Addr = std::net::Ipv4Addr::new(192, 0, 2, 53);

    /// The root, which sets AA on its referrals, as a server that reads them as answers would.
    fn root() -> Arc<Script> {
        Arc::new(|query, owner, rtype| {
            let ttl = Ttl::new(300).unwrap();
            let mut reply = replying(query, Rcode::NOERROR, Vec::new(), Vec::new(), true);
            if owner.is_empty() && rtype == RecordType::NS {
                reply.answers.push(Record::new(
                    Name::root(),
                    Class::IN,
                    ttl,
                    RData::Ns(name_of("a.root-servers.net")),
                ));
                reply.additionals.push(Record::new(
                    name_of("a.root-servers.net"),
                    Class::IN,
                    ttl,
                    RData::A(ROOT),
                ));
            } else {
                reply.authorities.push(Record::new(
                    name_of("example"),
                    Class::IN,
                    ttl,
                    RData::Ns(name_of("ns1.example")),
                ));
                reply.additionals.push(Record::new(
                    name_of("ns1.example"),
                    Class::IN,
                    ttl,
                    RData::A(ZONE),
                ));
            }
            reply
        })
    }

    /// A service that walks to `zone`, with `subnets`, and the zone's server.
    async fn walking(
        zone: Arc<Script>,
        subnets: tadoru_core::SubnetPolicy,
    ) -> (DnsService, Served) {
        let root = serve(root(), None).await;
        let zone = serve(zone, None).await;
        let walk = resolver::Iteration::new(
            resolver::UpstreamClient::new().with_timeout(Duration::from_millis(500)),
            Arc::new(resolver::Delegations::default()),
            resolver::Limits::default(),
        )
        .with_hints(vec![std::net::IpAddr::V4(ROOT)])
        .with_route(std::net::IpAddr::V4(ROOT), root.socket)
        .with_route(std::net::IpAddr::V4(ZONE), zone.socket);
        let service = DnsService::new().built_with(Settings {
            walk: Some(WalkBase::Root(walk)),
            subnets,
            ..settings()
        });
        limit(&service, 300, 86_400);
        (service, zone)
    }

    fn no_subnets() -> tadoru_core::SubnetPolicy {
        tadoru_core::SubnetPolicy::default()
    }

    /// The root's referral, with AA set and no SOA, is no denial: the walk goes down, the client
    /// gets the address, and the cache holds no denial at the name. A bare NXDOMAIN of the zone is
    /// kept, of its name alone. Break: read a referral with AA as a NODATA in `Step::read`.
    #[tokio::test]
    async fn a_referral_of_the_walk_is_no_denial() {
        let zone: Arc<Script> = Arc::new(|query, owner, rtype| match (owner, rtype) {
            ("www.example", RecordType::A) => replying(
                query,
                Rcode::NOERROR,
                vec![address("www.example", 300)],
                Vec::new(),
                true,
            ),
            ("nx.example", _) => bare_nxdomain(query),
            _ => bare_nodata(query),
        });
        let (service, _zone) = walking(zone, no_subnets()).await;
        let reply = ask(&service, "www.example", RecordType::A).await;
        assert_eq!(reply.rcode(), Rcode::NOERROR);
        assert_eq!(reply.answers.len(), 1);
        assert!(bare_at(&service, "www.example", RecordType::A).is_none());
        assert!(matches!(
            held_at(&service, "www.example", RecordType::A).map(|hit| hit.value),
            Some(Value::Positive(_))
        ));
        assert_eq!(
            ask(&service, "nx.example", RecordType::A).await.rcode(),
            Rcode::NXDOMAIN
        );
        assert!(bare_at(&service, "nx.example", RecordType::A).is_some());
        assert!(
            held_at(&service, "example", RecordType::A).is_none(),
            "the referral"
        );
    }

    /// An NXDOMAIN of the walk whose server sent an SOA of another zone comes out of the walk with
    /// no SOA, and it keeps nothing, as the same reply of a forwarder keeps nothing. Break: read
    /// the reply of the walk alone in the pipeline (`cacheable(&walked.reply, ..)`, review
    /// BT-P-001).
    #[tokio::test]
    async fn a_denial_with_a_refused_soa_keeps_nothing() {
        let zone: Arc<Script> = Arc::new(|query, _, _| {
            replying(
                query,
                Rcode::NXDOMAIN,
                Vec::new(),
                vec![soa_of_zone("other")],
                true,
            )
        });
        let (service, server) = walking(zone, no_subnets()).await;
        for _ in 0..2 {
            let reply = ask(&service, "nx.example", RecordType::A).await;
            assert_eq!(reply.rcode(), Rcode::NXDOMAIN);
            assert!(reply.authorities.is_empty(), "the walk drops the SOA");
        }
        assert_eq!(server.count("nx.example", RecordType::A), 2);
        assert!(held_at(&service, "nx.example", RecordType::A).is_none());
    }

    /// A bare NXDOMAIN is not reused for a name below it (RFC 8020, decision 589 Q2): a question
    /// for `a.gone.example` asks the zone again. The walk shortens it to `gone.example` and the
    /// live reply denies it, which is the walk's own reading and not the cache's. The same
    /// NXDOMAIN with an SOA answers the name below from the cache. Validation is off, so no proven
    /// span answers either. Break: drop the filter of `NameEntry::denial` in the cache.
    #[tokio::test]
    async fn a_bare_nxdomain_is_not_reused_below_its_name() {
        let zone: Arc<Script> = Arc::new(|query, owner, _| {
            if owner.ends_with("gone.example") {
                bare_nxdomain(query)
            } else if owner.ends_with("lost.example") {
                replying(
                    query,
                    Rcode::NXDOMAIN,
                    Vec::new(),
                    vec![soa_of_zone("example")],
                    true,
                )
            } else {
                bare_nodata(query)
            }
        });
        let (service, server) = walking(zone, no_subnets()).await;
        let total = |server: &Served| server.heard.lock().unwrap().len();
        assert_eq!(
            ask(&service, "gone.example", RecordType::A).await.rcode(),
            Rcode::NXDOMAIN
        );
        assert!(bare_at(&service, "gone.example", RecordType::A).is_some());
        let before = total(&server);
        assert_eq!(
            ask(&service, "a.gone.example", RecordType::A).await.rcode(),
            Rcode::NXDOMAIN
        );
        assert!(total(&server) > before, "the zone was asked again");

        assert_eq!(
            ask(&service, "lost.example", RecordType::A).await.rcode(),
            Rcode::NXDOMAIN
        );
        let before = total(&server);
        assert_eq!(
            ask(&service, "a.lost.example", RecordType::A).await.rcode(),
            Rcode::NXDOMAIN
        );
        assert_eq!(
            total(&server),
            before,
            "the denial with an SOA reaches below"
        );
    }

    /// The bare NXDOMAIN of a reply that a server tailored to a network goes to the plain cache, by
    /// the path of every denial: a client of another network reads it with no new query. A
    /// revision to 0 drops it there. Break: send a tailored denial nowhere.
    #[tokio::test]
    async fn the_bare_denial_of_a_tailored_reply_takes_the_plain_cache() {
        let zone: Arc<Script> = Arc::new(|query, _, _| {
            let mut reply = bare_nxdomain(query);
            if let Some(Some(Ok(option))) = query.edns.as_ref().map(Edns::client_subnet) {
                reply.edns = Some(Edns::new(1232).with_client_subnet(Some(&option.with_scope(16))));
            }
            reply
        });
        let subnets = tadoru_core::SubnetPolicy::new(
            Some(tadoru_core::SendBits { v4: 24, v6: 56 }),
            false,
            Vec::new(),
        );
        let (service, server) = walking(zone, subnets).await;
        let query = query_for(&wire_of("nx.example"), RecordType::A);
        assert_eq!(
            answer_as(&service, &query, "93.184.216.34").await.rcode(),
            Rcode::NXDOMAIN
        );
        assert_eq!(
            answer_as(&service, &query, "94.1.1.1").await.rcode(),
            Rcode::NXDOMAIN
        );
        assert_eq!(
            server.count("nx.example", RecordType::A),
            1,
            "the plain cache"
        );
        assert!(bare_at(&service, "nx.example", RecordType::A).is_some());
        limit(&service, 0, 86_400);
        answer_as(&service, &query, "94.1.1.1").await;
        assert_eq!(server.count("nx.example", RecordType::A), 2, "dropped at 0");
    }
}
