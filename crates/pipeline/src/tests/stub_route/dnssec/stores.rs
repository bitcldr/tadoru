//! The NSEC3 proof of an alias that a wildcard made, in each store that keeps the reply that gave
//! it: the cache, the tailored cache, the stale answer, the held answer for a client with CD, and
//! the flight that a second client joins.

use super::wildcards::{
    FIRST, X_W_CORP, at, made_for, no_name_with, sized, span, span_with, spans_of, unjudged,
    unjudged_proof,
};
use super::*;

const ALIAS: &str = "x.w.corp.test";
/// The target of the alias in the zone of the forward, whose address comes in the same reply.
const NEAR: &str = "target.corp.test";
/// A target in the root, which the public side answers, so that the chain leaves the forward.
const FAR: &str = "far.";
/// A target that does not exist, and whose denial shares a span with the proof of the alias.
const GONE: &str = "gone.corp.test";

/// The two servers of a validating `[[forward]]` `corp.test` and their zones.
struct Forwarded {
    root: Signed,
    corp: Signed,
    public: Served,
    dc: Served,
    /// The TTL of the proof of the alias.
    proof: u32,
    /// Whether the reply also holds a span that proves nothing about the alias.
    unrelated: bool,
}

impl Forwarded {
    fn new() -> Self {
        let root = Signed::around_now(".");
        let (public, dc) = (Served::at(60), Served::at(61));
        let corp = delegated(&root, &public, "corp.test", &[&dc]);
        Self {
            root,
            corp,
            public,
            dc,
            proof: 300,
            unrelated: false,
        }
    }

    /// Serve the alias of the wildcard to [`NEAR`] with its address for `seconds`, in one reply,
    /// with the proof of the alias. `change` makes the address other than the signed one.
    fn alias(&self, seconds: u32, change: bool) {
        self.alias_on(&self.dc, seconds, change);
    }

    /// [`Self::alias`] on `server`.
    fn alias_on(&self, server: &Served, seconds: u32, change: bool) {
        let mut records = made_for(&self.corp, ALIAS, NEAR, seconds);
        let ttl = Ttl::new(seconds).expect("a TTL");
        let address = Record::new(name(NEAR), Class::IN, ttl, RData::A(GOOD));
        let mut address = self.corp.sign(vec![address]);
        if change {
            address = tampered(address);
        }
        records.extend(address);
        self.answer(server, records);
    }

    /// Serve `records` for the address of [`ALIAS`] on `server`, with the proof that a wildcard
    /// made it.
    fn answer(&self, server: &Served, records: Vec<Record<'static>>) {
        let asked = (name(ALIAS), RecordType::A);
        server.table.lock().unwrap().insert(asked, records);
        let types = RecordType::DNSKEY;
        let mut proof = span_with(&self.corp, FIRST, [0xff; 20], self.proof, types);
        if self.unrelated {
            let mut last = [0xff; 20];
            last[19] = 0;
            proof.extend(span(&self.corp, last, [0xff; 20]));
        }
        server.say(ALIAS, RecordType::A, Rcode::NOERROR, proof);
    }

    async fn settings(&self) -> Settings {
        let at = self.dc.serve().await;
        let settings =
            signed_settings(&self.root, &self.public, &[], Vec::new(), Arc::default()).await;
        let forward = tadoru_core::Forward::new(
            name("corp.test"),
            tadoru_core::Forwarder::Plain(at),
            Vec::new(),
            tadoru_core::Dnssec::Validate,
            false,
        );
        Settings {
            forwards: tadoru_core::Forwards::of(vec![forward]),
            ..settings
        }
    }

    async fn service(&self) -> DnsService {
        DnsService::new().built_with(self.settings().await)
    }
}

/// Put a negative trust anchor on `corp.test`, so validation judges nothing there.
fn not_validated(service: &DnsService) {
    let anchor = tadoru_core::NegativeAnchor::new(
        name("corp.test"),
        std::time::SystemTime::now() + Duration::from_secs(3_600),
        None,
        true,
    );
    let validator = service.settings().dnssec.expect("the server validates");
    validator
        .negative
        .store(Arc::new(tadoru_core::NegativeAnchors::new(vec![anchor])));
}

fn query() -> Vec<u8> {
    sized(X_W_CORP, 4096)
}

/// [`query`] with a client subnet option that names `network`, a /24.
fn claiming(network: &str) -> Vec<u8> {
    let mut message = Message::parse(&query()).expect("a query").into_owned();
    let address = network.parse().expect("an address");
    let option = dns_proto::ClientSubnet::new(address, 24);
    message.edns = message
        .edns
        .take()
        .map(|edns| edns.with_client_subnet(Some(&option)));
    let mut out = Vec::new();
    message.write(&mut out).expect("a query");
    out
}

/// The reply has `rcode`, AD as `authentic` says, and the proof of the alias.
fn proven(reply: &Message<'_>, rcode: Rcode, authentic: bool) {
    assert_eq!(reply.rcode(), rcode, "{:?}", reply.answers);
    assert_eq!(
        reply.flags.authentic_data(),
        authentic,
        "{:?}",
        reply.answers
    );
    assert_eq!(spans_of(reply), [at(FIRST)], "{:?}", reply.authorities);
}

/// No record of the authority section goes out with more than `seconds` to live.
fn no_longer_than(reply: &Message<'_>, seconds: u32) {
    let most = Ttl::new(seconds).expect("a TTL");
    assert!(
        reply.authorities.iter().all(|record| record.ttl <= most),
        "{:?}",
        reply.authorities
    );
}

/// A hit of the cache has the proof of the alias, where validation judged it and where a negative
/// trust anchor left it to nobody.
#[tokio::test]
async fn a_cache_hit_keeps_the_proof_of_a_wildcard_alias() {
    for (anchored, seconds) in [(false, 300), (true, 300), (false, 60), (true, 60)] {
        let mut forwarded = Forwarded::new();
        forwarded.proof = seconds;
        forwarded.alias(300, false);
        let service = forwarded.service().await;
        if anchored {
            not_validated(&service);
        }
        for _ in 0..2 {
            let reply = answer_from(&service, &query()).await;
            proven(&reply, Rcode::NOERROR, !anchored);
            no_longer_than(&reply, seconds);
        }
        assert_eq!(forwarded.dc.heard(ALIAS, RecordType::A), 1, "{anchored}");
    }
}

/// An answer that a server of the walk from the root tailored to a network keeps the proof in the
/// tailored cache. A `[[forward]]` and a stub send no client subnet, so the walk asks the server of
/// the root, which refers `corp.test` to its server.
#[tokio::test]
async fn a_tailored_hit_keeps_the_proof_of_a_wildcard_alias() {
    for (anchored, seconds) in [(false, 300), (true, 300), (false, 60), (true, 60)] {
        let mut forwarded = Forwarded::new();
        forwarded.proof = seconds;
        let public = &forwarded.public;
        public.put(forwarded.root.key_set());
        let servers = RData::Ns(name("a.root-servers.net"));
        public.put(forwarded.root.sign(vec![record(".", servers)]));
        *public.glue.lock().unwrap() = vec![record("a.root-servers.net", RData::A(public.ip()))];
        let dc = &forwarded.dc;
        forwarded.alias_on(dc, 300, false);
        dc.put(forwarded.corp.sign(vec![record(NEAR, RData::A(GOOD))]));
        dc.scoped.store(true, Ordering::SeqCst);
        let ns = vec![record("corp.test", RData::Ns(name("ns.corp.test")))];
        let glue = vec![record("ns.corp.test", RData::A(dc.ip()))];
        let refers = (name("corp.test"), ns, glue);
        public.refers.lock().unwrap().push(refers);
        let root_at = public.serve().await;
        let dc_at = dc.serve().await;
        let walk = resolver::Iteration::new(
            resolver::UpstreamClient::new().with_timeout(Duration::from_millis(300)),
            Arc::new(resolver::Delegations::default()),
            resolver::Limits::default(),
        )
        .with_hints(vec![std::net::IpAddr::V4(public.ip())])
        .with_route(std::net::IpAddr::V4(public.ip()), root_at)
        .with_route(std::net::IpAddr::V4(dc.ip()), dc_at)
        .with_minimiser(resolver::Minimiser::new(resolver::Mode::Off));
        let service = DnsService::new().built_with(Settings {
            walk: Some(WalkBase::Root(walk)),
            dnssec: Some(validating(forwarded.root.anchor())),
            subnets: tadoru_core::SubnetPolicy::new(
                Some(tadoru_core::SendBits { v4: 24, v6: 56 }),
                true,
                vec![dns_proto::IpNet::parse("192.0.2.0/24").expect("a range")],
            ),
            ..settings()
        });
        if anchored {
            not_validated(&service);
        }
        for (network, asked) in [("93.184.216.0", 1), ("93.184.216.0", 1), ("94.1.1.0", 2)] {
            // The server names the first network in each option, which fits no other one.
            dc.scoped.store(network == "93.184.216.0", Ordering::SeqCst);
            let reply = answer_from(&service, &claiming(network)).await;
            proven(&reply, Rcode::NOERROR, !anchored);
            no_longer_than(&reply, seconds);
            let heard = dc.heard(ALIAS, RecordType::A);
            assert_eq!(heard, asked, "{network}");
        }
        assert!(!service.inner.scoped.is_empty(), "nothing was tailored");
    }
}

/// A cache hit of a reply that validation did not find Secure gives the records of the direct
/// reply: the proof of the alias, under a negative trust anchor and in an unsigned zone, with NSEC
/// and with NSEC3.
#[tokio::test]
async fn a_cache_hit_of_a_reply_that_is_not_secure_keeps_the_proof_of_a_wildcard_alias() {
    for (anchored, hashed_proof) in [(true, true), (true, false), (false, true), (false, false)] {
        let (dc, service, owner) = unjudged(anchored, hashed_proof).await;
        for _ in 0..2 {
            let reply = answer_from(&service, &query()).await;
            unjudged_proof(&reply, &owner);
        }
        assert_eq!(
            dc.heard(ALIAS, RecordType::A),
            1,
            "{anchored} {hashed_proof}"
        );
    }
}

/// A stale answer has the proof of the alias.
#[tokio::test]
async fn a_stale_answer_keeps_the_proof_of_a_wildcard_alias() {
    for anchored in [false, true] {
        let forwarded = Forwarded::new();
        forwarded.alias(1, false);
        let settings = Settings {
            stale_wait: Duration::from_millis(200),
            ..forwarded.settings().await
        };
        let service = DnsService::new().built_with(settings);
        let stale =
            cache::StaleLimits::new(Ttl::new(60).unwrap(), Ttl::new(30).unwrap()).expect("limits");
        service
            .inner
            .cache
            .reload(TtlLimits::default(), stale, Cache::DEFAULT_BYTES);
        if anchored {
            not_validated(&service);
        }
        let reply = answer_from(&service, &query()).await;
        proven(&reply, Rcode::NOERROR, !anchored);
        tokio::time::sleep(Duration::from_millis(1100)).await;
        forwarded.dc.silent.store(true, Ordering::SeqCst);
        let reply = answer_from(&service, &query()).await;
        proven(&reply, Rcode::NOERROR, !anchored);
        assert!(codes(&reply).contains(&3), "{:?}", codes(&reply));
    }
}

/// A client with CD set reads the answer that failed validation with the proof of the alias, where
/// the failure is in the reply of the forward, in the alias of a reply that leaves the forward,
/// and in the target behind it.
#[tokio::test]
async fn a_client_with_cd_reads_the_proof_of_a_bogus_answer() {
    let cases = [
        ("address", 300),
        ("address", 5),
        ("alias", 300),
        ("target", 300),
    ];
    for (failing, seconds) in cases {
        let mut forwarded = Forwarded::new();
        forwarded.proof = seconds;
        forwarded.unrelated = failing == "address";
        if failing == "address" {
            forwarded.alias(300, true);
        } else {
            // An alias that another key signed fails, and the chain leaves the forward with it.
            let other = Signed::around_now("corp.test");
            let signer = match failing {
                "alias" => &other,
                _ => &forwarded.corp,
            };
            let records = made_for(signer, ALIAS, FAR, 300);
            forwarded.answer(&forwarded.dc, records);
            let address = forwarded.root.sign(vec![record(FAR, RData::A(GOOD))]);
            let address = match failing {
                "target" => tampered(address),
                _ => address,
            };
            forwarded.public.put(address);
        }
        let service = forwarded.service().await;
        let refused = answer_from(&service, &query()).await;
        assert_eq!(refused.rcode(), Rcode::SERVFAIL, "{failing}");
        let asked = forwarded.dc.heard(ALIAS, RecordType::A);
        let mut disabled = query();
        disabled[3] |= 0x10;
        let reply = answer_from(&service, &disabled).await;
        proven(&reply, Rcode::NOERROR, false);
        // The proof lives as long as the failure entry that holds it, and no longer than its own
        // TTL where that is shorter.
        let held = reply.answers[0].ttl;
        let proof = held.min(Ttl::new(seconds).expect("a TTL"));
        assert!(
            reply.authorities.iter().all(|record| record.ttl == proof),
            "{failing}: {:?}",
            reply.authorities
        );
        assert_eq!(forwarded.dc.heard(ALIAS, RecordType::A), asked, "{failing}");
    }
}

/// The first reply to a client with CD set holds no set that its replay from the failure entry
/// lacks.
#[tokio::test]
async fn a_fresh_reply_to_a_client_with_cd_holds_the_sets_of_its_replay() {
    let mut forwarded = Forwarded::new();
    forwarded.unrelated = true;
    forwarded.alias(300, true);
    let service = forwarded.service().await;
    let mut disabled = query();
    disabled[3] |= 0x10;
    for _ in 0..2 {
        let reply = answer_from(&service, &disabled).await;
        proven(&reply, Rcode::NOERROR, false);
    }
}

/// The time that validation takes comes off the proof one time: the proof counts from the arrival
/// of its reply, in the failure entry as in every other.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_slow_validation_comes_off_a_held_proof_one_time() {
    let mut forwarded = Forwarded::new();
    forwarded.proof = 5;
    forwarded.alias(300, true);
    let service = forwarded.service().await;
    let (arrived, release) = forwarded.dc.hold("corp.test");
    // A loaded host can take whole seconds more, and they come off the proof too.
    let started = std::time::Instant::now();
    let asked = service.clone();
    let refused = tokio::spawn(async move { answer_from(&asked, &query()).await.rcode() });
    tokio::time::timeout(Duration::from_secs(5), arrived.notified())
        .await
        .expect("the server hears the question for the keys");
    tokio::time::sleep(Duration::from_millis(1100)).await;
    release.send(true).expect("the server waits");
    assert_eq!(refused.await.expect("a reply"), Rcode::SERVFAIL);
    let mut disabled = query();
    disabled[3] |= 0x10;
    let reply = answer_from(&service, &disabled).await;
    proven(&reply, Rcode::NOERROR, false);
    let passed = u32::try_from(started.elapsed().as_secs()).expect("a short test");
    let least = Ttl::new(5_u32.saturating_sub(passed)).expect("a TTL");
    let most = Ttl::new(4).expect("a TTL");
    assert!(
        reply
            .authorities
            .iter()
            .all(|record| (least..=most).contains(&record.ttl)),
        "{passed}: {:?}",
        reply.authorities
    );
}

/// The proof of an alias that nobody judged Secure comes from the authority section, and the wait
/// for the validation does not come off it in the failure entry: the entry holds it with the TTL
/// that it had when the reply arrived, however long the validation took.
#[tokio::test]
async fn a_slow_validation_leaves_the_held_proof_its_ttl_from_the_arrival() {
    let mut forwarded = Forwarded::new();
    forwarded.proof = 5;
    // Signed by another key, so the alias fails.
    let other = Signed::around_now("corp.test");
    let records = made_for(&other, ALIAS, FAR, 300);
    forwarded.answer(&forwarded.dc, records);
    let address = forwarded.root.sign(vec![record(FAR, RData::A(GOOD))]);
    forwarded.public.put(address);
    let service = forwarded.service().await;
    let (arrived, release) = forwarded.dc.hold("corp.test");
    let asked = service.clone();
    let refused = tokio::spawn(async move { answer_from(&asked, &query()).await.rcode() });
    tokio::time::timeout(Duration::from_secs(5), arrived.notified())
        .await
        .expect("the server hears the question for the keys");
    tokio::time::sleep(Duration::from_millis(1100)).await;
    release.send(true).expect("the server waits");
    assert_eq!(refused.await.expect("a reply"), Rcode::SERVFAIL);
    let stored = held_proof_ttls(&service);
    assert!(
        !stored.is_empty() && stored.iter().all(|ttl| ttl.seconds() == 5),
        "{stored:?}"
    );
}

/// The TTL of each proof record that the failure entry of [`query`] holds, as it is stored.
fn held_proof_ttls(service: &DnsService) -> Vec<Ttl> {
    let policy = service.inner.policy.load_full();
    let question = Message::parse(&query()).expect("a query").questions[0]
        .clone()
        .into_owned();
    let clock = crate::stop::Clock::new();
    let crate::route::Route::Forwarded(forwarder) = policy.route(&question, false, &clock) else {
        panic!("the forward covers the name");
    };
    let partition = forwarder.partition(policy.cache_generation);
    let key = tadoru_core::CacheKey::borrowing(&question.name, question.qclass, &partition);
    let now = std::time::Instant::now();
    let hit = service.inner.cache.get(&key, question.qtype, now);
    let Some(tadoru_core::Value::Bogus(bad)) = hit.map(|hit| hit.value) else {
        panic!("a failure entry of an answer that failed validation");
    };
    let proofs = bad.proofs.expect("the proofs of the alias");
    let added = proofs.additions(&[]).expect("one version of each set");
    added.records.iter().map(|record| record.ttl).collect()
}

/// The alias of the wildcard to a name that does not exist, with a reply whose one authority
/// section proves both.
fn alias_to_no_name(forwarded: &Forwarded, third: RecordType) {
    let records = made_for(&forwarded.corp, ALIAS, GONE, 300);
    let asked = (name(ALIAS), RecordType::A);
    forwarded.dc.table.lock().unwrap().insert(asked, records);
    let denial = no_name_with(&forwarded.corp, third);
    forwarded
        .dc
        .say(ALIAS, RecordType::A, Rcode::NXDOMAIN, denial);
}

/// The owner and the type of each NSEC3 record and each signature over one, sorted.
fn sets_of(reply: &Message<'_>) -> Vec<(String, u16)> {
    let mut sets: Vec<(String, u16)> = reply
        .authorities
        .iter()
        .filter(|record| record.record_type() != RecordType::SOA)
        .map(|record| (record.name.to_string(), record.record_type().value()))
        .collect();
    sets.sort();
    sets
}

/// The NSEC3 record that proves both the alias and the denial of its target goes out one time,
/// from the cache as in the direct reply.
#[tokio::test]
async fn a_cache_hit_sends_a_shared_proof_one_time() {
    for anchored in [false, true] {
        let forwarded = Forwarded::new();
        alias_to_no_name(&forwarded, RecordType::DNSKEY);
        let service = forwarded.service().await;
        if anchored {
            not_validated(&service);
        }
        let direct = answer_from(&service, &query()).await;
        let hit = answer_from(&service, &query()).await;
        assert_eq!(forwarded.dc.heard(ALIAS, RecordType::A), 1, "{anchored}");
        for reply in [&direct, &hit] {
            assert_eq!(reply.rcode(), Rcode::NXDOMAIN, "{:?}", reply.answers);
            assert_eq!(reply.flags.authentic_data(), !anchored);
        }
        let mut once = sets_of(&direct);
        once.dedup();
        assert_eq!(sets_of(&direct), once, "{anchored}");
        assert_eq!(sets_of(&hit), once, "{anchored}");
    }
}

/// A hit that joins an alias with the denial of its target, where the two hold other versions of
/// one record, is SERVFAIL, as the direct reply of two such parts is.
#[tokio::test]
async fn a_cache_hit_of_two_versions_of_one_proof_is_servfail() {
    let forwarded = Forwarded::new();
    alias_to_no_name(&forwarded, RecordType::DNSKEY);
    let service = forwarded.service().await;
    let first = answer_from(&service, &query()).await;
    assert_eq!(first.rcode(), Rcode::NXDOMAIN);
    let gone = tadoru_core::cached::Flush::Name(name(GONE));
    service.inner.cache.flush(&gone);
    let denial = no_name_with(&forwarded.corp, RecordType::TXT);
    let asked = (name(GONE), RecordType::A);
    forwarded.dc.table.lock().unwrap().insert(asked, Vec::new());
    forwarded
        .dc
        .say(GONE, RecordType::A, Rcode::NXDOMAIN, denial);
    let asked = sized(b"\x04gone\x04corp\x04test\x00", 4096);
    let second = answer_from(&service, &asked).await;
    assert_eq!(second.rcode(), Rcode::NXDOMAIN);
    let hit = answer_from(&service, &query()).await;
    assert_eq!(forwarded.dc.heard(ALIAS, RecordType::A), 1);
    assert_eq!(hit.rcode(), Rcode::SERVFAIL, "{:?}", hit.authorities);
    assert!(!hit.flags.authentic_data());
}

/// A prefetch stores the proof of the alias with the alias.
#[tokio::test]
async fn a_prefetch_keeps_the_proof_of_a_wildcard_alias() {
    for anchored in [false, true] {
        let forwarded = Forwarded::new();
        forwarded.alias(300, false);
        let service = forwarded.service().await;
        if anchored {
            not_validated(&service);
        }
        let policy = service.inner.policy.load_full();
        let forwarder = Arc::clone(&policy.by_suffix[0].1);
        let request = resolver::Request {
            dnssec_ok: true,
            checking_disabled: true,
            ..resolver::Request::new(Question {
                name: name(ALIAS),
                qtype: RecordType::A,
                qclass: Class::IN,
            })
        };
        let client = std::net::IpAddr::from([192, 0, 2, 9]);
        let fetched = service
            .fetch(
                &forwarder,
                &request,
                false,
                policy,
                Trigger::Prefetch { client },
                None,
                &crate::stop::Clock::new(),
            )
            .await;
        assert!(!fetched.failed, "{anchored}");
        let reply = answer_from(&service, &query()).await;
        proven(&reply, Rcode::NOERROR, !anchored);
        assert_eq!(forwarded.dc.heard(ALIAS, RecordType::A), 1, "{anchored}");
    }
}

/// A client that joins the question of another has the proof of the alias.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_client_that_joins_a_question_keeps_the_proof_of_a_wildcard_alias() {
    for anchored in [false, true] {
        let forwarded = Forwarded::new();
        // A TTL of 0 goes into no cache, so one question upstream shows that the second client
        // joined the flight of the first.
        forwarded.alias(0, false);
        let service = forwarded.service().await;
        if anchored {
            not_validated(&service);
        }
        let (arrived, release) = forwarded.dc.hold(ALIAS);
        let ask = |service: DnsService| {
            tokio::spawn(async move { answer_from(&service, &query()).await })
        };
        let first = ask(service.clone());
        tokio::time::timeout(Duration::from_secs(5), arrived.notified())
            .await
            .expect("the server hears the question");
        let second = ask(service.clone());
        tokio::time::sleep(Duration::from_millis(100)).await;
        release.send(true).expect("the server waits");
        for reply in [first, second] {
            proven(&reply.await.expect("a reply"), Rcode::NOERROR, !anchored);
        }
        assert_eq!(forwarded.dc.heard(ALIAS, RecordType::A), 1, "{anchored}");
    }
}

/// The settings that validate and those that do not give other answers, so the cache of one is not
/// that of the other.
#[tokio::test]
async fn validation_is_part_of_the_identity_of_an_answer() {
    let validating = Forwarded::new().settings().await;
    let off = Settings {
        dnssec: None,
        ..validating.clone()
    };
    let identity = crate::identity::AnswerIdentity::of;
    assert!(!identity(&validating).answers_as(&identity(&off)));
}
