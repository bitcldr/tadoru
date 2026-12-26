//! The tag of the local copy of the root on what a chase of the pipeline proves from it.
//!
//! The server forwards `com` to a server on loopback and validates it, and it walks from the root
//! for every other name, with a local copy of the root in force. So the chain questions of the
//! forward that the root zone answers, `com DS` and `. DNSKEY`, go to the walk of the ordinary
//! route and read the copy. The forward keeps the link of `com` in a chain store of its own, and
//! the ordinary route keeps the link of `.`, and the flights of those two questions. The route of
//! a test to a fake server is there in a debug build alone, so these tests are too.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use dns_proto::{Nsec, Soa, Ttl, TypeBitmap};
use resolver::local_root::Origin;
use resolver::testing::Signed;
use resolver::{CopyExpiry, CopyGeneration, LocalRoot, RootIndex};
use tadoru_core::Validation;

use super::*;
use crate::settings::Settings;
use crate::{DnsService, WalkBase};

/// The generation of the copy in force.
const GENERATION: CopyGeneration = CopyGeneration::new(3);

fn name(text: &str) -> Name<'static> {
    Name::from_text(text).unwrap()
}

fn ttl(seconds: u32) -> Ttl {
    Ttl::new(seconds).unwrap()
}

fn ip(last: u8) -> Ipv4Addr {
    Ipv4Addr::new(192, 0, 2, last)
}

fn record(owner: &str, rdata: RData<'static>) -> Record<'static> {
    Record::new(name(owner), Class::IN, ttl(3_600), rdata)
}

fn soa(owner: &str) -> Record<'static> {
    record(
        owner,
        RData::Soa(Soa {
            mname: name("a.root-servers.net"),
            rname: name("hostmaster.example"),
            serial: dns_proto::Serial::new(1),
            refresh: 7_200,
            retry: 3_600,
            expire: 604_800,
            minimum: 60,
        }),
    )
}

fn nsec(owner: &str, next: &str, types: &[RecordType]) -> Record<'static> {
    record(
        owner,
        RData::Nsec(Nsec {
            next_domain_name: name(next),
            type_bit_maps: TypeBitmap::from_types(types),
        }),
    )
}

/// A scratch root signed by `root`, with `com` signed by `com` at `ns1.com` on `ip(2)`, and the
/// one root server `a.root-servers.net` on `ip(1)`.
fn root_records(root: &Signed, com: &Signed) -> Vec<Record<'static>> {
    const NS: RecordType = RecordType::NS;
    const DS: RecordType = RecordType::DS;
    const SOA: RecordType = RecordType::SOA;
    const NSEC: RecordType = RecordType::NSEC;
    const RRSIG: RecordType = RecordType::RRSIG;
    const DNSKEY: RecordType = RecordType::DNSKEY;
    let mut records = Vec::new();
    records.extend(root.sign(vec![soa(".")]));
    records.extend(root.sign(vec![record(".", RData::Ns(name("a.root-servers.net")))]));
    records.extend(root.key_set());
    records.extend(root.sign(vec![nsec(".", "com", &[NS, SOA, RRSIG, NSEC, DNSKEY])]));
    records.push(record("com", RData::Ns(name("ns1.com"))));
    records.extend(root.sign(vec![com.ds()]));
    records.extend(root.sign(vec![nsec("com", "net", &[NS, DS, RRSIG, NSEC])]));
    records.push(record("ns1.com", RData::A(ip(2))));
    records.push(record("net", RData::Ns(name("a.root-servers.net"))));
    records.extend(root.sign(vec![nsec("net", ".", &[NS, RRSIG, NSEC])]));
    records.push(record("a.root-servers.net", RData::A(ip(1))));
    records
}

/// A deadline that never passes.
struct Never;

impl CopyExpiry for Never {
    fn expired(&self, _: std::time::SystemTime) -> bool {
        false
    }
}

/// A server on loopback that answers each query by `answer`, and counts the questions of each
/// name and type. Its first reply to `held` waits until `release` is notified, after it notified
/// `came`.
struct Fake {
    socket: SocketAddr,
    heard: Arc<std::sync::Mutex<Vec<(String, RecordType)>>>,
    came: Arc<tokio::sync::Notify>,
    release: Arc<tokio::sync::Notify>,
}

type Answer = dyn Fn(&Message<'_>) -> Option<Message<'static>> + Send + Sync;

impl Fake {
    async fn serve(answer: Box<Answer>, held: Option<(&str, RecordType)>) -> Self {
        let socket = Arc::new(tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap());
        let at = socket.local_addr().unwrap();
        let heard: Arc<std::sync::Mutex<Vec<(String, RecordType)>>> = Arc::default();
        let came = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());
        let mut holding = held.map(|(owner, rtype)| (owner.to_owned(), rtype));
        let (log, arrived, freed) = (Arc::clone(&heard), Arc::clone(&came), Arc::clone(&release));
        tokio::spawn(async move {
            let mut buffer = vec![0u8; 4096];
            while let Ok((len, from)) = socket.recv_from(&mut buffer).await {
                let Ok(query) = Message::parse(&buffer[..len]) else {
                    continue;
                };
                let Some(question) = query.questions.first() else {
                    continue;
                };
                let asked = (question.name.to_string(), question.qtype);
                log.lock().unwrap().push(asked.clone());
                let Some(reply) = answer(&query) else {
                    continue;
                };
                let mut out = Vec::new();
                reply.write(&mut out).unwrap();
                match holding.as_ref() == Some(&asked) {
                    true => {
                        holding = None;
                        arrived.notify_one();
                        let (socket, freed) = (Arc::clone(&socket), Arc::clone(&freed));
                        tokio::spawn(async move {
                            freed.notified().await;
                            let _ = socket.send_to(&out, from).await;
                        });
                    }
                    false => {
                        let _ = socket.send_to(&out, from).await;
                    }
                }
            }
        });
        Self {
            socket: at,
            heard,
            came,
            release,
        }
    }

    fn heard(&self, owner: &str, rtype: RecordType) -> usize {
        let heard = self.heard.lock().unwrap();
        heard
            .iter()
            .filter(|asked| **asked == (owner.to_owned(), rtype))
            .count()
    }
}

/// A reply to `query` with AA set and `answers`.
fn answering(query: &Message<'_>, answers: Vec<Record<'static>>) -> Message<'static> {
    let mut reply = Message::response_to(query, 1232).into_owned();
    reply.flags = reply.flags.with_authoritative(true);
    reply.answers = answers;
    reply
}

/// The server of `com`: its keys and `www.com`, signed. Its first reply to `com DNSKEY` waits
/// for the test where `hold` says so.
async fn com_server(com: &Signed, hold: bool) -> Fake {
    let keys = com.key_set();
    let www = com.sign(vec![record("www.com", RData::A(ip(9)))]);
    let ftp = com.sign(vec![record("ftp.com", RData::A(ip(10)))]);
    let answer = move |query: &Message<'_>| {
        let question = query.questions.first()?;
        Some(match (question.name.to_string().as_str(), question.qtype) {
            ("com.", RecordType::DNSKEY) => answering(query, keys.clone()),
            ("www.com.", RecordType::A) => answering(query, www.clone()),
            ("ftp.com.", RecordType::A) => answering(query, ftp.clone()),
            _ => answering(query, Vec::new()),
        })
    };
    let held = hold.then_some(("com.", RecordType::DNSKEY));
    Fake::serve(Box::new(answer), held).await
}

/// What a route validates with: `root` as the trust point, a clock a time client set, and an
/// empty chain store.
fn validating(root: &Signed) -> Arc<resolver::Validator> {
    let clock = tadoru_core::ClockGate::new(
        std::time::UNIX_EPOCH,
        std::time::Instant::now(),
        Duration::ZERO,
    );
    clock.witness();
    Arc::new(resolver::Validator {
        anchors: Arc::new(resolver::Anchors::new(root.anchor())),
        chain: Arc::new(resolver::Chain::default()),
        clock: Arc::new(clock),
        grace_names: Vec::new(),
        negative: Arc::default(),
        support: resolver::Support::default(),
        failure_ttl: Duration::from_secs(60),
        aggressive: true,
    })
}

/// The scratch root, the server of `com`, the validator of the ordinary route, and a service
/// that walks with the copy in force and forwards `com` to its server, validating.
struct Scratch {
    /// The records of the copy.
    records: Vec<Record<'static>>,
    com: Fake,
    validator: Arc<resolver::Validator>,
    service: DnsService,
    /// The slot that holds the copy.
    slot: Arc<LocalRoot>,
    /// The one root server, at `ip(1)`, which serves the true zone where the copy is withdrawn.
    root: Fake,
}

impl Scratch {
    async fn new(hold: bool) -> Self {
        Self::copied(hold, |records| records).await
    }

    /// The same, with the copy of `copy` of the records of the scratch root.
    async fn copied(
        hold: bool,
        copy: impl FnOnce(Vec<Record<'static>>) -> Vec<Record<'static>>,
    ) -> Self {
        let (root, com) = (Signed::around_now("."), Signed::around_now("com"));
        let truth = root_records(&root, &com);
        let root_server = root_server(Arc::new(RootIndex::build(&truth).unwrap())).await;
        let records = copy(truth);
        let index = RootIndex::build(&records).unwrap();
        let slot = LocalRoot::new();
        slot.install(Arc::new(index), Arc::new(Never), GENERATION, Origin::Load)
            .unwrap();
        let walk = resolver::Iteration::new(
            resolver::UpstreamClient::new().with_timeout(Duration::from_millis(300)),
            Arc::new(resolver::Delegations::default()),
            resolver::Limits::default(),
        )
        .with_minimiser(resolver::Minimiser::new(resolver::Mode::Off))
        .with_hints(vec![std::net::IpAddr::V4(ip(1))])
        .with_route(std::net::IpAddr::V4(ip(1)), root_server.socket)
        .with_local_root(Arc::clone(&slot));
        let server = com_server(&com, hold).await;
        let validator = validating(&root);
        let open = ["0.0.0.0/0", "::/0"].map(|text| dns_proto::IpNet::parse(text).unwrap());
        let service = DnsService::new().built_with(Settings {
            recursion: crate::tests::allowing(open.to_vec()),
            zone_query_from: open.to_vec(),
            rates: tadoru_core::RateLimits::off(),
            walk: Some(WalkBase::Root(walk)),
            dnssec: Some(Arc::clone(&validator)),
            forwards: tadoru_core::Forwards::of(vec![tadoru_core::Forward::new(
                name("com"),
                tadoru_core::Forwarder::Plain(server.socket),
                Vec::new(),
                tadoru_core::Dnssec::Validate,
                true,
            )]),
            ..Settings::default()
        });
        Self {
            records,
            com: server,
            validator,
            service,
            slot,
            root: root_server,
        }
    }

    /// The tag of the link at `apex` in the store that holds it: the forward's for `com`, the
    /// ordinary route's for `.`.
    fn link_copy(&self, apex: &str) -> Option<CopyGeneration> {
        let policy = self.service.inner.policy.load_full();
        let store = policy.chain_store(
            &name(apex),
            &self.validator.chain,
            &crate::stop::Clock::new(),
        );
        store
            .get(&name(apex), std::time::Instant::now())
            .expect("a link")
            .copy()
    }
}

/// The query of `www.com A`.
fn www_com() -> Vec<u8> {
    query_of("www.com")
}

/// The query of `qname A`.
fn query_of(qname: &str) -> Vec<u8> {
    let mut query = Message::query(
        0x1234,
        dns_proto::Opcode::QUERY,
        Question {
            name: name(qname),
            qtype: RecordType::A,
            qclass: Class::IN,
        },
    );
    query.flags = query.flags.with_recursion_desired(true);
    let mut out = Vec::new();
    query.write(&mut out).unwrap();
    out
}

/// A validating chase of a forwarded answer asks `com DS` and `. DNSKEY` through the walk of the
/// ordinary route, which reads the copy, and stores the link of `.` and of `com` with the tag of
/// the copy. Breaks: give no tag from the walk of the root in `ask_unjudged_tagged`. Leave the tag
/// out of the chain reply in `ask_chain_until`. Give no tag from `resolve_unjudged`.
#[tokio::test]
async fn a_chase_of_a_forwarded_answer_tags_the_links_that_the_copy_proved() {
    let scratch = Scratch::new(false).await;
    let answer = crate::tests::answer_inside(&scratch.service, &www_com()).await;
    assert_eq!(answer.validation(), Validation::Secure);
    assert_eq!(scratch.link_copy("."), Some(GENERATION));
    assert_eq!(scratch.link_copy("com"), Some(GENERATION));
    assert_eq!(
        scratch.com.heard("com.", RecordType::DS),
        0,
        "the DS set came from the copy"
    );
}

/// A fake root server, routed at `ip(1)`, that answers as the root zone of `index` does, with the DS
/// evidence of each referral taken out, so a walk of it asks the chain question `com DS`.
async fn root_server(index: Arc<RootIndex>) -> Fake {
    let answer = move |query: &Message<'_>| {
        let mut reply = index.reply(query.questions.first()?);
        reply.id = query.id;
        if reply.answers.is_empty()
            && reply
                .authorities
                .iter()
                .any(|r| r.record_type() == RecordType::NS)
        {
            reply
                .authorities
                .retain(|record| record.record_type() == RecordType::NS);
        }
        Some(reply)
    };
    Fake::serve(Box::new(answer), None).await
}

/// A walk of the resolver that waits on the flight of `com DS`, which a chase of the pipeline led
/// and answered from the copy, hears the tag of the copy: the walk holds no copy, asks the root
/// server nothing about `com DS`, and the link of `com` that its chase stores in the store of the
/// ordinary route has the tag. The chase of the pipeline waits at its `com DNSKEY` meanwhile, with
/// its flights open. Breaks: leave the tag out of the chain reply in `ask_chain_until`. Give no
/// tag from the walk of the root in `ask_unjudged_tagged`.
#[tokio::test]
async fn a_walk_that_waits_on_a_flight_of_a_chase_of_the_pipeline_hears_the_tag() {
    let scratch = Scratch::new(true).await;
    let service = scratch.service.clone();
    let pipeline =
        tokio::spawn(async move { crate::tests::answer_inside(&service, &www_com()).await });
    tokio::time::timeout(Duration::from_secs(5), scratch.com.came.notified())
        .await
        .expect("the chase of the pipeline asks com DNSKEY");

    let root = root_server(Arc::new(RootIndex::build(&scratch.records).unwrap())).await;
    let hint = std::net::IpAddr::V4(ip(1));
    let walk = resolver::Iteration::new(
        resolver::UpstreamClient::new().with_timeout(Duration::from_millis(300)),
        Arc::new(resolver::Delegations::default()),
        resolver::Limits::default(),
    )
    .with_minimiser(resolver::Minimiser::new(resolver::Mode::Off))
    .with_hints(vec![hint])
    .with_route(hint, root.socket)
    .with_route(std::net::IpAddr::V4(ip(2)), scratch.com.socket)
    .with_flushes(Arc::clone(&scratch.service.inner.flushes))
    .with_validator(Arc::clone(&scratch.validator));
    let request = Request::new(Question {
        name: name("www.com"),
        qtype: RecordType::A,
        qclass: Class::IN,
    });
    let walked = walk
        .resolve(
            &request,
            tokio::time::Instant::now() + Duration::from_secs(3),
        )
        .await
        .unwrap();
    assert_eq!(walked.verdict.unwrap().validation, Validation::Secure);
    assert_eq!(
        root.heard("com.", RecordType::DS),
        0,
        "the walk waited on the flight"
    );
    let link = scratch
        .validator
        .chain
        .get(&name("com"), std::time::Instant::now());
    assert_eq!(link.expect("the link of the walk").copy(), Some(GENERATION));

    scratch.com.release.notify_one();
    let answer = pipeline.await.unwrap();
    assert_eq!(answer.validation(), Validation::Secure);
}

/// `records` with each signature over a DS set broken.
fn broken_ds(records: Vec<Record<'static>>) -> Vec<Record<'static>> {
    records
        .into_iter()
        .map(|record| match &record.rdata {
            RData::Rrsig(rrsig) if rrsig.type_covered() == RecordType::DS => {
                let mut signature = rrsig.signature().to_vec();
                signature[0] ^= 0xff;
                let rdata = RData::Rrsig(dns_proto::Rrsig::new(
                    rrsig.type_covered(),
                    rrsig.algorithm(),
                    rrsig.labels(),
                    rrsig.original_ttl(),
                    rrsig.signature_expiration(),
                    rrsig.signature_inception(),
                    rrsig.key_tag(),
                    rrsig.signer_name().clone().into_owned(),
                    signature,
                ));
                Record { rdata, ..record }
            }
            _ => record,
        })
        .collect()
}

/// A chase of a forwarded answer whose chain question `com DS` reads a copy with a broken signature
/// over the DS set of `com` withdraws that copy through the walk of the root, which read it. The
/// answer stays Bogus, because the chase of a forward asks nothing again. The withdraw flushes the
/// chain store of the forward too, so the next name under `com` rebuilds its chain from the root
/// server, and is Secure. Breaks: withdraw nothing from the chase of the pipeline. Flush the chain
/// store of the walk of the root alone.
#[tokio::test]
async fn a_chase_of_a_forwarded_answer_withdraws_a_copy_whose_ds_set_fails() {
    let scratch = Scratch::copied(false, broken_ds).await;
    let mut withdraws = scratch.slot.withdraws();
    let answer = crate::tests::answer_inside(&scratch.service, &www_com()).await;
    assert!(matches!(answer.validation(), Validation::Bogus(_)));
    let report = scratch.slot.report(std::time::SystemTime::now(), None);
    let withdrawn = report.withdrawn.expect("the chase withdrew the copy");
    assert_eq!(withdrawn.detail(), "com. DS failed validation: signature");
    assert_eq!(*withdraws.borrow_and_update(), 1);
    assert_eq!(scratch.root.heard("com.", RecordType::DS), 0);

    let next = crate::tests::answer_inside(&scratch.service, &query_of("ftp.com")).await;
    assert_eq!(next.validation(), Validation::Secure);
    assert_eq!(scratch.root.heard("com.", RecordType::DS), 1);
}

/// The question for the DS set of a zone is work of the server, and it withdraws a copy whose DS set
/// fails, as the question of a client does: such a copy is wrong for every client. The next question
/// goes to the root server and gives the set. Break: the chase of that question withdraws nothing.
#[tokio::test]
async fn a_question_for_a_ds_set_withdraws_a_copy_that_fails() {
    let scratch = Scratch::copied(false, broken_ds).await;
    let com = name("com");
    let deadline = || tokio::time::Instant::now() + Duration::from_secs(5);
    let first = scratch.service.parent_ds(&com, deadline()).await;
    assert!(matches!(
        first.unwrap_err(),
        crate::ParentUnknown::State(Validation::Bogus(_))
    ));
    let report = scratch.slot.report(std::time::SystemTime::now(), None);
    let withdrawn = report.withdrawn.expect("the question withdrew the copy");
    assert_eq!(withdrawn.detail(), "com. DS failed validation: signature");
    let next = scratch.service.parent_ds(&com, deadline()).await.unwrap();
    assert!(matches!(next.answer, crate::ParentAnswer::Ds(_)));
    assert_eq!(scratch.root.heard("com.", RecordType::DS), 1);
}

/// The records of the scratch root with the signature over the NSEC of `com` taken out, so the
/// denial of `edu` fails from the copy.
fn unsigned_nsec(records: Vec<Record<'static>>) -> Vec<Record<'static>> {
    let of_com = |record: &Record<'_>| {
        record.name == name("com")
            && matches!(&record.rdata, RData::Rrsig(rrsig) if rrsig.type_covered() == RecordType::NSEC)
    };
    records
        .into_iter()
        .filter(|record| !of_com(record))
        .collect()
}

/// A Bogus link of `com` for 60 seconds in `store`, as a chase of the forward that met the copy in
/// a race would leave it.
fn bogus_com(store: &resolver::Chain) {
    let link = resolver::Link::Bogus(tadoru_core::Fault::Signature);
    let (lives, now) = (Duration::from_secs(60), std::time::Instant::now());
    let grounds = resolver::chain::Grounds::NONE;
    assert!(store.insert(
        name("com"),
        link,
        lives,
        resolver::Above::Anchor,
        grounds,
        now
    ));
}

/// The client walk of `edu` withdraws the copy of `scratch`, whose NSEC of `com` is unsigned, and
/// the Bogus link of `com` in the chain store of the forward goes with it, so the next forwarded
/// name under `com` is Secure from the root server. The link of `.` that the question asked again
/// proved stays.
async fn a_client_walk_flushes_the_store_of_the_forward(scratch: &Scratch) {
    let policy = scratch.service.inner.policy.load_full();
    let store = policy.chain_store(
        &name("com"),
        &scratch.validator.chain,
        &crate::stop::Clock::new(),
    );
    bogus_com(store);

    let denied = crate::tests::answer_inside(&scratch.service, &query_of("edu")).await;
    assert_eq!(denied.validation(), Validation::Secure);
    let report = scratch.slot.report(std::time::SystemTime::now(), None);
    assert!(report.withdrawn.is_some(), "the walk withdrew the copy");
    assert!(store.get(&name("com"), std::time::Instant::now()).is_none());
    // The flush came at the withdraw, so the link of `.` that the question asked again proved
    // from the root server stays.
    let ordinary = policy.chain_store(
        &Name::root(),
        &scratch.validator.chain,
        &crate::stop::Clock::new(),
    );
    let root = ordinary.get(&Name::root(), std::time::Instant::now());
    assert_eq!(root.expect("the link of the root").copy(), None);

    let next = crate::tests::answer_inside(&scratch.service, &query_of("ftp.com")).await;
    assert_eq!(next.validation(), Validation::Secure);
    assert_eq!(scratch.root.heard("com.", RecordType::DS), 1);
}

/// A client walk that withdraws the copy flushes the chain stores of every route too. The copy
/// leaves the NSEC of `com` unsigned, so its denial of `edu` fails, and the walk withdraws it and
/// asks the root server. The chain store of the forward to `com` held a Bogus link of `com`, as a
/// chase of the forward that met the copy in a race would leave it. After the walk, the next name
/// under `com` rebuilds its chain from the root server, and is Secure. The link of `.` that the
/// question asked again proved stays, because the flush came at the withdraw. Breaks: flush no
/// chain store of another route where a client walk withdrew the copy. Flush every store after the
/// walk.
#[tokio::test]
async fn a_client_walk_that_withdraws_the_copy_flushes_the_store_of_a_forward() {
    let scratch = Scratch::copied(false, unsigned_nsec).await;
    a_client_walk_flushes_the_store_of_the_forward(&scratch).await;
}

/// The same after a reload of the service with a walk that holds the slot: the reload gives the
/// walk a flush of its own, bound to the policy that it puts in force. Break: bind no policy to
/// the flush of a reload.
#[tokio::test]
async fn a_reloaded_walk_flushes_the_store_of_a_forward() {
    let scratch = Scratch::copied(false, unsigned_nsec).await;
    let settings = scratch.service.settings();
    assert!(matches!(settings.walk, Some(WalkBase::Root(_))));
    scratch
        .service
        .reload(tadoru_core::Revision::new(2), settings);
    assert_eq!(scratch.service.inner.policy.load().revision.value(), 2);
    a_client_walk_flushes_the_store_of_the_forward(&scratch).await;
}

/// The flush of a withdraw takes the chain store of the walk with the stores of the other routes,
/// under one mark, also where the store of the walk is none of the policy, and also where no
/// policy is bound yet. Break: leave the store of the walk out of the flush.
#[tokio::test]
async fn the_flush_of_a_withdraw_takes_the_store_of_the_walk() {
    use resolver::WithdrawFlush;
    let own = resolver::Chain::default();
    let unbound = ChainFlush::default();
    bogus_com(&own);
    unbound.flush_beside(&own);
    assert!(own.get(&name("com"), std::time::Instant::now()).is_none());

    let scratch = Scratch::new(false).await;
    let bound = ChainFlush::default();
    bound.bind(&scratch.service.inner.policy);
    let policy = scratch.service.inner.policy.load_full();
    let forward = policy.chain_store(
        &name("com"),
        &scratch.validator.chain,
        &crate::stop::Clock::new(),
    );
    bogus_com(&own);
    bogus_com(forward);
    bound.flush_beside(&own);
    assert!(own.get(&name("com"), std::time::Instant::now()).is_none());
    assert!(
        forward
            .get(&name("com"), std::time::Instant::now())
            .is_none()
    );
}
