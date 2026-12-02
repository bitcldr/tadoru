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
    let answer = move |query: &Message<'_>| {
        let question = query.questions.first()?;
        Some(match (question.name.to_string().as_str(), question.qtype) {
            ("com.", RecordType::DNSKEY) => answering(query, keys.clone()),
            ("www.com.", RecordType::A) => answering(query, www.clone()),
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
}

impl Scratch {
    async fn new(hold: bool) -> Self {
        let (root, com) = (Signed::around_now("."), Signed::around_now("com"));
        let records = root_records(&root, &com);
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
        .with_local_root(slot);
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
        }
    }

    /// The tag of the link at `apex` in the store that holds it: the forward's for `com`, the
    /// ordinary route's for `.`.
    fn link_copy(&self, apex: &str) -> Option<CopyGeneration> {
        let policy = self.service.inner.policy.load_full();
        let store = policy.chain_store(&name(apex), &self.validator.chain);
        store
            .get(&name(apex), std::time::Instant::now())
            .expect("a link")
            .copy()
    }
}

/// The query of `www.com A`.
fn www_com() -> Vec<u8> {
    let mut query = Message::query(
        0x1234,
        dns_proto::Opcode::QUERY,
        Question {
            name: name("www.com"),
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
