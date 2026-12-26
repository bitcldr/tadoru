#![allow(clippy::unwrap_used, clippy::expect_used)]

mod alias;
mod alias_denial;
mod alias_proofs;
mod alias_trust;
mod ask_paths;
mod bare;
mod below_root;
mod copy;
mod doubtful;
mod fallback;
mod forwarded;
mod held_replies;
mod key_questions;
mod last_hour;
mod members;
mod memory;
mod sharing;
mod until;

use super::*;
use dns_proto::{Opcode, Soa};
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::net::UdpSocket;

fn name(text: &str) -> Name<'static> {
    Name::from_text(text).expect("a name this test wrote")
}

/// The steps of the members of one exchange go into the path in member order, which is the
/// order they started, wherever the member read sits among them, and in whatever order the
/// members that lost are given. A read that sent nothing leaves no step. Breaks: record the
/// read first. Record the members in the order given. Record the read after every member that
/// lost.
#[test]
fn the_steps_of_an_exchange_go_in_member_order() {
    let server = |last: u8| SocketAddr::from((Ipv4Addr::new(192, 0, 2, last), 53));
    let exchanged = |last: u8| Exchanged {
        server: server(last),
        protocol: UpstreamProtocol::Udp,
        queries: 1,
        elapsed: Duration::from_millis(5),
    };
    let asking = Request::new(Question {
        name: name("www.example.com"),
        qtype: RecordType::A,
        qclass: Class::IN,
    });
    let recorded = |pending: Pending| {
        let mut walk = Walk::new(Limits::default()).tracing(Path::new());
        pending.record(&mut walk, &name("example.com"), &asking, Outcome::Answer);
        walk.take_path()
            .steps()
            .iter()
            .map(|step| (step.socket(), step.outcome))
            .collect::<Vec<_>>()
    };
    for read_at in 0..3_u8 {
        for reversed in [false, true] {
            let mut lost: Vec<_> = (0..3_u8)
                .filter(|member| *member != read_at)
                .map(|member| {
                    let at = Member::at(usize::from(member));
                    (at, exchanged(10 + member), Outcome::Lost)
                })
                .collect();
            if reversed {
                lost.reverse();
            }
            let steps = recorded(Pending {
                read: (
                    Member::at(usize::from(read_at)),
                    Some(exchanged(10 + read_at)),
                ),
                lost,
            });
            let outcome = |member: u8| match member == read_at {
                true => Outcome::Answer,
                false => Outcome::Lost,
            };
            assert_eq!(
                steps,
                vec![
                    (server(10), outcome(0)),
                    (server(11), outcome(1)),
                    (server(12), outcome(2)),
                ],
                "read at {read_at}, reversed {reversed}"
            );
        }
    }
    let steps = recorded(Pending {
        read: (Member::at(1), None),
        lost: vec![
            (Member::at(2), exchanged(12), Outcome::Timeout),
            (Member::LEAD, exchanged(10), Outcome::Lost),
        ],
    });
    assert_eq!(
        steps,
        vec![(server(10), Outcome::Lost), (server(12), Outcome::Timeout)]
    );
    // Outside a hedge the exchange is member 0 alone.
    let steps = recorded(Pending {
        read: (Member::LEAD, Some(exchanged(10))),
        lost: Vec::new(),
    });
    assert_eq!(steps, vec![(server(10), Outcome::Answer)]);
}

/// The walk's reply carries the proof of a denial: the SOA and its signatures, then each NSEC
/// set and its signatures, so the cache and a client that set DO get them.
#[test]
fn the_reply_of_a_denial_carries_its_proof() {
    let ttl = Ttl::new(300).unwrap();
    let signature = |owner: &str, covered| {
        let rrsig = dns_proto::Rrsig::new(
            covered,
            dns_proto::Algorithm::ED25519,
            2,
            300,
            9,
            1,
            7,
            name("example.com"),
            vec![1; 64],
        );
        Record::new(name(owner), Class::IN, ttl, RData::Rrsig(rrsig))
    };
    let soa = Record::new(
        name("example.com"),
        Class::IN,
        ttl,
        RData::Soa(Soa {
            mname: name("ns.example.com"),
            rname: name("admin.example.com"),
            serial: dns_proto::Serial::new(1),
            refresh: 1,
            retry: 1,
            expire: 1,
            minimum: 300,
        }),
    );
    let soa = RecordSet::new(vec![soa])
        .unwrap()
        .with_signatures(vec![signature("example.com", RecordType::SOA)])
        .unwrap();
    let nsec = Record::new(
        name("a.example.com"),
        Class::IN,
        ttl,
        RData::Nsec(dns_proto::Nsec {
            next_domain_name: name("z.example.com"),
            type_bit_maps: dns_proto::TypeBitmap::from_types(&[RecordType::A]),
        }),
    );
    let nsec = RecordSet::new(vec![nsec])
        .unwrap()
        .with_signatures(vec![signature("a.example.com", RecordType::NSEC)])
        .unwrap();
    let denial = Denial {
        name: name("www.example.com"),
        kind: DenialKind::NoName,
        soa: Some(soa),
        evidence: tadoru_core::Evidence::new(vec![nsec], vec![]).unwrap(),
        bare: false,
    };
    let request = Request::new(Question {
        name: name("www.example.com"),
        qtype: RecordType::A,
        qclass: Class::IN,
    });
    let reply = reply_of(
        &request,
        Resolved::Denial {
            denial,
            records: vec![],
        },
    );
    let types: Vec<RecordType> = reply.authorities.iter().map(Record::record_type).collect();
    assert_eq!(
        types,
        [
            RecordType::SOA,
            RecordType::RRSIG,
            RecordType::NSEC,
            RecordType::RRSIG
        ]
    );
}

fn ttl(seconds: u32) -> Ttl {
    Ttl::new(seconds).expect("a lifetime this test wrote")
}

fn a(owner: &str, address: Ipv4Addr) -> Record<'static> {
    Record::new(name(owner), Class::IN, ttl(300), RData::A(address))
}

fn cname(owner: &str, target: &str) -> Record<'static> {
    Record::new(name(owner), Class::IN, ttl(300), RData::Cname(name(target)))
}

fn dname(owner: &str, target: &str) -> Record<'static> {
    Record::new(name(owner), Class::IN, ttl(300), RData::Dname(name(target)))
}

fn ns(owner: &str, target: &str) -> Record<'static> {
    Record::new(name(owner), Class::IN, ttl(3600), RData::Ns(name(target)))
}

fn soa(owner: &str) -> Record<'static> {
    Record::new(
        name(owner),
        Class::IN,
        ttl(300),
        RData::Soa(Soa {
            mname: name("ns1.example.com"),
            rname: name("hostmaster.example.com"),
            serial: dns_proto::Serial::new(1),
            refresh: 7200,
            retry: 3600,
            expire: 604_800,
            minimum: 60,
        }),
    )
}

/// The address a test gives a name server. The walk sends a query for it to the socket
/// [`Namespace::route`] names instead.
fn ip(last: u8) -> Ipv4Addr {
    Ipv4Addr::new(192, 0, 2, last)
}

/// What a test name server does with one query.
type Table = dyn Fn(&Message<'_>) -> Option<Message<'static>> + Send + Sync;

/// A name server on loopback that answers from a table this test wrote, and counts what it
/// was asked.
struct FakeServer {
    socket: SocketAddr,
    queries: Arc<AtomicUsize>,
    tasks: [tokio::task::JoinHandle<()>; 2],
}

impl FakeServer {
    /// A server on a loopback port, over UDP and over TCP on the same port, answering both
    /// from one table.
    async fn serve(table: Box<Table>) -> Self {
        let table: Arc<Table> = Arc::from(table);
        let (socket, listener) = crate::scripted::one_port().await;
        let address = socket.local_addr().unwrap();
        let queries = Arc::new(AtomicUsize::new(0));
        let counted = Arc::clone(&queries);
        let datagrams = Arc::clone(&table);
        let udp = tokio::spawn(async move {
            let mut buffer = vec![0u8; 4096];
            loop {
                let Ok((len, from)) = socket.recv_from(&mut buffer).await else {
                    return;
                };
                let Ok(query) = Message::parse(&buffer[..len]) else {
                    continue;
                };
                // A reply that reaches this port, sent late to a client port of another test
                // that the system then gave to this server, is no query.
                if query.flags.kind() == dns_proto::MessageKind::Response {
                    continue;
                }
                counted.fetch_add(1, Ordering::SeqCst);
                let Some(reply) = datagrams(&query) else {
                    continue;
                };
                let mut wire = Vec::new();
                reply.write(&mut wire).unwrap();
                let _ = socket.send_to(&wire, from).await;
            }
        });
        let counted = Arc::clone(&queries);
        let tcp = tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            while let Ok((mut stream, _)) = listener.accept().await {
                let mut prefix = [0u8; 2];
                if stream.read_exact(&mut prefix).await.is_err() {
                    continue;
                }
                let mut body = vec![0u8; usize::from(u16::from_be_bytes(prefix))];
                if stream.read_exact(&mut body).await.is_err() {
                    continue;
                }
                let Ok(query) = Message::parse(&body) else {
                    continue;
                };
                counted.fetch_add(1, Ordering::SeqCst);
                let Some(reply) = table(&query) else {
                    continue;
                };
                let mut wire = Vec::new();
                reply.write(&mut wire).unwrap();
                let mut framed = u16::try_from(wire.len()).unwrap().to_be_bytes().to_vec();
                framed.extend_from_slice(&wire);
                let _ = stream.write_all(&framed).await;
            }
        });
        Self {
            socket: address,
            queries,
            tasks: [udp, tcp],
        }
    }

    fn queries(&self) -> usize {
        self.queries.load(Ordering::SeqCst)
    }
}

impl Drop for FakeServer {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}

/// The start of a reply to `query`, with AA as given and nothing in it.
fn reply(query: &Message<'_>, aa: bool) -> Message<'static> {
    let mut reply = Message::response_to(query, 1232).into_owned();
    reply.flags = reply.flags.with_authoritative(aa);
    reply
}

/// A referral to `apex`, served by `servers` with the glue given.
fn referral(
    query: &Message<'_>,
    apex: &str,
    servers: &[(&str, Option<Ipv4Addr>)],
) -> Message<'static> {
    let mut message = reply(query, false);
    for (server, glue) in servers {
        message.authorities.push(ns(apex, server));
        if let Some(address) = glue {
            message.additionals.push(a(server, *address));
        }
    }
    message
}

fn answer(query: &Message<'_>, records: Vec<Record<'static>>) -> Message<'static> {
    let mut message = reply(query, true);
    message.answers = records;
    message
}

fn nxdomain(query: &Message<'_>, zone: &str) -> Message<'static> {
    let mut message = reply(query, true);
    message.set_rcode(Rcode::NXDOMAIN);
    message.authorities.push(soa(zone));
    message
}

fn asked(query: &Message<'_>) -> (String, RecordType) {
    let question = &query.questions[0];
    // Lower case, because a name is one name in any case, and the case tests send a random one.
    let text = question.name.to_string().to_lowercase();
    (text.trim_end_matches('.').to_owned(), question.qtype)
}

/// Servers on loopback and a walk that reaches them, with the root seeded by hand.
struct Namespace {
    iteration: Iteration,
}

impl Namespace {
    /// The root is at `ip(1)`, and `routes` maps each test address to the server behind it.
    fn new(routes: &[(Ipv4Addr, &FakeServer)], limits: Limits) -> Self {
        let client = UpstreamClient::new().with_timeout(Duration::from_millis(300));
        let delegations = Arc::new(Delegations::default());
        // Every other rule is tested with whole names, and `mod minimising` tests the shortened
        // ones with fixtures that answer each shortened name.
        let mut iteration = Iteration::new(client, Arc::clone(&delegations), limits)
            .with_minimiser(Minimiser::new(Mode::Off));
        iteration.routes = routes
            .iter()
            .map(|(address, server)| (IpAddr::V4(*address), server.socket))
            .collect();
        let root = Delegation::new(
            Name::root(),
            Known::new(
                RecordSet::new(vec![ns(".", "a.root-servers.net")]).unwrap(),
                std::time::Instant::now() + Duration::from_secs(3600),
                Source::Answer,
            ),
            vec![Known::new(
                RecordSet::new(vec![a("a.root-servers.net", ip(1))]).unwrap(),
                std::time::Instant::now() + Duration::from_secs(3600),
                Source::Additional,
            )],
        )
        .unwrap();
        assert!(delegations.insert(root, &Name::root(), std::time::Instant::now()));
        Self { iteration }
    }

    /// A store with nothing in it, which primes from `hints`.
    fn cold(routes: &[(Ipv4Addr, &FakeServer)], hints: &[Ipv4Addr], floor: Duration) -> Self {
        let client = UpstreamClient::new().with_timeout(Duration::from_millis(300));
        let delegations = Arc::new(Delegations::default());
        let mut iteration = Iteration::new(client, delegations, Limits::default())
            .with_hints(hints.iter().map(|hint| IpAddr::V4(*hint)).collect())
            .with_retry_floor(floor)
            .with_minimiser(Minimiser::new(Mode::Off));
        iteration.routes = routes
            .iter()
            .map(|(address, server)| (IpAddr::V4(*address), server.socket))
            .collect();
        Self { iteration }
    }

    /// The same, asking the hints in the order given, so a test knows which comes first.
    fn cold_in_order(
        routes: &[(Ipv4Addr, &FakeServer)],
        hints: &[Ipv4Addr],
        floor: Duration,
    ) -> Self {
        let mut namespace = Self::cold(routes, hints, floor);
        Arc::get_mut(&mut namespace.iteration.priming)
            .expect("nobody shares it yet")
            .shuffled = false;
        namespace
    }

    async fn resolve(
        &self,
        qname: &str,
        qtype: RecordType,
    ) -> Result<Message<'static>, IterationError> {
        self.resolve_within(qname, qtype, Duration::from_secs(3))
            .await
    }

    async fn resolve_within(
        &self,
        qname: &str,
        qtype: RecordType,
        within: Duration,
    ) -> Result<Message<'static>, IterationError> {
        let request = Request::new(Question {
            name: name(qname),
            qtype,
            qclass: Class::IN,
        });
        self.iteration
            .resolve(&request, Instant::now() + within)
            .await
            .map(|walked| walked.reply)
    }
}

/// What a walk validates with: `anchor` alone as the root's trust point, a clock a time
/// client set, and an empty chain store.
fn validator(anchor: crate::anchors::TrustAnchors) -> Arc<Validator> {
    let clock = tadoru_core::ClockGate::new(
        std::time::UNIX_EPOCH,
        std::time::Instant::now(),
        Duration::ZERO,
    );
    clock.witness();
    Arc::new(Validator {
        anchors: Arc::new(crate::anchors::Anchors::new(anchor)),
        chain: Arc::new(crate::chain::Chain::default()),
        clock: Arc::new(clock),
        grace_names: Vec::new(),
        negative: Arc::default(),
        support: crate::keys::Support::default(),
        failure_ttl: Duration::from_secs(60),
        aggressive: true,
    })
}

/// A signed root that refers `example` with its DS set, and a signed `example` that holds
/// `www`, signed where `signed` says so. The walk validates with the root's key as its anchor.
async fn signed_example(signed: bool) -> (FakeServer, FakeServer, Namespace) {
    let root_zone = crate::chase::testing::Signed::around_now(".");
    let example = crate::chase::testing::Signed::around_now("example");
    let root_keys = root_zone.key_set();
    let ds = root_zone.sign(vec![example.ds()]);
    let root = FakeServer::serve(Box::new(move |query| {
        Some(match asked(query) {
            (qname, RecordType::DNSKEY) if qname.is_empty() => answer(query, root_keys.clone()),
            _ => {
                let mut message = referral(query, "example", &[("ns1.example", Some(ip(2)))]);
                message.authorities.extend(ds.clone());
                message
            }
        })
    }))
    .await;
    let keys = example.key_set();
    let www = match signed {
        true => example.sign(vec![a("www.example", ip(9))]),
        false => vec![a("www.example", ip(9))],
    };
    let zone = FakeServer::serve(Box::new(move |query| {
        Some(match asked(query) {
            (qname, RecordType::DNSKEY) if qname == "example" => answer(query, keys.clone()),
            (qname, RecordType::A) if qname == "www.example" => answer(query, www.clone()),
            _ => nxdomain(query, "example"),
        })
    }))
    .await;
    let mut namespace = Namespace::new(&[(ip(1), &root), (ip(2), &zone)], Limits::default());
    namespace.iteration = namespace
        .iteration
        .with_validator(validator(root_zone.anchor()));
    (root, zone, namespace)
}

/// A signed root that refers `example` to one server per entry of `keeps`, `ns1.example` first.
/// Each server answers `www` and the SOA at the apex, and denies every other name. An entry of
/// `true` keeps the signatures and the proof, and `false` strips them. Each server counts the A
/// questions it hears, which are the client's. A chase also asks chain questions of any server
/// of the zone.
///
/// Each server after the first has a measured latency, and each one is slower than the one
/// before it. So `ns1.example` is the only unmeasured server and leads on every turn, and the
/// next server is the fastest one left.
async fn split_example(
    keeps: &[bool],
) -> (FakeServer, Vec<(FakeServer, Arc<AtomicUsize>)>, Namespace) {
    split_example_crowding(keeps, None).await
}

/// The same, where the server at index `crowded` answers the SOA question at the apex with an
/// alias there that owns the SOA as well, each set signed, and the SOA at the alias's target.
async fn split_example_crowding(
    keeps: &[bool],
    crowded: Option<usize>,
) -> (FakeServer, Vec<(FakeServer, Arc<AtomicUsize>)>, Namespace) {
    let root_zone = crate::chase::testing::Signed::around_now(".");
    let example = crate::chase::testing::Signed::around_now("example");
    let root_keys = root_zone.key_set();
    let ds = root_zone.sign(vec![example.ds()]);
    let names: Vec<(String, Ipv4Addr)> = (0..keeps.len())
        .map(|at| (format!("ns{}.example", at + 1), ip(2 + at as u8)))
        .collect();
    let glue = names.clone();
    let root = FakeServer::serve(Box::new(move |query| {
        Some(match asked(query) {
            (qname, RecordType::DNSKEY) if qname.is_empty() => answer(query, root_keys.clone()),
            _ => {
                let servers: Vec<(&str, Option<Ipv4Addr>)> = glue
                    .iter()
                    .map(|(server, address)| (server.as_str(), Some(*address)))
                    .collect();
                let mut message = referral(query, "example", &servers);
                message.authorities.extend(ds.clone());
                message
            }
        })
    }))
    .await;
    let nsec = Record::new(
        name("example"),
        Class::IN,
        ttl(300),
        RData::Nsec(dns_proto::Nsec {
            next_domain_name: name("www.example"),
            type_bit_maps: dns_proto::TypeBitmap::from_types(&[
                RecordType::SOA,
                RecordType::NS,
                RecordType::DNSKEY,
                RecordType::NSEC,
                RecordType::RRSIG,
            ]),
        }),
    );
    let mut servers = Vec::new();
    for (at, &keep) in keeps.iter().enumerate() {
        let keys = example.key_set();
        let (www, proof, mut apex) = match keep {
            true => {
                let mut proof = example.sign(vec![soa("example")]);
                proof.extend(example.sign(vec![nsec.clone()]));
                let apex = example.sign(vec![soa("example")]);
                (example.sign(vec![a("www.example", ip(9))]), proof, apex)
            }
            false => (
                vec![a("www.example", ip(9))],
                vec![soa("example")],
                vec![soa("example")],
            ),
        };
        if crowded == Some(at) {
            apex = example.sign(vec![cname("example", "t.example")]);
            apex.extend(example.sign(vec![soa("example")]));
            apex.extend(example.sign(vec![soa("t.example")]));
        }
        let heard: Arc<AtomicUsize> = Arc::default();
        let counted = Arc::clone(&heard);
        let server = FakeServer::serve(Box::new(move |query| {
            Some(match asked(query) {
                (qname, RecordType::DNSKEY) if qname == "example" => answer(query, keys.clone()),
                (qname, qtype) => {
                    if qtype == RecordType::A {
                        counted.fetch_add(1, Ordering::SeqCst);
                    }
                    match (qname.as_str(), qtype) {
                        ("www.example", RecordType::A) => answer(query, www.clone()),
                        ("example", RecordType::SOA) => answer(query, apex.clone()),
                        _ => {
                            let mut message = reply(query, true);
                            message.set_rcode(Rcode::NXDOMAIN);
                            message.authorities = proof.clone();
                            message
                        }
                    }
                }
            })
        }))
        .await;
        servers.push((server, heard));
    }
    let mut routes = vec![(ip(1), &root)];
    routes.extend(
        names
            .iter()
            .zip(&servers)
            .map(|((_, address), (server, _))| (*address, server)),
    );
    let mut namespace = Namespace::new(&routes, Limits::default());
    namespace.iteration = namespace
        .iteration
        .with_validator(validator(root_zone.anchor()));
    for (at, (_, address)) in names.iter().enumerate().skip(1) {
        let rtt = Duration::from_millis(10 * at as u64);
        namespace
            .iteration
            .health
            .record(IpAddr::V4(*address), rtt, std::time::Instant::now());
    }
    (root, servers, namespace)
}

/// A reply that lacks its signatures costs one more server, and that server's signed answer
/// stands. So does a denial that lacks its proof.
#[tokio::test]
async fn a_reply_that_lacks_records_asks_one_more_server() {
    for qname in ["www.example", "nx.example"] {
        let (_root, servers, namespace) = split_example(&[false, true]).await;
        let walked = walked(&namespace, qname).await;
        assert_eq!(
            walked.verdict.unwrap().validation,
            tadoru_core::Validation::Secure,
            "{qname}"
        );
        let heard: Vec<usize> = servers
            .iter()
            .map(|(_, heard)| heard.load(Ordering::SeqCst))
            .collect();
        assert_eq!(
            heard,
            [1, 1],
            "{qname}: the stripping server first, then the next"
        );
    }
}

/// Where the second reply lacks the records too, it stands, and a third server is not asked.
/// A zone with one server keeps its one reply, as `an_unsigned_answer_in_a_signed_zone_is_bogus`
/// shows.
#[tokio::test]
async fn one_more_server_is_asked_and_no_third() {
    let (_root, servers, namespace) = split_example(&[false, false, false]).await;
    let walked = walked(&namespace, "www.example").await;
    assert_eq!(
        walked.verdict.unwrap().validation,
        tadoru_core::Validation::Bogus(tadoru_core::Fault::RrsigsMissing)
    );
    let heard: Vec<usize> = servers
        .iter()
        .map(|(_, heard)| heard.load(Ordering::SeqCst))
        .collect();
    assert_eq!(heard, [1, 1, 0]);
    assert_eq!(
        walked.reply.answers.len(),
        1,
        "the address, and no signature"
    );
}

/// A shortened query whose denial lacks its proof asks one more server too. In the `strict`
/// mode that denial is the client's answer, and the signed one from the second server stands.
#[tokio::test]
async fn a_shortened_denial_that_lacks_its_proof_asks_one_more_server() {
    let (_root, servers, namespace) = split_example(&[false, true]).await;
    let iteration = namespace
        .iteration
        .with_minimiser(Minimiser::new(Mode::Strict));
    let namespace = Namespace { iteration };
    let walked = walked(&namespace, "www.nx.example").await;
    assert_eq!(
        walked.verdict.unwrap().validation,
        tadoru_core::Validation::Secure
    );
    assert_eq!(walked.reply.rcode(), Rcode::NXDOMAIN);
    let heard: Vec<usize> = servers
        .iter()
        .map(|(_, heard)| heard.load(Ordering::SeqCst))
        .collect();
    assert_eq!(
        heard,
        [1, 1],
        "`nx.example` of each server, and never the whole name"
    );
}

/// The probe asks every server of the zone, and each fixed server answers Secure. The first
/// state is the walk's own reply, and one state follows per address.
#[tokio::test]
async fn the_probe_asks_every_server_of_the_zone() {
    let (_root, _servers, namespace) = split_example(&[true, true]).await;
    let deadline = Instant::now() + Duration::from_secs(3);
    let states = namespace.iteration.probe(&name("example"), deadline).await;
    assert_eq!(states, vec![Some(Validation::Secure); 3]);
    assert_eq!(
        last_hour::counted(&namespace.iteration),
        (0, 0, 0),
        "a probe"
    );
}

/// The walk of a probe is charged the exchange it sent before the reply is validated, so the
/// chase that validates it spends from what is left. The first version reserved the exchange and
/// never charged it, and the chase could take the walk past its bound. Found by review.
#[tokio::test]
async fn a_probe_is_charged_its_exchange_before_it_validates() {
    let (_root, _servers, namespace) = split_example(&[true]).await;
    let deadline = Instant::now() + Duration::from_secs(3);
    // The walk of the probe's first state fills the store with the zone.
    namespace.iteration.probe(&name("example"), deadline).await;
    let (zone, addresses) = namespace
        .iteration
        .probed_servers(&name("example"))
        .expect("the zone is in the store");
    let request = Request {
        dnssec_ok: true,
        checking_disabled: true,
        ..Request::new(Question {
            name: name("example"),
            qtype: RecordType::SOA,
            qclass: Class::IN,
        })
    };
    let (walk, _) = namespace
        .iteration
        .probe_step(&zone, &request, addresses[0], deadline)
        .await
        .expect("the server answers");
    assert_eq!(walk.spent().queries, 1, "the exchange of the probe");
    assert!(walk.asked(namespace.iteration.socket(addresses[0]), &request.question));
}

/// The probe of a negative trust anchor is work of the server. With `Three` and no hedge, on a
/// cold chain, its walk to the name and the chain questions of its judgement send no group: the
/// walk asks the SOA of one server and the keys of the zone of one server. The probe then asks
/// the SOA of each server of the zone, so each state is still there, and each is Secure.
/// Control: a walk that a client waits on sends its first exchange, the SOA, to all three.
/// Break: probe with an offer of the default (the walk and its chain questions send groups).
#[tokio::test]
async fn a_probe_on_a_cold_chain_sends_no_group() {
    let (_root, servers, namespace) = split_example(&[true, true, true]).await;
    let iteration = namespace
        .iteration
        .with_parallel(Parallel::Three)
        .with_hedge(false);
    let deadline = Instant::now() + Duration::from_secs(3);
    let states = iteration.probe(&name("example"), deadline).await;
    assert_eq!(states, vec![Some(Validation::Secure); 4]);
    // The lead hears the SOA of the walk, the keys of the chain and its probe, and each other
    // server its probe alone.
    let heard: Vec<usize> = servers.iter().map(|(server, _)| server.queries()).collect();
    assert_eq!(heard, [3, 1, 1]);

    let (_root, servers, namespace) = split_example(&[true, true, true]).await;
    let iteration = namespace
        .iteration
        .with_parallel(Parallel::Three)
        .with_hedge(false);
    let mut walk = Walk::new(Limits::default());
    let request = Request::new(Question {
        name: name("example"),
        qtype: RecordType::SOA,
        qclass: Class::IN,
    });
    iteration
        .walk(&mut walk, &request, deadline, None)
        .await
        .expect("the walk answers");
    let heard: Vec<usize> = servers.iter().map(|(server, _)| server.queries()).collect();
    assert_eq!(heard, [1, 1, 1], "the control asks a group");
}

/// One broken server among fixed ones gives a Bogus state, so the entry stays (RFC 7646
/// section 4). The walk's own reply comes from the fixed server that leads.
#[tokio::test]
async fn one_broken_server_gives_a_bogus_state() {
    let (_root, _servers, namespace) = split_example(&[true, false]).await;
    let deadline = Instant::now() + Duration::from_secs(3);
    let states = namespace.iteration.probe(&name("example"), deadline).await;
    assert_eq!(states.len(), 3);
    assert!(
        states.contains(&Some(Validation::Bogus(tadoru_core::Fault::RrsigsMissing))),
        "{states:?}"
    );
    assert!(states.contains(&Some(Validation::Secure)), "{states:?}");
}

/// The probe ignores the entry it probes. Under an active entry an answer is Insecure, and the
/// probe of the same broken zone is Bogus. The published list stays as it was.
#[tokio::test]
async fn the_probe_ignores_the_negative_anchors() {
    let (_root, _servers, namespace) = split_example(&[false]).await;
    let validator = namespace.iteration.validator.clone().unwrap();
    let entry = tadoru_core::NegativeAnchor::new(
        name("example"),
        std::time::SystemTime::now() + Duration::from_secs(3_600),
        None,
        true,
    );
    let list = tadoru_core::NegativeAnchors::new(vec![entry]);
    validator.negative.store(Arc::new(list.clone()));
    assert!(matches!(
        walked(&namespace, "www.example")
            .await
            .verdict
            .unwrap()
            .validation,
        Validation::Insecure(tadoru_core::Unsigned::Operator)
    ));
    let deadline = Instant::now() + Duration::from_secs(3);
    let states = namespace.iteration.probe(&name("example"), deadline).await;
    assert!(!states.is_empty());
    assert!(
        states
            .iter()
            .all(|state| matches!(state, Some(Validation::Bogus(_)))),
        "{states:?}"
    );
    assert_eq!(**validator.negative.load(), list);
}

/// A server that gives no reply gives no state. The other servers still answer.
#[tokio::test]
async fn a_silent_server_gives_no_state() {
    let (_root, _servers, mut namespace) = split_example(&[true, true]).await;
    let silent = tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
    let second = IpAddr::V4(ip(3));
    for (address, socket) in &mut namespace.iteration.routes {
        if *address == second {
            *socket = silent.local_addr().unwrap();
        }
    }
    let deadline = Instant::now() + Duration::from_secs(3);
    let states = namespace.iteration.probe(&name("example"), deadline).await;
    assert_eq!(
        states,
        [Some(Validation::Secure), Some(Validation::Secure), None],
        "the walk, the leading server, and the silent one last"
    );
}

/// A server whose reply the walk refuses for its alias chain gives no state, though each set of
/// it is signed. The apex owns an alias and an SOA, and the reader would keep the alias and drop
/// the SOA beside it. The walk's own reply and the other server's are Secure. The first version
/// judged the probe's reply as it came, and gave the crowded one a state. Found by review.
#[tokio::test]
async fn a_crowded_probe_gives_no_state() {
    let (_root, _servers, namespace) = split_example_crowding(&[true, true], Some(0)).await;
    let deadline = Instant::now() + Duration::from_secs(3);
    let mut states = namespace.iteration.probe(&name("example"), deadline).await;
    states.sort_by_key(Option::is_some);
    assert_eq!(
        states,
        [None, Some(Validation::Secure), Some(Validation::Secure)],
        "the crowded server, the walk, the clean server"
    );
}

/// A walk that does not validate has nothing to probe with.
#[tokio::test]
async fn a_walk_that_does_not_validate_probes_nothing() {
    let (_root, _servers, mut namespace) = split_example(&[true]).await;
    namespace.iteration.validator = None;
    let deadline = Instant::now() + Duration::from_secs(3);
    assert!(
        namespace
            .iteration
            .probe(&name("example"), deadline)
            .await
            .is_empty()
    );
}

/// A name server of the walk is asked with the recursion bit clear, the root and the server
/// after a referral alike: it is not being asked to resolve. Break: send one step of the walk
/// with `Recursion::Desired`.
#[tokio::test]
async fn a_walk_asks_each_name_server_with_recursion_clear() {
    let asked: Arc<std::sync::Mutex<Vec<bool>>> = Arc::default();
    let (at_root, at_com) = (Arc::clone(&asked), Arc::clone(&asked));
    let root = FakeServer::serve(Box::new(move |query| {
        at_root
            .lock()
            .unwrap()
            .push(query.flags.recursion_desired());
        Some(referral(query, "com", &[("ns.com", Some(ip(2)))]))
    }))
    .await;
    let com = FakeServer::serve(Box::new(move |query| {
        at_com.lock().unwrap().push(query.flags.recursion_desired());
        Some(answer(
            query,
            vec![a("host.com", Ipv4Addr::new(203, 0, 113, 5))],
        ))
    }))
    .await;
    let namespace = Namespace::new(&[(ip(1), &root), (ip(2), &com)], Limits::default());

    let reply = namespace.resolve("host.com", RecordType::A).await.unwrap();

    assert_eq!(reply.answers.len(), 1, "the walk reached the answer");
    assert_eq!(
        *asked.lock().unwrap(),
        [false, false],
        "one query at the root and one at the zone, neither with RD"
    );
}

/// The members of a group that asks two name servers at once carry the recursion bit clear as
/// well. Break: send the members of the group with `Recursion::Desired`.
#[tokio::test]
async fn the_members_of_a_group_ask_with_recursion_clear() {
    let asked: Arc<std::sync::Mutex<Vec<bool>>> = Arc::default();
    let root = FakeServer::serve(Box::new(|query| {
        Some(referral(
            query,
            "com",
            &[("ns1.com", Some(ip(2))), ("ns2.com", Some(ip(3)))],
        ))
    }))
    .await;
    let mut zone = Vec::new();
    for _ in 0..2 {
        let record = Arc::clone(&asked);
        zone.push(
            FakeServer::serve(Box::new(move |query| {
                record.lock().unwrap().push(query.flags.recursion_desired());
                Some(answer(
                    query,
                    vec![a("host.com", Ipv4Addr::new(203, 0, 113, 5))],
                ))
            }))
            .await,
        );
    }
    let mut namespace = Namespace::new(
        &[(ip(1), &root), (ip(2), &zone[0]), (ip(3), &zone[1])],
        Limits::default(),
    );
    namespace.iteration = namespace.iteration.with_parallel(Parallel::Two);

    let reply = namespace.resolve("host.com", RecordType::A).await.unwrap();

    assert_eq!(reply.answers.len(), 1, "the walk reached the answer");
    let asked = asked.lock().unwrap();
    assert!(!asked.is_empty(), "the zone was asked");
    assert!(
        asked.iter().all(|desired| !desired),
        "a member asked with RD: {asked:?}"
    );
}

async fn walked(namespace: &Namespace, qname: &str) -> Walked {
    let request = Request::new(Question {
        name: name(qname),
        qtype: RecordType::A,
        qclass: Class::IN,
    });
    let deadline = Instant::now() + Duration::from_secs(3);
    namespace
        .iteration
        .resolve(&request, deadline)
        .await
        .unwrap()
}

/// The walk judges the answer it takes. The root's referral carries the DS set of `example`,
/// so the chase asks two chain questions, the keys of the root and of `example`, as nested
/// walks, and the answer is Secure.
#[tokio::test]
async fn the_walk_judges_the_answer_it_takes() {
    let (root, zone, namespace) = signed_example(true).await;
    let walked = walked(&namespace, "www.example").await;
    let verdict = walked.verdict.expect("the walk validates");
    assert_eq!(verdict.validation, tadoru_core::Validation::Secure);
    assert_eq!(
        walked.reply.answers.len(),
        2,
        "the address and its signature"
    );
    assert_eq!(root.queries(), 2, "the referral and the root's keys");
    assert_eq!(zone.queries(), 2, "the answer and the keys of the zone");
}

/// A walk that answers a later half of a client question spends the share of that question:
/// its chases count on from the questions spent before it and give the count back, and a share
/// with no question left stops the walk at the bound of the chain.
#[tokio::test]
async fn a_walk_spends_the_share_of_its_question() {
    let request = Request::new(Question {
        name: name("www.example"),
        qtype: RecordType::A,
        qclass: Class::IN,
    });
    let deadline = Instant::now() + Duration::from_secs(3);
    let (_root, _zone, namespace) = signed_example(true).await;
    let start = Share {
        asked: 3,
        ..Share::default()
    };
    let (walked, back) = namespace
        .iteration
        .resolve_sharing(
            &request,
            deadline,
            start,
            &Offer::default(),
            &mut Path::off(),
        )
        .await;
    let verdict = walked.expect("a walk").verdict.expect("the walk validates");
    assert_eq!(verdict.validation, tadoru_core::Validation::Secure);
    assert!(back.asked > 3, "{}", back.asked);
    let (_root, _zone, namespace) = signed_example(true).await;
    let spent = Share {
        asked: crate::chase::MOST_QUESTIONS,
        ..Share::default()
    };
    let (walked, back) = namespace
        .iteration
        .resolve_sharing(
            &request,
            deadline,
            spent,
            &Offer::default(),
            &mut Path::off(),
        )
        .await;
    assert!(
        matches!(walked, Err(IterationError::Spent(Bound::Chain))),
        "{walked:?}"
    );
    assert_eq!(back.asked, crate::chase::MOST_QUESTIONS);
}

/// A denial the walk takes is judged with the proof of its own reply: an NXDOMAIN whose NSEC
/// covers the name and the wildcard, and whose SOA is signed.
#[tokio::test]
async fn the_walk_judges_a_denial() {
    let root_zone = crate::chase::testing::Signed::around_now(".");
    let example = crate::chase::testing::Signed::around_now("example");
    let root_keys = root_zone.key_set();
    let ds = root_zone.sign(vec![example.ds()]);
    let root = FakeServer::serve(Box::new(move |query| {
        Some(match asked(query) {
            (qname, RecordType::DNSKEY) if qname.is_empty() => answer(query, root_keys.clone()),
            _ => {
                let mut message = referral(query, "example", &[("ns1.example", Some(ip(2)))]);
                message.authorities.extend(ds.clone());
                message
            }
        })
    }))
    .await;
    let keys = example.key_set();
    let nsec = RData::Nsec(dns_proto::Nsec {
        next_domain_name: name("www.example"),
        type_bit_maps: dns_proto::TypeBitmap::from_types(&[
            RecordType::SOA,
            RecordType::NS,
            RecordType::DNSKEY,
            RecordType::NSEC,
            RecordType::RRSIG,
        ]),
    });
    let mut proof = example.sign(vec![soa("example")]);
    proof.extend(example.sign(vec![Record::new(
        name("example"),
        Class::IN,
        ttl(300),
        nsec,
    )]));
    let zone = FakeServer::serve(Box::new(move |query| {
        Some(match asked(query) {
            (qname, RecordType::DNSKEY) if qname == "example" => answer(query, keys.clone()),
            _ => {
                let mut message = reply(query, true);
                message.set_rcode(Rcode::NXDOMAIN);
                message.authorities = proof.clone();
                message
            }
        })
    }))
    .await;
    let mut namespace = Namespace::new(&[(ip(1), &root), (ip(2), &zone)], Limits::default());
    namespace.iteration = namespace
        .iteration
        .with_validator(validator(root_zone.anchor()));
    let walked = walked(&namespace, "nx.example").await;
    assert_eq!(walked.reply.rcode(), Rcode::NXDOMAIN);
    let verdict = walked.verdict.unwrap();
    assert_eq!(verdict.validation, tadoru_core::Validation::Secure);
    assert_eq!(verdict.sets.len(), 1);
}

/// A reply to `example. DNSKEY` whose one record has a TTL of `ttl`.
fn keys_reply(ttl: u32) -> Message<'static> {
    let query = Message::query(
        1,
        dns_proto::Opcode::QUERY,
        Question {
            name: name("example"),
            qtype: RecordType::DNSKEY,
            qclass: Class::IN,
        },
    );
    let mut reply = Message::response_to(&query, 1232).into_owned();
    let mut record = a("example", ip(9));
    record.ttl = dns_proto::Ttl::new(ttl).unwrap();
    reply.answers = vec![record];
    reply
}

/// A walk that waits on a chain flight whose reply it must not use asks alone: the reply of a
/// leader of another count of flushes, and one of TTL 0. Control: a reply of the same count
/// within its TTL is what the walk gets. Break: drop the check of `for_chase` in
/// `chain_flight`, and the walk takes the first two.
#[tokio::test]
async fn a_walk_asks_alone_past_a_chain_reply_it_must_not_use() {
    let namespace = Namespace::new(&[], Limits::default());
    let validator = validator(crate::anchors::TrustAnchors::built_in(
        std::time::SystemTime::now(),
    ));
    let flushes = tadoru_core::Flushes::default();
    let before = flushes.seen();
    drop(flushes.begin());
    let after = flushes.seen();
    let question = Question {
        name: name("example"),
        qtype: RecordType::DNSKEY,
        qclass: Class::IN,
    };
    for (seen, ttl, used) in [(before, 300, false), (after, 0, false), (after, 300, true)] {
        let crate::inflight::Joined::Leader(leader) = validator.chain.ask(&question) else {
            panic!("the test leads");
        };
        let reply = Arc::new(crate::chain::ChainReply::new(
            keys_reply(ttl),
            std::time::Instant::now(),
            Some(seen),
            validator.chain.epoch(),
        ));
        let mut walk = Walk::new(Limits::default());
        let deadline = Instant::now() + Duration::from_millis(500);
        let flight = namespace.iteration.chain_flight(
            &mut walk,
            &validator,
            &question,
            Some(after),
            deadline,
        );
        let (got, ()) = tokio::join!(flight, async {
            tokio::task::yield_now().await;
            leader.finish(Some(Arc::clone(&reply)));
        });
        let took = matches!(&got, Ok(Flight::Heard(heard)) if Arc::ptr_eq(heard, &reply));
        assert_eq!(took, used, "seen {seen:?}, TTL {ttl}");
    }
}

/// A walk whose store holds an open flight of a chain question reads its reply at once, with
/// no query, as the walk of the recursive mode reads the flights that a chase of the pipeline
/// keeps open in the store they share. Control: once the flight is
/// let go, the walk does not get that reply.
#[tokio::test]
async fn a_walk_reads_an_open_flight_at_once() {
    let namespace = Namespace::new(&[], Limits::default());
    let validator = validator(crate::anchors::TrustAnchors::built_in(
        std::time::SystemTime::now(),
    ));
    let seen = tadoru_core::Flushes::default().seen();
    let question = Question {
        name: name("example"),
        qtype: RecordType::DNSKEY,
        qclass: Class::IN,
    };
    let crate::inflight::Joined::Leader(leader) = validator.chain.ask(&question) else {
        panic!("the test leads");
    };
    let reply = Arc::new(crate::chain::ChainReply::new(
        keys_reply(300),
        std::time::Instant::now(),
        Some(seen),
        validator.chain.epoch(),
    ));
    let mut open = Some(leader.answer(Some(Arc::clone(&reply))));
    for kept in [true, false] {
        if !kept {
            open = None;
        }
        let mut walk = Walk::new(Limits::default());
        let deadline = Instant::now() + Duration::from_millis(500);
        let got = namespace
            .iteration
            .chain_flight(&mut walk, &validator, &question, Some(seen), deadline)
            .await;
        let took = matches!(&got, Ok(Flight::Heard(heard)) if Arc::ptr_eq(heard, &reply));
        assert_eq!(took, kept, "the flight open: {kept}");
    }
    assert!(open.is_none());
}

/// An answer can meet one set twice, for two names below one DNAME, and that is the same set.
/// Another copy under the same owner and type is refused, because the answer merges the two.
#[test]
fn an_answer_refuses_a_second_copy_of_a_set() {
    let mut judging = Judging {
        seen: None,
        wall: Wall::Implausible,
        epoch: crate::chain::Chain::default().epoch(),
        system_time: std::time::SystemTime::now(),
        read_at: std::time::Instant::now(),
        validator: validator(crate::anchors::TrustAnchors::built_in(
            std::time::SystemTime::now(),
        )),
        sets: Vec::new(),
        budget: CryptoBudget::default(),
        asked: None,
        held: std::collections::HashMap::new(),
        copy_failed: Vec::new(),
    };
    let first = vec![dname("d.example.com", "example.net")];
    assert!(judging.admit(&first));
    assert!(judging.admit(&first), "the same set again");
    assert!(
        !judging.admit(&[dname("d.example.com", "example.org")]),
        "another copy"
    );
}

/// A DNAME that a shortened query meets goes on with the signature over it, so the chase can
/// judge it. A signature over another set stays behind, and the CNAME it implies has none.
#[test]
fn a_rewrite_keeps_the_signature_over_its_dname() {
    let signature = |covered| {
        let rrsig = dns_proto::Rrsig::new(
            covered,
            dns_proto::Algorithm::ED25519,
            2,
            300,
            9,
            1,
            7,
            name("example.com"),
            vec![1; 64],
        );
        Record::new(
            name("d.example.com"),
            Class::IN,
            ttl(300),
            RData::Rrsig(rrsig),
        )
    };
    let dname = dname("d.example.com", "example.net");
    let records = vec![
        dname.clone(),
        signature(RecordType::DNAME),
        signature(RecordType::TXT),
    ];
    let Short::Rewritten { records, target } =
        rewritten(&dname, &records, &name("www.d.example.com"))
    else {
        panic!("a rewrite");
    };
    assert_eq!(target, name("www.example.net"));
    let types: Vec<RecordType> = records.iter().map(Record::record_type).collect();
    assert_eq!(
        types,
        [RecordType::DNAME, RecordType::RRSIG, RecordType::CNAME]
    );
}

/// A signed root, a signed `example` that denies every name, and a relaxed walk that
/// validates and lends a cache. `proven` says whether the denial carries its signed proof.
async fn signed_denials(
    proven: bool,
) -> (
    FakeServer,
    FakeServer,
    Namespace,
    Arc<Cache>,
    Arc<std::sync::Mutex<Vec<String>>>,
) {
    let root_zone = crate::chase::testing::Signed::around_now(".");
    let example = crate::chase::testing::Signed::around_now("example");
    let root_keys = root_zone.key_set();
    let ds = root_zone.sign(vec![example.ds()]);
    let root = FakeServer::serve(Box::new(move |query| {
        Some(match asked(query) {
            (qname, RecordType::DNSKEY) if qname.is_empty() => answer(query, root_keys.clone()),
            _ => {
                let mut message = referral(query, "example", &[("ns1.example", Some(ip(2)))]);
                message.authorities.extend(ds.clone());
                message
            }
        })
    }))
    .await;
    let keys = example.key_set();
    let nsec = RData::Nsec(dns_proto::Nsec {
        next_domain_name: name("www.example"),
        type_bit_maps: dns_proto::TypeBitmap::from_types(&[
            RecordType::SOA,
            RecordType::NS,
            RecordType::DNSKEY,
            RecordType::NSEC,
            RecordType::RRSIG,
        ]),
    });
    let proof = match proven {
        true => {
            let mut proof = example.sign(vec![soa("example")]);
            proof.extend(example.sign(vec![Record::new(
                name("example"),
                Class::IN,
                ttl(300),
                nsec,
            )]));
            proof
        }
        false => vec![soa("example")],
    };
    let log: Arc<std::sync::Mutex<Vec<String>>> = Arc::default();
    let written = Arc::clone(&log);
    let zone = FakeServer::serve(Box::new(move |query| {
        let (qname, qtype) = asked(query);
        written.lock().unwrap().push(qname.clone());
        Some(match (qname, qtype) {
            (qname, RecordType::DNSKEY) if qname == "example" => answer(query, keys.clone()),
            _ => {
                let mut message = reply(query, true);
                message.set_rcode(Rcode::NXDOMAIN);
                message.authorities = proof.clone();
                message
            }
        })
    }))
    .await;
    let namespace = Namespace::new(&[(ip(1), &root), (ip(2), &zone)], Limits::default());
    let cache = Arc::new(Cache::new(
        cache::TtlLimits::default(),
        cache::StaleLimits::OFF,
        Cache::DEFAULT_BYTES,
    ));
    let iteration = namespace
        .iteration
        .with_minimiser(Minimiser::new(Mode::Relaxed))
        .caching(Arc::clone(&cache), Generation::INITIAL)
        .with_validator(validator(root_zone.anchor()));
    (root, zone, Namespace { iteration }, cache, log)
}

/// What a walk writes to the cache: any denial where it does not validate, as `Unchecked`, and
/// otherwise each with its own state but Bogus. A validating walk that judged nothing writes
/// nothing.
#[test]
fn what_a_validating_walk_writes() {
    use tadoru_core::{Fault, Unsigned, Validation};
    let judged = |validation| Verdict {
        validation,
        sets: Vec::new(),
    };
    let plain = Iteration::new(
        UpstreamClient::new(),
        Arc::new(Delegations::default()),
        Limits::default(),
    );
    assert_eq!(plain.writable(None), Some(Kept::UNCHECKED));
    let validating = plain.with_validator(validator(crate::anchors::TrustAnchors::built_in(
        std::time::SystemTime::now(),
    )));
    let state = |validation| {
        validating
            .writable(Some(&judged(validation)))
            .map(|kept| kept.validation())
    };
    assert_eq!(state(Validation::Secure), Some(Validation::Secure));
    let opt_out = Validation::Insecure(Unsigned::OptOut);
    assert_eq!(state(opt_out), Some(opt_out));
    assert_eq!(state(Validation::Bogus(Fault::NsecMissing)), None);
    assert_eq!(validating.writable(None), None, "a nested lookup");
}

/// A proven denial of a shortened name is believed in the `relaxed` mode: the whole name never
/// goes out, and the denial is stored. An unproven one runs the fallback, and nothing of it is
/// stored.
#[tokio::test]
async fn a_proven_denial_of_a_shortened_name_is_believed() {
    let key = CacheKey::new(name("b.example"), Class::IN, Generation::INITIAL);

    let (_root, _zone, namespace, cache, log) = signed_denials(true).await;
    let believed = walked(&namespace, "a.b.example").await;
    assert_eq!(believed.reply.rcode(), Rcode::NXDOMAIN);
    let verdict = believed.verdict.unwrap();
    assert_eq!(verdict.validation, tadoru_core::Validation::Secure);
    assert_eq!(verdict.sets.len(), 1, "judged once");
    assert_eq!(
        (&verdict.sets[0].owner, verdict.sets[0].rtype),
        (&name("b.example"), None)
    );
    assert!(!log.lock().unwrap().contains(&"a.b.example".to_string()));
    assert!(cache.denial(&key, std::time::Instant::now()).is_some());

    let (_root, _zone, namespace, cache, log) = signed_denials(false).await;
    let disbelieved = walked(&namespace, "a.b.example").await;
    assert_eq!(
        disbelieved.verdict.unwrap().validation,
        tadoru_core::Validation::Bogus(tadoru_core::Fault::NsecMissing)
    );
    assert!(log.lock().unwrap().contains(&"a.b.example".to_string()));
    assert!(cache.denial(&key, std::time::Instant::now()).is_none());
}

/// A proven denial of a shortened name fills the span store, and with `aggressive_nsec` off
/// it fills nothing. The denial itself is stored either way.
#[tokio::test]
async fn a_proven_denial_fills_spans_only_where_aggressive_nsec_is_on() {
    let key = CacheKey::new(name("b.example"), Class::IN, Generation::INITIAL);
    let (_root, _zone, namespace, cache, _) = signed_denials(true).await;
    walked(&namespace, "a.b.example").await;
    assert_eq!(cache.span_zones(), 1);

    let (_root, _zone, mut namespace, cache, _) = signed_denials(true).await;
    namespace.iteration.validator = namespace.iteration.validator.take().map(|validator| {
        Arc::new(Validator {
            aggressive: false,
            ..Validator::clone(&validator)
        })
    });
    let off = walked(&namespace, "a.b.example").await;
    assert_eq!(off.reply.rcode(), Rcode::NXDOMAIN);
    assert!(cache.denial(&key, std::time::Instant::now()).is_some());
    assert_eq!(cache.span_zones(), 0);
}

/// An unsigned answer in a zone the chain proves signed is Bogus, and a walk with no validator
/// gives no verdict.
#[tokio::test]
async fn an_unsigned_answer_in_a_signed_zone_is_bogus() {
    let (_root, _zone, namespace) = signed_example(false).await;
    let verdict = walked(&namespace, "www.example").await.verdict.unwrap();
    assert_eq!(
        verdict.validation,
        tadoru_core::Validation::Bogus(tadoru_core::Fault::RrsigsMissing)
    );

    let (_root, _zone, mut namespace) = signed_example(true).await;
    namespace.iteration.validator = None;
    assert_eq!(walked(&namespace, "www.example").await.verdict, None);
}

/// The root refers `com` to `ip(2)`, and `com` refers `example.com` to `ip(3)`.
async fn root_and_com() -> (FakeServer, FakeServer) {
    let root = FakeServer::serve(Box::new(|query| {
        Some(referral(
            query,
            "com",
            &[("a.gtld-servers.net", None), ("ns.com", Some(ip(2)))],
        ))
    }))
    .await;
    let com = FakeServer::serve(Box::new(|query| {
        Some(referral(
            query,
            "example.com",
            &[("ns1.example.com", Some(ip(3)))],
        ))
    }))
    .await;
    (root, com)
}

/// The root's referral to `com` names a server under `net`, with its address beside it. That
/// address is sibling glue, and the walk uses it rather than looking the server up. Without it
/// the real `com` is reached through a circle of lookups that spends the bound. A live run
/// found it.
#[tokio::test]
async fn the_walk_reaches_com_through_sibling_glue() {
    let root = FakeServer::serve(Box::new(|query| {
        Some(referral(
            query,
            "com",
            &[("a.gtld-servers.net", Some(ip(2)))],
        ))
    }))
    .await;
    let com = FakeServer::serve(Box::new(|query| {
        Some(referral(
            query,
            "example.com",
            &[("ns1.example.com", Some(ip(3)))],
        ))
    }))
    .await;
    let example = example_com().await;
    let namespace = Namespace::new(
        &[(ip(1), &root), (ip(2), &com), (ip(3), &example)],
        Limits::default(),
    );
    let reply = namespace
        .resolve("www.example.com", RecordType::A)
        .await
        .unwrap();
    assert_eq!(reply.rcode(), Rcode::NOERROR);
    assert_eq!(root.queries(), 1, "no lookup of a.gtld-servers.net");
}

/// A traced walk of `qname` for its A record: the walk's answer or error, and its path.
async fn traced(namespace: &Namespace, qname: &str) -> (Result<Walked, IterationError>, Path) {
    let request = Request::new(Question {
        name: name(qname),
        qtype: RecordType::A,
        qclass: Class::IN,
    });
    let deadline = Instant::now() + Duration::from_secs(3);
    let mut path = Path::new();
    let walked = namespace
        .iteration
        .resolve_traced(&request, deadline, &mut path)
        .await;
    (walked, path)
}

/// The server, the zone and the outcome of each step of `path`, in order.
fn steps_of(path: &Path) -> Vec<(SocketAddr, String, Outcome)> {
    path.steps()
        .iter()
        .map(|step| {
            let zone = step
                .zone
                .as_ref()
                .map(ToString::to_string)
                .unwrap_or_default();
            (step.socket(), zone, step.outcome)
        })
        .collect()
}

/// A walk records each exchange: the referral of the root, the referral of `com`, and the
/// answer of `example.com`, each with the zone asked, the name that went out, UDP, one query,
/// and the purpose of the question. Break: record no step in `ask`.
#[tokio::test]
async fn a_walk_records_each_exchange_with_the_zone_it_asked() {
    let (root, com) = root_and_com().await;
    let example = example_com().await;
    let namespace = Namespace::new(
        &[(ip(1), &root), (ip(2), &com), (ip(3), &example)],
        Limits::default(),
    );
    let (walked, path) = traced(&namespace, "www.example.com").await;
    assert_eq!(walked.unwrap().reply.rcode(), Rcode::NOERROR);
    assert_eq!(
        steps_of(&path),
        vec![
            (root.socket, ".".to_string(), Outcome::Referral),
            (com.socket, "com.".to_string(), Outcome::Referral),
            (example.socket, "example.com.".to_string(), Outcome::Answer),
        ]
    );
    for step in path.steps() {
        assert_eq!(step.name.to_string(), "www.example.com.");
        assert_eq!(step.qtype, RecordType::A);
        assert_eq!(step.protocol, UpstreamProtocol::Udp);
        assert_eq!(step.queries, 1);
        assert_eq!(step.purpose, Purpose::Answer);
    }
    assert_eq!(
        path.answered().map(|step| step.socket()),
        Some(example.socket)
    );
}

/// A denial is a step with its word, and a walk that fails keeps its steps: a zone whose one
/// server is silent gives a timeout, and the error of the walk comes back with the path filled.
/// Break: absorb the path of the walk only where it answered.
#[tokio::test]
async fn a_denial_and_a_failure_keep_their_steps() {
    let (root, com) = root_and_com().await;
    let example = example_com().await;
    let namespace = Namespace::new(
        &[(ip(1), &root), (ip(2), &com), (ip(3), &example)],
        Limits::default(),
    );
    let (walked, path) = traced(&namespace, "nx.example.com").await;
    assert_eq!(walked.unwrap().reply.rcode(), Rcode::NXDOMAIN);
    assert_eq!(
        steps_of(&path).last(),
        Some(&(
            example.socket,
            "example.com.".to_string(),
            Outcome::NxDomain
        ))
    );

    let dead = FakeServer::serve(Box::new(|_| None)).await;
    let namespace = Namespace::new(
        &[(ip(1), &root), (ip(2), &com), (ip(3), &dead)],
        Limits::default(),
    );
    let (walked, path) = traced(&namespace, "www.example.com").await;
    assert!(walked.is_err());
    assert_eq!(
        steps_of(&path).last(),
        Some(&(dead.socket, "example.com.".to_string(), Outcome::Timeout))
    );
    assert_eq!(path.answered().map(|step| step.socket()), Some(com.socket));
}

/// A server that answers SERVFAIL is a step with its code, and the next server answers. A lame
/// server, one that refers the walk back up to `com`, is a step `unusable`. The server that
/// fails leads by its sample, so the order is known. Breaks: record a reply the walk passed
/// over as unusable whatever its code, or record a lame referral as a referral.
#[tokio::test]
async fn a_failure_code_and_a_lame_referral_are_steps_and_the_next_answers() {
    let lame = |query: &Message<'_>| Some(referral(query, "com", &[("ns.com", Some(ip(2)))]));
    let failing = |query: &Message<'_>| {
        let mut reply = reply(query, false);
        reply.set_rcode(Rcode::SERVFAIL);
        Some(reply)
    };
    let cases: [(Box<Table>, Outcome); 2] = [
        (Box::new(failing), Outcome::Code(Rcode::SERVFAIL)),
        (Box::new(lame), Outcome::Unusable),
    ];
    for (table, outcome) in cases {
        let root = FakeServer::serve(Box::new(|query| {
            Some(referral(
                query,
                "example.com",
                &[
                    ("ns1.example.com", Some(ip(6))),
                    ("ns2.example.com", Some(ip(3))),
                ],
            ))
        }))
        .await;
        let first = FakeServer::serve(table).await;
        let example = example_com().await;
        let mut namespace = Namespace::new(
            &[(ip(1), &root), (ip(6), &first), (ip(3), &example)],
            Limits::default(),
        );
        namespace.iteration = namespace.iteration.clone().with_hedge(false);
        let now = std::time::Instant::now();
        let health = &namespace.iteration.health;
        health.record(IpAddr::V4(ip(6)), Duration::from_millis(10), now);
        health.record(IpAddr::V4(ip(3)), Duration::from_millis(20), now);
        let (walked, path) = traced(&namespace, "www.example.com").await;
        assert_eq!(walked.unwrap().reply.rcode(), Rcode::NOERROR);
        assert_eq!(first.queries(), 1, "{outcome:?}");
        let zone: Vec<(SocketAddr, Outcome)> = steps_of(&path)
            .into_iter()
            .filter(|(_, zone, _)| zone == "example.com.")
            .map(|(server, _, outcome)| (server, outcome))
            .collect();
        assert_eq!(
            zone,
            vec![(first.socket, outcome), (example.socket, Outcome::Answer)]
        );
    }
}

/// The name, the type and the purpose of each step of `path`, in order.
fn purposes_of(path: &Path) -> Vec<(String, RecordType, Purpose)> {
    path.steps()
        .iter()
        .map(|step| (step.name.to_string(), step.qtype, step.purpose))
        .collect()
}

/// The lookup of the address of a server named outside its zone is a step with the purpose
/// `lookup`, between the referral that named it and the answer of the server it found, which
/// are the question's. Break: leave the walk's purpose alone in `look_up`.
#[tokio::test]
async fn the_lookup_of_a_server_address_is_a_lookup_step() {
    let root = FakeServer::serve(Box::new(|query| {
        Some(match asked(query) {
            (qname, RecordType::A) if qname == "ns.other.net" => {
                answer(query, vec![a("ns.other.net", ip(3))])
            }
            (qname, _) if qname == "ns.other.net" => reply(query, true),
            _ => referral(query, "example.com", &[("ns.other.net", None)]),
        })
    }))
    .await;
    let example = example_com().await;
    let namespace = Namespace::new(&[(ip(1), &root), (ip(3), &example)], Limits::default());
    let (walked, path) = traced(&namespace, "www.example.com").await;
    assert_eq!(walked.unwrap().reply.rcode(), Rcode::NOERROR);
    let steps = purposes_of(&path);
    assert_eq!(
        steps.first(),
        Some(&(
            "www.example.com.".to_string(),
            RecordType::A,
            Purpose::Answer
        ))
    );
    assert_eq!(
        steps.last(),
        Some(&(
            "www.example.com.".to_string(),
            RecordType::A,
            Purpose::Answer
        ))
    );
    let between = &steps[1..steps.len() - 1];
    assert!(!between.is_empty(), "{steps:?}");
    assert!(
        between
            .iter()
            .all(|(name, _, purpose)| name == "ns.other.net." && *purpose == Purpose::Lookup),
        "{steps:?}"
    );
    assert_eq!(
        path.answered().map(|step| step.socket()),
        Some(example.socket)
    );
}

/// A lookup nested in a chain question is a lookup, and the walk is asking its chain question
/// again when the lookup ends: `look_up` sets `lookup` whatever the walk asked before, and
/// puts that back. Breaks: put back `answer` in `look_up`, or set `lookup` only where the walk
/// was asking its question.
#[tokio::test]
async fn a_lookup_inside_a_chain_question_is_a_lookup() {
    let root = FakeServer::serve(Box::new(|query| {
        Some(match asked(query) {
            (qname, RecordType::A) if qname == "ns.other.net" => {
                answer(query, vec![a("ns.other.net", ip(3))])
            }
            _ => reply(query, true),
        })
    }))
    .await;
    let namespace = Namespace::new(&[(ip(1), &root)], Limits::default());
    let mut walk = Walk::new(Limits::default()).tracing(Path::new());
    walk.replace_purpose(Purpose::Chain);
    let found = namespace
        .iteration
        .look_up(
            &mut walk,
            None,
            &name("ns.other.net"),
            Instant::now() + Duration::from_secs(3),
        )
        .await
        .unwrap();
    assert_eq!(found, vec![IpAddr::V4(ip(3))]);
    assert_eq!(walk.purpose(), Purpose::Chain);
    let path = walk.take_path();
    assert!(!path.steps().is_empty());
    assert!(
        path.steps()
            .iter()
            .all(|step| step.purpose == Purpose::Lookup),
        "{:?}",
        path.steps()
    );
}

/// The chain questions of a validating walk are steps with the purpose `chain`: the keys of
/// the root and of `example`, after the referral and the answer that are the question's.
/// Break: leave the walk's purpose alone in `chain_reply`.
#[tokio::test]
async fn the_chain_questions_of_a_walk_are_chain_steps() {
    let (_root, _zone, namespace) = signed_example(true).await;
    let (walked, path) = traced(&namespace, "www.example").await;
    assert!(walked.unwrap().verdict.is_some());
    let steps = purposes_of(&path);
    let chain: Vec<_> = steps
        .iter()
        .filter(|(_, _, purpose)| *purpose == Purpose::Chain)
        .map(|(name, qtype, _)| (name.clone(), *qtype))
        .collect();
    assert_eq!(
        chain.len(),
        2,
        "the keys of the root and of the zone: {steps:?}"
    );
    assert!(
        chain.iter().all(|(_, qtype)| *qtype == RecordType::DNSKEY),
        "{steps:?}"
    );
    let answer: Vec<_> = steps
        .iter()
        .filter(|(_, _, purpose)| *purpose == Purpose::Answer)
        .map(|(name, ..)| name.as_str())
        .collect();
    assert_eq!(answer, ["www.example.", "www.example."]);
}

/// A walk whose caller's path is nearly full keeps the steps that fit, and counts the rest:
/// a path of 62 steps and a walk of three keep 64 and leave one out, the last kept step being
/// the referral of `com`. `MAX_STEPS` bounds the walk and its caller together.
#[tokio::test]
async fn a_walk_into_a_nearly_full_path_keeps_what_fits() {
    let (root, com) = root_and_com().await;
    let example = example_com().await;
    let namespace = Namespace::new(
        &[(ip(1), &root), (ip(2), &com), (ip(3), &example)],
        Limits::default(),
    );
    let mut path = Path::new();
    for _ in 0..62 {
        path.record(|| crate::path::Step {
            server: tadoru_core::Destination::Address(root.socket),
            protocol: UpstreamProtocol::Udp,
            zone: None,
            name: name("before.example"),
            qtype: RecordType::A,
            outcome: Outcome::Answer,
            queries: 1,
            elapsed: Duration::ZERO,
            purpose: Purpose::Answer,
        });
    }
    let request = Request::new(Question {
        name: name("www.example.com"),
        qtype: RecordType::A,
        qclass: Class::IN,
    });
    namespace
        .iteration
        .resolve_traced(&request, Instant::now() + Duration::from_secs(3), &mut path)
        .await
        .unwrap();
    assert_eq!(path.steps().len(), crate::path::MAX_STEPS);
    assert_eq!(path.left_out(), 1);
    assert_eq!(path.steps()[63].socket(), com.socket);
}

/// `example.com`, which holds `www` and denies everything else.
async fn example_com() -> FakeServer {
    FakeServer::serve(Box::new(|query| {
        Some(match asked(query) {
            (qname, RecordType::A) if qname == "www.example.com" => answer(
                query,
                vec![a("www.example.com", Ipv4Addr::new(203, 0, 113, 1))],
            ),
            _ => nxdomain(query, "example.com"),
        })
    }))
    .await
}

/// A walk that started before a flush answers, and stores nothing it learned after the flush:
/// the referral the root sent after the count moved is not kept. A walk that starts after the
/// flush stores as usual.
#[tokio::test]
async fn a_walk_in_flight_stores_nothing_after_a_flush() {
    let flushes = Arc::new(tadoru_core::Flushes::default());
    let once = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let (moving, first) = (Arc::clone(&flushes), Arc::clone(&once));
    let root = FakeServer::serve(Box::new(move |query| {
        // The flush lands while the root answers the first walk.
        if !first.swap(true, Ordering::SeqCst) {
            drop(moving.begin());
        }
        Some(referral(
            query,
            "example.com",
            &[("ns1.example.com", Some(ip(3)))],
        ))
    }))
    .await;
    let example = example_com().await;
    let mut namespace = Namespace::new(&[(ip(1), &root), (ip(3), &example)], Limits::default());
    namespace.iteration = namespace.iteration.clone().with_flushes(flushes);

    let reply = namespace
        .resolve("www.example.com", RecordType::A)
        .await
        .unwrap();
    assert_eq!(reply.rcode(), Rcode::NOERROR, "the walk still answers");
    let cut = name("example.com");
    assert!(
        !namespace.iteration.delegations().is_cut(&cut),
        "a referral from after the flush was kept"
    );

    namespace
        .resolve("www.example.com", RecordType::A)
        .await
        .unwrap();
    assert!(namespace.iteration.delegations().is_cut(&cut));
}

/// Three cuts deep in two referrals and one answer, and a second name in the same zone in one
/// query, because the store knows the delegations now.
#[tokio::test]
async fn a_name_three_cuts_deep_resolves_and_the_next_one_skips_the_top() {
    let (root, com) = root_and_com().await;
    let example = example_com().await;
    let namespace = Namespace::new(
        &[(ip(1), &root), (ip(2), &com), (ip(3), &example)],
        Limits::default(),
    );

    let reply = namespace
        .resolve("www.example.com", RecordType::A)
        .await
        .unwrap();
    assert_eq!(reply.rcode(), Rcode::NOERROR);
    assert_eq!(
        reply.answers,
        vec![a("www.example.com", Ipv4Addr::new(203, 0, 113, 1))]
    );
    assert_eq!(
        (root.queries(), com.queries(), example.queries()),
        (1, 1, 1)
    );

    let reply = namespace
        .resolve("nothing.example.com", RecordType::A)
        .await
        .unwrap();
    assert_eq!(reply.rcode(), Rcode::NXDOMAIN);
    assert_eq!(
        reply.authorities,
        vec![soa("example.com")],
        "the SOA says how long"
    );
    assert_eq!(
        (root.queries(), com.queries(), example.queries()),
        (1, 1, 2),
        "the second name asks example.com alone"
    );
}

/// An alias to another zone restarts the walk at the target, and the alias stays in the
/// answer ahead of the records it led to.
#[tokio::test]
async fn an_alias_restarts_the_walk_and_stays_in_the_answer() {
    let root = FakeServer::serve(Box::new(|query| {
        let (qname, _) = asked(query);
        Some(match qname.ends_with("example.net") {
            true => referral(query, "example.net", &[("ns.example.net", Some(ip(4)))]),
            false => referral(query, "example.com", &[("ns.example.com", Some(ip(3)))]),
        })
    }))
    .await;
    let com = FakeServer::serve(Box::new(|query| {
        Some(answer(
            query,
            vec![cname("www.example.com", "cdn.example.net")],
        ))
    }))
    .await;
    let net = FakeServer::serve(Box::new(|query| {
        Some(answer(
            query,
            vec![a("cdn.example.net", Ipv4Addr::new(203, 0, 113, 9))],
        ))
    }))
    .await;
    let namespace = Namespace::new(
        &[(ip(1), &root), (ip(3), &com), (ip(4), &net)],
        Limits::default(),
    );

    let reply = namespace
        .resolve("www.example.com", RecordType::A)
        .await
        .unwrap();

    assert_eq!(
        reply.answers,
        vec![
            cname("www.example.com", "cdn.example.net"),
            a("cdn.example.net", Ipv4Addr::new(203, 0, 113, 9)),
        ]
    );
}

/// An answer joined from two replies takes the time of the earlier one. Each zone waits before
/// it answers. A walk that took the time of the referral, of the later reply, or of its end
/// fails.
#[tokio::test]
async fn a_joined_answer_takes_the_time_of_its_earliest_reply() {
    const WAIT: Duration = Duration::from_millis(50);
    let root = FakeServer::serve(Box::new(|query| {
        let (qname, _) = asked(query);
        Some(match qname.ends_with("example.net") {
            true => referral(query, "example.net", &[("ns.example.net", Some(ip(4)))]),
            false => referral(query, "example.com", &[("ns.example.com", Some(ip(3)))]),
        })
    }))
    .await;
    let com = FakeServer::serve(Box::new(|query| {
        std::thread::sleep(WAIT);
        Some(answer(
            query,
            vec![cname("www.example.com", "cdn.example.net")],
        ))
    }))
    .await;
    let net = FakeServer::serve(Box::new(|query| {
        std::thread::sleep(WAIT);
        Some(answer(
            query,
            vec![a("cdn.example.net", Ipv4Addr::new(203, 0, 113, 9))],
        ))
    }))
    .await;
    let namespace = Namespace::new(
        &[(ip(1), &root), (ip(3), &com), (ip(4), &net)],
        Limits::default(),
    );

    let before = std::time::Instant::now();
    let walked = walked(&namespace, "www.example.com").await;
    let ended = std::time::Instant::now();

    assert_eq!(walked.reply.answers.len(), 2);
    let arrived = walked.arrived.expect("two replies gave records");
    assert!(
        arrived.duration_since(before) >= WAIT,
        "the referral arrived before the alias"
    );
    assert!(
        ended.duration_since(arrived) >= WAIT,
        "the alias arrived before the second zone waited"
    );
}

/// The reply that gives the address of a server with no glue arrives first, and the answer
/// does not hold it, so it does not set the time. Found by review.
#[tokio::test]
async fn the_address_of_a_server_does_not_set_the_time() {
    const WAIT: Duration = Duration::from_millis(50);
    let root = FakeServer::serve(Box::new(|query| {
        let (qname, _) = asked(query);
        Some(match qname.ends_with("provider.net") {
            true => referral(query, "provider.net", &[("ns.provider.net", Some(ip(5)))]),
            false => referral(query, "example.com", &[("ns.provider.net", None)]),
        })
    }))
    .await;
    let provider = FakeServer::serve(Box::new(|query| {
        Some(match asked(query) {
            (qname, RecordType::A) if qname == "ns.provider.net" => {
                answer(query, vec![a("ns.provider.net", ip(3))])
            }
            _ => nxdomain(query, "provider.net"),
        })
    }))
    .await;
    let example = FakeServer::serve(Box::new(|query| {
        std::thread::sleep(WAIT);
        Some(answer(
            query,
            vec![a("www.example.com", Ipv4Addr::new(203, 0, 113, 1))],
        ))
    }))
    .await;
    let namespace = Namespace::new(
        &[(ip(1), &root), (ip(5), &provider), (ip(3), &example)],
        Limits::default(),
    );

    let before = std::time::Instant::now();
    let walked = walked(&namespace, "www.example.com").await;

    assert_eq!(provider.queries(), 1, "the walk looked the server up");
    let arrived = walked.arrived.expect("the zone gave the record");
    assert!(
        arrived.duration_since(before) >= WAIT,
        "the address of the server arrived before the answer"
    );
}

/// Two aliases that point at each other across two zones end as a loop rather than at the
/// alias bound.
#[tokio::test]
async fn an_alias_loop_across_zones_ends() {
    let root = FakeServer::serve(Box::new(|query| {
        let (qname, _) = asked(query);
        Some(match qname.ends_with("example.net") {
            true => referral(query, "example.net", &[("ns.example.net", Some(ip(4)))]),
            false => referral(query, "example.com", &[("ns.example.com", Some(ip(3)))]),
        })
    }))
    .await;
    let com = FakeServer::serve(Box::new(|query| {
        Some(answer(
            query,
            vec![cname("www.example.com", "www.example.net")],
        ))
    }))
    .await;
    let net = FakeServer::serve(Box::new(|query| {
        Some(answer(
            query,
            vec![cname("www.example.net", "www.example.com")],
        ))
    }))
    .await;
    let namespace = Namespace::new(
        &[(ip(1), &root), (ip(3), &com), (ip(4), &net)],
        Limits::default(),
    );

    let error = namespace
        .resolve("www.example.com", RecordType::A)
        .await
        .unwrap_err();

    assert!(matches!(error, IterationError::AliasLoop), "{error:?}");
    assert!(
        error.is_network(),
        "a loop is the namespace's fault, and it is cached"
    );
}

/// A name server named outside its zone is resolved on its own, and the walk counts those
/// queries too.
#[tokio::test]
async fn a_name_server_with_no_glue_is_resolved_separately() {
    let root = FakeServer::serve(Box::new(|query| {
        let (qname, _) = asked(query);
        Some(match qname.ends_with("provider.net") {
            true => referral(query, "provider.net", &[("ns.provider.net", Some(ip(5)))]),
            false => referral(query, "example.com", &[("ns.provider.net", None)]),
        })
    }))
    .await;
    let provider = FakeServer::serve(Box::new(|query| {
        Some(match asked(query) {
            (qname, RecordType::A) if qname == "ns.provider.net" => {
                answer(query, vec![a("ns.provider.net", ip(3))])
            }
            _ => nxdomain(query, "provider.net"),
        })
    }))
    .await;
    let example = example_com().await;
    let namespace = Namespace::new(
        &[(ip(1), &root), (ip(5), &provider), (ip(3), &example)],
        Limits::default(),
    );

    let reply = namespace
        .resolve("www.example.com", RecordType::A)
        .await
        .unwrap();

    assert_eq!(
        reply.answers,
        vec![a("www.example.com", Ipv4Addr::new(203, 0, 113, 1))]
    );
    assert_eq!(
        (root.queries(), provider.queries(), example.queries()),
        (2, 1, 1),
        "one referral for the name, one for the server's zone, and the server's address"
    );

    // The address is kept with the delegation, so the next name in the zone needs no lookup.
    namespace
        .resolve("mail.example.com", RecordType::A)
        .await
        .unwrap();
    assert_eq!(
        (root.queries(), provider.queries(), example.queries()),
        (2, 1, 2),
        "the second name went to the server at once"
    );
}

/// A name server whose name is an alias is dropped, and the alias that nested lookup met stays
/// out of the client's answer.
#[tokio::test]
async fn a_nested_lookups_aliases_stay_out_of_the_answer() {
    let root = FakeServer::serve(Box::new(|query| {
        let (qname, _) = asked(query);
        Some(match qname.ends_with("provider.net") {
            true => referral(query, "provider.net", &[("ns.provider.net", Some(ip(5)))]),
            false => referral(
                query,
                "example.com",
                &[("alias.provider.net", None), ("ns2.provider.net", None)],
            ),
        })
    }))
    .await;
    let provider = FakeServer::serve(Box::new(|query| {
        Some(match asked(query) {
            (qname, _) if qname == "alias.provider.net" => answer(
                query,
                vec![cname("alias.provider.net", "host.provider.net")],
            ),
            (qname, RecordType::A) if qname == "ns2.provider.net" => {
                answer(query, vec![a("ns2.provider.net", ip(3))])
            }
            _ => nxdomain(query, "provider.net"),
        })
    }))
    .await;
    let example = example_com().await;
    let namespace = Namespace::new(
        &[(ip(1), &root), (ip(5), &provider), (ip(3), &example)],
        Limits::default(),
    );

    let reply = namespace
        .resolve("www.example.com", RecordType::A)
        .await
        .unwrap();

    assert_eq!(
        reply.answers,
        vec![a("www.example.com", Ipv4Addr::new(203, 0, 113, 1))],
        "the alias of the name server is nobody's answer"
    );
    assert_eq!(provider.queries(), 2, "one lookup per server");
}

/// Two zones whose servers are named inside each other end, because the second lookup of a
/// name already being resolved is skipped.
#[tokio::test]
async fn a_name_server_cycle_between_two_zones_ends() {
    let root = FakeServer::serve(Box::new(|query| {
        let (qname, _) = asked(query);
        Some(match qname.ends_with("example.org") {
            true => referral(query, "example.org", &[("ns.example.com", None)]),
            false => referral(query, "example.com", &[("ns.example.org", None)]),
        })
    }))
    .await;
    let namespace = Namespace::new(&[(ip(1), &root)], Limits::default());

    let error = namespace
        .resolve("www.example.com", RecordType::A)
        .await
        .unwrap_err();

    assert!(error.is_network(), "{error:?}");
    assert!(
        root.queries() <= 4,
        "the root was asked {} times",
        root.queries()
    );
}

/// A query the bound withheld after a reply says the server is up, and one withheld before
/// anything left says nothing, in the loop and in the loser of a hedge alike. The hedge read
/// every error it did not name as a useless reply, so a server never asked counted as heard.
/// Found by review.
#[test]
fn a_bounded_exchange_says_a_reply_came_only_where_one_did() {
    let address = SocketAddr::from((ip(3), 53));
    let bounded = |replied, queries| Exchange {
        queries,
        replied,
        lost_large: false,
        used: crate::allowance::Used::default(),
        reply: Err(UpstreamError::Bounded {
            address: tadoru_core::Destination::Address(address),
            replied,
            ceiling: Ceiling::Address,
        }),
    };
    assert!(replied(&bounded(true, 1)), "a truncated datagram came");
    assert!(!replied(&bounded(false, 0)), "nothing left");
    assert!(matches!(
        told(
            &UpstreamError::Bounded {
                address: tadoru_core::Destination::Address(address),
                replied: true,
                ceiling: Ceiling::Address,
            },
            false
        ),
        Told::UselessReply
    ));
    assert!(matches!(
        told(
            &UpstreamError::Bounded {
                address: tadoru_core::Destination::Address(address),
                replied: false,
                ceiling: Ceiling::Address,
            },
            false
        ),
        Told::Nothing
    ));
}

/// A server that answers with one query is asked with one to four queries left of the bound.
/// The walk to `www.example.com` sends three, so a bound of three to six leaves one to four
/// for the answer. A reserve of five before each exchange, the first version, refused all of
/// them. Found by review.
#[tokio::test]
async fn an_answer_of_one_query_needs_one_query_left() {
    for queries in 3..=6 {
        let (root, com) = root_and_com().await;
        let example = example_com().await;
        let namespace = Namespace::new(
            &[(ip(1), &root), (ip(2), &com), (ip(3), &example)],
            Limits {
                queries,
                ..Limits::default()
            },
        );
        let reply = namespace
            .resolve("www.example.com", RecordType::A)
            .await
            .unwrap_or_else(|error| panic!("a bound of {queries}: {error:?}"));
        assert_eq!(reply.rcode(), Rcode::NOERROR, "a bound of {queries}");
        assert_eq!(
            root.queries() + com.queries() + example.queries(),
            3,
            "a bound of {queries}"
        );
    }
}

/// A walk that starts with 60 of its 64 spent sends four more and no fifth, whatever the
/// servers make each exchange want. Each server of the zone truncates every datagram and
/// refuses the OPT record over the stream, so one exchange wants four. The first server
/// takes the four, and the second is not asked.
#[tokio::test]
async fn a_walk_near_its_bound_never_passes_it() {
    use crate::scripted::{Act, Over, Scripted};
    let hostile = || {
        Scripted::serve(Box::new(|over, _, _| match over {
            Over::Udp => Act::Truncate,
            Over::Tcp => Act::Code(Rcode::FORMERR),
        }))
    };
    let (first, second) = (hostile().await, hostile().await);
    let root = FakeServer::serve(Box::new(|query| {
        Some(referral(
            query,
            "example",
            &[("ns1.example", Some(ip(2))), ("ns2.example", Some(ip(3)))],
        ))
    }))
    .await;
    let mut namespace = Namespace::new(&[(ip(1), &root)], Limits::default());
    namespace.iteration.routes.extend([
        (IpAddr::V4(ip(2)), first.address),
        (IpAddr::V4(ip(3)), second.address),
    ]);
    let mut walk = Walk::new(Limits::default());
    walk.spend(59);
    let request = Request::new(Question {
        name: name("www.example"),
        qtype: RecordType::A,
        qclass: Class::IN,
    });
    let failed = namespace
        .iteration
        .walk(
            &mut walk,
            &request,
            Instant::now() + Duration::from_secs(3),
            None,
        )
        .await;
    assert!(
        matches!(failed, Err(IterationError::Spent(Bound::Queries))),
        "{:?}",
        failed.err()
    );
    assert_eq!(walk.spent().queries, 64);
    let (one, two) = (first.counts(), second.counts());
    assert_eq!(
        one.0 + one.1 + two.0 + two.1,
        4,
        "the root's one, and four for the zone"
    );
}

/// A chain of referrals longer than the bound ends at the bound, with a failure that this
/// server caused and does not cache.
#[tokio::test]
async fn a_walk_past_the_query_bound_ends_there() {
    // Every server refers one label deeper toward the name asked, so the walk never ends on
    // its own. The servers share one count, which is how deep the walk is.
    let depth = Arc::new(AtomicUsize::new(0));
    let mut servers = Vec::new();
    for _ in 0..10 {
        let depth = Arc::clone(&depth);
        servers.push(
            FakeServer::serve(Box::new(move |query| {
                let (qname, _) = asked(query);
                let labels: Vec<&str> = qname.trim_end_matches('.').split('.').collect();
                let depth = depth.fetch_add(1, Ordering::SeqCst) + 1;
                let apex = labels[labels.len().saturating_sub(depth)..].join(".");
                let glue = ip(u8::try_from(depth + 1).unwrap());
                Some(referral(
                    query,
                    &apex,
                    &[(&format!("ns.{apex}"), Some(glue))],
                ))
            }))
            .await,
        );
    }
    let routes: Vec<(Ipv4Addr, &FakeServer)> = servers
        .iter()
        .enumerate()
        .map(|(index, server)| (ip(u8::try_from(index + 1).unwrap()), server))
        .collect();
    let namespace = Namespace::new(
        &routes,
        Limits {
            queries: 8,
            ..Limits::default()
        },
    );

    let error = namespace
        .resolve("a.b.c.d.e.f.g.h.example", RecordType::A)
        .await
        .unwrap_err();

    assert!(
        matches!(error, IterationError::Spent(Bound::Queries)),
        "{error:?}"
    );
    assert!(
        !error.is_network(),
        "a spent budget is this server's, and is not cached"
    );
    assert_eq!(
        depth.load(Ordering::SeqCst),
        8,
        "every query of the 8 goes out, and the ninth does not"
    );
}

/// A dead name server costs one timeout, and the next server in the set answers.
#[tokio::test]
async fn a_dead_name_server_costs_one_timeout() {
    let root = FakeServer::serve(Box::new(|query| {
        Some(referral(
            query,
            "example.com",
            &[
                ("ns1.example.com", Some(ip(6))),
                ("ns2.example.com", Some(ip(3))),
            ],
        ))
    }))
    .await;
    let dead = FakeServer::serve(Box::new(|_| None)).await;
    let example = example_com().await;
    let namespace = Namespace::new(
        &[(ip(1), &root), (ip(6), &dead), (ip(3), &example)],
        Limits::default(),
    );

    let started = std::time::Instant::now();
    let reply = namespace
        .resolve("www.example.com", RecordType::A)
        .await
        .unwrap();

    assert_eq!(reply.rcode(), Rcode::NOERROR);
    assert_eq!(dead.queries(), 1);
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "{:?}",
        started.elapsed()
    );
}

/// A zone whose every server is dead fails inside the deadline, and the failure is the
/// network's.
#[tokio::test]
async fn a_zone_with_every_server_dead_fails_inside_the_deadline() {
    let root = FakeServer::serve(Box::new(|query| {
        Some(referral(
            query,
            "example.com",
            &[
                ("ns1.example.com", Some(ip(6))),
                ("ns2.example.com", Some(ip(7))),
            ],
        ))
    }))
    .await;
    let dead = FakeServer::serve(Box::new(|_| None)).await;
    let also_dead = FakeServer::serve(Box::new(|_| None)).await;
    let namespace = Namespace::new(
        &[(ip(1), &root), (ip(6), &dead), (ip(7), &also_dead)],
        Limits::default(),
    );

    let error = namespace
        .resolve("www.example.com", RecordType::A)
        .await
        .unwrap_err();

    assert!(error.is_network(), "{error:?}");
}

/// A zone whose servers all send what the rules refuse stops being asked at the bound.
#[tokio::test]
async fn refused_replies_stop_at_their_bound() {
    let servers: Vec<(String, Option<Ipv4Addr>)> = (0..6)
        .map(|index| (format!("ns{index}.example.com"), Some(ip(10 + index))))
        .collect();
    let root = FakeServer::serve(Box::new(move |query| {
        let servers: Vec<(&str, Option<Ipv4Addr>)> = servers
            .iter()
            .map(|(server, glue)| (server.as_str(), *glue))
            .collect();
        Some(referral(query, "example.com", &servers))
    }))
    .await;
    let mut failing = Vec::new();
    for _ in 0..6 {
        failing.push(
            FakeServer::serve(Box::new(|query| {
                let mut failed = reply(query, false);
                failed.set_rcode(Rcode::SERVFAIL);
                Some(failed)
            }))
            .await,
        );
    }
    let mut routes = vec![(ip(1), &root)];
    routes.extend(
        (0u8..)
            .zip(&failing)
            .map(|(index, server)| (ip(10 + index), server)),
    );
    let namespace = Namespace::new(
        &routes,
        Limits {
            refused: 3,
            ..Limits::default()
        },
    );

    let error = namespace
        .resolve("www.example.com", RecordType::A)
        .await
        .unwrap_err();

    assert!(
        matches!(error, IterationError::Spent(Bound::Refused)),
        "{error:?}"
    );
    let asked: usize = failing.iter().map(FakeServer::queries).sum();
    assert_eq!(asked, 3, "three servers, and the third reply ended it");
}

/// A referral naming more servers than the store takes is refused rather than stored. One
/// past the count is enough, and two hundred do not fit in a datagram.
#[tokio::test]
async fn a_referral_naming_too_many_servers_is_refused() {
    let servers: Vec<String> = (0..=Delegations::MAX_SERVERS)
        .map(|index| format!("ns{index}.example.net"))
        .collect();
    let root = FakeServer::serve(Box::new(move |query| {
        let servers: Vec<(&str, Option<Ipv4Addr>)> = servers
            .iter()
            .map(|server| (server.as_str(), None))
            .collect();
        Some(referral(query, "example.com", &servers))
    }))
    .await;
    let namespace = Namespace::new(&[(ip(1), &root)], Limits::default());

    let error = namespace
        .resolve("www.example.com", RecordType::A)
        .await
        .unwrap_err();

    assert!(error.is_network(), "{error:?}");
    assert_eq!(namespace.iteration.delegations().len(), 1, "the root alone");
}

/// Expired glue sends the walk back to the parent, which refers again with fresh glue.
#[tokio::test]
async fn expired_glue_sends_the_walk_back_to_the_parent() {
    let root = FakeServer::serve(Box::new(|query| {
        let mut message = reply(query, false);
        message
            .authorities
            .push(ns("example.com", "ns1.example.com"));
        message.additionals.push(Record::new(
            name("ns1.example.com"),
            Class::IN,
            ttl(1),
            RData::A(ip(3)),
        ));
        Some(message)
    }))
    .await;
    let example = example_com().await;
    let namespace = Namespace::new(&[(ip(1), &root), (ip(3), &example)], Limits::default());

    namespace
        .resolve("www.example.com", RecordType::A)
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(1100)).await;
    let reply = namespace
        .resolve("www.example.com", RecordType::A)
        .await
        .unwrap();

    assert_eq!(reply.rcode(), Rcode::NOERROR);
    assert_eq!(root.queries(), 2, "the parent was asked again");
}

/// The zone's own NS set outranks the parent's referral, so after the walk asks the zone for
/// its servers, the next name in the zone goes to the server the zone named.
#[tokio::test]
async fn the_zones_own_servers_outrank_the_parents_referral() {
    let root = FakeServer::serve(Box::new(|query| {
        Some(referral(
            query,
            "example.com",
            &[("ns1.example.com", Some(ip(3)))],
        ))
    }))
    .await;
    let zone = |query: &Message<'_>| {
        Some(match asked(query) {
            (qname, RecordType::NS) if qname == "example.com" => {
                let mut message = answer(query, vec![ns("example.com", "ns2.example.com")]);
                message.additionals.push(a("ns2.example.com", ip(8)));
                message
            }
            (qname, RecordType::A) if qname == "www.example.com" => answer(
                query,
                vec![a("www.example.com", Ipv4Addr::new(203, 0, 113, 1))],
            ),
            _ => nxdomain(query, "example.com"),
        })
    };
    let first = FakeServer::serve(Box::new(zone)).await;
    let second = FakeServer::serve(Box::new(zone)).await;
    let namespace = Namespace::new(
        &[(ip(1), &root), (ip(3), &first), (ip(8), &second)],
        Limits::default(),
    );

    namespace
        .resolve("example.com", RecordType::NS)
        .await
        .unwrap();
    namespace
        .resolve("www.example.com", RecordType::A)
        .await
        .unwrap();

    assert_eq!(
        first.queries(),
        1,
        "the parent's server answered the NS question"
    );
    assert_eq!(
        second.queries(),
        1,
        "the zone's own server answered the next name"
    );
    let held = namespace
        .iteration
        .delegations()
        .closest(
            &name("www.example.com"),
            RecordType::A,
            std::time::Instant::now(),
        )
        .unwrap();
    assert_eq!(held.servers().source(), Source::Answer);
}

/// A DS question for a zone is the parent's to answer, so a referral to the zone itself is
/// refused and the child is never asked.
#[tokio::test]
async fn a_ds_question_is_never_referred_to_its_own_zone() {
    let root = FakeServer::serve(Box::new(|query| {
        Some(referral(query, "com", &[("ns.com", Some(ip(2)))]))
    }))
    .await;
    let com = FakeServer::serve(Box::new(|query| {
        Some(referral(
            query,
            "example.com",
            &[("ns1.example.com", Some(ip(3)))],
        ))
    }))
    .await;
    let example = example_com().await;
    let namespace = Namespace::new(
        &[(ip(1), &root), (ip(2), &com), (ip(3), &example)],
        Limits::default(),
    );

    let error = namespace
        .resolve("example.com", RecordType::DS)
        .await
        .unwrap_err();

    assert!(error.is_network(), "{error:?}");
    assert_eq!(
        example.queries(),
        0,
        "the child holds no DS records of its own"
    );
}

/// A referral whose glue has a time to live of zero is used for this resolution and stored
/// for none.
#[tokio::test]
async fn a_referral_that_lives_for_no_time_is_used_and_not_stored() {
    let root = FakeServer::serve(Box::new(|query| {
        let mut message = reply(query, false);
        message
            .authorities
            .push(ns("example.com", "ns1.example.com"));
        message.additionals.push(Record::new(
            name("ns1.example.com"),
            Class::IN,
            Ttl::ZERO,
            RData::A(ip(3)),
        ));
        Some(message)
    }))
    .await;
    let example = example_com().await;
    let namespace = Namespace::new(&[(ip(1), &root), (ip(3), &example)], Limits::default());

    let reply = namespace
        .resolve("www.example.com", RecordType::A)
        .await
        .unwrap();

    assert_eq!(reply.rcode(), Rcode::NOERROR);
    assert_eq!(namespace.iteration.delegations().len(), 1, "the root alone");
}

/// A zone that names a loopback address as its server's is never asked there.
#[tokio::test]
async fn a_loopback_name_server_is_never_asked() {
    let root = FakeServer::serve(Box::new(|query| {
        Some(referral(
            query,
            "example.com",
            &[("ns1.example.com", Some(Ipv4Addr::LOCALHOST))],
        ))
    }))
    .await;
    let local = example_com().await;
    let namespace = Namespace::new(
        &[(ip(1), &root), (Ipv4Addr::LOCALHOST, &local)],
        Limits::default(),
    );

    let error = namespace
        .resolve("www.example.com", RecordType::A)
        .await
        .unwrap_err();

    assert!(error.is_network(), "{error:?}");
    assert_eq!(local.queries(), 0);
}

/// A name server whose name does not exist has no AAAA record either, so the walk asks one
/// question for it rather than two.
#[tokio::test]
async fn a_name_server_that_does_not_exist_costs_one_lookup_question() {
    let root = FakeServer::serve(Box::new(|query| {
        let (qname, _) = asked(query);
        Some(match qname.ends_with("provider.net") {
            true => referral(query, "provider.net", &[("ns.provider.net", Some(ip(5)))]),
            false => referral(
                query,
                "example.com",
                &[
                    ("gone.provider.net", None),
                    ("ns1.example.com", Some(ip(3))),
                ],
            ),
        })
    }))
    .await;
    let provider = FakeServer::serve(Box::new(|query| Some(nxdomain(query, "provider.net")))).await;
    let silent = FakeServer::serve(Box::new(|query| {
        let mut refused = reply(query, false);
        refused.set_rcode(Rcode::REFUSED);
        Some(refused)
    }))
    .await;
    let namespace = Namespace::new(
        &[(ip(1), &root), (ip(5), &provider), (ip(3), &silent)],
        Limits::default(),
    );

    let _ = namespace.resolve("www.example.com", RecordType::A).await;

    assert_eq!(
        provider.queries(),
        1,
        "no AAAA question for a name that does not exist"
    );
}

/// A bound spent inside a nested lookup ends the whole resolution. The outer walk does not
/// read it as one server it cannot use and go on to the next. Found by review.
#[tokio::test]
async fn a_bound_spent_in_a_nested_lookup_ends_the_resolution() {
    let root = FakeServer::serve(Box::new(|query| {
        let (qname, _) = asked(query);
        Some(match qname.ends_with("provider.net") {
            true => referral(query, "provider.net", &[("ns.provider.net", Some(ip(5)))]),
            false => referral(
                query,
                "example.com",
                &[
                    ("ns1.example.com", Some(ip(3))),
                    ("ns.provider.net", None),
                    ("ns.other.net", None),
                ],
            ),
        })
    }))
    .await;
    let failing = |rcode: Rcode| {
        move |query: &Message<'_>| {
            let mut failed = reply(query, false);
            failed.set_rcode(rcode);
            Some(failed)
        }
    };
    let first = FakeServer::serve(Box::new(failing(Rcode::REFUSED))).await;
    let provider = FakeServer::serve(Box::new(failing(Rcode::SERVFAIL))).await;
    let namespace = Namespace::new(
        &[(ip(1), &root), (ip(3), &first), (ip(5), &provider)],
        Limits {
            refused: 2,
            ..Limits::default()
        },
    );

    let error = namespace
        .resolve("www.example.com", RecordType::A)
        .await
        .unwrap_err();

    // ns1 refuses once, and the lookup for ns.provider.net meets the second refusal. The
    // lookup for ns.other.net would ask the root again.
    assert!(
        matches!(error, IterationError::Spent(Bound::Refused)),
        "{error:?}"
    );
    assert_eq!(root.queries(), 2, "nothing was asked after the bound");
}

/// A zone that answers with a bare DNAME sends the walk to the rewritten name, and the client's
/// answer holds the DNAME, the CNAME it implies, and the address at the end.
#[tokio::test]
async fn a_dname_rewrites_the_walk_and_stays_in_the_answer() {
    let root = FakeServer::serve(Box::new(|query| {
        let (qname, _) = asked(query);
        Some(match qname.ends_with("example.net") {
            true => referral(query, "example.net", &[("ns.example.net", Some(ip(4)))]),
            false => referral(query, "example.com", &[("ns.example.com", Some(ip(3)))]),
        })
    }))
    .await;
    let com = FakeServer::serve(Box::new(|query| {
        Some(answer(query, vec![dname("example.com", "example.net")]))
    }))
    .await;
    let net = FakeServer::serve(Box::new(|query| {
        Some(answer(
            query,
            vec![a("www.example.net", Ipv4Addr::new(203, 0, 113, 7))],
        ))
    }))
    .await;
    let namespace = Namespace::new(
        &[(ip(1), &root), (ip(3), &com), (ip(4), &net)],
        Limits::default(),
    );

    let reply = namespace
        .resolve("www.example.com", RecordType::A)
        .await
        .unwrap();

    assert_eq!(
        reply.answers,
        vec![
            dname("example.com", "example.net"),
            cname("www.example.com", "www.example.net"),
            a("www.example.net", Ipv4Addr::new(203, 0, 113, 7)),
        ]
    );
}

/// A DNAME that makes the name too long is YXDOMAIN, with the DNAME in the answer.
#[tokio::test]
async fn a_dname_past_255_octets_answers_yxdomain() {
    let label = "a".repeat(63);
    let target = format!("{label}.example.net");
    let root = FakeServer::serve(Box::new(|query| {
        Some(referral(
            query,
            "example.com",
            &[("ns.example.com", Some(ip(3)))],
        ))
    }))
    .await;
    let owned = target.clone();
    let com = FakeServer::serve(Box::new(move |query| {
        let mut message = answer(query, vec![dname("example.com", &owned)]);
        message.set_rcode(Rcode::YXDOMAIN);
        Some(message)
    }))
    .await;
    let namespace = Namespace::new(&[(ip(1), &root), (ip(3), &com)], Limits::default());

    let long = format!("{label}.{label}.{label}.example.com");
    let reply = namespace.resolve(&long, RecordType::A).await.unwrap();

    assert_eq!(reply.rcode(), Rcode::YXDOMAIN);
    assert_eq!(reply.answers, vec![dname("example.com", &target)]);
}

/// A zone whose every server failed is remembered, so a second name in it fails at once and
/// sends nothing.
#[tokio::test]
async fn a_zone_known_to_fail_costs_no_query_for_the_next_name() {
    let root = FakeServer::serve(Box::new(|query| {
        Some(referral(
            query,
            "example.com",
            &[("ns1.example.com", Some(ip(6)))],
        ))
    }))
    .await;
    let dead = FakeServer::serve(Box::new(|_| None)).await;
    let namespace = Namespace::new(&[(ip(1), &root), (ip(6), &dead)], Limits::default());

    let first = namespace.resolve("www.example.com", RecordType::A).await;
    let started = std::time::Instant::now();
    let second = namespace.resolve("mail.example.com", RecordType::A).await;

    assert!(first.unwrap_err().is_network());
    let error = second.unwrap_err();
    assert!(
        matches!(&error, IterationError::Unresolvable { zone } if *zone == name("example.com")),
        "{error:?}"
    );
    assert_eq!(dead.queries(), 1, "the second name sent nothing");
    assert!(started.elapsed() < Duration::from_millis(100));
}

/// A zone whose servers replied with nothing useful for one name still serves the next. Only
/// silence marks a zone as failing.
#[tokio::test]
async fn a_zone_that_fails_one_name_still_serves_the_next() {
    let root = FakeServer::serve(Box::new(|query| {
        Some(referral(
            query,
            "example.com",
            &[("ns1.example.com", Some(ip(3)))],
        ))
    }))
    .await;
    let example = FakeServer::serve(Box::new(|query| {
        Some(match asked(query) {
            (qname, _) if qname == "broken.example.com" => {
                let mut failed = reply(query, false);
                failed.set_rcode(Rcode::SERVFAIL);
                failed
            }
            _ => answer(
                query,
                vec![a("www.example.com", Ipv4Addr::new(203, 0, 113, 1))],
            ),
        })
    }))
    .await;
    let namespace = Namespace::new(&[(ip(1), &root), (ip(3), &example)], Limits::default());

    let broken = namespace.resolve("broken.example.com", RecordType::A).await;
    let fine = namespace.resolve("www.example.com", RecordType::A).await;

    assert!(broken.unwrap_err().is_network());
    assert_eq!(fine.unwrap().rcode(), Rcode::NOERROR);
}

/// A walk whose own deadline cut the wait short failed for its own reason. It is not the
/// network's failure, and the zone is not marked. Found by review.
#[tokio::test]
async fn a_deadline_that_cuts_the_wait_marks_nothing() {
    let root = FakeServer::serve(Box::new(|query| {
        Some(referral(
            query,
            "example.com",
            &[("ns1.example.com", Some(ip(6)))],
        ))
    }))
    .await;
    let dead = FakeServer::serve(Box::new(|_| None)).await;
    let namespace = Namespace::new(&[(ip(1), &root), (ip(6), &dead)], Limits::default());

    let error = namespace
        .resolve_within("www.example.com", RecordType::A, Duration::from_millis(150))
        .await
        .unwrap_err();

    assert!(matches!(error, IterationError::DeadlineSpent), "{error:?}");
    assert!(
        !namespace
            .iteration
            .delegations()
            .failing(&name("example.com"), std::time::Instant::now())
    );
}

/// A zone with one silent server and one this resolution could not ask is not known to be down.
#[tokio::test]
async fn a_zone_with_a_server_nobody_asked_is_not_marked() {
    let root = FakeServer::serve(Box::new(|query| {
        let (qname, _) = asked(query);
        Some(match qname.ends_with("provider.net") {
            true => nxdomain(query, "."),
            false => referral(
                query,
                "example.com",
                &[
                    ("ns1.example.com", Some(ip(6))),
                    ("gone.provider.net", None),
                ],
            ),
        })
    }))
    .await;
    let dead = FakeServer::serve(Box::new(|_| None)).await;
    let namespace = Namespace::new(&[(ip(1), &root), (ip(6), &dead)], Limits::default());

    let error = namespace
        .resolve("www.example.com", RecordType::A)
        .await
        .unwrap_err();

    assert!(error.is_network(), "{error:?}");
    assert!(
        !namespace
            .iteration
            .delegations()
            .failing(&name("example.com"), std::time::Instant::now())
    );
}

mod priming {
    use super::*;
    use crate::priming::PrimingError;

    /// A priming response naming `servers`, each with the address given where it has one.
    fn primed_reply(query: &Message<'_>, servers: &[(&str, Option<Ipv4Addr>)]) -> Message<'static> {
        let mut message = reply(query, true);
        for (server, address) in servers {
            message.answers.push(ns(".", server));
            if let Some(address) = address {
                message.additionals.push(a(server, *address));
            }
        }
        message
    }

    /// How many of each question a fake root was asked.
    #[derive(Default)]
    struct Asked {
        priming: AtomicUsize,
        direct: AtomicUsize,
    }

    /// A root at `ip(1)` that primes with `servers`, answers a direct question for a server's
    /// address with `direct`, and refers everything else to `example.com` at `ip(3)`.
    async fn root(
        servers: &'static [(&'static str, Option<Ipv4Addr>)],
        direct: fn(&Message<'_>, &str) -> Message<'static>,
    ) -> (FakeServer, Arc<Asked>) {
        slow_root(servers, direct, Duration::ZERO).await
    }

    /// The same, taking `delay` over each priming answer, so callers overlap.
    async fn slow_root(
        servers: &'static [(&'static str, Option<Ipv4Addr>)],
        direct: fn(&Message<'_>, &str) -> Message<'static>,
        delay: Duration,
    ) -> (FakeServer, Arc<Asked>) {
        let asked_of = Arc::new(Asked::default());
        let counts = Arc::clone(&asked_of);
        let server = FakeServer::serve(Box::new(move |query| {
            let (qname, qtype) = asked(query);
            Some(match (qname.as_str(), qtype) {
                ("", RecordType::NS) => {
                    counts.priming.fetch_add(1, Ordering::SeqCst);
                    // Blocking this server's own task is the point: the reply is late, and
                    // every caller in the meantime joins the flight.
                    std::thread::sleep(delay);
                    primed_reply(query, servers)
                }
                (name, RecordType::A | RecordType::AAAA) if name.ends_with("root-servers.net") => {
                    counts.direct.fetch_add(1, Ordering::SeqCst);
                    direct(query, name)
                }
                _ => referral(query, "example.com", &[("ns1.example.com", Some(ip(3)))]),
            })
        }))
        .await;
        (server, asked_of)
    }

    fn nothing(query: &Message<'_>, _: &str) -> Message<'static> {
        let mut message = reply(query, true);
        message.set_rcode(Rcode::NXDOMAIN);
        message
    }

    fn the_root_itself(query: &Message<'_>, name: &str) -> Message<'static> {
        match query.questions[0].qtype {
            RecordType::A => answer(query, vec![a(name, ip(1))]),
            _ => reply(query, true),
        }
    }

    const ONE: &[(&str, Option<Ipv4Addr>)] =
        &[("a.root-servers.net", Some(Ipv4Addr::new(192, 0, 2, 1)))];

    fn dead_count(servers: &[&FakeServer]) -> usize {
        servers.iter().map(|server| server.queries()).sum()
    }

    /// A root at `ip(1)` whose priming answer is signed by `signer` and whose keys are those
    /// of `root`, and a validating walk with a cold store and `root`'s key as its anchor.
    async fn signed_priming(
        root: &crate::chase::testing::Signed,
        signer: &crate::chase::testing::Signed,
    ) -> (FakeServer, Namespace, Arc<std::sync::atomic::AtomicBool>) {
        signed_priming_keys(root, signer, root.key_set()).await
    }

    /// The same, answering the question for the root's keys with `keys`.
    async fn signed_priming_keys(
        root: &crate::chase::testing::Signed,
        signer: &crate::chase::testing::Signed,
        keys: Vec<Record<'static>>,
    ) -> (FakeServer, Namespace, Arc<std::sync::atomic::AtomicBool>) {
        let servers = signer.sign(vec![ns(".", "a.root-servers.net")]);
        let with_do = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let seen = Arc::clone(&with_do);
        let server = FakeServer::serve(Box::new(move |query| {
            Some(match asked(query) {
                (qname, RecordType::NS) if qname.is_empty() => {
                    let dnssec_ok = query.edns.as_ref().is_some_and(|edns| edns.dnssec_ok);
                    seen.store(dnssec_ok, Ordering::SeqCst);
                    let mut message = answer(query, servers.clone());
                    message.additionals.push(a("a.root-servers.net", ip(1)));
                    message
                }
                (qname, RecordType::DNSKEY) if qname.is_empty() => answer(query, keys.clone()),
                _ => reply(query, true),
            })
        }))
        .await;
        let mut namespace = Namespace::cold(&[(ip(1), &server)], &[ip(1)], Duration::from_secs(5));
        namespace.iteration = namespace.iteration.with_validator(validator(root.anchor()));
        (server, namespace, with_do)
    }

    async fn prime(namespace: &Namespace) -> Result<Delegation, PrimingError> {
        let mut walk = Walk::new(Limits::default());
        let deadline = Instant::now() + Duration::from_secs(3);
        namespace.iteration.root(&mut walk, deadline).await
    }

    /// The priming of a walk on a cold store is in its path: the question for the servers of
    /// the root, `. NS`, as a lookup of the zone `.`, then the steps of the walk. The queries
    /// over the path are every query the servers heard, which is what the walk was charged.
    /// A validating walk adds the question for the root's keys as a chain step. Break: record
    /// no step in `prime_from`, and the sum falls short.
    #[tokio::test]
    async fn the_priming_of_a_walk_is_in_its_path() {
        let (root, _) = root(ONE, the_root_itself).await;
        let example = example_com().await;
        let namespace = Namespace::cold(
            &[(ip(1), &root), (ip(3), &example)],
            &[ip(1)],
            Duration::from_secs(5),
        );
        let request = Request::new(Question {
            name: name("www.example.com"),
            qtype: RecordType::A,
            qclass: Class::IN,
        });
        let mut path = Path::new();
        let walked = namespace
            .iteration
            .resolve_traced(&request, Instant::now() + Duration::from_secs(3), &mut path)
            .await;
        assert_eq!(walked.unwrap().reply.rcode(), Rcode::NOERROR);
        let first = &path.steps()[0];
        assert_eq!(
            (
                first.socket(),
                first.zone.as_ref().map(ToString::to_string),
                first.name.to_string(),
                first.qtype,
                first.outcome,
                first.purpose,
            ),
            (
                root.socket,
                Some(".".to_string()),
                ".".to_string(),
                RecordType::NS,
                Outcome::Answer,
                Purpose::Lookup,
            )
        );
        let charged: u32 = path.steps().iter().map(|step| step.queries).sum();
        let heard = u32::try_from(root.queries() + example.queries()).unwrap();
        assert_eq!(charged, heard);

        let signer = crate::chase::testing::Signed::around_now(".");
        let (server, namespace, _) = signed_priming(&signer, &signer).await;
        let root_request = Request::new(Question {
            name: Name::root(),
            qtype: RecordType::NS,
            qclass: Class::IN,
        });
        let mut path = Path::new();
        let _ = namespace
            .iteration
            .resolve_traced(
                &root_request,
                Instant::now() + Duration::from_secs(3),
                &mut path,
            )
            .await;
        assert!(
            path.steps()
                .iter()
                .any(|step| step.purpose == Purpose::Chain
                    && step.qtype == RecordType::DNSKEY
                    && step.socket() == server.socket),
            "{:?}",
            path.steps()
        );
        let charged: u32 = path.steps().iter().map(|step| step.queries).sum();
        assert_eq!(charged, u32::try_from(server.queries()).unwrap());
    }

    /// One forged hint does not poison the root. Its keys make its reply Bogus, the next hint
    /// primes, and the chain store keeps nothing of the forgery.
    #[tokio::test]
    async fn a_forged_hint_leaves_the_next_one_to_prime() {
        let root = crate::chase::testing::Signed::around_now(".");
        let forger = crate::chase::testing::Signed::around_now(".");
        let (forged, _, _) = signed_priming(&forger, &forger).await;
        let (honest, _, _) = signed_priming(&root, &root).await;
        let mut namespace = Namespace::cold_in_order(
            &[(ip(1), &forged), (ip(2), &honest)],
            &[ip(1), ip(2)],
            Duration::from_secs(5),
        );
        let validating = validator(root.anchor());
        namespace.iteration = namespace.iteration.with_validator(Arc::clone(&validating));
        assert!(prime(&namespace).await.is_ok());
        assert!(forged.queries() >= 1, "the forged hint was asked first");
        assert!(
            validating
                .chain
                .get(&Name::root(), std::time::Instant::now())
                .is_none(),
            "priming keeps its links apart"
        );
    }

    /// A hint whose reply to the question for the root's keys holds an alias at the root
    /// beside them is a hint whose answer the rules refuse, so the next hint primes. Where it is
    /// the only hint, priming fails. The keys are the root's own and signed, so the chase would
    /// read the key set out of the reply and judge the NS set Secure. The first version handed
    /// the reply to the chase whole. Found by review.
    #[tokio::test]
    async fn a_hint_whose_keys_sit_beside_an_alias_leaves_the_next_one_to_prime() {
        let root = crate::chase::testing::Signed::around_now(".");
        let mut crowded = root.key_set();
        crowded.extend(root.sign(vec![cname(".", "elsewhere.test")]));
        let (broken, _, _) = signed_priming_keys(&root, &root, crowded.clone()).await;
        let (honest, _, _) = signed_priming(&root, &root).await;
        let mut namespace = Namespace::cold_in_order(
            &[(ip(1), &broken), (ip(2), &honest)],
            &[ip(1), ip(2)],
            Duration::from_secs(5),
        );
        namespace.iteration = namespace.iteration.with_validator(validator(root.anchor()));
        assert!(prime(&namespace).await.is_ok());
        assert!(broken.queries() >= 1, "the broken hint was asked first");
        assert!(honest.queries() >= 1, "the broken hint primed");

        let (_broken, alone, _) = signed_priming_keys(&root, &root, crowded).await;
        assert!(matches!(
            prime(&alone).await,
            Err(PrimingError::Unreachable { tried: 1 })
        ));
    }

    /// With validation on, priming asks with DO and judges the root NS set with the root
    /// anchor. A signed set primes, and one signed by a key the anchor does not name is a
    /// useless reply, so priming fails.
    #[tokio::test]
    async fn a_validating_walk_judges_the_root_ns_set() {
        let root = crate::chase::testing::Signed::around_now(".");
        let (_server, namespace, with_do) = signed_priming(&root, &root).await;
        let primed = prime(&namespace).await.expect("a signed root primes");
        assert_eq!(primed.server_names().count(), 1);
        assert!(
            with_do.load(Ordering::SeqCst),
            "the priming query carries DO"
        );

        let forger = crate::chase::testing::Signed::around_now(".");
        let (_server, namespace, _) = signed_priming(&root, &forger).await;
        assert!(matches!(
            prime(&namespace).await,
            Err(PrimingError::Unreachable { tried: 1 })
        ));
    }

    /// A signed root at `ip(1)` that holds the name of its one server: its priming reply has no
    /// address, and `addresses` gives its answer to the direct A question. The walk validates, and
    /// its queries have DO set, as those of the server do.
    async fn root_with_its_own_name(
        addresses: impl Fn(&crate::chase::testing::Signed) -> Vec<Record<'static>>,
    ) -> (FakeServer, Namespace) {
        let root = crate::chase::testing::Signed::around_now(".");
        let servers = root.sign(vec![ns(".", "a.root-servers.net")]);
        let (keys, addresses) = (root.key_set(), addresses(&root));
        let server = FakeServer::serve(Box::new(move |query| {
            Some(match asked(query) {
                (qname, RecordType::NS) if qname.is_empty() => answer(query, servers.clone()),
                (qname, RecordType::DNSKEY) if qname.is_empty() => answer(query, keys.clone()),
                (qname, RecordType::A) if qname == "a.root-servers.net" => {
                    assert!(query.edns.as_ref().is_some_and(|edns| edns.dnssec_ok));
                    answer(query, addresses.clone())
                }
                _ => reply(query, true),
            })
        }))
        .await;
        let mut namespace = Namespace::cold(&[(ip(1), &server)], &[ip(1)], Duration::from_secs(5));
        namespace.iteration.client = namespace.iteration.client.clone().with_dnssec(true);
        namespace.iteration = namespace.iteration.with_validator(validator(root.anchor()));
        (server, namespace)
    }

    /// The address that a root holds for its own server comes with a signature, because the
    /// question has DO set, and the priming takes the address (RFC 9609 section 4.2). An address
    /// with no signature primes too. Break: refuse each reply with an RRSIG.
    #[tokio::test]
    async fn a_root_that_signs_the_address_of_its_server_primes() {
        let address = || vec![a("a.root-servers.net", ip(1))];
        for signed in [true, false] {
            let (_server, namespace) = root_with_its_own_name(|root| match signed {
                true => root.sign(address()),
                false => address(),
            })
            .await;
            let primed = prime(&namespace).await.expect("the root primes");
            let held: Vec<_> = primed
                .addresses()
                .iter()
                .flat_map(|known| known.value().rdata())
                .collect();
            assert_eq!(held, [&RData::A(ip(1))], "signed: {signed}");
        }
    }

    /// A direct reply gives no address where it holds anything but the set asked for and the
    /// signatures over it: another name, an alias, a signature over another type, or a signature
    /// alone. Breaks: pass over each RRSIG, whatever it covers. Read no owner.
    #[tokio::test]
    async fn a_direct_reply_that_says_more_gives_no_address() {
        type Signed = crate::chase::testing::Signed;
        type Addresses = fn(&Signed) -> Vec<Record<'static>>;
        let signature_of = |records: Vec<Record<'static>>| {
            records
                .into_iter()
                .filter(|record| record.record_type() == RecordType::RRSIG)
                .collect::<Vec<_>>()
        };
        let own = |root: &Signed| root.sign(vec![a("a.root-servers.net", ip(1))]);
        let cases: [(&str, Addresses); 3] = [
            ("another name", |root| {
                root.sign(vec![a("b.root-servers.net", ip(1))])
            }),
            ("an alias", |root| {
                root.sign(vec![cname("a.root-servers.net", "b.root-servers.net")])
            }),
            ("nothing", |_| Vec::new()),
        ];
        for (what, addresses) in cases {
            let (_server, namespace) = root_with_its_own_name(addresses).await;
            assert!(prime(&namespace).await.is_err(), "{what}");
        }
        let (_server, namespace) = root_with_its_own_name(|root| signature_of(own(root))).await;
        assert!(prime(&namespace).await.is_err(), "a signature alone");
        for other in ["a.root-servers.net", "b.root-servers.net"] {
            let (_server, namespace) = root_with_its_own_name(|root| {
                let mut records = own(root);
                records.extend(match other {
                    "a.root-servers.net" => signature_of(root.sign(vec![ns(other, "x.test")])),
                    _ => signature_of(root.sign(vec![a(other, ip(1))])),
                });
                records
            })
            .await;
            assert!(prime(&namespace).await.is_err(), "a signature beside it");
        }
    }

    /// A cold store primes once, and every walk after it reads the root from the store.
    #[tokio::test]
    async fn a_cold_store_primes_once() {
        let (root, asked_of) = root(ONE, nothing).await;
        let example = example_com().await;
        let namespace = Namespace::cold(
            &[(ip(1), &root), (ip(3), &example)],
            &[ip(1)],
            Duration::from_secs(5),
        );

        namespace
            .resolve("www.example.com", RecordType::A)
            .await
            .unwrap();
        namespace
            .resolve("mail.example.com", RecordType::A)
            .await
            .unwrap();

        assert_eq!(asked_of.priming.load(Ordering::SeqCst), 1);
    }

    /// A waiter that read a failure only its leader can use, here the leader's spent budget,
    /// waits for the leader to leave before it joins again. While the hook holds the leader
    /// between its send and its leaving, the waiter joins once. It then primes on its own
    /// budget. Without the wait it joined the same flight and read the same failure, again
    /// and again, until the leader left. Found by review.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_waiter_that_reads_the_leaders_own_failure_joins_again_after_it_leaves() {
        let (root, _) = root(ONE, nothing).await;
        let namespace = Namespace::cold(&[(ip(1), &root)], &[ip(1)], Duration::from_secs(5));
        let flight = Arc::clone(&namespace.iteration.priming.inflight);
        let (seen, heard) = tokio::sync::oneshot::channel();
        let (iteration, held) = (namespace.iteration.clone(), Arc::clone(&flight));
        flight.after_send(move || {
            let waiter = tokio::spawn(async move {
                let mut walk = Walk::new(Limits::default());
                iteration
                    .root(&mut walk, Instant::now() + Duration::from_secs(3))
                    .await
            });
            // Off the worker, so the waiter runs while the leader waits here.
            let joins = tokio::task::block_in_place(|| {
                let bound = std::time::Instant::now() + Duration::from_secs(1);
                while held.joins() < 2 && std::time::Instant::now() < bound {
                    std::thread::yield_now();
                }
                // Room for the waiter to join again. With the wait for the end, it does not.
                let room = std::time::Instant::now() + Duration::from_millis(200);
                while held.joins() == 2 && std::time::Instant::now() < room {
                    std::thread::yield_now();
                }
                held.joins()
            });
            let _ = seen.send((joins, waiter));
        });

        // The leader's budget is spent before it asks anybody.
        let mut spent = Walk::new(Limits {
            queries: 0,
            ..Limits::default()
        });
        let led = namespace
            .iteration
            .root(&mut spent, Instant::now() + Duration::from_secs(3))
            .await;
        assert!(matches!(led, Err(PrimingError::Spent(_))), "{led:?}");
        let (joins, waiter) = heard.await.expect("the leader sent its failure");
        assert_eq!(joins, 2, "the leader and the waiter, once each");
        assert!(
            waiter.await.unwrap().is_ok(),
            "the waiter primes once the leader left"
        );
        assert_eq!(flight.joins(), 3, "the waiter led the next flight");
    }

    /// A hundred walks at once on a cold store send one priming query between them. The
    /// root answers late, so every walk joins while the first is still priming.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_hundred_callers_at_once_prime_once() {
        let (root, asked_of) = slow_root(ONE, nothing, Duration::from_millis(200)).await;
        let example = example_com().await;
        let namespace = Namespace::cold(
            &[(ip(1), &root), (ip(3), &example)],
            &[ip(1)],
            Duration::from_secs(5),
        );

        let mut walks = Vec::new();
        for _ in 0..100 {
            let iteration = namespace.iteration.clone();
            walks.push(tokio::spawn(async move {
                let request = Request::new(Question {
                    name: name("www.example.com"),
                    qtype: RecordType::A,
                    qclass: Class::IN,
                });
                iteration
                    .resolve(&request, Instant::now() + Duration::from_secs(3))
                    .await
            }));
        }
        for walk in walks {
            assert!(walk.await.unwrap().is_ok());
        }

        assert_eq!(asked_of.priming.load(Ordering::SeqCst), 1);
    }

    /// No response moves to the next hint, whatever order the hints are asked in.
    #[tokio::test]
    async fn no_response_moves_to_the_next_hint() {
        let (root, asked_of) = root(ONE, nothing).await;
        let example = example_com().await;
        let (dead, also_dead) = (
            FakeServer::serve(Box::new(|_| None)).await,
            FakeServer::serve(Box::new(|_| None)).await,
        );
        let namespace = Namespace::cold_in_order(
            &[
                (ip(1), &root),
                (ip(3), &example),
                (ip(6), &dead),
                (ip(7), &also_dead),
            ],
            &[ip(6), ip(7), ip(1)],
            Duration::from_secs(5),
        );

        namespace
            .resolve("www.example.com", RecordType::A)
            .await
            .unwrap();

        assert_eq!(
            (dead.queries(), also_dead.queries()),
            (1, 1),
            "both dead hints first"
        );
        assert_eq!(asked_of.priming.load(Ordering::SeqCst), 1);
    }

    /// Every hint dead answers a failure, and a second walk inside the floor is refused at
    /// once. After the floor, priming asks again, so a route that came back is found.
    #[tokio::test]
    async fn a_failed_priming_holds_the_next_one_off_until_the_floor() {
        let (dead, also_dead) = (
            FakeServer::serve(Box::new(|_| None)).await,
            FakeServer::serve(Box::new(|_| None)).await,
        );
        let namespace = Namespace::cold(
            &[(ip(6), &dead), (ip(7), &also_dead)],
            &[ip(6), ip(7)],
            Duration::from_millis(700),
        );

        let error = namespace
            .resolve("www.example.com", RecordType::A)
            .await
            .unwrap_err();
        assert!(
            matches!(
                error,
                IterationError::Priming(PrimingError::Unreachable { tried: 2 })
            ),
            "{error:?}"
        );
        assert!(
            !error.is_network(),
            "a failed priming is this server's, and is not cached"
        );

        let started = std::time::Instant::now();
        let error = namespace
            .resolve("www.example.com", RecordType::A)
            .await
            .unwrap_err();
        assert!(
            matches!(error, IterationError::Priming(PrimingError::Cooling)),
            "{error:?}"
        );
        assert!(started.elapsed() < Duration::from_millis(100));
        assert_eq!(
            dead_count(&[&dead, &also_dead]),
            2,
            "the second walk sent nothing"
        );

        tokio::time::sleep(Duration::from_millis(750)).await;
        let _ = namespace.resolve("www.example.com", RecordType::A).await;
        assert_eq!(
            dead_count(&[&dead, &also_dead]),
            4,
            "after the floor it asked again"
        );
    }

    /// A response the rules refuse moves to the next hint, the same as no response.
    #[tokio::test]
    async fn a_refused_response_moves_to_the_next_hint() {
        let (root, asked_of) = root(ONE, nothing).await;
        let example = example_com().await;
        let unauthoritative = FakeServer::serve(Box::new(|query| {
            let mut message = primed_reply(query, ONE);
            message.flags = message.flags.with_authoritative(false);
            Some(message)
        }))
        .await;
        let namespace = Namespace::cold_in_order(
            &[(ip(1), &root), (ip(3), &example), (ip(8), &unauthoritative)],
            &[ip(8), ip(1)],
            Duration::from_secs(5),
        );

        namespace
            .resolve("www.example.com", RecordType::A)
            .await
            .unwrap();

        assert_eq!(
            unauthoritative.queries(),
            1,
            "the refused answer came first"
        );
        assert_eq!(asked_of.priming.load(Ordering::SeqCst), 1);
    }

    /// A root server named with no address gets a direct question, sent to the address that
    /// answered, and its address joins the delegation at the answer rank.
    #[tokio::test]
    async fn a_root_server_with_no_address_is_asked_for_it() {
        const NAMES: &[(&str, Option<Ipv4Addr>)] = &[
            ("a.root-servers.net", None),
            ("b.root-servers.net", Some(Ipv4Addr::new(192, 0, 2, 1))),
        ];
        let (root, asked_of) = root(NAMES, the_root_itself).await;
        let example = example_com().await;
        let namespace = Namespace::cold(
            &[(ip(1), &root), (ip(3), &example)],
            &[ip(1)],
            Duration::from_secs(5),
        );

        namespace
            .resolve("www.example.com", RecordType::A)
            .await
            .unwrap();

        assert_eq!(
            asked_of.direct.load(Ordering::SeqCst),
            2,
            "A and AAAA for one name"
        );
        let held = namespace
            .iteration
            .delegations()
            .closest(&Name::root(), RecordType::NS, std::time::Instant::now())
            .unwrap();
        let found = held
            .addresses()
            .iter()
            .find(|known| *known.value().name() == name("a.root-servers.net"))
            .expect("the direct answer joined the delegation");
        assert_eq!(found.source(), Source::Answer);
    }

    /// A response that names four servers and no address takes five direct questions to reach
    /// three servers with one: A and AAAA for the first two, and A for the third. The chase
    /// stops inside its bound of eight because each exchange is given what is left of it. A
    /// reserve of the most one exchange sends, five, stopped it after four questions, short of
    /// three servers. Found by review.
    #[tokio::test]
    async fn the_chase_reaches_three_servers_inside_its_bound() {
        const NAMES: &[(&str, Option<Ipv4Addr>)] = &[
            ("a.root-servers.net", None),
            ("b.root-servers.net", None),
            ("c.root-servers.net", None),
            ("d.root-servers.net", None),
        ];
        let (root, asked_of) = root(NAMES, the_root_itself).await;
        let example = example_com().await;
        let namespace = Namespace::cold(
            &[(ip(1), &root), (ip(3), &example)],
            &[ip(1)],
            Duration::from_secs(5),
        );

        namespace
            .resolve("www.example.com", RecordType::A)
            .await
            .unwrap();

        assert_eq!(asked_of.direct.load(Ordering::SeqCst), 5);
        let held = namespace
            .iteration
            .delegations()
            .closest(&Name::root(), RecordType::NS, std::time::Instant::now())
            .unwrap();
        let reachable = held
            .server_names()
            .filter(|server| {
                held.addresses()
                    .iter()
                    .any(|known| known.value().name() == *server)
            })
            .count();
        assert_eq!(reachable, 3);
    }

    /// The last exchange of the chase starts at seven of its eight and would send two: its datagram
    /// comes back truncated. The allowance of what is left of the bound withholds the stream, so
    /// the chase stops at eight. Found by review.
    #[tokio::test]
    async fn the_last_question_of_the_chase_stops_inside_its_bound() {
        const NAMES: &[(&str, Option<Ipv4Addr>)] = &[
            ("a.root-servers.net", None),
            ("b.root-servers.net", None),
            ("c.root-servers.net", None),
            ("d.root-servers.net", None),
        ];
        /// No address for anybody, and the eighth question truncated.
        fn useless(query: &Message<'_>, name: &str) -> Message<'static> {
            let mut message = reply(query, true);
            if name == "d.root-servers.net" && query.questions[0].qtype == RecordType::AAAA {
                message.flags = message.flags.with_truncated(true);
            }
            message
        }
        let (root, asked_of) = root(NAMES, useless).await;
        let namespace = Namespace::cold(&[(ip(1), &root)], &[ip(1)], Duration::from_secs(5));

        let _ = namespace.resolve("www.example.com", RecordType::A).await;

        assert_eq!(asked_of.direct.load(Ordering::SeqCst), 8);
    }

    /// A response that already names three servers with an address starts no direct question.
    #[tokio::test]
    async fn three_servers_with_an_address_are_enough() {
        const NAMES: &[(&str, Option<Ipv4Addr>)] = &[
            ("a.root-servers.net", Some(Ipv4Addr::new(192, 0, 2, 1))),
            ("b.root-servers.net", Some(Ipv4Addr::new(192, 0, 2, 1))),
            ("c.root-servers.net", Some(Ipv4Addr::new(192, 0, 2, 1))),
            ("d.root-servers.net", None),
        ];
        let (root, asked_of) = root(NAMES, the_root_itself).await;
        let example = example_com().await;
        let namespace = Namespace::cold(
            &[(ip(1), &root), (ip(3), &example)],
            &[ip(1)],
            Duration::from_secs(5),
        );

        namespace
            .resolve("www.example.com", RecordType::A)
            .await
            .unwrap();

        assert_eq!(asked_of.direct.load(Ordering::SeqCst), 0);
    }

    /// A direct reply that is an alias, or that has AA clear, is refused. The server stays
    /// unusable, and priming still succeeds on the addresses it has.
    #[tokio::test]
    async fn a_direct_reply_the_rules_refuse_leaves_the_server_unusable() {
        const NAMES: &[(&str, Option<Ipv4Addr>)] = &[
            ("a.root-servers.net", None),
            ("b.root-servers.net", None),
            ("c.root-servers.net", Some(Ipv4Addr::new(192, 0, 2, 1))),
        ];
        fn refused(query: &Message<'_>, name: &str) -> Message<'static> {
            match name {
                "a.root-servers.net" => answer(query, vec![cname(name, "elsewhere.example")]),
                _ => {
                    let mut message = answer(query, vec![a(name, ip(1))]);
                    message.flags = message.flags.with_authoritative(false);
                    message
                }
            }
        }
        let (root, _) = root(NAMES, refused).await;
        let example = example_com().await;
        let namespace = Namespace::cold(
            &[(ip(1), &root), (ip(3), &example)],
            &[ip(1)],
            Duration::from_secs(5),
        );

        namespace
            .resolve("www.example.com", RecordType::A)
            .await
            .unwrap();

        let held = namespace
            .iteration
            .delegations()
            .closest(&Name::root(), RecordType::NS, std::time::Instant::now())
            .unwrap();
        assert_eq!(held.addresses_of(&name("a.root-servers.net")), 0);
        assert_eq!(held.addresses_of(&name("b.root-servers.net")), 0);
        assert_eq!(held.addresses_of(&name("c.root-servers.net")), 1);
    }

    /// A leader whose own deadline is short does not fail the callers waiting behind it. They
    /// ask again, and one of them primes. Found by review.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_waiter_outlives_a_leader_with_a_short_deadline() {
        // The root answers one query at a time, 150 ms each. The hasty caller gives up at 100,
        // and the patient one's own priming then waits about 200 of its 300 ms timeout.
        let (root, asked_of) = slow_root(ONE, nothing, Duration::from_millis(150)).await;
        let example = example_com().await;
        let namespace = Namespace::cold(
            &[(ip(1), &root), (ip(3), &example)],
            &[ip(1)],
            Duration::from_secs(5),
        );
        let request = || {
            Request::new(Question {
                name: name("www.example.com"),
                qtype: RecordType::A,
                qclass: Class::IN,
            })
        };

        let hasty = namespace.iteration.clone();
        let leader = tokio::spawn(async move {
            hasty
                .resolve(&request(), Instant::now() + Duration::from_millis(100))
                .await
        });
        tokio::time::sleep(Duration::from_millis(20)).await;
        let patient = namespace.iteration.clone();
        let waiter = tokio::spawn(async move {
            patient
                .resolve(&request(), Instant::now() + Duration::from_secs(3))
                .await
        });

        assert!(
            leader.await.unwrap().is_err(),
            "the hasty caller ran out of time"
        );
        assert!(
            waiter.await.unwrap().is_ok(),
            "the patient one primed for itself"
        );
        // Two primings where the hasty caller's deadline fired first, which is the case this test
        // is for. One where the fake root's sleep, which blocks a worker thread of this runtime,
        // held that timer back until the first priming had landed and the waiter shared it.
        // Either way the patient caller did not fail with the hasty one.
        let primed = asked_of.priming.load(Ordering::SeqCst);
        assert!((1..=2).contains(&primed), "{primed} primings");
    }

    /// A client asking for a root server's address in the walk that primed is answered. The
    /// priming's own question for it does not count as the walk's. Found by review.
    #[tokio::test]
    async fn a_question_priming_asked_is_still_the_walks_to_ask() {
        const NAMES: &[(&str, Option<Ipv4Addr>)] = &[
            ("a.root-servers.net", None),
            ("b.root-servers.net", Some(Ipv4Addr::new(192, 0, 2, 1))),
        ];
        let (root, asked_of) = root(NAMES, the_root_itself).await;
        let namespace = Namespace::cold(&[(ip(1), &root)], &[ip(1)], Duration::from_secs(5));

        let reply = namespace
            .resolve("a.root-servers.net", RecordType::A)
            .await
            .unwrap();

        assert_eq!(reply.answers, vec![a("a.root-servers.net", ip(1))]);
        assert_eq!(
            asked_of.direct.load(Ordering::SeqCst),
            3,
            "the chase's two, and the walk's"
        );
    }

    /// A store whose root NS set, of a lifetime of 100 seconds, dies in 5, which is inside its
    /// last tenth. Its one server is at `stored`.
    fn ageing(namespace: &Namespace, stored: Ipv4Addr) {
        let now = std::time::Instant::now();
        let servers = RecordSet::new(vec![Record::new(
            Name::root(),
            Class::IN,
            ttl(100),
            RData::Ns(name("a.root-servers.net")),
        )])
        .unwrap();
        let address = RecordSet::new(vec![a("a.root-servers.net", stored)]).unwrap();
        let root = Delegation::new(
            Name::root(),
            Known::new(servers, now + Duration::from_secs(5), Source::Answer),
            vec![Known::new(
                address,
                now + Duration::from_secs(5),
                Source::Additional,
            )],
        )
        .unwrap();
        assert!(
            namespace
                .iteration
                .delegations()
                .insert(root, &Name::root(), now)
        );
    }

    /// Wait until `done` holds, for five seconds at most. A refresh runs in a task of its
    /// own, and a fixed sleep assumes how fast the machine is. Found by review.
    async fn eventually(done: impl Fn() -> bool) -> bool {
        let until = std::time::Instant::now() + Duration::from_secs(5);
        while std::time::Instant::now() < until {
            if done() {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        done()
    }

    fn fresh(namespace: &Namespace) -> bool {
        namespace
            .iteration
            .delegations()
            .closest(&Name::root(), RecordType::NS, std::time::Instant::now())
            .is_some_and(|held| held.servers().value().ttl().seconds() == 3600)
    }

    /// A set inside its last tenth of life is fetched again, from the stored address rather
    /// than from a hint, and the caller does not wait for it.
    #[tokio::test]
    async fn an_ageing_root_is_fetched_again_from_the_stored_address() {
        let (stored, stored_asked) = root(ONE, nothing).await;
        let (hinted, hinted_asked) = root(ONE, nothing).await;
        let example = example_com().await;
        let namespace = Namespace::cold_in_order(
            &[(ip(1), &stored), (ip(9), &hinted), (ip(3), &example)],
            &[ip(9)],
            Duration::from_secs(5),
        );
        ageing(&namespace, ip(1));

        namespace
            .resolve("www.example.com", RecordType::A)
            .await
            .unwrap();
        assert!(
            eventually(|| fresh(&namespace)).await,
            "the fresh set replaced the ageing one"
        );

        assert_eq!(stored_asked.priming.load(Ordering::SeqCst), 1);
        assert_eq!(
            hinted_asked.priming.load(Ordering::SeqCst),
            0,
            "the hint was not needed"
        );
        let held = namespace
            .iteration
            .delegations()
            .closest(&Name::root(), RecordType::NS, std::time::Instant::now())
            .unwrap();
        assert!(
            held.servers().expires_at() > std::time::Instant::now() + Duration::from_secs(60),
            "with a lifetime of its own"
        );
    }

    /// A refresh whose stored addresses all fail falls back to the hints.
    #[tokio::test]
    async fn a_refresh_falls_back_to_the_hints() {
        let dead = FakeServer::serve(Box::new(|query| {
            let (qname, _) = asked(query);
            // Silent to the priming question, and a working root for everything else, so the
            // client's walk still reaches example.com.
            match qname.as_str() {
                "" => None,
                _ => Some(referral(
                    query,
                    "example.com",
                    &[("ns1.example.com", Some(ip(3)))],
                )),
            }
        }))
        .await;
        let (hinted, hinted_asked) = root(ONE, nothing).await;
        let example = example_com().await;
        let namespace = Namespace::cold_in_order(
            &[(ip(1), &dead), (ip(9), &hinted), (ip(3), &example)],
            &[ip(9)],
            Duration::from_secs(5),
        );
        ageing(&namespace, ip(1));

        namespace
            .resolve("www.example.com", RecordType::A)
            .await
            .unwrap();
        eventually(|| hinted_asked.priming.load(Ordering::SeqCst) == 1).await;

        assert_eq!(hinted_asked.priming.load(Ordering::SeqCst), 1);
    }

    /// A refresh that fails leaves the live set alone, and the next query tries again.
    #[tokio::test]
    async fn a_failed_refresh_leaves_the_live_set_alone() {
        let dead = FakeServer::serve(Box::new(|query| {
            let (qname, _) = asked(query);
            match qname.as_str() {
                "" => None,
                _ => Some(referral(
                    query,
                    "example.com",
                    &[("ns1.example.com", Some(ip(3)))],
                )),
            }
        }))
        .await;
        let example = example_com().await;
        let namespace = Namespace::cold_in_order(
            &[(ip(1), &dead), (ip(3), &example)],
            &[ip(1)],
            Duration::from_secs(5),
        );
        ageing(&namespace, ip(1));

        namespace
            .resolve("www.example.com", RecordType::A)
            .await
            .unwrap();
        let idle = || namespace.iteration.priming.inflight.is_empty();
        assert!(
            eventually(|| idle() && dead.queries() >= 2).await,
            "the first refresh ran"
        );
        let asked_before = dead.queries();
        // A name only the root can say anything about, so this walk touches the root again.
        // A name in example.com goes to that zone's servers and never reads the root.
        let _ = namespace.resolve("www.example.org", RecordType::A).await;
        eventually(|| idle() && dead.queries() > asked_before + 1).await;

        let held = namespace.iteration.delegations().closest(
            &Name::root(),
            RecordType::NS,
            std::time::Instant::now(),
        );
        assert!(held.is_some(), "the live set is still there");
        assert!(
            dead.queries() > asked_before + 1,
            "the next query refreshed again"
        );
    }

    /// A refresh follows `disabled` as a cold priming does, so a stored IPv6 address of a root
    /// server is not asked. Found by review.
    #[tokio::test]
    async fn a_refresh_leaves_ipv6_out_where_it_is_disabled() {
        let dead = FakeServer::serve(Box::new(|query| {
            let (qname, _) = asked(query);
            match qname.as_str() {
                "" => None,
                _ => Some(referral(
                    query,
                    "example.com",
                    &[("ns1.example.com", Some(ip(3)))],
                )),
            }
        }))
        .await;
        let (six, six_asked) = root(ONE, nothing).await;
        let (hinted, hinted_asked) = root(ONE, nothing).await;
        let example = example_com().await;
        let mut namespace = Namespace::cold_in_order(
            &[(ip(1), &dead), (ip(9), &hinted), (ip(3), &example)],
            &[ip(9)],
            Duration::from_secs(5),
        );
        let v6: IpAddr = "2001:db8::53".parse().unwrap();
        namespace.iteration.routes.push((v6, six.socket));
        namespace.iteration = namespace.iteration.clone().with_family(Family::Disabled);
        let now = std::time::Instant::now();
        let servers = RecordSet::new(vec![Record::new(
            Name::root(),
            Class::IN,
            ttl(100),
            RData::Ns(name("a.root-servers.net")),
        )])
        .unwrap();
        let four = RecordSet::new(vec![a("a.root-servers.net", ip(1))]).unwrap();
        let sixes = RecordSet::new(vec![Record::new(
            name("a.root-servers.net"),
            Class::IN,
            ttl(100),
            RData::Aaaa("2001:db8::53".parse().unwrap()),
        )])
        .unwrap();
        let held = |set| Known::new(set, now + Duration::from_secs(5), Source::Additional);
        let root_zone = Delegation::new(
            Name::root(),
            Known::new(servers, now + Duration::from_secs(5), Source::Answer),
            vec![held(four), held(sixes)],
        )
        .unwrap();
        assert!(
            namespace
                .iteration
                .delegations()
                .insert(root_zone, &Name::root(), now)
        );

        namespace
            .resolve("www.example.com", RecordType::A)
            .await
            .unwrap();
        assert!(eventually(|| hinted_asked.priming.load(Ordering::SeqCst) == 1).await);
        assert_eq!(six_asked.priming.load(Ordering::SeqCst), 0);
    }
    /// A root at `ip(1)` that primes with `a.root-servers.net`, its own address as glue, and two
    /// servers with no glue, one named under the forward `corp.test`. It answers a direct question
    /// for an address as [`the_root_itself`] does, refers every other name to `example.com`, and
    /// counts the questions at or below `corp.test` and the direct ones.
    async fn root_naming_a_forward() -> (FakeServer, Arc<AtomicUsize>, Arc<AtomicUsize>) {
        const SERVERS: &[(&str, Option<Ipv4Addr>)] = &[
            ("a.root-servers.net", Some(Ipv4Addr::new(192, 0, 2, 1))),
            ("b.root-servers.net", None),
            ("ns.corp.test", None),
        ];
        let (corp, direct) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
        let (corp_of, direct_of) = (Arc::clone(&corp), Arc::clone(&direct));
        let server = FakeServer::serve(Box::new(move |query| {
            let (qname, qtype) = asked(query);
            if qname == "corp.test" || qname.ends_with(".corp.test") {
                corp_of.fetch_add(1, Ordering::SeqCst);
            }
            Some(match (qname.as_str(), qtype) {
                ("", RecordType::NS) => primed_reply(query, SERVERS),
                (server, RecordType::A | RecordType::AAAA)
                    if server.ends_with("root-servers.net") =>
                {
                    direct_of.fetch_add(1, Ordering::SeqCst);
                    the_root_itself(query, server)
                }
                _ => referral(query, "example.com", &[("ns1.example.com", Some(ip(3)))]),
            })
        }))
        .await;
        (server, corp, direct)
    }

    /// Priming asks the root server directly for the address of a server it names with no glue,
    /// and asks nothing about a server named under a forward, whose name the public tree must not
    /// hear. The other server with no glue is still asked, so the chase ran. Break: drop the rule
    /// of the forwards from the names that `chase` asks for.
    #[tokio::test]
    async fn priming_asks_no_address_under_a_forward() {
        let (root, corp, direct) = root_naming_a_forward().await;
        let example = example_com().await;
        let mut namespace = Namespace::cold(
            &[(ip(1), &root), (ip(3), &example)],
            &[ip(1)],
            Duration::from_secs(5),
        );
        namespace.iteration = namespace.iteration.with_forwarded(vec![name("corp.test")]);

        namespace
            .resolve("www.example.com", RecordType::A)
            .await
            .unwrap();

        assert!(direct.load(Ordering::SeqCst) > 0, "the chase ran");
        assert_eq!(corp.load(Ordering::SeqCst), 0);
    }

    /// The refresh of an ageing root takes the same path, in a task of its own, and asks nothing
    /// about a server named under a forward either. Break: as above.
    #[tokio::test]
    async fn a_refresh_asks_no_address_under_a_forward() {
        let (root, corp, direct) = root_naming_a_forward().await;
        let example = example_com().await;
        let mut namespace = Namespace::cold_in_order(
            &[(ip(1), &root), (ip(3), &example)],
            &[ip(1)],
            Duration::from_secs(5),
        );
        namespace.iteration = namespace.iteration.with_forwarded(vec![name("corp.test")]);
        ageing(&namespace, ip(1));

        namespace
            .resolve("www.example.com", RecordType::A)
            .await
            .unwrap();

        assert!(eventually(|| fresh(&namespace)).await, "the refresh ran");
        assert!(direct.load(Ordering::SeqCst) > 0, "the chase ran");
        assert_eq!(corp.load(Ordering::SeqCst), 0);
    }

    /// A signed root whose priming answer also carries an address below `corp.test`, signed by a
    /// key of `corp.test`, beside the signed NS set. A chase of that set would ask about its
    /// signer, `corp.test DS`. The counts are the priming questions, the questions for the keys
    /// of the root, and the questions at or below `corp.test`.
    struct PrivateSet {
        server: FakeServer,
        primings: Arc<AtomicUsize>,
        keys: Arc<AtomicUsize>,
        corp: Arc<AtomicUsize>,
        namespace: Namespace,
    }

    /// [`PrivateSet`], with `delay` over each priming answer and `forwarded` as the suffixes of
    /// the forwards of a validating walk on a cold store.
    async fn private_set(delay: Duration, forwarded: Vec<Name<'static>>) -> PrivateSet {
        let root = crate::chase::testing::Signed::around_now(".");
        let corp_zone = crate::chase::testing::Signed::around_now("corp.test");
        let mut answers = root.sign(vec![ns(".", "a.root-servers.net")]);
        // A short life, which a judgment of the set would give the root as well.
        let mut extra = a("x.corp.test", ip(9));
        extra.ttl = ttl(60);
        answers.extend(corp_zone.sign(vec![extra]));
        let root_keys = root.key_set();
        let [primings, keys, corp] = [(); 3].map(|()| Arc::new(AtomicUsize::new(0)));
        let counts = (Arc::clone(&primings), Arc::clone(&keys), Arc::clone(&corp));
        let server = FakeServer::serve(Box::new(move |query| {
            let (qname, qtype) = asked(query);
            if qname == "corp.test" || qname.ends_with(".corp.test") {
                counts.2.fetch_add(1, Ordering::SeqCst);
            }
            Some(match (qname.as_str(), qtype) {
                ("", RecordType::NS) => {
                    counts.0.fetch_add(1, Ordering::SeqCst);
                    // Blocking the task of this server is the point: every caller in the
                    // meantime joins the flight.
                    std::thread::sleep(delay);
                    let mut message = answer(query, answers.clone());
                    message.additionals.push(a("a.root-servers.net", ip(1)));
                    message
                }
                ("", RecordType::DNSKEY) => {
                    counts.1.fetch_add(1, Ordering::SeqCst);
                    answer(query, root_keys.clone())
                }
                _ => reply(query, true),
            })
        }))
        .await;
        let mut namespace = Namespace::cold(&[(ip(1), &server)], &[ip(1)], Duration::from_secs(5));
        namespace.iteration = namespace
            .iteration
            .with_validator(validator(root.anchor()))
            .with_forwarded(forwarded);
        PrivateSet {
            server,
            primings,
            keys,
            corp,
            namespace,
        }
    }

    /// A cold start judges the root NS set alone, so the signed set below `corp.test` sends no
    /// question about its signer, and the root primes. The server hears the priming question and
    /// the question for the keys of the root, and nothing else, and the short life of the other
    /// set does not cap the root. Break: judge the whole reply in `judge_root` and drop the send
    /// guard in `drive_root`, and the chase asks `corp.test DS`. With the guard in place, a
    /// judgment of the whole reply asks nothing more, and priming reads none of it.
    #[tokio::test]
    async fn priming_judges_the_root_set_alone() {
        let set = private_set(Duration::ZERO, vec![name("corp.test")]).await;
        let primed = prime(&set.namespace).await.expect("the root primes");
        assert!(primed.servers().value().ttl().seconds() > 60, "{primed:?}");
        assert_eq!(set.corp.load(Ordering::SeqCst), 0);
        let (primings, keys) = (
            set.primings.load(Ordering::SeqCst),
            set.keys.load(Ordering::SeqCst),
        );
        assert_eq!((primings, keys), (1, 1));
        assert_eq!(
            set.server.queries(),
            primings + keys,
            "no question about the other set"
        );
    }

    /// The refresh of an ageing root reads the same reply the same way, in a task of its own.
    /// Break: as above.
    #[tokio::test]
    async fn a_refresh_judges_the_root_set_alone() {
        let set = private_set(Duration::ZERO, vec![name("corp.test")]).await;
        ageing(&set.namespace, ip(1));
        prime(&set.namespace)
            .await
            .expect("the stored root answers");
        let refreshed = || {
            set.namespace
                .iteration
                .delegations()
                .closest(&Name::root(), RecordType::NS, std::time::Instant::now())
                .is_some_and(|held| held.servers().value().ttl().seconds() != 100)
        };
        assert!(eventually(refreshed).await, "the refresh stored the root");
        assert_eq!(set.primings.load(Ordering::SeqCst), 1);
        assert_eq!(set.corp.load(Ordering::SeqCst), 0);
    }

    /// Walks that wait on one priming read the leader's work, which asks about no name of a
    /// forward either. Break: as above.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_shared_priming_judges_the_root_set_alone() {
        let set = private_set(Duration::from_millis(200), vec![name("corp.test")]).await;
        let (led, waited) = tokio::join!(prime(&set.namespace), prime(&set.namespace));
        assert!(led.is_ok() && waited.is_ok(), "{led:?} {waited:?}");
        assert_eq!(set.primings.load(Ordering::SeqCst), 1, "one flight");
        assert_eq!(set.corp.load(Ordering::SeqCst), 0);
    }

    /// The chase of priming sends no question about a name of a forward, whatever the question
    /// is. A forward of the root itself, which the configuration refuses, owns the keys of the
    /// root, so they are not asked. Break: drop the send guard in `drive_root`.
    #[tokio::test]
    async fn the_chase_of_priming_asks_nothing_about_a_name_of_a_forward() {
        let set = private_set(Duration::ZERO, vec![Name::root()]).await;
        let _ = prime(&set.namespace).await;
        assert_eq!(set.primings.load(Ordering::SeqCst), 1, "the root was asked");
        assert_eq!(set.keys.load(Ordering::SeqCst), 0);
    }
}

mod minimising {
    use super::*;
    use std::sync::Mutex;

    /// The cuts of the fixture: the root refers `com`, and `com` refers `example.com`.
    const ROOT_CHILDREN: &[(&str, Ipv4Addr)] = &[("com", Ipv4Addr::new(192, 0, 2, 2))];
    const COM_CHILDREN: &[(&str, Ipv4Addr)] = &[("example.com", Ipv4Addr::new(192, 0, 2, 3))];

    /// Every question one fake server was asked, as name and type.
    type Log = Arc<Mutex<Vec<(String, RecordType)>>>;

    /// A server that holds the zone at `apex` the way a correct one does. A name at or below a
    /// child is referred there, a name it holds is answered, a name with names below it is a
    /// NODATA, and anything else is NXDOMAIN, both with the zone's SOA. `broken` names that
    /// exist only because something below them does, and that this server denies anyway,
    /// which is the fault the `relaxed` mode survives.
    async fn zone_server(
        apex: &'static str,
        children: &'static [(&'static str, Ipv4Addr)],
        holds: &'static [&'static str],
        broken: &'static [&'static str],
    ) -> (FakeServer, Log) {
        let log: Log = Arc::default();
        let written = Arc::clone(&log);
        let server = FakeServer::serve(Box::new(move |query| {
            let (qname, qtype) = asked(query);
            written.lock().unwrap().push((qname.clone(), qtype));
            let asked_name = name(&qname);
            if let Some((child, glue)) = children
                .iter()
                .find(|(child, _)| asked_name.is_subdomain_of(&name(child)))
            {
                let server = format!("ns.{child}");
                return Some(referral(query, child, &[(&server, Some(*glue))]));
            }
            if holds.contains(&qname.as_str()) {
                return Some(answer(
                    query,
                    vec![a(&qname, Ipv4Addr::new(203, 0, 113, 5))],
                ));
            }
            let above = holds
                .iter()
                .any(|held| name(held).is_subdomain_of(&asked_name));
            if above && !broken.contains(&qname.as_str()) {
                let mut empty = reply(query, true);
                empty.authorities.push(soa(apex));
                return Some(empty);
            }
            Some(nxdomain(query, apex))
        }))
        .await;
        (server, log)
    }

    fn names_in(log: &Log) -> Vec<String> {
        log.lock()
            .unwrap()
            .iter()
            .map(|(name, _)| name.clone())
            .collect()
    }

    /// Root at `ip(1)`, `com` at `ip(2)`, `example.com` at `ip(3)`. The last one holds
    /// `a.b.example.com`, and `b.example.com` exists only because of it.
    async fn three_zones(broken: &'static [&'static str]) -> ([(FakeServer, Log); 3], Namespace) {
        let root = zone_server(".", ROOT_CHILDREN, &[], &[]).await;
        let com = zone_server("com", COM_CHILDREN, &[], &[]).await;
        let example = zone_server("example.com", &[], &["a.b.example.com"], broken).await;
        let namespace = Namespace::new(
            &[(ip(1), &root.0), (ip(2), &com.0), (ip(3), &example.0)],
            Limits::default(),
        );
        ([root, com, example], namespace)
    }

    fn minimising(namespace: Namespace, mode: Mode) -> (Namespace, Arc<Cache>) {
        let cache = Arc::new(Cache::new(
            cache::TtlLimits::default(),
            cache::StaleLimits::OFF,
            Cache::DEFAULT_BYTES,
        ));
        let iteration = namespace
            .iteration
            .with_minimiser(Minimiser::new(mode))
            .caching(Arc::clone(&cache), Generation::INITIAL);
        (Namespace { iteration }, cache)
    }

    /// Each server hears one label past the zone it holds, and the real question goes only to
    /// the zone that holds the name. An empty non-terminal on the way is a NODATA, which says
    /// there is no cut there, so the walk stops shortening rather than denying the name.
    #[tokio::test]
    async fn each_server_hears_one_label_past_its_zone() {
        let ([root, com, example], namespace) = three_zones(&[]).await;
        let (namespace, _) = minimising(namespace, Mode::Strict);

        let reply = namespace
            .resolve("a.b.example.com", RecordType::MX)
            .await
            .unwrap();

        assert_eq!(
            reply.rcode(),
            Rcode::NOERROR,
            "the fixture holds A records alone, so MX is a NODATA"
        );
        assert_eq!(names_in(&root.1), ["com"]);
        assert_eq!(names_in(&com.1), ["example.com"]);
        assert_eq!(
            *example.1.lock().unwrap(),
            [
                (String::from("b.example.com"), RecordType::A),
                (String::from("a.b.example.com"), RecordType::MX),
            ],
            "every shortened query carries A, and the client's own type goes out once"
        );
    }

    /// A step names the name that went out, so a shortened query shows its shortened name and
    /// the type it carried, and the real question shows the whole one. Break: record the
    /// client's question rather than the one sent.
    #[tokio::test]
    async fn a_step_names_the_shortened_name_that_went_out() {
        let ([_root, _com, _example], namespace) = three_zones(&[]).await;
        let (namespace, _) = minimising(namespace, Mode::Strict);
        let request = Request::new(Question {
            name: name("a.b.example.com"),
            qtype: RecordType::MX,
            qclass: Class::IN,
        });
        let mut path = Path::new();
        namespace
            .iteration
            .resolve_traced(&request, Instant::now() + Duration::from_secs(3), &mut path)
            .await
            .unwrap();
        let sent: Vec<(String, RecordType, Outcome)> = path
            .steps()
            .iter()
            .map(|step| (step.name.to_string(), step.qtype, step.outcome))
            .collect();
        assert_eq!(
            sent,
            vec![
                ("com.".to_string(), RecordType::A, Outcome::Referral),
                ("example.com.".to_string(), RecordType::A, Outcome::Referral),
                ("b.example.com.".to_string(), RecordType::A, Outcome::NoData),
                (
                    "a.b.example.com.".to_string(),
                    RecordType::MX,
                    Outcome::NoData
                ),
            ]
        );
    }

    /// `off` sends the whole name to every server.
    #[tokio::test]
    async fn off_sends_the_whole_name() {
        let ([root, _com, _example], namespace) = three_zones(&[]).await;
        let (namespace, _) = minimising(namespace, Mode::Off);

        namespace
            .resolve("a.b.example.com", RecordType::A)
            .await
            .unwrap();

        assert_eq!(names_in(&root.1), ["a.b.example.com"]);
    }

    /// A server that denies an empty non-terminal is survived in `relaxed` mode: the whole name
    /// goes to that zone once and resolves. The denial it disbelieved is not stored.
    #[tokio::test]
    async fn relaxed_survives_a_server_that_denies_a_name_in_a_chain() {
        let ([_root, _com, example], namespace) = three_zones(&["b.example.com"]).await;
        let (namespace, cache) = minimising(namespace, Mode::Relaxed);

        let reply = namespace
            .resolve("a.b.example.com", RecordType::A)
            .await
            .unwrap();

        assert_eq!(reply.rcode(), Rcode::NOERROR);
        assert_eq!(names_in(&example.1), ["b.example.com", "a.b.example.com"]);
        let key = CacheKey::new(name("b.example.com"), Class::IN, Generation::INITIAL);
        assert!(
            cache.denial(&key, std::time::Instant::now()).is_none(),
            "a disbelieved denial was stored"
        );
    }

    /// A shortened name the mode disbelieved is not asked again. The next name under it goes to
    /// the zone whole at once, which saves the query a packet capture showed going out for
    /// every new name.
    #[tokio::test]
    async fn relaxed_does_not_ask_a_disbelieved_name_again() {
        let ([_root, _com, example], namespace) = three_zones(&["b.example.com"]).await;
        let (namespace, _) = minimising(namespace, Mode::Relaxed);

        let first = namespace
            .resolve("a.b.example.com", RecordType::A)
            .await
            .unwrap();
        assert_eq!(first.rcode(), Rcode::NOERROR);
        // The zone holds `a.b.example.com` alone, so this one is denied, by the whole name.
        let second = namespace
            .resolve("c.b.example.com", RecordType::A)
            .await
            .unwrap();
        assert_eq!(second.rcode(), Rcode::NXDOMAIN);

        assert_eq!(
            names_in(&example.1),
            ["b.example.com", "a.b.example.com", "c.b.example.com"]
        );
    }

    /// The log of a walk in `relaxed` mode whose zone server writes every question back in
    /// another case, with `store_names` as given, at `debug`. The shortened name of the zone
    /// fails, so both the warning of the mismatch and the line of the fallback are written.
    async fn log_of_a_shortened_name_in_another_case(store_names: bool) -> String {
        use crate::scripted::{Act, Scripted, logged};
        let root = zone_server(".", ROOT_CHILDREN, &[], &[]).await;
        let com = zone_server("com", COM_CHILDREN, &[], &[]).await;
        let example = Scripted::serve(Box::new(|_, _, _| Act::Flipped([203, 0, 113, 1]))).await;
        let mut namespace = Namespace::new(&[(ip(1), &root.0), (ip(2), &com.0)], Limits::default());
        namespace.iteration.client = UpstreamClient::new()
            .with_timeout(Duration::from_millis(300))
            .with_case_randomisation(true);
        namespace
            .iteration
            .routes
            .push((IpAddr::V4(ip(3)), example.address));
        let (namespace, _) = minimising(namespace, Mode::Relaxed);
        let request = Request {
            store_names,
            ..Request::new(Question {
                name: name("a.b.example.com"),
                qtype: RecordType::A,
                qclass: Class::IN,
            })
        };
        logged(tracing::Level::DEBUG, async {
            let _ = namespace
                .iteration
                .resolve(&request, Instant::now() + Duration::from_secs(3))
                .await;
        })
        .await
    }

    /// With `store_names` on, the warning of a reply in another case and the debug line of the
    /// fallback name the shortened name, as they did before the switch reached the walk.
    /// Break: build the shortened request without the switch of the client's request.
    #[tokio::test]
    async fn a_shortened_name_in_another_case_is_named_with_store_names_on() {
        let log = log_of_a_shortened_name_in_another_case(true).await;
        assert!(log.contains("changed the case of the question"), "{log}");
        assert!(log.contains("a shortened name failed"), "{log}");
        assert!(log.contains("name=b.example.com"), "{log}");
    }

    /// With `store_names` off, both lines are written and neither names the shortened name.
    /// Break: log `child` whatever the request says.
    #[tokio::test]
    async fn a_shortened_name_in_another_case_is_not_named_with_store_names_off() {
        let log = log_of_a_shortened_name_in_another_case(false).await;
        assert!(log.contains("changed the case of the question"), "{log}");
        assert!(log.contains("a shortened name failed"), "{log}");
        assert!(!log.contains("b.example.com"), "{log}");
        assert!(!log.contains("name="), "{log}");
    }

    /// A reload keeps the disbelieved names where the store of zone cuts is the same, and a
    /// new store starts without them. Found by review.
    #[test]
    fn a_reload_keeps_the_disbelieved_names_of_the_same_store() {
        let store = Arc::new(Delegations::default());
        let walk = |delegations: &Arc<Delegations>| {
            Iteration::new(
                UpstreamClient::new(),
                Arc::clone(delegations),
                Limits::default(),
            )
        };
        let before = walk(&store);
        let until = std::time::Instant::now() + Duration::from_secs(60);
        before
            .disbelieved
            .note(&name("example.com"), &name("b.example.com"), until);
        let holds = |iteration: &Iteration| {
            iteration.disbelieved.holds(
                &name("example.com"),
                &name("b.example.com"),
                std::time::Instant::now(),
            )
        };
        assert!(holds(&walk(&store).keeping(&before)), "the same store");
        let other = Arc::new(Delegations::default());
        assert!(!holds(&walk(&other).keeping(&before)), "a new store");
    }

    /// The same zone fails in `strict` mode, which is the trade the mode names. The denial is
    /// believed and stored, so a later name below it sends nothing.
    #[tokio::test]
    async fn strict_believes_the_denial_and_stores_it() {
        let ([_root, _com, example], namespace) = three_zones(&["b.example.com"]).await;
        let (namespace, _) = minimising(namespace, Mode::Strict);

        let reply = namespace
            .resolve("a.b.example.com", RecordType::A)
            .await
            .unwrap();
        let asked = names_in(&example.1).len();
        let below = namespace
            .resolve("c.b.example.com", RecordType::A)
            .await
            .unwrap();

        assert_eq!(reply.rcode(), Rcode::NXDOMAIN);
        assert_eq!(below.rcode(), Rcode::NXDOMAIN);
        assert_eq!(
            names_in(&example.1).len(),
            asked,
            "the cached denial answered"
        );
        // The SOA of the cached denial, with the time that is left of the 60 seconds its
        // MINIMUM gave it, and not the 300 of its own TTL. Its fields are as they arrived.
        let soa = &below.authorities[0];
        assert_eq!(soa.name, name("example.com"));
        assert!(
            (1..=60).contains(&soa.ttl.seconds()),
            "the time left, {}",
            soa.ttl.seconds()
        );
        assert!(
            matches!(&soa.rdata, RData::Soa(fields) if fields.minimum == 60 && fields.serial == 1),
            "{soa:?}"
        );
    }

    /// The denial the cache holds for a shortened name, as the walk reads it: with an SOA,
    /// the SOA with the time left; a bare denial, no SOA. Neither carries its stored proof.
    #[test]
    fn a_cached_denial_sets_the_ttl_of_its_soa_where_it_has_one() {
        let child = name("b.example.com");
        let left = ttl(17);
        let with_soa = gone_of(&child, tadoru_core::Denial::new(soa("example.com")), left);
        assert_eq!(with_soa.name, child);
        assert_eq!(with_soa.kind, DenialKind::NoName);
        let set = with_soa.soa.as_ref().expect("its SOA");
        assert_eq!(set.name(), &name("example.com"));
        assert_eq!(set.ttl(), left);
        assert!(with_soa.evidence.is_empty());

        let bare = gone_of(&child, tadoru_core::Denial::bare(), left);
        assert_eq!(bare.name, child);
        assert_eq!(bare.kind, DenialKind::NoName);
        assert_eq!(bare.soa, None);
        assert!(bare.evidence.is_empty());
        // The walk answers it with no SOA in the authority section.
        let request = Request::new(Question {
            name: name("a.b.example.com"),
            qtype: RecordType::A,
            qclass: Class::IN,
        });
        let reply = reply_of(
            &request,
            Resolved::Denial {
                denial: bare,
                records: Vec::new(),
            },
        );
        assert_eq!(reply.rcode(), Rcode::NXDOMAIN);
        assert!(reply.authorities.is_empty(), "{:?}", reply.authorities);
    }

    /// One fallback per resolution, across its restarts. After a fallback the walk stops
    /// shortening that name, as it does after any NOERROR. An alias starts the schedule again
    /// for the target, and a second denial there is believed rather than turned into a second
    /// whole name on the wire.
    #[tokio::test]
    async fn a_resolution_falls_back_once_across_its_restarts() {
        let root = zone_server(".", ROOT_CHILDREN, &[], &[]).await;
        // Denies `example.com` alone, and refers the whole name.
        let com = FakeServer::serve(Box::new(|query| {
            let (qname, _) = asked(query);
            Some(match qname.as_str() {
                "example.com" => nxdomain(query, "com"),
                _ => referral(query, "example.com", &[("ns.example.com", Some(ip(3)))]),
            })
        }))
        .await;
        let example = FakeServer::serve(Box::new(|query| {
            Some(answer(
                query,
                vec![cname("www.example.com", "www.other.org")],
            ))
        }))
        .await;
        let namespace = Namespace::new(
            &[(ip(1), &root.0), (ip(2), &com), (ip(3), &example)],
            Limits::default(),
        );
        let (namespace, _) = minimising(namespace, Mode::Relaxed);

        let reply = namespace
            .resolve("www.example.com", RecordType::A)
            .await
            .unwrap();

        assert_eq!(
            com.queries(),
            2,
            "the shortened name, then the one fallback"
        );
        // The restart at www.other.org shortens again, and the root denies `org`. With the
        // fallback spent, that denial answers, and the root never hears the whole target.
        assert_eq!(names_in(&root.1), ["com", "org"]);
        assert_eq!(reply.rcode(), Rcode::NXDOMAIN);
        assert_eq!(
            reply.answers,
            vec![cname("www.example.com", "www.other.org")]
        );
    }

    /// A DNAME met by a shortened query rewrites the name the walk resolves as well, so the
    /// walk restarts at the rewritten name. The client's answer holds the DNAME and the CNAME
    /// it implies for the name the client asked about.
    #[tokio::test]
    async fn a_dname_met_by_a_shortened_query_restarts_the_walk() {
        let root = zone_server(".", ROOT_CHILDREN, &[], &[]).await;
        let com = zone_server("com", COM_CHILDREN, &[], &[]).await;
        let example = FakeServer::serve(Box::new(|query| {
            Some(answer(query, vec![dname("example.com", "example.net")]))
        }))
        .await;
        let namespace = Namespace::new(
            &[(ip(1), &root.0), (ip(2), &com.0), (ip(3), &example)],
            Limits::default(),
        );
        let (namespace, _) = minimising(namespace, Mode::Strict);

        let reply = namespace
            .resolve("a.b.example.com", RecordType::A)
            .await
            .unwrap();

        assert_eq!(
            reply.answers,
            vec![
                dname("example.com", "example.net"),
                cname("a.b.example.com", "a.b.example.net"),
            ]
        );
        // The restart asks the root about `net`, which this fixture's root denies.
        assert_eq!(names_in(&root.1), ["com", "net"]);
        assert_eq!(example.queries(), 1, "the shortened name alone");
    }

    /// A DNAME met by a shortened query that rewrites the name into the name of a forward ends the
    /// walk there, as an alias does: the answer holds the DNAME and its CNAME, and the root never
    /// hears the rewritten name. Break: drop the hand-off after the inner loop of `walk`, and the
    /// root hears `net`.
    #[tokio::test]
    async fn a_dname_of_a_shortened_query_into_a_forward_stops_the_walk() {
        let root = zone_server(".", ROOT_CHILDREN, &[], &[]).await;
        let com = zone_server("com", COM_CHILDREN, &[], &[]).await;
        let example = FakeServer::serve(Box::new(|query| {
            Some(answer(query, vec![dname("example.com", "example.net")]))
        }))
        .await;
        let mut namespace = Namespace::new(
            &[(ip(1), &root.0), (ip(2), &com.0), (ip(3), &example)],
            Limits::default(),
        );
        namespace.iteration = namespace
            .iteration
            .with_forwarded(vec![name("example.net")]);
        let (namespace, _) = minimising(namespace, Mode::Strict);

        let reply = namespace
            .resolve("a.b.example.com", RecordType::A)
            .await
            .unwrap();

        assert_eq!(
            reply.answers,
            vec![
                dname("example.com", "example.net"),
                cname("a.b.example.com", "a.b.example.net"),
            ]
        );
        assert_eq!(names_in(&root.1), ["com"]);
    }

    /// A shortened name the cache says exists needs no query, and the walk goes on shortening
    /// from it (RFC 9156 section 3, step 5 back to step 3). Found by review.
    #[tokio::test]
    async fn a_cached_name_is_skipped_rather_than_asked() {
        let ([_root, _com, example], namespace) = three_zones(&[]).await;
        let (namespace, cache) = minimising(namespace, Mode::Strict);
        cache.insert(
            Generation::INITIAL,
            RecordSet::new(vec![a("b.example.com", Ipv4Addr::new(203, 0, 113, 9))]).unwrap(),
            tadoru_core::Kept::UNCHECKED,
            std::time::Instant::now(),
        );

        namespace
            .resolve("x.a.b.example.com", RecordType::A)
            .await
            .unwrap();

        let asked = names_in(&example.1);
        assert!(!asked.contains(&String::from("b.example.com")), "{asked:?}");
        assert_eq!(asked.first().map(String::as_str), Some("a.b.example.com"));
    }

    /// The fallback sends the whole name to the zone that denied a shortened one, and the
    /// shortening starts again below it, so the zones below still hear one label at a time.
    /// Found by review.
    #[tokio::test]
    async fn shortening_resumes_below_a_zone_that_needed_the_fallback() {
        let root = zone_server(".", ROOT_CHILDREN, &[], &[]).await;
        let com = FakeServer::serve(Box::new(|query| {
            let (qname, _) = asked(query);
            Some(match qname.as_str() {
                "example.com" => nxdomain(query, "com"),
                _ => referral(query, "example.com", &[("ns.example.com", Some(ip(3)))]),
            })
        }))
        .await;
        let example = zone_server("example.com", &[], &["a.b.example.com"], &[]).await;
        let namespace = Namespace::new(
            &[(ip(1), &root.0), (ip(2), &com), (ip(3), &example.0)],
            Limits::default(),
        );
        let (namespace, _) = minimising(namespace, Mode::Relaxed);

        let reply = namespace
            .resolve("a.b.example.com", RecordType::A)
            .await
            .unwrap();

        assert_eq!(reply.rcode(), Rcode::NOERROR);
        assert_eq!(names_in(&example.1), ["b.example.com", "a.b.example.com"]);
    }

    /// A DS question is shortened like any other, and the real question goes to the parent of
    /// the name, which holds the DS records.
    #[tokio::test]
    async fn a_ds_question_goes_to_the_parent() {
        let root = zone_server(".", ROOT_CHILDREN, &[], &[]).await;
        let com = zone_server("com", COM_CHILDREN, &[], &[]).await;
        let example = zone_server("example.com", &[], &["www.example.com"], &[]).await;
        let namespace = Namespace::new(
            &[(ip(1), &root.0), (ip(2), &com.0), (ip(3), &example.0)],
            Limits::default(),
        );
        let (namespace, _) = minimising(namespace, Mode::Strict);

        let _ = namespace.resolve("www.example.com", RecordType::DS).await;

        assert_eq!(names_in(&root.1), ["com"]);
        assert_eq!(names_in(&com.1), ["example.com"]);
        assert_eq!(
            *example.1.lock().unwrap(),
            [(String::from("www.example.com"), RecordType::DS)]
        );
    }
}

mod unwalkable {
    use super::*;

    /// The root's referral to the two servers of `example.com`, at ip(6) and ip(3).
    async fn root() -> FakeServer {
        FakeServer::serve(Box::new(|query| {
            Some(referral(
                query,
                "example.com",
                &[
                    ("ns1.example.com", Some(ip(6))),
                    ("ns2.example.com", Some(ip(3))),
                ],
            ))
        }))
        .await
    }

    /// A server whose answer for every name is an alias that owns an address as well.
    async fn crowded() -> FakeServer {
        FakeServer::serve(Box::new(|query| {
            let (qname, _) = asked(query);
            Some(answer(
                query,
                vec![
                    cname(&qname, "t.example.com"),
                    a(&qname, Ipv4Addr::new(198, 51, 100, 1)),
                    a("t.example.com", Ipv4Addr::new(198, 51, 100, 2)),
                ],
            ))
        }))
        .await
    }

    /// A server of a zone whose answer is an alias that owns an address too is a server that
    /// said nothing useful, read on the reply as it arrived, before the reader keeps the alias
    /// and drops the address. The next server of the zone answers. The broken server is asked,
    /// and its answer reaches neither the client nor the store. Found by review.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_crowded_answer_asks_the_next_server_of_the_zone() {
        let (root, broken, example) = (root().await, crowded().await, example_com().await);
        let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
        let handle = recorder.handle();
        // A fresh namespace each round, so no store answers, until the order of the servers has
        // put the broken one first.
        for round in 0..40 {
            let namespace = Namespace::new(
                &[(ip(1), &root), (ip(6), &broken), (ip(3), &example)],
                Limits::default(),
            );
            let resolved = metrics::with_local_recorder(&recorder, || {
                tokio::task::block_in_place(|| {
                    tokio::runtime::Handle::current()
                        .block_on(namespace.resolve("www.example.com", RecordType::A))
                })
            })
            .unwrap();
            assert_eq!(
                resolved.answers,
                vec![a("www.example.com", Ipv4Addr::new(203, 0, 113, 1))],
                "round {round}"
            );
            if broken.queries() > 0 {
                break;
            }
        }
        assert!(broken.queries() > 0, "the broken server was never asked");
        assert!(
            handle
                .render()
                .contains("dns_unwalkable_answers_total{fault=\"crowded\"} 1"),
            "{}",
            handle.render()
        );
    }

    /// Where every server of the zone sends such an answer, the walk fails as a zone that said
    /// nothing useful does, and says why. The failure is the network's, so it is cached.
    #[tokio::test]
    async fn a_zone_of_crowded_answers_ends_unwalkable() {
        let (root, one, two) = (root().await, crowded().await, crowded().await);
        let namespace = Namespace::new(
            &[(ip(1), &root), (ip(6), &one), (ip(3), &two)],
            Limits::default(),
        );
        let error = namespace
            .resolve("www.example.com", RecordType::A)
            .await
            .unwrap_err();
        assert!(
            matches!(&error, IterationError::Unwalkable { zone } if *zone == name("example.com")),
            "{error:?}"
        );
        assert!(error.is_network());
        assert_eq!(error.label(), "unwalkable");
        assert_eq!((one.queries(), two.queries()), (1, 1));
    }

    /// The records of an alias that owns an address too, for `qname`.
    fn crowded_at(qname: &str) -> Vec<Record<'static>> {
        vec![
            cname(qname, "t.example.com"),
            a(qname, Ipv4Addr::new(198, 51, 100, 1)),
            a("t.example.com", Ipv4Addr::new(198, 51, 100, 2)),
        ]
    }

    /// The clean answer for `qname`.
    fn clean_at(qname: &str) -> Vec<Record<'static>> {
        vec![a(qname, Ipv4Addr::new(203, 0, 113, 1))]
    }

    /// What a server of [`gated`] waits for and says. `asked` is told when a query arrives,
    /// `replied` once its reply is sent, and the reply waits for `release` where there is one,
    /// and for `gap` after it.
    struct Signals {
        asked: Arc<tokio::sync::Notify>,
        release: Option<Arc<tokio::sync::Notify>>,
        gap: Duration,
        replied: Arc<tokio::sync::Notify>,
    }

    /// A server that answers each query with `records` of the name asked, when its signals let
    /// it. Two such servers order their replies by what the other did, and not by a clock.
    async fn gated(records: fn(&str) -> Vec<Record<'static>>, signals: Signals) -> FakeServer {
        let socket = Arc::new(UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap());
        let address = socket.local_addr().unwrap();
        let queries = Arc::new(AtomicUsize::new(0));
        let counted = Arc::clone(&queries);
        let signals = Arc::new(signals);
        let udp = tokio::spawn(async move {
            let mut buffer = vec![0u8; 4096];
            while let Ok((len, from)) = socket.recv_from(&mut buffer).await {
                let Ok(query) = Message::parse(&buffer[..len]) else {
                    continue;
                };
                counted.fetch_add(1, Ordering::SeqCst);
                signals.asked.notify_one();
                let (qname, _) = asked(&query);
                let mut wire = Vec::new();
                answer(&query, records(&qname)).write(&mut wire).unwrap();
                let (socket, signals) = (Arc::clone(&socket), Arc::clone(&signals));
                tokio::spawn(async move {
                    if let Some(release) = &signals.release {
                        release.notified().await;
                    }
                    tokio::time::sleep(signals.gap).await;
                    let _ = socket.send_to(&wire, from).await;
                    signals.replied.notify_one();
                });
            }
        });
        FakeServer {
            socket: address,
            queries,
            tasks: [udp, tokio::spawn(async {})],
        }
    }

    /// A hedge reads a reply whose alias chain cannot be walked as no answer, in either order.
    /// Where the crowded reply comes from the lead, the walk waits for the second address, and
    /// where it comes from the second, the walk waits for the lead. Each server is asked once,
    /// and the clean answer is the one read. The first version called the crowded reply useful
    /// because the reader keeps the alias and drops the rest, so it won the race, the walk then
    /// refused it, the clean server was booked as asked, and the zone failed. Found by review.
    ///
    /// The order of the replies is held by signals, not by a clock. The crowded lead replies
    /// once the hedge asked the second address, and the clean second after the lead's reply.
    /// The crowded second replies at once, and the clean lead after it. The timeout is five
    /// seconds, so no reply is late. The gap of 50 milliseconds only lets the first reply be
    /// read before the second arrives, which is what the first version failed on. The test
    /// passes in any order of arrival. The first version of the test held the order with delays
    /// of 30 milliseconds. Found by review.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_crowded_reply_wins_no_hedge_in_either_order() {
        let gap = Duration::from_millis(50);
        for crowded_leads in [true, false] {
            let root = root().await;
            let [lead_asked, lead_replied, second_asked, second_replied] =
                std::array::from_fn(|_| Arc::new(tokio::sync::Notify::new()));
            let (lead, second) = match crowded_leads {
                true => (
                    gated(
                        crowded_at,
                        Signals {
                            asked: lead_asked,
                            release: Some(Arc::clone(&second_asked)),
                            gap: Duration::ZERO,
                            replied: Arc::clone(&lead_replied),
                        },
                    )
                    .await,
                    gated(
                        clean_at,
                        Signals {
                            asked: second_asked,
                            release: Some(lead_replied),
                            gap,
                            replied: second_replied,
                        },
                    )
                    .await,
                ),
                false => (
                    gated(
                        clean_at,
                        Signals {
                            asked: lead_asked,
                            release: Some(Arc::clone(&second_replied)),
                            gap,
                            replied: lead_replied,
                        },
                    )
                    .await,
                    gated(
                        crowded_at,
                        Signals {
                            asked: second_asked,
                            release: None,
                            gap: Duration::ZERO,
                            replied: second_replied,
                        },
                    )
                    .await,
                ),
            };
            let mut namespace = Namespace::new(
                &[(ip(1), &root), (ip(6), &lead), (ip(3), &second)],
                Limits::default(),
            );
            namespace.iteration.client = UpstreamClient::new().with_timeout(Duration::from_secs(5));
            // The lead, ns1 at ip(6), is hedged after 30 milliseconds, three times its average.
            let now = std::time::Instant::now();
            let health = &namespace.iteration.health;
            health.record(IpAddr::V4(ip(6)), Duration::from_millis(10), now);
            health.record(IpAddr::V4(ip(3)), Duration::from_millis(20), now);

            let resolved = namespace
                .resolve("www.example.com", RecordType::A)
                .await
                .unwrap_or_else(|error| panic!("crowded lead {crowded_leads}: {error:?}"));

            assert_eq!(
                resolved.answers,
                clean_at("www.example.com"),
                "crowded lead {crowded_leads}"
            );
            assert_eq!(
                (lead.queries(), second.queries()),
                (1, 1),
                "crowded lead {crowded_leads}"
            );
        }
    }

    /// A reply is walked as far as the reader reads it. A target outside the zone is where the
    /// walk asks again, so what the reply says about it is not read, and a crowded name there
    /// costs nothing: the server of that zone answers it. A question for every type reads the
    /// name of an ordinary CNAME alone, so a crowded name behind it costs nothing either. The
    /// first version read every name the reply held, and failed the zone over records the reader
    /// never read. Found by review.
    #[tokio::test]
    async fn a_reply_is_walked_as_far_as_the_reader_reads_it() {
        let root = FakeServer::serve(Box::new(|query| {
            let (qname, _) = asked(query);
            Some(match qname.ends_with("other.test") {
                true => referral(query, "other.test", &[("ns.other.test", Some(ip(3)))]),
                false => referral(query, "example.com", &[("ns1.example.com", Some(ip(6)))]),
            })
        }))
        .await;
        let example = FakeServer::serve(Box::new(|query| {
            let (qname, qtype) = asked(query);
            Some(match qtype {
                RecordType::ANY => answer(
                    query,
                    vec![
                        cname(&qname, "t.example.com"),
                        cname("t.example.com", "u.example.com"),
                        a("t.example.com", Ipv4Addr::new(198, 51, 100, 2)),
                    ],
                ),
                _ => answer(
                    query,
                    vec![
                        cname(&qname, "www.other.test"),
                        cname("www.other.test", "x.test"),
                        a("www.other.test", Ipv4Addr::new(198, 51, 100, 9)),
                    ],
                ),
            })
        }))
        .await;
        let other = FakeServer::serve(Box::new(|query| {
            Some(answer(
                query,
                vec![a("www.other.test", Ipv4Addr::new(203, 0, 113, 7))],
            ))
        }))
        .await;
        let namespace = Namespace::new(
            &[(ip(1), &root), (ip(6), &example), (ip(3), &other)],
            Limits::default(),
        );

        let resolved = namespace
            .resolve("www.example.com", RecordType::A)
            .await
            .unwrap();
        assert_eq!(
            resolved.answers,
            vec![
                cname("www.example.com", "www.other.test"),
                a("www.other.test", Ipv4Addr::new(203, 0, 113, 7)),
            ]
        );
        let any = namespace
            .resolve("www.example.com", RecordType::ANY)
            .await
            .unwrap();
        assert_eq!(any.answers, vec![cname("www.example.com", "t.example.com")]);
    }
}

mod selection {
    use super::*;

    /// A zone whose every server stayed silent is failing, and while the mark lasts no query
    /// about a name in it goes to the zone, its parent or the root, even after its delegation
    /// died (RFC 9520 section 3.3). A sibling under the same parent still resolves.
    #[tokio::test]
    async fn a_failed_zone_sends_nothing_to_its_ancestors() {
        let root = FakeServer::serve(Box::new(|query| {
            Some(referral(query, "com", &[("ns.com", Some(ip(2)))]))
        }))
        .await;
        let com = FakeServer::serve(Box::new(|query| {
            let (qname, _) = asked(query);
            let mut message = match qname.ends_with("other.com") {
                true => referral(query, "other.com", &[("ns1.other.com", Some(ip(4)))]),
                false => referral(query, "example.com", &[("ns1.example.com", Some(ip(6)))]),
            };
            for record in message
                .authorities
                .iter_mut()
                .chain(message.additionals.iter_mut())
            {
                record.ttl = ttl(1);
            }
            Some(message)
        }))
        .await;
        let dead = FakeServer::serve(Box::new(|_| None)).await;
        let other = FakeServer::serve(Box::new(|query| {
            Some(answer(
                query,
                vec![a("www.other.com", Ipv4Addr::new(203, 0, 113, 9))],
            ))
        }))
        .await;
        let namespace = Namespace::new(
            &[
                (ip(1), &root),
                (ip(2), &com),
                (ip(6), &dead),
                (ip(4), &other),
            ],
            Limits::default(),
        );

        let error = namespace
            .resolve("www.example.com", RecordType::A)
            .await
            .unwrap_err();
        assert!(error.is_network(), "{error:?}");
        let (to_root, to_com, to_dead) = (root.queries(), com.queries(), dead.queries());

        // The child's delegation dies, and the closest zone the store knows is `com` again.
        tokio::time::sleep(Duration::from_millis(1100)).await;
        let again = namespace
            .resolve("mail.example.com", RecordType::A)
            .await
            .unwrap_err();
        assert!(again.is_network(), "{again:?}");
        assert_eq!(root.queries(), to_root);
        assert_eq!(com.queries(), to_com, "the parent hears nothing");
        assert_eq!(dead.queries(), to_dead);

        let sibling = namespace
            .resolve("www.other.com", RecordType::A)
            .await
            .unwrap();
        assert_eq!(sibling.rcode(), Rcode::NOERROR);
        assert!(com.queries() > to_com, "the parent answers for a sibling");
    }

    /// A zone with a dead server and a live one pays the timeout once. The dead server has
    /// no sample and leads the first choice, its timeout is its sample, and every later
    /// resolution goes to the server that answered. The arrival order asked the dead one
    /// first every time.
    #[tokio::test]
    async fn a_silent_server_is_asked_once_and_then_passed_over() {
        let root = FakeServer::serve(Box::new(|query| {
            Some(referral(
                query,
                "example.com",
                &[
                    ("ns1.example.com", Some(ip(6))),
                    ("ns2.example.com", Some(ip(3))),
                ],
            ))
        }))
        .await;
        let dead = FakeServer::serve(Box::new(|_| None)).await;
        let example = example_com().await;
        let namespace = Namespace::new(
            &[(ip(1), &root), (ip(6), &dead), (ip(3), &example)],
            Limits::default(),
        );

        for _ in 0..5 {
            let reply = namespace
                .resolve("www.example.com", RecordType::A)
                .await
                .unwrap();
            assert_eq!(reply.rcode(), Rcode::NOERROR);
        }

        assert_eq!(dead.queries(), 1);
        assert_eq!(example.queries(), 5);
        let health = &namespace.iteration.health;
        assert_eq!(
            health.latency(IpAddr::V4(ip(6))),
            Some(Duration::from_millis(300)),
            "the timeout is the sample"
        );
        assert!(health.latency(IpAddr::V4(ip(3))).is_some());
    }

    /// A server that answers without authority for the zone it was asked about is lame. It is
    /// marked for that zone, and the next resolutions do not ask it (RFC 4697 section 2.2.1).
    /// A hundred resolutions pass the explore turns, which would ask it again if the mark
    /// were only a slow sample.
    #[tokio::test]
    async fn a_lame_server_is_left_alone() {
        let root = FakeServer::serve(Box::new(|query| {
            Some(referral(
                query,
                "example.com",
                &[
                    ("ns1.example.com", Some(ip(6))),
                    ("ns2.example.com", Some(ip(3))),
                ],
            ))
        }))
        .await;
        let lame = FakeServer::serve(Box::new(|query| Some(reply(query, false)))).await;
        let example = example_com().await;
        let namespace = Namespace::new(
            &[(ip(1), &root), (ip(6), &lame), (ip(3), &example)],
            Limits::default(),
        );

        for _ in 0..100 {
            namespace
                .resolve("www.example.com", RecordType::A)
                .await
                .unwrap();
        }

        assert_eq!(lame.queries(), 1);
        let health = &namespace.iteration.health;
        let now = std::time::Instant::now();
        let interval = Iteration::DEFAULT_LAME_INTERVAL;
        assert!(health.lame(&name("example.com"), IpAddr::V4(ip(6)), now, interval));
        assert!(!health.lame(&name("example.com"), IpAddr::V4(ip(3)), now, interval));
    }

    /// A zone whose every server is lame is asked anyway, because a server can be lame for
    /// one type and serve another (RFC 4074).
    #[tokio::test]
    async fn a_zone_of_lame_servers_is_asked_anyway() {
        let root = FakeServer::serve(Box::new(|query| {
            Some(referral(
                query,
                "example.com",
                &[("ns1.example.com", Some(ip(6)))],
            ))
        }))
        .await;
        let lame = FakeServer::serve(Box::new(|query| Some(reply(query, false)))).await;
        let namespace = Namespace::new(&[(ip(1), &root), (ip(6), &lame)], Limits::default());

        for _ in 0..2 {
            let error = namespace
                .resolve("www.example.com", RecordType::A)
                .await
                .unwrap_err();
            assert!(error.is_network(), "{error:?}");
        }

        assert_eq!(lame.queries(), 2);
    }

    /// A dead server rests after three silent exchanges in a row. Over a hundred resolutions
    /// it is asked on its first choice and on two explore turns, and then it is left alone
    /// for the rest of the minute. Without the rest it is asked eleven times.
    #[tokio::test]
    async fn a_dead_server_rests_after_three_silences() {
        let root = FakeServer::serve(Box::new(|query| {
            Some(referral(
                query,
                "example.com",
                &[
                    ("ns1.example.com", Some(ip(6))),
                    ("ns2.example.com", Some(ip(3))),
                ],
            ))
        }))
        .await;
        let dead = FakeServer::serve(Box::new(|_| None)).await;
        let example = example_com().await;
        let mut namespace = Namespace::new(
            &[(ip(1), &root), (ip(6), &dead), (ip(3), &example)],
            Limits::default(),
        );
        // No hedge. On a loaded machine the live server's reply comes later than three times
        // its average, a hedge then asks the dead one, and the count this test holds goes past
        // three for a reason that is not the rest.
        namespace.iteration = namespace.iteration.clone().with_hedge(false);

        for _ in 0..100 {
            namespace
                .resolve("www.example.com", RecordType::A)
                .await
                .unwrap();
        }

        assert_eq!(dead.queries(), 3);
        assert!(
            namespace
                .iteration
                .health
                .resting(IpAddr::V4(ip(6)), std::time::Instant::now())
        );
    }

    /// A name server named outside its zone with no address takes the explore turns, and a
    /// lookup of it that finds nothing keeps it out of them for a while. Over a hundred
    /// resolutions the broken name is looked up on one turn, not on ten.
    #[tokio::test]
    async fn a_name_whose_lookup_fails_is_looked_up_once() {
        let lookups = Arc::new(AtomicUsize::new(0));
        let counted = Arc::clone(&lookups);
        let root = FakeServer::serve(Box::new(move |query| {
            let (qname, _) = asked(query);
            Some(match qname.as_str() {
                "ns.broken.net" => {
                    counted.fetch_add(1, Ordering::SeqCst);
                    nxdomain(query, ".")
                }
                _ => referral(
                    query,
                    "example.com",
                    &[("ns1.example.com", Some(ip(3))), ("ns.broken.net", None)],
                ),
            })
        }))
        .await;
        let example = example_com().await;
        let namespace = Namespace::new(&[(ip(1), &root), (ip(3), &example)], Limits::default());

        for _ in 0..100 {
            namespace
                .resolve("www.example.com", RecordType::A)
                .await
                .unwrap();
        }

        let looked = lookups.load(Ordering::SeqCst);
        assert!((1..=2).contains(&looked), "{looked} lookups");
    }

    /// A server that answers SERVFAIL at once is worth what a silent one is worth. Its quick
    /// reply was otherwise the fastest sample, and it led nine turns in ten. Found by review.
    #[tokio::test]
    async fn a_server_that_fails_at_once_is_not_the_fastest() {
        let root = FakeServer::serve(Box::new(|query| {
            Some(referral(
                query,
                "example.com",
                &[
                    ("ns1.example.com", Some(ip(6))),
                    ("ns2.example.com", Some(ip(3))),
                ],
            ))
        }))
        .await;
        let broken = FakeServer::serve(Box::new(|query| {
            let mut failed = reply(query, false);
            failed.set_rcode(Rcode::SERVFAIL);
            Some(failed)
        }))
        .await;
        let example = example_com().await;
        let mut namespace = Namespace::new(
            &[(ip(1), &root), (ip(6), &broken), (ip(3), &example)],
            Limits::default(),
        );
        // No hedge. On a loaded machine the reply of `example` comes later than three times
        // its average, a hedge then asks the broken server as the second address, and the
        // count this test holds reads 2 for a reason that is not the order.
        namespace.iteration = namespace.iteration.clone().with_hedge(false);

        for _ in 0..5 {
            namespace
                .resolve("www.example.com", RecordType::A)
                .await
                .unwrap();
        }

        assert_eq!(broken.queries(), 1);
        assert_eq!(
            namespace.iteration.health.latency(IpAddr::V4(ip(6))),
            Some(Duration::from_millis(300)),
            "a useless reply is a sample at the timeout"
        );
    }
}

/// The family of the outbound network.
mod family {
    use super::*;

    const V6: &str = "2001:db8::3";

    /// A root that refers `example.com` to one server with an IPv4 and an IPv6 address.
    async fn dual_root() -> FakeServer {
        FakeServer::serve(Box::new(|query| {
            let mut message = referral(query, "example.com", &[("ns1.example.com", Some(ip(3)))]);
            message.additionals.push(Record::new(
                name("ns1.example.com"),
                Class::IN,
                ttl(3600),
                RData::Aaaa(V6.parse().unwrap()),
            ));
            Some(message)
        }))
        .await
    }

    async fn namespace(family: Family) -> (Namespace, [FakeServer; 3]) {
        let root = dual_root().await;
        let four = example_com().await;
        let six = example_com().await;
        let mut namespace = Namespace::new(&[(ip(1), &root), (ip(3), &four)], Limits::default());
        namespace
            .iteration
            .routes
            .push((V6.parse().unwrap(), six.socket));
        namespace.iteration = namespace.iteration.clone().with_family(family);
        (namespace, [root, four, six])
    }

    /// `enabled` asks both families of a server with no measurement, and both get a sample.
    #[tokio::test]
    async fn enabled_races_the_two_families_of_a_new_server() {
        let (namespace, [_root, four, six]) = namespace(Family::Enabled).await;
        let reply = namespace
            .resolve("www.example.com", RecordType::A)
            .await
            .unwrap();
        assert_eq!(reply.rcode(), Rcode::NOERROR);
        // The loser's query is on the wire when the answer comes back, and its fake server
        // counts it in a task of its own. On a loaded machine that task runs after this line,
        // so the count is awaited rather than read once.
        let until = std::time::Instant::now() + Duration::from_secs(2);
        while (four.queries(), six.queries()) != (1, 1) && std::time::Instant::now() < until {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!((four.queries(), six.queries()), (1, 1));
        // The sample itself rather than the next query's count. A loaded machine makes the
        // lead of the next query slow enough to hedge, and the count then says four.
        let health = &namespace.iteration.health;
        assert!(
            health.latency(IpAddr::V4(ip(3))).is_some(),
            "the IPv4 address has a sample"
        );
        assert!(
            health.latency(V6.parse().unwrap()).is_some(),
            "the IPv6 address has a sample"
        );
        // And the samples decide the next query: it is no longer a race of two families, but
        // an ordinary hedge that waits on the lead. Asked of the plan rather than of the
        // servers, because on a loaded machine that hedge fires too. Found by review.
        let now = std::time::Instant::now();
        let zone = namespace
            .iteration
            .delegations()
            .closest(&name("www.example.com"), RecordType::A, now)
            .unwrap();
        let iteration = &namespace.iteration;
        let servers = health.order_in(&zone, 0, now, iteration.lame_interval, Family::Enabled);
        let asking = Request::new(Question {
            name: name("www.example.com"),
            qtype: RecordType::A,
            qclass: Class::IN,
        });
        let walk = Walk::new(Limits::default());
        let plan = iteration
            .hedge_for(&servers, &walk, &asking, Query::Whole)
            .expect("a measured lead is hedged");
        // A second address with no datagram left of the question is not the hedge. Here it is
        // the only other address, so nothing hedges.
        let mut spent = Walk::new(Limits::default());
        spent.spend_on(
            iteration.socket(plan.second),
            &asking.question,
            crate::allowance::Used::of(&[(crate::UpstreamProtocol::Udp, 3)]),
        );
        assert!(
            iteration
                .hedge_for(&servers, &spent, &asking, Query::Whole)
                .is_none(),
            "a hedge to an address with no datagram left"
        );
        assert!(plan.after > Duration::ZERO, "{plan:?} is still a race");
    }

    /// A race whose IPv6 half never answers is charged the one query that half sent. The first
    /// version charged four for it, and a cold `www.msn.com` on a network without IPv6 reached
    /// the bound of 64 that way. The budget of the walk counts each send as it leaves, so the
    /// silent half costs the one it sent, inside a bound of eleven.
    #[tokio::test]
    async fn a_silent_family_is_charged_what_it_sent() {
        let root = FakeServer::serve(Box::new(|query| {
            let (qname, _) = asked(query);
            if qname.ends_with("example.org") {
                return Some(referral(
                    query,
                    "example.org",
                    &[("ns1.example.org", Some(ip(4)))],
                ));
            }
            let mut message = referral(query, "example.com", &[("ns1.example.com", Some(ip(3)))]);
            message.additionals.push(Record::new(
                name("ns1.example.com"),
                Class::IN,
                ttl(3600),
                RData::Aaaa(V6.parse().unwrap()),
            ));
            Some(message)
        }))
        .await;
        let com = FakeServer::serve(Box::new(|query| {
            Some(answer(
                query,
                vec![cname("www.example.com", "www.example.org")],
            ))
        }))
        .await;
        let silent = FakeServer::serve(Box::new(|_| None)).await;
        let org = FakeServer::serve(Box::new(|query| {
            Some(answer(
                query,
                vec![a("www.example.org", Ipv4Addr::new(192, 0, 2, 80))],
            ))
        }))
        .await;
        let mut namespace = Namespace::new(
            &[(ip(1), &root), (ip(3), &com), (ip(4), &org)],
            Limits {
                queries: 11,
                ..Limits::default()
            },
        );
        namespace
            .iteration
            .routes
            .push((V6.parse().unwrap(), silent.socket));

        let reply = namespace
            .resolve("www.example.com", RecordType::A)
            .await
            .unwrap();

        assert_eq!(reply.rcode(), Rcode::NOERROR);
        assert_eq!(reply.answers.len(), 2, "the alias and the address");
        assert_eq!(silent.queries(), 1, "the silent half was asked once");
    }

    /// `disabled` never sends to an IPv6 address, although the server has one.
    #[tokio::test]
    async fn disabled_never_sends_to_ipv6() {
        let (namespace, [_root, four, six]) = namespace(Family::Disabled).await;
        for _ in 0..3 {
            namespace
                .resolve("www.example.com", RecordType::A)
                .await
                .unwrap();
        }
        assert_eq!(six.queries(), 0);
        assert_eq!(four.queries(), 3);
    }

    /// `preferred` sends the first query of a new server over IPv6.
    #[tokio::test]
    async fn preferred_asks_ipv6_first() {
        let (namespace, [_root, four, six]) = namespace(Family::Preferred).await;
        namespace
            .resolve("www.example.com", RecordType::A)
            .await
            .unwrap();
        assert_eq!((four.queries(), six.queries()), (0, 1));
    }

    /// `preferred` falls back to IPv4 where the IPv6 address of a server is silent.
    #[tokio::test]
    async fn preferred_falls_back_to_ipv4() {
        let root = dual_root().await;
        let four = example_com().await;
        let six = FakeServer::serve(Box::new(|_| None)).await;
        let mut namespace = Namespace::new(&[(ip(1), &root), (ip(3), &four)], Limits::default());
        namespace
            .iteration
            .routes
            .push((V6.parse().unwrap(), six.socket));
        namespace.iteration = namespace.iteration.clone().with_family(Family::Preferred);
        let reply = namespace
            .resolve("www.example.com", RecordType::A)
            .await
            .unwrap();
        assert_eq!(reply.rcode(), Rcode::NOERROR);
        assert!(six.queries() >= 1, "IPv6 was asked first");
        assert_eq!(four.queries(), 1);
    }

    /// `preferred` looks up both families of a name server with no glue, so a silent IPv6
    /// address still leaves an IPv4 one to fall back to. Found by review.
    #[tokio::test]
    async fn preferred_looks_up_both_families() {
        let root = FakeServer::serve(Box::new(|query| {
            let (qname, _) = asked(query);
            Some(match qname.ends_with("provider.net") {
                true => referral(query, "provider.net", &[("ns.provider.net", Some(ip(5)))]),
                false => referral(query, "example.com", &[("ns.provider.net", None)]),
            })
        }))
        .await;
        let provider = FakeServer::serve(Box::new(|query| {
            Some(match asked(query) {
                (qname, RecordType::A) if qname == "ns.provider.net" => {
                    answer(query, vec![a("ns.provider.net", ip(3))])
                }
                (qname, RecordType::AAAA) if qname == "ns.provider.net" => answer(
                    query,
                    vec![Record::new(
                        name("ns.provider.net"),
                        Class::IN,
                        ttl(3600),
                        RData::Aaaa(V6.parse().unwrap()),
                    )],
                ),
                _ => nxdomain(query, "provider.net"),
            })
        }))
        .await;
        let four = example_com().await;
        let six = FakeServer::serve(Box::new(|_| None)).await;
        let mut namespace = Namespace::new(
            &[(ip(1), &root), (ip(5), &provider), (ip(3), &four)],
            Limits::default(),
        );
        namespace
            .iteration
            .routes
            .push((V6.parse().unwrap(), six.socket));
        namespace.iteration = namespace.iteration.clone().with_family(Family::Preferred);
        let reply = namespace
            .resolve("www.example.com", RecordType::A)
            .await
            .unwrap();
        assert_eq!(reply.rcode(), Rcode::NOERROR);
        assert!(six.queries() >= 1, "IPv6 was asked first");
        assert_eq!(four.queries(), 1);
    }

    /// `preferred` takes back the AAAA set of a name server where the A question then answers
    /// NXDOMAIN or an alias. The server is not asked, and the store keeps no address of it.
    /// Review found the set kept.
    #[tokio::test]
    async fn preferred_takes_back_an_address_that_the_other_family_denies() {
        for alias in [false, true] {
            let root = FakeServer::serve(Box::new(|query| {
                let (qname, _) = asked(query);
                Some(match qname.ends_with("provider.net") {
                    true => referral(query, "provider.net", &[("ns.provider.net", Some(ip(5)))]),
                    false => referral(query, "example.com", &[("ns.provider.net", None)]),
                })
            }))
            .await;
            let provider = FakeServer::serve(Box::new(move |query| {
                Some(match asked(query) {
                    (qname, RecordType::AAAA) if qname == "ns.provider.net" => answer(
                        query,
                        vec![Record::new(
                            name("ns.provider.net"),
                            Class::IN,
                            ttl(3600),
                            RData::Aaaa(V6.parse().unwrap()),
                        )],
                    ),
                    (qname, _) if alias => answer(query, vec![cname(&qname, "host.provider.net")]),
                    _ => nxdomain(query, "provider.net"),
                })
            }))
            .await;
            let six = example_com().await;
            let mut namespace =
                Namespace::new(&[(ip(1), &root), (ip(5), &provider)], Limits::default());
            namespace
                .iteration
                .routes
                .push((V6.parse().unwrap(), six.socket));
            namespace.iteration = namespace.iteration.clone().with_family(Family::Preferred);
            let failed = namespace.resolve("www.example.com", RecordType::A).await;
            assert!(failed.is_err(), "{alias}: {failed:?}");
            assert_eq!(six.queries(), 0, "{alias}");
            let now = std::time::Instant::now();
            let held = namespace
                .iteration
                .delegations()
                .closest(&name("www.example.com"), RecordType::A, now)
                .expect("the cut");
            assert_eq!(held.apex(), &name("example.com"));
            assert!(
                held.addresses().is_empty(),
                "{alias}: {:?}",
                held.addresses()
            );
        }
    }

    /// A namespace whose `example.com` is delegated to `ns.provider.net` with no glue, where the
    /// provider answers AAAA with [`V6`] and a TTL of `aaaa_ttl`, and A by `a`. The client waits
    /// two seconds for a reply.
    async fn provider_namespace(
        aaaa_ttl: u32,
        a: impl Fn(&Message<'_>) -> Option<Message<'static>> + Send + Sync + 'static,
    ) -> (Namespace, [FakeServer; 3]) {
        let root = FakeServer::serve(Box::new(|query| {
            let (qname, _) = asked(query);
            Some(match qname.ends_with("provider.net") {
                true => referral(query, "provider.net", &[("ns.provider.net", Some(ip(5)))]),
                false => referral(query, "example.com", &[("ns.provider.net", None)]),
            })
        }))
        .await;
        let provider = FakeServer::serve(Box::new(move |query| match asked(query) {
            (qname, RecordType::AAAA) if qname == "ns.provider.net" => Some(answer(
                query,
                vec![Record::new(
                    name("ns.provider.net"),
                    Class::IN,
                    ttl(aaaa_ttl),
                    RData::Aaaa(V6.parse().unwrap()),
                )],
            )),
            (qname, RecordType::A) if qname == "ns.provider.net" => a(query),
            _ => Some(nxdomain(query, "provider.net")),
        }))
        .await;
        let six = example_com().await;
        let mut namespace =
            Namespace::new(&[(ip(1), &root), (ip(5), &provider)], Limits::default());
        namespace
            .iteration
            .routes
            .push((V6.parse().unwrap(), six.socket));
        namespace.iteration.client = UpstreamClient::new().with_timeout(Duration::from_secs(2));
        namespace.iteration = namespace.iteration.clone().with_family(Family::Preferred);
        (namespace, [root, provider, six])
    }

    /// The AAAA set of the server of `example.com` in the store, where one is there.
    fn held_aaaa(namespace: &Namespace) -> Option<Known<RecordSet>> {
        let now = std::time::Instant::now();
        let held = namespace.iteration.delegations().closest(
            &name("www.example.com"),
            RecordType::A,
            now,
        )?;
        held.addresses()
            .iter()
            .find(|known| known.value().rtype() == RecordType::AAAA)
            .cloned()
    }

    /// `preferred` keeps the AAAA set of a name server where the A question then fails, because a
    /// failure denies nothing. Review found the set dropped, which left a server with IPv6
    /// alone out of reach.
    #[tokio::test]
    async fn preferred_keeps_an_address_where_the_other_family_fails() {
        let (namespace, _servers) = provider_namespace(3600, |_| None).await;
        let _ = namespace.resolve("www.example.com", RecordType::A).await;
        assert!(held_aaaa(&namespace).is_some(), "the AAAA set went");
    }

    /// Each set a lookup keeps lives from the time its reply arrived. Here the A reply comes a
    /// second and a half after the A question reached the provider, and the AAAA reply came
    /// before that question, so the AAAA set dies by the start of the A question plus its
    /// TTL of three seconds. Review found every set given the time of the last reply.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_kept_set_lives_from_its_own_arrival() {
        let asked: Arc<std::sync::Mutex<Option<std::time::Instant>>> = Arc::default();
        let started = Arc::clone(&asked);
        let (namespace, _servers) = provider_namespace(3, move |query| {
            started
                .lock()
                .unwrap()
                .get_or_insert_with(std::time::Instant::now);
            std::thread::sleep(Duration::from_millis(1500));
            Some(answer(query, vec![a("ns.provider.net", ip(3))]))
        })
        .await;
        let _ = namespace.resolve("www.example.com", RecordType::A).await;
        let held = held_aaaa(&namespace).expect("the AAAA set");
        let a_asked = asked.lock().unwrap().expect("the A question");
        assert!(
            held.expires_at() <= a_asked + Duration::from_secs(3),
            "the set lives {:?} past the A question",
            held.expires_at() - a_asked
        );
    }

    /// An A question that meets an alias at the name of the server takes back the AAAA set that
    /// came first, however the question then ends: a server named by an alias is not used.
    /// Here the alias loops on itself, or leads to a name whose lookup fails. The lookup stops
    /// at the alias rather than following it. Review found the set kept.
    #[tokio::test]
    async fn an_alias_at_a_server_takes_back_its_addresses_however_it_ends() {
        for target in ["ns.provider.net", "host.dead.test"] {
            let (namespace, [_root, provider, six]) = provider_namespace(3600, move |query| {
                Some(answer(query, vec![cname("ns.provider.net", target)]))
            })
            .await;
            let failed = namespace.resolve("www.example.com", RecordType::A).await;
            assert!(failed.is_err(), "{target}: {failed:?}");
            assert!(
                held_aaaa(&namespace).is_none(),
                "{target}: the AAAA set stayed"
            );
            assert_eq!(six.queries(), 0, "{target}");
            assert_eq!(provider.queries(), 2, "{target}: the alias was followed");
        }
    }

    /// A race is two sends, so a walk with room for one send left in its budget races
    /// nothing. The root costs one query of two, and a race needs two more.
    #[tokio::test]
    async fn both_sends_of_a_race_are_charged() {
        let root = dual_root().await;
        let four = example_com().await;
        let six = example_com().await;
        let mut namespace = Namespace::new(
            &[(ip(1), &root), (ip(3), &four)],
            Limits {
                queries: 2,
                ..Limits::default()
            },
        );
        namespace
            .iteration
            .routes
            .push((V6.parse().unwrap(), six.socket));
        let reply = namespace
            .resolve("www.example.com", RecordType::A)
            .await
            .unwrap();
        assert_eq!(reply.rcode(), Rcode::NOERROR);
        assert_eq!(four.queries() + six.queries(), 1, "one send, not a race");
    }
}

/// The outbound direction of EDNS Client Subnet.
mod subnet {
    use super::*;
    use dns_proto::{ClientSubnet, Edns};
    use std::sync::Mutex;

    type Seen = Arc<Mutex<Vec<Option<ClientSubnet>>>>;

    fn option_of(query: &Message<'_>) -> Option<ClientSubnet> {
        query
            .edns
            .as_ref()
            .and_then(Edns::client_subnet)
            .and_then(Result::ok)
    }

    /// A server that records the option each query carried and answers with `table`.
    async fn recording(
        table: impl Fn(&Message<'_>) -> Option<Message<'static>> + Send + Sync + 'static,
    ) -> (FakeServer, Seen) {
        let seen: Seen = Arc::default();
        let noted = Arc::clone(&seen);
        let server = FakeServer::serve(Box::new(move |query| {
            noted.lock().unwrap().push(option_of(query));
            table(query)
        }))
        .await;
        (server, seen)
    }

    /// The answer of `example.co.uk`, echoing the option with SCOPE `scope` where the query
    /// carried one.
    fn tailored(query: &Message<'_>, scope: u8) -> Message<'static> {
        let mut message = answer(
            query,
            vec![a("www.example.co.uk", Ipv4Addr::new(203, 0, 113, 1))],
        );
        message.edns = option_of(query)
            .map(|option| Edns::new(1232).with_client_subnet(Some(&option.with_scope(scope))));
        message
    }

    const CLIENT: &str = "93.184.216.34";

    async fn walked(namespace: &Namespace) -> Result<Message<'static>, IterationError> {
        let request = Request {
            client_subnet: Some(ClientSubnet::new(CLIENT.parse().unwrap(), 24)),
            ..Request::new(Question {
                name: name("www.example.co.uk"),
                qtype: RecordType::A,
                qclass: Class::IN,
            })
        };
        namespace
            .iteration
            .resolve(&request, Instant::now() + Duration::from_secs(3))
            .await
            .map(|walked| walked.reply)
    }

    /// The root refers `co.uk`, `co.uk` refers `example.co.uk`, and `example` answers.
    async fn namespace(
        example: impl Fn(&Message<'_>) -> Option<Message<'static>> + Send + Sync + 'static,
    ) -> (Namespace, [Seen; 3], [FakeServer; 3]) {
        let (root, at_root) =
            recording(|query| Some(referral(query, "co.uk", &[("ns.co.uk", Some(ip(2)))]))).await;
        let (suffix, at_suffix) = recording(|query| {
            Some(referral(
                query,
                "example.co.uk",
                &[("ns1.example.co.uk", Some(ip(3)))],
            ))
        })
        .await;
        let (zone, at_zone) = recording(example).await;
        let namespace = Namespace::new(
            &[(ip(1), &root), (ip(2), &suffix), (ip(3), &zone)],
            Limits::default(),
        );
        (
            namespace,
            [at_root, at_suffix, at_zone],
            [root, suffix, zone],
        )
    }

    /// The root and the public suffix never hear the address, although the suffix's apex has
    /// two labels. The zone that holds the name hears the /24, and its SCOPE comes back on the
    /// answer.
    #[tokio::test]
    async fn only_the_zone_that_holds_the_name_hears_the_subnet() {
        let (namespace, [at_root, at_suffix, at_zone], _servers) =
            namespace(|query| Some(tailored(query, 20))).await;

        let reply = walked(&namespace).await.unwrap();

        assert!(at_root.lock().unwrap().iter().all(Option::is_none));
        assert!(at_suffix.lock().unwrap().iter().all(Option::is_none));
        let sent = at_zone.lock().unwrap().clone();
        assert_eq!(
            sent,
            vec![Some(ClientSubnet::new(CLIENT.parse().unwrap(), 24))]
        );
        let echoed = option_of(&reply).expect("the scope comes back");
        assert_eq!(echoed.scope(), 20);
    }

    /// A server that answers without the option is probed once, and then left out of it for
    /// a day.
    #[tokio::test]
    async fn a_server_without_the_option_is_probed_once() {
        let (namespace, [_, _, at_zone], _servers) = namespace(|query| {
            let mut message = tailored(query, 0);
            message.edns = None;
            Some(message)
        })
        .await;

        walked(&namespace).await.unwrap();
        walked(&namespace).await.unwrap();

        let sent = at_zone.lock().unwrap().clone();
        assert_eq!(sent.len(), 2);
        assert!(sent[0].is_some(), "the probe");
        assert!(sent[1].is_none(), "marked as not supporting it");
    }

    /// A reply that does not echo the address that went out is dropped whole, so the zone of
    /// one server fails rather than answering from it.
    #[tokio::test]
    async fn a_reply_that_does_not_echo_the_subnet_is_dropped() {
        let (namespace, _, _servers) = namespace(|query| {
            let mut message = tailored(query, 24);
            let other = ClientSubnet::new("198.18.0.1".parse().unwrap(), 24);
            message.edns = Some(Edns::new(1232).with_client_subnet(Some(&other)));
            Some(message)
        })
        .await;

        let error = walked(&namespace).await.unwrap_err();
        assert!(error.is_network(), "{error:?}");
    }

    /// A REFUSED to a query with the option costs one query without it, which answers.
    #[tokio::test]
    async fn a_refused_option_costs_one_retry_without_it() {
        let (namespace, [_, _, at_zone], _servers) = namespace(|query| {
            Some(match option_of(query) {
                Some(_) => {
                    let mut refused = reply(query, false);
                    refused.set_rcode(Rcode::REFUSED);
                    refused
                }
                None => tailored(query, 0),
            })
        })
        .await;

        let reply = walked(&namespace).await.unwrap();

        assert_eq!(reply.rcode(), Rcode::NOERROR);
        let sent = at_zone.lock().unwrap().clone();
        assert_eq!(sent.len(), 2);
        assert!(sent[0].is_some() && sent[1].is_none());
    }

    /// The zone server of `namespace` refuses the OPT record, and the question without the
    /// option answers where `plain_answers`. Only then is the server marked as not taking the
    /// option, so the next walk asks it without one. Where the question without the option is
    /// refused too, the next walk still carries the option. Break: mark the server before the
    /// retry, as the first version did, and the second case drops the option.
    #[tokio::test]
    async fn a_refused_record_marks_no_server_until_the_plain_question_answers() {
        for plain_answers in [true, false] {
            let (namespace, [_, _, at_zone], _servers) = namespace(move |query| {
                Some(match query.edns.is_none() && plain_answers {
                    true => tailored(query, 0),
                    false => {
                        let mut refused = reply(query, false);
                        refused.set_rcode(Rcode::FORMERR);
                        refused.edns = None;
                        refused
                    }
                })
            })
            .await;
            let first = walked(&namespace).await;
            assert_eq!(first.is_ok(), plain_answers, "{first:?}");
            let marked = namespace
                .iteration
                .health
                .subnet_unsupported(IpAddr::V4(ip(3)), std::time::Instant::now());
            assert_eq!(marked, plain_answers, "plain answers {plain_answers}");
            at_zone.lock().unwrap().clear();
            let _ = walked(&namespace).await;
            assert!(
                !at_zone.lock().unwrap().is_empty(),
                "the zone was asked again"
            );
            let carried = at_zone.lock().unwrap().first().copied().flatten().is_some();
            assert_eq!(carried, !plain_answers, "plain answers {plain_answers}");
        }
    }

    /// A refusal of the record whose retry without the option the allowance withholds marks
    /// nothing: the server said nothing about the option. Break: mark the server before the
    /// retry, and it is marked.
    #[tokio::test]
    async fn a_withheld_retry_marks_no_server() {
        let (namespace, _, _servers) = namespace(|query| Some(tailored(query, 0))).await;
        let iteration = &namespace.iteration;
        let mut walk = Walk::new(Limits::default());
        let question = Question {
            name: name("www.example.co.uk"),
            qtype: RecordType::A,
            qclass: Class::IN,
        };
        let plain = Request::new(question.clone());
        let sent = Request {
            client_subnet: Some(ClientSubnet::new(CLIENT.parse().unwrap(), 24)),
            ..plain.clone()
        };
        let mut refusal = reply(
            &sent.to_query(
                1,
                crate::request::Sending {
                    payload_size: 1232,
                    edns: true,
                    dnssec: false,
                    recursion: Recursion::Clear,
                },
            ),
            false,
        );
        refusal.set_rcode(Rcode::FORMERR);
        refusal.edns = None;
        // Three datagrams spent, so none is left for the retry.
        let exchange = Exchange {
            queries: 3,
            used: crate::allowance::Used::of(&[(crate::UpstreamProtocol::Udp, 3)]),
            reply: Ok(refusal),
            replied: true,
            lost_large: false,
        };
        let (kept, again) = iteration
            .checked_subnet(
                &mut walk,
                &sent,
                &plain,
                IpAddr::V4(ip(3)),
                exchange,
                Instant::now() + Duration::from_secs(1),
                OnMismatch::MoveOn,
                Allowance::FULL,
            )
            .await
            .unwrap();
        assert_eq!(
            kept.reply.unwrap().rcode(),
            Rcode::FORMERR,
            "the refusal stands"
        );
        assert_eq!(again, None, "no retry ran");
        assert!(
            !iteration
                .health
                .subnet_unsupported(IpAddr::V4(ip(3)), std::time::Instant::now()),
            "no proof about the option"
        );
    }

    /// The question again without the option spends from what the first exchange left of the
    /// address. Here the server truncates every datagram, refuses the OPT record over the
    /// first two streams and rewrites the case of the third. The first exchange carries the
    /// option, so it keeps its OPT record: one datagram and one stream, and the refusal stands
    /// (`UpstreamClient::edns_required`). The retry without the option spends a datagram and a
    /// stream, drops the record, and spends the last datagram and the last stream, which comes
    /// back in another case. The stream in the caller's case is withheld. So the address
    /// receives three of each, the bound of RFC 9520 section 3.1. With an allowance of its own
    /// the retry sent a fourth stream. Rewritten on 2026-10-30, when the option began to keep
    /// its record.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_retry_without_the_option_spends_what_the_first_exchange_left() {
        use crate::scripted::{Act, Over, Scripted};
        let (root, _) =
            recording(|query| Some(referral(query, "co.uk", &[("ns.co.uk", Some(ip(2)))]))).await;
        let (suffix, _) = recording(|query| {
            Some(referral(
                query,
                "example.co.uk",
                &[("ns1.example.co.uk", Some(ip(3)))],
            ))
        })
        .await;
        // In the order the queries arrive: U1 with the option, truncated. T1, FORMERR, which
        // stands. Then the retry without the option: U2, truncated. T2, FORMERR. U3 without the
        // OPT record, truncated. T3, in another case. T4 in the caller's case is withheld.
        let zone = Scripted::serve(Box::new(|over, at, _| match (over, at) {
            (Over::Udp, _) => Act::Truncate,
            (Over::Tcp, 1 | 2) => Act::Code(Rcode::FORMERR),
            (Over::Tcp, 3) => Act::Flipped([203, 0, 113, 1]),
            (Over::Tcp, _) => Act::Answer([203, 0, 113, 1]),
        }))
        .await;
        let mut namespace = Namespace::new(&[(ip(1), &root), (ip(2), &suffix)], Limits::default());
        namespace.iteration.client = UpstreamClient::new()
            .with_timeout(Duration::from_millis(300))
            .with_case_randomisation(true);
        namespace
            .iteration
            .routes
            .push((IpAddr::V4(ip(3)), zone.address));

        let failed = walked(&namespace).await;

        assert!(
            matches!(failed, Err(IterationError::Unresolvable { .. })),
            "{failed:?}"
        );
        assert_eq!(zone.counts(), (3, 3), "datagrams and streams");
    }

    /// An exchange with the option that a server refused, whose retry without it the bound of
    /// the walk withholds, is still a step, with its code: the walk ends with its bound spent,
    /// and the path says what the server said. Break: let the error of the retry return
    /// before the step of the first exchange.
    #[tokio::test]
    async fn a_refusal_whose_retry_the_bound_withholds_is_a_step() {
        let (root, _) =
            recording(|query| Some(referral(query, "co.uk", &[("ns.co.uk", Some(ip(2)))]))).await;
        let (suffix, _) = recording(|query| {
            Some(referral(
                query,
                "example.co.uk",
                &[("ns1.example.co.uk", Some(ip(3)))],
            ))
        })
        .await;
        let (zone, _) = recording(|query| {
            let mut refused = reply(query, true);
            refused.set_rcode(Rcode::REFUSED);
            Some(refused)
        })
        .await;
        let namespace = Namespace::new(
            &[(ip(1), &root), (ip(2), &suffix), (ip(3), &zone)],
            Limits {
                queries: 3,
                ..Limits::default()
            },
        );
        let request = Request {
            client_subnet: Some(ClientSubnet::new(CLIENT.parse().unwrap(), 24)),
            ..Request::new(Question {
                name: name("www.example.co.uk"),
                qtype: RecordType::A,
                qclass: Class::IN,
            })
        };
        let mut path = Path::new();
        let failed = namespace
            .iteration
            .resolve_traced(&request, Instant::now() + Duration::from_secs(3), &mut path)
            .await;
        assert!(
            matches!(failed, Err(IterationError::Spent(Bound::Queries))),
            "{failed:?}"
        );
        let last = path
            .steps()
            .last()
            .map(|step| (step.socket(), step.outcome));
        assert_eq!(last, Some((zone.socket, Outcome::Code(Rcode::REFUSED))));
        assert_eq!(
            super::last_hour::counted(&namespace.iteration),
            (2, 1, 0),
            "the two referrals, and the refusal"
        );
    }

    /// Both exchanges of a question with the option spend from the bound of the walk. Here the
    /// bound is seven: the root and the suffix take two, the question with the option one, and
    /// the retry without it four of the five it wants. The sixth query to the zone is
    /// withheld, and the walk ends with its bound spent. The retry was reserved before the
    /// first exchange was charged, and the walk finished past its bound. Found by review.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_retry_without_the_option_spends_the_bound_of_the_walk() {
        use crate::scripted::{Act, Over, Scripted};
        let (root, _) =
            recording(|query| Some(referral(query, "co.uk", &[("ns.co.uk", Some(ip(2)))]))).await;
        let (suffix, _) = recording(|query| {
            Some(referral(
                query,
                "example.co.uk",
                &[("ns1.example.co.uk", Some(ip(3)))],
            ))
        })
        .await;
        // U1 with the option, REFUSED. Then the retry: U2 truncated, T1 FORMERR, U3 truncated,
        // T2 in another case. T3 in the caller's case is the eighth query of the walk.
        let zone = Scripted::serve(Box::new(|over, at, _| match (over, at) {
            (Over::Udp, 1) => Act::Code(Rcode::REFUSED),
            (Over::Udp, _) => Act::Truncate,
            (Over::Tcp, 1) => Act::Code(Rcode::FORMERR),
            (Over::Tcp, 2) => Act::Flipped([203, 0, 113, 1]),
            (Over::Tcp, _) => Act::Answer([203, 0, 113, 1]),
        }))
        .await;
        let mut namespace = Namespace::new(
            &[(ip(1), &root), (ip(2), &suffix)],
            Limits {
                queries: 7,
                ..Limits::default()
            },
        );
        namespace.iteration.client = UpstreamClient::new()
            .with_timeout(Duration::from_millis(300))
            .with_case_randomisation(true);
        namespace
            .iteration
            .routes
            .push((IpAddr::V4(ip(3)), zone.address));

        let failed = walked(&namespace).await;

        assert!(
            matches!(failed, Err(IterationError::Spent(Bound::Queries))),
            "{failed:?}"
        );
        assert_eq!(zone.counts(), (3, 2), "five to the zone, and no sixth");
    }

    /// A request that carries no subnet sends none anywhere.
    #[tokio::test]
    async fn no_subnet_sends_none() {
        let (namespace, seen, _servers) = namespace(|query| Some(tailored(query, 0))).await;
        namespace
            .resolve("www.example.co.uk", RecordType::A)
            .await
            .unwrap();
        for at in seen {
            assert!(at.lock().unwrap().iter().all(Option::is_none));
        }
    }
}

mod hedge {
    use super::*;
    use std::sync::atomic::AtomicU64;
    use tokio::sync::Semaphore;

    const SLOW: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 66);
    const FAST: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 1);

    /// A root that refers `example.com` to `ns1` at `ip(6)` and `ns2` at `ip(3)`.
    async fn root() -> FakeServer {
        FakeServer::serve(Box::new(|query| {
            Some(referral(
                query,
                "example.com",
                &[
                    ("ns1.example.com", Some(ip(6))),
                    ("ns2.example.com", Some(ip(3))),
                ],
            ))
        }))
        .await
    }

    /// A server that answers `www.example.com` with `SLOW` after `delay` milliseconds, over
    /// UDP. Each reply waits in a task of its own, so the wait blocks nothing else. A table that
    /// slept blocked a thread of the runtime, and the walk's own timer fired late.
    async fn slow(delay: Arc<AtomicU64>) -> FakeServer {
        let socket = Arc::new(UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap());
        let address = socket.local_addr().unwrap();
        let queries = Arc::new(AtomicUsize::new(0));
        let counted = Arc::clone(&queries);
        let udp = tokio::spawn(async move {
            let mut buffer = vec![0u8; 4096];
            while let Ok((len, from)) = socket.recv_from(&mut buffer).await {
                let Ok(query) = Message::parse(&buffer[..len]) else {
                    continue;
                };
                counted.fetch_add(1, Ordering::SeqCst);
                let reply = answer(&query, vec![a("www.example.com", SLOW)]);
                let mut wire = Vec::new();
                reply.write(&mut wire).unwrap();
                let wait = Duration::from_millis(delay.load(Ordering::SeqCst));
                let socket = Arc::clone(&socket);
                tokio::spawn(async move {
                    tokio::time::sleep(wait).await;
                    let _ = socket.send_to(&wire, from).await;
                });
            }
        });
        FakeServer {
            socket: address,
            queries,
            tasks: [udp, tokio::spawn(async {})],
        }
    }

    async fn fast() -> FakeServer {
        FakeServer::serve(Box::new(|query| {
            Some(answer(query, vec![a("www.example.com", FAST)]))
        }))
        .await
    }

    /// How a server answers a query, where it answers at all.
    type Replying = fn(&Message<'_>) -> Option<Message<'static>>;

    /// A name server on loopback, over UDP alone, whose replies wait for the test. Each query
    /// that came gives one permit of `got`, and each permit that the test adds to `gate`
    /// sends one reply from its table. So the order of the replies is the order in which the
    /// test opens the gates, and no reply waits for a time of the clock. A server dropped
    /// closes its gate, and a reply still held then never leaves. It mirrors `Gated` of
    /// `iterate/tests/members.rs`, over UDP alone.
    struct Held {
        socket: SocketAddr,
        queries: Arc<AtomicUsize>,
        got: Arc<Semaphore>,
        gate: Arc<Semaphore>,
        task: tokio::task::JoinHandle<()>,
    }

    impl Held {
        async fn serve(table: Replying) -> Self {
            let socket = Arc::new(UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap());
            let address = socket.local_addr().unwrap();
            let queries = Arc::new(AtomicUsize::new(0));
            let (got, gate) = (Arc::new(Semaphore::new(0)), Arc::new(Semaphore::new(0)));
            let (counted, came, held) = (Arc::clone(&queries), Arc::clone(&got), Arc::clone(&gate));
            let task = tokio::spawn(async move {
                let mut buffer = vec![0u8; 4096];
                while let Ok((len, from)) = socket.recv_from(&mut buffer).await {
                    let Ok(query) = Message::parse(&buffer[..len]) else {
                        continue;
                    };
                    // A reply that reaches this port, sent late to a client port of another
                    // test that the system then gave to this server, is no query.
                    if query.flags.kind() == dns_proto::MessageKind::Response {
                        continue;
                    }
                    counted.fetch_add(1, Ordering::SeqCst);
                    came.add_permits(1);
                    let Some(reply) = table(&query) else {
                        continue;
                    };
                    let mut wire = Vec::new();
                    reply.write(&mut wire).unwrap();
                    let (socket, held) = (Arc::clone(&socket), Arc::clone(&held));
                    tokio::spawn(async move {
                        // A gate that the test never opens holds its reply until the server
                        // drops and closes it, so this wait needs no deadline of its own.
                        if let Ok(permit) = held.acquire().await {
                            permit.forget();
                            let _ = socket.send_to(&wire, from).await;
                        }
                    });
                }
            });
            Self {
                socket: address,
                queries,
                got,
                gate,
                task,
            }
        }

        /// Let one reply go.
        fn open(&self) {
            self.gate.add_permits(1);
        }

        fn queries(&self) -> usize {
            self.queries.load(Ordering::SeqCst)
        }
    }

    impl Drop for Held {
        fn drop(&mut self) {
            self.task.abort();
            self.gate.close();
        }
    }

    /// How long a test waits for one event of a gated test, a query that came or an end that
    /// the walk saw, before it fails.
    const EVENT: Duration = Duration::from_secs(10);

    /// The wait of the client in the tests whose replies wait for gates. Only a test that has
    /// failed waits this long, because each reply leaves when the test opens its gate. It is
    /// well past [`EVENT`], so an event that never comes fails the test before a timeout of
    /// the client can end a member and stand in for that event.
    const LONG: Duration = Duration::from_secs(15);

    /// The deadline of a walk in those tests: past [`LONG`], so no deadline cuts a wait.
    const WALK: Duration = Duration::from_secs(25);

    /// One permit of `events`: a query that came, or an end that the walk saw. It waits
    /// [`EVENT`] at most and panics past that, so a test whose event never comes fails rather
    /// than hangs.
    async fn one(events: &Semaphore) {
        tokio::time::timeout(EVENT, events.acquire())
            .await
            .expect("an event that must come within 10 s")
            .unwrap()
            .forget();
    }

    /// `future`, which must end within 40 s, past [`WALK`], or the test fails rather than
    /// hangs.
    async fn within<F: std::future::Future>(future: F) -> F::Output {
        tokio::time::timeout(Duration::from_secs(40), future)
            .await
            .expect("the walk ends within 40 s")
    }

    /// A walk from `top` to `ns1` at `lead` and `ns2` at `second`, measured so that `ns1`
    /// leads and the hedge asks `ns2` after 30 ms, with a client that waits [`LONG`]. It
    /// answers a semaphore with one permit for each member of a hedge whose exchange ended,
    /// as the walk saw it.
    fn gated(
        top: &FakeServer,
        lead: SocketAddr,
        second: SocketAddr,
    ) -> (Namespace, Arc<Semaphore>) {
        let mut namespace = Namespace::new(&[(ip(1), top)], Limits::default());
        namespace
            .iteration
            .routes
            .extend([(IpAddr::V4(ip(6)), lead), (IpAddr::V4(ip(3)), second)]);
        namespace.iteration.client = UpstreamClient::new().with_timeout(LONG);
        let ends = Arc::new(Semaphore::new(0));
        namespace.iteration.member_ends = Some(Arc::clone(&ends));
        measured(&namespace);
        (namespace, ends)
    }

    /// `ns1` is the fastest by 10 milliseconds against 20, so it leads turn zero.
    fn measured(namespace: &Namespace) {
        let now = std::time::Instant::now();
        let health = &namespace.iteration.health;
        health.record(IpAddr::V4(ip(6)), Duration::from_millis(10), now);
        health.record(IpAddr::V4(ip(3)), Duration::from_millis(20), now);
    }

    fn address_in(reply: &Message<'_>) -> Option<Ipv4Addr> {
        reply.answers.iter().find_map(|record| match record.rdata {
            RData::A(address) => Some(address),
            _ => None,
        })
    }

    /// The lead takes far past three times its average, the second address answers, and the
    /// resolution ends with the second's answer and two queries spent. The slow one's records
    /// never reach the client, and it gets a sample for the time it made the walk wait.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_slow_first_address_costs_a_second_query() {
        let root = root().await;
        // The second answers once it was asked, and the slow one only once the walk saw a
        // member of the hedge end after that. A hedge whose second half never starts fails at
        // the deadline of the second's query, before the lead's timeout could end a member.
        let slow = Held::serve(|query| Some(answer(query, vec![a("www.example.com", SLOW)]))).await;
        let fast = Held::serve(answering).await;
        let (namespace, ends) = gated(&root, slow.socket, fast.socket);

        let (reply, ()) = within(async {
            tokio::join!(
                namespace.resolve_within("www.example.com", RecordType::A, WALK),
                async {
                    one(&fast.got).await;
                    fast.open();
                    one(&ends).await;
                    slow.open();
                }
            )
        })
        .await;

        assert_eq!(address_in(&reply.unwrap()), Some(FAST));
        assert_eq!((slow.queries(), fast.queries()), (1, 1));
        let sampled = namespace.iteration.health.latency(IpAddr::V4(ip(6)));
        assert!(
            sampled > Some(Duration::from_millis(10)),
            "the loser is measured: {sampled:?}"
        );
        let hour = namespace.iteration.last_hour(Instant::now()).unwrap();
        assert_eq!(
            (hour.answered, hour.failed, hour.dropped),
            (2, 0, 1),
            "the root and the second answer, and the lead is dropped"
        );
    }

    /// The steps of a traced walk of `www.example.com` to the zone `example.com`, as server,
    /// outcome and queries, in order, from a walk with `deadline` to run.
    async fn hedged_steps(
        namespace: &Namespace,
        deadline: Duration,
    ) -> Vec<(SocketAddr, Outcome, u32)> {
        let request = Request::new(Question {
            name: name("www.example.com"),
            qtype: RecordType::A,
            qclass: Class::IN,
        });
        let mut path = Path::new();
        let _ = namespace
            .iteration
            .resolve_traced(&request, Instant::now() + deadline, &mut path)
            .await;
        path.steps()
            .iter()
            .filter(|step| {
                step.zone
                    .as_ref()
                    .is_some_and(|zone| zone.to_string() == "example.com.")
            })
            .map(|step| (step.socket(), step.outcome, step.queries))
            .collect()
    }

    /// Both halves of a hedge are steps, in the order they started. A slow lead that the
    /// second half beat is `lost`, with the query it sent, and the second is the answer. A
    /// lead that answers before a silent second is the answer, and the second, dropped while
    /// it waited, is `lost`. Breaks: record no step of the half that lost, or record it after
    /// the half that won whatever started first.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn both_halves_of_a_hedge_are_steps_in_the_order_they_started() {
        // The lead's gate stays shut, so the second half is the one that answers.
        let top = root().await;
        let late = Held::serve(answering).await;
        let quick = fast().await;
        let (namespace, _) = gated(&top, late.socket, quick.socket);
        assert_eq!(
            within(hedged_steps(&namespace, WALK)).await,
            vec![
                (late.socket, Outcome::Lost, 1),
                (quick.socket, Outcome::Answer, 1)
            ]
        );

        // The lead answers once the silent second half has sent its query.
        let top = root().await;
        let lead = Held::serve(answering).await;
        let silent = Held::serve(|_| None).await;
        let (namespace, _) = gated(&top, lead.socket, silent.socket);
        let (steps, ()) = within(async {
            tokio::join!(hedged_steps(&namespace, WALK), async {
                one(&silent.got).await;
                lead.open();
            })
        })
        .await;
        assert_eq!(
            steps,
            vec![
                (lead.socket, Outcome::Answer, 1),
                (silent.socket, Outcome::Lost, 1)
            ]
        );
    }

    fn servfail(query: &Message<'_>) -> Option<Message<'static>> {
        let mut message = reply(query, false);
        message.set_rcode(Rcode::SERVFAIL);
        Some(message)
    }

    /// The answer of `example.com` with the first letter of the question's name turned to the
    /// other case. A query in a random case reads it as a reply in another case whatever case
    /// it went out in. A reply in lower case matched a query that went out in lower case, one
    /// in 8192, and that query read it as the answer (landing b47).
    fn flipped(query: &Message<'_>) -> Option<Message<'static>> {
        let mut message = answer(query, vec![a("www.example.com", FAST)]);
        message.questions[0].name = turned(&message.questions[0].name);
        Some(message)
    }

    /// `name` with its first letter turned to the other case, which is never the case of
    /// `name`, whatever case that is. `mod case` writes its server that rewrites the case
    /// with it too. It mirrors `Act::Flipped` of `scripted.rs`, which turns the first letter
    /// of the question in the bytes of a reply.
    pub(super) fn turned(name: &Name<'_>) -> Name<'static> {
        let mut text = name.to_string().into_bytes();
        if let Some(letter) = text.iter_mut().find(|byte| byte.is_ascii_alphabetic()) {
            *letter ^= 0x20;
        }
        super::name(&String::from_utf8(text).unwrap())
    }

    fn answering(query: &Message<'_>) -> Option<Message<'static>> {
        Some(answer(query, vec![a("www.example.com", FAST)]))
    }

    /// The reply of `flipped` is the name of its query in another case, a query in lower case
    /// included, which a reply in lower case matched (landing b47). Break: lower the name.
    #[test]
    fn a_flipped_reply_is_in_another_case_than_its_query() {
        for text in ["www.example.com", "wWw.ExAmPlE.cOm", "WWW.EXAMPLE.COM"] {
            let query = Message::query(
                7,
                Opcode::QUERY,
                Question {
                    name: name(text),
                    qtype: RecordType::A,
                    qclass: Class::IN,
                },
            );
            let turned = flipped(&query).unwrap().questions[0].name.clone();
            assert_eq!(turned, query.questions[0].name, "{text}");
            assert!(!turned.eq_exact(&query.questions[0].name), "{text}");
        }
    }

    /// A half dropped while it waited counts the queries that left, and not one it took and
    /// had not sent: a datagram that left, and a stream after it whose connection was still
    /// opening, give one query over UDP, both in its step and in the charge of its address.
    /// Break: count what its sends took, and the step reads TCP with two queries.
    #[test]
    fn a_dropped_half_counts_only_the_queries_that_left() {
        let namespace = Namespace::new(&[], Limits::default());
        let mut walk = Walk::new(Limits::default()).tracing(Path::new());
        let request = Request::new(Question {
            name: name("www.example.com"),
            qtype: RecordType::A,
            qclass: Class::IN,
        });
        let zone = name("example.com");
        let sent = Outgoing {
            asking: &request,
            asked: Asked {
                name: &request.question.name,
                qtype: RecordType::A,
                zone: &zone,
                query: Query::Whole,
            },
            query: Query::Whole,
            on_mismatch: OnMismatch::MoveOn,
            deadline: Instant::now() + Duration::from_secs(1),
        };
        let sends = Sends::within(Allowance::FULL);
        let mut datagram = sends
            .take(UpstreamProtocol::Udp, BoundStep::Initial)
            .unwrap();
        datagram.mark_sent();
        datagram.done();
        let stream = sends
            .take(UpstreamProtocol::Tcp, BoundStep::Initial)
            .unwrap();
        let socket = SocketAddr::from((Ipv4Addr::LOCALHOST, 53));
        let loser = Loser {
            address: IpAddr::V4(ip(3)),
            socket,
            sends: &sends,
            elapsed: Duration::from_millis(5),
            cut: false,
        };
        let lost = namespace
            .iteration
            .lose(&mut walk, &sent, loser, None, None);
        drop(stream);
        let (step, outcome) = lost.step.expect("a datagram left");
        assert_eq!(
            (step.protocol, step.queries, outcome),
            (UpstreamProtocol::Udp, 1, Outcome::Lost)
        );
        let left = walk.allowance(socket, &request.question);
        assert_eq!(
            left.left(UpstreamProtocol::Tcp),
            Allowance::FULL.left(UpstreamProtocol::Tcp)
        );
    }

    /// A lead that finished with a reply the walk did not read, a SERVFAIL before the second
    /// half answered, is `lost`. A lead that finished with a reply in another case is that
    /// error's word, `unusable`. Each lead replies once the second half has sent its query,
    /// and the second answers once the walk saw the lead end. Breaks: record a finished half
    /// by its reply's code, or every finished half as `lost`.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_lead_that_finished_unread_is_lost_and_one_that_failed_is_its_error() {
        let cases: [(Replying, Outcome); 2] =
            [(servfail, Outcome::Lost), (flipped, Outcome::Unusable)];
        for (lead_reply, outcome) in cases {
            let top = root().await;
            let lead = Held::serve(lead_reply).await;
            let second = Held::serve(answering).await;
            let (mut namespace, ends) = gated(&top, lead.socket, second.socket);
            namespace.iteration.client = UpstreamClient::new()
                .with_timeout(LONG)
                .with_case_randomisation(true);
            let (steps, ()) = within(async {
                tokio::join!(hedged_steps(&namespace, WALK), async {
                    one(&second.got).await;
                    lead.open();
                    one(&ends).await;
                    second.open();
                })
            })
            .await;
            assert_eq!(
                steps,
                vec![
                    (lead.socket, outcome, 1),
                    (second.socket, Outcome::Answer, 1)
                ],
                "{outcome:?}"
            );
        }
    }

    /// A lead that said nothing useful, where the second half found no socket, ends the walk
    /// with this server's limit, and the lead is still a step with its code. The lead replies
    /// once the walk saw the second half end, with a failure code, or in another case. The lead
    /// counts as failed in both. Breaks: return the limit from the race before the lead is
    /// recorded; count neither kind.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_lead_beside_a_half_with_no_socket_is_a_step() {
        let useless: [(Replying, Outcome); 2] = [
            (servfail, Outcome::Code(Rcode::SERVFAIL)),
            (flipped, Outcome::Unusable),
        ];
        for (reply, outcome) in useless {
            let top = root().await;
            let lead = Held::serve(reply).await;
            let second = fast().await;
            let (mut namespace, ends) = gated(&top, lead.socket, second.socket);
            namespace.iteration.client = UpstreamClient::new()
                .with_timeout(LONG)
                .with_case_randomisation(true)
                .with_budget(crate::SocketBudget::new(1));
            let request = Request::new(Question {
                name: name("www.example.com"),
                qtype: RecordType::A,
                qclass: Class::IN,
            });
            let mut path = Path::new();
            let (failed, ()) = within(async {
                tokio::join!(
                    namespace
                        .iteration
                        .resolve_traced(&request, Instant::now() + WALK, &mut path),
                    async {
                        one(&ends).await;
                        lead.open();
                    }
                )
            })
            .await;
            assert!(
                matches!(failed, Err(IterationError::NoSocketsLeft { .. })),
                "{failed:?}"
            );
            assert_eq!(second.queries(), 0, "the second half had no socket");
            let zone: Vec<_> = path
                .steps()
                .iter()
                .filter(|step| {
                    step.zone
                        .as_ref()
                        .is_some_and(|zone| zone.to_string() == "example.com.")
                })
                .map(|step| (step.socket(), step.outcome, step.queries))
                .collect();
            assert_eq!(zone, vec![(lead.socket, outcome, 1)]);
            assert_eq!(
                super::last_hour::counted(&namespace.iteration),
                (1, 1, 0),
                "the referral, and the lead"
            );
        }
    }

    /// Where both halves stay silent, the half the walk reads and the half that finished
    /// beside it are each a timeout, the lead first. A half that finished with an error is
    /// that error, not `lost`. Each counts as failed, and none as dropped. Breaks: record a
    /// finished half as `lost` whatever it ended in; count a finished half as dropped.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_half_that_finished_with_an_error_is_that_error() {
        let root = root().await;
        let first = FakeServer::serve(Box::new(|_| None)).await;
        let second = FakeServer::serve(Box::new(|_| None)).await;
        let namespace = Namespace::new(
            &[(ip(1), &root), (ip(6), &first), (ip(3), &second)],
            Limits::default(),
        );
        measured(&namespace);
        assert_eq!(
            hedged_steps(&namespace, Duration::from_secs(3)).await,
            vec![
                (first.socket, Outcome::Timeout, 1),
                (second.socket, Outcome::Timeout, 1)
            ]
        );
        assert_eq!(
            super::last_hour::counted(&namespace.iteration),
            (1, 2, 0),
            "the referral, and the two halves"
        );
    }

    /// A lead inside its average costs one query, which is the ordinary path.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_first_address_inside_its_average_costs_one_query() {
        let root = root().await;
        let slow = slow(Arc::new(AtomicU64::new(0))).await;
        let fast = fast().await;
        let namespace = Namespace::new(
            &[(ip(1), &root), (ip(6), &slow), (ip(3), &fast)],
            Limits::default(),
        );
        namespace.iteration.health.record(
            IpAddr::V4(ip(6)),
            Duration::from_millis(100),
            std::time::Instant::now(),
        );
        namespace.iteration.health.record(
            IpAddr::V4(ip(3)),
            Duration::from_millis(200),
            std::time::Instant::now(),
        );

        let reply = namespace
            .resolve("www.example.com", RecordType::A)
            .await
            .unwrap();

        assert_eq!(address_in(&reply), Some(SLOW));
        assert_eq!(fast.queries(), 0);
    }

    /// An address with no sample never hedges, because there is no average to be three times.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn an_address_with_no_sample_never_hedges() {
        let root = root().await;
        let slow = slow(Arc::new(AtomicU64::new(150))).await;
        let fast = fast().await;
        let namespace = Namespace::new(
            &[(ip(1), &root), (ip(6), &slow), (ip(3), &fast)],
            Limits::default(),
        );

        let reply = namespace
            .resolve("www.example.com", RecordType::A)
            .await
            .unwrap();

        assert_eq!(address_in(&reply), Some(SLOW));
        assert_eq!(fast.queries(), 0);
    }

    /// `hedge = false` sends one query at a time.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_walk_without_the_hedge_sends_one() {
        let root = root().await;
        let slow = slow(Arc::new(AtomicU64::new(150))).await;
        let fast = fast().await;
        let mut namespace = Namespace::new(
            &[(ip(1), &root), (ip(6), &slow), (ip(3), &fast)],
            Limits::default(),
        );
        namespace.iteration = namespace.iteration.clone().with_hedge(false);
        measured(&namespace);

        let reply = namespace
            .resolve("www.example.com", RecordType::A)
            .await
            .unwrap();

        assert_eq!(address_in(&reply), Some(SLOW));
        assert_eq!(fast.queries(), 0);
    }

    /// The hedge asks the budget before the first send. With room for one query and not two,
    /// the lead goes out alone.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn the_hedge_asks_the_budget() {
        let root = root().await;
        let slow = slow(Arc::new(AtomicU64::new(150))).await;
        let fast = fast().await;
        // The root costs one query of two, and a hedge needs two more.
        let limits = Limits {
            queries: 2,
            ..Limits::default()
        };
        let namespace = Namespace::new(&[(ip(1), &root), (ip(6), &slow), (ip(3), &fast)], limits);
        measured(&namespace);

        let reply = namespace
            .resolve("www.example.com", RecordType::A)
            .await
            .unwrap();

        assert_eq!(address_in(&reply), Some(SLOW));
        assert_eq!(fast.queries(), 0);
    }

    /// Where both halves of a hedge stay silent, the zone is silent, and it is remembered as
    /// failing. The first version booked the loser as never asked, so the zone was not.
    /// Found by review.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_hedge_where_both_stay_silent_fails_the_zone() {
        let root = root().await;
        let first = FakeServer::serve(Box::new(|_| None)).await;
        let second = FakeServer::serve(Box::new(|_| None)).await;
        let namespace = Namespace::new(
            &[(ip(1), &root), (ip(6), &first), (ip(3), &second)],
            Limits::default(),
        );
        measured(&namespace);

        let error = namespace
            .resolve("www.example.com", RecordType::A)
            .await
            .unwrap_err();

        assert!(error.is_network(), "{error:?}");
        assert_eq!((first.queries(), second.queries()), (1, 1));
        assert!(
            namespace
                .iteration
                .delegations
                .failing(&name("example.com"), std::time::Instant::now())
        );
    }

    /// Two NS names that share one address never make a hedge to that address. Found by
    /// review.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_shared_address_is_not_its_own_hedge() {
        let root = FakeServer::serve(Box::new(|query| {
            Some(referral(
                query,
                "example.com",
                &[
                    ("ns1.example.com", Some(ip(6))),
                    ("ns2.example.com", Some(ip(6))),
                ],
            ))
        }))
        .await;
        let slow = slow(Arc::new(AtomicU64::new(150))).await;
        let namespace = Namespace::new(&[(ip(1), &root), (ip(6), &slow)], Limits::default());
        measured(&namespace);

        let reply = namespace
            .resolve("www.example.com", RecordType::A)
            .await
            .unwrap();

        assert_eq!(address_in(&reply), Some(SLOW));
        assert_eq!(slow.queries(), 1);
    }

    /// A SERVFAIL from the faster address does not win. The walk waits for the slow one, and
    /// its answer is what the client gets. The slow one answers once the walk saw the SERVFAIL.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_servfail_from_the_faster_address_does_not_win() {
        let root = root().await;
        let slow = Held::serve(|query| Some(answer(query, vec![a("www.example.com", SLOW)]))).await;
        let failing = FakeServer::serve(Box::new(servfail)).await;
        let (namespace, ends) = gated(&root, slow.socket, failing.socket);

        let (reply, ()) = within(async {
            tokio::join!(
                namespace.resolve_within("www.example.com", RecordType::A, WALK),
                async {
                    one(&ends).await;
                    slow.open();
                }
            )
        })
        .await;

        assert_eq!(address_in(&reply.unwrap()), Some(SLOW));
        assert_eq!((slow.queries(), failing.queries()), (1, 1));
    }
}

mod case {
    use super::*;

    /// A walk whose client writes every name in a random case.
    fn randomising(namespace: Namespace) -> Namespace {
        let mut iteration = namespace.iteration;
        iteration.client = UpstreamClient::new()
            .with_timeout(Duration::from_millis(300))
            .with_case_randomisation(true);
        Namespace { iteration }
    }

    /// A server that does not copy the case: it answers with the first letter of the
    /// question's name turned to the other case. So a query in a random case always reads its
    /// reply as one in another case, and a query in the caller's case, which is not checked,
    /// takes it. A server that lowered the name stood here before, and a query drawn all in
    /// lower case, one in 8192, took its reply as the answer.
    fn turning(query: &Message<'_>) -> Option<Message<'static>> {
        let mut message = answer(
            query,
            vec![a("www.example.com", Ipv4Addr::new(203, 0, 113, 1))],
        );
        message.questions[0].name = super::hedge::turned(&message.questions[0].name);
        Some(message)
    }

    /// Every query carries a random case, the reply copies it, and the answer comes back in
    /// the case the caller asked in.
    #[tokio::test]
    async fn a_randomised_query_resolves_in_the_callers_case() {
        let (root, com) = root_and_com().await;
        let example = example_com().await;
        let namespace = randomising(Namespace::new(
            &[(ip(1), &root), (ip(2), &com), (ip(3), &example)],
            Limits::default(),
        ));

        let reply = namespace
            .resolve("www.example.com", RecordType::A)
            .await
            .unwrap();

        assert_eq!(reply.rcode(), Rcode::NOERROR);
        assert!(reply.answers[0].name.eq_exact(&name("www.example.com")));
    }

    /// A server that rewrites the case of the question is not believed, and the next server
    /// answers.
    #[tokio::test]
    async fn a_server_that_rewrites_the_case_is_passed_over() {
        let root = FakeServer::serve(Box::new(|query| {
            Some(referral(
                query,
                "example.com",
                &[
                    ("ns1.example.com", Some(ip(6))),
                    ("ns2.example.com", Some(ip(3))),
                ],
            ))
        }))
        .await;
        let rewriting = FakeServer::serve(Box::new(turning)).await;
        let example = example_com().await;
        let namespace = randomising(Namespace::new(
            &[(ip(1), &root), (ip(6), &rewriting), (ip(3), &example)],
            Limits::default(),
        ));

        let reply = namespace
            .resolve("www.example.com", RecordType::A)
            .await
            .unwrap();

        assert_eq!(reply.rcode(), Rcode::NOERROR);
        assert_eq!(
            rewriting.queries(),
            1,
            "one datagram, and the next server was asked"
        );
    }

    /// A zone with one server that rewrites the case costs three queries: randomised over UDP,
    /// randomised over TCP, and then in the caller's case. The TCP mismatch marks the server,
    /// so the next walk asks it in the caller's case at once.
    #[tokio::test]
    async fn a_lone_server_that_rewrites_the_case_costs_three_queries_once() {
        let root = FakeServer::serve(Box::new(|query| {
            Some(referral(
                query,
                "example.com",
                &[("ns1.example.com", Some(ip(6)))],
            ))
        }))
        .await;
        let rewriting = FakeServer::serve(Box::new(turning)).await;
        let namespace = randomising(Namespace::new(
            &[(ip(1), &root), (ip(6), &rewriting)],
            Limits::default(),
        ));

        let reply = namespace
            .resolve("www.example.com", RecordType::A)
            .await
            .unwrap();
        assert_eq!(reply.rcode(), Rcode::NOERROR);
        assert_eq!(rewriting.queries(), 3);
        assert_eq!(
            super::last_hour::counted(&namespace.iteration),
            (2, 0, 0),
            "the root, and one exchange of three queries"
        );

        let again = namespace
            .resolve("www.example.com", RecordType::A)
            .await
            .unwrap();
        assert_eq!(again.rcode(), Rcode::NOERROR);
        assert_eq!(
            rewriting.queries(),
            4,
            "marked, so one query in the caller's case"
        );
    }

    /// A server that rewrites the case is measured as a silent one. It otherwise stayed
    /// without a sample, and a server without one leads every choice, so every resolution
    /// paid for its reply. Found by review.
    ///
    /// The hedge is off, so every query the rewriting server hears is one where it led. With
    /// the hedge on, a reply from the measured server that took three times its loopback
    /// average, a few milliseconds, sent the same question to the next server in the order,
    /// which is the rewriting one. That is the hedge doing its job, and it failed this test
    /// about one run in ten.
    #[tokio::test]
    async fn a_server_that_rewrites_the_case_stops_leading() {
        let root = FakeServer::serve(Box::new(|query| {
            Some(referral(
                query,
                "example.com",
                &[
                    ("ns1.example.com", Some(ip(6))),
                    ("ns2.example.com", Some(ip(3))),
                ],
            ))
        }))
        .await;
        let rewriting = FakeServer::serve(Box::new(turning)).await;
        let example = example_com().await;
        let mut namespace = randomising(Namespace::new(
            &[(ip(1), &root), (ip(6), &rewriting), (ip(3), &example)],
            Limits::default(),
        ));
        namespace.iteration = namespace.iteration.clone().with_hedge(false);

        for _ in 0..5 {
            namespace
                .resolve("www.example.com", RecordType::A)
                .await
                .unwrap();
        }

        assert_eq!(
            rewriting.queries(),
            1,
            "asked on the first turn, and never led again"
        );
        assert!(
            namespace.iteration.health.latency(IpAddr::V4(ip(6)))
                > namespace.iteration.health.latency(IpAddr::V4(ip(3))),
            "the rewriting server is measured behind the one that answers"
        );
    }

    /// A zone whose only reachable server rewrites the case still resolves. The walk moves on
    /// from it, the other server stays silent, and then the rewriting server gets the whole
    /// sequence. Found by review: the first version escalated only on the last server listed,
    /// so a silent last server left the zone unresolvable.
    #[tokio::test]
    async fn a_rewriting_server_is_escalated_when_no_other_answers() {
        let root = FakeServer::serve(Box::new(|query| {
            Some(referral(
                query,
                "example.com",
                &[
                    ("ns1.example.com", Some(ip(6))),
                    ("ns2.example.com", Some(ip(7))),
                ],
            ))
        }))
        .await;
        let rewriting = FakeServer::serve(Box::new(turning)).await;
        let dead = FakeServer::serve(Box::new(|_| None)).await;
        let namespace = randomising(Namespace::new(
            &[(ip(1), &root), (ip(6), &rewriting), (ip(7), &dead)],
            Limits::default(),
        ));

        let reply = namespace
            .resolve("www.example.com", RecordType::A)
            .await
            .unwrap();

        assert_eq!(reply.rcode(), Rcode::NOERROR);
        assert_eq!(dead.queries(), 1);
        assert_eq!(
            rewriting.queries(),
            3,
            "one datagram in the loop, then a stream, and then the caller's case"
        );
        let hour = namespace.iteration.last_hour(Instant::now()).unwrap();
        assert_eq!(
            (hour.answered, hour.failed, hour.dropped),
            (2, 2, 0),
            "the root and the stream answer, and the datagram and the silent server fail"
        );
    }

    /// The case escalation is one step over TCP with its two queries, after the datagram that
    /// came back in another case and the server that stayed silent. Break: record no step of
    /// the escalation.
    #[tokio::test]
    async fn the_case_escalation_is_one_step_over_tcp() {
        let root = FakeServer::serve(Box::new(|query| {
            Some(referral(
                query,
                "example.com",
                &[
                    ("ns1.example.com", Some(ip(6))),
                    ("ns2.example.com", Some(ip(7))),
                ],
            ))
        }))
        .await;
        let rewriting = FakeServer::serve(Box::new(turning)).await;
        let dead = FakeServer::serve(Box::new(|_| None)).await;
        let namespace = randomising(Namespace::new(
            &[(ip(1), &root), (ip(6), &rewriting), (ip(7), &dead)],
            Limits::default(),
        ));
        let request = Request::new(Question {
            name: name("www.example.com"),
            qtype: RecordType::A,
            qclass: Class::IN,
        });
        let mut path = Path::new();
        let walked = namespace
            .iteration
            .resolve_traced(&request, Instant::now() + Duration::from_secs(3), &mut path)
            .await;
        assert_eq!(walked.unwrap().reply.rcode(), Rcode::NOERROR);
        let zone: Vec<_> = path
            .steps()
            .iter()
            .filter(|step| {
                step.zone
                    .as_ref()
                    .is_some_and(|zone| zone.to_string() == "example.com.")
            })
            .map(|step| (step.socket(), step.protocol, step.outcome, step.queries))
            .collect();
        assert_eq!(zone.len(), 3, "{zone:?}");
        assert_eq!(
            zone.last(),
            Some(&(rewriting.socket, UpstreamProtocol::Tcp, Outcome::Answer, 2))
        );
        assert!(zone.contains(&(
            rewriting.socket,
            UpstreamProtocol::Udp,
            Outcome::Unusable,
            1
        )));
        assert!(zone.contains(&(dead.socket, UpstreamProtocol::Udp, Outcome::Timeout, 1)));
    }

    /// A lone server that refuses the OPT record and rewrites the case still resolves. The
    /// retry without the OPT record mismatches, and the sequence runs without it: four
    /// queries. Found by review: the first version never took such a server to TCP, so it was
    /// never marked and failed every time.
    #[tokio::test]
    async fn a_server_without_edns_that_rewrites_the_case_resolves() {
        let root = FakeServer::serve(Box::new(|query| {
            Some(referral(
                query,
                "example.com",
                &[("ns1.example.com", Some(ip(6)))],
            ))
        }))
        .await;
        let old = FakeServer::serve(Box::new(|query| match query.edns.is_some() {
            true => {
                let mut reply = Message::response_to(query, 512).into_owned();
                reply.edns = None;
                reply.set_rcode(Rcode::FORMERR);
                Some(reply)
            }
            false => turning(query),
        }))
        .await;
        let namespace = randomising(Namespace::new(
            &[(ip(1), &root), (ip(6), &old)],
            Limits::default(),
        ));

        let reply = namespace
            .resolve("www.example.com", RecordType::A)
            .await
            .unwrap();

        assert_eq!(reply.rcode(), Rcode::NOERROR);
        assert_eq!(old.queries(), 4);
    }

    /// Every reply in another case counts against the refused-reply bound, so a zone of
    /// servers that all rewrite the case cannot spend the whole query budget. Found by review.
    #[tokio::test]
    async fn a_mismatch_counts_as_a_refused_reply() {
        let root = FakeServer::serve(Box::new(|query| {
            Some(referral(
                query,
                "example.com",
                &[
                    ("ns1.example.com", Some(ip(6))),
                    ("ns2.example.com", Some(ip(7))),
                ],
            ))
        }))
        .await;
        let first = FakeServer::serve(Box::new(turning)).await;
        let second = FakeServer::serve(Box::new(turning)).await;
        let limits = Limits {
            refused: 1,
            ..Limits::default()
        };
        let namespace = randomising(Namespace::new(
            &[(ip(1), &root), (ip(6), &first), (ip(7), &second)],
            limits,
        ));

        let error = namespace
            .resolve("www.example.com", RecordType::A)
            .await
            .unwrap_err();

        assert!(
            matches!(error, IterationError::Spent(Bound::Refused)),
            "{error:?}"
        );
    }

    /// A server that answers nothing keeps its randomisation. A timeout is not a mismatch.
    #[tokio::test]
    async fn a_timeout_never_costs_the_case() {
        let root = FakeServer::serve(Box::new(|query| {
            Some(referral(
                query,
                "example.com",
                &[("ns1.example.com", Some(ip(6)))],
            ))
        }))
        .await;
        let dead = FakeServer::serve(Box::new(|_| None)).await;
        let namespace = randomising(Namespace::new(
            &[(ip(1), &root), (ip(6), &dead)],
            Limits::default(),
        ));

        let error = namespace
            .resolve("www.example.com", RecordType::A)
            .await
            .unwrap_err();

        assert!(error.is_network(), "{error:?}");
        assert_eq!(
            dead.queries(),
            1,
            "one datagram, and no stream or retry for the case"
        );
    }
}

/// The walk of a stub zone (`crate::stub`).
mod stub_walk {
    use super::*;
    use crate::stub::{StartError, StubStart, StubWalk};

    /// `dc1.corp.example` at `ip(53)`, the server of the stub of these tests.
    fn dc1_start() -> StubStart {
        StubStart::new(
            name("corp.example"),
            vec![(name("dc1.corp.example"), vec![IpAddr::V4(ip(53))])],
        )
        .expect("a start")
    }

    /// The walk of the stub `corp.example` from `dc1_start`, over the routes of `routes`.
    fn stub_walk(routes: &[(Ipv4Addr, &FakeServer)]) -> (StubWalk, Namespace) {
        let namespace = Namespace::new(routes, Limits::default());
        (
            StubWalk::new(&namespace.iteration, dc1_start(), None).expect("a walk"),
            namespace,
        )
    }

    fn request(qname: &str) -> Request<'static> {
        Request::new(Question {
            name: name(qname),
            qtype: RecordType::A,
            qclass: Class::IN,
        })
    }

    fn deadline() -> Instant {
        Instant::now() + Duration::from_secs(5)
    }

    fn cname(owner: &str, target: &str) -> Record<'static> {
        Record::new(name(owner), Class::IN, ttl(300), RData::Cname(name(target)))
    }

    /// A name below the stub is asked of its server, and its answer comes back. The public store
    /// learns nothing of the stub, and the root is never asked.
    #[tokio::test]
    async fn a_walk_starts_at_the_servers_of_the_stub() {
        let root = FakeServer::serve(Box::new(|_| None)).await;
        let dc1 = FakeServer::serve(Box::new(|query| {
            Some(answer(query, vec![a("www.corp.example", ip(80))]))
        }))
        .await;
        let (walk, namespace) = stub_walk(&[(ip(1), &root), (ip(53), &dc1)]);
        let walked = walk
            .resolve(&request("www.corp.example"), deadline())
            .await
            .unwrap();
        assert_eq!(walked.reply.answers, vec![a("www.corp.example", ip(80))]);
        assert_eq!((dc1.queries(), root.queries()), (1, 0));
        let now = std::time::Instant::now();
        let public = namespace.iteration.delegations();
        let held = public.closest(&name("www.corp.example"), RecordType::A, now);
        assert!(
            held.is_some_and(|zone| zone.apex().is_root()),
            "the public store"
        );
    }

    /// A cut below the stub is followed, and kept in the store of the route alone.
    #[tokio::test]
    async fn a_cut_below_the_stub_stays_in_its_store() {
        let dc1 = FakeServer::serve(Box::new(|query| {
            Some(referral(
                query,
                "lab.corp.example",
                &[("ns.lab.corp.example", Some(ip(54)))],
            ))
        }))
        .await;
        let lab = FakeServer::serve(Box::new(|query| {
            Some(answer(query, vec![a("host.lab.corp.example", ip(81))]))
        }))
        .await;
        let (walk, namespace) = stub_walk(&[(ip(53), &dc1), (ip(54), &lab)]);
        let walked = walk
            .resolve(&request("host.lab.corp.example"), deadline())
            .await
            .unwrap();
        assert_eq!(
            walked.reply.answers,
            vec![a("host.lab.corp.example", ip(81))]
        );
        let now = std::time::Instant::now();
        let apex_of = |store: &Delegations| {
            store
                .closest(&name("host.lab.corp.example"), RecordType::A, now)
                .map(|zone| zone.apex().clone())
        };
        assert_eq!(apex_of(walk.delegations()), Some(name("lab.corp.example")));
        assert_eq!(
            apex_of(namespace.iteration.delegations()),
            Some(Name::root())
        );
    }

    /// A name outside the stub ends at once with `OutsideStub` for the stub's apex, and no server
    /// is asked.
    #[tokio::test]
    async fn a_name_outside_the_stub_is_not_walked() {
        let root = FakeServer::serve(Box::new(|_| None)).await;
        let dc1 = FakeServer::serve(Box::new(|query| {
            Some(answer(query, vec![a("www.corp.example", ip(80))]))
        }))
        .await;
        let (walk, _) = stub_walk(&[(ip(1), &root), (ip(53), &dc1)]);
        let refused = walk.resolve(&request("www.example.org"), deadline()).await;
        assert!(
            matches!(&refused, Err(IterationError::OutsideStub { apex }) if apex.eq_exact(&name("corp.example"))),
            "{refused:?}"
        );
        assert_eq!((dc1.queries(), root.queries()), (0, 0));
        assert!(
            !IterationError::OutsideStub {
                apex: name("corp.example")
            }
            .is_network()
        );
    }

    /// Past the expire of its learned servers, the walk of a stub asks none of them, and a
    /// probe gets no reply. A walk that was under way when the expire passed ends in the
    /// refusal too, so what it brought back answers nobody.
    #[tokio::test]
    async fn a_walk_past_the_expire_of_its_servers_asks_nobody() {
        let dc1 = FakeServer::serve(Box::new(|query| {
            let (qname, _) = asked(query);
            if qname == "slow.corp.example" {
                std::thread::sleep(Duration::from_millis(200));
            }
            Some(answer(query, vec![a(&qname, ip(80))]))
        }))
        .await;
        let (walk, _) = stub_walk(&[(ip(53), &dc1)]);
        let now = std::time::SystemTime::now();
        let gone = walk
            .clone()
            .with_expires(Some(now - Duration::from_secs(1)));
        let refused = gone.resolve(&request("www.corp.example"), deadline()).await;
        let apex = name("corp.example");
        assert!(
            matches!(&refused, Err(IterationError::StubExpired { apex: at }) if *at == apex),
            "{refused:?}"
        );
        assert!(!refused.unwrap_err().is_network());
        let probed = gone.probe(&name("www.corp.example"), deadline()).await;
        assert!(
            matches!(&probed, Err(IterationError::StubExpired { apex: at }) if *at == apex),
            "{probed:?}"
        );
        assert_eq!(dc1.queries(), 0);
        let soon = walk
            .clone()
            .with_expires(Some(now + Duration::from_millis(100)));
        let late = soon
            .resolve(&request("slow.corp.example"), deadline())
            .await;
        assert!(
            matches!(&late, Err(IterationError::StubExpired { .. })),
            "{late:?}"
        );
        assert_eq!(dc1.queries(), 1, "the walk was under way");
        let fresh = walk.with_expires(Some(now + Duration::from_secs(3600)));
        assert!(
            fresh
                .resolve(&request("www.corp.example"), deadline())
                .await
                .is_ok()
        );
    }

    /// The start is pinned: the NS set that a server of the stub gives at the apex, in an answer
    /// to the question of the NS set, or beside an answer, never replaces it. The next names
    /// still go to `dc1`. Review found the start an ordinary delegation that such a set replaced.
    #[tokio::test]
    async fn the_start_is_pinned() {
        let dc9 = FakeServer::serve(Box::new(|query| Some(answer(query, Vec::new())))).await;
        let dc1 = FakeServer::serve(Box::new(|query| {
            let (qname, qtype) = asked(query);
            let mut message = match qtype {
                RecordType::NS => answer(query, vec![ns("corp.example", "dc9.corp.example")]),
                _ => {
                    let mut message = answer(query, vec![a(&qname, ip(80))]);
                    message
                        .authorities
                        .push(ns("corp.example", "dc9.corp.example"));
                    message
                }
            };
            message.additionals.push(a("dc9.corp.example", ip(59)));
            Some(message)
        }))
        .await;
        let (walk, _) = stub_walk(&[(ip(53), &dc1), (ip(59), &dc9)]);
        let mut servers = request("corp.example");
        servers.question.qtype = RecordType::NS;
        walk.resolve(&servers, deadline()).await.unwrap();
        for qname in ["www.corp.example", "www2.corp.example", "www3.corp.example"] {
            let walked = walk.resolve(&request(qname), deadline()).await.unwrap();
            assert_eq!(walked.reply.answers, vec![a(qname, ip(80))]);
        }
        assert_eq!((dc1.queries(), dc9.queries()), (4, 0));
        let now = std::time::Instant::now();
        let held = walk
            .delegations()
            .closest(&name("corp.example"), RecordType::A, now)
            .expect("the start");
        let names: Vec<&Name<'static>> = held.server_names().collect();
        assert_eq!(names, vec![&name("dc1.corp.example")]);
    }

    /// A store that loses the start in the middle of a walk does not end it. Here the server of
    /// a cut inside the stub flushes the store and answers with an alias to another name of the
    /// stub, above the cut. The restart reads the start itself, and its server answers. Review
    /// found the restart ending outside the stub.
    #[tokio::test]
    async fn a_lost_start_is_read_from_the_start_itself() {
        let dc1 = FakeServer::serve(Box::new(|query| {
            let (qname, _) = asked(query);
            Some(match qname.as_str() {
                "y.corp.example" => answer(query, vec![a("y.corp.example", ip(82))]),
                _ => referral(
                    query,
                    "lab.corp.example",
                    &[("ns.lab.corp.example", Some(ip(54)))],
                ),
            })
        }))
        .await;
        let store: Arc<std::sync::OnceLock<Arc<Delegations>>> = Arc::default();
        let flushed = Arc::clone(&store);
        let lab = FakeServer::serve(Box::new(move |query| {
            if let Some(store) = flushed.get() {
                store.flush(&tadoru_core::cached::Flush::All);
            }
            Some(answer(
                query,
                vec![cname("host.lab.corp.example", "y.corp.example")],
            ))
        }))
        .await;
        let (walk, _) = stub_walk(&[(ip(53), &dc1), (ip(54), &lab)]);
        store.set(Arc::clone(walk.delegations())).unwrap();
        let walked = walk
            .resolve(&request("host.lab.corp.example"), deadline())
            .await
            .unwrap();
        assert_eq!(
            walked.reply.answers,
            vec![
                cname("host.lab.corp.example", "y.corp.example"),
                a("y.corp.example", ip(82))
            ]
        );
    }

    /// The walk of a stub sends no DO bit and may drop the OPT record for a server that does
    /// not know EDNS, even where the walk it was made from validates. Review found the DO bit of
    /// the base walk kept.
    #[tokio::test]
    async fn the_walk_of_a_stub_asks_without_dnssec() {
        let dc1 = FakeServer::serve(Box::new(|query| {
            if query.edns.is_some() {
                // A server that knows no EDNS answers FORMERR with no OPT record of its own.
                let mut refused = reply(query, true);
                refused.edns = None;
                refused.set_rcode(Rcode::FORMERR);
                return Some(refused);
            }
            Some(answer(query, vec![a("www.corp.example", ip(80))]))
        }))
        .await;
        let mut namespace = Namespace::new(&[(ip(53), &dc1)], Limits::default());
        namespace.iteration.client = namespace.iteration.client.clone().with_dnssec(true);
        let walk = StubWalk::new(&namespace.iteration, dc1_start(), None).expect("a walk");
        let walked = walk
            .resolve(&request("www.corp.example"), deadline())
            .await
            .unwrap();
        assert_eq!(walked.reply.answers, vec![a("www.corp.example", ip(80))]);
    }

    /// A walk that asks for no DNSSEC sends the DO and CD bits of the client as they are, as a
    /// forward that validates nothing does, so a client that sets DO gets the signatures.
    /// Review found them cleared.
    #[tokio::test]
    async fn the_walk_of_a_stub_sends_the_dnssec_bits_of_the_client() {
        for (dnssec_ok, checking_disabled) in
            [(false, false), (true, false), (false, true), (true, true)]
        {
            let seen: Arc<std::sync::Mutex<Vec<(bool, bool)>>> = Arc::default();
            let heard = Arc::clone(&seen);
            let dc1 = FakeServer::serve(Box::new(move |query| {
                let dnssec_ok = query.edns.as_ref().is_some_and(|edns| edns.dnssec_ok);
                heard
                    .lock()
                    .unwrap()
                    .push((dnssec_ok, query.flags.checking_disabled()));
                Some(answer(query, vec![a("www.corp.example", ip(80))]))
            }))
            .await;
            let namespace = Namespace::new(&[(ip(53), &dc1)], Limits::default());
            let walk = StubWalk::new(&namespace.iteration, dc1_start(), None).expect("a walk");
            let mut asked = request("www.corp.example");
            asked.dnssec_ok = dnssec_ok;
            asked.checking_disabled = checking_disabled;
            let walked = walk.resolve(&asked, deadline()).await.unwrap();
            assert_eq!(walked.reply.answers, vec![a("www.corp.example", ip(80))]);
            let seen = seen.lock().unwrap();
            assert!(!seen.is_empty());
            assert!(
                seen.iter()
                    .all(|&seen| seen == (dnssec_ok, checking_disabled)),
                "{dnssec_ok} {checking_disabled}: {seen:?}"
            );
        }
    }

    /// A client without DO still gets the retry without OPT against a server that does not
    /// know EDNS.
    #[tokio::test]
    async fn the_walk_of_a_stub_retries_without_opt_for_a_client_without_dnssec() {
        let dc1 = FakeServer::serve(Box::new(move |query| {
            if query.edns.is_some() {
                let mut refused = reply(query, true);
                refused.edns = None;
                refused.set_rcode(Rcode::FORMERR);
                return Some(refused);
            }
            Some(answer(query, vec![a("www.corp.example", ip(80))]))
        }))
        .await;
        let namespace = Namespace::new(&[(ip(53), &dc1)], Limits::default());
        let walk = StubWalk::new(&namespace.iteration, dc1_start(), None).expect("a walk");
        let walked = walk
            .resolve(&request("www.corp.example"), deadline())
            .await
            .unwrap();
        assert_eq!(walked.reply.answers, vec![a("www.corp.example", ip(80))]);
    }

    /// The probe of a stub asks each server of the zone of the name, with DO and CD set, and
    /// gives back the reply of each one unjudged, and `None` for a server that is silent. The
    /// first reply is the walk's. A name outside the stub asks nobody.
    #[tokio::test]
    async fn the_probe_of_a_stub_asks_each_server() {
        let seen: Arc<std::sync::Mutex<Vec<(bool, bool)>>> = Arc::default();
        let heard = Arc::clone(&seen);
        let dc1 = FakeServer::serve(Box::new(move |query| {
            let dnssec_ok = query.edns.as_ref().is_some_and(|edns| edns.dnssec_ok);
            heard
                .lock()
                .unwrap()
                .push((dnssec_ok, query.flags.checking_disabled()));
            Some(answer(query, vec![soa("corp.example")]))
        }))
        .await;
        let silent = FakeServer::serve(Box::new(|_| None)).await;
        let start = StubStart::new(
            name("corp.example"),
            vec![
                (name("dc1.corp.example"), vec![IpAddr::V4(ip(53))]),
                (name("dc2.corp.example"), vec![IpAddr::V4(ip(54))]),
            ],
        )
        .expect("a start");
        let namespace = Namespace::new(&[(ip(53), &dc1), (ip(54), &silent)], Limits::default());
        let walk = StubWalk::new(&namespace.iteration, start, None)
            .expect("a walk")
            .with_dnssec(true);
        let deadline = Instant::now() + Duration::from_secs(2);
        let replies = walk.probe(&name("corp.example"), deadline).await.unwrap();
        assert_eq!(replies.len(), 3, "{replies:?}");
        let read = |reply: &ProbeReply| match reply {
            ProbeReply::Read(reply) => Some(reply.answers.clone()),
            ProbeReply::Alias | ProbeReply::Silent => None,
        };
        assert_eq!(
            read(&replies[0]),
            Some(vec![soa("corp.example")]),
            "the walk"
        );
        let answered: Vec<_> = replies[1..].iter().filter_map(read).collect();
        assert_eq!(answered, vec![vec![soa("corp.example")]]);
        assert!(replies[1..].contains(&ProbeReply::Silent));
        assert!(silent.queries() >= 1, "the silent server was not asked");
        assert!(
            seen.lock()
                .unwrap()
                .iter()
                .all(|&seen| seen == (true, true))
        );
        assert!(
            walk.probe(&name("example"), deadline)
                .await
                .unwrap()
                .is_empty()
        );
    }

    /// The probe of a stub reads the reply of a server that is an alias as an alias, the
    /// reply of the walk and that of the server alike, so its caller does not count it as a
    /// silent server.
    #[tokio::test]
    async fn the_probe_of_a_stub_marks_an_alias() {
        let dc1 = FakeServer::serve(Box::new(|query| {
            Some(answer(
                query,
                vec![cname("www.corp.example", "www.elsewhere.example")],
            ))
        }))
        .await;
        let namespace = Namespace::new(&[(ip(53), &dc1)], Limits::default());
        let walk = StubWalk::new(&namespace.iteration, dc1_start(), None)
            .expect("a walk")
            .with_dnssec(true);
        let replies = walk
            .probe(&name("www.corp.example"), deadline())
            .await
            .unwrap();
        assert_eq!(replies, vec![ProbeReply::Alias, ProbeReply::Alias]);
    }

    /// A server that answers the probe with an alias that leads nowhere, an alias of another
    /// name and no SOA, gives what it gave before the walk refused such a reply: a NODATA of
    /// the name, from the walk of the probe and from the server alike, which the probe reads
    /// and judges. Checked against the base commit. Break: probe with `Stray::Refuse` (both
    /// read as silent).
    #[tokio::test]
    async fn the_probe_of_a_stub_reads_an_alias_that_leads_nowhere_as_before() {
        let dc1 = FakeServer::serve(Box::new(|query| {
            Some(answer(
                query,
                vec![cname("old.corp.example", "www.corp.example")],
            ))
        }))
        .await;
        let namespace = Namespace::new(&[(ip(53), &dc1)], Limits::default());
        let walk = StubWalk::new(&namespace.iteration, dc1_start(), None)
            .expect("a walk")
            .with_dnssec(true);
        let replies = walk
            .probe(&name("www.corp.example"), deadline())
            .await
            .unwrap();
        // The base commit gives a NODATA of the name, from the walk and from the server.
        assert_eq!(replies.len(), 2, "{replies:?}");
        for reply in &replies {
            let ProbeReply::Read(reply) = reply else {
                panic!("{replies:?}");
            };
            assert_eq!(reply.rcode(), Rcode::NOERROR);
            assert!(reply.answers.is_empty(), "{reply:?}");
        }
    }

    /// A walk of a stub that asks for DNSSEC sends DO and CD on every query, for a route that
    /// judges its answers by the chain of trust, whatever the request holds.
    #[tokio::test]
    async fn a_walk_of_a_stub_that_asks_for_dnssec_sends_the_bits() {
        let seen: Arc<std::sync::Mutex<Vec<(bool, bool)>>> = Arc::default();
        let heard = Arc::clone(&seen);
        let dc1 = FakeServer::serve(Box::new(move |query| {
            let dnssec_ok = query.edns.as_ref().is_some_and(|edns| edns.dnssec_ok);
            heard
                .lock()
                .unwrap()
                .push((dnssec_ok, query.flags.checking_disabled()));
            Some(answer(query, vec![a("www.corp.example", ip(80))]))
        }))
        .await;
        let namespace = Namespace::new(&[(ip(53), &dc1)], Limits::default());
        let walk = StubWalk::new(&namespace.iteration, dc1_start(), None)
            .expect("a walk")
            .with_dnssec(true);
        // A request with neither bit: the walk sets them itself.
        let walked = walk
            .resolve(&request("www.corp.example"), deadline())
            .await
            .unwrap();
        assert_eq!(walked.reply.answers, vec![a("www.corp.example", ip(80))]);
        let seen = seen.lock().unwrap();
        assert!(!seen.is_empty());
        assert!(
            seen.iter().all(|&(dnssec_ok, cd)| dnssec_ok && cd),
            "{seen:?}"
        );
    }

    /// The store of a route accounts for its bound and no more, however many cuts the servers
    /// of the stub give.
    #[tokio::test]
    async fn the_store_of_a_stub_holds_its_bound() {
        let dc1 = FakeServer::serve(Box::new(|query| {
            let (qname, _) = asked(query);
            let cut = qname
                .split_once('.')
                .map_or(qname.as_str(), |(_, rest)| rest)
                .to_owned();
            let server = format!("ns.{cut}");
            Some(referral(query, &cut, &[(&server, Some(ip(54)))]))
        }))
        .await;
        let lab = FakeServer::serve(Box::new(|query| {
            let (qname, _) = asked(query);
            Some(answer(query, vec![a(&qname, ip(81))]))
        }))
        .await;
        let (walk, _) = stub_walk(&[(ip(53), &dc1), (ip(54), &lab)]);
        assert_eq!(walk.delegations().budget(), StubWalk::STORE_BYTES);
        for at in 0..300 {
            let qname = format!("host.cut{at}.corp.example");
            walk.resolve(&request(&qname), deadline()).await.unwrap();
        }
        assert!(
            walk.delegations().accounted_bytes() <= StubWalk::STORE_BYTES,
            "{} bytes",
            walk.delegations().accounted_bytes()
        );
    }

    /// Two starts with the same servers and addresses in another order are one start, and
    /// another address makes another start.
    #[test]
    fn a_start_is_equal_in_any_order() {
        let server = |n: u8, addresses: Vec<u8>| {
            (
                name(&format!("ns{n}.corp.example")),
                addresses
                    .into_iter()
                    .map(|last| IpAddr::V4(ip(last)))
                    .collect(),
            )
        };
        let start = |servers| StubStart::new(name("corp.example"), servers).expect("a start");
        let one = start(vec![server(1, vec![53, 54]), server(2, vec![55])]);
        assert_eq!(
            one,
            start(vec![server(2, vec![55]), server(1, vec![54, 53])])
        );
        assert_ne!(
            one,
            start(vec![server(1, vec![53, 54]), server(2, vec![56])])
        );
        assert_ne!(one, start(vec![server(1, vec![53, 54])]));
        // The text is the same for two equal starts, and another for another start, because
        // the identity of a snapshot reads it.
        let text = one.to_string();
        assert_eq!(
            text,
            start(vec![server(2, vec![55]), server(1, vec![54, 53, 54])]).to_string()
        );
        assert_eq!(
            text,
            format!(
                "corp.example. ns1.corp.example. {},{} ns2.corp.example. {}",
                ip(53),
                ip(54),
                ip(55)
            )
        );
        assert_ne!(
            text,
            start(vec![server(1, vec![53, 54]), server(2, vec![56])]).to_string()
        );
    }

    /// A start of no server, of more servers than a delegation holds, of more addresses of one
    /// server, of one server twice, of an address of a server outside the stub, or with no
    /// server to send to, is refused with what it holds.
    #[test]
    fn a_start_is_one_that_the_walk_can_use() {
        let apex = || name("corp.example");
        let server = |at: usize| {
            (
                name(&format!("ns{at}.corp.example")),
                vec![IpAddr::V4(ip(53))],
            )
        };
        assert_eq!(
            StubStart::new(apex(), Vec::new()),
            Err(StartError::NoServers)
        );
        let many: Vec<_> = (0..=Delegations::MAX_SERVERS).map(server).collect();
        assert_eq!(
            StubStart::new(apex(), many),
            Err(StartError::TooManyServers {
                servers: Delegations::MAX_SERVERS + 1,
                limit: Delegations::MAX_SERVERS
            })
        );
        let wide = vec![(
            name("dc1.corp.example"),
            (0..=Delegations::MAX_ADDRESSES)
                .map(|at| IpAddr::V4(Ipv4Addr::new(10, 0, 0, u8::try_from(at).unwrap())))
                .collect(),
        )];
        assert_eq!(
            StubStart::new(apex(), wide),
            Err(StartError::TooManyAddresses {
                server: name("dc1.corp.example"),
                limit: Delegations::MAX_ADDRESSES
            })
        );
        let twice = vec![server(0), (name("NS0.corp.example"), Vec::new())];
        assert_eq!(
            StubStart::new(apex(), twice),
            Err(StartError::Twice {
                server: name("NS0.corp.example")
            })
        );
        let outside = vec![
            server(0),
            (name("ns.elsewhere.example"), vec![IpAddr::V4(ip(60))]),
        ];
        assert_eq!(
            StubStart::new(apex(), outside),
            Err(StartError::AddressOutside {
                server: name("ns.elsewhere.example")
            })
        );
        let unsendable = vec![(
            name("dc1.corp.example"),
            vec![IpAddr::V4(Ipv4Addr::new(0, 0, 0, 0))],
        )];
        assert_eq!(
            StubStart::new(apex(), unsendable),
            Err(StartError::NobodyToAsk)
        );
        assert!(StubStart::new(apex(), vec![server(0)]).is_ok());
        // A server outside the stub is one to ask, through the ordinary route. A walk with no
        // such route refuses a start of such servers alone (`stub_walk_outside`).
        assert!(StubStart::new(apex(), vec![(name("ns.elsewhere.example"), Vec::new())]).is_ok());
        assert!(
            StubStart::new(
                apex(),
                vec![server(0), (name("ns.elsewhere.example"), Vec::new())]
            )
            .is_ok()
        );
    }

    /// A walk made again for a reload keeps the store of the walk before it where both start at
    /// the same servers, and takes a new one where the servers moved.
    #[test]
    fn a_walk_with_the_same_start_keeps_the_store() {
        let namespace = Namespace::new(&[], Limits::default());
        let first = StubWalk::new(&namespace.iteration, dc1_start(), None).expect("a walk");
        let again = StubWalk::new(&namespace.iteration, dc1_start(), None)
            .expect("a walk")
            .keeping(&first);
        assert!(Arc::ptr_eq(first.delegations(), again.delegations()));
        let moved = StubStart::new(
            name("corp.example"),
            vec![(name("dc2.corp.example"), vec![IpAddr::V4(ip(54))])],
        )
        .expect("a start");
        let other = StubWalk::new(&namespace.iteration, moved, None)
            .expect("a walk")
            .keeping(&first);
        assert!(!Arc::ptr_eq(first.delegations(), other.delegations()));
    }

    /// The start goes back into the store of the route where it is gone, so a flush of the store
    /// does not leave the stub with no servers.
    #[tokio::test]
    async fn the_start_comes_back_after_a_flush() {
        let dc1 = FakeServer::serve(Box::new(|query| {
            Some(answer(query, vec![a("www.corp.example", ip(80))]))
        }))
        .await;
        let (walk, _) = stub_walk(&[(ip(53), &dc1)]);
        let flushed = walk.delegations().flush(&tadoru_core::cached::Flush::All);
        assert!(flushed > 0, "the start was in the store");
        let walked = walk
            .resolve(&request("www.corp.example"), deadline())
            .await
            .unwrap();
        assert_eq!(walked.reply.answers.len(), 1);
    }
}

/// The names of a stub that lead outside it (`crate::stub`).
mod stub_walk_outside {
    use super::*;
    use crate::budget::SocketBudget;
    use crate::health::UpstreamHealth;
    use crate::resolution::{Resolution, RetryPolicy};
    use crate::stub::{Forwarders, Ordinary, Outside, StartError, StubStart, StubWalk};
    use crate::upstream::Upstream;

    fn request(qname: &str) -> Request<'static> {
        Request::new(Question {
            name: name(qname),
            qtype: RecordType::A,
            qclass: Class::IN,
        })
    }

    fn deadline() -> Instant {
        Instant::now() + Duration::from_secs(5)
    }

    /// A walk that primes from the server at `ip(1)`, bound to `start`.
    fn walk_from(routes: &[(Ipv4Addr, &FakeServer)], start: StubStart) -> (StubWalk, Namespace) {
        let namespace = Namespace::new(routes, Limits::default());
        let base = namespace
            .iteration
            .clone()
            .with_hints(vec![IpAddr::V4(ip(1))]);
        (
            StubWalk::new(&base, start, None).expect("a walk"),
            namespace,
        )
    }

    /// A walk bound to `start`, with `limits`, and the ordinary route that `ordinary` makes of
    /// the public walk of the namespace, whose root is at `ip(1)`.
    fn walk_outside(
        routes: &[(Ipv4Addr, &FakeServer)],
        start: StubStart,
        limits: Limits,
        ordinary: impl FnOnce(&Iteration) -> Ordinary,
    ) -> (StubWalk, Namespace) {
        walk_private(routes, start, limits, &[], ordinary)
    }

    /// The same, with the private names `private` of this server.
    fn walk_private(
        routes: &[(Ipv4Addr, &FakeServer)],
        start: StubStart,
        limits: Limits,
        private: &[&str],
        ordinary: impl FnOnce(&Iteration) -> Ordinary,
    ) -> (StubWalk, Namespace) {
        let namespace = Namespace::new(routes, limits);
        let outside = Outside::new(
            ordinary(&namespace.iteration),
            private.iter().map(|text| name(text)).collect(),
        );
        let walk = StubWalk::new(&namespace.iteration, start, Some(outside)).expect("a walk");
        (walk, namespace)
    }

    /// The forwarders of forward mode: each server of `forwarders`, with `budget` sockets.
    fn forwarding_with(forwarders: &[&FakeServer], budget: SocketBudget) -> Ordinary {
        let upstreams: Vec<Upstream> = forwarders
            .iter()
            .map(|forwarder| Upstream::udp([forwarder.socket]))
            .collect();
        let health = Arc::new(UpstreamHealth::new(&upstreams));
        let client = UpstreamClient::new()
            .with_timeout(Duration::from_millis(300))
            .with_budget(budget);
        Ordinary::Forward(Forwarders::new(
            Resolution::new(client, RetryPolicy::default()),
            upstreams,
            health,
        ))
    }

    /// The forwarders of forward mode: each server of `forwarders`, with `policy`, and the
    /// health they share, for a test to read.
    fn forwarding_watched(
        forwarders: &[&FakeServer],
        policy: RetryPolicy,
    ) -> (Ordinary, Arc<UpstreamHealth>) {
        let upstreams: Vec<Upstream> = forwarders
            .iter()
            .map(|forwarder| Upstream::udp([forwarder.socket]))
            .collect();
        let health = Arc::new(UpstreamHealth::new(&upstreams));
        let client = UpstreamClient::new().with_timeout(Duration::from_millis(300));
        let ordinary = Ordinary::Forward(Forwarders::new(
            Resolution::new(client, policy),
            upstreams,
            Arc::clone(&health),
        ));
        (ordinary, health)
    }

    /// The forwarders of forward mode: the one server `forwarder`.
    fn forwarding(forwarder: &FakeServer) -> Ordinary {
        forwarding_with(&[forwarder], SocketBudget::new(64))
    }

    /// A server that answers with `answer`, and keeps the name of each question it hears.
    async fn hearing(
        answer: impl Fn(&Message<'_>) -> Option<Message<'static>> + Send + Sync + 'static,
    ) -> (FakeServer, Arc<std::sync::Mutex<Vec<String>>>) {
        let heard: Arc<std::sync::Mutex<Vec<String>>> = Arc::default();
        let log = Arc::clone(&heard);
        let server = FakeServer::serve(Box::new(move |query| {
            let (qname, _) = asked(query);
            log.lock().unwrap().push(qname);
            answer(query)
        }))
        .await;
        (server, heard)
    }

    /// A stub whose one server is named outside it.
    fn elsewhere() -> StubStart {
        start(vec![("ns.elsewhere.example", Vec::new())])
    }

    /// The server of the stub at `ip(55)`, which answers every name with `ip(80)`.
    async fn stub_server() -> FakeServer {
        FakeServer::serve(Box::new(|query| {
            let (qname, _) = asked(query);
            Some(answer(query, vec![a(&qname, ip(80))]))
        }))
        .await
    }

    /// In forward mode, the lookup of a server of the stub named outside it is a step of the
    /// walk's path at the forwarder, with the purpose `lookup`, before the answer of the
    /// server it found. A forwarder silent past the deadline of the walk gives a `timeout`
    /// lookup step, kept though the deadline ended the lookup, and the walk ends with its
    /// deadline. The forwarder gets a sample at the timeout and no rest. Breaks: give the
    /// resolution a path that is off, or cut it from outside at the deadline.
    #[tokio::test]
    async fn the_lookup_through_the_forwarders_is_a_lookup_step() {
        use crate::path::{Outcome, Purpose};
        let forwarder = FakeServer::serve(Box::new(|query| {
            let (qname, qtype) = asked(query);
            Some(match (qname.as_str(), qtype) {
                ("ns.elsewhere.example", RecordType::A) => {
                    answer(query, vec![a("ns.elsewhere.example", ip(55))])
                }
                _ => reply(query, true),
            })
        }))
        .await;
        let server = stub_server().await;
        let (walk, _namespace) =
            walk_outside(&[(ip(55), &server)], elsewhere(), Limits::default(), |_| {
                forwarding(&forwarder)
            });
        let mut path = Path::new();
        walk.resolve_traced(&request("www.corp.example"), deadline(), &mut path)
            .await
            .unwrap();
        let steps: Vec<_> = path
            .steps()
            .iter()
            .map(|step| (step.socket(), step.name.to_string(), step.purpose))
            .collect();
        assert!(
            steps.contains(&(
                forwarder.socket,
                "ns.elsewhere.example.".to_string(),
                Purpose::Lookup
            )),
            "{steps:?}"
        );
        assert_eq!(
            steps.last(),
            Some(&(
                server.socket,
                "www.corp.example.".to_string(),
                Purpose::Answer
            ))
        );

        let silent = FakeServer::serve(Box::new(|_| None)).await;
        let (ordinary, health) = forwarding_watched(&[&silent], RetryPolicy::default());
        let (walk, _namespace) =
            walk_outside(&[(ip(55), &server)], elsewhere(), Limits::default(), |_| {
                ordinary
            });
        let mut path = Path::new();
        let failed = walk
            .resolve_traced(
                &request("www.corp.example"),
                Instant::now() + Duration::from_millis(150),
                &mut path,
            )
            .await;
        assert!(
            matches!(failed, Err(IterationError::DeadlineSpent)),
            "{failed:?}"
        );
        assert_eq!(health.smoothed(0), Some(Duration::from_millis(300)));
        assert!(
            !health.suspect(0),
            "a cut attempt says nothing of the forwarder"
        );
        assert!(!health.resting(0, Instant::now()));
        let looked: Vec<_> = path
            .steps()
            .iter()
            .map(|step| (step.socket(), step.outcome, step.purpose))
            .collect();
        assert_eq!(
            looked.first(),
            Some(&(silent.socket, Outcome::Timeout, Purpose::Lookup)),
            "{looked:?}"
        );
    }

    /// A forwarder that answers SERVFAIL, and one silent until the deadline of the walk: the
    /// deadline ended the lookup, so the walk ends with it, and the server of the stub is not
    /// marked as one with no address. The control, with the failure code before the
    /// deadline, finds no address and marks the server as before. Break: read the stored
    /// failure code past the deadline as an answer, and the server is marked.
    #[tokio::test]
    async fn a_failure_code_cut_by_the_deadline_is_the_deadline() {
        let failing = FakeServer::serve(Box::new(|query| {
            let mut failed = reply(query, true);
            failed.set_rcode(Rcode::SERVFAIL);
            Some(failed)
        }))
        .await;
        let silent = FakeServer::serve(Box::new(|_| None)).await;
        let server = stub_server().await;
        // Enough attempts that both forwarders are asked before the deadline, in either order.
        let policy = RetryPolicy {
            deadline: Duration::from_secs(3),
            max_retries: 5,
            backoff: Duration::from_millis(1),
        };
        let (ordinary, _) = forwarding_watched(&[&failing, &silent], policy);
        let (walk, namespace) =
            walk_outside(&[(ip(55), &server)], elsewhere(), Limits::default(), |_| {
                ordinary
            });
        let failed = walk
            .resolve(
                &request("www.corp.example"),
                Instant::now() + Duration::from_millis(450),
            )
            .await;
        assert!(
            matches!(failed, Err(IterationError::DeadlineSpent)),
            "{failed:?}"
        );
        let unfound = namespace
            .iteration
            .health
            .unfound(&name("ns.elsewhere.example"), std::time::Instant::now());
        assert!(!unfound, "marked unfound");

        let (ordinary, _) = forwarding_watched(&[&failing], RetryPolicy::default());
        let (walk, namespace) =
            walk_outside(&[(ip(55), &server)], elsewhere(), Limits::default(), |_| {
                ordinary
            });
        let failed = walk.resolve(&request("www.corp.example"), deadline()).await;
        assert!(
            !matches!(failed, Ok(_) | Err(IterationError::DeadlineSpent)),
            "{failed:?}"
        );
        let unfound = namespace
            .iteration
            .health
            .unfound(&name("ns.elsewhere.example"), std::time::Instant::now());
        assert!(unfound, "a failure code is no address");
    }

    /// In recursive mode, the public walk finds the address of a server of the stub named
    /// outside it, and the walk of the stub asks that server. Nothing of the lookup enters the
    /// store of the stub, and no delegation of the public store keeps the address, so each walk
    /// looks it up again.
    #[tokio::test]
    async fn the_public_walk_finds_a_server_outside_the_stub() {
        let root = FakeServer::serve(Box::new(|query| {
            let (qname, _) = asked(query);
            (qname == "ns.elsewhere.example")
                .then(|| answer(query, vec![a("ns.elsewhere.example", ip(55))]))
        }))
        .await;
        let server = stub_server().await;
        let (walk, namespace) = walk_outside(
            &[(ip(1), &root), (ip(55), &server)],
            elsewhere(),
            Limits::default(),
            |public| Ordinary::Walk(public.clone()),
        );
        for round in 1..=2 {
            let qname = format!("www{round}.corp.example");
            let walked = walk.resolve(&request(&qname), deadline()).await.unwrap();
            assert_eq!(walked.reply.answers, vec![a(&qname, ip(80))]);
        }
        // No store kept the address, so the second walk looked it up again. Review found the
        // first version of this test reading a name that no store could hold.
        assert_eq!(root.queries(), 2);
        assert_eq!(server.queries(), 2);
        let now = std::time::Instant::now();
        let outside = name("ns.elsewhere.example");
        let holds = |zone: &Delegation| {
            zone.addresses()
                .iter()
                .any(|known| known.value().name() == &outside)
        };
        let start = walk
            .delegations()
            .closest(&name("corp.example"), RecordType::NS, now)
            .expect("the start");
        assert!(!holds(&start), "the store of the stub");
        let public = namespace.iteration.delegations();
        let root_zone = public
            .closest(&name("corp.example"), RecordType::NS, now)
            .expect("the root");
        assert!(root_zone.apex().is_root());
        assert!(!holds(&root_zone), "the public store");
    }

    /// In forward mode, the forwarders find the address. The root is never asked.
    #[tokio::test]
    async fn the_forwarders_find_a_server_outside_the_stub() {
        let root = FakeServer::serve(Box::new(|_| None)).await;
        let forwarder = FakeServer::serve(Box::new(|query| {
            Some(answer(query, vec![a("ns.elsewhere.example", ip(55))]))
        }))
        .await;
        let server = stub_server().await;
        let (walk, _) = walk_outside(
            &[(ip(1), &root), (ip(55), &server)],
            elsewhere(),
            Limits::default(),
            |_| forwarding(&forwarder),
        );
        let walked = walk
            .resolve(&request("www.corp.example"), deadline())
            .await
            .unwrap();
        assert_eq!(walked.reply.answers, vec![a("www.corp.example", ip(80))]);
        assert_eq!(forwarder.queries(), 1);
        assert_eq!(root.queries(), 0);
    }

    /// A server named by an alias is not used (RFC 2181 section 10.3), so the address behind the
    /// alias is not asked, and neither is the other family.
    #[tokio::test]
    async fn a_server_outside_named_by_an_alias_gets_no_address() {
        let root = FakeServer::serve(Box::new(|_| None)).await;
        let forwarder = FakeServer::serve(Box::new(|query| {
            Some(answer(
                query,
                vec![
                    cname("ns.elsewhere.example", "host.example.net"),
                    a("host.example.net", ip(55)),
                ],
            ))
        }))
        .await;
        let server = stub_server().await;
        let (walk, _) = walk_outside(
            &[(ip(1), &root), (ip(55), &server)],
            elsewhere(),
            Limits::default(),
            |_| forwarding(&forwarder),
        );
        let failed = walk.resolve(&request("www.corp.example"), deadline()).await;
        assert!(
            matches!(&failed, Err(IterationError::Unresolvable { zone }) if *zone == name("corp.example")),
            "{failed:?}"
        );
        assert_eq!(server.queries(), 0);
        // The alias ends the lookup, so the second family is not asked either.
        assert_eq!(forwarder.queries(), 1);
    }

    /// The lookup on the ordinary route spends the bound of the walk of the stub, query by query.
    /// A bound of two holds the forwarder's query and the server's, and a bound of one stops
    /// after the forwarder. A reserve of the most every attempt could cost, the first version,
    /// left the walk nothing for the server after the forwarders. Found by review.
    #[tokio::test]
    async fn a_lookup_outside_spends_the_bound_of_the_walk() {
        let root = FakeServer::serve(Box::new(|_| None)).await;
        let forwarder = FakeServer::serve(Box::new(|query| {
            Some(answer(query, vec![a("ns.elsewhere.example", ip(55))]))
        }))
        .await;
        let server = stub_server().await;
        let walk = |queries| {
            walk_outside(
                &[(ip(1), &root), (ip(55), &server)],
                elsewhere(),
                Limits {
                    queries,
                    ..Limits::default()
                },
                |_| forwarding(&forwarder),
            )
            .0
        };
        let walked = walk(2)
            .resolve(&request("www.corp.example"), deadline())
            .await;
        assert!(walked.is_ok(), "{walked:?}");
        assert_eq!((forwarder.queries(), server.queries()), (1, 1));
        let spent = walk(1)
            .resolve(&request("www.corp.example"), deadline())
            .await;
        assert!(
            matches!(&spent, Err(IterationError::Spent(Bound::Queries))),
            "{spent:?}"
        );
        assert_eq!(
            (forwarder.queries(), server.queries()),
            (2, 1),
            "the forwarder, and no server"
        );
    }

    /// The forwarders spend the bound query by query, whichever of them asks. With three failing
    /// forwarders and a bound of two, the third is not asked. With a forwarder that answers with
    /// no address, each family asks once inside a bound of two.
    #[tokio::test]
    async fn a_lookup_outside_stops_at_the_bound_between_forwarders() {
        let root = FakeServer::serve(Box::new(|_| None)).await;
        let server = stub_server().await;
        let failing = || {
            FakeServer::serve(Box::new(|query| {
                let mut failed = reply(query, true);
                failed.set_rcode(Rcode::SERVFAIL);
                Some(failed)
            }))
        };
        let forwarders = [failing().await, failing().await, failing().await];
        let all: Vec<&FakeServer> = forwarders.iter().collect();
        let limits = Limits {
            queries: 2,
            ..Limits::default()
        };
        let (walk, _) = walk_outside(
            &[(ip(1), &root), (ip(55), &server)],
            elsewhere(),
            limits,
            |_| forwarding_with(&all, SocketBudget::new(64)),
        );
        let spent = walk.resolve(&request("www.corp.example"), deadline()).await;
        assert!(
            matches!(&spent, Err(IterationError::Spent(Bound::Queries))),
            "{spent:?}"
        );
        let asked: usize = forwarders.iter().map(FakeServer::queries).sum();
        assert_eq!(asked, 2);
        let empty = FakeServer::serve(Box::new(|query| Some(answer(query, Vec::new())))).await;
        let (walk, _) = walk_outside(
            &[(ip(1), &root), (ip(55), &server)],
            elsewhere(),
            limits,
            |_| forwarding(&empty),
        );
        let failed = walk.resolve(&request("www.corp.example"), deadline()).await;
        assert!(
            matches!(&failed, Err(IterationError::Unresolvable { .. })),
            "{failed:?}"
        );
        assert_eq!(empty.queries(), 2, "each family asked once");
    }

    /// A lookup the deadline cuts short leaves counted every query it sent. A silent forwarder
    /// is asked again until the deadline, and the walk counts at least what it heard. Charging
    /// what the lookup cost after it ended charged nothing here. Found by review.
    #[tokio::test]
    async fn a_lookup_cut_short_leaves_its_queries_counted() {
        let silent = FakeServer::serve(Box::new(|_| None)).await;
        let Ordinary::Forward(forwarders) = forwarding(&silent) else {
            panic!("a forwarding route");
        };
        let namespace = Namespace::new(&[], Limits::default());
        let mut walk = Walk::new(Limits::default());
        let until = Instant::now() + Duration::from_millis(450);
        let failed = namespace
            .iteration
            .ask_forwarders(&forwarders, &mut walk, &name("ns.elsewhere.example"), until)
            .await;
        assert!(
            matches!(failed, Err(IterationError::DeadlineSpent)),
            "{failed:?}"
        );
        assert!(silent.queries() >= 2, "{} queries", silent.queries());
        assert!(
            walk.spent().queries as usize >= silent.queries(),
            "{} counted for {} sent",
            walk.spent().queries,
            silent.queries()
        );
    }

    /// A resend after a lost connection that the bound of the walk has no room for ends the
    /// walk at its bound. The forwarder answered before, so its connection lost is worth a
    /// resend, and the resend is the query past the bound. The lost connection once stood in
    /// for the refusal, and a walk with no other forwarder ended with no address of its server,
    /// rather than spent. Found by review.
    #[tokio::test]
    async fn a_resend_past_the_bound_ends_the_walk_spent() {
        use crate::resolution::tests::{Act, scripted};
        let (peer, upstream, read) = scripted(vec![Act::Answer, Act::Close]).await;
        let client = UpstreamClient::new()
            .with_timeout(Duration::from_millis(300))
            .with_encrypted(crate::Encrypted::new(
                &crate::TlsClients::new(peer.roots.clone()).unwrap(),
            ));
        // One answered query opens the connection, outside the walk.
        client
            .resolve(&request("ns.elsewhere.example"), &upstream)
            .await
            .unwrap();
        let upstreams = vec![upstream];
        let health = Arc::new(UpstreamHealth::new(&upstreams));
        let policy = RetryPolicy {
            deadline: Duration::from_secs(5),
            max_retries: 0,
            backoff: Duration::from_millis(1),
        };
        let forwarders = Forwarders::new(Resolution::new(client, policy), upstreams, health);
        let namespace = Namespace::new(&[], Limits::default());
        let mut walk = Walk::new(Limits {
            queries: 1,
            ..Limits::default()
        });
        let failed = namespace
            .iteration
            .ask_forwarders(
                &forwarders,
                &mut walk,
                &name("ns.elsewhere.example"),
                deadline(),
            )
            .await;
        assert!(
            matches!(failed, Err(IterationError::Spent(Bound::Queries))),
            "{failed:?}"
        );
        assert_eq!(
            read.load(std::sync::atomic::Ordering::SeqCst),
            2,
            "no resend left"
        );
        assert_eq!(walk.spent().queries, 1);
    }

    /// A server named under a private name of this server, an apex of another stub, a suffix of a
    /// `[[forward]]` or an apex of a zone of the operator, is passed over in both modes. The
    /// public root and the forwarders never hear it, and its health is left alone. Review found
    /// the private name asked on the public route.
    #[tokio::test]
    async fn a_server_under_a_private_name_is_passed_over() {
        let private = ["lab.example", "router.example", "home.example"];
        for server_name in ["ns.lab.example", "ns.router.example", "ns.home.example"] {
            for forward in [false, true] {
                let (root, heard) = hearing(|query| {
                    let (qname, _) = asked(query);
                    Some(answer(query, vec![a(&qname, ip(55))]))
                })
                .await;
                let forwarder = FakeServer::serve(Box::new(|query| {
                    let (qname, _) = asked(query);
                    Some(answer(query, vec![a(&qname, ip(55))]))
                }))
                .await;
                let server = stub_server().await;
                let (walk, namespace) = walk_private(
                    &[(ip(1), &root), (ip(55), &server)],
                    start(vec![(server_name, Vec::new())]),
                    Limits::default(),
                    &private,
                    |public| match forward {
                        true => forwarding(&forwarder),
                        false => Ordinary::Walk(public.clone()),
                    },
                );
                let failed = walk.resolve(&request("www.corp.example"), deadline()).await;
                assert!(
                    matches!(&failed, Err(IterationError::Unresolvable { .. })),
                    "{server_name} {forward}: {failed:?}"
                );
                assert!(heard.lock().unwrap().is_empty(), "{server_name} {forward}");
                assert_eq!(forwarder.queries(), 0, "{server_name} {forward}");
                assert_eq!(server.queries(), 0, "{server_name} {forward}");
                let health = &namespace.iteration.health;
                assert!(!health.unfound(&name(server_name), std::time::Instant::now()));
            }
        }
    }

    /// A server of a stub named under another stub whose learned servers are past their expire
    /// gets no address through it: the walk of the other stub asks none of them, and the stub
    /// asks nobody.
    #[tokio::test]
    async fn a_server_under_an_expired_stub_gets_no_address() {
        use crate::stub::PrivateRoute;
        let root = FakeServer::serve(Box::new(|_| None)).await;
        let home = FakeServer::serve(Box::new(|query| {
            let (qname, _) = asked(query);
            Some(answer(query, vec![a(&qname, ip(55))]))
        }))
        .await;
        let server = stub_server().await;
        let (walk, namespace) = walk_private(
            &[(ip(1), &root), (ip(55), &server), (ip(56), &home)],
            start(vec![("ns.home.example", Vec::new())]),
            Limits::default(),
            &["home.example"],
            |public| Ordinary::Walk(public.clone()),
        );
        let other = StubStart::new(
            name("home.example"),
            vec![(name("dc.home.example"), vec![IpAddr::V4(ip(56))])],
        )
        .expect("a start");
        let gone = std::time::SystemTime::now() - Duration::from_secs(1);
        let other = StubWalk::new(&namespace.iteration, other, None)
            .expect("a walk")
            .with_expires(Some(gone));
        let walk = walk.with_routes(vec![(
            name("ns.home.example"),
            PrivateRoute::Stub(Box::new(other)),
        )]);
        let failed = walk.resolve(&request("www.corp.example"), deadline()).await;
        assert!(failed.is_err(), "{failed:?}");
        assert_eq!((home.queries(), server.queries()), (0, 0));
    }

    /// A server named under a private name of this server takes the route of that name where
    /// the caller gives one: the addresses of a zone of this server, the forwarders of a
    /// `[[forward]]`, or the walk of another stub. The public root and the ordinary forwarders
    /// hear nothing of it, in both modes.
    #[tokio::test]
    async fn a_server_under_a_private_name_takes_the_route_of_that_name() {
        use crate::stub::PrivateRoute;
        let private = ["lab.example", "router.example", "home.example"];
        for server_name in ["ns.lab.example", "ns.router.example", "ns.home.example"] {
            for forward in [false, true] {
                let case = format!("{server_name} {forward}");
                let (root, heard) = hearing(|query| {
                    let (qname, _) = asked(query);
                    Some(answer(query, vec![a(&qname, ip(99))]))
                })
                .await;
                let forwarder = FakeServer::serve(Box::new(|query| {
                    let (qname, _) = asked(query);
                    Some(answer(query, vec![a(&qname, ip(99))]))
                }))
                .await;
                // The servers of the private routes, which know where the server is.
                let router = FakeServer::serve(Box::new(|query| {
                    let (qname, _) = asked(query);
                    Some(answer(query, vec![a(&qname, ip(55))]))
                }))
                .await;
                let home = FakeServer::serve(Box::new(|query| {
                    let (qname, _) = asked(query);
                    Some(answer(query, vec![a(&qname, ip(55))]))
                }))
                .await;
                let server = stub_server().await;
                let (walk, namespace) = walk_private(
                    &[(ip(1), &root), (ip(55), &server), (ip(56), &home)],
                    start(vec![(server_name, Vec::new())]),
                    Limits::default(),
                    &private,
                    |public| match forward {
                        true => forwarding(&forwarder),
                        false => Ordinary::Walk(public.clone()),
                    },
                );
                let route = match server_name {
                    "ns.lab.example" => PrivateRoute::Zone(vec![IpAddr::V4(ip(55))]),
                    "ns.router.example" => match forwarding(&router) {
                        Ordinary::Forward(forwarders) => {
                            PrivateRoute::Forward(Box::new(forwarders))
                        }
                        Ordinary::Walk(_) => unreachable!("forwarders"),
                    },
                    _ => {
                        let other = StubStart::new(
                            name("home.example"),
                            vec![(name("dc.home.example"), vec![IpAddr::V4(ip(56))])],
                        )
                        .expect("a start");
                        let other =
                            StubWalk::new(&namespace.iteration, other, None).expect("a walk");
                        PrivateRoute::Stub(Box::new(other))
                    }
                };
                let walk = walk.with_routes(vec![(name(server_name), route)]);
                let walked = walk
                    .resolve(&request("www.corp.example"), deadline())
                    .await
                    .unwrap_or_else(|error| panic!("{case}: {error}"));
                assert_eq!(
                    walked.reply.answers,
                    vec![a("www.corp.example", ip(80))],
                    "{case}"
                );
                assert_eq!(server.queries(), 1, "{case}");
                assert!(heard.lock().unwrap().is_empty(), "{case}");
                assert_eq!(forwarder.queries(), 0, "{case}");
            }
        }
    }

    /// The addresses that a zone of this server holds for a server of the stub are asked in the
    /// order of the family mode: IPv6 first where it is preferred, IPv4 first where both are
    /// on, and IPv4 alone where IPv6 is off. Where both are on and IPv4 has an address, IPv6 is
    /// not asked, even where every IPv4 address is silent, as a lookup asks for IPv6 only where
    /// IPv4 has none.
    #[tokio::test]
    async fn the_addresses_of_a_zone_follow_the_family_mode() {
        use crate::stub::PrivateRoute;
        let six: IpAddr = "2001:db8::55".parse().expect("an address");
        for (family, first) in [
            (Family::Preferred, six),
            (Family::Enabled, IpAddr::V4(ip(55))),
            (Family::Disabled, IpAddr::V4(ip(55))),
        ] {
            let four_server = stub_server().await;
            let six_server = stub_server().await;
            let mut namespace = Namespace::new(&[(ip(55), &four_server)], Limits::default());
            namespace.iteration.routes.push((six, six_server.socket));
            namespace.iteration.family = family;
            let outside = Outside::new(
                Ordinary::Walk(namespace.iteration.clone()),
                vec![name("lab.example")],
            );
            let walk = StubWalk::new(
                &namespace.iteration,
                start(vec![("ns.lab.example", Vec::new())]),
                Some(outside),
            )
            .expect("a walk")
            .with_routes(vec![(
                name("ns.lab.example"),
                PrivateRoute::Zone(vec![IpAddr::V4(ip(55)), six]),
            )]);
            walk.resolve(&request("www.corp.example"), deadline())
                .await
                .unwrap_or_else(|error| panic!("{family:?}: {error}"));
            let asked = match first {
                IpAddr::V4(_) => (four_server.queries(), six_server.queries()),
                IpAddr::V6(_) => (six_server.queries(), four_server.queries()),
            };
            assert_eq!(asked, (1, 0), "{family:?}");
        }
        let silent = FakeServer::serve(Box::new(|_| None)).await;
        let six_server = stub_server().await;
        let mut namespace = Namespace::new(&[(ip(55), &silent)], Limits::default());
        namespace.iteration.routes.push((six, six_server.socket));
        let outside = Outside::new(
            Ordinary::Walk(namespace.iteration.clone()),
            vec![name("lab.example")],
        );
        let walk = StubWalk::new(
            &namespace.iteration,
            start(vec![("ns.lab.example", Vec::new())]),
            Some(outside),
        )
        .expect("a walk")
        .with_routes(vec![(
            name("ns.lab.example"),
            PrivateRoute::Zone(vec![IpAddr::V4(ip(55)), six]),
        )]);
        let failed = walk.resolve(&request("www.corp.example"), deadline()).await;
        assert!(failed.is_err(), "{failed:?}");
        assert!(silent.queries() >= 1, "the IPv4 address");
        assert_eq!(six_server.queries(), 0, "IPv6 under Enabled");
    }

    /// The public walk follows no alias for the address of a server: an alias into the stub, or
    /// to a public name, ends the lookup with no address. Here `public.example` is delegated to
    /// a server at `ip(2)`, which answers with the alias. Review found the public walk asking
    /// the public root for `dc1.corp.example`.
    #[tokio::test]
    async fn the_public_walk_follows_no_alias_for_a_server() {
        for target in ["dc1.corp.example", "host.public.net"] {
            let (root, heard) = hearing(|query| {
                let (qname, _) = asked(query);
                Some(match qname.as_str() {
                    "ns.public.example" => referral(
                        query,
                        "public.example",
                        &[("ns.public-dns.net", Some(ip(2)))],
                    ),
                    _ => answer(query, vec![a(&qname, ip(55))]),
                })
            })
            .await;
            let zone = FakeServer::serve(Box::new(move |query| {
                Some(answer(query, vec![cname("ns.public.example", target)]))
            }))
            .await;
            let server = stub_server().await;
            let (walk, _) = walk_outside(
                &[(ip(1), &root), (ip(2), &zone), (ip(55), &server)],
                start(vec![("ns.public.example", Vec::new())]),
                Limits::default(),
                |public| Ordinary::Walk(public.clone()),
            );
            let failed = walk.resolve(&request("www.corp.example"), deadline()).await;
            assert!(
                matches!(&failed, Err(IterationError::Unresolvable { .. })),
                "{target}: {failed:?}"
            );
            assert_eq!(zone.queries(), 1, "{target}");
            assert_eq!(
                *heard.lock().unwrap(),
                vec![String::from("ns.public.example")],
                "{target}"
            );
            assert_eq!(server.queries(), 0);
        }
    }

    /// A server on the way to the server of the stub, named under a private name, is not looked
    /// up on the public route either. Here the zone of the server is delegated to
    /// `ns.corp.example`, a name of the stub.
    #[tokio::test]
    async fn the_public_walk_asks_no_private_name_on_its_way() {
        let (root, heard) = hearing(|query| {
            Some(referral(
                query,
                "public.example",
                &[("ns.corp.example", None)],
            ))
        })
        .await;
        let server = stub_server().await;
        let (walk, _) = walk_outside(
            &[(ip(1), &root), (ip(55), &server)],
            start(vec![("ns.public.example", Vec::new())]),
            Limits::default(),
            |public| Ordinary::Walk(public.clone()),
        );
        let failed = walk.resolve(&request("www.corp.example"), deadline()).await;
        assert!(
            matches!(&failed, Err(IterationError::Unresolvable { .. })),
            "{failed:?}"
        );
        let heard = heard.lock().unwrap();
        assert!(!heard.is_empty());
        assert!(
            heard.iter().all(|qname| !qname.ends_with("corp.example")),
            "{heard:?}"
        );
    }

    /// A reply with a failure code is what the last forwarder said when none answered, and its
    /// address records do not count. Review found them read.
    #[tokio::test]
    async fn a_failure_reply_of_the_forwarders_gives_no_address() {
        let root = FakeServer::serve(Box::new(|_| None)).await;
        let forwarder = FakeServer::serve(Box::new(|query| {
            let mut failed = answer(query, vec![a("ns.elsewhere.example", ip(55))]);
            failed.set_rcode(Rcode::SERVFAIL);
            Some(failed)
        }))
        .await;
        let server = stub_server().await;
        let (walk, _) = walk_outside(
            &[(ip(1), &root), (ip(55), &server)],
            elsewhere(),
            Limits::default(),
            |_| forwarding(&forwarder),
        );
        let failed = walk.resolve(&request("www.corp.example"), deadline()).await;
        assert!(
            matches!(&failed, Err(IterationError::Unresolvable { .. })),
            "{failed:?}"
        );
        assert_eq!(server.queries(), 0);
    }

    /// A full socket budget is this server at capacity: the walk ends with that error, and the
    /// server is not marked as one whose lookup found nothing. Review found it read as no
    /// address.
    #[tokio::test]
    async fn a_full_socket_budget_ends_the_walk() {
        let root = FakeServer::serve(Box::new(|_| None)).await;
        let forwarder = FakeServer::serve(Box::new(|query| {
            Some(answer(query, vec![a("ns.elsewhere.example", ip(55))]))
        }))
        .await;
        let server = stub_server().await;
        let (walk, namespace) = walk_outside(
            &[(ip(1), &root), (ip(55), &server)],
            elsewhere(),
            Limits::default(),
            |_| forwarding_with(&[&forwarder], SocketBudget::new(0)),
        );
        let failed = walk.resolve(&request("www.corp.example"), deadline()).await;
        assert!(
            matches!(&failed, Err(IterationError::NoSocketsLeft { limit: 0 })),
            "{failed:?}"
        );
        let health = &namespace.iteration.health;
        assert!(!health.unfound(&name("ns.elsewhere.example"), std::time::Instant::now()));
    }

    /// Where IPv6 comes first, an AAAA set that the A question then denies, by NXDOMAIN or by an
    /// alias, is not used. Review found it kept.
    #[tokio::test]
    async fn a_later_family_that_denies_the_server_takes_its_addresses_away() {
        let v6: IpAddr = "2001:db8::55".parse().unwrap();
        for alias in [false, true] {
            let root = FakeServer::serve(Box::new(|_| None)).await;
            let forwarder = FakeServer::serve(Box::new(move |query| {
                let (qname, qtype) = asked(query);
                Some(match (qtype, alias) {
                    (RecordType::AAAA, _) => answer(
                        query,
                        vec![Record::new(
                            name(&qname),
                            Class::IN,
                            ttl(300),
                            RData::Aaaa("2001:db8::55".parse().unwrap()),
                        )],
                    ),
                    (_, true) => answer(query, vec![cname(&qname, "host.example.net")]),
                    (_, false) => nxdomain(query, "example"),
                })
            }))
            .await;
            let server = stub_server().await;
            let mut namespace = Namespace::new(&[(ip(1), &root)], Limits::default());
            namespace.iteration.routes.push((v6, server.socket));
            let base = namespace.iteration.clone().with_family(Family::Preferred);
            let outside = Outside::new(forwarding(&forwarder), Vec::new());
            let walk = StubWalk::new(&base, elsewhere(), Some(outside)).expect("a walk");
            let failed = walk.resolve(&request("www.corp.example"), deadline()).await;
            assert!(
                matches!(&failed, Err(IterationError::Unresolvable { .. })),
                "{alias}: {failed:?}"
            );
            assert_eq!(forwarder.queries(), 2, "{alias}");
            assert_eq!(server.queries(), 0, "{alias}");
        }
    }

    /// Forwarders with no upstream are no route, so a start of servers outside the stub alone
    /// is refused. Review found it taken.
    #[tokio::test]
    async fn forwarders_with_no_upstream_are_no_route() {
        let namespace = Namespace::new(&[], Limits::default());
        let nobody = Ordinary::Forward(Forwarders::new(
            Resolution::new(UpstreamClient::new(), RetryPolicy::default()),
            Vec::new(),
            Arc::new(UpstreamHealth::new(&[])),
        ));
        assert!(matches!(
            StubWalk::new(
                &namespace.iteration,
                elsewhere(),
                Some(Outside::new(nobody, Vec::new()))
            ),
            Err(StartError::NobodyToAsk)
        ));
    }

    /// A server named inside the stub, with no address, is looked up through the stub itself and
    /// never on the ordinary route, whatever that route is. Here a cut inside the stub names
    /// `ns2.corp.example` with no glue, and `dc1` gives its address.
    #[tokio::test]
    async fn a_server_inside_the_stub_is_looked_up_through_the_stub() {
        let root = FakeServer::serve(Box::new(|_| None)).await;
        let forwarder = FakeServer::serve(Box::new(|query| {
            let (qname, _) = asked(query);
            Some(answer(query, vec![a(&qname, ip(56))]))
        }))
        .await;
        let (dc1, heard) = hearing(|query| {
            let (qname, _) = asked(query);
            Some(match qname.as_str() {
                "ns2.corp.example" => answer(query, vec![a("ns2.corp.example", ip(54))]),
                _ => referral(query, "lab.corp.example", &[("ns2.corp.example", None)]),
            })
        })
        .await;
        let lab = stub_server().await;
        let (walk, _) = walk_outside(
            &[(ip(1), &root), (ip(53), &dc1), (ip(54), &lab)],
            start(vec![("dc1.corp.example", vec![IpAddr::V4(ip(53))])]),
            Limits::default(),
            |_| forwarding(&forwarder),
        );
        let walked = walk
            .resolve(&request("host.lab.corp.example"), deadline())
            .await
            .unwrap();
        assert_eq!(
            walked.reply.answers,
            vec![a("host.lab.corp.example", ip(80))]
        );
        assert_eq!(forwarder.queries(), 0);
        assert!(
            heard
                .lock()
                .unwrap()
                .iter()
                .any(|qname| qname == "ns2.corp.example"),
            "ns2 not looked up through the stub"
        );
    }

    /// A walk with no ordinary route refuses a start of servers outside the stub alone, which it
    /// could never ask, and takes one with a server inside.
    #[tokio::test]
    async fn a_walk_without_an_ordinary_route_needs_a_server_inside() {
        let namespace = Namespace::new(&[], Limits::default());
        assert!(matches!(
            StubWalk::new(&namespace.iteration, elsewhere(), None),
            Err(StartError::NobodyToAsk)
        ));
        let both = start(vec![
            ("ns.elsewhere.example", Vec::new()),
            ("dc1.corp.example", vec![IpAddr::V4(ip(53))]),
        ]);
        assert!(StubWalk::new(&namespace.iteration, both, None).is_ok());
    }

    fn start(servers: Vec<(&str, Vec<IpAddr>)>) -> StubStart {
        StubStart::new(
            name("corp.example"),
            servers
                .into_iter()
                .map(|(server, addresses)| (name(server), addresses))
                .collect(),
        )
        .expect("a start")
    }

    /// A cut below the stub whose one server is named outside it, with no glue, cannot be
    /// followed: the walk of a stub finds no address outside the stub, and never primes the root
    /// to look. The cut is a zone nobody answers for.
    #[tokio::test]
    async fn the_walk_of_a_stub_never_primes_the_root() {
        let root = FakeServer::serve(Box::new(|query| {
            Some(answer(query, vec![a("ns.elsewhere.example", ip(55))]))
        }))
        .await;
        let dc1 = FakeServer::serve(Box::new(|query| {
            Some(referral(
                query,
                "lab.corp.example",
                &[("ns.elsewhere.example", None)],
            ))
        }))
        .await;
        let (walk, _) = walk_from(
            &[(ip(1), &root), (ip(53), &dc1)],
            start(vec![("dc1.corp.example", vec![IpAddr::V4(ip(53))])]),
        );
        let failed = walk
            .resolve(&request("host.lab.corp.example"), deadline())
            .await;
        assert!(
            matches!(&failed, Err(IterationError::Unresolvable { zone }) if *zone == name("lab.corp.example")),
            "{failed:?}"
        );
        assert_eq!(root.queries(), 0, "the root was asked");
    }

    /// A server of the stub named outside it with no address is not asked, and each name of the
    /// stub is answered by the server that has one, query after query. The server outside is
    /// not marked in the health that the public walk shares. Review found the walk ending at the
    /// first explore turn that chose the server outside.
    #[tokio::test]
    async fn a_server_outside_without_an_address_is_passed_over() {
        let root = FakeServer::serve(Box::new(|_| None)).await;
        let dc1 = FakeServer::serve(Box::new(|query| {
            let (qname, _) = asked(query);
            Some(answer(query, vec![a(&qname, ip(80))]))
        }))
        .await;
        let (walk, namespace) = walk_from(
            &[(ip(1), &root), (ip(53), &dc1)],
            start(vec![
                ("ns.elsewhere.example", Vec::new()),
                ("dc1.corp.example", vec![IpAddr::V4(ip(53))]),
            ]),
        );
        for at in 0..120 {
            let qname = format!("host{at}.corp.example");
            let walked = walk.resolve(&request(&qname), deadline()).await.unwrap();
            assert_eq!(walked.reply.answers, vec![a(&qname, ip(80))], "{qname}");
        }
        assert_eq!(root.queries(), 0);
        // The health is shared with the public walk, which can find the address. Review found
        // the server marked as one whose lookup found nothing.
        assert!(
            !namespace
                .iteration
                .health
                .unfound(&name("ns.elsewhere.example"), std::time::Instant::now()),
            "marked unfound"
        );
    }

    /// An alias from inside the stub to a name outside it ends the walk with the chain so far and
    /// no set of the type asked for, for the caller to chase on the route of that name. Neither
    /// the root nor the public store is touched. Review found the chain thrown away.
    #[tokio::test]
    async fn an_alias_out_of_the_stub_ends_with_the_chain() {
        let root = FakeServer::serve(Box::new(|_| None)).await;
        let dc1 = FakeServer::serve(Box::new(|query| {
            let (qname, _) = asked(query);
            Some(match qname.as_str() {
                "www.corp.example" => answer(
                    query,
                    vec![Record::new(
                        name("www.corp.example"),
                        Class::IN,
                        ttl(300),
                        RData::Cname(name("www.example.net")),
                    )],
                ),
                _ => answer(
                    query,
                    vec![
                        dname("old.corp.example", "example.net"),
                        Record::new(
                            name("x.old.corp.example"),
                            Class::IN,
                            ttl(300),
                            RData::Cname(name("x.example.net")),
                        ),
                    ],
                ),
            })
        }))
        .await;
        let (walk, namespace) = walk_from(
            &[(ip(1), &root), (ip(53), &dc1)],
            start(vec![("dc1.corp.example", vec![IpAddr::V4(ip(53))])]),
        );
        let walked = walk
            .resolve(&request("www.corp.example"), deadline())
            .await
            .unwrap();
        assert_eq!(walked.reply.rcode(), Rcode::NOERROR);
        assert_eq!(
            walked.reply.answers,
            vec![Record::new(
                name("www.corp.example"),
                Class::IN,
                ttl(300),
                RData::Cname(name("www.example.net")),
            )]
        );
        let walked = walk
            .resolve(&request("x.old.corp.example"), deadline())
            .await
            .unwrap();
        let types: Vec<RecordType> = walked
            .reply
            .answers
            .iter()
            .map(Record::record_type)
            .collect();
        assert_eq!(types, vec![RecordType::DNAME, RecordType::CNAME]);
        assert_eq!(root.queries(), 0);
        let now = std::time::Instant::now();
        let public = namespace.iteration.delegations();
        let held = public.closest(&name("www.example.net"), RecordType::A, now);
        assert!(
            held.is_some_and(|zone| zone.apex().is_root()),
            "the public store"
        );
    }
}
