//! `recursion_parallel` through the binary: the setting reaches the walk from the root and the walk
//! of each stub zone, in both modes, a query with a client subnet goes alone, and a walk that runs
//! keeps the setting it started with across a reload.
//!
//! The name servers are on loopback, and the routes of the walk reach them, which needs debug
//! assertions. Each reply of a server waits until the servers of its set heard the question
//! `members` times, so a test that wants a group of two gets its reply only once both queries
//! went out, and no test reads how long a reply took. A server waits 10 s for a reply, as long as
//! the deadline of a resolution, so a walk that sends one query where the test wants two cannot
//! ask the second server after a timeout, and fails.

use super::*;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};

/// The address the fake root is named by.
const ROOT: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);

/// The addresses of the three servers of `example.org`, and of the two of the stub `lab.example`.
const EXAMPLE: [Ipv4Addr; 3] = [
    Ipv4Addr::new(192, 0, 2, 11),
    Ipv4Addr::new(192, 0, 2, 12),
    Ipv4Addr::new(192, 0, 2, 13),
];
const LAB: [Ipv4Addr; 2] = [Ipv4Addr::new(192, 0, 2, 21), Ipv4Addr::new(192, 0, 2, 22)];

/// The answer of every name that a server of a zone holds.
const ANSWER: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 7);

/// What the servers of one zone heard: each question by its name, how many times, and the client
/// subnet option of each query. Its servers share it.
#[derive(Default)]
struct Tally {
    heard: std::sync::Mutex<HashMap<String, usize>>,
    subnets: std::sync::Mutex<Vec<Option<dns_proto::ClientSubnet>>>,
    changed: tokio::sync::Notify,
    /// How many queries of one question a reply waits for.
    members: std::sync::atomic::AtomicUsize,
    /// A name whose replies wait until the sender turns true.
    held: std::sync::Mutex<Option<(String, tokio::sync::watch::Receiver<bool>)>>,
}

impl Tally {
    fn new(members: usize) -> Arc<Self> {
        let tally = Self::default();
        tally
            .members
            .store(members, std::sync::atomic::Ordering::SeqCst);
        Arc::new(tally)
    }

    fn heard(&self, name: &str) -> usize {
        self.heard.lock().unwrap().get(name).copied().unwrap_or(0)
    }

    fn names(&self) -> HashMap<String, usize> {
        self.heard.lock().unwrap().clone()
    }

    fn subnets(&self) -> Vec<bool> {
        self.options().iter().map(Option::is_some).collect()
    }

    fn options(&self) -> Vec<Option<dns_proto::ClientSubnet>> {
        self.subnets.lock().unwrap().clone()
    }

    /// Hold every reply for `name` until the sender turns true.
    fn hold(&self, name: &str) -> tokio::sync::watch::Sender<bool> {
        let (release, held) = tokio::sync::watch::channel(false);
        *self.held.lock().unwrap() = Some((name.to_owned(), held));
        release
    }

    /// Wait until `name` was heard `count` times, 10 s at most.
    async fn until_heard(&self, name: &str, count: usize) {
        tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                let changed = self.changed.notified();
                if self.heard(name) >= count {
                    return;
                }
                changed.await;
            }
        })
        .await
        .expect("the servers hear the question within 10 s");
    }

    /// Wait until the question `name` was heard as often as a reply waits for, 10 s at most,
    /// and its hold, where it has one, is released.
    async fn ready(&self, name: &str) {
        let members = self.members.load(std::sync::atomic::Ordering::SeqCst);
        self.until_heard(name, members).await;
        let held = self.held.lock().unwrap().clone();
        if let Some((owner, mut held)) = held
            && owner == name
        {
            let _ = tokio::time::timeout(Duration::from_secs(10), held.wait_for(|on| *on)).await;
        }
    }
}

/// A name server on loopback that answers each A question from `answer`, with AA set. It counts
/// each question in its tally, and each reply waits for [`Tally::ready`].
struct Held {
    socket: SocketAddr,
    task: tokio::task::JoinHandle<()>,
}

impl Held {
    async fn serve(
        tally: &Arc<Tally>,
        answer: impl Fn(&dns_proto::Message<'_>) -> dns_proto::Message<'static> + Send + Sync + 'static,
    ) -> Self {
        let udp = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let socket = udp.local_addr().unwrap();
        let (tally, answer) = (Arc::clone(tally), Arc::new(answer));
        let task = tokio::spawn(async move {
            let mut buffer = [0u8; 4096];
            while let Ok((len, from)) = udp.recv_from(&mut buffer).await {
                let Ok(query) = dns_proto::Message::parse(&buffer[..len]) else {
                    continue;
                };
                let qname = query.questions[0].name.to_string().to_ascii_lowercase();
                let subnet = query
                    .edns
                    .as_ref()
                    .and_then(|edns| edns.client_subnet())
                    .and_then(Result::ok);
                *tally
                    .heard
                    .lock()
                    .unwrap()
                    .entry(qname.clone())
                    .or_default() += 1;
                tally.subnets.lock().unwrap().push(subnet);
                tally.changed.notify_waiters();
                let reply = answer(&query);
                let (udp, tally) = (Arc::clone(&udp), Arc::clone(&tally));
                tokio::spawn(async move {
                    tally.ready(&qname).await;
                    let mut out = Vec::new();
                    reply.write(&mut out).unwrap();
                    let _ = udp.send_to(&out, from).await;
                });
            }
        });
        Self { socket, task }
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn name(text: &str) -> dns_proto::Name<'static> {
    dns_proto::Name::from_text(text).unwrap()
}

fn record(
    owner: &dns_proto::Name<'_>,
    rdata: dns_proto::RData<'static>,
) -> dns_proto::Record<'static> {
    dns_proto::Record::new(
        owner.clone().into_owned(),
        dns_proto::Class::IN,
        dns_proto::Ttl::new(300).unwrap(),
        rdata,
    )
}

/// A reply to `query`, with AA set, and the answers of `answers`.
fn reply_of(
    query: &dns_proto::Message<'_>,
    answers: Vec<dns_proto::Record<'static>>,
) -> dns_proto::Message<'static> {
    let mut reply = dns_proto::Message::response_to(query, 1232).into_owned();
    reply.flags = reply.flags.with_authoritative(true);
    reply.answers = answers;
    reply
}

/// The root: it primes with one server at [`ROOT`], and refers every other question to the three
/// servers of `example.org`, with their glue.
async fn root(tally: &Arc<Tally>) -> Held {
    Held::serve(tally, |query| {
        let question = &query.questions[0];
        if question.name.is_root() {
            let mut reply = reply_of(
                query,
                vec![record(
                    &dns_proto::Name::root(),
                    dns_proto::RData::Ns(name("a.root-servers.net")),
                )],
            );
            reply.additionals.push(record(
                &name("a.root-servers.net"),
                dns_proto::RData::A(ROOT),
            ));
            return reply;
        }
        let mut reply = reply_of(query, Vec::new());
        reply.flags = reply.flags.with_authoritative(false);
        for (at, address) in EXAMPLE.iter().enumerate() {
            let server = name(&format!("ns{}.example.org", at + 1));
            reply.authorities.push(record(
                &name("example.org"),
                dns_proto::RData::Ns(server.clone()),
            ));
            reply
                .additionals
                .push(record(&server, dns_proto::RData::A(*address)));
        }
        reply
    })
    .await
}

/// A server that answers each name with [`ANSWER`], and the servers `ns1.example.org` and
/// `ns2.example.org` with the addresses of the stub.
async fn answering(tally: &Arc<Tally>) -> Held {
    Held::serve(tally, |query| {
        let asked = &query.questions[0].name;
        // The walk writes each name in a random case.
        let address = match asked.to_string().to_ascii_lowercase().as_str() {
            "ns1.example.org." => LAB[0],
            "ns2.example.org." => LAB[1],
            _ => ANSWER,
        };
        reply_of(query, vec![record(asked, dns_proto::RData::A(address))])
    })
    .await
}

/// The name servers of one test: the root, the three of `example.org` and the two of the stub,
/// each set with its tally.
struct World {
    root: (Arc<Tally>, Held),
    example: (Arc<Tally>, Vec<Held>),
    lab: (Arc<Tally>, Vec<Held>),
}

impl World {
    async fn new(members: usize) -> Self {
        let root_tally = Tally::new(1);
        let root = (Arc::clone(&root_tally), root(&root_tally).await);
        let example_tally = Tally::new(members);
        let mut example = Vec::new();
        for _ in EXAMPLE {
            example.push(answering(&example_tally).await);
        }
        let lab_tally = Tally::new(members);
        let mut lab = Vec::new();
        for _ in LAB {
            lab.push(answering(&lab_tally).await);
        }
        Self {
            root,
            example: (example_tally, example),
            lab: (lab_tally, lab),
        }
    }

    /// `walk` with a route to each server of this world.
    fn routed(&self, walk: resolver::Iteration) -> resolver::Iteration {
        let mut walk = walk.with_route(IpAddr::V4(ROOT), self.root.1.socket);
        for (address, server) in EXAMPLE.iter().zip(&self.example.1) {
            walk = walk.with_route(IpAddr::V4(*address), server.socket);
        }
        for (address, server) in LAB.iter().zip(&self.lab.1) {
            walk = walk.with_route(IpAddr::V4(*address), server.socket);
        }
        walk
    }

    /// The settings of the revision of `text`, with the stub `lab.example` where `stub` names
    /// its servers, and the walk routed to this world.
    fn settings(&self, text: &str, stub: Option<&str>) -> pipeline::Settings {
        let raw: settings::raw::Server = toml::from_str(&format!(
            "root_hints = [\"{ROOT}\"]\nqname_minimization = \"off\"\nipv6 = \"disabled\"\n\
             upstream_timeout_ms = 10000\nresolution_deadline_ms = 10000\n\
             dnssec_validation = false\n{text}"
        ))
        .unwrap();
        let server = settings::Server::validate(raw, std::path::Path::new("server.toml")).unwrap();
        let node: settings::raw::Node =
            toml::from_str("allow_recursion = [\"0.0.0.0/0\"]").unwrap();
        let node = settings::Node::validate(node, std::path::Path::new("node.toml")).unwrap();
        let mut snapshot = settings::Snapshot::new(
            Revision::new(1),
            node,
            server,
            settings::Blocking::default(),
            Default::default(),
            std::collections::BTreeMap::new(),
            Arc::default(),
        );
        if let Some(servers) = stub {
            let apex = name("lab.example");
            let servers = zone::StubServers::read(&apex, servers).unwrap();
            let stub = zone::StubZone::new(
                zone::ZoneId::new("lab-example").unwrap(),
                apex,
                true,
                zone::StubSource::Static(servers),
            )
            .unwrap();
            let stubs = Arc::new(zone::Stubs::new(vec![stub], &zone::Zones::default()).unwrap());
            snapshot = snapshot.with_stubs(stubs, Vec::new());
        }
        let mut settings = build_settings(&snapshot, &Walking::default());
        settings.walk = settings.walk.map(|walk| match walk {
            pipeline::WalkBase::Root(walk) => pipeline::WalkBase::Root(self.routed(walk)),
            pipeline::WalkBase::Stubs(walk) => pipeline::WalkBase::Stubs(self.routed(walk)),
        });
        settings
    }
}

/// The servers of the stub, inside it with their addresses.
const LAB_INSIDE: &str = "lab.example. 300 IN NS ns1.lab.example.\n\
                          lab.example. 300 IN NS ns2.lab.example.\n\
                          ns1.lab.example. 300 IN A 192.0.2.21\n\
                          ns2.lab.example. 300 IN A 192.0.2.22\n";

/// The servers of the stub, named outside it in `example.org`, so the walk looks up their
/// addresses.
const LAB_OUTSIDE: &str = "lab.example. 300 IN NS ns1.example.org.\n\
                           lab.example. 300 IN NS ns2.example.org.\n";

/// Ask `service` for the address of `name` from `client`, with recursion desired, and answer
/// whether it answered [`ANSWER`].
async fn ask(service: &DnsService, asked: &str, client: IpAddr) -> bool {
    let question = dns_proto::Question {
        name: name(asked),
        qtype: dns_proto::RecordType::A,
        qclass: dns_proto::Class::IN,
    };
    let mut query = dns_proto::Message::query(0x1234, dns_proto::Opcode::QUERY, question);
    query.flags = query.flags.with_recursion_desired(true);
    let mut bytes = Vec::new();
    query.write(&mut bytes).unwrap();
    let context = pipeline::QueryContext::new(
        pipeline::PeerAddress::new(SocketAddr::from((client, 5353))).expect("not mapped"),
        SocketAddr::from((Ipv4Addr::LOCALHOST, 53)),
        pipeline::Transport::Udp,
        1232,
        pipeline::Relays::Ip {
            proxy_header: false,
            http: None,
        },
    );
    let mut out = Vec::new();
    tokio::time::timeout(
        Duration::from_secs(20),
        service.handle(&bytes, context, &mut out),
    )
    .await
    .expect("the service answers within 20 s");
    let answer = dns_proto::Message::parse(&out).unwrap();
    answer
        .answers
        .iter()
        .any(|record| record.rdata == dns_proto::RData::A(ANSWER))
}

const LOOPBACK: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

/// The setting reaches the walk of `walk_of`: absent is one, and 2 and 3 are themselves. Break:
/// leave `with_parallel` out of `walk_of`.
#[test]
fn the_setting_reaches_the_walk() {
    for (text, parallel) in [
        ("", resolver::Parallel::One),
        ("recursion_parallel = 1\n", resolver::Parallel::One),
        ("recursion_parallel = 2\n", resolver::Parallel::Two),
        ("recursion_parallel = 3\n", resolver::Parallel::Three),
    ] {
        let raw: settings::raw::Server = toml::from_str(text).unwrap();
        let server = settings::Server::validate(raw, std::path::Path::new("server.toml")).unwrap();
        let walk = walk_of(&server, &settings::Node::default(), &Walking::default());
        assert_eq!(walk.parallel(), parallel, "{text:?}");
    }
}

/// In the recursive mode, with `recursion_parallel = 2`, the first exchange with `example.org`
/// sends two queries, to two of its servers, before either replies. Control: with 1, one query.
/// Break: leave `with_parallel` out of `walk_of` (the reply of the group of two never comes, and
/// the question fails).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_walk_from_the_root_asks_a_group() {
    for members in [2, 1] {
        let world = World::new(members).await;
        let service = DnsService::new();
        service.reload(
            tadoru_core::Revision::new(1),
            world.settings(
                &format!("resolution = \"recurse\"\nrecursion_parallel = {members}\n"),
                None,
            ),
        );
        assert!(
            ask(&service, "www.example.org", LOOPBACK).await,
            "{members}"
        );
        assert_eq!(world.example.0.heard("www.example.org."), members);
    }
}

/// With `recursion_parallel = 2` and `ecs_send` on, a query to `example.org`, below a top-level
/// domain, carries the subnet of a client with a public address, so it goes alone: one query, with
/// the option. Control: the same zone in `ecs_exclude` hears no option, and gets a group of two.
/// Break: let a query with a subnet go in a group (the reply waits for one query, two come, and the
/// count reads two).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_query_with_a_client_subnet_goes_alone() {
    let client = IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9));
    for (exclude, members) in [("", 1), ("ecs_exclude = [\"example.org\"]\n", 2)] {
        let world = World::new(members).await;
        let service = DnsService::new();
        service.reload(
            tadoru_core::Revision::new(1),
            world.settings(
                &format!(
                    "resolution = \"recurse\"\nrecursion_parallel = 2\necs_send = \"24/56\"\n\
                     {exclude}"
                ),
                None,
            ),
        );
        assert!(ask(&service, "www.example.org", client).await, "{exclude}");
        assert_eq!(world.example.0.heard("www.example.org."), members);
        let subnets = world.example.0.subnets();
        assert!(
            subnets.iter().all(|subnet| *subnet == exclude.is_empty()),
            "{exclude}: {subnets:?}"
        );
    }
}

/// With `recursion_parallel = 2` and `ecs_network` set, a query of a client on a private address to
/// `example.org`, below a top-level domain, carries the declared network, so it goes alone: one
/// query, with that network. Control: with `ecs_network` empty, the same client sends no option and
/// gets a group of two. Break: leave `with_network` out of `build_settings` (no option goes, and
/// the count reads two).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_query_with_the_declared_network_goes_alone() {
    let client = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 5));
    let declared = dns_proto::ClientSubnet::new(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 0)), 24);
    for (network, members, sent) in [
        ("[\"93.184.216.0/24\"]", 1, Some(declared)),
        ("[]", 2, None),
    ] {
        let world = World::new(members).await;
        let service = DnsService::new();
        service.reload(
            tadoru_core::Revision::new(1),
            world.settings(
                &format!(
                    "resolution = \"recurse\"\nrecursion_parallel = 2\necs_send = \"24/56\"\n\
                     ecs_network = {network}\n"
                ),
                None,
            ),
        );
        assert!(ask(&service, "www.example.org", client).await, "{network}");
        assert_eq!(
            world.example.0.heard("www.example.org."),
            members,
            "{network}"
        );
        assert_eq!(world.example.0.options(), vec![sent; members], "{network}");
    }
}

/// The walk of a stub zone whose servers are inside it asks both at once with
/// `recursion_parallel = 2`, in forward mode and in recursive mode. Control: with 1, one query.
/// Break: build the base of the stubs without the setting (the group of two never comes).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_walk_of_a_stub_asks_a_group_in_both_modes() {
    for mode in ["", "resolution = \"recurse\"\n"] {
        for members in [2, 1] {
            let world = World::new(members).await;
            let service = DnsService::new();
            service.reload(
                tadoru_core::Revision::new(1),
                world.settings(
                    &format!("{mode}recursion_parallel = {members}\n"),
                    Some(LAB_INSIDE),
                ),
            );
            assert!(
                ask(&service, "www.lab.example", LOOPBACK).await,
                "{mode}{members}"
            );
            assert_eq!(world.lab.0.heard("www.lab.example."), members, "{mode}");
        }
    }
}

/// In recursive mode, the walk of a stub whose servers are named outside it looks up their
/// addresses through the walk from the root. With `recursion_parallel = 2`, each lookup asks two
/// servers of `example.org` at once. The stub then knows one address, and a group does not wait
/// for the lookup of another, so it asks that one alone. Control: with 1, each name is asked of
/// one server. Break: leave the setting out of the walk from the root (the lookup waits for a
/// second query that never comes).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_lookups_of_a_stub_follow_the_setting() {
    for members in [2, 1] {
        let world = World::new(members).await;
        world
            .lab
            .0
            .members
            .store(1, std::sync::atomic::Ordering::SeqCst);
        let service = DnsService::new();
        service.reload(
            tadoru_core::Revision::new(1),
            world.settings(
                &format!("resolution = \"recurse\"\nrecursion_parallel = {members}\n"),
                Some(LAB_OUTSIDE),
            ),
        );
        let answered = ask(&service, "www.lab.example", LOOPBACK).await;
        assert!(
            answered,
            "{members}: {:?} {:?}",
            world.example.0.names(),
            world.lab.0.names()
        );
        let looked_up = world.example.0.names();
        assert!(!looked_up.is_empty());
        assert!(
            looked_up.values().all(|heard| *heard == members),
            "{members}: {looked_up:?}"
        );
        assert_eq!(world.lab.0.heard("www.lab.example."), 1, "{members}");
    }
}

/// A walk that runs keeps the setting of its revision. The referral of the root for a question is
/// held while the walk runs under `recursion_parallel = 1`, the service reloads to 3, and the
/// referral is released. The next exchange of that walk, its first with `example.org`, still asks
/// one address. The next question, under the new revision, asks all three servers at once. Break:
/// read the setting of the running policy before each exchange (the held walk asks three).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_walk_keeps_its_setting_across_a_reload() {
    let world = World::new(1).await;
    let (root, example) = (Arc::clone(&world.root.0), Arc::clone(&world.example.0));
    let service = DnsService::new();
    service.reload(
        tadoru_core::Revision::new(1),
        world.settings("resolution = \"recurse\"\nrecursion_parallel = 1\n", None),
    );
    let release = root.hold("held.example.org.");
    let asking = service.clone();
    let held = tokio::spawn(async move { ask(&asking, "held.example.org", LOOPBACK).await });
    root.until_heard("held.example.org.", 1).await;
    assert_eq!(
        example.heard("held.example.org."),
        0,
        "the walk is at the root"
    );
    service.reload(
        tadoru_core::Revision::new(2),
        world.settings("resolution = \"recurse\"\nrecursion_parallel = 3\n", None),
    );
    release.send(true).unwrap();
    assert!(held.await.unwrap(), "the held question answers");
    assert_eq!(
        example.heard("held.example.org."),
        1,
        "the old walk asked one address after the reload"
    );
    example
        .members
        .store(3, std::sync::atomic::Ordering::SeqCst);
    assert!(ask(&service, "next.example.org", LOOPBACK).await);
    assert_eq!(
        example.heard("next.example.org."),
        3,
        "the new walk asks three"
    );
}

/// A revision of `recursion_parallel` reaches the next walk of the same service: the servers of
/// `example.org` hear one query at 1, three at 3, two at 2, and one again at 1. Each question is
/// a new name, so no answer of the cache stands in for a walk. Break: keep the policy of the
/// first revision when the service reloads (the counts stay at one).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_revision_of_the_parallel_shows_on_the_next_walk() {
    let world = World::new(1).await;
    let service = DnsService::new();
    for (revision, members) in [(1u64, 1usize), (2, 3), (3, 2), (4, 1)] {
        service.reload(
            tadoru_core::Revision::new(revision),
            world.settings(
                &format!("resolution = \"recurse\"\nrecursion_parallel = {members}\n"),
                None,
            ),
        );
        world
            .example
            .0
            .members
            .store(members, std::sync::atomic::Ordering::SeqCst);
        let asked = format!("revision{revision}.example.org");
        assert!(ask(&service, &asked, LOOPBACK).await, "{members}");
        assert_eq!(
            world.example.0.heard(&format!("{asked}.")),
            members,
            "revision {revision}"
        );
    }
}

/// A revision of `ecs_network` reaches the next query of a client on a private address: with none
/// the query carries no option, with a network it carries that network, with another network
/// the other, and with none again no option. Break: keep the network of the first revision when
/// the service reloads.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_revision_of_the_ecs_network_shows_on_the_next_query() {
    let client = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 5));
    let subnet = |octet: u8| {
        Some(dns_proto::ClientSubnet::new(
            IpAddr::V4(Ipv4Addr::new(octet, 0, 2, 0)),
            24,
        ))
    };
    let world = World::new(1).await;
    let service = DnsService::new();
    // With none, the query goes in a group of two, and each query of it has no option.
    let steps = [
        ("[]", 2, vec![None, None]),
        ("[\"93.0.2.0/24\"]", 1, vec![subnet(93)]),
        ("[\"198.0.2.0/24\"]", 1, vec![subnet(198)]),
        ("[]", 2, vec![None, None]),
    ];
    for (at, (network, members, sent)) in steps.into_iter().enumerate() {
        let revision = at as u64 + 1;
        service.reload(
            tadoru_core::Revision::new(revision),
            world.settings(
                &format!(
                    "resolution = \"recurse\"\nrecursion_parallel = 2\necs_send = \"24/56\"\n\
                     ecs_network = {network}\n"
                ),
                None,
            ),
        );
        world
            .example
            .0
            .members
            .store(members, std::sync::atomic::Ordering::SeqCst);
        let before = world.example.0.options().len();
        let asked = format!("revision{revision}.example.org");
        assert!(ask(&service, &asked, client).await, "{network}");
        let options = world.example.0.options();
        assert_eq!(
            options[before..],
            sent[..],
            "revision {revision}: {network}"
        );
    }
}
