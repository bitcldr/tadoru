//! The network that `ecs_network` declares, in the walk from the root.
//!
//! The root refers every name to `example.test`, whose one server records the client subnet option
//! of each query and answers `203.0.113.N`. `N` is the third octet of the network that the query
//! carried, 3 for a query with none and 6 for an IPv6 network, plus an offset that a test can move.
//! So each answer says which network asked for it. The server echoes the option with a SCOPE that
//! the test sets, and its replies wait at a gate that a test can close.

use super::*;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicU8, AtomicU32};

const ROOT: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
const ZONE: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 53);

/// The server of `example.test`: what it heard, and how it answers.
pub(super) struct Zone {
    heard: std::sync::Mutex<Vec<(String, Option<ClientSubnet>)>>,
    changed: tokio::sync::Notify,
    /// The SCOPE of a reply to a query with an option. A name that starts with `plain` gets 0.
    scope: AtomicU8,
    /// Added to the last octet of each address answered.
    offset: AtomicU8,
    lifetime: AtomicU32,
    /// Open while true. A reply waits for it.
    gate: tokio::sync::watch::Sender<bool>,
}

impl Zone {
    fn heard(&self) -> Vec<(String, Option<ClientSubnet>)> {
        self.heard.lock().unwrap().clone()
    }

    /// The options of the queries for the address of `owner`, in the order they came.
    fn options(&self, owner: &str) -> Vec<Option<ClientSubnet>> {
        self.heard()
            .into_iter()
            .filter(|(name, _)| name == owner)
            .map(|(_, option)| option)
            .collect()
    }

    /// Wait, at most five seconds, until `count` queries for `owner` came.
    async fn wait_for(&self, owner: &str, count: usize) {
        let _ = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let changed = self.changed.notified();
                if self.options(owner).len() >= count {
                    return;
                }
                changed.await;
            }
        })
        .await;
    }
}

/// The root: its own servers for `.`, and a referral to `example.test` at [`ZONE`] for every other
/// name.
async fn root() -> SocketAddr {
    let socket = tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
    let local = socket.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buffer = vec![0u8; 4096];
        while let Ok((len, from)) = socket.recv_from(&mut buffer).await {
            if crate::not_a_query(&buffer[..len]) {
                continue;
            }
            let Ok(query) = Message::parse(&buffer[..len]) else {
                continue;
            };
            let mut reply = Message::response_to(&query, 1232).into_owned();
            let ttl = Ttl::new(300).unwrap();
            let (owner, server, address) = match query.questions[0].name.is_root() {
                true => (Name::root(), "a.root-servers.net", ROOT),
                false => (dns_name("example.test"), "ns.example.test", ZONE),
            };
            let record = Record::new(owner, Class::IN, ttl, RData::Ns(dns_name(server)));
            match query.questions[0].name.is_root() {
                true => {
                    reply.flags = reply.flags.with_authoritative(true);
                    reply.answers.push(record);
                }
                false => reply.authorities.push(record),
            }
            reply.additionals.push(Record::new(
                dns_name(server),
                Class::IN,
                ttl,
                RData::A(address),
            ));
            let mut out = Vec::new();
            reply.write(&mut out).unwrap();
            let _ = socket.send_to(&out, from).await;
        }
    });
    local
}

/// The server of `example.test`, as the module says.
async fn zone(scope: u8) -> (SocketAddr, Arc<Zone>) {
    let socket = Arc::new(tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap());
    let local = socket.local_addr().unwrap();
    let zone = Arc::new(Zone {
        heard: std::sync::Mutex::default(),
        changed: tokio::sync::Notify::new(),
        scope: AtomicU8::new(scope),
        offset: AtomicU8::new(0),
        lifetime: AtomicU32::new(300),
        gate: tokio::sync::watch::channel(true).0,
    });
    let served = Arc::clone(&zone);
    tokio::spawn(async move {
        let mut buffer = vec![0u8; 4096];
        while let Ok((len, from)) = socket.recv_from(&mut buffer).await {
            if crate::not_a_query(&buffer[..len]) {
                continue;
            }
            let Ok(query) = Message::parse(&buffer[..len]).map(Message::into_owned) else {
                continue;
            };
            let asked = query.questions[0].name.to_string();
            let option = match query.edns.as_ref().map(Edns::client_subnet) {
                Some(Some(Ok(option))) => Some(option),
                _ => None,
            };
            served.heard.lock().unwrap().push((asked.clone(), option));
            served.changed.notify_waiters();
            let (zone, socket) = (Arc::clone(&served), Arc::clone(&socket));
            tokio::spawn(async move {
                let _ = zone.gate.subscribe().wait_for(|open| *open).await;
                let base = match option.map(|option| option.address()) {
                    None => 3,
                    Some(IpAddr::V4(four)) => four.octets()[2],
                    Some(IpAddr::V6(_)) => 6,
                };
                let last = base.wrapping_add(zone.offset.load(Ordering::SeqCst));
                let mut reply = Message::response_to(&query, 1232).into_owned();
                reply.flags = reply.flags.with_authoritative(true);
                reply.answers.push(Record::new(
                    query.questions[0].name.clone(),
                    Class::IN,
                    Ttl::new(zone.lifetime.load(Ordering::SeqCst)).unwrap(),
                    RData::A(Ipv4Addr::new(203, 0, 113, last)),
                ));
                let scope = match asked.starts_with("plain") {
                    true => 0,
                    false => zone.scope.load(Ordering::SeqCst),
                };
                if let Some(option) = option {
                    reply.edns =
                        Some(Edns::new(1232).with_client_subnet(Some(&option.with_scope(scope))));
                }
                let mut out = Vec::new();
                reply.write(&mut out).unwrap();
                let _ = socket.send_to(&out, from).await;
            });
        }
    });
    (local, zone)
}

fn dns_name(text: &str) -> Name<'static> {
    Name::from_text(text).unwrap()
}

/// A network, as the configuration holds it.
fn net(text: &str) -> dns_proto::IpNet {
    dns_proto::IpNet::parse(text).unwrap()
}

/// The option of `text` and `bits`, as a query carries it.
fn option(text: &str, bits: u8) -> ClientSubnet {
    ClientSubnet::new(text.parse().unwrap(), bits)
}

/// `ecs_send = "24/56"`, with `10.0.0.5` trusted, and `networks` declared.
pub(super) fn policy(networks: &[&str]) -> tadoru_core::SubnetPolicy {
    let networks: Vec<_> = networks.iter().map(|text| net(text)).collect();
    tadoru_core::SubnetPolicy::new(
        Some(tadoru_core::SendBits { v4: 24, v6: 56 }),
        true,
        vec![net("10.0.0.5")],
    )
    .with_network(tadoru_core::DeclaredNetwork::of(&networks).unwrap())
}

/// The settings of a walk from the root over the two servers, under `subnets`.
fn walking(root: SocketAddr, zone: SocketAddr, subnets: tadoru_core::SubnetPolicy) -> Settings {
    walking_with(root, zone, subnets, Arc::default())
}

/// The same, with the store of zone cuts `cuts`. A new store moves the generation on its own, so a
/// test of what the subnet settings move keeps one across its revisions.
fn walking_with(
    root: SocketAddr,
    zone: SocketAddr,
    subnets: tadoru_core::SubnetPolicy,
    cuts: Arc<resolver::Delegations>,
) -> Settings {
    let walk = resolver::Iteration::new(
        resolver::UpstreamClient::new().with_timeout(Duration::from_secs(5)),
        cuts,
        resolver::Limits::default(),
    )
    .with_hints(vec![IpAddr::V4(ROOT)])
    .with_route(IpAddr::V4(ROOT), root)
    .with_route(IpAddr::V4(ZONE), zone);
    Settings {
        walk: Some(WalkBase::Root(walk)),
        subnets,
        ..settings()
    }
}

/// A service that walks over a new root and a new zone whose replies carry `scope`.
pub(super) async fn service(
    scope: u8,
    subnets: tadoru_core::SubnetPolicy,
) -> (DnsService, Arc<Zone>) {
    let (root, (at, zone)) = (self::root().await, zone(scope).await);
    let service = DnsService::new();
    service.reload(Revision::new(1), walking(root, at, subnets));
    (service, zone)
}

/// The query for the address of `owner`, with the option `subnet` where it is given.
pub(super) fn asking(owner: &str, subnet: Option<ClientSubnet>) -> Vec<u8> {
    let mut wire = Vec::new();
    dns_name(owner).write(&mut wire);
    let query = query_for(&wire, RecordType::A);
    let Some(subnet) = subnet else {
        return query;
    };
    let mut message = Message::parse(&query).unwrap().into_owned();
    message.edns = Some(Edns::new(1232).with_client_subnet(Some(&subnet)));
    let mut out = Vec::new();
    message.write(&mut out).unwrap();
    out
}

/// The address that `reply` answers, and the option that it carries.
fn read(reply: &Message<'_>) -> (Option<Ipv4Addr>, Option<ClientSubnet>) {
    let address = reply.answers.iter().find_map(|record| match record.rdata {
        RData::A(address) => Some(address),
        _ => None,
    });
    let option = match reply.edns.as_ref().map(Edns::client_subnet) {
        Some(Some(Ok(option))) => Some(option),
        _ => None,
    };
    (address, option)
}

fn answered(last: u8) -> Option<Ipv4Addr> {
    Some(Ipv4Addr::new(203, 0, 113, last))
}

/// A client with no option sends the declared network of its family, with its FAMILY, SOURCE and
/// ADDRESS, whatever its own address: private or public. Its answer carries no option, and a
/// client on another address reads the same tailored answer with no query. Control: with nothing
/// declared, the private client sends nothing and the public one its own /24. Break: leave
/// `inbound_subnet` without `declared` (nothing goes out), or read the store by the client's own
/// address in `Deciding::asker` (the second client asks again).
#[tokio::test]
async fn a_client_with_no_option_sends_the_declared_network() {
    const OWNER: &str = "www.example.test.";
    let declared = option("93.184.216.0", 24);
    for first in ["192.168.1.5", "9.9.9.9"] {
        let (service, zone) = service(24, policy(&["93.184.216.0/24"])).await;
        let reply = answer_as(&service, &asking(OWNER, None), first).await;
        assert_eq!(read(&reply), (answered(216), None), "{first}");
        assert_eq!(zone.options(OWNER), vec![Some(declared)], "{first}");
        let sent = zone.options(OWNER)[0].unwrap();
        assert_eq!(
            (sent.address(), sent.source(), sent.scope()),
            ("93.184.216.0".parse().unwrap(), 24, 0)
        );
        for other in ["10.0.0.7", "9.9.9.9", "192.168.1.5"] {
            let reply = answer_as(&service, &asking(OWNER, None), other).await;
            assert_eq!(read(&reply), (answered(216), None), "{first} {other}");
        }
        assert_eq!(
            zone.options(OWNER).len(),
            1,
            "{first}: one key for the family"
        );
    }

    let (service, zone) = service(24, policy(&[])).await;
    answer_as(&service, &asking("a.example.test.", None), "192.168.1.5").await;
    answer_as(&service, &asking("b.example.test.", None), "9.9.9.9").await;
    assert_eq!(
        zone.options("a.example.test."),
        vec![None],
        "nothing declared"
    );
    assert_eq!(
        zone.options("b.example.test."),
        vec![Some(option("9.9.9.0", 24))],
        "nothing declared: the client's own /24"
    );
}

/// An option of the client decides before the declared network. An untrusted one, with SOURCE 0 or
/// with a subnet, sends nothing. A trusted SOURCE 0 sends nothing. A trusted subnet goes as before,
/// cut to the bits of `ecs_send` where it is longer, and a trusted private subnet sends nothing.
/// Break: return `Declared` in `inbound_subnet` before the option is read.
#[tokio::test]
async fn an_option_of_the_client_decides_before_the_declared_network() {
    let (service, zone) = service(24, policy(&["93.184.216.0/24"])).await;
    let cases = [
        ("a", "9.9.9.9", option("0.0.0.0", 0), None),
        ("b", "9.9.9.9", option("93.184.9.0", 24), None),
        ("c", "10.0.0.5", option("0.0.0.0", 0), None),
        (
            "d",
            "10.0.0.5",
            option("94.1.1.0", 24),
            Some(option("94.1.1.0", 24)),
        ),
        (
            "e",
            "10.0.0.5",
            option("94.1.1.128", 25),
            Some(option("94.1.1.0", 24)),
        ),
        ("f", "10.0.0.5", option("192.168.7.0", 24), None),
    ];
    for (label, sender, sent, out) in cases {
        let owner = format!("{label}.example.test.");
        let reply = answer_as(&service, &asking(&owner, Some(sent)), sender).await;
        assert_eq!(zone.options(&owner), vec![out], "{label}");
        // The answer mirrors the option of the query, which no declared network replaces.
        let (_, mirrored) = read(&reply);
        assert_eq!(
            mirrored.map(|option| (option.address(), option.source())),
            Some((sent.address(), sent.source())),
            "{label}"
        );
    }
}

/// A client of a family that `ecs_network` does not name sends as before: a public IPv6 client its
/// own /56, a private one nothing. Control: a client of the declared family sends the network.
/// Break: declare the IPv4 network for both families in `for_client`.
#[tokio::test]
async fn a_client_of_another_family_sends_as_before() {
    let (service, zone) = service(24, policy(&["93.184.216.0/24"])).await;
    for (label, client, out) in [
        (
            "a",
            "2a00:1450:4001:81a::1",
            Some(option("2a00:1450:4001:800::", 56)),
        ),
        ("b", "fd00::7", None),
        ("c", "192.168.1.5", Some(option("93.184.216.0", 24))),
    ] {
        let owner = format!("{label}.example.test.");
        answer_as(&service, &asking(&owner, None), client).await;
        assert_eq!(zone.options(&owner), vec![out], "{label}");
    }
}

/// No option goes out for an address that is not globally reachable in the IANA special-purpose
/// registries, as the client's own address or as a subnet that a trusted sender names. Control: the
/// entries inside `2001::/23` that are reachable send their /56. Break: take `2001::/23` or
/// `5f00::/16` out of `NOT_GLOBAL_V6`, or `2001:4:112::/48` out of `GLOBAL_V6`.
#[tokio::test]
async fn an_address_that_does_not_route_sends_nothing() {
    let (service, zone) = service(24, policy(&[])).await;
    let cases = [
        ("a", "5f00::7", None, None),
        ("b", "2001:2:1::7", None, None),
        ("c", "100:0:0:1::7", None, None),
        ("d", "2001:10::7", None, None),
        ("e", "192.88.99.2", None, None),
        ("f", "10.0.0.5", Some(option("2001:2:1::", 48)), None),
        ("g", "10.0.0.5", Some(option("5f00:1::", 48)), None),
        ("h", "2001:4:112::7", None, Some(option("2001:4:112::", 56))),
        ("i", "2001:3::7", None, Some(option("2001:3::", 56))),
    ];
    for (label, client, sent, out) in cases {
        let owner = format!("{label}.example.test.");
        answer_as(&service, &asking(&owner, sent), client).await;
        assert_eq!(zone.options(&owner), vec![out], "{label}");
    }
}

/// A declared network shorter than `ecs_send` goes as its own SOURCE, and a reply with a longer
/// SCOPE is stored for that exact SOURCE (RFC 7871 section 7.3.1). A second client still reads it.
/// The most this server caches stays 24 bits: a trusted /24 inside the network is no exact match,
/// and asks with its 24 bits. Break: give the asker of a declared network no SOURCE (the second
/// client asks again), or widen the cut to the declared length (the trusted /24 goes as a /20).
#[tokio::test]
async fn a_shorter_network_is_read_by_its_exact_source() {
    const OWNER: &str = "www.example.test.";
    let (service, zone) = service(24, policy(&["93.184.208.0/20"])).await;
    answer_as(&service, &asking(OWNER, None), "192.168.1.5").await;
    let reply = answer_as(&service, &asking(OWNER, None), "10.0.0.7").await;
    assert_eq!(read(&reply), (answered(208), None));
    assert_eq!(zone.options(OWNER), vec![Some(option("93.184.208.0", 20))]);
    answer_as(
        &service,
        &asking(OWNER, Some(option("93.184.209.0", 24))),
        "10.0.0.5",
    )
    .await;
    assert_eq!(
        zone.options(OWNER),
        vec![
            Some(option("93.184.208.0", 20)),
            Some(option("93.184.209.0", 24))
        ]
    );
}

/// Two clients with no option share one exchange of the declared network, while a trusted client
/// of another network and a trusted SOURCE 0 each get their own exchange and their own answer.
/// The replies wait at the gate until each query came, so every client is in a flight before any
/// answer. Break: carry the client's own address in `Declared` (the two clients ask twice).
#[tokio::test]
async fn two_declared_clients_share_one_exchange() {
    const OWNER: &str = "www.example.test.";
    let (service, zone) = service(24, policy(&["93.184.216.0/24"])).await;
    // The walk learns the zone first, so each flight below goes to the zone at once.
    answer_as(&service, &asking("warm.example.test.", None), "192.168.1.5").await;
    zone.gate.send_replace(false);
    let service = Arc::new(service);
    let ask = |sender: &'static str, subnet: Option<ClientSubnet>| {
        let service = Arc::clone(&service);
        tokio::spawn(async move { answer_as(&service, &asking(OWNER, subnet), sender).await })
    };
    let tasks = [
        ask("192.168.1.5", None),
        ask("10.0.0.7", None),
        ask("10.0.0.5", Some(option("94.1.1.0", 24))),
        ask("10.0.0.5", Some(option("0.0.0.0", 0))),
    ];
    zone.wait_for(OWNER, 3).await;
    settle().await;
    zone.gate.send_replace(true);
    let [one, two, other, zero] = joined(tasks).await;
    let mut heard = zone.options(OWNER);
    heard.sort_by_key(|option| option.map(|option| option.address()));
    assert_eq!(
        heard,
        vec![
            None,
            Some(option("93.184.216.0", 24)),
            Some(option("94.1.1.0", 24))
        ]
    );
    assert_eq!(read(&one), (answered(216), None));
    assert_eq!(read(&two), (answered(216), None));
    assert_eq!(read(&other).0, answered(1));
    assert_eq!(read(&zero).0, answered(3));
}

/// A due hit of a tailored answer of a declared /20 refreshes with that /20, and never with the 24
/// bits that this server caches at most. The hit before the refresh answers the old record, and a client on another address
/// then reads the new record with no query, before the old one would have expired. Break: build
/// the refresh request from the client's own address (the zone hears no network, or another).
#[tokio::test]
async fn a_refresh_carries_the_declared_network() {
    const OWNER: &str = "www.example.test.";
    let (root, (at, zone)) = (root().await, zone(24).await);
    zone.lifetime.store(4, Ordering::SeqCst);
    let service = DnsService::new();
    service.reload(
        Revision::new(1),
        Settings {
            prefetch: tadoru_core::Prefetch::new(50, Ttl::new(1).unwrap()),
            ..walking(root, at, policy(&["93.184.208.0/20"]))
        },
    );
    let started = Instant::now();
    let first = answer_as(&service, &asking(OWNER, None), "192.168.1.5").await;
    assert_eq!(read(&first).0, answered(208));
    zone.offset.store(1, Ordering::SeqCst);
    // Past half of the four seconds, so the next hit is due.
    tokio::time::sleep(Duration::from_millis(2_300)).await;
    let due = answer_as(&service, &asking(OWNER, None), "10.0.0.7").await;
    assert_eq!(
        read(&due).0,
        answered(208),
        "the hit answers the old record"
    );
    zone.wait_for(OWNER, 2).await;
    let after = tokio::time::timeout(Duration::from_secs(1), async {
        loop {
            let reply = answer_as(&service, &asking(OWNER, None), "172.16.0.9").await;
            if read(&reply).0 == answered(209) {
                return reply;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the refreshed record");
    assert_eq!(read(&after), (answered(209), None));
    assert!(
        started.elapsed() < Duration::from_secs(4),
        "read before the old record expired"
    );
    assert_eq!(
        zone.options(OWNER),
        vec![Some(option("93.184.208.0", 20)); 2],
        "the refresh carried the declared network"
    );
}

/// The hold of a failed chase is keyed by the option that the query path builds, so a failure held
/// for one client with no option is read by another of the family, and not by a trusted client of
/// another network. Through the two methods that the query path calls, as
/// `a_hold_of_one_network_is_not_read_by_another` does. Break: key the hold by the client's own
/// address in `outbound_subnet`.
#[tokio::test]
async fn a_hold_of_a_failure_reads_the_declared_network() {
    let (service, _) = service(24, policy(&["93.184.216.0/24"])).await;
    let policy = service.inner.policy.load_full();
    let forwarder = Arc::clone(policy.forwarder.as_ref().expect("the walk"));
    let question = Question {
        name: dns_name("alias.example.test"),
        qtype: RecordType::A,
        qclass: Class::IN,
    };
    let subnets = &policy.settings.subnets;
    let key = |client: &str, subnet: Option<ClientSubnet>| {
        let request = Message::parse(&asking("alias.example.test.", subnet))
            .unwrap()
            .into_owned();
        let client: IpAddr = client.parse().unwrap();
        outbound_subnet(
            inbound_subnet(&request, client, subnets),
            Some(client),
            subnets,
        )
    };
    let held = key("192.168.1.5", None);
    assert_eq!(held, Some(option("93.184.216.0", 24)));
    let seen = service.inner.flushes.seen();
    service.hold_failed_chase(
        &forwarder,
        &question,
        &policy,
        (&chain_failure(), &crate::stop::Clock::new()),
        seen,
        held,
    );
    for client in ["10.0.0.7", "9.9.9.9"] {
        assert!(
            service
                .held_chase(&forwarder, &question, &policy, key(client, None))
                .is_some(),
            "{client}"
        );
    }
    let other = key("10.0.0.5", Some(option("94.1.1.0", 24)));
    assert!(
        service
            .held_chase(&forwarder, &question, &policy, other)
            .is_none()
    );
}

/// After a miss in the store, a client with no option reads a plain answer, which a query with no
/// option stored and the walk did not place for the declared network (RFC 7871 section 7.2.1: a
/// server sends no option that nobody asked for). Where a tailored answer of the network is stored,
/// it wins over the plain one. Break: read the plain cache before the store in `resolve`.
#[tokio::test]
async fn a_plain_answer_answers_where_no_tailored_one_is_stored() {
    let (service, zone) = service(24, policy(&["93.184.216.0/24"])).await;
    let zero = Some(option("0.0.0.0", 0));
    // A plain answer first, from a trusted SOURCE 0.
    answer_as(&service, &asking("a.example.test.", zero), "10.0.0.5").await;
    let reply = answer_as(&service, &asking("a.example.test.", None), "192.168.1.5").await;
    assert_eq!(read(&reply), (answered(3), None));
    assert_eq!(zone.options("a.example.test.").len(), 1, "the plain answer");

    // A tailored answer first, then a plain one beside it.
    answer_as(&service, &asking("b.example.test.", None), "192.168.1.5").await;
    answer_as(&service, &asking("b.example.test.", zero), "10.0.0.5").await;
    let reply = answer_as(&service, &asking("b.example.test.", None), "10.0.0.7").await;
    assert_eq!(
        read(&reply),
        (answered(216), None),
        "the tailored answer wins"
    );
    assert_eq!(zone.options("b.example.test.").len(), 2);
}

/// A revision that sets, changes or clears the network moves the generation, and an equal one does
/// not. The two networks share one stored SCOPE of 16, so a store that kept its generation would
/// answer the second network from the first. A plain answer of SCOPE 0 is asked again too. A
/// resolution held across the change answers its client, and its late write is not read under the
/// new network. Break: leave the network out of `answers_as`.
#[tokio::test]
async fn a_change_of_the_network_serves_no_old_answer() {
    let (root, (at, zone)) = (root().await, zone(16).await);
    let service = DnsService::new();
    let cuts = Arc::new(resolver::Delegations::default());
    let reload = |revision: u64, networks: &[&str]| {
        service.reload(
            Revision::new(revision),
            walking_with(root, at, policy(networks), Arc::clone(&cuts)),
        );
        service.cache_generation()
    };
    let near = &["93.184.216.0/24"];
    let start = reload(1, near);
    for owner in ["www.example.test.", "plain.example.test."] {
        answer_as(&service, &asking(owner, None), "192.168.1.5").await;
    }
    assert_eq!(reload(2, near), start, "an equal revision");
    answer_as(&service, &asking("www.example.test.", None), "192.168.1.5").await;
    assert_eq!(zone.heard().len(), 2, "both read from the cache");

    let changed = reload(3, &["93.184.217.0/24"]);
    assert_ne!(changed, start, "changed");
    for (owner, last) in [("www.example.test.", 217), ("plain.example.test.", 217)] {
        let reply = answer_as(&service, &asking(owner, None), "192.168.1.5").await;
        assert_eq!(read(&reply).0, answered(last), "{owner}");
        assert_eq!(zone.options(owner).len(), 2, "{owner} asked again");
    }
    let cleared = reload(4, &[]);
    assert_ne!(cleared, changed, "cleared");
    assert_ne!(reload(5, near), cleared, "set");

    // A resolution of the network of revision 5 waits at the gate while revision 6 changes it.
    zone.gate.send_replace(false);
    let service = Arc::new(service);
    let held = {
        let service = Arc::clone(&service);
        tokio::spawn(async move {
            answer_as(&service, &asking("late.example.test.", None), "192.168.1.5").await
        })
    };
    zone.wait_for("late.example.test.", 1).await;
    service.reload(
        Revision::new(6),
        walking_with(root, at, policy(&["93.184.217.0/24"]), Arc::clone(&cuts)),
    );
    zone.gate.send_replace(true);
    let [late] = joined([held]).await;
    assert_eq!(
        read(&late).0,
        answered(216),
        "the held client gets its answer"
    );
    let reply = answer_as(&service, &asking("late.example.test.", None), "192.168.1.5").await;
    assert_eq!(read(&reply).0, answered(217), "the late write is not read");
    assert_eq!(
        zone.options("late.example.test."),
        vec![
            Some(option("93.184.216.0", 24)),
            Some(option("93.184.217.0", 24))
        ]
    );
}
