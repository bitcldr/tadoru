use std::collections::BTreeSet;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use dns_proto::{Class, Message, Name, Question, RData, Rcode, Record, RecordType, Soa, Ttl};

use super::*;
use crate::{Delegations, Limits, UpstreamClient};

mod addresses;
mod one_server;
mod parent;
mod server;

fn name(text: &str) -> Name<'static> {
    Name::from_text(text).expect("a name")
}

fn record(owner: &str, rdata: RData<'static>) -> Record<'static> {
    let ttl = Ttl::new(300).expect("a lifetime");
    Record::new(name(owner), Class::IN, ttl, rdata)
}

fn v4(last: u8) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(192, 0, 2, last))
}

fn v6(last: u16) -> IpAddr {
    IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, last))
}

fn address(owner: &str, ip: IpAddr) -> Record<'static> {
    let rdata = match ip {
        IpAddr::V4(ip) => RData::A(ip),
        IpAddr::V6(ip) => RData::Aaaa(ip),
    };
    record(owner, rdata)
}

fn ns(owner: &str, target: &str) -> Record<'static> {
    record(owner, RData::Ns(name(target)))
}

fn soa(owner: &str) -> Record<'static> {
    let soa = Soa {
        mname: name("ns.test"),
        rname: name("hostmaster.test"),
        serial: dns_proto::Serial::new(1),
        refresh: 7200,
        retry: 3600,
        expire: 604_800,
        minimum: 60,
    };
    record(owner, RData::Soa(soa))
}

/// One name server of the test namespace: the zones that it holds, with their records.
#[derive(Clone, Default)]
struct Server {
    zones: Vec<&'static str>,
    records: Vec<Record<'static>>,
    /// The referrals, as the cut, the server names and the glue.
    referrals: Vec<(&'static str, Vec<String>, Vec<Record<'static>>)>,
    /// The questions that get SERVFAIL.
    failing: Vec<(&'static str, RecordType)>,
    /// The questions that get REFUSED.
    refusing: Vec<(&'static str, RecordType)>,
    /// The answer of the first NS question for a name, where the later ones differ.
    first: Option<(&'static str, Vec<Record<'static>>, Arc<AtomicBool>)>,
    /// What a referral to a cut carries in its authority section beside the NS set.
    proofs: Vec<(&'static str, Vec<Record<'static>>)>,
    /// The authority section of a question that has no answer.
    denials: Vec<(&'static str, RecordType, Vec<Record<'static>>)>,
    /// The questions that get no reply.
    mute: Vec<(&'static str, RecordType)>,
    /// The questions whose reply has another question in it, so it is no reply to them.
    astray: Vec<(&'static str, RecordType)>,
    /// The questions whose reply has no AA.
    lame: Vec<(&'static str, RecordType)>,
    /// The questions whose reply is NXDOMAIN.
    gone: Vec<(&'static str, RecordType)>,
    /// The names whose CNAME is in the answer to each question.
    aliased: Vec<&'static str>,
}

impl Server {
    fn holds(mut self, zone: &'static str, records: Vec<Record<'static>>) -> Self {
        self.zones.push(zone);
        self.records.extend(records);
        self
    }

    fn first(mut self, name: &'static str, records: Vec<Record<'static>>) -> Self {
        self.first = Some((name, records, Arc::default()));
        self
    }

    fn refers(mut self, cut: &'static str, servers: &[(&str, &[IpAddr])]) -> Self {
        let names = servers.iter().map(|(server, _)| (*server).to_owned());
        let glue = servers
            .iter()
            .flat_map(|(server, ips)| ips.iter().map(|ip| address(server, *ip)));
        self.referrals.push((cut, names.collect(), glue.collect()));
        self
    }

    fn reply(&self, query: &Message<'_>) -> Message<'static> {
        let question = &query.questions[0];
        let mut reply = Message::response_to(query, 1232).into_owned();
        let asked = question.name.clone().into_owned();
        for (names, rcode) in [
            (&self.failing, Rcode::SERVFAIL),
            (&self.refusing, Rcode::REFUSED),
        ] {
            let is_it =
                |(of, qtype): &(&str, RecordType)| asked == name(of) && question.qtype == *qtype;
            if names.iter().any(is_it) {
                reply.set_rcode(rcode);
                return reply;
            }
        }
        if self
            .astray
            .iter()
            .any(|(astray, qtype)| asked == name(astray) && question.qtype == *qtype)
        {
            reply.questions[0].name = name("astray.test");
            return reply;
        }
        let within = |cut: &str| asked.is_subdomain_of(&name(cut));
        let zone = self
            .zones
            .iter()
            .filter(|zone| within(zone))
            .max_by_key(|zone| name(zone).label_count());
        // The DS set of a cut is in the zone above it, so it gets no referral.
        let of_ds = |cut: &str| question.qtype == RecordType::DS && asked == name(cut);
        let referral = self.referrals.iter().find(|(cut, _, _)| {
            within(cut)
                && !of_ds(cut)
                && zone.is_none_or(|zone| name(cut).label_count() > name(zone).label_count())
        });
        if let Some((cut, servers, glue)) = referral {
            let named = servers.iter().map(|server| ns(cut, server));
            reply.authorities = named.collect();
            let proofs = self.proofs.iter().filter(|(of, _)| of == cut);
            reply
                .authorities
                .extend(proofs.flat_map(|(_, records)| records.clone()));
            reply.additionals = glue.clone();
            return reply;
        }
        let Some(zone) = zone else {
            reply.set_rcode(Rcode::REFUSED);
            return reply;
        };
        reply.flags = reply.flags.with_authoritative(true);
        if let Some((first, records, used)) = &self.first
            && asked == name(first)
            && question.qtype == RecordType::NS
            && !used.swap(true, Ordering::SeqCst)
        {
            reply.answers = records.clone();
            return reply;
        }
        reply.answers = self
            .records
            .iter()
            .filter(|record| {
                record.name == asked
                    && (answers(record, question.qtype)
                        || self.aliased.iter().any(|of| asked == name(of))
                            && answers(record, RecordType::CNAME))
            })
            .cloned()
            .collect();
        let denial = self
            .denials
            .iter()
            .find(|(of, qtype, _)| asked == name(of) && question.qtype == *qtype);
        match denial {
            Some((_, _, records)) => reply.authorities = records.clone(),
            None if reply.answers.is_empty() => reply.authorities = vec![soa(zone)],
            None => {}
        }
        let listed = |of: &[(&str, RecordType)]| {
            of.iter()
                .any(|(of, qtype)| asked == name(of) && question.qtype == *qtype)
        };
        if listed(&self.lame) {
            reply.flags = reply.flags.with_authoritative(false);
        }
        if listed(&self.gone) {
            reply.set_rcode(Rcode::NXDOMAIN);
        }
        reply
    }
}

/// Whether `record` is in the answer to `qtype`: of that type, or a signature over it.
fn answers(record: &Record<'_>, qtype: RecordType) -> bool {
    match &record.rdata {
        RData::Rrsig(rrsig) => rrsig.type_covered() == qtype,
        _ => record.record_type() == qtype,
    }
}

/// The servers on loopback, and the walk whose hint and routes reach them.
struct Namespace {
    walk: Iteration,
    /// The datagrams and the streams that all servers heard.
    heard: Arc<AtomicU32>,
    /// The streams alone.
    streams: Arc<AtomicU32>,
    /// The connections that any server accepted.
    accepted: Arc<AtomicU32>,
    /// The datagrams and the streams of each server, in the order they were given.
    each: Vec<Arc<AtomicU32>>,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}

impl Drop for Namespace {
    fn drop(&mut self) {
        // A server runs until here, so one that ended earlier failed, such as on a reply that
        // does not fit a message.
        let broke = self.tasks.iter().any(tokio::task::JoinHandle::is_finished);
        for task in &self.tasks {
            task.abort();
        }
        if !std::thread::panicking() {
            assert!(!broke, "a test server stopped");
        }
    }
}

impl Namespace {
    /// A walk with the hint 192.0.2.1 that reaches each server at each of its addresses. A server
    /// with no table takes each datagram and says nothing. A reply above the datagram size of the
    /// question is cut, and the stream that follows gets it whole.
    async fn serve(servers: Vec<(Vec<IpAddr>, Option<Server>)>) -> Self {
        let client = UpstreamClient::new().with_timeout(Duration::from_millis(500));
        let delegations = Arc::new(Delegations::default());
        let mut walk =
            Iteration::new(client, delegations, Limits::default()).with_hints(vec![v4(1)]);
        let heard = Arc::new(AtomicU32::new(0));
        let streams = Arc::new(AtomicU32::new(0));
        let accepted = Arc::new(AtomicU32::new(0));
        let mut each = Vec::new();
        let mut tasks = Vec::new();
        for (addresses, server) in servers {
            let (socket, listener) = crate::scripted::one_port().await;
            let at: SocketAddr = socket.local_addr().expect("an address");
            for address in addresses {
                walk = walk.with_route(address, at);
            }
            let server = server.map(Arc::new);
            let here = Arc::new(AtomicU32::new(0));
            each.push(Arc::clone(&here));
            let (count, table) = (Arc::clone(&heard), server.clone());
            let mine = Arc::clone(&here);
            tasks.push(tokio::spawn(async move {
                let mut buffer = vec![0u8; 4096];
                while let Ok((len, from)) = socket.recv_from(&mut buffer).await {
                    let Ok(query) = Message::parse(&buffer[..len]) else {
                        continue;
                    };
                    if query.flags.kind() == dns_proto::MessageKind::Response {
                        continue;
                    }
                    count.fetch_add(1, Ordering::SeqCst);
                    mine.fetch_add(1, Ordering::SeqCst);
                    let Some(server) = &table else { continue };
                    let asked = &query.questions[0];
                    let muted = |(of, qtype): &(&str, RecordType)| {
                        asked.name == name(of) && asked.qtype == *qtype
                    };
                    if server.mute.iter().any(muted) {
                        continue;
                    }
                    let mut wire = Vec::new();
                    let mut reply = server.reply(&query);
                    reply.write(&mut wire).expect("a reply");
                    if wire.len() > 1232 {
                        reply.answers.clear();
                        reply.authorities.clear();
                        reply.additionals.clear();
                        reply.flags = reply.flags.with_truncated(true);
                        wire.clear();
                        reply.write(&mut wire).expect("a cut reply");
                    }
                    let _ = socket.send_to(&wire, from).await;
                }
            }));
            let (count, streams) = (Arc::clone(&heard), Arc::clone(&streams));
            let accepted = Arc::clone(&accepted);
            tasks.push(tokio::spawn(async move {
                while let Ok((mut stream, _)) = listener.accept().await {
                    accepted.fetch_add(1, Ordering::SeqCst);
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
                    count.fetch_add(1, Ordering::SeqCst);
                    streams.fetch_add(1, Ordering::SeqCst);
                    here.fetch_add(1, Ordering::SeqCst);
                    let Some(server) = &server else { continue };
                    let mut wire = Vec::new();
                    server.reply(&query).write(&mut wire).expect("a reply");
                    let length = u16::try_from(wire.len()).expect("a reply that fits");
                    let mut framed = length.to_be_bytes().to_vec();
                    framed.extend_from_slice(&wire);
                    let _ = stream.write_all(&framed).await;
                }
            }));
        }
        Self {
            walk,
            heard,
            streams,
            accepted,
            each,
            tasks,
        }
    }

    async fn look(&self, apex: &str) -> Result<ParentServers, NoParent> {
        self.look_with(apex, &LookBudget::new(LOOK_SENDS)).await
    }

    async fn look_with(&self, apex: &str, budget: &LookBudget) -> Result<ParentServers, NoParent> {
        let deadline = Instant::now() + Duration::from_secs(20);
        let apex = name(apex);
        let looked = self.walk.parent_servers(&apex, budget, deadline);
        looked.await
    }
}

const CHILD: &str = "child.parent.test";

fn root() -> Server {
    let apex = vec![ns(".", "r.test")];
    Server::default()
        .holds(".", apex)
        .refers("test", &[("ns.test", &[v4(2)])])
}

fn test_zone() -> Server {
    let records = test_records();
    Server::default().holds("test", records).refers(
        "parent.test",
        &[("ns1.parent.test", &[v4(3)]), ("ns2.parent.test", &[v4(4)])],
    )
}

/// The records of `test`: its NS set and the addresses it holds.
fn test_records() -> Vec<Record<'static>> {
    vec![
        ns("test", "ns.test"),
        address("ns.test", v4(2)),
        address("r.test", v4(1)),
    ]
}

/// The records of `parent.test` with the NS set `servers`.
fn parent_records(servers: &[&str]) -> Vec<Record<'static>> {
    let mut records: Vec<_> = servers.iter().map(|s| ns("parent.test", s)).collect();
    records.extend([
        address("ns1.parent.test", v4(3)),
        address("ns1.parent.test", v6(3)),
        address("ns2.parent.test", v4(4)),
        address("ns3.parent.test", v4(5)),
    ]);
    records
}

fn parent() -> Server {
    let records = parent_records(&["ns1.parent.test", "ns2.parent.test"]);
    Server::default().holds("parent.test", records)
}

/// `count` addresses of a private range.
fn many(count: u32) -> Vec<IpAddr> {
    let ip = |n| Ipv4Addr::from(0x0a00_0000 + n).into();
    (0..count).map(ip).collect()
}

/// [`usual`] where `ns2.parent.test` has `count` more addresses, each routed to the parent, so no
/// datagram leaves the loopback.
async fn crowded(mut parent: Server, count: u32) -> Namespace {
    let extra = many(count);
    let records = extra.iter().map(|ip| address("ns2.parent.test", *ip));
    parent.records.extend(records);
    let mut addresses = vec![v4(3), v4(4), v4(5), v6(3)];
    addresses.extend(extra);
    Namespace::serve(vec![
        (vec![v4(1)], Some(root())),
        (vec![v4(2)], Some(test_zone())),
        (addresses, Some(parent)),
    ])
    .await
}

/// The namespace with `parent` at each address of the parent.
async fn usual(parent: Server) -> Namespace {
    Namespace::serve(vec![
        (vec![v4(1)], Some(root())),
        (vec![v4(2)], Some(test_zone())),
        (vec![v4(3), v4(4), v4(5), v6(3)], Some(parent)),
    ])
    .await
}

fn listed(found: &ParentServers, server: &str) -> ListedServer {
    let wanted = name(server);
    let server = found.servers.iter().find(|listed| listed.name == wanted);
    server.expect("listed").clone()
}

fn lacking(found: &ParentServers) -> Vec<(String, Option<IpAddr>, Unasked)> {
    let text = |missing: &ParentMissing| {
        let server = missing.server.to_string();
        let server = server.trim_end_matches('.').to_owned();
        (server, missing.address, missing.why)
    };
    found.missing.iter().map(text).collect()
}

/// What the parent lacks at `address` of `server`.
fn parent_gap<'a>(found: &'a ParentServers, server: &str, address: IpAddr) -> &'a ParentMissing {
    let is_it = |one: &&ParentMissing| {
        !one.is_above && one.server == name(server) && one.address == Some(address)
    };
    found.missing.iter().find(is_it).expect("a gap")
}

#[tokio::test]
async fn the_list_holds_each_server_at_each_address() {
    let namespace = usual(parent()).await;
    let budget = LookBudget::new(LOOK_SENDS);
    let found = namespace.look_with(CHILD, &budget).await.expect("a parent");
    assert_eq!(found.zone, name("parent.test"));
    let one = listed(&found, "ns1.parent.test");
    assert!(one.delegated && one.at_apex);
    assert_eq!(one.addresses, [v4(3), v6(3)]);
    let two = listed(&found, "ns2.parent.test");
    assert!(two.delegated && two.at_apex);
    assert_eq!(two.addresses, [v4(4)]);
    assert!(found.is_whole(), "{:?}", found.missing);
    assert_eq!(found.addresses().len(), 3);
    let sent = LOOK_SENDS - budget.left();
    assert_eq!(sent, namespace.heard.load(Ordering::SeqCst));
}

/// Break: drop the address that gave no apex set from the list of what lacks.
#[tokio::test]
async fn a_silent_address_keeps_the_list_incomplete() {
    let namespace = Namespace::serve(vec![
        (vec![v4(1)], Some(root())),
        (vec![v4(2)], Some(test_zone())),
        (vec![v4(3), v6(3)], Some(parent())),
        (vec![v4(4)], None),
    ])
    .await;
    let found = namespace.look(CHILD).await.expect("a parent");
    assert!(!found.is_whole());
    let lacks = ("ns2.parent.test".to_owned(), Some(v4(4)), Unasked::NoReply);
    assert_eq!(lacking(&found), [lacks]);
}

/// Break: ask only the names of the delegation.
#[tokio::test]
async fn a_name_of_the_apex_set_alone_is_asked_too() {
    let servers = ["ns1.parent.test", "ns2.parent.test", "ns3.parent.test"];
    let records = parent_records(&servers);
    let parent = Server::default().holds("parent.test", records);
    let namespace = usual(parent).await;
    let found = namespace.look(CHILD).await.expect("a parent");
    let three = listed(&found, "ns3.parent.test");
    assert!(!three.delegated && three.at_apex);
    assert_eq!(three.addresses, [v4(5)]);
    assert!(found.is_whole(), "{:?}", found.missing);
}

/// Break: take a failed address lookup for an empty one.
#[tokio::test]
async fn a_failed_address_lookup_keeps_the_list_incomplete() {
    let mut parent = parent();
    parent.failing = vec![("ns2.parent.test", RecordType::AAAA)];
    let namespace = usual(parent).await;
    let found = namespace.look(CHILD).await.expect("a parent");
    let lacks = ("ns2.parent.test".to_owned(), None, Unasked::Lookup);
    assert_eq!(lacking(&found), [lacks]);
    assert_eq!(listed(&found, "ns2.parent.test").addresses, [v4(4)]);
}

#[tokio::test]
async fn an_address_that_the_family_setting_leaves_out_lacks() {
    let mut namespace = usual(parent()).await;
    namespace.walk = namespace.walk.clone().with_family(Family::Disabled);
    let found = namespace.look(CHILD).await.expect("a parent");
    let lacks = ("ns1.parent.test".to_owned(), Some(v6(3)), Unasked::Family);
    assert_eq!(lacking(&found), [lacks]);
}

#[tokio::test]
async fn a_loopback_address_of_a_server_is_not_asked_and_lacks() {
    let loopback: IpAddr = Ipv4Addr::LOCALHOST.into();
    let mut parent = parent();
    parent.records.push(address("ns2.parent.test", loopback));
    let namespace = usual(parent).await;
    let found = namespace.look(CHILD).await.expect("a parent");
    let lacks = (
        "ns2.parent.test".to_owned(),
        Some(loopback),
        Unasked::Unsendable,
    );
    assert_eq!(lacking(&found), [lacks]);
}

#[tokio::test]
async fn a_name_past_the_bound_lacks() {
    let many: Vec<String> = (0..40).map(|n| format!("m{n}.parent.test")).collect();
    let mut records: Vec<_> = many.iter().map(|s| ns("parent.test", s)).collect();
    records.extend(parent_records(&["ns1.parent.test", "ns2.parent.test"]));
    records.extend(many.iter().map(|s| address(s, v4(3))));
    let parent = Server::default().holds("parent.test", records);
    let namespace = usual(parent).await;
    let found = namespace.look(CHILD).await.expect("a parent");
    assert_eq!(found.servers.len(), MOST_NAMES);
    assert!(!found.is_whole());
    let lacks = ("parent.test".to_owned(), None, Unasked::OverBound);
    assert_eq!(lacking(&found), [lacks]);
}

/// Break: keep more names than the bound, or say nothing of the names that are left out.
#[tokio::test]
async fn a_reply_with_thousands_of_names_stays_bounded() {
    let mut records = parent_records(&["ns1.parent.test", "ns2.parent.test"]);
    let names = (0..3_000).map(|n| format!("m{n}.parent.test"));
    records.extend(names.map(|name| ns("parent.test", &name)));
    let parent = Server::default().holds("parent.test", records);
    let namespace = usual(parent).await;
    let looked = tokio::time::timeout(Duration::from_secs(30), namespace.look(CHILD));
    let found = looked.await.expect("in time").expect("a parent");
    assert_eq!(found.servers.len(), MOST_NAMES);
    let lacks = ("parent.test".to_owned(), None, Unasked::OverBound);
    assert!(lacking(&found).contains(&lacks), "{:?}", found.missing);
    assert!(found.missing.len() <= 2 * MOST_NAMES);
}

/// Break: keep more addresses of one name than the bound.
#[tokio::test]
async fn a_name_with_a_thousand_addresses_stays_bounded() {
    let records = parent_records(&["ns1.parent.test", "ns2.parent.test"]);
    let parent = Server::default().holds("parent.test", records);
    let namespace = crowded(parent, 1_000).await;
    let found = namespace.look(CHILD).await.expect("a parent");
    let two = listed(&found, "ns2.parent.test");
    assert_eq!(two.addresses.len(), MOST_OF_ONE_NAME);
    let lacks = ("ns2.parent.test".to_owned(), None, Unasked::OverBound);
    let over = lacking(&found)
        .into_iter()
        .filter(|missing| *missing == lacks);
    assert_eq!(over.count(), 1);
}

/// Break: ask only the servers that the referral to the zone above names.
#[tokio::test]
async fn a_server_that_only_the_apex_set_of_the_zone_above_names_is_asked() {
    let mut records = test_records();
    records.extend([ns("test", "nu.test"), address("nu.test", v4(7))]);
    let first = Server::default()
        .holds("test", records.clone())
        .refers("parent.test", &[("ns1.parent.test", &[v4(3)])]);
    // It lags: its delegation still names a server that the others dropped.
    let lagging = Server::default().holds("test", records).refers(
        "parent.test",
        &[("ns1.parent.test", &[v4(3)]), ("ns9.parent.test", &[v4(9)])],
    );
    let mut parent = parent();
    parent.records.push(address("ns9.parent.test", v4(9)));
    for silent in [false, true] {
        let namespace = Namespace::serve(vec![
            (vec![v4(1)], Some(root())),
            (vec![v4(2)], Some(first.clone())),
            (vec![v4(7)], (!silent).then(|| lagging.clone())),
            (vec![v4(3), v4(4), v4(9), v6(3)], Some(parent.clone())),
        ])
        .await;
        let found = namespace.look(CHILD).await.expect("a parent");
        assert_eq!(found.zone, name("parent.test"));
        if silent {
            let lacks = ("nu.test".to_owned(), Some(v4(7)), Unasked::NoReply);
            assert!(lacking(&found).contains(&lacks), "{found:?}");
        } else {
            assert!(listed(&found, "ns9.parent.test").delegated);
            assert!(found.is_whole(), "{:?}", found.missing);
        }
    }
}

/// Break: drop the names that a holder of the parent gave before the apex question.
#[tokio::test]
async fn the_names_of_a_holder_belong_to_the_apex_set() {
    let holder = Server::default()
        .holds("test", test_records())
        .holds("parent.test", parent_records(&["ns1.parent.test"]))
        .first(
            "parent.test",
            vec![
                ns("parent.test", "ns1.parent.test"),
                ns("parent.test", "ns3.parent.test"),
            ],
        );
    let parent = Server::default().holds("parent.test", parent_records(&["ns1.parent.test"]));
    let namespace = Namespace::serve(vec![
        (vec![v4(1)], Some(root())),
        (vec![v4(2)], Some(holder)),
        (vec![v4(3), v4(5), v6(3)], Some(parent)),
    ])
    .await;
    let found = namespace.look(CHILD).await.expect("a parent");
    let three = listed(&found, "ns3.parent.test");
    assert!(three.at_apex);
    assert_eq!(three.addresses, [v4(5)]);
}

/// A hint that the family setting leaves out lacks, but not where each name of the root has its
/// addresses and none of them is this one.
/// Breaks: put the hint nowhere. Take it away where a name of the root has no known address.
#[tokio::test]
async fn an_old_hint_lacks_only_while_a_name_of_the_root_has_no_address() {
    let lacks = (String::new(), Some(v6(9)), Unasked::Family);
    let of_root = |names: &[&str]| {
        let names = names.iter().map(|text| ns(".", text)).collect();
        Server::default()
            .holds(".", names)
            .refers("test", &[("ns.test", &[v4(2)])])
    };
    for (names, is_there) in [(&["r.test"][..], false), (&["r.test", "none.test"], true)] {
        let mut namespace = Namespace::serve(vec![
            (vec![v4(1)], Some(of_root(names))),
            (vec![v4(2)], Some(test_zone())),
            (vec![v4(3), v4(4), v4(5), v6(3)], Some(parent())),
        ])
        .await;
        let walk = namespace.walk.clone().with_hints(vec![v4(1), v6(9)]);
        namespace.walk = walk.with_family(Family::Disabled);
        // The root is the parent, and then the zone above it.
        for apex in ["test", "parent.test"] {
            let found = namespace.look(apex).await.expect("a parent");
            assert_eq!(lacking(&found).contains(&lacks), is_there, "{found:?}");
        }
    }
}

/// A host with IPv4 alone looks for the servers of `test`, below the root. Each server has both
/// families, so each one that this host cannot ask at IPv6 answers at IPv4. The list stays incomplete.
/// One server of the root has IPv6 alone, and one says at IPv4 nothing of use.
/// Breaks: each address of the zone above counts as answered. An answer that says nothing about the
/// parent counts. A hint is no address of a name.
#[tokio::test]
async fn a_server_that_answers_at_another_address_is_known() {
    let mut records = test_records();
    records.extend([
        address("ns.test", v6(2)),
        address("r.test", v6(1)),
        address("six.test", v6(6)),
        address("bad.test", v4(8)),
        address("bad.test", v6(8)),
    ]);
    let com = Server::default().holds("test", records);
    let names = ["r.test", "six.test", "bad.test"];
    let root = |names: &[&str]| {
        let names = names.iter().map(|text| ns(".", text)).collect();
        Server::default()
            .holds(".", names)
            .refers("test", &[("ns.test", &[v4(2), v6(2)])])
    };
    for count in [1, 3] {
        let mut bad = root(&names[..count]);
        bad.failing = vec![("test", RecordType::NS)];
        let mut namespace = Namespace::serve(vec![
            (vec![v4(1)], Some(root(&names[..count]))),
            (vec![v4(8)], Some(bad)),
            (vec![v4(2)], Some(com.clone())),
        ])
        .await;
        let walk = namespace.walk.clone().with_hints(vec![v4(1), v6(1)]);
        namespace.walk = walk.with_family(Family::Disabled);
        let found = namespace.look("example.test").await.expect("a parent");
        assert_eq!(found.zone, name("test"));
        assert!(!found.is_whole());
        let above: Vec<_> = (found.missing.iter())
            .filter(|one| one.is_above && one.why == Unasked::Family)
            .map(|one| (one.address.unwrap(), one.has_answered))
            .collect();
        let hint_and_name = [(v6(1), true), (v6(1), true)];
        let others = [(v6(6), false), (v6(8), false)];
        assert_eq!(above[..2], hint_and_name, "{found:?}");
        assert_eq!(above[2..], others[..count - 1], "{found:?}");
        let of = |address| parent_gap(&found, "ns.test", address);
        assert_eq!(found.beside(of(v6(2))), [v4(2)].into());
    }
}

/// Hints have no name, so more of them than one name may have are still all listed. Break: hold
/// them to the bound of one name.
#[tokio::test]
async fn each_of_many_hints_is_listed() {
    let hints: Vec<IpAddr> = (20..29).map(v4).collect();
    let apex = vec![ns(".", "r.test")];
    let root = Server::default()
        .holds(".", apex)
        .refers("test", &[("ns.test", &[v4(2)])]);
    let mut addresses = hints.clone();
    addresses.push(v4(1));
    let mut namespace = Namespace::serve(vec![
        (addresses, Some(root)),
        (vec![v4(2)], Some(test_zone())),
    ])
    .await;
    namespace.walk = namespace.walk.clone().with_hints(hints.clone());
    let found = namespace.look("test").await.expect("a parent");
    assert!(found.is_whole(), "{:?}", found.missing);
    assert!(hints.iter().all(|hint| found.addresses().contains(hint)));
}

/// One server holds the parent and the zone above, so it answers for the parent and sends no
/// referral. Break: give such a cut no address to ask.
#[tokio::test]
async fn a_server_of_the_parent_and_of_the_zone_above_answers_for_both() {
    let server = Server::default().holds("test", test_records()).holds(
        "parent.test",
        vec![
            ns("parent.test", "ns1.parent.test"),
            address("ns1.parent.test", v4(2)),
        ],
    );
    let namespace = Namespace::serve(vec![
        (vec![v4(1)], Some(root())),
        (vec![v4(2)], Some(server)),
    ])
    .await;
    let found = namespace.look(CHILD).await.expect("a parent");
    assert_eq!(found.zone, name("parent.test"));
    assert_eq!(listed(&found, "ns1.parent.test").addresses, [v4(2)]);
    assert!(found.is_whole(), "{:?}", found.missing);
}

#[tokio::test]
async fn the_parent_of_a_top_level_zone_is_the_root_and_the_root_has_none() {
    let namespace = usual(parent()).await;
    let found = namespace.look("test").await.expect("a parent");
    assert_eq!(found.zone, Name::root());
    let server = listed(&found, "r.test");
    assert!(!server.delegated && server.at_apex);
    assert_eq!(server.addresses, [v4(1)]);
    assert!(found.is_whole(), "{:?}", found.missing);
    assert_eq!(namespace.look(".").await, Err(NoParent::Root));
}

/// Break: take a failure code for a name of the zone itself.
#[tokio::test]
async fn a_failure_code_on_the_way_down_gives_no_parent() {
    let mut above = test_zone();
    above.failing = vec![("parent.test", RecordType::NS)];
    let namespace = Namespace::serve(vec![
        (vec![v4(1)], Some(root())),
        (vec![v4(2)], Some(above)),
    ])
    .await;
    let unclear = NoParent::Unclear {
        zone: name("test"),
        name: name("parent.test"),
    };
    assert_eq!(namespace.look(CHILD).await, Err(unclear));
}

/// Break: count a send after it goes out, or not at all.
#[tokio::test]
async fn a_look_sends_no_more_than_its_budget() {
    let namespace = usual(parent()).await;
    let none = namespace.look_with(CHILD, &LookBudget::new(0)).await;
    assert_eq!(none, Err(NoParent::Spent));
    assert_eq!(namespace.heard.load(Ordering::SeqCst), 0);
    let whole = LookBudget::new(LOOK_SENDS);
    let found = namespace.look_with(CHILD, &whole).await.expect("a parent");
    assert!(found.is_whole());
    let sends = LOOK_SENDS - whole.left();
    // The last sends go out at once, so a send counted after it went would pass the budget.
    for short in [1, 2] {
        let namespace = usual(parent()).await;
        let few = LookBudget::new(sends - short);
        let found = namespace.look_with(CHILD, &few).await;
        assert!(namespace.heard.load(Ordering::SeqCst) <= sends - short);
        assert!(!found.is_ok_and(|found| found.is_whole()));
    }
}

/// Break: say of a budget that ended at the last label that the servers were unclear.
#[tokio::test]
async fn the_end_of_the_budget_is_never_an_unclear_parent() {
    let whole = usual(parent()).await;
    let budget = LookBudget::new(LOOK_SENDS);
    whole.look_with(CHILD, &budget).await.expect("a parent");
    for few in 0..LOOK_SENDS - budget.left() {
        let namespace = usual(parent()).await;
        let found = namespace.look_with(CHILD, &LookBudget::new(few)).await;
        assert!(!matches!(found, Err(NoParent::Unclear { .. })), "{few}");
    }
}

/// The only server of `test` has no glue, so the sends can end inside the lookup of its name.
/// Break: blame the servers for the end of the budget there.
#[tokio::test]
async fn the_end_of_the_budget_in_a_lookup_of_a_server_name_is_said() {
    let top = || {
        Server::default()
            .holds(".", vec![ns(".", "r.test")])
            .refers("test", &[("n.other", &[])])
            .refers("other", &[("g.other", &[v4(12)])])
    };
    let other = || {
        Server::default().holds(
            "other",
            vec![address("n.other", v4(2)), address("g.other", v4(12))],
        )
    };
    let serve = || async {
        Namespace::serve(vec![
            (vec![v4(1)], Some(top())),
            (vec![v4(12)], Some(other())),
            (vec![v4(2)], Some(test_zone())),
            (vec![v4(3), v4(4), v6(3)], Some(parent())),
        ])
        .await
    };
    // Two labels below `test`, so the walk down asks `test` itself before anything else did.
    const DEEP: &str = "x.child.parent.test";
    let budget = LookBudget::new(LOOK_SENDS);
    let whole = serve().await;
    whole.look_with(DEEP, &budget).await.expect("a parent");
    for few in 0..LOOK_SENDS - budget.left() {
        let namespace = serve().await;
        match namespace.look_with(DEEP, &LookBudget::new(few)).await {
            Ok(found) => {
                assert!(!found.is_whole(), "{few}");
                assert!(
                    found.missing.iter().all(|m| m.why != Unasked::Lookup),
                    "{few}: {:?}",
                    found.missing
                );
            }
            Err(error) => assert_eq!(error, NoParent::Spent, "{few}"),
        }
    }
}

/// Break: count no stream after a cut datagram.
#[tokio::test]
async fn a_stream_after_a_cut_reply_counts_in_the_budget() {
    let records = parent_records(&["ns1.parent.test", "ns2.parent.test"]);
    let parent = Server::default().holds("parent.test", records);
    let namespace = crowded(parent.clone(), 100).await;
    let budget = LookBudget::new(LOOK_SENDS);
    let found = namespace.look_with(CHILD, &budget).await.expect("a parent");
    assert!(!found.is_whole());
    assert!(namespace.streams.load(Ordering::SeqCst) > 0);
    let sends = LOOK_SENDS - budget.left();
    assert_eq!(sends, namespace.heard.load(Ordering::SeqCst));
    // One send left opens no stream.
    for few in 1..sends {
        let namespace = crowded(parent.clone(), 100).await;
        let budget = LookBudget::new(few);
        let _ = namespace.look_with(CHILD, &budget).await;
        assert!(namespace.heard.load(Ordering::SeqCst) <= few, "{few}");
    }
}

/// Break: list the holder of both zones by name only, and ask no other server of the zone above.
#[tokio::test]
async fn a_server_of_the_zone_above_that_holds_the_parent_too_is_listed_and_asked() {
    let root = Server::default()
        .holds(".", vec![ns(".", "r.test")])
        .refers("test", &[("ns.test", &[v4(2)]), ("nt.test", &[v4(7)])]);
    let mut records = test_records();
    records.extend([ns("test", "nt.test"), address("nt.test", v4(7))]);
    // It holds a copy of the parent too, and the parent does not name it.
    let holder = Server::default()
        .holds("test", records.clone())
        .holds("parent.test", parent_records(&["ns1.parent.test"]));
    let other = Server::default().holds("test", records).refers(
        "parent.test",
        &[("ns1.parent.test", &[v4(3)]), ("ns3.parent.test", &[v4(5)])],
    );
    let parent = Server::default().holds("parent.test", parent_records(&["ns1.parent.test"]));
    let namespace = Namespace::serve(vec![
        (vec![v4(1)], Some(root)),
        (vec![v4(2)], Some(holder)),
        (vec![v4(7)], Some(other)),
        (vec![v4(3), v4(5), v6(3)], Some(parent)),
    ])
    .await;
    for _ in 0..5 {
        let found = namespace.look(CHILD).await.expect("a parent");
        assert_eq!(found.zone, name("parent.test"));
        assert!(found.addresses().contains(&v4(2)), "{found:?}");
        assert!(listed(&found, "ns3.parent.test").delegated);
        assert!(!listed(&found, "ns.test").delegated);
    }
}

/// One server two labels up lags and does not know the zone below it. Break: take a denial of the
/// last label as proof while another address says something else.
#[tokio::test]
async fn a_server_that_lags_two_labels_up_never_gives_a_wrong_whole_list() {
    let lagging = Server::default().holds(".", vec![ns(".", "r.test")]);
    let mut namespace = Namespace::serve(vec![
        (vec![v4(1)], Some(root())),
        (vec![v4(8)], Some(lagging)),
        (vec![v4(2)], Some(test_zone())),
        (vec![v4(3), v4(4), v6(3)], Some(parent())),
    ])
    .await;
    namespace.walk = namespace.walk.clone().with_hints(vec![v4(1), v4(8)]);
    for _ in 0..20 {
        let looked = namespace.look(CHILD).await;
        if let Ok(found) = looked {
            assert!(
                !found.is_whole() || found.zone == name("parent.test"),
                "{found:?}"
            );
        }
    }
}

/// The lagging server alone answers what starts at `test`, so its denial comes first. Break: give
/// a whole list after it.
#[tokio::test]
async fn a_lagging_answer_that_comes_first_keeps_the_list_incomplete() {
    let lagging = Server::default().holds(".", vec![ns(".", "r.test")]);
    let mut current = root();
    current.failing = vec![("test", RecordType::NS)];
    let mut namespace = Namespace::serve(vec![
        (vec![v4(1)], Some(current)),
        (vec![v4(8)], Some(lagging)),
        (vec![v4(2)], Some(test_zone())),
        (vec![v4(3), v4(4), v6(3)], Some(parent())),
    ])
    .await;
    namespace.walk = namespace.walk.clone().with_hints(vec![v4(1), v4(8)]);
    for _ in 0..5 {
        let found = namespace.look(CHILD).await;
        // The address that says neither a referral nor a denial is named.
        let unclear = (String::new(), Some(v4(1)), Unasked::Unclear);
        assert!(
            found
                .as_ref()
                .is_ok_and(|found| lacking(found).contains(&unclear)),
            "{found:?}"
        );
        assert!(
            !found.as_ref().is_ok_and(ParentServers::is_whole),
            "{found:?}"
        );
    }
}

/// Break: take the first referral and no other.
#[tokio::test]
async fn servers_of_the_zone_above_that_differ_keep_the_list_incomplete() {
    let denying = Server::default();
    let root = Server::default()
        .holds(".", vec![ns(".", "r.test")])
        .refers("test", &[("ns.test", &[v4(2)]), ("nt.test", &[v4(7)])]);
    let mut records = test_records();
    records.extend([ns("test", "nt.test"), address("nt.test", v4(7))]);
    let first = Server::default()
        .holds("test", records.clone())
        .refers("parent.test", &[("ns1.parent.test", &[v4(3)])]);
    let behind = denying.holds("test", records);
    let namespace = Namespace::serve(vec![
        (vec![v4(1)], Some(root)),
        (vec![v4(2)], Some(first)),
        (vec![v4(7)], Some(behind)),
        (vec![v4(3), v4(4), v6(3)], Some(parent())),
    ])
    .await;
    for _ in 0..5 {
        let found = namespace.look(CHILD).await.expect("a parent");
        assert_eq!(found.zone, name("parent.test"));
        let lacks = ("nt.test".to_owned(), Some(v4(7)), Unasked::Differs);
        assert!(lacking(&found).contains(&lacks), "{found:?}");
    }
}

/// Break: record a silent hint nowhere.
#[tokio::test]
async fn a_silent_hint_keeps_the_list_of_the_root_incomplete() {
    let mut namespace = Namespace::serve(vec![
        (vec![v4(1)], Some(root())),
        (vec![v4(2)], Some(test_zone())),
        (vec![v4(8)], None),
    ])
    .await;
    namespace.walk = namespace.walk.clone().with_hints(vec![v4(1), v4(8)]);
    let found = namespace.look("test").await.expect("a parent");
    let lacks = (String::new(), Some(v4(8)), Unasked::NoReply);
    assert!(lacking(&found).contains(&lacks), "{found:?}");
}

/// Break: list a name with no address as covered.
#[tokio::test]
async fn a_name_with_no_address_lacks() {
    let servers = ["ns1.parent.test", "ns2.parent.test", "none.parent.test"];
    let parent = Server::default().holds("parent.test", parent_records(&servers));
    let namespace = usual(parent).await;
    let found = namespace.look(CHILD).await.expect("a parent");
    let lacks = ("none.parent.test".to_owned(), None, Unasked::NoAddress);
    assert_eq!(lacking(&found), [lacks]);
}

/// Break: leave the glue out where the address set of the zone differs from it.
#[tokio::test]
async fn the_glue_is_asked_too_where_it_differs() {
    let above = Server::default().holds("test", test_records()).refers(
        "parent.test",
        &[("ns1.parent.test", &[v4(3)]), ("ns2.parent.test", &[v4(6)])],
    );
    let mut refusing = parent();
    refusing.failing = vec![("parent.test", RecordType::NS)];
    let namespace = Namespace::serve(vec![
        (vec![v4(1)], Some(root())),
        (vec![v4(2)], Some(above)),
        (vec![v4(3), v4(4), v6(3)], Some(parent())),
        (vec![v4(6)], Some(refusing)),
    ])
    .await;
    let found = namespace.look(CHILD).await.expect("a parent");
    assert_eq!(listed(&found, "ns2.parent.test").addresses, [v4(4), v4(6)]);
    // Only the question for the apex set gets this answer there.
    let lacks = (
        "ns2.parent.test".to_owned(),
        Some(v4(6)),
        Unasked::NoApexSet,
    );
    assert_eq!(lacking(&found), [lacks]);
}

/// The servers of `hosts.test`, which hold the names of the parent servers, differ. Two looks can
/// ask two of them.
#[tokio::test]
async fn two_looks_can_ask_two_replicas_of_a_name() {
    let replica = |last: u8| {
        Server::default().holds(
            "hosts.test",
            vec![
                ns("hosts.test", "a.hosts.test"),
                ns("hosts.test", "b.hosts.test"),
                address("p.hosts.test", v4(last)),
                address("a.hosts.test", v4(10)),
                address("b.hosts.test", v4(11)),
            ],
        )
    };
    let above = Server::default()
        .holds("test", test_records())
        .refers("parent.test", &[("p.hosts.test", &[])])
        .refers(
            "hosts.test",
            &[("a.hosts.test", &[v4(10)]), ("b.hosts.test", &[v4(11)])],
        );
    let parent = Server::default().holds("parent.test", vec![ns("parent.test", "p.hosts.test")]);
    let namespace = Namespace::serve(vec![
        (vec![v4(1)], Some(root())),
        (vec![v4(2)], Some(above)),
        (vec![v4(10)], Some(replica(3))),
        (vec![v4(11)], Some(replica(5))),
        (vec![v4(3), v4(5)], Some(parent)),
    ])
    .await;
    let mut seen = BTreeSet::new();
    for _ in 0..40 {
        let found = namespace.look(CHILD).await.expect("a parent");
        seen.extend(found.addresses());
    }
    assert_eq!(seen, BTreeSet::from([v4(3), v4(5)]));
}

/// A reply with a failure code, a referral or denial that lacks its AA bit or its SOA, and a SOA of
/// another class prove nothing. Break: each of these checks.
#[test]
fn a_reply_proves_a_cut_a_denial_or_an_address_only_with_its_bits() {
    let question = Question {
        name: name("parent.test"),
        qtype: RecordType::NS,
        qclass: Class::IN,
    };
    let asked = Message::query(1, dns_proto::Opcode::QUERY, question);
    let zone = name("test");
    let apex = name("parent.test");
    let reply = |aa: bool, rcode: Rcode| {
        let mut reply = Message::response_to(&asked, 1232).into_owned();
        reply.flags = reply.flags.with_authoritative(aa);
        reply.set_rcode(rcode);
        reply
    };
    let kind = |message: &Message<'_>| match below(message, v4(2), &apex, &zone) {
        Below::Cut(cut) if cut.held_by.is_empty() => "referral",
        Below::Cut(_) => "held",
        Below::Same => "denial",
        Below::Unclear => "unclear",
    };
    let set = |aa, rcode, authority: bool| {
        let mut message = reply(aa, rcode);
        let held = vec![ns("parent.test", "ns1.parent.test")];
        match authority {
            true => message.authorities = held,
            false => message.answers = held,
        }
        message
    };
    assert_eq!(kind(&set(false, Rcode::NOERROR, true)), "referral");
    assert_eq!(kind(&set(true, Rcode::NOERROR, false)), "held");
    assert_eq!(kind(&set(false, Rcode::NOERROR, false)), "unclear");
    assert_eq!(kind(&set(true, Rcode::NOERROR, true)), "unclear");
    assert_eq!(kind(&set(false, Rcode::NXDOMAIN, true)), "unclear");
    assert_eq!(kind(&set(true, Rcode::NXDOMAIN, false)), "unclear");
    assert_eq!(kind(&set(true, Rcode::SERVFAIL, false)), "unclear");
    let denial = |aa, rcode, record: Record<'static>| {
        let mut message = reply(aa, rcode);
        message.authorities = vec![record];
        message
    };
    let chaos = {
        let mut record = soa("test");
        record.class = Class::CH;
        record
    };
    assert_eq!(kind(&denial(true, Rcode::NXDOMAIN, soa("test"))), "denial");
    assert_eq!(kind(&denial(false, Rcode::NOERROR, soa("test"))), "unclear");
    assert_eq!(
        kind(&denial(true, Rcode::NOERROR, soa("example"))),
        "unclear"
    );
    assert_eq!(kind(&denial(true, Rcode::NOERROR, chaos)), "unclear");

    assert!(apex_set(Ok(set(true, Rcode::NOERROR, false)), &apex).is_ok());
    assert!(apex_set(Ok(set(false, Rcode::NOERROR, false)), &apex).is_err());
    assert!(apex_set(Ok(set(true, Rcode::SERVFAIL, false)), &apex).is_err());

    let server = name("ns1.parent.test");
    let addresses = |rcode| {
        let mut message = reply(true, rcode);
        message.answers = vec![address("ns1.parent.test", v4(3))];
        addresses_in(&message, &server, RecordType::A, &zone)
    };
    assert_eq!(addresses(Rcode::NOERROR), Some(vec![v4(3)]));
    let mut repeated = reply(true, Rcode::NOERROR);
    repeated.answers = vec![address("ns1.parent.test", v4(3)); 9];
    repeated.answers.push(address("ns1.parent.test", v4(4)));
    let read = addresses_in(&repeated, &server, RecordType::A, &zone);
    assert_eq!(read, Some(vec![v4(3), v4(4)]));
    assert_eq!(addresses(Rcode::NXDOMAIN), None);
}

/// Break: stop after the glued addresses, and look up no other server name.
#[tokio::test]
async fn a_dead_glued_server_leaves_the_servers_with_no_glue() {
    let top = Server::default()
        .holds(".", vec![ns(".", "r.test")])
        .refers("test", &[("ns.test", &[v4(9)]), ("n.other", &[])])
        .refers("other", &[("g.other", &[v4(12)])]);
    let other = Server::default().holds(
        "other",
        vec![address("n.other", v4(2)), address("g.other", v4(12))],
    );
    let namespace = Namespace::serve(vec![
        (vec![v4(1)], Some(top)),
        (vec![v4(12)], Some(other)),
        (vec![v4(9)], None),
        (vec![v4(2)], Some(test_zone())),
        (vec![v4(3), v4(4), v6(3)], Some(parent())),
    ])
    .await;
    let found = namespace.look(CHILD).await.expect("a parent");
    assert_eq!(found.zone, name("parent.test"));
    // The name of the server with no glue is looked up, and so is each name after it.
    let failed = found.missing.iter().any(|m| m.why == Unasked::Lookup);
    assert!(!failed, "{:?}", found.missing);
    // The first question, and the two that each address of `test` gets.
    assert_eq!(namespace.each[2].load(Ordering::SeqCst), 9);
}

/// Break: take the end of the budget inside an exchange for a silent server.
#[tokio::test]
async fn a_budget_that_ends_inside_an_exchange_says_spent() {
    let namespace = crowded(parent(), 100).await;
    // Long, so a loaded host does not end an exchange before the reply that says to open a stream.
    let mut walk = namespace.walk.clone();
    walk.client = walk.client.clone().with_timeout(Duration::from_secs(10));
    let wire = Wire {
        walk,
        budget: LookBudget::new(1),
        deadline: tokio::time::Instant::now() + Duration::from_secs(20),
    };
    let server = name("ns2.parent.test");
    let reply = wire.ask(&server, RecordType::A, v4(3)).await;
    assert_eq!(reply.err(), Some(NoReply::Spent));
    assert_eq!(namespace.accepted.load(Ordering::SeqCst), 0);
}

/// The wire of a look that ends after `limit`, over the walk of `namespace`.
fn wire_of(namespace: &Namespace, limit: Duration) -> Wire {
    Wire {
        walk: namespace.walk.clone(),
        budget: LookBudget::new(LOOK_SENDS),
        deadline: tokio::time::Instant::now() + limit,
    }
}

/// Break: an address that was not tried in full lacks for what it said, not for the end of the look.
#[test]
fn an_address_that_was_not_tried_in_full_lacks_for_the_end_of_the_look() {
    for (failed, expected) in [
        (NoReply::NoRoute, Unasked::NoRoute),
        (NoReply::Spent, Unasked::Spent),
        (NoReply::Untried, Unasked::Spent),
        (NoReply::Closed, Unasked::NoReply),
        (NoReply::Useless, Unasked::NoApexSet),
        (NoReply::Silent, Unasked::NoReply),
    ] {
        assert_eq!(failed.lacks(Unasked::NoApexSet), expected, "{failed:?}");
        let apex = apex_set(Err(failed), &name("test"));
        assert_eq!(apex, Err(expected), "{failed:?}");
    }
}

/// Break: say that three full tries got nothing where a try was cut, or where something came back.
#[tokio::test]
async fn a_question_says_why_it_got_no_reply() {
    let namespace = Namespace::serve(vec![(vec![v4(1)], None)]).await;
    let zone = name("test");

    let wire = wire_of(&namespace, Duration::from_secs(20));
    let silent = wire.ask(&zone, RecordType::NS, v4(1)).await;
    assert_eq!(silent.unwrap_err(), NoReply::Silent);
    assert_eq!(namespace.heard.load(Ordering::SeqCst), TRIES);

    // The last try does not have its full time.
    let wire = wire_of(&namespace, Duration::from_millis(1250));
    let cut = wire.ask(&zone, RecordType::NS, v4(1)).await.unwrap_err();
    assert!(matches!(cut, NoReply::Untried | NoReply::Spent), "{cut:?}");

    let wire = wire_of(&namespace, Duration::from_secs(20));
    // A cut datagram, and no server for the stream that follows.
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("a port");
    let at = socket.local_addr().expect("an address");
    let server = tokio::spawn(async move {
        let mut buffer = vec![0u8; 4096];
        while let Ok((len, from)) = socket.recv_from(&mut buffer).await {
            let query = Message::parse(&buffer[..len]).expect("a question");
            let mut reply = Message::response_to(&query, 1232);
            reply.flags = reply.flags.with_truncated(true);
            let mut wire = Vec::new();
            reply.write(&mut wire).expect("a reply");
            let _ = socket.send_to(&wire, from).await;
        }
    });
    let useless = wire.ask_at(&zone, RecordType::NS, at).await;
    server.abort();
    assert_eq!(useless.unwrap_err(), NoReply::Useless);
}

/// The host of an address refuses each try, or it refuses some and the others had their full time.
/// Breaks: a refusal is a try that this host did not make. Only a refusal of each try counts. A refusal
/// counts where the budget ended before the last try. Each error of a socket counts as a refusal.
#[tokio::test]
async fn a_closed_port_is_apart_from_a_question_that_was_not_tried() {
    let namespace = Namespace::serve(vec![(vec![v4(1)], None)]).await;
    let zone = name("test");
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("a port");
    let at = socket.local_addr().expect("an address");

    // The first try is heard and gets nothing, and then the port is closed.
    let hears_one = tokio::spawn(async move {
        let mut buffer = vec![0u8; 4096];
        socket.recv_from(&mut buffer).await.expect("a question");
    });
    let wire = wire_of(&namespace, Duration::from_secs(20));
    let partly = wire.ask_at(&zone, RecordType::NS, at).await;
    hears_one.await.expect("an end");
    assert_eq!(partly.unwrap_err(), NoReply::Closed);

    let before = wire.budget.left();
    let closed = wire.ask_at(&zone, RecordType::NS, at).await;
    assert_eq!(closed.unwrap_err(), NoReply::Closed);
    assert_eq!(before - wire.budget.left(), TRIES);

    // Two tries are refused, and the budget has none for the third.
    let mut wire = wire_of(&namespace, Duration::from_secs(20));
    wire.budget = LookBudget::new(TRIES - 1);
    let cut = wire.ask_at(&zone, RecordType::NS, at).await;
    assert_eq!(cut.unwrap_err(), NoReply::Spent);

    // The system lets no socket of this kind send to the broadcast address.
    let wire = wire_of(&namespace, Duration::from_secs(20));
    let broadcast = SocketAddr::from(([255, 255, 255, 255], 53));
    let local = wire.ask_at(&zone, RecordType::NS, broadcast).await;
    assert_eq!(local.unwrap_err(), NoReply::Untried);
}

/// Break: read a server that sends something of no use as one that says nothing.
#[tokio::test]
async fn a_server_that_sends_no_message_is_not_silent() {
    let namespace = Namespace::serve(vec![(vec![v4(1)], None)]).await;
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("a port");
    let at = socket.local_addr().expect("an address");
    let server = tokio::spawn(async move {
        let mut buffer = vec![0u8; 4096];
        while let Ok((_, from)) = socket.recv_from(&mut buffer).await {
            let _ = socket.send_to(&[1, 2, 3], from).await;
        }
    });
    let wire = wire_of(&namespace, Duration::from_secs(20));
    let useless = wire.ask_at(&name("test"), RecordType::NS, at).await;
    server.abort();
    assert_eq!(useless.unwrap_err(), NoReply::Useless);
}
