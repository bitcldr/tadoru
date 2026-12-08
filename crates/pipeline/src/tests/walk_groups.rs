//! The walk from the root of work that nobody waits on, with `Three`: a prefetch and the fetch of
//! the root keys send no group, and a question that a client waits on asks a group. The walk sends
//! no hedge, so a walk at 1 asks one server.
//!
//! The root has three servers on loopback, which the routes of the walk reach. Each reply waits
//! until the three heard the question `members` times, so a group gets its reply only once each of
//! its queries went out. A server waits 10 s for a reply, as long as the deadline of the walk, so
//! a walk that sends fewer queries than the test wants cannot make up the count after a timeout.

use super::*;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};

/// The addresses of the three servers of the root.
const ROOTS: [Ipv4Addr; 3] = [
    Ipv4Addr::new(192, 0, 2, 1),
    Ipv4Addr::new(192, 0, 2, 2),
    Ipv4Addr::new(192, 0, 2, 3),
];

/// The questions the servers heard, by name and type, and how many a reply waits for.
struct Tally {
    heard: std::sync::Mutex<HashMap<(String, RecordType), usize>>,
    changed: tokio::sync::Notify,
    members: usize,
}

impl Tally {
    fn heard(&self, owner: &str, qtype: RecordType) -> usize {
        let heard = self.heard.lock().unwrap();
        heard.get(&(owner.to_owned(), qtype)).copied().unwrap_or(0)
    }

    /// Wait until the question was heard `members` times. Priming waits for nobody.
    async fn ready(&self, owner: &str, qtype: RecordType) {
        if qtype == RecordType::NS {
            return;
        }
        let _ = tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                let changed = self.changed.notified();
                if self.heard(owner, qtype) >= self.members {
                    return;
                }
                changed.await;
            }
        })
        .await;
    }
}

/// A server of the root: it primes with the three servers, answers the keys of `root` for
/// `. DNSKEY`, and an address for any other name, each with AA set.
async fn root_server(
    tally: &Arc<Tally>,
    root: &Arc<resolver::testing::Signed>,
) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let udp = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let socket = udp.local_addr().unwrap();
    let (tally, root) = (Arc::clone(tally), Arc::clone(root));
    let task = tokio::spawn(async move {
        let mut buffer = vec![0u8; 4096];
        while let Ok((len, from)) = udp.recv_from(&mut buffer).await {
            if crate::not_a_query(&buffer[..len]) {
                continue;
            }
            let Ok(query) = Message::parse(&buffer[..len]) else {
                continue;
            };
            let question = query.questions[0].clone().into_owned();
            // The walk writes each name in a random case.
            let owner = question.name.to_string().to_ascii_lowercase();
            *tally
                .heard
                .lock()
                .unwrap()
                .entry((owner.clone(), question.qtype))
                .or_default() += 1;
            tally.changed.notify_waiters();
            let mut reply = Message::response_to(&query, 1232).into_owned();
            reply.flags = reply.flags.with_authoritative(true);
            let ttl = Ttl::new(300).unwrap();
            match (question.name.is_root(), question.qtype) {
                (true, RecordType::NS) => {
                    let mut set = Vec::new();
                    for (at, address) in ROOTS.iter().enumerate() {
                        let server =
                            Name::from_text(&format!("{}.root-servers.net", ["a", "b", "c"][at]))
                                .unwrap();
                        set.push(Record::new(
                            Name::root(),
                            Class::IN,
                            ttl,
                            RData::Ns(server.clone()),
                        ));
                        reply.additionals.push(Record::new(
                            server,
                            Class::IN,
                            ttl,
                            RData::A(*address),
                        ));
                    }
                    // Signed, so a walk that validates takes the priming.
                    reply.answers = root.sign(set);
                }
                (true, RecordType::DNSKEY) => reply.answers = root.key_set(),
                _ => reply.answers.push(Record::new(
                    question.name.clone(),
                    Class::IN,
                    ttl,
                    RData::A(Ipv4Addr::new(203, 0, 113, 7)),
                )),
            }
            let (udp, tally) = (Arc::clone(&udp), Arc::clone(&tally));
            tokio::spawn(async move {
                tally.ready(&owner, question.qtype).await;
                let mut out = Vec::new();
                reply.write(&mut out).unwrap();
                let _ = udp.send_to(&out, from).await;
            });
        }
    });
    (socket, task)
}

/// A service that recurses from the three servers of the root, with `Three` and no hedge, and
/// validates with the keys of `root` as its anchor where `validates` says so. A reply waits for
/// `members` queries of its question.
async fn recursing(
    members: usize,
    validates: bool,
) -> (DnsService, Arc<Tally>, Vec<tokio::task::JoinHandle<()>>) {
    let tally = Arc::new(Tally {
        heard: std::sync::Mutex::default(),
        changed: tokio::sync::Notify::new(),
        members,
    });
    let root = Arc::new(resolver::testing::Signed::around_now("."));
    let mut walk = resolver::Iteration::new(
        resolver::UpstreamClient::new().with_timeout(Duration::from_secs(10)),
        Arc::new(resolver::Delegations::default()),
        resolver::Limits::default(),
    )
    .with_hints(ROOTS.iter().map(|address| IpAddr::V4(*address)).collect())
    .with_parallel(resolver::Parallel::Three)
    .with_hedge(false);
    let mut tasks = Vec::new();
    for address in ROOTS {
        let (socket, task) = root_server(&tally, &root).await;
        walk = walk.with_route(IpAddr::V4(address), socket);
        tasks.push(task);
    }
    let service = DnsService::new().built_with(Settings {
        walk: Some(WalkBase::Root(walk)),
        dnssec: validates.then(|| validating(root.anchor())),
        ..settings()
    });
    (service, tally, tasks)
}

/// The fetch of the root keys is work of the server: with `Three`, a fetch of a primed walk asks
/// `. DNSKEY` of one server of the root. Control: a question for the keys that a client waits on asks the three at
/// once. Break: an offer of the default in `ask_with_dnssec` (the fetch asks three).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_fetch_of_the_root_keys_asks_one_server() {
    let (service, tally, _tasks) = recursing(1, true).await;
    // The first fetch primes the walk, and the check of the priming asks for the keys too. The
    // second fetch is the walk of the fetch alone.
    let fetch = || tokio::time::timeout(Duration::from_secs(20), service.root_keys());
    let first = fetch().await.expect("the fetch ends within 20 s");
    assert!(matches!(first, RootKeys::Fetched(_)), "{first:?}");
    let primed = tally.heard(".", RecordType::DNSKEY);
    let second = fetch().await.expect("the fetch ends within 20 s");
    assert!(matches!(second, RootKeys::Fetched(_)), "{second:?}");
    assert_eq!(tally.heard(".", RecordType::DNSKEY), primed + 1);

    let (service, tally, _tasks) = recursing(3, false).await;
    let policy = service.inner.policy.load_full();
    let walk = policy.forwarder.clone().expect("a route");
    let request = Request {
        dnssec_ok: true,
        checking_disabled: true,
        ..Request::new(Question {
            name: Name::root(),
            qtype: RecordType::DNSKEY,
            qclass: Class::IN,
        })
    };
    let client = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 9));
    let answer = tokio::time::timeout(
        Duration::from_secs(20),
        service.fetch(
            &walk,
            &request,
            false,
            policy,
            Trigger::Query { client },
            None,
            &crate::stop::Clock::new(),
        ),
    )
    .await
    .expect("the question ends within 20 s");
    assert!(!answer.failed, "the walk answered");
    assert_eq!(tally.heard(".", RecordType::DNSKEY), 3);
}

/// A prefetch, and the work of the server, of the walk from the root ask one server of the root
/// for their question, and a question that a client waits on asks the three at once. Break: pass
/// `true` for `waited` in `fetch` (the prefetch asks three, and its reply never comes).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_prefetch_of_the_walk_asks_one_server() {
    let client = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 9));
    for (trigger, members) in [
        (Trigger::Prefetch { client }, 1),
        (Trigger::Background, 1),
        (Trigger::Query { client }, 3),
    ] {
        let (service, tally, _tasks) = recursing(members, false).await;
        let policy = service.inner.policy.load_full();
        let walk = policy.forwarder.clone().expect("a route");
        let request = Request::new(Question {
            name: Name::from_text("www.example").unwrap(),
            qtype: RecordType::A,
            qclass: Class::IN,
        });
        let answer = tokio::time::timeout(
            Duration::from_secs(20),
            service.fetch(
                &walk,
                &request,
                false,
                policy,
                trigger,
                None,
                &crate::stop::Clock::new(),
            ),
        )
        .await
        .expect("the question ends within 20 s");
        assert!(!answer.failed, "{trigger:?}");
        assert_eq!(
            tally.heard("www.example.", RecordType::A),
            members,
            "{trigger:?}"
        );
    }
}
