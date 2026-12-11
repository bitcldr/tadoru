use super::*;
use std::sync::atomic::{AtomicUsize, Ordering};

/// The documentation address the fake root is named by. The walk never asks loopback, so
/// the test routes this address to the socket the root listens on.
const ROOT: std::net::Ipv4Addr = std::net::Ipv4Addr::new(192, 0, 2, 1);

fn name(text: &str) -> Name<'static> {
    Name::from_text(text).expect("a name this test wrote")
}

/// A root on loopback that holds every name: it primes with one server at [`ROOT`], answers
/// an address for any A question, denies anything under `gone.test`, and fails anything
/// under `broken.test`. It counts the questions that are not the priming one. Every reply
/// to a query with an OPT record carries code 6, which no client may receive.
pub(super) async fn fake_root() -> (SocketAddr, Arc<AtomicUsize>) {
    let (root, asked, _) = coding_root().await;
    (root, asked)
}

/// [`fake_root`], with a count of the replies that carried its code.
pub(super) async fn coding_root() -> (SocketAddr, Arc<AtomicUsize>, Arc<AtomicUsize>) {
    let socket = tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
    let local = socket.local_addr().unwrap();
    let asked = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&asked);
    let coded = Arc::new(AtomicUsize::new(0));
    let coding = Arc::clone(&coded);
    tokio::spawn(async move {
        let mut buffer = vec![0u8; 4096];
        while let Ok((len, from)) = socket.recv_from(&mut buffer).await {
            if crate::not_a_query(&buffer[..len]) {
                continue;
            }
            let Ok(query) = Message::parse(&buffer[..len]) else {
                continue;
            };
            let question = query.questions[0].clone().into_owned();
            let mut reply = Message::response_to(&query, 1232).into_owned();
            reply.flags = reply.flags.with_authoritative(true);
            let ttl = Ttl::new(300).unwrap();
            if question.name.is_root() && question.qtype == RecordType::NS {
                reply.answers.push(Record::new(
                    Name::root(),
                    Class::IN,
                    ttl,
                    RData::Ns(name("a.root-servers.net")),
                ));
                reply.additionals.push(Record::new(
                    name("a.root-servers.net"),
                    Class::IN,
                    ttl,
                    RData::A(ROOT),
                ));
            } else {
                counted.fetch_add(1, Ordering::SeqCst);
                if question.name.is_subdomain_of(&name("gone.test")) {
                    reply.set_rcode(Rcode::NXDOMAIN);
                    reply.authorities.push(Record::new(
                        Name::root(),
                        Class::IN,
                        ttl,
                        RData::Soa(dns_proto::Soa {
                            mname: name("a.root-servers.net"),
                            rname: name("nstld.example"),
                            serial: dns_proto::Serial::new(1),
                            refresh: 1800,
                            retry: 900,
                            expire: 604_800,
                            minimum: 300,
                        }),
                    ));
                } else if question.name.is_subdomain_of(&name("broken.test")) {
                    reply.set_rcode(Rcode::SERVFAIL);
                } else {
                    reply.answers.push(Record::new(
                        question.name.clone(),
                        Class::IN,
                        ttl,
                        RData::A(std::net::Ipv4Addr::new(203, 0, 113, 7)),
                    ));
                }
            }
            // A code of the root's own, which no client of the walk may receive.
            if let Some(edns) = reply.edns.take() {
                coding.fetch_add(1, Ordering::SeqCst);
                reply.edns = Some(edns.with_extended_errors(&[
                    ExtendedError::new(InfoCode::DNSSEC_BOGUS).with_text("from the root"),
                ]));
            }
            let mut out = Vec::new();
            reply.write(&mut out).unwrap();
            let _ = socket.send_to(&out, from).await;
        }
    });
    (local, asked, coded)
}

/// A service in the recursive mode, whose walk primes from the fake root.
pub(super) fn recursing(root: SocketAddr) -> DnsService {
    recursing_within(root, resolver::Limits::default())
}

/// The same, with the walk held to `limits`.
fn recursing_within(root: SocketAddr, limits: resolver::Limits) -> DnsService {
    let walk = resolver::Iteration::new(
        resolver::UpstreamClient::new().with_timeout(Duration::from_millis(300)),
        Arc::new(resolver::Delegations::default()),
        limits,
    )
    .with_hints(vec![std::net::IpAddr::V4(ROOT)])
    .with_route(std::net::IpAddr::V4(ROOT), root);
    let service = DnsService::new();
    service.reload(
        Revision::new(1),
        Settings {
            walk: Some(WalkBase::Root(walk)),
            ..settings()
        },
    );
    service
}

/// A lookup of the server in the recursive mode, whose walk meets a root that primes and
/// then stays silent, answers SERVFAIL with `timed_out` once the walk runs out of its
/// deadline. Break: leave `timed_out` false for
/// `IterationError::DeadlineSpent` in the failure of a walk.
#[tokio::test]
async fn a_walk_that_runs_out_of_time_says_so() {
    let root = primed_but_silent_root().await;
    let walk = resolver::Iteration::new(
        resolver::UpstreamClient::new().with_timeout(Duration::from_secs(10)),
        Arc::new(resolver::Delegations::default()),
        resolver::Limits::default(),
    )
    .with_hints(vec![std::net::IpAddr::V4(ROOT)])
    .with_route(std::net::IpAddr::V4(ROOT), root);
    let resolution = resolver::Resolution::new(
        resolver::UpstreamClient::new(),
        resolver::RetryPolicy {
            deadline: Duration::from_millis(400),
            max_retries: 0,
            backoff: Duration::from_millis(1),
        },
    );
    let service = DnsService::new();
    service.reload(
        Revision::new(1),
        Settings {
            walk: Some(WalkBase::Root(walk)),
            forwarding: Forwarding {
                resolution,
                ..settings().forwarding
            },
            deadline: Duration::from_secs(10),
            ..settings()
        },
    );
    let looked = tokio::time::timeout(
        Duration::from_secs(5),
        service.flatten_lookup(&name("www.example.test"), RecordType::A),
    )
    .await
    .expect("the walk ends by its deadline");
    assert!(
        matches!(
            looked,
            Lookup::Answered {
                rcode: Rcode::SERVFAIL,
                timed_out: true,
                ..
            }
        ),
        "{looked:?}"
    );
}

/// A root on loopback that primes with one server at [`ROOT`] and stays silent to every
/// other question.
async fn primed_but_silent_root() -> SocketAddr {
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
            let question = &query.questions[0];
            if !(question.name.is_root() && question.qtype == RecordType::NS) {
                continue;
            }
            let mut reply = Message::response_to(&query, 1232).into_owned();
            reply.flags = reply.flags.with_authoritative(true);
            let ttl = Ttl::new(300).unwrap();
            reply.answers.push(Record::new(
                Name::root(),
                Class::IN,
                ttl,
                RData::Ns(name("a.root-servers.net")),
            ));
            reply.additionals.push(Record::new(
                name("a.root-servers.net"),
                Class::IN,
                ttl,
                RData::A(ROOT),
            ));
            let mut out = Vec::new();
            reply.write(&mut out).unwrap();
            let _ = socket.send_to(&out, from).await;
        }
    });
    local
}

/// A chain question that the walk asks for a chase, cut by the deadline of the chase,
/// keeps the step of its attempt: the walk takes that deadline as its own and ends with
/// a timeout, inside the grace of the cut from outside. The answer is no reply because
/// nothing answered in time, `Unjudged::Late`, at the deadline and not later.
/// Break: make the grace zero and the deadline of the walk its own, and the cut from
/// outside drops the walk with its steps.
#[tokio::test]
async fn a_chain_question_cut_at_the_deadline_keeps_its_timeout() {
    let service = recursing(primed_but_silent_root().await);
    let policy = service.inner.policy.load_full();
    let forwarder = policy.forwarder.clone().expect("the route of the walk");
    let question = Question {
        name: name("example"),
        qtype: RecordType::DS,
        qclass: Class::IN,
    };
    let mut path = resolver::Path::new();
    let started = tokio::time::Instant::now();
    let until = started + Duration::from_millis(150);
    let asked = forwarder
        .ask_unjudged(&question, until, &resolver::Offer::default(), &mut path)
        .await;
    assert!(matches!(asked, Err(Unjudged::Late)), "{asked:?}");
    assert!(started.elapsed() < Duration::from_millis(600));
    let timed_out = path
        .steps()
        .iter()
        .filter(|step| step.outcome == resolver::path::Outcome::Timeout)
        .count();
    assert_eq!(timed_out, 1, "{:?}", path.steps());
}

/// A chain question that the walk asks for a chase before any root is primed, whose one
/// hint stays silent, ends at the deadline of the walk, 300 ms, long before `until`, while
/// the walk primes. That is no reply because nothing answered in time, `Unjudged::Late`,
/// and a lookup of the server over the same walk says
/// `timed_out`. Break: read `IterationError::DeadlineSpent` alone as a timeout of a walk
/// in `walk_timed_out`.
#[tokio::test]
async fn a_walk_that_runs_out_of_time_while_it_primes_says_so() {
    let silent = tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
    let hint = silent.local_addr().unwrap();
    let unprimed = || {
        let walk = resolver::Iteration::new(
            resolver::UpstreamClient::new().with_timeout(Duration::from_secs(10)),
            Arc::new(resolver::Delegations::default()),
            resolver::Limits::default(),
        )
        .with_hints(vec![std::net::IpAddr::V4(ROOT)])
        .with_route(std::net::IpAddr::V4(ROOT), hint);
        let resolution = resolver::Resolution::new(
            resolver::UpstreamClient::new(),
            resolver::RetryPolicy {
                deadline: Duration::from_millis(300),
                max_retries: 0,
                backoff: Duration::from_millis(1),
            },
        );
        DnsService::new().built_with(Settings {
            walk: Some(WalkBase::Root(walk)),
            forwarding: Forwarding {
                resolution,
                ..settings().forwarding
            },
            deadline: Duration::from_secs(10),
            ..settings()
        })
    };
    let service = unprimed();
    let forwarder = service
        .inner
        .policy
        .load_full()
        .forwarder
        .clone()
        .expect("the route of the walk");
    let question = Question {
        name: name("example"),
        qtype: RecordType::DS,
        qclass: Class::IN,
    };
    let started = tokio::time::Instant::now();
    let asked = forwarder
        .ask_unjudged(
            &question,
            started + Duration::from_secs(5),
            &resolver::Offer::default(),
            &mut resolver::Path::new(),
        )
        .await;
    assert!(matches!(asked, Err(Unjudged::Late)), "{asked:?}");
    assert!(started.elapsed() < Duration::from_secs(2));

    let looked = tokio::time::timeout(
        Duration::from_secs(5),
        unprimed().flatten_lookup(&name("www.example.test"), RecordType::A),
    )
    .await
    .expect("the walk ends by its deadline");
    assert!(
        matches!(
            looked,
            Lookup::Answered {
                rcode: Rcode::SERVFAIL,
                timed_out: true,
                ..
            }
        ),
        "{looked:?}"
    );
    drop(silent);
}

/// A recursed answer carries its path only where the query log will store it: with the
/// log on and `store_names` on. With the log off, or with names off, the path is off and
/// the answer has none. Break: build the path whatever the settings say.
#[tokio::test]
async fn a_recursed_answer_has_a_path_only_where_the_log_stores_it() {
    let (root, _) = fake_root().await;
    let www = query("www.example");
    let service = recursing(root);
    assert!(answer_logged(&service, &www, true).await.path.is_some());
    let service = recursing(root);
    assert!(answer_logged(&service, &www, false).await.path.is_none());
    let service = recursing(root);
    service.reload(
        Revision::new(2),
        Settings {
            privacy: query_log::Privacy {
                store_names: false,
                ..query_log::Privacy::STORE_ALL
            },
            ..settings_of(&service)
        },
    );
    assert!(answer_logged(&service, &www, true).await.path.is_none());
}

/// A zone server on loopback that answers an address for every question, as the server
/// that `referring_root` names for `example.test`. A `silent` one never answers.
async fn zone_server(silent: bool) -> SocketAddr {
    let socket = tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
    let local = socket.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buffer = vec![0u8; 4096];
        while let Ok((len, from)) = socket.recv_from(&mut buffer).await {
            if crate::not_a_query(&buffer[..len]) {
                continue;
            }
            if silent {
                continue;
            }
            let Ok(query) = Message::parse(&buffer[..len]) else {
                continue;
            };
            let mut reply = Message::response_to(&query, 1232).into_owned();
            reply.flags = reply.flags.with_authoritative(true);
            reply.answers.push(Record::new(
                query.questions[0].name.clone().into_owned(),
                Class::IN,
                Ttl::new(300).unwrap(),
                RData::A(std::net::Ipv4Addr::new(203, 0, 113, 9)),
            ));
            let mut out = Vec::new();
            reply.write(&mut out).unwrap();
            let _ = socket.send_to(&out, from).await;
        }
    });
    local
}

/// A service whose walk goes from `root`, which refers every name to `example.test`, to
/// the server of that zone at `zone`.
fn referred_to(root: SocketAddr, zone: SocketAddr) -> DnsService {
    let walk = resolver::Iteration::new(
        resolver::UpstreamClient::new().with_timeout(Duration::from_millis(300)),
        Arc::new(resolver::Delegations::default()),
        resolver::Limits::default(),
    )
    .with_hints(vec![std::net::IpAddr::V4(ROOT)])
    .with_route(std::net::IpAddr::V4(ROOT), root)
    .with_route(std::net::Ipv4Addr::new(192, 0, 2, 53).into(), zone);
    DnsService::new().built_with(Settings {
        walk: Some(WalkBase::Root(walk)),
        ..settings()
    })
}

/// The row of a recursed answer names the server whose reply ended the walk, and not the
/// root that referred the walk to it. With `store_names` off the row has none. Break: leave
/// the upstream of the walk empty, and the first row has none. Break: take the first step
/// that replied, and it names the root.
#[tokio::test]
async fn a_recursed_row_names_the_server_that_ended_the_walk() {
    let root = referring_root().await;
    let zone = zone_server(false).await;
    let dir = tempfile::tempdir().unwrap();
    let telemetry = query_log(dir.path());
    let service = referred_to(root, zone).with_query_log(telemetry.log.clone());
    let message = answer_from(&service, &query("www.example.test")).await;
    assert_eq!(message.rcode(), Rcode::NOERROR);
    let rows = wait_for_rows(&telemetry.store, 1);
    assert_eq!(rows[0].source, Source::Recursed);
    assert_eq!(rows[0].upstream, Some(zone.to_string()));

    service.reload(
        Revision::new(2),
        Settings {
            privacy: query_log::Privacy {
                store_names: false,
                ..query_log::Privacy::STORE_ALL
            },
            ..settings_of(&service)
        },
    );
    answer_from(&service, &query("mail.example.test")).await;
    let rows = wait_for_rows(&telemetry.store, 2);
    let names_off = rows
        .iter()
        .find(|row| row.name.is_none())
        .expect("the row with names off");
    assert_eq!(names_off.upstream, None);
}

/// An alias of a zone of this server into a walk that fails names no upstream: the root
/// refers the walk to `example.net`, whose server stays silent, and the SERVFAIL is this
/// server's. Break: read the upstream of the chain from the joined path, and it names the
/// root.
#[tokio::test]
async fn a_zone_alias_into_a_walk_that_fails_names_no_upstream() {
    let root = referring_root_to("example.net").await;
    let zone = zone_server(true).await;
    let home = zone::Zone::read(
        zone::ZoneId::new("home-lan").unwrap(),
        name("home.lan"),
        "$TTL 300\n\
         @     IN SOA ns.home.lan. admin.home.lan. ( 1 3600 600 604800 300 )\n\
         @     IN NS  ns.home.lan.\n\
         ns    IN A   192.168.1.1\n\
         alias IN CNAME www.example.net.\n",
    )
    .unwrap();
    let zones = Arc::new(zone::Zones::new(vec![home], zone::Served::Upstream).unwrap());
    let service = referred_to(root, zone);
    service.reload(
        Revision::new(2),
        Settings {
            zones,
            ..settings_of(&service)
        },
    );
    let answer = answer_logged(&service, &query("alias.home.lan"), true).await;
    assert_eq!(answer.rcode, Rcode::SERVFAIL);
    assert_eq!(answer.source, Source::Local);
    let path = answer.path.as_deref().expect("the path of the walk");
    assert!(
        path.steps().iter().any(
            |step| socket_of(step) == root && step.outcome == resolver::path::Outcome::Referral
        ),
        "{:?}",
        path.steps()
    );
    assert_eq!(answer.upstream, None);
}

/// A walk that no server ended names no upstream, though the root replied to it with a
/// referral: the server of `example.test` stays silent, the walk fails, and the SERVFAIL is
/// this server's. The path still holds the referral and the timeouts. Break: take the
/// upstream whatever the source of the answer, and it names the root.
#[tokio::test]
async fn a_walk_that_no_server_ended_names_no_upstream() {
    let root = referring_root().await;
    let zone = zone_server(true).await;
    let answer = answer_logged(&referred_to(root, zone), &query("www.example.test"), true).await;
    assert_eq!(answer.rcode, Rcode::SERVFAIL);
    assert_eq!(answer.source, Source::Local);
    let path = answer.path.as_deref().expect("the path of the walk");
    assert!(
        path.steps().iter().any(
            |step| socket_of(step) == root && step.outcome == resolver::path::Outcome::Referral
        ),
        "{:?}",
        path.steps()
    );
    assert!(
        path.steps().iter().any(|step| socket_of(step) == zone
            && step.outcome == resolver::path::Outcome::Timeout),
        "{:?}",
        path.steps()
    );
    assert_eq!(answer.upstream, None);
}

fn query(text: &str) -> Vec<u8> {
    let mut wire = Vec::new();
    name(text).write(&mut wire);
    query_for(&wire, RecordType::A)
}

/// The recursive mode walks to the answer, says it offers recursion, and records where
/// the answer came from.
#[tokio::test]
async fn the_recursive_mode_walks_to_the_answer() {
    let (root, _) = fake_root().await;
    let service = recursing(root);

    let reply = answer_as(&service, &query("www.example.test"), "192.0.2.10").await;

    assert_eq!(reply.rcode(), Rcode::NOERROR);
    assert_eq!(
        reply.answers[0].rdata,
        RData::A(std::net::Ipv4Addr::new(203, 0, 113, 7))
    );
    assert!(
        reply.flags.recursion_available(),
        "RA says the server resolves"
    );
    assert!(
        !reply.flags.authoritative(),
        "this server does not hold the zone"
    );
}

/// A walked answer carries the time its reply arrived, and its records keep the time to
/// live the root gave, because no whole second passed. Found by review.
#[tokio::test]
async fn a_walked_answer_carries_the_time_it_arrived() {
    let (root, _) = fake_root().await;
    let service = recursing(root);
    let policy = service.inner.policy.load_full();
    let forwarder = policy
        .forwarder
        .clone()
        .expect("the recursive mode forwards");
    let request = Request::new(Question {
        name: name("www.example.test"),
        qtype: RecordType::A,
        qclass: Class::IN,
    });

    let before = Instant::now();
    let answer = forwarder.forward(&request, &policy, None, None, true).await;
    let ended = Instant::now();

    assert!(
        answer
            .arrived
            .is_some_and(|arrived| arrived >= before && arrived <= ended),
        "the walk gave the time of its reply"
    );
    assert_eq!(answer.records.len(), 1);
    if ended.duration_since(before) < Duration::from_secs(1) {
        assert_eq!(answer.records[0].ttl, Ttl::new(300).unwrap());
    }
}

/// A root that answers nothing and counts every query it receives, the priming query
/// included. For the tests that assert nothing leaves this server at all.
async fn counting_root() -> (SocketAddr, Arc<AtomicUsize>) {
    let socket = tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
    let local = socket.local_addr().unwrap();
    let received = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&received);
    tokio::spawn(async move {
        let mut buffer = vec![0u8; 4096];
        while let Ok((len, _)) = socket.recv_from(&mut buffer).await {
            if crate::not_a_query(&buffer[..len]) {
                continue;
            }
            counted.fetch_add(1, Ordering::SeqCst);
        }
    });
    (local, received)
}

/// The one client these tests let recurse.
const INSIDE: &str = "192.0.2.10";
/// A client outside the list.
const OUTSIDE: &str = "198.51.100.9";

/// A service in the recursive mode whose list holds [`INSIDE`] alone, or nobody where
/// `open` is false, with the test zone beside it.
fn listed(root: SocketAddr, open: bool) -> DnsService {
    let service = recursing(root);
    let running = settings_of(&service);
    let allowed = match open {
        true => vec![dns_proto::IpNet::parse("192.0.2.10/32").expect("a range")],
        false => Vec::new(),
    };
    service.reload(
        Revision::new(2),
        Settings {
            recursion: allowing(allowed),
            zones: zoned(),
            ..running
        },
    );
    service
}

/// A client outside `allow_recursion` and inside `encrypted_allow_recursion` is refused
/// over TCP and resolved over TLS. The list follows the transport the query arrived on,
/// and the plain list stays closed when the encrypted one opens.
#[tokio::test]
async fn the_encrypted_list_decides_a_query_over_tls() {
    let (root, _) = fake_root().await;
    let service = recursing(root);
    let running = settings_of(&service);
    service.reload(
        Revision::new(2),
        Settings {
            recursion: allowing(Vec::new()),
            encrypted_recursion: allowing(vec![
                dns_proto::IpNet::parse("192.0.2.10/32").expect("a range"),
            ]),
            ..running
        },
    );
    let over = |transport| {
        let service = service.clone();
        async move {
            let mut out = Vec::new();
            let ctx = context(transport).with_client(crate::tests::peer(SocketAddr::new(
                INSIDE.parse().expect("an address"),
                53535,
            )));
            service
                .handle(&query("www.example.com"), ctx, &mut out)
                .await;
            Message::parse(&out).expect("a response").into_owned()
        }
    };

    let plain = over(Transport::Tcp).await;
    let encrypted = over(Transport::Tls).await;

    assert_eq!(plain.rcode(), Rcode::REFUSED, "TCP read the encrypted list");
    assert_eq!(encrypted.rcode(), Rcode::NOERROR, "TLS read the plain list");
    assert_eq!(
        encrypted.answers[0].rdata,
        RData::A(std::net::Ipv4Addr::new(203, 0, 113, 7))
    );
    assert!(encrypted.flags.recursion_available(), "RA follows the list");
}

/// The same question with RD clear, which asks this server not to recurse.
fn without_rd(mut query: Vec<u8>) -> Vec<u8> {
    query[2] &= !0x01;
    query
}

/// The recursive mode is behind the same list as the forwarding one, at the same place:
/// a client outside it is refused with RA clear, and nothing leaves this server, not even
/// the priming query.
#[tokio::test]
async fn a_client_outside_the_list_sends_no_query_anywhere() {
    let (root, received) = counting_root().await;
    let service = listed(root, true);

    let reply = answer_as(&service, &query("www.example.com"), OUTSIDE).await;

    assert_eq!(reply.rcode(), Rcode::REFUSED);
    assert!(
        !reply.flags.recursion_available(),
        "RA is clear in a refusal"
    );
    assert_eq!(received.load(Ordering::SeqCst), 0, "the walk never started");
}

/// A stranger's query with RD clear is refused with no cached answer in it, so it cannot
/// learn what this network visits. The list is read before the cache, which this test
/// does not see. It sees that the warm answer does not reach the stranger.
#[tokio::test]
async fn a_query_with_rd_clear_from_outside_is_refused() {
    let (root, _) = fake_root().await;
    let service = listed(root, true);
    let warm = answer_as(&service, &query("www.example.com"), INSIDE).await;
    assert_eq!(warm.rcode(), Rcode::NOERROR);

    let reply = answer_as(&service, &without_rd(query("www.example.com")), OUTSIDE).await;

    assert_eq!(reply.rcode(), Rcode::REFUSED);
    assert!(reply.answers.is_empty(), "the cache was not read");
}

/// A client inside the list with RD clear is answered from the cache, and the root hears
/// nothing more. The same client asking about a cold name is refused, and no referral is
/// built out of the store of zone cuts.
#[tokio::test]
async fn a_client_inside_the_list_with_rd_clear_reads_the_cache_alone() {
    let (root, asked) = fake_root().await;
    let service = listed(root, true);
    answer_as(&service, &query("www.example.com"), INSIDE).await;
    let before = asked.load(Ordering::SeqCst);

    let warm = answer_as(&service, &without_rd(query("www.example.com")), INSIDE).await;
    let cold = answer_as(&service, &without_rd(query("cold.example.com")), INSIDE).await;

    assert_eq!(warm.rcode(), Rcode::NOERROR);
    assert_eq!(
        warm.answers[0].rdata,
        RData::A(std::net::Ipv4Addr::new(203, 0, 113, 7))
    );
    assert_eq!(cold.rcode(), Rcode::REFUSED);
    assert!(cold.authorities.is_empty(), "no referral from the store");
    assert_eq!(
        asked.load(Ordering::SeqCst),
        before,
        "nothing left the server"
    );
}

/// A local alias that leaves its zone is answered with RD clear, and its target is not
/// chased: the walk does not start.
#[tokio::test]
async fn a_local_alias_that_leaves_the_zone_sends_nothing_with_rd_clear() {
    let (root, received) = counting_root().await;
    let service = listed(root, true);

    let reply = answer_as(&service, &without_rd(query("away.example.test")), INSIDE).await;

    assert_eq!(reply.rcode(), Rcode::NOERROR);
    assert_eq!(reply.answers.len(), 1, "the alias alone");
    assert_eq!(reply.answers[0].record_type(), RecordType::CNAME);
    assert_eq!(received.load(Ordering::SeqCst), 0);
}

/// A local zone answers a client outside the list, and an empty list refuses everybody
/// while it still answers the zone. Recursion changed neither rule.
#[tokio::test]
async fn a_local_zone_answers_whatever_the_list_says() {
    let (root, received) = counting_root().await;
    let listed_service = listed(root, true);
    let closed = listed(root, false);

    let outside = answer_as(&listed_service, &query("nas.example.test"), OUTSIDE).await;
    let zone = answer_as(&closed, &query("nas.example.test"), INSIDE).await;
    let refused = answer_as(&closed, &query("www.example.com"), INSIDE).await;

    assert_eq!(outside.rcode(), Rcode::NOERROR);
    assert_eq!(zone.rcode(), Rcode::NOERROR);
    assert_eq!(refused.rcode(), Rcode::REFUSED);
    assert_eq!(received.load(Ordering::SeqCst), 0);
}

/// A walk that spends its budget holds the client's prefix off that name for a second:
/// the second query gets SERVFAIL and the root hears nothing. Another prefix still walks.
/// A budget of one query is the priming alone, so each walk here spends its budget.
#[tokio::test]
async fn a_costly_failure_holds_the_prefix_off_for_a_second() {
    let (root, asked) = fake_root().await;
    let service = recursing_within(
        root,
        resolver::Limits {
            queries: 1,
            ..resolver::Limits::default()
        },
    );

    let first = answer_as(&service, &query("www.example.test"), "192.0.2.10").await;
    assert_eq!(first.rcode(), Rcode::SERVFAIL, "priming spent the budget");
    let before = asked.load(Ordering::SeqCst);
    let second = answer_as(&service, &query("www.example.test"), "192.0.2.77").await;
    assert_eq!(second.rcode(), Rcode::SERVFAIL);
    assert_eq!(
        asked.load(Ordering::SeqCst),
        before,
        "the prefix was held off"
    );

    answer_as(&service, &query("www.example.test"), "198.51.100.10").await;
    assert!(
        asked.load(Ordering::SeqCst) > before,
        "another prefix walks"
    );
}

/// How the test of an old writer of a hold lifts the stop of its copy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Lift {
    /// A check publishes the copy again through `reload_zones`.
    Zones,
    /// A reload of the settings whose zones hold the copy again.
    Settings,
    /// The control: a publish of the same zones, with no change of a stop.
    Nothing,
}

/// An old writer of a prefix hold that resumes after a recovery holds nothing. A walk of
/// `www.example.com` with a budget of one query fails at a cost, and the zones hold the secondary `copy.test` with the published
/// stop `expired`. A hook of the test runs at the start of the first write of a hold, after the
/// walk failed: there the stop lifts, and the cache generation moves. The write carries the old
/// generation, so the shard drops it, and the same client walks again. The same with `reload` in
/// place of `reload_zones`. The control publishes the same zones: the generation stays, the write
/// lands, and the same client is held, as the test of a costly failure asserts. Break: let `hold`
/// write whatever the generation, and the question after the recovery is held, with nothing asked.
#[tokio::test]
async fn an_old_write_of_a_hold_holds_nothing_after_a_recovery() {
    use crate::tests::expired::{Stop, expired, recovered, secondaries, stopped_as};
    let text = "$TTL 300\n@ IN SOA ns.copy.test. admin.copy.test. ( 7 3600 600 604800 300 )\n\
                @ IN NS ns.copy.test.\nns IN A 192.0.2.7\nwww IN A 192.0.2.80\n";
    let before_stop = secondaries(
        &zones_from(&[("copy-test", "copy.test.", text)]),
        &["copy.test"],
    );
    for lift in [Lift::Zones, Lift::Settings, Lift::Nothing] {
        let (root, asked) = fake_root().await;
        let walk = resolver::Iteration::new(
            resolver::UpstreamClient::new().with_timeout(Duration::from_millis(300)),
            Arc::new(resolver::Delegations::default()),
            resolver::Limits {
                queries: 1,
                ..resolver::Limits::default()
            },
        )
        .with_hints(vec![std::net::IpAddr::V4(ROOT)])
        .with_route(std::net::IpAddr::V4(ROOT), root);
        let (stopped, _) = stopped_as(&before_stop, &[expired("copy.test")], Stop::Published);
        let stopped = Arc::new(stopped);
        let service = DnsService::new();
        service.reload(
            Revision::new(1),
            Settings {
                walk: Some(WalkBase::Root(walk)),
                zones: Arc::clone(&stopped),
                ..settings()
            },
        );
        let (lifted, _cell) = recovered(&before_stop, "copy.test");
        let generation = service.cache_generation();
        let ran = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (publisher, mark) = (service.clone(), Arc::clone(&ran));
        service.inner.suppressed.before_write(move |_| {
            match lift {
                Lift::Zones => publisher.reload_zones(lifted, None),
                Lift::Settings => publisher.reload(
                    Revision::new(2),
                    Settings {
                        zones: lifted,
                        ..settings_of(&publisher)
                    },
                ),
                Lift::Nothing => publisher.reload_zones(stopped, None),
            }
            mark.store(true, Ordering::SeqCst);
        });

        let first = answer_as(&service, &query("www.example.com"), "192.0.2.10").await;
        assert_eq!(
            first.rcode(),
            Rcode::SERVFAIL,
            "{lift:?}: the budget is spent"
        );
        assert!(ran.load(Ordering::SeqCst), "{lift:?}: the hook ran");
        let moved = lift != Lift::Nothing;
        assert_eq!(
            service.cache_generation() != generation,
            moved,
            "{lift:?}: the generation"
        );
        assert_eq!(
            service.inner.suppressed.len(),
            usize::from(!moved),
            "{lift:?}: the old write"
        );
        let before = asked.load(Ordering::SeqCst);
        let second = answer_as(&service, &query("www.example.com"), "192.0.2.10").await;
        assert_eq!(second.rcode(), Rcode::SERVFAIL, "{lift:?}");
        assert_eq!(
            asked.load(Ordering::SeqCst) > before,
            moved,
            "{lift:?}: the same client walks again only after a recovery"
        );
    }
}

/// A query that a load balancer at `203.0.113.1` relays over TCP, with `claimed` as the
/// client its PROXY header named.
async fn answer_behind(service: &DnsService, query: &[u8], claimed: &str) -> Message<'static> {
    let mut out = Vec::new();
    let ctx = context(Transport::Tcp)
        .with_client(crate::tests::peer(
            "203.0.113.1:40000".parse().expect("an address"),
        ))
        .with_client_address(claimed.parse().expect("an address"))
        .expect("a client address");
    let outcome = service.handle(query, ctx, &mut out).await;
    assert_eq!(outcome, Response::Answered, "it answered nothing");
    Message::parse(&out)
        .expect("a response this server wrote")
        .into_owned()
}

/// The hold after a costly failure reads the client behind the load balancer. Two
/// clients in different prefixes sit behind one balancer: the first is held, and the
/// second still walks. A hold that read the balancer would hold both.
#[tokio::test]
async fn a_costly_failure_holds_the_claimed_prefix_alone() {
    let (root, asked) = fake_root().await;
    let service = recursing_within(
        root,
        resolver::Limits {
            queries: 1,
            ..resolver::Limits::default()
        },
    );

    let first = answer_behind(&service, &query("www.example.test"), "192.0.2.10").await;
    assert_eq!(first.rcode(), Rcode::SERVFAIL, "priming spent the budget");
    let before = asked.load(Ordering::SeqCst);
    answer_behind(&service, &query("www.example.test"), "192.0.2.77").await;
    assert_eq!(
        asked.load(Ordering::SeqCst),
        before,
        "the first client's prefix was not held"
    );
    answer_behind(&service, &query("www.example.test"), "198.51.100.10").await;
    assert!(
        asked.load(Ordering::SeqCst) > before,
        "the second client was held with the first"
    );
}

/// A root that never answers, and counts every query it receives.
async fn silent_root() -> (SocketAddr, Arc<AtomicUsize>) {
    let socket = tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
    let local = socket.local_addr().unwrap();
    let received = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&received);
    tokio::spawn(async move {
        let mut buffer = vec![0u8; 4096];
        while let Ok((len, _)) = socket.recv_from(&mut buffer).await {
            if crate::not_a_query(&buffer[..len]) {
                continue;
            }
            counted.fetch_add(1, Ordering::SeqCst);
        }
    });
    (local, received)
}

/// The hold after the query deadline reads the client behind the load balancer too. The
/// root never answers, so the walk outlasts a deadline of 200 milliseconds. The test reads
/// the hold table, because a resolver that met a silent root sends nothing to it for a
/// while, so the root cannot tell a held client from a free one.
#[tokio::test]
async fn the_deadline_hold_holds_the_claimed_prefix_alone() {
    let (root, received) = silent_root().await;
    let walk = resolver::Iteration::new(
        resolver::UpstreamClient::new().with_timeout(Duration::from_millis(300)),
        Arc::new(resolver::Delegations::default()),
        resolver::Limits::default(),
    )
    .with_hints(vec![std::net::IpAddr::V4(ROOT)])
    .with_route(std::net::IpAddr::V4(ROOT), root);
    let service = DnsService::new();
    service.reload(
        Revision::new(1),
        Settings {
            walk: Some(WalkBase::Root(walk)),
            deadline: Duration::from_millis(200),
            ..settings()
        },
    );

    let wire = query("www.example.test");
    let first = answer_behind(&service, &wire, "192.0.2.10").await;
    assert_eq!(first.rcode(), Rcode::SERVFAIL, "the deadline cut the walk");
    assert!(
        received.load(Ordering::SeqCst) > 0,
        "the walk never reached the root"
    );
    let request = Message::parse(&wire).expect("a query this test wrote");
    let question = &request.questions[0];
    let held = |client: &str| {
        service.inner.suppressed.holds(
            client.parse().expect("an address"),
            question,
            service.inner.policy.load().cache_generation,
            Instant::now(),
        )
    };
    assert!(held("192.0.2.77"), "the first client's prefix was not held");
    assert!(!held("198.51.100.10"), "another client behind it was held");
    assert!(!held("203.0.113.1"), "the hold read the load balancer");
}

/// The hold lasts one second. The same prefix walks again after it.
#[tokio::test]
async fn a_costly_failure_is_held_for_one_second_alone() {
    let (root, asked) = fake_root().await;
    let service = recursing_within(
        root,
        resolver::Limits {
            queries: 1,
            ..resolver::Limits::default()
        },
    );
    answer_as(&service, &query("www.example.test"), "192.0.2.10").await;
    let before = asked.load(Ordering::SeqCst);
    tokio::time::sleep(crate::rate::SUPPRESSION + Duration::from_millis(100)).await;

    answer_as(&service, &query("www.example.test"), "192.0.2.10").await;
    assert!(asked.load(Ordering::SeqCst) > before, "it walked again");
}

/// A zone server on loopback that answers every A question under `example.test` with one
/// address, echoing a client subnet option with SCOPE `scope`, and counts the questions.
async fn tailoring_zone(scope: u8) -> (SocketAddr, Arc<AtomicUsize>) {
    tailoring_zone_with(scope, false).await
}

/// The same, answering every name with an alias of 300 seconds to `target.example.test`
/// and that target's address at 0 seconds, where `chain` is set.
async fn tailoring_zone_with(scope: u8, chain: bool) -> (SocketAddr, Arc<AtomicUsize>) {
    tailoring_zone_lasting(scope, chain, 300).await
}

/// The same, with the plain answer's lifetime at `lifetime` seconds.
async fn tailoring_zone_lasting(
    scope: u8,
    chain: bool,
    lifetime: u32,
) -> (SocketAddr, Arc<AtomicUsize>) {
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
            let Ok(query) = Message::parse(&buffer[..len]) else {
                continue;
            };
            counted.fetch_add(1, Ordering::SeqCst);
            let mut reply = Message::response_to(&query, 1232).into_owned();
            reply.flags = reply.flags.with_authoritative(true);
            let asked_name = query.questions[0].name.clone().into_owned();
            let (owner, lifetime) = match chain {
                true => {
                    reply.answers.push(Record::new(
                        asked_name,
                        Class::IN,
                        Ttl::new(300).unwrap(),
                        RData::Cname(name("target.example.test")),
                    ));
                    (name("target.example.test"), 0)
                }
                false => (asked_name, lifetime),
            };
            reply.answers.push(Record::new(
                owner,
                Class::IN,
                Ttl::new(lifetime).unwrap(),
                RData::A(std::net::Ipv4Addr::new(203, 0, 113, 9)),
            ));
            if let Some(Some(Ok(option))) = query.edns.as_ref().map(Edns::client_subnet) {
                reply.edns =
                    Some(Edns::new(1232).with_client_subnet(Some(&option.with_scope(scope))));
            }
            let mut out = Vec::new();
            reply.write(&mut out).unwrap();
            let _ = socket.send_to(&out, from).await;
        }
    });
    (local, asked)
}

/// A root that primes with one server at [`ROOT`] and refers every other name to
/// `example.test`, served at `192.0.2.53`.
async fn referring_root() -> SocketAddr {
    referring_root_to("example.test").await
}

/// [`referring_root`], which refers every other name to the zone `apex`, whose server
/// `ns.<apex>` is at 192.0.2.53.
async fn referring_root_to(apex: &str) -> SocketAddr {
    let socket = tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
    let local = socket.local_addr().unwrap();
    let apex = apex.to_owned();
    tokio::spawn(async move {
        let mut buffer = vec![0u8; 4096];
        while let Ok((len, from)) = socket.recv_from(&mut buffer).await {
            if crate::not_a_query(&buffer[..len]) {
                continue;
            }
            let Ok(query) = Message::parse(&buffer[..len]) else {
                continue;
            };
            let question = query.questions[0].clone().into_owned();
            let mut reply = Message::response_to(&query, 1232).into_owned();
            let ttl = Ttl::new(300).unwrap();
            if question.name.is_root() {
                reply.flags = reply.flags.with_authoritative(true);
                reply.answers.push(Record::new(
                    Name::root(),
                    Class::IN,
                    ttl,
                    RData::Ns(name("a.root-servers.net")),
                ));
                reply.additionals.push(Record::new(
                    name("a.root-servers.net"),
                    Class::IN,
                    ttl,
                    RData::A(ROOT),
                ));
            } else {
                reply.authorities.push(Record::new(
                    name(&apex),
                    Class::IN,
                    ttl,
                    RData::Ns(name(&format!("ns.{apex}"))),
                ));
                reply.additionals.push(Record::new(
                    name(&format!("ns.{apex}")),
                    Class::IN,
                    ttl,
                    RData::A(std::net::Ipv4Addr::new(192, 0, 2, 53)),
                ));
            }
            let mut out = Vec::new();
            reply.write(&mut out).unwrap();
            let _ = socket.send_to(&out, from).await;
        }
    });
    local
}

/// A tailored answer goes to the network-aware store under the network the storage rules
/// decide, and a client inside it reads it there while a client outside it walks again
/// (RFC 7871 sections 7.3.1 and 7.3.2).
#[tokio::test]
async fn a_tailored_answer_is_read_by_its_network_alone() {
    let root = referring_root().await;
    let (zone, asked) = tailoring_zone(16).await;
    let walk = resolver::Iteration::new(
        resolver::UpstreamClient::new().with_timeout(Duration::from_millis(300)),
        Arc::new(resolver::Delegations::default()),
        resolver::Limits::default(),
    )
    .with_hints(vec![std::net::IpAddr::V4(ROOT)])
    .with_route(std::net::IpAddr::V4(ROOT), root)
    .with_route(
        std::net::IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 53)),
        zone,
    );
    let service = DnsService::new();
    service.reload(
        Revision::new(1),
        Settings {
            walk: Some(WalkBase::Root(walk)),
            subnets: tadoru_core::SubnetPolicy::new(
                Some(tadoru_core::SendBits { v4: 24, v6: 56 }),
                false,
                Vec::new(),
            ),
            ..settings()
        },
    );

    let first = answer_as(&service, &query("www.example.test"), "93.184.216.34").await;
    assert_eq!(first.rcode(), Rcode::NOERROR);
    assert_eq!(asked.load(Ordering::SeqCst), 1);

    let near = answer_as(&service, &query("www.example.test"), "93.184.1.1").await;
    assert_eq!(near.rcode(), Rcode::NOERROR);
    assert_eq!(
        asked.load(Ordering::SeqCst),
        1,
        "the /16 read the tailored answer"
    );

    let far = answer_as(&service, &query("www.example.test"), "94.1.1.1").await;
    assert_eq!(far.rcode(), Rcode::NOERROR);
    assert_eq!(
        asked.load(Ordering::SeqCst),
        2,
        "another network walked again"
    );
}

/// With the outbound direction off, a query reads nothing of the network-aware store and
/// takes no lock of it, even where the store holds an answer for the client under the
/// generation in force, as only a test can put there.
#[tokio::test]
async fn with_ecs_off_a_query_takes_no_lock_of_the_store() {
    let (upstream, asked) = counting_upstream([203, 0, 113, 40]).await;
    let service = service().with_upstreams(vec![upstream]);
    assert_eq!(service.settings().subnets.send(), None, "off by default");
    let owner = Name::from_text("www.example.test").unwrap();
    let stored = RecordSet::new(vec![Record::new(
        owner.clone(),
        Class::IN,
        Ttl::new(300).unwrap(),
        RData::A([192, 0, 2, 1].into()),
    )])
    .unwrap();
    service.inner.scoped.insert(
        &owner,
        RecordType::A,
        Class::IN,
        service.cache_generation(),
        dns_proto::IpNet::parse("198.51.100.0/24").unwrap(),
        scoped::Match::Inside,
        vec![stored],
        tadoru_core::Validation::Unchecked,
        Instant::now(),
    );
    let locked = service.inner.scoped.locks();
    for _ in 0..2 {
        let reply = answer_as(&service, &query("www.example.test"), "198.51.100.7").await;
        assert_eq!(
            reply.answers[0].rdata,
            RData::A([203, 0, 113, 40].into()),
            "the plain answer"
        );
    }
    assert_eq!(asked.load(Ordering::SeqCst), 1, "a miss and then a hit");
    assert_eq!(
        service.inner.scoped.locks(),
        locked,
        "a query took the lock"
    );
}

/// With the outbound direction on and nothing tailored stored, a query takes no lock of the
/// network-aware store.
#[tokio::test]
async fn with_ecs_on_an_empty_store_takes_no_lock() {
    let (upstream, asked) = counting_upstream([203, 0, 113, 41]).await;
    let service = DnsService::new()
        .built_with(Settings {
            subnets: tadoru_core::SubnetPolicy::new(
                Some(tadoru_core::SendBits { v4: 24, v6: 56 }),
                false,
                Vec::new(),
            ),
            ..settings()
        })
        .with_upstreams(vec![upstream]);
    for _ in 0..2 {
        let reply = answer_as(&service, &query("www.example.test"), "198.51.100.7").await;
        assert_eq!(reply.rcode(), Rcode::NOERROR);
    }
    assert_eq!(asked.load(Ordering::SeqCst), 1, "a miss and then a hit");
    assert!(
        service.inner.scoped.is_empty(),
        "the answer was for everybody"
    );
    assert_eq!(service.inner.scoped.locks(), 0, "a query took the lock");
}

/// Under a `[[forward]]`, whose part holds its suffix, a query with the outbound direction
/// on and nothing tailored stored takes no lock of the network-aware store either.
#[tokio::test]
async fn with_ecs_on_a_forward_and_an_empty_store_takes_no_lock() {
    let (upstream, asked) = counting_upstream([203, 0, 113, 43]).await;
    let router = socket_at(&upstream.addresses()[0]);
    let forwarding = forwarding_suffixes(
        zoned(),
        vec![tadoru_core::Forward::new(
            Name::from_text("corp.example").unwrap(),
            tadoru_core::Forwarder::Plain(router),
            Vec::new(),
            tadoru_core::Dnssec::Insecure { note: None },
            true,
        )],
        Vec::new(),
    );
    let service = forwarding.clone().built_with(Settings {
        subnets: tadoru_core::SubnetPolicy::new(
            Some(tadoru_core::SendBits { v4: 24, v6: 56 }),
            false,
            Vec::new(),
        ),
        ..settings_of(&forwarding)
    });
    for _ in 0..2 {
        let reply = answer_as(&service, &query("www.corp.example"), "198.51.100.7").await;
        assert_eq!(
            reply.answers[0].rdata,
            RData::A([203, 0, 113, 43].into()),
            "the answer of the router"
        );
    }
    assert_eq!(asked.load(Ordering::SeqCst), 1, "a miss and then a hit");
    assert!(
        service.inner.scoped.is_empty(),
        "the answer was for everybody"
    );
    assert_eq!(service.inner.scoped.locks(), 0, "a query took the lock");
}

/// An answer stored for a subnet is read by the next query from that subnet, through the
/// store, and a client of another subnet asks again.
#[tokio::test]
async fn a_tailored_answer_is_read_by_the_next_query_of_its_subnet() {
    let (service, asked) = tailoring_service(24, "192.0.2.0/24").await;
    let first = answer_as(&service, &query("www.example.test"), "93.184.216.34").await;
    assert_eq!(first.rcode(), Rcode::NOERROR);
    assert_eq!(asked.load(Ordering::SeqCst), 1);
    assert_eq!(service.inner.scoped.len(), 1, "stored for the subnet");
    let locked = service.inner.scoped.locks();

    let next = answer_as(&service, &query("www.example.test"), "93.184.216.99").await;
    assert_eq!(next.rcode(), Rcode::NOERROR);
    assert_eq!(asked.load(Ordering::SeqCst), 1, "the subnet read the store");
    assert!(
        service.inner.scoped.locks() > locked,
        "the read went through the store"
    );

    let control = answer_as(&service, &query("www.example.test"), "94.1.1.1").await;
    assert_eq!(control.rcode(), Rcode::NOERROR);
    assert_eq!(
        asked.load(Ordering::SeqCst),
        2,
        "another subnet asked again"
    );
}

/// The chase of an alias out of a stub to a name that the walk from the root answers
/// sends the client subnet option, as a question of the client for that name does. So the
/// target is the tailored answer of the client's network: a client of that network reads it
/// when it asks the target itself, and a client of another network walks again. Review
/// found the chase sending no option, and its plain answer then read by every network.
#[tokio::test]
async fn the_chase_of_an_alias_to_the_walk_sends_the_client_subnet() {
    let root = referring_root().await;
    let (zone, asked) = tailoring_zone(16).await;
    // The one server of the stub `corp.example` answers every name with an alias to the
    // target, and nothing at it.
    let socket = tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
    let corp = socket.local_addr().unwrap();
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
            reply.flags = reply.flags.with_authoritative(true);
            reply.answers.push(Record::new(
                query.questions[0].name.clone().into_owned(),
                Class::IN,
                Ttl::new(300).unwrap(),
                RData::Cname(name("www.example.test")),
            ));
            let mut out = Vec::new();
            reply.write(&mut out).unwrap();
            let _ = socket.send_to(&out, from).await;
        }
    });
    let server = std::net::Ipv4Addr::new(192, 0, 2, 40);
    let walk = resolver::Iteration::new(
        resolver::UpstreamClient::new().with_timeout(Duration::from_millis(300)),
        Arc::new(resolver::Delegations::default()),
        resolver::Limits::default(),
    )
    .with_hints(vec![std::net::IpAddr::V4(ROOT)])
    .with_route(std::net::IpAddr::V4(ROOT), root)
    .with_route(
        std::net::IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 53)),
        zone,
    )
    .with_route(std::net::IpAddr::V4(server), corp);
    let text =
        format!("corp.example. 300 IN NS dc1.corp.example.\ndc1.corp.example. 300 IN A {server}\n");
    let servers = zone::StubServers::read(&name("corp.example"), &text).expect("a stub");
    let stub = zone::StubZone::new(
        zone::ZoneId::new("corp-example").expect("an id"),
        name("corp.example"),
        true,
        zone::StubSource::Static(servers),
    )
    .expect("a stub zone");
    let stubs = zone::Stubs::new(vec![stub], &zone::Zones::default()).expect("stubs");
    let service = DnsService::new();
    service.reload(
        Revision::new(1),
        Settings {
            walk: Some(WalkBase::Root(walk)),
            stubs: Arc::new(stubs),
            subnets: tadoru_core::SubnetPolicy::new(
                Some(tadoru_core::SendBits { v4: 24, v6: 56 }),
                false,
                Vec::new(),
            ),
            ..settings()
        },
    );
    let alias = answer_as(&service, &query("www.corp.example"), "93.184.216.34").await;
    assert_eq!(alias.rcode(), Rcode::NOERROR);
    assert_eq!(alias.answers.len(), 2, "{:?}", alias.answers);
    assert_eq!(asked.load(Ordering::SeqCst), 1);
    let near = answer_as(&service, &query("www.example.test"), "93.184.1.1").await;
    assert_eq!(near.answers.len(), 1);
    assert_eq!(
        asked.load(Ordering::SeqCst),
        1,
        "the network's tailored answer"
    );
    let far = answer_as(&service, &query("www.example.test"), "94.1.1.1").await;
    assert_eq!(far.answers.len(), 1);
    assert_eq!(
        asked.load(Ordering::SeqCst),
        2,
        "another network read the chase"
    );
}

/// The client subnet a forwarded query carries comes from the client a trusted proxy
/// named, not from the proxy. Two claimed clients in
/// two networks get two tailored answers. Were the claim ignored, the proxy's documentation
/// address would send no subnet, and the second query would read the plain cache.
#[tokio::test]
async fn the_outgoing_subnet_comes_from_the_claimed_client() {
    let (service, asked) = tailoring_service(16, "192.0.2.0/24").await;
    let running = settings_of(&service);
    service.reload(
        Revision::new(3),
        Settings {
            encrypted_recursion: everybody(),
            ..running
        },
    );
    let behind = |client: &str| {
        context(Transport::Https)
            .with_client(crate::tests::peer(
                "192.0.2.200:40000".parse().expect("an address"),
            ))
            .with_client_address(client.parse().expect("an address"))
            .expect("a client address")
    };
    for (client, walks) in [("93.184.216.34", 1), ("93.184.1.1", 1), ("94.1.1.1", 2)] {
        let mut out = Vec::new();
        service
            .handle(&query("www.example.test"), behind(client), &mut out)
            .await;
        assert_eq!(
            Message::parse(&out).expect("an answer").rcode(),
            Rcode::NOERROR,
            "{client}"
        );
        assert_eq!(asked.load(Ordering::SeqCst), walks, "{client}");
    }
}

/// A claimed client in the IPv4-mapped form meets ECS as the IPv4 address it holds: its
/// outbound option is of family 1 at the IPv4 width, 24 bits, and an option it sends is
/// honoured by an IPv4 trust range. The NAT64 form and the translated form of the same
/// address are IPv6 addresses: no option of family 1 leaves for them, and the IPv4 range
/// trusts no option they send, so none leaves either. A peer cannot be in the mapped form
/// (`PeerAddress`), so the claim is the one way the form reaches ECS.
#[tokio::test]
async fn a_mapped_claim_meets_ecs_as_its_ipv4_address() {
    // The zone at 192.0.2.53 keeps the subnet of each query, and answers with SCOPE 0, so
    // no answer is tailored and each case asks its own name.
    let socket = tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
    let zone = socket.local_addr().unwrap();
    let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
    let keeping = Arc::clone(&seen);
    tokio::spawn(async move {
        let mut buffer = vec![0u8; 4096];
        while let Ok((len, from)) = socket.recv_from(&mut buffer).await {
            if crate::not_a_query(&buffer[..len]) {
                continue;
            }
            let Ok(query) = Message::parse(&buffer[..len]) else {
                continue;
            };
            let option = query.edns.as_ref().and_then(Edns::client_subnet);
            let option = option.and_then(Result::ok);
            keeping
                .lock()
                .unwrap()
                .push(option.map(|option| (option.address(), option.source())));
            let mut reply = Message::response_to(&query, 1232).into_owned();
            reply.flags = reply.flags.with_authoritative(true);
            reply.answers.push(Record::new(
                query.questions[0].name.clone().into_owned(),
                Class::IN,
                Ttl::new(300).unwrap(),
                RData::A(std::net::Ipv4Addr::new(203, 0, 113, 9)),
            ));
            if let Some(option) = option {
                reply.edns = Some(Edns::new(1232).with_client_subnet(Some(&option)));
            }
            let mut out = Vec::new();
            reply.write(&mut out).unwrap();
            let _ = socket.send_to(&out, from).await;
        }
    });
    let walk = resolver::Iteration::new(
        resolver::UpstreamClient::new().with_timeout(Duration::from_millis(300)),
        Arc::new(resolver::Delegations::default()),
        resolver::Limits::default(),
    )
    .with_hints(vec![std::net::IpAddr::V4(ROOT)])
    .with_route(std::net::IpAddr::V4(ROOT), referring_root().await)
    .with_route(std::net::Ipv4Addr::new(192, 0, 2, 53).into(), zone);
    let service = DnsService::new();
    service.reload(
        Revision::new(1),
        Settings {
            walk: Some(WalkBase::Root(walk)),
            encrypted_recursion: everybody(),
            subnets: tadoru_core::SubnetPolicy::new(
                Some(tadoru_core::SendBits { v4: 24, v6: 56 }),
                true,
                vec![dns_proto::IpNet::parse("93.184.216.0/24").unwrap()],
            ),
            ..settings()
        },
    );
    let behind = |client: &str| {
        context(Transport::Https)
            .with_client(crate::tests::peer("192.0.2.200:40000".parse().unwrap()))
            .with_client_address(client.parse().unwrap())
            .unwrap()
    };
    let carrying = |text: &str| {
        let mut message = Message::parse(&query(text)).unwrap().into_owned();
        let option = subnet("94.1.1.0", 24);
        message.edns = Some(Edns::new(1232).with_client_subnet(Some(&option)));
        let mut out = Vec::new();
        message.write(&mut out).unwrap();
        out
    };
    // Ask `asked` behind the proxy for `client`, see NOERROR, and answer the subnet of the
    // query that this case sent to the zone, which must be one more than before it.
    let asking = |asked: &[u8], client: &str, case: &str| {
        let (asked, ctx, case) = (asked.to_vec(), behind(client), case.to_owned());
        let (service, seen) = (&service, &seen);
        async move {
            let before = seen.lock().unwrap().len();
            let mut out = Vec::new();
            service.handle(&asked, ctx, &mut out).await;
            let rcode = Message::parse(&out).unwrap().rcode();
            assert_eq!(rcode, Rcode::NOERROR, "{case}");
            let seen = seen.lock().unwrap();
            assert!(seen.len() > before, "{case}: the zone was not asked");
            *seen.last().unwrap()
        }
    };
    let mapped = "::ffff:93.184.216.34";
    let ipv6 = |address: &str| address.parse::<std::net::IpAddr>().unwrap().is_ipv6();
    for (case, client, asked, sent) in [
        (
            "a",
            mapped,
            query("a.example.test"),
            Some(("93.184.216.0", 24)),
        ),
        (
            "b",
            mapped,
            carrying("b.example.test"),
            Some(("94.1.1.0", 24)),
        ),
        ("c", "64:ff9b::5db8:d822", carrying("c.example.test"), None),
        ("d", "::ffff:0:5db8:d822", carrying("d.example.test"), None),
    ] {
        let last = asking(&asked, client, case).await;
        let want = sent.map(|(address, bits)| (address.parse().unwrap(), bits));
        assert_eq!(last, want, "{case}: {client}");
    }
    for (case, client) in [("e", "64:ff9b::5db8:d822"), ("f", "::ffff:0:5db8:d822")] {
        let last = asking(&query(&format!("{case}.example.test")), client, case).await;
        assert!(
            last.is_none_or(|(address, _)| ipv6(&address.to_string())),
            "{case}: {client} sent {last:?}"
        );
    }
}

/// The service of the tailoring tests: the referring root, a zone that echoes SCOPE
/// `scope`, and the outbound direction on at 24 and 56 bits, with `trusted` honoured.
pub(super) async fn tailoring_service(scope: u8, trusted: &str) -> (DnsService, Arc<AtomicUsize>) {
    tailoring_service_with(scope, trusted, false).await
}

/// The same, over the zone of [`tailoring_zone_with`].
async fn tailoring_service_with(
    scope: u8,
    trusted: &str,
    chain: bool,
) -> (DnsService, Arc<AtomicUsize>) {
    tailoring_service_lasting(scope, trusted, chain, 300, None).await
}

/// The same, with the zone's answers lasting `lifetime` seconds and prefetch as given.
async fn tailoring_service_lasting(
    scope: u8,
    trusted: &str,
    chain: bool,
    lifetime: u32,
    prefetch: Option<tadoru_core::Prefetch>,
) -> (DnsService, Arc<AtomicUsize>) {
    let root = referring_root().await;
    let (zone, asked) = tailoring_zone_lasting(scope, chain, lifetime).await;
    let walk = resolver::Iteration::new(
        resolver::UpstreamClient::new().with_timeout(Duration::from_millis(300)),
        Arc::new(resolver::Delegations::default()),
        resolver::Limits::default(),
    )
    .with_hints(vec![std::net::IpAddr::V4(ROOT)])
    .with_route(std::net::IpAddr::V4(ROOT), root)
    .with_route(
        std::net::IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 53)),
        zone,
    );
    let service = DnsService::new();
    service.reload(
        Revision::new(1),
        Settings {
            walk: Some(WalkBase::Root(walk)),
            subnets: tadoru_core::SubnetPolicy::new(
                Some(tadoru_core::SendBits { v4: 24, v6: 56 }),
                true,
                vec![dns_proto::IpNet::parse(trusted).expect("a range")],
            ),
            prefetch,
            ..settings()
        },
    );
    (service, asked)
}

/// The query for `www.example.test` with a client subnet option naming `subnet`, and RD
/// as `recursion` says.
fn claiming(subnet: ClientSubnet, recursion: bool) -> Vec<u8> {
    let mut message = Message::parse(&query("www.example.test"))
        .unwrap()
        .into_owned();
    message.edns = Some(Edns::new(1232).with_client_subnet(Some(&subnet)));
    message.flags = message.flags.with_recursion_desired(recursion);
    let mut out = Vec::new();
    message.write(&mut out).unwrap();
    out
}

fn subnet(text: &str, bits: u8) -> ClientSubnet {
    ClientSubnet::new(text.parse().unwrap(), bits)
}

/// A tailored answer is held to `minimum_ttl` and `maximum_ttl`, as the plain cache holds
/// every answer. The zone says 300 seconds. Found while designing prefetch.
#[tokio::test]
async fn a_tailored_answer_is_held_to_the_ttl_limits() {
    for (limits, expected) in [((0, 60), 60), ((600, 86_400), 600)] {
        let (service, asked) = tailoring_service(16, "192.0.2.0/24").await;
        service.inner.cache.reload(
            TtlLimits {
                minimum: Ttl::new(limits.0).unwrap(),
                maximum: Ttl::new(limits.1).unwrap(),
                ..TtlLimits::default()
            },
            cache::StaleLimits::OFF,
            Cache::DEFAULT_BYTES,
        );
        let first = answer_as(&service, &query("www.example.test"), "93.184.216.34").await;
        assert_eq!(first.rcode(), Rcode::NOERROR);
        let near = answer_as(&service, &query("www.example.test"), "93.184.1.1").await;
        assert_eq!(
            asked.load(Ordering::SeqCst),
            1,
            "read from the tailored store"
        );
        assert_eq!(near.answers[0].ttl.seconds(), expected, "{limits:?}");
    }
}

/// A tailored chain with one set of lifetime zero is not stored at all. An alias kept
/// without its target answers a client with half a chain. Found by review.
#[tokio::test]
async fn a_tailored_chain_with_a_zero_lifetime_is_not_stored() {
    let (service, asked) = tailoring_service_with(16, "192.0.2.0/24", true).await;
    let first = answer_as(&service, &query("www.example.test"), "93.184.216.34").await;
    assert_eq!(first.rcode(), Rcode::NOERROR);
    let again = answer_as(&service, &query("www.example.test"), "93.184.1.1").await;
    assert_eq!(again.rcode(), Rcode::NOERROR);
    assert_eq!(asked.load(Ordering::SeqCst), 2, "nothing tailored was read");
    assert_eq!(again.answers.len(), 2, "the whole chain, from the walk");
}

/// A due hit on a tailored answer refreshes it with the client's own request, and the
/// refreshed answer then serves that network past the old one's end (RFC 7871 section
/// 7.1.1).
#[tokio::test]
async fn a_due_tailored_hit_refreshes_with_the_clients_request() {
    let rule = tadoru_core::Prefetch::new(50, Ttl::new(1).unwrap());
    let (service, asked) = tailoring_service_lasting(16, "192.0.2.0/24", false, 2, rule).await;
    let first = answer_as(&service, &query("www.example.test"), "93.184.216.34").await;
    assert_eq!(first.rcode(), Rcode::NOERROR);
    assert_eq!(asked.load(Ordering::SeqCst), 1);
    tokio::time::sleep(Duration::from_millis(1_200)).await;

    let near = answer_as(&service, &query("www.example.test"), "93.184.1.1").await;
    assert_eq!(near.rcode(), Rcode::NOERROR);
    let until = Instant::now() + Duration::from_secs(1);
    while asked.load(Ordering::SeqCst) < 2 && Instant::now() < until {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(
        asked.load(Ordering::SeqCst),
        2,
        "the due tailored hit refreshed"
    );

    tokio::time::sleep(Duration::from_millis(900)).await;
    let later = answer_as(&service, &query("www.example.test"), "93.184.1.1").await;
    assert_eq!(later.rcode(), Rcode::NOERROR);
    assert_eq!(
        asked.load(Ordering::SeqCst),
        2,
        "the refreshed tailored answer served"
    );
}

/// An option this server does not trust never reads the network-aware store. It walks,
/// and its answer says SCOPE 0, which is then true. Found by review.
#[tokio::test]
async fn an_ignored_option_never_reads_a_tailored_answer() {
    let (service, asked) = tailoring_service(16, "10.0.0.5").await;
    answer_as(&service, &query("www.example.test"), "93.184.216.34").await;
    assert_eq!(asked.load(Ordering::SeqCst), 1);

    let reply = answer_as(
        &service,
        &claiming(subnet("93.184.9.0", 24), true),
        "93.184.216.34",
    )
    .await;
    assert_eq!(asked.load(Ordering::SeqCst), 2, "it did not read the /16");
    let mirrored = reply.edns.as_ref().and_then(Edns::client_subnet);
    assert!(matches!(mirrored, Some(Ok(option)) if option.scope() == 0));
}

/// A trusted option with SOURCE 0 reads nothing tailored for the sender's own network,
/// and sends no address anywhere. Found by review.
#[tokio::test]
async fn a_zero_source_reads_nothing_tailored_for_the_sender() {
    let (service, asked) = tailoring_service(16, "93.184.216.34").await;
    answer_as(&service, &query("www.example.test"), "93.184.216.34").await;

    let reply = answer_as(
        &service,
        &claiming(subnet("0.0.0.0", 0), true),
        "93.184.216.34",
    )
    .await;
    assert_eq!(reply.rcode(), Rcode::NOERROR);
    assert_eq!(
        asked.load(Ordering::SeqCst),
        2,
        "it walked rather than reading the /16"
    );
}

/// A trusted client inside a stored network reads it with RD clear too, rather than being
/// refused for want of a plain answer. Found by review.
#[tokio::test]
async fn a_query_with_rd_clear_reads_the_tailored_answer() {
    let (service, asked) = tailoring_service(16, "93.184.216.34").await;
    answer_as(&service, &query("www.example.test"), "93.184.216.34").await;

    let reply = answer_as(
        &service,
        &claiming(subnet("93.184.216.0", 24), false),
        "93.184.216.34",
    )
    .await;
    assert_eq!(reply.rcode(), Rcode::NOERROR);
    assert_eq!(asked.load(Ordering::SeqCst), 1);
    let mirrored = reply.edns.as_ref().and_then(Edns::client_subnet);
    assert!(matches!(mirrored, Some(Ok(option)) if option.scope() == 16));
}

/// An answer with SCOPE 0 goes to the plain cache, which every network reads.
#[tokio::test]
async fn an_answer_for_everybody_is_shared_by_every_network() {
    let root = referring_root().await;
    let (zone, asked) = tailoring_zone(0).await;
    let walk = resolver::Iteration::new(
        resolver::UpstreamClient::new().with_timeout(Duration::from_millis(300)),
        Arc::new(resolver::Delegations::default()),
        resolver::Limits::default(),
    )
    .with_hints(vec![std::net::IpAddr::V4(ROOT)])
    .with_route(std::net::IpAddr::V4(ROOT), root)
    .with_route(
        std::net::IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 53)),
        zone,
    );
    let service = DnsService::new();
    service.reload(
        Revision::new(1),
        Settings {
            walk: Some(WalkBase::Root(walk)),
            subnets: tadoru_core::SubnetPolicy::new(
                Some(tadoru_core::SendBits { v4: 24, v6: 56 }),
                false,
                Vec::new(),
            ),
            ..settings()
        },
    );

    answer_as(&service, &query("www.example.test"), "93.184.216.34").await;
    answer_as(&service, &query("www.example.test"), "94.1.1.1").await;
    assert_eq!(asked.load(Ordering::SeqCst), 1);
}

/// A recursive miss counts as a resolution, as a forwarded one does.
#[tokio::test]
async fn a_walk_counts_as_a_resolution() {
    let (root, _) = fake_root().await;
    let service = recursing(root);
    let running = settings_of(&service);
    service.reload(
        Revision::new(2),
        Settings {
            rates: tadoru_core::RateLimits::new(0, Vec::new()).with_resolutions(1, 10),
            ..running
        },
    );
    let mut out = Vec::new();
    let first = service
        .handle(&query("a.example.test"), context(Transport::Udp), &mut out)
        .await;
    let mut out = Vec::new();
    let second = service
        .handle(&query("b.example.test"), context(Transport::Udp), &mut out)
        .await;
    assert_eq!(first, Response::Answered);
    assert_eq!(second, Response::Drop);
}

/// A failure the network caused is remembered, so the next query sends nothing.
#[tokio::test]
async fn a_failure_the_network_caused_is_cached() {
    let (root, asked) = fake_root().await;
    let service = recursing(root);

    let first = answer_as(&service, &query("www.broken.test"), "192.0.2.10").await;
    let before = asked.load(Ordering::SeqCst);
    let second = answer_as(&service, &query("www.broken.test"), "192.0.2.10").await;

    assert_eq!(first.rcode(), Rcode::SERVFAIL);
    assert_eq!(second.rcode(), Rcode::SERVFAIL);
    assert_eq!(
        asked.load(Ordering::SeqCst),
        before,
        "the second came from the cache"
    );
}

/// An NXDOMAIN answers the names below it from the cache (RFC 8020).
#[tokio::test]
async fn a_denial_answers_the_names_below_it() {
    let (root, asked) = fake_root().await;
    let service = recursing(root);

    let denied = answer_as(&service, &query("gone.test"), "192.0.2.10").await;
    let before = asked.load(Ordering::SeqCst);
    let below = answer_as(&service, &query("a.b.gone.test"), "192.0.2.10").await;

    assert_eq!(denied.rcode(), Rcode::NXDOMAIN);
    assert_eq!(below.rcode(), Rcode::NXDOMAIN);
    assert_eq!(
        asked.load(Ordering::SeqCst),
        before,
        "the name below was not asked"
    );
}

/// A name under a `[[forward]]` goes to that forward, whatever the walk cached for its
/// parent. The reach of a denial is the walk's, and the router below it never spoke for
/// the parent. Found by review.
#[tokio::test]
async fn a_denial_does_not_reach_into_a_forwarded_suffix() {
    let (root, _) = fake_root().await;
    let (router, _) = fake_router([198, 51, 100, 7]).await;
    let service = recursing(root);
    let running = settings_of(&service);
    service.reload(
        Revision::new(2),
        Settings {
            forwards: tadoru_core::Forwards::of(vec![forward_to("x.gone.test", router)]),
            ..running
        },
    );

    let denied = answer_as(&service, &query("gone.test"), "192.0.2.10").await;
    let forwarded = answer_as(&service, &query("a.x.gone.test"), "192.0.2.10").await;

    assert_eq!(denied.rcode(), Rcode::NXDOMAIN);
    assert_eq!(forwarded.rcode(), Rcode::NOERROR, "the forward answered");
    assert_eq!(
        forwarded.answers[0].rdata,
        RData::A(std::net::Ipv4Addr::new(198, 51, 100, 7))
    );
}

/// A failure this server caused is not remembered. With no root reachable, the next query
/// is still refused by the priming cooldown rather than by a cached failure, and a cached
/// failure would outlast the cooldown.
#[tokio::test]
async fn a_failure_of_this_servers_own_is_not_cached() {
    let silent = tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
    let service = recursing(silent.local_addr().unwrap());

    let reply = answer_as(&service, &query("www.example.test"), "192.0.2.10").await;
    assert_eq!(reply.rcode(), Rcode::SERVFAIL);

    let key = tadoru_core::CacheKey::new(
        name("www.example.test"),
        Class::IN,
        service.cache_generation(),
    );
    assert!(
        service
            .cache()
            .get(&key, RecordType::A, std::time::Instant::now())
            .is_none(),
        "a failed priming was cached as the name's failure"
    );
}

/// The walk and the names of a `[[forward]]`.
mod recurse_forward;
