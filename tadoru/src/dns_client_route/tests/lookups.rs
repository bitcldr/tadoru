//! A server named by its host name (task 15): the lookup, the rule on each address, the pin, the
//! time of the lookup, and the lines of the log. A fake lookup gives the answers where the test is
//! about the task, and the real `DnsService` where it is about the lookup itself. Each wait has a
//! bound: a paused clock, the cut of the lookup, or five seconds that fail rather than hang.

use super::*;

use std::sync::atomic::{AtomicUsize, Ordering};

use dns_proto::{Class, Message, RData, Rcode, Record, Ttl};
use pipeline::DnsService;
use resolver::upstream::Upstream;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// The future of a fake lookup.
type Looking = std::pin::Pin<Box<dyn Future<Output = Lookup> + Send>>;

/// The future of a fake network part.
type Answering = std::pin::Pin<Box<dyn Future<Output = ClientReply> + Send>>;

/// The servers that a fake network part was given.
type Servers = Arc<Mutex<Vec<ClientServer>>>;

/// The types that a lookup was asked, in order.
type Calls = Arc<Mutex<Vec<RecordType>>>;

const BOUND: Duration = Duration::from_secs(5);

/// NOERROR with `addresses` at `name`, each of the type that its form says.
fn addresses_of(name: &Name<'static>, addresses: &[&str]) -> Lookup {
    let answers = addresses
        .iter()
        .map(|text| Record {
            name: name.clone(),
            class: Class::IN,
            ttl: Ttl::new(60).unwrap(),
            rdata: match text.parse::<IpAddr>().unwrap() {
                IpAddr::V4(address) => RData::A(address),
                IpAddr::V6(address) => RData::Aaaa(address),
            },
        })
        .collect();
    Lookup::Answered {
        rcode: Rcode::NOERROR,
        answers,
        authorities: Vec::new(),
        timed_out: false,
    }
}

fn code(rcode: Rcode) -> Lookup {
    Lookup::Answered {
        rcode,
        answers: Vec::new(),
        authorities: Vec::new(),
        timed_out: false,
    }
}

/// A lookup that `script` answers, from the name, the type and how many times that type was asked
/// before, with the calls kept.
fn scripted(
    script: impl Fn(Name<'static>, RecordType, usize) -> Looking + Send + Sync + 'static,
) -> (
    impl Fn(Name<'static>, RecordType) -> Looking + Clone + Send + Sync + 'static,
    Calls,
) {
    let calls: Calls = Arc::default();
    let (kept, script) = (Arc::clone(&calls), Arc::new(script));
    let lookup = move |name: Name<'static>, qtype: RecordType| {
        let before = {
            let mut kept = kept.lock().unwrap();
            let before = kept.iter().filter(|asked| **asked == qtype).count();
            kept.push(qtype);
            before
        };
        script(name, qtype, before)
    };
    (lookup, calls)
}

/// A lookup that gives `six` for AAAA and `four` for A at once.
fn table(
    six: Vec<&'static str>,
    four: Vec<&'static str>,
) -> (
    impl Fn(Name<'static>, RecordType) -> Looking + Clone + Send + Sync + 'static,
    Calls,
) {
    scripted(move |name, qtype, _| {
        let found = match qtype {
            RecordType::AAAA => addresses_of(&name, &six),
            _ => addresses_of(&name, &four),
        };
        Box::pin(async move { found })
    })
}

/// A network part that answers at once, with no packet, and counts its calls and keeps the server
/// it was given.
fn counted() -> (
    impl Fn(Network) -> Answering + Clone + Send + Sync + 'static,
    Arc<AtomicUsize>,
    Servers,
) {
    let calls = Arc::new(AtomicUsize::new(0));
    let servers: Servers = Arc::default();
    let (count, seen) = (Arc::clone(&calls), Arc::clone(&servers));
    let network = move |network: Network| -> Answering {
        count.fetch_add(1, Ordering::SeqCst);
        seen.lock().unwrap().push(network.query.server.clone());
        let transport = network.query.server.protocol().transport();
        let reply = reply_of(&network.query, transport);
        Box::pin(async move { reply })
    };
    (network, calls, servers)
}

/// A task with `listeners`, `lookup` and `network`, on `live`, and the sender of its list. The
/// deadline of a resolution is far, so the cut of a lookup is its `timeout_ms`.
fn start<L, LFut, F, Fut>(
    listeners: Vec<DnsListener>,
    live: Arc<config::Live>,
    transports: Transports,
    lookup: L,
    network: F,
) -> (DnsClientControl, watch::Sender<Arc<[DnsListener]>>)
where
    L: Fn(Name<'static>, RecordType) -> LFut + Clone + Send + Sync + 'static,
    LFut: Future<Output = Lookup> + Send + 'static,
    F: Fn(Network) -> Fut + Clone + Send + Sync + 'static,
    Fut: Future<Output = ClientReply> + Send + 'static,
{
    start_on(listeners, live, transports, lookup, far, network)
}

/// The same, with the deadline of a resolution that `resolving` gives.
fn start_on<L, LFut, D, F, Fut>(
    listeners: Vec<DnsListener>,
    live: Arc<config::Live>,
    transports: Transports,
    lookup: L,
    resolving: D,
    network: F,
) -> (DnsClientControl, watch::Sender<Arc<[DnsListener]>>)
where
    L: Fn(Name<'static>, RecordType) -> LFut + Clone + Send + Sync + 'static,
    LFut: Future<Output = Lookup> + Send + 'static,
    D: Fn() -> Duration + Clone + Send + Sync + 'static,
    F: Fn(Network) -> Fut + Clone + Send + Sync + 'static,
    Fut: Future<Output = ClientReply> + Send + 'static,
{
    let (control, asks) = DnsClientControl::channel();
    let (publish, reader) = watch::channel(Arc::<[DnsListener]>::from(listeners));
    let asking = Asking {
        live,
        listeners: reader,
        transports,
    };
    tokio::spawn(answer_with(asking, asks, lookup, resolving, network));
    (control, publish)
}

/// The real service: its lookup, and the deadline that it gives a lookup.
fn real(
    service: &DnsService,
) -> (
    impl Fn(Name<'static>, RecordType) -> Looking + Clone + Send + Sync + 'static,
    impl Fn() -> Duration + Clone + Send + Sync + 'static,
) {
    let deadline = service.clone();
    (looking_up(service.clone()), move || {
        deadline.lookup_deadline()
    })
}

fn budget() -> Transports {
    Transports::new(resolver::SocketBudget::new(8))
}

fn starting() -> Arc<config::Live> {
    Arc::new(config::Live::starting())
}

fn listener(address: SocketAddr, transport: Transport) -> DnsListener {
    DnsListener { address, transport }
}

/// A query of `a.test` to `server`, with the other fields of `more`.
fn named(server: &str, more: serde_json::Value) -> DnsClientRequest {
    let mut body = json!({"server": server, "name": "a.test"});
    if let (Some(body), Some(more)) = (body.as_object_mut(), more.as_object()) {
        body.extend(more.clone());
    }
    request(body)
}

async fn reply_to(control: &DnsClientControl, request: DnsClientRequest) -> DnsClientReply {
    tokio::time::timeout(BOUND, async {
        converted(control.ask(request, actor()).await).await
    })
    .await
    .expect("the query answers in five seconds")
}

fn ips(texts: &[&str]) -> Vec<IpAddr> {
    texts.iter().map(|text| text.parse().unwrap()).collect()
}

/// A plain server on one port of `127.0.0.1`: over UDP it answers with TC set, over TCP with the
/// query and QR set. Gives the address and the count of TCP connections.
async fn truncating_pair() -> (SocketAddr, Arc<AtomicUsize>) {
    for _ in 0..20 {
        let udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = udp.local_addr().unwrap();
        let Ok(tcp) = tokio::net::TcpListener::bind(address).await else {
            continue;
        };
        tokio::spawn(async move {
            let mut buffer = [0; 4096];
            while let Ok((length, from)) = udp.recv_from(&mut buffer).await {
                buffer[2] |= 0x82;
                let _ = udp.send_to(&buffer[..length], from).await;
            }
        });
        let connections = Arc::new(AtomicUsize::new(0));
        let counted = Arc::clone(&connections);
        tokio::spawn(serve_tcp(tcp, Some(counted)));
        return (address, connections);
    }
    panic!("no port free for UDP and TCP at once");
}

/// A plain server over TCP alone, on `127.0.0.1`.
pub(super) async fn echo_over_tcp() -> SocketAddr {
    let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = tcp.local_addr().unwrap();
    tokio::spawn(serve_tcp(tcp, None));
    address
}

/// Answer each query on `tcp` with its octets and QR set, counting the connections.
async fn serve_tcp(tcp: tokio::net::TcpListener, connections: Option<Arc<AtomicUsize>>) {
    while let Ok((mut stream, _)) = tcp.accept().await {
        if let Some(connections) = &connections {
            connections.fetch_add(1, Ordering::SeqCst);
        }
        tokio::spawn(async move {
            let mut length = [0; 2];
            if stream.read_exact(&mut length).await.is_err() {
                return;
            }
            let mut query = vec![0; usize::from(u16::from_be_bytes(length))];
            if stream.read_exact(&mut query).await.is_err() {
                return;
            }
            query[2] |= 0x80;
            let mut out = length.to_vec();
            out.extend_from_slice(&query);
            let _ = stream.write_all(&out).await;
        });
    }
}

/// An upstream on loopback over UDP that answers each A query with `four` at the name asked, and
/// each other type with NOERROR and nothing. Where `held` is given, its first A reply waits until
/// `held` is notified. Gives the upstream, the count of A queries, and a signal of the first.
async fn upstream(
    four: Vec<Record<'static>>,
    held: Option<Arc<tokio::sync::Notify>>,
) -> (Upstream, Arc<AtomicUsize>, Arc<tokio::sync::Notify>) {
    let socket = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let local = socket.local_addr().unwrap();
    let asked = Arc::new(AtomicUsize::new(0));
    let came = Arc::new(tokio::sync::Notify::new());
    let (count, arrived) = (Arc::clone(&asked), Arc::clone(&came));
    tokio::spawn(async move {
        let mut buffer = vec![0u8; 4096];
        let mut holding = held;
        while let Ok((length, from)) = socket.recv_from(&mut buffer).await {
            let Ok(query) = Message::parse(&buffer[..length]) else {
                continue;
            };
            let Some(question) = query.questions.first() else {
                continue;
            };
            let mut reply = Message::response_to(&query, 4096).into_owned();
            if question.qtype == RecordType::A {
                count.fetch_add(1, Ordering::SeqCst);
                arrived.notify_one();
                reply.answers = four
                    .iter()
                    .map(|record| Record {
                        name: if record.name == question.name {
                            question.name.clone().into_owned()
                        } else {
                            record.name.clone()
                        },
                        ..record.clone()
                    })
                    .collect();
            }
            let mut out = Vec::new();
            reply.write(&mut out).unwrap();
            match (question.qtype == RecordType::A, holding.take()) {
                (true, Some(release)) => {
                    let socket = Arc::clone(&socket);
                    tokio::spawn(async move {
                        release.notified().await;
                        let _ = socket.send_to(&out, from).await;
                    });
                }
                (false, kept) => {
                    holding = kept;
                    let _ = socket.send_to(&out, from).await;
                }
                (true, None) => {
                    let _ = socket.send_to(&out, from).await;
                }
            }
        }
    });
    (Upstream::udp([local]), asked, came)
}

fn a_record(owner: &str, address: [u8; 4]) -> Record<'static> {
    Record {
        name: Name::from_text(owner).unwrap(),
        class: Class::IN,
        ttl: Ttl::new(60).unwrap(),
        rdata: RData::A(address.into()),
    }
}

fn alias(owner: &str, target: &str) -> Record<'static> {
    Record {
        name: Name::from_text(owner).unwrap(),
        class: Class::IN,
        ttl: Ttl::new(60).unwrap(),
        rdata: RData::Cname(Name::from_text(target).unwrap()),
    }
}

/// The settings of `service` with the rebinding check and `store_names` as given.
fn reloaded(service: &DnsService, rebinding: bool, store_names: bool) {
    service.reload(
        service.revision() + 1,
        pipeline::Settings {
            rebinding: tadoru_core::Rebinding::new(rebinding, Vec::new(), Vec::new(), Vec::new()),
            store_names,
            ..service.settings()
        },
    );
}

/// The real lookup through a fresh service that forwards to `upstream`.
fn service_to(upstream: Upstream) -> DnsService {
    DnsService::new().with_upstreams(vec![upstream])
}

/// A name with a refused and an allowed address, over UDP with the retry after TC: the IPv6 address
/// (loopback, with no listener there) is refused, the IPv4 one, a listener of the test, is pinned,
/// and the retry over TCP goes to the same address. The answer names the host name, both
/// addresses, and the one taken. Break: pin the first address without the rule.
#[tokio::test]
async fn the_first_allowed_address_is_pinned_for_the_retry_too() {
    let (server, connections) = truncating_pair().await;
    let (lookup, calls) = table(vec!["::1"], vec!["127.0.0.1"]);
    let (control, _publish) = start(
        vec![
            listener(server, Transport::Udp),
            listener(server, Transport::Tcp),
        ],
        starting(),
        budget(),
        lookup,
        asked,
    );
    let text = format!("dns.example.test:{}", server.port());
    let answered = reply_to(&control, named(&text, json!({}))).await;
    assert_eq!(answered.outcome, DnsClientOutcome::Answered, "{answered:?}");
    assert_eq!(answered.server.address, Some(server.ip()));
    assert_eq!(answered.server.resolved, ips(&["::1", "127.0.0.1"]));
    assert_eq!(
        answered.server.host_name.as_deref(),
        Some("dns.example.test")
    );
    let transports: Vec<_> = answered.attempts.iter().map(|a| a.transport).collect();
    assert_eq!(
        transports,
        [
            api::dns_client::DnsClientTransport::Udp,
            api::dns_client::DnsClientTransport::Tcp
        ]
    );
    assert_eq!(
        connections.load(Ordering::SeqCst),
        1,
        "the retry reached the pinned address"
    );
    let mut calls = calls.lock().unwrap().clone();
    calls.sort_by_key(|qtype| qtype.to_string());
    assert_eq!(
        calls,
        [RecordType::A, RecordType::AAAA],
        "one lookup of each type"
    );
}

/// An answer that changes after the lookup: the lookup gives `127.0.0.1` first and `127.0.0.2`
/// after. Each type is looked up once, and both attempts go to the first address. Break: look the
/// name up again before the retry.
#[tokio::test]
async fn a_changed_answer_does_not_move_the_pin() {
    let (server, connections) = truncating_pair().await;
    let (lookup, calls) = scripted(|name, qtype, before| {
        let found = match (qtype, before) {
            (RecordType::A, 0) => addresses_of(&name, &["127.0.0.1"]),
            (RecordType::A, _) => addresses_of(&name, &["127.0.0.2"]),
            _ => code(Rcode::NOERROR),
        };
        Box::pin(async move { found })
    });
    let (control, _publish) = start(
        vec![
            listener(server, Transport::Udp),
            listener(server, Transport::Tcp),
        ],
        starting(),
        budget(),
        lookup,
        asked,
    );
    let text = format!("dns.example.test:{}", server.port());
    let answered = reply_to(&control, named(&text, json!({}))).await;
    assert_eq!(answered.outcome, DnsClientOutcome::Answered, "{answered:?}");
    assert_eq!(answered.attempts.len(), 2);
    assert_eq!(connections.load(Ordering::SeqCst), 1);
    let calls = calls.lock().unwrap().clone();
    assert_eq!(
        calls.iter().filter(|q| **q == RecordType::A).count(),
        1,
        "{calls:?}"
    );
    assert_eq!(calls.len(), 2, "{calls:?}");
}

/// A name with refused addresses alone: `refused` of the query, no attempt and no address, every
/// address in `resolved`, each with its rule in the problem, and the network part never runs.
/// Break: ask the first address anyway.
#[tokio::test]
async fn refused_addresses_alone_send_no_query() {
    let (lookup, _) = table(vec!["fe80::1"], vec!["169.254.169.254"]);
    let (network, calls, _) = counted();
    let (control, _publish) = start(Vec::new(), starting(), budget(), lookup, network);
    let answered = reply_to(&control, named("dns.example.test", json!({}))).await;
    assert_eq!(answered.outcome, DnsClientOutcome::Refused, "{answered:?}");
    assert!(answered.attempts.is_empty());
    assert_eq!(answered.server.address, None);
    assert_eq!(
        answered.server.resolved,
        ips(&["fe80::1", "169.254.169.254"])
    );
    let problem = answered.problem.unwrap();
    assert!(problem.contains("fe80::1 is link-local"), "{problem}");
    assert!(
        problem.contains("169.254.169.254 is link-local"),
        "{problem}"
    );
    assert!(!problem.contains("dns.example.test"), "{problem}");
    assert_eq!(calls.load(Ordering::SeqCst), 0);
}

/// 32 refused addresses before one that passes: the rule reads them all and pins the 33rd, and
/// the answer shows 32 (review CN-P-003). 40 refused alone: `refused`, 32 shown, and the count of
/// the rest. Break: bound the addresses before the rule.
#[tokio::test]
async fn the_bound_of_what_is_shown_hides_no_allowed_address() {
    let refused: Vec<&'static str> = (1..=40)
        .map(|n| &*Box::leak(format!("fe80::{n:x}").into_boxed_str()))
        .collect();
    let (lookup, _) = table(refused[..32].to_vec(), vec!["192.0.2.1"]);
    let (network, _, servers) = counted();
    let (control, _publish) = start(Vec::new(), starting(), budget(), lookup, network);
    let answered = reply_to(&control, named("dns.example.test", json!({}))).await;
    assert_eq!(answered.outcome, DnsClientOutcome::Answered, "{answered:?}");
    assert_eq!(answered.server.address, Some(ips(&["192.0.2.1"])[0]));
    assert_eq!(answered.server.resolved.len(), 32);
    assert_eq!(
        servers.lock().unwrap()[0].address().ip(),
        ips(&["192.0.2.1"])[0]
    );

    let (lookup, _) = table(refused.clone(), Vec::new());
    let (network, calls, _) = counted();
    let (control, _publish) = start(Vec::new(), starting(), budget(), lookup, network);
    let answered = reply_to(&control, named("dns.example.test", json!({}))).await;
    assert_eq!(answered.outcome, DnsClientOutcome::Refused, "{answered:?}");
    assert_eq!(answered.server.resolved.len(), 32);
    let problem = answered.problem.unwrap();
    assert!(problem.ends_with(", and 8 more addresses"), "{problem}");
    assert_eq!(problem.matches("link-local").count(), 32, "{problem}");
    assert_eq!(calls.load(Ordering::SeqCst), 0);
}

/// A name that does not resolve, a SERVFAIL with the hint of the rebinding check, and a lookup
/// that the server skipped: each `unresolved`, with no attempt. Break: give SERVFAIL no hint, or
/// read a skip as a timeout.
#[tokio::test]
async fn a_name_with_no_address_is_unresolved() {
    let cases: [(Lookup, &str); 3] = [
        (code(Rcode::NXDOMAIN), "AAAA NXDOMAIN, A NXDOMAIN"),
        (code(Rcode::SERVFAIL), "rebinding check"),
        (Lookup::Skipped, "no room for background work"),
    ];
    for (found, words) in cases {
        let (lookup, _) = scripted(move |_, _, _| {
            let found = found.clone();
            Box::pin(async move { found })
        });
        let (network, calls, _) = counted();
        let (control, _publish) = start(Vec::new(), starting(), budget(), lookup, network);
        let answered = reply_to(&control, named("tls://dns.example.test", json!({}))).await;
        assert_eq!(
            answered.outcome,
            DnsClientOutcome::Unresolved,
            "{answered:?}"
        );
        assert!(answered.attempts.is_empty());
        assert_eq!(answered.server.address, None);
        assert_eq!(answered.server.port, 853);
        assert_eq!(
            answered.server.host_name.as_deref(),
            Some("dns.example.test")
        );
        let problem = answered.problem.unwrap();
        assert!(problem.contains(words), "{words}: {problem}");
        assert_eq!(calls.load(Ordering::SeqCst), 0);
    }
}

/// A lookup that does not end in the time of one attempt: `timeout`, with no attempt, and the
/// network part never runs. Break: bound the lookup by the end of the network part alone.
#[tokio::test(start_paused = true)]
async fn a_slow_lookup_is_a_timeout() {
    let (lookup, _) = scripted(|_, _, _| Box::pin(std::future::pending::<Lookup>()));
    let (network, calls, _) = counted();
    let (control, _publish) = start(Vec::new(), starting(), budget(), lookup, network);
    let started = Instant::now();
    let answered = converted(
        control
            .ask(
                named("dns.example.test", json!({"timeout_ms": 100})),
                actor(),
            )
            .await,
    )
    .await;
    assert_eq!(answered.outcome, DnsClientOutcome::Timeout, "{answered:?}");
    assert!(answered.attempts.is_empty());
    let problem = answered.problem.unwrap();
    assert!(
        problem.contains("AAAA did not end in 100 ms, A did not end in 100 ms"),
        "{problem}"
    );
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "cut at the time of one attempt"
    );
    assert_eq!(calls.load(Ordering::SeqCst), 0);
}

/// AAAA does not end, and A gives an address: the query asks that address once the cut comes.
/// Break: need both types.
#[tokio::test(start_paused = true)]
async fn one_type_is_enough() {
    let (lookup, _) = scripted(|name, qtype, _| match qtype {
        RecordType::AAAA => Box::pin(std::future::pending::<Lookup>()),
        _ => {
            let found = addresses_of(&name, &["192.0.2.1"]);
            Box::pin(async move { found })
        }
    });
    let (network, _, servers) = counted();
    let (control, _publish) = start(Vec::new(), starting(), budget(), lookup, network);
    let answered = converted(
        control
            .ask(
                named("dns.example.test", json!({"timeout_ms": 100})),
                actor(),
            )
            .await,
    )
    .await;
    assert_eq!(answered.outcome, DnsClientOutcome::Answered, "{answered:?}");
    assert_eq!(answered.server.resolved, ips(&["192.0.2.1"]));
    assert_eq!(servers.lock().unwrap().len(), 1);
}

/// AAAA and A at the same time: each waits at a barrier of two before it answers, so lookups in
/// turn would meet the cut alone and give no address. Break: look the two types up in turn.
#[tokio::test]
async fn the_two_types_are_looked_up_at_once() {
    let barrier = Arc::new(tokio::sync::Barrier::new(2));
    let (lookup, calls) = scripted(move |name, qtype, _| {
        let barrier = Arc::clone(&barrier);
        Box::pin(async move {
            barrier.wait().await;
            match qtype {
                RecordType::AAAA => addresses_of(&name, &["2001:db8::1"]),
                _ => addresses_of(&name, &["192.0.2.1"]),
            }
        })
    });
    let (network, _, _) = counted();
    let (control, _publish) = start(Vec::new(), starting(), budget(), lookup, network);
    let answered = reply_to(
        &control,
        named("dns.example.test", json!({"timeout_ms": 1000})),
    )
    .await;
    assert_eq!(answered.outcome, DnsClientOutcome::Answered, "{answered:?}");
    assert_eq!(
        answered.server.address,
        Some(ips(&["2001:db8::1"])[0]),
        "IPv6 first"
    );
    assert_eq!(answered.server.resolved, ips(&["2001:db8::1", "192.0.2.1"]));
    assert_eq!(calls.lock().unwrap().len(), 2);
}

/// A listener that closes during the lookup: the rule reads the list after the lookup, so the
/// loopback address that only that listener let through is refused, and no query leaves. Break:
/// read the listeners before the lookup.
#[tokio::test]
async fn a_listener_that_closes_during_the_lookup_no_longer_passes() {
    let server: SocketAddr = "127.0.0.1:5353".parse().unwrap();
    let (entered, release) = (
        Arc::new(tokio::sync::Notify::new()),
        Arc::new(tokio::sync::Notify::new()),
    );
    let (came, go) = (Arc::clone(&entered), Arc::clone(&release));
    let (lookup, _) = scripted(move |name, qtype, _| {
        let (came, go) = (Arc::clone(&came), Arc::clone(&go));
        Box::pin(async move {
            if qtype != RecordType::A {
                return code(Rcode::NOERROR);
            }
            came.notify_one();
            go.notified().await;
            addresses_of(&name, &["127.0.0.1"])
        })
    });
    let (network, calls, _) = counted();
    let (control, publish) = start(
        vec![listener(server, Transport::Udp)],
        starting(),
        budget(),
        lookup,
        network,
    );
    let asking = tokio::spawn(async move {
        converted(
            control
                .ask(named("dns.example.test:5353", json!({})), actor())
                .await,
        )
        .await
    });
    tokio::time::timeout(BOUND, entered.notified())
        .await
        .unwrap();
    publish.send_replace(Arc::from([]));
    release.notify_one();
    let answered = tokio::time::timeout(BOUND, asking).await.unwrap().unwrap();
    assert_eq!(answered.outcome, DnsClientOutcome::Refused, "{answered:?}");
    assert!(answered.problem.unwrap().contains("127.0.0.1 is loopback"));
    assert_eq!(calls.load(Ordering::SeqCst), 0);
}

/// `tcp://` with a host name: looked up, pinned, and asked over TCP alone, though the server also
/// takes UDP. Break: read a named `tcp://` as UDP.
#[tokio::test]
async fn a_tcp_host_name_is_asked_over_tcp_alone() {
    let server = echo_over_tcp().await;
    let (lookup, _) = table(Vec::new(), vec!["127.0.0.1"]);
    let (control, _publish) = start(
        vec![listener(server, Transport::Tcp)],
        starting(),
        budget(),
        lookup,
        asked,
    );
    let text = format!("tcp://dns.example.test:{}", server.port());
    let answered = reply_to(&control, named(&text, json!({}))).await;
    assert_eq!(answered.outcome, DnsClientOutcome::Answered, "{answered:?}");
    assert_eq!(answered.attempts.len(), 1);
    assert_eq!(
        answered.attempts[0].transport,
        api::dns_client::DnsClientTransport::Tcp
    );
    assert_eq!(answered.server.address, Some(server.ip()));
}

/// `h3://` with a host name, against a resolver of HTTP/3 on loopback. The name of its certificate
/// is pinned to `127.0.0.1` and answers with the status 200 over `h3`. Another host name on the
/// same pinned address, with the same trusted roots, fails at TLS, because the certificate is
/// checked against the host name (review CN-P-006). Break: map a named `h3` to `https`, or send no
/// server name.
#[tokio::test]
async fn an_h3_host_name_is_asked_over_http3_and_its_certificate_is_checked() {
    let peer = resolver::testing::Peer::over_http3(|query| {
        let mut reply = query.to_vec();
        reply[2] |= 0x80;
        reply
    })
    .await;
    let clients = resolver::TlsClients::new(peer.roots.clone()).unwrap();
    for (host, outcome) in [
        (resolver::testing::Peer::NAME, DnsClientOutcome::Answered),
        ("other.example.test", DnsClientOutcome::Tls),
    ] {
        let (lookup, _) = table(Vec::new(), vec!["127.0.0.1"]);
        let (control, _publish) = start(
            vec![listener(peer.socket, Transport::Http3)],
            starting(),
            Transports::new(resolver::SocketBudget::new(8)).with_tls(&clients),
            lookup,
            asked,
        );
        let text = format!("h3://{host}:{}/dns-query", peer.socket.port());
        let answered = reply_to(&control, named(&text, json!({}))).await;
        assert_eq!(answered.outcome, outcome, "{host}: {answered:?}");
        assert_eq!(answered.attempts.len(), 1);
        let attempt = &answered.attempts[0];
        assert_eq!(
            attempt.transport,
            api::dns_client::DnsClientTransport::Http3
        );
        assert_eq!(answered.server.certificate_name.as_deref(), Some(host));
        assert_eq!(answered.server.address, Some(peer.socket.ip()));
        if outcome == DnsClientOutcome::Answered {
            assert_eq!(attempt.status, Some(200));
        }
    }
}

/// The real lookup, through `DnsService::flatten_lookup` and a local zone: the name gives the
/// address of a server of the test, which answers. Break: ignore the service of `answer`.
#[tokio::test]
async fn the_real_service_looks_the_name_up() {
    let address = echo_over_udp().await;
    let zone = zone::Zone::read(
        zone::ZoneId::new("example-test").unwrap(),
        Name::from_text("example.test").unwrap(),
        "$TTL 300\n@ IN SOA ns admin ( 1 3600 600 604800 300 )\n@ IN NS ns\nns IN A 192.0.2.1\n\
         dns IN A 127.0.0.1\n",
    )
    .unwrap();
    let zones = Arc::new(zone::Zones::new(vec![zone], zone::Served::Locally).unwrap());
    let service = DnsService::new().with_zones(zones);
    let (control, asks) = DnsClientControl::channel();
    let (_publish, reader) = watch::channel(Arc::<[DnsListener]>::from([listener(
        address,
        Transport::Udp,
    )]));
    let asking = Asking {
        live: starting(),
        listeners: reader,
        transports: budget(),
    };
    tokio::spawn(answer(asking, service, asks));
    let text = format!("dns.example.test:{}", address.port());
    let answered = reply_to(&control, named(&text, json!({}))).await;
    assert_eq!(answered.outcome, DnsClientOutcome::Answered, "{answered:?}");
    assert_eq!(answered.server.resolved, ips(&["127.0.0.1"]));
}

/// The rebinding check of the real lookup: an upstream answers the name with `10.0.0.1`. With the
/// check on, the query is `unresolved` with the hint. With it off, the address comes back, the
/// rule takes it as a private address, and it is pinned (review CN-P-004). Break: take the check
/// out of the lookup.
#[tokio::test]
async fn the_rebinding_check_holds_the_lookup() {
    for rebinding in [true, false] {
        let (to, _, _) = upstream(vec![a_record("dns.example.test", [10, 0, 0, 1])], None).await;
        let service = service_to(to);
        reloaded(&service, rebinding, true);
        let (network, _, servers) = counted();
        let (lookup, resolving) = real(&service);
        let (control, _publish) =
            start_on(Vec::new(), starting(), budget(), lookup, resolving, network);
        let answered = reply_to(&control, named("dns.example.test", json!({}))).await;
        match rebinding {
            true => {
                assert_eq!(
                    answered.outcome,
                    DnsClientOutcome::Unresolved,
                    "{answered:?}"
                );
                assert!(answered.problem.unwrap().contains("rebinding check"));
                assert!(servers.lock().unwrap().is_empty());
            }
            false => {
                assert_eq!(answered.outcome, DnsClientOutcome::Answered, "{answered:?}");
                assert_eq!(answered.server.resolved, ips(&["10.0.0.1"]));
                assert_eq!(
                    servers.lock().unwrap()[0].address().ip(),
                    ips(&["10.0.0.1"])[0]
                );
            }
        }
    }
}

/// The cut of the route ends its wait, not the resolution (review CN-P-001). The upstream holds
/// its answer of A. The route cuts its lookup at 100 ms and answers `timeout`, and its permit is
/// free for the next query. A second subscriber of the same name, which waits as the route cut
/// its wait, gets the address once the upstream answers, and the upstream saw one A query: the
/// resolution went on. Break: answer each subscriber with a resolution of its own.
#[tokio::test]
async fn the_cut_leaves_the_resolution_to_its_other_subscribers() {
    let release = Arc::new(tokio::sync::Notify::new());
    let (to, asked_a, came) = upstream(
        vec![a_record("dns.example.test", [192, 0, 2, 7])],
        Some(Arc::clone(&release)),
    )
    .await;
    let service = service_to(to);
    let (network, _, _) = counted();
    let (lookup, resolving) = real(&service);
    let (control, _publish) =
        start_on(Vec::new(), starting(), budget(), lookup, resolving, network);
    let name = Name::from_text("dns.example.test").unwrap();
    let asking = {
        let request = named("dns.example.test", json!({"timeout_ms": 100}));
        let control = control.clone();
        tokio::spawn(async move { converted(control.ask(request, actor()).await).await })
    };
    tokio::time::timeout(BOUND, came.notified()).await.unwrap();
    let other = {
        let (service, name) = (service.clone(), name.clone());
        tokio::spawn(async move { service.flatten_lookup(&name, RecordType::A).await })
    };
    let answered = tokio::time::timeout(BOUND, asking).await.unwrap().unwrap();
    assert_eq!(answered.outcome, DnsClientOutcome::Timeout, "{answered:?}");
    let next = ask_when_free(&control, || named("192.0.2.53", json!({}))).await;
    assert!(next.is_ok(), "the permit is free after the cut: {next:?}");
    release.notify_one();
    let found = tokio::time::timeout(BOUND, other).await.unwrap().unwrap();
    assert_eq!(
        named::read(&name, RecordType::A, found),
        named::OfType::Addresses(ips(&["192.0.2.7"]))
    );
    assert_eq!(asked_a.load(Ordering::SeqCst), 1, "one resolution, shared");
}

/// The lines of a lookup through the real pipeline with `store_names` off: from the start, and
/// turned off while the upstream holds its answer of a private address. No line holds the host
/// name. An alias into a zone of this server is the exception: its line keeps the target, a name
/// of the operator's network, and not the host name (review CN-P-002). Break: log the refusal by
/// the setting of the start of the resolution.
#[tokio::test]
async fn no_line_of_a_lookup_holds_the_host_name_with_names_off() {
    // Off from the start.
    let (to, _, _) = upstream(vec![a_record("dns.example.test", [10, 0, 0, 1])], None).await;
    let service = service_to(to);
    reloaded(&service, true, false);
    let live = Arc::new(config::Live::new(live_with(false)));
    let (network, _, _) = counted();
    let (lookup, resolving) = real(&service);
    let (control, _publish) = start_on(Vec::new(), live, budget(), lookup, resolving, network);
    let (_guard, read) = capture();
    let answered = reply_to(&control, named("dns.example.test", json!({}))).await;
    assert_eq!(
        answered.outcome,
        DnsClientOutcome::Unresolved,
        "{answered:?}"
    );
    let lines = read();
    assert!(lines.contains("points at a private address"), "{lines}");
    assert!(lines.contains("10.0.0.1"), "{lines}");
    assert!(!lines.contains("dns.example"), "{lines}");
    drop(_guard);

    // Turned off while the answer waits.
    let release = Arc::new(tokio::sync::Notify::new());
    let (to, _, came) = upstream(
        vec![a_record("dns.example.test", [10, 0, 0, 1])],
        Some(Arc::clone(&release)),
    )
    .await;
    let service = service_to(to);
    let live = Arc::new(config::Live::new(live_with(true)));
    let (network, _, _) = counted();
    let (lookup, resolving) = real(&service);
    let (control, _publish) = start_on(
        Vec::new(),
        Arc::clone(&live),
        budget(),
        lookup,
        resolving,
        network,
    );
    let (_guard, read) = capture();
    let asking = tokio::spawn(async move {
        converted(
            control
                .ask(
                    named("dns.example.test", json!({"timeout_ms": 5000})),
                    actor(),
                )
                .await,
        )
        .await
    });
    tokio::time::timeout(BOUND, came.notified()).await.unwrap();
    reloaded(&service, true, false);
    live.publish(live_with(false));
    release.notify_one();
    let answered = tokio::time::timeout(BOUND, asking).await.unwrap().unwrap();
    assert_eq!(
        answered.outcome,
        DnsClientOutcome::Unresolved,
        "{answered:?}"
    );
    let lines = read();
    assert!(lines.contains("points at a private address"), "{lines}");
    assert!(!lines.contains("dns.example"), "{lines}");
    drop(_guard);

    // An alias into a zone of this server, with names off.
    let zone = zone::Zone::read(
        zone::ZoneId::new("home-test").unwrap(),
        Name::from_text("home.test").unwrap(),
        "$TTL 300\n@ IN SOA ns admin ( 1 3600 600 604800 300 )\n@ IN NS ns\nns IN A 10.0.0.2\n\
         inner IN A 10.0.0.5\n",
    )
    .unwrap();
    let zones = Arc::new(zone::Zones::new(vec![zone], zone::Served::Locally).unwrap());
    let (to, _, _) = upstream(vec![alias("dns.example.com", "inner.home.test")], None).await;
    let service = service_to(to).with_zones(zones);
    reloaded(&service, true, false);
    let live = Arc::new(config::Live::new(live_with(false)));
    let (network, _, _) = counted();
    let (lookup, resolving) = real(&service);
    let (control, _publish) = start_on(Vec::new(), live, budget(), lookup, resolving, network);
    let (_guard, read) = capture();
    let answered = reply_to(&control, named("dns.example.com", json!({}))).await;
    assert_eq!(
        answered.outcome,
        DnsClientOutcome::Unresolved,
        "{answered:?}"
    );
    let lines = read();
    assert!(lines.contains("alias points into this network"), "{lines}");
    assert!(
        lines.contains("inner.home.test"),
        "the target stays: {lines}"
    );
    assert!(!lines.contains("dns.example"), "{lines}");
}

/// The line of a host name whose every address the rule refused: one `info` line, outcome
/// `refused`, with each address and its rule, and the host name only while `store_names` is on.
/// Break: write `host` with names off, or leave out `refused`.
#[tokio::test]
async fn the_line_of_a_refused_host_name_holds_its_addresses() {
    for store_names in [true, false] {
        let live = Arc::new(config::Live::new(live_with(store_names)));
        let (lookup, _) = table(Vec::new(), vec!["169.254.169.254"]);
        let (network, _, _) = counted();
        let (control, _publish) = start(Vec::new(), live, budget(), lookup, network);
        let (_guard, read) = capture();
        let answered = reply_to(&control, named("dns.example.test", json!({}))).await;
        assert_eq!(answered.outcome, DnsClientOutcome::Refused);
        let line = read();
        assert!(line.contains("a query of the DNS client ended"), "{line}");
        assert!(line.contains("outcome=\"refused\""), "{line}");
        assert!(line.contains("169.254.169.254 is link-local"), "{line}");
        assert!(
            !line.contains("the DNS client refused a target"),
            "one line: {line}"
        );
        assert_eq!(line.contains("dns.example.test"), store_names, "{line}");
    }
}

/// A lookup that panics fails its query alone: the line of the supervisor, and the next query
/// runs. Two tasks each hold such a panic, the task of the network part and the task of the ask, so
/// no single break of one of them fails this test, and it names none (review CN-A-005). It fails
/// where neither holds the panic.
#[tokio::test]
async fn a_lookup_that_panics_fails_its_query_alone() {
    let (lookup, _) = scripted(|name, _, _| {
        Box::pin(async move {
            assert!(
                name.to_string() != "panic.example.test.",
                "a lookup that panics"
            );
            code(Rcode::NXDOMAIN)
        })
    });
    let (network, _, _) = counted();
    let (control, _publish) = start(Vec::new(), starting(), budget(), lookup, network);
    let (_guard, read) = capture();
    let failed = control
        .ask(named("panic.example.test", json!({})), actor())
        .await;
    assert_eq!(failed.unwrap_err(), NotAsked::Failed);
    tokio::time::timeout(BOUND, async {
        while !read().contains("a query of the DNS client failed") {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the line of the supervisor within five seconds");
    let next = ask_when_free(&control, || named("dns.example.test", json!({}))).await;
    let answered = converted(next).await;
    assert_eq!(answered.outcome, DnsClientOutcome::Unresolved);
}

/// A service that forwards to `upstream` with a resolution deadline of `deadline`, one attempt
/// that the deadline ends first, and the case of each query's name drawn at random where `case` is
/// set.
fn forwarding_to(upstream: Upstream, deadline: Duration, case: bool) -> DnsService {
    let client = resolver::UpstreamClient::new().with_timeout(deadline * 2);
    let client = match case {
        true => client.with_case_marks(Arc::default()),
        false => client,
    };
    let resolution = resolver::Resolution::new(
        client,
        resolver::RetryPolicy {
            deadline,
            max_retries: 0,
            backoff: Duration::from_millis(1),
        },
    );
    let service = DnsService::new();
    service.reload(
        service.revision() + 1,
        pipeline::Settings {
            forwarding: pipeline::Forwarding {
                resolution,
                ..pipeline::Forwarding::to(vec![upstream])
            },
            ..service.settings()
        },
    );
    service
}

/// An upstream that never answers: the route cuts its lookup before the deadline of the
/// resolution, so the query is `timeout` and its problem names the cut, not the SERVFAIL that the
/// deadline of the resolution would give, with the hint of the rebinding check (review CN-A-002).
/// The resolution deadline is 400 ms, under the 3,000 ms of the attempt. Break: cut the lookup at
/// `timeout_ms` alone.
#[tokio::test]
async fn a_silent_upstream_is_a_timeout_of_the_lookup() {
    let silent = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let upstream = Upstream::udp([silent.local_addr().unwrap()]);
    let service = forwarding_to(upstream, Duration::from_millis(400), false);
    assert_eq!(service.lookup_deadline(), Duration::from_millis(400));
    let (network, calls, _) = counted();
    let (lookup, resolving) = real(&service);
    let (control, _publish) =
        start_on(Vec::new(), starting(), budget(), lookup, resolving, network);
    let answered = reply_to(
        &control,
        named("dns.example.com", json!({"timeout_ms": 3000})),
    )
    .await;
    assert_eq!(answered.outcome, DnsClientOutcome::Timeout, "{answered:?}");
    let problem = answered.problem.unwrap();
    assert!(problem.contains("did not end in 300 ms"), "{problem}");
    assert!(!problem.contains("rebinding"), "{problem}");
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    drop(silent);
}

/// The route joins lookups of AAAA and A of a silent upstream that other questions started. Their
/// resolutions run out of their deadline of 400 ms before the cut of the route, which reads a
/// deadline of 10 s, so its own cut cannot come first. The query is `timeout`, its problem says that
/// no upstream answered in time, and the upstream saw no question of the route: it joined (task
/// 15c, review CN-Y-001). Break: read a lookup that ran out of time as its SERVFAIL.
#[tokio::test]
async fn a_joined_resolution_that_runs_out_of_time_is_a_timeout() {
    let silent = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let upstream = Upstream::udp([silent.local_addr().unwrap()]);
    let service = forwarding_to(upstream, Duration::from_millis(400), false);
    let name = Name::from_text("dns.example.com").unwrap();
    let others: Vec<_> = [RecordType::AAAA, RecordType::A]
        .into_iter()
        .map(|qtype| {
            let (service, name) = (service.clone(), name.clone());
            tokio::spawn(async move { service.flatten_lookup(&name, qtype).await })
        })
        .collect();
    let mut buffer = [0u8; 512];
    for _ in 0..2 {
        tokio::time::timeout(BOUND, silent.recv_from(&mut buffer))
            .await
            .expect("the two questions reach the upstream")
            .unwrap();
    }
    let (network, calls, _) = counted();
    let (lookup, _) = real(&service);
    let (control, _publish) = start_on(
        Vec::new(),
        starting(),
        budget(),
        lookup,
        || Duration::from_secs(10),
        network,
    );
    let answered = reply_to(
        &control,
        named("dns.example.com", json!({"timeout_ms": 3000})),
    )
    .await;
    assert_eq!(answered.outcome, DnsClientOutcome::Timeout, "{answered:?}");
    let problem = answered.problem.unwrap();
    assert!(
        problem.contains("no upstream answered in time"),
        "{problem}"
    );
    assert!(!problem.contains("did not end in 3000 ms"), "{problem}");
    assert!(!problem.contains("rebinding"), "{problem}");
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    for other in others {
        tokio::time::timeout(BOUND, other).await.unwrap().unwrap();
    }
    assert!(
        silent.try_recv_from(&mut buffer).is_err(),
        "the route asked nothing of its own"
    );
}

/// A reload shortened the deadline of a resolution after the route read it: the route reads
/// 10 s, and the service has 400 ms. The lookup answers SERVFAIL by its own deadline before the cut
/// of the route, and the query is `timeout`, not `unresolved` (task 15c). Break: read a lookup that
/// ran out of time as its SERVFAIL.
#[tokio::test]
async fn a_deadline_shortened_after_the_read_is_a_timeout() {
    let silent = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let upstream = Upstream::udp([silent.local_addr().unwrap()]);
    let service = forwarding_to(upstream, Duration::from_millis(400), false);
    let (network, _, _) = counted();
    let (lookup, _) = real(&service);
    let (control, _publish) = start_on(
        Vec::new(),
        starting(),
        budget(),
        lookup,
        || Duration::from_secs(10),
        network,
    );
    let answered = reply_to(
        &control,
        named("dns.example.com", json!({"timeout_ms": 3000})),
    )
    .await;
    assert_eq!(answered.outcome, DnsClientOutcome::Timeout, "{answered:?}");
    let problem = answered.problem.unwrap();
    assert!(
        problem.contains("no upstream answered in time"),
        "{problem}"
    );
    drop(silent);
}

/// An upstream on loopback that answers A and AAAA of `dns.example` at once, signed, and never
/// answers a chain question, with the count of the chain questions it heard, and a validator whose
/// anchor is the root of the signer.
async fn chainless_upstream() -> (SocketAddr, Arc<AtomicUsize>, Arc<resolver::Validator>) {
    let root = resolver::testing::Signed::around_now(".");
    let example = resolver::testing::Signed::around_now("example");
    let ttl = Ttl::new(300).unwrap();
    let owner = Name::from_text("dns.example").unwrap();
    let a = example.sign(vec![Record::new(
        owner.clone(),
        Class::IN,
        ttl,
        RData::A([192, 0, 2, 7].into()),
    )]);
    let aaaa = example.sign(vec![Record::new(
        owner,
        Class::IN,
        ttl,
        RData::Aaaa("2001:db8::7".parse().unwrap()),
    )]);
    let socket = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let local = socket.local_addr().unwrap();
    let chain_asked = Arc::new(AtomicUsize::new(0));
    let chain_count = Arc::clone(&chain_asked);
    tokio::spawn(async move {
        let mut buffer = vec![0u8; 4096];
        while let Ok((len, from)) = socket.recv_from(&mut buffer).await {
            let Ok(query) = Message::parse(&buffer[..len]).map(Message::into_owned) else {
                continue;
            };
            let Some(question) = query.questions.first() else {
                continue;
            };
            let records = match question.qtype {
                RecordType::A => a.clone(),
                RecordType::AAAA => aaaa.clone(),
                _ => {
                    chain_count.fetch_add(1, Ordering::SeqCst);
                    continue;
                }
            };
            let mut reply = Message::response_to(&query, 1232).into_owned();
            reply.answers = records;
            let mut out = Vec::new();
            reply.write(&mut out).unwrap();
            let _ = socket.send_to(&out, from).await;
        }
    });
    let clock = tadoru_core::ClockGate::new(
        std::time::UNIX_EPOCH,
        tokio::time::Instant::now().into_std(),
        Duration::ZERO,
    );
    clock.witness();
    let validator = Arc::new(resolver::Validator {
        anchors: Arc::new(resolver::Anchors::new(root.anchor())),
        chain: Arc::new(resolver::Chain::default()),
        clock: Arc::new(clock),
        grace_names: Vec::new(),
        negative: Arc::default(),
        support: resolver::Support::default(),
        failure_ttl: Duration::from_secs(60),
        aggressive: true,
    });
    (local, chain_asked, validator)
}

/// A validating service whose upstream answers A and AAAA of the host name at once, signed, and
/// never answers a chain question. The chase of each reply runs out of the resolution deadline of
/// 400 ms, which a reload set after the route read 10 s, and neither type answers NXDOMAIN. The
/// query is `timeout`, with no hint of the rebinding check (task 15c, review CR-X-001). Break:
/// answer the deadline of a chase with `Unjudged::Unknown` in `pipeline`.
#[tokio::test]
async fn a_chase_that_runs_out_of_time_is_a_timeout() {
    let (local, chain_asked, validator) = chainless_upstream().await;
    let service = forwarding_to(Upstream::udp([local]), Duration::from_millis(400), false);
    service.reload(
        service.revision() + 1,
        pipeline::Settings {
            dnssec: Some(validator),
            deadline: Duration::from_secs(10),
            ..service.settings()
        },
    );
    let (network, calls, _) = counted();
    let (lookup, _) = real(&service);
    let (control, _publish) = start_on(
        Vec::new(),
        starting(),
        budget(),
        lookup,
        || Duration::from_secs(10),
        network,
    );
    let answered = reply_to(&control, named("dns.example", json!({"timeout_ms": 3000}))).await;
    assert_eq!(answered.outcome, DnsClientOutcome::Timeout, "{answered:?}");
    let problem = answered.problem.unwrap();
    assert!(
        problem.contains("no upstream answered in time"),
        "{problem}"
    );
    assert!(!problem.contains("NXDOMAIN"), "{problem}");
    assert!(!problem.contains("rebinding"), "{problem}");
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    assert!(chain_asked.load(Ordering::SeqCst) > 0, "the chase asked");
}

/// The upstream of [`chainless_upstream`], with one attempt of 200 ms, no retry and a resolution
/// deadline of 5 s. Each chain question times out on its own attempt while the chase still has
/// time. The query is `timeout`: both types answer SERVFAIL because no upstream answered in time,
/// and neither is the cut of the route, with no hint of the rebinding check (task 15d, review
/// CR-Y-001). Break: map a timeout of the upstreams to `Unjudged::Unknown` in `ask_unjudged` in
/// `pipeline`.
#[tokio::test]
async fn a_chain_question_that_times_out_is_a_timeout() {
    let (local, chain_asked, validator) = chainless_upstream().await;
    let resolution = resolver::Resolution::new(
        resolver::UpstreamClient::new().with_timeout(Duration::from_millis(200)),
        resolver::RetryPolicy {
            deadline: Duration::from_secs(5),
            max_retries: 0,
            backoff: Duration::from_millis(1),
        },
    );
    let service = DnsService::new();
    service.reload(
        service.revision() + 1,
        pipeline::Settings {
            forwarding: pipeline::Forwarding {
                resolution,
                ..pipeline::Forwarding::to(vec![Upstream::udp([local])])
            },
            dnssec: Some(validator),
            deadline: Duration::from_secs(10),
            ..service.settings()
        },
    );
    let (network, calls, _) = counted();
    let (lookup, resolving) = real(&service);
    let (control, _publish) =
        start_on(Vec::new(), starting(), budget(), lookup, resolving, network);
    let answered = reply_to(&control, named("dns.example", json!({"timeout_ms": 3000}))).await;
    assert_eq!(answered.outcome, DnsClientOutcome::Timeout, "{answered:?}");
    let problem = answered.problem.unwrap();
    assert_eq!(
        problem
            .matches("SERVFAIL, because no upstream answered in time")
            .count(),
        2,
        "{problem}"
    );
    assert!(!problem.contains("rebinding"), "{problem}");
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    assert!(chain_asked.load(Ordering::SeqCst) > 0, "the chase asked");
}

/// AAAA cut and A NXDOMAIN: the NXDOMAIN says that the name holds nothing, so the query is
/// `unresolved`, not `timeout` (review CN-A-006). Break: let the cut win.
#[tokio::test(start_paused = true)]
async fn an_nxdomain_comes_before_the_cut() {
    let (lookup, _) = scripted(|_, qtype, _| match qtype {
        RecordType::AAAA => Box::pin(std::future::pending::<Lookup>()),
        _ => Box::pin(async { code(Rcode::NXDOMAIN) }),
    });
    let (network, _, _) = counted();
    let (control, _publish) = start(Vec::new(), starting(), budget(), lookup, network);
    let answered = converted(
        control
            .ask(
                named("dns.example.com", json!({"timeout_ms": 100})),
                actor(),
            )
            .await,
    )
    .await;
    assert_eq!(
        answered.outcome,
        DnsClientOutcome::Unresolved,
        "{answered:?}"
    );
    let problem = answered.problem.unwrap();
    assert!(
        problem.starts_with("the host name gave no address"),
        "{problem}"
    );
    assert!(problem.contains("A NXDOMAIN"), "{problem}");
}

/// The warning of a reply in another case, for the lookup of the DNS client, after a reload that
/// turns names off while the upstream holds its reply: the warning is written and holds no host
/// name (review CN-X-001). The lookup of the server never names its question in a line of the
/// resolver, so the reload cannot meet a name there. Break: let a lookup of the server name its
/// question in the resolver (`names_outside` without the origin).
#[tokio::test]
async fn the_case_warning_of_a_lookup_holds_no_host_name() {
    let socket = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let local = socket.local_addr().unwrap();
    let (came, release) = (
        Arc::new(tokio::sync::Notify::new()),
        Arc::new(tokio::sync::Notify::new()),
    );
    let (arrived, freed) = (Arc::clone(&came), Arc::clone(&release));
    tokio::spawn(async move {
        let mut buffer = vec![0u8; 4096];
        let mut holding = true;
        while let Ok((length, from)) = socket.recv_from(&mut buffer).await {
            let Ok(query) = Message::parse(&buffer[..length]) else {
                continue;
            };
            let Some(question) = query.questions.first() else {
                continue;
            };
            let mut reply = Message::response_to(&query, 1232).into_owned();
            if question.qtype == RecordType::A {
                reply.answers.push(Record {
                    name: question.name.clone().into_owned(),
                    class: Class::IN,
                    ttl: Ttl::new(60).unwrap(),
                    rdata: RData::A([192, 0, 2, 1].into()),
                });
            }
            let mut out = Vec::new();
            reply.write(&mut out).unwrap();
            // The question goes back in lower case, whatever case it came in.
            let span = dns_proto::Header::LEN..dns_proto::Header::LEN + question.name.wire_len();
            out[span].make_ascii_lowercase();
            if holding && question.qtype == RecordType::A {
                holding = false;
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
    let service = forwarding_to(Upstream::udp([local]), Duration::from_secs(2), true);
    reloaded(&service, true, true);
    let live = Arc::new(config::Live::new(live_with(true)));
    let (network, _, _) = counted();
    let (lookup, resolving) = real(&service);
    let (control, _publish) = start_on(
        Vec::new(),
        Arc::clone(&live),
        budget(),
        lookup,
        resolving,
        network,
    );
    let (_guard, read) = capture();
    let asking = tokio::spawn(async move {
        converted(
            control
                .ask(
                    named(
                        "abcdefghijklmnopqrstuvwxyz.example.com",
                        json!({"timeout_ms": 5000}),
                    ),
                    actor(),
                )
                .await,
        )
        .await
    });
    tokio::time::timeout(BOUND, came.notified()).await.unwrap();
    reloaded(&service, true, false);
    live.publish(live_with(false));
    release.notify_one();
    tokio::time::timeout(BOUND, asking).await.unwrap().unwrap();
    let lines = read();
    assert!(
        lines.contains("changed the case of the question"),
        "{lines}"
    );
    assert!(
        !lines
            .to_ascii_lowercase()
            .contains("abcdefghijklmnopqrstuvwxyz"),
        "{lines}"
    );
}
