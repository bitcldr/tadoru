//! The paths of `Iteration::ask` that the other tests of the walk do not reach, each held through a
//! direct call of `ask` on one zone: the result, the queries each server got, the steps of the
//! path, and the marks of health and of the zone. Each error is held by its variant and by its
//! text.

use super::*;
use crate::Used;
use crate::scripted::Over;
use std::sync::Mutex;
use tokio::sync::Semaphore;

/// What a server of [`Split`] does with one query: the bytes of its reply, or nothing.
type Wire = dyn Fn(Over, &Message<'_>) -> Option<Vec<u8>> + Send + Sync;

/// A name server on loopback, over UDP and over TCP on one port, that answers each transport from
/// one table and keeps each query it was asked, with its transport. A reply can be any bytes, so a
/// test can send one that does not parse.
struct Split {
    socket: SocketAddr,
    seen: Arc<Mutex<Vec<(Over, Message<'static>)>>>,
    /// One permit for each query that came over UDP.
    got: Arc<Semaphore>,
    /// Where the server is gated, each reply over UDP waits for one permit of it.
    gate: Option<Arc<Semaphore>>,
    tasks: [tokio::task::JoinHandle<()>; 2],
}

impl Split {
    async fn serve(table: Box<Wire>) -> Self {
        Self::serve_with(table, false).await
    }

    /// The same, where each reply over UDP waits until the test calls [`Split::open`], so the
    /// order of the replies is the order of the test and not of the clock. A server dropped
    /// closes its gate, and a reply still held then never leaves.
    async fn gated(table: Box<Wire>) -> Self {
        Self::serve_with(table, true).await
    }

    async fn serve_with(table: Box<Wire>, gated: bool) -> Self {
        let table: Arc<Wire> = Arc::from(table);
        let got = Arc::new(Semaphore::new(0));
        let gate = gated.then(|| Arc::new(Semaphore::new(0)));
        let (came, held) = (Arc::clone(&got), gate.clone());
        let (socket, listener) = crate::scripted::one_port().await;
        let address = socket.local_addr().unwrap();
        let seen: Arc<Mutex<Vec<(Over, Message<'static>)>>> = Arc::default();
        let (noted, datagrams) = (Arc::clone(&seen), Arc::clone(&table));
        let socket = Arc::new(socket);
        let udp = tokio::spawn(async move {
            let mut buffer = vec![0u8; 4096];
            while let Ok((len, from)) = socket.recv_from(&mut buffer).await {
                let Ok(query) = Message::parse(&buffer[..len]) else {
                    continue;
                };
                // A reply sent late to a client port of another test that the system then gave
                // to this server is no query.
                if query.flags.kind() == dns_proto::MessageKind::Response {
                    continue;
                }
                noted
                    .lock()
                    .unwrap()
                    .push((Over::Udp, query.clone().into_owned()));
                came.add_permits(1);
                let Some(wire) = datagrams(Over::Udp, &query) else {
                    continue;
                };
                let (socket, held) = (Arc::clone(&socket), held.clone());
                tokio::spawn(async move {
                    // A gate that the test never opens holds its reply until the server drops
                    // and closes it, so this wait needs no deadline of its own.
                    if let Some(gate) = held {
                        let Ok(permit) = gate.acquire().await else {
                            return;
                        };
                        permit.forget();
                    }
                    let _ = socket.send_to(&wire, from).await;
                });
            }
        });
        let noted = Arc::clone(&seen);
        let tcp = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let (noted, table) = (Arc::clone(&noted), Arc::clone(&table));
                tokio::spawn(async move {
                    use tokio::io::{AsyncReadExt, AsyncWriteExt};
                    let mut stream = stream;
                    loop {
                        let mut prefix = [0u8; 2];
                        if stream.read_exact(&mut prefix).await.is_err() {
                            return;
                        }
                        let mut body = vec![0u8; usize::from(u16::from_be_bytes(prefix))];
                        if stream.read_exact(&mut body).await.is_err() {
                            return;
                        }
                        let Ok(query) = Message::parse(&body) else {
                            return;
                        };
                        noted
                            .lock()
                            .unwrap()
                            .push((Over::Tcp, query.clone().into_owned()));
                        let Some(wire) = table(Over::Tcp, &query) else {
                            continue;
                        };
                        let mut framed = u16::try_from(wire.len()).unwrap().to_be_bytes().to_vec();
                        framed.extend_from_slice(&wire);
                        if stream.write_all(&framed).await.is_err() {
                            return;
                        }
                    }
                });
            }
        });
        Self {
            socket: address,
            seen,
            got,
            gate,
            tasks: [udp, tcp],
        }
    }

    /// Let one reply over UDP go.
    fn open(&self) {
        if let Some(gate) = &self.gate {
            gate.add_permits(1);
        }
    }

    /// The queries it was asked, over UDP and over TCP.
    fn counts(&self) -> (usize, usize) {
        let seen = self.seen.lock().unwrap();
        let udp = seen.iter().filter(|(over, _)| *over == Over::Udp).count();
        (udp, seen.len() - udp)
    }

    fn queries(&self) -> usize {
        self.seen.lock().unwrap().len()
    }

    /// The queries it was asked over `over`, in order.
    fn asked_over(&self, over: Over) -> Vec<Message<'static>> {
        let seen = self.seen.lock().unwrap();
        seen.iter()
            .filter(|(at, _)| *at == over)
            .map(|(_, query)| query.clone())
            .collect()
    }
}

impl Drop for Split {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
        if let Some(gate) = &self.gate {
            gate.close();
        }
    }
}

fn wire(message: &Message<'_>) -> Vec<u8> {
    let mut wire = Vec::new();
    message.write(&mut wire).unwrap();
    wire
}

/// The answer of `www.example.com`, in the case of the query.
fn answering(query: &Message<'_>) -> Vec<u8> {
    wire(&answer(
        query,
        vec![a("www.example.com", Ipv4Addr::new(203, 0, 113, 1))],
    ))
}

/// The same answer, with the first letter of the name in the other case, so a query in a random
/// case reads it as a reply in another case.
fn flipped(query: &Message<'_>) -> Vec<u8> {
    let mut message = answer(
        query,
        vec![a("www.example.com", Ipv4Addr::new(203, 0, 113, 1))],
    );
    message.questions[0].name = super::hedge::turned(&message.questions[0].name);
    wire(&message)
}

fn coded(query: &Message<'_>, rcode: Rcode) -> Vec<u8> {
    let mut message = reply(query, false);
    message.set_rcode(rcode);
    wire(&message)
}

fn truncated(query: &Message<'_>) -> Vec<u8> {
    let mut message = reply(query, false);
    message.flags = message.flags.with_truncated(true);
    wire(&message)
}

/// The zone `example.com` with each of `servers` at its glue address, held in the store of an
/// iteration whose test addresses route to the servers given. The hedge is off, unless a test
/// turns it on, so one query goes out at a time.
fn held(servers: &[(&str, u8, SocketAddr)], limits: Limits) -> (Namespace, Delegation) {
    let mut namespace = Namespace::new(&[], limits);
    namespace.iteration = namespace.iteration.clone().with_hedge(false);
    namespace.iteration.routes = servers
        .iter()
        .map(|(_, last, socket)| (IpAddr::V4(ip(*last)), *socket))
        .collect();
    let named: Vec<(&str, Option<Ipv4Addr>)> = servers
        .iter()
        .map(|(server, last, _)| (*server, Some(ip(*last))))
        .collect();
    let zone = zone_of(&named);
    assert!(namespace.iteration.delegations.insert(
        zone.clone(),
        &Name::root(),
        std::time::Instant::now()
    ));
    (namespace, zone)
}

/// The zone `example.com` served by `servers`, each with the glue given.
fn zone_of(servers: &[(&str, Option<Ipv4Addr>)]) -> Delegation {
    let expires = std::time::Instant::now() + Duration::from_secs(3600);
    let set = RecordSet::new(
        servers
            .iter()
            .map(|(server, _)| ns("example.com", server))
            .collect(),
    )
    .unwrap();
    let glue = servers
        .iter()
        .filter_map(|(server, glue)| {
            glue.map(|address| {
                Known::new(
                    RecordSet::new(vec![a(server, address)]).unwrap(),
                    expires,
                    Source::Additional,
                )
            })
        })
        .collect();
    Delegation::new(
        name("example.com"),
        Known::new(set, expires, Source::Parent),
        glue,
    )
    .unwrap()
}

fn www() -> Request<'static> {
    Request::new(Question {
        name: name("www.example.com"),
        qtype: RecordType::A,
        qclass: Class::IN,
    })
}

/// `ask` of `zone` about `request` on `walk`, with three seconds to run. The future of `ask` is
/// large, so it waits in a box, and a future that holds this one stays small.
async fn asked_of(
    namespace: &Namespace,
    zone: &Delegation,
    request: &Request<'_>,
    walk: &mut Walk,
    passing: Option<IpAddr>,
) -> Result<Heard, IterationError> {
    Box::pin(namespace.iteration.ask(
        walk,
        zone,
        request,
        Query::Whole,
        passing,
        Instant::now() + Duration::from_secs(3),
    ))
    .await
}

/// The error of `asked`, which must be one.
fn failure(asked: Result<Heard, IterationError>) -> IterationError {
    match asked {
        Ok(heard) => panic!("an answer from {}", heard.from),
        Err(error) => error,
    }
}

/// Each step of the path of `walk`: server, transport, outcome and queries, in order.
fn steps(walk: &mut Walk) -> Vec<(SocketAddr, UpstreamProtocol, Outcome, u32)> {
    walk.take_path()
        .steps()
        .iter()
        .map(|step| (step.socket(), step.protocol, step.outcome, step.queries))
        .collect()
}

fn traced(limits: Limits) -> Walk {
    Walk::new(limits).tracing(Path::new())
}

fn failing(namespace: &Namespace) -> bool {
    namespace
        .iteration
        .delegations
        .failing(&name("example.com"), std::time::Instant::now())
}

/// The client of `namespace` with every name in a random case.
fn randomising(namespace: &mut Namespace) {
    namespace.iteration.client = namespace
        .iteration
        .client
        .clone()
        .with_case_randomisation(true);
}

/// `ns1` at ip(6) leads, by 10 milliseconds against 20 for `ns2` at ip(3) and 30 for `ns3` at
/// ip(7), so the order is the one of the names.
fn measured(namespace: &Namespace) {
    let now = std::time::Instant::now();
    let health = &namespace.iteration.health;
    health.record(IpAddr::V4(ip(6)), Duration::from_millis(10), now);
    health.record(IpAddr::V4(ip(3)), Duration::from_millis(20), now);
    health.record(IpAddr::V4(ip(7)), Duration::from_millis(30), now);
}

/// The series of `dns_address_bound_total` that `recorder` holds.
fn bound_series(handle: &metrics_exporter_prometheus::PrometheusHandle) -> Vec<String> {
    handle
        .render()
        .lines()
        .filter(|line| line.starts_with("dns_address_bound_total"))
        .map(str::to_owned)
        .collect()
}

/// A zone that another resolution marked failing is not asked, and `ask` ends with that zone at
/// once, before it takes a turn of the order of its servers. Break: drop the test of
/// `failing_zone` at the start of `ask` (a query goes out, and the turn moves).
#[tokio::test]
async fn a_zone_known_to_fail_is_not_asked() {
    let server = Split::serve(Box::new(|_, query| Some(answering(query)))).await;
    let (namespace, zone) = held(&[("ns1.example.com", 6, server.socket)], Limits::default());
    let delegations = &namespace.iteration.delegations;
    let now = std::time::Instant::now();
    let apex = name("example.com");
    assert!(
        delegations
            .fail(&apex, zone.servers().value(), now, Duration::from_secs(60))
            .is_some()
    );
    let before = delegations.turn(&apex);
    let mut walk = traced(Limits::default());

    let error = failure(asked_of(&namespace, &zone, &www(), &mut walk, None).await);

    assert!(
        matches!(&error, IterationError::Unresolvable { zone } if *zone == apex),
        "{error:?}"
    );
    assert_eq!(
        error.to_string(),
        "no server of example.com. answered usefully"
    );
    assert_eq!(server.queries(), 0);
    assert_eq!(steps(&mut walk), Vec::new());
    assert_eq!(
        delegations.turn(&apex),
        before + 1,
        "ask took a turn before the test of the failing zone"
    );
}

/// The server of `ask_again`, passed over by its address, is passed over where its address shows
/// only after the lookup of its name, which is outside the zone. The zone is not marked failing,
/// because that server replied. The control asks the same server with nothing passed. Break: drop
/// the test of the passed server after the lookup.
#[tokio::test]
async fn a_passed_server_found_by_its_lookup_is_not_asked() {
    for passing in [true, false] {
        let root = FakeServer::serve(Box::new(|query| {
            Some(answer(query, vec![a("ns.other.net", ip(8))]))
        }))
        .await;
        let server = Split::serve(Box::new(|_, query| Some(answering(query)))).await;
        let mut namespace = Namespace::new(&[(ip(1), &root)], Limits::default());
        namespace.iteration = namespace.iteration.clone().with_hedge(false);
        namespace
            .iteration
            .routes
            .push((IpAddr::V4(ip(8)), server.socket));
        let zone = zone_of(&[("ns.other.net", None)]);
        assert!(namespace.iteration.delegations.insert(
            zone.clone(),
            &Name::root(),
            std::time::Instant::now()
        ));
        let mut walk = traced(Limits::default());
        let passed = passing.then_some(IpAddr::V4(ip(8)));

        let asked = asked_of(&namespace, &zone, &www(), &mut walk, passed).await;

        assert!(root.queries() > 0, "the name of the server was looked up");
        match passing {
            true => {
                let error = failure(asked);
                assert!(
                    matches!(error, IterationError::Unresolvable { .. }),
                    "{error:?}"
                );
                assert_eq!(server.queries(), 0);
                assert!(!failing(&namespace));
            }
            false => {
                assert_eq!(asked.map(|heard| heard.from).ok(), Some(IpAddr::V4(ip(8))));
                assert_eq!(server.queries(), 1);
            }
        }
    }
}

/// With one of two servers passed, the zone has one server left, which is asked as a lone server:
/// a reply in another case runs the whole sequence of the case inside its exchange, one step of
/// three queries, and costs no refused reply. Break: count the servers for `lone` before the
/// passed one goes (the reply moves on, costs a refused reply, and the escalation is a second
/// step).
#[tokio::test]
async fn the_one_server_left_after_the_passed_one_is_asked_as_a_lone_server() {
    let rewriting = Split::serve(Box::new(|_, query| Some(flipped(query)))).await;
    let passed = Split::serve(Box::new(|_, query| Some(answering(query)))).await;
    let (mut namespace, zone) = held(
        &[
            ("ns1.example.com", 6, rewriting.socket),
            ("ns2.example.com", 3, passed.socket),
        ],
        Limits::default(),
    );
    randomising(&mut namespace);
    let mut walk = traced(Limits::default());

    let heard = asked_of(
        &namespace,
        &zone,
        &www(),
        &mut walk,
        Some(IpAddr::V4(ip(3))),
    )
    .await;

    assert_eq!(heard.map(|heard| heard.from).ok(), Some(IpAddr::V4(ip(6))));
    assert_eq!(passed.queries(), 0);
    assert_eq!(rewriting.queries(), 3);
    let steps = steps(&mut walk);
    assert_eq!(steps.len(), 1, "{steps:?}");
    assert_eq!(
        (steps[0].0, steps[0].2, steps[0].3),
        (rewriting.socket, Outcome::Answer, 3)
    );
    assert_eq!(walk.spent().refused, 0);
}

/// A group whose budget holds one query at its send sends its lead alone, one query, and that
/// query is all the walk spends. The control, with two queries, sends both members. Break: end
/// the walk where `admit` finds fewer than two.
#[tokio::test]
async fn a_group_with_one_query_left_sends_the_lead_alone() {
    for queries in [1, 2] {
        let first = Split::serve(Box::new(|_, query| Some(answering(query)))).await;
        let second = Split::serve(Box::new(|_, query| Some(answering(query)))).await;
        let limits = Limits {
            queries,
            ..Limits::default()
        };
        let (mut namespace, zone) = held(
            &[
                ("ns1.example.com", 6, first.socket),
                ("ns2.example.com", 3, second.socket),
            ],
            limits,
        );
        namespace.iteration = namespace.iteration.clone().with_parallel(Parallel::Two);
        measured(&namespace);
        let mut walk = traced(limits);

        let heard = asked_of(&namespace, &zone, &www(), &mut walk, None).await;

        assert!(heard.is_ok(), "{queries}");
        match queries {
            1 => {
                assert_eq!((first.queries(), second.queries()), (1, 0));
                assert_eq!(walk.spent().queries, 1);
                assert_eq!(
                    steps(&mut walk),
                    vec![(first.socket, UpstreamProtocol::Udp, Outcome::Answer, 1)]
                );
            }
            _ => {
                // The member that lost can still be out when the walk reads the lead, so its
                // query is counted once it came.
                second.seen_within(Duration::from_secs(2)).await;
                assert_eq!((first.queries(), second.queries()), (1, 1));
            }
        }
    }
}

impl Split {
    /// Wait until a query came, for `wait` at most, and fail past that.
    async fn seen_within(&self, wait: Duration) {
        let came = async {
            while self.queries() == 0 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        };
        tokio::time::timeout(wait, came)
            .await
            .expect("a query within the wait");
    }
}

/// Where a socket of this machine is refused, with one exchange at a time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Refused {
    /// A client that may hold no socket at all.
    Budget,
    /// The datagram socket of the first server, once.
    Datagram,
    /// The socket of every stream, after the first server answered TC.
    Stream,
}

/// With one exchange at a time, a socket refused ends the walk at once with the shortage of this
/// machine, and the next server is not asked. A refusal before anything left is no step: with a
/// client of no socket, the text names its limit of 0, and with a refused datagram the limit of
/// the default budget. Where the datagram left and got TC, and the stream after it is refused its
/// socket, the exchange is one step, `failed`, of two queries: the datagram, and the attempt of
/// the stream, which an exchange charges though it never left. None marks the zone. Break: mark
/// the refusal and go on to the next server, as a group does (the next server answers the second
/// and third).
#[tokio::test]
async fn a_refused_socket_ends_the_walk_of_one_exchange() {
    for refused in [Refused::Budget, Refused::Datagram, Refused::Stream] {
        let first = Split::serve(Box::new(move |over, query| match (refused, over) {
            (Refused::Stream, Over::Udp) => Some(truncated(query)),
            _ => Some(answering(query)),
        }))
        .await;
        let second = Split::serve(Box::new(|_, query| Some(answering(query)))).await;
        let (mut namespace, zone) = held(
            &[
                ("ns1.example.com", 6, first.socket),
                ("ns2.example.com", 3, second.socket),
            ],
            Limits::default(),
        );
        let client = namespace.iteration.client.clone();
        namespace.iteration.client = match refused {
            Refused::Budget => client.with_max_sockets(0),
            Refused::Datagram => client.with_refusals(Arc::new(
                crate::client::Refusals::new().datagrams(first.socket, 1),
            )),
            Refused::Stream => {
                client.with_refusals(Arc::new(crate::client::Refusals::new().streams()))
            }
        };
        measured(&namespace);
        let mut walk = traced(Limits::default());

        let error = failure(asked_of(&namespace, &zone, &www(), &mut walk, None).await);

        assert!(
            matches!(error, IterationError::NoSocketsLeft { .. }),
            "{error:?}"
        );
        let text = match refused {
            Refused::Budget => "all 0 query sockets are in use",
            _ => "all 1024 query sockets are in use",
        };
        assert_eq!(error.to_string(), text, "{refused:?}");
        assert_eq!(second.queries(), 0, "{refused:?}");
        assert!(!failing(&namespace));
        let expected = match refused {
            Refused::Stream => vec![(first.socket, UpstreamProtocol::Udp, Outcome::Failed, 2)],
            _ => Vec::new(),
        };
        assert_eq!(steps(&mut walk), expected, "{refused:?}");
    }
}

/// Whether `ask` marks the zone of one server that answers with `table` as failing, where the
/// walk spent `spent` on that server before.
async fn marks(table: Box<Wire>, spent: Option<Used>) -> bool {
    let server = Split::serve(table).await;
    let (namespace, zone) = held(&[("ns1.example.com", 6, server.socket)], Limits::default());
    let mut walk = traced(Limits::default());
    if let Some(used) = spent {
        walk.spend_on(server.socket, &www().question, used);
    }
    let error = failure(asked_of(&namespace, &zone, &www(), &mut walk, None).await);
    assert!(
        matches!(error, IterationError::Unresolvable { .. }),
        "{error:?}"
    );
    failing(&namespace)
}

/// A reply that the walk cannot use is worth the timeout, and it ends the silence count, so two
/// silences before it and two after it do not rest the server. It is the same for a SERVFAIL and for
/// a reply that does not parse, which end the exchange in two places. Breaks: record it at the time
/// it took (the latency falls); record it as a failure of the socket (the next silence rests the
/// server); record nothing.
#[tokio::test]
async fn a_useless_reply_is_worth_the_timeout_and_ends_the_silence_count() {
    let useless: [(&str, Box<Wire>); 2] = [
        (
            "SERVFAIL",
            Box::new(|_, query| Some(coded(query, Rcode::SERVFAIL))),
        ),
        (
            "a reply that does not parse",
            Box::new(|over, query| match over {
                Over::Udp => Some(truncated(query)),
                Over::Tcp => Some(b"\x00\x01garbage".to_vec()),
            }),
        ),
    ];
    for (what, table) in useless {
        let server = Split::serve(table).await;
        let (namespace, zone) = held(&[("ns1.example.com", 6, server.socket)], Limits::default());
        let health = &namespace.iteration.health;
        let address = IpAddr::V4(ip(6));
        let timeout = Duration::from_millis(300);
        let silent = || health.record_silence(address, timeout, std::time::Instant::now());
        assert_eq!([silent(), silent()], [false, false], "{what}");

        let mut walk = traced(Limits::default());
        let error = failure(asked_of(&namespace, &zone, &www(), &mut walk, None).await);

        assert!(
            matches!(error, IterationError::Unresolvable { .. }),
            "{what}: {error:?}"
        );
        assert!(server.counts().0 > 0, "{what}");
        assert_eq!(health.latency(address), Some(timeout), "{what}");
        assert_eq!(
            [silent(), silent(), silent()],
            [false, false, true],
            "{what}"
        );
    }
}

/// A server whose stream reply after TC does not parse replied, so a zone of it alone is not
/// silent and is not marked failing. The control, a silent server, marks it. Break: drop both
/// marks of the reply, the one of a second attempt and the one of an unparsable reply. The mark
/// of the unparsable reply alone does not bite: a reply that does not parse comes over a stream,
/// after a datagram, so the second attempt says the server replied already.
#[tokio::test]
async fn an_unparsable_reply_is_not_silence() {
    let unparsable = marks(
        Box::new(|over, query| match over {
            Over::Udp => Some(truncated(query)),
            Over::Tcp => Some(b"\x00\x01garbage".to_vec()),
        }),
        None,
    )
    .await;
    assert!(!unparsable);
    assert!(
        marks(Box::new(|_, _| None), None).await,
        "a silent server marks it"
    );
}

/// A server whose stream after TC the allowance of the address withheld replied, so a zone of it
/// alone is not silent and is not marked failing. The control, a silent server, marks it. Break:
/// drop both marks of the reply, the one of a reply that came and the one of a withheld stream.
/// The mark of the withheld stream alone does not bite on any path: `replied` matches a stream
/// that the bound withheld after a reply, so the mark of a reply that came marks the zone first.
#[tokio::test]
async fn a_withheld_stream_after_tc_is_not_silence() {
    let tcp = Used::one(UpstreamProtocol::Tcp);
    let spent = tcp.and(tcp).and(tcp);
    let withheld = marks(Box::new(|_, query| Some(truncated(query))), Some(spent)).await;
    assert!(!withheld);
    assert!(
        marks(Box::new(|_, _| None), Some(spent)).await,
        "a silent server marks it"
    );
}

/// Where the walk asks for DNSSEC records, a server that refuses the OPT record sent a reply the
/// rules refuse. With a bound of one refused reply the walk ends there, and with two the next
/// server answers. Break: drop the charge of the refused reply.
#[tokio::test]
async fn a_refusal_of_edns_where_the_walk_validates_counts_as_refused() {
    for refused in [1, 2] {
        let old = Split::serve(Box::new(|_, query| {
            let mut message = Message::response_to(query, 512).into_owned();
            message.edns = None;
            message.set_rcode(Rcode::FORMERR);
            Some(wire(&message))
        }))
        .await;
        let good = Split::serve(Box::new(|_, query| Some(answering(query)))).await;
        let limits = Limits {
            refused,
            ..Limits::default()
        };
        let (mut namespace, zone) = held(
            &[
                ("ns1.example.com", 6, old.socket),
                ("ns2.example.com", 3, good.socket),
            ],
            limits,
        );
        namespace.iteration.client = namespace.iteration.client.clone().with_dnssec(true);
        measured(&namespace);
        let mut walk = traced(limits);

        let asked = asked_of(&namespace, &zone, &www(), &mut walk, None).await;

        assert_eq!(old.queries(), 1, "{refused}");
        match refused {
            1 => {
                let error = failure(asked);
                assert!(
                    matches!(error, IterationError::Spent(Bound::Refused)),
                    "{error:?}"
                );
                assert_eq!(
                    error.to_string(),
                    "the resolution reached its bound on refused"
                );
                assert_eq!(good.queries(), 0);
            }
            _ => assert_eq!(asked.map(|heard| heard.from).ok(), Some(IpAddr::V4(ip(3)))),
        }
    }
}

/// A zone of a server that rewrites the case and one that is silent, set up for the escalation:
/// the rewriting server answers TCP with `stream`, and the walk has `limits`.
async fn escalating(
    stream: impl Fn(&Message<'_>) -> Option<Vec<u8>> + Send + Sync + 'static,
    limits: Limits,
) -> (Split, Split, Namespace, Delegation) {
    let rewriting = Split::serve(Box::new(move |over, query| match over {
        Over::Udp => Some(flipped(query)),
        Over::Tcp => stream(query),
    }))
    .await;
    let silent = Split::serve(Box::new(|_, _| None)).await;
    let (mut namespace, zone) = held(
        &[
            ("ns1.example.com", 6, rewriting.socket),
            ("ns2.example.com", 3, silent.socket),
        ],
        limits,
    );
    randomising(&mut namespace);
    measured(&namespace);
    (rewriting, silent, namespace, zone)
}

/// The escalation goes over TCP. Where the address of the server to escalate has no stream left
/// for the question, the walk sends nothing more, counts the step `case` of the bound of an
/// address, and the zone ends as unanswered. Break: count the step `initial` there.
#[tokio::test]
async fn an_escalation_with_no_stream_left_is_counted_and_not_sent() {
    let (rewriting, silent, namespace, zone) =
        escalating(|query| Some(answering(query)), Limits::default()).await;
    let mut walk = traced(Limits::default());
    let tcp = Used::one(UpstreamProtocol::Tcp);
    walk.spend_on(rewriting.socket, &www().question, tcp.and(tcp).and(tcp));
    let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
    let handle = recorder.handle();

    let asked = {
        let _local = metrics::set_default_local_recorder(&recorder);
        asked_of(&namespace, &zone, &www(), &mut walk, None).await
    };

    let error = failure(asked);
    assert!(
        matches!(error, IterationError::Unresolvable { .. }),
        "{error:?}"
    );
    assert_eq!(rewriting.counts(), (1, 0));
    assert_eq!(silent.queries(), 1);
    assert_eq!(
        bound_series(&handle),
        ["dns_address_bound_total{step=\"case\"} 1"]
    );
}

/// The client subnet that went out with the queries of the walk.
const CLIENT: &str = "93.184.216.34";

fn with_subnet() -> Request<'static> {
    Request {
        client_subnet: Some(dns_proto::ClientSubnet::new(CLIENT.parse().unwrap(), 24)),
        ..www()
    }
}

/// The escalation follows the rule of the client subnet of the first exchange: it carries the
/// option. Where its reply is REFUSED and the retry without the option finds the query bound
/// spent, the walk ends with that bound, and the exchange of the escalation is a step with the
/// code of its reply. Breaks: send the escalation without the option. Drop the record of the
/// exchange before that end.
#[tokio::test]
async fn an_escalation_carries_the_subnet_and_its_check_records_the_exchange() {
    let (rewriting, _silent, namespace, zone) =
        escalating(|query| Some(answering(query)), Limits::default()).await;
    let mut walk = traced(Limits::default());
    let heard = asked_of(&namespace, &zone, &with_subnet(), &mut walk, None).await;
    assert_eq!(heard.map(|heard| heard.from).ok(), Some(IpAddr::V4(ip(6))));
    let streams = rewriting.asked_over(Over::Tcp);
    assert!(!streams.is_empty());
    for query in &streams {
        let option = query
            .edns
            .as_ref()
            .and_then(dns_proto::Edns::client_subnet)
            .and_then(Result::ok);
        assert_eq!(
            option.map(|option| option.address()),
            Some("93.184.216.0".parse().unwrap())
        );
    }

    let limits = Limits {
        queries: 3,
        ..Limits::default()
    };
    let (rewriting, _silent, namespace, zone) =
        escalating(|query| Some(coded(query, Rcode::REFUSED)), limits).await;
    let mut walk = traced(limits);
    let error = failure(asked_of(&namespace, &zone, &with_subnet(), &mut walk, None).await);
    assert!(
        matches!(error, IterationError::Spent(Bound::Queries)),
        "{error:?}"
    );
    assert_eq!(
        error.to_string(),
        "the resolution reached its bound on queries"
    );
    assert_eq!(
        steps(&mut walk).last(),
        Some(&(
            rewriting.socket,
            UpstreamProtocol::Tcp,
            Outcome::Code(Rcode::REFUSED),
            1
        ))
    );
    assert_eq!(
        hour(&namespace),
        (0, 3, 0),
        "the datagram, the silence and the stream"
    );
}

/// An escalation whose second query the bound of the walk withholds ends the walk with that
/// bound, and its exchange is a step of the one query that left. Break: drop the record before
/// that end.
#[tokio::test]
async fn an_escalation_past_the_query_bound_is_a_step() {
    let limits = Limits {
        queries: 3,
        ..Limits::default()
    };
    let (rewriting, _silent, namespace, zone) =
        escalating(|query| Some(flipped(query)), limits).await;
    let mut walk = traced(limits);

    let error = failure(asked_of(&namespace, &zone, &www(), &mut walk, None).await);

    assert!(
        matches!(error, IterationError::Spent(Bound::Queries)),
        "{error:?}"
    );
    assert_eq!(
        steps(&mut walk).last(),
        Some(&(
            rewriting.socket,
            UpstreamProtocol::Tcp,
            Outcome::Unusable,
            1
        ))
    );
    assert_eq!(
        hour(&namespace),
        (0, 3, 0),
        "the datagram, the silence and the stream"
    );
}

/// An escalation whose stream stays silent is a step with the outcome of its error, and the zone
/// ends as unanswered. Break: drop the record of the error of the escalation.
#[tokio::test]
async fn an_escalation_that_fails_is_a_step_with_its_error() {
    let (rewriting, _silent, namespace, zone) = escalating(|_| None, Limits::default()).await;
    let mut walk = traced(Limits::default());

    let error = failure(asked_of(&namespace, &zone, &www(), &mut walk, None).await);

    assert!(
        matches!(error, IterationError::Unresolvable { .. }),
        "{error:?}"
    );
    assert_eq!(
        steps(&mut walk).last(),
        Some(&(rewriting.socket, UpstreamProtocol::Tcp, Outcome::Timeout, 1))
    );
}

/// An escalation whose reply holds an alias that owns an address too is a reply the walk cannot
/// use, and the zone ends unwalkable, with that text. Break: leave the escalation out of the mark
/// of an unwalkable zone.
#[tokio::test]
async fn an_escalation_with_an_unwalkable_reply_ends_unwalkable() {
    let (rewriting, _silent, namespace, zone) = escalating(
        |query| {
            Some(wire(&answer(
                query,
                vec![
                    cname("www.example.com", "t.example.com"),
                    a("www.example.com", Ipv4Addr::new(198, 51, 100, 1)),
                    a("t.example.com", Ipv4Addr::new(198, 51, 100, 2)),
                ],
            )))
        },
        Limits::default(),
    )
    .await;
    let mut walk = traced(Limits::default());

    let error = failure(asked_of(&namespace, &zone, &www(), &mut walk, None).await);

    assert!(
        matches!(error, IterationError::Unwalkable { .. }),
        "{error:?}"
    );
    assert_eq!(
        error.to_string(),
        "no server of example.com. answered usefully, and one sent an alias chain that cannot be \
         walked"
    );
    assert_eq!(
        steps(&mut walk).last(),
        Some(&(
            rewriting.socket,
            UpstreamProtocol::Tcp,
            Outcome::Unusable,
            1
        ))
    );
}

/// An escalation whose reply walks more aliases than the bound ends the walk with that bound, and
/// its exchange is a step the walk could not use. Break: record the outcome of the reply as read,
/// in place of `unusable`, where the read ends the walk.
#[tokio::test]
async fn an_escalation_whose_reply_passes_the_alias_bound_ends_with_it() {
    let limits = Limits {
        aliases: 1,
        ..Limits::default()
    };
    let (rewriting, _silent, namespace, zone) = escalating(
        |query| {
            Some(wire(&answer(
                query,
                vec![
                    cname("www.example.com", "a.example.com"),
                    cname("a.example.com", "b.example.com"),
                    a("b.example.com", Ipv4Addr::new(198, 51, 100, 2)),
                ],
            )))
        },
        limits,
    )
    .await;
    let mut walk = traced(limits);

    let error = failure(asked_of(&namespace, &zone, &www(), &mut walk, None).await);

    assert!(
        matches!(error, IterationError::Spent(Bound::Aliases)),
        "{error:?}"
    );
    assert_eq!(
        error.to_string(),
        "the resolution reached its bound on aliases"
    );
    assert_eq!(
        steps(&mut walk).last(),
        Some(&(
            rewriting.socket,
            UpstreamProtocol::Tcp,
            Outcome::Unusable,
            1
        ))
    );
    assert_eq!(
        hour(&namespace),
        (0, 3, 0),
        "the datagram, the silence and the stream"
    );
}

/// The servers of a zone that each say nothing useful are asked in their order, each once, and
/// the zone ends as unanswered, with that text. Break: take the servers from the back of the
/// order.
#[tokio::test]
async fn servers_are_asked_in_their_order_and_each_once() {
    let mut servers = Vec::new();
    for _ in 0..3 {
        servers.push(Split::serve(Box::new(|_, query| Some(coded(query, Rcode::SERVFAIL)))).await);
    }
    let (namespace, zone) = held(
        &[
            ("ns1.example.com", 6, servers[0].socket),
            ("ns2.example.com", 3, servers[1].socket),
            ("ns3.example.com", 7, servers[2].socket),
        ],
        Limits::default(),
    );
    measured(&namespace);
    let mut walk = traced(Limits::default());

    let error = failure(asked_of(&namespace, &zone, &www(), &mut walk, None).await);

    assert_eq!(
        error.to_string(),
        "no server of example.com. answered usefully"
    );
    let servfail = Outcome::Code(Rcode::SERVFAIL);
    assert_eq!(
        steps(&mut walk),
        vec![
            (servers[0].socket, UpstreamProtocol::Udp, servfail, 1),
            (servers[1].socket, UpstreamProtocol::Udp, servfail, 1),
            (servers[2].socket, UpstreamProtocol::Udp, servfail, 1),
        ]
    );
}

/// The line of a server that did not answer keeps the target `resolver::iterate`, with the error
/// and the socket, wherever in the crate the step that writes it lives. Break: drop
/// `target: "resolver::iterate"` from that line, once it lives in the module of the steps of
/// `ask`.
#[tokio::test]
async fn the_line_of_a_server_that_did_not_answer_has_the_target_resolver_iterate() {
    let silent = Split::serve(Box::new(|_, _| None)).await;
    let (namespace, zone) = held(&[("ns1.example.com", 6, silent.socket)], Limits::default());
    let log = crate::scripted::logged(tracing::Level::DEBUG, async {
        let mut walk = traced(Limits::default());
        let _ = asked_of(&namespace, &zone, &www(), &mut walk, None).await;
    })
    .await;
    let line = log
        .lines()
        .find(|line| line.contains("name server did not answer"))
        .unwrap_or_else(|| panic!("no line of the silent server: {log}"));
    let tail = format!(
        "DEBUG resolver::iterate: name server did not answer error=no reply from {0} within the \
         timeout socket={0}",
        silent.socket
    );
    assert!(line.ends_with(&tail), "{line}");
}

/// An address with no datagram left for the question is not asked, and the walk counts the step
/// `initial` of the bound of an address. Break: count the step `case` there.
#[tokio::test]
async fn a_question_with_no_datagram_left_counts_the_initial_step() {
    let server = Split::serve(Box::new(|_, query| Some(answering(query)))).await;
    let (namespace, zone) = held(&[("ns1.example.com", 6, server.socket)], Limits::default());
    let mut walk = traced(Limits::default());
    let udp = Used::one(UpstreamProtocol::Udp);
    walk.spend_on(server.socket, &www().question, udp.and(udp).and(udp));
    let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
    let handle = recorder.handle();

    let asked = {
        let _local = metrics::set_default_local_recorder(&recorder);
        asked_of(&namespace, &zone, &www(), &mut walk, None).await
    };

    let error = failure(asked);
    assert!(
        matches!(error, IterationError::Unresolvable { .. }),
        "{error:?}"
    );
    assert_eq!(server.queries(), 0);
    assert_eq!(
        bound_series(&handle),
        ["dns_address_bound_total{step=\"initial\"} 1"]
    );
}

/// One permit of `events`: a query that came, or an end of a member that the walk saw. It waits
/// 10 s at most and panics past that, so a test whose event never comes fails rather than hangs.
async fn one(events: &Semaphore) {
    tokio::time::timeout(Duration::from_secs(10), events.acquire())
        .await
        .expect("an event that must come within 10 s")
        .unwrap()
        .forget();
}

/// `future`, which must end within 40 s, or the test fails rather than hangs.
async fn within<F: std::future::Future>(future: F) -> F::Output {
    tokio::time::timeout(Duration::from_secs(40), future)
        .await
        .expect("the walk ends within 40 s")
}

/// The zone of `lead` at ip(6) and `second` at ip(3), with the hedge on and measured so that
/// `ns1` leads and the hedge asks `ns2` after 30 ms. The client waits 15 s, past the 10 s of an
/// event, so no timeout of the client stands in for an event that never comes. It answers a
/// semaphore with one permit for each member of a hedge whose exchange ended, as the walk saw it.
fn hedged(lead: &Split, second: &Split) -> (Namespace, Delegation, Arc<Semaphore>) {
    let (mut namespace, zone) = held(
        &[
            ("ns1.example.com", 6, lead.socket),
            ("ns2.example.com", 3, second.socket),
        ],
        Limits::default(),
    );
    namespace.iteration = namespace.iteration.clone().with_hedge(true);
    namespace.iteration.client = UpstreamClient::new()
        .with_timeout(Duration::from_secs(15))
        .with_case_randomisation(true);
    let ends = Arc::new(Semaphore::new(0));
    namespace.iteration.member_ends = Some(Arc::clone(&ends));
    measured(&namespace);
    (namespace, zone, ends)
}

/// `ask` of the zone of [`hedged`], with 25 s to run, in a box as [`asked_of`] has it.
async fn hedged_ask(
    namespace: &Namespace,
    zone: &Delegation,
    walk: &mut Walk,
) -> Result<Heard, IterationError> {
    Box::pin(namespace.iteration.ask(
        walk,
        zone,
        &www(),
        Query::Whole,
        None,
        Instant::now() + Duration::from_secs(25),
    ))
    .await
}

/// The lead of a hedge stays shut, and its second half answers. The answer is heard from the
/// second, the second gets the sample of its exchange, the walk holds that the second was asked
/// the question, and the step of the answer names the socket of the second. Breaks: build the
/// step of the read with the socket of the lead. Sample the lead in place of the half that won.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_half_of_a_hedge_that_wins_is_heard_sampled_and_recorded() {
    let lead = Split::gated(Box::new(|_, query| Some(answering(query)))).await;
    let second = Split::gated(Box::new(|_, query| Some(answering(query)))).await;
    let (namespace, zone, _) = hedged(&lead, &second);
    let health = &namespace.iteration.health;
    let before = health.latency(IpAddr::V4(ip(3)));
    let mut walk = traced(Limits::default());

    let (heard, ()) = within(async {
        tokio::join!(hedged_ask(&namespace, &zone, &mut walk), async {
            one(&second.got).await;
            second.open();
        })
    })
    .await;

    assert_eq!(heard.map(|heard| heard.from).ok(), Some(IpAddr::V4(ip(3))));
    let after = health.latency(IpAddr::V4(ip(3)));
    assert!(after.is_some() && after != before, "{before:?} {after:?}");
    let socket = namespace.iteration.socket(IpAddr::V4(ip(3)));
    assert_eq!(socket, second.socket);
    assert!(walk.asked(socket, &www().question));
    let answered: Vec<_> = steps(&mut walk)
        .into_iter()
        .filter(|(.., outcome, _)| *outcome == Outcome::Answer)
        .map(|(socket, ..)| socket)
        .collect();
    assert_eq!(answered, vec![second.socket]);
}

/// Both halves of a hedge reply in another case. The lead, which the walk reads where no half is
/// useful, ends first, and the second after it. The server to escalate is the half that ended
/// first, the lead, so the stream goes to the lead, and it answers. Break: drop the escalation of
/// the half read from the booking of the halves (the stream goes to the second).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_read_half_of_a_hedge_that_ended_first_in_another_case_is_escalated() {
    let lead = Split::gated(Box::new(|over, query| match over {
        Over::Udp => Some(flipped(query)),
        Over::Tcp => Some(answering(query)),
    }))
    .await;
    let second = Split::gated(Box::new(|over, query| match over {
        Over::Udp => Some(flipped(query)),
        Over::Tcp => Some(answering(query)),
    }))
    .await;
    let (namespace, zone, ends) = hedged(&lead, &second);
    let mut walk = traced(Limits::default());

    let (heard, ()) = within(async {
        tokio::join!(hedged_ask(&namespace, &zone, &mut walk), async {
            one(&second.got).await;
            lead.open();
            one(&ends).await;
            second.open();
        })
    })
    .await;

    assert_eq!(heard.map(|heard| heard.from).ok(), Some(IpAddr::V4(ip(6))));
    assert_eq!((lead.counts().1 > 0, second.counts().1), (true, 0));
}

/// What the counts of the last hour hold of the walk of `namespace`: answered, failed, dropped.
fn hour(namespace: &Namespace) -> (u64, u64, u64) {
    super::last_hour::counted(&namespace.iteration)
}

/// A socket error counts as failed where the question left: a closed port answers it with a refusal
/// of the system. Where the system refuses the send, here to the broadcast address, nothing left
/// and nothing counts. The server sinks in the order in both. Breaks: count neither; count both.
#[tokio::test]
async fn a_socket_error_counts_where_the_question_left() {
    let unsendable = SocketAddr::from((Ipv4Addr::BROADCAST, 53));
    for (socket, failed) in [(crate::scripted::closed_udp(), 1), (unsendable, 0)] {
        let (namespace, zone) = held(&[("ns1.example.com", 6, socket)], Limits::default());
        let mut walk = traced(Limits::default());
        let error = failure(asked_of(&namespace, &zone, &www(), &mut walk, None).await);
        assert!(
            matches!(error, IterationError::Unresolvable { .. }),
            "{socket}: {error:?}"
        );
        assert_eq!(hour(&namespace), (0, failed, 0), "{socket}");
        let sampled = namespace.iteration.health.latency(IpAddr::V4(ip(6)));
        assert!(sampled.is_some(), "{socket}: it sinks");
    }
}

/// A server that reads the question over TCP and closes the connection failed. Break: count no
/// socket error.
#[tokio::test]
async fn a_peer_that_closes_after_the_question_counts_as_failed() {
    let asked = AtomicUsize::new(0);
    let server = FakeServer::serve(Box::new(move |query| {
        let mut message = reply(query, false);
        message.flags = message.flags.with_truncated(true);
        // The second query is the one over TCP. With no reply, the server drops the stream.
        (asked.fetch_add(1, Ordering::SeqCst) == 0).then_some(message)
    }))
    .await;
    let (namespace, zone) = held(&[("ns1.example.com", 6, server.socket)], Limits::default());
    let mut walk = traced(Limits::default());
    failure(asked_of(&namespace, &zone, &www(), &mut walk, None).await);
    assert_eq!(server.queries(), 2, "a datagram and a stream");
    assert_eq!(hour(&namespace), (0, 1, 0));
}

/// The timer that ends the wait of the escalation says whether it was a whole timeout or the
/// deadline of the walk. The clock moves past both before the walk runs again, so the time that
/// went by says nothing. The datagram in another case and the SERVFAIL beside it count in both
/// runs, and the stream only after a whole timeout. Break: read the time that went by.
#[tokio::test]
async fn a_late_task_still_tells_a_cut_wait_from_a_whole_one() {
    for (timeout, deadline, failed) in [(2, 30, 3), (30, 5, 2)] {
        let streamed = Arc::new(Semaphore::new(0));
        let came = Arc::clone(&streamed);
        let rewriting = Split::serve(Box::new(move |over, query| match over {
            Over::Udp => Some(flipped(query)),
            Over::Tcp => {
                came.add_permits(1);
                None
            }
        }))
        .await;
        let broken = Split::serve(Box::new(|_, query| Some(coded(query, Rcode::SERVFAIL)))).await;
        let (mut namespace, zone) = held(
            &[
                ("ns1.example.com", 6, rewriting.socket),
                ("ns2.example.com", 3, broken.socket),
            ],
            Limits::default(),
        );
        namespace.iteration.client = UpstreamClient::new()
            .with_timeout(Duration::from_secs(timeout))
            .with_case_randomisation(true);
        measured(&namespace);
        let mut walk = traced(Limits::default());
        let request = www();
        let ask = Box::pin(namespace.iteration.ask(
            &mut walk,
            &zone,
            &request,
            Query::Whole,
            None,
            Instant::now() + Duration::from_secs(deadline),
        ));
        let (asked, ()) = tokio::join!(ask, async {
            one(&streamed).await;
            tokio::time::pause();
            tokio::time::advance(Duration::from_secs(60)).await;
            tokio::time::resume();
        });
        failure(asked);
        assert_eq!(hour(&namespace), (0, failed, 0), "timeout {timeout} s");
    }
}

/// An exchange whose end is known counts where a bound of the walk ends the walk on it: a reply
/// with more aliases than the bound, and a truncated reply whose stream the bound on queries
/// withholds. With no query left at the start nothing is sent, and nothing counts. Break: leave the
/// walk before the count, at either bound.
#[tokio::test]
async fn a_reply_that_a_bound_ends_the_walk_on_counts_as_failed() {
    let aliases = |query: &Message<'_>| {
        wire(&answer(
            query,
            vec![
                cname("www.example.com", "a.example.com"),
                cname("a.example.com", "b.example.com"),
                a("b.example.com", Ipv4Addr::new(198, 51, 100, 2)),
            ],
        ))
    };
    let whole = Limits::default();
    let cases: [(Box<Wire>, Limits, Bound, u64); 3] = [
        (
            Box::new(move |_, query| Some(aliases(query))),
            Limits {
                aliases: 1,
                ..whole
            },
            Bound::Aliases,
            1,
        ),
        (
            Box::new(|_, query| Some(truncated(query))),
            Limits {
                queries: 1,
                ..whole
            },
            Bound::Queries,
            1,
        ),
        (
            Box::new(|_, query| Some(answering(query))),
            Limits {
                queries: 0,
                ..whole
            },
            Bound::Queries,
            0,
        ),
    ];
    for (table, limits, bound, failed) in cases {
        let server = Split::serve(table).await;
        let (namespace, zone) = held(&[("ns1.example.com", 6, server.socket)], limits);
        let mut walk = traced(limits);
        let error = failure(asked_of(&namespace, &zone, &www(), &mut walk, None).await);
        assert!(
            matches!(&error, IterationError::Spent(spent) if *spent == bound),
            "{error:?}"
        );
        assert_eq!(server.queries() as u64, failed, "{bound:?}");
        assert_eq!(hour(&namespace), (0, failed, 0), "{bound:?}");
        assert_eq!(
            namespace.iteration.health.latency(IpAddr::V4(ip(6))),
            None,
            "{bound:?}: no sample"
        );
    }
}

/// The two servers of a race both reply in another case, and the bound on refused replies ends the
/// walk on the one that lost. The end of the other is known too, so each counts as failed. Break:
/// leave the walk before the count of the reply that the race gave.
#[tokio::test]
async fn both_ends_of_a_race_count_where_the_refused_bound_ends_the_walk() {
    let rewriting = || Split::gated(Box::new(|_, query| Some(flipped(query))));
    let (first, second) = (rewriting().await, rewriting().await);
    let limits = Limits {
        refused: 1,
        ..Limits::default()
    };
    let (mut namespace, zone) = held(
        &[
            ("ns1.example.com", 6, first.socket),
            ("ns2.example.com", 3, second.socket),
        ],
        limits,
    );
    namespace.iteration = namespace.iteration.clone().with_hedge(true);
    namespace.iteration.client = UpstreamClient::new()
        .with_timeout(Duration::from_secs(20))
        .with_case_randomisation(true);
    let ends = Arc::new(Semaphore::new(0));
    namespace.iteration.member_ends = Some(Arc::clone(&ends));
    measured(&namespace);
    let mut walk = traced(limits);
    let request = www();
    let (asked, ()) = tokio::join!(
        asked_of(&namespace, &zone, &request, &mut walk, None),
        async {
            one(&second.got).await;
            first.open();
            one(&ends).await;
            second.open();
        }
    );
    let error = failure(asked);
    assert!(
        matches!(error, IterationError::Spent(Bound::Refused)),
        "{error:?}"
    );
    assert_eq!((first.queries(), second.queries()), (1, 1));
    assert_eq!(hour(&namespace), (0, 2, 0));
}

/// Long beside an exchange on loopback, so a time that holds it shows.
const SLOW_CHECK: Duration = Duration::from_secs(1);

/// A recorder that takes 50 ms for each count of a query below the root, which the walk writes
/// between the end of an exchange and the read of its reply. The check of the client subnet takes
/// [`SLOW_CHECK`] where it counts a server that does not take the option.
struct SlowRecorder;

impl metrics::Recorder for SlowRecorder {
    fn describe_counter(
        &self,
        _: metrics::KeyName,
        _: Option<metrics::Unit>,
        _: metrics::SharedString,
    ) {
    }
    fn describe_gauge(
        &self,
        _: metrics::KeyName,
        _: Option<metrics::Unit>,
        _: metrics::SharedString,
    ) {
    }
    fn describe_histogram(
        &self,
        _: metrics::KeyName,
        _: Option<metrics::Unit>,
        _: metrics::SharedString,
    ) {
    }
    fn register_counter(&self, key: &metrics::Key, _: &metrics::Metadata<'_>) -> metrics::Counter {
        if key.name() == crate::telemetry::BELOW_ROOT_QUERIES {
            std::thread::sleep(Duration::from_millis(50));
        }
        if key.name() == crate::telemetry::ECS_UNSUPPORTED {
            std::thread::sleep(SLOW_CHECK);
        }
        metrics::Counter::noop()
    }
    fn register_gauge(&self, _: &metrics::Key, _: &metrics::Metadata<'_>) -> metrics::Gauge {
        metrics::Gauge::noop()
    }
    fn register_histogram(
        &self,
        _: &metrics::Key,
        _: &metrics::Metadata<'_>,
    ) -> metrics::Histogram {
        metrics::Histogram::noop()
    }
}

/// The band of the one answer that `namespace` counted is the one of the last step of `walk`, and
/// the time of that step.
fn timed(namespace: &Namespace, walk: &mut Walk, protocol: UpstreamProtocol) -> Duration {
    let path = walk.take_path();
    let step = path.steps().last().unwrap();
    assert_eq!((step.protocol, step.outcome), (protocol, Outcome::Answer));
    let mut bands = [0; tadoru_core::bands::BANDS];
    bands[tadoru_core::bands::band_of(i64::try_from(step.elapsed.as_micros()).unwrap())] = 1;
    let counted = namespace.iteration.last_hour(Instant::now()).unwrap();
    assert_eq!(counted.times, bands.into(), "{:?}", step.elapsed);
    step.elapsed
}

/// The time of the escalation in the counts is the one of its step: both end with the exchange, and
/// the work on the reply is in neither, the check of the client subnet included. Where the question
/// goes again without the option, both end with that retry. Break: read the clock again for the
/// count, or after the check.
#[tokio::test]
async fn the_time_of_an_escalation_ends_with_its_exchange() {
    let retried = Duration::from_millis(100);
    for (request, refuses) in [
        (www(), false),
        (with_subnet(), false),
        (with_subnet(), true),
    ] {
        let (_rewriting, _silent, namespace, zone) = escalating(
            move |query| {
                let carries = query
                    .edns
                    .as_ref()
                    .is_some_and(|edns| edns.client_subnet().is_some());
                if refuses && carries {
                    let mut message = reply(query, false);
                    message.edns = None;
                    message.set_rcode(Rcode::FORMERR);
                    return Some(wire(&message));
                }
                if refuses {
                    std::thread::sleep(retried);
                }
                Some(answering(query))
            },
            Limits::default(),
        )
        .await;
        let mut walk = traced(Limits::default());
        let heard = {
            let _local = metrics::set_default_local_recorder(&SlowRecorder);
            asked_of(&namespace, &zone, &request, &mut walk, None).await
        };
        assert_eq!(heard.map(|heard| heard.from).ok(), Some(IpAddr::V4(ip(6))));
        let took = timed(&namespace, &mut walk, UpstreamProtocol::Tcp);
        assert!(took < SLOW_CHECK, "{took:?}, refuses {refuses}");
        assert!(!refuses || took >= retried, "{took:?} ends with the retry");
    }
}

/// The same for the first exchange with a server, which is over UDP.
#[tokio::test]
async fn the_check_of_the_subnet_is_in_no_time_of_a_first_exchange() {
    let server = Split::serve(Box::new(|_, query| Some(answering(query)))).await;
    let (namespace, zone) = held(&[("ns1.example.com", 6, server.socket)], Limits::default());
    let mut walk = traced(Limits::default());
    let heard = {
        let _local = metrics::set_default_local_recorder(&SlowRecorder);
        asked_of(&namespace, &zone, &with_subnet(), &mut walk, None).await
    };
    assert_eq!(heard.map(|heard| heard.from).ok(), Some(IpAddr::V4(ip(6))));
    let took = timed(&namespace, &mut walk, UpstreamProtocol::Udp);
    assert!(took < SLOW_CHECK, "{took:?}");
}
