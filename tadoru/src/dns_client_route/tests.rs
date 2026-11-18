//! The task of the DNS client: the rule, the acceptance, the cleanup of the permit, the drain and
//! the supervisor. Only the network part is given by a test, and the decision, the acceptance, the
//! cleanup and the register of the sockets are those of production (review CT-P-003). Each wait has
//! a bound: a paused clock that only `advance` or an idle runtime moves, or five seconds that fail
//! rather than hang.

use super::*;

mod exit;
mod lookups;
mod route;

use std::net::SocketAddr;
use std::sync::Mutex;

use api::dns_client::{
    Answered, DnsClientActor, DnsClientControl, DnsClientOutcome, DnsClientQuery, DnsClientReply,
    NotAsked,
};
#[cfg(debug_assertions)]
use resolver::dns_client::Closes;
use resolver::dns_client::Timeout;
use serde_json::json;
use tadoru_core::destination::{Refusal, Unsendable};

/// The request of `body`, checked as the route checks it.
fn request(body: serde_json::Value) -> DnsClientRequest {
    serde_json::from_value::<DnsClientQuery>(body)
        .unwrap()
        .check()
        .unwrap()
}

/// A question of `name` to `server`, over UDP.
fn to(server: &str, name: &str) -> DnsClientRequest {
    request(json!({"server": server, "name": name}))
}

fn actor() -> DnsClientActor {
    DnsClientActor::account("operator")
}

/// The reply of `query` to its first attempt: the query with QR set, which answers it.
fn reply_of(query: &ClientQuery, transport: Transport) -> ClientReply {
    let sent = query.first().unwrap();
    let mut octets = sent.octets().to_vec();
    octets[2] |= 0x80;
    let answer = sent.judge(&octets).unwrap();
    ClientReply::single(Attempt::new(
        transport,
        AttemptOutcome::Answered(answer),
        Duration::from_micros(900),
    ))
}

/// The sockets that the fake network part holds open, which the test closes by dropping them. The
/// hook of the register is there in a debug build alone.
#[cfg(debug_assertions)]
type Held = Arc<Mutex<Vec<Closes>>>;
#[cfg(not(debug_assertions))]
type Held = Arc<Mutex<Vec<()>>>;

/// A network part that answers each query at once, and by the name of its question:
/// `hold.test.` registers a socket first and keeps it in `held`, `panic.test.` registers one and
/// panics, `wait.test.` registers one and waits for `go`, and `never.test.` never ends.
fn fake(
    held: &Held,
    go: &Arc<tokio::sync::Semaphore>,
) -> impl Fn(Network) -> std::pin::Pin<Box<dyn Future<Output = ClientReply> + Send>>
+ Clone
+ Send
+ Sync
+ 'static {
    let (held, go) = (Arc::clone(held), Arc::clone(go));
    move |network: Network| {
        let (held, go) = (Arc::clone(&held), Arc::clone(&go));
        Box::pin(async move {
            let name = network.query.question.name().to_string();
            // The hook of the register is there in a debug build alone, and the tests that need
            // a held socket are too.
            let hold = || {
                #[cfg(not(debug_assertions))]
                let _ = (&held, &network.lingering);
                #[cfg(debug_assertions)]
                held.lock()
                    .unwrap()
                    .push(network.lingering.hold_for_tests());
            };
            match name.as_str() {
                "hold.test." => hold(),
                "panic.test." => {
                    hold();
                    panic!("a network part that panics");
                }
                "wait.test." => {
                    hold();
                    let _ = go.acquire().await;
                }
                "never.test." => std::future::pending::<()>().await,
                "sentinel.test." => return sentinel(&network.query),
                "retried.test." => return retried(&network.query),
                _ => {}
            }
            let transport = network.query.server.protocol().transport();
            reply_of(&network.query, transport)
        })
    }
}

/// A lookup that finds no host name: NXDOMAIN for each type.
fn nowhere(
    _: Name<'static>,
    _: RecordType,
) -> std::pin::Pin<Box<dyn Future<Output = Lookup> + Send>> {
    Box::pin(async {
        Lookup::Answered {
            rcode: dns_proto::Rcode::NXDOMAIN,
            answers: Vec::new(),
            authorities: Vec::new(),
            timed_out: false,
        }
    })
}

/// The deadline of a resolution where a test does not care: the longest that the setting takes, so
/// the cut of a lookup is its `timeout_ms`.
fn far() -> Duration {
    Duration::from_secs(10)
}

/// A task with `listeners` in its list, and the fake network part. The snapshot is the start's.
fn started(
    listeners: Vec<DnsListener>,
) -> (
    DnsClientControl,
    watch::Sender<Arc<[DnsListener]>>,
    Held,
    Arc<tokio::sync::Semaphore>,
) {
    started_with(listeners, Arc::new(config::Live::starting()))
}

/// The same, on `live`.
fn started_with(
    listeners: Vec<DnsListener>,
    live: Arc<config::Live>,
) -> (
    DnsClientControl,
    watch::Sender<Arc<[DnsListener]>>,
    Held,
    Arc<tokio::sync::Semaphore>,
) {
    let (control, asks) = DnsClientControl::channel();
    let (publish, reader) = watch::channel(Arc::<[DnsListener]>::from(listeners));
    let held: Held = Arc::default();
    let go = Arc::new(tokio::sync::Semaphore::new(0));
    let asking = Asking {
        live,
        listeners: reader,
        transports: Transports::new(resolver::SocketBudget::new(8)),
    };
    tokio::spawn(answer_with(asking, asks, nowhere, far, fake(&held, &go)));
    (control, publish, held, go)
}

/// The answer of `asked`, converted as the handler converts it.
async fn converted(asked: Result<Answered, NotAsked>) -> DnsClientReply {
    match asked {
        Ok(Answered::Asked {
            reply,
            permit,
            deadline,
        }) => reply.convert(deadline, permit).await.unwrap(),
        other => panic!("not asked: {other:?}"),
    }
}

/// Ask `request` until the permit is free, for five seconds at most.
async fn ask_when_free(
    control: &DnsClientControl,
    request: impl Fn() -> DnsClientRequest,
) -> Result<Answered, NotAsked> {
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    loop {
        match control.ask(request(), actor()).await {
            Err(NotAsked::Busy) => {
                assert!(
                    std::time::Instant::now() < deadline,
                    "the permit did not come back in five seconds"
                );
                tokio::task::yield_now().await;
            }
            asked => return asked,
        }
    }
}

/// A dispatcher that keeps what is logged at `INFO` and above on this thread, and its reader. A
/// second dispatcher stays alive for the test binary, so a callsite that another test's thread
/// meets first is still wanted here (decision 607, `crates/config/src/zones.rs`).
pub(super) fn capture() -> (tracing::subscriber::DefaultGuard, impl Fn() -> String) {
    #[derive(Clone, Default)]
    struct Kept(Arc<Mutex<Vec<u8>>>);
    impl std::io::Write for Kept {
        fn write(&mut self, buffer: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buffer);
            Ok(buffer.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Kept {
        type Writer = Self;
        fn make_writer(&'a self) -> Self::Writer {
            self.clone()
        }
    }
    static SECOND: std::sync::LazyLock<tracing::Dispatch> = std::sync::LazyLock::new(|| {
        tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default())
    });
    std::sync::LazyLock::force(&SECOND);
    let kept = Kept::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(kept.clone())
        .with_ansi(false)
        .with_max_level(tracing::Level::INFO)
        .finish();
    let guard = tracing::subscriber::set_default(subscriber);
    let read = move || String::from_utf8_lossy(&kept.0.lock().unwrap()).into_owned();
    (guard, read)
}

/// The UDP listener of this server at `address`.
fn udp_at(address: &str) -> DnsListener {
    DnsListener {
        address: address.parse().unwrap(),
        transport: Transport::Udp,
    }
}

/// A loopback address that no listener holds is refused with its rule, and nothing is charged:
/// after sixty more refusals, a query that the rule takes is accepted. Break: charge the window
/// before the rule (the query after the refusals is `Rate`).
#[tokio::test]
async fn a_refused_target_charges_nothing() {
    let (control, _publish, _held, _go) = started(Vec::new());
    for _ in 0..=DnsClientControl::PLACES {
        let asked = control.ask(to("127.0.0.1:5353", "a.test"), actor()).await;
        let Ok(Answered::Refused(refused)) = asked else {
            panic!("not refused: {asked:?}");
        };
        assert_eq!(
            refused,
            vec![RefusedAddress {
                address: "127.0.0.1".parse().unwrap(),
                refusal: Refusal::Address(Unsendable::Loopback),
            }]
        );
    }
    let answered = converted(control.ask(to("192.0.2.53", "a.test"), actor()).await).await;
    assert_eq!(answered.outcome, DnsClientOutcome::Answered);
}

/// A loopback address passes where a listener of this server holds it for the transport of the
/// attempt, and only then. Break: ignore the transport of the listener.
#[tokio::test]
async fn the_listeners_of_this_server_pass_for_their_own_transport() {
    let tcp = DnsListener {
        address: "127.0.0.1:5353".parse().unwrap(),
        transport: Transport::Tcp,
    };
    let (control, publish, _held, _go) = started(vec![tcp]);
    let asked = control.ask(to("127.0.0.1:5353", "a.test"), actor()).await;
    assert!(matches!(asked, Ok(Answered::Refused(_))), "{asked:?}");
    publish.send_replace(Arc::from([udp_at("127.0.0.1:5353")]));
    let answered = converted(control.ask(to("127.0.0.1:5353", "a.test"), actor()).await).await;
    assert_eq!(answered.outcome, DnsClientOutcome::Answered);
    assert_eq!(answered.server.address, Some("127.0.0.1".parse().unwrap()));
}

/// An entry with three addresses is asked at the first that the rule takes. Break: ask the first
/// address of the entry.
#[tokio::test]
async fn the_first_allowed_address_is_asked() {
    let (control, _publish, _held, _go) = started(Vec::new());
    let entry = request(json!({
        "server": "tls://dns.example (127.0.0.1, 169.254.0.9, 192.0.2.7)",
        "name": "a.test",
    }));
    let answered = converted(control.ask(entry, actor()).await).await;
    assert_eq!(answered.server.address, Some("192.0.2.7".parse().unwrap()));
    assert_eq!(answered.server.port, 853);
    assert_eq!(
        answered.server.certificate_name.as_deref(),
        Some("dns.example")
    );
}

/// A network part that panics with a socket of its query open. The handler gets `Failed`, and the
/// permit stays taken while the socket is open: a second ask is `Busy`. Once it closes, the next
/// query is answered. Break: drop the share of the cleanup before the wait for the register (the
/// second ask is answered).
#[cfg(debug_assertions)]
#[tokio::test]
async fn the_permit_outlives_a_panic_while_a_socket_is_open() {
    let (control, _publish, held, _go) = started(Vec::new());
    let (_guard, read) = capture();
    let asked = control.ask(to("192.0.2.53", "panic.test"), actor()).await;
    assert_eq!(asked.unwrap_err(), NotAsked::Failed);
    assert_eq!(held.lock().unwrap().len(), 1, "the socket was registered");
    tokio::time::timeout(Duration::from_secs(5), async {
        while !read().contains("a query of the DNS client failed") {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the line of the panic within five seconds");
    let busy = control.ask(to("192.0.2.53", "a.test"), actor()).await;
    assert_eq!(busy.unwrap_err(), NotAsked::Busy);
    assert!(!read().contains("a network part that panics"), "{}", read());
    held.lock().unwrap().clear();
    let answered = converted(ask_when_free(&control, || to("192.0.2.53", "a.test")).await).await;
    assert_eq!(answered.outcome, DnsClientOutcome::Answered);
}

/// A handler that goes away after the acceptance leaves the query to the task, which ends it and
/// writes its line. The permit stays taken while a socket of the query is open, and comes back once
/// it closes. Break: the same as above, or write the line only where the handler still waits
/// (review CT-A-005).
#[cfg(debug_assertions)]
#[tokio::test]
async fn the_permit_outlives_a_handler_that_goes_away() {
    let (control, _publish, held, go) = started(Vec::new());
    let (_guard, read) = capture();
    let handler = {
        let control = control.clone();
        tokio::spawn(async move { control.ask(to("192.0.2.53", "wait.test"), actor()).await })
    };
    tokio::time::timeout(Duration::from_secs(5), async {
        while held.lock().unwrap().is_empty() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the network part starts within five seconds");
    handler.abort();
    assert!(handler.await.unwrap_err().is_cancelled());
    go.add_permits(1);
    // The query ends with nobody waiting for it, and writes its line all the same.
    tokio::time::timeout(Duration::from_secs(5), async {
        while !read().contains("a query of the DNS client ended") {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the line of the query within five seconds");
    let line = read();
    assert!(line.contains("name=wait.test."), "{line}");
    assert!(line.contains("outcome=\"answered\""), "{line}");
    let busy = control.ask(to("192.0.2.53", "a.test"), actor()).await;
    assert_eq!(busy.unwrap_err(), NotAsked::Busy);
    held.lock().unwrap().clear();
    let answered = converted(ask_when_free(&control, || to("192.0.2.53", "a.test")).await).await;
    assert_eq!(answered.outcome, DnsClientOutcome::Answered);
}

/// A socket that stays open past the deadline and ten seconds: one warning at that moment and no
/// earlier, the permit still taken a minute later with no second warning, and free once the
/// socket closes. On a paused clock that only `advance` moves, because nothing here parks. Break:
/// give the permit back at the warning, or warn before its time.
#[cfg(debug_assertions)]
#[tokio::test(start_paused = true)]
async fn a_socket_that_stays_open_warns_once_and_keeps_the_permit() {
    let (control, _publish, held, _go) = started(Vec::new());
    let (_guard, read) = capture();
    let warning = "a socket of a query of the DNS client is still open";
    let Ok(Answered::Asked { deadline, .. }) =
        control.ask(to("192.0.2.53", "hold.test"), actor()).await
    else {
        panic!("not asked");
    };
    let settle = || async {
        for _ in 0..20 {
            tokio::task::yield_now().await;
        }
    };
    tokio::time::advance(deadline + DRAIN_WARNING - Instant::now() - Duration::from_millis(1))
        .await;
    settle().await;
    assert!(!read().contains(warning), "{}", read());
    tokio::time::advance(Duration::from_millis(1)).await;
    settle().await;
    assert_eq!(read().matches(warning).count(), 1, "{}", read());
    tokio::time::advance(Duration::from_secs(60)).await;
    settle().await;
    let busy = control.ask(to("192.0.2.53", "a.test"), actor()).await;
    assert_eq!(busy.unwrap_err(), NotAsked::Busy);
    assert_eq!(read().matches(warning).count(), 1, "{}", read());
    held.lock().unwrap().clear();
    settle().await;
    let free = control.ask(to("192.0.2.53", "a.test"), actor()).await;
    assert!(matches!(free, Ok(Answered::Asked { .. })), "{free:?}");
}

/// A network part that never ends is ended by the backstop at the deadline: `timeout` with no
/// attempt and the problem of the backstop, and an error line. Break: take the backstop away (the
/// handler waits until the deadline and a second, and gives `Late`).
#[tokio::test(start_paused = true)]
async fn the_backstop_ends_a_query_at_its_deadline() {
    let (control, _publish, _held, _go) = started(Vec::new());
    let (_guard, read) = capture();
    let answered = converted(control.ask(to("192.0.2.53", "never.test"), actor()).await).await;
    assert_eq!(answered.outcome, DnsClientOutcome::Timeout);
    assert!(answered.attempts.is_empty());
    assert!(answered.message.is_none());
    assert_eq!(answered.problem.as_deref(), Some(NOT_ENDED));
    assert_eq!(answered.server.address, Some("192.0.2.53".parse().unwrap()));
    assert!(read().contains("did not end by its deadline"), "{}", read());
}

/// A panic of the task of an ask, before its acceptance and after it, before the network part
/// starts. Each gives the line of the supervisor with no message of the panic, the handler gets
/// `Failed`, and the next query is answered. Break: spawn each ask with no supervisor (no line).
#[tokio::test]
async fn a_panic_of_the_task_of_an_ask_is_logged_and_the_next_query_runs() {
    let (control, _publish, _held, _go) = started(Vec::new());
    let (_guard, read) = capture();
    for at in [Trip::BeforeAccept, Trip::AfterAccept] {
        let before = read().matches("a query of the DNS client failed").count();
        let name = at.name().trim_end_matches('.');
        let asked = ask_when_free(&control, || to("192.0.2.53", name)).await;
        assert_eq!(asked.unwrap_err(), NotAsked::Failed);
        tokio::time::timeout(Duration::from_secs(5), async {
            while read().matches("a query of the DNS client failed").count() == before {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the line of the supervisor within five seconds");
        assert!(!read().contains("trips the task"), "{}", read());
        let answered =
            converted(ask_when_free(&control, || to("192.0.2.53", "a.test")).await).await;
        assert_eq!(answered.outcome, DnsClientOutcome::Answered);
    }
}

/// The attempts as the answer shows them, for each outcome. Break: map `Tls` to `http`, lose
/// `dropped_datagrams`, or give a DoH answer no status.
#[tokio::test]
async fn each_attempt_keeps_its_fields() {
    let target = ClientTarget::parse("192.0.2.53", None).unwrap();
    let server = ClientServer::pinned(&target, "192.0.2.53".parse().unwrap()).unwrap();
    let one = |outcome: AttemptOutcome, transport: Transport| {
        let reply = ClientReply::single(
            Attempt::new(transport, outcome, Duration::from_micros(1500))
                .with_handshake(Duration::from_micros(700))
                .with_dropped_datagrams(2)
                .with_age(30),
        );
        serde_json::to_value(attempt_of(reply.attempts().next().unwrap())).unwrap()
    };
    assert_eq!(
        one(
            AttemptOutcome::Tls(String::from("bad certificate")),
            Transport::Tls
        ),
        json!({"transport": "tls", "outcome": "tls", "problem": "TLS failed: bad certificate",
               "handshake_us": 700, "elapsed_us": 1500, "age": 30})
    );
    assert_eq!(
        one(
            AttemptOutcome::Http {
                status: 302,
                content_type: Some(String::from("text/html")),
            },
            Transport::Https,
        ),
        json!({"transport": "https", "outcome": "http",
               "problem": "the HTTP reply has the status 302 and the type text/html, not 200 with application/dns-message",
               "handshake_us": 700, "elapsed_us": 1500, "status": 302, "content_type": "text/html", "age": 30})
    );
    assert_eq!(
        one(AttemptOutcome::Timeout(Timeout::Silent), Transport::Udp),
        json!({"transport": "udp", "outcome": "timeout", "problem": "no reply came back in time",
               "handshake_us": 700, "elapsed_us": 1500, "dropped_datagrams": 2, "age": 30})
    );
    let query = client_query(&to("192.0.2.53", "a.test"), server.clone());
    let doh = reply_of(&query, Transport::Https);
    let shown = serde_json::to_value(attempt_of(doh.attempts().next().unwrap())).unwrap();
    assert_eq!(shown["status"], 200);
    assert!(shown.get("content_type").is_none(), "{shown}");
    assert!(shown.get("problem").is_none(), "{shown}");
    let size = query.first().unwrap().octets().len();
    assert_eq!(shown["size"], size);
    // A query that did not answer keeps the outcome of its attempt.
    let refused = ClientReply::single(Attempt::new(
        Transport::Tcp,
        AttemptOutcome::Refused {
            address: "192.0.2.53".parse().unwrap(),
            refusal: Refusal::Address(Unsendable::Loopback),
        },
        Duration::ZERO,
    ));
    let permit = ();
    let shown = unconverted(server_of(&server), &refused)
        .convert(Instant::now() + Duration::from_secs(1), permit)
        .await
        .unwrap();
    assert_eq!(shown.outcome, DnsClientOutcome::Refused);
    assert!(shown.message.is_none());
}

/// The server of a host name that was not looked up: no address, the name, the port and the path
/// of the target. Break: give it an address, or drop the path.
#[test]
fn a_host_name_shows_its_name_and_no_address() {
    let target = ClientTarget::parse("https://dns.example/dns-query", None).unwrap();
    let shown = serde_json::to_value(named_server(&target, &[])).unwrap();
    assert_eq!(
        shown,
        json!({"port": 443, "certificate_name": "dns.example", "path": "/dns-query",
               "host_name": "dns.example", "resolved": []})
    );
    let plain = ClientTarget::parse("dns.example", None).unwrap();
    let shown = serde_json::to_value(named_server(&plain, &[])).unwrap();
    assert_eq!(
        shown,
        json!({"port": 53, "host_name": "dns.example", "resolved": []})
    );
}

/// The answer of `query` with the flag bits of `flags` set beside QR, over UDP.
fn answered_with(query: &ClientQuery, flags: u8) -> Attempt {
    let sent = query.first().unwrap();
    let mut octets = sent.octets().to_vec();
    octets[2] |= 0x80 | flags;
    let answer = sent.judge(&octets).unwrap();
    Attempt::new(
        Transport::Udp,
        AttemptOutcome::Answered(answer),
        Duration::from_micros(1),
    )
}

/// Each outcome of an attempt through `attempt_of`, and through `unconverted` and `convert`, as
/// the route answers it, and the retried pair of a UDP answer with TC and a TCP timeout (review
/// CT-A-004). Break: map one `Unanswered` arm or one `outcome_of` arm to another word, or take the
/// message of the retry in place of the UDP answer that it did not replace.
#[tokio::test]
async fn each_outcome_reaches_the_answer_as_its_word() {
    let target = ClientTarget::parse("192.0.2.53", None).unwrap();
    let server = ClientServer::pinned(&target, "192.0.2.53".parse().unwrap()).unwrap();
    let query = client_query(&to("192.0.2.53", "a.test"), server.clone());
    let attempt = |outcome| Attempt::new(Transport::Tcp, outcome, Duration::from_micros(5));
    let rows = [
        (
            answered_with(&query, 0),
            "answered",
            DnsClientOutcome::Answered,
        ),
        (
            attempt(AttemptOutcome::Timeout(Timeout::Silent)),
            "timeout",
            DnsClientOutcome::Timeout,
        ),
        (
            attempt(AttemptOutcome::Unreachable(
                std::io::ErrorKind::ConnectionRefused,
            )),
            "unreachable",
            DnsClientOutcome::Unreachable,
        ),
        (
            attempt(AttemptOutcome::Refused {
                address: "192.0.2.53".parse().unwrap(),
                refusal: Refusal::Address(Unsendable::Loopback),
            }),
            "refused",
            DnsClientOutcome::Refused,
        ),
        (
            attempt(AttemptOutcome::Tls(String::from("a reason"))),
            "tls",
            DnsClientOutcome::Tls,
        ),
        (
            attempt(AttemptOutcome::Http {
                status: 404,
                content_type: None,
            }),
            "http",
            DnsClientOutcome::Http,
        ),
        (
            attempt(AttemptOutcome::Malformed(
                resolver::dns_client::Broken::NotResponse,
            )),
            "malformed",
            DnsClientOutcome::Malformed,
        ),
        (
            attempt(AttemptOutcome::Local(
                resolver::dns_client::Local::NoSocketsLeft { limit: 1 },
            )),
            "local",
            DnsClientOutcome::Local,
        ),
    ];
    for (attempt, word, outcome) in rows {
        let shown = serde_json::to_value(attempt_of(&attempt)).unwrap();
        assert_eq!(shown["outcome"], word, "{shown}");
        let answered = outcome == DnsClientOutcome::Answered;
        assert_eq!(shown.get("problem").is_none(), answered, "{shown}");
        let reply = unconverted(server_of(&server), &ClientReply::single(attempt))
            .convert(Instant::now() + Duration::from_secs(5), ())
            .await
            .unwrap();
        assert_eq!(reply.outcome, outcome, "{word}");
        assert_eq!(reply.message.is_some(), answered, "{word}");
        assert!(reply.problem.is_none(), "{word}: {:?}", reply.problem);
        assert_eq!(reply.attempts.len(), 1);
    }
    // A UDP answer with TC, and a retry over TCP that timed out: the answer is the UDP one.
    let retried = ClientReply::retried(
        answered_with(&query, 0x02),
        attempt(AttemptOutcome::Timeout(Timeout::Silent)),
    )
    .unwrap();
    let reply = unconverted(server_of(&server), &retried)
        .convert(Instant::now() + Duration::from_secs(5), ())
        .await
        .unwrap();
    assert_eq!(reply.outcome, DnsClientOutcome::Answered);
    let words: Vec<_> = reply
        .attempts
        .iter()
        .map(|attempt| serde_json::to_value(attempt.outcome).unwrap())
        .collect();
    assert_eq!(words, vec![json!("answered"), json!("timeout")]);
    let transports: Vec<_> = reply
        .attempts
        .iter()
        .map(|attempt| serde_json::to_value(attempt.transport).unwrap())
        .collect();
    assert_eq!(transports, vec![json!("udp"), json!("tcp")]);
    let message = reply.message.expect("the UDP answer with TC");
    assert!(message.flags.tc, "the message is the UDP answer with TC");
}

/// A server of this test on loopback over UDP, which answers each query with its own octets and QR
/// set, and its address.
async fn echo_over_udp() -> SocketAddr {
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = socket.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buffer = [0; 4096];
        while let Ok((length, from)) = socket.recv_from(&mut buffer).await {
            buffer[2] |= 0x80;
            let _ = socket.send_to(&buffer[..length], from).await;
        }
    });
    address
}

/// The whole task with the real `ask`: a server of the test on loopback, in the list as a UDP
/// listener of this server, answers, and the message comes back with its time.
#[tokio::test]
async fn the_real_ask_answers_over_udp() {
    let address = echo_over_udp().await;
    let (control, asks) = DnsClientControl::channel();
    let (_publish, reader) = watch::channel(Arc::<[DnsListener]>::from([DnsListener {
        address,
        transport: Transport::Udp,
    }]));
    let asking = Asking {
        live: Arc::new(config::Live::starting()),
        listeners: reader,
        transports: Transports::new(resolver::SocketBudget::new(8)),
    };
    tokio::spawn(answer(asking, pipeline::DnsService::new(), asks));
    let answered = converted(
        control
            .ask(to(&address.to_string(), "a.test"), actor())
            .await,
    )
    .await;
    assert_eq!(answered.outcome, DnsClientOutcome::Answered, "{answered:?}");
    assert_eq!(answered.attempts.len(), 1);
    assert!(answered.message.is_some());
}

/// Over DoQ, whose socket can outlive its answer, on a budget of one socket. Each query waits for
/// the permit, and none finds the socket of the one before still open. Tests above hold the order
/// without timing. This one shows the real drain in use.
#[tokio::test]
async fn the_real_ask_over_quic_never_runs_out_of_its_one_socket() {
    let peer = resolver::testing::Peer::over_quic(|query| {
        let mut reply = query.to_vec();
        reply[2] |= 0x80;
        reply
    })
    .await;
    let (control, asks) = DnsClientControl::channel();
    let (_publish, reader) = watch::channel(Arc::<[DnsListener]>::from([DnsListener {
        address: peer.socket,
        transport: Transport::Quic,
    }]));
    let clients = resolver::TlsClients::new(peer.roots.clone()).unwrap();
    let asking = Asking {
        live: Arc::new(config::Live::starting()),
        listeners: reader,
        transports: Transports::new(resolver::SocketBudget::new(1)).with_tls(&clients),
    };
    tokio::spawn(answer(asking, pipeline::DnsService::new(), asks));
    let server = format!(
        "quic://{}:{} (127.0.0.1)",
        resolver::testing::Peer::NAME,
        peer.socket.port()
    );
    for round in 0..20 {
        let asked = ask_when_free(&control, || {
            request(json!({"server": server, "name": "a.test"}))
        })
        .await;
        let answered = converted(asked).await;
        assert_eq!(
            answered.outcome,
            DnsClientOutcome::Answered,
            "round {round}: {answered:?}"
        );
    }
}

/// Over HTTP/3, through the task of the binary, against a resolver of `h3` on loopback that the
/// rule passes as a listener of `h3` of this server: the attempt answers with the status 200 and
/// the transport `h3`, and on a budget of one socket each query finds the socket of the one before
/// closed (11.05 task 21). Break: the status of an answer for `Https` alone.
#[tokio::test]
async fn the_real_ask_over_http3_answers_with_its_status() {
    let peer = resolver::testing::Peer::over_http3(|query| {
        let mut reply = query.to_vec();
        reply[2] |= 0x80;
        reply
    })
    .await;
    let (control, asks) = DnsClientControl::channel();
    let (_publish, reader) = watch::channel(Arc::<[DnsListener]>::from([DnsListener {
        address: peer.socket,
        transport: Transport::Http3,
    }]));
    let clients = resolver::TlsClients::new(peer.roots.clone()).unwrap();
    let asking = Asking {
        live: Arc::new(config::Live::starting()),
        listeners: reader,
        transports: Transports::new(resolver::SocketBudget::new(1)).with_tls(&clients),
    };
    tokio::spawn(answer(asking, pipeline::DnsService::new(), asks));
    let server = format!(
        "h3://{}:{}/dns-query (127.0.0.1)",
        resolver::testing::Peer::NAME,
        peer.socket.port()
    );
    for round in 0..3 {
        let asked = ask_when_free(&control, || {
            request(json!({"server": server, "name": "a.test"}))
        })
        .await;
        let answered = converted(asked).await;
        assert_eq!(
            answered.outcome,
            DnsClientOutcome::Answered,
            "round {round}: {answered:?}"
        );
        let attempt = &answered.attempts[0];
        assert_eq!(
            attempt.transport,
            api::dns_client::DnsClientTransport::Http3
        );
        assert_eq!(attempt.status, Some(200), "round {round}");
    }
}

/// The three texts from outside the code that an attempt can carry, each its own sentinel: the
/// reason of TLS, the content type of an HTTP reply, and the text of h2 for a broken rule of
/// HTTP/2.
const SENTINELS: [&str; 3] = ["SENTINEL-TLS", "SENTINEL-TYPE", "SENTINEL-H2"];

/// A query with three attempts is not something `ClientReply` holds, so the sentinels go in the
/// retried pair of UDP with TC and TCP, and in one attempt of each kind elsewhere: this gives the
/// UDP attempt an answer with TC, and the TCP retry the reason of TLS. The others come through
/// `logged_problem` directly.
fn sentinel(query: &ClientQuery) -> ClientReply {
    let first = truncated(query);
    let retry = Attempt::new(
        Transport::Tcp,
        AttemptOutcome::Tls(String::from(SENTINELS[0])),
        Duration::from_micros(2),
    );
    ClientReply::retried(first, retry).unwrap()
}

/// The answer of a UDP attempt to `query`, with TC set.
fn truncated(query: &ClientQuery) -> Attempt {
    let sent = query.first().unwrap();
    let mut octets = sent.octets().to_vec();
    octets[2] |= 0x82;
    let answer = sent.judge(&octets).unwrap();
    Attempt::new(
        Transport::Udp,
        AttemptOutcome::Answered(answer),
        Duration::from_micros(1),
    )
}

/// A UDP answer with TC, and a retry over TCP that timed out.
fn retried(query: &ClientQuery) -> ClientReply {
    let retry = Attempt::new(
        Transport::Tcp,
        AttemptOutcome::Timeout(Timeout::Silent),
        Duration::from_micros(3),
    );
    ClientReply::retried(truncated(query), retry).unwrap()
}

/// A live configuration with `store_names` as given.
fn live_with(store_names: bool) -> config::Snapshot {
    let raw: config::raw::Server =
        toml::from_str(&format!("store_names = {store_names}\n")).unwrap();
    let server = config::Server::validate(raw, std::path::Path::new("server.toml")).unwrap();
    let starting = config::Live::starting().snapshot();
    config::Snapshot::new(
        starting.revision + 1,
        starting.node.clone(),
        server,
        config::Blocking::default(),
        config::clients::Checked::default(),
        std::collections::BTreeMap::new(),
        Arc::default(),
    )
}

/// No sentinel reaches a line, with `store_names` on or off, and the answer of the route keeps the
/// reason whole. Break: write the `Display` of each outcome in the line (review CT-P-001).
#[tokio::test]
async fn no_text_from_outside_reaches_a_line() {
    for store_names in [true, false] {
        let live = Arc::new(config::Live::new(live_with(store_names)));
        let (control, _publish, _held, _go) = started_with(Vec::new(), live);
        let (_guard, read) = capture();
        let answered = converted(
            control
                .ask(to("192.0.2.53", "sentinel.test"), actor())
                .await,
        )
        .await;
        let shown = serde_json::to_string(&answered).unwrap();
        assert!(shown.contains(SENTINELS[0]), "{shown}");
        tokio::time::timeout(Duration::from_secs(5), async {
            while !read().contains("a query of the DNS client ended") {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the line within five seconds");
        let line = read();
        for sentinel in SENTINELS {
            assert!(!line.contains(sentinel), "{store_names}: {line}");
        }
        assert_eq!(line.contains("TLS failed"), store_names, "{line}");
    }
    let http = AttemptOutcome::Http {
        status: 503,
        content_type: Some(String::from(SENTINELS[1])),
    };
    let h2 = AttemptOutcome::Malformed(Broken::Http(String::from(SENTINELS[2])));
    for outcome in [http, h2] {
        let logged = logged_problem(&outcome);
        assert!(
            SENTINELS.iter().all(|sentinel| !logged.contains(sentinel)),
            "{logged}"
        );
        assert!(
            SENTINELS
                .iter()
                .any(|sentinel| outcome.to_string().contains(sentinel))
        );
    }
}

/// Each row of the allowlist. Break: drop the status of `http`, or write the reason of an unsent
/// query.
#[test]
fn each_problem_is_logged_as_its_row_says() {
    let unsent = resolver::dns_client::Unsent::NotUdp;
    let rows = [
        (
            AttemptOutcome::Timeout(Timeout::Silent),
            "no reply came back in time",
        ),
        (
            AttemptOutcome::Timeout(Timeout::AfterDropped {
                count: std::num::NonZeroU32::new(2).unwrap(),
                last: Broken::Http(String::from("h2 says")),
            }),
            "no reply that answers came back in time, 2 datagrams were dropped, and the last one broke a rule: the reply broke a rule of HTTP/2",
        ),
        (
            AttemptOutcome::Unreachable(std::io::ErrorKind::ConnectionRefused),
            "the server cannot be reached: connection refused",
        ),
        (
            AttemptOutcome::Refused {
                address: "127.0.0.1".parse().unwrap(),
                refusal: Refusal::Address(Unsendable::Loopback),
            },
            "the rule of the target refuses the address: 127.0.0.1",
        ),
        (AttemptOutcome::Tls(String::from("a name")), "TLS failed"),
        (
            AttemptOutcome::Http {
                status: 302,
                content_type: None,
            },
            "the HTTP reply has the status 302, not 200 with application/dns-message",
        ),
        (
            AttemptOutcome::Malformed(Broken::Id { sent: 1, got: 2 }),
            "the reply has the ID 2, and the query had the ID 1",
        ),
        (
            AttemptOutcome::Local(Local::Unsent(unsent)),
            "the query was not sent",
        ),
        (
            AttemptOutcome::Local(Local::NoSocketsLeft { limit: 4 }),
            "the 4 sockets of the server for upstream queries are in use",
        ),
    ];
    for (outcome, logged) in rows {
        let line = logged_problem(&outcome);
        assert!(line.starts_with(logged), "{outcome:?}: {line}");
    }
}

/// The line of a query holds the name of the question and the host of the target only while
/// `store_names` is on, as the snapshot says when the line is written. A query that starts with it
/// on and ends after a revision that turns it off writes no name. Break: read `store_names` at the
/// acceptance.
#[cfg(debug_assertions)]
#[tokio::test]
async fn the_line_follows_store_names_as_it_is_written() {
    let live = Arc::new(config::Live::new(live_with(true)));
    let (control, _publish, held, go) = started_with(Vec::new(), Arc::clone(&live));
    let (_guard, read) = capture();
    let entry =
        |name: &str| request(json!({"server": "tls://dns.example (192.0.2.53)", "name": name}));
    converted(control.ask(entry("hold.test"), actor()).await).await;
    held.lock().unwrap().clear();
    let wait_for_lines = |count: usize| {
        let read = &read;
        async move {
            tokio::time::timeout(Duration::from_secs(5), async {
                while read().matches("a query of the DNS client ended").count() < count {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("the line within five seconds");
        }
    };
    wait_for_lines(1).await;
    assert!(read().contains("name=hold.test."), "{}", read());
    assert!(read().contains("host=\"dns.example\""), "{}", read());
    let handler = {
        let control = control.clone();
        tokio::spawn(async move {
            ask_when_free(&control, || {
                request(json!({"server": "tls://dns.example (192.0.2.53)", "name": "wait.test"}))
            })
            .await
        })
    };
    tokio::time::timeout(Duration::from_secs(5), async {
        while held.lock().unwrap().is_empty() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the network part starts within five seconds");
    live.publish(live_with(false));
    go.add_permits(1);
    converted(handler.await.unwrap()).await;
    wait_for_lines(2).await;
    let second = read();
    let second = second
        .lines()
        .filter(|line| line.contains("ended"))
        .nth(1)
        .unwrap()
        .to_owned();
    assert!(!second.contains("wait.test"), "{second}");
    assert!(!second.contains("dns.example"), "{second}");
    assert!(!second.contains("problems"), "{second}");
    assert!(second.contains("outcome=\"answered\""), "{second}");
}

/// A refused target writes its warning with each address and its rule, and the name only while
/// `store_names` is on. Break: leave the line out.
#[tokio::test]
async fn a_refused_target_writes_its_warning() {
    for store_names in [true, false] {
        let live = Arc::new(config::Live::new(live_with(store_names)));
        let (control, _publish, _held, _go) = started_with(Vec::new(), live);
        let (_guard, read) = capture();
        let asked = control
            .ask(to("127.0.0.1:5353", "refused.test"), actor())
            .await;
        assert!(matches!(asked, Ok(Answered::Refused(_))), "{asked:?}");
        let line = read();
        assert!(line.contains("the DNS client refused a target"), "{line}");
        assert!(line.contains("127.0.0.1 is loopback"), "{line}");
        assert!(line.contains("actor=\"operator\""), "{line}");
        assert_eq!(line.contains("refused.test"), store_names, "{line}");
    }
}

/// A query that starts with names off writes no name, though a revision turns them on while it
/// runs: the line reads names as the query started and as the line is written, and names only
/// for both (Zeus decision 708, review CN-A-001). Break: drop the start from `names_now`.
#[cfg(debug_assertions)]
#[tokio::test]
async fn a_line_names_nothing_that_was_asked_while_names_were_off() {
    let live = Arc::new(config::Live::new(live_with(false)));
    let (control, _publish, held, go) = started_with(Vec::new(), Arc::clone(&live));
    let (_guard, read) = capture();
    let handler = {
        let control = control.clone();
        tokio::spawn(async move {
            ask_when_free(&control, || {
                request(json!({"server": "tls://dns.example (192.0.2.53)", "name": "wait.test"}))
            })
            .await
        })
    };
    tokio::time::timeout(Duration::from_secs(5), async {
        while held.lock().unwrap().is_empty() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the network part starts within five seconds");
    live.publish(live_with(true));
    go.add_permits(1);
    converted(handler.await.unwrap()).await;
    held.lock().unwrap().clear();
    tokio::time::timeout(Duration::from_secs(5), async {
        while !read().contains("a query of the DNS client ended") {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the line within five seconds");
    let line = read();
    assert!(line.contains("outcome=\"answered\""), "{line}");
    assert!(!line.contains("wait.test"), "{line}");
    assert!(!line.contains("dns.example"), "{line}");
}

/// Each of the two lines names its question for names on at the start and now alone, of the four
/// pairs (Zeus decision 708, review CR-P-005). The positive control is the pair of two ons. Break:
/// read `store_names` of the moment of the line alone.
#[test]
fn each_line_names_its_question_for_both_ons_alone() {
    let asked = to("192.0.2.53", "pair.test");
    let address: IpAddr = "127.0.0.1".parse().unwrap();
    let refusal = destination::client_allowed(address, 53, Transport::Udp, &[], &[]).unwrap_err();
    let shown = DnsClientServer {
        address: Some("192.0.2.53".parse().unwrap()),
        port: 53,
        certificate_name: None,
        path: None,
        host_name: Some(String::from("host.pair.test")),
        resolved: Vec::new(),
    };
    for (start, now) in [(false, false), (false, true), (true, false), (true, true)] {
        let live = config::Live::new(live_with(now));
        let (_guard, read) = capture();
        log_refused(
            &live,
            start,
            &asked,
            &actor(),
            &[RefusedAddress { address, refusal }],
        );
        let ended = Ended {
            server: &shown,
            outcome: "answered",
            attempts: &[],
            refused: None,
            elapsed: Duration::from_millis(3),
        };
        log_ended(&live, start, &asked, &actor(), &ended);
        let lines = read();
        assert_eq!(lines.lines().count(), 2, "{lines}");
        for line in lines.lines() {
            assert_eq!(
                line.contains("pair.test"),
                start && now,
                "{start} then {now}: {line}"
            );
        }
    }
}

/// Each attempt counts once by its transport and outcome: a retry over TCP counts two. A refusal,
/// the backstop and a host name count nothing. Break: count the query in place of each attempt.
#[test]
fn each_attempt_counts_once() {
    let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
    let handle = recorder.handle();
    metrics::with_local_recorder(&recorder, || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .start_paused(true)
            .build()
            .unwrap();
        runtime.block_on(async {
            let (control, _publish, _held, _go) = started(Vec::new());
            converted(control.ask(to("192.0.2.53", "retried.test"), actor()).await).await;
            let refused = control.ask(to("127.0.0.1:5353", "a.test"), actor()).await;
            assert!(matches!(refused, Ok(Answered::Refused(_))));
            converted(control.ask(to("192.0.2.53", "never.test"), actor()).await).await;
            let named = request(json!({"server": "dns.example", "name": "a.test"}));
            converted(ask_when_free(&control, || named.clone()).await).await;
            for _ in 0..20 {
                tokio::task::yield_now().await;
            }
        });
    });
    let text = handle.render();
    let counted: Vec<&str> = text
        .lines()
        .filter(|line| line.starts_with("dns_client_attempts_total"))
        .collect();
    assert_eq!(counted.len(), 2, "{text}");
    for wanted in [
        r#"transport="udp",outcome="answered"} 1"#,
        r#"transport="tcp",outcome="timeout"} 1"#,
    ] {
        assert!(counted.iter().any(|line| line.ends_with(wanted)), "{text}");
    }
}
