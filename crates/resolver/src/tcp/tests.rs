//! Tests of the `tcp://` pool: plain TCP servers on loopback that the tests drive by hand, and no
//! wait that decides an outcome by time alone.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicUsize, Ordering};

use dns_proto::{Class, Name, Question, RecordType};
use tokio::io::AsyncReadExt;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;

use super::*;
use crate::allowance::{Allowance, Used};
use crate::connections::{IDLE_LIMIT, SWEEP_EVERY};
use crate::dot::tests::{read_frame, write_frame};
use crate::request::Request;
use crate::upstream::Upstream;
use crate::{SocketBudget, UpstreamClient};

/// `running`, under a limit, so a test that waits on a server which never hears from the client
/// fails rather than hangs.
async fn within<F: std::future::Future>(running: F) -> F::Output {
    tokio::time::timeout(Duration::from_secs(10), running)
        .await
        .expect("the test waited past its limit")
}

/// Poll `holds` until it is true, under the limit of [`within`].
async fn until(holds: impl Fn() -> bool) {
    within(async {
        while !holds() {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    })
    .await;
}

fn soon() -> Instant {
    Instant::now() + Duration::from_secs(5)
}

/// The write limit of the tests.
const LIMIT: Duration = Duration::from_secs(5);

/// A plain TCP server on loopback. Each connection it accepts arrives on `streams`, with the
/// address of the client, and the test answers on it by hand.
struct Server {
    address: UpstreamAddress,
    streams: mpsc::UnboundedReceiver<(TcpStream, SocketAddr)>,
    accepted: Arc<AtomicUsize>,
}

async fn server() -> Server {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let at = listener.local_addr().unwrap();
    let (sender, streams) = mpsc::unbounded_channel();
    let accepted = Arc::new(AtomicUsize::new(0));
    let counting = Arc::clone(&accepted);
    tokio::spawn(async move {
        while let Ok(accepted) = listener.accept().await {
            counting.fetch_add(1, Ordering::SeqCst);
            let _ = sender.send(accepted);
        }
    });
    Server {
        address: Upstream::tcp([at]).addresses()[0].clone(),
        streams,
        accepted,
    }
}

impl Server {
    fn accepted(&self) -> usize {
        self.accepted.load(Ordering::SeqCst)
    }

    async fn next(&mut self) -> (TcpStream, SocketAddr) {
        within(self.streams.recv()).await.unwrap()
    }
}

/// Answer every frame of `stream` with `respond` of it, until it ends.
fn serve(mut stream: TcpStream) {
    tokio::spawn(async move {
        while let Some(query) = read_frame(&mut stream).await {
            write_frame(&mut stream, &respond(&query)).await;
        }
    });
}

/// The query as a response: the QR bit set, and the rest as it came, its question included.
fn respond(query: &[u8]) -> Vec<u8> {
    let mut reply = query.to_vec();
    reply[2] |= 0x80;
    reply
}

/// A query for `q<n>.example. A`, with ID 0. The connection writes its own.
fn query(n: u8) -> Vec<u8> {
    let mut bytes = vec![0, 0, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
    let label = format!("q{n}");
    bytes.push(u8::try_from(label.len()).unwrap());
    bytes.extend_from_slice(label.as_bytes());
    bytes.extend_from_slice(b"\x07example\x00\x00\x01\x00\x01");
    bytes
}

fn tcp() -> Tcp {
    Tcp::new(Outbound::default())
}

fn plenty() -> SocketBudget {
    SocketBudget::default()
}

/// Ask `query` on `tcp`, with a `Sends` of its own.
async fn ask(
    tcp: &Tcp,
    address: &UpstreamAddress,
    query: &[u8],
    budget: &SocketBudget,
) -> Result<Answer, UpstreamError> {
    let sends = Sends::default();
    tcp.ask(
        address,
        Way::direct(),
        query,
        soon(),
        LIMIT,
        budget,
        &sends,
        BoundStep::Initial,
    )
    .await
}

/// The connection that `tcp` holds open for `address`.
fn connection(tcp: &Tcp, address: &UpstreamAddress) -> StreamConnection {
    tcp.streams
        .pool
        .open_of(&Key::of(UpstreamProtocol::Tcp, address, Way::direct()))
        .expect("an open connection")
}

/// Spawn `ask` of `query`, for a test that drives the server while it waits.
fn spawn_ask(
    tcp: &Tcp,
    address: &UpstreamAddress,
    query: Vec<u8>,
    budget: &SocketBudget,
) -> tokio::task::JoinHandle<Result<Answer, UpstreamError>> {
    let (tcp, address, budget) = (tcp.clone(), address.clone(), budget.clone());
    tokio::spawn(async move { ask(&tcp, &address, &query, &budget).await })
}

fn assert_echo(answer: &Answer, query: &[u8]) {
    assert_eq!(answer.bytes[..2], answer.id.to_be_bytes());
    assert_eq!(answer.bytes[2..], respond(query)[2..]);
}

/// Two queries go out on one connection before either answer, with an ID each. The server
/// answers the second first, and each query gets its own answer. Break: draw one ID for each
/// connection.
#[tokio::test]
async fn two_queries_at_once_share_one_connection_with_an_id_each() {
    let mut server = server().await;
    let tcp = tcp();
    let budget = plenty();
    let (one, two) = (query(1), query(2));
    let first = spawn_ask(&tcp, &server.address, one.clone(), &budget);
    let second = spawn_ask(&tcp, &server.address, two.clone(), &budget);
    let (mut stream, _) = server.next().await;
    let a = within(read_frame(&mut stream)).await.unwrap();
    let b = within(read_frame(&mut stream)).await.unwrap();
    assert_ne!(a[..2], b[..2], "two queries in flight shared an ID");
    write_frame(&mut stream, &respond(&b)).await;
    write_frame(&mut stream, &respond(&a)).await;
    assert_echo(&within(first).await.unwrap().unwrap(), &one);
    assert_echo(&within(second).await.unwrap().unwrap(), &two);
    assert_eq!(server.accepted(), 1);
}

/// A query dropped after its write keeps its ID until its late answer, which reaches nobody. The
/// next query on the connection gets its own answer. Break: free the ID at the drop.
#[tokio::test]
async fn a_dropped_query_keeps_its_id_and_its_late_answer_reaches_nobody() {
    let mut server = server().await;
    let tcp = tcp();
    let budget = plenty();
    let dropped = spawn_ask(&tcp, &server.address, query(1), &budget);
    let (mut stream, _) = server.next().await;
    let late = within(read_frame(&mut stream)).await.unwrap();
    dropped.abort();
    let _ = dropped.await;
    let held = connection(&tcp, &server.address);
    let id = u16::from_be_bytes([late[0], late[1]]);
    assert_eq!(held.ids(), [id], "the dropped query freed its ID");
    let next = query(2);
    let asking = spawn_ask(&tcp, &server.address, next.clone(), &budget);
    let frame = within(read_frame(&mut stream)).await.unwrap();
    write_frame(&mut stream, &respond(&late)).await;
    write_frame(&mut stream, &respond(&frame)).await;
    assert_echo(&within(asking).await.unwrap().unwrap(), &next);
    until(|| held.ids().is_empty()).await;
    assert_eq!(server.accepted(), 1);
}

/// Sixteen queries that a race settled, each dropped after its write, keep a live connection
/// before their deadline, and the seventeenth goes out on it. The control: sixteen drops that no
/// race settled drain it, and the next query opens a second connection. Break: count settled
/// entries in `abandoned`.
#[tokio::test]
async fn settled_losers_keep_the_connection_and_abandoned_ones_drain_it() {
    for settled in [true, false] {
        let mut server = server().await;
        let tcp = tcp();
        let budget = plenty();
        let (mut stream, frames) = {
            let mut losers = Vec::new();
            for n in 0..16 {
                let sends = Arc::new(Sends::default());
                let (tcp, address, budget, held) = (
                    tcp.clone(),
                    server.address.clone(),
                    budget.clone(),
                    Arc::clone(&sends),
                );
                let task = tokio::spawn(async move {
                    tcp.ask(
                        &address,
                        Way::direct(),
                        &query(n),
                        soon(),
                        LIMIT,
                        &budget,
                        &held,
                        BoundStep::Initial,
                    )
                    .await
                });
                losers.push((sends, task));
            }
            let (mut stream, _) = server.next().await;
            let mut frames = Vec::new();
            for _ in 0..16 {
                frames.push(within(read_frame(&mut stream)).await.unwrap());
            }
            for (sends, task) in losers {
                if settled {
                    sends.settle();
                }
                task.abort();
                let _ = task.await;
            }
            (stream, frames)
        };
        let next = query(20);
        let asking = spawn_ask(&tcp, &server.address, next.clone(), &budget);
        match settled {
            true => {
                let frame = within(read_frame(&mut stream)).await.unwrap();
                write_frame(&mut stream, &respond(&frame)).await;
                assert_echo(&within(asking).await.unwrap().unwrap(), &next);
                assert_eq!(
                    server.accepted(),
                    1,
                    "settled losers drained the connection"
                );
            }
            false => {
                let (fresh, _) = server.next().await;
                serve(fresh);
                assert_echo(&within(asking).await.unwrap().unwrap(), &next);
                assert_eq!(server.accepted(), 2, "sixteen abandoned entries kept it");
            }
        }
        drop(frames);
    }
}

/// A connection that breaks with a query out, before it answered anything, fails that query with
/// nothing sent again, and the next query opens a new connection. The server resets the stream,
/// as a dead peer does. Break: send again after every loss.
#[tokio::test]
async fn a_new_connection_that_breaks_fails_its_query_and_the_next_reconnects() {
    let mut server = server().await;
    let tcp = tcp();
    let budget = plenty();
    let sends = Sends::default();
    let asking = {
        let (tcp, address, budget) = (tcp.clone(), server.address.clone(), budget.clone());
        async move {
            tcp.ask(
                &address,
                Way::direct(),
                &query(1),
                soon(),
                LIMIT,
                &budget,
                &sends,
                BoundStep::Initial,
            )
            .await
            .map(|_| ())
            .map_err(|error| (error.label(), sends.used().on(UpstreamProtocol::Tcp)))
        }
    };
    let breaking = async {
        let (mut stream, _) = server.next().await;
        within(read_frame(&mut stream)).await.unwrap();
        #[allow(deprecated)]
        stream.set_linger(Some(Duration::ZERO)).unwrap();
        drop(stream);
    };
    let (asked, ()) = within(async { tokio::join!(asking, breaking) }).await;
    assert_eq!(asked, Err(("connection_lost", 1)));
    let next = query(2);
    let asking = spawn_ask(&tcp, &server.address, next.clone(), &budget);
    let (fresh, _) = server.next().await;
    serve(fresh);
    assert_echo(&within(asking).await.unwrap().unwrap(), &next);
    assert_eq!(server.accepted(), 2);
}

/// A connection that answered before and then closes with a query out sends that query once more
/// on a new connection, and both sends count over TCP alone (reviews TF-P-005, TF-P-010). Break:
/// send nothing again after a loss, or take the resend over TLS.
#[tokio::test]
async fn a_warm_connection_that_closes_sends_its_query_again_once() {
    let mut server = server().await;
    let tcp = tcp();
    let budget = plenty();
    let first = spawn_ask(&tcp, &server.address, query(1), &budget);
    let (mut stream, _) = server.next().await;
    let frame = within(read_frame(&mut stream)).await.unwrap();
    write_frame(&mut stream, &respond(&frame)).await;
    within(first).await.unwrap().unwrap();
    let sends = Sends::default();
    let second = query(2);
    let address = server.address.clone();
    let asking = tcp.ask(
        &address,
        Way::direct(),
        &second,
        soon(),
        LIMIT,
        &budget,
        &sends,
        BoundStep::Initial,
    );
    let closing = async {
        within(read_frame(&mut stream)).await.unwrap();
        drop(stream);
        let (fresh, _) = server.next().await;
        serve(fresh);
    };
    let (answer, ()) = within(async { tokio::join!(asking, closing) }).await;
    assert_echo(&answer.unwrap(), &second);
    assert_eq!(sends.used().on(UpstreamProtocol::Tcp), 2);
    assert_eq!(sends.used().on(UpstreamProtocol::Tls), 0);
    assert_eq!(server.accepted(), 2);
}

/// A connection that the server closed after its answer is open again for the next query, which
/// moves once and counts one query. Break: fail a query that finds its connection closed.
#[tokio::test]
async fn a_connection_that_the_server_closed_is_opened_again() {
    let mut server = server().await;
    let tcp = tcp();
    let budget = plenty();
    let first = spawn_ask(&tcp, &server.address, query(1), &budget);
    let (mut stream, _) = server.next().await;
    let frame = within(read_frame(&mut stream)).await.unwrap();
    write_frame(&mut stream, &respond(&frame)).await;
    within(first).await.unwrap().unwrap();
    let held = connection(&tcp, &server.address);
    drop(stream);
    until(|| held.is_closed()).await;
    let sends = Sends::default();
    let next = query(2);
    let address = server.address.clone();
    let asking = tcp.ask(
        &address,
        Way::direct(),
        &next,
        soon(),
        LIMIT,
        &budget,
        &sends,
        BoundStep::Initial,
    );
    let serving = async {
        let (fresh, _) = server.next().await;
        serve(fresh);
    };
    let (answer, ()) = within(async { tokio::join!(asking, serving) }).await;
    assert_echo(&answer.unwrap(), &next);
    assert_eq!(sends.count(), 1);
    assert_eq!(server.accepted(), 2);
}

/// An idle connection stays open before the idle limit and closes at the sweep after it, and its
/// socket goes back to the budget. Break: `<=` for `<` in the sweep.
#[tokio::test]
async fn an_idle_connection_closes_at_its_limit_and_not_before() {
    let mut server = server().await;
    let tcp = tcp();
    // The sweep task of the pool is not wanted here: the test sweeps by hand.
    tcp.sweeping.call_once(|| {});
    let budget = SocketBudget::new(1);
    let first = spawn_ask(&tcp, &server.address, query(1), &budget);
    let (mut stream, _) = server.next().await;
    let frame = within(read_frame(&mut stream)).await.unwrap();
    write_frame(&mut stream, &respond(&frame)).await;
    within(first).await.unwrap().unwrap();
    tokio::time::pause();
    tokio::time::advance(IDLE_LIMIT - Duration::from_secs(1)).await;
    tcp.streams.pool.sweep();
    assert!(
        tcp.is_open(&server.address, Way::direct()),
        "closed before its limit"
    );
    tokio::time::advance(Duration::from_secs(1)).await;
    tcp.streams.pool.sweep();
    assert!(
        !tcp.is_open(&server.address, Way::direct()),
        "open past its limit"
    );
    tokio::time::resume();
    let mut rest = [0u8; 1];
    assert_eq!(within(stream.read(&mut rest)).await.unwrap(), 0);
    until(|| budget.acquire().is_ok()).await;
}

/// A client made outside a runtime starts the sweep of its pool at its first query. With no call
/// to the sweep, the connection closes once the idle limit and a sweep period passed, and its
/// socket goes back to the budget (review TF-P-007). Break: no sweep start in `Tcp::ask`.
#[test]
fn the_first_query_starts_the_sweep_of_a_pool_made_outside_a_runtime() {
    let tcp = tcp();
    let budget = SocketBudget::new(1);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let mut server = server().await;
        let first = spawn_ask(&tcp, &server.address, query(1), &budget);
        let (mut stream, _) = server.next().await;
        let frame = within(read_frame(&mut stream)).await.unwrap();
        write_frame(&mut stream, &respond(&frame)).await;
        within(first).await.unwrap().unwrap();
        tokio::time::pause();
        tokio::time::advance(IDLE_LIMIT + SWEEP_EVERY).await;
        tokio::time::resume();
        let mut rest = [0u8; 1];
        assert_eq!(within(stream.read(&mut rest)).await.unwrap(), 0);
        until(|| budget.acquire().is_ok()).await;
    });
}

/// Ask on `tcp` 16 queries that no race settled, and drop each after its write, while `live`
/// waits on the connection: it drains with a query still on it.
async fn drain_beside(
    tcp: &Tcp,
    address: &UpstreamAddress,
    budget: &SocketBudget,
    stream: &mut TcpStream,
) {
    let mut losers = Vec::new();
    for n in 0..16 {
        losers.push(spawn_ask(tcp, address, query(100 + n), budget));
    }
    for _ in 0..16 {
        within(read_frame(stream)).await.unwrap();
    }
    for task in losers {
        task.abort();
        let _ = task.await;
    }
}

/// With a budget of one socket, a connection that drains while a query still waits on it refuses
/// the next query, and the move of that query finds no socket: `NoSocketsLeft`, and the key is not
/// down. Once the last query left, the connection closes, its socket goes back, and the next query
/// opens a new connection (review TF-P-003). Break: mark the key down at `NoSocketsLeft`.
#[tokio::test]
async fn a_drain_with_a_live_query_refuses_a_move_until_the_query_left() {
    let mut server = server().await;
    let tcp = tcp();
    let budget = SocketBudget::new(1);
    let live_query = query(1);
    let live = spawn_ask(&tcp, &server.address, live_query.clone(), &budget);
    let (mut stream, _) = server.next().await;
    let live_frame = within(read_frame(&mut stream)).await.unwrap();
    drain_beside(&tcp, &server.address, &budget, &mut stream).await;
    let refused = ask(&tcp, &server.address, &query(2), &budget)
        .await
        .unwrap_err();
    assert_eq!(refused.label(), "no_sockets_left", "{refused}");
    let again = ask(&tcp, &server.address, &query(3), &budget)
        .await
        .unwrap_err();
    assert_eq!(
        again.label(),
        "no_sockets_left",
        "the key went down: {again}"
    );
    write_frame(&mut stream, &respond(&live_frame)).await;
    assert_echo(&within(live).await.unwrap().unwrap(), &live_query);
    until(|| budget.acquire().is_ok()).await;
    let next = query(4);
    let asking = spawn_ask(&tcp, &server.address, next.clone(), &budget);
    let (fresh, _) = server.next().await;
    serve(fresh);
    assert_echo(&within(asking).await.unwrap().unwrap(), &next);
    assert_eq!(server.accepted(), 2);
}

/// With a budget of one socket, a connection that drained with no query on it closed, and the
/// move of the next query waits for the release of its socket rather than fail. Break: no wait
/// for the release in `open`.
#[tokio::test]
async fn a_closed_drained_connection_gives_its_socket_to_the_move() {
    let mut server = server().await;
    let tcp = tcp();
    let budget = SocketBudget::new(1);
    let first = spawn_ask(&tcp, &server.address, query(1), &budget);
    let (mut stream, _) = server.next().await;
    let frame = within(read_frame(&mut stream)).await.unwrap();
    write_frame(&mut stream, &respond(&frame)).await;
    within(first).await.unwrap().unwrap();
    drain_beside(&tcp, &server.address, &budget, &mut stream).await;
    let next = query(2);
    let asking = spawn_ask(&tcp, &server.address, next.clone(), &budget);
    let (fresh, _) = server.next().await;
    serve(fresh);
    assert_echo(&within(asking).await.unwrap().unwrap(), &next);
    assert_eq!(server.accepted(), 2);
}

/// What one exchange of the client asks.
fn request() -> Request<'static> {
    Request::new(Question {
        name: Name::parse(b"\x07example\x03com\x00", 0)
            .unwrap()
            .0
            .into_owned(),
        qtype: RecordType::A,
        qclass: Class::IN,
    })
}

/// A server that answers every frame of every connection, and counts its connections.
async fn answering() -> Server {
    let mut server = server().await;
    let mut streams = std::mem::replace(&mut server.streams, mpsc::unbounded_channel().1);
    tokio::spawn(async move {
        while let Some((stream, _)) = streams.recv().await {
            serve(stream);
        }
    });
    server
}

/// Through the client, two questions to a `tcp://` upstream share one connection, and two to the
/// path of the stream after a truncated datagram open one each (the control). Break: send the
/// per-query path to the pool, or the pooled one to `query_tcp`.
#[tokio::test]
async fn a_tcp_upstream_reuses_its_connection_and_the_stream_path_does_not() {
    let server = answering().await;
    let at = server.address.socket();
    let client = UpstreamClient::new();
    for upstream in [Upstream::tcp([at]), Upstream::tcp([at])] {
        within(client.resolve(&request(), &upstream)).await.unwrap();
    }
    assert_eq!(server.accepted(), 1);
    for upstream in [Upstream::tcp_per_query([at]), Upstream::tcp_per_query([at])] {
        within(client.resolve(&request(), &upstream)).await.unwrap();
    }
    assert_eq!(server.accepted(), 3);
}

/// A client with no encrypted transport and a budget of one socket: its open `tcp://` connection
/// counts as connected while the budget is full, and serves the next query (review TF-P-002).
/// Break: return false in `is_connected` where the client has no encrypted transports.
#[tokio::test]
async fn an_open_tcp_connection_is_connected_with_no_encrypted_transport() {
    let server = answering().await;
    let at = server.address.socket();
    let client = UpstreamClient::new().with_max_sockets(1);
    let upstream = Upstream::tcp([at]);
    assert!(client.encrypted().is_none());
    assert!(!client.is_connected(&upstream));
    within(client.resolve(&request(), &upstream)).await.unwrap();
    assert!(
        client.budget().acquire().is_err(),
        "the connection holds the one socket"
    );
    assert!(client.is_connected(&upstream));
    assert!(!client.is_connected(&Upstream::tcp_per_query([at])));
    within(client.resolve(&request(), &upstream)).await.unwrap();
    assert_eq!(server.accepted(), 1);
}

/// A TCP query takes the allowance of TCP alone: refused where TCP has none left, with nothing
/// asked, and sent where TLS has none. A refusal of a step of the case sequence is counted under
/// `case` (review TF-P-005). Break: take the permit over another protocol, or under `Initial`.
#[tokio::test]
async fn a_tcp_query_spends_the_allowance_of_tcp_under_its_step() {
    let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
    let handle = recorder.handle();
    let _recorder = metrics::set_default_local_recorder(&recorder);
    let server = answering().await;
    let tcp = tcp();
    let budget = plenty();
    let spent = |slot: usize| {
        let mut counts = [0; crate::allowance::TRANSPORTS];
        counts[slot] = 3;
        Sends::within(Allowance::FULL.after(Used::from_counts(counts)))
    };
    let no_tls = spent(2);
    within(tcp.ask(
        &server.address,
        Way::direct(),
        &query(1),
        soon(),
        LIMIT,
        &budget,
        &no_tls,
        BoundStep::Initial,
    ))
    .await
    .unwrap();
    assert_eq!(no_tls.used().on(UpstreamProtocol::Tcp), 1);
    assert_eq!(no_tls.used().on(UpstreamProtocol::Tls), 0);
    let no_tcp = spent(1);
    let refused = within(tcp.ask(
        &server.address,
        Way::direct(),
        &query(2),
        soon(),
        LIMIT,
        &budget,
        &no_tcp,
        BoundStep::Case,
    ))
    .await
    .unwrap_err();
    assert_eq!(refused.label(), "bounded", "{refused}");
    assert_eq!(no_tcp.count(), 0);
    let rendered = handle.render();
    let case = rendered
        .lines()
        .find(|line| {
            line.starts_with(crate::telemetry::ADDRESS_BOUND) && line.contains(r#"step="case""#)
        })
        .and_then(|line| line.rsplit(' ').next());
    assert_eq!(case, Some("1"), "{rendered}");
    assert_eq!(server.accepted(), 1);
}

/// A query longer than a frame holds is refused before anything is taken.
#[tokio::test]
async fn a_query_longer_than_a_frame_takes_nothing() {
    let server = answering().await;
    let tcp = tcp();
    let sends = Sends::default();
    let refused = tcp
        .ask(
            &server.address,
            Way::direct(),
            &vec![0; 70_000],
            soon(),
            LIMIT,
            &plenty(),
            &sends,
            BoundStep::Initial,
        )
        .await
        .unwrap_err();
    assert_eq!(refused.label(), "unparsable", "{refused}");
    assert_eq!(sends.count(), 0);
    assert_eq!(server.accepted(), 0);
}

/// A server on one address that speaks DoT and plain TCP, by the first octet of each connection:
/// a TLS record starts with 22. It counts the connections of each, and answers every frame.
async fn speaking_both() -> (
    SocketAddr,
    rustls::RootCertStore,
    Arc<AtomicUsize>,
    Arc<AtomicUsize>,
) {
    let (mut config, roots) = crate::dot::tests::certified(crate::dot::tests::NAME);
    config.alpn_protocols = vec![b"dot".to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let at = listener.local_addr().unwrap();
    let (plain, tls) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
    let (counting_plain, counting_tls) = (Arc::clone(&plain), Arc::clone(&tls));
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let mut first = [0u8; 1];
            if stream.peek(&mut first).await.unwrap_or(0) == 0 {
                continue;
            }
            if first[0] == 22 {
                counting_tls.fetch_add(1, Ordering::SeqCst);
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    let Ok(mut stream) = acceptor.accept(stream).await else {
                        return;
                    };
                    while let Some(query) = read_frame(&mut stream).await {
                        write_frame(&mut stream, &respond(&query)).await;
                    }
                });
            } else {
                counting_plain.fetch_add(1, Ordering::SeqCst);
                serve(stream);
            }
        }
    });
    (at, roots, plain, tls)
}

/// A `tcp://` and a DoT connection to one address are two keys of two pools: each transport
/// opens its own connection, a second query of each reuses it, and the gauge counts one of each
/// under its own label (review TF-P-009). Break: open the TCP connection under the label `tls`.
#[tokio::test]
async fn a_tcp_and_a_dot_connection_to_one_address_are_two() {
    let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
    let handle = recorder.handle();
    let _recorder = metrics::set_default_local_recorder(&recorder);
    let (at, roots, plain, tls) = speaking_both().await;
    let client = UpstreamClient::new().with_encrypted(crate::Encrypted::new(
        &crate::TlsClients::new(roots).unwrap(),
    ));
    let name = rustls::pki_types::ServerName::try_from(crate::dot::tests::NAME).unwrap();
    let over_tcp = Upstream::tcp([at]);
    let over_tls = Upstream::tls(name, [at]);
    for _ in 0..2 {
        within(client.resolve(&request(), &over_tcp)).await.unwrap();
        within(client.resolve(&request(), &over_tls)).await.unwrap();
    }
    assert_eq!(plain.load(Ordering::SeqCst), 1);
    assert_eq!(tls.load(Ordering::SeqCst), 1);
    assert!(client.is_connected(&over_tcp));
    assert!(client.is_connected(&over_tls));
    let rendered = handle.render();
    for label in ["tcp", "tls"] {
        let open = rendered
            .lines()
            .find(|line| {
                line.starts_with(crate::telemetry::UPSTREAM_CONNECTIONS_OPEN)
                    && line.contains(&format!(r#"protocol="{label}""#))
            })
            .and_then(|line| line.rsplit(' ').next());
        assert_eq!(open, Some("1"), "{label}: {rendered}");
    }
}

/// The clones of one client, as the ordinary list and each `[[forward]]` of a revision hold it,
/// share one connection. A client of a new revision, with a budget of the run and a port of the old
/// connection excluded, opens its own from an allowed port while a query of the old revision still
/// waits. The old query ends on its own connection, the old client keeps serving on it as a refused
/// reload leaves it, and the old connection closes and gives its socket back once the old client
/// dropped (review TF-P-004). Break: share the pool across `with_excluded_ports`.
#[tokio::test]
async fn each_revision_has_a_pool_of_its_own_under_its_own_rules() {
    let mut server = server().await;
    let at = server.address.socket();
    let upstream = Upstream::tcp([at]);
    let budget = SocketBudget::new(3);
    let old = UpstreamClient::new()
        .with_timeout(Duration::from_secs(5))
        .with_budget(budget.clone());
    let route = old.clone();
    let first = {
        let (old, upstream) = (old.clone(), upstream.clone());
        tokio::spawn(async move { old.resolve(&request(), &upstream).await })
    };
    let (mut old_stream, old_peer) = server.next().await;
    let held = within(read_frame(&mut old_stream)).await.unwrap();
    // A second route of the same revision goes on the same connection.
    let second = {
        let (route, upstream) = (route.clone(), upstream.clone());
        tokio::spawn(async move { route.resolve(&request(), &upstream).await })
    };
    let routed = within(read_frame(&mut old_stream)).await.unwrap();
    assert_eq!(server.accepted(), 1);

    let new = UpstreamClient::new()
        .with_timeout(Duration::from_secs(5))
        .with_budget(budget.clone())
        .with_excluded_ports(std::slice::from_ref(&(old_peer.port()..=old_peer.port())));
    let third = {
        let (new, upstream) = (new.clone(), upstream.clone());
        tokio::spawn(async move { new.resolve(&request(), &upstream).await })
    };
    let (new_stream, new_peer) = server.next().await;
    assert_ne!(new_peer.port(), old_peer.port());
    serve(new_stream);
    within(third).await.unwrap().unwrap();
    // Two connections hold two of the three places.
    let spare = budget.acquire().expect("one place is free");
    assert!(
        budget.acquire().is_err(),
        "the two connections hold two places"
    );
    drop(spare);

    write_frame(&mut old_stream, &respond(&held)).await;
    write_frame(&mut old_stream, &respond(&routed)).await;
    within(first).await.unwrap().unwrap();
    within(second).await.unwrap().unwrap();
    // The old revision, kept as a refused reload keeps it, still asks on its connection.
    let kept = {
        let (old, upstream) = (old.clone(), upstream.clone());
        tokio::spawn(async move { old.resolve(&request(), &upstream).await })
    };
    let frame = within(read_frame(&mut old_stream)).await.unwrap();
    write_frame(&mut old_stream, &respond(&frame)).await;
    within(kept).await.unwrap().unwrap();
    assert_eq!(server.accepted(), 2);

    drop((old, route));
    let mut rest = [0u8; 1];
    assert_eq!(within(old_stream.read(&mut rest)).await.unwrap(), 0);
    until(|| {
        let first = budget.acquire();
        let second = budget.acquire();
        first.is_ok() && second.is_ok()
    })
    .await;
}

/// A new revision with the same rules opens a connection of its own, the cost of a pool for each
/// client. Where the old revision holds the only socket of the budget, the query of the new one
/// gets `NoSocketsLeft` until the old connection closes (review TF-P-004).
#[tokio::test]
async fn an_unchanged_revision_opens_its_own_connection_and_can_find_no_socket() {
    let server = answering().await;
    let upstream = Upstream::tcp([server.address.socket()]);
    let budget = SocketBudget::new(1);
    let old = UpstreamClient::new().with_budget(budget.clone());
    within(old.resolve(&request(), &upstream)).await.unwrap();
    let new = UpstreamClient::new().with_budget(budget.clone());
    let refused = within(new.resolve(&request(), &upstream))
        .await
        .unwrap_err();
    assert_eq!(refused.label(), "no_sockets_left", "{refused}");
    drop(old);
    until(|| budget.acquire().is_ok()).await;
    within(new.resolve(&request(), &upstream)).await.unwrap();
    assert_eq!(server.accepted(), 2);
}

/// A clone with other outbound rules gets a pool of its own: the connection that its source opened
/// under the old rules never serves it, and it opens one from an allowed port. A clone with the
/// same rules shares the connection (review TF-P-004). Break: keep the pool in
/// `with_excluded_ports`.
#[tokio::test]
async fn a_clone_with_other_rules_opens_its_own_connection() {
    let mut server = server().await;
    let upstream = Upstream::tcp([server.address.socket()]);
    let client = UpstreamClient::new().with_timeout(Duration::from_secs(5));
    let first = {
        let (client, upstream) = (client.clone(), upstream.clone());
        tokio::spawn(async move { client.resolve(&request(), &upstream).await })
    };
    let (stream, old_peer) = server.next().await;
    serve(stream);
    within(first).await.unwrap().unwrap();
    within(client.clone().resolve(&request(), &upstream))
        .await
        .unwrap();
    assert_eq!(
        server.accepted(),
        1,
        "a clone with the same rules opened its own"
    );
    let other = client
        .clone()
        .with_excluded_ports(std::slice::from_ref(&(old_peer.port()..=old_peer.port())));
    assert!(!other.is_connected(&upstream));
    let second = {
        let (other, upstream) = (other.clone(), upstream.clone());
        tokio::spawn(async move { other.resolve(&request(), &upstream).await })
    };
    let (stream, new_peer) = server.next().await;
    assert_ne!(new_peer.port(), old_peer.port());
    serve(stream);
    within(second).await.unwrap().unwrap();
    assert_eq!(server.accepted(), 2);
}

/// The DNS client asks a target written `tcp://` and an address over TCP alone: an actual query,
/// with its answer, through the one entry of the client (review TF-P-011). Break: read
/// `tcp://addr` as a target over UDP in `ClientTarget::parse`.
#[tokio::test]
async fn the_dns_client_asks_a_tcp_target_over_tcp() {
    use crate::dns_client::{
        AfterTruncation, AttemptOutcome, ClientQuery, ClientServer, Gate, Lingering, Transports,
    };
    let mut server = server().await;
    let address = server.address.socket();
    let target = tadoru_core::ClientTarget::parse(&format!("tcp://{address}"), None).unwrap();
    let query = ClientQuery {
        question: tadoru_core::ClientQuestion::new(
            Name::from_text("www.example.com").unwrap(),
            RecordType::A,
            Class::IN,
        )
        .unwrap(),
        server: ClientServer::pinned(&target, address.ip()).unwrap(),
        recursion: crate::request::Recursion::Desired,
        checking_disabled: false,
        edns: None,
        after_truncation: AfterTruncation::AskOverTcp,
        attempt_time: tadoru_core::AttemptTime::DEFAULT,
    };
    let (transports, lingering) = (Transports::new(SocketBudget::new(8)), Lingering::default());
    let serving = async {
        let (mut stream, _) = server.next().await;
        let frame = within(read_frame(&mut stream)).await.unwrap();
        write_frame(&mut stream, &respond(&frame)).await;
        stream
    };
    let (reply, _stream) = within(async {
        tokio::join!(
            crate::dns_client::ask(
                &query,
                Gate::Local,
                &transports,
                &lingering,
                Instant::now() + Duration::from_secs(5),
            ),
            serving
        )
    })
    .await;
    let attempts: Vec<_> = reply.attempts().collect();
    assert_eq!(attempts.len(), 1);
    assert_eq!(attempts[0].transport(), tadoru_core::Transport::Tcp);
    assert!(
        matches!(reply.outcome(), AttemptOutcome::Answered(_)),
        "{:?}",
        reply.outcome()
    );
    assert_eq!(server.accepted(), 1);
}

/// A frame under the ID of a written query that is no reply to it, here the query itself with QR
/// clear, closes the connection. The query fails at once with nothing sent again, a second query
/// for the same question goes on a new connection, and the late reply of the first on the old
/// stream reaches nobody (review TF-C-001, decision 599). Break: free the ID at such a frame.
#[tokio::test]
async fn a_frame_that_is_no_reply_closes_the_connection_and_the_next_query_reconnects() {
    let mut server = server().await;
    let tcp = tcp();
    let budget = plenty();
    let asked = query(1);
    let first = spawn_ask(&tcp, &server.address, asked.clone(), &budget);
    let (mut old, _) = server.next().await;
    let frame = within(read_frame(&mut old)).await.unwrap();
    crate::dot::tests::write_raw(&mut old, &frame).await;
    let refused = within(first).await.unwrap().unwrap_err();
    assert_eq!(refused.label(), "connection_lost", "{refused}");
    let second = spawn_ask(&tcp, &server.address, asked.clone(), &budget);
    let (mut fresh, _) = server.next().await;
    let next = within(read_frame(&mut fresh)).await.unwrap();
    // The late reply of the first query, on the stream that the client closed.
    let mut late = respond(&frame);
    let mut framed = u16::try_from(late.len()).unwrap().to_be_bytes().to_vec();
    framed.append(&mut late);
    let _ = tokio::io::AsyncWriteExt::write_all(&mut old, &framed).await;
    write_frame(&mut fresh, &respond(&next)).await;
    let answer = within(second).await.unwrap().unwrap();
    assert_eq!(answer.bytes[..2], next[..2]);
    assert_eq!(server.accepted(), 2);
}
