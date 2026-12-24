//! The exit test of the settings of resolution and forwarders: a revision goes through the commit
//! of the binary, and the next request shows the change. Each test commits a first revision, asks,
//! commits a second that changes one setting, asks again and reads the change from what a fake
//! upstream saw or from the answer, then commits a third that changes it back.
//!
//! How each setting applies, and the test that shows it:
//!
//! | Setting | Applies | Next request shows |
//! | --- | --- | --- |
//! | `forwarder_timeout_ms` | a revision | a slow upstream answers, or does not |
//! | `forwarder_retries` | a revision | the count of queries a failing upstream hears |
//! | `forwarder_concurrency` | a revision | the count of queries two upstreams hear |
//! | `denial_without_soa_ttl` | a revision, and the cache drops what it held | the count of queries upstream for one name |
//! | `forwarders` with `tcp://` | a revision | the upstream that hears the query, and over which socket |
//! | `forwarders` with `h3://` | a revision | a QUIC Initial at the address, and no plain query |
//! | `recursion_parallel` | a revision | the count of servers of a zone that hear the question (`walk_groups`) |
//! | `ecs_network` | a revision | the option of the query that reaches the name server (`walk_groups`) |
//!
//! No setting of the list waits for a restart. The commit runs outside the runtime, as the commit
//! of the start does, and the asks run inside it.

use super::*;
use std::sync::atomic::{AtomicUsize, Ordering};

/// A revision of `text` for `server.toml`, with a node that lets the loopback ask.
fn revision_of(number: u64, text: &str) -> settings::Snapshot {
    let raw: settings::raw::Server = toml::from_str(text).unwrap();
    let server = settings::Server::validate(raw, std::path::Path::new("server.toml")).unwrap();
    let node: settings::raw::Node =
        toml::from_str("allow_recursion = [\"127.0.0.0/8\"]\nmetrics_listen = \"\"\n").unwrap();
    let node = settings::Node::validate(node, std::path::Path::new("node.toml")).unwrap();
    settings::Snapshot::new(
        Revision::new(number),
        node,
        server,
        settings::Blocking::default(),
        Default::default(),
        std::collections::BTreeMap::new(),
        Arc::default(),
    )
}

/// A runtime, and a reload that commits on it, with its config root.
struct Bench {
    runtime: tokio::runtime::Runtime,
    reload: Reload,
    _dir: tempfile::TempDir,
}

impl Bench {
    fn new() -> Self {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        let dir = tempfile::tempdir().unwrap();
        let reload = test_reload(&runtime, dir.path());
        Self {
            runtime,
            reload,
            _dir: dir,
        }
    }

    /// Commit revision `number` of `text`, through the commit of the binary.
    fn commit(&self, number: u64, text: &str) {
        self.reload.commit(&revision_of(number, text));
    }

    /// The response code of an A question for `name`, asked with recursion desired from the
    /// loopback.
    fn rcode(&self, name: &str) -> dns_proto::Rcode {
        self.runtime.block_on(self.answer(name))
    }

    /// [`Self::rcode`], for a caller that does more while the question is out.
    async fn answer(&self, name: &str) -> dns_proto::Rcode {
        let question = dns_proto::Question {
            name: dns_proto::Name::from_text(name).unwrap(),
            qtype: dns_proto::RecordType::A,
            qclass: dns_proto::Class::IN,
        };
        let mut query = dns_proto::Message::query(0x4321, dns_proto::Opcode::QUERY, question);
        query.flags = query.flags.with_recursion_desired(true);
        let mut bytes = Vec::new();
        query.write(&mut bytes).unwrap();
        let context = pipeline::QueryContext::new(
            pipeline::PeerAddress::new(SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, 5353)))
                .expect("not mapped"),
            SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, 53)),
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
            self.reload.service.handle(&bytes, context, &mut out),
        )
        .await
        .expect("the service answers within 20 s");
        dns_proto::Message::parse(&out).unwrap().rcode()
    }
}

/// Wait until `holds` answers true, for 10 seconds at the most. The caller then asserts the fact.
async fn until(holds: impl Fn() -> bool) {
    let _ = tokio::time::timeout(Duration::from_secs(10), async {
        while !holds() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await;
}

/// An upstream on loopback that answers every question with no data, once the gate is open. So a
/// test can look at the queries that are out before any of them has its answer.
struct Gated {
    socket: SocketAddr,
    heard: Arc<AtomicUsize>,
    task: tokio::task::JoinHandle<()>,
}

impl Gated {
    async fn bind(gate: tokio::sync::watch::Receiver<bool>) -> Self {
        let udp = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let socket = udp.local_addr().unwrap();
        let heard = Arc::new(AtomicUsize::new(0));
        let counted = Arc::clone(&heard);
        let task = tokio::spawn(async move {
            let mut buffer = [0u8; 4096];
            while let Ok((len, from)) = udp.recv_from(&mut buffer).await {
                let Ok(query) = dns_proto::Message::parse(&buffer[..len]) else {
                    continue;
                };
                counted.fetch_add(1, Ordering::SeqCst);
                let mut out = Vec::new();
                dns_proto::Message::response_to(&query, 512)
                    .write(&mut out)
                    .unwrap();
                let (udp, mut gate) = (Arc::clone(&udp), gate.clone());
                tokio::spawn(async move {
                    if gate.wait_for(|open| *open).await.is_ok() {
                        let _ = udp.send_to(&out, from).await;
                    }
                });
            }
        });
        Self {
            socket,
            heard,
            task,
        }
    }

    fn heard(&self) -> usize {
        self.heard.load(Ordering::SeqCst)
    }
}

impl Drop for Gated {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// An upstream on loopback that answers every question with no data, `delay` after it heard it.
struct Slow {
    socket: SocketAddr,
    heard: Arc<AtomicUsize>,
    task: tokio::task::JoinHandle<()>,
}

impl Slow {
    async fn bind(delay: Duration) -> Self {
        let udp = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let socket = udp.local_addr().unwrap();
        let heard = Arc::new(AtomicUsize::new(0));
        let counted = Arc::clone(&heard);
        let task = tokio::spawn(async move {
            let mut buffer = [0u8; 4096];
            while let Ok((len, from)) = udp.recv_from(&mut buffer).await {
                let Ok(query) = dns_proto::Message::parse(&buffer[..len]) else {
                    continue;
                };
                counted.fetch_add(1, Ordering::SeqCst);
                let mut out = Vec::new();
                dns_proto::Message::response_to(&query, 512)
                    .write(&mut out)
                    .unwrap();
                let udp = Arc::clone(&udp);
                tokio::spawn(async move {
                    tokio::time::sleep(delay).await;
                    let _ = udp.send_to(&out, from).await;
                });
            }
        });
        Self {
            socket,
            heard,
            task,
        }
    }

    fn heard(&self) -> usize {
        self.heard.load(Ordering::SeqCst)
    }
}

impl Drop for Slow {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// A name server over TCP on loopback that answers every question with no data and counts them.
struct Streaming {
    socket: SocketAddr,
    heard: Arc<AtomicUsize>,
    task: tokio::task::JoinHandle<()>,
}

impl Streaming {
    async fn bind() -> Self {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let socket = listener.local_addr().unwrap();
        let heard = Arc::new(AtomicUsize::new(0));
        let counted = Arc::clone(&heard);
        let task = tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let counted = Arc::clone(&counted);
                tokio::spawn(async move {
                    loop {
                        let mut length = [0u8; 2];
                        if stream.read_exact(&mut length).await.is_err() {
                            return;
                        }
                        let mut message = vec![0u8; usize::from(u16::from_be_bytes(length))];
                        if stream.read_exact(&mut message).await.is_err() {
                            return;
                        }
                        let Ok(query) = dns_proto::Message::parse(&message) else {
                            return;
                        };
                        counted.fetch_add(1, Ordering::SeqCst);
                        let mut out = Vec::new();
                        dns_proto::Message::response_to(&query, 512)
                            .write(&mut out)
                            .unwrap();
                        let mut framed = u16::try_from(out.len()).unwrap().to_be_bytes().to_vec();
                        framed.extend_from_slice(&out);
                        if stream.write_all(&framed).await.is_err() {
                            return;
                        }
                    }
                });
            }
        });
        Self {
            socket,
            heard,
            task,
        }
    }

    fn heard(&self) -> usize {
        self.heard.load(Ordering::SeqCst)
    }
}

impl Drop for Streaming {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// A UDP socket that keeps the first octet and the size of each datagram it gets, and answers
/// none.
struct Listening {
    socket: SocketAddr,
    datagrams: Arc<std::sync::Mutex<Vec<(u8, usize)>>>,
    task: tokio::task::JoinHandle<()>,
}

impl Listening {
    async fn bind() -> Self {
        let udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let socket = udp.local_addr().unwrap();
        let datagrams: Arc<std::sync::Mutex<Vec<(u8, usize)>>> = Arc::default();
        let kept = Arc::clone(&datagrams);
        let task = tokio::spawn(async move {
            let mut buffer = [0u8; 4096];
            while let Ok((len, _)) = udp.recv_from(&mut buffer).await {
                kept.lock().unwrap().push((buffer[0], len));
            }
        });
        Self {
            socket,
            datagrams,
            task,
        }
    }

    fn datagrams(&self) -> Vec<(u8, usize)> {
        self.datagrams.lock().unwrap().clone()
    }
}

impl Drop for Listening {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// The settings that every test of the forwarders shares: no validation, so no chain question
/// goes out, and a short deadline.
const BASE: &str = "dnssec_validation = false\nresolution_deadline_ms = 5000\n";

/// A timeout as long as the deadline of [`BASE`], for a test that counts the queries of an upstream
/// that answers: a slow host then cannot turn one query into two.
const ONE_ATTEMPT: &str = "forwarder_timeout_ms = 5000\n";

/// A revision of `forwarder_timeout_ms` reaches the next request: an upstream that answers after
/// 700 ms is too slow at 200 ms, and is heard at 3000 ms. Break: build the forwarding of a
/// revision with `upstream_timeout_ms` alone (the second request fails too).
#[test]
fn a_revision_of_the_forwarder_timeout_shows_on_the_next_request() {
    let bench = Bench::new();
    let slow = bench
        .runtime
        .block_on(Slow::bind(Duration::from_millis(700)));
    let text = |timeout: u32| {
        format!(
            "forwarders = [\"{}\"]\nforwarder_timeout_ms = {timeout}\nforwarder_retries = 0\n\
             upstream_timeout_ms = 200\n{BASE}",
            slow.socket
        )
    };
    bench.commit(1, &text(200));
    assert_eq!(bench.rcode("a.timeout.test"), dns_proto::Rcode::SERVFAIL);
    bench.commit(2, &text(3000));
    assert_eq!(bench.rcode("b.timeout.test"), dns_proto::Rcode::NOERROR);
    bench.commit(3, &text(200));
    assert_eq!(bench.rcode("c.timeout.test"), dns_proto::Rcode::SERVFAIL);
    // This request ends at its own timeout, and not with a reply, so the upstream can hear it later.
    bench.runtime.block_on(until(|| slow.heard() == 3));
    assert_eq!(slow.heard(), 3);
}

/// A revision of `forwarder_retries` reaches the next request: a forwarder that fails is asked
/// once at 0, and four times at 2 and 3 attempts more, then once again at 0. Each attempt ends with
/// the reply of the forwarder, so the timeout is long: on a slow host a short one ends an attempt
/// before its query leaves. Break: build the forwarding of a revision with `max_retries`.
#[test]
fn a_revision_of_the_forwarder_retries_shows_on_the_next_request() {
    let bench = Bench::new();
    let failing = bench.runtime.block_on(Failing::bind());
    let text = |retries: u8| {
        format!(
            "forwarders = [\"{}\"]\nforwarder_retries = {retries}\nforwarder_timeout_ms = 4000\n\
             max_retries = 5\n{BASE}",
            failing.socket
        )
    };
    bench.commit(1, &text(0));
    assert_eq!(bench.rcode("a.retries.test"), dns_proto::Rcode::SERVFAIL);
    assert_eq!(failing.asked(), 1);
    bench.commit(2, &text(2));
    assert_eq!(bench.rcode("b.retries.test"), dns_proto::Rcode::SERVFAIL);
    assert_eq!(failing.asked(), 1 + 3);
    bench.commit(3, &text(0));
    assert_eq!(bench.rcode("c.retries.test"), dns_proto::Rcode::SERVFAIL);
    assert_eq!(failing.asked(), 1 + 3 + 1);
}

/// A revision of `forwarder_concurrency` reaches the next request: one query a question at 1, two
/// at 2 once each forwarder has a sample, and one again at 1.
///
/// The forwarders hold their answers while the test counts. With no hold, the first query can have its
/// answer before the second one leaves, and the race then drops the second one unsent. The timeout is
/// the deadline of the question, so a held query is never asked again elsewhere.
///
/// Break: keep the concurrency of the first forwarding across the revisions.
#[test]
fn a_revision_of_the_forwarder_concurrency_shows_on_the_next_request() {
    let bench = Bench::new();
    let (gate, closed) = tokio::sync::watch::channel(true);
    let (one, two) = bench
        .runtime
        .block_on(async { (Gated::bind(closed.clone()).await, Gated::bind(closed).await) });
    let text = |concurrency: u8| {
        format!(
            "forwarders = [\"{}\", \"{}\"]\nforwarder_concurrency = {concurrency}\n\
             {ONE_ATTEMPT}{BASE}",
            one.socket, two.socket
        )
    };
    let heard = || one.heard() + two.heard();
    bench.commit(1, &text(1));
    for name in ["a.race.test", "b.race.test", "c.race.test"] {
        assert_eq!(bench.rcode(name), dns_proto::Rcode::NOERROR);
    }
    assert_eq!(heard(), 3, "one at a time");
    bench.commit(2, &text(2));
    gate.send_replace(false);
    let (code, ()) = bench.runtime.block_on(async {
        tokio::join!(bench.answer("d.race.test"), async {
            until(|| heard() == 5).await;
            gate.send_replace(true);
        })
    });
    assert_eq!(heard(), 5, "two at once");
    assert_eq!(code, dns_proto::Rcode::NOERROR);
    bench.commit(3, &text(1));
    gate.send_replace(false);
    let (code, ()) = bench.runtime.block_on(async {
        tokio::join!(bench.answer("e.race.test"), async {
            until(|| heard() == 6).await;
            // Time for a second query to arrive, which must not come.
            tokio::time::sleep(Duration::from_millis(150)).await;
            gate.send_replace(true);
        })
    });
    assert_eq!(heard(), 6, "one at a time again");
    assert_eq!(code, dns_proto::Rcode::NOERROR);
}

/// A revision of `denial_without_soa_ttl` reaches the next request. The upstream answers with no
/// data and no SOA. At 120 the second ask of a name is kept, at 0 the revision drops what the
/// cache held and the name goes upstream each time, and at 120 again it is kept.
///
/// A revision of the same text comes between the two asks. It drops nothing of the cache, and it
/// makes a new table of the questions in flight. Without it, the second ask can join the first one,
/// whose leader sent its answer and did not leave yet, and read that answer with nothing kept.
///
/// Breaks: leave the limit of the cache at the first value in `Reload::commit`; keep a denial for
/// one second at 0.
#[test]
fn a_revision_of_the_denial_ttl_shows_on_the_next_request() {
    let bench = Bench::new();
    let upstream = bench.runtime.block_on(Offered::bind(false));
    let ask_twice_at = |ttl: u16, revisions: [u64; 2]| {
        for number in revisions {
            bench.commit(
                number,
                &format!(
                    "forwarders = [\"{}\"]\ndenial_without_soa_ttl = {ttl}\n\
                     {ONE_ATTEMPT}{BASE}",
                    upstream.socket
                ),
            );
            assert_eq!(bench.rcode("bare.denial.test"), dns_proto::Rcode::NOERROR);
        }
        upstream.seen().len()
    };
    assert_eq!(ask_twice_at(120, [1, 2]), 1, "kept for 120 s");
    assert_eq!(ask_twice_at(0, [3, 4]), 3, "nothing kept at 0");
    assert_eq!(ask_twice_at(120, [5, 6]), 4, "kept again");
}

/// A revision of `forwarders` that names a `tcp://` entry sends the next request over TCP to it,
/// and a revision back to the plain entry sends it over UDP. Break: build a `tcp://` entry as a
/// plain UDP upstream (the stream server hears nothing).
#[test]
fn a_revision_to_a_tcp_forwarder_shows_on_the_next_request() {
    let bench = Bench::new();
    let (udp, tcp) = bench
        .runtime
        .block_on(async { (Offered::bind(false).await, Streaming::bind().await) });
    let plain = format!("forwarders = [\"{}\"]\n{ONE_ATTEMPT}{BASE}", udp.socket);
    let stream = format!(
        "forwarders = [\"tcp://{}\"]\n{ONE_ATTEMPT}{BASE}",
        tcp.socket
    );
    bench.commit(1, &plain);
    assert_eq!(bench.rcode("a.tcp.test"), dns_proto::Rcode::NOERROR);
    assert_eq!((udp.seen().len(), tcp.heard()), (1, 0));
    bench.commit(2, &stream);
    assert_eq!(bench.rcode("b.tcp.test"), dns_proto::Rcode::NOERROR);
    assert_eq!((udp.seen().len(), tcp.heard()), (1, 1));
    bench.commit(3, &plain);
    assert_eq!(bench.rcode("c.tcp.test"), dns_proto::Rcode::NOERROR);
    assert_eq!((udp.seen().len(), tcp.heard()), (2, 1));
}

/// A revision of `forwarders` that names an `h3://` entry sends the next request as a QUIC
/// Initial packet to its address, and no plain query goes there. A QUIC Initial has the long
/// header form and fills a datagram of 1200 octets or more (RFC 9000 section 14.1). Break: build
/// an `h3://` entry as a plain UDP upstream (the datagram is a DNS query of a few dozen octets).
#[test]
fn a_revision_to_an_h3_forwarder_shows_on_the_next_request() {
    let bench = Bench::new();
    let (udp, quic) = bench
        .runtime
        .block_on(async { (Offered::bind(false).await, Listening::bind().await) });
    let _entered = bench.runtime.enter();
    *bench.reload.walking.lock().unwrap() = Walking {
        encrypted: Some(resolver::Encrypted::new(
            &resolver::TlsClients::new(rustls::RootCertStore::empty()).unwrap(),
        )),
        ..Walking::default()
    };
    // The h3 request ends at its timeout, which must leave a slow host the time to send the Initial.
    let short = "forwarder_timeout_ms = 1500\nforwarder_retries = 0\n";
    let plain = format!("forwarders = [\"{}\"]\n{short}{BASE}", udp.socket);
    let h3 = format!(
        "forwarders = [\"h3://dns.example.net:{}/dns-query (127.0.0.1)\"]\n{short}{BASE}",
        quic.socket.port()
    );
    bench.commit(1, &plain);
    assert_eq!(bench.rcode("a.h3.test"), dns_proto::Rcode::NOERROR);
    assert_eq!((udp.seen().len(), quic.datagrams().len()), (1, 0));
    bench.commit(2, &h3);
    // The handshake gets no answer, so the request fails.
    assert_eq!(bench.rcode("b.h3.test"), dns_proto::Rcode::SERVFAIL);
    // Nothing answered, so the socket can read the datagrams after the request ended.
    bench
        .runtime
        .block_on(until(|| !quic.datagrams().is_empty()));
    let datagrams = quic.datagrams();
    assert!(!datagrams.is_empty(), "no datagram reached the h3 address");
    for (first, size) in &datagrams {
        assert_eq!(first & 0xc0, 0xc0, "not a long header: {first:#x}");
        assert!(*size >= 1200, "an Initial of {size} octets");
    }
    assert_eq!(udp.seen().len(), 1, "the plain upstream heard nothing more");
    bench.commit(3, &plain);
    assert_eq!(bench.rcode("c.h3.test"), dns_proto::Rcode::NOERROR);
    assert_eq!(udp.seen().len(), 2);
}
