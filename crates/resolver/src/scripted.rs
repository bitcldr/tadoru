//! A server for tests that answers by a script, over UDP and TCP on one port, and counts what
//! each transport received. The tests of the allowance count the queries one address receives
//! over each transport, which a server that answers both from one table cannot tell apart.

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use dns_proto::{Class, Message, RData, Rcode, Record, Ttl};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::watch;

/// The transport a query came over.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Over {
    Udp,
    Tcp,
}

/// What the script does with one query.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Act {
    /// An answer with this address.
    Answer([u8; 4]),
    /// The same, with the first letter of the question in the other case. The letter is flipped
    /// from what arrived, so the reply never matches a randomised query by chance.
    Flipped([u8; 4]),
    /// An empty reply with TC set.
    Truncate,
    /// A reply with this code and no OPT record, which is how a server that refuses EDNS answers
    /// FORMERR.
    Code(Rcode),
    /// No reply at all.
    Silent,
}

/// The script: the transport, the place of the query among those of its transport, from one, and
/// whether it carried an OPT record.
pub(crate) type Script = dyn Fn(Over, usize, bool) -> Act + Send + Sync;

/// A UDP socket and a TCP listener on one loopback port number, which is what a real server of
/// both transports looks like. Another process can hold the number for TCP, so a new pair is
/// tried, up to 20 times. A single try failed about one run in fifty.
pub(crate) async fn one_port() -> (UdpSocket, TcpListener) {
    for _ in 0..20 {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let port = socket.local_addr().unwrap().port();
        if let Ok(listener) = TcpListener::bind((Ipv4Addr::LOCALHOST, port)).await {
            return (socket, listener);
        }
    }
    panic!("no port was free for both UDP and TCP");
}

/// A port of 127.0.0.1 that refuses each connect over TCP, and the socket that holds it: bound,
/// and never listening. Keep the socket, under a name, while the port is asked.
///
/// A listener that is bound and dropped is no such port. A child that another test of this process
/// starts at that moment holds a copy of each open file until its `exec` closes it, and while it
/// does, a connect lands in the backlog of the copy. A socket that never listens refuses in each
/// copy, and no other process takes its port while it is held.
///
/// Linux answers a connect to such a socket with a reset, which is a refusal. Another system can
/// drop the SYN instead, and the tests would then wait for a timeout, so one connect here must be
/// refused within a second, and the helper fails at once where it is not.
pub(crate) fn closed_tcp() -> (tokio::net::TcpSocket, SocketAddr) {
    let socket = tokio::net::TcpSocket::new_v4().unwrap();
    socket.bind((Ipv4Addr::LOCALHOST, 0).into()).unwrap();
    let address = socket.local_addr().unwrap();
    let connected = std::net::TcpStream::connect_timeout(&address, Duration::from_secs(1));
    assert!(
        connected
            .as_ref()
            .is_err_and(|error| error.kind() == std::io::ErrorKind::ConnectionRefused),
        "a socket bound and never listening at {address} does not refuse a connect on this \
         system: {connected:?}"
    );
    (socket, address)
}

/// A port of 127.0.0.1 that refuses a datagram with an ICMP port unreachable, and that no other
/// socket of the machine can take while the process lives.
///
/// A socket is bound there and kept, connected to a peer that nothing sends from. A connected UDP
/// socket takes only the datagrams of its peer, so any other sender finds no socket and gets the
/// refusal, while the port stays taken: a bind to port 0 never picks it, which a port that was
/// freed would not promise (another test, or another process, could bind it before the datagram
/// goes). A child that another test of this process starts holds a copy of the socket until its
/// `exec`, and the copy refuses the same way. The socket stays open to the end of the process.
pub(crate) fn closed_udp() -> SocketAddr {
    use std::io::ErrorKind;
    static HELD: std::sync::Mutex<Vec<std::net::UdpSocket>> = std::sync::Mutex::new(Vec::new());
    let holder = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let address = holder.local_addr().unwrap();
    holder.connect((Ipv4Addr::LOCALHOST, 1)).unwrap();
    HELD.lock()
        .unwrap_or_else(|held| held.into_inner())
        .push(holder);
    let probe = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    probe.connect(address).unwrap();
    probe
        .set_read_timeout(Some(Duration::from_millis(5)))
        .unwrap();
    let deadline = std::time::Instant::now() + Duration::from_secs(30);
    let mut buffer = [0u8; 16];
    loop {
        // The refusal of the probe before can come back at the send of this one.
        let probed = probe.send(b"probe").and_then(|_| probe.recv(&mut buffer));
        match probed {
            Err(error) if error.kind() == ErrorKind::ConnectionRefused => return address,
            other => assert!(
                std::time::Instant::now() < deadline,
                "{address} still takes a datagram: {other:?}"
            ),
        }
    }
}

/// What a [`Scripted`] server has seen so far: the queries over each transport, and the replies
/// over UDP that left it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Seen {
    pub(crate) udp: usize,
    pub(crate) tcp: usize,
    pub(crate) replied: usize,
}

/// A server on one loopback port for both transports.
pub(crate) struct Scripted {
    pub(crate) address: SocketAddr,
    seen: Arc<watch::Sender<Seen>>,
    /// Whether the replies over UDP may leave. A gated server holds each one until the test opens
    /// the gate, and a server that is dropped with its gate shut never sends them.
    gate: watch::Sender<bool>,
}

impl Scripted {
    pub(crate) async fn serve(script: Box<Script>) -> Self {
        Self::serve_after(script, Duration::ZERO).await
    }

    /// The same, where each reply over UDP leaves `delay` after its query came, so a test of a
    /// race makes one upstream slower than another. The replies of two queries do not wait for
    /// each other.
    pub(crate) async fn serve_after(script: Box<Script>, delay: Duration) -> Self {
        Self::serve_with(script, delay, true).await
    }

    /// The same as [`Scripted::serve`], where each reply over UDP waits until the test calls
    /// [`Scripted::open`], so the order of the replies is the order of the test and not of the
    /// clock. The replies over TCP do not wait.
    pub(crate) async fn gated(script: Box<Script>) -> Self {
        Self::serve_with(script, Duration::ZERO, false).await
    }

    async fn serve_with(script: Box<Script>, delay: Duration, open: bool) -> Self {
        let script: Arc<Script> = Arc::from(script);
        let (socket, listener) = one_port().await;
        let address = socket.local_addr().unwrap();
        let seen = Arc::new(watch::Sender::new(Seen::default()));
        let (gate, shut) = watch::channel(open);
        let (counting, datagrams) = (Arc::clone(&seen), Arc::clone(&script));
        let socket = Arc::new(socket);
        tokio::spawn(async move {
            let mut buffer = vec![0u8; 4096];
            while let Ok((len, from)) = socket.recv_from(&mut buffer).await {
                let Ok(query) = Message::parse(&buffer[..len]) else {
                    continue;
                };
                // A server hears queries only. The port of a client that is gone can be bound
                // by a server made later, and a reply sent to it would be answered, and its
                // answer answered, as a ping-pong between two servers that every count sees.
                if query.flags.kind() == dns_proto::MessageKind::Response {
                    continue;
                }
                let mut at = 0;
                counting.send_modify(|seen| {
                    seen.udp += 1;
                    at = seen.udp;
                });
                let act = datagrams(Over::Udp, at, query.edns.is_some());
                if let Some(reply) = reply(&query, act) {
                    let (socket, counting, mut shut) =
                        (Arc::clone(&socket), Arc::clone(&counting), shut.clone());
                    tokio::spawn(async move {
                        // A gate kept shut holds the reply for as long as the server lives, so
                        // no deadline here. The waits of the test have theirs.
                        if shut.wait_for(|open| *open).await.is_err() {
                            return;
                        }
                        tokio::time::sleep(delay).await;
                        let _ = socket.send_to(&reply, from).await;
                        counting.send_modify(|seen| seen.replied += 1);
                    });
                }
            }
        });
        let counting = Arc::clone(&seen);
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let (counting, script) = (Arc::clone(&counting), Arc::clone(&script));
                tokio::spawn(async move {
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
                        let mut at = 0;
                        counting.send_modify(|seen| {
                            seen.tcp += 1;
                            at = seen.tcp;
                        });
                        let Some(reply) =
                            reply(&query, script(Over::Tcp, at, query.edns.is_some()))
                        else {
                            continue;
                        };
                        let length = u16::try_from(reply.len()).unwrap();
                        let _ = stream.write_all(&length.to_be_bytes()).await;
                        let _ = stream.write_all(&reply).await;
                    }
                });
            }
        });
        Self {
            address,
            seen,
            gate,
        }
    }

    /// The queries that came over UDP and over TCP.
    pub(crate) fn counts(&self) -> (usize, usize) {
        let seen = *self.seen.borrow();
        (seen.udp, seen.tcp)
    }

    /// Let every reply over UDP leave, those held now and those to come.
    pub(crate) fn open(&self) {
        self.gate.send_replace(true);
    }

    /// Wait until what the server has seen `holds`, for 10 s at most. Past that the test fails,
    /// rather than hangs.
    pub(crate) async fn until(&self, holds: impl FnMut(&Seen) -> bool) {
        assert!(
            self.reached(holds).await,
            "what the server must see did not come within 10 s"
        );
    }

    /// The same wait, answering whether what the server has seen came to hold within 10 s, so a
    /// test can go on to an assert that names its case and its counts.
    pub(crate) async fn reached(&self, holds: impl FnMut(&Seen) -> bool) -> bool {
        let mut seen = self.seen.subscribe();
        let waited = tokio::time::timeout(Duration::from_secs(10), seen.wait_for(holds)).await;
        matches!(waited, Ok(Ok(_)))
    }

    /// The replies over UDP that left the server so far.
    pub(crate) fn replied(&self) -> usize {
        self.seen.borrow().replied
    }
}

/// The bytes of the reply `act` makes to `query`.
fn reply(query: &Message<'_>, act: Act) -> Option<Vec<u8>> {
    let mut message = Message::response_to(query, 1232).into_owned();
    let address = match act {
        Act::Truncate => {
            message.flags = message.flags.with_truncated(true);
            None
        }
        Act::Code(rcode) => {
            message.edns = None;
            message.set_rcode(rcode);
            None
        }
        Act::Answer(address) | Act::Flipped(address) => Some(address),
        Act::Silent => return None,
    };
    if let Some(address) = address {
        message.answers.push(Record::new(
            query.questions[0].name.clone().into_owned(),
            Class::IN,
            Ttl::new(300).unwrap(),
            RData::A(address.into()),
        ));
    }
    let mut bytes = Vec::new();
    message.write(&mut bytes).unwrap();
    if matches!(act, Act::Flipped(_)) {
        // The question starts after the twelve bytes of the header, with the length of its first
        // label. Its first letter goes to the other case.
        if let Some(letter) = bytes.get_mut(13)
            && letter.is_ascii_alphabetic()
        {
            *letter ^= 0x20;
        }
    }
    Some(bytes)
}

/// Keep a second subscriber registered for the whole run of the tests, once. Every capture of a
/// test of this crate that reads a log calls it first.
///
/// A line remembers whether any subscriber wants it, from the moment it is first met. Where the
/// subscriber of a capture is the only one that exists, tracing asks only the subscriber of the
/// thread that meets a line first. A test on another thread has none, so a line that it meets
/// first during the capture is remembered as wanted by nobody, and the capture misses it. A
/// second subscriber that wants nothing, made before the first capture and alive for the whole
/// run of the tests, makes tracing ask every subscriber, the one of the capture included.
/// Without it, the debug line of a fallback of the walk went missing in runs of the whole suite
/// under load.
pub(crate) fn registered_beside() {
    static BESIDE: std::sync::OnceLock<tracing::Dispatch> = std::sync::OnceLock::new();
    BESIDE.get_or_init(|| tracing::Dispatch::new(tracing::subscriber::NoSubscriber::new()));
}

/// The log of `run` at `level` and above, as text. The subscriber is the one of this thread, so
/// the test runs on a current-thread runtime.
pub(crate) async fn logged(
    level: tracing::Level,
    run: impl std::future::Future<Output = ()>,
) -> String {
    registered_beside();
    #[derive(Clone, Default)]
    struct Kept(Arc<std::sync::Mutex<Vec<u8>>>);
    impl std::io::Write for Kept {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Kept {
        type Writer = Kept;
        fn make_writer(&'a self) -> Kept {
            self.clone()
        }
    }
    // One capture at a time, at one level. Subscribers of two tests that overlap, at two levels,
    // can leave a call site with the interest of the lower level in a workspace run, and then a
    // debug line of the test goes missing.
    static ONE_AT_A_TIME: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
    let _alone = ONE_AT_A_TIME.lock().await;
    let kept = Kept::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(kept.clone())
        .with_ansi(false)
        .with_max_level(level)
        .finish();
    let guard = tracing::subscriber::set_default(subscriber);
    // Another test may have cached "nobody listens" for a call site before this subscriber existed.
    tracing::callsite::rebuild_interest_cache();
    run.await;
    drop(guard);
    String::from_utf8_lossy(&kept.0.lock().unwrap()).into_owned()
}

/// A debug line that one test alone writes, so that test meets it first.
fn a_line_of_its_own() {
    tracing::debug!("a line that one test alone writes");
}

/// The capture hears a line that another thread met first while the capture ran, where the
/// subscriber of the capture would be the only one that exists, and it hears that line once, from
/// its own thread. Break: capture without the second subscriber. The break shows where no other
/// test holds a subscriber at that time, as in a run of this test alone.
#[tokio::test]
async fn a_capture_hears_a_line_that_another_thread_met_first() {
    let log = logged(tracing::Level::DEBUG, async {
        std::thread::spawn(a_line_of_its_own).join().unwrap();
        a_line_of_its_own();
    })
    .await;
    // Once, from the thread of the capture. The line of the other thread goes to no subscriber.
    assert_eq!(
        log.matches("a line that one test alone writes").count(),
        1,
        "{log}"
    );
}

/// The capture hears a line that another thread met first, in a child process of this binary with
/// one test thread, so the capture of `logged` is the first subscriber that the child registers,
/// whatever other tests of this run hold. The child runs the test above. Break: take
/// `registered_beside` out of `logged`.
#[test]
fn a_capture_holds_a_line_that_another_thread_met_first() {
    use std::io::Read;
    let test = "scripted::a_capture_hears_a_line_that_another_thread_met_first";
    let mut child = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", test, "--test-threads=1", "--nocapture"])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    // The output of the child is small, so its pipes never fill while the parent polls.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        if std::time::Instant::now() > deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("the child of {test} did not end within a minute");
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    };
    let mut text = String::new();
    child
        .stdout
        .take()
        .unwrap()
        .read_to_string(&mut text)
        .unwrap();
    child
        .stderr
        .take()
        .unwrap()
        .read_to_string(&mut text)
        .unwrap();
    assert!(status.success(), "{status}: {text}");
    // The child ran the test, rather than a filter that matched nothing.
    assert!(text.contains("1 passed; 0 failed"), "{text}");
}

/// A datagram that is a reply is not a query: the server counts none of it and answers none. A
/// query before it and a query after it are counted, and UDP on the loopback keeps their order, so
/// the count of two after the second shows that the reply between them counted nothing. Without
/// this, two servers answered each other's replies when one bound the port that a client had
/// freed, and a count of the race property saw queries that no member sent. Break: take the check
/// of the kind out of `serve_with`, and the counts are three and three.
#[tokio::test]
async fn a_reply_is_not_counted_as_a_query() {
    let server = Scripted::serve(Box::new(|_, _, _| Act::Answer([192, 0, 2, 1]))).await;
    let question = dns_proto::Question {
        name: dns_proto::Name::from_text("example.test.").unwrap(),
        qtype: dns_proto::RecordType::A,
        qclass: Class::IN,
    };
    let query = Message::query(7, dns_proto::Opcode::QUERY, question);
    let reply = Message::response_to(&query, 1232).into_owned();
    let write = |message: &Message<'_>| {
        let mut bytes = Vec::new();
        message.write(&mut bytes).unwrap();
        bytes
    };
    let (query, reply) = (write(&query), write(&reply));
    let client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    client.send_to(&query, server.address).await.unwrap();
    client.send_to(&reply, server.address).await.unwrap();
    client.send_to(&query, server.address).await.unwrap();
    server
        .until(|seen| seen.udp >= 2 && seen.replied >= 2)
        .await;
    // Nothing more is to come: all three datagrams were read when the second query was counted,
    // and a reply that was answered would have counted a third reply by now, after a yield.
    tokio::task::yield_now().await;
    assert_eq!((server.counts(), server.replied()), ((2, 0), 2));
}
