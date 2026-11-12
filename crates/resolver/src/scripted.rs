//! A server for tests that answers by a script, over UDP and TCP on one port, and counts what
//! each transport received. The tests of the allowance count the queries one address receives
//! over each transport, which a server that answers both from one table cannot tell apart.

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use dns_proto::{Class, Message, RData, Rcode, Record, Ttl};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};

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

/// A server on one loopback port for both transports.
pub(crate) struct Scripted {
    pub(crate) address: SocketAddr,
    udp: Arc<AtomicUsize>,
    tcp: Arc<AtomicUsize>,
}

impl Scripted {
    pub(crate) async fn serve(script: Box<Script>) -> Self {
        Self::serve_after(script, std::time::Duration::ZERO).await
    }

    /// The same, where each reply over UDP leaves `delay` after its query came, so a test of a
    /// race makes one upstream slower than another. The replies of two queries do not wait for
    /// each other.
    pub(crate) async fn serve_after(script: Box<Script>, delay: std::time::Duration) -> Self {
        let script: Arc<Script> = Arc::from(script);
        let (socket, listener) = one_port().await;
        let address = socket.local_addr().unwrap();
        let (udp, tcp) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
        let (counting, datagrams) = (Arc::clone(&udp), Arc::clone(&script));
        let socket = Arc::new(socket);
        tokio::spawn(async move {
            let mut buffer = vec![0u8; 4096];
            while let Ok((len, from)) = socket.recv_from(&mut buffer).await {
                let Ok(query) = Message::parse(&buffer[..len]) else {
                    continue;
                };
                let at = counting.fetch_add(1, Ordering::SeqCst) + 1;
                let act = datagrams(Over::Udp, at, query.edns.is_some());
                if let Some(reply) = reply(&query, act) {
                    let socket = Arc::clone(&socket);
                    tokio::spawn(async move {
                        tokio::time::sleep(delay).await;
                        let _ = socket.send_to(&reply, from).await;
                    });
                }
            }
        });
        let counting = Arc::clone(&tcp);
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
                        let at = counting.fetch_add(1, Ordering::SeqCst) + 1;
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
        Self { address, udp, tcp }
    }

    /// The queries that came over UDP and over TCP.
    pub(crate) fn counts(&self) -> (usize, usize) {
        (
            self.udp.load(Ordering::SeqCst),
            self.tcp.load(Ordering::SeqCst),
        )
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

/// The log of `run` at `level` and above, as text. The subscriber is the one of this thread, so
/// the test runs on a current-thread runtime.
pub(crate) async fn logged(
    level: tracing::Level,
    run: impl std::future::Future<Output = ()>,
) -> String {
    // A line remembers whether any subscriber wants it, from the moment it is first met. Where the
    // subscriber of a capture is the only one that exists, tracing asks only the subscriber of the
    // thread that meets a line first. A test on another thread has none, so a line that it meets
    // first during the capture is remembered as wanted by nobody, and the capture misses it. A
    // second subscriber that wants nothing, made before the first capture and alive for the whole
    // run of the tests, makes tracing ask every subscriber, the one of the capture included.
    // Without it, the debug line of a fallback of the walk went missing in runs of the whole suite
    // under load.
    static SECOND: std::sync::LazyLock<tracing::Dispatch> = std::sync::LazyLock::new(|| {
        tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default())
    });
    std::sync::LazyLock::force(&SECOND);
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
