//! The fakes of the tests of the check: a lookup fixture that records each lookup and each
//! socket, a test authority, a feed over TLS whose answers a test writes, and a SOCKS5 proxy and
//! an HTTP proxy on loopback.
//!
//! Each proxy maps a name under `.invalid` to the feed on loopback, so a lookup of the name on this
//! machine would fail: the name reaches the proxy as bytes alone. Each wait of a test for a fake is
//! bounded by [`BOUND`]. A fake bounds each of its connections by [`LIFE`] of the clock of tokio,
//! which is longer than any bound of the check, so a check with no deadline fails a test with a
//! wrong reason under a paused clock, and never hangs it.

use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::task::{Context, Poll};
use std::time::Duration;

use tadoru_core::{Release, ReleaseFlags};
use tokio::time::Instant;

use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tokio::task::JoinHandle;
use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tokio_rustls::rustls::{self, RootCertStore};

use crate::release_check::feed::Net;
use crate::release_check::{Failure, Reason};

/// The longest wait of a test for a fake, on the real clock.
pub(crate) const BOUND: Duration = Duration::from_secs(10);

/// The longest life of a connection of a fake, on the clock of tokio.
const LIFE: Duration = Duration::from_secs(600);

/// Wait for one permit of `semaphore`, within [`BOUND`].
async fn take(semaphore: &Semaphore, what: &str) {
    let permit = tokio::time::timeout(BOUND, semaphore.acquire())
        .await
        .unwrap_or_else(|_| panic!("{what} did not happen"));
    permit.unwrap().forget();
}

/// The lookups and the sockets of a check, from a table of the test, each one recorded.
pub(crate) struct Lookups {
    table: HashMap<String, Vec<IpAddr>>,
    /// The hosts whose lookup never answers.
    stalls: Vec<String>,
    /// The addresses whose socket is refused at once, with no IO, as by a host that is down.
    refusing: Vec<IpAddr>,
    /// The addresses whose socket never opens and never fails.
    hanging: Vec<IpAddr>,
    asked: Mutex<Vec<String>>,
    opened: Mutex<Vec<SocketAddr>>,
    /// Told when a lookup reached its stall.
    stalled: tokio::sync::Notify,
    /// The count of sockets asked for, for a test that waits for one.
    count: tokio::sync::watch::Sender<usize>,
    /// Where a lookup runs on the blocking pool and waits there for the test.
    held: Option<Held>,
    /// A pause after each socket opens, at [`Point::Opened`].
    pause: Option<Arc<Pause>>,
}

/// A lookup that runs on the blocking pool, as the one of the system does, and waits there until
/// the test opens its gate. No cancel stops it there.
struct Held {
    started: Arc<tokio::sync::Notify>,
    gate: Arc<(Mutex<bool>, std::sync::Condvar)>,
    /// The lookup ran to its end on the blocking pool.
    finished: Arc<std::sync::atomic::AtomicBool>,
    /// The check read the result of the lookup.
    read: std::sync::atomic::AtomicBool,
}

impl Default for Lookups {
    fn default() -> Self {
        Self {
            table: HashMap::new(),
            stalls: Vec::new(),
            refusing: Vec::new(),
            hanging: Vec::new(),
            asked: Mutex::default(),
            opened: Mutex::default(),
            stalled: tokio::sync::Notify::new(),
            count: tokio::sync::watch::Sender::new(0),
            held: None,
            pause: None,
        }
    }
}

impl Lookups {
    /// A fixture where each host of `table` has its addresses, in the order of the table.
    pub(crate) fn new(table: &[(&str, IpAddr)]) -> Arc<Self> {
        Arc::new(Self::with(table))
    }

    fn with(table: &[(&str, IpAddr)]) -> Self {
        let mut map: HashMap<String, Vec<IpAddr>> = HashMap::new();
        for (host, address) in table {
            map.entry(String::from(*host)).or_default().push(*address);
        }
        Self {
            table: map,
            ..Self::default()
        }
    }

    /// A fixture where `host` has no address at all.
    pub(crate) fn empty_for(host: &str) -> Arc<Self> {
        let mut fixture = Self::default();
        fixture.table.insert(String::from(host), Vec::new());
        Arc::new(fixture)
    }

    /// A fixture whose lookup of `host` never answers.
    pub(crate) fn stalling(host: &str) -> Arc<Self> {
        Arc::new(Self {
            stalls: vec![String::from(host)],
            ..Self::default()
        })
    }

    /// A fixture where each lookup runs on the blocking pool and waits there for
    /// [`Lookups::open_gate`].
    pub(crate) fn held(table: &[(&str, IpAddr)]) -> Arc<Self> {
        Arc::new(Self {
            held: Some(Held {
                started: Arc::new(tokio::sync::Notify::new()),
                gate: Arc::new((Mutex::new(false), std::sync::Condvar::new())),
                finished: Arc::default(),
                read: std::sync::atomic::AtomicBool::new(false),
            }),
            ..Self::with(table)
        })
    }

    /// Wait until a held lookup started on the blocking pool, within [`BOUND`].
    pub(crate) async fn started(&self) {
        let held = self.held.as_ref().expect("a held fixture");
        tokio::time::timeout(BOUND, held.started.notified())
            .await
            .expect("the lookup did not start");
    }

    /// Let a held lookup end.
    pub(crate) fn open_gate(&self) {
        let held = self.held.as_ref().expect("a held fixture");
        *held.gate.0.lock().unwrap() = true;
        held.gate.1.notify_all();
    }

    /// Whether a held lookup ran to its end, and whether the check read its result.
    pub(crate) fn ends(&self) -> (bool, bool) {
        let held = self.held.as_ref().expect("a held fixture");
        let ordering = std::sync::atomic::Ordering::SeqCst;
        (held.finished.load(ordering), held.read.load(ordering))
    }

    /// A fixture with no host, whose sockets stop in `pause` once they open.
    pub(crate) fn paused(pause: Arc<Pause>) -> Arc<Self> {
        Arc::new(Self {
            pause: Some(pause),
            ..Self::default()
        })
    }

    /// A fixture where each host of `table` has its addresses, and each socket to an address of
    /// `refusing` is refused.
    pub(crate) fn refusing(table: &[(&str, IpAddr)], refusing: &[IpAddr]) -> Arc<Self> {
        Arc::new(Self {
            refusing: refusing.to_vec(),
            ..Self::with(table)
        })
    }

    /// A fixture where each host of `table` has its addresses, and each socket to an address of
    /// `hanging` never opens.
    pub(crate) fn hanging(table: &[(&str, IpAddr)], hanging: &[IpAddr]) -> Arc<Self> {
        Arc::new(Self {
            hanging: hanging.to_vec(),
            ..Self::with(table)
        })
    }

    /// Wait until `count` sockets were asked for, within `bound` of the clock of tokio.
    pub(crate) async fn sockets(&self, count: usize, bound: Duration) {
        let mut seen = self.count.subscribe();
        tokio::time::timeout(bound, seen.wait_for(|opened| *opened >= count))
            .await
            .expect("the socket was not asked for")
            .unwrap();
    }

    /// The `Net` of a feed that uses this fixture.
    pub(crate) fn net(self: &Arc<Self>) -> Net {
        Net::Fixture(Arc::clone(self))
    }

    /// The addresses of `host`, or a failure where the table has none.
    pub(crate) async fn lookup(&self, host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
        self.asked.lock().unwrap().push(String::from(host));
        if let Some(held) = &self.held {
            let found = self.addresses(host, port);
            let (started, gate, finished) = (
                Arc::clone(&held.started),
                Arc::clone(&held.gate),
                Arc::clone(&held.finished),
            );
            let job = tokio::task::spawn_blocking(move || {
                started.notify_one();
                let (open, wakeup) = &*gate;
                let open = wakeup
                    .wait_timeout_while(open.lock().unwrap(), BOUND, |open| !*open)
                    .unwrap();
                drop(open);
                finished.store(true, std::sync::atomic::Ordering::SeqCst);
                found
            });
            let found = job.await.unwrap();
            held.read.store(true, std::sync::atomic::Ordering::SeqCst);
            return found;
        }
        if self.stalls.iter().any(|stall| stall == host) {
            self.stalled.notify_one();
            std::future::pending::<()>().await;
        }
        self.addresses(host, port)
    }

    fn addresses(&self, host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
        self.table
            .get(host)
            .map(|found| found.iter().map(|at| SocketAddr::new(*at, port)).collect())
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "not in the fixture"))
    }

    /// A socket to `address`, recorded before it opens.
    pub(crate) async fn open(&self, address: SocketAddr) -> io::Result<TcpStream> {
        self.opened.lock().unwrap().push(address);
        self.count.send_modify(|count| *count += 1);
        if self.hanging.contains(&address.ip()) {
            std::future::pending::<()>().await;
        }
        if self.refusing.contains(&address.ip()) {
            return Err(io::Error::from(io::ErrorKind::ConnectionRefused));
        }
        let socket = TcpStream::connect(address).await;
        if let Some(pause) = &self.pause {
            // One yield first, so the pause is never in the first poll of the open, which is the
            // one that runs under the gate, whatever that poll of tokio does.
            tokio::task::yield_now().await;
            pause.here(Point::Opened);
        }
        socket
    }

    /// Each host that the check looked up, in order.
    pub(crate) fn asked(&self) -> Vec<String> {
        self.asked.lock().unwrap().clone()
    }

    /// Each address that the check opened a socket to, in order.
    pub(crate) fn opened(&self) -> Vec<SocketAddr> {
        self.opened.lock().unwrap().clone()
    }

    /// Wait until a lookup reached its stall.
    pub(crate) async fn stalled(&self) {
        tokio::time::timeout(BOUND, self.stalled.notified())
            .await
            .expect("the lookup did not reach its stall");
    }
}

/// A test authority: a root, and the leaves that it signs.
pub(crate) struct Authority {
    root: CertificateDer<'static>,
    issuer: rcgen::Issuer<'static, rcgen::KeyPair>,
}

impl Authority {
    pub(crate) fn new() -> Self {
        let key = rcgen::KeyPair::generate().unwrap();
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        // A name of its own, so a leaf of another authority finds no root of this name.
        static COUNT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let count = COUNT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        params.distinguished_name.push(
            rcgen::DnType::CommonName,
            format!("release feed test root {count}"),
        );
        let root = params.self_signed(&key).unwrap().der().clone();
        Self {
            root,
            issuer: rcgen::Issuer::new(params, key),
        }
    }

    /// The roots that trust this authority alone.
    pub(crate) fn roots(&self) -> RootCertStore {
        let mut roots = RootCertStore::empty();
        roots.add(self.root.clone()).unwrap();
        roots
    }

    /// The configuration of a server whose leaf names `name`.
    fn server(&self, name: &str) -> rustls::ServerConfig {
        let key = rcgen::KeyPair::generate().unwrap();
        let params = rcgen::CertificateParams::new(vec![String::from(name)]).unwrap();
        let leaf = params.signed_by(&key, &self.issuer).unwrap();
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![leaf.der().clone()],
                PrivateKeyDer::Pkcs8(key.serialize_der().into()),
            )
            .unwrap()
    }
}

/// What the fake feed does with one request.
pub(crate) enum Reply {
    /// These bytes, then the end of the stream.
    Bytes(Vec<u8>),
    /// These bytes once the test lets them go ([`FakeFeed::release`]), then the end.
    Held(Vec<u8>),
    /// These bytes, then nothing until the peer closes.
    StallAfter(Vec<u8>),
    /// These pieces, each written and flushed on its own, then the end.
    Pieces(Vec<Vec<u8>>),
    /// A head of a chunked body, then chunks of 1 MiB up to `total` bytes. The feed records
    /// whether it wrote them all.
    Flood { head: Vec<u8>, total: usize },
}

/// One request that the feed read: its page and its head as text.
#[derive(Debug, Clone)]
pub(crate) struct Asked {
    pub(crate) page: u32,
    pub(crate) head: String,
}

type Replies = dyn Fn(&Asked) -> Reply + Send + Sync;

/// What the feed saw, which the test reads.
#[derive(Default)]
struct Seen {
    accepted: usize,
    asked: Vec<Asked>,
    /// Whether a flood wrote all of its bytes.
    flooded: Option<bool>,
}

/// A feed of releases over TLS on loopback, whose answers the test writes.
pub(crate) struct FakeFeed {
    address: SocketAddr,
    seen: Arc<Mutex<Seen>>,
    accepting: JoinHandle<()>,
    /// A permit for each request that arrived.
    arrived: Arc<Semaphore>,
    /// A permit for each held answer that the test lets go.
    gate: Arc<Semaphore>,
    /// A permit for each connection that the peer closed while the feed waited.
    closed: Arc<Semaphore>,
    /// A permit for each connection that the feed is done with.
    ended: Arc<Semaphore>,
}

impl FakeFeed {
    /// A feed whose leaf names `name`, answering each request by `script`.
    pub(crate) async fn start(
        authority: &Authority,
        name: &str,
        script: impl Fn(&Asked) -> Reply + Send + Sync + 'static,
    ) -> Self {
        Self::listen(Some(authority.server(name)), Arc::new(script)).await
    }

    /// A feed that accepts each connection and then says nothing, not even its TLS.
    pub(crate) async fn silent() -> Self {
        Self::listen(None, Arc::new(|_: &Asked| Reply::Bytes(Vec::new()))).await
    }

    async fn listen(config: Option<rustls::ServerConfig>, script: Arc<Replies>) -> Self {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let address = listener.local_addr().unwrap();
        let seen = Arc::new(Mutex::new(Seen::default()));
        let (arrived, gate, closed) = (
            Arc::new(Semaphore::new(0)),
            Arc::new(Semaphore::new(0)),
            Arc::new(Semaphore::new(0)),
        );
        let acceptor = config.map(|config| tokio_rustls::TlsAcceptor::from(Arc::new(config)));
        let serving = Serving {
            script,
            seen: Arc::clone(&seen),
            arrived: Arc::clone(&arrived),
            gate: Arc::clone(&gate),
            closed: Arc::clone(&closed),
        };
        let ended = Arc::new(Semaphore::new(0));
        let done = Arc::clone(&ended);
        let accepting = tokio::spawn(async move {
            while let Ok((socket, _)) = listener.accept().await {
                serving.seen.lock().unwrap().accepted += 1;
                let serving = serving.clone();
                let acceptor = acceptor.clone();
                let done = Arc::clone(&done);
                tokio::spawn(async move {
                    let _ = tokio::time::timeout(LIFE, serving.serve(acceptor, socket)).await;
                    done.add_permits(1);
                });
            }
        });
        Self {
            address,
            seen,
            accepting,
            arrived,
            gate,
            closed,
            ended,
        }
    }

    pub(crate) fn address(&self) -> SocketAddr {
        self.address
    }

    pub(crate) fn port(&self) -> u16 {
        self.address.port()
    }

    /// The connections that the feed accepted.
    pub(crate) fn accepted(&self) -> usize {
        self.seen.lock().unwrap().accepted
    }

    /// Each request that the feed read, in order.
    pub(crate) fn asked(&self) -> Vec<Asked> {
        self.seen.lock().unwrap().asked.clone()
    }

    /// The pages that the check asked, in order.
    pub(crate) fn pages(&self) -> Vec<u32> {
        self.asked().iter().map(|asked| asked.page).collect()
    }

    /// Whether a flood wrote all of its bytes: `None` before it ends.
    pub(crate) fn flooded(&self) -> Option<bool> {
        self.seen.lock().unwrap().flooded
    }

    /// Wait until a request arrived (or, for a silent feed, a connection).
    pub(crate) async fn arrived(&self) {
        take(&self.arrived, "the request").await;
    }

    /// Let one held answer go.
    pub(crate) fn release(&self) {
        self.gate.add_permits(1);
    }

    /// Wait until the peer closed a connection that the feed waited on.
    pub(crate) async fn closed(&self) {
        take(&self.closed, "the close of the peer").await;
    }

    /// Wait until the feed is done with a connection, whatever came on it.
    pub(crate) async fn ended(&self) {
        take(&self.ended, "the end of the connection").await;
    }
}

impl Drop for FakeFeed {
    fn drop(&mut self) {
        self.accepting.abort();
    }
}

#[derive(Clone)]
struct Serving {
    script: Arc<Replies>,
    seen: Arc<Mutex<Seen>>,
    arrived: Arc<Semaphore>,
    gate: Arc<Semaphore>,
    closed: Arc<Semaphore>,
}

impl Serving {
    async fn serve(
        self,
        acceptor: Option<tokio_rustls::TlsAcceptor>,
        mut socket: TcpStream,
    ) -> io::Result<()> {
        let Some(acceptor) = acceptor else {
            self.arrived.add_permits(1);
            self.wait_for_close(&mut socket).await;
            return Ok(());
        };
        let mut stream = acceptor.accept(socket).await?;
        let mut head = Vec::new();
        let mut byte = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            if stream.read(&mut byte).await? == 0 {
                return Ok(());
            }
            head.push(byte[0]);
        }
        let head = String::from_utf8_lossy(&head).into_owned();
        let page = head
            .split_once("&page=")
            .and_then(|(_, rest)| rest.split(|c: char| !c.is_ascii_digit()).next())
            .and_then(|digits| digits.parse().ok())
            .unwrap_or(0);
        let asked = Asked { page, head };
        let reply = (self.script)(&asked);
        self.seen.lock().unwrap().asked.push(asked);
        self.arrived.add_permits(1);
        match reply {
            Reply::Bytes(bytes) => {
                stream.write_all(&bytes).await?;
                stream.shutdown().await?;
            }
            Reply::Held(bytes) => {
                self.gate.acquire().await.unwrap().forget();
                stream.write_all(&bytes).await?;
                stream.shutdown().await?;
            }
            Reply::StallAfter(bytes) => {
                stream.write_all(&bytes).await?;
                stream.flush().await?;
                self.wait_for_close(&mut stream).await;
            }
            Reply::Pieces(pieces) => {
                for piece in pieces {
                    stream.write_all(&piece).await?;
                    stream.flush().await?;
                    tokio::task::yield_now().await;
                }
                stream.shutdown().await?;
            }
            Reply::Flood { head, total } => {
                stream.write_all(&head).await?;
                let chunk = vec![b' '; 1024 * 1024];
                let mut written = 0;
                let mut complete = true;
                while written < total {
                    let framed =
                        [format!("{:x}\r\n", chunk.len()).as_bytes(), &chunk, b"\r\n"].concat();
                    if stream.write_all(&framed).await.is_err() {
                        complete = false;
                        break;
                    }
                    written += chunk.len();
                }
                if complete {
                    complete = stream.write_all(b"0\r\n\r\n").await.is_ok();
                }
                self.seen.lock().unwrap().flooded = Some(complete);
            }
        }
        Ok(())
    }

    /// Read until the peer closes, then say so.
    async fn wait_for_close(&self, socket: &mut (impl AsyncRead + Unpin)) {
        let mut byte = [0u8; 1];
        while let Ok(1..) = socket.read(&mut byte).await {}
        self.closed.add_permits(1);
    }
}

/// What a fake proxy does with a connection.
#[derive(Clone)]
pub(crate) enum Act {
    /// It opens the tunnel to the address that its map names.
    Tunnel,
    /// It reads the first message, says so, and then answers nothing.
    Stall,
}

/// What a fake proxy was sent.
#[derive(Debug, Default, Clone)]
pub(crate) struct Sent {
    /// Each connection that it accepted.
    pub(crate) accepted: usize,
    /// Each destination of `CONNECT`, as `host:port`.
    pub(crate) connects: Vec<String>,
    /// Each user and password of RFC 1929.
    pub(crate) logins: Vec<(Vec<u8>, Vec<u8>)>,
    /// Each head of an HTTP `CONNECT`.
    pub(crate) heads: Vec<String>,
    /// Each byte that it read from a client, in order, before any parse.
    pub(crate) raw: Vec<u8>,
}

/// The socket of a client of a fake proxy, which adds each byte that it reads to `raw` of [`Sent`].
struct Recorded {
    socket: TcpStream,
    sent: Arc<Mutex<Sent>>,
}

impl AsyncRead for Recorded {
    fn poll_read(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let before = buffer.filled().len();
        let polled = Pin::new(&mut this.socket).poll_read(context, buffer);
        if let Poll::Ready(Ok(())) = polled {
            let read = &buffer.filled()[before..];
            this.sent.lock().unwrap().raw.extend_from_slice(read);
        }
        polled
    }
}

impl AsyncWrite for Recorded {
    fn poll_write(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().socket).poll_write(context, bytes)
    }

    fn poll_flush(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().socket).poll_flush(context)
    }

    fn poll_shutdown(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().socket).poll_shutdown(context)
    }
}

#[derive(Clone, Copy)]
enum Kind {
    Socks5,
    Http,
}

/// A fake proxy on loopback.
pub(crate) struct Proxy {
    address: SocketAddr,
    sent: Arc<Mutex<Sent>>,
    accepting: JoinHandle<()>,
    stalled: Arc<Semaphore>,
    closed: Arc<Semaphore>,
    /// A permit for each connection whose service ended.
    ended: Arc<Semaphore>,
}

#[derive(Clone)]
struct Tunnels {
    kind: Kind,
    map: Arc<HashMap<String, SocketAddr>>,
    act: Act,
    sent: Arc<Mutex<Sent>>,
    stalled: Arc<Semaphore>,
    /// A permit for each stalled connection that the peer closed.
    closed: Arc<Semaphore>,
}

impl Proxy {
    /// A fake SOCKS5 proxy that takes any login, and maps each host of `map`.
    pub(crate) async fn socks5(map: &[(&str, SocketAddr)], act: Act) -> Self {
        Self::start(Kind::Socks5, map, act).await
    }

    /// A fake HTTP proxy that maps each host of `map`.
    pub(crate) async fn http(map: &[(&str, SocketAddr)], act: Act) -> Self {
        Self::start(Kind::Http, map, act).await
    }

    async fn start(kind: Kind, map: &[(&str, SocketAddr)], act: Act) -> Self {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let address = listener.local_addr().unwrap();
        let sent = Arc::new(Mutex::new(Sent::default()));
        let stalled = Arc::new(Semaphore::new(0));
        let closed = Arc::new(Semaphore::new(0));
        let ended = Arc::new(Semaphore::new(0));
        let tunnels = Tunnels {
            kind,
            map: Arc::new(
                map.iter()
                    .map(|(host, at)| (String::from(*host), *at))
                    .collect(),
            ),
            act,
            sent: Arc::clone(&sent),
            stalled: Arc::clone(&stalled),
            closed: Arc::clone(&closed),
        };
        let served = Arc::clone(&ended);
        let accepting = tokio::spawn(async move {
            while let Ok((socket, _)) = listener.accept().await {
                tunnels.sent.lock().unwrap().accepted += 1;
                let (tunnels, served) = (tunnels.clone(), Arc::clone(&served));
                tokio::spawn(async move {
                    let socket = Recorded {
                        socket,
                        sent: Arc::clone(&tunnels.sent),
                    };
                    let _ = tokio::time::timeout(LIFE, tunnels.serve(socket)).await;
                    served.add_permits(1);
                });
            }
        });
        Self {
            address,
            sent,
            accepting,
            stalled,
            closed,
            ended,
        }
    }

    pub(crate) fn address(&self) -> SocketAddr {
        self.address
    }

    /// What the proxy was sent so far.
    pub(crate) fn sent(&self) -> Sent {
        self.sent.lock().unwrap().clone()
    }

    /// Stop the proxy: its listener is closed once this returns, so its port refuses.
    pub(crate) async fn stop(&mut self) {
        self.accepting.abort();
        let _ = (&mut self.accepting).await;
    }

    /// Wait until a connection reached its stall.
    pub(crate) async fn stalled(&self) {
        take(&self.stalled, "the stall of the proxy").await;
    }

    /// Wait until the peer closed a stalled connection.
    pub(crate) async fn closed(&self) {
        take(&self.closed, "the close of the peer").await;
    }

    /// Wait until the service of a connection ended.
    pub(crate) async fn ended(&self) {
        take(&self.ended, "the end of a connection of the proxy").await;
    }
}

impl Drop for Proxy {
    fn drop(&mut self) {
        self.accepting.abort();
    }
}

impl Tunnels {
    async fn serve(self, socket: Recorded) -> io::Result<()> {
        match self.kind {
            Kind::Socks5 => self.socks5(socket).await,
            Kind::Http => self.http(socket).await,
        }
    }

    async fn stall(&self, socket: &mut Recorded) {
        self.stalled.add_permits(1);
        let mut byte = [0u8; 1];
        while let Ok(1..) = socket.read(&mut byte).await {}
        self.closed.add_permits(1);
    }

    async fn socks5(self, mut socket: Recorded) -> io::Result<()> {
        let mut head = [0u8; 2];
        socket.read_exact(&mut head).await?;
        let mut methods = vec![0u8; usize::from(head[1])];
        socket.read_exact(&mut methods).await?;
        if let Act::Stall = self.act {
            self.stall(&mut socket).await;
            return Ok(());
        }
        if methods.contains(&0x02) {
            socket.write_all(&[0x05, 0x02]).await?;
            let mut version = [0u8; 2];
            socket.read_exact(&mut version).await?;
            let mut user = vec![0u8; usize::from(version[1])];
            socket.read_exact(&mut user).await?;
            let mut length = [0u8; 1];
            socket.read_exact(&mut length).await?;
            let mut password = vec![0u8; usize::from(length[0])];
            socket.read_exact(&mut password).await?;
            self.sent.lock().unwrap().logins.push((user, password));
            socket.write_all(&[0x01, 0x00]).await?;
        } else {
            socket.write_all(&[0x05, 0x00]).await?;
        }
        let mut request = [0u8; 4];
        socket.read_exact(&mut request).await?;
        let host = match request[3] {
            0x03 => {
                let mut length = [0u8; 1];
                socket.read_exact(&mut length).await?;
                let mut name = vec![0u8; usize::from(length[0])];
                socket.read_exact(&mut name).await?;
                String::from_utf8_lossy(&name).into_owned()
            }
            0x01 => {
                let mut four = [0u8; 4];
                socket.read_exact(&mut four).await?;
                std::net::Ipv4Addr::from(four).to_string()
            }
            _ => {
                let mut six = [0u8; 16];
                socket.read_exact(&mut six).await?;
                format!("[{}]", std::net::Ipv6Addr::from(six))
            }
        };
        let mut port = [0u8; 2];
        socket.read_exact(&mut port).await?;
        let port = u16::from_be_bytes(port);
        self.sent
            .lock()
            .unwrap()
            .connects
            .push(format!("{host}:{port}"));
        let Some(origin) = self.map.get(&host).copied() else {
            // Host unreachable, bound to nothing.
            return socket
                .write_all(&[0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await;
        };
        let mut upstream = TcpStream::connect(origin).await?;
        socket
            .write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
            .await?;
        tokio::io::copy_bidirectional(&mut socket, &mut upstream).await?;
        Ok(())
    }

    async fn http(self, mut socket: Recorded) -> io::Result<()> {
        let mut head = Vec::new();
        let mut byte = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") && head.len() < 8192 {
            if socket.read(&mut byte).await? == 0 {
                return Ok(());
            }
            head.push(byte[0]);
        }
        let head = String::from_utf8_lossy(&head).into_owned();
        self.sent.lock().unwrap().heads.push(head.clone());
        if let Act::Stall = self.act {
            self.stall(&mut socket).await;
            return Ok(());
        }
        let authority = head
            .strip_prefix("CONNECT ")
            .and_then(|rest| rest.split_once(' '))
            .map(|(authority, _)| String::from(authority))
            .unwrap_or_default();
        self.sent.lock().unwrap().connects.push(authority.clone());
        let host = authority
            .rsplit_once(':')
            .map_or(authority.as_str(), |(host, _)| host);
        let Some(origin) = self.map.get(host).copied() else {
            return socket.write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n").await;
        };
        let mut upstream = TcpStream::connect(origin).await?;
        socket
            .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
            .await?;
        tokio::io::copy_bidirectional(&mut socket, &mut upstream).await?;
        Ok(())
    }
}

/// An answer of HTTP/1.1: the status line, the headers, a `content-length`, and the body.
pub(crate) fn answer(status: &str, headers: &[(&str, &str)], body: &[u8]) -> Vec<u8> {
    let mut out = format!("HTTP/1.1 {status}\r\n");
    for (name, value) in headers {
        out.push_str(&format!("{name}: {value}\r\n"));
    }
    out.push_str(&format!(
        "content-length: {}\r\nconnection: close\r\n\r\n",
        body.len()
    ));
    [out.into_bytes(), body.to_vec()].concat()
}

/// A 200 of JSON with `body`, as GitHub answers it.
pub(crate) fn json(body: &str) -> Vec<u8> {
    answer(
        "200 OK",
        &[("content-type", "application/json; charset=utf-8")],
        body.as_bytes(),
    )
}

/// A page of releases of these tags, neither drafts nor marked pre-releases.
pub(crate) fn releases(tags: &[&str]) -> String {
    let entries: Vec<String> = tags
        .iter()
        .map(|tag| format!(r#"{{"tag_name":"{tag}","draft":false,"prerelease":false}}"#))
        .collect();
    format!("[{}]", entries.join(","))
}

/// A full page of 30 entries whose tags are outside the grammar.
pub(crate) fn full_page() -> String {
    let tags: Vec<String> = (0..30).map(|at| format!("console-v{at}")).collect();
    let tags: Vec<&str> = tags.iter().map(String::as_str).collect();
    releases(&tags)
}

/// One step of a [`Script`].
pub(crate) enum Step {
    /// The check reads these releases.
    Found(Vec<Release>),
    /// The check fails.
    Fails(Failure),
    /// The check panics.
    Panics,
}

/// A good check of `tags`, each with neither flag.
pub(crate) fn found(tags: &[&str]) -> Step {
    flagged(&tags.iter().map(|tag| (*tag, false)).collect::<Vec<_>>())
}

/// A good check of each tag with its flag `prerelease`.
pub(crate) fn flagged(tags: &[(&str, bool)]) -> Step {
    Step::Found(
        tags.iter()
            .map(|(tag, prerelease)| {
                let flags = ReleaseFlags {
                    draft: false,
                    prerelease: *prerelease,
                };
                Release::new(tag, flags).unwrap()
            })
            .collect(),
    )
}

/// A check that fails with `reason`.
pub(crate) fn fails(reason: Reason) -> Step {
    Step::Fails(Failure::new(reason, "a failure of the script"))
}

/// The checks of a test, in order, with no IO. Past its last step, a check never ends.
pub(crate) struct Script {
    steps: Mutex<VecDeque<Step>>,
    checks: AtomicUsize,
}

impl Script {
    pub(crate) fn new(steps: Vec<Step>) -> Arc<Self> {
        Arc::new(Self {
            steps: Mutex::new(steps.into()),
            checks: AtomicUsize::new(0),
        })
    }

    pub(crate) async fn check(&self) -> Result<Vec<Release>, Failure> {
        self.checks.fetch_add(1, Ordering::SeqCst);
        let step = self.steps.lock().unwrap().pop_front();
        match step {
            Some(Step::Found(releases)) => Ok(releases),
            Some(Step::Fails(failure)) => Err(failure),
            Some(Step::Panics) => panic!("the script panics, as a defect would"),
            None => std::future::pending().await,
        }
    }

    /// The checks that started.
    pub(crate) fn checks(&self) -> usize {
        self.checks.load(Ordering::SeqCst)
    }
}

/// Wait for `done` through `yield_now` alone, which arms no timer: a paused clock cannot move
/// under it, and the bound of the loop ends a wait that never comes.
pub(crate) async fn yielding(done: impl Fn() -> bool, what: &str) {
    for _ in 0..10_000 {
        if done() {
            return;
        }
        tokio::task::yield_now().await;
    }
    panic!("{what} did not happen");
}

/// The deadlines that the task arms, each before it sleeps.
#[derive(Default)]
pub(crate) struct Probe {
    armed: Mutex<Vec<Instant>>,
}

impl Probe {
    pub(crate) fn armed(&self, at: Instant) {
        self.armed.lock().unwrap().push(at);
    }

    /// Each deadline armed so far, in order.
    pub(crate) fn deadlines(&self) -> Vec<Instant> {
        self.armed.lock().unwrap().clone()
    }

    /// Wait until `count` deadlines were armed.
    pub(crate) async fn wait(&self, count: usize) {
        yielding(|| self.armed.lock().unwrap().len() >= count, "the deadline").await;
    }
}

/// Where a [`Pause`] stops the task.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Point {
    /// In the lookup fixture, after a socket opens and before the connect goes on with it.
    Opened,
    /// In the feed, after TLS and before the hand-off of the request to hyper.
    Request,
    /// In the task, after the check and before the publish takes the lock.
    Publish,
}

/// A synchronous pause of the task at its point, once. The thread of the runtime waits there, so
/// an abort cannot cut the task: it runs on from the pause to its next `.await`. A thread of the
/// test acts in the pause and then releases it. Each wait is bounded by [`BOUND`] of the real
/// clock.
pub(crate) struct Pause {
    point: Point,
    used: AtomicBool,
    reached: (Mutex<mpsc::Sender<()>>, Mutex<mpsc::Receiver<()>>),
    release: (Mutex<mpsc::Sender<()>>, Mutex<mpsc::Receiver<()>>),
}

impl Pause {
    pub(crate) fn at(point: Point) -> Arc<Self> {
        let (reached, seen) = mpsc::channel();
        let (release, waits) = mpsc::channel();
        Arc::new(Self {
            point,
            used: AtomicBool::new(false),
            reached: (Mutex::new(reached), Mutex::new(seen)),
            release: (Mutex::new(release), Mutex::new(waits)),
        })
    }

    /// The task at `point`: the first time at the point of the pause, wait for the release.
    pub(crate) fn here(&self, point: Point) {
        if point != self.point || self.used.swap(true, Ordering::SeqCst) {
            return;
        }
        let _ = self.reached.0.lock().unwrap().send(());
        let released = self.release.1.lock().unwrap().recv_timeout(BOUND);
        assert!(released.is_ok(), "nobody released the pause");
    }

    /// Wait, on a thread of the test, until the task is in the pause.
    pub(crate) fn reached(&self) {
        self.reached
            .1
            .lock()
            .unwrap()
            .recv_timeout(BOUND)
            .expect("the task did not reach the pause");
    }

    /// Let the task run on.
    pub(crate) fn release(&self) {
        let _ = self.release.0.lock().unwrap().send(());
    }
}
