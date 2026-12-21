//! The fixtures of the tests of a try over TLS and QUIC: fakes of TLS and QUIC whose answers come
//! from a [`Primary`], relays in front of them on an address of their own that record each octet of
//! the client, guards of the other protocol on the port of each relay, and a hold of the paused
//! clock.

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Mutex;
use std::sync::atomic::AtomicUsize;

use resolver::testing::xot::{Authority, Fake, Reply, Setup};
use resolver::testing::xot_quic::{QuicFake, QuicReply};
use resolver::xot::XotClients;
use tadoru_core::Transport;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::task::JoinHandle;
use tokio::time::Instant;

use super::primary::Streamed;
use super::*;

/// The name that the certificate of each fake holds.
pub(super) const NAME: &str = "primary.test";

/// The timers of the copies: a refresh of 300 seconds, a retry of 60, and an expire of 7,200.
pub(super) const TIMERS: (u32, u32, u32) = (300, 60, 7200);

/// The order of the accepts over every relay, so a test reads which relay a try asked first.
static ORDER: AtomicUsize = AtomicUsize::new(0);

/// The loopback address `127.0.0.last`.
pub(super) fn ip(last: u8) -> Ipv4Addr {
    Ipv4Addr::new(127, 0, 0, last)
}

/// A primary of `copy.test` at `serial` with [`TIMERS`]: the source of the answers of a fake.
pub(super) async fn source(serial: u32) -> Primary {
    let served = Served {
        timers: TIMERS,
        ..Served::at(serial)
    };
    Primary::new(&[("copy.test", served)]).await
}

/// An authority of the tests and clients that trust it alone.
pub(super) fn trusted() -> (Authority, XotClients) {
    let authority = Authority::new();
    let clients = XotClients::new(authority.roots());
    (authority, clients)
}

/// The setup of a fake of DoT that shows a leaf of `authority` for [`NAME`].
pub(super) fn dot(authority: &Authority) -> Setup {
    Setup::dot(authority.issue(&[NAME]).certified())
}

/// The `zone.toml` of the secondary `copy.test` with `entries`, then `more`.
pub(super) fn encrypted(entries: &[String], more: &str) -> String {
    let list: Vec<String> = entries.iter().map(|entry| format!("\"{entry}\"")).collect();
    format!(
        "name = \"copy.test\"\nkind = \"secondary\"\nprimaries = [{}]\n{more}",
        list.join(", ")
    )
}

/// A server whose task asks encrypted primaries with `clients`, over the secondaries `zones`.
pub(super) fn started_xot(zones: &[(&str, String)], clients: XotClients) -> Running {
    started_over(zones, |_, _| {}, None, Some(clients))
}

/// The wire form of `apex`, which no octet of an encrypted client may show.
pub(super) fn clear(apex: &str) -> Vec<u8> {
    primary::name(apex).wire().to_vec()
}

/// Whether `octets` hold `apex` in clear, in any case.
pub(super) fn shows(octets: &[u8], apex: &str) -> bool {
    let wire = clear(apex);
    octets
        .windows(wire.len())
        .any(|window| window.eq_ignore_ascii_case(&wire))
}

/// A TCP listener and a UDP socket on one port of `ip`.
async fn both(ip: Ipv4Addr) -> (TcpListener, UdpSocket) {
    loop {
        let tcp = TcpListener::bind((ip, 0)).await.unwrap();
        let port = tcp.local_addr().unwrap().port();
        if let Ok(udp) = UdpSocket::bind((ip, port)).await {
            return (tcp, udp);
        }
    }
}

/// One connection that a relay accepted.
#[derive(Debug, Clone)]
pub(super) struct Accepted {
    /// The instant of the accept, on the clock of the test.
    pub(super) at: Instant,
    /// Its place among the accepts of every relay.
    pub(super) order: usize,
    client: Arc<Mutex<Vec<u8>>>,
    /// The octets that a mute relay sends to the client.
    nudges: Option<tokio::sync::mpsc::UnboundedSender<Vec<u8>>>,
}

impl Accepted {
    /// The octets that the client sent on it so far.
    pub(super) fn octets(&self) -> Vec<u8> {
        self.client.lock().unwrap().clone()
    }

    /// Send the client the first octet of the header of a record of TLS, on a mute relay: rustls
    /// keeps it and waits for the rest, so a handshake stays pending, and its read wakes.
    pub(super) fn nudge(&self) {
        let nudges = self.nudges.as_ref().expect("a mute relay");
        nudges.send(vec![0x16]).unwrap();
    }
}

/// A relay of TCP on a port of its own in front of a fake, or a mute one that forwards nothing,
/// with a guard of UDP on the same port.
pub(super) struct TcpRelay {
    pub(super) address: SocketAddr,
    accepted: Arc<Mutex<Vec<Accepted>>>,
    udp: Arc<AtomicUsize>,
    tasks: [JoinHandle<()>; 2],
}

impl Drop for TcpRelay {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}

impl TcpRelay {
    /// A relay on `ip` in front of `target`, or a mute one where it is `None`.
    pub(super) async fn start(ip: Ipv4Addr, target: Option<SocketAddr>) -> Self {
        let (tcp, udp) = both(ip).await;
        let address = tcp.local_addr().unwrap();
        let accepted = Arc::new(Mutex::new(Vec::new()));
        let counted = Arc::new(AtomicUsize::new(0));
        let kept = Arc::clone(&accepted);
        let accepting = tokio::spawn(async move {
            while let Ok((client, _)) = tcp.accept().await {
                let octets = Arc::new(Mutex::new(Vec::new()));
                let (nudges, nudged) = tokio::sync::mpsc::unbounded_channel();
                kept.lock().unwrap().push(Accepted {
                    at: Instant::now(),
                    order: ORDER.fetch_add(1, Ordering::SeqCst),
                    client: Arc::clone(&octets),
                    nudges: target.is_none().then_some(nudges),
                });
                tokio::spawn(relayed(client, target, octets, nudged));
            }
        });
        let guard = Arc::clone(&counted);
        let guarding = tokio::spawn(async move {
            let mut buffer = [0u8; 2048];
            while udp.recv_from(&mut buffer).await.is_ok() {
                guard.fetch_add(1, Ordering::SeqCst);
            }
        });
        Self {
            address,
            accepted,
            udp: counted,
            tasks: [accepting, guarding],
        }
    }

    /// Each connection accepted so far.
    pub(super) fn accepted(&self) -> Vec<Accepted> {
        self.accepted.lock().unwrap().clone()
    }

    /// The connections accepted so far.
    pub(super) fn accepts(&self) -> usize {
        self.accepted.lock().unwrap().len()
    }

    /// The datagrams that the guard of UDP took.
    pub(super) fn udp(&self) -> usize {
        self.udp.load(Ordering::SeqCst)
    }

    /// An entry of TLS for the relay, by [`NAME`] and its address.
    pub(super) fn entry(&self) -> String {
        format!(
            "tls://{NAME}:{} ({})",
            self.address.port(),
            self.address.ip()
        )
    }
}

/// Carry `client` to `target` and back, keeping each octet of the client, also after the target
/// closed. With no target, read the client to its end and forward nothing.
async fn relayed(
    client: TcpStream,
    target: Option<SocketAddr>,
    octets: Arc<Mutex<Vec<u8>>>,
    mut nudged: tokio::sync::mpsc::UnboundedReceiver<Vec<u8>>,
) {
    let (mut reading, mut writing) = client.into_split();
    let upstream = match target {
        Some(target) => TcpStream::connect(target).await.ok(),
        None => None,
    };
    let (mut up, down) = match upstream {
        Some(upstream) => {
            let (mut from, to) = upstream.into_split();
            let down = tokio::spawn(async move {
                let _ = tokio::io::copy(&mut from, &mut writing).await;
                let _ = writing.shutdown().await;
            });
            (Some(to), Some(down))
        }
        None => {
            let nudging = tokio::spawn(async move {
                while let Some(nudge) = nudged.recv().await {
                    let _ = writing.write_all(&nudge).await;
                }
            });
            (None, Some(nudging))
        }
    };
    let mut buffer = [0u8; 4096];
    while let Ok(read) = reading.read(&mut buffer).await {
        if read == 0 {
            break;
        }
        octets.lock().unwrap().extend_from_slice(&buffer[..read]);
        if let Some(to) = up.as_mut()
            && to.write_all(&buffer[..read]).await.is_err()
        {
            up = None;
        }
    }
    if let Some(mut to) = up {
        let _ = to.shutdown().await;
    }
    if let Some(down) = down {
        // The nudges of a mute relay end with its client.
        if target.is_none() {
            down.abort();
        }
        let _ = down.await;
    }
}

/// A relay of UDP on a port of its own in front of a fake of QUIC, which keeps each datagram of
/// the client, with a guard of TCP on the same port.
pub(super) struct QuicRelay {
    pub(super) address: SocketAddr,
    datagrams: Arc<Mutex<Vec<Vec<u8>>>>,
    tcp: Arc<AtomicUsize>,
    tasks: [JoinHandle<()>; 3],
}

impl Drop for QuicRelay {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}

impl QuicRelay {
    /// A relay on `ip` in front of `target`.
    pub(super) async fn start(ip: Ipv4Addr, target: SocketAddr) -> Self {
        let (tcp, outer) = both(ip).await;
        let outer = Arc::new(outer);
        let address = outer.local_addr().unwrap();
        let inner = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        inner.connect(target).await.unwrap();
        let datagrams = Arc::new(Mutex::new(Vec::new()));
        let client = Arc::new(Mutex::new(None));
        let up = {
            let (outer, inner, kept, client) = (
                Arc::clone(&outer),
                Arc::clone(&inner),
                Arc::clone(&datagrams),
                Arc::clone(&client),
            );
            tokio::spawn(async move {
                let mut buffer = vec![0u8; 65_536];
                while let Ok((read, from)) = outer.recv_from(&mut buffer).await {
                    let datagram = buffer[..read].to_vec();
                    kept.lock().unwrap().push(datagram);
                    *client.lock().unwrap() = Some(from);
                    let _ = inner.send(&buffer[..read]).await;
                }
            })
        };
        let down = tokio::spawn(async move {
            let mut buffer = vec![0u8; 65_536];
            while let Ok(read) = inner.recv(&mut buffer).await {
                let to = *client.lock().unwrap();
                if let Some(to) = to {
                    let _ = outer.send_to(&buffer[..read], to).await;
                }
            }
        });
        let counted = Arc::new(AtomicUsize::new(0));
        let guard = Arc::clone(&counted);
        let guarding = tokio::spawn(async move {
            while tcp.accept().await.is_ok() {
                guard.fetch_add(1, Ordering::SeqCst);
            }
        });
        Self {
            address,
            datagrams,
            tcp: counted,
            tasks: [up, down, guarding],
        }
    }

    /// Each datagram of the client so far.
    pub(super) fn datagrams(&self) -> Vec<Vec<u8>> {
        self.datagrams.lock().unwrap().clone()
    }

    /// The datagrams of the client so far.
    pub(super) fn count(&self) -> usize {
        self.datagrams.lock().unwrap().len()
    }

    /// The connections that the guard of TCP accepted.
    pub(super) fn tcp(&self) -> usize {
        self.tcp.load(Ordering::SeqCst)
    }

    /// An entry of QUIC for the relay, by [`NAME`] and its address.
    pub(super) fn entry(&self) -> String {
        format!(
            "quic://{NAME}:{} ({})",
            self.address.port(),
            self.address.ip()
        )
    }
}

/// The frames that `primary` answers to the query `wire` of a stream of `transport`, which its
/// list of queries names `over`: none where it drops the query.
fn frames_of(
    primary: &Primary,
    wire: &[u8],
    transport: Transport,
    over: &'static str,
) -> Vec<Vec<u8>> {
    match primary.streamed(wire, transport, over) {
        Streamed::Frames(frames) => frames,
        Streamed::Refused(refusal) => vec![refusal],
        Streamed::Dropped => Vec::new(),
    }
}

/// A fake of TLS whose answers come from `source`, behind a relay on `ip`.
pub(super) struct TlsPrimary {
    pub(super) fake: Fake,
    pub(super) relay: TcpRelay,
}

impl TlsPrimary {
    /// A fake of `setup` on loopback, which answers by `source`, behind a relay on `ip`.
    pub(super) async fn start(ip: Ipv4Addr, source: &Primary, mut setup: Setup) -> Self {
        let source = source.clone();
        setup.answers = Some(Arc::new(move |_, wire: &[u8]| {
            let frames = frames_of(&source, wire, Transport::Tls, "tls");
            let close = frames.is_empty();
            Reply {
                close,
                ..Reply::of(frames)
            }
        }));
        let fake = Fake::start(setup).await;
        let relay = TcpRelay::start(ip, Some(fake.address)).await;
        Self { fake, relay }
    }

    /// The entry of the relay.
    pub(super) fn entry(&self) -> String {
        self.relay.entry()
    }
}

/// A fake of QUIC whose answers come from `source`, behind a relay on `ip`.
pub(super) struct QuicPrimary {
    _fake: QuicFake,
    pub(super) relay: QuicRelay,
}

impl QuicPrimary {
    /// A fake of `setup` on loopback, which answers by `source`, behind a relay on `ip`.
    pub(super) async fn start(ip: Ipv4Addr, source: &Primary, setup: Setup) -> Self {
        let source = source.clone();
        let answers = Arc::new(move |_: usize, wire: &[u8]| {
            QuicReply::of(frames_of(&source, wire, Transport::Quic, "quic"))
        });
        let fake = QuicFake::start(setup, answers, None).await;
        let relay = QuicRelay::start(ip, fake.address).await;
        Self { _fake: fake, relay }
    }

    /// The entry of the relay.
    pub(super) fn entry(&self) -> String {
        self.relay.entry()
    }
}

/// The free places of `primary` in `places`: all of them where the map holds none.
pub(super) fn free(places: &Places, primary: SocketAddr) -> usize {
    let primaries = places.primaries.lock().unwrap();
    primaries
        .get(&primary)
        .map_or(crate::secondary::PER_PRIMARY, |places| {
            places.available_permits()
        })
}

/// The tries that wait for a place of `primary` in `places`. Each wait holds the places of the
/// primary from its take until its acquire ends, beside the map and each place that is taken; the
/// take clones them and polls the acquire in one poll, so a wait that this counts is in the queue.
#[cfg(debug_assertions)]
pub(super) fn waiting(places: &Places, primary: SocketAddr) -> usize {
    let primaries = places.primaries.lock().unwrap();
    primaries.get(&primary).map_or(0, |places| {
        let taken = crate::secondary::PER_PRIMARY - places.available_permits();
        Arc::strong_count(places) - 1 - taken
    })
}

/// A hold of the paused clock: a blocking task that waits until the hold drops. While it runs,
/// tokio never moves a paused clock on its own, so only an advance of the test moves it.
pub(super) struct Still(Option<std::sync::mpsc::Sender<()>>);

impl Still {
    pub(super) fn hold() -> Self {
        let (hold, held) = std::sync::mpsc::channel::<()>();
        tokio::task::spawn_blocking(move || {
            let _ = held.recv();
        });
        Self(Some(hold))
    }
}

impl Drop for Still {
    fn drop(&mut self) {
        drop(self.0.take());
    }
}

/// Wait for `done` with the clock held, at most 5 seconds of real time.
pub(super) async fn soon(what: &str, done: impl Fn() -> bool) {
    let end = std::time::Instant::now() + Duration::from_secs(5);
    while !done() {
        assert!(std::time::Instant::now() < end, "waited for {what}");
        tokio::task::yield_now().await;
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// Wait, with the clock held, until try `count` of `copy.test` ended and the report holds it.
pub(super) async fn ended_held(running: &Running, count: usize) {
    soon(&format!("try {count}"), || {
        running.ended() >= count
            && running
                .report("copy.test")
                .is_some_and(|tried| tried.last_try.is_some() && !tried.running)
    })
    .await;
    assert_eq!(running.ended(), count, "one try at a time");
}

/// Move the held clock past the next check of `copy.test`.
pub(super) async fn past_the_next_check(running: &Running) {
    let due = running.tried("copy.test").next_check_at.unwrap();
    let wait = due
        .duration_since(running.shared.wall.now())
        .unwrap_or_default();
    tokio::time::advance(wait + Duration::from_secs(1)).await;
}

/// `future`, with each of its polls counted in `polls` once it is over, for a test: when the count
/// grows, that poll ended, and each count that it moved is in place.
pub(in crate::secondary) fn polled<'p, F: std::future::Future + 'p>(
    polls: &'p std::sync::atomic::AtomicUsize,
    future: F,
) -> impl std::future::Future<Output = F::Output> + 'p {
    let mut future = Box::pin(future);
    std::future::poll_fn(move |context| {
        let polled = future.as_mut().poll(context);
        polls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        polled
    })
}

/// A hold of the gates of the sends of the tries over TLS and QUIC: while a test holds it, each
/// gate that a socket asks waits inside its poll, after it counted itself.
#[derive(Debug, Default)]
pub(in crate::secondary) struct GatePause {
    asked: AtomicUsize,
    held: Mutex<()>,
}

impl GatePause {
    /// Count the ask of a gate, then wait while a test holds the pause.
    pub(in crate::secondary) fn wait(&self) {
        self.asked.fetch_add(1, Ordering::SeqCst);
        drop(
            self.held
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        );
    }

    /// The asks of the gates so far.
    pub(super) fn asked(&self) -> usize {
        self.asked.load(Ordering::SeqCst)
    }

    /// Hold every gate until the guard drops.
    pub(super) fn hold(&self) -> std::sync::MutexGuard<'_, ()> {
        self.held.lock().unwrap()
    }
}
