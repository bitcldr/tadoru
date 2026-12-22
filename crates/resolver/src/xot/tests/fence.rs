//! The fence of the sends of the clients, and the bound of a revocation: the one send of a QUIC
//! socket that passed its gate before the revocation, and no connect of a new link after it.
//!
//! Each test holds a send of a real gated socket of a link between its gate and its system call.
//! The socket is kept after its link closed, as a driver of quinn keeps the socket of a
//! connection that drains. Each wait has a cap, each held step goes free when its guard drops,
//! and each thread is joined within the cap, so a failed assert never hangs.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread::JoinHandle;
use std::time::Duration;

use quinn::AsyncUdpSocket;
use quinn::udp::Transmit;
use rustls::RootCertStore;
use tadoru_core::EncryptedPrimary;
use tokio::time::Instant;

use super::exchange::{answer, soa, until, whole};
use super::fake::{Fake, Reply, Setup, self_signed};
use super::quic::{Counting, Primary, entry_of};
use super::quic_fake::{QuicAnswers, QuicFake, QuicReply, UdpRelay};
use super::{NAME, by_name, zone_policy};
use crate::UpstreamClient;
use crate::xot::hooks::{BEFORE_BIND, SOCKETS, Step};
use crate::xot::socket::{GatedSocket, LinkUdp};
use crate::xot::{LinkFailed, PrimaryPolicy, SharedGate, XotClients, ZoneTls};

/// The longest real time that a wait of these tests takes.
const CAP: Duration = Duration::from_secs(5);

/// A step that the guard releases when it drops, also on a failed assert.
struct Released(Arc<Step>);

impl Drop for Released {
    fn drop(&mut self) {
        self.0.release();
    }
}

/// The output of `thread`, which must end within [`CAP`].
fn joined<T>(thread: JoinHandle<T>) -> T {
    let start = std::time::Instant::now();
    while !thread.is_finished() {
        assert!(start.elapsed() < CAP, "a thread of the test did not end");
        std::thread::sleep(Duration::from_millis(1));
    }
    thread.join().unwrap()
}

/// Wait until `done`, within [`CAP`].
async fn waited_for(what: &str, mut done: impl FnMut() -> bool) {
    let start = std::time::Instant::now();
    while !done() {
        assert!(start.elapsed() < CAP, "{what} did not come within {CAP:?}");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

/// One datagram of `contents` to `to`.
fn datagram(to: SocketAddr, contents: &[u8]) -> Transmit<'_> {
    Transmit {
        destination: to,
        ecn: None,
        contents,
        segment_size: None,
        src_ip: None,
    }
}

/// A send of one datagram through `socket` to `to` on a thread of its own.
fn sent_apart(socket: &Arc<GatedSocket>, to: SocketAddr) -> JoinHandle<bool> {
    let socket = Arc::clone(socket);
    std::thread::spawn(move || socket.try_send(&datagram(to, b"held")).is_ok())
}

/// A gate that holds while `holding` does.
fn flagged(holding: &Arc<AtomicBool>) -> SharedGate {
    let holding = Arc::clone(holding);
    Arc::new(move || holding.load(Ordering::SeqCst))
}

/// A gate that holds while `holding` does. Where `armed` is set, the next call reads the flag
/// first, then pauses at `paused` and gives what it read, once.
fn pausing(holding: &Arc<AtomicBool>, armed: &Arc<AtomicBool>, paused: &Arc<Step>) -> SharedGate {
    let (holding, armed, paused) = (Arc::clone(holding), Arc::clone(armed), Arc::clone(paused));
    Arc::new(move || {
        let open = holding.load(Ordering::SeqCst);
        if armed.swap(false, Ordering::SeqCst) {
            paused.reach();
        }
        open
    })
}

/// A gate that passes its first call alone, and the count of its calls.
fn passes_once() -> (SharedGate, Arc<AtomicUsize>) {
    let calls = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&calls);
    let gate: SharedGate = Arc::new(move || counted.fetch_add(1, Ordering::SeqCst) == 0);
    (gate, calls)
}

/// The sockets that the links of a test made.
type Sockets = Arc<Mutex<Vec<Arc<GatedSocket>>>>;

/// What a link of a test needs: its client, its clients, its policy and the sockets that it keeps.
struct Linking {
    client: UpstreamClient,
    clients: XotClients,
    policy: PrimaryPolicy,
    sockets: Sockets,
    /// The binds of a socket of a link over QUIC that the links began.
    binds: Arc<AtomicUsize>,
}

impl Linking {
    /// A link to `entry` under `gate` over the TLS of `zone`, on a task of its own, so a link that
    /// blocks its thread still lets the test end at [`CAP`]. The link closes at once. `None` where
    /// it did not end within the cap.
    async fn apart(
        &self,
        zone: ZoneTls,
        entry: &EncryptedPrimary,
        gate: SharedGate,
    ) -> Option<(ZoneTls, Result<(), LinkFailed>)> {
        let (client, clients, policy, entry) = (
            self.client.clone(),
            self.clients.clone(),
            self.policy.clone(),
            entry.clone(),
        );
        let binds = Arc::clone(&self.binds);
        let bound: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
            binds.fetch_add(1, Ordering::SeqCst);
        });
        let linking = SOCKETS.scope(Arc::clone(&self.sockets), async move {
            let mut zone = zone;
            let linked = client
                .link(&clients, &mut zone, &policy, &entry, until(), &gate)
                .await;
            let ended = match linked {
                Ok(link) => {
                    link.close(until()).await;
                    Ok(())
                }
                Err(failed) => Err(failed),
            };
            (zone, ended)
        });
        let task = tokio::spawn(BEFORE_BIND.scope(bound, linking));
        let joined = tokio::time::timeout(CAP, task).await.ok()?;
        Some(joined.unwrap())
    }
}

/// A fence meets the read lock of a send that a test holds inside its gate, after the gate read
/// the flag as open, at the real take of the lock by the fence, and waits until the send ends.
/// The revocation comes before the fence, so the one datagram whose gate read the flag before it
/// goes out, and no later send of the socket does.
///
/// Break: a send that takes no read lock, the read lock taken below the gate, a fence that takes a
/// read lock, or a fence that gives up where a send holds the lock.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_fence_waits_for_the_send_that_passed_its_gate() {
    let mut primary = Primary::start(|_, query| QuicReply::of(whole(query))).await;
    let relay = UdpRelay::start(primary.fake.address).await;
    primary.entry = entry_of(NAME, relay.address);
    primary.policy = zone_policy(&primary.entry, &[primary.leaf.pin()], false);
    let holding = Arc::new(AtomicBool::new(true));
    let armed = Arc::new(AtomicBool::new(false));
    let paused = Step::held();
    let _free = Released(Arc::clone(&paused));
    let gate = pausing(&holding, &armed, &paused);
    let sockets = Sockets::default();
    let link = SOCKETS
        .scope(Arc::clone(&sockets), primary.link(&gate))
        .await;
    link.close(until()).await;
    primary.fake.seen(1).await;
    let socket = Arc::clone(&sockets.lock().unwrap()[0]);

    let mark = Instant::now();
    armed.store(true, Ordering::SeqCst);
    let sending = sent_apart(&socket, relay.address);
    assert!(
        paused.wait_reached_for(CAP),
        "the send never reached its gate"
    );
    // The gate read the flag as open, and the revocation comes before the fence.
    holding.store(false, Ordering::SeqCst);
    assert!(
        !primary.clients.sends_free_for_tests(),
        "the send in its gate holds no lock of the sends"
    );
    let contended = Step::passing();
    primary
        .clients
        .fence_pause_for_tests()
        .plan(Arc::clone(&contended));
    let released = Arc::new(AtomicBool::new(false));
    let (returned, fenced) = mpsc::channel();
    let fencing = {
        let (clients, released) = (primary.clients.clone(), Arc::clone(&released));
        std::thread::spawn(move || {
            clients.fence();
            let _ = returned.send(released.load(Ordering::SeqCst));
        })
    };
    assert!(
        contended.wait_reached_for(CAP),
        "the fence never met the held send"
    );
    assert!(
        fenced.recv_timeout(Duration::from_millis(200)).is_err(),
        "the fence returned while the send was held"
    );
    released.store(true, Ordering::SeqCst);
    paused.release();
    assert_eq!(fenced.recv_timeout(CAP), Ok(true));
    joined(fencing);
    assert!(joined(sending));
    waited_for("the held datagram at the relay", || {
        relay.sent_since(mark) == 1
    })
    .await;
    assert_eq!(primary.clients.fences_for_tests(), 1);

    assert!(socket.try_send(&datagram(relay.address, b"late")).is_ok());
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(
        relay.sent_since(mark),
        1,
        "a send went out after the gate failed"
    );
}

/// The bound of a revocation. A send of the socket of an old link that passed its gate before the
/// revocation still goes out, and nothing more of that socket. A new link of the zone after the
/// revocation makes no TCP connect and begins no bind, also where its gate first passed: the
/// link asks its gate again right before the dial, and that check does not wait for the held send.
///
/// Break: the gate asked only at the start of the link, the gate of a link over QUIC asked after
/// its bind, a gate check that waits for the held send, or a socket that asks the gate once for
/// each connection and not for each send.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_revocation_lets_the_held_send_go_and_a_new_link_makes_no_connect() {
    let answers: QuicAnswers = Arc::new(|_, query| QuicReply::of(whole(query)));
    let (leaf_a, leaf_b, leaf_c) = (
        self_signed(&[NAME]),
        self_signed(&[NAME]),
        self_signed(&[NAME]),
    );
    let fake_a = QuicFake::start(Setup::dot(leaf_a.certified()), Arc::clone(&answers), None).await;
    let relay = UdpRelay::start(fake_a.address).await;
    let mut setup_b = Setup::dot(leaf_b.certified());
    setup_b.answers = Some(Arc::new(|_, query| {
        Reply::of(vec![answer(query, vec![soa(7)])])
    }));
    let fake_b = Fake::start(setup_b).await;
    let fake_c = QuicFake::start(Setup::dot(leaf_c.certified()), answers, None).await;
    let (entry_a, entry_b, entry_c) = (
        entry_of(NAME, relay.address),
        by_name(NAME, &fake_b),
        entry_of(NAME, fake_c.address),
    );
    let policy = PrimaryPolicy::new(
        vec![entry_a.clone(), entry_b.clone(), entry_c.clone()],
        vec![leaf_a.pin(), leaf_b.pin(), leaf_c.pin()],
        false,
    );
    let clients = XotClients::new(Arc::new(RootCertStore::empty()));
    let zone = ZoneTls::new(&clients, policy.clone()).unwrap();
    let linking = Linking {
        client: UpstreamClient::new(),
        clients,
        policy,
        sockets: Sockets::default(),
        binds: Arc::default(),
    };

    let holding = Arc::new(AtomicBool::new(true));
    let gate = flagged(&holding);
    let (zone, linked) = linking
        .apart(zone, &entry_a, Arc::clone(&gate))
        .await
        .expect("a link to A");
    linked.unwrap();
    assert_eq!(linking.binds.load(Ordering::SeqCst), 1, "the bind of A");
    fake_a.seen(1).await;
    let socket = Arc::clone(&linking.sockets.lock().unwrap()[0]);

    let mark = Instant::now();
    let paused = Step::held();
    let _free = Released(Arc::clone(&paused));
    socket.hooks.plan(None, Some(Arc::clone(&paused)));
    let sending = sent_apart(&socket, relay.address);
    assert!(
        paused.wait_reached_for(CAP),
        "the send never passed its gate"
    );
    holding.store(false, Ordering::SeqCst);

    let (zone, linked) = linking
        .apart(zone, &entry_b, gate)
        .await
        .expect("the link waited for the held send");
    assert!(
        matches!(linked, Err(LinkFailed::Withdrawn { .. })),
        "{linked:?}"
    );
    let (once, calls) = passes_once();
    let (zone, linked) = linking
        .apart(zone, &entry_b, once)
        .await
        .expect("the link waited for the held send");
    assert!(
        matches!(linked, Err(LinkFailed::Withdrawn { .. })),
        "{linked:?}"
    );
    fake_b.none_accepted().await;
    assert_eq!(calls.load(Ordering::SeqCst), 2, "the gate before the dial");
    let (once, calls) = passes_once();
    let (_, linked) = linking
        .apart(zone, &entry_c, once)
        .await
        .expect("the link waited for the held send");
    assert!(
        matches!(linked, Err(LinkFailed::Withdrawn { .. })),
        "{linked:?}"
    );
    assert_eq!(
        linking.binds.load(Ordering::SeqCst),
        1,
        "a new link began a bind"
    );
    assert_eq!(
        linking.sockets.lock().unwrap().len(),
        1,
        "a new link made a socket"
    );
    assert_eq!(calls.load(Ordering::SeqCst), 2, "the gate before the dial");

    paused.release();
    assert!(joined(sending));
    waited_for("the held datagram at the relay", || {
        relay.sent_since(mark) == 1
    })
    .await;
    assert!(socket.try_send(&datagram(relay.address, b"late")).is_ok());
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(relay.sent_since(mark), 1, "a second send of the old socket");
}

/// A gate runs inside a send, under the locks of the sends. A gate that calls the fence of its
/// clients, or that sends through a gated socket, fails at once in a debug build, in place of a
/// thread that waits for itself.
///
/// Break: no check of a fence or a send inside a send.
#[cfg(debug_assertions)]
#[test]
fn a_gate_that_fences_or_sends_fails_at_once() {
    let clients = XotClients::new(Arc::new(RootCertStore::empty()));
    let to = SocketAddr::from(([127, 0, 0, 1], 9));
    let fencing = clients.clone();
    let fences: SharedGate = Arc::new(move || {
        fencing.fence();
        true
    });
    let other = Arc::new(GatedSocket::new(
        Arc::new(Counting::default()),
        Arc::new(|| true),
        until(),
        clients.sends(),
    ));
    let sends: SharedGate = Arc::new(move || other.try_send(&datagram(to, b"inner")).is_ok());
    for gate in [fences, sends] {
        let socket = Arc::new(GatedSocket::new(
            Arc::new(Counting::default()),
            gate,
            until(),
            clients.sends(),
        ));
        let sending = {
            let socket = Arc::clone(&socket);
            std::thread::spawn(move || socket.try_send(&datagram(to, b"outer")).is_ok())
        };
        let start = std::time::Instant::now();
        while !sending.is_finished() {
            assert!(start.elapsed() < CAP, "the send waits for itself");
            std::thread::sleep(Duration::from_millis(1));
        }
        assert!(
            sending.join().is_err(),
            "the gate ran its call inside the send"
        );
    }
}

/// The logs of the datagrams that a gated socket counts as lost, each with whether the lock of the
/// socket and the lock of the sends were free at the moment it was written.
#[derive(Clone)]
struct LostLogs {
    socket: Arc<GatedSocket>,
    clients: XotClients,
    seen: Arc<Mutex<Vec<Lost>>>,
}

/// One log of a lost datagram.
#[derive(Debug)]
struct Lost {
    socket_free: bool,
    sends_free: bool,
    error: String,
}

impl LostLogs {
    fn new(socket: &Arc<GatedSocket>, clients: &XotClients) -> Self {
        Self {
            socket: Arc::clone(socket),
            clients: clients.clone(),
            seen: Arc::default(),
        }
    }

    /// The logs so far.
    fn taken(&self) -> Vec<Lost> {
        std::mem::take(&mut *self.seen.lock().unwrap())
    }
}

/// The message and the error of an event.
#[derive(Default)]
struct Fields {
    message: String,
    error: String,
}

impl tracing::field::Visit for Fields {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        match field.name() {
            "message" => self.message = format!("{value:?}"),
            "error" => self.error = format!("{value:?}"),
            _ => {}
        }
    }
}

impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for LostLogs {
    fn on_event(
        &self,
        event: &tracing::Event<'_>,
        _context: tracing_subscriber::layer::Context<'_, S>,
    ) {
        let mut fields = Fields::default();
        event.record(&mut fields);
        if fields.message.contains("did not go out") {
            self.seen.lock().unwrap().push(Lost {
                socket_free: self.socket.sending_free_for_tests(),
                sends_free: self.clients.sends_free_for_tests(),
                error: fields.error,
            });
        }
    }
}

/// The logs of `socket` on this thread until the guard drops.
fn watched(logs: &LostLogs) -> tracing::subscriber::DefaultGuard {
    use tracing_subscriber::layer::SubscriberExt;
    tracing::subscriber::set_default(tracing_subscriber::registry().with(logs.clone()))
}

/// The socket of a link gives the error of its send as it is, so the gated socket reads it, and
/// logs it, after its locks: both locks are free at the moment the log is written. The gated
/// socket answers `Ok` for an error that would end the driver of quinn, and passes `WouldBlock`
/// on, as quinn does on its own socket.
///
/// Break: the socket of a link that handles its errors itself, a log under the locks, or a gated
/// socket that passes an error other than `WouldBlock` on.
#[tokio::test]
async fn a_send_gives_its_error_after_the_locks() {
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    socket.set_nonblocking(true).unwrap();
    let budget = crate::SocketBudget::new(1);
    let place = budget.acquire().unwrap();
    let raw = Arc::new(LinkUdp::new(socket, place).unwrap());
    let mut poller = Arc::clone(&raw).create_io_poller();
    std::future::poll_fn(|cx| poller.as_mut().poll_writable(cx))
        .await
        .unwrap();
    drop(poller);
    // A destination of IPv6 on a socket of IPv4, which the kernel refuses.
    let away = SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, 9));
    let refused = raw.try_send(&datagram(away, b"refused"));
    let refused = match refused {
        Err(error) if error.kind() != std::io::ErrorKind::WouldBlock => error.to_string(),
        other => panic!("{other:?}"),
    };
    let clients = XotClients::new(Arc::new(RootCertStore::empty()));
    let gated = Arc::new(GatedSocket::new(
        Arc::clone(&raw) as _,
        Arc::new(|| true),
        until(),
        clients.sends(),
    ));
    let logs = LostLogs::new(&gated, &clients);
    {
        let _watched = watched(&logs);
        assert!(gated.try_send(&datagram(away, b"refused")).is_ok());
    }
    let seen = logs.taken();
    assert_eq!(seen.len(), 1, "{seen:?}");
    assert!(seen[0].socket_free, "the log under the lock of the socket");
    assert!(seen[0].sends_free, "the log under the lock of the sends");
    assert_eq!(seen[0].error, refused);
    let blocked = GatedSocket::new(
        Arc::new(Blocked),
        Arc::new(|| true),
        until(),
        clients.sends(),
    );
    let would = blocked.try_send(&datagram(away, b"blocked"));
    assert!(
        matches!(&would, Err(error) if error.kind() == std::io::ErrorKind::WouldBlock),
        "{would:?}"
    );
    drop(logs);
    drop(gated);
    drop(raw);
    assert_eq!(budget.in_flight(), 0, "the place of the socket went back");
}

/// A send whose call breaks tries again with the locks taken again and the gate asked again: both
/// locks are free between the two tries, so a fence goes through there. Where a revision stored its
/// turn between them, the try sends nothing.
///
/// Break: a try again under the locks, or a try again that does not ask the gate.
#[test]
fn a_try_again_takes_the_locks_and_the_gate_again() {
    for closes in [false, true] {
        let clients = XotClients::new(Arc::new(RootCertStore::empty()));
        let inner = Arc::new(Scripted::new([std::io::ErrorKind::Interrupted.into()]));
        let open = Arc::new(AtomicBool::new(true));
        let asked = Arc::new(AtomicUsize::new(0));
        let gate: SharedGate = {
            let (open, asked) = (Arc::clone(&open), Arc::clone(&asked));
            Arc::new(move || {
                asked.fetch_add(1, Ordering::SeqCst);
                open.load(Ordering::SeqCst)
            })
        };
        let socket = Arc::new(GatedSocket::new(
            Arc::clone(&inner) as _,
            gate,
            until(),
            clients.sends(),
        ));
        let again = Step::held();
        let _released = Released(Arc::clone(&again));
        socket.hooks.plan(None, None);
        socket.hooks.plan(Some(Arc::clone(&again)), None);
        let sending = sent_apart(&socket, SocketAddr::from(([127, 0, 0, 1], 9)));
        assert!(again.wait_reached_for(CAP), "no second try took the locks");
        assert_eq!(inner.calls(), 1);
        assert!(socket.sending_free_for_tests(), "the lock of the socket");
        assert!(clients.sends_free_for_tests(), "the lock of the sends");
        if closes {
            open.store(false, Ordering::SeqCst);
            let before = clients.fences_for_tests();
            clients.fence();
            assert_eq!(clients.fences_for_tests(), before + 1);
        }
        again.release();
        assert!(joined(sending), "the send answered Ok");
        assert_eq!(asked.load(Ordering::SeqCst), 2, "the gate of each try");
        let calls = if closes { 1 } else { 2 };
        assert_eq!(
            inner.calls(),
            calls,
            "the calls with the gate closed {closes}"
        );
    }
}

/// A call that keeps breaking ends after a bound of tries, and the datagram counts as lost.
///
/// Break: no bound on the tries.
#[test]
fn a_call_that_keeps_breaking_ends() {
    let clients = XotClients::new(Arc::new(RootCertStore::empty()));
    let inner = Arc::new(Scripted::new(
        (0..10).map(|_| std::io::ErrorKind::Interrupted.into()),
    ));
    let socket = GatedSocket::new(
        Arc::clone(&inner) as _,
        Arc::new(|| true),
        until(),
        clients.sends(),
    );
    let to = SocketAddr::from(([127, 0, 0, 1], 9));
    assert!(socket.try_send(&datagram(to, b"broken")).is_ok());
    assert_eq!(inner.calls(), 4, "the bound of the tries");
}

/// The log of the lost datagrams of a socket comes at most once a minute, as quinn-udp keeps it,
/// and never for `EMSGSIZE`, which a probe of the path MTU expects.
///
/// Break: no bound on the logs, or a log of `EMSGSIZE`.
#[test]
fn the_log_of_the_lost_datagrams_is_bounded() {
    let clients = XotClients::new(Arc::new(RootCertStore::empty()));
    let errors = [libc::EMSGSIZE, libc::ECONNREFUSED, libc::ECONNREFUSED];
    let inner = Arc::new(Scripted::new(errors.map(std::io::Error::from_raw_os_error)));
    let socket = Arc::new(GatedSocket::new(
        Arc::clone(&inner) as _,
        Arc::new(|| true),
        until(),
        clients.sends(),
    ));
    let logs = LostLogs::new(&socket, &clients);
    let to = SocketAddr::from(([127, 0, 0, 1], 9));
    {
        let _watched = watched(&logs);
        for _ in errors {
            assert!(socket.try_send(&datagram(to, b"lost")).is_ok());
        }
    }
    assert_eq!(inner.calls(), 3);
    let seen = logs.taken();
    assert_eq!(seen.len(), 1, "{seen:?}");
    let refused = std::io::Error::from_raw_os_error(libc::ECONNREFUSED).to_string();
    assert_eq!(seen[0].error, refused);
}

/// A socket of a test whose sends answer the errors of its script in order, then `Ok`.
#[derive(Debug)]
struct Scripted {
    script: Mutex<std::collections::VecDeque<std::io::Error>>,
    calls: AtomicUsize,
}

impl Scripted {
    fn new(errors: impl IntoIterator<Item = std::io::Error>) -> Self {
        Self {
            script: Mutex::new(errors.into_iter().collect()),
            calls: AtomicUsize::new(0),
        }
    }

    fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

impl AsyncUdpSocket for Scripted {
    fn create_io_poller(self: Arc<Self>) -> std::pin::Pin<Box<dyn quinn::UdpPoller>> {
        Arc::new(Counting::default()).create_io_poller()
    }

    fn try_send(&self, _transmit: &Transmit<'_>) -> std::io::Result<()> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        match self.script.lock().unwrap().pop_front() {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }

    fn poll_recv(
        &self,
        _cx: &mut std::task::Context<'_>,
        _buffers: &mut [std::io::IoSliceMut<'_>],
        _meta: &mut [quinn::udp::RecvMeta],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::task::Poll::Pending
    }

    fn local_addr(&self) -> std::io::Result<SocketAddr> {
        Ok(SocketAddr::from(([127, 0, 0, 1], 1)))
    }
}

/// A socket of a test whose every send answers `WouldBlock`.
#[derive(Debug)]
struct Blocked;

impl AsyncUdpSocket for Blocked {
    fn create_io_poller(self: Arc<Self>) -> std::pin::Pin<Box<dyn quinn::UdpPoller>> {
        Arc::new(Counting::default()).create_io_poller()
    }

    fn try_send(&self, _transmit: &Transmit<'_>) -> std::io::Result<()> {
        Err(std::io::ErrorKind::WouldBlock.into())
    }

    fn poll_recv(
        &self,
        _cx: &mut std::task::Context<'_>,
        _buffers: &mut [std::io::IoSliceMut<'_>],
        _meta: &mut [quinn::udp::RecvMeta],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::task::Poll::Pending
    }

    fn local_addr(&self) -> std::io::Result<SocketAddr> {
        Ok(SocketAddr::from(([127, 0, 0, 1], 1)))
    }
}
