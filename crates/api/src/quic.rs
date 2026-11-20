//! The UDP doors of `console_listen`: the console and the API over HTTP/3, where `console_http3` is
//! on (`11-console-parity/07-web-service.md`, "HTTP/3 for the console", task 20, ADR-345).
//!
//! It follows the accept loop of `server::quic` where the two face the same problem, and shares no
//! code with it, because `api` never depends on `server` (ADR-088 point 9). A QUIC attempt arrives
//! before anything proves its source address, so the checks run in this order:
//!
//! 0. A peer in the IPv4-mapped form is ignored and counted, before anything else reads it.
//!    Then, where an accept ever started a connection whose driver took no places, every attempt
//!    is refused, as the paragraph after this list says (reviews DB-P-006, DB-A-106).
//! 1. A full budget of connections, on every UDP door, refuses the attempt. The attempt takes its
//!    place here, in one count of every door, so two doors that admit at once cannot pass it
//!    together (review HD-Y-101).
//! 2. An address that nothing proved gets a Retry where its peer is at its cap, or where the
//!    attempts that press on the threshold of a Retry reach it. Those are the handshakes in flight,
//!    and the attempts from an address that nothing proved that took no seat, until quinn drops
//!    them (reviews DB-P-001, DB-P-008). So forged sources whose handshakes fail at once hold no
//!    more than the threshold of places, and a Retry costs this server no state.
//! 3. A proven address at its cap is refused, so it costs no handshake.
//! 4. The handshake runs under the deadline of a handshake of a TCP door. So the places bound the
//!    handshakes too: the threshold of a Retry is no bound of its own, because a proven address
//!    skips it (review HD-P-005).
//! 5. A proven address takes the seat of its peer before its handshake, so one client cannot fill
//!    the places with handshakes (review HD-A-101). An address that nothing proved takes it after
//!    the handshake, so a forged source cannot spend the cap of the address that it names. A peer
//!    of `api_trust` has no cap of its own.
//!
//! A place, a seat and the count of an unproven attempt come back only once quinn dropped the
//! connection, three probe timeouts after its close, and its task ended. quinn says nowhere when
//! one connection drained, so the endpoint runs on a runtime of [`http3_quic::tracking`], which
//! ties them to the driver of the connection, and each request of the connection holds them too,
//! so they come back only once the last request dropped (review DB-X-101). A closed connection, a handshake
//! that failed and a door that stopped still count until then (reviews HD-X-102, HD-Y-102,
//! HD-Y-103). Where an accept starts a connection whose driver took none of them, the doors latch:
//! they close it, refuse every later attempt before its accept, and log one `ERROR` line.
//!
//! Each door serves the router of a TCP door of `console_listen`, through the adapter of
//! [`crate::http3`]. At its stop it takes no new handshake, every connection drains with a GOAWAY,
//! and each connection whose handshake ended closes with `H3_NO_ERROR` by the deadline of the
//! stop, [`Limits::drain`] after it.

use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use quinn::crypto::rustls::QuicServerConfig;
use tokio::sync::Semaphore;
use tokio::time::Instant;

use crate::{ApiState, Door};

use http3_quic::tracking::{Accepted, Drivers, Tracking};

/// The most connections of every UDP door at once.
pub const CONNECTIONS: usize = 256;

/// The attempts that press on the threshold of a Retry from which an attempt from an address that
/// nothing proved gets a Retry: the handshakes in flight, and the attempts from an address that
/// nothing proved that took no seat, until quinn drops them. A threshold, not a bound: the places
/// of [`CONNECTIONS`] bound the handshakes.
pub const RETRY_AT: usize = 64;

/// The requests of HTTP/3 that run at once on every UDP door.
pub const REQUESTS: usize = 1024;

/// The requests of one peer at once on every UDP door: its share of [`REQUESTS`] at the cap of a
/// peer, so 16 peers can hold every place, and no fewer (review HD-A-102).
pub const PEER_REQUESTS: usize = REQUESTS / crate::tcp::PER_PEER;

/// The request streams of one connection at once, which the flow control of QUIC holds.
const STREAMS: u32 = 100;

/// The unidirectional streams that a peer can open: the control and QPACK streams of HTTP/3, and
/// room for the reserved types of RFC 9114 section 6.2.3, as on DoH3.
const UNIDIRECTIONAL: u32 = 8;

/// The receive window of one stream.
const STREAM_WINDOW: u32 = 64 * 1024;

/// The receive window of a connection, as the TCP doors (`crate::tcp`).
const CONNECTION_WINDOW: u32 = 256 * 1024;

/// What a connection holds of its answers that the peer has not acknowledged yet. quinn holds 10
/// MB by default, outside every budget of the doors (review H3-A-202).
const SEND_WINDOW: u64 = 256 * 1024;

/// The idle timeout of QUIC. It counts packets; the idle of the application is [`Limits::idle`].
const QUIC_IDLE: Duration = crate::tcp::IDLE_TIMEOUT;

/// The attempts that wait for the accept loop of one door. Past them, quinn refuses an attempt.
const BACKLOG: usize = 256;

/// What quinn buffers of the packets of one attempt before the accept loop takes it. No 0-RTT is
/// taken, so an attempt needs little more than its first packet.
const ATTEMPT_BUFFER: u64 = 64 * 1024;

/// What quinn buffers of the packets of every attempt of one door before the accept loop.
const ATTEMPTS_BUFFER: u64 = 4 * 1024 * 1024;

/// The limits of the UDP doors: [`CONNECTIONS`], [`crate::tcp::PER_PEER`], [`RETRY_AT`],
/// [`REQUESTS`], and the idle and the drain of a TCP door, by default. A test passes smaller ones.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// The most connections of every UDP door at once, the handshakes included, and the closed
    /// ones until quinn drops them.
    pub connections: usize,
    /// The most connections of one peer on every UDP door at once.
    pub per_peer: usize,
    /// The attempts that press on the threshold from which an unproven address gets a Retry.
    pub retry_at: usize,
    /// The most requests of every UDP door at once.
    pub requests: usize,
    /// The most requests of one peer on every UDP door at once.
    pub peer_requests: usize,
    /// How long a connection lives with no request in flight.
    pub idle: Duration,
    /// How long a stop, or the drain of one connection, waits for the requests in flight.
    pub drain: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            connections: CONNECTIONS,
            per_peer: crate::tcp::PER_PEER,
            retry_at: RETRY_AT,
            requests: REQUESTS,
            peer_requests: PEER_REQUESTS,
            idle: crate::tcp::IDLE_TIMEOUT,
            drain: crate::tcp::SHUTDOWN_BOUND,
        }
    }
}

/// The places that every UDP door of the process shares: its connections, its handshakes, the
/// seats of each peer, its requests and those of each peer, and the endpoints that run or drain.
/// One value for the life of the process, so a door that drains still holds its places while a new
/// one serves (decision 814, Q2).
#[derive(Debug, Clone)]
pub struct Places {
    /// The connections that hold a place: open, in their handshake, and closed but not yet dropped
    /// by quinn. Its gauge is set under the same lock (review DB-P-009).
    held: Arc<Mutex<usize>>,
    /// The attempts that press on the threshold of a Retry: the handshakes in flight, and the
    /// attempts from an address that nothing proved that took no seat yet.
    pressing: Arc<Mutex<usize>>,
    /// The handshakes in flight. Its gauge is set under the same lock, so two handshakes that end
    /// at once cannot leave a stale value (review HD-A-103).
    handshaking: Arc<Mutex<usize>>,
    peers: crate::tcp::Peers,
    requests: Arc<Semaphore>,
    peer_requests: crate::tcp::Peers,
    doors: Arc<Mutex<Doors>>,
    /// Set once an accept started a connection whose driver took no places, after which every
    /// attempt is refused before its accept (review DB-P-006).
    untracked: Arc<AtomicBool>,
    /// The stops of a door that aborted connections past their deadline, for a test.
    #[cfg(test)]
    forced: Arc<std::sync::atomic::AtomicUsize>,
    /// The doors that the TCP doors of the console name in `Alt-Svc` (task 21).
    alternatives: crate::alt_svc::Alternatives,
    limits: Limits,
}

/// The endpoints of the UDP doors that run or drain, by a number of their own.
#[derive(Debug, Default)]
struct Doors {
    next: u64,
    endpoints: std::collections::BTreeMap<u64, quinn::Endpoint>,
    /// Set by [`Places::close`], after which a door that enlists closes at once (review
    /// AS-Y-101).
    closed: bool,
}

/// The place of one door among [`Places::doors`], which it leaves when this drops, at the end of
/// its stop.
struct Enlisted {
    doors: Arc<Mutex<Doors>>,
    number: u64,
}

impl Drop for Enlisted {
    fn drop(&mut self) {
        lock(&self.doors).endpoints.remove(&self.number);
    }
}

/// `mutex`, locked, also where a thread panicked while it held it.
fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

impl Places {
    /// The places of `limits`, all free.
    pub fn new(limits: Limits) -> Self {
        let untracked = Arc::<AtomicBool>::default();
        Self {
            held: Arc::default(),
            pressing: Arc::default(),
            handshaking: Arc::default(),
            peers: crate::tcp::Peers::new(limits.per_peer),
            requests: Arc::new(Semaphore::new(limits.requests)),
            peer_requests: crate::tcp::Peers::new(limits.peer_requests),
            doors: Arc::default(),
            untracked: Arc::clone(&untracked),
            #[cfg(test)]
            forced: Arc::default(),
            alternatives: crate::alt_svc::Alternatives::watching(untracked),
            limits,
        }
    }

    /// The doors that the TCP doors of the console name in `Alt-Svc`, for the life of the process.
    #[must_use]
    pub fn alternatives(&self) -> &crate::alt_svc::Alternatives {
        &self.alternatives
    }

    /// Set the latch of `untracked`, as an accept that starts an untracked driver does, for a test.
    #[cfg(test)]
    pub(crate) fn latch_for_tests(&self) {
        self.untracked.store(true, Ordering::SeqCst);
    }

    /// Put `endpoint` among the doors until the value that this returns drops.
    fn enlist(&self, endpoint: &quinn::Endpoint) -> Enlisted {
        let mut doors = lock(&self.doors);
        let number = doors.next;
        doors.next += 1;
        doors.endpoints.insert(number, endpoint.clone());
        // A door whose task first ran after the stop of the process began, so its loop ends at once.
        if doors.closed {
            endpoint.close(quinn::VarInt::from_u32(H3_NO_ERROR), b"");
        }
        Enlisted {
            doors: Arc::clone(&self.doors),
            number,
        }
    }

    /// A count among the attempts that press on the threshold of a Retry, for an attempt from an
    /// address that nothing proved, or `None` where they reach the threshold. The look and the
    /// take are one, under the lock of the count, so two doors that admit at once cannot both pass
    /// it (review DB-X-102).
    fn reserve_unproven(&self) -> Option<Counted> {
        Counted::take(&self.pressing, self.limits.retry_at, None)
    }

    /// The connections that hold a place now, for a test.
    #[cfg(test)]
    pub(crate) fn held_now(&self) -> usize {
        *lock(&self.held)
    }

    /// The attempts that press on the threshold of a Retry now, for a test.
    #[cfg(test)]
    pub(crate) fn pressing_now(&self) -> usize {
        *lock(&self.pressing)
    }

    /// Close every door that runs or drains with `H3_NO_ERROR` at once, at the stop of the
    /// process, a door that a revision removed and that still drains among them (review
    /// HD-X-103). A door whose loop starts after this closes at once (review AS-Y-101). The future
    /// resolves once each endpoint is idle, which the caller bounds.
    pub fn close(&self) -> impl Future<Output = ()> + Send + use<> {
        let endpoints: Vec<quinn::Endpoint> = {
            let mut doors = lock(&self.doors);
            doors.closed = true;
            doors.endpoints.values().cloned().collect()
        };
        for endpoint in &endpoints {
            endpoint.close(quinn::VarInt::from_u32(H3_NO_ERROR), b"");
        }
        async move {
            for endpoint in endpoints {
                endpoint.wait_idle().await;
            }
        }
    }
}

impl Default for Places {
    fn default() -> Self {
        Self::new(Limits::default())
    }
}

/// The quinn configuration of a UDP door: the TLS of `crypto` ([`crate::tls::quic_config`]) and
/// the bounds of the feature file. Connection migration is off, so the address of a connection
/// stays the one that its handshake proved (ADR-345 point 3). Datagrams are off: HTTP/3 takes
/// none, and quinn would keep about 1.25 MB of them for each connection.
pub fn server_config(crypto: Arc<QuicServerConfig>) -> quinn::ServerConfig {
    let mut transport = quinn::TransportConfig::default();
    let idle = u32::try_from(QUIC_IDLE.as_millis()).unwrap_or(u32::MAX);
    transport
        .max_idle_timeout(Some(quinn::IdleTimeout::from(quinn::VarInt::from_u32(
            idle,
        ))))
        .max_concurrent_bidi_streams(quinn::VarInt::from_u32(STREAMS))
        .max_concurrent_uni_streams(quinn::VarInt::from_u32(UNIDIRECTIONAL))
        .stream_receive_window(quinn::VarInt::from_u32(STREAM_WINDOW))
        .receive_window(quinn::VarInt::from_u32(CONNECTION_WINDOW))
        .send_window(SEND_WINDOW)
        .datagram_receive_buffer_size(None);
    let mut config = quinn::ServerConfig::with_crypto(crypto);
    config
        .transport_config(Arc::new(transport))
        .max_incoming(BACKLOG)
        .incoming_buffer_size(ATTEMPT_BUFFER)
        .incoming_buffer_size_total(ATTEMPTS_BUFFER)
        .migration(false);
    config
}

/// `config`, with connection migration off whatever it said, for every place a configuration
/// reaches an endpoint.
fn fixed(mut config: quinn::ServerConfig) -> quinn::ServerConfig {
    config.migration(false);
    config
}

/// A UDP door that is bound and not yet serving, so a revision binds in its preflight, outside the
/// runtime, before it publishes anything.
#[derive(Debug)]
pub struct Bound {
    socket: std::net::UdpSocket,
}

impl Bound {
    /// The address that the door listens on.
    pub fn address(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }
}

/// Bind the UDP socket of a door on `address`, and serve nothing yet. An IPv6 socket is IPv6 only,
/// so a peer in the IPv4-mapped form is forged, as on a TCP door. No `SO_REUSEADDR`: a second
/// socket on the port would split its packets.
pub fn bind(address: SocketAddr) -> io::Result<Bound> {
    let socket = socket2::Socket::new(
        socket2::Domain::for_address(address),
        socket2::Type::DGRAM,
        Some(socket2::Protocol::UDP),
    )?;
    if address.is_ipv6() {
        socket.set_only_v6(true)?;
    }
    socket.bind(&address.into())?;
    Ok(Bound {
        socket: socket.into(),
    })
}

/// One running UDP door, with the configuration that it serves.
///
/// quinn holds its configuration inside the endpoint and reads no pointer, so a change of
/// certificate installs on each door, as on DoH3. An install replaces the TLS part alone, so the
/// bounds, migration off and the key of the address token of a Retry stay.
#[derive(Debug)]
pub struct Live {
    endpoint: quinn::Endpoint,
    /// `None` while the node has no certificate yet, such as before ACME finished its first order.
    config: Option<quinn::ServerConfig>,
    /// The runtime of the endpoint, which ties the places of a connection to its driver.
    tracking: Arc<Tracking<Arc<Kept>>>,
    /// The name of the door in `Alt-Svc`, which ends when this drops (task 21).
    named: Option<crate::alt_svc::Naming>,
}

/// The endpoint of a door and its runtime, for [`serve`] alone.
#[derive(Debug)]
pub struct Accepting {
    endpoint: quinn::Endpoint,
    tracking: Arc<Tracking<Arc<Kept>>>,
    /// The other copy of the name, which ends it when the accept loop ends.
    named: Option<crate::alt_svc::Naming>,
}

impl Live {
    /// Start the endpoint of `bound` with `crypto`, or refusing every handshake where it is
    /// `None`. It must run inside the runtime, because quinn starts the task that drives the
    /// socket.
    pub fn start(bound: Bound, crypto: Option<Arc<QuicServerConfig>>) -> io::Result<Self> {
        Self::start_counting(bound, crypto, Arc::default())
    }

    /// [`Live::start`], with the drivers that hold places counted in `drivers`, which a test can
    /// share between doors to read them at one instant (review DB-X-104).
    pub(crate) fn start_counting(
        bound: Bound,
        crypto: Option<Arc<QuicServerConfig>>,
        drivers: Arc<std::sync::atomic::AtomicUsize>,
    ) -> io::Result<Self> {
        let runtime = quinn::default_runtime()
            .ok_or_else(|| io::Error::other("no async runtime for the UDP door"))?;
        let tracking = Arc::new(Tracking::new(runtime, &Drivers::from(drivers)));
        let config = crypto.map(server_config);
        let endpoint = quinn::Endpoint::new(
            quinn::EndpointConfig::default(),
            config.clone().map(fixed),
            bound.socket,
            Arc::clone(&tracking) as Arc<dyn quinn::Runtime>,
        )?;
        Ok(Self {
            endpoint,
            config,
            tracking,
            named: None,
        })
    }

    /// Name this door, the UDP door of the address `address` of `console_listen`, on its bound
    /// port in `alternatives`, so the TCP door of that address names it in `Alt-Svc` while it has a
    /// certificate. The name ends when this `Live` drops, or the accept loop of an [`Accepting`]
    /// taken after this ends. A door whose address cannot be read stays unnamed.
    pub fn name(&mut self, alternatives: &crate::alt_svc::Alternatives, address: SocketAddr) {
        if let Ok(bound) = self.address() {
            self.named = Some(alternatives.name(address, bound.port(), self.config.is_some()));
        }
    }

    /// The endpoint, for [`serve`].
    pub fn accepting(&self) -> Accepting {
        Accepting {
            endpoint: self.endpoint.clone(),
            tracking: Arc::clone(&self.tracking),
            named: self.named.as_ref().map(crate::alt_svc::Naming::copy),
        }
    }

    /// The address that the door listens on.
    pub fn address(&self) -> io::Result<SocketAddr> {
        self.endpoint.local_addr()
    }

    /// Serve `crypto` on every handshake that starts after this returns, or refuse every new one
    /// where it is `None`. A connection that is open keeps the certificate that it has. It does not
    /// wait, so a caller can hold a lock across it.
    pub fn install(&mut self, crypto: Option<Arc<QuicServerConfig>>) {
        let Some(crypto) = crypto else {
            // The name goes first, so no TCP door names a door that refuses (review AS-X-102).
            if let Some(named) = &self.named {
                named.certify(false);
            }
            self.endpoint.set_server_config(None);
            return;
        };
        let config = match self.config.take() {
            Some(mut config) => {
                config.crypto = crypto;
                config
            }
            None => server_config(crypto),
        };
        let config = fixed(config);
        self.endpoint.set_server_config(Some(config.clone()));
        self.config = Some(config);
        // The name comes after the configuration, so no TCP door names a door that cannot take a
        // handshake yet.
        if let Some(named) = &self.named {
            named.certify(true);
        }
    }

    /// The configuration that the door serves, as quinn writes it, for a test.
    #[cfg(test)]
    pub(crate) fn config_text(&self) -> String {
        format!("{:?}", self.config)
    }
}

/// One unit of a count of [`Places`], with the gauge of the count where it has one. Both go down
/// when it drops.
struct Counted {
    count: Arc<Mutex<usize>>,
    gauge: Option<&'static str>,
}

impl Counted {
    /// One more in `count`, where it holds fewer than `most`, with `gauge` set to it under the
    /// same lock, as `telemetry::move_open` does, so two that move at once cannot leave a stale
    /// value (reviews HD-A-103, DB-P-009).
    fn take(count: &Arc<Mutex<usize>>, most: usize, gauge: Option<&'static str>) -> Option<Self> {
        let mut now = lock(count);
        if *now >= most {
            return None;
        }
        *now += 1;
        show(gauge, *now);
        drop(now);
        Some(Self {
            count: Arc::clone(count),
            gauge,
        })
    }

    /// One more in `count`, which has no bound, with `gauge`.
    fn new(count: &Arc<Mutex<usize>>, gauge: Option<&'static str>) -> Self {
        let mut now = lock(count);
        *now = now.saturating_add(1);
        show(gauge, *now);
        drop(now);
        Self {
            count: Arc::clone(count),
            gauge,
        }
    }
}

impl Drop for Counted {
    fn drop(&mut self) {
        let mut now = lock(&self.count);
        *now = now.saturating_sub(1);
        show(self.gauge, *now);
    }
}

/// Set `gauge` to `now`, where there is one.
fn show(gauge: Option<&'static str>, now: usize) {
    if let Some(gauge) = gauge {
        metrics::gauge!(gauge).set(f64::from(u32::try_from(now).unwrap_or(u32::MAX)));
    }
}

/// What a connection holds until quinn dropped it and its task ended: its place of the budget, the
/// seat of its peer, and, for an attempt from an address that nothing proved, its count among the
/// attempts that press on the threshold of a Retry until it takes its seat. The driver of the
/// connection holds one handle and the task another (`tracking`), and each part comes back when
/// the last handle drops.
struct Kept {
    _place: Counted,
    seat: Mutex<Option<crate::tcp::Seat>>,
    pressing: Mutex<Option<Counted>>,
}

/// Answer on `endpoint` as `door`, with the places of `places`, until `stop` resolves or the
/// endpoint closes. A peer for which `exempt` holds has no cap of its own, and a connection that
/// opened exempt asks `exempt` again for each request.
pub async fn serve(
    endpoint: Accepting,
    door: Door,
    state: ApiState,
    places: Places,
    exempt: impl Fn(IpAddr) -> bool + Send + Sync + 'static,
    stop: impl Future<Output = ()>,
) {
    serve_app(
        endpoint,
        door,
        crate::tcp::router(state, door),
        places,
        exempt,
        stop,
    )
    .await;
}

/// [`serve`], with the router `app`, which a test can give a route of its own.
pub(crate) async fn serve_app(
    Accepting {
        endpoint,
        tracking,
        named,
    }: Accepting,
    door: Door,
    app: axum::Router,
    places: Places,
    exempt: impl Fn(IpAddr) -> bool + Send + Sync + 'static,
    stop: impl Future<Output = ()>,
) {
    let exempt: crate::tcp::Exempt = Arc::new(exempt);
    let (closing, closed) = tokio::sync::watch::channel(None);
    let limits = places.limits;
    let waits = crate::http3::Waits {
        idle: limits.idle,
        drain: limits.drain,
        ..crate::http3::Waits::SERVED
    };
    let mut connections = tokio::task::JoinSet::new();
    // Among the doors until it stopped, so the stop of the process reaches it while it drains. Its
    // connections keep their places after that through their drivers.
    let _enlisted = places.enlist(&endpoint);
    tokio::pin!(stop);
    loop {
        let incoming = tokio::select! {
            () = &mut stop => break,
            Some(ended) = connections.join_next(), if !connections.is_empty() => {
                reaped(ended);
                continue;
            }
            incoming = endpoint.accept() => incoming,
        };
        // The endpoint closed, such as at the stop of the process.
        let Some(incoming) = incoming else {
            break;
        };
        let Some(admitted) = admit(incoming, door, &places, &exempt, &tracking) else {
            continue;
        };
        let connection = connected(
            admitted,
            door,
            app.clone(),
            places.clone(),
            Arc::clone(&exempt),
            closed.clone(),
            waits,
        );
        connections.spawn(connection);
    }
    // No TCP door names the door from here on, then no new handshake: quinn refuses an attempt that
    // finds no configuration.
    drop(named);
    endpoint.set_server_config(None);
    // One deadline for the door and each connection, so each connection closes itself with
    // `H3_NO_ERROR` by then, and the abort meets only a task that overran it (review HD-Y-104).
    let deadline = Instant::now() + limits.drain;
    let _ = closing.send(Some(deadline));
    let bound = deadline + OVERRUN;
    while !connections.is_empty() {
        tokio::select! {
            Some(ended) = connections.join_next() => reaped(ended),
            () = tokio::time::sleep_until(bound) => {
                #[cfg(test)]
                places.forced.fetch_add(1, Ordering::SeqCst);
                tracing::debug!(
                    left = connections.len(),
                    "a UDP door dropped the connections that outlived its stop"
                );
                connections.abort_all();
                while connections.join_next().await.is_some() {}
                break;
            }
        }
    }
    endpoint.close(quinn::VarInt::from_u32(H3_NO_ERROR), b"");
    let address = endpoint.local_addr().ok();
    // quinn keeps the socket until every closed connection has drained, three probe timeouts
    // after its close, and a handshake that lost packets backs those off to many seconds. The
    // closes get [`CLOSE_FLUSH`] to go out, then the endpoint moves to a spare socket, so the port
    // of the door is free for the next revision at once. quinn 0.11 keeps the socket before a
    // rebind until a packet arrives on the new one, which none does, so it moves twice: the second
    // move drops the socket of the door.
    if tokio::time::timeout(CLOSE_FLUSH, endpoint.wait_idle())
        .await
        .is_err()
        && let Some(address) = address
    {
        let spare = match address {
            SocketAddr::V4(_) => SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, 0)),
            SocketAddr::V6(_) => SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, 0)),
        };
        for _ in 0..2 {
            let moved = std::net::UdpSocket::bind(spare).and_then(|spare| endpoint.rebind(spare));
            if let Err(error) = moved {
                tracing::debug!(%error, "a UDP door kept its socket while it drains");
                break;
            }
        }
    }
    tracing::debug!(?address, "a UDP door stopped");
}

/// How long past the deadline of its stop a door waits for the tasks of connections that closed
/// by it to end, before it aborts them.
const OVERRUN: Duration = Duration::from_millis(250);

/// How long a stopped door gives the closes of its connections to go out before it lets its
/// port go.
const CLOSE_FLUSH: Duration = Duration::from_secs(1);

/// The code `H3_NO_ERROR` as quinn takes it.
const H3_NO_ERROR: u32 = 0x100;

/// The code `H3_EXCESSIVE_LOAD` as quinn takes it.
const H3_EXCESSIVE_LOAD: u32 = 0x107;

/// An attempt that passed the checks before its handshake and that quinn accepted, with the places
/// that it took.
struct Admitted {
    connecting: quinn::Connecting,
    peer: tadoru_core::PeerAddress,
    trusted: bool,
    proven: bool,
    kept: Arc<Kept>,
    started: Counted,
    open: crate::telemetry::Open,
}

/// The checks of an attempt before its handshake, in the order of the module, and its accept:
/// `None` where the attempt was ignored, sent a Retry or refused.
fn admit(
    incoming: quinn::Incoming,
    door: Door,
    places: &Places,
    exempt: &crate::tcp::Exempt,
    tracking: &Tracking<Arc<Kept>>,
) -> Option<Admitted> {
    let reported = incoming.remote_address();
    let Some(peer) = tadoru_core::PeerAddress::new(reported) else {
        crate::telemetry::forged(door);
        tracing::debug!(peer = %reported, "a UDP door ignored a peer in the IPv4-mapped form");
        incoming.ignore();
        return None;
    };
    if places.untracked.load(Ordering::SeqCst) {
        crate::telemetry::quic_refused("untracked");
        incoming.refuse();
        return None;
    }
    // One count of every door, taken here, so a place counts from its admission to the drop of
    // its connection by quinn.
    let held = Some(crate::telemetry::QUIC_HELD);
    let Some(place) = Counted::take(&places.held, places.limits.connections, held) else {
        crate::telemetry::quic_refused("budget");
        tracing::debug!(%peer, "a UDP door is full, so it refused an attempt");
        incoming.refuse();
        return None;
    };
    let ip = peer.ip();
    let trusted = exempt(ip);
    let room = places.peers.has_room(ip, trusted);
    let proven = incoming.remote_address_validated();
    // A proven address skips the threshold, but presses on it for its handshake.
    let reserved = match (proven, room) {
        (true, _) => Some(Counted::new(&places.pressing, None)),
        (false, true) => places.reserve_unproven(),
        (false, false) => None,
    };
    let Some(pressing) = reserved else {
        crate::telemetry::quic_retried();
        // A Retry fails only for an address already proven, which this one is not.
        if let Err(failed) = incoming.retry() {
            failed.into_incoming().refuse();
        }
        return None;
    };
    // A proven address takes its seat now, so its handshakes count in its cap.
    let seat = match proven {
        true => places.peers.take(ip, trusted),
        false => None,
    };
    if proven && seat.is_none() {
        crate::telemetry::quic_refused("client");
        tracing::debug!(%peer, "a peer of a UDP door is at its cap, so it refused an attempt");
        incoming.refuse();
        return None;
    }
    let kept = Arc::new(Kept {
        _place: place,
        seat: Mutex::new(seat),
        pressing: Mutex::new(Some(pressing)),
    });
    let started = Counted::new(&places.handshaking, Some(crate::telemetry::QUIC_HANDSHAKES));
    let open = crate::telemetry::Open::start(door);
    let connecting = match tracking.accept(incoming, Arc::clone(&kept)) {
        Accepted::Tracked(connecting) => connecting,
        Accepted::Untracked(connecting) => {
            // Nothing would hold its places through its drain, so it closes now, and every later
            // attempt is refused before its accept.
            if !places.untracked.swap(true, Ordering::SeqCst) {
                tracing::error!(
                    "the UDP doors cannot see when quinn drops a connection, so they refuse every attempt"
                );
            }
            crate::telemetry::quic_refused("untracked");
            drop(connecting);
            return None;
        }
        Accepted::Failed(error) => {
            tracing::debug!(%peer, %error, "quinn refused to accept an attempt of a UDP door");
            open.failed(crate::tls::Failure::Protocol);
            return None;
        }
    };
    Some(Admitted {
        connecting,
        peer,
        trusted,
        proven,
        kept,
        started,
        open,
    })
}

/// The handshake of an admitted attempt, the seat of its peer, and the requests of its
/// connection. Every place comes back once this ended, or was aborted, and quinn dropped the
/// connection.
async fn connected(
    admitted: Admitted,
    door: Door,
    app: axum::Router,
    places: Places,
    exempt: crate::tcp::Exempt,
    closed: tokio::sync::watch::Receiver<Option<Instant>>,
    waits: crate::http3::Waits,
) {
    let Admitted {
        connecting,
        peer,
        trusted,
        proven,
        kept,
        started,
        open,
    } = admitted;
    let handshake = handshake(connecting).await;
    drop(started);
    // A proven address left the threshold with its handshake. One that nothing proved stays in it
    // until it takes its seat, or until quinn drops its connection.
    if proven {
        lock(&kept.pressing).take();
    }
    let connection = match handshake {
        Ok(connection) => connection,
        Err(failure) => {
            tracing::debug!(%peer, reason = failure.reason(), "a handshake of a UDP door failed");
            open.failed(failure);
            return;
        }
    };
    let _closer = Closer(connection.clone());
    let seated = {
        let mut seat = lock(&kept.seat);
        if seat.is_none() {
            *seat = places.peers.take(peer.ip(), trusted);
        }
        seat.is_some()
    };
    if !seated {
        crate::telemetry::quic_refused("client");
        tracing::debug!(%peer, "a peer of a UDP door is at its cap, so it closed a connection");
        connection.close(quinn::VarInt::from_u32(H3_EXCESSIVE_LOAD), b"");
        return;
    }
    lock(&kept.pressing).take();
    let shared = crate::http3::Shared {
        kept: Arc::clone(&kept) as crate::http3::Held,
        requests: Arc::clone(&places.requests),
        peer_requests: places.peer_requests.clone(),
        exempt: trusted.then_some(exempt),
        closing: closed,
    };
    crate::http3::serve(connection, app, door, STREAMS, waits, shared).await;
    drop((kept, open));
}

/// A connection whose handshake ended, which closes with `H3_NO_ERROR` when this drops, where
/// nothing closed it before. It holds a handle, so the last handle cannot drop before it, and an
/// abort or a panic of its task never lets quinn close it with code 0 (review HD-Y-104). A
/// connection still in its handshake has no `Closer`, so a handshake that its deadline or an abort
/// cuts can still close with code 0 (review DB-A-102). A second close is a no-op on the wire, so a
/// connection keeps the code that it closed with.
struct Closer(quinn::Connection);

impl Drop for Closer {
    fn drop(&mut self) {
        self.0.close(quinn::VarInt::from_u32(H3_NO_ERROR), b"");
    }
}

/// Run the handshake of `connecting` under the deadline of a handshake of a TCP door. A handshake
/// past it is dropped, which closes the connection.
async fn handshake(
    connecting: quinn::Connecting,
) -> Result<quinn::Connection, crate::tls::Failure> {
    match tokio::time::timeout(crate::tls::HANDSHAKE_TIMEOUT, connecting).await {
        Err(_) => Err(crate::tls::Failure::Timeout),
        Ok(Err(_)) => Err(crate::tls::Failure::Protocol),
        Ok(Ok(connection)) => Ok(connection),
    }
}

/// Log a connection task that ended in a panic. An aborted one is no news.
fn reaped(ended: Result<(), tokio::task::JoinError>) {
    if let Err(error) = ended
        && error.is_panic()
    {
        tracing::warn!(error = %crate::problem::ended(&error), "a connection of a UDP door panicked");
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
