//! The accept loop of a TCP door (`10-web-console/01-console-listener.md`, "The limits of a
//! request").
//!
//! It follows the accept loop of `server` where the two face the same problem, and shares no code
//! with it, because `api` never depends on `server`. Each connection takes a place of the door,
//! 256, and a place of its peer, 16, before its handshake. It reads its ClientHello within the 10
//! seconds of the handshake, its head within 30 seconds, and it closes after 30 seconds with
//! nothing in flight. A shutdown closes every connection gracefully, and drops what is left 10
//! seconds later. No accept error ends the loop. A connection of an exempt peer reads the trust of
//! each request, and closes once its peer is exempt no longer.

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::conn::auto;
use tokio::time::Instant;

use crate::guard::DoorPeer;
use crate::{ApiState, Door};

/// The most connections of one door at once.
pub const CONNECTIONS: usize = 256;

/// The most connections of one TCP peer at once. A browser opens six over HTTP/1.1, and one over
/// HTTP/2. A peer that the door exempts, such as a proxy of `api_trust`, has the cap of the door
/// alone.
pub const PER_PEER: usize = 16;

/// How long a connection lives with nothing in flight, and how long a head may take to arrive.
/// The console polls 15 seconds after each read, so it keeps one connection. hyper starts the
/// timer of the head while it waits on a kept connection, so the two are one value (`02-doh.md`).
pub const IDLE_TIMEOUT: Duration = Duration::from_secs(30);

/// The longest head of a request, as a header list of HTTP/2 and as the buffer of HTTP/1.1.
const HEAD: usize = 16 * 1024;

/// The most streams of HTTP/2 at once on one connection.
const STREAMS: u32 = 32;

/// The receive window of HTTP/2 for a whole connection. h2 holds what a peer sent up to the window
/// before the handler reads it, outside the budgets of bodies, so the window is small: 256
/// connections hold 64 MiB of payload at most, beside the budget of framing that h2 keeps, half
/// the window. hyper's own window is 1 MiB. Found by review.
const CONNECTION_WINDOW: u32 = 256 * 1024;

/// The receive window of HTTP/2 for one stream: the window of the connection, which bounds what h2
/// holds already. A smaller one only slowed an upload: each round trip moves one window.
const STREAM_WINDOW: u32 = CONNECTION_WINDOW;

/// How long a shutdown waits for its connections before it drops them.
pub const SHUTDOWN_BOUND: Duration = Duration::from_secs(10);

/// After how many failures in a row the loop waits a moment between accepts: the number of
/// `server`, where a failure with a success near it costs nothing, and 100 in a row is a loop that
/// makes no progress.
const FAILURES_BEFORE_WAITING: u32 = 100;

/// The moment that it waits.
const BUSY_WAIT: Duration = Duration::from_millis(1);

/// How often a run of failures logs at `warn` again.
const WARN_EVERY: u32 = 10_000;

/// The limits of a door: [`CONNECTIONS`], [`PER_PEER`], [`IDLE_TIMEOUT`] and [`SHUTDOWN_BOUND`]
/// by default. A test passes smaller ones, because a paused clock moves on whenever a task waits on
/// a socket, and 256 sockets of a test can pass the limit of open files.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// The most connections of the door at once.
    pub connections: usize,
    /// The most connections of one peer at once.
    pub per_peer: usize,
    /// How long a connection lives with nothing in flight, and how long a head may take.
    pub idle: Duration,
    /// How long a shutdown, or the close of an idle connection, waits before it drops.
    pub shutdown: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            connections: CONNECTIONS,
            per_peer: PER_PEER,
            idle: IDLE_TIMEOUT,
            shutdown: SHUTDOWN_BOUND,
        }
    }
}

/// A door that is bound and not yet serving, so a change binds before it publishes anything.
#[derive(Debug)]
pub struct Bound {
    listener: std::net::TcpListener,
}

impl Bound {
    /// The address that the door listens on, its port included where the request named 0.
    pub fn address(&self) -> io::Result<SocketAddr> {
        self.listener.local_addr()
    }
}

/// Bind a door on `address`, and accept nothing yet.
pub fn bind(address: SocketAddr) -> io::Result<Bound> {
    // What `std::net::TcpListener::bind` does on Unix, with the IPv6 only option before the bind,
    // so an IPv6 socket takes no IPv4 client in the form `::ffff:192.0.2.1`. The listeners of DNS
    // do the same in `server::listening_socket`. This crate cannot depend on `server`, and the
    // few lines do not earn a crate of their own (`04-blocking-and-first-deploy/05-client-identity.md`).
    let socket = socket2::Socket::new(
        socket2::Domain::for_address(address),
        socket2::Type::STREAM,
        Some(socket2::Protocol::TCP),
    )?;
    if address.is_ipv6() {
        socket.set_only_v6(true)?;
    }
    socket.set_reuse_address(true)?;
    socket.bind(&address.into())?;
    socket.listen(128)?;
    let listener = std::net::TcpListener::from(socket);
    listener.set_nonblocking(true)?;
    Ok(Bound { listener })
}

/// The router of `door`. With the feature `console`, a door of `console_listen` serves the files
/// of the embedded console beside the API (`10-web-console/01-console-listener.md`, "The doors in
/// code"). Without it, the binary refuses `console_listen`, and every door serves the API alone.
pub(crate) fn router(state: ApiState, door: Door) -> axum::Router {
    #[cfg(feature = "console")]
    if door == Door::Console {
        return crate::console::router(state, console_files::Files::embedded());
    }
    crate::router(state, door)
}

/// Answer on `bound` as `door`, with the TLS of `tls`, until `stop` resolves. A peer for which
/// `exempt` holds has no cap of its own. A connection that was exempt asks `exempt` again for each
/// request, so a revision that takes the peer out of `api_trust` closes it (`Exempt`).
///
/// A door of `console_listen` names in `Alt-Svc` what `alternative` holds for its address
/// ([`crate::alt_svc`]). A door of `api_listen` names nothing, whatever it holds.
pub async fn serve(
    bound: Bound,
    door: Door,
    state: ApiState,
    tls: crate::tls::Live,
    exempt: impl Fn(IpAddr) -> bool + Send + Sync + 'static,
    alternative: crate::alt_svc::Alternative,
    stop: impl std::future::Future<Output = ()>,
) -> io::Result<()> {
    let advert = (door == Door::Console).then(|| Advert {
        alternative,
        live: Arc::clone(&state.live),
    });
    let app = router(state, door);
    serve_app(
        bound,
        door,
        app,
        tls,
        exempt,
        advert,
        stop,
        Limits::default(),
    )
    .await
}

/// [`serve`], with `limits`, and no `Alt-Svc` on any answer.
pub async fn serve_with(
    bound: Bound,
    door: Door,
    state: ApiState,
    tls: crate::tls::Live,
    exempt: impl Fn(IpAddr) -> bool + Send + Sync + 'static,
    stop: impl std::future::Future<Output = ()>,
    limits: Limits,
) -> io::Result<()> {
    serve_app(
        bound,
        door,
        router(state, door),
        tls,
        exempt,
        None,
        stop,
        limits,
    )
    .await
}

/// What a TCP door of `console_listen` reads for the `Alt-Svc` of each answer: the names of the
/// UDP doors, and the configuration that runs, for the trust that the guard sees.
#[derive(Debug, Clone)]
pub(crate) struct Advert {
    pub(crate) alternative: crate::alt_svc::Alternative,
    pub(crate) live: Arc<config::Live>,
}

/// [`serve_with`], with the router `app`, which a test can give a route of its own, and the
/// `Alt-Svc` of `advert`.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn serve_app(
    bound: Bound,
    door: Door,
    app: axum::Router,
    tls: crate::tls::Live,
    exempt: impl Fn(IpAddr) -> bool + Send + Sync + 'static,
    advert: Option<Advert>,
    stop: impl std::future::Future<Output = ()>,
    limits: Limits,
) -> io::Result<()> {
    let exempt: Exempt = Arc::new(exempt);
    let listener = tokio::net::TcpListener::from_std(bound.listener)?;
    let places = Arc::new(tokio::sync::Semaphore::new(limits.connections));
    let peers = Peers::new(limits.per_peer);
    let (closing, closed) = tokio::sync::watch::channel(false);
    let mut connections = tokio::task::JoinSet::new();
    let mut failures = Failures::default();
    tokio::pin!(stop);
    loop {
        tokio::select! {
            () = &mut stop => break,
            Some(ended) = connections.join_next(), if !connections.is_empty() => reaped(ended),
            accepted = listener.accept() => {
                let (stream, reported) = match accepted {
                    Ok(accepted) => accepted,
                    Err(error) => {
                        failures.absorb(&error).await;
                        continue;
                    }
                };
                failures.cleared();
                // A peer in the mapped form is a forged IPv6 source, which this IPv6 only socket
                // cannot have from a real IPv4 client. It is closed before the places, the cap of
                // a peer and `api_trust` read it, so `::ffff:<a proxy>` is no proxy
                // (`04-blocking-and-first-deploy/05-client-identity.md`).
                let Some(peer) = tadoru_core::PeerAddress::new(reported) else {
                    crate::telemetry::forged(door);
                    tracing::debug!(peer = %reported, "a door closed a peer in the IPv4-mapped form");
                    continue;
                };
                // A place of the door and a place of the peer, before the handshake, so a refused
                // connection costs nothing but its accept.
                let Ok(place) = Arc::clone(&places).try_acquire_owned() else {
                    tracing::debug!(%peer, "a door is full, so it closed a connection");
                    continue;
                };
                let ip = peer.ip();
                let trusted = exempt(ip);
                let Some(seat) = peers.take(ip, trusted) else {
                    tracing::debug!(%peer, "a peer of a door is at its cap, so it closed a connection");
                    continue;
                };
                connections.spawn(connection(
                    stream,
                    Peer {
                        // The peer as the door counts it, so `DoorPeer` and `exempt` agree on it.
                        address: peer,
                        exempt: trusted.then(|| Arc::clone(&exempt)),
                    },
                    app.clone(),
                    Arc::clone(&tls),
                    advert.clone(),
                    closed.clone(),
                    (place, seat, crate::telemetry::Open::start(door)),
                    limits,
                ));
            }
        }
    }
    // The listening socket closes first, so no client waits in its backlog through the drain, and
    // a revision that moves the port finds it free.
    drop(listener);
    let _ = closing.send(true);
    let bound = Instant::now() + limits.shutdown;
    while !connections.is_empty() {
        tokio::select! {
            Some(ended) = connections.join_next() => reaped(ended),
            () = tokio::time::sleep_until(bound) => {
                tracing::debug!(
                    left = connections.len(),
                    "a door dropped the connections that outlived its shutdown"
                );
                connections.abort_all();
                // The door has stopped once every connection let go of its socket and its places,
                // not once each was asked to. Found by review. A handler of HTTP/2 runs in a task
                // of hyper's own, outside this set, so it ends at its own timeout,
                // `REQUEST_TIMEOUT` at most: a caller cannot assume that no request of the door
                // runs after this returns.
                while connections.join_next().await.is_some() {}
                break;
            }
        }
    }
    Ok(())
}

/// Log a connection task that ended in a panic. An aborted one is no news.
fn reaped(ended: Result<(), tokio::task::JoinError>) {
    if let Err(error) = ended
        && error.is_panic()
    {
        tracing::warn!(error = %crate::problem::ended(&error), "a connection of a door panicked");
    }
}

/// Whether a peer has no cap of its own: a proxy of `api_trust`.
pub(crate) type Exempt = Arc<dyn Fn(IpAddr) -> bool + Send + Sync>;

/// The peer of one connection.
struct Peer {
    address: tadoru_core::PeerAddress,
    /// The test of trust, where the peer was exempt when the connection opened.
    exempt: Option<Exempt>,
}

/// Serve one connection: its handshake, then HTTP until it ends, idles out or the door closes.
#[allow(clippy::too_many_arguments)]
async fn connection(
    stream: tokio::net::TcpStream,
    Peer {
        address: peer,
        exempt,
    }: Peer,
    app: axum::Router,
    tls: crate::tls::Live,
    advert: Option<Advert>,
    mut closed: tokio::sync::watch::Receiver<bool>,
    places: (
        tokio::sync::OwnedSemaphorePermit,
        Seat,
        crate::telemetry::Open,
    ),
    limits: Limits,
) {
    let deadline = Instant::now() + crate::tls::HANDSHAKE_TIMEOUT;
    let stream = match crate::tls::handshake(stream, &tls, deadline).await {
        Ok(stream) => stream,
        Err(failure) => {
            places.2.failed(failure);
            tracing::debug!(%peer, reason = failure.reason(), "a handshake of a door failed");
            return;
        }
    };
    let activity = Arc::new(Activity::new(limits.idle));
    // The deadline of each page of the log that this connection serves (task 8b).
    let watch = crate::logs::Watch::new();
    let handler = handler(
        app,
        peer,
        exempt,
        advert,
        Arc::clone(&activity),
        watch.clone(),
    );
    let mut builder = auto::Builder::new(TokioExecutor::new());
    builder
        .http1()
        .timer(TokioTimer::new())
        .header_read_timeout(limits.idle)
        .max_buf_size(HEAD);
    builder
        .http2()
        .timer(TokioTimer::new())
        .max_concurrent_streams(STREAMS)
        .max_header_list_size(u32::try_from(HEAD).unwrap_or(u32::MAX))
        .initial_connection_window_size(CONNECTION_WINDOW)
        .initial_stream_window_size(STREAM_WINDOW);
    let served = builder.serve_connection(TokioIo::new(stream), handler);
    tokio::pin!(served);
    // Set once the connection starts to close. At this instant it is dropped, whatever the peer
    // does, so a peer that never acknowledges the PING of HTTP/2 holds nothing past it.
    let mut ends: Option<Instant> = None;
    loop {
        let wake = ends.unwrap_or_else(|| activity.idle_at());
        tokio::select! {
            done = served.as_mut() => {
                if let Err(error) = done {
                    tracing::debug!(%peer, %error, "a connection of a door ended with an error");
                }
                break;
            }
            // A body that is not taken within its deadline loses its bytes at once, and the
            // connection closes gracefully: a GOAWAY on HTTP/2, so the other streams in flight get
            // up to the shutdown bound to finish, and a close after the answer on HTTP/1.1. At the
            // bound the arm of the sleep drops the connection, and a stream that has not finished
            // loses its answer. A shared proxy of `api_trust` keeps the answers of its other users
            // where it gives their streams credit (decisions 473, 474 and 521). A client that
            // holds back the credit of its whole connection can keep a stream from finishing, and
            // the server cannot override that (review LB1-G-001).
            //
            // The arm stays live while the connection closes, so a body due later, or one due
            // during the drain of a proxy that left `api_trust`, still loses its bytes at its own
            // deadline. A close that runs already keeps its end where that comes first, and ends
            // no later than the bound of this expiry: an expiry shortens a close and never
            // lengthens it (review LB1-F-001).
            () = watch.expired() => {
                let now = Instant::now();
                let dropped = watch.drop_overdue(now);
                tracing::debug!(
                    %peer,
                    dropped,
                    "a body was not taken within its deadline, so its connection closes"
                );
                let bound = now + limits.shutdown;
                match ends {
                    None => {
                        ends = Some(bound);
                        activity.close();
                        served.as_mut().graceful_shutdown();
                    }
                    Some(at) => ends = Some(at.min(bound)),
                }
            }
            _ = closed.changed(), if ends.is_none() => {
                ends = Some(Instant::now() + limits.shutdown);
                activity.close();
                served.as_mut().graceful_shutdown();
            }
            // The handler refused a request of a peer that is exempt no longer, and closed the
            // gate before it woke this, so no request starts in between.
            //
            // The requests in flight on it belong to the other users of the proxy, so each keeps
            // the time of a request, `REQUEST_TIMEOUT`, rather than the bound of a shutdown. Cut at
            // the bound, a change that committed lost its answer. Found by review. The timeout
            // bounds a handler and not the delivery of its body, and every answer of the API is
            // buffered. A peer that withholds the PING of the shutdown holds a place of the door
            // for that long, once, which the door's cap bounds.
            () = activity.closing.notified(), if ends.is_none() => {
                ends = Some(Instant::now() + crate::REQUEST_TIMEOUT.max(limits.shutdown));
                served.as_mut().graceful_shutdown();
            }
            () = tokio::time::sleep_until(wake) => {
                if ends.is_some() {
                    tracing::debug!(%peer, "a connection of a door outlived its close");
                    break;
                }
                // A request that started and ended since the last look moved the moment the
                // connection idles, so the sleep looks again rather than close. Without this, a
                // console that polled every 15 seconds lost its connection 30 seconds after it
                // opened. Found by review.
                if activity.idle_at() > Instant::now() {
                    continue;
                }
                // The idle close lets hyper close gracefully and refuses nothing itself: a
                // browser retries a stream that the GOAWAY of hyper refuses, and not one that a
                // refusal here resets. Found by review.
                //
                // A body that the watch holds and that is not sent yet is activity too, until it
                // is sent or its deadline drops it: the handler of a large answer returns before
                // its body goes out, and the idle close and the shutdown bound cut a slow download
                // of a list file of 16 MiB at about 40 seconds (decision 520, review LD-A-001).
                if activity.in_flight.load(Ordering::SeqCst) == 0 && watch.due().is_none() {
                    ends = Some(Instant::now() + limits.shutdown);
                    served.as_mut().graceful_shutdown();
                } else {
                    activity.touch();
                }
            }
        }
    }
}

/// The service of one connection: each request carries [`DoorPeer`] and counts as in flight. A
/// request that arrives once the connection started to close is refused before the router, so a
/// peer of HTTP/2 that withholds the acknowledgment of the shutdown cannot keep sending changes on
/// new streams through the drain. hyper resets the stream of a refused request. Found by review.
///
/// A connection that no cap of a peer counts serves a proxy of `api_trust` alone. After a
/// revision that removes the proxy, a request on it gets no answer and the connection shuts down:
/// HTTP/2 resets its stream, and HTTP/1.1 answers 503 with `Connection: close`, because a refusal
/// there closes the connection with no response at all. Served as an ordinary client instead, the
/// proxy kept connections that its cap never counted. This is the rule of DoH
/// (`crates/server/src/https.rs`, `answer`).
///
/// An answer of the router carries the `Alt-Svc` of `advert` ([`crate::alt_svc::Alternative`]):
/// the door takes the snapshot that runs before the router and again after it, so it knows that the
/// guard saw the same one. An answer that the door makes itself carries none.
fn handler(
    app: axum::Router,
    peer: tadoru_core::PeerAddress,
    exempt: Option<Exempt>,
    advert: Option<Advert>,
    activity: Arc<Activity>,
    watch: crate::logs::Watch,
) -> impl hyper::service::Service<
    hyper::Request<hyper::body::Incoming>,
    Response = axum::response::Response,
    Error = io::Error,
    Future = impl std::future::Future<Output = io::Result<axum::response::Response>> + Send,
> + Clone {
    hyper::service::service_fn(move |mut request: hyper::Request<hyper::body::Incoming>| {
        request.extensions_mut().insert(DoorPeer::new(peer));
        request.extensions_mut().insert(watch.clone());
        let app = app.clone();
        let activity = Arc::clone(&activity);
        let dropped = exempt.as_ref().is_some_and(|exempt| !exempt(peer.ip()));
        // Before the router, so the guard reads the pointer after this.
        let advert = advert
            .clone()
            .map(|advert| (advert.live.snapshot(), advert));
        async move {
            use axum::response::IntoResponse as _;
            use tower::ServiceExt as _;
            if dropped {
                tracing::debug!(%peer, "a proxy left api_trust, so its connection closes");
                activity.close();
                activity.closing.notify_one();
                if request.version() < hyper::Version::HTTP_2 {
                    let mut answer = axum::http::StatusCode::SERVICE_UNAVAILABLE.into_response();
                    crate::door_headers(&mut answer);
                    answer.headers_mut().insert(
                        axum::http::header::CONNECTION,
                        axum::http::HeaderValue::from_static("close"),
                    );
                    return Ok(answer);
                }
                return Err(Closed::new().into());
            }
            if activity.closed.load(Ordering::SeqCst) {
                return Err(Closed::new().into());
            }
            let flight = Flight::start(&activity);
            let answer = app.oneshot(request).await;
            drop(flight);
            let Ok(mut answer) = answer;
            if let Some((began, advert)) = advert
                && let Some(value) =
                    advert
                        .alternative
                        .header(&began, &advert.live.snapshot(), peer.ip())
            {
                answer
                    .headers_mut()
                    .insert(axum::http::header::ALT_SVC, value);
            }
            Ok(answer)
        }
    })
}

/// What a connection is doing, for its idle timeout.
#[derive(Debug)]
struct Activity {
    /// Requests that started and did not finish.
    in_flight: AtomicUsize,
    /// When the last request started or finished, or the connection opened.
    last: Mutex<Instant>,
    /// How long the connection lives with nothing in flight.
    idle: Duration,
    /// Set once the connection starts to close. No request starts after it.
    closed: std::sync::atomic::AtomicBool,
    /// Wakes the connection to start its shutdown, for a request of a peer that is exempt no
    /// longer.
    closing: tokio::sync::Notify,
}

impl Activity {
    fn new(idle: Duration) -> Self {
        Self {
            in_flight: AtomicUsize::new(0),
            last: Mutex::new(Instant::now()),
            idle,
            closed: std::sync::atomic::AtomicBool::new(false),
            closing: tokio::sync::Notify::new(),
        }
    }

    fn close(&self) {
        self.closed.store(true, Ordering::SeqCst);
    }

    fn touch(&self) {
        *self
            .last
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Instant::now();
    }

    fn idle_at(&self) -> Instant {
        *self
            .last
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            + self.idle
    }
}

/// The refusal of a request that the connection does not serve. hyper resets its stream with
/// `REFUSED_STREAM`, which RFC 9113 section 8.7 gives a request the server did not process, so the
/// client can send it again on a new connection. hyper finds that reason in the source of the
/// error, and uses `INTERNAL_ERROR` where it finds none. The service answers `io::Error`, whose
/// source is the source of `Closed`, the `h2::Error`, so the walk finds it one step down. The
/// reset of DoH (`server::https`).
#[derive(Debug)]
struct Closed(h2::Error);

impl Closed {
    fn new() -> Self {
        Self(h2::Error::from(h2::Reason::REFUSED_STREAM))
    }
}

impl std::fmt::Display for Closed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the connection is closing, and the request was not answered")
    }
}

impl std::error::Error for Closed {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.0)
    }
}

impl From<Closed> for io::Error {
    fn from(closed: Closed) -> Self {
        io::Error::other(closed)
    }
}

/// One request in flight, counted until it is dropped, so a request that the client cancels
/// counts no longer.
struct Flight(Arc<Activity>);

impl Flight {
    fn start(activity: &Arc<Activity>) -> Self {
        activity.in_flight.fetch_add(1, Ordering::SeqCst);
        activity.touch();
        Self(Arc::clone(activity))
    }
}

impl Drop for Flight {
    fn drop(&mut self) {
        self.0.in_flight.fetch_sub(1, Ordering::SeqCst);
        self.0.touch();
    }
}

/// The connections of each peer of a door, with the cap of one peer. The UDP doors share one for
/// all of them, and another for the requests of each peer (`crate::http3`).
#[derive(Debug, Clone)]
pub(crate) struct Peers {
    counted: Arc<Mutex<HashMap<IpAddr, usize>>>,
    cap: usize,
}

/// What a peer counts under: the whole IPv4 address, or the first 64 bits of an IPv6 address, as
/// the failed attempts count. One host holds a whole `/64`, so a cap per IPv6 address gave one
/// machine every place of a door. Found by review.
fn peer_key(peer: IpAddr) -> IpAddr {
    match peer.to_canonical() {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => {
            let mut kept = [0u16; 8];
            kept[..4].copy_from_slice(&v6.segments()[..4]);
            IpAddr::V6(std::net::Ipv6Addr::from(kept))
        }
    }
}

impl Peers {
    pub(crate) fn new(cap: usize) -> Self {
        Self {
            counted: Arc::default(),
            cap,
        }
    }

    /// Whether a connection of `peer` would find a seat now. An `exempt` peer always does. A UDP
    /// door asks this before the handshake, to send a Retry, and takes the seat after it.
    pub(crate) fn has_room(&self, peer: IpAddr, exempt: bool) -> bool {
        if exempt {
            return true;
        }
        let counted = self
            .counted
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        counted
            .get(&peer_key(peer))
            .is_none_or(|count| *count < self.cap)
    }

    /// A seat for a connection of `peer`, or `None` where its key has the cap already. An `exempt`
    /// peer takes a seat that counts nothing.
    pub(crate) fn take(&self, peer: IpAddr, exempt: bool) -> Option<Seat> {
        if exempt {
            return Some(Seat(None));
        }
        let peer = peer_key(peer);
        let mut counted = self
            .counted
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let count = counted.entry(peer).or_insert(0);
        if *count >= self.cap {
            return None;
        }
        *count += 1;
        Some(Seat(Some((self.clone(), peer))))
    }
}

/// The seat of one connection of a peer, given back when the connection ends.
#[derive(Debug)]
pub(crate) struct Seat(Option<(Peers, IpAddr)>);

impl Drop for Seat {
    fn drop(&mut self) {
        let Some((peers, peer)) = self.0.take() else {
            return;
        };
        let mut counted = peers
            .counted
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(count) = counted.get_mut(&peer) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                counted.remove(&peer);
            }
        }
    }
}

/// True for an error about one peer rather than about the socket, as `server` reads it.
pub(crate) fn is_peer_error(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::ConnectionRefused
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::HostUnreachable
            | io::ErrorKind::NetworkUnreachable
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::NetworkDown
            | io::ErrorKind::Interrupted
    )
}

/// The failures of an accept loop since its last success: the rule of `Failures::absorb` in
/// `crates/server/src/lib.rs`, copied for the doors and for the socket, which `api` cannot call
/// (`01-wire-format-and-transports/06-tcp-transport.md`). No accept error ends a loop. An error
/// about one peer is a line at `debug`. A run of other errors logs at `warn` at its start and at
/// every 10000th failure, and after its first few failures it waits a moment between accepts.
#[derive(Debug, Default)]
pub(crate) struct Failures {
    in_a_row: u32,
}

impl Failures {
    /// An accept worked, so the run of failures is over.
    pub(crate) fn cleared(&mut self) {
        self.in_a_row = 0;
    }

    /// Absorb one failure, and leave the listener open.
    pub(crate) async fn absorb(&mut self, error: &io::Error) {
        if is_peer_error(error) {
            tracing::debug!(%error, "a listener of the API ignored an error about one peer");
            return;
        }
        self.in_a_row = self.in_a_row.saturating_add(1);
        if self.in_a_row == 1 || self.in_a_row.is_multiple_of(WARN_EVERY) {
            tracing::warn!(%error, failures = self.in_a_row, "a listener of the API cannot accept");
        } else {
            tracing::debug!(%error, failures = self.in_a_row, "a listener of the API failed again");
        }
        if self.in_a_row > FAILURES_BEFORE_WAITING {
            tokio::time::sleep(BUSY_WAIT).await;
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
pub(crate) mod tests {
    use super::*;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
    use tokio::io::AsyncReadExt as _;

    /// Whether this machine has IPv6 loopback. A test that needs it says so and passes where it
    /// has none, such as an IPv4-only container, and runs everywhere else.
    fn ipv6_loopback() -> bool {
        let up = std::net::UdpSocket::bind("[::1]:0").is_ok();
        if !up {
            eprintln!("skipped: this machine has no IPv6 loopback");
        }
        up
    }

    /// A door, and so the console, is IPv6 only: it refuses a bind to an IPv4 address in the
    /// mapped form and binds `::1`. The control is a plain IPv6 socket that binds the mapped
    /// address on the same machine.
    #[test]
    fn a_door_is_ipv6_only() {
        if !ipv6_loopback() {
            return;
        }
        let mapped: SocketAddr = "[::ffff:127.0.0.1]:0".parse().unwrap();
        let plain =
            socket2::Socket::new(socket2::Domain::IPV6, socket2::Type::STREAM, None).unwrap();
        plain.set_only_v6(false).unwrap();
        assert!(
            plain.bind(&mapped.into()).is_ok(),
            "the control did not bind"
        );
        assert!(bind(mapped).is_err(), "a door bound a mapped address");
        assert!(
            bind("[::1]:0".parse().unwrap()).is_ok(),
            "a door did not bind ::1"
        );
    }

    /// A certificate for `console.example.test`, as the slot of the door and as the root of a
    /// client.
    pub(crate) fn certificate() -> (crate::tls::Live, CertificateDer<'static>) {
        let key = rcgen::KeyPair::generate().unwrap();
        let params =
            rcgen::CertificateParams::new(vec!["console.example.test".to_owned()]).unwrap();
        let der = params.self_signed(&key).unwrap().der().clone();
        let signing = rustls::crypto::ring::default_provider()
            .key_provider
            .load_private_key(PrivateKeyDer::Pkcs8(key.serialize_der().into()))
            .unwrap();
        let certified = rustls::sign::CertifiedKey::new(vec![der.clone()], signing);
        let config = crate::tls::server_config(certified).unwrap();
        (Arc::new(arc_swap::ArcSwapOption::from_pointee(config)), der)
    }

    /// A door on loopback that serves until `stop` fires, and the task that serves it.
    pub(crate) fn door(
        state: ApiState,
        tls: crate::tls::Live,
        exempt: bool,
    ) -> (
        SocketAddr,
        tokio::sync::oneshot::Sender<()>,
        tokio::task::JoinHandle<io::Result<()>>,
    ) {
        door_with(state, tls, exempt, Limits::default())
    }

    /// [`door`], with `limits`.
    fn door_with(
        state: ApiState,
        tls: crate::tls::Live,
        exempt: bool,
        limits: Limits,
    ) -> (
        SocketAddr,
        tokio::sync::oneshot::Sender<()>,
        tokio::task::JoinHandle<io::Result<()>>,
    ) {
        let bound = bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let address = bound.address().unwrap();
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let task = tokio::spawn(serve_with(
            bound,
            Door::Api,
            state,
            tls,
            move |_| exempt,
            async {
                let _ = stopped.await;
            },
            limits,
        ));
        (address, stop, task)
    }

    /// A door on loopback that serves the router `app` of a test with `limits`, until the sender
    /// drops.
    fn door_of(
        app: axum::Router,
        tls: crate::tls::Live,
        limits: Limits,
    ) -> (
        SocketAddr,
        tokio::sync::oneshot::Sender<()>,
        tokio::task::JoinHandle<io::Result<()>>,
    ) {
        let bound = bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let address = bound.address().unwrap();
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let task = tokio::spawn(serve_app(
            bound,
            Door::Api,
            app,
            tls,
            |_| false,
            None,
            async {
                let _ = stopped.await;
            },
            limits,
        ));
        (address, stop, task)
    }

    /// [`door_of`], whose peer is a proxy of `api_trust` while `trusted` holds.
    fn door_of_trusting(
        app: axum::Router,
        tls: crate::tls::Live,
        limits: Limits,
        trusted: &Arc<std::sync::atomic::AtomicBool>,
    ) -> (SocketAddr, tokio::sync::oneshot::Sender<()>) {
        let trust = Arc::clone(trusted);
        let bound = bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let address = bound.address().unwrap();
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        tokio::spawn(serve_app(
            bound,
            Door::Api,
            app,
            tls,
            move |_| trust.load(Ordering::SeqCst),
            None,
            async {
                let _ = stopped.await;
            },
            limits,
        ));
        (address, stop)
    }

    /// A TLS connection to `address` that offers `alpn`.
    pub(crate) async fn connect(
        address: SocketAddr,
        root: &CertificateDer<'static>,
        alpn: &[u8],
    ) -> tokio_rustls::client::TlsStream<tokio::net::TcpStream> {
        let mut roots = rustls::RootCertStore::empty();
        roots.add(root.clone()).unwrap();
        let mut client = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_protocol_versions(rustls::DEFAULT_VERSIONS)
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
        client.alpn_protocols = vec![alpn.to_vec()];
        let stream = tokio::net::TcpStream::connect(address).await.unwrap();
        tokio_rustls::TlsConnector::from(Arc::new(client))
            .connect(
                ServerName::try_from("console.example.test").unwrap(),
                stream,
            )
            .await
            .unwrap()
    }

    fn read_server(token: &str) -> hyper::Request<axum::body::Body> {
        hyper::Request::builder()
            .uri("https://console.example.test/api/server")
            .header("authorization", format!("Bearer {token}"))
            .body(axum::body::Body::empty())
            .unwrap()
    }

    /// A rustls client with a bearer token reads `/api/server` through a door, over HTTP/2 and
    /// over HTTP/1.1, and the answer carries the headers of every door.
    #[tokio::test]
    async fn a_client_reads_the_server_through_a_door() {
        let (_dir, state, _manager, token) = crate::testing::served();
        let (tls, root) = certificate();
        let (address, _stop, _task) = door(state, tls, false);

        let stream = connect(address, &root, b"h2").await;
        let (mut sender, connection) =
            hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(stream))
                .await
                .unwrap();
        tokio::spawn(connection);
        let answer = sender.send_request(read_server(&token)).await.unwrap();
        assert_eq!(answer.status(), hyper::StatusCode::OK);
        assert_eq!(answer.version(), hyper::Version::HTTP_2);
        assert_eq!(answer.headers()["cache-control"], "no-store");

        let stream = connect(address, &root, b"http/1.1").await;
        let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
            .await
            .unwrap();
        tokio::spawn(connection);
        let mut request = read_server(&token);
        *request.uri_mut() = "/api/server".parse().unwrap();
        request
            .headers_mut()
            .insert("host", "console.example.test".parse().unwrap());
        let answer = sender.send_request(request).await.unwrap();
        assert_eq!(answer.status(), hyper::StatusCode::OK);
        assert_eq!(answer.version(), hyper::Version::HTTP_11);
    }

    /// A request of `path` on a door, over HTTP/2.
    fn asked(path: &str) -> hyper::Request<axum::body::Body> {
        hyper::Request::builder()
            .uri(format!("https://console.example.test{path}"))
            .body(axum::body::Body::empty())
            .unwrap()
    }

    /// A client of HTTP/2 on the door at `address` whose windows are the smallest that HTTP/2
    /// starts with, and the task of its connection.
    async fn small_window(
        address: SocketAddr,
        root: &CertificateDer<'static>,
    ) -> (
        hyper::client::conn::http2::SendRequest<axum::body::Body>,
        tokio::task::JoinHandle<hyper::Result<()>>,
    ) {
        let stream = connect(address, root, b"h2").await;
        let (sender, connection) = hyper::client::conn::http2::Builder::new(TokioExecutor::new())
            .initial_stream_window_size(65_535)
            .initial_connection_window_size(65_535)
            .adaptive_window(false)
            .handshake(TokioIo::new(stream))
            .await
            .unwrap();
        (sender, tokio::spawn(connection))
    }

    /// A client of HTTP/2 on the door at `address` whose stream window is 64 KiB and whose
    /// connection window is 16 MiB, so one stream that reads nothing stalls itself and no other
    /// stream, as a proxy with one slow client of its own does, and the task of its connection.
    async fn stream_window(
        address: SocketAddr,
        root: &CertificateDer<'static>,
    ) -> (
        hyper::client::conn::http2::SendRequest<axum::body::Body>,
        tokio::task::JoinHandle<hyper::Result<()>>,
    ) {
        let stream = connect(address, root, b"h2").await;
        let (sender, connection) = hyper::client::conn::http2::Builder::new(TokioExecutor::new())
            .initial_stream_window_size(65_535)
            .initial_connection_window_size(16 * 1024 * 1024)
            .adaptive_window(false)
            .handshake(TokioIo::new(stream))
            .await
            .unwrap();
        (sender, tokio::spawn(connection))
    }

    /// A body that a stream of HTTP/2 does not take within its deadline loses its bytes at the
    /// deadline, and its connection closes gracefully, so a stream of it that is still in flight
    /// gets its answer (task 8b, decisions 473, 474 and 521, review LB-P-003). The client keeps its
    /// stream window at 64 KiB and reads no byte of the page of 8 MiB, so the server is held back
    /// on that stream, and its connection window of 16 MiB lets the other streams through. A
    /// second stream of the same connection waits on a route that answers only when the test lets
    /// it, and the idle bound of the door is past the deadline. Before the deadline the bytes are
    /// alive and the second stream waits. At the deadline the bytes go at once, well before the
    /// shutdown bound. The test then lets the second stream answer, and it gets its answer. Within
    /// the shutdown bound the connection ends. Another connection answers before and after.
    /// Breaks: no wait on the watch in the task of a door connection (the bytes stay); a drop of
    /// the connection at the deadline (the second stream fails).
    #[tokio::test]
    async fn a_page_not_taken_in_time_closes_its_connection_on_http2() {
        const DEADLINE: Duration = Duration::from_secs(2);
        const AT_MOST: Duration = Duration::from_secs(30);
        let stall = crate::testing::Stall::new(DEADLINE);
        let (tls, root) = certificate();
        let limits = Limits {
            idle: Duration::from_secs(120),
            shutdown: Duration::from_secs(4),
            ..Limits::default()
        };
        let (address, _stop, _task) = door_of(stall.router(), tls, limits);

        let (mut stalled, connection) = stream_window(address, &root).await;
        let sent = Instant::now();
        let answer = stalled.send_request(asked("/page")).await.unwrap();
        assert_eq!(answer.status(), hyper::StatusCode::OK);
        let page = stall.page();
        let held = tokio::spawn(stalled.send_request(asked("/hold")));

        let (mut other, _other) = small_window(address, &root).await;
        let ok = other.send_request(asked("/ok")).await.unwrap();
        assert_eq!(
            ok.status(),
            hyper::StatusCode::OK,
            "another connection answers"
        );

        tokio::time::sleep(DEADLINE / 10).await;
        assert!(
            page.strong_count() > 0,
            "the page went out before its deadline, so the test holds nothing back"
        );
        assert!(
            !held.is_finished(),
            "the second stream ended before the deadline"
        );

        assert!(
            crate::testing::within(AT_MOST, || page.strong_count() == 0).await,
            "the page is alive past its deadline"
        );
        let dropped = sent.elapsed();
        assert!(dropped >= DEADLINE, "the bytes went after {dropped:?}");
        assert!(
            dropped < DEADLINE + limits.shutdown,
            "the bytes went at the end of the close, not at the deadline: {dropped:?}"
        );
        stall.release();
        let held = tokio::time::timeout(AT_MOST, held).await;
        let Ok(Ok(Ok(held))) = held else {
            panic!("the stream in flight lost its answer at the close: {held:?}");
        };
        assert_eq!(held.status(), hyper::StatusCode::OK);
        // The whole answer, not its head alone (review LB1-F-002).
        let body =
            tokio::time::timeout(AT_MOST, http_body_util::BodyExt::collect(held.into_body())).await;
        let Ok(Ok(body)) = body else {
            panic!("the body of the stream in flight did not read whole: {body:?}");
        };
        assert_eq!(&body.to_bytes()[..], b"held");
        let ended = tokio::time::timeout(AT_MOST, connection).await;
        assert!(
            matches!(ended, Ok(Ok(_))),
            "the stalled connection did not end, or its task failed: {ended:?}"
        );
        drop(answer);

        let ok = other.send_request(asked("/ok")).await.unwrap();
        assert_eq!(
            ok.status(),
            hyper::StatusCode::OK,
            "the other connection goes on"
        );
    }

    /// A client that holds back the credit of its whole connection (review LB1-G-001): with a
    /// connection window of 64 KiB, the stalled page takes all of it, so a sibling stream in
    /// flight cannot send its body, and the server cannot override that. The bytes of the page
    /// still go at its deadline, and the close still ends within the shutdown bound of 4 s. The
    /// test makes no promise about the sibling stream. Breaks: no wait on the watch in the task of
    /// a door connection; a close that waits for the streams with no bound.
    #[tokio::test]
    async fn a_page_not_taken_in_time_on_a_shut_connection_window_ends_in_its_bound() {
        const DEADLINE: Duration = Duration::from_secs(2);
        const AT_MOST: Duration = Duration::from_secs(30);
        let stall = crate::testing::Stall::new(DEADLINE);
        let (tls, root) = certificate();
        let limits = Limits {
            idle: Duration::from_secs(120),
            shutdown: Duration::from_secs(4),
            ..Limits::default()
        };
        let (address, _stop, _task) = door_of(stall.router(), tls, limits);
        let (mut stalled, connection) = small_window(address, &root).await;
        let sent = Instant::now();
        let answer = stalled.send_request(asked("/page")).await.unwrap();
        assert_eq!(answer.status(), hyper::StatusCode::OK);
        let page = stall.page();
        let held = tokio::spawn(stalled.send_request(asked("/hold")));
        assert!(
            crate::testing::within(AT_MOST, || page.strong_count() == 0).await,
            "the page is alive past its deadline"
        );
        let dropped = sent.elapsed();
        assert!(dropped >= DEADLINE, "the bytes went after {dropped:?}");
        assert!(
            dropped < DEADLINE + limits.shutdown,
            "the bytes went at the end of the close, not at the deadline: {dropped:?}"
        );
        stall.release();
        let ended = tokio::time::timeout(AT_MOST, connection).await;
        assert!(
            matches!(ended, Ok(Ok(_))),
            "the connection did not end, or its task failed: {ended:?}"
        );
        let closed = sent.elapsed();
        assert!(
            closed < DEADLINE + limits.shutdown + Duration::from_secs(2),
            "the close outlived its bound: {closed:?}"
        );
        // Whatever became of the sibling, its task ended with the connection.
        let _ = tokio::time::timeout(AT_MOST, held).await;
        drop(answer);
    }

    /// The control (review LB1-A-002): a page that a stream of HTTP/2 reads whole leaves its
    /// connection open past the deadline, and the next request on it answers. Break: a close at
    /// the deadline whether or not the body went out.
    #[tokio::test]
    async fn a_page_taken_in_time_keeps_its_connection_on_http2() {
        use http_body_util::BodyExt as _;
        const DEADLINE: Duration = Duration::from_secs(1);
        const AT_MOST: Duration = Duration::from_secs(30);
        let stall = crate::testing::Stall::new(DEADLINE);
        let (tls, root) = certificate();
        let limits = Limits {
            idle: Duration::from_secs(120),
            ..Limits::default()
        };
        let (address, _stop, _task) = door_of(stall.router(), tls, limits);
        let (mut client, connection) = small_window(address, &root).await;
        let answer = tokio::time::timeout(AT_MOST, client.send_request(asked("/page")))
            .await
            .unwrap()
            .unwrap();
        let read = tokio::time::timeout(AT_MOST, answer.into_body().collect())
            .await
            .unwrap()
            .unwrap()
            .to_bytes();
        assert_eq!(read.len(), crate::testing::Stall::PAGE);
        assert_eq!(
            stall.page().strong_count(),
            0,
            "the bytes outlived the body"
        );
        tokio::time::sleep(DEADLINE + DEADLINE / 2).await;
        assert!(
            !connection.is_finished(),
            "the connection closed at the deadline"
        );
        let ok = tokio::time::timeout(AT_MOST, client.send_request(asked("/ok")))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(ok.status(), hyper::StatusCode::OK);
    }

    /// A close keeps expiry live (review LB1-F-001): on one connection of HTTP/2, a stalled page
    /// due at 2 s starts the close, with its end at 2 s plus the shutdown bound of 10 s, and a
    /// second stalled page due at 4 s still loses its bytes at 4 s, well before that end, and the
    /// close still ends at 12 s. Breaks: no expiry while the connection closes, and the second
    /// page keeps its bytes to the end of the close; an expiry that moves the end later.
    #[tokio::test]
    async fn a_page_due_during_a_close_still_loses_its_bytes() {
        const AT_MOST: Duration = Duration::from_secs(30);
        let stall = crate::testing::Stall::new(Duration::from_secs(2));
        let (tls, root) = certificate();
        let limits = Limits {
            idle: Duration::from_secs(120),
            ..Limits::default()
        };
        let (address, _stop, _task) = door_of(stall.router(), tls, limits);
        let (mut stalled, connection) = small_window(address, &root).await;
        let sent = Instant::now();
        let first = stalled.send_request(asked("/page?ms=2000")).await.unwrap();
        let second = stalled.send_request(asked("/page?ms=4000")).await.unwrap();
        assert_eq!(first.status(), hyper::StatusCode::OK);
        assert_eq!(second.status(), hyper::StatusCode::OK);
        let pages = stall.pages();
        assert_eq!(pages.len(), 2);
        assert!(
            crate::testing::within(AT_MOST, || pages[0].strong_count() == 0).await,
            "the first page is alive past its deadline"
        );
        assert!(
            crate::testing::within(AT_MOST, || pages[1].strong_count() == 0).await,
            "the second page is alive past its deadline"
        );
        let second_went = sent.elapsed();
        assert!(second_went >= Duration::from_secs(4), "{second_went:?}");
        assert!(
            second_went < Duration::from_secs(2) + limits.shutdown,
            "the second page kept its bytes to the end of the close: {second_went:?}"
        );
        let ended = tokio::time::timeout(AT_MOST, connection).await;
        assert!(matches!(ended, Ok(Ok(_))), "{ended:?}");
        // The second expiry did not move the end of the close later: it ends at 2 s plus the
        // bound, not at 4 s plus the bound.
        let closed = sent.elapsed();
        assert!(
            closed < Duration::from_secs(2) + limits.shutdown + Duration::from_secs(1),
            "an expiry lengthened the close: {closed:?}"
        );
        drop((first, second));
    }

    /// An expiry during the drain of a proxy that left `api_trust` (review LB1-F-001): the drain
    /// gives the streams in flight the time of a request, 35 s, and a stalled page due during it
    /// still loses its bytes at its deadline, and the end of the close moves to the deadline plus
    /// the shutdown bound of 4 s. Breaks: no expiry while the connection closes (the bytes stay to
    /// the end of the drain); an expiry that leaves the end of the drain as it is.
    #[tokio::test]
    async fn a_page_due_during_the_drain_of_a_proxy_loses_its_bytes() {
        const AT_MOST: Duration = Duration::from_secs(30);
        let stall = crate::testing::Stall::new(Duration::from_secs(3));
        let (tls, root) = certificate();
        let trusted = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let limits = Limits {
            idle: Duration::from_secs(120),
            shutdown: Duration::from_secs(4),
            ..Limits::default()
        };
        let (address, _stop) = door_of_trusting(stall.router(), tls, limits, &trusted);
        let (mut stalled, connection) = small_window(address, &root).await;
        let sent = Instant::now();
        let page = stalled.send_request(asked("/page")).await.unwrap();
        assert_eq!(page.status(), hyper::StatusCode::OK);
        let bytes = stall.page();
        // The proxy leaves `api_trust`, and its next request starts the drain of 35 s.
        trusted.store(false, Ordering::SeqCst);
        let refused = stalled.send_request(asked("/ok")).await;
        assert!(
            refused.is_err(),
            "a request of a proxy that left was answered"
        );
        assert!(
            crate::testing::within(AT_MOST, || bytes.strong_count() == 0).await,
            "the page is alive past its deadline"
        );
        let went = sent.elapsed();
        assert!(went >= Duration::from_secs(3), "{went:?}");
        assert!(
            went < Duration::from_secs(3) + limits.shutdown,
            "the page kept its bytes into the drain: {went:?}"
        );
        // The end of the close moved to the deadline plus the bound, well before the 35 s drain.
        let ended = tokio::time::timeout(AT_MOST, connection).await;
        assert!(
            matches!(ended, Ok(Ok(_))),
            "the connection did not end before the drain: {ended:?}"
        );
        assert!(
            sent.elapsed() < Duration::from_secs(20),
            "{:?}",
            sent.elapsed()
        );
        drop(page);
    }

    /// Small limits on a real clock, for the tests of caps and of time.
    const SMALL: Limits = Limits {
        connections: 4,
        per_peer: 2,
        idle: Duration::from_millis(600),
        shutdown: Duration::from_millis(400),
    };

    /// The most that any wait of these tests may take, so a broken bound fails rather than hangs.
    const AT_MOST: Duration = Duration::from_secs(5);

    /// A connection counts in the gauge of its door from its place to its end, and a handshake
    /// that fails counts with the door and the reason. A connection that opened before the
    /// recorder arrived leaves the gauge at 0 when it closes, not at -1.
    ///
    /// The console door, which no other test of this binary serves, because the level of a door is
    /// the process's.
    #[tokio::test]
    async fn a_connection_counts_while_open_and_a_failed_handshake_counts() {
        use tokio::io::AsyncWriteExt as _;
        let (_dir, state, _manager, _) = crate::testing::served();
        let (tls, _root) = certificate();
        let bound = bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let address = bound.address().unwrap();
        let door = Door::Console;
        tokio::spawn(serve_with(
            bound,
            door,
            state,
            tls,
            |_| false,
            std::future::pending::<()>(),
            SMALL,
        ));
        // Before the recorder, as a connection can open before a revision names `metrics_listen`.
        let first = tokio::net::TcpStream::connect(address).await.unwrap();
        let start = Instant::now();
        while crate::telemetry::open_level(door) != 1 {
            assert!(
                start.elapsed() < AT_MOST,
                "the connection never took its place"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
        let metrics = recorder.handle();
        // A runtime of one thread, so every task of the door sees this recorder.
        let _recorder = metrics::set_default_local_recorder(&recorder);
        let shows = |needle: &'static str| {
            let metrics = metrics.clone();
            async move {
                let start = Instant::now();
                while !metrics.render().contains(needle) {
                    assert!(start.elapsed() < AT_MOST, "{}", metrics.render());
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            }
        };
        drop(first);
        shows(r#"dns_api_connections_open{door="console"} 0"#).await;
        let mut stream = tokio::net::TcpStream::connect(address).await.unwrap();
        shows(r#"dns_api_connections_open{door="console"} 1"#).await;
        stream.write_all(b"GET / HTTP/1.1\r\n\r\n").await.unwrap();
        shows(r#"dns_api_tls_handshake_failures_total{door="console",reason="protocol"} 1"#).await;
        shows(r#"dns_api_connections_open{door="console"} 0"#).await;
        assert!(!metrics.render().contains("-1"), "{}", metrics.render());
    }

    /// Whether the door closed `stream` at once, before any handshake: a read ends rather than
    /// waits.
    async fn closed_at_once(stream: &mut tokio::net::TcpStream) -> bool {
        let mut byte = [0u8; 1];
        matches!(
            tokio::time::timeout(Duration::from_millis(300), stream.read(&mut byte)).await,
            Ok(Ok(0) | Err(_))
        )
    }

    /// A TLS connection that reads `/api/server` over HTTP/2, and keeps its sender.
    async fn reading(
        address: SocketAddr,
        root: &CertificateDer<'static>,
        token: &str,
    ) -> (
        hyper::client::conn::http2::SendRequest<axum::body::Body>,
        tokio::task::JoinHandle<hyper::Result<()>>,
    ) {
        let stream = connect(address, root, b"h2").await;
        let (mut sender, connection) =
            hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(stream))
                .await
                .unwrap();
        let ended = tokio::spawn(connection);
        let answer = sender.send_request(read_server(token)).await.unwrap();
        assert_eq!(answer.status(), hyper::StatusCode::OK);
        (sender, ended)
    }

    /// A peer gets 2 connections that each read through the door, and the next one is closed at
    /// once. When one of the two ends, a new one takes its place. An exempt peer has the cap of
    /// the door alone, 4, and the next one past it is closed.
    #[tokio::test]
    async fn a_peer_and_a_door_have_their_caps() {
        let (_dir, state, _manager, token) = crate::testing::served();
        let (tls, root) = certificate();
        // A long idle, so no connection idles out while the test opens the next.
        let caps = Limits {
            idle: Duration::from_secs(30),
            ..SMALL
        };
        let (address, _stop, _task) = door_with(state.clone(), Arc::clone(&tls), false, caps);
        let mut held = Vec::new();
        for _ in 0..2 {
            held.push(reading(address, &root, &token).await);
        }
        let mut third = tokio::net::TcpStream::connect(address).await.unwrap();
        assert!(
            closed_at_once(&mut third).await,
            "the third connection of a peer stayed"
        );
        drop(held.pop());
        // The place comes back once the door saw the end of the connection.
        let mut replaced = false;
        for _ in 0..50 {
            let mut next = tokio::net::TcpStream::connect(address).await.unwrap();
            if !closed_at_once(&mut next).await {
                replaced = true;
                break;
            }
        }
        assert!(
            replaced,
            "an ended connection gave its place back to nobody"
        );

        let (address, _stop, _task) = door_with(state, tls, true, caps);
        let mut held = Vec::new();
        for _ in 0..4 {
            held.push(reading(address, &root, &token).await);
        }
        let mut fifth = tokio::net::TcpStream::connect(address).await.unwrap();
        assert!(
            closed_at_once(&mut fifth).await,
            "the fifth connection of a door stayed"
        );
    }

    /// A peer in the mapped form is closed at the accept and counted, before the places of the
    /// door, its cap and `api_trust`: on a door that trusts every peer and holds its one place
    /// already, a connection from it is closed at once, and no request of it reaches HTTP. The
    /// door runs on a test socket of both families, which the server never opens, so 127.0.0.1
    /// reaches it as `::ffff:127.0.0.1`. A connection from `::1` is the control, and takes the
    /// one place.
    #[tokio::test]
    async fn a_peer_in_the_mapped_form_never_reaches_http() {
        if !ipv6_loopback() {
            return;
        }
        let (_dir, state, _manager, token) = crate::testing::served();
        let (tls, root) = certificate();
        let socket =
            socket2::Socket::new(socket2::Domain::IPV6, socket2::Type::STREAM, None).unwrap();
        socket.set_only_v6(false).unwrap();
        socket
            .bind(&"[::]:0".parse::<SocketAddr>().unwrap().into())
            .unwrap();
        socket.listen(8).unwrap();
        let listener = std::net::TcpListener::from(socket);
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();
        let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
        let metrics = recorder.handle();
        let _recorder = metrics::set_default_local_recorder(&recorder);
        let one = Limits {
            connections: 1,
            idle: Duration::from_secs(30),
            ..SMALL
        };
        tokio::spawn(serve_with(
            Bound { listener },
            Door::Api,
            state,
            tls,
            |_| true,
            std::future::pending::<()>(),
            one,
        ));
        let native = SocketAddr::from(([0, 0, 0, 0, 0, 0, 0, 1], port));
        let _held = reading(native, &root, &token).await;
        let mut mapped = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .unwrap();
        assert!(closed_at_once(&mut mapped).await, "the mapped peer stayed");
        let counted = r#"dns_api_forged_peers_total{door="api"} 1"#;
        let start = Instant::now();
        while !metrics.render().contains(counted) {
            assert!(start.elapsed() < AT_MOST, "{}", metrics.render());
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    /// The seat of a peer counts an IPv6 `/64` as one peer, and a mapped IPv4 address as its
    /// IPv4 address.
    #[test]
    fn a_peer_counts_by_its_slash_64() {
        let peers = Peers::new(2);
        let one: IpAddr = "2001:db8:1:2::1".parse().unwrap();
        let two: IpAddr = "2001:db8:1:2:ffff::9".parse().unwrap();
        let three: IpAddr = "2001:db8:1:2:aaaa::3".parse().unwrap();
        let elsewhere: IpAddr = "2001:db8:1:3::1".parse().unwrap();
        let _a = peers.take(one, false).unwrap();
        let _b = peers.take(two, false).unwrap();
        assert!(
            peers.take(three, false).is_none(),
            "a third address of one /64 took a seat"
        );
        assert!(peers.take(elsewhere, false).is_some());
        let mapped: IpAddr = "::ffff:192.0.2.1".parse().unwrap();
        let plain: IpAddr = "192.0.2.1".parse().unwrap();
        assert_eq!(peer_key(mapped), peer_key(plain));
    }

    /// A connection that a console polls every third of its idle timeout stays open across two
    /// timeouts, and closes once the polls stop and it has idled for its timeout.
    #[tokio::test]
    async fn a_polled_connection_stays_and_an_idle_one_closes() {
        let (_dir, state, _manager, token) = crate::testing::served();
        let (tls, root) = certificate();
        let (address, _stop, _task) = door_with(state, tls, false, SMALL);
        let (mut sender, ended) = reading(address, &root, &token).await;
        for _ in 0..6 {
            tokio::time::sleep(SMALL.idle / 3).await;
            let answer = sender.send_request(read_server(&token)).await;
            assert!(answer.is_ok(), "a polled connection closed: {answer:?}");
        }
        let start = Instant::now();
        let done = tokio::time::timeout(AT_MOST, ended).await;
        assert!(done.is_ok(), "an idle connection never closed");
        let took = start.elapsed();
        assert!(took >= SMALL.idle / 2, "it closed after {took:?}");
    }

    /// A shutdown closes the listening socket at once, drops a connection that holds on, such as
    /// one in its handshake, at its bound, and the door stops. That the door waits for the dropped
    /// connection to let go before it returns is held by reading: the scheduler of a test runs the
    /// aborted task before the test resumes, with the join or without it.
    #[tokio::test]
    async fn a_shutdown_ends_at_its_bound() {
        let (_dir, state, _manager, _) = crate::testing::served();
        let (tls, _) = certificate();
        let limits = Limits {
            connections: 1,
            ..SMALL
        };
        let (address, stop, task) = door_with(state, tls, true, limits);
        let mut silent = tokio::net::TcpStream::connect(address).await.unwrap();
        // The door holds it: the only place of the door is taken, so the next one closes at once.
        let mut next = tokio::net::TcpStream::connect(address).await.unwrap();
        assert!(closed_at_once(&mut next).await);
        let start = Instant::now();
        stop.send(()).unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(
            tokio::net::TcpStream::connect(address).await.is_err(),
            "the listening socket stayed open through the drain"
        );
        let stopped = tokio::time::timeout(AT_MOST, task).await;
        stopped
            .expect("the door never stopped")
            .expect("the task of the door panicked")
            .expect("the door failed");
        let took = start.elapsed();
        assert!(
            took >= SMALL.shutdown - Duration::from_millis(50),
            "it took {took:?}"
        );
        let mut byte = [0u8; 1];
        assert!(
            matches!(
                tokio::time::timeout(Duration::from_millis(300), silent.read(&mut byte)).await,
                Ok(Ok(0) | Err(_))
            ),
            "the held connection outlived the door"
        );
    }

    /// A request that arrives once its connection started to close never reaches the router. The
    /// test runs the handler of a connection with its activity closed. That the shutdown of the
    /// door closes it before the graceful shutdown of hyper is held by reading: a client of hyper
    /// acknowledges the PING of the shutdown, so no client of a test sends a stream past it.
    #[tokio::test]
    async fn a_closing_connection_refuses_new_requests() {
        let reached = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let app = {
            let reached = Arc::clone(&reached);
            axum::Router::new().route(
                "/api/server",
                axum::routing::get(move || {
                    reached.store(true, Ordering::SeqCst);
                    async { "ran" }
                }),
            )
        };
        let activity = Arc::new(Activity::new(SMALL.idle));
        activity.close();
        let peer = tadoru_core::PeerAddress::new("127.0.0.1:1".parse().unwrap()).unwrap();
        let service = handler(app, peer, None, None, activity, crate::logs::Watch::new());
        let (near, far) = tokio::io::duplex(1 << 16);
        tokio::spawn(
            hyper::server::conn::http1::Builder::new().serve_connection(TokioIo::new(far), service),
        );
        let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(near))
            .await
            .unwrap();
        tokio::spawn(connection);
        let request = hyper::Request::builder()
            .uri("/api/server")
            .header("host", "console.example.test")
            .body(axum::body::Body::empty())
            .unwrap();
        assert!(sender.send_request(request).await.is_err());
        assert!(
            !reached.load(Ordering::SeqCst),
            "a request ran after the close"
        );
    }

    /// An error about one peer costs nothing, and a run of other errors waits a moment between
    /// accepts after 100 in a row, and `absorb` returns for each: the rule that keeps an accept
    /// loop running. The loops call it for every error of their accept.
    #[tokio::test(start_paused = true)]
    async fn absorbing_accept_errors_keeps_a_loop_running() {
        let mut failures = Failures::default();
        let start = Instant::now();
        for _ in 0..1000 {
            failures
                .absorb(&io::Error::from(io::ErrorKind::ConnectionAborted))
                .await;
        }
        assert_eq!(
            start.elapsed(),
            Duration::ZERO,
            "an error about one peer slowed the loop"
        );
        // `EMFILE`, which no rule names: the first 100 go at once, and the rest wait.
        let busy = || io::Error::from_raw_os_error(24);
        for _ in 0..100 {
            failures.absorb(&busy()).await;
        }
        assert_eq!(start.elapsed(), Duration::ZERO);
        failures.absorb(&busy()).await;
        assert_eq!(start.elapsed(), Duration::from_millis(1));
        failures.cleared();
        failures.absorb(&busy()).await;
        assert_eq!(
            start.elapsed(),
            Duration::from_millis(1),
            "a success did not end the run"
        );
    }

    /// A body that arrives once `go` fires, for a request that stays in flight.
    struct Late(Option<tokio::sync::oneshot::Receiver<()>>);

    impl hyper::body::Body for Late {
        type Data = axum::body::Bytes;
        type Error = std::convert::Infallible;

        fn poll_frame(
            mut self: std::pin::Pin<&mut Self>,
            context: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Option<Result<hyper::body::Frame<Self::Data>, Self::Error>>> {
            use std::future::Future as _;
            let Some(go) = self.0.as_mut() else {
                return std::task::Poll::Ready(None);
            };
            if std::pin::Pin::new(go).poll(context).is_pending() {
                return std::task::Poll::Pending;
            }
            self.0 = None;
            std::task::Poll::Ready(Some(Ok(hyper::body::Frame::data(
                axum::body::Bytes::from_static(b"{}"),
            ))))
        }
    }

    /// A door whose test of trust reads `trusted`.
    fn trusting(
        state: ApiState,
        tls: crate::tls::Live,
        trusted: &Arc<std::sync::atomic::AtomicBool>,
    ) -> (SocketAddr, tokio::sync::oneshot::Sender<()>) {
        let trust = Arc::clone(trusted);
        let bound = bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let address = bound.address().unwrap();
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        tokio::spawn(serve_with(
            bound,
            Door::Api,
            state,
            tls,
            move |_| trust.load(Ordering::SeqCst),
            async {
                let _ = stopped.await;
            },
            Limits {
                idle: Duration::from_secs(30),
                ..SMALL
            },
        ));
        (address, stop)
    }

    /// A proxy that leaves `api_trust` loses its exempt connection of HTTP/2 at its next request,
    /// which gets a reset with `REFUSED_STREAM`. A request in flight still gets its answer, after
    /// the bound of a shutdown, and then the connection ends gracefully. A new connection of the
    /// peer is an ordinary client's, which its cap counts.
    #[tokio::test]
    async fn a_dropped_proxy_loses_its_exempt_connection() {
        let (_dir, state, _manager, token) = crate::testing::served();
        let (tls, root) = certificate();
        let trusted = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let (address, _stop) = trusting(state, tls, &trusted);

        let (mut sender, ended) = reading(address, &root, &token).await;
        let (go, wait) = tokio::sync::oneshot::channel();
        let slow = hyper::Request::builder()
            .method("PATCH")
            .uri("https://console.example.test/api/server")
            .header("authorization", format!("Bearer {token}"))
            .header("content-type", "application/json")
            .body(axum::body::Body::new(Late(Some(wait))))
            .unwrap();
        let in_flight = tokio::spawn(sender.send_request(slow));
        // The head of the slow request reaches the door before the trust goes.
        tokio::time::sleep(Duration::from_millis(200)).await;
        trusted.store(false, Ordering::SeqCst);
        let refused = sender.send_request(read_server(&token)).await.unwrap_err();
        let mut cause: Option<&(dyn std::error::Error + 'static)> = Some(&refused);
        let mut reason = None;
        while let Some(error) = cause {
            if let Some(h2) = error.downcast_ref::<h2::Error>() {
                reason = h2.reason();
            }
            cause = error.source();
        }
        assert_eq!(reason, Some(h2::Reason::REFUSED_STREAM), "{refused}");
        tokio::time::sleep(SMALL.shutdown * 2).await;
        assert!(
            !in_flight.is_finished(),
            "the slow request was answered before its body"
        );
        assert!(go.send(()).is_ok(), "the door dropped the slow body");
        let answer = tokio::time::timeout(AT_MOST, in_flight).await;
        let Ok(Ok(Ok(answer))) = answer else {
            panic!("the request in flight lost its answer: {answer:?}");
        };
        // `{}` changes nothing that the schema of the server needs, so the handler read the body
        // and answered it, rather than a guard before the body.
        assert!(!answer.status().is_server_error(), "{}", answer.status());
        assert!(
            !matches!(
                answer.status(),
                hyper::StatusCode::UNAUTHORIZED | hyper::StatusCode::FORBIDDEN
            ),
            "{}",
            answer.status()
        );
        let body = http_body_util::BodyExt::collect(answer.into_body()).await;
        assert!(body.is_ok(), "the body of the answer broke off");
        let ended = tokio::time::timeout(AT_MOST, ended).await;
        assert!(
            matches!(ended, Ok(Ok(Ok(())))),
            "the connection did not end gracefully: {ended:?}"
        );

        let mut held = Vec::new();
        for _ in 0..SMALL.per_peer {
            held.push(reading(address, &root, &token).await);
        }
        let mut next = tokio::net::TcpStream::connect(address).await.unwrap();
        assert!(
            closed_at_once(&mut next).await,
            "the cap of the peer did not count it"
        );
    }

    /// Over HTTP/1.1 the request of a proxy that left `api_trust` gets 503 with `Connection:
    /// close`, a request pipelined behind it gets nothing, and the door closes the connection.
    #[tokio::test]
    async fn a_dropped_proxy_of_http1_gets_503_and_a_close() {
        use tokio::io::AsyncWriteExt as _;
        let (_dir, state, _manager, token) = crate::testing::served();
        let (tls, root) = certificate();
        let trusted = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let (address, _stop) = trusting(state, tls, &trusted);
        let mut stream = connect(address, &root, b"http/1.1").await;
        trusted.store(false, Ordering::SeqCst);
        let request = format!(
            "GET /api/server HTTP/1.1\r\nHost: console.example.test\r\n\
             Authorization: Bearer {token}\r\n\r\n"
        );
        stream
            .write_all(format!("{request}{request}").as_bytes())
            .await
            .unwrap();
        let mut read = Vec::new();
        let closed = tokio::time::timeout(AT_MOST, stream.read_to_end(&mut read)).await;
        assert!(
            matches!(closed, Ok(Ok(_))),
            "the door did not close the connection: {closed:?}"
        );
        let read = String::from_utf8_lossy(&read).to_ascii_lowercase();
        assert_eq!(read.matches("http/1.1 ").count(), 1, "{read}");
        assert!(read.starts_with("http/1.1 503"), "{read}");
        assert!(read.contains("connection: close"), "{read}");
        assert!(read.contains("cache-control: no-store"), "{read}");
        // The whole answer, with its empty body, and nothing after it.
        assert!(read.contains("content-length: 0"), "{read}");
        assert!(read.ends_with("\r\n\r\n"), "{read}");
    }

    /// A server whose source `id` reads `blocklists/<id>.txt`, which holds `lines` names.
    fn list_server(id: &str, lines: usize) -> crate::list_upload::testing::Server {
        let place = format!("blocklists/{id}.txt");
        let text: String = (0..lines)
            .map(|at| format!("n{at:07}.example.com\n"))
            .collect();
        crate::list_upload::testing::server(
            &format!("min_rules = 1\n[[source]]\nid = \"{id}\"\npath = \"{place}\"\n"),
            &[(&place, &text)],
        )
    }

    /// The read of the list of `id`, with the token of the tests.
    fn list_read(id: &str) -> hyper::Request<axum::body::Body> {
        hyper::Request::builder()
            .uri(format!(
                "https://console.example.test/api/blocking/sources/{id}/list"
            ))
            .header("authorization", format!("Bearer {}", crate::testing::TOKEN))
            .body(axum::body::Body::empty())
            .unwrap()
    }

    /// A slow download of a list larger than 1 MiB is not cut by the idle close of its connection:
    /// the body that the watch holds counts as activity until it is sent (decision 520, review
    /// LD-A-001). The client takes 64 KiB at a time with a pause, so the download outlasts the
    /// idle bound and the shutdown bound together several times over, and gets every byte. Break:
    /// the idle arm that looks at the requests in flight alone.
    #[tokio::test]
    async fn a_slow_download_of_a_large_list_is_not_cut_by_the_idle_close() {
        const AT_MOST: Duration = Duration::from_secs(60);
        let server = list_server("slow-door", 120_000);
        let size = 120_000 * "n0000000.example.com\n".len();
        let (tls, root) = certificate();
        let limits = Limits {
            idle: Duration::from_millis(300),
            shutdown: Duration::from_millis(300),
            ..Limits::default()
        };
        let (address, _stop, _task) = door_with(server.state.clone(), tls, false, limits);
        let (mut client, _connection) = stream_window(address, &root).await;
        let answer = client.send_request(list_read("slow-door")).await.unwrap();
        assert_eq!(answer.status(), hyper::StatusCode::OK);
        let started = Instant::now();
        let mut body = answer.into_body();
        let mut read = 0;
        let whole = tokio::time::timeout(AT_MOST, async {
            while let Some(frame) = http_body_util::BodyExt::frame(&mut body).await {
                let frame = frame.expect("the body is not cut");
                if let Some(data) = frame.data_ref() {
                    read += data.len();
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await;
        assert!(whole.is_ok(), "the download did not end in {AT_MOST:?}");
        assert_eq!(read, size);
        assert!(
            started.elapsed() > (limits.idle + limits.shutdown) * 2,
            "the download was not slow: {:?}",
            started.elapsed()
        );
    }

    /// A large list that a stream of HTTP/2 does not take gives the place of the large bodies back
    /// at its delivery deadline, long before the idle bound of the door (decision 520, reviews
    /// LD-A-002 and LD-A-007). Break: a delivery with no deadline.
    #[tokio::test]
    async fn a_large_list_held_unread_gives_the_place_back_at_its_deadline() {
        const DEADLINE: Duration = Duration::from_secs(1);
        let server = list_server("held-door", 60_000);
        crate::list_upload::read::hooks::shorten_delivery("held-door", DEADLINE);
        let (tls, root) = certificate();
        let limits = Limits {
            idle: Duration::from_secs(120),
            ..Limits::default()
        };
        let (address, _stop, _task) = door_with(server.state.clone(), tls, false, limits);
        let (mut client, _connection) = stream_window(address, &root).await;
        let sent = Instant::now();
        let answer = client.send_request(list_read("held-door")).await.unwrap();
        assert_eq!(answer.status(), hyper::StatusCode::OK);
        assert!(
            !server.state.bodies.large_free(),
            "the place is held while the body waits"
        );
        assert!(
            crate::testing::within(Duration::from_secs(30), || server.state.bodies.large_free())
                .await,
            "the place outlived the deadline"
        );
        assert!(sent.elapsed() >= DEADLINE, "{:?}", sent.elapsed());
        assert!(sent.elapsed() < limits.idle, "{:?}", sent.elapsed());
        drop(answer);
    }

    /// A list of 1 MiB or less reads at the door while the place of the large bodies is taken, as
    /// by an upload (review LD-A-003).
    #[tokio::test]
    async fn a_small_list_reads_at_the_door_while_the_place_is_taken() {
        let server = list_server("small-door", 100);
        let taken = crate::guard::Charge::for_test(&server.state.bodies, 1).expect("the place");
        let (tls, root) = certificate();
        let (address, _stop, _task) =
            door_with(server.state.clone(), tls, false, Limits::default());
        let (mut client, _connection) = stream_window(address, &root).await;
        let answer = client.send_request(list_read("small-door")).await.unwrap();
        assert_eq!(answer.status(), hyper::StatusCode::OK);
        let body = http_body_util::BodyExt::collect(answer.into_body())
            .await
            .unwrap();
        assert_eq!(body.to_bytes().len(), 100 * "n0000000.example.com\n".len());
        drop(taken);
    }
}
