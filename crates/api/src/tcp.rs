//! The accept loop of a TCP door.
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
/// timer of the head while it waits on a kept connection, so the two are one value.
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
    // few lines do not earn a crate of their own.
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

/// The router of `door`. With the feature `console`, a door of `console_listen` serves the files of
/// the embedded console beside the API. Without it, the binary refuses `console_listen`, and every
/// door serves the API alone.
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
    pub(crate) live: Arc<settings::Live>,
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
    crate::routes::ready();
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
                // a peer and `api_trust` read it, so `::ffff:<a proxy>` is no proxy.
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
    // The deadline of each page of the log that this connection serves.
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
    // The transport counts its flushes for the watch, so a leased page keeps its lease until its
    // last bytes left the buffers of HTTP and of TLS, or until the connection drops.
    let served = builder.serve_connection(TokioIo::new(watch.io(stream)), handler);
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
            // where it gives their streams credit. A client that
            // holds back the credit of its whole connection can keep a stream from finishing, and
            // the server cannot override that.
            //
            // The arm stays live while the connection closes, so a body due later, or one due
            // during the drain of a proxy that left `api_trust`, still loses its bytes at its own
            // deadline. A close that runs already keeps its end where that comes first, and ends
            // no later than the bound of this expiry: an expiry shortens a close and never
            // lengthens it.
            () = watch.expired() => {
                let now = Instant::now();
                // The bound counts from the deadline of the body, not from the moment that the
                // task saw it pass.
                let due = watch.overdue_since(now).unwrap_or(now);
                let dropped = watch.drop_overdue(now);
                tracing::debug!(
                    %peer,
                    dropped,
                    "a body was not taken within its deadline, so its connection closes"
                );
                let bound = due + limits.shutdown;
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
                // of a list file of 16 MiB at about 40 seconds.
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
/// `crates/server/src/lib.rs`, copied for the doors and for the socket, which `api` cannot call.
/// No accept error ends a loop. An error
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
pub(crate) mod tests;
