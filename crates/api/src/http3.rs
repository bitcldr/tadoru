//! The adapter of HTTP/3 to the router of the API. The UDP doors of `console_listen` call it
//! (`crate::quic`).
//!
//! `h3` runs on the glue of `http3-quic`, which bounds what it holds. Each request stream becomes an
//! `http::Request` whose body streams from the stream, with [`DoorPeer`] in it as a TCP door puts
//! it, and no peer credential. So the layers of the router run as over TCP: the
//! remote layer reads `api_trust` and the header of a proxy, and then come the role, the forgery
//! token, the limits of a login and of a body, and the policy of the console files.
//!
//! The codes: a head past its deadline drops its stream, which the glue resets with
//! `H3_REQUEST_REJECTED`, and the router never sees it. A setup past its deadline closes the
//! connection with `H3_EXCESSIVE_LOAD`. A malformed request resets with `H3_MESSAGE_ERROR`, and a
//! cancel or a write past its deadline with `H3_REQUEST_CANCELLED`. A client that stops its answer
//! drops the request at once, as a TCP connection that closes does. So does a client that resets
//! its request while the router reads the body, or once the body dropped. A router that keeps an
//! unread body and waits on other work does not see that reset until it reads or drops the body. A
//! command that a handler already sent to a task of the binary still finishes there.
//!
//! A connection ends with a GOAWAY whose ID is the first request that it did not take, so a client
//! can send again each request at or past it, and none that ran (RFC 9114 section 5.2). It drains
//! at the stop of its door, when it held no request for [`Waits::idle`], and when its peer leaves
//! `api_trust`. At the stop of its door, its drain ends by the deadline of the stop, which the door
//! shares with every connection, so the door aborts no connection that kept its bounds. This holds
//! too for a connection in its setup, or one that already drains for another reason.

use std::future::Future;
use std::pin::Pin;
use std::task::Poll;
use std::time::Duration;

use h3::error::Code;
use hyper::body::Bytes;
use tokio::time::Instant;

use crate::Door;
use crate::guard::DoorPeer;

mod body;

/// The send half of a request stream.
type Answering = h3::server::RequestStream<http3_quic::SendStream<Bytes>, Bytes>;

/// The bound of each act of the answer: its head, each part of its body, and its end.
const WRITE_WAIT: Duration = Duration::from_secs(30);

/// The most digits of a `Content-Length`: any value of 19 digits fits in 64 bits.
const LENGTH_DIGITS: usize = 19;

/// The fields that only a connection of HTTP/1.1 carries. A request that holds one is malformed,
/// and an answer loses them (RFC 9114 section 4.2).
const CONNECTION_FIELDS: [&str; 5] = [
    "connection",
    "keep-alive",
    "proxy-connection",
    "transfer-encoding",
    "upgrade",
];

/// The bound of the write of a GOAWAY: a peer that gives the control stream no credit does not
/// hold the drain.
const GOAWAY_WAIT: Duration = Duration::from_secs(1);

/// The least time that a drain gives its last frames to go out before the close.
const GOAWAY_FLUSH: Duration = Duration::from_millis(50);

/// The deadlines of a connection of HTTP/3.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Waits {
    /// The setup of HTTP/3: the control and QPACK streams of the server, opened and written. A
    /// peer that gives them no credit keeps the connection in no other state.
    pub(crate) setup: Duration,
    /// The head of a request, from its accept.
    pub(crate) head: Duration,
    /// Each act of an answer.
    pub(crate) write: Duration,
    /// How long the connection lives with no request in flight. The idle timer of QUIC counts
    /// packets, so a peer that sends PINGs alone would keep its place for ever.
    pub(crate) idle: Duration,
    /// How long a drain waits for the requests that the connection took, before it closes.
    pub(crate) drain: Duration,
}

impl Waits {
    /// The setup has the bound of a handshake of a TCP door, a head and the idle the bound of a
    /// head there, each act of an answer [`WRITE_WAIT`], and a drain the bound of a shutdown of a
    /// TCP door.
    pub(crate) const SERVED: Self = Self {
        setup: crate::tls::HANDSHAKE_TIMEOUT,
        head: crate::tcp::IDLE_TIMEOUT,
        write: WRITE_WAIT,
        idle: crate::tcp::IDLE_TIMEOUT,
        drain: crate::tcp::SHUTDOWN_BOUND,
    };
}

/// What each request of a connection holds for its life, opaque to the adapter.
pub(crate) type Held = std::sync::Arc<dyn std::any::Any + Send + Sync>;

/// What a connection shares with its door: what its requests hold, the places of the requests of
/// every UDP door and of each peer, the test of trust of a peer that opened exempt, and the stop of
/// the door.
#[derive(Clone)]
pub(crate) struct Shared {
    /// What each request holds until its task drops: the places of its connection at a UDP door,
    /// so they come back only once no request keeps a stream of the connection. A request task
    /// that a dropped `JoinSet` aborts drops later than its connection.
    pub(crate) kept: Held,
    /// The requests of HTTP/3 that run at once on every UDP door. A request past them resets with
    /// `H3_REQUEST_REJECTED` before the router sees it.
    pub(crate) requests: std::sync::Arc<tokio::sync::Semaphore>,
    /// The requests of each peer on every UDP door, so one peer cannot take every place of
    /// [`Shared::requests`]. A peer that opened exempt has no cap of its own.
    pub(crate) peer_requests: crate::tcp::Peers,
    /// The test of trust, where the peer was exempt from the cap of a peer when the connection
    /// opened. A request of a peer that is exempt no longer is refused, and the connection drains,
    /// as on a TCP door.
    pub(crate) exempt: Option<crate::tcp::Exempt>,
    /// The deadline of the stop of the door, once it stops.
    pub(crate) closing: tokio::sync::watch::Receiver<Option<Instant>>,
}

/// The places of the requests of one connection: those of every UDP door, and those of its peer,
/// and what each request holds of its connection.
#[derive(Clone)]
struct Places {
    kept: Held,
    all: std::sync::Arc<tokio::sync::Semaphore>,
    peer: crate::tcp::Peers,
    /// The peer opened exempt, so it has no cap of its own.
    exempt: bool,
}

impl Places {
    /// A place among every request and one of `peer`, or `None` where either is full. Both come
    /// back when the value drops.
    fn take(
        &self,
        peer: tadoru_core::PeerAddress,
    ) -> Option<(tokio::sync::OwnedSemaphorePermit, crate::tcp::Seat)> {
        let all = std::sync::Arc::clone(&self.all).try_acquire_owned().ok()?;
        let seat = self.peer.take(peer.ip(), self.exempt)?;
        Some((all, seat))
    }
}

/// Why a connection drains.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Drain {
    /// The door stops.
    Closing,
    /// No request ran for [`Waits::idle`].
    Idle,
    /// Its peer left `api_trust`, and the last request that `h3` gave out was refused.
    Untrusted,
}

/// A code of HTTP/3 as quinn takes it.
fn quic_code(code: Code) -> quinn::VarInt {
    quinn::VarInt::from_u64(code.value()).unwrap_or(quinn::VarInt::MAX)
}

/// Serve the requests of one connection of HTTP/3 of `door` with `app`, until it closes.
/// `max_streams` is the limit of request streams of the connection: twice as many heads that drop
/// before they resolve close it, because `h3` keeps the ID of each.
pub(crate) async fn serve(
    connection: quinn::Connection,
    app: axum::Router,
    door: Door,
    max_streams: u32,
    waits: Waits,
    shared: Shared,
) {
    // A peer in the mapped form is a forged IPv6 source, closed before any request reads it, as a
    // TCP door closes it.
    let Some(peer) = tadoru_core::PeerAddress::new(connection.remote_address()) else {
        crate::telemetry::forged(door);
        tracing::debug!(
            peer = %connection.remote_address(),
            "a door of HTTP/3 closed a peer in the IPv4-mapped form"
        );
        connection.close(quic_code(Code::H3_NO_ERROR), b"");
        return;
    };
    let glue = http3_quic::Connection::new(
        connection.clone(),
        http3_quic::Limits::for_streams(max_streams),
    );
    let streams = glue.streams();
    let Shared {
        kept,
        requests: places,
        peer_requests,
        exempt,
        closing,
    } = shared;
    let mut stop = Stop {
        closing,
        by: None,
        drain: waits.drain,
    };
    let setup_by = Instant::now() + waits.setup;
    let built = stop
        .within(
            setup_by,
            Duration::ZERO,
            http3_quic::builder().build::<_, Bytes>(glue),
        )
        .await;
    let mut h3 = match built {
        Some(Ok(h3)) => h3,
        // A setup that failed because the peer closed keeps the close of the peer.
        Some(Err(_)) => return,
        None => {
            // A stop that the door published counts, even where the timer of the setup won the
            // race with the watch. The door's deadline first: no load of ours.
            stop.look();
            let code = match stop.by.is_some_and(|by| by < setup_by) {
                true => Code::H3_NO_ERROR,
                false => {
                    tracing::debug!(%peer, "the setup of a connection of HTTP/3 passed its deadline");
                    Code::H3_EXCESSIVE_LOAD
                }
            };
            connection.close(quic_code(code), b"");
            return;
        }
    };
    let places = Places {
        kept,
        all: places,
        peer: peer_requests,
        exempt: exempt.is_some(),
    };
    // Dropped with the loop, so a request whose connection ended drops with it.
    let mut requests = tokio::task::JoinSet::new();
    let mut idle_by = Instant::now() + waits.idle;
    let drain = loop {
        let accepted = tokio::select! {
            biased;
            // `wait_for` sees a stop that came before the loop too.
            _ = stop.stopped() => break Drain::Closing,
            // A request that ended is reaped at once, so a panic is logged when it happens.
            Some(ended) = requests.join_next(), if !requests.is_empty() => {
                reaped(ended);
                if requests.is_empty() {
                    idle_by = Instant::now() + waits.idle;
                }
                continue;
            }
            () = tokio::time::sleep_until(idle_by), if requests.is_empty() => break Drain::Idle,
            // `accept` holds no stream across an await: `h3` gives the stream and its resolver in
            // the poll that found it, so a turn that another arm wins loses no request.
            accepted = h3.accept() => accepted,
        };
        let resolver = match accepted {
            Ok(Some(resolver)) => resolver,
            // A GOAWAY of the client, and every request that it sent before is done. Each request
            // holds its stream until the client has its whole answer, or `waits.write`, so the
            // close discards no answer that is still on its way.
            Ok(None) => {
                connection.close(quic_code(Code::H3_NO_ERROR), b"");
                return;
            }
            Err(_) => return,
        };
        // The deadline of the head counts from the accept, not from the first poll of its task.
        let head_by = Instant::now() + waits.head;
        // Migration is off, so the address stays the one that the handshake proved. A request
        // that finds another fails closed, before it reads a byte.
        if tadoru_core::PeerAddress::new(connection.remote_address()) != Some(peer) {
            tracing::debug!(%peer, "a connection of HTTP/3 moved, so it closes");
            connection.close(quic_code(Code::H3_NO_ERROR), b"");
            return;
        }
        // A peer that opened exempt and is exempt no longer: this request is refused, and its
        // drop resets it with `H3_REQUEST_REJECTED`, so its client can send it again.
        if exempt.as_ref().is_some_and(|exempt| !exempt(peer.ip())) {
            tracing::debug!(%peer, "a peer of a door of HTTP/3 left api_trust, so it closes");
            drop(resolver);
            break Drain::Untrusted;
        }
        requests.spawn(Holding {
            work: Box::pin(request(
                resolver,
                head_by,
                streams.clone(),
                places.clone(),
                peer,
                app.clone(),
                waits.write,
            )),
            _kept: std::sync::Arc::clone(&places.kept),
        });
    };
    // No `accept` from here on, so no request past the GOAWAY reaches the router. `h3` gives the
    // ID of the last request that it gave out plus the count here, or 0 where it gave out none, so
    // the boundary is the first request not taken.
    let past = usize::from(drain != Drain::Untrusted);
    // Each wait of the drain ends by the deadline of the door too, also where the door stops while
    // the connection already drains for another reason.
    let goaway_by = Instant::now() + GOAWAY_WAIT;
    if stop
        .within(goaway_by, Duration::ZERO, h3.shutdown(past))
        .await
        .is_none()
    {
        tracing::debug!(%peer, "the GOAWAY of a connection of HTTP/3 passed its bound");
    }
    // Every request below the boundary may count on its answer, so the drain waits for each, up
    // to its bound. It does not wait for `accept` to end, which a quiet client never makes it do.
    // At the stop of the door it leaves the last frames time to go out before
    // the deadline.
    let bound = Instant::now() + waits.drain;
    while !requests.is_empty() {
        match stop.within(bound, GOAWAY_FLUSH, requests.join_next()).await {
            Some(Some(ended)) => reaped(ended),
            Some(None) => break,
            None => {
                tracing::debug!(%peer, left = requests.len(), "a drain of HTTP/3 passed its bound");
                break;
            }
        }
    }
    // A close discards what is not sent yet, the GOAWAY and the resets among it. So the peer gets
    // three round trips to read them and to close first, as a client of HTTP/3 does once it has no
    // request below the GOAWAY, within [`GOAWAY_FLUSH`] and [`GOAWAY_WAIT`].
    let grace = connection
        .rtt()
        .saturating_mul(3)
        .clamp(GOAWAY_FLUSH, GOAWAY_WAIT);
    let _ = stop
        .within(Instant::now() + grace, Duration::ZERO, connection.closed())
        .await;
    tracing::debug!(%peer, ?drain, "a connection of HTTP/3 drained");
    connection.close(quic_code(Code::H3_NO_ERROR), b"");
}

/// The stop of the door, as one connection sees it: the deadline of the stop, once the door
/// stopped.
struct Stop {
    closing: tokio::sync::watch::Receiver<Option<Instant>>,
    by: Option<Instant>,
    /// The drain of the connection, which a door that dropped its sender leaves it with no
    /// deadline of its own.
    drain: Duration,
}

impl Stop {
    /// The deadline of the stop of the door, once it stopped.
    async fn stopped(&mut self) -> Instant {
        self.look();
        if let Some(by) = self.by {
            return by;
        }
        let stopped = self
            .closing
            .wait_for(Option::is_some)
            .await
            .ok()
            .and_then(|by| *by);
        self.seen(stopped)
    }

    /// Take a stop that the door published already, with no wait, so a deadline is read before a
    /// bound is made from it.
    fn look(&mut self) {
        if self.by.is_some() {
            return;
        }
        let published = *self.closing.borrow();
        if published.is_some() {
            self.seen(published);
        } else if self.closing.has_changed().is_err() {
            self.seen(None);
        }
    }

    /// Keep the deadline of a stop that came, `None` for a door that dropped its sender.
    fn seen(&mut self, by: Option<Instant>) -> Instant {
        let by = by.unwrap_or_else(|| Instant::now() + self.drain);
        self.by = Some(by);
        by
    }

    /// `work`, until it ends, or until the earlier of `own` and `less` before the deadline of the
    /// door: `None` where a deadline came first. A stop of the door while it waits moves the
    /// deadline in.
    async fn within<T>(
        &mut self,
        own: Instant,
        less: Duration,
        work: impl Future<Output = T>,
    ) -> Option<T> {
        tokio::pin!(work);
        loop {
            self.look();
            let door = self.by.map(|by| by.checked_sub(less).unwrap_or(by));
            let by = door.map_or(own, |door| own.min(door));
            let stopped = tokio::select! {
                done = &mut work => return Some(done),
                () = tokio::time::sleep_until(by) => return None,
                stopped = self.closing.wait_for(Option::is_some), if self.by.is_none() => {
                    stopped.ok().and_then(|by| *by)
                }
            };
            self.seen(stopped);
        }
    }
}

/// The task of one request, and what it holds of its connection. The fields drop in their order:
/// the request first, with every stream and all else of the connection that it owns, then what it
/// holds, so the places of the connection come back only after that.
struct Holding<F> {
    work: Pin<Box<F>>,
    _kept: Held,
}

impl<F: Future<Output = ()>> Future for Holding<F> {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, context: &mut std::task::Context<'_>) -> Poll<()> {
        self.work.as_mut().poll(context)
    }
}

/// Log a task of a request that ended in a panic. An aborted one is no news.
fn reaped(ended: Result<(), tokio::task::JoinError>) {
    if let Err(error) = ended
        && error.is_panic()
    {
        tracing::warn!(error = %crate::problem::ended(&error), "a request of HTTP/3 panicked");
    }
}

/// Serve one request stream: its head by `head_by`, a place among `places`, the router, and the
/// answer.
async fn request(
    resolver: h3::server::RequestResolver<http3_quic::Connection, Bytes>,
    head_by: Instant,
    streams: http3_quic::Streams,
    places: Places,
    peer: tadoru_core::PeerAddress,
    app: axum::Router,
    write: Duration,
) {
    // A head past its deadline drops its stream, which the glue resets with
    // `H3_REQUEST_REJECTED`, so a client knows that nothing ran and can send it again.
    let Ok(Ok((head, stream))) = tokio::time::timeout_at(head_by, resolver.resolve_request()).await
    else {
        return;
    };
    let Some(taken) = streams.take(stream.send_id()) else {
        return;
    };
    let (mut send, mut recv) = stream.split();
    // The place comes after the take, so a refused request counts as no abandoned head.
    // It lives as long as this task, so it comes back however the task ends.
    let Some(_places) = places.take(peer) else {
        tracing::debug!(%peer, "a request of HTTP/3 found every place taken");
        crate::telemetry::quic_refused("requests");
        send.stop_stream(Code::H3_REQUEST_REJECTED);
        recv.stop_sending(Code::H3_REQUEST_REJECTED);
        return;
    };
    let (parts, ()) = head.into_parts();
    let declared = read_head(&parts.headers).filter(|_| !taken.progress.malformed_head());
    let Some(declared) = declared else {
        tracing::debug!(%peer, "a request of HTTP/3 was malformed");
        send.stop_stream(Code::H3_MESSAGE_ERROR);
        recv.stop_sending(Code::H3_MESSAGE_ERROR);
        return;
    };
    let fate = std::sync::Arc::new(body::Fate::default());
    let data = http3_quic::DataReader::new(taken.progress);
    let body = body::Body::new(recv, data, declared, std::sync::Arc::clone(&fate));
    let mut request = axum::extract::Request::from_parts(parts, axum::body::Body::new(body));
    request.extensions_mut().insert(DoorPeer::new(peer));
    // The watch of this request alone, so a delivery past its deadline resets its own stream.
    let watch = crate::logs::Watch::new();
    request.extensions_mut().insert(watch.clone());
    // A leased body that dropped keeps the hold of its lease until this drops, as the task ends:
    // after the reset of the stream, or after the peer acknowledged the answer. A local declared
    // after the stream drops before it.
    let _transport = watch.io(());
    let mut stopped = Some(taken.stopped);
    let answer = match route(app, request, &fate, &mut stopped).await {
        Ok(answer) => answer,
        Err(code) => return end(&mut send, &fate, code),
    };
    if let Err(code) = deliver(&mut send, answer, &watch, &fate, &mut stopped, write).await {
        return end(&mut send, &fate, code);
    }
    // The answer is whole, so a body that the router left unread stops with `H3_NO_ERROR`.
    if let Some(mut recv) = fate.take_returned() {
        recv.stop_sending(Code::H3_NO_ERROR);
    }
    // The stream stays until the client has the whole answer, which its stop says, so a GOAWAY of
    // the client lets the connection close only then.
    if stopped.is_some() {
        let _ = tokio::time::timeout(write, stop_of(&mut stopped)).await;
    }
}

/// End a request with `code`: its send half resets, and its receive half stops where the body gave
/// it back. A breach of the glue keeps its own code.
fn end(send: &mut Answering, fate: &body::Fate, code: Code) {
    send.stop_stream(code);
    if let Some(mut recv) = fate.take_returned() {
        recv.stop_sending(code);
    }
}

/// The declared length of a request, or `None` for a malformed head: a `Content-Length` that is
/// not one field of 1 to 19 digits, or a field of a connection (RFC 9114 sections 4.1.2 and 4.2).
/// So `guard::body` reads the same length that the body is held to. The glue
/// reads the pseudo-header fields, which `h3` folds before this sees them
/// (`http3_quic::Progress::malformed_head`).
fn read_head(headers: &axum::http::HeaderMap) -> Option<Option<u64>> {
    if CONNECTION_FIELDS
        .iter()
        .any(|name| headers.contains_key(*name))
    {
        return None;
    }
    if headers
        .get_all(axum::http::header::TE)
        .iter()
        .any(|value| !value.as_bytes().eq_ignore_ascii_case(b"trailers"))
    {
        return None;
    }
    let mut lengths = headers.get_all(axum::http::header::CONTENT_LENGTH).iter();
    let Some(length) = lengths.next() else {
        return Some(None);
    };
    if lengths.next().is_some() {
        return None;
    }
    let digits = length.as_bytes();
    if digits.is_empty() || digits.len() > LENGTH_DIGITS || !digits.iter().all(u8::is_ascii_digit) {
        return None;
    }
    length.to_str().ok()?.parse().ok().map(Some)
}

/// The stop of the send half by the peer, or a wait for ever once it is read.
fn stop_of(
    stopped: &mut Option<http3_quic::Stopped>,
) -> impl Future<Output = http3_quic::Stop> + '_ {
    std::future::poll_fn(move |cx| match stopped.as_mut() {
        Some(stop) => Pin::new(stop).poll(cx),
        None => Poll::Pending,
    })
}

/// What one turn of a wait on a request saw.
enum Seen<T> {
    Done(T),
    Failed(Code),
    Stopped(http3_quic::Stop),
}

/// The answer of the router, or the code that the stream resets with. A body that fails, a reset
/// of a body that the router dropped, or a stop of the answer, drops the router at once. A stop that says the answer finished cannot come
/// before the answer, so it only turns its arm off.
async fn route(
    app: axum::Router,
    request: axum::extract::Request,
    fate: &body::Fate,
    stopped: &mut Option<http3_quic::Stopped>,
) -> Result<axum::response::Response, Code> {
    use tower::ServiceExt as _;
    let routed = app.oneshot(request);
    tokio::pin!(routed);
    loop {
        let seen = tokio::select! {
            biased;
            code = fate.failure() => Seen::Failed(code),
            code = fate.reset() => Seen::Failed(code),
            answer = &mut routed => Seen::Done(answer.unwrap_or_else(|never| match never {})),
            stop = stop_of(stopped) => Seen::Stopped(stop),
        };
        match seen {
            Seen::Done(answer) => return Ok(answer),
            Seen::Failed(code) => return Err(code),
            Seen::Stopped(http3_quic::Stop::Finished) => *stopped = None,
            Seen::Stopped(_) => return Err(Code::H3_REQUEST_CANCELLED),
        }
    }
}

/// Send `answer`, or say the code that the stream resets with: a delivery of the watch past its
/// deadline, whose bytes and what they hold go back at once, a body that fails
/// or that the client resets, a stop, or an act past `wait`.
async fn deliver(
    send: &mut Answering,
    answer: axum::response::Response,
    watch: &crate::logs::Watch,
    fate: &body::Fate,
    stopped: &mut Option<http3_quic::Stopped>,
    wait: Duration,
) -> Result<(), Code> {
    // A leased body keeps the hold of its lease until the peer acknowledged the answer to its
    // end, or until the stream resets.
    let leased = answer.extensions().get::<crate::logs::Leased>().is_some();
    let body = {
        let writing = write(send, answer, wait);
        tokio::pin!(writing);
        loop {
            // The fate of the body comes before the write, so a 400 that the guard made of a body
            // that failed in the same poll never goes out: the first poll reads it before the head.
            let seen = tokio::select! {
                biased;
                () = watch.expired() => {
                    let dropped = watch.drop_overdue(Instant::now());
                    tracing::debug!(dropped, "a body of HTTP/3 was not taken within its deadline");
                    Seen::Failed(Code::H3_REQUEST_CANCELLED)
                }
                code = fate.failure() => Seen::Failed(code),
                code = fate.reset() => Seen::Failed(code),
                stop = stop_of(stopped) => Seen::Stopped(stop),
                written = &mut writing => Seen::Done(written),
            };
            match seen {
                Seen::Done(Ok(body)) if leased && stopped.is_some() => break body,
                Seen::Done(written) => return written.map(drop),
                Seen::Failed(code) => return Err(code),
                Seen::Stopped(http3_quic::Stop::Finished) => *stopped = None,
                Seen::Stopped(_) => return Err(Code::H3_REQUEST_CANCELLED),
            }
        }
    };
    until_read(body, send, watch, fate, stopped).await
}

/// Hold `body`, a leased body whose end went out, with the hold of its lease, until the peer
/// acknowledged the stream to its end, or until the deadline of the watch or a stop of the peer:
/// then the stream resets, also after its end where quinn still holds bytes of it, and only then
/// the body drops with the lease. A stop that says that the answer finished is read once.
async fn until_read(
    body: axum::body::Body,
    send: &mut Answering,
    watch: &crate::logs::Watch,
    fate: &body::Fate,
    stopped: &mut Option<http3_quic::Stopped>,
) -> Result<(), Code> {
    let seen = tokio::select! {
        biased;
        () = watch.expired() => {
            let dropped = watch.drop_overdue(Instant::now());
            tracing::debug!(dropped, "a leased answer of HTTP/3 was not read within its deadline");
            Err(Code::H3_REQUEST_CANCELLED)
        }
        stop = stop_of(stopped) => match stop {
            http3_quic::Stop::Finished => Ok(()),
            _ => Err(Code::H3_REQUEST_CANCELLED),
        },
    };
    // The stop resolved, or is not read again after the reset: its future never polls again.
    *stopped = None;
    if let Err(code) = seen {
        end(send, fate, code);
    }
    drop(body);
    seen
}

/// The head, the body and the end of `answer`, each within `wait`. Trailers are dropped: no answer
/// of the API has any. It gives the body back, at its end, so a leased body can outlive the write.
async fn write(
    send: &mut Answering,
    answer: axum::response::Response,
    wait: Duration,
) -> Result<axum::body::Body, Code> {
    use http_body_util::BodyExt as _;
    let (mut parts, mut body) = answer.into_parts();
    for name in CONNECTION_FIELDS {
        parts.headers.remove(name);
    }
    let head = axum::http::Response::from_parts(parts, ());
    tokio::time::timeout(wait, send.send_response(head))
        .await
        .map_err(cancelled)?
        .map_err(cancelled)?;
    while let Some(frame) = tokio::time::timeout(wait, body.frame())
        .await
        .map_err(cancelled)?
    {
        let Ok(data) = frame.map_err(cancelled)?.into_data() else {
            continue;
        };
        if data.is_empty() {
            continue;
        }
        tokio::time::timeout(wait, send.send_data(data))
            .await
            .map_err(cancelled)?
            .map_err(cancelled)?;
    }
    tokio::time::timeout(wait, send.finish())
        .await
        .map_err(cancelled)?
        .map_err(cancelled)?;
    Ok(body)
}

/// The code of an act of an answer that failed or passed its bound: the stream resets as a cancel.
fn cancelled<E>(_: E) -> Code {
    Code::H3_REQUEST_CANCELLED
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
pub(crate) mod tests;
