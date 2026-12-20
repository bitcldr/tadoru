//! The TCP transport.
//!
//! TCP is not a fallback. RFC 7766 section 5 requires it, DNS over TLS builds on it, and zone
//! transfers need it. A client also arrives here whenever a UDP answer came back truncated.
//!
//! Each message is framed by a two-byte length prefix (RFC 1035 section 4.2.2).
//! One connection carries many queries, and answers leave in whatever order they
//! finish (RFC 7766 section 7), so one slow query does not hold up the rest.

use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use metrics::{counter, gauge};
use pipeline::telemetry;
use pipeline::{CutReason, DnsService, PeerAddress, QueryContext, Response, Streamed, Transport};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc};
use tracing::{Instrument, debug, trace_span, warn};

/// The three waits of a plain TCP or DNS over TLS connection, which `node.toml` sets
/// (`tcp_idle_timeout_seconds`, `tcp_read_timeout_seconds` and `tcp_write_timeout_seconds`). A
/// connection reads them once, at its accept, from the revision that runs, so a revision applies
/// to each new connection, and a connection that runs keeps the waits it started with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Waits {
    /// How long a plain TCP connection can sit with no query before it closes, the wait before
    /// its first query included (RFC 7766 section 6.2.3). DNS over TLS keeps its own.
    pub idle: Duration,
    /// How long the rest of a message can take once its length arrived. This is what closes a
    /// connection that sends one octet a second to hold a slot open.
    pub read: Duration,
    /// How long one answer can take to reach the peer, and the bound of a drain and of the queue
    /// of a zone transfer. A peer that sends queries and then stops reading fills its socket
    /// buffer. Without this wait the writer waits there for ever, the channel fills, the reader
    /// stops, and the connection holds its permit until the process ends. One thousand such peers
    /// close the door on everyone else.
    pub write: Duration,
}

impl Waits {
    /// The waits of a `node.toml` that names none: 10 seconds each.
    pub const DEFAULT: Self = Self {
        idle: Duration::from_secs(10),
        read: Duration::from_secs(10),
        write: Duration::from_secs(10),
    };
}

impl Default for Waits {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// The waits of the TCP and TLS listeners, which a revision replaces without a new listener.
pub type LiveWaits = Arc<arc_swap::ArcSwap<Waits>>;

/// How long a DNS over QUIC stream and a request over HTTP/3 have for the rest of a message, the
/// 10 seconds that plain TCP had before its setting. QUIC keeps its own (`doq.rs`).
pub(crate) const QUIC_READ_TIMEOUT: Duration = Duration::from_secs(10);

/// How long one answer over QUIC can take to leave, as [`QUIC_READ_TIMEOUT`].
pub(crate) const QUIC_WRITE_TIMEOUT: Duration = Duration::from_secs(10);

/// How many connections we serve at once.
///
/// Public because it is one descriptor each, and `packaging/tadoru.service` has
/// to allow this many plus the outbound sockets. A test holds the unit to the sum
/// (`tadoru/tests/packaging.rs`).
pub const MAX_CONNECTIONS: usize = 1000;

/// The slots of the cap of a listener that a stranger cannot take: a quarter. They stay free for
/// the clients that the recursion list of the listener allows, for the load balancers of
/// `proxy_protocol_from` until their header names a stranger, and for the reverse proxies of
/// `http_trust`, which carry many clients on one connection. A stranger takes the other three
/// quarters. Many networks together still fill those, but not the quarter.
pub(crate) const RESERVE: usize = MAX_CONNECTIONS / 4;

// One IPv6 `/48` holds as many connections open as the reserve, a quarter of the cap.
const _: () = assert!(pipeline::rate::NETWORK_CONNECTIONS as usize == RESERVE);

/// The cap of a listener and the part of it that strangers can take. A test makes them small.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Slots {
    /// Connections served at once.
    pub(crate) all: usize,
    /// The connections of strangers among them.
    pub(crate) strangers: usize,
}

impl Slots {
    /// The slots of a running server: 1000, of which strangers take 750.
    pub(crate) const SERVED: Self = Self {
        all: MAX_CONNECTIONS,
        strangers: MAX_CONNECTIONS - RESERVE,
    };
}

/// Which slots of the cap of a listener one connection may take.
pub(crate) enum Share {
    /// Any slot, the reserve included.
    Whole,
    /// The slots outside the reserve alone, for a stranger.
    Strangers,
    /// Any slot until the PROXY header of a load balancer names its client. A client that the
    /// list of `transport` does not allow then takes a slot among those of strangers too, or the
    /// connection closes ([`Admission::charge`]). So strangers behind a load balancer do not
    /// fill the reserve.
    Relayed {
        service: DnsService,
        transport: Transport,
    },
}

/// What a connection of a load balancer that sits in the reserve needs to leave it, once its
/// header names a stranger: the slots of the strangers of its listener, and the list to read.
struct Relaying {
    strangers: Arc<Semaphore>,
    service: DnsService,
    transport: Transport,
}

/// How many queries one connection can have in flight.
///
/// The response channel holds this many slots. A reader that cannot reserve one
/// stops reading, and TCP then stops the peer from sending. That is the
/// backpressure: no queue grows without bound.
const MAX_IN_FLIGHT: usize = 100;

/// How long a half-closed connection waits at most for the answers it admitted, from its end of
/// file: the 10 minutes of a zone transfer. A transfer that
/// started later extends the wait to its own deadline. The write of the last answer adds the write
/// wait of the connection ([`Waits::write`]).
const HALF_CLOSED: Duration = Duration::from_secs(600);

/// How often a connection checks the trust in its relay while a zone transfer streams on it.
/// A transfer runs for minutes with no query to carry that
/// check, so a revision that withdraws the trust ends it within this time.
const TRUST_CHECK: Duration = Duration::from_secs(1);

#[cfg(test)]
mod future_size;
mod transfer;

/// One message for the writer of a connection.
struct Outgoing {
    message: Vec<u8>,
    /// The last answer the connection sends: the writer closes after it.
    last: bool,
    /// The zone transfer the message belongs to, or `None` for an ordinary answer and for the
    /// terminator of a transfer.
    transfer: Option<transfer::Queued>,
    /// The signer of a message of a signed transfer, its terminator included. The writer signs
    /// the message with it right before the write.
    seal: Option<pipeline::Seal>,
}

impl Outgoing {
    /// An ordinary answer.
    const fn answer(message: Vec<u8>, last: bool) -> Self {
        Self {
            message,
            last,
            transfer: None,
            seal: None,
        }
    }
}

/// A timeout that ends a connection, which `dns_tcp_timeouts_total` counts under its `kind`.
///
/// A connection that ends badly must not look like one that ended well, and the peer closing its
/// side is no timeout. So each of the three ends of a connection that the clock decides has a
/// word. A connection ends once, so it counts one timeout at most (see [`Timeout::count_first`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Timeout {
    /// No query arrived within the idle timeout of the profile.
    Idle,
    /// The body of a message did not arrive within the read wait of the connection
    /// ([`Waits::read`]).
    Read,
    /// An answer did not leave within the write wait of the connection ([`Waits::write`]), because
    /// the peer stopped reading.
    Write,
}

impl Timeout {
    /// Count this timeout for a connection of `transport` unless `counted` says it counted one
    /// already, and say that it did.
    ///
    /// The reader and the writer of a connection run their own clocks, and both can fire in the
    /// same turn: a peer that stops reading, and sends nothing more, runs out the write timeout and
    /// the idle timeout together. One connection then counted two timeouts. The first to fire
    /// counts, and the other finds the flag set.
    fn count_first(self, transport: Transport, counted: &AtomicBool) {
        if !counted.swap(true, Ordering::AcqRel) {
            self.count(transport);
        }
    }

    /// Count one connection of `transport` that this timeout ended.
    fn count(self, transport: Transport) {
        let kind = match self {
            Self::Idle => "idle",
            Self::Read => "read",
            Self::Write => "write",
        };
        counter!(
            telemetry::TCP_TIMEOUTS,
            "transport" => transport.label(),
            "kind" => kind
        )
        .increment(1);
    }
}

/// What one transport changes in the connection loop.
///
/// Plain TCP and DNS over TLS run the same loop. They differ in the transport that every query
/// names, in how long an idle connection stays open, in how a connection closes, and in the facts
/// of a TLS session.
pub(crate) struct Profile<C> {
    /// The transport that the query log and every metric label name.
    pub(crate) transport: Transport,
    /// The waits of the connection, read at its accept. DNS over TLS gives its own idle wait.
    pub(crate) waits: Waits,
    /// How a connection that ends in order closes. It receives the whole stream back.
    ///
    /// A connection whose writer failed is dropped instead. Its peer stopped reading, so a close
    /// that writes would wait on it too.
    pub(crate) close: C,
    /// Whether a zone transfer that the pipeline admits streams on this connection.
    pub(crate) transfers: Transfers,
    /// The facts of the TLS session that this server ended for the connection, read once after
    /// its handshake, or `None` where no TLS session carries it. Only the transport that ended the
    /// session sets it. A PROXY header never does, so a relay that saw TLS never makes a
    /// connection count as encrypted.
    pub(crate) session: Option<Arc<pipeline::Session>>,
}

/// Whether the queries of a connection reach the stream entry of the pipeline, which can answer
/// with a zone transfer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Transfers {
    /// Every query goes through `DnsService::handle`, which refuses each transfer at its check of
    /// the transport: REFUSED, with Extended DNS Error 18 where the query carries an OPT record.
    /// The listeners of DNS over TLS and over QUIC that the binary runs take this until the primary
    /// side of zone transfers over TLS and QUIC opens. Their tests take [`Transfers::Streamed`].
    Refused,
    /// Every query goes through `DnsService::handle_stream`, and a transfer streams. The listener
    /// of plain TCP that [`serve_bound`] runs takes this: the binary opens the serial witness
    /// before it serves, so each zone that a transfer sends holds its serials.
    Streamed,
}

/// The profile of plain TCP: the `waits` of the accept, and a close that shuts the write side.
/// It streams the transfers that the pipeline admits.
fn plain<S>(waits: Waits) -> Profile<fn(S) -> ShutDown<S>> {
    Profile {
        transport: Transport::Tcp,
        waits,
        close: ShutDown,
        transfers: Transfers::Streamed,
        session: None,
    }
}

/// The close of plain TCP: a FIN. The peer reads end of file, which is how a plain DNS
/// connection ends.
///
/// A future of its own rather than an `async fn`, because a profile has to name the type of its
/// close, and the future of an `async fn` has no name.
struct ShutDown<S>(S);

impl<S: AsyncWrite + Unpin> Future for ShutDown<S> {
    type Output = ();

    fn poll(
        mut self: std::pin::Pin<&mut Self>,
        context: &mut std::task::Context<'_>,
    ) -> std::task::Poll<()> {
        // An error here is a peer that went first, and the connection is over either way.
        std::pin::Pin::new(&mut self.0)
            .poll_shutdown(context)
            .map(|_| ())
    }
}

/// What a connection holds from its accept to its end.
///
/// The client's place under its own connection cap, and one slot of the listener. Both come back
/// when this drops. A transport that runs a handshake takes both before the handshake starts, so a
/// refused client costs no handshake, and then passes this to [`serve_admitted`]. Nothing past the
/// accept admits the connection a second time.
pub(crate) struct Admission {
    /// Dropped with this value, which gives the client's place back.
    _client: pipeline::rate::Permit,
    /// Dropped with this value, which gives the slot and the gauge back.
    _slot: Counted,
    /// The slot among those of strangers, for a connection that may not take the reserve.
    /// Dropped with this value too.
    _stranger: Option<OwnedSemaphorePermit>,
    /// For a connection of a load balancer in the reserve, until its header names a client.
    relaying: Option<Relaying>,
    /// The connection was admitted as a trusted reverse proxy, which no client cap counts.
    exempt: bool,
}

impl Admission {
    /// Hold the client's permit and the listener's slot together. `transport` is the label the
    /// gauge of open connections counts this one under.
    pub(crate) fn new(
        client: pipeline::rate::Permit,
        slot: OwnedSemaphorePermit,
        transport: &'static str,
    ) -> Self {
        Self {
            _client: client,
            _slot: Counted::new(slot, transport),
            _stranger: None,
            relaying: None,
            exempt: false,
        }
    }

    /// Mark the connection as admitted for a trusted reverse proxy, which no client cap counts. The
    /// connection then serves that proxy alone: a revision that withdraws the trust closes it, so
    /// the sender comes back on a connection that is charged.
    pub(crate) const fn exempt(&mut self) {
        self.exempt = true;
    }

    /// Whether the connection was admitted for a trusted reverse proxy.
    pub(crate) const fn is_exempt(&self) -> bool {
        self.exempt
    }

    /// Hold `client` as the client's place, in place of the one taken at the accept. A connection
    /// from a load balancer is charged to the client its PROXY header named, `named`, once the
    /// header is read.
    ///
    /// A load balancer takes any slot of the cap at the accept, because the listener cannot tell
    /// whom it carries. Where `named` is outside the recursion list of the listener, the connection
    /// takes a slot among those of strangers here too, and `false` closes it where none is free.
    /// A header that names no client, `None`, such as a health check of the load balancer, keeps
    /// the reserve, or a full share of strangers would close every check and the load balancer
    /// would take this server out of its pool. A listener that keeps no reserve passes every
    /// client.
    pub(crate) fn charge(
        &mut self,
        client: pipeline::rate::Permit,
        named: Option<std::net::IpAddr>,
    ) -> bool {
        self._client = client;
        let Some(named) = named else {
            return true;
        };
        let Some(relaying) = self.relaying.take() else {
            return true;
        };
        if relaying.service.takes_reserve(named, relaying.transport) {
            return true;
        }
        match relaying.strangers.try_acquire_owned() {
            Ok(slot) => {
                self._stranger = Some(slot);
                true
            }
            Err(_) => {
                counter!(telemetry::TCP_REFUSED).increment(1);
                debug!(%named, "refused a relayed connection: strangers hold their part of the connection limit");
                false
            }
        }
    }
}

#[cfg(test)]
impl Admission {
    /// The admission of a connection of a load balancer that sits in the reserve of a listener of
    /// `transport`, as the accept loop makes it, with the slots of strangers `strangers`. For a test
    /// of a reader of the PROXY header outside this module.
    pub(crate) fn relayed(
        slot: OwnedSemaphorePermit,
        strangers: Arc<Semaphore>,
        service: DnsService,
        transport: Transport,
    ) -> Self {
        let mut admission = Self::new(
            pipeline::rate::Permit::uncounted_connection(),
            slot,
            transport.label(),
        );
        admission.relaying = Some(Relaying {
            strangers,
            service,
            transport,
        });
        admission
    }

    /// Whether the connection holds a slot among those of strangers, for a test.
    pub(crate) fn holds_a_strangers_slot(&self) -> bool {
        self._stranger.is_some()
    }
}

/// What the PROXY header of one connection said, which each of its queries carries.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Relayed {
    /// The transport read a PROXY header from the peer.
    pub(crate) proxy_header: bool,
    /// The client the header named, with its port, or `None` without a header and for
    /// `Header::Local`.
    pub(crate) client_address: Option<std::net::SocketAddr>,
}

/// How long a load balancer has to send its PROXY header: the 10 seconds of the TLS handshake, which
/// the header shares on a TLS listener. One that sends
/// nothing holds a slot for that long at most, the same as a client that sends nothing.
pub(crate) const PROXY_HEADER_TIMEOUT: Duration = Duration::from_secs(10);

/// Read the PROXY header at the start of `stream` before `deadline`, octet run by octet run as
/// the reader asks, so the first octet after it stays in the stream. Counts what it read, and
/// says why it refused under the `reason` label.
pub(crate) async fn read_proxy_header<S: AsyncRead + Unpin>(
    stream: &mut S,
    deadline: tokio::time::Instant,
    client: PeerAddress,
) -> Option<crate::proxy::Header> {
    let mut input = Vec::new();
    let read = tokio::time::timeout_at(deadline, async {
        loop {
            match crate::proxy::read(&input, crate::proxy::Carrier::Stream) {
                Ok(crate::proxy::Read::Incomplete { more }) => {
                    let start = input.len();
                    input.resize(start + more, 0);
                    if stream.read_exact(&mut input[start..]).await.is_err() {
                        // The peer closed with no header, or in the middle of one.
                        return Err(match start {
                            0 => "missing",
                            _ => "malformed",
                        });
                    }
                }
                Ok(crate::proxy::Read::Complete { header, .. }) => return Ok(header),
                Err(refusal) => return Err(refusal.label()),
            }
        }
    })
    .await;
    let reason = match read {
        Ok(Ok(header)) => {
            let version = match (header, input.first()) {
                (crate::proxy::Header::Local, _) => "local",
                (_, Some(b'P')) => "1",
                _ => "2",
            };
            counter!(telemetry::PROXY_HEADERS, "version" => version).increment(1);
            return Some(header);
        }
        Ok(Err(reason)) => reason,
        Err(_) => "timeout",
    };
    debug!(%client, reason, "closed a connection: its PROXY header was refused");
    counter!(telemetry::PROXY_HEADER_FAILURES, "reason" => reason).increment(1);
    None
}

/// Whether a connection from a source outside `proxy_protocol_from` starts as plain DNS rather than
/// with a PROXY header, read with `peek` so the octets stay in the socket for the DNS reader. A
/// header is counted under `untrusted`.
///
/// No DNS message starts with those octets, so the check stops only a load balancer that is
/// missing from the list, which would otherwise get a FORMERR, and the count tells the operator
/// why its clients get nothing. A first octet that starts neither form answers at once. A client
/// that sends nothing for `idle`, the idle wait of the connection, is closed here, as the
/// connection loop would close it, so the wait is not paid twice.
async fn starts_as_dns(
    stream: &tokio::net::TcpStream,
    client: PeerAddress,
    idle: Duration,
) -> bool {
    let deadline = tokio::time::Instant::now() + idle;
    let mut seen = [0u8; 12];
    loop {
        // The clock first: `peek` stays ready while octets wait, so a timeout around it alone
        // would never fire for a client that sends one octet and stops. Found by review.
        if tokio::time::Instant::now() >= deadline {
            Timeout::Idle.count(Transport::Tcp);
            return false;
        }
        let read = match tokio::time::timeout_at(deadline, stream.peek(&mut seen)).await {
            Ok(Ok(read)) if read > 0 => read,
            // The connection stayed silent until the idle timeout, which the loop would have
            // counted had the wait been its own.
            Err(_) => {
                Timeout::Idle.count(Transport::Tcp);
                return false;
            }
            // A connection that closed or failed has nothing to serve.
            Ok(_) => return false,
        };
        match crate::proxy::start(&seen[..read]) {
            crate::proxy::Start::Header => {
                debug!(%client, "closed a connection: a PROXY header from a source outside the list");
                counter!(telemetry::PROXY_HEADER_FAILURES, "reason" => "untrusted").increment(1);
                return false;
            }
            // The two octets of the length prefix are in, so the connection loop reads them at
            // once, and the wait for them stays inside this one idle timeout. Found by review.
            crate::proxy::Start::NotAHeader if read >= 2 => return true,
            // `peek` answers at once while octets wait, so the next look waits a moment for more.
            crate::proxy::Start::NotAHeader | crate::proxy::Start::Unclear => {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        }
    }
}

/// Read the PROXY header of a connection from a listed source, and charge the connection to the
/// client it names. `None` where the header was refused or that client is at its connection cap,
/// and the connection then closes before any DNS octet is read. A header that names no client,
/// such as a health check, charges nobody: the load balancer carries the connections of many
/// clients, so its own address is never charged.
pub(crate) async fn relay<S: AsyncRead + Unpin>(
    stream: &mut S,
    admission: &mut Admission,
    service: &DnsService,
    client: PeerAddress,
    deadline: tokio::time::Instant,
) -> Option<Relayed> {
    match read_proxy_header(stream, deadline, client).await? {
        // A header that names no client charges nobody, but it still comes from a relay the
        // running policy must list, or the connection goes on to a handshake for nothing. Found
        // by review.
        crate::proxy::Header::Local => {
            service
                .expects_proxy_header(client.ip())
                .then_some(Relayed {
                    proxy_header: true,
                    client_address: None,
                })
        }
        crate::proxy::Header::Proxied { source, .. } => {
            // The list and the charge from one policy, so a revision during the header read
            // never lets a relay this server no longer trusts spend the budget of the client it
            // names. Found by review.
            let Some(permit) = service.admit_relayed_connection(client.ip(), source.ip()) else {
                debug!(%client, %source, "refused a relayed connection: its source left the list, or its client is at its limit");
                return None;
            };
            if !admission.charge(permit, Some(source.ip())) {
                return None;
            }
            Some(Relayed {
                proxy_header: true,
                client_address: Some(source),
            })
        }
    }
}

/// Run the TCP listener until the task is cancelled.
pub async fn serve(
    address: SocketAddr,
    service: DnsService,
    max_udp_payload: u16,
) -> io::Result<()> {
    let waits = Arc::new(arc_swap::ArcSwap::from_pointee(Waits::DEFAULT));
    serve_bound(bind(address)?, service, max_udp_payload, waits).await
}

/// A listener bound to one address, not yet accepting.
///
/// The pair of this and [`serve_bound`] is what lets a configuration change bind
/// before it publishes anything.
#[derive(Debug)]
pub struct Bound {
    address: SocketAddr,
    listener: std::net::TcpListener,
    /// The handle on the listening socket, which the accept loop holds while it serves.
    handle: crate::handle::Tcp,
}

impl Bound {
    /// The address the listener is actually on.
    pub fn address(&self) -> SocketAddr {
        self.address
    }

    /// The handle on the listening socket, which sets its backlog again.
    pub fn handle(&self) -> &crate::handle::Tcp {
        &self.handle
    }

    /// A listener of a test socket of both families, which the server never binds, so that a
    /// test meets a peer in the IPv4-mapped form.
    #[cfg(test)]
    #[allow(clippy::expect_used)]
    pub(crate) fn dual_stack() -> Self {
        let listener =
            std::net::TcpListener::from(crate::testing::dual_stack(socket2::Type::STREAM));
        listener.set_nonblocking(true).expect("a test socket");
        socket2::SockRef::from(&listener)
            .listen(8)
            .expect("a test socket");
        let handle =
            crate::handle::Tcp::of(&socket2::SockRef::from(&listener), 8).expect("a test socket");
        Self {
            address: listener.local_addr().expect("a test socket"),
            listener,
            handle,
        }
    }
}

/// Bind the listener, and accept nothing yet.
///
/// Synchronous, and it holds the standard library's listener for that reason:
/// the caller is the configuration write path, which holds a lock rather than an
/// async runtime. [`serve_bound`] hands it to tokio.
///
/// No wildcard refusal here, unlike the UDP side. A TCP answer leaves the
/// connection it arrived on, and that connection carries the local address the
/// client reached, so the wrong-source problem the UDP guard exists for cannot
/// happen. The configuration refuses a wildcard for the UDP half, and one
/// address serves both, so no operator reaches this path with one. Review asked
/// for the guard here as well; this is why it is not.
pub fn bind(address: SocketAddr) -> io::Result<Bound> {
    bind_with(&address.into(), BACKLOG)
}

/// The backlog of a TCP listener where the configuration names none, the `tcp_backlog` of
/// `node.toml` by default.
pub const BACKLOG: u32 = 128;

/// [`bind`] for `entry`, bound to its device where it names one, with `backlog` connections that
/// wait for the accept. The kernel cuts the backlog at `net.core.somaxconn` with no word.
pub fn bind_with(entry: &tadoru_core::ListenEntry, backlog: u32) -> io::Result<Bound> {
    // What `std::net::TcpListener::bind` does on Unix, with the IPv6 only option and the device
    // before the bind.
    let socket = crate::listening_socket(entry, socket2::Type::STREAM, socket2::Protocol::TCP)?;
    socket.set_reuse_address(true)?;
    crate::device::bind(&socket, entry)?;
    socket.listen(i32::try_from(backlog).unwrap_or(i32::MAX))?;
    let handle = crate::handle::Tcp::of(&socket, backlog)?;
    let listener = std::net::TcpListener::from(socket);
    // Tokio requires this of a listener it adopts, and a blocking accept inside
    // the runtime would stop the worker thread it ran on.
    listener.set_nonblocking(true)?;
    // Read back rather than kept from the request, so a configured port of zero
    // reports the port the operating system chose.
    let address = listener.local_addr()?;
    Ok(Bound {
        address,
        listener,
        handle,
    })
}

/// Accept on a listener that is already bound. Each connection reads `waits` once, at its accept.
pub async fn serve_bound(
    bound: Bound,
    service: DnsService,
    max_udp_payload: u16,
    waits: LiveWaits,
) -> io::Result<()> {
    let admitting = service.clone();
    accept_loop(
        bound,
        Transport::Tcp,
        admitting,
        |_| false,
        true,
        move |mut stream, mut admission, client, arrived_on, listed| {
            // The service is cheap to clone and its clones share one socket
            // budget, which is what makes a per-connection copy safe.
            let service = service.clone();
            let waits = **waits.load();
            async move {
                let relayed = match listed {
                    false => {
                        if !starts_as_dns(&stream, client, waits.idle).await {
                            return;
                        }
                        Relayed::default()
                    }
                    true => {
                        let deadline = tokio::time::Instant::now() + PROXY_HEADER_TIMEOUT;
                        let Some(relayed) =
                            relay(&mut stream, &mut admission, &service, client, deadline).await
                        else {
                            return;
                        };
                        relayed
                    }
                };
                serve_admitted(
                    stream,
                    admission,
                    (client, arrived_on),
                    service,
                    max_udp_payload,
                    plain(waits),
                    relayed,
                )
                .await;
            }
        },
    )
    .await
}

/// Accept connections until the task is cancelled, and serve each one.
///
/// `transport` is the transport of the listener. Its label names the caller in the error log and
/// in the metric label, and it picks the recursion list whose clients take the reserve of the cap:
/// `allow_recursion` for plain TCP, and `encrypted_allow_recursion` for DoT and DoH. `exempt`
/// names a sender that the per-client connection cap does not count, a trusted reverse proxy, and
/// plain TCP and DoT exempt nobody. `serve` receives the stream and what this loop already took
/// for it: the admission, the client's address, and the local address the client reached.
///
/// Plain TCP serves the stream at once. DNS over TLS runs a handshake on it first, and both
/// transports take the admission before that handshake, so a refused client costs no handshake.
/// The checks before the handshake, their order and the connection budget are therefore one
/// implementation.
pub(crate) async fn accept_loop<F, Fut, E>(
    bound: Bound,
    transport: Transport,
    service: DnsService,
    exempt: E,
    headers: bool,
    serve: F,
) -> io::Result<()>
where
    F: FnMut(tokio::net::TcpStream, Admission, PeerAddress, SocketAddr, bool) -> Fut,
    E: Fn(std::net::IpAddr) -> bool,
    Fut: Future<Output = ()> + Send + 'static,
{
    accept_loop_within(
        bound,
        transport,
        Slots::SERVED,
        service,
        exempt,
        headers,
        serve,
    )
    .await
}

/// [`accept_loop`] with the cap of `slots`, which a test makes small.
pub(crate) async fn accept_loop_within<F, Fut, E>(
    bound: Bound,
    transport: Transport,
    slots: Slots,
    service: DnsService,
    exempt: E,
    headers: bool,
    serve: F,
) -> io::Result<()>
where
    F: FnMut(tokio::net::TcpStream, Admission, PeerAddress, SocketAddr, bool) -> Fut,
    E: Fn(std::net::IpAddr) -> bool,
    Fut: Future<Output = ()> + Send + 'static,
{
    let label = transport.label();
    accept_shared(
        bound,
        label,
        slots,
        move |client| {
            // The client's own cap, before the listener's: a client over its connection limit is
            // closed before anything is read. Before, so an accept the full listener refuses still
            // counts against the client's minute. Found by review. The permit is held for the
            // life of the connection.
            // A sender `exempt` names, a trusted reverse proxy, carries the connections of many
            // clients, so it is held to the listener's cap alone.
            //
            // A source in `proxy_protocol_from` is a load balancer, on a listener that reads the
            // PROXY header. Its own address is never charged, because it carries the connections
            // of many clients: the listener's cap comes first, and the connection task charges the
            // client the header names.
            let listed = headers && service.expects_proxy_header(client.ip());
            let exempted = !listed && exempt(client.ip());
            let permit = match listed || exempted {
                true => Some(pipeline::rate::Permit::uncounted_connection()),
                false => service.admit_connection(client.ip()),
            };
            let Some(permit) = permit else {
                debug!(%client, transport = label, "refused a connection: the client is at its limit");
                return None;
            };
            // The reserve of the cap, read once at the accept, as the permit is: the clients of the
            // recursion list are the ones this listener serves. A load balancer holds it until its
            // header names a client, which `Admission::charge` reads. A trusted proxy carries the
            // connections of many clients on each of its own, and no header names one, so it keeps
            // it, and the reserve keeps no place for the clients behind it.
            let share = if listed {
                Share::Relayed {
                    service: service.clone(),
                    transport,
                }
            } else if exempted || service.takes_reserve(client.ip(), transport) {
                Share::Whole
            } else {
                Share::Strangers
            };
            Some((
                Admitted {
                    permit,
                    exempt: exempted,
                    with: listed,
                },
                share,
            ))
        },
        serve,
    )
    .await
}

/// What [`accept_with`] takes for one connection before the listener's cap: the client's place,
/// whether no client cap counts it, and what the listener decided about it at the accept.
pub(crate) struct Admitted<T> {
    /// The client's place, or an uncounted one.
    pub(crate) permit: pipeline::rate::Permit,
    /// The connection was admitted for a trusted reverse proxy ([`Admission::exempt`]).
    pub(crate) exempt: bool,
    /// What the listener decided at the accept, which `serve` receives with the stream.
    pub(crate) with: T,
}

/// Accept connections until the task is cancelled, and serve each one, with `admit` deciding at
/// each accept, before the listener's cap.
///
/// `admit` runs in the accept loop itself, once for each connection, before its task starts, so
/// what it reads is what the connection keeps. `None`
/// closes the connection with nothing read. [`accept_loop`] is the `admit` of the DNS listeners.
///
/// Every connection may take any slot of the cap here: a plain HTTP address closes a stranger at
/// once, or holds it among the few places of the responder, so it keeps no reserve.
pub(crate) async fn accept_with<A, T, F, Fut>(
    bound: Bound,
    transport: &'static str,
    mut admit: A,
    serve: F,
) -> io::Result<()>
where
    A: FnMut(PeerAddress) -> Option<Admitted<T>>,
    F: FnMut(tokio::net::TcpStream, Admission, PeerAddress, SocketAddr, T) -> Fut,
    Fut: Future<Output = ()> + Send + 'static,
{
    accept_shared(
        bound,
        transport,
        Slots::SERVED,
        move |client| admit(client).map(|admitted| (admitted, Share::Whole)),
        serve,
    )
    .await
}

/// [`accept_with`], with the cap of `slots`, and with `admit` saying which share of the cap each
/// connection may take. A stranger takes a slot among those of strangers and a slot of the cap,
/// and the others a slot of the cap alone, so strangers hold `slots.strangers` at most, and the
/// rest stays free for the others.
async fn accept_shared<A, T, F, Fut>(
    bound: Bound,
    transport: &'static str,
    slots: Slots,
    mut admit: A,
    mut serve: F,
) -> io::Result<()>
where
    A: FnMut(PeerAddress) -> Option<(Admitted<T>, Share)>,
    F: FnMut(tokio::net::TcpStream, Admission, PeerAddress, SocketAddr, T) -> Fut,
    Fut: Future<Output = ()> + Send + 'static,
{
    // The handle lives as long as the loop, so the socket closes when the loop ends, and the weak
    // handle of the running listener has nothing to upgrade after it.
    let Bound {
        address,
        listener,
        handle: _handle,
    } = bound;
    let listener = TcpListener::from_std(listener)?;
    let connections = Arc::new(Semaphore::new(slots.all));
    let strangers = Arc::new(Semaphore::new(slots.strangers));
    let mut failures = crate::Failures::default();
    // The connections belong to this listener. A `JoinSet` aborts what it holds
    // when it is dropped, so a listener a reload retires takes its connections
    // with it. Detached tasks outlived it and kept their descriptors, so several
    // reloads inside the idle timeout held several times the budget. Review found
    // it, and the UDP worker already had this shape for the same reason.
    let mut serving = tokio::task::JoinSet::new();
    debug!(%address, transport, "listener started");

    loop {
        let (stream, client) = match listener.accept().await {
            Ok(accepted) => {
                failures.cleared();
                accepted
            }
            // The listener stays open, whatever the error was. A client that sent
            // a reset between the handshake and this call fails one accept, and a
            // machine out of descriptors fails every accept until something
            // closes. Neither is this listener being finished, and returning here
            // ends the whole process (`main.rs`), so review found a client-side
            // reset that stopped the server.
            Err(error) => {
                failures.absorb(transport, &error).await;
                continue;
            }
        };

        // A peer in the mapped form is a forged IPv6 source, which this IPv6 only socket cannot
        // have from a real IPv4 client. It is closed before the caps count it.
        let Some(client) = crate::peer_of(client, transport) else {
            continue;
        };

        // The connection's own local address, not the listener's. They differ for
        // a listener bound to a wildcard address: the listener has no address to
        // name and the accepted connection has the one the client reached. A
        // client policy about a listening address needs the second one.
        // The listener's address is the fallback,
        // because a socket this server is already reading from has one.
        let arrived_on = stream.local_addr().unwrap_or(address);

        let Some((
            Admitted {
                permit: admitted,
                exempt: exempted,
                with,
            },
            share,
        )) = admit(client)
        else {
            continue;
        };

        // Over budget, the connection is closed at once. Dropping the permit
        // guard here is cheaper than leaving the peer waiting in the backlog,
        // and it is visible rather than silent. Both takes are tries in this one loop, so no
        // wait holds either, and a refusal of the second gives the first back as it drops.
        let (stranger, relaying) = match share {
            Share::Whole => (None, None),
            Share::Relayed { service, transport } => (
                None,
                Some(Relaying {
                    strangers: Arc::clone(&strangers),
                    service,
                    transport,
                }),
            ),
            Share::Strangers => match Arc::clone(&strangers).try_acquire_owned() {
                Ok(slot) => (Some(slot), None),
                Err(_) => {
                    counter!(telemetry::TCP_REFUSED).increment(1);
                    debug!(%client, transport, "refused a connection: strangers hold their part of the connection limit");
                    continue;
                }
            },
        };
        let Ok(permit) = Arc::clone(&connections).try_acquire_owned() else {
            counter!(telemetry::TCP_REFUSED).increment(1);
            debug!(%client, transport, "refused a connection: at the connection limit");
            continue;
        };

        // The gauge and the permits are held by one value and released when it
        // drops. A cancelled connection runs no more code, so a release written
        // after the await would not happen at all.
        let mut admission = Admission::new(admitted, permit, transport);
        admission._stranger = stranger;
        admission.relaying = relaying;
        if exempted {
            admission.exempt();
        }
        // Finished connections are reaped here rather than awaited. Without this
        // the set grows for the life of the listener, which is the leak a
        // `JoinSet` introduces if nothing ever takes from it.
        while serving.try_join_next().is_some() {}
        serving.spawn(serve(stream, admission, client, arrived_on, with));
    }
}

/// One connection's place in the gauge and in the connection budget.
///
/// Both come back on drop. That is the whole reason this type exists: a listener
/// a reload retires cancels its connections, a cancelled task runs no more code,
/// and a decrement written after the await would be skipped. The gauge then
/// climbed for the life of the process.
struct Counted {
    /// Dropped with this value, which is what gives the slot back.
    _permit: OwnedSemaphorePermit,
    /// The `transport` label of the gauge, `tcp` or `tls`. The name of the gauge stays
    /// `dns_tcp_connections_open` for both, because a dashboard reads it, and a DoT connection is
    /// a TCP connection.
    transport: &'static str,
}

impl Counted {
    fn new(permit: OwnedSemaphorePermit, transport: &'static str) -> Self {
        gauge!(telemetry::TCP_CONNECTIONS, "transport" => transport).increment(1.0);
        Self {
            _permit: permit,
            transport,
        }
    }
}

impl Drop for Counted {
    fn drop(&mut self) {
        gauge!(telemetry::TCP_CONNECTIONS, "transport" => self.transport).decrement(1.0);
    }
}

/// Serve a connection that holds its admission already, and close it as its profile says.
///
/// The admission lives until the close is over, so the connection keeps its slot while it closes.
pub(crate) async fn serve_admitted<S, C, F>(
    stream: S,
    admission: Admission,
    (client, arrived_on): (PeerAddress, SocketAddr),
    service: DnsService,
    max_udp_payload: u16,
    profile: Profile<C>,
    relayed: Relayed,
) where
    S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    C: FnOnce(S) -> F + Send,
    F: Future<Output = ()> + Send,
{
    let _admission = admission;
    serve_connection(
        stream,
        client,
        arrived_on,
        service,
        max_udp_payload,
        profile,
        relayed,
    )
    .await;
}

/// What the task of one query of a stream holds.
struct QueryTask {
    service: DnsService,
    closing: Arc<tokio::sync::Notify>,
    gate: Arc<pipeline::ConnectionGate>,
    streams: Arc<transfer::Streams>,
    relayed: Relayed,
    client: PeerAddress,
    arrived_on: SocketAddr,
    transport: Transport,
    max_udp_payload: u16,
    transfers: Transfers,
    /// The facts of the TLS session of the connection, which the context of the query takes.
    session: Option<Arc<pipeline::Session>>,
    query: Vec<u8>,
    /// The slot that the reader reserved for the answer, before it read the body.
    slot: mpsc::OwnedPermit<Outgoing>,
}

/// Answer one query of a stream, or stream the zone transfer it asks. This is the future that each
/// query of a connection spawns, so its size is the room that each query in flight reserves, and a
/// test holds it to a budget.
async fn answer_query(task: QueryTask) {
    let QueryTask {
        service,
        closing,
        gate,
        streams,
        relayed,
        client,
        arrived_on,
        transport,
        max_udp_payload,
        transfers,
        session,
        query,
        slot,
    } = task;
    let mut context = QueryContext::new(
        client,
        arrived_on,
        transport,
        max_udp_payload,
        pipeline::Relays::Ip {
            proxy_header: relayed.proxy_header,
            http: None,
        },
    )
    .with_gate(gate);
    if let Some(session) = session {
        context = context.with_session(session);
    }
    // The reader refused a source that no client rule can name, so this holds. A dropped
    // slot is silence.
    if let Some(source) = relayed.client_address {
        let Some(claimed) = context.with_client_address(source.ip()) else {
            return;
        };
        context = claimed.with_client_port(source.port());
    }

    let mut answer = Vec::with_capacity(512);
    let span = trace_span!("query", %client, transport = transport.label());
    let outcome = match transfers {
        Transfers::Streamed => {
            service
                .handle_stream(&query, context, &mut answer)
                .instrument(span)
                .await
        }
        Transfers::Refused => Streamed::Once(
            service
                .handle(&query, context, &mut answer)
                .instrument(span)
                .await,
        ),
    };
    let outcome = match outcome {
        Streamed::Once(outcome) => outcome,
        // A zone transfer streams in this task, its first message in the slot of its
        // query.
        Streamed::Transfer(started) => {
            transfer::stream(started, slot, streams).await;
            return;
        }
    };
    match outcome {
        Response::Answered => {
            slot.send(Outgoing::answer(answer, false));
        }
        // The refusal goes out as the last answer, and the reader stops. The writer sends
        // what was queued before it and closes the socket.
        Response::AnsweredThenClose => {
            streams.end_as(CutReason::Drain);
            slot.send(Outgoing::answer(answer, true));
            closing.notify_one();
        }
        // A dropped slot frees the capacity without sending anything, which is what
        // silence means here.
        Response::Drop => {}
        // A claim the running policy no longer trusts, or a gate that drains: no answer,
        // and the reader stops.
        Response::Close => {
            streams.end_as(CutReason::Drain);
            closing.notify_one();
        }
    }
}

/// Serve one connection.
///
/// The reader and the writer are separate tasks joined by a channel. That is
/// what lets answers leave out of order: whichever query finishes first sends
/// first. One writer owns the socket, so no two answers interleave their bytes.
///
/// The writer hands the length prefix and the body to the stream as one buffer.
/// Over TLS, two writes can put the prefix in a TLS record of its own, which shows
/// an observer where each answer starts. RFC 7858 section 3.3 and RFC 7766
/// section 8 ask for one write. A stream that takes part of the buffer gets the
/// rest in a second call, which is what `write_all` does with any buffer.
///
/// The stream is generic, so DNS over TLS passes its stream to the same code.
async fn serve_connection<S, C, F>(
    stream: S,
    client: PeerAddress,
    arrived_on: SocketAddr,
    service: DnsService,
    max_udp_payload: u16,
    profile: Profile<C>,
    relayed: Relayed,
) where
    S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    C: FnOnce(S) -> F + Send,
    F: Future<Output = ()> + Send,
{
    let Profile {
        transport,
        waits,
        close,
        transfers,
        session,
    } = profile;
    let idle_timeout = waits.idle;
    let (mut reader, writer) = tokio::io::split(stream);
    // Each answer says whether it is the last this connection sends. A refusal for a client over
    // its rate limit is, and the writer closes after it, so an answer that finished later is not
    // sent after the refusal. Found by review.
    let (responses, pending) = mpsc::channel::<Outgoing>(MAX_IN_FLIGHT);

    // Every query for this connection runs inside this set. Dropping the set
    // cancels them, so work cannot outlive the connection that asked for it and
    // escape the connection limit.
    let mut queries = tokio::task::JoinSet::new();

    // Told by a query whose answer ends the connection, which is a client over its rate limit,
    // and by the writer when its timeout fires. The read below waits on it beside the socket, so
    // the loop stops reading at once.
    let closing = std::sync::Arc::new(tokio::sync::Notify::new());
    // Set by the first timeout this connection counts, whichever half it fires in.
    let counted = std::sync::Arc::new(AtomicBool::new(false));

    // The one point of admission for the queries of this connection. `handle` admits each query
    // through it, and closes it on a claim the policy no longer trusts or on an answer that ends
    // the connection.
    // Once it is closed, by `handle` or by the check before a read, the loop drains rather than
    // cancels: the queries the gate admitted finish, inside a hard bound. The gate decides, rather
    // than a flag of the query that closed it, so the reader cannot leave on the closed gate before
    // that query sets the flag. Found by review.
    let gate = std::sync::Arc::new(pipeline::ConnectionGate::default());
    // What the zone transfers of this connection share with this loop.
    let streams = std::sync::Arc::new(transfer::Streams::new(
        std::sync::Arc::clone(&gate),
        std::sync::Arc::clone(&closing),
        waits.write,
    ));

    // The writer gives its half back when it ends in order, which is what the close needs. A
    // writer that failed gives nothing back, and the connection is dropped.
    //
    // The writer lives in a set of its own, so a cancelled connection aborts it. A detached task
    // kept the socket for up to the write timeout after the admission gave its permits back.
    // Found by review.
    let mut write_side = tokio::task::JoinSet::new();
    write_side.spawn(write_answers(
        pending,
        writer,
        (client, transport, waits.write),
        std::sync::Arc::clone(&streams),
        std::sync::Arc::clone(&counted),
    ));

    // The trust in the relay while a zone transfer streams, checked apart from the reader, so it
    // holds whatever the reader waits on. The set aborts it with the connection.
    let mut watching = tokio::task::JoinSet::new();
    watching.spawn(watch_trust(
        service.clone(),
        client,
        relayed,
        std::sync::Arc::clone(&streams),
    ));

    // The count of the zone transfers in flight, which turns the idle timer off. The timer is a
    // sleep of its own beside the read, so the read of a length outlives every wake of the loop.
    let mut streaming = streams.count();
    let idle = tokio::time::sleep(idle_timeout);
    tokio::pin!(idle);
    // Set where the peer closed its half of the stream between two messages.
    let mut half_closed = false;
    loop {
        // The check before each read, from the policy that runs now. It saves the read of a query
        // that `handle` would refuse, and it guarantees nothing: `handle` decides. A peer the list
        // names must have sent a PROXY header, and a peer outside it must not have, so the rest of
        // the stream is never read as plain DNS from a relay this server no longer trusts. The
        // first pass runs after the header read and before the first query.
        if gate.is_draining() {
            break;
        }
        if service.expects_proxy_header(client.ip()) != relayed.proxy_header {
            streams.end_as(CutReason::Drain);
            gate.close();
            break;
        }

        // A connection with nothing to say is closed rather than held open, unless a zone
        // transfer streams on it. The read is one future
        // across every wake, so an octet of a length that arrived before a wake is never lost.
        idle.as_mut()
            .reset(tokio::time::Instant::now() + idle_timeout);
        let length = {
            let read = read_length(&mut reader);
            tokio::pin!(read);
            loop {
                let quiet = *streaming.borrow_and_update() == 0;
                tokio::select! {
                    read = &mut read => {
                        if read.is_err() {
                            streams.end_as(CutReason::PeerClosed);
                        }
                        break read;
                    }
                    () = &mut idle, if quiet => {
                        Timeout::Idle.count_first(transport, &counted);
                        break Err(io::ErrorKind::TimedOut.into());
                    }
                    changed = streaming.changed() => {
                        if changed.is_err() {
                            break Err(io::ErrorKind::BrokenPipe.into());
                        }
                        // The last transfer ended: the connection is quiet from now.
                        if *streaming.borrow() == 0 {
                            idle.as_mut()
                                .reset(tokio::time::Instant::now() + idle_timeout);
                        }
                    }
                    () = closing.notified() => break Err(io::ErrorKind::Interrupted.into()),
                }
            }
        };
        let length = match length {
            Ok(Some(length)) => length,
            // A clean end of file between two messages is a half-close: the peer still reads.
            Ok(None) => {
                half_closed = true;
                break;
            }
            // A reset, an error, an end of file inside a length, an idle connection, or the close
            // of the connection. None is an error worth reporting in the log.
            Err(_) => break,
        };

        // The slot is reserved before the body is read, so the peer cannot make
        // this connection hold a 64 KiB buffer for every query it has in flight.
        // When the peer has MAX_IN_FLIGHT queries outstanding, this waits, the
        // socket is not read, and the peer's own send buffer fills. That is the
        // backpressure.
        // The wait for a slot ends at a close too, so a connection that the trust watcher closes
        // drains at once.
        let slot = tokio::select! {
            slot = responses.clone().reserve_owned() => slot,
            () = closing.notified() => break,
        };
        let Ok(slot) = slot else {
            break;
        };

        // The body is read beside the close signal as well, so a peer that sends half a message
        // after its refusal does not hold the connection for the read timeout. Found by review.
        let mut query = vec![0u8; usize::from(length)];
        tokio::select! {
            read = tokio::time::timeout(waits.read, reader.read_exact(&mut query)) => match read {
                Ok(Ok(_)) => {}
                Ok(Err(_)) => {
                    streams.end_as(CutReason::PeerClosed);
                    break;
                }
                Err(_) => {
                    Timeout::Read.count_first(transport, &counted);
                    break;
                }
            },
            () = closing.notified() => break,
        }

        let service = service.clone();
        let closing = std::sync::Arc::clone(&closing);
        let gate = std::sync::Arc::clone(&gate);
        let streams = std::sync::Arc::clone(&streams);
        queries.spawn(answer_query(QueryTask {
            service,
            closing,
            gate,
            streams,
            relayed,
            client,
            arrived_on,
            transport,
            max_udp_payload,
            transfers,
            session: session.clone(),
            query,
            slot,
        }));

        // Reap finished queries so the set does not grow for a long-lived
        // connection.
        while queries.try_join_next().is_some() {}
    }

    // A half-closed connection reads no query again, and drains every answer it admitted, each
    // query and each zone transfer within its own deadline. The gate stays
    // open: a query read just before the end of file may not have reached its admission yet. A
    // failed write, or an answer that ends the connection, still wakes this wait.
    let half_closed = match half_closed {
        true => Some(drain_half_closed(&mut queries, &closing, &streams, waits.write).await),
        false => None,
    };

    // A connection whose gate closed drains. Each query the gate admitted ends at the deadline
    // that `admit` gave it, and its answer then goes out under the write wait. So the drain ends
    // at the hard bound: the write wait after the later of now and the latest admitted deadline.
    // No query enters after the close, so nothing moves the bound. At the bound the connection is
    // dropped, and its permit returns.
    //
    // An answer that ends the connection for a rate limit closes the gate too. It is the last
    // answer: the writer ends after it, and the drain ends with the writer, so the queries behind
    // it are cancelled as before, and the refusal itself is never cut. Found by review.
    if gate.is_draining() {
        // Every zone transfer of the connection ends now, with its terminator where a slot frees.
        streams.end_as(CutReason::Drain);
        streams.drain();
        let bound = drain_bound(
            gate.close(),
            tokio::time::Instant::now(),
            half_closed,
            waits.write,
        );
        let mut ended = None;
        let _ = tokio::time::timeout_at(bound, async {
            loop {
                tokio::select! {
                    joined = queries.join_next() => if joined.is_none() {
                        break;
                    },
                    writer = write_side.join_next() => {
                        ended = Some(writer);
                        break;
                    }
                }
            }
        })
        .await;
        queries.shutdown().await;
        drop(responses);
        let ended = match ended {
            Some(writer) => writer,
            None => tokio::time::timeout_at(bound, write_side.join_next())
                .await
                .ok()
                .flatten(),
        };
        if let Some(Ok(Some(writer))) = ended {
            let _ = tokio::time::timeout_at(bound, close(reader.unsplit(writer))).await;
        }
        return;
    }

    // Cancel anything still running, then let the writer drain what was already
    // answered, and close the connection as the transport closes one.
    queries.shutdown().await;
    drop(responses);
    // A half-closed connection keeps its absolute bound through the writer and the close, so
    // each message the writer still holds gets no write timeout of its own past it.
    //
    // Any other end, such as a read timeout, an idle timeout or a failed read, gives the writer
    // and the close one write wait from now, in all. Each answer of the queue had a write wait of
    // its own before, so a client that queued large answers, stopped its next message part way
    // and read just fast enough held the connection, its permits and the answers for one write
    // wait per answer. The bound keeps the answers that can leave in that time,
    // which a cancel of the queue would drop for a client that reads in time. At the bound the
    // set drops the writer and the connection.
    let Some(bound) = half_closed else {
        let bound = tokio::time::Instant::now() + waits.write;
        if let Ok(Some(Ok(Some(writer)))) =
            tokio::time::timeout_at(bound, write_side.join_next()).await
        {
            let _ = tokio::time::timeout_at(bound, close(reader.unsplit(writer))).await;
        }
        return;
    };
    if let Ok(Some(Ok(Some(writer)))) = tokio::time::timeout_at(bound, write_side.join_next()).await
    {
        let _ = tokio::time::timeout_at(bound, close(reader.unsplit(writer))).await;
    }
}

/// The hard bound of the drain of a gate: `write`, the write wait of the connection, after the
/// later of `now` and `latest`, the latest deadline that the gate admitted. A connection that was
/// half-closed before keeps its own bound where that comes first, so a drain never extends it.
fn drain_bound(
    latest: Option<tokio::time::Instant>,
    now: tokio::time::Instant,
    half_closed: Option<tokio::time::Instant>,
    write: Duration,
) -> tokio::time::Instant {
    let bound = latest.map_or(now, |latest| latest.max(now)) + write;
    half_closed.map_or(bound, |half_closed| bound.min(half_closed))
}

/// Wait, after a half-close, until every query and zone transfer that the connection admitted
/// ended, or until a failed write or an answer that ends the connection wakes `closing`.
///
/// Each query and each transfer ends at its own deadline, so the wait ends by itself. It still
/// has a hard bound, so a task that never ends cannot hold the connection: [`HALF_CLOSED`] after
/// the end of file, or the latest deadline of a transfer if that is later, and then `write`, the
/// write wait of the connection, for the last write. At the bound the loop cancels what is left.
/// Gives the bound, which also holds the writer that sends what is left, and the close.
async fn drain_half_closed(
    queries: &mut tokio::task::JoinSet<()>,
    closing: &tokio::sync::Notify,
    streams: &transfer::Streams,
    write: Duration,
) -> tokio::time::Instant {
    let ended = tokio::time::Instant::now();
    // A transfer that starts after the end of file moves the bound, and its start wakes the wait.
    let mut streaming = streams.count();
    loop {
        let bound = streams.latest().map_or(ended + HALF_CLOSED, |latest| {
            latest.max(ended + HALF_CLOSED)
        }) + write;
        tokio::select! {
            joined = queries.join_next() => if joined.is_none() {
                return bound;
            },
            () = closing.notified() => return bound,
            changed = streaming.changed() => if changed.is_err() {
                return bound;
            },
            () = tokio::time::sleep_until(bound) => {
                debug!("a half-closed connection reached the bound of its drain");
                return bound;
            }
        }
    }
}

/// Check the trust in the relay of a connection each [`TRUST_CHECK`] while a zone transfer
/// streams on it: the check that the reader runs before each read. Where the running policy no
/// longer trusts the claim the connection was opened under, the connection drains, and every
/// transfer of it ends. No query has to arrive for it.
async fn watch_trust(
    service: DnsService,
    client: PeerAddress,
    relayed: Relayed,
    streams: Arc<transfer::Streams>,
) {
    let mut streaming = streams.count();
    loop {
        if streaming.wait_for(|count| *count > 0).await.is_err() {
            return;
        }
        let mut tick =
            tokio::time::interval_at(tokio::time::Instant::now() + TRUST_CHECK, TRUST_CHECK);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                _ = tick.tick() => {
                    if service.expects_proxy_header(client.ip()) != relayed.proxy_header {
                        streams.close_now();
                        return;
                    }
                }
                quiet = async { streaming.wait_for(|count| *count == 0).await.is_ok() } => {
                    if !quiet {
                        return;
                    }
                    break;
                }
            }
        }
    }
}

/// The length of the next message, or `None` at a clean end of file before its first octet: a
/// half-close. An end of file after the first octet is an error. The future holds an octet that
/// arrived alone, so the connection never drops it part way while it lives.
async fn read_length<R: AsyncRead + Unpin>(reader: &mut R) -> io::Result<Option<u16>> {
    let mut length = [0u8; 2];
    match reader.read(&mut length).await? {
        0 => return Ok(None),
        1 => {
            reader.read_exact(&mut length[1..]).await?;
        }
        _ => {}
    }
    Ok(Some(u16::from_be_bytes(length)))
}

/// The writer of a connection: each answer in the channel goes out whole, in the order it was
/// queued, under one deadline, `write`, the write wait of the connection. Gives its half of the
/// stream back where it ends in order, and `None` where it failed.
///
/// An item of a zone transfer that ended early is skipped. The check runs before the write, so a
/// transfer that ends during a write never cuts it: no item goes out in part.
///
/// A message of a signed transfer is signed after that check and right before its write, so the
/// chain of its MACs holds the messages that went out, in their order, and never one that was
/// skipped. A message that its seal cannot sign ends the connection: none goes out unsigned.
async fn write_answers<W: AsyncWrite + Unpin>(
    mut pending: mpsc::Receiver<Outgoing>,
    mut writer: W,
    (client, transport, write): (PeerAddress, Transport, Duration),
    streams: Arc<transfer::Streams>,
    counted: Arc<AtomicBool>,
) -> Option<W> {
    while let Some(mut item) = pending.recv().await {
        if item.transfer.as_ref().is_some_and(|queued| !queued.take()) {
            continue;
        }
        if let Some(seal) = &item.seal
            && let Err(error) = seal.sign(&mut item.message)
        {
            // The room that every message of a transfer keeps rules this out.
            warn!(%client, %error, "could not sign a message of a zone transfer");
            streams.end_as(CutReason::Drain);
            streams.wake();
            return None;
        }
        let message_len = item.message.len();
        let Some(framed) = frame(std::mem::take(&mut item.message)) else {
            // The pipeline keeps every message inside the wire limit, so
            // this cannot happen. Closing is still safer than sending a
            // length that means something else.
            warn!(%client, len = message_len, "response too long to frame");
            // The reader must not hold the connection until its idle wait: it stops now, as
            // it does for a write that failed.
            streams.end_as(CutReason::Drain);
            streams.wake();
            return None;
        };
        // The whole answer goes out under one deadline, so a peer cannot
        // hold the connection by reading half of it.
        //
        // The flush shares that deadline. A TLS stream takes the whole answer into its own
        // buffer and writes what the socket accepts, so a write that returns can leave
        // ciphertext behind when the socket is full. Nothing drives that buffer out until the
        // next write, so without the flush an answer waits for the next query, or for the
        // close 30 seconds later. Review found it. A plain socket flushes nothing, so the
        // call costs it a return.
        let sent = tokio::time::timeout(write, async {
            writer.write_all(&framed).await?;
            writer.flush().await
        })
        .await;
        match sent {
            Ok(Ok(())) => {
                if let Some(queued) = &mut item.transfer {
                    queued.written();
                }
                if item.last {
                    break;
                }
            }
            // A peer that reset or closed the connection: everything else it asked is
            // cancelled now, rather than at the next read.
            Ok(Err(_)) => {
                streams.end_as(CutReason::PeerClosed);
                streams.wake();
                return None;
            }
            Err(_) => {
                debug!(%client, "closing a connection that stopped reading");
                Timeout::Write.count_first(transport, &counted);
                streams.end_as(CutReason::PeerStoppedReading);
                // The reader may wait in a read with a longer timeout than this one, and the
                // connection is over. The socket closes now, not when that read ends.
                streams.wake();
                return None;
            }
        }
    }
    Some(writer)
}

/// One message with its two-octet length in front (RFC 1035 section 4.2.2), ready for one
/// write. `None` for a message too long for the length field to say, and then nothing is
/// built.
///
/// The prefix goes in front of the message inside its own buffer: one move of the octets, and a
/// second buffer only where the message filled its own. The length is checked before the buffer
/// changes.
pub(crate) fn frame(mut message: Vec<u8>) -> Option<Vec<u8>> {
    let len = u16::try_from(message.len()).ok()?;
    message.splice(0..0, len.to_be_bytes());
    Some(message)
}

/// Serve one plain TCP connection over a stream that did not come through the accept loop.
///
/// `arrived_on` is the address the listener that accepted this connection is
/// bound to. A stream with no socket under it, such as the one the tests use, has
/// no such address, so the caller names the listener it stands for.
///
/// For the tests of this crate and the fuzz target of the length prefix alone. It reads `client` as the accept loop reads a peer of an IPv6
/// only socket, so a client in the mapped form is refused as forged. A stream from a socket of both
/// families, where a real IPv4 client arrives in that form, cannot come here, because no caller
/// outside the crate can call it.
#[cfg(any(test, fuzzing))]
pub(crate) async fn serve_stream<S>(
    stream: S,
    client: SocketAddr,
    arrived_on: SocketAddr,
    service: DnsService,
    max_udp_payload: u16,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Send + 'static,
{
    // The peer is read as the accept loop reads it, before the cap.
    let Some(client) = crate::peer_of(client, "tcp") else {
        return Ok(());
    };
    // A stream that did not come through the accept loop is held to the client's connection cap
    // here instead, so no caller can pass round it. Found by review.
    let Some(_admitted) = service.admit_connection(client.ip()) else {
        debug!(%client, "refused a stream: the client is at its connection limit");
        return Ok(());
    };
    // Pinned here, because the close joins the two halves again and that needs a stream that does
    // not move. The box keeps this function open to a stream that is not `Unpin`.
    serve_connection(
        Box::pin(stream),
        client,
        arrived_on,
        service,
        max_udp_payload,
        plain(Waits::DEFAULT),
        Relayed::default(),
    )
    .await;
    Ok(())
}

/// Read one length-prefixed message from a stream.
///
/// Used by the tests. The connection loop reads the prefix and the body under
/// separate timeouts, so it cannot use this.
pub async fn read_message<S: AsyncRead + Unpin>(stream: &mut S) -> io::Result<Vec<u8>> {
    let mut length = [0u8; 2];
    stream.read_exact(&mut length).await?;
    let mut message = vec![0u8; usize::from(u16::from_be_bytes(length))];
    stream.read_exact(&mut message).await?;
    Ok(message)
}

/// Write one length-prefixed message to a stream, in one write.
///
/// Used by the tests. The writer task frames its own answers, because it holds
/// one half of a split stream.
pub async fn write_message<S: AsyncWrite + Unpin>(
    stream: &mut S,
    message: &[u8],
) -> io::Result<()> {
    let framed = frame(message.to_vec())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "message too long to frame"))?;
    stream.write_all(&framed).await
}

#[cfg(test)]
mod tests;
