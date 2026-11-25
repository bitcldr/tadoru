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
}

impl Outgoing {
    /// An ordinary answer.
    const fn answer(message: Vec<u8>, last: bool) -> Self {
        Self {
            message,
            last,
            transfer: None,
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
/// names, in how long an idle connection stays open, and in how a connection closes.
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
}

/// Whether the queries of a connection reach the stream entry of the pipeline, which can answer
/// with a zone transfer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Transfers {
    /// Every query goes through `DnsService::handle`, which refuses each transfer at its check of
    /// the transport: REFUSED, with Extended DNS Error 18 where the query carries an OPT record.
    /// DNS over TLS takes this.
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
    /// from a load balancer is charged to the client its PROXY header named, once the header is
    /// read.
    pub(crate) fn charge(&mut self, client: pipeline::rate::Permit) {
        self._client = client;
    }
}

/// What the PROXY header of one connection said, which each of its queries carries.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Relayed {
    /// The transport read a PROXY header from the peer.
    pub(crate) proxy_header: bool,
    /// The client the header named, or `None` without a header and for `Header::Local`.
    pub(crate) client_address: Option<std::net::IpAddr>,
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
            admission.charge(permit);
            Some(Relayed {
                proxy_header: true,
                client_address: Some(source.ip()),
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
        "tcp",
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
/// `transport` names the caller in the error log and in the metric label. `exempt` names a sender
/// that the per-client connection cap does not count, a trusted reverse proxy, and plain TCP and
/// DoT exempt nobody. `serve` receives the stream and what this loop already took for it: the
/// admission, the client's address, and the local address the client reached.
///
/// Plain TCP serves the stream at once. DNS over TLS runs a handshake on it first, and both
/// transports take the admission before that handshake, so a refused client costs no handshake.
/// The checks before the handshake, their order and the connection budget are therefore one
/// implementation.
pub(crate) async fn accept_loop<F, Fut, E>(
    bound: Bound,
    transport: &'static str,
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
    accept_with(
        bound,
        transport,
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
                debug!(%client, transport, "refused a connection: the client is at its limit");
                return None;
            };
            Some(Admitted {
                permit,
                exempt: exempted,
                with: listed,
            })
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
pub(crate) async fn accept_with<A, T, F, Fut>(
    bound: Bound,
    transport: &'static str,
    mut admit: A,
    mut serve: F,
) -> io::Result<()>
where
    A: FnMut(PeerAddress) -> Option<Admitted<T>>,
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
    let connections = Arc::new(Semaphore::new(MAX_CONNECTIONS));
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

        let Some(Admitted {
            permit: admitted,
            exempt: exempted,
            with,
        }) = admit(client)
        else {
            continue;
        };

        // Over budget, the connection is closed at once. Dropping the permit
        // guard here is cheaper than leaving the peer waiting in the backlog,
        // and it is visible rather than silent.
        let Ok(permit) = Arc::clone(&connections).try_acquire_owned() else {
            counter!(telemetry::TCP_REFUSED).increment(1);
            debug!(%client, transport, "refused a connection: at the connection limit");
            continue;
        };

        // The gauge and the two permits are held by one value and released when it
        // drops. A cancelled connection runs no more code, so a release written
        // after the await would not happen at all.
        let mut admission = Admission::new(admitted, permit, transport);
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
        query,
        slot,
    } = task;
    let mut context = QueryContext {
        client,
        arrived_on,
        transport,
        max_udp_payload,
        received_at: std::time::Instant::now(),
        client_address: None,
        relays: pipeline::Relays::Ip {
            proxy_header: relayed.proxy_header,
            http: None,
        },
        gate: Some(gate),
    };
    // The reader refused a source that no client rule can name, so this holds. A dropped
    // slot is silence.
    if let Some(address) = relayed.client_address {
        let Some(claimed) = context.with_client_address(address) else {
            return;
        };
        context = claimed;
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
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::testing::zones;
    use dns_proto::{Class, Message, Rcode, RecordType};
    use tokio::io::DuplexStream;

    /// A held address refuses a second bind, which is what a preflight reports
    /// instead of publishing a listener that does not exist.
    #[test]
    fn a_second_bind_of_one_address_fails() {
        let held = bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let error = bind(held.address()).expect_err("the address is held");
        assert_eq!(error.kind(), io::ErrorKind::AddrInUse);
    }

    /// Whether this host lets a backlog of 8 hold the connections of these tests. A cap of
    /// `net.core.somaxconn` under 8 cuts it, and the test then says so and skips.
    #[cfg(target_os = "linux")]
    fn backlog_of_8_fits() -> bool {
        let fits = crate::handle::somaxconn().is_none_or(|cap| cap >= 8);
        if !fits {
            eprintln!("skipped: net.core.somaxconn of this host is under 8");
        }
        fits
    }

    /// Connect `attempts` clients to `bound` one after another, each with its own socket and at
    /// most `wait`, and keep the ones that connected in `held`. Then count what the queue of the
    /// server holds: each connection that the accept takes, until none comes for 300 ms, which
    /// gives a late handshake its time. A client that timed out is closed before the next one
    /// starts, so its handshake cannot reach the queue later.
    #[cfg(target_os = "linux")]
    fn queued(
        bound: &Bound,
        attempts: usize,
        wait: std::time::Duration,
        held: &mut Vec<std::net::TcpStream>,
    ) -> usize {
        use std::time::{Duration, Instant};
        for _ in 0..attempts {
            if let Ok(stream) = std::net::TcpStream::connect_timeout(&bound.address(), wait) {
                held.push(stream);
            }
        }
        let (mut count, mut last, began) = (0, Instant::now(), Instant::now());
        while last.elapsed() < Duration::from_millis(300)
            && began.elapsed() < Duration::from_secs(5)
        {
            match bound.listener.accept() {
                Ok(_) => {
                    count += 1;
                    last = Instant::now();
                }
                Err(_) => std::thread::sleep(Duration::from_millis(5)),
            }
        }
        count
    }

    /// The handle of a bound listener sets the backlog of the socket that listens, with no new
    /// socket. No one accepts while the clients connect, so the queue fills. At a backlog of 1,
    /// Linux holds two connections and drops the handshakes after them, so one to three of four
    /// reach the queue. Raised to 8 through the handle, the same socket queues six of six. The
    /// handle says what it asked last.
    #[cfg(target_os = "linux")]
    #[test]
    fn the_handle_sets_the_backlog_of_the_socket_that_listens() {
        use std::time::Duration;
        if !backlog_of_8_fits() {
            return;
        }
        let bound = bind("127.0.0.1:0".parse().unwrap()).unwrap();
        assert_eq!(bound.handle().address().unwrap(), bound.address());
        assert_eq!(bound.handle().backlog(), 128);
        let mut held = Vec::new();
        bound.handle().set_backlog(1).unwrap();
        assert_eq!(bound.handle().backlog(), 1);
        // Below the first retry of a dropped handshake, one second.
        let small = queued(&bound, 4, Duration::from_millis(250), &mut held);
        assert!(
            (1..4).contains(&small),
            "{small} of 4 queued at a backlog of 1"
        );
        bound.handle().set_backlog(8).unwrap();
        assert_eq!(bound.handle().backlog(), 8);
        // Past the first retry, so a slow handshake still arrives. At a backlog of 1 the third
        // would wait out the whole of it.
        let large = queued(&bound, 6, Duration::from_secs(2), &mut held);
        assert_eq!(large, 6, "at a backlog of 8");
    }

    /// The backlog of a bind is the first `listen` of the socket: at 1, one to three of four
    /// connections are queued, and at 8 all four are. The handle says what the bind asked.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_bind_listens_with_the_backlog_asked() {
        use std::time::Duration;
        if !backlog_of_8_fits() {
            return;
        }
        for (backlog, wait, counts) in [
            (1, Duration::from_millis(250), 1..4),
            (8, Duration::from_secs(2), 4..5),
        ] {
            let entry = "127.0.0.1:0".parse::<SocketAddr>().unwrap().into();
            let bound = bind_with(&entry, backlog).unwrap();
            assert_eq!(bound.handle().backlog(), backlog);
            let mut held = Vec::new();
            let count = queued(&bound, 4, wait, &mut held);
            assert!(
                counts.contains(&count),
                "{count} of 4 queued at a backlog of {backlog}"
            );
        }
    }

    /// A bound listener serves after it is handed to the runtime, so binding
    /// early costs nothing.
    #[tokio::test]
    async fn a_bound_listener_answers_once_it_is_served() {
        let bound = bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let address = bound.address();
        let serving = tokio::spawn(serve_bound(
            bound,
            DnsService::new().with_zones(zones()),
            1232,
            crate::testing::live_waits(Waits::DEFAULT),
        ));

        let mut stream = tokio::net::TcpStream::connect(address).await.unwrap();
        let query = query_bytes(0x2211, b"\x07example\x04test\x00");
        let mut framed = u16::try_from(query.len()).unwrap().to_be_bytes().to_vec();
        framed.extend_from_slice(&query);
        tokio::io::AsyncWriteExt::write_all(&mut stream, &framed)
            .await
            .unwrap();

        let mut length = [0u8; 2];
        tokio::io::AsyncReadExt::read_exact(&mut stream, &mut length)
            .await
            .unwrap();
        let mut answer = vec![0u8; usize::from(u16::from_be_bytes(length))];
        tokio::io::AsyncReadExt::read_exact(&mut stream, &mut answer)
            .await
            .unwrap();

        let response = Message::parse(&answer).unwrap();
        assert_eq!(response.rcode(), Rcode::NOERROR);
        assert_eq!(response.questions.len(), 1);
        serving.abort();
    }

    /// A retired listener takes its connections with it.
    ///
    /// A reload aborts the listener task for an address the new configuration
    /// dropped. Detached connection tasks outlived that and kept their
    /// descriptors, so several reloads inside the idle timeout held several times
    /// the budget. Review found it.
    #[tokio::test]
    async fn cancelling_the_listener_closes_its_connections() {
        let bound = bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let address = bound.address();
        let serving = tokio::spawn(serve_bound(
            bound,
            DnsService::new().with_zones(zones()),
            1232,
            crate::testing::live_waits(Waits::DEFAULT),
        ));

        let mut stream = tokio::net::TcpStream::connect(address).await.unwrap();
        // One answered query, so the connection is being served rather than only
        // accepted. Otherwise this passes on a listener that never got that far.
        let query = query_bytes(0x3344, b"\x07example\x04test\x00");
        let mut framed = u16::try_from(query.len()).unwrap().to_be_bytes().to_vec();
        framed.extend_from_slice(&query);
        tokio::io::AsyncWriteExt::write_all(&mut stream, &framed)
            .await
            .unwrap();
        let mut length = [0u8; 2];
        tokio::io::AsyncReadExt::read_exact(&mut stream, &mut length)
            .await
            .unwrap();
        let mut answer = vec![0u8; usize::from(u16::from_be_bytes(length))];
        tokio::io::AsyncReadExt::read_exact(&mut stream, &mut answer)
            .await
            .unwrap();

        serving.abort();

        // The peer reads end of file, because the server's half went with the
        // listener. Before this the connection stayed open and answered on.
        let mut rest = [0u8; 1];
        let read = tokio::time::timeout(
            Duration::from_secs(2),
            tokio::io::AsyncReadExt::read(&mut stream, &mut rest),
        )
        .await
        .expect("the connection closed inside two seconds");
        assert_eq!(read.unwrap(), 0, "the connection outlived its listener");
    }

    fn query_bytes(id: u16, name: &[u8]) -> Vec<u8> {
        let mut bytes = id.to_be_bytes().to_vec();
        bytes.extend_from_slice(&[0x01, 0x00]);
        bytes.extend_from_slice(&1u16.to_be_bytes());
        bytes.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
        bytes.extend_from_slice(name);
        bytes.extend_from_slice(&RecordType::A.value().to_be_bytes());
        bytes.extend_from_slice(&Class::IN.value().to_be_bytes());
        bytes
    }

    /// Serve one connection over an in-memory stream, which needs no socket and no port. The same
    /// code serves a TLS stream.
    fn connected() -> (DuplexStream, tokio::task::JoinHandle<()>) {
        let (client, server) = tokio::io::duplex(64 * 1024);
        let address = crate::testing::peer("192.0.2.1:53535");
        let arrived_on: SocketAddr = "192.0.2.53:53".parse().unwrap();
        let task = tokio::spawn(async move {
            serve_connection(
                server,
                address,
                arrived_on,
                DnsService::new().with_zones(zones()),
                1232,
                plain(Waits::DEFAULT),
                Relayed::default(),
            )
            .await;
        });
        (client, task)
    }

    /// A revision that names a peer with a plain connection open in `proxy_protocol_from` closes
    /// the connection at its next query, with no answer. The transport read no header from the
    /// peer, and the running policy now says it must send one.
    #[tokio::test]
    async fn a_revision_that_lists_the_peer_closes_its_plain_connection() {
        let (mut client, server) = tokio::io::duplex(64 * 1024);
        let service = DnsService::new().with_zones(zones());
        let serving = service.clone();
        let task = tokio::spawn(async move {
            serve_connection(
                server,
                crate::testing::peer("192.0.2.1:53535"),
                "192.0.2.53:53".parse().unwrap(),
                serving,
                1232,
                plain(Waits::DEFAULT),
                Relayed::default(),
            )
            .await;
        });

        let query = query_bytes(0x1234, b"\x07example\x04test\x00");
        write_message(&mut client, &query).await.unwrap();
        assert!(
            read_message(&mut client).await.is_ok(),
            "the first query was not answered"
        );

        let running = service.settings();
        service.reload(
            tadoru_core::Revision::new(2),
            pipeline::Settings {
                proxy_protocol_from: vec![dns_proto::IpNet::parse("192.0.2.1").unwrap()],
                ..running
            },
        );
        write_message(&mut client, &query).await.unwrap();
        let mut rest = Vec::new();
        let read = tokio::time::timeout(
            Duration::from_secs(2),
            tokio::io::AsyncReadExt::read_to_end(&mut client, &mut rest),
        )
        .await
        .expect("the server closed the connection");
        assert!(read.is_ok());
        assert!(rest.is_empty(), "the refused query was answered");
        task.await.unwrap();
    }

    /// Serve one in-memory connection from `192.0.2.1` with `service`.
    fn connected_to(service: DnsService) -> (DuplexStream, tokio::task::JoinHandle<()>) {
        let (client, server) = tokio::io::duplex(64 * 1024);
        let task = tokio::spawn(async move {
            serve_connection(
                server,
                crate::testing::peer("192.0.2.1:53535"),
                "192.0.2.53:53".parse().unwrap(),
                service,
                1232,
                plain(Waits::DEFAULT),
                Relayed::default(),
            )
            .await;
        });
        (client, task)
    }

    /// List the peer in `proxy_protocol_from`, and change the rest of the settings as `change`
    /// says, as one revision does.
    fn list_the_peer(service: &DnsService, change: impl FnOnce(&mut pipeline::Settings)) {
        let mut settings = service.settings();
        settings.proxy_protocol_from = vec![dns_proto::IpNet::parse("192.0.2.1").unwrap()];
        change(&mut settings);
        service.reload(tadoru_core::Revision::new(2), settings);
    }

    /// Every answer until the server closes the connection, and the ids they carry.
    async fn ids_until_closed(client: &mut DuplexStream) -> Vec<u16> {
        let mut ids = Vec::new();
        let ended = tokio::time::timeout(Duration::from_secs(5), async {
            while let Ok(answer) = read_message(client).await {
                ids.push(u16::from_be_bytes([answer[0], answer[1]]));
            }
        })
        .await;
        assert!(ended.is_ok(), "the connection never closed");
        ids
    }

    /// Two pipelined queries on one connection: A waits on a slow upstream, and B arrives after a
    /// revision lists the peer. B gets no answer, A gets its answer, and the connection then
    /// closes.
    #[tokio::test]
    async fn a_close_lets_the_admitted_query_answer() {
        let upstream = crate::testing::slow_upstream(Duration::from_millis(600)).await;
        let service = crate::testing::forwarding(upstream, Duration::from_millis(3000));
        let (mut client, task) = connected_to(service.clone());

        let slow = query_bytes(0xA, b"\x04slow\x07example\x03net\x00");
        write_message(&mut client, &slow).await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        list_the_peer(&service, |_| {});
        let plain = query_bytes(0xB, b"\x07example\x04test\x00");
        write_message(&mut client, &plain).await.unwrap();

        assert_eq!(ids_until_closed(&mut client).await, [0xA]);
        task.await.unwrap();
    }

    /// A revision lands while a TCP message is half read: the length and part of the body
    /// arrived, and the rest comes after it. The query gets no answer, and the connection closes.
    #[tokio::test]
    async fn a_revision_during_the_read_of_a_message_refuses_it() {
        let service = DnsService::new().with_zones(zones());
        let (mut client, task) = connected_to(service.clone());
        let framed = frame(query_bytes(0xA, b"\x07example\x04test\x00")).unwrap();
        tokio::io::AsyncWriteExt::write_all(&mut client, &framed[..6])
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        list_the_peer(&service, |_| {});
        tokio::io::AsyncWriteExt::write_all(&mut client, &framed[6..])
            .await
            .unwrap();
        assert!(ids_until_closed(&mut client).await.is_empty());
        task.await.unwrap();
    }

    /// A query admitted under a deadline of 3000 milliseconds waits 1500 on its upstream. A
    /// revision shortens the deadline to 300 and lists the peer, which closes the connection.
    /// The admitted query keeps its own deadline, and its answer is the upstream's.
    #[tokio::test]
    async fn a_shorter_deadline_spares_the_admitted_query() {
        let upstream = crate::testing::slow_upstream(Duration::from_millis(1500)).await;
        let service = crate::testing::forwarding(upstream, Duration::from_millis(3000));
        let (mut client, task) = connected_to(service.clone());

        let slow = query_bytes(0xA, b"\x04slow\x07example\x03net\x00");
        write_message(&mut client, &slow).await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        list_the_peer(&service, |settings| {
            settings.deadline = Duration::from_millis(300)
        });
        let plain = query_bytes(0xB, b"\x07example\x04test\x00");
        write_message(&mut client, &plain).await.unwrap();

        let answer = read_message(&mut client).await.unwrap();
        let parsed = Message::parse(&answer).unwrap();
        assert_eq!(u16::from_be_bytes([answer[0], answer[1]]), 0xA);
        assert_eq!(
            parsed.rcode(),
            Rcode::NOERROR,
            "the admitted query was cut short"
        );
        assert_eq!(parsed.answers.len(), 1);
        assert!(ids_until_closed(&mut client).await.is_empty());
        task.await.unwrap();
    }

    /// A client over its query limit gets a REFUSED on a stream, and the connection closes
    /// after it. Silence there protects nothing.
    #[tokio::test]
    async fn a_client_past_its_rate_limit_is_refused_and_closed() {
        let (mut client, server) = tokio::io::duplex(64 * 1024);
        let service = DnsService::new();
        service.reload(
            tadoru_core::Revision::new(1),
            pipeline::Settings {
                zones: zones(),
                rates: tadoru_core::RateLimits::new(1, Vec::new()),
                recursion: crate::testing::allowing(&["0.0.0.0/0"]),
                ..pipeline::Settings::default()
            },
        );
        let task = tokio::spawn(async move {
            serve_connection(
                server,
                crate::testing::peer("192.0.2.1:53535"),
                "192.0.2.53:53".parse().unwrap(),
                service,
                1232,
                plain(Waits::DEFAULT),
                Relayed::default(),
            )
            .await;
        });

        let query = query_bytes(0x1234, b"\x07example\x04test\x00");
        write_message(&mut client, &query).await.unwrap();
        let answered = Message::parse(&read_message(&mut client).await.unwrap())
            .unwrap()
            .into_owned();
        assert_eq!(answered.rcode(), Rcode::NOERROR);

        write_message(&mut client, &query).await.unwrap();
        let refused = read_message(&mut client).await.unwrap();
        assert_eq!(refused.len(), 12, "a bare header");
        assert_eq!(Message::parse(&refused).unwrap().rcode(), Rcode::REFUSED);

        let mut rest = Vec::new();
        let read = tokio::time::timeout(
            Duration::from_secs(2),
            tokio::io::AsyncReadExt::read_to_end(&mut client, &mut rest),
        )
        .await
        .expect("the server closed the connection");
        assert!(read.is_ok());
        assert!(rest.is_empty());
        task.await.unwrap();
    }

    /// A client at its cap on open connections has the next one closed before it is read, and
    /// a connection it closes gives its place back.
    #[tokio::test]
    async fn a_client_past_its_connection_cap_is_closed() {
        let bound = bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let address = bound.address();
        let service = DnsService::new();
        service.reload(
            tadoru_core::Revision::new(1),
            pipeline::Settings {
                zones: zones(),
                rates: tadoru_core::RateLimits::off().with_connections(1),
                ..pipeline::Settings::default()
            },
        );
        let serving = tokio::spawn(serve_bound(
            bound,
            service,
            1232,
            crate::testing::live_waits(Waits::DEFAULT),
        ));

        let query = query_bytes(0x2211, b"\x07example\x04test\x00");
        let mut held = tokio::net::TcpStream::connect(address).await.unwrap();
        write_message(&mut held, &query).await.unwrap();
        read_message(&mut held)
            .await
            .expect("the first connection is served");

        let mut refused = tokio::net::TcpStream::connect(address).await.unwrap();
        let mut rest = Vec::new();
        let read = tokio::time::timeout(
            Duration::from_secs(2),
            tokio::io::AsyncReadExt::read_to_end(&mut refused, &mut rest),
        )
        .await
        .expect("the second connection was closed");
        assert!(read.is_err() || rest.is_empty(), "nothing was sent on it");

        drop(held);
        tokio::time::sleep(Duration::from_millis(100)).await;
        let mut again = tokio::net::TcpStream::connect(address).await.unwrap();
        write_message(&mut again, &query).await.unwrap();
        read_message(&mut again)
            .await
            .expect("the closed connection gave its place back");
        serving.abort();
    }

    #[tokio::test]
    async fn answers_a_framed_query() {
        let (mut client, _task) = connected();
        write_message(
            &mut client,
            &query_bytes(0x1234, b"\x07example\x04test\x00"),
        )
        .await
        .unwrap();

        let answer = tokio::time::timeout(Duration::from_secs(2), read_message(&mut client))
            .await
            .expect("answered in time")
            .unwrap();

        let message = Message::parse(&answer).unwrap();
        assert_eq!(message.id, 0x1234);
        assert_eq!(message.rcode(), Rcode::NOERROR);
        assert_eq!(message.answers.len(), 1);
    }

    /// One connection carries many queries (RFC 7766 section 6.2.1). The
    /// connection stays open between them.
    #[tokio::test]
    async fn serves_several_queries_on_one_connection() {
        let (mut client, _task) = connected();

        for id in 1..=5u16 {
            write_message(&mut client, &query_bytes(id, b"\x07example\x04test\x00"))
                .await
                .unwrap();
            let answer = tokio::time::timeout(Duration::from_secs(2), read_message(&mut client))
                .await
                .expect("answered in time")
                .unwrap();
            assert_eq!(Message::parse(&answer).unwrap().id, id);
        }
    }

    /// Every identifier comes back exactly once, which is what a client uses to
    /// match an answer to its question.
    ///
    /// This does not prove answers can arrive out of order. Sorting the
    /// identifiers hides the order, and every query here takes the same time, so
    /// no answer has the chance to overtake another.
    /// `a_fast_answer_overtakes_a_slow_one_on_the_same_connection` proves that.
    #[tokio::test]
    async fn every_pipelined_query_is_answered_once() {
        let (mut client, _task) = connected();
        let count = 20u16;

        for id in 1..=count {
            write_message(&mut client, &query_bytes(id, b"\x07example\x04test\x00"))
                .await
                .unwrap();
        }

        let mut seen = Vec::new();
        for _ in 1..=count {
            let answer = tokio::time::timeout(Duration::from_secs(2), read_message(&mut client))
                .await
                .expect("answered in time")
                .unwrap();
            seen.push(Message::parse(&answer).unwrap().id);
        }

        seen.sort_unstable();
        assert_eq!(seen, (1..=count).collect::<Vec<_>>());
    }

    /// An answer does not wait for the slower query sent before it (RFC 7766 section 7). The
    /// first query goes to an upstream that takes 600 milliseconds. The other two are answered
    /// from the local zone, and their answers must arrive first. A connection that read, answered
    /// and wrote one query at a time would return the slow one first.
    ///
    /// The ids are compared in the order they arrive. `every_pipelined_query_is_answered_once`
    /// sorts them, which hides the order.
    #[tokio::test]
    async fn a_fast_answer_overtakes_a_slow_one_on_the_same_connection() {
        let upstream = crate::testing::slow_upstream(Duration::from_millis(600)).await;
        let service = crate::testing::forwarding(upstream, Duration::from_millis(3000));
        let (mut client, task) = connected_to(service);

        write_message(
            &mut client,
            &query_bytes(1, b"\x04slow\x07example\x03net\x00"),
        )
        .await
        .unwrap();
        for id in [2, 3] {
            write_message(&mut client, &query_bytes(id, b"\x07example\x04test\x00"))
                .await
                .unwrap();
        }

        let mut arrived = Vec::new();
        for _ in 0..3 {
            let answer = tokio::time::timeout(Duration::from_secs(5), read_message(&mut client))
                .await
                .expect("answered in time")
                .unwrap();
            let message = Message::parse(&answer).unwrap();
            assert_eq!(message.rcode(), Rcode::NOERROR, "query {}", message.id);
            arrived.push(message.id);
        }

        // The two local answers leave in either order, and the slow one comes last.
        assert_eq!(arrived[2], 1, "the slow answer came in order {arrived:?}");
        arrived.sort_unstable();
        assert_eq!(arrived, [1, 2, 3], "an identifier came back twice or never");
        drop(client);
        task.await.unwrap();
    }

    /// A query we cannot read gets no answer, and the connection carries on.
    #[tokio::test]
    async fn a_bad_query_gets_silence_without_closing_the_connection() {
        let (mut client, _task) = connected();
        write_message(&mut client, b"not a dns message")
            .await
            .unwrap();
        write_message(&mut client, &query_bytes(7, b"\x07example\x04test\x00"))
            .await
            .unwrap();

        let answer = tokio::time::timeout(Duration::from_secs(2), read_message(&mut client))
            .await
            .expect("the good query still answers")
            .unwrap();
        assert_eq!(
            Message::parse(&answer).unwrap().id,
            7,
            "the only answer belongs to the readable query"
        );
    }

    /// A length prefix that promises more than the peer sends must not hold the
    /// connection open forever.
    /// A length prefix that promises more than the peer sends must end the
    /// connection. The earlier version of this test asserted nothing, so it
    /// passed even when the server waited for ever.
    #[tokio::test]
    async fn a_truncated_message_ends_the_connection() {
        let (mut client, task) = connected();
        client.write_all(&100u16.to_be_bytes()).await.unwrap();
        client.write_all(b"only a few bytes").await.unwrap();
        drop(client);

        tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .expect("the connection task ended")
            .expect("and did not panic");
    }

    /// A peer that stops reading must not hold the connection open. Without a
    /// write timeout the writer waits for ever, the channel fills, the reader
    /// stops, and the connection keeps its permit until the process ends.
    #[tokio::test(start_paused = true)]
    async fn a_peer_that_stops_reading_is_disconnected() {
        // A small pipe fills quickly, which is what a peer that never reads
        // looks like from this side.
        let (mut client, server) = tokio::io::duplex(64);
        let address = crate::testing::peer("192.0.2.1:53535");
        let arrived_on: SocketAddr = "192.0.2.53:53".parse().unwrap();
        let task = tokio::spawn(async move {
            serve_connection(
                server,
                address,
                arrived_on,
                DnsService::new().with_zones(zones()),
                1232,
                plain(Waits::DEFAULT),
                Relayed::default(),
            )
            .await;
        });

        for id in 1..=MAX_IN_FLIGHT as u16 + 10 {
            if write_message(&mut client, &query_bytes(id, b"\x07example\x04test\x00"))
                .await
                .is_err()
            {
                break;
            }
        }

        // The client never reads. Time moves on, the write timeout fires, and
        // the connection ends instead of waiting for ever.
        tokio::time::timeout(Duration::from_secs(120), task)
            .await
            .expect("the connection task ended")
            .expect("and did not panic");
    }

    /// Run `test` on a runtime whose clock is paused, under a recorder of its metrics. The clock
    /// moves to the next timer whenever nothing else can run, so a test of a 10 second timeout
    /// takes no time.
    fn timed(test: impl Future<Output = ()>) -> crate::testing::Tally {
        let tally = crate::testing::Tally::default();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .start_paused(true)
            .build()
            .unwrap();
        metrics::with_local_recorder(&tally, || runtime.block_on(test));
        tally
    }

    /// Serve one connection of `transport` over an in-memory stream, with a 10 second idle
    /// timeout. The server half is served in a task, and the client half is returned.
    fn served_as(
        transport: Transport,
        service: DnsService,
        capacity: usize,
    ) -> (DuplexStream, tokio::task::JoinHandle<()>) {
        served_with_idle(transport, service, capacity, Waits::DEFAULT.idle)
    }

    /// The same, with the idle timeout the caller names.
    fn served_with_idle(
        transport: Transport,
        service: DnsService,
        capacity: usize,
        idle_timeout: Duration,
    ) -> (DuplexStream, tokio::task::JoinHandle<()>) {
        let (client, server) = tokio::io::duplex(capacity);
        let profile = Profile {
            transport,
            waits: Waits {
                idle: idle_timeout,
                ..Waits::DEFAULT
            },
            close: |stream: DuplexStream| async move { drop(stream) },
            transfers: Transfers::Streamed,
        };
        let task = tokio::spawn(serve_connection(
            server,
            crate::testing::peer("192.0.2.1:53535"),
            "192.0.2.53:53".parse().unwrap(),
            service,
            1232,
            profile,
            Relayed::default(),
        ));
        (client, task)
    }

    /// A connection that sends no query is closed at the idle timeout and counted as `idle`, and
    /// as nothing else. One client sent nothing at all, and one sent a query and then went quiet.
    #[test]
    fn a_connection_that_goes_quiet_is_counted_as_idle() {
        let tally = timed(async {
            for ask_first in [false, true] {
                let (mut client, task) = served_as(
                    Transport::Tcp,
                    DnsService::new().with_zones(zones()),
                    64 * 1024,
                );
                if ask_first {
                    write_message(&mut client, &query_bytes(1, b"\x07example\x04test\x00"))
                        .await
                        .unwrap();
                    read_message(&mut client).await.unwrap();
                }
                let start = tokio::time::Instant::now();
                task.await.unwrap();
                assert_eq!(start.elapsed(), Waits::DEFAULT.idle);
                drop(client);
            }
        });
        assert_eq!(tally.of(telemetry::TCP_TIMEOUTS, "kind", "idle"), 2);
        assert_eq!(tally.of(telemetry::TCP_TIMEOUTS, "transport", "tcp"), 2);
        assert_eq!(tally.total(telemetry::TCP_TIMEOUTS), 2, "another kind");
    }

    /// DNS over TLS runs the same loop and counts under its own transport.
    #[test]
    fn a_quiet_tls_connection_is_counted_under_tls() {
        let tally = timed(async {
            let (client, task) = served_as(
                Transport::Tls,
                DnsService::new().with_zones(zones()),
                64 * 1024,
            );
            task.await.unwrap();
            drop(client);
        });
        assert_eq!(tally.of(telemetry::TCP_TIMEOUTS, "transport", "tls"), 1);
        assert_eq!(tally.total(telemetry::TCP_TIMEOUTS), 1);
    }

    /// A message whose length arrived and whose body did not is closed at the read timeout and
    /// counted as `read`. The idle timeout does not apply once the length is in.
    #[test]
    fn a_message_that_stops_short_is_counted_as_read() {
        let tally = timed(async {
            let (mut client, task) = served_as(
                Transport::Tcp,
                DnsService::new().with_zones(zones()),
                64 * 1024,
            );
            client.write_all(&100u16.to_be_bytes()).await.unwrap();
            client.write_all(b"only a few bytes").await.unwrap();
            let start = tokio::time::Instant::now();
            task.await.unwrap();
            assert_eq!(start.elapsed(), Waits::DEFAULT.read);
            drop(client);
        });
        assert_eq!(tally.of(telemetry::TCP_TIMEOUTS, "kind", "read"), 1);
        assert_eq!(tally.total(telemetry::TCP_TIMEOUTS), 1, "another kind");
    }

    /// A peer that sends queries and does not read the answers is closed at the write timeout and
    /// counted as `write`. The small stream fills after a few answers.
    #[test]
    fn a_peer_that_stops_reading_is_counted_as_write() {
        let tally = timed(async {
            let (mut client, task) =
                served_as(Transport::Tcp, DnsService::new().with_zones(zones()), 64);
            for id in 1..=MAX_IN_FLIGHT as u16 + 10 {
                if write_message(&mut client, &query_bytes(id, b"\x07example\x04test\x00"))
                    .await
                    .is_err()
                {
                    break;
                }
            }
            task.await.unwrap();
        });
        assert_eq!(tally.of(telemetry::TCP_TIMEOUTS, "kind", "write"), 1);
        assert_eq!(tally.total(telemetry::TCP_TIMEOUTS), 1, "another kind");
    }

    /// Send three queries and read nothing. The stream holds 64 bytes, and an answer takes 48 with
    /// its length, so the writer is stuck in the second answer while the reader waits for a fourth
    /// query that never comes. The caller keeps the client, so the end is the clock's.
    async fn asked_three_and_went_silent(
        idle: Duration,
    ) -> (DuplexStream, tokio::task::JoinHandle<()>) {
        let (mut client, task) = served_with_idle(
            Transport::Tcp,
            DnsService::new().with_zones(zones()),
            64,
            idle,
        );
        for id in 1..=3 {
            write_message(&mut client, &query_bytes(id, b"\x07example\x04test\x00"))
                .await
                .unwrap();
        }
        (client, task)
    }

    /// The writer and the reader both run out of time in the same turn: the writer's write
    /// timeout and the reader's idle timeout are both 10 seconds from the same moment. One
    /// connection counts one timeout.
    #[test]
    fn a_connection_whose_two_halves_time_out_together_counts_one() {
        let tally = timed(async {
            let (_client, task) = asked_three_and_went_silent(Waits::DEFAULT.idle).await;
            task.await.unwrap();
        });
        assert_eq!(tally.total(telemetry::TCP_TIMEOUTS), 1);
    }

    /// The first timeout of a connection counts, in either order, and the second counts nothing.
    /// The test above cannot hold this alone: when the wake of the writer and the idle timeout
    /// are both ready, the reader can take the wake and never reach its own count. This one calls
    /// the rule directly, with each timeout first.
    #[test]
    fn the_first_timeout_of_a_connection_counts_in_either_order() {
        for (first, second) in [
            (Timeout::Idle, Timeout::Write),
            (Timeout::Write, Timeout::Idle),
            (Timeout::Read, Timeout::Write),
            (Timeout::Write, Timeout::Read),
        ] {
            let tally = crate::testing::Tally::default();
            metrics::with_local_recorder(&tally, || {
                let counted = AtomicBool::new(false);
                first.count_first(Transport::Tcp, &counted);
                second.count_first(Transport::Tcp, &counted);
            });
            let kind = |timeout: Timeout| match timeout {
                Timeout::Idle => "idle",
                Timeout::Read => "read",
                Timeout::Write => "write",
            };
            assert_eq!(
                tally.total(telemetry::TCP_TIMEOUTS),
                1,
                "{first:?} {second:?}"
            );
            assert_eq!(
                tally.of(telemetry::TCP_TIMEOUTS, "kind", kind(first)),
                1,
                "{first:?} then {second:?} counted the wrong one"
            );
        }
    }

    /// The write timeout ends the connection when it fires, even when the idle timeout is longer.
    /// The idle timeout here is 30 seconds, as DNS over TLS has it. The reader waits in that
    /// read, and the writer's timeout must wake it: the connection ends at 10 seconds, counted
    /// once as `write`.
    #[test]
    fn the_write_timeout_ends_the_connection_before_a_longer_idle_timeout() {
        let tally = timed(async {
            let (_client, task) = asked_three_and_went_silent(Duration::from_secs(30)).await;
            let start = tokio::time::Instant::now();
            task.await.unwrap();
            assert_eq!(start.elapsed(), Waits::DEFAULT.write);
        });
        assert_eq!(tally.of(telemetry::TCP_TIMEOUTS, "kind", "write"), 1);
        assert_eq!(tally.total(telemetry::TCP_TIMEOUTS), 1);
    }

    /// A peer that closes its side is no timeout, whenever it does so. The control of the three
    /// tests above: the same connections, ended by the peer instead of the clock.
    #[test]
    fn a_peer_that_closes_is_no_timeout() {
        let tally = timed(async {
            // It sends nothing and closes.
            let (client, task) = served_as(
                Transport::Tcp,
                DnsService::new().with_zones(zones()),
                64 * 1024,
            );
            drop(client);
            task.await.unwrap();

            // It closes in the middle of a message.
            let (mut client, task) = served_as(
                Transport::Tcp,
                DnsService::new().with_zones(zones()),
                64 * 1024,
            );
            client.write_all(&100u16.to_be_bytes()).await.unwrap();
            client.write_all(b"only a few bytes").await.unwrap();
            drop(client);
            task.await.unwrap();

            // It asks, reads the answer, and closes.
            let (mut client, task) = served_as(
                Transport::Tcp,
                DnsService::new().with_zones(zones()),
                64 * 1024,
            );
            write_message(&mut client, &query_bytes(1, b"\x07example\x04test\x00"))
                .await
                .unwrap();
            read_message(&mut client).await.unwrap();
            drop(client);
            task.await.unwrap();
        });
        assert_eq!(tally.total(telemetry::TCP_TIMEOUTS), 0);
    }

    /// A pair of connected sockets on loopback, as the accept loop sees them: the server half and
    /// the client half.
    async fn socket_pair() -> (tokio::net::TcpStream, tokio::net::TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client = tokio::net::TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (server, _) = listener.accept().await.unwrap();
        (server, client)
    }

    /// A source outside `proxy_protocol_from` that sends nothing for the idle timeout, or one octet
    /// that could start a PROXY header and then nothing, is closed before the connection loop
    /// reads it. The loop would have counted it as idle, so the check does. A source that sends a
    /// length field, and one that closes, is no timeout.
    #[test]
    fn a_source_that_stays_silent_before_the_loop_is_counted_as_idle() {
        let tally = timed(async {
            let client = crate::testing::peer("127.0.0.1:40000");
            // Nothing at all, which ends in the wait of the peek.
            let (server, _silent) = socket_pair().await;
            assert!(!starts_as_dns(&server, client, Waits::DEFAULT.idle).await);
            // One octet that might begin a header, which ends at the clock check.
            let (server, mut client_half) = socket_pair().await;
            client_half.write_all(b"P").await.unwrap();
            assert!(!starts_as_dns(&server, client, Waits::DEFAULT.idle).await);
        });
        assert_eq!(tally.of(telemetry::TCP_TIMEOUTS, "kind", "idle"), 2);
        assert_eq!(tally.total(telemetry::TCP_TIMEOUTS), 2, "another kind");

        let tally = timed(async {
            let client = crate::testing::peer("127.0.0.1:40000");
            let (server, mut client_half) = socket_pair().await;
            client_half.write_all(&[0x00, 0x1d]).await.unwrap();
            assert!(
                starts_as_dns(&server, client, Waits::DEFAULT.idle).await,
                "a length field"
            );
            let (server, client_half) = socket_pair().await;
            drop(client_half);
            assert!(
                !starts_as_dns(&server, client, Waits::DEFAULT.idle).await,
                "a closed peer"
            );
        });
        assert_eq!(tally.total(telemetry::TCP_TIMEOUTS), 0);
    }

    /// A stream that records every write that its inner stream accepted, one entry per call.
    struct Recording {
        inner: DuplexStream,
        writes: Arc<std::sync::Mutex<Vec<Vec<u8>>>>,
    }

    impl AsyncRead for Recording {
        fn poll_read(
            mut self: std::pin::Pin<&mut Self>,
            context: &mut std::task::Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            std::pin::Pin::new(&mut self.inner).poll_read(context, buf)
        }
    }

    impl AsyncWrite for Recording {
        fn poll_write(
            mut self: std::pin::Pin<&mut Self>,
            context: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> std::task::Poll<io::Result<usize>> {
            let written = std::pin::Pin::new(&mut self.inner).poll_write(context, buf);
            if let std::task::Poll::Ready(Ok(count)) = &written {
                self.writes.lock().unwrap().push(buf[..*count].to_vec());
            }
            written
        }

        fn poll_flush(
            mut self: std::pin::Pin<&mut Self>,
            context: &mut std::task::Context<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            std::pin::Pin::new(&mut self.inner).poll_flush(context)
        }

        fn poll_shutdown(
            mut self: std::pin::Pin<&mut Self>,
            context: &mut std::task::Context<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            std::pin::Pin::new(&mut self.inner).poll_shutdown(context)
        }
    }

    /// The length field and the whole message reach the stream in one write (RFC 7858 section
    /// 3.3, RFC 7766 section 8). Over TLS, a write of the length field alone can become a TLS
    /// record of its own. The test holds the writer rather than the wire, because TCP keeps no
    /// write boundaries. The stream here takes every buffer whole, so one buffer is one call.
    #[tokio::test]
    async fn an_answer_and_its_length_go_out_in_one_write() {
        let (mut client, server) = tokio::io::duplex(64 * 1024);
        let writes = Arc::new(std::sync::Mutex::new(Vec::new()));
        let recording = Recording {
            inner: server,
            writes: Arc::clone(&writes),
        };
        let task = tokio::spawn(serve_connection(
            recording,
            crate::testing::peer("192.0.2.1:53535"),
            "192.0.2.53:53".parse().unwrap(),
            DnsService::new().with_zones(zones()),
            1232,
            plain(Waits::DEFAULT),
            Relayed::default(),
        ));

        write_message(
            &mut client,
            &query_bytes(0x5566, b"\x07example\x04test\x00"),
        )
        .await
        .unwrap();
        let answer = tokio::time::timeout(Duration::from_secs(2), read_message(&mut client))
            .await
            .expect("answered in time")
            .unwrap();
        drop(client);
        tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .expect("the connection ended")
            .unwrap();

        let writes = writes.lock().unwrap();
        let mut framed = u16::try_from(answer.len()).unwrap().to_be_bytes().to_vec();
        framed.extend_from_slice(&answer);
        assert_eq!(writes.first(), Some(&framed), "one write held both");
        assert_eq!(writes.len(), 1, "nothing else was written");
    }

    /// A message of `len` octets, each one a function of its place, so a moved or lost octet shows.
    fn patterned(len: usize) -> Vec<u8> {
        (0..len).map(|at| (at % 251) as u8).collect()
    }

    /// The prefix of a frame is the length in two octets, big endian, at the literal edges of the
    /// field. A message of 65,536 octets is refused and nothing is built.
    #[test]
    fn a_frame_carries_its_literal_length_and_refuses_one_past_the_field() {
        assert_eq!(frame(Vec::new()), Some(vec![0, 0]));
        assert_eq!(frame(vec![9, 8, 7]), Some(vec![0, 3, 9, 8, 7]));
        for (len, prefix) in [
            (255, [0x00, 0xFF]),
            (256, [0x01, 0x00]),
            (65_535, [0xFF, 0xFF]),
        ] {
            let message = patterned(len);
            let framed = frame(message.clone()).expect("fits the field");
            assert_eq!(framed[..2], prefix, "length {len}");
            assert_eq!(framed[2..], message[..], "length {len}");
        }
        assert_eq!(frame(patterned(65_536)), None);
        assert_eq!(frame(vec![0; 70_000]), None);
    }

    /// Every length from 0 to 1,300 and a spread of larger ones: the prefix read on its own says
    /// the length, and the octets behind it are the message, with spare capacity or none.
    #[test]
    fn a_frame_keeps_every_octet_of_a_message_whatever_its_capacity() {
        let lengths = (0..=1300).chain([4096, 16_000, 32_767, 32_768, 65_534, 65_535]);
        for len in lengths {
            for spare in [0, 2, 512] {
                let message = patterned(len);
                let mut buffer = Vec::with_capacity(len + spare);
                buffer.extend_from_slice(&message);
                let framed = frame(buffer).expect("fits the field");
                let said = usize::from(framed[0]) * 256 + usize::from(framed[1]);
                assert_eq!(said, len);
                assert_eq!(framed.len(), 2 + len);
                assert_eq!(framed[2..], message[..], "length {len}, spare {spare}");
            }
        }
    }

    /// A stream that takes `step` octets a call, and fails or stalls as `ending` says once it
    /// holds `after` octets.
    struct Trickle {
        got: Arc<std::sync::Mutex<Vec<u8>>>,
        step: usize,
        after: usize,
        ending: Ending,
    }

    #[derive(Clone, Copy)]
    enum Ending {
        /// Takes everything, a few octets a call.
        Never,
        /// Takes no octet once `after` are in: a write of zero.
        Zero,
        /// Fails once `after` are in.
        Error,
    }

    impl AsyncRead for Trickle {
        fn poll_read(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
            _: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            std::task::Poll::Pending
        }
    }

    impl AsyncWrite for Trickle {
        fn poll_write(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> std::task::Poll<io::Result<usize>> {
            let mut got = self.got.lock().unwrap();
            let room = self.after.saturating_sub(got.len());
            let take = match self.ending {
                Ending::Never => buf.len().min(self.step),
                Ending::Zero | Ending::Error if room == 0 => {
                    return std::task::Poll::Ready(match self.ending {
                        Ending::Zero => Ok(0),
                        _ => Err(io::Error::other("reset")),
                    });
                }
                _ => buf.len().min(self.step).min(room),
            };
            got.extend_from_slice(&buf[..take]);
            std::task::Poll::Ready(Ok(take))
        }

        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }

        fn poll_shutdown(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
    }

    /// Run the writer over a `Trickle` with `messages`, and say what the stream got and whether the
    /// writer gave its half back.
    async fn written_through(
        messages: Vec<Vec<u8>>,
        step: usize,
        after: usize,
        ending: Ending,
    ) -> (Vec<u8>, bool, bool) {
        let got = Arc::new(std::sync::Mutex::new(Vec::new()));
        let (sender, pending) = mpsc::channel::<Outgoing>(messages.len().max(1));
        let count = messages.len();
        for (at, message) in messages.into_iter().enumerate() {
            sender
                .send(Outgoing::answer(message, at + 1 == count))
                .await
                .ok()
                .unwrap();
        }
        let gate = Arc::new(pipeline::ConnectionGate::default());
        let closing = Arc::new(tokio::sync::Notify::new());
        let streams = Arc::new(transfer::Streams::new(
            gate,
            Arc::clone(&closing),
            Waits::DEFAULT.write,
        ));
        let writer = write_answers(
            pending,
            Trickle {
                got: Arc::clone(&got),
                step,
                after,
                ending,
            },
            (
                crate::testing::peer("192.0.2.1:53535"),
                Transport::Tcp,
                Waits::DEFAULT.write,
            ),
            streams,
            Arc::new(AtomicBool::new(false)),
        );
        let ended = tokio::time::timeout(Duration::from_secs(5), writer)
            .await
            .expect("the writer ended");
        let got = got.lock().unwrap().clone();
        // The reader waits on this signal: a writer that ends must have given it.
        let woken = tokio::time::timeout(Duration::ZERO, closing.notified())
            .await
            .is_ok();
        (got, ended.is_some(), woken)
    }

    /// A stream that takes one octet, or three, a call still gets each frame whole and in order.
    #[tokio::test]
    async fn short_writes_still_put_every_frame_on_the_wire_whole() {
        let first = patterned(300);
        let second = patterned(5);
        let mut literal = vec![0x01, 0x2C];
        literal.extend_from_slice(&first);
        literal.extend_from_slice(&[0, 5]);
        literal.extend_from_slice(&second);
        for step in [1, 3, 1000] {
            let (got, kept, _) =
                written_through(vec![first.clone(), second.clone()], step, 0, Ending::Never).await;
            assert_eq!(got, literal, "step {step}");
            assert!(kept, "the writer ended in order");
        }
    }

    /// A write of zero octets, and an error after the length field went out alone, both end the
    /// writer with no half returned. What the stream got is a prefix of the frame, never other
    /// octets.
    #[tokio::test]
    async fn a_stalled_or_failed_write_ends_the_writer_and_sends_no_other_octet() {
        let message = patterned(40);
        let mut literal = vec![0, 40];
        literal.extend_from_slice(&message);
        for ending in [Ending::Zero, Ending::Error] {
            for after in [0, 1, 2, 3, 41] {
                let (got, kept, _) = written_through(vec![message.clone()], 2, after, ending).await;
                assert!(!kept, "the writer ended with an error");
                assert_eq!(got, literal[..after], "after {after}");
            }
        }
    }

    /// An answer of 65,535 octets goes out with `FF FF` in front. One of 65,536 writes no octet
    /// and ends the writer, which closes the connection.
    #[tokio::test]
    async fn the_writer_sends_the_largest_answer_and_closes_on_one_past_it() {
        let largest = patterned(65_535);
        let (got, kept, _) = written_through(vec![largest.clone()], 4096, 0, Ending::Never).await;
        assert!(kept);
        assert_eq!(got[..2], [0xFF, 0xFF]);
        assert_eq!(got[2..], largest[..]);

        let (got, kept, woken) =
            written_through(vec![patterned(65_536)], 4096, 0, Ending::Never).await;
        assert!(!kept, "the connection closes");
        assert!(got.is_empty(), "no length field that means something else");
        assert!(
            woken,
            "the reader is told, so it does not wait out its idle time"
        );
    }

    /// A connection that holds its admission already is not admitted a second time, and it
    /// holds one slot of the listener until it ends.
    ///
    /// A transport with a handshake takes both before the handshake. With a cap of one connection
    /// for the client, a second admission refuses the connection it is serving.
    #[tokio::test]
    async fn an_admitted_connection_holds_one_permit_and_one_slot() {
        let service = DnsService::new();
        service.reload(
            tadoru_core::Revision::new(1),
            pipeline::Settings {
                zones: zones(),
                rates: tadoru_core::RateLimits::off().with_connections(1),
                ..pipeline::Settings::default()
            },
        );
        let client_address = crate::testing::peer("192.0.2.1:53535");
        let slots = Arc::new(Semaphore::new(2));
        let admission = Admission::new(
            service.admit_connection(client_address.ip()).unwrap(),
            Arc::clone(&slots).try_acquire_owned().unwrap(),
            "tcp",
        );

        let (mut client, server) = tokio::io::duplex(64 * 1024);
        let task = tokio::spawn(serve_admitted(
            server,
            admission,
            (client_address, "192.0.2.53:853".parse().unwrap()),
            service.clone(),
            1232,
            plain(Waits::DEFAULT),
            Relayed::default(),
        ));

        write_message(
            &mut client,
            &query_bytes(0x7788, b"\x07example\x04test\x00"),
        )
        .await
        .unwrap();
        let answer = tokio::time::timeout(Duration::from_secs(2), read_message(&mut client))
            .await
            .expect("the admitted connection was served")
            .unwrap();
        assert_eq!(Message::parse(&answer).unwrap().id, 0x7788);
        assert_eq!(slots.available_permits(), 1, "one slot is held");
        assert!(
            service.admit_connection(client_address.ip()).is_none(),
            "the client's one place is held"
        );

        drop(client);
        tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .expect("the connection ended")
            .unwrap();
        assert_eq!(slots.available_permits(), 2, "the slot came back");
        assert!(
            service.admit_connection(client_address.ip()).is_some(),
            "the client's place came back"
        );
    }

    /// The close of the profile receives the stream, and the connection holds its slot until the
    /// close is over. A TLS close waits up to a second for the client, and the slot is what
    /// bounds the connections that wait.
    #[tokio::test]
    async fn the_slot_is_held_until_the_close_ends() {
        let service = DnsService::new().with_zones(zones());
        let client_address = crate::testing::peer("192.0.2.1:53535");
        let slots = Arc::new(Semaphore::new(1));
        let admission = Admission::new(
            service.admit_connection(client_address.ip()).unwrap(),
            Arc::clone(&slots).try_acquire_owned().unwrap(),
            "tcp",
        );
        let (closing, closed) = tokio::sync::oneshot::channel::<()>();
        let (release, released) = tokio::sync::oneshot::channel::<()>();
        let profile = Profile {
            transport: Transport::Tls,
            waits: Waits::DEFAULT,
            close: move |stream: DuplexStream| async move {
                let _ = closing.send(());
                let _ = released.await;
                drop(stream);
            },
            transfers: Transfers::Streamed,
        };

        let (client, server) = tokio::io::duplex(64 * 1024);
        let task = tokio::spawn(serve_admitted(
            server,
            admission,
            (client_address, "192.0.2.53:853".parse().unwrap()),
            service,
            1232,
            profile,
            Relayed::default(),
        ));
        drop(client);

        tokio::time::timeout(Duration::from_secs(2), closed)
            .await
            .expect("the close ran")
            .unwrap();
        assert_eq!(
            slots.available_permits(),
            0,
            "the slot is held while it closes"
        );
        release.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .expect("the connection ended")
            .unwrap();
        assert_eq!(
            slots.available_permits(),
            1,
            "the slot came back after the close"
        );
    }

    /// A writer that failed skips the close, because a peer that stopped reading does not read a
    /// close either. The connection is dropped instead.
    #[tokio::test(start_paused = true)]
    async fn a_writer_that_failed_skips_the_close() {
        let (mut client, server) = tokio::io::duplex(64);
        let closed = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let ran = Arc::clone(&closed);
        let profile = Profile {
            transport: Transport::Tcp,
            waits: Waits::DEFAULT,
            close: move |_stream: DuplexStream| async move {
                ran.store(true, std::sync::atomic::Ordering::SeqCst);
            },
            transfers: Transfers::Streamed,
        };
        let task = tokio::spawn(serve_connection(
            server,
            crate::testing::peer("192.0.2.1:53535"),
            "192.0.2.53:53".parse().unwrap(),
            DnsService::new().with_zones(zones()),
            1232,
            profile,
            Relayed::default(),
        ));

        for id in 1..=MAX_IN_FLIGHT as u16 + 10 {
            if write_message(&mut client, &query_bytes(id, b"\x07example\x04test\x00"))
                .await
                .is_err()
            {
                break;
            }
        }
        tokio::time::timeout(Duration::from_secs(120), task)
            .await
            .expect("the connection task ended")
            .unwrap();
        assert!(
            !closed.load(std::sync::atomic::Ordering::SeqCst),
            "a connection whose writer timed out was closed in order"
        );
    }
    /// The zone `example.test` with `big`, whose TXT set of `count` records of 243 octets
    /// makes an answer of about `count` quarters of a kilobyte.
    fn big_zone(count: usize) -> Arc<zone::Zones> {
        let mut text = String::from(
            "$TTL 300\n@ IN SOA ns.example.test. admin.example.test. ( 1 3600 600 604800 300 )\n\
             @ IN NS ns.example.test.\nns IN A 127.0.0.1\n",
        );
        let value = "x".repeat(240);
        for n in 0..count {
            text.push_str(&format!("big IN TXT \"{n:03}{value}\"\n"));
        }
        let read = zone::Zone::read(
            zone::ZoneId::new("example-test").unwrap(),
            dns_proto::Name::from_text("example.test.").unwrap(),
            &text,
        )
        .unwrap()
        .with_overrides(crate::testing::every_address());
        Arc::new(zone::Zones::new(vec![read], zone::Served::Upstream).unwrap())
    }

    /// The query of `big.example.test`, type TXT.
    fn big_query(id: u16) -> Vec<u8> {
        let mut query = query_bytes(id, b"\x03big\x07example\x04test\x00");
        let at = query.len() - 4;
        query[at..at + 2].copy_from_slice(&RecordType::TXT.value().to_be_bytes());
        query
    }

    /// A client that queued twenty answers of about 4 KB, stopped its next message part way and
    /// reads 1 KB each half second is closed one write wait after its read timeout, and its slot
    /// comes back. Each answer leaves within the write wait, so a close that waited one write wait
    /// for each answer would take 40 seconds here.
    #[tokio::test(start_paused = true)]
    async fn a_read_timeout_ends_the_connection_within_one_write_wait() {
        let service = DnsService::new().with_zones(big_zone(16));
        let client_address = crate::testing::peer("192.0.2.1:53535");
        let slots = Arc::new(Semaphore::new(1));
        let admission = Admission::new(
            service.admit_connection(client_address.ip()).unwrap(),
            Arc::clone(&slots).try_acquire_owned().unwrap(),
            "tcp",
        );
        let waits = Waits {
            idle: Duration::from_secs(30),
            read: Duration::from_secs(1),
            write: Duration::from_secs(3),
        };
        let profile = Profile {
            transport: Transport::Tcp,
            waits,
            close: ShutDown,
            transfers: Transfers::Streamed,
        };
        let (client, server) = tokio::io::duplex(1024);
        let task = tokio::spawn(serve_admitted(
            server,
            admission,
            (client_address, "192.0.2.53:53".parse().unwrap()),
            service,
            1232,
            profile,
            Relayed::default(),
        ));
        let (mut reading, mut writing) = tokio::io::split(client);
        let reader = tokio::spawn(async move {
            let mut chunk = [0u8; 1024];
            loop {
                tokio::time::sleep(Duration::from_millis(500)).await;
                match tokio::io::AsyncReadExt::read(&mut reading, &mut chunk).await {
                    Ok(0) | Err(_) => return,
                    Ok(_) => {}
                }
            }
        });
        for id in 1..=20 {
            write_message(&mut writing, &big_query(id)).await.unwrap();
        }
        writing.write_all(&100u16.to_be_bytes()).await.unwrap();
        writing.write_all(b"part of a message").await.unwrap();
        let start = tokio::time::Instant::now();
        tokio::time::timeout(Duration::from_secs(60), task)
            .await
            .expect("the connection ended")
            .unwrap();
        let ended = start.elapsed();
        assert!(
            ended <= waits.read + waits.write + Duration::from_millis(100),
            "{ended:?}"
        );
        assert_eq!(slots.available_permits(), 1, "the slot came back");
        reader.abort();
    }

    /// The waits of `tcp_idle_timeout_seconds`, `tcp_read_timeout_seconds` and
    /// `tcp_write_timeout_seconds`, read at each accept from the live value of the listener.
    /// Real time and real sockets, with waits of
    /// a fraction of a second, so the accept, the check before the first query and the kernel
    /// buffers are the ones of the server.
    mod waits {
        use super::*;

        /// Waits with the idle and the read wait that the test names, and a write wait of
        /// `write`.
        fn of(idle: u64, read: u64, write: u64) -> Waits {
            Waits {
                idle: Duration::from_millis(idle),
                read: Duration::from_millis(read),
                write: Duration::from_millis(write),
            }
        }

        /// A listener on a port the operating system chose, serving `service` with `waits`.
        fn listening(service: DnsService, waits: LiveWaits) -> SocketAddr {
            let bound = bind("127.0.0.1:0".parse().unwrap()).unwrap();
            let address = bound.address();
            tokio::spawn(serve_bound(bound, service, 1232, waits));
            address
        }

        /// How long `stream` stays open from `start`, until the server closes it. A test reads
        /// nothing it did not ask for, so any octet is a failure.
        async fn open_for(
            stream: &mut tokio::net::TcpStream,
            start: tokio::time::Instant,
        ) -> Duration {
            let mut rest = Vec::new();
            tokio::time::timeout(
                Duration::from_secs(10),
                tokio::io::AsyncReadExt::read_to_end(stream, &mut rest),
            )
            .await
            .expect("the server closed the connection")
            .ok();
            assert!(
                rest.is_empty(),
                "the server sent {} octets unasked",
                rest.len()
            );
            start.elapsed()
        }

        /// Whether `waited` is the wait of about `wait`: not shorter than seven tenths of it, and
        /// not much longer. Each test starts its clock before the server's.
        fn about(waited: Duration, wait: Duration) -> bool {
            waited >= wait.mul_f32(0.7) && waited < wait + Duration::from_millis(1_500)
        }

        /// Ask `example.test` on `stream` and read the answer. A connection that answered was
        /// accepted, and its waits read.
        async fn answered(stream: &mut tokio::net::TcpStream, id: u16) {
            write_message(stream, &query_bytes(id, b"\x07example\x04test\x00"))
                .await
                .unwrap();
            let answer = read_message(stream).await.unwrap();
            assert_eq!(&answer[..2], &id.to_be_bytes());
        }

        /// A client that sends nothing closes at the idle wait, also before its first query, where
        /// the check of a PROXY header waits for it. One that asked and went quiet closes at the
        /// same wait after its answer.
        #[tokio::test]
        async fn a_silent_client_closes_at_the_idle_wait_before_and_after_its_first_query() {
            let idle = Duration::from_millis(1_000);
            let address = listening(
                DnsService::new().with_zones(zones()),
                crate::testing::live_waits(of(1_000, 5_000, 5_000)),
            );
            // The server's clock starts at its accept, after the connect starts.
            let start = tokio::time::Instant::now();
            let mut silent = tokio::net::TcpStream::connect(address).await.unwrap();
            let waited = open_for(&mut silent, start).await;
            assert!(about(waited, idle), "before its first query: {waited:?}");

            let mut asked = tokio::net::TcpStream::connect(address).await.unwrap();
            // The server's clock starts after it read the query, so after this one.
            let asking = tokio::time::Instant::now();
            answered(&mut asked, 1).await;
            let waited = open_for(&mut asked, asking).await;
            assert!(about(waited, idle), "after its answer: {waited:?}");
        }

        /// A message whose length arrived and whose rest does not come closes at the read wait,
        /// with an idle wait far longer.
        #[tokio::test]
        async fn a_message_whose_rest_does_not_come_closes_at_the_read_wait() {
            let address = listening(
                DnsService::new().with_zones(zones()),
                crate::testing::live_waits(of(5_000, 1_000, 5_000)),
            );
            let mut stream = tokio::net::TcpStream::connect(address).await.unwrap();
            // The read wait starts once the length is in, after this write.
            let start = tokio::time::Instant::now();
            stream.write_all(&100u16.to_be_bytes()).await.unwrap();
            stream.write_all(b"only a few bytes").await.unwrap();
            let waited = open_for(&mut stream, start).await;
            assert!(about(waited, Duration::from_millis(1_000)), "{waited:?}");
        }

        /// A client with a small receive window that asks for answers larger than the buffers of
        /// the kernel and stops reading closes at the write wait, counted as `write`, with an idle
        /// wait far longer. The tally reads the counter of this thread.
        #[test]
        fn a_client_that_stops_reading_closes_at_the_write_wait() {
            let tally = crate::testing::Tally::default();
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            let waited = metrics::with_local_recorder(&tally, || {
                runtime.block_on(async {
                    let address = listening(
                        DnsService::new().with_zones(big_zone(200)),
                        crate::testing::live_waits(of(30_000, 5_000, 1_000)),
                    );
                    let socket =
                        socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, None)
                            .unwrap();
                    socket.set_recv_buffer_size(4096).unwrap();
                    socket.set_nonblocking(true).unwrap();
                    let _ = socket.connect(&address.into());
                    let stream = std::net::TcpStream::from(socket);
                    let mut stream = tokio::net::TcpStream::from_std(stream).unwrap();
                    stream.writable().await.unwrap();
                    // The writer blocks after the first answers, so its wait starts after this.
                    let asked = tokio::time::Instant::now();
                    // A hundred answers of 50 KB each, far more than both buffers hold.
                    for id in 1..=100 {
                        let sent = tokio::time::timeout(
                            Duration::from_secs(1),
                            write_message(&mut stream, &big_query(id)),
                        )
                        .await;
                        if sent.is_err() {
                            break;
                        }
                    }
                    while tally.of(telemetry::TCP_TIMEOUTS, "kind", "write") == 0 {
                        assert!(
                            asked.elapsed() < Duration::from_secs(10),
                            "no write timeout"
                        );
                        tokio::time::sleep(Duration::from_millis(20)).await;
                    }
                    asked.elapsed()
                })
            });
            assert!(
                waited >= Duration::from_millis(700) && waited < Duration::from_secs(5),
                "{waited:?}"
            );
            assert_eq!(tally.of(telemetry::TCP_TIMEOUTS, "kind", "idle"), 0);
        }

        /// A revision of the waits reaches the next connection, not the one that runs: a
        /// connection accepted under an idle wait of 1 second, which an answered query proves,
        /// keeps it after the listener is given one of 3 seconds, and the next connection takes
        /// the new one.
        #[tokio::test]
        async fn a_revision_changes_the_next_connection_not_the_one_that_runs() {
            let live = crate::testing::live_waits(of(1_000, 5_000, 5_000));
            let address = listening(DnsService::new().with_zones(zones()), Arc::clone(&live));
            let mut running = tokio::net::TcpStream::connect(address).await.unwrap();
            // Each clock starts before its query, so before the server's, which starts after it
            // read the query.
            let running_since = tokio::time::Instant::now();
            answered(&mut running, 1).await;
            live.store(Arc::new(of(3_000, 5_000, 5_000)));
            let mut next = tokio::net::TcpStream::connect(address).await.unwrap();
            let next_since = tokio::time::Instant::now();
            answered(&mut next, 2).await;
            let (running, next) = tokio::join!(
                open_for(&mut running, running_since),
                open_for(&mut next, next_since)
            );
            assert!(
                about(running, Duration::from_millis(1_000)),
                "the running one: {running:?}"
            );
            assert!(
                about(next, Duration::from_millis(3_000)),
                "the next one: {next:?}"
            );
        }
    }

    /// A load balancer on loopback in front of the TCP listener, which names the client of each
    /// connection in a PROXY header.
    mod behind_a_load_balancer {
        use super::*;
        use crate::proxy::{Carrier, Header};
        use crate::testing::{proxy_v1, proxy_v2};

        /// `service` with `127.0.0.1` in `proxy_protocol_from`.
        fn listed(service: DnsService) -> DnsService {
            let running = service.settings();
            service.reload(
                tadoru_core::Revision::new(1),
                pipeline::Settings {
                    proxy_protocol_from: vec![dns_proto::IpNet::parse("127.0.0.1").unwrap()],
                    ..running
                },
            );
            service
        }

        /// A listener on a port the operating system chose, serving `service`.
        fn listening(service: DnsService) -> SocketAddr {
            let bound = bind("127.0.0.1:0".parse().unwrap()).unwrap();
            let address = bound.address();
            tokio::spawn(serve_bound(
                bound,
                service,
                1232,
                crate::testing::live_waits(Waits::DEFAULT),
            ));
            address
        }

        /// A header that names `client`, in version 2.
        fn naming(client: &str) -> Vec<u8> {
            proxy_v2(
                Header::Proxied {
                    source: SocketAddr::new(client.parse().unwrap(), 40000),
                    destination: "203.0.113.1:53".parse().unwrap(),
                },
                Carrier::Stream,
                b"",
            )
        }

        /// Connect, send `header` and then `query`, and read the answer. `None` where the
        /// server closed instead.
        async fn ask(address: SocketAddr, header: &[u8], query: &[u8]) -> Option<Vec<u8>> {
            let mut stream = tokio::net::TcpStream::connect(address).await.unwrap();
            stream.write_all(header).await.unwrap();
            write_message(&mut stream, query).await.ok()?;
            tokio::time::timeout(Duration::from_secs(5), read_message(&mut stream))
                .await
                .expect("the server neither answered nor closed")
                .ok()
        }

        /// The PROXY header keeps its own wait, `PROXY_HEADER_TIMEOUT`: under an idle wait of
        /// 300 ms, a listed source that sends its header after 800 ms is still read, and its query
        /// answered.
        #[tokio::test]
        async fn the_proxy_header_keeps_its_wait_under_a_short_idle_wait() {
            let bound = bind("127.0.0.1:0".parse().unwrap()).unwrap();
            let address = bound.address();
            let short = Waits {
                idle: Duration::from_millis(300),
                ..Waits::DEFAULT
            };
            tokio::spawn(serve_bound(
                bound,
                listed(DnsService::new().with_zones(zones())),
                1232,
                crate::testing::live_waits(short),
            ));
            let mut stream = tokio::net::TcpStream::connect(address).await.unwrap();
            tokio::time::sleep(Duration::from_millis(800)).await;
            stream.write_all(&naming("198.51.100.7")).await.unwrap();
            write_message(&mut stream, &query_bytes(7, b"\x07example\x04test\x00"))
                .await
                .unwrap();
            let answer = tokio::time::timeout(Duration::from_secs(5), read_message(&mut stream))
                .await
                .expect("the server neither answered nor closed")
                .expect("the header read was cut by the idle wait");
            assert_eq!(&answer[..2], &7u16.to_be_bytes());
        }

        /// The query of `example.test` with an EDNS Client Subnet option for `203.0.113.0/24`.
        fn with_subnet() -> Vec<u8> {
            let mut query = query_bytes(0x5151, b"\x07example\x04test\x00");
            query[11] = 1;
            query.extend_from_slice(&[0, 0, 41, 4, 208, 0, 0, 0, 0, 0, 11]);
            query.extend_from_slice(&[0, 8, 0, 7, 0, 1, 24, 0, 203, 0, 113]);
            query
        }

        /// The rows the query log holds once `want` arrived.
        fn rows(store: &query_log::TelemetryStore, want: usize) -> Vec<query_log::StoredRow> {
            for _ in 0..40 {
                let rows = store
                    .reader()
                    .unwrap()
                    .between(0, i64::MAX, None, 100)
                    .unwrap()
                    .rows;
                if rows.len() >= want {
                    return rows;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            panic!("the query log never held {want} rows");
        }

        /// A listed source with a valid header gets its answer, and the query log names the client
        /// the header named. One IPv4 client named as `198.51.100.7` and as `::ffff:198.51.100.7`
        /// is one client. With a subnet claim from it, which `ecs_trust` trusts, the subnet picks
        /// the client in both forms.
        #[tokio::test]
        async fn a_header_names_the_client_of_each_query() {
            let dir = tempfile::tempdir().unwrap();
            let telemetry =
                query_log::TelemetryStore::open(dir.path(), query_log::Retention::default())
                    .unwrap();
            telemetry.store.reload(
                query_log::Retention::default(),
                query_log::Privacy::STORE_ALL,
            );
            let mut clients = tadoru_core::Clients::default();
            let laptop = clients
                .add(
                    tadoru_core::ClientName::new("laptop").unwrap(),
                    tadoru_core::GroupId::DEFAULT,
                )
                .unwrap();
            clients
                .claim_address("198.51.100.7".parse().unwrap(), laptop)
                .unwrap();
            let branch = clients
                .add(
                    tadoru_core::ClientName::new("branch").unwrap(),
                    tadoru_core::GroupId::DEFAULT,
                )
                .unwrap();
            clients
                .claim_subnet(dns_proto::IpNet::parse("203.0.113.0/24").unwrap(), branch)
                .unwrap();
            let service = DnsService::new()
                .with_zones(zones())
                .with_query_log(telemetry.log.clone());
            let running = service.settings();
            service.reload(
                tadoru_core::Revision::new(1),
                pipeline::Settings {
                    clients: Arc::new(clients),
                    subnets: tadoru_core::SubnetPolicy::new(
                        None,
                        true,
                        vec![dns_proto::IpNet::parse("198.51.100.7").unwrap()],
                    ),
                    ..running
                },
            );
            let address = listening(listed(service));
            let plain = query_bytes(0x1234, b"\x07example\x04test\x00");
            let mapped = proxy_v1(Header::Proxied {
                source: "[::ffff:198.51.100.7]:40000".parse().unwrap(),
                destination: "[2001:db8::1]:53".parse().unwrap(),
            });
            for (header, query) in [
                (naming("198.51.100.7"), &plain),
                (mapped.clone(), &plain),
                (naming("198.51.100.7"), &with_subnet()),
                (mapped, &with_subnet()),
            ] {
                assert!(ask(address, &header, query).await.is_some(), "no answer");
            }
            let rows = rows(&telemetry.store, 4);
            assert!(
                rows.iter()
                    .all(|row| row.client == Some("198.51.100.7".parse().unwrap())),
                "a row named another client: {rows:?}"
            );
            let named = |name: &str| {
                rows.iter()
                    .filter(|row| row.client_name.as_deref() == Some(name))
                    .count()
            };
            assert_eq!(named("laptop"), 2, "{rows:?}");
            assert_eq!(named("branch"), 2, "{rows:?}");
        }

        /// A listed source that sends plain DNS, with no header, is closed with no answer, and
        /// counted under `missing`.
        #[test]
        fn a_listed_source_with_no_header_is_closed() {
            let tally = crate::testing::Tally::default();
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            metrics::with_local_recorder(&tally, || {
                runtime.block_on(async {
                    let address = listening(listed(DnsService::new().with_zones(zones())));
                    let plain = query_bytes(0x1234, b"\x07example\x04test\x00");
                    assert!(ask(address, b"", &plain).await.is_none(), "it was answered");
                });
            });
            assert_eq!(
                tally.of(telemetry::PROXY_HEADER_FAILURES, "reason", "missing"),
                1
            );
        }

        /// Each label of the two metrics, read once: the three versions of a header that was read,
        /// and the six reasons of one that was refused. Each input gives its own label and no
        /// other, so the totals match the counts of the cases.
        #[test]
        fn each_label_of_the_two_metrics_is_counted_once() {
            let tally = crate::testing::Tally::default();
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            let signature = &proxy_v2(Header::Local, Carrier::Stream, b"")[..12];
            let mut unsupported = signature.to_vec();
            unsupported.extend([0x31, 0x11, 0x00, 0x00]);
            let mut too_long = signature.to_vec();
            too_long.extend([0x21, 0x11]);
            too_long.extend(497u16.to_be_bytes());
            let read = [
                proxy_v1(Header::Proxied {
                    source: "198.51.100.7:40000".parse().unwrap(),
                    destination: "203.0.113.1:53".parse().unwrap(),
                }),
                naming("198.51.100.7"),
                proxy_v2(Header::Local, Carrier::Stream, b""),
            ];
            let refused = [
                // The peer closed before the first octet.
                Vec::new(),
                // The peer closed in the middle of a header.
                b"PROXY TCP4 198.51".to_vec(),
                unsupported,
                too_long,
            ];
            metrics::with_local_recorder(&tally, || {
                runtime.block_on(async {
                    let client = crate::testing::peer("203.0.113.1:40000");
                    let deadline = || tokio::time::Instant::now() + Duration::from_secs(5);
                    for input in &read {
                        let mut stream = input.as_slice();
                        let header = read_proxy_header(&mut stream, deadline(), client).await;
                        assert!(header.is_some(), "{input:?}");
                    }
                    for input in &refused {
                        let mut stream = input.as_slice();
                        let header = read_proxy_header(&mut stream, deadline(), client).await;
                        assert!(header.is_none(), "{input:?}");
                    }
                    // A peer that keeps the connection open and sends nothing.
                    let (_open, mut silent) = tokio::io::duplex(64);
                    let soon = tokio::time::Instant::now() + Duration::from_millis(50);
                    assert!(read_proxy_header(&mut silent, soon, client).await.is_none());
                    // A header from a source outside the list.
                    let address = listening(DnsService::new().with_zones(zones()));
                    let plain = query_bytes(0x1234, b"\x07example\x04test\x00");
                    let unlisted = ask(address, &naming("198.51.100.7"), &plain).await;
                    assert!(unlisted.is_none(), "an unlisted header was answered");
                });
            });
            for version in ["1", "2", "local"] {
                assert_eq!(
                    tally.of(telemetry::PROXY_HEADERS, "version", version),
                    1,
                    "{version}"
                );
            }
            assert_eq!(tally.total(telemetry::PROXY_HEADERS), 3);
            for reason in [
                "missing",
                "malformed",
                "unsupported",
                "too_long",
                "timeout",
                "untrusted",
            ] {
                assert_eq!(
                    tally.of(telemetry::PROXY_HEADER_FAILURES, "reason", reason),
                    1,
                    "{reason}"
                );
            }
            assert_eq!(tally.total(telemetry::PROXY_HEADER_FAILURES), 6);
        }

        /// A connection from a source outside the list that starts with a header is closed with no
        /// answer, and counted under `untrusted`. A plain query from that source is answered.
        #[test]
        fn a_header_from_an_unlisted_source_is_closed() {
            let tally = crate::testing::Tally::default();
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            metrics::with_local_recorder(&tally, || {
                runtime.block_on(async {
                    let address = listening(DnsService::new().with_zones(zones()));
                    let plain = query_bytes(0x1234, b"\x07example\x04test\x00");
                    assert!(
                        ask(address, &naming("198.51.100.7"), &plain)
                            .await
                            .is_none()
                    );
                    assert!(ask(address, b"", &plain).await.is_some(), "plain DNS");
                });
            });
            assert_eq!(
                tally.of(telemetry::PROXY_HEADER_FAILURES, "reason", "untrusted"),
                1
            );
        }

        /// A source outside the list that sends one octet and stops is closed at the idle timeout,
        /// whether the octet could start a header or not. The peek is bounded by the clock, and
        /// the connection loop adds no second wait.
        #[tokio::test]
        async fn one_octet_and_silence_is_closed_at_the_idle_timeout() {
            let address = listening(DnsService::new().with_zones(zones()));
            let waited = |first: &'static [u8]| async move {
                let mut stream = tokio::net::TcpStream::connect(address).await.unwrap();
                let start = tokio::time::Instant::now();
                stream.write_all(first).await.unwrap();
                let mut rest = Vec::new();
                let _ = tokio::time::timeout(
                    Waits::DEFAULT.idle * 3,
                    tokio::io::AsyncReadExt::read_to_end(&mut stream, &mut rest),
                )
                .await
                .expect("the connection was held past three idle timeouts");
                start.elapsed()
            };
            let (zero, p) = tokio::join!(waited(b"\x00"), waited(b"P"));
            for (first, waited) in [("0x00", zero), ("P", p)] {
                assert!(
                    waited >= Waits::DEFAULT.idle
                        && waited < Waits::DEFAULT.idle + Duration::from_secs(1),
                    "{first} closed after {waited:?}"
                );
            }
        }

        /// A load balancer that sends nothing is closed at 10 seconds, and counted under `timeout`.
        #[test]
        fn a_listed_source_that_sends_nothing_is_closed_at_ten_seconds() {
            let tally = crate::testing::Tally::default();
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .start_paused(true)
                .build()
                .unwrap();
            metrics::with_local_recorder(&tally, || {
                runtime.block_on(async {
                    let (mut client, mut server) = tokio::io::duplex(1024);
                    let start = tokio::time::Instant::now();
                    let read = read_proxy_header(
                        &mut server,
                        start + PROXY_HEADER_TIMEOUT,
                        crate::testing::peer("127.0.0.1:40000"),
                    )
                    .await;
                    assert_eq!(read, None);
                    assert_eq!(start.elapsed(), Duration::from_secs(10));
                    drop(client.write_all(b"").await);
                });
            });
            assert_eq!(
                tally.of(telemetry::PROXY_HEADER_FAILURES, "reason", "timeout"),
                1
            );
        }

        /// The per-client cap counts the client each header names and never the load balancer: 20
        /// clients behind it, each in a prefix of its own, hold 20 connections under a cap of 1
        /// each, and a second connection for one of them is refused.
        #[tokio::test]
        async fn the_client_cap_counts_the_named_client() {
            let service = DnsService::new().with_zones(zones());
            let running = service.settings();
            service.reload(
                tadoru_core::Revision::new(1),
                pipeline::Settings {
                    rates: tadoru_core::RateLimits::off().with_connections(1),
                    ..running
                },
            );
            let address = listening(listed(service));
            let plain = query_bytes(0x1234, b"\x07example\x04test\x00");
            let mut held = Vec::new();
            for client in 1..=20 {
                let mut stream = tokio::net::TcpStream::connect(address).await.unwrap();
                stream
                    .write_all(&naming(&format!("198.51.{client}.7")))
                    .await
                    .unwrap();
                write_message(&mut stream, &plain).await.unwrap();
                assert!(
                    read_message(&mut stream).await.is_ok(),
                    "client {client} was refused"
                );
                held.push(stream);
            }
        }

        /// The client the header names is charged: under a cap of 1, a second connection that names
        /// the same client is closed while the first one is open, and another client still gets in.
        #[tokio::test]
        async fn a_second_connection_of_one_named_client_is_refused() {
            let service = DnsService::new().with_zones(zones());
            let running = service.settings();
            service.reload(
                tadoru_core::Revision::new(1),
                pipeline::Settings {
                    rates: tadoru_core::RateLimits::off().with_connections(1),
                    ..running
                },
            );
            let address = listening(listed(service));
            let plain = query_bytes(0x1234, b"\x07example\x04test\x00");
            let mut first = tokio::net::TcpStream::connect(address).await.unwrap();
            first.write_all(&naming("198.51.100.7")).await.unwrap();
            write_message(&mut first, &plain).await.unwrap();
            assert!(read_message(&mut first).await.is_ok());
            assert!(
                ask(address, &naming("198.51.100.7"), &plain)
                    .await
                    .is_none(),
                "a second connection of one client passed its cap"
            );
            assert!(
                ask(address, &naming("203.0.113.9"), &plain).await.is_some(),
                "another client was refused"
            );
        }

        /// A stream that counts the octets it hands to its reader, so a test knows how far a read got.
        struct Counting<R> {
            inner: R,
            read: Arc<std::sync::atomic::AtomicUsize>,
        }

        impl<R: AsyncRead + Unpin> AsyncRead for Counting<R> {
            fn poll_read(
                mut self: std::pin::Pin<&mut Self>,
                context: &mut std::task::Context<'_>,
                buffer: &mut tokio::io::ReadBuf<'_>,
            ) -> std::task::Poll<io::Result<()>> {
                let before = buffer.filled().len();
                let polled = std::pin::Pin::new(&mut self.inner).poll_read(context, buffer);
                let taken = buffer.filled().len() - before;
                self.read
                    .fetch_add(taken, std::sync::atomic::Ordering::SeqCst);
                polled
            }
        }

        /// A revision removes the load balancer while its header is read. The connection task
        /// waits in the middle of the header when the revision lands, and the header then charges
        /// nobody and admits nothing, so the connection closes before the first query. An
        /// in-memory stream that counts what it hands over shows that the task took the first 8
        /// octets before the revision, with no timing to rely on.
        #[tokio::test(flavor = "current_thread")]
        async fn a_revision_during_the_header_read_closes_the_connection() {
            let service = DnsService::new().with_zones(zones());
            let running = service.settings();
            service.reload(
                tadoru_core::Revision::new(1),
                pipeline::Settings {
                    rates: tadoru_core::RateLimits::off().with_connections(1),
                    ..running
                },
            );
            let service = listed(service);
            let (mut client, server) = tokio::io::duplex(1024);
            let read = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let mut server = Counting {
                inner: server,
                read: Arc::clone(&read),
            };
            let slots = Arc::new(Semaphore::new(1));
            let mut admission = Admission::new(
                pipeline::rate::Permit::uncounted_connection(),
                Arc::clone(&slots).try_acquire_owned().unwrap(),
                "tcp",
            );
            let reading = service.clone();
            let task = tokio::spawn(async move {
                relay(
                    &mut server,
                    &mut admission,
                    &reading,
                    crate::testing::peer("127.0.0.1:40000"),
                    tokio::time::Instant::now() + PROXY_HEADER_TIMEOUT,
                )
                .await
            });
            let header = naming("198.51.100.7");
            client.write_all(&header[..8]).await.unwrap();
            // The task takes the 8 octets and waits in the read for the rest of the fixed part.
            tokio::time::timeout(Duration::from_secs(5), async {
                while read.load(std::sync::atomic::Ordering::SeqCst) < 8 {
                    assert!(!task.is_finished(), "the relay ended before the header");
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("the relay never took the first 8 octets");
            assert!(!task.is_finished(), "the read did not wait for the header");
            let running = service.settings();
            service.reload(
                tadoru_core::Revision::new(2),
                pipeline::Settings {
                    proxy_protocol_from: Vec::new(),
                    ..running
                },
            );
            client.write_all(&header[8..]).await.unwrap();
            assert_eq!(task.await.unwrap(), None, "the relay was admitted");
            assert!(
                service.admits_connection("198.51.100.7".parse().unwrap()),
                "the revoked relay spent the named client's budget"
            );
        }
    }

    /// Send one query on `stream` and read the answer, or `None` where the connection closed.
    async fn exchange(stream: &mut tokio::net::TcpStream) -> Option<Vec<u8>> {
        let query = query_bytes(0x5566, b"\x07example\x04test\x00");
        let mut framed = u16::try_from(query.len()).unwrap().to_be_bytes().to_vec();
        framed.extend_from_slice(&query);
        stream.write_all(&framed).await.ok()?;
        let mut length = [0u8; 2];
        stream.read_exact(&mut length).await.ok()?;
        let mut answer = vec![0u8; usize::from(u16::from_be_bytes(length))];
        stream.read_exact(&mut answer).await.ok()?;
        Some(answer)
    }

    /// A connection whose peer is in the mapped form is closed at the accept and counted, and a
    /// stream handed to `serve_stream` from such a peer the same, before the connection cap. The
    /// listener is a test socket of both families, so a connection from 127.0.0.1 arrives as
    /// `::ffff:127.0.0.1`. A connection from `::1` to it is the control. The cap of one connection
    /// is full for both mapped addresses first, so a drop after the cap would count nothing.
    #[test]
    fn a_peer_in_the_mapped_form_is_closed_and_counted() {
        if !crate::testing::ipv6_loopback() {
            return;
        }
        let tally = crate::testing::Tally::default();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        metrics::with_local_recorder(&tally, || {
            runtime.block_on(async {
                let listener =
                    std::net::TcpListener::from(crate::testing::dual_stack(socket2::Type::STREAM));
                listener.set_nonblocking(true).unwrap();
                socket2::SockRef::from(&listener).listen(8).unwrap();
                let address = listener.local_addr().unwrap();
                let handle = crate::handle::Tcp::of(&socket2::SockRef::from(&listener), 8).unwrap();
                let bound = Bound {
                    address,
                    listener,
                    handle,
                };
                let service = DnsService::new();
                service.reload(
                    tadoru_core::Revision::new(1),
                    pipeline::Settings {
                        zones: zones(),
                        rates: tadoru_core::RateLimits::off().with_connections(1),
                        ..pipeline::Settings::default()
                    },
                );
                let full = |text: &str| service.admit_connection(text.parse().unwrap()).unwrap();
                let _held = [full("::ffff:127.0.0.1"), full("::ffff:192.0.2.1")];
                let _serving = tokio::spawn(serve_bound(
                    bound,
                    service.clone(),
                    1232,
                    crate::testing::live_waits(Waits::DEFAULT),
                ));

                let mut native = tokio::net::TcpStream::connect(("::1", address.port()))
                    .await
                    .unwrap();
                assert!(
                    exchange(&mut native).await.is_some(),
                    "the control got no answer"
                );
                let mut mapped = tokio::net::TcpStream::connect(("127.0.0.1", address.port()))
                    .await
                    .unwrap();
                assert_eq!(
                    exchange(&mut mapped).await,
                    None,
                    "the mapped peer was answered"
                );
                assert_eq!(tally.of(telemetry::FORGED_PEERS, "transport", "tcp"), 1);

                let (_client, server) = tokio::io::duplex(1024);
                let forged = "[::ffff:192.0.2.1]:53535".parse().unwrap();
                let arrived_on = "192.0.2.53:53".parse().unwrap();
                serve_stream(server, forged, arrived_on, service, 1232)
                    .await
                    .unwrap();
                assert_eq!(tally.of(telemetry::FORGED_PEERS, "transport", "tcp"), 2);
            });
        });
    }
}
