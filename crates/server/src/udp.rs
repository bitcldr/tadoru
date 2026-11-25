//! The UDP transport.
//!
//! One datagram carries one query, and one datagram carries its answer. There is
//! no connection and no state between packets, which is what makes UDP fast and
//! what makes it the vector every later defense guards.

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use metrics::{Counter, counter};
use pipeline::telemetry;
use pipeline::{DnsService, QueryContext, Response, Transport};
use socket2::{Protocol, Type};

use crate::handle::{Applied, Buffers, Direction, Outcome};
use tokio::net::UdpSocket;
use tokio::sync::Semaphore;
use tracing::{Instrument, debug, trace_span, warn};

/// Largest datagram we accept.
///
/// The buffer holds one byte more, so a datagram of exactly this size still
/// shows as oversized. The kernel discards whatever does not fit, and a cut
/// datagram whose first bytes happen to parse is a message we never received.
/// An answer to it answers something the peer did not send, so an oversized
/// datagram is dropped instead.
///
/// 4096 is above every payload size a real client advertises. The binary passes it to each
/// listener as the cap of an answer, which `edns_answer_payload` lowers per query.
pub const MAX_DATAGRAM: u16 = 4096;

/// [`MAX_DATAGRAM`] as a length of a buffer.
const DATAGRAM: usize = MAX_DATAGRAM as usize;

/// How long one answer can take to leave.
///
/// A full local send buffer must not stop this worker serving everyone else on
/// its socket.
const SEND_TIMEOUT: Duration = Duration::from_secs(2);

/// How many queries one worker will have in flight at once.
///
/// A forwarded query waits up to three seconds, so answering every query inline would let one slow
/// lookup stall every other query on that socket, including the ones this server answers from its
/// own data.
///
/// The bound is what stops that becoming the opposite problem. Without it a
/// flood spawns a task per datagram, which is memory an attacker chooses the
/// size of. At the bound the worker stops reading and the pressure stays in the
/// kernel's receive queue, where it belongs.
const MAX_IN_FLIGHT: usize = 256;

/// How often the drop counter of the kernel is read for each socket.
///
/// The counter moves when a receive queue is full, which is a slow trouble, not a per-query event.
/// A read of the tables of the kernel walks every UDP socket on the host, so a few seconds is
/// often enough.
#[cfg(target_os = "linux")]
const KERNEL_DROPS_EVERY: Duration = Duration::from_secs(10);

/// What one worker counts about the datagrams it reads.
///
/// The handles are made once, when the worker starts, so a datagram costs an atomic add and no
/// lookup of a name or a label. The labels are the address of the listener and the number of the
/// worker among those of that address, so two workers of one address, and two addresses with a
/// worker 0 each, are four series.
struct Counters {
    /// Every datagram the worker read, before it checked anything.
    received: Counter,
    /// A datagram past [`MAX_DATAGRAM`].
    oversized: Counter,
    /// A datagram whose PROXY header was refused, or whose client no rule can name.
    proxy_header: Counter,
    /// A datagram the pipeline answered with silence.
    silent: Counter,
    /// A datagram whose source is in the mapped form, which [`crate::peer_of`] also counts.
    forged: Counter,
}

impl Counters {
    fn new(address: SocketAddr, worker: usize) -> Self {
        let address = address.to_string();
        let worker = worker.to_string();
        let dropped = |reason: &'static str| {
            counter!(
                telemetry::UDP_DROPPED,
                "address" => address.clone(),
                "worker" => worker.clone(),
                "reason" => reason
            )
        };
        Self {
            received: counter!(
                telemetry::UDP_DATAGRAMS,
                "address" => address.clone(),
                "worker" => worker.clone()
            ),
            oversized: dropped("oversized"),
            proxy_header: dropped("proxy_header"),
            silent: dropped("silent"),
            forged: dropped("forged"),
        }
    }
}

/// Run the UDP listener until the task is cancelled.
///
/// `workers` sockets bind to the same address. The kernel spreads arriving
/// datagrams across them, so the workers never contend on one socket and no
/// user-space lock stands in the path.
///
/// A wildcard address is refused. See [`reject_wildcard`] for the reason.
pub async fn serve(
    address: SocketAddr,
    service: DnsService,
    max_udp_payload: u16,
    workers: usize,
) -> io::Result<()> {
    serve_bound(bind_all(address, workers)?, service, max_udp_payload).await
}

/// Sockets bound to one address, not yet serving.
///
/// Binding is the part that fails, and it fails for reasons that are facts about
/// the machine rather than about the configuration: something else holds the
/// port, or the address is not on this host. A generation that changes the
/// listeners binds them **before** it is published, so the failure lands while
/// nothing has changed yet.
#[derive(Debug)]
pub struct Bound {
    address: SocketAddr,
    /// Held as the standard library's sockets, not tokio's. Turning one into a
    /// tokio socket registers it with the reactor, and there is no reactor on
    /// the thread that binds: the caller is the configuration write path, which
    /// runs on its own thread and holds a lock. [`serve_bound`] converts them.
    sockets: Vec<std::net::UdpSocket>,
    /// A handle on each socket, in the order of `sockets`, which the listener holds while it serves.
    handles: Vec<crate::handle::Udp>,
    /// What the bind set on the buffers of each socket, in the same order, which the commit that
    /// serves the sockets reports.
    applied: Vec<Applied>,
}

impl Bound {
    /// The address the sockets are actually on.
    ///
    /// Read back from the socket rather than kept from the request, so a
    /// configured port of zero reports the port the operating system chose. The
    /// configuration refuses port zero; a test uses it.
    pub fn address(&self) -> SocketAddr {
        self.address
    }

    /// A handle on the socket of each worker, which keeps the buffers of its bind as its defaults.
    pub fn handles(&self) -> &[crate::handle::Udp] {
        &self.handles
    }

    /// What the bind set on the buffers of each socket, for the warning lines of the commit that
    /// serves them. Empty of outcomes where the bind set no buffer.
    pub fn applied(&self) -> &[Applied] {
        &self.applied
    }
}

/// Bind every worker's socket, and serve on none of them yet.
///
/// Synchronous, because the caller is the configuration write path and it holds
/// a lock rather than an async runtime.
///
/// A wildcard address is refused. See [`reject_wildcard`] for the reason.
pub fn bind_all(address: SocketAddr, workers: usize) -> io::Result<Bound> {
    bind_all_with(&address.into(), workers, Buffers::KERNEL)
}

/// [`bind_all`] for `entry`, bound to its device where it names one, with the buffers of `buffers`
/// set on each socket after its handle has read the defaults and before its bind. What each set
/// gave stays in the [`Bound`], and the commit that serves it writes the lines and the gauge, so a
/// candidate that never serves says nothing.
pub fn bind_all_with(
    entry: &tadoru_core::ListenEntry,
    workers: usize,
    buffers: Buffers,
) -> io::Result<Bound> {
    reject_wildcard(entry.address())?;
    let workers = workers.max(1);

    // Every socket binds before any worker starts, so a bind failure is
    // reported rather than leaving the listener half up.
    let mut sockets = Vec::with_capacity(workers);
    let mut handles = Vec::with_capacity(workers);
    let mut applied = Vec::with_capacity(workers);
    let (first, handle, given) = bind(entry, workers > 1, buffers)?;
    // Read back from the first socket, so a requested port of zero becomes the
    // port the operating system chose. Every other socket binds to that port
    // rather than to the request, or a request for port zero would put each
    // worker on a port of its own. One of those workers would then answer at an
    // address `Bound::address` never named, and a worker reports its own address
    // as the one a query arrived on.
    let address = first.local_addr()?;
    // The other workers take the entry with that port, and keep its device. Not the address that
    // the socket gives back: the kernel names the device of a link-local address there as its
    // scope, and a scope with a device is refused.
    let mut rest = entry.address();
    rest.set_port(address.port());
    let rest = tadoru_core::ListenEntry::new(rest, entry.device().cloned());
    sockets.push(first);
    handles.push(handle);
    applied.push(given);
    for _ in 1..workers {
        let (socket, handle, given) = bind(&rest, workers > 1, buffers)?;
        sockets.push(socket);
        handles.push(handle);
        applied.push(given);
    }
    Ok(Bound {
        address,
        sockets,
        handles,
        applied,
    })
}

/// Set each buffer that `buffers` names on the socket of `handle`, and answer what each gave.
pub(crate) fn set_buffers(handle: &crate::handle::Udp, buffers: Buffers) -> Applied {
    Direction::BOTH.map(|direction| {
        let asked = buffers.of(direction)?;
        Some(Outcome::of(handle.apply_buffer(direction, Some(asked))))
    })
}

/// Serve on sockets that are already bound.
pub async fn serve_bound(
    bound: Bound,
    service: DnsService,
    max_udp_payload: u16,
) -> io::Result<()> {
    // The handles live as long as the workers, so the sockets close when this listener ends, and
    // the weak handles of the running listener have nothing to upgrade after it.
    let Bound {
        address,
        sockets,
        handles: _handles,
        ..
    } = bound;
    let workers = sockets.len();

    let mut running = tokio::task::JoinSet::new();
    #[cfg(target_os = "linux")]
    let kernel = kernel_drops::inodes(&sockets);
    for (number, socket) in sockets.into_iter().enumerate() {
        // Registered with the reactor here, inside the runtime, which is the
        // reason `Bound` holds the standard library's socket.
        let socket = UdpSocket::from_std(socket)?;
        let service = service.clone();
        running.spawn(async move { worker(socket, service, max_udp_payload, number).await });
    }

    // Held until this function ends, and a `JoinSet` aborts what it holds when it drops. The
    // sampler is not a worker: it ends no listener, and the loop below waits for a worker alone.
    #[cfg(target_os = "linux")]
    let _sampler = {
        let mut sampler = tokio::task::JoinSet::new();
        sampler.spawn(sample_kernel_drops(address, kernel));
        sampler
    };

    debug!(%address, workers, "UDP listener started");

    // One worker stopping means this address is served by fewer workers than it
    // promises, and a lost worker is invisible from outside. The listener ends,
    // and the caller decides what that means.
    listener_end(running.join_next().await)
}

/// What the first worker of a listener that ended gives: its own result, or an error that names the
/// task that ended by its id and how it ended, never by the message of a panic.
fn listener_end(joined: Option<Result<io::Result<()>, tokio::task::JoinError>>) -> io::Result<()> {
    match joined {
        Some(Ok(result)) => result,
        Some(Err(error)) => Err(io::Error::other(format!(
            "a UDP worker ended: {}",
            ended(&error)
        ))),
        None => Ok(()),
    }
}

/// Refuse a wildcard address until we can answer from the right one.
///
/// A wildcard bind takes every address on the host. When the answer goes out,
/// the kernel picks its source address by route, and on a host with several
/// addresses that can differ from the address the query arrived at. The client
/// checks the source and drops the answer, so queries fail and nothing reports
/// an error.
///
/// The fix is to read the destination with `recvmsg` and `IP_PKTINFO`, then send
/// with `sendmsg`. Tokio exposes neither, the option name differs between Linux
/// and macOS, and this workspace denies unsafe code, so it needs a dependency
/// and platform-specific work. Until then, refusing is honest: a startup error
/// that names the problem beats queries that vanish.
fn reject_wildcard(address: SocketAddr) -> io::Result<()> {
    // `::ffff:0.0.0.0` is the IPv4 wildcard written as an IPv6 address, and `is_unspecified`
    // answers no to it because it is not `::`. The configuration reader refuses all three
    // spellings, and this is the guard at the socket, so it asks the same question. Found by
    // review.
    let mapped_wildcard = match address.ip() {
        IpAddr::V4(_) => false,
        IpAddr::V6(ip) => ip.to_ipv4_mapped().is_some_and(|ip| ip.is_unspecified()),
    };
    if !address.ip().is_unspecified() && !mapped_wildcard {
        return Ok(());
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidInput,
        format!(
            "refusing to listen on the wildcard address {address}. \
             On a host with several addresses the answer can leave from an \
             address the client did not ask, and the client drops it. \
             Name each address to listen on instead."
        ),
    ))
}

/// Bind one socket that shares the address with its siblings.
///
/// With `share_address`, `SO_REUSEPORT` lets several sockets hold one address.
/// Linux hashes each datagram's flow to one of them. macOS spreads them less
/// evenly, which is accepted, because it is a development platform and Linux is
/// the performance target.
///
/// That option also lets another process on the same host, running as the same user, join the group
/// and receive some of our traffic. No socket option prevents it. Two things limit the exposure.
/// The option is asked for only when more than one worker needs it. Beyond that the protection is
/// at the host: run the server as its own user and let nothing else run as that user. The packaging
/// owns that part.
///
/// The handle comes before any option of a buffer, so it keeps the buffers that the kernel gave.
fn bind(
    entry: &tadoru_core::ListenEntry,
    share_address: bool,
    buffers: Buffers,
) -> io::Result<(std::net::UdpSocket, crate::handle::Udp, Applied)> {
    let socket = crate::listening_socket(entry, Type::DGRAM, Protocol::UDP)?;
    let handle = crate::handle::Udp::of(&socket)?;
    // After the handle, which keeps the defaults of the kernel, and before the bind.
    let given = set_buffers(&handle, buffers);

    // Asked for only when several workers share the address. A single worker
    // needs no sharing, and a socket that does not share cannot be joined, so
    // the smallest deployment carries none of the risk described above.
    if share_address {
        socket.set_reuse_address(true)?;
        socket.set_reuse_port(true)?;
    }

    socket.set_nonblocking(true)?;
    crate::device::bind(&socket, entry)?;
    Ok((socket.into(), handle, given))
}

/// The DNS message of one datagram from `client`, and what its PROXY header said, or `None` where
/// the datagram is dropped.
///
/// From a listed source the datagram must start with a header, which takes `Carrier::Datagram`:
/// a version 1 header and a version 2 header for `STREAM` are refused. The answer goes back to the
/// peer, the load balancer, with no header, because the load balancer knows its client. From any
/// other source a datagram that starts with a header is dropped and counted under `untrusted`, so
/// a load balancer missing from the list gets no FORMERR back. An answer to bad data from a load
/// balancer helps nobody, so a refused header is dropped with no answer too.
fn unwrap_relay<'a>(
    datagram: &'a [u8],
    client: pipeline::PeerAddress,
    service: &DnsService,
) -> Option<(&'a [u8], crate::tcp::Relayed)> {
    use metrics::counter;
    use pipeline::telemetry;
    if !service.expects_proxy_header(client.ip()) {
        if crate::proxy::start(datagram) == crate::proxy::Start::Header {
            debug!(%client, "dropped a datagram: a PROXY header from a source outside the list");
            counter!(telemetry::PROXY_HEADER_FAILURES, "reason" => "untrusted").increment(1);
            return None;
        }
        return Some((datagram, crate::tcp::Relayed::default()));
    }
    let refused = match crate::proxy::read(datagram, crate::proxy::Carrier::Datagram) {
        Ok(crate::proxy::Read::Complete { header, length }) => {
            let version = match (header, datagram.first()) {
                (crate::proxy::Header::Local, _) => "local",
                (_, Some(b'P')) => "1",
                _ => "2",
            };
            counter!(telemetry::PROXY_HEADERS, "version" => version).increment(1);
            let client_address = match header {
                crate::proxy::Header::Proxied { source, .. } => Some(source.ip()),
                crate::proxy::Header::Local => None,
            };
            let relayed = crate::tcp::Relayed {
                proxy_header: true,
                client_address,
            };
            return Some((&datagram[length..], relayed));
        }
        // A datagram arrives whole, so a header that wants more octets was cut short.
        Ok(crate::proxy::Read::Incomplete { .. }) => match datagram.is_empty() {
            true => "missing",
            false => "malformed",
        },
        Err(refusal) => refusal.label(),
    };
    debug!(%client, reason = refused, "dropped a datagram: its PROXY header was refused");
    counter!(telemetry::PROXY_HEADER_FAILURES, "reason" => refused).increment(1);
    None
}

/// Publish the drop counter of the kernel for each worker socket, now and every
/// [`KERNEL_DROPS_EVERY`] after.
///
/// `sockets` pairs the number of each worker with the inode of its socket. The number of the
/// kernel is 32 bits wide and wraps, so the metric adds what it grew by since the last read and
/// does not take the number itself (`/proc/net/udp`, Linux only). A series exists only for a
/// socket whose row was found. A listener that ends loses what the kernel dropped since the last
/// read, which is up to [`KERNEL_DROPS_EVERY`].
#[cfg(target_os = "linux")]
async fn sample_kernel_drops(address: SocketAddr, sockets: Vec<(usize, u64)>) {
    let address = address.to_string();
    let mut watched: Vec<kernel_drops::Watched> = sockets
        .into_iter()
        .map(|(number, inode)| kernel_drops::Watched::new(number, inode))
        .collect();
    if watched.is_empty() {
        return;
    }
    let mut unreadable_said = false;
    let mut tick = tokio::time::interval(KERNEL_DROPS_EVERY);
    loop {
        tick.tick().await;
        // The files are small and held in memory by the kernel, but a read of them is a blocking
        // call that walks every UDP socket of the host. It does not run on a worker thread of the
        // runtime.
        let Ok(tables) = tokio::task::spawn_blocking(kernel_drops::read_tables).await else {
            return;
        };
        if tables.is_empty() && !std::mem::replace(&mut unreadable_said, true) {
            debug!(%address, "no table of UDP sockets reads, so there is no drop counter of the kernel");
        }
        for socket in &mut watched {
            socket.publish(&address, &tables);
        }
    }
}

/// Read, hand the query to a task, and do it again.
///
/// A forwarded query waits up to three seconds, so one slow lookup would hold every other query on
/// this socket. Each query runs in its own task, at the cost of one copy of the datagram and one
/// task per query. The number in flight is bounded, and the bound is what keeps a flood from
/// turning into memory.
async fn worker(
    socket: UdpSocket,
    service: DnsService,
    max_udp_payload: u16,
    number: usize,
) -> io::Result<()> {
    // The same for every datagram this worker reads, because the socket is bound
    // to one address and a wildcard bind is refused. A wildcard socket would need
    // the destination address of each datagram from the kernel, which nothing here
    // reads.
    let arrived_on = socket.local_addr()?;
    let counters = Counters::new(arrived_on, number);
    // One byte more than the limit, so a datagram that fills the buffer is
    // recognized as oversized rather than silently cut. A datagram from a load balancer carries a
    // PROXY header in front of its DNS message, so the buffer has room for the largest header too.
    let mut query = vec![0u8; DATAGRAM + crate::proxy::LONGEST + 1];
    let socket = Arc::new(socket);
    let in_flight = Arc::new(Semaphore::new(MAX_IN_FLIGHT));
    // The query tasks belong to this worker. A `JoinSet` aborts what it holds
    // when it is dropped, so a cancelled worker takes its queries with it.
    // Detached tasks would keep the socket alive through their `Arc` and go on
    // answering after the server was told to stop, which also delays the rebind
    // that a restart needs.
    let mut queries = tokio::task::JoinSet::new();
    let mut failures = crate::Failures::default();

    loop {
        // The permit is taken before the read, not after. Reading first and then
        // waiting for a permit would leave the datagram in hand with nowhere to
        // put it, so the queue would grow in this process instead of in the
        // kernel, where the pressure belongs.
        let Ok(permit) = Arc::clone(&in_flight).acquire_owned().await else {
            return Ok(()); // The semaphore is closed, so this worker is done.
        };

        // `reply_to` is the address the kernel gave, which the answer goes back to on this socket,
        // and nothing else reads it. Every rule reads `peer`.
        let (len, reply_to) = match socket.recv_from(&mut query).await {
            Ok(received) => {
                failures.cleared();
                counters.received.increment(1);
                received
            }
            // The socket stays open, whatever the error was. ICMP from an earlier
            // reply arrives here and says nothing about the next datagram, and a
            // machine out of buffers clears when something else finishes.
            // Returning ends the process (`main.rs`), so a flood that filled the
            // buffers used to stop the server rather than slow it.
            Err(error) => {
                failures.absorb("udp", &error).await;
                continue;
            }
        };

        let Some(peer) = crate::peer_of(reply_to, "udp") else {
            counters.forged.increment(1);
            continue;
        };
        // A source in `proxy_protocol_from` puts a PROXY header in front of each datagram, and a
        // source outside it never has one read.
        let Some((dns, relayed)) = unwrap_relay(&query[..len], peer, &service) else {
            counters.proxy_header.increment(1);
            continue;
        };
        if dns.len() > DATAGRAM {
            debug!(client = %peer, len, "dropped an oversized datagram");
            counters.oversized.increment(1);
            continue;
        }

        let mut context = QueryContext {
            client: peer,
            arrived_on,
            transport: Transport::Udp,
            max_udp_payload,
            received_at: std::time::Instant::now(),
            client_address: None,
            relays: pipeline::Relays::Ip {
                proxy_header: relayed.proxy_header,
                http: None,
            },
            gate: None,
        };
        // The reader refused a source that no client rule can name, so this holds.
        if let Some(address) = relayed.client_address {
            let Some(claimed) = context.with_client_address(address) else {
                counters.proxy_header.increment(1);
                continue;
            };
            context = claimed;
        }

        // The query is copied because the task outlives this iteration and the
        // read buffer is reused by the next one. One allocation per query is
        // the price of not blocking the worker, and a pool would remove it once
        // a measurement says it matters.
        let bytes = dns.to_vec();
        let socket = Arc::clone(&socket);
        let service = service.clone();
        let silent = counters.silent.clone();

        // A span, not a log line. One line per query is a denial of service this
        // server performs on itself, so the detail sits at trace level and the
        // numbers live in metrics. The span follows the query across every await
        // point inside the pipeline.
        // Finished tasks are reaped here rather than awaited. Without this the
        // set grows for the life of the worker, which is the leak a `JoinSet`
        // introduces if nothing ever takes from it.
        while queries.try_join_next().is_some() {}

        queries.spawn(
            answer_datagram(Datagram {
                service,
                socket,
                bytes,
                context,
                reply_to,
                peer,
                silent,
                permit,
            })
            .instrument(trace_span!("query", client = %peer, transport = "udp")),
        );
    }
}

/// What the task of one datagram holds.
struct Datagram {
    service: DnsService,
    socket: Arc<UdpSocket>,
    /// The query, copied out of the buffer of the worker.
    bytes: Vec<u8>,
    context: QueryContext,
    /// Where the answer goes, which the kernel gave.
    reply_to: SocketAddr,
    peer: pipeline::PeerAddress,
    silent: Counter,
    /// Held until the answer is sent, so the bound covers the whole query rather than only the
    /// part before the reply.
    permit: tokio::sync::OwnedSemaphorePermit,
}

/// Answer one datagram and send the answer. This is the future that each datagram spawns, so its
/// size is the room that each query in flight reserves, and a test holds it to a budget.
async fn answer_datagram(task: Datagram) {
    let Datagram {
        service,
        socket,
        bytes,
        context,
        reply_to,
        peer,
        silent,
        permit,
    } = task;
    let mut answer = Vec::with_capacity(DATAGRAM);
    let outcome = service.handle(&bytes, context, &mut answer).await;

    // Silence is the whole response to a packet we cannot read, and to a client
    // over its rate limit. A reply to a forged source address turns this server
    // into an amplifier.
    // A query the policy closes on gets the same silence: a datagram has no
    // connection to close.
    if matches!(outcome, Response::Drop | Response::Close) {
        debug!(client = %peer, "dropped a datagram");
        silent.increment(1);
        return;
    }

    match tokio::time::timeout(SEND_TIMEOUT, socket.send_to(&answer, reply_to)).await {
        Ok(Ok(_)) => {}
        // One failed send says nothing about the next one.
        Ok(Err(error)) => {
            warn!(client = %reply_to, %error, "could not send a UDP response");
        }
        Err(_) => warn!(client = %reply_to, "gave up sending a UDP response"),
    }

    // Held until the answer is sent, so the bound covers the whole
    // query rather than only the part before the reply.
    drop(permit);
}

/// The drop counter of the kernel for a socket, read from `/proc/net/udp` and `/proc/net/udp6`.
///
/// A socket whose receive queue is full makes the kernel drop the next datagram before any worker
/// sees it, so no counter of the worker can show it. The kernel keeps the number for each socket
/// in the last column of its table. Several workers share one address, so the address does not
/// name a socket, and the inode does. The inode of a socket is what `stat` reports for its file
/// descriptor under `/proc/self/fd`, and it is the column of the same name in the table.
///
/// Linux alone. Other systems keep no such table that a program can read without `unsafe`, which
/// the workspace denies, so they publish no series.
#[cfg(target_os = "linux")]
mod kernel_drops {
    use std::io;
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::MetadataExt;

    use metrics::{Counter, counter};
    use pipeline::telemetry;
    use tracing::debug;

    /// The tables to read: UDP over IPv4, and UDP over IPv6.
    const TABLES: [&str; 2] = ["/proc/net/udp", "/proc/net/udp6"];

    /// The inode of `socket`.
    fn inode(socket: &impl AsRawFd) -> io::Result<u64> {
        Ok(std::fs::metadata(format!("/proc/self/fd/{}", socket.as_raw_fd()))?.ino())
    }

    /// The number of each worker with the inode of its socket, in the order of `sockets`. A socket
    /// whose inode does not read is left out, and its worker publishes no number.
    pub(super) fn inodes(sockets: &[std::net::UdpSocket]) -> Vec<(usize, u64)> {
        sockets
            .iter()
            .enumerate()
            .filter_map(|(number, socket)| match inode(socket) {
                Ok(inode) => Some((number, inode)),
                Err(error) => {
                    debug!(number, %error, "no drop counter of the kernel for a worker");
                    None
                }
            })
            .collect()
    }

    /// The text of each table that reads. A table that does not read is left out, so a host
    /// without IPv6 still reports the IPv4 sockets.
    pub(super) fn read_tables() -> Vec<String> {
        TABLES
            .iter()
            .filter_map(|path| std::fs::read_to_string(path).ok())
            .collect()
    }

    /// How much the drops of a socket grew since the read before, which was `last`. Moves `last`
    /// up to `now`.
    ///
    /// The kernel keeps the number in 32 bits and it wraps, so a number below `last` is a wrap and
    /// adds the distance across it.
    pub(super) fn grew_by(last: &mut u32, now: u32) -> u64 {
        let grew = now.wrapping_sub(*last);
        *last = now;
        u64::from(grew)
    }

    /// One worker socket, and what is known of its drops.
    pub(super) struct Watched {
        number: usize,
        inode: u64,
        /// The number of the kernel at the last read.
        last: u32,
        /// Made at the first read that found the row, so a socket with no row has no series.
        counter: Option<Counter>,
    }

    impl Watched {
        pub(super) fn new(number: usize, inode: u64) -> Self {
            Self {
                number,
                inode,
                last: 0,
                counter: None,
            }
        }

        /// Add what the drops of this socket grew by since the last read, as `tables` show them.
        /// A socket with no row in them changes nothing.
        pub(super) fn publish(&mut self, address: &str, tables: &[String]) {
            let Some(drops) = of_inode(tables, self.inode) else {
                return;
            };
            let number = self.number;
            let counter = self.counter.get_or_insert_with(|| {
                counter!(
                    telemetry::UDP_KERNEL_DROPS,
                    "address" => address.to_string(),
                    "worker" => number.to_string()
                )
            });
            counter.increment(grew_by(&mut self.last, drops));
        }
    }

    /// The drops of the socket with this inode, from the first table that holds it.
    fn of_inode(tables: &[String], inode: u64) -> Option<u32> {
        tables.iter().find_map(|table| in_table(table, inode))
    }

    /// The drops of the socket with this inode in one table, or `None` where it has no row.
    ///
    /// A row reads, split at white space: the slot, the local and remote address, the state, the
    /// two queues, the timer, the retransmits, the user, the timeout, the inode, the reference
    /// count, the pointer, and the drops. The first line names the columns and is skipped. A row
    /// that does not read as a number in those two columns is skipped too, so a later kernel that
    /// adds a column at the end changes nothing.
    ///
    /// The kernel writes the drops as a signed number, so a count past 2 to the power of 31 reads
    /// as negative. The bits are the same, and this returns them as an unsigned number.
    fn in_table(table: &str, inode: u64) -> Option<u32> {
        table.lines().skip(1).find_map(|row| {
            let mut columns = row.split_whitespace();
            let row_inode: u64 = columns.nth(9)?.parse().ok()?;
            if row_inode != inode {
                return None;
            }
            // After the inode: the reference count, the pointer, and then the drops.
            let drops: i32 = columns.nth(2)?.parse().ok()?;
            Some(u32::from_ne_bytes(drops.to_ne_bytes()))
        })
    }

    #[cfg(test)]
    #[allow(clippy::unwrap_used, clippy::expect_used)]
    mod tests {
        use super::*;

        /// A table as the kernel writes it. The three sockets have drops of 0, 7 and 123, and
        /// inodes 31001, 31002 and 31003. The last row is IPv6 text in the shape of `udp6`.
        const TABLE: &str = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops
  120: 0100007F:14E5 00000000:0000 07 00000000:00000000 00:00000000 00000000  1000        0 31001 2 0000000000000000 0
  121: 0100007F:14E5 00000000:0000 07 00000000:00000000 00:00000000 00000000  1000        0 31002 2 0000000000000000 7
  122: 00000000000000000000000001000000:14E5 00000000000000000000000000000000:0000 07 00000000:00000000 00:00000000 00000000  1000        0 31003 2 0000000000000000 123
";

        /// The drops are the last column of the row with the inode asked for. Each socket has its
        /// own number, so a read of the wrong row or the wrong column gives another one.
        #[test]
        fn the_drops_are_the_column_of_the_row_of_the_inode() {
            assert_eq!(in_table(TABLE, 31001), Some(0));
            assert_eq!(in_table(TABLE, 31002), Some(7));
            assert_eq!(in_table(TABLE, 31003), Some(123));
        }

        /// A socket with no row has no number. Zero would claim that nothing was dropped.
        #[test]
        fn a_socket_with_no_row_has_no_number() {
            assert_eq!(in_table(TABLE, 99999), None);
            assert_eq!(in_table("", 31001), None);
        }

        /// The first line names the columns and never counts as a row.
        #[test]
        fn the_line_of_names_is_not_a_row() {
            let only_names = TABLE.lines().next().unwrap();
            assert_eq!(in_table(only_names, 0), None);
        }

        /// A row that is cut short, or has words where numbers belong, is skipped rather than
        /// read wrong, and the rows after it still read.
        #[test]
        fn a_broken_row_is_skipped() {
            let table = format!(
                "names\n  1: 0100007F:14E5 00000000:0000 07\n  2: a b c d e f g h i 31002 x y z\n{}",
                TABLE.lines().nth(2).unwrap()
            );
            assert_eq!(in_table(&table, 31002), Some(7));
        }

        /// The metric adds the growth of the kernel's number, so two reads of 5 and 8 add 5 and
        /// then 3, and a read that has not moved adds nothing. Adding the number itself would
        /// count 13. The number is 32 bits wide and wraps: a read of 2 after 8 is the distance
        /// across the wrap, 4294967290, and not nothing.
        #[test]
        fn the_metric_adds_what_the_number_grew_by() {
            let mut last = 0;
            let added: Vec<u64> = [5, 8, 8, 2, 9]
                .into_iter()
                .map(|now| grew_by(&mut last, now))
                .collect();
            assert_eq!(added, [5, 3, 0, 4_294_967_290, 7]);
            assert_eq!(last, 9);
        }

        /// The kernel writes the drops as a signed number. A count past 2 to the power of 31 reads
        /// as negative, and its bits are the unsigned count: -2 is 4294967294.
        #[test]
        fn a_count_that_reads_as_negative_is_the_wrapped_count() {
            let table = "names\n  1: 0100007F:14E5 00000000:0000 07 00000000:00000000 00:00000000 00000000  1000        0 31001 2 0000000000000000 -2\n";
            assert_eq!(in_table(table, 31001), Some(4_294_967_294));
        }

        /// A socket with a row gets a series that adds what its count grew by, and a socket with
        /// no row gets no series at all, which says unknown where a series at 0 says no drops.
        #[test]
        fn only_a_socket_with_a_row_gets_a_series() {
            let tally = crate::testing::Tally::default();
            metrics::with_local_recorder(&tally, || {
                let mut found = Watched::new(1, 31002);
                let mut missing = Watched::new(0, 55555);
                let tables = vec![TABLE.to_string()];
                found.publish("127.0.0.1:5300", &tables);
                missing.publish("127.0.0.1:5300", &tables);
                // The same read again adds nothing.
                found.publish("127.0.0.1:5300", &tables);
                missing.publish("127.0.0.1:5300", &tables);
            });
            let name = pipeline::telemetry::UDP_KERNEL_DROPS;
            assert_eq!(tally.series(name), 1, "a socket with no row got a series");
            assert_eq!(tally.of(name, "worker", "1"), 7);
            assert_eq!(tally.of(name, "address", "127.0.0.1:5300"), 7);
        }

        /// A socket is found in the second table when the first has no row for it.
        #[test]
        fn the_second_table_is_searched_after_the_first() {
            let tables = vec![String::from("names\n"), TABLE.to_string()];
            assert_eq!(of_inode(&tables, 31003), Some(123));
            assert_eq!(of_inode(&tables, 5), None);
        }
    }
}

/// A task that ended without its result, by its id and how it ended, and never by the message of a
/// panic, which the panic hook writes to standard error.
fn ended(error: &tokio::task::JoinError) -> tadoru_core::TaskEnded {
    let id = error.id().to_string().parse().unwrap_or_default();
    match error.is_panic() {
        true => tadoru_core::TaskEnded::panicked(id),
        false => tadoru_core::TaskEnded::cancelled(id),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::testing::zones;
    use dns_proto::{Class, Message, Rcode, RecordType};

    /// A worker that panics ends its listener with an error that names its task by its id alone:
    /// the message of the panic, here a sentinel, is on standard error and not in the error that
    /// the caller logs. Break: `{error}` of the `JoinError` in the
    /// error.
    #[tokio::test]
    async fn a_worker_that_panics_ends_its_listener_by_its_task_alone() {
        let mut running = tokio::task::JoinSet::new();
        let id = running
            .spawn(async {
                #[allow(clippy::panic)]
                {
                    panic!("hunter2 in a worker of a test");
                }
            })
            .id();
        let error = listener_end(running.join_next().await).unwrap_err();
        let shown = error.to_string();
        assert_eq!(
            shown,
            format!("a UDP worker ended: the task {id} panicked; its message is on standard error")
        );
        assert!(!format!("{error:?}").contains("hunter2"), "{error:?}");
        assert!(listener_end(None).is_ok());
    }
    use pipeline::Upstream;
    use std::time::Duration;
    use tokio::task::JoinHandle;

    /// One worker's socket cannot be bound twice, which is what makes a
    /// preflight able to refuse a change.
    #[test]
    fn a_second_bind_of_one_workers_address_fails() {
        let held = bind_all("127.0.0.1:0".parse().unwrap(), 1).unwrap();
        let error = bind_all(held.address(), 1).expect_err("the address is held");
        assert_eq!(error.kind(), io::ErrorKind::AddrInUse);
    }

    /// Several workers share the address on purpose, and that is also what lets
    /// a new generation bind while the old listener is still serving.
    ///
    /// It has a cost, and it is the one named on [`bind`]: with the option set,
    /// a bind cannot tell "the address is free" from "somebody else has it and
    /// shares it too". Refusing to share would make a rebind impossible, which
    /// is the trade this design accepts.
    #[test]
    fn sockets_that_share_the_address_can_be_bound_beside_each_other() {
        let first = bind_all("127.0.0.1:0".parse().unwrap(), 2).unwrap();
        let second = bind_all(first.address(), 2).expect("sharing is what it is for");
        assert_eq!(first.address(), second.address());
    }

    /// Every worker of one listener answers at one address. A worker names its
    /// own socket as the address a query arrived on, so two workers on two ports
    /// would answer the same configured listener under two names.
    /// A requested port of zero is what used to do
    /// that, and only a test asks for one.
    #[test]
    fn every_worker_socket_of_one_listener_holds_its_address() {
        let bound = bind_all("127.0.0.1:0".parse().unwrap(), 3).unwrap();
        assert_eq!(bound.sockets.len(), 3);
        for socket in &bound.sockets {
            assert_eq!(socket.local_addr().unwrap(), bound.address());
        }
    }

    /// Each worker keeps a handle on its own socket, and the sockets keep the buffers of a plain
    /// bound socket: the handle sets nothing at the bind. A buffer set through one handle reaches
    /// its worker's socket alone, and a reset gives back the size of the bind.
    #[test]
    fn each_worker_keeps_a_handle_on_its_own_socket() {
        use crate::handle::Direction;
        let plain = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let plain = socket2::SockRef::from(&plain);
        let bound = bind_all("127.0.0.1:0".parse().unwrap(), 3).unwrap();
        assert_eq!(bound.handles().len(), 3);
        let sizes = |bound: &Bound| -> Vec<usize> {
            bound
                .sockets
                .iter()
                .map(|socket| socket2::SockRef::from(socket).recv_buffer_size().unwrap())
                .collect()
        };
        let today = plain.recv_buffer_size().unwrap();
        assert_eq!(sizes(&bound), vec![today; 3]);
        for socket in &bound.sockets {
            let socket = socket2::SockRef::from(socket);
            assert_eq!(
                socket.send_buffer_size().unwrap(),
                plain.send_buffer_size().unwrap()
            );
        }

        let Some(asked) = crate::handle::testing::request_unlike(
            bound.handles()[0].buffer(Direction::Receive).unwrap(),
            Direction::Receive,
        ) else {
            return;
        };
        for (number, handle) in bound.handles().iter().enumerate() {
            assert_eq!(handle.address().unwrap(), bound.address());
            handle.set_buffer(Direction::Receive, asked).unwrap();
            let mut expected = vec![today; 3];
            expected[number] = crate::handle::testing::raw_of(asked);
            assert_eq!(sizes(&bound), expected, "a set through handle {number}");
            let reset = handle.reset_buffer(Direction::Receive).unwrap();
            assert_eq!(reset.raw_default(), today);
            expected[number] = reset.raw_given();
            assert_eq!(sizes(&bound), expected, "a reset through handle {number}");
        }
    }

    /// The buffers of a bind reach each worker before its bind, and the bind keeps what each got
    /// for the commit. The bind writes no gauge, so a candidate that never serves leaves no series.
    /// Published from the first handle, the gauge gives the size asked, and the
    /// default of the kernel for the buffer that the bind does not name.
    #[test]
    fn a_bind_sets_the_buffers_asked_on_each_worker() {
        use crate::handle::testing::{raw_of, request_unlike};
        use crate::handle::{Given, Outcome};
        let plain = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let plain = socket2::SockRef::from(&plain);
        let today = plain.recv_buffer_size().unwrap();
        let Some(asked) = request_unlike(today / 2, Direction::Receive) else {
            return;
        };
        let tally = crate::testing::Tally::default();
        let bound = metrics::with_local_recorder(&tally, || {
            bind_all_with(
                &"127.0.0.1:0".parse::<SocketAddr>().unwrap().into(),
                3,
                Buffers {
                    receive: Some(asked),
                    send: None,
                },
            )
            .unwrap()
        });
        for socket in &bound.sockets {
            let socket = socket2::SockRef::from(socket);
            assert_eq!(socket.recv_buffer_size().unwrap(), raw_of(asked));
            assert_eq!(
                socket.send_buffer_size().unwrap(),
                plain.send_buffer_size().unwrap()
            );
        }
        let kept: Applied = [Some(Outcome::Given(Given::Asked(asked))), None];
        assert_eq!(bound.applied(), vec![kept; 3]);
        let address = bound.address().to_string();
        let gauge = |direction| {
            tally.gauge_of(
                crate::telemetry::UDP_SOCKET_BUFFER,
                &[("address", &address), ("direction", direction)],
            )
        };
        assert_eq!(
            (gauge("receive"), gauge("send")),
            (0.0, 0.0),
            "the bind set a gauge"
        );

        metrics::with_local_recorder(&tally, || {
            bound.handles()[0].publish_buffers(bound.address());
        });
        #[allow(clippy::cast_precision_loss)]
        let expected = (
            asked as f64,
            (plain.send_buffer_size().unwrap() / raw_of(1)) as f64,
        );
        assert_eq!((gauge("receive"), gauge("send")), expected);
    }

    /// A wildcard is refused at the bind, so a configuration that asks for one
    /// fails before anything serves.
    #[test]
    fn a_wildcard_is_refused_before_anything_binds() {
        let error = bind_all("0.0.0.0:0".parse().unwrap(), 1).expect_err("a wildcard");
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    }

    /// Run `test` on a runtime of this thread, under a recorder of its metrics.
    fn counted(test: impl std::future::Future<Output = ()>) -> crate::testing::Tally {
        let tally = crate::testing::Tally::default();
        counted_by(&tally, test);
        tally
    }

    /// The same, into a recorder the caller made, so the test itself can read it while it runs.
    fn counted_by(tally: &crate::testing::Tally, test: impl std::future::Future<Output = ()>) {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        metrics::with_local_recorder(tally, || runtime.block_on(test));
    }

    /// Wait until `done` holds, for up to five seconds. A worker counts a datagram after it
    /// reads it, and a test reads the count from outside, so the test waits on the count rather
    /// than on a pause.
    async fn until(what: &str, mut done: impl FnMut() -> bool) {
        let start = std::time::Instant::now();
        while !done() {
            assert!(start.elapsed() < Duration::from_secs(5), "{what}");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    /// A worker counts each datagram it reads, and each one it drops under the reason it dropped
    /// it, on series named for its address and its number. The four datagrams are a query, bytes
    /// that do not read, a datagram past the size limit, and a second query.
    #[test]
    fn a_worker_counts_what_it_reads_and_what_it_drops() {
        let tally = crate::testing::Tally::default();
        let mut address = None;
        counted_by(&tally, async {
            let (client, server, _running) =
                worker_with(DnsService::new().with_zones(zones())).await;
            address = Some(server.to_string());
            let mut oversized = query_bytes(b"\x07example\x04test\x00");
            oversized.resize(DATAGRAM + 500, 0);
            let query = query_bytes(b"\x07example\x04test\x00");
            let garbage = b"not dns".to_vec();
            for datagram in [&query, &garbage, &oversized, &query] {
                client.send_to(datagram, server).await.unwrap();
            }
            let mut buffer = [0u8; DATAGRAM];
            for _ in 0..2 {
                tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut buffer))
                    .await
                    .expect("a query was answered")
                    .unwrap();
            }
            until("the worker counted the garbage", || {
                tally.of(telemetry::UDP_DROPPED, "reason", "silent") == 1
            })
            .await;
        });
        let address = address.unwrap();
        assert_eq!(tally.of(telemetry::UDP_DATAGRAMS, "address", &address), 4);
        assert_eq!(tally.of(telemetry::UDP_DATAGRAMS, "worker", "0"), 4);
        assert_eq!(tally.of(telemetry::UDP_DROPPED, "reason", "silent"), 1);
        assert_eq!(tally.of(telemetry::UDP_DROPPED, "reason", "oversized"), 1);
        assert_eq!(
            tally.of(telemetry::UDP_DROPPED, "reason", "proxy_header"),
            0
        );
        assert_eq!(tally.of(telemetry::UDP_DROPPED, "address", &address), 2);
        assert_eq!(tally.of(telemetry::UDP_DROPPED, "worker", "0"), 2);
    }

    /// Every datagram sent is read by a worker or dropped by the kernel, and the kernel's count
    /// lands on the worker whose socket dropped it. The flood goes to sockets that nobody reads
    /// yet, with a receive queue cut to the least the kernel allows, so most of it is dropped
    /// before any worker runs. One client sends from one port, so the kernel hashes the whole
    /// flood to one of the two sockets.
    #[cfg(target_os = "linux")]
    #[test]
    fn the_kernel_drops_of_a_full_queue_land_on_the_worker_that_lost_them() {
        const SENT: u64 = 200;
        let bound = bind_all("127.0.0.1:0".parse().unwrap(), 2).unwrap();
        let address = bound.address();
        for socket in &bound.sockets {
            socket2::SockRef::from(socket)
                .set_recv_buffer_size(1)
                .unwrap();
        }
        let client = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        for _ in 0..SENT {
            client.send_to(&[7u8; 1000], address).unwrap();
        }

        let tally = crate::testing::Tally::default();
        counted_by(&tally, async {
            let serving = tokio::spawn(serve_bound(
                bound,
                DnsService::new().with_zones(zones()),
                1232,
            ));
            // The workers read what the queues kept, and the sampler reads the kernel's number
            // as it starts. Together they account for every datagram.
            until("the datagrams were not all accounted for", || {
                tally.total(telemetry::UDP_DATAGRAMS) + tally.total(telemetry::UDP_KERNEL_DROPS)
                    == SENT
            })
            .await;
            serving.abort();
        });

        let kernel = tally.total(telemetry::UDP_KERNEL_DROPS);
        assert!(kernel > 0, "a queue of one datagram dropped nothing");
        // One socket took the whole flood, so one worker holds all of it and the other holds
        // nothing, whichever socket the kernel chose.
        let mut busy = 0;
        for worker in ["0", "1"] {
            let read = tally.of(telemetry::UDP_DATAGRAMS, "worker", worker);
            let dropped = tally.of(telemetry::UDP_KERNEL_DROPS, "worker", worker);
            match read + dropped {
                0 => {}
                SENT => busy += 1,
                other => panic!("worker {worker} accounts for {other} of {SENT}"),
            }
        }
        assert_eq!(busy, 1, "the flood was not on one socket");
    }

    fn query_bytes(name: &[u8]) -> Vec<u8> {
        let mut bytes = vec![0x12, 0x34, 0x01, 0x00];
        bytes.extend_from_slice(&1u16.to_be_bytes());
        bytes.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
        bytes.extend_from_slice(name);
        bytes.extend_from_slice(&RecordType::A.value().to_be_bytes());
        bytes.extend_from_slice(&Class::IN.value().to_be_bytes());
        bytes
    }

    /// Start a worker on an ephemeral port and return a client socket plus the
    /// address to send to.
    async fn running_worker() -> (UdpSocket, SocketAddr) {
        let (client, address, _) = worker_with(DnsService::new().with_zones(zones())).await;
        (client, address)
    }

    /// The same, with a service the caller built, and the worker's handle so a
    /// test can cancel it.
    async fn worker_with(service: DnsService) -> (UdpSocket, SocketAddr, JoinHandle<()>) {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = server.local_addr().unwrap();
        let running = tokio::spawn(async move {
            let _ = worker(server, service, 1232, 0).await;
        });
        (
            UdpSocket::bind("127.0.0.1:0").await.unwrap(),
            address,
            running,
        )
    }

    /// One slow query must not hold up the next one.
    ///
    /// The service forwards `slow.example.` to a socket that never answers, so
    /// that query occupies its whole deadline. A worker that answered inline
    /// would make the local query wait behind it. This test fails by timing
    /// out, not by a wrong answer.
    #[tokio::test]
    async fn a_stalled_query_does_not_block_the_next_one() {
        // Bound but never read from, so every datagram sent here disappears.
        let black_hole = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let service = DnsService::new()
            .with_zones(zones())
            .with_upstreams(vec![Upstream::udp([black_hole.local_addr().unwrap()])])
            .with_deadline(Duration::from_secs(30));
        let (client, address, _running) = worker_with(service).await;

        client
            .send_to(&query_bytes(b"\x04slow\x07example\x00"), address)
            .await
            .unwrap();

        // A short pause, so the stalled query is in the worker's hands before
        // the second one arrives. Without it the test can pass for the wrong
        // reason: the local query overtaking a forward not yet started.
        tokio::time::sleep(Duration::from_millis(50)).await;
        client
            .send_to(&query_bytes(b"\x07example\x04test\x00"), address)
            .await
            .unwrap();

        let mut buffer = [0u8; DATAGRAM];
        let (len, _) = tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut buffer))
            .await
            .expect("the local query is answered while the forward waits")
            .unwrap();

        let message = Message::parse(&buffer[..len]).unwrap();
        assert_eq!(message.rcode(), Rcode::NOERROR);
        assert!(
            message.flags.authoritative(),
            "the answer that arrived is the local one, not the forward"
        );
    }

    /// A cancelled worker takes its queries with it.
    ///
    /// The query below is waiting on an upstream that never answers, and the
    /// pipeline will turn that into SERVFAIL when its deadline expires. A
    /// detached task would send that SERVFAIL after the server was told to
    /// stop, because it holds the socket through its `Arc`.
    #[tokio::test]
    async fn cancelling_the_worker_cancels_its_queries() {
        let black_hole = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let service = DnsService::new()
            .with_zones(zones())
            .with_upstreams(vec![Upstream::udp([black_hole.local_addr().unwrap()])])
            .with_deadline(Duration::from_millis(200));
        let (client, address, running) = worker_with(service).await;

        client
            .send_to(&query_bytes(b"\x04slow\x07example\x00"), address)
            .await
            .unwrap();
        // Long enough for the worker to have spawned the query, short enough
        // that the pipeline deadline has not expired yet.
        tokio::time::sleep(Duration::from_millis(50)).await;
        running.abort();

        let mut buffer = [0u8; DATAGRAM];
        let late =
            tokio::time::timeout(Duration::from_millis(500), client.recv_from(&mut buffer)).await;
        assert!(
            late.is_err(),
            "a cancelled worker answered a query it should have dropped"
        );
    }

    /// A revision of `edns_answer_payload` reaches the next datagram on the socket that runs,
    /// under the cap of 4096 that the binary passes: the OPT record of the answer offers 1232 by
    /// default, then the value of the revision.
    #[tokio::test]
    async fn a_revision_of_the_answer_size_reaches_the_running_socket() {
        let service = DnsService::new().with_zones(zones());
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = server.local_addr().unwrap();
        let serving = service.clone();
        let _running = tokio::spawn(async move {
            let _ = worker(server, serving, 4096, 0).await;
        });
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut query = query_bytes(b"\x07example\x04test\x00");
        query[10..12].copy_from_slice(&1u16.to_be_bytes());
        query.extend_from_slice(&[0, 0, 41, 0x10, 0x00, 0, 0, 0, 0, 0, 0]);
        let offered = || async {
            client.send_to(&query, address).await.unwrap();
            let mut buffer = [0u8; DATAGRAM];
            let (len, _) =
                tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut buffer))
                    .await
                    .expect("an answer in time")
                    .unwrap();
            let message = Message::parse(&buffer[..len]).unwrap().into_owned();
            message.edns.map(|edns| edns.payload_size)
        };
        assert_eq!(offered().await, Some(1232));
        let running = service.settings();
        service.reload(
            tadoru_core::Revision::new(2),
            pipeline::Settings {
                edns_answer_payload: 1400,
                ..running
            },
        );
        assert_eq!(offered().await, Some(1400));
    }

    #[tokio::test]
    async fn answers_a_query() {
        let (client, address) = running_worker().await;
        client
            .send_to(&query_bytes(b"\x07example\x04test\x00"), address)
            .await
            .unwrap();

        let mut buffer = [0u8; DATAGRAM];
        let (len, from) =
            tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut buffer))
                .await
                .expect("the worker answered in time")
                .unwrap();

        assert_eq!(from, address, "the answer comes from the address we asked");
        let message = Message::parse(&buffer[..len]).unwrap();
        assert_eq!(message.id, 0x1234);
        assert_eq!(message.rcode(), Rcode::NOERROR);
        assert_eq!(message.answers.len(), 1);
    }

    /// A packet we cannot read gets no answer at all. A reply to a forged source
    /// address makes this server an amplifier.
    #[tokio::test]
    async fn says_nothing_to_garbage() {
        let (client, address) = running_worker().await;
        client
            .send_to(b"this is not a dns message", address)
            .await
            .unwrap();

        let mut buffer = [0u8; DATAGRAM];
        let result =
            tokio::time::timeout(Duration::from_millis(300), client.recv_from(&mut buffer)).await;
        assert!(result.is_err(), "the worker must stay silent");

        // A timeout alone cannot tell silence from a dead worker, so ask a
        // question the worker must answer.
        client
            .send_to(&query_bytes(b"\x07example\x04test\x00"), address)
            .await
            .unwrap();
        let answered =
            tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut buffer)).await;
        assert!(answered.is_ok(), "the worker was silent, not dead");
    }

    /// One bad packet must not stop the worker serving the next good one.
    #[tokio::test]
    async fn keeps_serving_after_a_bad_packet() {
        let (client, address) = running_worker().await;
        client.send_to(b"\xff\xff", address).await.unwrap();
        client
            .send_to(&query_bytes(b"\x07example\x04test\x00"), address)
            .await
            .unwrap();

        let mut buffer = [0u8; DATAGRAM];
        let (len, _) = tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut buffer))
            .await
            .expect("the good query still gets an answer")
            .unwrap();
        assert_eq!(Message::parse(&buffer[..len]).unwrap().answers.len(), 1);
    }

    /// An entry of the loopback with no device, on a port that the system chooses.
    fn any_port() -> tadoru_core::ListenEntry {
        SocketAddr::from(([127, 0, 0, 1], 0)).into()
    }

    /// Several sockets can hold the same address, which is what lets one worker
    /// run per core without a shared lock.
    ///
    /// This proves the sockets bind. It does not prove the kernel spreads datagrams evenly across
    /// them, which differs between Linux and macOS and belongs to the benchmarks.
    #[tokio::test]
    async fn several_sockets_share_one_address() {
        let (first, ..) = bind(&any_port(), true, Buffers::KERNEL).unwrap();
        let address = first.local_addr().unwrap();
        let (second, ..) = bind(&address.into(), true, Buffers::KERNEL)
            .expect("a second socket binds the same address");
        assert_eq!(second.local_addr().unwrap(), address);
    }

    /// One worker needs no sharing, and a socket that does not share cannot be
    /// joined by another process.
    #[tokio::test]
    async fn a_lone_socket_does_not_share_its_address() {
        let (first, _handle, _) = bind(&any_port(), false, Buffers::KERNEL).unwrap();
        let address = first.local_addr().unwrap();
        assert!(
            bind(&address.into(), true, Buffers::KERNEL).is_err(),
            "nothing else can take an address bound without sharing"
        );
    }

    /// A wildcard bind can answer from an address the client did not ask, and the
    /// client drops that answer. Refusing says so at startup instead.
    #[tokio::test]
    async fn a_wildcard_address_is_refused() {
        for wildcard in ["0.0.0.0:5300", "[::]:5300"] {
            let address: SocketAddr = wildcard.parse().unwrap();
            let error = serve(address, DnsService::new(), 1232, 1)
                .await
                .expect_err("a wildcard address is refused");
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput, "{wildcard}");
        }

        assert!(reject_wildcard("127.0.0.1:5300".parse().unwrap()).is_ok());
    }

    /// A datagram larger than the buffer is cut by the kernel. What remains is
    /// not what the peer sent, so it gets no answer even when the first bytes
    /// parse as a whole message.
    #[tokio::test]
    async fn drops_an_oversized_datagram() {
        let (client, address) = running_worker().await;

        let mut oversized = query_bytes(b"\x07example\x04test\x00");
        oversized.resize(DATAGRAM + 500, 0);
        client.send_to(&oversized, address).await.unwrap();

        let mut buffer = [0u8; DATAGRAM];
        let result =
            tokio::time::timeout(Duration::from_millis(300), client.recv_from(&mut buffer)).await;
        assert!(result.is_err(), "an oversized datagram gets no answer");
    }

    /// An error that describes a past datagram must not remove the worker.
    ///
    /// The rule itself lives in `lib.rs`, because the accept loop asks the same
    /// question. This holds it to the two errors a bounced answer arrives as.
    #[test]
    fn a_bounced_answer_is_a_peer_error() {
        assert!(crate::is_peer_error(&io::Error::from(
            io::ErrorKind::ConnectionRefused
        )));
        assert!(crate::is_peer_error(&io::Error::from(
            io::ErrorKind::ConnectionReset
        )));
        assert!(!crate::is_peer_error(&io::Error::from(
            io::ErrorKind::AddrInUse
        )));
    }

    /// A load balancer on loopback in front of the UDP worker, with a PROXY header in front of each
    /// datagram.
    mod behind_a_load_balancer {
        use super::*;
        use crate::proxy::{Carrier, Header};
        use crate::testing::{proxy_v1, proxy_v2};

        /// `service` with `127.0.0.1` in `proxy_protocol_from` where `listed` holds.
        fn served(listed: bool) -> DnsService {
            let service = DnsService::new().with_zones(zones());
            if listed {
                let running = service.settings();
                service.reload(
                    tadoru_core::Revision::new(1),
                    pipeline::Settings {
                        proxy_protocol_from: vec![dns_proto::IpNet::parse("127.0.0.1").unwrap()],
                        ..running
                    },
                );
            }
            service
        }

        fn client() -> Header {
            Header::Proxied {
                source: "198.51.100.7:40000".parse().unwrap(),
                destination: "203.0.113.1:53".parse().unwrap(),
            }
        }

        /// Send `header` and the test query in one datagram, and wait a moment for an answer.
        async fn ask(socket: &UdpSocket, to: SocketAddr, header: &[u8]) -> Option<Vec<u8>> {
            let mut datagram = header.to_vec();
            datagram.extend_from_slice(&query_bytes(b"\x07example\x04test\x00"));
            socket.send_to(&datagram, to).await.unwrap();
            let mut buffer = [0u8; DATAGRAM];
            let received =
                tokio::time::timeout(Duration::from_millis(300), socket.recv_from(&mut buffer))
                    .await
                    .ok()?
                    .unwrap();
            assert_eq!(received.1, to, "the answer came from another address");
            Some(buffer[..received.0].to_vec())
        }

        /// A version 2 header for `DGRAM` gets an answer, sent back to the load balancer with no
        /// header. A version 1 header and a version 2 header for `STREAM` are dropped and counted
        /// under `unsupported`.
        #[test]
        fn a_datagram_header_is_answered_and_the_other_forms_dropped() {
            let tally = counted(async {
                let (socket, address, _running) = worker_with(served(true)).await;
                let answer = ask(
                    &socket,
                    address,
                    &proxy_v2(client(), Carrier::Datagram, b""),
                )
                .await
                .expect("the DGRAM header was not answered");
                let parsed = Message::parse(&answer).expect("an answer with no header in front");
                assert_eq!(parsed.id, 0x1234);
                assert_eq!(parsed.rcode(), Rcode::NOERROR);
                assert!(ask(&socket, address, &proxy_v1(client())).await.is_none());
                assert!(
                    ask(&socket, address, &proxy_v2(client(), Carrier::Stream, b""))
                        .await
                        .is_none()
                );
                assert!(ask(&socket, address, b"").await.is_none(), "no header");
            });
            assert_eq!(
                tally.of(pipeline::telemetry::PROXY_HEADERS, "version", "2"),
                1
            );
            assert_eq!(
                tally.of(
                    pipeline::telemetry::PROXY_HEADER_FAILURES,
                    "reason",
                    "unsupported"
                ),
                2
            );
            assert_eq!(
                tally.of(
                    pipeline::telemetry::PROXY_HEADER_FAILURES,
                    "reason",
                    "missing"
                ),
                1
            );
            // Four datagrams came in. One was answered, and the worker counts the other three as
            // dropped for their header.
            assert_eq!(tally.total(telemetry::UDP_DATAGRAMS), 4);
            assert_eq!(
                tally.of(telemetry::UDP_DROPPED, "reason", "proxy_header"),
                3
            );
        }

        /// A datagram that starts with a header, from a source outside the list, is dropped and
        /// counted under `untrusted`. A plain query from that source is answered.
        #[test]
        fn a_header_from_an_unlisted_source_is_dropped() {
            let tally = counted(async {
                let (socket, address, _running) = worker_with(served(false)).await;
                assert!(
                    ask(
                        &socket,
                        address,
                        &proxy_v2(client(), Carrier::Datagram, b"")
                    )
                    .await
                    .is_none()
                );
                assert!(ask(&socket, address, b"").await.is_some(), "plain DNS");
            });
            assert_eq!(
                tally.of(
                    pipeline::telemetry::PROXY_HEADER_FAILURES,
                    "reason",
                    "untrusted"
                ),
                1
            );
            assert_eq!(tally.total(telemetry::UDP_DATAGRAMS), 2);
            assert_eq!(
                tally.of(telemetry::UDP_DROPPED, "reason", "proxy_header"),
                1
            );
            assert_eq!(tally.total(telemetry::UDP_DROPPED), 1);
        }

        /// An update of `example.test` that adds an A record below its apex.
        fn update_bytes() -> Vec<u8> {
            let mut bytes = vec![0x12, 0x34, 0x28, 0x00, 0, 1, 0, 0, 0, 1, 0, 0];
            dns_proto::Name::from_text("example.test")
                .unwrap()
                .write(&mut bytes);
            bytes.extend_from_slice(&RecordType::SOA.value().to_be_bytes());
            bytes.extend_from_slice(&Class::IN.value().to_be_bytes());
            let record = dns_proto::Record::new(
                dns_proto::Name::from_text("laptop.example.test").unwrap(),
                Class::IN,
                dns_proto::Ttl::new(300).unwrap(),
                dns_proto::RData::A("192.0.2.77".parse().unwrap()),
            );
            record.write(&mut bytes).unwrap();
            bytes
        }

        /// A service of `example.test` whose rule lets the client of [`client`] and the load
        /// balancer on loopback update it over UDP, with no channel of updates, so an update that
        /// passes every rule is answered NOTIMP. The load balancer is listed where `listed` holds.
        fn updated(listed: bool) -> DnsService {
            let rule = zone::UpdateRule::new(
                vec![
                    dns_proto::IpNet::parse("198.51.100.7").unwrap(),
                    dns_proto::IpNet::parse("127.0.0.1").unwrap(),
                ],
                vec![zone::NamePattern::parse("*.example.test").unwrap()],
                zone::UpdateTypes::Only(vec![RecordType::A]),
                true,
            )
            .unwrap();
            let held: Vec<zone::Zone> = zones()
                .iter()
                .filter(|zone| zone.origin() == zone::Origin::Operator)
                .map(|zone| {
                    let policy = zone::UpdatePolicy::new(vec![rule.clone()]);
                    zone.clone().with_policy(policy)
                })
                .collect();
            let zones = zone::Zones::new(held, zone::Served::Upstream).unwrap();
            let service = DnsService::new().with_zones(Arc::new(zones));
            let running = service.settings();
            let listed = match listed {
                true => vec![dns_proto::IpNet::parse("127.0.0.1").unwrap()],
                false => Vec::new(),
            };
            service.reload(
                tadoru_core::Revision::new(1),
                pipeline::Settings {
                    proxy_protocol_from: listed,
                    ..running
                },
            );
            service
        }

        /// The code of the answer to `header` and an update in one datagram.
        async fn update_through(socket: &UdpSocket, to: SocketAddr, header: &[u8]) -> Rcode {
            let mut datagram = header.to_vec();
            datagram.extend_from_slice(&update_bytes());
            socket.send_to(&datagram, to).await.unwrap();
            let mut buffer = [0u8; DATAGRAM];
            let received =
                tokio::time::timeout(Duration::from_secs(5), socket.recv_from(&mut buffer))
                    .await
                    .expect("an answer")
                    .unwrap();
            assert_eq!(received.1, to, "the answer came from another address");
            Message::parse(&buffer[..received.0])
                .expect("an answer with no header in front")
                .rcode()
        }

        /// An update behind a PROXY header is REFUSED at the load balancer: a header that names a
        /// client that the rule admits, a `LOCAL` header, and a `PROXY` header of the family
        /// `UNSPEC`, which names no client either. The control: the same update with no header,
        /// from the load balancer itself where it is not listed, passes every rule. Break: a
        /// worker that builds a context with no relay, or a refusal of the claim alone.
        #[tokio::test]
        async fn an_update_behind_a_proxy_header_is_refused() {
            let (socket, address, _running) = worker_with(updated(false)).await;
            assert_eq!(
                update_through(&socket, address, b"").await,
                Rcode::NOTIMP,
                "the update with no header passes the rules"
            );
            let (socket, address, _running) = worker_with(updated(true)).await;
            let unspec = [
                0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A, 0x21, 0x02,
                0x00, 0x00,
            ];
            for (header, form) in [
                (proxy_v2(client(), Carrier::Datagram, b""), "a client"),
                (proxy_v2(Header::Local, Carrier::Datagram, b""), "LOCAL"),
                (unspec.to_vec(), "UNSPEC"),
            ] {
                let rcode = update_through(&socket, address, &header).await;
                assert_eq!(rcode, Rcode::REFUSED, "{form}");
            }
        }
    }

    /// A datagram whose source is in the mapped form gets no answer and is counted, and no rule
    /// reads it. The worker runs on a test socket of both families, so a query from 127.0.0.1
    /// arrives as `::ffff:127.0.0.1`. A query from `::1` to the same socket is the control. Before,
    /// the mapped peer reached the pipeline and was answered as the `default` client.
    #[test]
    fn a_peer_in_the_mapped_form_is_dropped_and_counted() {
        if !crate::testing::ipv6_loopback() {
            return;
        }
        let tally = crate::testing::Tally::default();
        counted_by(&tally, async {
            let socket = crate::testing::dual_stack(socket2::Type::DGRAM);
            let server = UdpSocket::from_std(socket.into()).unwrap();
            let port = server.local_addr().unwrap().port();
            let service = DnsService::new().with_zones(zones());
            let _running = tokio::spawn(async move { worker(server, service, 1232, 0).await });
            let query = query_bytes(b"\x07example\x04test\x00");
            let mut buffer = [0u8; DATAGRAM];

            let native = UdpSocket::bind("[::1]:0").await.unwrap();
            native.send_to(&query, ("::1", port)).await.unwrap();
            let answered =
                tokio::time::timeout(Duration::from_secs(2), native.recv_from(&mut buffer));
            assert!(answered.await.is_ok(), "the control got no answer");

            let mapped = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            mapped.send_to(&query, ("127.0.0.1", port)).await.unwrap();
            until("the mapped peer was not counted", || {
                tally.of(telemetry::FORGED_PEERS, "transport", "udp") == 1
            })
            .await;
            let silent =
                tokio::time::timeout(Duration::from_millis(300), mapped.recv_from(&mut buffer));
            assert!(silent.await.is_err(), "the mapped peer was answered");
            assert_eq!(tally.total(telemetry::FORGED_PEERS), 1);
            assert_eq!(tally.of(telemetry::UDP_DROPPED, "reason", "forged"), 1);
            assert_eq!(
                tally.total(telemetry::UDP_DROPPED),
                1,
                "the control was dropped"
            );
        });
    }

    /// The bytes that the future of one datagram may take. It holds the future of `handle`
    /// (3,352 bytes), the room of its fields and the state of the send, and measures 3,816. The
    /// budget is the measure with a margin of about 7 percent, so a value of a kilobyte that lives
    /// across an await in the task shows here.
    const DATAGRAM_FUTURE_BUDGET: usize = 4_096;

    /// Each datagram spawns this future, so its size is reserved for each query in flight.
    #[tokio::test]
    async fn the_future_of_a_datagram_stays_within_its_budget() {
        let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let permit = Arc::new(Semaphore::new(1)).acquire_owned().await.unwrap();
        let reply_to = SocketAddr::from(([192, 168, 0, 1], 53535));
        let peer = pipeline::PeerAddress::new(reply_to).unwrap();
        let context = QueryContext {
            client: peer,
            arrived_on: socket.local_addr().unwrap(),
            transport: Transport::Udp,
            max_udp_payload: 1232,
            received_at: std::time::Instant::now(),
            client_address: None,
            relays: pipeline::Relays::PLAIN,
            gate: None,
        };
        let task = answer_datagram(Datagram {
            service: DnsService::new(),
            socket,
            bytes: vec![0; 12],
            context,
            reply_to,
            peer,
            silent: Counter::noop(),
            permit,
        });
        let size = std::mem::size_of_val(&task);
        println!("future of a datagram: {size} bytes, budget {DATAGRAM_FUTURE_BUDGET}");
        assert!(
            size <= DATAGRAM_FUTURE_BUDGET,
            "the future of a datagram is {size} bytes, over its budget of {DATAGRAM_FUTURE_BUDGET}: \
             a large value now lives across an await of the task of every query"
        );
    }
}
