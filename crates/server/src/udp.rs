//! The UDP transport.
//!
//! One datagram carries one query, and one datagram carries its answer. There is
//! no connection and no state between packets, which is what makes UDP fast and
//! what makes it the vector every later defense guards.
//!
//! See `docs/01-wire-format-and-transports/05-udp-transport.md`.

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use pipeline::{DnsService, QueryContext, Response, Transport};
use socket2::{Domain, Protocol, Socket, Type};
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
/// 4096 is above every payload size a real client advertises.
const MAX_DATAGRAM: usize = 4096;

/// How long one answer can take to leave.
///
/// A full local send buffer must not stop this worker serving everyone else on
/// its socket.
const SEND_TIMEOUT: Duration = Duration::from_secs(2);

/// How many queries one worker will have in flight at once.
///
/// Phase 01 answered every query inline, because nothing waited. Phase 02
/// forwards, and a forwarded query waits up to three seconds, so answering
/// inline would let one slow lookup stall every other query on that socket,
/// including the ones this server answers from its own data.
///
/// The bound is what stops that becoming the opposite problem. Without it a
/// flood spawns a task per datagram, which is memory an attacker chooses the
/// size of. At the bound the worker stops reading and the pressure stays in the
/// kernel's receive queue, where it belongs.
const MAX_IN_FLIGHT: usize = 256;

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
/// nothing has changed yet (`07-hot-reload.md`).
#[derive(Debug)]
pub struct Bound {
    address: SocketAddr,
    /// Held as the standard library's sockets, not tokio's. Turning one into a
    /// tokio socket registers it with the reactor, and there is no reactor on
    /// the thread that binds: the caller is the configuration write path, which
    /// runs on its own thread and holds a lock. [`serve_bound`] converts them.
    sockets: Vec<std::net::UdpSocket>,
}

impl Bound {
    /// The address the sockets are actually on.
    ///
    /// Read back from the socket rather than kept from the request, so a
    /// configured port of zero reports the port the operating system chose. The
    /// configuration refuses port zero (`02-config-files.md`); a test uses it.
    pub fn address(&self) -> SocketAddr {
        self.address
    }
}

/// Bind every worker's socket, and serve on none of them yet.
///
/// Synchronous, because the caller is the configuration write path and it holds
/// a lock rather than an async runtime.
///
/// A wildcard address is refused. See [`reject_wildcard`] for the reason.
pub fn bind_all(address: SocketAddr, workers: usize) -> io::Result<Bound> {
    reject_wildcard(address)?;
    let workers = workers.max(1);

    // Every socket binds before any worker starts, so a bind failure is
    // reported rather than leaving the listener half up.
    let mut sockets = Vec::with_capacity(workers);
    let first = bind(address, workers > 1)?;
    // Read back from the first socket, so a requested port of zero becomes the
    // port the operating system chose. Every other socket binds to that address
    // rather than to the request, or a request for port zero would put each
    // worker on a port of its own. One of those workers would then answer at an
    // address `Bound::address` never named, and a worker reports its own address
    // as the one a query arrived on (`05-client-identity.md`).
    let address = first.local_addr()?;
    sockets.push(first);
    for _ in 1..workers {
        sockets.push(bind(address, workers > 1)?);
    }
    Ok(Bound { address, sockets })
}

/// Serve on sockets that are already bound.
pub async fn serve_bound(
    bound: Bound,
    service: DnsService,
    max_udp_payload: u16,
) -> io::Result<()> {
    let Bound { address, sockets } = bound;
    let workers = sockets.len();

    let mut running = tokio::task::JoinSet::new();
    for socket in sockets {
        // Registered with the reactor here, inside the runtime, which is the
        // reason `Bound` holds the standard library's socket.
        let socket = UdpSocket::from_std(socket)?;
        let service = service.clone();
        running.spawn(async move { worker(socket, service, max_udp_payload).await });
    }

    debug!(%address, workers, "UDP listener started");

    // One worker stopping means this address is served by fewer workers than it
    // promises, and a lost worker is invisible from outside. The listener ends,
    // and the caller decides what that means.
    match running.join_next().await {
        Some(Ok(result)) => result,
        Some(Err(error)) => Err(io::Error::other(format!("UDP worker panicked: {error}"))),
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
/// That option also lets another process on the same host, running as the same
/// user, join the group and receive some of our traffic. No socket option
/// prevents it. Two things limit the exposure. The option is asked for only when
/// more than one worker needs it. Beyond that the protection is at the host: run
/// the server as its own user and let nothing else run as that user. Phase 04
/// packaging owns that part.
fn bind(address: SocketAddr, share_address: bool) -> io::Result<std::net::UdpSocket> {
    let domain = match address {
        SocketAddr::V4(_) => Domain::IPV4,
        SocketAddr::V6(_) => Domain::IPV6,
    };
    let socket = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;

    // Asked for only when several workers share the address. A single worker
    // needs no sharing, and a socket that does not share cannot be joined, so
    // the smallest deployment carries none of the risk described above.
    if share_address {
        socket.set_reuse_address(true)?;
        socket.set_reuse_port(true)?;
    }

    socket.set_nonblocking(true)?;
    socket.bind(&address.into())?;
    Ok(socket.into())
}

/// Read, hand the query to a task, and do it again.
///
/// Phase 01 answered inline, because the pipeline did no waiting. Phase 02
/// forwards, and a forwarded query waits up to three seconds, so one slow
/// lookup would hold every other query on this socket. Each query now runs in
/// its own task, at the cost of one copy of the datagram and one task per
/// query. The number in flight is bounded, and the bound is what keeps a flood
/// from turning into memory.
/// The DNS message of one datagram from `client`, and what its PROXY header said, or `None` where
/// the datagram is dropped (`08-encrypted-transports/07-proxy-protocol.md`).
///
/// From a listed source the datagram must start with a header, which takes `Carrier::Datagram`:
/// a version 1 header and a version 2 header for `STREAM` are refused. The answer goes back to the
/// peer, the load balancer, with no header, because the load balancer knows its client. From any
/// other source a datagram that starts with a header is dropped and counted under `untrusted`, so
/// a load balancer missing from the list gets no FORMERR back. An answer to bad data from a load
/// balancer helps nobody, so a refused header is dropped with no answer too.
fn unwrap_relay<'a>(
    datagram: &'a [u8],
    client: SocketAddr,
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

async fn worker(socket: UdpSocket, service: DnsService, max_udp_payload: u16) -> io::Result<()> {
    // The same for every datagram this worker reads, because the socket is bound
    // to one address and a wildcard bind is refused. A wildcard socket would need
    // the destination address of each datagram from the kernel, which nothing here
    // reads (`05-client-identity.md`).
    let arrived_on = socket.local_addr()?;
    // One byte more than the limit, so a datagram that fills the buffer is
    // recognized as oversized rather than silently cut. A datagram from a load balancer carries a
    // PROXY header in front of its DNS message, so the buffer has room for the largest header too
    // (`08-encrypted-transports/07-proxy-protocol.md`).
    let mut query = vec![0u8; MAX_DATAGRAM + crate::proxy::LONGEST + 1];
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

        let (len, client) = match socket.recv_from(&mut query).await {
            Ok(received) => {
                failures.cleared();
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

        // A source in `proxy_protocol_from` puts a PROXY header in front of each datagram, and a
        // source outside it never has one read (`08-encrypted-transports/07-proxy-protocol.md`).
        let Some((dns, relayed)) = unwrap_relay(&query[..len], client, &service) else {
            continue;
        };
        if dns.len() > MAX_DATAGRAM {
            debug!(%client, len, "dropped an oversized datagram");
            continue;
        }

        let mut context = QueryContext {
            client,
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

        // A span, not a log line. One line per query is a denial of service this
        // server performs on itself, so the detail sits at trace level and the
        // numbers live in metrics. The span follows the query across every await
        // point inside the pipeline.
        // Finished tasks are reaped here rather than awaited. Without this the
        // set grows for the life of the worker, which is the leak a `JoinSet`
        // introduces if nothing ever takes from it.
        while queries.try_join_next().is_some() {}

        queries.spawn(
            async move {
                let mut answer = Vec::with_capacity(MAX_DATAGRAM);
                let outcome = service.handle(&bytes, context, &mut answer).await;

                // Silence is the whole response to a packet we cannot read, and to a client
                // over its rate limit. A reply to a forged source address turns this server
                // into an amplifier.
                // A query the policy closes on gets the same silence: a datagram has no
                // connection to close (`08-encrypted-transports/07-proxy-protocol.md`).
                if matches!(outcome, Response::Drop | Response::Close) {
                    debug!(%client, "dropped a datagram");
                    return;
                }

                match tokio::time::timeout(SEND_TIMEOUT, socket.send_to(&answer, client)).await {
                    Ok(Ok(_)) => {}
                    // One failed send says nothing about the next one.
                    Ok(Err(error)) => warn!(%client, %error, "could not send a UDP response"),
                    Err(_) => warn!(%client, "gave up sending a UDP response"),
                }

                // Held until the answer is sent, so the bound covers the whole
                // query rather than only the part before the reply.
                drop(permit);
            }
            .instrument(trace_span!("query", %client, transport = "udp")),
        );
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::testing::zones;
    use dns_proto::{Class, Message, Rcode, RecordType};
    use pipeline::Upstream;
    use std::time::Duration;
    use tokio::task::JoinHandle;

    /// One worker's socket cannot be bound twice, which is what makes a
    /// preflight able to refuse a change (`07-hot-reload.md`).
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
    /// would answer the same configured listener under two names
    /// (`05-client-identity.md`). A requested port of zero is what used to do
    /// that, and only a test asks for one.
    #[test]
    fn every_worker_socket_of_one_listener_holds_its_address() {
        let bound = bind_all("127.0.0.1:0".parse().unwrap(), 3).unwrap();
        assert_eq!(bound.sockets.len(), 3);
        for socket in &bound.sockets {
            assert_eq!(socket.local_addr().unwrap(), bound.address());
        }
    }

    /// A wildcard is refused at the bind, so a configuration that asks for one
    /// fails before anything serves.
    #[test]
    fn a_wildcard_is_refused_before_anything_binds() {
        let error = bind_all("0.0.0.0:0".parse().unwrap(), 1).expect_err("a wildcard");
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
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
            let _ = worker(server, service, 1232).await;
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

        let mut buffer = [0u8; MAX_DATAGRAM];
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

        let mut buffer = [0u8; MAX_DATAGRAM];
        let late =
            tokio::time::timeout(Duration::from_millis(500), client.recv_from(&mut buffer)).await;
        assert!(
            late.is_err(),
            "a cancelled worker answered a query it should have dropped"
        );
    }

    #[tokio::test]
    async fn answers_a_query() {
        let (client, address) = running_worker().await;
        client
            .send_to(&query_bytes(b"\x07example\x04test\x00"), address)
            .await
            .unwrap();

        let mut buffer = [0u8; MAX_DATAGRAM];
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

        let mut buffer = [0u8; MAX_DATAGRAM];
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

        let mut buffer = [0u8; MAX_DATAGRAM];
        let (len, _) = tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut buffer))
            .await
            .expect("the good query still gets an answer")
            .unwrap();
        assert_eq!(Message::parse(&buffer[..len]).unwrap().answers.len(), 1);
    }

    /// Several sockets can hold the same address, which is what lets one worker
    /// run per core without a shared lock.
    ///
    /// This proves the sockets bind. It does not prove the kernel spreads
    /// datagrams evenly across them, which differs between Linux and macOS and
    /// belongs to the benchmark work in phase 04.
    #[tokio::test]
    async fn several_sockets_share_one_address() {
        let first = bind("127.0.0.1:0".parse().unwrap(), true).unwrap();
        let address = first.local_addr().unwrap();
        let second = bind(address, true).expect("a second socket binds the same address");
        assert_eq!(second.local_addr().unwrap(), address);
    }

    /// One worker needs no sharing, and a socket that does not share cannot be
    /// joined by another process.
    #[tokio::test]
    async fn a_lone_socket_does_not_share_its_address() {
        let first = bind("127.0.0.1:0".parse().unwrap(), false).unwrap();
        let address = first.local_addr().unwrap();
        assert!(
            bind(address, true).is_err(),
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
        oversized.resize(MAX_DATAGRAM + 500, 0);
        client.send_to(&oversized, address).await.unwrap();

        let mut buffer = [0u8; MAX_DATAGRAM];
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
    /// datagram (`08-encrypted-transports/07-proxy-protocol.md`).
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
                    1,
                    pipeline::Settings {
                        proxy_protocol_from: vec![tadoru_core::IpNet::parse("127.0.0.1").unwrap()],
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
            let mut buffer = [0u8; MAX_DATAGRAM];
            let received =
                tokio::time::timeout(Duration::from_millis(300), socket.recv_from(&mut buffer))
                    .await
                    .ok()?
                    .unwrap();
            assert_eq!(received.1, to, "the answer came from another address");
            Some(buffer[..received.0].to_vec())
        }

        /// Run `test` on a runtime of this thread, under a recorder of its metrics.
        fn counted(test: impl std::future::Future<Output = ()>) -> crate::testing::Tally {
            let tally = crate::testing::Tally::default();
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            metrics::with_local_recorder(&tally, || runtime.block_on(test));
            tally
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
        }
    }
}
