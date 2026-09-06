//! The UDP transport.
//!
//! One datagram carries one query, and one datagram carries its answer. There is
//! no connection and no state between packets, which is what makes UDP fast and
//! what makes it the vector every later defense guards.
//!
//! See `docs/01-wire-format-and-transports/05-udp-transport.md`.

use std::io;
use std::net::SocketAddr;
use std::time::Duration;

use pipeline::{DnsService, QueryContext, Response, Transport};
use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::UdpSocket;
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
    reject_wildcard(address)?;

    let workers = workers.max(1);

    // Every socket binds before any worker starts, so a bind failure is
    // reported rather than leaving the listener half up.
    let mut sockets = Vec::with_capacity(workers);
    for _ in 0..workers {
        sockets.push(bind(address, workers > 1)?);
    }

    let mut running = tokio::task::JoinSet::new();
    for socket in sockets {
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
    if !address.ip().is_unspecified() {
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
fn bind(address: SocketAddr, share_address: bool) -> io::Result<UdpSocket> {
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
    UdpSocket::from_std(socket.into())
}

/// True for an error that describes a past datagram rather than this socket.
///
/// A UDP socket reports these from the error queue. The socket itself is still
/// usable, so the worker continues.
fn is_transient(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::ConnectionRefused
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::HostUnreachable
            | io::ErrorKind::NetworkUnreachable
            | io::ErrorKind::Interrupted
    )
}

/// Read, answer, reply, and do it again.
///
/// The query is answered inline rather than in a spawned task. The pipeline is
/// short and does no waiting in this phase, so a spawn costs more than it
/// saves. Phase 02 spawns the slow path only, when a cache miss has to wait for
/// an upstream server.
async fn worker(socket: UdpSocket, service: DnsService, max_udp_payload: u16) -> io::Result<()> {
    // Both buffers live as long as the worker, so the transport allocates
    // nothing for each query. The pipeline still allocates for the answer it
    // builds.
    //
    // One byte more than the limit, so a datagram that fills the buffer is
    // recognized as oversized rather than silently cut.
    let mut query = vec![0u8; MAX_DATAGRAM + 1];
    let mut answer = Vec::with_capacity(MAX_DATAGRAM);

    loop {
        let (len, client) = match socket.recv_from(&mut query).await {
            Ok(received) => received,
            // A receive error says nothing about the next datagram. Linux
            // reports ECONNREFUSED here when an earlier answer bounced off a
            // closed port, so an unreachable peer must not remove this worker.
            Err(error) if is_transient(&error) => {
                debug!(%error, "ignoring a transient UDP receive error");
                continue;
            }
            Err(error) => return Err(error),
        };

        // The kernel dropped the rest of this datagram, so what we hold is not
        // what the peer sent.
        if len > MAX_DATAGRAM {
            debug!(%client, "dropped an oversized datagram");
            continue;
        }

        let context = QueryContext {
            client,
            transport: Transport::Udp,
            max_udp_payload,
            received_at: std::time::Instant::now(),
        };

        answer.clear();

        // A span, not a log line. One line per query is a denial of service this
        // server performs on itself, so the detail sits at trace level and the
        // numbers live in metrics. The span follows the query across every await
        // point inside the pipeline.
        let outcome = service
            .handle(&query[..len], context, &mut answer)
            .instrument(trace_span!("query", %client, transport = "udp"))
            .await;

        // Silence is the whole response to a packet we cannot read. A reply to a
        // forged source address turns this server into an amplifier.
        if outcome == Response::Drop {
            debug!(%client, "dropped an unreadable datagram");
            continue;
        }

        match tokio::time::timeout(SEND_TIMEOUT, socket.send_to(&answer, client)).await {
            Ok(Ok(_)) => {}
            // One failed send says nothing about the next one, so the worker
            // keeps going.
            Ok(Err(error)) => warn!(%client, %error, "could not send a UDP response"),
            Err(_) => warn!(%client, "gave up sending a UDP response"),
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use dns_proto::{Class, Message, Rcode, RecordType};
    use std::time::Duration;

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
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = server.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = worker(server, DnsService::new(), 1232).await;
        });
        (UdpSocket::bind("127.0.0.1:0").await.unwrap(), address)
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
    #[test]
    fn a_bounced_answer_is_transient() {
        assert!(is_transient(&io::Error::from(
            io::ErrorKind::ConnectionRefused
        )));
        assert!(is_transient(&io::Error::from(
            io::ErrorKind::ConnectionReset
        )));
        assert!(!is_transient(&io::Error::from(io::ErrorKind::AddrInUse)));
    }
}
