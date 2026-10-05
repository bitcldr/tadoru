//! The TCP transport.
//!
//! TCP is not a fallback. RFC 7766 section 5 requires it, DNS over TLS builds on
//! it in phase 08, and zone transfers need it in phase 10. A client also arrives
//! here whenever a UDP answer came back truncated.
//!
//! Each message is framed by a two-byte length prefix (RFC 1035 section 4.2.2).
//! One connection carries many queries, and answers leave in whatever order they
//! finish (RFC 7766 section 7), so one slow query does not hold up the rest.
//!
//! See `docs/01-wire-format-and-transports/06-tcp-transport.md`.

use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use metrics::{counter, gauge};
use pipeline::telemetry;
use pipeline::{DnsService, QueryContext, Response, Transport};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc};
use tracing::{Instrument, debug, trace_span, warn};

/// How long a connection can sit between queries before we close it
/// (RFC 7766 section 6.2.3).
const IDLE_TIMEOUT: Duration = Duration::from_secs(10);

/// How long we wait for the rest of a message once its length prefix arrived.
///
/// This is what closes a connection that sends one byte per second to hold a
/// slot open.
pub(crate) const READ_TIMEOUT: Duration = Duration::from_secs(10);

/// How long one answer can take to reach the peer.
///
/// A peer that sends queries and then stops reading fills its socket buffer.
/// Without this timeout the writer waits there for ever, the channel fills, the
/// reader stops, and the connection holds its permit until the process ends.
/// One thousand such peers close the door on everyone else.
pub(crate) const WRITE_TIMEOUT: Duration = Duration::from_secs(10);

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

/// What one transport changes in the connection loop.
///
/// Plain TCP and DNS over TLS run the same loop. They differ in the transport that every query
/// names, in how long an idle connection stays open, and in how a connection closes
/// (`08-encrypted-transports/01-dot.md`).
pub(crate) struct Profile<C> {
    /// The transport that the query log and every metric label name.
    pub(crate) transport: Transport,
    /// How long a connection can sit between queries before it closes (RFC 7766 section 6.2.3).
    pub(crate) idle_timeout: Duration,
    /// How a connection that ends in order closes. It receives the whole stream back.
    ///
    /// A connection whose writer failed is dropped instead. Its peer stopped reading, so a close
    /// that writes would wait on it too.
    pub(crate) close: C,
}

/// The profile of plain TCP: an idle timeout of 10 seconds, and a close that shuts the write side.
fn plain<S>() -> Profile<fn(S) -> ShutDown<S>> {
    Profile {
        transport: Transport::Tcp,
        idle_timeout: IDLE_TIMEOUT,
        close: ShutDown,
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
        }
    }
}

/// Run the TCP listener until the task is cancelled.
pub async fn serve(
    address: SocketAddr,
    service: DnsService,
    max_udp_payload: u16,
) -> io::Result<()> {
    serve_bound(bind(address)?, service, max_udp_payload).await
}

/// A listener bound to one address, not yet accepting.
///
/// The pair of this and [`serve_bound`] is what lets a configuration change bind
/// before it publishes anything (`07-hot-reload.md`).
#[derive(Debug)]
pub struct Bound {
    address: SocketAddr,
    listener: std::net::TcpListener,
}

impl Bound {
    /// The address the listener is actually on.
    pub fn address(&self) -> SocketAddr {
        self.address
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
    let listener = std::net::TcpListener::bind(address)?;
    // Tokio requires this of a listener it adopts, and a blocking accept inside
    // the runtime would stop the worker thread it ran on.
    listener.set_nonblocking(true)?;
    // Read back rather than kept from the request, so a configured port of zero
    // reports the port the operating system chose.
    let address = listener.local_addr()?;
    Ok(Bound { address, listener })
}

/// Accept on a listener that is already bound.
pub async fn serve_bound(
    bound: Bound,
    service: DnsService,
    max_udp_payload: u16,
) -> io::Result<()> {
    let admitting = service.clone();
    accept_loop(
        bound,
        "tcp",
        admitting,
        |_| false,
        move |stream, admission, client, arrived_on| {
            // The service is cheap to clone and its clones share one socket
            // budget, which is what makes a per-connection copy safe.
            let service = service.clone();
            async move {
                serve_admitted(
                    stream,
                    admission,
                    client,
                    arrived_on,
                    service,
                    max_udp_payload,
                    plain(),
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
/// implementation (`08-encrypted-transports/01-dot.md`).
pub(crate) async fn accept_loop<F, Fut, E>(
    bound: Bound,
    transport: &'static str,
    service: DnsService,
    exempt: E,
    mut serve: F,
) -> io::Result<()>
where
    F: FnMut(tokio::net::TcpStream, Admission, SocketAddr, SocketAddr) -> Fut,
    E: Fn(std::net::IpAddr) -> bool,
    Fut: Future<Output = ()> + Send + 'static,
{
    let Bound { address, listener } = bound;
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

        // The connection's own local address, not the listener's. They differ for
        // a listener bound to a wildcard address: the listener has no address to
        // name and the accepted connection has the one the client reached. A
        // client policy about a listening address needs the second one
        // (`05-client-identity.md`). The listener's address is the fallback,
        // because a socket this server is already reading from has one.
        let arrived_on = stream.local_addr().unwrap_or(address);

        // The client's own cap, before the listener's: a client over its connection limit is
        // closed before anything is read. Before, so an accept the full listener refuses still
        // counts against the client's minute. Found by review. The permit is held for the life
        // of the connection (`05-recursive-resolver/07-rate-limiting.md`).
        // A sender `exempt` names, a trusted reverse proxy, carries the connections of many
        // clients, so it is held to the listener's cap alone (`08-encrypted-transports/02-doh.md`).
        let admitted = match exempt(client.ip()) {
            true => Some(pipeline::rate::Permit::uncounted_connection()),
            false => service.admit_connection(client.ip()),
        };
        let Some(admitted) = admitted else {
            debug!(%client, transport, "refused a connection: the client is at its limit");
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
        let admission = Admission::new(admitted, permit, transport);
        // Finished connections are reaped here rather than awaited. Without this
        // the set grows for the life of the listener, which is the leak a
        // `JoinSet` introduces if nothing ever takes from it.
        while serving.try_join_next().is_some() {}
        serving.spawn(serve(stream, admission, client, arrived_on));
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
    /// a TCP connection (`08-encrypted-transports/01-dot.md`).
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
    client: SocketAddr,
    arrived_on: SocketAddr,
    service: DnsService,
    max_udp_payload: u16,
    profile: Profile<C>,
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
    )
    .await;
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
    client: SocketAddr,
    arrived_on: SocketAddr,
    service: DnsService,
    max_udp_payload: u16,
    profile: Profile<C>,
) where
    S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    C: FnOnce(S) -> F + Send,
    F: Future<Output = ()> + Send,
{
    let Profile {
        transport,
        idle_timeout,
        close,
    } = profile;
    let (mut reader, mut writer) = tokio::io::split(stream);
    // Each answer says whether it is the last this connection sends. A refusal for a client over
    // its rate limit is, and the writer closes after it, so an answer that finished later is not
    // sent after the refusal. Found by review.
    let (responses, mut pending) = mpsc::channel::<(Vec<u8>, bool)>(MAX_IN_FLIGHT);

    // Every query for this connection runs inside this set. Dropping the set
    // cancels them, so work cannot outlive the connection that asked for it and
    // escape the connection limit.
    let mut queries = tokio::task::JoinSet::new();

    // The writer gives its half back when it ends in order, which is what the close needs. A
    // writer that failed gives nothing back, and the connection is dropped.
    //
    // The writer lives in a set of its own, so a cancelled connection aborts it. A detached task
    // kept the socket for up to the write timeout after the admission gave its permits back.
    // Found by review.
    let mut write_side = tokio::task::JoinSet::new();
    write_side.spawn(async move {
        while let Some((answer, last)) = pending.recv().await {
            let Some(framed) = frame(&answer) else {
                // The pipeline keeps every message inside the wire limit, so
                // this cannot happen. Closing is still safer than sending a
                // length that means something else.
                warn!(%client, len = answer.len(), "response too long to frame");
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
            // call costs it a return (`08-encrypted-transports/01-dot.md`).
            let sent = tokio::time::timeout(WRITE_TIMEOUT, async {
                writer.write_all(&framed).await?;
                writer.flush().await
            })
            .await;
            match sent {
                Ok(Ok(())) if last => break,
                Ok(Ok(())) => {}
                Ok(Err(_)) => return None,
                Err(_) => {
                    debug!(%client, "closing a connection that stopped reading");
                    return None;
                }
            }
        }
        Some(writer)
    });

    // Told by a query whose answer ends the connection, which is a client over its rate limit.
    // The read below waits on it beside the socket, so the loop stops reading at once.
    let closing = std::sync::Arc::new(tokio::sync::Notify::new());
    // The one point of admission for the queries of this connection. `handle` admits each query
    // through it, and closes it on a claim the policy no longer trusts or on an answer that ends
    // the connection (`08-encrypted-transports/07-proxy-protocol.md`).
    // Once it is closed, by `handle` or by the check before a read, the loop drains rather than
    // cancels: the queries the gate admitted finish, inside a hard bound. The gate decides, rather
    // than a flag of the query that closed it, so the reader cannot leave on the closed gate before
    // that query sets the flag. Found by review.
    let gate = std::sync::Arc::new(pipeline::ConnectionGate::default());

    loop {
        // The check before each read, from the policy that runs now. It saves the read of a query
        // that `handle` would refuse, and it guarantees nothing: `handle` decides. No PROXY header
        // is read on this loop yet, so a peer that the list names now must not be read as plain
        // DNS (`08-encrypted-transports/07-proxy-protocol.md`).
        if gate.is_draining() {
            break;
        }
        if service.expects_proxy_header(client.ip()) {
            gate.close();
            break;
        }

        // A connection with nothing to say is closed rather than held open.
        let mut length = [0u8; 2];
        tokio::select! {
            read = tokio::time::timeout(idle_timeout, reader.read_exact(&mut length)) => match read {
                Ok(Ok(_)) => {}
                // A closed connection and an idle one both end the loop. Neither is
                // an error worth reporting.
                Ok(Err(_)) | Err(_) => break,
            },
            () = closing.notified() => break,
        }

        // The slot is reserved before the body is read, so the peer cannot make
        // this connection hold a 64 KiB buffer for every query it has in flight.
        // When the peer has MAX_IN_FLIGHT queries outstanding, this waits, the
        // socket is not read, and the peer's own send buffer fills. That is the
        // backpressure.
        let Ok(slot) = responses.clone().reserve_owned().await else {
            break;
        };

        // The body is read beside the close signal as well, so a peer that sends half a message
        // after its refusal does not hold the connection for the read timeout. Found by review.
        let mut query = vec![0u8; usize::from(u16::from_be_bytes(length))];
        tokio::select! {
            read = tokio::time::timeout(READ_TIMEOUT, reader.read_exact(&mut query)) => match read {
                Ok(Ok(_)) => {}
                Ok(Err(_)) | Err(_) => break,
            },
            () = closing.notified() => break,
        }

        let service = service.clone();
        let closing = std::sync::Arc::clone(&closing);
        let gate = std::sync::Arc::clone(&gate);
        queries.spawn(async move {
            let context = QueryContext {
                client,
                arrived_on,
                transport,
                max_udp_payload,
                received_at: std::time::Instant::now(),
                client_address: None,
                relays: pipeline::Relays::PLAIN,
                gate: Some(gate),
            };

            let mut answer = Vec::new();
            let outcome = service
                .handle(&query, context, &mut answer)
                .instrument(trace_span!("query", %client, transport = transport.label()))
                .await;
            match outcome {
                Response::Answered => {
                    slot.send((answer, false));
                }
                // The refusal goes out as the last answer, and the reader stops. The writer sends
                // what was queued before it and closes the socket
                // (`05-recursive-resolver/07-rate-limiting.md`).
                Response::AnsweredThenClose => {
                    slot.send((answer, true));
                    closing.notify_one();
                }
                // A dropped slot frees the capacity without sending anything, which is what
                // silence means here.
                Response::Drop => {}
                // A claim the running policy no longer trusts, or a gate that drains: no answer,
                // and the reader stops (`08-encrypted-transports/07-proxy-protocol.md`).
                Response::Close => closing.notify_one(),
            }
        });

        // Reap finished queries so the set does not grow for a long-lived
        // connection.
        while queries.try_join_next().is_some() {}
    }

    // A connection whose gate closed drains. Each query the gate admitted ends at the deadline
    // that `admit` gave it, and its answer then goes out under `WRITE_TIMEOUT`. So the drain ends
    // at the hard bound: `WRITE_TIMEOUT` after the later of now and the latest admitted deadline.
    // No query enters after the close, so nothing moves the bound. At the bound the connection is
    // dropped, and its permit returns (`08-encrypted-transports/07-proxy-protocol.md`).
    //
    // An answer that ends the connection for a rate limit closes the gate too. It is the last
    // answer: the writer ends after it, and the drain ends with the writer, so the queries behind
    // it are cancelled as before, and the refusal itself is never cut. Found by review.
    if gate.is_draining() {
        let now = tokio::time::Instant::now();
        let bound = gate.close().map_or(now, |latest| latest.max(now)) + WRITE_TIMEOUT;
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
    if let Some(Ok(Some(writer))) = write_side.join_next().await {
        close(reader.unsplit(writer)).await;
    }
}

/// One message with its two-octet length in front (RFC 1035 section 4.2.2), ready for one
/// write. `None` for a message too long for the length field to say.
pub(crate) fn frame(message: &[u8]) -> Option<Vec<u8>> {
    let len = u16::try_from(message.len()).ok()?;
    let mut framed = Vec::with_capacity(2 + message.len());
    framed.extend_from_slice(&len.to_be_bytes());
    framed.extend_from_slice(message);
    Some(framed)
}

/// Serve one plain TCP connection over a stream that did not come through the accept loop.
///
/// `arrived_on` is the address the listener that accepted this connection is
/// bound to. A stream with no socket under it, such as the one the tests use, has
/// no such address, so the caller names the listener it stands for.
pub async fn serve_stream<S>(
    stream: S,
    client: SocketAddr,
    arrived_on: SocketAddr,
    service: DnsService,
    max_udp_payload: u16,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Send + 'static,
{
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
        plain(),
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
    let framed = frame(message)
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

    /// Serve one connection over an in-memory stream, which needs no socket and
    /// no port. The same code serves a TLS stream in phase 08.
    fn connected() -> (DuplexStream, tokio::task::JoinHandle<()>) {
        let (client, server) = tokio::io::duplex(64 * 1024);
        let address: SocketAddr = "192.0.2.1:53535".parse().unwrap();
        let arrived_on: SocketAddr = "192.0.2.53:53".parse().unwrap();
        let task = tokio::spawn(async move {
            serve_connection(
                server,
                address,
                arrived_on,
                DnsService::new().with_zones(zones()),
                1232,
                plain(),
            )
            .await;
        });
        (client, task)
    }

    /// A revision that names a peer with a plain connection open in `proxy_protocol_from` closes
    /// the connection at its next query, with no answer. The transport read no header from the
    /// peer, and the running policy now says it must send one
    /// (`08-encrypted-transports/07-proxy-protocol.md`).
    #[tokio::test]
    async fn a_revision_that_lists_the_peer_closes_its_plain_connection() {
        let (mut client, server) = tokio::io::duplex(64 * 1024);
        let service = DnsService::new().with_zones(zones());
        let serving = service.clone();
        let task = tokio::spawn(async move {
            serve_connection(
                server,
                "192.0.2.1:53535".parse().unwrap(),
                "192.0.2.53:53".parse().unwrap(),
                serving,
                1232,
                plain(),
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
            2,
            pipeline::Settings {
                proxy_protocol_from: vec![tadoru_core::IpNet::parse("192.0.2.1").unwrap()],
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
                "192.0.2.1:53535".parse().unwrap(),
                "192.0.2.53:53".parse().unwrap(),
                service,
                1232,
                plain(),
            )
            .await;
        });
        (client, task)
    }

    /// List the peer in `proxy_protocol_from`, and change the rest of the settings as `change`
    /// says, as one revision does.
    fn list_the_peer(service: &DnsService, change: impl FnOnce(&mut pipeline::Settings)) {
        let mut settings = service.settings();
        settings.proxy_protocol_from = vec![tadoru_core::IpNet::parse("192.0.2.1").unwrap()];
        change(&mut settings);
        service.reload(2, settings);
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
    /// closes (`08-encrypted-transports/07-proxy-protocol.md`).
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
        let framed = frame(&query_bytes(0xA, b"\x07example\x04test\x00")).unwrap();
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
    /// after it (`05-recursive-resolver/07-rate-limiting.md`). Silence there protects nothing.
    #[tokio::test]
    async fn a_client_past_its_rate_limit_is_refused_and_closed() {
        let (mut client, server) = tokio::io::duplex(64 * 1024);
        let service = DnsService::new();
        service.reload(
            1,
            pipeline::Settings {
                zones: zones(),
                rates: tadoru_core::RateLimits::new(1, Vec::new()),
                recursion: tadoru_core::Recursion::of(vec![
                    tadoru_core::IpNet::parse("0.0.0.0/0").unwrap(),
                ]),
                ..pipeline::Settings::default()
            },
        );
        let task = tokio::spawn(async move {
            serve_connection(
                server,
                "192.0.2.1:53535".parse().unwrap(),
                "192.0.2.53:53".parse().unwrap(),
                service,
                1232,
                plain(),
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
    /// a connection it closes gives its place back (`05-recursive-resolver/07-rate-limiting.md`).
    #[tokio::test]
    async fn a_client_past_its_connection_cap_is_closed() {
        let bound = bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let address = bound.address();
        let service = DnsService::new();
        service.reload(
            1,
            pipeline::Settings {
                zones: zones(),
                rates: tadoru_core::RateLimits::off().with_connections(1),
                ..pipeline::Settings::default()
            },
        );
        let serving = tokio::spawn(serve_bound(bound, service, 1232));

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
    /// no answer has the chance to overtake another. The mechanism is in place:
    /// each query is spawned and sends when it finishes. Proving it needs a
    /// pipeline that can be slow, which arrives with upstream queries in
    /// phase 02.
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
        let address: SocketAddr = "192.0.2.1:53535".parse().unwrap();
        let arrived_on: SocketAddr = "192.0.2.53:53".parse().unwrap();
        let task = tokio::spawn(async move {
            serve_connection(
                server,
                address,
                arrived_on,
                DnsService::new().with_zones(zones()),
                1232,
                plain(),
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
            "192.0.2.1:53535".parse().unwrap(),
            "192.0.2.53:53".parse().unwrap(),
            DnsService::new().with_zones(zones()),
            1232,
            plain(),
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

    /// A connection that holds its admission already is not admitted a second time, and it
    /// holds one slot of the listener until it ends.
    ///
    /// A transport with a handshake takes both before the handshake. With a cap of one connection
    /// for the client, a second admission refuses the connection it is serving.
    #[tokio::test]
    async fn an_admitted_connection_holds_one_permit_and_one_slot() {
        let service = DnsService::new();
        service.reload(
            1,
            pipeline::Settings {
                zones: zones(),
                rates: tadoru_core::RateLimits::off().with_connections(1),
                ..pipeline::Settings::default()
            },
        );
        let client_address: SocketAddr = "192.0.2.1:53535".parse().unwrap();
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
            client_address,
            "192.0.2.53:853".parse().unwrap(),
            service.clone(),
            1232,
            plain(),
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
        let client_address: SocketAddr = "192.0.2.1:53535".parse().unwrap();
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
            idle_timeout: IDLE_TIMEOUT,
            close: move |stream: DuplexStream| async move {
                let _ = closing.send(());
                let _ = released.await;
                drop(stream);
            },
        };

        let (client, server) = tokio::io::duplex(64 * 1024);
        let task = tokio::spawn(serve_admitted(
            server,
            admission,
            client_address,
            "192.0.2.53:853".parse().unwrap(),
            service,
            1232,
            profile,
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
            idle_timeout: IDLE_TIMEOUT,
            close: move |_stream: DuplexStream| async move {
                ran.store(true, std::sync::atomic::Ordering::SeqCst);
            },
        };
        let task = tokio::spawn(serve_connection(
            server,
            "192.0.2.1:53535".parse().unwrap(),
            "192.0.2.53:53".parse().unwrap(),
            DnsService::new().with_zones(zones()),
            1232,
            profile,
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
}
