//! The attempt of the DNS client over DNS over QUIC (`11-console-parity/03-dns-client.md`, "TLS and
//! the name of the certificate", "Padding (decision 494)", task 9).

use std::io::ErrorKind;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use quinn::{
    AsyncUdpSocket, ClientConfig, Connection, ConnectionError, Endpoint, EndpointConfig, ReadError,
    RecvStream, SendStream, TokioRuntime, TransportConfig, UdpPoller, VarInt, WriteError,
};
use tadoru_core::{ClientEncryption, PeerName, Transport};
use tokio::time::Instant;

use super::attempt::Closes;
use super::reply::Broken;
use super::step::{Heard, Within, judged, kind_of, within};
use super::tcp::frame;
use super::{
    Attempt, AttemptOutcome, ClientProtocol, ClientQuery, Gate, Lingering, Local, QueryPadding,
    Sent, Timeout, Transports, Unsent,
};
use crate::client::bind_ephemeral;
use crate::quic::BudgetSocket;

/// The reason of a DoQ attempt on a machine with no trust store that the server reads.
const NO_TRUST_STORE: &str = "this machine has no trust store that the server reads";

/// The code that closes a connection after an answer: no error (RFC 9250 section 4.3).
const DOQ_NO_ERROR: VarInt = VarInt::from_u32(0x0);

/// The code that closes a connection whose server broke the protocol (RFC 9250 section 4.3.3).
const DOQ_PROTOCOL_ERROR: VarInt = VarInt::from_u32(0x2);

/// The code that cancels the stream of a query that stopped waiting (RFC 9250 section 4.3.1).
const DOQ_REQUEST_CANCELLED: VarInt = VarInt::from_u32(0x3);

/// The largest stream of an answer: the length field and the largest DNS message.
const MOST_STREAM: usize = 2 + 65535;

/// The most that the task of the close waits for the cancel of a stream to leave, before it closes
/// the connection anyway (reviews DQ-P-004 and DQ9-002).
const MOST_CANCEL_WAIT: Duration = Duration::from_millis(50);

/// The least that the task of the close waits for the cancel of a stream to leave, and the step at
/// which it looks again.
const CANCEL_STEP: Duration = Duration::from_millis(1);

/// Ask the server of `query` its question once over DNS over QUIC, and end by `deadline`.
///
/// `deadline` is the absolute end of this attempt: the caller gives the smaller of the time of an
/// attempt and the time that the query has left. The one deadline covers the bind, the handshake,
/// the open of the stream, the write and its FIN, and each read. `elapsed` ends at the result.
///
/// The attempt owns its endpoint. Its socket holds its place of the budget until it closes, which
/// can be after the attempt returned: quinn closes it once the drain of the connection ends (RFC
/// 9000 section 10.2). The attempt registers the socket in `lingering` as soon as it exists, so the
/// owner of the query knows when it closed, after a cancel too (decision 518). The close never
/// waits past the deadline: a task of its own tries to send the cancel of the stream first, then
/// closes the connection and the endpoint, and waits for the drain (see `Closing`).
///
/// The steps, and where each ends:
///
/// 1. A server that is not asked over DoQ: [`Unsent::NotQuic`], with nothing opened.
/// 2. No time left: [`Timeout::NoTimeLeft`].
/// 3. No QUIC client, so no trust store, or a TLS client that quinn cannot take: `tls`, with no
///    socket.
/// 4. The query with the ID 0 (RFC 9250 section 4.2.1), the gate for QUIC before a place of the
///    budget, and the budget.
/// 5. The bind of the socket of the endpoint, through the outbound rules: [`Local::Bind`].
/// 6. The handshake, with the ALPN `doq`, the name of the certificate of the target and no
///    resumption. A query without EDNS pads its datagrams of application data to the MTU
///    (`pad_to_mtu`, decision 494). quinn does not pad a loss probe. RFC 9000 pads the datagrams
///    that carry an Initial packet, and a datagram of Handshake packets alone can go unpadded
///    (review DQ9-004). The server may open no stream.
/// 7. One stream: the length field and the query, then FIN (RFC 9250 section 4.2). A stop of the
///    stream by the server is a protocol error. quinn drops a stop that comes after the server
///    acknowledged the whole query, so the attempt then waits for the reply.
/// 8. Counted reads of the whole stream until its FIN, at most 65537 octets, then the length field,
///    then [`Sent::judge`]: the ID 0, and no option of TCP keepalive (5b).
///
/// A reply that breaks a rule closes the connection with `DOQ_PROTOCOL_ERROR` (2). A stream or a
/// connection that the server resets or closes is `unreachable`, a timeout of quinn is a timeout,
/// and an alert of TLS is `tls`. quinn reads no ICMP, so a closed port is a timeout. A query never
/// goes on in plain DNS after a failure of QUIC.
///
/// [`super::ask`] calls it for a server over DoQ.
pub(crate) async fn over_doq(
    query: &ClientQuery,
    gate: Gate<'_>,
    transports: &Transports,
    lingering: &Lingering,
    deadline: Instant,
) -> Attempt {
    let started = Instant::now();
    let mut handshake = None;
    let outcome = exchange(query, gate, transports, lingering, deadline, &mut handshake).await;
    // The close goes on in a task of its own, so the time ends at the result.
    let attempt = Attempt::new(Transport::Quic, outcome, started.elapsed());
    match handshake {
        Some(time) => attempt.with_handshake(time),
        None => attempt,
    }
}

/// The steps of [`over_doq`]. `handshake` gets the time of the handshake where it ended.
async fn exchange(
    query: &ClientQuery,
    gate: Gate<'_>,
    transports: &Transports,
    lingering: &Lingering,
    deadline: Instant,
    handshake: &mut Option<Duration>,
) -> AttemptOutcome {
    let ClientProtocol::Encrypted {
        name,
        protocol: ClientEncryption::Quic,
    } = query.server.protocol()
    else {
        return AttemptOutcome::Local(Local::Unsent(Unsent::NotQuic));
    };
    if Instant::now() >= deadline {
        return AttemptOutcome::Timeout(Timeout::NoTimeLeft);
    }
    let crypto = match transports.doq() {
        Some(Ok(crypto)) => crypto,
        Some(Err(reason)) => return AttemptOutcome::Tls(reason.to_owned()),
        None => return AttemptOutcome::Tls(NO_TRUST_STORE.to_owned()),
    };
    let sent = match query.first() {
        Ok(sent) => sent,
        Err(unsent) => return AttemptOutcome::Local(Local::Unsent(unsent)),
    };
    let framed = match frame(&sent) {
        Ok(framed) => framed,
        Err(ended) => return ended,
    };
    let target = query.server.address();
    if let Err(refusal) = gate.check(target, Transport::Quic) {
        return AttemptOutcome::Refused {
            address: target.ip(),
            refusal,
        };
    }
    let heard = Heard::default();
    let endpoint = match open_endpoint(target, transports, lingering, deadline, &heard).await {
        Ok(endpoint) => endpoint,
        Err(ended) => return ended,
    };
    // Declared before the stream, so it drops after the stream sent its cancel.
    let mut closing = Closing {
        endpoint: Some(endpoint.clone()),
        connection: None,
        code: DOQ_NO_ERROR,
        cancelled: Arc::new(AtomicBool::new(false)),
    };
    let config = client_config(crypto, sent.padding());
    let connecting = match endpoint.connect_with(config, target, &quinn_name(name)) {
        Ok(connecting) => connecting,
        Err(error) => return AttemptOutcome::Tls(error.to_string()),
    };
    let begun = Instant::now();
    let connection = match within(deadline, connecting).await {
        Within::Done(Ok(connection)) => {
            *handshake = Some(begun.elapsed());
            connection
        }
        Within::Done(Err(error)) => return handshake_failure(&error, &heard),
        Within::Late(Ok(connection)) => {
            closing.connection = Some(connection);
            return heard.timeout();
        }
        Within::Late(Err(_)) | Within::Expired => return heard.timeout(),
    };
    closing.connection = Some(connection.clone());
    let cancelled = Arc::clone(&closing.cancelled);
    let (outcome, code) = ask_on(&connection, &sent, &framed, deadline, &heard, cancelled).await;
    closing.code = code;
    outcome
}

/// The endpoint of one attempt over QUIC to `target`, which DoQ and HTTP/3 share: a place of the
/// budget, the bind of its socket through the outbound rules, and the endpoint on it. The place of
/// the budget rides on the socket, and the socket is in `lingering` before any wait, so neither is
/// lost to a cancel (decision 518). Each failure is the outcome of the attempt.
pub(super) async fn open_endpoint(
    target: SocketAddr,
    transports: &Transports,
    lingering: &Lingering,
    deadline: Instant,
    heard: &Heard,
) -> Result<Endpoint, AttemptOutcome> {
    let Ok(permit) = transports.budget().acquire() else {
        return Err(AttemptOutcome::Local(Local::NoSocketsLeft {
            limit: transports.budget().limit(),
        }));
    };
    let socket = match within(deadline, bind_ephemeral(target, transports.local())).await {
        Within::Done(Ok(socket)) => socket,
        Within::Done(Err(error)) => {
            return Err(AttemptOutcome::Local(Local::Bind(kind_of(&error))));
        }
        Within::Late(_) | Within::Expired => return Err(heard.timeout()),
    };
    let bound = |error: std::io::Error| AttemptOutcome::Local(Local::Bind(error.kind()));
    let socket = socket.into_std().map_err(bound)?;
    let socket = BudgetSocket::new(socket, permit).map_err(bound)?;
    let socket = Watched {
        inner: Arc::new(socket),
        _closes: lingering.hold(),
    };
    Endpoint::new_with_abstract_socket(
        EndpointConfig::default(),
        None,
        Arc::new(socket),
        Arc::new(TokioRuntime),
    )
    .map_err(bound)
}

/// The query on one stream of `connection`, and the code that the connection closes with after it.
async fn ask_on(
    connection: &Connection,
    sent: &Sent,
    framed: &[u8],
    deadline: Instant,
    heard: &Heard,
    cancelled: Arc<AtomicBool>,
) -> (AttemptOutcome, VarInt) {
    let (send, recv) = match within(deadline, connection.open_bi()).await {
        Within::Done(Ok(pair)) => pair,
        Within::Done(Err(error)) => return (connection_lost(&error, 0, heard), DOQ_NO_ERROR),
        Within::Late(_) | Within::Expired => return (heard.timeout(), DOQ_NO_ERROR),
    };
    let mut stream = Stream {
        send,
        recv,
        done: false,
        cancelled,
    };
    let stopped = stream.send.stopped();
    tokio::pin!(stopped);
    let mut watching = true;

    let write = async {
        stream.send.write_all(framed).await?;
        // The FIN of RFC 9250 section 4.2: the query is whole.
        stream.send.finish().map_err(WriteError::from)
    };
    match within(deadline, write).await {
        Within::Done(Ok(())) => {}
        Within::Done(Err(WriteError::Stopped(code))) => {
            stream.done = true;
            return stopped_by(code);
        }
        Within::Done(Err(WriteError::ConnectionLost(error))) => {
            return (connection_lost(&error, 0, heard), DOQ_NO_ERROR);
        }
        Within::Done(Err(_)) => {
            return (
                AttemptOutcome::Local(Local::Socket(ErrorKind::Other)),
                DOQ_NO_ERROR,
            );
        }
        Within::Late(_) | Within::Expired => return (heard.timeout(), DOQ_NO_ERROR),
    }

    let mut octets: Vec<u8> = Vec::new();
    let mut chunk = vec![0u8; 4096];
    loop {
        let stop = watching.then_some(async { (&mut stopped).await.ok().flatten() });
        let step = within(deadline, first_step(stop, stream.recv.read(&mut chunk))).await;
        match step {
            Within::Done(Step::Stopped(Some(code))) => {
                stream.done = true;
                return stopped_by(code);
            }
            // The query was taken whole, so the stream of the query has nothing more to say.
            Within::Done(Step::Stopped(None)) => watching = false,
            Within::Done(Step::Read(Ok(Some(read)))) => {
                octets.extend_from_slice(chunk.get(..read).unwrap_or(&[]));
                if octets.len() > MOST_STREAM {
                    stream.done = true;
                    let broken = Broken::TooLong {
                        length: octets.len(),
                        most: MOST_STREAM,
                    };
                    return (AttemptOutcome::Malformed(broken), DOQ_PROTOCOL_ERROR);
                }
            }
            Within::Done(Step::Read(Ok(None))) => {
                stream.done = true;
                break;
            }
            // A server may give up the stream of a query, with any code (RFC 9250 section 4.3.2):
            // the transaction failed, and that breaks no rule of the protocol.
            Within::Done(Step::Read(Err(ReadError::Reset(_)))) => {
                stream.done = true;
                return (
                    AttemptOutcome::Unreachable(ErrorKind::ConnectionReset),
                    DOQ_NO_ERROR,
                );
            }
            Within::Done(Step::Read(Err(ReadError::ConnectionLost(error)))) => {
                stream.done = true;
                return (connection_lost(&error, octets.len(), heard), DOQ_NO_ERROR);
            }
            Within::Done(Step::Read(Err(_))) => {
                return (
                    AttemptOutcome::Local(Local::Socket(ErrorKind::Other)),
                    DOQ_NO_ERROR,
                );
            }
            Within::Late(_) | Within::Expired if !octets.is_empty() => {
                let got = octets.len();
                return (
                    AttemptOutcome::Timeout(Timeout::Partial { got }),
                    DOQ_NO_ERROR,
                );
            }
            Within::Late(_) | Within::Expired => return (heard.timeout(), DOQ_NO_ERROR),
        }
    }
    verdict(sent, &octets, deadline, heard, Instant::now)
}

/// The verdict of the whole stream of a reply and the code that the connection closes with: the
/// length field, then the judge of 5b, read with `clock` after it. A verdict at the deadline or
/// after it is dropped, and the connection closes with no error, because no rule was found broken
/// in time (review DH10-003).
pub(super) fn verdict(
    sent: &Sent,
    octets: &[u8],
    deadline: Instant,
    heard: &Heard,
    clock: impl FnOnce() -> Instant,
) -> (AttemptOutcome, VarInt) {
    let (verdict, code) = match unframe(octets).map(|message| sent.judge(message)) {
        Ok(Ok(answer)) => (AttemptOutcome::Answered(answer), DOQ_NO_ERROR),
        Ok(Err(broken)) | Err(broken) => (AttemptOutcome::Malformed(broken), DOQ_PROTOCOL_ERROR),
    };
    match judged(verdict, octets.len(), deadline, clock(), heard) {
        AttemptOutcome::Timeout(timeout) => (AttemptOutcome::Timeout(timeout), DOQ_NO_ERROR),
        verdict => (verdict, code),
    }
}

/// One step of the reads: a read of the stream, or a stop of the stream of the query.
#[derive(Debug)]
enum Step {
    Read(Result<Option<usize>, ReadError>),
    Stopped(Option<VarInt>),
}

/// The next step of the reads. A stop that is ready comes first, before a read of octets that are
/// ready too, so a reply that the server sent with its stop cannot hide the stop (review DQ9-001).
/// With no `stop`, the step is the read.
async fn first_step(
    stop: Option<impl Future<Output = Option<VarInt>>>,
    read: impl Future<Output = Result<Option<usize>, ReadError>>,
) -> Step {
    match stop {
        Some(stop) => tokio::select! {
            biased;
            stop = stop => Step::Stopped(stop),
            read = read => Step::Read(read),
        },
        None => Step::Read(read.await),
    }
}

/// The outcome of a stop of the stream of the query by the server, and its close.
fn stopped_by(code: VarInt) -> (AttemptOutcome, VarInt) {
    let broken = Broken::Stopped {
        code: code.into_inner(),
    };
    (AttemptOutcome::Malformed(broken), DOQ_PROTOCOL_ERROR)
}

/// The message of a whole stream of DoQ: 2 octets of length, then exactly that many. A stream
/// that ends before the 2 octets is a close, and one that holds another count is a frame that does
/// not match, where `got` counts the octets after the length field.
pub(super) fn unframe(octets: &[u8]) -> Result<&[u8], Broken> {
    let Some((length, rest)) = octets.split_first_chunk::<2>() else {
        return Err(Broken::Closed { got: octets.len() });
    };
    let declared = usize::from(u16::from_be_bytes(*length));
    match rest.len() == declared {
        true => Ok(rest),
        false => Err(Broken::Framing {
            declared,
            got: rest.len(),
        }),
    }
}

/// The name of the certificate in the form that quinn takes: the host name, or the address as text,
/// which makes rustls send no server name (RFC 8310 section 8.1).
pub(super) fn quinn_name(name: &PeerName) -> String {
    match name {
        PeerName::Host(host) => host.as_str().to_owned(),
        PeerName::Address(address) => address.to_string(),
    }
}

/// The client of one attempt: the QUIC client of the DNS client, a server that may open no
/// stream, no keep-alive, and the padding of the datagrams where the query has no OPT record.
fn client_config(
    crypto: &Arc<quinn::crypto::rustls::QuicClientConfig>,
    padding: QueryPadding,
) -> ClientConfig {
    let mut transport = TransportConfig::default();
    transport
        .max_concurrent_bidi_streams(VarInt::from_u32(0))
        .max_concurrent_uni_streams(VarInt::from_u32(0))
        .keep_alive_interval(None)
        .pad_to_mtu(padding == QueryPadding::QuicPackets);
    let mut client = ClientConfig::new(Arc::clone(crypto) as Arc<dyn quinn::crypto::ClientConfig>);
    client.transport_config(Arc::new(transport));
    client
}

/// The outcome of a handshake that failed with `error` (decision 515). An alert of TLS and a peer
/// that closes or resets the handshake are `tls`. A timeout of quinn is the timeout of the attempt.
pub(super) fn handshake_failure(error: &ConnectionError, heard: &Heard) -> AttemptOutcome {
    match error {
        ConnectionError::TimedOut => heard.timeout(),
        ConnectionError::TransportError(_)
        | ConnectionError::ConnectionClosed(_)
        | ConnectionError::ApplicationClosed(_)
        | ConnectionError::Reset
        | ConnectionError::VersionMismatch => {
            AttemptOutcome::Tls(format!("the handshake failed: {error}"))
        }
        ConnectionError::LocallyClosed | ConnectionError::CidsExhausted => {
            AttemptOutcome::Local(Local::Socket(ErrorKind::Other))
        }
    }
}

/// The outcome of a connection that ended after the handshake, with `got` octets of the reply in.
/// An alert of TLS is `tls`, whether quinn or the peer closed the connection with it, as a peer
/// that asks for a certificate of the client does (review DQ9-A-001). Another close or a reset of
/// the peer is `unreachable`. A timeout of quinn is the timeout of the attempt (review DQ-P-005).
pub(super) fn connection_lost(
    error: &ConnectionError,
    got: usize,
    heard: &Heard,
) -> AttemptOutcome {
    match error {
        ConnectionError::TimedOut if got > 0 => AttemptOutcome::Timeout(Timeout::Partial { got }),
        ConnectionError::TimedOut => heard.timeout(),
        ConnectionError::TransportError(transport) if is_alert(transport.code) => {
            AttemptOutcome::Tls(error.to_string())
        }
        ConnectionError::ConnectionClosed(close) if is_alert(close.error_code) => {
            AttemptOutcome::Tls(error.to_string())
        }
        ConnectionError::TransportError(_)
        | ConnectionError::ConnectionClosed(_)
        | ConnectionError::ApplicationClosed(_)
        | ConnectionError::Reset
        | ConnectionError::VersionMismatch => {
            AttemptOutcome::Unreachable(ErrorKind::ConnectionReset)
        }
        ConnectionError::LocallyClosed | ConnectionError::CidsExhausted => {
            AttemptOutcome::Local(Local::Socket(ErrorKind::Other))
        }
    }
}

/// Whether `code` is a TLS alert as a QUIC error: the crypto range 0x100 to 0x1ff (RFC 9001
/// section 4.8).
fn is_alert(code: quinn::TransportErrorCode) -> bool {
    (0x100..0x200).contains(&u64::from(code))
}

/// The two halves of the stream of the query. A drop before the stream ended cancels both halves
/// with `DOQ_REQUEST_CANCELLED`, as `crate::doq` does: STOP_SENDING for the answer, and
/// RESET_STREAM for the query. `cancelled` tells the task of the close that a cancel waits to
/// leave.
struct Stream {
    send: SendStream,
    recv: RecvStream,
    done: bool,
    cancelled: Arc<AtomicBool>,
}

impl Drop for Stream {
    fn drop(&mut self) {
        if self.done {
            return;
        }
        let _ = self.recv.stop(DOQ_REQUEST_CANCELLED);
        let _ = self.send.reset(DOQ_REQUEST_CANCELLED);
        self.cancelled.store(true, Ordering::Release);
    }
}

/// The endpoint and the connection of an attempt, which its drop closes in a task of its own: at
/// every exit of the attempt, a cancel included, and with no wait of the attempt.
///
/// The task tries to send the cancel of the stream before the close, because a close of quinn
/// drops the frames of a stream that have not left (reviews DQ-P-004 and DQ9-002). Where the stream
/// was cancelled, it waits until quinn counts a STOP_SENDING sent, looking each 1 ms, for at most
/// one round trip, from 1 ms to 50 ms. Past that bound, the close goes anyway, and the server can
/// see the close alone, such as where the pacer or the congestion window of quinn holds the cancel.
/// The task then closes the connection with `code` and the endpoint, and waits for the drain. The
/// socket closes once the endpoint and its driver are gone.
struct Closing {
    endpoint: Option<Endpoint>,
    connection: Option<Connection>,
    code: VarInt,
    cancelled: Arc<AtomicBool>,
}

impl Drop for Closing {
    fn drop(&mut self) {
        let Some(endpoint) = self.endpoint.take() else {
            return;
        };
        let connection = self.connection.take();
        let code = self.code;
        let cancelled = self.cancelled.load(Ordering::Acquire);
        let close = async move {
            if let Some(connection) = connection {
                if cancelled {
                    cancel_sent(&connection, 0).await;
                }
                connection.close(code, b"");
            }
            endpoint.close(DOQ_NO_ERROR, b"");
            endpoint.wait_idle().await;
        };
        match tokio::runtime::Handle::try_current() {
            Ok(runtime) => {
                runtime.spawn(close);
            }
            // With no runtime, the drop of the endpoint closes what it can.
            Err(_) => drop(close),
        }
    }
}

/// Wait until quinn counts a STOP_SENDING sent on `connection` past the `baseline` that it had sent
/// before, at most one round trip within [`CANCEL_STEP`] and [`MOST_CANCEL_WAIT`]. DoQ sends no other
/// STOP_SENDING, so one sent past 0 is its cancel. The first look comes after one step, so the
/// driver of the connection runs first.
pub(super) async fn cancel_sent(connection: &Connection, baseline: u64) {
    let until = Instant::now() + connection.rtt().clamp(CANCEL_STEP, MOST_CANCEL_WAIT);
    loop {
        tokio::time::sleep(CANCEL_STEP).await;
        if connection.stats().frame_tx.stop_sending > baseline || Instant::now() >= until {
            return;
        }
    }
}

/// The socket of the endpoint of an attempt: a [`BudgetSocket`], and its count in the register of
/// the query, which goes down once it is closed (decision 518, review DQ-P-001).
///
/// `inner` is declared first, so it drops first: the `BudgetSocket` closes its socket and gives its
/// place of the budget back, and only then does `_closes` drop and lower the count. Each poller that
/// quinn asks for holds this wrapper, so the count waits for every poller too.
#[derive(Debug)]
struct Watched {
    inner: Arc<BudgetSocket>,
    _closes: Closes,
}

impl AsyncUdpSocket for Watched {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        let inner = Arc::clone(&self.inner).create_io_poller();
        Box::pin(WatchedPoller {
            inner,
            _socket: self,
        })
    }

    fn try_send(&self, transmit: &quinn::udp::Transmit<'_>) -> std::io::Result<()> {
        self.inner.try_send(transmit)
    }

    fn poll_recv(
        &self,
        context: &mut Context<'_>,
        buffers: &mut [std::io::IoSliceMut<'_>],
        meta: &mut [quinn::udp::RecvMeta],
    ) -> Poll<std::io::Result<usize>> {
        self.inner.poll_recv(context, buffers, meta)
    }

    fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.inner.local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        self.inner.max_transmit_segments()
    }

    fn max_receive_segments(&self) -> usize {
        self.inner.max_receive_segments()
    }

    fn may_fragment(&self) -> bool {
        self.inner.may_fragment()
    }
}

/// A poller of the inner socket that keeps the [`Watched`] alive. The inner poller is the first
/// field, so it drops before the wrapper can lower the count.
#[derive(Debug)]
struct WatchedPoller {
    inner: Pin<Box<dyn UdpPoller>>,
    _socket: Arc<Watched>,
}

impl UdpPoller for WatchedPoller {
    fn poll_writable(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        self.inner.as_mut().poll_writable(context)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
pub(super) mod tests;
