//! The attempt of the DNS client over DNS over HTTPS on HTTP/3 (`11-console-parity/05-resolver-and-
//! forwarders.md`, task 21, decision 679): an endpoint of its own, as for DoQ, one connection, and
//! one request on it, with the rules of an answer of DoH and the glue of `h3` over quinn of the
//! forwarders (`crate::http3_quic`, ADR-360), which this does not change.

use std::io::ErrorKind;
use std::pin::pin;
use std::sync::Arc;
use std::time::Duration;

use bytes::{Buf, Bytes};
use h3::ConnectionState;
use h3::error::{Code, ConnectionError, LocalError, StreamError};
use h3::quic::ConnectionErrorIncoming;
use http::header::{ACCEPT, CONTENT_LENGTH, CONTENT_TYPE};
use http::{Method, Request};
use quinn::crypto::rustls::QuicClientConfig;
use quinn::{Connection, Endpoint, VarInt};
use tadoru_core::{Encryption, Transport};
use tokio::sync::watch;
use tokio::time::Instant;

use super::doh::{MEDIA_TYPE, MOST_BODY, age_of, authority, judge_head, verdict};
use super::doq::{cancel_sent, connection_lost, handshake_failure, open_endpoint, quinn_name};
use super::reply::Broken;
use super::step::{Heard, Within, within};
use super::{
    Attempt, AttemptOutcome, ClientProtocol, ClientQuery, Gate, Lingering, Local, Timeout,
    Transports, Unsent,
};
use crate::http3_cut::{self, CutFrame};
use crate::http3_quic;

/// The reason of an attempt on a machine with no trust store that the server reads.
const NO_TRUST_STORE: &str = "this machine has no trust store that the server reads";

/// The reason of a server that chose another protocol than HTTP/3 in the handshake.
const NOT_H3: &str = "the server did not choose HTTP/3 (h3) in the TLS handshake";

/// The code that closes the connection and the endpoint: no error (RFC 9114 section 8.1).
const H3_NO_ERROR: VarInt = VarInt::from_u32(0x100);

/// The code that closes a connection whose server cut a frame (RFC 9114 sections 7.1 and 8.1).
const H3_FRAME_ERROR: VarInt = VarInt::from_u32(0x106);

/// Ask the server of `query` its question once over DNS over HTTPS on HTTP/3, and end by
/// `deadline`.
///
/// `deadline` is the absolute end of this attempt. The one deadline covers the bind, the handshake,
/// the start of HTTP/3, the open of the request stream, its HEADERS and its body, the head of the
/// response, each chunk of its body, its trailers and the judge. `elapsed` ends at the result.
///
/// The steps, and where each ends:
///
/// 1. A server that is not asked over HTTP/3: [`Unsent::NotHttp3`], with nothing opened.
/// 2. No time left: [`Timeout::NoTimeLeft`].
/// 3. No QUIC client of HTTP/3, so no trust store, or a TLS client that quinn cannot take: `tls`,
///    with no socket.
/// 4. The query with the ID 0 (RFC 8484 section 4.1), padded to a block where it has an OPT
///    record, and the gate for `h3` before a place of the budget. A loopback target passes for an
///    `http3_listen` of this server alone.
/// 5. The budget, the bind through the outbound rules, and the endpoint, as for DoQ.
/// 6. The handshake, with the ALPN `h3`, the name of the certificate and no resumption. The server
///    must choose `h3`, or the attempt is `tls`, before an octet of HTTP/3 goes out.
/// 7. HTTP/3 with the bounds of the forwarders: 16 KiB of a header section, 128 KiB of a request
///    stream, 16 KiB of each stream of the peer, three of them, no bidirectional one, no grease and
///    no table of QPACK (`http3_quic`). The driver runs in a task of its own.
/// 8. The open of the request stream races the driver: a GOAWAY, or the end of the connection,
///    that comes while the stream waits for credit ends the attempt `unreachable` with no stream
///    opened, and the flag of `h3` is read before each poll of the open, because `h3` sets it
///    before the driver tells the watch (review CH-P-002, as `crate::http3` does).
/// 9. One `POST` of the query as `application/dns-message`, and the end of the stream.
/// 10. The head: a reply that is not `200` with the type `application/dns-message` is `http`, and
///     its body is never read. The `Age` goes with the attempt.
/// 11. The body, chunk by chunk up to 65535 octets, then the trailers, then
///     [`super::Sent::judge`].
///
/// A rule of HTTP/3 that the client found broken, or a bound passed, is `malformed`
/// ([`Broken::Http3`]) with a fixed reason and no text of the peer. A reset or a rejection of the
/// stream, a GOAWAY and an ordinary close are `unreachable`, a timeout of quinn is a timeout, and
/// an alert of TLS is `tls`, also after the handshake (decision 679, Q3).
///
/// The close of the connection and of the endpoint goes on in a task of its own (`Closing`), with
/// the socket in `lingering` until it closes.
pub(crate) async fn over_h3(
    query: &ClientQuery,
    gate: Gate<'_>,
    transports: &Transports,
    lingering: &Lingering,
    deadline: Instant,
) -> Attempt {
    let started = Instant::now();
    let mut closing = Closing::default();
    let mut handshake = None;
    let mut age = None;
    let outcome = exchange(
        query,
        gate,
        transports,
        lingering,
        deadline,
        &mut Taken {
            closing: &mut closing,
            handshake: &mut handshake,
            age: &mut age,
        },
    )
    .await;
    let mut attempt = Attempt::new(Transport::Http3, outcome, started.elapsed());
    if let Some(time) = handshake {
        attempt = attempt.with_handshake(time);
    }
    if let Some(age) = age {
        attempt = attempt.with_age(age);
    }
    attempt
}

/// What the steps of [`over_h3`] give back besides the outcome.
struct Taken<'a> {
    closing: &'a mut Closing,
    handshake: &'a mut Option<Duration>,
    age: &'a mut Option<u32>,
}

/// The steps of [`over_h3`].
async fn exchange(
    query: &ClientQuery,
    gate: Gate<'_>,
    transports: &Transports,
    lingering: &Lingering,
    deadline: Instant,
    taken: &mut Taken<'_>,
) -> AttemptOutcome {
    let ClientProtocol::Encrypted {
        name,
        protocol: Encryption::Http3 { path },
    } = query.server.protocol()
    else {
        return AttemptOutcome::Local(Local::Unsent(Unsent::NotHttp3));
    };
    if Instant::now() >= deadline {
        return AttemptOutcome::Timeout(Timeout::NoTimeLeft);
    }
    let crypto = match transports.h3() {
        Some(Ok(crypto)) => crypto,
        Some(Err(reason)) => return AttemptOutcome::Tls(reason.to_owned()),
        None => return AttemptOutcome::Tls(NO_TRUST_STORE.to_owned()),
    };
    let sent = match query.first() {
        Ok(sent) => sent,
        Err(unsent) => return AttemptOutcome::Local(Local::Unsent(unsent)),
    };
    let target = query.server.address();
    let uri = format!(
        "https://{}{}",
        authority(name, target.port()),
        path.as_str()
    );
    let Ok(request) = Request::builder()
        .method(Method::POST)
        .uri(uri)
        .header(CONTENT_TYPE, MEDIA_TYPE)
        // A public server refuses a POST with no length (one.one.one.one answers 400).
        .header(CONTENT_LENGTH, sent.octets().len())
        .header(ACCEPT, MEDIA_TYPE)
        .body(())
    else {
        // A checked name and path always make a URI, so no correct caller reaches this.
        return AttemptOutcome::Local(Local::Unsent(Unsent::NotHttp3));
    };
    if let Err(refusal) = gate.check(target, Transport::Http3) {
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
    taken.closing.endpoint = Some(endpoint.clone());
    let config = http3_quic::client_config(Arc::clone(crypto));
    let connecting = match endpoint.connect_with(config, target, &quinn_name(name)) {
        Ok(connecting) => connecting,
        Err(error) => return AttemptOutcome::Tls(error.to_string()),
    };
    let begun = Instant::now();
    let connection = match within(deadline, connecting).await {
        Within::Done(Ok(connection)) => {
            *taken.handshake = Some(begun.elapsed());
            connection
        }
        Within::Done(Err(error)) => return handshake_failure(&error, &heard),
        Within::Late(Ok(connection)) => {
            taken.closing.connection = Some(connection);
            return heard.timeout();
        }
        Within::Late(Err(_)) | Within::Expired => return heard.timeout(),
    };
    taken.closing.connection = Some(connection.clone());
    // rustls refuses a server that chooses another protocol or none in a handshake of QUIC (RFC
    // 9001 section 8.1). The check stays, as the forwarders keep it, so a change of the TLS stack
    // cannot start HTTP/3 on another protocol.
    if chosen(&connection).as_deref() != Some(b"h3".as_slice()) {
        return AttemptOutcome::Tls(NOT_H3.to_owned());
    }
    let mut builder = http3_quic::builder();
    let built = builder.build::<_, _, Bytes>(http3_quic::Connection::new(connection.clone()));
    let (driver, mut sender) = match within(deadline, built).await {
        Within::Done(Ok(pair)) => pair,
        Within::Done(Err(error)) => {
            return failed(StreamError::ConnectionError(error), &connection, 0, &heard);
        }
        Within::Late(_) | Within::Expired => return heard.timeout(),
    };
    // Held by the close until a cancel left, because `h3` closes the connection once its last
    // handle drops (review CH-P-001).
    taken.closing.sender = Some(sender.clone());
    let driven = drive(driver);
    let watcher = sender.clone();
    // The count of the stops before the stream can open, so a cancel while its HEADERS wait for
    // credit of flow control is waited for too (review CH-X-002).
    taken.closing.baseline = connection.stats().frame_tx.stop_sending;
    let opened = taken.closing.opened.clone();
    #[cfg(test)]
    step(Step::Opening);
    let opening = open(&mut sender, &watcher, driven, &opened, request);
    let mut stream = match within(deadline, opening).await {
        Within::Done(Opening::Stream(stream)) => stream,
        Within::Done(Opening::Failed(error)) => return failed(error, &connection, 0, &heard),
        Within::Done(Opening::GoingAway) => {
            return AttemptOutcome::Unreachable(ErrorKind::ConnectionAborted);
        }
        Within::Late(_) | Within::Expired => return heard.timeout(),
    };
    let body = Bytes::copy_from_slice(sent.octets());
    let sending = async {
        stream.send_data(body).await?;
        stream.finish().await
    };
    match within(deadline, sending).await {
        Within::Done(Ok(())) => {}
        Within::Done(Err(error)) => return failed(error, &connection, 0, &heard),
        Within::Late(_) | Within::Expired => return heard.timeout(),
    }
    #[cfg(test)]
    step(Step::Head);
    let response = match within(deadline, stream.recv_response()).await {
        Within::Done(Ok(response)) => response,
        Within::Done(Err(error)) => return failed(error, &connection, 0, &heard),
        Within::Late(_) | Within::Expired => return heard.timeout(),
    };
    // The head is judged before any read of the body, so a refused body is never read.
    if let Err(refused) = judge_head(response.status(), response.headers()) {
        return refused;
    }
    *taken.age = age_of(response.headers());
    #[cfg(test)]
    step(Step::Body);
    let mut octets: Vec<u8> = Vec::new();
    // The body and the trailers are read under `http3_cut::guard`: `h3` 0.0.8 panics at the read
    // that follows a DATA frame which the end of the stream cut in a later read (decision 685,
    // review CH-A-001). Such a stream is never read again, and the connection closes with
    // `H3_FRAME_ERROR`, as `h3` closes it where the end comes in the same read (RFC 9114 section
    // 7.1).
    loop {
        match within(deadline, http3_cut::guard(stream.recv_data())).await {
            Within::Done(Err(CutFrame)) => return taken.closing.cut(),
            Within::Done(Ok(Ok(Some(mut chunk)))) => {
                let length = octets.len() + chunk.remaining();
                if length > MOST_BODY {
                    return AttemptOutcome::Malformed(Broken::TooLong {
                        length,
                        most: MOST_BODY,
                    });
                }
                octets.extend_from_slice(&chunk.copy_to_bytes(chunk.remaining()));
                #[cfg(test)]
                TAKEN.with(|taken| taken.set(octets.len()));
            }
            Within::Done(Ok(Ok(None))) => break,
            Within::Done(Ok(Err(error))) => {
                return failed(error, &connection, octets.len(), &heard);
            }
            Within::Late(_) | Within::Expired => return partial(octets.len(), &heard),
        }
    }
    // `None` ends the body, at the end of the stream or at trailers. The trailers pass the bound
    // of a header section, and the stream must end after them, as for the forwarders.
    #[cfg(test)]
    step(Step::Trailers);
    match within(deadline, http3_cut::guard(stream.recv_trailers())).await {
        Within::Done(Err(CutFrame)) => return taken.closing.cut(),
        Within::Done(Ok(Ok(_))) => {}
        Within::Done(Ok(Err(error))) => {
            return failed(error, &connection, octets.len(), &heard);
        }
        Within::Late(_) | Within::Expired => return partial(octets.len(), &heard),
    }
    // The response ended, so the drop of the stream cancels nothing (review CH-X-001).
    taken.closing.finished = true;
    verdict(&sent, &octets, deadline, &heard, Instant::now)
}

/// The protocol that the server chose in the handshake of `connection`.
fn chosen(connection: &Connection) -> Option<Vec<u8>> {
    connection
        .handshake_data()
        .and_then(|data| data.downcast::<quinn::crypto::rustls::HandshakeData>().ok())
        .and_then(|data| data.protocol)
}

/// The sender of `h3` and its stream of requests, as `open` takes them.
type Sender = h3::client::SendRequest<http3_quic::Opener, Bytes>;

/// The request stream of the attempt.
type Stream = h3::client::RequestStream<http3_quic::BidiStream<Bytes>, Bytes>;

/// What the driver of `h3` saw last.
#[derive(Debug, Clone)]
enum Driven {
    /// The connection is open, and no GOAWAY came.
    Open,
    /// A GOAWAY came, and the connection is still open.
    Closing,
    /// The connection ended, with the error that ended it (review CH-X-003).
    Ended(ConnectionError),
}

/// Run `driver` in a task of its own, which ends with the connection. The watch tells a GOAWAY and
/// the end of the connection, with its error. The task holds no handle of the connection.
fn drive(
    mut driver: h3::client::Connection<http3_quic::Connection, Bytes>,
) -> watch::Receiver<Driven> {
    let (going, driven) = watch::channel(Driven::Open);
    tokio::spawn(async move {
        std::future::poll_fn(|cx| {
            if let std::task::Poll::Ready(error) = driver.poll_close(cx) {
                going.send_replace(Driven::Ended(error));
                return std::task::Poll::Ready(());
            }
            if driver.is_closing() {
                going.send_if_modified(|now| match now {
                    Driven::Open => {
                        *now = Driven::Closing;
                        #[cfg(test)]
                        GOAWAYS.with(|seen| seen.set(seen.get() + 1));
                        true
                    }
                    Driven::Closing | Driven::Ended(_) => false,
                });
            }
            std::task::Poll::Pending
        })
        .await;
    });
    driven
}

/// What the open of the request stream gave.
enum Opening {
    /// The stream opened, and its HEADERS left.
    Stream(Box<Stream>),
    /// A GOAWAY came before the stream opened, so it opened nothing.
    GoingAway,
    /// `h3` failed the open, or the connection ended before the stream opened, with its error.
    Failed(StreamError),
}

/// Open the request stream of `request` and send its HEADERS. Until the stream holds credit
/// (`opened`), the flag of `h3` on `watcher` is read before each poll of the open, and the watch of
/// the driver comes first in each wait, so a credit that comes with a GOAWAY opens nothing (review
/// CH-P-002). Once the stream is open, a GOAWAY stops nothing here: the stream is below the ID of
/// the GOAWAY or the server resets it, and its HEADERS go on under the deadline (review CH-X-004).
/// An end of the connection before the open gives the error of the driver, so a rule of HTTP/3
/// broken there is `malformed` too (review CH-X-003).
async fn open(
    sender: &mut Sender,
    watcher: &Sender,
    mut driven: watch::Receiver<Driven>,
    opened: &http3_quic::Opened,
    request: Request<()>,
) -> Opening {
    let mut opening = pin!(opened.scope(sender.send_request(request)));
    let mut start = pin!(std::future::poll_fn(|cx| {
        if !opened.is_set() && watcher.is_closing() {
            return std::task::Poll::Ready(None);
        }
        opening.as_mut().poll(cx).map(Some)
    }));
    let started = loop {
        tokio::select! {
            biased;
            // A watch whose driver ended keeps its last value, which is `Ended`.
            _ = driven.wait_for(|now| !matches!(now, Driven::Open)), if !opened.is_set() => {
                if !opened.is_set() {
                    break None;
                }
            }
            started = &mut start => break started,
        }
    };
    let ended = match &*driven.borrow() {
        Driven::Ended(error) => Some(error.clone()),
        Driven::Open | Driven::Closing => None,
    };
    match (started, ended) {
        (Some(Ok(stream)), _) => Opening::Stream(Box::new(stream)),
        // Nothing left before the stream opened: the end of the connection where it ended, and a
        // GOAWAY otherwise.
        (None | Some(Err(_)), Some(error)) if !opened.is_set() => {
            Opening::Failed(StreamError::ConnectionError(error))
        }
        (None, _) => Opening::GoingAway,
        (Some(Err(error)), _) => Opening::Failed(error),
    }
}

/// The fixed reason of an error of `h3` that is a rule of HTTP/3 broken or a bound passed, or
/// `None` for any other error. A header section past its bound is the 16 KiB of a response that the
/// client takes, or the bound that the server announced for a request (review CH-X-006).
fn broken_rule(error: &StreamError) -> Option<&'static str> {
    match error {
        StreamError::HeaderTooBig { .. } => Some("a header section past its bound"),
        StreamError::StreamError { .. } => Some("a request stream that broke HTTP/3"),
        StreamError::ConnectionError(ConnectionError::Local {
            error: LocalError::Application { code, .. },
        }) if *code != Code::H3_NO_ERROR => Some("a connection that broke HTTP/3"),
        // Only the glue raises an internal error: a stream past its bound of octets.
        StreamError::ConnectionError(ConnectionError::Remote(
            ConnectionErrorIncoming::InternalError(_),
        )) => Some("a stream past its bound of octets"),
        _ => None,
    }
}

/// The timeout of an attempt that the deadline cut after `got` octets of the body.
fn partial(got: usize, heard: &Heard) -> AttemptOutcome {
    match got {
        0 => heard.timeout(),
        got => AttemptOutcome::Timeout(Timeout::Partial { got }),
    }
}

/// The outcome of an error of `h3` on `connection`, with `got` octets of the body in (decision
/// 679, Q3). A rule that the client found broken and a bound passed are `malformed` with a fixed
/// reason. A GOAWAY, a reset or a stop of the stream by the server, a rejection among them, are
/// `unreachable`. The rest is what the close of the QUIC connection says: an alert of TLS is `tls`,
/// a timeout is the timeout, and a close of the peer is `unreachable`.
fn failed(
    error: StreamError,
    connection: &Connection,
    got: usize,
    heard: &Heard,
) -> AttemptOutcome {
    if let Some(reason) = broken_rule(&error) {
        return AttemptOutcome::Malformed(Broken::Http3(reason));
    }
    match error {
        StreamError::RemoteClosing => AttemptOutcome::Unreachable(ErrorKind::ConnectionAborted),
        StreamError::RemoteTerminate { .. } => {
            AttemptOutcome::Unreachable(ErrorKind::ConnectionReset)
        }
        _ => match connection.close_reason() {
            Some(reason) => connection_lost(&reason, got, heard),
            None => AttemptOutcome::Unreachable(ErrorKind::ConnectionReset),
        },
    }
}

/// The endpoint, the connection and a handle of `h3` of an attempt, which its drop closes in a
/// task of its own: at every exit of the attempt, a cancel included, and with no wait of the
/// attempt (review CH-P-001).
///
/// The request stream drops before this. Where the stream opened and the response did not end, at
/// a cancel, at the deadline or at a refusal of the attempt, the glue has reset the send side of
/// the stream (where it had not finished) and stopped its receive side, with
/// `H3_REQUEST_CANCELLED` (review CH-X-001). The task then waits until quinn counts a STOP_SENDING
/// sent past the count before the open, for one round trip within 1 and 50 ms, as for DoQ, and only
/// then drops the handle of `h3`, which would close the connection, closes the connection and the
/// endpoint with `H3_NO_ERROR`, and waits for the drain. A stop that `h3` sends for another stream
/// can end the wait early: the wait is a bound, not a proof.
#[derive(Default)]
struct Closing {
    endpoint: Option<Endpoint>,
    connection: Option<Connection>,
    sender: Option<Sender>,
    /// The mark of the open of the request stream.
    opened: http3_quic::Opened,
    /// The STOP_SENDING frames that quinn had sent before the request stream could open.
    baseline: u64,
    /// The response ended, so the drop of the stream cancels nothing.
    finished: bool,
    /// The server cut a DATA frame, so the connection closes with `H3_FRAME_ERROR`.
    frame_cut: bool,
}

impl Closing {
    /// The outcome of a DATA frame that the server cut: the close of the connection with
    /// `H3_FRAME_ERROR`, with no wait for a cancel, because the stream broke the protocol.
    fn cut(&mut self) -> AttemptOutcome {
        self.frame_cut = true;
        AttemptOutcome::Malformed(Broken::Http3(CutFrame::REASON))
    }
}

impl Drop for Closing {
    fn drop(&mut self) {
        let Some(endpoint) = self.endpoint.take() else {
            return;
        };
        let connection = self.connection.take();
        let sender = self.sender.take();
        let cancelled = self.opened.is_set() && !self.finished && !self.frame_cut;
        let code = match self.frame_cut {
            true => H3_FRAME_ERROR,
            false => H3_NO_ERROR,
        };
        let baseline = self.baseline;
        let close = async move {
            if let Some(connection) = connection {
                if cancelled {
                    #[cfg(test)]
                    CANCEL_WAITS.with(|waits| waits.set(waits.get() + 1));
                    cancel_sent(&connection, baseline).await;
                }
                drop(sender);
                connection.close(code, b"");
            }
            endpoint.close(H3_NO_ERROR, b"");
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

/// The step of an attempt, for a test that cancels it there.
#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Step {
    /// The request stream opens and sends its HEADERS.
    Opening,
    /// The request went, and the attempt reads the head of the response.
    Head,
    /// The attempt reads the body.
    Body,
    /// The attempt reads the trailers.
    Trailers,
}

#[cfg(test)]
thread_local! {
    /// The last step that an attempt of this thread reached. A test, its attempt and its server run
    /// on one thread, so the test waits for its attempt to be at a step before it cancels it.
    pub(super) static STEP: std::cell::Cell<Option<Step>> = const { std::cell::Cell::new(None) };
    /// How many closes of this thread waited for a cancel to leave.
    pub(super) static CANCEL_WAITS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    /// The octets of the body that the attempt of this thread took so far.
    pub(super) static TAKEN: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    /// How many drivers of this thread saw a GOAWAY.
    pub(super) static GOAWAYS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Note that the attempt reached `now`.
#[cfg(test)]
fn step(now: Step) {
    STEP.with(|step| step.set(Some(now)));
}

/// The QUIC client of HTTP/3 of `tls`, or the reason that quinn gives where it cannot take it.
pub(super) fn quic_client(tls: rustls::ClientConfig) -> Result<Arc<QuicClientConfig>, String> {
    QuicClientConfig::try_from(Arc::new(tls))
        .map(Arc::new)
        .map_err(|error| format!("quinn cannot take the TLS client of HTTP/3: {error}"))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests;
