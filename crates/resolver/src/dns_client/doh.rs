//! The attempt of the DNS client over DNS over HTTPS (`11-console-parity/03-dns-client.md`, "TLS and
//! the name of the certificate", "The size", task 10a).

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use h2::client::{Builder, Connection, SendRequest};
use http::header::{ACCEPT, AGE, CONTENT_LENGTH, CONTENT_TYPE};
use http::{HeaderMap, Method, Request, StatusCode};
use tadoru_core::{Encryption, PeerName, Transport};
use tokio::net::TcpStream;
use tokio::time::Instant;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;

use super::dot::{handshake_failure, server_name};
use super::reply::Broken;
use super::step::{Heard, Within, connect_failed, judged, socket_failed, tls_refusal, within};
use super::{
    Attempt, AttemptOutcome, ClientProtocol, ClientQuery, Gate, Local, Sent, Timeout, Transports,
    Unsent,
};
use crate::budget::Permit;
use crate::client::connect;

/// The reason of a DoH attempt on a machine with no trust store that the server reads.
const NO_TRUST_STORE: &str = "this machine has no trust store that the server reads";

/// The reason of a server that chose another protocol than HTTP/2 in the TLS handshake.
const NOT_H2: &str = "the server did not choose HTTP/2 (h2) in the TLS handshake";

/// The media type of a DNS message over HTTP (RFC 8484 section 6).
pub(super) const MEDIA_TYPE: &str = "application/dns-message";

/// The largest body that a reply can have: the largest DNS message.
pub(super) const MOST_BODY: usize = 65535;

/// The windows of HTTP/2 that the attempt offers, for the stream and for the connection: the body
/// and one frame more, so a server cannot send much past the bound before the reads stop it
/// (review DH10-P-004).
const WINDOW: u32 = 65536 + 16384;

/// The largest frame that the attempt takes, which is the least that HTTP/2 allows.
const MOST_FRAME: u32 = 16384;

/// The most octets of headers that the attempt takes in the head of a reply.
const MOST_HEADERS: u32 = 16 * 1024;

/// The stream of an attempt under HTTP/2.
type Stream = Noted<TlsStream<TcpStream>>;

/// Ask the server of `query` its question once over DNS over HTTPS, and end by `deadline`.
///
/// `deadline` is the absolute end of this attempt. The one deadline covers the connect, the TLS
/// handshake, the handshake of HTTP/2, the head of the reply, each frame of its body and the judge
/// of the whole, and a step that is ready at it does not count (decision 515).
///
/// The steps, and where each ends:
///
/// 1. A server that is not asked over DoH: [`Unsent::NotHttps`], with nothing opened.
/// 2. No time left: [`Timeout::NoTimeLeft`].
/// 3. No TLS clients, so no trust store: `tls`, with no socket and no packet.
/// 4. The name of the certificate, by the rule of DoT (RFC 8310 section 8.1).
/// 5. The query with the ID 0 (RFC 8484 section 4.1), the gate for HTTPS before a place of the
///    budget, and the budget.
/// 6. The connect to the pinned address, through the outbound rules, and the TLS handshake with
///    the client of the DNS client, which resumes no session. The time of the handshake goes with
///    the attempt.
/// 7. The server must choose `h2`, or the attempt is `tls`, and no octet of HTTP goes out.
/// 8. One `POST` of the query as `application/dns-message` to the path of the target, on HTTP/2
///    with windows that hold the body and one frame more.
/// 9. The head: a reply that is not `200` with the type `application/dns-message` is `http`, and
///    its body is never read. The `Age` header goes with the attempt, and the TTLs stay.
/// 10. The body, counted frame by frame up to 65535 octets, to its end of stream. A reset of the
///     stream before that end is `unreachable`, a reset with no error included, so a reset never
///     reads as a whole reply (review DH10-001).
/// 11. [`super::Sent::judge`], whose verdict counts only where the clock is still before the
///     deadline after it (review DH10-003).
///
/// The attempt speaks HTTP/2 with the client of h2, and drives the connection itself, in its own
/// task. The connection owns the TLS stream, and the stream holds the place of the budget, so the
/// socket closes and the place goes back when the attempt ends, at every exit and at a cancel
/// (reviews DH10-P-001 and DH10-A-003). A query never goes on in plain DNS after a failure of TLS.
pub(crate) async fn over_doh(
    query: &ClientQuery,
    gate: Gate<'_>,
    transports: &Transports,
    deadline: Instant,
) -> Attempt {
    let started = Instant::now();
    let mut handshake = None;
    let mut age = None;
    let outcome = exchange(query, gate, transports, deadline, &mut handshake, &mut age).await;
    let mut attempt = Attempt::new(Transport::Https, outcome, started.elapsed());
    if let Some(time) = handshake {
        attempt = attempt.with_handshake(time);
    }
    if let Some(age) = age {
        attempt = attempt.with_age(age);
    }
    attempt
}

/// The steps of [`over_doh`], which gives the time of the handshake in `handshake` and the `Age` of
/// the reply in `age`, where each came.
async fn exchange(
    query: &ClientQuery,
    gate: Gate<'_>,
    transports: &Transports,
    deadline: Instant,
    handshake: &mut Option<Duration>,
    age: &mut Option<u32>,
) -> AttemptOutcome {
    // Each attempt starts with nothing kept, so a test never reads the count of an earlier one.
    #[cfg(test)]
    KEPT.with(|kept| kept.set(0));
    let ClientProtocol::Encrypted {
        name,
        protocol: Encryption::Https { path },
    } = query.server.protocol()
    else {
        return AttemptOutcome::Local(Local::Unsent(Unsent::NotHttps));
    };
    if Instant::now() >= deadline {
        return AttemptOutcome::Timeout(Timeout::NoTimeLeft);
    }
    let Some(client) = transports.doh() else {
        return AttemptOutcome::Tls(NO_TRUST_STORE.to_owned());
    };
    let server_name = match server_name(name) {
        Ok(server_name) => server_name,
        Err(reason) => return AttemptOutcome::Tls(reason),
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
        .header(CONTENT_LENGTH, sent.octets.len())
        .header(ACCEPT, MEDIA_TYPE)
        .body(())
    else {
        // A checked name and path always make a URI, so no correct caller reaches this.
        return AttemptOutcome::Local(Local::Unsent(Unsent::NotHttps));
    };
    if let Err(refusal) = gate.check(target, Transport::Https) {
        return AttemptOutcome::Refused {
            address: target.ip(),
            refusal,
        };
    }
    let Ok(place) = transports.budget().acquire() else {
        return AttemptOutcome::Local(Local::NoSocketsLeft {
            limit: transports.budget().limit(),
        });
    };
    let heard = Heard::default();
    let stream = match within(deadline, connect(target, transports.local())).await {
        Within::Done(Ok(stream)) => stream,
        Within::Done(Err(error)) => return connect_failed(error.kind(), &heard),
        Within::Late(_) | Within::Expired => return heard.timeout(),
    };
    let _ = stream.set_nodelay(true);
    let begun = Instant::now();
    let connector = TlsConnector::from(Arc::clone(client));
    let tls = match within(deadline, connector.connect(server_name, stream)).await {
        Within::Done(Ok(tls)) => {
            *handshake = Some(begun.elapsed());
            tls
        }
        Within::Done(Err(error)) => return handshake_failure(&error, &heard),
        Within::Late(_) | Within::Expired => return heard.timeout(),
    };
    // rustls takes a server that chose no protocol, so the check is here, and the stream closes
    // before an octet of HTTP goes out.
    if tls.get_ref().1.alpn_protocol() != Some(b"h2") {
        return AttemptOutcome::Tls(NOT_H2.to_owned());
    }
    let mut link = Link::default();
    let stream = Noted {
        inner: tls,
        first: Arc::clone(&link.socket),
        _place: place,
    };
    let handshaking = Builder::new()
        .initial_window_size(WINDOW)
        .initial_connection_window_size(WINDOW)
        .max_frame_size(MOST_FRAME)
        .max_header_list_size(MOST_HEADERS)
        .max_concurrent_reset_streams(1)
        .enable_push(false)
        .handshake::<_, Bytes>(stream);
    let (sender, connection): (SendRequest<Bytes>, _) =
        match within(deadline, link.run(handshaking)).await {
            Within::Done(Ok(pair)) => pair,
            Within::Done(Err(error)) => return link.failure(&error, &heard),
            Within::Late(_) | Within::Expired => return heard.timeout(),
        };
    link.connection = Some(Box::pin(connection));
    let mut sender = match within(deadline, link.run(sender.ready())).await {
        Within::Done(Ok(sender)) => sender,
        Within::Done(Err(error)) => return link.failure(&error, &heard),
        Within::Late(_) | Within::Expired => return heard.timeout(),
    };
    let (response, mut send) = match sender.send_request(request, false) {
        Ok(pair) => pair,
        Err(error) => return link.failure(&error, &heard),
    };
    if let Err(error) = send.send_data(Bytes::copy_from_slice(&sent.octets), true) {
        return link.failure(&error, &heard);
    }
    let response = match within(deadline, link.run(response)).await {
        Within::Done(Ok(response)) => response,
        Within::Done(Err(error)) => return link.failure(&error, &heard),
        Within::Late(_) | Within::Expired => return heard.timeout(),
    };
    let (head, mut body) = response.into_parts();
    // The head is judged before any read of the body, so a refused body is never polled (review
    // DH10-P-006).
    if let Err(refused) = judge_head(head.status, &head.headers) {
        return refused;
    }
    *age = age_of(&head.headers);
    let mut octets: Vec<u8> = Vec::new();
    loop {
        let step = within(deadline, link.run(body.data())).await;
        match on_frame(step, &mut octets, &heard) {
            Frame::More(length) => {
                // The window of the stream opens again by what the attempt took.
                let _ = body.flow_control().release_capacity(length);
                #[cfg(test)]
                KEPT.with(|kept| kept.set(octets.len()));
            }
            Frame::End => break,
            Frame::Ended(outcome) => return outcome,
            Frame::Failed(error) => return link.failure(&error, &heard),
        }
    }
    verdict(&sent, &octets, deadline, &heard, Instant::now)
}

/// The verdict of the whole body of a reply: the judge of 5b, read with `clock` after it, so a
/// verdict at the deadline or after it is late (review DH10-003).
pub(super) fn verdict(
    sent: &Sent,
    octets: &[u8],
    deadline: Instant,
    heard: &Heard,
    clock: impl FnOnce() -> Instant,
) -> AttemptOutcome {
    let verdict = match sent.judge(octets) {
        Ok(answer) => AttemptOutcome::Answered(answer),
        Err(broken) => AttemptOutcome::Malformed(broken),
    };
    judged(verdict, octets.len(), deadline, clock(), heard)
}

#[cfg(test)]
thread_local! {
    /// The octets of the body that the attempt kept so far, for the tests: a test, its attempt and
    /// its fake server run on one thread, so the server and the test wait for the client to have
    /// kept what was sent before they go on (reviews DH10-F-002 and DH10-F-003).
    pub(super) static KEPT: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// What one step of the reads of the body gives.
#[derive(Debug)]
pub(super) enum Frame {
    /// A frame of this many octets, kept, and the reads go on.
    More(usize),
    /// The end of the stream, after the whole body.
    End,
    /// The attempt ends with this outcome.
    Ended(AttemptOutcome),
    /// An error of h2, which [`Link::failure`] reads.
    Failed(h2::Error),
}

/// One step of the reads of the body, with `octets` of it kept so far. A frame past 65535 octets in
/// all is `TooLong`. A frame that came at the deadline is late, and its octets do not count (review
/// DH10-004).
pub(super) fn on_frame(
    step: Within<Option<Result<Bytes, h2::Error>>>,
    octets: &mut Vec<u8>,
    heard: &Heard,
) -> Frame {
    match step {
        Within::Done(None) => Frame::End,
        Within::Done(Some(Ok(data))) => {
            let length = octets.len() + data.len();
            if length > MOST_BODY {
                return Frame::Ended(AttemptOutcome::Malformed(Broken::TooLong {
                    length,
                    most: MOST_BODY,
                }));
            }
            octets.extend_from_slice(&data);
            Frame::More(data.len())
        }
        Within::Done(Some(Err(error))) => Frame::Failed(error),
        Within::Late(_) | Within::Expired if !octets.is_empty() => {
            Frame::Ended(AttemptOutcome::Timeout(Timeout::Partial {
                got: octets.len(),
            }))
        }
        Within::Late(_) | Within::Expired => Frame::Ended(heard.timeout()),
    }
}

/// The authority of the URL: the host name, or the address, in brackets where it is an IPv6 one, and
/// the port where it is not 443.
pub(super) fn authority(name: &PeerName, port: u16) -> String {
    let host = match name {
        PeerName::Host(host) => host.as_str().to_owned(),
        PeerName::Address(std::net::IpAddr::V6(address)) => format!("[{address}]"),
        PeerName::Address(address) => address.to_string(),
    };
    match port {
        443 => host,
        port => format!("{host}:{port}"),
    }
}

/// The verdict of the head of a reply: `200` with the type `application/dns-message`, its first part
/// before `;`, trimmed and in any case, or `http` with the status and the type.
pub(super) fn judge_head(status: StatusCode, headers: &HeaderMap) -> Result<(), AttemptOutcome> {
    let content_type = headers
        .get(CONTENT_TYPE)
        .map(|value| String::from_utf8_lossy(value.as_bytes()).into_owned());
    let typed = content_type
        .as_deref()
        .and_then(|value| value.split(';').next())
        .is_some_and(|value| value.trim().eq_ignore_ascii_case(MEDIA_TYPE));
    match status == StatusCode::OK && typed {
        true => Ok(()),
        false => Err(AttemptOutcome::Http {
            status: status.as_u16(),
            content_type,
        }),
    }
}

/// The value of the one `Age` header of a reply: digits alone that fit 32 bits (RFC 9111 section
/// 5.1). Any other value, or two headers, gives none.
pub(super) fn age_of(headers: &HeaderMap) -> Option<u32> {
    let mut values = headers.get_all(AGE).iter();
    let value = values.next()?;
    if values.next().is_some() {
        return None;
    }
    let text = value.to_str().ok()?.trim();
    if text.is_empty() || !text.bytes().all(|octet| octet.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
}

/// What an error of h2 says, for [`classify`].
#[derive(Debug)]
pub(super) enum Failure<'a> {
    /// A rule of HTTP/2 that h2 found broken, with its text.
    Library(String),
    /// An error of the socket, as h2 kept it.
    Socket(&'a io::Error),
    /// A reset of the stream or a GOAWAY that the peer sent.
    Remote,
    /// Anything else, such as a stream that the end of its connection ended.
    Peer,
}

impl<'a> Failure<'a> {
    fn of(error: &'a h2::Error) -> Self {
        if error.is_library() {
            return Self::Library(error.to_string());
        }
        match error.get_io() {
            Some(io) => Self::Socket(io),
            None if error.is_remote() => Self::Remote,
            None => Self::Peer,
        }
    }
}

/// The outcome of a failure of h2, with the first error of the socket that [`Noted`] saw (reviews
/// DH10-P-002, DH10-002 and DH10-A-001):
///
/// 1. A rule of HTTP/2 that h2 found broken, such as a `Content-Length` that does not match the
///    body: `malformed`, whatever the socket did after it.
/// 2. A refusal of rustls on the socket: `tls`. h2 keeps only the kind and the text of an error of
///    the socket, so the socket itself says this.
/// 3. An error of the socket: by its kind, the one that the socket saw first where it saw one.
/// 4. A reset of the stream or a GOAWAY that the peer sent, and anything else: `unreachable`.
pub(super) fn classify(
    failure: Failure<'_>,
    socket: Option<&SocketError>,
    heard: &Heard,
) -> AttemptOutcome {
    if let Failure::Library(reason) = failure {
        return AttemptOutcome::Malformed(Broken::Http(reason));
    }
    if let Some(SocketError::Tls(reason)) = socket {
        return AttemptOutcome::Tls(reason.clone());
    }
    match (failure, socket) {
        (Failure::Socket(_), Some(SocketError::Kind(kind))) => {
            io_failed(&io::Error::from(*kind), heard)
        }
        (Failure::Socket(io), _) => io_failed(io, heard),
        _ => AttemptOutcome::Unreachable(io::ErrorKind::ConnectionReset),
    }
}

/// The outcome of an error of the socket under HTTP/2.
fn io_failed(error: &io::Error, heard: &Heard) -> AttemptOutcome {
    if let Some(reason) = tls_refusal(error) {
        return AttemptOutcome::Tls(reason);
    }
    match error.kind() {
        io::ErrorKind::UnexpectedEof
        | io::ErrorKind::BrokenPipe
        | io::ErrorKind::ConnectionAborted
        | io::ErrorKind::ConnectionReset => {
            AttemptOutcome::Unreachable(io::ErrorKind::ConnectionReset)
        }
        kind => socket_failed(kind, heard),
    }
}

/// The connection of HTTP/2 of an attempt, which every step of the attempt polls beside its own
/// future.
#[derive(Default)]
struct Link {
    /// The connection future of h2, which owns the TLS stream. It ends after a GOAWAY of the server
    /// too, while the stream of the query still brings its reply, so its end does not end the
    /// attempt (review DH10-P-003).
    connection: Option<Pin<Box<Connection<Stream, Bytes>>>>,
    /// The error that ended the connection future, where it ended with one.
    failed: Option<h2::Error>,
    /// The first error of the socket under HTTP/2, as [`Noted`] saw it.
    socket: Arc<Mutex<Option<SocketError>>>,
}

impl Link {
    /// `step`, with the connection polled beside it.
    fn run<'a, F>(&'a mut self, step: F) -> impl Future<Output = F::Output> + 'a
    where
        F: Future + 'a,
    {
        let mut step = Box::pin(step);
        std::future::poll_fn(move |context| {
            if let Some(connection) = self.connection.as_mut()
                && let Poll::Ready(ended) = connection.as_mut().poll(context)
            {
                self.connection = None;
                if let Err(error) = ended {
                    self.failed = Some(error);
                }
            }
            step.as_mut().poll(context)
        })
    }

    /// The outcome of `error`, which a step gave: see [`failure`].
    fn failure(&self, error: &h2::Error, heard: &Heard) -> AttemptOutcome {
        let socket = self.socket.lock().ok().and_then(|socket| socket.clone());
        failure(
            Failure::of(error),
            self.failed.as_ref().map(Failure::of),
            socket.as_ref(),
            heard,
        )
    }
}

/// The outcome of the failure of a step, where the connection ended with `ended`. The failure of
/// the step comes first. Only where it is a loss that says nothing, such as a stream that the end
/// of its connection ended, does the error that ended the connection say why. A reset that the
/// peer sent stays its own outcome, whatever the connection did after it (review DH10-F-001).
pub(super) fn failure(
    step: Failure<'_>,
    ended: Option<Failure<'_>>,
    socket: Option<&SocketError>,
    heard: &Heard,
) -> AttemptOutcome {
    match (step, ended) {
        (Failure::Peer, Some(ended)) => classify(ended, socket, heard),
        (step, _) => classify(step, socket, heard),
    }
}

/// The first error of the socket under HTTP/2: a refusal of rustls with its reason, or the kind of
/// any other error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum SocketError {
    Tls(String),
    Kind(io::ErrorKind),
}

/// The TLS stream of an attempt, which notes its first error before it passes it on, and holds the
/// place of the budget, so the place goes back only when the stream drops (review DH10-A-003).
pub(super) struct Noted<S> {
    inner: S,
    first: Arc<Mutex<Option<SocketError>>>,
    _place: Permit,
}

impl<S> Noted<S> {
    fn note<T>(&self, polled: Poll<io::Result<T>>) -> Poll<io::Result<T>> {
        if let Poll::Ready(Err(error)) = &polled
            && let Ok(mut first) = self.first.lock()
            && first.is_none()
        {
            *first = Some(match tls_refusal(error) {
                Some(reason) => SocketError::Tls(reason),
                None => SocketError::Kind(error.kind()),
            });
        }
        polled
    }
}

impl<S: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for Noted<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let polled = Pin::new(&mut self.inner).poll_read(context, buffer);
        self.note(polled)
    }
}

impl<S: tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite for Noted<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        octets: &[u8],
    ) -> Poll<io::Result<usize>> {
        let polled = Pin::new(&mut self.inner).poll_write(context, octets);
        self.note(polled)
    }

    fn poll_flush(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        let polled = Pin::new(&mut self.inner).poll_flush(context);
        self.note(polled)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        let polled = Pin::new(&mut self.inner).poll_shutdown(context);
        self.note(polled)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests;
