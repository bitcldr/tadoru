//! One request over HTTPS and its answer, with a bound on each part.

use std::future::{Future, poll_fn};
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, ToSocketAddrs as _};
use std::pin::{Pin, pin};
use std::sync::Arc;
use std::task::Poll;
use std::time::Duration;

use http_body_util::{BodyExt as _, Full};
use hyper::body::{Body as _, Bytes, Incoming};
use hyper::header::{
    ACCEPT, ACCEPT_ENCODING, AUTHORIZATION, CONTENT_ENCODING, CONTENT_TYPE, HOST, HeaderMap,
    HeaderValue, USER_AGENT,
};
use hyper::{Method, Request};
use hyper_util::rt::TokioIo;
use outbound::Stream;
use tadoru_core::login_provider::HttpsUrl;
use tadoru_core::{Destination, PeerName, ProxyKind, Route, Target};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio::sync::Semaphore;
use tokio::task::JoinHandle;
use tokio::time::{Instant, sleep_until};
use tokio_rustls::client::TlsStream;
use tokio_rustls::rustls::pki_types::ServerName;
use tracing::dispatcher::{Dispatch, with_default};
use zeroize::Zeroizing;

use super::bounded::Bounded;
use super::{AskDeadline, AskReason, AskWay, HandshakeProblem, ProviderClient};
use crate::ANSWER_MAX;

/// The most time for one address of a host, so that one that never answers leaves time for the next.
const ADDRESS_TIME: Duration = Duration::from_secs(5);
/// The most octets of the head of an answer, and of the trailers after its body.
const HEAD_MAX: usize = 64 * 1024;
/// The most octets that one connection gives after TLS: the body, its framing and each head.
const READ_MAX: usize = 1024 * 1024;
/// The most lookups at one time.
const LOOKUPS_MAX: usize = 4;

type Lookup = dyn Fn(&str, u16) -> io::Result<Vec<SocketAddr>> + Send + Sync;
type Opening = Pin<Box<dyn Future<Output = io::Result<TcpStream>> + Send>>;
type Open = dyn Fn(SocketAddr) -> Opening + Send + Sync;

/// Where a lookup and a socket come from: this machine, or the script of a test.
#[derive(Clone)]
pub(crate) struct Net {
    lookup: Arc<Lookup>,
    open: Arc<Open>,
    /// The places of the lookups that run.
    places: Arc<Semaphore>,
}

impl Net {
    pub(crate) fn system() -> Self {
        Self::new(
            |host, port| Ok((host, port).to_socket_addrs()?.collect()),
            |at| Box::pin(TcpStream::connect(at)),
        )
    }

    /// `lookup` can block.
    pub(crate) fn new(
        lookup: impl Fn(&str, u16) -> io::Result<Vec<SocketAddr>> + Send + Sync + 'static,
        open: impl Fn(SocketAddr) -> Opening + Send + Sync + 'static,
    ) -> Self {
        Self {
            lookup: Arc::new(lookup),
            open: Arc::new(open),
            places: Arc::new(Semaphore::new(LOOKUPS_MAX)),
        }
    }

    /// The addresses of `host`.
    ///
    /// Nothing can stop a lookup of the system that runs, so one can go on after its request ended. It
    /// keeps its place until then, and a request that finds no place waits within its own time. A
    /// lookup that waits for a thread ends with its request, and gives its place back.
    async fn lookup(&self, host: &str, port: u16) -> Result<Vec<SocketAddr>, AskReason> {
        let place = Arc::clone(&self.places)
            .acquire_owned()
            .await
            .map_err(|_| AskReason::Lookup)?;
        let (lookup, host) = (Arc::clone(&self.lookup), host.to_owned());
        let mut found = AbortOnDrop(tokio::task::spawn_blocking(move || {
            let found = lookup(&host, port);
            drop(place);
            found
        }));
        match (&mut found.0).await {
            Ok(Ok(found)) if !found.is_empty() => Ok(found),
            _ => Err(AskReason::Lookup),
        }
    }
}

/// A task that is told to end with its owner. One that did not begin yet never does.
struct AbortOnDrop<T>(JoinHandle<T>);

impl<T> Drop for AbortOnDrop<T> {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// What one request sends.
pub(crate) struct Ask<'a> {
    pub(crate) url: &'a HttpsUrl,
    pub(crate) authorization: Option<Zeroizing<String>>,
    /// The form of a `POST`. A request with none is a `GET`.
    pub(crate) form: Option<Zeroizing<String>>,
}

impl<'a> Ask<'a> {
    /// A request with no secret.
    pub(crate) fn get(url: &'a HttpsUrl) -> Self {
        Self {
            url,
            authorization: None,
            form: None,
        }
    }

    /// The request of HTTP/1.1. The buffers of this crate are wiped after it. Those of the HTTP and
    /// the TLS library, which copy the octets, are not.
    pub(crate) fn request(self, agent: &str) -> Option<Request<Full<Bytes>>> {
        let mut request = Request::builder()
            .method(match self.form {
                Some(_) => Method::POST,
                None => Method::GET,
            })
            .uri(self.url.target())
            .header(HOST, self.url.authority())
            .header(ACCEPT, "application/json")
            .header(ACCEPT_ENCODING, "identity")
            .header(USER_AGENT, agent);
        if let Some(value) = self.authorization {
            let mut value = HeaderValue::from_maybe_shared(Bytes::from_owner(value)).ok()?;
            value.set_sensitive(true);
            request = request.header(AUTHORIZATION, value);
        }
        let body = match self.form {
            Some(form) => {
                request = request.header(CONTENT_TYPE, "application/x-www-form-urlencoded");
                Bytes::from_owner(form)
            }
            None => Bytes::new(),
        };
        request.body(Full::new(body)).ok()
    }
}

/// The answer of a provider, whose status is 200, or 400 or 401 for a form.
pub(crate) struct Answer {
    pub(crate) status: u16,
    pub(crate) body: Zeroizing<Vec<u8>>,
}

impl Answer {
    /// The body of a 200.
    pub(super) fn good(self) -> Result<Zeroizing<Vec<u8>>, AskReason> {
        match self.status {
            200 => Ok(self.body),
            status => Err(AskReason::Status(status)),
        }
    }
}

impl ProviderClient {
    /// Send `ask` once, and read its answer until `end`.
    pub(super) async fn exchange(
        &self,
        ask: Ask<'_>,
        way: AskWay<'_>,
        end: AskDeadline,
    ) -> Result<Answer, AskReason> {
        // On the heap, because the buffers of TLS and HTTP make it large for the task of the caller.
        Box::pin(quiet(within(end.0, self.send(ask, way, end.0)))).await?
    }

    async fn send(&self, ask: Ask<'_>, way: AskWay<'_>, end: Instant) -> Result<Answer, AskReason> {
        let form = ask.form.is_some();
        let stream = self.connect(ask.url, way, end).await?;
        let request = ask.request(&self.agent).ok_or(AskReason::Request)?;
        talk(stream, request, form, end).await
    }

    /// A TLS stream to the host of `url`, whose certificate names it.
    async fn connect(
        &self,
        url: &HttpsUrl,
        way: AskWay<'_>,
        end: Instant,
    ) -> Result<TlsStream<Stream>, AskReason> {
        let (peer, port) = (url.peer(), url.port());
        // An address that stands in the settings is judged whatever way it goes. A name is judged
        // where this machine looks it up, on the direct way alone.
        if let PeerName::Address(address) = peer
            && !may_hold_a_provider(*address)
        {
            return Err(AskReason::Address);
        }
        let route = way
            .routes
            .select(way.kind, &Target::host(peer.clone(), port))
            .map_err(|_| AskReason::NoRoute)?;
        let destination = Destination::of(peer, port);
        let stream = match &route {
            Route::Direct => self.direct(destination, end).await?,
            // `CONNECT` can make an HTTP proxy ask the public DNS for the name.
            Route::Proxy { proxy, .. } if proxy.kind() == ProxyKind::Http && onion(peer) => {
                return Err(AskReason::NoRoute);
            }
            Route::Proxy { user, .. } => {
                let password = user.as_ref().and(way.password);
                let open = |at| (self.net.open)(at);
                outbound::connect(&destination, &route, password, open, end)
                    .await
                    .map_err(|refusal| AskReason::Proxy(refusal.problem().clone()))?
            }
        };
        let _ = stream.set_nodelay(true);
        let name = match peer {
            PeerName::Host(host) => ServerName::try_from(host.as_str().to_owned())
                .map_err(|_| AskReason::Tls(HandshakeProblem::Other))?,
            PeerName::Address(address) => ServerName::IpAddress((*address).into()),
        };
        self.tls
            .connect(name, stream)
            .await
            .map_err(|error| AskReason::Tls(HandshakeProblem::of(&error)))
    }

    /// A socket to the first address that takes one. No octet of a request was written before.
    async fn direct(&self, destination: Destination, end: Instant) -> Result<Stream, AskReason> {
        let mut addresses = match destination {
            Destination::Address(address) => vec![address],
            Destination::Name { host, port } => self.net.lookup(host.as_str(), port).await?,
        };
        // Each address of the one lookup is judged, and the socket takes one that was judged, so no
        // second lookup comes between.
        addresses.retain(|at| may_hold_a_provider(at.ip()));
        if addresses.is_empty() {
            return Err(AskReason::Address);
        }
        for at in addresses {
            let share = Instant::now()
                .checked_add(ADDRESS_TIME)
                .map_or(end, |share| share.min(end));
            let open = |at| (self.net.open)(at);
            let to = Destination::Address(at);
            if let Ok(stream) = outbound::connect(&to, &Route::Direct, None, open, share).await {
                return Ok(stream);
            }
        }
        Err(AskReason::Connect)
    }
}

/// Whether a provider can run at `address`. Link-local, unspecified and multicast addresses hold
/// none, and the metadata service of a cloud machine is one of them. An IPv4 address inside an IPv6
/// one, mapped, compatible or behind the well-known translation prefix, is judged as that IPv4
/// address. Loopback and private addresses can hold one.
fn may_hold_a_provider(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(four) => four_may_hold_a_provider(four),
        IpAddr::V6(six) => {
            if six.is_unspecified() || six.is_multicast() || six.is_unicast_link_local() {
                return false;
            }
            let groups = six.segments();
            let carried = match groups[..6] {
                [0x64, 0xff9b, 0, 0, 0, 0] => {
                    let [.., a, b, c, d] = six.octets();
                    Some(Ipv4Addr::new(a, b, c, d))
                }
                _ if six.is_loopback() => None,
                _ => six.to_ipv4(),
            };
            carried.is_none_or(four_may_hold_a_provider)
        }
    }
}

/// [`may_hold_a_provider`] of an IPv4 address: none of `0.0.0.0/8`, `169.254.0.0/16`,
/// `224.0.0.0/4` or `255.255.255.255`.
fn four_may_hold_a_provider(address: Ipv4Addr) -> bool {
    !(address.octets()[0] == 0
        || address.is_link_local()
        || address.is_multicast()
        || address.is_broadcast())
}

/// Send `request` over `stream`, and read the answer. No octet of the request goes out after `end`.
pub(crate) async fn talk(
    stream: impl AsyncRead + AsyncWrite + Unpin,
    request: Request<Full<Bytes>>,
    form: bool,
    end: Instant,
) -> Result<Answer, AskReason> {
    let left = READ_MAX;
    let stream = Bounded { stream, end, left };
    let (mut sender, connection) = hyper::client::conn::http1::Builder::new()
        .max_buf_size(HEAD_MAX)
        .max_header_size(HEAD_MAX)
        .handshake(TokioIo::new(stream))
        .await
        .map_err(|_| AskReason::Head)?;
    // The connection runs in this future, so both end together.
    let mut connection = pin!(connection);
    let mut open = true;
    let asked = sender.send_request(request);
    let answer = drive(connection.as_mut(), &mut open, asked).await;
    let answer = answer.map_err(
        |error| match error.is_parse() || error.is_parse_too_large() {
            true => AskReason::Head,
            false => cut(&error),
        },
    )?;
    let (head, body) = answer.into_parts();
    let status = head.status.as_u16();
    match status {
        200 => {}
        400 | 401 if form => {}
        300..=399 => return Err(AskReason::Redirect),
        _ => return Err(AskReason::Status(status)),
    }
    if encoded(&head.headers) {
        return Err(AskReason::Encoded);
    }
    if jwt(&head.headers) {
        return Err(AskReason::Jwt);
    }
    let body = drive(connection, &mut open, read(body)).await?;
    Ok(Answer { status, body })
}

/// Why the connection ended before the answer did.
fn cut(error: &hyper::Error) -> AskReason {
    let source = std::error::Error::source(error).and_then(|error| error.downcast_ref());
    match source.map(io::Error::kind) {
        Some(io::ErrorKind::FileTooLarge) => AskReason::TooLong,
        _ => AskReason::Cut,
    }
}

/// `work` until `end`. The clock is read before each poll, and once more after the last one, because a
/// poll can take long. So what `work` says of a time that ran out is not seen.
///
/// The caller reads the answer after this, and does not look at the clock again. The code of a login is
/// spent then, and a refusal of what the provider gave for it helps nobody.
async fn within<T>(end: Instant, work: impl Future<Output = T>) -> Result<T, AskReason> {
    let mut work = pin!(work);
    let mut timer = pin!(sleep_until(end));
    let over = || Instant::now() >= end;
    poll_fn(|context| {
        if over() {
            return Poll::Ready(Err(AskReason::TimedOut));
        }
        match work.as_mut().poll(context) {
            Poll::Ready(_) if over() => Poll::Ready(Err(AskReason::TimedOut)),
            Poll::Ready(done) => Poll::Ready(Ok(done)),
            Poll::Pending => timer
                .as_mut()
                .poll(context)
                .map(|()| Err(AskReason::TimedOut)),
        }
    })
    .await
}

/// `work` with no log record of a library. The TLS library writes the certificate of the host at the
/// level `trace`, before it checks it, and a provider can put anything there.
async fn quiet<T>(work: impl Future<Output = T>) -> T {
    let nobody = Dispatch::none();
    let mut work = pin!(work);
    poll_fn(|context| with_default(&nobody, || work.as_mut().poll(context))).await
}

/// `work`, with the connection driven beside it. `open` says whether the connection still runs.
async fn drive<C: Future, W: Future>(
    mut connection: Pin<&mut C>,
    open: &mut bool,
    work: W,
) -> W::Output {
    let mut work = pin!(work);
    poll_fn(|context| {
        loop {
            if let Poll::Ready(done) = work.as_mut().poll(context) {
                return Poll::Ready(done);
            }
            if !*open || connection.as_mut().poll(context).is_pending() {
                return Poll::Pending;
            }
            *open = false;
        }
    })
    .await
}

/// The body, in a buffer of its largest size, because one that grows leaves its old octets behind.
async fn read(mut body: Incoming) -> Result<Zeroizing<Vec<u8>>, AskReason> {
    let limit = u64::try_from(ANSWER_MAX).unwrap_or(u64::MAX);
    if body.size_hint().lower() > limit {
        return Err(AskReason::TooLong);
    }
    let mut octets = Zeroizing::new(Vec::with_capacity(ANSWER_MAX));
    while let Some(frame) = body.frame().await {
        // A trailer is no data, and is not read.
        let Ok(data) = frame.map_err(|error| cut(&error))?.into_data() else {
            continue;
        };
        if data.len() > ANSWER_MAX - octets.len() {
            return Err(AskReason::TooLong);
        }
        octets.extend_from_slice(&data);
    }
    Ok(octets)
}

/// Whether one field says that the body has a coding.
fn encoded(headers: &HeaderMap) -> bool {
    headers.get_all(CONTENT_ENCODING).iter().any(|value| {
        value.to_str().map_or(true, |value| {
            value.split(',').any(|coding| {
                !matches!(coding.trim().to_ascii_lowercase().as_str(), "" | "identity")
            })
        })
    })
}

fn jwt(headers: &HeaderMap) -> bool {
    headers
        .get(CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .is_some_and(|kind| kind.trim().eq_ignore_ascii_case("application/jwt"))
}

/// Whether the host is `onion` or a name under it. A [`PeerName`] is in lower case with no dot at its
/// end.
fn onion(peer: &PeerName) -> bool {
    matches!(peer, PeerName::Host(host) if host.as_str() == "onion" || host.as_str().ends_with(".onion"))
}
