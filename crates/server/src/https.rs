//! The DNS over HTTPS transport (DoH).
//!
//! A DoH request is an HTTP request whose body or URL carries one DNS message (RFC 8484). This
//! module accepts a TCP connection, runs the TLS handshake of `tls.rs`, and serves HTTP/1.1 or
//! HTTP/2 on it with hyper, whichever the client picked by ALPN. The checks of one request are in
//! [`request`], a pure function a fuzz target reaches, and no DNS logic lives here.

pub mod challenge;
pub mod help;
pub mod plain;
pub mod request;

use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use arc_swap::ArcSwap;
use bytes::Bytes;
use http::header::{
    ALLOW, ALT_SVC, CACHE_CONTROL, CONNECTION, CONTENT_TYPE, HeaderName, HeaderValue,
    InvalidHeaderName,
};
use http::{Method, Request, Response, StatusCode, Version};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::conn::auto;
use metrics::counter;
use pipeline::telemetry;
use pipeline::{DnsService, QueryContext, Transport};
use rustls::sign::CertifiedKey;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::Notify;
use tokio::time::Instant;
use tracing::debug;

use crate::tcp::{Admission, Bound};
use crate::tls::Live;
use request::{LARGEST, MEDIA_TYPE, Refusal, Wanted};

/// The application protocols the HTTPS listener offers, HTTP/2 first. A client that offers no
/// protocol gets HTTP/1.1. A client that offers only `dot` fails the handshake.
const ALPN: [&[u8]; 2] = [b"h2", b"http/1.1"];

/// How long a connection sits with no request in flight before it closes, the value of DoT for
/// the same phone.
const IDLE_TIMEOUT: Duration = Duration::from_secs(30);

/// How long a client has to send the body of a POST, the 10 seconds a plain TCP client has for a
/// message.
pub(crate) const BODY_TIMEOUT: Duration = Duration::from_secs(10);

/// How long a shutdown waits for the peer, after the later of its start and the latest deadline of
/// a request the connection admitted, before the connection is dropped. h2 sends its final GOAWAY
/// only after the peer acknowledges a PING, so a peer that never does would hold the connection for
/// ever. The default write wait of TCP ([`crate::tcp::Waits::DEFAULT`]), which an admitted answer
/// gets to go out. DNS over HTTPS keeps it whatever `tcp_write_timeout_seconds` says.
const SHUTDOWN_BOUND: Duration = Duration::from_secs(10);

/// Streams at once on one HTTP/2 connection, the `MAX_IN_FLIGHT` of `tcp.rs`. A client past it
/// waits for a stream, which is the backpressure.
const MAX_STREAMS: u32 = 100;

/// The largest header list of an HTTP/2 request. A GET of a query too big for it goes by POST.
pub(crate) const HEADER_LIST: u32 = 16 * 1024;

/// How long a client keeps an Alt-Svc of HTTP/3, in seconds: one day. A revision that drops the
/// HTTP/3 listener leaves the client to try it and fall back for at most that long.
const ALT_SVC_AGE: u32 = 86_400;

/// What the HTTP listeners read from the configuration, which a revision replaces.
#[derive(Debug, Clone)]
pub struct Http {
    pub(crate) path: String,
    pub(crate) client_header: HeaderName,
    trust: tadoru_core::AccessList,
    /// The addresses of `http3_listen`, which an Alt-Svc header names to a client of HTTP/1.1 or
    /// HTTP/2 (RFC 7838).
    http3: Vec<SocketAddr>,
    /// The help pages of the revision, or `None` where `http_help_page` is off.
    pub(crate) help: Option<help::Pages>,
    /// What each plain HTTP address serves, or `None` where no revision published a table
    /// ([`Http::with_modes`]).
    modes: Option<Arc<std::collections::BTreeMap<SocketAddr, plain::Mode>>>,
    /// The lookup of the pending tokens of ACME, for the addresses that answer the challenge.
    tokens: Option<challenge::Tokens>,
}

impl Http {
    /// The URL path, the header a proxy names the client in, and the proxies believed.
    ///
    /// The configuration checked the header name already, so an error here is a caller that did
    /// not come through it.
    pub fn new(
        path: String,
        client_header: &str,
        trust: tadoru_core::AccessList,
    ) -> Result<Self, InvalidHeaderName> {
        Ok(Self {
            path,
            client_header: HeaderName::from_bytes(client_header.as_bytes())?,
            trust,
            http3: Vec::new(),
            help: None,
            modes: None,
            tokens: None,
        })
    }

    /// The same settings, with what each plain HTTP address serves and the lookup of the tokens
    /// of ACME.
    #[must_use]
    pub fn with_modes(
        mut self,
        modes: std::collections::BTreeMap<SocketAddr, plain::Mode>,
        tokens: challenge::Tokens,
    ) -> Self {
        self.modes = Some(Arc::new(modes));
        self.tokens = Some(tokens);
        self
    }

    /// What the plain HTTP address `address` serves: its mode in the table of the revision, and
    /// `None` for an address that the table does not hold, which serves nothing. With no table,
    /// every address serves DoH alone, the mode of `http_listen` before the table existed.
    pub(crate) fn mode(&self, address: SocketAddr) -> Option<plain::Mode> {
        match &self.modes {
            None => Some(plain::Mode::Doh),
            Some(modes) => modes.get(&address).copied(),
        }
    }

    /// The lookup of the tokens of ACME, where a revision gave one.
    pub(crate) fn tokens(&self) -> Option<&challenge::Tokens> {
        self.tokens.as_ref()
    }

    /// The same settings, with the help pages of the revision.
    #[must_use]
    pub fn with_help(mut self, pages: help::Pages) -> Self {
        self.help = Some(pages);
        self
    }

    /// The help page of `door`, where the revision has one.
    pub(crate) fn page(&self, door: help::Door) -> Option<&help::Page> {
        self.help.as_ref().and_then(|pages| pages.of(door))
    }

    /// The same settings, with the addresses that answer DNS over HTTPS on HTTP/3.
    #[must_use]
    pub fn with_http3(mut self, http3: Vec<SocketAddr>) -> Self {
        self.http3 = http3;
        self
    }

    /// The Alt-Svc value for a request that reached `arrived_on`, such as `h3=":443"; ma=86400`.
    /// `None` where no HTTP/3 listener holds that IP address. An address on another IP is not
    /// named, because a client takes the alternative on the host it asked, and another IP is
    /// another host to it (RFC 7838 section 2.1).
    fn alt_svc(&self, arrived_on: std::net::IpAddr) -> Option<HeaderValue> {
        let http3 = self
            .http3
            .iter()
            .find(|address| address.ip() == arrived_on)?;
        HeaderValue::from_str(&format!("h3=\":{}\"; ma={ALT_SVC_AGE}", http3.port())).ok()
    }

    /// The HTTP claim of a request from `sender`, as `handle` checks it: the name of the header
    /// where the sender is trusted and its header is read, and none where it is not.
    pub(crate) fn claim(&self, sender: std::net::IpAddr, trusted: bool) -> pipeline::HttpClaim {
        pipeline::HttpClaim {
            sender,
            header: trusted.then(|| Box::from(self.client_header.as_str())),
        }
    }

    /// Whether `peer` is a proxy in `http_trust`: [`tadoru_core::AccessList::allows`], so the
    /// entry with the longest prefix that holds it decides, and a deny entry takes it out of a
    /// wider entry. The list holds IPv4 entries in the IPv4 form, and `allows` reads
    /// the peer in its canonical form, as `handle` reads it. So `::ffff:192.0.2.1` meets the IPv4
    /// entries and their deny entries. Found by review.
    pub(crate) fn trusts(&self, peer: std::net::IpAddr) -> bool {
        self.trust.allows(peer)
    }
}

/// The settings of the HTTP listeners, which a revision replaces without a new listener.
pub type LiveHttp = Arc<ArcSwap<Http>>;

/// Build the TLS configuration of a DoH listener: the choices of DoT, with `h2` and `http/1.1`
/// as the application protocols, and no client certificate, because DoH carries no zone transfer.
pub fn server_config(certified: CertifiedKey) -> Result<crate::tls::Config, rustls::Error> {
    crate::tls::config_offering(
        certified,
        ALPN.iter().map(|name| name.to_vec()).collect(),
        "https",
        crate::tls::ClientOffer::Off,
    )
}

/// Bind an HTTPS listener, and accept nothing yet.
pub fn bind(address: SocketAddr) -> io::Result<Bound> {
    crate::tcp::bind(address)
}

/// Accept on a listener that is already bound, until the task is cancelled.
///
/// The accept loop of `tcp.rs`, so the client cap, the listener cap and their order are the ones
/// of plain TCP and DoT, and a refused client costs no handshake.
pub async fn serve_bound(
    bound: Bound,
    certificate: Live,
    challenges: crate::tls::Challenges,
    http: LiveHttp,
    service: DnsService,
    max_udp_payload: u16,
) -> io::Result<()> {
    let admitting = service.clone();
    let exempt = trusted_sender(&http);
    crate::tcp::accept_loop(
        bound,
        pipeline::Transport::Https,
        admitting,
        exempt,
        true,
        move |mut stream, mut admission, client, arrived_on, listed| {
            let service = service.clone();
            let certificate = Arc::clone(&certificate);
            let challenges = Arc::clone(&challenges);
            let http = Arc::clone(&http);
            async move {
                // The header comes before the handshake, inside its one deadline, as on DoT.
                let deadline = tokio::time::Instant::now() + crate::tls::HANDSHAKE_TIMEOUT;
                let relay = match listed {
                    false => None,
                    true => {
                        let Some(relay) = relay(
                            &mut stream,
                            &mut admission,
                            &service,
                            &http,
                            client,
                            deadline,
                        )
                        .await
                        else {
                            return;
                        };
                        Some(relay)
                    }
                };
                // The sessions count against the sender the header gave, as on DoT.
                let holder = relay.as_ref().map_or(client.ip(), |relay| relay.sender);
                let Some(stream) = crate::tls::accept_tls(
                    stream,
                    &certificate,
                    &challenges,
                    client,
                    holder,
                    deadline,
                )
                .await
                else {
                    return;
                };
                let peer = Peer {
                    client,
                    arrived_on,
                    proxy_only: false,
                    on_socket: false,
                    relay,
                    exempt: false,
                    plain: None,
                };
                serve_http(stream, admission, peer, http, service, max_udp_payload).await;
            }
        },
    )
    .await
}

pub use plain::serve_plain_bound;

/// The name of the socket of the plain mode, in the runtime root, beside the `api.sock` of the
/// management API. A different file, so a proxy that reaches DNS does not reach the API.
pub const SOCKET: &str = "doh.sock";

/// The mode of `doh.sock`: the server's user and group connect, and nobody else. The operator
/// adds the proxy's user to the group.
pub const SOCKET_MODE: u32 = 0o660;

/// What a peer of `doh.sock` reports as its address, and as the address it reached. A socket peer
/// has none. `127.0.0.1` says "this machine" and port 0 says "no port". A request on the socket
/// must name its client, so no decision reads this value.
const SOCKET_PEER: SocketAddr =
    SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), 0);

/// [`SOCKET_PEER`] as the peer of a query.
const SOCKET_CLIENT: pipeline::PeerAddress = match pipeline::PeerAddress::new(SOCKET_PEER) {
    Some(peer) => peer,
    None => panic!("127.0.0.1 is not in the mapped form"),
};

/// `doh.sock`, bound and accepting nothing yet.
#[derive(Debug)]
pub struct SocketBound {
    listener: std::os::unix::net::UnixListener,
}

/// Bind `doh.sock` at `path`, and accept nothing yet.
///
/// Synchronous, for the preflight of a revision, which holds no runtime. A file at the path that
/// answers a connect is another server's, and the bind fails as a held port fails. A file that
/// answers nothing is left by an earlier process, and this takes the name over.
///
/// The socket is bound at a private name, given its mode, and then renamed into place, which is
/// one atomic step. So it is never reachable at its name with a wider mode, and nothing here
/// unlinks the name, which keeps a second starter from removing a live socket. The management
/// socket is claimed the same way.
///
/// One race is left, as for the management socket. Two servers that start at the same instant
/// with one runtime directory both find the name free and both rename onto it, and the first
/// keeps a socket nobody reaches. Two servers of one installation are stopped earlier by the lock
/// of the state root, so this takes a misconfiguration.
pub fn bind_socket(path: &std::path::Path) -> io::Result<SocketBound> {
    use std::os::unix::fs::PermissionsExt;
    match probe(path) {
        Ok(()) => {
            return Err(io::Error::new(
                io::ErrorKind::AddrInUse,
                format!("{} is already being served", path.display()),
            ));
        }
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused
            ) => {}
        Err(error) => {
            return Err(io::Error::new(
                error.kind(),
                format!(
                    "cannot tell whether {} is being served: {error}",
                    path.display()
                ),
            ));
        }
    }
    // A private directory beside the socket, open to this process's user alone. The socket is born
    // there with whatever mode the umask gives, so nobody else can reach it before its mode is set.
    // Every peer of the socket is trusted to name a client, so a connection made in that window
    // would be one. Review found the window with the socket born beside its published name.
    let private = private_directory(path)?;
    let mine = private.join(SOCKET);
    let placed = std::os::unix::net::UnixListener::bind(&mine).and_then(|listener| {
        std::fs::set_permissions(&mine, std::fs::Permissions::from_mode(SOCKET_MODE))?;
        listener.set_nonblocking(true)?;
        std::fs::rename(&mine, path)?;
        Ok(listener)
    });
    // What this bind made and nothing else: the socket where the rename did not happen, then the
    // directory, which `remove_dir` takes only when it is empty.
    let _ = std::fs::remove_file(&mine);
    let _ = std::fs::remove_dir(&private);
    Ok(SocketBound { listener: placed? })
}

/// A new directory of mode 0700 beside `path`, named for this process and a counter.
///
/// `mkdir` fails where the name exists, so the directory this returns is one this call made, and
/// nothing that was there before is touched or removed. Review found the first version removing
/// whatever stood at the name, which a crash or another user can leave there.
fn private_directory(path: &std::path::Path) -> io::Result<std::path::PathBuf> {
    use std::os::unix::fs::DirBuilderExt;
    let mut last = None;
    for attempt in 0..64 {
        let mut name = path.as_os_str().to_owned();
        name.push(format!(".{}.{attempt}", std::process::id()));
        let candidate = std::path::PathBuf::from(name);
        match std::fs::DirBuilder::new().mode(0o700).create(&candidate) {
            Ok(()) => return Ok(candidate),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => last = Some(error),
            Err(error) => return Err(error),
        }
    }
    Err(last.unwrap_or_else(|| io::Error::other("no private name was free")))
}

/// Whether something answers a connect to the socket at `path`, without waiting for it.
///
/// A connect that would wait is a live listener whose queue of connections is full, and it
/// counts as an answer. A blocking connect waited there, and the preflight with it. Found by
/// review.
fn probe(path: &std::path::Path) -> io::Result<()> {
    let socket = socket2::Socket::new(socket2::Domain::UNIX, socket2::Type::STREAM, None)?;
    socket.set_nonblocking(true)?;
    match socket.connect(&socket2::SockAddr::unix(path)?) {
        Ok(()) => Ok(()),
        // `EAGAIN` on Linux and `EINPROGRESS` elsewhere, for a listener whose queue is full.
        Err(error)
            if error.kind() == io::ErrorKind::WouldBlock
                || rustix::io::Errno::from_io_error(&error)
                    == Some(rustix::io::Errno::INPROGRESS) =>
        {
            Ok(())
        }
        Err(error) => Err(error),
    }
}

/// Accept plain HTTP from a reverse proxy on `doh.sock`, until the task is cancelled.
///
/// Every peer is the proxy, so none is refused and none is counted against a client. The cap of
/// 1000 connections of a TCP listener holds the socket too, and a connection holds its slot for its
/// life. The connections belong to this listener, so a listener a reload retires takes them with
/// it.
pub async fn serve_socket_bound(
    bound: SocketBound,
    http: LiveHttp,
    service: DnsService,
    max_udp_payload: u16,
) -> io::Result<()> {
    let listener = tokio::net::UnixListener::from_std(bound.listener)?;
    let connections = Arc::new(tokio::sync::Semaphore::new(crate::tcp::MAX_CONNECTIONS));
    let mut failures = crate::Failures::default();
    let mut serving = tokio::task::JoinSet::new();
    loop {
        let stream = match listener.accept().await {
            Ok((stream, _)) => {
                failures.cleared();
                stream
            }
            Err(error) => {
                failures.absorb("https", &error).await;
                continue;
            }
        };
        let Ok(slot) = Arc::clone(&connections).try_acquire_owned() else {
            debug!("refused a connection on doh.sock: at the connection limit");
            continue;
        };
        let admission = Admission::new(
            pipeline::rate::Permit::uncounted_connection(),
            slot,
            "https",
        );
        let peer = Peer {
            client: SOCKET_CLIENT,
            arrived_on: SOCKET_PEER,
            proxy_only: true,
            on_socket: true,
            relay: None,
            exempt: false,
            plain: None,
        };
        while serving.try_join_next().is_some() {}
        serving.spawn(serve_http(
            stream,
            admission,
            peer,
            Arc::clone(&http),
            service.clone(),
            max_udp_payload,
        ));
    }
}

/// The whole answer to a peer a proxy listener does not trust, written before it sends anything.
const FORBIDDEN: &[u8] =
    b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";

/// How long the answer to an untrusted peer has, to be written and for the peer to close.
const FORBID_TIMEOUT: Duration = Duration::from_secs(1);

/// Write [`FORBIDDEN`] and close, without reading a request. The write side shuts first, and what
/// the peer sent is read and dropped until it closes, inside one second. A close with unread data
/// waiting sends a reset, which can take the answer with it before the peer reads it.
async fn forbid(mut stream: tokio::net::TcpStream) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    // The fixed answer is an HTTP/1.1 response, whatever the peer meant to speak.
    count(StatusCode::FORBIDDEN, Version::HTTP_11);
    let _ = tokio::time::timeout(FORBID_TIMEOUT, async {
        if stream.write_all(FORBIDDEN).await.is_err() || stream.shutdown().await.is_err() {
            return;
        }
        let mut unread = [0u8; 1024];
        while matches!(stream.read(&mut unread).await, Ok(1..)) {}
    })
    .await;
}

/// Whether a sender is a proxy in `http_trust`, read at each accept, so a revision that changes
/// the list counts from the next connection on.
fn trusted_sender(http: &LiveHttp) -> impl Fn(std::net::IpAddr) -> bool + use<> {
    let http = Arc::clone(http);
    move |sender| http.load().trusts(sender)
}

/// Who is on the other end of one connection, and which kind of listener it reached.
#[derive(Debug, Clone, Copy)]
struct Peer {
    client: pipeline::PeerAddress,
    arrived_on: SocketAddr,
    /// Whether the listener serves a trusted proxy alone, as `http_listen` and `doh.sock` do.
    proxy_only: bool,
    /// Whether the peer came through `doh.sock`. The file mode of the socket decides who can
    /// connect, so whoever connected is the proxy.
    on_socket: bool,
    /// What the PROXY header in front of the connection said, where the peer is a load balancer
    /// in `proxy_protocol_from`.
    relay: Option<Relay>,
    /// The connection was admitted for a trusted reverse proxy, so no client cap counts it, and it
    /// serves that proxy alone. Set from the admission when the connection starts.
    exempt: bool,
    /// The key of the plain HTTP address that the connection reached, whose mode each request
    /// reads ([`plain::asked`]). `None` on `https_listen` and `doh.sock`.
    plain: Option<SocketAddr>,
}

impl Peer {
    /// The machine that spoke HTTP: the source a PROXY header named, or the peer. `http_trust` is
    /// checked against it, because a load balancer relays TLS unopened and never writes an HTTP
    /// header.
    fn sender(&self) -> std::net::IpAddr {
        self.relay.map_or(self.client.ip(), |relay| relay.sender)
    }
}

/// What the PROXY header of a DoH connection said.
#[derive(Debug, Clone, Copy)]
struct Relay {
    /// The HTTP sender: the source the header named, or the load balancer after `LOCAL`.
    sender: std::net::IpAddr,
    /// The source the header named, which is the client where the sender is not in `http_trust`.
    named: Option<std::net::IpAddr>,
}

/// Read the PROXY header of a DoH connection from the load balancer at `peer`, before `deadline`,
/// and charge the connection to the HTTP sender it gives.
///
/// A sender in `http_trust` is a reverse proxy behind the load balancer, which carries the
/// connections of many clients, so it is not charged; the cap of the listener still holds. Any
/// other sender is a client, and its address is charged from one load of the policy with the
/// check of the list. `None` where the header was refused, the load balancer left the list, or
/// the client is at its cap.
async fn relay<S: AsyncRead + Unpin>(
    stream: &mut S,
    admission: &mut Admission,
    service: &DnsService,
    http: &LiveHttp,
    peer: pipeline::PeerAddress,
    deadline: tokio::time::Instant,
) -> Option<Relay> {
    relay_judged(
        stream,
        admission,
        service,
        |sender| http.load().trusts(sender),
        peer,
        deadline,
    )
    .await
}

/// [`relay`], with `trusts` saying whether a sender is in `http_trust`. The plain listener judges
/// by the table that its accept read.
async fn relay_judged<S: AsyncRead + Unpin>(
    stream: &mut S,
    admission: &mut Admission,
    service: &DnsService,
    trusts: impl Fn(std::net::IpAddr) -> bool,
    peer: pipeline::PeerAddress,
    deadline: tokio::time::Instant,
) -> Option<Relay> {
    let header = crate::tcp::read_proxy_header(stream, deadline, peer).await?;
    let named = match header {
        crate::proxy::Header::Proxied { source, .. } => Some(source.ip()),
        crate::proxy::Header::Local => None,
    };
    let sender = named.unwrap_or(peer.ip());
    if trusts(sender) {
        if !service.expects_proxy_header(peer.ip()) {
            return None;
        }
        admission.exempt();
    } else {
        let Some(permit) = service.admit_relayed_connection(peer.ip(), sender) else {
            debug!(%peer, %sender, "refused a relayed connection: its source left the list, or its client is at its limit");
            return None;
        };
        if !admission.charge(permit, named) {
            return None;
        }
    }
    Some(Relay { sender, named })
}

/// What the requests of one connection share with the task that drives it.
struct Activity {
    /// Requests that have started and not finished.
    in_flight: AtomicUsize,
    /// When the last request started or finished, or the connection opened.
    last: Mutex<Instant>,
    /// Told when an answer asks for the connection to close.
    closing: Notify,
    /// The gate of the connection, which `handle` admits each request through. A shutdown closes
    /// it, and a request that has not reached the pipeline by then gets a reset rather than an
    /// answer, so a peer that withholds the PING acknowledgment cannot keep asking on new streams.
    gate: Arc<pipeline::ConnectionGate>,
}

impl Activity {
    fn touch(&self) {
        let mut last = match self.last.lock() {
            Ok(last) => last,
            Err(poisoned) => poisoned.into_inner(),
        };
        *last = Instant::now();
    }

    /// When the connection turns idle, if nothing starts before then.
    fn idle_at(&self) -> Instant {
        let last = match self.last.lock() {
            Ok(last) => *last,
            Err(poisoned) => *poisoned.into_inner(),
        };
        last + IDLE_TIMEOUT
    }
}

/// One request in flight, counted while it lives.
struct InFlight(Arc<Activity>);

impl InFlight {
    fn start(activity: &Arc<Activity>) -> Self {
        activity.in_flight.fetch_add(1, Ordering::SeqCst);
        activity.touch();
        Self(Arc::clone(activity))
    }
}

impl Drop for InFlight {
    fn drop(&mut self) {
        self.0.touch();
        self.0.in_flight.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Serve HTTP on one connection until it ends, it idles out, or an answer closes it.
///
/// The admission is held until the function returns, so the connection keeps its slot and its
/// client permit for its whole life.
async fn serve_http<S>(
    stream: S,
    admission: Admission,
    peer: Peer,
    http: LiveHttp,
    service: DnsService,
    max_udp_payload: u16,
) where
    S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    let peer = Peer {
        exempt: admission.is_exempt(),
        ..peer
    };
    let activity = Arc::new(Activity {
        in_flight: AtomicUsize::new(0),
        last: Mutex::new(Instant::now()),
        closing: Notify::new(),
        gate: Arc::default(),
    });
    let handler = {
        let activity = Arc::clone(&activity);
        service_fn(move |request: Request<Incoming>| {
            let in_flight = InFlight::start(&activity);
            let http = http.load_full();
            let service = service.clone();
            let activity = Arc::clone(&activity);
            async move {
                let version = request.version();
                let answer = answer(request, peer, &http, &service, max_udp_payload, &activity)
                    .await
                    .map(|response| advertised(response, peer, &http))
                    .map(|response| counted(response, version));
                drop(in_flight);
                answer
            }
        })
    };

    let mut builder = auto::Builder::new(TokioExecutor::new());
    // hyper starts this timer whenever it waits for a request head, the wait for the next request
    // of a kept-alive connection as well. So it is the idle timeout of HTTP/1.1, and it takes the
    // value of the idle timeout. At 10 seconds it closed a phone's connection at 10 seconds, which
    // the test of the idle timeout found. A slow request header gets the same 30 seconds.
    builder
        .http1()
        .timer(TokioTimer::new())
        .header_read_timeout(IDLE_TIMEOUT);
    builder
        .http2()
        .timer(TokioTimer::new())
        .max_concurrent_streams(MAX_STREAMS)
        .max_header_list_size(HEADER_LIST);
    let connection = builder.serve_connection(TokioIo::new(stream), handler);
    tokio::pin!(connection);

    // Set once a shutdown starts. At this instant the connection is dropped, whatever the peer did.
    let mut bound: Option<Instant> = None;
    loop {
        let wake = bound.unwrap_or_else(|| activity.idle_at());
        tokio::select! {
            ended = connection.as_mut() => {
                if let Err(error) = ended {
                    debug!(client = %peer.client, %error, "an HTTPS connection ended with an error");
                }
                break;
            }
            () = activity.closing.notified(), if bound.is_none() => {
                bound = Some(drain_bound(&activity.gate));
                connection.as_mut().graceful_shutdown();
            }
            () = tokio::time::sleep_until(wake) => {
                if bound.is_some() {
                    debug!(client = %peer.client, "an HTTPS connection outlived its shutdown");
                    break;
                }
                // A request that started and ended since the last look moved the moment the
                // connection idles, so the sleep looks again rather than close. Without this, a
                // client that asked every 15 seconds lost its connection 30 seconds after it
                // opened: the connection measured age, not idleness. `api::tcp` does the same.
                if activity.idle_at() > Instant::now() {
                    continue;
                }
                if activity.in_flight.load(Ordering::SeqCst) == 0 {
                    bound = Some(drain_bound(&activity.gate));
                    connection.as_mut().graceful_shutdown();
                } else {
                    // A request is in flight, so the connection is not idle. The next look is a
                    // whole timeout later, rather than at once and again.
                    activity.touch();
                }
            }
        }
    }
    drop(admission);
}

/// Close `gate`, and return the hard bound of the drain that follows: `SHUTDOWN_BOUND` after the
/// later of now and the latest deadline the gate admitted. Each admitted request ends at its own
/// deadline and then writes its answer, so none outlives the bound, and no request enters after
/// the close to move it. A fixed time after the
/// shutdown cut off a request that its policy still let run.
fn drain_bound(gate: &pipeline::ConnectionGate) -> Instant {
    let now = tokio::time::Instant::now();
    let latest = gate.close().map_or(now, |latest| latest.max(now));
    latest + SHUTDOWN_BOUND
}

/// A request that reached the pipeline after its connection started to shut down. hyper resets
/// the stream of a request whose service fails, which is what this is for.
///
/// The reset carries `REFUSED_STREAM`, which RFC 9113 section 8.7 gives a request the server did
/// not process, so the client knows it can send it again on a new connection. hyper finds that
/// reason in the source of the error, and uses `INTERNAL_ERROR` where it finds none. Found by
/// review.
///
/// HTTP/2 alone gets it. An HTTP/1.1 request at the gate gets 503 with `Connection: close`
/// instead, because a service error there closes the connection with no response at all. hyper
/// serves one HTTP/1.1 request at a time, so a request pipelined behind an answer with
/// `Connection: close` is never served. But one whose header hyper was reading when the idle
/// shutdown started still reaches the gate. Found by review.
#[derive(Debug)]
struct Closed(h2::Error);

impl Closed {
    fn new() -> Self {
        Self(h2::Error::from(h2::Reason::REFUSED_STREAM))
    }
}

impl std::fmt::Display for Closed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the connection is shutting down, and the request was not answered")
    }
}

impl std::error::Error for Closed {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.0)
    }
}

/// Answer one request: read it, ask the pipeline, and turn the outcome into a response.
///
/// `Err` for a request that reaches the pipeline after the shutdown of its connection started,
/// which hyper answers with a reset of the stream.
async fn answer(
    request: Request<Incoming>,
    peer: Peer,
    http: &Http,
    service: &DnsService,
    max_udp_payload: u16,
    activity: &Activity,
) -> Result<Response<Full<Bytes>>, Closed> {
    let trusted = peer.on_socket || http.trusts(peer.sender());
    // A connection that no client cap counts serves a trusted proxy alone. After a revision that
    // removes the proxy from `http_trust`, a request on it gets no answer and the connection
    // shuts down, as for `Response::Close`. Served as an ordinary client instead, the sender kept
    // a connection that its cap never counted, for as long as it kept asking. Found by review.
    if peer.exempt && !trusted {
        activity.gate.close();
        activity.closing.notify_one();
        return Err(Closed::new());
    }
    // On a plain HTTP address, the mode of the revision that answers: the challenge where the
    // address answers it, and no answer where the address no longer answers DoH, as when a
    // revision stopped its listener. Before any body is read.
    if let Some(address) = peer.plain {
        match plain::asked(http.mode(address), request.uri().path()) {
            plain::Asked::Challenge => {
                return Ok(challenge::answer(
                    request.method(),
                    request.uri().path(),
                    http.tokens(),
                ));
            }
            plain::Asked::Doh => {}
            plain::Asked::Close => {
                activity.gate.close();
                activity.closing.notify_one();
                return Err(Closed::new());
            }
        }
    }
    let (parts, body) = request.into_parts();
    // The body of a POST to the path, from a peer the listener serves, and nothing else. A
    // request the first rows refuse costs no read.
    let wanted = parts.method == Method::POST
        && parts.uri.path() == http.path
        && (trusted || !peer.proxy_only);
    let body = match wanted {
        true => match tokio::time::timeout(BODY_TIMEOUT, read_body(body)).await {
            Ok(Some(body)) => body,
            Ok(None) => return Ok(status(StatusCode::BAD_REQUEST)),
            Err(_) => return Ok(status(StatusCode::REQUEST_TIMEOUT)),
        },
        false => Vec::new(),
    };
    // The page of a door that something in front of this server serves names no port: the
    // plain doors of a proxy, a connection that a PROXY header opened, and a trusted proxy.
    let door = match peer.proxy_only || peer.relay.is_some() || trusted {
        true => help::Door::Proxy,
        false => help::Door::Direct(peer.arrived_on.port()),
    };
    let rules = request::Rules {
        path: &http.path,
        client_header: &http.client_header,
        trusted,
        proxy_only: peer.proxy_only,
        help: http.page(door),
    };
    let wanted = match request::read(&parts.method, &parts.uri, &parts.headers, &body, &rules) {
        Ok(wanted) => wanted,
        Err(refusal) => return Ok(refused(refusal)),
    };

    let mut context = QueryContext::new(
        peer.client,
        peer.arrived_on,
        Transport::Https,
        max_udp_payload,
        // What `handle` checks against its own policy: the header name on `doh.sock`, and on an IP
        // socket the sender with the header decision, and whether a PROXY header named the sender.
        match peer.on_socket {
            true => pipeline::Relays::UnixSocket {
                header: Box::from(http.client_header.as_str()),
            },
            false => pipeline::Relays::Ip {
                proxy_header: peer.relay.is_some(),
                http: Some(http.claim(peer.sender(), trusted)),
            },
        },
    )
    .with_gate(Arc::clone(&activity.gate));
    // The client: the one a trusted sender named in its HTTP header, or, behind a load balancer,
    // the source the PROXY header named where that source is not in `http_trust`. That source is
    // the client, and `https_listen` ignores an HTTP header it sends, so a forged
    // `X-Forwarded-For` through the load balancer names nobody.
    let claimed = match &wanted {
        Wanted::Query(query) => query.client,
        Wanted::Page(_) => None,
    };
    let named = match (claimed, peer.relay) {
        (Some(client), _) => Some(client),
        (None, Some(relay)) if !trusted => relay.named,
        (None, _) => None,
    };
    if let Some(client) = named {
        // The readers of both headers refuse an address that no rule can name, so this holds.
        match context.with_client_address(client) {
            Some(claimed) => context = claimed,
            None => return Ok(refused(request::Refusal::NoClient)),
        }
    }
    // The gate: a request that reaches the pipeline after the shutdown started gets a reset. A
    // request already inside the pipeline is answered, because the shutdown lets it finish.
    if activity.gate.is_draining() {
        if parts.version >= Version::HTTP_2 {
            return Err(Closed::new());
        }
        let mut response = status(StatusCode::SERVICE_UNAVAILABLE);
        response
            .headers_mut()
            .insert(CONNECTION, HeaderValue::from_static("close"));
        return Ok(response);
    }
    let query = match wanted {
        Wanted::Query(query) => query,
        // The page passes the admission of a query, with no query: the claims against the running
        // policy, and the gate. Where `handle` would answer `Close`, so does the page.
        Wanted::Page(page) => {
            return match service.admit_request(&context) {
                Some(_) => Ok(page.response()),
                None => {
                    activity.closing.notify_one();
                    Err(Closed::new())
                }
            };
        }
    };
    let mut out = Vec::new();
    Ok(
        match service.handle(&query.message, context, &mut out).await {
            pipeline::Response::Answered => message(out),
            pipeline::Response::AnsweredThenClose => {
                // HTTP/1.1 closes after this response by its header. HTTP/2 has no such header, so the
                // connection task starts the shutdown, which lets the streams in flight finish. The
                // gate closes here rather than in that task, so a request that reaches the pipeline a
                // moment from now cannot slip in before the task wakes.
                activity.gate.close();
                activity.closing.notify_one();
                let mut response = message(out);
                if parts.version < Version::HTTP_2 {
                    response
                        .headers_mut()
                        .insert(CONNECTION, HeaderValue::from_static("close"));
                }
                response
            }
            // The pipeline drops what it cannot read. Over HTTP a dropped stream is a client that waits
            // for its own timeout, so it gets 400 instead.
            pipeline::Response::Drop => status(StatusCode::BAD_REQUEST),
            // A claim the running policy no longer trusts, or a gate that drains. The request gets
            // no answer: a reset over HTTP/2, and the end of the connection over HTTP/1.1, which
            // serves one request at a time. The connection shuts down, and the requests it
            // admitted before finish.
            pipeline::Response::Close => {
                activity.closing.notify_one();
                return Err(Closed::new());
            }
        },
    )
}

/// The body of a request, read up to one octet past [`LARGEST`], so the reader can refuse a body
/// that is too long in the order of its checks. `None` where the body breaks off.
async fn read_body(mut body: Incoming) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    while let Some(frame) = body.frame().await {
        let Ok(data) = frame.ok()?.into_data() else {
            continue;
        };
        let room = (LARGEST + 1).saturating_sub(out.len());
        out.extend_from_slice(&data[..data.len().min(room)]);
        if out.len() > LARGEST {
            break;
        }
    }
    Some(out)
}

/// Count one response under `dns_https_responses_total`, by its status and its HTTP version. Every
/// response that the handler of an HTTP listener writes passes through here, on HTTP/3 as well,
/// and so does the fixed 403 of a proxy listener. A response hyper writes itself, for a request it
/// cannot parse, never reaches the handler, so it is not counted. The statuses this code answers
/// are a short fixed set, and so are the versions, so the labels stay small.
pub(crate) fn count(status: StatusCode, version: Version) {
    let version = match version {
        Version::HTTP_2 => "2",
        Version::HTTP_3 => "3",
        _ => "1.1",
    };
    counter!(
        telemetry::HTTPS_RESPONSES,
        "status" => status.as_str().to_owned(),
        "version" => version,
    )
    .increment(1);
}

/// The response, with an Alt-Svc header that names the HTTP/3 listener on the IP address the
/// request reached. Only `https_listen` advertises it. A plain listener serves a proxy, and the
/// proxy rather than this server decides what its clients are told. The help page of a proxy door
/// gets none for the same reason.
fn advertised(
    mut response: Response<Full<Bytes>>,
    peer: Peer,
    http: &Http,
) -> Response<Full<Bytes>> {
    if peer.proxy_only
        || peer.on_socket
        || response.extensions().get::<help::Unadvertised>().is_some()
    {
        return response;
    }
    if let Some(value) = http.alt_svc(peer.arrived_on.ip()) {
        response.headers_mut().insert(ALT_SVC, value);
    }
    response
}

/// The same response, counted, for a request of `version`.
fn counted(response: Response<Full<Bytes>>, version: Version) -> Response<Full<Bytes>> {
    if response
        .extensions()
        .get::<challenge::Uncounted>()
        .is_none()
    {
        count(response.status(), version);
    }
    response
}

/// A 200 that carries a DNS message, with the lifetime its records allow.
///
/// `max-age` is what `dns_proto::freshness` reads from the octets: the smallest answer TTL, the
/// SOA rule for a denial, and zero for neither (RFC 8484 section 5.1). `private` keeps the answer
/// out of a shared cache, such as one in a reverse proxy, because an answer here depends on who
/// asked: a group blocks a name for one client and not for another.
pub(crate) fn message(octets: Vec<u8>) -> Response<Full<Bytes>> {
    let lifetime = dns_proto::freshness(&octets).seconds();
    let mut response = Response::new(Full::new(Bytes::from(octets)));
    let headers = response.headers_mut();
    headers.insert(CONTENT_TYPE, HeaderValue::from_static(MEDIA_TYPE));
    headers.insert(CACHE_CONTROL, HeaderValue::from(CacheControl(lifetime)));
    response
}

/// The value of `Cache-Control` for a lifetime in seconds.
struct CacheControl(u32);

impl From<CacheControl> for HeaderValue {
    fn from(CacheControl(seconds): CacheControl) -> Self {
        // Digits and ASCII alone, so the value is always a valid header.
        HeaderValue::from_str(&format!("private, max-age={seconds}"))
            .unwrap_or_else(|_| HeaderValue::from_static("private, max-age=0"))
    }
}

/// A response with `code` and no body.
pub(crate) fn status(code: StatusCode) -> Response<Full<Bytes>> {
    let mut response = Response::new(Full::new(Bytes::new()));
    *response.status_mut() = code;
    response
}

/// The response of a refusal: its status, and `Allow` for a method this listener does not serve.
pub(crate) fn refused(refusal: Refusal) -> Response<Full<Bytes>> {
    let mut response = status(refusal.status());
    if refusal == Refusal::Method {
        response
            .headers_mut()
            .insert(ALLOW, HeaderValue::from_static("GET, POST"));
    }
    response
}

#[cfg(test)]
mod tests;
