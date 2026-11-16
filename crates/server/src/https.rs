//! The DNS over HTTPS transport (DoH).
//!
//! A DoH request is an HTTP request whose body or URL carries one DNS message (RFC 8484). This
//! module accepts a TCP connection, runs the TLS handshake of `tls.rs`, and serves HTTP/1.1 or
//! HTTP/2 on it with hyper, whichever the client picked by ALPN. The checks of one request are in
//! [`request`], a pure function a fuzz target reaches, and no DNS logic lives here.
//!
//! See `docs/08-encrypted-transports/02-doh.md`.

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
/// the same phone (`01-dot.md`).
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
    /// of ACME (`11-console-parity/07-web-service.md`, "One port for plain DoH and HTTP-01").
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

    /// The same settings, with the help pages of the revision
    /// (`11-console-parity/07-web-service.md`, "The help page of DoH").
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
    /// where the sender is trusted and its header is read, and none where it is not
    /// (`08-encrypted-transports/07-proxy-protocol.md`).
    pub(crate) fn claim(&self, sender: std::net::IpAddr, trusted: bool) -> pipeline::HttpClaim {
        pipeline::HttpClaim {
            sender,
            header: trusted.then(|| Box::from(self.client_header.as_str())),
        }
    }

    /// Whether `peer` is a proxy in `http_trust`: [`tadoru_core::AccessList::allows`], so the
    /// entry with the longest prefix that holds it decides, and a deny entry takes it out of a
    /// wider entry (ADR-342). The list holds IPv4 entries in the IPv4 form, and `allows` reads
    /// the peer in its canonical form, as `handle` reads it. So `::ffff:192.0.2.1` meets the IPv4
    /// entries and their deny entries. Found by review.
    pub(crate) fn trusts(&self, peer: std::net::IpAddr) -> bool {
        self.trust.allows(peer)
    }
}

/// The settings of the HTTP listeners, which a revision replaces without a new listener.
pub type LiveHttp = Arc<ArcSwap<Http>>;

/// Build the TLS configuration of a DoH listener: the choices of DoT, with `h2` and `http/1.1`
/// as the application protocols.
pub fn server_config(certified: CertifiedKey) -> Result<crate::tls::Config, rustls::Error> {
    crate::tls::config_offering(
        certified,
        ALPN.iter().map(|name| name.to_vec()).collect(),
        "https",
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
        "https",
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
                // The sessions count against the sender the header gave, as on DoT (ADR-305).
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
    /// in `proxy_protocol_from` (`08-encrypted-transports/07-proxy-protocol.md`).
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
/// and charge the connection to the HTTP sender it gives (`08-encrypted-transports/07-proxy-protocol.md`).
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
/// by the table that its accept read (`11-console-parity/07-web-service.md`).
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
        admission.charge(permit);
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
    /// answer, so a peer that withholds the PING acknowledgment cannot keep asking on new streams
    /// (`08-encrypted-transports/07-proxy-protocol.md`).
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
/// the close to move it (`08-encrypted-transports/07-proxy-protocol.md`). A fixed time after the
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

    let mut context = QueryContext {
        client: peer.client,
        arrived_on: peer.arrived_on,
        transport: Transport::Https,
        max_udp_payload,
        received_at: std::time::Instant::now(),
        client_address: None,
        // What `handle` checks against its own policy: the header name on `doh.sock`, and on an IP
        // socket the sender with the header decision. No PROXY header is read on this listener
        // yet (`08-encrypted-transports/07-proxy-protocol.md`).
        relays: match peer.on_socket {
            true => pipeline::Relays::UnixSocket {
                header: Box::from(http.client_header.as_str()),
            },
            false => pipeline::Relays::Ip {
                proxy_header: peer.relay.is_some(),
                http: Some(http.claim(peer.sender(), trusted)),
            },
        },
        gate: Some(Arc::clone(&activity.gate)),
    };
    // The client: the one a trusted sender named in its HTTP header, or, behind a load balancer,
    // the source the PROXY header named where that source is not in `http_trust`. That source is
    // the client, and `https_listen` ignores an HTTP header it sends, so a forged
    // `X-Forwarded-For` through the load balancer names nobody (`07-proxy-protocol.md`).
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
            // admitted before finish (`08-encrypted-transports/07-proxy-protocol.md`).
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
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::testing::{certified, client_config, server_name, zones};
    use dns_proto::{Message, RecordType};
    use http_body_util::Empty;
    use tokio::net::TcpStream;

    /// A query for `example.test A` with ID 0, which RFC 8484 section 4.1 asks a client to send.
    fn query() -> Vec<u8> {
        let mut bytes = vec![0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        bytes.extend_from_slice(b"\x07example\x04test\x00");
        bytes.extend_from_slice(&RecordType::A.value().to_be_bytes());
        bytes.extend_from_slice(&1u16.to_be_bytes());
        bytes
    }

    fn encoded(octets: &[u8]) -> String {
        const ALPHABET: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let mut out = String::new();
        for chunk in octets.chunks(3) {
            let bits = u32::from(chunk[0]) << 16
                | u32::from(*chunk.get(1).unwrap_or(&0)) << 8
                | u32::from(*chunk.get(2).unwrap_or(&0));
            for index in 0..=chunk.len() {
                out.push(char::from(
                    ALPHABET[((bits >> (18 - 6 * index)) & 63) as usize],
                ));
            }
        }
        out
    }

    fn service() -> DnsService {
        DnsService::new().with_zones(zones())
    }

    /// A listener on a port the operating system chose, serving the test zone.
    fn listening() -> SocketAddr {
        listening_with(service())
    }

    /// The same, with `service` behind it.
    fn listening_with(service: DnsService) -> SocketAddr {
        listening_trusting(service, &[])
    }

    /// `service` with `trust` in its policy as well, as the binary builds both from one revision.
    /// `handle` checks every HTTP claim against the policy (`07-proxy-protocol.md`).
    fn trusting(service: DnsService, trust: &tadoru_core::AccessList) -> DnsService {
        let running = service.settings();
        service.reload(
            1,
            pipeline::Settings {
                http_trust: trust.clone(),
                ..running
            },
        );
        service
    }

    /// The same, trusting the proxies of `trust`.
    fn listening_trusting(service: DnsService, trust: &[&str]) -> SocketAddr {
        listening_live(service, trust).0
    }

    /// The same, with the listener settings and the service, so a test can revise both.
    fn listening_live(service: DnsService, trust: &[&str]) -> (SocketAddr, LiveHttp, DnsService) {
        let certificate: Live = Arc::new(arc_swap::ArcSwapOption::from_pointee(
            server_config(certified()).unwrap(),
        ));
        listening_serving(service, trust, certificate)
    }

    /// The same, serving `certificate`, so a test can read its store of sessions.
    fn listening_serving(
        service: DnsService,
        trust: &[&str],
        certificate: Live,
    ) -> (SocketAddr, LiveHttp, DnsService) {
        let bound = bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let address = bound.address();
        let trust = crate::testing::access_list(trust);
        let service = trusting(service, &trust);
        let http = Arc::new(ArcSwap::from_pointee(
            Http::new(String::from("/dns-query"), "X-Forwarded-For", trust).unwrap(),
        ));
        tokio::spawn(serve_bound(
            bound,
            certificate,
            crate::tls::Challenges::default(),
            Arc::clone(&http),
            service.clone(),
            1232,
        ));
        (address, http, service)
    }

    /// A proxy in `http_trust` is trusted when a dual-stack socket reports it in the mapped form,
    /// as `handle` reads it.
    #[test]
    fn a_mapped_peer_is_trusted_as_its_ipv4_address() {
        let http = Http::new(
            String::from("/dns-query"),
            "X-Forwarded-For",
            crate::testing::access_list(&["192.0.2.1"]),
        )
        .unwrap();
        assert!(http.trusts("192.0.2.1".parse().unwrap()));
        assert!(http.trusts("::ffff:192.0.2.1".parse().unwrap()));
        assert!(!http.trusts("::ffff:192.0.2.2".parse().unwrap()));
    }

    /// A deny entry takes a sender out of a wider entry of `http_trust`, in either form of its
    /// address, and the longest prefix decides (ADR-342). The accept, `relay` and HTTP/3 all ask
    /// this one question.
    #[test]
    fn a_denied_sender_is_not_trusted_in_either_form() {
        let http = Http::new(
            String::from("/dns-query"),
            "X-Forwarded-For",
            crate::testing::access_list(&["192.0.2.0/24", "!192.0.2.0/28", "192.0.2.1"]),
        )
        .unwrap();
        for (sender, trusted) in [
            ("192.0.2.1", true),
            ("::ffff:192.0.2.1", true),
            ("192.0.2.2", false),
            ("::ffff:192.0.2.2", false),
            ("192.0.2.16", true),
            ("::ffff:192.0.2.16", true),
            ("198.51.100.1", false),
        ] {
            assert_eq!(http.trusts(sender.parse().unwrap()), trusted, "{sender}");
        }
    }

    /// What the same query gets over plain TCP, from the same pipeline.
    async fn over_tcp() -> Vec<u8> {
        let mut out = Vec::new();
        let context = QueryContext {
            client: crate::testing::peer("127.0.0.1:40000"),
            arrived_on: "127.0.0.1:53".parse().unwrap(),
            transport: Transport::Tcp,
            max_udp_payload: 1232,
            received_at: std::time::Instant::now(),
            client_address: None,
            relays: pipeline::Relays::PLAIN,
            gate: None,
        };
        service().handle(&query(), context, &mut out).await;
        out
    }

    async fn tls(
        address: SocketAddr,
        alpn: &[&[u8]],
    ) -> tokio_rustls::client::TlsStream<TcpStream> {
        let connector = tokio_rustls::TlsConnector::from(client_config(alpn));
        let socket = TcpStream::connect(address).await.unwrap();
        connector.connect(server_name(), socket).await.unwrap()
    }

    fn get() -> Request<Empty<Bytes>> {
        Request::get(format!(
            "https://example.test/dns-query?dns={}",
            encoded(&query())
        ))
        .header("accept", MEDIA_TYPE)
        .body(Empty::new())
        .unwrap()
    }

    fn post() -> Request<Full<Bytes>> {
        Request::post("https://example.test/dns-query")
            .header("content-type", MEDIA_TYPE)
            .body(Full::new(Bytes::from(query())))
            .unwrap()
    }

    /// The status, the media type and the body of a response.
    async fn read(response: Response<Incoming>) -> (StatusCode, Option<String>, Vec<u8>) {
        let status = response.status();
        let kind = response
            .headers()
            .get(CONTENT_TYPE)
            .map(|value| value.to_str().unwrap().to_owned());
        let body = response
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec();
        (status, kind, body)
    }

    /// A GET and a POST over HTTP/2 get the answer plain TCP gets.
    #[tokio::test]
    async fn a_get_and_a_post_over_http2_answer_as_tcp_does() {
        let address = listening();
        let stream = tls(address, &[b"h2"]).await;
        assert_eq!(stream.get_ref().1.alpn_protocol(), Some(&b"h2"[..]));
        let (mut sender, connection) =
            hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(stream))
                .await
                .unwrap();
        tokio::spawn(connection);
        let expected = over_tcp().await;
        assert!(Message::parse(&expected).unwrap().answers.len() == 1);

        let answered = sender.send_request(get()).await.unwrap();
        // The zone answers with a TTL of 300, so that is the lifetime over the wire.
        assert_eq!(
            answered.headers().get(CACHE_CONTROL).unwrap(),
            "private, max-age=300"
        );
        let by_get = read(answered).await;
        assert_eq!(
            by_get,
            (
                StatusCode::OK,
                Some(String::from(MEDIA_TYPE)),
                expected.clone()
            )
        );

        let (mut sender, connection) = hyper::client::conn::http2::handshake(
            TokioExecutor::new(),
            TokioIo::new(tls(address, &[b"h2"]).await),
        )
        .await
        .unwrap();
        tokio::spawn(connection);
        let by_post = read(sender.send_request(post()).await.unwrap()).await;
        assert_eq!(
            by_post,
            (StatusCode::OK, Some(String::from(MEDIA_TYPE)), expected)
        );
    }

    /// An answer over DoH to a query with an OPT record is padded to a block of 468 octets, with
    /// the padding option last in its OPT record (`08-encrypted-transports/05-padding.md`).
    #[tokio::test]
    async fn an_answer_over_https_is_padded() {
        let address = listening();
        let (mut sender, connection) = hyper::client::conn::http2::handshake(
            TokioExecutor::new(),
            TokioIo::new(tls(address, &[b"h2"]).await),
        )
        .await
        .unwrap();
        tokio::spawn(connection);
        let mut query = query();
        query[10..12].copy_from_slice(&1u16.to_be_bytes());
        query.extend_from_slice(&[0, 0, 41, 0x04, 0xd0, 0, 0, 0, 0, 0, 0]);
        let request = Request::post("https://example.test/dns-query")
            .header("content-type", MEDIA_TYPE)
            .body(Full::new(Bytes::from(query)))
            .unwrap();
        let (status, _, body) = read(sender.send_request(request).await.unwrap()).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body.len(), 468);
        let answer = Message::parse(&body).unwrap();
        assert_eq!(answer.answers.len(), 1, "the zone answered");
        let codes: Vec<u16> = answer
            .edns
            .iter()
            .flat_map(|edns| edns.options())
            .map(|(code, _)| code)
            .collect();
        assert_eq!(codes, [dns_proto::PADDING]);
    }

    /// A GET and a POST over HTTP/1.1 get the answer plain TCP gets, and a client that offers no
    /// application protocol gets HTTP/1.1.
    #[tokio::test]
    async fn a_get_and_a_post_over_http1_answer_as_tcp_does() {
        let address = listening();
        let expected = over_tcp().await;
        for alpn in [&[b"http/1.1".as_slice()][..], &[]] {
            let stream = tls(address, alpn).await;
            let (mut sender, connection) =
                hyper::client::conn::http1::handshake(TokioIo::new(stream))
                    .await
                    .unwrap();
            tokio::spawn(connection);
            let by_get = read(sender.send_request(get()).await.unwrap()).await;
            assert_eq!(by_get.2, expected, "GET with {alpn:?}");
            assert_eq!(by_get.0, StatusCode::OK);

            let stream = tls(address, alpn).await;
            let (mut sender, connection) =
                hyper::client::conn::http1::handshake(TokioIo::new(stream))
                    .await
                    .unwrap();
            tokio::spawn(connection);
            let by_post = read(sender.send_request(post()).await.unwrap()).await;
            assert_eq!(by_post.2, expected, "POST with {alpn:?}");
        }
    }

    /// A client of `serve_http` over an in-memory connection, with HTTP/1.1 or HTTP/2.
    enum Asker {
        One(hyper::client::conn::http1::SendRequest<Empty<Bytes>>),
        Two(hyper::client::conn::http2::SendRequest<Empty<Bytes>>),
    }

    impl Asker {
        /// Ask the test query by GET, read the whole answer, and say its status. `Err` where the
        /// server closed the connection.
        async fn ask(&mut self) -> Result<StatusCode, hyper::Error> {
            let answered = match self {
                Self::One(sender) => sender.send_request(get()).await?,
                Self::Two(sender) => sender.send_request(get()).await?,
            };
            let status = answered.status();
            answered.into_body().collect().await?;
            Ok(status)
        }
    }

    /// Start `serve_http` on one end of an in-memory connection, with one listener slot taken, and
    /// connect a client to the other. The client is kept by the caller: a client with no sender
    /// left ends the connection itself, and the server rather than the client must end it.
    async fn connected(
        http2: bool,
    ) -> (
        tokio::task::JoinHandle<()>,
        Asker,
        Arc<tokio::sync::Semaphore>,
    ) {
        let service = service();
        let peer = Peer {
            client: crate::testing::peer("192.0.2.1:53535"),
            arrived_on: "192.0.2.53:443".parse().unwrap(),
            proxy_only: false,
            on_socket: false,
            relay: None,
            exempt: false,
            plain: None,
        };
        let slots = Arc::new(tokio::sync::Semaphore::new(1));
        let admission = Admission::new(
            service.admit_connection(peer.client.ip()).unwrap(),
            Arc::clone(&slots).try_acquire_owned().unwrap(),
            "https",
        );
        let http = Arc::new(ArcSwap::from_pointee(
            Http::new(
                String::from("/dns-query"),
                "X-Forwarded-For",
                Default::default(),
            )
            .unwrap(),
        ));
        let (client, server) = tokio::io::duplex(64 * 1024);
        let served = tokio::spawn(serve_http(server, admission, peer, http, service, 1232));
        let asker = if http2 {
            let (sender, connection) =
                hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(client))
                    .await
                    .unwrap();
            tokio::spawn(connection);
            Asker::Two(sender)
        } else {
            let (sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(client))
                .await
                .unwrap();
            tokio::spawn(connection);
            Asker::One(sender)
        };
        (served, asker, slots)
    }

    /// A connection with no request in flight closes 30 seconds after its last answer, and not
    /// before, and it gives its listener slot back, over both versions. hyper closes an HTTP/1.1
    /// connection by its header timer, and the connection task closes an HTTP/2 one. In memory, so
    /// the paused clock decides it.
    #[tokio::test(start_paused = true)]
    async fn an_idle_connection_closes_at_the_idle_timeout() {
        for http2 in [false, true] {
            let (served, mut asker, slots) = connected(http2).await;
            assert_eq!(asker.ask().await.unwrap(), StatusCode::OK, "http2 {http2}");
            let start = Instant::now();

            tokio::time::sleep(IDLE_TIMEOUT - Duration::from_secs(1)).await;
            assert!(
                !served.is_finished(),
                "closed before the idle timeout, http2 {http2}"
            );
            tokio::time::timeout(IDLE_TIMEOUT * 3, served)
                .await
                .unwrap_or_else(|_| panic!("the connection never closed, http2 {http2}"))
                .unwrap();
            let waited = start.elapsed();
            assert!(
                waited >= IDLE_TIMEOUT && waited < IDLE_TIMEOUT + SHUTDOWN_BOUND,
                "closed after {waited:?}, http2 {http2}"
            );
            assert_eq!(
                slots.available_permits(),
                1,
                "the slot came back, http2 {http2}"
            );
            drop(asker);
        }
    }

    /// The idle timeout measures idleness and not age. A client that asks every third of the
    /// timeout keeps its connection across two timeouts, over both versions. The sleep of
    /// `serve_http` read the moment of idleness only when it started, so it closed a connection
    /// 30 seconds after it opened however often it was asked. Found by review.
    ///
    /// The close at the end is the control: the same connection ends once it has idled for a
    /// whole timeout. Over HTTP/1.1, hyper's header timer closes the connection, so only the
    /// HTTP/2 half tests the close of the loop of `serve_http`. With that close replaced by a
    /// touch, the HTTP/2 half fails with "the idle connection never closed".
    #[tokio::test(start_paused = true)]
    async fn a_connection_that_is_asked_often_stays_open_and_an_idle_one_closes() {
        for http2 in [false, true] {
            let (served, mut asker, slots) = connected(http2).await;
            let opened = Instant::now();
            for round in 1..=6 {
                tokio::time::sleep(IDLE_TIMEOUT / 3).await;
                assert!(
                    !served.is_finished(),
                    "closed {:?} after it opened, before ask {round}, http2 {http2}",
                    opened.elapsed()
                );
                let status = asker.ask().await.unwrap_or_else(|error| {
                    panic!("ask {round} found it closed: {error}, http2 {http2}")
                });
                assert_eq!(status, StatusCode::OK, "ask {round}, http2 {http2}");
            }
            assert!(opened.elapsed() >= IDLE_TIMEOUT * 2, "http2 {http2}");

            // The control: no more asks, and the connection closes a whole timeout after the last
            // answer, not before.
            let last = Instant::now();
            tokio::time::sleep(IDLE_TIMEOUT - Duration::from_secs(1)).await;
            assert!(
                !served.is_finished(),
                "closed before it idled for the timeout, http2 {http2}"
            );
            tokio::time::timeout(IDLE_TIMEOUT * 3, served)
                .await
                .unwrap_or_else(|_| panic!("the idle connection never closed, http2 {http2}"))
                .unwrap();
            let idled = last.elapsed();
            assert!(
                idled >= IDLE_TIMEOUT && idled < IDLE_TIMEOUT + SHUTDOWN_BOUND,
                "closed after idling {idled:?}, http2 {http2}"
            );
            assert_eq!(
                slots.available_permits(),
                1,
                "the slot came back, http2 {http2}"
            );
            drop(asker);
        }
    }

    /// The test zone, with each client held to one query a minute.
    fn limited() -> DnsService {
        let service = service();
        service.reload(
            1,
            pipeline::Settings {
                rates: tadoru_core::RateLimits::new(1, Vec::new()),
                zones: zones(),
                ..pipeline::Settings::default()
            },
        );
        service
    }

    /// Over HTTP/1.1 the answer past the rate limit carries `Connection: close`, and the
    /// connection ends after it.
    #[tokio::test]
    async fn a_rate_limited_answer_closes_an_http1_connection() {
        let address = listening_with(limited());
        let (mut sender, connection) =
            hyper::client::conn::http1::handshake(TokioIo::new(tls(address, &[b"http/1.1"]).await))
                .await
                .unwrap();
        let connection = tokio::spawn(connection);

        let first = sender.send_request(get()).await.unwrap();
        assert_eq!(
            first.headers().get(CONNECTION),
            None,
            "the first answer keeps it open"
        );
        first.into_body().collect().await.unwrap();

        let limited = sender.send_request(get()).await.unwrap();
        assert_eq!(limited.status(), StatusCode::OK);
        assert_eq!(limited.headers().get(CONNECTION).unwrap(), "close");
        let body = limited.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(
            Message::parse(&body).unwrap().rcode(),
            dns_proto::Rcode::REFUSED,
            "a bare REFUSED"
        );
        tokio::time::timeout(Duration::from_secs(5), connection)
            .await
            .expect("the connection ended")
            .unwrap()
            .unwrap();
    }

    /// Over HTTP/2 the server sends GOAWAY after the answer past the rate limit, so the answer
    /// arrives and the connection then ends.
    #[tokio::test]
    async fn a_rate_limited_answer_closes_an_http2_connection() {
        let address = listening_with(limited());
        let (mut sender, connection) = hyper::client::conn::http2::handshake(
            TokioExecutor::new(),
            TokioIo::new(tls(address, &[b"h2"]).await),
        )
        .await
        .unwrap();
        let connection = tokio::spawn(connection);

        let first = sender.send_request(get()).await.unwrap();
        first.into_body().collect().await.unwrap();
        let limited = sender.send_request(get()).await.unwrap();
        assert_eq!(limited.status(), StatusCode::OK);
        let body = limited.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(
            Message::parse(&body).unwrap().rcode(),
            dns_proto::Rcode::REFUSED
        );

        // The GOAWAY ends the connection once the stream is done, while the client still holds
        // its sender, so the client did not end it. The connection returns `Ok`, which hyper gives
        // for a peer that said GOAWAY, and not for a socket that broke without one, so the end is
        // the graceful shutdown rather than an error.
        tokio::time::timeout(Duration::from_secs(5), connection)
            .await
            .expect("the server ended the connection")
            .unwrap()
            .unwrap();
        assert!(
            sender.send_request(get()).await.is_err(),
            "no request goes out after the GOAWAY"
        );
    }

    /// The error code of RST_STREAM for a request the server did not process (RFC 9113 section 7).
    const REFUSED_STREAM: u32 = 0x7;

    /// One HTTP/2 frame (RFC 9113 section 4.1): length, type, flags and stream.
    fn frame(kind: u8, flags: u8, stream: u32, payload: &[u8]) -> Vec<u8> {
        let length = u32::try_from(payload.len()).unwrap().to_be_bytes();
        let mut out = vec![length[1], length[2], length[3], kind, flags];
        out.extend_from_slice(&stream.to_be_bytes());
        out.extend_from_slice(payload);
        out
    }

    /// A GET of the test query on `stream`, which ends the stream.
    fn raw_get(stream: u32) -> Vec<u8> {
        let path = format!("/dns-query?dns={}", encoded(&query()));
        raw_headers(stream, "GET", &path, &[], true)
    }

    /// A HEADERS frame on `stream`, its fields as HPACK literals with no index and no Huffman
    /// coding, which RFC 7541 section 6.2.2 lets any encoder send. Every field here is shorter
    /// than 128 octets, so each length fits the one octet this writes.
    fn raw_headers(
        stream: u32,
        method: &str,
        path: &str,
        extra: &[(&str, &str)],
        end_stream: bool,
    ) -> Vec<u8> {
        let mut block = Vec::new();
        let fields = [
            (":method", method),
            (":scheme", "https"),
            (":authority", "example.test"),
            (":path", path),
        ];
        for (name, value) in fields.iter().chain(extra) {
            block.push(0);
            block.push(u8::try_from(name.len()).unwrap());
            block.extend_from_slice(name.as_bytes());
            block.push(u8::try_from(value.len()).unwrap());
            block.extend_from_slice(value.as_bytes());
        }
        // END_HEADERS, and END_STREAM where the request has no body.
        let flags = if end_stream { 0x5 } else { 0x4 };
        frame(1, flags, stream, &block)
    }

    /// A peer that speaks HTTP/2 by hand, one frame at a time. It acknowledges the server's
    /// SETTINGS and never a PING.
    ///
    /// It keeps the error code of the last RST_STREAM, and the first octet of the last HEADERS
    /// block, which is `0x88` for `:status: 200` from the static table of HPACK. Where the last
    /// field is set, it acknowledges each PING too, so the server can end a graceful shutdown.
    struct RawPeer(tokio::io::DuplexStream, Option<u32>, Option<u8>, bool);

    impl RawPeer {
        async fn open(mut client: tokio::io::DuplexStream) -> Self {
            use tokio::io::AsyncWriteExt;
            client
                .write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
                .await
                .unwrap();
            client.write_all(&frame(4, 0, 0, &[])).await.unwrap();
            Self(client, None, None, false)
        }

        /// The same peer, acknowledging each PING.
        fn acking(mut self) -> Self {
            self.3 = true;
            self
        }

        async fn send(&mut self, octets: &[u8]) {
            use tokio::io::AsyncWriteExt;
            self.0.write_all(octets).await.unwrap();
        }

        /// The next frame as its type, flags and stream, or `None` once the server closed. The
        /// error code of a RST_STREAM is kept in `reset`.
        async fn next(&mut self) -> Option<(u8, u8, u32)> {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let mut head = [0u8; 9];
            self.0.read_exact(&mut head).await.ok()?;
            let length =
                usize::from(head[0]) << 16 | usize::from(head[1]) << 8 | usize::from(head[2]);
            let mut payload = vec![0u8; length];
            self.0.read_exact(&mut payload).await.ok()?;
            if head[3] == 4 && head[4] & 1 == 0 {
                let _ = self.0.write_all(&frame(4, 1, 0, &[])).await;
            }
            let stream = u32::from_be_bytes([head[5], head[6], head[7], head[8]]) & 0x7fff_ffff;
            if head[3] == 1 {
                self.2 = payload.first().copied();
            }
            if head[3] == 6 && head[4] & 1 == 0 && self.3 {
                let _ = self.0.write_all(&frame(6, 1, 0, &payload)).await;
            }
            if head[3] == 3 {
                self.1 = payload
                    .get(..4)
                    .map(|code| u32::from_be_bytes([code[0], code[1], code[2], code[3]]));
            }
            Some((head[3], head[4], stream))
        }

        /// Read until a frame of `kind` on `stream` arrives, with `flags` set where they are given.
        async fn until(&mut self, kind: u8, stream: u32, flags: u8) {
            loop {
                let (seen, set, on) = self.next().await.expect("the server closed too early");
                if seen == kind && on == stream && set & flags == flags {
                    return;
                }
            }
        }

        /// Read until every one of `wanted` arrived, each a type, a stream and flags, in any order.
        /// The server writes the frames of different streams in no fixed order, so a GOAWAY can
        /// come before or after the answer that caused it.
        async fn until_all(&mut self, wanted: &[(u8, u32, u8)]) {
            let mut missing = wanted.to_vec();
            while !missing.is_empty() {
                let (seen, set, on) = self.next().await.expect("the server closed too early");
                missing.retain(|(kind, stream, flags)| {
                    !(seen == *kind && on == *stream && set & flags == *flags)
                });
            }
        }

        /// Every frame until the server closes, and when it closed.
        async fn rest(&mut self) -> (Vec<(u8, u32)>, Instant) {
            let mut frames = Vec::new();
            while let Some((kind, _, stream)) = self.next().await {
                frames.push((kind, stream));
            }
            (frames, Instant::now())
        }
    }

    /// What a raw peer saw before the server closed: the frame types in order, and when the
    /// stream ended.
    struct Seen {
        kinds: Vec<u8>,
        ended: Instant,
    }

    /// A [`RawPeer`] that sends `streams` GETs, reads every frame, and never acknowledges a PING.
    /// It returns when the server closes.
    async fn stubborn_peer(client: tokio::io::DuplexStream, streams: u32) -> Seen {
        let mut peer = RawPeer::open(client).await;
        for index in 0..streams {
            peer.send(&raw_get(1 + 2 * index)).await;
        }
        let (frames, ended) = peer.rest().await;
        Seen {
            kinds: frames.into_iter().map(|(kind, _)| kind).collect(),
            ended,
        }
    }

    /// Serve one in-memory connection with `service`, and hand back the peer's end, the task and
    /// the semaphore whose permit the connection holds.
    fn serve_in_memory(
        service: DnsService,
    ) -> (
        tokio::io::DuplexStream,
        tokio::task::JoinHandle<()>,
        Arc<tokio::sync::Semaphore>,
    ) {
        let peer = Peer {
            client: crate::testing::peer("127.0.0.1:53535"),
            arrived_on: "127.0.0.1:443".parse().unwrap(),
            proxy_only: false,
            on_socket: false,
            relay: None,
            exempt: false,
            plain: None,
        };
        let slots = Arc::new(tokio::sync::Semaphore::new(1));
        let admission = Admission::new(
            service.admit_connection(peer.client.ip()).unwrap(),
            Arc::clone(&slots).try_acquire_owned().unwrap(),
            "https",
        );
        let http = Arc::new(ArcSwap::from_pointee(
            Http::new(
                String::from("/dns-query"),
                "X-Forwarded-For",
                Default::default(),
            )
            .unwrap(),
        ));
        let (client, server) = tokio::io::duplex(64 * 1024);
        let served = tokio::spawn(serve_http(server, admission, peer, http, service, 1232));
        (client, served, slots)
    }

    /// Serve one in-memory connection from `127.0.0.1`, trusting `trust` in the listener and in
    /// the policy, on `doh.sock` where `on_socket` holds. Hands back the peer's end.
    fn serve_trusting(
        service: DnsService,
        trust: &[&str],
        on_socket: bool,
    ) -> (tokio::io::DuplexStream, LiveHttp) {
        let (client, http, _, _) = serve_counted(service, trust, on_socket);
        (client, http)
    }

    /// The same, with the semaphore whose permit the connection holds and the task that serves it.
    fn serve_counted(
        service: DnsService,
        trust: &[&str],
        on_socket: bool,
    ) -> (
        tokio::io::DuplexStream,
        LiveHttp,
        Arc<tokio::sync::Semaphore>,
        tokio::task::JoinHandle<()>,
    ) {
        serve_with(service, trust, on_socket, None)
    }

    /// The same, behind a load balancer whose PROXY header said `relay`.
    fn serve_relayed(
        service: DnsService,
        trust: &[&str],
        relay: Relay,
    ) -> (
        tokio::io::DuplexStream,
        LiveHttp,
        Arc<tokio::sync::Semaphore>,
        tokio::task::JoinHandle<()>,
    ) {
        serve_with(service, trust, false, Some(relay))
    }

    /// One in-memory connection, as the two above describe it.
    fn serve_with(
        service: DnsService,
        trust: &[&str],
        on_socket: bool,
        relay: Option<Relay>,
    ) -> (
        tokio::io::DuplexStream,
        LiveHttp,
        Arc<tokio::sync::Semaphore>,
        tokio::task::JoinHandle<()>,
    ) {
        let trust = crate::testing::access_list(trust);
        let service = trusting(service, &trust);
        let peer = Peer {
            client: crate::testing::peer("127.0.0.1:53535"),
            arrived_on: "127.0.0.1:443".parse().unwrap(),
            proxy_only: on_socket,
            on_socket,
            relay,
            exempt: false,
            plain: None,
        };
        let slots = Arc::new(tokio::sync::Semaphore::new(1));
        let mut admission = Admission::new(
            pipeline::rate::Permit::uncounted_connection(),
            Arc::clone(&slots).try_acquire_owned().unwrap(),
            "https",
        );
        let http = Arc::new(ArcSwap::from_pointee(
            Http::new(String::from("/dns-query"), "X-Forwarded-For", trust).unwrap(),
        ));
        // As the accept does: a sender in `http_trust` is admitted as a proxy, uncounted.
        if !on_socket && http.load().trusts(peer.sender()) {
            admission.exempt();
        }
        let (client, server) = tokio::io::duplex(64 * 1024);
        let task = tokio::spawn(serve_http(
            server,
            admission,
            peer,
            Arc::clone(&http),
            service,
            1232,
        ));
        (client, http, slots, task)
    }

    /// The HEADERS of a POST of the test query on `stream`, which leaves the body to come.
    fn paused_post(stream: u32, extra: &[(&str, &str)]) -> Vec<u8> {
        let mut fields = vec![("content-type", "application/dns-message")];
        fields.extend_from_slice(extra);
        raw_headers(stream, "POST", "/dns-query", &fields, false)
    }

    /// The body of that POST, which ends the stream.
    fn the_body(stream: u32) -> Vec<u8> {
        frame(0, 0x1, stream, &query())
    }

    /// Put `change` in force on `service` and on the listener's `http`, as a revision does: the
    /// binary builds both from one revision. A request whose handler had not started yet then
    /// reads the new listener settings and is answered, so a test that wants a reset holds the
    /// pause too.
    fn revise(service: &DnsService, http: &LiveHttp, change: impl FnOnce(&mut pipeline::Settings)) {
        let mut settings = service.settings();
        change(&mut settings);
        http.store(Arc::new(
            Http::new(
                String::from("/dns-query"),
                &settings.http_client_header,
                settings.http_trust.clone(),
            )
            .unwrap(),
        ));
        service.reload(2, settings);
    }

    /// What a stream got.
    #[derive(Debug, PartialEq, Eq)]
    enum Got {
        /// A reset with `REFUSED_STREAM`.
        Refused,
        /// A response with status 200.
        Answered,
        /// Anything else: another status, another reset, or the end of the connection.
        Other,
    }

    /// Read until `stream` gets a response or a reset.
    async fn outcome(peer: &mut RawPeer, stream: u32) -> Got {
        loop {
            match peer.next().await {
                Some((3, _, on)) if on == stream => {
                    return match peer.1 == Some(REFUSED_STREAM) {
                        true => Got::Refused,
                        false => Got::Other,
                    };
                }
                Some((1, _, on)) if on == stream => {
                    return match peer.2 == Some(0x88) {
                        true => Got::Answered,
                        false => Got::Other,
                    };
                }
                Some(_) => {}
                None => return Got::Other,
            }
        }
    }

    /// Send a POST on `stream` that pauses in its body, apply `change` while it waits, and send
    /// the body. Says what the stream got.
    async fn paused_then(
        peer: &mut RawPeer,
        stream: u32,
        service: &DnsService,
        http: &LiveHttp,
        extra: &[(&str, &str)],
        change: impl FnOnce(&mut pipeline::Settings),
    ) -> Got {
        peer.send(&paused_post(stream, extra)).await;
        // The server reads the head and waits in the body.
        tokio::time::sleep(Duration::from_millis(100)).await;
        revise(service, http, change);
        peer.send(&the_body(stream)).await;
        outcome(peer, stream).await
    }

    /// The same, on a new connection, on stream 1.
    async fn reset_after(
        (client, http): (tokio::io::DuplexStream, LiveHttp),
        service: &DnsService,
        extra: &[(&str, &str)],
        change: impl FnOnce(&mut pipeline::Settings),
    ) -> bool {
        let mut peer = RawPeer::open(client).await;
        paused_then(&mut peer, 1, service, &http, extra, change).await == Got::Refused
    }

    /// A paused POST from a sender that the listener does not trust, then a revision adds the
    /// sender to `http_trust`. The transport answered it as the sender's own and read no header,
    /// so the policy refuses the request with a reset, without a header and with one
    /// (`08-encrypted-transports/07-proxy-protocol.md`).
    #[tokio::test]
    async fn a_sender_trusted_after_its_request_started_gets_a_reset() {
        for extra in [&[][..], &[("x-forwarded-for", "192.0.2.9")][..]] {
            let service = service();
            let client = serve_trusting(service.clone(), &[], false);
            let trusted = reset_after(client, &service, extra, |settings| {
                settings.http_trust = crate::testing::access_list(&["127.0.0.1"]);
            })
            .await;
            assert!(trusted, "the request was answered, header {extra:?}");
        }
    }

    /// A paused POST from a trusted proxy with its client header, then a revision adds a deny
    /// entry of the proxy to `http_trust`. The transport read the header under the old list, so
    /// the policy refuses the claim with a reset, as after a revision that removes the proxy.
    /// A deny entry of a neighbour is the control: the request is answered.
    #[tokio::test]
    async fn a_deny_entry_added_while_a_request_waits_gets_a_reset() {
        for (list, expected) in [
            (&["127.0.0.0/8", "!127.0.0.1"][..], Got::Refused),
            (&["127.0.0.0/8", "!127.0.0.2"][..], Got::Answered),
        ] {
            let service = service();
            let (client, http) = serve_trusting(service.clone(), &["127.0.0.0/8"], false);
            let mut peer = RawPeer::open(client).await;
            let extra = [("x-forwarded-for", "192.0.2.9")];
            let got = paused_then(&mut peer, 1, &service, &http, &extra, |settings| {
                settings.http_trust = crate::testing::access_list(list);
            })
            .await;
            assert_eq!(got, expected, "{list:?}");
        }
    }

    /// A revision that changes only `http_client_header` refuses a paused POST whose client the
    /// old header named, on `https_listen` and on `doh.sock`.
    #[tokio::test]
    async fn a_new_header_name_refuses_a_claim_of_the_old_one() {
        for on_socket in [false, true] {
            let service = service();
            let client = serve_trusting(service.clone(), &["127.0.0.1"], on_socket);
            let reset = reset_after(
                client,
                &service,
                &[("x-forwarded-for", "192.0.2.9")],
                |settings| settings.http_client_header = Box::from("X-Real-IP"),
            )
            .await;
            assert!(
                reset,
                "the old header still named the client, socket {on_socket}"
            );
        }
    }

    /// A request on `doh.sock` is answered while `proxy_protocol_from` holds `127.0.0.1`, the
    /// placeholder address of the socket, and after a revision widens it. A header name in another
    /// case still matches.
    #[tokio::test]
    async fn the_socket_never_meets_the_proxy_list() {
        let service = service();
        let (client, http) = serve_trusting(service.clone(), &[], true);
        revise(&service, &http, |settings| {
            settings.proxy_protocol_from = vec![dns_proto::IpNet::parse("127.0.0.1").unwrap()];
            settings.http_client_header = Box::from("x-FORWARDED-for");
        });
        let mut peer = RawPeer::open(client).await;
        let named = [("x-forwarded-for", "192.0.2.9")];
        peer.send(&paused_post(1, &named)).await;
        peer.send(&the_body(1)).await;
        assert_eq!(
            outcome(&mut peer, 1).await,
            Got::Answered,
            "before the revision"
        );
        let after = paused_then(&mut peer, 3, &service, &http, &named, |settings| {
            settings.proxy_protocol_from = vec![dns_proto::IpNet::parse("127.0.0.0/8").unwrap()];
        })
        .await;
        assert_eq!(after, Got::Answered, "after the revision");
    }

    /// A GET of `message` on `stream` from a trusted proxy that names `192.0.2.9`, which ends the
    /// stream.
    fn named_get(stream: u32, message: &[u8]) -> Vec<u8> {
        let path = format!("/dns-query?dns={}", encoded(message));
        raw_headers(
            stream,
            "GET",
            &path,
            &[("x-forwarded-for", "192.0.2.9")],
            true,
        )
    }

    /// The query of `slow.example.net`, which the slow upstream answers.
    fn slow_query() -> Vec<u8> {
        let mut out = vec![0, 0, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        out.extend_from_slice(b"\x04slow\x07example\x03net\x00\x00\x01\x00\x01");
        out
    }

    /// One HTTP/2 connection holds stream A, admitted and waiting on an upstream, and stream B,
    /// paused in its body. A revision removes the sender from `http_trust`. B gets a reset, A
    /// gets its answer, and the connection then closes
    /// (`08-encrypted-transports/07-proxy-protocol.md`).
    #[tokio::test]
    async fn a_close_over_http2_lets_the_admitted_stream_answer() {
        let upstream = crate::testing::slow_upstream(Duration::from_millis(600)).await;
        let service = crate::testing::forwarding(upstream, Duration::from_millis(3000));
        let (client, http) = serve_trusting(service.clone(), &["127.0.0.1"], false);
        let mut peer = RawPeer::open(client).await.acking();
        peer.send(&named_get(1, &slow_query())).await;
        tokio::time::sleep(Duration::from_millis(100)).await;
        let named = [("x-forwarded-for", "192.0.2.9")];
        let b = paused_then(&mut peer, 3, &service, &http, &named, |settings| {
            settings.http_trust = tadoru_core::AccessList::default();
        })
        .await;
        assert_eq!(b, Got::Refused, "B was answered");
        assert_eq!(
            outcome(&mut peer, 1).await,
            Got::Answered,
            "A lost its answer"
        );
        let closed = tokio::time::timeout(Duration::from_secs(5), peer.rest()).await;
        assert!(closed.is_ok(), "the connection never closed");
    }

    /// The hard bound of the drain. A query admitted at the start holds the latest deadline, 4
    /// seconds. A second stream is refused at 1 second, which starts the drain, and a second
    /// revision at 5 seconds restores the trust. A peer that reads the answers and never
    /// acknowledges the shutdown PING is dropped 10 seconds after the latest deadline, and the
    /// permit of the connection returns.
    #[tokio::test(start_paused = true)]
    async fn the_drain_ends_at_its_hard_bound() {
        let service = service();
        let (client, http, slots, task) = serve_counted(service.clone(), &["127.0.0.1"], false);
        let start = Instant::now();
        let mut peer = RawPeer::open(client).await;
        peer.send(&named_get(1, &query())).await;
        assert_eq!(outcome(&mut peer, 1).await, Got::Answered);
        tokio::time::sleep(Duration::from_secs(1)).await;
        let named = [("x-forwarded-for", "192.0.2.9")];
        let refused = paused_then(&mut peer, 3, &service, &http, &named, |settings| {
            settings.http_trust = tadoru_core::AccessList::default();
        })
        .await;
        assert_eq!(refused, Got::Refused);
        tokio::time::sleep_until(start + Duration::from_secs(5)).await;
        revise(&service, &http, |settings| {
            settings.http_trust = crate::testing::access_list(&["127.0.0.1"]);
        });
        let (_, ended) = peer.rest().await;
        task.await.unwrap();
        let bound = pipeline::DnsService::DEFAULT_DEADLINE + SHUTDOWN_BOUND;
        let waited = ended - start;
        assert!(
            waited >= bound && waited < bound + Duration::from_secs(1),
            "closed after {waited:?}"
        );
        assert_eq!(slots.available_permits(), 1, "the permit came back");
    }

    /// The gate is the one point of admission. Streams 1 and 3 pause in their bodies with the
    /// header of the policy, and a revision changes `http_client_header`. Stream 5 opens after it,
    /// with the new header. Stream 1 gets a reset, which closes the gate. Stream 5 then reaches
    /// `handle` with a claim the policy trusts, and gets a reset too. A second revision restores
    /// the old header during the drain, and stream 3, whose claim it trusts again, still gets a
    /// reset. The listener reads the gate before `handle`, and refuses these streams there first;
    /// the refusal of `admit` behind it is held by the tests of the pipeline.
    #[tokio::test]
    async fn the_gate_refuses_every_stream_after_the_close() {
        let service = service();
        let (client, http) = serve_trusting(service.clone(), &["127.0.0.1"], false);
        let mut peer = RawPeer::open(client).await.acking();
        let old = [("x-forwarded-for", "192.0.2.9")];
        peer.send(&paused_post(1, &old)).await;
        peer.send(&paused_post(3, &old)).await;
        tokio::time::sleep(Duration::from_millis(100)).await;
        revise(&service, &http, |settings| {
            settings.http_client_header = Box::from("X-Real-IP");
        });
        peer.send(&paused_post(5, &[("x-real-ip", "192.0.2.9")]))
            .await;
        tokio::time::sleep(Duration::from_millis(100)).await;

        peer.send(&the_body(1)).await;
        assert_eq!(outcome(&mut peer, 1).await, Got::Refused, "the old header");
        peer.send(&the_body(5)).await;
        assert_eq!(
            outcome(&mut peer, 5).await,
            Got::Refused,
            "the gate admitted"
        );
        revise(&service, &http, |settings| {
            settings.http_client_header = Box::from("X-Forwarded-For");
        });
        peer.send(&the_body(3)).await;
        assert_eq!(
            outcome(&mut peer, 3).await,
            Got::Refused,
            "the gate opened again"
        );
    }

    /// A peer that reads every answer and never acknowledges the shutdown PING is dropped at the
    /// bound, 10 seconds after the idle shutdown started, and the connection's permit returns.
    #[tokio::test(start_paused = true)]
    async fn an_idle_shutdown_the_peer_ignores_ends_at_the_bound() {
        let (client, served, slots) = serve_in_memory(service());
        let start = Instant::now();
        let seen = tokio::time::timeout(IDLE_TIMEOUT * 3, stubborn_peer(client, 1))
            .await
            .expect("the server never closed the connection");
        served.await.unwrap();
        let waited = seen.ended - start;
        assert!(
            seen.kinds.contains(&0),
            "the answer's DATA arrived: {:?}",
            seen.kinds
        );
        assert!(
            seen.kinds.contains(&7),
            "a GOAWAY started the shutdown: {:?}",
            seen.kinds
        );
        assert!(
            seen.kinds.contains(&6),
            "a PING asked for the acknowledgment: {:?}",
            seen.kinds
        );
        assert!(
            waited >= IDLE_TIMEOUT + SHUTDOWN_BOUND
                && waited < IDLE_TIMEOUT + SHUTDOWN_BOUND + Duration::from_secs(1),
            "closed after {waited:?}"
        );
        assert_eq!(slots.available_permits(), 1, "the permit came back");
    }

    /// The same bound after `AnsweredThenClose`: the rate-limited answer arrives, the shutdown
    /// starts, and a peer that never acknowledges its PING is dropped 10 seconds after the latest
    /// deadline the connection admitted, the 4 seconds of the default deadline from the start.
    #[tokio::test(start_paused = true)]
    async fn a_close_after_a_limited_answer_ends_at_the_bound() {
        let (client, served, slots) = serve_in_memory(limited());
        let start = Instant::now();
        let seen = tokio::time::timeout(IDLE_TIMEOUT * 3, stubborn_peer(client, 2))
            .await
            .expect("the server never closed the connection");
        served.await.unwrap();
        let waited = seen.ended - start;
        assert!(
            seen.kinds.contains(&7),
            "a GOAWAY started the shutdown: {:?}",
            seen.kinds
        );
        assert_eq!(
            seen.kinds.iter().filter(|kind| **kind == 0).count(),
            2,
            "both answers arrived: {:?}",
            seen.kinds
        );
        let bound = pipeline::DnsService::DEFAULT_DEADLINE + SHUTDOWN_BOUND;
        assert!(
            waited >= bound && waited < bound + Duration::from_secs(1),
            "closed after {waited:?}"
        );
        assert_eq!(slots.available_permits(), 1, "the permit came back");
    }

    /// A GET that arrives 9 seconds into a shutdown the peer will not acknowledge gets a reset
    /// rather than an answer, and the connection still closes at the bound.
    #[tokio::test(start_paused = true)]
    async fn a_request_after_the_idle_shutdown_gets_a_reset() {
        let (client, served, slots) = serve_in_memory(service());
        let mut peer = RawPeer::open(client).await;
        peer.send(&raw_get(1)).await;
        peer.until(0, 1, 1).await;
        // The idle timeout starts the shutdown with a GOAWAY.
        peer.until(7, 0, 0).await;
        let shutdown = Instant::now();
        tokio::time::sleep(Duration::from_secs(9)).await;
        peer.send(&raw_get(3)).await;
        let (frames, ended) = tokio::time::timeout(IDLE_TIMEOUT, peer.rest())
            .await
            .expect("the server never closed");
        assert!(frames.contains(&(3, 3)), "stream 3 was reset: {frames:?}");
        assert_eq!(
            peer.1,
            Some(REFUSED_STREAM),
            "the reset says the request was not processed"
        );
        assert!(
            !frames.contains(&(0, 3)),
            "stream 3 got an answer: {frames:?}"
        );
        let waited = ended - shutdown;
        assert!(
            waited >= SHUTDOWN_BOUND && waited < SHUTDOWN_BOUND + Duration::from_secs(1),
            "closed {waited:?} into the shutdown"
        );
        served.await.unwrap();
        assert_eq!(slots.available_permits(), 1, "the permit came back");
    }

    /// A POST whose body is still arriving when another stream gets `AnsweredThenClose` gets a
    /// reset once its body ends, because it reaches the pipeline after the gate closed.
    ///
    /// The GOAWAY and the answer on stream 5 come in either order. A first version waited for
    /// them in one order, so in about half the runs it never sent the body, and the body timeout
    /// answered the POST with 408 after 10 seconds. A reset follows that answer too, which is why
    /// a response on the POST's stream fails the test.
    #[tokio::test]
    async fn a_request_that_reaches_the_pipeline_after_a_close_gets_a_reset() {
        let (client, served, _) = serve_in_memory(limited());
        let mut peer = RawPeer::open(client).await;
        // The one query the limit allows.
        peer.send(&raw_get(1)).await;
        peer.until(0, 1, 1).await;
        // A POST that sends its headers and holds its body back.
        peer.send(&raw_headers(
            3,
            "POST",
            "/dns-query",
            &[("content-type", MEDIA_TYPE)],
            false,
        ))
        .await;
        // A query past the limit, which closes the gate and starts the shutdown.
        peer.send(&raw_get(5)).await;
        peer.until_all(&[(0, 5, 1), (7, 0, 0)]).await;
        // The body arrives now, and the POST reaches the pipeline after the gate closed. Its
        // stream ends in a reset, and no answer comes before it.
        peer.send(&frame(0, 1, 3, &query())).await;
        let ending = async {
            loop {
                match peer.next().await {
                    Some((3, _, 3)) => return,
                    Some((0 | 1, _, 3)) => panic!("the POST got a response"),
                    Some(_) => {}
                    None => panic!("the server closed before it reset the POST"),
                }
            }
        };
        tokio::time::timeout(Duration::from_secs(5), ending)
            .await
            .expect("the POST was never reset");
        assert_eq!(
            peer.1,
            Some(REFUSED_STREAM),
            "the reset says the request was not processed"
        );
        served.abort();
    }

    /// A plain listener for a proxy on a port the operating system chose, trusting `trust`.
    fn plain_listening(service: DnsService, trust: &[&str]) -> SocketAddr {
        let bound = bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let address = bound.address();
        let trust = crate::testing::access_list(trust);
        let service = trusting(service, &trust);
        let http = Arc::new(ArcSwap::from_pointee(
            Http::new(String::from("/dns-query"), "X-Forwarded-For", trust).unwrap(),
        ));
        tokio::spawn(serve_plain_bound(bound, address, http, service, 1232));
        address
    }

    /// An HTTP/1.1 sender on a plain connection.
    async fn plain(address: SocketAddr) -> hyper::client::conn::http1::SendRequest<Empty<Bytes>> {
        let socket = TcpStream::connect(address).await.unwrap();
        let (sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(socket))
            .await
            .unwrap();
        tokio::spawn(connection);
        sender
    }

    /// A GET from a proxy, naming the client in `X-Forwarded-For` where `client` is given.
    fn forwarded(client: Option<&str>) -> Request<Empty<Bytes>> {
        let mut request =
            Request::get(format!("/dns-query?dns={}", encoded(&query()))).header("host", "dns");
        if let Some(client) = client {
            request = request.header("x-forwarded-for", format!("203.0.113.1, {client}"));
        }
        request.body(Empty::new()).unwrap()
    }

    /// A trusted proxy with the header gets the answer, and the query log names the client it
    /// claimed. A trusted proxy with no header gets 400. Any other peer gets 403.
    #[tokio::test]
    async fn a_plain_listener_serves_a_trusted_proxy_alone() {
        let dir = tempfile::tempdir().unwrap();
        let telemetry =
            state::TelemetryStore::open(dir.path(), state::telemetry::Retention::default())
                .unwrap();
        telemetry
            .store
            .reload(state::telemetry::Retention::default(), true, true);
        let logged = service().with_query_log(telemetry.log.clone());
        let trusted = plain_listening(logged, &["127.0.0.1"]);

        let mut sender = plain(trusted).await;
        let answered = sender
            .send_request(forwarded(Some("198.51.100.7")))
            .await
            .unwrap();
        assert_eq!(answered.status(), StatusCode::OK);
        answered.into_body().collect().await.unwrap();
        let rows = (0..40)
            .find_map(|_| {
                let rows = telemetry
                    .store
                    .reader()
                    .unwrap()
                    .between(0, i64::MAX, None, 10)
                    .unwrap()
                    .rows;
                if rows.is_empty() {
                    std::thread::sleep(Duration::from_millis(50));
                    None
                } else {
                    Some(rows)
                }
            })
            .expect("the query log never held the row");
        assert_eq!(
            rows[0].client,
            Some("198.51.100.7".parse().unwrap()),
            "the row names the client the proxy claimed, not the proxy"
        );

        let no_header = sender.send_request(forwarded(None)).await.unwrap();
        assert_eq!(no_header.status(), StatusCode::BAD_REQUEST);

        // A stranger gets the 403 without sending a byte, so nothing of its request is parsed.
        let stranger = plain_listening(service(), &["10.0.0.0/8"]);
        let mut socket = TcpStream::connect(stranger).await.unwrap();
        let mut answer = Vec::new();
        tokio::time::timeout(
            Duration::from_secs(5),
            tokio::io::AsyncReadExt::read_to_end(&mut socket, &mut answer),
        )
        .await
        .expect("the stranger got its answer and the close")
        .unwrap();
        assert_eq!(answer, FORBIDDEN);
    }

    /// A proxy inside a denied range is a stranger at the accept and at the request (ADR-342).
    /// The plain listener gives it 403 before it sends a byte. The HTTPS listener reads no
    /// header from it, so a request with no client header is answered as its own, where a
    /// trusted proxy with none gets 400. A deny entry of a neighbour leaves it a proxy on both.
    #[tokio::test]
    async fn a_denied_proxy_is_a_stranger_on_both_listeners() {
        let denied = &["127.0.0.0/8", "!127.0.0.1"][..];
        let beside = &["127.0.0.0/8", "!127.0.0.2"][..];

        let mut socket = TcpStream::connect(plain_listening(service(), denied))
            .await
            .unwrap();
        let mut answer = Vec::new();
        tokio::time::timeout(
            Duration::from_secs(5),
            tokio::io::AsyncReadExt::read_to_end(&mut socket, &mut answer),
        )
        .await
        .expect("the denied proxy got its answer and the close")
        .unwrap();
        assert_eq!(answer, FORBIDDEN);
        let mut proxy = plain(plain_listening(service(), beside)).await;
        let answered = proxy.send_request(forwarded(Some("198.51.100.7"))).await;
        assert_eq!(answered.unwrap().status(), StatusCode::OK);

        for (list, without) in [(denied, StatusCode::OK), (beside, StatusCode::BAD_REQUEST)] {
            let address = listening_trusting(service(), list);
            let (mut sender, connection) =
                hyper::client::conn::http1::handshake::<_, Empty<Bytes>>(TokioIo::new(
                    tls(address, &[b"http/1.1"]).await,
                ))
                .await
                .unwrap();
            tokio::spawn(connection);
            let response = sender.send_request(forwarded(None)).await.unwrap();
            assert_eq!(response.status(), without, "{list:?}");
            let response = sender.send_request(forwarded(Some("198.51.100.7"))).await;
            assert_eq!(response.unwrap().status(), StatusCode::OK, "{list:?}");
        }
    }

    /// A trusted proxy carries the connections of many clients, so the per-client cap does not
    /// count it. With a cap of one connection on the HTTPS listener, a trusted proxy holds two,
    /// where an ordinary client's second connection is closed at the accept. The plain listener
    /// refuses an untrusted peer whatever its count, so the HTTPS listener is where the cap decides.
    #[tokio::test]
    async fn a_trusted_proxy_is_exempt_from_the_connection_cap() {
        let capped = || {
            let service = service();
            service.reload(
                1,
                pipeline::Settings {
                    rates: tadoru_core::RateLimits::new(1000, Vec::new()).with_connections(1),
                    zones: zones(),
                    ..pipeline::Settings::default()
                },
            );
            service
        };
        let open = |address| async move {
            let (sender, connection) = hyper::client::conn::http1::handshake::<_, Empty<Bytes>>(
                TokioIo::new(tls(address, &[b"http/1.1"]).await),
            )
            .await
            .unwrap();
            tokio::spawn(connection);
            sender
        };

        // A deny entry that does not reach the proxy leaves it exempt (ADR-342).
        for list in [&["127.0.0.1"][..], &["127.0.0.0/8", "!127.0.0.2"][..]] {
            let trusted = listening_trusting(capped(), list);
            let mut first = open(trusted).await;
            let mut second = open(trusted).await;
            for sender in [&mut first, &mut second] {
                let answered = sender
                    .send_request(forwarded(Some("198.51.100.7")))
                    .await
                    .unwrap();
                assert_eq!(answered.status(), StatusCode::OK, "{list:?}");
            }
        }

        // An ordinary client: its second connection is closed before the handshake. A proxy
        // that a deny entry takes out of the list is one.
        for list in [&["10.0.0.0/8"][..], &["127.0.0.0/8", "!127.0.0.1"][..]] {
            let ordinary = listening_trusting(capped(), list);
            let _held = open(ordinary).await;
            let connector = tokio_rustls::TlsConnector::from(client_config(&[b"http/1.1"]));
            let socket = TcpStream::connect(ordinary).await.unwrap();
            assert!(
                connector.connect(server_name(), socket).await.is_err(),
                "the second connection of an ordinary client was served, {list:?}"
            );
        }
    }

    /// A revision removes a trusted proxy from `http_trust` while its connection is open. The
    /// connection was admitted with no client cap, so it serves that proxy alone: the next request
    /// on it gets no answer and the connection ends. A new connection from the same address is an
    /// ordinary client, which the cap counts, and it is answered.
    #[tokio::test]
    async fn a_proxy_removed_from_the_trust_list_loses_its_connection() {
        let (address, http, service) = listening_live(service(), &["127.0.0.1"]);
        let open = || async move {
            let (sender, connection) = hyper::client::conn::http1::handshake::<_, Empty<Bytes>>(
                TokioIo::new(tls(address, &[b"http/1.1"]).await),
            )
            .await
            .unwrap();
            let ended = tokio::spawn(connection);
            (sender, ended)
        };
        let (mut proxy, ended) = open().await;
        let answered = proxy
            .send_request(forwarded(Some("198.51.100.7")))
            .await
            .unwrap();
        assert_eq!(answered.status(), StatusCode::OK);

        revise(&service, &http, |settings| {
            settings.http_trust = tadoru_core::AccessList::default()
        });
        assert!(
            proxy.send_request(forwarded(None)).await.is_err(),
            "the removed proxy was answered on its uncounted connection"
        );
        tokio::time::timeout(Duration::from_secs(5), ended)
            .await
            .expect("the connection ended")
            .unwrap()
            .ok();

        let (mut client, _) = open().await;
        let answered = client.send_request(forwarded(None)).await.unwrap();
        assert_eq!(answered.status(), StatusCode::OK, "a new connection");
    }

    /// A short directory for a socket. macOS caps the path of a socket near 104 octets, and its
    /// own temporary directories are long.
    fn socket_dir() -> tempfile::TempDir {
        tempfile::Builder::new()
            .prefix("doh")
            .tempdir_in("/tmp")
            .unwrap()
    }

    /// A query through `doh.sock` with the client header is answered, and one without it gets
    /// 400: whoever connects is the proxy, and the proxy names the client. The socket has mode
    /// 0660.
    #[tokio::test]
    async fn a_query_through_the_socket_is_answered() {
        use std::os::unix::fs::PermissionsExt;
        let dir = socket_dir();
        let path = dir.path().join(SOCKET);
        let bound = bind_socket(&path).unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, SOCKET_MODE);
        let http = Arc::new(ArcSwap::from_pointee(
            Http::new(
                String::from("/dns-query"),
                "X-Forwarded-For",
                Default::default(),
            )
            .unwrap(),
        ));
        tokio::spawn(serve_socket_bound(bound, http, service(), 1232));

        let socket = tokio::net::UnixStream::connect(&path).await.unwrap();
        let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(socket))
            .await
            .unwrap();
        tokio::spawn(connection);
        let answered = sender
            .send_request(forwarded(Some("198.51.100.7")))
            .await
            .unwrap();
        assert_eq!(answered.status(), StatusCode::OK);
        let (_, kind, body) = read(answered).await;
        assert_eq!(kind.as_deref(), Some(MEDIA_TYPE));
        assert_eq!(body, over_tcp().await);
        let no_header = sender.send_request(forwarded(None)).await.unwrap();
        assert_eq!(no_header.status(), StatusCode::BAD_REQUEST);
    }

    /// A socket file an earlier process left, which nothing answers, is taken over. One that
    /// answers belongs to another server, and the bind fails as a held port fails.
    #[test]
    fn a_stale_socket_is_taken_over_and_a_live_one_is_refused() {
        let dir = socket_dir();
        let path = dir.path().join(SOCKET);
        drop(std::os::unix::net::UnixListener::bind(&path).unwrap());
        assert!(path.exists(), "the stale file is there");
        let taken = bind_socket(&path).expect("a stale file is taken over");
        let left: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        assert_eq!(left, [SOCKET], "the private directory of the bind is gone");

        let refused = bind_socket(&path).expect_err("the socket answers");
        assert_eq!(refused.kind(), io::ErrorKind::AddrInUse);
        assert!(
            refused.to_string().contains("already being served"),
            "{refused}"
        );
        drop(taken);
    }

    /// A directory that already stands at the first private name is left as it is, with what it
    /// holds, and the bind takes the next name.
    #[test]
    fn a_directory_at_the_private_name_is_left_alone() {
        let dir = socket_dir();
        let path = dir.path().join(SOCKET);
        let standing = dir
            .path()
            .join(format!("{SOCKET}.{}.0", std::process::id()));
        std::fs::create_dir(&standing).unwrap();
        std::fs::write(standing.join("kept"), b"somebody's").unwrap();
        let _bound = bind_socket(&path).expect("the bind takes the next private name");
        assert_eq!(std::fs::read(standing.join("kept")).unwrap(), b"somebody's");
    }

    /// Every response is counted under its status: an answer as 200, a refusal as its own status.
    #[test]
    fn a_response_is_counted_by_its_status() {
        let tally = crate::testing::Tally::default();
        metrics::with_local_recorder(&tally, || {
            counted(message(query()), Version::HTTP_11);
            counted(refused(Refusal::NotFound), Version::HTTP_2);
            counted(refused(Refusal::NotFound), Version::HTTP_2);
            count(StatusCode::FORBIDDEN, Version::HTTP_11);
        });
        let of = |status| tally.of(telemetry::HTTPS_RESPONSES, "status", status);
        assert_eq!(of("200"), 1);
        assert_eq!(of("404"), 2);
        assert_eq!(of("403"), 1);
        let version = |value| tally.of(telemetry::HTTPS_RESPONSES, "version", value);
        assert_eq!(version("1.1"), 2);
        assert_eq!(version("2"), 2);
    }

    /// The listeners count what they answer: a request served through `serve_http` and the fixed
    /// 403 of a proxy listener. On one thread, because a local recorder sees its own thread alone,
    /// so the listener and the client share a runtime of one thread inside it.
    #[test]
    fn the_listeners_count_what_they_answer() {
        let tally = crate::testing::Tally::default();
        metrics::with_local_recorder(&tally, || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            runtime.block_on(async {
                let (client, served, _) = serve_in_memory(service());
                let (mut sender, connection) =
                    hyper::client::conn::http1::handshake(TokioIo::new(client))
                        .await
                        .unwrap();
                tokio::spawn(connection);
                read(sender.send_request(get()).await.unwrap()).await;
                let put = Request::put("/dns-query")
                    .body(Empty::<Bytes>::new())
                    .unwrap();
                sender.send_request(put).await.unwrap();
                served.abort();

                let stranger = plain_listening(service(), &["10.0.0.0/8"]);
                let mut socket = TcpStream::connect(stranger).await.unwrap();
                let mut answer = Vec::new();
                tokio::io::AsyncReadExt::read_to_end(&mut socket, &mut answer)
                    .await
                    .unwrap();
            });
        });
        let of = |status| tally.of(telemetry::HTTPS_RESPONSES, "status", status);
        assert_eq!(of("200"), 1, "the answer");
        assert_eq!(of("405"), 1, "the refusal of a method");
        assert_eq!(of("403"), 1, "the stranger of a proxy listener");
    }

    /// A query over DoH on this listener counts under the transport `https`, and none under `h3`,
    /// which DoH on HTTP/3 takes since 11.05 task 21 (decision 678). The control of the test of
    /// HTTP/3 in `http3.rs`. Break: the context of a query here with `Transport::Http3`.
    #[test]
    fn a_query_over_doh_here_counts_under_https() {
        let tally = crate::testing::Tally::default();
        metrics::with_local_recorder(&tally, || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            runtime.block_on(async {
                let (client, served, _) = serve_in_memory(service());
                let (mut sender, connection) =
                    hyper::client::conn::http1::handshake(TokioIo::new(client))
                        .await
                        .unwrap();
                tokio::spawn(connection);
                read(sender.send_request(get()).await.unwrap()).await;
                served.abort();
            });
        });
        assert_eq!(
            tally.of(pipeline::telemetry::QUERIES, "transport", "https"),
            1
        );
        assert_eq!(tally.of(pipeline::telemetry::QUERIES, "transport", "h3"), 0);
    }

    /// A client that offers only `dot` fails the handshake, as RFC 7301 section 3.2 requires.
    #[tokio::test]
    async fn a_client_that_offers_only_dot_fails_the_handshake() {
        let address = listening();
        let connector = tokio_rustls::TlsConnector::from(client_config(&[b"dot"]));
        let socket = TcpStream::connect(address).await.unwrap();
        assert!(connector.connect(server_name(), socket).await.is_err());
    }

    /// An answer of three records lasts as long as the shortest, a denial as the SOA rule allows,
    /// and a SERVFAIL not at all. Every 200 is `private`.
    #[test]
    fn the_lifetime_follows_the_records() {
        use dns_proto::{Class, Name, Opcode, Question, RData, Rcode, Record, Soa, Ttl};
        let name = |text: &str| Name::from_text(text).unwrap();
        let ask = Message::query(
            0,
            Opcode::QUERY,
            Question {
                name: name("www.example.test"),
                qtype: RecordType::A,
                qclass: Class::IN,
            },
        );
        let a = |seconds: u32| {
            Record::new(
                name("www.example.test"),
                Class::IN,
                Ttl::new(seconds).unwrap(),
                RData::A(std::net::Ipv4Addr::new(192, 0, 2, 1)),
            )
        };
        let written = |message: &Message<'_>| {
            let mut out = Vec::new();
            message.write(&mut out).unwrap();
            out
        };
        let header = |octets: Vec<u8>| {
            let response = message(octets);
            assert_eq!(response.status(), StatusCode::OK);
            response
                .headers()
                .get(CACHE_CONTROL)
                .unwrap()
                .to_str()
                .unwrap()
                .to_owned()
        };

        let mut three = Message::response_to(&ask, 1232);
        three.answers = vec![a(300), a(45), a(3600)];
        assert_eq!(header(written(&three)), "private, max-age=45");

        let mut denied = Message::response_to(&ask, 1232);
        denied.set_rcode(Rcode::NXDOMAIN);
        denied.authorities = vec![Record::new(
            name("example.test"),
            Class::IN,
            Ttl::new(3600).unwrap(),
            RData::Soa(Soa {
                mname: name("ns.example.test"),
                rname: name("admin.example.test"),
                serial: 1,
                refresh: 3600,
                retry: 600,
                expire: 604_800,
                minimum: 120,
            }),
        )];
        assert_eq!(header(written(&denied)), "private, max-age=120");

        let mut failed = Message::response_to(&ask, 1232);
        failed.set_rcode(Rcode::SERVFAIL);
        assert_eq!(header(written(&failed)), "private, max-age=0");
    }

    /// A refusal carries its status, and a method the listener does not serve carries `Allow`.
    #[tokio::test]
    async fn a_refusal_carries_its_status() {
        let address = listening();
        let (mut sender, connection) =
            hyper::client::conn::http1::handshake(TokioIo::new(tls(address, &[b"http/1.1"]).await))
                .await
                .unwrap();
        tokio::spawn(connection);
        let put = Request::put("/dns-query")
            .body(Empty::<Bytes>::new())
            .unwrap();
        let response = sender.send_request(put).await.unwrap();
        assert_eq!(response.status(), StatusCode::METHOD_NOT_ALLOWED);
        assert_eq!(response.headers().get(ALLOW).unwrap(), "GET, POST");
        let elsewhere = Request::get("/other").body(Empty::<Bytes>::new()).unwrap();
        assert_eq!(
            sender.send_request(elsewhere).await.unwrap().status(),
            StatusCode::NOT_FOUND
        );
    }

    /// The Alt-Svc header of one GET over HTTP/1.1 or HTTP/2, from a listener whose request reached
    /// `arrived_on`, with `http3` as the addresses of `http3_listen`.
    async fn alt_svc_of(
        http2: bool,
        arrived_on: &str,
        proxy_only: bool,
        http3: &[&str],
    ) -> Option<HeaderValue> {
        let service = service();
        let peer = Peer {
            client: crate::testing::peer("127.0.0.1:53535"),
            arrived_on: arrived_on.parse().unwrap(),
            proxy_only,
            on_socket: false,
            relay: None,
            exempt: false,
            plain: None,
        };
        let slots = Arc::new(tokio::sync::Semaphore::new(1));
        let admission = Admission::new(
            service.admit_connection(peer.client.ip()).unwrap(),
            Arc::clone(&slots).try_acquire_owned().unwrap(),
            "https",
        );
        let trust = match proxy_only {
            true => crate::testing::access_list(&["127.0.0.1"]),
            false => tadoru_core::AccessList::default(),
        };
        let service = trusting(service, &trust);
        let http = Arc::new(ArcSwap::from_pointee(
            Http::new(String::from("/dns-query"), "X-Forwarded-For", trust)
                .unwrap()
                .with_http3(http3.iter().map(|text| text.parse().unwrap()).collect()),
        ));
        let (client, server) = tokio::io::duplex(64 * 1024);
        tokio::spawn(serve_http(server, admission, peer, http, service, 1232));
        let mut request = get();
        if proxy_only {
            request
                .headers_mut()
                .insert("x-forwarded-for", HeaderValue::from_static("192.0.2.9"));
        }
        let answered = if http2 {
            let (mut sender, connection) =
                hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(client))
                    .await
                    .unwrap();
            tokio::spawn(connection);
            sender.send_request(request).await.unwrap()
        } else {
            let (mut sender, connection) =
                hyper::client::conn::http1::handshake(TokioIo::new(client))
                    .await
                    .unwrap();
            tokio::spawn(connection);
            sender.send_request(request).await.unwrap()
        };
        assert_eq!(answered.status(), StatusCode::OK);
        answered.headers().get(ALT_SVC).cloned()
    }

    /// A response of `https_listen` names the HTTP/3 listener on the IP address the request
    /// reached, on HTTP/1.1 and HTTP/2. It names none on another IP, and a plain listener, which
    /// serves a proxy, names none at all.
    #[tokio::test]
    async fn an_https_response_names_the_http3_listener_of_its_address() {
        for http2 in [false, true] {
            assert_eq!(
                alt_svc_of(http2, "192.0.2.53:443", false, &["192.0.2.53:8443"]).await,
                Some(HeaderValue::from_static("h3=\":8443\"; ma=86400")),
                "http2 {http2}"
            );
            assert_eq!(
                alt_svc_of(http2, "192.0.2.53:443", false, &["192.0.2.54:443"]).await,
                None,
                "another IP, http2 {http2}"
            );
            assert_eq!(
                alt_svc_of(http2, "192.0.2.53:443", false, &[]).await,
                None,
                "no HTTP/3, http2 {http2}"
            );
            assert_eq!(
                alt_svc_of(http2, "192.0.2.53:8053", true, &["192.0.2.53:443"]).await,
                None,
                "a plain listener, http2 {http2}"
            );
        }
    }

    /// A resumption through the DoH listener, which runs the callback and the step after the
    /// handshake, leaves one entry in the store, in the resumed part, and its ticket keeps the
    /// chain of the full handshake (ADR-305).
    #[tokio::test]
    async fn a_resumption_through_the_listener_keeps_the_chain_of_the_full_handshake() {
        let certificate: Live = Arc::new(arc_swap::ArcSwapOption::from_pointee(
            server_config(certified()).unwrap(),
        ));
        let sessions = Arc::clone(certificate.load_full().unwrap().sessions());
        let bound = bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let address = bound.address();
        let http = Arc::new(ArcSwap::from_pointee(
            Http::new(
                String::from("/dns-query"),
                "X-Forwarded-For",
                Default::default(),
            )
            .unwrap(),
        ));
        tokio::spawn(serve_bound(
            bound,
            certificate,
            crate::tls::Challenges::default(),
            http,
            service(),
            1232,
        ));
        let connector = tokio_rustls::TlsConnector::from(client_config(&[b"http/1.1"]));
        let mut kinds = Vec::new();
        let mut first = Vec::new();
        for _ in 0..2 {
            let socket = TcpStream::connect(address).await.unwrap();
            let stream = connector.connect(server_name(), socket).await.unwrap();
            kinds.push(stream.get_ref().1.handshake_kind());
            let (mut sender, connection) =
                hyper::client::conn::http1::handshake(TokioIo::new(stream))
                    .await
                    .unwrap();
            tokio::spawn(connection);
            let answered = sender.send_request(get()).await.unwrap();
            assert_eq!(answered.status(), StatusCode::OK);
            answered.into_body().collect().await.unwrap();
            if first.is_empty() {
                first = sessions.chains();
            }
        }
        assert_eq!(
            kinds,
            [
                Some(rustls::HandshakeKind::Full),
                Some(rustls::HandshakeKind::Resumed)
            ]
        );
        assert_eq!(first.len(), 1);
        assert_eq!(
            sessions.chains(),
            first,
            "the ticket of the resumption left its chain"
        );
        assert_eq!(
            sessions.resumed(),
            [true],
            "the ticket of the resumption is not resumed"
        );
    }

    /// A load balancer on loopback in front of the DoH listener, with a PROXY header in front of
    /// each connection (`08-encrypted-transports/07-proxy-protocol.md`).
    mod behind_a_load_balancer {
        use super::*;
        use crate::proxy::{Carrier, Header};
        use crate::testing::{proxy_v1, proxy_v2};

        /// `service` with `127.0.0.1` in `proxy_protocol_from`.
        fn listed(service: DnsService) -> DnsService {
            let running = service.settings();
            service.reload(
                1,
                pipeline::Settings {
                    proxy_protocol_from: vec![dns_proto::IpNet::parse("127.0.0.1").unwrap()],
                    ..running
                },
            );
            service
        }

        fn naming(client: &str) -> Vec<u8> {
            proxy_v2(
                Header::Proxied {
                    source: SocketAddr::new(client.parse().unwrap(), 40000),
                    destination: "203.0.113.1:443".parse().unwrap(),
                },
                Carrier::Stream,
                b"",
            )
        }

        type Sender = hyper::client::conn::http1::SendRequest<Empty<Bytes>>;

        /// Connect through the load balancer: send `header`, run the TLS handshake, and send a GET
        /// that names `xff` in `X-Forwarded-For`. The status, and the sender that holds the
        /// connection open, or `None` where the server closed the connection.
        async fn ask(
            address: SocketAddr,
            header: &[u8],
            xff: Option<&str>,
        ) -> Option<(StatusCode, Sender)> {
            use tokio::io::AsyncWriteExt;
            let mut socket = TcpStream::connect(address).await.unwrap();
            socket.write_all(header).await.ok()?;
            let connector = tokio_rustls::TlsConnector::from(client_config(&[b"http/1.1"]));
            let stream = connector.connect(server_name(), socket).await.ok()?;
            let (mut sender, connection) =
                hyper::client::conn::http1::handshake(TokioIo::new(stream))
                    .await
                    .ok()?;
            tokio::spawn(connection);
            let mut request = get();
            if let Some(xff) = xff {
                request
                    .headers_mut()
                    .insert("x-forwarded-for", HeaderValue::from_str(xff).unwrap());
            }
            let answered = sender.send_request(request).await.ok()?;
            let status = answered.status();
            answered.into_body().collect().await.ok()?;
            Some((status, sender))
        }

        /// The clients of the rows the query log holds once `want` arrived.
        fn clients(store: &state::TelemetryStore, want: usize) -> Vec<Option<std::net::IpAddr>> {
            for _ in 0..40 {
                let rows = store
                    .reader()
                    .unwrap()
                    .between(0, i64::MAX, None, 100)
                    .unwrap()
                    .rows;
                if rows.len() >= want {
                    return rows.into_iter().map(|row| row.client).collect();
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            panic!("the query log never held {want} rows");
        }

        /// A load balancer in both `proxy_protocol_from` and `http_trust` relays a client that
        /// sends a forged `X-Forwarded-For`, and the query is judged as the client the PROXY header
        /// named. A reverse proxy in `http_trust` behind it has its HTTP header read. One IPv4
        /// client named as `198.51.100.7` or as `::ffff:198.51.100.7`, through either header, is
        /// one client.
        #[tokio::test]
        async fn the_http_sender_is_the_source_the_header_named() {
            let dir = tempfile::tempdir().unwrap();
            let telemetry =
                state::TelemetryStore::open(dir.path(), state::telemetry::Retention::default())
                    .unwrap();
            telemetry
                .store
                .reload(state::telemetry::Retention::default(), true, true);
            let service = listed(service().with_query_log(telemetry.log.clone()));
            let address = listening_trusting(service, &["127.0.0.1", "198.51.100.50"]);
            let mapped = proxy_v1(Header::Proxied {
                source: "[::ffff:198.51.100.7]:40000".parse().unwrap(),
                destination: "[2001:db8::1]:443".parse().unwrap(),
            });
            let cases = [
                (naming("198.51.100.7"), Some("192.0.2.66")),
                (mapped, Some("192.0.2.66")),
                (naming("198.51.100.50"), Some("198.51.100.7")),
                (naming("198.51.100.50"), Some("::ffff:198.51.100.7")),
            ];
            for (header, xff) in &cases {
                let (status, _) = ask(address, header, *xff).await.expect("the server closed");
                assert_eq!(status, StatusCode::OK, "{xff:?}");
            }
            let clients = clients(&telemetry.store, cases.len());
            assert!(
                clients
                    .iter()
                    .all(|client| *client == Some("198.51.100.7".parse().unwrap())),
                "a row named another client: {clients:?}"
            );
        }

        /// The session of a DoH connection behind a load balancer counts against the source its
        /// PROXY header names, not against the load balancer (ADR-305).
        #[tokio::test]
        async fn a_relayed_connection_stores_its_session_under_the_named_source() {
            let certificate: Live = Arc::new(arc_swap::ArcSwapOption::from_pointee(
                server_config(certified()).unwrap(),
            ));
            let sessions = Arc::clone(certificate.load_full().unwrap().sessions());
            let (address, _, _) = listening_serving(listed(service()), &[], certificate);
            let (status, _) = ask(address, &naming("198.51.100.7"), None)
                .await
                .expect("the server closed");
            assert_eq!(status, StatusCode::OK);
            assert_eq!(sessions.held_by("198.51.100.7".parse().unwrap()), 1);
            assert_eq!(sessions.held_by("127.0.0.1".parse().unwrap()), 0);
        }

        /// The PROXY header names a reverse proxy in `http_trust`, so `relay` admits the connection
        /// with no client cap. A revision removes the proxy from `http_trust`, and its next request,
        /// with no client header, gets no answer: the connection serves the trusted proxy alone.
        #[tokio::test]
        async fn a_relayed_proxy_removed_from_the_trust_list_loses_its_connection() {
            let (address, http, service) = listening_live(listed(service()), &["198.51.100.50"]);
            let (status, mut sender) = ask(address, &naming("198.51.100.50"), Some("192.0.2.66"))
                .await
                .expect("the server closed");
            assert_eq!(status, StatusCode::OK);
            revise(&service, &http, |settings| {
                settings.http_trust = tadoru_core::AccessList::default()
            });
            assert!(
                sender.send_request(get()).await.is_err(),
                "the removed proxy was answered on its uncounted connection"
            );
        }

        /// Thirty connections through a reverse proxy in `http_trust` behind the load balancer are
        /// all admitted, because the proxy carries many clients. A named source outside
        /// `http_trust` is a client, and it is refused at its 21st connection.
        #[tokio::test]
        async fn a_trusted_proxy_is_uncounted_and_a_client_is_capped() {
            let address = listening_trusting(listed(service()), &["127.0.0.1", "198.51.100.50"]);
            let mut held = Vec::new();
            for connection in 1..=30 {
                let asked = ask(address, &naming("198.51.100.50"), Some("192.0.2.66")).await;
                assert!(
                    asked.is_some(),
                    "connection {connection} of the proxy was refused"
                );
                held.push(asked);
            }
            for connection in 1..=20 {
                let asked = ask(address, &naming("198.51.100.7"), None).await;
                assert!(
                    asked.is_some(),
                    "connection {connection} of the client was refused"
                );
                held.push(asked);
            }
            assert!(
                ask(address, &naming("198.51.100.7"), None).await.is_none(),
                "the client's 21st connection was admitted"
            );
        }

        /// A paused POST from a source that a PROXY header named and `http_trust` does not hold,
        /// then a revision adds the source to `http_trust`. The transport answered it as the
        /// source's own, so the request gets a reset, without a client header and with one.
        #[tokio::test]
        async fn a_named_source_trusted_mid_request_gets_a_reset() {
            for extra in [&[][..], &[("x-forwarded-for", "192.0.2.9")][..]] {
                let service = listed(service());
                let (client, http, _, _) = serve_relayed(
                    service.clone(),
                    &["127.0.0.1"],
                    Relay {
                        sender: "198.51.100.7".parse().unwrap(),
                        named: Some("198.51.100.7".parse().unwrap()),
                    },
                );
                let reset = reset_after((client, http), &service, extra, |settings| {
                    settings.http_trust = crate::testing::access_list(&["198.51.100.7"]);
                })
                .await;
                assert!(reset, "the request was answered, header {extra:?}");
            }
        }
    }

    /// The help page of DoH on each door (`11-console-parity/07-web-service.md`, task 4).
    mod help_page {
        use super::*;
        use help::{Door, Pages, Site};

        /// The `Accept` of the three browsers.
        const BROWSER: &str = "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8";

        /// The policy of every page, written out from the design.
        const POLICY: &str = "default-src 'none'; \
            style-src 'sha256-gNfnczNl8Rgsy/Z7/EXX8dU5tdgLpYI5EYPRo3cSGHE='; \
            frame-ancestors 'none'; base-uri 'none'; form-action 'none'";

        fn pages(name: Option<&str>, ports: &[u16]) -> Pages {
            let site = Site {
                name,
                path: "/dns-query",
                tls_ports: &[853],
                quic_ports: &[],
            };
            Pages::new(&site, ports.iter().copied())
        }

        /// Put `pages` and the HTTP/3 address `127.0.0.1:8443` into the settings of `http`, as a
        /// revision with `http_help_page` on does.
        fn with_pages(http: &LiveHttp, pages: &Pages) {
            let settings = (*http.load_full())
                .clone()
                .with_http3(vec!["127.0.0.1:8443".parse().unwrap()])
                .with_help(pages.clone());
            http.store(Arc::new(settings));
        }

        fn browsing(target: &str, extra: &[(&str, &str)]) -> Request<Empty<Bytes>> {
            let mut request = Request::get(target).header("accept", BROWSER);
            for (name, value) in extra {
                request = request.header(*name, *value);
            }
            request.body(Empty::new()).unwrap()
        }

        /// Send `requests` in order on one in-memory connection, over HTTP/2 or HTTP/1.1.
        async fn send(
            client: tokio::io::DuplexStream,
            http2: bool,
            requests: Vec<Request<Empty<Bytes>>>,
        ) -> Vec<Response<Incoming>> {
            let mut out = Vec::new();
            if http2 {
                let (mut sender, connection) = hyper::client::conn::http2::handshake(
                    TokioExecutor::new(),
                    TokioIo::new(client),
                )
                .await
                .unwrap();
                tokio::spawn(connection);
                for request in requests {
                    out.push(sender.send_request(request).await.unwrap());
                }
            } else {
                let (mut sender, connection) =
                    hyper::client::conn::http1::handshake(TokioIo::new(client))
                        .await
                        .unwrap();
                tokio::spawn(connection);
                for request in requests {
                    out.push(sender.send_request(request).await.unwrap());
                }
            }
            out
        }

        async fn body(response: Response<Incoming>) -> Vec<u8> {
            response
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .to_vec()
        }

        /// A browser on a TLS door gets 200 and the page of its port, with the four headers of the
        /// design and the `Alt-Svc` of its address, over HTTP/1.1 and HTTP/2. A resolver on the
        /// same connection still gets its answer. Break: the page read before the check of the
        /// path, or a header dropped.
        #[tokio::test]
        async fn a_browser_gets_the_page_with_its_headers() {
            let pages = pages(Some("dns.example.net"), &[443, 8443]);
            for http2 in [false, true] {
                let (client, http, _, _) = serve_with(service(), &[], false, None);
                with_pages(&http, &pages);
                let mut answers = send(
                    client,
                    http2,
                    vec![browsing("https://example.test/dns-query", &[]), get()],
                )
                .await
                .into_iter();
                let page = answers.next().unwrap();
                assert_eq!(page.status(), StatusCode::OK, "http2 {http2}");
                let headers = page.headers();
                assert_eq!(headers["content-type"], "text/html; charset=utf-8");
                assert_eq!(headers["content-security-policy"], POLICY);
                assert_eq!(headers["x-content-type-options"], "nosniff");
                assert_eq!(headers["cache-control"], "no-store");
                assert_eq!(headers[ALT_SVC], "h3=\":8443\"; ma=86400");
                assert_eq!(
                    body(page).await,
                    pages.of(Door::Direct(443)).unwrap().body(),
                    "http2 {http2}"
                );
                let (status, kind, _) = read(answers.next().unwrap()).await;
                assert_eq!(status, StatusCode::OK);
                assert_eq!(kind.as_deref(), Some(MEDIA_TYPE), "the resolver got DNS");
            }
        }

        /// Two TLS listeners on two ports, and a plain listener of a proxy, which share the
        /// settings of one revision. Each TLS page names its own port, and the plain one names
        /// none. A stranger on the plain listener still gets its 403 at the accept. Break: the
        /// page chosen by the first port of the revision.
        #[tokio::test]
        async fn each_listener_shows_its_own_port() {
            let first = bind("127.0.0.1:0".parse().unwrap()).unwrap();
            let second = bind("127.0.0.1:0".parse().unwrap()).unwrap();
            let plain_bound = bind("127.0.0.1:0".parse().unwrap()).unwrap();
            let addresses = [first.address(), second.address()];
            let plain_address = plain_bound.address();
            // The proxy comes from 127.0.0.2, so the TLS clients of 127.0.0.1 are no proxy.
            let trust = crate::testing::access_list(&["127.0.0.2"]);
            let service = trusting(service(), &trust);
            let pages = pages(
                Some("dns.example.net"),
                &addresses.map(|address| address.port()),
            );
            let http = Arc::new(ArcSwap::from_pointee(
                Http::new(String::from("/dns-query"), "X-Forwarded-For", trust)
                    .unwrap()
                    .with_help(pages.clone()),
            ));
            for bound in [first, second] {
                let certificate: Live = Arc::new(arc_swap::ArcSwapOption::from_pointee(
                    server_config(certified()).unwrap(),
                ));
                tokio::spawn(serve_bound(
                    bound,
                    certificate,
                    crate::tls::Challenges::default(),
                    Arc::clone(&http),
                    service.clone(),
                    1232,
                ));
            }
            tokio::spawn(serve_plain_bound(
                plain_bound,
                plain_address,
                Arc::clone(&http),
                service.clone(),
                1232,
            ));

            for address in addresses {
                let stream = tls(address, &[b"h2"]).await;
                let (mut sender, connection) = hyper::client::conn::http2::handshake(
                    TokioExecutor::new(),
                    TokioIo::new(stream),
                )
                .await
                .unwrap();
                tokio::spawn(connection);
                let page = sender
                    .send_request(browsing("https://example.test/dns-query", &[]))
                    .await
                    .unwrap();
                assert_eq!(page.status(), StatusCode::OK);
                let text = String::from_utf8(body(page).await).unwrap();
                let url = format!("https://dns.example.net:{}/dns-query", address.port());
                assert!(text.contains(&url), "{url} in {text}");
            }

            let socket = tokio::net::TcpSocket::new_v4().unwrap();
            socket.bind("127.0.0.2:0".parse().unwrap()).unwrap();
            let proxy = socket.connect(plain_address).await.unwrap();
            let (mut sender, connection) =
                hyper::client::conn::http1::handshake(TokioIo::new(proxy))
                    .await
                    .unwrap();
            tokio::spawn(connection);
            let page = sender
                .send_request(browsing(
                    "/dns-query",
                    &[("host", "dns"), ("x-forwarded-for", "198.51.100.7")],
                ))
                .await
                .unwrap();
            assert_eq!(page.status(), StatusCode::OK);
            assert!(page.headers().get(ALT_SVC).is_none());
            assert_eq!(body(page).await, pages.of(Door::Proxy).unwrap().body());

            let mut stranger = plain(plain_address).await;
            let refused = stranger
                .send_request(browsing("/dns-query", &[("host", "dns")]))
                .await
                .unwrap();
            assert_eq!(refused.status(), StatusCode::FORBIDDEN);
        }

        /// A request that came through something in front of this server gets the page of a
        /// proxy door, with no port and no `Alt-Svc`: a connection that a PROXY header opened,
        /// and a trusted proxy on `https_listen`. A DNS answer on the same connection keeps its
        /// `Alt-Svc`. Break: the door read from `proxy_only` alone.
        #[tokio::test]
        async fn a_proxied_request_gets_the_page_of_a_proxy_door() {
            let pages = pages(Some("dns.example.net"), &[443]);
            let relayed = || {
                let service = service();
                let running = service.settings();
                service.reload(
                    1,
                    pipeline::Settings {
                        proxy_protocol_from: vec![dns_proto::IpNet::parse("127.0.0.1").unwrap()],
                        ..running
                    },
                );
                let relay = Relay {
                    sender: "192.0.2.9".parse().unwrap(),
                    named: Some("192.0.2.9".parse().unwrap()),
                };
                let (client, http, _, _) = serve_relayed(service, &[], relay);
                (client, http, &[][..])
            };
            let proxied = || {
                let (client, http, _, _) = serve_with(service(), &["127.0.0.1"], false, None);
                (client, http, &[("x-forwarded-for", "192.0.2.9")][..])
            };
            for (case, (client, http, extra)) in [("relayed", relayed()), ("proxied", proxied())] {
                with_pages(&http, &pages);
                let mut answers = send(
                    client,
                    true,
                    vec![browsing("https://example.test/dns-query", extra), {
                        let mut request = get();
                        for (name, value) in extra {
                            request
                                .headers_mut()
                                .insert(*name, HeaderValue::from_static(value));
                        }
                        request
                    }],
                )
                .await
                .into_iter();
                let page = answers.next().unwrap();
                assert_eq!(page.status(), StatusCode::OK, "{case}");
                assert!(page.headers().get(ALT_SVC).is_none(), "{case}");
                assert_eq!(
                    body(page).await,
                    pages.of(Door::Proxy).unwrap().body(),
                    "{case}"
                );
                let answer = answers.next().unwrap();
                assert_eq!(answer.status(), StatusCode::OK, "{case}");
                assert_eq!(
                    answer.headers()[ALT_SVC],
                    "h3=\":8443\"; ma=86400",
                    "{case}"
                );
            }
        }

        /// With no `tls_server_name`, the page names no host, whatever the `Host` or the
        /// `:authority` of the request says. Break: a page built from the request.
        #[tokio::test]
        async fn the_page_names_no_host_from_the_request() {
            let pages = pages(None, &[443]);
            for http2 in [false, true] {
                let (client, http, _, _) = serve_with(service(), &[], false, None);
                with_pages(&http, &pages);
                let request = match http2 {
                    true => browsing("https://evil.example/dns-query", &[]),
                    false => browsing("/dns-query", &[("host", "evil.example")]),
                };
                let page = send(client, http2, vec![request]).await.remove(0);
                assert_eq!(page.status(), StatusCode::OK);
                let text = body(page).await;
                assert_eq!(text, pages.of(Door::Direct(443)).unwrap().body());
                assert!(!String::from_utf8(text).unwrap().contains("evil"));
            }
        }

        /// With the page off, a browser gets the 400 of today. With it on, a client that names no
        /// type gets the same 400. Break: a page served with no pages in the settings.
        #[tokio::test]
        async fn with_the_page_off_a_browser_gets_the_answer_of_today() {
            for http2 in [false, true] {
                let (client, _, _, _) = serve_with(service(), &[], false, None);
                let answer = send(
                    client,
                    http2,
                    vec![browsing("https://example.test/dns-query", &[])],
                )
                .await
                .remove(0);
                assert_eq!(answer.status(), StatusCode::BAD_REQUEST, "http2 {http2}");
                let (client, http, _, _) = serve_with(service(), &[], false, None);
                with_pages(&http, &pages(Some("dns.example.net"), &[443]));
                let any = Request::get("https://example.test/dns-query")
                    .header("accept", "*/*")
                    .body(Empty::new())
                    .unwrap();
                let answer = send(client, http2, vec![any]).await.remove(0);
                assert_eq!(
                    answer.status(),
                    StatusCode::BAD_REQUEST,
                    "*/*, http2 {http2}"
                );
            }
        }

        /// A page GET on `stream`, with `extra` fields, which ends the stream.
        fn raw_page(stream: u32, extra: &[(&str, &str)]) -> Vec<u8> {
            let mut fields = vec![("accept", "text/html")];
            fields.extend_from_slice(extra);
            raw_headers(stream, "GET", "/dns-query", &fields, true)
        }

        /// A revision that withdraws the trust of a connection while it stays open: the next page
        /// gets a reset with no answer, as a query does. The listener settings keep the old trust,
        /// as for a request that read them before the revision, so the running policy alone
        /// refuses it. A PROXY connection whose load balancer leaves `proxy_protocol_from`, and a
        /// trusted proxy that leaves `http_trust`. Break: a page that skips `admit_request`.
        #[tokio::test]
        async fn a_page_on_a_revoked_claim_gets_a_reset() {
            let pages = pages(Some("dns.example.net"), &[443]);
            let balanced = || {
                let service = service();
                let running = service.settings();
                service.reload(
                    1,
                    pipeline::Settings {
                        proxy_protocol_from: vec![dns_proto::IpNet::parse("127.0.0.1").unwrap()],
                        ..running
                    },
                );
                let relay = Relay {
                    sender: "192.0.2.9".parse().unwrap(),
                    named: Some("192.0.2.9".parse().unwrap()),
                };
                let (client, http, _, _) = serve_relayed(service.clone(), &[], relay);
                (client, http, service, &[][..])
            };
            let proxied = || {
                let service = service();
                let (client, http, _, _) = serve_with(service.clone(), &["127.0.0.1"], false, None);
                (
                    client,
                    http,
                    service,
                    &[("x-forwarded-for", "192.0.2.9")][..],
                )
            };
            for (case, (client, http, service, extra)) in
                [("balanced", balanced()), ("proxied", proxied())]
            {
                with_pages(&http, &pages);
                let mut peer = RawPeer::open(client).await;
                peer.send(&raw_page(1, extra)).await;
                assert_eq!(outcome(&mut peer, 1).await, Got::Answered, "{case} before");
                let running = service.settings();
                service.reload(
                    2,
                    pipeline::Settings {
                        proxy_protocol_from: Vec::new(),
                        http_trust: tadoru_core::AccessList::default(),
                        ..running
                    },
                );
                peer.send(&raw_page(3, extra)).await;
                assert_eq!(outcome(&mut peer, 3).await, Got::Refused, "{case} after");
            }
        }

        /// A page asked after the gate of its connection closed, 9 seconds into an idle shutdown
        /// that the peer never acknowledges, gets a reset rather than the page. Break: the page
        /// answered before the check of the gate.
        #[tokio::test(start_paused = true)]
        async fn a_page_after_the_gate_closed_gets_a_reset() {
            let (client, http, _, served) = serve_with(service(), &[], false, None);
            with_pages(&http, &pages(Some("dns.example.net"), &[443]));
            let mut peer = RawPeer::open(client).await;
            peer.send(&raw_page(1, &[])).await;
            peer.until(0, 1, 1).await;
            peer.until(7, 0, 0).await;
            tokio::time::sleep(Duration::from_secs(9)).await;
            peer.send(&raw_page(3, &[])).await;
            let (frames, _) = tokio::time::timeout(IDLE_TIMEOUT, peer.rest())
                .await
                .expect("the server never closed");
            assert!(frames.contains(&(3, 3)), "stream 3 was reset: {frames:?}");
            assert_eq!(peer.1, Some(REFUSED_STREAM));
            assert!(
                !frames.contains(&(0, 3)) && !frames.contains(&(1, 3)),
                "stream 3 got an answer: {frames:?}"
            );
            served.await.unwrap();
        }
    }
}
