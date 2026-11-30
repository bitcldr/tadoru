//! The feed of releases, and the request of its pages.
//!
//! Each page reads the [`Way`] of now, selects its route of `updates` on the name of the feed, and
//! connects through `outbound`: through a proxy with the name, and the proxy resolves it, or direct
//! to each address of a lookup of this machine, in its order. Then TLS, whose certificate must
//! name the feed, and one request of HTTP/1.1. The connection of hyper runs in the same future as
//! the request, and nothing is spawned, so a dropped check drops its socket, its tunnel, its TLS
//! and its body at once.
//!
//! Each step that sends something starts under the [`Gate`] of the task: the lookup, the open of
//! each socket, each write of a tunnel request to a proxy, the TLS handshake, and the hand-off of
//! the request to hyper. So once the check is turned off, none of them starts.
//! Each poll of a tunnel write runs under the gate, so no new write of it reaches the socket
//! once the check is off.

use std::future::Future;
use std::net::SocketAddr;
use std::pin::{Pin, pin};
use std::sync::Arc;
use std::task::Poll;
use std::time::{Duration, SystemTime};

use api::info::{Epoch, Stale, UpdateSlot};
use http_body_util::Empty;
use hyper::body::Bytes;
use hyper::header::{ACCEPT, HOST as HOST_HEADER, USER_AGENT};
use outbound::{IoFact, Refusal};
use tadoru_core::{Destination, PeerName, Release, RequestKind, Route, Target, Version};
use tokio::time::{Instant, timeout_at};
use tokio_rustls::TlsConnector;
use tokio_rustls::rustls::{self, RootCertStore, pki_types::ServerName};

use super::answer::{self, Failure, Reason};
use super::body::{self, PER_PAGE, Page};
use super::way::Way;

/// The owner of the public repository of the project.
pub(crate) const OWNER: &str = "bitcldr";
/// The name of the public repository of the project.
pub(crate) const REPOSITORY: &str = "tadoru";
/// The host of the REST API of GitHub.
pub(crate) const HOST: &str = "api.github.com";

/// The most pages of one check, so it reads the 150 most recent releases.
const PAGES: u32 = 5;
/// The time of one page, from its connection to its parse.
const PAGE_TIME: Duration = Duration::from_secs(30);
/// The time of a whole check.
const CHECK_TIME: Duration = Duration::from_secs(120);
/// The most time of the connection to one address of a direct page, so an address that never
/// answers, such as one of a broken path of IPv6, leaves time for the next.
const ADDRESS_TIME: Duration = Duration::from_secs(10);
/// The most bytes of the head of an answer, its status line included.
const HEAD_MAX: usize = 64 * 1024;

/// The link of the release of `version`: built from the constant and the version, never read
/// from the feed. The version passed the grammar, so its text holds no `/` and nothing to escape.
pub(crate) fn link(version: &Version) -> String {
    format!("https://github.com/{OWNER}/{REPOSITORY}/releases/tag/v{version}")
}

/// Where the lookups and the sockets of a check come from: this machine, or the fixture of a test.
#[derive(Clone)]
pub enum Net {
    /// The resolver and the sockets of this machine.
    System,
    /// A table of names and sockets that a test counts.
    #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
    Fixture(Arc<super::hooks::Lookups>),
}

impl Net {
    /// The addresses of `host` at `port`, in the order of the resolver. The lookup of the system
    /// runs on the blocking pool, which no cancel stops: a cut lookup runs on to its end there,
    /// and nothing reads it.
    async fn lookup(&self, host: &str, port: u16) -> std::io::Result<Vec<SocketAddr>> {
        match self {
            Self::System => Ok(tokio::net::lookup_host((host, port)).await?.collect()),
            #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
            Self::Fixture(fixture) => fixture.lookup(host, port).await,
        }
    }

    /// A socket to `address`: a direct one, or the one to the proxy.
    async fn open(&self, address: SocketAddr) -> std::io::Result<tokio::net::TcpStream> {
        match self {
            Self::System => tokio::net::TcpStream::connect(address).await,
            #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
            Self::Fixture(fixture) => fixture.open(address).await,
        }
    }
}

/// What lets each step of a check start that sends something: the epoch of the task that runs the
/// check, under the lock of its slot.
///
/// A step starts under the lock, and only while the epoch is the epoch of now. So once
/// `UpdateSlot::stop` returns, no new lookup, connection, handshake or request of the check
/// starts. A request whose bytes hyper is already writing can finish, and the epoch refuses its
/// result. Through a proxy, `outbound` polls each write of the tunnel request
/// under the gate too, so no new byte of it reaches the socket after the stop. Bytes that the
/// system already took can still reach the proxy.
#[derive(Clone, Copy)]
pub(crate) enum Gate<'a> {
    /// Every step starts: a check that no task runs, in a test of the feed.
    #[cfg(test)]
    Open,
    /// The steps start while `epoch` is the epoch of `slot`.
    Task { slot: &'a UpdateSlot, epoch: Epoch },
}

impl Gate<'_> {
    /// `step` under the gate, with the rule of `UpdateSlot::holding`: only calls that do not
    /// block, and no lock of this server.
    fn holding<R>(&self, step: impl FnOnce() -> R) -> Result<R, Failure> {
        match self {
            #[cfg(test)]
            Self::Open => Ok(step()),
            Self::Task { slot, epoch } => slot.holding(*epoch, step).map_err(|Stale| stopped()),
        }
    }

    /// The gate as the hook of `outbound::connect_gated`: it runs one poll of a step of the
    /// connection under the gate, or does not run it. `outbound` polls the open of a socket inside
    /// it on its first poll, and each write to a proxy on each poll.
    fn hook(self) -> impl Fn(&mut dyn FnMut()) + Sync {
        move |step: &mut dyn FnMut()| {
            let _ = self.holding(step);
        }
    }

    /// `step`, whose first poll runs under the gate, and the later polls with no lock. The first
    /// poll of a lookup puts it on the blocking pool, and that of TLS writes its first message and
    /// works on any message of the peer that already came. A connect takes the gate through
    /// [`Gate::hook`] instead. A poll can take the internal locks of tokio, of its timer, its
    /// reactor and its blocking pool, so it has no fixed bound of time. It never waits for IO, and
    /// takes no lock of this server.
    ///
    /// It never wraps a step that takes the gate itself, such as `outbound::connect_gated`: the
    /// mutex of the slot is not re-entrant, so the inner step would lock it again on the same
    /// thread.
    async fn start<F: Future>(&self, step: F) -> Result<F::Output, Failure> {
        let mut step = pin!(step);
        let mut first = true;
        std::future::poll_fn(|context| {
            if std::mem::take(&mut first) {
                match self.holding(|| step.as_mut().poll(context)) {
                    Ok(polled) => polled.map(Ok),
                    Err(failure) => Poll::Ready(Err(failure)),
                }
            } else {
                step.as_mut().poll(context).map(Ok)
            }
        })
        .await
    }
}

/// The failure of a step that the gate refused. The task that meets it ends, so it shows nowhere.
fn stopped() -> Failure {
    Failure::new(Reason::Stopped, "the check was turned off before this step")
}

/// The feed of the releases: the one of the project, or the target of a test.
pub struct Feed {
    /// The name that the route is selected on, that the proxy gets, and that TLS checks.
    name: String,
    port: u16,
    /// The path of the list of releases, with no query.
    path: String,
    tls: TlsConnector,
    /// `tadoru/<version>`, the one thing of the node that the request tells. Plain `tadoru` until
    /// [`Feed::for_version`] names the version.
    agent: String,
    net: Net,
    /// A synchronous pause of a test, after TLS and before the hand-off of the request.
    #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
    pause: Option<Arc<super::hooks::Pause>>,
}

impl Feed {
    /// The feed of the project, `api.github.com` on port 443, trusting `roots`: the roots of the
    /// machine, which the client of ACME trusts too.
    pub fn github(roots: RootCertStore) -> Self {
        Self::with(
            HOST,
            443,
            &format!("/repos/{OWNER}/{REPOSITORY}/releases"),
            roots,
            Net::System,
        )
    }

    /// Another target, which only a test names: no setting can make one.
    #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
    pub fn test(name: &str, port: u16, path: &str, roots: RootCertStore, net: Net) -> Self {
        Self::with(name, port, path, roots, net)
    }

    /// A build without debug assertions holds no target of a test. A twin of the name of the hook
    /// above makes such a build fail to compile where its gate is lost.
    #[cfg(all(not(test), not(debug_assertions), feature = "test-support"))]
    #[allow(dead_code)]
    fn test() {}

    fn with(name: &str, port: u16, path: &str, roots: RootCertStore, net: Net) -> Self {
        // The provider is named, so no provider of the process is needed. The ring
        // provider has both versions that this asks for, so the fallback is never taken.
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut config = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap_or_else(|_| rustls::ClientConfig::builder())
            .with_root_certificates(roots)
            .with_no_client_auth();
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        Self {
            name: String::from(name),
            port,
            path: String::from(path),
            tls: TlsConnector::from(Arc::new(config)),
            agent: String::from("tadoru"),
            net,
            #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
            pause: None,
        }
    }

    /// The feed, whose requests name `version`, the version of the build, in their user agent.
    /// [`super::ReleaseCheck::new`] gives it the version that it checks against, so the two are one.
    pub(crate) fn for_version(mut self, version: &str) -> Self {
        self.agent = format!("tadoru/{version}");
        self
    }

    /// The feed, with `pause` before the hand-off of each request.
    #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
    pub fn paused(mut self, pause: Arc<super::hooks::Pause>) -> Self {
        self.pause = Some(pause);
        self
    }

    /// Ask the pages, and give each release whose tag passed the grammar, drafts included.
    ///
    /// Page 1, then the next, up to page 5, which stops at a page of fewer than 30 elements. The
    /// check has 2 minutes, and each page 30 seconds of them. `wall` is the wall clock, read once
    /// for the wait that a failure of `limit` names. Each step that sends something starts under
    /// `gate`.
    pub(crate) async fn check(
        &self,
        way: &Way,
        wall: impl Fn() -> SystemTime,
        gate: Gate<'_>,
    ) -> Result<Vec<Release>, Failure> {
        let started = Instant::now();
        let end = Deadline {
            at: started.checked_add(CHECK_TIME).unwrap_or(started),
            page: 1,
            whole: true,
        };
        let mut releases = Vec::new();
        for page in 1..=PAGES {
            let end = Deadline { page, ..end };
            end.check()?;
            let deadline = match Instant::now().checked_add(PAGE_TIME) {
                Some(at) if at < end.at => Deadline {
                    at,
                    page,
                    whole: false,
                },
                _ => end,
            };
            let read = self.page(page, way, &wall, deadline, gate).await?;
            releases.extend(read.releases);
            if read.elements < PER_PAGE {
                break;
            }
        }
        Ok(releases)
    }

    /// One page, under `deadline`.
    async fn page(
        &self,
        page: u32,
        way: &Way,
        wall: &impl Fn() -> SystemTime,
        deadline: Deadline,
        gate: Gate<'_>,
    ) -> Result<Page, Failure> {
        let stream = self.connect(way, deadline, gate).await?;
        let _ = stream.set_nodelay(true);
        let name = ServerName::try_from(self.name.clone()).map_err(|_| {
            Failure::new(
                Reason::Tls,
                "the name of the feed is not one that TLS checks",
            )
        })?;
        let stream = deadline
            .within(gate.start(self.tls.connect(name, stream)))
            .await??
            .map_err(|error| Failure::new(Reason::Tls, tls_failure(&error)))?;
        let (mut sender, connection) = deadline
            .within(
                hyper::client::conn::http1::Builder::new()
                    .max_buf_size(HEAD_MAX)
                    .max_header_size(HEAD_MAX)
                    .handshake::<_, Empty<Bytes>>(hyper_util::rt::TokioIo::new(stream)),
            )
            .await?
            .map_err(|_| Failure::new(Reason::Status, "the HTTP connection could not start"))?;
        let mut connection = pin!(connection);
        let mut open = true;
        let request = self.request(page)?;
        #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
        if let Some(pause) = &self.pause {
            pause.here(super::hooks::Point::Request);
        }
        // `send_request` puts the request in the queue of the connection at the call, with no IO,
        // so under the gate no request goes into it once the check is off.
        let asked = gate.holding(|| sender.send_request(request))?;
        let answer = deadline
            .within(drive(connection.as_mut(), &mut open, asked))
            .await?
            .map_err(|error| Failure::new(Reason::Status, unread_head(&error)))?;
        let (parts, incoming) = answer.into_parts();
        answer::head(parts.status, &parts.headers, wall)?;
        let bytes = deadline
            .within(drive(connection.as_mut(), &mut open, body::read(incoming)))
            .await??;
        parsed(&bytes, deadline)
    }

    /// The request of page `page`: `GET`, with the four headers and nothing else.
    pub fn request(&self, page: u32) -> Result<hyper::Request<Empty<Bytes>>, Failure> {
        let host = match self.port {
            443 => self.name.clone(),
            port => format!("{}:{port}", self.name),
        };
        hyper::Request::builder()
            .method(hyper::Method::GET)
            .uri(format!("{}?per_page={PER_PAGE}&page={page}", self.path))
            .header(HOST_HEADER, host)
            .header(ACCEPT, "application/vnd.github+json")
            .header("x-github-api-version", "2022-11-28")
            .header(USER_AGENT, &self.agent)
            .body(Empty::new())
            .map_err(|_| Failure::new(Reason::Status, "the request of the page could not be built"))
    }

    /// A stream to the feed, on the route of now.
    async fn connect(
        &self,
        way: &Way,
        deadline: Deadline,
        gate: Gate<'_>,
    ) -> Result<outbound::Stream, Failure> {
        let Some(peer) = PeerName::parse(&self.name) else {
            return Err(Failure::new(
                Reason::Connect,
                "the name of the feed does not read as a host name",
            ));
        };
        let destination = Destination::of(&peer, self.port);
        let route = way
            .routes()
            .select(RequestKind::Updates, &Target::host(peer, self.port))
            .map_err(|problem| {
                Failure::new(
                    Reason::Proxy,
                    format!("the route of the feed cannot be chosen: {problem}"),
                )
            })?;
        let Route::Proxy { user, .. } = &route else {
            return self.direct(deadline, gate).await;
        };
        // The password is read only for a proxy with a user, and only now, so the page takes the
        // password of now.
        let credential = match user {
            Some(_) => way.password(),
            None => None,
        };
        let open = |at| self.net.open(at);
        deadline
            .within(outbound::connect_gated(
                &destination,
                &route,
                credential.as_deref(),
                open,
                deadline.at,
                &gate.hook(),
            ))
            .await?
            .map_err(|refusal| proxied(&refusal, deadline))
    }

    /// A stream direct to the feed: the lookup of this machine, then each address in its order,
    /// until one accepts. Each address has [`ADDRESS_TIME`] of the time of the page, and the next
    /// address follows where it runs out. A private or loopback answer is tried too: TLS then
    /// refuses a peer that lacks the certificate of the name.
    async fn direct(
        &self,
        deadline: Deadline,
        gate: Gate<'_>,
    ) -> Result<outbound::Stream, Failure> {
        let shown = format!("{}:{}", self.name, self.port);
        let found = deadline
            .within(gate.start(self.net.lookup(&self.name, self.port)))
            .await??
            .map_err(|error| {
                Failure::new(
                    Reason::Connect,
                    format!("the lookup of {shown} failed: {}", IoFact::of(&error)),
                )
            })?;
        let mut refused = format!("the lookup of {shown} gave no address");
        for at in found {
            deadline.check()?;
            let share = Instant::now()
                .checked_add(ADDRESS_TIME)
                .map_or(deadline.at, |end| end.min(deadline.at));
            let open = |at| self.net.open(at);
            let connected = deadline
                .within(outbound::connect_gated(
                    &Destination::Address(at),
                    &Route::Direct,
                    None,
                    open,
                    share,
                    &gate.hook(),
                ))
                .await?;
            match connected {
                Ok(stream) => return Ok(stream),
                Err(refusal) => match refusal.problem() {
                    outbound::Problem::Stopped { .. } => return Err(stopped()),
                    // The end of the page ends the check at once. The end of the share of one
                    // address moves to the next.
                    outbound::Problem::Deadline { .. } => {
                        deadline.check()?;
                        refused = format!(
                            "{at} did not accept a connection within {} seconds",
                            ADDRESS_TIME.as_secs()
                        );
                    }
                    outbound::Problem::Io { fact, .. } => {
                        refused = format!("{at} did not accept a connection: {fact}");
                    }
                    problem => refused = format!("{at} did not accept a connection: {problem}"),
                },
            }
        }
        Err(Failure::new(Reason::Connect, refused))
    }
}

/// The deadline of a page: its own 30 seconds, or the end of the check where that comes first.
#[derive(Debug, Clone, Copy)]
struct Deadline {
    at: Instant,
    page: u32,
    /// Whether `at` is the end of the whole check.
    whole: bool,
}

impl Deadline {
    fn failure(&self) -> Failure {
        let message = match self.whole {
            true => format!(
                "the check took longer than its {} seconds, during page {}",
                CHECK_TIME.as_secs(),
                self.page
            ),
            false => format!(
                "page {} took longer than its {} seconds",
                self.page,
                PAGE_TIME.as_secs()
            ),
        };
        Failure::new(Reason::Timeout, message)
    }

    /// A refusal where the deadline has passed.
    fn check(&self) -> Result<(), Failure> {
        match Instant::now() < self.at {
            true => Ok(()),
            false => Err(self.failure()),
        }
    }

    /// `step` under the deadline, with the clock checked before it and after it. tokio polls a
    /// step before its timer, so a step that is ready past the deadline would pass without the
    /// second check.
    async fn within<T>(&self, step: impl Future<Output = T>) -> Result<T, Failure> {
        self.check()?;
        let done = timeout_at(self.at, step)
            .await
            .map_err(|_| self.failure())?;
        self.check()?;
        Ok(done)
    }
}

/// The page of `bytes`, refused where the deadline passed during the parse, whether the parse read
/// it or failed. The timer cuts an await, and not the parse, so the clock is read after it.
fn parsed(bytes: &[u8], deadline: Deadline) -> Result<Page, Failure> {
    let read = body::page(bytes);
    deadline.check()?;
    read
}

/// `work`, with the connection of hyper driven beside it until it ends. `open` says whether the
/// connection still runs, so an ended one is never polled again.
async fn drive<C, W>(mut connection: Pin<&mut C>, open: &mut bool, work: W) -> W::Output
where
    C: Future,
    W: Future,
{
    let mut work = pin!(work);
    loop {
        tokio::select! {
            biased;
            done = &mut work => return done,
            _ = connection.as_mut(), if *open => *open = false,
        }
    }
}

/// The failure of a connection through a proxy: its deadline as `timeout`, a refusal of the gate
/// as `stopped`, and any other refusal as `proxy`, with the proxy, the destination and the
/// problem, and nothing of the credential.
fn proxied(refusal: &Refusal, deadline: Deadline) -> Failure {
    match refusal.problem() {
        outbound::Problem::Deadline { .. } => deadline.failure(),
        outbound::Problem::Stopped { .. } => stopped(),
        _ => Failure::new(Reason::Proxy, refusal.to_string()),
    }
}

/// An answer whose head did not read, by the kind of the error of hyper alone.
fn unread_head(error: &hyper::Error) -> String {
    let kind = if error.is_parse_too_large() {
        "a head longer than 64 KiB"
    } else if error.is_parse() || error.is_parse_status() {
        "a head that does not parse"
    } else if error.is_incomplete_message() {
        "the connection closed before the end of the head"
    } else {
        "the connection failed"
    };
    format!("the feed answered nothing that reads as HTTP: {kind}")
}

/// A failed handshake by its category alone: an error of rustls can hold the names of the
/// certificate of the peer.
fn tls_failure(error: &std::io::Error) -> String {
    use rustls::{CertificateError, Error};
    let Some(tls) = error
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<Error>())
    else {
        return match error.kind() {
            std::io::ErrorKind::UnexpectedEof => {
                String::from("the TLS handshake failed: the connection closed")
            }
            kind => format!("the TLS handshake failed: the connection failed ({kind:?})"),
        };
    };
    let category = match tls {
        Error::InvalidCertificate(
            CertificateError::NotValidForName | CertificateError::NotValidForNameContext { .. },
        ) => "the certificate does not name the feed",
        Error::InvalidCertificate(
            CertificateError::Expired | CertificateError::ExpiredContext { .. },
        ) => "the certificate expired",
        Error::InvalidCertificate(
            CertificateError::NotValidYet | CertificateError::NotValidYetContext { .. },
        ) => "the certificate is not valid yet",
        Error::InvalidCertificate(CertificateError::UnknownIssuer) => {
            "the certificate comes from an authority that this server does not trust"
        }
        Error::InvalidCertificate(_) => "another failure of the certificate",
        Error::AlertReceived(_) => "the server ended the handshake with an alert",
        _ => "another failure of TLS",
    };
    format!("the TLS handshake failed: {category}")
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests;
