//! One fetch of one source, over HTTPS, bounded.
//!
//! This is the only place in the server that makes an outbound HTTP request. It is in this
//! crate rather than in `blocklist` on purpose: `blocklist` is pure and `pipeline` depends on
//! it, so the socket stays out of the request path's dependencies.
//!
//! The rules it keeps, each because of what happens without it:
//!
//! - `https` only, and a redirect to `http` ends the fetch. A blocklist over plain HTTP is a
//!   list anybody on the path can edit, and what they edit is which names this server
//!   refuses to answer.
//! - At most three redirects. A loop of two hosts pointing at each other is otherwise a
//!   fetch that never ends.
//! - Every hop reaches a public address or it ends, the first one included. A list
//!   on a machine of the house needs `private = true` on its source, which an admin sets, and it
//!   covers the host and the port of the first URL alone: a redirect to another host reaches a
//!   public address. Without the check of the first hop, a role below admin that names a URL made
//!   this server scan the house, and a publisher who moves its name inside reached it at each
//!   refresh. The classifier, its classes and its limits are in [`reach`].
//! - The byte limit applies to the **decoded** stream, and the decoder is fed in small
//!   pieces so a body that expands does not arrive in one allocation. A 2 megabyte gzip
//!   stream can hold a gigabyte of names.
//! - One byte past the limit is read, so a body exactly at the limit is accepted and one over
//!   it is refused with the difference known.
//! - One timeout over the whole thing: the connection, the handshake, the request and the
//!   body. A host that accepts a connection and then says nothing is the case a per-read
//!   timeout misses.
//! - Each hop takes the route of its own host, from the routes of the revision.
//!   A hop
//!   through the proxy sends the name to the proxy, and this machine looks up nothing for it. A
//!   hop through the proxy to another host or port than the first URL is refused, because no
//!   lookup here can check where the proxy connects. A hop that goes direct keeps the lookup and
//!   the rule above. Through the proxy the host is held to what this server can see of it: an
//!   address to the classifier, and a name to its form (a single label, a special name of the
//!   house, a name that ends in a number). The control for every other name is that an admin alone
//!   adds a URL outside the catalog through the proxy (`config::grants`). A request
//!   that the proxy cannot carry fails, and never goes direct.
//! - A failure carries a kind beside its text ([`blocklist::record::Unreached`]): a role below
//!   admin, and the log, read the kind alone.
//!
//! The trust roots are the platform's own store. A homelab often has a proxy with a private
//! root, and a server carrying its own root list cannot see it.
//!
//! Resolving the host uses the operating system's resolver, which on a machine running this server
//! can be this server. That works: the query arrives, and it is forwarded like any other. With no
//! forwarder configured it does not, and the record says the host could not be resolved. That is
//! the honest answer, and the last content stays until it changes.

use std::io::Write as _;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwapOption;
use blocklist::record::Unreached;
use http_body_util::BodyExt as _;
use hyper::body::Incoming;
use outbound::{Credential, Refusal};
use tadoru_core::{Destination, PeerName, ProxyKind, RequestKind, Route, Routes, Target};
use tokio::time::Instant;

mod reach;
#[cfg(any(test, fuzzing))]
mod redirect_fuzzing;
#[cfg(fuzzing)]
pub use redirect_fuzzing::redirect_for_fuzzing;
use tokio_rustls::TlsConnector;
use tokio_rustls::rustls::pki_types::ServerName;

/// How many redirects one fetch follows.
pub const MAX_REDIRECTS: usize = 3;

/// How much of the compressed body is fed to the decoder at a time.
///
/// The decoder can turn one piece into a thousand times its size before anything counts the
/// result, so the piece is small and the count is checked after each one. Gzip allows about
/// 1032 to 1, so a kilobyte of input is about a megabyte of output: the limit can be passed
/// by that much before the read stops. That is the memory this bound really is, and stating
/// it is better than implying the limit is exact. Found by review.
const PIECE: usize = 1024;

/// What to ask an origin for.
#[derive(Debug, Clone)]
pub struct Asking {
    /// The URL, which `config::blocking` has already checked is `https` with a host.
    pub url: String,
    /// The entity tag of the body this server already has, for a conditional request.
    pub etag: Option<String>,
    /// The `Last-Modified` of that body. The origin's own value, never a local time: a local
    /// time asks a question about somebody else's clock.
    pub modified: Option<String>,
    /// The most decoded bytes to accept.
    pub limit: u64,
    /// How long the whole fetch may take.
    pub timeout: Duration,
    /// Whether the hops on the host and the port of `url` may reach an address inside this network:
    /// the `private` of the source. A redirect to another host never may.
    pub private: bool,
}

/// What came back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Fetched {
    /// A body, with the validators to send next time.
    ///
    /// The validators belong to this body. A refused body's validators are never stored as
    /// the artifact's own.
    Body {
        bytes: Vec<u8>,
        etag: Option<String>,
        modified: Option<String>,
        /// The URL that answered, which is the last hop rather than the one that was asked
        /// for. A validator belongs to a resource, so whoever stores it has to store which
        /// URL it came from and send it back to that one. Found by review.
        from: String,
    },
    /// The origin says the body this server has is current.
    NotModified,
}

/// Why a fetch produced nothing.
///
/// Two answers, because the pass does two different things with them. A body past the limit
/// is a gate refusal with numbers an operator reads. Everything else is a source that could
/// not be reached, which keeps the content it had.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Problem {
    /// The decoded body passed the limit while it was being read.
    #[error("the body is more than {limit} bytes decoded, and this read {bytes} of it")]
    TooLarge { bytes: u64, limit: u64 },
    /// A name that did not resolve, a connection that failed, a handshake that failed, a
    /// status that is not an answer, a redirect this does not follow, or a timeout. A machine
    /// that trusts no certificate this build can read is this as well: it can reach no origin
    /// at all, and `Fetcher::new` says so before a fetch is tried.
    ///
    /// The kind beside the text is what a role below admin reads in place of the text, which can
    /// name addresses and ports.
    #[error("{1}")]
    Unreachable(Unreached, String),
}

/// How the hops of a fetch leave this machine: the routes of the revision, and the password of
/// the proxy.
///
/// The routes are a fact of the revision, so one fetch keeps them for all of its hops. The password
/// is read again before each new tunnel, so a write or a clear between two hops reaches the next
/// one.
#[derive(Debug, Clone, Default)]
pub struct Way {
    routes: Routes,
    password: Password,
    /// The prefixes of `rebind_inside` and `rebind_nat64` of the revision, which the classifier of
    /// an address reads ([`reach`]).
    rebinding: tadoru_core::Rebinding,
}

impl Way {
    /// The routes of a revision, and the handle of the password of the proxy.
    #[must_use]
    pub fn new(routes: Routes, password: Password) -> Self {
        Self {
            routes,
            password,
            rebinding: tadoru_core::Rebinding::default(),
        }
    }

    /// This way, with the prefixes of `rebind_inside` and `rebind_nat64` of `rebinding`: an address
    /// of a declared inside prefix needs `private`, and an address of a declared NAT64 prefix is
    /// judged by the address it carries.
    #[must_use]
    pub fn with_rebinding(mut self, rebinding: tadoru_core::Rebinding) -> Self {
        self.rebinding = rebinding;
        self
    }

    /// No proxy: every hop goes direct, as before the outbound proxy.
    #[must_use]
    pub fn direct() -> Self {
        Self::default()
    }
}

/// The password of `outbound_proxy_password`, as the secret store holds it now.
///
/// A handle that its clones share: [`Password::set`] reaches every fetch that holds a clone, at its
/// next tunnel. `None` is no password stored. Its `Debug` says which of the three it holds, and
/// never the password.
#[derive(Clone, Default)]
pub struct Password(Arc<ArcSwapOption<Credential>>);

impl Password {
    /// A handle that holds `credential`.
    #[must_use]
    pub fn new(credential: Option<Credential>) -> Self {
        let handle = Self::default();
        handle.set(credential);
        handle
    }

    /// Hold `credential` from now on. A tunnel that is open keeps the one it was opened with.
    pub fn set(&self, credential: Option<Credential>) {
        self.0.store(credential.map(Arc::new));
    }

    /// The password of now.
    fn now(&self) -> Option<Arc<Credential>> {
        self.0.load_full()
    }
}

impl std::fmt::Debug for Password {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.write_str(match self.now().as_deref() {
            None => "Password(none)",
            Some(Credential::Password(_)) => "Password(set)",
            Some(Credential::Unreadable) => "Password(unreadable)",
        })
    }
}

/// Where a lookup and a socket of a fetch come from: this machine, or the fixture of a test.
///
/// Every lookup and every socket of a fetch goes through here, so a test that counts them counts
/// them all.
#[derive(Clone)]
pub(crate) enum Net {
    /// The resolver and the sockets of this machine.
    System,
    /// A table of names, and sockets that a test counts.
    #[cfg(test)]
    Fixture(Arc<tests::fakes::Lookups>),
}

impl Net {
    /// The addresses of `host` at `port`.
    async fn lookup(&self, host: &str, port: u16) -> std::io::Result<Vec<SocketAddr>> {
        match self {
            Self::System => Ok(tokio::net::lookup_host((host, port)).await?.collect()),
            #[cfg(test)]
            Self::Fixture(fixture) => fixture.lookup(host, port),
        }
    }

    /// A socket to `address`: a direct one, or the one to the proxy.
    async fn open(&self, address: SocketAddr) -> std::io::Result<tokio::net::TcpStream> {
        match self {
            Self::System => tokio::net::TcpStream::connect(address).await,
            #[cfg(test)]
            Self::Fixture(fixture) => fixture.open(address).await,
        }
    }
}

/// How one hop leaves this machine.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Leg {
    /// Direct: a lookup of this machine, and the classifier of each address it gave ([`reach`]).
    Direct {
        /// A hop after the first to another host or port than the first URL, which reaches a
        /// public address alone. The other hops reach inside only where the source is `private`.
        elsewhere: bool,
    },
    /// Through the proxy of `route`, to `destination`, which the proxy resolves where it is a name.
    Proxied {
        route: Route,
        destination: Destination,
    },
}

/// The leg of hop `index` to `hop`, where the first URL was `first`.
///
/// The one selector on the hop's own target, with the host and the port of its URL
/// (`Routes::select`). A host that `PeerName` does not read, such as one with `_`, has no target:
/// it is refused where the routes send a list through a proxy, and it goes direct, as before the
/// proxy, where they do not. A host under `onion` is refused where its route is direct, in every
/// form and before any lookup (RFC 7686), and where its route is an HTTP proxy, because `CONNECT`
/// to it can make the proxy ask the public DNS for it. A SOCKS5 proxy takes it as a name.
///
/// Another host or port is the host as written and the port: a case of letters is the same host,
/// and a final dot or another spelling of one address is another, which fails safe.
fn leg(routes: &Routes, first: &Address, hop: &Address, index: usize) -> Result<Leg, Problem> {
    let elsewhere =
        index > 0 && !(hop.host.eq_ignore_ascii_case(&first.host) && hop.port == first.port);
    let Some(peer) = PeerName::parse(&hop.host) else {
        if routes.proxy().is_some() && routes.kinds().contains(&RequestKind::Blocklists) {
            return Err(Problem::Unreachable(
                Unreached::Unconnected,
                format!(
                    "{} names a host that does not read as a name or an address, so its route \
                 through the proxy cannot be chosen, and the fetch goes nowhere",
                    hop.shown()
                ),
            ));
        }
        if under_onion(&hop.host) {
            return Err(Problem::Unreachable(
                Unreached::Unconnected,
                format!(
                    "{} names a host under onion, which is reached through Tor alone, so it cannot go \
                 direct",
                    hop.shown()
                ),
            ));
        }
        return Ok(Leg::Direct { elsewhere });
    };
    let destination = Destination::of(&peer, hop.port);
    let route = routes
        .select(RequestKind::Blocklists, &Target::host(peer, hop.port))
        .map_err(|problem| Problem::Unreachable(Unreached::Unconnected, problem.to_string()))?;
    // A refusal of the hop's own target comes before the refusal of a redirect, so it does not
    // depend on the first URL.
    match route {
        Route::Direct => Ok(Leg::Direct { elsewhere }),
        Route::Proxy { proxy, .. } if proxy.kind() == ProxyKind::Http && under_onion(&hop.host) => {
            Err(Problem::Unreachable(
                Unreached::Unconnected,
                format!(
                    "{} names a host under onion, which is reached through Tor alone, and the proxy \
                 {proxy} is an HTTP proxy, which can ask the public DNS for it. A name under onion \
                 goes through a SOCKS5 proxy of Tor",
                    hop.shown()
                ),
            ))
        }
        Route::Proxy { proxy, .. } if elsewhere => Err(Problem::Unreachable(
            Unreached::Redirects,
            format!(
                "the fetch was redirected to {}, and a redirect through the proxy {proxy} stays on \
             the host and the port that the operator named. Name that host as the source to \
             fetch it from there",
                hop.shown()
            ),
        )),
        route @ Route::Proxy { .. } => Ok(Leg::Proxied { route, destination }),
    }
}

/// Whether a hop may reach an address inside this network: a hop on the host and the port of the
/// first URL of a `private` source. The host as written, in any case of letters, and the port, as
/// [`leg`] compares them.
fn hop_may_reach_inside(asking: &Asking, first: &Address, hop: &Address) -> bool {
    asking.private && hop.host.eq_ignore_ascii_case(&first.host) && hop.port == first.port
}

/// The refusal of a hop whose every address the classifier refused: `named` is the first of them,
/// and `helps` says whether `private = true` would have allowed one. It names the address for an
/// admin, and the kind says it without the address to every other role.
fn refused_inside(address: &Address, named: &str, elsewhere: bool, helps: bool) -> Problem {
    if elsewhere {
        return Problem::Unreachable(
            Unreached::RedirectedInside,
            format!(
                "the fetch was redirected to {}, which is {named}, an address inside this \
                 network, and a redirect to another host reaches a public address alone. \
                 private = true covers the host and the port that the source names, and no other",
                address.shown()
            ),
        );
    }
    match !helps {
        true => Problem::Unreachable(
            Unreached::Forbidden,
            format!(
                "{} resolved to {named}, an address that no source reaches, private or not: the \
                 unspecified address, link-local, multicast, broadcast, or a translated address \
                 that carries one",
                address.shown()
            ),
        ),
        false => Problem::Unreachable(
            Unreached::Inside,
            format!(
                "{} resolved to {named}, an address inside this network, and a source reaches one \
                 only with private = true on it, which an admin sets",
                address.shown()
            ),
        ),
    }
}

/// Whether a host is `onion` or under it, in any case and with any final dots.
fn under_onion(host: &str) -> bool {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    host == "onion" || host.ends_with(".onion")
}

/// The status of a hop through the proxy that `outbound` refused: the proxy, the destination and
/// the reason, and nothing of the credential. A deadline reads as the timeout of the fetch, with the
/// step and the proxy.
fn proxied_refusal(refusal: &Refusal, timeout: Duration) -> Problem {
    match (refusal.problem(), refusal.proxy()) {
        (outbound::Problem::Deadline { stage }, Some(proxy)) => Problem::Unreachable(
            Unreached::Unconnected,
            format!(
                "the fetch took longer than {} seconds, during {stage} through the proxy {proxy}",
                timeout.as_secs()
            ),
        ),
        (problem, _) => Problem::Unreachable(through_the_proxy(problem), refusal.to_string()),
    }
}

/// The kind of a refusal of a hop through the proxy. What the proxy says about the destination, and
/// a socket that failed or closed while it spoke, is the kind of a connection that did not work,
/// so a refusal of a closed port and the silence of a filtered one read alike below admin. The rest
/// is the proxy itself: its login, its protocol, its head.
fn through_the_proxy(problem: &outbound::Problem) -> Unreached {
    match problem {
        outbound::Problem::Refused(_)
        | outbound::Problem::TunnelRefused { .. }
        | outbound::Problem::PortRefused
        | outbound::Problem::Deadline { .. }
        | outbound::Problem::Io { .. }
        | outbound::Problem::Closed { .. } => Unreached::Unconnected,
        _ => Unreached::Proxy,
    }
}

/// The refusal of a fetch that ran out of its time.
fn too_long(timeout: Duration) -> Problem {
    Problem::Unreachable(
        Unreached::Unconnected,
        format!("the fetch took longer than {} seconds", timeout.as_secs()),
    )
}

/// A client with its trust roots and its crypto, made once and used for every fetch.
///
/// Making one per fetch reads the platform's certificate store per fetch, which is a file
/// read and a parse of a few hundred certificates.
#[derive(Clone)]
pub struct Fetcher {
    tls: TlsConnector,
    /// What this server calls itself to an origin. A publisher reading their logs can tell
    /// what asked, and a broken client can be blocked by whoever serves the list.
    agent: String,
    /// Which addresses a hop can reach.
    addresses: Addresses,
    /// Where its lookups and its sockets come from.
    net: Net,
}

/// Which addresses a hop can reach.
///
/// Every hop is checked, the first one included. A list on a machine of the house
/// needs `private = true` on its source, which an admin sets, and a redirect to another host
/// reaches a public address alone. Without the check of the first hop, a role below admin that
/// names a URL could make this server scan the network of the house.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Addresses {
    /// The classifier of [`reach`] on each address of each hop.
    Checked,
    /// Anywhere, which is what a test on loopback that is not about the rule needs.
    #[cfg(test)]
    Any,
}

impl Fetcher {
    /// A fetcher trusting the platform's own certificate store, read with the bounds of
    /// `cert_files::trust_store`, so a FIFO or a huge file there cannot hold the start.
    pub fn new(version: &str) -> Result<Self, Problem> {
        let mut roots = tokio_rustls::rustls::RootCertStore::empty();
        let (certificates, why) = cert_files::trust_store::read().into_parts();
        for certificate in certificates {
            // A store with one certificate this build cannot parse is still a store. The
            // count below is what says whether anything is trusted at all.
            let _ = roots.add(certificate);
        }
        if roots.is_empty() {
            return Err(Problem::Unreachable(
                Unreached::Defect,
                format!(
                    "this machine's certificate store gave no certificates this build can use, \
                 so no blocklist can be fetched over https: {}",
                    why.join("; ")
                ),
            ));
        }
        Ok(Self::with_roots(roots, version))
    }

    /// A fetcher trusting exactly these roots, which is what a test gives it.
    ///
    /// The provider is named rather than taken from whatever is installed for the process.
    /// `ClientConfig::builder` panics where no provider is installed and more than one is compiled
    /// in, and a panic at the first fetch is a way to find that out that nobody wants. The project
    /// uses ring for crypto primitives, so ring is what this asks for.
    pub(crate) fn with_roots(roots: tokio_rustls::rustls::RootCertStore, version: &str) -> Self {
        Self::with_policy(roots, version, Addresses::Checked)
    }

    /// A fetcher whose redirects can reach this network, which only a test wants.
    ///
    /// The test server listens on loopback, so a test of a redirect that is followed needs a
    /// fetcher that follows one there. Making the rule a value rather than a constant is what
    /// keeps the strict rule the one every other caller gets.
    #[cfg(test)]
    pub(crate) fn to_anywhere(roots: tokio_rustls::rustls::RootCertStore, version: &str) -> Self {
        Self::with_policy(roots, version, Addresses::Any)
    }

    fn with_policy(
        roots: tokio_rustls::rustls::RootCertStore,
        version: &str,
        addresses: Addresses,
    ) -> Self {
        let provider = Arc::new(tokio_rustls::rustls::crypto::ring::default_provider());
        let config = tokio_rustls::rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap_or_else(|_| {
                // The ring provider supports both versions this asks for, so this cannot
                // happen. Building with no versions at all would be a client that connects to
                // nothing, so the fallback is the same call without the choice.
                tokio_rustls::rustls::ClientConfig::builder()
            })
            .with_root_certificates(roots)
            .with_no_client_auth();
        Self {
            tls: TlsConnector::from(Arc::new(config)),
            agent: format!("tadoru/{version}"),
            addresses,
            net: Net::System,
        }
    }

    /// This fetcher with its lookups and its sockets from `net`, which only a test wants.
    #[cfg(test)]
    pub(crate) fn with_net(mut self, net: Net) -> Self {
        self.net = net;
        self
    }

    /// Fetch one source, following redirects, inside one timeout, each hop on its route of `way`.
    pub(crate) async fn fetch(&self, asking: &Asking, way: &Way) -> Result<Fetched, Problem> {
        // The deadline of every step of a connection, so a proxy that answers slowly counts in
        // the one timeout of the fetch.
        let deadline = Instant::now()
            .checked_add(asking.timeout)
            .ok_or_else(|| too_long(asking.timeout))?;
        match tokio::time::timeout_at(deadline, self.following(asking, way, deadline)).await {
            Ok(answer) => answer,
            Err(_) => Err(too_long(asking.timeout)),
        }
    }

    /// The redirect loop. Every hop is checked the same way the first URL was.
    async fn following(
        &self,
        asking: &Asking,
        way: &Way,
        deadline: Instant,
    ) -> Result<Fetched, Problem> {
        let mut url = asking.url.clone();
        let first = Address::of(&url)?;
        for hop in 0..=MAX_REDIRECTS {
            let address = Address::of(&url)?;
            // Where the operator's own host ends and the publisher's choice begins. A redirect
            // from `/list` to `/list/` on the same host grants nothing the operator did not
            // give already, so the address rule does not apply to it. A redirect to another
            // host is the publisher choosing where this server connects. Found by review.
            // Through a proxy, such a redirect is refused here, before anything connects.
            // A host that reads as a number in another form than four decimal parts goes nowhere,
            // `private` or not, before any route, lookup or socket: a resolver or a proxy can read
            // `0xa9fea9fe` as `169.254.169.254`.
            if reach::ambiguous_number(&address.host) {
                return Err(Problem::Unreachable(
                    Unreached::Forbidden,
                    format!(
                        "{} names a host that reads as a number in another form than four decimal \
                         parts, which a resolver or a proxy can read as any address. Write the \
                         address as four decimal numbers, or a name",
                        address.shown()
                    ),
                ));
            }
            let leg = leg(&way.routes, &first, &address, hop)?;
            // Through the proxy this server sees no address, so the host is held to the classifier
            // where it is an address, and to its form where it is a name.
            if let Leg::Proxied { .. } = leg {
                self.proxied_host(
                    &address,
                    hop_may_reach_inside(asking, &first, &address),
                    way,
                )?;
            }
            // The validators go to the resource that gave them and to nothing else. A
            // redirect target answering 304 to somebody else's entity tag would say "what you
            // have is current" about a body it has never seen. Found by review.
            let asking = match hop {
                0 => asking.clone(),
                _ => Asking {
                    etag: None,
                    modified: None,
                    ..asking.clone()
                },
            };
            match self
                .once(&address, &asking, &url, &leg, way, deadline)
                .await?
            {
                Answer::Done(fetched) => return Ok(fetched),
                Answer::Elsewhere(next) => {
                    if hop == MAX_REDIRECTS {
                        // The location as the next hop would read it, by its scheme and its
                        // host alone, so a relative one names the host it stays on.
                        let named = address.beside(&next).map_or_else(
                            |_| tadoru_core::redact::shown(&next),
                            |url| tadoru_core::redact::shown(&url),
                        );
                        return Err(Problem::Unreachable(
                            Unreached::Redirects,
                            format!(
                                "the fetch was redirected more than {MAX_REDIRECTS} times, \
                             and the last one named {named}"
                            ),
                        ));
                    }
                    url = address.beside(&next)?;
                }
            }
        }
        Err(Problem::Unreachable(
            Unreached::Redirects,
            String::from("the fetch was redirected past its own limit"),
        ))
    }

    /// Hold the host of a hop through the proxy to what this server can see of it: an address to the
    /// classifier, and a name to its form ([`reach::names_the_house`]). `inside` says whether the hop
    /// may reach inside. Through the proxy the proxy resolves a name, so an ordinary name is not
    /// checked here: the grant of an admin is the control for a URL outside the catalog.
    fn proxied_host(&self, address: &Address, inside: bool, way: &Way) -> Result<(), Problem> {
        #[cfg(test)]
        if self.addresses == Addresses::Any {
            return Ok(());
        }
        match PeerName::parse(&address.host) {
            Some(PeerName::Address(at)) => {
                let class = reach::class(at, &way.rebinding);
                if class.allowed(inside) {
                    return Ok(());
                }
                let helps = !inside && class == reach::Class::Inside;
                Err(refused_inside(address, &at.to_string(), false, helps))
            }
            _ if !inside && reach::names_the_house(&address.host) => Err(Problem::Unreachable(
                Unreached::Inside,
                format!(
                    "{} names a host that only this network answers, or that reads as a number, \
                     and the proxy would resolve it where this server cannot check where it \
                     leads. A source sends one to the proxy only with private = true on it, which \
                     an admin sets",
                    address.shown()
                ),
            )),
            _ => Ok(()),
        }
    }

    /// A connection to this address on its leg: direct, with the redirect rule applied to where
    /// it goes, or through the proxy.
    ///
    /// A direct name is resolved here rather than inside `connect`, for two reasons. The rule needs
    /// the addresses a name gave, and connecting to the address that was checked leaves no
    /// second lookup for an origin to answer differently. Through the proxy nothing is looked up:
    /// the proxy gets the name, and the password of now.
    async fn connect(
        &self,
        address: &Address,
        leg: &Leg,
        way: &Way,
        deadline: Instant,
        timeout: Duration,
        private: bool,
    ) -> Result<outbound::Stream, Problem> {
        let elsewhere = match leg {
            Leg::Direct { elsewhere } => *elsewhere,
            Leg::Proxied { route, destination } => {
                let credential = way.password.now();
                return outbound::connect(
                    destination,
                    route,
                    credential.as_deref(),
                    |at| self.net.open(at),
                    deadline,
                )
                .await
                .map_err(|refusal| proxied_refusal(&refusal, timeout));
            }
        };
        let found = self
            .net
            .lookup(&address.host, address.port)
            .await
            .map_err(|error| {
                Problem::Unreachable(
                    Unreached::Unresolved,
                    format!("{} did not resolve: {error}", address.shown()),
                )
            })?;
        if found.is_empty() {
            return Err(Problem::Unreachable(
                Unreached::Unresolved,
                format!("{} resolved to no address", address.shown()),
            ));
        }

        // Every hop reaches the addresses that the classifier allows it ([`reach`]):
        // public ones, and inside ones on the host and the port of the first URL of a `private`
        // source. The addresses that fail are dropped rather than refusing the name outright: a
        // split-horizon resolver answers with both, and this connects to the address it checked, so
        // taking the allowed one is safe and no second lookup can answer otherwise. Found by review.
        let found = match self.addresses {
            #[cfg(test)]
            Addresses::Any => found,
            Addresses::Checked => {
                let inside = private && !elsewhere;
                let allowed: Vec<SocketAddr> = found
                    .iter()
                    .copied()
                    .filter(|at| reach::class(at.ip(), &way.rebinding).allowed(inside))
                    .collect();
                if allowed.is_empty() {
                    let named = found
                        .first()
                        .map(|at| at.ip().to_string())
                        .unwrap_or_default();
                    let helps = !inside
                        && found.iter().any(|at| {
                            reach::class(at.ip(), &way.rebinding) == reach::Class::Inside
                        });
                    return Err(refused_inside(address, &named, elsewhere, helps));
                }
                allowed
            }
        };

        let mut refused = None;
        for at in found {
            let destination = Destination::Address(at);
            let open = |at| self.net.open(at);
            match outbound::connect(&destination, &Route::Direct, None, open, deadline).await {
                Ok(stream) => return Ok(stream),
                Err(refusal) => match refusal.problem() {
                    outbound::Problem::Deadline { .. } => return Err(too_long(timeout)),
                    outbound::Problem::Io { fact, .. } => {
                        refused = Some(format!("{at} did not accept a connection: {fact}"));
                    }
                    problem => {
                        refused = Some(format!("{at} did not accept a connection: {problem}"))
                    }
                },
            }
        }
        Err(Problem::Unreachable(
            Unreached::Unconnected,
            refused.unwrap_or_else(|| format!("{} did not accept a connection", address.shown())),
        ))
    }

    /// One request, and what its status means.
    async fn once(
        &self,
        address: &Address,
        asking: &Asking,
        url: &str,
        leg: &Leg,
        way: &Way,
        deadline: Instant,
    ) -> Result<Answer, Problem> {
        let stream = self
            .connect(address, leg, way, deadline, asking.timeout, asking.private)
            .await?;
        // Nagle off. A request is one small write, and waiting to coalesce it with nothing
        // adds a round trip to every fetch.
        let _ = stream.set_nodelay(true);

        let name = ServerName::try_from(address.host.clone()).map_err(|error| {
            Problem::Unreachable(
                Unreached::Unconnected,
                format!("{} is not a name TLS can verify: {error}", address.shown()),
            )
        })?;
        // The failure by its category alone: a `rustls` error can hold the names of the certificate
        // of the peer.
        let stream = self.tls.connect(name, stream).await.map_err(|error| {
            Problem::Unreachable(
                Unreached::Unconnected,
                format!("the TLS handshake failed: {}", tls_failure(&error)),
            )
        })?;

        let (mut sender, connection) =
            hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(stream))
                .await
                .map_err(|error| {
                    Problem::Unreachable(
                        Unreached::Answer,
                        format!("the HTTP connection failed: {error}"),
                    )
                })?;
        // The connection drives itself while the request is in flight, and it ends when the
        // sender goes. Nothing here outlives the fetch, so nothing is left behind.
        let driving = tokio::spawn(async move {
            let _ = connection.await;
        });

        let request = self.request(address, asking)?;
        let answer = sender.send_request(request).await;
        let answer = match answer {
            Ok(answer) => answer,
            Err(error) => {
                driving.abort();
                return Err(Problem::Unreachable(
                    Unreached::Answer,
                    format!(
                        "{} answered nothing that could be read: {error}",
                        address.shown()
                    ),
                ));
            }
        };

        let outcome = self.read(answer, asking, url).await;
        driving.abort();
        outcome
    }

    /// The request for one hop.
    fn request(
        &self,
        address: &Address,
        asking: &Asking,
    ) -> Result<hyper::Request<http_body_util::Empty<hyper::body::Bytes>>, Problem> {
        let mut request = hyper::Request::builder()
            .method(hyper::Method::GET)
            .uri(&address.target)
            .header(hyper::header::HOST, address.authority())
            .header(hyper::header::USER_AGENT, &self.agent)
            // The limit below applies to what comes out of the decoder, so asking for gzip
            // costs nothing and saves the publisher most of the bytes.
            .header(hyper::header::ACCEPT_ENCODING, "gzip")
            .header(hyper::header::ACCEPT, "text/plain, */*");
        if let Some(etag) = &asking.etag {
            request = request.header(hyper::header::IF_NONE_MATCH, etag);
        }
        if let Some(modified) = &asking.modified {
            request = request.header(hyper::header::IF_MODIFIED_SINCE, modified);
        }
        request.body(http_body_util::Empty::new()).map_err(|error| {
            Problem::Unreachable(
                Unreached::Defect,
                format!("the request could not be built: {error}"),
            )
        })
    }

    /// The answer's status, and its body where it has one.
    async fn read(
        &self,
        answer: hyper::Response<Incoming>,
        asking: &Asking,
        url: &str,
    ) -> Result<Answer, Problem> {
        let status = answer.status();
        if status == hyper::StatusCode::NOT_MODIFIED {
            // A 304 answers a question. Where the request asked none, there is nothing this
            // can mean, and treating it as "what you have is current" left a source with no
            // body at all looking up to date. Found by review.
            if asking.etag.is_none() && asking.modified.is_none() {
                return Err(Problem::Unreachable(
                    Unreached::Answer,
                    String::from(
                        "the answer was 304, and this request carried no entity tag to answer",
                    ),
                ));
            }
            return Ok(Answer::Done(Fetched::NotModified));
        }
        if status.is_redirection() {
            let Some(location) = answer
                .headers()
                .get(hyper::header::LOCATION)
                .and_then(|value| value.to_str().ok())
            else {
                return Err(Problem::Unreachable(
                    Unreached::Redirects,
                    format!("the answer was {status} and named no location to go to"),
                ));
            };
            return Ok(Answer::Elsewhere(String::from(location)));
        }
        if !status.is_success() {
            return Err(Problem::Unreachable(
                Unreached::Status,
                format!("the answer was {status}"),
            ));
        }

        let gzip = answer
            .headers()
            .get(hyper::header::CONTENT_ENCODING)
            .and_then(|value| value.to_str().ok())
            .map(str::trim)
            .map(str::to_ascii_lowercase);
        let gzip = match gzip.as_deref() {
            None | Some("") | Some("identity") => false,
            Some("gzip" | "x-gzip") => true,
            // The word is the publisher's, so the refusal names none.
            Some(_) => {
                return Err(Problem::Unreachable(
                    Unreached::Answer,
                    String::from(
                        "the body has an encoding other than gzip, and this reads gzip or nothing",
                    ),
                ));
            }
        };

        // The validators before the body, because reading the body takes the response apart.
        let etag = header(answer.headers(), hyper::header::ETAG);
        let modified = header(answer.headers(), hyper::header::LAST_MODIFIED);
        let bytes = read_bounded(answer.into_body(), gzip, asking.limit).await?;
        Ok(Answer::Done(Fetched::Body {
            bytes,
            etag,
            modified,
            from: String::from(url),
        }))
    }
}

/// What one request answered.
enum Answer {
    Done(Fetched),
    /// A redirect, with whatever the `location` header said.
    Elsewhere(String),
}

/// The parts of a URL this needs to make a request.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Address {
    host: String,
    port: u16,
    /// The path and query, which is what goes on the request line.
    target: String,
}

impl Address {
    /// The port an https URL uses when it names none.
    const HTTPS: u16 = 443;

    /// Split one URL, and refuse anything that is not https.
    fn of(url: &str) -> Result<Self, Problem> {
        let text = url.trim();
        let (scheme, rest) = text.split_once("://").ok_or_else(|| {
            Problem::Unreachable(Unreached::Redirects, String::from("the url does not read"))
        })?;
        // A URL can come from a redirect, and any part past its host can hold a credential, so
        // each refusal shows it by its scheme and its host alone.
        let shown = tadoru_core::redact::shown(text);
        // A scheme is case-insensitive (RFC 3986 section 3.1).
        if !scheme.eq_ignore_ascii_case("https") {
            return Err(Problem::Unreachable(
                Unreached::Redirects,
                format!(
                    "{shown} is not https, and a blocklist is fetched over https only: a list \
                 anybody on the path can edit decides what this server refuses to answer"
                ),
            ));
        }
        let (authority, target) = match rest.find(['/', '?', '#']) {
            Some(at) => rest.split_at(at),
            None => (rest, "/"),
        };
        if authority.contains('@') {
            return Err(Problem::Unreachable(
                Unreached::Redirects,
                format!(
                    "{shown} carries a user or a password, and a blocklist url holds no credential"
                ),
            ));
        }

        // An IPv6 literal keeps its brackets in the header and loses them for the connection
        // (RFC 3986 section 3.2.2).
        let (host, port) = match authority.strip_prefix('[') {
            Some(inside) => match inside.split_once(']') {
                // After the bracket comes a port or nothing. Anything else made
                // `https://[::1]elsewhere.example/l` a request to `::1`, which is a redirect
                // reaching past the checks the configuration made. Found by review.
                Some((address, "")) => (address, None),
                Some((address, after)) => match after.strip_prefix(':') {
                    Some(port) => (address, Some(port)),
                    None => {
                        return Err(Problem::Unreachable(
                            Unreached::Redirects,
                            format!(
                                "{shown} has more after the address, and a host ends at its bracket"
                            ),
                        ));
                    }
                },
                None => {
                    return Err(Problem::Unreachable(
                        Unreached::Redirects,
                        format!("{shown} names no host"),
                    ));
                }
            },
            None => match authority.split_once(':') {
                Some((host, port)) if !port.contains(':') => (host, Some(port)),
                Some(_) => {
                    return Err(Problem::Unreachable(
                        Unreached::Redirects,
                        format!("{shown} names no host"),
                    ));
                }
                None => (authority, None),
            },
        };
        if host.is_empty() {
            return Err(Problem::Unreachable(
                Unreached::Redirects,
                format!("{shown} names no host"),
            ));
        }
        // Brackets hold an IPv6 address and nothing else. A zone (`%lo`) is refused too: a list URL
        // has no use for one. A host that the brackets hold and that is no address would be
        // written back in a form that the next read of the URL does not find.
        if authority.starts_with('[') && host.parse::<std::net::Ipv6Addr>().is_err() {
            return Err(Problem::Unreachable(
                Unreached::Redirects,
                format!(
                    "{shown} has a bracket that holds no IPv6 address, and a zone is not taken"
                ),
            ));
        }
        let port = match port {
            None => Self::HTTPS,
            Some(port) => port.parse().map_err(|_| {
                Problem::Unreachable(
                    Unreached::Redirects,
                    format!("{shown} names a port that does not read"),
                )
            })?,
        };

        Ok(Self {
            host: String::from(host),
            port,
            // A request target in origin-form starts with a slash, so a URL with a query or a
            // fragment and no path asks for `/?x=1`, and one with neither asks for `/`.
            target: match target.starts_with('/') {
                true => encoded(target),
                false => encoded(&format!("/{target}")),
            },
        })
    }

    /// This address as an error or a log line shows it: its scheme and host alone. A host that came
    /// from a redirect is text of the publisher, so it is shown only where it reads as a host.
    fn shown(&self) -> String {
        tadoru_core::redact::shown(&format!("https://{}", self.authority()))
    }

    /// What the `host` header says, which keeps a port that is not the default.
    fn authority(&self) -> String {
        let host = match self.host.contains(':') {
            true => format!("[{}]", self.host),
            false => self.host.clone(),
        };
        match self.port {
            Self::HTTPS => host,
            port => format!("{host}:{port}"),
        }
    }

    /// One `location` header, as an absolute URL, resolved against this address as RFC 3986
    /// section 5.2 says, in its strict form.
    ///
    /// A reference with a scheme is its own URL, and one that starts with `//` takes the scheme
    /// `https`. Any other keeps the host and the port of this address: an empty reference is this
    /// document, a query alone keeps the path, a path that starts with a slash replaces the path,
    /// and any other path is merged with the directory of this one. The dot segments of the result
    /// are removed, and its fragment is the fragment of the reference, so one that the base had
    /// does not stay. The scheme of this address is `https`, because `Address::of` takes no other.
    fn beside(&self, location: &str) -> Result<String, Problem> {
        let reference = Reference::of(location.trim());
        if reference.scheme.is_some() || reference.authority.is_some() {
            // Its own URL, with the scheme `https` where it names none (a network path).
            return Ok(unsplit(
                reference.scheme.unwrap_or("https"),
                reference.authority,
                &remove_dot_segments(reference.path),
                reference.query,
                reference.fragment,
            ));
        }
        // The target of this address has no fragment of weight here: the result takes the
        // fragment of the reference alone.
        let document = self.target.split('#').next().unwrap_or(&self.target);
        let (base_path, base_query) = match document.split_once('?') {
            Some((path, query)) => (path, Some(query)),
            None => (document, None),
        };
        let (path, query) = if reference.path.is_empty() {
            (String::from(base_path), reference.query.or(base_query))
        } else if reference.path.starts_with('/') {
            (remove_dot_segments(reference.path), reference.query)
        } else {
            // The directory of the base path, which holds its last slash.
            let directory = &base_path[..=base_path.rfind('/').unwrap_or(0)];
            let merged = format!("{directory}{}", reference.path);
            (remove_dot_segments(&merged), reference.query)
        };
        Ok(unsplit(
            "https",
            Some(&self.authority()),
            &path,
            query,
            reference.fragment,
        ))
    }
}

/// A request target with each byte that the request line refuses written as `%XX`, as a browser
/// or `curl` does: a space, a control byte, `"`, `<`, `>`, `\`, `^`, a backtick, `{`, `|`, `}`, and
/// every byte of a character outside ASCII. What a URL may hold stays: the unreserved and the
/// reserved characters of RFC 3986, and `%`, so an escape that is there stays one.
fn encoded(target: &str) -> String {
    let mut out = String::with_capacity(target.len());
    for byte in target.bytes() {
        match byte {
            b'A'..=b'Z'
            | b'a'..=b'z'
            | b'0'..=b'9'
            | b'-'
            | b'.'
            | b'_'
            | b'~'
            | b':'
            | b'/'
            | b'?'
            | b'#'
            | b'['
            | b']'
            | b'@'
            | b'!'
            | b'$'
            | b'&'
            | b'\''
            | b'('
            | b')'
            | b'*'
            | b'+'
            | b','
            | b';'
            | b'='
            | b'%' => out.push(char::from(byte)),
            other => out.push_str(&format!("%{other:02X}")),
        }
    }
    out
}

/// A URI reference in its five parts (RFC 3986 section 3), each as written.
struct Reference<'a> {
    scheme: Option<&'a str>,
    authority: Option<&'a str>,
    path: &'a str,
    query: Option<&'a str>,
    fragment: Option<&'a str>,
}

impl<'a> Reference<'a> {
    fn of(text: &'a str) -> Self {
        let (text, fragment) = match text.split_once('#') {
            Some((before, fragment)) => (before, Some(fragment)),
            None => (text, None),
        };
        let (text, query) = match text.split_once('?') {
            Some((before, query)) => (before, Some(query)),
            None => (text, None),
        };
        let (scheme, text) = match has_a_scheme(text) {
            true => text
                .split_once(':')
                .map_or((None, text), |(scheme, rest)| (Some(scheme), rest)),
            false => (None, text),
        };
        let (authority, path) = match text.strip_prefix("//") {
            Some(rest) => match rest.find('/') {
                Some(at) => (Some(&rest[..at]), &rest[at..]),
                None => (Some(rest), ""),
            },
            None => (None, text),
        };
        Self {
            scheme,
            authority,
            path,
            query,
            fragment,
        }
    }
}

/// The five parts written as one URI (RFC 3986 section 5.3).
fn unsplit(
    scheme: &str,
    authority: Option<&str>,
    path: &str,
    query: Option<&str>,
    fragment: Option<&str>,
) -> String {
    let mut out = format!("{scheme}:");
    if let Some(authority) = authority {
        out.push_str("//");
        out.push_str(authority);
    }
    out.push_str(path);
    if let Some(query) = query {
        out.push('?');
        out.push_str(query);
    }
    if let Some(fragment) = fragment {
        out.push('#');
        out.push_str(fragment);
    }
    out
}

/// RFC 3986 section 5.2.4: the segments `.` and `..` of a path taken out, a step at a time.
fn remove_dot_segments(path: &str) -> String {
    let mut input = path;
    let mut output = String::new();
    // The last segment of the output goes, with the slash in front of it.
    fn pop(output: &mut String) {
        output.truncate(output.rfind('/').unwrap_or(0));
    }
    while !input.is_empty() {
        if let Some(rest) = input
            .strip_prefix("../")
            .or_else(|| input.strip_prefix("./"))
        {
            input = rest;
        } else if input.starts_with("/./") {
            input = &input[2..];
        } else if input == "/." {
            input = "/";
        } else if input.starts_with("/../") {
            input = &input[3..];
            pop(&mut output);
        } else if input == "/.." {
            input = "/";
            pop(&mut output);
        } else if input == "." || input == ".." {
            input = "";
        } else {
            // The first segment, with the slash in front of it, up to the next slash.
            let from = usize::from(input.starts_with('/'));
            let end = input[from..].find('/').map_or(input.len(), |at| at + from);
            output.push_str(&input[..end]);
            input = &input[end..];
        }
    }
    output
}

/// The category of a failed TLS handshake, in this crate's own words. The `Display` of a `rustls`
/// error can hold the names of the certificate of the peer, so a refusal names the kind of the
/// failure and no part of the certificate.
fn tls_failure(error: &std::io::Error) -> String {
    use tokio_rustls::rustls::{CertificateError, Error};
    let Some(tls) = error
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<Error>())
    else {
        return match error.kind() {
            std::io::ErrorKind::UnexpectedEof => String::from("the connection closed"),
            kind => format!("the connection failed ({kind:?})"),
        };
    };
    String::from(match tls {
        Error::InvalidCertificate(
            CertificateError::NotValidForName | CertificateError::NotValidForNameContext { .. },
        ) => "the certificate does not name the host",
        Error::InvalidCertificate(
            CertificateError::Expired | CertificateError::ExpiredContext { .. },
        ) => "the certificate expired",
        Error::InvalidCertificate(
            CertificateError::NotValidYet | CertificateError::NotValidYetContext { .. },
        ) => "the certificate is not valid yet",
        Error::InvalidCertificate(CertificateError::UnknownIssuer) => {
            "the certificate comes from an authority this server does not trust"
        }
        Error::InvalidCertificate(_) => "another failure of the certificate",
        Error::AlertReceived(_) => "the server ended the handshake with an alert",
        _ => "another failure of TLS",
    })
}

/// Whether this reference starts with a scheme of its own.
///
/// A scheme is a letter and then letters, digits, `+`, `-` or `.`, ending at a colon before any
/// `/`, `?` or `#` (RFC 3986 section 3.1).
fn has_a_scheme(reference: &str) -> bool {
    let mut bytes = reference.bytes();
    if !bytes.next().is_some_and(|byte| byte.is_ascii_alphabetic()) {
        return false;
    }
    for byte in bytes {
        match byte {
            b':' => return true,
            b'/' | b'?' | b'#' => return false,
            b'+' | b'-' | b'.' => {}
            byte if byte.is_ascii_alphanumeric() => {}
            _ => return false,
        }
    }
    false
}

/// One header, as a string, where it is one.
fn header(headers: &hyper::HeaderMap, name: hyper::header::HeaderName) -> Option<String> {
    headers
        .get(name)
        .and_then(|value| value.to_str().ok())
        .filter(|text| usable_header(text))
        .map(String::from)
}

/// The most a header value this server keeps holds.
///
/// An etag is tens of bytes and a date is thirty. A kilobyte is far above either, and under the
/// bound the artifact reader puts on a text field, so a value kept here always reads back out of
/// the file it is written to. Review found the two bounds able to disagree.
const MAX_HEADER: usize = 1024;

/// Whether a header value is one this server writes down and sends back.
///
/// It goes into a record on disk, into a log line, and into the `if-none-match` of the next
/// request. `to_str` above accepts a tab and this does not: a tab in a record is a record that
/// reads as two columns, and the artifact that record is written to refuses it. A value this
/// refuses is treated as absent, so the next fetch is unconditional rather than broken.
fn usable_header(text: &str) -> bool {
    text.len() <= MAX_HEADER
        && text
            .bytes()
            .all(|byte| byte.is_ascii_graphic() || byte == b' ')
}

/// Read a body, decoding gzip where it is gzipped, and stop one byte past the limit.
async fn read_bounded(mut body: Incoming, gzip: bool, limit: u64) -> Result<Vec<u8>, Problem> {
    // `MultiGzDecoder`, not `GzDecoder`. A gzip body can be several members joined end to
    // end, and the single-member decoder stops after the first one. That truncates a list
    // without saying so, which is the failure this whole feature exists to prevent.
    let mut decoder = match gzip {
        true => Some(flate2::write::MultiGzDecoder::new(Vec::new())),
        false => None,
    };
    let mut plain: Vec<u8> = Vec::new();

    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(|error| {
            Problem::Unreachable(
                Unreached::Answer,
                format!("the body stopped part way through: {error}"),
            )
        })?;
        let Ok(chunk) = frame.into_data() else {
            // A trailer, which a body of names has no use for.
            continue;
        };

        match &mut decoder {
            None => {
                if plain.len() as u64 + chunk.len() as u64 > limit + 1 {
                    let room = (limit + 1) as usize - plain.len();
                    plain.extend_from_slice(&chunk[..room.min(chunk.len())]);
                    return Err(too_large(plain.len() as u64, limit));
                }
                plain.extend_from_slice(&chunk);
            }
            Some(decoder) => {
                // Fed in small pieces, so a body that expands is noticed inside one chunk
                // rather than after it.
                for piece in chunk.chunks(PIECE) {
                    decoder.write_all(piece).map_err(|error| {
                        Problem::Unreachable(
                            Unreached::Answer,
                            format!("the gzip body could not be read: {error}"),
                        )
                    })?;
                    if decoder.get_ref().len() as u64 > limit {
                        return Err(too_large(decoder.get_ref().len() as u64, limit));
                    }
                }
            }
        }
    }

    let bytes = match decoder {
        None => plain,
        Some(decoder) => decoder.finish().map_err(|error| {
            Problem::Unreachable(
                Unreached::Answer,
                format!("the gzip body ended part way through: {error}"),
            )
        })?,
    };
    if bytes.len() as u64 > limit {
        return Err(too_large(bytes.len() as u64, limit));
    }
    Ok(bytes)
}

fn too_large(bytes: u64, limit: u64) -> Problem {
    Problem::TooLarge { bytes, limit }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
pub(crate) mod tests {
    use super::*;

    pub(crate) mod fakes;
    mod hops;
    mod proxied;

    /// A canned answer for one request.
    pub(crate) struct Canned {
        status: u16,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
        /// A permit the answer waits for, so a test can hold a fetch in the middle.
        held: Option<Arc<tokio::sync::Semaphore>>,
    }

    impl Canned {
        pub(crate) fn ok(body: &[u8]) -> Self {
            Self {
                status: 200,
                headers: Vec::new(),
                body: body.to_vec(),
                held: None,
            }
        }

        pub(crate) fn status(status: u16) -> Self {
            Self {
                status,
                headers: Vec::new(),
                body: Vec::new(),
                held: None,
            }
        }

        /// The answer waits for a permit of `gate` before it goes.
        pub(crate) fn after(mut self, gate: &Arc<tokio::sync::Semaphore>) -> Self {
            self.held = Some(Arc::clone(gate));
            self
        }

        pub(crate) fn with(mut self, name: &str, value: &str) -> Self {
            self.headers.push((String::from(name), String::from(value)));
            self
        }
    }

    /// What one request carried, so a test can assert the headers that were sent.
    #[derive(Debug, Clone, Default)]
    pub(crate) struct Seen {
        headers: Vec<(String, String)>,
        pub(crate) target: String,
    }

    /// A TLS server on the loopback address, answering from a list of canned answers.
    ///
    /// The certificate is generated for this run and trusted by the fetcher the test builds,
    /// so the handshake is a real one. Mocking the transport instead would test everything
    /// except the part that matters.
    pub(crate) struct Origin {
        port: u16,
        certificate: Vec<u8>,
        seen: Arc<std::sync::Mutex<Vec<Seen>>>,
        /// How many requests arrived, so a test can wait for one rather than guess.
        arrived: tokio::sync::watch::Sender<usize>,
        /// The answers not given yet, in order.
        answers: Arc<std::sync::Mutex<Vec<Canned>>>,
    }

    impl Origin {
        pub(crate) async fn start(answers: Vec<Canned>) -> Self {
            Self::start_named("localhost", answers).await
        }

        /// An origin whose certificate names `name` alone, for a test of a certificate for
        /// another name.
        pub(crate) async fn start_named(name: &str, answers: Vec<Canned>) -> Self {
            Self::start_for(&[name], answers).await
        }

        /// An origin whose certificate names each of `names`, for a fetch that reaches it by
        /// several hosts.
        pub(crate) async fn start_for(names: &[&str], answers: Vec<Canned>) -> Self {
            let key = rcgen::KeyPair::generate().unwrap();
            let names: Vec<String> = names.iter().map(|name| String::from(*name)).collect();
            let mut params = rcgen::CertificateParams::new(names).unwrap();
            params.distinguished_name = rcgen::DistinguishedName::new();
            let certificate = params.self_signed(&key).unwrap();
            let der = certificate.der().to_vec();

            let config = tokio_rustls::rustls::ServerConfig::builder()
                .with_no_client_auth()
                .with_single_cert(
                    vec![certificate.der().clone()],
                    tokio_rustls::rustls::pki_types::PrivateKeyDer::Pkcs8(
                        key.serialize_der().into(),
                    ),
                )
                .unwrap();
            let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));

            let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
                .await
                .unwrap();
            let port = listener.local_addr().unwrap().port();
            let seen: Arc<std::sync::Mutex<Vec<Seen>>> =
                Arc::new(std::sync::Mutex::new(Vec::new()));

            let answers = Arc::new(std::sync::Mutex::new(
                answers.into_iter().collect::<Vec<_>>(),
            ));
            let queued = Arc::clone(&answers);
            let recorded = Arc::clone(&seen);
            let arrived = tokio::sync::watch::Sender::new(0);
            let arriving = arrived.clone();
            tokio::spawn(async move {
                loop {
                    let Ok((stream, _)) = listener.accept().await else {
                        return;
                    };
                    let acceptor = acceptor.clone();
                    let answers = Arc::clone(&answers);
                    let recorded = Arc::clone(&recorded);
                    let arriving = arriving.clone();
                    tokio::spawn(async move {
                        let Ok(stream) = acceptor.accept(stream).await else {
                            return;
                        };
                        let served = hyper::server::conn::http1::Builder::new()
                            .serve_connection(
                                hyper_util::rt::TokioIo::new(stream),
                                hyper::service::service_fn(move |request| {
                                    let answers = Arc::clone(&answers);
                                    let recorded = Arc::clone(&recorded);
                                    let arriving = arriving.clone();
                                    async move {
                                        let mut headers = Vec::new();
                                        for (name, value) in request.headers() {
                                            headers.push((
                                                name.as_str().to_string(),
                                                String::from_utf8_lossy(value.as_bytes())
                                                    .into_owned(),
                                            ));
                                        }
                                        if let Ok(mut seen) = recorded.lock() {
                                            seen.push(Seen {
                                                headers,
                                                target: request.uri().to_string(),
                                            });
                                        }

                                        let canned = answers.lock().ok().and_then(|mut left| {
                                            match left.is_empty() {
                                                true => None,
                                                false => Some(left.remove(0)),
                                            }
                                        });
                                        let canned = canned.unwrap_or_else(|| Canned::status(500));
                                        arriving.send_modify(|count| *count += 1);
                                        if let Some(gate) = &canned.held
                                            && let Ok(permit) = gate.acquire().await
                                        {
                                            permit.forget();
                                        }
                                        let mut answer =
                                            hyper::Response::builder().status(canned.status);
                                        for (name, value) in &canned.headers {
                                            answer = answer.header(name, value);
                                        }
                                        answer.body(http_body_util::Full::new(
                                            hyper::body::Bytes::from(canned.body),
                                        ))
                                    }
                                }),
                            )
                            .await;
                        let _ = served;
                    });
                }
            });

            Self {
                port,
                certificate: der,
                seen,
                arrived,
                answers: queued,
            }
        }

        /// Add `canned` after the answers queued so far, such as a redirect that names the port of
        /// this origin.
        pub(crate) fn then(&self, canned: Canned) {
            self.answers.lock().unwrap().push(canned);
        }

        /// Wait until `count` requests have arrived.
        pub(crate) async fn arrivals(&self, count: usize) {
            let mut arrived = self.arrived.subscribe();
            let _ = arrived.wait_for(|seen| *seen >= count).await;
        }

        /// A fetcher that trusts this origin and nothing else.
        ///
        /// It follows a redirect to any address, because this origin is on loopback and the
        /// rule a real fetcher follows would refuse every redirect in these tests.
        /// `a_redirect_into_this_network_is_refused` is the test of that rule.
        pub(crate) fn fetcher(&self) -> Fetcher {
            Fetcher::to_anywhere(self.roots(), "test")
        }

        /// A fetcher with the rule every caller outside a test gets.
        pub(crate) fn strict(&self) -> Fetcher {
            Fetcher::with_roots(self.roots(), "test")
        }

        /// A trust store holding this origin's certificate and nothing else.
        fn roots(&self) -> tokio_rustls::rustls::RootCertStore {
            let mut roots = tokio_rustls::rustls::RootCertStore::empty();
            roots
                .add(tokio_rustls::rustls::pki_types::CertificateDer::from(
                    self.certificate.clone(),
                ))
                .unwrap();
            roots
        }

        pub(crate) fn url(&self, path: &str) -> String {
            format!("https://localhost:{}{path}", self.port)
        }

        /// The URL of `path` on this origin by the name `host`.
        pub(crate) fn url_at(&self, host: &str, path: &str) -> String {
            format!("https://{host}:{}{path}", self.port)
        }

        /// The address the origin listens on.
        pub(crate) fn address(&self) -> std::net::SocketAddr {
            std::net::SocketAddr::from(([127, 0, 0, 1], self.port))
        }

        /// The port the origin listens on.
        pub(crate) fn port(&self) -> u16 {
            self.port
        }

        /// What to ask the origin, as a `private` source asks it: the origin listens on
        /// loopback, which every hop reaches only on the host of a `private` source.
        fn asking(&self, path: &str) -> Asking {
            Asking {
                url: self.url(path),
                etag: None,
                modified: None,
                limit: 1024 * 1024,
                timeout: Duration::from_secs(5),
                private: true,
            }
        }

        pub(crate) fn requests(&self) -> Vec<Seen> {
            self.seen
                .lock()
                .map(|seen| seen.clone())
                .unwrap_or_default()
        }
    }

    /// One gzip stream of these bytes.
    fn gzipped(bytes: &[u8]) -> Vec<u8> {
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        encoder.write_all(bytes).unwrap();
        encoder.finish().unwrap()
    }

    /// A body arrives, over a handshake this fetcher had to verify.
    #[tokio::test]
    async fn a_body_arrives_over_tls() {
        let origin = Origin::start(vec![
            Canned::ok(b"ads.example.com\n")
                .with("etag", "\"abc\"")
                .with("last-modified", "Sun, 14 Sep 2026 08:15:00 GMT"),
        ])
        .await;

        let fetched = origin
            .fetcher()
            .fetch(&origin.asking("/list.txt"), &Way::direct())
            .await
            .expect("a body");
        let Fetched::Body {
            bytes,
            etag,
            modified,
            from,
        } = fetched
        else {
            panic!("{fetched:?}");
        };
        assert_eq!(bytes, b"ads.example.com\n");
        assert_eq!(etag.as_deref(), Some("\"abc\""));
        assert_eq!(modified.as_deref(), Some("Sun, 14 Sep 2026 08:15:00 GMT"));
        assert_eq!(
            from,
            origin.url("/list.txt"),
            "the answer names the url that gave those validators"
        );

        // The request carried what it has to: the host, the encoding it accepts, and a name
        // for itself.
        let seen = origin.requests();
        assert_eq!(seen.len(), 1);
        let headers: std::collections::HashMap<String, String> =
            seen[0].headers.iter().cloned().collect();
        assert_eq!(
            headers.get("host").map(String::as_str),
            Some(format!("localhost:{}", origin.port).as_str())
        );
        assert_eq!(
            headers.get("accept-encoding").map(String::as_str),
            Some("gzip")
        );
        assert!(
            headers
                .get("user-agent")
                .is_some_and(|agent| agent.starts_with("tadoru/")),
            "{headers:?}"
        );
        assert_eq!(seen[0].target, "/list.txt");
    }

    /// A gzipped body is decoded, and the limit is about what comes out.
    #[tokio::test]
    async fn a_gzipped_body_is_decoded() {
        let names = "ads.example.com\ntracker.example.net\n".repeat(1000);
        let origin = Origin::start(vec![
            Canned::ok(&gzipped(names.as_bytes())).with("content-encoding", "gzip"),
        ])
        .await;

        let fetched = origin
            .fetcher()
            .fetch(&origin.asking("/l.gz"), &Way::direct())
            .await
            .expect("a body");
        let Fetched::Body { bytes, .. } = fetched else {
            panic!("{fetched:?}");
        };
        assert_eq!(bytes, names.as_bytes());
    }

    /// A gzip body can be several members joined end to end, and all of them are one body. The
    /// single-member decoder read the first and stopped, which truncates a list without saying
    /// so. Found by review of a test that used one member and proved nothing.
    #[tokio::test]
    async fn a_gzip_body_of_two_members_is_read_whole() {
        let mut both = gzipped(b"ads.example.com\n");
        both.extend_from_slice(&gzipped(b"tracker.example.net\n"));
        let origin = Origin::start(vec![Canned::ok(&both).with("content-encoding", "gzip")]).await;

        let fetched = origin
            .fetcher()
            .fetch(&origin.asking("/l.gz"), &Way::direct())
            .await
            .expect("a body");
        let Fetched::Body { bytes, .. } = fetched else {
            panic!("{fetched:?}");
        };
        assert_eq!(bytes, b"ads.example.com\ntracker.example.net\n");
    }

    /// A 304 answers a question, and a request with no validators asked none.
    #[tokio::test]
    async fn a_304_to_no_question_is_not_an_answer() {
        let origin = Origin::start(vec![Canned::status(304)]).await;
        let problem = origin
            .fetcher()
            .fetch(&origin.asking("/l"), &Way::direct())
            .await
            .expect_err("304 answers nothing here");
        assert!(problem.to_string().contains("304"), "{problem}");
    }

    /// The validators this server holds are sent, and a 304 is an answer rather than a body.
    #[tokio::test]
    async fn a_conditional_request_can_answer_not_modified() {
        let origin = Origin::start(vec![Canned::status(304)]).await;
        let mut asking = origin.asking("/l");
        asking.etag = Some(String::from("\"abc\""));
        asking.modified = Some(String::from("Sun, 14 Sep 2026 08:15:00 GMT"));

        let fetched = origin
            .fetcher()
            .fetch(&asking, &Way::direct())
            .await
            .expect("an answer");
        assert_eq!(fetched, Fetched::NotModified);

        let seen = origin.requests();
        let headers: std::collections::HashMap<String, String> =
            seen[0].headers.iter().cloned().collect();
        assert_eq!(
            headers.get("if-none-match").map(String::as_str),
            Some("\"abc\"")
        );
        assert_eq!(
            headers.get("if-modified-since").map(String::as_str),
            Some("Sun, 14 Sep 2026 08:15:00 GMT")
        );
    }

    /// A redirect target is not sent the validators of the resource that redirected. One
    /// answering 304 to somebody else's entity tag would say the wrong body is current.
    #[tokio::test]
    async fn a_redirect_target_gets_no_validators() {
        let origin = Origin::start(vec![
            Canned::status(302).with("location", "/moved.txt"),
            Canned::ok(b"ads.example.com\n"),
        ])
        .await;
        let mut asking = origin.asking("/l.txt");
        asking.etag = Some(String::from("\"abc\""));
        asking.modified = Some(String::from("Sun, 14 Sep 2026 08:15:00 GMT"));

        let fetched = origin
            .fetcher()
            .fetch(&asking, &Way::direct())
            .await
            .expect("a body");
        let Fetched::Body { from, .. } = &fetched else {
            panic!("{fetched:?}");
        };
        assert_eq!(
            from,
            &origin.url("/moved.txt"),
            "the answer names the hop that answered, not the one that was asked"
        );
        let seen = origin.requests();
        assert_eq!(seen.len(), 2);
        let first: std::collections::HashMap<String, String> =
            seen[0].headers.iter().cloned().collect();
        let second: std::collections::HashMap<String, String> =
            seen[1].headers.iter().cloned().collect();
        assert!(first.contains_key("if-none-match"), "{first:?}");
        assert!(
            !second.contains_key("if-none-match") && !second.contains_key("if-modified-since"),
            "the second hop was sent the first one's validators: {second:?}"
        );
    }

    /// A redirect is followed, and the location can be relative.
    #[tokio::test]
    async fn a_redirect_is_followed() {
        let origin = Origin::start(vec![
            Canned::status(302).with("location", "/moved.txt"),
            Canned::ok(b"ads.example.com\n"),
        ])
        .await;

        let fetched = origin
            .fetcher()
            .fetch(&origin.asking("/l.txt"), &Way::direct())
            .await
            .expect("a body");
        assert!(matches!(fetched, Fetched::Body { .. }));
        let seen = origin.requests();
        assert_eq!(seen.len(), 2);
        assert_eq!(seen[1].target, "/moved.txt");
    }

    /// A list URL with a query and no path asks for `/?v=1`, and a redirect to such a URL does too.
    /// Break: let `Address::of` keep `?v=1` as the whole target, and the request cannot be built.
    #[tokio::test]
    async fn a_url_with_a_query_and_no_path_is_fetched() {
        let origin = Origin::start(vec![
            Canned::ok(b"ads.example.com\n"),
            Canned::status(302).with("location", "/moved?v=2"),
            Canned::status(302).with("location", "?v=3"),
            Canned::ok(b"ads.example.com\n"),
        ])
        .await;

        let fetcher = origin.fetcher();
        let direct = fetcher
            .fetch(&origin.asking("?v=1"), &Way::direct())
            .await
            .expect("a body");
        assert!(matches!(direct, Fetched::Body { .. }));
        let after_redirect = fetcher
            .fetch(&origin.asking("?v=1"), &Way::direct())
            .await
            .expect("a body");
        assert!(matches!(after_redirect, Fetched::Body { .. }));
        let targets: Vec<String> = origin
            .requests()
            .into_iter()
            .map(|seen| seen.target)
            .collect();
        assert_eq!(targets, ["/?v=1", "/?v=1", "/moved?v=2", "/moved?v=3"]);
    }

    /// A redirect to another host in this network ends the fetch.
    ///
    /// The first URL is the operator's own, so a list on a machine in the house is fetched. A
    /// redirect to a different host is the publisher's choice, and following one into the house
    /// makes this server a scanner somebody else drives. The strict fetcher is the one every
    /// caller outside a test gets.
    #[tokio::test]
    async fn a_redirect_to_another_host_in_this_network_is_refused() {
        let origin = Origin::start(vec![
            Canned::status(302).with("location", "https://127.0.0.1:1/elsewhere.txt"),
            Canned::ok(b"ads.example.com\n"),
        ])
        .await;

        let problem = origin
            .strict()
            .fetch(&origin.asking("/l.txt"), &Way::direct())
            .await
            .expect_err("a redirect to another host on loopback is refused");
        let said = problem.to_string();
        assert!(said.contains("127.0.0.1"), "{said}");
        assert!(said.contains("reaches a public address alone"), "{said}");

        // The redirect was asked for and the target was not, so the refusal happened before the
        // second request rather than after reading it.
        assert_eq!(
            origin.requests().len(),
            1,
            "the target was asked for anyway"
        );

        // And the first URL is not held to the rule, because the operator chose it. The same
        // origin, on the same loopback address, answers a body when nothing redirects.
        let plain = Origin::start(vec![Canned::ok(b"ads.example.com\n")]).await;
        plain
            .strict()
            .fetch(&plain.asking("/l.txt"), &Way::direct())
            .await
            .expect("the address the operator named is fetched");
    }

    /// A redirect that stays on the operator's own host is followed, wherever that host is.
    ///
    /// A list at `/list` answering `location: /list/` is one server tidying its own paths. The
    /// operator named that host, so the redirect grants nothing new, and refusing it would break
    /// a list on a machine in the house. Found by review.
    #[tokio::test]
    async fn a_redirect_on_the_same_host_is_followed() {
        let origin = Origin::start(vec![
            Canned::status(302).with("location", "/moved.txt"),
            Canned::ok(b"ads.example.com\n"),
        ])
        .await;

        let fetched = origin
            .strict()
            .fetch(&origin.asking("/l.txt"), &Way::direct())
            .await
            .expect("a redirect on the same host is followed");
        assert!(matches!(fetched, Fetched::Body { .. }));
        assert_eq!(origin.requests().len(), 2);
    }

    /// Which addresses count as public, over the ranges that matter.
    ///
    /// Literals rather than the function's own constants, and both families. A rule of this
    /// kind is wrong in one direction or the other, and only a table shows which.
    #[test]
    fn the_address_rule_names_this_network() {
        for text in [
            "127.0.0.1",
            "127.13.7.9",
            "10.0.0.5",
            "172.16.4.4",
            "172.31.255.255",
            "192.168.1.1",
            "169.254.1.1",
            "0.0.0.0",
            "255.255.255.255",
            "100.64.0.1",
            "100.127.255.254",
            "224.0.0.1",
            // Multicast runs to 239, so the last one in that range is refused too.
            "239.255.255.255",
            "240.0.0.1",
            "192.0.2.1",
            "::1",
            "::",
            "fc00::1",
            "fd12:3456::1",
            "fe80::1",
            "ff02::1",
            "::ffff:192.168.1.1",
            "::ffff:127.0.0.1",
            // An IPv4 address in the older spelling reaches the same machine.
            "::192.168.1.1",
            // Ranges nobody assigned, which an allow list refuses without being told.
            "fbff::1",
            "fe00::1",
            // Inside global unicast and still not a route between networks.
            "2001:db8::1",
            "2001::1",
            "2002:c0a8:0101::1",
            // What a NAT64 gateway turns back into a private IPv4 address.
            "64:ff9b::c0a8:101",
            "64:ff9b:1::c0a8:101",
        ] {
            let address: std::net::IpAddr = text.parse().expect(text);
            assert_ne!(
                reach::class(address, &tadoru_core::Rebinding::default()),
                reach::Class::Public,
                "{text} is not on the public internet"
            );
        }

        for text in [
            "1.1.1.1",
            "8.8.8.8",
            "104.20.23.154",
            "172.15.0.1",
            "172.32.0.1",
            "100.63.255.255",
            "100.128.0.1",
            "223.255.255.255",
            "2606:4700::1111",
            "2001:4860:4860::8888",
            "2400:cb00::1",
            "::ffff:1.1.1.1",
        ] {
            let address: std::net::IpAddr = text.parse().expect(text);
            assert_eq!(
                reach::class(address, &tadoru_core::Rebinding::default()),
                reach::Class::Public,
                "{text} is on the public internet"
            );
        }
    }

    /// A loop of redirects ends, and the message says how many were followed.
    #[tokio::test]
    async fn a_loop_of_redirects_ends() {
        let answers = (0..MAX_REDIRECTS + 2)
            .map(|_| Canned::status(302).with("location", "/again"))
            .collect();
        let origin = Origin::start(answers).await;

        let problem = origin
            .fetcher()
            .fetch(&origin.asking("/l"), &Way::direct())
            .await
            .expect_err("a loop is not a body");
        let said = problem.to_string();
        assert!(said.contains(&MAX_REDIRECTS.to_string()), "{said}");
        assert_eq!(
            origin.requests().len(),
            MAX_REDIRECTS + 1,
            "it followed more hops than it says it does"
        );
    }

    /// A redirect to plain HTTP ends the fetch.
    #[tokio::test]
    async fn a_redirect_to_http_ends_the_fetch() {
        let origin = Origin::start(vec![
            Canned::status(301).with("location", "http://example.com/l"),
        ])
        .await;

        let problem = origin
            .fetcher()
            .fetch(&origin.asking("/l"), &Way::direct())
            .await
            .expect_err("http is not followed");
        let said = problem.to_string();
        assert!(said.contains("https only"), "{said}");
    }

    /// A body past the limit is refused with the numbers, and the bytes are not kept.
    #[tokio::test]
    async fn a_body_past_the_limit_is_refused() {
        let big = vec![b'a'; 4096];
        let origin = Origin::start(vec![Canned::ok(&big)]).await;
        let mut asking = origin.asking("/l");
        asking.limit = 1024;

        let problem = origin
            .fetcher()
            .fetch(&asking, &Way::direct())
            .await
            .expect_err("past the limit");
        assert!(
            matches!(problem, Problem::TooLarge { limit: 1024, .. }),
            "{problem:?}"
        );
    }

    /// A gzip body that expands past the limit is refused while it is read, rather than after
    /// it has all arrived.
    #[tokio::test]
    async fn a_gzip_body_that_expands_past_the_limit_is_refused() {
        // A megabyte of one byte compresses to about a kilobyte.
        let bomb = gzipped(&vec![b'a'; 1024 * 1024]);
        assert!(bomb.len() < 8 * 1024, "the fixture is not compressible");
        let origin = Origin::start(vec![Canned::ok(&bomb).with("content-encoding", "gzip")]).await;
        let mut asking = origin.asking("/l.gz");
        asking.limit = 64 * 1024;

        let problem = origin
            .fetcher()
            .fetch(&asking, &Way::direct())
            .await
            .expect_err("past the limit");
        assert!(matches!(problem, Problem::TooLarge { .. }), "{problem:?}");
    }

    /// A body exactly at the limit is accepted, because the limit is what fits rather than
    /// what is refused.
    #[tokio::test]
    async fn a_body_at_the_limit_is_accepted() {
        let exact = vec![b'a'; 1024];
        let origin = Origin::start(vec![Canned::ok(&exact)]).await;
        let mut asking = origin.asking("/l");
        asking.limit = 1024;

        let fetched = origin
            .fetcher()
            .fetch(&asking, &Way::direct())
            .await
            .expect("a body");
        let Fetched::Body { bytes, .. } = fetched else {
            panic!("{fetched:?}");
        };
        assert_eq!(bytes.len(), 1024);
    }

    /// A status that is not an answer says which one it was.
    #[tokio::test]
    async fn a_status_that_is_not_an_answer_is_reported() {
        let origin = Origin::start(vec![Canned::status(404)]).await;
        let problem = origin
            .fetcher()
            .fetch(&origin.asking("/gone"), &Way::direct())
            .await
            .expect_err("404 is not a list");
        assert!(problem.to_string().contains("404"), "{problem}");
    }

    /// An encoding this does not read is refused rather than stored as names.
    #[tokio::test]
    async fn an_encoding_this_does_not_read_is_refused() {
        let origin =
            Origin::start(vec![Canned::ok(b"whatever").with("content-encoding", "br")]).await;
        let problem = origin
            .fetcher()
            .fetch(&origin.asking("/l"), &Way::direct())
            .await
            .expect_err("brotli is not read");
        assert!(
            problem.to_string().contains("an encoding other than gzip"),
            "{problem}"
        );
    }

    /// A certificate this fetcher does not trust ends the fetch. The origin above is trusted
    /// because the test adds its certificate, and this one uses the platform's store instead.
    #[tokio::test]
    async fn a_certificate_nobody_trusts_ends_the_fetch() {
        let origin = Origin::start(vec![Canned::ok(b"ads.example.com\n")]).await;
        let Ok(fetcher) = Fetcher::new("test") else {
            // A machine with no certificate store cannot run this case, and the fetcher says
            // so at startup instead.
            return;
        };
        let problem = fetcher
            .fetch(&origin.asking("/l"), &Way::direct())
            .await
            .expect_err("a self-signed certificate is not trusted");
        assert!(problem.to_string().contains("handshake"), "{problem}");
        assert!(
            problem
                .to_string()
                .contains("an authority this server does not trust"),
            "{problem}"
        );
    }

    /// A certificate for another name ends the fetch with the category of the failure, and no name
    /// that the certificate presents, though the error of `rustls` names it. Break: the error of
    /// `rustls` quoted.
    #[tokio::test]
    async fn a_certificate_for_another_name_is_named_by_its_category() {
        let origin = Origin::start_named(
            "hunter2-presented.example",
            vec![Canned::ok(b"x.example\n")],
        )
        .await;
        let problem = origin
            .fetcher()
            .fetch(&origin.asking("/l"), &Way::direct())
            .await
            .expect_err("a certificate for another name is refused");
        let said = problem.to_string();
        assert!(
            said.contains("the certificate does not name the host"),
            "{said}"
        );
        assert!(!said.contains("hunter2"), "{said}");
    }

    /// Each refusal of a URL, from the configuration or from a redirect, shows its scheme and its
    /// host alone. Break: the URL quoted whole.
    #[test]
    fn a_refused_url_shows_its_scheme_and_host_alone() {
        for (url, said) in [
            (
                "ftp://user:hunter2@example.test/hunter2",
                "ftp://example.test is not https",
            ),
            (
                "https://user:hunter2@example.test/x",
                "https://example.test carries a user",
            ),
            (
                "https://[::1]hunter2/x",
                "a URL that does not read has more after the address",
            ),
            (
                "https://example.test:hunter2/x",
                "names a port that does not read",
            ),
            ("https://exa%6Dple.test:1:2/hunter2", "names no host"),
            ("hunter2", "the url does not read"),
        ] {
            let refused = Address::of(url).unwrap_err().to_string();
            assert!(refused.contains(said), "{url}: {refused}");
            assert!(!refused.contains("hunter2"), "{url}: {refused}");
        }
    }

    /// The real thing, against a real list of a publisher.
    ///
    /// Ignored by default: it needs the internet, and a test that fails because a publisher is
    /// down is a test people learn to ignore. Run it by hand:
    /// `cargo test -p blocklist-sources a_real_list -- --ignored --nocapture`.
    #[tokio::test]
    #[ignore = "reaches the internet"]
    async fn a_real_list_arrives_and_reads() {
        let fetcher = Fetcher::new(env!("CARGO_PKG_VERSION")).expect("a certificate store");
        let asking = Asking {
            url: String::from(
                "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/wildcard/pro-onlydomains.txt",
            ),
            etag: None,
            modified: None,
            limit: 64 * 1024 * 1024,
            timeout: Duration::from_secs(60),
            private: false,
        };

        let fetched = fetcher
            .fetch(&asking, &Way::direct())
            .await
            .expect("the list");
        let Fetched::Body { bytes, etag, .. } = fetched else {
            panic!("a first fetch is not a 304");
        };
        println!("{} bytes, etag {etag:?}", bytes.len());

        let mut compiler = blocklist::Compiler::new(blocklist::Reading::default());
        compiler.read_body(&bytes).expect("room for it");
        let (rules, counts) = compiler.finish();
        // The id the lookups below report, which is what a log row carries for a published
        // list. A `Rules` has no identity of its own, so the caller says what a hit is called.
        let id = blocklist::SourceId::new("hagezi-pro").expect("an id");
        println!("{counts:?}");
        assert!(counts.rules > 200_000, "{counts:?}");
        assert_eq!(counts.invalid, 0, "{counts:?}");

        // The publisher's own promise, against a name taken out of the body they published.
        // Naming a domain here instead was a guess about somebody else's list: this list
        // blocks `ad.ae.doubleclick.net` and not the bare `doubleclick.net`, so the guess
        // failed and taught nothing.
        let key = |text: &str| {
            blocklist::Key::from(&blocklist::Name::new(text.as_bytes()).expect("a name"))
        };
        let text = String::from_utf8_lossy(&bytes);
        let listed = text
            .lines()
            .filter(|line| !line.starts_with('#') && !line.is_empty())
            .nth(1000)
            .expect("a name in the middle of the list");
        assert!(
            matches!(
                rules.decide(blocklist::Origin::Source(&id), &key(listed)),
                blocklist::Decision::Blocked(_)
            ),
            "{listed} is in the body and not in the set"
        );
        assert!(
            matches!(
                rules.decide(
                    blocklist::Origin::Source(&id),
                    &key(&format!("img.{listed}"))
                ),
                blocklist::Decision::Blocked(_)
            ),
            "a name under {listed} is not blocked, and this list is a wildcard list"
        );
        assert_eq!(
            rules.decide(
                blocklist::Origin::Source(&id),
                &key("nobody-lists-this.example")
            ),
            blocklist::Decision::Unlisted
        );

        // And the conditional request the next pass makes.
        let mut again = asking.clone();
        again.etag = etag;
        assert_eq!(
            fetcher
                .fetch(&again, &Way::direct())
                .await
                .expect("an answer"),
            Fetched::NotModified,
            "the origin did not honor the entity tag it gave"
        );
    }

    /// A host that says nothing ends at the timeout rather than hanging.
    #[tokio::test]
    async fn a_host_that_says_nothing_times_out() {
        // A listener that accepts and never speaks, so the handshake never finishes.
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((stream, _)) = listener.accept().await {
                held.push(stream);
            }
        });

        let mut roots = tokio_rustls::rustls::RootCertStore::empty();
        let _ = roots.add(tokio_rustls::rustls::pki_types::CertificateDer::from(
            vec![0u8; 4],
        ));
        let asking = Asking {
            url: format!("https://localhost:{port}/l"),
            etag: None,
            modified: None,
            limit: 1024,
            timeout: Duration::from_millis(300),
            // The host is on loopback, which a `private` source reaches.
            private: true,
        };
        let problem = Fetcher::with_roots(roots, "test")
            .fetch(&asking, &Way::direct())
            .await
            .expect_err("nothing was said");
        assert!(problem.to_string().contains("longer than"), "{problem}");
    }

    #[test]
    fn a_url_splits_into_a_host_a_port_and_a_target() {
        let address = Address::of("https://example.com/lists/pro.txt").unwrap();
        assert_eq!(address.host, "example.com");
        assert_eq!(address.port, 443);
        assert_eq!(address.target, "/lists/pro.txt");
        assert_eq!(address.authority(), "example.com");

        let address = Address::of("https://example.com:8443/l?v=2").unwrap();
        assert_eq!(address.port, 8443);
        assert_eq!(address.target, "/l?v=2");
        assert_eq!(address.authority(), "example.com:8443");

        let address = Address::of("https://example.com").unwrap();
        assert_eq!(address.target, "/", "a url with no path asks for the root");
    }

    /// An IPv6 literal keeps its brackets in the header and loses them for the connection.
    #[test]
    fn an_ipv6_address_is_read() {
        let address = Address::of("https://[2001:db8::1]:8443/l").unwrap();
        assert_eq!(address.host, "2001:db8::1");
        assert_eq!(address.port, 8443);
        assert_eq!(address.authority(), "[2001:db8::1]:8443");
    }

    #[test]
    fn what_is_not_a_url_to_fetch() {
        for url in [
            "http://example.com/l",
            "HTTP://example.com/l",
            "ftp://example.com/l",
            "example.com/l",
            "https://",
            "https://user:pass@example.com/l",
        ] {
            assert!(Address::of(url).is_err(), "{url} was accepted");
        }
    }

    /// A location is followed as written, or against the address it came from.
    #[test]
    fn a_location_becomes_an_absolute_url() {
        let address = Address::of("https://example.com/lists/pro.txt").unwrap();
        assert_eq!(
            address.beside("https://elsewhere.example/l").unwrap(),
            "https://elsewhere.example/l"
        );
        assert_eq!(
            address.beside("//elsewhere.example/l").unwrap(),
            "https://elsewhere.example/l"
        );
        assert_eq!(
            address.beside("/other.txt").unwrap(),
            "https://example.com/other.txt"
        );
        assert_eq!(
            address.beside("next.txt").unwrap(),
            "https://example.com/lists/next.txt"
        );
    }

    /// A redirect to plain HTTP ends the fetch, wherever it appears.
    #[test]
    fn a_redirect_to_http_is_refused() {
        let address = Address::of("https://example.com/l").unwrap();
        let next = address.beside("http://example.com/l").unwrap();
        assert!(
            Address::of(&next).is_err(),
            "a hop to http was going to be followed"
        );
    }

    /// A host ends at its bracket. Anything after it was a way to reach an address the
    /// configuration never named.
    #[test]
    fn text_after_an_ipv6_bracket_is_not_a_host() {
        for url in [
            "https://[::1]elsewhere.example/l",
            "https://[::1]:80x/l",
            "https://[::1/l",
        ] {
            assert!(Address::of(url).is_err(), "{url} was accepted");
        }
        assert!(Address::of("https://[::1]/l").is_ok());
        assert!(Address::of("https://[::1]:8443/l").is_ok());
    }

    /// A target holds no byte that the request line refuses: each is written as `%XX`, and an
    /// escape that was there stays. Every byte alone builds a request target. Break: return the
    /// target as it is, and the space below stays a space.
    #[test]
    fn a_target_is_written_so_that_the_request_line_takes_it() {
        assert_eq!(Address::of("https://h/a b").unwrap().target, "/a%20b");
        assert_eq!(
            Address::of("https://h/a%20b?q=<1>").unwrap().target,
            "/a%20b?q=%3C1%3E"
        );
        assert_eq!(Address::of("https://h/\u{e9}").unwrap().target, "/%C3%A9");
        assert_eq!(Address::of("https://h?a b").unwrap().target, "/?a%20b");
        for byte in 0u8..=255 {
            let text = format!("https://h/x{}y", char::from(byte));
            if let Ok(address) = Address::of(&text) {
                let built = hyper::Request::builder().uri(&address.target).body(());
                assert!(built.is_ok(), "{byte:#04x}: {:?}", address.target);
            }
        }
    }

    /// A redirect to `/a b` is fetched, with the space written as `%20` on the request line.
    /// Break: drop the encoding, and the fetch ends with the kind `Defect`.
    #[tokio::test]
    async fn a_redirect_to_a_path_with_a_space_is_fetched() {
        let origin = Origin::start(vec![
            Canned::status(302).with("location", "/a b?c=d e"),
            Canned::ok(b"ads.example.com\n"),
        ])
        .await;
        let fetched = origin
            .fetcher()
            .fetch(&origin.asking("/l.txt"), &Way::direct())
            .await
            .expect("a body");
        assert!(matches!(fetched, Fetched::Body { .. }));
        let targets: Vec<String> = origin
            .requests()
            .into_iter()
            .map(|seen| seen.target)
            .collect();
        assert_eq!(targets, ["/l.txt", "/a%20b?c=d%20e"]);
    }

    /// A bracket holds an IPv6 address alone. The fuzz target found `https://[[]/p`, whose host
    /// `[` was written back without brackets by `authority`, so a redirect beside it gave a URL
    /// that did not read. Break: drop the check, and the first loop below accepts them.
    #[test]
    fn brackets_hold_an_ipv6_address_alone() {
        for url in [
            "https://[[]/p",
            "https://[name]/p",
            "https://[]/p",
            "https://[1.2.3.4]/p",
            "https://[a:b]/p",
            "https://[evil.example:8080]/p",
            "https://[::1%lo]/p",
        ] {
            assert!(Address::of(url).is_err(), "{url} was accepted");
        }
        for url in ["https://[::1]/p", "https://[2001:db8::1]:8443/p"] {
            let address = Address::of(url).unwrap();
            assert_eq!(
                Address::of(&address.beside("q").unwrap()).unwrap().host,
                address.host
            );
        }
    }

    /// A relative location replaces the query rather than joining to it.
    #[test]
    fn a_location_that_is_only_a_query_keeps_the_path() {
        let address = Address::of("https://example.com/lists/pro.txt?v=1").unwrap();
        assert_eq!(
            address.beside("?v=2").unwrap(),
            "https://example.com/lists/pro.txt?v=2"
        );
        assert_eq!(
            address.beside("next.txt").unwrap(),
            "https://example.com/lists/next.txt",
            "a relative path is joined to the directory and not to the query"
        );
        // A fragment alone keeps the path and the query, and it is the fragment of the result
        // (RFC 3986 section 5.4.1), the one of the base left behind.
        assert_eq!(
            address.beside("#part").unwrap(),
            "https://example.com/lists/pro.txt?v=1#part"
        );

        // A query that holds a scheme is still a query. Looking for `://` anywhere made this
        // an absolute URL to somewhere else.
        assert_eq!(
            address.beside("?next=https://elsewhere.example/l").unwrap(),
            "https://example.com/lists/pro.txt?next=https://elsewhere.example/l"
        );
        assert!(has_a_scheme("https://example.com/l"));
        assert!(has_a_scheme("HTTPS://example.com/l"));
        assert!(!has_a_scheme("?next=https://example.com/l"));
        assert!(!has_a_scheme("/lists/pro.txt"));
        assert!(!has_a_scheme("next.txt"));
    }

    #[test]
    fn a_problem_says_the_numbers() {
        let said = Problem::TooLarge {
            bytes: 100,
            limit: 64,
        }
        .to_string();
        assert!(said.contains("100"), "{said}");
        assert!(said.contains("64"), "{said}");
    }
}
