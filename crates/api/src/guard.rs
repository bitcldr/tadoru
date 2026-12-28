//! The doors into the API, and what each route needs at every door.
//!
//! A door is one way into the API: the socket `api.sock`, an address of `api_listen`, or an
//! address of `console_listen`. The door is a fact of the router, so no request reaches a handler
//! without the door that it came through. `ROUTES` holds each operation with what it needs, and
//! the guard of the role, [`role`], reads it on every route.

use axum::http::Method;
use state::ActAction;

use tadoru_core::rights::{Level, Section};

use crate::problem::Problem;

/// Which way a request came into the API.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Door {
    /// `api.sock`, where the kernel says who connected.
    Socket,
    /// An address of `api_listen`.
    Api,
    /// An address of `console_listen`.
    Console,
}

/// The door of this request, read from the extension that the outermost layer of
/// [`crate::router`] inserts.
///
/// It fails closed. A request with no door, from a router that somebody built without the layer,
/// answers 500. It never reads as the socket, because the socket is the door with the most trust.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FromDoor(pub Door);

impl<S> axum::extract::FromRequestParts<S> for FromDoor
where
    S: Send + Sync,
{
    type Rejection = Problem;

    async fn from_request_parts(
        parts: &mut axum::http::request::Parts,
        _state: &S,
    ) -> Result<Self, Self::Rejection> {
        parts
            .extensions
            .get::<Door>()
            .copied()
            .map(Self)
            .ok_or_else(no_door)
    }
}

/// The answer to a request that came through no door.
fn no_door() -> Problem {
    Problem::new(
        axum::http::StatusCode::INTERNAL_SERVER_ERROR,
        "no-door",
        "The request came through no door",
        "the router of this request was built without its door, so the server cannot tell what \
         to trust",
    )
}

/// The address of the peer of a request of a door: the client, or a proxy in front of it. The
/// accept loop of a TCP door inserts it into every request of the connection, and the adapter of
/// HTTP/3 (`crate::http3`) inserts the address of the QUIC connection the same way. It is never in
/// the IPv4-mapped form, because both close such a peer first.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DoorPeer(tadoru_core::PeerAddress);

impl DoorPeer {
    /// The peer at `address`.
    #[must_use]
    pub const fn new(address: tadoru_core::PeerAddress) -> Self {
        Self(address)
    }

    /// Its address.
    #[must_use]
    pub const fn address(self) -> tadoru_core::PeerAddress {
        self.0
    }
}

/// The address that a request of a door counts under, made for each request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Remote {
    /// The peer of the door: the client, or a proxy in front of it. Nothing reads it yet. The
    /// audit rows of a login will carry it.
    pub peer: tadoru_core::PeerAddress,
    /// The client. The peer, or the address that a proxy of `api_trust` named in this request.
    pub client: std::net::IpAddr,
}

/// The client that the failures of a request count under: [`Remote::client`] on a door of the
/// network, and none on the socket, whose keys carry the uid instead.
///
/// It fails closed. A request of a door with no [`Remote`] answers 500, because counting its
/// failures under no address would put every client of the door in the buckets of the socket.
///
/// Beside it is what the row of the matched route needs, which the guard of the role puts into the
/// request. The check of a handler names its need too, and refuses where the two differ. `None` is
/// a request that no such guard let in, as in a test of a handler alone.
///
/// The last one is [`Route::enrolls`] of that row, and `false` where no guard let the request in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Client(pub Option<std::net::IpAddr>, pub Option<Needs>, pub bool);

/// [`Route::enrolls`] of the row of a request, which the guard of the role puts into it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Enrolls(bool);

impl<S> axum::extract::FromRequestParts<S> for Client
where
    S: Send + Sync,
{
    type Rejection = Problem;

    async fn from_request_parts(
        parts: &mut axum::http::request::Parts,
        _state: &S,
    ) -> Result<Self, Self::Rejection> {
        let needs = parts.extensions.get::<Needs>().copied();
        let enrolls = parts
            .extensions
            .get::<Enrolls>()
            .is_some_and(|enrolls| enrolls.0);
        match parts.extensions.get::<Door>().copied() {
            Some(Door::Socket) => Ok(Self(None, needs, enrolls)),
            Some(_) => parts
                .extensions
                .get::<Remote>()
                .map(|remote| Self(Some(remote.client), needs, enrolls))
                .ok_or_else(no_peer),
            None => Err(no_door()),
        }
    }
}

/// The answer to a request of a door that came with no peer.
fn no_peer() -> Problem {
    Problem::new(
        axum::http::StatusCode::INTERNAL_SERVER_ERROR,
        "no-peer",
        "The request came with no peer",
        "the accept loop of this door gave the request no peer, so the server cannot tell whose \
         failures it counts",
    )
}

/// Whether `peer` is a proxy of `api_trust` in `node`: whether the list allows it, where the entry
/// with the longest prefix that holds it decides, so a deny entry takes a peer out of a wider
/// entry. [`tadoru_core::AccessList::allows`] reads the peer in its canonical form, so
/// `::ffff:<a denied proxy>` is denied too.
///
/// The one reader of the trust: this layer calls it, and so does the test of an exempt peer that
/// the binary gives the accept loop of a door. Both read the same `Live`, but each takes its own
/// snapshot, so one request at the moment of a commit can meet two generations. The next request
/// reads the new one. The plan had the binary store a copy of the list at each commit, a second
/// copy that could disagree with this layer for longer. Found by review.
pub fn trusts(node: &settings::Node, peer: std::net::IpAddr) -> bool {
    node.api_trust().allows(peer)
}

/// The layer of a door that makes the [`Remote`] of each request, outside the guard of the role,
/// which counts failed attempts under its client. The socket has none, and passes.
///
/// A peer in `api_trust` is a proxy, and the client is the last entry of the last field of
/// `api_client_header`: the proxy appends the address that it saw, so that entry is its own, and
/// the ones before it are the client's word. A proxy that names no single address answers 400
/// `proxy-header`, so a proxy set up wrong shows at once rather than as one user. Any other peer
/// is the client, and its header changes nothing. A request of a door with no
/// [`DoorPeer`] fails closed with 500.
pub async fn remote(
    axum::extract::State(state): axum::extract::State<crate::ApiState>,
    mut request: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    use axum::response::IntoResponse;
    if request.extensions().get::<Door>() == Some(&Door::Socket) {
        return next.run(request).await;
    }
    let Some(peer) = request
        .extensions()
        .get::<DoorPeer>()
        .copied()
        .map(DoorPeer::address)
    else {
        return no_peer().into_response();
    };
    // Never in the mapped form: the accept loop closed such a peer.
    let peer_ip = peer.ip();
    let node = state.live.snapshot();
    let trusted = trusts(&node.node, peer_ip);
    let client = if trusted {
        let name = node.node.api_client_header();
        match named_client(request.headers(), name) {
            Some(client) => client,
            None => {
                // The answer goes back through the proxy to a client nobody knows yet, so the
                // address of the proxy and the name of the header go to the log instead.
                tracing::warn!(
                    %peer,
                    header = name,
                    "a proxy of api_trust named no single client, so its request is refused"
                );
                return Problem::new(
                    axum::http::StatusCode::BAD_REQUEST,
                    "proxy-header",
                    "The proxy named no single client",
                    "the proxy in front of this door has to name the address of one client in \
                     its client header",
                )
                .into_response();
            }
        }
    } else {
        peer_ip
    };
    request.extensions_mut().insert(Remote {
        peer,
        client: client.to_canonical(),
    });
    next.run(request).await
}

/// The client a proxy named: the last entry of the last field of `name`, one address alone, the
/// rule of DoH. An entry with a port, a name or brackets does
/// not count, and neither does the IPv4-compatible form `::192.0.2.1`, which no proxy writes.
pub fn named_client(headers: &axum::http::HeaderMap, name: &str) -> Option<std::net::IpAddr> {
    let field = headers.get_all(name).iter().next_back()?;
    let entry = field.to_str().ok()?.rsplit(',').next()?.trim();
    let address: std::net::IpAddr = entry.parse().ok()?;
    if dns_proto::ip_net::embeds_ipv4_address(address.to_canonical()) {
        return None;
    }
    Some(address)
}

/// What a route needs from the caller.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Needs {
    /// No credential.
    Open,
    /// A credential whose account has the right to this level of this section.
    Right(Section, Level),
    /// A credential whose account can view one zone at least. The handler gives the zones that it can
    /// view.
    Zones,
    /// This level on the zone that the path names, by a right on the section `zones` or on that zone.
    /// The guard asks for the zone before it reads the body, and the handler asks again.
    Zone(Level),
    /// This level on the section `zones`, for a route that names one zone in its path. A right on that
    /// zone is not enough, but it says whether the caller hears that the zone is there.
    OfZone(Level),
    /// A credential whose account has the role `admin`, of its own or from a group. No right gives
    /// it.
    Admin,
    /// A credential of any role, for its own credentials. The handler checks whose they are.
    Own,
}

impl Needs {
    /// The right to read `section`.
    pub const fn view(section: Section) -> Self {
        Self::right(section, Level::View)
    }

    /// The right to change `section`.
    pub const fn modify(section: Section) -> Self {
        Self::right(section, Level::Modify)
    }

    /// The right to delete in `section`.
    pub const fn delete(section: Section) -> Self {
        Self::right(section, Level::Delete)
    }

    /// The right to `level` of `section`. A pair that the section does not have stops the build of
    /// the table of the routes, because nobody could ever call such a route.
    const fn right(section: Section, level: Level) -> Self {
        assert!(section.has(level), "the section does not have this level");
        Self::Right(section, level)
    }

    /// What is missing where the caller does not have it, in fixed words: for the detail of the
    /// refusal and for the log. Nothing of a request is in it.
    pub(crate) fn missing(self) -> String {
        match self {
            Self::Right(section, level) => {
                format!("the right `{}` on `{}`", level.label(), section.label())
            }
            Self::Zones => Self::view(Section::Zones).missing(),
            Self::Zone(level) | Self::OfZone(level) => Self::Right(Section::Zones, level).missing(),
            Self::Admin => String::from("the role `admin`"),
            Self::Open | Self::Own => String::from("nothing"),
        }
    }
}

/// Whether the kernel's word on the socket counts for a route, and by which rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SocketWord {
    /// Only a credential counts.
    Refused,
    /// The word counts where no credential arrived.
    Counts,
    /// The rule of the override of the signing, [`crate::signing_override::override_caller`], which
    /// the handlers of its two routes ask too.
    Override,
}

impl SocketWord {
    const fn of(counts: bool) -> Self {
        if counts { Self::Counts } else { Self::Refused }
    }

    /// Whether the word can stand for a caller here.
    pub const fn counts(self) -> bool {
        !matches!(self, Self::Refused)
    }
}

/// One operation of the API: a method on a path template.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Route {
    /// The method. `GET` stands for `HEAD` as well, because axum answers `HEAD` wherever it
    /// answers `GET`, and the OpenAPI document names `GET` alone.
    pub method: Method,
    /// The path template, as the OpenAPI document writes it, such as `/api/zones/{id}`.
    pub path: &'static str,
    /// What the caller needs.
    pub needs: Needs,
    /// Whether the kernel's word on the socket counts for this route. It counts only on a route
    /// that a command of the command line needs. Over TCP only the role counts. A row changes with
    /// the check of its handler, in the same commit.
    pub socket: SocketWord,
    /// Whether the socket alone serves the route, so that a door of the network answers 404.
    pub socket_alone: bool,
    /// The most body, in bytes, that the route reads. Zero for a route that reads none.
    pub body: usize,
    /// Whether the body holds a secret, such as a password or a code. The guard then wipes each buffer that it made
    /// for the body: an outgrown one as the buffer grows, and the last one at the drop of its last handle. The
    /// handler of such a row takes its body as [`SecretBytes`].
    pub wiped: bool,
    /// Whether a session alone calls the route: a person who then shows a proof. The guard refuses an API
    /// token before it reads the body, so nothing that a token sends is looked at.
    pub session_alone: bool,
    /// Whether the route takes the proof of a person in the header `Tadoru-Proof`
    /// ([`crate::proof_header`]). The guard takes the header out of each request, and refuses it here where
    /// this is `false`.
    pub header_proof: bool,
    /// Whether the route serves a session that has to turn a second factor on first. Each other row that asks for
    /// a caller refuses such a session.
    pub enrolls: bool,
    /// Where the audit has a row of what the route does.
    pub ledger: Ledger,
}

/// The ledger that holds what a route changed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ledger {
    /// None, and why.
    None(&'static str),
    /// The commands of the configuration and of the zones.
    Commands,
    /// The changes of the accounts, in the transaction of each.
    Accounts,
    /// The logins and the logouts, in the transaction of each.
    Sessions,
    /// The acts that are no command, with the action of the route. A switch that goes both ways
    /// names one of the two.
    Acts(ActAction),
    /// The overrides of the signing, each before its act.
    Overrides,
}

/// The most body of a change of the configuration: a file of text, or an object of settings.
const SETTINGS_BODY: usize = 1024 * 1024;

/// The most body of a change of `blocking.toml` or `clients.toml`, and of their checks: the bound
/// of one file of the configuration, which a valid file of lists can fill with its entries.
/// `server.toml` and `node.toml` keep [`SETTINGS_BODY`]. The cast is exact: the bound is 4 MiB,
/// and a `usize` holds it on every target that the server builds for.
#[allow(clippy::cast_possible_truncation)]
const LISTS_BODY: usize = settings::MAX_FILE_BYTES as usize;

/// The most body of a change of `sign-in.toml`: its largest valid file as an ordinary encoder of JSON writes it, with
/// room to spare. An encoder that writes each character as an escape can pass it.
const SIGN_IN_BODY: usize = 64 * 1024;

/// The most body of a change of the map of the groups: 256 names of 1,024 octets, also where the encoder escapes each
/// character that is not ASCII, with the words around them.
pub(crate) const GROUP_MAP_BODY: usize = 1024 * 1024;

/// The most body of a small change, such as a login or a refresh.
pub(crate) const SMALL_BODY: usize = 16 * 1024;

/// The most body of the removal of a second factor. It has room for the longest password that a login takes with a
/// code of the phone, beside a recovery code, which is longer. So a person whose phone is lost gets through.
pub(crate) const REMOVAL_BODY: usize = SMALL_BODY + 1024;

/// The bound of a set of rights: 1,000 zones, each a name of up to 900 bytes with its escapes doubled by
/// JSON, and the words around them.
pub(crate) const RIGHTS_BODY: usize = 2 * 1024 * 1024;

/// The most body of the import of a zone: one master file.
const IMPORT_BODY: usize = crate::IMPORT_BODY;

/// The most body of a change of records: 1 MiB, past which the route answers 413 before it reads a
/// line.
const RECORDS_BODY: usize = 1024 * 1024;

/// The most body of the creation of a TSIG key: its name, its algorithm and one form of a secret of
/// 512 octets, with room to spare.
pub(crate) const KEY_BODY: usize = 4 * 1024;

const fn read(path: &'static str, needs: Needs, socket: bool) -> Route {
    Route {
        method: Method::GET,
        path,
        needs,
        socket: SocketWord::of(socket),
        socket_alone: false,
        body: 0,
        wiped: false,
        session_alone: false,
        header_proof: false,
        enrolls: false,
        ledger: Ledger::None("a read"),
    }
}

/// A read that the router of the socket alone has.
const fn socket_read(path: &'static str, needs: Needs) -> Route {
    Route {
        method: Method::GET,
        path,
        needs,
        socket: SocketWord::Counts,
        socket_alone: true,
        body: 0,
        wiped: false,
        session_alone: false,
        header_proof: false,
        enrolls: false,
        ledger: Ledger::None("a read"),
    }
}

const fn change(
    method: Method,
    path: &'static str,
    needs: Needs,
    socket: bool,
    body: usize,
    ledger: Ledger,
) -> Route {
    Route {
        method,
        path,
        needs,
        socket: SocketWord::of(socket),
        socket_alone: false,
        body,
        wiped: false,
        session_alone: false,
        header_proof: false,
        enrolls: false,
        ledger,
    }
}

/// A request of the override of the signing: for an admin, or for the kernel's word on the socket by
/// the rule of these requests.
const fn signing_override(path: &'static str, ledger: Ledger) -> Route {
    Route {
        method: Method::POST,
        path,
        needs: Needs::Admin,
        socket: SocketWord::Override,
        socket_alone: false,
        body: SMALL_BODY,
        wiped: false,
        session_alone: false,
        header_proof: false,
        enrolls: false,
        ledger,
    }
}

/// A change whose body holds a secret: [`Route::wiped`].
const fn secret_change(
    method: Method,
    path: &'static str,
    needs: Needs,
    socket: bool,
    body: usize,
    ledger: Ledger,
) -> Route {
    Route {
        method,
        path,
        needs,
        socket: SocketWord::of(socket),
        socket_alone: false,
        body,
        wiped: true,
        session_alone: false,
        header_proof: false,
        enrolls: false,
        ledger,
    }
}

/// A change that a person makes with a proof: [`Route::session_alone`]. The body has the password, and with a
/// second factor a code, so it is wiped. The word of the kernel never serves it, because it names no person.
const fn person_change(
    method: Method,
    path: &'static str,
    needs: Needs,
    body: usize,
    ledger: Ledger,
) -> Route {
    Route {
        method,
        path,
        needs,
        socket: SocketWord::Refused,
        socket_alone: false,
        body,
        wiped: true,
        session_alone: true,
        header_proof: false,
        enrolls: false,
        ledger,
    }
}

impl Route {
    /// The route, with a proof in the header `Tadoru-Proof` where its change needs one.
    const fn with_header_proof(mut self) -> Self {
        self.header_proof = true;
        self
    }
}

/// `route`, open to a session that has to turn a second factor on first: [`Route::enrolls`]. It is for what such a
/// person needs for that, and for the end of the session.
const fn enrolling(mut route: Route) -> Route {
    route.enrolls = true;
    route
}

/// Every operation of the API, with what it needs. A test holds it to the operations of the
/// OpenAPI document in both directions, so a method added to the router without a row fails.
pub const ROUTES: &[Route] = &[
    // The open routes.
    read("/api/health", Needs::Open, false),
    read("/api/openapi.json", Needs::Open, false),
    read("/api/setup", Needs::Open, false),
    secret_change(
        Method::POST,
        "/api/setup",
        Needs::Open,
        false,
        SMALL_BODY,
        Ledger::Accounts,
    ),
    secret_change(
        Method::POST,
        "/api/session",
        Needs::Open,
        false,
        SMALL_BODY,
        Ledger::Sessions,
    ),
    // The reads.
    read("/api/server", Needs::view(Section::Resolver), true),
    read("/api/node", Needs::view(Section::Node), true),
    read("/api/blocking", Needs::view(Section::Blocking), true),
    read("/api/sign-in-settings", Needs::Admin, false),
    read("/api/sign-in-settings/groups", Needs::Admin, false),
    read("/api/revisions", Needs::view(Section::History), true),
    read("/api/audit", Needs::view(Section::History), true),
    read(
        "/api/audit/{ledger}/{row}",
        Needs::view(Section::History),
        true,
    ),
    read(
        "/api/revisions/{revision}/difference",
        Needs::view(Section::History),
        true,
    ),
    read(
        "/api/revisions/{revision}/changes",
        Needs::view(Section::History),
        true,
    ),
    // No socket: no command of the command line reads the table of known lists.
    read(
        "/api/blocking/catalog",
        Needs::view(Section::Blocking),
        false,
    ),
    // No socket, as the catalog of lists: `in_use` is for the console picker.
    read(
        "/api/forwarders/catalog",
        Needs::view(Section::Resolver),
        false,
    ),
    read(
        "/api/blocking/sources",
        Needs::view(Section::Blocking),
        true,
    ),
    // No socket: no command of the command line reads a list file.
    read(
        crate::list_upload::route::PATH,
        Needs::view(Section::Blocking),
        false,
    ),
    read("/api/blocking/state", Needs::view(Section::Blocking), true),
    // No socket: no command of the command line searches.
    read(
        "/api/blocking/search",
        Needs::view(Section::Blocking),
        false,
    ),
    // No socket: the offline `tadoru blocklist export` reads the config root.
    read(
        crate::list_import::export::PATH,
        Needs::view(Section::Blocking),
        false,
    ),
    read("/api/cache", Needs::view(Section::Cache), true),
    // No socket: no command of the command line searches the cached names.
    read("/api/cache/names", Needs::view(Section::Cache), false),
    read("/api/zones", Needs::Zones, true),
    read("/api/zones/{id}", Needs::Zone(Level::View), true),
    read("/api/zones/{id}/records", Needs::Zone(Level::View), true),
    read("/api/zones/{id}/export", Needs::Zone(Level::View), true),
    read("/api/zones/{id}/signing", Needs::Zone(Level::View), true),
    read("/api/clients", Needs::view(Section::Clients), true),
    read("/api/queries", Needs::view(Section::Queries), false),
    read("/api/stats/hourly", Needs::view(Section::Queries), false),
    read("/api/stats/top", Needs::view(Section::Queries), false),
    read(
        "/api/stats/top-blocked",
        Needs::view(Section::Queries),
        false,
    ),
    read("/api/stats/latency", Needs::view(Section::Queries), false),
    read("/api/stats/upstreams", Needs::view(Section::Queries), false),
    // The recent lines of the log hold the names of accounts, the addresses of clients and the
    // paths of files, so they need an operator, and the socket's word proves nobody.
    read("/api/logs", Needs::view(Section::Logs), false),
    // The counters and the places of the warnings and errors, for `tadoru debug-bundle`. No door of the
    // network has it, because the counters name upstreams, zones and groups.
    socket_read(crate::debug_report::PATH, Needs::view(Section::Logs)),
    read("/api/info", Needs::view(Section::Node), false),
    enrolling(read("/api/session", Needs::Own, false)),
    read("/api/tokens", Needs::Own, false),
    read("/api/sessions", Needs::Own, false),
    read("/api/accounts", Needs::Admin, false),
    read("/api/accounts/history", Needs::Admin, false),
    read("/api/accounts/{account}/rights", Needs::Own, false),
    read("/api/account-groups", Needs::Admin, false),
    // The changes.
    change(
        Method::PATCH,
        "/api/server",
        Needs::modify(Section::Resolver),
        true,
        SETTINGS_BODY,
        Ledger::Commands,
    ),
    change(
        Method::PUT,
        "/api/server",
        Needs::modify(Section::Resolver),
        true,
        SETTINGS_BODY,
        Ledger::Commands,
    ),
    change(
        Method::PATCH,
        "/api/node",
        Needs::modify(Section::Node),
        true,
        SETTINGS_BODY,
        Ledger::Commands,
    )
    .with_header_proof(),
    change(
        Method::PUT,
        "/api/node",
        Needs::modify(Section::Node),
        true,
        SETTINGS_BODY,
        Ledger::Commands,
    )
    .with_header_proof(),
    person_change(
        Method::PATCH,
        "/api/sign-in-settings",
        Needs::Admin,
        SIGN_IN_BODY,
        Ledger::Commands,
    )
    .with_header_proof(),
    person_change(
        Method::PUT,
        "/api/sign-in-settings/groups",
        Needs::Admin,
        GROUP_MAP_BODY,
        Ledger::Accounts,
    ),
    change(
        Method::PATCH,
        "/api/blocking",
        Needs::modify(Section::Blocking),
        true,
        LISTS_BODY,
        Ledger::Commands,
    ),
    change(
        Method::PUT,
        "/api/blocking",
        Needs::modify(Section::Blocking),
        true,
        LISTS_BODY,
        Ledger::Commands,
    ),
    change(
        Method::PATCH,
        "/api/clients",
        Needs::modify(Section::Clients),
        true,
        LISTS_BODY,
        Ledger::Commands,
    ),
    change(
        Method::PUT,
        "/api/clients",
        Needs::modify(Section::Clients),
        true,
        LISTS_BODY,
        Ledger::Commands,
    ),
    change(
        Method::POST,
        "/api/server/check",
        Needs::modify(Section::Resolver),
        true,
        SETTINGS_BODY,
        Ledger::None("a dry run, which changes nothing"),
    ),
    change(
        Method::POST,
        "/api/node/check",
        Needs::modify(Section::Node),
        true,
        SETTINGS_BODY,
        Ledger::None("a dry run, which changes nothing"),
    ),
    change(
        Method::POST,
        "/api/blocking/check",
        Needs::modify(Section::Blocking),
        true,
        LISTS_BODY,
        Ledger::None("a dry run, which changes nothing"),
    ),
    change(
        Method::POST,
        "/api/clients/check",
        Needs::modify(Section::Clients),
        true,
        LISTS_BODY,
        Ledger::None("a dry run, which changes nothing"),
    ),
    change(
        Method::POST,
        "/api/revisions/{revision}/rollback",
        Needs::modify(Section::History),
        true,
        SMALL_BODY,
        Ledger::Commands,
    )
    .with_header_proof(),
    change(
        Method::POST,
        "/api/blocking/sources/{id}/refresh",
        Needs::modify(Section::Blocking),
        true,
        SMALL_BODY,
        Ledger::Acts(ActAction::ListRefresh),
    ),
    change(
        Method::POST,
        "/api/blocking/sources/{id}/accept",
        Needs::modify(Section::Blocking),
        true,
        SMALL_BODY,
        Ledger::Acts(ActAction::ListAccept),
    ),
    // Not on the socket's word: no command of the command line asks for it.
    change(
        Method::POST,
        "/api/blocking/refresh",
        Needs::modify(Section::Blocking),
        false,
        SMALL_BODY,
        Ledger::Acts(ActAction::ListRefresh),
    ),
    change(
        Method::PUT,
        "/api/blocking/state",
        Needs::modify(Section::Blocking),
        true,
        SMALL_BODY,
        Ledger::Acts(ActAction::BlockingOff),
    ),
    // No socket: no command of the command line uploads a list.
    change(
        Method::PUT,
        crate::list_upload::route::PATH,
        Needs::modify(Section::Blocking),
        false,
        crate::list_upload::route::UPLOAD_BODY,
        Ledger::Commands,
    ),
    // The socket: `tadoru blocklist import` sends it. The bound of `blocking.toml`.
    change(
        Method::POST,
        crate::list_import::PATH,
        Needs::modify(Section::Blocking),
        true,
        LISTS_BODY,
        Ledger::Commands,
    ),
    // No socket: no command of the command line deletes a list.
    change(
        Method::DELETE,
        crate::list_upload::route::PATH,
        Needs::modify(Section::Blocking),
        false,
        SMALL_BODY,
        Ledger::Commands,
    ),
    change(
        Method::POST,
        "/api/cache/flush",
        Needs::modify(Section::Cache),
        true,
        SMALL_BODY,
        Ledger::Acts(ActAction::CacheFlush),
    ),
    change(
        Method::POST,
        "/api/zones",
        Needs::modify(Section::Zones),
        true,
        SMALL_BODY,
        Ledger::Commands,
    ),
    change(
        Method::PATCH,
        "/api/zones/{id}",
        Needs::OfZone(Level::Modify),
        true,
        SETTINGS_BODY,
        Ledger::Commands,
    ),
    // No socket: no command of the command line checks a change of a zone. The body of the
    // `PATCH`.
    change(
        Method::POST,
        "/api/zones/{id}/check",
        Needs::OfZone(Level::Modify),
        false,
        SETTINGS_BODY,
        Ledger::None("a dry run, which changes nothing"),
    ),
    change(
        Method::DELETE,
        "/api/zones/{id}",
        Needs::Zone(Level::Delete),
        true,
        SMALL_BODY,
        Ledger::Commands,
    ),
    change(
        Method::PUT,
        "/api/zones/{id}/import",
        Needs::Zone(Level::Modify),
        true,
        IMPORT_BODY,
        Ledger::Commands,
    ),
    change(
        Method::POST,
        "/api/zones/{id}/records",
        Needs::Zone(Level::Modify),
        true,
        RECORDS_BODY,
        Ledger::Commands,
    ),
    change(
        Method::POST,
        "/api/zones/{id}/records/import",
        Needs::Zone(Level::Modify),
        true,
        RECORDS_BODY,
        Ledger::Commands,
    ),
    // An admin where a key file leaves its place, which the handler asks for.
    change(
        Method::PUT,
        "/api/zones/{id}/signing",
        Needs::OfZone(Level::Modify),
        true,
        SMALL_BODY,
        Ledger::Commands,
    ),
    // An admin where the parent zone names the key, which the config manager asks for under its lock.
    change(
        Method::POST,
        "/api/zones/{id}/signing/rollover",
        Needs::OfZone(Level::Modify),
        true,
        SMALL_BODY,
        Ledger::Commands,
    ),
    change(
        Method::POST,
        "/api/zones/{id}/signing/rollover/finish",
        Needs::OfZone(Level::Modify),
        true,
        SMALL_BODY,
        Ledger::Overrides,
    ),
    change(
        Method::POST,
        "/api/zones/{id}/signing/rollover/cancel",
        Needs::OfZone(Level::Modify),
        true,
        SMALL_BODY,
        Ledger::Overrides,
    ),
    change(
        Method::POST,
        "/api/zones/{id}/signing/rollover/confirm",
        Needs::OfZone(Level::Modify),
        true,
        SMALL_BODY,
        Ledger::Overrides,
    ),
    // The body is a private key. The word of the kernel serves it, and the handler takes no other
    // caller.
    Route {
        method: Method::POST,
        path: crate::zone_signing::import::PATH,
        needs: Needs::Admin,
        socket: SocketWord::Override,
        socket_alone: true,
        body: config::KeyImport::MAX_OCTETS,
        wiped: true,
        session_alone: false,
        header_proof: false,
        enrolls: false,
        ledger: Ledger::Commands,
    },
    change(
        Method::POST,
        "/api/zones/{id}/freeze",
        Needs::Zone(Level::Modify),
        true,
        SMALL_BODY,
        Ledger::Commands,
    ),
    change(
        Method::POST,
        "/api/zones/{id}/thaw",
        Needs::Zone(Level::Modify),
        true,
        SMALL_BODY,
        Ledger::Commands,
    ),
    change(
        Method::POST,
        "/api/zones/{id}/checkpoint",
        Needs::Zone(Level::Modify),
        true,
        SMALL_BODY,
        Ledger::Commands,
    ),
    change(
        Method::POST,
        "/api/zones/{id}/convert",
        Needs::OfZone(Level::Modify),
        true,
        SMALL_BODY,
        Ledger::Commands,
    ),
    change(
        Method::POST,
        "/api/zones/{id}/convert/check",
        Needs::OfZone(Level::Modify),
        true,
        SMALL_BODY,
        Ledger::None("a dry run, which changes nothing"),
    ),
    change(
        Method::POST,
        "/api/zones/{id}/refresh",
        Needs::Zone(Level::Modify),
        true,
        SMALL_BODY,
        Ledger::Acts(ActAction::ZoneRefresh),
    ),
    change(
        Method::POST,
        "/api/zones/{id}/catalog/release",
        Needs::OfZone(Level::Modify),
        true,
        SMALL_BODY,
        Ledger::Commands,
    ),
    change(
        Method::POST,
        "/api/zone-clock/resume",
        Needs::modify(Section::Zones),
        true,
        SMALL_BODY,
        Ledger::Acts(ActAction::ClockResume),
    ),
    signing_override(
        crate::signing_override::CHECK_PATH,
        Ledger::None("a preview, which changes nothing"),
    ),
    signing_override(crate::signing_override::PATH, Ledger::Overrides),
    change(
        Method::POST,
        "/api/queries/redact",
        Needs::delete(Section::Queries),
        false,
        SMALL_BODY,
        Ledger::Acts(ActAction::LogRedact),
    ),
    // No socket: no command of the command line asks a server, and the kernel's word proves no
    // caller for a power of an operator.
    change(
        Method::POST,
        crate::dns_client::PATH,
        Needs::modify(Section::DnsClient),
        false,
        SMALL_BODY,
        Ledger::None("a query of a person, as each query that the server answers"),
    ),
    // The secrets of the node, the ones that all nodes share, and the TSIG keys. The socket's word
    // counts for all of them: its two uids can write `secrets/` on the disk already. The two
    // changes of a secret of the node, the change of the PKCS #12 file, the list and the two
    // changes at `/api/secrets`, the two changes of a TSIG key and the make of the client identity
    // of transfers are the only rows of an admin that take it, and a test holds the table to that.
    // The `DELETE` of a shared secret reads no body. Each other `DELETE` keeps a limit, and the
    // guard reads and drops what it sends.
    read("/api/node/secrets", Needs::modify(Section::Node), true),
    secret_change(
        Method::PUT,
        "/api/node/secrets/{name}",
        Needs::Admin,
        true,
        SMALL_BODY,
        Ledger::Acts(ActAction::SecretSet),
    ),
    change(
        Method::DELETE,
        "/api/node/secrets/{name}",
        Needs::Admin,
        true,
        SMALL_BODY,
        Ledger::Acts(ActAction::SecretClear),
    ),
    secret_change(
        Method::PUT,
        "/api/node/pkcs12",
        Needs::Admin,
        true,
        SMALL_BODY,
        Ledger::Commands,
    ),
    read("/api/secrets", Needs::Admin, true),
    secret_change(
        Method::PUT,
        "/api/secrets/{name}",
        Needs::Admin,
        true,
        SMALL_BODY,
        Ledger::Acts(ActAction::SecretSet),
    ),
    change(
        Method::DELETE,
        "/api/secrets/{name}",
        Needs::Admin,
        true,
        0,
        Ledger::Acts(ActAction::SecretClear),
    ),
    read("/api/tsig-keys", Needs::modify(Section::Node), true),
    secret_change(
        Method::POST,
        "/api/tsig-keys",
        Needs::Admin,
        true,
        KEY_BODY,
        Ledger::Acts(ActAction::TsigAdd),
    ),
    change(
        Method::DELETE,
        "/api/tsig-keys/{name}",
        Needs::Admin,
        true,
        SMALL_BODY,
        Ledger::Acts(ActAction::TsigRemove),
    ),
    // The client identity of transfers. The socket's word counts for both rows: its two uids can
    // write `pki/transfer-client/` on the disk already. The make is the sixth row of an admin that
    // takes the socket, and a test holds the table to that. Its body holds no secret.
    read(
        crate::transfer_identity::PATH,
        Needs::modify(Section::Node),
        true,
    ),
    change(
        Method::POST,
        crate::transfer_identity::PATH,
        Needs::Admin,
        true,
        SMALL_BODY,
        Ledger::Acts(ActAction::TransferIdentity),
    ),
    secret_change(
        Method::POST,
        "/api/accounts",
        Needs::Admin,
        false,
        SMALL_BODY,
        Ledger::Accounts,
    ),
    secret_change(
        Method::PATCH,
        "/api/accounts/{account}",
        Needs::Admin,
        false,
        SMALL_BODY,
        Ledger::Accounts,
    ),
    change(
        Method::DELETE,
        "/api/accounts/{account}",
        Needs::Admin,
        false,
        SMALL_BODY,
        Ledger::Accounts,
    ),
    secret_change(
        Method::POST,
        "/api/account-groups",
        Needs::Admin,
        false,
        SMALL_BODY,
        Ledger::Accounts,
    ),
    secret_change(
        Method::PATCH,
        "/api/account-groups/{group}",
        Needs::Admin,
        false,
        SMALL_BODY,
        Ledger::Accounts,
    ),
    change(
        Method::DELETE,
        "/api/account-groups/{group}",
        Needs::Admin,
        false,
        SMALL_BODY,
        Ledger::Accounts,
    ),
    secret_change(
        Method::PUT,
        "/api/account-groups/{group}/members/{account}",
        Needs::Admin,
        false,
        SMALL_BODY,
        Ledger::Accounts,
    ),
    change(
        Method::DELETE,
        "/api/account-groups/{group}/members/{account}",
        Needs::Admin,
        false,
        SMALL_BODY,
        Ledger::Accounts,
    ),
    change(
        Method::PUT,
        "/api/account-groups/{group}/rights",
        Needs::Admin,
        false,
        RIGHTS_BODY,
        Ledger::Accounts,
    ),
    change(
        Method::PUT,
        "/api/accounts/{account}/rights",
        Needs::Admin,
        false,
        RIGHTS_BODY,
        Ledger::Accounts,
    ),
    secret_change(
        Method::PUT,
        "/api/accounts/{account}/password",
        Needs::Own,
        false,
        SMALL_BODY,
        Ledger::Accounts,
    ),
    enrolling(change(
        Method::DELETE,
        "/api/session",
        Needs::Own,
        false,
        SMALL_BODY,
        Ledger::Sessions,
    )),
    change(
        Method::DELETE,
        "/api/sessions/{id}",
        Needs::Own,
        false,
        SMALL_BODY,
        Ledger::Sessions,
    ),
    change(
        Method::DELETE,
        "/api/accounts/{account}/sessions",
        Needs::Own,
        false,
        SMALL_BODY,
        Ledger::Sessions,
    ),
    person_change(
        Method::POST,
        "/api/tokens",
        Needs::Own,
        SMALL_BODY,
        Ledger::Accounts,
    ),
    person_change(
        Method::POST,
        "/api/accounts/{account}/tokens",
        Needs::Admin,
        SMALL_BODY,
        Ledger::Accounts,
    ),
    person_change(
        Method::POST,
        "/api/accounts/{account}/recovery-codes",
        Needs::Own,
        SMALL_BODY,
        Ledger::Accounts,
    ),
    enrolling(person_change(
        Method::POST,
        "/api/accounts/{account}/totp",
        Needs::Own,
        SMALL_BODY,
        Ledger::None("a seed that waits for its first code changes nothing for the account"),
    )),
    enrolling(person_change(
        Method::PUT,
        "/api/accounts/{account}/totp",
        Needs::Own,
        SMALL_BODY,
        Ledger::Accounts,
    )),
    // An administrator takes the one of another account away, which the handler asks for before it reads.
    person_change(
        Method::DELETE,
        "/api/accounts/{account}/totp",
        Needs::Own,
        REMOVAL_BODY,
        Ledger::Accounts,
    ),
    change(
        Method::DELETE,
        "/api/tokens/{token}",
        Needs::Own,
        false,
        SMALL_BODY,
        Ledger::Accounts,
    ),
];

/// The row of `method` on the path `template`. A `GET` row stands for `HEAD` as well.
pub fn row(method: &Method, template: &str) -> Option<&'static Route> {
    let method = if method == Method::HEAD {
        &Method::GET
    } else {
        method
    };
    // The probe of the tests, which answers the door of its request, is open.
    #[cfg(test)]
    if template == "/api/door" && method == Method::GET {
        return Some(&Route {
            method: Method::GET,
            path: "/api/door",
            needs: Needs::Open,
            socket: SocketWord::Refused,
            socket_alone: false,
            body: 0,
            wiped: false,
            session_alone: false,
            header_proof: false,
            enrolls: false,
            ledger: Ledger::None("a route of a test"),
        });
    }
    ROUTES
        .iter()
        .find(|route| route.path == template && route.method == *method)
}

/// When the guard of the role met the request: the head of the request, as a handler counts its
/// deadline from it.
#[derive(Debug, Clone, Copy)]
pub struct Arrived(pub tokio::time::Instant);

/// The guard of the need.
///
/// A `route_layer`, so it runs after a route matched and before the extractors of its handler, and
/// it reads no body. It finds the row of the matched template and method. An open row passes. For a
/// protected row, it proves the caller from the headers and checks the need of the row: no
/// credential, or one that proves nobody, is 401, too many failures are 429, and a caller without
/// what the row needs is 403. So is an API token on a row that takes a session alone, and, before the need is
/// checked, a session that has to turn a second factor on first, on each row but those of [`Route::enrolls`]. On the socket,
/// the kernel's word counts for a row that takes it, where no credential arrived, as a rule of the
/// guard: a credential that arrives wins. The handler keeps its own check.
pub async fn role(
    axum::extract::State(state): axum::extract::State<crate::ApiState>,
    mut request: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    use axum::response::IntoResponse;
    // Before anything else, so nothing past this line can log the header, hash it or store it.
    let shown = crate::proof_header::take_out(request.headers_mut());
    // The head of the request, before the proof of the caller, for a route whose one deadline
    // counts from it.
    request
        .extensions_mut()
        .insert(Arrived(tokio::time::Instant::now()));
    // What the row needs, for the check of the handler ([`Client`]).
    let asked = request
        .extensions()
        .get::<axum::extract::MatchedPath>()
        .and_then(|matched| row(request.method(), matched.as_str()))
        .map(|route| (route.needs, Enrolls(route.enrolls), route.header_proof));
    let takes = asked.is_some_and(|(_, _, header_proof)| header_proof);
    if let Some((needs, enrolls, _)) = asked {
        request.extensions_mut().insert(needs);
        request.extensions_mut().insert(enrolls);
    }
    #[cfg(test)]
    crate::list_upload::route::hooks::proving(request.uri().path()).await;
    #[cfg(test)]
    crate::dns_client::route::hooks::proving(request.headers()).await;
    // One budget for the reads of the store of this request, the guard's and the handler's, so
    // the body and the change keep their room in `REQUEST_TIMEOUT`.
    let budget = state.auth_reads.budget();
    crate::auth::with_budget(budget, async move {
        let zone = zone_of(&mut request).await;
        let admitted = match admit(&request) {
            Ok(Admission::Open) => Ok(None),
            Ok(Admission::Prove(asked)) => asked.proved(&state, zone).await,
            Err(problem) => Err(problem),
        };
        let judged = match admitted {
            Ok(judged) => judged,
            Err(problem) => return problem.into_response(),
        };
        // After the proof of the caller, so who proved nothing hears the 401 of each route.
        match shown.read(takes) {
            Ok(Some(proof)) => {
                request.extensions_mut().insert(proof);
            }
            Ok(None) => {}
            Err(problem) => return problem.into_response(),
        }
        let answer = next.run(request).await;
        // The zone can have got another name while the request ran. Then a refusal for a missing right
        // comes from a zone that this caller cannot view, and has to say what an absent one says.
        match judged {
            Some((caller, id, need)) if answer.status() == axum::http::StatusCode::FORBIDDEN => {
                caller
                    .zone(&state, &id, need)
                    .map_or_else(IntoResponse::into_response, |()| answer)
            }
            _ => answer,
        }
    })
    .await
}

/// What the guard of the role does with a request, from its head alone.
enum Admission {
    /// An open row, or the kernel's word on the socket for a row that takes it.
    Open,
    /// A protected row: the caller is proved from these, and the role checked.
    Prove(Asked),
}

/// What the proof of the caller of a protected row needs, taken from the request, so no borrow of
/// the request is held while the store is read.
struct Asked {
    headers: axum::http::HeaderMap,
    address: Option<std::net::IpAddr>,
    changes: crate::auth::Changes,
    needs: Needs,
    /// [`Route::session_alone`].
    session_alone: bool,
    /// [`Route::enrolls`].
    enrolls: bool,
    /// Whether the request is an import that makes a zone, which a right on one zone never covers.
    makes: bool,
}

/// The caller that the guard asked for a zone, the zone, and what it needs of it.
type Judged = (crate::auth::Caller, zone::ZoneId, Needs);

impl Asked {
    /// Prove the caller, off the workers of the runtime, and check the need of the row.
    /// `zone` is the zone that the path names, for a row of one zone.
    async fn proved(
        self,
        state: &crate::ApiState,
        zone: Option<Result<zone::ZoneId, Problem>>,
    ) -> Result<Option<Judged>, Problem> {
        let (caller, _) = crate::auth::prove(
            state,
            &self.headers,
            self.address,
            crate::routes::now_seconds,
            self.changes,
        )
        .await?
        .through(state, self.enrolls)?;
        caller.has(state, self.needs)?;
        if self.session_alone {
            crate::routes::session_alone(&caller).inspect_err(|_| caller.gave_no_proof(state))?;
        }
        let (Needs::Zone(level) | Needs::OfZone(level)) = self.needs else {
            return Ok(None);
        };
        let every = Needs::right(Section::Zones, level);
        // The handler reads the id for a caller who has the right on every zone.
        if caller.covers(every) {
            return Ok(None);
        }
        if self.makes {
            return caller.has(state, every).map(|()| None);
        }
        // Before the body is read: a caller with no right on this zone takes no place of the bodies.
        let Some(id) = zone else {
            return Err(no_route_row());
        };
        let id = id?;
        caller.zone(state, &id, self.needs)?;
        Ok(Some((caller, id, self.needs)))
    }
}

/// Whether the role guard lets `request` through as it is, or what it proves first.
fn admit(request: &axum::extract::Request) -> Result<Admission, Problem> {
    let extensions = request.extensions();
    let Some(door) = extensions.get::<Door>().copied() else {
        return Err(no_door());
    };
    // Two values of the session cookie of the door are refused on every route, open or not, before
    // any read of the store: the login, a bearer token beside them, and health on the socket too.
    crate::auth::one_session_cookie(door, request.headers())?;
    let Some(route) = extensions
        .get::<axum::extract::MatchedPath>()
        .and_then(|matched| row(request.method(), matched.as_str()))
    else {
        // A route with no row is a defect of this table. Failing closed keeps it from serving
        // with no check.
        return Err(no_route_row());
    };
    if route.needs == Needs::Open {
        return Ok(Admission::Open);
    }
    let headers = request.headers();
    let local = extensions.get::<crate::Local>().copied();
    let stands = match route.socket {
        SocketWord::Refused => false,
        SocketWord::Counts => {
            !matches!(route.needs, Needs::Open | Needs::Own)
                && door == Door::Socket
                && local.is_some()
                && !crate::auth::presented(door, headers)
        }
        SocketWord::Override => {
            crate::signing_override::override_caller(Some(door), local, headers).is_some()
        }
    };
    if stands {
        // The kernel's word stands for an operator, who has each right, so it serves each row that
        // needs one. It serves a row of an admin only for the two changes of a secret of the node,
        // the change of the PKCS #12 file, the two changes of a TSIG key, the make of the client
        // identity of transfers, the two requests of the override of the signing and the import of a
        // signing key, which a test holds the table to. Never a row of one's own credentials, which has no account behind the
        // word.
        return Ok(Admission::Open);
    }
    let changes = if matches!(*request.method(), Method::GET | Method::HEAD) {
        crate::auth::Changes::No
    } else {
        crate::auth::Changes::Yes
    };
    Ok(Admission::Prove(Asked {
        headers: headers.clone(),
        address: extensions.get::<Remote>().map(|remote| remote.client),
        changes,
        needs: route.needs,
        session_alone: route.session_alone,
        enrolls: route.enrolls,
        makes: crate::zone_import::makes(route.path, request.uri().query()),
    }))
}

/// The id of the zone that the path of `request` names, for a route of one zone, read as its handler
/// reads it.
async fn zone_of(request: &mut axum::extract::Request) -> Option<Result<zone::ZoneId, Problem>> {
    use axum::RequestExt as _;
    let matched = request.extensions().get::<axum::extract::MatchedPath>()?;
    matched.as_str().strip_prefix("/api/zones/{id}")?;
    let path = request.extract_parts::<axum::extract::Path<String>>().await;
    Some(crate::zones::zone_id(path))
}

/// The budget of the bodies in flight of the open routes. A console path reads no body, so it
/// takes nothing from it.
pub const OPEN_BUDGET: usize = 4 * 1024 * 1024;

/// The budget of the bodies in flight of the protected routes, after the role check.
pub const PROTECTED_BUDGET: usize = 28 * 1024 * 1024;

/// How long a request waits for bytes from a budget before it answers 503.
const BUDGET_WAIT: std::time::Duration = std::time::Duration::from_secs(5);

/// How long a body has to arrive, from the head, the waits for the budget included, before it
/// answers 408.
pub(crate) const BODY_WAIT: std::time::Duration = std::time::Duration::from_secs(10);

/// How long a large body waits for the one before it, before it answers 503. A large body is one
/// that its row lets take more than half of its budget, so two of them never fit at once.
const LARGE_WAIT: std::time::Duration = std::time::Duration::from_secs(1);

/// The two budgets of request bodies in flight, in bytes.
///
/// A request takes the bytes of each part of its body from one of them as the part arrives, and
/// gives them back when the handler has its answer and the last task that holds the body, or a
/// copy of it, ends ([`Charge`]). So the bodies that the API reads, and hands to its handlers and
/// their tasks, never pass 32 MiB, and a stranger who fills the open budget leaves the protected
/// one whole. A head that sends no body takes nothing.
///
/// A large body, which its row lets take more than half of its budget, first takes the one place
/// of the large bodies, before it reads a byte. A second large body waits `LARGE_WAIT` for it,
/// then answers 503, so it never waits in the budget ahead of the small bodies behind it. Its
/// place and its bytes go back when the work that holds its text ends ([`Charge`]). Review found a
/// second import of 16 MiB waiting in the budget, and every protected body of every door waiting
/// behind it.
#[derive(Debug)]
pub struct Budgets {
    open: std::sync::Arc<tokio::sync::Semaphore>,
    protected: std::sync::Arc<tokio::sync::Semaphore>,
    large: std::sync::Arc<tokio::sync::Semaphore>,
    /// The place of the import of a signing key, of which one runs at a time.
    imports: std::sync::Arc<tokio::sync::Semaphore>,
    /// The keyed changes that run with a proof.
    running: std::sync::Arc<crate::changes_running::Running>,
}

impl Default for Budgets {
    fn default() -> Self {
        Self {
            open: std::sync::Arc::new(tokio::sync::Semaphore::new(OPEN_BUDGET)),
            protected: std::sync::Arc::new(tokio::sync::Semaphore::new(PROTECTED_BUDGET)),
            large: std::sync::Arc::new(tokio::sync::Semaphore::new(1)),
            imports: std::sync::Arc::new(tokio::sync::Semaphore::new(1)),
            running: std::sync::Arc::default(),
        }
    }
}

impl Budgets {
    /// The keyed changes that run with a proof.
    pub(crate) fn running(&self) -> &std::sync::Arc<crate::changes_running::Running> {
        &self.running
    }

    /// The place of an import of a signing key, or `None` where one runs. It bounds the load of RSA
    /// keys, which makes a signature each.
    pub(crate) fn import_place(&self) -> Option<tokio::sync::OwnedSemaphorePermit> {
        std::sync::Arc::clone(&self.imports)
            .try_acquire_owned()
            .ok()
    }

    /// The bytes of the protected budget that the bodies in flight hold now, with those that a task
    /// still holds past its answer ([`Charge`]).
    pub fn protected_in_flight(&self) -> usize {
        PROTECTED_BUDGET.saturating_sub(self.protected.available_permits())
    }

    /// The bytes left in the open budget and in the protected one, for a test.
    #[cfg(test)]
    pub(crate) fn left(&self) -> (usize, usize) {
        (
            self.open.available_permits(),
            self.protected.available_permits(),
        )
    }

    /// Whether the place of the large bodies is free, for a test.
    #[cfg(test)]
    pub(crate) fn large_free(&self) -> bool {
        self.large.available_permits() == 1
    }

    /// The place of the large bodies for a large answer, the read of a list file of 16 MiB. It
    /// waits 1 second at most, and never past `deadline`, as a large body does, and then answers
    /// `503 busy`.
    ///
    /// The answer takes no bytes of a budget, which count the bodies of requests. Its bound is the
    /// place: one large body or large answer is in flight at a time. The caller hands the charge to
    /// the bytes of its answer, so the place goes back when the last of those bytes is gone, not when
    /// the handler returns.
    pub(crate) async fn large_answer(
        &self,
        deadline: tokio::time::Instant,
    ) -> Result<std::sync::Arc<Charge>, Problem> {
        let waiting = deadline.min(tokio::time::Instant::now() + LARGE_WAIT);
        let taking = std::sync::Arc::clone(&self.large).acquire_owned();
        match tokio::time::timeout_at(waiting, taking).await {
            Ok(Ok(place)) => Ok(std::sync::Arc::new(Charge {
                _place: Some(place),
                _bytes: None,
            })),
            _ => Err(Problem::new(
                axum::http::StatusCode::SERVICE_UNAVAILABLE,
                "busy",
                "Another large body is in flight",
                "another large body or answer, an upload of a list, the import of a zone or the \
                 read of a list file, held the one place of the large bodies for 1 second. Nothing \
                 was read. Try again when it is done",
            )),
        }
    }
}

/// What a body holds: the bytes of its budget, and for a large body the place of the large bodies.
///
/// The guard of the body puts one in the extensions of the request, for every body it reads, and
/// keeps one of its own until the handler has its answer. A small body holds its bytes too, so a
/// handler that gives its text to a task that outlives the answer keeps them counted. Review found
/// the bytes of a small body given back before the handler ran, so seven imports of 4 MiB each
/// held their bodies while the budget called them free. A handler that gives the text of the body to a blocking task
/// gives the task a clone as well, so the place and the bytes stay taken until the last task that
/// holds the text ends, such as a change that the write path holds past its answer. Review found
/// a change that had answered `still-writing` holding its 16 MiB outside every budget.
#[derive(Debug)]
pub struct Charge {
    _place: Option<tokio::sync::OwnedSemaphorePermit>,
    _bytes: Option<tokio::sync::OwnedSemaphorePermit>,
}

#[cfg(test)]
impl Charge {
    /// A charge of the place of the large bodies of `budgets` and `bytes` of its protected budget,
    /// as the guard of a large body makes one, for a test of a task that holds it.
    pub(crate) fn for_test(budgets: &Budgets, bytes: u32) -> Option<std::sync::Arc<Self>> {
        let place = std::sync::Arc::clone(&budgets.large)
            .try_acquire_owned()
            .ok()?;
        let bytes = std::sync::Arc::clone(&budgets.protected)
            .try_acquire_many_owned(bytes)
            .ok()?;
        Some(std::sync::Arc::new(Self {
            _place: Some(place),
            _bytes: Some(bytes),
        }))
    }
}

/// The limits of a body.
///
/// A `route_layer` inside [`role`], so a protected request reaches it only with its role proved. A
/// route that reads no body passes, and its body stays unread. A declared `Content-Length` past
/// the limit of the row answers 413 at once. Otherwise this layer reads the body, one part at a
/// time, into one buffer. Each part takes its bytes from the budget of the row before it is kept,
/// or the request answers 503 where the budget stays full for 5 seconds. A declared length is
/// taken whole at the first part, so a body of 9 MiB holds 9 MiB, not the 16 MiB that doubling
/// its buffer would reach. Past the limit of the row it answers 413, and a body that is not whole
/// 10 seconds after the head answers 408. The handler gets the body whole, with its [`Charge`],
/// and the bytes go back when the handler has its answer and the last task that holds a clone of
/// the charge ends. A large body takes its place first, and the place goes back with its bytes.
///
/// The parts are copied into one buffer, rather than kept as they came, because a part is a
/// handle of 32 bytes however short it is. A body of 16,384 one-byte parts kept that way held 512
/// KiB for 16 KiB of budget. Found by review.
pub async fn body(
    axum::extract::State(state): axum::extract::State<crate::ApiState>,
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    use axum::response::IntoResponse;
    let matched = request
        .extensions()
        .get::<axum::extract::MatchedPath>()
        .map(|matched| matched.as_str().to_owned());
    let Some(route) = matched
        .as_deref()
        .and_then(|matched| row(request.method(), matched))
    else {
        return no_route_row().into_response();
    };
    // The upload of a list counts the 10 seconds of its body from the head, before the proof of the
    // caller, as its one deadline does. So does the DNS client, whose budget of 30 seconds holds
    // the body in its 10. Every other route counts them from here.
    let from_head = match (matched.as_deref(), request.extensions().get::<Arrived>()) {
        (Some(crate::list_upload::route::PATH | crate::dns_client::PATH), Some(Arrived(head))) => {
            Some(*head)
        }
        _ => None,
    };
    let deadline = from_head.unwrap_or_else(tokio::time::Instant::now) + state.waits.body();
    // A wait with a timer polls its work first, so a free place or a body already in hand passes a
    // deadline that ran out during the proof. A deadline from the head is held to the clock before
    // the place and after the read.
    let expired = || from_head.is_some() && tokio::time::Instant::now() >= deadline;
    if route.body == 0 {
        return next.run(request).await;
    }
    let declared = request
        .headers()
        .get(axum::http::header::CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<usize>().ok());
    if declared.is_some_and(|declared| declared > route.body) {
        return too_large(route.body).into_response();
    }
    let (budget, size) = if route.needs == Needs::Open {
        (&state.bodies.open, OPEN_BUDGET)
    } else {
        (&state.bodies.protected, PROTECTED_BUDGET)
    };
    if expired() {
        return too_slow().into_response();
    }
    let place = if route.body > size / 2 {
        let waiting = deadline.min(tokio::time::Instant::now() + LARGE_WAIT);
        let taking = std::sync::Arc::clone(&state.bodies.large).acquire_owned();
        match tokio::time::timeout_at(waiting, taking).await {
            Ok(Ok(place)) => Some(place),
            _ => return one_at_a_time().into_response(),
        }
    } else {
        None
    };
    let (mut parts, body) = request.into_parts();
    let read = read_whole(body, route.body, declared, budget, deadline, route.wiped);
    let (mut buffer, held) = match read.await {
        Ok(read) => read,
        Err(problem) => return problem.into_response(),
    };
    let bytes = if route.wiped {
        axum::body::Bytes::from_owner(Wiped(buffer))
    } else {
        axum::body::Bytes::from(std::mem::take(&mut *buffer))
    };
    // Where the buffer of a wiped body is, for the test that the handler reads it in place.
    #[cfg(test)]
    if route.wiped {
        parts.extensions.insert(WipedAt(bytes.as_ptr() as usize));
    }
    if expired() {
        // The place and the bytes go back as they drop here.
        return too_slow().into_response();
    }
    let charge = std::sync::Arc::new(Charge {
        _place: place,
        _bytes: held,
    });
    parts.extensions.insert(std::sync::Arc::clone(&charge));
    let answer = next
        .run(axum::extract::Request::from_parts(
            parts,
            axum::body::Body::from(bytes),
        ))
        .await;
    drop(charge);
    answer
}

/// Read `body` whole, at most `limit` bytes, by `deadline`, taking the bytes of each part from
/// `budget` before it is kept, and the `declared` length whole at the first part. The bytes come
/// back with the permit.
///
/// With `wipe`, the body holds a secret, so no memory that held a part of it is freed as it is. The buffer does not
/// grow in place, which can leave the old room behind: the read copies it to a new one, and the old one is wiped as
/// it drops. While both are there, the budget holds the room of both. So a body with no declared length, the one kind
/// that grows, needs more room from the budget for a moment than a body with no secret does, and where that room is
/// not there at once, it answers 503 and does not wait. Where the read fails or
/// is dropped, the buffer is wiped as it drops, and the permit goes back with it. The parts that hyper reads into are
/// its own, and are not wiped.
async fn read_whole(
    mut body: axum::body::Body,
    limit: usize,
    declared: Option<usize>,
    budget: &std::sync::Arc<tokio::sync::Semaphore>,
    deadline: tokio::time::Instant,
    wipe: bool,
) -> Result<
    (
        zeroize::Zeroizing<Vec<u8>>,
        Option<tokio::sync::OwnedSemaphorePermit>,
    ),
    Problem,
> {
    use http_body_util::BodyExt;
    // Declared before the buffer, so it drops after it: no room goes back while its buffer is there.
    let mut held: Option<tokio::sync::OwnedSemaphorePermit> = None;
    let mut bytes = zeroize::Zeroizing::new(Vec::<u8>::new());
    loop {
        let frame = match tokio::time::timeout_at(deadline, body.frame()).await {
            Err(_) => return Err(too_slow()),
            Ok(None) => return Ok((bytes, held)),
            Ok(Some(Err(_))) => {
                return Err(Problem::bad_request(
                    "the body of the request could not be read",
                ));
            }
            Ok(Some(Ok(frame))) => frame,
        };
        let Ok(data) = frame.into_data() else {
            continue;
        };
        if data.is_empty() {
            continue;
        }
        let needed = bytes.len() + data.len();
        if needed > limit {
            return Err(too_large(limit));
        }
        // The budget pays for the room of the buffer, not for its length: a buffer that grows
        // doubles its room, and the room is what the server holds. So the buffer grows only by
        // room that the budget paid for first, and never past the limit of its row. Charging the
        // length let a buffer hold twice its charge. Found by review.
        if needed > bytes.capacity() {
            // A declared length is the length of the body, which hyper holds the body to, so it
            // is the room the buffer needs. Doubling took up to twice a large body. Found by
            // review.
            let room = match declared {
                Some(declared) if declared >= needed => declared,
                _ => needed.max(2 * bytes.capacity()),
            }
            .min(limit);
            // A buffer that is wiped is copied to the new room, so the budget holds both until the old one is gone.
            let more = if wipe { room } else { room - bytes.capacity() };
            // Every limit is far below `u32::MAX`, so this never saturates.
            let wanted = u32::try_from(more).unwrap_or(u32::MAX);
            let room_of = std::sync::Arc::clone(budget);
            let taken = if wipe && bytes.capacity() > 0 {
                // A wiped buffer that grows asks for both rooms. It does not wait for them: the budget serves its
                // waiters in their order, so this wait would stand before each smaller body that fits.
                room_of.try_acquire_many_owned(wanted).ok()
            } else {
                let waiting = deadline.min(tokio::time::Instant::now() + BUDGET_WAIT);
                let taking = room_of.acquire_many_owned(wanted);
                tokio::time::timeout_at(waiting, taking)
                    .await
                    .ok()
                    .and_then(Result::ok)
            };
            let Some(taken) = taken else {
                // A wait for room that runs out is the server's, not the link's, so it is 503
                // even where it reaches the deadline of the body.
                return Err(busy());
            };
            if wipe {
                let mut grown = zeroize::Zeroizing::new(Vec::with_capacity(room));
                grown.extend_from_slice(&bytes);
                // The old buffer drops here, wiped, and only then does its room go back.
                bytes = grown;
                held = Some(taken);
            } else {
                match held.as_mut() {
                    Some(held) => held.merge(taken),
                    None => held = Some(taken),
                }
                let kept = bytes.len();
                bytes.reserve_exact(room - kept);
            }
        }
        bytes.extend_from_slice(&data);
    }
}

/// A buffer that the last handle of a body owns, wiped at its drop.
pub(crate) struct Wiped(pub(crate) zeroize::Zeroizing<Vec<u8>>);

impl AsRef<[u8]> for Wiped {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

/// The body of a row whose body holds a secret ([`Route::wiped`]): the buffer of the guard itself, not a copy of it.
/// Each handler of such a row takes its body in this type, and a test holds the rows to that.
pub(crate) struct SecretBytes(pub(crate) axum::body::Bytes);

impl<S: Send + Sync> axum::extract::FromRequest<S> for SecretBytes {
    type Rejection = axum::extract::rejection::BytesRejection;

    async fn from_request(
        request: axum::extract::Request,
        state: &S,
    ) -> Result<Self, Self::Rejection> {
        #[cfg(test)]
        let seen = (
            request.extensions().get::<WipedAt>().copied(),
            request.extensions().get::<Handed>().cloned(),
        );
        let bytes = axum::body::Bytes::from_request(request, state).await?;
        #[cfg(test)]
        if let (at, Some(Handed(handed))) = seen {
            let own = at.is_some_and(|at| at.0 == bytes.as_ptr() as usize);
            handed
                .lock()
                .unwrap_or_else(|held| held.into_inner())
                .push(own);
        }
        Ok(Self(bytes))
    }
}

/// What a test puts on a request to learn what its handler got: for each body that it took, whether that was the
/// buffer of the guard.
#[cfg(test)]
#[derive(Debug, Clone, Default)]
pub(crate) struct Handed(pub(crate) std::sync::Arc<std::sync::Mutex<Vec<bool>>>);

/// The address of the buffer of a wiped body, which the guard puts on the request in a test.
#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct WipedAt(pub(crate) usize);

/// The answer to a body past the limit of its route.
fn too_large(limit: usize) -> Problem {
    Problem::new(
        axum::http::StatusCode::PAYLOAD_TOO_LARGE,
        "body-too-large",
        "The body is too large for this route",
        format!("this route reads at most {limit} bytes of body"),
    )
}

/// The answer to a body that did not arrive in time.
fn too_slow() -> Problem {
    Problem::new(
        axum::http::StatusCode::REQUEST_TIMEOUT,
        "body-too-slow",
        "The body did not arrive in time",
        "the body has to arrive within 10 seconds of the head, the wait for room included",
    )
}

/// The answer to a large body that found the place of the large bodies taken.
fn one_at_a_time() -> Problem {
    Problem::new(
        axum::http::StatusCode::SERVICE_UNAVAILABLE,
        "busy",
        "Another large body is in flight",
        "another large body or answer, an upload of a list, the import of a zone or the read of a \
         list file, held the one place of the large bodies for 1 second. Nothing of this request \
         was read. Try again when it is done",
    )
}

/// The answer to a request that found the budget of bodies full.
fn busy() -> Problem {
    Problem::new(
        axum::http::StatusCode::SERVICE_UNAVAILABLE,
        "busy",
        "Too many bodies are arriving at once",
        "the bodies in flight filled their budget for 5 seconds. Try again in a moment",
    )
    .counted(crate::telemetry::Counted::Busy)
}

/// The answer to a matched route that the table does not name.
fn no_route_row() -> Problem {
    Problem::new(
        axum::http::StatusCode::INTERNAL_SERVER_ERROR,
        "no-route-row",
        "The route has no row of what it needs",
        "this server has a route that the table of routes does not name, so it cannot tell who \
         may call it",
    )
}

/// What the OpenAPI document says about the answers of the guard of the role, which the derive of
/// each handler cannot say by itself.
///
/// Every protected operation declares the 401 and the 429 of the guard, and the 403 where its row
/// can refuse a caller who proved who they are: a right that the caller lacks, or a change, which a
/// session makes only with its forgery token. So has each row that is closed to a session that has to turn a second
/// factor on first, and that is the one 403 of a read of one's own account. Each of the three
/// says that it comes before any 400 or 415 of the body, because the guard reads no body. The 400
/// `proxy-header` of a TCP door comes before all of them, because its layer runs first.
pub struct TheGuardAnswers;

/// The reason of the 503 of a read of the accounts that ran out of its budget, the same text as the
/// routes that read the store themselves declare.
pub(crate) const ACCOUNTS_BUSY: &str =
    "A read of the accounts did not end within 3 seconds (`accounts-busy`)";

/// The reason of the 403 of each row that is closed to a session that has to turn a second factor on first.
const TO_ENROLL: &str = "A session that has to turn a second factor on first (`enrollment-needed`)";

/// The reason of the 500 of each row that asks for a caller.
const UNREAD: &str = "The server cannot read what the account of the caller can do. Or it asks the account for a second \
     factor and cannot read whether it has one (`storage`)";

/// The reason of a 401 that a right token gets, on every route that takes a token.
const TOKEN_RESTS: &str = "The API token is right, and it waits for a new login of its person at the login provider, \
     because its account has no password (`outside-login-needed`). The guard answers that too";

/// What each answer of the guard adds to its description.
const BEFORE_THE_BODY: &str = "the guard answers that before it reads the body, so it comes before any 400 or 415 of the \
     body";

/// The texts of the handlers that give the reason of the guard itself. Where a handler declared one
/// of them, the answer keeps it and says that it comes before the body, with no other reason.
const THE_GUARDS_OWN: &[&str] = &[
    "No credentials, or none this server knows",
    "No credentials, or none this server knows, and not the server's own uid or root on the socket",
    "No credentials, or credentials this server does not accept",
    "An account that is not allowed to change the configuration, or a session cookie without its forgery token",
    "An account that is not allowed to change who exists, or a session cookie without its forgery token",
    "An account that is not allowed to change anything, or a session cookie without its forgery token",
    "An account that is not allowed to read this",
    "An account that is not allowed to do this",
    "The session's forgery token is missing or wrong",
    "A session cookie without its forgery token",
    "Too many failed attempts with this credential. It is a fixed window per credential, and the answer says how long to wait",
];

impl utoipa::Modify for TheGuardAnswers {
    fn modify(&self, openapi: &mut utoipa::openapi::OpenApi) {
        for route in ROUTES {
            let Some(item) = openapi.paths.paths.get_mut(route.path) else {
                continue;
            };
            let operation = match route.method {
                Method::GET => item.get.as_mut(),
                Method::PUT => item.put.as_mut(),
                Method::POST => item.post.as_mut(),
                Method::DELETE => item.delete.as_mut(),
                Method::PATCH => item.patch.as_mut(),
                _ => None,
            };
            let Some(operation) = operation else {
                continue;
            };
            if !route.socket_alone {
                add(
                    &mut operation.responses,
                    "400",
                    "On a TCP door, a proxy of `api_trust` named no single client in its header \
                     (`proxy-header`). This comes before every other answer",
                );
            }
            if route.body > 0 {
                let limit = if route.body % (1024 * 1024) == 0 {
                    format!("{} MiB", route.body / (1024 * 1024))
                } else {
                    format!("{} KiB", route.body / 1024)
                };
                for (status, reason) in [
                    (
                        "408",
                        String::from(
                            "The body was not whole 10 seconds after the head (`body-too-slow`)",
                        ),
                    ),
                    (
                        "413",
                        format!(
                            "The body passes the limit of this route, {limit} (`body-too-large`)"
                        ),
                    ),
                    (
                        "503",
                        String::from(
                            "The bodies in flight filled their budget for 5 seconds (`busy`)",
                        ),
                    ),
                ] {
                    add(&mut operation.responses, status, &reason);
                }
                let budget = match route.needs {
                    Needs::Open => OPEN_BUDGET,
                    _ => PROTECTED_BUDGET,
                };
                if route.body > budget / 2 {
                    add(
                        &mut operation.responses,
                        "503",
                        "Another large body or answer, an upload of a list, the import of a zone or \
                         the read of a list file, held the one place of the large bodies for 1 \
                         second, and nothing of this one was read (`busy`)",
                    );
                }
            }
            if route.needs == Needs::Open {
                continue;
            }
            // The proof of the caller reads the store within the budget of the request.
            add(&mut operation.responses, "503", ACCOUNTS_BUSY);
            add(&mut operation.responses, "500", UNREAD);
            // The switch of blocking runs with no row too.
            if matches!(route.ledger, Ledger::Acts(action) if action != ActAction::BlockingOff) {
                add(
                    &mut operation.responses,
                    "503",
                    "The audit could not take the row of this act, so nothing ran and nothing \
                     changed (`audit-unavailable`)",
                );
            }
            let change = route.method != Method::GET;
            let unknown = if route.socket.counts() {
                "No credentials, or none this server knows, and not the server's own uid or root on \
                 the socket"
            } else {
                "No credentials, or none this server knows"
            };
            // The reason of a 403 is the one that the guard can give on this row: the forgery token
            // alone on a change of one's own credentials, the missing right alone on a read.
            let refused = match (route.needs, change) {
                (Needs::Own, true) if route.session_alone => Some(
                    "An API token, which is no person (`proof-needed`), or a session cookie without its \
                     forgery token",
                ),
                (_, true) if route.session_alone => Some(
                    "An account that is not allowed to make this change, an API token, which is no person \
                     (`proof-needed`), or a session cookie without its forgery token",
                ),
                (Needs::Own, true) => Some("A session cookie without its forgery token"),
                (Needs::Own, false) if !route.enrolls => Some(TO_ENROLL),
                (Needs::Own, false) | (Needs::Open, _) => None,
                (_, false) => Some("An account that is not allowed to read this"),
                (_, true) => Some(
                    "An account that is not allowed to make this change, or a session cookie without \
                     its forgery token",
                ),
            };
            let answers = [
                ("401", Some(unknown)),
                ("403", refused),
                (
                    "429",
                    Some(
                        "Too many failed attempts with this credential, or too many attempts at once",
                    ),
                ),
            ];
            for (status, reason) in answers {
                if let Some(reason) = reason {
                    let also = (status == "403" && !route.enrolls && reason != TO_ENROLL)
                        .then_some(TO_ENROLL);
                    declare(&mut operation.responses, status, reason, also);
                }
            }
            add(&mut operation.responses, "401", TOKEN_RESTS);
        }
    }
}

/// Add `reason` to the answer `status`: a new answer where the handler declared none, and one more
/// reason after those of the handler where it did. The content is a problem document either way:
/// the one that the handler declared as `application/problem+json`, which a route can give more
/// members than the shared one, or else the shared `Problem`.
fn add(responses: &mut utoipa::openapi::Responses, status: &str, reason: &str) {
    use utoipa::openapi::{Content, Ref, RefOr, ResponseBuilder};
    let answer = responses
        .responses
        .entry(String::from(status))
        .or_insert_with(|| {
            RefOr::T(
                ResponseBuilder::new()
                    .description(format!("{reason}."))
                    .build(),
            )
        });
    let RefOr::T(answer) = answer else {
        return;
    };
    if !answer.description.contains(reason) {
        answer.description = format!(
            "{}. Or: {reason}.",
            answer.description.trim_end_matches('.')
        );
    }
    if !answer.content.contains_key("application/problem+json") {
        answer.content = [(
            String::from("application/problem+json"),
            RefOr::T(Content::new(Some(Ref::from_schema_name("Problem")))),
        )]
        .into_iter()
        .collect();
    }
}

/// Declare the answer `status` with the reason of the guard, `reason`, and say that the guard
/// gives it before the body.
///
/// Where the handler declared the answer with a reason of the guard itself, it keeps that text.
/// Where it declared a reason of its own, such as a wrong current password, that reason stays
/// first, and the text says that it comes from the handler, after the guard. `also` is a second reason of the
/// guard, which stands after the first one in each case. Either
/// way the content is a problem document, and whatever else the handler declared stays.
fn declare(
    responses: &mut utoipa::openapi::Responses,
    status: &str,
    reason: &str,
    also: Option<&str>,
) {
    use utoipa::openapi::{Content, Ref, RefOr, ResponseBuilder};
    let problem = Content::new(Some(Ref::from_schema_name("Problem")));
    let also = also.map_or_else(String::new, |also| format!(" Or: {also}."));
    let guard = |reason: &str| format!("{reason}: {BEFORE_THE_BODY}.{also}");
    let answer = responses
        .responses
        .entry(String::from(status))
        .or_insert_with(|| RefOr::T(ResponseBuilder::new().description(guard(reason)).build()));
    let RefOr::T(answer) = answer else {
        return;
    };
    if !answer.description.contains(BEFORE_THE_BODY) {
        let declared = answer.description.trim_end_matches('.').to_string();
        answer.description = if THE_GUARDS_OWN.contains(&declared.as_str()) {
            guard(&declared)
        } else {
            format!(
                "{declared}. {} Any other reason for this answer comes from the handler, after the \
                 guard let the request in.",
                guard(reason)
            )
        };
    }
    if !answer.content.contains_key("application/problem+json") {
        answer.content = [(String::from("application/problem+json"), RefOr::T(problem))]
            .into_iter()
            .collect();
    }
}

/// The value of `Allow` for a path `template` of the router, such as `/api/zones/{id}`: the
/// methods of its rows, with `HEAD` after `GET`, or `None` for a template that no row names.
///
/// It takes the template that the router matched (`axum::extract::MatchedPath`), not the path of
/// the request, so it never has to guess which route a path reaches.
pub fn allow(template: &str) -> Option<String> {
    let mut methods: Vec<&str> = Vec::new();
    for route in ROUTES.iter().filter(|route| route.path == template) {
        methods.push(route.method.as_str());
        if route.method == Method::GET {
            methods.push(Method::HEAD.as_str());
        }
    }
    (!methods.is_empty()).then(|| methods.join(", "))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod rights_tests;
#[cfg(test)]
mod tests;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
pub(crate) mod zone_tests;

#[cfg(all(test, debug_assertions))]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod zone_kind_tests;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod audit_tests;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod history_tests;

#[cfg(test)]
#[path = "guard/refusal_tests.rs"]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod refusal_tests;

#[cfg(test)]
#[path = "guard/person_tests.rs"]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod person_tests;

#[cfg(test)]
#[path = "guard/groups_tests.rs"]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod groups_tests;

#[cfg(test)]
#[path = "guard/wiped_tests.rs"]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod wiped_tests;
