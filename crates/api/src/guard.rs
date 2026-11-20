//! The doors into the API, and what each route needs at every door
//! (`10-web-console/01-console-listener.md`).
//!
//! A door is one way into the API: the socket `api.sock`, an address of `api_listen`, or an
//! address of `console_listen`. The door is a fact of the router, so no request reaches a handler
//! without the door that it came through. `ROUTES` holds each operation with what it needs, and
//! the guard of the role, [`role`], reads it on every route.

use axum::http::Method;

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

/// The address that a request of a door counts under, made for each request
/// (`10-web-console/01-console-listener.md`, "The address of a caller and `api_trust`").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Remote {
    /// The peer of the door: the client, or a proxy in front of it. Nothing reads it yet. The
    /// audit rows of a login will carry it (`01-console-listener.md`, "The address of a caller").
    pub peer: tadoru_core::PeerAddress,
    /// The client. The peer, or the address that a proxy of `api_trust` named in this request.
    pub client: std::net::IpAddr,
}

/// The client that the failures of a request count under: [`Remote::client`] on a door of the
/// network, and none on the socket, whose keys carry the uid instead.
///
/// It fails closed. A request of a door with no [`Remote`] answers 500, because counting its
/// failures under no address would put every client of the door in the buckets of the socket.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Client(pub Option<std::net::IpAddr>);

impl<S> axum::extract::FromRequestParts<S> for Client
where
    S: Send + Sync,
{
    type Rejection = Problem;

    async fn from_request_parts(
        parts: &mut axum::http::request::Parts,
        _state: &S,
    ) -> Result<Self, Self::Rejection> {
        match parts.extensions.get::<Door>().copied() {
            Some(Door::Socket) => Ok(Self(None)),
            Some(_) => parts
                .extensions
                .get::<Remote>()
                .map(|remote| Self(Some(remote.client)))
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
/// entry (ADR-342). [`tadoru_core::AccessList::allows`] reads the peer in its canonical form, so
/// `::ffff:<a denied proxy>` is denied too.
///
/// The one reader of the trust: this layer calls it, and so does the test of an exempt peer that
/// the binary gives the accept loop of a door. Both read the same `Live`, but each takes its own
/// snapshot, so one request at the moment of a commit can meet two generations. The next request
/// reads the new one. The plan had the binary store a copy of the list at each commit, a second
/// copy that could disagree with this layer for longer. Found by review.
pub fn trusts(node: &config::Node, peer: std::net::IpAddr) -> bool {
    node.api_trust().allows(peer)
}

/// The layer of a door that makes the [`Remote`] of each request, outside the guard of the role,
/// which counts failed attempts under its client. The socket has none, and passes.
///
/// A peer in `api_trust` is a proxy, and the client is the last entry of the last field of
/// `api_client_header`: the proxy appends the address that it saw, so that entry is its own, and
/// the ones before it are the client's word. A proxy that names no single address answers 400
/// `proxy-header`, so a proxy set up wrong shows at once rather than as one user. Any other peer
/// is the client, and its header changes nothing (ADR-033). A request of a door with no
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
/// rule of DoH (`08-encrypted-transports/02-doh.md`). An entry with a port, a name or brackets does
/// not count, and neither does the IPv4-compatible form `::192.0.2.1`, which no proxy writes.
fn named_client(headers: &axum::http::HeaderMap, name: &str) -> Option<std::net::IpAddr> {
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
    /// A credential whose account has at least the role `viewer`.
    Viewer,
    /// A credential whose account has at least the role `operator`.
    Operator,
    /// A credential whose account has the role `admin`.
    Admin,
    /// A credential of any role, for its own credentials. The handler checks whose they are.
    Own,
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
    /// Whether the kernel's word on the socket counts for this route: ADR-025, ADR-031, ADR-032,
    /// ADR-041, ADR-087, ADR-095, ADR-098, ADR-150, ADR-334 and ADR-343, and ADR-093, whose eight
    /// routes of `blocking.toml` and `clients.toml` land one by one. Over TCP only the role
    /// counts. A row changes with the check of its handler, in the same commit.
    pub socket: bool,
    /// The most body, in bytes, that the route reads. Zero for a route that reads none.
    pub body: usize,
}

/// The most body of a change of the configuration: a file of text, or an object of settings.
const SETTINGS_BODY: usize = 1024 * 1024;

/// The most body of a change of `blocking.toml` or `clients.toml`, and of their checks: the bound
/// of one file of the configuration, which a valid file of lists can fill with its entries.
/// `server.toml` and `node.toml` keep [`SETTINGS_BODY`]. The cast is exact: the bound is 4 MiB,
/// and a `usize` holds it on every target that the server builds for.
#[allow(clippy::cast_possible_truncation)]
const LISTS_BODY: usize = config::MAX_FILE_BYTES as usize;

/// The most body of a small change, such as a login or a refresh.
pub(crate) const SMALL_BODY: usize = 16 * 1024;

/// The most body of the import of a zone: one master file (ADR-150).
const IMPORT_BODY: usize = crate::IMPORT_BODY;

/// The most body of a change of records: 1 MiB, past which the route answers 413 before it reads a
/// line (ADR-095 Decision 3).
const RECORDS_BODY: usize = 1024 * 1024;

const fn read(path: &'static str, needs: Needs, socket: bool) -> Route {
    Route {
        method: Method::GET,
        path,
        needs,
        socket,
        body: 0,
    }
}

const fn change(
    method: Method,
    path: &'static str,
    needs: Needs,
    socket: bool,
    body: usize,
) -> Route {
    Route {
        method,
        path,
        needs,
        socket,
        body,
    }
}

/// Every operation of the API, with what it needs. A test holds it to the operations of the
/// OpenAPI document in both directions, so a method added to the router without a row fails.
pub const ROUTES: &[Route] = &[
    // The open routes.
    read("/api/health", Needs::Open, false),
    read("/api/openapi.json", Needs::Open, false),
    read("/api/setup", Needs::Open, false),
    change(Method::POST, "/api/setup", Needs::Open, false, SMALL_BODY),
    change(Method::POST, "/api/session", Needs::Open, false, SMALL_BODY),
    // The reads.
    read("/api/server", Needs::Viewer, true),
    read("/api/node", Needs::Viewer, true),
    read("/api/blocking", Needs::Viewer, true),
    read("/api/revisions", Needs::Viewer, true),
    read("/api/revisions/{revision}/difference", Needs::Viewer, true),
    // No socket: no command of the command line reads the table of known lists.
    read("/api/blocking/catalog", Needs::Viewer, false),
    // No socket, as the catalog of lists: `in_use` is for the console picker.
    read("/api/forwarders/catalog", Needs::Viewer, false),
    read("/api/blocking/sources", Needs::Viewer, true),
    // No socket: no command of the command line reads a list file (ADR-093 point 2).
    read(crate::list_upload::route::PATH, Needs::Viewer, false),
    read("/api/blocking/state", Needs::Viewer, true),
    // No socket: no command of the command line searches (ADR-093 point 2).
    read("/api/blocking/search", Needs::Viewer, false),
    // No socket: the offline `tadoru blocklist export` reads the config root (ADR-093 point 2).
    read(crate::list_import::export::PATH, Needs::Viewer, false),
    read("/api/cache", Needs::Viewer, true),
    read("/api/zones", Needs::Viewer, true),
    read("/api/zones/{id}", Needs::Viewer, true),
    read("/api/zones/{id}/records", Needs::Viewer, true),
    read("/api/zones/{id}/export", Needs::Viewer, true),
    read("/api/clients", Needs::Viewer, true),
    read("/api/queries", Needs::Viewer, false),
    read("/api/stats/hourly", Needs::Viewer, false),
    read("/api/stats/top", Needs::Viewer, false),
    read("/api/stats/top-blocked", Needs::Viewer, false),
    read("/api/stats/latency", Needs::Viewer, false),
    // The recent lines of the log hold the names of accounts, the addresses of clients and the
    // paths of files, so they need an operator, and the socket's word proves nobody (task 8b).
    read("/api/logs", Needs::Operator, false),
    read("/api/info", Needs::Viewer, false),
    read("/api/session", Needs::Own, false),
    read("/api/tokens", Needs::Own, false),
    read("/api/accounts", Needs::Admin, false),
    read("/api/accounts/history", Needs::Admin, false),
    // The changes.
    change(
        Method::PATCH,
        "/api/server",
        Needs::Operator,
        true,
        SETTINGS_BODY,
    ),
    change(
        Method::PUT,
        "/api/server",
        Needs::Operator,
        true,
        SETTINGS_BODY,
    ),
    change(
        Method::PATCH,
        "/api/node",
        Needs::Operator,
        true,
        SETTINGS_BODY,
    ),
    change(
        Method::PUT,
        "/api/node",
        Needs::Operator,
        true,
        SETTINGS_BODY,
    ),
    change(
        Method::PATCH,
        "/api/blocking",
        Needs::Operator,
        true,
        LISTS_BODY,
    ),
    change(
        Method::PUT,
        "/api/blocking",
        Needs::Operator,
        true,
        LISTS_BODY,
    ),
    change(
        Method::PATCH,
        "/api/clients",
        Needs::Operator,
        true,
        LISTS_BODY,
    ),
    change(
        Method::PUT,
        "/api/clients",
        Needs::Operator,
        true,
        LISTS_BODY,
    ),
    change(
        Method::POST,
        "/api/server/check",
        Needs::Operator,
        true,
        SETTINGS_BODY,
    ),
    change(
        Method::POST,
        "/api/node/check",
        Needs::Operator,
        true,
        SETTINGS_BODY,
    ),
    change(
        Method::POST,
        "/api/blocking/check",
        Needs::Operator,
        true,
        LISTS_BODY,
    ),
    change(
        Method::POST,
        "/api/clients/check",
        Needs::Operator,
        true,
        LISTS_BODY,
    ),
    change(
        Method::POST,
        "/api/revisions/{revision}/rollback",
        Needs::Operator,
        true,
        SMALL_BODY,
    ),
    change(
        Method::POST,
        "/api/blocking/sources/{id}/refresh",
        Needs::Operator,
        true,
        SMALL_BODY,
    ),
    change(
        Method::POST,
        "/api/blocking/sources/{id}/accept",
        Needs::Operator,
        true,
        SMALL_BODY,
    ),
    // Not on the socket's word: no command of the command line asks for it (ADR-093).
    change(
        Method::POST,
        "/api/blocking/refresh",
        Needs::Operator,
        false,
        SMALL_BODY,
    ),
    change(
        Method::PUT,
        "/api/blocking/state",
        Needs::Operator,
        true,
        SMALL_BODY,
    ),
    // No socket: no command of the command line uploads a list (ADR-337 point 8).
    change(
        Method::PUT,
        crate::list_upload::route::PATH,
        Needs::Operator,
        false,
        crate::list_upload::route::UPLOAD_BODY,
    ),
    // The socket: `tadoru blocklist import` sends it (ADR-337 point 8). The bound of `blocking.toml`.
    change(
        Method::POST,
        crate::list_import::PATH,
        Needs::Operator,
        true,
        LISTS_BODY,
    ),
    // No socket: no command of the command line deletes a list (ADR-093 point 2).
    change(
        Method::DELETE,
        crate::list_upload::route::PATH,
        Needs::Operator,
        false,
        SMALL_BODY,
    ),
    change(
        Method::POST,
        "/api/cache/flush",
        Needs::Operator,
        true,
        SMALL_BODY,
    ),
    change(
        Method::POST,
        "/api/zones",
        Needs::Operator,
        true,
        SMALL_BODY,
    ),
    change(
        Method::PATCH,
        "/api/zones/{id}",
        Needs::Operator,
        true,
        SETTINGS_BODY,
    ),
    change(
        Method::DELETE,
        "/api/zones/{id}",
        Needs::Operator,
        true,
        SMALL_BODY,
    ),
    change(
        Method::PUT,
        "/api/zones/{id}/import",
        Needs::Operator,
        true,
        IMPORT_BODY,
    ),
    change(
        Method::POST,
        "/api/zones/{id}/records",
        Needs::Operator,
        true,
        RECORDS_BODY,
    ),
    change(
        Method::POST,
        "/api/zones/{id}/records/import",
        Needs::Operator,
        true,
        RECORDS_BODY,
    ),
    change(
        Method::POST,
        "/api/zones/{id}/freeze",
        Needs::Operator,
        true,
        SMALL_BODY,
    ),
    change(
        Method::POST,
        "/api/zones/{id}/thaw",
        Needs::Operator,
        true,
        SMALL_BODY,
    ),
    change(
        Method::POST,
        "/api/zones/{id}/checkpoint",
        Needs::Operator,
        true,
        SMALL_BODY,
    ),
    change(
        Method::POST,
        "/api/zone-clock/resume",
        Needs::Operator,
        true,
        SMALL_BODY,
    ),
    change(
        Method::POST,
        "/api/queries/redact",
        Needs::Operator,
        false,
        SMALL_BODY,
    ),
    // No socket: no command of the command line asks a server, and the kernel's word proves no
    // caller for a power of an operator (ADR-093 point 2, ADR-338 point 1).
    change(
        Method::POST,
        crate::dns_client::PATH,
        Needs::Operator,
        false,
        SMALL_BODY,
    ),
    // The secrets of the node (ADR-343 point 8). The socket's word counts for all three (ADR-343
    // point 10): its two uids can write `secrets/node/` on the disk already. They are the only
    // rows of an admin that take it, and a test holds the table to that. A `DELETE` keeps a
    // limit, and the guard reads and drops what it sends.
    read("/api/node/secrets", Needs::Operator, true),
    change(
        Method::PUT,
        "/api/node/secrets/{name}",
        Needs::Admin,
        true,
        SMALL_BODY,
    ),
    change(
        Method::DELETE,
        "/api/node/secrets/{name}",
        Needs::Admin,
        true,
        SMALL_BODY,
    ),
    change(
        Method::POST,
        "/api/accounts",
        Needs::Admin,
        false,
        SMALL_BODY,
    ),
    change(
        Method::PATCH,
        "/api/accounts/{account}",
        Needs::Admin,
        false,
        SMALL_BODY,
    ),
    change(
        Method::DELETE,
        "/api/accounts/{account}",
        Needs::Admin,
        false,
        SMALL_BODY,
    ),
    change(
        Method::PUT,
        "/api/accounts/{account}/password",
        Needs::Own,
        false,
        SMALL_BODY,
    ),
    change(
        Method::DELETE,
        "/api/session",
        Needs::Own,
        false,
        SMALL_BODY,
    ),
    change(Method::POST, "/api/tokens", Needs::Own, false, SMALL_BODY),
    change(
        Method::DELETE,
        "/api/tokens/{token}",
        Needs::Own,
        false,
        SMALL_BODY,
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
            socket: false,
            body: 0,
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

/// The guard of the role (`10-web-console/01-console-listener.md`, "The guards of every door").
///
/// A `route_layer`, so it runs after a route matched and before the extractors of its handler,
/// and it reads no body. It finds the row of the matched template and method. An open row passes.
/// For a protected row, it proves the caller from the headers and checks the role of the row: no
/// credential, or one that proves nobody, is 401, too many failures are 429, and a role too low
/// is 403. On the socket, the kernel's word counts for a row that takes it, where no credential
/// arrived, as ADR-025 says: a credential that arrives wins. The handler keeps its own check.
pub async fn role(
    axum::extract::State(state): axum::extract::State<crate::ApiState>,
    mut request: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    use axum::response::IntoResponse;
    // The head of the request, before the proof of the caller, for a route whose one deadline
    // counts from it (review UR-P-001).
    request
        .extensions_mut()
        .insert(Arrived(tokio::time::Instant::now()));
    #[cfg(test)]
    crate::list_upload::route::hooks::proving(request.uri().path()).await;
    #[cfg(test)]
    crate::dns_client::route::hooks::proving(request.headers()).await;
    // One budget for the reads of the store of this request, the guard's and the handler's, so
    // the body and the change keep their room in `REQUEST_TIMEOUT` (ADR-336 point 4).
    let budget = state.auth_reads.budget();
    crate::auth::with_budget(budget, async move {
        let admitted = match admit(&request) {
            Ok(Admission::Open) => Ok(()),
            Ok(Admission::Prove(asked)) => asked.proved(&state).await,
            Err(problem) => Err(problem),
        };
        match admitted {
            Ok(()) => next.run(request).await,
            Err(problem) => problem.into_response(),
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
}

impl Asked {
    /// Prove the caller, off the workers of the runtime, and check the role of the row.
    async fn proved(self, state: &crate::ApiState) -> Result<(), Problem> {
        let (caller, _) = crate::auth::prove(
            state,
            &self.headers,
            self.address,
            crate::routes::now_seconds,
            self.changes,
        )
        .await?;
        match (self.needs, self.changes) {
            (Needs::Open | Needs::Viewer | Needs::Own, _) => Ok(()),
            // A read that needs an operator changes nothing, so its refusal says so: the check is
            // the same as that of a change (task 8b, review Q2 of the plan).
            (Needs::Operator, crate::auth::Changes::No) => caller.may_read_as_operator(),
            (Needs::Operator, crate::auth::Changes::Yes) => caller.may_write(),
            (Needs::Admin, _) => caller.may_act_as_admin(),
        }
    }
}

/// Whether the role guard lets `request` through as it is, or what it proves first.
fn admit(request: &axum::extract::Request) -> Result<Admission, Problem> {
    let extensions = request.extensions();
    let Some(door) = extensions.get::<Door>().copied() else {
        return Err(no_door());
    };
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
    if route.socket
        && matches!(route.needs, Needs::Viewer | Needs::Operator | Needs::Admin)
        && door == Door::Socket
        && extensions.get::<crate::Local>().is_some()
        && !crate::auth::presented(headers)
    {
        // The kernel's word stands for an operator (ADR-025), so it serves a row that needs a
        // viewer or an operator. It serves a row of an admin only where ADR-343 point 10 grants
        // it: the two changes of a secret of the node, which a test holds the table to. Never a
        // row of one's own credentials, which has no account behind the word.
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
    }))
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

/// The two budgets of request bodies in flight, in bytes
/// (`10-web-console/01-console-listener.md`, "The guards of every door").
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
}

impl Default for Budgets {
    fn default() -> Self {
        Self {
            open: std::sync::Arc::new(tokio::sync::Semaphore::new(OPEN_BUDGET)),
            protected: std::sync::Arc::new(tokio::sync::Semaphore::new(PROTECTED_BUDGET)),
            large: std::sync::Arc::new(tokio::sync::Semaphore::new(1)),
        }
    }
}

impl Budgets {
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

    /// The place of the large bodies for a large answer, the read of a list file of 16 MiB
    /// (`11-console-parity/02-allow-and-block-lists.md`, "The list file of a source: read and
    /// delete", review LD-P-001). It waits 1 second at most, and never past `deadline`, as a large
    /// body does, and then answers `503 busy`.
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
/// held their bodies while the budget called them free (review IR-C-001). A handler that gives the text of the body to a blocking task
/// gives the task a clone as well, so the place and the bytes stay taken until the last task that
/// holds the text ends, such as a change that the write path holds past its answer. Review found
/// a change that had answered `still-writing` holding its 16 MiB outside every budget (ADR-150).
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

/// The limits of a body (`10-web-console/01-console-listener.md`, "The guards of every door").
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
    // caller, as its one deadline does (review UR-002). So does the DNS client, whose budget of 30
    // seconds holds the body in its 10 (review CR-P-003). Every other route counts them from here.
    let from_head = match (matched.as_deref(), request.extensions().get::<Arrived>()) {
        (Some(crate::list_upload::route::PATH | crate::dns_client::PATH), Some(Arrived(head))) => {
            Some(*head)
        }
        _ => None,
    };
    let deadline = from_head.unwrap_or_else(tokio::time::Instant::now) + BODY_WAIT;
    // A wait with a timer polls its work first, so a free place or a body already in hand passes a
    // deadline that ran out during the proof. A deadline from the head is held to the clock before
    // the place and after the read (review UR-F-001).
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
    let (bytes, held) = match read_whole(body, route.body, declared, budget, deadline).await {
        Ok(read) => read,
        Err(problem) => return problem.into_response(),
    };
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
async fn read_whole(
    mut body: axum::body::Body,
    limit: usize,
    declared: Option<usize>,
    budget: &std::sync::Arc<tokio::sync::Semaphore>,
    deadline: tokio::time::Instant,
) -> Result<(Vec<u8>, Option<tokio::sync::OwnedSemaphorePermit>), Problem> {
    use http_body_util::BodyExt;
    let mut bytes: Vec<u8> = Vec::new();
    let mut held: Option<tokio::sync::OwnedSemaphorePermit> = None;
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
            // Every limit is far below `u32::MAX`, so this never saturates.
            let wanted = u32::try_from(room - bytes.capacity()).unwrap_or(u32::MAX);
            let waiting = deadline.min(tokio::time::Instant::now() + BUDGET_WAIT);
            let Ok(Ok(taken)) = tokio::time::timeout_at(
                waiting,
                std::sync::Arc::clone(budget).acquire_many_owned(wanted),
            )
            .await
            else {
                // A wait for room that runs out is the server's, not the link's, so it is 503
                // even where it reaches the deadline of the body.
                return Err(busy());
            };
            match held.as_mut() {
                Some(held) => held.merge(taken),
                None => held = Some(taken),
            }
            bytes.reserve_exact(room - bytes.len());
        }
        bytes.extend_from_slice(&data);
    }
}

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
/// can refuse a caller who proved who they are: a role above viewer, or a change, which a session
/// makes only with its forgery token. A read that a viewer may make has no 403. Each of the three
/// says that it comes before any 400 or 415 of the body, because the guard reads no body. The 400
/// `proxy-header` of a TCP door comes before all of them, because its layer runs first.
pub struct TheGuardAnswers;

/// The reason of the 503 of a read of the accounts that ran out of its budget, the same text as the
/// routes that read the store themselves declare.
pub(crate) const ACCOUNTS_BUSY: &str =
    "A read of the accounts did not end within 3 seconds (`accounts-busy`)";

/// What each answer of the guard adds to its description.
const BEFORE_THE_BODY: &str = "the guard answers that before it reads the body, so it comes before any 400 or 415 of the \
     body";

/// The texts of the handlers that give the reason of the guard itself. Where a handler declared one
/// of them, the answer keeps it and says that it comes before the body, with no other reason.
const THE_GUARDS_OWN: &[&str] = &[
    "No credentials, or none this server knows",
    "No credentials, or none this server knows, and not the server's own uid or root on the socket",
    "No credentials, or credentials this server does not accept",
    "A role that is not allowed to change the configuration, or a session cookie without its forgery token",
    "A role that is not allowed to change who exists, or a session cookie without its forgery token",
    "A role that is not allowed to change anything, or a session cookie without its forgery token",
    "A role that is not allowed to read this",
    "A caller whose role does not include this",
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
            add(
                &mut operation.responses,
                "400",
                "On a TCP door, a proxy of `api_trust` named no single client in its header \
                 (`proxy-header`). This comes before every other answer",
            );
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
            // The proof of the caller reads the store within the budget of the request (ADR-336).
            add(&mut operation.responses, "503", ACCOUNTS_BUSY);
            let change = route.method != Method::GET;
            let unknown = if route.socket {
                "No credentials, or none this server knows, and not the server's own uid or root on \
                 the socket"
            } else {
                "No credentials, or none this server knows"
            };
            // The reason of a 403 is the one that the guard can give on this row: the forgery token
            // alone on a change of one's own credentials, the role alone on a read.
            let refused = match (route.needs, change) {
                (Needs::Own, true) => Some("A session cookie without its forgery token"),
                (Needs::Operator | Needs::Admin, false) => {
                    Some("A role that is not allowed to read this")
                }
                (Needs::Operator | Needs::Admin, true) => Some(
                    "A role that is not allowed to make this change, or a session cookie without its \
                     forgery token",
                ),
                _ => None,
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
                    declare(&mut operation.responses, status, reason);
                }
            }
        }
    }
}

/// Add `reason` to the answer `status`: a new answer where the handler declared none, and one more
/// reason after those of the handler where it did. The content is a problem document either way:
/// the one that the handler declared as `application/problem+json`, which a route can give more
/// members than the shared one, or else the shared `Problem` (review of task 10, R10B-2).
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
/// first, and the text says that it comes from the handler, after the guard. Either
/// way the content is a problem document, and whatever else the handler declared stays.
fn declare(responses: &mut utoipa::openapi::Responses, status: &str, reason: &str) {
    use utoipa::openapi::{Content, Ref, RefOr, ResponseBuilder};
    let problem = Content::new(Some(Ref::from_schema_name("Problem")));
    let guard = |reason: &str| format!("{reason}: {BEFORE_THE_BODY}.");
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
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    /// A proxy of `api_trust` is trusted as its IPv4 address mapped into IPv6 too, and an address
    /// outside the list is not.
    #[test]
    fn trusts_reads_the_list_of_the_node() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("node.toml");
        std::fs::write(&path, "api_trust = [\"192.0.2.0/24\"]\n").unwrap();
        let node = config::Node::read(&path).unwrap();
        assert!(super::trusts(&node, "::ffff:192.0.2.9".parse().unwrap()));
        assert!(!super::trusts(&node, "198.51.100.1".parse().unwrap()));
    }

    /// A deny entry inside the range of the proxies takes one peer out: its header is not
    /// believed, in either form of its address, and a proxy beside it is still trusted (ADR-342).
    /// An address that no entry holds stays outside, as before.
    #[test]
    fn a_denied_peer_is_no_proxy() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("node.toml");
        std::fs::write(
            &path,
            "api_trust = [\"192.0.2.0/24\", \"!192.0.2.8/30\", \"192.0.2.10\", \"fd00::/64\"]\n",
        )
        .unwrap();
        let node = config::Node::read(&path).unwrap();
        for (peer, trusted) in [
            ("192.0.2.1", true),
            ("::ffff:192.0.2.1", true),
            ("192.0.2.9", false),
            ("::ffff:192.0.2.9", false),
            ("192.0.2.10", true),
            ("192.0.2.11", false),
            ("192.0.2.12", true),
            ("fd00::1", true),
            ("198.51.100.1", false),
        ] {
            assert_eq!(
                super::trusts(&node, peer.parse().unwrap()),
                trusted,
                "{peer}"
            );
        }
    }

    /// The client of a request: none on the socket, the client of `Remote` on a TCP door, and a
    /// 500 on a TCP door with no `Remote` or with no door at all.
    #[tokio::test]
    async fn the_client_of_a_request_fails_closed() {
        use axum::extract::FromRequestParts;
        let client = |door: Option<Door>, remote: Option<Remote>| async move {
            let mut parts = axum::http::Request::new(()).into_parts().0;
            if let Some(door) = door {
                parts.extensions.insert(door);
            }
            if let Some(remote) = remote {
                parts.extensions.insert(remote);
            }
            super::Client::from_request_parts(&mut parts, &()).await
        };
        let remote = Remote {
            peer: tadoru_core::PeerAddress::new("192.0.2.9:40000".parse().unwrap()).unwrap(),
            client: "198.51.100.1".parse().unwrap(),
        };
        assert_eq!(client(Some(Door::Socket), None).await.unwrap().0, None);
        assert_eq!(
            client(Some(Door::Api), Some(remote)).await.unwrap().0,
            Some(remote.client)
        );
        for (door, remote) in [
            (Some(Door::Api), None),
            (Some(Door::Console), None),
            (None, Some(remote)),
        ] {
            let refused = client(door, remote).await.unwrap_err();
            assert_eq!(
                refused.status,
                axum::http::StatusCode::INTERNAL_SERVER_ERROR
            );
        }
    }

    /// The client a proxy names: the last entry of the last field, one address alone, as DoH
    /// reads it (`server::https::request`).
    #[test]
    fn a_proxy_names_its_client_in_the_last_entry_of_the_last_field() {
        let read = |fields: &[&str]| {
            let mut headers = axum::http::HeaderMap::new();
            for field in fields {
                headers.append("x-forwarded-for", field.parse().unwrap());
            }
            super::named_client(&headers, "x-forwarded-for")
        };
        let ip = |text: &str| Some(text.parse::<std::net::IpAddr>().unwrap());
        assert_eq!(read(&["198.51.100.1"]), ip("198.51.100.1"));
        assert_eq!(read(&["203.0.113.7, 198.51.100.2"]), ip("198.51.100.2"));
        assert_eq!(read(&["198.51.100.3", "198.51.100.4"]), ip("198.51.100.4"));
        assert_eq!(read(&["::1"]), ip("::1"));
        assert_eq!(read(&["::ffff:198.51.100.1"]), ip("::ffff:198.51.100.1"));
        for refused in [
            &[][..],
            &["198.51.100.1, "],
            &["198.51.100.1:443"],
            &["[2001:db8::1]"],
            &["fe80::1%eth0"],
            &["a.example"],
            &["::192.0.2.1"],
            &["198.51.100.1", ""],
        ] {
            assert_eq!(read(refused), None, "{refused:?}");
        }
    }

    use super::*;
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use tadoru_core::Role;
    use tower::ServiceExt as _;

    /// A small router behind the role guard alone, so its tests see the guard without the
    /// handlers of the API. Each handler answers `ran`, so an answer without it never reached a handler.
    fn guarded(state: crate::ApiState, door: Door) -> axum::Router {
        async fn ran() -> &'static str {
            "ran"
        }
        axum::Router::new()
            .route("/api/health", axum::routing::get(ran))
            .route("/api/server", axum::routing::get(ran).patch(ran))
            .route("/api/queries", axum::routing::get(ran))
            .route("/api/accounts", axum::routing::get(ran).post(ran))
            .route("/api/tokens", axum::routing::get(ran).post(ran))
            .route("/api/nothing", axum::routing::get(ran))
            .route("/api/blocking/catalog", axum::routing::get(ran))
            .route("/api/blocking/refresh", axum::routing::post(ran))
            .route(
                "/api/blocking/sources/{id}/refresh",
                axum::routing::post(ran),
            )
            .route("/api/node/secrets", axum::routing::get(ran))
            .route(
                "/api/node/secrets/{name}",
                axum::routing::put(ran).delete(ran),
            )
            .route_layer(axum::middleware::from_fn_with_state(state, role))
            .layer(axum::Extension(door))
    }

    /// The status of `method` on `path`, with the bearer `token` and, for the socket, the kernel's
    /// word, and whether the handler ran.
    async fn ask(
        router: &axum::Router,
        method: &str,
        path: &str,
        token: Option<&str>,
        local: bool,
    ) -> (StatusCode, bool) {
        let headers: Vec<(&str, String)> = token
            .map(|token| ("authorization", format!("Bearer {token}")))
            .into_iter()
            .collect();
        send(router, method, path, &headers, local).await
    }

    /// The status of `method` on `path` with `headers`, and whether the handler ran.
    async fn send(
        router: &axum::Router,
        method: &str,
        path: &str,
        headers: &[(&str, String)],
        local: bool,
    ) -> (StatusCode, bool) {
        let mut request = Request::builder().method(method).uri(path);
        for (name, value) in headers {
            request = request.header(*name, value.as_str());
        }
        let mut request = request.body(Body::empty()).unwrap();
        if local {
            request.extensions_mut().insert(crate::Local {
                uid: 998,
                pid: None,
            });
        }
        let response = router.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let body = axum::body::to_bytes(response.into_body(), 1 << 16)
            .await
            .unwrap();
        (status, body.as_ref() == b"ran")
    }

    /// An open row needs nothing. A protected row with no credential is 401, and its handler
    /// never runs.
    #[tokio::test]
    async fn no_credential_is_401_on_a_protected_row() {
        let (_dir, state, _manager, _) = crate::testing::served();
        let router = guarded(state, Door::Api);
        assert_eq!(
            ask(&router, "GET", "/api/health", None, false).await,
            (StatusCode::OK, true)
        );
        assert_eq!(
            ask(&router, "GET", "/api/server", None, false).await,
            (StatusCode::UNAUTHORIZED, false)
        );
        assert_eq!(
            ask(&router, "PATCH", "/api/server", None, false).await,
            (StatusCode::UNAUTHORIZED, false)
        );
    }

    /// A role too low is 403, and the role of the row decides.
    #[tokio::test]
    async fn a_role_too_low_is_403() {
        let (_dir, state, _manager, viewer) = crate::testing::served_as(Role::Viewer);
        let router = guarded(state, Door::Api);
        let token = Some(viewer.as_str());
        assert_eq!(
            ask(&router, "GET", "/api/server", token, false).await,
            (StatusCode::OK, true)
        );
        assert_eq!(
            ask(&router, "HEAD", "/api/server", token, false).await.0,
            StatusCode::OK,
            "a GET row stands for HEAD"
        );
        assert_eq!(
            ask(&router, "GET", "/api/tokens", token, false).await,
            (StatusCode::OK, true),
            "a viewer reads their own tokens"
        );
        assert_eq!(
            ask(&router, "PATCH", "/api/server", token, false).await,
            (StatusCode::FORBIDDEN, false)
        );
        assert_eq!(
            ask(&router, "GET", "/api/accounts", token, false).await,
            (StatusCode::FORBIDDEN, false)
        );

        let (_dir, state, _manager, operator) = crate::testing::served_as(Role::Operator);
        let router = guarded(state, Door::Api);
        let token = Some(operator.as_str());
        assert_eq!(
            ask(&router, "PATCH", "/api/server", token, false).await,
            (StatusCode::OK, true)
        );
        assert_eq!(
            ask(&router, "GET", "/api/accounts", token, false).await,
            (StatusCode::FORBIDDEN, false)
        );
    }

    /// Bad tokens reach the limit of their identifier, and the next one is 429.
    #[tokio::test]
    async fn too_many_bad_tokens_are_429() {
        let (_dir, state, _manager, _) = crate::testing::served();
        let router = guarded(state, Door::Api);
        for _ in 0..10 {
            assert_eq!(
                ask(&router, "GET", "/api/server", Some("guess.wrong"), false).await,
                (StatusCode::UNAUTHORIZED, false)
            );
        }
        assert_eq!(
            ask(&router, "GET", "/api/server", Some("guess.wrong"), false).await,
            (StatusCode::TOO_MANY_REQUESTS, false)
        );
    }

    /// Each 429 of a bad token counts with the door of its request and the class `credential`, and
    /// the socket counts none.
    #[tokio::test]
    async fn each_refused_token_counts_with_its_door() {
        let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
        let metrics = recorder.handle();
        let _recorder = metrics::set_default_local_recorder(&recorder);
        let (_dir, state, _manager, _) = crate::testing::served();
        // The socket shares the key of the identifier, so all of its tries are refused too.
        let statuses = [
            (Door::Console, [StatusCode::UNAUTHORIZED; 10].as_slice(), 2),
            (Door::Socket, &[], 12),
        ];
        for (door, unauthorized, refused) in statuses {
            let router = crate::testing::router(state.clone(), door);
            let expected = unauthorized
                .iter()
                .copied()
                .chain(std::iter::repeat_n(StatusCode::TOO_MANY_REQUESTS, refused));
            for status in expected {
                let asked = ask(&router, "GET", "/api/server", Some("guess.wrong"), false).await;
                assert_eq!(asked, (status, false), "{door:?}");
            }
        }
        let rendered = metrics.render();
        let refused = r#"dns_api_attempts_refused_total{door="console",class="credential"} 2"#;
        assert!(rendered.contains(refused), "{rendered}");
        assert_eq!(
            rendered.matches("dns_api_attempts_refused_total{").count(),
            1
        );
    }

    /// On the socket, the kernel's word counts for a row that takes it and for no other row, and
    /// only through the socket's door.
    #[tokio::test]
    async fn the_socket_counts_for_a_row_that_takes_it() {
        let (_dir, state, _manager, _) = crate::testing::served();
        let socket = guarded(state.clone(), Door::Socket);
        assert_eq!(
            ask(&socket, "GET", "/api/server", None, true).await,
            (StatusCode::OK, true)
        );
        assert_eq!(
            ask(&socket, "PATCH", "/api/server", None, true).await,
            (StatusCode::OK, true)
        );
        assert_eq!(
            ask(&socket, "GET", "/api/queries", None, true).await,
            (StatusCode::UNAUTHORIZED, false),
            "the query log does not take the socket's word"
        );
        assert_eq!(
            ask(
                &socket,
                "POST",
                "/api/blocking/sources/a/refresh",
                None,
                true
            )
            .await,
            (StatusCode::OK, true)
        );
        assert_eq!(
            ask(&socket, "POST", "/api/blocking/refresh", None, true).await,
            (StatusCode::UNAUTHORIZED, false),
            "a refresh of every source does not take the socket's word"
        );
        assert_eq!(
            ask(&socket, "GET", "/api/server", None, false).await,
            (StatusCode::UNAUTHORIZED, false),
            "a uid the policy refused carries no word"
        );

        let api = guarded(state, Door::Api);
        assert_eq!(
            ask(&api, "GET", "/api/server", None, true).await,
            (StatusCode::UNAUTHORIZED, false),
            "the word of the socket counts at its own door alone"
        );
    }

    /// The guard alone, before any handler: on the socket, the kernel's word with no credential lets
    /// the three routes of a secret through (ADR-343 point 10), and nothing else of an admin. The
    /// same word on a TCP door, a bad token or a session cookie in a second `Cookie` header beside
    /// it, or the socket with no word, never reach the handler. Break: drop `Needs::Admin` from the
    /// match of `admit`, its check of the door, or its check of `presented`, one at a time.
    #[tokio::test]
    async fn the_guard_admits_the_socket_for_the_secrets_alone() {
        let (_dir, state, _manager, _) = crate::testing::served();
        let socket = guarded(state.clone(), Door::Socket);
        let routes = [
            ("GET", "/api/node/secrets"),
            ("PUT", "/api/node/secrets/tls_pkcs12_password"),
            ("DELETE", "/api/node/secrets/tls_pkcs12_password"),
        ];
        for (method, path) in routes {
            assert_eq!(
                ask(&socket, method, path, None, true).await,
                (StatusCode::OK, true),
                "{method} {path}"
            );
            assert_eq!(
                ask(&socket, method, path, None, false).await,
                (StatusCode::UNAUTHORIZED, false),
                "{method} {path} with no word of the kernel"
            );
            assert_eq!(
                ask(&socket, method, path, Some("guess.wrong"), true).await,
                (StatusCode::UNAUTHORIZED, false),
                "{method} {path} with a bad token"
            );
            let cookies = [
                ("cookie", String::from("other=1")),
                ("cookie", String::from("tadoru_session=guess.wrong")),
            ];
            assert_eq!(
                send(&socket, method, path, &cookies, true).await,
                (StatusCode::UNAUTHORIZED, false),
                "{method} {path} with a session in a second cookie header"
            );
            for door in [Door::Api, Door::Console] {
                let tcp = guarded(state.clone(), door);
                assert_eq!(
                    ask(&tcp, method, path, None, true).await,
                    (StatusCode::UNAUTHORIZED, false),
                    "{method} {path} at {door:?}"
                );
            }
        }
        // An admin row with no socket keeps refusing the word.
        assert_eq!(
            ask(&socket, "POST", "/api/accounts", None, true).await,
            (StatusCode::UNAUTHORIZED, false)
        );
    }

    /// The routes of ADR-093 that refuse the socket's word have the flag false: two of the blocking,
    /// and the DNS client (ADR-338 point 1). Break: set `socket` to true on the row of one.
    #[test]
    fn the_adr_093_routes_refuse_the_socket() {
        for (method, path) in [
            (Method::POST, "/api/blocking/refresh"),
            (Method::GET, "/api/blocking/search"),
            (Method::POST, "/api/dns-client"),
        ] {
            let route = row(&method, path).unwrap_or_else(|| panic!("no row for {method} {path}"));
            assert!(!route.socket, "{method} {path} takes the socket's word");
        }
    }

    /// The catalog refuses the socket's word at the guard, before its handler: the row has `socket`
    /// false. The handler would refuse too, so only a sentinel handler tells. A viewer reaches it.
    /// Break: set `socket` to true on the row of `GET /api/blocking/catalog`.
    #[tokio::test]
    async fn the_catalog_row_refuses_the_socket_before_the_handler() {
        let (_dir, state, _manager, viewer) = crate::testing::served_as(Role::Viewer);
        let socket = guarded(state.clone(), Door::Socket);
        assert_eq!(
            ask(&socket, "GET", "/api/blocking/catalog", None, true).await,
            (StatusCode::UNAUTHORIZED, false)
        );
        let api = guarded(state, Door::Api);
        assert_eq!(
            ask(&api, "GET", "/api/blocking/catalog", Some(&viewer), false).await,
            (StatusCode::OK, true)
        );
    }

    /// A credential that arrives wins over the socket's word, so a bad one is refused there too.
    #[tokio::test]
    async fn a_credential_wins_over_the_socket() {
        let (_dir, state, _manager, viewer) = crate::testing::served_as(Role::Viewer);
        let socket = guarded(state, Door::Socket);
        assert_eq!(
            ask(&socket, "GET", "/api/server", Some("guess.wrong"), true).await,
            (StatusCode::UNAUTHORIZED, false)
        );
        assert_eq!(
            ask(&socket, "PATCH", "/api/server", Some(&viewer), true).await,
            (StatusCode::FORBIDDEN, false),
            "the viewer's token, not the socket, decides"
        );
    }

    /// A session cookie for the tester, whose forgery token is `the-forgery-token`.
    fn session(state: &crate::ApiState) -> String {
        let now = crate::routes::now_seconds();
        let (presented, whole) = tadoru_core::Presented::generate();
        let tester = state.auth.account_named("tester").unwrap().unwrap();
        let verifier = tester.verifier.clone().unwrap();
        assert!(
            state
                .auth
                .start_session(
                    &state::Session {
                        id: presented.id.clone(),
                        verifier: tadoru_core::hash_token(&presented.secret),
                        account: tester.id.clone(),
                        csrf: String::from("the-forgery-token"),
                        created_at: now,
                        expires_at: now + 600,
                    },
                    &verifier,
                )
                .unwrap()
        );
        format!("tadoru_session={}", whole.expose())
    }

    /// A change with a session cookie needs its forgery token, and a read does not. On the
    /// socket, the cookie wins over the kernel's word, so the forgery token is needed there too.
    #[tokio::test]
    async fn a_change_with_a_session_needs_its_forgery_token() {
        let (_dir, state, _manager, _) = crate::testing::served_as(Role::Operator);
        let cookie = ("cookie", session(&state));
        let forged = ("x-csrf-token", String::from("another"));
        let echoed = ("x-csrf-token", String::from("the-forgery-token"));
        let api = guarded(state.clone(), Door::Api);
        for (headers, want) in [
            (vec![cookie.clone()], (StatusCode::FORBIDDEN, false)),
            (vec![cookie.clone(), forged], (StatusCode::FORBIDDEN, false)),
            (vec![cookie.clone(), echoed.clone()], (StatusCode::OK, true)),
        ] {
            assert_eq!(
                send(&api, "PATCH", "/api/server", &headers, false).await,
                want
            );
        }
        for method in ["GET", "HEAD"] {
            assert_eq!(
                send(
                    &api,
                    method,
                    "/api/server",
                    std::slice::from_ref(&cookie),
                    false
                )
                .await
                .0,
                StatusCode::OK,
                "{method} needs no forgery token"
            );
        }

        let socket = guarded(state, Door::Socket);
        assert_eq!(
            send(
                &socket,
                "PATCH",
                "/api/server",
                std::slice::from_ref(&cookie),
                true
            )
            .await,
            (StatusCode::FORBIDDEN, false)
        );
        assert_eq!(
            send(&socket, "PATCH", "/api/server", &[cookie, echoed], true).await,
            (StatusCode::OK, true)
        );
    }

    /// An administrator passes an Admin row, and a viewer passes an Own row that changes their own
    /// credentials.
    #[tokio::test]
    async fn the_role_of_the_row_lets_its_callers_through() {
        let (_dir, state, _manager, admin) = crate::testing::served();
        let router = guarded(state, Door::Api);
        for method in ["GET", "POST"] {
            assert_eq!(
                ask(&router, method, "/api/accounts", Some(&admin), false).await,
                (StatusCode::OK, true),
                "{method} /api/accounts"
            );
        }

        let (_dir, state, _manager, operator) = crate::testing::served_as(Role::Operator);
        let router = guarded(state, Door::Api);
        assert_eq!(
            ask(&router, "POST", "/api/accounts", Some(&operator), false).await,
            (StatusCode::FORBIDDEN, false)
        );

        let (_dir, state, _manager, viewer) = crate::testing::served_as(Role::Viewer);
        let router = guarded(state, Door::Api);
        assert_eq!(
            ask(&router, "POST", "/api/tokens", Some(&viewer), false).await,
            (StatusCode::OK, true)
        );
    }

    /// The answers of the guard in the document: their reason, that they come before the body,
    /// and a problem document. The expected texts are written out, so they do not come from the
    /// code that writes them.
    #[test]
    fn the_document_declares_the_answers_of_the_guard() {
        let document: serde_json::Value =
            serde_json::to_value(<crate::routes::ApiDoc as utoipa::OpenApi>::openapi()).unwrap();
        let answer = |method: &str, path: &str, status: &str| {
            document["paths"][path][method]["responses"][status].clone()
        };
        let before = "comes before any 400 or 415";
        for (method, path, statuses) in [
            ("get", "/api/server", &["401", "429"][..]),
            ("patch", "/api/server", &["401", "403", "429"]),
            ("get", "/api/accounts", &["401", "403", "429"]),
            (
                "post",
                "/api/blocking/sources/{id}/refresh",
                &["401", "403", "429"],
            ),
            ("post", "/api/blocking/refresh", &["401", "403", "429"]),
            ("get", "/api/blocking/search", &["401", "429"]),
            ("get", "/api/blocking/catalog", &["401", "429"]),
            ("get", "/api/forwarders/catalog", &["401", "429"]),
            (
                "put",
                "/api/accounts/{account}/password",
                &["401", "403", "429"],
            ),
            ("delete", "/api/tokens/{token}", &["401", "403", "429"]),
        ] {
            for status in statuses {
                let answer = answer(method, path, status);
                let description = answer["description"].as_str().unwrap_or_default();
                assert!(
                    description.contains(before),
                    "{method} {path} {status}: {description:?}"
                );
                assert_eq!(
                    answer["content"]["application/problem+json"]["schema"]["$ref"],
                    "#/components/schemas/Problem",
                    "{method} {path} {status}"
                );
                assert!(answer["content"].get("application/json").is_none());
            }
        }
        // A read that a viewer may make has no 403 of the guard.
        let read = answer("get", "/api/server", "403");
        assert!(
            !read["description"]
                .as_str()
                .unwrap_or_default()
                .contains(before)
        );
        // Where the handler gives the answer for a reason of its own, the text says which reason
        // comes after the body.
        let other = answer("put", "/api/accounts/{account}/password", "403");
        let description = other["description"].as_str().unwrap();
        assert!(
            description.starts_with("Somebody else"),
            "the reason of the handler goes first: {description:?}"
        );
        assert!(
            description.ends_with("comes from the handler, after the guard let the request in.")
        );
        // A reason of the guard itself is said once, with no other reason after it.
        assert_eq!(
            answer("get", "/api/server", "401")["description"],
            "No credentials, or none this server knows: the guard answers that before it reads \
             the body, so it comes before any 400 or 415 of the body."
        );
        // A change of one's own credentials is refused for its forgery token, never for a role.
        for (method, path) in [("delete", "/api/session"), ("post", "/api/tokens")] {
            let description = answer(method, path, "403")["description"]
                .as_str()
                .unwrap_or_default()
                .to_string();
            assert!(
                description.contains("forgery token"),
                "{method} {path}: {description:?}"
            );
            assert!(
                !description.contains("role"),
                "{method} {path}: {description:?}"
            );
        }
        assert!(
            answer("get", "/api/accounts", "403")["description"]
                .as_str()
                .unwrap_or_default()
                .starts_with("A role that is not allowed to read this: the guard")
        );
        // Every route that reads a body declares the answers of its limits.
        for status in ["408", "413", "503"] {
            for (method, path) in [("post", "/api/session"), ("patch", "/api/server")] {
                let description = answer(method, path, status)["description"]
                    .as_str()
                    .unwrap_or_default()
                    .to_string();
                assert!(
                    description.contains("body") || description.contains("bodies"),
                    "{method} {path} {status}: {description:?}"
                );
            }
        }
        assert!(
            answer("patch", "/api/server", "413")["description"]
                .as_str()
                .unwrap_or_default()
                .contains("1 MiB")
        );
        assert!(
            answer("get", "/api/server", "413").is_null(),
            "a read takes no body"
        );
        // Every protected row has the 401 of the guard.
        for route in ROUTES.iter().filter(|route| route.needs != Needs::Open) {
            let method = route.method.as_str().to_ascii_lowercase();
            let description = answer(&method, route.path, "401")["description"]
                .as_str()
                .unwrap_or_default()
                .to_string();
            assert!(description.contains(before), "{method} {}", route.path);
        }
    }

    /// A body that sends its parts, then stalls or ends.
    struct Parts {
        parts: std::collections::VecDeque<hyper::body::Bytes>,
        then_stall: bool,
    }

    impl Parts {
        /// A body that never sends a byte.
        fn stalled() -> Self {
            Self {
                parts: std::collections::VecDeque::new(),
                then_stall: true,
            }
        }

        /// A body that sends `length` bytes, then stalls.
        fn trickle(length: usize) -> Self {
            Self {
                parts: [hyper::body::Bytes::from(vec![b' '; length])].into(),
                then_stall: true,
            }
        }
    }

    impl hyper::body::Body for Parts {
        type Data = hyper::body::Bytes;
        type Error = std::convert::Infallible;

        fn poll_frame(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Option<Result<hyper::body::Frame<Self::Data>, Self::Error>>> {
            let this = self.get_mut();
            match this.parts.pop_front() {
                Some(part) => std::task::Poll::Ready(Some(Ok(hyper::body::Frame::data(part)))),
                None if this.then_stall => std::task::Poll::Pending,
                None => std::task::Poll::Ready(None),
            }
        }
    }

    /// A login whose head declares `length` bytes and whose body is `body`.
    fn login(length: usize, body: Parts) -> Request<Body> {
        Request::builder()
            .method("POST")
            .uri("/api/session")
            .header("content-type", "application/json")
            .header("content-length", length)
            .body(Body::new(body))
            .unwrap()
    }

    async fn status(router: &axum::Router, request: Request<Body>) -> StatusCode {
        router.clone().oneshot(request).await.unwrap().status()
    }

    /// The status and the problem type of one request.
    async fn problem(router: &axum::Router, request: Request<Body>) -> (StatusCode, String) {
        let answer = router.clone().oneshot(request).await.unwrap();
        let status = answer.status();
        let body = axum::body::to_bytes(answer.into_body(), 1 << 16)
            .await
            .unwrap();
        let document: serde_json::Value = serde_json::from_slice(&body).unwrap_or_default();
        (
            status,
            document["type"].as_str().unwrap_or_default().to_string(),
        )
    }

    /// Hold `count` logins that send 16 KiB each and then stall, and wait until they hold their
    /// bytes.
    async fn hold_logins(
        router: &axum::Router,
        state: &crate::ApiState,
        count: usize,
    ) -> Vec<tokio::task::JoinHandle<StatusCode>> {
        let held: Vec<_> = (0..count)
            .map(|_| {
                let router = router.clone();
                tokio::spawn(async move {
                    status(&router, login(SMALL_BODY, Parts::trickle(SMALL_BODY))).await
                })
            })
            .collect();
        for _ in 0..1000 {
            if state.bodies.left().0 == OPEN_BUDGET - count * SMALL_BODY {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(1)).await;
        }
        assert_eq!(state.bodies.left().0, OPEN_BUDGET - count * SMALL_BODY);
        held
    }

    /// A head that declares one byte past the limit of its row answers 413 at once, even with the
    /// budget full, so it took nothing and waited for nothing.
    #[tokio::test(start_paused = true)]
    async fn one_byte_past_the_limit_is_413_and_takes_nothing() {
        let (_dir, state, _manager, _) = crate::testing::served();
        let router = crate::testing::router(state.clone(), crate::Door::Api);
        let held = hold_logins(&router, &state, OPEN_BUDGET / SMALL_BODY).await;
        let start = tokio::time::Instant::now();
        assert_eq!(
            problem(&router, login(SMALL_BODY + 1, Parts::stalled())).await,
            (
                StatusCode::PAYLOAD_TOO_LARGE,
                String::from("/problems/body-too-large")
            )
        );
        assert_eq!(start.elapsed(), std::time::Duration::ZERO);
        for login in held {
            login.abort();
        }
    }

    /// A body with no length that runs past the limit of its row answers 413, on a large row and
    /// on a small one, and so does a head that declares one byte past it.
    #[tokio::test]
    async fn a_body_with_no_length_past_the_limit_is_413() {
        let (_dir, state, _manager, admin) = crate::testing::served();
        let router = crate::testing::router(state.clone(), crate::Door::Api);
        for (method, path, limit) in [
            ("PATCH", "/api/server", SETTINGS_BODY),
            ("PATCH", "/api/clients", LISTS_BODY),
            ("POST", "/api/clients/check", LISTS_BODY),
            ("POST", "/api/zones", SMALL_BODY),
        ] {
            let request = Request::builder()
                .method(method)
                .uri(path)
                .header("authorization", format!("Bearer {admin}"))
                .header("content-type", "application/json")
                .body(Body::from(vec![b' '; limit + 1]))
                .unwrap();
            assert_eq!(
                problem(&router, request).await,
                (
                    StatusCode::PAYLOAD_TOO_LARGE,
                    String::from("/problems/body-too-large")
                ),
                "{method} {path}"
            );
        }
        let declared = Request::builder()
            .method("POST")
            .uri("/api/zones")
            .header("authorization", format!("Bearer {admin}"))
            .header("content-type", "application/json")
            .header("content-length", SMALL_BODY + 1)
            .body(Body::new(Parts::stalled()))
            .unwrap();
        assert_eq!(
            problem(&router, declared).await,
            (
                StatusCode::PAYLOAD_TOO_LARGE,
                String::from("/problems/body-too-large")
            )
        );
        assert_eq!(state.bodies.left(), (OPEN_BUDGET, PROTECTED_BUDGET));
    }

    /// Heads that declare a body and send none take nothing, so a login still gets its answer
    /// beside as many of them as fill the open budget by their declared length. Found by review.
    #[tokio::test]
    async fn heads_that_send_no_body_take_nothing() {
        let (_dir, state, _manager, _) = crate::testing::served();
        let router = crate::testing::router(state.clone(), crate::Door::Api);
        let held: Vec<_> = (0..(OPEN_BUDGET / SMALL_BODY))
            .map(|_| {
                let router = router.clone();
                tokio::spawn(
                    async move { status(&router, login(SMALL_BODY, Parts::stalled())).await },
                )
            })
            .collect();
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        assert_eq!(state.bodies.left(), (OPEN_BUDGET, PROTECTED_BUDGET));
        let body = r#"{"user": "tester", "password": "a wrong passphrase"}"#;
        let request = Request::builder()
            .method("POST")
            .uri("/api/session")
            .header("content-type", "application/json")
            .body(Body::from(body))
            .unwrap();
        assert_eq!(status(&router, request).await, StatusCode::UNAUTHORIZED);
        for head in held {
            head.abort();
        }
    }

    /// Bodies that fill the open budget leave the protected routes their own: a protected change
    /// gets the answer it gets with the budget empty.
    #[tokio::test]
    async fn a_full_open_budget_leaves_the_protected_routes_their_own() {
        let (_dir, state, _manager, admin) = crate::testing::served();
        let router = crate::testing::router(state.clone(), crate::Door::Api);
        let change = || {
            Request::builder()
                .method("PATCH")
                .uri("/api/server")
                .header("authorization", format!("Bearer {admin}"))
                .header("content-type", "application/json")
                .body(Body::from("{}"))
                .unwrap()
        };
        let alone = status(&router, change()).await;
        let held = hold_logins(&router, &state, OPEN_BUDGET / SMALL_BODY).await;
        assert_eq!(status(&router, change()).await, alone);
        assert_eq!(state.bodies.left().0, 0, "the open bodies are still held");
        for login in held {
            login.abort();
        }
    }

    /// A body that does not arrive answers 408 when 10 seconds have passed since the head, and its
    /// bytes go back to the budget.
    #[tokio::test(start_paused = true)]
    async fn a_body_that_does_not_arrive_is_408_and_gives_its_bytes_back() {
        let (_dir, state, _manager, _) = crate::testing::served();
        let router = crate::testing::router(state.clone(), crate::Door::Api);
        let start = tokio::time::Instant::now();
        assert_eq!(
            problem(&router, login(SMALL_BODY, Parts::trickle(100))).await,
            (
                StatusCode::REQUEST_TIMEOUT,
                String::from("/problems/body-too-slow")
            )
        );
        assert_eq!(start.elapsed(), BODY_WAIT);
        assert_eq!(state.bodies.left(), (OPEN_BUDGET, PROTECTED_BUDGET));
    }

    /// A full budget holds the next part for 5 seconds, then answers 503.
    #[tokio::test(start_paused = true)]
    async fn a_full_budget_is_503() {
        let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
        let metrics = recorder.handle();
        let _recorder = metrics::set_default_local_recorder(&recorder);
        let (_dir, state, _manager, _) = crate::testing::served();
        let router = crate::testing::router(state.clone(), crate::Door::Api);
        let held = hold_logins(&router, &state, OPEN_BUDGET / SMALL_BODY).await;
        let start = tokio::time::Instant::now();
        assert_eq!(
            problem(&router, login(SMALL_BODY, Parts::trickle(SMALL_BODY))).await,
            (
                StatusCode::SERVICE_UNAVAILABLE,
                String::from("/problems/busy")
            )
        );
        assert_eq!(start.elapsed(), BUDGET_WAIT);
        for login in held {
            assert_eq!(login.await.unwrap(), StatusCode::REQUEST_TIMEOUT);
        }
        let rendered = metrics.render();
        let waiting = r#"dns_api_bodies_waiting_total{door="api"} 1"#;
        assert!(rendered.contains(waiting), "{rendered}");
        assert_eq!(state.bodies.left(), (OPEN_BUDGET, PROTECTED_BUDGET));
    }

    /// The budget pays for the room of the buffer, so a body whose parts make it grow holds no
    /// more than it paid for, and never more than the limit of its row. Found by review.
    #[tokio::test]
    async fn the_budget_pays_for_the_room_of_the_buffer() {
        let budget = std::sync::Arc::new(tokio::sync::Semaphore::new(OPEN_BUDGET));
        let parts = Parts {
            parts: [
                hyper::body::Bytes::from(vec![b' '; 4096]),
                hyper::body::Bytes::from(vec![b' '; 1]),
            ]
            .into(),
            then_stall: false,
        };
        let deadline = tokio::time::Instant::now() + BODY_WAIT;
        let (bytes, held) = read_whole(Body::new(parts), SMALL_BODY, None, &budget, deadline)
            .await
            .unwrap();
        assert_eq!(bytes.len(), 4097);
        assert!(
            bytes.capacity() > bytes.len(),
            "the buffer grew past its length"
        );
        assert!(bytes.capacity() <= SMALL_BODY);
        assert_eq!(OPEN_BUDGET - budget.available_permits(), bytes.capacity());
        drop(held);
        assert_eq!(budget.available_permits(), OPEN_BUDGET);
    }

    /// A body that declares its length takes that length whole at its first part, and no more,
    /// whatever its parts are. Review found a body of 9 MiB holding the 16 MiB that doubling its
    /// buffer reached.
    #[tokio::test]
    async fn a_declared_length_is_taken_whole_at_the_first_part() {
        let budget = std::sync::Arc::new(tokio::sync::Semaphore::new(OPEN_BUDGET));
        let parts = Parts {
            parts: [
                hyper::body::Bytes::from(vec![b' '; 1]),
                hyper::body::Bytes::from(vec![b' '; 4096]),
                hyper::body::Bytes::from(vec![b' '; 1000]),
            ]
            .into(),
            then_stall: false,
        };
        let deadline = tokio::time::Instant::now() + BODY_WAIT;
        let (bytes, held) = read_whole(Body::new(parts), SMALL_BODY, Some(5097), &budget, deadline)
            .await
            .unwrap();
        assert_eq!(bytes.len(), 5097);
        assert_eq!(bytes.capacity(), 5097);
        assert_eq!(OPEN_BUDGET - budget.available_permits(), 5097);
        drop(held);
        assert_eq!(budget.available_permits(), OPEN_BUDGET);
    }

    /// The 10 seconds of a body count from the head, the wait for room included: a body that
    /// waits 3 seconds for room and then stalls answers 408 at 10 seconds, not at 13.
    #[tokio::test(start_paused = true)]
    async fn the_wait_for_room_counts_against_the_body() {
        let (_dir, state, _manager, _) = crate::testing::served();
        let router = crate::testing::router(state.clone(), crate::Door::Api);
        let held = hold_logins(&router, &state, OPEN_BUDGET / SMALL_BODY).await;
        let start = tokio::time::Instant::now();
        let waiting = {
            let router = router.clone();
            tokio::spawn(async move {
                problem(&router, login(SMALL_BODY, Parts::trickle(SMALL_BODY))).await
            })
        };
        tokio::time::sleep(std::time::Duration::from_secs(3)).await;
        held[0].abort();
        assert_eq!(
            waiting.await.unwrap(),
            (
                StatusCode::REQUEST_TIMEOUT,
                String::from("/problems/body-too-slow")
            )
        );
        assert_eq!(start.elapsed(), BODY_WAIT);
        for login in held {
            login.abort();
        }
    }

    /// A body of many short parts reaches the handler whole.
    #[tokio::test]
    async fn a_body_of_many_parts_reaches_the_handler_whole() {
        let (_dir, state, _manager, _) = crate::testing::served();
        let router = crate::testing::router(state.clone(), crate::Door::Api);
        let text = r#"{"user": "tester", "password": "a wrong passphrase"}"#;
        let parts = Parts {
            parts: text
                .bytes()
                .map(|byte| hyper::body::Bytes::from(vec![byte]))
                .collect(),
            then_stall: false,
        };
        assert_eq!(
            status(&router, login(text.len(), parts)).await,
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(state.bodies.left(), (OPEN_BUDGET, PROTECTED_BUDGET));
    }

    /// A read takes no body, so a body that one carries is never read or counted.
    #[tokio::test]
    async fn a_read_leaves_its_body_unread() {
        let (_dir, state, _manager, _) = crate::testing::served();
        let router = crate::testing::router(state.clone(), crate::Door::Api);
        let request = Request::builder()
            .uri("/api/health")
            .header("content-length", 1)
            .body(Body::new(Parts::stalled()))
            .unwrap();
        assert_eq!(status(&router, request).await, StatusCode::OK);
    }

    /// No row reads more than the budget of its class, which would make every request to it
    /// wait for room that never comes.
    #[test]
    fn every_row_fits_its_budget() {
        for route in ROUTES {
            let budget = if route.needs == Needs::Open {
                OPEN_BUDGET
            } else {
                PROTECTED_BUDGET
            };
            assert!(route.body <= budget, "{} {}", route.method, route.path);
        }
    }

    /// A route that the table does not name fails closed, and so does a router with no door.
    #[tokio::test]
    async fn a_route_with_no_row_or_no_door_fails_closed() {
        let (_dir, state, _manager, admin) = crate::testing::served();
        let router = guarded(state.clone(), Door::Api);
        assert_eq!(
            ask(&router, "GET", "/api/nothing", Some(&admin), false).await,
            (StatusCode::INTERNAL_SERVER_ERROR, false)
        );

        async fn ran() -> &'static str {
            "ran"
        }
        let doorless = axum::Router::new()
            .route("/api/health", axum::routing::get(ran))
            .route_layer(axum::middleware::from_fn_with_state(state, role));
        assert_eq!(
            ask(&doorless, "GET", "/api/health", None, false).await,
            (StatusCode::INTERNAL_SERVER_ERROR, false)
        );
    }

    #[test]
    fn allow_names_every_method_of_a_template_and_head_after_get() {
        assert_eq!(
            allow("/api/server").as_deref(),
            Some("GET, HEAD, PATCH, PUT")
        );
        assert_eq!(
            allow("/api/session").as_deref(),
            Some("POST, GET, HEAD, DELETE")
        );
        assert_eq!(
            allow("/api/zones/{id}").as_deref(),
            Some("GET, HEAD, PATCH, DELETE")
        );
        assert_eq!(allow("/api/accounts/history").as_deref(), Some("GET, HEAD"));
        assert_eq!(
            allow("/api/accounts/{account}").as_deref(),
            Some("PATCH, DELETE")
        );
        assert_eq!(allow("/api/zones/home"), None, "a path is not a template");
        assert_eq!(allow("/api/nothing"), None);
    }

    /// Each method of a path has one row, so no route says two things about what it needs.
    #[test]
    fn no_operation_has_two_rows() {
        for (at, route) in ROUTES.iter().enumerate() {
            assert!(
                !ROUTES[at + 1..]
                    .iter()
                    .any(|other| other.method == route.method && other.path == route.path),
                "{} {} has two rows",
                route.method,
                route.path
            );
        }
    }

    /// A route that reads no body reads none, and every change has a limit.
    #[test]
    fn a_read_takes_no_body_and_a_change_has_a_limit() {
        for route in ROUTES {
            if route.method == Method::GET {
                assert_eq!(route.body, 0, "{} {}", route.method, route.path);
            } else {
                assert!(route.body > 0, "{} {}", route.method, route.path);
            }
        }
    }

    /// The socket's word counts for a route that needs a viewer or an operator, and for the two
    /// rows of an admin that ADR-343 point 10 names, never for an open route or for one of an
    /// account's own credentials. Break: give `POST /api/accounts` the socket.
    #[test]
    fn the_socket_counts_for_viewer_and_operator_rows_and_the_secret_changes() {
        let mut admin = Vec::new();
        for route in ROUTES.iter().filter(|route| route.socket) {
            match route.needs {
                Needs::Viewer | Needs::Operator => {}
                Needs::Admin => admin.push((route.method.clone(), route.path)),
                Needs::Open | Needs::Own => panic!(
                    "{} {} takes the socket and needs {:?}",
                    route.method, route.path, route.needs
                ),
            }
        }
        assert_eq!(
            admin,
            [
                (Method::PUT, "/api/node/secrets/{name}"),
                (Method::DELETE, "/api/node/secrets/{name}"),
            ]
        );
    }
}
